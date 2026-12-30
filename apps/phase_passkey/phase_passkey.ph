// phase_passkey.ph - Pure-Phase Zero-Unsafe W3C WebAuthn / FIDO2 Passkey Verifier
// + RFC 4226 HOTP & RFC 6238 TOTP Engine with Replay-Window & Constant-Time Compare.
//
// WARNING: Educational/research implementation. NOT independently security-audited.
// Do NOT use to protect real production credentials until audited by a specialist.
//
// Zero external crypto libraries. Zero unsafe. Pure ASCII source.
// Still leans on: phasec compiler + clang ARM64 link + phase_rt runtime +
// macOS libSystem POSIX syscalls (open, lseek, read, close, getenv, strlen)
// and GCD dispatch_apply_f for `par for`.

use std::env::{env_get_bytes};
use std::fs::{open_ro, fstat_fields, read_fd_range, close_fd};
// Zero extern "C", zero unsafe: pure safe Phase runtime builtins + std::env.

// ============================================================================
// 1. Constants & Fail-Closed Error Codes
// ============================================================================

const OK: i32 = 0i32
const ERR_INVALID_HEX: i32 = -1i32
const ERR_INVALID_B32: i32 = -2i32
const ERR_INVALID_B64U: i32 = -3i32
const ERR_INVALID_URI: i32 = -4i32
const ERR_OTP_BAD_PARAMS: i32 = -5i32
const ERR_OTP_MISMATCH: i32 = -6i32
const ERR_OTP_REPLAY: i32 = -7i32
const ERR_CBOR_SYNTAX: i32 = -8i32
const ERR_CBOR_NONCANON: i32 = -9i32
const ERR_CBOR_DUP_KEY: i32 = -10i32
const ERR_CBOR_TRAILING: i32 = -11i32
const ERR_COSE_KEY: i32 = -12i32
const ERR_SMALL_ORDER_PK: i32 = -13i32
const ERR_AUTHDATA_LEN: i32 = -14i32
const ERR_RP_HASH: i32 = -15i32
const ERR_FLAG_UP: i32 = -16i32
const ERR_FLAG_UV: i32 = -17i32
const ERR_FLAG_BS_NO_BE: i32 = -18i32
const ERR_SIGN_COUNT_CLONE: i32 = -19i32
const ERR_JSON_SYNTAX: i32 = -20i32
const ERR_JSON_DUP_KEY: i32 = -21i32
const ERR_JSON_TRAILING: i32 = -22i32
const ERR_CLIENT_TYPE: i32 = -23i32
const ERR_CLIENT_CHALLENGE: i32 = -24i32
const ERR_CLIENT_ORIGIN: i32 = -25i32
const ERR_CLIENT_CROSS_ORIGIN: i32 = -26i32
const ERR_SIG_INVALID: i32 = -27i32
const ERR_NUL_BYTE: i32 = -28i32
const ERR_IO: i32 = -29i32
const ERR_BUF_TOO_SMALL: i32 = -30i32

const ALG_SHA1: u8 = 1u8
const ALG_SHA256: u8 = 2u8
const ALG_SHA512: u8 = 3u8

const FNV_OFFSET: u64 = 14695981039346656037u64
const FNV_PRIME: u64 = 1099511628211u64

// ============================================================================
// 2. Low-Level I/O, ANSI Color (NO_COLOR), Constant-Time & Deterministic Utils
// ============================================================================

fn err_name(code: i32) -> str {
  if code == OK { return "OK" }
  if code == ERR_INVALID_HEX { return "ERR_INVALID_HEX" }
  if code == ERR_INVALID_B32 { return "ERR_INVALID_B32" }
  if code == ERR_INVALID_B64U { return "ERR_INVALID_B64U" }
  if code == ERR_INVALID_URI { return "ERR_INVALID_URI" }
  if code == ERR_OTP_BAD_PARAMS { return "ERR_OTP_BAD_PARAMS" }
  if code == ERR_OTP_MISMATCH { return "ERR_OTP_MISMATCH" }
  if code == ERR_OTP_REPLAY { return "ERR_OTP_REPLAY" }
  if code == ERR_CBOR_SYNTAX { return "ERR_CBOR_SYNTAX" }
  if code == ERR_CBOR_NONCANON { return "ERR_CBOR_NONCANON" }
  if code == ERR_CBOR_DUP_KEY { return "ERR_CBOR_DUP_KEY" }
  if code == ERR_CBOR_TRAILING { return "ERR_CBOR_TRAILING" }
  if code == ERR_COSE_KEY { return "ERR_COSE_KEY" }
  if code == ERR_SMALL_ORDER_PK { return "ERR_SMALL_ORDER_PK" }
  if code == ERR_AUTHDATA_LEN { return "ERR_AUTHDATA_LEN" }
  if code == ERR_RP_HASH { return "ERR_RP_HASH" }
  if code == ERR_FLAG_UP { return "ERR_FLAG_UP" }
  if code == ERR_FLAG_UV { return "ERR_FLAG_UV" }
  if code == ERR_FLAG_BS_NO_BE { return "ERR_FLAG_BS_NO_BE" }
  if code == ERR_SIGN_COUNT_CLONE { return "ERR_SIGN_COUNT_CLONE" }
  if code == ERR_JSON_SYNTAX { return "ERR_JSON_SYNTAX" }
  if code == ERR_JSON_DUP_KEY { return "ERR_JSON_DUP_KEY" }
  if code == ERR_JSON_TRAILING { return "ERR_JSON_TRAILING" }
  if code == ERR_CLIENT_TYPE { return "ERR_CLIENT_TYPE" }
  if code == ERR_CLIENT_CHALLENGE { return "ERR_CLIENT_CHALLENGE" }
  if code == ERR_CLIENT_ORIGIN { return "ERR_CLIENT_ORIGIN" }
  if code == ERR_CLIENT_CROSS_ORIGIN { return "ERR_CLIENT_CROSS_ORIGIN" }
  if code == ERR_SIG_INVALID { return "ERR_SIG_INVALID" }
  if code == ERR_NUL_BYTE { return "ERR_NUL_BYTE" }
  if code == ERR_IO { return "ERR_IO" }
  "ERR_UNKNOWN"
}

fn alg_name(alg: u8) -> str {
  if alg == ALG_SHA1 { return "SHA1" }
  if alg == ALG_SHA256 { return "SHA256" }
  if alg == ALG_SHA512 { return "SHA512" }
  "UNKNOWN"
}

fn has_no_color_env() -> bool {
  region er {
    let mut v = alloc<u8>(64usize) in er
    return env_get_bytes("NO_COLOR", v) > 0i64
  }
}

fn emit_text(s: str, mode: u8) -> () {
  let n: usize = s.len()
  if n == 0usize { return }
  region r {
    let extra: usize = if mode == 2u8 { 1usize } else { 0usize }
    let mut b = alloc<u8>(n + extra) in r
    if mode == 2u8 { b[0usize] = 27u8 }
    for i in 0usize..n { b[i + extra] = str_byte(s, i) }
    if mode == 1u8 {
      let _w: i64 = write_stderr_bytes(&b[0usize..n])
      stderr_flush()
    } else {
      let _w: i64 = write_stdout_bytes(&b[0usize..(n + extra)])
    }
  }
}

fn stdout_str(s: str) -> () { emit_text(s, 0u8) }
fn stderr_str(s: str) -> () { emit_text(s, 1u8) }
fn stdout_esc(color: bool, seq: str) -> () { if color { emit_text(seq, 2u8) } }

fn stdout_slice(buf: &[u8], off: usize, len: usize) -> () {
  if len > 0usize && off <= buf.len() && len <= buf.len() - off {
    let _w: i64 = write_stdout_bytes(&buf[off..(off + len)])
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

fn stdout_i64(val: i64) -> () {
  if val < 0i64 {
    stdout_str("-")
    stdout_u64((0i64 - val) as u64)
  } else {
    stdout_u64(val as u64)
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
  if len == 0usize || len > src.len() { return }
  region r {
    let mut b = alloc<u8>(len * 2usize) in r
    for i in 0usize..len {
      let v: u8 = src[i]
      let hi: u8 = (v >> 4u8) & 15u8
      let lo: u8 = v & 15u8
      b[i * 2usize] = if hi < 10u8 { 48u8 + hi } else { 87u8 + hi }
      b[i * 2usize + 1usize] = if lo < 10u8 { 48u8 + lo } else { 87u8 + lo }
    }
    let _w: i64 = write_stdout_bytes(&b[0usize..(len * 2usize)])
  }
}

fn read_file_all(path_z: &[u8], out: &mut [u8], cap: usize) -> i64 {
  if path_z.len() == 0usize || cap > out.len() { return -1i64 }
  let mut plen: usize = 0usize
  while plen < path_z.len() && path_z[plen] != 0u8 { plen = plen + 1usize }
  if plen == 0usize { return -1i64 }
  let fd: i32 = open_ro(&path_z[0usize..plen])
  if fd < 0i32 { return -1i64 }
  let mut st_f: [u64; 8] = [0u64; 8]
  if fstat_fields(fd, &mut st_f) != 0i32 || (st_f[1usize] & 61440u64) == 16384u64 {
    let _c: i32 = close_fd(fd)
    return -2i64
  }
  let need: usize = st_f[4usize] as usize
  if need > cap { let _c: i32 = close_fd(fd); return -3i64 }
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

fn arg_eq(buf: &[u8], len: usize, lit: str) -> bool {
  if len != lit.len() || len > buf.len() { return false }
  for i in 0usize..len {
    if buf[i] != str_byte(lit, i) { return false }
  }
  true
}

fn bytes_eq_str(buf: &[u8], off: usize, len: usize, lit: str) -> bool {
  if len != lit.len() || off > buf.len() || len > buf.len() - off { return false }
  for i in 0usize..len {
    if buf[off + i] != str_byte(lit, i) { return false }
  }
  true
}

fn ascii_upper(c: u8) -> u8 {
  if c >= 97u8 && c <= 122u8 { return c - 32u8 }
  c
}

fn bytes_eq_ci_str(buf: &[u8], off: usize, len: usize, lit: str) -> bool {
  if len != lit.len() || off > buf.len() || len > buf.len() - off { return false }
  for i in 0usize..len {
    if ascii_upper(buf[off + i]) != ascii_upper(str_byte(lit, i)) { return false }
  }
  true
}

fn parse_u64_ascii(buf: &[u8], off: usize, len: usize) -> i64 {
  if len == 0usize || off > buf.len() || len > buf.len() - off { return -1i64 }
  let mut v: u64 = 0u64
  for i in 0usize..len {
    let c: u8 = buf[off + i]
    if c < 48u8 || c > 57u8 { return -1i64 }
    let d: u64 = (c - 48u8) as u64
    if v > 922337203685477580u64 || (v == 922337203685477580u64 && d > 7u64) { return -1i64 }
    v = v * 10u64 + d
  }
  v as i64
}

fn hex_nibble(c: u8) -> i32 {
  if c >= 48u8 && c <= 57u8 { return (c - 48u8) as i32 }
  if c >= 65u8 && c <= 70u8 { return (c - 55u8) as i32 }
  if c >= 97u8 && c <= 102u8 { return (c - 87u8) as i32 }
  -1i32
}

fn decode_hex_strict(src: &[u8], slen: usize, out: &mut [u8], cap: usize) -> i64 {
  if slen > src.len() || (slen & 1usize) != 0usize { return -1i64 }
  let nbytes: usize = slen >> 1usize
  if nbytes > cap || nbytes > out.len() { return -2i64 }
  for i in 0usize..nbytes {
    let hi: i32 = hex_nibble(src[i * 2usize])
    let lo: i32 = hex_nibble(src[i * 2usize + 1usize])
    if hi < 0i32 || lo < 0i32 { return -1i64 }
    out[i] = ((hi << 4i32) | lo) as u8
  }
  nbytes as i64
}

fn decode_hex_str(s: str, out: &mut [u8], off: usize) -> usize {
  let slen: usize = s.len()
  let nbytes: usize = slen >> 1usize
  for i in 0usize..nbytes {
    let hi: i32 = hex_nibble(str_byte(s, i * 2usize))
    let lo: i32 = hex_nibble(str_byte(s, i * 2usize + 1usize))
    if off + i < out.len() {
      out[off + i] = (((hi & 15i32) << 4i32) | (lo & 15i32)) as u8
    }
  }
  nbytes
}

fn copy_str(dst: &mut [u8], off: usize, s: str) -> usize {
  let n: usize = s.len()
  for i in 0usize..n {
    if off + i < dst.len() { dst[off + i] = str_byte(s, i) }
  }
  n
}

fn ct_eq(a: &[u8], b: &[u8], n: usize) -> bool {
  if a.len() < n || b.len() < n { return false }
  let mut diff: u8 = 0u8
  for i in 0usize..n {
    diff = diff | (a[i] ^ b[i])
  }
  diff == 0u8
}

fn ct_eq_off(a: &[u8], a_off: usize, b: &[u8], b_off: usize, n: usize) -> bool {
  if a_off > a.len() || n > a.len() - a_off { return false }
  if b_off > b.len() || n > b.len() - b_off { return false }
  let mut diff: u8 = 0u8
  for i in 0usize..n {
    diff = diff | (a[a_off + i] ^ b[b_off + i])
  }
  diff == 0u8
}

fn ct_is_zero(a: &[u8], n: usize) -> bool {
  if a.len() < n { return false }
  let mut acc: u8 = 0u8
  for i in 0usize..n { acc = acc | a[i] }
  acc == 0u8
}

fn has_nul_byte(buf: &[u8], len: usize) -> bool {
  let m: usize = if len < buf.len() { len } else { buf.len() }
  for i in 0usize..m {
    if buf[i] == 0u8 { return true }
  }
  false
}

fn read_u32_le(buf: &[u8], off: usize) -> u32 {
  if off + 4usize > buf.len() { return 0u32 }
  (buf[off] as u32) | ((buf[off + 1usize] as u32) << 8u32) |
  ((buf[off + 2usize] as u32) << 16u32) | ((buf[off + 3usize] as u32) << 24u32)
}

fn write_u32_le(buf: &mut [u8], off: usize, v: u32) -> () {
  if off + 4usize > buf.len() { return }
  buf[off] = (v & 255u32) as u8
  buf[off + 1usize] = ((v >> 8u32) & 255u32) as u8
  buf[off + 2usize] = ((v >> 16u32) & 255u32) as u8
  buf[off + 3usize] = ((v >> 24u32) & 255u32) as u8
}

fn read_u32_be(buf: &[u8], off: usize) -> u32 {
  if off + 4usize > buf.len() { return 0u32 }
  ((buf[off] as u32) << 24u32) | ((buf[off + 1usize] as u32) << 16u32) |
  ((buf[off + 2usize] as u32) << 8u32) | (buf[off + 3usize] as u32)
}

fn write_u32_be(buf: &mut [u8], off: usize, v: u32) -> () {
  if off + 4usize > buf.len() { return }
  buf[off] = ((v >> 24u32) & 255u32) as u8
  buf[off + 1usize] = ((v >> 16u32) & 255u32) as u8
  buf[off + 2usize] = ((v >> 8u32) & 255u32) as u8
  buf[off + 3usize] = (v & 255u32) as u8
}

fn read_u64_le(buf: &[u8], off: usize) -> u64 {
  let lo: u64 = read_u32_le(buf, off) as u64
  let hi: u64 = read_u32_le(buf, off + 4usize) as u64
  lo | (hi << 32u64)
}

fn read_u64_be(buf: &[u8], off: usize) -> u64 {
  if off + 8usize > buf.len() { return 0u64 }
  ((buf[off] as u64) << 56u64) | ((buf[off + 1usize] as u64) << 48u64) |
  ((buf[off + 2usize] as u64) << 40u64) | ((buf[off + 3usize] as u64) << 32u64) |
  ((buf[off + 4usize] as u64) << 24u64) | ((buf[off + 5usize] as u64) << 16u64) |
  ((buf[off + 6usize] as u64) << 8u64) | (buf[off + 7usize] as u64)
}

fn write_u64_be(buf: &mut [u8], off: usize, v: u64) -> () {
  if off + 8usize > buf.len() { return }
  buf[off] = ((v >> 56u64) & 255u64) as u8
  buf[off + 1usize] = ((v >> 48u64) & 255u64) as u8
  buf[off + 2usize] = ((v >> 40u64) & 255u64) as u8
  buf[off + 3usize] = ((v >> 32u64) & 255u64) as u8
  buf[off + 4usize] = ((v >> 24u64) & 255u64) as u8
  buf[off + 5usize] = ((v >> 16u64) & 255u64) as u8
  buf[off + 6usize] = ((v >> 8u64) & 255u64) as u8
  buf[off + 7usize] = (v & 255u64) as u8
}

fn rotl32(x: u32, n: u32) -> u32 { (x << n) | (x >> (32u32 - n)) }
fn rotr32(x: u32, n: u32) -> u32 { (x >> n) | (x << (32u32 - n)) }
fn rotr64(x: u64, n: u64) -> u64 { (x >> n) | (x << (64u64 - n)) }

fn fmix32(x0: u32) -> u32 {
  let mut x: u32 = x0
  x = x ^ (x >> 16u32)
  x = wrapping_mul(x, 0x85ebca6bu32)
  x = x ^ (x >> 13u32)
  x = wrapping_mul(x, 0xc2b2ae35u32)
  x ^ (x >> 16u32)
}

fn splitmix64(x0: u64) -> u64 {
  let mut z: u64 = wrapping_add(x0, 0x9e3779b97f4a7c15u64)
  z = wrapping_mul(z ^ (z >> 30u64), 0xbf58476d1ce4e5b9u64)
  z = wrapping_mul(z ^ (z >> 27u64), 0x94d049bb133111ebu64)
  z ^ (z >> 31u64)
}

fn fnv1a_bytes_seed(h_in: u64, buf: &[u8], off: usize, len: usize) -> u64 {
  let mut h: u64 = h_in
  let mut i: usize = 0usize
  while i < len && off + i < buf.len() {
    h = wrapping_mul(h ^ (buf[off + i] as u64), FNV_PRIME)
    i = i + 1usize
  }
  h
}

fn fnv1a_u64(h_in: u64, v: u64) -> u64 {
  let mut h: u64 = h_in
  for i in 0usize..8usize {
    h = wrapping_mul(h ^ ((v >> ((i * 8usize) as u64)) & 255u64), FNV_PRIME)
  }
  h
}

fn fill_det_bytes(out: &mut [u8], len: usize, tag: u32, idx: u32) -> () {
  let mut off: usize = 0usize
  let mut widx: u32 = 0u32
  while off < len {
    let w: u32 = fmix32(tag ^ wrapping_mul(idx, 0x9e3779b1u32) ^ wrapping_mul(widx, 0x7f4a7c15u32))
    let rem: usize = len - off
    if rem >= 4usize {
      write_u32_le(out, off, w)
      off = off + 4usize
    } else {
      for k in 0usize..rem {
        out[off + k] = ((w >> ((k * 8usize) as u32)) & 255u32) as u8
      }
      off = len
    }
    widx = widx + 1u32
  }
}

// ============================================================================
// 3. SHA-1, SHA-256, SHA-512 (FIPS 180-4) & HMAC (RFC 2104) - Zero Alloc Hot
// ============================================================================

// --- SHA-1 (64-byte block, 20-byte digest) ---
// sc_u32: >= 85 u32s (0..5=h, 5..85=w); blk: >= 64 u8s
fn sha1_compress_w(h: &mut [u32], w: &mut [u32]) -> () {
  if h.len() < 5usize || w.len() < 80usize { return }
  for i in 16usize..80usize {
    w[i] = rotl32(w[i - 3usize] ^ w[i - 8usize] ^ w[i - 14usize] ^ w[i - 16usize], 1u32)
  }
  let mut a: u32 = h[0]; let mut b: u32 = h[1]; let mut c: u32 = h[2]
  let mut d: u32 = h[3]; let mut e: u32 = h[4]
  for i in 0usize..80usize {
    let f: u32 = if i < 20usize { (b & c) | ((b ^ 0xffffffffu32) & d) }
                 else if i < 40usize || i >= 60usize { b ^ c ^ d }
                 else { (b & c) | (b & d) | (c & d) }
    let k: u32 = if i < 20usize { 0x5a827999u32 }
                 else if i < 40usize { 0x6ed9eba1u32 }
                 else if i < 60usize { 0x8f1bbcdcu32 }
                 else { 0xca62c1d6u32 }
    let tmp: u32 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(rotl32(a, 5u32), f), e), k), w[i])
    e = d; d = c; c = rotl32(b, 30u32); b = a; a = tmp
  }
  h[0] = wrapping_add(h[0], a); h[1] = wrapping_add(h[1], b); h[2] = wrapping_add(h[2], c); h[3] = wrapping_add(h[3], d); h[4] = wrapping_add(h[4], e)
}

fn sha1_compress(h: &mut [u32], blk: &[u8], off: usize, w: &mut [u32]) -> () {
  if h.len() < 5usize || w.len() < 80usize || off + 64usize > blk.len() { return }
  for i in 0usize..16usize { w[i] = read_u32_be(blk, off + i * 4usize) }
  sha1_compress_w(h, w)
}

fn sha1_2chunks_sc(
  p1: &[u8], l1: usize,
  p2: &[u8], l2: usize,
  out20: &mut [u8],
  sc_u32: &mut [u32],
  blk: &mut [u8]
) -> () {
  if sc_u32.len() < 85usize || blk.len() < 64usize || out20.len() < 20usize { return }
  sc_u32[0] = 0x67452301u32; sc_u32[1] = 0xefcdab89u32; sc_u32[2] = 0x98badcfeu32
  sc_u32[3] = 0x10325476u32; sc_u32[4] = 0xc3d2e1f0u32
  let mut bpos: usize = 0usize

  let mut off: usize = 0usize
  while off < l1 {
    let take: usize = if l1 - off < 64usize - bpos { l1 - off } else { 64usize - bpos }
    for i in 0usize..take { blk[bpos + i] = p1[off + i] }
    bpos = bpos + take; off = off + take
    if bpos == 64usize {
      sha1_compress(&mut sc_u32[0usize..5usize], blk, 0usize, &mut sc_u32[5usize..85usize])
      bpos = 0usize
    }
  }
  off = 0usize
  while off < l2 {
    let take: usize = if l2 - off < 64usize - bpos { l2 - off } else { 64usize - bpos }
    for i in 0usize..take { blk[bpos + i] = p2[off + i] }
    bpos = bpos + take; off = off + take
    if bpos == 64usize {
      sha1_compress(&mut sc_u32[0usize..5usize], blk, 0usize, &mut sc_u32[5usize..85usize])
      bpos = 0usize
    }
  }
  blk[bpos] = 0x80u8
  bpos = bpos + 1usize
  if bpos > 56usize {
    for i in bpos..64usize { blk[i] = 0u8 }
    sha1_compress(&mut sc_u32[0usize..5usize], blk, 0usize, &mut sc_u32[5usize..85usize])
    bpos = 0usize
  }
  for i in bpos..56usize { blk[i] = 0u8 }
  write_u64_be(blk, 56usize, ((l1 as u64) + (l2 as u64)) * 8u64)
  sha1_compress(&mut sc_u32[0usize..5usize], blk, 0usize, &mut sc_u32[5usize..85usize])
  for i in 0usize..5usize { write_u32_be(out20, i * 4usize, sc_u32[i]) }
}

// --- SHA-256 (64-byte block, 32-byte digest) ---
fn sha256_init_k(k: &mut [u32]) -> () {
  if k.len() < 64usize { return }
  k[0] = 0x428a2f98u32; k[1] = 0x71374491u32; k[2] = 0xb5c0fbcfu32; k[3] = 0xe9b5dba5u32
  k[4] = 0x3956c25bu32; k[5] = 0x59f111f1u32; k[6] = 0x923f82a4u32; k[7] = 0xab1c5ed5u32
  k[8] = 0xd807aa98u32; k[9] = 0x12835b01u32; k[10] = 0x243185beu32; k[11] = 0x550c7dc3u32
  k[12] = 0x72be5d74u32; k[13] = 0x80deb1feu32; k[14] = 0x9bdc06a7u32; k[15] = 0xc19bf174u32
  k[16] = 0xe49b69c1u32; k[17] = 0xefbe4786u32; k[18] = 0x0fc19dc6u32; k[19] = 0x240ca1ccu32
  k[20] = 0x2de92c6fu32; k[21] = 0x4a7484aau32; k[22] = 0x5cb0a9dcu32; k[23] = 0x76f988dau32
  k[24] = 0x983e5152u32; k[25] = 0xa831c66du32; k[26] = 0xb00327c8u32; k[27] = 0xbf597fc7u32
  k[28] = 0xc6e00bf3u32; k[29] = 0xd5a79147u32; k[30] = 0x06ca6351u32; k[31] = 0x14292967u32
  k[32] = 0x27b70a85u32; k[33] = 0x2e1b2138u32; k[34] = 0x4d2c6dfcu32; k[35] = 0x53380d13u32
  k[36] = 0x650a7354u32; k[37] = 0x766a0abbu32; k[38] = 0x81c2c92eu32; k[39] = 0x92722c85u32
  k[40] = 0xa2bfe8a1u32; k[41] = 0xa81a664bu32; k[42] = 0xc24b8b70u32; k[43] = 0xc76c51a3u32
  k[44] = 0xd192e819u32; k[45] = 0xd6990624u32; k[46] = 0xf40e3585u32; k[47] = 0x106aa070u32
  k[48] = 0x19a4c116u32; k[49] = 0x1e376c08u32; k[50] = 0x2748774cu32; k[51] = 0x34b0bcb5u32
  k[52] = 0x391c0cb3u32; k[53] = 0x4ed8aa4au32; k[54] = 0x5b9cca4fu32; k[55] = 0x682e6ff3u32
  k[56] = 0x748f82eeu32; k[57] = 0x78a5636fu32; k[58] = 0x84c87814u32; k[59] = 0x8cc70208u32
  k[60] = 0x90befffau32; k[61] = 0xa4506cebu32; k[62] = 0xbef9a3f7u32; k[63] = 0xc67178f2u32
}

fn sha256_compress_w(h: &mut [u32], k: &[u32], w: &mut [u32]) -> () {
  if h.len() < 8usize || k.len() < 64usize || w.len() < 64usize { return }
  for i in 16usize..64usize {
    let x0: u32 = w[i - 15usize]
    let s0: u32 = rotr32(x0, 7u32) ^ rotr32(x0, 18u32) ^ (x0 >> 3u32)
    let x1: u32 = w[i - 2usize]
    let s1: u32 = rotr32(x1, 17u32) ^ rotr32(x1, 19u32) ^ (x1 >> 10u32)
    w[i] = wrapping_add(wrapping_add(wrapping_add(w[i - 16usize], s0), w[i - 7usize]), s1)
  }
  let mut a: u32 = h[0]; let mut b: u32 = h[1]; let mut c: u32 = h[2]; let mut d: u32 = h[3]
  let mut e: u32 = h[4]; let mut f: u32 = h[5]; let mut g: u32 = h[6]; let mut hh: u32 = h[7]
  for i in 0usize..64usize {
    let big_s1: u32 = rotr32(e, 6u32) ^ rotr32(e, 11u32) ^ rotr32(e, 25u32)
    let ch: u32 = (e & f) ^ ((e ^ 0xffffffffu32) & g)
    let t1: u32 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(hh, big_s1), ch), k[i]), w[i])
    let big_s0: u32 = rotr32(a, 2u32) ^ rotr32(a, 13u32) ^ rotr32(a, 22u32)
    let maj: u32 = (a & b) ^ (a & c) ^ (b & c)
    let t2: u32 = wrapping_add(big_s0, maj)
    hh = g; g = f; f = e; e = wrapping_add(d, t1)
    d = c; c = b; b = a; a = wrapping_add(t1, t2)
  }
  h[0] = wrapping_add(h[0], a); h[1] = wrapping_add(h[1], b); h[2] = wrapping_add(h[2], c); h[3] = wrapping_add(h[3], d)
  h[4] = wrapping_add(h[4], e); h[5] = wrapping_add(h[5], f); h[6] = wrapping_add(h[6], g); h[7] = wrapping_add(h[7], hh)
}

fn sha256_compress(h: &mut [u32], blk: &[u8], off: usize, k: &[u32], w: &mut [u32]) -> () {
  if h.len() < 8usize || k.len() < 64usize || w.len() < 64usize || off + 64usize > blk.len() { return }
  for i in 0usize..16usize { w[i] = read_u32_be(blk, off + i * 4usize) }
  sha256_compress_w(h, k, w)
}

// sc_u32: >= 72 u32s (0..8=h, 8..72=w); blk: >= 64 u8s
fn sha256_2chunks_sc(
  p1: &[u8], l1: usize,
  p2: &[u8], l2: usize,
  k: &[u32],
  out32: &mut [u8],
  sc_u32: &mut [u32],
  blk: &mut [u8]
) -> () {
  if sc_u32.len() < 72usize || blk.len() < 64usize || out32.len() < 32usize { return }
  sc_u32[0] = 0x6a09e667u32; sc_u32[1] = 0xbb67ae85u32; sc_u32[2] = 0x3c6ef372u32; sc_u32[3] = 0xa54ff53au32
  sc_u32[4] = 0x510e527fu32; sc_u32[5] = 0x9b05688cu32; sc_u32[6] = 0x1f83d9abu32; sc_u32[7] = 0x5be0cd19u32
  let mut bpos: usize = 0usize

  let mut off: usize = 0usize
  while off < l1 {
    let take: usize = if l1 - off < 64usize - bpos { l1 - off } else { 64usize - bpos }
    for i in 0usize..take { blk[bpos + i] = p1[off + i] }
    bpos = bpos + take; off = off + take
    if bpos == 64usize {
      sha256_compress(&mut sc_u32[0usize..8usize], blk, 0usize, k, &mut sc_u32[8usize..72usize])
      bpos = 0usize
    }
  }
  off = 0usize
  if bpos == 0usize {
    while off + 64usize <= l2 {
      sha256_compress(&mut sc_u32[0usize..8usize], p2, off, k, &mut sc_u32[8usize..72usize])
      off = off + 64usize
    }
  }
  while off < l2 {
    let take: usize = if l2 - off < 64usize - bpos { l2 - off } else { 64usize - bpos }
    for i in 0usize..take { blk[bpos + i] = p2[off + i] }
    bpos = bpos + take; off = off + take
    if bpos == 64usize {
      sha256_compress(&mut sc_u32[0usize..8usize], blk, 0usize, k, &mut sc_u32[8usize..72usize])
      bpos = 0usize
    }
  }
  blk[bpos] = 0x80u8
  bpos = bpos + 1usize
  if bpos > 56usize {
    for i in bpos..64usize { blk[i] = 0u8 }
    sha256_compress(&mut sc_u32[0usize..8usize], blk, 0usize, k, &mut sc_u32[8usize..72usize])
    bpos = 0usize
  }
  for i in bpos..56usize { blk[i] = 0u8 }
  write_u64_be(blk, 56usize, ((l1 as u64) + (l2 as u64)) * 8u64)
  sha256_compress(&mut sc_u32[0usize..8usize], blk, 0usize, k, &mut sc_u32[8usize..72usize])
  for i in 0usize..8usize { write_u32_be(out32, i * 4usize, sc_u32[i]) }
}

fn sha256_1chunk_sc(
  p: &[u8], l: usize,
  k: &[u32],
  out32: &mut [u8],
  sc_u32: &mut [u32],
  blk: &mut [u8]
) -> () {
  let empty: [u8; 1] = [0u8]
  sha256_2chunks_sc(p, l, &empty[0usize..1usize], 0usize, k, out32, sc_u32, blk)
}

// --- SHA-512 (128-byte block, 64-byte digest) ---
fn sha512_init_k(k: &mut [u64]) -> () {
  if k.len() < 80usize { return }
  k[0] = 0x428a2f98d728ae22u64; k[1] = 0x7137449123ef65cdu64
  k[2] = 0xb5c0fbcfec4d3b2fu64; k[3] = 0xe9b5dba58189dbbcu64
  k[4] = 0x3956c25bf348b538u64; k[5] = 0x59f111f1b605d019u64
  k[6] = 0x923f82a4af194f9bu64; k[7] = 0xab1c5ed5da6d8118u64
  k[8] = 0xd807aa98a3030242u64; k[9] = 0x12835b0145706fbeu64
  k[10] = 0x243185be4ee4b28cu64; k[11] = 0x550c7dc3d5ffb4e2u64
  k[12] = 0x72be5d74f27b896fu64; k[13] = 0x80deb1fe3b1696b1u64
  k[14] = 0x9bdc06a725c71235u64; k[15] = 0xc19bf174cf692694u64
  k[16] = 0xe49b69c19ef14ad2u64; k[17] = 0xefbe4786384f25e3u64
  k[18] = 0x0fc19dc68b8cd5b5u64; k[19] = 0x240ca1cc77ac9c65u64
  k[20] = 0x2de92c6f592b0275u64; k[21] = 0x4a7484aa6ea6e483u64
  k[22] = 0x5cb0a9dcbd41fbd4u64; k[23] = 0x76f988da831153b5u64
  k[24] = 0x983e5152ee66dfabu64; k[25] = 0xa831c66d2db43210u64
  k[26] = 0xb00327c898fb213fu64; k[27] = 0xbf597fc7beef0ee4u64
  k[28] = 0xc6e00bf33da88fc2u64; k[29] = 0xd5a79147930aa725u64
  k[30] = 0x06ca6351e003826fu64; k[31] = 0x142929670a0e6e70u64
  k[32] = 0x27b70a8546d22ffcu64; k[33] = 0x2e1b21385c26c926u64
  k[34] = 0x4d2c6dfc5ac42aedu64; k[35] = 0x53380d139d95b3dfu64
  k[36] = 0x650a73548baf63deu64; k[37] = 0x766a0abb3c77b2a8u64
  k[38] = 0x81c2c92e47edaee6u64; k[39] = 0x92722c851482353bu64
  k[40] = 0xa2bfe8a14cf10364u64; k[41] = 0xa81a664bbc423001u64
  k[42] = 0xc24b8b70d0f89791u64; k[43] = 0xc76c51a30654be30u64
  k[44] = 0xd192e819d6ef5218u64; k[45] = 0xd69906245565a910u64
  k[46] = 0xf40e35855771202au64; k[47] = 0x106aa07032bbd1b8u64
  k[48] = 0x19a4c116b8d2d0c8u64; k[49] = 0x1e376c085141ab53u64
  k[50] = 0x2748774cdf8eeb99u64; k[51] = 0x34b0bcb5e19b48a8u64
  k[52] = 0x391c0cb3c5c95a63u64; k[53] = 0x4ed8aa4ae3418acbu64
  k[54] = 0x5b9cca4f7763e373u64; k[55] = 0x682e6ff3d6b2b8a3u64
  k[56] = 0x748f82ee5defb2fcu64; k[57] = 0x78a5636f43172f60u64
  k[58] = 0x84c87814a1f0ab72u64; k[59] = 0x8cc702081a6439ecu64
  k[60] = 0x90befffa23631e28u64; k[61] = 0xa4506cebde82bde9u64
  k[62] = 0xbef9a3f7b2c67915u64; k[63] = 0xc67178f2e372532bu64
  k[64] = 0xca273eceea26619cu64; k[65] = 0xd186b8c721c0c207u64
  k[66] = 0xeada7dd6cde0eb1eu64; k[67] = 0xf57d4f7fee6ed178u64
  k[68] = 0x06f067aa72176fbau64; k[69] = 0x0a637dc5a2c898a6u64
  k[70] = 0x113f9804bef90daeu64; k[71] = 0x1b710b35131c471bu64
  k[72] = 0x28db77f523047d84u64; k[73] = 0x32caab7b40c72493u64
  k[74] = 0x3c9ebe0a15c9bebcu64; k[75] = 0x431d67c49c100d4cu64
  k[76] = 0x4cc5d4becb3e42b6u64; k[77] = 0x597f299cfc657e2au64
  k[78] = 0x5fcb6fab3ad6faecu64; k[79] = 0x6c44198c4a475817u64
}

fn sha512_compress_w(h: &mut [u64], k: &[u64], w: &mut [u64]) -> () {
  if h.len() < 8usize || k.len() < 80usize || w.len() < 80usize { return }
  for i in 16usize..80usize {
    let x0: u64 = w[i - 15usize]
    let s0: u64 = rotr64(x0, 1u64) ^ rotr64(x0, 8u64) ^ (x0 >> 7u64)
    let x1: u64 = w[i - 2usize]
    let s1: u64 = rotr64(x1, 19u64) ^ rotr64(x1, 61u64) ^ (x1 >> 6u64)
    w[i] = wrapping_add(wrapping_add(wrapping_add(w[i - 16usize], s0), w[i - 7usize]), s1)
  }
  let mut a: u64 = h[0]; let mut b: u64 = h[1]; let mut c: u64 = h[2]; let mut d: u64 = h[3]
  let mut e: u64 = h[4]; let mut f: u64 = h[5]; let mut g: u64 = h[6]; let mut hh: u64 = h[7]
  for i in 0usize..80usize {
    let big_s1: u64 = rotr64(e, 14u64) ^ rotr64(e, 18u64) ^ rotr64(e, 41u64)
    let ch: u64 = (e & f) ^ ((e ^ 0xffffffffffffffffu64) & g)
    let t1: u64 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(hh, big_s1), ch), k[i]), w[i])
    let big_s0: u64 = rotr64(a, 28u64) ^ rotr64(a, 34u64) ^ rotr64(a, 39u64)
    let maj: u64 = (a & b) ^ (a & c) ^ (b & c)
    let t2: u64 = wrapping_add(big_s0, maj)
    hh = g; g = f; f = e; e = wrapping_add(d, t1)
    d = c; c = b; b = a; a = wrapping_add(t1, t2)
  }
  h[0] = wrapping_add(h[0], a); h[1] = wrapping_add(h[1], b); h[2] = wrapping_add(h[2], c); h[3] = wrapping_add(h[3], d)
  h[4] = wrapping_add(h[4], e); h[5] = wrapping_add(h[5], f); h[6] = wrapping_add(h[6], g); h[7] = wrapping_add(h[7], hh)
}

fn sha512_compress(h: &mut [u64], blk: &[u8], off: usize, k: &[u64], w: &mut [u64]) -> () {
  if h.len() < 8usize || k.len() < 80usize || w.len() < 80usize || off + 128usize > blk.len() { return }
  for i in 0usize..16usize { w[i] = read_u64_be(blk, off + i * 8usize) }
  sha512_compress_w(h, k, w)
}

// sc_u64: >= 88 u64s; blk: >= 128 u8s
fn sha512_4chunks_sc(
  p1: &[u8], l1: usize,
  p2: &[u8], l2: usize,
  p3: &[u8], l3: usize,
  p4: &[u8], l4: usize,
  k: &[u64],
  out64: &mut [u8],
  sc_u64: &mut [u64],
  blk: &mut [u8]
) -> () {
  if sc_u64.len() < 88usize || blk.len() < 128usize || out64.len() < 64usize { return }
  sc_u64[0] = 0x6a09e667f3bcc908u64; sc_u64[1] = 0xbb67ae8584caa73bu64
  sc_u64[2] = 0x3c6ef372fe94f82bu64; sc_u64[3] = 0xa54ff53a5f1d36f1u64
  sc_u64[4] = 0x510e527fade682d1u64; sc_u64[5] = 0x9b05688c2b3e6c1fu64
  sc_u64[6] = 0x1f83d9abfb41bd6bu64; sc_u64[7] = 0x5be0cd19137e2179u64
  let mut bpos: usize = 0usize
  for ci in 0usize..4usize {
    let cl: usize = if ci == 0usize { l1 } else if ci == 1usize { l2 } else if ci == 2usize { l3 } else { l4 }
    let mut off: usize = 0usize
    while off < cl {
      let take: usize = if cl - off < 128usize - bpos { cl - off } else { 128usize - bpos }
      if ci == 0usize { for i in 0usize..take { blk[bpos + i] = p1[off + i] } }
      else if ci == 1usize { for i in 0usize..take { blk[bpos + i] = p2[off + i] } }
      else if ci == 2usize { for i in 0usize..take { blk[bpos + i] = p3[off + i] } }
      else { for i in 0usize..take { blk[bpos + i] = p4[off + i] } }
      bpos = bpos + take; off = off + take
      if bpos == 128usize { sha512_compress(&mut sc_u64[0usize..8usize], blk, 0usize, k, &mut sc_u64[8usize..88usize]); bpos = 0usize }
    }
  }
  blk[bpos] = 0x80u8
  bpos = bpos + 1usize
  if bpos > 112usize {
    for i in bpos..128usize { blk[i] = 0u8 }
    sha512_compress(&mut sc_u64[0usize..8usize], blk, 0usize, k, &mut sc_u64[8usize..88usize])
    bpos = 0usize
  }
  for i in bpos..120usize { blk[i] = 0u8 }
  let total: u64 = (l1 as u64) + (l2 as u64) + (l3 as u64) + (l4 as u64)
  write_u64_be(blk, 120usize, total * 8u64)
  sha512_compress(&mut sc_u64[0usize..8usize], blk, 0usize, k, &mut sc_u64[8usize..88usize])
  for i in 0usize..8usize { write_u64_be(out64, i * 8usize, sc_u64[i]) }
}

// --- HMAC (SHA-1, SHA-256, SHA-512) ---
// hm_u8: >= 448 u8s (0..128=kpad, 128..256=opad, 256..320=inner_dig, 320..448=sha_blk)
// sc_u32: >= 85 u32s; sc_u64: >= 88 u64s
fn hmac_compute_sc(
  alg: u8,
  key: &[u8], key_len: usize,
  msg: &[u8], msg_len: usize,
  k256: &[u32],
  k512: &[u64],
  out: &mut [u8],
  sc_u32: &mut [u32],
  sc_u64: &mut [u64],
  hm_u8: &mut [u8]
) -> usize {
  if hm_u8.len() < 448usize || out.len() < 64usize || key_len > key.len() || msg_len > msg.len() { return 0usize }
  let bsz: usize = if alg == ALG_SHA512 { 128usize } else { 64usize }
  let dsz: usize = if alg == ALG_SHA1 { 20usize } else if alg == ALG_SHA256 { 32usize } else { 64usize }

  for i in 0usize..64usize { hm_u8[i] = 0u8 }
  if alg == ALG_SHA512 {
    for i in 64usize..128usize { hm_u8[i] = 0u8 }
  }
  if key_len > bsz {
    if alg == ALG_SHA1 {
      sha1_2chunks_sc(key, key_len, msg, 0usize, &mut hm_u8[0usize..20usize], sc_u32, &mut hm_u8[320usize..384usize])
    } else if alg == ALG_SHA256 {
      sha256_2chunks_sc(key, key_len, msg, 0usize, k256, &mut hm_u8[0usize..32usize], sc_u32, &mut hm_u8[320usize..384usize])
    } else {
      sha512_4chunks_sc(key, key_len, msg, 0usize, msg, 0usize, msg, 0usize, k512, &mut hm_u8[0usize..64usize], sc_u64, &mut hm_u8[320usize..448usize])
    }
  } else {
    assert(key_len <= 128usize)
    let kl_lim: usize = key_len
    for i in 0usize..kl_lim { hm_u8[i] = key[i] }
  }

  for i in 0usize..64usize {
    let kb: u8 = hm_u8[i]
    hm_u8[128usize + i] = kb ^ 0x5cu8
    hm_u8[i] = kb ^ 0x36u8
  }
  if alg == ALG_SHA512 {
    for i in 64usize..128usize {
      let kb: u8 = hm_u8[i]
      hm_u8[128usize + i] = kb ^ 0x5cu8
      hm_u8[i] = kb ^ 0x36u8
    }
  }

  if alg == ALG_SHA1 {
    sha1_2chunks_sc(&hm_u8[0usize..64usize], 64usize, msg, msg_len, &mut hm_u8[256usize..276usize], sc_u32, &mut hm_u8[320usize..384usize])
    sha1_2chunks_sc(&hm_u8[128usize..192usize], 64usize, &hm_u8[256usize..276usize], 20usize, out, sc_u32, &mut hm_u8[320usize..384usize])
  } else if alg == ALG_SHA256 {
    sha256_2chunks_sc(&hm_u8[0usize..64usize], 64usize, msg, msg_len, k256, &mut hm_u8[256usize..288usize], sc_u32, &mut hm_u8[320usize..384usize])
    sha256_2chunks_sc(&hm_u8[128usize..192usize], 64usize, &hm_u8[256usize..288usize], 32usize, k256, out, sc_u32, &mut hm_u8[320usize..384usize])
  } else {
    sha512_4chunks_sc(&hm_u8[0usize..128usize], 128usize, msg, msg_len, msg, 0usize, msg, 0usize, k512, &mut hm_u8[256usize..320usize], sc_u64, &mut hm_u8[320usize..448usize])
    sha512_4chunks_sc(&hm_u8[128usize..256usize], 128usize, &hm_u8[256usize..320usize], 64usize, msg, 0usize, msg, 0usize, k512, out, sc_u64, &mut hm_u8[320usize..448usize])
  }
  dsz
}

// ============================================================================
// 4. Strict RFC 4648 Base32 & Base64URL Codecs (Fail-Closed)
// ============================================================================

fn b32_val(c: u8) -> i32 {
  if c >= 65u8 && c <= 90u8 { return (c - 65u8) as i32 }
  if c >= 97u8 && c <= 122u8 { return (c - 97u8) as i32 }
  if c >= 50u8 && c <= 55u8 { return (c - 50u8 + 26u8) as i32 }
  -1i32
}

fn base32_decode_strict(src: &[u8], off: usize, slen: usize, out: &mut [u8], cap: usize) -> i64 {
  if off > src.len() || slen > src.len() - off || cap > out.len() { return -1i64 }
  if slen == 0usize { return -1i64 }

  // Strip optional trailing '=' padding strictly
  let mut pad: usize = 0usize
  while pad < slen && src[off + slen - 1usize - pad] == 61u8 {
    pad = pad + 1usize
  }
  let data_len: usize = slen - pad
  if data_len == 0usize { return -1i64 }
  if pad > 0usize {
    if (slen & 7usize) != 0usize { return -1i64 }
    if pad != 1usize && pad != 3usize && pad != 4usize && pad != 6usize { return -1i64 }
  }
  let rem: usize = data_len & 7usize
  if rem == 1usize || rem == 3usize || rem == 6usize { return -1i64 }

  let mut acc: u64 = 0u64
  let mut bits: u32 = 0u32
  let mut w: usize = 0usize
  for i in 0usize..data_len {
    let v: i32 = b32_val(src[off + i])
    if v < 0i32 { return -1i64 }
    acc = (acc << 5u64) | (v as u64)
    bits = bits + 5u32
    if bits >= 8u32 {
      bits = bits - 8u32
      if w >= cap { return -2i64 }
      out[w] = ((acc >> (bits as u64)) & 255u64) as u8
      w = w + 1usize
    }
  }
  if bits > 0u32 {
    let mask: u64 = (1u64 << (bits as u64)) - 1u64
    if (acc & mask) != 0u64 { return -1i64 }
  }
  w as i64
}

fn base32_encode(src: &[u8], slen: usize, out: &mut [u8], cap: usize) -> i64 {
  if slen > src.len() || cap > out.len() { return -1i64 }
  let alph: str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
  let mut acc: u64 = 0u64
  let mut bits: u32 = 0u32
  let mut w: usize = 0usize
  for i in 0usize..slen {
    acc = (acc << 8u64) | (src[i] as u64)
    bits = bits + 8u32
    while bits >= 5u32 {
      bits = bits - 5u32
      let idx: usize = ((acc >> (bits as u64)) & 31u64) as usize
      if w >= cap { return -2i64 }
      out[w] = str_byte(alph, idx)
      w = w + 1usize
    }
  }
  if bits > 0u32 {
    let idx: usize = ((acc << ((5u32 - bits) as u64)) & 31u64) as usize
    if w >= cap { return -2i64 }
    out[w] = str_byte(alph, idx)
    w = w + 1usize
  }
  w as i64
}

fn b64u_val(c: u8) -> i32 {
  if c >= 65u8 && c <= 90u8 { return (c - 65u8) as i32 }
  if c >= 97u8 && c <= 122u8 { return (c - 97u8 + 26u8) as i32 }
  if c >= 48u8 && c <= 57u8 { return (c - 48u8 + 52u8) as i32 }
  if c == 45u8 { return 62i32 }
  if c == 95u8 { return 63i32 }
  -1i32
}

// Strict unpadded RFC 4648 Section 5 Base64URL decoder (rejects '=', '+', '/', non-zero pad bits)
fn base64url_decode_strict(src: &[u8], off: usize, slen: usize, out: &mut [u8], cap: usize) -> i64 {
  if off > src.len() || slen > src.len() - off || cap > out.len() { return -1i64 }
  let rem: usize = slen & 3usize
  if rem == 1usize { return -1i64 }
  let out_len: usize = (slen / 4usize) * 3usize + (if rem == 2usize { 1usize } else if rem == 3usize { 2usize } else { 0usize })
  if out_len > cap { return -2i64 }

  let mut i: usize = 0usize
  let mut w: usize = 0usize
  while i + 4usize <= slen {
    let v0: i32 = b64u_val(src[off + i])
    let v1: i32 = b64u_val(src[off + i + 1usize])
    let v2: i32 = b64u_val(src[off + i + 2usize])
    let v3: i32 = b64u_val(src[off + i + 3usize])
    if v0 < 0i32 || v1 < 0i32 || v2 < 0i32 || v3 < 0i32 { return -1i64 }
    let t: u32 = ((v0 as u32) << 18u32) | ((v1 as u32) << 12u32) | ((v2 as u32) << 6u32) | (v3 as u32)
    out[w] = ((t >> 16u32) & 255u32) as u8
    out[w + 1usize] = ((t >> 8u32) & 255u32) as u8
    out[w + 2usize] = (t & 255u32) as u8
    w = w + 3usize
    i = i + 4usize
  }
  if rem == 2usize {
    let v0: i32 = b64u_val(src[off + i])
    let v1: i32 = b64u_val(src[off + i + 1usize])
    if v0 < 0i32 || v1 < 0i32 { return -1i64 }
    if (v1 & 15i32) != 0i32 { return -1i64 }
    out[w] = (((v0 as u32) << 2u32) | ((v1 as u32) >> 4u32)) as u8
    w = w + 1usize
  } else if rem == 3usize {
    let v0: i32 = b64u_val(src[off + i])
    let v1: i32 = b64u_val(src[off + i + 1usize])
    let v2: i32 = b64u_val(src[off + i + 2usize])
    if v0 < 0i32 || v1 < 0i32 || v2 < 0i32 { return -1i64 }
    if (v2 & 3i32) != 0i32 { return -1i64 }
    let t: u32 = ((v0 as u32) << 12u32) | ((v1 as u32) << 6u32) | (v2 as u32)
    out[w] = ((t >> 10u32) & 255u32) as u8
    out[w + 1usize] = ((t >> 2u32) & 255u32) as u8
    w = w + 2usize
  }
  w as i64
}

fn base64url_encode(src: &[u8], slen: usize, out: &mut [u8], cap: usize) -> i64 {
  if slen > src.len() || cap > out.len() { return -1i64 }
  let alph: str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
  let mut i: usize = 0usize
  let mut w: usize = 0usize
  while i + 3usize <= slen {
    let t: u32 = ((src[i] as u32) << 16u32) | ((src[i + 1usize] as u32) << 8u32) | (src[i + 2usize] as u32)
    if w + 4usize > cap { return -2i64 }
    out[w] = str_byte(alph, ((t >> 18u32) & 63u32) as usize)
    out[w + 1usize] = str_byte(alph, ((t >> 12u32) & 63u32) as usize)
    out[w + 2usize] = str_byte(alph, ((t >> 6u32) & 63u32) as usize)
    out[w + 3usize] = str_byte(alph, (t & 63u32) as usize)
    w = w + 4usize
    i = i + 3usize
  }
  let rem: usize = slen - i
  if rem == 1usize {
    let t: u32 = src[i] as u32
    if w + 2usize > cap { return -2i64 }
    out[w] = str_byte(alph, ((t >> 2u32) & 63u32) as usize)
    out[w + 1usize] = str_byte(alph, ((t << 4u32) & 63u32) as usize)
    w = w + 2usize
  } else if rem == 2usize {
    let t: u32 = ((src[i] as u32) << 8u32) | (src[i + 1usize] as u32)
    if w + 3usize > cap { return -2i64 }
    out[w] = str_byte(alph, ((t >> 10u32) & 63u32) as usize)
    out[w + 1usize] = str_byte(alph, ((t >> 4u32) & 63u32) as usize)
    out[w + 2usize] = str_byte(alph, ((t << 2u32) & 63u32) as usize)
    w = w + 3usize
  }
  w as i64
}

// ============================================================================
// 5. RFC 4226 HOTP, RFC 6238 TOTP & Strict otpauth:// URI Parser
// ============================================================================

fn otp_pow10(digits: usize) -> u32 {
  if digits == 6usize { return 1000000u32 }
  if digits == 7usize { return 10000000u32 }
  if digits == 8usize { return 100000000u32 }
  0u32
}

// Zero-alloc HOTP generator:
// hm_u8: >= 528 u8s (0..448=hmac, 448..456=ctr8, 456..520=dig64, 520..528=code8)
fn hotp_code_sc(
  secret: &[u8], secret_len: usize,
  counter: u64,
  digits: usize,
  alg: u8,
  k256: &[u32],
  k512: &[u64],
  code_out: &mut [u8],
  sc_u32: &mut [u32],
  sc_u64: &mut [u64],
  hm_u8: &mut [u8]
) -> i32 {
  if secret_len == 0usize || digits < 6usize || digits > 8usize || code_out.len() < digits {
    return ERR_OTP_BAD_PARAMS
  }
  if alg != ALG_SHA1 && alg != ALG_SHA256 && alg != ALG_SHA512 { return ERR_OTP_BAD_PARAMS }
  if hm_u8.len() < 528usize { return ERR_OTP_BAD_PARAMS }

  write_u64_be(&mut hm_u8[448usize..456usize], 0usize, counter)
  let dlen: usize = hmac_compute_sc(
    alg, secret, secret_len,
    &hm_u8[448usize..456usize], 8usize,
    k256, k512,
    &mut hm_u8[456usize..520usize],
    sc_u32, sc_u64, &mut hm_u8[0usize..448usize]
  )
  if dlen < 20usize { return ERR_OTP_BAD_PARAMS }
  let off: usize = (hm_u8[456usize + dlen - 1usize] & 15u8) as usize
  let b0: u32 = (hm_u8[456usize + off] & 127u8) as u32
  let b1: u32 = hm_u8[456usize + off + 1usize] as u32
  let b2: u32 = hm_u8[456usize + off + 2usize] as u32
  let b3: u32 = hm_u8[456usize + off + 3usize] as u32
  let bin_code: u32 = (b0 << 24u32) | (b1 << 16u32) | (b2 << 8u32) | b3
  let modv: u32 = otp_pow10(digits)
  if modv == 0u32 { return ERR_OTP_BAD_PARAMS }
  let mut val: u32 = bin_code % modv
  let mut idx: usize = digits
  while idx > 0usize {
    idx = idx - 1usize
    code_out[idx] = (48u32 + (val % 10u32)) as u8
    val = val / 10u32
  }
  OK
}

// Constant-time TOTP verification across +/-window steps + anti-replay reject
// Precomputes RFC 2104 HMAC ipad/opad chaining state ONCE per call and uses
// direct word-scheduled HOTP final blocks (zero per-step key copy or padding).
// matched_out[0] = matched_step, matched_out[1] = signed_drift as u64
fn totp_verify_sc(
  secret: &[u8], secret_len: usize,
  unix_time: u64,
  period: u64,
  digits: usize,
  alg: u8,
  window: u64,
  has_last_step: bool,
  last_step: u64,
  cand_code: &[u8], cand_len: usize,
  k256: &[u32],
  k512: &[u64],
  matched_out: &mut [u64],
  sc_u32: &mut [u32],
  sc_u64: &mut [u64],
  hm_u8: &mut [u8]
) -> i32 {
  if secret_len == 0usize || period == 0u64 || period > 3600u64 || digits < 6usize || digits > 8usize || window > 10u64 {
    return ERR_OTP_BAD_PARAMS
  }
  if alg != ALG_SHA1 && alg != ALG_SHA256 && alg != ALG_SHA512 { return ERR_OTP_BAD_PARAMS }
  if cand_len != digits || cand_len > cand_code.len() { return ERR_OTP_MISMATCH }
  let mut cand_val: u32 = 0u32
  for i in 0usize..cand_len {
    let ch: u8 = cand_code[i]
    if ch < 48u8 || ch > 57u8 { return ERR_OTP_MISMATCH }
    cand_val = cand_val * 10u32 + ((ch - 48u8) as u32)
  }
  if hm_u8.len() < 544usize || matched_out.len() < 2usize || sc_u32.len() < 112usize || sc_u64.len() < 112usize {
    return ERR_OTP_BAD_PARAMS
  }
  let modv: u32 = otp_pow10(digits)
  if modv == 0u32 { return ERR_OTP_BAD_PARAMS }

  let cur_step: u64 = unix_time / period
  let min_step: u64 = if cur_step >= window { cur_step - window } else { 0u64 }
  let max_step: u64 = cur_step + window

  let bsz: usize = if alg == ALG_SHA512 { 128usize } else { 64usize }
  for i in 0usize..64usize { hm_u8[i] = 0u8 }
  if alg == ALG_SHA512 {
    for i in 64usize..128usize { hm_u8[i] = 0u8 }
  }
  if secret_len > bsz {
    if alg == ALG_SHA1 {
      sha1_2chunks_sc(secret, secret_len, secret, 0usize, &mut hm_u8[0usize..20usize], sc_u32, &mut hm_u8[320usize..384usize])
    } else if alg == ALG_SHA256 {
      sha256_2chunks_sc(secret, secret_len, secret, 0usize, k256, &mut hm_u8[0usize..32usize], sc_u32, &mut hm_u8[320usize..384usize])
    } else {
      sha512_4chunks_sc(secret, secret_len, secret, 0usize, secret, 0usize, secret, 0usize, k512, &mut hm_u8[0usize..64usize], sc_u64, &mut hm_u8[320usize..448usize])
    }
  } else {
    let sl_lim: usize = if secret_len <= secret.len() { secret_len } else { return ERR_OTP_BAD_PARAMS }
    for i in 0usize..sl_lim { hm_u8[i] = secret[i] }
  }
  for i in 0usize..64usize {
    let kb: u8 = hm_u8[i]
    hm_u8[128usize + i] = kb ^ 0x5cu8
    hm_u8[i] = kb ^ 0x36u8
  }
  if alg == ALG_SHA512 {
    for i in 64usize..128usize {
      let kb: u8 = hm_u8[i]
      hm_u8[128usize + i] = kb ^ 0x5cu8
      hm_u8[i] = kb ^ 0x36u8
    }
  }

  // Precompute ipad and opad chaining states once for all steps in window
  if alg == ALG_SHA1 {
    sc_u32[85] = 0x67452301u32; sc_u32[86] = 0xefcdab89u32; sc_u32[87] = 0x98badcfeu32
    sc_u32[88] = 0x10325476u32; sc_u32[89] = 0xc3d2e1f0u32
    sha1_compress(&mut sc_u32[85usize..90usize], hm_u8, 0usize, &mut sc_u32[5usize..85usize])
    sc_u32[93] = 0x67452301u32; sc_u32[94] = 0xefcdab89u32; sc_u32[95] = 0x98badcfeu32
    sc_u32[96] = 0x10325476u32; sc_u32[97] = 0xc3d2e1f0u32
    sha1_compress(&mut sc_u32[93usize..98usize], hm_u8, 128usize, &mut sc_u32[5usize..85usize])
  } else if alg == ALG_SHA256 {
    sc_u32[85] = 0x6a09e667u32; sc_u32[86] = 0xbb67ae85u32; sc_u32[87] = 0x3c6ef372u32; sc_u32[88] = 0xa54ff53au32
    sc_u32[89] = 0x510e527fu32; sc_u32[90] = 0x9b05688cu32; sc_u32[91] = 0x1f83d9abu32; sc_u32[92] = 0x5be0cd19u32
    sha256_compress(&mut sc_u32[85usize..93usize], hm_u8, 0usize, k256, &mut sc_u32[8usize..72usize])
    sc_u32[93] = 0x6a09e667u32; sc_u32[94] = 0xbb67ae85u32; sc_u32[95] = 0x3c6ef372u32; sc_u32[96] = 0xa54ff53au32
    sc_u32[97] = 0x510e527fu32; sc_u32[98] = 0x9b05688cu32; sc_u32[99] = 0x1f83d9abu32; sc_u32[100] = 0x5be0cd19u32
    sha256_compress(&mut sc_u32[93usize..101usize], hm_u8, 128usize, k256, &mut sc_u32[8usize..72usize])
  } else {
    sc_u64[88] = 0x6a09e667f3bcc908u64; sc_u64[89] = 0xbb67ae8584caa73bu64
    sc_u64[90] = 0x3c6ef372fe94f82bu64; sc_u64[91] = 0xa54ff53a5f1d36f1u64
    sc_u64[92] = 0x510e527fade682d1u64; sc_u64[93] = 0x9b05688c2b3e6c1fu64
    sc_u64[94] = 0x1f83d9abfb41bd6bu64; sc_u64[95] = 0x5be0cd19137e2179u64
    sha512_compress(&mut sc_u64[88usize..96usize], hm_u8, 0usize, k512, &mut sc_u64[8usize..88usize])
    sc_u64[96] = 0x6a09e667f3bcc908u64; sc_u64[97] = 0xbb67ae8584caa73bu64
    sc_u64[98] = 0x3c6ef372fe94f82bu64; sc_u64[99] = 0xa54ff53a5f1d36f1u64
    sc_u64[100] = 0x510e527fade682d1u64; sc_u64[101] = 0x9b05688c2b3e6c1fu64
    sc_u64[102] = 0x1f83d9abfb41bd6bu64; sc_u64[103] = 0x5be0cd19137e2179u64
    sha512_compress(&mut sc_u64[96usize..104usize], hm_u8, 128usize, k512, &mut sc_u64[8usize..88usize])
  }

  // Scan ALL steps in window without early exit (constant-time across window)
  let mut found: u64 = 0u64
  let mut best_step: u64 = 0u64
  let mut step: u64 = min_step
  while step <= max_step {
    let mut bin_code: u32 = 0u32
    if alg == ALG_SHA1 {
      for i in 0usize..5usize { sc_u32[i] = sc_u32[85usize + i] }
      sc_u32[5] = (step >> 32u64) as u32
      sc_u32[6] = (step & 0xffffffffu64) as u32
      sc_u32[7] = 0x80000000u32
      for i in 8usize..20usize { sc_u32[i] = 0u32 }
      sc_u32[20] = 576u32
      sha1_compress_w(&mut sc_u32[0usize..5usize], &mut sc_u32[5usize..85usize])
      for i in 0usize..5usize {
        sc_u32[5usize + i] = sc_u32[i]
        sc_u32[i] = sc_u32[93usize + i]
      }
      sc_u32[10] = 0x80000000u32
      for i in 11usize..20usize { sc_u32[i] = 0u32 }
      sc_u32[20] = 672u32
      sha1_compress_w(&mut sc_u32[0usize..5usize], &mut sc_u32[5usize..85usize])
      let off: usize = (sc_u32[4] & 15u32) as usize
      let wi: usize = off >> 2usize
      let bs: u32 = ((off & 3usize) as u32) * 8u32
      let w0: u32 = sc_u32[wi]
      let w1: u32 = if wi < 4usize { sc_u32[wi + 1usize] } else { 0u32 }
      let raw: u32 = if bs == 0u32 { w0 } else { (w0 << bs) | (w1 >> (32u32 - bs)) }
      bin_code = raw & 0x7fffffffu32
    } else if alg == ALG_SHA256 {
      for i in 0usize..8usize { sc_u32[i] = sc_u32[85usize + i] }
      sc_u32[8] = (step >> 32u64) as u32
      sc_u32[9] = (step & 0xffffffffu64) as u32
      sc_u32[10] = 0x80000000u32
      for i in 11usize..23usize { sc_u32[i] = 0u32 }
      sc_u32[23] = 576u32
      sha256_compress_w(&mut sc_u32[0usize..8usize], k256, &mut sc_u32[8usize..72usize])
      for i in 0usize..8usize {
        sc_u32[8usize + i] = sc_u32[i]
        sc_u32[i] = sc_u32[93usize + i]
      }
      sc_u32[16] = 0x80000000u32
      for i in 17usize..23usize { sc_u32[i] = 0u32 }
      sc_u32[23] = 768u32
      sha256_compress_w(&mut sc_u32[0usize..8usize], k256, &mut sc_u32[8usize..72usize])
      let off: usize = (sc_u32[7] & 15u32) as usize
      let wi: usize = off >> 2usize
      let bs: u32 = ((off & 3usize) as u32) * 8u32
      let w0: u32 = sc_u32[wi]
      let w1: u32 = sc_u32[wi + 1usize]
      let raw: u32 = if bs == 0u32 { w0 } else { (w0 << bs) | (w1 >> (32u32 - bs)) }
      bin_code = raw & 0x7fffffffu32
    } else {
      for i in 0usize..8usize { sc_u64[i] = sc_u64[88usize + i] }
      sc_u64[8] = step
      sc_u64[9] = 0x8000000000000000u64
      for i in 10usize..23usize { sc_u64[i] = 0u64 }
      sc_u64[23] = 1088u64
      sha512_compress_w(&mut sc_u64[0usize..8usize], k512, &mut sc_u64[8usize..88usize])
      for i in 0usize..8usize {
        sc_u64[8usize + i] = sc_u64[i]
        sc_u64[i] = sc_u64[96usize + i]
      }
      sc_u64[16] = 0x8000000000000000u64
      for i in 17usize..23usize { sc_u64[i] = 0u64 }
      sc_u64[23] = 1536u64
      sha512_compress_w(&mut sc_u64[0usize..8usize], k512, &mut sc_u64[8usize..88usize])
      let off: usize = (sc_u64[7] & 15u64) as usize
      let wi: usize = off >> 3usize
      let bs: u64 = ((off & 7usize) as u64) * 8u64
      let w0: u64 = sc_u64[wi]
      let w1: u64 = sc_u64[wi + 1usize]
      let raw64: u64 = if bs == 0u64 { w0 >> 32u64 } else { ((w0 << bs) | (w1 >> (64u64 - bs))) >> 32u64 }
      bin_code = (raw64 as u32) & 0x7fffffffu32
    }
    let gen_val: u32 = bin_code % modv
    let diff: u32 = gen_val ^ cand_val
    let is_match: u64 = if diff == 0u32 { 1u64 } else { 0u64 }
    let take_mask: u64 = wrapping_sub(0u64, is_match & (1u64 - found))
    best_step = (best_step & (take_mask ^ 0xffffffffffffffffu64)) | (step & take_mask)
    found = found | is_match
    step = step + 1u64
  }

  if found == 0u64 { return ERR_OTP_MISMATCH }
  if has_last_step && best_step <= last_step { return ERR_OTP_REPLAY }
  matched_out[0usize] = best_step
  matched_out[1usize] = wrapping_sub(best_step, cur_step)
  OK
}

fn pct_decode_strict(src: &[u8], off: usize, slen: usize, out: &mut [u8], cap: usize) -> i64 {
  if off > src.len() || slen > src.len() - off || cap > out.len() { return -1i64 }
  let mut i: usize = 0usize
  let mut w: usize = 0usize
  while i < slen {
    let c: u8 = src[off + i]
    if c == 0u8 || c < 32u8 || c == 127u8 { return -1i64 }
    if c == 37u8 {
      if i + 2usize >= slen { return -1i64 }
      let hi: i32 = hex_nibble(src[off + i + 1usize])
      let lo: i32 = hex_nibble(src[off + i + 2usize])
      if hi < 0i32 || lo < 0i32 { return -1i64 }
      let b: u8 = ((hi << 4i32) | lo) as u8
      if b == 0u8 || b < 32u8 || b == 127u8 { return -1i64 }
      if w >= cap { return -2i64 }
      out[w] = b
      w = w + 1usize
      i = i + 3usize
    } else {
      if w >= cap { return -2i64 }
      out[w] = c
      w = w + 1usize
      i = i + 1usize
    }
  }
  w as i64
}

// Strict otpauth:// URI parser
// meta_u64: [0]=is_totp(1)/hotp(0), [1]=alg, [2]=digits, [3]=period, [4]=counter,
//           [5]=secret_len, [6]=label_len, [7]=issuer_len
fn parse_otpauth_uri(
  uri: &[u8], ulen: usize,
  secret_out: &mut [u8],
  label_out: &mut [u8],
  issuer_out: &mut [u8],
  meta_u64: &mut [u64]
) -> i32 {
  if ulen > uri.len() || ulen < 16usize || meta_u64.len() < 8usize { return ERR_INVALID_URI }
  if has_nul_byte(uri, ulen) { return ERR_NUL_BYTE }
  if !bytes_eq_str(uri, 0usize, 10usize, "otpauth://") { return ERR_INVALID_URI }

  let mut pos: usize = 10usize
  let mut is_totp: u64 = 0u64
  if pos + 5usize <= ulen && bytes_eq_str(uri, pos, 5usize, "totp/") {
    is_totp = 1u64; pos = pos + 5usize
  } else if pos + 5usize <= ulen && bytes_eq_str(uri, pos, 5usize, "hotp/") {
    is_totp = 0u64; pos = pos + 5usize
  } else {
    return ERR_INVALID_URI
  }

  let mut qpos: usize = pos
  while qpos < ulen && uri[qpos] != 63u8 { qpos = qpos + 1usize }
  if qpos == pos || qpos >= ulen { return ERR_INVALID_URI }

  let ldec: i64 = pct_decode_strict(uri, pos, qpos - pos, label_out, label_out.len())
  if ldec <= 0i64 { return ERR_INVALID_URI }

  let mut alg: u8 = ALG_SHA1
  let mut digits: u64 = 6u64
  let mut period: u64 = 30u64
  let mut counter: u64 = 0u64
  let mut secret_len: usize = 0usize
  let mut issuer_len: usize = 0usize
  let mut seen_mask: u32 = 0u32

  region pr {
    let mut val_buf = alloc<u8>(1024usize) in pr
    let mut p: usize = qpos + 1usize
    if p >= ulen { return ERR_INVALID_URI }
    while p < ulen {
      let kstart: usize = p
      while p < ulen && uri[p] != 61u8 && uri[p] != 38u8 { p = p + 1usize }
      if p >= ulen || uri[p] != 61u8 || p == kstart { return ERR_INVALID_URI }
      let klen: usize = p - kstart
      p = p + 1usize
      let vstart: usize = p
      while p < ulen && uri[p] != 38u8 { p = p + 1usize }
      let vlen: usize = p - vstart
      if vlen == 0usize { return ERR_INVALID_URI }
      let vdec_i: i64 = pct_decode_strict(uri, vstart, vlen, val_buf, 1024usize)
      if vdec_i <= 0i64 { return ERR_INVALID_URI }
      let vdec: usize = vdec_i as usize

      if bytes_eq_str(uri, kstart, klen, "secret") {
        if (seen_mask & 1u32) != 0u32 { return ERR_INVALID_URI }
        seen_mask = seen_mask | 1u32
        let sdec: i64 = base32_decode_strict(val_buf, 0usize, vdec, secret_out, secret_out.len())
        if sdec <= 0i64 { return ERR_INVALID_B32 }
        secret_len = sdec as usize
      } else if bytes_eq_str(uri, kstart, klen, "algorithm") {
        if (seen_mask & 2u32) != 0u32 { return ERR_INVALID_URI }
        seen_mask = seen_mask | 2u32
        if bytes_eq_ci_str(val_buf, 0usize, vdec, "SHA1") { alg = ALG_SHA1 }
        else if bytes_eq_ci_str(val_buf, 0usize, vdec, "SHA256") { alg = ALG_SHA256 }
        else if bytes_eq_ci_str(val_buf, 0usize, vdec, "SHA512") { alg = ALG_SHA512 }
        else { return ERR_OTP_BAD_PARAMS }
      } else if bytes_eq_str(uri, kstart, klen, "digits") {
        if (seen_mask & 4u32) != 0u32 { return ERR_INVALID_URI }
        seen_mask = seen_mask | 4u32
        let dv: i64 = parse_u64_ascii(val_buf, 0usize, vdec)
        if dv < 6i64 || dv > 8i64 { return ERR_OTP_BAD_PARAMS }
        digits = dv as u64
      } else if bytes_eq_str(uri, kstart, klen, "period") {
        if (seen_mask & 8u32) != 0u32 { return ERR_INVALID_URI }
        seen_mask = seen_mask | 8u32
        let pv: i64 = parse_u64_ascii(val_buf, 0usize, vdec)
        if pv <= 0i64 || pv > 3600i64 { return ERR_OTP_BAD_PARAMS }
        period = pv as u64
      } else if bytes_eq_str(uri, kstart, klen, "counter") {
        if (seen_mask & 16u32) != 0u32 { return ERR_INVALID_URI }
        seen_mask = seen_mask | 16u32
        let cv: i64 = parse_u64_ascii(val_buf, 0usize, vdec)
        if cv < 0i64 { return ERR_OTP_BAD_PARAMS }
        counter = cv as u64
      } else if bytes_eq_str(uri, kstart, klen, "issuer") {
        if (seen_mask & 32u32) != 0u32 { return ERR_INVALID_URI }
        seen_mask = seen_mask | 32u32
        if vdec > issuer_out.len() { return ERR_INVALID_URI }
        for k in 0usize..vdec { issuer_out[k] = val_buf[k] }
        issuer_len = vdec
      } else {
        return ERR_INVALID_URI
      }

      if p < ulen {
        if uri[p] != 38u8 { return ERR_INVALID_URI }
        p = p + 1usize
        if p == ulen { return ERR_INVALID_URI }
      }
    }
  }

  if (seen_mask & 1u32) == 0u32 || secret_len == 0usize { return ERR_INVALID_URI }
  if is_totp == 0u64 && (seen_mask & 16u32) == 0u32 { return ERR_INVALID_URI }
  if is_totp == 0u64 && (seen_mask & 8u32) != 0u32 { return ERR_INVALID_URI }
  if is_totp == 1u64 && (seen_mask & 16u32) != 0u32 { return ERR_INVALID_URI }

  meta_u64[0] = is_totp
  meta_u64[1] = alg as u64
  meta_u64[2] = digits
  meta_u64[3] = period
  meta_u64[4] = counter
  meta_u64[5] = secret_len as u64
  meta_u64[6] = ldec as u64
  meta_u64[7] = issuer_len as u64
  OK
}

// ============================================================================
// 6. GF(2^255 - 19) & RFC 8032 Ed25519 (Ref10 10-Limb + Precomputed Tables
//    + Shamir Signed-wNAF + Strict Canonical & All-8 Small-Order Reject)
// ============================================================================

fn fe_zero(o: &mut [i64]) -> () {
  if o.len() < 10usize { return }
  o[0] = 0i64; o[1] = 0i64; o[2] = 0i64; o[3] = 0i64; o[4] = 0i64
  o[5] = 0i64; o[6] = 0i64; o[7] = 0i64; o[8] = 0i64; o[9] = 0i64
}

fn fe_one(o: &mut [i64]) -> () {
  if o.len() < 10usize { return }
  o[0] = 1i64; o[1] = 0i64; o[2] = 0i64; o[3] = 0i64; o[4] = 0i64
  o[5] = 0i64; o[6] = 0i64; o[7] = 0i64; o[8] = 0i64; o[9] = 0i64
}

fn fe_copy(o: &mut [i64], a: &[i64]) -> () {
  if o.len() < 10usize || a.len() < 10usize { return }
  o[0] = a[0]; o[1] = a[1]; o[2] = a[2]; o[3] = a[3]; o[4] = a[4]
  o[5] = a[5]; o[6] = a[6]; o[7] = a[7]; o[8] = a[8]; o[9] = a[9]
}

fn fe_add(o: &mut [i64], a: &[i64], b: &[i64]) -> () {
  if o.len() < 10usize || a.len() < 10usize || b.len() < 10usize { return }
  o[0] = a[0] + b[0]; o[1] = a[1] + b[1]; o[2] = a[2] + b[2]; o[3] = a[3] + b[3]; o[4] = a[4] + b[4]
  o[5] = a[5] + b[5]; o[6] = a[6] + b[6]; o[7] = a[7] + b[7]; o[8] = a[8] + b[8]; o[9] = a[9] + b[9]
}

fn fe_sub(o: &mut [i64], a: &[i64], b: &[i64]) -> () {
  if o.len() < 10usize || a.len() < 10usize || b.len() < 10usize { return }
  o[0] = a[0] - b[0]; o[1] = a[1] - b[1]; o[2] = a[2] - b[2]; o[3] = a[3] - b[3]; o[4] = a[4] - b[4]
  o[5] = a[5] - b[5]; o[6] = a[6] - b[6]; o[7] = a[7] - b[7]; o[8] = a[8] - b[8]; o[9] = a[9] - b[9]
}

fn fe_neg(o: &mut [i64], a: &[i64]) -> () {
  if o.len() < 10usize || a.len() < 10usize { return }
  o[0] = 0i64 - a[0]; o[1] = 0i64 - a[1]; o[2] = 0i64 - a[2]; o[3] = 0i64 - a[3]; o[4] = 0i64 - a[4]
  o[5] = 0i64 - a[5]; o[6] = 0i64 - a[6]; o[7] = 0i64 - a[7]; o[8] = 0i64 - a[8]; o[9] = 0i64 - a[9]
}

fn fe_cswap(p: &mut [i64], q: &mut [i64], b: i64) -> () {
  if p.len() < 10usize || q.len() < 10usize { return }
  let mask: i64 = 0i64 - b
  for i in 0usize..10usize {
    let t: i64 = mask & (p[i] ^ q[i])
    p[i] = p[i] ^ t; q[i] = q[i] ^ t
  }
}

fn fe_cmov(f: &mut [i64], g: &[i64], b: i64) -> () {
  if f.len() < 10usize || g.len() < 10usize { return }
  let mask: i64 = 0i64 - b
  for i in 0usize..10usize { f[i] = f[i] ^ (mask & (f[i] ^ g[i])) }
}

fn fe_unpack(o: &mut [i64], s: &[u8]) -> () {
  if o.len() < 10usize || s.len() < 32usize { return }
  let u0: u64 = read_u32_le(s, 0usize) as u64; let u3: u64 = read_u32_le(s, 3usize) as u64
  let u6: u64 = read_u32_le(s, 6usize) as u64; let u9: u64 = read_u32_le(s, 9usize) as u64
  let u12: u64 = read_u32_le(s, 12usize) as u64; let u16: u64 = read_u32_le(s, 16usize) as u64
  let u19: u64 = read_u32_le(s, 19usize) as u64; let u22: u64 = read_u32_le(s, 22usize) as u64
  let u25: u64 = read_u32_le(s, 25usize) as u64; let u28: u64 = read_u32_le(s, 28usize) as u64
  o[0] = (u0 & 0x03ffffffu64) as i64
  o[1] = ((u3 >> 2u64) & 0x01ffffffu64) as i64
  o[2] = ((u6 >> 3u64) & 0x03ffffffu64) as i64
  o[3] = ((u9 >> 5u64) & 0x01ffffffu64) as i64
  o[4] = ((u12 >> 6u64) & 0x03ffffffu64) as i64
  o[5] = (u16 & 0x01ffffffu64) as i64
  o[6] = ((u19 >> 1u64) & 0x03ffffffu64) as i64
  o[7] = ((u22 >> 3u64) & 0x01ffffffu64) as i64
  o[8] = ((u25 >> 4u64) & 0x03ffffffu64) as i64
  o[9] = ((u28 >> 6u64) & 0x01ffffffu64) as i64
}

fn fe_pack(s: &mut [u8], h: &[i64]) -> () {
  if s.len() < 32usize || h.len() < 10usize { return }
  let mut h0: i64 = h[0]; let mut h1: i64 = h[1]; let mut h2: i64 = h[2]
  let mut h3: i64 = h[3]; let mut h4: i64 = h[4]; let mut h5: i64 = h[5]
  let mut h6: i64 = h[6]; let mut h7: i64 = h[7]; let mut h8: i64 = h[8]; let mut h9: i64 = h[9]
  let mut c: i64 = 0i64

  c = h0 >> 26i64; h1 = h1 + c; h0 = h0 - (c << 26i64)
  c = h1 >> 25i64; h2 = h2 + c; h1 = h1 - (c << 25i64)
  c = h2 >> 26i64; h3 = h3 + c; h2 = h2 - (c << 26i64)
  c = h3 >> 25i64; h4 = h4 + c; h3 = h3 - (c << 25i64)
  c = h4 >> 26i64; h5 = h5 + c; h4 = h4 - (c << 26i64)
  c = h5 >> 25i64; h6 = h6 + c; h5 = h5 - (c << 25i64)
  c = h6 >> 26i64; h7 = h7 + c; h6 = h6 - (c << 26i64)
  c = h7 >> 25i64; h8 = h8 + c; h7 = h7 - (c << 25i64)
  c = h8 >> 26i64; h9 = h9 + c; h8 = h8 - (c << 26i64)
  c = h9 >> 25i64; h0 = h0 + c * 19i64; h9 = h9 - (c << 25i64)

  c = h0 >> 26i64; h1 = h1 + c; h0 = h0 - (c << 26i64)
  c = h1 >> 25i64; h2 = h2 + c; h1 = h1 - (c << 25i64)
  c = h2 >> 26i64; h3 = h3 + c; h2 = h2 - (c << 26i64)
  c = h3 >> 25i64; h4 = h4 + c; h3 = h3 - (c << 25i64)
  c = h4 >> 26i64; h5 = h5 + c; h4 = h4 - (c << 26i64)
  c = h5 >> 25i64; h6 = h6 + c; h5 = h5 - (c << 25i64)
  c = h6 >> 26i64; h7 = h7 + c; h6 = h6 - (c << 26i64)
  c = h7 >> 25i64; h8 = h8 + c; h7 = h7 - (c << 25i64)
  c = h8 >> 26i64; h9 = h9 + c; h8 = h8 - (c << 26i64)
  c = h9 >> 25i64; h0 = h0 + c * 19i64; h9 = h9 - (c << 25i64)
  c = h0 >> 26i64; h1 = h1 + c; h0 = h0 - (c << 26i64)

  let mut q: i64 = (h0 + 19i64) >> 26i64
  q = (h1 + q) >> 25i64; q = (h2 + q) >> 26i64; q = (h3 + q) >> 25i64; q = (h4 + q) >> 26i64
  q = (h5 + q) >> 25i64; q = (h6 + q) >> 26i64; q = (h7 + q) >> 25i64; q = (h8 + q) >> 26i64
  q = (h9 + q) >> 25i64

  h0 = h0 + 19i64 * q
  c = h0 >> 26i64; h1 = h1 + c; h0 = h0 - (c << 26i64)
  c = h1 >> 25i64; h2 = h2 + c; h1 = h1 - (c << 25i64)
  c = h2 >> 26i64; h3 = h3 + c; h2 = h2 - (c << 26i64)
  c = h3 >> 25i64; h4 = h4 + c; h3 = h3 - (c << 25i64)
  c = h4 >> 26i64; h5 = h5 + c; h4 = h4 - (c << 26i64)
  c = h5 >> 25i64; h6 = h6 + c; h5 = h5 - (c << 25i64)
  c = h6 >> 26i64; h7 = h7 + c; h6 = h6 - (c << 26i64)
  c = h7 >> 25i64; h8 = h8 + c; h7 = h7 - (c << 25i64)
  c = h8 >> 26i64; h9 = h9 + c; h8 = h8 - (c << 26i64)
  c = h9 >> 25i64; h9 = h9 - (c << 25i64)

  let u0: u64 = (h0 & 0x03ffffffi64) as u64; let u1: u64 = (h1 & 0x01ffffffi64) as u64
  let u2: u64 = (h2 & 0x03ffffffi64) as u64; let u3: u64 = (h3 & 0x01ffffffi64) as u64
  let u4: u64 = (h4 & 0x03ffffffi64) as u64; let u5: u64 = (h5 & 0x01ffffffi64) as u64
  let u6: u64 = (h6 & 0x03ffffffi64) as u64; let u7: u64 = (h7 & 0x01ffffffi64) as u64
  let u8v: u64 = (h8 & 0x03ffffffi64) as u64; let u9: u64 = (h9 & 0x01ffffffi64) as u64
  write_u32_le(s, 0usize, (u0 | (u1 << 26u64)) as u32)
  write_u32_le(s, 4usize, ((u1 >> 6u64) | (u2 << 19u64)) as u32)
  write_u32_le(s, 8usize, ((u2 >> 13u64) | (u3 << 13u64)) as u32)
  write_u32_le(s, 12usize, ((u3 >> 19u64) | (u4 << 6u64)) as u32)
  write_u32_le(s, 16usize, (u5 | (u6 << 25u64)) as u32)
  write_u32_le(s, 20usize, ((u6 >> 7u64) | (u7 << 19u64)) as u32)
  write_u32_le(s, 24usize, ((u7 >> 13u64) | (u8v << 12u64)) as u32)
  write_u32_le(s, 28usize, ((u8v >> 20u64) | (u9 << 6u64)) as u32)
}

fn fe_mul(o: &mut [i64], f: &[i64], g: &[i64]) -> () {
  if o.len() < 10usize || f.len() < 10usize || g.len() < 10usize { return }
  let f0: i64 = f[0]; let f1: i64 = f[1]; let f2: i64 = f[2]; let f3: i64 = f[3]; let f4: i64 = f[4]
  let f5: i64 = f[5]; let f6: i64 = f[6]; let f7: i64 = f[7]; let f8: i64 = f[8]; let f9: i64 = f[9]
  let g0: i64 = g[0]; let g1: i64 = g[1]; let g2: i64 = g[2]; let g3: i64 = g[3]; let g4: i64 = g[4]
  let g5: i64 = g[5]; let g6: i64 = g[6]; let g7: i64 = g[7]; let g8: i64 = g[8]; let g9: i64 = g[9]
  let g19_1: i64 = g1 * 19i64; let g19_2: i64 = g2 * 19i64; let g19_3: i64 = g3 * 19i64
  let g19_4: i64 = g4 * 19i64; let g19_5: i64 = g5 * 19i64; let g19_6: i64 = g6 * 19i64
  let g19_7: i64 = g7 * 19i64; let g19_8: i64 = g8 * 19i64; let g19_9: i64 = g9 * 19i64
  let f2_1: i64 = f1 + f1; let f2_3: i64 = f3 + f3; let f2_5: i64 = f5 + f5
  let f2_7: i64 = f7 + f7; let f2_9: i64 = f9 + f9

  let mut h0: i64 = f0 * g0 + f2_1 * g19_9 + f2 * g19_8 + f2_3 * g19_7 + f4 * g19_6 + f2_5 * g19_5 + f6 * g19_4 + f2_7 * g19_3 + f8 * g19_2 + f2_9 * g19_1
  let mut h1: i64 = f0 * g1 + f1 * g0 + f2 * g19_9 + f3 * g19_8 + f4 * g19_7 + f5 * g19_6 + f6 * g19_5 + f7 * g19_4 + f8 * g19_3 + f9 * g19_2
  let mut h2: i64 = f0 * g2 + f2_1 * g1 + f2 * g0 + f2_3 * g19_9 + f4 * g19_8 + f2_5 * g19_7 + f6 * g19_6 + f2_7 * g19_5 + f8 * g19_4 + f2_9 * g19_3
  let mut h3: i64 = f0 * g3 + f1 * g2 + f2 * g1 + f3 * g0 + f4 * g19_9 + f5 * g19_8 + f6 * g19_7 + f7 * g19_6 + f8 * g19_5 + f9 * g19_4
  let mut h4: i64 = f0 * g4 + f2_1 * g3 + f2 * g2 + f2_3 * g1 + f4 * g0 + f2_5 * g19_9 + f6 * g19_8 + f2_7 * g19_7 + f8 * g19_6 + f2_9 * g19_5
  let mut h5: i64 = f0 * g5 + f1 * g4 + f2 * g3 + f3 * g2 + f4 * g1 + f5 * g0 + f6 * g19_9 + f7 * g19_8 + f8 * g19_7 + f9 * g19_6
  let mut h6: i64 = f0 * g6 + f2_1 * g5 + f2 * g4 + f2_3 * g3 + f4 * g2 + f2_5 * g1 + f6 * g0 + f2_7 * g19_9 + f8 * g19_8 + f2_9 * g19_7
  let mut h7: i64 = f0 * g7 + f1 * g6 + f2 * g5 + f3 * g4 + f4 * g3 + f5 * g2 + f6 * g1 + f7 * g0 + f8 * g19_9 + f9 * g19_8
  let mut h8: i64 = f0 * g8 + f2_1 * g7 + f2 * g6 + f2_3 * g5 + f4 * g4 + f2_5 * g3 + f6 * g2 + f2_7 * g1 + f8 * g0 + f2_9 * g19_9
  let mut h9: i64 = f0 * g9 + f1 * g8 + f2 * g7 + f3 * g6 + f4 * g5 + f5 * g4 + f6 * g3 + f7 * g2 + f8 * g1 + f9 * g0

  let mut c: i64 = 0i64
  c = (h0 + 33554432i64) >> 26i64; h1 = h1 + c; h0 = h0 - (c << 26i64)
  c = (h1 + 16777216i64) >> 25i64; h2 = h2 + c; h1 = h1 - (c << 25i64)
  c = (h2 + 33554432i64) >> 26i64; h3 = h3 + c; h2 = h2 - (c << 26i64)
  c = (h3 + 16777216i64) >> 25i64; h4 = h4 + c; h3 = h3 - (c << 25i64)
  c = (h4 + 33554432i64) >> 26i64; h5 = h5 + c; h4 = h4 - (c << 26i64)
  c = (h5 + 16777216i64) >> 25i64; h6 = h6 + c; h5 = h5 - (c << 25i64)
  c = (h6 + 33554432i64) >> 26i64; h7 = h7 + c; h6 = h6 - (c << 26i64)
  c = (h7 + 16777216i64) >> 25i64; h8 = h8 + c; h7 = h7 - (c << 25i64)
  c = (h8 + 33554432i64) >> 26i64; h9 = h9 + c; h8 = h8 - (c << 26i64)
  c = (h9 + 16777216i64) >> 25i64; h0 = h0 + c * 19i64; h9 = h9 - (c << 25i64)
  c = (h0 + 33554432i64) >> 26i64; h1 = h1 + c; h0 = h0 - (c << 26i64)

  o[0] = h0; o[1] = h1; o[2] = h2; o[3] = h3; o[4] = h4
  o[5] = h5; o[6] = h6; o[7] = h7; o[8] = h8; o[9] = h9
}

fn fe_sq(o: &mut [i64], f: &[i64]) -> () {
  if o.len() < 10usize || f.len() < 10usize { return }
  let f0: i64 = f[0]; let f1: i64 = f[1]; let f2: i64 = f[2]; let f3: i64 = f[3]; let f4: i64 = f[4]
  let f5: i64 = f[5]; let f6: i64 = f[6]; let f7: i64 = f[7]; let f8: i64 = f[8]; let f9: i64 = f[9]
  let f2_0: i64 = f0 + f0; let f2_1: i64 = f1 + f1; let f2_2: i64 = f2 + f2
  let f2_3: i64 = f3 + f3; let f2_4: i64 = f4 + f4; let f2_5: i64 = f5 + f5
  let f2_6: i64 = f6 + f6; let f2_7: i64 = f7 + f7; let f2_8: i64 = f8 + f8

  let mut h0: i64 = f0 * f0 + (38i64 * f2_1) * f9 + (19i64 * f2_2) * f8 + (38i64 * f2_3) * f7 + (19i64 * f2_4) * f6 + (38i64 * f5) * f5
  let mut h1: i64 = f2_0 * f1 + (19i64 * f2_2) * f9 + (19i64 * f2_3) * f8 + (19i64 * f2_4) * f7 + (19i64 * f2_5) * f6
  let mut h2: i64 = f2_0 * f2 + f2_1 * f1 + (38i64 * f2_3) * f9 + (19i64 * f2_4) * f8 + (38i64 * f2_5) * f7 + (19i64 * f6) * f6
  let mut h3: i64 = f2_0 * f3 + f2_1 * f2 + (19i64 * f2_4) * f9 + (19i64 * f2_5) * f8 + (19i64 * f2_6) * f7
  let mut h4: i64 = f2_0 * f4 + f2_1 * f2_3 + f2 * f2 + (38i64 * f2_5) * f9 + (19i64 * f2_6) * f8 + (38i64 * f7) * f7
  let mut h5: i64 = f2_0 * f5 + f2_1 * f4 + f2_2 * f3 + (19i64 * f2_6) * f9 + (19i64 * f2_7) * f8
  let mut h6: i64 = f2_0 * f6 + f2_1 * f2_5 + f2_2 * f4 + f2_3 * f3 + (38i64 * f2_7) * f9 + (19i64 * f8) * f8
  let mut h7: i64 = f2_0 * f7 + f2_1 * f6 + f2_2 * f5 + f2_3 * f4 + (19i64 * f2_8) * f9
  let mut h8: i64 = f2_0 * f8 + f2_1 * f2_7 + f2_2 * f6 + f2_3 * f2_5 + f4 * f4 + (38i64 * f9) * f9
  let mut h9: i64 = f2_0 * f9 + f2_1 * f8 + f2_2 * f7 + f2_3 * f6 + f2_4 * f5

  let mut c: i64 = 0i64
  c = (h0 + 33554432i64) >> 26i64; h1 = h1 + c; h0 = h0 - (c << 26i64)
  c = (h1 + 16777216i64) >> 25i64; h2 = h2 + c; h1 = h1 - (c << 25i64)
  c = (h2 + 33554432i64) >> 26i64; h3 = h3 + c; h2 = h2 - (c << 26i64)
  c = (h3 + 16777216i64) >> 25i64; h4 = h4 + c; h3 = h3 - (c << 25i64)
  c = (h4 + 33554432i64) >> 26i64; h5 = h5 + c; h4 = h4 - (c << 26i64)
  c = (h5 + 16777216i64) >> 25i64; h6 = h6 + c; h5 = h5 - (c << 25i64)
  c = (h6 + 33554432i64) >> 26i64; h7 = h7 + c; h6 = h6 - (c << 26i64)
  c = (h7 + 16777216i64) >> 25i64; h8 = h8 + c; h7 = h7 - (c << 25i64)
  c = (h8 + 33554432i64) >> 26i64; h9 = h9 + c; h8 = h8 - (c << 26i64)
  c = (h9 + 16777216i64) >> 25i64; h0 = h0 + c * 19i64; h9 = h9 - (c << 25i64)
  c = (h0 + 33554432i64) >> 26i64; h1 = h1 + c; h0 = h0 - (c << 26i64)

  o[0] = h0; o[1] = h1; o[2] = h2; o[3] = h3; o[4] = h4
  o[5] = h5; o[6] = h6; o[7] = h7; o[8] = h8; o[9] = h9
}

fn fe_pow250_1_sc(t3: &mut [i64], z11: &mut [i64], z: &[i64], sc: &mut [i64]) -> () {
  fe_sq(&mut sc[0usize..10usize], z)
  fe_sq(&mut sc[70usize..80usize], &sc[0usize..10usize])
  fe_sq(&mut sc[20usize..30usize], &sc[70usize..80usize])
  fe_mul(&mut sc[10usize..20usize], &sc[20usize..30usize], z)
  fe_mul(z11, &sc[10usize..20usize], &sc[0usize..10usize])
  fe_sq(&mut sc[70usize..80usize], z11)
  fe_mul(&mut sc[20usize..30usize], &sc[70usize..80usize], &sc[10usize..20usize])

  fe_sq(&mut sc[30usize..40usize], &sc[20usize..30usize])
  for _i in 0usize..4usize { fe_sq(&mut sc[70usize..80usize], &sc[30usize..40usize]); fe_copy(&mut sc[30usize..40usize], &sc[70usize..80usize]) }
  fe_mul(&mut sc[70usize..80usize], &sc[30usize..40usize], &sc[20usize..30usize]); fe_copy(&mut sc[30usize..40usize], &sc[70usize..80usize])

  fe_sq(&mut sc[40usize..50usize], &sc[30usize..40usize])
  for _i in 0usize..9usize { fe_sq(&mut sc[70usize..80usize], &sc[40usize..50usize]); fe_copy(&mut sc[40usize..50usize], &sc[70usize..80usize]) }
  fe_mul(&mut sc[70usize..80usize], &sc[40usize..50usize], &sc[30usize..40usize]); fe_copy(&mut sc[40usize..50usize], &sc[70usize..80usize])

  fe_sq(t3, &sc[40usize..50usize])
  for _i in 0usize..19usize { fe_sq(&mut sc[70usize..80usize], t3); fe_copy(t3, &sc[70usize..80usize]) }
  fe_mul(&mut sc[70usize..80usize], t3, &sc[40usize..50usize]); fe_copy(t3, &sc[70usize..80usize])

  fe_sq(&mut sc[50usize..60usize], t3)
  for _i in 0usize..9usize { fe_sq(&mut sc[70usize..80usize], &sc[50usize..60usize]); fe_copy(&mut sc[50usize..60usize], &sc[70usize..80usize]) }
  fe_mul(&mut sc[70usize..80usize], &sc[50usize..60usize], &sc[30usize..40usize]); fe_copy(&mut sc[50usize..60usize], &sc[70usize..80usize])

  fe_sq(&mut sc[60usize..70usize], &sc[50usize..60usize])
  for _i in 0usize..49usize { fe_sq(&mut sc[70usize..80usize], &sc[60usize..70usize]); fe_copy(&mut sc[60usize..70usize], &sc[70usize..80usize]) }
  fe_mul(&mut sc[70usize..80usize], &sc[60usize..70usize], &sc[50usize..60usize]); fe_copy(&mut sc[60usize..70usize], &sc[70usize..80usize])

  fe_sq(&mut sc[40usize..50usize], &sc[60usize..70usize])
  for _i in 0usize..99usize { fe_sq(&mut sc[70usize..80usize], &sc[40usize..50usize]); fe_copy(&mut sc[40usize..50usize], &sc[70usize..80usize]) }
  fe_mul(&mut sc[70usize..80usize], &sc[40usize..50usize], &sc[60usize..70usize]); fe_copy(&mut sc[40usize..50usize], &sc[70usize..80usize])

  fe_sq(t3, &sc[40usize..50usize])
  for _i in 0usize..49usize { fe_sq(&mut sc[70usize..80usize], t3); fe_copy(t3, &sc[70usize..80usize]) }
  fe_mul(&mut sc[70usize..80usize], t3, &sc[50usize..60usize]); fe_copy(t3, &sc[70usize..80usize])
}

fn fe_inv_sc(o: &mut [i64], z: &[i64], sc: &mut [i64]) -> () {
  fe_pow250_1_sc(&mut sc[80usize..90usize], &mut sc[90usize..100usize], z, &mut sc[0usize..80usize])
  fe_sq(&mut sc[100usize..110usize], &sc[80usize..90usize])
  for _i in 0usize..4usize {
    fe_sq(&mut sc[110usize..120usize], &sc[100usize..110usize])
    fe_copy(&mut sc[100usize..110usize], &sc[110usize..120usize])
  }
  fe_mul(o, &sc[100usize..110usize], &sc[90usize..100usize])
}

fn fe_pow22523_sc(o: &mut [i64], z: &[i64], sc: &mut [i64]) -> () {
  fe_pow250_1_sc(&mut sc[80usize..90usize], &mut sc[90usize..100usize], z, &mut sc[0usize..80usize])
  fe_sq(&mut sc[110usize..120usize], &sc[80usize..90usize])
  fe_sq(&mut sc[100usize..110usize], &sc[110usize..120usize])
  fe_mul(o, &sc[100usize..110usize], z)
}

fn fe_is_zero_sc(f: &[i64], buf32: &mut [u8]) -> bool {
  fe_pack(buf32, f)
  ct_is_zero(buf32, 32usize)
}

fn fe_is_neg_sc(f: &[i64], buf32: &mut [u8]) -> u8 {
  fe_pack(buf32, f)
  buf32[0usize] & 1u8
}

fn ed_set_d(o: &mut [i64]) -> ()
  requires o.len() >= 10usize
{
  o[0] = 56195235i64; o[1] = 13857412i64; o[2] = 51736253i64; o[3] = 6949390i64; o[4] = 114729i64
  o[5] = 24766616i64; o[6] = 60832955i64; o[7] = 30306712i64; o[8] = 48412415i64; o[9] = 21499315i64
}

fn ed_set_d2(o: &mut [i64]) -> ()
  requires o.len() >= 10usize
{
  ed_set_d(o)
  for i in 0usize..10usize { o[i] = o[i] + o[i] }
}

fn ed_set_sqrtm1(o: &mut [i64]) -> ()
  requires o.len() >= 10usize
{
  o[0] = 34513072i64; o[1] = 25610706i64; o[2] = 9377949i64; o[3] = 3500415i64; o[4] = 12389472i64
  o[5] = 33281959i64; o[6] = 41962654i64; o[7] = 31548777i64; o[8] = 326685i64; o[9] = 11406482i64
}

fn ed_set_base(p: &mut [i64]) -> ()
  requires p.len() >= 40usize
{
  p[0] = 52811034i64; p[1] = 25909283i64; p[2] = 16144682i64; p[3] = 17082669i64; p[4] = 27570973i64
  p[5] = 30858332i64; p[6] = 40966398i64; p[7] = 8378388i64;  p[8] = 20764389i64; p[9] = 8758491i64
  p[10] = 40265304i64; p[11] = 26843545i64; p[12] = 13421772i64; p[13] = 20132659i64; p[14] = 26843545i64
  p[15] = 6710886i64;  p[16] = 53687091i64; p[17] = 13421772i64; p[18] = 40265318i64; p[19] = 26843545i64
  p[20] = 1i64
  for i in 21usize..30usize { p[i] = 0i64 }
  p[30] = 28827043i64; p[31] = 27438313i64; p[32] = 39759291i64; p[33] = 244362i64;   p[34] = 8635006i64
  p[35] = 11264893i64; p[36] = 19351346i64; p[37] = 13413597i64; p[38] = 16611511i64; p[39] = 27139452i64
}

fn ge_id(p: &mut [i64]) -> () {
  if p.len() < 40usize { return }
  for i in 0usize..40usize { p[i] = 0i64 }
  p[10] = 1i64; p[20] = 1i64
}

fn ge_copy(dst: &mut [i64], src: &[i64]) -> () {
  if dst.len() < 40usize || src.len() < 40usize { return }
  for i in 0usize..40usize { dst[i] = src[i] }
}

fn ge_dbl(out: &mut [i64], p: &[i64], sc: &mut [i64]) -> () {
  if out.len() < 40usize || p.len() < 40usize || sc.len() < 90usize { return }
  fe_sq(&mut sc[0usize..10usize], &p[0usize..10usize])
  fe_sq(&mut sc[10usize..20usize], &p[10usize..20usize])
  fe_sq(&mut sc[20usize..30usize], &p[20usize..30usize])
  for i in 0usize..10usize { sc[20usize + i] = sc[20usize + i] + sc[20usize + i] }
  fe_add(&mut sc[30usize..40usize], &sc[0usize..10usize], &sc[10usize..20usize])
  fe_add(&mut sc[70usize..80usize], &p[0usize..10usize], &p[10usize..20usize])
  fe_sq(&mut sc[80usize..90usize], &sc[70usize..80usize])
  fe_sub(&mut sc[40usize..50usize], &sc[30usize..40usize], &sc[80usize..90usize])
  fe_sub(&mut sc[50usize..60usize], &sc[0usize..10usize], &sc[10usize..20usize])
  fe_add(&mut sc[60usize..70usize], &sc[20usize..30usize], &sc[50usize..60usize])

  fe_mul(&mut out[0usize..10usize], &sc[40usize..50usize], &sc[60usize..70usize])
  fe_mul(&mut out[10usize..20usize], &sc[50usize..60usize], &sc[30usize..40usize])
  fe_mul(&mut out[20usize..30usize], &sc[60usize..70usize], &sc[50usize..60usize])
  fe_mul(&mut out[30usize..40usize], &sc[40usize..50usize], &sc[30usize..40usize])
}

fn ge_finish(out: &mut [i64], sc: &mut [i64]) -> () {
  fe_sub(&mut sc[60usize..70usize], &sc[30usize..40usize], &sc[20usize..30usize])
  fe_sub(&mut sc[70usize..80usize], &sc[50usize..60usize], &sc[40usize..50usize])
  fe_add(&mut sc[80usize..90usize], &sc[50usize..60usize], &sc[40usize..50usize])
  fe_add(&mut sc[90usize..100usize], &sc[30usize..40usize], &sc[20usize..30usize])
  fe_mul(&mut out[0usize..10usize], &sc[60usize..70usize], &sc[70usize..80usize])
  fe_mul(&mut out[10usize..20usize], &sc[80usize..90usize], &sc[90usize..100usize])
  fe_mul(&mut out[20usize..30usize], &sc[70usize..80usize], &sc[80usize..90usize])
  fe_mul(&mut out[30usize..40usize], &sc[60usize..70usize], &sc[90usize..100usize])
}

fn ge_madd(out: &mut [i64], p: &[i64], q_ypx: &[i64], q_ymx: &[i64], q_xy2d: &[i64], sc: &mut [i64]) -> () {
  if out.len() < 40usize || p.len() < 40usize || sc.len() < 100usize { return }
  fe_add(&mut sc[0usize..10usize], &p[10usize..20usize], &p[0usize..10usize])
  fe_sub(&mut sc[10usize..20usize], &p[10usize..20usize], &p[0usize..10usize])
  fe_mul(&mut sc[30usize..40usize], &sc[0usize..10usize], q_ypx)
  fe_mul(&mut sc[20usize..30usize], &sc[10usize..20usize], q_ymx)
  fe_mul(&mut sc[40usize..50usize], &p[30usize..40usize], q_xy2d)
  for i in 0usize..10usize { sc[50usize + i] = p[20usize + i] + p[20usize + i] }
  ge_finish(out, sc)
}

fn ge_to_cached(c: &mut [i64], p: &[i64], d2: &[i64]) -> () {
  if c.len() < 40usize || p.len() < 40usize { return }
  fe_add(&mut c[0usize..10usize], &p[10usize..20usize], &p[0usize..10usize])
  fe_sub(&mut c[10usize..20usize], &p[10usize..20usize], &p[0usize..10usize])
  for i in 0usize..10usize { c[20usize + i] = p[20usize + i] + p[20usize + i] }
  fe_mul(&mut c[30usize..40usize], &p[30usize..40usize], d2)
}

fn ge_add_sub_cached(out: &mut [i64], p: &[i64], q: &[i64], is_sub: bool, sc: &mut [i64]) -> () {
  if out.len() < 40usize || p.len() < 40usize || q.len() < 40usize || sc.len() < 100usize { return }
  fe_add(&mut sc[0usize..10usize], &p[10usize..20usize], &p[0usize..10usize])
  fe_sub(&mut sc[10usize..20usize], &p[10usize..20usize], &p[0usize..10usize])
  let q0: usize = if is_sub { 10usize } else { 0usize }
  let q1: usize = if is_sub { 0usize } else { 10usize }
  fe_mul(&mut sc[30usize..40usize], &sc[0usize..10usize], &q[q0..(q0 + 10usize)])
  fe_mul(&mut sc[20usize..30usize], &sc[10usize..20usize], &q[q1..(q1 + 10usize)])
  fe_mul(&mut sc[40usize..50usize], &p[30usize..40usize], &q[30usize..40usize])
  fe_mul(&mut sc[50usize..60usize], &p[20usize..30usize], &q[20usize..30usize])
  if is_sub {
    for i in 0usize..10usize { sc[40usize + i] = 0i64 - sc[40usize + i] }
  }
  ge_finish(out, sc)
}

fn ge_add_cached(out: &mut [i64], p: &[i64], q: &[i64], sc: &mut [i64]) -> () {
  ge_add_sub_cached(out, p, q, false, sc)
}

fn ge_sub_cached(out: &mut [i64], p: &[i64], q: &[i64], sc: &mut [i64]) -> () {
  ge_add_sub_cached(out, p, q, true, sc)
}

fn ed_build_tables(base_tbl: &mut [i64], bi_tbl: &mut [i64]) -> () {
  region br {
    let mut d2 = alloc<i64>(10usize) in br
    ed_set_d2(d2)
    let mut sc = alloc<i64>(140usize) in br
    let mut pts = alloc<i64>(256usize * 40usize) in br
    let mut cur = alloc<i64>(40usize) in br
    let mut acc = alloc<i64>(40usize) in br
    let mut tmp = alloc<i64>(40usize) in br
    ed_set_base(cur)

    for i in 0usize..32usize {
      ge_copy(acc, cur)
      for j in 0usize..8usize {
        let idx: usize = (i * 8usize + j) * 40usize
        for k in 0usize..40usize { pts[idx + k] = acc[k] }
        if j < 7usize {
          ge_to_cached(&mut sc[100usize..140usize], cur, d2)
          ge_add_cached(tmp, acc, &sc[100usize..140usize], &mut sc[0usize..100usize])
          ge_copy(acc, tmp)
        }
      }
      if i < 31usize {
        for _d in 0usize..8usize { ge_dbl(tmp, cur, sc); ge_copy(cur, tmp) }
      }
    }

    let mut prods = alloc<i64>(256usize * 10usize) in br
    let mut inv_all = alloc<i64>(10usize) in br
    let mut zinv = alloc<i64>(10usize) in br
    let mut x = alloc<i64>(10usize) in br
    let mut y = alloc<i64>(10usize) in br
    let mut xy = alloc<i64>(10usize) in br

    fe_copy(&mut prods[0usize..10usize], &pts[20usize..30usize])
    for n in 1usize..256usize {
      let po: usize = (n - 1usize) * 10usize
      let co: usize = n * 10usize
      let zo: usize = n * 40usize + 20usize
      fe_mul(&mut prods[co..(co + 10usize)], &prods[po..(po + 10usize)], &pts[zo..(zo + 10usize)])
    }
    fe_inv_sc(inv_all, &prods[(255usize * 10usize)..(256usize * 10usize)], sc)

    for rev in 0usize..256usize {
      let n: usize = 255usize - rev
      let po: usize = n * 40usize
      if n > 0usize {
        let prev: usize = (n - 1usize) * 10usize
        fe_mul(zinv, inv_all, &prods[prev..(prev + 10usize)])
        fe_mul(x, inv_all, &pts[(po + 20usize)..(po + 30usize)])
        fe_copy(inv_all, x)
      } else {
        fe_copy(zinv, inv_all)
      }
      fe_mul(x, &pts[po..(po + 10usize)], zinv)
      fe_mul(y, &pts[(po + 10usize)..(po + 20usize)], zinv)
      let bo: usize = n * 30usize
      fe_add(&mut base_tbl[bo..(bo + 10usize)], y, x)
      fe_sub(&mut base_tbl[(bo + 10usize)..(bo + 20usize)], y, x)
      fe_mul(xy, x, y)
      fe_mul(&mut base_tbl[(bo + 20usize)..(bo + 30usize)], xy, d2)
    }

    let mut b1 = alloc<i64>(40usize) in br
    let mut b2 = alloc<i64>(40usize) in br
    ed_set_base(b1)
    ge_dbl(b2, b1, sc)
    ge_copy(acc, b1)
    for j in 0usize..8usize {
      let bo: usize = j * 40usize
      ge_to_cached(&mut bi_tbl[bo..(bo + 40usize)], acc, d2)
      if j < 7usize {
        ge_to_cached(&mut sc[100usize..140usize], b2, d2)
        ge_add_cached(tmp, acc, &sc[100usize..140usize], &mut sc[0usize..100usize])
        ge_copy(acc, tmp)
      }
    }
  }
}

fn ct_eq_i64(a: i64, b: i64) -> i64 {
  let x: u64 = (a ^ b) as u64
  let nz: u64 = (x | wrapping_sub(0u64, x)) >> 63u64
  (1u64 - nz) as i64
}

fn ge_scalarmult_base_sc(out: &mut [i64], a32: &[u8], base_tbl: &[i64], ws: &mut [i64]) -> i32 {
  if a32.len() < 32usize || ws.len() < 284usize || out.len() < 40usize { return ERR_BUF_TOO_SMALL }
  for i in 0usize..32usize {
    ws[2usize * i] = (a32[i] & 15u8) as i64
    ws[2usize * i + 1usize] = ((a32[i] >> 4u8) & 15u8) as i64
  }
  let mut carry: i64 = 0i64
  for i in 0usize..63usize {
    ws[i] = ws[i] + carry
    carry = (ws[i] + 8i64) >> 4i64
    ws[i] = ws[i] - (carry << 4i64)
  }
  ws[63usize] = ws[63usize] + carry
  ge_id(&mut ws[64usize..104usize])

  for k in 0usize..32usize {
    let b: i64 = ws[2usize * k + 1usize]
    let bneg: i64 = (b >> 63i64) & 1i64
    let babs: i64 = b - ((0i64 - bneg) & (b + b))
    fe_one(&mut ws[244usize..254usize]); fe_one(&mut ws[254usize..264usize]); fe_zero(&mut ws[264usize..274usize])
    for j in 0usize..8usize {
      let eq: i64 = ct_eq_i64(babs, (j + 1usize) as i64)
      let bo: usize = (k * 8usize + j) * 30usize
      fe_cmov(&mut ws[244usize..254usize], &base_tbl[bo..(bo + 10usize)], eq)
      fe_cmov(&mut ws[254usize..264usize], &base_tbl[(bo + 10usize)..(bo + 20usize)], eq)
      fe_cmov(&mut ws[264usize..274usize], &base_tbl[(bo + 20usize)..(bo + 30usize)], eq)
    }
    fe_cswap(&mut ws[244usize..254usize], &mut ws[254usize..264usize], bneg)
    fe_neg(&mut ws[274usize..284usize], &ws[264usize..274usize])
    fe_cmov(&mut ws[264usize..274usize], &ws[274usize..284usize], bneg)
    ge_madd(&mut ws[104usize..144usize], &ws[64usize..104usize], &ws[244usize..254usize], &ws[254usize..264usize], &ws[264usize..274usize], &mut ws[144usize..244usize])
    ge_copy(&mut ws[64usize..104usize], &ws[104usize..144usize])
  }
  for _d in 0usize..4usize {
    ge_dbl(&mut ws[104usize..144usize], &ws[64usize..104usize], &mut ws[144usize..244usize])
    ge_copy(&mut ws[64usize..104usize], &ws[104usize..144usize])
  }
  for k in 0usize..32usize {
    let b: i64 = ws[2usize * k]
    let bneg: i64 = (b >> 63i64) & 1i64
    let babs: i64 = b - ((0i64 - bneg) & (b + b))
    fe_one(&mut ws[244usize..254usize]); fe_one(&mut ws[254usize..264usize]); fe_zero(&mut ws[264usize..274usize])
    for j in 0usize..8usize {
      let eq: i64 = ct_eq_i64(babs, (j + 1usize) as i64)
      let bo: usize = (k * 8usize + j) * 30usize
      fe_cmov(&mut ws[244usize..254usize], &base_tbl[bo..(bo + 10usize)], eq)
      fe_cmov(&mut ws[254usize..264usize], &base_tbl[(bo + 10usize)..(bo + 20usize)], eq)
      fe_cmov(&mut ws[264usize..274usize], &base_tbl[(bo + 20usize)..(bo + 30usize)], eq)
    }
    fe_cswap(&mut ws[244usize..254usize], &mut ws[254usize..264usize], bneg)
    fe_neg(&mut ws[274usize..284usize], &ws[264usize..274usize])
    fe_cmov(&mut ws[264usize..274usize], &ws[274usize..284usize], bneg)
    ge_madd(&mut ws[104usize..144usize], &ws[64usize..104usize], &ws[244usize..254usize], &ws[254usize..264usize], &ws[264usize..274usize], &mut ws[144usize..244usize])
    ge_copy(&mut ws[64usize..104usize], &ws[104usize..144usize])
  }
  ge_copy(out, &ws[64usize..104usize])
  OK
}

fn ge_pack_sc(out32: &mut [u8], p: &[i64], sc_i64: &mut [i64], buf32: &mut [u8]) -> () {
  fe_inv_sc(&mut sc_i64[0usize..10usize], &p[20usize..30usize], &mut sc_i64[30usize..150usize])
  fe_mul(&mut sc_i64[10usize..20usize], &p[0usize..10usize], &sc_i64[0usize..10usize])
  fe_mul(&mut sc_i64[20usize..30usize], &p[10usize..20usize], &sc_i64[0usize..10usize])
  fe_pack(out32, &sc_i64[20usize..30usize])
  out32[31usize] = out32[31usize] ^ (fe_is_neg_sc(&sc_i64[10usize..20usize], buf32) << 7u8)
}

fn ed_y_is_canonical(s32: &[u8]) -> bool {
  if s32.len() < 32usize { return false }
  let top: u8 = s32[31usize] & 127u8
  if top < 0x7fu8 { return true }
  for i in 1usize..31usize {
    if s32[i] < 0xffu8 { return true }
  }
  s32[0usize] < 0xedu8
}

fn ed25519_pk_is_small_order(pk32: &[u8]) -> bool {
  if pk32.len() < 32usize { return true }
  let l0: u64 = read_u64_le(pk32, 0usize)
  let l1: u64 = read_u64_le(pk32, 8usize)
  let l2: u64 = read_u64_le(pk32, 16usize)
  let l3: u64 = read_u64_le(pk32, 24usize) & 0x7fffffffffffffffu64
  let d1: u64 = (l0 ^ 1u64) | l1 | l2 | l3
  let d2: u64 = (l0 ^ 0xffffffffffffffecu64) | (l1 ^ 0xffffffffffffffffu64) | (l2 ^ 0xffffffffffffffffu64) | (l3 ^ 0x7fffffffffffffffu64)
  let d4: u64 = l0 | l1 | l2 | l3
  let d8a: u64 = (l0 ^ 0x4fd84d3d706a17c7u64) | (l1 ^ 0x0f67100d760b3cbau64) | (l2 ^ 0xc6cc392cfa53202au64) | (l3 ^ 0x7a03ac9277fdc74eu64)
  let d8b: u64 = (l0 ^ 0xb027b2c28f95e826u64) | (l1 ^ 0xf098eff289f4c345u64) | (l2 ^ 0x3933c6d305acdfd5u64) | (l3 ^ 0x05fc536d880238b1u64)
  d1 == 0u64 || d2 == 0u64 || d4 == 0u64 || d8a == 0u64 || d8b == 0u64
}

fn ge_unpack_neg_sc(out: &mut [i64], s32: &[u8], sc: &mut [i64], buf32: &mut [u8]) -> i32 {
  if !ed_y_is_canonical(s32) { return ERR_SIG_INVALID }
  if sc.len() < 240usize || out.len() < 40usize || s32.len() < 32usize { return ERR_BUF_TOO_SMALL }
  // Inline ed_set_d(&mut sc[100..110]) and ed_set_sqrtm1(&mut sc[110..120]) so zero unproven slice requires_call
  sc[100] = 56195235i64; sc[101] = 13857412i64; sc[102] = 51736253i64; sc[103] = 6949390i64; sc[104] = 114729i64
  sc[105] = 24766616i64; sc[106] = 60832955i64; sc[107] = 30306712i64; sc[108] = 48412415i64; sc[109] = 21499315i64
  sc[110] = 34513072i64; sc[111] = 25610706i64; sc[112] = 9377949i64; sc[113] = 3500415i64; sc[114] = 12389472i64
  sc[115] = 33281959i64; sc[116] = 41962654i64; sc[117] = 31548777i64; sc[118] = 326685i64; sc[119] = 11406482i64
  fe_unpack(&mut sc[10usize..20usize], s32)
  fe_one(&mut sc[20usize..30usize])

  fe_sq(&mut sc[40usize..50usize], &sc[10usize..20usize])
  fe_mul(&mut sc[50usize..60usize], &sc[40usize..50usize], &sc[100usize..110usize])
  fe_sub(&mut sc[90usize..100usize], &sc[40usize..50usize], &sc[20usize..30usize])
  fe_copy(&mut sc[40usize..50usize], &sc[90usize..100usize])
  fe_add(&mut sc[90usize..100usize], &sc[50usize..60usize], &sc[20usize..30usize])
  fe_copy(&mut sc[50usize..60usize], &sc[90usize..100usize])

  fe_sq(&mut sc[90usize..100usize], &sc[50usize..60usize])
  fe_mul(&mut sc[60usize..70usize], &sc[90usize..100usize], &sc[50usize..60usize])
  fe_sq(&mut sc[0usize..10usize], &sc[60usize..70usize])
  fe_mul(&mut sc[90usize..100usize], &sc[0usize..10usize], &sc[50usize..60usize])
  fe_mul(&mut sc[0usize..10usize], &sc[90usize..100usize], &sc[40usize..50usize])

  fe_pow22523_sc(&mut sc[90usize..100usize], &sc[0usize..10usize], &mut sc[120usize..240usize])
  fe_mul(&mut sc[0usize..10usize], &sc[90usize..100usize], &sc[40usize..50usize])
  fe_mul(&mut sc[90usize..100usize], &sc[0usize..10usize], &sc[60usize..70usize])
  fe_copy(&mut sc[0usize..10usize], &sc[90usize..100usize])

  fe_sq(&mut sc[90usize..100usize], &sc[0usize..10usize])
  fe_mul(&mut sc[70usize..80usize], &sc[90usize..100usize], &sc[50usize..60usize])
  fe_sub(&mut sc[80usize..90usize], &sc[70usize..80usize], &sc[40usize..50usize])
  if !fe_is_zero_sc(&sc[80usize..90usize], buf32) {
    fe_add(&mut sc[80usize..90usize], &sc[70usize..80usize], &sc[40usize..50usize])
    if !fe_is_zero_sc(&sc[80usize..90usize], buf32) { return ERR_SIG_INVALID }
    fe_mul(&mut sc[90usize..100usize], &sc[0usize..10usize], &sc[110usize..120usize])
    fe_copy(&mut sc[0usize..10usize], &sc[90usize..100usize])
  }

  let sign_bit: u8 = s32[31usize] >> 7u8
  if fe_is_zero_sc(&sc[0usize..10usize], buf32) && sign_bit == 1u8 { return ERR_SIG_INVALID }
  if fe_is_neg_sc(&sc[0usize..10usize], buf32) == sign_bit {
    fe_neg(&mut sc[90usize..100usize], &sc[0usize..10usize])
    fe_copy(&mut sc[0usize..10usize], &sc[90usize..100usize])
  }
  fe_mul(&mut sc[30usize..40usize], &sc[0usize..10usize], &sc[10usize..20usize])
  for i in 0usize..40usize { out[i] = sc[i] }
  OK
}

fn slide_wnaf(r: &mut [i64], a32: &[u8]) -> i32 {
  if r.len() < 256usize || a32.len() < 32usize { return ERR_BUF_TOO_SMALL }
  for i in 0usize..256usize {
    r[i] = ((a32[i >> 3usize] >> ((i & 7usize) as u8)) & 1u8) as i64
  }
  for i in 0usize..256usize {
    if r[i] != 0i64 {
      let mut b: usize = 1usize
      while b <= 6usize && i + b < 256usize {
        if r[i + b] != 0i64 {
          let sh: i64 = r[i + b] << (b as i64)
          if r[i] + sh <= 15i64 {
            r[i] = r[i] + sh; r[i + b] = 0i64
          } else if r[i] - sh >= -15i64 {
            r[i] = r[i] - sh
            let mut k: usize = i + b
            while k < 256usize {
              if r[k] == 0i64 { r[k] = 1i64; break }
              r[k] = 0i64; k = k + 1usize
            }
          } else {
            break
          }
        }
        b = b + 1usize
      }
    }
  }
  OK
}

fn ge_double_scalarmult_vartime_sc(
  out: &mut [i64], a32: &[u8], a_pt: &[i64], b32: &[u8], bi_tbl: &[i64], ws: &mut [i64]
) -> i32 {
  if ws.len() < 1102usize || out.len() < 40usize || a32.len() < 32usize || b32.len() < 32usize { return ERR_BUF_TOO_SMALL }
  let sw_a: i32 = slide_wnaf(&mut ws[0usize..256usize], a32)
  if sw_a != OK { return sw_a }
  let sw_b: i32 = slide_wnaf(&mut ws[256usize..512usize], b32)
  if sw_b != OK { return sw_b }
  ws[512] = 112390470i64; ws[513] = 27714824i64; ws[514] = 103472506i64; ws[515] = 13898780i64; ws[516] = 229458i64
  ws[517] = 49533232i64; ws[518] = 121665910i64; ws[519] = 60613424i64; ws[520] = 96824830i64; ws[521] = 42998630i64

  ge_dbl(&mut ws[942usize..982usize], a_pt, &mut ws[522usize..622usize])
  ge_to_cached(&mut ws[1062usize..1102usize], &ws[942usize..982usize], &ws[512usize..522usize])
  ge_copy(&mut ws[982usize..1022usize], a_pt)
  for j in 0usize..8usize {
    let off: usize = 622usize + j * 40usize
    ge_to_cached(&mut ws[off..(off + 40usize)], &ws[982usize..1022usize], &ws[512usize..522usize])
    if j < 7usize {
      ge_add_cached(&mut ws[1022usize..1062usize], &ws[982usize..1022usize], &ws[1062usize..1102usize], &mut ws[522usize..622usize])
      ge_copy(&mut ws[982usize..1022usize], &ws[1022usize..1062usize])
    }
  }

  ge_id(&mut ws[982usize..1022usize])
  let mut started: bool = false
  for rev in 0usize..256usize {
    let i: usize = 255usize - rev
    let av: i64 = ws[i]; let bv: i64 = ws[256usize + i]
    if !started && av == 0i64 && bv == 0i64 { continue }
    if started {
      ge_dbl(&mut ws[1022usize..1062usize], &ws[982usize..1022usize], &mut ws[522usize..622usize])
      ge_copy(&mut ws[982usize..1022usize], &ws[1022usize..1062usize])
    }
    started = true
    if av > 0i64 {
      let idx: usize = 622usize + ((av >> 1i64) as usize) * 40usize
      ge_add_cached(&mut ws[1022usize..1062usize], &ws[982usize..1022usize], &ws[idx..(idx + 40usize)], &mut ws[522usize..622usize])
      ge_copy(&mut ws[982usize..1022usize], &ws[1022usize..1062usize])
    } else if av < 0i64 {
      let idx: usize = 622usize + (((0i64 - av) >> 1i64) as usize) * 40usize
      ge_sub_cached(&mut ws[1022usize..1062usize], &ws[982usize..1022usize], &ws[idx..(idx + 40usize)], &mut ws[522usize..622usize])
      ge_copy(&mut ws[982usize..1022usize], &ws[1022usize..1062usize])
    }
    if bv > 0i64 {
      let idx: usize = ((bv >> 1i64) as usize) * 40usize
      ge_add_cached(&mut ws[1022usize..1062usize], &ws[982usize..1022usize], &bi_tbl[idx..(idx + 40usize)], &mut ws[522usize..622usize])
      ge_copy(&mut ws[982usize..1022usize], &ws[1022usize..1062usize])
    } else if bv < 0i64 {
      let idx: usize = (((0i64 - bv) >> 1i64) as usize) * 40usize
      ge_sub_cached(&mut ws[1022usize..1062usize], &ws[982usize..1022usize], &bi_tbl[idx..(idx + 40usize)], &mut ws[522usize..622usize])
      ge_copy(&mut ws[982usize..1022usize], &ws[1022usize..1062usize])
    }
  }
  ge_copy(out, &ws[982usize..1022usize])
  OK
}

fn mod_l_sc(r_out: &mut [u8], x64: &mut [i64], lv: &mut [i64]) -> i32 {
  if r_out.len() < 32usize || x64.len() < 64usize || lv.len() < 32usize { return ERR_BUF_TOO_SMALL }
  lv[0] = 0xedi64; lv[1] = 0xd3i64; lv[2] = 0xf5i64; lv[3] = 0x5ci64
  lv[4] = 0x1ai64; lv[5] = 0x63i64; lv[6] = 0x12i64; lv[7] = 0x58i64
  lv[8] = 0xd6i64; lv[9] = 0x9ci64; lv[10] = 0xf7i64; lv[11] = 0xa2i64
  lv[12] = 0xdei64; lv[13] = 0xf9i64; lv[14] = 0xdei64; lv[15] = 0x14i64
  for i in 16usize..31usize { lv[i] = 0i64 }
  lv[31] = 0x10i64

  for k in 0usize..32usize {
    let i: usize = 63usize - k
    let mut carry: i64 = 0i64
    for j in (i - 32usize)..(i - 12usize) {
      x64[j] = x64[j] + carry - 16i64 * x64[i] * lv[j - (i - 32usize)]
      carry = (x64[j] + 128i64) >> 8i64
      x64[j] = x64[j] - (carry << 8i64)
    }
    x64[i - 12usize] = x64[i - 12usize] + carry
    x64[i] = 0i64
  }
  let mut carry2: i64 = 0i64
  for j in 0usize..32usize {
    x64[j] = x64[j] + carry2 - (x64[31usize] >> 4i64) * lv[j]
    carry2 = x64[j] >> 8i64
    x64[j] = x64[j] & 255i64
  }
  for j in 0usize..32usize { x64[j] = x64[j] - carry2 * lv[j] }
  for i in 0usize..32usize {
    x64[i + 1usize] = x64[i + 1usize] + (x64[i] >> 8i64)
    r_out[i] = (x64[i] & 255i64) as u8
  }
  OK
}

fn sc_reduce64_sc(h64: &mut [u8], x64: &mut [i64], lv: &mut [i64], out32: &mut [u8]) -> i32 {
  if h64.len() < 64usize || x64.len() < 64usize || lv.len() < 32usize || out32.len() < 32usize { return ERR_BUF_TOO_SMALL }
  for i in 0usize..64usize { x64[i] = h64[i] as i64 }
  for i in 0usize..64usize { h64[i] = 0u8 }
  let ml_rc: i32 = mod_l_sc(out32, x64, lv)
  if ml_rc != OK { return ml_rc }
  for i in 0usize..32usize { h64[i] = out32[i] }
  OK
}

fn sc_is_canonical(s32: &[u8]) -> bool {
  if s32.len() < 32usize { return false }
  if s32[31usize] < 0x10u8 { return true }
  if s32[31usize] > 0x10u8 { return false }
  for rev in 0usize..15usize {
    if s32[30usize - rev] != 0u8 { return false }
  }
  if s32[15usize] != 0x14u8 { return s32[15usize] < 0x14u8 }
  if s32[14usize] != 0xdeu8 { return s32[14usize] < 0xdeu8 }
  if s32[13usize] != 0xf9u8 { return s32[13usize] < 0xf9u8 }
  if s32[12usize] != 0xdeu8 { return s32[12usize] < 0xdeu8 }
  if s32[11usize] != 0xa2u8 { return s32[11usize] < 0xa2u8 }
  if s32[10usize] != 0xf7u8 { return s32[10usize] < 0xf7u8 }
  if s32[9usize] != 0x9cu8 { return s32[9usize] < 0x9cu8 }
  if s32[8usize] != 0xd6u8 { return s32[8usize] < 0xd6u8 }
  if s32[7usize] != 0x58u8 { return s32[7usize] < 0x58u8 }
  if s32[6usize] != 0x12u8 { return s32[6usize] < 0x12u8 }
  if s32[5usize] != 0x63u8 { return s32[5usize] < 0x63u8 }
  if s32[4usize] != 0x1au8 { return s32[4usize] < 0x1au8 }
  if s32[3usize] != 0x5cu8 { return s32[3usize] < 0x5cu8 }
  if s32[2usize] != 0xf5u8 { return s32[2usize] < 0xf5u8 }
  if s32[1usize] != 0xd3u8 { return s32[1usize] < 0xd3u8 }
  s32[0usize] < 0xedu8
}

fn ed25519_public_key_sc(
  pk32: &mut [u8], sk32: &[u8], sha512_k: &[u64], base_tbl: &[i64],
  ws_i64: &mut [i64], ws_u64: &mut [u64], ws_u8: &mut [u8]
) -> i32 {
  if pk32.len() < 32usize || ws_i64.len() < 380usize || ws_u8.len() < 352usize { return ERR_BUF_TOO_SMALL }
  sha512_4chunks_sc(sk32, 32usize, sk32, 0usize, sk32, 0usize, sk32, 0usize, sha512_k, &mut ws_u8[128usize..192usize], ws_u64, &mut ws_u8[0usize..128usize])
  ws_u8[128usize] = ws_u8[128usize] & 248u8
  ws_u8[159usize] = (ws_u8[159usize] & 127u8) | 64u8
  let gs_rc: i32 = ge_scalarmult_base_sc(&mut ws_i64[0usize..40usize], &ws_u8[128usize..160usize], base_tbl, &mut ws_i64[80usize..380usize])
  if gs_rc != OK { return gs_rc }
  ge_pack_sc(pk32, &ws_i64[0usize..40usize], &mut ws_i64[80usize..230usize], &mut ws_u8[320usize..352usize])
  OK
}

fn ed25519_sign_2part_sc(
  sig64: &mut [u8], sk32: &[u8], pk32: &[u8],
  m1: &[u8], l1: usize, m2: &[u8], l2: usize,
  sha512_k: &[u64], base_tbl: &[i64],
  ws_i64: &mut [i64], ws_u64: &mut [u64], ws_u8: &mut [u8]
) -> i32 {
  if sig64.len() < 64usize || ws_i64.len() < 380usize || ws_u8.len() < 352usize { return ERR_BUF_TOO_SMALL }
  sha512_4chunks_sc(sk32, 32usize, sk32, 0usize, sk32, 0usize, sk32, 0usize, sha512_k, &mut ws_u8[128usize..192usize], ws_u64, &mut ws_u8[0usize..128usize])
  ws_u8[128usize] = ws_u8[128usize] & 248u8
  ws_u8[159usize] = (ws_u8[159usize] & 127u8) | 64u8

  sha512_4chunks_sc(&ws_u8[160usize..192usize], 32usize, m1, l1, m2, l2, m2, 0usize, sha512_k, &mut ws_u8[192usize..256usize], ws_u64, &mut ws_u8[0usize..128usize])
  let sr1: i32 = sc_reduce64_sc(&mut ws_u8[192usize..256usize], &mut ws_i64[80usize..144usize], &mut ws_i64[144usize..176usize], &mut ws_u8[320usize..352usize])
  if sr1 != OK { return sr1 }

  let gs2: i32 = ge_scalarmult_base_sc(&mut ws_i64[0usize..40usize], &ws_u8[192usize..224usize], base_tbl, &mut ws_i64[80usize..380usize])
  if gs2 != OK { return gs2 }
  ge_pack_sc(&mut sig64[0usize..32usize], &ws_i64[0usize..40usize], &mut ws_i64[80usize..230usize], &mut ws_u8[320usize..352usize])

  sha512_4chunks_sc(&sig64[0usize..32usize], 32usize, pk32, 32usize, m1, l1, m2, l2, sha512_k, &mut ws_u8[256usize..320usize], ws_u64, &mut ws_u8[0usize..128usize])
  let sr2: i32 = sc_reduce64_sc(&mut ws_u8[256usize..320usize], &mut ws_i64[80usize..144usize], &mut ws_i64[144usize..176usize], &mut ws_u8[320usize..352usize])
  if sr2 != OK { return sr2 }

  for i in 0usize..64usize { ws_i64[80usize + i] = 0i64 }
  for i in 0usize..32usize { ws_i64[80usize + i] = ws_u8[192usize + i] as i64 }
  for i in 0usize..32usize {
    let hi: i64 = ws_u8[256usize + i] as i64
    for j in 0usize..32usize {
      ws_i64[80usize + i + j] = ws_i64[80usize + i + j] + hi * (ws_u8[128usize + j] as i64)
    }
  }
  let ml2: i32 = mod_l_sc(&mut ws_u8[320usize..352usize], &mut ws_i64[80usize..144usize], &mut ws_i64[144usize..176usize])
  if ml2 != OK { return ml2 }
  for i in 0usize..32usize { sig64[32usize + i] = ws_u8[320usize + i] }
  OK
}

fn ed25519_verify_2part_sc(
  pk32: &[u8],
  m1: &[u8], l1: usize, m2: &[u8], l2: usize,
  sig64: &[u8],
  sha512_k: &[u64], bi_tbl: &[i64],
  ws_i64: &mut [i64], ws_u64: &mut [u64], ws_u8: &mut [u8]
) -> i32 {
  if pk32.len() < 32usize || sig64.len() < 64usize || ws_i64.len() < 1190usize || ws_u8.len() < 448usize { return ERR_BUF_TOO_SMALL }
  for i in 0usize..32usize {
    ws_u8[352usize + i] = sig64[i]
    ws_u8[384usize + i] = sig64[32usize + i]
  }
  if !sc_is_canonical(&ws_u8[384usize..416usize]) { return ERR_SIG_INVALID }
  if ed25519_pk_is_small_order(pk32) { return ERR_SIG_INVALID }
  let gu_rc: i32 = ge_unpack_neg_sc(&mut ws_i64[0usize..40usize], pk32, &mut ws_i64[80usize..320usize], &mut ws_u8[320usize..352usize])
  if gu_rc != OK { return gu_rc }
  sha512_4chunks_sc(&ws_u8[352usize..384usize], 32usize, pk32, 32usize, m1, l1, m2, l2, sha512_k, &mut ws_u8[256usize..320usize], ws_u64, &mut ws_u8[0usize..128usize])
  let sr3: i32 = sc_reduce64_sc(&mut ws_u8[256usize..320usize], &mut ws_i64[80usize..144usize], &mut ws_i64[144usize..176usize], &mut ws_u8[320usize..352usize])
  if sr3 != OK { return sr3 }

  let gd_rc: i32 = ge_double_scalarmult_vartime_sc(
    &mut ws_i64[40usize..80usize],
    &ws_u8[256usize..288usize], &ws_i64[0usize..40usize],
    &ws_u8[384usize..416usize], bi_tbl,
    &mut ws_i64[80usize..1190usize]
  )
  if gd_rc != OK { return gd_rc }
  ge_pack_sc(&mut ws_u8[416usize..448usize], &ws_i64[40usize..80usize], &mut ws_i64[80usize..230usize], &mut ws_u8[320usize..352usize])
  if ct_eq(&ws_u8[416usize..448usize], &ws_u8[352usize..384usize], 32usize) { OK } else { ERR_SIG_INVALID }
}

// ============================================================================
// 7. Strict RFC 8949 Canonical CBOR / RFC 9052 COSE Ed25519 Key Decoder
// ============================================================================

// Reads canonical CBOR head: out[0]=major, out[1]=arg, out[2]=next_pos. Returns OK or error.
fn cbor_read_head_strict(buf: &[u8], pos: usize, end: usize, out: &mut [u64]) -> i32 {
  if pos >= end || end > buf.len() || out.len() < 3usize { return ERR_CBOR_SYNTAX }
  let ib: u8 = buf[pos]
  let major: u64 = ((ib >> 5u8) & 7u8) as u64
  let ai: u8 = ib & 31u8
  if ai < 24u8 {
    out[0] = major; out[1] = ai as u64; out[2] = (pos + 1usize) as u64
    return OK
  }
  if ai == 24u8 {
    if pos + 2usize > end { return ERR_CBOR_SYNTAX }
    let v: u64 = buf[pos + 1usize] as u64
    if v < 24u64 { return ERR_CBOR_NONCANON }
    out[0] = major; out[1] = v; out[2] = (pos + 2usize) as u64
    return OK
  }
  if ai == 25u8 {
    if pos + 3usize > end { return ERR_CBOR_SYNTAX }
    let v: u64 = ((buf[pos + 1usize] as u64) << 8u64) | (buf[pos + 2usize] as u64)
    if v < 256u64 { return ERR_CBOR_NONCANON }
    out[0] = major; out[1] = v; out[2] = (pos + 3usize) as u64
    return OK
  }
  if ai == 26u8 {
    if pos + 5usize > end { return ERR_CBOR_SYNTAX }
    let v: u64 = read_u32_be(buf, pos + 1usize) as u64
    if v < 65536u64 { return ERR_CBOR_NONCANON }
    out[0] = major; out[1] = v; out[2] = (pos + 5usize) as u64
    return OK
  }
  if ai == 27u8 {
    if pos + 9usize > end { return ERR_CBOR_SYNTAX }
    let v: u64 = read_u64_be(buf, pos + 1usize)
    if v < 4294967296u64 { return ERR_CBOR_NONCANON }
    out[0] = major; out[1] = v; out[2] = (pos + 9usize) as u64
    return OK
  }
  ERR_CBOR_SYNTAX
}

fn cbor_decode_signed_small(major: u64, arg: u64, ok_out: &mut [u64]) -> i64 {
  if major == 0u64 && arg <= 1000u64 {
    ok_out[0] = 1u64
    return arg as i64
  }
  if major == 1u64 && arg <= 1000u64 {
    ok_out[0] = 1u64
    return -1i64 - (arg as i64)
  }
  ok_out[0] = 0u64
  0i64
}

// Strict canonical CBOR/COSE Ed25519 public key decoder:
// Expects exact map { 1: 1 (OKP), 3: -8 (EdDSA), -1: 6 (Ed25519), -2: bstr(32) }
// Rejects trailing bytes, duplicate keys, non-canonical ints, bad types, unknown keys,
// non-canonical Ed25519 y, and all 8 small-order Ed25519 torsion keys!
// Returns consumed end offset in end_out[0] if allow_trailing=true (used inside AT data),
// or rejects trailing bytes if allow_trailing=false.
fn cose_decode_ed25519_sc(
  buf: &[u8], start: usize, end: usize,
  allow_trailing: bool,
  pk32_out: &mut [u8],
  end_out: &mut [usize],
  hd: &mut [u64]
) -> i32 {
  if start >= end || end > buf.len() || pk32_out.len() < 32usize || end_out.len() < 1usize || hd.len() < 4usize {
    return ERR_CBOR_SYNTAX
  }
  let rc0: i32 = cbor_read_head_strict(buf, start, end, hd)
  if rc0 != OK { return rc0 }
  if hd[0] != 5u64 { return ERR_COSE_KEY }
  let n_pairs: u64 = hd[1]
  if n_pairs != 4u64 { return ERR_COSE_KEY }
  let mut pos: usize = hd[2] as usize

  let mut seen: u32 = 0u32
  for _p in 0usize..4usize {
    let rck: i32 = cbor_read_head_strict(buf, pos, end, hd)
    if rck != OK { return rck }
    pos = hd[2] as usize
    let k_ok_slice: &mut [u64] = &mut hd[3usize..4usize]
    let key_i: i64 = cbor_decode_signed_small(hd[0], hd[1], k_ok_slice)
    if k_ok_slice[0] == 0u64 { return ERR_COSE_KEY }

    if key_i == 1i64 {
      if (seen & 1u32) != 0u32 { return ERR_CBOR_DUP_KEY }
      seen = seen | 1u32
      let rcv: i32 = cbor_read_head_strict(buf, pos, end, hd)
      if rcv != OK { return rcv }
      pos = hd[2] as usize
      if hd[0] != 0u64 || hd[1] != 1u64 { return ERR_COSE_KEY }
    } else if key_i == 3i64 {
      if (seen & 2u32) != 0u32 { return ERR_CBOR_DUP_KEY }
      seen = seen | 2u32
      let rcv: i32 = cbor_read_head_strict(buf, pos, end, hd)
      if rcv != OK { return rcv }
      pos = hd[2] as usize
      // -8 in CBOR negative int is major=1, arg=7
      if hd[0] != 1u64 || hd[1] != 7u64 { return ERR_COSE_KEY }
    } else if key_i == -1i64 {
      if (seen & 4u32) != 0u32 { return ERR_CBOR_DUP_KEY }
      seen = seen | 4u32
      let rcv: i32 = cbor_read_head_strict(buf, pos, end, hd)
      if rcv != OK { return rcv }
      pos = hd[2] as usize
      if hd[0] != 0u64 || hd[1] != 6u64 { return ERR_COSE_KEY }
    } else if key_i == -2i64 {
      if (seen & 8u32) != 0u32 { return ERR_CBOR_DUP_KEY }
      seen = seen | 8u32
      let rcv: i32 = cbor_read_head_strict(buf, pos, end, hd)
      if rcv != OK { return rcv }
      pos = hd[2] as usize
      if hd[0] != 2u64 || hd[1] != 32u64 { return ERR_COSE_KEY }
      if pos + 32usize > end { return ERR_CBOR_SYNTAX }
      for i in 0usize..32usize { pk32_out[i] = buf[pos + i] }
      pos = pos + 32usize
    } else {
      return ERR_COSE_KEY
    }
  }

  if seen != 15u32 { return ERR_COSE_KEY }
  if !allow_trailing && pos != end { return ERR_CBOR_TRAILING }
  if !ed_y_is_canonical(pk32_out) { return ERR_COSE_KEY }
  if ed25519_pk_is_small_order(pk32_out) { return ERR_SMALL_ORDER_PK }
  end_out[0] = pos
  OK
}

// Canonical CBOR encode for Ed25519 COSE_Key (always 42 bytes: a4 01 01 03 27 20 06 21 58 20 <32B>)
fn cose_encode_ed25519(pk32: &[u8], out42: &mut [u8]) -> usize {
  if pk32.len() < 32usize || out42.len() < 42usize { return 0usize }
  out42[0] = 0xa4u8; out42[1] = 0x01u8; out42[2] = 0x01u8
  out42[3] = 0x03u8; out42[4] = 0x27u8
  out42[5] = 0x20u8; out42[6] = 0x06u8
  out42[7] = 0x21u8; out42[8] = 0x58u8; out42[9] = 0x20u8
  for i in 0usize..32usize { out42[10usize + i] = pk32[i] }
  42usize
}

// Iterative strict CBOR item validator (for optional WebAuthn ED extensions map, depth <= 16)
fn cbor_skip_strict(buf: &[u8], start: usize, end: usize, end_out: &mut [usize], hd: &mut [u64]) -> i32 {
  if start >= end || end > buf.len() || end_out.len() < 1usize || hd.len() < 3usize { return ERR_CBOR_SYNTAX }
  region cr {
    let mut rem_items = alloc<u64>(20usize) in cr
    let mut is_map = alloc<u8>(20usize) in cr
    let mut need_val = alloc<u8>(20usize) in cr
    let mut prev_ks = alloc<usize>(20usize) in cr
    let mut prev_ke = alloc<usize>(20usize) in cr
    let mut has_prev = alloc<u8>(20usize) in cr
    let mut key_start = alloc<usize>(20usize) in cr

    let mut sp: usize = 0usize
    rem_items[0] = 1u64; is_map[0] = 0u8; need_val[0] = 0u8; has_prev[0] = 0u8
    let mut pos: usize = start

    while true {
      if sp >= 16usize { return ERR_CBOR_SYNTAX }
      if rem_items[sp] == 0u64 {
        if sp == 0usize {
          end_out[0] = pos
          return OK
        }
        sp = sp - 1usize
        if sp >= 16usize { return ERR_CBOR_SYNTAX }
        if is_map[sp] == 1u8 && need_val[sp] == 1u8 {
          // Just finished parsing a map key
          let ks: usize = key_start[sp]
          let ke: usize = pos
          if has_prev[sp] == 1u8 && (ke - ks) == (prev_ke[sp] - prev_ks[sp]) && ct_eq_off(buf, ks, buf, prev_ks[sp], ke - ks) {
            return ERR_CBOR_DUP_KEY
          }
          prev_ks[sp] = ks; prev_ke[sp] = ke; has_prev[sp] = 1u8
          need_val[sp] = 2u8
        } else if is_map[sp] == 1u8 && need_val[sp] == 2u8 {
          need_val[sp] = 0u8
        }
        continue
      }

      if is_map[sp] == 1u8 && need_val[sp] == 0u8 {
        key_start[sp] = pos
        need_val[sp] = 1u8
      }
      rem_items[sp] = rem_items[sp] - 1u64

      let rc: i32 = cbor_read_head_strict(buf, pos, end, hd)
      if rc != OK { return rc }
      let major: u64 = hd[0]
      let arg: u64 = hd[1]
      pos = hd[2] as usize

      if major == 0u64 || major == 1u64 {
        // primitive int
      } else if major == 2u64 || major == 3u64 {
        if arg > ((end - pos) as u64) { return ERR_CBOR_SYNTAX }
        pos = pos + (arg as usize)
      } else if major == 4u64 {
        if arg > 128u64 || sp + 1usize >= 16usize { return ERR_CBOR_SYNTAX }
        if arg > 0u64 {
          sp = sp + 1usize
          if sp >= 16usize { return ERR_CBOR_SYNTAX }
          rem_items[sp] = arg; is_map[sp] = 0u8; need_val[sp] = 0u8; has_prev[sp] = 0u8
          continue
        }
      } else if major == 5u64 {
        if arg > 64u64 || sp + 1usize >= 16usize { return ERR_CBOR_SYNTAX }
        if arg > 0u64 {
          sp = sp + 1usize
          if sp >= 16usize { return ERR_CBOR_SYNTAX }
          rem_items[sp] = arg * 2u64; is_map[sp] = 1u8; need_val[sp] = 0u8; has_prev[sp] = 0u8
          continue
        }
      } else if major == 7u64 {
        if arg < 20u64 || arg > 23u64 { return ERR_CBOR_SYNTAX }
      } else {
        return ERR_CBOR_SYNTAX
      }

      if sp >= 16usize { return ERR_CBOR_SYNTAX }
      if is_map[sp] == 1u8 && need_val[sp] == 1u8 {
        let ks: usize = key_start[sp]
        let ke: usize = pos
        if has_prev[sp] == 1u8 && (ke - ks) == (prev_ke[sp] - prev_ks[sp]) && ct_eq_off(buf, ks, buf, prev_ks[sp], ke - ks) {
          return ERR_CBOR_DUP_KEY
        }
        prev_ks[sp] = ks; prev_ke[sp] = ke; has_prev[sp] = 1u8
        need_val[sp] = 2u8
      } else if is_map[sp] == 1u8 && need_val[sp] == 2u8 {
        need_val[sp] = 0u8
      }
    }
    return ERR_CBOR_SYNTAX
  }
}

// ============================================================================
// 8. Strict RFC 8259 clientDataJSON Parser (Rejects Dup Keys & Trailing Junk)
// ============================================================================

fn json_skip_ws(buf: &[u8], pos_in: usize, end: usize) -> usize {
  let mut p: usize = pos_in
  while p < end {
    let c: u8 = buf[p]
    if c == 32u8 || c == 9u8 || c == 10u8 || c == 13u8 { p = p + 1usize } else { break }
  }
  p
}

// Parse JSON string starting at opening '"'; decodes into out[0..cap].
// res_out[0] = decoded len, res_out[1] = next_pos after closing '"'.
fn json_parse_string(buf: &[u8], start: usize, end: usize, out: &mut [u8], cap: usize, res_out: &mut [usize]) -> i32 {
  if start >= end || end > buf.len() || buf[start] != 34u8 || cap > out.len() || res_out.len() < 2usize {
    return ERR_JSON_SYNTAX
  }
  let mut p: usize = start + 1usize
  let mut w: usize = 0usize
  while p < end {
    let c: u8 = buf[p]
    if c == 34u8 {
      res_out[0] = w
      res_out[1] = p + 1usize
      return OK
    }
    if c < 32u8 { return ERR_JSON_SYNTAX }
    if c == 92u8 {
      p = p + 1usize
      if p >= end { return ERR_JSON_SYNTAX }
      let e: u8 = buf[p]
      if e == 34u8 || e == 92u8 || e == 47u8 {
        if w >= cap { return ERR_JSON_SYNTAX }
        out[w] = e; w = w + 1usize; p = p + 1usize
      } else if e == 98u8 {
        if w >= cap { return ERR_JSON_SYNTAX }
        out[w] = 8u8; w = w + 1usize; p = p + 1usize
      } else if e == 102u8 {
        if w >= cap { return ERR_JSON_SYNTAX }
        out[w] = 12u8; w = w + 1usize; p = p + 1usize
      } else if e == 110u8 {
        if w >= cap { return ERR_JSON_SYNTAX }
        out[w] = 10u8; w = w + 1usize; p = p + 1usize
      } else if e == 114u8 {
        if w >= cap { return ERR_JSON_SYNTAX }
        out[w] = 13u8; w = w + 1usize; p = p + 1usize
      } else if e == 116u8 {
        if w >= cap { return ERR_JSON_SYNTAX }
        out[w] = 9u8; w = w + 1usize; p = p + 1usize
      } else if e == 117u8 {
        if p + 4usize >= end { return ERR_JSON_SYNTAX }
        let h0: i32 = hex_nibble(buf[p + 1usize]); let h1: i32 = hex_nibble(buf[p + 2usize])
        let h2: i32 = hex_nibble(buf[p + 3usize]); let h3: i32 = hex_nibble(buf[p + 4usize])
        if h0 < 0i32 || h1 < 0i32 || h2 < 0i32 || h3 < 0i32 { return ERR_JSON_SYNTAX }
        let cp: u32 = ((h0 as u32) << 12u32) | ((h1 as u32) << 8u32) | ((h2 as u32) << 4u32) | (h3 as u32)
        p = p + 5usize
        let mut full_cp: u32 = cp
        if cp >= 0xd800u32 && cp <= 0xdbffu32 {
          if p + 5usize >= end || buf[p] != 92u8 || buf[p + 1usize] != 117u8 { return ERR_JSON_SYNTAX }
          let l0: i32 = hex_nibble(buf[p + 2usize]); let l1: i32 = hex_nibble(buf[p + 3usize])
          let l2: i32 = hex_nibble(buf[p + 4usize]); let l3: i32 = hex_nibble(buf[p + 5usize])
          if l0 < 0i32 || l1 < 0i32 || l2 < 0i32 || l3 < 0i32 { return ERR_JSON_SYNTAX }
          let lo: u32 = ((l0 as u32) << 12u32) | ((l1 as u32) << 8u32) | ((l2 as u32) << 4u32) | (l3 as u32)
          if lo < 0xdc00u32 || lo > 0xdfffu32 { return ERR_JSON_SYNTAX }
          full_cp = 0x10000u32 + ((cp - 0xd800u32) << 10u32) + (lo - 0xdc00u32)
          p = p + 6usize
        } else if cp >= 0xdc00u32 && cp <= 0xdfffu32 {
          return ERR_JSON_SYNTAX
        }
        if full_cp < 0x80u32 {
          if w >= cap { return ERR_JSON_SYNTAX }
          out[w] = full_cp as u8; w = w + 1usize
        } else if full_cp < 0x800u32 {
          if w + 2usize > cap { return ERR_JSON_SYNTAX }
          out[w] = (0xc0u32 | (full_cp >> 6u32)) as u8
          out[w + 1usize] = (0x80u32 | (full_cp & 0x3fu32)) as u8
          w = w + 2usize
        } else if full_cp < 0x10000u32 {
          if w + 3usize > cap { return ERR_JSON_SYNTAX }
          out[w] = (0xe0u32 | (full_cp >> 12u32)) as u8
          out[w + 1usize] = (0x80u32 | ((full_cp >> 6u32) & 0x3fu32)) as u8
          out[w + 2usize] = (0x80u32 | (full_cp & 0x3fu32)) as u8
          w = w + 3usize
        } else {
          if w + 4usize > cap { return ERR_JSON_SYNTAX }
          out[w] = (0xf0u32 | (full_cp >> 18u32)) as u8
          out[w + 1usize] = (0x80u32 | ((full_cp >> 12u32) & 0x3fu32)) as u8
          out[w + 2usize] = (0x80u32 | ((full_cp >> 6u32) & 0x3fu32)) as u8
          out[w + 3usize] = (0x80u32 | (full_cp & 0x3fu32)) as u8
          w = w + 4usize
        }
      } else {
        return ERR_JSON_SYNTAX
      }
    } else {
      if w >= cap { return ERR_JSON_SYNTAX }
      out[w] = c; w = w + 1usize; p = p + 1usize
    }
  }
  ERR_JSON_SYNTAX
}

fn is_bytes_4(buf: &[u8], p: usize, a: u8, b: u8, c: u8, d: u8) -> bool {
  p + 4usize <= buf.len() && buf[p] == a && buf[p + 1usize] == b && buf[p + 2usize] == c && buf[p + 3usize] == d
}

fn is_bytes_5(buf: &[u8], p: usize, a: u8, b: u8, c: u8, d: u8, e: u8) -> bool {
  p + 5usize <= buf.len() && buf[p] == a && buf[p + 1usize] == b && buf[p + 2usize] == c && buf[p + 3usize] == d && buf[p + 4usize] == e
}

fn is_lit_type(b: &[u8], n: usize) -> bool { n == 4usize && is_bytes_4(b, 0usize, 116u8, 121u8, 112u8, 101u8) }
fn is_lit_origin(b: &[u8], n: usize) -> bool {
  n == 6usize && is_bytes_4(b, 0usize, 111u8, 114u8, 105u8, 103u8) && b[4] == 105u8 && b[5] == 110u8
}
fn is_lit_challenge(b: &[u8], n: usize) -> bool {
  n == 9usize && is_bytes_4(b, 0usize, 99u8, 104u8, 97u8, 108u8) && is_bytes_5(b, 4usize, 108u8, 101u8, 110u8, 103u8, 101u8)
}
fn is_lit_cross_origin(b: &[u8], n: usize) -> bool {
  n == 11usize && is_bytes_5(b, 0usize, 99u8, 114u8, 111u8, 115u8, 115u8) &&
  is_bytes_4(b, 5usize, 79u8, 114u8, 105u8, 103u8) && b[9] == 105u8 && b[10] == 110u8
}
fn is_lit_webauthn_get(b: &[u8], n: usize) -> bool {
  n == 12usize && is_bytes_4(b, 0usize, 119u8, 101u8, 98u8, 97u8) &&
  is_bytes_4(b, 4usize, 117u8, 116u8, 104u8, 110u8) && is_bytes_4(b, 8usize, 46u8, 103u8, 101u8, 116u8)
}

// Iterative strict JSON value skipper (rejects nested duplicate keys & invalid syntax, depth <= 16)
fn json_skip_value(buf: &[u8], start: usize, end: usize, scratch: &mut [u8], res_out: &mut [usize]) -> i32 {
  if start >= end || end > buf.len() || res_out.len() < 2usize { return ERR_JSON_SYNTAX }
  region jr {
    // stack frames: kind (1=object, 2=array), key hashes per frame (16 * 16 = 256 u64s), nkeys per frame
    let mut kind = alloc<u8>(20usize) in jr
    let mut nkeys = alloc<usize>(20usize) in jr
    let mut kh = alloc<u64>(20usize * 16usize) in jr
    let mut sp: usize = 0usize
    let mut p: usize = json_skip_ws(buf, start, end)
    let mut expect_val: bool = true

    while true {
      if sp >= 16usize { return ERR_JSON_SYNTAX }
      if expect_val {
        p = json_skip_ws(buf, p, end)
        if p >= end { return ERR_JSON_SYNTAX }
        let c: u8 = buf[p]
        if c == 34u8 {
          let rc: i32 = json_parse_string(buf, p, end, scratch, scratch.len(), res_out)
          if rc != OK { return rc }
          p = res_out[1]
          expect_val = false
        } else if c == 123u8 {
          p = json_skip_ws(buf, p + 1usize, end)
          if p < end && buf[p] == 125u8 {
            p = p + 1usize
            expect_val = false
          } else {
            if sp + 1usize >= 16usize { return ERR_JSON_SYNTAX }
            sp = sp + 1usize
            kind[sp] = 1u8; nkeys[sp] = 0usize
            if p >= end || buf[p] != 34u8 { return ERR_JSON_SYNTAX }
            let rck: i32 = json_parse_string(buf, p, end, scratch, scratch.len(), res_out)
            if rck != OK { return rck }
            let h: u64 = fnv1a_bytes_seed(FNV_OFFSET, scratch, 0usize, res_out[0])
            kh[sp * 16usize] = h; nkeys[sp] = 1usize
            p = json_skip_ws(buf, res_out[1], end)
            if p >= end || buf[p] != 58u8 { return ERR_JSON_SYNTAX }
            p = p + 1usize
            expect_val = true
          }
        } else if c == 91u8 {
          p = json_skip_ws(buf, p + 1usize, end)
          if p < end && buf[p] == 93u8 {
            p = p + 1usize
            expect_val = false
          } else {
            if sp + 1usize >= 16usize { return ERR_JSON_SYNTAX }
            sp = sp + 1usize
            kind[sp] = 2u8; nkeys[sp] = 0usize
            expect_val = true
          }
        } else if c == 116u8 {
          if p + 4usize <= end && is_bytes_4(buf, p, 116u8, 114u8, 117u8, 101u8) { p = p + 4usize; expect_val = false }
          else { return ERR_JSON_SYNTAX }
        } else if c == 102u8 {
          if p + 5usize <= end && is_bytes_5(buf, p, 102u8, 97u8, 108u8, 115u8, 101u8) { p = p + 5usize; expect_val = false }
          else { return ERR_JSON_SYNTAX }
        } else if c == 110u8 {
          if p + 4usize <= end && is_bytes_4(buf, p, 110u8, 117u8, 108u8, 108u8) { p = p + 4usize; expect_val = false }
          else { return ERR_JSON_SYNTAX }
        } else if c == 45u8 || (c >= 48u8 && c <= 57u8) {
          if buf[p] == 45u8 { p = p + 1usize; if p >= end { return ERR_JSON_SYNTAX } }
          if buf[p] == 48u8 {
            p = p + 1usize
          } else if buf[p] >= 49u8 && buf[p] <= 57u8 {
            while p < end && buf[p] >= 48u8 && buf[p] <= 57u8 { p = p + 1usize }
          } else {
            return ERR_JSON_SYNTAX
          }
          if p < end && buf[p] == 46u8 {
            p = p + 1usize
            if p >= end || buf[p] < 48u8 || buf[p] > 57u8 { return ERR_JSON_SYNTAX }
            while p < end && buf[p] >= 48u8 && buf[p] <= 57u8 { p = p + 1usize }
          }
          if p < end && (buf[p] == 101u8 || buf[p] == 69u8) {
            p = p + 1usize
            if p < end && (buf[p] == 43u8 || buf[p] == 45u8) { p = p + 1usize }
            if p >= end || buf[p] < 48u8 || buf[p] > 57u8 { return ERR_JSON_SYNTAX }
            while p < end && buf[p] >= 48u8 && buf[p] <= 57u8 { p = p + 1usize }
          }
          expect_val = false
        } else {
          return ERR_JSON_SYNTAX
        }
      } else {
        if sp == 0usize {
          res_out[0] = p
          return OK
        }
        p = json_skip_ws(buf, p, end)
        if p >= end { return ERR_JSON_SYNTAX }
        if kind[sp] == 1u8 {
          if buf[p] == 125u8 {
            p = p + 1usize
            sp = sp - 1usize
            if sp >= 16usize { return ERR_JSON_SYNTAX }
          } else if buf[p] == 44u8 {
            p = json_skip_ws(buf, p + 1usize, end)
            if p >= end || buf[p] != 34u8 { return ERR_JSON_SYNTAX }
            let rck: i32 = json_parse_string(buf, p, end, scratch, scratch.len(), res_out)
            if rck != OK { return rck }
            let h: u64 = fnv1a_bytes_seed(FNV_OFFSET, scratch, 0usize, res_out[0])
            let base: usize = sp * 16usize
            let nk: usize = nkeys[sp]
            if nk >= 16usize { return ERR_JSON_SYNTAX }
            for ki in 0usize..nk {
              if kh[base + ki] == h { return ERR_JSON_DUP_KEY }
            }
            kh[base + nk] = h; nkeys[sp] = nk + 1usize
            p = json_skip_ws(buf, res_out[1], end)
            if p >= end || buf[p] != 58u8 { return ERR_JSON_SYNTAX }
            p = p + 1usize
            expect_val = true
          } else {
            return ERR_JSON_SYNTAX
          }
        } else {
          if buf[p] == 93u8 {
            p = p + 1usize
            sp = sp - 1usize
            if sp >= 16usize { return ERR_JSON_SYNTAX }
          } else if buf[p] == 44u8 {
            p = p + 1usize
            expect_val = true
          } else {
            return ERR_JSON_SYNTAX
          }
        }
      }
    }
    return ERR_JSON_SYNTAX
  }
}

// Validate clientDataJSON strictly (zero per-call alloc for standard assertions!)
// j_buf: >= 1024 u8s (0..256=key, 256..768=val, 768..1024=chal_decoded)
// k_hashes: >= 32 u64s; res_out: >= 2 usize
fn verify_client_data_json_sc(
  json: &[u8], jlen: usize,
  exp_origin: &[u8], exp_origin_len: usize,
  exp_chal: &[u8], exp_chal_len: usize,
  j_buf: &mut [u8],
  k_hashes: &mut [u64],
  res_out: &mut [usize]
) -> i32 {
  if jlen == 0usize || jlen > json.len() || j_buf.len() < 1024usize || k_hashes.len() < 32usize || res_out.len() < 2usize {
    return ERR_JSON_SYNTAX
  }
  if has_nul_byte(json, jlen) { return ERR_NUL_BYTE }

  let mut p: usize = json_skip_ws(json, 0usize, jlen)
  if p >= jlen || json[p] != 123u8 { return ERR_JSON_SYNTAX }
  p = json_skip_ws(json, p + 1usize, jlen)
  if p >= jlen { return ERR_JSON_SYNTAX }
  if json[p] == 125u8 { return ERR_CLIENT_TYPE }

  let mut nkeys: usize = 0usize
  let mut has_type: bool = false
  let mut type_ok: bool = false
  let mut has_chal: bool = false
  let mut chal_ok: bool = false
  let mut has_orig: bool = false
  let mut orig_ok: bool = false
  let mut cross_origin_bad: bool = false

  while true {
    if p >= jlen || json[p] != 34u8 { return ERR_JSON_SYNTAX }
    let rck: i32 = json_parse_string(json, p, jlen, &mut j_buf[0usize..256usize], 256usize, res_out)
    if rck != OK { return rck }
    let klen: usize = res_out[0]
    let kh: u64 = fnv1a_bytes_seed(FNV_OFFSET, &j_buf[0usize..256usize], 0usize, klen)
    for ki in 0usize..nkeys {
      if k_hashes[ki] == kh { return ERR_JSON_DUP_KEY }
    }
    if nkeys >= 32usize { return ERR_JSON_SYNTAX }
    k_hashes[nkeys] = kh; nkeys = nkeys + 1usize

    p = json_skip_ws(json, res_out[1], jlen)
    if p >= jlen || json[p] != 58u8 { return ERR_JSON_SYNTAX }
    p = json_skip_ws(json, p + 1usize, jlen)
    if p >= jlen { return ERR_JSON_SYNTAX }

    if is_lit_type(&j_buf[0usize..256usize], klen) {
      has_type = true
      if json[p] != 34u8 { return ERR_CLIENT_TYPE }
      let rcv: i32 = json_parse_string(json, p, jlen, &mut j_buf[256usize..768usize], 512usize, res_out)
      if rcv != OK { return rcv }
      type_ok = is_lit_webauthn_get(&j_buf[256usize..768usize], res_out[0])
      p = res_out[1]
    } else if is_lit_challenge(&j_buf[0usize..256usize], klen) {
      has_chal = true
      if json[p] != 34u8 { return ERR_CLIENT_CHALLENGE }
      let rcv: i32 = json_parse_string(json, p, jlen, &mut j_buf[256usize..768usize], 512usize, res_out)
      if rcv != OK { return rcv }
      let vlen: usize = res_out[0]
      let cdec: i64 = base64url_decode_strict(&j_buf[256usize..768usize], 0usize, vlen, &mut j_buf[768usize..1024usize], 256usize)
      if cdec < 0i64 { return ERR_INVALID_B64U }
      chal_ok = (cdec as usize) == exp_chal_len && ct_eq(&j_buf[768usize..1024usize], exp_chal, exp_chal_len)
      p = res_out[1]
    } else if is_lit_origin(&j_buf[0usize..256usize], klen) {
      has_orig = true
      if json[p] != 34u8 { return ERR_CLIENT_ORIGIN }
      let rcv: i32 = json_parse_string(json, p, jlen, &mut j_buf[256usize..768usize], 512usize, res_out)
      if rcv != OK { return rcv }
      let vlen: usize = res_out[0]
      orig_ok = vlen == exp_origin_len && ct_eq(&j_buf[256usize..768usize], exp_origin, exp_origin_len)
      p = res_out[1]
    } else if is_lit_cross_origin(&j_buf[0usize..256usize], klen) {
      if p + 5usize <= jlen && is_bytes_5(json, p, 102u8, 97u8, 108u8, 115u8, 101u8) {
        p = p + 5usize
      } else if p + 4usize <= jlen && is_bytes_4(json, p, 116u8, 114u8, 117u8, 101u8) {
        cross_origin_bad = true
        p = p + 4usize
      } else {
        return ERR_CLIENT_CROSS_ORIGIN
      }
    } else {
      let rcv: i32 = json_skip_value(json, p, jlen, &mut j_buf[256usize..768usize], res_out)
      if rcv != OK { return rcv }
      p = res_out[0]
    }

    p = json_skip_ws(json, p, jlen)
    if p >= jlen { return ERR_JSON_SYNTAX }
    if json[p] == 125u8 { p = p + 1usize; break }
    if json[p] != 44u8 { return ERR_JSON_SYNTAX }
    p = json_skip_ws(json, p + 1usize, jlen)
  }

  p = json_skip_ws(json, p, jlen)
  if p != jlen { return ERR_JSON_TRAILING }

  if !has_type || !type_ok { return ERR_CLIENT_TYPE }
  if !has_chal || !chal_ok { return ERR_CLIENT_CHALLENGE }
  if !has_orig || !orig_ok { return ERR_CLIENT_ORIGIN }
  if cross_origin_bad { return ERR_CLIENT_CROSS_ORIGIN }
  OK
}

// ============================================================================
// 9. W3C WebAuthn Level 2/3 Assertion Verifier (Zero-Alloc Hot Path)
// ============================================================================

// Full WebAuthn assertion verification:
//   1. Strict canonical CBOR/COSE Ed25519 key decode (rejects dup keys, non-canon, small-order pk)
//   2. authenticatorData parse: >=37B, rpIdHash == SHA-256(rp_id), UP=1, UV if required,
//      !(BS && !BE), strict AT/ED structure with zero trailing junk, signCount clone detection
//   3. clientDataJSON strict parse: webauthn.get, exact Base64URL challenge, exact origin,
//      no dup keys, no trailing junk, crossOrigin != true
//   4. Ed25519 verify over authenticatorData || SHA-256(clientDataJSON)
//
// Workspace sizes (zero allocs inside):
//   ws_i64: >= 1200 i64s
//   ws_u64: >= 160 u64s (0..88=sha512, 88..96=cbor_hd, 96..128=json_kh)
//   ws_u32: >= 72 u32s (sha256)
//   ws_u8:  >= 1664 u8s (0..448=ed25519, 448..480=pk32, 480..512=rp_hash,
//                        512..544=cd_hash, 544..608=sha256_blk, 608..1632=j_buf, 1632..1664=tmp_pk)
//   meta_out: >= 2 u64s ([0]=sign_count, [1]=flags)
fn webauthn_verify_assertion_sc(
  cose_key: &[u8], cose_len: usize,
  auth_data: &[u8], auth_len: usize,
  client_json: &[u8], cj_len: usize,
  sig: &[u8], sig_len: usize,
  rp_id: &[u8], rp_len: usize,
  origin: &[u8], orig_len: usize,
  challenge: &[u8], chal_len: usize,
  stored_count: u32,
  require_uv: bool,
  k256: &[u32],
  k512: &[u64],
  bi_tbl: &[i64],
  meta_out: &mut [u64],
  ws_i64: &mut [i64],
  ws_u64: &mut [u64],
  ws_u32: &mut [u32],
  ws_u8: &mut [u8],
  ws_usz: &mut [usize]
) -> i32 {
  if sig_len != 64usize || sig.len() < 64usize { return ERR_SIG_INVALID }
  if auth_len < 37usize || auth_len > auth_data.len() { return ERR_AUTHDATA_LEN }
  if cose_len == 0usize || cose_len > cose_key.len() { return ERR_COSE_KEY }
  if cj_len == 0usize || cj_len > client_json.len() { return ERR_JSON_SYNTAX }
  if meta_out.len() < 2usize || ws_usz.len() < 4usize { return ERR_COSE_KEY }

  // Step 1: Strict canonical CBOR/COSE Ed25519 key decode
  let r_cose: i32 = cose_decode_ed25519_sc(
    cose_key, 0usize, cose_len, false,
    &mut ws_u8[448usize..480usize], &mut ws_usz[0usize..1usize], &mut ws_u64[88usize..92usize]
  )
  if r_cose != OK { return r_cose }

  // Step 2: authenticatorData parsing & security invariants
  sha256_1chunk_sc(rp_id, rp_len, k256, &mut ws_u8[480usize..512usize], ws_u32, &mut ws_u8[544usize..608usize])
  if !ct_eq_off(auth_data, 0usize, &ws_u8[480usize..512usize], 0usize, 32usize) {
    return ERR_RP_HASH
  }
  let flags: u8 = auth_data[32usize]
  let up: bool = (flags & 0x01u8) != 0u8
  let uv: bool = (flags & 0x04u8) != 0u8
  let be: bool = (flags & 0x08u8) != 0u8
  let bs: bool = (flags & 0x10u8) != 0u8
  let at: bool = (flags & 0x40u8) != 0u8
  let ed: bool = (flags & 0x80u8) != 0u8

  if !up { return ERR_FLAG_UP }
  if require_uv && !uv { return ERR_FLAG_UV }
  if bs && !be { return ERR_FLAG_BS_NO_BE }

  let new_count: u32 = read_u32_be(auth_data, 33usize)
  if (new_count != 0u32 || stored_count != 0u32) && new_count <= stored_count {
    return ERR_SIGN_COUNT_CLONE
  }

  let mut apos: usize = 37usize
  if at {
    if apos + 18usize > auth_len { return ERR_AUTHDATA_LEN }
    let cred_len: usize = (((auth_data[apos + 16usize] as u32) << 8u32) | (auth_data[apos + 17usize] as u32)) as usize
    apos = apos + 18usize
    if apos + cred_len > auth_len { return ERR_AUTHDATA_LEN }
    apos = apos + cred_len
    let r_at: i32 = cose_decode_ed25519_sc(
      auth_data, apos, auth_len, true,
      &mut ws_u8[1632usize..1664usize], &mut ws_usz[0usize..1usize], &mut ws_u64[88usize..92usize]
    )
    if r_at != OK { return r_at }
    apos = ws_usz[0]
  }
  if ed {
    if apos >= auth_len { return ERR_AUTHDATA_LEN }
    let r_ed_hd: i32 = cbor_read_head_strict(auth_data, apos, auth_len, &mut ws_u64[88usize..92usize])
    if r_ed_hd != OK || ws_u64[88usize] != 5u64 { return ERR_CBOR_SYNTAX }
    let r_ed: i32 = cbor_skip_strict(auth_data, apos, auth_len, &mut ws_usz[0usize..1usize], &mut ws_u64[88usize..92usize])
    if r_ed != OK { return r_ed }
    apos = ws_usz[0]
  }
  if apos != auth_len { return ERR_AUTHDATA_LEN }

  // Step 3: Strict clientDataJSON validation
  let r_cj: i32 = verify_client_data_json_sc(
    client_json, cj_len, origin, orig_len, challenge, chal_len,
    &mut ws_u8[608usize..1632usize], &mut ws_u64[96usize..128usize], &mut ws_usz[0usize..2usize]
  )
  if r_cj != OK { return r_cj }

  // Step 4: RFC 8032 Ed25519 verification over authenticatorData || SHA-256(clientDataJSON)
  sha256_1chunk_sc(client_json, cj_len, k256, &mut ws_u8[512usize..544usize], ws_u32, &mut ws_u8[544usize..608usize])
  let ok_sig: bool = ed25519_verify_2part_sc(
    &ws_u8[448usize..480usize],
    auth_data, auth_len,
    &ws_u8[512usize..544usize], 32usize,
    sig, k512, bi_tbl,
    ws_i64, &mut ws_u64[0usize..88usize], &mut ws_u8[0usize..448usize]
  ) == OK
  if !ok_sig { return ERR_SIG_INVALID }

  meta_out[0] = new_count as u64
  meta_out[1] = flags as u64
  OK
}

// Helper to mint a real WebAuthn assertion (COSE_Key + authenticatorData + clientDataJSON + Ed25519 sig)
// Returns clientDataJSON length in cj_len_out[0]
fn webauthn_mint_assertion_sc(
  sk32: &[u8],
  rp_id: &[u8], rp_len: usize,
  origin: &[u8], orig_len: usize,
  chal: &[u8], chal_len: usize,
  flags: u8,
  sign_count: u32,
  k256: &[u32],
  k512: &[u64],
  base_tbl: &[i64],
  cose_out42: &mut [u8],
  auth_out37: &mut [u8],
  cj_out: &mut [u8],
  cj_len_out: &mut [usize],
  sig_out64: &mut [u8],
  ws_i64: &mut [i64],
  ws_u64: &mut [u64],
  ws_u32: &mut [u32],
  ws_u8: &mut [u8]
) -> i32 {
  // 1. Public key + COSE_Key (42 bytes)
  if ed25519_public_key_sc(&mut ws_u8[448usize..480usize], sk32, k512, base_tbl, ws_i64, &mut ws_u64[0usize..88usize], &mut ws_u8[0usize..448usize]) != OK { return ERR_COSE_KEY }
  let _cl: usize = cose_encode_ed25519(&ws_u8[448usize..480usize], cose_out42)

  // 2. authenticatorData (37 bytes)
  sha256_1chunk_sc(rp_id, rp_len, k256, &mut auth_out37[0usize..32usize], ws_u32, &mut ws_u8[544usize..608usize])
  auth_out37[32usize] = flags
  write_u32_be(auth_out37, 33usize, sign_count)

  // 3. clientDataJSON = {"type":"webauthn.get","challenge":"<b64u>","origin":"<origin>","crossOrigin":false}
  let mut w: usize = 0usize
  w = w + copy_str(cj_out, w, "{\"type\":\"webauthn.get\",\"challenge\":\"")
  let b64l: i64 = base64url_encode(chal, chal_len, &mut cj_out[w..cj_out.len()], cj_out.len() - w)
  if b64l < 0i64 { return ERR_INVALID_B64U }
  w = w + (b64l as usize)
  w = w + copy_str(cj_out, w, "\",\"origin\":\"")
  if w + orig_len + 32usize > cj_out.len() { return ERR_JSON_SYNTAX }
  for i in 0usize..orig_len { cj_out[w + i] = origin[i] }
  w = w + orig_len
  w = w + copy_str(cj_out, w, "\",\"crossOrigin\":false}")
  cj_len_out[0] = w

  // 4. Sign authenticatorData || SHA-256(clientDataJSON)
  sha256_1chunk_sc(cj_out, w, k256, &mut ws_u8[512usize..544usize], ws_u32, &mut ws_u8[544usize..608usize])
  if ed25519_sign_2part_sc(
    sig_out64, sk32, &ws_u8[448usize..480usize],
    auth_out37, 37usize, &ws_u8[512usize..544usize], 32usize,
    k512, base_tbl, ws_i64, &mut ws_u64[0usize..88usize], &mut ws_u8[0usize..448usize]
  ) != OK { return ERR_SIG_INVALID }
  OK
}

// ============================================================================
// 10. Built-in 39-Case Spec & Adversarial Security Selftest Suite
//     (ALL 10 RFC 4226 + ALL 18 RFC 6238 + RFC 8032 + 20 WebAuthn/COSE Attacks)
// ============================================================================

fn st_wa_one(
  ai: usize,
  cose: &[u8], auth: &mut [u8], cj: &[u8], cj_len: usize,
  cj_sp: &[u8], cj_t: &[u8], cjc_len: usize,
  sig: &mut [u8], mal_sig: &[u8],
  rp_buf: &[u8], rp_len: usize, bad_rp: &[u8], brp_len: usize,
  orig_buf: &[u8], orig_len: usize, bad_orig: &[u8], borig_len: usize,
  chal_buf: &mut [u8],
  k256: &[u32], k512: &[u64], bi_tbl: &[i64], meta: &mut [u64],
  ws_i64: &mut [i64], ws_u64: &mut [u64], ws_u32: &mut [u32], ws_u8: &mut [u8], ws_usz: &mut [usize]
) -> i32
  requires sig.len() >= 64usize && auth.len() >= 38usize && chal_buf.len() >= 32usize
{
  let mut a_len: usize = 37usize
  let mut sc_v: u32 = 41u32
  let mut req_uv: bool = true
  let mut rp_l: usize = rp_len
  let mut orig_l: usize = orig_len
  let mut cj_l: usize = cj_len
  if ai == 0usize { sig[0usize] = sig[0usize] ^ 1u8 }
  else if ai == 1usize { auth[36usize] = auth[36usize] ^ 1u8 }
  else if ai == 2usize { cj_l = cj_len + 1usize }
  else if ai == 3usize { rp_l = brp_len }
  else if ai == 4usize { orig_l = borig_len }
  else if ai == 5usize { chal_buf[0usize] = chal_buf[0usize] ^ 1u8 }
  else if ai == 6usize { cj_l = cjc_len }
  else if ai == 7usize { auth[32usize] = 0x04u8; req_uv = false }
  else if ai == 8usize { auth[32usize] = 0x01u8 }
  else if ai == 9usize { auth[32usize] = 0x15u8 }
  else if ai == 10usize { sc_v = 42u32 }
  else if ai == 11usize { sc_v = 50u32 }
  else if ai == 12usize { write_u32_be(auth, 33usize, 0u32); sc_v = 42u32 }
  else if ai == 13usize { a_len = 36usize }
  else if ai == 14usize { auth[37usize] = 0xffu8; a_len = 38usize }
  let rc: i32 = webauthn_verify_assertion_sc(
    cose, 42usize, auth, a_len,
    if ai == 2usize { cj_sp } else if ai == 6usize { cj_t } else { cj }, cj_l,
    if ai == 15usize { mal_sig } else { sig }, 64usize,
    if ai == 3usize { bad_rp } else { rp_buf }, rp_l,
    if ai == 4usize { bad_orig } else { orig_buf }, orig_l,
    chal_buf, 32usize, sc_v, req_uv,
    k256, k512, bi_tbl, meta, ws_i64, ws_u64, ws_u32, ws_u8, ws_usz
  )
  if ai == 0usize { sig[0usize] = sig[0usize] ^ 1u8 }
  else if ai == 1usize { auth[36usize] = auth[36usize] ^ 1u8 }
  else if ai == 5usize { chal_buf[0usize] = chal_buf[0usize] ^ 1u8 }
  else if ai == 7usize || ai == 8usize || ai == 9usize { auth[32usize] = 0x05u8 }
  else if ai == 12usize { write_u32_be(auth, 33usize, 42u32) }
  rc
}

fn check_case(ok: bool, name: str, pass: &mut [usize], fail: &mut [usize], dig: &mut [u64], color: bool) -> ()
  requires pass.len() >= 1usize && fail.len() >= 1usize && dig.len() >= 1usize
{
  dig[0] = fnv1a_u64(dig[0], if ok { 1u64 } else { 0u64 })
  if ok {
    pass[0] = pass[0] + 1usize
  } else {
    fail[0] = fail[0] + 1usize
    stdout_esc(color, "[38;2;245;158;11m")
    stdout_str("FAIL ")
    stdout_esc(color, "[0m")
    stdout_str(name)
    stdout_str("\n")
  }
}

fn run_selftest(color: bool) -> i32 {
  region tr {
    let mut pass = alloc<usize>(1usize) in tr; pass[0] = 0usize
    let mut fail = alloc<usize>(1usize) in tr; fail[0] = 0usize
    let mut dig = alloc<u64>(1usize) in tr; dig[0] = FNV_OFFSET

    let mut k256 = alloc<u32>(64usize) in tr; sha256_init_k(k256)
    let mut k512 = alloc<u64>(80usize) in tr; sha512_init_k(k512)
    let mut base_tbl = alloc<i64>(256usize * 30usize) in tr
    let mut bi_tbl = alloc<i64>(8usize * 40usize) in tr
    ed_build_tables(base_tbl, bi_tbl)

    let mut ws_i64 = alloc<i64>(1200usize) in tr
    let mut ws_u64 = alloc<u64>(160usize) in tr
    let mut ws_u32 = alloc<u32>(112usize) in tr
    let mut ws_u8 = alloc<u8>(1700usize) in tr
    let mut ws_usz = alloc<usize>(4usize) in tr
    let mut meta = alloc<u64>(8usize) in tr
    let mut code = alloc<u8>(16usize) in tr

    // ---- 1. ALL 10 Official RFC 4226 Appendix D HOTP Vectors ----
    let mut sec20 = alloc<u8>(64usize) in tr
    let s20_len: usize = copy_str(sec20, 0usize, "12345678901234567890")
    let mut ok_hotp: bool = true
    let rfc4226_exp: [str; 10] = [
      "755224", "287082", "359152", "969429", "338314",
      "254676", "287922", "162583", "399871", "520489"
    ]
    for c in 0usize..10usize {
      let rc: i32 = hotp_code_sc(sec20, s20_len, c as u64, 6usize, ALG_SHA1, k256, k512, code, ws_u32, ws_u64, ws_u8)
      if rc != OK || !bytes_eq_str(code, 0usize, 6usize, rfc4226_exp[c]) { ok_hotp = false }
      dig[0] = fnv1a_bytes_seed(dig[0], code, 0usize, 6usize)
    }
    check_case(ok_hotp, "rfc4226_hotp_all_10_vectors", pass, fail, dig, color)

    // ---- 2. ALL 18 Official RFC 6238 Appendix B TOTP Vectors (SHA1/SHA256/SHA512) ----
    let mut sec32 = alloc<u8>(64usize) in tr
    let s32_len: usize = copy_str(sec32, 0usize, "12345678901234567890123456789012")
    let mut sec64 = alloc<u8>(64usize) in tr
    let s64_len: usize = copy_str(sec64, 0usize, "1234567890123456789012345678901234567890123456789012345678901234")
    let times: [u64; 6] = [59u64, 1111111109u64, 1111111111u64, 1234567890u64, 2000000000u64, 20000000000u64]
    let exp_sha1: [str; 6] = ["94287082", "07081804", "14050471", "89005924", "69279037", "65353130"]
    let exp_sha256: [str; 6] = ["46119246", "68084774", "67062674", "91819424", "90698825", "77737706"]
    let exp_sha512: [str; 6] = ["90693936", "25091201", "99943326", "93441116", "38618901", "47863826"]

    let mut ok_t = alloc<bool>(3usize) in tr
    ok_t[0] = true; ok_t[1] = true; ok_t[2] = true
    for i in 0usize..6usize {
      let step: u64 = times[i] / 30u64
      for ai in 0usize..3usize {
        let alg_i: u8 = if ai == 0usize { ALG_SHA1 } else if ai == 1usize { ALG_SHA256 } else { ALG_SHA512 }
        let s_len: usize = if ai == 0usize { s20_len } else if ai == 1usize { s32_len } else { s64_len }
        let r: i32 = hotp_code_sc(
          if ai == 0usize { sec20 } else if ai == 1usize { sec32 } else { sec64 },
          s_len, step, 8usize, alg_i, k256, k512, code, ws_u32, ws_u64, ws_u8
        )
        let exp_s: str = if ai == 0usize { exp_sha1[i] } else if ai == 1usize { exp_sha256[i] } else { exp_sha512[i] }
        if r != OK || !bytes_eq_str(code, 0usize, 8usize, exp_s) { ok_t[ai] = false }
        dig[0] = fnv1a_bytes_seed(dig[0], code, 0usize, 8usize)
      }
    }
    check_case(ok_t[0], "rfc6238_totp_sha1_all_6_vectors", pass, fail, dig, color)
    check_case(ok_t[1], "rfc6238_totp_sha256_all_6_vectors", pass, fail, dig, color)
    check_case(ok_t[2], "rfc6238_totp_sha512_all_6_vectors", pass, fail, dig, color)

    // ---- 3. Base32 & Base64URL Strict Codecs ----
    let mut b_in = alloc<u8>(128usize) in tr
    let mut b_enc = alloc<u8>(128usize) in tr
    let mut b_dec = alloc<u8>(128usize) in tr
    let b32_el: i64 = base32_encode(sec20, s20_len, b_enc, 128usize)
    let b32_dl: i64 = base32_decode_strict(b_enc, 0usize, if b32_el > 0i64 { b32_el as usize } else { 0usize }, b_dec, 128usize)
    let b32_rt_ok: bool = b32_el == 32i64 && bytes_eq_str(b_enc, 0usize, 32usize, "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ") &&
      b32_dl == 20i64 && ct_eq(b_dec, sec20, 20usize)
    let mut bad_b32_l: usize = copy_str(b_in, 0usize, "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJ1")
    let r_bad_b32_1: i64 = base32_decode_strict(b_in, 0usize, bad_b32_l, b_dec, 128usize)
    bad_b32_l = copy_str(b_in, 0usize, "MY======")
    let r_good_b32_pad: i64 = base32_decode_strict(b_in, 0usize, bad_b32_l, b_dec, 128usize)
    let b32_pad_f_ok: bool = r_good_b32_pad == 1i64 && b_dec[0] == 102u8
    bad_b32_l = copy_str(b_in, 0usize, "MZ======")
    let r_bad_b32_nz: i64 = base32_decode_strict(b_in, 0usize, bad_b32_l, b_dec, 128usize)
    check_case(b32_rt_ok && r_bad_b32_1 < 0i64 && b32_pad_f_ok && r_bad_b32_nz < 0i64, "base32_rfc4648_strict", pass, fail, dig, color)

    let b64_el: i64 = base64url_encode(sec20, s20_len, b_enc, 128usize)
    let b64_dl: i64 = base64url_decode_strict(b_enc, 0usize, if b64_el > 0i64 { b64_el as usize } else { 0usize }, b_dec, 128usize)
    let b64_rt_ok: bool = b64_el == 27i64 && b64_dl == 20i64 && ct_eq(b_dec, sec20, 20usize)
    let mut bad_b64_l: usize = copy_str(b_in, 0usize, "abc+")
    let r_b64_plus: i64 = base64url_decode_strict(b_in, 0usize, bad_b64_l, b_dec, 128usize)
    bad_b64_l = copy_str(b_in, 0usize, "ab==")
    let r_b64_pad: i64 = base64url_decode_strict(b_in, 0usize, bad_b64_l, b_dec, 128usize)
    bad_b64_l = copy_str(b_in, 0usize, "AB")
    let r_b64_nz: i64 = base64url_decode_strict(b_in, 0usize, bad_b64_l, b_dec, 128usize)
    check_case(b64_rt_ok && r_b64_plus < 0i64 && r_b64_pad < 0i64 && r_b64_nz < 0i64, "base64url_rfc4648_strict", pass, fail, dig, color)

    // ---- 4. otpauth:// URI Parser & Rejections (7 cases) ----
    let mut u_buf = alloc<u8>(512usize) in tr
    let mut u_sec = alloc<u8>(128usize) in tr
    let mut u_lbl = alloc<u8>(256usize) in tr
    let mut u_iss = alloc<u8>(128usize) in tr

    let mut ulen: usize = copy_str(u_buf, 0usize, "otpauth://totp/Acme%3Aalice%40example.com?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Acme&algorithm=SHA256&digits=8&period=30")
    let ru1: i32 = parse_otpauth_uri(u_buf, ulen, u_sec, u_lbl, u_iss, meta)
    check_case(
      ru1 == OK && meta[0] == 1u64 && meta[1] == (ALG_SHA256 as u64) && meta[2] == 8u64 && meta[3] == 30u64 &&
      meta[5] == 20u64 && ct_eq(u_sec, sec20, 20usize) && bytes_eq_str(u_iss, 0usize, meta[7] as usize, "Acme"),
      "otpauth_parse_totp_valid", pass, fail, dig, color
    )

    ulen = copy_str(u_buf, 0usize, "otpauth://hotp/Example:bob?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&counter=7&digits=6")
    let ru2: i32 = parse_otpauth_uri(u_buf, ulen, u_sec, u_lbl, u_iss, meta)
    check_case(
      ru2 == OK && meta[0] == 0u64 && meta[1] == (ALG_SHA1 as u64) && meta[2] == 6u64 && meta[4] == 7u64 && meta[5] == 20u64,
      "otpauth_parse_hotp_valid", pass, fail, dig, color
    )

    let uri_cases: [str; 8] = [
      "https://totp/Example:bob?secret=GEZDGNBVGY3TQOJQ",
      "otpauth://steam/Example:bob?secret=GEZDGNBVGY3TQOJQ",
      "otpauth://totp/Example:bob?secret=GEZDGNBVGY3TQOJQ&digits=5",
      "otpauth://totp/Example:bob?secret=GEZDGNBVGY3TQOJQ&digits=9",
      "otpauth://totp/Example:bob?secret=GEZDGNBVGY3TQOJQ&period=0",
      "otpauth://totp/Example:bob?secret=GEZDGNBVGY3TQOJQ&period=99999",
      "otpauth://totp/Example:bob?secret=GEZDGNBVGY3TQOJQ&algorithm=MD5",
      "otpauth://totp/Example:bob?secret=GEZDGNBVGY3TQOJQ&secret=GEZDGNBVGY3TQOJQ"
    ]
    let mut urc = alloc<i32>(8usize) in tr
    for ui in 0usize..8usize {
      let ul: usize = copy_str(u_buf, 0usize, uri_cases[ui])
      urc[ui] = parse_otpauth_uri(u_buf, ul, u_sec, u_lbl, u_iss, meta)
    }
    check_case(urc[0] == ERR_INVALID_URI, "otpauth_reject_bad_scheme", pass, fail, dig, color)
    check_case(urc[1] == ERR_INVALID_URI, "otpauth_reject_bad_type", pass, fail, dig, color)
    check_case(urc[2] == ERR_OTP_BAD_PARAMS && urc[3] == ERR_OTP_BAD_PARAMS, "otpauth_reject_bad_digits", pass, fail, dig, color)
    check_case(urc[4] == ERR_OTP_BAD_PARAMS && urc[5] == ERR_OTP_BAD_PARAMS, "otpauth_reject_bad_period", pass, fail, dig, color)
    check_case(urc[6] == ERR_OTP_BAD_PARAMS && urc[7] == ERR_INVALID_URI, "otpauth_reject_bad_alg_and_dup", pass, fail, dig, color)

    // ---- 5. TOTP Replay-Window (+/-1 Drift) & Anti-Replay Protection (2 cases) ----
    let t_base: u64 = 1234567890u64 // step = 41152263
    let cur_step: u64 = t_base / 30u64
    let mut c4 = alloc<u8>(32usize) in tr
    for ci in 0usize..4usize {
      let _g: i32 = hotp_code_sc(
        sec20, s20_len, cur_step - 1u64 + (ci as u64), 6usize, ALG_SHA1, k256, k512,
        &mut c4[(ci * 8usize)..(ci * 8usize + 8usize)], ws_u32, ws_u64, ws_u8
      )
    }
    let mut mo2 = alloc<u64>(2usize) in tr
    let mut tv_ok = alloc<bool>(7usize) in tr
    for ti in 0usize..7usize {
      let c_off: usize = if ti == 0usize || ti == 5usize { 0usize } else if ti == 1usize || ti == 4usize { 8usize } else if ti == 2usize || ti == 6usize { 16usize } else { 24usize }
      let has_ls: bool = ti >= 4usize
      let vr: i32 = totp_verify_sc(sec20, s20_len, t_base, 30u64, 6usize, ALG_SHA1, 1u64, has_ls, cur_step, &c4[c_off..(c_off + 8usize)], 6usize, k256, k512, mo2, ws_u32, ws_u64, ws_u8)
      if ti == 0usize { tv_ok[ti] = vr == OK && mo2[0] == cur_step - 1u64 }
      else if ti == 1usize { tv_ok[ti] = vr == OK && mo2[0] == cur_step }
      else if ti == 2usize { tv_ok[ti] = vr == OK && mo2[0] == cur_step + 1u64 }
      else if ti == 3usize { tv_ok[ti] = vr == ERR_OTP_MISMATCH }
      else if ti == 4usize || ti == 5usize { tv_ok[ti] = vr == ERR_OTP_REPLAY }
      else { tv_ok[ti] = vr == OK && mo2[0] == cur_step + 1u64 }
    }
    check_case(tv_ok[0] && tv_ok[1] && tv_ok[2] && tv_ok[3], "totp_drift_window_pm1", pass, fail, dig, color)
    check_case(tv_ok[4] && tv_ok[5] && tv_ok[6], "totp_anti_replay_reject", pass, fail, dig, color)

    // ---- 6. RFC 8032 Ed25519 Official TV1 + TV2 + TV3 ----
    let mut sk = alloc<u8>(32usize) in tr
    let mut pk = alloc<u8>(32usize) in tr
    let mut epk = alloc<u8>(32usize) in tr
    let mut sig = alloc<u8>(64usize) in tr
    let mut esig = alloc<u8>(64usize) in tr
    let mut emsg = alloc<u8>(8usize) in tr
    let empty1: [u8; 1] = [0u8]
    let tv_sk: [str; 2] = [
      "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
      "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7"
    ]
    let tv_pk: [str; 2] = [
      "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
      "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025"
    ]
    let tv_sig: [str; 2] = [
      "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
      "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a"
    ]
    let mut tv_all_ok: bool = true
    for ti in 0usize..2usize {
      let _x1: usize = decode_hex_str(tv_sk[ti], sk, 0usize)
      let _x2: usize = decode_hex_str(tv_pk[ti], epk, 0usize)
      let _x3: usize = decode_hex_str(tv_sig[ti], esig, 0usize)
      let mlen: usize = if ti == 0usize { 0usize } else { 2usize }
      if ti == 1usize { emsg[0] = 0xafu8; emsg[1] = 0x82u8 }
      let ok_pk: bool = ed25519_public_key_sc(pk, sk, k512, base_tbl, ws_i64, ws_u64, ws_u8) == OK
      let ok_sg: bool = ed25519_sign_2part_sc(sig, sk, pk, emsg, mlen, &empty1[0usize..1usize], 0usize, k512, base_tbl, ws_i64, ws_u64, ws_u8) == OK
      if !ok_pk || !ok_sg || !ct_eq(pk, epk, 32usize) || !ct_eq(sig, esig, 64usize) ||
         ed25519_verify_2part_sc(pk, emsg, mlen, &empty1[0usize..1usize], 0usize, sig, k512, bi_tbl, ws_i64, ws_u64, ws_u8) != OK {
        tv_all_ok = false
      }
    }
    check_case(tv_all_ok, "rfc8032_ed25519_tv1_tv3", pass, fail, dig, color)

    // ---- 7. W3C WebAuthn Full Sign + Verify Roundtrips (3 cases) ----
    let mut cose = alloc<u8>(64usize) in tr
    let mut auth = alloc<u8>(128usize) in tr
    let mut cj = alloc<u8>(512usize) in tr
    let mut cj_len_a = alloc<usize>(1usize) in tr
    let mut rp_buf = alloc<u8>(64usize) in tr
    let mut orig_buf = alloc<u8>(64usize) in tr
    let mut chal_buf = alloc<u8>(32usize) in tr

    let rp_len: usize = copy_str(rp_buf, 0usize, "example.com")
    let orig_len: usize = copy_str(orig_buf, 0usize, "https://example.com")
    fill_det_bytes(chal_buf, 32usize, 0x4348414cu32, 1u32)

    let _m1: i32 = webauthn_mint_assertion_sc(
      sk, rp_buf, rp_len, orig_buf, orig_len, chal_buf, 32usize, 0x05u8, 42u32,
      k256, k512, base_tbl, cose, auth, cj, cj_len_a, sig, ws_i64, ws_u64, ws_u32, ws_u8
    )
    let cj_len: usize = cj_len_a[0]
    let rw1: i32 = webauthn_verify_assertion_sc(
      cose, 42usize, auth, 37usize, cj, cj_len, sig, 64usize,
      rp_buf, rp_len, orig_buf, orig_len, chal_buf, 32usize, 41u32, true,
      k256, k512, bi_tbl, meta, ws_i64, ws_u64, ws_u32, ws_u8, ws_usz
    )
    dig[0] = fnv1a_bytes_seed(dig[0], sig, 0usize, 64usize)
    check_case(rw1 == OK && meta[0] == 42u64 && meta[1] == 5u64, "webauthn_roundtrip_up_uv_count42", pass, fail, dig, color)

    // Synced passkey (BE=1, BS=1, signCount=0, stored=0)
    let mut sig_s = alloc<u8>(64usize) in tr
    let mut auth_s = alloc<u8>(64usize) in tr
    let mut cj_s = alloc<u8>(512usize) in tr
    let mut cj_sl = alloc<usize>(1usize) in tr
    let _m2: i32 = webauthn_mint_assertion_sc(
      sk, rp_buf, rp_len, orig_buf, orig_len, chal_buf, 32usize, 0x1du8, 0u32,
      k256, k512, base_tbl, cose, auth_s, cj_s, cj_sl, sig_s, ws_i64, ws_u64, ws_u32, ws_u8
    )
    let rw2: i32 = webauthn_verify_assertion_sc(
      cose, 42usize, auth_s, 37usize, cj_s, cj_sl[0], sig_s, 64usize,
      rp_buf, rp_len, orig_buf, orig_len, chal_buf, 32usize, 0u32, true,
      k256, k512, bi_tbl, meta, ws_i64, ws_u64, ws_u32, ws_u8, ws_usz
    )
    check_case(rw2 == OK && meta[0] == 0u64 && meta[1] == 0x1du64, "webauthn_roundtrip_synced_passkey_zero_count", pass, fail, dig, color)

    // WebAuthn with ED=1 CBOR extension map {"uvm":true}
    for i in 0usize..37usize { auth_s[i] = auth[i] }
    auth_s[32usize] = 0x85u8 // UP | UV | ED
    // CBOR map(1): "uvm" -> true = a1 63 75 76 6d f5 (6 bytes)
    auth_s[37usize] = 0xa1u8; auth_s[38usize] = 0x63u8; auth_s[39usize] = 0x75u8
    auth_s[40usize] = 0x76u8; auth_s[41usize] = 0x6du8; auth_s[42usize] = 0xf5u8
    sha256_1chunk_sc(cj, cj_len, k256, &mut ws_u8[512usize..544usize], ws_u32, &mut ws_u8[544usize..608usize])
    let ok_s3: bool = ed25519_sign_2part_sc(sig_s, sk, pk, auth_s, 43usize, &ws_u8[512usize..544usize], 32usize, k512, base_tbl, ws_i64, ws_u64, &mut ws_u8[0usize..448usize]) == OK
    let rw3: i32 = if ok_s3 {
      webauthn_verify_assertion_sc(
        cose, 42usize, auth_s, 43usize, cj, cj_len, sig_s, 64usize,
        rp_buf, rp_len, orig_buf, orig_len, chal_buf, 32usize, 41u32, true,
        k256, k512, bi_tbl, meta, ws_i64, ws_u64, ws_u32, ws_u8, ws_usz
      )
    } else { ERR_SIG_INVALID }
    check_case(rw3 == OK && meta[1] == 0x85u64, "webauthn_roundtrip_with_ed_extensions", pass, fail, dig, color)

    // ---- 8. 20 Adversarial WebAuthn / COSE / CBOR / JSON / Ed25519 Attacks ----
    // Loop-driven mutation suite (Atk 1..12, 19) to minimize duplicate 25-arg call sites
    let mut cj_t = alloc<u8>(512usize) in tr
    let mut bad_rp = alloc<u8>(64usize) in tr
    let brp_len: usize = copy_str(bad_rp, 0usize, "evil.example.com")
    let mut bad_orig = alloc<u8>(64usize) in tr
    let borig_len: usize = copy_str(bad_orig, 0usize, "https://example.com.evil.com")
    let mut cjc_len: usize = copy_str(cj_t, 0usize, "{\"type\":\"webauthn.create\",\"challenge\":\"")
    let b64c: i64 = base64url_encode(chal_buf, 32usize, &mut cj_t[cjc_len..512usize], 512usize - cjc_len)
    cjc_len = cjc_len + (b64c as usize)
    cjc_len = cjc_len + copy_str(cj_t, cjc_len, "\",\"origin\":\"https://example.com\"}")
    let mut cj_sp = alloc<u8>(512usize) in tr
    for i in 0usize..cj_len { cj_sp[i] = cj[i] }
    cj_sp[cj_len] = 32u8
    let mut mal_sig = alloc<u8>(64usize) in tr
    let mut lv = alloc<u8>(32usize) in tr
    let _lvl: usize = decode_hex_str("edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010", lv, 0usize)
    for i in 0usize..32usize { mal_sig[i] = sig[i] }
    let mut carry: u32 = 0u32
    for i in 0usize..32usize {
      let sum: u32 = (sig[32usize + i] as u32) + (lv[i] as u32) + carry
      mal_sig[32usize + i] = (sum & 255u32) as u8
      carry = sum >> 8u32
    }

    let mut atk_rc = alloc<i32>(16usize) in tr
    for ai in 0usize..16usize {
      atk_rc[ai] = st_wa_one(
        ai, cose, auth, cj, cj_len, cj_sp, cj_t, cjc_len, sig, mal_sig,
        rp_buf, rp_len, bad_rp, brp_len, orig_buf, orig_len, bad_orig, borig_len,
        chal_buf, k256, k512, bi_tbl, meta, ws_i64, ws_u64, ws_u32, ws_u8, ws_usz
      )
    }
    check_case(atk_rc[0] == ERR_SIG_INVALID, "atk01_sig_1bit_tamper", pass, fail, dig, color)
    check_case(atk_rc[1] == ERR_SIG_INVALID, "atk02_authdata_1bit_tamper", pass, fail, dig, color)
    check_case(atk_rc[2] == ERR_SIG_INVALID, "atk03_clientjson_1bit_tamper", pass, fail, dig, color)
    check_case(atk_rc[3] == ERR_RP_HASH, "atk04_wrong_rp_id", pass, fail, dig, color)
    check_case(atk_rc[4] == ERR_CLIENT_ORIGIN, "atk05_wrong_origin", pass, fail, dig, color)
    check_case(atk_rc[5] == ERR_CLIENT_CHALLENGE, "atk06_wrong_challenge", pass, fail, dig, color)
    check_case(atk_rc[6] == ERR_CLIENT_TYPE, "atk07_wrong_type_create", pass, fail, dig, color)
    check_case(atk_rc[7] == ERR_FLAG_UP, "atk08_flag_up_zero", pass, fail, dig, color)
    check_case(atk_rc[8] == ERR_FLAG_UV, "atk09_flag_uv_zero_required", pass, fail, dig, color)
    check_case(atk_rc[9] == ERR_FLAG_BS_NO_BE, "atk10_flag_bs_without_be", pass, fail, dig, color)
    check_case(atk_rc[10] == ERR_SIGN_COUNT_CLONE, "atk11_signcount_equal_clone", pass, fail, dig, color)
    check_case(atk_rc[11] == ERR_SIGN_COUNT_CLONE && atk_rc[12] == ERR_SIGN_COUNT_CLONE, "atk12_signcount_rollback_clone", pass, fail, dig, color)

    // Atk 13: All 8 small-order Ed25519 torsion keys inside COSE_Key rejected!
    let small_pks: str = "0100000000000000000000000000000000000000000000000000000000000000ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000080c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037ac7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc0526e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85"
    let mut bad_cose = alloc<u8>(64usize) in tr
    let mut tmp_pk = alloc<u8>(32usize) in tr
    let mut hex64 = alloc<u8>(64usize) in tr
    let mut all_so_rej: bool = true
    for si in 0usize..8usize {
      let base: usize = si * 64usize
      for k in 0usize..64usize { hex64[k] = str_byte(small_pks, base + k) }
      let _sl: i64 = decode_hex_strict(hex64, 64usize, tmp_pk, 32usize)
      let _cl: usize = cose_encode_ed25519(tmp_pk, bad_cose)
      let rso: i32 = webauthn_verify_assertion_sc(bad_cose, 42usize, auth, 37usize, cj, cj_len, sig, 64usize, rp_buf, rp_len, orig_buf, orig_len, chal_buf, 32usize, 41u32, true, k256, k512, bi_tbl, meta, ws_i64, ws_u64, ws_u32, ws_u8, ws_usz)
      if rso != ERR_SMALL_ORDER_PK { all_so_rej = false }
    }
    check_case(all_so_rej, "atk13_cose_all_8_small_order_pks", pass, fail, dig, color)

    // Atk 14..17: COSE non-canonical int, dup key, trailing byte, bad alg/crv/indef
    let mut cose_rc = alloc<i32>(6usize) in tr
    for ci in 0usize..6usize {
      let mut clen: usize = 42usize
      if ci == 0usize {
        let nc_len: usize = decode_hex_str("a401180103272006215820", bad_cose, 0usize)
        for i in 0usize..32usize { bad_cose[nc_len + i] = pk[i] }
        clen = nc_len + 32usize
      } else if ci == 1usize {
        let dup_len: usize = decode_hex_str("a4010101012006215820", bad_cose, 0usize)
        for i in 0usize..32usize { bad_cose[dup_len + i] = pk[i] }
        clen = dup_len + 32usize
      } else {
        for i in 0usize..42usize { bad_cose[i] = cose[i] }
        if ci == 2usize { bad_cose[42usize] = 0x00u8; clen = 43usize }
        else if ci == 3usize { bad_cose[4usize] = 0x26u8 }
        else if ci == 4usize { bad_cose[6usize] = 0x07u8 }
        else { bad_cose[0usize] = 0xbfu8 }
      }
      cose_rc[ci] = cose_decode_ed25519_sc(bad_cose, 0usize, clen, false, tmp_pk, ws_usz, ws_u64)
    }
    check_case(cose_rc[0] == ERR_CBOR_NONCANON, "atk14_cose_noncanonical_int", pass, fail, dig, color)
    check_case(cose_rc[1] == ERR_CBOR_DUP_KEY, "atk15_cose_duplicate_key", pass, fail, dig, color)
    check_case(cose_rc[2] == ERR_CBOR_TRAILING, "atk16_cose_trailing_bytes", pass, fail, dig, color)
    check_case(cose_rc[3] == ERR_COSE_KEY && cose_rc[4] == ERR_COSE_KEY && cose_rc[5] == ERR_CBOR_SYNTAX, "atk17_cose_bad_alg_crv_indef", pass, fail, dig, color)

    // Atk 18: JSON duplicate key, trailing junk, NUL byte, crossOrigin=true
    let mut j_bad = alloc<u8>(512usize) in tr
    let mut j_rc = alloc<i32>(4usize) in tr
    for ji in 0usize..4usize {
      let mut jl: usize = 0usize
      if ji == 0usize {
        jl = copy_str(j_bad, 0usize, "{\"type\":\"webauthn.get\",\"origin\":\"https://evil.com\",\"origin\":\"https://example.com\",\"challenge\":\"")
        jl = jl + (base64url_encode(chal_buf, 32usize, &mut j_bad[jl..512usize], 512usize - jl) as usize)
        jl = jl + copy_str(j_bad, jl, "\"}")
      } else if ji == 1usize || ji == 2usize {
        for i in 0usize..cj_len { j_bad[i] = cj[i] }
        j_bad[cj_len] = if ji == 1usize { 120u8 } else { 0u8 }
        jl = cj_len + 1usize
      } else {
        jl = copy_str(j_bad, 0usize, "{\"type\":\"webauthn.get\",\"challenge\":\"")
        jl = jl + (base64url_encode(chal_buf, 32usize, &mut j_bad[jl..512usize], 512usize - jl) as usize)
        jl = jl + copy_str(j_bad, jl, "\",\"origin\":\"https://example.com\",\"crossOrigin\":true}")
      }
      j_rc[ji] = verify_client_data_json_sc(j_bad, jl, orig_buf, orig_len, chal_buf, 32usize, &mut ws_u8[608usize..1632usize], &mut ws_u64[96usize..128usize], ws_usz)
    }
    check_case(j_rc[0] == ERR_JSON_DUP_KEY && j_rc[1] == ERR_JSON_TRAILING && j_rc[2] == ERR_NUL_BYTE && j_rc[3] == ERR_CLIENT_CROSS_ORIGIN, "atk18_json_dup_trailing_nul_crossorigin", pass, fail, dig, color)

    check_case(atk_rc[13] == ERR_AUTHDATA_LEN && atk_rc[14] == ERR_AUTHDATA_LEN, "atk19_authdata_trunc_and_trailing", pass, fail, dig, color)
    check_case(atk_rc[15] == ERR_SIG_INVALID, "atk20_ed25519_malleable_s_plus_l", pass, fail, dig, color)

    if fail[0] == 0usize {
      stdout_esc(color, "[1;38;2;34;211;238m"); stdout_str("SELFTEST PASS")
    } else {
      stdout_esc(color, "[1;38;2;245;158;11m"); stdout_str("SELFTEST FAIL")
    }
    stdout_esc(color, "[0m")
    stdout_str(" passed="); stdout_u64(pass[0] as u64)
    stdout_str("/"); stdout_u64((pass[0] + fail[0]) as u64)
    stdout_str(" (rfc4226=10 rfc6238=18 rfc8032=2 webauthn_ok=3 attacks=20) digest=")
    stdout_hex_u64(dig[0])
    stdout_str("\n")
    return if fail[0] == 0usize { 0i32 } else { 1i32 }
  }
}

// ============================================================================
// 11. Matched-Core Benchmark Suite (50,000 WebAuthn Ed25519 + 500,000 TOTP)
//     1c & 15c `par for` with ZERO per-op allocation & exact 3-way digest
// ============================================================================

const BENCH_POOL: usize = 256usize

fn bench_webauthn_range(
  start: usize, end: usize,
  cose_pool: &[u8], auth_pool: &[u8], cj_pool: &[u8], cj_lens: &[usize],
  sig_pool: &[u8], chal_pool: &[u8], stored_counts: &[u32],
  rp_id: &[u8], rp_len: usize, origin: &[u8], orig_len: usize,
  k256: &[u32], k512: &[u64], bi_tbl: &[i64],
  res_out: &mut [u64]
) -> i32 {
  region br {
    let mut ws_i64 = alloc<i64>(1200usize) in br
    let mut ws_u64 = alloc<u64>(160usize) in br
    let mut ws_u32 = alloc<u32>(96usize) in br
    let mut ws_u8 = alloc<u8>(1700usize) in br
    let mut ws_usz = alloc<usize>(4usize) in br
    let mut meta = alloc<u64>(2usize) in br

    let mut acc_sum: u64 = 0u64
    let mut acc_xor: u64 = 0u64
    for i in start..end {
      let slot: usize = i & 255usize
      let co: usize = slot * 42usize
      let ao: usize = slot * 37usize
      let jo: usize = slot * 160usize
      let so: usize = slot * 64usize
      let cho: usize = slot * 32usize
      let rc: i32 = webauthn_verify_assertion_sc(
        &cose_pool[co..(co + 42usize)], 42usize,
        &auth_pool[ao..(ao + 37usize)], 37usize,
        &cj_pool[jo..(jo + 160usize)], cj_lens[slot],
        &sig_pool[so..(so + 64usize)], 64usize,
        rp_id, rp_len, origin, orig_len,
        &chal_pool[cho..(cho + 32usize)], 32usize,
        stored_counts[slot], true,
        k256, k512, bi_tbl, meta,
        ws_i64, ws_u64, ws_u32, ws_u8, ws_usz
      )
      if rc != OK { return rc }
      let h: u64 = splitmix64(meta[0] ^ (meta[1] << 32u64) ^ read_u64_le(&sig_pool[so..(so + 64usize)], 0usize) ^ (i as u64))
      acc_sum = acc_sum + h
      acc_xor = acc_xor ^ h
    }
    res_out[0] = acc_sum
    res_out[1] = acc_xor
    return 0i32
  }
}

fn bench_totp_range(
  start: usize, end: usize,
  b32_pool: &[u8], b32_lens: &[usize],
  alg_pool: &[u8], dig_pool: &[usize],
  time_pool: &[u64], last_pool: &[u64],
  code_pool: &[u8],
  k256: &[u32], k512: &[u64],
  res_out: &mut [u64]
) -> i32
  requires b32_lens.len() >= 256usize && alg_pool.len() >= 256usize && dig_pool.len() >= 256usize && time_pool.len() >= 256usize && last_pool.len() >= 256usize && res_out.len() >= 2usize
{
  region br {
    let mut ws_u32 = alloc<u32>(112usize) in br
    let mut ws_u64 = alloc<u64>(112usize) in br
    let mut ws_u8 = alloc<u8>(560usize) in br
    let mut sec_dec = alloc<u8>(64usize) in br
    let mut matched = alloc<u64>(2usize) in br

    let mut acc_sum: u64 = 0u64
    let mut acc_xor: u64 = 0u64
    for i in start..end {
      let slot: usize = i & 255usize
      let bo: usize = slot * 64usize
      let co: usize = slot * 8usize
      let slen: i64 = base32_decode_strict(&b32_pool[bo..(bo + 64usize)], 0usize, b32_lens[slot], sec_dec, 64usize)
      if slen <= 0i64 { return ERR_INVALID_B32 }
      let rc: i32 = totp_verify_sc(
        sec_dec, slen as usize,
        time_pool[slot], 30u64, dig_pool[slot], alg_pool[slot],
        1u64, true, last_pool[slot],
        &code_pool[co..(co + 8usize)], dig_pool[slot],
        k256, k512, matched, ws_u32, ws_u64, ws_u8
      )
      if rc != OK { return rc }
      let h: u64 = splitmix64(matched[0] ^ (matched[1] << 24u64) ^ (i as u64))
      acc_sum = acc_sum + h
      acc_xor = acc_xor ^ h
    }
    res_out[0] = acc_sum
    res_out[1] = acc_xor
    return 0i32
  }
}

fn fold_digest(sum: u64, x: u64) -> u64 {
  splitmix64(sum ^ (wrapping_mul(x, 0xbf58476d1ce4e5b9u64)))
}

fn run_bench(n_webauthn: usize, n_totp: usize, jobs: usize, color: bool) -> i32 {
  region br {
    let mut k256 = alloc<u32>(64usize) in br; sha256_init_k(k256)
    let mut k512 = alloc<u64>(80usize) in br; sha512_init_k(k512)
    let mut base_tbl = alloc<i64>(256usize * 30usize) in br
    let mut bi_tbl = alloc<i64>(8usize * 40usize) in br
    ed_build_tables(base_tbl, bi_tbl)

    // Pre-generate 256 unique valid WebAuthn assertions & 256 unique TOTP records BEFORE timing
    let mut cose_pool = alloc<u8>(BENCH_POOL * 42usize) in br
    let mut auth_pool = alloc<u8>(BENCH_POOL * 37usize) in br
    let mut cj_pool = alloc<u8>(BENCH_POOL * 160usize) in br
    let mut cj_lens = alloc<usize>(BENCH_POOL) in br
    let mut sig_pool = alloc<u8>(BENCH_POOL * 64usize) in br
    let mut chal_pool = alloc<u8>(BENCH_POOL * 32usize) in br
    let mut stored_counts = alloc<u32>(BENCH_POOL) in br

    let mut b32_pool = alloc<u8>(BENCH_POOL * 64usize) in br
    let mut b32_lens = alloc<usize>(BENCH_POOL) in br
    let mut alg_pool = alloc<u8>(BENCH_POOL) in br
    let mut dig_pool = alloc<usize>(BENCH_POOL) in br
    let mut time_pool = alloc<u64>(BENCH_POOL) in br
    let mut last_pool = alloc<u64>(BENCH_POOL) in br
    let mut code_pool = alloc<u8>(BENCH_POOL * 8usize) in br

    let mut rp_id = alloc<u8>(32usize) in br
    let rp_len: usize = copy_str(rp_id, 0usize, "passkey.example.com")
    let mut origin = alloc<u8>(48usize) in br
    let orig_len: usize = copy_str(origin, 0usize, "https://passkey.example.com")

    let mut sk = alloc<u8>(32usize) in br
    let mut raw_sec = alloc<u8>(32usize) in br
    let mut ws_i64 = alloc<i64>(1200usize) in br
    let mut ws_u64 = alloc<u64>(160usize) in br
    let mut ws_u32 = alloc<u32>(96usize) in br
    let mut ws_u8 = alloc<u8>(1700usize) in br
    let mut cjl_tmp = alloc<usize>(1usize) in br

    for m in 0usize..BENCH_POOL {
      fill_det_bytes(sk, 32usize, 0x5741534bu32, m as u32)
      let cho: usize = m * 32usize
      fill_det_bytes(&mut chal_pool[cho..(cho + 32usize)], 32usize, 0x57414348u32, m as u32)
      let sc_stored: u32 = (m as u32) * 10u32 + 1u32
      stored_counts[m] = sc_stored
      let _mr: i32 = webauthn_mint_assertion_sc(
        sk, rp_id, rp_len, origin, orig_len, &chal_pool[cho..(cho + 32usize)], 32usize,
        0x1du8, sc_stored + 1u32,
        k256, k512, base_tbl,
        &mut cose_pool[(m * 42usize)..(m * 42usize + 42usize)],
        &mut auth_pool[(m * 37usize)..(m * 37usize + 37usize)],
        &mut cj_pool[(m * 160usize)..(m * 160usize + 160usize)],
        cjl_tmp,
        &mut sig_pool[(m * 64usize)..(m * 64usize + 64usize)],
        ws_i64, ws_u64, ws_u32, ws_u8
      )
      cj_lens[m] = cjl_tmp[0]

      // TOTP slot: mix SHA1 (50%), SHA256 (25%), SHA512 (25%), drifts -1 / 0 / +1, digits 6 or 8
      let alg: u8 = if (m & 3usize) == 2usize { ALG_SHA256 } else if (m & 3usize) == 3usize { ALG_SHA512 } else { ALG_SHA1 }
      let slen_raw: usize = if alg == ALG_SHA1 { 20usize } else { 32usize }
      let digs: usize = if (m & 1usize) == 0usize { 6usize } else { 8usize }
      fill_det_bytes(raw_sec, slen_raw, 0x544f5450u32, m as u32)
      let b32l: i64 = base32_encode(raw_sec, slen_raw, &mut b32_pool[(m * 64usize)..(m * 64usize + 64usize)], 64usize)
      b32_lens[m] = b32l as usize
      alg_pool[m] = alg
      dig_pool[m] = digs
      let utime: u64 = 1700000000u64 + (m as u64) * 90u64
      time_pool[m] = utime
      let step: u64 = utime / 30u64
      let rem3: usize = m % 3usize
      let target_step: u64 = if rem3 == 0usize { step - 1u64 } else if rem3 == 1usize { step } else { step + 1u64 }
      last_pool[m] = target_step - 1u64
      let _tc: i32 = hotp_code_sc(
        raw_sec, slen_raw, target_step, digs, alg, k256, k512,
        &mut code_pool[(m * 8usize)..(m * 8usize + 8usize)], ws_u32, ws_u64, ws_u8
      )
    }

    let n_tasks: usize = if jobs <= 1usize { 1usize } else { 60usize }
    let par_span: usize = if jobs <= 1usize { 1usize } else { n_tasks * 1024usize }
    let mut c_sum = alloc<u64>(par_span) in br
    let mut c_xor = alloc<u64>(par_span) in br
    let mut c_err = alloc<i32>(par_span) in br

    // 1. WebAuthn Ed25519 Assertion Verification Race
    let tw0: u64 = now_ns()
    if n_webauthn > 0usize {
      if jobs <= 1usize {
        let mut r2 = alloc<u64>(2usize) in br
        c_err[0] = bench_webauthn_range(
          0usize, n_webauthn, cose_pool, auth_pool, cj_pool, cj_lens, sig_pool, chal_pool,
          stored_counts, rp_id, rp_len, origin, orig_len, k256, k512, bi_tbl, r2
        )
        c_sum[0] = r2[0]; c_xor[0] = r2[1]
      } else {
        par for c in 0usize..par_span {
          if (c & 1023usize) == 0usize {
            let tid: usize = c >> 10usize
            let s: usize = (tid * n_webauthn) / n_tasks
            let e: usize = ((tid + 1usize) * n_webauthn) / n_tasks
            region cr {
              let mut r2 = alloc<u64>(2usize) in cr
              c_err[c] = bench_webauthn_range(
                s, e, cose_pool, auth_pool, cj_pool, cj_lens, sig_pool, chal_pool,
                stored_counts, rp_id, rp_len, origin, orig_len, k256, k512, bi_tbl, r2
              )
              c_sum[c] = r2[0]; c_xor[c] = r2[1]
            }
          }
        }
      }
    } else {
      for t in 0usize..n_tasks {
        let idx: usize = if jobs <= 1usize { 0usize } else { t * 1024usize }
        c_sum[idx] = 0u64; c_xor[idx] = 0u64; c_err[idx] = 0i32
      }
    }
    let tw1: u64 = now_ns()
    let mut w_sum: u64 = 0u64; let mut w_xor: u64 = 0u64
    for t in 0usize..n_tasks {
      let idx: usize = if jobs <= 1usize { 0usize } else { t * 1024usize }
      if c_err[idx] != 0i32 { stderr_str("phase_passkey bench: webauthn error\n"); return 1i32 }
      w_sum = w_sum + c_sum[idx]; w_xor = w_xor ^ c_xor[idx]
    }
    let w_dig: u64 = fold_digest(w_sum, w_xor)

    // 2. TOTP Verification Race (Base32 + HMAC-SHA1/256/512 + +/-1 window + CT compare + anti-replay)
    let tt0: u64 = now_ns()
    if n_totp > 0usize {
      if jobs <= 1usize {
        let mut r2 = alloc<u64>(2usize) in br
        c_err[0] = bench_totp_range(
          0usize, n_totp, b32_pool, b32_lens, alg_pool, dig_pool, time_pool, last_pool, code_pool, k256, k512, r2
        )
        c_sum[0] = r2[0]; c_xor[0] = r2[1]
      } else {
        par for c in 0usize..par_span {
          if (c & 1023usize) == 0usize {
            let tid: usize = c >> 10usize
            let s: usize = (tid * n_totp) / n_tasks
            let e: usize = ((tid + 1usize) * n_totp) / n_tasks
            region cr {
              let mut r2 = alloc<u64>(2usize) in cr
              c_err[c] = bench_totp_range(
                s, e, b32_pool, b32_lens, alg_pool, dig_pool, time_pool, last_pool, code_pool, k256, k512, r2
              )
              c_sum[c] = r2[0]; c_xor[c] = r2[1]
            }
          }
        }
      }
    } else {
      for t in 0usize..n_tasks {
        let idx: usize = if jobs <= 1usize { 0usize } else { t * 1024usize }
        c_sum[idx] = 0u64; c_xor[idx] = 0u64; c_err[idx] = 0i32
      }
    }
    let tt1: u64 = now_ns()
    let mut t_sum: u64 = 0u64; let mut t_xor: u64 = 0u64
    for t in 0usize..n_tasks {
      let idx: usize = if jobs <= 1usize { 0usize } else { t * 1024usize }
      if c_err[idx] != 0i32 { stderr_str("phase_passkey bench: totp error\n"); return 1i32 }
      t_sum = t_sum + c_sum[idx]; t_xor = t_xor ^ c_xor[idx]
    }
    let t_dig: u64 = fold_digest(t_sum, t_xor)

    let tot_dig: u64 = splitmix64(w_dig ^ splitmix64(t_dig))
    let w_ns: u64 = if tw1 > tw0 { tw1 - tw0 } else { 1u64 }
    let t_ns: u64 = if tt1 > tt0 { tt1 - tt0 } else { 1u64 }
    let all_ns: u64 = w_ns + t_ns

    stdout_esc(color, "[1;38;2;56;189;248m")
    stdout_str("PHASE_PASSKEY BENCH"); stdout_esc(color, "[0m")
    stdout_str(" jobs="); stdout_u64(if jobs <= 1usize { 1u64 } else { jobs as u64 })
    stdout_str(" webauthn="); stdout_u64(n_webauthn as u64)
    stdout_str(" totp="); stdout_u64(n_totp as u64)
    stdout_str(" webauthn_ms="); stdout_fixed2((w_ns + 5000u64) / 10000u64)
    stdout_str(" totp_ms="); stdout_fixed2((t_ns + 5000u64) / 10000u64)
    stdout_str(" total_ms="); stdout_fixed2((all_ns + 5000u64) / 10000u64)
    stdout_str(" wdig="); stdout_hex_u64(w_dig)
    stdout_str(" tdig="); stdout_hex_u64(t_dig)
    stdout_str(" digest="); stdout_hex_u64(tot_dig)
    stdout_str("\n")
    0i32
  }
}

// ============================================================================
// 12. CLI Entrypoint (0=ok, 1=fail-closed reject, 2=usage/flag error on stderr)
// ============================================================================

fn parse_alg_arg(buf: &[u8], len: usize) -> u8 {
  if len < 4usize || len > buf.len() { return 0u8 }
  if ascii_upper(buf[0]) != 83u8 || ascii_upper(buf[1]) != 72u8 || ascii_upper(buf[2]) != 65u8 { return 0u8 }
  if len == 4usize && buf[3] == 49u8 { return ALG_SHA1 }
  if len == 6usize {
    if buf[3] == 50u8 && buf[4] == 53u8 && buf[5] == 54u8 { return ALG_SHA256 }
    if buf[3] == 53u8 && buf[4] == 49u8 && buf[5] == 50u8 { return ALG_SHA512 }
  }
  0u8
}

fn print_help(color: bool) -> () {
  stdout_esc(color, "[1;38;2;168;85;247m")
  stdout_str("phase_passkey"); stdout_esc(color, "[0m")
  stdout_str(" - WebAuthn/FIDO2 + HOTP/TOTP (not audited)\nCommands:\n  hotp (--secret-b32|--secret-hex) --counter <u64> [--digits 6..8] [--alg sha1|sha256|sha512]\n  totp (--secret-b32|--secret-hex) --time <u64> [--period 30] [--digits 6..8] [--alg ...]\n  totp-verify (--secret-b32|--secret-hex) --time <u64> --code <d> [--window 1] [--last-step <u64>]\n  otpauth-parse --uri <uri>\n  cose-decode --cose-hex <hex>\n  webauthn-sign --sk <h> --rp-id <s> --origin <s> --challenge-b64u <b> [--sign-count 1] [--flags 5]\n  webauthn-verify --cose-hex <h> --auth-hex <h> --sig-hex <h> (--client-json|--client-file) --rp-id <s> --origin <s> --challenge-b64u <b> --stored-count <u> [--require-uv]\n  selftest | bench [--webauthn 50000] [--totp 500000] [--jobs 1|15|par] (--no-color)\n")
}

fn cli_take_bytes(ai: usize, argc: usize, dst: &mut [u8], cap: usize, allow_empty: bool) -> i64 {
  if ai + 1usize >= argc { stderr_str("phase_passkey: missing arg\n"); return -1i64 }
  let vn: i64 = cli_arg_bytes(ai + 1usize, dst)
  let min_ok: bool = if allow_empty { vn >= 0i64 } else { vn > 0i64 }
  if !min_ok || (vn as usize) >= cap { stderr_str("phase_passkey: invalid arg\n"); return -1i64 }
  vn
}

fn cli_take_u64(ai: usize, argc: usize, tmp: &mut [u8], lo: i64, hi: i64) -> i64 {
  if ai + 1usize >= argc { stderr_str("phase_passkey: missing int\n"); return -1i64 }
  let vn: i64 = cli_arg_bytes(ai + 1usize, tmp)
  let pv: i64 = parse_u64_ascii(tmp, 0usize, if vn < 0i64 { 0usize } else { vn as usize })
  if pv < lo || pv > hi { stderr_str("phase_passkey: invalid int\n"); return -1i64 }
  pv
}

fn main() -> i32 {
  region mr {
    let argc_i: i64 = cli_arg_count()
    let argc: usize = if argc_i < 0i64 { 0usize } else { argc_i as usize }
    let mut color: bool = !has_no_color_env()

    let mut tmp = alloc<u8>(65536usize) in mr
    let mut cmd = alloc<u8>(64usize) in mr
    let mut cmd_len: usize = 0usize

    let mut sec_b32 = alloc<u8>(512usize) in mr; let mut sec_b32_len: usize = 0usize; let mut has_sec_b32: bool = false
    let mut sec_hex = alloc<u8>(512usize) in mr; let mut sec_hex_len: usize = 0usize; let mut has_sec_hex: bool = false
    let mut code_arg = alloc<u8>(32usize) in mr; let mut code_len: usize = 0usize; let mut has_code: bool = false
    let mut uri_arg = alloc<u8>(2048usize) in mr; let mut uri_len: usize = 0usize; let mut has_uri: bool = false
    let mut cose_hex = alloc<u8>(4096usize) in mr; let mut cose_hlen: usize = 0usize; let mut has_cose: bool = false
    let mut auth_hex = alloc<u8>(4096usize) in mr; let mut auth_hlen: usize = 0usize; let mut has_auth: bool = false
    let mut sig_hex = alloc<u8>(256usize) in mr; let mut sig_hlen: usize = 0usize; let mut has_sig: bool = false
    let mut sk_hex = alloc<u8>(256usize) in mr; let mut sk_hlen: usize = 0usize; let mut has_sk: bool = false
    let mut cj_arg = alloc<u8>(8192usize) in mr; let mut cj_alen: usize = 0usize; let mut has_cj: bool = false
    let mut cfile_arg = alloc<u8>(1024usize) in mr; let mut cfile_len: usize = 0usize; let mut has_cfile: bool = false
    let mut rp_arg = alloc<u8>(256usize) in mr; let mut rp_alen: usize = 0usize; let mut has_rp: bool = false
    let mut orig_arg = alloc<u8>(512usize) in mr; let mut orig_alen: usize = 0usize; let mut has_orig: bool = false
    let mut chal_arg = alloc<u8>(512usize) in mr; let mut chal_alen: usize = 0usize; let mut has_chal: bool = false

    let mut counter_v: u64 = 0u64; let mut has_counter: bool = false
    let mut time_v: u64 = 0u64; let mut has_time: bool = false
    let mut period_v: u64 = 30u64
    let mut digits_v: usize = 6usize
    let mut alg_v: u8 = ALG_SHA1
    let mut window_v: u64 = 1u64
    let mut last_step_v: u64 = 0u64; let mut has_last_step: bool = false
    let mut stored_count_v: u32 = 0u32; let mut has_stored_count: bool = false
    let mut sign_count_v: u32 = 1u32
    let mut flags_v: u8 = 0x05u8
    let mut require_uv: bool = false
    let mut n_webauthn: usize = 50000usize
    let mut n_totp: usize = 500000usize
    let mut jobs: usize = 15usize
    let mut want_help: bool = false

    let mut ai: usize = 1usize
    while ai < argc {
      let n_i: i64 = cli_arg_bytes(ai, tmp)
      let n: usize = if n_i < 0i64 { 0usize } else { n_i as usize }
      let mut u_kind: i32 = -1i32
      let mut u_lo: i64 = 0i64
      let mut u_hi: i64 = 9223372036854775807i64
      if arg_eq(tmp, n, "--no-color") {
        color = false
      } else if arg_eq(tmp, n, "-h") || arg_eq(tmp, n, "--help") {
        want_help = true
      } else if arg_eq(tmp, n, "--require-uv") {
        require_uv = true
      } else if arg_eq(tmp, n, "--secret-b32") {
        let vn: i64 = cli_take_bytes(ai, argc, sec_b32, 512usize, true); if vn < 0i64 { return 2i32 }
        ai = ai + 1usize; sec_b32_len = vn as usize; has_sec_b32 = true
      } else if arg_eq(tmp, n, "--secret-hex") {
        let vn: i64 = cli_take_bytes(ai, argc, sec_hex, 512usize, true); if vn < 0i64 { return 2i32 }
        ai = ai + 1usize; sec_hex_len = vn as usize; has_sec_hex = true
      } else if arg_eq(tmp, n, "--code") {
        let vn: i64 = cli_take_bytes(ai, argc, code_arg, 32usize, true); if vn < 0i64 { return 2i32 }
        ai = ai + 1usize; code_len = vn as usize; has_code = true
      } else if arg_eq(tmp, n, "--uri") {
        let vn: i64 = cli_take_bytes(ai, argc, uri_arg, 2048usize, true); if vn < 0i64 { return 2i32 }
        ai = ai + 1usize; uri_len = vn as usize; has_uri = true
      } else if arg_eq(tmp, n, "--cose-hex") {
        let vn: i64 = cli_take_bytes(ai, argc, cose_hex, 4096usize, true); if vn < 0i64 { return 2i32 }
        ai = ai + 1usize; cose_hlen = vn as usize; has_cose = true
      } else if arg_eq(tmp, n, "--auth-hex") {
        let vn: i64 = cli_take_bytes(ai, argc, auth_hex, 4096usize, true); if vn < 0i64 { return 2i32 }
        ai = ai + 1usize; auth_hlen = vn as usize; has_auth = true
      } else if arg_eq(tmp, n, "--sig-hex") {
        let vn: i64 = cli_take_bytes(ai, argc, sig_hex, 256usize, true); if vn < 0i64 { return 2i32 }
        ai = ai + 1usize; sig_hlen = vn as usize; has_sig = true
      } else if arg_eq(tmp, n, "--sk") {
        let vn: i64 = cli_take_bytes(ai, argc, sk_hex, 256usize, true); if vn < 0i64 { return 2i32 }
        ai = ai + 1usize; sk_hlen = vn as usize; has_sk = true
      } else if arg_eq(tmp, n, "--client-json") {
        let vn: i64 = cli_take_bytes(ai, argc, cj_arg, 8192usize, true); if vn < 0i64 { return 2i32 }
        ai = ai + 1usize; cj_alen = vn as usize; has_cj = true
      } else if arg_eq(tmp, n, "--client-file") {
        let vn: i64 = cli_take_bytes(ai, argc, cfile_arg, 1023usize, false); if vn < 0i64 { return 2i32 }
        ai = ai + 1usize; cfile_len = vn as usize; cfile_arg[cfile_len] = 0u8; has_cfile = true
      } else if arg_eq(tmp, n, "--rp-id") {
        let vn: i64 = cli_take_bytes(ai, argc, rp_arg, 256usize, false); if vn < 0i64 { return 2i32 }
        ai = ai + 1usize; rp_alen = vn as usize; has_rp = true
      } else if arg_eq(tmp, n, "--origin") {
        let vn: i64 = cli_take_bytes(ai, argc, orig_arg, 512usize, false); if vn < 0i64 { return 2i32 }
        ai = ai + 1usize; orig_alen = vn as usize; has_orig = true
      } else if arg_eq(tmp, n, "--challenge-b64u") {
        let vn: i64 = cli_take_bytes(ai, argc, chal_arg, 512usize, false); if vn < 0i64 { return 2i32 }
        ai = ai + 1usize; chal_alen = vn as usize; has_chal = true
      } else if arg_eq(tmp, n, "--counter") { u_kind = 0i32
      } else if arg_eq(tmp, n, "--time") { u_kind = 1i32
      } else if arg_eq(tmp, n, "--period") { u_kind = 2i32; u_lo = 1i64; u_hi = 3600i64
      } else if arg_eq(tmp, n, "--digits") { u_kind = 3i32; u_lo = 6i64; u_hi = 8i64
      } else if arg_eq(tmp, n, "--window") { u_kind = 4i32; u_hi = 10i64
      } else if arg_eq(tmp, n, "--last-step") { u_kind = 5i32
      } else if arg_eq(tmp, n, "--stored-count") { u_kind = 6i32; u_hi = 4294967295i64
      } else if arg_eq(tmp, n, "--sign-count") { u_kind = 7i32; u_hi = 4294967295i64
      } else if arg_eq(tmp, n, "--flags") { u_kind = 8i32; u_hi = 255i64
      } else if arg_eq(tmp, n, "--webauthn") { u_kind = 9i32
      } else if arg_eq(tmp, n, "--totp") { u_kind = 10i32
      } else if arg_eq(tmp, n, "--alg") {
        if ai + 1usize >= argc { stderr_str("phase_passkey: missing --alg\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, tmp)
        let a: u8 = parse_alg_arg(tmp, if vn < 0i64 { 0usize } else { vn as usize })
        if a == 0u8 { stderr_str("phase_passkey: invalid --alg\n"); return 2i32 }
        alg_v = a
      } else if arg_eq(tmp, n, "--jobs") {
        if ai + 1usize >= argc { stderr_str("phase_passkey: --jobs requires 1..64 or par\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, tmp)
        let vnu: usize = if vn < 0i64 { 0usize } else { vn as usize }
        if arg_eq(tmp, vnu, "par") {
          jobs = 15usize
        } else {
          let pv: i64 = parse_u64_ascii(tmp, 0usize, vnu)
          if pv <= 0i64 || pv > 64i64 { stderr_str("phase_passkey: --jobs must be 1..64\n"); return 2i32 }
          jobs = pv as usize
        }
      } else if n > 0usize && tmp[0usize] == 45u8 {
        stderr_str("phase_passkey: unknown flag\n")
        return 2i32
      } else if cmd_len == 0usize {
        if n > 63usize { stderr_str("phase_passkey: unknown command\n"); return 2i32 }
        for k in 0usize..n { cmd[k] = tmp[k] }
        cmd_len = n
      } else {
        stderr_str("phase_passkey: unexpected positional argument\n")
        return 2i32
      }
      if u_kind >= 0i32 {
        let pv: i64 = cli_take_u64(ai, argc, tmp, u_lo, u_hi); if pv < 0i64 { return 2i32 }
        ai = ai + 1usize
        if u_kind == 0i32 { counter_v = pv as u64; has_counter = true }
        else if u_kind == 1i32 { time_v = pv as u64; has_time = true }
        else if u_kind == 2i32 { period_v = pv as u64 }
        else if u_kind == 3i32 { digits_v = pv as usize }
        else if u_kind == 4i32 { window_v = pv as u64 }
        else if u_kind == 5i32 { last_step_v = pv as u64; has_last_step = true }
        else if u_kind == 6i32 { stored_count_v = pv as u32; has_stored_count = true }
        else if u_kind == 7i32 { sign_count_v = pv as u32 }
        else if u_kind == 8i32 { flags_v = pv as u8 }
        else if u_kind == 9i32 { n_webauthn = pv as usize }
        else { n_totp = pv as usize }
      }
      ai = ai + 1usize
    }

    if want_help || cmd_len == 0usize {
      print_help(color)
      return 0i32
    }

    if arg_eq(cmd, cmd_len, "selftest") { return run_selftest(color) }
    if arg_eq(cmd, cmd_len, "bench") { return run_bench(n_webauthn, n_totp, jobs, color) }

    if arg_eq(cmd, cmd_len, "hotp") || arg_eq(cmd, cmd_len, "totp") || arg_eq(cmd, cmd_len, "totp-verify") {
      if !has_sec_b32 && !has_sec_hex {
        stderr_str("phase_passkey: missing --secret-b32/--secret-hex\n"); return 2i32
      }
      let mut sec = alloc<u8>(256usize) in mr
      let mut slen: i64 = 0i64
      if has_sec_b32 {
        slen = base32_decode_strict(sec_b32, 0usize, sec_b32_len, sec, 256usize)
        if slen <= 0i64 { stderr_str("phase_passkey: ERR_INVALID_B32\n"); return 1i32 }
      } else {
        slen = decode_hex_strict(sec_hex, sec_hex_len, sec, 256usize)
        if slen <= 0i64 { stderr_str("phase_passkey: ERR_INVALID_HEX\n"); return 1i32 }
      }
      let mut k256 = alloc<u32>(64usize) in mr; sha256_init_k(k256)
      let mut k512 = alloc<u64>(80usize) in mr; sha512_init_k(k512)
      let mut ws_u32 = alloc<u32>(112usize) in mr
      let mut ws_u64 = alloc<u64>(112usize) in mr
      let mut ws_u8 = alloc<u8>(560usize) in mr
      let mut code_out = alloc<u8>(16usize) in mr

      if arg_eq(cmd, cmd_len, "hotp") {
        if !has_counter { stderr_str("phase_passkey hotp: requires --counter\n"); return 2i32 }
        let rc: i32 = hotp_code_sc(sec, slen as usize, counter_v, digits_v, alg_v, k256, k512, code_out, ws_u32, ws_u64, ws_u8)
        if rc != OK { stderr_str("phase_passkey hotp: "); stderr_str(err_name(rc)); stderr_str("\n"); return 1i32 }
        stdout_esc(color, "[38;2;34;211;238m"); stdout_str("code="); stdout_esc(color, "[0m")
        stdout_slice(code_out, 0usize, digits_v)
        stdout_str(" counter="); stdout_u64(counter_v)
        stdout_str(" alg="); stdout_str(alg_name(alg_v)); stdout_str("\n")
        return 0i32
      }
      if arg_eq(cmd, cmd_len, "totp") {
        if !has_time { stderr_str("phase_passkey totp: requires --time\n"); return 2i32 }
        let step: u64 = time_v / period_v
        let rc: i32 = hotp_code_sc(sec, slen as usize, step, digits_v, alg_v, k256, k512, code_out, ws_u32, ws_u64, ws_u8)
        if rc != OK { stderr_str("phase_passkey totp: "); stderr_str(err_name(rc)); stderr_str("\n"); return 1i32 }
        stdout_esc(color, "[38;2;34;211;238m"); stdout_str("code="); stdout_esc(color, "[0m")
        stdout_slice(code_out, 0usize, digits_v)
        stdout_str(" step="); stdout_u64(step)
        stdout_str(" period="); stdout_u64(period_v)
        stdout_str(" alg="); stdout_str(alg_name(alg_v)); stdout_str("\n")
        return 0i32
      }
      // totp-verify
      if !has_time || !has_code { stderr_str("totp-verify: missing --time/--code\n"); return 2i32 }
      let mut mo2 = alloc<u64>(2usize) in mr
      let rc: i32 = totp_verify_sc(
        sec, slen as usize, time_v, period_v, digits_v, alg_v, window_v, has_last_step, last_step_v,
        code_arg, code_len, k256, k512, mo2, ws_u32, ws_u64, ws_u8
      )
      if rc != OK {
        stderr_str("phase_passkey totp-verify: REJECTED "); stderr_str(err_name(rc)); stderr_str("\n")
        return 1i32
      }
      stdout_esc(color, "[1;38;2;34;211;238m")
      stdout_str("VALID"); stdout_esc(color, "[0m")
      stdout_str(" step="); stdout_u64(mo2[0])
      stdout_str(" drift="); stdout_i64(mo2[1] as i64); stdout_str("\n")
      return 0i32
    }

    if arg_eq(cmd, cmd_len, "otpauth-parse") {
      if !has_uri { stderr_str("phase_passkey otpauth-parse: requires --uri\n"); return 2i32 }
      let mut sec = alloc<u8>(256usize) in mr
      let mut lbl = alloc<u8>(512usize) in mr
      let mut iss = alloc<u8>(256usize) in mr
      let mut meta = alloc<u64>(8usize) in mr
      let rc: i32 = parse_otpauth_uri(uri_arg, uri_len, sec, lbl, iss, meta)
      if rc != OK {
        stderr_str("phase_passkey otpauth-parse: REJECTED "); stderr_str(err_name(rc)); stderr_str("\n")
        return 1i32
      }
      stdout_esc(color, "[38;2;34;211;238m"); stdout_str("type="); stdout_esc(color, "[0m")
      stdout_str(if meta[0] == 1u64 { "totp" } else { "hotp" })
      stdout_str(" label="); stdout_slice(lbl, 0usize, meta[6] as usize)
      if meta[7] > 0u64 { stdout_str(" issuer="); stdout_slice(iss, 0usize, meta[7] as usize) }
      stdout_str(" alg="); stdout_str(alg_name(meta[1] as u8))
      stdout_str(" digits="); stdout_u64(meta[2])
      if meta[0] == 1u64 { stdout_str(" period="); stdout_u64(meta[3]) }
      else { stdout_str(" counter="); stdout_u64(meta[4]) }
      stdout_str(" secret_bytes="); stdout_u64(meta[5]); stdout_str("\n")
      return 0i32
    }

    if arg_eq(cmd, cmd_len, "cose-decode") {
      if !has_cose { stderr_str("phase_passkey cose-decode: requires --cose-hex\n"); return 2i32 }
      let mut cbuf = alloc<u8>(2048usize) in mr
      let clen: i64 = decode_hex_strict(cose_hex, cose_hlen, cbuf, 2048usize)
      if clen <= 0i64 { stderr_str("phase_passkey cose-decode: ERR_INVALID_HEX\n"); return 1i32 }
      let mut pk32 = alloc<u8>(32usize) in mr
      let mut end_o = alloc<usize>(1usize) in mr
      let mut hd = alloc<u64>(4usize) in mr
      let rc: i32 = cose_decode_ed25519_sc(cbuf, 0usize, clen as usize, false, pk32, end_o, hd)
      if rc != OK {
        stderr_str("phase_passkey cose-decode: REJECTED "); stderr_str(err_name(rc)); stderr_str("\n")
        return 1i32
      }
      stdout_esc(color, "[38;2;34;211;238m"); stdout_str("kty=OKP alg=EdDSA crv=Ed25519 pk="); stdout_esc(color, "[0m")
      stdout_hex_bytes(pk32, 32usize); stdout_str("\n")
      return 0i32
    }

    let is_ws: bool = arg_eq(cmd, cmd_len, "webauthn-sign")
    let is_wv: bool = arg_eq(cmd, cmd_len, "webauthn-verify")
    if is_ws || is_wv {
      let mut chal = alloc<u8>(256usize) in mr
      let mut k256 = alloc<u32>(64usize) in mr; sha256_init_k(k256)
      let mut k512 = alloc<u64>(80usize) in mr; sha512_init_k(k512)
      let mut base_tbl = alloc<i64>(256usize * 30usize) in mr
      let mut bi_tbl = alloc<i64>(8usize * 40usize) in mr
      let mut ws_i64 = alloc<i64>(1200usize) in mr
      let mut ws_u64 = alloc<u64>(160usize) in mr
      let mut ws_u32 = alloc<u32>(96usize) in mr
      let mut ws_u8 = alloc<u8>(1700usize) in mr

      if is_ws {
        if !has_sk || !has_rp || !has_orig || !has_chal {
          stderr_str("webauthn-sign: missing required flags\n"); return 2i32
        }
        let mut sk = alloc<u8>(64usize) in mr
        if decode_hex_strict(sk_hex, sk_hlen, sk, 64usize) != 32i64 {
          stderr_str("phase_passkey webauthn-sign: ERR_INVALID_HEX\n"); return 1i32
        }
        let chal_len: i64 = base64url_decode_strict(chal_arg, 0usize, chal_alen, chal, 256usize)
        if chal_len <= 0i64 { stderr_str("phase_passkey webauthn-sign: ERR_INVALID_B64U\n"); return 1i32 }
        ed_build_tables(base_tbl, bi_tbl)
        let mut cose42 = alloc<u8>(42usize) in mr
        let mut auth37 = alloc<u8>(37usize) in mr
        let mut cj = alloc<u8>(1024usize) in mr
        let mut cjl = alloc<usize>(1usize) in mr
        let mut sig64 = alloc<u8>(64usize) in mr
        let rc: i32 = webauthn_mint_assertion_sc(
          sk, rp_arg, rp_alen, orig_arg, orig_alen, chal, chal_len as usize, flags_v, sign_count_v,
          k256, k512, base_tbl, cose42, auth37, cj, cjl, sig64, ws_i64, ws_u64, ws_u32, ws_u8
        )
        if rc != OK { stderr_str("phase_passkey webauthn-sign: "); stderr_str(err_name(rc)); stderr_str("\n"); return 1i32 }
        stdout_esc(color, "[38;2;56;189;248m"); stdout_str("cose_hex="); stdout_esc(color, "[0m"); stdout_hex_bytes(cose42, 42usize)
        stdout_str(" auth_hex="); stdout_hex_bytes(auth37, 37usize)
        stdout_str(" sig_hex="); stdout_hex_bytes(sig64, 64usize)
        stdout_str(" client_json="); stdout_slice(cj, 0usize, cjl[0]); stdout_str("\n")
        return 0i32
      }

      if !has_cose || !has_auth || !has_sig || (!has_cj && !has_cfile) || !has_rp || !has_orig || !has_chal || !has_stored_count {
        stderr_str("webauthn-verify: missing required flags\n")
        return 2i32
      }
      let mut cose = alloc<u8>(2048usize) in mr
      let mut auth = alloc<u8>(2048usize) in mr
      let mut sig = alloc<u8>(128usize) in mr
      let cose_len: i64 = decode_hex_strict(cose_hex, cose_hlen, cose, 2048usize)
      let auth_len: i64 = decode_hex_strict(auth_hex, auth_hlen, auth, 2048usize)
      let sig_len: i64 = decode_hex_strict(sig_hex, sig_hlen, sig, 128usize)
      if cose_len <= 0i64 || auth_len <= 0i64 || sig_len != 64i64 {
        stderr_str("phase_passkey webauthn-verify: ERR_INVALID_HEX\n"); return 1i32
      }
      let chal_len: i64 = base64url_decode_strict(chal_arg, 0usize, chal_alen, chal, 256usize)
      if chal_len <= 0i64 { stderr_str("phase_passkey webauthn-verify: ERR_INVALID_B64U\n"); return 1i32 }

      let mut cj_buf = alloc<u8>(8192usize) in mr
      let mut cj_len: usize = 0usize
      if has_cfile {
        let flen: i64 = read_file_all(cfile_arg, cj_buf, 8192usize)
        if flen <= 0i64 { stderr_str("phase_passkey webauthn-verify: ERR_IO\n"); return 1i32 }
        cj_len = flen as usize
      } else {
        for i in 0usize..cj_alen { cj_buf[i] = cj_arg[i] }
        cj_len = cj_alen
      }

      ed_build_tables(base_tbl, bi_tbl)
      let mut ws_usz = alloc<usize>(4usize) in mr
      let mut meta = alloc<u64>(2usize) in mr

      let rc: i32 = webauthn_verify_assertion_sc(
        cose, cose_len as usize, auth, auth_len as usize, cj_buf, cj_len, sig, 64usize,
        rp_arg, rp_alen, orig_arg, orig_alen, chal, chal_len as usize,
        stored_count_v, require_uv, k256, k512, bi_tbl, meta,
        ws_i64, ws_u64, ws_u32, ws_u8, ws_usz
      )
      if rc != OK {
        stderr_str("phase_passkey webauthn-verify: REJECTED "); stderr_str(err_name(rc)); stderr_str("\n")
        return 1i32
      }
      let f: u64 = meta[1]
      stdout_esc(color, "[1;38;2;34;211;238m")
      stdout_str("VALID"); stdout_esc(color, "[0m")
      stdout_str(" rp_id="); stdout_slice(rp_arg, 0usize, rp_alen)
      stdout_str(" sign_count="); stdout_u64(meta[0])
      stdout_str(" flags=")
      let fl_names: [str; 6] = ["UP:", ",UV:", ",BE:", ",BS:", ",AT:", ",ED:"]
      let fl_shifts: [u64; 6] = [0u64, 2u64, 3u64, 4u64, 6u64, 7u64]
      for fi in 0usize..6usize {
        stdout_str(fl_names[fi]); stdout_u64((f >> fl_shifts[fi]) & 1u64)
      }
      stdout_str("\n")
      return 0i32
    }

    stderr_str("phase_passkey: unknown command (try --help)\n")
    2i32
  }
}
