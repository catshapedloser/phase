// phase_ssh.ph -- Pure-Phase Zero-Unsafe SSH-2 Binary Packet Wire Codec (RFC 4251/4253/4254),
// Curve25519 KEX (RFC 7748/8731), OpenSSH chacha20-poly1305@openssh.com AEAD Framing,
// OpenSSH Ed25519 Public/Private Key Parser & SHA-256 Fingerprint Tool,
// known_hosts HMAC-SHA1 Verifier, and CVE-2023-48795 Terrapin Strict-KEX Enforcer.
//
// Zero external crypto libraries. Zero `unsafe`. Pure ASCII source.
// SECURITY NOTICE: Engineering implementation in pure Phase; not independently
// side-channel audited for production secrets.

use std::env::env_is_nonempty;
use std::fs::{open_ro, lseek_fd, seek_set, seek_end, read_fd_range, close_fd};

// ============================================================================
// 1. Protocol Constants & Fail-Closed Error Codes
// ============================================================================

const SSH_MAX_PACKET_LEN: usize = 262144usize
const SSH_MAX_BANNER_LEN: usize = 255usize
const SSH_MAX_FILE_BYTES: usize = 4194304usize

// SSH-2 Message Numbers (RFC 4253, RFC 4252, RFC 4254)
const SSH_MSG_DISCONNECT: u8 = 1u8
const SSH_MSG_IGNORE: u8 = 2u8
const SSH_MSG_UNIMPLEMENTED: u8 = 3u8
const SSH_MSG_DEBUG: u8 = 4u8
const SSH_MSG_SERVICE_REQUEST: u8 = 5u8
const SSH_MSG_SERVICE_ACCEPT: u8 = 6u8
const SSH_MSG_EXT_INFO: u8 = 7u8
const SSH_MSG_KEXINIT: u8 = 20u8
const SSH_MSG_NEWKEYS: u8 = 21u8
const SSH_MSG_KEX_ECDH_INIT: u8 = 30u8
const SSH_MSG_KEX_ECDH_REPLY: u8 = 31u8
const SSH_MSG_USERAUTH_REQUEST: u8 = 50u8
const SSH_MSG_CHANNEL_OPEN: u8 = 90u8
const SSH_MSG_CHANNEL_DATA: u8 = 94u8
const SSH_MSG_CHANNEL_EOF: u8 = 96u8
const SSH_MSG_CHANNEL_CLOSE: u8 = 97u8

// Fail-closed error codes
const SSH_OK: i32 = 0i32
const ERR_EOF: i32 = -1i32
const ERR_BAD_BANNER: i32 = -2i32
const ERR_BAD_PACKET_LEN: i32 = -3i32
const ERR_BAD_PADDING: i32 = -4i32
const ERR_BAD_ALIGN: i32 = -5i32
const ERR_TRUNCATED: i32 = -6i32
const ERR_NON_CANONICAL_MPINT: i32 = -7i32
const ERR_BAD_NAMELIST: i32 = -8i32
const ERR_BAD_BOOLEAN: i32 = -9i32
const ERR_BAD_MSG: i32 = -10i32
const ERR_TRAILING_BYTES: i32 = -11i32
const ERR_BAD_TAG: i32 = -12i32
const ERR_LOW_ORDER_POINT: i32 = -13i32
const ERR_BAD_BASE64: i32 = -14i32
const ERR_BAD_KEY_FORMAT: i32 = -15i32
const ERR_BAD_KEY_MAGIC: i32 = -16i32
const ERR_UNSUPPORTED_CIPHER: i32 = -17i32
const ERR_CHECKINT_MISMATCH: i32 = -18i32
const ERR_KEY_MISMATCH: i32 = -19i32
const ERR_BAD_KEY_PADDING: i32 = -20i32
const ERR_TERRAPIN_PREFIX: i32 = -21i32
const ERR_TERRAPIN_MID_KEX: i32 = -22i32
const ERR_TERRAPIN_ORDER: i32 = -23i32
const ERR_KNOWN_HOSTS_BAD: i32 = -24i32
const ERR_KNOWN_HOSTS_MISS: i32 = -25i32
const ERR_CAPACITY: i32 = -26i32
const ERR_IO: i32 = -27i32

fn err_name(rc: i32) -> str {
  if rc == SSH_OK { return "OK" }
  if rc == ERR_EOF { return "ERR_EOF" }
  if rc == ERR_BAD_BANNER { return "ERR_BAD_BANNER" }
  if rc == ERR_BAD_PACKET_LEN { return "ERR_BAD_PACKET_LEN" }
  if rc == ERR_BAD_PADDING { return "ERR_BAD_PADDING" }
  if rc == ERR_BAD_ALIGN { return "ERR_BAD_ALIGN" }
  if rc == ERR_TRUNCATED { return "ERR_TRUNCATED" }
  if rc == ERR_NON_CANONICAL_MPINT { return "ERR_NON_CANONICAL_MPINT" }
  if rc == ERR_BAD_NAMELIST { return "ERR_BAD_NAMELIST" }
  if rc == ERR_BAD_BOOLEAN { return "ERR_BAD_BOOLEAN" }
  if rc == ERR_BAD_MSG { return "ERR_BAD_MSG" }
  if rc == ERR_TRAILING_BYTES { return "ERR_TRAILING_BYTES" }
  if rc == ERR_BAD_TAG { return "ERR_BAD_TAG" }
  if rc == ERR_LOW_ORDER_POINT { return "ERR_LOW_ORDER_POINT" }
  if rc == ERR_BAD_BASE64 { return "ERR_BAD_BASE64" }
  if rc == ERR_BAD_KEY_FORMAT { return "ERR_BAD_KEY_FORMAT" }
  if rc == ERR_BAD_KEY_MAGIC { return "ERR_BAD_KEY_MAGIC" }
  if rc == ERR_UNSUPPORTED_CIPHER { return "ERR_UNSUPPORTED_CIPHER" }
  if rc == ERR_CHECKINT_MISMATCH { return "ERR_CHECKINT_MISMATCH" }
  if rc == ERR_KEY_MISMATCH { return "ERR_KEY_MISMATCH" }
  if rc == ERR_BAD_KEY_PADDING { return "ERR_BAD_KEY_PADDING" }
  if rc == ERR_TERRAPIN_PREFIX { return "ERR_TERRAPIN_PREFIX_INJECTION" }
  if rc == ERR_TERRAPIN_MID_KEX { return "ERR_TERRAPIN_MID_KEX_INJECTION" }
  if rc == ERR_TERRAPIN_ORDER { return "ERR_TERRAPIN_BAD_KEX_ORDER" }
  if rc == ERR_KNOWN_HOSTS_BAD { return "ERR_KNOWN_HOSTS_MALFORMED" }
  if rc == ERR_KNOWN_HOSTS_MISS { return "ERR_KNOWN_HOSTS_NO_MATCH" }
  if rc == ERR_CAPACITY { return "ERR_CAPACITY" }
  if rc == ERR_IO { return "ERR_IO" }
  "ERR_UNKNOWN"
}

// ============================================================================
// 2. Low-Level Byte, Endian, Constant-Time, FNV-1a, I/O & ANSI Helpers
// ============================================================================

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
  }
}

fn stdout_slice(buf: &[u8], off: usize, len: usize) -> () {
  if len == 0usize || off + len > buf.len() { return }
  let _w: i64 = write_stdout_bytes(&buf[off..(off + len)])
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

fn stdout_hex_bytes(src: &[u8], off: usize, n: usize) -> () {
  if n == 0usize || off + n > src.len() { return }
  region r {
    let mut b = alloc<u8>(n * 2usize) in r
    for i in 0usize..n {
      let hi: u32 = ((src[off + i] >> 4u8) & 15u8) as u32
      let lo: u32 = (src[off + i] & 15u8) as u32
      b[i * 2usize] = if hi < 10u32 { (48u32 + hi) as u8 } else { (87u32 + hi) as u8 }
      b[i * 2usize + 1usize] = if lo < 10u32 { (48u32 + lo) as u8 } else { (87u32 + lo) as u8 }
    }
    let _w: i64 = write_stdout_bytes(&b[0usize..(n * 2usize)])
  }
}

fn stdout_hex_u64(v: u64) -> () {
  region r {
    let mut b = alloc<u8>(8usize) in r
    write_u64_be(b, 0usize, v)
    stdout_hex_bytes(b, 0usize, 8usize)
  }
}

fn read_u32_be(buf: &[u8], off: usize) -> u32 {
  load_be32(buf, off)
}

fn write_u32_be(buf: &mut [u8], off: usize, v: u32) -> () {
  store_be32(buf, off, v)
}

fn write_u32_le(buf: &mut [u8], off: usize, v: u32) -> () {
  store_le32(buf, off, v)
}

fn write_u64_be(buf: &mut [u8], off: usize, v: u64) -> () {
  store_be32(buf, off, ((v >> 32u64) & 0xFFFFFFFFu64) as u32)
  store_be32(buf, off + 4usize, (v & 0xFFFFFFFFu64) as u32)
}

fn bswap32(v: u32) -> u32 {
  ((v & 0xFFu32) << 24u32) | (((v >> 8u32) & 0xFFu32) << 16u32) | (((v >> 16u32) & 0xFFu32) << 8u32) | ((v >> 24u32) & 0xFFu32)
}

fn copy_bytes(dst: &mut [u8], doff: usize, src: &[u8], soff: usize, len: usize) -> () {
  for i in 0usize..len {
    dst[doff + i] = src[soff + i]
  }
}

fn copy_str(dst: &mut [u8], doff: usize, s: str) -> usize {
  let n: usize = s.len()
  for i in 0usize..n {
    dst[doff + i] = str_byte(s, i)
  }
  n
}

fn arg_eq(buf: &[u8], len: usize, lit: str) -> bool {
  if len != lit.len() { return false }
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

fn ct_eq_bytes(a: &[u8], a_off: usize, b: &[u8], b_off: usize, n: usize) -> bool {
  if a_off + n > a.len() || b_off + n > b.len() { return false }
  let mut diff: u32 = 0u32
  for i in 0usize..n {
    diff = diff | ((a[a_off + i] ^ b[b_off + i]) as u32)
  }
  diff == 0u32
}

fn hex_val(ch: u8) -> i32 {
  if ch >= 48u8 && ch <= 57u8 { return (ch - 48u8) as i32 }
  if ch >= 97u8 && ch <= 102u8 { return (ch - 87u8) as i32 }
  if ch >= 65u8 && ch <= 70u8 { return (ch - 55u8) as i32 }
  -1i32
}

fn decode_hex_str(s: str, out: &mut [u8]) -> usize {
  let n: usize = s.len()
  if (n & 1usize) != 0usize { return 0usize }
  let m: usize = n / 2usize
  if m > out.len() { return 0usize }
  for i in 0usize..m {
    let hi: i32 = hex_val(str_byte(s, i * 2usize))
    let lo: i32 = hex_val(str_byte(s, i * 2usize + 1usize))
    if hi < 0i32 || lo < 0i32 { return 0usize }
    out[i] = (((hi as u32) << 4u32) | (lo as u32)) as u8
  }
  m
}

fn parse_usize_ascii(buf: &[u8], len: usize) -> i64 {
  if len == 0usize || len > buf.len() { return -1i64 }
  let mut v: u64 = 0u64
  for i in 0usize..len {
    let c: u8 = buf[i]
    if c < 48u8 || c > 57u8 { return -1i64 }
    let d: u64 = (c - 48u8) as u64
    if v > 184467440737095516u64 { return -1i64 }
    v = v * 10u64 + d
  }
  v as i64
}

fn fnv1a_init() -> u64 {
  0xcbf29ce484222325u64
}

fn fnv1a_u8(h: u64, b: u8) -> u64 {
  wrapping_mul(h ^ (b as u64), 0x100000001b3u64)
}

fn fnv1a_bytes(h_in: u64, buf: &[u8], off: usize, len: usize) -> u64
  requires off + len <= buf.len()
{
  let mut h: u64 = h_in
  for i in 0usize..len {
    h = wrapping_mul(h ^ (buf[off + i] as u64), 0x100000001b3u64)
  }
  h
}

fn fnv1a_u64(h_in: u64, v: u64) -> u64 {
  let mut h: u64 = h_in
  for i in 0usize..8usize {
    let sh: u64 = (i as u64) * 8u64
    h = wrapping_mul(h ^ ((v >> sh) & 255u64), 0x100000001b3u64)
  }
  h
}

fn read_file_strict(path_buf: &[u8], path_len: usize, out: &mut [u8], out_len: &mut [usize]) -> i32
  requires out_len.len() >= 1usize
{
  out_len[0usize] = 0usize
  if path_len == 0usize || path_len > path_buf.len() { return ERR_IO }
  for i in 0usize..path_len {
    if path_buf[i] == 0u8 { return ERR_IO }
  }
  let fd: i32 = open_ro(&path_buf[0usize..path_len])
  if fd < 0i32 { return ERR_IO }
  let sz_i: i64 = lseek_fd(fd, 0i64, seek_end())
  if sz_i < 0i64 {
    let _c: i32 = close_fd(fd)
    return ERR_IO
  }
  let sz: usize = sz_i as usize
  if sz > out.len() {
    let _c: i32 = close_fd(fd)
    return ERR_CAPACITY
  }
  let sk: i64 = lseek_fd(fd, 0i64, seek_set())
  if sk < 0i64 {
    let _c: i32 = close_fd(fd)
    return ERR_IO
  }
  let mut got: usize = 0usize
  while got < sz && sz <= out.len() {
    let want: usize = sz - got
    let nr: i64 = read_fd_range(fd, &mut out[got..sz], want)
    if nr <= 0i64 {
      let _c: i32 = close_fd(fd)
      return ERR_IO
    }
    got = got + (nr as usize)
  }
  let _c: i32 = close_fd(fd)
  out_len[0usize] = got
  SSH_OK
}

// ============================================================================
// 3. Strict RFC 4648 Standard Base64 Codec (Encode with/without pad, Strict Decode)
// ============================================================================

fn b64_enc_sextet(v: u32) -> u8 {
  if v < 26u32 { return (65u32 + v) as u8 }
  if v < 52u32 { return (97u32 + (v - 26u32)) as u8 }
  if v < 62u32 { return (48u32 + (v - 52u32)) as u8 }
  if v == 62u32 { return 43u8 } // '+'
  47u8 // '/'
}

fn b64_dec_char(c: u8) -> i32 {
  if c >= 65u8 && c <= 90u8 { return (c - 65u8) as i32 }
  if c >= 97u8 && c <= 122u8 { return (c - 97u8 + 26u8) as i32 }
  if c >= 48u8 && c <= 57u8 { return (c - 48u8 + 52u8) as i32 }
  if c == 43u8 { return 62i32 }
  if c == 47u8 { return 63i32 }
  -1i32
}

fn b64_encode(src: &[u8], off: usize, len: usize, dst: &mut [u8], doff: usize, with_pad: bool) -> usize
  requires off + len <= src.len()
{
  let mut p: usize = doff
  let mut i: usize = 0usize
  while i + 3usize <= len && off + i + 3usize <= src.len() && p + 4usize <= dst.len() {
    let b0: u32 = src[off + i] as u32
    let b1: u32 = src[off + i + 1usize] as u32
    let b2: u32 = src[off + i + 2usize] as u32
    let v: u32 = (b0 << 16u32) | (b1 << 8u32) | b2
    dst[p] = b64_enc_sextet((v >> 18u32) & 63u32)
    dst[p + 1usize] = b64_enc_sextet((v >> 12u32) & 63u32)
    dst[p + 2usize] = b64_enc_sextet((v >> 6u32) & 63u32)
    dst[p + 3usize] = b64_enc_sextet(v & 63u32)
    p = p + 4usize
    i = i + 3usize
  }
  let rem: usize = len - i
  if rem == 1usize {
    if off + i < src.len() && p + 4usize <= dst.len() {
      let b0: u32 = src[off + i] as u32
      dst[p] = b64_enc_sextet((b0 >> 2u32) & 63u32)
      dst[p + 1usize] = b64_enc_sextet((b0 & 3u32) << 4u32)
      p = p + 2usize
      if with_pad {
        dst[p] = 61u8
        dst[p + 1usize] = 61u8
        p = p + 2usize
      }
    }
  } else if rem == 2usize {
    if off + i + 1usize < src.len() && p + 4usize <= dst.len() {
      let b0: u32 = src[off + i] as u32
      let b1: u32 = src[off + i + 1usize] as u32
      dst[p] = b64_enc_sextet((b0 >> 2u32) & 63u32)
      dst[p + 1usize] = b64_enc_sextet(((b0 & 3u32) << 4u32) | ((b1 >> 4u32) & 15u32))
      dst[p + 2usize] = b64_enc_sextet((b1 & 15u32) << 2u32)
      p = p + 3usize
      if with_pad {
        dst[p] = 61u8
        p = p + 1usize
      }
    }
  }
  p - doff
}

// Strict Base64 decode: rejects non-alphabet chars, bad length, bad '=' positions,
// and non-zero canonical trailing pad bits. If allow_ws is true (PEM body), skips \r and \n.
fn b64_decode_strict(src: &[u8], off: usize, len: usize, dst: &mut [u8], doff: usize, dst_cap: usize, allow_ws: bool, out_len: &mut [usize]) -> i32
  requires off + len <= src.len() && doff + dst_cap <= dst.len() && out_len.len() >= 1usize
{
  out_len[0usize] = 0usize
  let mut q0: i32 = 0i32
  let mut q1: i32 = 0i32
  let mut q2: i32 = 0i32
  let mut q3: i32 = 0i32
  let mut qcnt: usize = 0usize
  let mut pads: usize = 0usize
  let mut seen_pad: bool = false
  let mut written: usize = 0usize

  for i in 0usize..len {
    let ch: u8 = src[off + i]
    if allow_ws && (ch == 10u8 || ch == 13u8) {
      continue
    }
    if seen_pad {
      if ch == 61u8 && qcnt == 3usize && pads == 1usize {
        pads = 2usize
        q3 = 0i32
        qcnt = 4usize
      } else {
        return ERR_BAD_BASE64
      }
    } else if ch == 61u8 {
      if qcnt < 2usize { return ERR_BAD_BASE64 }
      seen_pad = true
      pads = 1usize
      if qcnt == 2usize { q2 = 0i32 } else { q3 = 0i32 }
      qcnt = qcnt + 1usize
    } else {
      let v: i32 = b64_dec_char(ch)
      if v < 0i32 { return ERR_BAD_BASE64 }
      if qcnt == 0usize { q0 = v }
      else if qcnt == 1usize { q1 = v }
      else if qcnt == 2usize { q2 = v }
      else { q3 = v }
      qcnt = qcnt + 1usize
    }

    if qcnt == 4usize {
      if pads == 0usize {
        if written + 3usize > dst_cap { return ERR_CAPACITY }
        let triple: u32 = ((q0 as u32) << 18u32) | ((q1 as u32) << 12u32) | ((q2 as u32) << 6u32) | (q3 as u32)
        dst[doff + written] = ((triple >> 16u32) & 255u32) as u8
        dst[doff + written + 1usize] = ((triple >> 8u32) & 255u32) as u8
        dst[doff + written + 2usize] = (triple & 255u32) as u8
        written = written + 3usize
      } else if pads == 1usize {
        if ((q2 as u32) & 3u32) != 0u32 { return ERR_BAD_BASE64 }
        if written + 2usize > dst_cap { return ERR_CAPACITY }
        let triple: u32 = ((q0 as u32) << 18u32) | ((q1 as u32) << 12u32) | ((q2 as u32) << 6u32)
        dst[doff + written] = ((triple >> 16u32) & 255u32) as u8
        dst[doff + written + 1usize] = ((triple >> 8u32) & 255u32) as u8
        written = written + 2usize
      } else {
        if ((q1 as u32) & 15u32) != 0u32 { return ERR_BAD_BASE64 }
        if written + 1usize > dst_cap { return ERR_CAPACITY }
        let triple: u32 = ((q0 as u32) << 18u32) | ((q1 as u32) << 12u32)
        dst[doff + written] = ((triple >> 16u32) & 255u32) as u8
        written = written + 1usize
      }
      qcnt = 0usize
    }
  }

  if qcnt != 0usize {
    if seen_pad { return ERR_BAD_BASE64 }
    if qcnt == 1usize { return ERR_BAD_BASE64 }
    if qcnt == 2usize {
      if ((q1 as u32) & 15u32) != 0u32 { return ERR_BAD_BASE64 }
      if written + 1usize > dst_cap { return ERR_CAPACITY }
      dst[doff + written] = ((((q0 as u32) << 2u32) | ((q1 as u32) >> 4u32)) & 255u32) as u8
      written = written + 1usize
    } else {
      if ((q2 as u32) & 3u32) != 0u32 { return ERR_BAD_BASE64 }
      if written + 2usize > dst_cap { return ERR_CAPACITY }
      let triple: u32 = ((q0 as u32) << 18u32) | ((q1 as u32) << 12u32) | ((q2 as u32) << 6u32)
      dst[doff + written] = ((triple >> 16u32) & 255u32) as u8
      dst[doff + written + 1usize] = ((triple >> 8u32) & 255u32) as u8
      written = written + 2usize
    }
  }

  out_len[0usize] = written
  SSH_OK
}

// ============================================================================
// 4. FIPS 180-4 SHA-256
// ============================================================================

fn init_sha256_k(k: &mut [u32]) -> ()
  requires k.len() >= 64usize
{
  k[0usize] = 0x428a2f98u32; k[1usize] = 0x71374491u32; k[2usize] = 0xb5c0fbcfu32; k[3usize] = 0xe9b5dba5u32
  k[4usize] = 0x3956c25bu32; k[5usize] = 0x59f111f1u32; k[6usize] = 0x923f82a4u32; k[7usize] = 0xab1c5ed5u32
  k[8usize] = 0xd807aa98u32; k[9usize] = 0x12835b01u32; k[10usize] = 0x243185beu32; k[11usize] = 0x550c7dc3u32
  k[12usize] = 0x72be5d74u32; k[13usize] = 0x80deb1feu32; k[14usize] = 0x9bdc06a7u32; k[15usize] = 0xc19bf174u32
  k[16usize] = 0xe49b69c1u32; k[17usize] = 0xefbe4786u32; k[18usize] = 0x0fc19dc6u32; k[19usize] = 0x240ca1ccu32
  k[20usize] = 0x2de92c6fu32; k[21usize] = 0x4a7484aau32; k[22usize] = 0x5cb0a9dcu32; k[23usize] = 0x76f988dau32
  k[24usize] = 0x983e5152u32; k[25usize] = 0xa831c66du32; k[26usize] = 0xb00327c8u32; k[27usize] = 0xbf597fc7u32
  k[28usize] = 0xc6e00bf3u32; k[29usize] = 0xd5a79147u32; k[30usize] = 0x06ca6351u32; k[31usize] = 0x14292967u32
  k[32usize] = 0x27b70a85u32; k[33usize] = 0x2e1b2138u32; k[34usize] = 0x4d2c6dfcu32; k[35usize] = 0x53380d13u32
  k[36usize] = 0x650a7354u32; k[37usize] = 0x766a0abbu32; k[38usize] = 0x81c2c92eu32; k[39usize] = 0x92722c85u32
  k[40usize] = 0xa2bfe8a1u32; k[41usize] = 0xa81a664bu32; k[42usize] = 0xc24b8b70u32; k[43usize] = 0xc76c51a3u32
  k[44usize] = 0xd192e819u32; k[45usize] = 0xd6990624u32; k[46usize] = 0xf40e3585u32; k[47usize] = 0x106aa070u32
  k[48usize] = 0x19a4c116u32; k[49usize] = 0x1e376c08u32; k[50usize] = 0x2748774cu32; k[51usize] = 0x34b0bcb5u32
  k[52usize] = 0x391c0cb3u32; k[53usize] = 0x4ed8aa4au32; k[54usize] = 0x5b9cca4fu32; k[55usize] = 0x682e6ff3u32
  k[56usize] = 0x748f82eeu32; k[57usize] = 0x78a5636fu32; k[58usize] = 0x84c87814u32; k[59usize] = 0x8cc70208u32
  k[60usize] = 0x90befffau32; k[61usize] = 0xa4506cebu32; k[62usize] = 0xbef9a3f7u32; k[63usize] = 0xc67178f2u32
}

fn sha256_compress(k: &[u32], w: &mut [u32], st: &mut [u32], blk: &[u8], boff: usize) -> ()
  requires k.len() >= 64usize && w.len() >= 64usize && st.len() >= 8usize && boff + 64usize <= blk.len()
{
  for i in 0usize..16usize {
    w[i] = load_be32(blk, boff + i * 4usize)
  }
  for i in 16usize..64usize {
    let w15: u32 = w[i - 15usize]
    let s0: u32 = rotr32(w15, 7u32) ^ rotr32(w15, 18u32) ^ (w15 >> 3u32)
    let w2: u32 = w[i - 2usize]
    let s1: u32 = rotr32(w2, 17u32) ^ rotr32(w2, 19u32) ^ (w2 >> 10u32)
    w[i] = wrapping_add(wrapping_add(w[i - 16usize], s0), wrapping_add(w[i - 7usize], s1))
  }
  let mut a: u32 = st[0usize]
  let mut b: u32 = st[1usize]
  let mut c: u32 = st[2usize]
  let mut d: u32 = st[3usize]
  let mut e: u32 = st[4usize]
  let mut f: u32 = st[5usize]
  let mut g: u32 = st[6usize]
  let mut h: u32 = st[7usize]
  for i in 0usize..64usize {
    let S1: u32 = rotr32(e, 6u32) ^ rotr32(e, 11u32) ^ rotr32(e, 25u32)
    let ch: u32 = (e & f) ^ ((e ^ 0xFFFFFFFFu32) & g)
    let t1: u32 = wrapping_add(wrapping_add(wrapping_add(h, S1), ch), wrapping_add(k[i], w[i]))
    let S0: u32 = rotr32(a, 2u32) ^ rotr32(a, 13u32) ^ rotr32(a, 22u32)
    let maj: u32 = (a & b) ^ (a & c) ^ (b & c)
    let t2: u32 = wrapping_add(S0, maj)
    h = g
    g = f
    f = e
    e = wrapping_add(d, t1)
    d = c
    c = b
    b = a
    a = wrapping_add(t1, t2)
  }
  st[0usize] = wrapping_add(st[0usize], a)
  st[1usize] = wrapping_add(st[1usize], b)
  st[2usize] = wrapping_add(st[2usize], c)
  st[3usize] = wrapping_add(st[3usize], d)
  st[4usize] = wrapping_add(st[4usize], e)
  st[5usize] = wrapping_add(st[5usize], f)
  st[6usize] = wrapping_add(st[6usize], g)
  st[7usize] = wrapping_add(st[7usize], h)
}

fn sha256_with_scratch(k: &[u32], w: &mut [u32], st: &mut [u32], blk: &mut [u8], msg: &[u8], off: usize, len: usize, out: &mut [u8], ooff: usize) -> ()
  requires k.len() >= 64usize && w.len() >= 64usize && st.len() >= 8usize && blk.len() >= 64usize && off + len <= msg.len() && ooff + 32usize <= out.len()
{
  st[0usize] = 0x6a09e667u32; st[1usize] = 0xbb67ae85u32; st[2usize] = 0x3c6ef372u32; st[3usize] = 0xa54ff53au32
  st[4usize] = 0x510e527fu32; st[5usize] = 0x9b05688cu32; st[6usize] = 0x1f83d9abu32; st[7usize] = 0x5be0cd19u32
  let mut pos: usize = 0usize
  while pos + 64usize <= len {
    if off + pos + 64usize <= msg.len() {
      sha256_compress(k, w, st, msg, off + pos)
    }
    pos = pos + 64usize
  }
  let rem: usize = len - pos
  let mut bi: usize = 0usize
  while bi < 64usize { store_le32(blk, bi, 0u32); bi = bi + 4usize }
  let mut ci: usize = 0usize
  while ci + 4usize <= rem {
    store_le32(blk, ci, load_le32(msg, off + pos + ci))
    ci = ci + 4usize
  }
  while ci < rem {
    blk[ci] = msg[off + pos + ci]
    ci = ci + 1usize
  }
  blk[rem] = 0x80u8
  if rem >= 56usize {
    sha256_compress(k, w, st, blk, 0usize)
    bi = 0usize
    while bi < 64usize { store_le32(blk, bi, 0u32); bi = bi + 4usize }
  }
  let bits: u64 = (len as u64) * 8u64
  write_u64_be(blk, 56usize, bits)
  sha256_compress(k, w, st, blk, 0usize)
  for i in 0usize..8usize {
    store_be32(out, ooff + i * 4usize, st[i])
  }
}

fn sha256(msg: &[u8], off: usize, len: usize, out: &mut [u8], ooff: usize) -> ()
  requires off + len <= msg.len() && ooff + 32usize <= out.len()
{
  region sr {
    let mut k = alloc<u32>(64usize) in sr
    let mut w = alloc<u32>(64usize) in sr
    let mut st = alloc<u32>(8usize) in sr
    let mut blk = alloc<u8>(64usize) in sr
    init_sha256_k(k)
    sha256_with_scratch(k, w, st, blk, msg, off, len, out, ooff)
  }
}

// ============================================================================
// 5. FIPS 180-4 SHA-1 & RFC 2104 HMAC-SHA1 (for OpenSSH known_hosts |1|...|)
// ============================================================================

fn sha1_compress(w: &mut [u32], st: &mut [u32], blk: &[u8], boff: usize) -> ()
  requires w.len() >= 80usize && st.len() >= 5usize && boff + 64usize <= blk.len()
{
  for i in 0usize..16usize {
    w[i] = load_be32(blk, boff + i * 4usize)
  }
  for i in 16usize..80usize {
    w[i] = rotl32(w[i - 3usize] ^ w[i - 8usize] ^ w[i - 14usize] ^ w[i - 16usize], 1u32)
  }
  let mut a: u32 = st[0usize]
  let mut b: u32 = st[1usize]
  let mut c: u32 = st[2usize]
  let mut d: u32 = st[3usize]
  let mut e: u32 = st[4usize]
  for i in 0usize..20usize {
    let f: u32 = (b & c) | ((b ^ 0xFFFFFFFFu32) & d)
    let tmp: u32 = wrapping_add(wrapping_add(wrapping_add(rotl32(a, 5u32), f), wrapping_add(e, 0x5a827999u32)), w[i])
    e = d; d = c; c = rotl32(b, 30u32); b = a; a = tmp
  }
  for i in 20usize..40usize {
    let f: u32 = b ^ c ^ d
    let tmp: u32 = wrapping_add(wrapping_add(wrapping_add(rotl32(a, 5u32), f), wrapping_add(e, 0x6ed9eba1u32)), w[i])
    e = d; d = c; c = rotl32(b, 30u32); b = a; a = tmp
  }
  for i in 40usize..60usize {
    let f: u32 = (b & c) | (b & d) | (c & d)
    let tmp: u32 = wrapping_add(wrapping_add(wrapping_add(rotl32(a, 5u32), f), wrapping_add(e, 0x8f1bbcdcu32)), w[i])
    e = d; d = c; c = rotl32(b, 30u32); b = a; a = tmp
  }
  for i in 60usize..80usize {
    let f: u32 = b ^ c ^ d
    let tmp: u32 = wrapping_add(wrapping_add(wrapping_add(rotl32(a, 5u32), f), wrapping_add(e, 0xca62c1d6u32)), w[i])
    e = d; d = c; c = rotl32(b, 30u32); b = a; a = tmp
  }
  st[0usize] = wrapping_add(st[0usize], a)
  st[1usize] = wrapping_add(st[1usize], b)
  st[2usize] = wrapping_add(st[2usize], c)
  st[3usize] = wrapping_add(st[3usize], d)
  st[4usize] = wrapping_add(st[4usize], e)
}

fn sha1_with_scratch(w: &mut [u32], st: &mut [u32], blk: &mut [u8], msg: &[u8], off: usize, len: usize, out: &mut [u8], ooff: usize) -> ()
  requires w.len() >= 80usize && st.len() >= 5usize && blk.len() >= 64usize && off + len <= msg.len() && ooff + 20usize <= out.len()
{
  st[0usize] = 0x67452301u32
  st[1usize] = 0xefcdab89u32
  st[2usize] = 0x98badcfeu32
  st[3usize] = 0x10325476u32
  st[4usize] = 0xc3d2e1f0u32
  let mut pos: usize = 0usize
  while pos + 64usize <= len {
    if off + pos + 64usize <= msg.len() {
      sha1_compress(w, st, msg, off + pos)
    }
    pos = pos + 64usize
  }
  let rem: usize = len - pos
  for i in 0usize..64usize { blk[i] = 0u8 }
  for i in 0usize..rem { blk[i] = msg[off + pos + i] }
  blk[rem] = 0x80u8
  if rem >= 56usize {
    sha1_compress(w, st, blk, 0usize)
    for i in 0usize..64usize { blk[i] = 0u8 }
  }
  let bits: u64 = (len as u64) * 8u64
  write_u64_be(blk, 56usize, bits)
  sha1_compress(w, st, blk, 0usize)
  for i in 0usize..5usize {
    store_be32(out, ooff + i * 4usize, st[i])
  }
}

fn hmac_sha1_with_scratch(w: &mut [u32], st: &mut [u32], blk: &mut [u8], pad: &mut [u8], inner: &mut [u8], key: &[u8], koff: usize, klen: usize, msg: &[u8], moff: usize, mlen: usize, out: &mut [u8], ooff: usize) -> ()
  requires w.len() >= 80usize && st.len() >= 5usize && blk.len() >= 64usize && pad.len() >= 64usize && koff + klen <= key.len() && moff + mlen <= msg.len() && ooff + 20usize <= out.len()
{
  // pad[0..64] holds normalized key
  let mut pi: usize = 0usize
  while pi < 64usize { store_le32(pad, pi, 0u32); pi = pi + 4usize }
  if klen > 64usize {
    if koff + klen <= key.len() && 0usize + 20usize <= pad.len() {
      sha1_with_scratch(w, st, blk, key, koff, klen, pad, 0usize)
    }
  } else {
    for i in 0usize..klen { pad[i] = key[koff + i] }
  }
  // Inner hash: SHA1((key ^ 0x36) || msg)
  st[0usize] = 0x67452301u32
  st[1usize] = 0xefcdab89u32
  st[2usize] = 0x98badcfeu32
  st[3usize] = 0x10325476u32
  st[4usize] = 0xc3d2e1f0u32
  pi = 0usize
  while pi < 64usize { store_le32(blk, pi, load_le32(pad, pi) ^ 0x36363636u32); pi = pi + 4usize }
  sha1_compress(w, st, blk, 0usize)
  let mut pos: usize = 0usize
  while pos + 64usize <= mlen {
    if moff + pos + 64usize <= msg.len() {
      sha1_compress(w, st, msg, moff + pos)
    }
    pos = pos + 64usize
  }
  let rem: usize = mlen - pos
  pi = 0usize
  while pi < 64usize { store_le32(blk, pi, 0u32); pi = pi + 4usize }
  for i in 0usize..rem { blk[i] = msg[moff + pos + i] }
  blk[rem] = 0x80u8
  if rem >= 56usize {
    sha1_compress(w, st, blk, 0usize)
    pi = 0usize
    while pi < 64usize { store_le32(blk, pi, 0u32); pi = pi + 4usize }
  }
  let total_bits: u64 = ((64usize + mlen) as u64) * 8u64
  write_u64_be(blk, 56usize, total_bits)
  sha1_compress(w, st, blk, 0usize)
  for i in 0usize..5usize { store_be32(inner, i * 4usize, st[i]) }

  // Outer hash: SHA1((key ^ 0x5c) || inner[0..20])
  st[0usize] = 0x67452301u32
  st[1usize] = 0xefcdab89u32
  st[2usize] = 0x98badcfeu32
  st[3usize] = 0x10325476u32
  st[4usize] = 0xc3d2e1f0u32
  pi = 0usize
  while pi < 64usize { store_le32(blk, pi, load_le32(pad, pi) ^ 0x5c5c5c5cu32); pi = pi + 4usize }
  sha1_compress(w, st, blk, 0usize)
  pi = 20usize
  while pi < 64usize { store_le32(blk, pi, 0u32); pi = pi + 4usize }
  store_le32(blk, 0usize, load_le32(inner, 0usize))
  store_le32(blk, 4usize, load_le32(inner, 4usize))
  store_le32(blk, 8usize, load_le32(inner, 8usize))
  store_le32(blk, 12usize, load_le32(inner, 12usize))
  store_le32(blk, 16usize, load_le32(inner, 16usize))
  blk[20usize] = 0x80u8
  write_u64_be(blk, 56usize, 672u64) // (64 + 20) * 8 = 672 bits
  sha1_compress(w, st, blk, 0usize)
  for i in 0usize..5usize { store_be32(out, ooff + i * 4usize, st[i]) }
}

fn hmac_sha1(key: &[u8], koff: usize, klen: usize, msg: &[u8], moff: usize, mlen: usize, out: &mut [u8], ooff: usize) -> ()
  requires koff + klen <= key.len() && moff + mlen <= msg.len() && ooff + 20usize <= out.len()
{
  region hr {
    let mut w = alloc<u32>(80usize) in hr
    let mut st = alloc<u32>(5usize) in hr
    let mut blk = alloc<u8>(64usize) in hr
    let mut pad = alloc<u8>(64usize) in hr
    let mut inner = alloc<u8>(20usize) in hr
    hmac_sha1_with_scratch(w, st, blk, pad, inner, key, koff, klen, msg, moff, mlen, out, ooff)
  }
}

// ============================================================================
// 6. ChaCha20 & Poly1305 & OpenSSH chacha20-poly1305@openssh.com AEAD
// ============================================================================

fn chacha20_block_raw(k0: u32, k1: u32, k2: u32, k3: u32, k4: u32, k5: u32, k6: u32, k7: u32, w12: u32, w13: u32, w14: u32, w15: u32, out: &mut [u8], ooff: usize) -> () {
  let c0: u32 = 0x61707865u32
  let c1: u32 = 0x3320646eu32
  let c2: u32 = 0x79622d32u32
  let c3: u32 = 0x6b206574u32

  let mut x0: u32 = c0
  let mut x1: u32 = c1
  let mut x2: u32 = c2
  let mut x3: u32 = c3
  let mut x4: u32 = k0
  let mut x5: u32 = k1
  let mut x6: u32 = k2
  let mut x7: u32 = k3
  let mut x8: u32 = k4
  let mut x9: u32 = k5
  let mut x10: u32 = k6
  let mut x11: u32 = k7
  let mut x12: u32 = w12
  let mut x13: u32 = w13
  let mut x14: u32 = w14
  let mut x15: u32 = w15

  for _r in 0usize..10usize {
    // Column rounds
    x0 = wrapping_add(x0, x4); x12 = rotl32(x12 ^ x0, 16u32)
    x8 = wrapping_add(x8, x12); x4 = rotl32(x4 ^ x8, 12u32)
    x0 = wrapping_add(x0, x4); x12 = rotl32(x12 ^ x0, 8u32)
    x8 = wrapping_add(x8, x12); x4 = rotl32(x4 ^ x8, 7u32)

    x1 = wrapping_add(x1, x5); x13 = rotl32(x13 ^ x1, 16u32)
    x9 = wrapping_add(x9, x13); x5 = rotl32(x5 ^ x9, 12u32)
    x1 = wrapping_add(x1, x5); x13 = rotl32(x13 ^ x1, 8u32)
    x9 = wrapping_add(x9, x13); x5 = rotl32(x5 ^ x9, 7u32)

    x2 = wrapping_add(x2, x6); x14 = rotl32(x14 ^ x2, 16u32)
    x10 = wrapping_add(x10, x14); x6 = rotl32(x6 ^ x10, 12u32)
    x2 = wrapping_add(x2, x6); x14 = rotl32(x14 ^ x2, 8u32)
    x10 = wrapping_add(x10, x14); x6 = rotl32(x6 ^ x10, 7u32)

    x3 = wrapping_add(x3, x7); x15 = rotl32(x15 ^ x3, 16u32)
    x11 = wrapping_add(x11, x15); x7 = rotl32(x7 ^ x11, 12u32)
    x3 = wrapping_add(x3, x7); x15 = rotl32(x15 ^ x3, 8u32)
    x11 = wrapping_add(x11, x15); x7 = rotl32(x7 ^ x11, 7u32)

    // Diagonal rounds
    x0 = wrapping_add(x0, x5); x15 = rotl32(x15 ^ x0, 16u32)
    x10 = wrapping_add(x10, x15); x5 = rotl32(x5 ^ x10, 12u32)
    x0 = wrapping_add(x0, x5); x15 = rotl32(x15 ^ x0, 8u32)
    x10 = wrapping_add(x10, x15); x5 = rotl32(x5 ^ x10, 7u32)

    x1 = wrapping_add(x1, x6); x12 = rotl32(x12 ^ x1, 16u32)
    x11 = wrapping_add(x11, x12); x6 = rotl32(x6 ^ x11, 12u32)
    x1 = wrapping_add(x1, x6); x12 = rotl32(x12 ^ x1, 8u32)
    x11 = wrapping_add(x11, x12); x6 = rotl32(x6 ^ x11, 7u32)

    x2 = wrapping_add(x2, x7); x13 = rotl32(x13 ^ x2, 16u32)
    x8 = wrapping_add(x8, x13); x7 = rotl32(x7 ^ x8, 12u32)
    x2 = wrapping_add(x2, x7); x13 = rotl32(x13 ^ x2, 8u32)
    x8 = wrapping_add(x8, x13); x7 = rotl32(x7 ^ x8, 7u32)

    x3 = wrapping_add(x3, x4); x14 = rotl32(x14 ^ x3, 16u32)
    x9 = wrapping_add(x9, x14); x4 = rotl32(x4 ^ x9, 12u32)
    x3 = wrapping_add(x3, x4); x14 = rotl32(x14 ^ x3, 8u32)
    x9 = wrapping_add(x9, x14); x4 = rotl32(x4 ^ x9, 7u32)
  }

  store_le32(out, ooff + 0usize, wrapping_add(x0, c0))
  store_le32(out, ooff + 4usize, wrapping_add(x1, c1))
  store_le32(out, ooff + 8usize, wrapping_add(x2, c2))
  store_le32(out, ooff + 12usize, wrapping_add(x3, c3))
  store_le32(out, ooff + 16usize, wrapping_add(x4, k0))
  store_le32(out, ooff + 20usize, wrapping_add(x5, k1))
  store_le32(out, ooff + 24usize, wrapping_add(x6, k2))
  store_le32(out, ooff + 28usize, wrapping_add(x7, k3))
  store_le32(out, ooff + 32usize, wrapping_add(x8, k4))
  store_le32(out, ooff + 36usize, wrapping_add(x9, k5))
  store_le32(out, ooff + 40usize, wrapping_add(x10, k6))
  store_le32(out, ooff + 44usize, wrapping_add(x11, k7))
  store_le32(out, ooff + 48usize, wrapping_add(x12, w12))
  store_le32(out, ooff + 52usize, wrapping_add(x13, w13))
  store_le32(out, ooff + 56usize, wrapping_add(x14, w14))
  store_le32(out, ooff + 60usize, wrapping_add(x15, w15))
}

fn chacha20_block_xor_words(k0: u32, k1: u32, k2: u32, k3: u32, k4: u32, k5: u32, k6: u32, k7: u32, w12: u32, w13: u32, w14: u32, w15: u32, src: &[u8], soff: usize, dst: &mut [u8], doff: usize, full64: bool) -> ()
  requires soff + 16usize <= src.len() && doff + 16usize <= dst.len()
{
  let c0: u32 = 0x61707865u32
  let c1: u32 = 0x3320646eu32
  let c2: u32 = 0x79622d32u32
  let c3: u32 = 0x6b206574u32

  let mut x0: u32 = c0; let mut x1: u32 = c1; let mut x2: u32 = c2; let mut x3: u32 = c3
  let mut x4: u32 = k0; let mut x5: u32 = k1; let mut x6: u32 = k2; let mut x7: u32 = k3
  let mut x8: u32 = k4; let mut x9: u32 = k5; let mut x10: u32 = k6; let mut x11: u32 = k7
  let mut x12: u32 = w12; let mut x13: u32 = w13; let mut x14: u32 = w14; let mut x15: u32 = w15

  for _r in 0usize..10usize {
    x0 = wrapping_add(x0, x4); x12 = rotl32(x12 ^ x0, 16u32)
    x8 = wrapping_add(x8, x12); x4 = rotl32(x4 ^ x8, 12u32)
    x0 = wrapping_add(x0, x4); x12 = rotl32(x12 ^ x0, 8u32)
    x8 = wrapping_add(x8, x12); x4 = rotl32(x4 ^ x8, 7u32)

    x1 = wrapping_add(x1, x5); x13 = rotl32(x13 ^ x1, 16u32)
    x9 = wrapping_add(x9, x13); x5 = rotl32(x5 ^ x9, 12u32)
    x1 = wrapping_add(x1, x5); x13 = rotl32(x13 ^ x1, 8u32)
    x9 = wrapping_add(x9, x13); x5 = rotl32(x5 ^ x9, 7u32)

    x2 = wrapping_add(x2, x6); x14 = rotl32(x14 ^ x2, 16u32)
    x10 = wrapping_add(x10, x14); x6 = rotl32(x6 ^ x10, 12u32)
    x2 = wrapping_add(x2, x6); x14 = rotl32(x14 ^ x2, 8u32)
    x10 = wrapping_add(x10, x14); x6 = rotl32(x6 ^ x10, 7u32)

    x3 = wrapping_add(x3, x7); x15 = rotl32(x15 ^ x3, 16u32)
    x11 = wrapping_add(x11, x15); x7 = rotl32(x7 ^ x11, 12u32)
    x3 = wrapping_add(x3, x7); x15 = rotl32(x15 ^ x3, 8u32)
    x11 = wrapping_add(x11, x15); x7 = rotl32(x7 ^ x11, 7u32)

    x0 = wrapping_add(x0, x5); x15 = rotl32(x15 ^ x0, 16u32)
    x10 = wrapping_add(x10, x15); x5 = rotl32(x5 ^ x10, 12u32)
    x0 = wrapping_add(x0, x5); x15 = rotl32(x15 ^ x0, 8u32)
    x10 = wrapping_add(x10, x15); x5 = rotl32(x5 ^ x10, 7u32)

    x1 = wrapping_add(x1, x6); x12 = rotl32(x12 ^ x1, 16u32)
    x11 = wrapping_add(x11, x12); x6 = rotl32(x6 ^ x11, 12u32)
    x1 = wrapping_add(x1, x6); x12 = rotl32(x12 ^ x1, 8u32)
    x11 = wrapping_add(x11, x12); x6 = rotl32(x6 ^ x11, 7u32)

    x2 = wrapping_add(x2, x7); x13 = rotl32(x13 ^ x2, 16u32)
    x8 = wrapping_add(x8, x13); x7 = rotl32(x7 ^ x8, 12u32)
    x2 = wrapping_add(x2, x7); x13 = rotl32(x13 ^ x2, 8u32)
    x8 = wrapping_add(x8, x13); x7 = rotl32(x7 ^ x8, 7u32)

    x3 = wrapping_add(x3, x4); x14 = rotl32(x14 ^ x3, 16u32)
    x9 = wrapping_add(x9, x14); x4 = rotl32(x4 ^ x9, 12u32)
    x3 = wrapping_add(x3, x4); x14 = rotl32(x14 ^ x3, 8u32)
    x9 = wrapping_add(x9, x14); x4 = rotl32(x4 ^ x9, 7u32)
  }

  store_le32(dst, doff + 0usize, load_le32(src, soff + 0usize) ^ wrapping_add(x0, c0))
  store_le32(dst, doff + 4usize, load_le32(src, soff + 4usize) ^ wrapping_add(x1, c1))
  store_le32(dst, doff + 8usize, load_le32(src, soff + 8usize) ^ wrapping_add(x2, c2))
  store_le32(dst, doff + 12usize, load_le32(src, soff + 12usize) ^ wrapping_add(x3, c3))
  if full64 {
    store_le32(dst, doff + 16usize, load_le32(src, soff + 16usize) ^ wrapping_add(x4, k0))
    store_le32(dst, doff + 20usize, load_le32(src, soff + 20usize) ^ wrapping_add(x5, k1))
    store_le32(dst, doff + 24usize, load_le32(src, soff + 24usize) ^ wrapping_add(x6, k2))
    store_le32(dst, doff + 28usize, load_le32(src, soff + 28usize) ^ wrapping_add(x7, k3))
    store_le32(dst, doff + 32usize, load_le32(src, soff + 32usize) ^ wrapping_add(x8, k4))
    store_le32(dst, doff + 36usize, load_le32(src, soff + 36usize) ^ wrapping_add(x9, k5))
    store_le32(dst, doff + 40usize, load_le32(src, soff + 40usize) ^ wrapping_add(x10, k6))
    store_le32(dst, doff + 44usize, load_le32(src, soff + 44usize) ^ wrapping_add(x11, k7))
    store_le32(dst, doff + 48usize, load_le32(src, soff + 48usize) ^ wrapping_add(x12, w12))
    store_le32(dst, doff + 52usize, load_le32(src, soff + 52usize) ^ wrapping_add(x13, w13))
    store_le32(dst, doff + 56usize, load_le32(src, soff + 56usize) ^ wrapping_add(x14, w14))
    store_le32(dst, doff + 60usize, load_le32(src, soff + 60usize) ^ wrapping_add(x15, w15))
  }
}

fn chacha20_block_xor_inplace(k0: u32, k1: u32, k2: u32, k3: u32, k4: u32, k5: u32, k6: u32, k7: u32, w12: u32, w13: u32, w14: u32, w15: u32, buf: &mut [u8], boff: usize, full64: bool) -> ()
  requires boff + 16usize <= buf.len()
{
  let c0: u32 = 0x61707865u32
  let c1: u32 = 0x3320646eu32
  let c2: u32 = 0x79622d32u32
  let c3: u32 = 0x6b206574u32

  let mut x0: u32 = c0; let mut x1: u32 = c1; let mut x2: u32 = c2; let mut x3: u32 = c3
  let mut x4: u32 = k0; let mut x5: u32 = k1; let mut x6: u32 = k2; let mut x7: u32 = k3
  let mut x8: u32 = k4; let mut x9: u32 = k5; let mut x10: u32 = k6; let mut x11: u32 = k7
  let mut x12: u32 = w12; let mut x13: u32 = w13; let mut x14: u32 = w14; let mut x15: u32 = w15

  for _r in 0usize..10usize {
    x0 = wrapping_add(x0, x4); x12 = rotl32(x12 ^ x0, 16u32)
    x8 = wrapping_add(x8, x12); x4 = rotl32(x4 ^ x8, 12u32)
    x0 = wrapping_add(x0, x4); x12 = rotl32(x12 ^ x0, 8u32)
    x8 = wrapping_add(x8, x12); x4 = rotl32(x4 ^ x8, 7u32)

    x1 = wrapping_add(x1, x5); x13 = rotl32(x13 ^ x1, 16u32)
    x9 = wrapping_add(x9, x13); x5 = rotl32(x5 ^ x9, 12u32)
    x1 = wrapping_add(x1, x5); x13 = rotl32(x13 ^ x1, 8u32)
    x9 = wrapping_add(x9, x13); x5 = rotl32(x5 ^ x9, 7u32)

    x2 = wrapping_add(x2, x6); x14 = rotl32(x14 ^ x2, 16u32)
    x10 = wrapping_add(x10, x14); x6 = rotl32(x6 ^ x10, 12u32)
    x2 = wrapping_add(x2, x6); x14 = rotl32(x14 ^ x2, 8u32)
    x10 = wrapping_add(x10, x14); x6 = rotl32(x6 ^ x10, 7u32)

    x3 = wrapping_add(x3, x7); x15 = rotl32(x15 ^ x3, 16u32)
    x11 = wrapping_add(x11, x15); x7 = rotl32(x7 ^ x11, 12u32)
    x3 = wrapping_add(x3, x7); x15 = rotl32(x15 ^ x3, 8u32)
    x11 = wrapping_add(x11, x15); x7 = rotl32(x7 ^ x11, 7u32)

    x0 = wrapping_add(x0, x5); x15 = rotl32(x15 ^ x0, 16u32)
    x10 = wrapping_add(x10, x15); x5 = rotl32(x5 ^ x10, 12u32)
    x0 = wrapping_add(x0, x5); x15 = rotl32(x15 ^ x0, 8u32)
    x10 = wrapping_add(x10, x15); x5 = rotl32(x5 ^ x10, 7u32)

    x1 = wrapping_add(x1, x6); x12 = rotl32(x12 ^ x1, 16u32)
    x11 = wrapping_add(x11, x12); x6 = rotl32(x6 ^ x11, 12u32)
    x1 = wrapping_add(x1, x6); x12 = rotl32(x12 ^ x1, 8u32)
    x11 = wrapping_add(x11, x12); x6 = rotl32(x6 ^ x11, 7u32)

    x2 = wrapping_add(x2, x7); x13 = rotl32(x13 ^ x2, 16u32)
    x8 = wrapping_add(x8, x13); x7 = rotl32(x7 ^ x8, 12u32)
    x2 = wrapping_add(x2, x7); x13 = rotl32(x13 ^ x2, 8u32)
    x8 = wrapping_add(x8, x13); x7 = rotl32(x7 ^ x8, 7u32)

    x3 = wrapping_add(x3, x4); x14 = rotl32(x14 ^ x3, 16u32)
    x9 = wrapping_add(x9, x14); x4 = rotl32(x4 ^ x9, 12u32)
    x3 = wrapping_add(x3, x4); x14 = rotl32(x14 ^ x3, 8u32)
    x9 = wrapping_add(x9, x14); x4 = rotl32(x4 ^ x9, 7u32)
  }

  store_le32(buf, boff + 0usize, load_le32(buf, boff + 0usize) ^ wrapping_add(x0, c0))
  store_le32(buf, boff + 4usize, load_le32(buf, boff + 4usize) ^ wrapping_add(x1, c1))
  store_le32(buf, boff + 8usize, load_le32(buf, boff + 8usize) ^ wrapping_add(x2, c2))
  store_le32(buf, boff + 12usize, load_le32(buf, boff + 12usize) ^ wrapping_add(x3, c3))
  if full64 {
    store_le32(buf, boff + 16usize, load_le32(buf, boff + 16usize) ^ wrapping_add(x4, k0))
    store_le32(buf, boff + 20usize, load_le32(buf, boff + 20usize) ^ wrapping_add(x5, k1))
    store_le32(buf, boff + 24usize, load_le32(buf, boff + 24usize) ^ wrapping_add(x6, k2))
    store_le32(buf, boff + 28usize, load_le32(buf, boff + 28usize) ^ wrapping_add(x7, k3))
    store_le32(buf, boff + 32usize, load_le32(buf, boff + 32usize) ^ wrapping_add(x8, k4))
    store_le32(buf, boff + 36usize, load_le32(buf, boff + 36usize) ^ wrapping_add(x9, k5))
    store_le32(buf, boff + 40usize, load_le32(buf, boff + 40usize) ^ wrapping_add(x10, k6))
    store_le32(buf, boff + 44usize, load_le32(buf, boff + 44usize) ^ wrapping_add(x11, k7))
    store_le32(buf, boff + 48usize, load_le32(buf, boff + 48usize) ^ wrapping_add(x12, w12))
    store_le32(buf, boff + 52usize, load_le32(buf, boff + 52usize) ^ wrapping_add(x13, w13))
    store_le32(buf, boff + 56usize, load_le32(buf, boff + 56usize) ^ wrapping_add(x14, w14))
    store_le32(buf, boff + 60usize, load_le32(buf, boff + 60usize) ^ wrapping_add(x15, w15))
  }
}

fn chacha20_first_u32(k0: u32, k1: u32, k2: u32, k3: u32, k4: u32, k5: u32, k6: u32, k7: u32, w12: u32, w13: u32, w14: u32, w15: u32) -> u32 {
  let c0: u32 = 0x61707865u32
  let c1: u32 = 0x3320646eu32
  let c2: u32 = 0x79622d32u32
  let c3: u32 = 0x6b206574u32

  let mut x0: u32 = c0; let mut x1: u32 = c1; let mut x2: u32 = c2; let mut x3: u32 = c3
  let mut x4: u32 = k0; let mut x5: u32 = k1; let mut x6: u32 = k2; let mut x7: u32 = k3
  let mut x8: u32 = k4; let mut x9: u32 = k5; let mut x10: u32 = k6; let mut x11: u32 = k7
  let mut x12: u32 = w12; let mut x13: u32 = w13; let mut x14: u32 = w14; let mut x15: u32 = w15

  for _r in 0usize..10usize {
    x0 = wrapping_add(x0, x4); x12 = rotl32(x12 ^ x0, 16u32)
    x8 = wrapping_add(x8, x12); x4 = rotl32(x4 ^ x8, 12u32)
    x0 = wrapping_add(x0, x4); x12 = rotl32(x12 ^ x0, 8u32)
    x8 = wrapping_add(x8, x12); x4 = rotl32(x4 ^ x8, 7u32)

    x1 = wrapping_add(x1, x5); x13 = rotl32(x13 ^ x1, 16u32)
    x9 = wrapping_add(x9, x13); x5 = rotl32(x5 ^ x9, 12u32)
    x1 = wrapping_add(x1, x5); x13 = rotl32(x13 ^ x1, 8u32)
    x9 = wrapping_add(x9, x13); x5 = rotl32(x5 ^ x9, 7u32)

    x2 = wrapping_add(x2, x6); x14 = rotl32(x14 ^ x2, 16u32)
    x10 = wrapping_add(x10, x14); x6 = rotl32(x6 ^ x10, 12u32)
    x2 = wrapping_add(x2, x6); x14 = rotl32(x14 ^ x2, 8u32)
    x10 = wrapping_add(x10, x14); x6 = rotl32(x6 ^ x10, 7u32)

    x3 = wrapping_add(x3, x7); x15 = rotl32(x15 ^ x3, 16u32)
    x11 = wrapping_add(x11, x15); x7 = rotl32(x7 ^ x11, 12u32)
    x3 = wrapping_add(x3, x7); x15 = rotl32(x15 ^ x3, 8u32)
    x11 = wrapping_add(x11, x15); x7 = rotl32(x7 ^ x11, 7u32)

    x0 = wrapping_add(x0, x5); x15 = rotl32(x15 ^ x0, 16u32)
    x10 = wrapping_add(x10, x15); x5 = rotl32(x5 ^ x10, 12u32)
    x0 = wrapping_add(x0, x5); x15 = rotl32(x15 ^ x0, 8u32)
    x10 = wrapping_add(x10, x15); x5 = rotl32(x5 ^ x10, 7u32)

    x1 = wrapping_add(x1, x6); x12 = rotl32(x12 ^ x1, 16u32)
    x11 = wrapping_add(x11, x12); x6 = rotl32(x6 ^ x11, 12u32)
    x1 = wrapping_add(x1, x6); x12 = rotl32(x12 ^ x1, 8u32)
    x11 = wrapping_add(x11, x12); x6 = rotl32(x6 ^ x11, 7u32)

    x2 = wrapping_add(x2, x7); x13 = rotl32(x13 ^ x2, 16u32)
    x8 = wrapping_add(x8, x13); x7 = rotl32(x7 ^ x8, 12u32)
    x2 = wrapping_add(x2, x7); x13 = rotl32(x13 ^ x2, 8u32)
    x8 = wrapping_add(x8, x13); x7 = rotl32(x7 ^ x8, 7u32)

    x3 = wrapping_add(x3, x4); x14 = rotl32(x14 ^ x3, 16u32)
    x9 = wrapping_add(x9, x14); x4 = rotl32(x4 ^ x9, 12u32)
    x3 = wrapping_add(x3, x4); x14 = rotl32(x14 ^ x3, 8u32)
    x9 = wrapping_add(x9, x14); x4 = rotl32(x4 ^ x9, 7u32)
  }

  wrapping_add(x0, c0)
}

fn chacha20_xor_djb(key: &[u8], koff: usize, ctr0: u32, w14: u32, w15: u32, src: &[u8], soff: usize, dst: &mut [u8], doff: usize, len: usize, ks: &mut [u8]) -> ()
  requires koff + 32usize <= key.len() && soff + len <= src.len() && doff + len <= dst.len() && ks.len() >= 64usize
{
  let k0: u32 = load_le32(key, koff + 0usize)
  let k1: u32 = load_le32(key, koff + 4usize)
  let k2: u32 = load_le32(key, koff + 8usize)
  let k3: u32 = load_le32(key, koff + 12usize)
  let k4: u32 = load_le32(key, koff + 16usize)
  let k5: u32 = load_le32(key, koff + 20usize)
  let k6: u32 = load_le32(key, koff + 24usize)
  let k7: u32 = load_le32(key, koff + 28usize)

  let mut ctr: u32 = ctr0
  let mut pos: usize = 0usize
  while pos + 64usize <= len {
    chacha20_block_raw(k0, k1, k2, k3, k4, k5, k6, k7, ctr, 0u32, w14, w15, ks, 0usize)
    for i in 0usize..64usize {
      dst[doff + pos + i] = src[soff + pos + i] ^ ks[i]
    }
    ctr = wrapping_add(ctr, 1u32)
    pos = pos + 64usize
  }
  if pos < len {
    chacha20_block_raw(k0, k1, k2, k3, k4, k5, k6, k7, ctr, 0u32, w14, w15, ks, 0usize)
    let rem: usize = len - pos
    for i in 0usize..rem {
      dst[doff + pos + i] = src[soff + pos + i] ^ ks[i]
    }
  }
}

// Fast ChaCha20 block writing only the first 8 u32 words (Poly1305 one-time key)
fn chacha20_otk_w(k0: u32, k1: u32, k2: u32, k3: u32, k4: u32, k5: u32, k6: u32, k7: u32, w14: u32, w15: u32, otk_w: &mut [u32]) -> ()
  requires otk_w.len() >= 8usize
{
  let c0: u32 = 0x61707865u32
  let c1: u32 = 0x3320646eu32
  let c2: u32 = 0x79622d32u32
  let c3: u32 = 0x6b206574u32

  let mut x0: u32 = c0; let mut x1: u32 = c1; let mut x2: u32 = c2; let mut x3: u32 = c3
  let mut x4: u32 = k0; let mut x5: u32 = k1; let mut x6: u32 = k2; let mut x7: u32 = k3
  let mut x8: u32 = k4; let mut x9: u32 = k5; let mut x10: u32 = k6; let mut x11: u32 = k7
  let mut x12: u32 = 0u32; let mut x13: u32 = 0u32; let mut x14: u32 = w14; let mut x15: u32 = w15

  for _r in 0usize..10usize {
    x0 = wrapping_add(x0, x4); x12 = rotl32(x12 ^ x0, 16u32)
    x8 = wrapping_add(x8, x12); x4 = rotl32(x4 ^ x8, 12u32)
    x0 = wrapping_add(x0, x4); x12 = rotl32(x12 ^ x0, 8u32)
    x8 = wrapping_add(x8, x12); x4 = rotl32(x4 ^ x8, 7u32)

    x1 = wrapping_add(x1, x5); x13 = rotl32(x13 ^ x1, 16u32)
    x9 = wrapping_add(x9, x13); x5 = rotl32(x5 ^ x9, 12u32)
    x1 = wrapping_add(x1, x5); x13 = rotl32(x13 ^ x1, 8u32)
    x9 = wrapping_add(x9, x13); x5 = rotl32(x5 ^ x9, 7u32)

    x2 = wrapping_add(x2, x6); x14 = rotl32(x14 ^ x2, 16u32)
    x10 = wrapping_add(x10, x14); x6 = rotl32(x6 ^ x10, 12u32)
    x2 = wrapping_add(x2, x6); x14 = rotl32(x14 ^ x2, 8u32)
    x10 = wrapping_add(x10, x14); x6 = rotl32(x6 ^ x10, 7u32)

    x3 = wrapping_add(x3, x7); x15 = rotl32(x15 ^ x3, 16u32)
    x11 = wrapping_add(x11, x15); x7 = rotl32(x7 ^ x11, 12u32)
    x3 = wrapping_add(x3, x7); x15 = rotl32(x15 ^ x3, 8u32)
    x11 = wrapping_add(x11, x15); x7 = rotl32(x7 ^ x11, 7u32)

    x0 = wrapping_add(x0, x5); x15 = rotl32(x15 ^ x0, 16u32)
    x10 = wrapping_add(x10, x15); x5 = rotl32(x5 ^ x10, 12u32)
    x0 = wrapping_add(x0, x5); x15 = rotl32(x15 ^ x0, 8u32)
    x10 = wrapping_add(x10, x15); x5 = rotl32(x5 ^ x10, 7u32)

    x1 = wrapping_add(x1, x6); x12 = rotl32(x12 ^ x1, 16u32)
    x11 = wrapping_add(x11, x12); x6 = rotl32(x6 ^ x11, 12u32)
    x1 = wrapping_add(x1, x6); x12 = rotl32(x12 ^ x1, 8u32)
    x11 = wrapping_add(x11, x12); x6 = rotl32(x6 ^ x11, 7u32)

    x2 = wrapping_add(x2, x7); x13 = rotl32(x13 ^ x2, 16u32)
    x8 = wrapping_add(x8, x13); x7 = rotl32(x7 ^ x8, 12u32)
    x2 = wrapping_add(x2, x7); x13 = rotl32(x13 ^ x2, 8u32)
    x8 = wrapping_add(x8, x13); x7 = rotl32(x7 ^ x8, 7u32)

    x3 = wrapping_add(x3, x4); x14 = rotl32(x14 ^ x3, 16u32)
    x9 = wrapping_add(x9, x14); x4 = rotl32(x4 ^ x9, 12u32)
    x3 = wrapping_add(x3, x4); x14 = rotl32(x14 ^ x3, 8u32)
    x9 = wrapping_add(x9, x14); x4 = rotl32(x4 ^ x9, 7u32)
  }

  otk_w[0usize] = wrapping_add(x0, c0)
  otk_w[1usize] = wrapping_add(x1, c1)
  otk_w[2usize] = wrapping_add(x2, c2)
  otk_w[3usize] = wrapping_add(x3, c3)
  otk_w[4usize] = wrapping_add(x4, k0)
  otk_w[5usize] = wrapping_add(x5, k1)
  otk_w[6usize] = wrapping_add(x6, k2)
  otk_w[7usize] = wrapping_add(x7, k3)
}

// RFC 8439 Poly1305 in 5x26-bit register limbs taking pre-split 8xu32 one-time key
fn poly1305_mac_w(otk_w: &[u32], msg: &[u8], moff: usize, mlen: usize, tag16: &mut [u8], toff: usize, tail: &mut [u8]) -> ()
  requires otk_w.len() >= 8usize && tail.len() >= 16usize && toff + 16usize <= tag16.len() && moff + mlen <= msg.len()
{
  let t0: u64 = otk_w[0usize] as u64
  let t1: u64 = otk_w[1usize] as u64
  let t2: u64 = otk_w[2usize] as u64
  let t3: u64 = otk_w[3usize] as u64

  let r0: u64 = t0 & 0x3ffffffu64
  let r1: u64 = ((t0 >> 26u64) | (t1 << 6u64)) & 0x3ffff03u64
  let r2: u64 = ((t1 >> 20u64) | (t2 << 12u64)) & 0x3ffc0ffu64
  let r3: u64 = ((t2 >> 14u64) | (t3 << 18u64)) & 0x3f03fffu64
  let r4: u64 = (t3 >> 8u64) & 0x00fffffu64

  let s1: u64 = r1 * 5u64
  let s2: u64 = r2 * 5u64
  let s3: u64 = r3 * 5u64
  let s4: u64 = r4 * 5u64

  let mut h0: u64 = 0u64
  let mut h1: u64 = 0u64
  let mut h2: u64 = 0u64
  let mut h3: u64 = 0u64
  let mut h4: u64 = 0u64

  let mut pos: usize = 0usize
  while pos + 16usize <= mlen {
    let m0: u64 = load_le32(msg, moff + pos) as u64
    let m1: u64 = load_le32(msg, moff + pos + 4usize) as u64
    let m2: u64 = load_le32(msg, moff + pos + 8usize) as u64
    let m3: u64 = load_le32(msg, moff + pos + 12usize) as u64

    h0 = wrapping_add(h0, m0 & 0x3ffffffu64)
    h1 = wrapping_add(h1, ((m0 >> 26u64) | (m1 << 6u64)) & 0x3ffffffu64)
    h2 = wrapping_add(h2, ((m1 >> 20u64) | (m2 << 12u64)) & 0x3ffffffu64)
    h3 = wrapping_add(h3, ((m2 >> 14u64) | (m3 << 18u64)) & 0x3ffffffu64)
    h4 = wrapping_add(h4, (m3 >> 8u64) | 0x01000000u64)

    let d0: u64 = wrapping_add(wrapping_add(wrapping_mul(h0, r0), wrapping_mul(h1, s4)), wrapping_add(wrapping_mul(h2, s3), wrapping_add(wrapping_mul(h3, s2), wrapping_mul(h4, s1))))
    let mut d1: u64 = wrapping_add(wrapping_add(wrapping_mul(h0, r1), wrapping_mul(h1, r0)), wrapping_add(wrapping_mul(h2, s4), wrapping_add(wrapping_mul(h3, s3), wrapping_mul(h4, s2))))
    let mut d2: u64 = wrapping_add(wrapping_add(wrapping_mul(h0, r2), wrapping_mul(h1, r1)), wrapping_add(wrapping_mul(h2, r0), wrapping_add(wrapping_mul(h3, s4), wrapping_mul(h4, s3))))
    let mut d3: u64 = wrapping_add(wrapping_add(wrapping_mul(h0, r3), wrapping_mul(h1, r2)), wrapping_add(wrapping_mul(h2, r1), wrapping_add(wrapping_mul(h3, r0), wrapping_mul(h4, s4))))
    let mut d4: u64 = wrapping_add(wrapping_add(wrapping_mul(h0, r4), wrapping_mul(h1, r3)), wrapping_add(wrapping_mul(h2, r2), wrapping_add(wrapping_mul(h3, r1), wrapping_mul(h4, r0))))

    let mut c: u64 = d0 >> 26u64; h0 = d0 & 0x3ffffffu64; d1 = wrapping_add(d1, c)
    c = d1 >> 26u64; h1 = d1 & 0x3ffffffu64; d2 = wrapping_add(d2, c)
    c = d2 >> 26u64; h2 = d2 & 0x3ffffffu64; d3 = wrapping_add(d3, c)
    c = d3 >> 26u64; h3 = d3 & 0x3ffffffu64; d4 = wrapping_add(d4, c)
    c = d4 >> 26u64; h4 = d4 & 0x3ffffffu64; h0 = wrapping_add(h0, wrapping_mul(c, 5u64))
    c = h0 >> 26u64; h0 = h0 & 0x3ffffffu64; h1 = wrapping_add(h1, c)

    pos = pos + 16usize
  }

  let rem: usize = mlen - pos
  if rem > 0usize {
    let mut m0: u64 = 0u64
    let mut m1: u64 = 0u64
    let mut m2: u64 = 0u64
    let mut m3: u64 = 0u64
    if rem == 4usize {
      m0 = load_le32(msg, moff + pos) as u64
      m1 = 1u64
    } else {
      store_le32(tail, 0usize, 0u32)
      store_le32(tail, 4usize, 0u32)
      store_le32(tail, 8usize, 0u32)
      store_le32(tail, 12usize, 0u32)
      for i in 0usize..rem { tail[i] = msg[moff + pos + i] }
      tail[rem] = 1u8
      m0 = load_le32(tail, 0usize) as u64
      m1 = load_le32(tail, 4usize) as u64
      m2 = load_le32(tail, 8usize) as u64
      m3 = load_le32(tail, 12usize) as u64
    }

    h0 = wrapping_add(h0, m0 & 0x3ffffffu64)
    h1 = wrapping_add(h1, ((m0 >> 26u64) | (m1 << 6u64)) & 0x3ffffffu64)
    h2 = wrapping_add(h2, ((m1 >> 20u64) | (m2 << 12u64)) & 0x3ffffffu64)
    h3 = wrapping_add(h3, ((m2 >> 14u64) | (m3 << 18u64)) & 0x3ffffffu64)
    h4 = wrapping_add(h4, m3 >> 8u64)

    let d0: u64 = wrapping_add(wrapping_add(wrapping_mul(h0, r0), wrapping_mul(h1, s4)), wrapping_add(wrapping_mul(h2, s3), wrapping_add(wrapping_mul(h3, s2), wrapping_mul(h4, s1))))
    let mut d1: u64 = wrapping_add(wrapping_add(wrapping_mul(h0, r1), wrapping_mul(h1, r0)), wrapping_add(wrapping_mul(h2, s4), wrapping_add(wrapping_mul(h3, s3), wrapping_mul(h4, s2))))
    let mut d2: u64 = wrapping_add(wrapping_add(wrapping_mul(h0, r2), wrapping_mul(h1, r1)), wrapping_add(wrapping_mul(h2, r0), wrapping_add(wrapping_mul(h3, s4), wrapping_mul(h4, s3))))
    let mut d3: u64 = wrapping_add(wrapping_add(wrapping_mul(h0, r3), wrapping_mul(h1, r2)), wrapping_add(wrapping_mul(h2, r1), wrapping_add(wrapping_mul(h3, r0), wrapping_mul(h4, s4))))
    let mut d4: u64 = wrapping_add(wrapping_add(wrapping_mul(h0, r4), wrapping_mul(h1, r3)), wrapping_add(wrapping_mul(h2, r2), wrapping_add(wrapping_mul(h3, r1), wrapping_mul(h4, r0))))

    let mut c: u64 = d0 >> 26u64; h0 = d0 & 0x3ffffffu64; d1 = wrapping_add(d1, c)
    c = d1 >> 26u64; h1 = d1 & 0x3ffffffu64; d2 = wrapping_add(d2, c)
    c = d2 >> 26u64; h2 = d2 & 0x3ffffffu64; d3 = wrapping_add(d3, c)
    c = d3 >> 26u64; h3 = d3 & 0x3ffffffu64; d4 = wrapping_add(d4, c)
    c = d4 >> 26u64; h4 = d4 & 0x3ffffffu64; h0 = wrapping_add(h0, wrapping_mul(c, 5u64))
    c = h0 >> 26u64; h0 = h0 & 0x3ffffffu64; h1 = wrapping_add(h1, c)
  }

  // Full carry chain
  let mut c: u64 = h1 >> 26u64; h1 = h1 & 0x3ffffffu64; h2 = wrapping_add(h2, c)
  c = h2 >> 26u64; h2 = h2 & 0x3ffffffu64; h3 = wrapping_add(h3, c)
  c = h3 >> 26u64; h3 = h3 & 0x3ffffffu64; h4 = wrapping_add(h4, c)
  c = h4 >> 26u64; h4 = h4 & 0x3ffffffu64; h0 = wrapping_add(h0, wrapping_mul(c, 5u64))
  c = h0 >> 26u64; h0 = h0 & 0x3ffffffu64; h1 = wrapping_add(h1, c)

  // Compute g = h + 5 - 2^130
  let mut g0: u64 = wrapping_add(h0, 5u64); c = g0 >> 26u64; g0 = g0 & 0x3ffffffu64
  let mut g1: u64 = wrapping_add(h1, c); c = g1 >> 26u64; g1 = g1 & 0x3ffffffu64
  let mut g2: u64 = wrapping_add(h2, c); c = g2 >> 26u64; g2 = g2 & 0x3ffffffu64
  let mut g3: u64 = wrapping_add(h3, c); c = g3 >> 26u64; g3 = g3 & 0x3ffffffu64
  let mut g4: u64 = wrapping_sub(wrapping_add(h4, c), 0x04000000u64)

  // Constant-time select h if h < p (g4 bit 63 set), else g
  let mask: u64 = wrapping_sub(g4 >> 63u64, 1u64)
  let nmask: u64 = mask ^ 0xFFFFFFFFFFFFFFFFu64
  h0 = (h0 & nmask) | (g0 & mask)
  h1 = (h1 & nmask) | (g1 & mask)
  h2 = (h2 & nmask) | (g2 & mask)
  h3 = (h3 & nmask) | (g3 & mask)
  h4 = (h4 & nmask) | (g4 & mask)

  // Pack limbs to 32-bit words and add s = otk_w[4..8] mod 2^128
  let f0: u64 = ((h0 | (h1 << 26u64)) & 0xFFFFFFFFu64) + (otk_w[4usize] as u64)
  let f1: u64 = (((h1 >> 6u64) | (h2 << 20u64)) & 0xFFFFFFFFu64) + (otk_w[5usize] as u64) + (f0 >> 32u64)
  let f2: u64 = (((h2 >> 12u64) | (h3 << 14u64)) & 0xFFFFFFFFu64) + (otk_w[6usize] as u64) + (f1 >> 32u64)
  let f3: u64 = (((h3 >> 18u64) | (h4 << 8u64)) & 0xFFFFFFFFu64) + (otk_w[7usize] as u64) + (f2 >> 32u64)

  store_le32(tag16, toff + 0usize, (f0 & 0xFFFFFFFFu64) as u32)
  store_le32(tag16, toff + 4usize, (f1 & 0xFFFFFFFFu64) as u32)
  store_le32(tag16, toff + 8usize, (f2 & 0xFFFFFFFFu64) as u32)
  store_le32(tag16, toff + 12usize, (f3 & 0xFFFFFFFFu64) as u32)
}

// RFC 8439 Poly1305 wrapper taking 32-byte key slice
fn poly1305_mac(key32: &[u8], koff: usize, msg: &[u8], moff: usize, mlen: usize, tag16: &mut [u8], toff: usize, tail: &mut [u8]) -> ()
  requires moff + mlen <= msg.len() && toff + 16usize <= tag16.len() && tail.len() >= 16usize
{
  region pr {
    let mut otk_w = alloc<u32>(8usize) in pr
    for i in 0usize..8usize {
      otk_w[i] = load_le32(key32, koff + i * 4usize)
    }
    poly1305_mac_w(otk_w, msg, moff, mlen, tag16, toff, tail)
  }
}

// Compute OpenSSH 64-bit seqno DJB ChaCha20 nonce words (w14, w15)
fn seqno_nonce_w14(seqno: u64) -> u32 {
  let hi: u32 = ((seqno >> 32u64) & 0xFFFFFFFFu64) as u32
  ((hi & 0xFFu32) << 24u32) | (((hi >> 8u32) & 0xFFu32) << 16u32) | (((hi >> 16u32) & 0xFFu32) << 8u32) | ((hi >> 24u32) & 0xFFu32)
}

fn seqno_nonce_w15(seqno: u64) -> u32 {
  let lo: u32 = (seqno & 0xFFFFFFFFu64) as u32
  ((lo & 0xFFu32) << 24u32) | (((lo >> 8u32) & 0xFFu32) << 16u32) | (((lo >> 16u32) & 0xFFu32) << 8u32) | ((lo >> 24u32) & 0xFFu32)
}

// OpenSSH chacha20-poly1305@openssh.com packet encrypt:
// key64[0..32]  = K_2 (main key: poly_key at ctr=0, payload at ctr>=1)
// key64[32..64] = K_1 (header key: 4-byte packet_length at ctr=0)
// Input: raw SSH payload (message type + fields)
// Output: [enc_len(4)][enc_payload(pkt_len)][poly1305_tag(16)]
// Note: pkt_len = 1 + payload_len + pad_len MUST be a multiple of 8, pad_len >= 4.
// OpenSSH chacha20-poly1305@openssh.com packet encrypt with preloaded K_2/K_1 u32 keys & zero-copy otk_w
fn ssh_chachapoly_seal_k(k2_w: &[u32], k1_w: &[u32], seqno: u64, payload: &[u8], poff: usize, plen: usize, wire_out: &mut [u8], woff: usize, wcap: usize, ks: &mut [u8], tail: &mut [u8], tag_tmp: &mut [u8], otk_w: &mut [u32], out_total: &mut [usize]) -> i32
  requires k2_w.len() >= 8usize && k1_w.len() >= 8usize && poff + plen <= payload.len() && ks.len() >= 64usize && tail.len() >= 16usize && tag_tmp.len() >= 16usize && otk_w.len() >= 8usize && out_total.len() >= 1usize
{
  out_total[0usize] = 0usize
  let base: usize = 1usize + plen
  let mut pad_len: usize = 8usize - (base & 7usize)
  if pad_len < 4usize { pad_len = pad_len + 8usize }
  let pkt_len: usize = base + pad_len
  if pkt_len > SSH_MAX_PACKET_LEN { return ERR_BAD_PACKET_LEN }
  let total: usize = 4usize + pkt_len + 16usize
  if woff + total > wire_out.len() || total > wcap { return ERR_CAPACITY }

  let w14: u32 = seqno_nonce_w14(seqno)
  let w15: u32 = seqno_nonce_w15(seqno)

  // 1. Encrypt 4-byte big-endian packet_length using K_1, ctr=0
  let hdr_ks: u32 = chacha20_first_u32(
    k1_w[0usize], k1_w[1usize], k1_w[2usize], k1_w[3usize],
    k1_w[4usize], k1_w[5usize], k1_w[6usize], k1_w[7usize],
    0u32, 0u32, w14, w15
  )
  store_le32(wire_out, woff, bswap32(pkt_len as u32) ^ hdr_ks)

  // 2. Assemble plaintext packet body [pad_len | payload | deterministic padding] in wire_out[woff+4..]
  wire_out[woff + 4usize] = pad_len as u8
  let mut ci: usize = 0usize
  while ci + 4usize <= plen {
    store_le32(wire_out, woff + 5usize + ci, load_le32(payload, poff + ci))
    ci = ci + 4usize
  }
  while ci < plen {
    wire_out[woff + 5usize + ci] = payload[poff + ci]
    ci = ci + 1usize
  }
  let pbase: usize = woff + 5usize + plen
  for i in 0usize..pad_len {
    wire_out[pbase + i] = (((seqno as usize) * 31usize + i * 17usize + 0xA5usize) & 255usize) as u8
  }

  // 3. Encrypt payload in-place using K_2, ctr=1
  let k0: u32 = k2_w[0usize]
  let k1: u32 = k2_w[1usize]
  let k2: u32 = k2_w[2usize]
  let k3: u32 = k2_w[3usize]
  let k4: u32 = k2_w[4usize]
  let k5: u32 = k2_w[5usize]
  let k6: u32 = k2_w[6usize]
  let k7: u32 = k2_w[7usize]

  let mut ctr: u32 = 1u32
  let mut pos: usize = 0usize
  while pos + 64usize <= pkt_len {
    if woff + 4usize + pos + 16usize <= wire_out.len() {
      chacha20_block_xor_inplace(k0, k1, k2, k3, k4, k5, k6, k7, ctr, 0u32, w14, w15, wire_out, woff + 4usize + pos, true)
    }
    ctr = wrapping_add(ctr, 1u32)
    pos = pos + 64usize
  }
  if pos < pkt_len {
    let rem: usize = pkt_len - pos
    let boff: usize = woff + 4usize + pos
    if rem == 16usize {
      if boff + 16usize <= wire_out.len() {
        chacha20_block_xor_inplace(k0, k1, k2, k3, k4, k5, k6, k7, ctr, 0u32, w14, w15, wire_out, boff, false)
      }
    } else {
      chacha20_block_raw(k0, k1, k2, k3, k4, k5, k6, k7, ctr, 0u32, w14, w15, ks, 0usize)
      let mut ri: usize = 0usize
      while ri + 4usize <= rem {
        store_le32(wire_out, boff + ri, load_le32(wire_out, boff + ri) ^ load_le32(ks, ri))
        ri = ri + 4usize
      }
      while ri < rem {
        wire_out[boff + ri] = wire_out[boff + ri] ^ ks[ri]
        ri = ri + 1usize
      }
    }
  }

  // 4. Derive Poly1305 one-time key using K_2 at ctr=0 and MAC over enc_len || enc_payload
  chacha20_otk_w(k0, k1, k2, k3, k4, k5, k6, k7, w14, w15, otk_w)
  if woff + (4usize + pkt_len) <= wire_out.len() {
    poly1305_mac_w(otk_w, wire_out, woff, 4usize + pkt_len, tag_tmp, 0usize, tail)
  }
  let tag_off: usize = woff + 4usize + pkt_len
  store_le32(wire_out, tag_off, load_le32(tag_tmp, 0usize))
  store_le32(wire_out, tag_off + 4usize, load_le32(tag_tmp, 4usize))
  store_le32(wire_out, tag_off + 8usize, load_le32(tag_tmp, 8usize))
  store_le32(wire_out, tag_off + 12usize, load_le32(tag_tmp, 12usize))

  out_total[0usize] = total
  SSH_OK
}

// OpenSSH chacha20-poly1305@openssh.com packet decrypt + authenticate (verify-before-decrypt!)
fn ssh_chachapoly_open_k(k2_w: &[u32], k1_w: &[u32], seqno: u64, wire: &[u8], woff: usize, wlen: usize, plain_out: &mut [u8], poff: usize, pcap: usize, ks: &mut [u8], tail: &mut [u8], tag_calc: &mut [u8], otk_w: &mut [u32], out_plen: &mut [usize], out_consumed: &mut [usize]) -> i32
  requires k2_w.len() >= 8usize && k1_w.len() >= 8usize && ks.len() >= 64usize && tail.len() >= 16usize && tag_calc.len() >= 16usize && otk_w.len() >= 8usize && out_plen.len() >= 1usize && out_consumed.len() >= 1usize
{
  out_plen[0usize] = 0usize
  out_consumed[0usize] = 0usize
  if wlen < 24usize || woff + wlen > wire.len() { return ERR_TRUNCATED }

  let w14: u32 = seqno_nonce_w14(seqno)
  let w15: u32 = seqno_nonce_w15(seqno)

  // 1. Decrypt 4-byte packet_length using K_1, ctr=0
  let hdr_ks: u32 = chacha20_first_u32(
    k1_w[0usize], k1_w[1usize], k1_w[2usize], k1_w[3usize],
    k1_w[4usize], k1_w[5usize], k1_w[6usize], k1_w[7usize],
    0u32, 0u32, w14, w15
  )
  let pkt_len: usize = bswap32(load_le32(wire, woff) ^ hdr_ks) as usize

  if pkt_len < 8usize || pkt_len > SSH_MAX_PACKET_LEN { return ERR_BAD_PACKET_LEN }
  if (pkt_len & 7usize) != 0usize { return ERR_BAD_ALIGN }
  let total: usize = 4usize + pkt_len + 16usize
  if wlen < total { return ERR_TRUNCATED }

  // 2. Derive Poly1305 one-time key using K_2 at ctr=0 and verify MAC BEFORE decrypting payload!
  let k0: u32 = k2_w[0usize]
  let k1: u32 = k2_w[1usize]
  let k2: u32 = k2_w[2usize]
  let k3: u32 = k2_w[3usize]
  let k4: u32 = k2_w[4usize]
  let k5: u32 = k2_w[5usize]
  let k6: u32 = k2_w[6usize]
  let k7: u32 = k2_w[7usize]

  let tag_off: usize = woff + 4usize + pkt_len
  chacha20_otk_w(k0, k1, k2, k3, k4, k5, k6, k7, w14, w15, otk_w)
  if woff + (4usize + pkt_len) <= wire.len() {
    poly1305_mac_w(otk_w, wire, woff, 4usize + pkt_len, tag_calc, 0usize, tail)
  }
  let td0: u32 = load_le32(tag_calc, 0usize) ^ load_le32(wire, tag_off)
  let td1: u32 = load_le32(tag_calc, 4usize) ^ load_le32(wire, tag_off + 4usize)
  let td2: u32 = load_le32(tag_calc, 8usize) ^ load_le32(wire, tag_off + 8usize)
  let td3: u32 = load_le32(tag_calc, 12usize) ^ load_le32(wire, tag_off + 12usize)
  if (td0 | td1 | td2 | td3) != 0u32 {
    return ERR_BAD_TAG
  }

  // 3. Decrypt payload using K_2 at ctr=1
  if pkt_len > pcap || poff + pkt_len > plain_out.len() { return ERR_CAPACITY }
  let mut ctr: u32 = 1u32
  let mut pos: usize = 0usize
  while pos + 64usize <= pkt_len {
    if woff + 4usize + pos + 16usize <= wire.len() && poff + pos + 16usize <= plain_out.len() {
      chacha20_block_xor_words(k0, k1, k2, k3, k4, k5, k6, k7, ctr, 0u32, w14, w15, wire, woff + 4usize + pos, plain_out, poff + pos, true)
    }
    ctr = wrapping_add(ctr, 1u32)
    pos = pos + 64usize
  }
  if pos < pkt_len {
    let rem: usize = pkt_len - pos
    let soff: usize = woff + 4usize + pos
    let doff: usize = poff + pos
    if rem == 16usize {
      if soff + 16usize <= wire.len() && doff + 16usize <= plain_out.len() {
        chacha20_block_xor_words(k0, k1, k2, k3, k4, k5, k6, k7, ctr, 0u32, w14, w15, wire, soff, plain_out, doff, false)
      }
    } else {
      chacha20_block_raw(k0, k1, k2, k3, k4, k5, k6, k7, ctr, 0u32, w14, w15, ks, 0usize)
      let mut ri: usize = 0usize
      while ri + 4usize <= rem {
        store_le32(plain_out, doff + ri, load_le32(wire, soff + ri) ^ load_le32(ks, ri))
        ri = ri + 4usize
      }
      while ri < rem {
        plain_out[doff + ri] = wire[soff + ri] ^ ks[ri]
        ri = ri + 1usize
      }
    }
  }

  let pad_len: usize = plain_out[poff] as usize
  if pad_len < 4usize || 1usize + pad_len > pkt_len { return ERR_BAD_PADDING }
  let payload_len: usize = pkt_len - 1usize - pad_len
  if payload_len == 0usize { return ERR_BAD_MSG }
  // Shift payload down by 1 byte using 4-byte word loads/stores (reads before writes)
  let mut si: usize = 0usize
  while si + 4usize <= payload_len {
    store_le32(plain_out, poff + si, load_le32(plain_out, poff + 1usize + si))
    si = si + 4usize
  }
  while si < payload_len {
    plain_out[poff + si] = plain_out[poff + 1usize + si]
    si = si + 1usize
  }
  out_plen[0usize] = payload_len
  out_consumed[0usize] = total
  SSH_OK
}

fn ssh_chachapoly_seal(key64: &[u8], seqno: u64, payload: &[u8], poff: usize, plen: usize, wire_out: &mut [u8], woff: usize, wcap: usize, ks: &mut [u8], tail: &mut [u8], tag_tmp: &mut [u8], out_total: &mut [usize]) -> i32
  requires poff + plen <= payload.len() && ks.len() >= 64usize && tail.len() >= 16usize && tag_tmp.len() >= 16usize && out_total.len() >= 1usize
{
  region kr {
    let mut k2_w = alloc<u32>(8usize) in kr
    let mut k1_w = alloc<u32>(8usize) in kr
    let mut otk_w = alloc<u32>(8usize) in kr
    for i in 0usize..8usize {
      k2_w[i] = load_le32(key64, i * 4usize)
      k1_w[i] = load_le32(key64, 32usize + i * 4usize)
    }
    ssh_chachapoly_seal_k(k2_w, k1_w, seqno, payload, poff, plen, wire_out, woff, wcap, ks, tail, tag_tmp, otk_w, out_total)
  }
}

fn ssh_chachapoly_open(key64: &[u8], seqno: u64, wire: &[u8], woff: usize, wlen: usize, plain_out: &mut [u8], poff: usize, pcap: usize, ks: &mut [u8], tail: &mut [u8], tag_calc: &mut [u8], out_plen: &mut [usize], out_consumed: &mut [usize]) -> i32
  requires ks.len() >= 64usize && tail.len() >= 16usize && tag_calc.len() >= 16usize && out_plen.len() >= 1usize && out_consumed.len() >= 1usize
{
  region kr {
    let mut k2_w = alloc<u32>(8usize) in kr
    let mut k1_w = alloc<u32>(8usize) in kr
    let mut otk_w = alloc<u32>(8usize) in kr
    for i in 0usize..8usize {
      k2_w[i] = load_le32(key64, i * 4usize)
      k1_w[i] = load_le32(key64, 32usize + i * 4usize)
    }
    ssh_chachapoly_open_k(k2_w, k1_w, seqno, wire, woff, wlen, plain_out, poff, pcap, ks, tail, tag_calc, otk_w, out_plen, out_consumed)
  }
}

// ============================================================================
// 7. RFC 7748 Curve25519 (X25519) Constant-Time Montgomery Ladder
//    16-limb signed radix-2^16 representation (mod 2^255 - 19)
// ============================================================================

fn gf_car25519(o: &mut [i64]) -> ()
  requires o.len() >= 16usize
{
  for i in 0usize..16usize {
    o[i] = wrapping_add(o[i], 65536i64)
    let c: i64 = o[i] >> 16i64
    if i < 15usize {
      o[i + 1usize] = wrapping_add(o[i + 1usize], wrapping_sub(c, 1i64))
    } else {
      o[0usize] = wrapping_add(o[0usize], wrapping_mul(38i64, wrapping_sub(c, 1i64)))
    }
    o[i] = wrapping_sub(o[i], c << 16i64)
  }
}

fn gf_sel25519(p: &mut [i64], q: &mut [i64], b: i64) -> ()
  requires p.len() >= 16usize && q.len() >= 16usize
{
  let c: i64 = wrapping_sub(0i64, b)
  for i in 0usize..16usize {
    let t: i64 = c & (p[i] ^ q[i])
    p[i] = p[i] ^ t
    q[i] = q[i] ^ t
  }
}

fn gf_add(o: &mut [i64], a: &[i64], b: &[i64]) -> ()
  requires o.len() >= 16usize && a.len() >= 16usize && b.len() >= 16usize
{
  for i in 0usize..16usize { o[i] = wrapping_add(a[i], b[i]) }
}

fn gf_sub(o: &mut [i64], a: &[i64], b: &[i64]) -> ()
  requires o.len() >= 16usize && a.len() >= 16usize && b.len() >= 16usize
{
  for i in 0usize..16usize { o[i] = wrapping_sub(a[i], b[i]) }
}

fn gf_sub_inplace(a: &mut [i64], b: &[i64]) -> ()
  requires a.len() >= 16usize && b.len() >= 16usize
{
  for i in 0usize..16usize { a[i] = wrapping_sub(a[i], b[i]) }
}

fn gf_mul(o: &mut [i64], a: &[i64], b: &[i64], t: &mut [i64]) -> ()
  requires o.len() >= 16usize && a.len() >= 16usize && b.len() >= 16usize && t.len() >= 32usize
{
  for i in 0usize..31usize { t[i] = 0i64 }
  for i in 0usize..16usize {
    let ai: i64 = a[i]
    for j in 0usize..16usize {
      t[i + j] = wrapping_add(t[i + j], wrapping_mul(ai, b[j]))
    }
  }
  for i in 0usize..15usize {
    t[i] = wrapping_add(t[i], wrapping_mul(38i64, t[i + 16usize]))
  }
  for i in 0usize..16usize { o[i] = t[i] }
  gf_car25519(o)
  gf_car25519(o)
}

fn gf_sqr(o: &mut [i64], a: &[i64], t: &mut [i64]) -> ()
  requires o.len() >= 16usize && a.len() >= 16usize && t.len() >= 32usize
{
  for i in 0usize..31usize { t[i] = 0i64 }
  for i in 0usize..16usize {
    let ai: i64 = a[i]
    let ai2: i64 = wrapping_add(ai, ai)
    t[i + i] = wrapping_add(t[i + i], wrapping_mul(ai, ai))
    for j in (i + 1usize)..16usize {
      t[i + j] = wrapping_add(t[i + j], wrapping_mul(ai2, a[j]))
    }
  }
  for i in 0usize..15usize {
    t[i] = wrapping_add(t[i], wrapping_mul(38i64, t[i + 16usize]))
  }
  for i in 0usize..16usize { o[i] = t[i] }
  gf_car25519(o)
  gf_car25519(o)
}

fn gf_copy(o: &mut [i64], a: &[i64]) -> ()
  requires o.len() >= 16usize && a.len() >= 16usize
{
  for i in 0usize..16usize { o[i] = a[i] }
}

fn gf_sqr_n(o: &mut [i64], inp: &[i64], n: usize, tmp: &mut [i64], t: &mut [i64]) -> ()
  requires o.len() >= 16usize && inp.len() >= 16usize && tmp.len() >= 16usize && t.len() >= 32usize
{
  gf_copy(o, inp)
  for _k in 0usize..n {
    gf_sqr(tmp, o, t)
    gf_copy(o, tmp)
  }
}

// RFC 7748 Curve25519 inversion via Bernstein addition chain: 254 sqr + 11 mul (vs 254 sqr + 250 mul)
fn gf_inv25519(o: &mut [i64], inp: &[i64], c: &mut [i64], tmp: &mut [i64], t: &mut [i64]) -> ()
  requires o.len() >= 16usize && inp.len() >= 16usize && c.len() >= 16usize && tmp.len() >= 16usize && t.len() >= 32usize
{
  region ir {
    let mut z2 = alloc<i64>(16usize) in ir
    let mut z9 = alloc<i64>(16usize) in ir
    let mut z11 = alloc<i64>(16usize) in ir
    let mut t0 = alloc<i64>(16usize) in ir
    let mut t1 = alloc<i64>(16usize) in ir
    let mut t2 = alloc<i64>(16usize) in ir
    let mut t3 = alloc<i64>(16usize) in ir

    gf_sqr(z2, inp, t)              // a^2
    gf_sqr(t0, z2, t)               // a^4
    gf_sqr(tmp, t0, t)              // a^8
    gf_mul(z9, tmp, inp, t)         // a^9
    gf_mul(z11, z9, z2, t)          // a^11
    gf_sqr(tmp, z11, t)             // a^22
    gf_mul(t0, tmp, z9, t)          // a^(2^5 - 1)

    gf_sqr_n(c, t0, 5usize, tmp, t)
    gf_mul(t1, c, t0, t)            // a^(2^10 - 1)

    gf_sqr_n(c, t1, 10usize, tmp, t)
    gf_mul(t2, c, t1, t)            // a^(2^20 - 1)

    gf_sqr_n(c, t2, 20usize, tmp, t)
    gf_mul(t3, c, t2, t)            // a^(2^40 - 1)

    gf_sqr_n(c, t3, 10usize, tmp, t)
    gf_mul(t2, c, t1, t)            // a^(2^50 - 1)

    gf_sqr_n(c, t2, 50usize, tmp, t)
    gf_mul(t1, c, t2, t)            // a^(2^100 - 1)

    gf_sqr_n(c, t1, 100usize, tmp, t)
    gf_mul(t3, c, t1, t)            // a^(2^200 - 1)

    gf_sqr_n(c, t3, 50usize, tmp, t)
    gf_mul(t1, c, t2, t)            // a^(2^250 - 1)

    gf_sqr_n(c, t1, 5usize, tmp, t)
    gf_mul(o, c, z11, t)            // a^(2^255 - 21)
  }
}

fn gf_unpack25519(o: &mut [i64], n: &[u8], noff: usize) -> ()
  requires o.len() >= 16usize && noff + 32usize <= n.len()
{
  for i in 0usize..16usize {
    let lo: i64 = n[noff + 2usize * i] as i64
    let hi: i64 = n[noff + 2usize * i + 1usize] as i64
    o[i] = lo + (hi << 8i64)
  }
  o[15usize] = o[15usize] & 0x7fffi64
}

fn gf_pack25519(out: &mut [u8], ooff: usize, n: &[i64], t: &mut [i64], m: &mut [i64]) -> ()
  requires ooff + 32usize <= out.len() && n.len() >= 16usize && t.len() >= 16usize && m.len() >= 16usize
{
  for i in 0usize..16usize { t[i] = n[i] }
  gf_car25519(t)
  gf_car25519(t)
  gf_car25519(t)
  for _j in 0usize..2usize {
    m[0usize] = wrapping_sub(t[0usize], 0xffedi64)
    for i in 1usize..15usize {
      m[i] = wrapping_sub(wrapping_sub(t[i], 0xffffi64), (m[i - 1usize] >> 16i64) & 1i64)
      m[i - 1usize] = m[i - 1usize] & 0xffffi64
    }
    m[15usize] = wrapping_sub(wrapping_sub(t[15usize], 0x7fffi64), (m[14usize] >> 16i64) & 1i64)
    let b: i64 = (m[15usize] >> 16i64) & 1i64
    m[14usize] = m[14usize] & 0xffffi64
    gf_sel25519(t, m, 1i64 - b)
  }
  for i in 0usize..16usize {
    out[ooff + 2usize * i] = (t[i] & 0xffi64) as u8
    out[ooff + 2usize * i + 1usize] = ((t[i] >> 8i64) & 0xffi64) as u8
  }
}

// RFC 7748 X25519 scalar multiplication: out32 = scalar32 * u_coord32
fn x25519_scalarmult(out32: &mut [u8], ooff: usize, scalar32: &[u8], soff: usize, point32: &[u8], poff: usize) -> ()
  requires ooff + 32usize <= out32.len() && poff + 32usize <= point32.len()
{
  region xr {
    let mut z = alloc<u8>(32usize) in xr
    for i in 0usize..32usize { z[i] = scalar32[soff + i] }
    z[0usize] = z[0usize] & 248u8
    z[31usize] = (z[31usize] & 127u8) | 64u8

    let mut x = alloc<i64>(16usize) in xr
    let mut a = alloc<i64>(16usize) in xr
    let mut b = alloc<i64>(16usize) in xr
    let mut c = alloc<i64>(16usize) in xr
    let mut d = alloc<i64>(16usize) in xr
    let mut e = alloc<i64>(16usize) in xr
    let mut f = alloc<i64>(16usize) in xr
    let mut tmp = alloc<i64>(16usize) in xr
    let mut a24 = alloc<i64>(16usize) in xr
    let mut mul_t = alloc<i64>(32usize) in xr

    gf_unpack25519(x, point32, poff)
    for i in 0usize..16usize {
      a[i] = 0i64
      b[i] = x[i]
      c[i] = 0i64
      d[i] = 0i64
      a24[i] = 0i64
    }
    a[0usize] = 1i64
    d[0usize] = 1i64
    a24[0usize] = 0xdb41i64
    a24[1usize] = 1i64

    let mut bit_idx: i32 = 254i32
    while bit_idx >= 0i32 {
      let byte_i: usize = (bit_idx >> 3i32) as usize
      let sh: u8 = (bit_idx & 7i32) as u8
      let r: i64 = ((z[byte_i] >> sh) & 1u8) as i64

      gf_sel25519(a, b, r)
      gf_sel25519(c, d, r)
      gf_add(e, a, c)
      gf_sub_inplace(a, c)
      gf_add(c, b, d)
      gf_sub_inplace(b, d)
      gf_sqr(d, e, mul_t)
      gf_sqr(f, a, mul_t)
      gf_mul(tmp, c, a, mul_t)
      for i in 0usize..16usize { a[i] = tmp[i] }
      gf_mul(tmp, b, e, mul_t)
      for i in 0usize..16usize { c[i] = tmp[i] }
      gf_add(e, a, c)
      gf_sub_inplace(a, c)
      gf_sqr(b, a, mul_t)
      gf_sub(c, d, f)
      gf_mul(a, c, a24, mul_t)
      gf_add(tmp, a, d)
      for i in 0usize..16usize { a[i] = tmp[i] }
      gf_mul(tmp, c, a, mul_t)
      for i in 0usize..16usize { c[i] = tmp[i] }
      gf_mul(a, d, f, mul_t)
      gf_mul(d, b, x, mul_t)
      gf_sqr(b, e, mul_t)
      gf_sel25519(a, b, r)
      gf_sel25519(c, d, r)

      bit_idx = bit_idx - 1i32
    }

    gf_inv25519(e, c, f, tmp, mul_t)
    gf_mul(b, a, e, mul_t)
    gf_pack25519(out32, ooff, b, c, d)
  }
}

fn x25519_basepoint(pub32: &mut [u8], poff: usize, priv32: &[u8], soff: usize) -> ()
  requires poff + 32usize <= pub32.len()
{
  region br {
    let mut base = alloc<u8>(32usize) in br
    for i in 0usize..32usize { base[i] = 0u8 }
    base[0usize] = 9u8
    x25519_scalarmult(pub32, poff, priv32, soff, base, 0usize)
  }
}

fn is_all_zero_32(buf: &[u8], off: usize) -> bool {
  let mut acc: u32 = 0u32
  for i in 0usize..32usize { acc = acc | (buf[off + i] as u32) }
  acc == 0u32
}

// ============================================================================
// 8. RFC 4251 Data Types & Wire Encoder/Decoder Primitives
// ============================================================================

fn ssh_write_u32(dst: &mut [u8], pos: &mut [usize], v: u32) -> i32
  requires pos.len() >= 1usize
{
  let p: usize = pos[0usize]
  if p + 4usize > dst.len() { return ERR_CAPACITY }
  write_u32_be(dst, p, v)
  pos[0usize] = p + 4usize
  SSH_OK
}

fn ssh_write_string_bytes(dst: &mut [u8], pos: &mut [usize], src: &[u8], soff: usize, slen: usize) -> i32
  requires pos.len() >= 1usize
{
  let p: usize = pos[0usize]
  if p + 4usize + slen > dst.len() { return ERR_CAPACITY }
  write_u32_be(dst, p, slen as u32)
  copy_bytes(dst, p + 4usize, src, soff, slen)
  pos[0usize] = p + 4usize + slen
  SSH_OK
}

fn ssh_write_string_lit(dst: &mut [u8], pos: &mut [usize], s: str) -> i32
  requires pos.len() >= 1usize
{
  let n: usize = s.len()
  let p: usize = pos[0usize]
  if p + 4usize + n > dst.len() { return ERR_CAPACITY }
  write_u32_be(dst, p, n as u32)
  let _c: usize = copy_str(dst, p + 4usize, s)
  pos[0usize] = p + 4usize + n
  SSH_OK
}

// Encode unsigned big-endian byte array as canonical RFC 4251 mpint (strip leading 0s,
// prepend single 0x00 if MSB is set; all-zero -> length 0).
fn ssh_write_mpint_unsigned(dst: &mut [u8], pos: &mut [usize], mag: &[u8], moff: usize, mlen: usize) -> i32
  requires pos.len() >= 1usize && moff + mlen <= mag.len()
{
  let mut start: usize = 0usize
  while start < mlen && mag[moff + start] == 0u8 {
    start = start + 1usize
  }
  let rem: usize = mlen - start
  if rem == 0usize {
    return ssh_write_u32(dst, pos, 0u32)
  }
  let need_zero: bool = (mag[moff + start] & 0x80u8) != 0u8
  let total: usize = rem + (if need_zero { 1usize } else { 0usize })
  let p: usize = pos[0usize]
  if p + 4usize + total > dst.len() { return ERR_CAPACITY }
  write_u32_be(dst, p, total as u32)
  let mut cur: usize = p + 4usize
  if need_zero {
    dst[cur] = 0u8
    cur = cur + 1usize
  }
  copy_bytes(dst, cur, mag, moff + start, rem)
  pos[0usize] = p + 4usize + total
  SSH_OK
}

fn ssh_read_u32(src: &[u8], pos: &mut [usize], end: usize, out: &mut [u32]) -> i32
  requires pos.len() >= 1usize && out.len() >= 1usize
{
  let p: usize = pos[0usize]
  if p + 4usize > end || end > src.len() { return ERR_TRUNCATED }
  out[0usize] = read_u32_be(src, p)
  pos[0usize] = p + 4usize
  SSH_OK
}

fn ssh_read_bool_strict(src: &[u8], pos: &mut [usize], end: usize, out: &mut [u8]) -> i32
  requires pos.len() >= 1usize && out.len() >= 1usize
{
  let p: usize = pos[0usize]
  if p + 1usize > end || end > src.len() { return ERR_TRUNCATED }
  let b: u8 = src[p]
  if b > 1u8 { return ERR_BAD_BOOLEAN }
  out[0usize] = b
  pos[0usize] = p + 1usize
  SSH_OK
}

fn ssh_read_string_span(src: &[u8], pos: &mut [usize], end: usize, span: &mut [usize]) -> i32
  requires pos.len() >= 1usize && span.len() >= 2usize
{
  let p: usize = pos[0usize]
  if p + 4usize > end || end > src.len() { return ERR_TRUNCATED }
  let slen: usize = read_u32_be(src, p) as usize
  let start: usize = p + 4usize
  if slen > end - start { return ERR_TRUNCATED }
  span[0usize] = start
  span[1usize] = slen
  pos[0usize] = start + slen
  SSH_OK
}

// RFC 4251 Section 5 canonical mpint validator & reader:
// - 0 MUST be encoded with len == 0.
// - Leading 0x00 is ONLY allowed if len >= 2 and (next_byte & 0x80) != 0.
// - Leading 0xFF is NOT allowed if len >= 2 and (next_byte & 0x80) != 0 (redundant sign extension).
fn ssh_read_mpint_canonical(src: &[u8], pos: &mut [usize], end: usize, span: &mut [usize]) -> i32
  requires pos.len() >= 1usize && span.len() >= 2usize
{
  let rc: i32 = ssh_read_string_span(src, pos, end, span)
  if rc != SSH_OK { return rc }
  let start: usize = span[0usize]
  let slen: usize = span[1usize]
  if slen == 0usize { return SSH_OK }
  if start + slen > src.len() { return ERR_TRUNCATED }
  let b0: u8 = src[start]
  if b0 == 0u8 {
    if slen == 1usize { return ERR_NON_CANONICAL_MPINT }
    if (src[start + 1usize] & 0x80u8) == 0u8 { return ERR_NON_CANONICAL_MPINT }
  } else if b0 == 0xFFu8 {
    if slen >= 2usize && (src[start + 1usize] & 0x80u8) != 0u8 {
      return ERR_NON_CANONICAL_MPINT
    }
  }
  SSH_OK
}

// RFC 4251 Section 5 strict name-list validator:
// Comma-separated list of non-empty US-ASCII printable names (0x21..0x7E, no spaces, no control, no empty items)
fn ssh_read_namelist_strict(src: &[u8], pos: &mut [usize], end: usize, span: &mut [usize]) -> i32
  requires pos.len() >= 1usize && span.len() >= 2usize
{
  let rc: i32 = ssh_read_string_span(src, pos, end, span)
  if rc != SSH_OK { return rc }
  let start: usize = span[0usize]
  let slen: usize = span[1usize]
  if slen == 0usize { return SSH_OK }
  let mut item_len: usize = 0usize
  for i in 0usize..slen {
    let ch: u8 = src[start + i]
    if ch == 44u8 { // ','
      if item_len == 0usize { return ERR_BAD_NAMELIST }
      item_len = 0usize
    } else {
      if ch < 33u8 || ch > 126u8 { return ERR_BAD_NAMELIST }
      item_len = item_len + 1usize
    }
  }
  if item_len == 0usize { return ERR_BAD_NAMELIST }
  SSH_OK
}

fn namelist_contains(src: &[u8], start: usize, slen: usize, target: str) -> bool {
  let tlen: usize = target.len()
  if tlen == 0usize || slen == 0usize { return false }
  let mut item_start: usize = start
  let end: usize = start + slen
  let mut i: usize = start
  while i <= end {
    if i == end || src[i] == 44u8 {
      let ilen: usize = i - item_start
      if ilen == tlen && slice_eq_str(src, item_start, ilen, target) {
        return true
      }
      item_start = i + 1usize
    }
    i = i + 1usize
  }
  false
}

// ============================================================================
// 9. RFC 4253 Banner, Binary Packet Framing, Messages & Terrapin Strict-KEX
// ============================================================================

// Validate RFC 4253 Section 4.2 version identification string:
// "SSH-2.0-<softwareversion>[ <comments>]\r\n", <= 255 bytes total, printable ASCII 0x20..0x7E, no NUL.
fn ssh_parse_banner(buf: &[u8], off: usize, end: usize, out_banner_len: &mut [usize]) -> i32
  requires out_banner_len.len() >= 1usize
{
  out_banner_len[0usize] = 0usize
  if off >= end || end > buf.len() { return ERR_BAD_BANNER }
  let max_scan: usize = if end - off < SSH_MAX_BANNER_LEN { end - off } else { SSH_MAX_BANNER_LEN }
  let mut crlf_pos: usize = 0usize
  let mut found: bool = false
  for i in 0usize..max_scan {
    let ch: u8 = buf[off + i]
    if ch == 0u8 { return ERR_BAD_BANNER }
    if ch == 13u8 {
      if i + 1usize < max_scan && buf[off + i + 1usize] == 10u8 {
        crlf_pos = i
        found = true
        break
      }
      return ERR_BAD_BANNER
    }
    if ch == 10u8 { return ERR_BAD_BANNER } // strict RFC 4253 requires CRLF
    if ch < 32u8 || ch > 126u8 { return ERR_BAD_BANNER }
  }
  if !found { return ERR_BAD_BANNER }
  if crlf_pos < 9usize { return ERR_BAD_BANNER } // at least "SSH-2.0-X"
  if !slice_eq_str(buf, off, 8usize, "SSH-2.0-") { return ERR_BAD_BANNER }
  // softwareversion (before optional SP) must be non-empty and exclude '-' and SP
  if buf[off + 8usize] == 32u8 || buf[off + 8usize] == 45u8 { return ERR_BAD_BANNER }
  out_banner_len[0usize] = crlf_pos + 2usize
  SSH_OK
}

// Encode cleartext RFC 4253 binary packet:
// [uint32 pkt_len][u8 pad_len][payload][padding], where (4 + pkt_len) % 8 == 0 and pad_len >= 4.
fn ssh_encode_clear_packet(payload: &[u8], poff: usize, plen: usize, seq_seed: u64, out: &mut [u8], ooff: usize, out_total: &mut [usize]) -> i32
  requires out_total.len() >= 1usize
{
  out_total[0usize] = 0usize
  let unpadded: usize = 4usize + 1usize + plen
  let mut pad_len: usize = 8usize - (unpadded & 7usize)
  if pad_len < 4usize { pad_len = pad_len + 8usize }
  let pkt_len: usize = 1usize + plen + pad_len
  if pkt_len > SSH_MAX_PACKET_LEN { return ERR_BAD_PACKET_LEN }
  let total: usize = 4usize + pkt_len
  if ooff + total > out.len() { return ERR_CAPACITY }
  write_u32_be(out, ooff, pkt_len as u32)
  out[ooff + 4usize] = pad_len as u8
  copy_bytes(out, ooff + 5usize, payload, poff, plen)
  for i in 0usize..pad_len {
    out[ooff + 5usize + plen + i] = (((seq_seed as usize) * 19usize + i * 13usize + 0x5Au32 as usize) & 255usize) as u8
  }
  out_total[0usize] = total
  SSH_OK
}

// Decode cleartext RFC 4253 binary packet strictly.
// Returns payload span [start, len] in pspan and total wire bytes in consumed[0].
fn ssh_decode_clear_packet(wire: &[u8], off: usize, end: usize, pspan: &mut [usize], consumed: &mut [usize]) -> i32
  requires pspan.len() >= 2usize && consumed.len() >= 1usize
{
  pspan[0usize] = 0usize
  pspan[1usize] = 0usize
  consumed[0usize] = 0usize
  if off + 8usize > end || end > wire.len() { return ERR_TRUNCATED }
  let pkt_len: usize = read_u32_be(wire, off) as usize
  if pkt_len < 6usize || pkt_len > SSH_MAX_PACKET_LEN { return ERR_BAD_PACKET_LEN }
  let total: usize = 4usize + pkt_len
  if (total & 7usize) != 0usize { return ERR_BAD_ALIGN }
  if total > end - off { return ERR_TRUNCATED }
  let pad_len: usize = wire[off + 4usize] as usize
  if pad_len < 4usize || 1usize + pad_len > pkt_len { return ERR_BAD_PADDING }
  let plen: usize = pkt_len - 1usize - pad_len
  if plen == 0usize { return ERR_BAD_MSG }
  pspan[0usize] = off + 5usize
  pspan[1usize] = plen
  consumed[0usize] = total
  SSH_OK
}

// Strict validator for SSH-2 message payloads (RFC 4253/4252/4254).
// Also sets kex_flags[0] |= 1 if kex-strict-c-v00@openssh.com seen, |= 2 if kex-strict-s-v00@openssh.com seen.
fn ssh_validate_message(msg: &[u8], off: usize, len: usize, kex_flags: &mut [u32]) -> i32
  requires kex_flags.len() >= 1usize
{
  if len == 0usize || off + len > msg.len() { return ERR_BAD_MSG }
  let end: usize = off + len
  let mtype: u8 = msg[off]
  region mr {
    let mut pos = alloc<usize>(1usize) in mr
    let mut sp = alloc<usize>(2usize) in mr
    let mut u32v = alloc<u32>(1usize) in mr
    let mut bv = alloc<u8>(1usize) in mr
    pos[0usize] = off + 1usize

    if mtype == SSH_MSG_DISCONNECT {
      let mut rc: i32 = ssh_read_u32(msg, pos, end, u32v); if rc != SSH_OK { return rc }
      rc = ssh_read_string_span(msg, pos, end, sp); if rc != SSH_OK { return rc }
      rc = ssh_read_string_span(msg, pos, end, sp); if rc != SSH_OK { return rc }
      if pos[0usize] != end { return ERR_TRAILING_BYTES }
      return SSH_OK
    }
    if mtype == SSH_MSG_IGNORE {
      let rc: i32 = ssh_read_string_span(msg, pos, end, sp); if rc != SSH_OK { return rc }
      if pos[0usize] != end { return ERR_TRAILING_BYTES }
      return SSH_OK
    }
    if mtype == SSH_MSG_UNIMPLEMENTED {
      let rc: i32 = ssh_read_u32(msg, pos, end, u32v); if rc != SSH_OK { return rc }
      if pos[0usize] != end { return ERR_TRAILING_BYTES }
      return SSH_OK
    }
    if mtype == SSH_MSG_DEBUG {
      let mut rc: i32 = ssh_read_bool_strict(msg, pos, end, bv); if rc != SSH_OK { return rc }
      rc = ssh_read_string_span(msg, pos, end, sp); if rc != SSH_OK { return rc }
      rc = ssh_read_string_span(msg, pos, end, sp); if rc != SSH_OK { return rc }
      if pos[0usize] != end { return ERR_TRAILING_BYTES }
      return SSH_OK
    }
    if mtype == SSH_MSG_SERVICE_REQUEST || mtype == SSH_MSG_SERVICE_ACCEPT {
      let rc: i32 = ssh_read_string_span(msg, pos, end, sp); if rc != SSH_OK { return rc }
      if sp[1usize] == 0usize { return ERR_BAD_MSG }
      if pos[0usize] != end { return ERR_TRAILING_BYTES }
      return SSH_OK
    }
    if mtype == SSH_MSG_KEXINIT {
      if pos[0usize] + 16usize > end { return ERR_TRUNCATED }
      pos[0usize] = pos[0usize] + 16usize // cookie
      for nl in 0usize..10usize {
        let rc: i32 = ssh_read_namelist_strict(msg, pos, end, sp)
        if rc != SSH_OK { return rc }
        if nl == 0usize {
          if namelist_contains(msg, sp[0usize], sp[1usize], "kex-strict-c-v00@openssh.com") {
            kex_flags[0usize] = kex_flags[0usize] | 1u32
          }
          if namelist_contains(msg, sp[0usize], sp[1usize], "kex-strict-s-v00@openssh.com") {
            kex_flags[0usize] = kex_flags[0usize] | 2u32
          }
        }
      }
      let mut rc: i32 = ssh_read_bool_strict(msg, pos, end, bv); if rc != SSH_OK { return rc }
      rc = ssh_read_u32(msg, pos, end, u32v); if rc != SSH_OK { return rc }
      if u32v[0usize] != 0u32 { return ERR_BAD_MSG } // reserved MUST be 0 (RFC 4253 s7.1)
      if pos[0usize] != end { return ERR_TRAILING_BYTES }
      return SSH_OK
    }
    if mtype == SSH_MSG_NEWKEYS {
      if pos[0usize] != end { return ERR_TRAILING_BYTES }
      return SSH_OK
    }
    if mtype == SSH_MSG_KEX_ECDH_INIT {
      let rc: i32 = ssh_read_string_span(msg, pos, end, sp); if rc != SSH_OK { return rc }
      if sp[1usize] != 32usize { return ERR_BAD_MSG }
      if pos[0usize] != end { return ERR_TRAILING_BYTES }
      return SSH_OK
    }
    if mtype == SSH_MSG_KEX_ECDH_REPLY {
      let mut rc: i32 = ssh_read_string_span(msg, pos, end, sp); if rc != SSH_OK { return rc }
      if sp[1usize] == 0usize { return ERR_BAD_MSG }
      rc = ssh_read_string_span(msg, pos, end, sp); if rc != SSH_OK { return rc }
      if sp[1usize] != 32usize { return ERR_BAD_MSG }
      rc = ssh_read_string_span(msg, pos, end, sp); if rc != SSH_OK { return rc }
      if sp[1usize] == 0usize { return ERR_BAD_MSG }
      if pos[0usize] != end { return ERR_TRAILING_BYTES }
      return SSH_OK
    }
    if mtype == SSH_MSG_USERAUTH_REQUEST {
      let mut rc: i32 = ssh_read_string_span(msg, pos, end, sp); if rc != SSH_OK { return rc }
      rc = ssh_read_string_span(msg, pos, end, sp); if rc != SSH_OK { return rc }
      rc = ssh_read_string_span(msg, pos, end, sp); if rc != SSH_OK { return rc }
      let m_s: usize = sp[0usize]
      let m_l: usize = sp[1usize]
      if slice_eq_str(msg, m_s, m_l, "none") {
        if pos[0usize] != end { return ERR_TRAILING_BYTES }
        return SSH_OK
      }
      if slice_eq_str(msg, m_s, m_l, "password") {
        rc = ssh_read_bool_strict(msg, pos, end, bv); if rc != SSH_OK { return rc }
        rc = ssh_read_string_span(msg, pos, end, sp); if rc != SSH_OK { return rc }
        if pos[0usize] != end { return ERR_TRAILING_BYTES }
        return SSH_OK
      }
      if slice_eq_str(msg, m_s, m_l, "publickey") {
        rc = ssh_read_bool_strict(msg, pos, end, bv); if rc != SSH_OK { return rc }
        rc = ssh_read_string_span(msg, pos, end, sp); if rc != SSH_OK { return rc }
        rc = ssh_read_string_span(msg, pos, end, sp); if rc != SSH_OK { return rc }
        if bv[0usize] == 1u8 {
          rc = ssh_read_string_span(msg, pos, end, sp); if rc != SSH_OK { return rc }
        }
        if pos[0usize] != end { return ERR_TRAILING_BYTES }
        return SSH_OK
      }
      return ERR_BAD_MSG
    }
    if mtype == SSH_MSG_CHANNEL_OPEN {
      let mut rc: i32 = ssh_read_string_span(msg, pos, end, sp); if rc != SSH_OK { return rc }
      if sp[1usize] == 0usize { return ERR_BAD_MSG }
      rc = ssh_read_u32(msg, pos, end, u32v); if rc != SSH_OK { return rc }
      rc = ssh_read_u32(msg, pos, end, u32v); if rc != SSH_OK { return rc }
      rc = ssh_read_u32(msg, pos, end, u32v); if rc != SSH_OK { return rc }
      if pos[0usize] != end { return ERR_TRAILING_BYTES }
      return SSH_OK
    }
    if mtype == SSH_MSG_CHANNEL_DATA {
      let mut rc: i32 = ssh_read_u32(msg, pos, end, u32v); if rc != SSH_OK { return rc }
      rc = ssh_read_string_span(msg, pos, end, sp); if rc != SSH_OK { return rc }
      if pos[0usize] != end { return ERR_TRAILING_BYTES }
      return SSH_OK
    }
    if mtype == SSH_MSG_CHANNEL_EOF || mtype == SSH_MSG_CHANNEL_CLOSE {
      let rc: i32 = ssh_read_u32(msg, pos, end, u32v); if rc != SSH_OK { return rc }
      if pos[0usize] != end { return ERR_TRAILING_BYTES }
      return SSH_OK
    }
    ERR_BAD_MSG
  }
}

// Verify a binary SSH-2 initial KEX transcript with CVE-2023-48795 Terrapin strict-KEX enforcement.
// Input stream: [optional "SSH-2.0-...\r\n" banner][clear binary packets up to and including NEWKEYS]
// Reports packet count in stats[0], strict_kex_active in stats[1], post_newkeys_seqno in stats[2],
// and FNV-1a transcript digest in dig_out[0].
fn ssh_verify_terrapin_stream(stream: &[u8], slen: usize, require_strict: bool, stats: &mut [u64], dig_out: &mut [u64]) -> i32
  requires stats.len() >= 3usize && dig_out.len() >= 1usize
{
  stats[0usize] = 0u64
  stats[1usize] = 0u64
  stats[2usize] = 0u64
  dig_out[0usize] = 0u64
  if slen == 0usize || slen > stream.len() { return ERR_EOF }

  let mut cur: usize = 0usize
  let mut h: u64 = fnv1a_init()

  region tr {
    let mut blen = alloc<usize>(1usize) in tr
    let mut pspan = alloc<usize>(2usize) in tr
    let mut cons = alloc<usize>(1usize) in tr
    let mut kflags = alloc<u32>(1usize) in tr
    kflags[0usize] = 0u32

    // If stream starts with "SSH-", parse banner strictly
    if slen >= 4usize && slice_eq_str(stream, 0usize, 4usize, "SSH-") {
      let brc: i32 = ssh_parse_banner(stream, 0usize, slen, blen)
      if brc != SSH_OK { return brc }
      let bln: usize = blen[0usize]
      if 0usize + bln <= stream.len() { h = fnv1a_bytes(h, stream, 0usize, bln) }
      cur = blen[0usize]
    }

    let mut pkt_idx: u64 = 0u64
    let mut seqno: u64 = 0u64
    let mut seen_kexinit: bool = false
    let mut seen_ecdh: bool = false
    let mut seen_newkeys: bool = false
    let mut strict_active: bool = require_strict

    while cur < slen {
      let rc: i32 = ssh_decode_clear_packet(stream, cur, slen, pspan, cons)
      if rc != SSH_OK { return rc }
      let po: usize = pspan[0usize]
      let pl: usize = pspan[1usize]
      let mtype: u8 = stream[po]

      let vrc: i32 = ssh_validate_message(stream, po, pl, kflags)
      if vrc != SSH_OK { return vrc }

      if mtype == SSH_MSG_KEXINIT && (kflags[0usize] != 0u32) {
        strict_active = true
      }

      if !seen_newkeys {
        if !seen_kexinit {
          if mtype == SSH_MSG_IGNORE || mtype == SSH_MSG_DEBUG || mtype == SSH_MSG_UNIMPLEMENTED || mtype == SSH_MSG_EXT_INFO {
            // CVE-2023-48795 Terrapin prefix truncation injection before KEXINIT!
            return ERR_TERRAPIN_PREFIX
          }
          if mtype != SSH_MSG_KEXINIT {
            return ERR_TERRAPIN_ORDER
          }
          if pkt_idx != 0u64 {
            return ERR_TERRAPIN_PREFIX
          }
          seen_kexinit = true
        } else {
          if strict_active {
            if mtype == SSH_MSG_IGNORE || mtype == SSH_MSG_DEBUG || mtype == SSH_MSG_UNIMPLEMENTED || mtype == SSH_MSG_EXT_INFO {
              return ERR_TERRAPIN_MID_KEX
            }
          }
          if mtype == SSH_MSG_KEX_ECDH_INIT || mtype == SSH_MSG_KEX_ECDH_REPLY {
            seen_ecdh = true
          } else if mtype == SSH_MSG_NEWKEYS {
            if !seen_ecdh { return ERR_TERRAPIN_ORDER }
            seen_newkeys = true
          } else if mtype == SSH_MSG_KEXINIT {
            // Peer KEXINIT in dual-direction transcript is allowed before ECDH
            if seen_ecdh { return ERR_TERRAPIN_ORDER }
          } else if strict_active {
            return ERR_TERRAPIN_ORDER
          }
        }
      }

      h = fnv1a_u8(h, mtype)
      if po + pl <= stream.len() { h = fnv1a_bytes(h, stream, po, pl) }
      pkt_idx = pkt_idx + 1u64
      if mtype == SSH_MSG_NEWKEYS && strict_active {
        seqno = 0u64 // Strict-KEX resets sequence number to 0 upon NEWKEYS
      } else {
        seqno = seqno + 1u64
      }
      cur = cur + cons[0usize]
    }

    if pkt_idx == 0u64 { return ERR_EOF }
    if require_strict && !strict_active { return ERR_TERRAPIN_ORDER }
    if require_strict && !seen_newkeys { return ERR_TRUNCATED }

    stats[0usize] = pkt_idx
    stats[1usize] = if strict_active { 1u64 } else { 0u64 }
    stats[2usize] = seqno
    dig_out[0usize] = h
    SSH_OK
  }
}

// ============================================================================
// 10. RFC 8731 curve25519-sha256 Exchange Hash H & RFC 4253 s7.2 Key Derivation
// ============================================================================

// Compute H = SHA-256(string V_C || string V_S || string I_C || string I_S || string K_S || string Q_C || string Q_S || mpint K)
fn ssh_kex_exchange_hash(
  v_c: &[u8], v_c_len: usize,
  v_s: &[u8], v_s_len: usize,
  i_c: &[u8], i_c_len: usize,
  i_s: &[u8], i_s_len: usize,
  k_s: &[u8], k_s_len: usize,
  q_c: &[u8], q_s: &[u8],
  shared_k: &[u8],
  scratch: &mut [u8],
  k_sha: &[u32], w_sha: &mut [u32], st_sha: &mut [u32], blk_sha: &mut [u8],
  h_out32: &mut [u8]
) -> i32
  requires shared_k.len() >= 32usize && k_sha.len() >= 64usize && w_sha.len() >= 64usize && st_sha.len() >= 8usize && blk_sha.len() >= 64usize && h_out32.len() >= 32usize
{
  region hr {
    let mut pos = alloc<usize>(1usize) in hr
    pos[0usize] = 0usize
    let mut rc: i32 = ssh_write_string_bytes(scratch, pos, v_c, 0usize, v_c_len); if rc != SSH_OK { return rc }
    rc = ssh_write_string_bytes(scratch, pos, v_s, 0usize, v_s_len); if rc != SSH_OK { return rc }
    rc = ssh_write_string_bytes(scratch, pos, i_c, 0usize, i_c_len); if rc != SSH_OK { return rc }
    rc = ssh_write_string_bytes(scratch, pos, i_s, 0usize, i_s_len); if rc != SSH_OK { return rc }
    rc = ssh_write_string_bytes(scratch, pos, k_s, 0usize, k_s_len); if rc != SSH_OK { return rc }
    rc = ssh_write_string_bytes(scratch, pos, q_c, 0usize, 32usize); if rc != SSH_OK { return rc }
    rc = ssh_write_string_bytes(scratch, pos, q_s, 0usize, 32usize); if rc != SSH_OK { return rc }
    rc = ssh_write_mpint_unsigned(scratch, pos, shared_k, 0usize, 32usize); if rc != SSH_OK { return rc }
    let plen_h: usize = pos[0usize]
    if 0usize + plen_h <= scratch.len() {
      sha256_with_scratch(k_sha, w_sha, st_sha, blk_sha, scratch, 0usize, plen_h, h_out32, 0usize)
    } else {
      return ERR_CAPACITY
    }
    SSH_OK
  }
}

// RFC 4253 Section 7.2 key derivation (64 bytes = K1 || K2 for chacha20-poly1305@openssh.com):
// K1 = SHA-256(mpint K || H || letter || session_id)
// K2 = SHA-256(mpint K || H || K1)
fn ssh_derive_key64(
  shared_k: &[u8],
  h32: &[u8],
  letter: u8,
  session_id32: &[u8],
  scratch: &mut [u8],
  k_sha: &[u32], w_sha: &mut [u32], st_sha: &mut [u32], blk_sha: &mut [u8],
  key_out64: &mut [u8]
) -> i32
  requires shared_k.len() >= 32usize && k_sha.len() >= 64usize && w_sha.len() >= 64usize && st_sha.len() >= 8usize && blk_sha.len() >= 64usize && key_out64.len() >= 64usize
{
  region kr {
    let mut pos = alloc<usize>(1usize) in kr
    pos[0usize] = 0usize
    let rc: i32 = ssh_write_mpint_unsigned(scratch, pos, shared_k, 0usize, 32usize)
    if rc != SSH_OK { return rc }
    let kh_base: usize = pos[0usize]
    if kh_base + 32usize + 1usize + 32usize > scratch.len() { return ERR_CAPACITY }
    copy_bytes(scratch, kh_base, h32, 0usize, 32usize)
    scratch[kh_base + 32usize] = letter
    copy_bytes(scratch, kh_base + 33usize, session_id32, 0usize, 32usize)
    if 0usize + (kh_base + 65usize) <= scratch.len() {
      sha256_with_scratch(k_sha, w_sha, st_sha, blk_sha, scratch, 0usize, kh_base + 65usize, key_out64, 0usize)
    } else {
      return ERR_CAPACITY
    }

    // K2 = SHA-256(mpint K || H || K1)
    copy_bytes(scratch, kh_base + 32usize, key_out64, 0usize, 32usize)
    if 0usize + (kh_base + 64usize) <= scratch.len() {
      sha256_with_scratch(k_sha, w_sha, st_sha, blk_sha, scratch, 0usize, kh_base + 64usize, key_out64, 32usize)
    } else {
      return ERR_CAPACITY
    }
    SSH_OK
  }
}

// ============================================================================
// 11. OpenSSH Public (.pub) & Private (openssh-key-v1) Ed25519 Key Parser
//     & Exact SHA256:<base64-no-pad> Fingerprint (matching ssh-keygen -lf)
// ============================================================================

fn parse_ed25519_wire_blob(blob: &[u8], boff: usize, blen: usize, pk_out32: &mut [u8]) -> i32 {
  let end: usize = boff + blen
  if end > blob.len() || blen == 0usize { return ERR_BAD_KEY_FORMAT }
  region br {
    let mut pos = alloc<usize>(1usize) in br
    let mut sp = alloc<usize>(2usize) in br
    pos[0usize] = boff
    let mut rc: i32 = ssh_read_string_span(blob, pos, end, sp)
    if rc != SSH_OK { return ERR_BAD_KEY_FORMAT }
    if !slice_eq_str(blob, sp[0usize], sp[1usize], "ssh-ed25519") {
      return ERR_BAD_KEY_FORMAT
    }
    rc = ssh_read_string_span(blob, pos, end, sp)
    if rc != SSH_OK { return ERR_BAD_KEY_FORMAT }
    if sp[1usize] != 32usize { return ERR_BAD_KEY_FORMAT }
    if pos[0usize] != end { return ERR_TRAILING_BYTES }
    copy_bytes(pk_out32, 0usize, blob, sp[0usize], 32usize)
    SSH_OK
  }
}

// Format exact OpenSSH fingerprint: "SHA256:<43-char-base64-no-pad>" (50 bytes)
// Pure (no str_byte) so safe inside `par for`.
fn format_sha256_fp_with_scratch(k_sha: &[u32], w_sha: &mut [u32], st_sha: &mut [u32], blk_sha: &mut [u8], blob: &[u8], boff: usize, blen: usize, fp_out: &mut [u8], digest32: &mut [u8]) -> usize
  requires k_sha.len() >= 64usize && w_sha.len() >= 64usize && st_sha.len() >= 8usize && blk_sha.len() >= 64usize && boff + blen <= blob.len() && fp_out.len() >= 50usize && digest32.len() >= 32usize
{
  sha256_with_scratch(k_sha, w_sha, st_sha, blk_sha, blob, boff, blen, digest32, 0usize)
  fp_out[0usize] = 83u8  // 'S'
  fp_out[1usize] = 72u8  // 'H'
  fp_out[2usize] = 65u8  // 'A'
  fp_out[3usize] = 50u8  // '2'
  fp_out[4usize] = 53u8  // '5'
  fp_out[5usize] = 54u8  // '6'
  fp_out[6usize] = 58u8  // ':'
  let b64n: usize = b64_encode(digest32, 0usize, 32usize, fp_out, 7usize, false)
  7usize + b64n
}

fn format_sha256_fp(blob: &[u8], boff: usize, blen: usize, fp_out: &mut [u8]) -> usize
  requires boff + blen <= blob.len() && fp_out.len() >= 50usize
{
  region fr {
    let mut k = alloc<u32>(64usize) in fr
    let mut w = alloc<u32>(64usize) in fr
    let mut st = alloc<u32>(8usize) in fr
    let mut blk = alloc<u8>(64usize) in fr
    let mut dig = alloc<u8>(32usize) in fr
    init_sha256_k(k)
    format_sha256_fp_with_scratch(k, w, st, blk, blob, boff, blen, fp_out, dig)
  }
}

// Parse OpenSSH public key line: "ssh-ed25519 <base64>[ <comment>]"
// Writes 32B pk, 50B fp_out ("SHA256:..."), comment bytes into comment_out, comment_len[0].
fn parse_openssh_pubkey_line(line: &[u8], loff: usize, llen: usize, pk_out32: &mut [u8], fp_out: &mut [u8], fp_len: &mut [usize], comment_out: &mut [u8], comment_len: &mut [usize]) -> i32
  requires loff + llen <= line.len() && fp_out.len() >= 50usize && fp_len.len() >= 1usize && comment_len.len() >= 1usize
{
  fp_len[0usize] = 0usize
  comment_len[0usize] = 0usize
  let mut s: usize = loff
  let mut e: usize = loff + llen
  while e > s {
    let ch: u8 = line[e - 1usize]
    if ch == 10u8 || ch == 13u8 || ch == 32u8 || ch == 9u8 {
      e = e - 1usize
    } else {
      break
    }
  }
  while s < e {
    let ch: u8 = line[s]
    if ch == 32u8 || ch == 9u8 { s = s + 1usize } else { break }
  }
  if s >= e { return ERR_BAD_KEY_FORMAT }

  // Field 1: keytype
  let t_start: usize = s
  while s < e {
    let ch: u8 = line[s]
    if ch != 32u8 && ch != 9u8 { s = s + 1usize } else { break }
  }
  let t_len: usize = s - t_start
  if !slice_eq_str(line, t_start, t_len, "ssh-ed25519") { return ERR_BAD_KEY_FORMAT }

  while s < e {
    let ch: u8 = line[s]
    if ch == 32u8 || ch == 9u8 { s = s + 1usize } else { break }
  }
  if s >= e { return ERR_BAD_KEY_FORMAT }

  // Field 2: base64 wire blob
  let b_start: usize = s
  while s < e {
    let ch: u8 = line[s]
    if ch != 32u8 && ch != 9u8 { s = s + 1usize } else { break }
  }
  let b_len: usize = s - b_start
  if b_len == 0usize { return ERR_BAD_BASE64 }

  while s < e {
    let ch: u8 = line[s]
    if ch == 32u8 || ch == 9u8 { s = s + 1usize } else { break }
  }
  let c_start: usize = s
  let c_len: usize = e - c_start

  region kr {
    let mut blob = alloc<u8>(512usize) in kr
    let mut blen = alloc<usize>(1usize) in kr
    if b_start + b_len > line.len() { return ERR_BAD_BASE64 }
    let rc: i32 = b64_decode_strict(line, b_start, b_len, blob, 0usize, 512usize, false, blen)
    if rc != SSH_OK { return rc }
    let prc: i32 = parse_ed25519_wire_blob(blob, 0usize, blen[0usize], pk_out32)
    if prc != SSH_OK { return prc }
    let bln: usize = blen[0usize]
    fp_len[0usize] = if 0usize + bln <= blob.len() { format_sha256_fp(blob, 0usize, bln, fp_out) } else { return ERR_CAPACITY }
    let cl: usize = if c_len < comment_out.len() { c_len } else { comment_out.len() }
    copy_bytes(comment_out, 0usize, line, c_start, cl)
    comment_len[0usize] = cl
    SSH_OK
  }
}

// Parse unencrypted OpenSSH private key PEM ("-----BEGIN OPENSSH PRIVATE KEY-----"):
// Checks magic "openssh-key-v1\0", ciphername=="none", kdfname=="none", kdfoptions=="",
// nkeys==1, pubkey blob, privkey section checkint1==checkint2, pubkey match, sk[32..64]==pk,
// comment, and strict 1,2,3,... padding.
fn parse_openssh_privkey_pem(pem: &[u8], plen: usize, pk_out32: &mut [u8], sk_out64: &mut [u8], fp_out: &mut [u8], fp_len: &mut [usize], comment_out: &mut [u8], comment_len: &mut [usize]) -> i32
  requires plen <= pem.len() && fp_out.len() >= 50usize && fp_len.len() >= 1usize && comment_len.len() >= 1usize
{
  fp_len[0usize] = 0usize
  comment_len[0usize] = 0usize
  let hdr: str = "-----BEGIN OPENSSH PRIVATE KEY-----"
  let ftr: str = "-----END OPENSSH PRIVATE KEY-----"
  let hlen: usize = hdr.len()
  let flen: usize = ftr.len()
  if plen < hlen + flen { return ERR_BAD_KEY_FORMAT }

  // Find header at start of file (allow leading whitespace/newlines only? No, must start with header)
  if !slice_eq_str(pem, 0usize, hlen, hdr) { return ERR_BAD_KEY_FORMAT }
  let mut body_s: usize = hlen
  if body_s < plen && pem[body_s] == 13u8 { body_s = body_s + 1usize }
  if body_s >= plen || pem[body_s] != 10u8 { return ERR_BAD_KEY_FORMAT }
  body_s = body_s + 1usize

  // Find footer
  let mut body_e: usize = 0usize
  let mut found_ftr: bool = false
  let mut i: usize = body_s
  while i + flen <= plen {
    if slice_eq_str(pem, i, flen, ftr) {
      if i == body_s || pem[i - 1usize] == 10u8 {
        body_e = i
        found_ftr = true
        break
      }
    }
    i = i + 1usize
  }
  if !found_ftr { return ERR_BAD_KEY_FORMAT }
  // Reject trailing non-whitespace after footer
  let mut after: usize = body_e + flen
  while after < plen {
    let ch: u8 = pem[after]
    if ch != 10u8 && ch != 13u8 { return ERR_TRAILING_BYTES }
    after = after + 1usize
  }

  region pr {
    let mut raw = alloc<u8>(4096usize) in pr
    let mut rlen = alloc<usize>(1usize) in pr
    if body_e < body_s || body_e > pem.len() { return ERR_BAD_KEY_FORMAT }
    let body_len: usize = body_e - body_s
    if body_s + body_len > pem.len() { return ERR_BAD_KEY_FORMAT }
    let brc: i32 = b64_decode_strict(pem, body_s, body_len, raw, 0usize, 4096usize, true, rlen)
    if brc != SSH_OK { return brc }
    let end: usize = rlen[0usize]

    // 1. Magic "openssh-key-v1\0" (15 bytes)
    if end < 15usize { return ERR_BAD_KEY_MAGIC }
    if !slice_eq_str(raw, 0usize, 14usize, "openssh-key-v1") || raw[14usize] != 0u8 {
      return ERR_BAD_KEY_MAGIC
    }

    let mut pos = alloc<usize>(1usize) in pr
    let mut sp = alloc<usize>(2usize) in pr
    let mut u32v = alloc<u32>(1usize) in pr
    pos[0usize] = 15usize

    // 2. ciphername, kdfname, kdfoptions
    let mut rc: i32 = ssh_read_string_span(raw, pos, end, sp); if rc != SSH_OK { return rc }
    if !slice_eq_str(raw, sp[0usize], sp[1usize], "none") { return ERR_UNSUPPORTED_CIPHER }
    rc = ssh_read_string_span(raw, pos, end, sp); if rc != SSH_OK { return rc }
    if !slice_eq_str(raw, sp[0usize], sp[1usize], "none") { return ERR_UNSUPPORTED_CIPHER }
    rc = ssh_read_string_span(raw, pos, end, sp); if rc != SSH_OK { return rc }
    if sp[1usize] != 0usize { return ERR_BAD_KEY_FORMAT }

    // 3. nkeys (must be 1)
    rc = ssh_read_u32(raw, pos, end, u32v); if rc != SSH_OK { return rc }
    if u32v[0usize] != 1u32 { return ERR_BAD_KEY_FORMAT }

    // 4. pubkey blob
    rc = ssh_read_string_span(raw, pos, end, sp); if rc != SSH_OK { return rc }
    let pub_s: usize = sp[0usize]
    let pub_l: usize = sp[1usize]
    rc = parse_ed25519_wire_blob(raw, pub_s, pub_l, pk_out32)
    if rc != SSH_OK { return rc }

    // 5. private section
    rc = ssh_read_string_span(raw, pos, end, sp); if rc != SSH_OK { return rc }
    if pos[0usize] != end { return ERR_TRAILING_BYTES }
    let psec_s: usize = sp[0usize]
    let psec_l: usize = sp[1usize]
    if psec_l < 16usize || (psec_l & 7usize) != 0usize { return ERR_BAD_KEY_PADDING }
    let psec_e: usize = psec_s + psec_l

    let mut ppos = alloc<usize>(1usize) in pr
    ppos[0usize] = psec_s
    let mut c1 = alloc<u32>(1usize) in pr
    let mut c2 = alloc<u32>(1usize) in pr
    rc = ssh_read_u32(raw, ppos, psec_e, c1); if rc != SSH_OK { return rc }
    rc = ssh_read_u32(raw, ppos, psec_e, c2); if rc != SSH_OK { return rc }
    if c1[0usize] != c2[0usize] { return ERR_CHECKINT_MISMATCH }

    // keytype in private section
    rc = ssh_read_string_span(raw, ppos, psec_e, sp); if rc != SSH_OK { return rc }
    if !slice_eq_str(raw, sp[0usize], sp[1usize], "ssh-ed25519") { return ERR_KEY_MISMATCH }

    // pk in private section must match outer pubkey
    rc = ssh_read_string_span(raw, ppos, psec_e, sp); if rc != SSH_OK { return rc }
    if sp[1usize] != 32usize || !ct_eq_bytes(raw, sp[0usize], pk_out32, 0usize, 32usize) {
      return ERR_KEY_MISMATCH
    }

    // sk (64 bytes = 32B seed || 32B pk); verify trailing 32B matches pk!
    rc = ssh_read_string_span(raw, ppos, psec_e, sp); if rc != SSH_OK { return rc }
    if sp[1usize] != 64usize { return ERR_BAD_KEY_FORMAT }
    if !ct_eq_bytes(raw, sp[0usize] + 32usize, pk_out32, 0usize, 32usize) {
      return ERR_KEY_MISMATCH
    }
    copy_bytes(sk_out64, 0usize, raw, sp[0usize], 64usize)

    // comment
    rc = ssh_read_string_span(raw, ppos, psec_e, sp); if rc != SSH_OK { return rc }
    let cl: usize = if sp[1usize] < comment_out.len() { sp[1usize] } else { comment_out.len() }
    copy_bytes(comment_out, 0usize, raw, sp[0usize], cl)
    comment_len[0usize] = cl

    // Strict deterministic padding: 1, 2, 3, ..., pad_len
    let pad_rem: usize = psec_e - ppos[0usize]
    if pad_rem >= 8usize { return ERR_BAD_KEY_PADDING }
    for pi in 0usize..pad_rem {
      if raw[ppos[0usize] + pi] != ((pi + 1usize) as u8) {
        return ERR_BAD_KEY_PADDING
      }
    }

    fp_len[0usize] = if pub_s + pub_l <= raw.len() { format_sha256_fp(raw, pub_s, pub_l, fp_out) } else { return ERR_CAPACITY }
    SSH_OK
  }
}

// ============================================================================
// 12. OpenSSH known_hosts HMAC-SHA1 (|1|salt|hash) & Plain Hostname Verifier
// ============================================================================

// Match a single host pattern field against hostname.
// Supports OpenSSH hashed format: |1|<b64(20B salt)>|<b64(20B HMAC-SHA1)>
// and comma-separated plaintext hostnames.
// Returns 1 on match, 0 on non-match, <0 on malformed entry (fail-closed!).
fn known_hosts_match_pattern(pat: &[u8], poff: usize, plen: usize, host: &[u8], hoff: usize, hlen: usize, w1: &mut [u32], st1: &mut [u32], blk1: &mut [u8], pad1: &mut [u8], inner1: &mut [u8], dec_salt: &mut [u8], dec_hash: &mut [u8], calc_hash: &mut [u8]) -> i32
  requires poff + plen <= pat.len() && w1.len() >= 80usize && st1.len() >= 5usize && blk1.len() >= 64usize && pad1.len() >= 64usize && dec_salt.len() >= 32usize && dec_hash.len() >= 32usize && hoff + hlen <= host.len() && calc_hash.len() >= 20usize
{
  if plen == 0usize { return ERR_KNOWN_HOSTS_BAD }
  if pat[poff] == 124u8 { // '|'
    // Must be "|1|<b64-salt>|<b64-hash>"
    if plen < 5usize || pat[poff + 1usize] != 49u8 || pat[poff + 2usize] != 124u8 {
      return ERR_KNOWN_HOSTS_BAD
    }
    let salt_s: usize = poff + 3usize
    let mut sep: usize = 0usize
    let mut found_sep: bool = false
    for i in salt_s..(poff + plen) {
      if pat[i] == 124u8 {
        if found_sep { return ERR_KNOWN_HOSTS_BAD }
        sep = i
        found_sep = true
      }
    }
    if !found_sep { return ERR_KNOWN_HOSTS_BAD }
    let salt_b64_len: usize = sep - salt_s
    let hash_s: usize = sep + 1usize
    let hash_b64_len: usize = (poff + plen) - hash_s
    if salt_b64_len == 0usize || hash_b64_len == 0usize { return ERR_KNOWN_HOSTS_BAD }

    region khr {
      let mut slen = alloc<usize>(1usize) in khr
      let mut dlen = alloc<usize>(1usize) in khr
      if salt_s + salt_b64_len > pat.len() || hash_s + hash_b64_len > pat.len() { return ERR_KNOWN_HOSTS_BAD }
      let rc1: i32 = b64_decode_strict(pat, salt_s, salt_b64_len, dec_salt, 0usize, 32usize, false, slen)
      if rc1 != SSH_OK || slen[0usize] != 20usize { return ERR_KNOWN_HOSTS_BAD }
      let rc2: i32 = b64_decode_strict(pat, hash_s, hash_b64_len, dec_hash, 0usize, 32usize, false, dlen)
      if rc2 != SSH_OK || dlen[0usize] != 20usize { return ERR_KNOWN_HOSTS_BAD }
      hmac_sha1_with_scratch(w1, st1, blk1, pad1, inner1, dec_salt, 0usize, 20usize, host, hoff, hlen, calc_hash, 0usize)
      if ct_eq_bytes(calc_hash, 0usize, dec_hash, 0usize, 20usize) {
        return 1i32
      }
      return 0i32
    }
  }

  // Plaintext comma-separated host patterns
  let end: usize = poff + plen
  let mut item_s: usize = poff
  let mut i: usize = poff
  while i <= end {
    if i == end || pat[i] == 44u8 {
      let ilen: usize = i - item_s
      if ilen == 0usize { return ERR_KNOWN_HOSTS_BAD }
      if ilen == hlen && ct_eq_bytes(pat, item_s, host, hoff, hlen) {
        return 1i32
      }
      item_s = i + 1usize
    }
    i = i + 1usize
  }
  0i32
}

// Verify hostname against an entire known_hosts buffer.
// Validates every non-comment line strictly (fail-closed on malformed lines!).
// If matched, outputs matched line number in match_line[0], key fingerprint in fp_out/fp_len.
fn known_hosts_lookup(kh: &[u8], kh_len: usize, host: &[u8], hoff: usize, hlen: usize, match_line: &mut [usize], fp_out: &mut [u8], fp_len: &mut [usize]) -> i32
  requires kh_len <= kh.len() && match_line.len() >= 1usize && fp_out.len() >= 50usize && fp_len.len() >= 1usize
{
  match_line[0usize] = 0usize
  fp_len[0usize] = 0usize
  if hlen == 0usize { return ERR_KNOWN_HOSTS_BAD }

  region lr {
    let mut w1 = alloc<u32>(80usize) in lr
    let mut st1 = alloc<u32>(5usize) in lr
    let mut blk1 = alloc<u8>(64usize) in lr
    let mut pad1 = alloc<u8>(64usize) in lr
    let mut inner1 = alloc<u8>(20usize) in lr
    let mut dec_salt = alloc<u8>(32usize) in lr
    let mut dec_hash = alloc<u8>(32usize) in lr
    let mut calc_hash = alloc<u8>(20usize) in lr
    let mut pk = alloc<u8>(32usize) in lr
    let mut comm = alloc<u8>(128usize) in lr
    let mut clen = alloc<usize>(1usize) in lr
    let mut tmp_fp = alloc<u8>(64usize) in lr
    let mut tmp_fplen = alloc<usize>(1usize) in lr

    let mut line_no: usize = 0usize
    let mut pos: usize = 0usize
    let mut matched: bool = false

    while pos < kh_len {
      let ls: usize = pos
      while pos < kh_len {
        if kh[pos] != 10u8 { pos = pos + 1usize } else { break }
      }
      let mut le: usize = pos
      if pos < kh_len {
        if kh[pos] == 10u8 { pos = pos + 1usize }
      }
      line_no = line_no + 1usize
      if le > ls {
        if kh[le - 1usize] == 13u8 { le = le - 1usize }
      }

      let mut s: usize = ls
      while s < le {
        let ch: u8 = kh[s]
        if ch == 32u8 || ch == 9u8 { s = s + 1usize } else { break }
      }
      if s >= le { continue }
      if kh[s] == 35u8 { continue } // empty or '#' comment

      // Pattern field
      let p_s: usize = s
      while s < le {
        let ch: u8 = kh[s]
        if ch != 32u8 && ch != 9u8 { s = s + 1usize } else { break }
      }
      let p_len: usize = s - p_s
      while s < le {
        let ch: u8 = kh[s]
        if ch == 32u8 || ch == 9u8 { s = s + 1usize } else { break }
      }
      if s >= le { return ERR_KNOWN_HOSTS_BAD }

      if p_s + p_len > kh.len() || s > le || le > kh.len() { return ERR_KNOWN_HOSTS_BAD }
      let mrc: i32 = if hoff + hlen <= host.len() { known_hosts_match_pattern(kh, p_s, p_len, host, hoff, hlen, w1, st1, blk1, pad1, inner1, dec_salt, dec_hash, calc_hash) } else { return ERR_CAPACITY }
      if mrc < 0i32 { return mrc }

      // Validate the public key field on every line so malformed lines cannot pass silently
      let rem_k: usize = le - s
      if s + rem_k > kh.len() { return ERR_KNOWN_HOSTS_BAD }
      let krc: i32 = parse_openssh_pubkey_line(kh, s, rem_k, pk, tmp_fp, tmp_fplen, comm, clen)
      if krc != SSH_OK { return ERR_KNOWN_HOSTS_BAD }

      if mrc == 1i32 && !matched {
        matched = true
        match_line[0usize] = line_no
        copy_bytes(fp_out, 0usize, tmp_fp, 0usize, tmp_fplen[0usize])
        fp_len[0usize] = tmp_fplen[0usize]
      }
    }

    if !matched { return ERR_KNOWN_HOSTS_MISS }
    SSH_OK
  }
}

// ============================================================================
// 13. Deterministic SSH-2 Benchmark Shard (1c == 15c Exact Parity)
// ============================================================================

// Runs 1 deterministic SSH-2 session shard:
//   - Curve25519 KEX (X25519 basepoint + shared secret + SHA-256 exchange hash H + 64B key derivation)
//   - OpenSSH ssh-ed25519 key blob SHA-256 fingerprint & known_hosts HMAC-SHA1 batch (every 16 packets)
//   - packets_per_shard rounds of: RFC 4254 CHANNEL_DATA build -> chacha20-poly1305@openssh.com seal ->
//     chacha20-poly1305@openssh.com open (verify-before-decrypt) -> FNV-1a digest fold
fn run_bench_shard(shard_id: usize, pkts_per_shard: usize) -> u64 {
  region sr {
    let mut k_sha = alloc<u32>(64usize) in sr
    let mut w_sha = alloc<u32>(64usize) in sr
    let mut st_sha = alloc<u32>(8usize) in sr
    let mut blk_sha = alloc<u8>(64usize) in sr
    let mut w1 = alloc<u32>(80usize) in sr
    let mut st1 = alloc<u32>(5usize) in sr
    let mut blk1 = alloc<u8>(64usize) in sr
    let mut pad1 = alloc<u8>(64usize) in sr
    let mut inner1 = alloc<u8>(20usize) in sr
    init_sha256_k(k_sha)

    let mut priv_c = alloc<u8>(32usize) in sr
    let mut priv_s = alloc<u8>(32usize) in sr
    let mut pub_c = alloc<u8>(32usize) in sr
    let mut pub_s = alloc<u8>(32usize) in sr
    let mut ic_buf = alloc<u8>(32usize) in sr
    let mut is_buf = alloc<u8>(32usize) in sr
    let mut shared_c = alloc<u8>(32usize) in sr
    let mut shared_s = alloc<u8>(32usize) in sr

    for i in 0usize..32usize {
      priv_c[i] = ((shard_id * 37usize + i * 13usize + 7usize) & 255usize) as u8
      priv_s[i] = ((shard_id * 53usize + i * 29usize + 19usize) & 255usize) as u8
    }
    x25519_basepoint(pub_c, 0usize, priv_c, 0usize)
    x25519_basepoint(pub_s, 0usize, priv_s, 0usize)
    x25519_scalarmult(shared_c, 0usize, priv_c, 0usize, pub_s, 0usize)
    x25519_scalarmult(shared_s, 0usize, priv_s, 0usize, pub_c, 0usize)
    if is_all_zero_32(shared_c, 0usize) || !ct_eq_bytes(shared_c, 0usize, shared_s, 0usize, 32usize) {
      return 0u64
    }
    copy_bytes(ic_buf, 0usize, pub_c, 0usize, 32usize)
    copy_bytes(is_buf, 0usize, pub_s, 0usize, 32usize)

    // Build ssh-ed25519 host key wire blob (51 bytes: u32(11) "ssh-ed25519" u32(32) pk)
    let mut host_blob = alloc<u8>(64usize) in sr
    write_u32_be(host_blob, 0usize, 11u32)
    host_blob[4usize] = 115u8; host_blob[5usize] = 115u8; host_blob[6usize] = 104u8; host_blob[7usize] = 45u8
    host_blob[8usize] = 101u8; host_blob[9usize] = 100u8; host_blob[10usize] = 50u8; host_blob[11usize] = 53u8
    host_blob[12usize] = 53u8; host_blob[13usize] = 49u8; host_blob[14usize] = 57u8
    write_u32_be(host_blob, 15usize, 32u32)
    copy_bytes(host_blob, 19usize, pub_s, 0usize, 32usize)
    let hb_len: usize = 51usize

    // V_C = "SSH-2.0-phase_ssh_1.0" (21 bytes), V_S = "SSH-2.0-OpenSSH_9.9" (19 bytes)
    let mut v_c = alloc<u8>(32usize) in sr
    let mut v_s = alloc<u8>(32usize) in sr
    v_c[0usize]=83u8; v_c[1usize]=83u8; v_c[2usize]=72u8; v_c[3usize]=45u8; v_c[4usize]=50u8; v_c[5usize]=46u8; v_c[6usize]=48u8; v_c[7usize]=45u8
    v_c[8usize]=112u8; v_c[9usize]=104u8; v_c[10usize]=97u8; v_c[11usize]=115u8; v_c[12usize]=101u8; v_c[13usize]=95u8; v_c[14usize]=115u8; v_c[15usize]=115u8
    v_c[16usize]=104u8; v_c[17usize]=95u8; v_c[18usize]=49u8; v_c[19usize]=46u8; v_c[20usize]=48u8
    let vc_len: usize = 21usize

    v_s[0usize]=83u8; v_s[1usize]=83u8; v_s[2usize]=72u8; v_s[3usize]=45u8; v_s[4usize]=50u8; v_s[5usize]=46u8; v_s[6usize]=48u8; v_s[7usize]=45u8
    v_s[8usize]=79u8; v_s[9usize]=112u8; v_s[10usize]=101u8; v_s[11usize]=110u8; v_s[12usize]=83u8; v_s[13usize]=83u8; v_s[14usize]=72u8; v_s[15usize]=95u8
    v_s[16usize]=57u8; v_s[17usize]=46u8; v_s[18usize]=57u8
    let vs_len: usize = 19usize

    let mut kex_scratch = alloc<u8>(512usize) in sr
    let mut ex_h = alloc<u8>(32usize) in sr
    let mut sess_id = alloc<u8>(32usize) in sr
    let mut key64 = alloc<u8>(64usize) in sr
    let _hrc: i32 = ssh_kex_exchange_hash(v_c, vc_len, v_s, vs_len, ic_buf, 32usize, is_buf, 32usize, host_blob, hb_len, pub_c, pub_s, shared_c, kex_scratch, k_sha, w_sha, st_sha, blk_sha, ex_h)
    copy_bytes(sess_id, 0usize, ex_h, 0usize, 32usize)
    let _krc: i32 = ssh_derive_key64(shared_c, ex_h, 67u8, sess_id, kex_scratch, k_sha, w_sha, st_sha, blk_sha, key64)

    let mut payload = alloc<u8>(256usize) in sr
    let mut wire = alloc<u8>(320usize) in sr
    let mut plain = alloc<u8>(320usize) in sr
    let mut ks = alloc<u8>(64usize) in sr
    let mut tail = alloc<u8>(16usize) in sr
    let mut tag_tmp = alloc<u8>(16usize) in sr
    let mut tag_calc = alloc<u8>(16usize) in sr
    let mut out_tot = alloc<usize>(1usize) in sr
    let mut out_pl = alloc<usize>(1usize) in sr
    let mut out_cons = alloc<usize>(1usize) in sr

    let mut fp_buf = alloc<u8>(64usize) in sr
    let mut fp_dig = alloc<u8>(32usize) in sr
    let mut salt20 = alloc<u8>(20usize) in sr
    let mut host_name = alloc<u8>(32usize) in sr
    let mut hmac20 = alloc<u8>(20usize) in sr
    // "edge01.phase-ssh.internal" (25 bytes)
    host_name[0usize]=101u8; host_name[1usize]=100u8; host_name[2usize]=103u8; host_name[3usize]=101u8; host_name[4usize]=48u8
    host_name[5usize]=49u8; host_name[6usize]=46u8; host_name[7usize]=112u8; host_name[8usize]=104u8; host_name[9usize]=97u8
    host_name[10usize]=115u8; host_name[11usize]=101u8; host_name[12usize]=45u8; host_name[13usize]=115u8; host_name[14usize]=115u8
    host_name[15usize]=104u8; host_name[16usize]=46u8; host_name[17usize]=105u8; host_name[18usize]=110u8; host_name[19usize]=116u8
    host_name[20usize]=101u8; host_name[21usize]=114u8; host_name[22usize]=110u8; host_name[23usize]=97u8; host_name[24usize]=108u8
    let hname_len: usize = 25usize
    for i in 0usize..20usize { salt20[i] = ex_h[i] }

    // Pre-populate SSH_MSG_CHANNEL_DATA payload (1 + 4 + 4 + 128 = 137 bytes)
    payload[0usize] = SSH_MSG_CHANNEL_DATA
    write_u32_be(payload, 1usize, shard_id as u32)
    write_u32_be(payload, 5usize, 128u32)
    for i in 0usize..128usize {
      payload[9usize + i] = ((shard_id * 11usize + i * 7usize) & 255usize) as u8
    }

    let mut otk_w = alloc<u32>(8usize) in sr
    let mut k2_w = alloc<u32>(8usize) in sr
    let mut k1_w = alloc<u32>(8usize) in sr
    for i in 0usize..8usize {
      k2_w[i] = load_le32(key64, i * 4usize)
      k1_w[i] = load_le32(key64, 32usize + i * 4usize)
    }

    let mut digest: u64 = fnv1a_init()
    digest = fnv1a_bytes(digest, ex_h, 0usize, 32usize)

    for p in 0usize..pkts_per_shard {
      let seqno: u64 = p as u64
      // Mutate 4 payload bytes per packet deterministically
      payload[9usize] = (p & 255usize) as u8
      payload[10usize] = ((p >> 8usize) & 255usize) as u8
      payload[11usize] = ((p >> 16usize) & 255usize) as u8
      payload[12usize] = ((shard_id ^ p) & 255usize) as u8

      let src: i32 = ssh_chachapoly_seal_k(k2_w, k1_w, seqno, payload, 0usize, 137usize, wire, 0usize, 320usize, ks, tail, tag_tmp, otk_w, out_tot)
      if src != SSH_OK { return 0u64 }
      let orc: i32 = ssh_chachapoly_open_k(k2_w, k1_w, seqno, wire, 0usize, out_tot[0usize], plain, 0usize, 320usize, ks, tail, tag_calc, otk_w, out_pl, out_cons)
      if orc != SSH_OK || out_pl[0usize] != 137usize || out_cons[0usize] != out_tot[0usize] { return 0u64 }

      // Fold tag and sample plaintext bytes into digest
      digest = fnv1a_bytes(digest, tag_calc, 0usize, 16usize)
      digest = fnv1a_u8(digest, plain[0usize])
      digest = fnv1a_u8(digest, plain[9usize])
      digest = fnv1a_u8(digest, plain[136usize])

      // Every 16 packets: exercise OpenSSH key SHA-256 fingerprint + known_hosts HMAC-SHA1 batch
      if (p & 15usize) == 0usize {
        host_blob[19usize] = (p & 255usize) as u8
        let fplen: usize = format_sha256_fp_with_scratch(k_sha, w_sha, st_sha, blk_sha, host_blob, 0usize, hb_len, fp_buf, fp_dig)
        salt20[0usize] = (p & 255usize) as u8
        hmac_sha1_with_scratch(w1, st1, blk1, pad1, inner1, salt20, 0usize, 20usize, host_name, 0usize, hname_len, hmac20, 0usize)
        if 0usize + fplen <= fp_buf.len() { digest = fnv1a_bytes(digest, fp_buf, 0usize, fplen) }
        digest = fnv1a_bytes(digest, hmac20, 0usize, 20usize)
      }
    }

    if digest == 0u64 { return 1u64 }
    digest
  }
}

// ============================================================================
// 14. Comprehensive Built-In Self-Test Suite (28 Cases, 3-Way Parity Digest)
// ============================================================================

fn build_sample_kexinit(buf: &mut [u8], pos: &mut [usize], kex_algs: str) -> i32
  requires pos.len() >= 1usize
{
  let p0: usize = pos[0usize]
  if p0 + 17usize > buf.len() { return ERR_CAPACITY }
  buf[p0] = SSH_MSG_KEXINIT
  for i in 0usize..16usize { buf[p0 + 1usize + i] = ((i * 11usize + 3usize) & 255usize) as u8 }
  pos[0usize] = p0 + 17usize
  let mut rc: i32 = ssh_write_string_lit(buf, pos, kex_algs); if rc != SSH_OK { return rc }
  rc = ssh_write_string_lit(buf, pos, "ssh-ed25519"); if rc != SSH_OK { return rc }
  rc = ssh_write_string_lit(buf, pos, "chacha20-poly1305@openssh.com"); if rc != SSH_OK { return rc }
  rc = ssh_write_string_lit(buf, pos, "chacha20-poly1305@openssh.com"); if rc != SSH_OK { return rc }
  rc = ssh_write_string_lit(buf, pos, "hmac-sha2-256"); if rc != SSH_OK { return rc }
  rc = ssh_write_string_lit(buf, pos, "hmac-sha2-256"); if rc != SSH_OK { return rc }
  rc = ssh_write_string_lit(buf, pos, "none"); if rc != SSH_OK { return rc }
  rc = ssh_write_string_lit(buf, pos, "none"); if rc != SSH_OK { return rc }
  rc = ssh_write_string_lit(buf, pos, ""); if rc != SSH_OK { return rc }
  rc = ssh_write_string_lit(buf, pos, ""); if rc != SSH_OK { return rc }
  let p1: usize = pos[0usize]
  if p1 + 5usize > buf.len() { return ERR_CAPACITY }
  buf[p1] = 0u8 // first_kex_packet_follows = false
  write_u32_be(buf, p1 + 1usize, 0u32) // reserved = 0
  pos[0usize] = p1 + 5usize
  SSH_OK
}

fn st_record(idx: usize, name: str, ok: bool, pass_cnt: &mut [usize], fail_cnt: &mut [usize], dig: &mut [u64], color: bool) -> ()
  requires pass_cnt.len() >= 1usize && fail_cnt.len() >= 1usize && dig.len() >= 1usize
{
  if ok {
    pass_cnt[0usize] = pass_cnt[0usize] + 1usize
    dig[0usize] = fnv1a_u64(dig[0usize], ((idx as u64) << 8u64) | 1u64)
  } else {
    fail_cnt[0usize] = fail_cnt[0usize] + 1usize
    dig[0usize] = fnv1a_u64(dig[0usize], ((idx as u64) << 8u64) | 0u64)
  }
  stdout_str("  [")
  if ok {
    stdout_esc(color, "[38;2;34;211;238m"); stdout_str("PASS"); stdout_esc(color, "[0m")
  } else {
    stdout_esc(color, "[38;2;248;113;113m"); stdout_str("FAIL"); stdout_esc(color, "[0m")
  }
  stdout_str("] ")
  if idx < 10usize { stdout_str("0") }
  stdout_u64(idx as u64)
  stdout_str(" ")
  stdout_str(name)
  stdout_str("\n")
}

fn run_selftest(color: bool) -> i32 {
  stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;56;189;248m")
  stdout_str("phase_ssh selftest (28 cases)")
  stdout_esc(color, "[0m"); stdout_str("\n")

  region sr {
    let mut pass_cnt = alloc<usize>(1usize) in sr
    let mut fail_cnt = alloc<usize>(1usize) in sr
    let mut dig = alloc<u64>(1usize) in sr
    pass_cnt[0usize] = 0usize
    fail_cnt[0usize] = 0usize
    dig[0usize] = fnv1a_init()

    let mut pos = alloc<usize>(1usize) in sr
    let mut sp = alloc<usize>(2usize) in sr
    let mut buf = alloc<u8>(4096usize) in sr
    let mut buf2 = alloc<u8>(4096usize) in sr
    let mut tmp = alloc<u8>(512usize) in sr
    let mut ks = alloc<u8>(64usize) in sr
    let mut tail = alloc<u8>(16usize) in sr
    let mut tag_tmp = alloc<u8>(16usize) in sr
    let mut tag_c = alloc<u8>(16usize) in sr
    let mut plain_buf = alloc<u8>(512usize) in sr
    let mut out1 = alloc<usize>(1usize) in sr
    let mut out2 = alloc<usize>(1usize) in sr
    let mut kflags = alloc<u32>(1usize) in sr

    // Case 01: RFC 4251 mpint canonical encode & decode (0, 0x80->0080, 0x9a378f9b2e332a7, -1234)
    let mut ok1: bool = true
    pos[0usize] = 0usize
    tmp[0usize] = 0u8; tmp[1usize] = 0u8
    let _e1: i32 = ssh_write_mpint_unsigned(buf, pos, tmp, 0usize, 2usize) // 0 -> len 0
    tmp[0usize] = 0x80u8
    let _e2: i32 = ssh_write_mpint_unsigned(buf, pos, tmp, 0usize, 1usize) // 0x80 -> len 2: 00 80
    let m1_len: usize = decode_hex_str("09a378f9b2e332a7", tmp)
    let _e3: i32 = if m1_len <= tmp.len() { ssh_write_mpint_unsigned(buf, pos, tmp, 0usize, m1_len) } else { ok1 = false; ERR_CAPACITY } // len 8: 09 a3...
    let _m1_end: usize = pos[0usize]
    // Append negative RFC 4251 example: -1234 = 0xfb2e (len 2, canonical)
    let neg_len: usize = decode_hex_str("00000002fb2e", tmp)
    copy_bytes(buf, pos[0usize], tmp, 0usize, neg_len)
    let m_end: usize = pos[0usize] + neg_len
    pos[0usize] = 0usize
    if ssh_read_mpint_canonical(buf, pos, m_end, sp) != SSH_OK || sp[1usize] != 0usize { ok1 = false }
    if ssh_read_mpint_canonical(buf, pos, m_end, sp) != SSH_OK || sp[1usize] != 2usize || buf[sp[0usize]] != 0u8 || buf[sp[0usize] + 1usize] != 0x80u8 { ok1 = false }
    if ssh_read_mpint_canonical(buf, pos, m_end, sp) != SSH_OK || sp[1usize] != 8usize || buf[sp[0usize]] != 0x09u8 { ok1 = false }
    if ssh_read_mpint_canonical(buf, pos, m_end, sp) != SSH_OK || sp[1usize] != 2usize || buf[sp[0usize]] != 0xfbu8 { ok1 = false }
    if 0usize + m_end <= buf.len() { dig[0usize] = fnv1a_bytes(dig[0usize], buf, 0usize, m_end) }
    st_record(1usize, "rfc4251_mpint_canonical", ok1, pass_cnt, fail_cnt, dig, color)

    // Case 02: RFC 4251 mpint non-canonical rejection (00, 00 7f, ff 80)
    let mut ok2: bool = true
    let n1: usize = decode_hex_str("0000000100", buf); pos[0usize] = 0usize
    if ssh_read_mpint_canonical(buf, pos, n1, sp) != ERR_NON_CANONICAL_MPINT { ok2 = false }
    let n2: usize = decode_hex_str("00000002007f", buf); pos[0usize] = 0usize
    if ssh_read_mpint_canonical(buf, pos, n2, sp) != ERR_NON_CANONICAL_MPINT { ok2 = false }
    let n3: usize = decode_hex_str("00000002ff80", buf); pos[0usize] = 0usize
    if ssh_read_mpint_canonical(buf, pos, n3, sp) != ERR_NON_CANONICAL_MPINT { ok2 = false }
    st_record(2usize, "rfc4251_mpint_reject_noncanonical", ok2, pass_cnt, fail_cnt, dig, color)

    // Case 03: RFC 4253 version banner exchange validation
    let mut ok3: bool = true
    let b_ok_n: usize = copy_str(buf, 0usize, "SSH-2.0-OpenSSH_9.9 phase\r\n")
    if ssh_parse_banner(buf, 0usize, b_ok_n, out1) != SSH_OK || out1[0usize] != b_ok_n { ok3 = false }
    let b_bad1: usize = copy_str(buf, 0usize, "SSH-1.99-Old\r\n")
    if ssh_parse_banner(buf, 0usize, b_bad1, out1) != ERR_BAD_BANNER { ok3 = false }
    let b_bad2: usize = copy_str(buf, 0usize, "SSH-2.0-NoCRLF\n")
    if ssh_parse_banner(buf, 0usize, b_bad2, out1) != ERR_BAD_BANNER { ok3 = false }
    let b_bad3: usize = copy_str(buf, 0usize, "SSH-2.0-HasNul\r\n")
    buf[10usize] = 0u8
    if ssh_parse_banner(buf, 0usize, b_bad3, out1) != ERR_BAD_BANNER { ok3 = false }
    st_record(3usize, "rfc4253_version_banner_validation", ok3, pass_cnt, fail_cnt, dig, color)

    // Case 04: RFC 4253 binary packet round-trip (KEXINIT, KEX_ECDH_INIT, KEX_ECDH_REPLY, NEWKEYS)
    let mut ok4: bool = true
    pos[0usize] = 0usize
    let _k0: i32 = build_sample_kexinit(buf, pos, "curve25519-sha256,kex-strict-c-v00@openssh.com")
    kflags[0usize] = 0u32
    if ssh_encode_clear_packet(buf, 0usize, pos[0usize], 1u64, buf2, 0usize, out1) != SSH_OK { ok4 = false }
    if ssh_decode_clear_packet(buf2, 0usize, out1[0usize], sp, out2) != SSH_OK || out2[0usize] != out1[0usize] { ok4 = false }
    if ssh_validate_message(buf2, sp[0usize], sp[1usize], kflags) != SSH_OK || (kflags[0usize] & 1u32) == 0u32 { ok4 = false }
    let o1: usize = out1[0usize]
    if 0usize + o1 <= buf2.len() { dig[0usize] = fnv1a_bytes(dig[0usize], buf2, 0usize, o1) }
    // KEX_ECDH_INIT
    pos[0usize] = 0usize; buf[0usize] = SSH_MSG_KEX_ECDH_INIT; pos[0usize] = 1usize
    for i in 0usize..32usize { tmp[i] = (i + 1usize) as u8 }
    let _k1: i32 = ssh_write_string_bytes(buf, pos, tmp, 0usize, 32usize)
    if ssh_validate_message(buf, 0usize, pos[0usize], kflags) != SSH_OK { ok4 = false }
    // KEX_ECDH_REPLY
    pos[0usize] = 0usize; buf[0usize] = SSH_MSG_KEX_ECDH_REPLY; pos[0usize] = 1usize
    let _k2: i32 = ssh_write_string_lit(buf, pos, "hostkey_blob")
    let _k3: i32 = ssh_write_string_bytes(buf, pos, tmp, 0usize, 32usize)
    let _k4: i32 = ssh_write_string_lit(buf, pos, "sig_blob")
    if ssh_validate_message(buf, 0usize, pos[0usize], kflags) != SSH_OK { ok4 = false }
    // NEWKEYS
    buf[0usize] = SSH_MSG_NEWKEYS
    if ssh_validate_message(buf, 0usize, 1usize, kflags) != SSH_OK { ok4 = false }
    st_record(4usize, "rfc4253_kex_packets_roundtrip", ok4, pass_cnt, fail_cnt, dig, color)

    // Case 05: RFC 4254/4252 messages (USERAUTH_REQUEST, CHANNEL_OPEN/DATA/EOF/CLOSE, DISCONNECT)
    let mut ok5: bool = true
    pos[0usize] = 0usize; buf[0usize] = SSH_MSG_USERAUTH_REQUEST; pos[0usize] = 1usize
    let _u1: i32 = ssh_write_string_lit(buf, pos, "eva")
    let _u2: i32 = ssh_write_string_lit(buf, pos, "ssh-connection")
    let _u3: i32 = ssh_write_string_lit(buf, pos, "publickey")
    buf[pos[0usize]] = 0u8; pos[0usize] = pos[0usize] + 1usize
    let _u4: i32 = ssh_write_string_lit(buf, pos, "ssh-ed25519")
    let _u5: i32 = ssh_write_string_lit(buf, pos, "pkblob")
    if ssh_validate_message(buf, 0usize, pos[0usize], kflags) != SSH_OK { ok5 = false }

    pos[0usize] = 0usize; buf[0usize] = SSH_MSG_CHANNEL_OPEN; pos[0usize] = 1usize
    let _c1: i32 = ssh_write_string_lit(buf, pos, "session")
    let _c2: i32 = ssh_write_u32(buf, pos, 0u32)
    let _c3: i32 = ssh_write_u32(buf, pos, 2097152u32)
    let _c4: i32 = ssh_write_u32(buf, pos, 32768u32)
    if ssh_validate_message(buf, 0usize, pos[0usize], kflags) != SSH_OK { ok5 = false }

    pos[0usize] = 0usize; buf[0usize] = SSH_MSG_CHANNEL_DATA; pos[0usize] = 1usize
    let _c5: i32 = ssh_write_u32(buf, pos, 0u32)
    let _c6: i32 = ssh_write_string_lit(buf, pos, "hello ssh-2")
    if ssh_validate_message(buf, 0usize, pos[0usize], kflags) != SSH_OK { ok5 = false }

    pos[0usize] = 0usize; buf[0usize] = SSH_MSG_CHANNEL_EOF; pos[0usize] = 1usize
    let _c7: i32 = ssh_write_u32(buf, pos, 0u32)
    if ssh_validate_message(buf, 0usize, pos[0usize], kflags) != SSH_OK { ok5 = false }

    pos[0usize] = 0usize; buf[0usize] = SSH_MSG_CHANNEL_CLOSE; pos[0usize] = 1usize
    let _c8: i32 = ssh_write_u32(buf, pos, 0u32)
    if ssh_validate_message(buf, 0usize, pos[0usize], kflags) != SSH_OK { ok5 = false }

    pos[0usize] = 0usize; buf[0usize] = SSH_MSG_DISCONNECT; pos[0usize] = 1usize
    let _c9: i32 = ssh_write_u32(buf, pos, 11u32)
    let _c10: i32 = ssh_write_string_lit(buf, pos, "bye")
    let _c11: i32 = ssh_write_string_lit(buf, pos, "en")
    if ssh_validate_message(buf, 0usize, pos[0usize], kflags) != SSH_OK { ok5 = false }
    st_record(5usize, "rfc4254_auth_channel_disconnect", ok5, pass_cnt, fail_cnt, dig, color)

    // Case 06: Malformed binary packet matrix (pad<4, bad align, oversize, truncated, NEWKEYS trailing)
    let mut ok6: bool = true
    // Bad padding (pad=3)
    write_u32_be(buf, 0usize, 12u32); buf[4usize] = 3u8
    if ssh_decode_clear_packet(buf, 0usize, 16usize, sp, out2) != ERR_BAD_PADDING { ok6 = false }
    // Bad alignment (4+10 = 14 not multiple of 8)
    write_u32_be(buf, 0usize, 10u32); buf[4usize] = 4u8
    if ssh_decode_clear_packet(buf, 0usize, 14usize, sp, out2) != ERR_BAD_ALIGN { ok6 = false }
    // Oversize (> 262144)
    write_u32_be(buf, 0usize, 300000u32); buf[4usize] = 4u8
    if ssh_decode_clear_packet(buf, 0usize, 32usize, sp, out2) != ERR_BAD_PACKET_LEN { ok6 = false }
    // Truncated
    write_u32_be(buf, 0usize, 28u32); buf[4usize] = 4u8
    if ssh_decode_clear_packet(buf, 0usize, 16usize, sp, out2) != ERR_TRUNCATED { ok6 = false }
    // NEWKEYS with trailing byte
    buf[0usize] = SSH_MSG_NEWKEYS; buf[1usize] = 0u8
    if ssh_validate_message(buf, 0usize, 2usize, kflags) != ERR_TRAILING_BYTES { ok6 = false }
    st_record(6usize, "rfc4253_malformed_packet_matrix", ok6, pass_cnt, fail_cnt, dig, color)

    // Case 07: SHA-256 NIST vectors ("abc" & empty)
    let mut ok7: bool = true
    let abc_n: usize = copy_str(buf, 0usize, "abc")
    if 0usize + abc_n <= buf.len() { sha256(buf, 0usize, abc_n, tmp, 0usize) }
    let _e7: usize = decode_hex_str("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", buf2)
    if !ct_eq_bytes(tmp, 0usize, buf2, 0usize, 32usize) { ok7 = false }
    sha256(buf, 0usize, 0usize, tmp, 0usize)
    let _e7b: usize = decode_hex_str("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", buf2)
    if !ct_eq_bytes(tmp, 0usize, buf2, 0usize, 32usize) { ok7 = false }
    dig[0usize] = fnv1a_bytes(dig[0usize], tmp, 0usize, 32usize)
    st_record(7usize, "fips180_sha256_vectors", ok7, pass_cnt, fail_cnt, dig, color)

    // Case 08: SHA-1 & RFC 2202 HMAC-SHA1 vectors
    let mut ok8: bool = true
    let k8_n: usize = copy_str(buf, 0usize, "Jefe")
    let m8_n: usize = copy_str(buf2, 0usize, "what do ya want for nothing?")
    if 0usize + k8_n <= buf.len() && 0usize + m8_n <= buf2.len() { hmac_sha1(buf, 0usize, k8_n, buf2, 0usize, m8_n, tmp, 0usize) }
    let _e8: usize = decode_hex_str("effcdf6ae5eb2fa2d27416d5f184df9c259a7c79", buf)
    if !ct_eq_bytes(tmp, 0usize, buf, 0usize, 20usize) { ok8 = false }
    dig[0usize] = fnv1a_bytes(dig[0usize], tmp, 0usize, 20usize)
    st_record(8usize, "rfc2202_hmac_sha1_vector", ok8, pass_cnt, fail_cnt, dig, color)

    // Case 09: RFC 7748 Section 5.2 & 6.1 X25519 vectors + Alice/Bob DH
    let mut ok9: bool = true
    region x9r {
      let mut apriv = alloc<u8>(32usize) in x9r
      let mut bpriv = alloc<u8>(32usize) in x9r
      let mut apub = alloc<u8>(32usize) in x9r
      let mut bpub = alloc<u8>(32usize) in x9r
      let mut ssa = alloc<u8>(32usize) in x9r
      let mut ssb = alloc<u8>(32usize) in x9r
      let _s9a: usize = decode_hex_str("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4", buf)
      let _u9a: usize = decode_hex_str("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c", buf2)
      x25519_scalarmult(tmp, 0usize, buf, 0usize, buf2, 0usize)
      let _e9a: usize = decode_hex_str("c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552", buf)
      if !ct_eq_bytes(tmp, 0usize, buf, 0usize, 32usize) { ok9 = false }
      let _ap: usize = decode_hex_str("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a", apriv)
      let _bp: usize = decode_hex_str("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb", bpriv)
      x25519_basepoint(apub, 0usize, apriv, 0usize)
      x25519_basepoint(bpub, 0usize, bpriv, 0usize)
      let _eap2: usize = decode_hex_str("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a", buf)
      if !ct_eq_bytes(apub, 0usize, buf, 0usize, 32usize) { ok9 = false }
      let _ebp2: usize = decode_hex_str("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f", buf)
      if !ct_eq_bytes(bpub, 0usize, buf, 0usize, 32usize) { ok9 = false }
      x25519_scalarmult(ssa, 0usize, apriv, 0usize, bpub, 0usize)
      x25519_scalarmult(ssb, 0usize, bpriv, 0usize, apub, 0usize)
      let _ess: usize = decode_hex_str("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742", buf)
      if !ct_eq_bytes(ssa, 0usize, buf, 0usize, 32usize) { ok9 = false }
      if !ct_eq_bytes(ssb, 0usize, buf, 0usize, 32usize) { ok9 = false }
      dig[0usize] = fnv1a_bytes(dig[0usize], ssa, 0usize, 32usize)
    }
    st_record(9usize, "rfc7748_x25519_dh_vectors", ok9, pass_cnt, fail_cnt, dig, color)

    // Case 10: RFC 8731 low-order point (all-zero shared secret) rejection
    let mut ok10: bool = true
    for i in 0usize..32usize { buf2[i] = 0u8 } // point u = 0
    x25519_scalarmult(tmp, 0usize, buf, 0usize, buf2, 0usize)
    if !is_all_zero_32(tmp, 0usize) { ok10 = false }
    let _low: usize = decode_hex_str("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800", buf2)
    x25519_scalarmult(tmp, 0usize, buf, 0usize, buf2, 0usize)
    if !is_all_zero_32(tmp, 0usize) { ok10 = false }
    st_record(10usize, "rfc8731_x25519_low_order_reject", ok10, pass_cnt, fail_cnt, dig, color)

    // Case 11: curve25519-sha256 exchange hash H & RFC 4253 s7.2 64B key derivation
    let mut ok11: bool = true
    region k11r {
      let mut k_sha = alloc<u32>(64usize) in k11r
      let mut w_sha = alloc<u32>(64usize) in k11r
      let mut st_sha = alloc<u32>(8usize) in k11r
      let mut blk_sha = alloc<u8>(64usize) in k11r
      let mut v_c = alloc<u8>(32usize) in k11r
      let mut v_s = alloc<u8>(32usize) in k11r
      let mut i_c = alloc<u8>(32usize) in k11r
      let mut i_s = alloc<u8>(32usize) in k11r
      let mut k_s = alloc<u8>(32usize) in k11r
      let mut q_c = alloc<u8>(32usize) in k11r
      let mut q_s = alloc<u8>(32usize) in k11r
      let mut sk_ss = alloc<u8>(32usize) in k11r
      let mut h_out = alloc<u8>(32usize) in k11r
      let mut sid = alloc<u8>(32usize) in k11r
      let mut key_c2s = alloc<u8>(64usize) in k11r
      let mut key_s2c = alloc<u8>(64usize) in k11r
      init_sha256_k(k_sha)
      let vcl: usize = copy_str(v_c, 0usize, "SSH-2.0-phase_ssh_1.0")
      let vsl: usize = copy_str(v_s, 0usize, "SSH-2.0-OpenSSH_9.9")
      let _q1: usize = decode_hex_str("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a", q_c)
      let _q2: usize = decode_hex_str("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f", q_s)
      copy_bytes(i_c, 0usize, q_c, 0usize, 32usize)
      copy_bytes(i_s, 0usize, q_s, 0usize, 32usize)
      copy_bytes(k_s, 0usize, q_s, 0usize, 32usize)
      let _ss: usize = decode_hex_str("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742", sk_ss)
      if ssh_kex_exchange_hash(v_c, vcl, v_s, vsl, i_c, 32usize, i_s, 32usize, k_s, 32usize, q_c, q_s, sk_ss, buf, k_sha, w_sha, st_sha, blk_sha, h_out) != SSH_OK { ok11 = false }
      copy_bytes(sid, 0usize, h_out, 0usize, 32usize)
      if ssh_derive_key64(sk_ss, h_out, 67u8, sid, buf, k_sha, w_sha, st_sha, blk_sha, key_c2s) != SSH_OK { ok11 = false }
      if ssh_derive_key64(sk_ss, h_out, 68u8, sid, buf, k_sha, w_sha, st_sha, blk_sha, key_s2c) != SSH_OK { ok11 = false }
      if ct_eq_bytes(key_c2s, 0usize, key_s2c, 0usize, 64usize) { ok11 = false }
      dig[0usize] = fnv1a_bytes(dig[0usize], h_out, 0usize, 32usize)
      dig[0usize] = fnv1a_bytes(dig[0usize], key_c2s, 0usize, 64usize)
      copy_bytes(buf2, 0usize, key_c2s, 0usize, 64usize) // save key_c2s for AEAD tests 13..17
    }
    st_record(11usize, "curve25519_sha256_transcript_kdf", ok11, pass_cnt, fail_cnt, dig, color)

    // Case 12: RFC 8439 ChaCha20 block & Poly1305 Section 2.5.2 vectors
    let mut ok12: bool = true
    let _ck: usize = decode_hex_str("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f", tmp)
    chacha20_block_raw(
      load_le32(tmp, 0usize), load_le32(tmp, 4usize), load_le32(tmp, 8usize), load_le32(tmp, 12usize),
      load_le32(tmp, 16usize), load_le32(tmp, 20usize), load_le32(tmp, 24usize), load_le32(tmp, 28usize),
      1u32, 0x09000000u32, 0x4a000000u32, 0x00000000u32, ks, 0usize
    )
    let _ce: usize = decode_hex_str("10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4ed2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e", buf)
    if !ct_eq_bytes(ks, 0usize, buf, 0usize, 64usize) { ok12 = false }
    // Poly1305 RFC 8439 s2.5.2
    let _pk12: usize = decode_hex_str("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b", tmp)
    let pm_len: usize = copy_str(buf, 0usize, "Cryptographic Forum Research Group")
    if 0usize + pm_len <= buf.len() { poly1305_mac(tmp, 0usize, buf, 0usize, pm_len, tag_c, 0usize, tail) }
    let _pe12: usize = decode_hex_str("a8061dc1305136c6c22b8baf0c0127a9", buf)
    if !ct_eq_bytes(tag_c, 0usize, buf, 0usize, 16usize) { ok12 = false }
    dig[0usize] = fnv1a_bytes(dig[0usize], tag_c, 0usize, 16usize)
    st_record(12usize, "rfc8439_chacha20_poly1305_vectors", ok12, pass_cnt, fail_cnt, dig, color)

    // Case 13: OpenSSH chacha20-poly1305@openssh.com encrypt/decrypt (seqno 0, 1, 2^32+7)
    let mut ok13: bool = true
    tmp[0usize] = SSH_MSG_CHANNEL_DATA
    write_u32_be(tmp, 1usize, 1u32)
    write_u32_be(tmp, 5usize, 22u32)
    let _s13: usize = copy_str(tmp, 9usize, "OpenSSH-ChaCha20-AEAD!")
    let p13_len: usize = 31usize
    let mut seq_test: u64 = 0u64
    for sqi in 0usize..3usize {
      if sqi == 0usize { seq_test = 0u64 }
      else if sqi == 1usize { seq_test = 1u64 }
      else { seq_test = 0x0000000100000007u64 }
      if ssh_chachapoly_seal(buf2, seq_test, tmp, 0usize, p13_len, buf, 0usize, 512usize, ks, tail, tag_tmp, out1) != SSH_OK { ok13 = false }
      if ssh_chachapoly_open(buf2, seq_test, buf, 0usize, out1[0usize], plain_buf, 0usize, 512usize, ks, tail, tag_c, out2, sp) != SSH_OK { ok13 = false }
      if out2[0usize] != p13_len || !ct_eq_bytes(tmp, 0usize, plain_buf, 0usize, p13_len) { ok13 = false }
      let o1: usize = out1[0usize]
      if 0usize + o1 <= buf.len() { dig[0usize] = fnv1a_bytes(dig[0usize], buf, 0usize, o1) }
    }
    st_record(13usize, "openssh_chachapoly_seal_open", ok13, pass_cnt, fail_cnt, dig, color)

    // Case 14: chacha20-poly1305@openssh.com 1-bit flip in encrypted length rejected
    let _s14: i32 = ssh_chachapoly_seal(buf2, 42u64, tmp, 0usize, p13_len, buf, 0usize, 512usize, ks, tail, tag_tmp, out1)
    buf[0usize] = buf[0usize] ^ 1u8
    let rc14: i32 = ssh_chachapoly_open(buf2, 42u64, buf, 0usize, out1[0usize], plain_buf, 0usize, 512usize, ks, tail, tag_c, out2, sp)
    st_record(14usize, "openssh_chachapoly_flip_len_reject", rc14 != SSH_OK, pass_cnt, fail_cnt, dig, color)

    // Case 15: chacha20-poly1305@openssh.com 1-bit flip in encrypted payload rejected
    let _s15: i32 = ssh_chachapoly_seal(buf2, 42u64, tmp, 0usize, p13_len, buf, 0usize, 512usize, ks, tail, tag_tmp, out1)
    buf[10usize] = buf[10usize] ^ 0x40u8
    let rc15: i32 = ssh_chachapoly_open(buf2, 42u64, buf, 0usize, out1[0usize], plain_buf, 0usize, 512usize, ks, tail, tag_c, out2, sp)
    st_record(15usize, "openssh_chachapoly_flip_payload_reject", rc15 == ERR_BAD_TAG, pass_cnt, fail_cnt, dig, color)

    // Case 16: chacha20-poly1305@openssh.com 1-bit flip in Poly1305 tag rejected
    let _s16: i32 = ssh_chachapoly_seal(buf2, 42u64, tmp, 0usize, p13_len, buf, 0usize, 512usize, ks, tail, tag_tmp, out1)
    buf[out1[0usize] - 1usize] = buf[out1[0usize] - 1usize] ^ 0x80u8
    let rc16: i32 = ssh_chachapoly_open(buf2, 42u64, buf, 0usize, out1[0usize], plain_buf, 0usize, 512usize, ks, tail, tag_c, out2, sp)
    st_record(16usize, "openssh_chachapoly_flip_tag_reject", rc16 == ERR_BAD_TAG, pass_cnt, fail_cnt, dig, color)

    // Case 17: chacha20-poly1305@openssh.com wrong seqno replay rejected
    let _s17: i32 = ssh_chachapoly_seal(buf2, 42u64, tmp, 0usize, p13_len, buf, 0usize, 512usize, ks, tail, tag_tmp, out1)
    let rc17: i32 = ssh_chachapoly_open(buf2, 43u64, buf, 0usize, out1[0usize], plain_buf, 0usize, 512usize, ks, tail, tag_c, out2, sp)
    st_record(17usize, "openssh_chachapoly_wrong_seqno_reject", rc17 != SSH_OK, pass_cnt, fail_cnt, dig, color)

    // Case 18: OpenSSH ssh-ed25519 public key parser + exact SHA256:<b64> fingerprint
    let mut ok18: bool = true
    region k18r {
      let mut pk = alloc<u8>(32usize) in k18r
      let mut fp = alloc<u8>(64usize) in k18r
      let mut comm = alloc<u8>(64usize) in k18r
      let mut fplen = alloc<usize>(1usize) in k18r
      let mut clen = alloc<usize>(1usize) in k18r
      // Real ssh-keygen generated pubkey vector (verified against /usr/bin/ssh-keygen -lf):
      let pk_line_len: usize = copy_str(buf, 0usize, "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKi4HH/P0YgGE8BhG6fD9bJ1cYKzrQPxKjpOY/+DhQY1 phase-ssh-probe@local\n")
      if pk_line_len <= buf.len() {
        if parse_openssh_pubkey_line(buf, 0usize, pk_line_len, pk, fp, fplen, comm, clen) != SSH_OK { ok18 = false }
      } else { ok18 = false }
      if !slice_eq_str(fp, 0usize, fplen[0usize], "SHA256:fsBCq1hkXoy/TUXROP+dHBzkwrdVWlxaHVTWhs0V1SI") { ok18 = false }
      if !slice_eq_str(comm, 0usize, clen[0usize], "phase-ssh-probe@local") { ok18 = false }
      let fpl: usize = fplen[0usize]
      if 0usize + fpl <= fp.len() { dig[0usize] = fnv1a_bytes(dig[0usize], fp, 0usize, fpl) }
    }
    st_record(18usize, "openssh_ed25519_pubkey_fingerprint", ok18, pass_cnt, fail_cnt, dig, color)

    // Case 19: OpenSSH openssh-key-v1 private key parser + checkint + pub/priv match + fingerprint
    let mut ok19: bool = true
    region k19r {
      // Construct a valid unencrypted openssh-key-v1 binary payload, Base64-encode into PEM, parse it
      let mut raw = alloc<u8>(512usize) in k19r
      let mut pem = alloc<u8>(1024usize) in k19r
      let mut pk = alloc<u8>(32usize) in k19r
      let mut sk = alloc<u8>(64usize) in k19r
      let mut pk_out = alloc<u8>(32usize) in k19r
      let mut sk_out = alloc<u8>(64usize) in k19r
      let mut fp = alloc<u8>(64usize) in k19r
      let mut fp2 = alloc<u8>(64usize) in k19r
      let mut comm = alloc<u8>(64usize) in k19r
      let mut fplen = alloc<usize>(1usize) in k19r
      let mut clen = alloc<usize>(1usize) in k19r
      let mut pblob = alloc<u8>(64usize) in k19r
      let mut psec = alloc<u8>(256usize) in k19r
      for i in 0usize..32usize { pk[i] = (i * 7usize + 3usize) as u8; sk[i] = (i * 11usize + 5usize) as u8; sk[32usize + i] = pk[i] }

      pos[0usize] = 0usize
      let _a1: i32 = ssh_write_string_lit(pblob, pos, "ssh-ed25519")
      let _a2: i32 = ssh_write_string_bytes(pblob, pos, pk, 0usize, 32usize)
      let pblob_len: usize = pos[0usize]
      let exp_fplen: usize = if 0usize + pblob_len <= pblob.len() { format_sha256_fp(pblob, 0usize, pblob_len, fp2) } else { 0usize }

      pos[0usize] = 0usize
      let _p1: i32 = ssh_write_u32(psec, pos, 0x13572468u32)
      let _p2: i32 = ssh_write_u32(psec, pos, 0x13572468u32)
      let _p3: i32 = ssh_write_string_lit(psec, pos, "ssh-ed25519")
      let _p4: i32 = ssh_write_string_bytes(psec, pos, pk, 0usize, 32usize)
      let _p5: i32 = ssh_write_string_bytes(psec, pos, sk, 0usize, 64usize)
      let _p6: i32 = ssh_write_string_lit(psec, pos, "unit@phase")
      let rem: usize = (8usize - (pos[0usize] & 7usize)) & 7usize
      for pi in 0usize..rem { psec[pos[0usize] + pi] = (pi + 1usize) as u8 }
      let psec_len: usize = pos[0usize] + rem

      let _m0: usize = copy_str(raw, 0usize, "openssh-key-v1")
      raw[14usize] = 0u8
      pos[0usize] = 15usize
      let _r1: i32 = ssh_write_string_lit(raw, pos, "none")
      let _r2: i32 = ssh_write_string_lit(raw, pos, "none")
      let _r3: i32 = ssh_write_string_lit(raw, pos, "")
      let _r4: i32 = ssh_write_u32(raw, pos, 1u32)
      let _r5: i32 = ssh_write_string_bytes(raw, pos, pblob, 0usize, pblob_len)
      let _r6: i32 = ssh_write_string_bytes(raw, pos, psec, 0usize, psec_len)
      let raw_len: usize = pos[0usize]

      let mut po: usize = copy_str(pem, 0usize, "-----BEGIN OPENSSH PRIVATE KEY-----\n")
      if raw_len <= raw.len() {
        let b64n: usize = b64_encode(raw, 0usize, raw_len, pem, po, true)
        po = po + b64n
      } else { ok19 = false }
      pem[po] = 10u8; po = po + 1usize
      po = po + copy_str(pem, po, "-----END OPENSSH PRIVATE KEY-----\n")

      if po <= pem.len() {
        if parse_openssh_privkey_pem(pem, po, pk_out, sk_out, fp, fplen, comm, clen) != SSH_OK { ok19 = false }
      } else { ok19 = false }
      if fplen[0usize] != exp_fplen || !ct_eq_bytes(fp, 0usize, fp2, 0usize, exp_fplen) { ok19 = false }
      if !ct_eq_bytes(pk_out, 0usize, pk, 0usize, 32usize) || !slice_eq_str(comm, 0usize, clen[0usize], "unit@phase") { ok19 = false }
      let fpl: usize = fplen[0usize]
      if 0usize + fpl <= fp.len() { dig[0usize] = fnv1a_bytes(dig[0usize], fp, 0usize, fpl) }

      // Case 20: OpenSSH key fail-closed matrix (checkint mismatch, bad padding, bad magic, bad base64)
      let mut ok20: bool = true
      // Corrupt checkint2
      psec[7usize] = psec[7usize] ^ 1u8
      pos[0usize] = 15usize
      let _z1: i32 = ssh_write_string_lit(raw, pos, "none")
      let _z2: i32 = ssh_write_string_lit(raw, pos, "none")
      let _z3: i32 = ssh_write_string_lit(raw, pos, "")
      let _z4: i32 = ssh_write_u32(raw, pos, 1u32)
      let _z5: i32 = ssh_write_string_bytes(raw, pos, pblob, 0usize, pblob_len)
      let _z6: i32 = ssh_write_string_bytes(raw, pos, psec, 0usize, psec_len)
      let mut po2: usize = copy_str(pem, 0usize, "-----BEGIN OPENSSH PRIVATE KEY-----\n")
      let rpos1: usize = pos[0usize]
      if rpos1 <= raw.len() { po2 = po2 + b64_encode(raw, 0usize, rpos1, pem, po2, true) } else { ok20 = false }
      pem[po2] = 10u8; po2 = po2 + 1usize
      po2 = po2 + copy_str(pem, po2, "-----END OPENSSH PRIVATE KEY-----\n")
      if po2 <= pem.len() {
        if parse_openssh_privkey_pem(pem, po2, pk_out, sk_out, fp, fplen, comm, clen) != ERR_CHECKINT_MISMATCH { ok20 = false }
      } else { ok20 = false }
      // Restore checkint2, corrupt padding
      psec[7usize] = psec[7usize] ^ 1u8
      psec[psec_len - 1usize] = 0x99u8
      pos[0usize] = 15usize
      let _z7: i32 = ssh_write_string_lit(raw, pos, "none")
      let _z8: i32 = ssh_write_string_lit(raw, pos, "none")
      let _z9: i32 = ssh_write_string_lit(raw, pos, "")
      let _z10: i32 = ssh_write_u32(raw, pos, 1u32)
      let _z11: i32 = ssh_write_string_bytes(raw, pos, pblob, 0usize, pblob_len)
      let _z12: i32 = ssh_write_string_bytes(raw, pos, psec, 0usize, psec_len)
      po2 = copy_str(pem, 0usize, "-----BEGIN OPENSSH PRIVATE KEY-----\n")
      let rpos2: usize = pos[0usize]
      if rpos2 <= raw.len() { po2 = po2 + b64_encode(raw, 0usize, rpos2, pem, po2, true) } else { ok20 = false }
      pem[po2] = 10u8; po2 = po2 + 1usize
      po2 = po2 + copy_str(pem, po2, "-----END OPENSSH PRIVATE KEY-----\n")
      if po2 <= pem.len() {
        if parse_openssh_privkey_pem(pem, po2, pk_out, sk_out, fp, fplen, comm, clen) != ERR_BAD_KEY_PADDING { ok20 = false }
      } else { ok20 = false }
      // Bad magic
      raw[0usize] = 88u8
      po2 = copy_str(pem, 0usize, "-----BEGIN OPENSSH PRIVATE KEY-----\n")
      if rpos2 <= raw.len() { po2 = po2 + b64_encode(raw, 0usize, rpos2, pem, po2, true) } else { ok20 = false }
      pem[po2] = 10u8; po2 = po2 + 1usize
      po2 = po2 + copy_str(pem, po2, "-----END OPENSSH PRIVATE KEY-----\n")
      if po2 <= pem.len() {
        if parse_openssh_privkey_pem(pem, po2, pk_out, sk_out, fp, fplen, comm, clen) != ERR_BAD_KEY_MAGIC { ok20 = false }
      } else { ok20 = false }
      // Bad base64 (invalid char '@' + non-canonical pad bits)
      let bad_b64: usize = copy_str(buf, 0usize, "ssh-ed25519 AAAA@@==\n")
      if bad_b64 <= buf.len() {
        if parse_openssh_pubkey_line(buf, 0usize, bad_b64, pk_out, fp, fplen, comm, clen) != ERR_BAD_BASE64 { ok20 = false }
      } else { ok20 = false }
      let bad_pad: usize = copy_str(buf, 0usize, "AB==") // 'B'=1 has low 4 bits != 0!
      if bad_pad <= buf.len() {
        if b64_decode_strict(buf, 0usize, bad_pad, tmp, 0usize, 64usize, false, out1) != ERR_BAD_BASE64 { ok20 = false }
      } else { ok20 = false }

      st_record(19usize, "openssh_key_v1_privkey_parse", ok19, pass_cnt, fail_cnt, dig, color)
      st_record(20usize, "openssh_key_fail_closed_matrix", ok20, pass_cnt, fail_cnt, dig, color)
    }

    // Case 21: known_hosts HMAC-SHA1 (|1|salt|hash) hit + miss + malformed fail-closed
    // Using real ssh-keygen -H generated entry for "example.com"!
    let mut ok21: bool = true
    region k21r {
      let mut fp = alloc<u8>(64usize) in k21r
      let mut fplen = alloc<usize>(1usize) in k21r
      let mut mline = alloc<usize>(1usize) in k21r
      let kh_len: usize = copy_str(buf, 0usize, "# test known_hosts\n|1|yse2ldHJTr/nkBBIt8gO0X7GTAw=|P+gC2xHTFbQTe53bAi3DD0toxIQ= ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKi4HH/P0YgGE8BhG6fD9bJ1cYKzrQPxKjpOY/+DhQY1\n")
      let h_ok_n: usize = copy_str(tmp, 0usize, "example.com")
      if kh_len <= buf.len() {
        if known_hosts_lookup(buf, kh_len, tmp, 0usize, h_ok_n, mline, fp, fplen) != SSH_OK { ok21 = false }
      } else { ok21 = false }
      if mline[0usize] != 2usize || !slice_eq_str(fp, 0usize, fplen[0usize], "SHA256:fsBCq1hkXoy/TUXROP+dHBzkwrdVWlxaHVTWhs0V1SI") { ok21 = false }
      let fpl: usize = fplen[0usize]
      if 0usize + fpl <= fp.len() { dig[0usize] = fnv1a_bytes(dig[0usize], fp, 0usize, fpl) }
      let h_miss_n: usize = copy_str(tmp, 0usize, "evil.example.com")
      if kh_len <= buf.len() {
        if known_hosts_lookup(buf, kh_len, tmp, 0usize, h_miss_n, mline, fp, fplen) != ERR_KNOWN_HOSTS_MISS { ok21 = false }
      } else { ok21 = false }
      let kh_bad: usize = copy_str(buf, 0usize, "|1|AAAA|BBBB ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKi4HH/P0YgGE8BhG6fD9bJ1cYKzrQPxKjpOY/+DhQY1\n")
      if kh_bad <= buf.len() {
        if known_hosts_lookup(buf, kh_bad, tmp, 0usize, h_ok_n, mline, fp, fplen) != ERR_KNOWN_HOSTS_BAD { ok21 = false }
      } else { ok21 = false }
    }
    st_record(21usize, "known_hosts_hmac_sha1_verify", ok21, pass_cnt, fail_cnt, dig, color)

    // Case 22..25: CVE-2023-48795 Terrapin strict-KEX enforcement
    region t22r {
      let mut tstats = alloc<u64>(4usize) in t22r
      let mut tdig = alloc<u64>(1usize) in t22r
      let mut stream = alloc<u8>(2048usize) in t22r
      let mut msg = alloc<u8>(512usize) in t22r

      // Build clean strict-KEX stream: Banner -> KEXINIT(kex-strict) -> KEX_ECDH_INIT -> NEWKEYS
      let mut sl: usize = copy_str(stream, 0usize, "SSH-2.0-phase_ssh_1.0\r\n")
      pos[0usize] = 0usize
      let _t1: i32 = build_sample_kexinit(msg, pos, "curve25519-sha256,kex-strict-c-v00@openssh.com")
      let _t2: i32 = ssh_encode_clear_packet(msg, 0usize, pos[0usize], 0u64, stream, sl, out1); sl = sl + out1[0usize]
      pos[0usize] = 0usize; msg[0usize] = SSH_MSG_KEX_ECDH_INIT; pos[0usize] = 1usize
      for i in 0usize..32usize { tmp[i] = (i + 5usize) as u8 }
      let _t3: i32 = ssh_write_string_bytes(msg, pos, tmp, 0usize, 32usize)
      let _t4: i32 = ssh_encode_clear_packet(msg, 0usize, pos[0usize], 1u64, stream, sl, out1); sl = sl + out1[0usize]
      msg[0usize] = SSH_MSG_NEWKEYS
      let _t5: i32 = ssh_encode_clear_packet(msg, 0usize, 1usize, 2u64, stream, sl, out1); sl = sl + out1[0usize]

      let rc22: i32 = ssh_verify_terrapin_stream(stream, sl, true, tstats, tdig)
      let ok22: bool = rc22 == SSH_OK && tstats[0usize] == 3u64 && tstats[1usize] == 1u64 && tstats[2usize] == 0u64
      dig[0usize] = fnv1a_u64(dig[0usize], tdig[0usize])
      st_record(22usize, "terrapin_clean_strict_kex_pass", ok22, pass_cnt, fail_cnt, dig, color)

      // Case 23: Terrapin prefix injection (SSH_MSG_IGNORE before KEXINIT) -> REJECTED!
      sl = copy_str(stream, 0usize, "SSH-2.0-phase_ssh_1.0\r\n")
      pos[0usize] = 0usize; msg[0usize] = SSH_MSG_IGNORE; pos[0usize] = 1usize
      let _i1: i32 = ssh_write_string_lit(msg, pos, "terrapin-prefix-inject")
      let _i2: i32 = ssh_encode_clear_packet(msg, 0usize, pos[0usize], 0u64, stream, sl, out1); sl = sl + out1[0usize]
      pos[0usize] = 0usize
      let _i3: i32 = build_sample_kexinit(msg, pos, "curve25519-sha256,kex-strict-s-v00@openssh.com")
      let _i4: i32 = ssh_encode_clear_packet(msg, 0usize, pos[0usize], 1u64, stream, sl, out1); sl = sl + out1[0usize]
      let rc23: i32 = ssh_verify_terrapin_stream(stream, sl, true, tstats, tdig)
      st_record(23usize, "terrapin_pre_kexinit_ignore_reject", rc23 == ERR_TERRAPIN_PREFIX, pass_cnt, fail_cnt, dig, color)

      // Case 24: Terrapin mid-KEX SSH_MSG_DEBUG injection -> REJECTED!
      sl = copy_str(stream, 0usize, "SSH-2.0-phase_ssh_1.0\r\n")
      pos[0usize] = 0usize
      let _d1: i32 = build_sample_kexinit(msg, pos, "curve25519-sha256,kex-strict-c-v00@openssh.com")
      let _d2: i32 = ssh_encode_clear_packet(msg, 0usize, pos[0usize], 0u64, stream, sl, out1); sl = sl + out1[0usize]
      pos[0usize] = 0usize; msg[0usize] = SSH_MSG_DEBUG; pos[0usize] = 1usize
      msg[1usize] = 0u8; pos[0usize] = 2usize
      let _d3: i32 = ssh_write_string_lit(msg, pos, "mid-kex-inject")
      let _d4: i32 = ssh_write_string_lit(msg, pos, "")
      let _d5: i32 = ssh_encode_clear_packet(msg, 0usize, pos[0usize], 1u64, stream, sl, out1); sl = sl + out1[0usize]
      let rc24: i32 = ssh_verify_terrapin_stream(stream, sl, true, tstats, tdig)
      st_record(24usize, "terrapin_mid_kex_debug_reject", rc24 == ERR_TERRAPIN_MID_KEX, pass_cnt, fail_cnt, dig, color)

      // Case 25: Terrapin pre-NEWKEYS SSH_MSG_UNIMPLEMENTED injection -> REJECTED!
      sl = copy_str(stream, 0usize, "SSH-2.0-phase_ssh_1.0\r\n")
      pos[0usize] = 0usize
      let _u0: i32 = build_sample_kexinit(msg, pos, "curve25519-sha256,kex-strict-s-v00@openssh.com")
      let _u1: i32 = ssh_encode_clear_packet(msg, 0usize, pos[0usize], 0u64, stream, sl, out1); sl = sl + out1[0usize]
      pos[0usize] = 0usize; msg[0usize] = SSH_MSG_KEX_ECDH_INIT; pos[0usize] = 1usize
      let _u2: i32 = ssh_write_string_bytes(msg, pos, tmp, 0usize, 32usize)
      let _u3: i32 = ssh_encode_clear_packet(msg, 0usize, pos[0usize], 1u64, stream, sl, out1); sl = sl + out1[0usize]
      pos[0usize] = 0usize; msg[0usize] = SSH_MSG_UNIMPLEMENTED; pos[0usize] = 1usize
      let _u4: i32 = ssh_write_u32(msg, pos, 1u32)
      let _u5: i32 = ssh_encode_clear_packet(msg, 0usize, pos[0usize], 2u64, stream, sl, out1); sl = sl + out1[0usize]
      let rc25: i32 = ssh_verify_terrapin_stream(stream, sl, true, tstats, tdig)
      st_record(25usize, "terrapin_pre_newkeys_unimpl_reject", rc25 == ERR_TERRAPIN_MID_KEX, pass_cnt, fail_cnt, dig, color)
    }

    // Case 26: RFC 4251 name-list strict validation (empty element, trailing comma, space rejected)
    let mut ok26: bool = true
    pos[0usize] = 0usize; let _n26a: i32 = ssh_write_string_lit(buf, pos, "a,,b"); let e26a: usize = pos[0usize]
    pos[0usize] = 0usize; if ssh_read_namelist_strict(buf, pos, e26a, sp) != ERR_BAD_NAMELIST { ok26 = false }
    pos[0usize] = 0usize; let _n26b: i32 = ssh_write_string_lit(buf, pos, "a,"); let e26b: usize = pos[0usize]
    pos[0usize] = 0usize; if ssh_read_namelist_strict(buf, pos, e26b, sp) != ERR_BAD_NAMELIST { ok26 = false }
    pos[0usize] = 0usize; let _n26c: i32 = ssh_write_string_lit(buf, pos, "bad name"); let e26c: usize = pos[0usize]
    pos[0usize] = 0usize; if ssh_read_namelist_strict(buf, pos, e26c, sp) != ERR_BAD_NAMELIST { ok26 = false }
    st_record(26usize, "rfc4251_namelist_strict_reject", ok26, pass_cnt, fail_cnt, dig, color)

    // Case 27: Multi-packet encrypted SSH-2 session stream (USERAUTH -> OPEN -> DATA -> EOF -> CLOSE -> DISCONNECT)
    let mut ok27: bool = true
    region s27r {
      let mut msg = alloc<u8>(256usize) in s27r
      let mut enc = alloc<u8>(2048usize) in s27r
      let mut dec = alloc<u8>(256usize) in s27r
      let mut wpos: usize = 0usize
      // seq 0: USERAUTH_REQUEST(none)
      pos[0usize] = 0usize; msg[0usize] = SSH_MSG_USERAUTH_REQUEST; pos[0usize] = 1usize
      let _a1: i32 = ssh_write_string_lit(msg, pos, "eva")
      let _a2: i32 = ssh_write_string_lit(msg, pos, "ssh-connection")
      let _a3: i32 = ssh_write_string_lit(msg, pos, "none")
      let mlen0: usize = pos[0usize]
      if 0usize + mlen0 <= msg.len() { if ssh_chachapoly_seal(buf2, 0u64, msg, 0usize, mlen0, enc, wpos, 2048usize - wpos, ks, tail, tag_tmp, out1) != SSH_OK { ok27 = false } }
      wpos = wpos + out1[0usize]
      // seq 1: CHANNEL_OPEN
      pos[0usize] = 0usize; msg[0usize] = SSH_MSG_CHANNEL_OPEN; pos[0usize] = 1usize
      let _a4: i32 = ssh_write_string_lit(msg, pos, "session")
      let _a5: i32 = ssh_write_u32(msg, pos, 7u32)
      let _a6: i32 = ssh_write_u32(msg, pos, 65536u32)
      let _a7: i32 = ssh_write_u32(msg, pos, 32768u32)
      let mlen1: usize = pos[0usize]
      if 0usize + mlen1 <= msg.len() { if ssh_chachapoly_seal(buf2, 1u64, msg, 0usize, mlen1, enc, wpos, 2048usize - wpos, ks, tail, tag_tmp, out1) != SSH_OK { ok27 = false } }
      wpos = wpos + out1[0usize]
      // seq 2: CHANNEL_DATA
      pos[0usize] = 0usize; msg[0usize] = SSH_MSG_CHANNEL_DATA; pos[0usize] = 1usize
      let _a8: i32 = ssh_write_u32(msg, pos, 7u32)
      let _a9: i32 = ssh_write_string_lit(msg, pos, "ls -la /")
      let mlen2: usize = pos[0usize]
      if 0usize + mlen2 <= msg.len() { if ssh_chachapoly_seal(buf2, 2u64, msg, 0usize, mlen2, enc, wpos, 2048usize - wpos, ks, tail, tag_tmp, out1) != SSH_OK { ok27 = false } }
      wpos = wpos + out1[0usize]
      // seq 3: CHANNEL_EOF
      pos[0usize] = 0usize; msg[0usize] = SSH_MSG_CHANNEL_EOF; pos[0usize] = 1usize
      let _a10: i32 = ssh_write_u32(msg, pos, 7u32)
      let mlen3: usize = pos[0usize]
      if 0usize + mlen3 <= msg.len() { if ssh_chachapoly_seal(buf2, 3u64, msg, 0usize, mlen3, enc, wpos, 2048usize - wpos, ks, tail, tag_tmp, out1) != SSH_OK { ok27 = false } }
      wpos = wpos + out1[0usize]
      // seq 4: CHANNEL_CLOSE
      pos[0usize] = 0usize; msg[0usize] = SSH_MSG_CHANNEL_CLOSE; pos[0usize] = 1usize
      let _a11: i32 = ssh_write_u32(msg, pos, 7u32)
      let mlen4: usize = pos[0usize]
      if 0usize + mlen4 <= msg.len() { if ssh_chachapoly_seal(buf2, 4u64, msg, 0usize, mlen4, enc, wpos, 2048usize - wpos, ks, tail, tag_tmp, out1) != SSH_OK { ok27 = false } }
      wpos = wpos + out1[0usize]
      // seq 5: DISCONNECT
      pos[0usize] = 0usize; msg[0usize] = SSH_MSG_DISCONNECT; pos[0usize] = 1usize
      let _a12: i32 = ssh_write_u32(msg, pos, 11u32)
      let _a13: i32 = ssh_write_string_lit(msg, pos, "done")
      let _a14: i32 = ssh_write_string_lit(msg, pos, "en")
      let mlen5: usize = pos[0usize]
      if 0usize + mlen5 <= msg.len() { if ssh_chachapoly_seal(buf2, 5u64, msg, 0usize, mlen5, enc, wpos, 2048usize - wpos, ks, tail, tag_tmp, out1) != SSH_OK { ok27 = false } }
      wpos = wpos + out1[0usize]

      // Decrypt & validate all 6 packets in sequence
      let mut rpos: usize = 0usize
      for sq in 0usize..6usize {
        if ssh_chachapoly_open(buf2, sq as u64, enc, rpos, wpos - rpos, dec, 0usize, 256usize, ks, tail, tag_c, out1, out2) != SSH_OK { ok27 = false }
        if ssh_validate_message(dec, 0usize, out1[0usize], kflags) != SSH_OK { ok27 = false }
        let o1d: usize = out1[0usize]
        if 0usize + o1d <= dec.len() { dig[0usize] = fnv1a_bytes(dig[0usize], dec, 0usize, o1d) }
        rpos = rpos + out2[0usize]
      }
      if rpos != wpos { ok27 = false }
    }
    st_record(27usize, "encrypted_ssh2_session_roundtrip", ok27, pass_cnt, fail_cnt, dig, color)

    // Case 28: Bench shard 1c vs par-for determinism parity (64 shards x 4 packets)
    let mut ok28: bool = true
    region b28r {
      let mut d1 = alloc<u64>(64usize) in b28r
      let mut d2 = alloc<u64>(64usize) in b28r
      for s in 0usize..64usize { d1[s] = run_bench_shard(s, 4usize) }
      par for s in 0usize..64usize { d2[s] = run_bench_shard(s, 4usize) }
      let mut h1: u64 = 0u64
      let mut h2: u64 = 0u64
      for s in 0usize..64usize {
        if d1[s] == 0u64 || d1[s] != d2[s] { ok28 = false }
        h1 = h1 ^ d1[s]
        h2 = h2 ^ d2[s]
      }
      if h1 != h2 { ok28 = false }
      dig[0usize] = fnv1a_u64(dig[0usize], h1)
    }
    st_record(28usize, "bench_shard_1c_vs_15c_parity", ok28, pass_cnt, fail_cnt, dig, color)

    stdout_esc(color, "[1m")
    if fail_cnt[0usize] == 0usize {
      stdout_esc(color, "[38;2;34;211;238m")
      stdout_str("SELFTEST OK")
    } else {
      stdout_esc(color, "[38;2;248;113;113m")
      stdout_str("SELFTEST FAIL")
    }
    stdout_esc(color, "[0m")
    stdout_str(" passed="); stdout_u64(pass_cnt[0usize] as u64)
    stdout_str("/"); stdout_u64((pass_cnt[0usize] + fail_cnt[0usize]) as u64)
    stdout_str(" digest="); stdout_hex_u64(dig[0usize])
    stdout_str("\n")
    if fail_cnt[0usize] == 0usize { return 0i32 }
    1i32
  }
}

// ============================================================================
// 15. CLI Commands: keygen-fp, known-hosts, packet-inspect, terrapin-check, bench
// ============================================================================

fn cmd_keygen_fp(path_buf: &[u8], path_len: usize, color: bool) -> i32 {
  region kr {
    let mut fbuf = alloc<u8>(65536usize) in kr
    let mut flen = alloc<usize>(1usize) in kr
    let rrc: i32 = read_file_strict(path_buf, path_len, fbuf, flen)
    if rrc != SSH_OK {
      stderr_str("phase_ssh keygen-fp: failed to read file (")
      stderr_str(err_name(rrc))
      stderr_str(")\n")
      return 1i32
    }
    if flen[0usize] == 0usize {
      stderr_str("phase_ssh keygen-fp: empty key file\n")
      return 1i32
    }

    let mut pk = alloc<u8>(32usize) in kr
    let mut sk = alloc<u8>(64usize) in kr
    let mut fp = alloc<u8>(64usize) in kr
    let mut fplen = alloc<usize>(1usize) in kr
    let mut comm = alloc<u8>(256usize) in kr
    let mut clen = alloc<usize>(1usize) in kr

    let is_pem: bool = flen[0usize] >= 11usize && slice_eq_str(fbuf, 0usize, 11usize, "-----BEGIN ")
    let fsz: usize = flen[0usize]
    if fsz > fbuf.len() {
      stderr_str("phase_ssh keygen-fp: internal file length error\n")
      return 1i32
    }
    let mut prc: i32 = SSH_OK
    if is_pem {
      prc = parse_openssh_privkey_pem(fbuf, fsz, pk, sk, fp, fplen, comm, clen)
    } else {
      // Reject NUL bytes in text .pub file
      for i in 0usize..fsz {
        if fbuf[i] == 0u8 {
          stderr_str("phase_ssh keygen-fp: NUL byte in public key file\n")
          return 1i32
        }
      }
      prc = parse_openssh_pubkey_line(fbuf, 0usize, fsz, pk, fp, fplen, comm, clen)
    }

    if prc != SSH_OK {
      stderr_str("phase_ssh keygen-fp: invalid OpenSSH Ed25519 key (")
      stderr_str(err_name(prc))
      stderr_str(")\n")
      return 1i32
    }

    // Exact ssh-keygen -lf output format: "256 SHA256:<b64> <comment> (ED25519)"
    stdout_esc(color, "[38;2;56;189;248m"); stdout_str("256 "); stdout_esc(color, "[0m")
    stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;34;211;238m")
    stdout_slice(fp, 0usize, fplen[0usize])
    stdout_esc(color, "[0m")
    stdout_str(" ")
    if clen[0usize] > 0usize {
      stdout_slice(comm, 0usize, clen[0usize])
    } else {
      stdout_str("no comment")
    }
    stdout_str(" (ED25519)\n")
    0i32
  }
}

fn cmd_known_hosts(path_buf: &[u8], path_len: usize, host_buf: &[u8], host_len: usize, color: bool) -> i32 {
  region khr {
    let mut fbuf = alloc<u8>(SSH_MAX_FILE_BYTES) in khr
    let mut flen = alloc<usize>(1usize) in khr
    let rrc: i32 = read_file_strict(path_buf, path_len, fbuf, flen)
    if rrc != SSH_OK {
      stderr_str("phase_ssh known-hosts: failed to read file (")
      stderr_str(err_name(rrc))
      stderr_str(")\n")
      return 1i32
    }
    for i in 0usize..flen[0usize] {
      if fbuf[i] == 0u8 {
        stderr_str("phase_ssh known-hosts: NUL byte in known_hosts file\n")
        return 1i32
      }
    }
    let mut mline = alloc<usize>(1usize) in khr
    let mut fp = alloc<u8>(64usize) in khr
    let mut fplen = alloc<usize>(1usize) in khr
    let fsz: usize = flen[0usize]
    if fsz > fbuf.len() {
      stderr_str("phase_ssh known-hosts: internal file length error\n")
      return 1i32
    }
    let lrc: i32 = known_hosts_lookup(fbuf, fsz, host_buf, 0usize, host_len, mline, fp, fplen)
    if lrc != SSH_OK {
      stderr_str("phase_ssh known-hosts: ")
      stderr_str(err_name(lrc))
      stderr_str("\n")
      return 1i32
    }
    stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;34;211;238m")
    stdout_str("KNOWN_HOSTS MATCH")
    stdout_esc(color, "[0m")
    stdout_str(" host="); stdout_slice(host_buf, 0usize, host_len)
    stdout_str(" line="); stdout_u64(mline[0usize] as u64)
    stdout_str(" fp="); stdout_slice(fp, 0usize, fplen[0usize])
    stdout_str("\n")
    0i32
  }
}

fn cmd_inspect_stream(path_buf: &[u8], path_len: usize, require_strict: bool, color: bool) -> i32 {
  region ir {
    let mut fbuf = alloc<u8>(SSH_MAX_FILE_BYTES) in ir
    let mut flen = alloc<usize>(1usize) in ir
    let rrc: i32 = read_file_strict(path_buf, path_len, fbuf, flen)
    if rrc != SSH_OK {
      stderr_str("phase_ssh: failed to read stream (")
      stderr_str(err_name(rrc))
      stderr_str(")\n")
      return 1i32
    }
    let mut stats = alloc<u64>(4usize) in ir
    let mut dig = alloc<u64>(1usize) in ir
    let vrc: i32 = ssh_verify_terrapin_stream(fbuf, flen[0usize], require_strict, stats, dig)
    if vrc != SSH_OK {
      stderr_str("phase_ssh: stream rejected (")
      stderr_str(err_name(vrc))
      stderr_str(")\n")
      return 1i32
    }
    stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;34;211;238m")
    if require_strict { stdout_str("TERRAPIN STRICT-KEX OK") } else { stdout_str("PACKET STREAM OK") }
    stdout_esc(color, "[0m")
    stdout_str(" packets="); stdout_u64(stats[0usize])
    stdout_str(" strict_kex="); stdout_u64(stats[1usize])
    stdout_str(" seqno="); stdout_u64(stats[2usize])
    stdout_str(" digest="); stdout_hex_u64(dig[0usize])
    stdout_str("\n")
    0i32
  }
}

fn run_bench(packets: usize, jobs: usize, color: bool) -> i32 {
  let shards: usize = 64usize
  let pkts_per_shard: usize = packets / shards
  if pkts_per_shard == 0usize {
    stderr_str("phase_ssh bench: --packets must be >= 64\n")
    return 2i32
  }
  let actual_pkts: u64 = (shards as u64) * (pkts_per_shard as u64)
  let fp_hmac_ops: u64 = (shards as u64) * (((pkts_per_shard + 15usize) / 16usize) as u64)

  region br {
    let mut s_dig = alloc<u64>(shards) in br
    for s in 0usize..shards { s_dig[s] = 0u64 }

    let t0: u64 = now_ns()
    if jobs <= 1usize {
      for s in 0usize..shards {
        s_dig[s] = run_bench_shard(s, pkts_per_shard)
      }
    } else {
      #tile(64)
      par for s in 0usize..shards {
        s_dig[s] = run_bench_shard(s, pkts_per_shard)
      }
    }
    let t1: u64 = now_ns()

    let mut digest: u64 = 0u64
    for s in 0usize..shards {
      if s_dig[s] == 0u64 {
        stderr_str("phase_ssh bench: internal shard failure\n")
        return 1i32
      }
      digest = digest ^ s_dig[s]
    }
    let dt_ns: u64 = if t1 > t0 { t1 - t0 } else { 1u64 }
    let ms_100: u64 = (dt_ns + 5000u64) / 10000u64
    let pkt_s: u64 = (actual_pkts * 1000000000u64) / dt_ns

    stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;34;211;238m")
    stdout_str("BENCH OK")
    stdout_esc(color, "[0m")
    stdout_str(" packets="); stdout_u64(actual_pkts)
    stdout_str(" fp_hmac="); stdout_u64(fp_hmac_ops)
    stdout_str(" jobs="); stdout_u64(jobs as u64)
    stdout_str(" ms="); stdout_fixed2(ms_100)
    stdout_str(" pkt_s="); stdout_u64(pkt_s)
    stdout_str(" digest="); stdout_hex_u64(digest)
    stdout_str("\n")
    0i32
  }
}

fn print_help(color: bool) -> () {
  stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;56;189;248m")
  stdout_str("phase_ssh")
  stdout_esc(color, "[0m")
  stdout_str(" - Pure-Phase Zero-Unsafe SSH-2 Wire Codec, Key Fingerprint, KEX & Terrapin Verifier\n\n")
  stdout_str("Usage:\n")
  stdout_str("  phase_ssh selftest [--no-color]\n")
  stdout_str("  phase_ssh keygen-fp [--no-color] <ed25519_pub_or_openssh_privkey>\n")
  stdout_str("  phase_ssh known-hosts [--no-color] <known_hosts_file> <hostname>\n")
  stdout_str("  phase_ssh packet-inspect [--no-color] <ssh_stream_file>\n")
  stdout_str("  phase_ssh terrapin-check [--no-color] <ssh_kex_stream_file>\n")
  stdout_str("  phase_ssh bench [--packets N] [--jobs 1|15] [--no-color]\n")
  stdout_str("  phase_ssh --help\n")
}

// ============================================================================
// 16. Main CLI Entrypoint
// ============================================================================

fn main() -> i32 {
  let mut color: bool = !has_no_color_env()
  let argc_i: i64 = cli_arg_count()
  if argc_i < 2i64 {
    print_help(color)
    return 0i32
  }
  let argc: usize = argc_i as usize

  region mr {
    let mut cmd = alloc<u8>(64usize) in mr
    let mut tmp = alloc<u8>(4096usize) in mr
    let mut pos1 = alloc<u8>(4096usize) in mr
    let mut pos2 = alloc<u8>(4096usize) in mr
    let mut pos1_len: usize = 0usize
    let mut pos2_len: usize = 0usize
    let mut pos_cnt: usize = 0usize

    let mut packets: usize = 200064usize // multiple of 64 (>= 200,000)
    let mut jobs: usize = 1usize
    let mut have_cmd: bool = false
    let mut cmd_len: usize = 0usize

    let mut ai: usize = 1usize
    while ai < argc {
      let nr: i64 = cli_arg_bytes(ai, tmp)
      if nr < 0i64 {
        stderr_str("phase_ssh: argument read error\n")
        return 2i32
      }
      let alen: usize = nr as usize

      if arg_eq(tmp, alen, "--no-color") {
        color = false
      } else if arg_eq(tmp, alen, "--help") || arg_eq(tmp, alen, "-h") {
        print_help(color)
        return 0i32
      } else if arg_eq(tmp, alen, "--packets") {
        ai = ai + 1usize
        if ai >= argc {
          stderr_str("phase_ssh: --packets requires a value\n")
          return 2i32
        }
        let vn: i64 = cli_arg_bytes(ai, tmp)
        let pv: i64 = if vn > 0i64 { parse_usize_ascii(tmp, vn as usize) } else { -1i64 }
        if pv < 64i64 || pv > 10000000i64 {
          stderr_str("phase_ssh: invalid --packets value\n")
          return 2i32
        }
        packets = pv as usize
      } else if arg_eq(tmp, alen, "--jobs") {
        ai = ai + 1usize
        if ai >= argc {
          stderr_str("phase_ssh: --jobs requires a value\n")
          return 2i32
        }
        let vn: i64 = cli_arg_bytes(ai, tmp)
        let jv: i64 = if vn > 0i64 { parse_usize_ascii(tmp, vn as usize) } else { -1i64 }
        if jv < 1i64 || jv > 64i64 {
          stderr_str("phase_ssh: invalid --jobs value\n")
          return 2i32
        }
        jobs = jv as usize
      } else if alen > 0usize && tmp[0usize] == 45u8 {
        stderr_str("phase_ssh: unknown flag\n")
        return 2i32
      } else if !have_cmd {
        if alen > 64usize {
          stderr_str("phase_ssh: unknown command\n")
          return 2i32
        }
        copy_bytes(cmd, 0usize, tmp, 0usize, alen)
        cmd_len = alen
        have_cmd = true
      } else {
        if pos_cnt == 0usize {
          copy_bytes(pos1, 0usize, tmp, 0usize, alen)
          pos1_len = alen
          pos_cnt = 1usize
        } else if pos_cnt == 1usize {
          copy_bytes(pos2, 0usize, tmp, 0usize, alen)
          pos2_len = alen
          pos_cnt = 2usize
        } else {
          stderr_str("phase_ssh: too many positional arguments\n")
          return 2i32
        }
      }
      ai = ai + 1usize
    }

    if !have_cmd {
      stderr_str("phase_ssh: missing command\n")
      return 2i32
    }

    if arg_eq(cmd, cmd_len, "selftest") {
      if pos_cnt != 0usize {
        stderr_str("phase_ssh selftest: unexpected positional argument\n")
        return 2i32
      }
      return run_selftest(color)
    }
    if arg_eq(cmd, cmd_len, "keygen-fp") {
      if pos_cnt != 1usize {
        stderr_str("phase_ssh keygen-fp: expected <keyfile>\n")
        return 2i32
      }
      return cmd_keygen_fp(pos1, pos1_len, color)
    }
    if arg_eq(cmd, cmd_len, "known-hosts") {
      if pos_cnt != 2usize {
        stderr_str("phase_ssh known-hosts: expected <known_hosts_file> <hostname>\n")
        return 2i32
      }
      return cmd_known_hosts(pos1, pos1_len, pos2, pos2_len, color)
    }
    if arg_eq(cmd, cmd_len, "packet-inspect") {
      if pos_cnt != 1usize {
        stderr_str("phase_ssh packet-inspect: expected <stream_file>\n")
        return 2i32
      }
      return cmd_inspect_stream(pos1, pos1_len, false, color)
    }
    if arg_eq(cmd, cmd_len, "terrapin-check") {
      if pos_cnt != 1usize {
        stderr_str("phase_ssh terrapin-check: expected <stream_file>\n")
        return 2i32
      }
      return cmd_inspect_stream(pos1, pos1_len, true, color)
    }
    if arg_eq(cmd, cmd_len, "bench") {
      if pos_cnt != 0usize {
        stderr_str("phase_ssh bench: unexpected positional argument\n")
        return 2i32
      }
      return run_bench(packets, jobs, color)
    }

    stderr_str("phase_ssh: unknown command\n")
    2i32
  }
}
