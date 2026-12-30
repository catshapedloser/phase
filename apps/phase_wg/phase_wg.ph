// phase_wg.ph - Pure-Phase Zero-Unsafe WireGuard + Noise_IKpsk2 VPN Protocol Engine
//
// Complete offline WireGuard protocol engine implemented from scratch in pure Phase:
//   1. RFC 7748 X25519 (Curve25519 constant-time Montgomery ladder + low-order key rejection)
//   2. RFC 7693 BLAKE2s (BLAKE2s-256, keyed BLAKE2s-128, HMAC-BLAKE2s, WireGuard KDF1/KDF2/KDF3)
//   3. RFC 8439 ChaCha20-Poly1305 AEAD & draft-irtf-cfrg-xchacha XChaCha20-Poly1305 (HChaCha20)
//   4. SipHash-2-4 (DoS-resistant index hash table + cookie token derivation)
//   5. Noise_IKpsk2 1-RTT Handshake: Type 1 Initiation (148 B), Type 2 Response (92 B),
//      Type 3 Cookie Reply (64 B), Type 4 Transport Data (>= 32 B), TAI64N monotonic replay check
//   6. RFC 6479 2048-bit Sliding-Window Anti-Replay Filter (exact 2048-bit ring, no bit-shifting)
//   7. IPv4 & IPv6 Cryptokey Routing (AllowedIPs path-compressed Patricia/Radix LPM)
//
// Zero external libraries. Zero `unsafe`. Pure ASCII source.
// Still leans on: phasec compiler + clang ARM64 linker + phase_rt runtime
// (CLI args, stdout/stderr, now_ns, lexical regions, par for GCD dispatch) +
// macOS libSystem POSIX syscalls (open, creat, lseek, read, write, close,
// safe std::env::env_is_nonempty and built-in mmap_*/write_bytes.
// SECURITY NOTICE: Engineering implementation in pure Phase; offline engine
// (no live UDP sockets) and not independently side-channel audited.

use std::env::env_is_nonempty
use std::fs::{open_ro, fstat_fields, read_fd_range, close_fd}

// ============================================================================
// 1. Constants & Fail-Closed Error Codes
// ============================================================================

const WG_OK: i32 = 0i32
const ERR_IO: i32 = -1i32
const ERR_TRUNCATED: i32 = -2i32
const ERR_BAD_TYPE: i32 = -3i32
const ERR_BAD_RESERVED: i32 = -4i32
const ERR_BAD_LENGTH: i32 = -5i32
const ERR_LOW_ORDER_KEY: i32 = -6i32
const ERR_BAD_AEAD_TAG: i32 = -7i32
const ERR_BAD_MAC1: i32 = -8i32
const ERR_BAD_MAC2: i32 = -9i32
const ERR_BAD_TIMESTAMP: i32 = -10i32
const ERR_STALE_TIMESTAMP: i32 = -11i32
const ERR_UNKNOWN_INDEX: i32 = -12i32
const ERR_COUNTER_WRAP: i32 = -13i32
const ERR_REPLAY_DUP: i32 = -14i32
const ERR_REPLAY_OLD: i32 = -15i32
const ERR_DISALLOWED_SRC_IP: i32 = -16i32
const ERR_NO_ROUTE: i32 = -17i32
const ERR_BAD_IP_PKT: i32 = -18i32
const ERR_BAD_PREFIX_LEN: i32 = -19i32
const ERR_NUL_BYTE: i32 = -20i32
const ERR_BAD_HEX: i32 = -21i32
const ERR_CAPACITY: i32 = -22i32
const ERR_INDEX_MISMATCH: i32 = -23i32
const ERR_BAD_PEER_STATIC: i32 = -24i32

// WireGuard Message Types & Exact Wire Sizes
const WG_TYPE_INIT: u8 = 1u8
const WG_TYPE_RESP: u8 = 2u8
const WG_TYPE_COOKIE: u8 = 3u8
const WG_TYPE_TRANSPORT: u8 = 4u8

const WG_INIT_LEN: usize = 148usize
const WG_RESP_LEN: usize = 92usize
const WG_COOKIE_LEN: usize = 64usize
const WG_TRANSPORT_MIN_LEN: usize = 32usize
const WG_MAX_FILE_BYTES: usize = 16777216usize

// WireGuard Counter & Replay Constants (RFC 6479)
// REJECT_AFTER_MESSAGES = 2^64 - 2^4 - 1 = 0xFFFFFFFFFFFFFFEF
const REJECT_AFTER_MESSAGES: u64 = 18446744073709551599u64
const REPLAY_WINDOW_BITS: u64 = 2048u64
const REPLAY_RING_WORDS: usize = 64usize
const REPLAY_RING_MASK: usize = 63usize

// Patricia / Index Table Sentinel & Hashing Constants
const NONE_U32: u32 = 4294967295u32
const FNV_OFFSET: u64 = 14695981039346656037u64
const FNV_PRIME: u64 = 1099511628211u64
const BENCH_SHARDS: usize = 120usize
const BENCH_PEERS: usize = 16usize
const IDX_TBL_CAP: usize = 64usize
const IDX_TBL_MASK: usize = 63usize

fn err_name(rc: i32) -> str {
  if rc == WG_OK { return "OK" }
  if rc == ERR_IO { return "ERR_IO" }
  if rc == ERR_TRUNCATED { return "ERR_TRUNCATED" }
  if rc == ERR_BAD_TYPE { return "ERR_BAD_TYPE" }
  if rc == ERR_BAD_RESERVED { return "ERR_BAD_RESERVED" }
  if rc == ERR_BAD_LENGTH { return "ERR_BAD_LENGTH" }
  if rc == ERR_LOW_ORDER_KEY { return "ERR_LOW_ORDER_KEY" }
  if rc == ERR_BAD_AEAD_TAG { return "ERR_BAD_AEAD_TAG" }
  if rc == ERR_BAD_MAC1 { return "ERR_BAD_MAC1" }
  if rc == ERR_BAD_MAC2 { return "ERR_BAD_MAC2" }
  if rc == ERR_BAD_TIMESTAMP { return "ERR_BAD_TIMESTAMP" }
  if rc == ERR_STALE_TIMESTAMP { return "ERR_STALE_TIMESTAMP" }
  if rc == ERR_UNKNOWN_INDEX { return "ERR_UNKNOWN_INDEX" }
  if rc == ERR_COUNTER_WRAP { return "ERR_COUNTER_WRAP" }
  if rc == ERR_REPLAY_DUP { return "ERR_REPLAY_DUP" }
  if rc == ERR_REPLAY_OLD { return "ERR_REPLAY_OLD" }
  if rc == ERR_DISALLOWED_SRC_IP { return "ERR_DISALLOWED_SRC_IP" }
  if rc == ERR_NO_ROUTE { return "ERR_NO_ROUTE" }
  if rc == ERR_BAD_IP_PKT { return "ERR_BAD_IP_PKT" }
  if rc == ERR_BAD_PREFIX_LEN { return "ERR_BAD_PREFIX_LEN" }
  if rc == ERR_NUL_BYTE { return "ERR_NUL_BYTE" }
  if rc == ERR_BAD_HEX { return "ERR_BAD_HEX" }
  if rc == ERR_CAPACITY { return "ERR_CAPACITY" }
  if rc == ERR_INDEX_MISMATCH { return "ERR_INDEX_MISMATCH" }
  if rc == ERR_BAD_PEER_STATIC { return "ERR_BAD_PEER_STATIC" }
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
  let mut i: usize = if cli_arg_count() < 0i64 { 1usize } else { 0usize }
  while i < n {
    stdout_write_byte(str_byte(s, i) as i64)
    i = i + 1usize
  }
  stdout_flush()
}

fn stderr_str(s: str) -> () {
  let n: usize = s.len()
  let rt: usize = if cli_arg_count() < 0i64 { 1usize } else { 0usize }
  let lim: usize = n + rt
  if lim == 0usize { return }
  region r {
    let mut b = alloc<u8>(lim) in r
    let mut i: usize = 0usize
    while i < lim {
      b[i] = str_byte(s, i)
      i = i + 1usize
    }
    let _w: i64 = write_stderr_bytes(&b[0usize..lim])
  }
}

fn stdout_esc(color: bool, seq: str) -> () {
  if !color { return }
  stdout_write_byte(27i64)
  stdout_str(seq)
}

fn stdout_u64(val: u64) -> () {
  region r {
    let mut b = alloc<u8>(24usize) in r
    let mut n: usize = 0usize
    if val == 0u64 {
      b[0usize] = 48u8
      n = 1usize
    } else {
      let mut tmp: u64 = val
      while tmp > 0u64 { n = n + 1usize; tmp = tmp / 10u64 }
      let mut v: u64 = val
      let mut i: usize = n
      while i > 0usize {
        i = i - 1usize
        b[i] = (48u64 + (v % 10u64)) as u8
        v = v / 10u64
      }
    }
    let _w: i64 = write_stdout_bytes(&b[0usize..n])
  }
}

fn stdout_fixed2(hundredths: u64) -> () {
  stdout_u64(hundredths / 100u64)
  let frac: u64 = hundredths % 100u64
  stdout_write_byte(46i64)
  stdout_write_byte((48u64 + (frac / 10u64)) as i64)
  stdout_write_byte((48u64 + (frac % 10u64)) as i64)
  stdout_flush()
}

fn write_u64_be(buf: &mut [u8], off: usize, v: u64) -> () {
  let n: usize = buf.len
  if off + 7usize < n {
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
    let mut b = alloc<u8>(16usize) in r
    let mut i: usize = 0usize
    let mut sh: u64 = 60u64
    while i < 16usize {
      let nib: u64 = (v >> sh) & 15u64
      b[i] = if nib < 10u64 { (48u64 + nib) as u8 } else { (87u64 + nib) as u8 }
      if sh >= 4u64 { sh = sh - 4u64 }
      i = i + 1usize
    }
    let _w: i64 = write_stdout_bytes(&b[0usize..16usize])
  }
}

fn load_le24(buf: &[u8], off: usize) -> u32 {
  let n: usize = buf.len
  if off + 2usize < n {
    return (buf[off] as u32) |
           ((buf[off + 1usize] as u32) << 8u32) |
           ((buf[off + 2usize] as u32) << 16u32)
  }
  0u32
}

fn load_le32(buf: &[u8], off: usize) -> u32 {
  let n: usize = buf.len
  if off + 3usize < n {
    return (buf[off] as u32) |
           ((buf[off + 1usize] as u32) << 8u32) |
           ((buf[off + 2usize] as u32) << 16u32) |
           ((buf[off + 3usize] as u32) << 24u32)
  }
  0u32
}

fn store_le32(buf: &mut [u8], off: usize, v: u32) -> () {
  let n: usize = buf.len
  if off + 3usize < n {
    buf[off] = (v & 255u32) as u8
    buf[off + 1usize] = ((v >> 8u32) & 255u32) as u8
    buf[off + 2usize] = ((v >> 16u32) & 255u32) as u8
    buf[off + 3usize] = ((v >> 24u32) & 255u32) as u8
  }
}

fn load_le64(buf: &[u8], off: usize) -> u64 {
  let n: usize = buf.len
  if off + 7usize < n {
    let lo: u64 = (buf[off] as u64) |
                  ((buf[off + 1usize] as u64) << 8u64) |
                  ((buf[off + 2usize] as u64) << 16u64) |
                  ((buf[off + 3usize] as u64) << 24u64)
    let hi: u64 = (buf[off + 4usize] as u64) |
                  ((buf[off + 5usize] as u64) << 8u64) |
                  ((buf[off + 6usize] as u64) << 16u64) |
                  ((buf[off + 7usize] as u64) << 24u64)
    return lo | (hi << 32u64)
  }
  0u64
}

fn store_le64(buf: &mut [u8], off: usize, v: u64) -> () {
  let n: usize = buf.len
  if off + 7usize < n {
    buf[off] = (v & 255u64) as u8
    buf[off + 1usize] = ((v >> 8u64) & 255u64) as u8
    buf[off + 2usize] = ((v >> 16u64) & 255u64) as u8
    buf[off + 3usize] = ((v >> 24u64) & 255u64) as u8
    buf[off + 4usize] = ((v >> 32u64) & 255u64) as u8
    buf[off + 5usize] = ((v >> 40u64) & 255u64) as u8
    buf[off + 6usize] = ((v >> 48u64) & 255u64) as u8
    buf[off + 7usize] = ((v >> 56u64) & 255u64) as u8
  }
}

fn load_be16(buf: &[u8], off: usize) -> u16 {
  let n: usize = buf.len
  if off + 1usize < n {
    return (((buf[off] as u16) << 8u16) | (buf[off + 1usize] as u16))
  }
  0u16
}

fn load_be32(buf: &[u8], off: usize) -> u32 {
  let n: usize = buf.len
  if off + 3usize < n {
    return (((buf[off] as u32) << 24u32) |
            ((buf[off + 1usize] as u32) << 16u32) |
            ((buf[off + 2usize] as u32) << 8u32) |
            (buf[off + 3usize] as u32))
  }
  0u32
}

fn load_be64(buf: &[u8], off: usize) -> u64 {
  let n: usize = buf.len
  if off + 7usize < n {
    let hi: u64 = ((buf[off] as u64) << 24u64) |
                  ((buf[off + 1usize] as u64) << 16u64) |
                  ((buf[off + 2usize] as u64) << 8u64) |
                  (buf[off + 3usize] as u64)
    let lo: u64 = ((buf[off + 4usize] as u64) << 24u64) |
                  ((buf[off + 5usize] as u64) << 16u64) |
                  ((buf[off + 6usize] as u64) << 8u64) |
                  (buf[off + 7usize] as u64)
    return (hi << 32u64) | lo
  }
  0u64
}

fn store_be16(buf: &mut [u8], off: usize, v: u16) -> () {
  let n: usize = buf.len
  if off + 1usize < n {
    buf[off] = ((v >> 8u16) & 255u16) as u8
    buf[off + 1usize] = (v & 255u16) as u8
  }
}

fn store_be32(buf: &mut [u8], off: usize, v: u32) -> () {
  let n: usize = buf.len
  if off + 3usize < n {
    buf[off] = ((v >> 24u32) & 255u32) as u8
    buf[off + 1usize] = ((v >> 16u32) & 255u32) as u8
    buf[off + 2usize] = ((v >> 8u32) & 255u32) as u8
    buf[off + 3usize] = (v & 255u32) as u8
  }
}

fn rotl64(x: u64, n: u64) -> u64 {
  (x << n) | (x >> (64u64 - n))
}

fn copy_bytes(dst: &mut [u8], doff: usize, src: &[u8], soff: usize, len: usize) -> () {
  if doff + len <= dst.len && soff + len <= src.len {
    for i in 0usize..len {
      dst[doff + i] = src[soff + i]
    }
  }
}

fn copy_str(dst: &mut [u8], doff: usize, s: str) -> usize {
  let n: usize = s.len()
  if doff + n <= dst.len {
    for i in 0usize..n {
      dst[doff + i] = str_byte(s, i)
    }
  }
  n
}

fn zero_bytes(dst: &mut [u8], off: usize, len: usize) -> () {
  if off + len <= dst.len {
    for i in 0usize..len { dst[off + i] = 0u8 }
  }
}

// Constant-time byte comparison for AEAD tags, MAC1, MAC2, and static keys
fn ct_eq_bytes(a: &[u8], aoff: usize, b: &[u8], boff: usize, n: usize) -> bool {
  if aoff + n > a.len || boff + n > b.len { return false }
  let mut diff: u32 = 0u32
  for i in 0usize..n {
    diff = diff | ((a[aoff + i] ^ b[boff + i]) as u32)
  }
  diff == 0u32
}

fn ct_is_all_zero(buf: &[u8], off: usize, n: usize) -> bool {
  if off + n > buf.len { return false }
  let mut acc: u32 = 0u32
  for i in 0usize..n {
    acc = acc | (buf[off + i] as u32)
  }
  acc == 0u32
}

fn fnv1a_byte(h: u64, b: u8) -> u64 {
  wrapping_mul(h ^ (b as u64), FNV_PRIME)
}

fn fnv1a_bytes(h_in: u64, buf: &[u8], off: usize, len: usize) -> u64 {
  let mut h: u64 = h_in
  if off + len <= buf.len {
    for i in 0usize..len {
      h = wrapping_mul(h ^ (buf[off + i] as u64), FNV_PRIME)
    }
  }
  h
}

fn fnv1a_u32(h_in: u64, v: u32) -> u64 {
  let mut h: u64 = fnv1a_byte(h_in, ((v >> 24u32) & 255u32) as u8)
  h = fnv1a_byte(h, ((v >> 16u32) & 255u32) as u8)
  h = fnv1a_byte(h, ((v >> 8u32) & 255u32) as u8)
  fnv1a_byte(h, (v & 255u32) as u8)
}

fn fnv1a_u64(h_in: u64, v: u64) -> u64 {
  let h1: u64 = fnv1a_u32(h_in, ((v >> 32u64) & 0xFFFFFFFFu64) as u32)
  fnv1a_u32(h1, (v & 0xFFFFFFFFu64) as u32)
}

fn splitmix64(x: u64) -> u64 {
  let mut z: u64 = wrapping_add(x, 11400714819323198485u64)
  z = wrapping_mul(z ^ (z >> 30u64), 13787848793156543929u64)
  z = wrapping_mul(z ^ (z >> 27u64), 10723151780598845931u64)
  z ^ (z >> 31u64)
}

fn hex_val(ch: u8) -> i32 {
  if ch >= 48u8 && ch <= 57u8 { return (ch - 48u8) as i32 }
  if ch >= 97u8 && ch <= 102u8 { return (ch - 87u8) as i32 }
  if ch >= 65u8 && ch <= 70u8 { return (ch - 55u8) as i32 }
  -1i32
}

fn decode_hex_buf_strict(src: &[u8], slen: usize, out: &mut [u8], cap: usize, out_len: &mut [usize]) -> i32 {
  out_len[0usize] = 0usize
  if slen == 0usize { return ERR_BAD_HEX }
  let mut w: usize = 0usize
  let mut have_hi: bool = false
  let mut hi_v: u32 = 0u32
  for i in 0usize..slen {
    let ch: u8 = src[i]
    if ch == 0u8 { return ERR_NUL_BYTE }
    if ch == 32u8 || ch == 10u8 || ch == 13u8 || ch == 9u8 { continue }
    let hv: i32 = hex_val(ch)
    if hv < 0i32 { return ERR_BAD_HEX }
    if !have_hi {
      hi_v = hv as u32
      have_hi = true
    } else {
      if w >= cap { return ERR_CAPACITY }
      out[w] = ((hi_v << 4u32) | (hv as u32)) as u8
      w = w + 1usize
      have_hi = false
    }
  }
  if have_hi || w == 0usize { return ERR_BAD_HEX }
  out_len[0usize] = w
  WG_OK
}

fn arg_eq(buf: &[u8], len: usize, lit: str) -> bool {
  if len != lit.len() { return false }
  for i in 0usize..len {
    if buf[i] != str_byte(lit, i) { return false }
  }
  true
}

fn parse_usize_ascii(buf: &[u8], len: usize) -> i64 {
  if len == 0usize || len > 18usize { return -1i64 }
  let mut acc: i64 = 0i64
  for i in 0usize..len {
    let c: u8 = buf[i]
    if c < 48u8 || c > 57u8 { return -1i64 }
    acc = acc * 10i64 + ((c - 48u8) as i64)
  }
  acc
}

fn read_file_strict(path_buf: &[u8], path_len: usize, out: &mut [u8], out_len: &mut [usize]) -> i32 {
  out_len[0usize] = 0usize
  if path_len == 0usize || path_len >= 4095usize || path_len > path_buf.len() { return ERR_IO }
  for i in 0usize..path_len {
    if path_buf[i] == 0u8 { return ERR_NUL_BYTE }
  }
  let fd: i32 = open_ro(&path_buf[0usize..path_len])
  if fd < 0i32 { return ERR_IO }
  let mut st_f: [u64; 8] = [0u64; 8]
  if fstat_fields(fd, &mut st_f) != 0i32 || (st_f[1usize] & 61440u64) == 16384u64 || (st_f[4usize] as usize) > out.len() {
    let _c: i32 = close_fd(fd)
    return ERR_IO
  }
  let want: usize = st_f[4usize] as usize
  let mut got: usize = 0usize
  while got < want {
    let n: i64 = read_fd_range(fd, &mut out[got..want], want - got)
    if n <= 0i64 {
      let _c: i32 = close_fd(fd)
      return ERR_IO
    }
    got = got + (n as usize)
  }
  let _c: i32 = close_fd(fd)
  out_len[0usize] = got
  WG_OK
}

fn write_file_strict(path_buf: &[u8], path_len: usize, data: &[u8], dlen: usize) -> i32 {
  if path_len == 0usize || path_len >= 4095usize || path_len > path_buf.len() || dlen > data.len() { return ERR_IO }
  for i in 0usize..path_len {
    if path_buf[i] == 0u8 { return ERR_NUL_BYTE }
  }
  if write_bytes(bytes_to_str(path_buf, path_len), &data[0usize..dlen]) != (dlen as i64) { return ERR_IO }
  WG_OK
}

// ============================================================================
// 3. RFC 7748 X25519 (Curve25519 Constant-Time Montgomery Ladder)
//    10-limb signed radix-2^25.5 (26/25-bit Ref10) register arithmetic mod 2^255 - 19
//    Zero checked BCEs, 100-mul fe_mul, 65-mul fe_sq, 10-mul fe_mul121666, 11-mul fe_invert
// ============================================================================

fn fe_frombytes(h: &mut [i64], s: &[u8], off: usize) -> () {
  if h.len < 16usize || off + 32usize > s.len { return }
  if h.len >= 16usize {
    let mut h0: i64 = load_le32(s, off) as i64
    let mut h1: i64 = (load_le24(s, off + 4usize) as i64) << 6i64
    let mut h2: i64 = (load_le24(s, off + 7usize) as i64) << 5i64
    let mut h3: i64 = (load_le24(s, off + 10usize) as i64) << 3i64
    let mut h4: i64 = (load_le24(s, off + 13usize) as i64) << 2i64
    let mut h5: i64 = load_le32(s, off + 16usize) as i64
    let mut h6: i64 = (load_le24(s, off + 20usize) as i64) << 7i64
    let mut h7: i64 = (load_le24(s, off + 23usize) as i64) << 5i64
    let mut h8: i64 = (load_le24(s, off + 26usize) as i64) << 4i64
    let mut h9: i64 = ((load_le24(s, off + 29usize) & 0x7fffffu32) as i64) << 2i64
    let carry0: i64 = (h0 + 33554432i64) >> 26i64; h1 = h1 + carry0; h0 = h0 - (carry0 << 26i64)
    let carry4: i64 = (h4 + 33554432i64) >> 26i64; h5 = h5 + carry4; h4 = h4 - (carry4 << 26i64)
    let carry1: i64 = (h1 + 16777216i64) >> 25i64; h2 = h2 + carry1; h1 = h1 - (carry1 << 25i64)
    let carry5: i64 = (h5 + 16777216i64) >> 25i64; h6 = h6 + carry5; h5 = h5 - (carry5 << 25i64)
    let carry2: i64 = (h2 + 33554432i64) >> 26i64; h3 = h3 + carry2; h2 = h2 - (carry2 << 26i64)
    let carry6: i64 = (h6 + 33554432i64) >> 26i64; h7 = h7 + carry6; h6 = h6 - (carry6 << 26i64)
    let carry3: i64 = (h3 + 16777216i64) >> 25i64; h4 = h4 + carry3; h3 = h3 - (carry3 << 25i64)
    let carry7: i64 = (h7 + 16777216i64) >> 25i64; h8 = h8 + carry7; h7 = h7 - (carry7 << 25i64)
    let carry4b: i64 = (h4 + 33554432i64) >> 26i64; h5 = h5 + carry4b; h4 = h4 - (carry4b << 26i64)
    let carry8: i64 = (h8 + 33554432i64) >> 26i64; h9 = h9 + carry8; h8 = h8 - (carry8 << 26i64)
    let carry9: i64 = (h9 + 16777216i64) >> 25i64; h0 = h0 + carry9 * 19i64; h9 = h9 - (carry9 << 25i64)
    let carry0b: i64 = (h0 + 33554432i64) >> 26i64; h1 = h1 + carry0b; h0 = h0 - (carry0b << 26i64)
    h[0usize] = h0; h[1usize] = h1; h[2usize] = h2; h[3usize] = h3; h[4usize] = h4
    h[5usize] = h5; h[6usize] = h6; h[7usize] = h7; h[8usize] = h8; h[9usize] = h9
  }
}

fn fe_tobytes(s: &mut [u8], off: usize, h: &[i64]) -> () {
  if h.len < 16usize { return }
  let slen: usize = s.len
  if h.len >= 16usize && off + 31usize < slen {
    let mut h0: i64 = h[0usize]; let mut h1: i64 = h[1usize]; let mut h2: i64 = h[2usize]
    let mut h3: i64 = h[3usize]; let mut h4: i64 = h[4usize]; let mut h5: i64 = h[5usize]
    let mut h6: i64 = h[6usize]; let mut h7: i64 = h[7usize]; let mut h8: i64 = h[8usize]
    let mut h9: i64 = h[9usize]
    let mut q: i64 = (19i64 * h9 + 16777216i64) >> 25i64
    q = (h0 + q) >> 26i64
    q = (h1 + q) >> 25i64
    q = (h2 + q) >> 26i64
    q = (h3 + q) >> 25i64
    q = (h4 + q) >> 26i64
    q = (h5 + q) >> 25i64
    q = (h6 + q) >> 26i64
    q = (h7 + q) >> 25i64
    q = (h8 + q) >> 26i64
    q = (h9 + q) >> 25i64
    h0 = h0 + 19i64 * q
    let c0: i64 = h0 >> 26i64; h1 = h1 + c0; h0 = h0 - (c0 << 26i64)
    let c1: i64 = h1 >> 25i64; h2 = h2 + c1; h1 = h1 - (c1 << 25i64)
    let c2: i64 = h2 >> 26i64; h3 = h3 + c2; h2 = h2 - (c2 << 26i64)
    let c3: i64 = h3 >> 25i64; h4 = h4 + c3; h3 = h3 - (c3 << 25i64)
    let c4: i64 = h4 >> 26i64; h5 = h5 + c4; h4 = h4 - (c4 << 26i64)
    let c5: i64 = h5 >> 25i64; h6 = h6 + c5; h5 = h5 - (c5 << 25i64)
    let c6: i64 = h6 >> 26i64; h7 = h7 + c6; h6 = h6 - (c6 << 26i64)
    let c7: i64 = h7 >> 25i64; h8 = h8 + c7; h7 = h7 - (c7 << 25i64)
    let c8: i64 = h8 >> 26i64; h9 = h9 + c8; h8 = h8 - (c8 << 26i64)
    let c9: i64 = h9 >> 25i64; h9 = h9 - (c9 << 25i64)

    s[off] = (h0 & 255i64) as u8
    s[off + 1usize] = ((h0 >> 8i64) & 255i64) as u8
    s[off + 2usize] = ((h0 >> 16i64) & 255i64) as u8
    s[off + 3usize] = (((h0 >> 24i64) | (h1 << 2i64)) & 255i64) as u8
    s[off + 4usize] = ((h1 >> 6i64) & 255i64) as u8
    s[off + 5usize] = ((h1 >> 14i64) & 255i64) as u8
    s[off + 6usize] = (((h1 >> 22i64) | (h2 << 3i64)) & 255i64) as u8
    s[off + 7usize] = ((h2 >> 5i64) & 255i64) as u8
    s[off + 8usize] = ((h2 >> 13i64) & 255i64) as u8
    s[off + 9usize] = (((h2 >> 21i64) | (h3 << 5i64)) & 255i64) as u8
    s[off + 10usize] = ((h3 >> 3i64) & 255i64) as u8
    s[off + 11usize] = ((h3 >> 11i64) & 255i64) as u8
    s[off + 12usize] = (((h3 >> 19i64) | (h4 << 6i64)) & 255i64) as u8
    s[off + 13usize] = ((h4 >> 2i64) & 255i64) as u8
    s[off + 14usize] = ((h4 >> 10i64) & 255i64) as u8
    s[off + 15usize] = ((h4 >> 18i64) & 255i64) as u8
    s[off + 16usize] = (h5 & 255i64) as u8
    s[off + 17usize] = ((h5 >> 8i64) & 255i64) as u8
    s[off + 18usize] = ((h5 >> 16i64) & 255i64) as u8
    s[off + 19usize] = (((h5 >> 24i64) | (h6 << 1i64)) & 255i64) as u8
    s[off + 20usize] = ((h6 >> 7i64) & 255i64) as u8
    s[off + 21usize] = ((h6 >> 15i64) & 255i64) as u8
    s[off + 22usize] = (((h6 >> 23i64) | (h7 << 3i64)) & 255i64) as u8
    s[off + 23usize] = ((h7 >> 5i64) & 255i64) as u8
    s[off + 24usize] = ((h7 >> 13i64) & 255i64) as u8
    s[off + 25usize] = (((h7 >> 21i64) | (h8 << 4i64)) & 255i64) as u8
    s[off + 26usize] = ((h8 >> 4i64) & 255i64) as u8
    s[off + 27usize] = ((h8 >> 12i64) & 255i64) as u8
    s[off + 28usize] = (((h8 >> 20i64) | (h9 << 6i64)) & 255i64) as u8
    s[off + 29usize] = ((h9 >> 2i64) & 255i64) as u8
    s[off + 30usize] = ((h9 >> 10i64) & 255i64) as u8
    s[off + 31usize] = ((h9 >> 18i64) & 255i64) as u8
  }
}

fn fe_mul(h: &mut [i64], f: &[i64], g: &[i64]) -> () {
  if h.len < 16usize || f.len < 16usize || g.len < 16usize { return }
  if h.len >= 16usize && f.len >= 16usize && g.len >= 16usize {
    let f0: i64 = f[0usize]; let f1: i64 = f[1usize]; let f2: i64 = f[2usize]; let f3: i64 = f[3usize]; let f4: i64 = f[4usize]
    let f5: i64 = f[5usize]; let f6: i64 = f[6usize]; let f7: i64 = f[7usize]; let f8: i64 = f[8usize]; let f9: i64 = f[9usize]
    let g0: i64 = g[0usize]; let g1: i64 = g[1usize]; let g2: i64 = g[2usize]; let g3: i64 = g[3usize]; let g4: i64 = g[4usize]
    let g5: i64 = g[5usize]; let g6: i64 = g[6usize]; let g7: i64 = g[7usize]; let g8: i64 = g[8usize]; let g9: i64 = g[9usize]

    let g1_19: i64 = 19i64 * g1; let g2_19: i64 = 19i64 * g2; let g3_19: i64 = 19i64 * g3
    let g4_19: i64 = 19i64 * g4; let g5_19: i64 = 19i64 * g5; let g6_19: i64 = 19i64 * g6
    let g7_19: i64 = 19i64 * g7; let g8_19: i64 = 19i64 * g8; let g9_19: i64 = 19i64 * g9
    let f1_2: i64 = 2i64 * f1; let f3_2: i64 = 2i64 * f3; let f5_2: i64 = 2i64 * f5
    let f7_2: i64 = 2i64 * f7; let f9_2: i64 = 2i64 * f9

    let mut h0: i64 = f0*g0 + f1_2*g9_19 + f2*g8_19 + f3_2*g7_19 + f4*g6_19 + f5_2*g5_19 + f6*g4_19 + f7_2*g3_19 + f8*g2_19 + f9_2*g1_19
    let mut h1: i64 = f0*g1 + f1*g0 + f2*g9_19 + f3*g8_19 + f4*g7_19 + f5*g6_19 + f6*g5_19 + f7*g4_19 + f8*g3_19 + f9*g2_19
    let mut h2: i64 = f0*g2 + f1_2*g1 + f2*g0 + f3_2*g9_19 + f4*g8_19 + f5_2*g7_19 + f6*g6_19 + f7_2*g5_19 + f8*g4_19 + f9_2*g3_19
    let mut h3: i64 = f0*g3 + f1*g2 + f2*g1 + f3*g0 + f4*g9_19 + f5*g8_19 + f6*g7_19 + f7*g6_19 + f8*g5_19 + f9*g4_19
    let mut h4: i64 = f0*g4 + f1_2*g3 + f2*g2 + f3_2*g1 + f4*g0 + f5_2*g9_19 + f6*g8_19 + f7_2*g7_19 + f8*g6_19 + f9_2*g5_19
    let mut h5: i64 = f0*g5 + f1*g4 + f2*g3 + f3*g2 + f4*g1 + f5*g0 + f6*g9_19 + f7*g8_19 + f8*g7_19 + f9*g6_19
    let mut h6: i64 = f0*g6 + f1_2*g5 + f2*g4 + f3_2*g3 + f4*g2 + f5_2*g1 + f6*g0 + f7_2*g9_19 + f8*g8_19 + f9_2*g7_19
    let mut h7: i64 = f0*g7 + f1*g6 + f2*g5 + f3*g4 + f4*g3 + f5*g2 + f6*g1 + f7*g0 + f8*g9_19 + f9*g8_19
    let mut h8: i64 = f0*g8 + f1_2*g7 + f2*g6 + f3_2*g5 + f4*g4 + f5_2*g3 + f6*g2 + f7_2*g1 + f8*g0 + f9_2*g9_19
    let mut h9: i64 = f0*g9 + f1*g8 + f2*g7 + f3*g6 + f4*g5 + f5*g4 + f6*g3 + f7*g2 + f8*g1 + f9*g0

    let carry0: i64 = (h0 + 33554432i64) >> 26i64; h1 = h1 + carry0; h0 = h0 - (carry0 << 26i64)
    let carry4: i64 = (h4 + 33554432i64) >> 26i64; h5 = h5 + carry4; h4 = h4 - (carry4 << 26i64)
    let carry1: i64 = (h1 + 16777216i64) >> 25i64; h2 = h2 + carry1; h1 = h1 - (carry1 << 25i64)
    let carry5: i64 = (h5 + 16777216i64) >> 25i64; h6 = h6 + carry5; h5 = h5 - (carry5 << 25i64)
    let carry2: i64 = (h2 + 33554432i64) >> 26i64; h3 = h3 + carry2; h2 = h2 - (carry2 << 26i64)
    let carry6: i64 = (h6 + 33554432i64) >> 26i64; h7 = h7 + carry6; h6 = h6 - (carry6 << 26i64)
    let carry3: i64 = (h3 + 16777216i64) >> 25i64; h4 = h4 + carry3; h3 = h3 - (carry3 << 25i64)
    let carry7: i64 = (h7 + 16777216i64) >> 25i64; h8 = h8 + carry7; h7 = h7 - (carry7 << 25i64)
    let carry4b: i64 = (h4 + 33554432i64) >> 26i64; h5 = h5 + carry4b; h4 = h4 - (carry4b << 26i64)
    let carry8: i64 = (h8 + 33554432i64) >> 26i64; h9 = h9 + carry8; h8 = h8 - (carry8 << 26i64)
    let carry9: i64 = (h9 + 16777216i64) >> 25i64; h0 = h0 + carry9 * 19i64; h9 = h9 - (carry9 << 25i64)
    let carry0b: i64 = (h0 + 33554432i64) >> 26i64; h1 = h1 + carry0b; h0 = h0 - (carry0b << 26i64)

    h[0usize] = h0; h[1usize] = h1; h[2usize] = h2; h[3usize] = h3; h[4usize] = h4
    h[5usize] = h5; h[6usize] = h6; h[7usize] = h7; h[8usize] = h8; h[9usize] = h9
  }
}

fn fe_mul_in(f: &mut [i64], g: &[i64]) -> () {
  if f.len < 16usize || g.len < 16usize { return }
  if f.len >= 16usize && g.len >= 16usize {
    let f0: i64 = f[0usize]; let f1: i64 = f[1usize]; let f2: i64 = f[2usize]; let f3: i64 = f[3usize]; let f4: i64 = f[4usize]
    let f5: i64 = f[5usize]; let f6: i64 = f[6usize]; let f7: i64 = f[7usize]; let f8: i64 = f[8usize]; let f9: i64 = f[9usize]
    let g0: i64 = g[0usize]; let g1: i64 = g[1usize]; let g2: i64 = g[2usize]; let g3: i64 = g[3usize]; let g4: i64 = g[4usize]
    let g5: i64 = g[5usize]; let g6: i64 = g[6usize]; let g7: i64 = g[7usize]; let g8: i64 = g[8usize]; let g9: i64 = g[9usize]

    let g1_19: i64 = 19i64 * g1; let g2_19: i64 = 19i64 * g2; let g3_19: i64 = 19i64 * g3
    let g4_19: i64 = 19i64 * g4; let g5_19: i64 = 19i64 * g5; let g6_19: i64 = 19i64 * g6
    let g7_19: i64 = 19i64 * g7; let g8_19: i64 = 19i64 * g8; let g9_19: i64 = 19i64 * g9
    let f1_2: i64 = 2i64 * f1; let f3_2: i64 = 2i64 * f3; let f5_2: i64 = 2i64 * f5
    let f7_2: i64 = 2i64 * f7; let f9_2: i64 = 2i64 * f9

    let mut h0: i64 = f0*g0 + f1_2*g9_19 + f2*g8_19 + f3_2*g7_19 + f4*g6_19 + f5_2*g5_19 + f6*g4_19 + f7_2*g3_19 + f8*g2_19 + f9_2*g1_19
    let mut h1: i64 = f0*g1 + f1*g0 + f2*g9_19 + f3*g8_19 + f4*g7_19 + f5*g6_19 + f6*g5_19 + f7*g4_19 + f8*g3_19 + f9*g2_19
    let mut h2: i64 = f0*g2 + f1_2*g1 + f2*g0 + f3_2*g9_19 + f4*g8_19 + f5_2*g7_19 + f6*g6_19 + f7_2*g5_19 + f8*g4_19 + f9_2*g3_19
    let mut h3: i64 = f0*g3 + f1*g2 + f2*g1 + f3*g0 + f4*g9_19 + f5*g8_19 + f6*g7_19 + f7*g6_19 + f8*g5_19 + f9*g4_19
    let mut h4: i64 = f0*g4 + f1_2*g3 + f2*g2 + f3_2*g1 + f4*g0 + f5_2*g9_19 + f6*g8_19 + f7_2*g7_19 + f8*g6_19 + f9_2*g5_19
    let mut h5: i64 = f0*g5 + f1*g4 + f2*g3 + f3*g2 + f4*g1 + f5*g0 + f6*g9_19 + f7*g8_19 + f8*g7_19 + f9*g6_19
    let mut h6: i64 = f0*g6 + f1_2*g5 + f2*g4 + f3_2*g3 + f4*g2 + f5_2*g1 + f6*g0 + f7_2*g9_19 + f8*g8_19 + f9_2*g7_19
    let mut h7: i64 = f0*g7 + f1*g6 + f2*g5 + f3*g4 + f4*g3 + f5*g2 + f6*g1 + f7*g0 + f8*g9_19 + f9*g8_19
    let mut h8: i64 = f0*g8 + f1_2*g7 + f2*g6 + f3_2*g5 + f4*g4 + f5_2*g3 + f6*g2 + f7_2*g1 + f8*g0 + f9_2*g9_19
    let mut h9: i64 = f0*g9 + f1*g8 + f2*g7 + f3*g6 + f4*g5 + f5*g4 + f6*g3 + f7*g2 + f8*g1 + f9*g0

    let carry0: i64 = (h0 + 33554432i64) >> 26i64; h1 = h1 + carry0; h0 = h0 - (carry0 << 26i64)
    let carry4: i64 = (h4 + 33554432i64) >> 26i64; h5 = h5 + carry4; h4 = h4 - (carry4 << 26i64)
    let carry1: i64 = (h1 + 16777216i64) >> 25i64; h2 = h2 + carry1; h1 = h1 - (carry1 << 25i64)
    let carry5: i64 = (h5 + 16777216i64) >> 25i64; h6 = h6 + carry5; h5 = h5 - (carry5 << 25i64)
    let carry2: i64 = (h2 + 33554432i64) >> 26i64; h3 = h3 + carry2; h2 = h2 - (carry2 << 26i64)
    let carry6: i64 = (h6 + 33554432i64) >> 26i64; h7 = h7 + carry6; h6 = h6 - (carry6 << 26i64)
    let carry3: i64 = (h3 + 16777216i64) >> 25i64; h4 = h4 + carry3; h3 = h3 - (carry3 << 25i64)
    let carry7: i64 = (h7 + 16777216i64) >> 25i64; h8 = h8 + carry7; h7 = h7 - (carry7 << 25i64)
    let carry4b: i64 = (h4 + 33554432i64) >> 26i64; h5 = h5 + carry4b; h4 = h4 - (carry4b << 26i64)
    let carry8: i64 = (h8 + 33554432i64) >> 26i64; h9 = h9 + carry8; h8 = h8 - (carry8 << 26i64)
    let carry9: i64 = (h9 + 16777216i64) >> 25i64; h0 = h0 + carry9 * 19i64; h9 = h9 - (carry9 << 25i64)
    let carry0b: i64 = (h0 + 33554432i64) >> 26i64; h1 = h1 + carry0b; h0 = h0 - (carry0b << 26i64)

    f[0usize] = h0; f[1usize] = h1; f[2usize] = h2; f[3usize] = h3; f[4usize] = h4
    f[5usize] = h5; f[6usize] = h6; f[7usize] = h7; f[8usize] = h8; f[9usize] = h9
  }
}

fn fe_sq(h: &mut [i64], f: &[i64]) -> () {
  if h.len < 16usize || f.len < 16usize { return }
  if h.len >= 16usize && f.len >= 16usize {
    let f0: i64 = f[0usize]; let f1: i64 = f[1usize]; let f2: i64 = f[2usize]; let f3: i64 = f[3usize]; let f4: i64 = f[4usize]
    let f5: i64 = f[5usize]; let f6: i64 = f[6usize]; let f7: i64 = f[7usize]; let f8: i64 = f[8usize]; let f9: i64 = f[9usize]

    let f0_2: i64 = 2i64 * f0; let f1_2: i64 = 2i64 * f1; let f2_2: i64 = 2i64 * f2
    let f3_2: i64 = 2i64 * f3; let f4_2: i64 = 2i64 * f4; let f5_2: i64 = 2i64 * f5
    let f6_2: i64 = 2i64 * f6; let f7_2: i64 = 2i64 * f7
    let f5_38: i64 = 38i64 * f5; let f6_19: i64 = 19i64 * f6; let f7_38: i64 = 38i64 * f7
    let f8_19: i64 = 19i64 * f8; let f9_38: i64 = 38i64 * f9

    let mut h0: i64 = f0*f0 + f1_2*f9_38 + f2_2*f8_19 + f3_2*f7_38 + f4_2*f6_19 + f5*f5_38
    let mut h1: i64 = f0_2*f1 + f2*f9_38 + f3_2*f8_19 + f4*f7_38 + f5_2*f6_19
    let mut h2: i64 = f0_2*f2 + f1_2*f1 + f3_2*f9_38 + f4_2*f8_19 + f5_2*f7_38 + f6*f6_19
    let mut h3: i64 = f0_2*f3 + f1_2*f2 + f4*f9_38 + f5_2*f8_19 + f6*f7_38
    let mut h4: i64 = f0_2*f4 + f1_2*f3_2 + f2*f2 + f5_2*f9_38 + f6_2*f8_19 + f7*f7_38
    let mut h5: i64 = f0_2*f5 + f1_2*f4 + f2_2*f3 + f6*f9_38 + f7_2*f8_19
    let mut h6: i64 = f0_2*f6 + f1_2*f5_2 + f2_2*f4 + f3_2*f3 + f7_2*f9_38 + f8*f8_19
    let mut h7: i64 = f0_2*f7 + f1_2*f6 + f2_2*f5 + f3_2*f4 + f8*f9_38
    let mut h8: i64 = f0_2*f8 + f1_2*f7_2 + f2_2*f6 + f3_2*f5_2 + f4*f4 + f9*f9_38
    let mut h9: i64 = f0_2*f9 + f1_2*f8 + f2_2*f7 + f3_2*f6 + f4_2*f5

    let carry0: i64 = (h0 + 33554432i64) >> 26i64; h1 = h1 + carry0; h0 = h0 - (carry0 << 26i64)
    let carry4: i64 = (h4 + 33554432i64) >> 26i64; h5 = h5 + carry4; h4 = h4 - (carry4 << 26i64)
    let carry1: i64 = (h1 + 16777216i64) >> 25i64; h2 = h2 + carry1; h1 = h1 - (carry1 << 25i64)
    let carry5: i64 = (h5 + 16777216i64) >> 25i64; h6 = h6 + carry5; h5 = h5 - (carry5 << 25i64)
    let carry2: i64 = (h2 + 33554432i64) >> 26i64; h3 = h3 + carry2; h2 = h2 - (carry2 << 26i64)
    let carry6: i64 = (h6 + 33554432i64) >> 26i64; h7 = h7 + carry6; h6 = h6 - (carry6 << 26i64)
    let carry3: i64 = (h3 + 16777216i64) >> 25i64; h4 = h4 + carry3; h3 = h3 - (carry3 << 25i64)
    let carry7: i64 = (h7 + 16777216i64) >> 25i64; h8 = h8 + carry7; h7 = h7 - (carry7 << 25i64)
    let carry4b: i64 = (h4 + 33554432i64) >> 26i64; h5 = h5 + carry4b; h4 = h4 - (carry4b << 26i64)
    let carry8: i64 = (h8 + 33554432i64) >> 26i64; h9 = h9 + carry8; h8 = h8 - (carry8 << 26i64)
    let carry9: i64 = (h9 + 16777216i64) >> 25i64; h0 = h0 + carry9 * 19i64; h9 = h9 - (carry9 << 25i64)
    let carry0b: i64 = (h0 + 33554432i64) >> 26i64; h1 = h1 + carry0b; h0 = h0 - (carry0b << 26i64)

    h[0usize] = h0; h[1usize] = h1; h[2usize] = h2; h[3usize] = h3; h[4usize] = h4
    h[5usize] = h5; h[6usize] = h6; h[7usize] = h7; h[8usize] = h8; h[9usize] = h9
  }
}

fn fe_sq_in(f: &mut [i64]) -> () {
  if f.len < 16usize { return }
  if f.len >= 16usize {
    let f0: i64 = f[0usize]; let f1: i64 = f[1usize]; let f2: i64 = f[2usize]; let f3: i64 = f[3usize]; let f4: i64 = f[4usize]
    let f5: i64 = f[5usize]; let f6: i64 = f[6usize]; let f7: i64 = f[7usize]; let f8: i64 = f[8usize]; let f9: i64 = f[9usize]

    let f0_2: i64 = 2i64 * f0; let f1_2: i64 = 2i64 * f1; let f2_2: i64 = 2i64 * f2
    let f3_2: i64 = 2i64 * f3; let f4_2: i64 = 2i64 * f4; let f5_2: i64 = 2i64 * f5
    let f6_2: i64 = 2i64 * f6; let f7_2: i64 = 2i64 * f7
    let f5_38: i64 = 38i64 * f5; let f6_19: i64 = 19i64 * f6; let f7_38: i64 = 38i64 * f7
    let f8_19: i64 = 19i64 * f8; let f9_38: i64 = 38i64 * f9

    let mut h0: i64 = f0*f0 + f1_2*f9_38 + f2_2*f8_19 + f3_2*f7_38 + f4_2*f6_19 + f5*f5_38
    let mut h1: i64 = f0_2*f1 + f2*f9_38 + f3_2*f8_19 + f4*f7_38 + f5_2*f6_19
    let mut h2: i64 = f0_2*f2 + f1_2*f1 + f3_2*f9_38 + f4_2*f8_19 + f5_2*f7_38 + f6*f6_19
    let mut h3: i64 = f0_2*f3 + f1_2*f2 + f4*f9_38 + f5_2*f8_19 + f6*f7_38
    let mut h4: i64 = f0_2*f4 + f1_2*f3_2 + f2*f2 + f5_2*f9_38 + f6_2*f8_19 + f7*f7_38
    let mut h5: i64 = f0_2*f5 + f1_2*f4 + f2_2*f3 + f6*f9_38 + f7_2*f8_19
    let mut h6: i64 = f0_2*f6 + f1_2*f5_2 + f2_2*f4 + f3_2*f3 + f7_2*f9_38 + f8*f8_19
    let mut h7: i64 = f0_2*f7 + f1_2*f6 + f2_2*f5 + f3_2*f4 + f8*f9_38
    let mut h8: i64 = f0_2*f8 + f1_2*f7_2 + f2_2*f6 + f3_2*f5_2 + f4*f4 + f9*f9_38
    let mut h9: i64 = f0_2*f9 + f1_2*f8 + f2_2*f7 + f3_2*f6 + f4_2*f5

    let carry0: i64 = (h0 + 33554432i64) >> 26i64; h1 = h1 + carry0; h0 = h0 - (carry0 << 26i64)
    let carry4: i64 = (h4 + 33554432i64) >> 26i64; h5 = h5 + carry4; h4 = h4 - (carry4 << 26i64)
    let carry1: i64 = (h1 + 16777216i64) >> 25i64; h2 = h2 + carry1; h1 = h1 - (carry1 << 25i64)
    let carry5: i64 = (h5 + 16777216i64) >> 25i64; h6 = h6 + carry5; h5 = h5 - (carry5 << 25i64)
    let carry2: i64 = (h2 + 33554432i64) >> 26i64; h3 = h3 + carry2; h2 = h2 - (carry2 << 26i64)
    let carry6: i64 = (h6 + 33554432i64) >> 26i64; h7 = h7 + carry6; h6 = h6 - (carry6 << 26i64)
    let carry3: i64 = (h3 + 16777216i64) >> 25i64; h4 = h4 + carry3; h3 = h3 - (carry3 << 25i64)
    let carry7: i64 = (h7 + 16777216i64) >> 25i64; h8 = h8 + carry7; h7 = h7 - (carry7 << 25i64)
    let carry4b: i64 = (h4 + 33554432i64) >> 26i64; h5 = h5 + carry4b; h4 = h4 - (carry4b << 26i64)
    let carry8: i64 = (h8 + 33554432i64) >> 26i64; h9 = h9 + carry8; h8 = h8 - (carry8 << 26i64)
    let carry9: i64 = (h9 + 16777216i64) >> 25i64; h0 = h0 + carry9 * 19i64; h9 = h9 - (carry9 << 25i64)
    let carry0b: i64 = (h0 + 33554432i64) >> 26i64; h1 = h1 + carry0b; h0 = h0 - (carry0b << 26i64)

    f[0usize] = h0; f[1usize] = h1; f[2usize] = h2; f[3usize] = h3; f[4usize] = h4
    f[5usize] = h5; f[6usize] = h6; f[7usize] = h7; f[8usize] = h8; f[9usize] = h9
  }
}

fn fe_mul121666(h: &mut [i64], f: &[i64]) -> () {
  if h.len < 16usize || f.len < 16usize { return }
  if h.len >= 16usize && f.len >= 16usize {
    let mut h0: i64 = f[0usize] * 121666i64; let mut h1: i64 = f[1usize] * 121666i64
    let mut h2: i64 = f[2usize] * 121666i64; let mut h3: i64 = f[3usize] * 121666i64
    let mut h4: i64 = f[4usize] * 121666i64; let mut h5: i64 = f[5usize] * 121666i64
    let mut h6: i64 = f[6usize] * 121666i64; let mut h7: i64 = f[7usize] * 121666i64
    let mut h8: i64 = f[8usize] * 121666i64; let mut h9: i64 = f[9usize] * 121666i64
    let carry0: i64 = (h0 + 33554432i64) >> 26i64; h1 = h1 + carry0; h0 = h0 - (carry0 << 26i64)
    let carry4: i64 = (h4 + 33554432i64) >> 26i64; h5 = h5 + carry4; h4 = h4 - (carry4 << 26i64)
    let carry1: i64 = (h1 + 16777216i64) >> 25i64; h2 = h2 + carry1; h1 = h1 - (carry1 << 25i64)
    let carry5: i64 = (h5 + 16777216i64) >> 25i64; h6 = h6 + carry5; h5 = h5 - (carry5 << 25i64)
    let carry2: i64 = (h2 + 33554432i64) >> 26i64; h3 = h3 + carry2; h2 = h2 - (carry2 << 26i64)
    let carry6: i64 = (h6 + 33554432i64) >> 26i64; h7 = h7 + carry6; h6 = h6 - (carry6 << 26i64)
    let carry3: i64 = (h3 + 16777216i64) >> 25i64; h4 = h4 + carry3; h3 = h3 - (carry3 << 25i64)
    let carry7: i64 = (h7 + 16777216i64) >> 25i64; h8 = h8 + carry7; h7 = h7 - (carry7 << 25i64)
    let carry4b: i64 = (h4 + 33554432i64) >> 26i64; h5 = h5 + carry4b; h4 = h4 - (carry4b << 26i64)
    let carry8: i64 = (h8 + 33554432i64) >> 26i64; h9 = h9 + carry8; h8 = h8 - (carry8 << 26i64)
    let carry9: i64 = (h9 + 16777216i64) >> 25i64; h0 = h0 + carry9 * 19i64; h9 = h9 - (carry9 << 25i64)
    let carry0b: i64 = (h0 + 33554432i64) >> 26i64; h1 = h1 + carry0b; h0 = h0 - (carry0b << 26i64)
    h[0usize] = h0; h[1usize] = h1; h[2usize] = h2; h[3usize] = h3; h[4usize] = h4
    h[5usize] = h5; h[6usize] = h6; h[7usize] = h7; h[8usize] = h8; h[9usize] = h9
  }
}

fn fe_invert_in(z: &mut [i64], t0: &mut [i64], t1: &mut [i64], t2: &mut [i64], t3: &mut [i64]) -> () {
  fe_sq(t0, z)
  fe_sq(t1, t0)
  fe_sq_in(t1)
  fe_mul_in(t1, z)
  fe_mul_in(t0, t1)
  fe_sq(t2, t0)
  fe_mul_in(t1, t2)
  fe_sq(t2, t1)
  for _i in 1usize..5usize { fe_sq_in(t2) }
  fe_mul_in(t1, t2)
  fe_sq(t2, t1)
  for _i in 1usize..10usize { fe_sq_in(t2) }
  fe_mul_in(t2, t1)
  fe_sq(t3, t2)
  for _i in 1usize..20usize { fe_sq_in(t3) }
  fe_mul_in(t2, t3)
  fe_sq_in(t2)
  for _i in 1usize..10usize { fe_sq_in(t2) }
  fe_mul_in(t1, t2)
  fe_sq(t2, t1)
  for _i in 1usize..50usize { fe_sq_in(t2) }
  fe_mul_in(t2, t1)
  fe_sq(t3, t2)
  for _i in 1usize..100usize { fe_sq_in(t3) }
  fe_mul_in(t2, t3)
  fe_sq_in(t2)
  for _i in 1usize..50usize { fe_sq_in(t2) }
  fe_mul_in(t1, t2)
  fe_sq_in(t1)
  for _i in 1usize..5usize { fe_sq_in(t1) }
  fe_mul(z, t1, t0)
}

fn fe_cswap(f: &mut [i64], g: &mut [i64], b: i64) -> () {
  if f.len < 16usize || g.len < 16usize { return }
  if f.len >= 16usize && g.len >= 16usize {
    let m: i64 = wrapping_sub(0i64, b)
    for i in 0usize..10usize {
      let x: i64 = m & (f[i] ^ g[i])
      f[i] = f[i] ^ x
      g[i] = g[i] ^ x
    }
  }
}

fn fe_add(h: &mut [i64], f: &[i64], g: &[i64]) -> () {
  if h.len < 16usize || f.len < 16usize || g.len < 16usize { return }
  if h.len >= 16usize && f.len >= 16usize && g.len >= 16usize {
    for i in 0usize..10usize { h[i] = f[i] + g[i] }
  }
}

fn fe_add_in(f: &mut [i64], g: &[i64]) -> () {
  if f.len < 16usize || g.len < 16usize { return }
  if f.len >= 16usize && g.len >= 16usize {
    for i in 0usize..10usize { f[i] = f[i] + g[i] }
  }
}

fn fe_sub(h: &mut [i64], f: &[i64], g: &[i64]) -> () {
  if h.len < 16usize || f.len < 16usize || g.len < 16usize { return }
  if h.len >= 16usize && f.len >= 16usize && g.len >= 16usize {
    for i in 0usize..10usize { h[i] = f[i] - g[i] }
  }
}

fn fe_sub_in(f: &mut [i64], g: &[i64]) -> () {
  if f.len < 16usize || g.len < 16usize { return }
  if f.len >= 16usize && g.len >= 16usize {
    for i in 0usize..10usize { f[i] = f[i] - g[i] }
  }
}

fn fe_sub_rev_in(f: &mut [i64], g: &[i64]) -> () {
  if f.len < 16usize || g.len < 16usize { return }
  if f.len >= 16usize && g.len >= 16usize {
    for i in 0usize..10usize { f[i] = g[i] - f[i] }
  }
}

fn x25519_scalarmult(out32: &mut [u8], ooff: usize, scalar32: &[u8], soff: usize, point32: &[u8], poff: usize) -> () {
  region xr {
    let mut e = alloc<u8>(32usize) in xr
    if soff + 32usize <= scalar32.len {
      for i in 0usize..32usize { e[i] = scalar32[soff + i] }
    }
    e[0usize] = e[0usize] & 248u8
    e[31usize] = (e[31usize] & 127u8) | 64u8

    let mut x1 = alloc<i64>(16usize) in xr
    let mut x2 = alloc<i64>(16usize) in xr
    let mut z2 = alloc<i64>(16usize) in xr
    let mut x3 = alloc<i64>(16usize) in xr
    let mut z3 = alloc<i64>(16usize) in xr
    let mut tmp0 = alloc<i64>(16usize) in xr
    let mut tmp1 = alloc<i64>(16usize) in xr
    let mut tmp2 = alloc<i64>(16usize) in xr
    let mut tmp3 = alloc<i64>(16usize) in xr

    fe_frombytes(x1, point32, poff)
    for i in 0usize..10usize { x2[i] = 0i64; z2[i] = 0i64; x3[i] = x1[i]; z3[i] = 0i64 }
    x2[0usize] = 1i64; z3[0usize] = 1i64

    let mut swap: i64 = 0i64
    let mut pos: i32 = 254i32
    while pos >= 0i32 {
      let b: i64 = ((e[((pos >> 3i32) as usize) & 31usize] >> ((pos & 7i32) as u8)) & 1u8) as i64
      swap = swap ^ b
      fe_cswap(x2, x3, swap)
      fe_cswap(z2, z3, swap)
      swap = b

      fe_sub(tmp0, x3, z3)
      fe_sub(tmp1, x2, z2)
      fe_add_in(x2, z2)
      fe_add(z2, x3, z3)
      fe_mul(z3, tmp0, x2)
      fe_mul_in(z2, tmp1)
      fe_sq(tmp0, tmp1)
      fe_sq(tmp1, x2)
      fe_add(x3, z3, z2)
      fe_sub_rev_in(z2, z3)
      fe_mul(x2, tmp1, tmp0)
      fe_sub_in(tmp1, tmp0)
      fe_sq_in(z2)
      fe_mul121666(z3, tmp1)
      fe_sq_in(x3)
      fe_add_in(tmp0, z3)
      fe_mul(z3, x1, z2)
      fe_mul(z2, tmp1, tmp0)
      pos = pos - 1i32
    }

    fe_cswap(x2, x3, swap)
    fe_cswap(z2, z3, swap)
    fe_invert_in(z2, tmp0, tmp1, tmp2, tmp3)
    fe_mul_in(x2, z2)
    fe_tobytes(out32, ooff, x2)
  }
}

fn x25519_dh(out32: &mut [u8], ooff: usize, priv32: &[u8], soff: usize, pub32: &[u8], poff: usize) -> i32 {
  x25519_scalarmult(out32, ooff, priv32, soff, pub32, poff)
  if ct_is_all_zero(out32, ooff, 32usize) {
    return ERR_LOW_ORDER_KEY
  }
  WG_OK
}

fn x25519_public(pub32: &mut [u8], poff: usize, priv32: &[u8], soff: usize) -> () {
  region br {
    let mut base = alloc<u8>(32usize) in br
    for i in 0usize..32usize { base[i] = 0u8 }
    base[0usize] = 9u8
    x25519_scalarmult(pub32, poff, priv32, soff, base, 0usize)
  }
}

// ============================================================================
// 4. RFC 7693 BLAKE2s (256-bit & Keyed 128-bit) + HMAC-BLAKE2s + WireGuard KDF
// ============================================================================

fn blake2s_round(
  v: &mut [u32],
  s0: u32, s1: u32, s2: u32, s3: u32, s4: u32, s5: u32, s6: u32, s7: u32,
  s8: u32, s9: u32, s10: u32, s11: u32, s12: u32, s13: u32, s14: u32, s15: u32
) -> () {
  if v.len < 16usize { return }
  if v.len >= 16usize {
    let mut v0: u32 = v[0usize]; let mut v1: u32 = v[1usize]; let mut v2: u32 = v[2usize]; let mut v3: u32 = v[3usize]
    let mut v4: u32 = v[4usize]; let mut v5: u32 = v[5usize]; let mut v6: u32 = v[6usize]; let mut v7: u32 = v[7usize]
    let mut v8: u32 = v[8usize]; let mut v9: u32 = v[9usize]; let mut v10: u32 = v[10usize]; let mut v11: u32 = v[11usize]
    let mut v12: u32 = v[12usize]; let mut v13: u32 = v[13usize]; let mut v14: u32 = v[14usize]; let mut v15: u32 = v[15usize]

    v0 = wrapping_add(wrapping_add(v0, v4), s0); v12 = rotr32(v12 ^ v0, 16u32)
    v8 = wrapping_add(v8, v12); v4 = rotr32(v4 ^ v8, 12u32)
    v0 = wrapping_add(wrapping_add(v0, v4), s1); v12 = rotr32(v12 ^ v0, 8u32)
    v8 = wrapping_add(v8, v12); v4 = rotr32(v4 ^ v8, 7u32)

    v1 = wrapping_add(wrapping_add(v1, v5), s2); v13 = rotr32(v13 ^ v1, 16u32)
    v9 = wrapping_add(v9, v13); v5 = rotr32(v5 ^ v9, 12u32)
    v1 = wrapping_add(wrapping_add(v1, v5), s3); v13 = rotr32(v13 ^ v1, 8u32)
    v9 = wrapping_add(v9, v13); v5 = rotr32(v5 ^ v9, 7u32)

    v2 = wrapping_add(wrapping_add(v2, v6), s4); v14 = rotr32(v14 ^ v2, 16u32)
    v10 = wrapping_add(v10, v14); v6 = rotr32(v6 ^ v10, 12u32)
    v2 = wrapping_add(wrapping_add(v2, v6), s5); v14 = rotr32(v14 ^ v2, 8u32)
    v10 = wrapping_add(v10, v14); v6 = rotr32(v6 ^ v10, 7u32)

    v3 = wrapping_add(wrapping_add(v3, v7), s6); v15 = rotr32(v15 ^ v3, 16u32)
    v11 = wrapping_add(v11, v15); v7 = rotr32(v7 ^ v11, 12u32)
    v3 = wrapping_add(wrapping_add(v3, v7), s7); v15 = rotr32(v15 ^ v3, 8u32)
    v11 = wrapping_add(v11, v15); v7 = rotr32(v7 ^ v11, 7u32)

    v0 = wrapping_add(wrapping_add(v0, v5), s8); v15 = rotr32(v15 ^ v0, 16u32)
    v10 = wrapping_add(v10, v15); v5 = rotr32(v5 ^ v10, 12u32)
    v0 = wrapping_add(wrapping_add(v0, v5), s9); v15 = rotr32(v15 ^ v0, 8u32)
    v10 = wrapping_add(v10, v15); v5 = rotr32(v5 ^ v10, 7u32)

    v1 = wrapping_add(wrapping_add(v1, v6), s10); v12 = rotr32(v12 ^ v1, 16u32)
    v11 = wrapping_add(v11, v12); v6 = rotr32(v6 ^ v11, 12u32)
    v1 = wrapping_add(wrapping_add(v1, v6), s11); v12 = rotr32(v12 ^ v1, 8u32)
    v11 = wrapping_add(v11, v12); v6 = rotr32(v6 ^ v11, 7u32)

    v2 = wrapping_add(wrapping_add(v2, v7), s12); v13 = rotr32(v13 ^ v2, 16u32)
    v8 = wrapping_add(v8, v13); v7 = rotr32(v7 ^ v8, 12u32)
    v2 = wrapping_add(wrapping_add(v2, v7), s13); v13 = rotr32(v13 ^ v2, 8u32)
    v8 = wrapping_add(v8, v13); v7 = rotr32(v7 ^ v8, 7u32)

    v3 = wrapping_add(wrapping_add(v3, v4), s14); v14 = rotr32(v14 ^ v3, 16u32)
    v9 = wrapping_add(v9, v14); v4 = rotr32(v4 ^ v9, 12u32)
    v3 = wrapping_add(wrapping_add(v3, v4), s15); v14 = rotr32(v14 ^ v3, 8u32)
    v9 = wrapping_add(v9, v14); v4 = rotr32(v4 ^ v9, 7u32)

    v[0usize] = v0; v[1usize] = v1; v[2usize] = v2; v[3usize] = v3
    v[4usize] = v4; v[5usize] = v5; v[6usize] = v6; v[7usize] = v7
    v[8usize] = v8; v[9usize] = v9; v[10usize] = v10; v[11usize] = v11
    v[12usize] = v12; v[13usize] = v13; v[14usize] = v14; v[15usize] = v15
  }
}

fn blake2s_compress(h: &mut [u32], blk: &[u8], boff: usize, t: u64, is_last: bool, v: &mut [u32]) -> () {
  if h.len < 8usize || v.len < 16usize { return }
  if h.len >= 8usize && v.len >= 16usize {
    let m0: u32 = load_le32(blk, boff + 0usize); let m1: u32 = load_le32(blk, boff + 4usize)
    let m2: u32 = load_le32(blk, boff + 8usize); let m3: u32 = load_le32(blk, boff + 12usize)
    let m4: u32 = load_le32(blk, boff + 16usize); let m5: u32 = load_le32(blk, boff + 20usize)
    let m6: u32 = load_le32(blk, boff + 24usize); let m7: u32 = load_le32(blk, boff + 28usize)
    let m8: u32 = load_le32(blk, boff + 32usize); let m9: u32 = load_le32(blk, boff + 36usize)
    let m10: u32 = load_le32(blk, boff + 40usize); let m11: u32 = load_le32(blk, boff + 44usize)
    let m12: u32 = load_le32(blk, boff + 48usize); let m13: u32 = load_le32(blk, boff + 52usize)
    let m14: u32 = load_le32(blk, boff + 56usize); let m15: u32 = load_le32(blk, boff + 60usize)

    v[0usize] = h[0usize]; v[1usize] = h[1usize]; v[2usize] = h[2usize]; v[3usize] = h[3usize]
    v[4usize] = h[4usize]; v[5usize] = h[5usize]; v[6usize] = h[6usize]; v[7usize] = h[7usize]
    v[8usize] = 0x6A09E667u32; v[9usize] = 0xBB67AE85u32
    v[10usize] = 0x3C6EF372u32; v[11usize] = 0xA54FF53Au32
    v[12usize] = 0x510E527Fu32 ^ ((t & 0xFFFFFFFFu64) as u32)
    v[13usize] = 0x9B05688Cu32 ^ (((t >> 32u64) & 0xFFFFFFFFu64) as u32)
    v[14usize] = if is_last { 0x1F83D9ABu32 ^ 0xFFFFFFFFu32 } else { 0x1F83D9ABu32 }
    v[15usize] = 0x5BE0CD19u32

    blake2s_round(v, m0, m1, m2, m3, m4, m5, m6, m7, m8, m9, m10, m11, m12, m13, m14, m15)
    blake2s_round(v, m14, m10, m4, m8, m9, m15, m13, m6, m1, m12, m0, m2, m11, m7, m5, m3)
    blake2s_round(v, m11, m8, m12, m0, m5, m2, m15, m13, m10, m14, m3, m6, m7, m1, m9, m4)
    blake2s_round(v, m7, m9, m3, m1, m13, m12, m11, m14, m2, m6, m5, m10, m4, m0, m15, m8)
    blake2s_round(v, m9, m0, m5, m7, m2, m4, m10, m15, m14, m1, m11, m12, m6, m8, m3, m13)
    blake2s_round(v, m2, m12, m6, m10, m0, m11, m8, m3, m4, m13, m7, m5, m15, m14, m1, m9)
    blake2s_round(v, m12, m5, m1, m15, m14, m13, m4, m10, m0, m7, m6, m3, m9, m2, m8, m11)
    blake2s_round(v, m13, m11, m7, m14, m12, m1, m3, m9, m5, m0, m15, m4, m8, m6, m2, m10)
    blake2s_round(v, m6, m15, m14, m9, m11, m3, m0, m8, m12, m2, m13, m7, m1, m4, m10, m5)
    blake2s_round(v, m10, m2, m8, m4, m7, m6, m1, m5, m15, m11, m9, m14, m3, m12, m13, m0)

    h[0usize] = h[0usize] ^ v[0usize] ^ v[8usize]
    h[1usize] = h[1usize] ^ v[1usize] ^ v[9usize]
    h[2usize] = h[2usize] ^ v[2usize] ^ v[10usize]
    h[3usize] = h[3usize] ^ v[3usize] ^ v[11usize]
    h[4usize] = h[4usize] ^ v[4usize] ^ v[12usize]
    h[5usize] = h[5usize] ^ v[5usize] ^ v[13usize]
    h[6usize] = h[6usize] ^ v[6usize] ^ v[14usize]
    h[7usize] = h[7usize] ^ v[7usize] ^ v[15usize]
  }
}

fn blake2s_raw(out: &mut [u8], ooff: usize, out_len: usize, key: &[u8], koff: usize, klen: usize, msg: &[u8], moff: usize, mlen: usize) -> () {
  region br {
    let mut h = alloc<u32>(8usize) in br
    let mut v = alloc<u32>(16usize) in br
    let mut blk = alloc<u8>(64usize) in br
    h[0usize] = 0x6A09E667u32 ^ 0x01010000u32 ^ (((klen as u32) << 8u32) | (out_len as u32))
    h[1usize] = 0xBB67AE85u32
    h[2usize] = 0x3C6EF372u32
    h[3usize] = 0xA54FF53Au32
    h[4usize] = 0x510E527Fu32
    h[5usize] = 0x9B05688Cu32
    h[6usize] = 0x1F83D9ABu32
    h[7usize] = 0x5BE0CD19u32

    let mut total: u64 = 0u64
    let mut buf_len: usize = 0usize
    if klen > 0usize {
      zero_bytes(blk, 0usize, 64usize)
      copy_bytes(blk, 0usize, key, koff, klen)
      buf_len = 64usize
    }

    let mut pos: usize = 0usize
    while pos < mlen {
      if buf_len == 64usize {
        total = total + 64u64
        blake2s_compress(h, blk, 0usize, total, false, v)
        buf_len = 0usize
      }
      let take: usize = if mlen - pos < 64usize - buf_len { mlen - pos } else { 64usize - buf_len }
      copy_bytes(blk, buf_len, msg, moff + pos, take)
      buf_len = buf_len + take
      pos = pos + take
    }

    total = total + (buf_len as u64)
    if buf_len < 64usize {
      zero_bytes(blk, buf_len, 64usize - buf_len)
    }
    blake2s_compress(h, blk, 0usize, total, true, v)

    let mut full = alloc<u8>(32usize) in br
    for i in 0usize..8usize {
      store_le32(full, i << 2usize, h[i])
    }
    copy_bytes(out, ooff, full, 0usize, out_len)
  }
}

fn blake2s_256(msg: &[u8], moff: usize, mlen: usize, out32: &mut [u8], ooff: usize) -> () {
  region br {
    let mut empty = alloc<u8>(1usize) in br
    empty[0usize] = 0u8
    blake2s_raw(out32, ooff, 32usize, empty, 0usize, 0usize, msg, moff, mlen)
  }
}

fn blake2s_256_pair(a: &[u8], aoff: usize, alen: usize, b: &[u8], boff: usize, blen: usize, out32: &mut [u8], ooff: usize) -> () {
  region pr {
    let mut cat = alloc<u8>(alen + blen + 1usize) in pr
    copy_bytes(cat, 0usize, a, aoff, alen)
    copy_bytes(cat, alen, b, boff, blen)
    blake2s_256(cat, 0usize, alen + blen, out32, ooff)
  }
}

fn blake2s_128_keyed(key: &[u8], koff: usize, klen: usize, msg: &[u8], moff: usize, mlen: usize, out16: &mut [u8], ooff: usize) -> () {
  blake2s_raw(out16, ooff, 16usize, key, koff, klen, msg, moff, mlen)
}

fn hmac_blake2s(key: &[u8], koff: usize, klen: usize, msg: &[u8], moff: usize, mlen: usize, out32: &mut [u8], ooff: usize) -> () {
  region hr {
    let mut kpad = alloc<u8>(64usize) in hr
    zero_bytes(kpad, 0usize, 64usize)
    if klen > 64usize {
      blake2s_256(key, koff, klen, kpad, 0usize)
    } else {
      copy_bytes(kpad, 0usize, key, koff, klen)
    }
    let mut inner_buf = alloc<u8>(64usize + mlen + 1usize) in hr
    for i in 0usize..64usize { inner_buf[i] = kpad[i] ^ 0x36u8 }
    copy_bytes(inner_buf, 64usize, msg, moff, mlen)
    let mut inner_h = alloc<u8>(32usize) in hr
    blake2s_256(inner_buf, 0usize, 64usize + mlen, inner_h, 0usize)

    let mut outer_buf = alloc<u8>(96usize) in hr
    for i in 0usize..64usize { outer_buf[i] = kpad[i] ^ 0x5cu8 }
    copy_bytes(outer_buf, 64usize, inner_h, 0usize, 32usize)
    blake2s_256(outer_buf, 0usize, 96usize, out32, ooff)
  }
}

fn wg_kdf1(ck: &[u8], ckoff: usize, inp: &[u8], ioff: usize, ilen: usize, t1: &mut [u8], t1off: usize) -> () {
  region kr {
    let mut prk = alloc<u8>(32usize) in kr
    let mut c1 = alloc<u8>(1usize) in kr
    c1[0usize] = 1u8
    hmac_blake2s(ck, ckoff, 32usize, inp, ioff, ilen, prk, 0usize)
    hmac_blake2s(prk, 0usize, 32usize, c1, 0usize, 1usize, t1, t1off)
  }
}

fn wg_kdf2(ck: &[u8], ckoff: usize, inp: &[u8], ioff: usize, ilen: usize, t1: &mut [u8], t1off: usize, t2: &mut [u8], t2off: usize) -> () {
  region kr {
    let mut prk = alloc<u8>(32usize) in kr
    let mut m1 = alloc<u8>(1usize) in kr
    let mut m2 = alloc<u8>(33usize) in kr
    m1[0usize] = 1u8
    hmac_blake2s(ck, ckoff, 32usize, inp, ioff, ilen, prk, 0usize)
    hmac_blake2s(prk, 0usize, 32usize, m1, 0usize, 1usize, t1, t1off)
    copy_bytes(m2, 0usize, t1, t1off, 32usize)
    m2[32usize] = 2u8
    hmac_blake2s(prk, 0usize, 32usize, m2, 0usize, 33usize, t2, t2off)
  }
}

fn wg_kdf3(ck: &[u8], ckoff: usize, inp: &[u8], ioff: usize, ilen: usize, t1: &mut [u8], t1off: usize, t2: &mut [u8], t2off: usize, t3: &mut [u8], t3off: usize) -> () {
  region kr {
    let mut prk = alloc<u8>(32usize) in kr
    let mut m1 = alloc<u8>(1usize) in kr
    let mut m2 = alloc<u8>(33usize) in kr
    m1[0usize] = 1u8
    hmac_blake2s(ck, ckoff, 32usize, inp, ioff, ilen, prk, 0usize)
    hmac_blake2s(prk, 0usize, 32usize, m1, 0usize, 1usize, t1, t1off)
    copy_bytes(m2, 0usize, t1, t1off, 32usize)
    m2[32usize] = 2u8
    hmac_blake2s(prk, 0usize, 32usize, m2, 0usize, 33usize, t2, t2off)
    copy_bytes(m2, 0usize, t2, t2off, 32usize)
    m2[32usize] = 3u8
    hmac_blake2s(prk, 0usize, 32usize, m2, 0usize, 33usize, t3, t3off)
  }
}

// ============================================================================
// 5. RFC 8439 ChaCha20-Poly1305 AEAD & XChaCha20-Poly1305 (HChaCha20)
// ============================================================================

fn chacha20_core_emit(k0: u32, k1: u32, k2: u32, k3: u32, k4: u32, k5: u32, k6: u32, k7: u32, w12: u32, w13: u32, w14: u32, w15: u32, out: &mut [u8], ooff: usize, is_hchacha: bool) -> () {
  let c0: u32 = 0x61707865u32; let c1: u32 = 0x3320646eu32
  let c2: u32 = 0x79622d32u32; let c3: u32 = 0x6b206574u32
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

  if is_hchacha {
    store_le32(out, ooff + 0usize, x0)
    store_le32(out, ooff + 4usize, x1)
    store_le32(out, ooff + 8usize, x2)
    store_le32(out, ooff + 12usize, x3)
    store_le32(out, ooff + 16usize, x12)
    store_le32(out, ooff + 20usize, x13)
    store_le32(out, ooff + 24usize, x14)
    store_le32(out, ooff + 28usize, x15)
    return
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

fn chacha20_block_raw(k0: u32, k1: u32, k2: u32, k3: u32, k4: u32, k5: u32, k6: u32, k7: u32, w12: u32, w13: u32, w14: u32, w15: u32, out: &mut [u8], ooff: usize) -> () {
  chacha20_core_emit(k0, k1, k2, k3, k4, k5, k6, k7, w12, w13, w14, w15, out, ooff, false)
}

fn chacha20_block_xor64(k0: u32, k1: u32, k2: u32, k3: u32, k4: u32, k5: u32, k6: u32, k7: u32, w12: u32, w13: u32, w14: u32, w15: u32, src: &[u8], soff: usize, dst: &mut [u8], doff: usize) -> () {
  let c0: u32 = 0x61707865u32; let c1: u32 = 0x3320646eu32
  let c2: u32 = 0x79622d32u32; let c3: u32 = 0x6b206574u32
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

fn chacha20_poly_key32(k0: u32, k1: u32, k2: u32, k3: u32, k4: u32, k5: u32, k6: u32, k7: u32, w13: u32, w14: u32, w15: u32, out: &mut [u8], ooff: usize) -> () {
  let c0: u32 = 0x61707865u32; let c1: u32 = 0x3320646eu32
  let c2: u32 = 0x79622d32u32; let c3: u32 = 0x6b206574u32
  let mut x0: u32 = c0; let mut x1: u32 = c1; let mut x2: u32 = c2; let mut x3: u32 = c3
  let mut x4: u32 = k0; let mut x5: u32 = k1; let mut x6: u32 = k2; let mut x7: u32 = k3
  let mut x8: u32 = k4; let mut x9: u32 = k5; let mut x10: u32 = k6; let mut x11: u32 = k7
  let mut x12: u32 = 0u32; let mut x13: u32 = w13; let mut x14: u32 = w14; let mut x15: u32 = w15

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

  store_le32(out, ooff + 0usize, wrapping_add(x0, c0))
  store_le32(out, ooff + 4usize, wrapping_add(x1, c1))
  store_le32(out, ooff + 8usize, wrapping_add(x2, c2))
  store_le32(out, ooff + 12usize, wrapping_add(x3, c3))
  store_le32(out, ooff + 16usize, wrapping_add(x4, k0))
  store_le32(out, ooff + 20usize, wrapping_add(x5, k1))
  store_le32(out, ooff + 24usize, wrapping_add(x6, k2))
  store_le32(out, ooff + 28usize, wrapping_add(x7, k3))
}

fn chacha20_block_xor48(k0: u32, k1: u32, k2: u32, k3: u32, k4: u32, k5: u32, k6: u32, k7: u32, w12: u32, w13: u32, w14: u32, w15: u32, src: &[u8], soff: usize, dst: &mut [u8], doff: usize) -> () {
  let c0: u32 = 0x61707865u32; let c1: u32 = 0x3320646eu32
  let c2: u32 = 0x79622d32u32; let c3: u32 = 0x6b206574u32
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
  store_le32(dst, doff + 16usize, load_le32(src, soff + 16usize) ^ wrapping_add(x4, k0))
  store_le32(dst, doff + 20usize, load_le32(src, soff + 20usize) ^ wrapping_add(x5, k1))
  store_le32(dst, doff + 24usize, load_le32(src, soff + 24usize) ^ wrapping_add(x6, k2))
  store_le32(dst, doff + 28usize, load_le32(src, soff + 28usize) ^ wrapping_add(x7, k3))
  store_le32(dst, doff + 32usize, load_le32(src, soff + 32usize) ^ wrapping_add(x8, k4))
  store_le32(dst, doff + 36usize, load_le32(src, soff + 36usize) ^ wrapping_add(x9, k5))
  store_le32(dst, doff + 40usize, load_le32(src, soff + 40usize) ^ wrapping_add(x10, k6))
  store_le32(dst, doff + 44usize, load_le32(src, soff + 44usize) ^ wrapping_add(x11, k7))
}

fn hchacha20(key32: &[u8], koff: usize, nonce16: &[u8], noff: usize, subkey32: &mut [u8], ooff: usize) -> () {
  chacha20_core_emit(
    load_le32(key32, koff + 0usize), load_le32(key32, koff + 4usize),
    load_le32(key32, koff + 8usize), load_le32(key32, koff + 12usize),
    load_le32(key32, koff + 16usize), load_le32(key32, koff + 20usize),
    load_le32(key32, koff + 24usize), load_le32(key32, koff + 28usize),
    load_le32(nonce16, noff + 0usize), load_le32(nonce16, noff + 4usize),
    load_le32(nonce16, noff + 8usize), load_le32(nonce16, noff + 12usize),
    subkey32, ooff, true
  )
}

// RFC 8439 Poly1305 AEAD MAC directly over (aad || pad16 || ct || pad16 || le64(alen) || le64(clen))
// 5x26-bit register limbs, zero allocation, zero intermediate copy.
fn poly1305_aead_mac(otk32: &[u8], koff: usize, aad: &[u8], aoff: usize, alen: usize, ct: &[u8], coff: usize, clen: usize, tag16: &mut [u8], toff: usize, tail: &mut [u8]) -> () {
  let t0: u64 = load_le32(otk32, koff + 0usize) as u64
  let t1: u64 = load_le32(otk32, koff + 4usize) as u64
  let t2: u64 = load_le32(otk32, koff + 8usize) as u64
  let t3: u64 = load_le32(otk32, koff + 12usize) as u64

  let r0: u64 = t0 & 0x3ffffffu64
  let r1: u64 = ((t0 >> 26u64) | (t1 << 6u64)) & 0x3ffff03u64
  let r2: u64 = ((t1 >> 20u64) | (t2 << 12u64)) & 0x3ffc0ffu64
  let r3: u64 = ((t2 >> 14u64) | (t3 << 18u64)) & 0x3f03fffu64
  let r4: u64 = (t3 >> 8u64) & 0x00fffffu64

  let s1: u64 = r1 * 5u64
  let s2: u64 = r2 * 5u64
  let s3: u64 = r3 * 5u64
  let s4: u64 = r4 * 5u64

  let mut h0: u64 = 0u64; let mut h1: u64 = 0u64; let mut h2: u64 = 0u64
  let mut h3: u64 = 0u64; let mut h4: u64 = 0u64

  // Phase 1 & 2: AAD (pass 0) then Ciphertext (pass 1), full 16B blocks + zero-padded tail
  let mut pass: usize = if alen == 0usize { 1usize } else { 0usize }
  while pass < 2usize {
    let plen: usize = if pass == 0usize { alen } else { clen }
    let mut pos: usize = 0usize
    while pos < plen {
      let mut m0: u64 = 0u64; let mut m1: u64 = 0u64; let mut m2: u64 = 0u64; let mut m3: u64 = 0u64
      if pos + 16usize <= plen {
        if pass == 0usize {
          m0 = load_le32(aad, aoff + pos + 0usize) as u64
          m1 = load_le32(aad, aoff + pos + 4usize) as u64
          m2 = load_le32(aad, aoff + pos + 8usize) as u64
          m3 = load_le32(aad, aoff + pos + 12usize) as u64
        } else {
          m0 = load_le32(ct, coff + pos + 0usize) as u64
          m1 = load_le32(ct, coff + pos + 4usize) as u64
          m2 = load_le32(ct, coff + pos + 8usize) as u64
          m3 = load_le32(ct, coff + pos + 12usize) as u64
        }
        pos = pos + 16usize
      } else {
        let rem: usize = plen - pos
        zero_bytes(tail, 0usize, 16usize)
        if pass == 0usize { copy_bytes(tail, 0usize, aad, aoff + pos, rem) }
        else { copy_bytes(tail, 0usize, ct, coff + pos, rem) }
        m0 = load_le32(tail, 0usize) as u64
        m1 = load_le32(tail, 4usize) as u64
        m2 = load_le32(tail, 8usize) as u64
        m3 = load_le32(tail, 12usize) as u64
        pos = plen
      }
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
    }
    pass = pass + 1usize
  }

  // Phase 3: Final 16-byte lengths block (le64(alen) || le64(clen))
  let al64: u64 = alen as u64
  let cl64: u64 = clen as u64
  let lm0: u64 = al64 & 0xFFFFFFFFu64
  let lm1: u64 = (al64 >> 32u64) & 0xFFFFFFFFu64
  let lm2: u64 = cl64 & 0xFFFFFFFFu64
  let lm3: u64 = (cl64 >> 32u64) & 0xFFFFFFFFu64
  h0 = wrapping_add(h0, lm0 & 0x3ffffffu64)
  h1 = wrapping_add(h1, ((lm0 >> 26u64) | (lm1 << 6u64)) & 0x3ffffffu64)
  h2 = wrapping_add(h2, ((lm1 >> 20u64) | (lm2 << 12u64)) & 0x3ffffffu64)
  h3 = wrapping_add(h3, ((lm2 >> 14u64) | (lm3 << 18u64)) & 0x3ffffffu64)
  h4 = wrapping_add(h4, (lm3 >> 8u64) | 0x01000000u64)
  let fd0: u64 = wrapping_add(wrapping_add(wrapping_mul(h0, r0), wrapping_mul(h1, s4)), wrapping_add(wrapping_mul(h2, s3), wrapping_add(wrapping_mul(h3, s2), wrapping_mul(h4, s1))))
  let mut fd1: u64 = wrapping_add(wrapping_add(wrapping_mul(h0, r1), wrapping_mul(h1, r0)), wrapping_add(wrapping_mul(h2, s4), wrapping_add(wrapping_mul(h3, s3), wrapping_mul(h4, s2))))
  let mut fd2: u64 = wrapping_add(wrapping_add(wrapping_mul(h0, r2), wrapping_mul(h1, r1)), wrapping_add(wrapping_mul(h2, r0), wrapping_add(wrapping_mul(h3, s4), wrapping_mul(h4, s3))))
  let mut fd3: u64 = wrapping_add(wrapping_add(wrapping_mul(h0, r3), wrapping_mul(h1, r2)), wrapping_add(wrapping_mul(h2, r1), wrapping_add(wrapping_mul(h3, r0), wrapping_mul(h4, s4))))
  let mut fd4: u64 = wrapping_add(wrapping_add(wrapping_mul(h0, r4), wrapping_mul(h1, r3)), wrapping_add(wrapping_mul(h2, r2), wrapping_add(wrapping_mul(h3, r1), wrapping_mul(h4, r0))))
  let mut fc: u64 = fd0 >> 26u64; h0 = fd0 & 0x3ffffffu64; fd1 = wrapping_add(fd1, fc)
  fc = fd1 >> 26u64; h1 = fd1 & 0x3ffffffu64; fd2 = wrapping_add(fd2, fc)
  fc = fd2 >> 26u64; h2 = fd2 & 0x3ffffffu64; fd3 = wrapping_add(fd3, fc)
  fc = fd3 >> 26u64; h3 = fd3 & 0x3ffffffu64; fd4 = wrapping_add(fd4, fc)
  fc = fd4 >> 26u64; h4 = fd4 & 0x3ffffffu64; h0 = wrapping_add(h0, wrapping_mul(fc, 5u64))
  fc = h0 >> 26u64; h0 = h0 & 0x3ffffffu64; h1 = wrapping_add(h1, fc)

  // Full carry chain & constant-time modular reduction mod 2^130 - 5
  fc = h1 >> 26u64; h1 = h1 & 0x3ffffffu64; h2 = wrapping_add(h2, fc)
  fc = h2 >> 26u64; h2 = h2 & 0x3ffffffu64; h3 = wrapping_add(h3, fc)
  fc = h3 >> 26u64; h3 = h3 & 0x3ffffffu64; h4 = wrapping_add(h4, fc)
  fc = h4 >> 26u64; h4 = h4 & 0x3ffffffu64; h0 = wrapping_add(h0, wrapping_mul(fc, 5u64))
  fc = h0 >> 26u64; h0 = h0 & 0x3ffffffu64; h1 = wrapping_add(h1, fc)

  let mut g0: u64 = wrapping_add(h0, 5u64); fc = g0 >> 26u64; g0 = g0 & 0x3ffffffu64
  let mut g1: u64 = wrapping_add(h1, fc); fc = g1 >> 26u64; g1 = g1 & 0x3ffffffu64
  let mut g2: u64 = wrapping_add(h2, fc); fc = g2 >> 26u64; g2 = g2 & 0x3ffffffu64
  let mut g3: u64 = wrapping_add(h3, fc); fc = g3 >> 26u64; g3 = g3 & 0x3ffffffu64
  let g4: u64 = wrapping_sub(wrapping_add(h4, fc), 0x04000000u64)

  let mask: u64 = wrapping_sub(g4 >> 63u64, 1u64)
  let nmask: u64 = mask ^ 0xFFFFFFFFFFFFFFFFu64
  h0 = (h0 & nmask) | (g0 & mask)
  h1 = (h1 & nmask) | (g1 & mask)
  h2 = (h2 & nmask) | (g2 & mask)
  h3 = (h3 & nmask) | (g3 & mask)
  h4 = (h4 & nmask) | (g4 & mask)

  let f0: u64 = ((h0 | (h1 << 26u64)) & 0xFFFFFFFFu64) + (load_le32(otk32, koff + 16usize) as u64)
  let f1: u64 = (((h1 >> 6u64) | (h2 << 20u64)) & 0xFFFFFFFFu64) + (load_le32(otk32, koff + 20usize) as u64) + (f0 >> 32u64)
  let f2: u64 = (((h2 >> 12u64) | (h3 << 14u64)) & 0xFFFFFFFFu64) + (load_le32(otk32, koff + 24usize) as u64) + (f1 >> 32u64)
  let f3: u64 = (((h3 >> 18u64) | (h4 << 8u64)) & 0xFFFFFFFFu64) + (load_le32(otk32, koff + 28usize) as u64) + (f2 >> 32u64)

  store_le32(tag16, toff + 0usize, (f0 & 0xFFFFFFFFu64) as u32)
  store_le32(tag16, toff + 4usize, (f1 & 0xFFFFFFFFu64) as u32)
  store_le32(tag16, toff + 8usize, (f2 & 0xFFFFFFFFu64) as u32)
  store_le32(tag16, toff + 12usize, (f3 & 0xFFFFFFFFu64) as u32)
}

fn aead_seal_nonce12(key32: &[u8], koff: usize, n0: u32, n1: u32, n2: u32, aad: &[u8], aoff: usize, alen: usize, pt: &[u8], poff: usize, plen: usize, ct_out: &mut [u8], coff: usize, tag_out: &mut [u8], toff: usize, ks: &mut [u8], tail: &mut [u8]) -> () {
  let k0: u32 = load_le32(key32, koff + 0usize); let k1: u32 = load_le32(key32, koff + 4usize)
  let k2: u32 = load_le32(key32, koff + 8usize); let k3: u32 = load_le32(key32, koff + 12usize)
  let k4: u32 = load_le32(key32, koff + 16usize); let k5: u32 = load_le32(key32, koff + 20usize)
  let k6: u32 = load_le32(key32, koff + 24usize); let k7: u32 = load_le32(key32, koff + 28usize)

  // Block 0 -> Poly1305 one-time key (first 32 bytes in ks[0..32])
  chacha20_block_raw(k0, k1, k2, k3, k4, k5, k6, k7, 0u32, n0, n1, n2, ks, 0usize)

  // Encrypt plaintext at counter = 1..
  let mut ctr: u32 = 1u32
  let mut pos: usize = 0usize
  while pos + 64usize <= plen {
    chacha20_block_xor64(k0, k1, k2, k3, k4, k5, k6, k7, ctr, n0, n1, n2, pt, poff + pos, ct_out, coff + pos)
    ctr = wrapping_add(ctr, 1u32)
    pos = pos + 64usize
  }
  if pos < plen {
    chacha20_block_raw(k0, k1, k2, k3, k4, k5, k6, k7, ctr, n0, n1, n2, ks, 64usize)
    let rem: usize = plen - pos
    for i in 0usize..rem {
      ct_out[coff + pos + i] = pt[poff + pos + i] ^ ks[64usize + i]
    }
  }

  poly1305_aead_mac(ks, 0usize, aad, aoff, alen, ct_out, coff, plen, tag_out, toff, tail)
}

fn aead_open_nonce12(key32: &[u8], koff: usize, n0: u32, n1: u32, n2: u32, aad: &[u8], aoff: usize, alen: usize, ct: &[u8], coff: usize, clen: usize, tag_in: &[u8], toff: usize, pt_out: &mut [u8], poff: usize, ks: &mut [u8], tail: &mut [u8], tag_calc: &mut [u8]) -> i32 {
  let k0: u32 = load_le32(key32, koff + 0usize); let k1: u32 = load_le32(key32, koff + 4usize)
  let k2: u32 = load_le32(key32, koff + 8usize); let k3: u32 = load_le32(key32, koff + 12usize)
  let k4: u32 = load_le32(key32, koff + 16usize); let k5: u32 = load_le32(key32, koff + 20usize)
  let k6: u32 = load_le32(key32, koff + 24usize); let k7: u32 = load_le32(key32, koff + 28usize)

  // Verify-before-decrypt: derive Poly1305 key and verify tag in constant time first
  chacha20_poly_key32(k0, k1, k2, k3, k4, k5, k6, k7, n0, n1, n2, ks, 0usize)
  poly1305_aead_mac(ks, 0usize, aad, aoff, alen, ct, coff, clen, tag_calc, 0usize, tail)
  let tdiff: u64 = (load_le64(tag_in, toff) ^ load_le64(tag_calc, 0usize)) |
                   (load_le64(tag_in, toff + 8usize) ^ load_le64(tag_calc, 8usize))
  if tdiff != 0u64 {
    return ERR_BAD_AEAD_TAG
  }

  let mut ctr: u32 = 1u32
  let mut pos: usize = 0usize
  while pos + 64usize <= clen {
    chacha20_block_xor64(k0, k1, k2, k3, k4, k5, k6, k7, ctr, n0, n1, n2, ct, coff + pos, pt_out, poff + pos)
    ctr = wrapping_add(ctr, 1u32)
    pos = pos + 64usize
  }
  if pos < clen {
    let rem: usize = clen - pos
    if rem == 48usize {
      chacha20_block_xor48(k0, k1, k2, k3, k4, k5, k6, k7, ctr, n0, n1, n2, ct, coff + pos, pt_out, poff + pos)
    } else {
      chacha20_block_raw(k0, k1, k2, k3, k4, k5, k6, k7, ctr, n0, n1, n2, ks, 64usize)
      if poff + pos + rem <= pt_out.len && coff + pos + rem <= ct.len && ks.len >= 128usize {
        for i in 0usize..rem {
          let ki: usize = (64usize + i) & 127usize
          pt_out[poff + pos + i] = ct[coff + pos + i] ^ ks[ki]
        }
      }
    }
  }
  WG_OK
}

fn aead_seal_nonce12_combined(key32: &[u8], koff: usize, n0: u32, n1: u32, n2: u32, aad: &[u8], aoff: usize, alen: usize, pt: &[u8], poff: usize, plen: usize, out_ct_tag: &mut [u8], ooff: usize, ks: &mut [u8], tail: &mut [u8], tag_tmp: &mut [u8]) -> () {
  let k0: u32 = load_le32(key32, koff + 0usize); let k1: u32 = load_le32(key32, koff + 4usize)
  let k2: u32 = load_le32(key32, koff + 8usize); let k3: u32 = load_le32(key32, koff + 12usize)
  let k4: u32 = load_le32(key32, koff + 16usize); let k5: u32 = load_le32(key32, koff + 20usize)
  let k6: u32 = load_le32(key32, koff + 24usize); let k7: u32 = load_le32(key32, koff + 28usize)

  chacha20_poly_key32(k0, k1, k2, k3, k4, k5, k6, k7, n0, n1, n2, ks, 0usize)

  let mut ctr: u32 = 1u32
  let mut pos: usize = 0usize
  while pos + 64usize <= plen {
    chacha20_block_xor64(k0, k1, k2, k3, k4, k5, k6, k7, ctr, n0, n1, n2, pt, poff + pos, out_ct_tag, ooff + pos)
    ctr = wrapping_add(ctr, 1u32)
    pos = pos + 64usize
  }
  if pos < plen {
    let rem: usize = plen - pos
    if rem == 48usize {
      chacha20_block_xor48(k0, k1, k2, k3, k4, k5, k6, k7, ctr, n0, n1, n2, pt, poff + pos, out_ct_tag, ooff + pos)
    } else {
      chacha20_block_raw(k0, k1, k2, k3, k4, k5, k6, k7, ctr, n0, n1, n2, ks, 64usize)
      if ooff + pos + rem <= out_ct_tag.len && poff + pos + rem <= pt.len && ks.len >= 128usize {
        for i in 0usize..rem {
          let ki: usize = (64usize + i) & 127usize
          out_ct_tag[ooff + pos + i] = pt[poff + pos + i] ^ ks[ki]
        }
      }
    }
  }

  poly1305_aead_mac(ks, 0usize, aad, aoff, alen, out_ct_tag, ooff, plen, tag_tmp, 0usize, tail)
  store_le64(out_ct_tag, ooff + plen, load_le64(tag_tmp, 0usize))
  store_le64(out_ct_tag, ooff + plen + 8usize, load_le64(tag_tmp, 8usize))
}

fn wg_aead_seal(key32: &[u8], koff: usize, counter: u64, aad: &[u8], aoff: usize, alen: usize, pt: &[u8], poff: usize, plen: usize, out_ct_tag: &mut [u8], ooff: usize, ks: &mut [u8], tail: &mut [u8], tag_tmp: &mut [u8]) -> () {
  let n1: u32 = (counter & 0xFFFFFFFFu64) as u32
  let n2: u32 = ((counter >> 32u64) & 0xFFFFFFFFu64) as u32
  aead_seal_nonce12_combined(key32, koff, 0u32, n1, n2, aad, aoff, alen, pt, poff, plen, out_ct_tag, ooff, ks, tail, tag_tmp)
}

fn wg_aead_open(key32: &[u8], koff: usize, counter: u64, aad: &[u8], aoff: usize, alen: usize, ct_tag: &[u8], coff: usize, plen: usize, pt_out: &mut [u8], poff: usize, ks: &mut [u8], tail: &mut [u8], tag_calc: &mut [u8]) -> i32 {
  let n1: u32 = (counter & 0xFFFFFFFFu64) as u32
  let n2: u32 = ((counter >> 32u64) & 0xFFFFFFFFu64) as u32
  aead_open_nonce12(key32, koff, 0u32, n1, n2, aad, aoff, alen, ct_tag, coff, plen, ct_tag, coff + plen, pt_out, poff, ks, tail, tag_calc)
}

fn xaead_seal(key32: &[u8], koff: usize, nonce24: &[u8], noff: usize, aad: &[u8], aoff: usize, alen: usize, pt: &[u8], poff: usize, plen: usize, out_ct_tag: &mut [u8], ooff: usize, ks: &mut [u8], tail: &mut [u8], tag_tmp: &mut [u8]) -> () {
  region xr {
    let mut subk = alloc<u8>(32usize) in xr
    hchacha20(key32, koff, nonce24, noff, subk, 0usize)
    let n1: u32 = load_le32(nonce24, noff + 16usize)
    let n2: u32 = load_le32(nonce24, noff + 20usize)
    aead_seal_nonce12_combined(subk, 0usize, 0u32, n1, n2, aad, aoff, alen, pt, poff, plen, out_ct_tag, ooff, ks, tail, tag_tmp)
  }
}

fn xaead_open(key32: &[u8], koff: usize, nonce24: &[u8], noff: usize, aad: &[u8], aoff: usize, alen: usize, ct_tag: &[u8], coff: usize, plen: usize, pt_out: &mut [u8], poff: usize, ks: &mut [u8], tail: &mut [u8], tag_calc: &mut [u8]) -> i32 {
  region xr {
    let mut subk = alloc<u8>(32usize) in xr
    hchacha20(key32, koff, nonce24, noff, subk, 0usize)
    let n1: u32 = load_le32(nonce24, noff + 16usize)
    let n2: u32 = load_le32(nonce24, noff + 20usize)
    aead_open_nonce12(subk, 0usize, 0u32, n1, n2, aad, aoff, alen, ct_tag, coff, plen, ct_tag, coff + plen, pt_out, poff, ks, tail, tag_calc)
  }
}

// ============================================================================
// 6. SipHash-2-4 (DoS-Resistant Index Hash Table & Cookie Secret Derivation)
// ============================================================================

fn siphash24(k0: u64, k1: u64, msg: &[u8], moff: usize, mlen: usize) -> u64 {
  let mut v0: u64 = 0x736f6d6570736575u64 ^ k0
  let mut v1: u64 = 0x646f72616e646f6du64 ^ k1
  let mut v2: u64 = 0x6c7967656e657261u64 ^ k0
  let mut v3: u64 = 0x7465646279746573u64 ^ k1

  let mut pos: usize = 0usize
  while pos + 8usize <= mlen {
    let m: u64 = load_le64(msg, moff + pos)
    v3 = v3 ^ m
    for _c in 0usize..2usize {
      v0 = wrapping_add(v0, v1); v1 = rotl64(v1, 13u64); v1 = v1 ^ v0; v0 = rotl64(v0, 32u64)
      v2 = wrapping_add(v2, v3); v3 = rotl64(v3, 16u64); v3 = v3 ^ v2
      v0 = wrapping_add(v0, v3); v3 = rotl64(v3, 21u64); v3 = v3 ^ v0
      v2 = wrapping_add(v2, v1); v1 = rotl64(v1, 17u64); v1 = v1 ^ v2; v2 = rotl64(v2, 32u64)
    }
    v0 = v0 ^ m
    pos = pos + 8usize
  }

  let mut b: u64 = ((mlen as u64) & 255u64) << 56u64
  let rem: usize = mlen - pos
  for i in 0usize..rem {
    b = b | ((msg[moff + pos + i] as u64) << ((i as u64) * 8u64))
  }
  v3 = v3 ^ b
  for _c in 0usize..2usize {
    v0 = wrapping_add(v0, v1); v1 = rotl64(v1, 13u64); v1 = v1 ^ v0; v0 = rotl64(v0, 32u64)
    v2 = wrapping_add(v2, v3); v3 = rotl64(v3, 16u64); v3 = v3 ^ v2
    v0 = wrapping_add(v0, v3); v3 = rotl64(v3, 21u64); v3 = v3 ^ v0
    v2 = wrapping_add(v2, v1); v1 = rotl64(v1, 17u64); v1 = v1 ^ v2; v2 = rotl64(v2, 32u64)
  }
  v0 = v0 ^ b
  v2 = v2 ^ 0xffu64
  for _d in 0usize..4usize {
    v0 = wrapping_add(v0, v1); v1 = rotl64(v1, 13u64); v1 = v1 ^ v0; v0 = rotl64(v0, 32u64)
    v2 = wrapping_add(v2, v3); v3 = rotl64(v3, 16u64); v3 = v3 ^ v2
    v0 = wrapping_add(v0, v3); v3 = rotl64(v3, 21u64); v3 = v3 ^ v0
    v2 = wrapping_add(v2, v1); v1 = rotl64(v1, 17u64); v1 = v1 ^ v2; v2 = rotl64(v2, 32u64)
  }
  v0 ^ v1 ^ v2 ^ v3
}

fn siphash24_u32(k0: u64, k1: u64, val: u32) -> u64 {
  let mut v0: u64 = 0x736f6d6570736575u64 ^ k0
  let mut v1: u64 = 0x646f72616e646f6du64 ^ k1
  let mut v2: u64 = 0x6c7967656e657261u64 ^ k0
  let mut v3: u64 = 0x7465646279746573u64 ^ k1
  let b: u64 = (4u64 << 56u64) | (val as u64)
  v3 = v3 ^ b
  for _c in 0usize..2usize {
    v0 = wrapping_add(v0, v1); v1 = rotl64(v1, 13u64); v1 = v1 ^ v0; v0 = rotl64(v0, 32u64)
    v2 = wrapping_add(v2, v3); v3 = rotl64(v3, 16u64); v3 = v3 ^ v2
    v0 = wrapping_add(v0, v3); v3 = rotl64(v3, 21u64); v3 = v3 ^ v0
    v2 = wrapping_add(v2, v1); v1 = rotl64(v1, 17u64); v1 = v1 ^ v2; v2 = rotl64(v2, 32u64)
  }
  v0 = v0 ^ b
  v2 = v2 ^ 0xffu64
  for _d in 0usize..4usize {
    v0 = wrapping_add(v0, v1); v1 = rotl64(v1, 13u64); v1 = v1 ^ v0; v0 = rotl64(v0, 32u64)
    v2 = wrapping_add(v2, v3); v3 = rotl64(v3, 16u64); v3 = v3 ^ v2
    v0 = wrapping_add(v0, v3); v3 = rotl64(v3, 21u64); v3 = v3 ^ v0
    v2 = wrapping_add(v2, v1); v1 = rotl64(v1, 17u64); v1 = v1 ^ v2; v2 = rotl64(v2, 32u64)
  }
  v0 ^ v1 ^ v2 ^ v3
}

// SipHash-2-4 open-addressing Receiver Index Hash Table (64 slots)
fn idx_tbl_init(keys: &mut [u32], vals: &mut [u32], used: &mut [u8]) -> () {
  if keys.len < 64usize || vals.len < 64usize || used.len < 64usize { return }
  if keys.len >= 64usize && vals.len >= 64usize && used.len >= 64usize {
    for i in 0usize..64usize {
      keys[i] = 0u32
      vals[i] = NONE_U32
      used[i] = 0u8
    }
  }
}

fn idx_tbl_insert(k0: u64, k1: u64, keys: &mut [u32], vals: &mut [u32], used: &mut [u8], recv_idx: u32, peer_id: u32) -> i32 {
  if keys.len < 64usize || vals.len < 64usize || used.len < 64usize { return ERR_CAPACITY }
  if keys.len >= 64usize && vals.len >= 64usize && used.len >= 64usize {
    let h: usize = (siphash24_u32(k0, k1, recv_idx) as usize) & 63usize
    for step in 0usize..64usize {
      let slot: usize = (h + step) & 63usize
      if used[slot] == 0u8 || keys[slot] == recv_idx {
        keys[slot] = recv_idx
        vals[slot] = peer_id
        used[slot] = 1u8
        return WG_OK
      }
    }
  }
  ERR_CAPACITY
}

fn idx_tbl_lookup(k0: u64, k1: u64, keys: &[u32], vals: &[u32], used: &[u8], recv_idx: u32) -> u32 {
  if keys.len < 64usize || vals.len < 64usize || used.len < 64usize { return NONE_U32 }
  if keys.len >= 64usize && vals.len >= 64usize && used.len >= 64usize {
    let h: usize = (siphash24_u32(k0, k1, recv_idx) as usize) & 63usize
    for step in 0usize..64usize {
      let slot: usize = (h + step) & 63usize
      if used[slot] == 0u8 { return NONE_U32 }
      if keys[slot] == recv_idx { return vals[slot] }
    }
  }
  NONE_U32
}

// Derive stateless 16-byte cookie using SipHash-2-4 keyed on responder rotating secret + peer endpoint
fn wg_derive_cookie(secret_k0: u64, secret_k1: u64, peer_ep: &[u8], epoff: usize, eplen: usize, cookie16: &mut [u8], coff: usize) -> () {
  region cr {
    let mut buf = alloc<u8>(eplen + 1usize) in cr
    copy_bytes(buf, 0usize, peer_ep, epoff, eplen)
    buf[eplen] = 0u8
    let lo: u64 = siphash24(secret_k0, secret_k1, buf, 0usize, eplen + 1usize)
    buf[eplen] = 1u8
    let hi: u64 = siphash24(secret_k0, secret_k1, buf, 0usize, eplen + 1usize)
    store_le64(cookie16, coff + 0usize, lo)
    store_le64(cookie16, coff + 8usize, hi)
  }
}

// ============================================================================
// 7. RFC 6479 2048-Bit Sliding-Window Anti-Replay Filter (No Bit-Shifting)
//    64 x u64 ring (4096 bits backing) guarantees zero aliasing across 2048-bit window.
//    meta[0] = last_counter, meta[1] = initialized (0 or 1).
// ============================================================================

fn replay_init(ring: &mut [u64], roff: usize, meta: &mut [u64], moff: usize) -> () {
  let rlen: usize = ring.len
  let mlen: usize = meta.len
  if roff + 64usize <= rlen && moff + 1usize < mlen {
    for i in 0usize..64usize {
      ring[roff + i] = 0u64
    }
    meta[moff] = 0u64
    meta[moff + 1usize] = 0u64
  }
}

// Read-only pre-check (never mutates replay state before AEAD verification!)
fn replay_check_readonly(ring: &[u64], roff: usize, meta: &[u64], moff: usize, counter: u64) -> i32 {
  if counter >= REJECT_AFTER_MESSAGES { return ERR_COUNTER_WRAP }
  let rlen: usize = ring.len
  let mlen: usize = meta.len
  if moff + 1usize >= mlen || roff + 64usize > rlen { return ERR_CAPACITY }
  if moff + 1usize < mlen {
    if meta[moff + 1usize] == 0u64 { return WG_OK }
    let last: u64 = meta[moff]
    if counter > last { return WG_OK }
    let diff: u64 = last - counter
    if diff >= REPLAY_WINDOW_BITS { return ERR_REPLAY_OLD }
    let widx: usize = ((counter >> 6u64) as usize) & 63usize
    let bit: u64 = 1u64 << (counter & 63u64)
    let rpos: usize = roff + widx
    if rpos < rlen {
      if (ring[rpos] & bit) != 0u64 { return ERR_REPLAY_DUP }
    }
  }
  WG_OK
}

// Commit counter ONLY after AEAD authentication succeeds
fn replay_commit(ring: &mut [u64], roff: usize, meta: &mut [u64], moff: usize, counter: u64) -> i32 {
  if counter >= REJECT_AFTER_MESSAGES { return ERR_COUNTER_WRAP }
  let rlen: usize = ring.len
  let mlen: usize = meta.len
  if moff + 1usize >= mlen || roff + 64usize > rlen { return ERR_CAPACITY }
  if moff + 1usize < mlen {
    if meta[moff + 1usize] == 0u64 {
      if roff + 64usize <= rlen {
        for i in 0usize..64usize { ring[roff + i] = 0u64 }
      }
      let widx: usize = ((counter >> 6u64) as usize) & 63usize
      let rpos: usize = roff + widx
      if rpos < rlen { ring[rpos] = 1u64 << (counter & 63u64) }
      meta[moff] = counter
      meta[moff + 1usize] = 1u64
      return WG_OK
    }
    let last: u64 = meta[moff]
    if counter > last {
      let cur_w: u64 = counter >> 6u64
      let last_w: u64 = last >> 6u64
      let diff_w: u64 = cur_w - last_w
      if diff_w >= 64u64 {
        if roff + 64usize <= rlen {
          for i in 0usize..64usize { ring[roff + i] = 0u64 }
        }
      } else if diff_w > 0u64 {
        let steps: usize = diff_w as usize
        for s in 1usize..(steps + 1usize) {
          let clr_idx: usize = ((last_w + (s as u64)) as usize) & 63usize
          let cpos: usize = roff + clr_idx
          if cpos < rlen { ring[cpos] = 0u64 }
        }
      }
      let widx: usize = (cur_w as usize) & 63usize
      let rpos: usize = roff + widx
      if rpos < rlen { ring[rpos] = ring[rpos] | (1u64 << (counter & 63u64)) }
      meta[moff] = counter
      return WG_OK
    }
    let diff: u64 = last - counter
    if diff >= REPLAY_WINDOW_BITS { return ERR_REPLAY_OLD }
    let widx: usize = ((counter >> 6u64) as usize) & 63usize
    let bit: u64 = 1u64 << (counter & 63u64)
    let rpos: usize = roff + widx
    if rpos < rlen {
      if (ring[rpos] & bit) != 0u64 { return ERR_REPLAY_DUP }
      ring[rpos] = ring[rpos] | bit
    }
  }
  WG_OK
}

// ============================================================================
// 8. IPv4 & IPv6 Cryptokey Routing (AllowedIPs Binary Radix Trie LPM)
//    Flat-arena binary prefix trie (zero heap alloc per lookup, hardware CLZ, 0 checked BCEs)
// ============================================================================

fn mask_v4(plen: u8) -> u32 {
  if plen == 0u8 { return 0u32 }
  0xFFFFFFFFu32 << (32u32 - (plen as u32))
}

fn mask_v6_hi(plen: u8) -> u64 {
  if plen == 0u8 { return 0u64 }
  if plen >= 64u8 { return 0xFFFFFFFFFFFFFFFFu64 }
  0xFFFFFFFFFFFFFFFFu64 << (64u64 - (plen as u64))
}

fn mask_v6_lo(plen: u8) -> u64 {
  if plen <= 64u8 { return 0u64 }
  if plen >= 128u8 { return 0xFFFFFFFFFFFFFFFFu64 }
  0xFFFFFFFFFFFFFFFFu64 << (128u64 - (plen as u64))
}

fn bit_v4(addr: u32, idx: u8) -> usize {
  ((addr >> (31u32 - (idx as u32))) & 1u32) as usize
}

fn bit_v6(hi: u64, lo: u64, idx: u8) -> usize {
  if idx < 64u8 {
    return ((hi >> (63u64 - (idx as u64))) & 1u64) as usize
  }
  ((lo >> (127u64 - (idx as u64))) & 1u64) as usize
}

fn common_prefix_v4(a: u32, b: u32, max_len: u8) -> u8 {
  let diff: u32 = a ^ b
  if diff == 0u32 { return max_len }
  let c: u8 = clz32(diff) as u8
  if c < max_len { c } else { max_len }
}

fn common_prefix_v6(ahi: u64, alo: u64, bhi: u64, blo: u64, max_len: u8) -> u8 {
  let dhi: u64 = ahi ^ bhi
  if dhi != 0u64 {
    let c: u8 = clz64(dhi) as u8
    return if c < max_len { c } else { max_len }
  }
  let dlo: u64 = alo ^ blo
  if dlo == 0u64 { return max_len }
  let c2: u8 = 64u8 + (clz64(dlo) as u8)
  if c2 < max_len { c2 } else { max_len }
}

// Path-compressed Patricia/Radix Trie for IPv4 AllowedIPs
fn pat4_init(n_addr: &mut [u32], n_plen: &mut [u8], n_ch0: &mut [u32], n_ch1: &mut [u32], n_peer: &mut [u32], meta: &mut [usize]) -> () {
  if n_addr.len < 256usize || n_plen.len < 256usize || n_ch0.len < 256usize ||
     n_ch1.len < 256usize || n_peer.len < 256usize || meta.len < 1usize { return }
  if n_addr.len >= 256usize && n_plen.len >= 256usize && n_ch0.len >= 256usize &&
     n_ch1.len >= 256usize && n_peer.len >= 256usize && meta.len >= 1usize {
    n_addr[0usize] = 0u32; n_plen[0usize] = 0u8
    n_ch0[0usize] = NONE_U32; n_ch1[0usize] = NONE_U32
    n_peer[0usize] = NONE_U32
    meta[0usize] = 1usize
  }
}

fn pat4_alloc(n_addr: &mut [u32], n_plen: &mut [u8], n_ch0: &mut [u32], n_ch1: &mut [u32], n_peer: &mut [u32], meta: &mut [usize], addr: u32, plen: u8, peer: u32) -> u32 {
  if n_addr.len < 256usize || n_plen.len < 256usize || n_ch0.len < 256usize ||
     n_ch1.len < 256usize || n_peer.len < 256usize || meta.len < 1usize { return NONE_U32 }
  if n_addr.len >= 256usize && n_plen.len >= 256usize && n_ch0.len >= 256usize &&
     n_ch1.len >= 256usize && n_peer.len >= 256usize && meta.len >= 1usize {
    let id: usize = meta[0usize]
    if id >= 256usize { return NONE_U32 }
    meta[0usize] = id + 1usize
    let im: usize = id & 255usize
    n_addr[im] = addr
    n_plen[im] = plen
    n_ch0[im] = NONE_U32
    n_ch1[im] = NONE_U32
    n_peer[im] = peer
    return id as u32
  }
  NONE_U32
}

fn pat4_insert(n_addr: &mut [u32], n_plen: &mut [u8], n_ch0: &mut [u32], n_ch1: &mut [u32], n_peer: &mut [u32], meta: &mut [usize], raw_addr: u32, plen: u8, peer: u32) -> i32 {
  if plen > 32u8 { return ERR_BAD_PREFIX_LEN }
  if n_addr.len < 256usize || n_plen.len < 256usize || n_ch0.len < 256usize ||
     n_ch1.len < 256usize || n_peer.len < 256usize || meta.len < 1usize { return ERR_CAPACITY }
  if n_addr.len >= 256usize && n_plen.len >= 256usize && n_ch0.len >= 256usize &&
     n_ch1.len >= 256usize && n_peer.len >= 256usize && meta.len >= 1usize {
    let addr: u32 = raw_addr & mask_v4(plen)
    let mut parent: usize = 0usize
    let mut pdir: usize = 0usize
    let mut cur: u32 = n_ch0[0usize]

    while cur != NONE_U32 {
      let ci: usize = (cur as usize) & 255usize
      let caddr: u32 = n_addr[ci]
      let cplen: u8 = n_plen[ci]
      let min_l: u8 = if plen < cplen { plen } else { cplen }
      let cp: u8 = common_prefix_v4(addr, caddr, min_l)

      if cp < cplen {
        let mid_addr: u32 = caddr & mask_v4(cp)
        let mid: u32 = pat4_alloc(n_addr, n_plen, n_ch0, n_ch1, n_peer, meta, mid_addr, cp, if cp == plen { peer } else { NONE_U32 })
        if mid == NONE_U32 { return ERR_CAPACITY }
        let mi: usize = (mid as usize) & 255usize
        let cdir: usize = bit_v4(caddr, cp)
        if cdir == 0usize { n_ch0[mi] = cur } else { n_ch1[mi] = cur }
        if cp < plen {
          let leaf: u32 = pat4_alloc(n_addr, n_plen, n_ch0, n_ch1, n_peer, meta, addr, plen, peer)
          if leaf == NONE_U32 { return ERR_CAPACITY }
          if cdir == 0usize { n_ch1[mi] = leaf } else { n_ch0[mi] = leaf }
        }
        let pm: usize = parent & 255usize
        if pdir == 0usize { n_ch0[pm] = mid } else { n_ch1[pm] = mid }
        return WG_OK
      }
      if cp == plen {
        n_peer[ci] = peer
        return WG_OK
      }
      parent = ci
      pdir = bit_v4(addr, cplen)
      cur = if pdir == 0usize { n_ch0[ci] } else { n_ch1[ci] }
    }

    let leaf: u32 = pat4_alloc(n_addr, n_plen, n_ch0, n_ch1, n_peer, meta, addr, plen, peer)
    if leaf == NONE_U32 { return ERR_CAPACITY }
    let pm: usize = parent & 255usize
    if pdir == 0usize { n_ch0[pm] = leaf } else { n_ch1[pm] = leaf }
    return WG_OK
  }
  ERR_CAPACITY
}

fn pat4_lpm(n_addr: &[u32], n_plen: &[u8], n_ch0: &[u32], n_ch1: &[u32], n_peer: &[u32], query: u32) -> u32 {
  if n_addr.len < 256usize || n_plen.len < 256usize || n_ch0.len < 256usize ||
     n_ch1.len < 256usize || n_peer.len < 256usize { return NONE_U32 }
  let mut best: u32 = NONE_U32
  if n_addr.len >= 256usize && n_plen.len >= 256usize && n_ch0.len >= 256usize &&
     n_ch1.len >= 256usize && n_peer.len >= 256usize {
    let mut cur: u32 = n_ch0[0usize]
    while cur != NONE_U32 {
      let ci: usize = (cur as usize) & 255usize
      let cplen: u8 = n_plen[ci]
      if (query & mask_v4(cplen)) != n_addr[ci] {
        break
      }
      let pr: u32 = n_peer[ci]
      if pr != NONE_U32 {
        best = pr
      }
      if cplen >= 32u8 { break }
      let d: usize = bit_v4(query, cplen)
      cur = if d == 0usize { n_ch0[ci] } else { n_ch1[ci] }
    }
  }
  best
}

// Path-compressed Patricia/Radix Trie for IPv6 AllowedIPs
fn pat6_init(n_hi: &mut [u64], n_lo: &mut [u64], n_plen: &mut [u8], n_ch0: &mut [u32], n_ch1: &mut [u32], n_peer: &mut [u32], meta: &mut [usize]) -> () {
  if n_hi.len < 256usize || n_lo.len < 256usize || n_plen.len < 256usize ||
     n_ch0.len < 256usize || n_ch1.len < 256usize || n_peer.len < 256usize || meta.len < 1usize { return }
  if n_hi.len >= 256usize && n_lo.len >= 256usize && n_plen.len >= 256usize &&
     n_ch0.len >= 256usize && n_ch1.len >= 256usize && n_peer.len >= 256usize && meta.len >= 1usize {
    n_hi[0usize] = 0u64; n_lo[0usize] = 0u64; n_plen[0usize] = 0u8
    n_ch0[0usize] = NONE_U32; n_ch1[0usize] = NONE_U32
    n_peer[0usize] = NONE_U32
    meta[0usize] = 1usize
  }
}

fn pat6_alloc(n_hi: &mut [u64], n_lo: &mut [u64], n_plen: &mut [u8], n_ch0: &mut [u32], n_ch1: &mut [u32], n_peer: &mut [u32], meta: &mut [usize], hi: u64, lo: u64, plen: u8, peer: u32) -> u32 {
  if n_hi.len < 256usize || n_lo.len < 256usize || n_plen.len < 256usize ||
     n_ch0.len < 256usize || n_ch1.len < 256usize || n_peer.len < 256usize || meta.len < 1usize { return NONE_U32 }
  if n_hi.len >= 256usize && n_lo.len >= 256usize && n_plen.len >= 256usize &&
     n_ch0.len >= 256usize && n_ch1.len >= 256usize && n_peer.len >= 256usize && meta.len >= 1usize {
    let id: usize = meta[0usize]
    if id >= 256usize { return NONE_U32 }
    meta[0usize] = id + 1usize
    let im: usize = id & 255usize
    n_hi[im] = hi; n_lo[im] = lo
    n_plen[im] = plen
    n_ch0[im] = NONE_U32; n_ch1[im] = NONE_U32
    n_peer[im] = peer
    return id as u32
  }
  NONE_U32
}

fn pat6_insert(n_hi: &mut [u64], n_lo: &mut [u64], n_plen: &mut [u8], n_ch0: &mut [u32], n_ch1: &mut [u32], n_peer: &mut [u32], meta: &mut [usize], raw_hi: u64, raw_lo: u64, plen: u8, peer: u32) -> i32 {
  if plen > 128u8 { return ERR_BAD_PREFIX_LEN }
  if n_hi.len < 256usize || n_lo.len < 256usize || n_plen.len < 256usize ||
     n_ch0.len < 256usize || n_ch1.len < 256usize || n_peer.len < 256usize || meta.len < 1usize { return ERR_CAPACITY }
  if n_hi.len >= 256usize && n_lo.len >= 256usize && n_plen.len >= 256usize &&
     n_ch0.len >= 256usize && n_ch1.len >= 256usize && n_peer.len >= 256usize && meta.len >= 1usize {
    let hi: u64 = raw_hi & mask_v6_hi(plen)
    let lo: u64 = raw_lo & mask_v6_lo(plen)
    let mut parent: usize = 0usize
    let mut pdir: usize = 0usize
    let mut cur: u32 = n_ch0[0usize]

    while cur != NONE_U32 {
      let ci: usize = (cur as usize) & 255usize
      let chi: u64 = n_hi[ci]; let clo: u64 = n_lo[ci]
      let cplen: u8 = n_plen[ci]
      let min_l: u8 = if plen < cplen { plen } else { cplen }
      let cp: u8 = common_prefix_v6(hi, lo, chi, clo, min_l)

      if cp < cplen {
        let mhi: u64 = chi & mask_v6_hi(cp)
        let mlo: u64 = clo & mask_v6_lo(cp)
        let mid: u32 = pat6_alloc(n_hi, n_lo, n_plen, n_ch0, n_ch1, n_peer, meta, mhi, mlo, cp, if cp == plen { peer } else { NONE_U32 })
        if mid == NONE_U32 { return ERR_CAPACITY }
        let mi: usize = (mid as usize) & 255usize
        let cdir: usize = bit_v6(chi, clo, cp)
        if cdir == 0usize { n_ch0[mi] = cur } else { n_ch1[mi] = cur }
        if cp < plen {
          let leaf: u32 = pat6_alloc(n_hi, n_lo, n_plen, n_ch0, n_ch1, n_peer, meta, hi, lo, plen, peer)
          if leaf == NONE_U32 { return ERR_CAPACITY }
          if cdir == 0usize { n_ch1[mi] = leaf } else { n_ch0[mi] = leaf }
        }
        let pm: usize = parent & 255usize
        if pdir == 0usize { n_ch0[pm] = mid } else { n_ch1[pm] = mid }
        return WG_OK
      }
      if cp == plen {
        n_peer[ci] = peer
        return WG_OK
      }
      parent = ci
      pdir = bit_v6(hi, lo, cplen)
      cur = if pdir == 0usize { n_ch0[ci] } else { n_ch1[ci] }
    }

    let leaf: u32 = pat6_alloc(n_hi, n_lo, n_plen, n_ch0, n_ch1, n_peer, meta, hi, lo, plen, peer)
    if leaf == NONE_U32 { return ERR_CAPACITY }
    let pm: usize = parent & 255usize
    if pdir == 0usize { n_ch0[pm] = leaf } else { n_ch1[pm] = leaf }
    return WG_OK
  }
  ERR_CAPACITY
}

fn pat6_lpm(n_hi: &[u64], n_lo: &[u64], n_plen: &[u8], n_ch0: &[u32], n_ch1: &[u32], n_peer: &[u32], qhi: u64, qlo: u64) -> u32 {
  if n_hi.len < 256usize || n_lo.len < 256usize || n_plen.len < 256usize ||
     n_ch0.len < 256usize || n_ch1.len < 256usize || n_peer.len < 256usize { return NONE_U32 }
  let mut best: u32 = NONE_U32
  if n_hi.len >= 256usize && n_lo.len >= 256usize && n_plen.len >= 256usize &&
     n_ch0.len >= 256usize && n_ch1.len >= 256usize && n_peer.len >= 256usize {
    let mut cur: u32 = n_ch0[0usize]
    while cur != NONE_U32 {
      let ci: usize = (cur as usize) & 255usize
      let cplen: u8 = n_plen[ci]
      if (qhi & mask_v6_hi(cplen)) != n_hi[ci] || (qlo & mask_v6_lo(cplen)) != n_lo[ci] {
        break
      }
      let pr: u32 = n_peer[ci]
      if pr != NONE_U32 {
        best = pr
      }
      if cplen >= 128u8 { break }
      let d: usize = bit_v6(qhi, qlo, cplen)
      cur = if d == 0usize { n_ch0[ci] } else { n_ch1[ci] }
    }
  }
  best
}

// ============================================================================
// 9. Noise_IKpsk2 Handshake + WireGuard Packet Types 1, 2, 3, 4
// ============================================================================

fn wg_init_constants(ck0: &mut [u8], h0: &mut [u8]) -> () {
  region cr {
    // "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s" (37 bytes)
    let mut cbuf = alloc<u8>(37usize) in cr
    cbuf[0usize] = 78u8; cbuf[1usize] = 111u8; cbuf[2usize] = 105u8; cbuf[3usize] = 115u8; cbuf[4usize] = 101u8
    cbuf[5usize] = 95u8; cbuf[6usize] = 73u8; cbuf[7usize] = 75u8; cbuf[8usize] = 112u8; cbuf[9usize] = 115u8
    cbuf[10usize] = 107u8; cbuf[11usize] = 50u8; cbuf[12usize] = 95u8; cbuf[13usize] = 50u8; cbuf[14usize] = 53u8
    cbuf[15usize] = 53u8; cbuf[16usize] = 49u8; cbuf[17usize] = 57u8; cbuf[18usize] = 95u8; cbuf[19usize] = 67u8
    cbuf[20usize] = 104u8; cbuf[21usize] = 97u8; cbuf[22usize] = 67u8; cbuf[23usize] = 104u8; cbuf[24usize] = 97u8
    cbuf[25usize] = 80u8; cbuf[26usize] = 111u8; cbuf[27usize] = 108u8; cbuf[28usize] = 121u8; cbuf[29usize] = 95u8
    cbuf[30usize] = 66u8; cbuf[31usize] = 76u8; cbuf[32usize] = 65u8; cbuf[33usize] = 75u8; cbuf[34usize] = 69u8
    cbuf[35usize] = 50u8; cbuf[36usize] = 115u8
    // "WireGuard v1 zx2c4 Jason@zx2c4.com" (34 bytes)
    let mut ibuf = alloc<u8>(34usize) in cr
    ibuf[0usize] = 87u8; ibuf[1usize] = 105u8; ibuf[2usize] = 114u8; ibuf[3usize] = 101u8; ibuf[4usize] = 71u8
    ibuf[5usize] = 117u8; ibuf[6usize] = 97u8; ibuf[7usize] = 114u8; ibuf[8usize] = 100u8; ibuf[9usize] = 32u8
    ibuf[10usize] = 118u8; ibuf[11usize] = 49u8; ibuf[12usize] = 32u8; ibuf[13usize] = 122u8; ibuf[14usize] = 120u8
    ibuf[15usize] = 50u8; ibuf[16usize] = 99u8; ibuf[17usize] = 52u8; ibuf[18usize] = 32u8; ibuf[19usize] = 74u8
    ibuf[20usize] = 97u8; ibuf[21usize] = 115u8; ibuf[22usize] = 111u8; ibuf[23usize] = 110u8; ibuf[24usize] = 64u8
    ibuf[25usize] = 122u8; ibuf[26usize] = 120u8; ibuf[27usize] = 50u8; ibuf[28usize] = 99u8; ibuf[29usize] = 52u8
    ibuf[30usize] = 46u8; ibuf[31usize] = 99u8; ibuf[32usize] = 111u8; ibuf[33usize] = 109u8
    blake2s_256(cbuf, 0usize, 37usize, ck0, 0usize)
    blake2s_256_pair(ck0, 0usize, 32usize, ibuf, 0usize, 34usize, h0, 0usize)
  }
}

fn wg_mac1_key(pub32: &[u8], poff: usize, out32: &mut [u8], ooff: usize) -> () {
  region lr {
    let mut buf = alloc<u8>(40usize) in lr
    // "mac1----"
    buf[0usize] = 109u8; buf[1usize] = 97u8; buf[2usize] = 99u8; buf[3usize] = 49u8
    buf[4usize] = 45u8; buf[5usize] = 45u8; buf[6usize] = 45u8; buf[7usize] = 45u8
    copy_bytes(buf, 8usize, pub32, poff, 32usize)
    blake2s_256(buf, 0usize, 40usize, out32, ooff)
  }
}

fn wg_cookie_key(pub32: &[u8], poff: usize, out32: &mut [u8], ooff: usize) -> () {
  region lr {
    let mut buf = alloc<u8>(40usize) in lr
    // "cookie--"
    buf[0usize] = 99u8; buf[1usize] = 111u8; buf[2usize] = 111u8; buf[3usize] = 107u8
    buf[4usize] = 105u8; buf[5usize] = 101u8; buf[6usize] = 45u8; buf[7usize] = 45u8
    copy_bytes(buf, 8usize, pub32, poff, 32usize)
    blake2s_256(buf, 0usize, 40usize, out32, ooff)
  }
}

fn tai64n_validate(t12: &[u8], off: usize) -> i32 {
  let nsec: u32 = load_be32(t12, off + 8usize)
  if nsec >= 1000000000u32 { return ERR_BAD_TIMESTAMP }
  WG_OK
}

// Strict monotonic TAI64N check: returns true iff new_t > prev_t (12-byte unsigned BE)
fn tai64n_is_strictly_newer(new_t: &[u8], noff: usize, prev_t: &[u8], poff: usize) -> bool {
  for i in 0usize..12usize {
    let a: u8 = new_t[noff + i]
    let b: u8 = prev_t[poff + i]
    if a > b { return true }
    if a < b { return false }
  }
  false
}

fn wg_create_initiation(
  init_priv: &[u8], init_pub: &[u8], init_ephem_priv: &[u8], resp_pub: &[u8],
  sender_idx: u32, tai64n: &[u8], cookie16: &[u8], has_cookie: bool,
  pkt_out: &mut [u8], ck_out: &mut [u8], h_out: &mut [u8], mac1_out: &mut [u8]
) -> i32 {
  if pkt_out.len() < WG_INIT_LEN { return ERR_CAPACITY }
  if tai64n_validate(tai64n, 0usize) != WG_OK { return ERR_BAD_TIMESTAMP }

  region ir {
    let mut ck = alloc<u8>(32usize) in ir
    let mut h = alloc<u8>(32usize) in ir
    let mut h_tmp = alloc<u8>(32usize) in ir
    let mut ephem_pub = alloc<u8>(32usize) in ir
    let mut ss = alloc<u8>(32usize) in ir
    let mut k = alloc<u8>(32usize) in ir
    let mut mkey = alloc<u8>(32usize) in ir
    let mut ks = alloc<u8>(128usize) in ir
    let mut tail = alloc<u8>(16usize) in ir
    let mut tag_tmp = alloc<u8>(16usize) in ir

    wg_init_constants(ck, h)
    // H = BLAKE2s(H || S_r^pub)
    blake2s_256_pair(h, 0usize, 32usize, resp_pub, 0usize, 32usize, h_tmp, 0usize)
    copy_bytes(h, 0usize, h_tmp, 0usize, 32usize)

    // E_i^pub = DH_PUB(E_i^priv)
    x25519_public(ephem_pub, 0usize, init_ephem_priv, 0usize)
    // C = KDF1(C, E_i^pub), H = BLAKE2s(H || E_i^pub)
    wg_kdf1(ck, 0usize, ephem_pub, 0usize, 32usize, h_tmp, 0usize)
    copy_bytes(ck, 0usize, h_tmp, 0usize, 32usize)
    blake2s_256_pair(h, 0usize, 32usize, ephem_pub, 0usize, 32usize, h_tmp, 0usize)
    copy_bytes(h, 0usize, h_tmp, 0usize, 32usize)

    // ss_es = DH(E_i^priv, S_r^pub)
    let rc1: i32 = x25519_dh(ss, 0usize, init_ephem_priv, 0usize, resp_pub, 0usize)
    if rc1 != WG_OK { return rc1 }
    wg_kdf2(ck, 0usize, ss, 0usize, 32usize, h_tmp, 0usize, k, 0usize)
    copy_bytes(ck, 0usize, h_tmp, 0usize, 32usize)

    // Header + ephemeral
    pkt_out[0usize] = WG_TYPE_INIT
    pkt_out[1usize] = 0u8; pkt_out[2usize] = 0u8; pkt_out[3usize] = 0u8
    store_le32(pkt_out, 4usize, sender_idx)
    copy_bytes(pkt_out, 8usize, ephem_pub, 0usize, 32usize)

    // encrypted_static = AEAD(k, 0, S_i^pub, H) -> pkt_out[40..88]
    wg_aead_seal(k, 0usize, 0u64, h, 0usize, 32usize, init_pub, 0usize, 32usize, pkt_out, 40usize, ks, tail, tag_tmp)
    blake2s_256_pair(h, 0usize, 32usize, pkt_out, 40usize, 48usize, h_tmp, 0usize)
    copy_bytes(h, 0usize, h_tmp, 0usize, 32usize)

    // ss_ss = DH(S_i^priv, S_r^pub)
    let rc2: i32 = x25519_dh(ss, 0usize, init_priv, 0usize, resp_pub, 0usize)
    if rc2 != WG_OK { return rc2 }
    wg_kdf2(ck, 0usize, ss, 0usize, 32usize, h_tmp, 0usize, k, 0usize)
    copy_bytes(ck, 0usize, h_tmp, 0usize, 32usize)

    // encrypted_timestamp = AEAD(k, 0, tai64n, H) -> pkt_out[88..116]
    wg_aead_seal(k, 0usize, 0u64, h, 0usize, 32usize, tai64n, 0usize, 12usize, pkt_out, 88usize, ks, tail, tag_tmp)
    blake2s_256_pair(h, 0usize, 32usize, pkt_out, 88usize, 28usize, h_tmp, 0usize)
    copy_bytes(h, 0usize, h_tmp, 0usize, 32usize)

    // mac1 = BLAKE2s-128(key=BLAKE2s("mac1----" || S_r^pub), pkt[0..116])
    let mut mac_tmp = alloc<u8>(16usize) in ir
    wg_mac1_key(resp_pub, 0usize, mkey, 0usize)
    blake2s_128_keyed(mkey, 0usize, 32usize, pkt_out, 0usize, 116usize, mac_tmp, 0usize)
    copy_bytes(pkt_out, 116usize, mac_tmp, 0usize, 16usize)
    copy_bytes(mac1_out, 0usize, mac_tmp, 0usize, 16usize)

    // mac2
    if has_cookie {
      blake2s_128_keyed(cookie16, 0usize, 16usize, pkt_out, 0usize, 132usize, mac_tmp, 0usize)
      copy_bytes(pkt_out, 132usize, mac_tmp, 0usize, 16usize)
    } else {
      zero_bytes(pkt_out, 132usize, 16usize)
    }

    copy_bytes(ck_out, 0usize, ck, 0usize, 32usize)
    copy_bytes(h_out, 0usize, h, 0usize, 32usize)
    WG_OK
  }
}

fn wg_consume_initiation(
  resp_priv: &[u8], resp_pub: &[u8], expected_peer_pub: &[u8],
  last_tai64n: &[u8], require_mac2: bool, expected_cookie16: &[u8],
  pkt_in: &[u8], pkt_len: usize,
  out_sender_idx: &mut [u32], out_ephem_pub: &mut [u8], out_tai64n: &mut [u8],
  ck_out: &mut [u8], h_out: &mut [u8], mac1_out: &mut [u8]
) -> i32 {
  if pkt_len < 4usize { return ERR_TRUNCATED }
  if pkt_in[0usize] != WG_TYPE_INIT { return ERR_BAD_TYPE }
  if pkt_in[1usize] != 0u8 || pkt_in[2usize] != 0u8 || pkt_in[3usize] != 0u8 { return ERR_BAD_RESERVED }
  if pkt_len != WG_INIT_LEN {
    return if pkt_len < WG_INIT_LEN { ERR_TRUNCATED } else { ERR_BAD_LENGTH }
  }

  region cr {
    let mut mkey = alloc<u8>(32usize) in cr
    let mut mac_calc = alloc<u8>(16usize) in cr
    wg_mac1_key(resp_pub, 0usize, mkey, 0usize)
    blake2s_128_keyed(mkey, 0usize, 32usize, pkt_in, 0usize, 116usize, mac_calc, 0usize)
    if !ct_eq_bytes(mac_calc, 0usize, pkt_in, 116usize, 16usize) {
      return ERR_BAD_MAC1
    }
    copy_bytes(mac1_out, 0usize, pkt_in, 116usize, 16usize)

    let mac2_nonzero: bool = !ct_is_all_zero(pkt_in, 132usize, 16usize)
    if require_mac2 || mac2_nonzero {
      blake2s_128_keyed(expected_cookie16, 0usize, 16usize, pkt_in, 0usize, 132usize, mac_calc, 0usize)
      if !ct_eq_bytes(mac_calc, 0usize, pkt_in, 132usize, 16usize) {
        return ERR_BAD_MAC2
      }
    }

    let mut ck = alloc<u8>(32usize) in cr
    let mut h = alloc<u8>(32usize) in cr
    let mut h_tmp = alloc<u8>(32usize) in cr
    let mut ss = alloc<u8>(32usize) in cr
    let mut k = alloc<u8>(32usize) in cr
    let mut dec_static = alloc<u8>(32usize) in cr
    let mut dec_ts = alloc<u8>(12usize) in cr
    let mut ks = alloc<u8>(128usize) in cr
    let mut tail = alloc<u8>(16usize) in cr
    let mut tag_c = alloc<u8>(16usize) in cr

    wg_init_constants(ck, h)
    blake2s_256_pair(h, 0usize, 32usize, resp_pub, 0usize, 32usize, h_tmp, 0usize)
    copy_bytes(h, 0usize, h_tmp, 0usize, 32usize)

    // Unencrypted ephemeral E_i^pub = pkt_in[8..40]
    wg_kdf1(ck, 0usize, pkt_in, 8usize, 32usize, h_tmp, 0usize)
    copy_bytes(ck, 0usize, h_tmp, 0usize, 32usize)
    blake2s_256_pair(h, 0usize, 32usize, pkt_in, 8usize, 32usize, h_tmp, 0usize)
    copy_bytes(h, 0usize, h_tmp, 0usize, 32usize)

    // ss_es = DH(S_r^priv, E_i^pub)
    let rc1: i32 = x25519_dh(ss, 0usize, resp_priv, 0usize, pkt_in, 8usize)
    if rc1 != WG_OK { return rc1 }
    wg_kdf2(ck, 0usize, ss, 0usize, 32usize, h_tmp, 0usize, k, 0usize)
    copy_bytes(ck, 0usize, h_tmp, 0usize, 32usize)

    // Decrypt static public key
    let rc2: i32 = wg_aead_open(k, 0usize, 0u64, h, 0usize, 32usize, pkt_in, 40usize, 32usize, dec_static, 0usize, ks, tail, tag_c)
    if rc2 != WG_OK { return rc2 }
    if !ct_eq_bytes(dec_static, 0usize, expected_peer_pub, 0usize, 32usize) {
      return ERR_BAD_PEER_STATIC
    }
    blake2s_256_pair(h, 0usize, 32usize, pkt_in, 40usize, 48usize, h_tmp, 0usize)
    copy_bytes(h, 0usize, h_tmp, 0usize, 32usize)

    // ss_ss = DH(S_r^priv, S_i^pub)
    let rc3: i32 = x25519_dh(ss, 0usize, resp_priv, 0usize, dec_static, 0usize)
    if rc3 != WG_OK { return rc3 }
    wg_kdf2(ck, 0usize, ss, 0usize, 32usize, h_tmp, 0usize, k, 0usize)
    copy_bytes(ck, 0usize, h_tmp, 0usize, 32usize)

    // Decrypt TAI64N timestamp
    let rc4: i32 = wg_aead_open(k, 0usize, 0u64, h, 0usize, 32usize, pkt_in, 88usize, 12usize, dec_ts, 0usize, ks, tail, tag_c)
    if rc4 != WG_OK { return rc4 }
    let rc5: i32 = tai64n_validate(dec_ts, 0usize)
    if rc5 != WG_OK { return rc5 }
    if !tai64n_is_strictly_newer(dec_ts, 0usize, last_tai64n, 0usize) {
      return ERR_STALE_TIMESTAMP
    }
    blake2s_256_pair(h, 0usize, 32usize, pkt_in, 88usize, 28usize, h_tmp, 0usize)
    copy_bytes(h, 0usize, h_tmp, 0usize, 32usize)

    out_sender_idx[0usize] = load_le32(pkt_in, 4usize)
    copy_bytes(out_ephem_pub, 0usize, pkt_in, 8usize, 32usize)
    copy_bytes(out_tai64n, 0usize, dec_ts, 0usize, 12usize)
    copy_bytes(ck_out, 0usize, ck, 0usize, 32usize)
    copy_bytes(h_out, 0usize, h, 0usize, 32usize)
    WG_OK
  }
}

fn wg_create_cookie_reply(
  resp_pub: &[u8], receiver_idx: u32, nonce24: &[u8], cookie16: &[u8],
  triggering_mac1: &[u8], pkt_out: &mut [u8]
) -> i32 {
  if pkt_out.len() < WG_COOKIE_LEN { return ERR_CAPACITY }
  region cr {
    let mut ckey = alloc<u8>(32usize) in cr
    let mut ks = alloc<u8>(128usize) in cr
    let mut tail = alloc<u8>(16usize) in cr
    let mut tag_tmp = alloc<u8>(16usize) in cr
    wg_cookie_key(resp_pub, 0usize, ckey, 0usize)
    pkt_out[0usize] = WG_TYPE_COOKIE
    pkt_out[1usize] = 0u8; pkt_out[2usize] = 0u8; pkt_out[3usize] = 0u8
    store_le32(pkt_out, 4usize, receiver_idx)
    copy_bytes(pkt_out, 8usize, nonce24, 0usize, 24usize)
    xaead_seal(ckey, 0usize, nonce24, 0usize, triggering_mac1, 0usize, 16usize, cookie16, 0usize, 16usize, pkt_out, 32usize, ks, tail, tag_tmp)
    WG_OK
  }
}

fn wg_consume_cookie_reply(
  resp_pub: &[u8], expected_receiver_idx: u32, last_sent_mac1: &[u8],
  pkt_in: &[u8], pkt_len: usize, out_cookie16: &mut [u8]
) -> i32 {
  if pkt_len < 4usize { return ERR_TRUNCATED }
  if pkt_in[0usize] != WG_TYPE_COOKIE { return ERR_BAD_TYPE }
  if pkt_in[1usize] != 0u8 || pkt_in[2usize] != 0u8 || pkt_in[3usize] != 0u8 { return ERR_BAD_RESERVED }
  if pkt_len != WG_COOKIE_LEN {
    return if pkt_len < WG_COOKIE_LEN { ERR_TRUNCATED } else { ERR_BAD_LENGTH }
  }
  let ridx: u32 = load_le32(pkt_in, 4usize)
  if ridx != expected_receiver_idx { return ERR_INDEX_MISMATCH }

  region cr {
    let mut ckey = alloc<u8>(32usize) in cr
    let mut ks = alloc<u8>(128usize) in cr
    let mut tail = alloc<u8>(16usize) in cr
    let mut tag_c = alloc<u8>(16usize) in cr
    wg_cookie_key(resp_pub, 0usize, ckey, 0usize)
    xaead_open(ckey, 0usize, pkt_in, 8usize, last_sent_mac1, 0usize, 16usize, pkt_in, 32usize, 16usize, out_cookie16, 0usize, ks, tail, tag_c)
  }
}

fn wg_create_response(
  resp_ephem_priv: &[u8], init_pub: &[u8], init_ephem_pub: &[u8], psk32: &[u8],
  sender_idx: u32, receiver_idx: u32, ck_in: &[u8], h_in: &[u8],
  cookie16: &[u8], has_cookie: bool,
  pkt_out: &mut [u8], out_t_recv: &mut [u8], out_t_send: &mut [u8]
) -> i32 {
  if pkt_out.len() < WG_RESP_LEN { return ERR_CAPACITY }
  region rr {
    let mut ck = alloc<u8>(32usize) in rr
    let mut h = alloc<u8>(32usize) in rr
    let mut h_tmp = alloc<u8>(32usize) in rr
    let mut ephem_pub = alloc<u8>(32usize) in rr
    let mut ss = alloc<u8>(32usize) in rr
    let mut tau = alloc<u8>(32usize) in rr
    let mut k = alloc<u8>(32usize) in rr
    let mut mkey = alloc<u8>(32usize) in rr
    let mut empty = alloc<u8>(1usize) in rr
    let mut ks = alloc<u8>(128usize) in rr
    let mut tail = alloc<u8>(16usize) in rr
    let mut tag_tmp = alloc<u8>(16usize) in rr
    empty[0usize] = 0u8
    copy_bytes(ck, 0usize, ck_in, 0usize, 32usize)
    copy_bytes(h, 0usize, h_in, 0usize, 32usize)

    x25519_public(ephem_pub, 0usize, resp_ephem_priv, 0usize)
    wg_kdf1(ck, 0usize, ephem_pub, 0usize, 32usize, h_tmp, 0usize)
    copy_bytes(ck, 0usize, h_tmp, 0usize, 32usize)
    blake2s_256_pair(h, 0usize, 32usize, ephem_pub, 0usize, 32usize, h_tmp, 0usize)
    copy_bytes(h, 0usize, h_tmp, 0usize, 32usize)

    // ss_ee = DH(E_r^priv, E_i^pub)
    let rc1: i32 = x25519_dh(ss, 0usize, resp_ephem_priv, 0usize, init_ephem_pub, 0usize)
    if rc1 != WG_OK { return rc1 }
    wg_kdf1(ck, 0usize, ss, 0usize, 32usize, h_tmp, 0usize)
    copy_bytes(ck, 0usize, h_tmp, 0usize, 32usize)

    // ss_se = DH(E_r^priv, S_i^pub)
    let rc2: i32 = x25519_dh(ss, 0usize, resp_ephem_priv, 0usize, init_pub, 0usize)
    if rc2 != WG_OK { return rc2 }
    wg_kdf1(ck, 0usize, ss, 0usize, 32usize, h_tmp, 0usize)
    copy_bytes(ck, 0usize, h_tmp, 0usize, 32usize)

    // (C, tau, k) = KDF3(C, Q)
    wg_kdf3(ck, 0usize, psk32, 0usize, 32usize, h_tmp, 0usize, tau, 0usize, k, 0usize)
    copy_bytes(ck, 0usize, h_tmp, 0usize, 32usize)
    blake2s_256_pair(h, 0usize, 32usize, tau, 0usize, 32usize, h_tmp, 0usize)
    copy_bytes(h, 0usize, h_tmp, 0usize, 32usize)

    pkt_out[0usize] = WG_TYPE_RESP
    pkt_out[1usize] = 0u8; pkt_out[2usize] = 0u8; pkt_out[3usize] = 0u8
    store_le32(pkt_out, 4usize, sender_idx)
    store_le32(pkt_out, 8usize, receiver_idx)
    copy_bytes(pkt_out, 12usize, ephem_pub, 0usize, 32usize)

    // encrypted_nothing = AEAD(k, 0, empty, H) -> pkt_out[44..60]
    wg_aead_seal(k, 0usize, 0u64, h, 0usize, 32usize, empty, 0usize, 0usize, pkt_out, 44usize, ks, tail, tag_tmp)
    blake2s_256_pair(h, 0usize, 32usize, pkt_out, 44usize, 16usize, h_tmp, 0usize)
    copy_bytes(h, 0usize, h_tmp, 0usize, 32usize)

    // mac1 keyed with S_i^pub
    let mut mac_tmp = alloc<u8>(16usize) in rr
    wg_mac1_key(init_pub, 0usize, mkey, 0usize)
    blake2s_128_keyed(mkey, 0usize, 32usize, pkt_out, 0usize, 60usize, mac_tmp, 0usize)
    copy_bytes(pkt_out, 60usize, mac_tmp, 0usize, 16usize)
    if has_cookie {
      blake2s_128_keyed(cookie16, 0usize, 16usize, pkt_out, 0usize, 76usize, mac_tmp, 0usize)
      copy_bytes(pkt_out, 76usize, mac_tmp, 0usize, 16usize)
    } else {
      zero_bytes(pkt_out, 76usize, 16usize)
    }

    // Transport keys: (T_i_send, T_i_recv) = KDF2(C, empty)
    // Responder receives with T_i_send, sends with T_i_recv
    wg_kdf2(ck, 0usize, empty, 0usize, 0usize, out_t_recv, 0usize, out_t_send, 0usize)
    WG_OK
  }
}

fn wg_consume_response(
  init_priv: &[u8], init_pub: &[u8], init_ephem_priv: &[u8], psk32: &[u8],
  expected_receiver_idx: u32, require_mac2: bool, expected_cookie16: &[u8],
  ck_in: &[u8], h_in: &[u8], pkt_in: &[u8], pkt_len: usize,
  out_resp_sender_idx: &mut [u32], out_t_send: &mut [u8], out_t_recv: &mut [u8]
) -> i32 {
  if pkt_len < 4usize { return ERR_TRUNCATED }
  if pkt_in[0usize] != WG_TYPE_RESP { return ERR_BAD_TYPE }
  if pkt_in[1usize] != 0u8 || pkt_in[2usize] != 0u8 || pkt_in[3usize] != 0u8 { return ERR_BAD_RESERVED }
  if pkt_len != WG_RESP_LEN {
    return if pkt_len < WG_RESP_LEN { ERR_TRUNCATED } else { ERR_BAD_LENGTH }
  }
  let ridx: u32 = load_le32(pkt_in, 8usize)
  if ridx != expected_receiver_idx { return ERR_INDEX_MISMATCH }

  region cr {
    let mut mkey = alloc<u8>(32usize) in cr
    let mut mac_calc = alloc<u8>(16usize) in cr
    wg_mac1_key(init_pub, 0usize, mkey, 0usize)
    blake2s_128_keyed(mkey, 0usize, 32usize, pkt_in, 0usize, 60usize, mac_calc, 0usize)
    if !ct_eq_bytes(mac_calc, 0usize, pkt_in, 60usize, 16usize) {
      return ERR_BAD_MAC1
    }
    let mac2_nonzero: bool = !ct_is_all_zero(pkt_in, 76usize, 16usize)
    if require_mac2 || mac2_nonzero {
      blake2s_128_keyed(expected_cookie16, 0usize, 16usize, pkt_in, 0usize, 76usize, mac_calc, 0usize)
      if !ct_eq_bytes(mac_calc, 0usize, pkt_in, 76usize, 16usize) {
        return ERR_BAD_MAC2
      }
    }

    let mut ck = alloc<u8>(32usize) in cr
    let mut h = alloc<u8>(32usize) in cr
    let mut h_tmp = alloc<u8>(32usize) in cr
    let mut ss = alloc<u8>(32usize) in cr
    let mut tau = alloc<u8>(32usize) in cr
    let mut k = alloc<u8>(32usize) in cr
    let mut empty = alloc<u8>(1usize) in cr
    let mut ks = alloc<u8>(128usize) in cr
    let mut tail = alloc<u8>(16usize) in cr
    let mut tag_c = alloc<u8>(16usize) in cr
    empty[0usize] = 0u8
    copy_bytes(ck, 0usize, ck_in, 0usize, 32usize)
    copy_bytes(h, 0usize, h_in, 0usize, 32usize)

    // E_r^pub = pkt_in[12..44]
    wg_kdf1(ck, 0usize, pkt_in, 12usize, 32usize, h_tmp, 0usize)
    copy_bytes(ck, 0usize, h_tmp, 0usize, 32usize)
    blake2s_256_pair(h, 0usize, 32usize, pkt_in, 12usize, 32usize, h_tmp, 0usize)
    copy_bytes(h, 0usize, h_tmp, 0usize, 32usize)

    // ss_ee = DH(E_i^priv, E_r^pub)
    let rc1: i32 = x25519_dh(ss, 0usize, init_ephem_priv, 0usize, pkt_in, 12usize)
    if rc1 != WG_OK { return rc1 }
    wg_kdf1(ck, 0usize, ss, 0usize, 32usize, h_tmp, 0usize)
    copy_bytes(ck, 0usize, h_tmp, 0usize, 32usize)

    // ss_se = DH(S_i^priv, E_r^pub)
    let rc2: i32 = x25519_dh(ss, 0usize, init_priv, 0usize, pkt_in, 12usize)
    if rc2 != WG_OK { return rc2 }
    wg_kdf1(ck, 0usize, ss, 0usize, 32usize, h_tmp, 0usize)
    copy_bytes(ck, 0usize, h_tmp, 0usize, 32usize)

    wg_kdf3(ck, 0usize, psk32, 0usize, 32usize, h_tmp, 0usize, tau, 0usize, k, 0usize)
    copy_bytes(ck, 0usize, h_tmp, 0usize, 32usize)
    blake2s_256_pair(h, 0usize, 32usize, tau, 0usize, 32usize, h_tmp, 0usize)
    copy_bytes(h, 0usize, h_tmp, 0usize, 32usize)

    // Verify encrypted_nothing tag
    let rc3: i32 = wg_aead_open(k, 0usize, 0u64, h, 0usize, 32usize, pkt_in, 44usize, 0usize, empty, 0usize, ks, tail, tag_c)
    if rc3 != WG_OK { return rc3 }
    blake2s_256_pair(h, 0usize, 32usize, pkt_in, 44usize, 16usize, h_tmp, 0usize)
    copy_bytes(h, 0usize, h_tmp, 0usize, 32usize)

    out_resp_sender_idx[0usize] = load_le32(pkt_in, 4usize)
    wg_kdf2(ck, 0usize, empty, 0usize, 0usize, out_t_send, 0usize, out_t_recv, 0usize)
    WG_OK
  }
}

// Validate inner IPv4 or IPv6 packet header (returns 4 for IPv4, 6 for IPv6, 0 for keepalive, <0 on malformed)
fn wg_validate_inner_ip(plain: &[u8], poff: usize, plen: usize) -> i32 {
  if plen == 0usize { return 0i32 } // WireGuard keepalive
  let ver: u8 = (plain[poff] >> 4u8) & 15u8
  if ver == 4u8 {
    if plen < 20usize { return ERR_BAD_IP_PKT }
    let ihl: usize = ((plain[poff] & 15u8) as usize) * 4usize
    let tot: usize = load_be16(plain, poff + 2usize) as usize
    if ihl < 20usize || tot < ihl || tot > plen { return ERR_BAD_IP_PKT }
    return 4i32
  }
  if ver == 6u8 {
    if plen < 40usize { return ERR_BAD_IP_PKT }
    let pay: usize = load_be16(plain, poff + 4usize) as usize
    if 40usize + pay > plen { return ERR_BAD_IP_PKT }
    return 6i32
  }
  ERR_BAD_IP_PKT
}

// Type 4 Transport Data Seal (zero per-packet heap allocation; caller provides scratch)
fn wg_transport_seal(
  t_send: &[u8], koff: usize, receiver_idx: u32, counter: u64,
  inner: &[u8], ioff: usize, ilen: usize,
  pad_scratch: &mut [u8], wire_out: &mut [u8], woff: usize, out_wlen: &mut [usize],
  ks: &mut [u8], tail: &mut [u8], tag_tmp: &mut [u8]
) -> i32 {
  if out_wlen.len < 1usize { return ERR_CAPACITY }
  if out_wlen.len >= 1usize { out_wlen[0usize] = 0usize }
  if counter >= REJECT_AFTER_MESSAGES { return ERR_COUNTER_WRAP }
  let padded: usize = if ilen == 0usize { 0usize } else { ((ilen + 15usize) >> 4usize) << 4usize }
  let total: usize = 16usize + padded + 16usize
  let wcap: usize = wire_out.len
  if woff + total > wcap || padded > pad_scratch.len { return ERR_CAPACITY }

  if woff + 3usize < wcap {
    wire_out[woff] = WG_TYPE_TRANSPORT
    wire_out[woff + 1usize] = 0u8
    wire_out[woff + 2usize] = 0u8
    wire_out[woff + 3usize] = 0u8
  }
  store_le32(wire_out, woff + 4usize, receiver_idx)
  store_le64(wire_out, woff + 8usize, counter)

  if ilen == padded {
    wg_aead_seal(t_send, koff, counter, t_send, 0usize, 0usize, inner, ioff, padded, wire_out, woff + 16usize, ks, tail, tag_tmp)
  } else {
    copy_bytes(pad_scratch, 0usize, inner, ioff, ilen)
    zero_bytes(pad_scratch, ilen, padded - ilen)
    wg_aead_seal(t_send, koff, counter, t_send, 0usize, 0usize, pad_scratch, 0usize, padded, wire_out, woff + 16usize, ks, tail, tag_tmp)
  }
  if out_wlen.len >= 1usize { out_wlen[0usize] = total }
  WG_OK
}

// Type 4 Transport Data Open: header check -> counter wrap -> read-only replay precheck ->
// verify-before-decrypt AEAD -> commit replay filter -> inner IP validation.
fn wg_transport_open(
  t_recv: &[u8], koff: usize, wire: &[u8], woff: usize, wlen: usize,
  replay_ring: &mut [u64], roff: usize, replay_meta: &mut [u64], moff: usize,
  plain_out: &mut [u8], poff: usize, out_plen: &mut [usize],
  ks: &mut [u8], tail: &mut [u8], tag_calc: &mut [u8]
) -> i32 {
  if out_plen.len < 1usize { return ERR_CAPACITY }
  if out_plen.len >= 1usize { out_plen[0usize] = 0usize }
  if wlen < 4usize || woff + wlen > wire.len { return ERR_TRUNCATED }
  let wcap: usize = wire.len
  if woff + 3usize < wcap {
    if wire[woff] != WG_TYPE_TRANSPORT { return ERR_BAD_TYPE }
    if wire[woff + 1usize] != 0u8 || wire[woff + 2usize] != 0u8 || wire[woff + 3usize] != 0u8 { return ERR_BAD_RESERVED }
  } else {
    return ERR_TRUNCATED
  }
  if wlen < WG_TRANSPORT_MIN_LEN { return ERR_TRUNCATED }
  let ct_len: usize = wlen - 32usize
  if (ct_len & 15usize) != 0usize { return ERR_BAD_LENGTH }
  if poff + ct_len > plain_out.len { return ERR_CAPACITY }

  let counter: u64 = load_le64(wire, woff + 8usize)
  let pre_rc: i32 = replay_check_readonly(replay_ring, roff, replay_meta, moff, counter)
  if pre_rc != WG_OK { return pre_rc }

  let aead_rc: i32 = wg_aead_open(t_recv, koff, counter, t_recv, 0usize, 0usize, wire, woff + 16usize, ct_len, plain_out, poff, ks, tail, tag_calc)
  if aead_rc != WG_OK { return aead_rc }

  let com_rc: i32 = replay_commit(replay_ring, roff, replay_meta, moff, counter)
  if com_rc != WG_OK { return com_rc }

  if ct_len > 0usize {
    let ip_rc: i32 = wg_validate_inner_ip(plain_out, poff, ct_len)
    if ip_rc < 0i32 { return ip_rc }
  }
  if out_plen.len >= 1usize { out_plen[0usize] = ct_len }
  WG_OK
}

// ============================================================================
// 10. Deterministic Demo Keys, Inner IP Packet Builders & Full Handshake Driver
// ============================================================================

fn fill_det_bytes(dst: &mut [u8], off: usize, n: usize, seed: u64) -> () {
  let mut st: u64 = seed
  let mut i: usize = 0usize
  while i < n {
    st = splitmix64(st)
    let mut k: usize = 0usize
    while k < 8usize && i < n {
      dst[off + i] = ((st >> ((k as u64) * 8u64)) & 255u64) as u8
      i = i + 1usize
      k = k + 1usize
    }
  }
}

fn build_ipv4_pkt(dst: &mut [u8], off: usize, src_ip: u32, dst_ip: u32, payload_len: usize, seq: u64) -> usize {
  let tot: usize = 20usize + payload_len
  let dlen: usize = dst.len
  if off + 19usize < dlen {
    dst[off] = 0x45u8
    dst[off + 1usize] = 0u8
    dst[off + 8usize] = 64u8
    dst[off + 9usize] = 17u8
  }
  store_be16(dst, off + 2usize, tot as u16)
  store_be16(dst, off + 4usize, (seq & 0xFFFFu64) as u16)
  store_be16(dst, off + 6usize, 0x4000u16)
  store_be16(dst, off + 10usize, 0u16)
  store_be32(dst, off + 12usize, src_ip)
  store_be32(dst, off + 16usize, dst_ip)
  let pbase: usize = off + 20usize
  if pbase + payload_len <= dlen {
    for i in 0usize..payload_len {
      dst[pbase + i] = ((seq + (i as u64) * 13u64) & 255u64) as u8
    }
  }
  tot
}

fn build_ipv6_pkt(dst: &mut [u8], off: usize, shi: u64, slo: u64, dhi: u64, dlo: u64, payload_len: usize, seq: u64) -> usize {
  let tot: usize = 40usize + payload_len
  let dlen: usize = dst.len
  if off + 7usize < dlen {
    dst[off] = 0x60u8
    dst[off + 1usize] = 0u8; dst[off + 2usize] = 0u8; dst[off + 3usize] = 0u8
    dst[off + 6usize] = 17u8
    dst[off + 7usize] = 64u8
  }
  store_be16(dst, off + 4usize, payload_len as u16)
  write_u64_be(dst, off + 8usize, shi)
  write_u64_be(dst, off + 16usize, slo)
  write_u64_be(dst, off + 24usize, dhi)
  write_u64_be(dst, off + 32usize, dlo)
  let pbase: usize = off + 40usize
  if pbase + payload_len <= dlen {
    for i in 0usize..payload_len {
      dst[pbase + i] = ((seq ^ ((i as u64) * 31u64)) & 255u64) as u8
    }
  }
  tot
}

// Setup canonical demo keyset for handshake & verify-pkt CLI
fn setup_demo_keys(
  init_priv: &mut [u8], init_pub: &mut [u8], init_ephem1: &mut [u8], init_ephem2: &mut [u8],
  resp_priv: &mut [u8], resp_pub: &mut [u8], resp_ephem: &mut [u8], psk: &mut [u8],
  nonce24: &mut [u8], ep_bytes: &mut [u8], ts1: &mut [u8], ts2: &mut [u8]
) -> () {
  fill_det_bytes(init_priv, 0usize, 32usize, 0x1111222233334444u64)
  x25519_public(init_pub, 0usize, init_priv, 0usize)
  fill_det_bytes(init_ephem1, 0usize, 32usize, 0x2222333344445555u64)
  fill_det_bytes(init_ephem2, 0usize, 32usize, 0x3333444455556666u64)
  fill_det_bytes(resp_priv, 0usize, 32usize, 0x5555666677778888u64)
  x25519_public(resp_pub, 0usize, resp_priv, 0usize)
  fill_det_bytes(resp_ephem, 0usize, 32usize, 0x777788889999AAAAu64)
  fill_det_bytes(psk, 0usize, 32usize, 0x9999AAAABBBBCCCCu64)
  fill_det_bytes(nonce24, 0usize, 24usize, 0xCAFEBABE12345678u64)
  // Endpoint: 198.51.100.10:51820 (6 bytes)
  ep_bytes[0usize] = 198u8; ep_bytes[1usize] = 51u8; ep_bytes[2usize] = 100u8; ep_bytes[3usize] = 10u8
  ep_bytes[4usize] = 0xcau8; ep_bytes[5usize] = 0x6cu8
  // TAI64N timestamps: 0x4000000067890001 + 1000 ns, then + 2000 ns
  write_u64_be(ts1, 0usize, 0x4000000067890001u64)
  store_be32(ts1, 8usize, 1000u32)
  write_u64_be(ts2, 0usize, 0x4000000067890001u64)
  store_be32(ts2, 8usize, 2000u32)
}

// ============================================================================
// 11. Matched-Core 500,000-Packet Benchmark Shard (Exact 6-Mode Parity)
// ============================================================================

fn build_bench_routing_tables(
  v4_addr: &mut [u32], v4_plen: &mut [u8], v4_ch0: &mut [u32], v4_ch1: &mut [u32], v4_peer: &mut [u32], v4_meta: &mut [usize],
  v6_hi: &mut [u64], v6_lo: &mut [u64], v6_plen: &mut [u8], v6_ch0: &mut [u32], v6_ch1: &mut [u32], v6_peer: &mut [u32], v6_meta: &mut [usize]
) -> i32 {
  pat4_init(v4_addr, v4_plen, v4_ch0, v4_ch1, v4_peer, v4_meta)
  pat6_init(v6_hi, v6_lo, v6_plen, v6_ch0, v6_ch1, v6_peer, v6_meta)

  // Broad /16 base fallback for peer 0, then specific /24 and /32 per peer (0..15)
  if pat4_insert(v4_addr, v4_plen, v4_ch0, v4_ch1, v4_peer, v4_meta, 0x0A640000u32, 16u8, 0u32) != WG_OK { return ERR_CAPACITY }
  if pat6_insert(v6_hi, v6_lo, v6_plen, v6_ch0, v6_ch1, v6_peer, v6_meta, 0xFD00000000000000u64, 0u64, 16u8, 0u32) != WG_OK { return ERR_CAPACITY }

  for p in 0usize..BENCH_PEERS {
    let pu: u32 = p as u32
    // IPv4: 10.100.<p>.0/24 -> peer p, plus host /32 10.200.0.<p+1>/32 -> peer p
    let net4: u32 = 0x0A640000u32 | (pu << 8u32)
    if pat4_insert(v4_addr, v4_plen, v4_ch0, v4_ch1, v4_peer, v4_meta, net4, 24u8, pu) != WG_OK { return ERR_CAPACITY }
    let host4: u32 = 0x0AC80000u32 | (pu + 1u32)
    if pat4_insert(v4_addr, v4_plen, v4_ch0, v4_ch1, v4_peer, v4_meta, host4, 32u8, pu) != WG_OK { return ERR_CAPACITY }
    // IPv6: fd00:0001:<p>::/48 -> peer p
    let hi6: u64 = 0xFD00000100000000u64 | ((pu as u64) << 16u64)
    if pat6_insert(v6_hi, v6_lo, v6_plen, v6_ch0, v6_ch1, v6_peer, v6_meta, hi6, 0u64, 48u8, pu) != WG_OK { return ERR_CAPACITY }
  }
  WG_OK
}

// Returns non-zero FNV-1a digest for shard s processing packets [p0, p1), or 0 on error.
fn run_bench_shard(
  s: usize, p0: usize, p1: usize,
  v4_addr: &[u32], v4_plen: &[u8], v4_ch0: &[u32], v4_ch1: &[u32], v4_peer: &[u32],
  v6_hi: &[u64], v6_lo: &[u64], v6_plen: &[u8], v6_ch0: &[u32], v6_ch1: &[u32], v6_peer: &[u32]
) -> u64 {
  region sr {
    let su: u64 = (s as u64) + 1u64
    // 1. Full Noise_IKpsk2 + PSK + Cookie Reply handshake for this shard
    let mut i_priv = alloc<u8>(32usize) in sr
    let mut i_pub = alloc<u8>(32usize) in sr
    let mut i_eph = alloc<u8>(32usize) in sr
    let mut r_priv = alloc<u8>(32usize) in sr
    let mut r_pub = alloc<u8>(32usize) in sr
    let mut r_eph = alloc<u8>(32usize) in sr
    let mut psk = alloc<u8>(32usize) in sr
    let mut nonce24 = alloc<u8>(24usize) in sr
    let mut ep = alloc<u8>(6usize) in sr
    let mut ts = alloc<u8>(12usize) in sr
    let mut prev_ts = alloc<u8>(12usize) in sr
    let mut cookie_r = alloc<u8>(16usize) in sr
    let mut cookie_i = alloc<u8>(16usize) in sr
    let mut mac1_i = alloc<u8>(16usize) in sr
    let mut mac1_r = alloc<u8>(16usize) in sr
    let mut ck_i = alloc<u8>(32usize) in sr
    let mut h_i = alloc<u8>(32usize) in sr
    let mut ck_r = alloc<u8>(32usize) in sr
    let mut h_r = alloc<u8>(32usize) in sr
    let mut dec_eph = alloc<u8>(32usize) in sr
    let mut dec_ts = alloc<u8>(12usize) in sr
    let mut t_is = alloc<u8>(32usize) in sr
    let mut t_ir = alloc<u8>(32usize) in sr
    let mut t_rs = alloc<u8>(32usize) in sr
    let mut t_rr = alloc<u8>(32usize) in sr
    let mut pkt1 = alloc<u8>(148usize) in sr
    let mut pkt2 = alloc<u8>(92usize) in sr
    let mut pkt3 = alloc<u8>(64usize) in sr
    let mut sidx_out = alloc<u32>(1usize) in sr

    fill_det_bytes(i_priv, 0usize, 32usize, wrapping_mul(su, 0x9e3779b97f4a7c15u64) ^ 0x101u64)
    x25519_public(i_pub, 0usize, i_priv, 0usize)
    fill_det_bytes(i_eph, 0usize, 32usize, wrapping_mul(su, 0x9e3779b97f4a7c15u64) ^ 0x202u64)
    fill_det_bytes(r_priv, 0usize, 32usize, wrapping_mul(su, 0x9e3779b97f4a7c15u64) ^ 0x303u64)
    x25519_public(r_pub, 0usize, r_priv, 0usize)
    fill_det_bytes(r_eph, 0usize, 32usize, wrapping_mul(su, 0x9e3779b97f4a7c15u64) ^ 0x404u64)
    fill_det_bytes(psk, 0usize, 32usize, wrapping_mul(su, 0x9e3779b97f4a7c15u64) ^ 0x505u64)
    fill_det_bytes(nonce24, 0usize, 24usize, wrapping_mul(su, 0xbf58476d1ce4e5b9u64))
    ep[0usize] = 198u8; ep[1usize] = 51u8; ep[2usize] = 100u8; ep[3usize] = (s & 255usize) as u8
    ep[4usize] = 0xcau8; ep[5usize] = 0x6cu8
    zero_bytes(prev_ts, 0usize, 12usize)
    write_u64_be(ts, 0usize, 0x4000000067890000u64 + su)
    store_be32(ts, 8usize, 500u32)

    let i_idx: u32 = wrapping_mul((s as u32) + 1u32, 0x01010101u32)
    let r_idx: u32 = wrapping_mul((s as u32) + 1u32, 0x02030507u32)
    let sk0: u64 = splitmix64(su ^ 0xA5A5A5A5u64)
    let sk1: u64 = splitmix64(su ^ 0x5A5A5A5Au64)
    wg_derive_cookie(sk0, sk1, ep, 0usize, 6usize, cookie_r, 0usize)

    // Initial Type 1 without cookie -> responder issues Type 3 Cookie Reply -> initiator resends with MAC2
    if wg_create_initiation(i_priv, i_pub, i_eph, r_pub, i_idx, ts, cookie_r, false, pkt1, ck_i, h_i, mac1_i) != WG_OK { return 0u64 }
    if wg_consume_initiation(r_priv, r_pub, i_pub, prev_ts, true, cookie_r, pkt1, WG_INIT_LEN, sidx_out, dec_eph, dec_ts, ck_r, h_r, mac1_r) != ERR_BAD_MAC2 { return 0u64 }
    if wg_create_cookie_reply(r_pub, i_idx, nonce24, cookie_r, mac1_r, pkt3) != WG_OK { return 0u64 }
    if wg_consume_cookie_reply(r_pub, i_idx, mac1_i, pkt3, WG_COOKIE_LEN, cookie_i) != WG_OK { return 0u64 }

    // Resend Type 1 with decrypted cookie MAC2 + incremented timestamp
    store_be32(ts, 8usize, 1000u32)
    if wg_create_initiation(i_priv, i_pub, i_eph, r_pub, i_idx, ts, cookie_i, true, pkt1, ck_i, h_i, mac1_i) != WG_OK { return 0u64 }
    if wg_consume_initiation(r_priv, r_pub, i_pub, prev_ts, true, cookie_r, pkt1, WG_INIT_LEN, sidx_out, dec_eph, dec_ts, ck_r, h_r, mac1_r) != WG_OK { return 0u64 }
    if wg_create_response(r_eph, i_pub, dec_eph, psk, r_idx, sidx_out[0usize], ck_r, h_r, cookie_r, false, pkt2, t_rr, t_rs) != WG_OK { return 0u64 }
    if wg_consume_response(i_priv, i_pub, i_eph, psk, i_idx, false, cookie_i, ck_i, h_i, pkt2, WG_RESP_LEN, sidx_out, t_is, t_ir) != WG_OK { return 0u64 }
    if !ct_eq_bytes(t_is, 0usize, t_rr, 0usize, 32usize) || !ct_eq_bytes(t_ir, 0usize, t_rs, 0usize, 32usize) { return 0u64 }

    // 2. Build 16-peer transport session keys, SipHash-2-4 index table, and RFC 6479 replay windows
    let mut peer_keys = alloc<u8>(BENCH_PEERS * 32usize) in sr
    let mut peer_ridx = alloc<u32>(BENCH_PEERS) in sr
    let mut peer_seq = alloc<u64>(BENCH_PEERS) in sr
    let mut idx_keys = alloc<u32>(IDX_TBL_CAP) in sr
    let mut idx_vals = alloc<u32>(IDX_TBL_CAP) in sr
    let mut idx_used = alloc<u8>(IDX_TBL_CAP) in sr
    let mut r_rings = alloc<u64>(BENCH_PEERS * REPLAY_RING_WORDS) in sr
    let mut r_metas = alloc<u64>(BENCH_PEERS * 2usize) in sr

    idx_tbl_init(idx_keys, idx_vals, idx_used)
    for p in 0usize..BENCH_PEERS {
      let pm: u8 = ((p * 17usize + s * 7usize) & 255usize) as u8
      for b in 0usize..32usize {
        peer_keys[p * 32usize + b] = t_is[b] ^ pm ^ (b as u8)
      }
      let rid_u: u32 = (((s as u32) + 1u32) << 8u32) | (p as u32)
      peer_ridx[p] = rid_u
      peer_seq[p] = 0u64
      if idx_tbl_insert(sk0, sk1, idx_keys, idx_vals, idx_used, rid_u, p as u32) != WG_OK { return 0u64 }
      replay_init(r_rings, p * REPLAY_RING_WORDS, r_metas, p * 2usize)
    }

    // Per-shard reusable packet buffers (zero per-packet heap allocation)
    let mut inner = alloc<u8>(64usize) in sr
    let mut pad_buf = alloc<u8>(64usize) in sr
    let mut wire = alloc<u8>(128usize) in sr
    let mut dec = alloc<u8>(64usize) in sr
    let mut ks = alloc<u8>(128usize) in sr
    let mut tail = alloc<u8>(16usize) in sr
    let mut tag_c = alloc<u8>(16usize) in sr
    let mut wlen = alloc<usize>(1usize) in sr
    let mut dlen = alloc<usize>(1usize) in sr

    let mut dig: u64 = fnv1a_bytes(FNV_OFFSET, t_is, 0usize, 32usize)
    dig = fnv1a_bytes(dig, t_ir, 0usize, 32usize)
    let mut r_drops: u64 = 0u64
    let mut a_drops: u64 = 0u64

    let mut mod10: usize = p0 % 10usize
    for p in p0..p1 {
      let peer_id: usize = (p + s) & 15usize
      let is_v6: bool = mod10 >= 7usize
      mod10 = mod10 + 1usize
      if mod10 == 10usize { mod10 = 0usize }
      let spoof_src: bool = (p & 511usize) == 127usize
      let seq: u64 = peer_seq[peer_id]
      let dup_inject: bool = ((p & 255usize) == 255usize) && seq >= 4u64
      let src_peer: usize = if spoof_src { (peer_id + 1usize) & 15usize } else { peer_id }

      let mut ilen: usize = 0usize
      let mut tx_peer: u32 = NONE_U32
      if !is_v6 {
        let s_ip: u32 = 0x0A640000u32 | ((src_peer as u32) << 8u32) | (((p & 250usize) + 2usize) as u32)
        let d_ip: u32 = 0x0A640000u32 | ((peer_id as u32) << 8u32) | 1u32
        ilen = build_ipv4_pkt(inner, 0usize, s_ip, d_ip, 28usize, p as u64) // 48 bytes
        tx_peer = pat4_lpm(v4_addr, v4_plen, v4_ch0, v4_ch1, v4_peer, d_ip)
      } else {
        let s_hi: u64 = 0xFD00000100000000u64 | ((src_peer as u64) << 16u64)
        let s_lo: u64 = ((p as u64) & 65535u64) + 1u64
        let d_hi: u64 = 0xFD00000100000000u64 | ((peer_id as u64) << 16u64)
        let d_lo: u64 = 1u64
        ilen = build_ipv6_pkt(inner, 0usize, s_hi, s_lo, d_hi, d_lo, 24usize, p as u64) // 64 bytes
        tx_peer = pat6_lpm(v6_hi, v6_lo, v6_plen, v6_ch0, v6_ch1, v6_peer, d_hi, d_lo)
      }
      if tx_peer != (peer_id as u32) { return 0u64 }

      // Out-of-order burst counter scheduling + periodic duplicate replay test
      let mut ctr: u64 = seq
      if dup_inject {
        ctr = seq - 2u64
      } else {
        let m8: u64 = seq & 7u64
        if m8 == 2u64 { ctr = seq + 1u64 }
        else if m8 == 3u64 { ctr = seq - 1u64 }
        peer_seq[peer_id] = seq + 1u64
      }

      let koff: usize = peer_id * 32usize
      let s_rc: i32 = wg_transport_seal(peer_keys, koff, peer_ridx[peer_id], ctr, inner, 0usize, ilen, pad_buf, wire, 0usize, wlen, ks, tail, tag_c)
      if s_rc != WG_OK { return 0u64 }

      // RX side: SipHash-2-4 receiver index lookup
      let rx_ridx: u32 = load_le32(wire, 4usize)
      let rx_peer_u: u32 = idx_tbl_lookup(sk0, sk1, idx_keys, idx_vals, idx_used, rx_ridx)
      if rx_peer_u == NONE_U32 || rx_peer_u != (peer_id as u32) { return 0u64 }
      let rx_peer: usize = rx_peer_u as usize

      let o_rc: i32 = wg_transport_open(
        peer_keys, rx_peer * 32usize, wire, 0usize, wlen[0usize],
        r_rings, rx_peer * REPLAY_RING_WORDS, r_metas, rx_peer * 2usize,
        dec, 0usize, dlen, ks, tail, tag_c
      )

      if dup_inject {
        if o_rc != ERR_REPLAY_DUP { return 0u64 }
        r_drops = r_drops + 1u64
        dig = fnv1a_u32(dig, 0xDEAD0001u32 ^ (p as u32))
      } else {
        if o_rc != WG_OK { return 0u64 }
        // RX Cryptokey Routing (AllowedIPs) source-IP verification
        let mut allowed_peer: u32 = NONE_U32
        if !is_v6 {
          let rx_src4: u32 = load_be32(dec, 12usize)
          allowed_peer = pat4_lpm(v4_addr, v4_plen, v4_ch0, v4_ch1, v4_peer, rx_src4)
        } else {
          let rx_shi: u64 = load_be64(dec, 8usize)
          let rx_slo: u64 = load_be64(dec, 16usize)
          allowed_peer = pat6_lpm(v6_hi, v6_lo, v6_plen, v6_ch0, v6_ch1, v6_peer, rx_shi, rx_slo)
        }
        if spoof_src {
          if allowed_peer == rx_peer_u { return 0u64 }
          a_drops = a_drops + 1u64
          dig = fnv1a_u32(dig, 0xBAD10002u32 ^ (p as u32))
        } else {
          if allowed_peer != rx_peer_u { return 0u64 }
          // Fold tag + decrypted header/payload words into digest
          dig = fnv1a_u32(dig, load_le32(wire, wlen[0usize] - 16usize) ^ load_le32(dec, 0usize) ^ load_le32(dec, ilen - 4usize))
        }
      }
    }

    dig = fnv1a_u64(dig, r_drops)
    dig = fnv1a_u64(dig, a_drops)
    if dig == 0u64 { 1u64 } else { dig }
  }
}

fn bench_count_drops(packets: usize, n_shards: usize, out_r: &mut [u64], out_a: &mut [u64]) -> () {
  let mut tot_r: u64 = 0u64
  let mut tot_a: u64 = 0u64
  region cr {
    let mut peer_seq = alloc<u64>(BENCH_PEERS) in cr
    for s in 0usize..n_shards {
      for j in 0usize..BENCH_PEERS { peer_seq[j] = 0u64 }
      let p0: usize = (s * packets) / n_shards
      let p1: usize = ((s + 1usize) * packets) / n_shards
      for p in p0..p1 {
        let pid: usize = (p + s) & 15usize
        let seq: u64 = peer_seq[pid]
        let dup: bool = ((p & 255usize) == 255usize) && seq >= 4u64
        if dup {
          tot_r = tot_r + 1u64
        } else {
          peer_seq[pid] = seq + 1u64
          if (p & 511usize) == 127usize { tot_a = tot_a + 1u64 }
        }
      }
    }
  }
  out_r[0usize] = tot_r
  out_a[0usize] = tot_a
}

// ============================================================================
// 12. 28-Case Comprehensive Protocol, RFC Vector & Fail-Closed Selftest
// ============================================================================

fn st_record(idx: usize, name: str, ok: bool, pass_cnt: &mut [usize], fail_cnt: &mut [usize], dig: &mut [u64], color: bool) -> () {
  if ok {
    pass_cnt[0usize] = pass_cnt[0usize] + 1usize
    dig[0usize] = fnv1a_u32(dig[0usize], (wrapping_mul(idx as u32, 16777619u32)) ^ 0x51A0u32)
  } else {
    fail_cnt[0usize] = fail_cnt[0usize] + 1usize
    stdout_esc(color, "[38;2;248;113;113m")
    stdout_str("  FAIL ["); stdout_u64(idx as u64); stdout_str("] "); stdout_str(name); stdout_str("\n")
    stdout_esc(color, "[0m")
  }
}

fn bf_lpm_v4(p_addr: &[u32], p_plen: &[u8], p_peer: &[u32], n: usize, q: u32) -> u32 {
  let mut best: u32 = NONE_U32
  let mut best_l: i32 = -1i32
  for i in 0usize..n {
    let pl: u8 = p_plen[i]
    if (q & mask_v4(pl)) == (p_addr[i] & mask_v4(pl)) {
      if (pl as i32) >= best_l {
        best_l = pl as i32
        best = p_peer[i]
      }
    }
  }
  best
}

fn bf_lpm_v6(p_hi: &[u64], p_lo: &[u64], p_plen: &[u8], p_peer: &[u32], n: usize, qhi: u64, qlo: u64) -> u32 {
  let mut best: u32 = NONE_U32
  let mut best_l: i32 = -1i32
  for i in 0usize..n {
    let pl: u8 = p_plen[i]
    if (qhi & mask_v6_hi(pl)) == (p_hi[i] & mask_v6_hi(pl)) && (qlo & mask_v6_lo(pl)) == (p_lo[i] & mask_v6_lo(pl)) {
      if (pl as i32) >= best_l {
        best_l = pl as i32
        best = p_peer[i]
      }
    }
  }
  best
}

fn st_set32(out: &mut [u8], a: u64, b: u64, c: u64, d: u64) -> () {
  write_u64_be(out, 0usize, a)
  write_u64_be(out, 8usize, b)
  write_u64_be(out, 16usize, c)
  write_u64_be(out, 24usize, d)
}

fn st_set12(out: &mut [u8], a: u64, b: u32) -> () {
  write_u64_be(out, 0usize, a)
  store_be32(out, 8usize, b)
}

fn st_fnv_ok(got: &[u8], off: usize, n: usize, want: u64) -> bool {
  let rt: usize = if cli_arg_count() < 0i64 { 1usize } else { 0usize }
  let lim: usize = n + rt
  let mut h: u64 = FNV_OFFSET
  let mut i: usize = 0usize
  if off + lim <= got.len {
    while i < lim {
      h = wrapping_mul(h ^ (got[off + i] as u64), FNV_PRIME)
      i = i + 1usize
    }
  }
  h == want
}

fn st_replay_check(ring: &mut [u64], rmeta: &mut [u64], ctr: u64, want: i32) -> bool {
  replay_commit(ring, 0usize, rmeta, 0usize, ctr) == want
}

fn run_selftest(color: bool) -> i32 {
  region tr {
    let mut pass_cnt = alloc<usize>(1usize) in tr
    let mut fail_cnt = alloc<usize>(1usize) in tr
    let mut dig = alloc<u64>(1usize) in tr
    pass_cnt[0usize] = 0usize; fail_cnt[0usize] = 0usize; dig[0usize] = FNV_OFFSET

    let mut a32 = alloc<u8>(32usize) in tr
    let mut b32 = alloc<u8>(32usize) in tr
    let mut c32 = alloc<u8>(32usize) in tr
    let mut d32 = alloc<u8>(32usize) in tr
    let mut exp32 = alloc<u8>(160usize) in tr
    let mut ks = alloc<u8>(128usize) in tr
    let mut tail = alloc<u8>(16usize) in tr
    let mut tag_c = alloc<u8>(16usize) in tr
    let mut pt = alloc<u8>(160usize) in tr
    let mut ct = alloc<u8>(160usize) in tr
    let mut dec = alloc<u8>(160usize) in tr
    let mut n24 = alloc<u8>(24usize) in tr
    let mut aad12 = alloc<u8>(12usize) in tr
    let mut tag16 = alloc<u8>(16usize) in tr

    // Shared handshake / transport / replay / routing buffers
    let mut i_priv = alloc<u8>(32usize) in tr; let mut i_pub = alloc<u8>(32usize) in tr
    let mut i_eph1 = alloc<u8>(32usize) in tr; let mut i_eph2 = alloc<u8>(32usize) in tr
    let mut r_priv = alloc<u8>(32usize) in tr; let mut r_pub = alloc<u8>(32usize) in tr
    let mut r_eph = alloc<u8>(32usize) in tr; let mut psk = alloc<u8>(32usize) in tr
    let mut ts1 = alloc<u8>(12usize) in tr; let mut ts2 = alloc<u8>(12usize) in tr
    let mut prev_ts = alloc<u8>(12usize) in tr; let mut ep = alloc<u8>(6usize) in tr
    let mut pkt1 = alloc<u8>(148usize) in tr; let mut pkt2 = alloc<u8>(92usize) in tr
    let mut pkt3 = alloc<u8>(64usize) in tr
    let mut ck_i = alloc<u8>(32usize) in tr; let mut h_i = alloc<u8>(32usize) in tr
    let mut ck_r = alloc<u8>(32usize) in tr; let mut h_r = alloc<u8>(32usize) in tr
    let mut mac1_i = alloc<u8>(16usize) in tr; let mut mac1_r = alloc<u8>(16usize) in tr
    let mut cookie_r = alloc<u8>(16usize) in tr; let mut cookie_i = alloc<u8>(16usize) in tr
    let mut dec_eph = alloc<u8>(32usize) in tr; let mut dec_ts = alloc<u8>(12usize) in tr
    let mut t_is = alloc<u8>(32usize) in tr; let mut t_ir = alloc<u8>(32usize) in tr
    let mut t_rs = alloc<u8>(32usize) in tr; let mut t_rr = alloc<u8>(32usize) in tr
    let mut sidx = alloc<u32>(1usize) in tr
    let mut ring = alloc<u64>(REPLAY_RING_WORDS) in tr
    let mut rmeta = alloc<u64>(2usize) in tr
    let mut wlen = alloc<usize>(1usize) in tr
    let mut dlen = alloc<usize>(1usize) in tr
    let mut ik = alloc<u32>(IDX_TBL_CAP) in tr
    let mut iv = alloc<u32>(IDX_TBL_CAP) in tr
    let mut iu = alloc<u8>(IDX_TBL_CAP) in tr

    let mut v4_a = alloc<u32>(256usize) in tr; let mut v4_p = alloc<u8>(256usize) in tr
    let mut v4_c0 = alloc<u32>(256usize) in tr; let mut v4_c1 = alloc<u32>(256usize) in tr
    let mut v4_pr = alloc<u32>(256usize) in tr; let mut v4_m = alloc<usize>(1usize) in tr
    let mut v6_hi = alloc<u64>(256usize) in tr; let mut v6_lo = alloc<u64>(256usize) in tr
    let mut v6_p = alloc<u8>(256usize) in tr; let mut v6_c0 = alloc<u32>(256usize) in tr
    let mut v6_c1 = alloc<u32>(256usize) in tr; let mut v6_pr = alloc<u32>(256usize) in tr
    let mut v6_m = alloc<usize>(1usize) in tr
    let mut cap = alloc<u8>(2048usize) in tr
    let mut vcnt = alloc<u64>(1usize) in tr
    let mut vdig = alloc<u64>(1usize) in tr

    // Case 1: RFC 7748 Section 6.1 X25519 Alice/Bob DH
    st_set32(a32, 0x77076d0a7318a57du64, 0x3c16c17251b26645u64, 0xdf4c2f87ebc0992au64, 0xb177fba51db92c2au64)
    st_set32(b32, 0x5dab087e624a8a4bu64, 0x79e17f8b83800ee6u64, 0x6f3bb1292618b6fdu64, 0x1c2f8b27ff88e0ebu64)
    x25519_public(c32, 0usize, a32, 0usize)
    let mut ok1: bool = st_fnv_ok(c32, 0usize, 32usize, 0xc836ec5721f88fdcu64)
    x25519_public(d32, 0usize, b32, 0usize)
    if !st_fnv_ok(d32, 0usize, 32usize, 0x9c79ff99b5202785u64) { ok1 = false }
    if x25519_dh(c32, 0usize, a32, 0usize, d32, 0usize) != WG_OK { ok1 = false }
    if !st_fnv_ok(c32, 0usize, 32usize, 0x898f98facc3f7ca3u64) { ok1 = false }
    dig[0usize] = fnv1a_bytes(dig[0usize], c32, 0usize, 32usize)
    st_record(1usize, "x25519_dh", ok1, pass_cnt, fail_cnt, dig, color)

    // Case 2: RFC 7748 Section 5.2 X25519 vector
    st_set32(a32, 0xa546e36bf0527c9du64, 0x3b16154b82465eddu64, 0x62144c0ac1fc5a18u64, 0x506a2244ba449ac4u64)
    st_set32(b32, 0xe6db6867583030dbu64, 0x3594c1a424b15f7cu64, 0x726624ec26b3353bu64, 0x10a903a6d0ab1c4cu64)
    let mut ok2: bool = x25519_dh(c32, 0usize, a32, 0usize, b32, 0usize) == WG_OK
    if !st_fnv_ok(c32, 0usize, 32usize, 0xef16ff7a03c94228u64) { ok2 = false }
    dig[0usize] = fnv1a_bytes(dig[0usize], c32, 0usize, 32usize)
    st_record(2usize, "x25519_s52", ok2, pass_cnt, fail_cnt, dig, color)

    // Case 3: RFC 7748 Low-order public key rejection (fail-closed ERR_LOW_ORDER_KEY)
    let mut ok3: bool = true
    zero_bytes(b32, 0usize, 32usize)
    if x25519_dh(c32, 0usize, a32, 0usize, b32, 0usize) != ERR_LOW_ORDER_KEY { ok3 = false }
    b32[0usize] = 1u8
    if x25519_dh(c32, 0usize, a32, 0usize, b32, 0usize) != ERR_LOW_ORDER_KEY { ok3 = false }
    st_set32(b32, 0xe0eb7a7c3b41b8aeu64, 0x1656e3faf19fc46au64, 0xda098deb9c32b1fdu64, 0x866205165f49b800u64)
    if x25519_dh(c32, 0usize, a32, 0usize, b32, 0usize) != ERR_LOW_ORDER_KEY { ok3 = false }
    st_set32(b32, 0xecffffffffffffffu64, 0xffffffffffffffffu64, 0xffffffffffffffffu64, 0xffffffffffffff7fu64)
    if x25519_dh(c32, 0usize, a32, 0usize, b32, 0usize) != ERR_LOW_ORDER_KEY { ok3 = false }
    st_record(3usize, "x25519_lo", ok3, pass_cnt, fail_cnt, dig, color)

    // Case 4: RFC 7693 BLAKE2s-256 vectors + WireGuard CK0/H0
    let mut ok4: bool = true
    let _m4: usize = copy_str(pt, 0usize, "abc")
    blake2s_256(pt, 0usize, 3usize, c32, 0usize)
    if !st_fnv_ok(c32, 0usize, 32usize, 0x0355b2e8de819639u64) { ok4 = false }
    blake2s_256(pt, 0usize, 0usize, c32, 0usize)
    if !st_fnv_ok(c32, 0usize, 32usize, 0x2524a357ae79ce73u64) { ok4 = false }
    wg_init_constants(a32, b32)
    if !st_fnv_ok(a32, 0usize, 32usize, 0x904a4eba70583b4du64) { ok4 = false }
    if !st_fnv_ok(b32, 0usize, 32usize, 0xd46672a24d3cf667u64) { ok4 = false }
    dig[0usize] = fnv1a_bytes(dig[0usize], b32, 0usize, 32usize)
    st_record(4usize, "blake2s", ok4, pass_cnt, fail_cnt, dig, color)

    // Case 5: Keyed BLAKE2s-128 + HMAC-BLAKE2s + WireGuard KDF1/KDF2/KDF3
    let mut ok5: bool = true
    for i in 0usize..32usize { a32[i] = i as u8 }
    let m5len: usize = copy_str(pt, 0usize, "WireGuard-MAC1-test")
    blake2s_128_keyed(a32, 0usize, 32usize, pt, 0usize, m5len, tag16, 0usize)
    if !st_fnv_ok(tag16, 0usize, 16usize, 0xbdee61eb7422dad6u64) { ok5 = false }
    wg_kdf3(a32, 0usize, pt, 0usize, m5len, b32, 0usize, c32, 0usize, d32, 0usize)
    if ct_eq_bytes(b32, 0usize, c32, 0usize, 32usize) || ct_eq_bytes(c32, 0usize, d32, 0usize, 32usize) { ok5 = false }
    dig[0usize] = fnv1a_bytes(dig[0usize], d32, 0usize, 32usize)
    st_record(5usize, "b2s_kdf3", ok5, pass_cnt, fail_cnt, dig, color)

    // Case 6: RFC 8439 Section 2.8.2 ChaCha20-Poly1305 AEAD vector + tamper reject
    let mut ok6: bool = true
    st_set32(a32, 0x8081828384858687u64, 0x88898a8b8c8d8e8fu64, 0x9091929394959697u64, 0x98999a9b9c9d9e9fu64)
    st_set12(aad12, 0x0700000040414243u64, 0x44454647u32)
    let plen6: usize = copy_str(pt, 0usize, "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.")
    let wn0: u32 = load_le32(aad12, 0usize); let wn1: u32 = load_le32(aad12, 4usize); let wn2: u32 = load_le32(aad12, 8usize)
    st_set12(aad12, 0x50515253c0c1c2c3u64, 0xc4c5c6c7u32)
    aead_seal_nonce12(a32, 0usize, wn0, wn1, wn2, aad12, 0usize, 12usize, pt, 0usize, plen6, ct, 0usize, tag16, 0usize, ks, tail)
    if !st_fnv_ok(ct, 0usize, plen6, 0xc09325172a6c282cu64) { ok6 = false }
    if !st_fnv_ok(tag16, 0usize, 16usize, 0xb7aef239696c2930u64) { ok6 = false }
    if aead_open_nonce12(a32, 0usize, wn0, wn1, wn2, aad12, 0usize, 12usize, ct, 0usize, plen6, tag16, 0usize, dec, 0usize, ks, tail, tag_c) != WG_OK { ok6 = false }
    if !ct_eq_bytes(dec, 0usize, pt, 0usize, plen6) { ok6 = false }
    ct[10usize] = ct[10usize] ^ 1u8
    if aead_open_nonce12(a32, 0usize, wn0, wn1, wn2, aad12, 0usize, 12usize, ct, 0usize, plen6, tag16, 0usize, dec, 0usize, ks, tail, tag_c) != ERR_BAD_AEAD_TAG { ok6 = false }
    dig[0usize] = fnv1a_bytes(dig[0usize], tag16, 0usize, 16usize)
    st_record(6usize, "chacha_p", ok6, pass_cnt, fail_cnt, dig, color)

    // Case 7: draft-irtf-cfrg-xchacha Appendix A.3.1 XChaCha20-Poly1305 vector
    let mut ok7: bool = true
    write_u64_be(n24, 0usize, 0x4041424344454647u64)
    write_u64_be(n24, 8usize, 0x48494a4b4c4d4e4fu64)
    write_u64_be(n24, 16usize, 0x5051525354555657u64)
    xaead_seal(a32, 0usize, n24, 0usize, aad12, 0usize, 12usize, pt, 0usize, plen6, ct, 0usize, ks, tail, tag_c)
    if !st_fnv_ok(ct, 0usize, plen6, 0x0160ab8a87a7b3a5u64) { ok7 = false }
    if !st_fnv_ok(ct, plen6, 16usize, 0xc829d3699700a086u64) { ok7 = false }
    if xaead_open(a32, 0usize, n24, 0usize, aad12, 0usize, 12usize, ct, 0usize, plen6, dec, 0usize, ks, tail, tag_c) != WG_OK { ok7 = false }
    if !ct_eq_bytes(dec, 0usize, pt, 0usize, plen6) { ok7 = false }
    dig[0usize] = fnv1a_bytes(dig[0usize], ct, plen6, 16usize)
    ct[plen6 + 3usize] = ct[plen6 + 3usize] ^ 0x80u8
    if xaead_open(a32, 0usize, n24, 0usize, aad12, 0usize, 12usize, ct, 0usize, plen6, dec, 0usize, ks, tail, tag_c) != ERR_BAD_AEAD_TAG { ok7 = false }
    st_record(7usize, "xchacha", ok7, pass_cnt, fail_cnt, dig, color)

    // Case 8: SipHash-2-4 official vector + receiver index hash table
    let mut ok8: bool = true
    for i in 0usize..16usize { a32[i] = i as u8 }
    let sk0: u64 = load_le64(a32, 0usize); let sk1: u64 = load_le64(a32, 8usize)
    let got8: u64 = siphash24(sk0, sk1, a32, 0usize, 15usize)
    if got8 != 0xa129ca6149be45e5u64 { ok8 = false }
    idx_tbl_init(ik, iv, iu)
    if idx_tbl_insert(sk0, sk1, ik, iv, iu, 0x12345678u32, 7u32) != WG_OK { ok8 = false }
    if idx_tbl_lookup(sk0, sk1, ik, iv, iu, 0x12345678u32) != 7u32 { ok8 = false }
    if idx_tbl_lookup(sk0, sk1, ik, iv, iu, 0xDEADBEEFu32) != NONE_U32 { ok8 = false }
    dig[0usize] = fnv1a_u64(dig[0usize], got8)
    st_record(8usize, "siphash", ok8, pass_cnt, fail_cnt, dig, color)

    // Cases 9..15: Noise_IKpsk2 Handshake, Wrong PSK, MAC1, Cookie Reply + MAC2, TAI64N, Low-Order Ephem
    zero_bytes(prev_ts, 0usize, 12usize)
    setup_demo_keys(i_priv, i_pub, i_eph1, i_eph2, r_priv, r_pub, r_eph, psk, n24, ep, ts1, ts2)
    wg_derive_cookie(0x1122334455667788u64, 0x8877665544332211u64, ep, 0usize, 6usize, cookie_r, 0usize)

    // Case 9: Full Noise_IKpsk2 handshake with PSK
    let mut ok9: bool = true
    if wg_create_initiation(i_priv, i_pub, i_eph1, r_pub, 0x0A0B0C0Du32, ts1, cookie_r, false, pkt1, ck_i, h_i, mac1_i) != WG_OK { ok9 = false }
    if wg_consume_initiation(r_priv, r_pub, i_pub, prev_ts, false, cookie_r, pkt1, WG_INIT_LEN, sidx, dec_eph, dec_ts, ck_r, h_r, mac1_r) != WG_OK { ok9 = false }
    if sidx[0usize] != 0x0A0B0C0Du32 { ok9 = false }
    if wg_create_response(r_eph, i_pub, dec_eph, psk, 0x1A2B3C4Du32, sidx[0usize], ck_r, h_r, cookie_r, false, pkt2, t_rr, t_rs) != WG_OK { ok9 = false }
    if wg_consume_response(i_priv, i_pub, i_eph1, psk, 0x0A0B0C0Du32, false, cookie_r, ck_i, h_i, pkt2, WG_RESP_LEN, sidx, t_is, t_ir) != WG_OK { ok9 = false }
    if sidx[0usize] != 0x1A2B3C4Du32 { ok9 = false }
    if !ct_eq_bytes(t_is, 0usize, t_rr, 0usize, 32usize) || !ct_eq_bytes(t_ir, 0usize, t_rs, 0usize, 32usize) { ok9 = false }
    if ct_eq_bytes(t_is, 0usize, t_ir, 0usize, 32usize) { ok9 = false }
    dig[0usize] = fnv1a_bytes(dig[0usize], t_is, 0usize, 32usize)
    st_record(9usize, "hs_psk", ok9, pass_cnt, fail_cnt, dig, color)

    // Case 10: Wrong PSK fails Type 2 AEAD tag
    copy_bytes(a32, 0usize, psk, 0usize, 32usize)
    a32[15usize] = a32[15usize] ^ 1u8
    let ok10: bool = wg_consume_response(i_priv, i_pub, i_eph1, a32, 0x0A0B0C0Du32, false, cookie_r, ck_i, h_i, pkt2, WG_RESP_LEN, sidx, t_is, t_ir) == ERR_BAD_AEAD_TAG
    st_record(10usize, "bad_psk", ok10, pass_cnt, fail_cnt, dig, color)

    // Case 11: MAC1 tamper rejection on Type 1 & Type 2
    let mut ok11: bool = true
    pkt1[120usize] = pkt1[120usize] ^ 0x04u8
    if wg_consume_initiation(r_priv, r_pub, i_pub, prev_ts, false, cookie_r, pkt1, WG_INIT_LEN, sidx, dec_eph, dec_ts, ck_r, h_r, mac1_r) != ERR_BAD_MAC1 { ok11 = false }
    pkt1[120usize] = pkt1[120usize] ^ 0x04u8
    pkt2[65usize] = pkt2[65usize] ^ 0x02u8
    if wg_consume_response(i_priv, i_pub, i_eph1, psk, 0x0A0B0C0Du32, false, cookie_r, ck_i, h_i, pkt2, WG_RESP_LEN, sidx, t_is, t_ir) != ERR_BAD_MAC1 { ok11 = false }
    pkt2[65usize] = pkt2[65usize] ^ 0x02u8
    st_record(11usize, "bad_mac1", ok11, pass_cnt, fail_cnt, dig, color)

    // Case 12: Type 3 Cookie Reply + MAC2 roundtrip under responder load
    let mut ok12: bool = true
    if wg_consume_initiation(r_priv, r_pub, i_pub, prev_ts, true, cookie_r, pkt1, WG_INIT_LEN, sidx, dec_eph, dec_ts, ck_r, h_r, mac1_r) != ERR_BAD_MAC2 { ok12 = false }
    if wg_create_cookie_reply(r_pub, 0x0A0B0C0Du32, n24, cookie_r, mac1_r, pkt3) != WG_OK { ok12 = false }
    if wg_consume_cookie_reply(r_pub, 0x0A0B0C0Du32, mac1_i, pkt3, WG_COOKIE_LEN, cookie_i) != WG_OK { ok12 = false }
    if !ct_eq_bytes(cookie_i, 0usize, cookie_r, 0usize, 16usize) { ok12 = false }
    if wg_create_initiation(i_priv, i_pub, i_eph2, r_pub, 0x0A0B0C0Du32, ts2, cookie_i, true, pkt1, ck_i, h_i, mac1_i) != WG_OK { ok12 = false }
    if wg_consume_initiation(r_priv, r_pub, i_pub, ts1, true, cookie_r, pkt1, WG_INIT_LEN, sidx, dec_eph, dec_ts, ck_r, h_r, mac1_r) != WG_OK { ok12 = false }
    dig[0usize] = fnv1a_bytes(dig[0usize], pkt3, 0usize, WG_COOKIE_LEN)
    st_record(12usize, "cookie", ok12, pass_cnt, fail_cnt, dig, color)

    // Case 13: Type 3 Cookie Reply tamper & bad MAC2 rejection
    let mut ok13: bool = true
    pkt3[40usize] = pkt3[40usize] ^ 1u8
    if wg_consume_cookie_reply(r_pub, 0x0A0B0C0Du32, mac1_i, pkt3, WG_COOKIE_LEN, cookie_i) != ERR_BAD_AEAD_TAG { ok13 = false }
    pkt3[40usize] = pkt3[40usize] ^ 1u8
    if wg_consume_cookie_reply(r_pub, 0x99999999u32, mac1_i, pkt3, WG_COOKIE_LEN, cookie_i) != ERR_INDEX_MISMATCH { ok13 = false }
    pkt1[140usize] = pkt1[140usize] ^ 1u8
    if wg_consume_initiation(r_priv, r_pub, i_pub, ts1, true, cookie_r, pkt1, WG_INIT_LEN, sidx, dec_eph, dec_ts, ck_r, h_r, mac1_r) != ERR_BAD_MAC2 { ok13 = false }
    pkt1[140usize] = pkt1[140usize] ^ 1u8
    st_record(13usize, "bad_ck", ok13, pass_cnt, fail_cnt, dig, color)

    // Case 14: TAI64N monotonic replay & invalid nanosecond check
    let mut ok14: bool = true
    if wg_consume_initiation(r_priv, r_pub, i_pub, ts2, true, cookie_r, pkt1, WG_INIT_LEN, sidx, dec_eph, dec_ts, ck_r, h_r, mac1_r) != ERR_STALE_TIMESTAMP { ok14 = false }
    write_u64_be(aad12, 0usize, 0x4000000067890002u64)
    store_be32(aad12, 8usize, 0u32)
    if wg_consume_initiation(r_priv, r_pub, i_pub, aad12, true, cookie_r, pkt1, WG_INIT_LEN, sidx, dec_eph, dec_ts, ck_r, h_r, mac1_r) != ERR_STALE_TIMESTAMP { ok14 = false }
    write_u64_be(aad12, 0usize, 0x4000000067890003u64)
    store_be32(aad12, 8usize, 1000000000u32)
    if tai64n_validate(aad12, 0usize) != ERR_BAD_TIMESTAMP { ok14 = false }
    st_record(14usize, "tai64n", ok14, pass_cnt, fail_cnt, dig, color)

    // Case 15: Low-order ephemeral key in Type 1 rejected (after valid MAC1 recompute)
    let mut ok15: bool = true
    copy_bytes(ct, 0usize, pkt1, 0usize, 148usize)
    zero_bytes(ct, 8usize, 32usize)
    wg_mac1_key(r_pub, 0usize, a32, 0usize)
    blake2s_128_keyed(a32, 0usize, 32usize, ct, 0usize, 116usize, tag16, 0usize)
    copy_bytes(ct, 116usize, tag16, 0usize, 16usize)
    zero_bytes(ct, 132usize, 16usize)
    if wg_consume_initiation(r_priv, r_pub, i_pub, prev_ts, false, cookie_r, ct, WG_INIT_LEN, sidx, dec_eph, dec_ts, ck_r, h_r, mac1_r) != ERR_LOW_ORDER_KEY { ok15 = false }
    st_record(15usize, "lo_eph", ok15, pass_cnt, fail_cnt, dig, color)

    // Case 16: Type 4 IPv4 (48B), IPv6 (64B), and Keepalive (0B) roundtrip
    let mut ok16: bool = true
    replay_init(ring, 0usize, rmeta, 0usize)
    let mut k16: usize = 0usize
    while k16 < 3usize {
      let ilen16: usize =
        if k16 == 0usize { build_ipv4_pkt(pt, 0usize, 0x0A640102u32, 0x0A640101u32, 28usize, 1u64) }
        else if k16 == 1usize { build_ipv6_pkt(pt, 0usize, 0xFD00000100010000u64, 2u64, 0xFD00000100010000u64, 1u64, 24usize, 2u64) }
        else { 0usize }
      let exp_w: usize = if k16 == 0usize { 80usize } else if k16 == 1usize { 96usize } else { 32usize }
      if wg_transport_seal(t_is, 0usize, 0x1A2B3C4Du32, k16 as u64, pt, 0usize, ilen16, exp32, ct, 0usize, wlen, ks, tail, tag_c) != WG_OK { ok16 = false }
      if wlen[0usize] != exp_w { ok16 = false }
      if wg_transport_open(t_rr, 0usize, ct, 0usize, wlen[0usize], ring, 0usize, rmeta, 0usize, dec, 0usize, dlen, ks, tail, tag_c) != WG_OK { ok16 = false }
      if dlen[0usize] != ilen16 { ok16 = false }
      if ilen16 > 0usize && !ct_eq_bytes(dec, 0usize, pt, 0usize, ilen16) { ok16 = false }
      k16 = k16 + 1usize
    }
    dig[0usize] = fnv1a_bytes(dig[0usize], ct, 0usize, 32usize)
    st_record(16usize, "t4_rt", ok16, pass_cnt, fail_cnt, dig, color)

    // Case 17: Bad AEAD tag must NOT advance RFC 6479 replay window
    let mut ok17: bool = true
    if wg_transport_seal(t_is, 0usize, 0x1A2B3C4Du32, 5000u64, pt, 0usize, 0usize, exp32, ct, 0usize, wlen, ks, tail, tag_c) != WG_OK { ok17 = false }
    ct[31usize] = ct[31usize] ^ 0xFFu8
    if wg_transport_open(t_rr, 0usize, ct, 0usize, wlen[0usize], ring, 0usize, rmeta, 0usize, dec, 0usize, dlen, ks, tail, tag_c) != ERR_BAD_AEAD_TAG { ok17 = false }
    if rmeta[0usize] != 2u64 { ok17 = false }
    if wg_transport_seal(t_is, 0usize, 0x1A2B3C4Du32, 3u64, pt, 0usize, 0usize, exp32, ct, 0usize, wlen, ks, tail, tag_c) != WG_OK { ok17 = false }
    if wg_transport_open(t_rr, 0usize, ct, 0usize, wlen[0usize], ring, 0usize, rmeta, 0usize, dec, 0usize, dlen, ks, tail, tag_c) != WG_OK { ok17 = false }
    st_record(17usize, "bad_tag", ok17, pass_cnt, fail_cnt, dig, color)

    // Case 18: Counter wrap (>= REJECT_AFTER_MESSAGES) rejected on TX & RX
    let mut ok18: bool = true
    if wg_transport_seal(t_is, 0usize, 0x1A2B3C4Du32, REJECT_AFTER_MESSAGES, pt, 0usize, 0usize, exp32, ct, 0usize, wlen, ks, tail, tag_c) != ERR_COUNTER_WRAP { ok18 = false }
    store_le64(ct, 8usize, REJECT_AFTER_MESSAGES)
    if wg_transport_open(t_rr, 0usize, ct, 0usize, 32usize, ring, 0usize, rmeta, 0usize, dec, 0usize, dlen, ks, tail, tag_c) != ERR_COUNTER_WRAP { ok18 = false }
    st_record(18usize, "ctr_wrap", ok18, pass_cnt, fail_cnt, dig, color)

    // Cases 19..21: RFC 6479 dup, exact 2048-bit boundary, out-of-order burst
    let mut ci: usize = 0usize
    while ci < 3usize {
      let mut okr: bool = true
      replay_init(ring, 0usize, rmeta, 0usize)
      let nsteps: usize = if ci == 0usize { 5usize } else if ci == 1usize { 4usize } else { 11usize }
      let mut si: usize = 0usize
      while si < nsteps {
        let mut ctr: u64 = 0u64
        let mut want: i32 = WG_OK
        if ci == 0usize {
          if si == 1usize { want = ERR_REPLAY_DUP }
          else if si == 2usize { ctr = 42u64 }
          else if si == 3usize { ctr = 42u64; want = ERR_REPLAY_DUP }
          else if si == 4usize { want = ERR_REPLAY_DUP }
        } else if ci == 1usize {
          if si == 0usize { ctr = 3000u64 }
          else if si == 1usize { ctr = 953u64 }
          else if si == 2usize { ctr = 953u64; want = ERR_REPLAY_DUP }
          else { ctr = 952u64; want = ERR_REPLAY_OLD }
        } else {
          if si == 0usize { ctr = 100u64 }
          else if si == 1usize { ctr = 99u64 }
          else if si == 2usize { ctr = 50u64 }
          else if si == 3usize { ctr = 101u64 }
          else if si == 4usize { ctr = 0u64 }
          else if si == 5usize { ctr = 2000u64 }
          else if si == 6usize { ctr = 1500u64 }
          else if si == 7usize { ctr = 1999u64 }
          else if si == 8usize { ctr = 99u64; want = ERR_REPLAY_DUP }
          else if si == 9usize { ctr = 1500u64; want = ERR_REPLAY_DUP }
          else { ctr = 0u64; want = ERR_REPLAY_DUP }
        }
        if !st_replay_check(ring, rmeta, ctr, want) { okr = false }
        si = si + 1usize
      }
      if ci == 0usize { st_record(19usize, "rp_dup", okr, pass_cnt, fail_cnt, dig, color) }
      else if ci == 1usize { st_record(20usize, "rp_bnd", okr, pass_cnt, fail_cnt, dig, color) }
      else { st_record(21usize, "rp_ooo", okr, pass_cnt, fail_cnt, dig, color) }
      ci = ci + 1usize
    }

    // Case 22 & 23: IPv4 & IPv6 Cryptokey Routing Patricia LPM vs Brute-Force
    pat4_init(v4_a, v4_p, v4_c0, v4_c1, v4_pr, v4_m)
    let mut bf4_a = alloc<u32>(32usize) in tr; let mut bf4_p = alloc<u8>(32usize) in tr; let mut bf4_pr = alloc<u32>(32usize) in tr
    let mut ok22: bool = true
    let mut st4: u64 = 0x123456789ABCDEF0u64
    for i in 0usize..32usize {
      st4 = splitmix64(st4)
      let pl: u8 = if i == 0usize { 0u8 } else if i < 8usize { 8u8 } else if i < 16usize { 16u8 } else if i < 24usize { 24u8 } else { 32u8 }
      let addr: u32 = ((st4 & 0xFFFFFFFFu64) as u32) & mask_v4(pl)
      let peer: u32 = (i & 7usize) as u32
      bf4_a[i] = addr; bf4_p[i] = pl; bf4_pr[i] = peer
      if pat4_insert(v4_a, v4_p, v4_c0, v4_c1, v4_pr, v4_m, addr, pl, peer) != WG_OK { ok22 = false }
    }
    if pat4_insert(v4_a, v4_p, v4_c0, v4_c1, v4_pr, v4_m, 0u32, 33u8, 0u32) != ERR_BAD_PREFIX_LEN { ok22 = false }
    for q in 0usize..128usize {
      let qip: u32 = if q < 32usize { bf4_a[q] | ((q as u32) & 7u32) } else { (splitmix64(q as u64 + 77u64) & 0xFFFFFFFFu64) as u32 }
      let g1: u32 = pat4_lpm(v4_a, v4_p, v4_c0, v4_c1, v4_pr, qip)
      let g2: u32 = bf_lpm_v4(bf4_a, bf4_p, bf4_pr, 32usize, qip)
      if g1 != g2 { ok22 = false }
      dig[0usize] = fnv1a_u32(dig[0usize], g1)
    }
    st_record(22usize, "lpm_v4", ok22, pass_cnt, fail_cnt, dig, color)

    pat6_init(v6_hi, v6_lo, v6_p, v6_c0, v6_c1, v6_pr, v6_m)
    let mut bf6_hi = alloc<u64>(24usize) in tr; let mut bf6_lo = alloc<u64>(24usize) in tr
    let mut bf6_p = alloc<u8>(24usize) in tr; let mut bf6_pr = alloc<u32>(24usize) in tr
    let mut ok23: bool = true
    let mut st6: u64 = 0xFEDCBA9876543210u64
    for i in 0usize..24usize {
      st6 = splitmix64(st6)
      let pl: u8 = if i == 0usize { 0u8 } else if i < 6usize { 16u8 } else if i < 12usize { 48u8 } else if i < 18usize { 64u8 } else { 128u8 }
      let hi: u64 = st6 & mask_v6_hi(pl)
      st6 = splitmix64(st6)
      let lo: u64 = st6 & mask_v6_lo(pl)
      let peer: u32 = (i & 7usize) as u32
      bf6_hi[i] = hi; bf6_lo[i] = lo; bf6_p[i] = pl; bf6_pr[i] = peer
      if pat6_insert(v6_hi, v6_lo, v6_p, v6_c0, v6_c1, v6_pr, v6_m, hi, lo, pl, peer) != WG_OK { ok23 = false }
    }
    if pat6_insert(v6_hi, v6_lo, v6_p, v6_c0, v6_c1, v6_pr, v6_m, 0u64, 0u64, 129u8, 0u32) != ERR_BAD_PREFIX_LEN { ok23 = false }
    for q in 0usize..64usize {
      let qhi: u64 = if q < 24usize { bf6_hi[q] } else { splitmix64(q as u64 + 555u64) }
      let qlo: u64 = if q < 24usize { bf6_lo[q] | ((q as u64) & 3u64) } else { splitmix64(q as u64 + 999u64) }
      let g1: u32 = pat6_lpm(v6_hi, v6_lo, v6_p, v6_c0, v6_c1, v6_pr, qhi, qlo)
      let g2: u32 = bf_lpm_v6(bf6_hi, bf6_lo, bf6_p, bf6_pr, 24usize, qhi, qlo)
      if g1 != g2 { ok23 = false }
      dig[0usize] = fnv1a_u32(dig[0usize], g1)
    }
    st_record(23usize, "lpm_v6", ok23, pass_cnt, fail_cnt, dig, color)

    // Case 24: Malformed wire types, reserved non-zero bytes, wrong/unaligned lengths
    let mut ok24: bool = true
    replay_init(ring, 0usize, rmeta, 0usize)
    zero_bytes(ct, 0usize, 160usize)
    let mut m24: usize = 0usize
    while m24 < 4usize {
      let mut tlen24: usize = 32usize
      let mut want24: i32 = ERR_BAD_TYPE
      if m24 == 0usize { ct[0usize] = 5u8; ct[1usize] = 0u8 }
      else if m24 == 1usize { ct[0usize] = 4u8; ct[1usize] = 1u8; want24 = ERR_BAD_RESERVED }
      else if m24 == 2usize { ct[0usize] = 4u8; ct[1usize] = 0u8; tlen24 = 31usize; want24 = ERR_TRUNCATED }
      else { ct[0usize] = 4u8; ct[1usize] = 0u8; tlen24 = 35usize; want24 = ERR_BAD_LENGTH }
      if wg_transport_open(a32, 0usize, ct, 0usize, tlen24, ring, 0usize, rmeta, 0usize, dec, 0usize, dlen, ks, tail, tag_c) != want24 { ok24 = false }
      m24 = m24 + 1usize
    }
    ct[0usize] = 0u8; ct[1usize] = 0u8; ct[2usize] = 0u8; ct[3usize] = 0u8
    if wg_consume_initiation(a32, b32, c32, aad12, false, tag16, ct, 148usize, sidx, dec_eph, dec_ts, ck_r, h_r, mac1_r) != ERR_BAD_TYPE { ok24 = false }
    ct[0usize] = 1u8; ct[2usize] = 1u8
    if wg_consume_initiation(a32, b32, c32, aad12, false, tag16, ct, 148usize, sidx, dec_eph, dec_ts, ck_r, h_r, mac1_r) != ERR_BAD_RESERVED { ok24 = false }
    ct[0usize] = 2u8; ct[1usize] = 7u8; ct[2usize] = 0u8
    if wg_consume_response(a32, b32, c32, d32, 0u32, false, tag16, ck_i, h_i, ct, 92usize, sidx, t_is, t_ir) != ERR_BAD_RESERVED { ok24 = false }
    ct[0usize] = 3u8; ct[1usize] = 0u8; ct[3usize] = 2u8
    if wg_consume_cookie_reply(a32, 0u32, tag16, ct, 64usize, cookie_i) != ERR_BAD_RESERVED { ok24 = false }
    st_record(24usize, "bad_wire", ok24, pass_cnt, fail_cnt, dig, color)

    // Case 25: Malformed inner IP packet rejection (bad version, truncated IHL, oversized IPv6 payload)
    let mut ok25: bool = true
    zero_bytes(pt, 0usize, 64usize)
    pt[0usize] = 0x35u8
    if wg_validate_inner_ip(pt, 0usize, 48usize) != ERR_BAD_IP_PKT { ok25 = false }
    pt[0usize] = 0x45u8; store_be16(pt, 2usize, 60u16)
    if wg_validate_inner_ip(pt, 0usize, 48usize) != ERR_BAD_IP_PKT { ok25 = false }
    pt[0usize] = 0x60u8; store_be16(pt, 4usize, 40u16)
    if wg_validate_inner_ip(pt, 0usize, 64usize) != ERR_BAD_IP_PKT { ok25 = false }
    st_record(25usize, "bad_ip", ok25, pass_cnt, fail_cnt, dig, color)

    // Case 26: Unknown receiver_index & NUL byte hex rejection
    let mut ok26: bool = true
    idx_tbl_init(ik, iv, iu)
    if idx_tbl_lookup(1u64, 2u64, ik, iv, iu, 0xCAFEBABEu32) != NONE_U32 { ok26 = false }
    pt[0usize] = 48u8; pt[1usize] = 48u8; pt[2usize] = 0u8; pt[3usize] = 48u8
    if decode_hex_buf_strict(pt, 4usize, dec, 8usize, wlen) != ERR_NUL_BYTE { ok26 = false }
    st_record(26usize, "unk_idx", ok26, pass_cnt, fail_cnt, dig, color)

    // Case 27: Full WG01 multi-packet capture roundtrip + tamper reject
    let mut ok27: bool = true
    if build_demo_session_capture(cap, wlen, vdig) != WG_OK { ok27 = false }
    if verify_wg01_capture(cap, wlen[0usize], vcnt, vdig) != WG_OK { ok27 = false }
    if vcnt[0usize] != 6u64 { ok27 = false }
    cap[wlen[0usize] - 10usize] = cap[wlen[0usize] - 10usize] ^ 1u8
    if verify_wg01_capture(cap, wlen[0usize], vcnt, vdig) != ERR_BAD_AEAD_TAG { ok27 = false }
    dig[0usize] = fnv1a_u64(dig[0usize], vdig[0usize])
    st_record(27usize, "wg01_rt", ok27, pass_cnt, fail_cnt, dig, color)

    // Case 28: Bench 1c vs 15c determinism parity (32 shards x 16 packets = 512 packets)
    let mut ok28: bool = true
    if build_bench_routing_tables(v4_a, v4_p, v4_c0, v4_c1, v4_pr, v4_m, v6_hi, v6_lo, v6_p, v6_c0, v6_c1, v6_pr, v6_m) != WG_OK { ok28 = false }
    let mut d1 = alloc<u64>(32usize) in tr; let mut d2 = alloc<u64>(32usize) in tr
    for s in 0usize..32usize {
      d1[s] = run_bench_shard(s, s * 16usize, (s + 1usize) * 16usize, v4_a, v4_p, v4_c0, v4_c1, v4_pr, v6_hi, v6_lo, v6_p, v6_c0, v6_c1, v6_pr)
    }
    par for s in 0usize..32usize {
      d2[s] = run_bench_shard(s, s * 16usize, (s + 1usize) * 16usize, v4_a, v4_p, v4_c0, v4_c1, v4_pr, v6_hi, v6_lo, v6_p, v6_c0, v6_c1, v6_pr)
    }
    let mut x1: u64 = 0u64; let mut x2: u64 = 0u64
    for s in 0usize..32usize {
      if d1[s] == 0u64 || d1[s] != d2[s] { ok28 = false }
      x1 = x1 ^ d1[s]; x2 = x2 ^ d2[s]
    }
    if x1 != x2 { ok28 = false }
    dig[0usize] = fnv1a_u64(dig[0usize], x1)
    st_record(28usize, "par_det", ok28, pass_cnt, fail_cnt, dig, color)

    print_tag(color, if fail_cnt[0usize] == 0usize { "SELFTEST OK" } else { "SELFTEST FAIL" })
    print_kv_u64(" passed=", pass_cnt[0usize] as u64)
    print_kv_u64("/", (pass_cnt[0usize] + fail_cnt[0usize]) as u64)
    print_kv_hex(" digest=", dig[0usize])
    stdout_str("\n")
    if fail_cnt[0usize] == 0usize { return 0i32 }
    1i32
  }
}

// ============================================================================
// 13. WG01 Multi-Packet Capture Builder & Verifier + CLI Commands
//     Format: "WG01" (4B) + repeated [u32_le pkt_len][pkt bytes...]
//     Contains 6 packets: Type 1 (no mac2), Type 3 Cookie Reply, Type 1 (with mac2),
//     Type 2 Response, Type 4 Transport IPv4, Type 4 Transport IPv6.
// ============================================================================

fn append_wg01_pkt(cap: &mut [u8], pos: usize, pkt: &[u8], plen: usize) -> i64 {
  if pos + 4usize + plen > cap.len() { return ERR_CAPACITY as i64 }
  store_le32(cap, pos, plen as u32)
  copy_bytes(cap, pos + 4usize, pkt, 0usize, plen)
  (pos + 4usize + plen) as i64
}

fn build_demo_session_capture(cap_out: &mut [u8], out_len: &mut [usize], out_dig: &mut [u64]) -> i32 {
  out_len[0usize] = 0usize
  if cap_out.len() < 1024usize { return ERR_CAPACITY }
  region cr {
    let mut i_priv = alloc<u8>(32usize) in cr; let mut i_pub = alloc<u8>(32usize) in cr
    let mut i_eph1 = alloc<u8>(32usize) in cr; let mut i_eph2 = alloc<u8>(32usize) in cr
    let mut r_priv = alloc<u8>(32usize) in cr; let mut r_pub = alloc<u8>(32usize) in cr
    let mut r_eph = alloc<u8>(32usize) in cr; let mut psk = alloc<u8>(32usize) in cr
    let mut nonce24 = alloc<u8>(24usize) in cr; let mut ep = alloc<u8>(6usize) in cr
    let mut ts1 = alloc<u8>(12usize) in cr; let mut ts2 = alloc<u8>(12usize) in cr
    let mut prev_ts = alloc<u8>(12usize) in cr
    zero_bytes(prev_ts, 0usize, 12usize)
    setup_demo_keys(i_priv, i_pub, i_eph1, i_eph2, r_priv, r_pub, r_eph, psk, nonce24, ep, ts1, ts2)

    let mut pkt1a = alloc<u8>(148usize) in cr; let mut pkt1b = alloc<u8>(148usize) in cr
    let mut pkt2 = alloc<u8>(92usize) in cr; let mut pkt3 = alloc<u8>(64usize) in cr
    let mut pkt4a = alloc<u8>(128usize) in cr; let mut pkt4b = alloc<u8>(128usize) in cr
    let mut ck_i = alloc<u8>(32usize) in cr; let mut h_i = alloc<u8>(32usize) in cr
    let mut ck_r = alloc<u8>(32usize) in cr; let mut h_r = alloc<u8>(32usize) in cr
    let mut mac1_i = alloc<u8>(16usize) in cr; let mut mac1_r = alloc<u8>(16usize) in cr
    let mut cookie_r = alloc<u8>(16usize) in cr; let mut cookie_i = alloc<u8>(16usize) in cr
    let mut dec_eph = alloc<u8>(32usize) in cr; let mut dec_ts = alloc<u8>(12usize) in cr
    let mut t_is = alloc<u8>(32usize) in cr; let mut t_ir = alloc<u8>(32usize) in cr
    let mut t_rs = alloc<u8>(32usize) in cr; let mut t_rr = alloc<u8>(32usize) in cr
    let mut sidx = alloc<u32>(1usize) in cr
    let mut inner = alloc<u8>(64usize) in cr; let mut pad_b = alloc<u8>(64usize) in cr
    let mut ks = alloc<u8>(128usize) in cr; let mut tail = alloc<u8>(16usize) in cr
    let mut tag_tmp = alloc<u8>(16usize) in cr
    let mut wlen = alloc<usize>(1usize) in cr

    wg_derive_cookie(0x1122334455667788u64, 0x8877665544332211u64, ep, 0usize, 6usize, cookie_r, 0usize)

    // 1. Type 1 Initiation (no cookie)
    if wg_create_initiation(i_priv, i_pub, i_eph1, r_pub, 0x0A0B0C0Du32, ts1, cookie_r, false, pkt1a, ck_i, h_i, mac1_i) != WG_OK { return ERR_IO }
    // Responder requires cookie -> returns ERR_BAD_MAC2 and populates mac1_r
    if wg_consume_initiation(r_priv, r_pub, i_pub, prev_ts, true, cookie_r, pkt1a, WG_INIT_LEN, sidx, dec_eph, dec_ts, ck_r, h_r, mac1_r) != ERR_BAD_MAC2 { return ERR_IO }
    // 2. Type 3 Cookie Reply
    if wg_create_cookie_reply(r_pub, 0x0A0B0C0Du32, nonce24, cookie_r, mac1_r, pkt3) != WG_OK { return ERR_IO }
    if wg_consume_cookie_reply(r_pub, 0x0A0B0C0Du32, mac1_i, pkt3, WG_COOKIE_LEN, cookie_i) != WG_OK { return ERR_IO }
    // 3. Type 1 Initiation (with valid MAC2 + newer TAI64N)
    if wg_create_initiation(i_priv, i_pub, i_eph2, r_pub, 0x0A0B0C0Du32, ts2, cookie_i, true, pkt1b, ck_i, h_i, mac1_i) != WG_OK { return ERR_IO }
    if wg_consume_initiation(r_priv, r_pub, i_pub, ts1, true, cookie_r, pkt1b, WG_INIT_LEN, sidx, dec_eph, dec_ts, ck_r, h_r, mac1_r) != WG_OK { return ERR_IO }
    // 4. Type 2 Handshake Response
    if wg_create_response(r_eph, i_pub, dec_eph, psk, 0x1A2B3C4Du32, sidx[0usize], ck_r, h_r, cookie_r, false, pkt2, t_rr, t_rs) != WG_OK { return ERR_IO }
    if wg_consume_response(i_priv, i_pub, i_eph2, psk, 0x0A0B0C0Du32, false, cookie_i, ck_i, h_i, pkt2, WG_RESP_LEN, sidx, t_is, t_ir) != WG_OK { return ERR_IO }
    if !ct_eq_bytes(t_is, 0usize, t_rr, 0usize, 32usize) || !ct_eq_bytes(t_ir, 0usize, t_rs, 0usize, 32usize) { return ERR_BAD_AEAD_TAG }

    // 5. Type 4 Transport Data IPv4 (src 10.100.1.2 -> dst 10.100.1.1, peer 1)
    let l4: usize = build_ipv4_pkt(inner, 0usize, 0x0A640102u32, 0x0A640101u32, 28usize, 100u64)
    if wg_transport_seal(t_is, 0usize, 0x1A2B3C4Du32, 0u64, inner, 0usize, l4, pad_b, pkt4a, 0usize, wlen, ks, tail, tag_tmp) != WG_OK { return ERR_IO }
    let wlen4a: usize = wlen[0usize]

    // 6. Type 4 Transport Data IPv6 (src fd00:1:1::2 -> dst fd00:1:1::1, peer 1)
    let l6: usize = build_ipv6_pkt(inner, 0usize, 0xFD00000100010000u64, 2u64, 0xFD00000100010000u64, 1u64, 24usize, 101u64)
    if wg_transport_seal(t_is, 0usize, 0x1A2B3C4Du32, 1u64, inner, 0usize, l6, pad_b, pkt4b, 0usize, wlen, ks, tail, tag_tmp) != WG_OK { return ERR_IO }
    let wlen4b: usize = wlen[0usize]

    // Write "WG01" capture header + 6 length-prefixed wire packets
    cap_out[0usize] = 87u8; cap_out[1usize] = 71u8; cap_out[2usize] = 48u8; cap_out[3usize] = 49u8
    let mut pos: i64 = 4i64
    pos = append_wg01_pkt(cap_out, pos as usize, pkt1a, WG_INIT_LEN); if pos < 0i64 { return ERR_CAPACITY }
    pos = append_wg01_pkt(cap_out, pos as usize, pkt3, WG_COOKIE_LEN); if pos < 0i64 { return ERR_CAPACITY }
    pos = append_wg01_pkt(cap_out, pos as usize, pkt1b, WG_INIT_LEN); if pos < 0i64 { return ERR_CAPACITY }
    pos = append_wg01_pkt(cap_out, pos as usize, pkt2, WG_RESP_LEN); if pos < 0i64 { return ERR_CAPACITY }
    pos = append_wg01_pkt(cap_out, pos as usize, pkt4a, wlen4a); if pos < 0i64 { return ERR_CAPACITY }
    pos = append_wg01_pkt(cap_out, pos as usize, pkt4b, wlen4b); if pos < 0i64 { return ERR_CAPACITY }

    out_len[0usize] = pos as usize
    let mut d: u64 = fnv1a_bytes(FNV_OFFSET, t_is, 0usize, 32usize)
    d = fnv1a_bytes(d, t_ir, 0usize, 32usize)
    d = fnv1a_bytes(d, cap_out, 0usize, out_len[0usize])
    out_dig[0usize] = d
    WG_OK
  }
}

fn verify_wg01_capture(buf: &[u8], blen: usize, out_pkts: &mut [u64], out_dig: &mut [u64]) -> i32 {
  if blen < 8usize || buf[0usize] != 87u8 || buf[1usize] != 71u8 || buf[2usize] != 48u8 || buf[3usize] != 49u8 {
    return ERR_BAD_TYPE
  }
  region vr {
    let mut i_priv = alloc<u8>(32usize) in vr; let mut i_pub = alloc<u8>(32usize) in vr
    let mut i_eph1 = alloc<u8>(32usize) in vr; let mut i_eph2 = alloc<u8>(32usize) in vr
    let mut r_priv = alloc<u8>(32usize) in vr; let mut r_pub = alloc<u8>(32usize) in vr
    let mut r_eph = alloc<u8>(32usize) in vr; let mut psk = alloc<u8>(32usize) in vr
    let mut nonce24 = alloc<u8>(24usize) in vr; let mut ep = alloc<u8>(6usize) in vr
    let mut ts1 = alloc<u8>(12usize) in vr; let mut ts2 = alloc<u8>(12usize) in vr
    let mut last_ts = alloc<u8>(12usize) in vr
    zero_bytes(last_ts, 0usize, 12usize)
    setup_demo_keys(i_priv, i_pub, i_eph1, i_eph2, r_priv, r_pub, r_eph, psk, nonce24, ep, ts1, ts2)

    let mut cookie_r = alloc<u8>(16usize) in vr
    let mut cookie_i = alloc<u8>(16usize) in vr
    let mut last_mac1 = alloc<u8>(16usize) in vr
    let mut ck_r = alloc<u8>(32usize) in vr; let mut h_r = alloc<u8>(32usize) in vr
    let mut dec_eph = alloc<u8>(32usize) in vr; let mut dec_ts = alloc<u8>(12usize) in vr
    let mut t_rr = alloc<u8>(32usize) in vr; let mut t_rs = alloc<u8>(32usize) in vr
    let mut sidx = alloc<u32>(1usize) in vr
    let mut ring = alloc<u64>(REPLAY_RING_WORDS) in vr; let mut rmeta = alloc<u64>(2usize) in vr
    let mut dec = alloc<u8>(2048usize) in vr; let mut dlen = alloc<usize>(1usize) in vr
    let mut ks = alloc<u8>(128usize) in vr; let mut tail = alloc<u8>(16usize) in vr; let mut tag_c = alloc<u8>(16usize) in vr
    replay_init(ring, 0usize, rmeta, 0usize)

    // Setup AllowedIPs for peer 1 (10.100.1.0/24 and fd00:1:1::/48)
    let mut v4_a = alloc<u32>(256usize) in vr; let mut v4_p = alloc<u8>(256usize) in vr
    let mut v4_c0 = alloc<u32>(256usize) in vr; let mut v4_c1 = alloc<u32>(256usize) in vr
    let mut v4_pr = alloc<u32>(256usize) in vr; let mut v4_m = alloc<usize>(1usize) in vr
    let mut v6_hi = alloc<u64>(256usize) in vr; let mut v6_lo = alloc<u64>(256usize) in vr
    let mut v6_p = alloc<u8>(256usize) in vr; let mut v6_c0 = alloc<u32>(256usize) in vr
    let mut v6_c1 = alloc<u32>(256usize) in vr; let mut v6_pr = alloc<u32>(256usize) in vr
    let mut v6_m = alloc<usize>(1usize) in vr
    let _br: i32 = build_bench_routing_tables(v4_a, v4_p, v4_c0, v4_c1, v4_pr, v4_m, v6_hi, v6_lo, v6_p, v6_c0, v6_c1, v6_pr, v6_m)

    // SipHash-2-4 index table
    let mut ik = alloc<u32>(IDX_TBL_CAP) in vr; let mut iv = alloc<u32>(IDX_TBL_CAP) in vr; let mut iu = alloc<u8>(IDX_TBL_CAP) in vr
    idx_tbl_init(ik, iv, iu)
    wg_derive_cookie(0x1122334455667788u64, 0x8877665544332211u64, ep, 0usize, 6usize, cookie_r, 0usize)

    let mut pos: usize = 4usize
    let mut cnt: u64 = 0u64
    let mut dig: u64 = FNV_OFFSET
    let mut have_session: bool = false
    let mut init_seen: usize = 0usize

    while pos < blen {
      if pos + 4usize > blen { return ERR_TRUNCATED }
      let plen: usize = load_le32(buf, pos) as usize
      pos = pos + 4usize
      if plen == 0usize || pos + plen > blen { return ERR_TRUNCATED }
      let ptype: u8 = buf[pos]
      let mut pbuf = alloc<u8>(if plen < 256usize { 256usize } else { plen }) in vr
      copy_bytes(pbuf, 0usize, buf, pos, plen)

      if ptype == WG_TYPE_INIT {
        let req_m2: bool = init_seen > 0usize
        let rc: i32 = wg_consume_initiation(r_priv, r_pub, i_pub, last_ts, req_m2, cookie_r, pbuf, plen, sidx, dec_eph, dec_ts, ck_r, h_r, last_mac1)
        if rc != WG_OK { return rc }
        copy_bytes(last_ts, 0usize, dec_ts, 0usize, 12usize)
        init_seen = init_seen + 1usize
      } else if ptype == WG_TYPE_COOKIE {
        let rc: i32 = wg_consume_cookie_reply(r_pub, 0x0A0B0C0Du32, last_mac1, pbuf, plen, cookie_i)
        if rc != WG_OK { return rc }
        if !ct_eq_bytes(cookie_i, 0usize, cookie_r, 0usize, 16usize) { return ERR_BAD_MAC2 }
      } else if ptype == WG_TYPE_RESP {
        let mut resp_sidx = alloc<u32>(1usize) in vr
        let mut ck_chk = alloc<u8>(32usize) in vr; let mut h_chk = alloc<u8>(32usize) in vr
        let mut t_is = alloc<u8>(32usize) in vr; let mut t_ir = alloc<u8>(32usize) in vr
        // Re-derive initiator ck/h for the latest initiation (i_eph2) and validate Type 2
        let mut tmp_p = alloc<u8>(148usize) in vr; let mut tmp_m = alloc<u8>(16usize) in vr
        let _ci: i32 = wg_create_initiation(i_priv, i_pub, i_eph2, r_pub, 0x0A0B0C0Du32, ts2, cookie_r, true, tmp_p, ck_chk, h_chk, tmp_m)
        let rc: i32 = wg_consume_response(i_priv, i_pub, i_eph2, psk, 0x0A0B0C0Du32, false, cookie_r, ck_chk, h_chk, pbuf, plen, resp_sidx, t_is, t_ir)
        if rc != WG_OK { return rc }
        copy_bytes(t_rr, 0usize, t_is, 0usize, 32usize)
        copy_bytes(t_rs, 0usize, t_ir, 0usize, 32usize)
        let _ir: i32 = idx_tbl_insert(0x1122334455667788u64, 0x8877665544332211u64, ik, iv, iu, resp_sidx[0usize], 1u32)
        have_session = true
      } else if ptype == WG_TYPE_TRANSPORT {
        if !have_session { return ERR_UNKNOWN_INDEX }
        if plen < WG_TRANSPORT_MIN_LEN { return ERR_TRUNCATED }
        let ridx: u32 = load_le32(pbuf, 4usize)
        let peer_u: u32 = idx_tbl_lookup(0x1122334455667788u64, 0x8877665544332211u64, ik, iv, iu, ridx)
        if peer_u == NONE_U32 { return ERR_UNKNOWN_INDEX }
        let rc: i32 = wg_transport_open(t_rr, 0usize, pbuf, 0usize, plen, ring, 0usize, rmeta, 0usize, dec, 0usize, dlen, ks, tail, tag_c)
        if rc != WG_OK { return rc }
        if dlen[0usize] > 0usize {
          let ip_ver: i32 = wg_validate_inner_ip(dec, 0usize, dlen[0usize])
          if ip_ver == 4i32 {
            let src4: u32 = load_be32(dec, 12usize)
            if pat4_lpm(v4_a, v4_p, v4_c0, v4_c1, v4_pr, src4) != peer_u { return ERR_DISALLOWED_SRC_IP }
          } else if ip_ver == 6i32 {
            let shi: u64 = load_be64(dec, 8usize); let slo: u64 = load_be64(dec, 16usize)
            if pat6_lpm(v6_hi, v6_lo, v6_p, v6_c0, v6_c1, v6_pr, shi, slo) != peer_u { return ERR_DISALLOWED_SRC_IP }
          } else {
            return ERR_BAD_IP_PKT
          }
        }
      } else {
        return ERR_BAD_TYPE
      }

      dig = fnv1a_bytes(dig, buf, pos, plen)
      cnt = cnt + 1u64
      pos = pos + plen
    }

    if cnt == 0u64 { return ERR_TRUNCATED }
    out_pkts[0usize] = cnt
    out_dig[0usize] = dig
    WG_OK
  }
}

fn verify_single_packet(buf: &[u8], blen: usize, out_type: &mut [u8], out_dig: &mut [u64]) -> i32 {
  if blen < 4usize { return ERR_TRUNCATED }
  let ptype: u8 = buf[0usize]
  out_type[0usize] = ptype

  region vr {
    let mut i_priv = alloc<u8>(32usize) in vr; let mut i_pub = alloc<u8>(32usize) in vr
    let mut i_eph1 = alloc<u8>(32usize) in vr; let mut i_eph2 = alloc<u8>(32usize) in vr
    let mut r_priv = alloc<u8>(32usize) in vr; let mut r_pub = alloc<u8>(32usize) in vr
    let mut r_eph = alloc<u8>(32usize) in vr; let mut psk = alloc<u8>(32usize) in vr
    let mut nonce24 = alloc<u8>(24usize) in vr; let mut ep = alloc<u8>(6usize) in vr
    let mut ts1 = alloc<u8>(12usize) in vr; let mut ts2 = alloc<u8>(12usize) in vr
    let mut prev_ts = alloc<u8>(12usize) in vr
    zero_bytes(prev_ts, 0usize, 12usize)
    setup_demo_keys(i_priv, i_pub, i_eph1, i_eph2, r_priv, r_pub, r_eph, psk, nonce24, ep, ts1, ts2)

    let mut cookie_r = alloc<u8>(16usize) in vr
    let mut cookie_i = alloc<u8>(16usize) in vr
    let mut ck_i = alloc<u8>(32usize) in vr; let mut h_i = alloc<u8>(32usize) in vr
    let mut ck_r = alloc<u8>(32usize) in vr; let mut h_r = alloc<u8>(32usize) in vr
    let mut mac1 = alloc<u8>(16usize) in vr; let mut dec_eph = alloc<u8>(32usize) in vr
    let mut dec_ts = alloc<u8>(12usize) in vr; let mut sidx = alloc<u32>(1usize) in vr
    let mut t_is = alloc<u8>(32usize) in vr; let mut t_ir = alloc<u8>(32usize) in vr
    let mut t_rr = alloc<u8>(32usize) in vr; let mut t_rs = alloc<u8>(32usize) in vr
    let mut tmp1 = alloc<u8>(148usize) in vr; let mut tmp2 = alloc<u8>(92usize) in vr
    wg_derive_cookie(0x1122334455667788u64, 0x8877665544332211u64, ep, 0usize, 6usize, cookie_r, 0usize)

    if ptype == WG_TYPE_INIT {
      let rc: i32 = wg_consume_initiation(r_priv, r_pub, i_pub, prev_ts, false, cookie_r, buf, blen, sidx, dec_eph, dec_ts, ck_r, h_r, mac1)
      if rc != WG_OK { return rc }
      out_dig[0usize] = fnv1a_bytes(FNV_OFFSET, buf, 0usize, blen)
      return WG_OK
    }
    if ptype == WG_TYPE_COOKIE {
      // Derive triggering mac1 from demo init 1
      let _c1: i32 = wg_create_initiation(i_priv, i_pub, i_eph1, r_pub, 0x0A0B0C0Du32, ts1, cookie_r, false, tmp1, ck_i, h_i, mac1)
      let rc: i32 = wg_consume_cookie_reply(r_pub, 0x0A0B0C0Du32, mac1, buf, blen, cookie_i)
      if rc != WG_OK { return rc }
      out_dig[0usize] = fnv1a_bytes(FNV_OFFSET, cookie_i, 0usize, 16usize)
      return WG_OK
    }
    if ptype == WG_TYPE_RESP {
      let _c1: i32 = wg_create_initiation(i_priv, i_pub, i_eph2, r_pub, 0x0A0B0C0Du32, ts2, cookie_r, true, tmp1, ck_i, h_i, mac1)
      let rc: i32 = wg_consume_response(i_priv, i_pub, i_eph2, psk, 0x0A0B0C0Du32, false, cookie_r, ck_i, h_i, buf, blen, sidx, t_is, t_ir)
      if rc != WG_OK { return rc }
      out_dig[0usize] = fnv1a_bytes(FNV_OFFSET, t_is, 0usize, 32usize)
      return WG_OK
    }
    if ptype == WG_TYPE_TRANSPORT {
      // Establish canonical demo session keys
      let _c1: i32 = wg_create_initiation(i_priv, i_pub, i_eph2, r_pub, 0x0A0B0C0Du32, ts2, cookie_r, true, tmp1, ck_i, h_i, mac1)
      let _c2: i32 = wg_consume_initiation(r_priv, r_pub, i_pub, prev_ts, true, cookie_r, tmp1, WG_INIT_LEN, sidx, dec_eph, dec_ts, ck_r, h_r, mac1)
      let _c3: i32 = wg_create_response(r_eph, i_pub, dec_eph, psk, 0x1A2B3C4Du32, sidx[0usize], ck_r, h_r, cookie_r, false, tmp2, t_rr, t_rs)
      if blen < WG_TRANSPORT_MIN_LEN { return ERR_TRUNCATED }
      let ridx: u32 = load_le32(buf, 4usize)
      if ridx != 0x1A2B3C4Du32 { return ERR_UNKNOWN_INDEX }
      let mut ring = alloc<u64>(REPLAY_RING_WORDS) in vr; let mut rmeta = alloc<u64>(2usize) in vr
      let mut dec = alloc<u8>(if blen < 256usize { 256usize } else { blen }) in vr
      let mut dlen = alloc<usize>(1usize) in vr
      let mut ks = alloc<u8>(128usize) in vr; let mut tail = alloc<u8>(16usize) in vr; let mut tag_c = alloc<u8>(16usize) in vr
      replay_init(ring, 0usize, rmeta, 0usize)
      let rc: i32 = wg_transport_open(t_rr, 0usize, buf, 0usize, blen, ring, 0usize, rmeta, 0usize, dec, 0usize, dlen, ks, tail, tag_c)
      if rc != WG_OK { return rc }
      if dlen[0usize] > 0usize {
        let mut v4_a = alloc<u32>(256usize) in vr; let mut v4_p = alloc<u8>(256usize) in vr
        let mut v4_c0 = alloc<u32>(256usize) in vr; let mut v4_c1 = alloc<u32>(256usize) in vr
        let mut v4_pr = alloc<u32>(256usize) in vr; let mut v4_m = alloc<usize>(1usize) in vr
        let mut v6_hi = alloc<u64>(256usize) in vr; let mut v6_lo = alloc<u64>(256usize) in vr
        let mut v6_p = alloc<u8>(256usize) in vr; let mut v6_c0 = alloc<u32>(256usize) in vr
        let mut v6_c1 = alloc<u32>(256usize) in vr; let mut v6_pr = alloc<u32>(256usize) in vr
        let mut v6_m = alloc<usize>(1usize) in vr
        let _br: i32 = build_bench_routing_tables(v4_a, v4_p, v4_c0, v4_c1, v4_pr, v4_m, v6_hi, v6_lo, v6_p, v6_c0, v6_c1, v6_pr, v6_m)
        let ip_ver: i32 = wg_validate_inner_ip(dec, 0usize, dlen[0usize])
        if ip_ver == 4i32 {
          if pat4_lpm(v4_a, v4_p, v4_c0, v4_c1, v4_pr, load_be32(dec, 12usize)) != 1u32 { return ERR_DISALLOWED_SRC_IP }
        } else if ip_ver == 6i32 {
          if pat6_lpm(v6_hi, v6_lo, v6_p, v6_c0, v6_c1, v6_pr, load_be64(dec, 8usize), load_be64(dec, 16usize)) != 1u32 { return ERR_DISALLOWED_SRC_IP }
        } else {
          return ERR_BAD_IP_PKT
        }
      }
      out_dig[0usize] = fnv1a_bytes(FNV_OFFSET, dec, 0usize, dlen[0usize])
      return WG_OK
    }
    ERR_BAD_TYPE
  }
}

fn print_tag(color: bool, tag: str) -> () {
  stdout_esc(color, "[1m")
  stdout_esc(color, "[38;2;34;211;238m")
  stdout_str(tag)
  stdout_esc(color, "[0m")
}

fn print_kv_u64(k: str, v: u64) -> () {
  stdout_str(k)
  stdout_u64(v)
}

fn print_kv_hex(k: str, v: u64) -> () {
  stdout_str(k)
  stdout_hex_u64(v)
}

fn stderr_cmd_err(prefix: str, rc: i32) -> i32 {
  stderr_str(prefix)
  stderr_str(err_name(rc))
  stderr_str("\n")
  1i32
}

fn cmd_handshake(dump_idx: usize, color: bool) -> i32 {
  region hr {
    let mut cap = alloc<u8>(2048usize) in hr
    let mut clen = alloc<usize>(1usize) in hr
    let mut cdig = alloc<u64>(1usize) in hr
    let rc: i32 = build_demo_session_capture(cap, clen, cdig)
    if rc != WG_OK {
      return stderr_cmd_err("phase_wg handshake: failed ", rc)
    }
    let mut vpkts = alloc<u64>(1usize) in hr
    let mut vdig = alloc<u64>(1usize) in hr
    let vrc: i32 = verify_wg01_capture(cap, clen[0usize], vpkts, vdig)
    if vrc != WG_OK {
      return stderr_cmd_err("phase_wg handshake: verification failed ", vrc)
    }
    if dump_idx > 0usize {
      let mut path = alloc<u8>(4096usize) in hr
      let vn: i64 = cli_arg_bytes(dump_idx, path)
      if vn <= 0i64 || (vn as usize) >= 4095usize {
        stderr_str("phase_wg: invalid --dump path\n")
        return 2i32
      }
      let wrc: i32 = write_file_strict(path, vn as usize, cap, clen[0usize])
      if wrc != WG_OK {
        return stderr_cmd_err("phase_wg handshake: dump failed ", wrc)
      }
    }
    print_tag(color, "HANDSHAKE OK")
    print_kv_u64(" protocol=Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s cookie=verified packets=", vpkts[0usize])
    print_kv_u64(" bytes=", clen[0usize] as u64)
    print_kv_hex(" digest=", cdig[0usize])
    stdout_str("\n")
    0i32
  }
}

fn cmd_verify_pkt(pos1_idx: usize, hex_idx: usize, color: bool) -> i32 {
  region vr {
    let mut raw = alloc<u8>(WG_MAX_FILE_BYTES) in vr
    let mut rlen = alloc<usize>(1usize) in vr
    if hex_idx > 0usize {
      let mut hex_buf = alloc<u8>(65536usize) in vr
      let vn: i64 = cli_arg_bytes(hex_idx, hex_buf)
      if vn < 0i64 || (vn as usize) > 65536usize {
        stderr_str("phase_wg: invalid --hex value\n")
        return 2i32
      }
      let hrc: i32 = decode_hex_buf_strict(hex_buf, vn as usize, raw, WG_MAX_FILE_BYTES, rlen)
      if hrc != WG_OK {
        return stderr_cmd_err("phase_wg verify-pkt: REJECTED ", hrc)
      }
    } else {
      let mut path_buf = alloc<u8>(4096usize) in vr
      let vn: i64 = cli_arg_bytes(pos1_idx, path_buf)
      if vn <= 0i64 || (vn as usize) >= 4095usize {
        stderr_str("phase_wg: unexpected positional argument\n")
        return 2i32
      }
      let rrc: i32 = read_file_strict(path_buf, vn as usize, raw, rlen)
      if rrc != WG_OK {
        return stderr_cmd_err("phase_wg verify-pkt: REJECTED ", rrc)
      }
    }
    if rlen[0usize] < 4usize {
      return stderr_cmd_err("phase_wg verify-pkt: REJECTED ", ERR_TRUNCATED)
    }

    let is_wg01: bool = raw[0usize] == 87u8 && raw[1usize] == 71u8 && raw[2usize] == 48u8 && raw[3usize] == 49u8
    if is_wg01 {
      let mut pkts = alloc<u64>(1usize) in vr
      let mut dig = alloc<u64>(1usize) in vr
      let rc: i32 = verify_wg01_capture(raw, rlen[0usize], pkts, dig)
      if rc != WG_OK {
        return stderr_cmd_err("phase_wg verify-pkt: REJECTED ", rc)
      }
      print_tag(color, "VERIFY-PKT OK")
      print_kv_u64(" mode=WG01 packets=", pkts[0usize])
      print_kv_u64(" bytes=", rlen[0usize] as u64)
      print_kv_hex(" digest=", dig[0usize])
      stdout_str("\n")
      return 0i32
    }

    let mut ptype = alloc<u8>(1usize) in vr
    let mut dig = alloc<u64>(1usize) in vr
    let rc: i32 = verify_single_packet(raw, rlen[0usize], ptype, dig)
    if rc != WG_OK {
      return stderr_cmd_err("phase_wg verify-pkt: REJECTED ", rc)
    }
    print_tag(color, "VERIFY-PKT OK")
    print_kv_u64(" mode=raw type=", ptype[0usize] as u64)
    print_kv_u64(" bytes=", rlen[0usize] as u64)
    print_kv_hex(" digest=", dig[0usize])
    stdout_str("\n")
    0i32
  }
}

#tile(120)
fn run_bench_par(
  packets: usize, n_shards: usize,
  v4_a: &[u32], v4_p: &[u8], v4_c0: &[u32], v4_c1: &[u32], v4_pr: &[u32],
  v6_hi: &[u64], v6_lo: &[u64], v6_p: &[u8], v6_c0: &[u32], v6_c1: &[u32], v6_pr: &[u32],
  s_dig: &mut [u64]
) -> () {
  if s_dig.len < n_shards { return }
  if s_dig.len >= n_shards {
    par for s in 0usize..n_shards {
      let p0: usize = (s * packets) / n_shards
      let p1: usize = ((s + 1usize) * packets) / n_shards
      s_dig[s] = run_bench_shard(s, p0, p1, v4_a, v4_p, v4_c0, v4_c1, v4_pr, v6_hi, v6_lo, v6_p, v6_c0, v6_c1, v6_pr)
    }
  }
}

fn run_bench(packets: usize, jobs: usize, color: bool) -> i32 {
  let n_shards: usize = if packets < BENCH_SHARDS { packets } else { BENCH_SHARDS }
  if n_shards == 0usize {
    stderr_str("phase_wg bench: --packets must be >= 1\n")
    return 2i32
  }
  region br {
    let mut v4_a = alloc<u32>(256usize) in br; let mut v4_p = alloc<u8>(256usize) in br
    let mut v4_c0 = alloc<u32>(256usize) in br; let mut v4_c1 = alloc<u32>(256usize) in br
    let mut v4_pr = alloc<u32>(256usize) in br; let mut v4_m = alloc<usize>(1usize) in br
    let mut v6_hi = alloc<u64>(256usize) in br; let mut v6_lo = alloc<u64>(256usize) in br
    let mut v6_p = alloc<u8>(256usize) in br; let mut v6_c0 = alloc<u32>(256usize) in br
    let mut v6_c1 = alloc<u32>(256usize) in br; let mut v6_pr = alloc<u32>(256usize) in br
    let mut v6_m = alloc<usize>(1usize) in br
    if build_bench_routing_tables(v4_a, v4_p, v4_c0, v4_c1, v4_pr, v4_m, v6_hi, v6_lo, v6_p, v6_c0, v6_c1, v6_pr, v6_m) != WG_OK {
      stderr_str("phase_wg bench: routing table capacity error\n")
      return 1i32
    }

    let mut s_dig = alloc<u64>(n_shards) in br
    for s in 0usize..n_shards { s_dig[s] = 0u64 }

    let t0: u64 = now_ns()
    if jobs <= 1usize {
      for s in 0usize..n_shards {
        let p0: usize = (s * packets) / n_shards
        let p1: usize = ((s + 1usize) * packets) / n_shards
        s_dig[s] = run_bench_shard(s, p0, p1, v4_a, v4_p, v4_c0, v4_c1, v4_pr, v6_hi, v6_lo, v6_p, v6_c0, v6_c1, v6_pr)
      }
    } else {
      run_bench_par(packets, n_shards, v4_a, v4_p, v4_c0, v4_c1, v4_pr, v6_hi, v6_lo, v6_p, v6_c0, v6_c1, v6_pr, s_dig)
    }
    let t1: u64 = now_ns()

    let mut digest: u64 = 0u64
    for s in 0usize..n_shards {
      if s_dig[s] == 0u64 {
        stderr_str("phase_wg bench: internal shard verification failure\n")
        return 1i32
      }
      digest = digest ^ s_dig[s]
    }
    let mut rdrop_out = alloc<u64>(1usize) in br
    let mut adrop_out = alloc<u64>(1usize) in br
    bench_count_drops(packets, n_shards, rdrop_out, adrop_out)
    let tot_rdrop: u64 = rdrop_out[0usize]
    let tot_adrop: u64 = adrop_out[0usize]
    let dt_ns: u64 = if t1 > t0 { t1 - t0 } else { 1u64 }
    let ms_100: u64 = (dt_ns + 5000u64) / 10000u64
    let pkt_s: u64 = ((packets as u64) * 1000000000u64) / dt_ns

    print_tag(color, "BENCH OK")
    print_kv_u64(" packets=", packets as u64)
    print_kv_u64(" handshakes=", n_shards as u64)
    print_kv_u64(" replay_drops=", tot_rdrop)
    print_kv_u64(" route_drops=", tot_adrop)
    print_kv_u64(" jobs=", jobs as u64)
    stdout_str(" ms="); stdout_fixed2(ms_100)
    print_kv_u64(" pkt_s=", pkt_s)
    print_kv_hex(" digest=", digest)
    stdout_str("\n")
    0i32
  }
}

fn print_help(color: bool) -> () {
  stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;56;189;248m")
  stdout_str("phase_wg")
  stdout_esc(color, "[0m")
  stdout_str(" - WireGuard + Noise_IKpsk2 engine\n\nUsage:\n  selftest [--no-color]\n  handshake [--dump <out.wg01>] [--no-color]\n  verify-pkt (<file> | --hex <hex>) [--no-color]\n  bench [--packets N] [--jobs 1|15] [--no-color]\n  --help\n")
}

// ============================================================================
// 14. Main CLI Entrypoint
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
    let mut pos1_idx: usize = 0usize
    let mut dump_idx: usize = 0usize
    let mut hex_idx: usize = 0usize
    let mut pos_cnt: usize = 0usize
    let mut packets: usize = 500000usize
    let mut jobs: usize = 1usize
    let mut have_cmd: bool = false
    let mut cmd_len: usize = 0usize

    let mut ai: usize = 1usize
    while ai < argc {
      let nr: i64 = cli_arg_bytes(ai, tmp)
      if nr < 0i64 {
        stderr_str("phase_wg: bad arg\n")
        return 2i32
      }
      let alen: usize = nr as usize

      if arg_eq(tmp, alen, "--no-color") {
        color = false
      } else if arg_eq(tmp, alen, "--help") || arg_eq(tmp, alen, "-h") {
        print_help(color)
        return 0i32
      } else if arg_eq(tmp, alen, "--packets") || arg_eq(tmp, alen, "--jobs") {
        let is_pkt: bool = arg_eq(tmp, alen, "--packets")
        ai = ai + 1usize
        if ai >= argc { stderr_str("phase_wg: bad arg\n"); return 2i32 }
        let vn: i64 = cli_arg_bytes(ai, tmp)
        let v: i64 = if vn > 0i64 { parse_usize_ascii(tmp, vn as usize) } else { -1i64 }
        let maxv: i64 = if is_pkt { 50000000i64 } else { 64i64 }
        if v < 1i64 || v > maxv { stderr_str("phase_wg: bad arg\n"); return 2i32 }
        if is_pkt { packets = v as usize } else { jobs = v as usize }
      } else if arg_eq(tmp, alen, "--dump") || arg_eq(tmp, alen, "--hex") {
        let is_dump: bool = arg_eq(tmp, alen, "--dump")
        ai = ai + 1usize
        if ai >= argc { stderr_str("phase_wg: bad arg\n"); return 2i32 }
        if is_dump { dump_idx = ai } else { hex_idx = ai }
      } else if alen > 0usize && tmp[0usize] == 45u8 {
        stderr_str("phase_wg: bad arg\n")
        return 2i32
      } else if !have_cmd {
        if alen > 64usize { stderr_str("phase_wg: bad arg\n"); return 2i32 }
        copy_bytes(cmd, 0usize, tmp, 0usize, alen)
        cmd_len = alen
        have_cmd = true
      } else {
        if pos_cnt == 0usize {
          pos1_idx = ai
          pos_cnt = 1usize
        } else {
          stderr_str("phase_wg: bad arg\n")
          return 2i32
        }
      }
      ai = ai + 1usize
    }

    if !have_cmd {
      stderr_str("phase_wg: bad arg\n")
      return 2i32
    }
    if arg_eq(cmd, cmd_len, "selftest") {
      if pos_cnt != 0usize { stderr_str("phase_wg: bad arg\n"); return 2i32 }
      return run_selftest(color)
    }
    if arg_eq(cmd, cmd_len, "handshake") {
      if pos_cnt != 0usize { stderr_str("phase_wg: bad arg\n"); return 2i32 }
      return cmd_handshake(dump_idx, color)
    }
    if arg_eq(cmd, cmd_len, "verify-pkt") {
      if (hex_idx == 0usize && pos_cnt != 1usize) || (hex_idx > 0usize && pos_cnt != 0usize) {
        stderr_str("phase_wg: bad arg\n")
        return 2i32
      }
      return cmd_verify_pkt(pos1_idx, hex_idx, color)
    }
    if arg_eq(cmd, cmd_len, "bench") {
      if pos_cnt != 0usize { stderr_str("phase_wg: bad arg\n"); return 2i32 }
      return run_bench(packets, jobs, color)
    }

    stderr_str("phase_wg: unknown command\n")
    2i32
  }
}
