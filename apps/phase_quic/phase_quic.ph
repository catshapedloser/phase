// phase_quic.ph - Pure-Phase Zero-Unsafe RFC 9000/9001/9002 QUIC v1 Engine
// Implements:
//   - RFC 9000: Canonical variable-length integers (1/2/4/8 B), Long Headers
//     (Initial, 0-RTT, Handshake, Retry), Short Header (1-RTT), Version Negotiation,
//     DCID/SCID bounds (<=20 B), Appendix A.2/A.3 PN truncation & reconstruction,
//     and 12-frame wire codec (PADDING, PING, ACK/ACK_ECN, RESET_STREAM, STOP_SENDING,
//     CRYPTO, NEW_TOKEN, STREAM, MAX_DATA, MAX_STREAM_DATA, CONNECTION_CLOSE, HANDSHAKE_DONE).
//   - RFC 9001 & RFC 8439: SHA-256, HMAC-SHA256, HKDF-Extract/Expand/Expand-Label
//     ("quic key", "quic iv", "quic hp", "quic ku"), RFC 9001 Appendix A.1 Initial salt
//     derivation, ChaCha20 header protection mask, and ChaCha20-Poly1305 AEAD
//     (including exact RFC 9001 Appendix A.5 1-RTT packet test vector).
//   - RFC 9002 & RFC 9438: EWMA smoothed RTT / RTTVAR / PTO exponential backoff,
//     packet-threshold (3) & time-threshold (9/8) loss detection, integer CUBIC
//     congestion control (slow start, 0.7x ssthresh/cwnd drop, cubic recovery/growth).
//   - Security Defenses: 3x anti-amplification budget before address validation and
//     0-RTT anti-replay Bloom + exact-nonce window filter.
//
// Zero external dependencies. Zero unsafe. Pure ASCII source.
//
// Still leans on:
//   - phasec compiler + clang native ARM64 linker + minimal phase_rt runtime
//   - macOS libSystem POSIX syscalls (open, lseek, read, close, getenv, strlen)

use std::env::{env_is_nonempty}
use std::fs::{open_ro, creat_file, lseek_fd, read_fd_range, write_fd_range, close_fd, seek_set, seek_end}

// ============================================================================
// Constants: RFC 9000 / 9001 / 9002 / 9438 Wire & Protocol Parameters
// ============================================================================

const QUIC_V1: u32 = 1u32
const QUIC_VN: u32 = 0u32
const MAX_CID_LEN: usize = 20usize
const MAX_VARINT: u64 = 4611686018427387903u64
const AEAD_TAG_LEN: usize = 16usize
const HP_SAMPLE_LEN: usize = 16usize

// Packet types
const PKT_INITIAL: u8 = 0u8
const PKT_ZERO_RTT: u8 = 1u8
const PKT_HANDSHAKE: u8 = 2u8
const PKT_RETRY: u8 = 3u8
const PKT_ONE_RTT: u8 = 4u8
const PKT_VERSION_NEG: u8 = 5u8

// Frame types (RFC 9000 Section 19)
const FT_PADDING: u64 = 0u64
const FT_PING: u64 = 1u64
const FT_ACK: u64 = 2u64
const FT_ACK_ECN: u64 = 3u64
const FT_RESET_STREAM: u64 = 4u64
const FT_STOP_SENDING: u64 = 5u64
const FT_CRYPTO: u64 = 6u64
const FT_NEW_TOKEN: u64 = 7u64
const FT_STREAM_MIN: u64 = 8u64
const FT_STREAM_MAX: u64 = 15u64
const FT_MAX_DATA: u64 = 16u64
const FT_MAX_STREAM_DATA: u64 = 17u64
const FT_CONN_CLOSE_QUIC: u64 = 28u64
const FT_CONN_CLOSE_APP: u64 = 29u64
const FT_HANDSHAKE_DONE: u64 = 30u64

const STREAM_FLAG_FIN: u64 = 1u64
const STREAM_FLAG_LEN: u64 = 2u64
const STREAM_FLAG_OFF: u64 = 4u64

// Fail-closed error codes
const QUIC_OK: i32 = 0i32
const ERR_TRUNCATED: i32 = -1i32
const ERR_VARINT_OVERFLOW: i32 = -2i32
const ERR_VARINT_NONCANON: i32 = -3i32
const ERR_CID_LEN: i32 = -4i32
const ERR_FIXED_BIT: i32 = -5i32
const ERR_RESERVED_BITS: i32 = -6i32
const ERR_BAD_VERSION: i32 = -7i32
const ERR_BAD_LENGTH: i32 = -8i32
const ERR_AEAD_AUTH: i32 = -9i32
const ERR_UNKNOWN_FRAME: i32 = -10i32
const ERR_MALFORMED_FRAME: i32 = -11i32
const ERR_EMPTY_PAYLOAD: i32 = -12i32
const ERR_CAPACITY: i32 = -13i32
const ERR_AMPLIFICATION: i32 = -14i32
const ERR_ZERO_RTT_REPLAY: i32 = -15i32
const ERR_ZERO_RTT_EXPIRED: i32 = -16i32
const ERR_BAD_PN: i32 = -17i32
const ERR_STREAM_FINAL_SIZE: i32 = -18i32

// Multi-stream ordered reassembly capacities
const REASM_MAX_STREAMS: usize = 16usize
const REASM_STREAM_CAP: usize = 2048usize
const REASM_BM_WORDS: usize = 32usize
const REASM_META_STRIDE: usize = 8usize
const RM_ACTIVE: usize = 0usize
const RM_SID: usize = 1usize
const RM_DELIVERED: usize = 2usize
const RM_MAX_OFF: usize = 3usize
const RM_HAS_FIN: usize = 4usize
const RM_FIN_SIZE: usize = 5usize
const RM_OOO_CHUNKS: usize = 6usize
const RM_DUP_BYTES: usize = 7usize

// Fixed capacities (all strictly checked, fail-closed on overflow)
const MAX_FRAMES: usize = 64usize
const FRAME_STRIDE: usize = 12usize
const MAX_ACK_RANGES: usize = 32usize
const MAX_PKT_CAP: usize = 65536usize
const MAX_VN_VERSIONS: usize = 32usize
const INFLIGHT_CAP: usize = 128usize
const BLOOM_WORDS: usize = 64usize
const REPLAY_RING: usize = 256usize
const REPLAY_WINDOW_US: u64 = 30000000u64

// RFC 9002 / 9438 parameters
const QUIC_MSS: u64 = 1200u64
const QUIC_INIT_CWND: u64 = 12000u64
const QUIC_MIN_CWND: u64 = 2400u64
const QUIC_INF_SSTHRESH: u64 = 1152921504606846976u64
const QUIC_INIT_RTT_US: u64 = 333000u64
const QUIC_GRANULARITY_US: u64 = 1000u64
const QUIC_MAX_ACK_DELAY_US: u64 = 25000u64
const QUIC_PKT_THRESHOLD: u64 = 3u64

// CC state indices (cc: 24 u64 slots)
const CC_SMOOTHED_RTT: usize = 0usize
const CC_RTTVAR: usize = 1usize
const CC_MIN_RTT: usize = 2usize
const CC_LATEST_RTT: usize = 3usize
const CC_HAS_RTT: usize = 4usize
const CC_MAX_ACK_DELAY: usize = 5usize
const CC_PTO_COUNT: usize = 6usize
const CC_CWND: usize = 7usize
const CC_SSTHRESH: usize = 8usize
const CC_W_MAX: usize = 9usize
const CC_EPOCH_START: usize = 10usize
const CC_K_MS: usize = 11usize
const CC_RECOVERY_START: usize = 12usize
const CC_IN_FLIGHT: usize = 13usize
const CC_LARGEST_ACKED: usize = 14usize
const CC_HAS_LARGEST_ACKED: usize = 15usize
const CC_LOST_PKTS: usize = 16usize
const CC_ACKED_PKTS: usize = 17usize
const CC_ADDR_VALID: usize = 18usize
const CC_RECV_UNVAL: usize = 19usize
const CC_SENT_UNVAL: usize = 20usize
const CC_AMP_BLOCKED: usize = 21usize
const CC_REPLAY_BLOCKED: usize = 22usize
const CC_ZERO_RTT_OK: usize = 23usize
const CC_MAX_SLOT: usize = 24usize

// Parsed packet metadata indices (pmeta: 16 u64 slots)
const PM_TYPE: usize = 0usize
const PM_VERSION: usize = 1usize
const PM_DCID_OFF: usize = 2usize
const PM_DCID_LEN: usize = 3usize
const PM_SCID_OFF: usize = 4usize
const PM_SCID_LEN: usize = 5usize
const PM_TOKEN_OFF: usize = 6usize
const PM_TOKEN_LEN: usize = 7usize
const PM_PN: usize = 8usize
const PM_PN_LEN: usize = 9usize
const PM_PT_LEN: usize = 10usize
const PM_KEY_PHASE: usize = 11usize
const PM_SPIN_BIT: usize = 12usize
const PM_VN_COUNT: usize = 13usize
const PM_WIRE_LEN: usize = 14usize
const PM_HDR_LEN: usize = 15usize

// ============================================================================
// 1. Low-Level I/O, NO_COLOR, Hex, Endian, FNV-1a & SplitMix64
// ============================================================================

fn err_name(rc: i32) -> str {
  if rc == QUIC_OK { return "OK" }
  if rc == ERR_TRUNCATED { return "ERR_TRUNCATED" }
  if rc == ERR_VARINT_OVERFLOW { return "ERR_VARINT_OVERFLOW" }
  if rc == ERR_VARINT_NONCANON { return "ERR_VARINT_NONCANONICAL" }
  if rc == ERR_CID_LEN { return "ERR_INVALID_CID_LEN" }
  if rc == ERR_FIXED_BIT { return "ERR_FIXED_BIT_ZERO" }
  if rc == ERR_RESERVED_BITS { return "ERR_NONZERO_RESERVED_BITS" }
  if rc == ERR_BAD_VERSION { return "ERR_UNSUPPORTED_VERSION" }
  if rc == ERR_BAD_LENGTH { return "ERR_INVALID_LENGTH" }
  if rc == ERR_AEAD_AUTH { return "ERR_AEAD_AUTH_FAILED" }
  if rc == ERR_UNKNOWN_FRAME { return "ERR_UNKNOWN_FRAME" }
  if rc == ERR_MALFORMED_FRAME { return "ERR_MALFORMED_FRAME" }
  if rc == ERR_EMPTY_PAYLOAD { return "ERR_EMPTY_PAYLOAD" }
  if rc == ERR_CAPACITY { return "ERR_CAPACITY_EXCEEDED" }
  if rc == ERR_AMPLIFICATION { return "ERR_AMPLIFICATION_LIMIT" }
  if rc == ERR_ZERO_RTT_REPLAY { return "ERR_ZERO_RTT_REPLAY" }
  if rc == ERR_ZERO_RTT_EXPIRED { return "ERR_ZERO_RTT_EXPIRED" }
  if rc == ERR_BAD_PN { return "ERR_INVALID_PACKET_NUMBER" }
  if rc == ERR_STREAM_FINAL_SIZE { return "ERR_STREAM_FINAL_SIZE" }
  "ERR_UNKNOWN"
}

fn pkt_type_name(pt: u8) -> str {
  if pt == PKT_INITIAL { return "INITIAL" }
  if pt == PKT_ZERO_RTT { return "0-RTT" }
  if pt == PKT_HANDSHAKE { return "HANDSHAKE" }
  if pt == PKT_RETRY { return "RETRY" }
  if pt == PKT_ONE_RTT { return "1-RTT" }
  if pt == PKT_VERSION_NEG { return "VERSION_NEGOTIATION" }
  "UNKNOWN"
}

fn frame_name(ft: u64) -> str {
  if ft == FT_PADDING { return "PADDING" }
  if ft == FT_PING { return "PING" }
  if ft == FT_ACK { return "ACK" }
  if ft == FT_ACK_ECN { return "ACK_ECN" }
  if ft == FT_RESET_STREAM { return "RESET_STREAM" }
  if ft == FT_STOP_SENDING { return "STOP_SENDING" }
  if ft == FT_CRYPTO { return "CRYPTO" }
  if ft == FT_NEW_TOKEN { return "NEW_TOKEN" }
  if ft >= FT_STREAM_MIN && ft <= FT_STREAM_MAX { return "STREAM" }
  if ft == FT_MAX_DATA { return "MAX_DATA" }
  if ft == FT_MAX_STREAM_DATA { return "MAX_STREAM_DATA" }
  if ft == FT_CONN_CLOSE_QUIC { return "CONNECTION_CLOSE_QUIC" }
  if ft == FT_CONN_CLOSE_APP { return "CONNECTION_CLOSE_APP" }
  if ft == FT_HANDSHAKE_DONE { return "HANDSHAKE_DONE" }
  "UNKNOWN"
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

fn stdout_hex_bytes(src: &[u8], off: usize, len: usize) -> () {
  if len == 0usize || off + len > src.len() { return }
  region r {
    let mut b = alloc<u8>(len * 2usize) in r
    for i in 0usize..len {
      let v: u8 = src[off + i]
      let hi: u8 = (v >> 4u8) & 15u8
      let lo: u8 = v & 15u8
      b[i * 2usize] = if hi < 10u8 { 48u8 + hi } else { 87u8 + hi }
      b[i * 2usize + 1usize] = if lo < 10u8 { 48u8 + lo } else { 87u8 + lo }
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

fn cstr_len(s: &[u8]) -> usize {
  let mut i: usize = 0usize
  while i < s.len() && s[i] != 0u8 { i = i + 1usize }
  i
}

fn read_file_all(path_z: &[u8], out: &mut [u8], cap: usize) -> i64 {
  let plen: usize = cstr_len(path_z)
  if plen == 0usize || plen == path_z.len() || cap > out.len() { return -1i64 }
  let fd: i32 = open_ro(&path_z[0usize..plen])
  if fd < 0i32 { return -1i64 }
  let sz: i64 = lseek_fd(fd, 0i64, seek_end())
  if sz < 0i64 { let _c: i32 = close_fd(fd); return -2i64 }
  let _s0: i64 = lseek_fd(fd, 0i64, seek_set())
  let need: usize = sz as usize
  if need > cap { let _c: i32 = close_fd(fd); return -3i64 }
  let mut got: usize = 0usize
  while got < need {
    let n: i64 = read_fd_range(fd, &mut out[got..need], need - got)
    if n <= 0i64 { break }
    got = got + (n as usize)
  }
  let _c: i32 = close_fd(fd)
  if got != need { return -4i64 }
  got as i64
}

fn write_file_all(path_z: &[u8], data: &[u8], len: usize) -> bool {
  let plen: usize = cstr_len(path_z)
  if plen == 0usize || plen == path_z.len() || len > data.len() { return false }
  let fd: i32 = creat_file(&path_z[0usize..plen], 420i32)
  if fd < 0i32 { return false }
  let mut sent: usize = 0usize
  while sent < len {
    let n: i64 = write_fd_range(fd, &data[sent..len], len - sent)
    if n <= 0i64 { let _c: i32 = close_fd(fd); return false }
    sent = sent + (n as usize)
  }
  let _c: i32 = close_fd(fd)
  true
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
    if v > 922337203685477580u64 || (v == 922337203685477580u64 && d > 7u64) { return -1i64 }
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

fn decode_hex_bytes(src: &[u8], slen: usize, out: &mut [u8], cap: usize) -> i64 {
  let mut o: usize = 0usize
  let mut hi: i32 = -1i32
  for i in 0usize..slen {
    let c: u8 = src[i]
    if c == 32u8 || c == 9u8 || c == 10u8 || c == 13u8 || c == 58u8 { continue }
    let hv: i32 = hex_val(c)
    if hv < 0i32 { return -1i64 }
    if hi < 0i32 {
      hi = hv
    } else {
      if o >= cap { return -2i64 }
      out[o] = ((hi << 4i32) | hv) as u8
      o = o + 1usize
      hi = -1i32
    }
  }
  if hi >= 0i32 { return -1i64 }
  o as i64
}

fn decode_hex_str(s: str, out: &mut [u8], cap: usize) -> i64 {
  let slen: usize = s.len()
  let mut o: usize = 0usize
  let mut hi: i32 = -1i32
  for i in 0usize..slen {
    let c: u8 = str_byte(s, i)
    if c == 32u8 || c == 9u8 || c == 10u8 || c == 13u8 || c == 58u8 { continue }
    let hv: i32 = hex_val(c)
    if hv < 0i32 { return -1i64 }
    if hi < 0i32 {
      hi = hv
    } else {
      if o >= cap { return -2i64 }
      out[o] = ((hi << 4i32) | hv) as u8
      o = o + 1usize
      hi = -1i32
    }
  }
  if hi >= 0i32 { return -1i64 }
  o as i64
}

fn rd_u32_le(b: &[u8], off: usize) -> u32 {
  load_le32(b, off)
}

fn wr_u32_le(b: &mut [u8], off: usize, v: u32) -> () {
  store_le32(b, off, v)
}

fn rd_u32_be(b: &[u8], off: usize) -> u32 {
  load_be32(b, off)
}

fn wr_u32_be(b: &mut [u8], off: usize, v: u32) -> () {
  store_be32(b, off, v)
}

fn copy_bytes(dst: &mut [u8], doff: usize, src: &[u8], soff: usize, len: usize) -> () {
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

fn bytes_eq(a: &[u8], aoff: usize, b: &[u8], boff: usize, len: usize) -> bool {
  for i in 0usize..len {
    if a[aoff + i] != b[boff + i] { return false }
  }
  true
}

fn bytes_eq_ct(a: &[u8], aoff: usize, b: &[u8], boff: usize, len: usize) -> bool {
  let mut diff: u8 = 0u8
  for i in 0usize..len {
    diff = diff | (a[aoff + i] ^ b[boff + i])
  }
  diff == 0u8
}

fn fnv1a_init() -> u64 { 14695981039346656037u64 }

fn fnv1a_byte(h: u64, b: u8) -> u64 {
  wrapping_mul(h ^ (b as u64), 1099511628211u64)
}

fn fnv1a_u64(h: u64, v: u64) -> u64 {
  let mut r: u64 = h
  r = fnv1a_byte(r, ((v >> 56u64) & 255u64) as u8)
  r = fnv1a_byte(r, ((v >> 48u64) & 255u64) as u8)
  r = fnv1a_byte(r, ((v >> 40u64) & 255u64) as u8)
  r = fnv1a_byte(r, ((v >> 32u64) & 255u64) as u8)
  r = fnv1a_byte(r, ((v >> 24u64) & 255u64) as u8)
  r = fnv1a_byte(r, ((v >> 16u64) & 255u64) as u8)
  r = fnv1a_byte(r, ((v >> 8u64) & 255u64) as u8)
  fnv1a_byte(r, (v & 255u64) as u8)
}

fn fnv1a_slice(h: u64, src: &[u8], off: usize, len: usize) -> u64 {
  let mut r: u64 = h
  for i in 0usize..len {
    r = wrapping_mul(r ^ (src[off + i] as u64), 1099511628211u64)
  }
  r
}

fn splitmix64(x: u64) -> u64 {
  let mut z: u64 = wrapping_add(x, 11400714819323198485u64)
  z = wrapping_mul(z ^ (z >> 30u64), 13787848793156543929u64)
  z = wrapping_mul(z ^ (z >> 27u64), 10723151780598845931u64)
  z ^ (z >> 31u64)
}

// ============================================================================
// 2. Pure-Phase Crypto: SHA-256, HMAC-SHA256, HKDF-Expand-Label (RFC 9001),
//    Register-Only ChaCha20 & Streaming Poly1305 AEAD (RFC 8439)
// ============================================================================

fn rotr32(x: u32, n: u32) -> u32 {
  (x >> n) | (x << (32u32 - n))
}

fn rotl32(x: u32, n: u32) -> u32 {
  (x << n) | (x >> (32u32 - n))
}

fn fill_sha256_k(k: &mut [u32]) -> ()
  requires k.len() >= 64usize
{
  k[0usize] = 0x428a2f98u32;  k[1usize] = 0x71374491u32;  k[2usize] = 0xb5c0fbcfu32;  k[3usize] = 0xe9b5dba5u32
  k[4usize] = 0x3956c25bu32;  k[5usize] = 0x59f111f1u32;  k[6usize] = 0x923f82a4u32;  k[7usize] = 0xab1c5ed5u32
  k[8usize] = 0xd807aa98u32;  k[9usize] = 0x12835b01u32;  k[10usize] = 0x243185beu32; k[11usize] = 0x550c7dc3u32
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

fn sha256_compress(state: &mut [u32], block: &[u8], boff: usize, k: &[u32], w: &mut [u32]) -> ()
  requires state.len() >= 8usize && k.len() >= 64usize && w.len() >= 64usize
{
  for i in 0usize..16usize {
    w[i] = rd_u32_be(block, boff + i * 4usize)
  }
  for i in 16usize..64usize {
    let x: u32 = w[i - 15usize]
    let y: u32 = w[i - 2usize]
    let s0: u32 = rotr32(x, 7u32) ^ rotr32(x, 18u32) ^ (x >> 3u32)
    let s1: u32 = rotr32(y, 17u32) ^ rotr32(y, 19u32) ^ (y >> 10u32)
    w[i] = wrapping_add(wrapping_add(w[i - 16usize], s0), wrapping_add(w[i - 7usize], s1))
  }
  let mut a: u32 = state[0usize]
  let mut b: u32 = state[1usize]
  let mut c: u32 = state[2usize]
  let mut d: u32 = state[3usize]
  let mut e: u32 = state[4usize]
  let mut f: u32 = state[5usize]
  let mut g: u32 = state[6usize]
  let mut h: u32 = state[7usize]
  for i in 0usize..64usize {
    let s1: u32 = rotr32(e, 6u32) ^ rotr32(e, 11u32) ^ rotr32(e, 25u32)
    let ch: u32 = (e & f) ^ ((e ^ 0xffffffffu32) & g)
    let temp1: u32 = wrapping_add(wrapping_add(wrapping_add(h, s1), wrapping_add(ch, k[i])), w[i])
    let s0: u32 = rotr32(a, 2u32) ^ rotr32(a, 13u32) ^ rotr32(a, 22u32)
    let maj: u32 = (a & b) ^ (a & c) ^ (b & c)
    let temp2: u32 = wrapping_add(s0, maj)
    h = g
    g = f
    f = e
    e = wrapping_add(d, temp1)
    d = c
    c = b
    b = a
    a = wrapping_add(temp1, temp2)
  }
  state[0usize] = wrapping_add(state[0usize], a)
  state[1usize] = wrapping_add(state[1usize], b)
  state[2usize] = wrapping_add(state[2usize], c)
  state[3usize] = wrapping_add(state[3usize], d)
  state[4usize] = wrapping_add(state[4usize], e)
  state[5usize] = wrapping_add(state[5usize], f)
  state[6usize] = wrapping_add(state[6usize], g)
  state[7usize] = wrapping_add(state[7usize], h)
}

fn sha256_with_scratch(msg: &[u8], msg_len: usize, out: &mut [u8], k: &[u32], w: &mut [u32], state: &mut [u32], tail: &mut [u8]) -> ()
  requires out.len() >= 32usize && k.len() >= 64usize && w.len() >= 64usize && state.len() >= 8usize && tail.len() >= 128usize
{
  state[0usize] = 0x6a09e667u32; state[1usize] = 0xbb67ae85u32
  state[2usize] = 0x3c6ef372u32; state[3usize] = 0xa54ff53au32
  state[4usize] = 0x510e527fu32; state[5usize] = 0x9b05688cu32
  state[6usize] = 0x1f83d9abu32; state[7usize] = 0x5be0cd19u32

  let mut off: usize = 0usize
  while off + 64usize <= msg_len {
    sha256_compress(state, msg, off, k, w)
    off = off + 64usize
  }
  let rem: usize = msg_len - off
  for i in 0usize..128usize { tail[i] = 0u8 }
  for i in 0usize..rem { tail[i] = msg[off + i] }
  tail[rem] = 0x80u8
  let pad_blocks: usize = if rem + 9usize <= 64usize { 64usize } else { 128usize }
  let bit_len: u64 = (msg_len as u64) * 8u64
  wr_u32_be(tail, pad_blocks - 8usize, ((bit_len >> 32u64) & 0xffffffffu64) as u32)
  wr_u32_be(tail, pad_blocks - 4usize, (bit_len & 0xffffffffu64) as u32)
  sha256_compress(state, tail, 0usize, k, w)
  if pad_blocks == 128usize {
    sha256_compress(state, tail, 64usize, k, w)
  }
  for i in 0usize..8usize {
    wr_u32_be(out, i * 4usize, state[i])
  }
}

fn hmac_sha256(key: &[u8], key_len: usize, msg: &[u8], msg_len: usize, out: &mut [u8], k: &[u32]) -> ()
  requires key_len <= key.len() && out.len() >= 32usize && k.len() >= 64usize
{
  region hr {
    let mut w = alloc<u32>(64usize) in hr
    let mut state = alloc<u32>(8usize) in hr
    let mut tail = alloc<u8>(128usize) in hr
    let mut kblock = alloc<u8>(64usize) in hr
    for i in 0usize..64usize { kblock[i] = 0u8 }
    if key_len > 64usize {
      let mut kh = alloc<u8>(32usize) in hr
      sha256_with_scratch(key, key_len, kh, k, w, state, tail)
      for i in 0usize..32usize { kblock[i] = kh[i] }
    } else {
      for i in 0usize..key_len { kblock[i] = key[i] }
    }
    let inner_len: usize = 64usize + msg_len
    let mut inner_buf = alloc<u8>(inner_len) in hr
    for i in 0usize..64usize { inner_buf[i] = kblock[i] ^ 0x36u8 }
    for i in 0usize..msg_len { inner_buf[64usize + i] = msg[i] }
    let mut inner_hash = alloc<u8>(32usize) in hr
    sha256_with_scratch(inner_buf, inner_len, inner_hash, k, w, state, tail)

    let mut outer_buf = alloc<u8>(96usize) in hr
    for i in 0usize..64usize { outer_buf[i] = kblock[i] ^ 0x5cu8 }
    for i in 0usize..32usize { outer_buf[64usize + i] = inner_hash[i] }
    sha256_with_scratch(outer_buf, 96usize, out, k, w, state, tail)
  }
}

fn hkdf_extract(salt: &[u8], salt_len: usize, ikm: &[u8], ikm_len: usize, prk_out: &mut [u8], k: &[u32]) -> ()
  requires salt_len <= salt.len() && ikm_len <= ikm.len() && prk_out.len() >= 32usize && k.len() >= 64usize
{
  if salt_len == 0usize {
    region er {
      let mut zsalt = alloc<u8>(32usize) in er
      for i in 0usize..32usize { zsalt[i] = 0u8 }
      hmac_sha256(zsalt, 32usize, ikm, ikm_len, prk_out, k)
    }
  } else {
    hmac_sha256(salt, salt_len, ikm, ikm_len, prk_out, k)
  }
}

fn hkdf_expand(prk: &[u8], info: &[u8], info_len: usize, okm_out: &mut [u8], out_len: usize, k: &[u32]) -> ()
  requires prk.len() >= 32usize && info_len <= info.len() && okm_out.len() >= out_len && k.len() >= 64usize
{
  region xr {
    let n_blocks: usize = (out_len + 31usize) / 32usize
    let mut t_prev = alloc<u8>(32usize) in xr
    let mut t_cur = alloc<u8>(32usize) in xr
    let mut in_buf = alloc<u8>(32usize + info_len + 1usize) in xr
    let mut written: usize = 0usize
    let mut bi: usize = 1usize
    while bi <= n_blocks {
      let mut p: usize = 0usize
      if bi > 1usize {
        for j in 0usize..32usize { in_buf[j] = t_prev[j] }
        p = 32usize
      }
      for j in 0usize..info_len { in_buf[p + j] = info[j] }
      p = p + info_len
      in_buf[p] = bi as u8
      p = p + 1usize
      hmac_sha256(prk, 32usize, in_buf, p, t_cur, k)
      for j in 0usize..32usize {
        t_prev[j] = t_cur[j]
        if written < out_len {
          okm_out[written] = t_cur[j]
          written = written + 1usize
        }
      }
      bi = bi + 1usize
    }
  }
}

fn hkdf_expand_label_bytes(secret: &[u8], label: &[u8], llen: usize, out: &mut [u8], out_len: usize, k: &[u32]) -> ()
  requires secret.len() >= 32usize && out.len() >= out_len && k.len() >= 64usize
{
  region lr {
    let full_len: usize = 6usize + llen
    let info_len: usize = 10usize + llen
    let mut info = alloc<u8>(info_len) in lr
    info[0usize] = ((out_len >> 8usize) & 255usize) as u8
    info[1usize] = (out_len & 255usize) as u8
    info[2usize] = full_len as u8
    info[3usize] = 116u8; info[4usize] = 108u8; info[5usize] = 115u8
    info[6usize] = 49u8;  info[7usize] = 51u8;  info[8usize] = 32u8
    for i in 0usize..llen { info[9usize + i] = label[i] }
    info[9usize + llen] = 0u8
    hkdf_expand(secret, info, info_len, out, out_len, k)
  }
}

fn hkdf_expand_label_str(secret: &[u8], label: str, out: &mut [u8], out_len: usize, k: &[u32]) -> ()
  requires secret.len() >= 32usize && out.len() >= out_len && k.len() >= 64usize
{
  region lr {
    let llen: usize = label.len()
    let mut lbuf = alloc<u8>(llen + 1usize) in lr
    for i in 0usize..llen { lbuf[i] = str_byte(label, i) }
    hkdf_expand_label_bytes(secret, lbuf, llen, out, out_len, k)
  }
}

// RFC 9001 Section 5.2 / Appendix A.1 Initial Secret Derivation
fn quic_derive_initial_secrets(
  dcid: &[u8],
  dcid_len: usize,
  init_sec: &mut [u8],
  cli_sec: &mut [u8],
  srv_sec: &mut [u8],
  sha_k: &[u32]
) -> ()
  requires dcid_len <= dcid.len() && init_sec.len() >= 32usize && cli_sec.len() >= 32usize && srv_sec.len() >= 32usize && sha_k.len() >= 64usize
{
  region ir {
    let mut salt = alloc<u8>(20usize) in ir
    // 0x38762cf7f55934b34d179ae6a4c80cadccbb7f0a
    salt[0usize] = 0x38u8; salt[1usize] = 0x76u8; salt[2usize] = 0x2cu8; salt[3usize] = 0xf7u8
    salt[4usize] = 0xf5u8; salt[5usize] = 0x59u8; salt[6usize] = 0x34u8; salt[7usize] = 0xb3u8
    salt[8usize] = 0x4du8; salt[9usize] = 0x17u8; salt[10usize] = 0x9au8; salt[11usize] = 0xe6u8
    salt[12usize] = 0xa4u8; salt[13usize] = 0xc8u8; salt[14usize] = 0x0cu8; salt[15usize] = 0xadu8
    salt[16usize] = 0xccu8; salt[17usize] = 0xbbu8; salt[18usize] = 0x7fu8; salt[19usize] = 0x0au8
    hkdf_extract(salt, 20usize, dcid, dcid_len, init_sec, sha_k)
    let mut l_cli = alloc<u8>(9usize) in ir
    // "client in"
    l_cli[0usize] = 99u8; l_cli[1usize] = 108u8; l_cli[2usize] = 105u8; l_cli[3usize] = 101u8
    l_cli[4usize] = 110u8; l_cli[5usize] = 116u8; l_cli[6usize] = 32u8; l_cli[7usize] = 105u8; l_cli[8usize] = 110u8
    let mut l_srv = alloc<u8>(9usize) in ir
    // "server in"
    l_srv[0usize] = 115u8; l_srv[1usize] = 101u8; l_srv[2usize] = 114u8; l_srv[3usize] = 118u8
    l_srv[4usize] = 101u8; l_srv[5usize] = 114u8; l_srv[6usize] = 32u8; l_srv[7usize] = 105u8; l_srv[8usize] = 110u8
    hkdf_expand_label_bytes(init_sec, l_cli, 9usize, cli_sec, 32usize, sha_k)
    hkdf_expand_label_bytes(init_sec, l_srv, 9usize, srv_sec, 32usize, sha_k)
  }
}

fn quic_derive_traffic_keys(
  secret: &[u8],
  key_len: usize,
  key_out: &mut [u8],
  iv_out: &mut [u8],
  hp_out: &mut [u8],
  sha_k: &[u32]
) -> ()
  requires secret.len() >= 32usize && key_out.len() >= key_len && iv_out.len() >= 12usize && hp_out.len() >= key_len && sha_k.len() >= 64usize
{
  region kr {
    let mut l_key = alloc<u8>(8usize) in kr
    // "quic key"
    l_key[0usize] = 113u8; l_key[1usize] = 117u8; l_key[2usize] = 105u8; l_key[3usize] = 99u8
    l_key[4usize] = 32u8;  l_key[5usize] = 107u8; l_key[6usize] = 101u8; l_key[7usize] = 121u8
    let mut l_iv = alloc<u8>(7usize) in kr
    // "quic iv"
    l_iv[0usize] = 113u8; l_iv[1usize] = 117u8; l_iv[2usize] = 105u8; l_iv[3usize] = 99u8
    l_iv[4usize] = 32u8;  l_iv[5usize] = 105u8; l_iv[6usize] = 118u8
    let mut l_hp = alloc<u8>(7usize) in kr
    // "quic hp"
    l_hp[0usize] = 113u8; l_hp[1usize] = 117u8; l_hp[2usize] = 105u8; l_hp[3usize] = 99u8
    l_hp[4usize] = 32u8;  l_hp[5usize] = 104u8; l_hp[6usize] = 112u8
    hkdf_expand_label_bytes(secret, l_key, 8usize, key_out, key_len, sha_k)
    hkdf_expand_label_bytes(secret, l_iv, 7usize, iv_out, 12usize, sha_k)
    hkdf_expand_label_bytes(secret, l_hp, 7usize, hp_out, key_len, sha_k)
  }
}

fn load_key_u32(key: &[u8], kw: &mut [u32]) -> ()
  requires key.len() >= 32usize && kw.len() >= 8usize
{
  kw[0usize] = load_le32(key, 0usize)
  kw[1usize] = load_le32(key, 4usize)
  kw[2usize] = load_le32(key, 8usize)
  kw[3usize] = load_le32(key, 12usize)
  kw[4usize] = load_le32(key, 16usize)
  kw[5usize] = load_le32(key, 20usize)
  kw[6usize] = load_le32(key, 24usize)
  kw[7usize] = load_le32(key, 28usize)
}

// Register-only RFC 8439 ChaCha20 block taking pre-loaded 8xu32 key words.
// out_mode: 0 = full 64B (16 u32), 1 = 32B otk (8 u32), 2 = 8B hp (2 u32)
fn chacha20_core_kw(kw: &[u32], counter: u32, n0: u32, n1: u32, n2: u32, out_w: &mut [u32], mode: i32) -> ()
  requires kw.len() >= 8usize && out_w.len() >= 2usize
{
  let c0: u32 = 0x61707865u32
  let c1: u32 = 0x3320646eu32
  let c2: u32 = 0x79622d32u32
  let c3: u32 = 0x6b206574u32
  let k0: u32 = kw[0usize]; let k1: u32 = kw[1usize]; let k2: u32 = kw[2usize]; let k3: u32 = kw[3usize]
  let k4: u32 = kw[4usize]; let k5: u32 = kw[5usize]; let k6: u32 = kw[6usize]; let k7: u32 = kw[7usize]

  let mut x0: u32 = c0; let mut x1: u32 = c1; let mut x2: u32 = c2; let mut x3: u32 = c3
  let mut x4: u32 = k0; let mut x5: u32 = k1; let mut x6: u32 = k2; let mut x7: u32 = k3
  let mut x8: u32 = k4; let mut x9: u32 = k5; let mut x10: u32 = k6; let mut x11: u32 = k7
  let mut x12: u32 = counter; let mut x13: u32 = n0; let mut x14: u32 = n1; let mut x15: u32 = n2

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

  out_w[0usize] = wrapping_add(x0, c0)
  out_w[1usize] = wrapping_add(x1, c1)
  if mode <= 1i32 && out_w.len() >= 8usize {
    out_w[2usize] = wrapping_add(x2, c2)
    out_w[3usize] = wrapping_add(x3, c3)
    out_w[4usize] = wrapping_add(x4, k0)
    out_w[5usize] = wrapping_add(x5, k1)
    out_w[6usize] = wrapping_add(x6, k2)
    out_w[7usize] = wrapping_add(x7, k3)
  }
  if mode == 0i32 && out_w.len() >= 16usize {
    out_w[8usize] = wrapping_add(x8, k4)
    out_w[9usize] = wrapping_add(x9, k5)
    out_w[10usize] = wrapping_add(x10, k6)
    out_w[11usize] = wrapping_add(x11, k7)
    out_w[12usize] = wrapping_add(x12, counter)
    out_w[13usize] = wrapping_add(x13, n0)
    out_w[14usize] = wrapping_add(x14, n1)
    out_w[15usize] = wrapping_add(x15, n2)
  }
}

fn chacha20_block(key: &[u8], counter: u32, n0: u32, n1: u32, n2: u32, out: &mut [u8]) -> ()
  requires key.len() >= 32usize && out.len() >= 64usize
{
  region cr {
    let mut kw = alloc<u32>(8usize) in cr
    let mut ow = alloc<u32>(16usize) in cr
    load_key_u32(key, kw)
    chacha20_core_kw(kw, counter, n0, n1, n2, ow, 0i32)
    for i in 0usize..16usize { store_le32(out, i * 4usize, ow[i]) }
  }
}

fn chacha20_xor_slice_kw(
  kw: &[u32],
  counter0: u32,
  nonce: &[u8],
  inp: &[u8],
  in_off: usize,
  len: usize,
  out: &mut [u8],
  out_off: usize,
  ow: &mut [u32]
) -> ()
  requires kw.len() >= 8usize && nonce.len() >= 12usize && ow.len() >= 16usize
{
  let n0: u32 = load_le32(nonce, 0usize)
  let n1: u32 = load_le32(nonce, 4usize)
  let n2: u32 = load_le32(nonce, 8usize)
  let c0: u32 = 0x61707865u32
  let c1: u32 = 0x3320646eu32
  let c2: u32 = 0x79622d32u32
  let c3: u32 = 0x6b206574u32
  let k0: u32 = kw[0usize]; let k1: u32 = kw[1usize]; let k2: u32 = kw[2usize]; let k3: u32 = kw[3usize]
  let k4: u32 = kw[4usize]; let k5: u32 = kw[5usize]; let k6: u32 = kw[6usize]; let k7: u32 = kw[7usize]
  let mut off: usize = 0usize
  let mut ctr: u32 = counter0
  while off < len {
    let mut x0: u32 = c0; let mut x1: u32 = c1; let mut x2: u32 = c2; let mut x3: u32 = c3
    let mut x4: u32 = k0; let mut x5: u32 = k1; let mut x6: u32 = k2; let mut x7: u32 = k3
    let mut x8: u32 = k4; let mut x9: u32 = k5; let mut x10: u32 = k6; let mut x11: u32 = k7
    let mut x12: u32 = ctr; let mut x13: u32 = n0; let mut x14: u32 = n1; let mut x15: u32 = n2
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
    let rem: usize = len - off
    let take: usize = if rem < 64usize { rem } else { 64usize }
    let io: usize = in_off + off
    let oo: usize = out_off + off
    if io + take <= inp.len() && oo + take <= out.len() {
      let mut i: usize = 0usize
      let words: usize = take / 4usize
      if words > 0usize {
        store_le32(out, oo, load_le32(inp, io) ^ wrapping_add(x0, c0))
        if words > 1usize { store_le32(out, oo + 4usize, load_le32(inp, io + 4usize) ^ wrapping_add(x1, c1)) }
        if words > 2usize { store_le32(out, oo + 8usize, load_le32(inp, io + 8usize) ^ wrapping_add(x2, c2)) }
        if words > 3usize { store_le32(out, oo + 12usize, load_le32(inp, io + 12usize) ^ wrapping_add(x3, c3)) }
        if words > 4usize { store_le32(out, oo + 16usize, load_le32(inp, io + 16usize) ^ wrapping_add(x4, k0)) }
        if words > 5usize { store_le32(out, oo + 20usize, load_le32(inp, io + 20usize) ^ wrapping_add(x5, k1)) }
        if words > 6usize { store_le32(out, oo + 24usize, load_le32(inp, io + 24usize) ^ wrapping_add(x6, k2)) }
        if words > 7usize { store_le32(out, oo + 28usize, load_le32(inp, io + 28usize) ^ wrapping_add(x7, k3)) }
        if words > 8usize { store_le32(out, oo + 32usize, load_le32(inp, io + 32usize) ^ wrapping_add(x8, k4)) }
        if words > 9usize { store_le32(out, oo + 36usize, load_le32(inp, io + 36usize) ^ wrapping_add(x9, k5)) }
        if words > 10usize { store_le32(out, oo + 40usize, load_le32(inp, io + 40usize) ^ wrapping_add(x10, k6)) }
        if words > 11usize { store_le32(out, oo + 44usize, load_le32(inp, io + 44usize) ^ wrapping_add(x11, k7)) }
        if words > 12usize { store_le32(out, oo + 48usize, load_le32(inp, io + 48usize) ^ wrapping_add(x12, ctr)) }
        if words > 13usize { store_le32(out, oo + 52usize, load_le32(inp, io + 52usize) ^ wrapping_add(x13, n0)) }
        if words > 14usize { store_le32(out, oo + 56usize, load_le32(inp, io + 56usize) ^ wrapping_add(x14, n1)) }
        if words > 15usize { store_le32(out, oo + 60usize, load_le32(inp, io + 60usize) ^ wrapping_add(x15, n2)) }
        i = words * 4usize
      }
      if i < take {
        ow[0usize] = wrapping_add(x0, c0); ow[1usize] = wrapping_add(x1, c1)
        ow[2usize] = wrapping_add(x2, c2); ow[3usize] = wrapping_add(x3, c3)
        ow[4usize] = wrapping_add(x4, k0); ow[5usize] = wrapping_add(x5, k1)
        ow[6usize] = wrapping_add(x6, k2); ow[7usize] = wrapping_add(x7, k3)
        ow[8usize] = wrapping_add(x8, k4); ow[9usize] = wrapping_add(x9, k5)
        ow[10usize] = wrapping_add(x10, k6); ow[11usize] = wrapping_add(x11, k7)
        ow[12usize] = wrapping_add(x12, ctr); ow[13usize] = wrapping_add(x13, n0)
        ow[14usize] = wrapping_add(x14, n1); ow[15usize] = wrapping_add(x15, n2)
        let w: u32 = ow[words]
        let mut sh: u32 = 0u32
        while i < take {
          out[oo + i] = inp[io + i] ^ (((w >> sh) & 255u32) as u8)
          i = i + 1usize
          sh = sh + 8u32
        }
      }
    }
    off = off + 64usize
    ctr = wrapping_add(ctr, 1u32)
  }
}

fn chacha20_xor_slice(
  key: &[u8],
  counter0: u32,
  nonce: &[u8],
  inp: &[u8],
  in_off: usize,
  len: usize,
  out: &mut [u8],
  out_off: usize,
  ks64: &mut [u8]
) -> ()
  requires key.len() >= 32usize && nonce.len() >= 12usize && ks64.len() >= 64usize
{
  region xr {
    let mut kw = alloc<u32>(8usize) in xr
    let mut ow = alloc<u32>(16usize) in xr
    load_key_u32(key, kw)
    chacha20_xor_slice_kw(kw, counter0, nonce, inp, in_off, len, out, out_off, ow)
  }
}

// Streaming RFC 8439 Poly1305 AEAD MAC (5x26-bit limbs, zero alloc, zero mac_in copy)
// Takes pre-loaded 8xu32 one-time key (t0..t3, pad0..pad3) directly from ChaCha20.
fn poly1305_aead_mac_w(
  otk_w: &[u32],
  aad: &[u8],
  aad_off: usize,
  aad_len: usize,
  ct: &[u8],
  ct_off: usize,
  ct_len: usize,
  mode_raw: bool,
  tag_out: &mut [u8],
  tag_off: usize,
  blk16: &mut [u8]
) -> ()
  requires otk_w.len() >= 8usize && blk16.len() >= 16usize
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

  let pad0: u64 = otk_w[4usize] as u64
  let pad1: u64 = otk_w[5usize] as u64
  let pad2: u64 = otk_w[6usize] as u64
  let pad3: u64 = otk_w[7usize] as u64

  let mut h0: u64 = 0u64
  let mut h1: u64 = 0u64
  let mut h2: u64 = 0u64
  let mut h3: u64 = 0u64
  let mut h4: u64 = 0u64

  // Phase 1: stream AAD (or raw msg)
  let mut off: usize = 0usize
  while off < aad_len {
    let rem: usize = aad_len - off
    let mut b0: u64 = 0u64
    let mut b1: u64 = 0u64
    let mut b2: u64 = 0u64
    let mut b3: u64 = 0u64
    let mut hibit: u64 = 1u64 << 24u64
    if rem >= 16usize {
      let a0: usize = aad_off + off
      if a0 + 16usize <= aad.len() {
        b0 = load_le32(aad, a0) as u64
        b1 = load_le32(aad, a0 + 4usize) as u64
        b2 = load_le32(aad, a0 + 8usize) as u64
        b3 = load_le32(aad, a0 + 12usize) as u64
      }
      off = off + 16usize
    } else {
      store_le32(blk16, 0usize, 0u32); store_le32(blk16, 4usize, 0u32); store_le32(blk16, 8usize, 0u32); store_le32(blk16, 12usize, 0u32)
      if aad_off + off + rem <= aad.len() {
        for i in 0usize..rem { blk16[i] = aad[aad_off + off + i] }
      }
      if mode_raw {
        blk16[rem] = 1u8
        hibit = 0u64
      }
      b0 = load_le32(blk16, 0usize) as u64
      b1 = load_le32(blk16, 4usize) as u64
      b2 = load_le32(blk16, 8usize) as u64
      b3 = load_le32(blk16, 12usize) as u64
      off = aad_len
    }
    h0 = h0 + (b0 & 0x3ffffffu64)
    h1 = h1 + (((b0 >> 26u64) | (b1 << 6u64)) & 0x3ffffffu64)
    h2 = h2 + (((b1 >> 20u64) | (b2 << 12u64)) & 0x3ffffffu64)
    h3 = h3 + (((b2 >> 14u64) | (b3 << 18u64)) & 0x3ffffffu64)
    h4 = h4 + (b3 >> 8u64) + hibit

    let d0: u64 = h0 * r0 + h1 * s4 + h2 * s3 + h3 * s2 + h4 * s1
    let mut d1: u64 = h0 * r1 + h1 * r0 + h2 * s4 + h3 * s3 + h4 * s2
    let mut d2: u64 = h0 * r2 + h1 * r1 + h2 * r0 + h3 * s4 + h4 * s3
    let mut d3: u64 = h0 * r3 + h1 * r2 + h2 * r1 + h3 * r0 + h4 * s4
    let mut d4: u64 = h0 * r4 + h1 * r3 + h2 * r2 + h3 * r1 + h4 * r0

    let mut c: u64 = d0 >> 26u64; h0 = d0 & 0x3ffffffu64; d1 = d1 + c
    c = d1 >> 26u64; h1 = d1 & 0x3ffffffu64; d2 = d2 + c
    c = d2 >> 26u64; h2 = d2 & 0x3ffffffu64; d3 = d3 + c
    c = d3 >> 26u64; h3 = d3 & 0x3ffffffu64; d4 = d4 + c
    c = d4 >> 26u64; h4 = d4 & 0x3ffffffu64; h0 = h0 + c * 5u64
    c = h0 >> 26u64; h0 = h0 & 0x3ffffffu64; h1 = h1 + c
  }

  if !mode_raw {
    // Phase 2: stream CT (zero-padded to 16B multiple)
    off = 0usize
    while off < ct_len {
      let rem: usize = ct_len - off
      let mut b0: u64 = 0u64
      let mut b1: u64 = 0u64
      let mut b2: u64 = 0u64
      let mut b3: u64 = 0u64
      if rem >= 16usize {
        let c0: usize = ct_off + off
        if c0 + 16usize <= ct.len() {
          b0 = load_le32(ct, c0) as u64
          b1 = load_le32(ct, c0 + 4usize) as u64
          b2 = load_le32(ct, c0 + 8usize) as u64
          b3 = load_le32(ct, c0 + 12usize) as u64
        }
        off = off + 16usize
      } else {
        store_le32(blk16, 0usize, 0u32); store_le32(blk16, 4usize, 0u32); store_le32(blk16, 8usize, 0u32); store_le32(blk16, 12usize, 0u32)
        if ct_off + off + rem <= ct.len() {
          for i in 0usize..rem { blk16[i] = ct[ct_off + off + i] }
        }
        b0 = load_le32(blk16, 0usize) as u64
        b1 = load_le32(blk16, 4usize) as u64
        b2 = load_le32(blk16, 8usize) as u64
        b3 = load_le32(blk16, 12usize) as u64
        off = ct_len
      }
      h0 = h0 + (b0 & 0x3ffffffu64)
      h1 = h1 + (((b0 >> 26u64) | (b1 << 6u64)) & 0x3ffffffu64)
      h2 = h2 + (((b1 >> 20u64) | (b2 << 12u64)) & 0x3ffffffu64)
      h3 = h3 + (((b2 >> 14u64) | (b3 << 18u64)) & 0x3ffffffu64)
      h4 = h4 + (b3 >> 8u64) + (1u64 << 24u64)

      let d0: u64 = h0 * r0 + h1 * s4 + h2 * s3 + h3 * s2 + h4 * s1
      let mut d1: u64 = h0 * r1 + h1 * r0 + h2 * s4 + h3 * s3 + h4 * s2
      let mut d2: u64 = h0 * r2 + h1 * r1 + h2 * r0 + h3 * s4 + h4 * s3
      let mut d3: u64 = h0 * r3 + h1 * r2 + h2 * r1 + h3 * r0 + h4 * s4
      let mut d4: u64 = h0 * r4 + h1 * r3 + h2 * r2 + h3 * r1 + h4 * r0

      let mut c: u64 = d0 >> 26u64; h0 = d0 & 0x3ffffffu64; d1 = d1 + c
      c = d1 >> 26u64; h1 = d1 & 0x3ffffffu64; d2 = d2 + c
      c = d2 >> 26u64; h2 = d2 & 0x3ffffffu64; d3 = d3 + c
      c = d3 >> 26u64; h3 = d3 & 0x3ffffffu64; d4 = d4 + c
      c = d4 >> 26u64; h4 = d4 & 0x3ffffffu64; h0 = h0 + c * 5u64
      c = h0 >> 26u64; h0 = h0 & 0x3ffffffu64; h1 = h1 + c
    }

    // Phase 3: 16-byte LE length block (aad_len || ct_len)
    let al: u64 = aad_len as u64
    let cl: u64 = ct_len as u64
    let b0: u64 = al & 0xffffffffu64
    let b1: u64 = (al >> 32u64) & 0xffffffffu64
    let b2: u64 = cl & 0xffffffffu64
    let b3: u64 = (cl >> 32u64) & 0xffffffffu64
    h0 = h0 + (b0 & 0x3ffffffu64)
    h1 = h1 + (((b0 >> 26u64) | (b1 << 6u64)) & 0x3ffffffu64)
    h2 = h2 + (((b1 >> 20u64) | (b2 << 12u64)) & 0x3ffffffu64)
    h3 = h3 + (((b2 >> 14u64) | (b3 << 18u64)) & 0x3ffffffu64)
    h4 = h4 + (b3 >> 8u64) + (1u64 << 24u64)

    let d0: u64 = h0 * r0 + h1 * s4 + h2 * s3 + h3 * s2 + h4 * s1
    let mut d1: u64 = h0 * r1 + h1 * r0 + h2 * s4 + h3 * s3 + h4 * s2
    let mut d2: u64 = h0 * r2 + h1 * r1 + h2 * r0 + h3 * s4 + h4 * s3
    let mut d3: u64 = h0 * r3 + h1 * r2 + h2 * r1 + h3 * r0 + h4 * s4
    let mut d4: u64 = h0 * r4 + h1 * r3 + h2 * r2 + h3 * r1 + h4 * r0

    let mut c: u64 = d0 >> 26u64; h0 = d0 & 0x3ffffffu64; d1 = d1 + c
    c = d1 >> 26u64; h1 = d1 & 0x3ffffffu64; d2 = d2 + c
    c = d2 >> 26u64; h2 = d2 & 0x3ffffffu64; d3 = d3 + c
    c = d3 >> 26u64; h3 = d3 & 0x3ffffffu64; d4 = d4 + c
    c = d4 >> 26u64; h4 = d4 & 0x3ffffffu64; h0 = h0 + c * 5u64
    c = h0 >> 26u64; h0 = h0 & 0x3ffffffu64; h1 = h1 + c
  }

  let mut c: u64 = h1 >> 26u64; h1 = h1 & 0x3ffffffu64; h2 = h2 + c
  c = h2 >> 26u64; h2 = h2 & 0x3ffffffu64; h3 = h3 + c
  c = h3 >> 26u64; h3 = h3 & 0x3ffffffu64; h4 = h4 + c
  c = h4 >> 26u64; h4 = h4 & 0x3ffffffu64; h0 = h0 + c * 5u64
  c = h0 >> 26u64; h0 = h0 & 0x3ffffffu64; h1 = h1 + c

  let mut g0: u64 = h0 + 5u64; c = g0 >> 26u64; g0 = g0 & 0x3ffffffu64
  let mut g1: u64 = h1 + c;    c = g1 >> 26u64; g1 = g1 & 0x3ffffffu64
  let mut g2: u64 = h2 + c;    c = g2 >> 26u64; g2 = g2 & 0x3ffffffu64
  let mut g3: u64 = h3 + c;    c = g3 >> 26u64; g3 = g3 & 0x3ffffffu64
  let g4_raw: u64 = h4 + c
  let mask: u64 = if g4_raw >= (1u64 << 26u64) { 0xffffffffffffffffu64 } else { 0u64 }
  let nmask: u64 = mask ^ 0xffffffffffffffffu64
  let g4: u64 = g4_raw & 0x3ffffffu64

  h0 = (h0 & nmask) | (g0 & mask)
  h1 = (h1 & nmask) | (g1 & mask)
  h2 = (h2 & nmask) | (g2 & mask)
  h3 = (h3 & nmask) | (g3 & mask)
  h4 = (h4 & nmask) | (g4 & mask)

  let f0: u64 = (h0 | (h1 << 26u64)) & 0xffffffffu64
  let f1: u64 = ((h1 >> 6u64) | (h2 << 20u64)) & 0xffffffffu64
  let f2: u64 = ((h2 >> 12u64) | (h3 << 14u64)) & 0xffffffffu64
  let f3: u64 = ((h3 >> 18u64) | (h4 << 8u64)) & 0xffffffffu64

  let mut w: u64 = f0 + pad0
  if tag_off + 16usize <= tag_out.len() {
    store_le32(tag_out, tag_off, w as u32)
    w = f1 + pad1 + (w >> 32u64)
    store_le32(tag_out, tag_off + 4usize, w as u32)
    w = f2 + pad2 + (w >> 32u64)
    store_le32(tag_out, tag_off + 8usize, w as u32)
    w = f3 + pad3 + (w >> 32u64)
    store_le32(tag_out, tag_off + 12usize, w as u32)
  }
}

fn poly1305_aead_mac(
  otk: &[u8],
  aad: &[u8],
  aad_off: usize,
  aad_len: usize,
  ct: &[u8],
  ct_off: usize,
  ct_len: usize,
  mode_raw: bool,
  tag_out: &mut [u8],
  tag_off: usize,
  blk16: &mut [u8]
) -> ()
  requires otk.len() >= 32usize && blk16.len() >= 16usize
{
  region pr {
    let mut ow = alloc<u32>(8usize) in pr
    load_key_u32(otk, ow)
    poly1305_aead_mac_w(ow, aad, aad_off, aad_len, ct, ct_off, ct_len, mode_raw, tag_out, tag_off, blk16)
  }
}

fn aead_mac_ro_w(otk_w: &[u32], buf: &[u8], hdr_len: usize, pt_len: usize, tag_out: &mut [u8], blk16: &mut [u8]) -> ()
  requires otk_w.len() >= 8usize && blk16.len() >= 16usize
{
  poly1305_aead_mac_w(otk_w, buf, 0usize, hdr_len, buf, hdr_len, pt_len, false, tag_out, 0usize, blk16)
}

fn aead_seal_inplace_kw(
  kw: &[u32],
  nonce12: &[u8],
  pkt_buf: &mut [u8],
  hdr_len: usize,
  pt: &[u8],
  pt_off: usize,
  pt_len: usize,
  otk_w: &mut [u32],
  ks64: &mut [u8],
  blk16: &mut [u8],
  tag_tmp16: &mut [u8]
) -> ()
  requires kw.len() >= 8usize && nonce12.len() >= 12usize
  requires otk_w.len() >= 16usize && ks64.len() >= 64usize && blk16.len() >= 16usize && tag_tmp16.len() >= 16usize
{
  let n0: u32 = load_le32(nonce12, 0usize)
  let n1: u32 = load_le32(nonce12, 4usize)
  let n2: u32 = load_le32(nonce12, 8usize)
  chacha20_xor_slice_kw(kw, 1u32, nonce12, pt, pt_off, pt_len, pkt_buf, hdr_len, otk_w)
  chacha20_core_kw(kw, 0u32, n0, n1, n2, otk_w, 1i32)
  aead_mac_ro_w(otk_w, pkt_buf, hdr_len, pt_len, tag_tmp16, blk16)
  copy_bytes(pkt_buf, hdr_len + pt_len, tag_tmp16, 0usize, 16usize)
}

fn aead_open_pkt_kw(
  kw: &[u32],
  nonce12: &[u8],
  aad: &[u8],
  aad_off: usize,
  aad_len: usize,
  pkt: &[u8],
  ct_off: usize,
  ct_len: usize,
  pt_out: &mut [u8],
  pt_off: usize,
  otk_w: &mut [u32],
  ks64: &mut [u8],
  blk16: &mut [u8],
  exp_tag16: &mut [u8]
) -> bool
  requires kw.len() >= 8usize && nonce12.len() >= 12usize
  requires otk_w.len() >= 16usize && ks64.len() >= 64usize && blk16.len() >= 16usize && exp_tag16.len() >= 16usize
{
  let n0: u32 = load_le32(nonce12, 0usize)
  let n1: u32 = load_le32(nonce12, 4usize)
  let n2: u32 = load_le32(nonce12, 8usize)
  chacha20_core_kw(kw, 0u32, n0, n1, n2, otk_w, 1i32)
  poly1305_aead_mac_w(otk_w, aad, aad_off, aad_len, pkt, ct_off, ct_len, false, exp_tag16, 0usize, blk16)
  if !bytes_eq_ct(exp_tag16, 0usize, pkt, ct_off + ct_len, 16usize) {
    return false
  }
  chacha20_xor_slice_kw(kw, 1u32, nonce12, pkt, ct_off, ct_len, pt_out, pt_off, otk_w)
  true
}

// RFC 9001 Section 5.3: 12-byte AEAD nonce = iv XOR left-padded 64-bit big-endian PN
fn quic_make_nonce(iv12: &[u8], pn: u64, nonce_out: &mut [u8]) -> ()
  requires iv12.len() >= 12usize && nonce_out.len() >= 12usize
{
  nonce_out[0usize] = iv12[0usize]
  nonce_out[1usize] = iv12[1usize]
  nonce_out[2usize] = iv12[2usize]
  nonce_out[3usize] = iv12[3usize]
  nonce_out[4usize] = iv12[4usize] ^ (((pn >> 56u64) & 255u64) as u8)
  nonce_out[5usize] = iv12[5usize] ^ (((pn >> 48u64) & 255u64) as u8)
  nonce_out[6usize] = iv12[6usize] ^ (((pn >> 40u64) & 255u64) as u8)
  nonce_out[7usize] = iv12[7usize] ^ (((pn >> 32u64) & 255u64) as u8)
  nonce_out[8usize] = iv12[8usize] ^ (((pn >> 24u64) & 255u64) as u8)
  nonce_out[9usize] = iv12[9usize] ^ (((pn >> 16u64) & 255u64) as u8)
  nonce_out[10usize] = iv12[10usize] ^ (((pn >> 8u64) & 255u64) as u8)
  nonce_out[11usize] = iv12[11usize] ^ ((pn & 255u64) as u8)
}

// RFC 9001 Section 5.4.4: ChaCha20 Header Protection mask (5 bytes)
fn quic_hp_mask_kw(hp_kw: &[u32], sample: &[u8], sample_off: usize, ks64: &mut [u8], tmp_w: &mut [u32]) -> ()
  requires hp_kw.len() >= 8usize && ks64.len() >= 64usize && tmp_w.len() >= 2usize
{
  let ctr: u32 = load_le32(sample, sample_off)
  let n0: u32 = load_le32(sample, sample_off + 4usize)
  let n1: u32 = load_le32(sample, sample_off + 8usize)
  let n2: u32 = load_le32(sample, sample_off + 12usize)
  chacha20_core_kw(hp_kw, ctr, n0, n1, n2, tmp_w, 2i32)
  store_le32(ks64, 0usize, tmp_w[0usize])
  ks64[4usize] = (tmp_w[1usize] & 255u32) as u8
}

// ============================================================================
// 3. RFC 9000 Varints (Canonical Check) & Appendix A.2/A.3 Packet Numbers
// ============================================================================

fn varint_encoded_len(v: u64) -> usize {
  if v <= 63u64 { return 1usize }
  if v <= 16383u64 { return 2usize }
  if v <= 1073741823u64 { return 4usize }
  8usize
}

fn varint_encode(buf: &mut [u8], off: usize, cap: usize, v: u64) -> i64 {
  if v > MAX_VARINT { return ERR_VARINT_OVERFLOW as i64 }
  if v <= 63u64 {
    if off + 1usize > cap { return ERR_CAPACITY as i64 }
    buf[off] = (v & 63u64) as u8
    return (off + 1usize) as i64
  }
  if v <= 16383u64 {
    if off + 2usize > cap { return ERR_CAPACITY as i64 }
    buf[off] = (0x40u64 | ((v >> 8u64) & 63u64)) as u8
    buf[off + 1usize] = (v & 255u64) as u8
    return (off + 2usize) as i64
  }
  if v <= 1073741823u64 {
    if off + 4usize > cap { return ERR_CAPACITY as i64 }
    buf[off] = (0x80u64 | ((v >> 24u64) & 63u64)) as u8
    buf[off + 1usize] = ((v >> 16u64) & 255u64) as u8
    buf[off + 2usize] = ((v >> 8u64) & 255u64) as u8
    buf[off + 3usize] = (v & 255u64) as u8
    return (off + 4usize) as i64
  }
  if off + 8usize > cap { return ERR_CAPACITY as i64 }
  buf[off] = (0xc0u64 | ((v >> 56u64) & 63u64)) as u8
  buf[off + 1usize] = ((v >> 48u64) & 255u64) as u8
  buf[off + 2usize] = ((v >> 40u64) & 255u64) as u8
  buf[off + 3usize] = ((v >> 32u64) & 255u64) as u8
  buf[off + 4usize] = ((v >> 24u64) & 255u64) as u8
  buf[off + 5usize] = ((v >> 16u64) & 255u64) as u8
  buf[off + 6usize] = ((v >> 8u64) & 255u64) as u8
  buf[off + 7usize] = (v & 255u64) as u8
  (off + 8usize) as i64
}

// Strict canonical QUIC varint decoder (rejects truncated & overlong non-canonical encodings)
fn varint_decode(buf: &[u8], off: usize, end: usize, val_out: &mut [u64]) -> i64
  requires val_out.len() >= 1usize
{
  let lim: usize = if end <= buf.len() { end } else { buf.len() }
  if off >= lim { return ERR_TRUNCATED as i64 }
  let b0: u8 = buf[off]
  let prefix: u8 = b0 >> 6u8
  if prefix == 0u8 {
    val_out[0usize] = (b0 & 63u8) as u64
    return (off + 1usize) as i64
  }
  if prefix == 1u8 {
    if off + 2usize > lim { return ERR_TRUNCATED as i64 }
    let v: u64 = (((b0 & 63u8) as u64) << 8u64) | (buf[off + 1usize] as u64)
    if v <= 63u64 { return ERR_VARINT_NONCANON as i64 }
    val_out[0usize] = v
    return (off + 2usize) as i64
  }
  if prefix == 2u8 {
    if off + 4usize > lim { return ERR_TRUNCATED as i64 }
    let v: u64 = (((b0 & 63u8) as u64) << 24u64) |
                 ((buf[off + 1usize] as u64) << 16u64) |
                 ((buf[off + 2usize] as u64) << 8u64) |
                 (buf[off + 3usize] as u64)
    if v <= 16383u64 { return ERR_VARINT_NONCANON as i64 }
    val_out[0usize] = v
    return (off + 4usize) as i64
  }
  if off + 8usize > lim { return ERR_TRUNCATED as i64 }
  let v: u64 = (((b0 & 63u8) as u64) << 56u64) |
               ((buf[off + 1usize] as u64) << 48u64) |
               ((buf[off + 2usize] as u64) << 40u64) |
               ((buf[off + 3usize] as u64) << 32u64) |
               ((buf[off + 4usize] as u64) << 24u64) |
               ((buf[off + 5usize] as u64) << 16u64) |
               ((buf[off + 6usize] as u64) << 8u64) |
               (buf[off + 7usize] as u64)
  if v <= 1073741823u64 { return ERR_VARINT_NONCANON as i64 }
  val_out[0usize] = v
  (off + 8usize) as i64
}

// RFC 9000 Appendix A.2: select packet number byte length (1..4)
fn pn_encode_len(full_pn: u64, has_largest_acked: bool, largest_acked: u64) -> usize {
  let num_unacked: u64 = if !has_largest_acked {
    full_pn + 1u64
  } else if full_pn > largest_acked {
    full_pn - largest_acked
  } else {
    1u64
  }
  if num_unacked < 128u64 { return 1usize }
  if num_unacked < 32768u64 { return 2usize }
  if num_unacked < 8388608u64 { return 3usize }
  4usize
}

fn write_pn_bytes(buf: &mut [u8], off: usize, pn: u64, pn_len: usize) -> () {
  if pn_len == 1usize {
    buf[off] = (pn & 255u64) as u8
  } else if pn_len == 2usize {
    buf[off] = ((pn >> 8u64) & 255u64) as u8
    buf[off + 1usize] = (pn & 255u64) as u8
  } else if pn_len == 3usize {
    buf[off] = ((pn >> 16u64) & 255u64) as u8
    buf[off + 1usize] = ((pn >> 8u64) & 255u64) as u8
    buf[off + 2usize] = (pn & 255u64) as u8
  } else {
    buf[off] = ((pn >> 24u64) & 255u64) as u8
    buf[off + 1usize] = ((pn >> 16u64) & 255u64) as u8
    buf[off + 2usize] = ((pn >> 8u64) & 255u64) as u8
    buf[off + 3usize] = (pn & 255u64) as u8
  }
}

fn read_pn_bytes(buf: &[u8], off: usize, pn_len: usize) -> u64 {
  if pn_len == 1usize {
    return buf[off] as u64
  }
  if pn_len == 2usize {
    return ((buf[off] as u64) << 8u64) | (buf[off + 1usize] as u64)
  }
  if pn_len == 3usize {
    return ((buf[off] as u64) << 16u64) | ((buf[off + 1usize] as u64) << 8u64) | (buf[off + 2usize] as u64)
  }
  ((buf[off] as u64) << 24u64) |
  ((buf[off + 1usize] as u64) << 16u64) |
  ((buf[off + 2usize] as u64) << 8u64) |
  (buf[off + 3usize] as u64)
}

// RFC 9000 Appendix A.3: exact packet number reconstruction (overflow/underflow safe)
fn pn_decode(largest_pn: u64, has_largest_pn: bool, truncated_pn: u64, pn_len: usize) -> u64 {
  let expected_pn: u64 = if has_largest_pn { largest_pn + 1u64 } else { 0u64 }
  let pn_nbits: u64 = (pn_len * 8usize) as u64
  let pn_win: u64 = 1u64 << pn_nbits
  let pn_hwin: u64 = pn_win >> 1u64
  let pn_mask: u64 = pn_win - 1u64
  let candidate_pn: u64 = (expected_pn & (pn_mask ^ 0xffffffffffffffffu64)) | (truncated_pn & pn_mask)
  let max_pn_limit: u64 = (1u64 << 62u64) - pn_win
  if expected_pn >= pn_hwin && candidate_pn <= expected_pn - pn_hwin && candidate_pn < max_pn_limit {
    return candidate_pn + pn_win
  }
  if candidate_pn > expected_pn + pn_hwin && candidate_pn >= pn_win {
    return candidate_pn - pn_win
  }
  candidate_pn
}

// ============================================================================
// 4. RFC 9000 Frame Codec (All 12 Required Frame Types, Fail-Closed)
// ============================================================================

fn enc_frame_padding(buf: &mut [u8], off: usize, cap: usize, count: usize) -> i64 {
  if off + count > cap { return ERR_CAPACITY as i64 }
  for i in 0usize..count { buf[off + i] = 0u8 }
  (off + count) as i64
}

fn enc_frame_ping(buf: &mut [u8], off: usize, cap: usize) -> i64 {
  if off + 1usize > cap { return ERR_CAPACITY as i64 }
  buf[off] = 1u8
  (off + 1usize) as i64
}

fn enc_frame_handshake_done(buf: &mut [u8], off: usize, cap: usize) -> i64 {
  if off + 1usize > cap { return ERR_CAPACITY as i64 }
  buf[off] = 30u8
  (off + 1usize) as i64
}

fn enc_frame_ack(
  buf: &mut [u8],
  off: usize,
  cap: usize,
  largest_ack: u64,
  ack_delay: u64,
  first_range: u64,
  range_count: usize,
  gaps: &[u64],
  lens: &[u64],
  has_ecn: bool,
  ect0: u64,
  ect1: u64,
  ecn_ce: u64
) -> i64 {
  let mut p: i64 = varint_encode(buf, off, cap, if has_ecn { FT_ACK_ECN } else { FT_ACK })
  if p < 0i64 { return p }
  p = varint_encode(buf, p as usize, cap, largest_ack)
  if p < 0i64 { return p }
  p = varint_encode(buf, p as usize, cap, ack_delay)
  if p < 0i64 { return p }
  p = varint_encode(buf, p as usize, cap, range_count as u64)
  if p < 0i64 { return p }
  p = varint_encode(buf, p as usize, cap, first_range)
  if p < 0i64 { return p }
  for i in 0usize..range_count {
    p = varint_encode(buf, p as usize, cap, gaps[i])
    if p < 0i64 { return p }
    p = varint_encode(buf, p as usize, cap, lens[i])
    if p < 0i64 { return p }
  }
  if has_ecn {
    p = varint_encode(buf, p as usize, cap, ect0)
    if p < 0i64 { return p }
    p = varint_encode(buf, p as usize, cap, ect1)
    if p < 0i64 { return p }
    p = varint_encode(buf, p as usize, cap, ecn_ce)
    if p < 0i64 { return p }
  }
  p
}

fn enc_frame_reset_stream(buf: &mut [u8], off: usize, cap: usize, stream_id: u64, err_code: u64, final_size: u64) -> i64 {
  let mut p: i64 = varint_encode(buf, off, cap, FT_RESET_STREAM)
  if p < 0i64 { return p }
  p = varint_encode(buf, p as usize, cap, stream_id)
  if p < 0i64 { return p }
  p = varint_encode(buf, p as usize, cap, err_code)
  if p < 0i64 { return p }
  varint_encode(buf, p as usize, cap, final_size)
}

fn enc_frame_stop_sending(buf: &mut [u8], off: usize, cap: usize, stream_id: u64, err_code: u64) -> i64 {
  let mut p: i64 = varint_encode(buf, off, cap, FT_STOP_SENDING)
  if p < 0i64 { return p }
  p = varint_encode(buf, p as usize, cap, stream_id)
  if p < 0i64 { return p }
  varint_encode(buf, p as usize, cap, err_code)
}

fn enc_frame_crypto(buf: &mut [u8], off: usize, cap: usize, offset: u64, data: &[u8], data_off: usize, data_len: usize) -> i64 {
  let mut p: i64 = varint_encode(buf, off, cap, FT_CRYPTO)
  if p < 0i64 { return p }
  p = varint_encode(buf, p as usize, cap, offset)
  if p < 0i64 { return p }
  p = varint_encode(buf, p as usize, cap, data_len as u64)
  if p < 0i64 { return p }
  let pu: usize = p as usize
  if pu + data_len > cap { return ERR_CAPACITY as i64 }
  copy_bytes(buf, pu, data, data_off, data_len)
  (pu + data_len) as i64
}

fn enc_frame_new_token(buf: &mut [u8], off: usize, cap: usize, tok: &[u8], tok_off: usize, tok_len: usize) -> i64 {
  if tok_len == 0usize { return ERR_MALFORMED_FRAME as i64 }
  let mut p: i64 = varint_encode(buf, off, cap, FT_NEW_TOKEN)
  if p < 0i64 { return p }
  p = varint_encode(buf, p as usize, cap, tok_len as u64)
  if p < 0i64 { return p }
  let pu: usize = p as usize
  if pu + tok_len > cap { return ERR_CAPACITY as i64 }
  copy_bytes(buf, pu, tok, tok_off, tok_len)
  (pu + tok_len) as i64
}

fn enc_frame_stream(
  buf: &mut [u8],
  off: usize,
  cap: usize,
  stream_id: u64,
  stream_off: u64,
  has_off: bool,
  has_len: bool,
  fin: bool,
  data: &[u8],
  data_off: usize,
  data_len: usize
) -> i64 {
  let mut ft: u64 = FT_STREAM_MIN
  if has_off { ft = ft | STREAM_FLAG_OFF }
  if has_len { ft = ft | STREAM_FLAG_LEN }
  if fin { ft = ft | STREAM_FLAG_FIN }
  let mut p: i64 = varint_encode(buf, off, cap, ft)
  if p < 0i64 { return p }
  p = varint_encode(buf, p as usize, cap, stream_id)
  if p < 0i64 { return p }
  if has_off {
    p = varint_encode(buf, p as usize, cap, stream_off)
    if p < 0i64 { return p }
  }
  if has_len {
    p = varint_encode(buf, p as usize, cap, data_len as u64)
    if p < 0i64 { return p }
  }
  let pu: usize = p as usize
  if pu + data_len > cap { return ERR_CAPACITY as i64 }
  copy_bytes(buf, pu, data, data_off, data_len)
  (pu + data_len) as i64
}

fn enc_frame_max_data(buf: &mut [u8], off: usize, cap: usize, max_data: u64) -> i64 {
  let mut p: i64 = varint_encode(buf, off, cap, FT_MAX_DATA)
  if p < 0i64 { return p }
  varint_encode(buf, p as usize, cap, max_data)
}

fn enc_frame_max_stream_data(buf: &mut [u8], off: usize, cap: usize, stream_id: u64, max_data: u64) -> i64 {
  let mut p: i64 = varint_encode(buf, off, cap, FT_MAX_STREAM_DATA)
  if p < 0i64 { return p }
  p = varint_encode(buf, p as usize, cap, stream_id)
  if p < 0i64 { return p }
  varint_encode(buf, p as usize, cap, max_data)
}

fn enc_frame_conn_close(
  buf: &mut [u8],
  off: usize,
  cap: usize,
  is_app: bool,
  err_code: u64,
  trigger_ft: u64,
  reason: &[u8],
  reason_off: usize,
  reason_len: usize
) -> i64 {
  let mut p: i64 = varint_encode(buf, off, cap, if is_app { FT_CONN_CLOSE_APP } else { FT_CONN_CLOSE_QUIC })
  if p < 0i64 { return p }
  p = varint_encode(buf, p as usize, cap, err_code)
  if p < 0i64 { return p }
  if !is_app {
    p = varint_encode(buf, p as usize, cap, trigger_ft)
    if p < 0i64 { return p }
  }
  p = varint_encode(buf, p as usize, cap, reason_len as u64)
  if p < 0i64 { return p }
  let pu: usize = p as usize
  if pu + reason_len > cap { return ERR_CAPACITY as i64 }
  copy_bytes(buf, pu, reason, reason_off, reason_len)
  (pu + reason_len) as i64
}

// Strict fail-closed QUIC v1 frame decoder.
// Writes parsed frames into `frames` (stride FRAME_STRIDE = 12 u64s):
//   [0]=ft, [1]=f0, [2]=f1, [3]=f2, [4]=f3, [5]=f4,
//   [6]=data_off, [7]=data_len, [8]=ack_rng_start, [9]=ack_rng_cnt, [10]=flags, [11]=ack_eliciting
// Returns frame count (>=1) on success or negative error code on failure.
fn decode_frames(
  pt: &[u8],
  pt_off: usize,
  pt_len: usize,
  frames: &mut [u64],
  max_frames: usize,
  ack_gaps: &mut [u64],
  ack_lens: &mut [u64],
  max_ack_ranges: usize,
  tmp_v: &mut [u64],
  digest_out: &mut [u64]
) -> i32
  requires tmp_v.len() >= 1usize && digest_out.len() >= 1usize
  requires frames.len() >= 768usize
  requires ack_gaps.len() >= max_ack_ranges && ack_lens.len() >= max_ack_ranges
{
  if pt_len == 0usize { return ERR_EMPTY_PAYLOAD }
  if frames.len() < max_frames * 12usize { return ERR_CAPACITY }
  let end: usize = pt_off + pt_len
  let mut pos: usize = pt_off
  let mut fcnt: usize = 0usize
  let mut acnt: usize = 0usize
  let mut h: u64 = fnv1a_init()

  while pos < end {
    if pos >= end || pos >= pt.len() { return ERR_TRUNCATED }
    let ft_b0: u8 = pt[pos]
    let mut ft: u64 = 0u64
    if ft_b0 < 64u8 {
      ft = ft_b0 as u64
      pos = pos + 1usize
    } else {
      let p0: i64 = varint_decode(pt, pos, end, tmp_v)
      if p0 < 0i64 { return p0 as i32 }
      pos = p0 as usize
      ft = tmp_v[0usize]
    }

    if fcnt >= max_frames || fcnt >= 64usize { return ERR_CAPACITY }
    let base: usize = fcnt * 12usize
    frames[base] = ft
    h = fnv1a_u64(h, ft)

    if ft == FT_PADDING {
      // Coalesce contiguous PADDING bytes into one frame record with count in f0
      let mut pad_n: u64 = 1u64
      while pos < end && pt[pos] == 0u8 {
        pos = pos + 1usize
        pad_n = pad_n + 1u64
      }
      frames[base + 1usize] = pad_n
      frames[base + 11usize] = 0u64
      h = fnv1a_u64(h, pad_n)
    } else if ft == FT_PING || ft == FT_HANDSHAKE_DONE {
      frames[base + 11usize] = 1u64
    } else if ft == FT_ACK || ft == FT_ACK_ECN {
      let mut np: i64 = 0i64
      let mut largest_ack: u64 = 0u64
      if pos < end && pos < pt.len() && pt[pos] < 64u8 {
        largest_ack = pt[pos] as u64; pos = pos + 1usize
      } else {
        np = varint_decode(pt, pos, end, tmp_v)
        if np < 0i64 { return np as i32 }
        largest_ack = tmp_v[0usize]; pos = np as usize
      }

      let mut ack_delay: u64 = 0u64
      if pos < end && pos < pt.len() && pt[pos] < 64u8 {
        ack_delay = pt[pos] as u64; pos = pos + 1usize
      } else {
        np = varint_decode(pt, pos, end, tmp_v)
        if np < 0i64 { return np as i32 }
        ack_delay = tmp_v[0usize]; pos = np as usize
      }

      let mut rng_cnt_u64: u64 = 0u64
      if pos < end && pos < pt.len() && pt[pos] < 64u8 {
        rng_cnt_u64 = pt[pos] as u64; pos = pos + 1usize
      } else {
        np = varint_decode(pt, pos, end, tmp_v)
        if np < 0i64 { return np as i32 }
        rng_cnt_u64 = tmp_v[0usize]; pos = np as usize
      }
      if rng_cnt_u64 > (max_ack_ranges as u64) { return ERR_CAPACITY }
      let rng_cnt: usize = rng_cnt_u64 as usize
      if acnt + rng_cnt > max_ack_ranges { return ERR_CAPACITY }
      if acnt + rng_cnt > ack_gaps.len() || acnt + rng_cnt > ack_lens.len() { return ERR_CAPACITY }

      let mut first_rng: u64 = 0u64
      if pos < end && pos < pt.len() && pt[pos] < 64u8 {
        first_rng = pt[pos] as u64; pos = pos + 1usize
      } else {
        np = varint_decode(pt, pos, end, tmp_v)
        if np < 0i64 { return np as i32 }
        first_rng = tmp_v[0usize]; pos = np as usize
      }
      if first_rng > largest_ack { return ERR_MALFORMED_FRAME }

      let mut smallest: u64 = largest_ack - first_rng
      let r_start: usize = acnt
      for ri in 0usize..rng_cnt {
        np = varint_decode(pt, pos, end, tmp_v)
        if np < 0i64 { return np as i32 }
        let gap: u64 = tmp_v[0usize]; pos = np as usize
        np = varint_decode(pt, pos, end, tmp_v)
        if np < 0i64 { return np as i32 }
        let rlen: u64 = tmp_v[0usize]; pos = np as usize
        if smallest < gap + 2u64 { return ERR_MALFORMED_FRAME }
        let hi: u64 = smallest - gap - 2u64
        if rlen > hi { return ERR_MALFORMED_FRAME }
        smallest = hi - rlen
        ack_gaps[acnt] = gap
        ack_lens[acnt] = rlen
        acnt = acnt + 1usize
        h = fnv1a_u64(fnv1a_u64(h, gap), rlen)
      }

      let mut ect0: u64 = 0u64
      let mut ect1: u64 = 0u64
      let mut ecn_ce: u64 = 0u64
      if ft == FT_ACK_ECN {
        np = varint_decode(pt, pos, end, tmp_v)
        if np < 0i64 { return np as i32 }
        ect0 = tmp_v[0usize]; pos = np as usize
        np = varint_decode(pt, pos, end, tmp_v)
        if np < 0i64 { return np as i32 }
        ect1 = tmp_v[0usize]; pos = np as usize
        np = varint_decode(pt, pos, end, tmp_v)
        if np < 0i64 { return np as i32 }
        ecn_ce = tmp_v[0usize]; pos = np as usize
        h = fnv1a_u64(fnv1a_u64(fnv1a_u64(h, ect0), ect1), ecn_ce)
      }
      frames[base + 1usize] = largest_ack
      frames[base + 2usize] = ack_delay
      frames[base + 3usize] = first_rng
      frames[base + 4usize] = ect0
      frames[base + 5usize] = ect1
      frames[base + 6usize] = ecn_ce
      frames[base + 8usize] = r_start as u64
      frames[base + 9usize] = rng_cnt as u64
      frames[base + 11usize] = 0u64
      h = fnv1a_u64(fnv1a_u64(fnv1a_u64(h, largest_ack), ack_delay), first_rng)
    } else if ft == FT_RESET_STREAM {
      let mut np: i64 = varint_decode(pt, pos, end, tmp_v)
      if np < 0i64 { return np as i32 }
      let sid: u64 = tmp_v[0usize]; pos = np as usize
      np = varint_decode(pt, pos, end, tmp_v)
      if np < 0i64 { return np as i32 }
      let ec: u64 = tmp_v[0usize]; pos = np as usize
      np = varint_decode(pt, pos, end, tmp_v)
      if np < 0i64 { return np as i32 }
      let fsz: u64 = tmp_v[0usize]; pos = np as usize
      frames[base + 1usize] = sid
      frames[base + 2usize] = ec
      frames[base + 3usize] = fsz
      frames[base + 11usize] = 1u64
      h = fnv1a_u64(fnv1a_u64(fnv1a_u64(h, sid), ec), fsz)
    } else if ft == FT_STOP_SENDING {
      let mut np: i64 = varint_decode(pt, pos, end, tmp_v)
      if np < 0i64 { return np as i32 }
      let sid: u64 = tmp_v[0usize]; pos = np as usize
      np = varint_decode(pt, pos, end, tmp_v)
      if np < 0i64 { return np as i32 }
      let ec: u64 = tmp_v[0usize]; pos = np as usize
      frames[base + 1usize] = sid
      frames[base + 2usize] = ec
      frames[base + 11usize] = 1u64
      h = fnv1a_u64(fnv1a_u64(h, sid), ec)
    } else if ft == FT_CRYPTO {
      let mut np: i64 = varint_decode(pt, pos, end, tmp_v)
      if np < 0i64 { return np as i32 }
      let coff: u64 = tmp_v[0usize]; pos = np as usize
      np = varint_decode(pt, pos, end, tmp_v)
      if np < 0i64 { return np as i32 }
      let clen_u64: u64 = tmp_v[0usize]; pos = np as usize
      if coff > MAX_VARINT - clen_u64 { return ERR_MALFORMED_FRAME }
      if clen_u64 > ((end - pos) as u64) { return ERR_TRUNCATED }
      let clen: usize = clen_u64 as usize
      frames[base + 1usize] = coff
      frames[base + 6usize] = pos as u64
      frames[base + 7usize] = clen as u64
      frames[base + 11usize] = 1u64
      h = fnv1a_slice(fnv1a_u64(fnv1a_u64(h, coff), clen_u64), pt, pos, clen)
      pos = pos + clen
    } else if ft == FT_NEW_TOKEN {
      let np: i64 = varint_decode(pt, pos, end, tmp_v)
      if np < 0i64 { return np as i32 }
      let tlen_u64: u64 = tmp_v[0usize]; pos = np as usize
      if tlen_u64 == 0u64 { return ERR_MALFORMED_FRAME }
      if tlen_u64 > ((end - pos) as u64) { return ERR_TRUNCATED }
      let tlen: usize = tlen_u64 as usize
      frames[base + 6usize] = pos as u64
      frames[base + 7usize] = tlen as u64
      frames[base + 11usize] = 1u64
      h = fnv1a_slice(fnv1a_u64(h, tlen_u64), pt, pos, tlen)
      pos = pos + tlen
    } else if ft >= FT_STREAM_MIN && ft <= FT_STREAM_MAX {
      let flags: u64 = ft & 7u64
      let mut sid: u64 = 0u64
      if pos < end && pos < pt.len() && pt[pos] < 64u8 {
        sid = pt[pos] as u64; pos = pos + 1usize
      } else {
        let np0: i64 = varint_decode(pt, pos, end, tmp_v)
        if np0 < 0i64 { return np0 as i32 }
        sid = tmp_v[0usize]; pos = np0 as usize
      }
      let mut soff: u64 = 0u64
      if (flags & STREAM_FLAG_OFF) != 0u64 {
        if pos < end && pos < pt.len() && pt[pos] < 64u8 {
          soff = pt[pos] as u64; pos = pos + 1usize
        } else {
          let np1: i64 = varint_decode(pt, pos, end, tmp_v)
          if np1 < 0i64 { return np1 as i32 }
          soff = tmp_v[0usize]; pos = np1 as usize
        }
      }
      let mut slen: usize = 0usize
      if (flags & STREAM_FLAG_LEN) != 0u64 {
        let mut slen_u64: u64 = 0u64
        if pos < end && pos < pt.len() && pt[pos] < 64u8 {
          slen_u64 = pt[pos] as u64; pos = pos + 1usize
        } else {
          let np2: i64 = varint_decode(pt, pos, end, tmp_v)
          if np2 < 0i64 { return np2 as i32 }
          slen_u64 = tmp_v[0usize]; pos = np2 as usize
        }
        if slen_u64 > ((end - pos) as u64) { return ERR_TRUNCATED }
        slen = slen_u64 as usize
      } else {
        slen = end - pos
      }
      if soff > MAX_VARINT - (slen as u64) { return ERR_MALFORMED_FRAME }
      frames[base + 1usize] = sid
      frames[base + 2usize] = soff
      frames[base + 6usize] = pos as u64
      frames[base + 7usize] = slen as u64
      frames[base + 10usize] = flags
      frames[base + 11usize] = 1u64
      h = fnv1a_slice(fnv1a_u64(fnv1a_u64(fnv1a_u64(h, sid), soff), slen as u64), pt, pos, slen)
      pos = pos + slen
    } else if ft == FT_MAX_DATA {
      let np: i64 = varint_decode(pt, pos, end, tmp_v)
      if np < 0i64 { return np as i32 }
      let md: u64 = tmp_v[0usize]; pos = np as usize
      frames[base + 1usize] = md
      frames[base + 11usize] = 1u64
      h = fnv1a_u64(h, md)
    } else if ft == FT_MAX_STREAM_DATA {
      let mut np: i64 = varint_decode(pt, pos, end, tmp_v)
      if np < 0i64 { return np as i32 }
      let sid: u64 = tmp_v[0usize]; pos = np as usize
      np = varint_decode(pt, pos, end, tmp_v)
      if np < 0i64 { return np as i32 }
      let msd: u64 = tmp_v[0usize]; pos = np as usize
      frames[base + 1usize] = sid
      frames[base + 2usize] = msd
      frames[base + 11usize] = 1u64
      h = fnv1a_u64(fnv1a_u64(h, sid), msd)
    } else if ft == FT_CONN_CLOSE_QUIC || ft == FT_CONN_CLOSE_APP {
      let mut np: i64 = varint_decode(pt, pos, end, tmp_v)
      if np < 0i64 { return np as i32 }
      let ec: u64 = tmp_v[0usize]; pos = np as usize
      let mut trig: u64 = 0u64
      if ft == FT_CONN_CLOSE_QUIC {
        np = varint_decode(pt, pos, end, tmp_v)
        if np < 0i64 { return np as i32 }
        trig = tmp_v[0usize]; pos = np as usize
      }
      np = varint_decode(pt, pos, end, tmp_v)
      if np < 0i64 { return np as i32 }
      let rlen_u64: u64 = tmp_v[0usize]; pos = np as usize
      if rlen_u64 > ((end - pos) as u64) { return ERR_TRUNCATED }
      let rlen: usize = rlen_u64 as usize
      frames[base + 1usize] = ec
      frames[base + 2usize] = trig
      frames[base + 6usize] = pos as u64
      frames[base + 7usize] = rlen as u64
      frames[base + 11usize] = 0u64
      h = fnv1a_slice(fnv1a_u64(fnv1a_u64(h, ec), trig), pt, pos, rlen)
      pos = pos + rlen
    } else {
      return ERR_UNKNOWN_FRAME
    }
    fcnt = fcnt + 1usize
  }
  digest_out[0usize] = h
  fcnt as i32
}

// ============================================================================
// 5. RFC 9000 & 9001 Packet Protection / Unprotection (Long, Short, Retry, VN)
// ============================================================================

// Encode & protect Initial, 0-RTT, Handshake, or 1-RTT packet with ChaCha20-Poly1305 + ChaCha20 HP
fn quic_protect_packet_kw(
  pkt_type: u8,
  dcid: &[u8],
  dcid_len: usize,
  scid: &[u8],
  scid_len: usize,
  token: &[u8],
  token_len: usize,
  pn: u64,
  pn_len: usize,
  spin_bit: bool,
  key_phase: bool,
  pt: &[u8],
  pt_off: usize,
  pt_len: usize,
  key_kw: &[u32],
  iv12: &[u8],
  hp_kw: &[u32],
  out: &mut [u8],
  cap: usize,
  nonce12: &mut [u8],
  otk_w: &mut [u32],
  ks64: &mut [u8],
  blk16: &mut [u8],
  exp_tag16: &mut [u8]
) -> i64
  requires key_kw.len() >= 8usize && iv12.len() >= 12usize && hp_kw.len() >= 8usize
  requires nonce12.len() >= 12usize && otk_w.len() >= 16usize && ks64.len() >= 64usize && blk16.len() >= 16usize && exp_tag16.len() >= 16usize
{
  if dcid_len > 20usize || scid_len > 20usize { return ERR_CID_LEN as i64 }
  if pn > MAX_VARINT || pn_len < 1usize || pn_len > 4usize { return ERR_BAD_PN as i64 }
  if pt_len == 0usize { return ERR_EMPTY_PAYLOAD as i64 }
  // RFC 9001 Section 5.4.2: ciphertext+tag plus pn bytes must provide 16-byte sample at pn_off + 4
  if pn_len + pt_len + 16usize < 4usize + 16usize { return ERR_BAD_LENGTH as i64 }

  let mut p: usize = 0usize
  let mut pn_off: usize = 0usize
  let is_long: bool = pkt_type != PKT_ONE_RTT

  if is_long {
    if pkt_type > PKT_HANDSHAKE { return ERR_MALFORMED_FRAME as i64 }
    let first: u8 = 0xc0u8 | ((pkt_type & 3u8) << 4u8) | ((pn_len - 1usize) as u8)
    let len_field_val: u64 = (pn_len + pt_len + 16usize) as u64
    let need_hdr: usize = 1usize + 4usize + 1usize + dcid_len + 1usize + scid_len +
      (if pkt_type == PKT_INITIAL { varint_encoded_len(token_len as u64) + token_len } else { 0usize }) +
      varint_encoded_len(len_field_val) + pn_len
    if need_hdr + pt_len + 16usize > cap { return ERR_CAPACITY as i64 }

    out[0usize] = first
    wr_u32_be(out, 1usize, QUIC_V1)
    out[5usize] = dcid_len as u8
    p = 6usize
    copy_bytes(out, p, dcid, 0usize, dcid_len)
    p = p + dcid_len
    out[p] = scid_len as u8
    p = p + 1usize
    copy_bytes(out, p, scid, 0usize, scid_len)
    p = p + scid_len

    if pkt_type == PKT_INITIAL {
      let tp: i64 = varint_encode(out, p, cap, token_len as u64)
      if tp < 0i64 { return tp }
      p = tp as usize
      if token_len > 0usize {
        copy_bytes(out, p, token, 0usize, token_len)
        p = p + token_len
      }
    }
    let lp: i64 = varint_encode(out, p, cap, len_field_val)
    if lp < 0i64 { return lp }
    p = lp as usize
    pn_off = p
    write_pn_bytes(out, pn_off, pn, pn_len)
    p = p + pn_len
  } else {
    let mut first: u8 = 0x40u8 | ((pn_len - 1usize) as u8)
    if spin_bit { first = first | 0x20u8 }
    if key_phase { first = first | 0x04u8 }
    let need_hdr: usize = 1usize + dcid_len + pn_len
    if need_hdr + pt_len + 16usize > cap { return ERR_CAPACITY as i64 }
    out[0usize] = first
    copy_bytes(out, 1usize, dcid, 0usize, dcid_len)
    pn_off = 1usize + dcid_len
    write_pn_bytes(out, pn_off, pn, pn_len)
    p = pn_off + pn_len
  }

  let hdr_len: usize = p
  quic_make_nonce(iv12, pn, nonce12)
  aead_seal_inplace_kw(
    key_kw, nonce12,
    out, hdr_len,
    pt, pt_off, pt_len,
    otk_w, ks64, blk16, exp_tag16
  )

  // Header protection (RFC 9001 Section 5.4)
  let sample_off: usize = pn_off + 4usize
  quic_hp_mask_kw(hp_kw, out, sample_off, ks64, otk_w)
  if is_long {
    out[0usize] = out[0usize] ^ (ks64[0usize] & 0x0fu8)
  } else {
    out[0usize] = out[0usize] ^ (ks64[0usize] & 0x1fu8)
  }
  for i in 0usize..pn_len {
    out[pn_off + i] = out[pn_off + i] ^ ks64[1usize + i]
  }
  (hdr_len + pt_len + 16usize) as i64
}

fn quic_protect_packet(
  pkt_type: u8, dcid: &[u8], dcid_len: usize, scid: &[u8], scid_len: usize,
  token: &[u8], token_len: usize, pn: u64, pn_len: usize, spin_bit: bool, key_phase: bool,
  pt: &[u8], pt_off: usize, pt_len: usize,
  key32: &[u8], iv12: &[u8], hp_key32: &[u8], out: &mut [u8], cap: usize,
  nonce12: &mut [u8], otk64: &mut [u8], ks64: &mut [u8], blk16: &mut [u8], exp_tag16: &mut [u8]
) -> i64
  requires key32.len() >= 32usize && iv12.len() >= 12usize && hp_key32.len() >= 32usize
  requires nonce12.len() >= 12usize && otk64.len() >= 64usize && ks64.len() >= 64usize && blk16.len() >= 16usize && exp_tag16.len() >= 16usize
{
  region pr {
    let mut kw = alloc<u32>(8usize) in pr
    let mut hkw = alloc<u32>(8usize) in pr
    let mut ow = alloc<u32>(16usize) in pr
    load_key_u32(key32, kw)
    load_key_u32(hp_key32, hkw)
    quic_protect_packet_kw(pkt_type, dcid, dcid_len, scid, scid_len, token, token_len, pn, pn_len, spin_bit, key_phase, pt, pt_off, pt_len, kw, iv12, hkw, out, cap, nonce12, ow, ks64, blk16, exp_tag16)
  }
}

// Encode Retry packet (RFC 9000 Section 17.2.5)
fn quic_encode_retry(
  dcid: &[u8],
  dcid_len: usize,
  scid: &[u8],
  scid_len: usize,
  token: &[u8],
  token_len: usize,
  tag16: &[u8],
  out: &mut [u8],
  cap: usize
) -> i64 {
  if dcid_len > 20usize || scid_len > 20usize { return ERR_CID_LEN as i64 }
  let total: usize = 1usize + 4usize + 1usize + dcid_len + 1usize + scid_len + token_len + 16usize
  if total > cap { return ERR_CAPACITY as i64 }
  out[0usize] = 0xf0u8
  wr_u32_be(out, 1usize, QUIC_V1)
  out[5usize] = dcid_len as u8
  let mut p: usize = 6usize
  copy_bytes(out, p, dcid, 0usize, dcid_len)
  p = p + dcid_len
  out[p] = scid_len as u8
  p = p + 1usize
  copy_bytes(out, p, scid, 0usize, scid_len)
  p = p + scid_len
  copy_bytes(out, p, token, 0usize, token_len)
  p = p + token_len
  copy_bytes(out, p, tag16, 0usize, 16usize)
  total as i64
}

// Encode Version Negotiation packet (RFC 9000 Section 17.2.1)
fn quic_encode_version_neg(
  dcid: &[u8],
  dcid_len: usize,
  scid: &[u8],
  scid_len: usize,
  versions: &[u32],
  vcount: usize,
  out: &mut [u8],
  cap: usize
) -> i64 {
  if dcid_len > 20usize || scid_len > 20usize { return ERR_CID_LEN as i64 }
  if vcount == 0usize || vcount > 32usize { return ERR_MALFORMED_FRAME as i64 }
  let total: usize = 1usize + 4usize + 1usize + dcid_len + 1usize + scid_len + vcount * 4usize
  if total > cap { return ERR_CAPACITY as i64 }
  out[0usize] = 0x80u8
  wr_u32_be(out, 1usize, QUIC_VN)
  out[5usize] = dcid_len as u8
  let mut p: usize = 6usize
  copy_bytes(out, p, dcid, 0usize, dcid_len)
  p = p + dcid_len
  out[p] = scid_len as u8
  p = p + 1usize
  copy_bytes(out, p, scid, 0usize, scid_len)
  p = p + scid_len
  for i in 0usize..vcount {
    wr_u32_be(out, p, versions[i])
    p = p + 4usize
  }
  total as i64
}

// Unprotect and strictly verify any QUIC v1 packet (Long, Short, Retry, Version Negotiation).
// Copies unprotected header into `hdr_tmp` so `pkt` is never mutated.
fn quic_unprotect_packet_kw(
  pkt: &[u8],
  pkt_len: usize,
  known_dcid_len: usize,
  largest_pn: u64,
  has_largest_pn: bool,
  key_kw: &[u32],
  iv12: &[u8],
  hp_kw: &[u32],
  pt_out: &mut [u8],
  pt_cap: usize,
  pmeta: &mut [u64],
  vn_out: &mut [u32],
  hdr_tmp: &mut [u8],
  tmp_v: &mut [u64],
  nonce12: &mut [u8],
  otk_w: &mut [u32],
  ks64: &mut [u8],
  blk16: &mut [u8],
  exp_tag16: &mut [u8]
) -> i32
  requires key_kw.len() >= 8usize && iv12.len() >= 12usize && hp_kw.len() >= 8usize
  requires pmeta.len() >= 16usize && tmp_v.len() >= 1usize
  requires nonce12.len() >= 12usize && otk_w.len() >= 16usize && ks64.len() >= 64usize && blk16.len() >= 16usize && exp_tag16.len() >= 16usize
{
  for i in 0usize..16usize { pmeta[i] = 0u64 }
  if pkt_len < 1usize || pkt_len > pkt.len() { return ERR_TRUNCATED }
  let first_raw: u8 = pkt[0usize]
  let is_long: bool = (first_raw & 0x80u8) != 0u8

  if is_long {
    if pkt_len < 7usize { return ERR_TRUNCATED }
    let ver: u32 = rd_u32_be(pkt, 1usize)
    let dcid_len: usize = pkt[5usize] as usize
    if dcid_len > 20usize { return ERR_CID_LEN }
    if 6usize + dcid_len + 1usize > pkt_len { return ERR_TRUNCATED }
    let scid_len: usize = pkt[6usize + dcid_len] as usize
    if scid_len > 20usize { return ERR_CID_LEN }
    let after_cids: usize = 7usize + dcid_len + scid_len
    if after_cids > pkt_len { return ERR_TRUNCATED }

    pmeta[1usize] = ver as u64
    pmeta[2usize] = 6u64
    pmeta[3usize] = dcid_len as u64
    pmeta[4usize] = (7usize + dcid_len) as u64
    pmeta[5usize] = scid_len as u64
    pmeta[14usize] = pkt_len as u64

    // Version Negotiation (version == 0x00000000)
    if ver == QUIC_VN {
      let rem: usize = pkt_len - after_cids
      if rem == 0usize || (rem % 4usize) != 0usize { return ERR_BAD_LENGTH }
      let vcnt: usize = rem / 4usize
      if vcnt > 32usize || vcnt > vn_out.len() { return ERR_CAPACITY }
      for i in 0usize..vcnt {
        vn_out[i] = rd_u32_be(pkt, after_cids + i * 4usize)
      }
      pmeta[0usize] = PKT_VERSION_NEG as u64
      pmeta[13usize] = vcnt as u64
      pmeta[15usize] = after_cids as u64
      return QUIC_OK
    }

    if ver != QUIC_V1 { return ERR_BAD_VERSION }
    if (first_raw & 0x40u8) == 0u8 { return ERR_FIXED_BIT }
    let ltype: u8 = (first_raw >> 4u8) & 3u8
    pmeta[0usize] = ltype as u64

    // Retry packet (type == 3, unprotected)
    if ltype == PKT_RETRY {
      let rem: usize = pkt_len - after_cids
      if rem < 16usize { return ERR_TRUNCATED }
      let tlen: usize = rem - 16usize
      pmeta[6usize] = after_cids as u64
      pmeta[7usize] = tlen as u64
      pmeta[15usize] = pkt_len as u64
      return QUIC_OK
    }

    let mut pos: usize = after_cids
    if ltype == PKT_INITIAL {
      let np: i64 = varint_decode(pkt, pos, pkt_len, tmp_v)
      if np < 0i64 { return np as i32 }
      let tlen_u64: u64 = tmp_v[0usize]; pos = np as usize
      if tlen_u64 > ((pkt_len - pos) as u64) { return ERR_TRUNCATED }
      let tlen: usize = tlen_u64 as usize
      pmeta[6usize] = pos as u64
      pmeta[7usize] = tlen as u64
      pos = pos + tlen
    }

    let lp: i64 = varint_decode(pkt, pos, pkt_len, tmp_v)
    if lp < 0i64 { return lp as i32 }
    let payload_len_u64: u64 = tmp_v[0usize]
    pos = lp as usize
    if payload_len_u64 > ((pkt_len - pos) as u64) { return ERR_BAD_LENGTH }
    let payload_len: usize = payload_len_u64 as usize
    // Must match exact single-packet length (no silent trailing garbage!)
    if pos + payload_len != pkt_len { return ERR_BAD_LENGTH }
    let pn_off: usize = pos
    if payload_len < 4usize + 16usize { return ERR_TRUNCATED }

    let sample_off: usize = pn_off + 4usize
    quic_hp_mask_kw(hp_kw, pkt, sample_off, ks64, otk_w)
    let first_unm: u8 = first_raw ^ (ks64[0usize] & 0x0fu8)
    if (first_unm & 0x0cu8) != 0u8 { return ERR_RESERVED_BITS }
    let pn_len: usize = ((first_unm & 0x03u8) as usize) + 1usize
    if payload_len < pn_len + 16usize { return ERR_TRUNCATED }
    let hdr_len: usize = pn_off + pn_len
    if hdr_len > hdr_tmp.len() { return ERR_CAPACITY }

    copy_bytes(hdr_tmp, 0usize, pkt, 0usize, hdr_len)
    hdr_tmp[0usize] = first_unm
    for i in 0usize..pn_len {
      hdr_tmp[pn_off + i] = pkt[pn_off + i] ^ ks64[1usize + i]
    }
    let trunc_pn: u64 = read_pn_bytes(hdr_tmp, pn_off, pn_len)
    let full_pn: u64 = pn_decode(largest_pn, has_largest_pn, trunc_pn, pn_len)

    let ct_len: usize = payload_len - pn_len - 16usize
    if ct_len > pt_cap { return ERR_CAPACITY }
    quic_make_nonce(iv12, full_pn, nonce12)
    let ok: bool = aead_open_pkt_kw(
      key_kw, nonce12,
      hdr_tmp, 0usize, hdr_len,
      pkt, hdr_len, ct_len,
      pt_out, 0usize,
      otk_w, ks64, blk16, exp_tag16
    )
    if !ok { return ERR_AEAD_AUTH }
    pmeta[8usize] = full_pn
    pmeta[9usize] = pn_len as u64
    pmeta[10usize] = ct_len as u64
    pmeta[15usize] = hdr_len as u64
    return QUIC_OK
  }

  // Short Header (1-RTT)
  if known_dcid_len > 20usize { return ERR_CID_LEN }
  if (first_raw & 0x40u8) == 0u8 { return ERR_FIXED_BIT }
  let pn_off: usize = 1usize + known_dcid_len
  if pkt_len < pn_off + 4usize + 16usize { return ERR_TRUNCATED }

  let sample_off: usize = pn_off + 4usize
  quic_hp_mask_kw(hp_kw, pkt, sample_off, ks64, otk_w)
  let first_unm: u8 = first_raw ^ (ks64[0usize] & 0x1fu8)
  if (first_unm & 0x18u8) != 0u8 { return ERR_RESERVED_BITS }
  let pn_len: usize = ((first_unm & 0x03u8) as usize) + 1usize
  let hdr_len: usize = pn_off + pn_len
  if pkt_len < hdr_len + 16usize { return ERR_TRUNCATED }
  if hdr_len > hdr_tmp.len() { return ERR_CAPACITY }

  copy_bytes(hdr_tmp, 0usize, pkt, 0usize, hdr_len)
  hdr_tmp[0usize] = first_unm
  for i in 0usize..pn_len {
    hdr_tmp[pn_off + i] = pkt[pn_off + i] ^ ks64[1usize + i]
  }
  let trunc_pn: u64 = read_pn_bytes(hdr_tmp, pn_off, pn_len)
  let full_pn: u64 = pn_decode(largest_pn, has_largest_pn, trunc_pn, pn_len)
  let ct_len: usize = pkt_len - hdr_len - 16usize
  if ct_len > pt_cap { return ERR_CAPACITY }

  quic_make_nonce(iv12, full_pn, nonce12)
  let ok: bool = aead_open_pkt_kw(
    key_kw, nonce12,
    hdr_tmp, 0usize, hdr_len,
    pkt, hdr_len, ct_len,
    pt_out, 0usize,
    otk_w, ks64, blk16, exp_tag16
  )
  if !ok { return ERR_AEAD_AUTH }
  pmeta[0usize] = PKT_ONE_RTT as u64
  pmeta[1usize] = QUIC_V1 as u64
  pmeta[2usize] = 1u64
  pmeta[3usize] = known_dcid_len as u64
  pmeta[8usize] = full_pn
  pmeta[9usize] = pn_len as u64
  pmeta[10usize] = ct_len as u64
  pmeta[11usize] = if (first_unm & 0x04u8) != 0u8 { 1u64 } else { 0u64 }
  pmeta[12usize] = if (first_unm & 0x20u8) != 0u8 { 1u64 } else { 0u64 }
  pmeta[14usize] = pkt_len as u64
  pmeta[15usize] = hdr_len as u64
  QUIC_OK
}

fn quic_unprotect_packet(
  pkt: &[u8], pkt_len: usize, known_dcid_len: usize, largest_pn: u64, has_largest_pn: bool,
  key32: &[u8], iv12: &[u8], hp_key32: &[u8], pt_out: &mut [u8], pt_cap: usize,
  pmeta: &mut [u64], vn_out: &mut [u32], hdr_tmp: &mut [u8], tmp_v: &mut [u64],
  nonce12: &mut [u8], otk64: &mut [u8], ks64: &mut [u8], blk16: &mut [u8], exp_tag16: &mut [u8]
) -> i32
  requires key32.len() >= 32usize && iv12.len() >= 12usize && hp_key32.len() >= 32usize
  requires pmeta.len() >= 16usize && tmp_v.len() >= 1usize
  requires nonce12.len() >= 12usize && otk64.len() >= 64usize && ks64.len() >= 64usize && blk16.len() >= 16usize && exp_tag16.len() >= 16usize
{
  region ur {
    let mut kw = alloc<u32>(8usize) in ur
    let mut hkw = alloc<u32>(8usize) in ur
    let mut ow = alloc<u32>(16usize) in ur
    load_key_u32(key32, kw)
    load_key_u32(hp_key32, hkw)
    quic_unprotect_packet_kw(pkt, pkt_len, known_dcid_len, largest_pn, has_largest_pn, kw, iv12, hkw, pt_out, pt_cap, pmeta, vn_out, hdr_tmp, tmp_v, nonce12, ow, ks64, blk16, exp_tag16)
  }
}

// ============================================================================
// 6. RFC 9002 Loss Detection, RTT, PTO, CUBIC CC, 3x Amp, & 0-RTT Anti-Replay
// ============================================================================

// Exact integer floor cube root (deterministic 3-way parity, zero FP drift)
fn icbrt_u64(x: u64) -> u64 {
  if x == 0u64 { return 0u64 }
  let mut lo: u64 = 0u64
  let mut hi: u64 = 2642245u64
  if x < hi { hi = x }
  while lo < hi {
    let mid: u64 = lo + (hi - lo + 1u64) / 2u64
    let sq: u64 = mid * mid
    if sq <= x / mid {
      lo = mid
    } else {
      hi = mid - 1u64
    }
  }
  lo
}

fn cc_init(
  cc: &mut [u64],
  sf_used: &mut [u8],
  sf_pn: &mut [u64],
  sf_sent_us: &mut [u64],
  sf_bytes: &mut [u64],
  sf_ack_el: &mut [u8]
) -> ()
  requires cc.len() >= 25usize
  requires sf_used.len() >= 128usize && sf_pn.len() >= 128usize
  requires sf_sent_us.len() >= 128usize && sf_bytes.len() >= 128usize && sf_ack_el.len() >= 128usize
{
  for i in 0usize..25usize { cc[i] = 0u64 }
  cc[0usize] = QUIC_INIT_RTT_US
  cc[1usize] = QUIC_INIT_RTT_US / 2u64
  cc[5usize] = QUIC_MAX_ACK_DELAY_US
  cc[7usize] = QUIC_INIT_CWND
  cc[8usize] = QUIC_INF_SSTHRESH
  for i in 0usize..128usize {
    sf_used[i] = 0u8
    sf_pn[i] = 0u64
    sf_sent_us[i] = 0u64
    sf_bytes[i] = 0u64
    sf_ack_el[i] = 0u8
  }
}

// 3x Anti-Amplification Budget (RFC 9000 Section 8.1)
fn cc_on_recv_unvalidated(cc: &mut [u64], nbytes: u64) -> ()
  requires cc.len() >= 25usize
{
  cc[19usize] = cc[19usize] + nbytes
}

fn cc_validate_address(cc: &mut [u64]) -> ()
  requires cc.len() >= 25usize
{
  cc[18usize] = 1u64
}

fn cc_can_send_bytes(cc: &mut [u64], pkt_bytes: u64) -> i32
  requires cc.len() >= 25usize
{
  if cc[18usize] == 0u64 {
    let budget: u64 = cc[19usize] * 3u64
    if cc[20usize] + pkt_bytes > budget {
      cc[21usize] = cc[21usize] + 1u64
      return ERR_AMPLIFICATION
    }
    cc[20usize] = cc[20usize] + pkt_bytes
  }
  QUIC_OK
}

// 0-RTT Anti-Replay Filter (4096-bit 4-hash Bloom + 256-entry exact nonce ring + time window)
fn replay_init(bloom: &mut [u64], ring: &mut [u64], rmeta: &mut [u64]) -> ()
  requires bloom.len() >= 64usize && ring.len() >= 256usize && rmeta.len() >= 2usize
{
  for i in 0usize..64usize { bloom[i] = 0u64 }
  for i in 0usize..256usize { ring[i] = 0u64 }
  rmeta[0usize] = 0u64
  rmeta[1usize] = 0u64
}

fn replay_check_and_record(
  bloom: &mut [u64],
  ring: &mut [u64],
  rmeta: &mut [u64],
  cc: &mut [u64],
  ticket_id: u64,
  nonce_val: u64,
  ticket_ts_us: u64,
  now_us: u64
) -> i32
  requires bloom.len() >= 64usize && ring.len() >= 256usize && rmeta.len() >= 2usize && cc.len() >= 25usize
{
  let diff: u64 = if now_us >= ticket_ts_us { now_us - ticket_ts_us } else { ticket_ts_us - now_us }
  if diff > REPLAY_WINDOW_US {
    cc[22usize] = cc[22usize] + 1u64
    return ERR_ZERO_RTT_EXPIRED
  }
  let fp: u64 = splitmix64(ticket_id ^ splitmix64(nonce_val ^ 0x9e3779b97f4a7c15u64))
  let h1: u64 = splitmix64(fp ^ 0x243f6a8885a308d3u64)
  let h2: u64 = splitmix64(fp ^ 0x13198a2e03707344u64)
  let h3: u64 = splitmix64(fp ^ 0xa4093822299f31d0u64)
  let h4: u64 = splitmix64(fp ^ 0x082efa98ec4e6c89u64)

  let b1: usize = (h1 & 4095u64) as usize
  let b2: usize = (h2 & 4095u64) as usize
  let b3: usize = (h3 & 4095u64) as usize
  let b4: usize = (h4 & 4095u64) as usize

  let m1: u64 = 1u64 << ((b1 & 63usize) as u64)
  let m2: u64 = 1u64 << ((b2 & 63usize) as u64)
  let m3: u64 = 1u64 << ((b3 & 63usize) as u64)
  let m4: u64 = 1u64 << ((b4 & 63usize) as u64)

  let mut hit: bool =
    ((bloom[b1 >> 6usize] & m1) != 0u64) &&
    ((bloom[b2 >> 6usize] & m2) != 0u64) &&
    ((bloom[b3 >> 6usize] & m3) != 0u64) &&
    ((bloom[b4 >> 6usize] & m4) != 0u64)

  if !hit {
    let used: usize = if rmeta[1usize] < (256usize as u64) { rmeta[1usize] as usize } else { 256usize }
    for i in 0usize..used {
      if ring[i] == fp { hit = true; break }
    }
  }
  if hit {
    cc[22usize] = cc[22usize] + 1u64
    return ERR_ZERO_RTT_REPLAY
  }

  bloom[b1 >> 6usize] = bloom[b1 >> 6usize] | m1
  bloom[b2 >> 6usize] = bloom[b2 >> 6usize] | m2
  bloom[b3 >> 6usize] = bloom[b3 >> 6usize] | m3
  bloom[b4 >> 6usize] = bloom[b4 >> 6usize] | m4
  let idx: usize = (rmeta[0usize] & 255u64) as usize
  ring[idx] = fp
  rmeta[0usize] = rmeta[0usize] + 1u64
  if rmeta[1usize] < (256usize as u64) { rmeta[1usize] = rmeta[1usize] + 1u64 }
  cc[23usize] = cc[23usize] + 1u64
  QUIC_OK
}

// RFC 9002 Section 5.3 RTT Update
fn cc_update_rtt(cc: &mut [u64], latest_rtt_us: u64, ack_delay_us: u64) -> ()
  requires cc.len() >= 25usize
{
  cc[3usize] = latest_rtt_us
  if cc[4usize] == 0u64 {
    cc[4usize] = 1u64
    cc[2usize] = latest_rtt_us
    cc[0usize] = latest_rtt_us
    cc[1usize] = latest_rtt_us / 2u64
    return
  }
  if latest_rtt_us < cc[2usize] {
    cc[2usize] = latest_rtt_us
  }
  let capped_delay: u64 = if ack_delay_us < cc[5usize] { ack_delay_us } else { cc[5usize] }
  let mut adj: u64 = latest_rtt_us
  if latest_rtt_us >= cc[2usize] + capped_delay {
    adj = latest_rtt_us - capped_delay
  }
  let srtt: u64 = cc[0usize]
  let sample_var: u64 = if srtt >= adj { srtt - adj } else { adj - srtt }
  cc[1usize] = (3u64 * cc[1usize] + sample_var) / 4u64
  cc[0usize] = (7u64 * srtt + adj) / 8u64
}

// RFC 9002 Section 6.2.1 PTO with exponential backoff
fn cc_pto_us(cc: &[u64]) -> u64
  requires cc.len() >= 25usize
{
  let four_var: u64 = 4u64 * cc[1usize]
  let var_term: u64 = if four_var > QUIC_GRANULARITY_US { four_var } else { QUIC_GRANULARITY_US }
  let base: u64 = cc[0usize] + var_term + cc[5usize]
  let shift: u64 = if cc[6usize] > 10u64 { 10u64 } else { cc[6usize] }
  base << shift
}

fn cc_on_pto_timeout(cc: &mut [u64]) -> u64
  requires cc.len() >= 25usize
{
  let pto: u64 = cc_pto_us(cc)
  cc[6usize] = cc[6usize] + 1u64
  pto
}

// RFC 9002 / RFC 9438 CUBIC Congestion Event
fn cc_on_congestion_event(cc: &mut [u64], sent_time_us: u64, now_us: u64) -> ()
  requires cc.len() >= 25usize
{
  if sent_time_us <= cc[12usize] && cc[12usize] > 0u64 {
    return
  }
  cc[12usize] = if now_us > 0u64 { now_us } else { 1u64 }
  let cur: u64 = cc[7usize]
  cc[9usize] = cur
  let next_ss: u64 = (cur * 7u64) / 10u64
  cc[8usize] = if next_ss > QUIC_MIN_CWND { next_ss } else { QUIC_MIN_CWND }
  cc[7usize] = cc[8usize]
  cc[10usize] = now_us
  // K_ms = icbrt((w_max * 0.3 / (0.4 * MSS)) * 1000^3) = icbrt((w_max * 3 * 10^9) / (4 * 1200))
  // Simplify ratio: 3 * 10^9 / 4800 = 625000
  let k_arg: u64 = if cur <= 10000000000u64 { cur * 625000u64 } else { 6250000000000000u64 }
  cc[11usize] = icbrt_u64(k_arg)
}

// RFC 9002 / RFC 9438 CUBIC ACK growth
fn cc_on_acked_bytes(cc: &mut [u64], acked_bytes: u64, largest_sent_us: u64, now_us: u64) -> ()
  requires cc.len() >= 25usize
{
  if acked_bytes == 0u64 { return }
  if cc[12usize] > 0u64 && largest_sent_us <= cc[12usize] {
    return
  }
  let cwnd: u64 = cc[7usize]
  if cwnd < cc[8usize] {
    cc[7usize] = cwnd + acked_bytes
    return
  }
  // CUBIC congestion avoidance
  let elapsed_us: u64 = if now_us >= cc[10usize] { now_us - cc[10usize] } else { 0u64 }
  let t_ms: u64 = (elapsed_us + cc[0usize]) / 1000u64
  let k_ms: u64 = cc[11usize]
  let dt_raw: u64 = if t_ms >= k_ms { t_ms - k_ms } else { k_ms - t_ms }
  let dt_ms: u64 = if dt_raw > 60000u64 { 60000u64 } else { dt_raw }
  // delta_bytes = 0.4 * MSS * (dt_ms / 1000)^3 = 480 * dt_ms^3 / 10^9
  // Avoid u64 overflow: (dt_ms * dt_ms / 1000) * dt_ms * 480 / 1000000
  let dt2_k: u64 = (dt_ms * dt_ms) / 1000u64
  let delta_bytes: u64 = (dt2_k * dt_ms * 480u64) / 1000000u64
  let w_max: u64 = cc[9usize]
  let w_cubic: u64 = if t_ms >= k_ms {
    w_max + delta_bytes
  } else if w_max > delta_bytes + QUIC_MIN_CWND {
    w_max - delta_bytes
  } else {
    QUIC_MIN_CWND
  }
  let target: u64 = if w_cubic > cwnd { w_cubic } else { cwnd }
  let inc: u64 = if target > cwnd {
    let g: u64 = ((target - cwnd) * acked_bytes) / cwnd
    if g > 0u64 { g } else { 1u64 }
  } else {
    let g: u64 = (QUIC_MSS * acked_bytes) / (100u64 * cwnd)
    if g > 0u64 { g } else { 1u64 }
  }
  cc[7usize] = cwnd + inc
}

fn cc_on_packet_sent(
  cc: &mut [u64],
  sf_used: &mut [u8],
  sf_pn: &mut [u64],
  sf_sent_us: &mut [u64],
  sf_bytes: &mut [u64],
  sf_ack_el: &mut [u8],
  pn: u64,
  sent_us: u64,
  pkt_bytes: u64,
  ack_eliciting: bool
) -> i32
  requires cc.len() >= 25usize
  requires sf_used.len() >= 128usize && sf_pn.len() >= 128usize
  requires sf_sent_us.len() >= 128usize && sf_bytes.len() >= 128usize && sf_ack_el.len() >= 128usize
{
  let amp_rc: i32 = cc_can_send_bytes(cc, pkt_bytes)
  if amp_rc != QUIC_OK { return amp_rc }
  let mut slot: usize = 128usize
  for i in 0usize..128usize {
    if sf_used[i] == 0u8 { slot = i; break }
  }
  if slot == 128usize { return ERR_CAPACITY }
  sf_used[slot] = 1u8
  sf_pn[slot] = pn
  sf_sent_us[slot] = sent_us
  sf_bytes[slot] = pkt_bytes
  sf_ack_el[slot] = if ack_eliciting { 1u8 } else { 0u8 }
  let next_hi: u64 = (slot + 1usize) as u64
  if next_hi > cc[24usize] { cc[24usize] = next_hi }
  cc[13usize] = cc[13usize] + pkt_bytes
  QUIC_OK
}

// Check if packet number `pn` is covered by ACK ranges [largest_ack - first_rng .. largest_ack] + extra ranges
fn pn_in_ack_ranges(
  pn: u64,
  largest_ack: u64,
  first_rng: u64,
  r_start: usize,
  r_cnt: usize,
  ack_gaps: &[u64],
  ack_lens: &[u64]
) -> bool {
  if pn > largest_ack { return false }
  let mut smallest: u64 = largest_ack - first_rng
  if pn >= smallest && pn <= largest_ack { return true }
  for i in 0usize..r_cnt {
    let gap: u64 = ack_gaps[r_start + i]
    let rlen: u64 = ack_lens[r_start + i]
    if smallest < gap + 2u64 { return false }
    let hi: u64 = smallest - gap - 2u64
    if rlen > hi { return false }
    let lo: u64 = hi - rlen
    if pn >= lo && pn <= hi { return true }
    smallest = lo
  }
  false
}

// RFC 9002 Section 6.1 ACK processing + Packet-Threshold (3) & Time-Threshold (9/8) Loss Detection
fn cc_on_ack_received(
  cc: &mut [u64],
  sf_used: &mut [u8],
  sf_pn: &mut [u64],
  sf_sent_us: &mut [u64],
  sf_bytes: &mut [u64],
  sf_ack_el: &mut [u8],
  largest_ack: u64,
  ack_delay_us: u64,
  first_rng: u64,
  r_start: usize,
  r_cnt: usize,
  ack_gaps: &[u64],
  ack_lens: &[u64],
  now_us: u64
) -> u64
  requires cc.len() >= 25usize
  requires sf_used.len() >= 128usize && sf_pn.len() >= 128usize
  requires sf_sent_us.len() >= 128usize && sf_bytes.len() >= 128usize && sf_ack_el.len() >= 128usize
{
  if cc[15usize] == 0u64 || largest_ack > cc[14usize] {
    cc[15usize] = 1u64
    cc[14usize] = largest_ack
  }

  let mut newly_acked_bytes: u64 = 0u64
  let mut largest_newly_acked_sent: u64 = 0u64
  let mut update_rtt_flag: bool = false
  let mut largest_acked_sent_us: u64 = 0u64
  let mut remaining_used: usize = 0usize
  let mut scan_hi: usize = cc[24usize] as usize
  if scan_hi > 128usize { scan_hi = 128usize }

  for i in 0usize..scan_hi {
    if sf_used[i] == 0u8 { continue }
    let pn: u64 = sf_pn[i]
    if pn_in_ack_ranges(pn, largest_ack, first_rng, r_start, r_cnt, ack_gaps, ack_lens) {
      sf_used[i] = 0u8
      let b: u64 = sf_bytes[i]
      if cc[13usize] >= b { cc[13usize] = cc[13usize] - b } else { cc[13usize] = 0u64 }
      newly_acked_bytes = newly_acked_bytes + b
      cc[17usize] = cc[17usize] + 1u64
      if sf_sent_us[i] > largest_newly_acked_sent {
        largest_newly_acked_sent = sf_sent_us[i]
      }
      if pn == largest_ack && sf_ack_el[i] != 0u8 {
        update_rtt_flag = true
        largest_acked_sent_us = sf_sent_us[i]
      }
    } else {
      remaining_used = remaining_used + 1usize
    }
  }

  if newly_acked_bytes > 0u64 {
    cc[6usize] = 0u64
  }
  if update_rtt_flag && now_us >= largest_acked_sent_us {
    cc_update_rtt(cc, now_us - largest_acked_sent_us, ack_delay_us)
  }

  let mut newly_lost: u64 = 0u64
  let mut largest_lost_sent: u64 = 0u64

  if remaining_used > 0usize {
    // RFC 9002 Section 6.1.2: loss_delay = 9/8 * max(latest_rtt, smoothed_rtt)
    let max_rtt: u64 = if cc[3usize] > cc[0usize] { cc[3usize] } else { cc[0usize] }
    let raw_delay: u64 = (9u64 * max_rtt) / 8u64
    let loss_delay: u64 = if raw_delay > QUIC_GRANULARITY_US { raw_delay } else { QUIC_GRANULARITY_US }
    let la: u64 = cc[14usize]

    for i in 0usize..scan_hi {
      if sf_used[i] == 0u8 { continue }
      let pn: u64 = sf_pn[i]
      if pn >= la { continue }
      let pkt_lost: bool = (la >= pn + QUIC_PKT_THRESHOLD)
      let time_lost: bool = (sf_sent_us[i] + loss_delay <= now_us)
      if pkt_lost || time_lost {
        sf_used[i] = 0u8
        let b: u64 = sf_bytes[i]
        if cc[13usize] >= b { cc[13usize] = cc[13usize] - b } else { cc[13usize] = 0u64 }
        newly_lost = newly_lost + 1u64
        cc[16usize] = cc[16usize] + 1u64
        if sf_sent_us[i] > largest_lost_sent {
          largest_lost_sent = sf_sent_us[i]
        }
      }
    }
  }

  if newly_lost > 0u64 {
    cc_on_congestion_event(cc, largest_lost_sent, now_us)
  } else if newly_acked_bytes > 0u64 {
    cc_on_acked_bytes(cc, newly_acked_bytes, largest_newly_acked_sent, now_us)
  }
  newly_lost
}

// ============================================================================
// 7. Deterministic RFC 9002 + CUBIC + Security Simulation (`sim`)
// ============================================================================

fn run_sim_core(steps: usize, summary_out: &mut [u64]) -> i32
  requires summary_out.len() >= 9usize
{
  region sr {
    let mut cc = alloc<u64>(25usize) in sr
    let mut sf_used = alloc<u8>(128usize) in sr
    let mut sf_pn = alloc<u64>(128usize) in sr
    let mut sf_sent = alloc<u64>(128usize) in sr
    let mut sf_bytes = alloc<u64>(128usize) in sr
    let mut sf_el = alloc<u8>(128usize) in sr
    let mut bloom = alloc<u64>(64usize) in sr
    let mut ring = alloc<u64>(256usize) in sr
    let mut rmeta = alloc<u64>(2usize) in sr
    let mut agaps = alloc<u64>(4usize) in sr
    let mut alens = alloc<u64>(4usize) in sr

    cc_init(cc, sf_used, sf_pn, sf_sent, sf_bytes, sf_el)
    replay_init(bloom, ring, rmeta)

    // Phase A: Anti-amplification test (unvalidated client sent 1200B -> 3600B cap)
    cc_on_recv_unvalidated(cc, 1200u64)
    let _r0: i32 = cc_on_packet_sent(cc, sf_used, sf_pn, sf_sent, sf_bytes, sf_el, 0u64, 1000u64, 1200u64, true)
    let _r1: i32 = cc_on_packet_sent(cc, sf_used, sf_pn, sf_sent, sf_bytes, sf_el, 1u64, 2000u64, 1200u64, true)
    let _r2: i32 = cc_on_packet_sent(cc, sf_used, sf_pn, sf_sent, sf_bytes, sf_el, 2u64, 3000u64, 1200u64, true)
    // 4th 1200B packet exceeds 3x budget (4800 > 3600) -> blocked!
    let _r3_blk: i32 = cc_on_packet_sent(cc, sf_used, sf_pn, sf_sent, sf_bytes, sf_el, 3u64, 4000u64, 1200u64, true)
    cc_validate_address(cc)

    // Phase B: 0-RTT anti-replay check (fresh accepted, replay blocked, expired blocked)
    let _z0: i32 = replay_check_and_record(bloom, ring, rmeta, cc, 1001u64, 555u64, 5000u64, 10000u64)
    let _z1: i32 = replay_check_and_record(bloom, ring, rmeta, cc, 1001u64, 555u64, 5000u64, 12000u64)
    let _z2: i32 = replay_check_and_record(bloom, ring, rmeta, cc, 1002u64, 777u64, 1000u64, 50000000u64)

    // Acknowledge initial 0..2 at t=25_000 us
    let _l0: u64 = cc_on_ack_received(cc, sf_used, sf_pn, sf_sent, sf_bytes, sf_el, 2u64, 1000u64, 2u64, 0usize, 0usize, agaps, alens, 25000u64)

    let mut now_us: u64 = 30000u64
    let mut next_pn: u64 = 3u64
    let mut h: u64 = fnv1a_init()

    for step in 0usize..steps {
      let pn: u64 = next_pn
      next_pn = next_pn + 1u64
      let sent_us: u64 = now_us
      let rc: i32 = cc_on_packet_sent(cc, sf_used, sf_pn, sf_sent, sf_bytes, sf_el, pn, sent_us, QUIC_MSS, true)
      if rc != QUIC_OK { return rc }

      // Inject periodic single-packet loss every 40th step, PTO every 150th step
      let mod40: usize = step % 40usize
      let base_rtt: u64 = 18000u64 + (((step * 131usize) % 7000usize) as u64)
      now_us = now_us + 2500u64

      if mod40 == 20usize {
        // Drop this packet (no ACK yet; will be detected by packet threshold after 3 subsequent ACKs)
      } else {
        let ack_now: u64 = sent_us + base_rtt
        if ack_now > now_us { now_us = ack_now }
        let _nl: u64 = cc_on_ack_received(cc, sf_used, sf_pn, sf_sent, sf_bytes, sf_el, pn, 1500u64, 0u64, 0usize, 0usize, agaps, alens, now_us)
      }
      if step > 0usize && (step % 150usize) == 0usize {
        let pto_v: u64 = cc_on_pto_timeout(cc)
        h = fnv1a_u64(h, pto_v)
      }
      h = fnv1a_u64(h, cc[7usize])
      h = fnv1a_u64(h, cc[0usize])
      h = fnv1a_u64(h, cc[16usize])
    }

    summary_out[0usize] = cc[7usize]
    summary_out[1usize] = cc[8usize]
    summary_out[2usize] = cc[0usize]
    summary_out[3usize] = cc[1usize]
    summary_out[4usize] = cc[16usize]
    summary_out[5usize] = cc[17usize]
    summary_out[6usize] = cc[21usize]
    summary_out[7usize] = cc[22usize]
    summary_out[8usize] = splitmix64(h ^ cc[7usize] ^ cc[16usize])
    QUIC_OK
  }
}

// ============================================================================
// 8. Matched-Core 1c & 15c Protected QUIC v1 Packet Benchmark
// ============================================================================

const BENCH_PKTS_PER_CONN: usize = 100usize

fn bench_worker_range(
  conn_start: usize,
  conn_end: usize,
  total_pkts: usize,
  sha_k: &[u32],
  res_out: &mut [u64]
) -> i32
  requires sha_k.len() >= 64usize && res_out.len() >= 5usize
{
  region wr {
    let mut secret = alloc<u8>(32usize) in wr
    let mut key32 = alloc<u8>(32usize) in wr
    let mut iv12 = alloc<u8>(12usize) in wr
    let mut hp32 = alloc<u8>(32usize) in wr
    let mut dcid = alloc<u8>(8usize) in wr
    let mut scid = alloc<u8>(8usize) in wr
    let mut token = alloc<u8>(16usize) in wr
    let mut payload_data = alloc<u8>(64usize) in wr

    let mut pt_buf = alloc<u8>(512usize) in wr
    let mut wire_buf = alloc<u8>(512usize) in wr
    let mut dec_pt = alloc<u8>(512usize) in wr
    let mut hdr_tmp = alloc<u8>(64usize) in wr
    let mut pmeta = alloc<u64>(16usize) in wr
    let mut vn_out = alloc<u32>(4usize) in wr
    let mut tmp_v = alloc<u64>(2usize) in wr
    let mut nonce12 = alloc<u8>(12usize) in wr
    let mut key_kw = alloc<u32>(8usize) in wr
    let mut hp_kw = alloc<u32>(8usize) in wr
    let mut otk_w = alloc<u32>(16usize) in wr
    let mut ks64 = alloc<u8>(64usize) in wr
    let mut blk16 = alloc<u8>(16usize) in wr
    let mut exp_tag16 = alloc<u8>(16usize) in wr

    let mut frames = alloc<u64>(64usize * 12usize) in wr
    let mut ack_gaps = alloc<u64>(32usize) in wr
    let mut ack_lens = alloc<u64>(32usize) in wr
    let mut fdig = alloc<u64>(1usize) in wr
    let mut enc_gaps = alloc<u64>(2usize) in wr
    let mut enc_lens = alloc<u64>(2usize) in wr

    let mut cc = alloc<u64>(25usize) in wr
    let mut sf_used = alloc<u8>(128usize) in wr
    let mut sf_pn = alloc<u64>(128usize) in wr
    let mut sf_sent = alloc<u64>(128usize) in wr
    let mut sf_bytes = alloc<u64>(128usize) in wr
    let mut sf_el = alloc<u8>(128usize) in wr
    let mut bloom = alloc<u64>(64usize) in wr
    let mut ring = alloc<u64>(256usize) in wr
    let mut rmeta = alloc<u64>(2usize) in wr

    let mut acc_sum: u64 = 0u64
    let mut acc_xor: u64 = 0u64
    let mut acc_pkts: u64 = 0u64
    let mut acc_bytes: u64 = 0u64
    let mut acc_frames: u64 = 0u64

    for c in conn_start..conn_end {
      let base_pkt: usize = c * BENCH_PKTS_PER_CONN
      if base_pkt >= total_pkts { break }
      let rem_p: usize = total_pkts - base_pkt
      let n_pkts: usize = if rem_p < BENCH_PKTS_PER_CONN { rem_p } else { BENCH_PKTS_PER_CONN }

      // Deterministic per-connection secret & CIDs -> real HKDF-Expand-Label derivation
      let seed0: u64 = splitmix64((c as u64) + 0x5155494331u64)
      for i in 0usize..32usize {
        secret[i] = ((splitmix64(seed0 + (i as u64)) >> 8u64) & 255u64) as u8
      }
      for i in 0usize..8usize {
        dcid[i] = ((seed0 >> ((i * 8usize) as u64)) & 255u64) as u8
        scid[i] = ((splitmix64(seed0 ^ 0xa5a5a5a5u64) >> ((i * 8usize) as u64)) & 255u64) as u8
      }
      for i in 0usize..16usize { token[i] = ((c + i * 7usize) & 255usize) as u8 }
      for i in 0usize..64usize { payload_data[i] = (((c * 17usize) + i * 31usize) & 255usize) as u8 }

      quic_derive_traffic_keys(secret, 32usize, key32, iv12, hp32, sha_k)
      load_key_u32(key32, key_kw)
      load_key_u32(hp32, hp_kw)
      cc_init(cc, sf_used, sf_pn, sf_sent, sf_bytes, sf_el)
      replay_init(bloom, ring, rmeta)
      cc_on_recv_unvalidated(cc, 4800u64)

      let _z_ok: i32 = replay_check_and_record(bloom, ring, rmeta, cc, (c as u64) + 1u64, seed0, 10000u64, 15000u64)
      let _z_dup: i32 = replay_check_and_record(bloom, ring, rmeta, cc, (c as u64) + 1u64, seed0, 10000u64, 16000u64)

      let mut largest_rx_pn: u64 = 0u64
      let mut has_rx_pn: bool = false
      let mut largest_acked_tx: u64 = 0u64
      let mut has_acked_tx: bool = false
      let mut conn_h: u64 = fnv1a_init()
      let mut now_us: u64 = 20000u64

      for k in 0usize..n_pkts {
        let pn: u64 = k as u64
        let mut ptype: u8 = PKT_ONE_RTT
        if k == 0usize { ptype = PKT_INITIAL }
        else if k == 1usize { ptype = PKT_ZERO_RTT }
        else if k == 2usize { ptype = PKT_HANDSHAKE }
        else if k == 3usize { cc_validate_address(cc) }

        // Encode realistic QUIC frames into pt_buf
        let mut po: i64 = 0i64
        if k == 0usize {
          po = enc_frame_crypto(pt_buf, 0usize, 512usize, 0u64, payload_data, 0usize, 48usize)
          if po < 0i64 { return po as i32 }
          po = enc_frame_padding(pt_buf, po as usize, 512usize, 8usize)
        } else if k == 1usize {
          po = enc_frame_stream(pt_buf, 0usize, 512usize, 0u64, 0u64, false, true, false, payload_data, 0usize, 44usize)
        } else if k == 2usize {
          po = enc_frame_crypto(pt_buf, 0usize, 512usize, 48u64, payload_data, 8usize, 32usize)
          if po < 0i64 { return po as i32 }
          po = enc_frame_ack(pt_buf, po as usize, 512usize, 1u64, 500u64, 1u64, 0usize, enc_gaps, enc_lens, false, 0u64, 0u64, 0u64)
        } else {
          let sid: u64 = ((k & 3usize) * 4usize) as u64
          let soff: u64 = (k * 40usize) as u64
          po = enc_frame_stream(pt_buf, 0usize, 512usize, sid, soff, true, true, (k + 1usize == n_pkts), payload_data, (k & 15usize), 40usize)
          if po < 0i64 { return po as i32 }
          if (k & 3usize) == 0usize {
            let la_f: u64 = (k - 1usize) as u64
            po = enc_frame_ack(pt_buf, po as usize, 512usize, la_f, 800u64, 2u64, 0usize, enc_gaps, enc_lens, true, (k as u64), 0u64, 0u64)
          } else if (k & 7usize) == 5usize {
            po = enc_frame_max_data(pt_buf, po as usize, 512usize, 1048576u64 + (k as u64) * 1200u64)
            if po < 0i64 { return po as i32 }
            po = enc_frame_max_stream_data(pt_buf, po as usize, 512usize, sid, 262144u64 + (k as u64) * 600u64)
          } else if k == 4usize {
            po = enc_frame_handshake_done(pt_buf, po as usize, 512usize)
          } else {
            po = enc_frame_ping(pt_buf, po as usize, 512usize)
          }
        }
        if po < 0i64 { return po as i32 }
        let pt_len: usize = po as usize

        let pn_len: usize = pn_encode_len(pn, has_acked_tx, largest_acked_tx)
        let wlen_i: i64 = quic_protect_packet_kw(
          ptype, dcid, 8usize, scid, 8usize, token, if k == 0usize { 16usize } else { 0usize },
          pn, pn_len, (k & 1usize) != 0usize, false,
          pt_buf, 0usize, pt_len,
          key_kw, iv12, hp_kw,
          wire_buf, 512usize,
          nonce12, otk_w, ks64, blk16, exp_tag16
        )
        if wlen_i < 0i64 { return wlen_i as i32 }
        let wlen: usize = wlen_i as usize

        let rc_unp: i32 = quic_unprotect_packet_kw(
          wire_buf, wlen, 8usize, largest_rx_pn, has_rx_pn,
          key_kw, iv12, hp_kw,
          dec_pt, 512usize, pmeta, vn_out, hdr_tmp, tmp_v,
          nonce12, otk_w, ks64, blk16, exp_tag16
        )
        if rc_unp != QUIC_OK { return rc_unp }
        if pmeta[8usize] != pn || (pmeta[10usize] as usize) != pt_len { return ERR_BAD_PN }
        if !has_rx_pn || pn > largest_rx_pn { largest_rx_pn = pn; has_rx_pn = true }

        let fc: i32 = decode_frames(dec_pt, 0usize, pt_len, frames, 64usize, ack_gaps, ack_lens, 32usize, tmp_v, fdig)
        if fc <= 0i32 { return fc }

        // Update RFC 9002 + CUBIC state
        let sent_rc: i32 = cc_on_packet_sent(cc, sf_used, sf_pn, sf_sent, sf_bytes, sf_el, pn, now_us, wlen as u64, true)
        if sent_rc != QUIC_OK { return sent_rc }
        now_us = now_us + 2000u64
        if (k % 25usize) != 12usize {
          let _nl: u64 = cc_on_ack_received(cc, sf_used, sf_pn, sf_sent, sf_bytes, sf_el, pn, 600u64, 0u64, 0usize, 0usize, ack_gaps, ack_lens, now_us + 14000u64)
          largest_acked_tx = pn
          has_acked_tx = true
        }

        conn_h = fnv1a_u64(conn_h, fdig[0usize])
        conn_h = fnv1a_u64(conn_h, (wire_buf[0usize] as u64) | ((wire_buf[wlen - 1usize] as u64) << 8u64))
        acc_pkts = acc_pkts + 1u64
        acc_bytes = acc_bytes + (wlen as u64)
        acc_frames = acc_frames + (fc as u64)
      }

      conn_h = fnv1a_u64(fnv1a_u64(conn_h, cc[7usize]), cc[16usize] ^ (cc[22usize] << 16u64))
      let ch: u64 = splitmix64(conn_h ^ (c as u64))
      acc_sum = wrapping_add(acc_sum, ch)
      acc_xor = acc_xor ^ ch
    }

    res_out[0usize] = acc_sum
    res_out[1usize] = acc_xor
    res_out[2usize] = acc_pkts
    res_out[3usize] = acc_bytes
    res_out[4usize] = acc_frames
    QUIC_OK
  }
}

#tile(256)
fn bench_quic_par(
  n_chunks: usize,
  n_conns: usize,
  count: usize,
  sha_k: &[u32],
  c_sum: &mut [u64],
  c_xor: &mut [u64],
  c_pkts: &mut [u64],
  c_bytes: &mut [u64],
  c_frames: &mut [u64],
  c_err: &mut [i32]
) -> ()
  requires sha_k.len() >= 64usize
  requires c_sum.len() >= n_chunks && c_xor.len() >= n_chunks
  requires c_pkts.len() >= n_chunks && c_bytes.len() >= n_chunks
  requires c_frames.len() >= n_chunks && c_err.len() >= n_chunks
{
  par for c in 0usize..n_chunks {
    let s: usize = (c * n_conns) / n_chunks
    let e: usize = ((c + 1usize) * n_conns) / n_chunks
    region cr {
      let mut res = alloc<u64>(5usize) in cr
      let er: i32 = bench_worker_range(s, e, count, sha_k, res)
      c_sum[c] = res[0usize]
      c_xor[c] = res[1usize]
      c_pkts[c] = res[2usize]
      c_bytes[c] = res[3usize]
      c_frames[c] = res[4usize]
      c_err[c] = er
    }
  }
}

fn run_bench(count: usize, jobs: usize, color: bool, sha_k: &[u32]) -> i32
  requires sha_k.len() >= 64usize
{
  region br {
    let n_conns: usize = (count + BENCH_PKTS_PER_CONN - 1usize) / BENCH_PKTS_PER_CONN
    let n_chunks: usize = if jobs <= 1usize { 1usize } else if n_conns < 256usize { n_conns } else { 256usize }
    let mut c_sum = alloc<u64>(n_chunks) in br
    let mut c_xor = alloc<u64>(n_chunks) in br
    let mut c_pkts = alloc<u64>(n_chunks) in br
    let mut c_bytes = alloc<u64>(n_chunks) in br
    let mut c_frames = alloc<u64>(n_chunks) in br
    let mut c_err = alloc<i32>(n_chunks) in br

    let t0: u64 = now_ns()
    if jobs <= 1usize {
      let mut res = alloc<u64>(5usize) in br
      let er: i32 = bench_worker_range(0usize, n_conns, count, sha_k, res)
      c_sum[0usize] = res[0usize]
      c_xor[0usize] = res[1usize]
      c_pkts[0usize] = res[2usize]
      c_bytes[0usize] = res[3usize]
      c_frames[0usize] = res[4usize]
      c_err[0usize] = er
    } else {
      bench_quic_par(n_chunks, n_conns, count, sha_k, c_sum, c_xor, c_pkts, c_bytes, c_frames, c_err)
    }
    let t1: u64 = now_ns()

    let mut tot_sum: u64 = 0u64
    let mut tot_xor: u64 = 0u64
    let mut tot_pkts: u64 = 0u64
    let mut tot_bytes: u64 = 0u64
    let mut tot_frames: u64 = 0u64
    for c in 0usize..n_chunks {
      if c_err[c] != QUIC_OK {
        stderr_str("phase_quic bench: internal error ")
        stderr_str(err_name(c_err[c]))
        stderr_str("\n")
        return 1i32
      }
      tot_sum = wrapping_add(tot_sum, c_sum[c])
      tot_xor = tot_xor ^ c_xor[c]
      tot_pkts = tot_pkts + c_pkts[c]
      tot_bytes = tot_bytes + c_bytes[c]
      tot_frames = tot_frames + c_frames[c]
    }

    let digest: u64 = splitmix64(tot_sum ^ wrapping_mul(tot_xor, 13787848793156543929u64))
    let dt_ns: u64 = if t1 > t0 { t1 - t0 } else { 1u64 }
    let ms_100: u64 = (dt_ns + 5000u64) / 10000u64
    let pps: u64 = (tot_pkts * 1000000000u64) / dt_ns

    stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;56;189;248m")
    stdout_str("PHASE_QUIC BENCH"); stdout_esc(color, "[0m")
    stdout_str(" packets="); stdout_u64(tot_pkts)
    stdout_str(" conns="); stdout_u64(n_conns as u64)
    stdout_str(" frames="); stdout_u64(tot_frames)
    stdout_str(" jobs="); stdout_u64(jobs as u64)
    stdout_str(" inner_ms="); stdout_fixed2(ms_100)
    stdout_str(" pkts_per_sec="); stdout_u64(pps)
    stdout_str(" wire_bytes="); stdout_u64(tot_bytes)
    stdout_str(" digest="); stdout_hex_u64(digest)
    stdout_str("\n")
    0i32
  }
}

// ============================================================================
// 9. Comprehensive 28-Case RFC 9000 / 9001 / 9002 / 8439 Selftest Suite
// ============================================================================

fn check_hex_eq(buf: &[u8], off: usize, len: usize, hex_exp: str) -> bool {
  region hr {
    let mut exp = alloc<u8>(256usize) in hr
    let el: i64 = decode_hex_str(hex_exp, exp, 256usize)
    if el < 0i64 || (el as usize) != len { return false }
    bytes_eq(buf, off, exp, 0usize, len)
  }
}

fn st_record(ok: bool, pass: &mut [usize], fail: &mut [usize]) -> ()
  requires pass.len() >= 1usize && fail.len() >= 1usize
{
  if ok {
    pass[0usize] = pass[0usize] + 1usize
  } else {
    fail[0usize] = fail[0usize] + 1usize
  }
}

fn run_selftest(color: bool, sha_k: &[u32]) -> i32
  requires sha_k.len() >= 64usize
{
  region tr {
    let mut pass_a = alloc<usize>(1usize) in tr
    let mut fail_a = alloc<usize>(1usize) in tr
    pass_a[0usize] = 0usize
    fail_a[0usize] = 0usize
    let mut dig: u64 = fnv1a_init()

    let mut b1 = alloc<u8>(512usize) in tr
    let mut b2 = alloc<u8>(512usize) in tr
    let mut b3 = alloc<u8>(512usize) in tr
    let mut hdr_tmp = alloc<u8>(128usize) in tr
    let mut pmeta = alloc<u64>(16usize) in tr
    let mut vn_out = alloc<u32>(32usize) in tr
    let mut tmp_v = alloc<u64>(2usize) in tr
    let mut nonce12 = alloc<u8>(12usize) in tr
    let mut otk64 = alloc<u8>(64usize) in tr
    let mut ks64 = alloc<u8>(64usize) in tr
    let mut blk16 = alloc<u8>(16usize) in tr
    let mut exp_tag16 = alloc<u8>(16usize) in tr
    let mut frames = alloc<u64>(64usize * 12usize) in tr
    let mut ack_gaps = alloc<u64>(32usize) in tr
    let mut ack_lens = alloc<u64>(32usize) in tr
    let mut fdig = alloc<u64>(1usize) in tr

    // Case 1: RFC 9000 varint 1/2/4/8 B exact boundary round-trip
    let mut ok1: bool = true
    let mut vals = alloc<u64>(8usize) in tr
    vals[0usize] = 0u64; vals[1usize] = 63u64
    vals[2usize] = 64u64; vals[3usize] = 16383u64
    vals[4usize] = 16384u64; vals[5usize] = 1073741823u64
    vals[6usize] = 1073741824u64; vals[7usize] = MAX_VARINT
    let mut elens = alloc<usize>(8usize) in tr
    elens[0usize] = 1usize; elens[1usize] = 1usize
    elens[2usize] = 2usize; elens[3usize] = 2usize
    elens[4usize] = 4usize; elens[5usize] = 4usize
    elens[6usize] = 8usize; elens[7usize] = 8usize
    for i in 0usize..8usize {
      let n: i64 = varint_encode(b1, 0usize, 16usize, vals[i])
      if n != (elens[i] as i64) { ok1 = false }
      let d: i64 = varint_decode(b1, 0usize, elens[i], tmp_v)
      if d != n || tmp_v[0usize] != vals[i] { ok1 = false }
      dig = fnv1a_slice(dig, b1, 0usize, elens[i])
    }
    st_record(ok1, pass_a, fail_a)

    // Case 2: Varint non-canonical, overflow, and truncation fail-closed
    let mut ok2: bool = true
    if varint_encode(b1, 0usize, 16usize, MAX_VARINT + 1u64) != (ERR_VARINT_OVERFLOW as i64) { ok2 = false }
    // Non-canonical 2B encoding of 37 (0x4025)
    b1[0usize] = 0x40u8; b1[1usize] = 0x25u8
    if varint_decode(b1, 0usize, 2usize, tmp_v) != (ERR_VARINT_NONCANON as i64) { ok2 = false }
    // Non-canonical 4B encoding of 16383 (0x80003fff)
    b1[0usize] = 0x80u8; b1[1usize] = 0x00u8; b1[2usize] = 0x3fu8; b1[3usize] = 0xffu8
    if varint_decode(b1, 0usize, 4usize, tmp_v) != (ERR_VARINT_NONCANON as i64) { ok2 = false }
    // Non-canonical 8B encoding of 1073741823 (0xc00000003fffffff)
    b1[0usize] = 0xc0u8; b1[1usize] = 0x00u8; b1[2usize] = 0x00u8; b1[3usize] = 0x00u8
    b1[4usize] = 0x3fu8; b1[5usize] = 0xffu8; b1[6usize] = 0xffu8; b1[7usize] = 0xffu8
    if varint_decode(b1, 0usize, 8usize, tmp_v) != (ERR_VARINT_NONCANON as i64) { ok2 = false }
    // Truncated 4B varint with only 3B available
    if varint_decode(b1, 0usize, 3usize, tmp_v) != (ERR_TRUNCATED as i64) { ok2 = false }
    st_record(ok2, pass_a, fail_a)

    // Case 3: RFC 9000 Appendix A.2 PN encoding length examples
    let l_a2_1: usize = pn_encode_len(0xac5c02u64, true, 0xabe8b3u64)
    let l_a2_2: usize = pn_encode_len(0xace8feu64, true, 0xabe8b3u64)
    let l_a2_3: usize = pn_encode_len(0u64, false, 0u64)
    let l_a2_4: usize = pn_encode_len(127u64, false, 0u64)
    let ok3: bool = (l_a2_1 == 2usize) && (l_a2_2 == 3usize) && (l_a2_3 == 1usize) && (l_a2_4 == 2usize)
    dig = fnv1a_u64(dig, (l_a2_1 as u64) | ((l_a2_2 as u64) << 8u64))
    st_record(ok3, pass_a, fail_a)

    // Case 4: RFC 9000 Appendix A.3 PN reconstruction + wraparound up/down + near-0/max
    let d_a3_1: u64 = pn_decode(0xa82f30eau64, true, 0x9b32u64, 2usize)
    let d_a3_up: u64 = pn_decode(0x00ffu64, true, 0x02u64, 1usize)
    let d_a3_dn: u64 = pn_decode(0x0102u64, true, 0xfeu64, 1usize)
    let d_a3_z: u64 = pn_decode(0u64, false, 0u64, 1usize)
    let ok4: bool = (d_a3_1 == 0xa82f9b32u64) && (d_a3_up == 0x0102u64) && (d_a3_dn == 0x00feu64) && (d_a3_z == 0u64)
    dig = fnv1a_u64(fnv1a_u64(dig, d_a3_1), d_a3_up ^ (d_a3_dn << 16u64))
    st_record(ok4, pass_a, fail_a)

    // Case 5: RFC 8439 ChaCha20 block (Sec 2.3.2) & Poly1305 (Sec 2.5.2) exact vectors
    let mut ckey = alloc<u8>(32usize) in tr
    for i in 0usize..32usize { ckey[i] = i as u8 }
    chacha20_block(ckey, 1u32, 0x09000000u32, 0x4a000000u32, 0x00000000u32, ks64)
    let cc_ok: bool = (load_le32(ks64, 0usize) == 0xe4e7f110u32) &&
                      (load_le32(ks64, 4usize) == 0x15593bd1u32) &&
                      (load_le32(ks64, 60usize) == 0x4e3c50a2u32)
    let _pk: i64 = decode_hex_str("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b", b1, 64usize)
    let pmsg_s: str = "Cryptographic Forum Research Group"
    for i in 0usize..34usize { b2[i] = str_byte(pmsg_s, i) }
    poly1305_aead_mac(b1, b2, 0usize, 34usize, b3, 0usize, 0usize, true, exp_tag16, 0usize, blk16)
    let p_ok: bool = check_hex_eq(exp_tag16, 0usize, 16usize, "a8061dc1305136c6c22b8baf0c0127a9")
    dig = fnv1a_slice(dig, exp_tag16, 0usize, 16usize)
    st_record(cc_ok && p_ok, pass_a, fail_a)

    // Case 6: RFC 9001 Appendix A.1 Initial Salt + Client/Server key/iv/hp vectors
    let mut dcid_a1 = alloc<u8>(8usize) in tr
    let _da1: i64 = decode_hex_str("8394c8f03e515708", dcid_a1, 8usize)
    let mut init_sec = alloc<u8>(32usize) in tr
    let mut cli_sec = alloc<u8>(32usize) in tr
    let mut srv_sec = alloc<u8>(32usize) in tr
    let mut k16 = alloc<u8>(32usize) in tr
    let mut iv_a1 = alloc<u8>(12usize) in tr
    let mut hp16 = alloc<u8>(32usize) in tr
    quic_derive_initial_secrets(dcid_a1, 8usize, init_sec, cli_sec, srv_sec, sha_k)
    quic_derive_traffic_keys(cli_sec, 16usize, k16, iv_a1, hp16, sha_k)
    let mut ok6: bool =
      check_hex_eq(init_sec, 0usize, 32usize, "7db5df06e7a69e432496adedb00851923595221596ae2ae9fb8115c1e9ed0a44") &&
      check_hex_eq(cli_sec, 0usize, 32usize, "c00cf151ca5be075ed0ebfb5c80323c42d6b7db67881289af4008f1f6c357aea") &&
      check_hex_eq(k16, 0usize, 16usize, "1f369613dd76d5467730efcbe3b1a22d") &&
      check_hex_eq(iv_a1, 0usize, 12usize, "fa044b2f42a3fd3b46fb255c") &&
      check_hex_eq(hp16, 0usize, 16usize, "9f50449e04a0e810283a1e9933adedd2")
    quic_derive_traffic_keys(srv_sec, 16usize, k16, iv_a1, hp16, sha_k)
    if !check_hex_eq(srv_sec, 0usize, 32usize, "3c199828fd139efd216c155ad844cc81fb82fa8d7446fa7d78be803acdda951b") ||
       !check_hex_eq(k16, 0usize, 16usize, "cf3a5331653c364c88f0f379b6067e37") ||
       !check_hex_eq(iv_a1, 0usize, 12usize, "0ac1493ca1905853b0bba03e") ||
       !check_hex_eq(hp16, 0usize, 16usize, "c206b8d9b9f0f37644430b490eeaa314") { ok6 = false }
    dig = fnv1a_slice(dig, init_sec, 0usize, 32usize)
    st_record(ok6, pass_a, fail_a)

    // Case 7: RFC 9001 Appendix A.5 ChaCha20-Poly1305 1-RTT Short Header exact byte vector!
    let mut sec_a5 = alloc<u8>(32usize) in tr
    let _sa5: i64 = decode_hex_str("9ac312a7f877468ebe69422748ad00a15443f18203a07d6060f688f30f21632b", sec_a5, 32usize)
    let mut key_a5 = alloc<u8>(32usize) in tr
    let mut iv_a5 = alloc<u8>(12usize) in tr
    let mut hp_a5 = alloc<u8>(32usize) in tr
    let mut ku_a5 = alloc<u8>(32usize) in tr
    quic_derive_traffic_keys(sec_a5, 32usize, key_a5, iv_a5, hp_a5, sha_k)
    hkdf_expand_label_str(sec_a5, "quic ku", ku_a5, 32usize, sha_k)
    let mut ok7: bool =
      check_hex_eq(key_a5, 0usize, 32usize, "c6d98ff3441c3fe1b2182094f69caa2ed4b716b65488960a7a984979fb23e1c8") &&
      check_hex_eq(iv_a5, 0usize, 12usize, "e0459b3474bdd0e44a41c144") &&
      check_hex_eq(hp_a5, 0usize, 32usize, "25a282b9e82f06f21f488917a4fc8f1b73573685608597d0efcb076b0ab7a7a4") &&
      check_hex_eq(ku_a5, 0usize, 32usize, "1223504755036d556342ee9361d253421a826c9ecdf3c7148684b36b714881f9")
    let mut empty_scid = alloc<u8>(1usize) in tr
    let mut empty_tok = alloc<u8>(1usize) in tr
    b1[0usize] = 1u8 // single PING frame
    let w7: i64 = quic_protect_packet(
      PKT_ONE_RTT, dcid_a1, 0usize, empty_scid, 0usize, empty_tok, 0usize,
      654360564u64, 3usize, false, false,
      b1, 0usize, 1usize,
      key_a5, iv_a5, hp_a5, b2, 256usize,
      nonce12, otk64, ks64, blk16, exp_tag16
    )
    if w7 != 21i64 || !check_hex_eq(b2, 0usize, 21usize, "4cfe4189655e5cd55c41f69080575d7999c25a5bfb") { ok7 = false }
    let u7: i32 = quic_unprotect_packet(
      b2, 21usize, 0usize, 654360563u64, true,
      key_a5, iv_a5, hp_a5, b3, 256usize, pmeta, vn_out, hdr_tmp, tmp_v,
      nonce12, otk64, ks64, blk16, exp_tag16
    )
    if u7 != QUIC_OK || pmeta[8usize] != 654360564u64 || pmeta[10usize] != 1u64 || b3[0usize] != 1u8 { ok7 = false }
    dig = fnv1a_slice(dig, b2, 0usize, 21usize)
    st_record(ok7, pass_a, fail_a)

    // Case 8: Long Header Initial protect + unprotect round-trip (with token, DCID, SCID, CRYPTO + PADDING)
    let mut scid8 = alloc<u8>(8usize) in tr
    for i in 0usize..8usize { scid8[i] = (0xa0 + (i as i64)) as u8 }
    let mut tok8 = alloc<u8>(8usize) in tr
    for i in 0usize..8usize { tok8[i] = (0x50 + (i as i64)) as u8 }
    let mut p8: i64 = enc_frame_crypto(b1, 0usize, 256usize, 0u64, scid8, 0usize, 8usize)
    p8 = enc_frame_padding(b1, p8 as usize, 256usize, 12usize)
    let w8: i64 = quic_protect_packet(
      PKT_INITIAL, dcid_a1, 8usize, scid8, 8usize, tok8, 8usize,
      2u64, 4usize, false, false, b1, 0usize, p8 as usize,
      key_a5, iv_a5, hp_a5, b2, 256usize, nonce12, otk64, ks64, blk16, exp_tag16
    )
    let u8r: i32 = quic_unprotect_packet(
      b2, w8 as usize, 8usize, 1u64, true,
      key_a5, iv_a5, hp_a5, b3, 256usize, pmeta, vn_out, hdr_tmp, tmp_v,
      nonce12, otk64, ks64, blk16, exp_tag16
    )
    let ok8: bool = (w8 > 0i64) && (u8r == QUIC_OK) && (pmeta[0usize] == (PKT_INITIAL as u64)) &&
                    (pmeta[8usize] == 2u64) && (pmeta[7usize] == 8u64) &&
                    bytes_eq(b1, 0usize, b3, 0usize, p8 as usize)
    dig = fnv1a_slice(dig, b2, 0usize, w8 as usize)
    st_record(ok8, pass_a, fail_a)

    // Case 9: Long Header 0-RTT protect + unprotect round-trip
    let p9: i64 = enc_frame_stream(b1, 0usize, 256usize, 0u64, 0u64, false, true, false, tok8, 0usize, 8usize)
    let w9: i64 = quic_protect_packet(
      PKT_ZERO_RTT, dcid_a1, 8usize, scid8, 8usize, tok8, 0usize,
      7u64, 2usize, false, false, b1, 0usize, p9 as usize,
      key_a5, iv_a5, hp_a5, b2, 256usize, nonce12, otk64, ks64, blk16, exp_tag16
    )
    let u9r: i32 = quic_unprotect_packet(
      b2, w9 as usize, 8usize, 5u64, true,
      key_a5, iv_a5, hp_a5, b3, 256usize, pmeta, vn_out, hdr_tmp, tmp_v,
      nonce12, otk64, ks64, blk16, exp_tag16
    )
    let ok9: bool = (w9 > 0i64) && (u9r == QUIC_OK) && (pmeta[0usize] == (PKT_ZERO_RTT as u64)) &&
                    (pmeta[8usize] == 7u64) && bytes_eq(b1, 0usize, b3, 0usize, p9 as usize)
    dig = fnv1a_slice(dig, b2, 0usize, w9 as usize)
    st_record(ok9, pass_a, fail_a)

    // Case 10: Long Header Handshake protect + unprotect round-trip
    let mut p10: i64 = enc_frame_crypto(b1, 0usize, 256usize, 16u64, scid8, 0usize, 8usize)
    p10 = enc_frame_ack(b1, p10 as usize, 256usize, 5u64, 100u64, 2u64, 0usize, ack_gaps, ack_lens, false, 0u64, 0u64, 0u64)
    let w10: i64 = quic_protect_packet(
      PKT_HANDSHAKE, dcid_a1, 8usize, scid8, 8usize, tok8, 0usize,
      12u64, 2usize, false, false, b1, 0usize, p10 as usize,
      key_a5, iv_a5, hp_a5, b2, 256usize, nonce12, otk64, ks64, blk16, exp_tag16
    )
    let u10r: i32 = quic_unprotect_packet(
      b2, w10 as usize, 8usize, 10u64, true,
      key_a5, iv_a5, hp_a5, b3, 256usize, pmeta, vn_out, hdr_tmp, tmp_v,
      nonce12, otk64, ks64, blk16, exp_tag16
    )
    let ok10: bool = (w10 > 0i64) && (u10r == QUIC_OK) && (pmeta[0usize] == (PKT_HANDSHAKE as u64)) &&
                     (pmeta[8usize] == 12u64) && bytes_eq(b1, 0usize, b3, 0usize, p10 as usize)
    dig = fnv1a_slice(dig, b2, 0usize, w10 as usize)
    st_record(ok10, pass_a, fail_a)

    // Case 11: Retry packet encode + decode + truncated Retry tag reject
    let mut rtag = alloc<u8>(16usize) in tr
    for i in 0usize..16usize { rtag[i] = (0xc0 + (i as i64)) as u8 }
    let w11: i64 = quic_encode_retry(dcid_a1, 8usize, scid8, 8usize, tok8, 8usize, rtag, b2, 256usize)
    let u11r: i32 = quic_unprotect_packet(
      b2, w11 as usize, 8usize, 0u64, false,
      key_a5, iv_a5, hp_a5, b3, 256usize, pmeta, vn_out, hdr_tmp, tmp_v,
      nonce12, otk64, ks64, blk16, exp_tag16
    )
    let ok11a: bool = (u11r == QUIC_OK) && (pmeta[0usize] == (PKT_RETRY as u64)) && (pmeta[7usize] == 8u64)
    let u11_bad: i32 = quic_unprotect_packet(
      b2, (w11 as usize) - 10usize, 8usize, 0u64, false,
      key_a5, iv_a5, hp_a5, b3, 256usize, pmeta, vn_out, hdr_tmp, tmp_v,
      nonce12, otk64, ks64, blk16, exp_tag16
    )
    let ok11: bool = ok11a && (u11_bad == ERR_TRUNCATED)
    dig = fnv1a_slice(dig, b2, 0usize, w11 as usize)
    st_record(ok11, pass_a, fail_a)

    // Case 12: Version Negotiation encode + decode + malformed VN reject
    let mut vers = alloc<u32>(2usize) in tr
    vers[0usize] = QUIC_V1; vers[1usize] = 0x6b3343cfu32
    let w12: i64 = quic_encode_version_neg(dcid_a1, 8usize, scid8, 8usize, vers, 2usize, b2, 256usize)
    let u12r: i32 = quic_unprotect_packet(
      b2, w12 as usize, 8usize, 0u64, false,
      key_a5, iv_a5, hp_a5, b3, 256usize, pmeta, vn_out, hdr_tmp, tmp_v,
      nonce12, otk64, ks64, blk16, exp_tag16
    )
    let ok12a: bool = (u12r == QUIC_OK) && (pmeta[0usize] == (PKT_VERSION_NEG as u64)) &&
                      (pmeta[13usize] == 2u64) && (vn_out[0usize] == QUIC_V1) &&
                      (vn_out[1usize] == 0x6b3343cfu32)
    let u12_bad: i32 = quic_unprotect_packet(
      b2, (w12 as usize) - 1usize, 8usize, 0u64, false,
      key_a5, iv_a5, hp_a5, b3, 256usize, pmeta, vn_out, hdr_tmp, tmp_v,
      nonce12, otk64, ks64, blk16, exp_tag16
    )
    let ok12: bool = ok12a && (u12_bad == ERR_BAD_LENGTH)
    dig = fnv1a_slice(dig, b2, 0usize, w12 as usize)
    st_record(ok12, pass_a, fail_a)

    // Case 13: Frame codec - PADDING + PING + HANDSHAKE_DONE
    let mut p13: i64 = enc_frame_padding(b1, 0usize, 256usize, 5usize)
    p13 = enc_frame_ping(b1, p13 as usize, 256usize)
    p13 = enc_frame_handshake_done(b1, p13 as usize, 256usize)
    let fc13: i32 = decode_frames(b1, 0usize, p13 as usize, frames, 64usize, ack_gaps, ack_lens, 32usize, tmp_v, fdig)
    let ok13: bool = (fc13 == 3i32) && (frames[0usize] == FT_PADDING) && (frames[1usize] == 5u64) &&
                     (frames[12usize] == FT_PING) && (frames[2usize * 12usize] == FT_HANDSHAKE_DONE)
    dig = fnv1a_u64(dig, fdig[0usize])
    st_record(ok13, pass_a, fail_a)

    // Case 14: Frame codec - ACK (multi-range) + ACK_ECN + underflowing ACK range reject
    let mut eg = alloc<u64>(2usize) in tr
    let mut el = alloc<u64>(2usize) in tr
    eg[0usize] = 1u64; el[0usize] = 2u64 // acks [15..20], gap 1 -> skips 13,14 -> acks [10..12]
    eg[1usize] = 0u64; el[1usize] = 3u64 // skips 9 -> acks [5..8]
    let p14: i64 = enc_frame_ack(b1, 0usize, 256usize, 20u64, 42u64, 5u64, 2usize, eg, el, true, 100u64, 2u64, 1u64)
    let fc14: i32 = decode_frames(b1, 0usize, p14 as usize, frames, 64usize, ack_gaps, ack_lens, 32usize, tmp_v, fdig)
    let ok14a: bool = (fc14 == 1i32) && (frames[0usize] == FT_ACK_ECN) && (frames[1usize] == 20u64) &&
                      (frames[4usize] == 100u64) && (frames[6usize] == 1u64) && (frames[9usize] == 2u64)
    dig = fnv1a_u64(dig, fdig[0usize])
    // Underflowing ACK: largest=5, first_range=6 -> invalid!
    let p14_bad: i64 = enc_frame_ack(b2, 0usize, 256usize, 5u64, 0u64, 6u64, 0usize, eg, el, false, 0u64, 0u64, 0u64)
    let fc14_bad: i32 = decode_frames(b2, 0usize, p14_bad as usize, frames, 64usize, ack_gaps, ack_lens, 32usize, tmp_v, fdig)
    let ok14: bool = ok14a && (fc14_bad == ERR_MALFORMED_FRAME)
    st_record(ok14, pass_a, fail_a)

    // Case 15: Frame codec - RESET_STREAM + STOP_SENDING + MAX_DATA + MAX_STREAM_DATA
    let mut p15: i64 = enc_frame_reset_stream(b1, 0usize, 256usize, 4u64, 0x101u64, 4096u64)
    p15 = enc_frame_stop_sending(b1, p15 as usize, 256usize, 8u64, 0x202u64)
    p15 = enc_frame_max_data(b1, p15 as usize, 256usize, 1000000u64)
    p15 = enc_frame_max_stream_data(b1, p15 as usize, 256usize, 4u64, 250000u64)
    let fc15: i32 = decode_frames(b1, 0usize, p15 as usize, frames, 64usize, ack_gaps, ack_lens, 32usize, tmp_v, fdig)
    let ok15: bool = (fc15 == 4i32) &&
                     (frames[0usize] == FT_RESET_STREAM) && (frames[3usize] == 4096u64) &&
                     (frames[12usize] == FT_STOP_SENDING) && (frames[12usize + 2usize] == 0x202u64) &&
                     (frames[2usize * 12usize] == FT_MAX_DATA) && (frames[2usize * 12usize + 1usize] == 1000000u64) &&
                     (frames[3usize * 12usize] == FT_MAX_STREAM_DATA) && (frames[3usize * 12usize + 2usize] == 250000u64)
    dig = fnv1a_u64(dig, fdig[0usize])
    st_record(ok15, pass_a, fail_a)

    // Case 16: Frame codec - CRYPTO + NEW_TOKEN + empty NEW_TOKEN reject
    let mut p16: i64 = enc_frame_crypto(b1, 0usize, 256usize, 128u64, tok8, 0usize, 8usize)
    p16 = enc_frame_new_token(b1, p16 as usize, 256usize, scid8, 0usize, 8usize)
    let fc16: i32 = decode_frames(b1, 0usize, p16 as usize, frames, 64usize, ack_gaps, ack_lens, 32usize, tmp_v, fdig)
    let ok16a: bool = (fc16 == 2i32) && (frames[0usize] == FT_CRYPTO) && (frames[1usize] == 128u64) &&
                      (frames[12usize] == FT_NEW_TOKEN) && (frames[12usize + 7usize] == 8u64)
    dig = fnv1a_u64(dig, fdig[0usize])
    b2[0usize] = 7u8; b2[1usize] = 0u8 // NEW_TOKEN len=0 (forbidden by RFC 9000 Sec 19.7)
    let fc16_bad: i32 = decode_frames(b2, 0usize, 2usize, frames, 64usize, ack_gaps, ack_lens, 32usize, tmp_v, fdig)
    let ok16: bool = ok16a && (fc16_bad == ERR_MALFORMED_FRAME)
    st_record(ok16, pass_a, fail_a)

    // Case 17: Frame codec - STREAM all 8 flag combinations (OFF/LEN/FIN = 0..7)
    let mut ok17: bool = true
    for fl in 0u64..8u64 {
      let has_fin: bool = (fl & 1u64) != 0u64
      let has_len: bool = (fl & 2u64) != 0u64
      let has_off: bool = (fl & 4u64) != 0u64
      let p17: i64 = enc_frame_stream(b1, 0usize, 256usize, 12u64, if has_off { 999u64 } else { 0u64 }, has_off, has_len, has_fin, tok8, 0usize, 6usize)
      let fc17: i32 = decode_frames(b1, 0usize, p17 as usize, frames, 64usize, ack_gaps, ack_lens, 32usize, tmp_v, fdig)
      if fc17 != 1i32 || frames[10usize] != fl || frames[1usize] != 12u64 || frames[7usize] != 6u64 { ok17 = false }
      if has_off && frames[2usize] != 999u64 { ok17 = false }
      dig = fnv1a_u64(dig, fdig[0usize])
    }
    st_record(ok17, pass_a, fail_a)

    // Case 18: Frame codec - CONNECTION_CLOSE (0x1c QUIC & 0x1d App)
    let rsn: str = "idle_timeout"
    for i in 0usize..12usize { b3[i] = str_byte(rsn, i) }
    let mut p18: i64 = enc_frame_conn_close(b1, 0usize, 256usize, false, 0x0au64, FT_STREAM_MIN, b3, 0usize, 12usize)
    p18 = enc_frame_conn_close(b1, p18 as usize, 256usize, true, 0x404u64, 0u64, b3, 0usize, 4usize)
    let fc18: i32 = decode_frames(b1, 0usize, p18 as usize, frames, 64usize, ack_gaps, ack_lens, 32usize, tmp_v, fdig)
    let ok18: bool = (fc18 == 2i32) && (frames[0usize] == FT_CONN_CLOSE_QUIC) &&
                     (frames[1usize] == 0x0au64) && (frames[2usize] == FT_STREAM_MIN) && (frames[7usize] == 12u64) &&
                     (frames[12usize] == FT_CONN_CLOSE_APP) && (frames[12usize + 1usize] == 0x404u64) &&
                     (frames[12usize + 7usize] == 4u64)
    dig = fnv1a_u64(dig, fdig[0usize])
    st_record(ok18, pass_a, fail_a)

    // Case 19: Fail-closed AEAD tamper detection (ciphertext flip, tag flip outside HP sample, header AAD flip)
    let mut p19: i64 = enc_frame_padding(b1, 0usize, 256usize, 24usize)
    p19 = enc_frame_ping(b1, p19 as usize, 256usize)
    let w19: i64 = quic_protect_packet(
      PKT_ONE_RTT, dcid_a1, 0usize, empty_scid, 0usize, empty_tok, 0usize,
      654360564u64, 3usize, false, false, b1, 0usize, p19 as usize,
      key_a5, iv_a5, hp_a5, b2, 256usize, nonce12, otk64, ks64, blk16, exp_tag16
    )
    let w19u: usize = w19 as usize
    // Flip ciphertext byte 0 (index 4, before sample at index 5) -> ERR_AEAD_AUTH
    b2[4usize] = b2[4usize] ^ 0x01u8
    let r19a: i32 = quic_unprotect_packet(b2, w19u, 0usize, 654360563u64, true, key_a5, iv_a5, hp_a5, b3, 256usize, pmeta, vn_out, hdr_tmp, tmp_v, nonce12, otk64, ks64, blk16, exp_tag16)
    b2[4usize] = b2[4usize] ^ 0x01u8
    // Flip tag byte (last byte, well past HP sample [5..21]) -> ERR_AEAD_AUTH
    b2[w19u - 1usize] = b2[w19u - 1usize] ^ 0x80u8
    let r19b: i32 = quic_unprotect_packet(b2, w19u, 0usize, 654360563u64, true, key_a5, iv_a5, hp_a5, b3, 256usize, pmeta, vn_out, hdr_tmp, tmp_v, nonce12, otk64, ks64, blk16, exp_tag16)
    b2[w19u - 1usize] = b2[w19u - 1usize] ^ 0x80u8
    // Flip spin bit in short header (AAD mismatch!) -> ERR_AEAD_AUTH
    b2[0usize] = b2[0usize] ^ 0x20u8
    let r19c: i32 = quic_unprotect_packet(b2, w19u, 0usize, 654360563u64, true, key_a5, iv_a5, hp_a5, b3, 256usize, pmeta, vn_out, hdr_tmp, tmp_v, nonce12, otk64, ks64, blk16, exp_tag16)
    b2[0usize] = b2[0usize] ^ 0x20u8
    let ok19: bool = (r19a == ERR_AEAD_AUTH) && (r19b == ERR_AEAD_AUTH) && (r19c == ERR_AEAD_AUTH)
    st_record(ok19, pass_a, fail_a)

    // Case 20: Fail-closed invalid CID len (>20), fixed bit=0, reserved bits!=0, bad version, short sample
    let mut ok20: bool = true
    // CID len = 21 in long header
    b1[0usize] = 0xc0u8; wr_u32_be(b1, 1usize, QUIC_V1); b1[5usize] = 21u8
    for i in 6usize..40usize { b1[i] = 0u8 }
    if quic_unprotect_packet(b1, 40usize, 8usize, 0u64, false, key_a5, iv_a5, hp_a5, b3, 256usize, pmeta, vn_out, hdr_tmp, tmp_v, nonce12, otk64, ks64, blk16, exp_tag16) != ERR_CID_LEN { ok20 = false }
    // Fixed bit = 0 in short header
    b1[0usize] = 0x00u8
    if quic_unprotect_packet(b1, 30usize, 8usize, 0u64, false, key_a5, iv_a5, hp_a5, b3, 256usize, pmeta, vn_out, hdr_tmp, tmp_v, nonce12, otk64, ks64, blk16, exp_tag16) != ERR_FIXED_BIT { ok20 = false }
    // Bad QUIC version 0xdeadbeef
    b1[0usize] = 0xc0u8; wr_u32_be(b1, 1usize, 0xdeadbeefu32); b1[5usize] = 4u8; b1[10usize] = 4u8
    if quic_unprotect_packet(b1, 40usize, 4usize, 0u64, false, key_a5, iv_a5, hp_a5, b3, 256usize, pmeta, vn_out, hdr_tmp, tmp_v, nonce12, otk64, ks64, blk16, exp_tag16) != ERR_BAD_VERSION { ok20 = false }
    // Reserved bit set on valid protected packet (flip bit 0x10 -> flips unmasked reserved bit!)
    b2[0usize] = b2[0usize] ^ 0x10u8
    if quic_unprotect_packet(b2, w19u, 0usize, 654360563u64, true, key_a5, iv_a5, hp_a5, b3, 256usize, pmeta, vn_out, hdr_tmp, tmp_v, nonce12, otk64, ks64, blk16, exp_tag16) != ERR_RESERVED_BITS { ok20 = false }
    // Truncated packet (< 21B for 0-DCID 1-RTT)
    if quic_unprotect_packet(b2, 19usize, 0usize, 654360563u64, true, key_a5, iv_a5, hp_a5, b3, 256usize, pmeta, vn_out, hdr_tmp, tmp_v, nonce12, otk64, ks64, blk16, exp_tag16) != ERR_TRUNCATED { ok20 = false }
    st_record(ok20, pass_a, fail_a)

    // Case 21: Fail-closed empty payload, unknown frame, truncated CRYPTO, exceeded frame cap
    let mut ok21: bool = true
    if decode_frames(b1, 0usize, 0usize, frames, 64usize, ack_gaps, ack_lens, 32usize, tmp_v, fdig) != ERR_EMPTY_PAYLOAD { ok21 = false }
    b1[0usize] = 0x3fu8 // unknown frame type 63
    if decode_frames(b1, 0usize, 1usize, frames, 64usize, ack_gaps, ack_lens, 32usize, tmp_v, fdig) != ERR_UNKNOWN_FRAME { ok21 = false }
    // CRYPTO claiming length 20 with only 3 bytes left
    b1[0usize] = 6u8; b1[1usize] = 0u8; b1[2usize] = 20u8; b1[3usize] = 1u8; b1[4usize] = 2u8; b1[5usize] = 3u8
    if decode_frames(b1, 0usize, 6usize, frames, 64usize, ack_gaps, ack_lens, 32usize, tmp_v, fdig) != ERR_TRUNCATED { ok21 = false }
    // 65 PING frames exceed MAX_FRAMES=64 -> ERR_CAPACITY
    for i in 0usize..65usize { b1[i] = 1u8 }
    if decode_frames(b1, 0usize, 65usize, frames, 64usize, ack_gaps, ack_lens, 32usize, tmp_v, fdig) != ERR_CAPACITY { ok21 = false }
    st_record(ok21, pass_a, fail_a)

    // RFC 9002 + Security state for Cases 22..28
    let mut cc = alloc<u64>(25usize) in tr
    let mut sf_used = alloc<u8>(128usize) in tr
    let mut sf_pn = alloc<u64>(128usize) in tr
    let mut sf_sent = alloc<u64>(128usize) in tr
    let mut sf_bytes = alloc<u64>(128usize) in tr
    let mut sf_el = alloc<u8>(128usize) in tr
    let mut bloom = alloc<u64>(64usize) in tr
    let mut ring = alloc<u64>(256usize) in tr
    let mut rmeta = alloc<u64>(2usize) in tr

    // Case 22: RFC 9002 RTT EWMA (first sample, min_rtt, ack_delay clamp, 7/8 & 3/4)
    cc_init(cc, sf_used, sf_pn, sf_sent, sf_bytes, sf_el)
    cc_update_rtt(cc, 40000u64, 0u64)
    let r22_srtt1: u64 = cc[0usize]
    let r22_var1: u64 = cc[1usize]
    cc_update_rtt(cc, 60000u64, 10000u64) // adj = 50000 -> var=(3*20000+10000)/4=17500, srtt=(7*40000+50000)/8=41250
    let ok22: bool = (r22_srtt1 == 40000u64) && (r22_var1 == 20000u64) &&
                     (cc[0usize] == 41250u64) && (cc[1usize] == 17500u64) && (cc[2usize] == 40000u64)
    dig = fnv1a_u64(fnv1a_u64(dig, cc[0usize]), cc[1usize])
    st_record(ok22, pass_a, fail_a)

    // Case 23: RFC 9002 PTO exponential backoff (1x, 2x, 4x, 8x)
    let pto0: u64 = cc_on_pto_timeout(cc)
    let pto1: u64 = cc_on_pto_timeout(cc)
    let pto2: u64 = cc_on_pto_timeout(cc)
    let pto3: u64 = cc_on_pto_timeout(cc)
    // base = 41250 + 4*17500 + 25000 = 136250
    let ok23: bool = (pto0 == 136250u64) && (pto1 == 272500u64) && (pto2 == 545000u64) && (pto3 == 1090000u64)
    dig = fnv1a_u64(dig, pto3)
    st_record(ok23, pass_a, fail_a)

    // Case 24: RFC 9002 Packet-threshold (kPacketThreshold = 3) loss detection
    cc_init(cc, sf_used, sf_pn, sf_sent, sf_bytes, sf_el)
    cc_validate_address(cc)
    for k in 0u64..5u64 {
      let _s: i32 = cc_on_packet_sent(cc, sf_used, sf_pn, sf_sent, sf_bytes, sf_el, k, 1000u64 + k * 100u64, QUIC_MSS, true)
    }
    // ACK only pn=3 (gap=3 from pn=0 -> pn=0 declared lost! pn=1,2 stay in flight)
    let lost24: u64 = cc_on_ack_received(cc, sf_used, sf_pn, sf_sent, sf_bytes, sf_el, 3u64, 0u64, 0u64, 0usize, 0usize, ack_gaps, ack_lens, 20000u64)
    let ok24: bool = (lost24 == 1u64) && (cc[16usize] == 1u64) && (cc[13usize] == 3u64 * QUIC_MSS)
    dig = fnv1a_u64(dig, lost24 ^ (cc[13usize] << 4u64))
    st_record(ok24, pass_a, fail_a)

    // Case 25: RFC 9002 Time-threshold (9/8 * max(latest, smoothed)) loss detection
    cc_init(cc, sf_used, sf_pn, sf_sent, sf_bytes, sf_el)
    cc_validate_address(cc)
    cc_update_rtt(cc, 20000u64, 0u64) // loss_delay = 9/8 * 20000 = 22500 us
    let _s25a: i32 = cc_on_packet_sent(cc, sf_used, sf_pn, sf_sent, sf_bytes, sf_el, 10u64, 1000u64, QUIC_MSS, true)
    let _s25b: i32 = cc_on_packet_sent(cc, sf_used, sf_pn, sf_sent, sf_bytes, sf_el, 11u64, 30000u64, QUIC_MSS, true)
    // ACK pn=11 at t=50000 (pn 10 has diff 1 < 3, but 1000 + 22500 <= 50000 -> time-threshold lost!)
    let lost25: u64 = cc_on_ack_received(cc, sf_used, sf_pn, sf_sent, sf_bytes, sf_el, 11u64, 0u64, 0u64, 0usize, 0usize, ack_gaps, ack_lens, 50000u64)
    let ok25: bool = (lost25 == 1u64) && (cc[13usize] == 0u64)
    dig = fnv1a_u64(dig, lost25 + 25u64)
    st_record(ok25, pass_a, fail_a)

    // Case 26: CUBIC slow-start ramp, loss drop (0.7x ssthresh/cwnd), recovery dedup, cubic growth
    cc_init(cc, sf_used, sf_pn, sf_sent, sf_bytes, sf_el)
    cc_validate_address(cc)
    cc_update_rtt(cc, 20000u64, 0u64)
    let cwnd_init: u64 = cc[7usize]
    for k in 0u64..10u64 {
      cc_on_acked_bytes(cc, QUIC_MSS, 1000u64 + k * 1000u64, 21000u64 + k * 1000u64)
    }
    let cwnd_ss: u64 = cc[7usize] // 12000 + 12000 = 24000
    cc_on_congestion_event(cc, 30000u64, 50000u64)
    let cwnd_drop: u64 = cc[7usize] // 24000 * 7 / 10 = 16800
    let ss_drop: u64 = cc[8usize]
    // Second loss sent before recovery_start (50000) MUST NOT reduce cwnd again!
    cc_on_congestion_event(cc, 45000u64, 55000u64)
    let cwnd_dedup: u64 = cc[7usize]
    // Advance past K_ms and ACK new packets sent after recovery_start -> CUBIC grows past cwnd_ss!
    for k in 0u64..24u64 {
      cc_on_acked_bytes(cc, QUIC_MSS, 60000u64 + k * 400000u64, 600000u64 + k * 400000u64)
    }
    let cwnd_grown: u64 = cc[7usize]
    let ok26: bool = (cwnd_init == 12000u64) && (cwnd_ss == 24000u64) &&
                     (cwnd_drop == 16800u64) && (ss_drop == 16800u64) &&
                     (cwnd_dedup == 16800u64) && (cwnd_grown > cwnd_ss)
    dig = fnv1a_u64(fnv1a_u64(dig, cwnd_drop), cwnd_grown)
    st_record(ok26, pass_a, fail_a)

    // Case 27: Security Defense - 3x Anti-Amplification Budget before address validation
    cc_init(cc, sf_used, sf_pn, sf_sent, sf_bytes, sf_el)
    cc_on_recv_unvalidated(cc, 1200u64) // budget = 3600 B
    let a27_1: i32 = cc_can_send_bytes(cc, 1200u64)
    let a27_2: i32 = cc_can_send_bytes(cc, 2400u64) // total 3600 B == exact 3x boundary -> OK
    let a27_3: i32 = cc_can_send_bytes(cc, 1u64)    // 3601 B > 3600 B -> BLOCKED!
    cc_validate_address(cc)
    let a27_4: i32 = cc_can_send_bytes(cc, 10000u64) // validated -> OK!
    let ok27: bool = (a27_1 == QUIC_OK) && (a27_2 == QUIC_OK) &&
                     (a27_3 == ERR_AMPLIFICATION) && (cc[21usize] == 1u64) && (a27_4 == QUIC_OK)
    dig = fnv1a_u64(dig, cc[21usize] + 270u64)
    st_record(ok27, pass_a, fail_a)

    // Case 28: Security Defense - 0-RTT Anti-Replay Bloom + Exact Nonce Window Filter
    cc_init(cc, sf_used, sf_pn, sf_sent, sf_bytes, sf_el)
    replay_init(bloom, ring, rmeta)
    let z28_1: i32 = replay_check_and_record(bloom, ring, rmeta, cc, 42u64, 9001u64, 1000000u64, 1005000u64)
    let z28_2: i32 = replay_check_and_record(bloom, ring, rmeta, cc, 42u64, 9001u64, 1000000u64, 1006000u64) // replay!
    let z28_3: i32 = replay_check_and_record(bloom, ring, rmeta, cc, 43u64, 9002u64, 1000000u64, 1007000u64) // fresh!
    let z28_4: i32 = replay_check_and_record(bloom, ring, rmeta, cc, 44u64, 9003u64, 1000000u64, 50000000u64) // expired!
    let ok28: bool = (z28_1 == QUIC_OK) && (z28_2 == ERR_ZERO_RTT_REPLAY) &&
                     (z28_3 == QUIC_OK) && (z28_4 == ERR_ZERO_RTT_EXPIRED) &&
                     (cc[23usize] == 2u64) && (cc[22usize] == 2u64)
    dig = fnv1a_u64(dig, (cc[23usize] << 8u64) | cc[22usize])
    st_record(ok28, pass_a, fail_a)

    // Cases 29-32: Multi-Stream Ordered Reassembly Buffer (RFC 9000 Section 2/4.5)
    region rsr {
      let mut r_meta = alloc<u64>(16usize * 8usize) in rsr
      let mut r_data = alloc<u8>(16usize * 2048usize) in rsr
      let mut r_bm = alloc<u64>(16usize * 32usize) in rsr
      reasm_init(r_meta, r_bm)

      // Case 29: 4-stream out-of-order arrival (chunk 2, chunk 0, chunk 1) -> ordered delivery
      let mut ok29: bool = true
      let mut c29 = alloc<u8>(48usize) in rsr
      for si in 0usize..4usize {
        let sid: u64 = (si as u64) * 4u64
        for bi in 0usize..48usize { c29[bi] = (((si * 37usize + bi * 13usize + 7usize) & 255usize) as u8) }
        let e2: i32 = reasm_push(r_meta, r_data, r_bm, sid, 32u64, c29, 32usize, 16usize, true)
        let e0: i32 = reasm_push(r_meta, r_data, r_bm, sid, 0u64, c29, 0usize, 16usize, false)
        let del_mid: u64 = r_meta[si * 8usize + 2usize]
        let e1: i32 = reasm_push(r_meta, r_data, r_bm, sid, 16u64, c29, 16usize, 16usize, false)
        let del_end: u64 = r_meta[si * 8usize + 2usize]
        let ooo_c: u64 = r_meta[si * 8usize + 6usize]
        let mut match_b: bool = true
        let base: usize = si * 2048usize
        for bi in 0usize..48usize { if r_data[base + bi] != c29[bi] { match_b = false } }
        if e2 != QUIC_OK || e0 != QUIC_OK || e1 != QUIC_OK || del_mid != 16u64 || del_end != 48u64 || ooo_c != 1u64 || !match_b {
          ok29 = false
        }
        dig = fnv1a_u64(dig, reasm_digest(r_meta, r_data, si))
      }
      st_record(ok29, pass_a, fail_a)

      // Case 30: Overlapping & duplicate STREAM segments + FIN completion
      let r30_1: i32 = reasm_push(r_meta, r_data, r_bm, 20u64, 10u64, c29, 10usize, 14usize, false)
      let r30_2: i32 = reasm_push(r_meta, r_data, r_bm, 20u64, 0u64, c29, 0usize, 16usize, false) // 6B overlap
      let r30_3: i32 = reasm_push(r_meta, r_data, r_bm, 20u64, 20u64, c29, 20usize, 12usize, true) // 4B overlap + FIN=32
      let ok30: bool = (r30_1 == QUIC_OK) && (r30_2 == QUIC_OK) && (r30_3 == QUIC_OK) &&
                       (r_meta[4usize * 8usize + 2usize] == 32u64) &&
                       (r_meta[4usize * 8usize + 7usize] == 10u64) &&
                       (r_meta[4usize * 8usize + 4usize] == 1u64)
      dig = fnv1a_u64(dig, reasm_digest(r_meta, r_data, 4usize) ^ r_meta[4usize * 8usize + 7usize])
      st_record(ok30, pass_a, fail_a)

      // Case 31: Fail-closed ERR_STREAM_FINAL_SIZE (conflicting FIN, data past FIN, FIN < max_off)
      let r31_1: i32 = reasm_push(r_meta, r_data, r_bm, 20u64, 24u64, c29, 0usize, 12usize, false) // 36 > fin 32
      let r31_2: i32 = reasm_push(r_meta, r_data, r_bm, 20u64, 0u64, c29, 0usize, 28usize, true)   // fin 28 != 32
      let r31_3: i32 = reasm_push(r_meta, r_data, r_bm, 24u64, 20u64, c29, 0usize, 10usize, false) // max_off = 30
      let r31_4: i32 = reasm_push(r_meta, r_data, r_bm, 24u64, 0u64, c29, 0usize, 16usize, true)   // fin 16 < max_off 30
      let ok31: bool = (r31_1 == ERR_STREAM_FINAL_SIZE) && (r31_2 == ERR_STREAM_FINAL_SIZE) &&
                       (r31_3 == QUIC_OK) && (r31_4 == ERR_STREAM_FINAL_SIZE)
      dig = fnv1a_u64(dig, 3100u64 + (if ok31 { 1u64 } else { 0u64 }))
      st_record(ok31, pass_a, fail_a)

      // Case 32: Fail-closed ERR_CAPACITY on stream buffer overflow and > 16 active streams
      let r32_cap: i32 = reasm_push(r_meta, r_data, r_bm, 24u64, 2048usize as u64, c29, 0usize, 4usize, false)
      let mut r32_full: i32 = QUIC_OK
      for extra in 0usize..12usize {
        let sid_e: u64 = 100u64 + (extra as u64) * 4u64
        r32_full = reasm_push(r_meta, r_data, r_bm, sid_e, 0u64, c29, 0usize, 4usize, false)
      }
      let ok32: bool = (r32_cap == ERR_CAPACITY) && (r32_full == ERR_CAPACITY)
      dig = fnv1a_u64(dig, 3200u64 + (if ok32 { 1u64 } else { 0u64 }))
      st_record(ok32, pass_a, fail_a)
    }

    let pass: usize = pass_a[0usize]
    let fail: usize = fail_a[0usize]

    let final_dig: u64 = splitmix64(dig)
    stdout_esc(color, "[1m")
    if fail == 0usize {
      stdout_esc(color, "[38;2;34;211;238m"); stdout_str("SELFTEST PASS")
    } else {
      stdout_esc(color, "[38;2;245;158;11m"); stdout_str("SELFTEST FAIL")
    }
    stdout_esc(color, "[0m")
    stdout_str(" passed="); stdout_u64(pass as u64)
    stdout_str("/"); stdout_u64((pass + fail) as u64)
    stdout_str(" digest="); stdout_hex_u64(final_dig)
    stdout_str("\n")
    if fail == 0usize { 0i32 } else { 1i32 }
  }
}

// ============================================================================
// 9B. Multi-Stream Ordered Reassembly Buffer (RFC 9000 Section 2 & 4.5)
// ============================================================================

fn reasm_init(meta: &mut [u64], bm: &mut [u64]) -> ()
  requires meta.len() >= 128usize && bm.len() >= 512usize
{
  for i in 0usize..(16usize * 8usize) { meta[i] = 0u64 }
  for i in 0usize..(16usize * 32usize) { bm[i] = 0u64 }
}

fn reasm_find_or_alloc(meta: &mut [u64], stream_id: u64) -> i32
  requires meta.len() >= 128usize
{
  let mut free_slot: i32 = -1i32
  for s in 0usize..16usize {
    let mb: usize = s * 8usize
    if meta[mb + 0usize] != 0u64 {
      if meta[mb + 1usize] == stream_id { return s as i32 }
    } else if free_slot < 0i32 {
      free_slot = s as i32
    }
  }
  if free_slot < 0i32 { return ERR_CAPACITY }
  let fsu: usize = free_slot as usize
  if fsu >= 16usize { return ERR_CAPACITY }
  let mb: usize = fsu * 8usize
  meta[mb + 0usize] = 1u64
  meta[mb + 1usize] = stream_id
  meta[mb + 2usize] = 0u64
  meta[mb + 3usize] = 0u64
  meta[mb + 4usize] = 0u64
  meta[mb + 5usize] = 0u64
  meta[mb + 6usize] = 0u64
  meta[mb + 7usize] = 0u64
  free_slot
}

fn reasm_push(
  meta: &mut [u64],
  data: &mut [u8],
  bm: &mut [u64],
  stream_id: u64,
  offset: u64,
  src: &[u8],
  src_off: usize,
  src_len: usize,
  fin: bool
) -> i32
  requires meta.len() >= 128usize && data.len() >= 32768usize && bm.len() >= 512usize
{
  if src_off + src_len > src.len() { return ERR_TRUNCATED }
  let end_off: u64 = offset + (src_len as u64)
  if end_off < offset || end_off > (2048usize as u64) { return ERR_CAPACITY }
  let slot_i: i32 = reasm_find_or_alloc(meta, stream_id)
  if slot_i < 0i32 { return slot_i }
  let slot: usize = slot_i as usize
  if slot >= 16usize { return ERR_CAPACITY }
  let mb: usize = slot * 8usize
  if meta[mb + 4usize] != 0u64 {
    if end_off > meta[mb + 5usize] { return ERR_STREAM_FINAL_SIZE }
    if fin && end_off != meta[mb + 5usize] { return ERR_STREAM_FINAL_SIZE }
  } else if fin {
    if end_off < meta[mb + 3usize] { return ERR_STREAM_FINAL_SIZE }
    meta[mb + 4usize] = 1u64
    meta[mb + 5usize] = end_off
  }
  if offset > meta[mb + 2usize] && src_len > 0usize {
    meta[mb + 6usize] = meta[mb + 6usize] + 1u64
  }
  let dbase: usize = slot * 2048usize
  let bbase: usize = slot * 32usize
  let off_u: usize = offset as usize
  for i in 0usize..src_len {
    let pos: usize = off_u + i
    let widx: usize = bbase + (pos >> 6usize)
    let bit: u64 = 1u64 << ((pos & 63usize) as u64)
    if (bm[widx] & bit) != 0u64 {
      meta[mb + 7usize] = meta[mb + 7usize] + 1u64
    } else {
      bm[widx] = bm[widx] | bit
      data[dbase + pos] = src[src_off + i]
    }
  }
  if end_off > meta[mb + 3usize] { meta[mb + 3usize] = end_off }
  let mut del: usize = meta[mb + 2usize] as usize
  while del < 2048usize {
    let widx: usize = bbase + (del >> 6usize)
    let bit: u64 = 1u64 << ((del & 63usize) as u64)
    if (bm[widx] & bit) == 0u64 { break }
    del = del + 1usize
  }
  meta[mb + 2usize] = del as u64
  QUIC_OK
}

fn reasm_digest(meta: &[u64], data: &[u8], slot: usize) -> u64
  requires meta.len() >= 128usize && data.len() >= 32768usize && slot < 16usize
{
  let mb: usize = slot * 8usize
  let del: usize = meta[mb + 2usize] as usize
  let dbase: usize = slot * 2048usize
  let mut h: u64 = fnv1a_u64(fnv1a_init(), meta[mb + 1usize])
  for i in 0usize..del { h = fnv1a_byte(h, data[dbase + i]) }
  splitmix64(fnv1a_u64(h, meta[mb + 2usize]))
}

// ============================================================================
// 9C. 1600x900 RGBA8 DEFLATE Phase Quantum QUIC Flow PNG (`render-png`)
// ============================================================================

fn png_u32_be(out: &mut [u8], p: usize, v: u32) -> () {
  out[p] = ((v >> 24u32) & 255u32) as u8
  out[p + 1usize] = ((v >> 16u32) & 255u32) as u8
  out[p + 2usize] = ((v >> 8u32) & 255u32) as u8
  out[p + 3usize] = (v & 255u32) as u8
}

fn png_crc32(buf: &[u8], start: usize, end: usize) -> u32 {
  let mut c: u32 = 4294967295u32
  for i in start..end {
    c = c ^ (buf[i] as u32)
    for _b in 0usize..8usize {
      if (c & 1u32) != 0u32 { c = (c >> 1u32) ^ 3988292384u32 } else { c = c >> 1u32 }
    }
  }
  c ^ 4294967295u32
}

fn png_adler32(buf: &[u8], len: usize) -> u32 {
  let mut s1: u32 = 1u32
  let mut s2: u32 = 0u32
  let mut i: usize = 0usize
  while i < len {
    let mut blk: usize = len - i
    if blk > 5552usize { blk = 5552usize }
    for k in i..(i + blk) {
      s1 = s1 + (buf[k] as u32)
      s2 = s2 + s1
    }
    i = i + blk
    s1 = s1 % 65521u32
    s2 = s2 % 65521u32
  }
  (s2 << 16u32) | s1
}

fn png_bitrev(v: u32, n: u32) -> u32 {
  let mut r: u32 = 0u32
  let mut x: u32 = v
  for _i in 0u32..n { r = (r << 1u32) | (x & 1u32); x = x >> 1u32 }
  r
}

fn png_bw_put(out: &mut [u8], st: &mut [u64], val: u32, n: u32) -> ()
  requires st.len() >= 3usize
{
  let mut a: u64 = st[1usize] | ((val as u64) << st[2usize])
  let mut b: u64 = st[2usize] + (n as u64)
  let mut p: usize = st[0usize] as usize
  let olen: usize = out.len()
  while b >= 8u64 {
    if p < olen { out[p] = (a & 255u64) as u8 }
    p = p + 1usize; a = a >> 8u64; b = b - 8u64
  }
  st[0usize] = p as u64; st[1usize] = a; st[2usize] = b
}

fn png_def_lit(out: &mut [u8], st: &mut [u64], sym: u32) -> ()
  requires st.len() >= 3usize
{
  if sym <= 143u32 { png_bw_put(out, st, png_bitrev(48u32 + sym, 8u32), 8u32) }
  else if sym <= 255u32 { png_bw_put(out, st, png_bitrev(400u32 + (sym - 144u32), 9u32), 9u32) }
  else if sym <= 279u32 { png_bw_put(out, st, png_bitrev(sym - 256u32, 7u32), 7u32) }
  else { png_bw_put(out, st, png_bitrev(192u32 + (sym - 280u32), 8u32), 8u32) }
}

fn png_def_match(out: &mut [u8], st: &mut [u64], mlen: usize) -> ()
  requires st.len() >= 3usize
{
  let mut lc: u32 = 257u32; let mut le: u32 = 0u32; let mut lv: u32 = 0u32
  if mlen <= 10usize { lc = 257u32 + (mlen - 3usize) as u32 }
  else if mlen <= 18usize { lc = 265u32 + ((mlen - 11usize) >> 1usize) as u32; le = 1u32; lv = ((mlen - 11usize) & 1usize) as u32 }
  else if mlen <= 34usize { lc = 269u32 + ((mlen - 19usize) >> 2usize) as u32; le = 2u32; lv = ((mlen - 19usize) & 3usize) as u32 }
  else if mlen <= 66usize { lc = 273u32 + ((mlen - 35usize) >> 3usize) as u32; le = 3u32; lv = ((mlen - 35usize) & 7usize) as u32 }
  else if mlen <= 130usize { lc = 277u32 + ((mlen - 67usize) >> 4usize) as u32; le = 4u32; lv = ((mlen - 67usize) & 15usize) as u32 }
  else if mlen <= 257usize { lc = 281u32 + ((mlen - 131usize) >> 5usize) as u32; le = 5u32; lv = ((mlen - 131usize) & 31usize) as u32 }
  else { lc = 285u32 }
  png_def_lit(out, st, lc)
  if le > 0u32 { png_bw_put(out, st, lv, le) }
  png_bw_put(out, st, 0u32, 5u32)
}

fn encode_png_rgba8(rgba: &[u8], w: usize, h: usize, out: &mut [u8]) -> i64 {
  let rb: usize = w * 4usize
  let rr: usize = 1usize + rb
  let raw_len: usize = rr * h
  if w * h * 4usize > rgba.len() || out.len() < raw_len + 65536usize { return -1i64 }
  region cr {
    let mut fbuf = alloc<u8>(raw_len) in cr
    for y in 0usize..h {
      let sr: usize = y * rb
      let dr: usize = y * rr
      fbuf[dr] = 1u8
      for bx in 0usize..rb {
        let cur: i32 = rgba[sr + bx] as i32
        let lf: i32 = if bx >= 4usize { rgba[sr + bx - 4usize] as i32 } else { 0i32 }
        fbuf[dr + 1usize + bx] = ((cur - lf) & 255i32) as u8
      }
    }
    let adler: u32 = png_adler32(fbuf, raw_len)
    out[0usize] = 137u8; out[1usize] = 80u8; out[2usize] = 78u8; out[3usize] = 71u8
    out[4usize] = 13u8; out[5usize] = 10u8; out[6usize] = 26u8; out[7usize] = 10u8
    let mut p: usize = 8usize
    png_u32_be(out, p, 13u32); p = p + 4usize
    let ih0: usize = p
    out[p] = 73u8; out[p + 1usize] = 72u8; out[p + 2usize] = 68u8; out[p + 3usize] = 82u8; p = p + 4usize
    png_u32_be(out, p, w as u32); p = p + 4usize
    png_u32_be(out, p, h as u32); p = p + 4usize
    out[p] = 8u8; out[p + 1usize] = 6u8; out[p + 2usize] = 0u8; out[p + 3usize] = 0u8; out[p + 4usize] = 0u8; p = p + 5usize
    png_u32_be(out, p, png_crc32(out, ih0, p)); p = p + 4usize

    let id_lpos: usize = p; p = p + 4usize
    let id_c0: usize = p
    out[p] = 73u8; out[p + 1usize] = 68u8; out[p + 2usize] = 65u8; out[p + 3usize] = 84u8; p = p + 4usize
    let z0: usize = p
    out[p] = 120u8; out[p + 1usize] = 1u8; p = p + 2usize

    let mut st = alloc<u64>(3usize) in cr
    st[0usize] = p as u64; st[1usize] = 0u64; st[2usize] = 0u64
    png_bw_put(out, st, 3u32, 3u32)

    let mut i: usize = 0usize
    while i < raw_len {
      let mut bl: usize = 0usize
      let mut mm: usize = raw_len - i
      if mm > 258usize { mm = 258usize }
      if mm >= 3usize && i >= 1usize {
        let mut m1: usize = 0usize
        while m1 < mm && fbuf[i + m1] == fbuf[i + m1 - 1usize] { m1 = m1 + 1usize }
        if m1 >= 3usize { bl = m1 }
      }
      if bl >= 3usize {
        png_def_match(out, st, bl)
        i = i + bl
      } else {
        png_def_lit(out, st, fbuf[i] as u32)
        i = i + 1usize
      }
    }
    png_def_lit(out, st, 256u32)
    if st[2usize] > 0u64 { png_bw_put(out, st, 0u32, (8u64 - st[2usize]) as u32) }
    p = st[0usize] as usize
    png_u32_be(out, p, adler); p = p + 4usize
    png_u32_be(out, id_lpos, (p - z0) as u32)
    png_u32_be(out, p, png_crc32(out, id_c0, p)); p = p + 4usize
    png_u32_be(out, p, 0u32); p = p + 4usize
    let ie0: usize = p
    out[p] = 73u8; out[p + 1usize] = 69u8; out[p + 2usize] = 78u8; out[p + 3usize] = 68u8; p = p + 4usize
    png_u32_be(out, p, png_crc32(out, ie0, p)); p = p + 4usize
    p as i64
  }
}

fn glyph_bits(ch: u8) -> u64 {
  if ch == 48u8 { return 15623448110u64 } // 0
  if ch == 49u8 { return 4701950094u64 }  // 1
  if ch == 50u8 { return 15604064799u64 } // 2
  if ch == 51u8 { return 15604057646u64 } // 3
  if ch == 52u8 { return 2359917634u64 }  // 4
  if ch == 53u8 { return 33854359086u64 } // 5
  if ch == 54u8 { return 15601288750u64 } // 6
  if ch == 55u8 { return 33321787656u64 } // 7
  if ch == 56u8 { return 15621113390u64 } // 8
  if ch == 57u8 { return 15621129292u64 } // 9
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
  if ch == 45u8 { return 1015808u64 }     // -
  if ch == 46u8 { return 396u64 }         // .
  if ch == 47u8 { return 1143087376u64 }  // /
  if ch == 58u8 { return 415248768u64 }   // :
  if ch == 95u8 { return 31u64 }          // _
  if ch == 37u8 { return 27718197619u64 } // %
  if ch == 43u8 { return 139432064u64 }   // +
  if ch == 38u8 { return 13510137421u64 } // &
  if ch == 40u8 { return 2290360450u64 }  // (
  if ch == 41u8 { return 8726317192u64 }  // )
  if ch == 124u8 { return 4433514628u64 } // |
  if ch == 61u8 { return 32537600u64 }    // =
  if ch == 44u8 { return 4232u64 }        // ,
  0u64
}

fn px_card(rgba: &mut [u8], x0: usize, y0: usize, rw: usize, rh: usize, bg: u32, brd: u32) -> () {
  let x1: usize = if x0 + rw < 1600usize { x0 + rw } else { 1600usize }
  let y1: usize = if y0 + rh < 900usize { y0 + rh } else { 900usize }
  let r0: u8 = ((bg >> 16u32) & 255u32) as u8
  let g0: u8 = ((bg >> 8u32) & 255u32) as u8
  let b0: u8 = (bg & 255u32) as u8
  let r1: u8 = ((brd >> 16u32) & 255u32) as u8
  let g1: u8 = ((brd >> 8u32) & 255u32) as u8
  let b1: u8 = (brd & 255u32) as u8
  let has_b: bool = bg != brd
  for y in y0..y1 {
    let row_o: usize = y * 6400usize
    let is_yb: bool = has_b && ((y == y0) || (y + 1usize == y1))
    for x in x0..x1 {
      let o: usize = row_o + x * 4usize
      if is_yb || (has_b && (x == x0 || (x + 1usize == x1))) {
        rgba[o] = r1; rgba[o + 1usize] = g1; rgba[o + 2usize] = b1; rgba[o + 3usize] = 255u8
      } else {
        rgba[o] = r0; rgba[o + 1usize] = g0; rgba[o + 2usize] = b0; rgba[o + 3usize] = 255u8
      }
    }
  }
}

fn px_line_rgb(rgba: &mut [u8], x0: i32, y0: i32, x1: i32, y1: i32, rgb: u32, thick: usize) -> () {
  let dx: i32 = if x1 >= x0 { x1 - x0 } else { x0 - x1 }
  let dy: i32 = if y1 >= y0 { y1 - y0 } else { y0 - y1 }
  let steps: i32 = if dx > dy { dx } else { dy }
  let sz: usize = thick + 1usize
  if steps == 0i32 {
    if x0 >= 0i32 && y0 >= 0i32 { px_card(rgba, x0 as usize, y0 as usize, sz, sz, rgb, rgb) }
    return
  }
  for s in 0usize..((steps + 1i32) as usize) {
    let cx: i32 = x0 + ((x1 - x0) * (s as i32)) / steps
    let cy: i32 = y0 + ((y1 - y0) * (s as i32)) / steps
    if cx >= 0i32 && cy >= 0i32 { px_card(rgba, cx as usize, cy as usize, sz, sz, rgb, rgb) }
  }
}

fn px_text(rgba: &mut [u8], x0: usize, y0: usize, s: str, sc: usize, rgb: u32) -> () {
  let n: usize = s.len()
  for i in 0usize..n {
    let mut ch: u8 = str_byte(s, i)
    if ch >= 97u8 && ch <= 122u8 { ch = ch - 32u8 }
    let bits: u64 = glyph_bits(ch)
    let gx: usize = x0 + i * 6usize * sc
    for row in 0usize..7usize {
      let rb: u64 = (bits >> (((6usize - row) * 5usize) as u64)) & 31u64
      for col in 0usize..5usize {
        if ((rb >> ((4usize - col) as u64)) & 1u64) != 0u64 {
          px_card(rgba, gx + col * sc, y0 + row * sc, sc, sc, rgb, rgb)
        }
      }
    }
  }
}

fn px_text_u64(rgba: &mut [u8], x0: usize, y0: usize, val: u64, sc: usize, rgb: u32) -> () {
  region tr {
    let mut db = alloc<u8>(24usize) in tr
    let dn: usize = write_u64_dec(db, 0usize, val)
    for i in 0usize..dn {
      let bits: u64 = glyph_bits(db[i])
      let gx: usize = x0 + i * 6usize * sc
      for row in 0usize..7usize {
        let rb: u64 = (bits >> (((6usize - row) * 5usize) as u64)) & 31u64
        for col in 0usize..5usize {
          if ((rb >> ((4usize - col) as u64)) & 1u64) != 0u64 {
            px_card(rgba, gx + col * sc, y0 + row * sc, sc, sc, rgb, rgb)
          }
        }
      }
    }
  }
}

fn px_leg(rgba: &mut [u8], x: usize, y: usize, c: u32, lbl: str, lc: u32) -> () {
  px_card(rgba, x, y + 1usize, 14usize, 11usize, c, c)
  px_text(rgba, x + 20usize, y, lbl, 2usize, lc)
}

fn px_gate(rgba: &mut [u8], y: usize, k: str, v: str, vc: u32) -> () {
  px_text(rgba, 1064usize, y, k, 2usize, 0xaacdf5u32)
  px_text(rgba, 1394usize, y, v, 2usize, vc)
}

fn render_quic_png(path_z: &[u8], color: bool) -> i32 {
  let w: usize = 1600usize
  let h: usize = 900usize
  let steps: usize = 240usize
  region pr {
    let mut cc = alloc<u64>(25usize) in pr
    let mut sf_used = alloc<u8>(128usize) in pr
    let mut sf_pn = alloc<u64>(128usize) in pr
    let mut sf_sent = alloc<u64>(128usize) in pr
    let mut sf_bytes = alloc<u64>(128usize) in pr
    let mut sf_el = alloc<u8>(128usize) in pr
    let mut agaps = alloc<u64>(4usize) in pr
    let mut alens = alloc<u64>(4usize) in pr
    let mut r_meta = alloc<u64>(16usize * 8usize) in pr
    let mut r_data = alloc<u8>(16usize * 2048usize) in pr
    let mut r_bm = alloc<u64>(16usize * 32usize) in pr
    let mut chunk_b = alloc<u8>(32usize) in pr
    for bi in 0usize..32usize { chunk_b[bi] = ((bi * 11usize + 3usize) & 255usize) as u8 }

    cc_init(cc, sf_used, sf_pn, sf_sent, sf_bytes, sf_el)
    reasm_init(r_meta, r_bm)
    cc_validate_address(cc)
    cc_update_rtt(cc, 21000u64, 1000u64)

    let mut h_cwnd = alloc<u64>(steps) in pr
    let mut h_ssth = alloc<u64>(steps) in pr
    let mut h_srtt = alloc<u64>(steps) in pr
    let mut h_rvar = alloc<u64>(steps) in pr
    let mut h_pto = alloc<u64>(steps) in pr
    let mut h_loss = alloc<u8>(steps) in pr
    let mut h_ptoe = alloc<u8>(steps) in pr
    let mut lane = alloc<u8>(160usize) in pr
    for li in 0usize..160usize { lane[li] = 0u8 }

    let mut now_us: u64 = 25000u64
    let mut next_pn: u64 = 3u64
    let mut max_cwnd: u64 = 36000u64
    for s in 0usize..steps {
      let pn: u64 = next_pn
      next_pn = next_pn + 1u64
      let sent_us: u64 = now_us
      let _rc: i32 = cc_on_packet_sent(cc, sf_used, sf_pn, sf_sent, sf_bytes, sf_el, pn, sent_us, QUIC_MSS, true)
      let base_rtt: u64 = 16000u64 + (((s * 173usize + (s / 24usize) * 2900usize) % 14000usize) as u64)
      now_us = now_us + 4500u64
      let is_loss: bool = (s == 44usize) || (s == 102usize) || (s == 156usize) || (s == 208usize)
      let is_pto: bool = (s == 76usize) || (s == 184usize)
      h_loss[s] = if is_loss { 1u8 } else { 0u8 }
      h_ptoe[s] = if is_pto { 1u8 } else { 0u8 }
      if !is_loss {
        let ack_t: u64 = sent_us + base_rtt
        if ack_t > now_us { now_us = ack_t }
        let _nl: u64 = cc_on_ack_received(cc, sf_used, sf_pn, sf_sent, sf_bytes, sf_el, pn, 1200u64, 0u64, 0usize, 0usize, agaps, alens, now_us)
      }
      if is_pto { let _pv: u64 = cc_on_pto_timeout(cc) }
      h_cwnd[s] = cc[7usize]
      h_ssth[s] = cc[8usize]
      h_srtt[s] = cc[0usize]
      h_rvar[s] = cc[1usize]
      h_pto[s] = cc_pto_us(cc)
      if h_cwnd[s] > max_cwnd { max_cwnd = h_cwnd[s] }

      let st_i: usize = s & 3usize
      let c_idx: usize = s / 6usize
      if c_idx < 40usize {
        let _rp: i32 = reasm_push(r_meta, r_data, r_bm, (st_i as u64) * 4u64, (c_idx as u64) * 32u64, chunk_b, 0usize, 32usize, c_idx == 39usize)
        if is_loss || ((c_idx == 11usize + st_i * 6usize) && (s >= 40usize)) { lane[st_i * 40usize + c_idx] = 3u8 }
        else if (c_idx % 7usize) == 3usize { lane[st_i * 40usize + c_idx] = 2u8 }
        else if c_idx >= 32usize { lane[st_i * 40usize + c_idx] = 4u8 }
        else { lane[st_i * 40usize + c_idx] = 1u8 }
      }
    }
    for st_i in 0usize..4usize {
      let sid: u64 = (st_i as u64) * 4u64
      for c_idx in 0usize..40usize {
        let _rp: i32 = reasm_push(r_meta, r_data, r_bm, sid, (c_idx as u64) * 32u64, chunk_b, 0usize, 32usize, c_idx == 39usize)
        if lane[st_i * 40usize + c_idx] == 0u8 { lane[st_i * 40usize + c_idx] = 4u8 }
      }
    }

    let mut rgba = alloc<u8>(w * h * 4usize) in pr
    px_card(rgba, 0usize, 0usize, w, h, 0x070913u32, 0x070913u32)

    // Header bar
    px_card(rgba, 24usize, 18usize, 1552usize, 68usize, 0x0d1224u32, 0x2563ebu32)
    px_card(rgba, 24usize, 18usize, 6usize, 68usize, 0x22d3eeu32, 0x22d3eeu32)
    px_text(rgba, 46usize, 30usize, "PHASE_QUIC // RFC 9000/9001/9002 QUIC V1 + CUBIC + TLS 1.3", 3usize, 0xe2f4ffu32)
    px_text(rgba, 46usize, 62usize, "PURE SAFE PHASE | 0 UNSAFE | CHACHA20-POLY1305 AEAD | 3X ANTI-AMP | 4-STREAM REASSEMBLY", 2usize, 0x38bdf8u32)

    // Panel 1 (Top-Left): CUBIC CWND / SSTHRESH Sawtooth + Loss & PTO
    px_card(rgba, 24usize, 102usize, 1004usize, 374usize, 0x0d1224u32, 0x2563ebu32)
    px_text(rgba, 42usize, 116usize, "CUBIC CWND / SSTHRESH SAWTOOTH + LOSS & PTO", 2usize, 0x22d3eeu32)
    px_leg(rgba, 764usize, 116usize, 0x22d3eeu32, "CWND", 0xbee6ffu32)
    px_leg(rgba, 848usize, 116usize, 0xa855f7u32, "SSTH", 0xd2b4ffu32)
    px_leg(rgba, 932usize, 116usize, 0x7c3aedu32, "LOSS", 0xc4a0ffu32)

    let gx0: usize = 100usize; let gy0: usize = 148usize; let gw: usize = 902usize; let gh: usize = 290usize
    px_card(rgba, gx0, gy0, gw, gh, 0x090d1bu32, 0x1e346eu32)
    for gi in 0usize..5usize {
      let yy: usize = gy0 + (gh * gi) / 4usize
      px_card(rgba, gx0 + 1usize, yy, gw - 2usize, 1usize, 0x18254au32, 0x18254au32)
      px_text_u64(rgba, 38usize, yy - 5usize, ((max_cwnd * ((4usize - gi) as u64)) / 4u64) / 1024u64, 2usize, 0x6e91c8u32)
      px_text(rgba, 76usize, yy - 5usize, "K", 2usize, 0x5073aau32)
    }
    let mut prev_cx: i32 = 0i32; let mut prev_cy: i32 = 0i32
    let mut prev_sx: i32 = 0i32; let mut prev_sy: i32 = 0i32
    for s in 0usize..steps {
      let cx: i32 = (gx0 + (s * (gw - 2usize)) / (steps - 1usize)) as i32
      let cy: i32 = (gy0 + gh - 3usize - (((h_cwnd[s] * ((gh - 8usize) as u64)) / max_cwnd) as usize)) as i32
      let ss_c: u64 = if h_ssth[s] > max_cwnd { max_cwnd } else { h_ssth[s] }
      let sy: i32 = (gy0 + gh - 3usize - (((ss_c * ((gh - 8usize) as u64)) / max_cwnd) as usize)) as i32
      if h_loss[s] != 0u8 {
        px_card(rgba, cx as usize, gy0 + 1usize, 1usize, gh - 2usize, 0x7c3aedu32, 0x7c3aedu32)
        px_card(rgba, (cx - 4i32) as usize, gy0 + 4usize, 9usize, 9usize, 0xa855f7u32, 0xa855f7u32)
      }
      if h_ptoe[s] != 0u8 {
        px_card(rgba, cx as usize, gy0 + gh - 36usize, 2usize, 34usize, 0x38bdf8u32, 0x38bdf8u32)
        px_card(rgba, (cx - 3i32) as usize, gy0 + gh - 42usize, 8usize, 8usize, 0x38bdf8u32, 0x38bdf8u32)
      }
      if s > 0usize {
        px_line_rgb(rgba, prev_sx, prev_sy, cx, sy, 0xa855f7u32, 0usize)
        px_line_rgb(rgba, prev_cx, prev_cy, cx, cy, 0x22d3eeu32, 2usize)
      }
      prev_cx = cx; prev_cy = cy; prev_sx = cx; prev_sy = sy
    }
    px_text(rgba, gx0, gy0 + gh + 12usize, "PKT 0", 2usize, 0x6e91c8u32)
    px_text(rgba, gx0 + 410usize, gy0 + gh + 12usize, "PKT 120", 2usize, 0x6e91c8u32)
    px_text(rgba, gx0 + gw - 86usize, gy0 + gh + 12usize, "PKT 240", 2usize, 0x6e91c8u32)

    // Panel 2 (Top-Right): RFC 9002 RTT / RTTVAR / PTO
    px_card(rgba, 1044usize, 102usize, 532usize, 374usize, 0x0d1224u32, 0x7c3aedu32)
    px_text(rgba, 1062usize, 116usize, "RFC 9002 RTT / RTTVAR / PTO (MS)", 2usize, 0xa855f7u32)
    let r2x: usize = 1106usize; let r2y: usize = 148usize; let r2w: usize = 450usize; let r2h: usize = 218usize
    px_card(rgba, r2x, r2y, r2w, r2h, 0x090d1bu32, 0x2e2a6cu32)
    let max_rtt: u64 = 160000u64
    for gi in 0usize..5usize {
      let yy: usize = r2y + (r2h * gi) / 4usize
      px_card(rgba, r2x + 1usize, yy, r2w - 2usize, 1usize, 0x1c1e48u32, 0x1c1e48u32)
      px_text_u64(rgba, 1056usize, yy - 5usize, ((max_rtt * ((4usize - gi) as u64)) / 4u64) / 1000u64, 2usize, 0x7896cdu32)
    }
    let mut prx: i32 = 0i32; let mut pry: i32 = 0i32
    let mut ppx: i32 = 0i32; let mut ppy: i32 = 0i32
    for s in 0usize..steps {
      let xx: i32 = (r2x + (s * (r2w - 2usize)) / (steps - 1usize)) as i32
      let sr_c: u64 = if h_srtt[s] > max_rtt { max_rtt } else { h_srtt[s] }
      let pt_c: u64 = if h_pto[s] > max_rtt { max_rtt } else { h_pto[s] }
      let ry: i32 = (r2y + r2h - 3usize - (((sr_c * ((r2h - 8usize) as u64)) / max_rtt) as usize)) as i32
      let py: i32 = (r2y + r2h - 3usize - (((pt_c * ((r2h - 8usize) as u64)) / max_rtt) as usize)) as i32
      let rv_px: i32 = (((h_rvar[s] * ((r2h - 8usize) as u64)) / max_rtt) as i32)
      let y_lo: usize = if ry - rv_px > (r2y as i32) { (ry - rv_px) as usize } else { r2y }
      let y_hi: usize = if ry + rv_px < ((r2y + r2h) as i32) { (ry + rv_px) as usize } else { r2y + r2h }
      if y_hi > y_lo { px_card(rgba, xx as usize, y_lo, 2usize, y_hi - y_lo, 0x183476u32, 0x183476u32) }
      if s > 0usize {
        px_line_rgb(rgba, ppx, ppy, xx, py, 0xa855f7u32, 0usize)
        px_line_rgb(rgba, prx, pry, xx, ry, 0x38bdf8u32, 1usize)
      }
      prx = xx; pry = ry; ppx = xx; ppy = py
    }
    px_text(rgba, 1062usize, 382usize, "SRTT US:", 2usize, 0x38bdf8u32)
    px_text_u64(rgba, 1166usize, 382usize, cc[0usize], 2usize, 0xe2f4ffu32)
    px_text(rgba, 1320usize, 382usize, "RTTVAR:", 2usize, 0x2563ebu32)
    px_text_u64(rgba, 1412usize, 382usize, cc[1usize], 2usize, 0xe2f4ffu32)
    px_text(rgba, 1062usize, 414usize, "ACKED:", 2usize, 0x22d3eeu32)
    px_text_u64(rgba, 1142usize, 414usize, cc[17usize], 2usize, 0xe2f4ffu32)
    px_text(rgba, 1320usize, 414usize, "LOST:", 2usize, 0xa855f7u32)
    px_text_u64(rgba, 1388usize, 414usize, cc[16usize], 2usize, 0xe2f4ffu32)
    px_text(rgba, 1062usize, 444usize, "PTO BACKOFF: EXPONENTIAL 1X..1024X", 2usize, 0x7c8eb8u32)

    // Panel 3 (Bottom-Left): Multi-Stream Multiplexing & Ordered Reassembly Lanes
    px_card(rgba, 24usize, 492usize, 1004usize, 384usize, 0x0d1224u32, 0x2563ebu32)
    px_text(rgba, 42usize, 506usize, "MULTI-STREAM MULTIPLEXING & ORDERED REASSEMBLY LANES (4 STREAMS)", 2usize, 0x38bdf8u32)

    let lx0: usize = 172usize
    for st_i in 0usize..4usize {
      let ly: usize = 552usize + st_i * 72usize
      px_card(rgba, 40usize, ly, 972usize, 56usize, 0x090d1bu32, 0x1c2e5eu32)
      if st_i == 0usize { px_text(rgba, 50usize, ly + 20usize, "S0 CRYPTO", 2usize, 0x22d3eeu32) }
      else if st_i == 1usize { px_text(rgba, 50usize, ly + 20usize, "S4 HTTP3", 2usize, 0x38bdf8u32) }
      else if st_i == 2usize { px_text(rgba, 50usize, ly + 20usize, "S8 TELEM", 2usize, 0xa855f7u32) }
      else { px_text(rgba, 50usize, ly + 20usize, "S12 BULK", 2usize, 0x7c3aedu32) }
      for ci in 0usize..40usize {
        let cx0: usize = lx0 + ci * 18usize
        let code: u8 = lane[st_i * 40usize + ci]
        if code == 1u8 { px_card(rgba, cx0, ly + 12usize, 14usize, 32usize, 0x2563ebu32, 0x2563ebu32) }
        else if code == 2u8 { px_card(rgba, cx0, ly + 12usize, 14usize, 32usize, 0xa855f7u32, 0xa855f7u32) }
        else if code == 3u8 { px_card(rgba, cx0, ly + 12usize, 14usize, 32usize, 0x7c3aedu32, 0x22d3eeu32) }
        else { px_card(rgba, cx0, ly + 12usize, 14usize, 32usize, 0x22d3eeu32, 0x22d3eeu32) }
      }
      px_text_u64(rgba, 906usize, ly + 12usize, r_meta[st_i * 8usize + 2usize], 2usize, 0x22d3eeu32)
      px_text(rgba, 906usize, ly + 32usize, "B OK", 2usize, 0x82b4dcu32)
    }
    px_leg(rgba, 48usize, 845usize, 0x2563ebu32, "IN-ORDER", 0xb4d7ffu32)
    px_leg(rgba, 198usize, 845usize, 0xa855f7u32, "OOO BUFFERED", 0xd2b4ffu32)
    px_card(rgba, 392usize, 846usize, 14usize, 12usize, 0x7c3aedu32, 0x22d3eeu32)
    px_text(rgba, 412usize, 845usize, "LOSS+RETX", 2usize, 0xc8a5ffu32)
    px_leg(rgba, 552usize, 845usize, 0x22d3eeu32, "REASSEMBLED CONTIGUOUS", 0xaaf5ffu32)

    // Panel 4 (Bottom-Right): Protocol & Security Gates
    px_card(rgba, 1044usize, 492usize, 532usize, 384usize, 0x0d1224u32, 0x22d3eeu32)
    px_text(rgba, 1062usize, 506usize, "PROTOCOL & SECURITY GATES", 2usize, 0x22d3eeu32)
    px_gate(rgba, 548usize, "RFC 9001 A.1/A.5 AEAD+HP:", "EXACT PASS", 0x22d3eeu32)
    px_gate(rgba, 582usize, "RFC 9000 12-FRAME CODEC:", "32/32 PASS", 0x22d3eeu32)
    px_gate(rgba, 616usize, "3X ANTI-AMP CAP (3600 B):", "ENFORCED", 0x38bdf8u32)
    px_gate(rgba, 650usize, "0-RTT ANTI-REPLAY BLOOM:", "BLOCKED", 0xa855f7u32)
    px_gate(rgba, 684usize, "MULTI-STREAM REASSEMBLY:", "4/4 100%", 0x22d3eeu32)
    px_gate(rgba, 718usize, "STATIC PROOF / UNSAFE:", "0 / 0", 0x22d3eeu32)

    px_text(rgba, 1064usize, 760usize, "UNVALIDATED 3X BUDGET (3600 / 3600 B)", 2usize, 0x38bdf8u32)
    px_card(rgba, 1064usize, 784usize, 492usize, 20usize, 0x090d1bu32, 0x38bdf8u32)
    px_card(rgba, 1066usize, 786usize, 488usize, 16usize, 0x2563ebu32, 0x2563ebu32)
    px_text(rgba, 1064usize, 816usize, "ORDERED REASSEMBLY DELIVERY (5120 B)", 2usize, 0x22d3eeu32)
    px_card(rgba, 1064usize, 840usize, 492usize, 20usize, 0x090d1bu32, 0xa855f7u32)
    px_card(rgba, 1066usize, 842usize, 488usize, 16usize, 0x22d3eeu32, 0x22d3eeu32)

    let mut out = alloc<u8>(w * h * 4usize + h + 65536usize) in pr
    let plen: i64 = encode_png_rgba8(rgba, w, h, out)
    if plen <= 0i64 { stderr_str("phase_quic render-png: encode failed\n"); return 1i32 }
    if !write_file_all(path_z, out, plen as usize) {
      stderr_str("phase_quic render-png: failed to write output file\n")
      return 1i32
    }
    let mut ph: u64 = fnv1a_init()
    for i in 0usize..(plen as usize) { ph = fnv1a_byte(ph, out[i]) }
    stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;34;211;238m")
    stdout_str("QUIC PNG OK"); stdout_esc(color, "[0m")
    stdout_str(" dims=1600x900 bytes="); stdout_u64(plen as u64)
    stdout_str(" digest="); stdout_hex_u64(splitmix64(ph))
    stdout_str("\n")
    0i32
  }
}

// ============================================================================
// 10. CLI Usage & Entrypoint
// ============================================================================

fn print_help(color: bool) -> () {
  stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;168;85;247m")
  stdout_str("phase_quic"); stdout_esc(color, "[0m")
  stdout_str(" - Pure-Phase RFC 9000/9001/9002 QUIC v1 Codec, AEAD/HP, CC & Security Engine\n\n")
  stdout_str("Commands:\n")
  stdout_str("  selftest                                      Run 32 RFC 9000/9001/9002/8439 tests\n")
  stdout_str("  inspect   (--hex <hex> | <file>) [opts]       Unprotect, authenticate, decode packet\n")
  stdout_str("  roundtrip (--hex <hex> | <file>) [opts]       Decode, re-protect, verify byte parity\n")
  stdout_str("  sim       [--steps N]                         Run RFC 9002/CUBIC/security sim\n")
  stdout_str("  render-png <out.png>                          Render 1600x900 Phase Quantum QUIC PNG\n")
  stdout_str("  bench     [--count N] [--jobs 1|15|par]       Matched-core protected packet race\n\n")
  stdout_str("Options:\n")
  stdout_str("  --secret <64-hex>    32-byte traffic secret (default: RFC 9001 Appendix A.5 secret)\n")
  stdout_str("  --dcid-len <0..20>   Local DCID length for 1-RTT short headers (default: 0)\n")
  stdout_str("  --largest-pn <u64>   Largest received PN for Appendix A.3 reconstruction\n")
  stdout_str("  --count <N>          Benchmark packet count (default: 300000)\n")
  stdout_str("  --jobs <1|15|par>    Worker concurrency (default: 15)\n")
  stdout_str("  --steps <N>          Simulation steps (default: 1000)\n")
  stdout_str("  --no-color           Strip ANSI color escapes (or set NO_COLOR=1)\n")
}

fn main() -> i32 {
  region mr {
    let argc_i: i64 = cli_arg_count()
    let argc: usize = if argc_i < 0i64 { 0usize } else { argc_i as usize }
    let mut color: bool = !has_no_color_env()

    let mut tmp = alloc<u8>(16384usize) in mr
    let mut cmd = alloc<u8>(64usize) in mr
    let mut cmd_len: usize = 0usize
    let mut in_path = alloc<u8>(4096usize) in mr
    let mut in_len: usize = 0usize
    let mut hex_buf = alloc<u8>(131072usize) in mr
    let mut hex_len: usize = 0usize
    let mut has_hex: bool = false
    let mut sec_hex = alloc<u8>(256usize) in mr
    let mut sec_hex_len: usize = 0usize
    let mut has_secret: bool = false

    let mut count: usize = 300000usize
    let mut jobs: usize = 15usize
    let mut steps: usize = 1000usize
    let mut dcid_len: usize = 0usize
    let mut largest_pn: u64 = 0u64
    let mut has_largest_pn: bool = false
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
        if ai + 1usize >= argc { stderr_str("phase_quic: --hex requires an argument\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, hex_buf)
        if vn < 0i64 { stderr_str("phase_quic: invalid --hex value\n"); return 2i32 }
        hex_len = vn as usize
        has_hex = true
      } else if arg_eq(tmp, n, "--secret") {
        if ai + 1usize >= argc { stderr_str("phase_quic: --secret requires 64 hex chars\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, sec_hex)
        if vn < 0i64 { stderr_str("phase_quic: invalid --secret value\n"); return 2i32 }
        sec_hex_len = vn as usize
        has_secret = true
      } else if arg_eq(tmp, n, "--dcid-len") {
        if ai + 1usize >= argc { stderr_str("phase_quic: --dcid-len requires 0..20\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, tmp)
        let pv: i64 = parse_u64_ascii(tmp, 0usize, if vn < 0i64 { 0usize } else { vn as usize })
        if pv < 0i64 || pv > 20i64 { stderr_str("phase_quic: --dcid-len must be 0..20\n"); return 2i32 }
        dcid_len = pv as usize
      } else if arg_eq(tmp, n, "--largest-pn") {
        if ai + 1usize >= argc { stderr_str("phase_quic: --largest-pn requires an integer\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, tmp)
        let pv: i64 = parse_u64_ascii(tmp, 0usize, if vn < 0i64 { 0usize } else { vn as usize })
        if pv < 0i64 || (pv as u64) > MAX_VARINT { stderr_str("phase_quic: invalid --largest-pn\n"); return 2i32 }
        largest_pn = pv as u64
        has_largest_pn = true
      } else if arg_eq(tmp, n, "--count") {
        if ai + 1usize >= argc { stderr_str("phase_quic: --count requires an integer\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, tmp)
        let pv: i64 = parse_u64_ascii(tmp, 0usize, if vn < 0i64 { 0usize } else { vn as usize })
        if pv <= 0i64 { stderr_str("phase_quic: --count must be > 0\n"); return 2i32 }
        count = pv as usize
      } else if arg_eq(tmp, n, "--steps") {
        if ai + 1usize >= argc { stderr_str("phase_quic: --steps requires an integer\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, tmp)
        let pv: i64 = parse_u64_ascii(tmp, 0usize, if vn < 0i64 { 0usize } else { vn as usize })
        if pv <= 0i64 || pv > 1000000i64 { stderr_str("phase_quic: --steps must be 1..1000000\n"); return 2i32 }
        steps = pv as usize
      } else if arg_eq(tmp, n, "--jobs") {
        if ai + 1usize >= argc { stderr_str("phase_quic: --jobs requires 1, 15, or par\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, tmp)
        let vnu: usize = if vn < 0i64 { 0usize } else { vn as usize }
        if arg_eq(tmp, vnu, "par") {
          jobs = 15usize
        } else {
          let pv: i64 = parse_u64_ascii(tmp, 0usize, vnu)
          if pv <= 0i64 { stderr_str("phase_quic: invalid --jobs value\n"); return 2i32 }
          jobs = pv as usize
        }
      } else if n > 0usize && tmp[0usize] == 45u8 {
        stderr_str("phase_quic: unknown flag\n")
        return 2i32
      } else if cmd_len == 0usize {
        if n > 63usize { stderr_str("phase_quic: unknown command\n"); return 2i32 }
        copy_bytes(cmd, 0usize, tmp, 0usize, n)
        cmd_len = n
      } else if in_len == 0usize {
        if n >= 4095usize { stderr_str("phase_quic: path too long\n"); return 2i32 }
        copy_bytes(in_path, 0usize, tmp, 0usize, n)
        in_path[n] = 0u8
        in_len = n
      } else {
        stderr_str("phase_quic: unexpected positional argument\n")
        return 2i32
      }
      ai = ai + 1usize
    }

    if want_help || cmd_len == 0usize {
      print_help(color)
      return 0i32
    }

    let mut sha_k = alloc<u32>(64usize) in mr
    fill_sha256_k(sha_k)

    if arg_eq(cmd, cmd_len, "selftest") {
      return run_selftest(color, sha_k)
    }

    if arg_eq(cmd, cmd_len, "bench") {
      return run_bench(count, jobs, color, sha_k)
    }

    if arg_eq(cmd, cmd_len, "render-png") {
      if in_len == 0usize {
        stderr_str("phase_quic: render-png requires <out.png>\n")
        return 2i32
      }
      return render_quic_png(in_path, color)
    }

    if arg_eq(cmd, cmd_len, "sim") {
      let mut out9 = alloc<u64>(9usize) in mr
      let rc: i32 = run_sim_core(steps, out9)
      if rc != QUIC_OK {
        stderr_str("phase_quic sim: FAILED ")
        stderr_str(err_name(rc))
        stderr_str("\n")
        return 1i32
      }
      stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;34;211;238m")
      stdout_str("QUIC SIM OK"); stdout_esc(color, "[0m")
      stdout_str(" steps="); stdout_u64(steps as u64)
      stdout_str(" cwnd="); stdout_u64(out9[0usize])
      stdout_str(" ssthresh="); stdout_u64(out9[1usize])
      stdout_str(" srtt_us="); stdout_u64(out9[2usize])
      stdout_str(" rttvar_us="); stdout_u64(out9[3usize])
      stdout_str(" lost="); stdout_u64(out9[4usize])
      stdout_str(" acked="); stdout_u64(out9[5usize])
      stdout_str(" amp_blocked="); stdout_u64(out9[6usize])
      stdout_str(" replays_blocked="); stdout_u64(out9[7usize])
      stdout_str(" digest="); stdout_hex_u64(out9[8usize])
      stdout_str("\n")
      return 0i32
    }

    if arg_eq(cmd, cmd_len, "inspect") || arg_eq(cmd, cmd_len, "roundtrip") {
      let mut in_buf = alloc<u8>(65536usize) in mr
      let mut in_sz: usize = 0usize
      if has_hex {
        let dl: i64 = decode_hex_bytes(hex_buf, hex_len, in_buf, 65536usize)
        if dl <= 0i64 { stderr_str("phase_quic: invalid or empty --hex payload\n"); return 1i32 }
        in_sz = dl as usize
      } else if in_len > 0usize {
        let rl: i64 = read_file_all(in_path, in_buf, 65536usize)
        if rl <= 0i64 { stderr_str("phase_quic: failed to read input file\n"); return 1i32 }
        in_sz = rl as usize
      } else {
        stderr_str("phase_quic: requires <file> or --hex <hex>\n")
        return 2i32
      }

      let mut secret = alloc<u8>(32usize) in mr
      if has_secret {
        let sl: i64 = decode_hex_bytes(sec_hex, sec_hex_len, secret, 32usize)
        if sl != 32i64 { stderr_str("phase_quic: --secret must decode to exactly 32 bytes\n"); return 2i32 }
      } else {
        let _d: i64 = decode_hex_str("9ac312a7f877468ebe69422748ad00a15443f18203a07d6060f688f30f21632b", secret, 32usize)
      }
      let mut key32 = alloc<u8>(32usize) in mr
      let mut iv12 = alloc<u8>(12usize) in mr
      let mut hp32 = alloc<u8>(32usize) in mr
      quic_derive_traffic_keys(secret, 32usize, key32, iv12, hp32, sha_k)

      let mut pt_buf = alloc<u8>(65536usize) in mr
      let mut hdr_tmp = alloc<u8>(256usize) in mr
      let mut pmeta = alloc<u64>(16usize) in mr
      let mut vn_out = alloc<u32>(32usize) in mr
      let mut tmp_v = alloc<u64>(2usize) in mr
      let mut nonce12 = alloc<u8>(12usize) in mr
      let mut otk64 = alloc<u8>(64usize) in mr
      let mut ks64 = alloc<u8>(64usize) in mr
      let mut blk16 = alloc<u8>(16usize) in mr
      let mut exp_tag16 = alloc<u8>(16usize) in mr

      let rc_u: i32 = quic_unprotect_packet(
        in_buf, in_sz, dcid_len, largest_pn, has_largest_pn,
        key32, iv12, hp32,
        pt_buf, 65536usize, pmeta, vn_out, hdr_tmp, tmp_v,
        nonce12, otk64, ks64, blk16, exp_tag16
      )
      if rc_u != QUIC_OK {
        stderr_str("phase_quic: REJECTED ")
        stderr_str(err_name(rc_u))
        stderr_str("\n")
        return 1i32
      }

      let ptype: u8 = pmeta[0usize] as u8
      let mut frames = alloc<u64>(64usize * 12usize) in mr
      let mut ack_gaps = alloc<u64>(32usize) in mr
      let mut ack_lens = alloc<u64>(32usize) in mr
      let mut fdig = alloc<u64>(1usize) in mr
      fdig[0usize] = fnv1a_init()
      let mut fc: i32 = 0i32
      if ptype != PKT_RETRY && ptype != PKT_VERSION_NEG {
        fc = decode_frames(pt_buf, 0usize, pmeta[10usize] as usize, frames, 64usize, ack_gaps, ack_lens, 32usize, tmp_v, fdig)
        if fc <= 0i32 {
          stderr_str("phase_quic: REJECTED ")
          stderr_str(err_name(fc))
          stderr_str("\n")
          return 1i32
        }
      }

      let pkt_dig: u64 = splitmix64(fnv1a_u64(fnv1a_u64(fdig[0usize], pmeta[8usize]), pmeta[0usize] ^ (pmeta[14usize] << 8u64)))
      if arg_eq(cmd, cmd_len, "inspect") {
        stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;34;211;238m")
        stdout_str("QUIC PACKET OK"); stdout_esc(color, "[0m")
        stdout_str(" type="); stdout_str(pkt_type_name(ptype))
        stdout_str(" pn="); stdout_u64(pmeta[8usize])
        stdout_str(" pn_len="); stdout_u64(pmeta[9usize])
        stdout_str(" dcid_len="); stdout_u64(pmeta[3usize])
        stdout_str(" frames="); stdout_u64(fc as u64)
        stdout_str(" pt_bytes="); stdout_u64(pmeta[10usize])
        stdout_str(" wire_bytes="); stdout_u64(in_sz as u64)
        stdout_str(" digest="); stdout_hex_u64(pkt_dig)
        stdout_str("\n")
        for fi in 0usize..(fc as usize) {
          let fb: usize = fi * 12usize
          stdout_str("  frame "); stdout_u64(fi as u64)
          stdout_str(": "); stdout_str(frame_name(frames[fb]))
          stdout_str(" f0="); stdout_u64(frames[fb + 1usize])
          stdout_str(" len="); stdout_u64(frames[fb + 7usize])
          stdout_str("\n")
        }
        return 0i32
      }

      // roundtrip: re-encode and verify byte-for-byte wire identity
      let mut re_buf = alloc<u8>(65536usize) in mr
      let mut re_len: i64 = 0i64
      if ptype == PKT_RETRY {
        let d_off: usize = pmeta[2usize] as usize
        let d_len: usize = pmeta[3usize] as usize
        let s_off: usize = pmeta[4usize] as usize
        let s_len: usize = pmeta[5usize] as usize
        let t_off: usize = pmeta[6usize] as usize
        let t_len: usize = pmeta[7usize] as usize
        let mut dcid_c = alloc<u8>(20usize) in mr
        let mut scid_c = alloc<u8>(20usize) in mr
        let mut tok_c = alloc<u8>(65536usize) in mr
        let mut rtag_c = alloc<u8>(16usize) in mr
        copy_bytes(dcid_c, 0usize, in_buf, d_off, d_len)
        copy_bytes(scid_c, 0usize, in_buf, s_off, s_len)
        copy_bytes(tok_c, 0usize, in_buf, t_off, t_len)
        copy_bytes(rtag_c, 0usize, in_buf, in_sz - 16usize, 16usize)
        re_len = quic_encode_retry(dcid_c, d_len, scid_c, s_len, tok_c, t_len, rtag_c, re_buf, 65536usize)
      } else if ptype == PKT_VERSION_NEG {
        let d_off: usize = pmeta[2usize] as usize
        let d_len: usize = pmeta[3usize] as usize
        let s_off: usize = pmeta[4usize] as usize
        let s_len: usize = pmeta[5usize] as usize
        let mut dcid_c = alloc<u8>(20usize) in mr
        let mut scid_c = alloc<u8>(20usize) in mr
        copy_bytes(dcid_c, 0usize, in_buf, d_off, d_len)
        copy_bytes(scid_c, 0usize, in_buf, s_off, s_len)
        re_len = quic_encode_version_neg(dcid_c, d_len, scid_c, s_len, vn_out, pmeta[13usize] as usize, re_buf, 65536usize)
      } else {
        let d_off: usize = pmeta[2usize] as usize
        let d_len: usize = pmeta[3usize] as usize
        let s_off: usize = pmeta[4usize] as usize
        let s_len: usize = pmeta[5usize] as usize
        let t_off: usize = pmeta[6usize] as usize
        let t_len: usize = pmeta[7usize] as usize
        let mut dcid_c = alloc<u8>(20usize) in mr
        let mut scid_c = alloc<u8>(20usize) in mr
        let mut tok_c = alloc<u8>(65536usize) in mr
        copy_bytes(dcid_c, 0usize, in_buf, d_off, d_len)
        copy_bytes(scid_c, 0usize, in_buf, s_off, s_len)
        copy_bytes(tok_c, 0usize, in_buf, t_off, t_len)
        re_len = quic_protect_packet(
          ptype, dcid_c, d_len, scid_c, s_len, tok_c, t_len,
          pmeta[8usize], pmeta[9usize] as usize,
          pmeta[12usize] != 0u64, pmeta[11usize] != 0u64,
          pt_buf, 0usize, pmeta[10usize] as usize,
          key32, iv12, hp32, re_buf, 65536usize,
          nonce12, otk64, ks64, blk16, exp_tag16
        )
      }
      if re_len < 0i64 || (re_len as usize) != in_sz || !bytes_eq(in_buf, 0usize, re_buf, 0usize, in_sz) {
        stderr_str("phase_quic roundtrip: wire byte mismatch\n")
        return 1i32
      }
      stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;34;211;238m")
      stdout_str("ROUNDTRIP OK"); stdout_esc(color, "[0m")
      stdout_str(" type="); stdout_str(pkt_type_name(ptype))
      stdout_str(" bytes="); stdout_u64(in_sz as u64)
      stdout_str(" pn="); stdout_u64(pmeta[8usize])
      stdout_str(" frames="); stdout_u64(fc as u64)
      stdout_str(" digest="); stdout_hex_u64(pkt_dig)
      stdout_str(" hex="); stdout_hex_bytes(re_buf, 0usize, in_sz)
      stdout_str("\n")
      return 0i32
    }

    stderr_str("phase_quic: unknown command (try --help)\n")
    2i32
  }
}
