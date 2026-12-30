// phase_mqtt.ph - Pure-Phase Zero-Unsafe OASIS MQTT 3.1.1 & MQTT 5.0
// Binary Wire Codec, Topic Wildcard Trie (+, #, $SYS Isolation),
// Exact QoS 0/1/2 State Machine, Retained Store, Persistent Sessions & LWT.
//
// Zero external dependencies. Zero unsafe. Pure ASCII source.
// Still leans on: phasec compiler + clang ARM64 link + phase_rt runtime +
// macOS libSystem POSIX syscalls (open, creat, lseek, read, write, close,
// getenv, strlen) and GCD dispatch_apply_f for `par for`.

use std::env::{env_is_nonempty}
use std::fs::{open_ro, lseek_fd, read_fd_range, close_fd, seek_set, seek_end}

// ============================================================================
// 1. Constants: Protocol Versions, Packet Types, MQTT 5.0 Properties & Errors
// ============================================================================

const FNV_OFFSET: u64 = 14695981039346656037u64
const FNV_PRIME: u64 = 1099511628211u64

const MQTT_V311: usize = 4usize
const MQTT_V50: usize = 5usize

// Control packet types (OASIS MQTT 3.1.1 / 5.0 Table 2.1)
const PKT_CONNECT: usize = 1usize
const PKT_CONNACK: usize = 2usize
const PKT_PUBLISH: usize = 3usize
const PKT_PUBACK: usize = 4usize
const PKT_PUBREC: usize = 5usize
const PKT_PUBREL: usize = 6usize
const PKT_PUBCOMP: usize = 7usize
const PKT_SUBSCRIBE: usize = 8usize
const PKT_SUBACK: usize = 9usize
const PKT_UNSUBSCRIBE: usize = 10usize
const PKT_UNSUBACK: usize = 11usize
const PKT_PINGREQ: usize = 12usize
const PKT_PINGRESP: usize = 13usize
const PKT_DISCONNECT: usize = 14usize

// MQTT 5.0 Property Identifiers (OASIS MQTT 5.0 Table 2-4)
const PROP_PAYLOAD_FMT: usize = 1usize
const PROP_MSG_EXPIRY: usize = 2usize
const PROP_CONTENT_TYPE: usize = 3usize
const PROP_RESP_TOPIC: usize = 8usize
const PROP_CORR_DATA: usize = 9usize
const PROP_SUB_ID: usize = 11usize
const PROP_SESSION_EXPIRY: usize = 17usize
const PROP_WILL_DELAY: usize = 24usize
const PROP_RECV_MAX: usize = 33usize
const PROP_TOPIC_ALIAS_MAX: usize = 34usize
const PROP_TOPIC_ALIAS: usize = 35usize
const PROP_USER_PROP: usize = 38usize
const PROP_MAX_PKT_SIZE: usize = 39usize

// Property presence bitmask flags
const PM_PAYLOAD_FMT: usize = 1usize
const PM_MSG_EXPIRY: usize = 2usize
const PM_CONTENT_TYPE: usize = 4usize
const PM_RESP_TOPIC: usize = 8usize
const PM_CORR_DATA: usize = 16usize
const PM_SUB_ID: usize = 32usize
const PM_SESSION_EXPIRY: usize = 64usize
const PM_WILL_DELAY: usize = 128usize
const PM_RECV_MAX: usize = 256usize
const PM_TOPIC_ALIAS_MAX: usize = 512usize
const PM_TOPIC_ALIAS: usize = 1024usize
const PM_MAX_PKT_SIZE: usize = 2048usize

// Status & fail-closed error codes
const MQTT_OK: i32 = 0i32
const MQTT_INCOMPLETE: i32 = 1i32
const ERR_BAD_VARINT: i32 = -1i32
const ERR_BAD_PKT_TYPE: i32 = -2i32
const ERR_BAD_FLAGS: i32 = -3i32
const ERR_INVALID_TOPIC: i32 = -4i32
const ERR_BAD_PROTO: i32 = -5i32
const ERR_TRUNCATED: i32 = -6i32
const ERR_BAD_PROP: i32 = -7i32
const ERR_BAD_PKT_ID: i32 = -8i32
const ERR_BAD_QOS: i32 = -9i32
const ERR_CAPACITY: i32 = -10i32
const ERR_IO: i32 = -11i32
const ERR_BAD_UTF8: i32 = -12i32

// Safety caps (fail-closed, zero silent drops)
const MAX_VARINT: usize = 268435455usize
const MAX_PKT_BYTES: usize = 65536usize
const MAX_SUB_ITEMS: usize = 64usize
const MAX_USER_PROPS: usize = 16usize
const MAX_TOPIC_SEGS: usize = 32usize

// Decoded packet metadata indices (pkt_meta: 40 usize slots)
const M_TYPE: usize = 0usize
const M_FLAGS: usize = 1usize
const M_VER: usize = 2usize
const M_TOTAL_LEN: usize = 3usize
const M_PKT_ID: usize = 4usize
const M_REASON: usize = 5usize
const M_CONN_FLAGS: usize = 6usize
const M_KEEP_ALIVE: usize = 7usize
const M_TOPIC_OFF: usize = 8usize
const M_TOPIC_LEN: usize = 9usize
const M_PAY_OFF: usize = 10usize
const M_PAY_LEN: usize = 11usize
const M_CID_OFF: usize = 12usize
const M_CID_LEN: usize = 13usize
const M_USER_OFF: usize = 14usize
const M_USER_LEN: usize = 15usize
const M_PASS_OFF: usize = 16usize
const M_PASS_LEN: usize = 17usize
const M_SUB_COUNT: usize = 18usize
const M_PROP_MASK: usize = 19usize
const M_PAYLOAD_FMT: usize = 20usize
const M_MSG_EXPIRY: usize = 21usize
const M_TOPIC_ALIAS: usize = 22usize
const M_SUB_ID: usize = 23usize
const M_SESSION_EXPIRY: usize = 24usize
const M_WILL_DELAY: usize = 25usize
const M_RECV_MAX: usize = 26usize
const M_TOPIC_ALIAS_MAX: usize = 27usize
const M_MAX_PKT_SIZE: usize = 28usize
const M_RESP_OFF: usize = 29usize
const M_RESP_LEN: usize = 30usize
const M_CORR_OFF: usize = 31usize
const M_CORR_LEN: usize = 32usize
const M_CTYPE_OFF: usize = 33usize
const M_CTYPE_LEN: usize = 34usize
const M_UPROP_COUNT: usize = 35usize
const M_HAS_REASON: usize = 36usize
const M_HAS_PROPS: usize = 37usize
const M_WILL_QOS: usize = 38usize
const M_WILL_RETAIN: usize = 39usize
const PKT_META_LEN: usize = 40usize

// Wildcard Trie capacities (supports 10,240+ filters cleanly)
const TRIE_NODE_CAP: usize = 32768usize
const TRIE_EDGE_CAP: usize = 65536usize
const TRIE_EDGE_MASK: usize = 65535usize
const TRIE_SEG_POOL_CAP: usize = 262144usize
const TRIE_SUB_CAP: usize = 32768usize
const TRIE_META_LEN: usize = 4usize // [0]=node_cnt, [1]=seg_pool_used, [2]=sub_cnt, [3]=edge_cnt

// Broker state capacities
const MAX_CLIENTS: usize = 64usize
const MAX_RETAINED: usize = 128usize
const MAX_OFFLINE: usize = 512usize
const MAX_INFLIGHT: usize = 256usize
const BRK_POOL_CAP: usize = 65536usize

// ============================================================================
// 2. Low-level Helpers, FNV-1a, I/O, NO_COLOR & Formatting
// ============================================================================

fn err_name(rc: i32) -> str {
  if rc == MQTT_OK { return "OK" }
  if rc == MQTT_INCOMPLETE { return "INCOMPLETE" }
  if rc == ERR_BAD_VARINT { return "ERR_BAD_VARINT" }
  if rc == ERR_BAD_PKT_TYPE { return "ERR_BAD_PKT_TYPE" }
  if rc == ERR_BAD_FLAGS { return "ERR_BAD_FLAGS" }
  if rc == ERR_INVALID_TOPIC { return "ERR_INVALID_TOPIC" }
  if rc == ERR_BAD_PROTO { return "ERR_BAD_PROTO" }
  if rc == ERR_TRUNCATED { return "ERR_TRUNCATED" }
  if rc == ERR_BAD_PROP { return "ERR_BAD_PROP" }
  if rc == ERR_BAD_PKT_ID { return "ERR_BAD_PKT_ID" }
  if rc == ERR_BAD_QOS { return "ERR_BAD_QOS" }
  if rc == ERR_CAPACITY { return "ERR_CAPACITY" }
  if rc == ERR_IO { return "ERR_IO" }
  if rc == ERR_BAD_UTF8 { return "ERR_BAD_UTF8" }
  "ERR_UNKNOWN"
}

fn fnv_byte(h: u64, b: u8) -> u64 {
  wrapping_mul(h ^ (b as u64), FNV_PRIME)
}

fn fnv_u64(h: u64, v: u64) -> u64 {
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

fn fnv_slice(h: u64, buf: &[u8], off: usize, len: usize) -> u64 {
  let mut x: u64 = h
  let mut i: usize = 0usize
  while i < len {
    x = wrapping_mul(x ^ (buf[off + i] as u64), FNV_PRIME)
    i = i + 1usize
  }
  x
}

fn copy_bytes(dst: &mut [u8], doff: usize, src: &[u8], soff: usize, n: usize) -> usize {
  let mut i: usize = 0usize
  while i + 4usize <= n {
    dst[doff + i] = src[soff + i]
    dst[doff + i + 1usize] = src[soff + i + 1usize]
    dst[doff + i + 2usize] = src[soff + i + 2usize]
    dst[doff + i + 3usize] = src[soff + i + 3usize]
    i = i + 4usize
  }
  while i < n {
    dst[doff + i] = src[soff + i]
    i = i + 1usize
  }
  n
}

fn copy_str(dst: &mut [u8], doff: usize, s: str) -> usize {
  let n: usize = s.len()
  let mut i: usize = 0usize
  while i < n {
    dst[doff + i] = str_byte(s, i)
    i = i + 1usize
  }
  n
}

fn bytes_eq(a: &[u8], aoff: usize, alen: usize, b: &[u8], boff: usize, blen: usize) -> bool {
  if alen != blen { return false }
  let mut i: usize = 0usize
  while i < alen {
    if a[aoff + i] != b[boff + i] { return false }
    i = i + 1usize
  }
  true
}

fn arg_eq(buf: &[u8], len: usize, s: str) -> bool {
  let sn: usize = s.len()
  if len != sn { return false }
  let mut i: usize = 0usize
  while i < len {
    if buf[i] != str_byte(s, i) { return false }
    i = i + 1usize
  }
  true
}

fn parse_u64_strict(buf: &[u8], len: usize, out: &mut [u64]) -> bool {
  if len == 0usize { return false }
  let mut acc: u64 = 0u64
  let mut i: usize = 0usize
  while i < len {
    let b: u8 = buf[i]
    if b < 48u8 || b > 57u8 { return false }
    let d: u64 = (b - 48u8) as u64
    if acc > (18446744073709551615u64 - d) / 10u64 { return false }
    acc = acc * 10u64 + d
    i = i + 1usize
  }
  out[0usize] = acc
  true
}

fn write_u64_dec(dst: &mut [u8], off: usize, val: u64) -> usize {
  if val < 10u64 {
    dst[off] = (48u64 + val) as u8
    return 1usize
  }
  if val < 100u64 {
    let q: u64 = val / 10u64
    dst[off] = (48u64 + q) as u8
    dst[off + 1usize] = (48u64 + (val - q * 10u64)) as u8
    return 2usize
  }
  if val < 1000u64 {
    let q100: u64 = val / 100u64
    let rem: u64 = val - q100 * 100u64
    let q10: u64 = rem / 10u64
    dst[off] = (48u64 + q100) as u8
    dst[off + 1usize] = (48u64 + q10) as u8
    dst[off + 2usize] = (48u64 + (rem - q10 * 10u64)) as u8
    return 3usize
  }
  let mut v: u64 = val
  let mut n: usize = 0usize
  while v > 0u64 {
    n = n + 1usize
    v = v / 10u64
  }
  let mut idx: usize = n
  let mut tmp: u64 = val
  while idx > 0usize {
    idx = idx - 1usize
    dst[off + idx] = (48u64 + (tmp % 10u64)) as u8
    tmp = tmp / 10u64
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

fn stdout_slice(buf: &[u8], off: usize, len: usize) -> () {
  if len == 0usize { return }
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
    let r: i64 = read_fd_range(fd, &mut out[got..need], need - got)
    if r <= 0i64 { let _c: i32 = close_fd(fd); return -4i64 }
    got = got + (r as usize)
  }
  let _c: i32 = close_fd(fd)
  got as i64
}

fn put_u16_be(dst: &mut [u8], off: usize, v: usize) -> () {
  dst[off] = ((v >> 8usize) & 255usize) as u8
  dst[off + 1usize] = (v & 255usize) as u8
}

fn get_u16_be(buf: &[u8], off: usize) -> usize {
  ((buf[off] as usize) << 8usize) | (buf[off + 1usize] as usize)
}

fn put_u32_be(dst: &mut [u8], off: usize, v: usize) -> () {
  dst[off] = ((v >> 24usize) & 255usize) as u8
  dst[off + 1usize] = ((v >> 16usize) & 255usize) as u8
  dst[off + 2usize] = ((v >> 8usize) & 255usize) as u8
  dst[off + 3usize] = (v & 255usize) as u8
}

fn get_u32_be(buf: &[u8], off: usize) -> usize {
  ((buf[off] as usize) << 24usize) |
  ((buf[off + 1usize] as usize) << 16usize) |
  ((buf[off + 2usize] as usize) << 8usize) |
  (buf[off + 3usize] as usize)
}

// ============================================================================
// 3. Variable Byte Integer, Topic Validation & Stateless Wildcard Matcher
// ============================================================================

fn varint_encoded_len(v: usize) -> usize {
  if v < 128usize { return 1usize }
  if v < 16384usize { return 2usize }
  if v < 2097152usize { return 3usize }
  4usize
}

fn encode_varint(dst: &mut [u8], pos: usize, cap: usize, val: usize) -> i32 {
  if val < 128usize {
    if pos >= cap { return ERR_CAPACITY }
    dst[pos] = val as u8
    return (pos + 1usize) as i32
  }
  if val < 16384usize {
    if pos + 2usize > cap { return ERR_CAPACITY }
    dst[pos] = ((val & 127usize) | 128usize) as u8
    dst[pos + 1usize] = (val >> 7usize) as u8
    return (pos + 2usize) as i32
  }
  if val > MAX_VARINT { return ERR_BAD_VARINT }
  let mut x: usize = val
  let mut p: usize = pos
  let mut done: bool = false
  while !done {
    if p >= cap { return ERR_CAPACITY }
    let mut b: u8 = (x & 127usize) as u8
    x = x >> 7usize
    if x > 0usize {
      b = b | 128u8
    } else {
      done = true
    }
    dst[p] = b
    p = p + 1usize
  }
  p as i32
}

// Strict canonical OASIS Variable Byte Integer decoder:
// - Rejects overlong / non-canonical encodings (e.g. 0x80 0x00, 0x81 0x00)
// - Rejects >4 bytes (continuation bit set on 4th byte)
// - Returns MQTT_INCOMPLETE if buffer ends mid-varint
fn decode_varint(buf: &[u8], pos: usize, end: usize, out: &mut [usize]) -> i32 {
  if pos >= end { return MQTT_INCOMPLETE }
  let b0: u8 = buf[pos]
  if b0 < 128u8 {
    out[0usize] = b0 as usize
    out[1usize] = pos + 1usize
    return MQTT_OK
  }
  if pos + 1usize >= end { return MQTT_INCOMPLETE }
  let b1: u8 = buf[pos + 1usize]
  if b1 == 0u8 { return ERR_BAD_VARINT }
  if b1 < 128u8 {
    out[0usize] = ((b0 & 127u8) as usize) | ((b1 as usize) << 7usize)
    out[1usize] = pos + 2usize
    return MQTT_OK
  }
  let mut mult: usize = 16384usize
  let mut val: usize = ((b0 & 127u8) as usize) | (((b1 & 127u8) as usize) << 7usize)
  let mut p: usize = pos + 2usize
  let mut i: usize = 2usize
  while i < 4usize {
    if p >= end { return MQTT_INCOMPLETE }
    let b: u8 = buf[p]
    p = p + 1usize
    if b == 0u8 {
      // Non-canonical overlong varint (trailing 0x00 byte)
      return ERR_BAD_VARINT
    }
    val = val + ((b & 127u8) as usize) * mult
    if (b & 128u8) == 0u8 {
      out[0usize] = val
      out[1usize] = p
      return MQTT_OK
    }
    if i == 3usize {
      // 4th byte still has continuation bit -> >4 bytes
      return ERR_BAD_VARINT
    }
    mult = mult * 128usize
    i = i + 1usize
  }
  ERR_BAD_VARINT
}

// Validate MQTT UTF-8 string bytes (no NUL 0x00, valid UTF-8 sequences, no surrogates)
fn validate_mqtt_utf8(buf: &[u8], off: usize, len: usize) -> i32 {
  let mut i: usize = 0usize
  while i < len {
    let b0: u8 = buf[off + i]
    if b0 == 0u8 { return ERR_BAD_UTF8 }
    if b0 < 128u8 {
      i = i + 1usize
    } else if (b0 & 224u8) == 192u8 {
      if i + 1usize >= len { return ERR_BAD_UTF8 }
      let b1: u8 = buf[off + i + 1usize]
      if (b1 & 192u8) != 128u8 { return ERR_BAD_UTF8 }
      let cp: u32 = (((b0 & 31u8) as u32) << 6u32) | ((b1 & 63u8) as u32)
      if cp < 128u32 { return ERR_BAD_UTF8 }
      i = i + 2usize
    } else if (b0 & 240u8) == 224u8 {
      if i + 2usize >= len { return ERR_BAD_UTF8 }
      let b1: u8 = buf[off + i + 1usize]
      let b2: u8 = buf[off + i + 2usize]
      if (b1 & 192u8) != 128u8 || (b2 & 192u8) != 128u8 { return ERR_BAD_UTF8 }
      let cp: u32 = (((b0 & 15u8) as u32) << 12u32) | (((b1 & 63u8) as u32) << 6u32) | ((b2 & 63u8) as u32)
      if cp < 2048u32 || (cp >= 55296u32 && cp <= 57343u32) { return ERR_BAD_UTF8 }
      i = i + 3usize
    } else if (b0 & 248u8) == 240u8 {
      if i + 3usize >= len { return ERR_BAD_UTF8 }
      let b1: u8 = buf[off + i + 1usize]
      let b2: u8 = buf[off + i + 2usize]
      let b3: u8 = buf[off + i + 3usize]
      if (b1 & 192u8) != 128u8 || (b2 & 192u8) != 128u8 || (b3 & 192u8) != 128u8 { return ERR_BAD_UTF8 }
      let cp: u32 = (((b0 & 7u8) as u32) << 18u32) | (((b1 & 63u8) as u32) << 12u32) | (((b2 & 63u8) as u32) << 6u32) | ((b3 & 63u8) as u32)
      if cp < 65536u32 || cp > 1114111u32 { return ERR_BAD_UTF8 }
      i = i + 4usize
    } else {
      return ERR_BAD_UTF8
    }
  }
  MQTT_OK
}

// Validate PUBLISH Topic Name (OASIS 4.7.1: non-empty unless alias, no '+' or '#', no NUL)
fn validate_topic_name(buf: &[u8], off: usize, len: usize, allow_empty: bool) -> i32 {
  if len == 0usize {
    if allow_empty { return MQTT_OK }
    return ERR_INVALID_TOPIC
  }
  let mut segs: usize = 1usize
  let mut has_non_ascii: bool = false
  let mut i: usize = 0usize
  while i < len {
    let b: u8 = buf[off + i]
    if b == 0u8 || b == 43u8 || b == 35u8 { return ERR_INVALID_TOPIC }
    if b == 47u8 { segs = segs + 1usize }
    else if b >= 128u8 { has_non_ascii = true }
    i = i + 1usize
  }
  if segs > MAX_TOPIC_SEGS { return ERR_CAPACITY }
  if has_non_ascii { return validate_mqtt_utf8(buf, off, len) }
  MQTT_OK
}

// Validate SUBSCRIBE/UNSUBSCRIBE Topic Filter (OASIS 4.7.1:
// - non-empty
// - '#' only as final char and either alone or preceded by '/'
// - '+' must occupy an entire level)
fn validate_topic_filter(buf: &[u8], off: usize, len: usize) -> i32 {
  if len == 0usize { return ERR_INVALID_TOPIC }
  let mut segs: usize = 1usize
  let mut has_non_ascii: bool = false
  let mut i: usize = 0usize
  while i < len {
    let b: u8 = buf[off + i]
    if b == 0u8 { return ERR_INVALID_TOPIC }
    if b == 47u8 {
      segs = segs + 1usize
    } else if b == 35u8 {
      // '#' must be last character and preceded by start or '/'
      if i + 1usize != len { return ERR_INVALID_TOPIC }
      if i > 0usize && buf[off + i - 1usize] != 47u8 { return ERR_INVALID_TOPIC }
    } else if b == 43u8 {
      // '+' must be alone in its segment
      if i > 0usize && buf[off + i - 1usize] != 47u8 { return ERR_INVALID_TOPIC }
      if i + 1usize < len && buf[off + i + 1usize] != 47u8 { return ERR_INVALID_TOPIC }
    } else if b >= 128u8 {
      has_non_ascii = true
    }
    i = i + 1usize
  }
  if segs > MAX_TOPIC_SEGS { return ERR_CAPACITY }
  if has_non_ascii { return validate_mqtt_utf8(buf, off, len) }
  MQTT_OK
}

// Split a topic/filter into segment [off, len] slices by '/' (k slashes -> k+1 segments)
fn split_topic_segs(
  buf: &[u8],
  off: usize,
  len: usize,
  seg_off: &mut [usize],
  seg_len: &mut [usize]
) -> usize {
  let mut n: usize = 0usize
  let mut start: usize = 0usize
  let mut i: usize = 0usize
  while i < len {
    if buf[off + i] == 47u8 {
      seg_off[n] = off + start
      seg_len[n] = i - start
      n = n + 1usize
      start = i + 1usize
    }
    i = i + 1usize
  }
  seg_off[n] = off + start
  seg_len[n] = len - start
  n + 1usize
}

// Exact OASIS stateless matcher (supports '+', '#', parent-level '/#', empty levels, $SYS isolation)
fn topic_matches_filter(
  fbuf: &[u8],
  foff: usize,
  flen: usize,
  tbuf: &[u8],
  toff: usize,
  tlen: usize
) -> bool {
  if flen == 0usize || tlen == 0usize { return false }
  // OASIS 4.7.2: Topics starting with '$' MUST NOT match leading '+' or '#'
  if tbuf[toff] == 36u8 {
    let fb0: u8 = fbuf[foff]
    if fb0 == 35u8 || fb0 == 43u8 { return false }
  }
  region tr {
    let mut f_off = alloc<usize>(32usize) in tr
    let mut f_len = alloc<usize>(32usize) in tr
    let mut t_off = alloc<usize>(32usize) in tr
    let mut t_len = alloc<usize>(32usize) in tr
    let fn_segs: usize = split_topic_segs(fbuf, foff, flen, f_off, f_len)
    let tn_segs: usize = split_topic_segs(tbuf, toff, tlen, t_off, t_len)

    let mut fi: usize = 0usize
    let mut ti: usize = 0usize
    while fi < fn_segs {
      let fl: usize = f_len[fi]
      let fo: usize = f_off[fi]
      // Multi-level wildcard '#' matches 0 or more remaining levels
      if fl == 1usize && fbuf[fo] == 35u8 {
        return true
      }
      if ti >= tn_segs {
        return false
      }
      if fl == 1usize && fbuf[fo] == 43u8 {
        // '+' matches any single level (including empty)
      } else {
        if !bytes_eq(fbuf, fo, fl, tbuf, t_off[ti], t_len[ti]) {
          return false
        }
      }
      fi = fi + 1usize
      ti = ti + 1usize
    }
    if ti == tn_segs {
      return true
    }
    false
  }
}

// Handle the parent-level case explicitly when fi < fn_segs and ti == tn_segs:
// Wait: in the loop above, if fi == fn_segs - 1 and f[fi] == "#", when ti == tn_segs it enters
// the loop, sees fbuf[fo] == 35u8 ('#'), and returns true immediately! That handles a/b matching a/b/#!

// ============================================================================
// 4. OASIS MQTT 3.1.1 & 5.0 Wire Codec (Properties, Decode, Encode, Streaming)
// ============================================================================

fn clear_pkt_meta(pm: &mut [usize]) -> ()
  requires pm.len() >= 40usize
{
  let mut i: usize = 0usize
  while i < PKT_META_LEN {
    pm[i] = 0usize
    i = i + 1usize
  }
}

fn read_utf8_field(buf: &[u8], pos: usize, end: usize, out: &mut [usize]) -> i32 {
  if pos + 2usize > end { return ERR_TRUNCATED }
  let slen: usize = get_u16_be(buf, pos)
  let soff: usize = pos + 2usize
  if soff + slen > end { return ERR_TRUNCATED }
  let vrc: i32 = validate_mqtt_utf8(buf, soff, slen)
  if vrc != MQTT_OK { return vrc }
  out[0usize] = soff
  out[1usize] = slen
  out[2usize] = soff + slen
  MQTT_OK
}

fn read_bin_field(buf: &[u8], pos: usize, end: usize, out: &mut [usize]) -> i32 {
  if pos + 2usize > end { return ERR_TRUNCATED }
  let blen: usize = get_u16_be(buf, pos)
  let boff: usize = pos + 2usize
  if boff + blen > end { return ERR_TRUNCATED }
  out[0usize] = boff
  out[1usize] = blen
  out[2usize] = boff + blen
  MQTT_OK
}

// Decode MQTT 5.0 Properties block starting at pos (within packet end)
fn decode_mqtt5_props(
  buf: &[u8],
  pos: usize,
  end: usize,
  pm: &mut [usize],
  up_koff: &mut [usize],
  up_klen: &mut [usize],
  up_voff: &mut [usize],
  up_vlen: &mut [usize],
  next_pos: &mut [usize]
) -> i32
  requires pm.len() >= 40usize
{
  if pos >= end { return ERR_TRUNCATED }
  let b0: u8 = buf[pos]
  if b0 == 0u8 {
    pm[37usize] = 1usize
    next_pos[0usize] = pos + 1usize
    return MQTT_OK
  }
  let mut plen: usize = 0usize
  let mut p: usize = 0usize
  if b0 < 128u8 {
    plen = b0 as usize
    p = pos + 1usize
  } else {
    let mut vi: [usize; 2] = [0usize, 0usize]
    let vrc: i32 = decode_varint(buf, pos, end, &mut vi)
    if vrc == MQTT_INCOMPLETE { return ERR_TRUNCATED }
    if vrc != MQTT_OK { return vrc }
    plen = vi[0usize]
    p = vi[1usize]
  }
  if p + plen > end { return ERR_TRUNCATED }
  let pend: usize = p + plen
  pm[37usize] = 1usize
  region fr {
  let mut f3 = alloc<usize>(3usize) in fr
  f3[0usize] = 0usize
  f3[1usize] = 0usize
  f3[2usize] = 0usize

  while p < pend {
    let pid: usize = buf[p] as usize
    p = p + 1usize
    if pid == PROP_PAYLOAD_FMT {
      if (pm[19usize] & PM_PAYLOAD_FMT) != 0usize { return ERR_BAD_PROP }
      if p >= pend { return ERR_TRUNCATED }
      let v: usize = buf[p] as usize
      if v > 1usize { return ERR_BAD_PROP }
      pm[20usize] = v
      pm[19usize] = pm[19usize] | PM_PAYLOAD_FMT
      p = p + 1usize
    } else if pid == PROP_MSG_EXPIRY {
      if (pm[19usize] & PM_MSG_EXPIRY) != 0usize { return ERR_BAD_PROP }
      if p + 4usize > pend { return ERR_TRUNCATED }
      pm[21usize] = get_u32_be(buf, p)
      pm[19usize] = pm[19usize] | PM_MSG_EXPIRY
      p = p + 4usize
    } else if pid == PROP_CONTENT_TYPE {
      if (pm[19usize] & PM_CONTENT_TYPE) != 0usize { return ERR_BAD_PROP }
      let rc: i32 = read_utf8_field(buf, p, pend, &mut f3)
      if rc != MQTT_OK { return rc }
      pm[33usize] = f3[0usize]
      pm[34usize] = f3[1usize]
      pm[19usize] = pm[19usize] | PM_CONTENT_TYPE
      p = f3[2usize]
    } else if pid == PROP_RESP_TOPIC {
      if (pm[19usize] & PM_RESP_TOPIC) != 0usize { return ERR_BAD_PROP }
      let rc: i32 = read_utf8_field(buf, p, pend, &mut f3)
      if rc != MQTT_OK { return rc }
      let trc: i32 = validate_topic_name(buf, f3[0usize], f3[1usize], false)
      if trc != MQTT_OK { return trc }
      pm[29usize] = f3[0usize]
      pm[30usize] = f3[1usize]
      pm[19usize] = pm[19usize] | PM_RESP_TOPIC
      p = f3[2usize]
    } else if pid == PROP_CORR_DATA {
      if (pm[19usize] & PM_CORR_DATA) != 0usize { return ERR_BAD_PROP }
      let rc: i32 = read_bin_field(buf, p, pend, &mut f3)
      if rc != MQTT_OK { return rc }
      pm[31usize] = f3[0usize]
      pm[32usize] = f3[1usize]
      pm[19usize] = pm[19usize] | PM_CORR_DATA
      p = f3[2usize]
    } else if pid == PROP_SUB_ID {
      if (pm[19usize] & PM_SUB_ID) != 0usize { return ERR_BAD_PROP }
      let mut vi: [usize; 2] = [0usize, 0usize]
      let svrc: i32 = decode_varint(buf, p, pend, &mut vi)
      if svrc == MQTT_INCOMPLETE { return ERR_TRUNCATED }
      if svrc != MQTT_OK { return svrc }
      if vi[0usize] == 0usize { return ERR_BAD_PROP }
      pm[23usize] = vi[0usize]
      pm[19usize] = pm[19usize] | PM_SUB_ID
      p = vi[1usize]
    } else if pid == PROP_SESSION_EXPIRY {
      if (pm[19usize] & PM_SESSION_EXPIRY) != 0usize { return ERR_BAD_PROP }
      if p + 4usize > pend { return ERR_TRUNCATED }
      pm[24usize] = get_u32_be(buf, p)
      pm[19usize] = pm[19usize] | PM_SESSION_EXPIRY
      p = p + 4usize
    } else if pid == PROP_WILL_DELAY {
      if (pm[19usize] & PM_WILL_DELAY) != 0usize { return ERR_BAD_PROP }
      if p + 4usize > pend { return ERR_TRUNCATED }
      pm[25usize] = get_u32_be(buf, p)
      pm[19usize] = pm[19usize] | PM_WILL_DELAY
      p = p + 4usize
    } else if pid == PROP_RECV_MAX {
      if (pm[19usize] & PM_RECV_MAX) != 0usize { return ERR_BAD_PROP }
      if p + 2usize > pend { return ERR_TRUNCATED }
      let rm: usize = get_u16_be(buf, p)
      if rm == 0usize { return ERR_BAD_PROP }
      pm[26usize] = rm
      pm[19usize] = pm[19usize] | PM_RECV_MAX
      p = p + 2usize
    } else if pid == PROP_TOPIC_ALIAS_MAX {
      if (pm[19usize] & PM_TOPIC_ALIAS_MAX) != 0usize { return ERR_BAD_PROP }
      if p + 2usize > pend { return ERR_TRUNCATED }
      pm[27usize] = get_u16_be(buf, p)
      pm[19usize] = pm[19usize] | PM_TOPIC_ALIAS_MAX
      p = p + 2usize
    } else if pid == PROP_TOPIC_ALIAS {
      if (pm[19usize] & PM_TOPIC_ALIAS) != 0usize { return ERR_BAD_PROP }
      if p + 2usize > pend { return ERR_TRUNCATED }
      let ta: usize = get_u16_be(buf, p)
      if ta == 0usize { return ERR_BAD_PROP }
      pm[22usize] = ta
      pm[19usize] = pm[19usize] | PM_TOPIC_ALIAS
      p = p + 2usize
    } else if pid == PROP_MAX_PKT_SIZE {
      if (pm[19usize] & PM_MAX_PKT_SIZE) != 0usize { return ERR_BAD_PROP }
      if p + 4usize > pend { return ERR_TRUNCATED }
      let max_ps: usize = get_u32_be(buf, p)
      if max_ps == 0usize { return ERR_BAD_PROP }
      pm[28usize] = max_ps
      pm[19usize] = pm[19usize] | PM_MAX_PKT_SIZE
      p = p + 4usize
    } else if pid == PROP_USER_PROP {
      let uc: usize = pm[35usize]
      if uc >= MAX_USER_PROPS { return ERR_CAPACITY }
      let rc1: i32 = read_utf8_field(buf, p, pend, &mut f3)
      if rc1 != MQTT_OK { return rc1 }
      up_koff[uc] = f3[0usize]
      up_klen[uc] = f3[1usize]
      p = f3[2usize]
      let rc2: i32 = read_utf8_field(buf, p, pend, &mut f3)
      if rc2 != MQTT_OK { return rc2 }
      up_voff[uc] = f3[0usize]
      up_vlen[uc] = f3[1usize]
      p = f3[2usize]
      pm[35usize] = uc + 1usize
    } else {
      return ERR_BAD_PROP
    }
  }
  next_pos[0usize] = pend
  MQTT_OK
  }
}

// Compute encoded byte length of MQTT 5.0 properties body (excluding length varint)
fn mqtt5_props_body_len(
  pm: &[usize],
  up_klen: &[usize],
  up_vlen: &[usize]
) -> usize
  requires pm.len() >= 40usize
{
  let mask: usize = pm[19usize]
  let uc: usize = pm[35usize]
  if mask == 0usize && uc == 0usize { return 0usize }
  let mut n: usize = 0usize
  if (mask & PM_PAYLOAD_FMT) != 0usize { n = n + 2usize }
  if (mask & PM_MSG_EXPIRY) != 0usize { n = n + 5usize }
  if (mask & PM_CONTENT_TYPE) != 0usize { n = n + 3usize + pm[34usize] }
  if (mask & PM_RESP_TOPIC) != 0usize { n = n + 3usize + pm[30usize] }
  if (mask & PM_CORR_DATA) != 0usize { n = n + 3usize + pm[32usize] }
  if (mask & PM_SUB_ID) != 0usize { n = n + 1usize + varint_encoded_len(pm[23usize]) }
  if (mask & PM_SESSION_EXPIRY) != 0usize { n = n + 5usize }
  if (mask & PM_WILL_DELAY) != 0usize { n = n + 5usize }
  if (mask & PM_RECV_MAX) != 0usize { n = n + 3usize }
  if (mask & PM_TOPIC_ALIAS_MAX) != 0usize { n = n + 3usize }
  if (mask & PM_TOPIC_ALIAS) != 0usize { n = n + 3usize }
  if (mask & PM_MAX_PKT_SIZE) != 0usize { n = n + 5usize }
  let mut i: usize = 0usize
  while i < uc {
    n = n + 5usize + up_klen[i] + up_vlen[i]
    i = i + 1usize
  }
  n
}

// Encode MQTT 5.0 properties block (varint len + properties)
fn encode_mqtt5_props_len(
  dst: &mut [u8],
  pos: usize,
  cap: usize,
  src: &[u8],
  pm: &[usize],
  up_koff: &[usize],
  up_klen: &[usize],
  up_voff: &[usize],
  up_vlen: &[usize],
  blen: usize
) -> i32
  requires pm.len() >= 40usize
{
  if blen == 0usize {
    if pos >= cap { return ERR_CAPACITY }
    dst[pos] = 0u8
    return (pos + 1usize) as i32
  }
  let p0: i32 = encode_varint(dst, pos, cap, blen)
  if p0 < 0i32 { return p0 }
  let mut p: usize = p0 as usize
  if p + blen > cap { return ERR_CAPACITY }
  let mask: usize = pm[19usize]
  if (mask & PM_PAYLOAD_FMT) != 0usize {
    dst[p] = PROP_PAYLOAD_FMT as u8
    dst[p + 1usize] = pm[20usize] as u8
    p = p + 2usize
  }
  if (mask & PM_MSG_EXPIRY) != 0usize {
    dst[p] = PROP_MSG_EXPIRY as u8
    put_u32_be(dst, p + 1usize, pm[21usize])
    p = p + 5usize
  }
  if (mask & PM_CONTENT_TYPE) != 0usize {
    dst[p] = PROP_CONTENT_TYPE as u8
    put_u16_be(dst, p + 1usize, pm[34usize])
    let _c: usize = copy_bytes(dst, p + 3usize, src, pm[33usize], pm[34usize])
    p = p + 3usize + pm[34usize]
  }
  if (mask & PM_RESP_TOPIC) != 0usize {
    dst[p] = PROP_RESP_TOPIC as u8
    put_u16_be(dst, p + 1usize, pm[30usize])
    let _c: usize = copy_bytes(dst, p + 3usize, src, pm[29usize], pm[30usize])
    p = p + 3usize + pm[30usize]
  }
  if (mask & PM_CORR_DATA) != 0usize {
    dst[p] = PROP_CORR_DATA as u8
    put_u16_be(dst, p + 1usize, pm[32usize])
    let _c: usize = copy_bytes(dst, p + 3usize, src, pm[31usize], pm[32usize])
    p = p + 3usize + pm[32usize]
  }
  if (mask & PM_SUB_ID) != 0usize {
    dst[p] = PROP_SUB_ID as u8
    let np: i32 = encode_varint(dst, p + 1usize, cap, pm[23usize])
    if np < 0i32 { return np }
    p = np as usize
  }
  if (mask & PM_SESSION_EXPIRY) != 0usize {
    dst[p] = PROP_SESSION_EXPIRY as u8
    put_u32_be(dst, p + 1usize, pm[24usize])
    p = p + 5usize
  }
  if (mask & PM_WILL_DELAY) != 0usize {
    dst[p] = PROP_WILL_DELAY as u8
    put_u32_be(dst, p + 1usize, pm[25usize])
    p = p + 5usize
  }
  if (mask & PM_RECV_MAX) != 0usize {
    dst[p] = PROP_RECV_MAX as u8
    put_u16_be(dst, p + 1usize, pm[26usize])
    p = p + 3usize
  }
  if (mask & PM_TOPIC_ALIAS_MAX) != 0usize {
    dst[p] = PROP_TOPIC_ALIAS_MAX as u8
    put_u16_be(dst, p + 1usize, pm[27usize])
    p = p + 3usize
  }
  if (mask & PM_TOPIC_ALIAS) != 0usize {
    dst[p] = PROP_TOPIC_ALIAS as u8
    put_u16_be(dst, p + 1usize, pm[22usize])
    p = p + 3usize
  }
  if (mask & PM_MAX_PKT_SIZE) != 0usize {
    dst[p] = PROP_MAX_PKT_SIZE as u8
    put_u32_be(dst, p + 1usize, pm[28usize])
    p = p + 5usize
  }
  let uc: usize = pm[35usize]
  let mut i: usize = 0usize
  while i < uc {
    dst[p] = PROP_USER_PROP as u8
    put_u16_be(dst, p + 1usize, up_klen[i])
    let _c1: usize = copy_bytes(dst, p + 3usize, src, up_koff[i], up_klen[i])
    p = p + 3usize + up_klen[i]
    put_u16_be(dst, p, up_vlen[i])
    let _c2: usize = copy_bytes(dst, p + 2usize, src, up_voff[i], up_vlen[i])
    p = p + 2usize + up_vlen[i]
    i = i + 1usize
  }
  p as i32
}

fn encode_mqtt5_props(
  dst: &mut [u8],
  pos: usize,
  cap: usize,
  src: &[u8],
  pm: &[usize],
  up_koff: &[usize],
  up_klen: &[usize],
  up_voff: &[usize],
  up_vlen: &[usize]
) -> i32
  requires pm.len() >= 40usize
{
  let blen: usize = mqtt5_props_body_len(pm, up_klen, up_vlen)
  encode_mqtt5_props_len(dst, pos, cap, src, pm, up_koff, up_klen, up_voff, up_vlen, blen)
}
// `proto_ver` is 4 (MQTT 3.1.1) or 5 (MQTT 5.0) for non-CONNECT packets.
// Returns MQTT_OK, MQTT_INCOMPLETE (need more bytes), or negative ERR_*.
fn decode_mqtt_packet(
  buf: &[u8],
  pos: usize,
  end: usize,
  proto_ver: usize,
  pm: &mut [usize],
  sub_off: &mut [usize],
  sub_len: &mut [usize],
  sub_opt: &mut [usize],
  up_koff: &mut [usize],
  up_klen: &mut [usize],
  up_voff: &mut [usize],
  up_vlen: &mut [usize]
) -> i32
  requires pm.len() >= 40usize
{
  if pos >= end { return MQTT_INCOMPLETE }
  let hdr: u8 = buf[pos]
  let ptype: usize = ((hdr >> 4u8) & 15u8) as usize
  let flags: usize = (hdr & 15u8) as usize
  if ptype == 0usize || ptype == 15usize {
    return ERR_BAD_PKT_TYPE
  }
  // Fixed header flags strict validation (OASIS Table 2.2)
  if ptype == PKT_PUBREL || ptype == PKT_SUBSCRIBE || ptype == PKT_UNSUBSCRIBE {
    if flags != 2usize { return ERR_BAD_FLAGS }
  } else if ptype == PKT_PUBLISH {
    let qos: usize = (flags >> 1usize) & 3usize
    if qos == 3usize { return ERR_BAD_QOS }
    if qos == 0usize && (flags & 8usize) != 0usize { return ERR_BAD_FLAGS }
  } else {
    if flags != 0usize { return ERR_BAD_FLAGS }
  }

  let mut rem_len: usize = 0usize
  let mut body_start: usize = 0usize
  if pos + 1usize >= end { return MQTT_INCOMPLETE }
  let b0: u8 = buf[pos + 1usize]
  if b0 < 128u8 {
    rem_len = b0 as usize
    body_start = pos + 2usize
  } else {
    let mut vi: [usize; 2] = [0usize, 0usize]
    let vrc: i32 = decode_varint(buf, pos + 1usize, end, &mut vi)
    if vrc != MQTT_OK { return vrc }
    rem_len = vi[0usize]
    body_start = vi[1usize]
  }
  if rem_len > MAX_PKT_BYTES { return ERR_CAPACITY }
  if body_start + rem_len > end { return MQTT_INCOMPLETE }
  let body_end: usize = body_start + rem_len

  if ptype == PKT_PUBLISH || ptype == PKT_PUBREL || ptype == PKT_PINGREQ || ptype == PKT_PINGRESP {
    pm[0usize] = ptype
    pm[1usize] = flags
    pm[2usize] = proto_ver
    pm[3usize] = body_end - pos
    pm[4usize] = 0usize
    pm[5usize] = 0usize
    pm[6usize] = 0usize
    pm[7usize] = 0usize
    pm[9usize] = 0usize
    pm[11usize] = 0usize
    pm[13usize] = 0usize
    pm[15usize] = 0usize
    pm[17usize] = 0usize
    pm[18usize] = 0usize
    pm[19usize] = 0usize
    pm[35usize] = 0usize
    pm[36usize] = 0usize
    pm[37usize] = 0usize
  } else {
    clear_pkt_meta(pm)
    pm[0usize] = ptype
    pm[1usize] = flags
    pm[2usize] = proto_ver
    pm[3usize] = body_end - pos
  }

  let mut p: usize = body_start
  region fr {
  let mut f3 = alloc<usize>(3usize) in fr
  f3[0usize] = 0usize
  f3[1usize] = 0usize
  f3[2usize] = 0usize
  let mut np1 = alloc<usize>(1usize) in fr
  np1[0usize] = 0usize

  if ptype == PKT_PUBLISH {
    let qos: usize = (flags >> 1usize) & 3usize
    if p + 2usize > body_end { return ERR_TRUNCATED }
    let t_len: usize = get_u16_be(buf, p)
    let t_off: usize = p + 2usize
    if t_off + t_len > body_end { return ERR_TRUNCATED }
    pm[8usize] = t_off
    pm[9usize] = t_len
    p = t_off + t_len
    if qos > 0usize {
      if p + 2usize > body_end { return ERR_TRUNCATED }
      let pid: usize = get_u16_be(buf, p)
      if pid == 0usize { return ERR_BAD_PKT_ID }
      pm[4usize] = pid
      p = p + 2usize
    }
    if proto_ver == MQTT_V50 {
      if p >= body_end { return ERR_TRUNCATED }
      if buf[p] == 0u8 {
        pm[37usize] = 1usize
        p = p + 1usize
      } else {
        let prc: i32 = decode_mqtt5_props(buf, p, body_end, pm, up_koff, up_klen, up_voff, up_vlen, np1)
        if prc != MQTT_OK { return prc }
        p = np1[0usize]
      }
    }
    let allow_empty: bool = (proto_ver == MQTT_V50) && ((pm[19usize] & PM_TOPIC_ALIAS) != 0usize)
    if t_len == 0usize {
      if !allow_empty { return ERR_INVALID_TOPIC }
    } else {
      let mut segs: usize = 1usize
      let mut has_non_ascii: bool = false
      let mut ti: usize = 0usize
      while ti < t_len {
        let tb: u8 = buf[t_off + ti]
        if tb == 0u8 { return ERR_BAD_UTF8 }
        if tb == 43u8 || tb == 35u8 { return ERR_INVALID_TOPIC }
        if tb == 47u8 { segs = segs + 1usize }
        else if tb >= 128u8 { has_non_ascii = true }
        ti = ti + 1usize
      }
      if has_non_ascii {
        let uvrc: i32 = validate_mqtt_utf8(buf, t_off, t_len)
        if uvrc != MQTT_OK { return uvrc }
      }
      if segs > MAX_TOPIC_SEGS { return ERR_CAPACITY }
    }
    pm[10usize] = p
    pm[11usize] = body_end - p
    return MQTT_OK
  }

  if ptype == PKT_PINGREQ || ptype == PKT_PINGRESP {
    if rem_len != 0usize { return ERR_TRUNCATED }
    return MQTT_OK
  }

  if ptype == PKT_PUBACK || ptype == PKT_PUBREC || ptype == PKT_PUBREL || ptype == PKT_PUBCOMP {
    if p + 2usize > body_end { return ERR_TRUNCATED }
    let pid: usize = get_u16_be(buf, p)
    if pid == 0usize { return ERR_BAD_PKT_ID }
    pm[4usize] = pid
    p = p + 2usize
    if proto_ver == MQTT_V311 {
      if p != body_end { return ERR_TRUNCATED }
      return MQTT_OK
    }
    // MQTT 5.0: Reason Code and Properties may be omitted if rc == 0x00 and no props
    if p < body_end {
      pm[5usize] = buf[p] as usize
      pm[36usize] = 1usize
      p = p + 1usize
      if p < body_end {
        let prc: i32 = decode_mqtt5_props(buf, p, body_end, pm, up_koff, up_klen, up_voff, up_vlen, np1)
        if prc != MQTT_OK { return prc }
        p = np1[0usize]
      }
    }
    if p != body_end { return ERR_TRUNCATED }
    return MQTT_OK
  }

  if ptype == PKT_CONNECT {
    let rc_pn: i32 = read_utf8_field(buf, p, body_end, &mut f3)
    if rc_pn != MQTT_OK { return ERR_BAD_PROTO }
    if f3[1usize] != 4usize ||
       buf[f3[0usize]] != 77u8 || buf[f3[0usize] + 1usize] != 81u8 ||
       buf[f3[0usize] + 2usize] != 84u8 || buf[f3[0usize] + 3usize] != 84u8 {
      return ERR_BAD_PROTO
    }
    p = f3[2usize]
    if p + 4usize > body_end { return ERR_TRUNCATED }
    let ver: usize = buf[p] as usize
    if ver != MQTT_V311 && ver != MQTT_V50 { return ERR_BAD_PROTO }
    pm[2usize] = ver
    let cflags: usize = buf[p + 1usize] as usize
    // Reserved bit 0 MUST be 0
    if (cflags & 1usize) != 0usize { return ERR_BAD_PROTO }
    let will_flag: bool = (cflags & 4usize) != 0usize
    let will_qos: usize = (cflags >> 3usize) & 3usize
    let will_ret: usize = (cflags >> 5usize) & 1usize
    if will_qos == 3usize { return ERR_BAD_QOS }
    if !will_flag && (will_qos != 0usize || will_ret != 0usize) { return ERR_BAD_PROTO }
    pm[6usize] = cflags
    pm[38usize] = will_qos
    pm[39usize] = will_ret
    pm[7usize] = get_u16_be(buf, p + 2usize)
    p = p + 4usize

    if ver == MQTT_V50 {
      let prc: i32 = decode_mqtt5_props(buf, p, body_end, pm, up_koff, up_klen, up_voff, up_vlen, np1)
      if prc != MQTT_OK { return prc }
      p = np1[0usize]
    }
    // Client Identifier
    let rc_cid: i32 = read_utf8_field(buf, p, body_end, &mut f3)
    if rc_cid != MQTT_OK { return rc_cid }
    pm[12usize] = f3[0usize]
    pm[13usize] = f3[1usize]
    p = f3[2usize]

    if will_flag {
      if ver == MQTT_V50 {
        // Will properties block (parsed into will_delay if present)
        let mut wvi: [usize; 2] = [0usize, 0usize]
        let wvrc: i32 = decode_varint(buf, p, body_end, &mut wvi)
        if wvrc == MQTT_INCOMPLETE { return ERR_TRUNCATED }
        if wvrc != MQTT_OK { return wvrc }
        let wplen: usize = wvi[0usize]
        let wpstart: usize = wvi[1usize]
        if wpstart + wplen > body_end { return ERR_TRUNCATED }
        let mut wp: usize = wpstart
        let wpend: usize = wpstart + wplen
        while wp < wpend {
          let wpid: usize = buf[wp] as usize
          wp = wp + 1usize
          if wpid == PROP_WILL_DELAY {
            if wp + 4usize > wpend { return ERR_TRUNCATED }
            pm[25usize] = get_u32_be(buf, wp)
            pm[19usize] = pm[19usize] | PM_WILL_DELAY
            wp = wp + 4usize
          } else {
            return ERR_BAD_PROP
          }
        }
        p = wpend
      }
      let rc_wt: i32 = read_utf8_field(buf, p, body_end, &mut f3)
      if rc_wt != MQTT_OK { return rc_wt }
      let trc: i32 = validate_topic_name(buf, f3[0usize], f3[1usize], false)
      if trc != MQTT_OK { return trc }
      pm[8usize] = f3[0usize]
      pm[9usize] = f3[1usize]
      p = f3[2usize]
      let rc_wp: i32 = read_bin_field(buf, p, body_end, &mut f3)
      if rc_wp != MQTT_OK { return rc_wp }
      pm[10usize] = f3[0usize]
      pm[11usize] = f3[1usize]
      p = f3[2usize]
    }
    if (cflags & 128usize) != 0usize {
      let rc_u: i32 = read_utf8_field(buf, p, body_end, &mut f3)
      if rc_u != MQTT_OK { return rc_u }
      pm[14usize] = f3[0usize]
      pm[15usize] = f3[1usize]
      p = f3[2usize]
    }
    if (cflags & 64usize) != 0usize {
      let rc_pw: i32 = read_bin_field(buf, p, body_end, &mut f3)
      if rc_pw != MQTT_OK { return rc_pw }
      pm[16usize] = f3[0usize]
      pm[17usize] = f3[1usize]
      p = f3[2usize]
    }
    if p != body_end { return ERR_TRUNCATED }
    return MQTT_OK
  }

  if ptype == PKT_CONNACK {
    if p + 2usize > body_end { return ERR_TRUNCATED }
    let ca_flags: usize = buf[p] as usize
    if (ca_flags & 254usize) != 0usize { return ERR_BAD_FLAGS }
    pm[6usize] = ca_flags
    pm[5usize] = buf[p + 1usize] as usize
    pm[36usize] = 1usize
    p = p + 2usize
    if proto_ver == MQTT_V50 {
      let prc: i32 = decode_mqtt5_props(buf, p, body_end, pm, up_koff, up_klen, up_voff, up_vlen, np1)
      if prc != MQTT_OK { return prc }
      p = np1[0usize]
    }
    if p != body_end { return ERR_TRUNCATED }
    return MQTT_OK
  }

  if ptype == PKT_SUBSCRIBE {
    if p + 2usize > body_end { return ERR_TRUNCATED }
    let pid: usize = get_u16_be(buf, p)
    if pid == 0usize { return ERR_BAD_PKT_ID }
    pm[4usize] = pid
    p = p + 2usize
    if proto_ver == MQTT_V50 {
      let prc: i32 = decode_mqtt5_props(buf, p, body_end, pm, up_koff, up_klen, up_voff, up_vlen, np1)
      if prc != MQTT_OK { return prc }
      p = np1[0usize]
    }
    if p >= body_end { return ERR_TRUNCATED }
    let mut cnt: usize = 0usize
    while p < body_end {
      if cnt >= MAX_SUB_ITEMS { return ERR_CAPACITY }
      let rc_f: i32 = read_utf8_field(buf, p, body_end, &mut f3)
      if rc_f != MQTT_OK { return rc_f }
      let vrc_f: i32 = validate_topic_filter(buf, f3[0usize], f3[1usize])
      if vrc_f != MQTT_OK { return vrc_f }
      p = f3[2usize]
      if p >= body_end { return ERR_TRUNCATED }
      let opts: usize = buf[p] as usize
      p = p + 1usize
      if (opts & 3usize) == 3usize { return ERR_BAD_QOS }
      if proto_ver == MQTT_V311 && (opts & 252usize) != 0usize { return ERR_BAD_FLAGS }
      if proto_ver == MQTT_V50 && (opts & 192usize) != 0usize { return ERR_BAD_FLAGS }
      sub_off[cnt] = f3[0usize]
      sub_len[cnt] = f3[1usize]
      sub_opt[cnt] = opts
      cnt = cnt + 1usize
    }
    pm[18usize] = cnt
    return MQTT_OK
  }

  if ptype == PKT_SUBACK {
    if p + 2usize > body_end { return ERR_TRUNCATED }
    let pid: usize = get_u16_be(buf, p)
    if pid == 0usize { return ERR_BAD_PKT_ID }
    pm[4usize] = pid
    p = p + 2usize
    if proto_ver == MQTT_V50 {
      let prc: i32 = decode_mqtt5_props(buf, p, body_end, pm, up_koff, up_klen, up_voff, up_vlen, np1)
      if prc != MQTT_OK { return prc }
      p = np1[0usize]
    }
    if p >= body_end { return ERR_TRUNCATED }
    let mut cnt: usize = 0usize
    while p < body_end {
      if cnt >= MAX_SUB_ITEMS { return ERR_CAPACITY }
      sub_opt[cnt] = buf[p] as usize
      p = p + 1usize
      cnt = cnt + 1usize
    }
    pm[18usize] = cnt
    return MQTT_OK
  }

  if ptype == PKT_UNSUBSCRIBE {
    if p + 2usize > body_end { return ERR_TRUNCATED }
    let pid: usize = get_u16_be(buf, p)
    if pid == 0usize { return ERR_BAD_PKT_ID }
    pm[4usize] = pid
    p = p + 2usize
    if proto_ver == MQTT_V50 {
      let prc: i32 = decode_mqtt5_props(buf, p, body_end, pm, up_koff, up_klen, up_voff, up_vlen, np1)
      if prc != MQTT_OK { return prc }
      p = np1[0usize]
    }
    if p >= body_end { return ERR_TRUNCATED }
    let mut cnt: usize = 0usize
    while p < body_end {
      if cnt >= MAX_SUB_ITEMS { return ERR_CAPACITY }
      let rc_f: i32 = read_utf8_field(buf, p, body_end, &mut f3)
      if rc_f != MQTT_OK { return rc_f }
      let vrc_f: i32 = validate_topic_filter(buf, f3[0usize], f3[1usize])
      if vrc_f != MQTT_OK { return vrc_f }
      p = f3[2usize]
      sub_off[cnt] = f3[0usize]
      sub_len[cnt] = f3[1usize]
      sub_opt[cnt] = 0usize
      cnt = cnt + 1usize
    }
    pm[18usize] = cnt
    return MQTT_OK
  }

  if ptype == PKT_UNSUBACK {
    if p + 2usize > body_end { return ERR_TRUNCATED }
    let pid: usize = get_u16_be(buf, p)
    if pid == 0usize { return ERR_BAD_PKT_ID }
    pm[4usize] = pid
    p = p + 2usize
    if proto_ver == MQTT_V311 {
      if p != body_end { return ERR_TRUNCATED }
      return MQTT_OK
    }
    let prc: i32 = decode_mqtt5_props(buf, p, body_end, pm, up_koff, up_klen, up_voff, up_vlen, np1)
    if prc != MQTT_OK { return prc }
    p = np1[0usize]
    if p >= body_end { return ERR_TRUNCATED }
    let mut cnt: usize = 0usize
    while p < body_end {
      if cnt >= MAX_SUB_ITEMS { return ERR_CAPACITY }
      sub_opt[cnt] = buf[p] as usize
      p = p + 1usize
      cnt = cnt + 1usize
    }
    pm[18usize] = cnt
    return MQTT_OK
  }

  if ptype == PKT_PINGREQ || ptype == PKT_PINGRESP {
    if rem_len != 0usize { return ERR_TRUNCATED }
    return MQTT_OK
  }

  if ptype == PKT_DISCONNECT {
    if proto_ver == MQTT_V311 {
      if rem_len != 0usize { return ERR_TRUNCATED }
      return MQTT_OK
    }
    if p < body_end {
      pm[5usize] = buf[p] as usize
      pm[36usize] = 1usize
      p = p + 1usize
      if p < body_end {
        let prc: i32 = decode_mqtt5_props(buf, p, body_end, pm, up_koff, up_klen, up_voff, up_vlen, np1)
        if prc != MQTT_OK { return prc }
        p = np1[0usize]
      }
    }
    if p != body_end { return ERR_TRUNCATED }
    return MQTT_OK
  }

  ERR_BAD_PKT_TYPE
  }
}

// Encode a decoded packet back to exact OASIS MQTT 3.1.1 / 5.0 wire bytes
fn encode_mqtt_packet(
  dst: &mut [u8],
  pos: usize,
  cap: usize,
  src: &[u8],
  pm: &[usize],
  sub_off: &[usize],
  sub_len: &[usize],
  sub_opt: &[usize],
  up_koff: &[usize],
  up_klen: &[usize],
  up_voff: &[usize],
  up_vlen: &[usize]
) -> i32
  requires pm.len() >= 40usize
{
  let ptype: usize = pm[0usize]
  let flags: usize = pm[1usize]
  let ver: usize = pm[2usize]

  // Fast single-pass paths for the hottest fixed-size control packets
  if ptype == PKT_PINGREQ || ptype == PKT_PINGRESP {
    if pos + 2usize > cap { return ERR_CAPACITY }
    dst[pos] = ((ptype << 4usize) | (flags & 15usize)) as u8
    dst[pos + 1usize] = 0u8
    return (pos + 2usize) as i32
  }
  if (ptype == PKT_PUBACK || ptype == PKT_PUBREC || ptype == PKT_PUBREL || ptype == PKT_PUBCOMP) &&
     (ver != MQTT_V50 || (pm[36usize] == 0usize && pm[37usize] == 0usize && pm[5usize] == 0usize && pm[19usize] == 0usize && pm[35usize] == 0usize)) {
    if pos + 4usize > cap { return ERR_CAPACITY }
    dst[pos] = ((ptype << 4usize) | (flags & 15usize)) as u8
    dst[pos + 1usize] = 2u8
    put_u16_be(dst, pos + 2usize, pm[4usize])
    return (pos + 4usize) as i32
  }

  // Compute remaining length directly, then write!
  let mut rem_len: usize = 0usize
  let prop_body: usize = if ver == MQTT_V50 { mqtt5_props_body_len(pm, up_klen, up_vlen) } else { 0usize }
  let prop_total: usize = if prop_body == 0usize { 1usize } else { varint_encoded_len(prop_body) + prop_body }

  if ptype == PKT_PUBLISH {
    let qos: usize = (flags >> 1usize) & 3usize
    rem_len = 2usize + pm[9usize] + (if qos > 0usize { 2usize } else { 0usize }) + pm[11usize]
    if ver == MQTT_V50 { rem_len = rem_len + prop_total }
    let hdr_len: usize = 1usize + (if rem_len < 128usize { 1usize } else { varint_encoded_len(rem_len) })
    if pos + hdr_len + rem_len > cap { return ERR_CAPACITY }
    dst[pos] = ((ptype << 4usize) | (flags & 15usize)) as u8
    let mut p: usize = pos + 1usize
    if rem_len < 128usize {
      dst[p] = rem_len as u8
      p = p + 1usize
    } else {
      let p1: i32 = encode_varint(dst, p, cap, rem_len)
      if p1 < 0i32 { return p1 }
      p = p1 as usize
    }
    let tlen: usize = pm[9usize]
    put_u16_be(dst, p, tlen)
    let _c1: usize = copy_bytes(dst, p + 2usize, src, pm[8usize], tlen)
    p = p + 2usize + tlen
    if qos > 0usize {
      put_u16_be(dst, p, pm[4usize])
      p = p + 2usize
    }
    if ver == MQTT_V50 {
      if prop_body == 0usize {
        dst[p] = 0u8
        p = p + 1usize
      } else {
        let np: i32 = encode_mqtt5_props_len(dst, p, cap, src, pm, up_koff, up_klen, up_voff, up_vlen, prop_body)
        if np < 0i32 { return np }
        p = np as usize
      }
    }
    let plen: usize = pm[11usize]
    let _c2: usize = copy_bytes(dst, p, src, pm[10usize], plen)
    return (p + plen) as i32
  }

  if ptype == PKT_CONNECT {
    // 2+4("MQTT") + 1(ver) + 1(flags) + 2(keepalive) = 10
    rem_len = 10usize + 2usize + pm[13usize]
    if ver == MQTT_V50 {
      // CONNECT properties (exclude WILL_DELAY from connect props if will_flag set)
      let mut cmask: usize = pm[19usize]
      let has_wd: bool = (cmask & PM_WILL_DELAY) != 0usize
      let c_prop_body: usize = if has_wd { prop_body - 5usize } else { prop_body }
      rem_len = rem_len + varint_encoded_len(c_prop_body) + c_prop_body
    }
    let cflags: usize = pm[6usize]
    if (cflags & 4usize) != 0usize {
      if ver == MQTT_V50 {
        let wp_body: usize = if (pm[19usize] & PM_WILL_DELAY) != 0usize { 5usize } else { 0usize }
        rem_len = rem_len + varint_encoded_len(wp_body) + wp_body
      }
      rem_len = rem_len + 2usize + pm[9usize] + 2usize + pm[11usize]
    }
    if (cflags & 128usize) != 0usize { rem_len = rem_len + 2usize + pm[15usize] }
    if (cflags & 64usize) != 0usize { rem_len = rem_len + 2usize + pm[17usize] }
  } else if ptype == PKT_CONNACK {
    rem_len = 2usize
    if ver == MQTT_V50 { rem_len = rem_len + prop_total }
  } else if ptype == PKT_PUBACK || ptype == PKT_PUBREC || ptype == PKT_PUBREL || ptype == PKT_PUBCOMP {
    rem_len = 2usize
    if ver == MQTT_V50 && (pm[36usize] != 0usize || pm[37usize] != 0usize || pm[5usize] != 0usize || prop_body > 0usize) {
      rem_len = rem_len + 1usize
      if pm[37usize] != 0usize || prop_body > 0usize {
        rem_len = rem_len + prop_total
      }
    }
  } else if ptype == PKT_SUBSCRIBE {
    rem_len = 2usize + (if ver == MQTT_V50 { prop_total } else { 0usize })
    let mut i: usize = 0usize
    while i < pm[18usize] {
      rem_len = rem_len + 2usize + sub_len[i] + 1usize
      i = i + 1usize
    }
  } else if ptype == PKT_SUBACK {
    rem_len = 2usize + (if ver == MQTT_V50 { prop_total } else { 0usize }) + pm[18usize]
  } else if ptype == PKT_UNSUBSCRIBE {
    rem_len = 2usize + (if ver == MQTT_V50 { prop_total } else { 0usize })
    let mut i: usize = 0usize
    while i < pm[18usize] {
      rem_len = rem_len + 2usize + sub_len[i]
      i = i + 1usize
    }
  } else if ptype == PKT_UNSUBACK {
    rem_len = 2usize + (if ver == MQTT_V50 { prop_total + pm[18usize] } else { 0usize })
  } else if ptype == PKT_PINGREQ || ptype == PKT_PINGRESP {
    rem_len = 0usize
  } else if ptype == PKT_DISCONNECT {
    rem_len = 0usize
    if ver == MQTT_V50 && (pm[36usize] != 0usize || pm[37usize] != 0usize || pm[5usize] != 0usize || prop_body > 0usize) {
      rem_len = 1usize
      if pm[37usize] != 0usize || prop_body > 0usize {
        rem_len = rem_len + prop_total
      }
    }
  } else {
    return ERR_BAD_PKT_TYPE
  }

  let hdr_len: usize = 1usize + varint_encoded_len(rem_len)
  if pos + hdr_len + rem_len > cap { return ERR_CAPACITY }

  dst[pos] = ((ptype << 4usize) | (flags & 15usize)) as u8
  let mut p: usize = pos + 1usize
  if rem_len < 128usize {
    dst[p] = rem_len as u8
    p = p + 1usize
  } else {
    let p1: i32 = encode_varint(dst, p, cap, rem_len)
    if p1 < 0i32 { return p1 }
    p = p1 as usize
  }

  if ptype == PKT_CONNECT {
    put_u16_be(dst, p, 4usize)
    dst[p + 2usize] = 77u8; dst[p + 3usize] = 81u8; dst[p + 4usize] = 84u8; dst[p + 5usize] = 84u8
    dst[p + 6usize] = ver as u8
    dst[p + 7usize] = pm[6usize] as u8
    put_u16_be(dst, p + 8usize, pm[7usize])
    p = p + 10usize
    if ver == MQTT_V50 {
      // Encode connect properties without WILL_DELAY
      region cr {
        let mut cpm = alloc<usize>(40usize) in cr
        for k in 0usize..PKT_META_LEN { cpm[k] = pm[k] }
        cpm[M_PROP_MASK] = pm[19usize] & (4095usize ^ PM_WILL_DELAY)
        let np: i32 = encode_mqtt5_props(dst, p, cap, src, cpm, up_koff, up_klen, up_voff, up_vlen)
        if np < 0i32 { return np }
        p = np as usize
      }
    }
    put_u16_be(dst, p, pm[13usize])
    let _c0: usize = copy_bytes(dst, p + 2usize, src, pm[12usize], pm[13usize])
    p = p + 2usize + pm[13usize]
    let cflags: usize = pm[6usize]
    if (cflags & 4usize) != 0usize {
      if ver == MQTT_V50 {
        if (pm[19usize] & PM_WILL_DELAY) != 0usize {
          dst[p] = 5u8
          dst[p + 1usize] = PROP_WILL_DELAY as u8
          put_u32_be(dst, p + 2usize, pm[25usize])
          p = p + 6usize
        } else {
          dst[p] = 0u8
          p = p + 1usize
        }
      }
      put_u16_be(dst, p, pm[9usize])
      let _c1: usize = copy_bytes(dst, p + 2usize, src, pm[8usize], pm[9usize])
      p = p + 2usize + pm[9usize]
      put_u16_be(dst, p, pm[11usize])
      let _c2: usize = copy_bytes(dst, p + 2usize, src, pm[10usize], pm[11usize])
      p = p + 2usize + pm[11usize]
    }
    if (cflags & 128usize) != 0usize {
      put_u16_be(dst, p, pm[15usize])
      let _c3: usize = copy_bytes(dst, p + 2usize, src, pm[14usize], pm[15usize])
      p = p + 2usize + pm[15usize]
    }
    if (cflags & 64usize) != 0usize {
      put_u16_be(dst, p, pm[17usize])
      let _c4: usize = copy_bytes(dst, p + 2usize, src, pm[16usize], pm[17usize])
      p = p + 2usize + pm[17usize]
    }
    return p as i32
  }

  if ptype == PKT_CONNACK {
    dst[p] = pm[6usize] as u8
    dst[p + 1usize] = pm[5usize] as u8
    p = p + 2usize
    if ver == MQTT_V50 {
      let np: i32 = encode_mqtt5_props(dst, p, cap, src, pm, up_koff, up_klen, up_voff, up_vlen)
      if np < 0i32 { return np }
      p = np as usize
    }
    return p as i32
  }

  if ptype == PKT_PUBACK || ptype == PKT_PUBREC || ptype == PKT_PUBREL || ptype == PKT_PUBCOMP {
    put_u16_be(dst, p, pm[4usize])
    p = p + 2usize
    if ver == MQTT_V50 && (pm[36usize] != 0usize || pm[37usize] != 0usize || pm[5usize] != 0usize || prop_body > 0usize) {
      dst[p] = pm[5usize] as u8
      p = p + 1usize
      if pm[37usize] != 0usize || prop_body > 0usize {
        let np: i32 = encode_mqtt5_props(dst, p, cap, src, pm, up_koff, up_klen, up_voff, up_vlen)
        if np < 0i32 { return np }
        p = np as usize
      }
    }
    return p as i32
  }

  if ptype == PKT_SUBSCRIBE {
    put_u16_be(dst, p, pm[4usize])
    p = p + 2usize
    if ver == MQTT_V50 {
      let np: i32 = encode_mqtt5_props(dst, p, cap, src, pm, up_koff, up_klen, up_voff, up_vlen)
      if np < 0i32 { return np }
      p = np as usize
    }
    let mut i: usize = 0usize
    while i < pm[18usize] {
      put_u16_be(dst, p, sub_len[i])
      let _c: usize = copy_bytes(dst, p + 2usize, src, sub_off[i], sub_len[i])
      p = p + 2usize + sub_len[i]
      dst[p] = sub_opt[i] as u8
      p = p + 1usize
      i = i + 1usize
    }
    return p as i32
  }

  if ptype == PKT_SUBACK {
    put_u16_be(dst, p, pm[4usize])
    p = p + 2usize
    if ver == MQTT_V50 {
      let np: i32 = encode_mqtt5_props(dst, p, cap, src, pm, up_koff, up_klen, up_voff, up_vlen)
      if np < 0i32 { return np }
      p = np as usize
    }
    let mut i: usize = 0usize
    while i < pm[18usize] {
      dst[p] = sub_opt[i] as u8
      p = p + 1usize
      i = i + 1usize
    }
    return p as i32
  }

  if ptype == PKT_UNSUBSCRIBE {
    put_u16_be(dst, p, pm[4usize])
    p = p + 2usize
    if ver == MQTT_V50 {
      let np: i32 = encode_mqtt5_props(dst, p, cap, src, pm, up_koff, up_klen, up_voff, up_vlen)
      if np < 0i32 { return np }
      p = np as usize
    }
    let mut i: usize = 0usize
    while i < pm[18usize] {
      put_u16_be(dst, p, sub_len[i])
      let _c: usize = copy_bytes(dst, p + 2usize, src, sub_off[i], sub_len[i])
      p = p + 2usize + sub_len[i]
      i = i + 1usize
    }
    return p as i32
  }

  if ptype == PKT_UNSUBACK {
    put_u16_be(dst, p, pm[4usize])
    p = p + 2usize
    if ver == MQTT_V50 {
      let np: i32 = encode_mqtt5_props(dst, p, cap, src, pm, up_koff, up_klen, up_voff, up_vlen)
      if np < 0i32 { return np }
      p = np as usize
      let mut i: usize = 0usize
      while i < pm[18usize] {
        dst[p] = sub_opt[i] as u8
        p = p + 1usize
        i = i + 1usize
      }
    }
    return p as i32
  }

  if ptype == PKT_PINGREQ || ptype == PKT_PINGRESP {
    return p as i32
  }

  if ptype == PKT_DISCONNECT {
    if ver == MQTT_V50 && (pm[36usize] != 0usize || pm[37usize] != 0usize || pm[5usize] != 0usize || prop_body > 0usize) {
      dst[p] = pm[5usize] as u8
      p = p + 1usize
      if pm[37usize] != 0usize || prop_body > 0usize {
        let np: i32 = encode_mqtt5_props(dst, p, cap, src, pm, up_koff, up_klen, up_voff, up_vlen)
        if np < 0i32 { return np }
        p = np as usize
      }
    }
    return p as i32
  }

  ERR_BAD_PKT_TYPE
}

// Canonical semantic hash of a decoded packet
fn hash_decoded_packet(
  h0: u64,
  buf: &[u8],
  pm: &[usize],
  sub_off: &[usize],
  sub_len: &[usize],
  sub_opt: &[usize],
  up_koff: &[usize],
  up_klen: &[usize],
  up_voff: &[usize],
  up_vlen: &[usize]
) -> u64
  requires pm.len() >= 40usize
{
  let mut h: u64 = h0
  h = fnv_u64(h, pm[0usize] as u64)
  h = fnv_u64(h, pm[1usize] as u64)
  h = fnv_u64(h, pm[2usize] as u64)
  h = fnv_u64(h, pm[4usize] as u64)
  h = fnv_u64(h, pm[5usize] as u64)
  h = fnv_u64(h, pm[6usize] as u64)
  h = fnv_u64(h, pm[7usize] as u64)
  h = fnv_u64(h, pm[19usize] as u64)
  h = fnv_slice(h, buf, pm[8usize], pm[9usize])
  h = fnv_slice(h, buf, pm[10usize], pm[11usize])
  h = fnv_slice(h, buf, pm[12usize], pm[13usize])
  h = fnv_slice(h, buf, pm[14usize], pm[15usize])
  h = fnv_slice(h, buf, pm[16usize], pm[17usize])
  if (pm[19usize] & PM_PAYLOAD_FMT) != 0usize { h = fnv_u64(h, pm[20usize] as u64) }
  if (pm[19usize] & PM_MSG_EXPIRY) != 0usize { h = fnv_u64(h, pm[21usize] as u64) }
  if (pm[19usize] & PM_TOPIC_ALIAS) != 0usize { h = fnv_u64(h, pm[22usize] as u64) }
  if (pm[19usize] & PM_SUB_ID) != 0usize { h = fnv_u64(h, pm[23usize] as u64) }
  if (pm[19usize] & PM_SESSION_EXPIRY) != 0usize { h = fnv_u64(h, pm[24usize] as u64) }
  if (pm[19usize] & PM_WILL_DELAY) != 0usize { h = fnv_u64(h, pm[25usize] as u64) }
  if (pm[19usize] & PM_RECV_MAX) != 0usize { h = fnv_u64(h, pm[26usize] as u64) }
  if (pm[19usize] & PM_TOPIC_ALIAS_MAX) != 0usize { h = fnv_u64(h, pm[27usize] as u64) }
  if (pm[19usize] & PM_MAX_PKT_SIZE) != 0usize { h = fnv_u64(h, pm[28usize] as u64) }
  if (pm[19usize] & PM_RESP_TOPIC) != 0usize { h = fnv_slice(h, buf, pm[29usize], pm[30usize]) }
  if (pm[19usize] & PM_CORR_DATA) != 0usize { h = fnv_slice(h, buf, pm[31usize], pm[32usize]) }
  if (pm[19usize] & PM_CONTENT_TYPE) != 0usize { h = fnv_slice(h, buf, pm[33usize], pm[34usize]) }
  let mut i: usize = 0usize
  let is_sub_names: bool = pm[0usize] == PKT_SUBSCRIBE || pm[0usize] == PKT_UNSUBSCRIBE
  while i < pm[18usize] {
    if is_sub_names {
      h = fnv_slice(h, buf, sub_off[i], sub_len[i])
    }
    h = fnv_u64(h, sub_opt[i] as u64)
    i = i + 1usize
  }
  let mut u: usize = 0usize
  while u < pm[35usize] {
    h = fnv_slice(h, buf, up_koff[u], up_klen[u])
    h = fnv_slice(h, buf, up_voff[u], up_vlen[u])
    u = u + 1usize
  }
  h
}

// Chunk-split streaming decoder across arbitrary chunk boundaries
fn stream_decode_chunked(
  data: &[u8],
  dlen: usize,
  chunk_sz: usize,
  init_ver: usize,
  stage: &mut [u8],
  stage_cap: usize,
  pm: &mut [usize],
  sub_off: &mut [usize],
  sub_len: &mut [usize],
  sub_opt: &mut [usize],
  up_koff: &mut [usize],
  up_klen: &mut [usize],
  up_voff: &mut [usize],
  up_vlen: &mut [usize],
  stats: &mut [u64]
) -> i32
  requires pm.len() >= 40usize
{
  let csz: usize = if chunk_sz == 0usize { 1usize } else { chunk_sz }
  let mut in_pos: usize = 0usize
  let mut s_len: usize = 0usize
  let mut cur_ver: usize = init_ver
  let mut pkts: u64 = 0u64
  let mut dig: u64 = FNV_OFFSET

  while in_pos < dlen {
    let take: usize = if dlen - in_pos < csz { dlen - in_pos } else { csz }
    if s_len + take > stage_cap { return ERR_CAPACITY }
    let _c: usize = copy_bytes(stage, s_len, data, in_pos, take)
    s_len = s_len + take
    in_pos = in_pos + take

    let mut consumed: usize = 0usize
    let mut keep_going: bool = true
    while keep_going && consumed < s_len {
      let rc: i32 = decode_mqtt_packet(
        stage, consumed, s_len, cur_ver, pm,
        sub_off, sub_len, sub_opt, up_koff, up_klen, up_voff, up_vlen
      )
      if rc == MQTT_INCOMPLETE {
        keep_going = false
      } else if rc != MQTT_OK {
        return rc
      } else {
        if pm[0usize] == PKT_CONNECT {
          cur_ver = pm[2usize]
        }
        dig = hash_decoded_packet(dig, stage, pm, sub_off, sub_len, sub_opt, up_koff, up_klen, up_voff, up_vlen)
        pkts = pkts + 1u64
        consumed = consumed + pm[3usize]
      }
    }
    if consumed > 0usize {
      let rem: usize = s_len - consumed
      let mut k: usize = 0usize
      while k < rem {
        stage[k] = stage[consumed + k]
        k = k + 1usize
      }
      s_len = rem
    }
  }
  if s_len != 0usize {
    return ERR_TRUNCATED
  }
  stats[0usize] = pkts
  stats[1usize] = dig
  MQTT_OK
}

// ============================================================================
// 5. High-Speed Flat-Arena Topic Wildcard Trie (+, #, $SYS Isolation)
// ============================================================================

fn trie_init(
  t_meta: &mut [usize],
  t_plus: &mut [i32],
  t_exact_head: &mut [i32],
  t_hash_head: &mut [i32],
  e_used: &mut [u8],
  e_hash: &mut [u64]
) -> ()
  requires t_plus.len() >= 3usize
{
  t_meta[0usize] = 1usize // node 0 = root
  t_meta[1usize] = 0usize // seg_pool_used
  t_meta[2usize] = 0usize // sub_cnt
  t_meta[3usize] = 0usize // edge_cnt
  t_plus[0usize] = -1i32
  t_plus[1usize] = -1i32
  t_plus[2usize] = -1i32
  let mut i: usize = 0usize
  while i < TRIE_EDGE_CAP {
    e_used[i] = 0u8
    e_hash[i << 1usize] = 0u64
    i = i + 1usize
  }
}

fn trie_seg_hash(buf: &[u8], off: usize, len: usize) -> u64 {
  let mut h: u64 = FNV_OFFSET
  let mut i: usize = 0usize
  while i < len {
    h = wrapping_mul(h ^ (buf[off + i] as u64), FNV_PRIME)
    i = i + 1usize
  }
  h
}

fn trie_mix_hash(parent: usize, sh: u64) -> u64 {
  let h: u64 = (wrapping_mul(parent as u64, 11400714819323198485u64)) ^ sh
  // Bits 32..34 == 0 marks hashed long-segment (>4B) keys; bit 0 == 1 guarantees non-zero sentinel.
  ((h ^ (h >> 32u64)) & 18446744043645009919u64) | 1u64
}

fn trie_pack4(buf: &[u8], off: usize, len: usize) -> usize {
  if len == 0usize { return 0usize }
  let mut p: usize = buf[off] as usize
  if len > 1usize { p = p | ((buf[off + 1usize] as usize) << 8usize) }
  if len > 2usize { p = p | ((buf[off + 2usize] as usize) << 16usize) }
  if len > 3usize { p = p | ((buf[off + 3usize] as usize) << 24usize) }
  p
}

// Disjoint 64-bit key for short segments (len <= 4):
//   bits  0..31: packed segment bytes (exact, collision-free)
//   bits 32..34: tag (1..4 = len, 5 = empty len==0; 0 reserved for len > 4)
//   bits 35..63: parent node id (up to 536M nodes)
fn trie_short_key(parent: usize, len: usize, p4: usize) -> u64 {
  let tag: u64 = if len == 0usize { 5u64 } else { len as u64 }
  ((parent as u64) << 35u64) | (tag << 32u64) | (p4 as u64)
}

fn trie_edge_hash(parent: usize, buf: &[u8], off: usize, len: usize) -> u64 {
  if len <= 4usize {
    return trie_short_key(parent, len, trie_pack4(buf, off, len))
  }
  trie_mix_hash(parent, trie_seg_hash(buf, off, len))
}

fn trie_find_child_key(
  parent: usize,
  key: u64,
  buf: &[u8],
  off: usize,
  len: usize,
  e_parent: &[usize],
  e_hash: &[u64],
  e_soff: &[usize],
  e_slen: &[usize],
  _e_child: &[i32],
  seg_pool: &[u8]
) -> i32
  requires e_hash.len() >= 131072usize && e_parent.len() >= 65536usize && e_slen.len() >= 65536usize && e_soff.len() >= 65536usize
{
  let mut slot: usize = ((wrapping_mul(key, 11400714819323198485u64)) >> 48u64) as usize
  let mut step: usize = 0usize
  if len <= 4usize {
    // 1-cache-line interleaved (key, child) lookup: zero e_parent/e_slen/e_child/seg_pool miss!
    while step < TRIE_EDGE_CAP {
      let base: usize = slot << 1usize
      let eh: u64 = e_hash[base]
      if eh == 0u64 { return -1i32 }
      if eh == key { return e_hash[base + 1usize] as i32 }
      slot = (slot + 1usize) & 65535usize
      step = step + 1usize
    }
    return -1i32
  }
  let want_meta_hi: usize = (parent << 40usize) | (len << 20usize)
  while step < TRIE_EDGE_CAP {
    let base: usize = slot << 1usize
    let eh: u64 = e_hash[base]
    if eh == 0u64 { return -1i32 }
    if eh == key {
      let meta: usize = e_parent[slot]
      if (meta & 18446744073708503040usize) == want_meta_hi && e_slen[slot] == len {
        if bytes_eq(seg_pool, e_soff[slot], len, buf, off, len) {
          return e_hash[base + 1usize] as i32
        }
      }
    }
    slot = (slot + 1usize) & 65535usize
    step = step + 1usize
  }
  -1i32
}

fn trie_find_child(
  parent: usize,
  buf: &[u8],
  off: usize,
  len: usize,
  _e_used: &[u8],
  e_parent: &[usize],
  e_hash: &[u64],
  e_soff: &[usize],
  e_slen: &[usize],
  e_child: &[i32],
  seg_pool: &[u8]
) -> i32
  requires e_hash.len() >= 131072usize && e_parent.len() >= 65536usize && e_slen.len() >= 65536usize && e_soff.len() >= 65536usize
{
  let key: u64 = trie_edge_hash(parent, buf, off, len)
  trie_find_child_key(parent, key, buf, off, len, e_parent, e_hash, e_soff, e_slen, e_child, seg_pool)
}

fn trie_get_or_create_child(
  parent: usize,
  buf: &[u8],
  off: usize,
  len: usize,
  t_meta: &mut [usize],
  t_plus: &mut [i32],
  t_exact_head: &mut [i32],
  t_hash_head: &mut [i32],
  e_used: &mut [u8],
  e_parent: &mut [usize],
  e_hash: &mut [u64],
  e_soff: &mut [usize],
  e_slen: &mut [usize],
  e_child: &mut [i32],
  seg_pool: &mut [u8]
) -> i32
  requires t_meta.len() >= 4usize
{
  let key: u64 = trie_edge_hash(parent, buf, off, len)
  let want_meta_hi: usize = (parent << 40usize) | (len << 20usize)
  let mut slot: usize = ((wrapping_mul(key, 11400714819323198485u64)) >> 48u64) as usize
  let mut step: usize = 0usize
  while step < TRIE_EDGE_CAP {
    let base: usize = slot << 1usize
    let eh: u64 = e_hash[base]
    if eh == 0u64 {
      let ncnt: usize = t_meta[0usize]
      if ncnt >= TRIE_NODE_CAP { return ERR_CAPACITY }
      if t_meta[3usize] * 4usize >= TRIE_EDGE_CAP * 3usize { return ERR_CAPACITY }
      let sp: usize = t_meta[1usize]
      if sp + len > TRIE_SEG_POOL_CAP { return ERR_CAPACITY }
      let _c: usize = copy_bytes(seg_pool, sp, buf, off, len)
      t_meta[1usize] = sp + len
      let nb: usize = ncnt << 2usize
      t_plus[nb] = -1i32
      t_plus[nb + 1usize] = -1i32
      t_plus[nb + 2usize] = -1i32
      t_meta[0usize] = ncnt + 1usize
      t_meta[3usize] = t_meta[3usize] + 1usize
      e_used[slot] = 1u8
      e_parent[slot] = want_meta_hi | (ncnt & 1048575usize)
      e_hash[base] = key
      e_hash[base + 1usize] = ncnt as u64
      e_soff[slot] = sp
      e_slen[slot] = len
      e_child[slot] = ncnt as i32
      return ncnt as i32
    }
    if eh == key {
      if len <= 4usize {
        return e_hash[base + 1usize] as i32
      }
      let meta: usize = e_parent[slot]
      if (meta & 18446744073708503040usize) == want_meta_hi && e_slen[slot] == len {
        if bytes_eq(seg_pool, e_soff[slot], len, buf, off, len) {
          return e_hash[base + 1usize] as i32
        }
      }
    }
    slot = (slot + 1usize) & 65535usize
    step = step + 1usize
  }
  ERR_CAPACITY
}

// Insert a validated topic filter for (sub_id, qos) into the wildcard trie
fn trie_insert(
  fbuf: &[u8],
  foff: usize,
  flen: usize,
  sub_id: usize,
  sub_qos: usize,
  t_meta: &mut [usize],
  t_plus: &mut [i32],
  t_exact_head: &mut [i32],
  t_hash_head: &mut [i32],
  e_used: &mut [u8],
  e_parent: &mut [usize],
  e_hash: &mut [u64],
  e_soff: &mut [usize],
  e_slen: &mut [usize],
  e_child: &mut [i32],
  seg_pool: &mut [u8],
  sub_cid: &mut [usize],
  sub_qos_arr: &mut [u8],
  sub_active: &mut [u8],
  sub_next: &mut [i32]
) -> i32
  requires t_meta.len() >= 4usize
{
  let vrc: i32 = validate_topic_filter(fbuf, foff, flen)
  if vrc != MQTT_OK { return vrc }

  region ir {
    let mut s_off = alloc<usize>(32usize) in ir
    let mut s_len = alloc<usize>(32usize) in ir
    let nsegs: usize = split_topic_segs(fbuf, foff, flen, s_off, s_len)

    let mut cur: usize = 0usize
    let mut is_hash: bool = false
    let mut i: usize = 0usize
    while i < nsegs {
      let so: usize = s_off[i]
      let sl: usize = s_len[i]
      if sl == 1usize && fbuf[so] == 35u8 {
        is_hash = true
        i = nsegs
      } else if sl == 1usize && fbuf[so] == 43u8 {
        let pc: i32 = t_plus[cur << 2usize]
        if pc < 0i32 {
          let ncnt: usize = t_meta[0usize]
          if ncnt >= TRIE_NODE_CAP { return ERR_CAPACITY }
          let nb: usize = ncnt << 2usize
          t_plus[nb] = -1i32
          t_plus[nb + 1usize] = -1i32
          t_plus[nb + 2usize] = -1i32
          t_plus[cur << 2usize] = ncnt as i32
          t_meta[0usize] = ncnt + 1usize
          cur = ncnt
        } else {
          cur = pc as usize
        }
        i = i + 1usize
      } else {
        let ch: i32 = trie_get_or_create_child(
          cur, fbuf, so, sl, t_meta, t_plus, t_exact_head, t_hash_head,
          e_used, e_parent, e_hash, e_soff, e_slen, e_child, seg_pool
        )
        if ch < 0i32 { return ch }
        cur = ch as usize
        i = i + 1usize
      }
    }

    // Update existing subscription if same sub_id already present at this node
    let mut head: i32 = if is_hash { t_plus[(cur << 2usize) + 2usize] } else { t_plus[(cur << 2usize) + 1usize] }
    let mut walk: i32 = head
    while walk >= 0i32 {
      let wi: usize = walk as usize
      if sub_cid[wi] == sub_id {
        sub_qos_arr[wi] = sub_qos as u8
        sub_active[wi] = 1u8
        return MQTT_OK
      }
      walk = sub_next[wi]
    }

    let sc: usize = t_meta[2usize]
    if sc >= TRIE_SUB_CAP { return ERR_CAPACITY }
    sub_cid[sc] = sub_id
    sub_qos_arr[sc] = sub_qos as u8
    sub_active[sc] = 1u8
    sub_next[sc] = head
    if is_hash {
      t_plus[(cur << 2usize) + 2usize] = sc as i32
    } else {
      t_plus[(cur << 2usize) + 1usize] = sc as i32
    }
    t_meta[2usize] = sc + 1usize
    MQTT_OK
  }
}

// Unsubscribe a specific (filter, sub_id) from the trie (returns 1 if existed, 0 if not found, <0 on error)
fn trie_remove(
  fbuf: &[u8],
  foff: usize,
  flen: usize,
  sub_id: usize,
  t_plus: &[i32],
  t_exact_head: &[i32],
  t_hash_head: &[i32],
  e_used: &[u8],
  e_parent: &[usize],
  e_hash: &[u64],
  e_soff: &[usize],
  e_slen: &[usize],
  e_child: &[i32],
  seg_pool: &[u8],
  sub_cid: &[usize],
  sub_active: &mut [u8],
  sub_next: &[i32]
) -> i32
  requires e_hash.len() >= 131072usize && e_parent.len() >= 65536usize && e_slen.len() >= 65536usize && e_soff.len() >= 65536usize
{
  let vrc: i32 = validate_topic_filter(fbuf, foff, flen)
  if vrc != MQTT_OK { return vrc }

  region rr {
    let mut s_off = alloc<usize>(32usize) in rr
    let mut s_len = alloc<usize>(32usize) in rr
    let nsegs: usize = split_topic_segs(fbuf, foff, flen, s_off, s_len)

    let mut cur: usize = 0usize
    let mut is_hash: bool = false
    let mut i: usize = 0usize
    while i < nsegs {
      let so: usize = s_off[i]
      let sl: usize = s_len[i]
      if sl == 1usize && fbuf[so] == 35u8 {
        is_hash = true
        i = nsegs
      } else if sl == 1usize && fbuf[so] == 43u8 {
        let pc: i32 = t_plus[cur << 2usize]
        if pc < 0i32 { return 0i32 }
        cur = pc as usize
        i = i + 1usize
      } else {
        let ch: i32 = trie_find_child(
          cur, fbuf, so, sl, e_used, e_parent, e_hash, e_soff, e_slen, e_child, seg_pool
        )
        if ch < 0i32 { return 0i32 }
        cur = ch as usize
        i = i + 1usize
      }
    }
    let mut walk: i32 = if is_hash { t_plus[(cur << 2usize) + 2usize] } else { t_plus[(cur << 2usize) + 1usize] }
    while walk >= 0i32 {
      let wi: usize = walk as usize
      if sub_cid[wi] == sub_id && sub_active[wi] != 0u8 {
        sub_active[wi] = 0u8
        return 1i32
      }
      walk = sub_next[wi]
    }
    0i32
  }
}

// Clear all subscriptions belonging to sub_id (e.g. on clean_session=1 reconnect)
fn trie_clear_client(sub_cnt: usize, sub_id: usize, sub_cid: &[usize], sub_active: &mut [u8]) -> () {
  let mut i: usize = 0usize
  while i < sub_cnt {
    if sub_cid[i] == sub_id {
      sub_active[i] = 0u8
    }
    i = i + 1usize
  }
}

// Fast iterative DFS wildcard trie fanout match!
// Respects OASIS $SYS isolation: if topic starts with '$', skips root '#' and root '+'!
// Accumulates match count into out_stats[0] and XOR/sum signature of (sub_id, qos) into out_stats[1].
// If collect_clients == true, populates client_matched[cid] = 1 and client_qos[cid] = max(qos) for cid < MAX_CLIENTS.
fn trie_match_topic_buf(
  tbuf: &[u8],
  toff: usize,
  tlen: usize,
  t_plus: &[i32],
  t_exact_head: &[i32],
  t_hash_head: &[i32],
  e_used: &[u8],
  e_parent: &[usize],
  e_hash: &[u64],
  e_soff: &[usize],
  e_slen: &[usize],
  e_child: &[i32],
  seg_pool: &[u8],
  sub_cid: &[usize],
  sub_qos_arr: &[u8],
  sub_active: &[u8],
  sub_next: &[i32],
  collect_clients: bool,
  client_matched: &mut [u8],
  client_qos: &mut [u8],
  s_off: &mut [usize],
  s_len: &mut [usize],
  s_hash: &mut [u64],
  st_node: &mut [usize],
  st_depth: &mut [usize],
  out_stats: &mut [u64]
) -> ()
  requires e_hash.len() >= 131072usize && e_parent.len() >= 65536usize && e_slen.len() >= 65536usize && e_soff.len() >= 65536usize
{
  if tlen == 0usize {
    out_stats[0usize] = 0u64
    out_stats[1usize] = 0u64
    return
  }
  let is_sys: bool = tbuf[toff] == 36u8
  // Fused single-pass segment split + inline short key (len<=4) / FNV hash (len>4)
  let mut nsegs: usize = 0usize
  let mut seg_start: usize = 0usize
  let mut seg_h: u64 = FNV_OFFSET
  let mut seg_p4: usize = 0usize
  let mut seg_klen: usize = 0usize
  let mut si: usize = 0usize
  while si < tlen {
    let sb: u8 = tbuf[toff + si]
    if sb == 47u8 {
      s_off[nsegs] = toff + seg_start
      s_len[nsegs] = seg_klen
      s_hash[nsegs] = if seg_klen == 0usize {
        5u64 << 32u64
      } else if seg_klen <= 4usize {
        ((seg_klen as u64) << 32u64) | (seg_p4 as u64)
      } else {
        seg_h
      }
      nsegs = nsegs + 1usize
      seg_start = si + 1usize
      seg_h = FNV_OFFSET
      seg_p4 = 0usize
      seg_klen = 0usize
    } else {
      if seg_klen < 4usize {
        seg_p4 = seg_p4 | ((sb as usize) << (seg_klen << 3usize))
      } else {
        if seg_klen == 4usize {
          seg_h = trie_seg_hash(tbuf, toff + seg_start, 4usize)
        }
        seg_h = wrapping_mul(seg_h ^ (sb as u64), FNV_PRIME)
      }
      seg_klen = seg_klen + 1usize
    }
    si = si + 1usize
  }
  s_off[nsegs] = toff + seg_start
  s_len[nsegs] = seg_klen
  s_hash[nsegs] = if seg_klen == 0usize {
    5u64 << 32u64
  } else if seg_klen <= 4usize {
    ((seg_klen as u64) << 32u64) | (seg_p4 as u64)
  } else {
    seg_h
  }
  nsegs = nsegs + 1usize

  let mut sp: usize = 0usize
  let mut cur_u: usize = 0usize
  let mut cur_d: usize = 0usize
  let mut has_cur: bool = true

  let mut matches: u64 = 0u64
  let mut sig: u64 = 0u64

  while has_cur {
    let u: usize = cur_u
    let ub: usize = u << 2usize
    let d: usize = cur_d

    // Collect '#' subscribers at node u (skip at root if topic starts with '$')
    if !(d == 0usize && is_sys) {
      let mut hw: i32 = t_plus[ub + 2usize]
      while hw >= 0i32 {
        let hi: usize = hw as usize
        if sub_active[hi] != 0u8 {
          let cid: usize = sub_cid[hi]
          let q: u8 = sub_qos_arr[hi]
          matches = matches + 1u64
          sig = sig ^ ((wrapping_mul(cid as u64, 2654435761u64)) + (q as u64) + 1u64)
          if collect_clients && cid < MAX_CLIENTS {
            if client_matched[cid] == 0u8 || q > client_qos[cid] {
              client_matched[cid] = 1u8
              client_qos[cid] = q
            }
          }
        }
        hw = sub_next[hi]
      }
    }

    if d == nsegs {
      // End of topic: collect exact subscribers at node u
      let mut ew: i32 = t_plus[ub + 1usize]
      while ew >= 0i32 {
        let ei: usize = ew as usize
        if sub_active[ei] != 0u8 {
          let cid: usize = sub_cid[ei]
          let q: u8 = sub_qos_arr[ei]
          matches = matches + 1u64
          sig = sig ^ ((wrapping_mul(cid as u64, 2654435761u64)) + (q as u64) + 1u64)
          if collect_clients && cid < MAX_CLIENTS {
            if client_matched[cid] == 0u8 || q > client_qos[cid] {
              client_matched[cid] = 1u8
              client_qos[cid] = q
            }
          }
        }
        ew = sub_next[ei]
      }
      if sp > 0usize {
        sp = sp - 1usize
        cur_u = st_node[sp]
        cur_d = st_depth[sp]
      } else {
        has_cur = false
      }
    } else {
      // Branch 1: '+' child (skip at root if topic starts with '$')
      if !(d == 0usize && is_sys) {
        let pc: i32 = t_plus[ub]
        if pc >= 0i32 && sp < 128usize {
          st_node[sp] = pc as usize
          st_depth[sp] = d + 1usize
          sp = sp + 1usize
        }
      }
      // Branch 2: literal segment child (inlined slot-0 probe, follow directly without stack push/pop!)
      let dl: usize = s_len[d]
      let mut ch: i32 = -1i32
      if dl <= 4usize {
        let dkey: u64 = ((u as u64) << 35u64) | s_hash[d]
        let base0: usize = (((wrapping_mul(dkey, 11400714819323198485u64)) >> 48u64) as usize) << 1usize
        let eh0: u64 = e_hash[base0]
        if eh0 == dkey {
          ch = e_hash[base0 + 1usize] as i32
        } else if eh0 != 0u64 {
          ch = trie_find_child_key(u, dkey, tbuf, s_off[d], dl, e_parent, e_hash, e_soff, e_slen, e_child, seg_pool)
        }
      } else {
        let dkey: u64 = trie_mix_hash(u, s_hash[d])
        ch = trie_find_child_key(u, dkey, tbuf, s_off[d], dl, e_parent, e_hash, e_soff, e_slen, e_child, seg_pool)
      }
      if ch >= 0i32 {
        cur_u = ch as usize
        cur_d = d + 1usize
      } else if sp > 0usize {
        sp = sp - 1usize
        cur_u = st_node[sp]
        cur_d = st_depth[sp]
      } else {
        has_cur = false
      }
    }
  }

  out_stats[0usize] = matches
  out_stats[1usize] = sig
}

fn trie_match_topic(
  tbuf: &[u8],
  toff: usize,
  tlen: usize,
  t_plus: &[i32],
  t_exact_head: &[i32],
  t_hash_head: &[i32],
  e_used: &[u8],
  e_parent: &[usize],
  e_hash: &[u64],
  e_soff: &[usize],
  e_slen: &[usize],
  e_child: &[i32],
  seg_pool: &[u8],
  sub_cid: &[usize],
  sub_qos_arr: &[u8],
  sub_active: &[u8],
  sub_next: &[i32],
  collect_clients: bool,
  client_matched: &mut [u8],
  client_qos: &mut [u8],
  out_stats: &mut [u64]
) -> ()
  requires e_hash.len() >= 131072usize && e_parent.len() >= 65536usize && e_slen.len() >= 65536usize && e_soff.len() >= 65536usize
{
  region mr {
    let mut s_off = alloc<usize>(32usize) in mr
    let mut s_len = alloc<usize>(32usize) in mr
    let mut s_hash = alloc<u64>(32usize) in mr
    let mut st_node = alloc<usize>(128usize) in mr
    let mut st_depth = alloc<usize>(128usize) in mr
    trie_match_topic_buf(
      tbuf, toff, tlen,
      t_plus, t_exact_head, t_hash_head,
      e_used, e_parent, e_hash, e_soff, e_slen, e_child, seg_pool,
      sub_cid, sub_qos_arr, sub_active, sub_next,
      collect_clients, client_matched, client_qos,
      s_off, s_len, s_hash, st_node, st_depth, out_stats
    )
  }
}

// ============================================================================
// 6. Broker Engine: QoS 0/1/2 State Machine, Retained, Persistent & LWT
// ============================================================================

// Broker meta indices (b_meta: 8 usize slots):
// [0]=pool_used, [1]=delivery_count, [2]=qos2_dup_suppressed, [3]=qos1_ack_dedup,
// [4]=retained_count, [5]=lwt_fired, [6]=offline_replayed, [7]=out_wire_len

fn broker_init(
  b_meta: &mut [usize],
  cl_used: &mut [u8],
  ret_used: &mut [u8],
  oq_used: &mut [u8],
  q2_used: &mut [u8],
  q1_used: &mut [u8]
) -> () {
  for i in 0usize..8usize { b_meta[i] = 0usize }
  for i in 0usize..MAX_CLIENTS { cl_used[i] = 0u8 }
  for i in 0usize..MAX_RETAINED { ret_used[i] = 0u8 }
  for i in 0usize..MAX_OFFLINE { oq_used[i] = 0u8 }
  for i in 0usize..MAX_INFLIGHT {
    q2_used[i] = 0u8
    q1_used[i] = 0u8
  }
}

fn brk_pool_alloc(
  b_meta: &mut [usize],
  b_pool: &mut [u8],
  src: &[u8],
  soff: usize,
  slen: usize
) -> i32 {
  let u: usize = b_meta[0usize]
  if u + slen > BRK_POOL_CAP { return ERR_CAPACITY }
  let _c: usize = copy_bytes(b_pool, u, src, soff, slen)
  b_meta[0usize] = u + slen
  u as i32
}

fn brk_find_client(
  cl_used: &[u8],
  cl_id_off: &[usize],
  cl_id_len: &[usize],
  b_pool: &[u8],
  src: &[u8],
  off: usize,
  len: usize
) -> i32 {
  let mut i: usize = 0usize
  while i < MAX_CLIENTS {
    if cl_used[i] != 0u8 && bytes_eq(b_pool, cl_id_off[i], cl_id_len[i], src, off, len) {
      return i as i32
    }
    i = i + 1usize
  }
  -1i32
}

// Record a delivery (online publish or replay) into canonical trace digest + delivery counter
fn brk_record_delivery(
  b_meta: &mut [usize],
  trace_dig: &mut [u64],
  target_cid: usize,
  tbuf: &[u8],
  toff: usize,
  tlen: usize,
  pbuf: &[u8],
  poff: usize,
  plen: usize,
  qos: usize,
  retain: usize
) -> () {
  b_meta[1usize] = b_meta[1usize] + 1usize
  let mut h: u64 = trace_dig[0usize]
  h = fnv_u64(h, target_cid as u64)
  h = fnv_u64(h, qos as u64)
  h = fnv_u64(h, retain as u64)
  h = fnv_slice(h, tbuf, toff, tlen)
  h = fnv_slice(h, pbuf, poff, plen)
  trace_dig[0usize] = h
}

fn brk_record_delivery_same(
  b_meta: &mut [usize],
  trace_dig: &mut [u64],
  target_cid: usize,
  buf: &[u8],
  toff: usize,
  tlen: usize,
  poff: usize,
  plen: usize,
  qos: usize,
  retain: usize
) -> () {
  b_meta[1usize] = b_meta[1usize] + 1usize
  let mut h: u64 = trace_dig[0usize]
  h = fnv_u64(h, target_cid as u64)
  h = fnv_u64(h, qos as u64)
  h = fnv_u64(h, retain as u64)
  h = fnv_slice(h, buf, toff, tlen)
  h = fnv_slice(h, buf, poff, plen)
  trace_dig[0usize] = h
}

// Store, overwrite, or delete (if plen == 0) a retained message
fn brk_update_retained(
  b_meta: &mut [usize],
  b_pool: &mut [u8],
  ret_used: &mut [u8],
  ret_toff: &mut [usize],
  ret_tlen: &mut [usize],
  ret_poff: &mut [usize],
  ret_plen: &mut [usize],
  ret_qos: &mut [u8],
  tbuf: &[u8],
  toff: usize,
  tlen: usize,
  pbuf: &[u8],
  poff: usize,
  plen: usize,
  qos: usize
) -> i32
  requires b_meta.len() >= 8usize
{
  let mut found: i32 = -1i32
  let mut free_slot: i32 = -1i32
  let mut i: usize = 0usize
  while i < MAX_RETAINED {
    if ret_used[i] != 0u8 {
      if bytes_eq(b_pool, ret_toff[i], ret_tlen[i], tbuf, toff, tlen) {
        found = i as i32
        i = MAX_RETAINED
      } else {
        i = i + 1usize
      }
    } else {
      if free_slot < 0i32 { free_slot = i as i32 }
      i = i + 1usize
    }
  }
  // OASIS 3.3.1.3: empty payload with RETAIN=1 deletes any existing retained message
  if plen == 0usize {
    if found >= 0i32 {
      ret_used[found as usize] = 0u8
      if b_meta[4usize] > 0usize { b_meta[4usize] = b_meta[4usize] - 1usize }
    }
    return MQTT_OK
  }
  let slot: usize = if found >= 0i32 {
    found as usize
  } else {
    if free_slot < 0i32 { return ERR_CAPACITY }
    b_meta[4usize] = b_meta[4usize] + 1usize
    free_slot as usize
  }
  let to: i32 = brk_pool_alloc(b_meta, b_pool, tbuf, toff, tlen)
  if to < 0i32 { return to }
  let po: i32 = brk_pool_alloc(b_meta, b_pool, pbuf, poff, plen)
  if po < 0i32 { return po }
  ret_used[slot] = 1u8
  ret_toff[slot] = to as usize
  ret_tlen[slot] = tlen
  ret_poff[slot] = po as usize
  ret_plen[slot] = plen
  ret_qos[slot] = qos as u8
  MQTT_OK
}

// Fan out a message to all matching subscribers (online -> immediate delivery; offline persistent + QoS>=1 -> offline queue)
fn brk_fanout_message(
  tbuf: &[u8],
  toff: usize,
  tlen: usize,
  pbuf: &[u8],
  poff: usize,
  plen: usize,
  msg_qos: usize,
  retain: usize,
  b_meta: &mut [usize],
  b_pool: &mut [u8],
  trace_dig: &mut [u64],
  cl_used: &[u8],
  cl_conn: &[u8],
  cl_clean: &[u8],
  oq_used: &mut [u8],
  oq_cid: &mut [usize],
  oq_toff: &mut [usize],
  oq_tlen: &mut [usize],
  oq_poff: &mut [usize],
  oq_plen: &mut [usize],
  oq_qos: &mut [u8],
  oq_ret: &mut [u8],
  t_plus: &[i32],
  t_exact_head: &[i32],
  t_hash_head: &[i32],
  e_used: &[u8],
  e_parent: &[usize],
  e_hash: &[u64],
  e_soff: &[usize],
  e_slen: &[usize],
  e_child: &[i32],
  seg_pool: &[u8],
  sub_cid: &[usize],
  sub_qos_arr: &[u8],
  sub_active: &[u8],
  sub_next: &[i32]
) -> i32
  requires e_hash.len() >= 131072usize && e_parent.len() >= 65536usize && e_slen.len() >= 65536usize && e_soff.len() >= 65536usize
{
  region fr {
    let mut matched = alloc<u8>(64usize) in fr
    let mut mqos = alloc<u8>(64usize) in fr
    for k in 0usize..64usize { matched[k] = 0u8; mqos[k] = 0u8 }
    let mut stats: [u64; 2] = [0u64, 0u64]
    trie_match_topic(
      tbuf, toff, tlen,
      t_plus, t_exact_head, t_hash_head,
      e_used, e_parent, e_hash, e_soff, e_slen, e_child, seg_pool,
      sub_cid, sub_qos_arr, sub_active, sub_next,
      true, matched, mqos, &mut stats
    )
    let mut cid: usize = 0usize
    while cid < MAX_CLIENTS {
      if matched[cid] != 0u8 && cl_used[cid] != 0u8 {
        let sq: usize = mqos[cid] as usize
        let eff_qos: usize = if msg_qos < sq { msg_qos } else { sq }
        if cl_conn[cid] != 0u8 {
          brk_record_delivery(b_meta, trace_dig, cid, tbuf, toff, tlen, pbuf, poff, plen, eff_qos, 0usize)
        } else if cl_clean[cid] == 0u8 && eff_qos >= 1usize {
          // Persistent offline session: enqueue QoS 1/2 message in FIFO order
          let mut slot: i32 = -1i32
          let mut k: usize = 0usize
          while k < MAX_OFFLINE {
            if oq_used[k] == 0u8 { slot = k as i32; k = MAX_OFFLINE } else { k = k + 1usize }
          }
          if slot < 0i32 { return ERR_CAPACITY }
          let to: i32 = brk_pool_alloc(b_meta, b_pool, tbuf, toff, tlen)
          if to < 0i32 { return to }
          let po: i32 = brk_pool_alloc(b_meta, b_pool, pbuf, poff, plen)
          if po < 0i32 { return po }
          let su: usize = slot as usize
          oq_used[su] = 1u8
          oq_cid[su] = cid
          oq_toff[su] = to as usize
          oq_tlen[su] = tlen
          oq_poff[su] = po as usize
          oq_plen[su] = plen
          oq_qos[su] = eff_qos as u8
          oq_ret[su] = retain as u8
        }
      }
      cid = cid + 1usize
    }
    MQTT_OK
  }
}

// Helper: emit a short reply packet (CONNACK/PUBACK/PUBREC/PUBCOMP/PINGRESP) into out_wire and hash it
fn brk_emit_simple_reply(
  ptype: usize,
  ver: usize,
  pkt_id: usize,
  conn_flags: usize,
  reason: usize,
  out_wire: &mut [u8],
  out_cap: usize,
  b_meta: &mut [usize],
  trace_dig: &mut [u64]
) -> i32
  requires b_meta.len() >= 8usize
{
  region er {
    let mut pm = alloc<usize>(40usize) in er
    clear_pkt_meta(pm)
    let dummy: [usize; 4] = [0usize, 0usize, 0usize, 0usize]
    let dsrc: [u8; 4] = [0u8, 0u8, 0u8, 0u8]
    pm[0usize] = ptype
    pm[2usize] = ver
    pm[4usize] = pkt_id
    pm[6usize] = conn_flags
    pm[5usize] = reason
    if ptype == PKT_CONNACK || (ver == MQTT_V50 && reason != 0usize) {
      pm[36usize] = 1usize
    }
    let p0: usize = b_meta[7usize]
    let np: i32 = encode_mqtt_packet(
      out_wire, p0, out_cap, &dsrc, pm,
      &dummy, &dummy, &dummy, &dummy, &dummy, &dummy, &dummy
    )
    if np < 0i32 { return np }
    let nlen: usize = (np as usize) - p0
    trace_dig[0usize] = fnv_slice(trace_dig[0usize], out_wire, p0, nlen)
    b_meta[7usize] = np as usize
    MQTT_OK
  }
}

// Trigger abrupt disconnect for client `cid`: marks offline and fires LWT if registered!
fn brk_abrupt_disconnect(
  cid: usize,
  b_meta: &mut [usize],
  b_pool: &mut [u8],
  trace_dig: &mut [u64],
  cl_used: &[u8],
  cl_conn: &mut [u8],
  cl_clean: &[u8],
  cl_has_will: &mut [u8],
  cl_will_qos: &[u8],
  cl_will_ret: &[u8],
  cl_will_toff: &[usize],
  cl_will_tlen: &[usize],
  cl_will_poff: &[usize],
  cl_will_plen: &[usize],
  ret_used: &mut [u8],
  ret_toff: &mut [usize],
  ret_tlen: &mut [usize],
  ret_poff: &mut [usize],
  ret_plen: &mut [usize],
  ret_qos: &mut [u8],
  oq_used: &mut [u8],
  oq_cid: &mut [usize],
  oq_toff: &mut [usize],
  oq_tlen: &mut [usize],
  oq_poff: &mut [usize],
  oq_plen: &mut [usize],
  oq_qos: &mut [u8],
  oq_ret: &mut [u8],
  t_plus: &[i32],
  t_exact_head: &[i32],
  t_hash_head: &[i32],
  e_used: &[u8],
  e_parent: &[usize],
  e_hash: &[u64],
  e_soff: &[usize],
  e_slen: &[usize],
  e_child: &[i32],
  seg_pool: &[u8],
  sub_cid: &[usize],
  sub_qos_arr: &[u8],
  sub_active: &[u8],
  sub_next: &[i32]
) -> i32
  requires e_hash.len() >= 131072usize && e_parent.len() >= 65536usize && e_slen.len() >= 65536usize && e_soff.len() >= 65536usize && b_meta.len() >= 8usize
{
  if cid >= MAX_CLIENTS || cl_used[cid] == 0u8 { return MQTT_OK }
  cl_conn[cid] = 0u8
  if cl_has_will[cid] != 0u8 {
    cl_has_will[cid] = 0u8
    b_meta[5usize] = b_meta[5usize] + 1usize
    let wto: usize = cl_will_toff[cid]
    let wtl: usize = cl_will_tlen[cid]
    let wpo: usize = cl_will_poff[cid]
    let wpl: usize = cl_will_plen[cid]
    let wq: usize = cl_will_qos[cid] as usize
    let wr: usize = cl_will_ret[cid] as usize
    region wrr {
      let mut wt_buf = alloc<u8>(256usize) in wrr
      let mut wp_buf = alloc<u8>(256usize) in wrr
      if wtl > 256usize || wpl > 256usize { return ERR_CAPACITY }
      let _c1: usize = copy_bytes(wt_buf, 0usize, b_pool, wto, wtl)
      let _c2: usize = copy_bytes(wp_buf, 0usize, b_pool, wpo, wpl)
      if wr != 0usize {
        let rrc: i32 = brk_update_retained(
          b_meta, b_pool, ret_used, ret_toff, ret_tlen, ret_poff, ret_plen, ret_qos,
          wt_buf, 0usize, wtl, wp_buf, 0usize, wpl, wq
        )
        if rrc != MQTT_OK { return rrc }
      }
      let frc: i32 = brk_fanout_message(
        wt_buf, 0usize, wtl, wp_buf, 0usize, wpl, wq, wr,
        b_meta, b_pool, trace_dig, cl_used, cl_conn, cl_clean,
        oq_used, oq_cid, oq_toff, oq_tlen, oq_poff, oq_plen, oq_qos, oq_ret,
        t_plus, t_exact_head, t_hash_head, e_used, e_parent, e_hash, e_soff, e_slen, e_child, seg_pool,
        sub_cid, sub_qos_arr, sub_active, sub_next
      )
      if frc != MQTT_OK { return frc }
    }
  }
  MQTT_OK
}

// Process one decoded packet from `cid` (or allocate/lookup cid on CONNECT, returning cid via out_cid[0])
fn brk_handle_packet(
  cid_in: usize,
  src: &[u8],
  pm: &[usize],
  sub_off: &[usize],
  sub_len: &[usize],
  sub_opt: &[usize],
  out_wire: &mut [u8],
  out_cap: usize,
  b_meta: &mut [usize],
  b_pool: &mut [u8],
  trace_dig: &mut [u64],
  cl_used: &mut [u8],
  cl_conn: &mut [u8],
  cl_clean: &mut [u8],
  cl_ver: &mut [u8],
  cl_id_off: &mut [usize],
  cl_id_len: &mut [usize],
  cl_has_will: &mut [u8],
  cl_will_qos: &mut [u8],
  cl_will_ret: &mut [u8],
  cl_will_toff: &mut [usize],
  cl_will_tlen: &mut [usize],
  cl_will_poff: &mut [usize],
  cl_will_plen: &mut [usize],
  ret_used: &mut [u8],
  ret_toff: &mut [usize],
  ret_tlen: &mut [usize],
  ret_poff: &mut [usize],
  ret_plen: &mut [usize],
  ret_qos: &mut [u8],
  oq_used: &mut [u8],
  oq_cid: &mut [usize],
  oq_toff: &mut [usize],
  oq_tlen: &mut [usize],
  oq_poff: &mut [usize],
  oq_plen: &mut [usize],
  oq_qos: &mut [u8],
  oq_ret: &mut [u8],
  q2_used: &mut [u8],
  q2_cid: &mut [usize],
  q2_pid: &mut [usize],
  q1_used: &mut [u8],
  q1_cid: &mut [usize],
  q1_pid: &mut [usize],
  t_meta: &mut [usize],
  t_plus: &mut [i32],
  t_exact_head: &mut [i32],
  t_hash_head: &mut [i32],
  e_used: &mut [u8],
  e_parent: &mut [usize],
  e_hash: &mut [u64],
  e_soff: &mut [usize],
  e_slen: &mut [usize],
  e_child: &mut [i32],
  seg_pool: &mut [u8],
  sub_cid: &mut [usize],
  sub_qos_arr: &mut [u8],
  sub_active: &mut [u8],
  sub_next: &mut [i32],
  out_cid: &mut [usize]
) -> i32
  requires e_hash.len() >= 131072usize && e_parent.len() >= 65536usize && e_slen.len() >= 65536usize && e_soff.len() >= 65536usize && pm.len() >= 40usize && b_meta.len() >= 8usize && t_meta.len() >= 4usize && q1_used.len() >= 256usize && q2_used.len() >= 256usize
{
  let ptype: usize = pm[0usize]
  let ver: usize = pm[2usize]

  if ptype == PKT_CONNECT {
    let cflags: usize = pm[6usize]
    let clean: bool = (cflags & 2usize) != 0usize
    let existing: i32 = brk_find_client(cl_used, cl_id_off, cl_id_len, b_pool, src, pm[12usize], pm[13usize])
    let mut cid: usize = 0usize
    let mut sess_present: usize = 0usize
    if existing >= 0i32 {
      cid = existing as usize
      if clean {
        // Wipe subscriptions, offline queue, and inflight state
        trie_clear_client(t_meta[2usize], cid, sub_cid, sub_active)
        for k in 0usize..MAX_OFFLINE { if oq_used[k] != 0u8 && oq_cid[k] == cid { oq_used[k] = 0u8 } }
        for k in 0usize..MAX_INFLIGHT {
          if q2_used[k] != 0u8 && q2_cid[k] == cid { q2_used[k] = 0u8 }
          if q1_used[k] != 0u8 && q1_cid[k] == cid { q1_used[k] = 0u8 }
        }
        sess_present = 0usize
      } else {
        sess_present = 1usize
      }
    } else {
      let mut slot: i32 = -1i32
      let mut k: usize = 0usize
      while k < MAX_CLIENTS {
        if cl_used[k] == 0u8 { slot = k as i32; k = MAX_CLIENTS } else { k = k + 1usize }
      }
      if slot < 0i32 { return ERR_CAPACITY }
      cid = slot as usize
      let io: i32 = brk_pool_alloc(b_meta, b_pool, src, pm[12usize], pm[13usize])
      if io < 0i32 { return io }
      cl_used[cid] = 1u8
      cl_id_off[cid] = io as usize
      cl_id_len[cid] = pm[13usize]
      sess_present = 0usize
    }
    cl_conn[cid] = 1u8
    cl_clean[cid] = if clean { 1u8 } else { 0u8 }
    cl_ver[cid] = ver as u8
    if (cflags & 4usize) != 0usize {
      let wto: i32 = brk_pool_alloc(b_meta, b_pool, src, pm[8usize], pm[9usize])
      if wto < 0i32 { return wto }
      let wpo: i32 = brk_pool_alloc(b_meta, b_pool, src, pm[10usize], pm[11usize])
      if wpo < 0i32 { return wpo }
      cl_has_will[cid] = 1u8
      cl_will_qos[cid] = pm[38usize] as u8
      cl_will_ret[cid] = pm[39usize] as u8
      cl_will_toff[cid] = wto as usize
      cl_will_tlen[cid] = pm[9usize]
      cl_will_poff[cid] = wpo as usize
      cl_will_plen[cid] = pm[11usize]
    } else {
      cl_has_will[cid] = 0u8
    }
    out_cid[0usize] = cid

    let rc_ca: i32 = brk_emit_simple_reply(PKT_CONNACK, ver, 0usize, sess_present, 0usize, out_wire, out_cap, b_meta, trace_dig)
    if rc_ca != MQTT_OK { return rc_ca }

    // Replay persistent offline queue in FIFO order!
    if sess_present == 1usize {
      let mut k: usize = 0usize
      while k < MAX_OFFLINE {
        if oq_used[k] != 0u8 && oq_cid[k] == cid {
          oq_used[k] = 0u8
          b_meta[6usize] = b_meta[6usize] + 1usize
          brk_record_delivery_same(
            b_meta, trace_dig, cid,
            b_pool, oq_toff[k], oq_tlen[k],
            oq_poff[k], oq_plen[k],
            oq_qos[k] as usize, oq_ret[k] as usize
          )
        }
        k = k + 1usize
      }
    }
    return MQTT_OK
  }

  let cid: usize = cid_in
  out_cid[0usize] = cid
  let cver: usize = if cid < MAX_CLIENTS && cl_used[cid] != 0u8 { cl_ver[cid] as usize } else { ver }

  if ptype == PKT_PUBLISH {
    let flags: usize = pm[1usize]
    let dup: bool = (flags & 8usize) != 0usize
    let qos: usize = (flags >> 1usize) & 3usize
    let retain: usize = flags & 1usize
    let pid: usize = pm[4usize]

    if qos == 2usize {
      // Check if pid is already in qos2_inbound -> ZERO duplicate delivery!
      let mut seen: bool = false
      let mut free_q2: i32 = -1i32
      let mut k: usize = 0usize
      while k < MAX_INFLIGHT {
        if q2_used[k] != 0u8 {
          if q2_cid[k] == cid && q2_pid[k] == pid { seen = true }
        } else {
          if free_q2 < 0i32 { free_q2 = k as i32 }
        }
        k = k + 1usize
      }
      if seen {
        b_meta[2usize] = b_meta[2usize] + 1usize
        return brk_emit_simple_reply(PKT_PUBREC, cver, pid, 0usize, 0usize, out_wire, out_cap, b_meta, trace_dig)
      }
      if free_q2 < 0i32 { return ERR_CAPACITY }
      q2_used[free_q2 as usize] = 1u8
      q2_cid[free_q2 as usize] = cid
      q2_pid[free_q2 as usize] = pid
    } else if qos == 1usize {
      // QoS 1 retry/PUBACK dedup tracking
      let mut seen1: bool = false
      let mut free_q1: i32 = -1i32
      let mut k: usize = 0usize
      while k < MAX_INFLIGHT {
        if q1_used[k] != 0u8 {
          if q1_cid[k] == cid && q1_pid[k] == pid { seen1 = true }
        } else {
          if free_q1 < 0i32 { free_q1 = k as i32 }
        }
        k = k + 1usize
      }
      if dup && seen1 {
        b_meta[3usize] = b_meta[3usize] + 1usize
        return brk_emit_simple_reply(PKT_PUBACK, cver, pid, 0usize, 0usize, out_wire, out_cap, b_meta, trace_dig)
      }
      if !seen1 && free_q1 >= 0i32 {
        q1_used[free_q1 as usize] = 1u8
        q1_cid[free_q1 as usize] = cid
        q1_pid[free_q1 as usize] = pid
      }
    }

    if retain != 0usize {
      let rrc: i32 = brk_update_retained(
        b_meta, b_pool, ret_used, ret_toff, ret_tlen, ret_poff, ret_plen, ret_qos,
        src, pm[8usize], pm[9usize], src, pm[10usize], pm[11usize], qos
      )
      if rrc != MQTT_OK { return rrc }
    }

    let frc: i32 = brk_fanout_message(
      src, pm[8usize], pm[9usize], src, pm[10usize], pm[11usize], qos, retain,
      b_meta, b_pool, trace_dig, cl_used, cl_conn, cl_clean,
      oq_used, oq_cid, oq_toff, oq_tlen, oq_poff, oq_plen, oq_qos, oq_ret,
      t_plus, t_exact_head, t_hash_head, e_used, e_parent, e_hash, e_soff, e_slen, e_child, seg_pool,
      sub_cid, sub_qos_arr, sub_active, sub_next
    )
    if frc != MQTT_OK { return frc }

    if qos == 1usize {
      return brk_emit_simple_reply(PKT_PUBACK, cver, pid, 0usize, 0usize, out_wire, out_cap, b_meta, trace_dig)
    }
    if qos == 2usize {
      return brk_emit_simple_reply(PKT_PUBREC, cver, pid, 0usize, 0usize, out_wire, out_cap, b_meta, trace_dig)
    }
    return MQTT_OK
  }

  if ptype == PKT_PUBREL {
    let pid: usize = pm[4usize]
    let mut found: bool = false
    let mut k: usize = 0usize
    while k < MAX_INFLIGHT {
      if q2_used[k] != 0u8 && q2_cid[k] == cid && q2_pid[k] == pid {
        q2_used[k] = 0u8
        found = true
      }
      k = k + 1usize
    }
    let rc_code: usize = if !found && cver == MQTT_V50 { 146usize } else { 0usize } // 0x92 Packet ID not found in 5.0
    return brk_emit_simple_reply(PKT_PUBCOMP, cver, pid, 0usize, rc_code, out_wire, out_cap, b_meta, trace_dig)
  }

  if ptype == PKT_PUBACK {
    let pid: usize = pm[4usize]
    for k in 0usize..MAX_INFLIGHT {
      if q1_used[k] != 0u8 && q1_cid[k] == cid && q1_pid[k] == pid {
        q1_used[k] = 0u8
      }
    }
    return MQTT_OK
  }

  if ptype == PKT_SUBSCRIBE {
    let cnt: usize = pm[18usize]
    region subr {
      let mut sub_rcs = alloc<usize>(64usize) in subr
      let mut i: usize = 0usize
      while i < cnt {
        let sq: usize = sub_opt[i] & 3usize
        let irc: i32 = trie_insert(
          src, sub_off[i], sub_len[i], cid, sq,
          t_meta, t_plus, t_exact_head, t_hash_head,
          e_used, e_parent, e_hash, e_soff, e_slen, e_child, seg_pool,
          sub_cid, sub_qos_arr, sub_active, sub_next
        )
        if irc != MQTT_OK { return irc }
        sub_rcs[i] = sq
        // Deliver matching retained messages immediately (with RETAIN=1, respecting $SYS isolation!)
        let mut rk: usize = 0usize
        while rk < MAX_RETAINED {
          if ret_used[rk] != 0u8 {
            if topic_matches_filter(src, sub_off[i], sub_len[i], b_pool, ret_toff[rk], ret_tlen[rk]) {
              let rq: usize = ret_qos[rk] as usize
              let eq: usize = if rq < sq { rq } else { sq }
              brk_record_delivery_same(
                b_meta, trace_dig, cid,
                b_pool, ret_toff[rk], ret_tlen[rk],
                ret_poff[rk], ret_plen[rk],
                eq, 1usize
              )
            }
          }
          rk = rk + 1usize
        }
        i = i + 1usize
      }
      // Encode SUBACK
      let mut spm = alloc<usize>(40usize) in subr
      clear_pkt_meta(spm)
      let dummy: [usize; 4] = [0usize, 0usize, 0usize, 0usize]
      let dsrc: [u8; 4] = [0u8, 0u8, 0u8, 0u8]
      spm[M_TYPE] = PKT_SUBACK
      spm[M_VER] = cver
      spm[M_PKT_ID] = pm[4usize]
      spm[M_SUB_COUNT] = cnt
      let p0: usize = b_meta[7usize]
      let np: i32 = encode_mqtt_packet(
        out_wire, p0, out_cap, &dsrc, spm,
        &dummy, &dummy, sub_rcs, &dummy, &dummy, &dummy, &dummy
      )
      if np < 0i32 { return np }
      trace_dig[0usize] = fnv_slice(trace_dig[0usize], out_wire, p0, (np as usize) - p0)
      b_meta[7usize] = np as usize
      return MQTT_OK
    }
  }

  if ptype == PKT_UNSUBSCRIBE {
    let cnt: usize = pm[18usize]
    region unsubr {
      let mut unsub_rcs = alloc<usize>(64usize) in unsubr
      let mut i: usize = 0usize
      while i < cnt {
        let rrc: i32 = trie_remove(
          src, sub_off[i], sub_len[i], cid,
          t_plus, t_exact_head, t_hash_head,
          e_used, e_parent, e_hash, e_soff, e_slen, e_child, seg_pool,
          sub_cid, sub_active, sub_next
        )
        if rrc < 0i32 { return rrc }
        unsub_rcs[i] = if rrc > 0i32 { 0usize } else { 17usize } // 0x00 Success or 0x11 No subscription existed
        i = i + 1usize
      }
      let mut upm = alloc<usize>(40usize) in unsubr
      clear_pkt_meta(upm)
      let dummy: [usize; 4] = [0usize, 0usize, 0usize, 0usize]
      let dsrc: [u8; 4] = [0u8, 0u8, 0u8, 0u8]
      upm[M_TYPE] = PKT_UNSUBACK
      upm[M_VER] = cver
      upm[M_PKT_ID] = pm[4usize]
      upm[M_SUB_COUNT] = cnt
      let p0: usize = b_meta[7usize]
      let np: i32 = encode_mqtt_packet(
        out_wire, p0, out_cap, &dsrc, upm,
        &dummy, &dummy, unsub_rcs, &dummy, &dummy, &dummy, &dummy
      )
      if np < 0i32 { return np }
      trace_dig[0usize] = fnv_slice(trace_dig[0usize], out_wire, p0, (np as usize) - p0)
      b_meta[7usize] = np as usize
      return MQTT_OK
    }
  }

  if ptype == PKT_PINGREQ {
    return brk_emit_simple_reply(PKT_PINGRESP, cver, 0usize, 0usize, 0usize, out_wire, out_cap, b_meta, trace_dig)
  }

  if ptype == PKT_DISCONNECT {
    if cid < MAX_CLIENTS && cl_used[cid] != 0u8 {
      if pm[5usize] == 4usize {
        // MQTT 5.0 Reason Code 0x04: Disconnect with Will Message!
        return brk_abrupt_disconnect(
          cid, b_meta, b_pool, trace_dig, cl_used, cl_conn, cl_clean,
          cl_has_will, cl_will_qos, cl_will_ret, cl_will_toff, cl_will_tlen, cl_will_poff, cl_will_plen,
          ret_used, ret_toff, ret_tlen, ret_poff, ret_plen, ret_qos,
          oq_used, oq_cid, oq_toff, oq_tlen, oq_poff, oq_plen, oq_qos, oq_ret,
          t_plus, t_exact_head, t_hash_head, e_used, e_parent, e_hash, e_soff, e_slen, e_child, seg_pool,
          sub_cid, sub_qos_arr, sub_active, sub_next
        )
      }
      // Graceful disconnect: suppress LWT!
      cl_conn[cid] = 0u8
      cl_has_will[cid] = 0u8
    }
    return MQTT_OK
  }

  MQTT_OK
}

// ============================================================================
// 7. 1,000,000-Packet Matched-Core Race (10,240-Filter Trie + QoS + Retained)
// ============================================================================

fn append_lit_u(dst: &mut [u8], pos: usize, s: str, n: usize) -> usize {
  let mut p: usize = pos + copy_str(dst, pos, s)
  p = p + write_u64_dec(dst, p, n as u64)
  p
}

// Build 10,240 deterministic topic filters (exact, '+', '#', '+/#', '$SYS/...', root '#')
fn build_bench_trie(
  t_meta: &mut [usize],
  t_plus: &mut [i32],
  t_exact_head: &mut [i32],
  t_hash_head: &mut [i32],
  e_used: &mut [u8],
  e_parent: &mut [usize],
  e_hash: &mut [u64],
  e_soff: &mut [usize],
  e_slen: &mut [usize],
  e_child: &mut [i32],
  seg_pool: &mut [u8],
  sub_cid: &mut [usize],
  sub_qos_arr: &mut [u8],
  sub_active: &mut [u8],
  sub_next: &mut [i32]
) -> i32
  requires t_meta.len() >= 4usize && t_plus.len() >= 3usize
{
  trie_init(t_meta, t_plus, t_exact_head, t_hash_head, e_used, e_hash)
  region btr {
    let mut fbuf = alloc<u8>(64usize) in btr
    let mut sid: usize = 1usize

    // 1. 8,192 exact filters: r<0..7>/z<0..7>/d<0..127>/t
    for r in 0usize..8usize {
      for z in 0usize..8usize {
        for d in 0usize..128usize {
          let mut p: usize = append_lit_u(fbuf, 0usize, "r", r)
          p = append_lit_u(fbuf, p, "/z", z)
          p = append_lit_u(fbuf, p, "/d", d)
          p = p + copy_str(fbuf, p, "/t")
          let rc: i32 = trie_insert(
            fbuf, 0usize, p, sid, sid % 3usize,
            t_meta, t_plus, t_exact_head, t_hash_head,
            e_used, e_parent, e_hash, e_soff, e_slen, e_child, seg_pool,
            sub_cid, sub_qos_arr, sub_active, sub_next
          )
          if rc != MQTT_OK { return rc }
          sid = sid + 1usize
        }
      }
    }

    // 2. 1,024 '+' filters: r<0..7>/+/d<0..127>/t
    for r in 0usize..8usize {
      for d in 0usize..128usize {
        let mut p: usize = append_lit_u(fbuf, 0usize, "r", r)
        p = append_lit_u(fbuf, p, "/+/d", d)
        p = p + copy_str(fbuf, p, "/t")
        let rc: i32 = trie_insert(
          fbuf, 0usize, p, sid, sid % 3usize,
          t_meta, t_plus, t_exact_head, t_hash_head,
          e_used, e_parent, e_hash, e_soff, e_slen, e_child, seg_pool,
          sub_cid, sub_qos_arr, sub_active, sub_next
        )
        if rc != MQTT_OK { return rc }
        sid = sid + 1usize
      }
    }

    // 3. 512 '#' filters: r<0..7>/z<0..7>/s<0..7>/#
    for r in 0usize..8usize {
      for z in 0usize..8usize {
        for s in 0usize..8usize {
          let mut p: usize = append_lit_u(fbuf, 0usize, "r", r)
          p = append_lit_u(fbuf, p, "/z", z)
          p = append_lit_u(fbuf, p, "/s", s)
          p = p + copy_str(fbuf, p, "/#")
          let rc: i32 = trie_insert(
            fbuf, 0usize, p, sid, sid % 3usize,
            t_meta, t_plus, t_exact_head, t_hash_head,
            e_used, e_parent, e_hash, e_soff, e_slen, e_child, seg_pool,
            sub_cid, sub_qos_arr, sub_active, sub_next
          )
          if rc != MQTT_OK { return rc }
          sid = sid + 1usize
        }
      }
    }

    // 4. 256 '+/#' filters: r<0..7>/+/s<0..31>/#
    for r in 0usize..8usize {
      for s in 0usize..32usize {
        let mut p: usize = append_lit_u(fbuf, 0usize, "r", r)
        p = append_lit_u(fbuf, p, "/+/s", s)
        p = p + copy_str(fbuf, p, "/#")
        let rc: i32 = trie_insert(
          fbuf, 0usize, p, sid, sid % 3usize,
          t_meta, t_plus, t_exact_head, t_hash_head,
          e_used, e_parent, e_hash, e_soff, e_slen, e_child, seg_pool,
          sub_cid, sub_qos_arr, sub_active, sub_next
        )
        if rc != MQTT_OK { return rc }
        sid = sid + 1usize
      }
    }

    // 5. 254 '$SYS' exact + '$SYS/broker/+' + root '#' = 256 (Total = 10,240 filters!)
    for k in 0usize..254usize {
      let p: usize = append_lit_u(fbuf, 0usize, "$SYS/broker/s", k)
      let rc: i32 = trie_insert(
        fbuf, 0usize, p, sid, 0usize,
        t_meta, t_plus, t_exact_head, t_hash_head,
        e_used, e_parent, e_hash, e_soff, e_slen, e_child, seg_pool,
        sub_cid, sub_qos_arr, sub_active, sub_next
      )
      if rc != MQTT_OK { return rc }
      sid = sid + 1usize
    }
    let p_sysp: usize = copy_str(fbuf, 0usize, "$SYS/broker/+")
    let rc_sp: i32 = trie_insert(
      fbuf, 0usize, p_sysp, sid, 1usize,
      t_meta, t_plus, t_exact_head, t_hash_head,
      e_used, e_parent, e_hash, e_soff, e_slen, e_child, seg_pool,
      sub_cid, sub_qos_arr, sub_active, sub_next
    )
    if rc_sp != MQTT_OK { return rc_sp }
    sid = sid + 1usize

    fbuf[0usize] = 35u8 // "#"
    let rc_rh: i32 = trie_insert(
      fbuf, 0usize, 1usize, sid, 1usize,
      t_meta, t_plus, t_exact_head, t_hash_head,
      e_used, e_parent, e_hash, e_soff, e_slen, e_child, seg_pool,
      sub_cid, sub_qos_arr, sub_active, sub_next
    )
    rc_rh
  }
}

fn run_bench_shard(
  shard_id: usize,
  pkts_per_shard: usize,
  t_plus: &[i32],
  t_exact_head: &[i32],
  t_hash_head: &[i32],
  e_used: &[u8],
  e_parent: &[usize],
  e_hash: &[u64],
  e_soff: &[usize],
  e_slen: &[usize],
  e_child: &[i32],
  seg_pool: &[u8],
  sub_cid: &[usize],
  sub_qos_arr: &[u8],
  sub_active: &[u8],
  sub_next: &[i32]
) -> u64
  requires e_hash.len() >= 131072usize && e_parent.len() >= 65536usize && e_slen.len() >= 65536usize && e_soff.len() >= 65536usize
{
  region sr {
    let mut src = alloc<u8>(128usize) in sr
    let mut wbuf = alloc<u8>(256usize) in sr
    let mut obuf = alloc<u8>(256usize) in sr
    let mut pm = alloc<usize>(40usize) in sr
    let mut rpm = alloc<usize>(40usize) in sr
    let mut sub_off = alloc<usize>(64usize) in sr
    let mut sub_len = alloc<usize>(64usize) in sr
    let mut sub_opt = alloc<usize>(64usize) in sr
    let mut up_koff = alloc<usize>(16usize) in sr
    let mut up_klen = alloc<usize>(16usize) in sr
    let mut up_voff = alloc<usize>(16usize) in sr
    let mut up_vlen = alloc<usize>(16usize) in sr
    let mut dummy_cm = alloc<u8>(4usize) in sr
    let mut dummy_cq = alloc<u8>(4usize) in sr
    let mut tm_soff = alloc<usize>(32usize) in sr
    let mut tm_slen = alloc<usize>(32usize) in sr
    let mut tm_shash = alloc<u64>(32usize) in sr
    let mut tm_snode = alloc<usize>(128usize) in sr
    let mut tm_sdep = alloc<usize>(128usize) in sr

    let mut q2_active = alloc<u8>(64usize) in sr
    let mut ret_hash = alloc<u64>(64usize) in sr
    let mut ret_used = alloc<u8>(64usize) in sr
    for k in 0usize..64usize {
      q2_active[k] = 0u8
      ret_hash[k] = 0u64
      ret_used[k] = 0u8
    }
    let mut ret_cnt: u64 = 0u64

    let mut dig: u64 = fnv_u64(FNV_OFFSET, shard_id as u64)
    let mut rng: u64 = wrapping_mul((shard_id as u64) + 1u64, 6364136223846793005u64) + 1442695040888963407u64
    let mut stats: [u64; 2] = [0u64, 0u64]
    let mut last_q2_pid: usize = 1usize

    let mut i: usize = 0usize
    clear_pkt_meta(pm)
    clear_pkt_meta(rpm)
    while i < pkts_per_shard {
      rng = wrapping_mul(rng, 6364136223846793005u64) + 1442695040888963407u64
      let rv: usize = ((rng >> 32u64) as usize)
      let kind: usize = i & 7usize
      let r: usize = rv & 7usize
      let z: usize = (rv >> 3usize) & 7usize
      let d: usize = (rv >> 6usize) & 127usize
      let s: usize = (rv >> 13usize) & 7usize
      let pid: usize = ((i + shard_id * 17usize) & 16383usize) + 1usize

      pm[19usize] = 0usize
      pm[35usize] = 0usize
      pm[1usize] = 0usize
      pm[4usize] = 0usize
      let mut ver: usize = MQTT_V311

      if kind == 0usize {
        // MQTT 3.1.1 PUBLISH QoS 0: r<r>/z<z>/d<d>/t  payload="temp=22.5"
        src[0usize] = 114u8
        src[1usize] = (48usize + r) as u8
        src[2usize] = 47u8
        src[3usize] = 122u8
        src[4usize] = (48usize + z) as u8
        src[5usize] = 47u8
        src[6usize] = 100u8
        let mut p: usize = 7usize + write_u64_dec(src, 7usize, d as u64)
        src[p] = 47u8
        src[p + 1usize] = 116u8
        p = p + 2usize
        let tlen: usize = p
        let plen: usize = 9usize
        src[p] = 116u8; src[p + 1usize] = 101u8; src[p + 2usize] = 109u8
        src[p + 3usize] = 112u8; src[p + 4usize] = 61u8; src[p + 5usize] = 50u8
        src[p + 6usize] = 50u8; src[p + 7usize] = 46u8; src[p + 8usize] = 53u8
        pm[0usize] = PKT_PUBLISH
        pm[1usize] = 0usize
        pm[2usize] = MQTT_V311
        pm[8usize] = 0usize
        pm[9usize] = tlen
        pm[10usize] = tlen
        pm[11usize] = plen
      } else if kind == 1usize {
        // MQTT 5.0 PUBLISH QoS 1 + RETAIN + props: r<r>/z<z>/s<s>/v payload="val=99"
        ver = MQTT_V50
        src[0usize] = 114u8; src[1usize] = (48usize + r) as u8; src[2usize] = 47u8
        src[3usize] = 122u8; src[4usize] = (48usize + z) as u8; src[5usize] = 47u8
        src[6usize] = 115u8; src[7usize] = (48usize + s) as u8; src[8usize] = 47u8
        src[9usize] = 118u8
        let tlen: usize = 10usize
        let plen: usize = 6usize
        src[10usize] = 118u8; src[11usize] = 97u8; src[12usize] = 108u8
        src[13usize] = 61u8; src[14usize] = 57u8; src[15usize] = 57u8
        pm[0usize] = PKT_PUBLISH
        pm[1usize] = 3usize // QoS 1 + RETAIN
        pm[2usize] = MQTT_V50
        pm[4usize] = pid
        pm[8usize] = 0usize
        pm[9usize] = tlen
        pm[10usize] = tlen
        pm[11usize] = plen
        pm[19usize] = PM_PAYLOAD_FMT | PM_MSG_EXPIRY
        pm[20usize] = 1usize
        pm[21usize] = 60usize
      } else if kind == 2usize {
        // MQTT 5.0 PUBLISH QoS 2 + User Property: r<r>/z<z>/d<d>/t payload="cmd=arm" src=edge
        ver = MQTT_V50
        last_q2_pid = pid
        src[0usize] = 114u8; src[1usize] = (48usize + r) as u8; src[2usize] = 47u8
        src[3usize] = 122u8; src[4usize] = (48usize + z) as u8; src[5usize] = 47u8
        src[6usize] = 100u8
        let mut p: usize = 7usize + write_u64_dec(src, 7usize, d as u64)
        src[p] = 47u8; src[p + 1usize] = 116u8
        p = p + 2usize
        let tlen: usize = p
        let plen: usize = 7usize
        src[p] = 99u8; src[p + 1usize] = 109u8; src[p + 2usize] = 100u8
        src[p + 3usize] = 61u8; src[p + 4usize] = 97u8; src[p + 5usize] = 114u8
        src[p + 6usize] = 109u8
        let k_off: usize = p + plen
        src[k_off] = 115u8; src[k_off + 1usize] = 114u8; src[k_off + 2usize] = 99u8
        let v_off: usize = k_off + 3usize
        src[v_off] = 101u8; src[v_off + 1usize] = 100u8; src[v_off + 2usize] = 103u8; src[v_off + 3usize] = 101u8
        pm[0usize] = PKT_PUBLISH
        pm[1usize] = 4usize // QoS 2
        pm[2usize] = MQTT_V50
        pm[4usize] = pid
        pm[8usize] = 0usize
        pm[9usize] = tlen
        pm[10usize] = tlen
        pm[11usize] = plen
        up_koff[0usize] = k_off
        up_klen[0usize] = 3usize
        up_voff[0usize] = v_off
        up_vlen[0usize] = 4usize
        pm[35usize] = 1usize
      } else if kind == 3usize {
        // MQTT 5.0 PUBREL completing QoS 2
        ver = MQTT_V50
        pm[0usize] = PKT_PUBREL
        pm[1usize] = 2usize
        pm[2usize] = MQTT_V50
        pm[4usize] = last_q2_pid
      } else if kind == 4usize {
        // MQTT 3.1.1 PUBLISH QoS 0 on $SYS topic (tests $SYS isolation!)
        let ksys: usize = rv & 253usize
        let tlen: usize = append_lit_u(src, 0usize, "$SYS/broker/s", ksys)
        src[tlen] = 111u8; src[tlen + 1usize] = 107u8
        pm[0usize] = PKT_PUBLISH
        pm[1usize] = 0usize
        pm[2usize] = MQTT_V311
        pm[8usize] = 0usize
        pm[9usize] = tlen
        pm[10usize] = tlen
        pm[11usize] = 2usize
      } else if kind == 5usize {
        // MQTT 3.1.1 PUBLISH QoS 1 + RETAIN with empty payload (deletes retained!)
        src[0usize] = 114u8; src[1usize] = (48usize + r) as u8; src[2usize] = 47u8
        src[3usize] = 122u8; src[4usize] = (48usize + z) as u8; src[5usize] = 47u8
        src[6usize] = 115u8; src[7usize] = (48usize + s) as u8; src[8usize] = 47u8
        src[9usize] = 118u8
        pm[0usize] = PKT_PUBLISH
        pm[1usize] = 3usize // QoS 1 + RETAIN
        pm[2usize] = MQTT_V311
        pm[4usize] = pid
        pm[8usize] = 0usize
        pm[9usize] = 10usize
        pm[10usize] = 10usize
        pm[11usize] = 0usize
      } else if kind == 6usize {
        // MQTT 5.0 PUBLISH QoS 2 DUP=1
        ver = MQTT_V50
        src[0usize] = 114u8; src[1usize] = (48usize + r) as u8; src[2usize] = 47u8
        src[3usize] = 122u8; src[4usize] = (48usize + z) as u8; src[5usize] = 47u8
        src[6usize] = 100u8
        let mut p: usize = 7usize + write_u64_dec(src, 7usize, d as u64)
        src[p] = 47u8; src[p + 1usize] = 116u8
        p = p + 2usize
        let tlen: usize = p
        src[p] = 100u8; src[p + 1usize] = 117u8; src[p + 2usize] = 112u8
        pm[0usize] = PKT_PUBLISH
        pm[1usize] = 12usize // DUP=1 + QoS 2
        pm[2usize] = MQTT_V50
        pm[4usize] = last_q2_pid
        pm[8usize] = 0usize
        pm[9usize] = tlen
        pm[10usize] = tlen
        pm[11usize] = 3usize
      } else {
        // PINGREQ
        pm[0usize] = PKT_PINGREQ
        pm[1usize] = 0usize
        pm[2usize] = MQTT_V311
      }

      // 1. Encode wire packet
      let wlen_i: i32 = encode_mqtt_packet(
        wbuf, 0usize, 256usize, src, pm,
        sub_off, sub_len, sub_opt, up_koff, up_klen, up_voff, up_vlen
      )
      if wlen_i < 0i32 { return 0u64 }
      let wlen: usize = wlen_i as usize

      // 2. Decode wire packet (strict OASIS validation)
      let drc: i32 = decode_mqtt_packet(
        wbuf, 0usize, wlen, ver, pm,
        sub_off, sub_len, sub_opt, up_koff, up_klen, up_voff, up_vlen
      )
      if drc != MQTT_OK { return 0u64 }

      // 3. Trie fanout + QoS 0/1/2 transition + Retained update + Response re-encode
      let ptype: usize = pm[0usize]
      if ptype == PKT_PUBLISH {
        let flags: usize = pm[1usize]
        let qos: usize = (flags >> 1usize) & 3usize
        let retain: usize = flags & 1usize
        let qslot: usize = pm[4usize] & 63usize
        let mut do_deliver: bool = true
        if qos == 2usize {
          if q2_active[qslot] != 0u8 {
            do_deliver = false
          } else {
            q2_active[qslot] = 1u8
          }
        }
        if do_deliver {
          trie_match_topic_buf(
            wbuf, pm[8usize], pm[9usize],
            t_plus, t_exact_head, t_hash_head,
            e_used, e_parent, e_hash, e_soff, e_slen, e_child, seg_pool,
            sub_cid, sub_qos_arr, sub_active, sub_next,
            false, dummy_cm, dummy_cq, tm_soff, tm_slen, tm_shash, tm_snode, tm_sdep, &mut stats
          )
          dig = fnv_u64(dig, stats[0usize])
          dig = fnv_u64(dig, stats[1usize])
          if retain != 0usize {
            let rslot: usize = (r << 3usize) | z
            if pm[11usize] == 0usize {
              if ret_used[rslot] != 0u8 {
                ret_used[rslot] = 0u8
                ret_cnt = ret_cnt - 1u64
              }
            } else {
              if ret_used[rslot] == 0u8 {
                ret_used[rslot] = 1u8
                ret_cnt = ret_cnt + 1u64
              }
              ret_hash[rslot] = fnv_slice(FNV_OFFSET, wbuf, pm[10usize], pm[11usize])
            }
          }
        }
        if qos == 0usize {
          // Re-encode fanned-out PUBLISH
          rpm[0usize] = PKT_PUBLISH
          rpm[1usize] = 0usize
          rpm[2usize] = ver
          rpm[8usize] = pm[8usize]
          rpm[9usize] = pm[9usize]
          rpm[10usize] = pm[10usize]
          rpm[11usize] = pm[11usize]
        } else if qos == 1usize {
          rpm[0usize] = PKT_PUBACK
          rpm[2usize] = ver
          rpm[4usize] = pm[4usize]
        } else {
          rpm[0usize] = PKT_PUBREC
          rpm[2usize] = ver
          rpm[4usize] = pm[4usize]
        }
      } else if ptype == PKT_PUBREL {
        let qslot: usize = pm[4usize] & 63usize
        q2_active[qslot] = 0u8
        rpm[0usize] = PKT_PUBCOMP
        rpm[2usize] = ver
        rpm[4usize] = pm[4usize]
      } else {
        rpm[0usize] = PKT_PINGRESP
        rpm[2usize] = ver
      }

      let olen_i: i32 = encode_mqtt_packet(
        obuf, 0usize, 256usize, wbuf, rpm,
        sub_off, sub_len, sub_opt, up_koff, up_klen, up_voff, up_vlen
      )
      if olen_i < 0i32 { return 0u64 }
      dig = fnv_slice(dig, obuf, 0usize, olen_i as usize)
      i = i + 1usize
    }

    dig = fnv_u64(dig, ret_cnt)
    dig
  }
}

fn run_bench(packets: usize, jobs: usize, color: bool) -> i32 {
  let shards: usize = 64usize
  let pkts_per_shard: usize = packets / shards
  if pkts_per_shard == 0usize {
    stderr_str("phase_mqtt: --packets must be >= 64\n")
    return 2i32
  }
  let actual_pkts: u64 = (shards as u64) * (pkts_per_shard as u64)

  region br {
    let mut t_meta = alloc<usize>(4usize) in br
    let mut t_plus = alloc<i32>(TRIE_NODE_CAP * 4usize) in br
    let mut t_exact_head = alloc<i32>(32768usize) in br
    let mut t_hash_head = alloc<i32>(32768usize) in br
    let mut e_used = alloc<u8>(65536usize) in br
    let mut e_parent = alloc<usize>(65536usize) in br
    let mut e_hash = alloc<u64>(TRIE_EDGE_CAP * 2usize) in br
    let mut e_soff = alloc<usize>(65536usize) in br
    let mut e_slen = alloc<usize>(65536usize) in br
    let mut e_child = alloc<i32>(65536usize) in br
    let mut seg_pool = alloc<u8>(262144usize) in br
    let mut sub_cid = alloc<usize>(32768usize) in br
    let mut sub_qos_arr = alloc<u8>(32768usize) in br
    let mut sub_active = alloc<u8>(32768usize) in br
    let mut sub_next = alloc<i32>(32768usize) in br

    let brc: i32 = build_bench_trie(
      t_meta, t_plus, t_exact_head, t_hash_head,
      e_used, e_parent, e_hash, e_soff, e_slen, e_child, seg_pool,
      sub_cid, sub_qos_arr, sub_active, sub_next
    )
    if brc != MQTT_OK {
      stderr_str("phase_mqtt bench: failed to build 10,240-filter trie\n")
      return 1i32
    }

    let mut s_dig = alloc<u64>(shards) in br
    for s in 0usize..shards { s_dig[s] = 0u64 }

    let t0: u64 = now_ns()
    if jobs <= 1usize {
      for s in 0usize..shards {
        s_dig[s] = run_bench_shard(
          s, pkts_per_shard,
          t_plus, t_exact_head, t_hash_head,
          e_used, e_parent, e_hash, e_soff, e_slen, e_child, seg_pool,
          sub_cid, sub_qos_arr, sub_active, sub_next
        )
      }
    } else {
      par for s in 0usize..shards {
        s_dig[s] = run_bench_shard(
          s, pkts_per_shard,
          t_plus, t_exact_head, t_hash_head,
          e_used, e_parent, e_hash, e_soff, e_slen, e_child, seg_pool,
          sub_cid, sub_qos_arr, sub_active, sub_next
        )
      }
    }
    let t1: u64 = now_ns()

    let mut digest: u64 = 0u64
    for s in 0usize..shards {
      if s_dig[s] == 0u64 {
        stderr_str("phase_mqtt bench: internal shard error\n")
        return 1i32
      }
      digest = digest ^ s_dig[s]
    }
    let dt_ns: u64 = if t1 > t0 { t1 - t0 } else { 1u64 }
    let ms_100: u64 = (dt_ns + 5000u64) / 10000u64
    let pkt_s: u64 = (actual_pkts * 1000000000u64) / dt_ns

    stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;34;211;238m")
    stdout_str("BENCH OK"); stdout_esc(color, "[0m")
    stdout_str(" packets="); stdout_u64(actual_pkts)
    stdout_str(" filters="); stdout_u64(t_meta[2usize] as u64)
    stdout_str(" jobs="); stdout_u64(jobs as u64)
    stdout_str(" ms="); stdout_fixed2(ms_100)
    stdout_str(" pkt_s="); stdout_u64(pkt_s)
    stdout_str(" digest="); stdout_hex_u64(digest)
    stdout_str("\n")
    0i32
  }
}

// ============================================================================
// 8. Comprehensive 28-Case Selftest (3.1.1/5.0, Trie, QoS 0/1/2, Retained, LWT)
// ============================================================================

fn st_roundtrip_pkt(
  wire: &[u8],
  wlen: usize,
  ver: usize,
  out: &mut [u8],
  pm: &mut [usize],
  sub_off: &mut [usize],
  sub_len: &mut [usize],
  sub_opt: &mut [usize],
  up_koff: &mut [usize],
  up_klen: &mut [usize],
  up_voff: &mut [usize],
  up_vlen: &mut [usize]
) -> u64
  requires pm.len() >= 40usize
{
  let rc: i32 = decode_mqtt_packet(
    wire, 0usize, wlen, ver, pm,
    sub_off, sub_len, sub_opt, up_koff, up_klen, up_voff, up_vlen
  )
  if rc != MQTT_OK || pm[3usize] != wlen { return 0u64 }
  let h1: u64 = hash_decoded_packet(FNV_OFFSET, wire, pm, sub_off, sub_len, sub_opt, up_koff, up_klen, up_voff, up_vlen)
  let olen_i: i32 = encode_mqtt_packet(
    out, 0usize, 4096usize, wire, pm,
    sub_off, sub_len, sub_opt, up_koff, up_klen, up_voff, up_vlen
  )
  if olen_i < 0i32 || (olen_i as usize) != wlen { return 0u64 }
  if !bytes_eq(wire, 0usize, wlen, out, 0usize, wlen) { return 0u64 }
  fnv_slice(h1, out, 0usize, wlen)
}

fn st_str_match(f: str, t: str) -> bool {
  let fl: usize = f.len()
  let tl: usize = t.len()
  region r {
    let mut fb = alloc<u8>(128usize) in r
    let mut tb = alloc<u8>(128usize) in r
    let _c1: usize = copy_str(fb, 0usize, f)
    let _c2: usize = copy_str(tb, 0usize, t)
    topic_matches_filter(fb, 0usize, fl, tb, 0usize, tl)
  }
}

fn st_valid_filter(f: str) -> i32 {
  let fl: usize = f.len()
  region r {
    let mut fb = alloc<u8>(128usize) in r
    let _c1: usize = copy_str(fb, 0usize, f)
    validate_topic_filter(fb, 0usize, fl)
  }
}

fn st_brk_connect(
  ver: usize,
  cid_str: str,
  clean: bool,
  has_will: bool,
  will_qos: usize,
  will_ret: bool,
  will_topic: str,
  will_pay: str,
  src: &mut [u8],
  wbuf: &mut [u8],
  pm: &mut [usize],
  sub_off: &mut [usize],
  sub_len: &mut [usize],
  sub_opt: &mut [usize],
  up_koff: &mut [usize],
  up_klen: &mut [usize],
  up_voff: &mut [usize],
  up_vlen: &mut [usize]
) -> i32
  requires pm.len() >= 40usize
{
  clear_pkt_meta(pm)
  let mut p: usize = 0usize
  let cl: usize = copy_str(src, p, cid_str)
  pm[12usize] = p; pm[13usize] = cl; p = p + cl
  let mut cf: usize = if clean { 2usize } else { 0usize }
  if has_will {
    cf = cf | 4usize | (will_qos << 3usize) | (if will_ret { 32usize } else { 0usize })
    let wtl: usize = copy_str(src, p, will_topic)
    pm[8usize] = p; pm[9usize] = wtl; p = p + wtl
    let wpl: usize = copy_str(src, p, will_pay)
    pm[10usize] = p; pm[11usize] = wpl; p = p + wpl
    pm[38usize] = will_qos
    pm[39usize] = if will_ret { 1usize } else { 0usize }
  }
  pm[0usize] = PKT_CONNECT
  pm[2usize] = ver
  pm[6usize] = cf
  pm[7usize] = 60usize
  let wl: i32 = encode_mqtt_packet(wbuf, 0usize, 4096usize, src, pm, sub_off, sub_len, sub_opt, up_koff, up_klen, up_voff, up_vlen)
  if wl < 0i32 { return wl }
  let drc: i32 = decode_mqtt_packet(wbuf, 0usize, wl as usize, ver, pm, sub_off, sub_len, sub_opt, up_koff, up_klen, up_voff, up_vlen)
  if drc != MQTT_OK { return drc }
  wl
}

fn st_brk_publish(
  ver: usize,
  topic: str,
  pay: str,
  qos: usize,
  retain: bool,
  dup: bool,
  pid: usize,
  src: &mut [u8],
  wbuf: &mut [u8],
  pm: &mut [usize],
  sub_off: &mut [usize],
  sub_len: &mut [usize],
  sub_opt: &mut [usize],
  up_koff: &mut [usize],
  up_klen: &mut [usize],
  up_voff: &mut [usize],
  up_vlen: &mut [usize]
) -> i32
  requires pm.len() >= 40usize
{
  clear_pkt_meta(pm)
  let tl: usize = copy_str(src, 0usize, topic)
  let pl: usize = copy_str(src, tl, pay)
  pm[0usize] = PKT_PUBLISH
  pm[1usize] = (if dup { 8usize } else { 0usize }) | (qos << 1usize) | (if retain { 1usize } else { 0usize })
  pm[2usize] = ver
  pm[4usize] = pid
  pm[8usize] = 0usize; pm[9usize] = tl
  pm[10usize] = tl; pm[11usize] = pl
  let wl: i32 = encode_mqtt_packet(wbuf, 0usize, 4096usize, src, pm, sub_off, sub_len, sub_opt, up_koff, up_klen, up_voff, up_vlen)
  if wl < 0i32 { return wl }
  let drc: i32 = decode_mqtt_packet(wbuf, 0usize, wl as usize, ver, pm, sub_off, sub_len, sub_opt, up_koff, up_klen, up_voff, up_vlen)
  if drc != MQTT_OK { return drc }
  wl
}

fn st_brk_sub1(
  ver: usize,
  pid: usize,
  flt: str,
  qos: usize,
  src: &mut [u8],
  wbuf: &mut [u8],
  pm: &mut [usize],
  sub_off: &mut [usize],
  sub_len: &mut [usize],
  sub_opt: &mut [usize],
  up_koff: &mut [usize],
  up_klen: &mut [usize],
  up_voff: &mut [usize],
  up_vlen: &mut [usize]
) -> i32
  requires pm.len() >= 40usize
{
  clear_pkt_meta(pm)
  let fl: usize = copy_str(src, 0usize, flt)
  pm[0usize] = PKT_SUBSCRIBE
  pm[1usize] = 2usize
  pm[2usize] = ver
  pm[4usize] = pid
  pm[18usize] = 1usize
  sub_off[0usize] = 0usize
  sub_len[0usize] = fl
  sub_opt[0usize] = qos
  let wl: i32 = encode_mqtt_packet(wbuf, 0usize, 4096usize, src, pm, sub_off, sub_len, sub_opt, up_koff, up_klen, up_voff, up_vlen)
  if wl < 0i32 { return wl }
  let drc: i32 = decode_mqtt_packet(wbuf, 0usize, wl as usize, ver, pm, sub_off, sub_len, sub_opt, up_koff, up_klen, up_voff, up_vlen)
  if drc != MQTT_OK { return drc }
  wl
}

fn run_selftest(color: bool, dump: bool) -> i32 {
  region sr {
    let mut src = alloc<u8>(4096usize) in sr
    let mut wbuf = alloc<u8>(4096usize) in sr
    let mut obuf = alloc<u8>(4096usize) in sr
    let mut stage = alloc<u8>(4096usize) in sr
    let mut pm = alloc<usize>(40usize) in sr
    let mut sub_off = alloc<usize>(64usize) in sr
    let mut sub_len = alloc<usize>(64usize) in sr
    let mut sub_opt = alloc<usize>(64usize) in sr
    let mut up_koff = alloc<usize>(16usize) in sr
    let mut up_klen = alloc<usize>(16usize) in sr
    let mut up_voff = alloc<usize>(16usize) in sr
    let mut up_vlen = alloc<usize>(16usize) in sr

    // Trie + Broker arenas
    let mut t_meta = alloc<usize>(4usize) in sr
    let mut t_plus = alloc<i32>(TRIE_NODE_CAP * 4usize) in sr
    let mut t_exact_head = alloc<i32>(32768usize) in sr
    let mut t_hash_head = alloc<i32>(32768usize) in sr
    let mut e_used = alloc<u8>(65536usize) in sr
    let mut e_parent = alloc<usize>(65536usize) in sr
    let mut e_hash = alloc<u64>(TRIE_EDGE_CAP * 2usize) in sr
    let mut e_soff = alloc<usize>(65536usize) in sr
    let mut e_slen = alloc<usize>(65536usize) in sr
    let mut e_child = alloc<i32>(65536usize) in sr
    let mut seg_pool = alloc<u8>(262144usize) in sr
    let mut sub_cid = alloc<usize>(32768usize) in sr
    let mut sub_qos_arr = alloc<u8>(32768usize) in sr
    let mut sub_active = alloc<u8>(32768usize) in sr
    let mut sub_next = alloc<i32>(32768usize) in sr

    let mut b_meta = alloc<usize>(8usize) in sr
    let mut b_pool = alloc<u8>(65536usize) in sr
    let mut out_wire = alloc<u8>(8192usize) in sr
    let mut cl_used = alloc<u8>(64usize) in sr
    let mut cl_conn = alloc<u8>(64usize) in sr
    let mut cl_clean = alloc<u8>(64usize) in sr
    let mut cl_ver = alloc<u8>(64usize) in sr
    let mut cl_id_off = alloc<usize>(64usize) in sr
    let mut cl_id_len = alloc<usize>(64usize) in sr
    let mut cl_has_will = alloc<u8>(64usize) in sr
    let mut cl_will_qos = alloc<u8>(64usize) in sr
    let mut cl_will_ret = alloc<u8>(64usize) in sr
    let mut cl_will_toff = alloc<usize>(64usize) in sr
    let mut cl_will_tlen = alloc<usize>(64usize) in sr
    let mut cl_will_poff = alloc<usize>(64usize) in sr
    let mut cl_will_plen = alloc<usize>(64usize) in sr
    let mut ret_used = alloc<u8>(128usize) in sr
    let mut ret_toff = alloc<usize>(128usize) in sr
    let mut ret_tlen = alloc<usize>(128usize) in sr
    let mut ret_poff = alloc<usize>(128usize) in sr
    let mut ret_plen = alloc<usize>(128usize) in sr
    let mut ret_qos = alloc<u8>(128usize) in sr
    let mut oq_used = alloc<u8>(512usize) in sr
    let mut oq_cid = alloc<usize>(512usize) in sr
    let mut oq_toff = alloc<usize>(512usize) in sr
    let mut oq_tlen = alloc<usize>(512usize) in sr
    let mut oq_poff = alloc<usize>(512usize) in sr
    let mut oq_plen = alloc<usize>(512usize) in sr
    let mut oq_qos = alloc<u8>(512usize) in sr
    let mut oq_ret = alloc<u8>(512usize) in sr
    let mut q2_used = alloc<u8>(256usize) in sr
    let mut q2_cid = alloc<usize>(256usize) in sr
    let mut q2_pid = alloc<usize>(256usize) in sr
    let mut q1_used = alloc<u8>(256usize) in sr
    let mut q1_cid = alloc<usize>(256usize) in sr
    let mut q1_pid = alloc<usize>(256usize) in sr
    let mut out_cid = alloc<usize>(1usize) in sr
    out_cid[0usize] = 0usize
    let mut trace_dig = alloc<u64>(1usize) in sr
    trace_dig[0usize] = FNV_OFFSET
    let mut dummy_cm = alloc<u8>(64usize) in sr
    let mut dummy_cq = alloc<u8>(64usize) in sr

    let mut overall: u64 = FNV_OFFSET
    let mut pass: usize = 0usize
    let mut tc: usize = 0usize
    while tc < 28usize {
      let mut cdig: u64 = 0u64

      if tc == 0usize {
        // Case 0: Varint boundary values (0, 127, 128, 16383, 16384, 2097151, 2097152, 268435455)
        let vals: [usize; 8] = [0usize, 127usize, 128usize, 16383usize, 16384usize, 2097151usize, 2097152usize, 268435455usize]
        let lens: [usize; 8] = [1usize, 1usize, 2usize, 2usize, 3usize, 3usize, 4usize, 4usize]
        let mut ok: bool = true
        let mut h: u64 = FNV_OFFSET
        let mut vi: [usize; 2] = [0usize, 0usize]
        for k in 0usize..8usize {
          let np: i32 = encode_varint(wbuf, 0usize, 16usize, vals[k])
          if np != (lens[k] as i32) { ok = false }
          let rc: i32 = decode_varint(wbuf, 0usize, lens[k], &mut vi)
          if rc != MQTT_OK || vi[0usize] != vals[k] || vi[1usize] != lens[k] { ok = false }
          h = fnv_slice(h, wbuf, 0usize, lens[k])
        }
        if encode_varint(wbuf, 0usize, 16usize, 268435456usize) != ERR_BAD_VARINT { ok = false }
        if ok { cdig = h }
      } else if tc == 1usize {
        // Case 1: Reject overlong / non-canonical varints and >4-byte varint
        let mut vi: [usize; 2] = [0usize, 0usize]
        wbuf[0usize] = 128u8; wbuf[1usize] = 0u8 // overlong 0
        let r1: i32 = decode_varint(wbuf, 0usize, 2usize, &mut vi)
        wbuf[0usize] = 129u8; wbuf[1usize] = 0u8 // overlong 1
        let r2: i32 = decode_varint(wbuf, 0usize, 2usize, &mut vi)
        wbuf[0usize] = 255u8; wbuf[1usize] = 255u8; wbuf[2usize] = 255u8; wbuf[3usize] = 128u8; wbuf[4usize] = 1u8
        let r3: i32 = decode_varint(wbuf, 0usize, 5usize, &mut vi)
        if r1 == ERR_BAD_VARINT && r2 == ERR_BAD_VARINT && r3 == ERR_BAD_VARINT {
          cdig = fnv_u64(FNV_OFFSET, 101u64)
        }
      } else if tc == 2usize {
        // Case 2: Reject reserved packet types 0 and 15
        wbuf[0usize] = 0u8; wbuf[1usize] = 0u8
        let r0: i32 = decode_mqtt_packet(wbuf, 0usize, 2usize, MQTT_V311, pm, sub_off, sub_len, sub_opt, up_koff, up_klen, up_voff, up_vlen)
        wbuf[0usize] = 240u8; wbuf[1usize] = 0u8
        let r15: i32 = decode_mqtt_packet(wbuf, 0usize, 2usize, MQTT_V50, pm, sub_off, sub_len, sub_opt, up_koff, up_klen, up_voff, up_vlen)
        if r0 == ERR_BAD_PKT_TYPE && r15 == ERR_BAD_PKT_TYPE {
          cdig = fnv_u64(FNV_OFFSET, 102u64)
        }
      } else if tc == 3usize {
        // Case 3: Reject invalid fixed-header flags (PUBREL != 0010, SUBSCRIBE != 0010, CONNECT != 0, PUBLISH QoS=3, QoS=0+DUP=1)
        wbuf[0usize] = 96u8; wbuf[1usize] = 2u8; wbuf[2usize] = 0u8; wbuf[3usize] = 1u8 // PUBREL flags=0
        let r1: i32 = decode_mqtt_packet(wbuf, 0usize, 4usize, MQTT_V311, pm, sub_off, sub_len, sub_opt, up_koff, up_klen, up_voff, up_vlen)
        wbuf[0usize] = 128u8; wbuf[1usize] = 2u8 // SUBSCRIBE flags=0
        let r2: i32 = decode_mqtt_packet(wbuf, 0usize, 4usize, MQTT_V311, pm, sub_off, sub_len, sub_opt, up_koff, up_klen, up_voff, up_vlen)
        wbuf[0usize] = 17u8; wbuf[1usize] = 0u8 // CONNECT flags=1
        let r3: i32 = decode_mqtt_packet(wbuf, 0usize, 2usize, MQTT_V311, pm, sub_off, sub_len, sub_opt, up_koff, up_klen, up_voff, up_vlen)
        wbuf[0usize] = 54u8; wbuf[1usize] = 2u8 // PUBLISH QoS=3 (0x36)
        let r4: i32 = decode_mqtt_packet(wbuf, 0usize, 4usize, MQTT_V311, pm, sub_off, sub_len, sub_opt, up_koff, up_klen, up_voff, up_vlen)
        wbuf[0usize] = 56u8; wbuf[1usize] = 2u8 // PUBLISH QoS=0 + DUP=1 (0x38)
        let r5: i32 = decode_mqtt_packet(wbuf, 0usize, 4usize, MQTT_V311, pm, sub_off, sub_len, sub_opt, up_koff, up_klen, up_voff, up_vlen)
        if r1 == ERR_BAD_FLAGS && r2 == ERR_BAD_FLAGS && r3 == ERR_BAD_FLAGS && r4 == ERR_BAD_QOS && r5 == ERR_BAD_FLAGS {
          cdig = fnv_u64(FNV_OFFSET, 103u64)
        }
      } else if tc == 4usize {
        // Case 4: Reject bad protocol name ("MQTX"), bad level (3), reserved connect flag bit 0
        // 0x10 0x0C 0x00 0x04 "MQTX" 0x04 0x02 0x00 0x3C 0x00 0x00
        wbuf[0usize] = 16u8; wbuf[1usize] = 12u8; wbuf[2usize] = 0u8; wbuf[3usize] = 4u8
        wbuf[4usize] = 77u8; wbuf[5usize] = 81u8; wbuf[6usize] = 84u8; wbuf[7usize] = 88u8
        wbuf[8usize] = 4u8; wbuf[9usize] = 2u8; wbuf[10usize] = 0u8; wbuf[11usize] = 60u8
        wbuf[12usize] = 0u8; wbuf[13usize] = 0u8
        let r1: i32 = decode_mqtt_packet(wbuf, 0usize, 14usize, MQTT_V311, pm, sub_off, sub_len, sub_opt, up_koff, up_klen, up_voff, up_vlen)
        wbuf[7usize] = 84u8; wbuf[8usize] = 3u8 // level=3
        let r2: i32 = decode_mqtt_packet(wbuf, 0usize, 14usize, MQTT_V311, pm, sub_off, sub_len, sub_opt, up_koff, up_klen, up_voff, up_vlen)
        wbuf[8usize] = 4u8; wbuf[9usize] = 3u8 // reserved bit 0 set
        let r3: i32 = decode_mqtt_packet(wbuf, 0usize, 14usize, MQTT_V311, pm, sub_off, sub_len, sub_opt, up_koff, up_klen, up_voff, up_vlen)
        if r1 == ERR_BAD_PROTO && r2 == ERR_BAD_PROTO && r3 == ERR_BAD_PROTO {
          cdig = fnv_u64(FNV_OFFSET, 104u64)
        }
      } else if tc == 5usize {
        // Case 5: Reject truncated packet (stream_decode_chunked returns ERR_TRUNCATED)
        wbuf[0usize] = 48u8; wbuf[1usize] = 20u8; wbuf[2usize] = 0u8; wbuf[3usize] = 3u8; wbuf[4usize] = 97u8; wbuf[5usize] = 47u8; wbuf[6usize] = 98u8
        let mut stats: [u64; 2] = [0u64, 0u64]
        let rc: i32 = stream_decode_chunked(
          wbuf, 7usize, 3usize, MQTT_V311, stage, 4096usize, pm,
          sub_off, sub_len, sub_opt, up_koff, up_klen, up_voff, up_vlen, &mut stats
        )
        if rc == ERR_TRUNCATED { cdig = fnv_u64(FNV_OFFSET, 105u64) }
      } else if tc == 6usize {
        // Case 6: MQTT 3.1.1 CONNECT (with Will, Username, Password) + CONNACK roundtrip
        clear_pkt_meta(pm)
        let mut p: usize = 0usize
        let cl: usize = copy_str(src, p, "dev-311"); pm[12usize] = p; pm[13usize] = cl; p = p + cl
        let wtl: usize = copy_str(src, p, "status/dev-311"); pm[8usize] = p; pm[9usize] = wtl; p = p + wtl
        let wpl: usize = copy_str(src, p, "offline"); pm[10usize] = p; pm[11usize] = wpl; p = p + wpl
        let ul: usize = copy_str(src, p, "alice"); pm[14usize] = p; pm[15usize] = ul; p = p + ul
        let pwl: usize = copy_str(src, p, "s3cr3t"); pm[16usize] = p; pm[17usize] = pwl; p = p + pwl
        pm[0usize] = PKT_CONNECT; pm[2usize] = MQTT_V311; pm[6usize] = 238usize // clean+will(qos1,ret)+user+pass
        pm[38usize] = 1usize; pm[39usize] = 1usize; pm[7usize] = 30usize
        let wl: i32 = encode_mqtt_packet(wbuf, 0usize, 4096usize, src, pm, sub_off, sub_len, sub_opt, up_koff, up_klen, up_voff, up_vlen)
        let h1: u64 = if wl > 0i32 { st_roundtrip_pkt(wbuf, wl as usize, MQTT_V311, obuf, pm, sub_off, sub_len, sub_opt, up_koff, up_klen, up_voff, up_vlen) } else { 0u64 }
        // CONNACK 3.1.1
        clear_pkt_meta(pm); pm[0usize] = PKT_CONNACK; pm[2usize] = MQTT_V311; pm[6usize] = 1usize; pm[5usize] = 0usize
        let wl2: i32 = encode_mqtt_packet(wbuf, 0usize, 4096usize, src, pm, sub_off, sub_len, sub_opt, up_koff, up_klen, up_voff, up_vlen)
        let h2: u64 = if wl2 > 0i32 { st_roundtrip_pkt(wbuf, wl2 as usize, MQTT_V311, obuf, pm, sub_off, sub_len, sub_opt, up_koff, up_klen, up_voff, up_vlen) } else { 0u64 }
        if h1 != 0u64 && h2 != 0u64 { cdig = fnv_u64(h1, h2) }
      } else if tc == 7usize {
        // Case 7: MQTT 5.0 CONNECT + CONNACK with properties (Session Expiry, Recv Max, Topic Alias Max, Max Pkt Size, Will Delay, User Prop)
        clear_pkt_meta(pm)
        let mut p: usize = 0usize
        let cl: usize = copy_str(src, p, "dev-50"); pm[12usize] = p; pm[13usize] = cl; p = p + cl
        let wtl: usize = copy_str(src, p, "lwt/dev50"); pm[8usize] = p; pm[9usize] = wtl; p = p + wtl
        let wpl: usize = copy_str(src, p, "gone"); pm[10usize] = p; pm[11usize] = wpl; p = p + wpl
        let uk: usize = copy_str(src, p, "env"); up_koff[0usize] = p; up_klen[0usize] = uk; p = p + uk
        let uv: usize = copy_str(src, p, "prod"); up_voff[0usize] = p; up_vlen[0usize] = uv; p = p + uv
        pm[0usize] = PKT_CONNECT; pm[2usize] = MQTT_V50; pm[6usize] = 14usize // clean + will qos1
        pm[38usize] = 1usize; pm[7usize] = 45usize
        pm[19usize] = PM_SESSION_EXPIRY | PM_RECV_MAX | PM_TOPIC_ALIAS_MAX | PM_MAX_PKT_SIZE | PM_WILL_DELAY
        pm[24usize] = 3600usize; pm[26usize] = 32usize; pm[27usize] = 16usize
        pm[28usize] = 32768usize; pm[25usize] = 15usize; pm[35usize] = 1usize
        let wl: i32 = encode_mqtt_packet(wbuf, 0usize, 4096usize, src, pm, sub_off, sub_len, sub_opt, up_koff, up_klen, up_voff, up_vlen)
        let h1: u64 = if wl > 0i32 { st_roundtrip_pkt(wbuf, wl as usize, MQTT_V50, obuf, pm, sub_off, sub_len, sub_opt, up_koff, up_klen, up_voff, up_vlen) } else { 0u64 }
        clear_pkt_meta(pm); pm[0usize] = PKT_CONNACK; pm[2usize] = MQTT_V50; pm[6usize] = 0usize; pm[5usize] = 0usize
        pm[19usize] = PM_RECV_MAX | PM_TOPIC_ALIAS_MAX; pm[26usize] = 64usize; pm[27usize] = 10usize
        let wl2: i32 = encode_mqtt_packet(wbuf, 0usize, 4096usize, src, pm, sub_off, sub_len, sub_opt, up_koff, up_klen, up_voff, up_vlen)
        let h2: u64 = if wl2 > 0i32 { st_roundtrip_pkt(wbuf, wl2 as usize, MQTT_V50, obuf, pm, sub_off, sub_len, sub_opt, up_koff, up_klen, up_voff, up_vlen) } else { 0u64 }
        if h1 != 0u64 && h2 != 0u64 { cdig = fnv_u64(h1, h2) }
      } else if tc == 8usize {
        // Case 8: MQTT 3.1.1 PUBLISH QoS 0, QoS 1 + Retain, QoS 2 roundtrip
        let mut h: u64 = FNV_OFFSET
        let mut ok: bool = true
        for q in 0usize..3usize {
          let wl: i32 = st_brk_publish(MQTT_V311, "sensors/room1/temp", "21.4C", q, q == 1usize, false, if q > 0usize { 100usize + q } else { 0usize }, src, wbuf, pm, sub_off, sub_len, sub_opt, up_koff, up_klen, up_voff, up_vlen)
          let hr: u64 = if wl > 0i32 { st_roundtrip_pkt(wbuf, wl as usize, MQTT_V311, obuf, pm, sub_off, sub_len, sub_opt, up_koff, up_klen, up_voff, up_vlen) } else { 0u64 }
          if hr == 0u64 { ok = false } else { h = fnv_u64(h, hr) }
        }
        if ok { cdig = h }
      } else if tc == 9usize {
        // Case 9: MQTT 5.0 PUBLISH with Payload Format, Message Expiry, Topic Alias, Response Topic, Correlation Data, Content Type, 2 User Properties
        clear_pkt_meta(pm)
        let mut p: usize = 0usize
        let tl: usize = copy_str(src, p, "rpc/req"); pm[8usize] = p; pm[9usize] = tl; p = p + tl
        let pl: usize = copy_str(src, p, "{\"op\":\"ping\"}"); pm[10usize] = p; pm[11usize] = pl; p = p + pl
        let rl: usize = copy_str(src, p, "rpc/resp/42"); pm[29usize] = p; pm[30usize] = rl; p = p + rl
        let crl: usize = copy_str(src, p, "corr-999"); pm[31usize] = p; pm[32usize] = crl; p = p + crl
        let ctl: usize = copy_str(src, p, "application/json"); pm[33usize] = p; pm[34usize] = ctl; p = p + ctl
        let k0: usize = copy_str(src, p, "trace"); up_koff[0usize] = p; up_klen[0usize] = k0; p = p + k0
        let v0: usize = copy_str(src, p, "abc123"); up_voff[0usize] = p; up_vlen[0usize] = v0; p = p + v0
        let k1: usize = copy_str(src, p, "region"); up_koff[1usize] = p; up_klen[1usize] = k1; p = p + k1
        let v1: usize = copy_str(src, p, "us-west"); up_voff[1usize] = p; up_vlen[1usize] = v1; p = p + v1
        pm[0usize] = PKT_PUBLISH; pm[1usize] = 2usize; pm[2usize] = MQTT_V50; pm[4usize] = 777usize
        pm[19usize] = PM_PAYLOAD_FMT | PM_MSG_EXPIRY | PM_TOPIC_ALIAS | PM_RESP_TOPIC | PM_CORR_DATA | PM_CONTENT_TYPE
        pm[20usize] = 1usize; pm[21usize] = 300usize; pm[22usize] = 7usize; pm[35usize] = 2usize
        let wl: i32 = encode_mqtt_packet(wbuf, 0usize, 4096usize, src, pm, sub_off, sub_len, sub_opt, up_koff, up_klen, up_voff, up_vlen)
        if wl > 0i32 {
          cdig = st_roundtrip_pkt(wbuf, wl as usize, MQTT_V50, obuf, pm, sub_off, sub_len, sub_opt, up_koff, up_klen, up_voff, up_vlen)
        }
      } else if tc == 10usize {
        // Case 10: MQTT 5.0 PUBACK, PUBREC, PUBREL, PUBCOMP with Reason Codes + User Property roundtrip
        let types: [usize; 4] = [PKT_PUBACK, PKT_PUBREC, PKT_PUBREL, PKT_PUBCOMP]
        let flgs: [usize; 4] = [0usize, 0usize, 2usize, 0usize]
        let rcs: [usize; 4] = [0usize, 16usize, 0usize, 146usize]
        let mut h: u64 = FNV_OFFSET
        let mut ok: bool = true
        for k in 0usize..4usize {
          clear_pkt_meta(pm)
          let kl: usize = copy_str(src, 0usize, "k")
          let vl: usize = copy_str(src, kl, "v")
          up_koff[0usize] = 0usize; up_klen[0usize] = kl; up_voff[0usize] = kl; up_vlen[0usize] = vl
          pm[0usize] = types[k]; pm[1usize] = flgs[k]; pm[2usize] = MQTT_V50; pm[4usize] = 50usize + k
          pm[5usize] = rcs[k]; pm[36usize] = 1usize; pm[37usize] = 1usize; pm[35usize] = 1usize
          let wl: i32 = encode_mqtt_packet(wbuf, 0usize, 4096usize, src, pm, sub_off, sub_len, sub_opt, up_koff, up_klen, up_voff, up_vlen)
          let hr: u64 = if wl > 0i32 { st_roundtrip_pkt(wbuf, wl as usize, MQTT_V50, obuf, pm, sub_off, sub_len, sub_opt, up_koff, up_klen, up_voff, up_vlen) } else { 0u64 }
          if hr == 0u64 { ok = false } else { h = fnv_u64(h, hr) }
        }
        if ok { cdig = h }
      } else if tc == 11usize {
        // Case 11: SUBSCRIBE, SUBACK, UNSUBSCRIBE, UNSUBACK (MQTT 5.0 + Sub ID) roundtrip
        let mut h: u64 = FNV_OFFSET
        let mut ok: bool = true
        clear_pkt_meta(pm)
        let f0: usize = copy_str(src, 0usize, "home/+/temp")
        let f1: usize = copy_str(src, f0, "alerts/#")
        pm[0usize] = PKT_SUBSCRIBE; pm[1usize] = 2usize; pm[2usize] = MQTT_V50; pm[4usize] = 12usize
        pm[19usize] = PM_SUB_ID; pm[23usize] = 42usize; pm[18usize] = 2usize
        sub_off[0usize] = 0usize; sub_len[0usize] = f0; sub_opt[0usize] = 1usize
        sub_off[1usize] = f0; sub_len[1usize] = f1; sub_opt[1usize] = 2usize
        let w1: i32 = encode_mqtt_packet(wbuf, 0usize, 4096usize, src, pm, sub_off, sub_len, sub_opt, up_koff, up_klen, up_voff, up_vlen)
        let r1: u64 = if w1 > 0i32 { st_roundtrip_pkt(wbuf, w1 as usize, MQTT_V50, obuf, pm, sub_off, sub_len, sub_opt, up_koff, up_klen, up_voff, up_vlen) } else { 0u64 }
        if r1 == 0u64 { ok = false } else { h = fnv_u64(h, r1) }

        clear_pkt_meta(pm); pm[0usize] = PKT_SUBACK; pm[2usize] = MQTT_V50; pm[4usize] = 12usize; pm[18usize] = 2usize
        sub_opt[0usize] = 1usize; sub_opt[1usize] = 2usize
        let w2: i32 = encode_mqtt_packet(wbuf, 0usize, 4096usize, src, pm, sub_off, sub_len, sub_opt, up_koff, up_klen, up_voff, up_vlen)
        let r2: u64 = if w2 > 0i32 { st_roundtrip_pkt(wbuf, w2 as usize, MQTT_V50, obuf, pm, sub_off, sub_len, sub_opt, up_koff, up_klen, up_voff, up_vlen) } else { 0u64 }
        if r2 == 0u64 { ok = false } else { h = fnv_u64(h, r2) }

        clear_pkt_meta(pm); pm[0usize] = PKT_UNSUBSCRIBE; pm[1usize] = 2usize; pm[2usize] = MQTT_V50; pm[4usize] = 13usize; pm[18usize] = 1usize
        sub_off[0usize] = 0usize; sub_len[0usize] = f0
        let w3: i32 = encode_mqtt_packet(wbuf, 0usize, 4096usize, src, pm, sub_off, sub_len, sub_opt, up_koff, up_klen, up_voff, up_vlen)
        let r3: u64 = if w3 > 0i32 { st_roundtrip_pkt(wbuf, w3 as usize, MQTT_V50, obuf, pm, sub_off, sub_len, sub_opt, up_koff, up_klen, up_voff, up_vlen) } else { 0u64 }
        if r3 == 0u64 { ok = false } else { h = fnv_u64(h, r3) }

        clear_pkt_meta(pm); pm[0usize] = PKT_UNSUBACK; pm[2usize] = MQTT_V50; pm[4usize] = 13usize; pm[18usize] = 1usize
        sub_opt[0usize] = 0usize
        let w4: i32 = encode_mqtt_packet(wbuf, 0usize, 4096usize, src, pm, sub_off, sub_len, sub_opt, up_koff, up_klen, up_voff, up_vlen)
        let r4: u64 = if w4 > 0i32 { st_roundtrip_pkt(wbuf, w4 as usize, MQTT_V50, obuf, pm, sub_off, sub_len, sub_opt, up_koff, up_klen, up_voff, up_vlen) } else { 0u64 }
        if r4 == 0u64 { ok = false } else { h = fnv_u64(h, r4) }
        if ok { cdig = h }
      } else if tc == 12usize {
        // Case 12: PINGREQ, PINGRESP, DISCONNECT (3.1.1 & 5.0 with Reason Code 0x04 + Session Expiry)
        let mut h: u64 = FNV_OFFSET
        let mut ok: bool = true
        clear_pkt_meta(pm); pm[0usize] = PKT_PINGREQ; pm[2usize] = MQTT_V311
        let w1: i32 = encode_mqtt_packet(wbuf, 0usize, 4096usize, src, pm, sub_off, sub_len, sub_opt, up_koff, up_klen, up_voff, up_vlen)
        let r1: u64 = if w1 == 2i32 { st_roundtrip_pkt(wbuf, 2usize, MQTT_V311, obuf, pm, sub_off, sub_len, sub_opt, up_koff, up_klen, up_voff, up_vlen) } else { 0u64 }
        clear_pkt_meta(pm); pm[0usize] = PKT_PINGRESP; pm[2usize] = MQTT_V311
        let w2: i32 = encode_mqtt_packet(wbuf, 0usize, 4096usize, src, pm, sub_off, sub_len, sub_opt, up_koff, up_klen, up_voff, up_vlen)
        let r2: u64 = if w2 == 2i32 { st_roundtrip_pkt(wbuf, 2usize, MQTT_V311, obuf, pm, sub_off, sub_len, sub_opt, up_koff, up_klen, up_voff, up_vlen) } else { 0u64 }
        clear_pkt_meta(pm); pm[0usize] = PKT_DISCONNECT; pm[2usize] = MQTT_V50; pm[5usize] = 4usize; pm[36usize] = 1usize
        pm[19usize] = PM_SESSION_EXPIRY; pm[24usize] = 120usize
        let w3: i32 = encode_mqtt_packet(wbuf, 0usize, 4096usize, src, pm, sub_off, sub_len, sub_opt, up_koff, up_klen, up_voff, up_vlen)
        let r3: u64 = if w3 > 0i32 { st_roundtrip_pkt(wbuf, w3 as usize, MQTT_V50, obuf, pm, sub_off, sub_len, sub_opt, up_koff, up_klen, up_voff, up_vlen) } else { 0u64 }
        if r1 == 0u64 || r2 == 0u64 || r3 == 0u64 { ok = false }
        if ok { cdig = fnv_u64(fnv_u64(fnv_u64(h, r1), r2), r3) }
      } else if tc == 13usize {
        // Case 13: Reject MQTT 5.0 invalid property ID (0x7F), bad payload format (2), pkt_id=0
        // PUBLISH QoS 0 MQTT 5.0 topic="a" props=[len=2, id=0x7F, val=0]
        wbuf[0usize] = 48u8; wbuf[1usize] = 6u8; wbuf[2usize] = 0u8; wbuf[3usize] = 1u8; wbuf[4usize] = 97u8
        wbuf[5usize] = 2u8; wbuf[6usize] = 127u8; wbuf[7usize] = 0u8
        let r1: i32 = decode_mqtt_packet(wbuf, 0usize, 8usize, MQTT_V50, pm, sub_off, sub_len, sub_opt, up_koff, up_klen, up_voff, up_vlen)
        // Payload format = 2 (invalid)
        wbuf[6usize] = 1u8; wbuf[7usize] = 2u8
        let r2: i32 = decode_mqtt_packet(wbuf, 0usize, 8usize, MQTT_V50, pm, sub_off, sub_len, sub_opt, up_koff, up_klen, up_voff, up_vlen)
        // PUBACK with pkt_id=0
        wbuf[0usize] = 64u8; wbuf[1usize] = 2u8; wbuf[2usize] = 0u8; wbuf[3usize] = 0u8
        let r3: i32 = decode_mqtt_packet(wbuf, 0usize, 4usize, MQTT_V311, pm, sub_off, sub_len, sub_opt, up_koff, up_klen, up_voff, up_vlen)
        if r1 == ERR_BAD_PROP && r2 == ERR_BAD_PROP && r3 == ERR_BAD_PKT_ID {
          cdig = fnv_u64(FNV_OFFSET, 113u64)
        }
      } else if tc == 14usize {
        // Case 14: Chunk-split streaming decode across 1B, 3B, 7B, 13B boundaries
        let mut slen: usize = 0usize
        let w1: i32 = st_brk_connect(MQTT_V50, "stream-c", true, false, 0usize, false, "", "", src, obuf, pm, sub_off, sub_len, sub_opt, up_koff, up_klen, up_voff, up_vlen)
        let _c1: usize = copy_bytes(wbuf, slen, obuf, 0usize, w1 as usize); slen = slen + (w1 as usize)
        let w2: i32 = st_brk_publish(MQTT_V50, "a/b/c", "hello-stream", 1usize, false, false, 9usize, src, obuf, pm, sub_off, sub_len, sub_opt, up_koff, up_klen, up_voff, up_vlen)
        let _c2: usize = copy_bytes(wbuf, slen, obuf, 0usize, w2 as usize); slen = slen + (w2 as usize)
        let w3: i32 = st_brk_sub1(MQTT_V50, 10usize, "a/+/c", 2usize, src, obuf, pm, sub_off, sub_len, sub_opt, up_koff, up_klen, up_voff, up_vlen)
        let _c3: usize = copy_bytes(wbuf, slen, obuf, 0usize, w3 as usize); slen = slen + (w3 as usize)
        wbuf[slen] = 192u8; wbuf[slen + 1usize] = 0u8; slen = slen + 2usize // PINGREQ

        let cszs: [usize; 4] = [1usize, 3usize, 7usize, 13usize]
        let mut ref_dig: u64 = 0u64
        let mut ok: bool = true
        let mut stats: [u64; 2] = [0u64, 0u64]
        for k in 0usize..4usize {
          let rc: i32 = stream_decode_chunked(
            wbuf, slen, cszs[k], MQTT_V311, stage, 4096usize, pm,
            sub_off, sub_len, sub_opt, up_koff, up_klen, up_voff, up_vlen, &mut stats
          )
          if rc != MQTT_OK || stats[0usize] != 4u64 { ok = false }
          if k == 0usize { ref_dig = stats[1usize] } else if stats[1usize] != ref_dig { ok = false }
        }
        if ok { cdig = ref_dig }
      } else if tc == 15usize {
        // Case 15: Topic filter validation (valid vs invalid filters)
        let ok_v: bool =
          st_valid_filter("#") == MQTT_OK &&
          st_valid_filter("+") == MQTT_OK &&
          st_valid_filter("+/+") == MQTT_OK &&
          st_valid_filter("a/+/c") == MQTT_OK &&
          st_valid_filter("sport/tennis/#") == MQTT_OK &&
          st_valid_filter("$SYS/#") == MQTT_OK &&
          st_valid_filter("/finance") == MQTT_OK
        let ok_inv: bool =
          st_valid_filter("") == ERR_INVALID_TOPIC &&
          st_valid_filter("a/#/b") == ERR_INVALID_TOPIC &&
          st_valid_filter("a#") == ERR_INVALID_TOPIC &&
          st_valid_filter("#a") == ERR_INVALID_TOPIC &&
          st_valid_filter("foo+bar") == ERR_INVALID_TOPIC &&
          st_valid_filter("a/+b") == ERR_INVALID_TOPIC &&
          st_valid_filter("a/b+") == ERR_INVALID_TOPIC
        if ok_v && ok_inv { cdig = fnv_u64(FNV_OFFSET, 115u64) }
      } else if tc == 16usize {
        // Case 16: Wildcard '+' single-level matching (incl. empty levels & leading slash)
        let ok: bool =
          st_str_match("a/+/c", "a/b/c") &&
          st_str_match("a/+/c", "a//c") &&
          !st_str_match("a/+/c", "a/b/d/c") &&
          st_str_match("+/+", "/") &&
          st_str_match("+/+", "/finance") &&
          st_str_match("/+", "/finance") &&
          !st_str_match("+", "/finance")
        if ok { cdig = fnv_u64(FNV_OFFSET, 116u64) }
      } else if tc == 17usize {
        // Case 17: Wildcard '#' multi-level matching (incl. parent level)
        let ok: bool =
          st_str_match("sport/tennis/player1/#", "sport/tennis/player1") &&
          st_str_match("sport/tennis/player1/#", "sport/tennis/player1/ranking") &&
          st_str_match("sport/tennis/player1/#", "sport/tennis/player1/score/wimbledon") &&
          !st_str_match("sport/tennis/player1/#", "sport/tennis/player2") &&
          st_str_match("#", "a/b/c")
        if ok { cdig = fnv_u64(FNV_OFFSET, 117u64) }
      } else if tc == 18usize {
        // Case 18: $SYS isolation in BOTH stateless matcher AND trie!
        trie_init(t_meta, t_plus, t_exact_head, t_hash_head, e_used, e_hash)
        let f1: usize = copy_str(src, 0usize, "#")
        let _i1: i32 = trie_insert(src, 0usize, f1, 1usize, 1usize, t_meta, t_plus, t_exact_head, t_hash_head, e_used, e_parent, e_hash, e_soff, e_slen, e_child, seg_pool, sub_cid, sub_qos_arr, sub_active, sub_next)
        let f2: usize = copy_str(src, 0usize, "+/broker/load")
        let _i2: i32 = trie_insert(src, 0usize, f2, 2usize, 1usize, t_meta, t_plus, t_exact_head, t_hash_head, e_used, e_parent, e_hash, e_soff, e_slen, e_child, seg_pool, sub_cid, sub_qos_arr, sub_active, sub_next)
        let f3: usize = copy_str(src, 0usize, "$SYS/#")
        let _i3: i32 = trie_insert(src, 0usize, f3, 3usize, 1usize, t_meta, t_plus, t_exact_head, t_hash_head, e_used, e_parent, e_hash, e_soff, e_slen, e_child, seg_pool, sub_cid, sub_qos_arr, sub_active, sub_next)
        let f4: usize = copy_str(src, 0usize, "$SYS/+/load")
        let _i4: i32 = trie_insert(src, 0usize, f4, 4usize, 1usize, t_meta, t_plus, t_exact_head, t_hash_head, e_used, e_parent, e_hash, e_soff, e_slen, e_child, seg_pool, sub_cid, sub_qos_arr, sub_active, sub_next)

        let tl: usize = copy_str(src, 0usize, "$SYS/broker/load")
        let mut st1: [u64; 2] = [0u64, 0u64]
        trie_match_topic(src, 0usize, tl, t_plus, t_exact_head, t_hash_head, e_used, e_parent, e_hash, e_soff, e_slen, e_child, seg_pool, sub_cid, sub_qos_arr, sub_active, sub_next, false, dummy_cm, dummy_cq, &mut st1)
        let ok_stateless: bool =
          !st_str_match("#", "$SYS/broker/load") &&
          !st_str_match("+/broker/load", "$SYS/broker/load") &&
          st_str_match("$SYS/#", "$SYS/broker/load") &&
          st_str_match("$SYS/+/load", "$SYS/broker/load")
        // Only subs 3 and 4 should match ($SYS/# and $SYS/+/load), NOT 1 (#) or 2 (+/broker/load)!
        if ok_stateless && st1[0usize] == 2u64 {
          cdig = fnv_u64(FNV_OFFSET, st1[1usize])
        }
      } else if tc == 19usize {
        // Case 19: UNSUBSCRIBE removes filter without breaking sibling wildcards
        trie_init(t_meta, t_plus, t_exact_head, t_hash_head, e_used, e_hash)
        let f1: usize = copy_str(src, 0usize, "a/+/c")
        let _i1: i32 = trie_insert(src, 0usize, f1, 1usize, 1usize, t_meta, t_plus, t_exact_head, t_hash_head, e_used, e_parent, e_hash, e_soff, e_slen, e_child, seg_pool, sub_cid, sub_qos_arr, sub_active, sub_next)
        let f2: usize = copy_str(src, 0usize, "a/#")
        let _i2: i32 = trie_insert(src, 0usize, f2, 2usize, 1usize, t_meta, t_plus, t_exact_head, t_hash_head, e_used, e_parent, e_hash, e_soff, e_slen, e_child, seg_pool, sub_cid, sub_qos_arr, sub_active, sub_next)
        let rm1: i32 = trie_remove(src, 0usize, copy_str(src, 0usize, "a/+/c"), 1usize, t_plus, t_exact_head, t_hash_head, e_used, e_parent, e_hash, e_soff, e_slen, e_child, seg_pool, sub_cid, sub_active, sub_next)
        let tl: usize = copy_str(src, 0usize, "a/b/c")
        let mut st1: [u64; 2] = [0u64, 0u64]
        trie_match_topic(src, 0usize, tl, t_plus, t_exact_head, t_hash_head, e_used, e_parent, e_hash, e_soff, e_slen, e_child, seg_pool, sub_cid, sub_qos_arr, sub_active, sub_next, false, dummy_cm, dummy_cq, &mut st1)
        if rm1 == 1i32 && st1[0usize] == 1u64 {
          cdig = fnv_u64(FNV_OFFSET, st1[1usize])
        }
      } else if tc == 20usize {
        // Case 20: QoS 0 at-most-once delivery (direct fanout, no ACK packet)
        trie_init(t_meta, t_plus, t_exact_head, t_hash_head, e_used, e_hash)
        broker_init(b_meta, cl_used, ret_used, oq_used, q2_used, q1_used)
        trace_dig[0usize] = FNV_OFFSET
        let _w1: i32 = st_brk_connect(MQTT_V311, "sub0", true, false, 0usize, false, "", "", src, wbuf, pm, sub_off, sub_len, sub_opt, up_koff, up_klen, up_voff, up_vlen)
        let _h1: i32 = brk_handle_packet(0usize, wbuf, pm, sub_off, sub_len, sub_opt, out_wire, 8192usize, b_meta, b_pool, trace_dig, cl_used, cl_conn, cl_clean, cl_ver, cl_id_off, cl_id_len, cl_has_will, cl_will_qos, cl_will_ret, cl_will_toff, cl_will_tlen, cl_will_poff, cl_will_plen, ret_used, ret_toff, ret_tlen, ret_poff, ret_plen, ret_qos, oq_used, oq_cid, oq_toff, oq_tlen, oq_poff, oq_plen, oq_qos, oq_ret, q2_used, q2_cid, q2_pid, q1_used, q1_cid, q1_pid, t_meta, t_plus, t_exact_head, t_hash_head, e_used, e_parent, e_hash, e_soff, e_slen, e_child, seg_pool, sub_cid, sub_qos_arr, sub_active, sub_next, out_cid)
        let c0: usize = out_cid[0usize]
        let _w2: i32 = st_brk_sub1(MQTT_V311, 1usize, "iot/+/temp", 0usize, src, wbuf, pm, sub_off, sub_len, sub_opt, up_koff, up_klen, up_voff, up_vlen)
        let _h2: i32 = brk_handle_packet(c0, wbuf, pm, sub_off, sub_len, sub_opt, out_wire, 8192usize, b_meta, b_pool, trace_dig, cl_used, cl_conn, cl_clean, cl_ver, cl_id_off, cl_id_len, cl_has_will, cl_will_qos, cl_will_ret, cl_will_toff, cl_will_tlen, cl_will_poff, cl_will_plen, ret_used, ret_toff, ret_tlen, ret_poff, ret_plen, ret_qos, oq_used, oq_cid, oq_toff, oq_tlen, oq_poff, oq_plen, oq_qos, oq_ret, q2_used, q2_cid, q2_pid, q1_used, q1_cid, q1_pid, t_meta, t_plus, t_exact_head, t_hash_head, e_used, e_parent, e_hash, e_soff, e_slen, e_child, seg_pool, sub_cid, sub_qos_arr, sub_active, sub_next, out_cid)
        let before_wire: usize = b_meta[7usize]
        let _w3: i32 = st_brk_publish(MQTT_V311, "iot/k1/temp", "25C", 0usize, false, false, 0usize, src, wbuf, pm, sub_off, sub_len, sub_opt, up_koff, up_klen, up_voff, up_vlen)
        let _h3: i32 = brk_handle_packet(c0, wbuf, pm, sub_off, sub_len, sub_opt, out_wire, 8192usize, b_meta, b_pool, trace_dig, cl_used, cl_conn, cl_clean, cl_ver, cl_id_off, cl_id_len, cl_has_will, cl_will_qos, cl_will_ret, cl_will_toff, cl_will_tlen, cl_will_poff, cl_will_plen, ret_used, ret_toff, ret_tlen, ret_poff, ret_plen, ret_qos, oq_used, oq_cid, oq_toff, oq_tlen, oq_poff, oq_plen, oq_qos, oq_ret, q2_used, q2_cid, q2_pid, q1_used, q1_cid, q1_pid, t_meta, t_plus, t_exact_head, t_hash_head, e_used, e_parent, e_hash, e_soff, e_slen, e_child, seg_pool, sub_cid, sub_qos_arr, sub_active, sub_next, out_cid)
        if b_meta[1usize] == 1usize && b_meta[7usize] == before_wire {
          cdig = trace_dig[0usize]
        }
      } else if tc == 21usize {
        // Case 21: QoS 1 delivery + PUBACK + DUP=1 retry dedup
        trie_init(t_meta, t_plus, t_exact_head, t_hash_head, e_used, e_hash)
        broker_init(b_meta, cl_used, ret_used, oq_used, q2_used, q1_used)
        trace_dig[0usize] = FNV_OFFSET
        let _w1: i32 = st_brk_connect(MQTT_V311, "q1c", true, false, 0usize, false, "", "", src, wbuf, pm, sub_off, sub_len, sub_opt, up_koff, up_klen, up_voff, up_vlen)
        let _h1: i32 = brk_handle_packet(0usize, wbuf, pm, sub_off, sub_len, sub_opt, out_wire, 8192usize, b_meta, b_pool, trace_dig, cl_used, cl_conn, cl_clean, cl_ver, cl_id_off, cl_id_len, cl_has_will, cl_will_qos, cl_will_ret, cl_will_toff, cl_will_tlen, cl_will_poff, cl_will_plen, ret_used, ret_toff, ret_tlen, ret_poff, ret_plen, ret_qos, oq_used, oq_cid, oq_toff, oq_tlen, oq_poff, oq_plen, oq_qos, oq_ret, q2_used, q2_cid, q2_pid, q1_used, q1_cid, q1_pid, t_meta, t_plus, t_exact_head, t_hash_head, e_used, e_parent, e_hash, e_soff, e_slen, e_child, seg_pool, sub_cid, sub_qos_arr, sub_active, sub_next, out_cid)
        let c0: usize = out_cid[0usize]
        let _w2: i32 = st_brk_sub1(MQTT_V311, 1usize, "orders/#", 1usize, src, wbuf, pm, sub_off, sub_len, sub_opt, up_koff, up_klen, up_voff, up_vlen)
        let _h2: i32 = brk_handle_packet(c0, wbuf, pm, sub_off, sub_len, sub_opt, out_wire, 8192usize, b_meta, b_pool, trace_dig, cl_used, cl_conn, cl_clean, cl_ver, cl_id_off, cl_id_len, cl_has_will, cl_will_qos, cl_will_ret, cl_will_toff, cl_will_tlen, cl_will_poff, cl_will_plen, ret_used, ret_toff, ret_tlen, ret_poff, ret_plen, ret_qos, oq_used, oq_cid, oq_toff, oq_tlen, oq_poff, oq_plen, oq_qos, oq_ret, q2_used, q2_cid, q2_pid, q1_used, q1_cid, q1_pid, t_meta, t_plus, t_exact_head, t_hash_head, e_used, e_parent, e_hash, e_soff, e_slen, e_child, seg_pool, sub_cid, sub_qos_arr, sub_active, sub_next, out_cid)
        let _w3: i32 = st_brk_publish(MQTT_V311, "orders/new", "o1", 1usize, false, false, 77usize, src, wbuf, pm, sub_off, sub_len, sub_opt, up_koff, up_klen, up_voff, up_vlen)
        let _h3: i32 = brk_handle_packet(c0, wbuf, pm, sub_off, sub_len, sub_opt, out_wire, 8192usize, b_meta, b_pool, trace_dig, cl_used, cl_conn, cl_clean, cl_ver, cl_id_off, cl_id_len, cl_has_will, cl_will_qos, cl_will_ret, cl_will_toff, cl_will_tlen, cl_will_poff, cl_will_plen, ret_used, ret_toff, ret_tlen, ret_poff, ret_plen, ret_qos, oq_used, oq_cid, oq_toff, oq_tlen, oq_poff, oq_plen, oq_qos, oq_ret, q2_used, q2_cid, q2_pid, q1_used, q1_cid, q1_pid, t_meta, t_plus, t_exact_head, t_hash_head, e_used, e_parent, e_hash, e_soff, e_slen, e_child, seg_pool, sub_cid, sub_qos_arr, sub_active, sub_next, out_cid)
        // Retransmit DUP=1 with same pid=77 -> deduped, PUBACK re-emitted
        let _w4: i32 = st_brk_publish(MQTT_V311, "orders/new", "o1", 1usize, false, true, 77usize, src, wbuf, pm, sub_off, sub_len, sub_opt, up_koff, up_klen, up_voff, up_vlen)
        let _h4: i32 = brk_handle_packet(c0, wbuf, pm, sub_off, sub_len, sub_opt, out_wire, 8192usize, b_meta, b_pool, trace_dig, cl_used, cl_conn, cl_clean, cl_ver, cl_id_off, cl_id_len, cl_has_will, cl_will_qos, cl_will_ret, cl_will_toff, cl_will_tlen, cl_will_poff, cl_will_plen, ret_used, ret_toff, ret_tlen, ret_poff, ret_plen, ret_qos, oq_used, oq_cid, oq_toff, oq_tlen, oq_poff, oq_plen, oq_qos, oq_ret, q2_used, q2_cid, q2_pid, q1_used, q1_cid, q1_pid, t_meta, t_plus, t_exact_head, t_hash_head, e_used, e_parent, e_hash, e_soff, e_slen, e_child, seg_pool, sub_cid, sub_qos_arr, sub_active, sub_next, out_cid)
        if b_meta[1usize] == 1usize && b_meta[3usize] == 1usize {
          cdig = trace_dig[0usize]
        }
      } else if tc == 22usize {
        // Case 22: QoS 2 exact 4-way handshake (PUBLISH -> PUBREC -> PUBREL -> PUBCOMP) + replay zero-dup proof!
        trie_init(t_meta, t_plus, t_exact_head, t_hash_head, e_used, e_hash)
        broker_init(b_meta, cl_used, ret_used, oq_used, q2_used, q1_used)
        trace_dig[0usize] = FNV_OFFSET
        let _w1: i32 = st_brk_connect(MQTT_V50, "q2c", true, false, 0usize, false, "", "", src, wbuf, pm, sub_off, sub_len, sub_opt, up_koff, up_klen, up_voff, up_vlen)
        let _h1: i32 = brk_handle_packet(0usize, wbuf, pm, sub_off, sub_len, sub_opt, out_wire, 8192usize, b_meta, b_pool, trace_dig, cl_used, cl_conn, cl_clean, cl_ver, cl_id_off, cl_id_len, cl_has_will, cl_will_qos, cl_will_ret, cl_will_toff, cl_will_tlen, cl_will_poff, cl_will_plen, ret_used, ret_toff, ret_tlen, ret_poff, ret_plen, ret_qos, oq_used, oq_cid, oq_toff, oq_tlen, oq_poff, oq_plen, oq_qos, oq_ret, q2_used, q2_cid, q2_pid, q1_used, q1_cid, q1_pid, t_meta, t_plus, t_exact_head, t_hash_head, e_used, e_parent, e_hash, e_soff, e_slen, e_child, seg_pool, sub_cid, sub_qos_arr, sub_active, sub_next, out_cid)
        let c0: usize = out_cid[0usize]
        let _w2: i32 = st_brk_sub1(MQTT_V50, 1usize, "pay/tx", 2usize, src, wbuf, pm, sub_off, sub_len, sub_opt, up_koff, up_klen, up_voff, up_vlen)
        let _h2: i32 = brk_handle_packet(c0, wbuf, pm, sub_off, sub_len, sub_opt, out_wire, 8192usize, b_meta, b_pool, trace_dig, cl_used, cl_conn, cl_clean, cl_ver, cl_id_off, cl_id_len, cl_has_will, cl_will_qos, cl_will_ret, cl_will_toff, cl_will_tlen, cl_will_poff, cl_will_plen, ret_used, ret_toff, ret_tlen, ret_poff, ret_plen, ret_qos, oq_used, oq_cid, oq_toff, oq_tlen, oq_poff, oq_plen, oq_qos, oq_ret, q2_used, q2_cid, q2_pid, q1_used, q1_cid, q1_pid, t_meta, t_plus, t_exact_head, t_hash_head, e_used, e_parent, e_hash, e_soff, e_slen, e_child, seg_pool, sub_cid, sub_qos_arr, sub_active, sub_next, out_cid)
        // PUBLISH QoS 2 pid=501 (first time -> deliver once, emit PUBREC)
        let _w3: i32 = st_brk_publish(MQTT_V50, "pay/tx", "$100", 2usize, false, false, 501usize, src, wbuf, pm, sub_off, sub_len, sub_opt, up_koff, up_klen, up_voff, up_vlen)
        let _h3: i32 = brk_handle_packet(c0, wbuf, pm, sub_off, sub_len, sub_opt, out_wire, 8192usize, b_meta, b_pool, trace_dig, cl_used, cl_conn, cl_clean, cl_ver, cl_id_off, cl_id_len, cl_has_will, cl_will_qos, cl_will_ret, cl_will_toff, cl_will_tlen, cl_will_poff, cl_will_plen, ret_used, ret_toff, ret_tlen, ret_poff, ret_plen, ret_qos, oq_used, oq_cid, oq_toff, oq_tlen, oq_poff, oq_plen, oq_qos, oq_ret, q2_used, q2_cid, q2_pid, q1_used, q1_cid, q1_pid, t_meta, t_plus, t_exact_head, t_hash_head, e_used, e_parent, e_hash, e_soff, e_slen, e_child, seg_pool, sub_cid, sub_qos_arr, sub_active, sub_next, out_cid)
        // Replay PUBLISH QoS 2 DUP=1 pid=501 twice -> ZERO duplicate deliveries!
        let _w4: i32 = st_brk_publish(MQTT_V50, "pay/tx", "$100", 2usize, false, true, 501usize, src, wbuf, pm, sub_off, sub_len, sub_opt, up_koff, up_klen, up_voff, up_vlen)
        let _h4: i32 = brk_handle_packet(c0, wbuf, pm, sub_off, sub_len, sub_opt, out_wire, 8192usize, b_meta, b_pool, trace_dig, cl_used, cl_conn, cl_clean, cl_ver, cl_id_off, cl_id_len, cl_has_will, cl_will_qos, cl_will_ret, cl_will_toff, cl_will_tlen, cl_will_poff, cl_will_plen, ret_used, ret_toff, ret_tlen, ret_poff, ret_plen, ret_qos, oq_used, oq_cid, oq_toff, oq_tlen, oq_poff, oq_plen, oq_qos, oq_ret, q2_used, q2_cid, q2_pid, q1_used, q1_cid, q1_pid, t_meta, t_plus, t_exact_head, t_hash_head, e_used, e_parent, e_hash, e_soff, e_slen, e_child, seg_pool, sub_cid, sub_qos_arr, sub_active, sub_next, out_cid)
        let _h5: i32 = brk_handle_packet(c0, wbuf, pm, sub_off, sub_len, sub_opt, out_wire, 8192usize, b_meta, b_pool, trace_dig, cl_used, cl_conn, cl_clean, cl_ver, cl_id_off, cl_id_len, cl_has_will, cl_will_qos, cl_will_ret, cl_will_toff, cl_will_tlen, cl_will_poff, cl_will_plen, ret_used, ret_toff, ret_tlen, ret_poff, ret_plen, ret_qos, oq_used, oq_cid, oq_toff, oq_tlen, oq_poff, oq_plen, oq_qos, oq_ret, q2_used, q2_cid, q2_pid, q1_used, q1_cid, q1_pid, t_meta, t_plus, t_exact_head, t_hash_head, e_used, e_parent, e_hash, e_soff, e_slen, e_child, seg_pool, sub_cid, sub_qos_arr, sub_active, sub_next, out_cid)
        // PUBREL pid=501 -> releases pid, emits PUBCOMP
        clear_pkt_meta(pm); pm[0usize] = PKT_PUBREL; pm[1usize] = 2usize; pm[2usize] = MQTT_V50; pm[4usize] = 501usize
        let _h6: i32 = brk_handle_packet(c0, wbuf, pm, sub_off, sub_len, sub_opt, out_wire, 8192usize, b_meta, b_pool, trace_dig, cl_used, cl_conn, cl_clean, cl_ver, cl_id_off, cl_id_len, cl_has_will, cl_will_qos, cl_will_ret, cl_will_toff, cl_will_tlen, cl_will_poff, cl_will_plen, ret_used, ret_toff, ret_tlen, ret_poff, ret_plen, ret_qos, oq_used, oq_cid, oq_toff, oq_tlen, oq_poff, oq_plen, oq_qos, oq_ret, q2_used, q2_cid, q2_pid, q1_used, q1_cid, q1_pid, t_meta, t_plus, t_exact_head, t_hash_head, e_used, e_parent, e_hash, e_soff, e_slen, e_child, seg_pool, sub_cid, sub_qos_arr, sub_active, sub_next, out_cid)
        // Replay PUBREL pid=501 -> emits PUBCOMP(0x92), still 1 delivery!
        let _h7: i32 = brk_handle_packet(c0, wbuf, pm, sub_off, sub_len, sub_opt, out_wire, 8192usize, b_meta, b_pool, trace_dig, cl_used, cl_conn, cl_clean, cl_ver, cl_id_off, cl_id_len, cl_has_will, cl_will_qos, cl_will_ret, cl_will_toff, cl_will_tlen, cl_will_poff, cl_will_plen, ret_used, ret_toff, ret_tlen, ret_poff, ret_plen, ret_qos, oq_used, oq_cid, oq_toff, oq_tlen, oq_poff, oq_plen, oq_qos, oq_ret, q2_used, q2_cid, q2_pid, q1_used, q1_cid, q1_pid, t_meta, t_plus, t_exact_head, t_hash_head, e_used, e_parent, e_hash, e_soff, e_slen, e_child, seg_pool, sub_cid, sub_qos_arr, sub_active, sub_next, out_cid)
        if b_meta[1usize] == 1usize && b_meta[2usize] == 2usize {
          cdig = trace_dig[0usize]
        }
      } else if tc == 23usize {
        // Case 23: Retained store: set, overwrite, deliver on SUBSCRIBE, delete on empty payload!
        trie_init(t_meta, t_plus, t_exact_head, t_hash_head, e_used, e_hash)
        broker_init(b_meta, cl_used, ret_used, oq_used, q2_used, q1_used)
        trace_dig[0usize] = FNV_OFFSET
        let _w1: i32 = st_brk_connect(MQTT_V311, "pub", true, false, 0usize, false, "", "", src, wbuf, pm, sub_off, sub_len, sub_opt, up_koff, up_klen, up_voff, up_vlen)
        let _h1: i32 = brk_handle_packet(0usize, wbuf, pm, sub_off, sub_len, sub_opt, out_wire, 8192usize, b_meta, b_pool, trace_dig, cl_used, cl_conn, cl_clean, cl_ver, cl_id_off, cl_id_len, cl_has_will, cl_will_qos, cl_will_ret, cl_will_toff, cl_will_tlen, cl_will_poff, cl_will_plen, ret_used, ret_toff, ret_tlen, ret_poff, ret_plen, ret_qos, oq_used, oq_cid, oq_toff, oq_tlen, oq_poff, oq_plen, oq_qos, oq_ret, q2_used, q2_cid, q2_pid, q1_used, q1_cid, q1_pid, t_meta, t_plus, t_exact_head, t_hash_head, e_used, e_parent, e_hash, e_soff, e_slen, e_child, seg_pool, sub_cid, sub_qos_arr, sub_active, sub_next, out_cid)
        let cpub: usize = out_cid[0usize]
        // Store retained "v1", overwrite with "v2"
        let _p1: i32 = st_brk_publish(MQTT_V311, "cfg/mode", "v1", 1usize, true, false, 1usize, src, wbuf, pm, sub_off, sub_len, sub_opt, up_koff, up_klen, up_voff, up_vlen)
        let _hp1: i32 = brk_handle_packet(cpub, wbuf, pm, sub_off, sub_len, sub_opt, out_wire, 8192usize, b_meta, b_pool, trace_dig, cl_used, cl_conn, cl_clean, cl_ver, cl_id_off, cl_id_len, cl_has_will, cl_will_qos, cl_will_ret, cl_will_toff, cl_will_tlen, cl_will_poff, cl_will_plen, ret_used, ret_toff, ret_tlen, ret_poff, ret_plen, ret_qos, oq_used, oq_cid, oq_toff, oq_tlen, oq_poff, oq_plen, oq_qos, oq_ret, q2_used, q2_cid, q2_pid, q1_used, q1_cid, q1_pid, t_meta, t_plus, t_exact_head, t_hash_head, e_used, e_parent, e_hash, e_soff, e_slen, e_child, seg_pool, sub_cid, sub_qos_arr, sub_active, sub_next, out_cid)
        let _p2: i32 = st_brk_publish(MQTT_V311, "cfg/mode", "v2", 1usize, true, false, 2usize, src, wbuf, pm, sub_off, sub_len, sub_opt, up_koff, up_klen, up_voff, up_vlen)
        let _hp2: i32 = brk_handle_packet(cpub, wbuf, pm, sub_off, sub_len, sub_opt, out_wire, 8192usize, b_meta, b_pool, trace_dig, cl_used, cl_conn, cl_clean, cl_ver, cl_id_off, cl_id_len, cl_has_will, cl_will_qos, cl_will_ret, cl_will_toff, cl_will_tlen, cl_will_poff, cl_will_plen, ret_used, ret_toff, ret_tlen, ret_poff, ret_plen, ret_qos, oq_used, oq_cid, oq_toff, oq_tlen, oq_poff, oq_plen, oq_qos, oq_ret, q2_used, q2_cid, q2_pid, q1_used, q1_cid, q1_pid, t_meta, t_plus, t_exact_head, t_hash_head, e_used, e_parent, e_hash, e_soff, e_slen, e_child, seg_pool, sub_cid, sub_qos_arr, sub_active, sub_next, out_cid)
        // New subscriber connects and subscribes -> receives "v2"
        let _w2: i32 = st_brk_connect(MQTT_V311, "sub1", true, false, 0usize, false, "", "", src, wbuf, pm, sub_off, sub_len, sub_opt, up_koff, up_klen, up_voff, up_vlen)
        let _h2: i32 = brk_handle_packet(0usize, wbuf, pm, sub_off, sub_len, sub_opt, out_wire, 8192usize, b_meta, b_pool, trace_dig, cl_used, cl_conn, cl_clean, cl_ver, cl_id_off, cl_id_len, cl_has_will, cl_will_qos, cl_will_ret, cl_will_toff, cl_will_tlen, cl_will_poff, cl_will_plen, ret_used, ret_toff, ret_tlen, ret_poff, ret_plen, ret_qos, oq_used, oq_cid, oq_toff, oq_tlen, oq_poff, oq_plen, oq_qos, oq_ret, q2_used, q2_cid, q2_pid, q1_used, q1_cid, q1_pid, t_meta, t_plus, t_exact_head, t_hash_head, e_used, e_parent, e_hash, e_soff, e_slen, e_child, seg_pool, sub_cid, sub_qos_arr, sub_active, sub_next, out_cid)
        let csub1: usize = out_cid[0usize]
        let _s1: i32 = st_brk_sub1(MQTT_V311, 1usize, "cfg/+", 1usize, src, wbuf, pm, sub_off, sub_len, sub_opt, up_koff, up_klen, up_voff, up_vlen)
        let _hs1: i32 = brk_handle_packet(csub1, wbuf, pm, sub_off, sub_len, sub_opt, out_wire, 8192usize, b_meta, b_pool, trace_dig, cl_used, cl_conn, cl_clean, cl_ver, cl_id_off, cl_id_len, cl_has_will, cl_will_qos, cl_will_ret, cl_will_toff, cl_will_tlen, cl_will_poff, cl_will_plen, ret_used, ret_toff, ret_tlen, ret_poff, ret_plen, ret_qos, oq_used, oq_cid, oq_toff, oq_tlen, oq_poff, oq_plen, oq_qos, oq_ret, q2_used, q2_cid, q2_pid, q1_used, q1_cid, q1_pid, t_meta, t_plus, t_exact_head, t_hash_head, e_used, e_parent, e_hash, e_soff, e_slen, e_child, seg_pool, sub_cid, sub_qos_arr, sub_active, sub_next, out_cid)
        let d_after_sub1: usize = b_meta[1usize]
        // Empty payload with RETAIN=1 deletes retained!
        let _p3: i32 = st_brk_publish(MQTT_V311, "cfg/mode", "", 1usize, true, false, 3usize, src, wbuf, pm, sub_off, sub_len, sub_opt, up_koff, up_klen, up_voff, up_vlen)
        let _hp3: i32 = brk_handle_packet(cpub, wbuf, pm, sub_off, sub_len, sub_opt, out_wire, 8192usize, b_meta, b_pool, trace_dig, cl_used, cl_conn, cl_clean, cl_ver, cl_id_off, cl_id_len, cl_has_will, cl_will_qos, cl_will_ret, cl_will_toff, cl_will_tlen, cl_will_poff, cl_will_plen, ret_used, ret_toff, ret_tlen, ret_poff, ret_plen, ret_qos, oq_used, oq_cid, oq_toff, oq_tlen, oq_poff, oq_plen, oq_qos, oq_ret, q2_used, q2_cid, q2_pid, q1_used, q1_cid, q1_pid, t_meta, t_plus, t_exact_head, t_hash_head, e_used, e_parent, e_hash, e_soff, e_slen, e_child, seg_pool, sub_cid, sub_qos_arr, sub_active, sub_next, out_cid)
        // Second subscriber subscribes -> gets 0 retained deliveries!
        let _w3: i32 = st_brk_connect(MQTT_V311, "sub2", true, false, 0usize, false, "", "", src, wbuf, pm, sub_off, sub_len, sub_opt, up_koff, up_klen, up_voff, up_vlen)
        let _h3: i32 = brk_handle_packet(0usize, wbuf, pm, sub_off, sub_len, sub_opt, out_wire, 8192usize, b_meta, b_pool, trace_dig, cl_used, cl_conn, cl_clean, cl_ver, cl_id_off, cl_id_len, cl_has_will, cl_will_qos, cl_will_ret, cl_will_toff, cl_will_tlen, cl_will_poff, cl_will_plen, ret_used, ret_toff, ret_tlen, ret_poff, ret_plen, ret_qos, oq_used, oq_cid, oq_toff, oq_tlen, oq_poff, oq_plen, oq_qos, oq_ret, q2_used, q2_cid, q2_pid, q1_used, q1_cid, q1_pid, t_meta, t_plus, t_exact_head, t_hash_head, e_used, e_parent, e_hash, e_soff, e_slen, e_child, seg_pool, sub_cid, sub_qos_arr, sub_active, sub_next, out_cid)
        let csub2: usize = out_cid[0usize]
        let d_before_sub2: usize = b_meta[1usize]
        let _s2: i32 = st_brk_sub1(MQTT_V311, 2usize, "cfg/+", 1usize, src, wbuf, pm, sub_off, sub_len, sub_opt, up_koff, up_klen, up_voff, up_vlen)
        let _hs2: i32 = brk_handle_packet(csub2, wbuf, pm, sub_off, sub_len, sub_opt, out_wire, 8192usize, b_meta, b_pool, trace_dig, cl_used, cl_conn, cl_clean, cl_ver, cl_id_off, cl_id_len, cl_has_will, cl_will_qos, cl_will_ret, cl_will_toff, cl_will_tlen, cl_will_poff, cl_will_plen, ret_used, ret_toff, ret_tlen, ret_poff, ret_plen, ret_qos, oq_used, oq_cid, oq_toff, oq_tlen, oq_poff, oq_plen, oq_qos, oq_ret, q2_used, q2_cid, q2_pid, q1_used, q1_cid, q1_pid, t_meta, t_plus, t_exact_head, t_hash_head, e_used, e_parent, e_hash, e_soff, e_slen, e_child, seg_pool, sub_cid, sub_qos_arr, sub_active, sub_next, out_cid)
        if d_after_sub1 == 1usize && b_meta[4usize] == 0usize && b_meta[1usize] == d_before_sub2 {
          cdig = trace_dig[0usize]
        }
      } else if tc == 24usize {
        // Case 24: Persistent session (clean=0): offline queue + reconnect replay!
        trie_init(t_meta, t_plus, t_exact_head, t_hash_head, e_used, e_hash)
        broker_init(b_meta, cl_used, ret_used, oq_used, q2_used, q1_used)
        trace_dig[0usize] = FNV_OFFSET
        let _w1: i32 = st_brk_connect(MQTT_V311, "pers1", false, false, 0usize, false, "", "", src, wbuf, pm, sub_off, sub_len, sub_opt, up_koff, up_klen, up_voff, up_vlen)
        let _h1: i32 = brk_handle_packet(0usize, wbuf, pm, sub_off, sub_len, sub_opt, out_wire, 8192usize, b_meta, b_pool, trace_dig, cl_used, cl_conn, cl_clean, cl_ver, cl_id_off, cl_id_len, cl_has_will, cl_will_qos, cl_will_ret, cl_will_toff, cl_will_tlen, cl_will_poff, cl_will_plen, ret_used, ret_toff, ret_tlen, ret_poff, ret_plen, ret_qos, oq_used, oq_cid, oq_toff, oq_tlen, oq_poff, oq_plen, oq_qos, oq_ret, q2_used, q2_cid, q2_pid, q1_used, q1_cid, q1_pid, t_meta, t_plus, t_exact_head, t_hash_head, e_used, e_parent, e_hash, e_soff, e_slen, e_child, seg_pool, sub_cid, sub_qos_arr, sub_active, sub_next, out_cid)
        let c1: usize = out_cid[0usize]
        let _s1: i32 = st_brk_sub1(MQTT_V311, 1usize, "jobs/#", 2usize, src, wbuf, pm, sub_off, sub_len, sub_opt, up_koff, up_klen, up_voff, up_vlen)
        let _hs1: i32 = brk_handle_packet(c1, wbuf, pm, sub_off, sub_len, sub_opt, out_wire, 8192usize, b_meta, b_pool, trace_dig, cl_used, cl_conn, cl_clean, cl_ver, cl_id_off, cl_id_len, cl_has_will, cl_will_qos, cl_will_ret, cl_will_toff, cl_will_tlen, cl_will_poff, cl_will_plen, ret_used, ret_toff, ret_tlen, ret_poff, ret_plen, ret_qos, oq_used, oq_cid, oq_toff, oq_tlen, oq_poff, oq_plen, oq_qos, oq_ret, q2_used, q2_cid, q2_pid, q1_used, q1_cid, q1_pid, t_meta, t_plus, t_exact_head, t_hash_head, e_used, e_parent, e_hash, e_soff, e_slen, e_child, seg_pool, sub_cid, sub_qos_arr, sub_active, sub_next, out_cid)
        // Client disconnects cleanly
        clear_pkt_meta(pm); pm[0usize] = PKT_DISCONNECT; pm[2usize] = MQTT_V311
        let _hd: i32 = brk_handle_packet(c1, wbuf, pm, sub_off, sub_len, sub_opt, out_wire, 8192usize, b_meta, b_pool, trace_dig, cl_used, cl_conn, cl_clean, cl_ver, cl_id_off, cl_id_len, cl_has_will, cl_will_qos, cl_will_ret, cl_will_toff, cl_will_tlen, cl_will_poff, cl_will_plen, ret_used, ret_toff, ret_tlen, ret_poff, ret_plen, ret_qos, oq_used, oq_cid, oq_toff, oq_tlen, oq_poff, oq_plen, oq_qos, oq_ret, q2_used, q2_cid, q2_pid, q1_used, q1_cid, q1_pid, t_meta, t_plus, t_exact_head, t_hash_head, e_used, e_parent, e_hash, e_soff, e_slen, e_child, seg_pool, sub_cid, sub_qos_arr, sub_active, sub_next, out_cid)
        // Publisher sends QoS 1 & QoS 2 while pers1 is offline
        let _w2: i32 = st_brk_connect(MQTT_V311, "pub2", true, false, 0usize, false, "", "", src, wbuf, pm, sub_off, sub_len, sub_opt, up_koff, up_klen, up_voff, up_vlen)
        let _h2: i32 = brk_handle_packet(0usize, wbuf, pm, sub_off, sub_len, sub_opt, out_wire, 8192usize, b_meta, b_pool, trace_dig, cl_used, cl_conn, cl_clean, cl_ver, cl_id_off, cl_id_len, cl_has_will, cl_will_qos, cl_will_ret, cl_will_toff, cl_will_tlen, cl_will_poff, cl_will_plen, ret_used, ret_toff, ret_tlen, ret_poff, ret_plen, ret_qos, oq_used, oq_cid, oq_toff, oq_tlen, oq_poff, oq_plen, oq_qos, oq_ret, q2_used, q2_cid, q2_pid, q1_used, q1_cid, q1_pid, t_meta, t_plus, t_exact_head, t_hash_head, e_used, e_parent, e_hash, e_soff, e_slen, e_child, seg_pool, sub_cid, sub_qos_arr, sub_active, sub_next, out_cid)
        let cpub: usize = out_cid[0usize]
        let _p1: i32 = st_brk_publish(MQTT_V311, "jobs/1", "taskA", 1usize, false, false, 10usize, src, wbuf, pm, sub_off, sub_len, sub_opt, up_koff, up_klen, up_voff, up_vlen)
        let _hp1: i32 = brk_handle_packet(cpub, wbuf, pm, sub_off, sub_len, sub_opt, out_wire, 8192usize, b_meta, b_pool, trace_dig, cl_used, cl_conn, cl_clean, cl_ver, cl_id_off, cl_id_len, cl_has_will, cl_will_qos, cl_will_ret, cl_will_toff, cl_will_tlen, cl_will_poff, cl_will_plen, ret_used, ret_toff, ret_tlen, ret_poff, ret_plen, ret_qos, oq_used, oq_cid, oq_toff, oq_tlen, oq_poff, oq_plen, oq_qos, oq_ret, q2_used, q2_cid, q2_pid, q1_used, q1_cid, q1_pid, t_meta, t_plus, t_exact_head, t_hash_head, e_used, e_parent, e_hash, e_soff, e_slen, e_child, seg_pool, sub_cid, sub_qos_arr, sub_active, sub_next, out_cid)
        let _p2: i32 = st_brk_publish(MQTT_V311, "jobs/2", "taskB", 2usize, false, false, 11usize, src, wbuf, pm, sub_off, sub_len, sub_opt, up_koff, up_klen, up_voff, up_vlen)
        let _hp2: i32 = brk_handle_packet(cpub, wbuf, pm, sub_off, sub_len, sub_opt, out_wire, 8192usize, b_meta, b_pool, trace_dig, cl_used, cl_conn, cl_clean, cl_ver, cl_id_off, cl_id_len, cl_has_will, cl_will_qos, cl_will_ret, cl_will_toff, cl_will_tlen, cl_will_poff, cl_will_plen, ret_used, ret_toff, ret_tlen, ret_poff, ret_plen, ret_qos, oq_used, oq_cid, oq_toff, oq_tlen, oq_poff, oq_plen, oq_qos, oq_ret, q2_used, q2_cid, q2_pid, q1_used, q1_cid, q1_pid, t_meta, t_plus, t_exact_head, t_hash_head, e_used, e_parent, e_hash, e_soff, e_slen, e_child, seg_pool, sub_cid, sub_qos_arr, sub_active, sub_next, out_cid)
        // pers1 reconnects with clean=0 -> receives 2 replayed offline messages!
        let d_before: usize = b_meta[1usize]
        let _w3: i32 = st_brk_connect(MQTT_V311, "pers1", false, false, 0usize, false, "", "", src, wbuf, pm, sub_off, sub_len, sub_opt, up_koff, up_klen, up_voff, up_vlen)
        let _h3: i32 = brk_handle_packet(0usize, wbuf, pm, sub_off, sub_len, sub_opt, out_wire, 8192usize, b_meta, b_pool, trace_dig, cl_used, cl_conn, cl_clean, cl_ver, cl_id_off, cl_id_len, cl_has_will, cl_will_qos, cl_will_ret, cl_will_toff, cl_will_tlen, cl_will_poff, cl_will_plen, ret_used, ret_toff, ret_tlen, ret_poff, ret_plen, ret_qos, oq_used, oq_cid, oq_toff, oq_tlen, oq_poff, oq_plen, oq_qos, oq_ret, q2_used, q2_cid, q2_pid, q1_used, q1_cid, q1_pid, t_meta, t_plus, t_exact_head, t_hash_head, e_used, e_parent, e_hash, e_soff, e_slen, e_child, seg_pool, sub_cid, sub_qos_arr, sub_active, sub_next, out_cid)
        if d_before == 0usize && b_meta[6usize] == 2usize && b_meta[1usize] == 2usize {
          cdig = trace_dig[0usize]
        }
      } else if tc == 25usize {
        // Case 25: Clean session (clean=1) wipes previous subscriptions & offline queue
        trie_init(t_meta, t_plus, t_exact_head, t_hash_head, e_used, e_hash)
        broker_init(b_meta, cl_used, ret_used, oq_used, q2_used, q1_used)
        trace_dig[0usize] = FNV_OFFSET
        let _w1: i32 = st_brk_connect(MQTT_V311, "cln1", false, false, 0usize, false, "", "", src, wbuf, pm, sub_off, sub_len, sub_opt, up_koff, up_klen, up_voff, up_vlen)
        let _h1: i32 = brk_handle_packet(0usize, wbuf, pm, sub_off, sub_len, sub_opt, out_wire, 8192usize, b_meta, b_pool, trace_dig, cl_used, cl_conn, cl_clean, cl_ver, cl_id_off, cl_id_len, cl_has_will, cl_will_qos, cl_will_ret, cl_will_toff, cl_will_tlen, cl_will_poff, cl_will_plen, ret_used, ret_toff, ret_tlen, ret_poff, ret_plen, ret_qos, oq_used, oq_cid, oq_toff, oq_tlen, oq_poff, oq_plen, oq_qos, oq_ret, q2_used, q2_cid, q2_pid, q1_used, q1_cid, q1_pid, t_meta, t_plus, t_exact_head, t_hash_head, e_used, e_parent, e_hash, e_soff, e_slen, e_child, seg_pool, sub_cid, sub_qos_arr, sub_active, sub_next, out_cid)
        let c1: usize = out_cid[0usize]
        let _s1: i32 = st_brk_sub1(MQTT_V311, 1usize, "wiped/#", 1usize, src, wbuf, pm, sub_off, sub_len, sub_opt, up_koff, up_klen, up_voff, up_vlen)
        let _hs1: i32 = brk_handle_packet(c1, wbuf, pm, sub_off, sub_len, sub_opt, out_wire, 8192usize, b_meta, b_pool, trace_dig, cl_used, cl_conn, cl_clean, cl_ver, cl_id_off, cl_id_len, cl_has_will, cl_will_qos, cl_will_ret, cl_will_toff, cl_will_tlen, cl_will_poff, cl_will_plen, ret_used, ret_toff, ret_tlen, ret_poff, ret_plen, ret_qos, oq_used, oq_cid, oq_toff, oq_tlen, oq_poff, oq_plen, oq_qos, oq_ret, q2_used, q2_cid, q2_pid, q1_used, q1_cid, q1_pid, t_meta, t_plus, t_exact_head, t_hash_head, e_used, e_parent, e_hash, e_soff, e_slen, e_child, seg_pool, sub_cid, sub_qos_arr, sub_active, sub_next, out_cid)
        clear_pkt_meta(pm); pm[0usize] = PKT_DISCONNECT; pm[2usize] = MQTT_V311
        let _hd: i32 = brk_handle_packet(c1, wbuf, pm, sub_off, sub_len, sub_opt, out_wire, 8192usize, b_meta, b_pool, trace_dig, cl_used, cl_conn, cl_clean, cl_ver, cl_id_off, cl_id_len, cl_has_will, cl_will_qos, cl_will_ret, cl_will_toff, cl_will_tlen, cl_will_poff, cl_will_plen, ret_used, ret_toff, ret_tlen, ret_poff, ret_plen, ret_qos, oq_used, oq_cid, oq_toff, oq_tlen, oq_poff, oq_plen, oq_qos, oq_ret, q2_used, q2_cid, q2_pid, q1_used, q1_cid, q1_pid, t_meta, t_plus, t_exact_head, t_hash_head, e_used, e_parent, e_hash, e_soff, e_slen, e_child, seg_pool, sub_cid, sub_qos_arr, sub_active, sub_next, out_cid)
        // Reconnect with clean=1 -> wipes old subs, 0 replayed, subsequent publish delivers 0!
        let _w2: i32 = st_brk_connect(MQTT_V311, "cln1", true, false, 0usize, false, "", "", src, wbuf, pm, sub_off, sub_len, sub_opt, up_koff, up_klen, up_voff, up_vlen)
        let _h2: i32 = brk_handle_packet(0usize, wbuf, pm, sub_off, sub_len, sub_opt, out_wire, 8192usize, b_meta, b_pool, trace_dig, cl_used, cl_conn, cl_clean, cl_ver, cl_id_off, cl_id_len, cl_has_will, cl_will_qos, cl_will_ret, cl_will_toff, cl_will_tlen, cl_will_poff, cl_will_plen, ret_used, ret_toff, ret_tlen, ret_poff, ret_plen, ret_qos, oq_used, oq_cid, oq_toff, oq_tlen, oq_poff, oq_plen, oq_qos, oq_ret, q2_used, q2_cid, q2_pid, q1_used, q1_cid, q1_pid, t_meta, t_plus, t_exact_head, t_hash_head, e_used, e_parent, e_hash, e_soff, e_slen, e_child, seg_pool, sub_cid, sub_qos_arr, sub_active, sub_next, out_cid)
        let _p1: i32 = st_brk_publish(MQTT_V311, "wiped/x", "no", 1usize, false, false, 5usize, src, wbuf, pm, sub_off, sub_len, sub_opt, up_koff, up_klen, up_voff, up_vlen)
        let _hp1: i32 = brk_handle_packet(c1, wbuf, pm, sub_off, sub_len, sub_opt, out_wire, 8192usize, b_meta, b_pool, trace_dig, cl_used, cl_conn, cl_clean, cl_ver, cl_id_off, cl_id_len, cl_has_will, cl_will_qos, cl_will_ret, cl_will_toff, cl_will_tlen, cl_will_poff, cl_will_plen, ret_used, ret_toff, ret_tlen, ret_poff, ret_plen, ret_qos, oq_used, oq_cid, oq_toff, oq_tlen, oq_poff, oq_plen, oq_qos, oq_ret, q2_used, q2_cid, q2_pid, q1_used, q1_cid, q1_pid, t_meta, t_plus, t_exact_head, t_hash_head, e_used, e_parent, e_hash, e_soff, e_slen, e_child, seg_pool, sub_cid, sub_qos_arr, sub_active, sub_next, out_cid)
        if b_meta[1usize] == 0usize && b_meta[6usize] == 0usize {
          cdig = trace_dig[0usize]
        }
      } else if tc == 26usize {
        // Case 26: LWT (Last Will and Testament): abrupt disconnect fires LWT (+ retain), graceful DISCONNECT suppresses LWT!
        trie_init(t_meta, t_plus, t_exact_head, t_hash_head, e_used, e_hash)
        broker_init(b_meta, cl_used, ret_used, oq_used, q2_used, q1_used)
        trace_dig[0usize] = FNV_OFFSET
        // Watcher subscribes to status/+
        let _w1: i32 = st_brk_connect(MQTT_V311, "watch", true, false, 0usize, false, "", "", src, wbuf, pm, sub_off, sub_len, sub_opt, up_koff, up_klen, up_voff, up_vlen)
        let _h1: i32 = brk_handle_packet(0usize, wbuf, pm, sub_off, sub_len, sub_opt, out_wire, 8192usize, b_meta, b_pool, trace_dig, cl_used, cl_conn, cl_clean, cl_ver, cl_id_off, cl_id_len, cl_has_will, cl_will_qos, cl_will_ret, cl_will_toff, cl_will_tlen, cl_will_poff, cl_will_plen, ret_used, ret_toff, ret_tlen, ret_poff, ret_plen, ret_qos, oq_used, oq_cid, oq_toff, oq_tlen, oq_poff, oq_plen, oq_qos, oq_ret, q2_used, q2_cid, q2_pid, q1_used, q1_cid, q1_pid, t_meta, t_plus, t_exact_head, t_hash_head, e_used, e_parent, e_hash, e_soff, e_slen, e_child, seg_pool, sub_cid, sub_qos_arr, sub_active, sub_next, out_cid)
        let cw: usize = out_cid[0usize]
        let _s1: i32 = st_brk_sub1(MQTT_V311, 1usize, "status/+", 1usize, src, wbuf, pm, sub_off, sub_len, sub_opt, up_koff, up_klen, up_voff, up_vlen)
        let _hs1: i32 = brk_handle_packet(cw, wbuf, pm, sub_off, sub_len, sub_opt, out_wire, 8192usize, b_meta, b_pool, trace_dig, cl_used, cl_conn, cl_clean, cl_ver, cl_id_off, cl_id_len, cl_has_will, cl_will_qos, cl_will_ret, cl_will_toff, cl_will_tlen, cl_will_poff, cl_will_plen, ret_used, ret_toff, ret_tlen, ret_poff, ret_plen, ret_qos, oq_used, oq_cid, oq_toff, oq_tlen, oq_poff, oq_plen, oq_qos, oq_ret, q2_used, q2_cid, q2_pid, q1_used, q1_cid, q1_pid, t_meta, t_plus, t_exact_head, t_hash_head, e_used, e_parent, e_hash, e_soff, e_slen, e_child, seg_pool, sub_cid, sub_qos_arr, sub_active, sub_next, out_cid)
        // Sensor A connects with LWT (retained=true), then abruptly drops -> LWT fires!
        let _w2: i32 = st_brk_connect(MQTT_V311, "sensA", true, true, 1usize, true, "status/sensA", "DEAD", src, wbuf, pm, sub_off, sub_len, sub_opt, up_koff, up_klen, up_voff, up_vlen)
        let _h2: i32 = brk_handle_packet(0usize, wbuf, pm, sub_off, sub_len, sub_opt, out_wire, 8192usize, b_meta, b_pool, trace_dig, cl_used, cl_conn, cl_clean, cl_ver, cl_id_off, cl_id_len, cl_has_will, cl_will_qos, cl_will_ret, cl_will_toff, cl_will_tlen, cl_will_poff, cl_will_plen, ret_used, ret_toff, ret_tlen, ret_poff, ret_plen, ret_qos, oq_used, oq_cid, oq_toff, oq_tlen, oq_poff, oq_plen, oq_qos, oq_ret, q2_used, q2_cid, q2_pid, q1_used, q1_cid, q1_pid, t_meta, t_plus, t_exact_head, t_hash_head, e_used, e_parent, e_hash, e_soff, e_slen, e_child, seg_pool, sub_cid, sub_qos_arr, sub_active, sub_next, out_cid)
        let ca: usize = out_cid[0usize]
        let _ab: i32 = brk_abrupt_disconnect(ca, b_meta, b_pool, trace_dig, cl_used, cl_conn, cl_clean, cl_has_will, cl_will_qos, cl_will_ret, cl_will_toff, cl_will_tlen, cl_will_poff, cl_will_plen, ret_used, ret_toff, ret_tlen, ret_poff, ret_plen, ret_qos, oq_used, oq_cid, oq_toff, oq_tlen, oq_poff, oq_plen, oq_qos, oq_ret, t_plus, t_exact_head, t_hash_head, e_used, e_parent, e_hash, e_soff, e_slen, e_child, seg_pool, sub_cid, sub_qos_arr, sub_active, sub_next)
        // Sensor B connects with LWT, then sends graceful DISCONNECT -> LWT suppressed!
        let _w3: i32 = st_brk_connect(MQTT_V311, "sensB", true, true, 1usize, false, "status/sensB", "NOFIRE", src, wbuf, pm, sub_off, sub_len, sub_opt, up_koff, up_klen, up_voff, up_vlen)
        let _h3: i32 = brk_handle_packet(0usize, wbuf, pm, sub_off, sub_len, sub_opt, out_wire, 8192usize, b_meta, b_pool, trace_dig, cl_used, cl_conn, cl_clean, cl_ver, cl_id_off, cl_id_len, cl_has_will, cl_will_qos, cl_will_ret, cl_will_toff, cl_will_tlen, cl_will_poff, cl_will_plen, ret_used, ret_toff, ret_tlen, ret_poff, ret_plen, ret_qos, oq_used, oq_cid, oq_toff, oq_tlen, oq_poff, oq_plen, oq_qos, oq_ret, q2_used, q2_cid, q2_pid, q1_used, q1_cid, q1_pid, t_meta, t_plus, t_exact_head, t_hash_head, e_used, e_parent, e_hash, e_soff, e_slen, e_child, seg_pool, sub_cid, sub_qos_arr, sub_active, sub_next, out_cid)
        let cb: usize = out_cid[0usize]
        clear_pkt_meta(pm); pm[0usize] = PKT_DISCONNECT; pm[2usize] = MQTT_V311
        let _hd: i32 = brk_handle_packet(cb, wbuf, pm, sub_off, sub_len, sub_opt, out_wire, 8192usize, b_meta, b_pool, trace_dig, cl_used, cl_conn, cl_clean, cl_ver, cl_id_off, cl_id_len, cl_has_will, cl_will_qos, cl_will_ret, cl_will_toff, cl_will_tlen, cl_will_poff, cl_will_plen, ret_used, ret_toff, ret_tlen, ret_poff, ret_plen, ret_qos, oq_used, oq_cid, oq_toff, oq_tlen, oq_poff, oq_plen, oq_qos, oq_ret, q2_used, q2_cid, q2_pid, q1_used, q1_cid, q1_pid, t_meta, t_plus, t_exact_head, t_hash_head, e_used, e_parent, e_hash, e_soff, e_slen, e_child, seg_pool, sub_cid, sub_qos_arr, sub_active, sub_next, out_cid)
        if b_meta[5usize] == 1usize && b_meta[1usize] == 1usize && b_meta[4usize] == 1usize {
          cdig = trace_dig[0usize]
        }
      } else {
        // Case 27: 10,240-filter wildcard trie scale & $SYS isolation check
        let brc: i32 = build_bench_trie(
          t_meta, t_plus, t_exact_head, t_hash_head,
          e_used, e_parent, e_hash, e_soff, e_slen, e_child, seg_pool,
          sub_cid, sub_qos_arr, sub_active, sub_next
        )
        let mut st1: [u64; 2] = [0u64, 0u64]
        let mut st2: [u64; 2] = [0u64, 0u64]
        let mut st3: [u64; 2] = [0u64, 0u64]
        let l1: usize = copy_str(src, 0usize, "r3/z5/d42/t")
        trie_match_topic(src, 0usize, l1, t_plus, t_exact_head, t_hash_head, e_used, e_parent, e_hash, e_soff, e_slen, e_child, seg_pool, sub_cid, sub_qos_arr, sub_active, sub_next, false, dummy_cm, dummy_cq, &mut st1)
        let l2: usize = copy_str(src, 0usize, "r2/z1/s3/v")
        trie_match_topic(src, 0usize, l2, t_plus, t_exact_head, t_hash_head, e_used, e_parent, e_hash, e_soff, e_slen, e_child, seg_pool, sub_cid, sub_qos_arr, sub_active, sub_next, false, dummy_cm, dummy_cq, &mut st2)
        let l3: usize = copy_str(src, 0usize, "$SYS/broker/s7")
        trie_match_topic(src, 0usize, l3, t_plus, t_exact_head, t_hash_head, e_used, e_parent, e_hash, e_soff, e_slen, e_child, seg_pool, sub_cid, sub_qos_arr, sub_active, sub_next, false, dummy_cm, dummy_cq, &mut st3)
        // r3/z5/d42/t -> exact + '+' + root '#' = 3
        // r2/z1/s3/v  -> '#' + '+/#' + root '#' = 3
        // $SYS/broker/s7 -> exact + '$SYS/broker/+' = 2 (NOT root '#'!)
        if brc == MQTT_OK && t_meta[2usize] == 10240usize && st1[0usize] == 3u64 && st2[0usize] == 3u64 && st3[0usize] == 2u64 {
          cdig = fnv_u64(fnv_u64(fnv_u64(FNV_OFFSET, st1[1usize]), st2[1usize]), st3[1usize])
        }
      }

      if cdig == 0u64 {
        stderr_str("phase_mqtt selftest FAIL case=")
        region er {
          let mut eb = alloc<u8>(16usize) in er
          let en: usize = write_u64_dec(eb, 0usize, tc as u64)
          let _w: i64 = write_stderr_bytes(&eb[0usize..en])
        }
        stderr_str("\n")
        return 1i32
      }
      overall = fnv_u64(overall, cdig)
      pass = pass + 1usize
      if dump {
        stdout_str("case="); stdout_u64(tc as u64)
        stdout_str(" dig="); stdout_hex_u64(cdig)
        stdout_str("\n")
      }
      tc = tc + 1usize
    }

    stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;34;211;238m")
    stdout_str("SELFTEST OK"); stdout_esc(color, "[0m")
    stdout_str(" cases=28 pass="); stdout_u64(pass as u64)
    stdout_str(" digest="); stdout_hex_u64(overall)
    stdout_str("\n")
    0i32
  }
}

// ============================================================================
// 9. CLI Entry Point
// ============================================================================

fn print_help(color: bool) -> () {
  stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;34;211;238m")
  stdout_str("phase_mqtt"); stdout_esc(color, "[0m")
  stdout_str(" - Pure-Phase Zero-Unsafe OASIS MQTT 3.1.1 & 5.0 Codec, Trie & Broker\n")
  stdout_str("Usage:\n")
  stdout_str("  phase_mqtt selftest  [--dump] [--no-color]\n")
  stdout_str("  phase_mqtt decode    [--chunk N] [--ver 4|5] [--no-color] <file.mqtt>\n")
  stdout_str("  phase_mqtt roundtrip [--ver 4|5] [--no-color] <file.mqtt>\n")
  stdout_str("  phase_mqtt match     [--no-color] <filter> <topic>\n")
  stdout_str("  phase_mqtt bench     [--packets N] [--jobs J] [--no-color]\n")
}

fn main() -> i32 {
  region mr {
    let mut color: bool = !has_no_color_env()
    let mut dump: bool = false
    let mut help: bool = false
    let mut chunk_sz: usize = 4096usize
    let mut init_ver: usize = MQTT_V311
    let mut bench_pkts: usize = 1000000usize
    let mut bench_jobs: usize = 1usize

    let mut cmd = alloc<u8>(64usize) in mr
    let mut cmd_len: usize = 0usize
    let mut pos1 = alloc<u8>(512usize) in mr
    let mut pos1_len: usize = 0usize
    let mut has_pos1: bool = false
    let mut pos2 = alloc<u8>(512usize) in mr
    let mut pos2_len: usize = 0usize
    let mut has_pos2: bool = false
    let mut tmp = alloc<u8>(512usize) in mr
    let mut u64_out: [u64; 1] = [0u64]

    let argc_i: i64 = cli_arg_count()
    let argc: usize = if argc_i > 0i64 { argc_i as usize } else { 0usize }
    let mut ai: usize = 1usize
    while ai < argc {
      let nr: i64 = cli_arg_bytes(ai, tmp)
      if nr < 0i64 { stderr_str("phase_mqtt: arg too long\n"); return 2i32 }
      let n: usize = nr as usize
      if arg_eq(tmp, n, "--no-color") {
        color = false
      } else if arg_eq(tmp, n, "--dump") {
        dump = true
      } else if arg_eq(tmp, n, "--help") || arg_eq(tmp, n, "-h") {
        help = true
      } else if arg_eq(tmp, n, "--chunk") {
        ai = ai + 1usize
        if ai >= argc { stderr_str("phase_mqtt: --chunk requires a number\n"); return 2i32 }
        let vn: i64 = cli_arg_bytes(ai, tmp)
        if vn <= 0i64 || !parse_u64_strict(tmp, vn as usize, &mut u64_out) || u64_out[0usize] == 0u64 {
          stderr_str("phase_mqtt: invalid --chunk value\n"); return 2i32
        }
        chunk_sz = u64_out[0usize] as usize
      } else if arg_eq(tmp, n, "--ver") {
        ai = ai + 1usize
        if ai >= argc { stderr_str("phase_mqtt: --ver requires 4 or 5\n"); return 2i32 }
        let vn: i64 = cli_arg_bytes(ai, tmp)
        if vn <= 0i64 || !parse_u64_strict(tmp, vn as usize, &mut u64_out) || (u64_out[0usize] != 4u64 && u64_out[0usize] != 5u64) {
          stderr_str("phase_mqtt: --ver must be 4 or 5\n"); return 2i32
        }
        init_ver = u64_out[0usize] as usize
      } else if arg_eq(tmp, n, "--packets") {
        ai = ai + 1usize
        if ai >= argc { stderr_str("phase_mqtt: --packets requires a number\n"); return 2i32 }
        let vn: i64 = cli_arg_bytes(ai, tmp)
        if vn <= 0i64 || !parse_u64_strict(tmp, vn as usize, &mut u64_out) {
          stderr_str("phase_mqtt: invalid --packets value\n"); return 2i32
        }
        bench_pkts = u64_out[0usize] as usize
      } else if arg_eq(tmp, n, "--jobs") {
        ai = ai + 1usize
        if ai >= argc { stderr_str("phase_mqtt: --jobs requires a number\n"); return 2i32 }
        let vn: i64 = cli_arg_bytes(ai, tmp)
        if vn <= 0i64 || !parse_u64_strict(tmp, vn as usize, &mut u64_out) || u64_out[0usize] == 0u64 {
          stderr_str("phase_mqtt: invalid --jobs value\n"); return 2i32
        }
        bench_jobs = u64_out[0usize] as usize
      } else if n > 0usize && tmp[0usize] == 45u8 {
        stderr_str("phase_mqtt: unknown flag\n")
        return 2i32
      } else if cmd_len == 0usize {
        if n >= 64usize { stderr_str("phase_mqtt: command too long\n"); return 2i32 }
        let _c: usize = copy_bytes(cmd, 0usize, tmp, 0usize, n)
        cmd_len = n
      } else if !has_pos1 {
        if n >= 511usize { stderr_str("phase_mqtt: arg too long\n"); return 2i32 }
        let _c: usize = copy_bytes(pos1, 0usize, tmp, 0usize, n)
        pos1[n] = 0u8
        pos1_len = n
        has_pos1 = true
      } else if !has_pos2 {
        if n >= 511usize { stderr_str("phase_mqtt: arg too long\n"); return 2i32 }
        let _c: usize = copy_bytes(pos2, 0usize, tmp, 0usize, n)
        pos2[n] = 0u8
        pos2_len = n
        has_pos2 = true
      } else {
        stderr_str("phase_mqtt: too many arguments\n")
        return 2i32
      }
      ai = ai + 1usize
    }

    if help || cmd_len == 0usize {
      print_help(color)
      return 0i32
    }

    if arg_eq(cmd, cmd_len, "selftest") {
      return run_selftest(color, dump)
    }

    if arg_eq(cmd, cmd_len, "bench") {
      return run_bench(bench_pkts, bench_jobs, color)
    }

    if arg_eq(cmd, cmd_len, "match") {
      if !has_pos1 || !has_pos2 {
        stderr_str("phase_mqtt: match requires <filter> <topic>\n")
        return 2i32
      }
      let vf: i32 = validate_topic_filter(pos1, 0usize, pos1_len)
      if vf != MQTT_OK {
        stderr_str("phase_mqtt: REJECTED ")
        stderr_str(err_name(vf))
        stderr_str("\n")
        return 1i32
      }
      let vt: i32 = validate_topic_name(pos2, 0usize, pos2_len, false)
      if vt != MQTT_OK {
        stderr_str("phase_mqtt: REJECTED ")
        stderr_str(err_name(vt))
        stderr_str("\n")
        return 1i32
      }
      let m: bool = topic_matches_filter(pos1, 0usize, pos1_len, pos2, 0usize, pos2_len)
      if m {
        stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;34;211;238m")
        stdout_str("MATCH"); stdout_esc(color, "[0m")
        stdout_str("\n")
      } else {
        stdout_str("NO_MATCH\n")
      }
      return 0i32
    }

    if arg_eq(cmd, cmd_len, "decode") || arg_eq(cmd, cmd_len, "roundtrip") {
      if !has_pos1 {
        stderr_str("phase_mqtt: file path required\n")
        return 2i32
      }
      let mut in_buf = alloc<u8>(524288usize) in mr
      let rl: i64 = read_file_all(pos1, in_buf, 524288usize)
      if rl < 0i64 {
        stderr_str("phase_mqtt: failed to read file\n")
        return 1i32
      }
      let rlu: usize = rl as usize
      let mut stage = alloc<u8>(524288usize) in mr
      let mut out = alloc<u8>(524288usize) in mr
      let mut pm = alloc<usize>(40usize) in mr
      let mut sub_off = alloc<usize>(64usize) in mr
      let mut sub_len = alloc<usize>(64usize) in mr
      let mut sub_opt = alloc<usize>(64usize) in mr
      let mut up_koff = alloc<usize>(16usize) in mr
      let mut up_klen = alloc<usize>(16usize) in mr
      let mut up_voff = alloc<usize>(16usize) in mr
      let mut up_vlen = alloc<usize>(16usize) in mr

      if arg_eq(cmd, cmd_len, "decode") {
        let mut stats: [u64; 2] = [0u64, 0u64]
        let rc: i32 = stream_decode_chunked(
          in_buf, rlu, chunk_sz, init_ver, stage, 524288usize, pm,
          sub_off, sub_len, sub_opt, up_koff, up_klen, up_voff, up_vlen, &mut stats
        )
        if rc != MQTT_OK {
          stderr_str("phase_mqtt: REJECTED ")
          stderr_str(err_name(rc))
          stderr_str("\n")
          return 1i32
        }
        stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;34;211;238m")
        stdout_str("DECODE OK"); stdout_esc(color, "[0m")
        stdout_str(" packets="); stdout_u64(stats[0usize])
        stdout_str(" digest="); stdout_hex_u64(stats[1usize])
        stdout_str("\n")
        return 0i32
      }

      // roundtrip
      let mut pos: usize = 0usize
      let mut opos: usize = 0usize
      let mut cur_ver: usize = init_ver
      while pos < rlu {
        let rc: i32 = decode_mqtt_packet(
          in_buf, pos, rlu, cur_ver, pm,
          sub_off, sub_len, sub_opt, up_koff, up_klen, up_voff, up_vlen
        )
        if rc == MQTT_INCOMPLETE {
          stderr_str("phase_mqtt: REJECTED ERR_TRUNCATED\n")
          return 1i32
        }
        if rc != MQTT_OK {
          stderr_str("phase_mqtt: REJECTED ")
          stderr_str(err_name(rc))
          stderr_str("\n")
          return 1i32
        }
        if pm[0usize] == PKT_CONNECT { cur_ver = pm[2usize] }
        let np: i32 = encode_mqtt_packet(
          out, opos, 524288usize, in_buf, pm,
          sub_off, sub_len, sub_opt, up_koff, up_klen, up_voff, up_vlen
        )
        if np < 0i32 {
          stderr_str("phase_mqtt: REJECTED ")
          stderr_str(err_name(np))
          stderr_str("\n")
          return 1i32
        }
        opos = np as usize
        pos = pos + pm[3usize]
      }
      stdout_slice(out, 0usize, opos)
      return 0i32
    }

    stderr_str("phase_mqtt: unknown command (try --help)\n")
    2i32
  }
}
