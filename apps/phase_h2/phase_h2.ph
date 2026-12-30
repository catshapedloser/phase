// phase_h2.ph - Pure-Phase Zero-Unsafe RFC 9113 HTTP/2 Frame Codec +
// RFC 7541 HPACK Static/Dynamic Table + Canonical 257-Symbol Huffman Codec +
// CVE-2023-44487 Rapid Reset / HPACK Bomb / CONTINUATION Flood Defenses.
//
// Zero external dependencies. Zero unsafe. Pure ASCII source.
//
// Still leans on:
//   - phasec compiler + clang native ARM64 linker + minimal phase_rt runtime
//   - macOS libSystem POSIX syscalls (open, creat, lseek, read, write, close, getenv, strlen)

use std::env::{env_get_bytes};
use std::fs::{open_ro, fstat_fields, read_fd_range, close_fd};
// Zero extern "C", zero unsafe: pure safe Phase runtime builtins + std::env.

// ============================================================================
// Constants: RFC 9113 Frame Types, Flags, Settings, and Fail-Closed Errors
// ============================================================================

const FRAME_DATA: u8 = 0u8
const FRAME_HEADERS: u8 = 1u8
const FRAME_PRIORITY: u8 = 2u8
const FRAME_RST_STREAM: u8 = 3u8
const FRAME_SETTINGS: u8 = 4u8
const FRAME_PUSH_PROMISE: u8 = 5u8
const FRAME_PING: u8 = 6u8
const FRAME_GOAWAY: u8 = 7u8
const FRAME_WINDOW_UPDATE: u8 = 8u8
const FRAME_CONTINUATION: u8 = 9u8

const FLAG_ACK: u8 = 1u8
const FLAG_END_STREAM: u8 = 1u8
const FLAG_END_HEADERS: u8 = 4u8
const FLAG_PADDED: u8 = 8u8
const FLAG_PRIORITY: u8 = 32u8

const SET_HEADER_TABLE_SIZE: u16 = 1u16
const SET_ENABLE_PUSH: u16 = 2u16
const SET_MAX_CONCURRENT_STREAMS: u16 = 3u16
const SET_INITIAL_WINDOW_SIZE: u16 = 4u16
const SET_MAX_FRAME_SIZE: u16 = 5u16
const SET_MAX_HEADER_LIST_SIZE: u16 = 6u16

// HPACK indexing modes
const HPACK_IDX_INC: u8 = 0u8
const HPACK_IDX_NONE: u8 = 1u8
const HPACK_IDX_NEVER: u8 = 2u8

// Stream states
const ST_IDLE: u8 = 0u8
const ST_OPEN: u8 = 1u8
const ST_HALF_CLOSED_REMOTE: u8 = 2u8
const ST_CLOSED: u8 = 3u8

// Fail-closed error codes
const H2_OK: i32 = 0i32
const ERR_TRUNC_FRAME: i32 = -1i32
const ERR_FRAME_SIZE: i32 = -2i32
const ERR_STREAM_ID: i32 = -3i32
const ERR_PADDING: i32 = -4i32
const ERR_SELF_DEPENDENCY: i32 = -5i32
const ERR_SETTINGS_VALUE: i32 = -6i32
const ERR_FLOW_CONTROL: i32 = -7i32
const ERR_STREAM_STATE: i32 = -8i32
const ERR_CONT_INTERLEAVE: i32 = -9i32
const ERR_UNEXPECTED_CONT: i32 = -10i32
const ERR_INCOMPLETE_HBLOCK: i32 = -11i32
const ERR_CONT_FLOOD: i32 = -12i32
const ERR_RAPID_RESET: i32 = -13i32
const ERR_HPACK_INT: i32 = -14i32
const ERR_HPACK_INDEX: i32 = -15i32
const ERR_HPACK_STRING: i32 = -16i32
const ERR_HUFFMAN: i32 = -17i32
const ERR_DYN_SIZE_POS: i32 = -18i32
const ERR_DYN_SIZE_LIMIT: i32 = -19i32
const ERR_HEADER_LIST_LIMIT: i32 = -20i32
const ERR_BAD_PREFACE: i32 = -21i32
const ERR_CAPACITY: i32 = -22i32

// Table & connection capacities
const STATIC_COUNT: usize = 61usize
const STATIC_SLOTS: usize = 64usize
const STATIC_HASH_CAP: usize = 256usize
const STATIC_HASH_MASK: usize = 255usize
const STATIC_POOL_CAP: usize = 2048usize
const HUFF_SYMS: usize = 257usize
const DFA_STATES: usize = 256usize
const DFA_TABLE_LEN: usize = 4096usize
const DFA_FLAG_EMIT: u32 = 256u32
const DFA_FLAG_FAIL: u32 = 512u32

const HARD_MAX_TABLE_SIZE: usize = 65536usize
const DEFAULT_TABLE_SIZE: usize = 4096usize
const DEFAULT_MAX_FRAME_SIZE: usize = 16384usize
const MAX_RFC_FRAME_SIZE: usize = 16777215usize
const MAX_WINDOW_SIZE: u64 = 2147483647u64
const DEFAULT_MAX_HEADER_LIST: usize = 65536usize
const DEFAULT_MAX_HEADERS: usize = 256usize
const DEFAULT_MAX_RST: usize = 100usize
const DEFAULT_MAX_CONT: usize = 8usize
const DEFAULT_MAX_HBLOCK: usize = 65536usize

// Dynamic table metadata indices (dt_meta: 6 usize slots)
// [0]=head_seq, [1]=count, [2]=cur_size, [3]=max_size, [4]=max_allowed, [5]=pool_used
const DT_HEAD: usize = 0usize
const DT_COUNT: usize = 1usize
const DT_CUR_SIZE: usize = 2usize
const DT_MAX_SIZE: usize = 3usize
const DT_MAX_ALLOWED: usize = 4usize
const DT_POOL_USED: usize = 5usize

// ============================================================================
// 1. Low-Level I/O, NO_COLOR, Hex, Endian, and Canonical FNV-1a / SplitMix64
// ============================================================================

fn err_name(rc: i32) -> str {
  if rc == H2_OK { return "OK" }
  if rc == ERR_TRUNC_FRAME { return "ERR_TRUNC_FRAME" }
  if rc == ERR_FRAME_SIZE { return "ERR_FRAME_SIZE" }
  if rc == ERR_STREAM_ID { return "ERR_STREAM_ID" }
  if rc == ERR_PADDING { return "ERR_PADDING" }
  if rc == ERR_SELF_DEPENDENCY { return "ERR_SELF_DEPENDENCY" }
  if rc == ERR_SETTINGS_VALUE { return "ERR_SETTINGS_VALUE" }
  if rc == ERR_FLOW_CONTROL { return "ERR_FLOW_CONTROL" }
  if rc == ERR_STREAM_STATE { return "ERR_STREAM_STATE" }
  if rc == ERR_CONT_INTERLEAVE { return "ERR_CONTINUATION_INTERLEAVE" }
  if rc == ERR_UNEXPECTED_CONT { return "ERR_UNEXPECTED_CONTINUATION" }
  if rc == ERR_INCOMPLETE_HBLOCK { return "ERR_INCOMPLETE_HEADER_BLOCK" }
  if rc == ERR_CONT_FLOOD { return "ERR_CONTINUATION_FLOOD" }
  if rc == ERR_RAPID_RESET { return "ERR_RAPID_RESET" }
  if rc == ERR_HPACK_INT { return "ERR_HPACK_INT" }
  if rc == ERR_HPACK_INDEX { return "ERR_HPACK_INDEX" }
  if rc == ERR_HPACK_STRING { return "ERR_HPACK_STRING" }
  if rc == ERR_HUFFMAN { return "ERR_HUFFMAN" }
  if rc == ERR_DYN_SIZE_POS { return "ERR_DYN_SIZE_UPDATE_POS" }
  if rc == ERR_DYN_SIZE_LIMIT { return "ERR_DYN_SIZE_LIMIT" }
  if rc == ERR_HEADER_LIST_LIMIT { return "ERR_HEADER_LIST_TOO_LARGE" }
  if rc == ERR_BAD_PREFACE { return "ERR_BAD_PREFACE" }
  if rc == ERR_CAPACITY { return "ERR_CAPACITY" }
  "ERR_UNKNOWN"
}

fn frame_type_name(ft: u8) -> str {
  if ft == FRAME_DATA { return "DATA" }
  if ft == FRAME_HEADERS { return "HEADERS" }
  if ft == FRAME_PRIORITY { return "PRIORITY" }
  if ft == FRAME_RST_STREAM { return "RST_STREAM" }
  if ft == FRAME_SETTINGS { return "SETTINGS" }
  if ft == FRAME_PUSH_PROMISE { return "PUSH_PROMISE" }
  if ft == FRAME_PING { return "PING" }
  if ft == FRAME_GOAWAY { return "GOAWAY" }
  if ft == FRAME_WINDOW_UPDATE { return "WINDOW_UPDATE" }
  if ft == FRAME_CONTINUATION { return "CONTINUATION" }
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
  region er {
    let mut v = alloc<u8>(64usize) in er
    return env_get_bytes("NO_COLOR", v) > 0i64
  }
}

fn read_file_all(path_z: &[u8], out: &mut [u8], cap: usize) -> i64 {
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
  if need > cap || need > out.len() { let _c: i32 = close_fd(fd); return -3i64 }
  let mut got: usize = 0usize
  while got < need {
    let n: i64 = read_fd_range(fd, &mut out[got..need], need - got)
    if n <= 0i64 { break }
    got = got + (n as usize)
  }
  let _c: i32 = close_fd(fd)
  if got != need { return -4i64 }
  return got as i64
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
    if c == 32u8 || c == 9u8 || c == 10u8 || c == 13u8 { continue }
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

fn rd_u16_be(b: &[u8], off: usize) -> u16 {
  (((b[off] as u16) << 8u16) | (b[off + 1usize] as u16))
}

fn rd_u24_be(b: &[u8], off: usize) -> u32 {
  (((b[off] as u32) << 16u32) | ((b[off + 1usize] as u32) << 8u32) | (b[off + 2usize] as u32))
}

fn rd_u32_be(b: &[u8], off: usize) -> u32 {
  load_be32(b, off)
}

fn wr_u16_be(b: &mut [u8], off: usize, v: u16) -> () {
  b[off] = ((v >> 8u16) & 255u16) as u8
  b[off + 1usize] = (v & 255u16) as u8
}

fn wr_u24_be(b: &mut [u8], off: usize, v: u32) -> () {
  b[off] = ((v >> 16u32) & 255u32) as u8
  b[off + 1usize] = ((v >> 8u32) & 255u32) as u8
  b[off + 2usize] = (v & 255u32) as u8
}

fn wr_u32_be(b: &mut [u8], off: usize, v: u32) -> () {
  store_be32(b, off, v)
}

fn copy_bytes(dst: &mut [u8], doff: usize, src: &[u8], soff: usize, len: usize) -> () {
  let dlen: usize = dst.len()
  let slen: usize = src.len()
  if doff <= dlen && len <= dlen - doff && soff <= slen && len <= slen - soff {
    let mut i: usize = 0usize
    if len >= 4usize {
      let lim: usize = len - 4usize
      while i <= lim {
        store_le32(dst, doff + i, load_le32(src, soff + i))
        i = i + 4usize
      }
    }
    while i < len {
      dst[doff + i] = src[soff + i]
      i = i + 1usize
    }
  }
}

fn copy_str(dst: &mut [u8], doff: usize, s: str) -> usize {
  let n: usize = s.len()
  for i in 0usize..n {
    dst[doff + i] = str_byte(s, i)
  }
  n
}

fn bytes_eq(a: &[u8], aoff: usize, b: &[u8], boff: usize, len: usize) -> bool {
  let alen: usize = a.len()
  let blen: usize = b.len()
  if aoff > alen || len > alen - aoff || boff > blen || len > blen - boff {
    return false
  }
  let mut i: usize = 0usize
  if len >= 4usize {
    let lim: usize = len - 4usize
    while i <= lim {
      if load_le32(a, aoff + i) != load_le32(b, boff + i) { return false }
      i = i + 4usize
    }
  }
  while i < len {
    if a[aoff + i] != b[boff + i] { return false }
    i = i + 1usize
  }
  true
}

fn bytes_eq_str(a: &[u8], aoff: usize, alen: usize, s: str) -> bool {
  if alen != s.len() { return false }
  for i in 0usize..alen {
    if a[aoff + i] != str_byte(s, i) { return false }
  }
  true
}

fn fnv1a_init() -> u64 { 14695981039346656037u64 }

fn fnv1a_byte(h: u64, b: u8) -> u64 {
  wrapping_mul(h ^ (b as u64), 1099511628211u64)
}

fn fnv1a_u16(h: u64, v: u16) -> u64 {
  let h1: u64 = fnv1a_byte(h, ((v >> 8u16) & 255u16) as u8)
  fnv1a_byte(h1, (v & 255u16) as u8)
}

fn fnv1a_u32(h: u64, v: u32) -> u64 {
  if v < 256u32 {
    return wrapping_mul((wrapping_mul(h, 624165263380053675u64)) ^ (v as u64), 1099511628211u64)
  }
  if v < 65536u32 {
    let h2: u64 = wrapping_mul((wrapping_mul(h, 956575116354345u64)) ^ (((v >> 8u32) & 255u32) as u64), 1099511628211u64)
    return wrapping_mul(h2 ^ ((v & 255u32) as u64), 1099511628211u64)
  }
  let h1: u64 = fnv1a_byte(h, ((v >> 24u32) & 255u32) as u8)
  let h2: u64 = fnv1a_byte(h1, ((v >> 16u32) & 255u32) as u8)
  let h3: u64 = fnv1a_byte(h2, ((v >> 8u32) & 255u32) as u8)
  fnv1a_byte(h3, (v & 255u32) as u8)
}

fn fnv1a_slice(h: u64, src: &[u8], off: usize, len: usize) -> u64 {
  let mut acc: u64 = h
  let slen: usize = src.len()
  if off <= slen && len <= slen - off {
    let end: usize = off + len
    let mut p: usize = off
    if end >= 4usize {
      let end4: usize = end - 4usize
      while p <= end4 {
        let w: u64 = load_le32(src, p) as u64
        acc = wrapping_mul(acc ^ (w & 255u64), 1099511628211u64)
        acc = wrapping_mul(acc ^ ((w >> 8u64) & 255u64), 1099511628211u64)
        acc = wrapping_mul(acc ^ ((w >> 16u64) & 255u64), 1099511628211u64)
        acc = wrapping_mul(acc ^ (w >> 24u64), 1099511628211u64)
        p = p + 4usize
      }
    }
    while p < end {
      acc = wrapping_mul(acc ^ (src[p] as u64), 1099511628211u64)
      p = p + 1usize
    }
  }
  acc
}

fn fnv1a_headers(h0: u64, hdr_pool: &[u8], hdr_meta: &[usize], hcu: usize) -> u64 {
  let mut h: u64 = fnv1a_u32(h0, hcu as u32)
  if hcu > hdr_meta.len() / 5usize { return h }
  for hi in 0usize..hcu {
    let hb: usize = hi * 5usize
    let noff: usize = hdr_meta[hb]
    let nl: usize = hdr_meta[hb + 1usize]
    let voff: usize = hdr_meta[hb + 2usize]
    let vl: usize = hdr_meta[hb + 3usize]
    let nev: u64 = hdr_meta[hb + 4usize] as u64
    h = fnv1a_u32(h, nl as u32)
    h = fnv1a_slice(h, hdr_pool, noff, nl)
    h = fnv1a_u32(h, vl as u32)
    h = fnv1a_slice(h, hdr_pool, voff, vl)
    h = wrapping_mul(h ^ nev, 1099511628211u64)
  }
  h
}

fn word_hash_slice(h: u64, src: &[u8], off: usize, len: usize) -> u64 {
  let mut acc: u64 = h
  let slen: usize = src.len()
  if off <= slen && len <= slen - off {
    let end: usize = off + len
    let mut p: usize = off
    if end >= 8usize {
      let end8: usize = end - 8usize
      while p <= end8 {
        acc = wrapping_mul(acc ^ (load_le32(src, p) as u64), 1099511628211u64)
        acc = wrapping_mul(acc ^ (load_le32(src, p + 4usize) as u64), 1099511628211u64)
        p = p + 8usize
      }
    }
    if end >= 4usize {
      let end4: usize = end - 4usize
      while p <= end4 {
        acc = wrapping_mul(acc ^ (load_le32(src, p) as u64), 1099511628211u64)
        p = p + 4usize
      }
    }
    while p < end {
      acc = wrapping_mul(acc ^ (src[p] as u64), 1099511628211u64)
      p = p + 1usize
    }
  }
  acc
}

fn hash_name_val(nh: u64, vbuf: &[u8], voff: usize, vlen: usize) -> u64 {
  let h1: u64 = fnv1a_byte(nh, 0u8)
  word_hash_slice(h1, vbuf, voff, vlen)
}

fn splitmix64(x: u64) -> u64 {
  let mut z: u64 = x + 11400714819323198485u64
  z = wrapping_mul(z ^ (z >> 30u64), 13787848793156543929u64)
  z = wrapping_mul(z ^ (z >> 27u64), 10723151780598845931u64)
  z ^ (z >> 31u64)
}

fn init_static_table(pool: &mut [u8], noff: &mut [usize], nlen: &mut [usize], voff: &mut [usize], vlen: &mut [usize], nhash: &mut [u64], phash: &mut [u64]) -> usize {
  let tab: str = ":authority=|:method=GET|:method=POST|:path=/|:path=/index.html|:scheme=http|:scheme=https|:status=200|:status=204|:status=206|:status=304|:status=400|:status=404|:status=500|accept-charset=|accept-encoding=gzip, deflate|accept-language=|accept-ranges=|accept=|access-control-allow-origin=|age=|allow=|authorization=|cache-control=|content-disposition=|content-encoding=|content-language=|content-length=|content-location=|content-range=|content-type=|cookie=|date=|etag=|expect=|expires=|from=|host=|if-match=|if-modified-since=|if-none-match=|if-range=|if-unmodified-since=|last-modified=|link=|location=|max-forwards=|proxy-authenticate=|proxy-authorization=|range=|referer=|refresh=|retry-after=|server=|set-cookie=|strict-transport-security=|transfer-encoding=|user-agent=|vary=|via=|www-authenticate="
  let tlen: usize = tab.len()
  let mut p: usize = 0usize
  let mut i: usize = 0usize
  let mut idx: usize = 1usize
  while i < tlen && idx < STATIC_SLOTS {
    let ns: usize = p
    while i < tlen && str_byte(tab, i) != 61u8 {
      if p < pool.len() { pool[p] = str_byte(tab, i) } else { return 0usize }
      p = p + 1usize
      i = i + 1usize
    }
    let nl: usize = p - ns
    if i < tlen { i = i + 1usize }
    let vs: usize = p
    while i < tlen && str_byte(tab, i) != 124u8 {
      if p < pool.len() { pool[p] = str_byte(tab, i) } else { return 0usize }
      p = p + 1usize
      i = i + 1usize
    }
    let vl: usize = p - vs
    if i < tlen { i = i + 1usize }
    if idx >= noff.len() || idx >= nlen.len() || idx >= voff.len() || idx >= vlen.len() || idx >= nhash.len() || idx >= phash.len() { return 0usize }
    noff[idx] = ns
    nlen[idx] = nl
    voff[idx] = vs
    vlen[idx] = vl
    let nh: u64 = word_hash_slice(fnv1a_init(), pool, ns, nl)
    nhash[idx] = nh
    phash[idx] = hash_name_val(nh, pool, vs, vl)
    idx = idx + 1usize
  }
  p
}

fn init_huff_codes(codes: &mut [u32], lens: &mut [u8]) -> () {
  let tab: str = "00001ff80d007fffd8170fffffe21c0fffffe31c0fffffe41c0fffffe51c0fffffe61c0fffffe71c0fffffe81c00ffffea183ffffffc1e0fffffe91c0fffffea1c3ffffffd1e0fffffeb1c0fffffec1c0fffffed1c0fffffee1c0fffffef1c0ffffff01c0ffffff11c0ffffff21c3ffffffe1e0ffffff31c0ffffff41c0ffffff51c0ffffff61c0ffffff71c0ffffff81c0ffffff91c0ffffffa1c0ffffffb1c0000001406000003f80a000003f90a00000ffa0c00001ff90d0000001506000000f808000007fa0b000003fa0a000003fb0a000000f908000007fb0b000000fa0800000016060000001706000000180600000000050000000105000000020500000019060000001a060000001b060000001c060000001d060000001e060000001f060000005c07000000fb0800007ffc0f000000200600000ffb0c000003fc0a00001ffa0d00000021060000005d070000005e070000005f0700000060070000006107000000620700000063070000006407000000650700000066070000006707000000680700000069070000006a070000006b070000006c070000006d070000006e070000006f07000000700700000071070000007207000000fc080000007307000000fd0800001ffb0d0007fff01300001ffc0d00003ffc0e000000220600007ffd0f00000003050000002306000000040500000024060000000505000000250600000026060000002706000000060500000074070000007507000000280600000029060000002a0600000007050000002b0600000076070000002c06000000080500000009050000002d060000007707000000780700000079070000007a070000007b0700007ffe0f000007fc0b00003ffd0e00001ffd0d0ffffffc1c000fffe614003fffd216000fffe714000fffe814003fffd316003fffd416003fffd516007fffd917003fffd616007fffda17007fffdb17007fffdc17007fffdd17007fffde1700ffffeb18007fffdf1700ffffec1800ffffed18003fffd716007fffe01700ffffee18007fffe117007fffe217007fffe317007fffe417001fffdc15003fffd816007fffe517003fffd916007fffe617007fffe71700ffffef18003fffda16001fffdd15000fffe914003fffdb16003fffdc16007fffe817007fffe917001fffde15007fffea17003fffdd16003fffde1600fffff018001fffdf15003fffdf16007fffeb17007fffec17001fffe015001fffe115003fffe016001fffe215007fffed17003fffe116007fffee17007fffef17000fffea14003fffe216003fffe316003fffe416007ffff017003fffe516003fffe616007ffff11703ffffe01a03ffffe11a000fffeb140007fff113003fffe716007ffff217003fffe81601ffffec1903ffffe21a03ffffe31a03ffffe41a07ffffde1b07ffffdf1b03ffffe51a00fffff11801ffffed190007fff213001fffe31503ffffe61a07ffffe01b07ffffe11b03ffffe71a07ffffe21b00fffff218001fffe415001fffe51503ffffe81a03ffffe91a0ffffffd1c07ffffe31b07ffffe41b07ffffe51b000fffec1400fffff318000fffed14001fffe615003fffe916001fffe715001fffe815007ffff317003fffea16003fffeb1601ffffee1901ffffef1900fffff41800fffff51803ffffea1a007ffff41703ffffeb1a07ffffe61b03ffffec1a03ffffed1a07ffffe71b07ffffe81b07ffffe91b07ffffea1b07ffffeb1b0ffffffe1c07ffffec1b07ffffed1b07ffffee1b07ffffef1b07fffff01b03ffffee1a3fffffff1e"
  for i in 0usize..HUFF_SYMS {
    let b: usize = i * 10usize
    let mut c: u32 = 0u32
    for j in 0usize..8usize {
      c = (c << 4u32) | (hex_val(str_byte(tab, b + j)) as u32)
    }
    codes[i] = c
    lens[i] = ((hex_val(str_byte(tab, b + 8usize)) << 4i32) | hex_val(str_byte(tab, b + 9usize))) as u8
  }
}

// ============================================================================
// 2. Canonical 257-Symbol Huffman Codec (4-Bit Nibble DFA + Fast u64 Encoder)
// ============================================================================

fn init_huff_dfa(
  codes: &[u32],
  lens: &[u8],
  dfa: &mut [u32],
  dfa_accept: &mut [u8]
) -> () {
  region tr {
    let mut left = alloc<i32>(600usize) in tr
    let mut right = alloc<i32>(600usize) in tr
    let mut sym = alloc<i32>(600usize) in tr
    let mut depth = alloc<usize>(600usize) in tr
    let mut all_ones = alloc<u8>(600usize) in tr
    let mut node_to_state = alloc<i32>(600usize) in tr
    let mut state_to_node = alloc<usize>(300usize) in tr

    for i in 0usize..600usize {
      left[i] = -1i32
      right[i] = -1i32
      sym[i] = -1i32
      depth[i] = 0usize
      all_ones[i] = 0u8
      node_to_state[i] = -1i32
    }
    all_ones[0usize] = 1u8
    let mut n_nodes: usize = 1usize

    for s in 0usize..HUFF_SYMS {
      if s >= codes.len() || s >= lens.len() { return }
      let code: u32 = codes[s]
      let blen: usize = lens[s] as usize
      let mut cur: usize = 0usize
      let mut b: usize = blen
      while b > 0usize {
        b = b - 1usize
        if cur >= right.len() || cur >= left.len() || cur >= depth.len() || cur >= all_ones.len() { return }
        let bit: u32 = (code >> (b as u32)) & 1u32
        let nxt: i32 = if bit != 0u32 { right[cur] } else { left[cur] }
        if nxt < 0i32 {
          let nn: usize = n_nodes
          if nn >= depth.len() || nn >= all_ones.len() { return }
          n_nodes = n_nodes + 1usize
          depth[nn] = depth[cur] + 1usize
          all_ones[nn] = if all_ones[cur] == 1u8 && bit == 1u32 { 1u8 } else { 0u8 }
          if bit != 0u32 { right[cur] = nn as i32 } else { left[cur] = nn as i32 }
          cur = nn
        } else {
          cur = nxt as usize
        }
      }
      if cur < sym.len() { sym[cur] = s as i32 } else { return }
    }

    let mut n_states: usize = 0usize
    for nid in 0usize..n_nodes {
      if nid >= sym.len() || nid >= node_to_state.len() || nid >= all_ones.len() || nid >= depth.len() { return }
      if sym[nid] < 0i32 {
        if n_states >= state_to_node.len() || n_states >= dfa_accept.len() { return }
        node_to_state[nid] = n_states as i32
        state_to_node[n_states] = nid
        dfa_accept[n_states] = if all_ones[nid] == 1u8 && depth[nid] <= 7usize { 1u8 } else { 0u8 }
        n_states = n_states + 1usize
      }
    }

    for st in 0usize..n_states {
      if st >= state_to_node.len() { return }
      let start_nid: usize = state_to_node[st]
      let base: usize = st << 4usize
      for nib in 0usize..16usize {
        let mut cur: usize = start_nid
        let mut emitted: i32 = -1i32
        let mut failed: bool = false
        let mut bi: usize = 4usize
        while bi > 0usize {
          bi = bi - 1usize
          if cur >= right.len() || cur >= left.len() { return }
          let bit: usize = (nib >> bi) & 1usize
          let nxt: i32 = if bit != 0usize { right[cur] } else { left[cur] }
          if nxt < 0i32 {
            failed = true
            break
          }
          cur = nxt as usize
          let sy: i32 = sym[cur]
          if sy >= 0i32 {
            if sy == 256i32 {
              failed = true
              break
            }
            emitted = sy
            cur = 0usize
          }
        }
        if failed {
          dfa[base + nib] = DFA_FLAG_FAIL
        } else {
          let ns: u32 = node_to_state[cur] as u32
          if emitted >= 0i32 {
            dfa[base + nib] = ns | DFA_FLAG_EMIT | (((emitted as u32) & 255u32) << 16u32)
          } else {
            dfa[base + nib] = ns
          }
        }
      }
    }
  }
}

fn huff_encoded_len(src: &[u8], soff: usize, slen: usize, lens: &[u8]) -> usize {
  let mut bits: usize = 0usize
  for i in 0usize..slen {
    bits = bits + (lens[src[soff + i] as usize] as usize)
  }
  (bits + 7usize) >> 3usize
}

fn huff_encode(
  src: &[u8],
  soff: usize,
  slen: usize,
  codes: &[u32],
  lens: &[u8],
  out: &mut [u8],
  ooff: usize,
  ocap: usize
) -> i64
  requires codes.len() >= 257usize && lens.len() >= 257usize
{
  if soff > src.len() || slen > src.len() - soff { return ERR_CAPACITY as i64 }
  let out_len: usize = out.len()
  let mut op: usize = ooff
  let mut acc: u64 = 0u64
  let mut bits: u32 = 0u32
  if ocap <= out_len && ooff <= ocap && slen <= (ocap - ooff) / 4usize {
    for i in 0usize..slen {
      let b: usize = (src[soff + i] as usize) & 255usize
      let blen: u32 = lens[b] as u32
      acc = (acc << ((blen as u64) & 63u64)) | (codes[b] as u64)
      bits = bits + blen
      if bits >= 32u32 {
        bits = bits - 32u32
        let w: u32 = (acc >> ((bits as u64) & 63u64)) as u32
        store_be32(out, op, w)
        op = op + 4usize
      }
    }
  } else {
    for i in 0usize..slen {
      let b: usize = (src[soff + i] as usize) & 255usize
      let blen: u32 = lens[b] as u32
      acc = (acc << ((blen as u64) & 63u64)) | (codes[b] as u64)
      bits = bits + blen
      if bits >= 32u32 {
        bits = bits - 32u32
        if op + 4usize > ocap { return ERR_CAPACITY as i64 }
        let w: u32 = (acc >> ((bits as u64) & 63u64)) as u32
        store_be32(out, op, w)
        op = op + 4usize
      }
    }
  }
  while bits >= 8u32 {
    bits = bits - 8u32
    if op >= ocap { return ERR_CAPACITY as i64 }
    out[op] = ((acc >> ((bits as u64) & 63u64)) & 255u64) as u8
    op = op + 1usize
  }
  if bits > 0u32 {
    if op >= ocap { return ERR_CAPACITY as i64 }
    let pad: u32 = 8u32 - bits
    let mask: u64 = (1u64 << ((pad as u64) & 63u64)) - 1u64
    out[op] = (((acc << ((pad as u64) & 63u64)) | mask) & 255u64) as u8
    op = op + 1usize
  }
  (op - ooff) as i64
}

fn huff_decode(
  src: &[u8],
  soff: usize,
  slen: usize,
  dfa: &[u32],
  dfa_accept: &[u8],
  out: &mut [u8],
  ooff: usize,
  ocap: usize
) -> i64
  requires dfa.len() >= 4096usize && dfa_accept.len() >= 256usize
{
  if soff > src.len() || slen > src.len() - soff { return ERR_HUFFMAN as i64 }
  let mut state: usize = 0usize
  let mut op: usize = ooff
  if ocap <= out.len() && ooff < ocap && slen <= (ocap - ooff - 1usize) / 2usize {
    let mut fail: u32 = 0u32
    if out.len() >= 4096usize && ocap <= 4096usize {
      for i in 0usize..slen {
        let b: usize = src[soff + i] as usize
        let e1: u32 = dfa[(((state & 255usize) << 4usize) | (b >> 4usize)) & 4095usize]
        fail = fail | e1
        out[op & 4095usize] = (e1 >> 16u32) as u8
        op = op + (((e1 >> 8u32) & 1u32) as usize)
        state = (e1 & 255u32) as usize
        let e2: u32 = dfa[(((state & 255usize) << 4usize) | (b & 15usize)) & 4095usize]
        fail = fail | e2
        out[op & 4095usize] = (e2 >> 16u32) as u8
        op = op + (((e2 >> 8u32) & 1u32) as usize)
        state = (e2 & 255u32) as usize
      }
    } else {
      for i in 0usize..slen {
        let b: usize = src[soff + i] as usize
        let e1: u32 = dfa[(((state & 255usize) << 4usize) | (b >> 4usize)) & 4095usize]
        fail = fail | e1
        out[op] = (e1 >> 16u32) as u8
        op = op + (((e1 >> 8u32) & 1u32) as usize)
        state = (e1 & 255u32) as usize
        let e2: u32 = dfa[(((state & 255usize) << 4usize) | (b & 15usize)) & 4095usize]
        fail = fail | e2
        out[op] = (e2 >> 16u32) as u8
        op = op + (((e2 >> 8u32) & 1u32) as usize)
        state = (e2 & 255u32) as usize
      }
    }
    if (fail & DFA_FLAG_FAIL) != 0u32 { return ERR_HUFFMAN as i64 }
  } else {
    for i in 0usize..slen {
      let b: usize = src[soff + i] as usize
      let e1: u32 = dfa[(((state & 255usize) << 4usize) | (b >> 4usize)) & 4095usize]
      if (e1 & DFA_FLAG_FAIL) != 0u32 { return ERR_HUFFMAN as i64 }
      if (e1 & DFA_FLAG_EMIT) != 0u32 {
        if op >= ocap { return ERR_CAPACITY as i64 }
        out[op] = ((e1 >> 16u32) & 255u32) as u8
        op = op + 1usize
      }
      state = (e1 & 255u32) as usize
      let e2: u32 = dfa[(((state & 255usize) << 4usize) | (b & 15usize)) & 4095usize]
      if (e2 & DFA_FLAG_FAIL) != 0u32 { return ERR_HUFFMAN as i64 }
      if (e2 & DFA_FLAG_EMIT) != 0u32 {
        if op >= ocap { return ERR_CAPACITY as i64 }
        out[op] = ((e2 >> 16u32) & 255u32) as u8
        op = op + 1usize
      }
      state = (e2 & 255u32) as usize
    }
  }
  if dfa_accept[state & 255usize] == 0u8 { return ERR_HUFFMAN as i64 }
  (op - ooff) as i64
}

// ============================================================================
// 3. RFC 7541 HPACK Integer Prefix Codec (N=4..8), Dynamic Table & Block Codec
// ============================================================================

fn hpack_encode_int(
  val: usize,
  prefix_bits: u32,
  mask_hi: u8,
  out: &mut [u8],
  pos0: usize,
  ocap: usize
) -> i64 {
  if pos0 >= ocap { return ERR_CAPACITY as i64 }
  let max_p: usize = (1usize << (prefix_bits as usize)) - 1usize
  if val < max_p {
    out[pos0] = mask_hi | (val as u8)
    return (pos0 + 1usize) as i64
  }
  out[pos0] = mask_hi | (max_p as u8)
  let mut pos: usize = pos0 + 1usize
  let mut rem: usize = val - max_p
  while rem >= 128usize {
    if pos >= ocap { return ERR_CAPACITY as i64 }
    out[pos] = ((rem & 127usize) | 128usize) as u8
    pos = pos + 1usize
    rem = rem >> 7usize
  }
  if pos >= ocap { return ERR_CAPACITY as i64 }
  out[pos] = rem as u8
  (pos + 1usize) as i64
}

fn hpack_decode_int(
  src: &[u8],
  pos0: usize,
  end: usize,
  prefix_bits: u32,
  out_val: &mut [usize]
) -> i64
  requires out_val.len() >= 1usize
{
  if pos0 >= end { return ERR_HPACK_INT as i64 }
  let max_p: usize = (1usize << (prefix_bits as usize)) - 1usize
  let v0: usize = (src[pos0] as usize) & max_p
  if v0 < max_p {
    out_val[0usize] = v0
    return (pos0 + 1usize) as i64
  }
  let mut pos: usize = pos0 + 1usize
  let mut val: u64 = max_p as u64
  let mut shift: u32 = 0u32
  while true {
    if pos >= end { return ERR_HPACK_INT as i64 }
    if shift > 28u32 { return ERR_HPACK_INT as i64 }
    let b: u64 = src[pos] as u64
    pos = pos + 1usize
    let add: u64 = (b & 127u64) << (shift as u64)
    val = val + add
    if val > 2147483647u64 { return ERR_HPACK_INT as i64 }
    if (b & 128u64) == 0u64 {
      out_val[0usize] = val as usize
      return pos as i64
    }
    shift = shift + 7u32
  }
  ERR_HPACK_INT as i64
}

fn dyn_init(dt_meta: &mut [usize], max_size: usize, max_allowed: usize) -> ()
  requires dt_meta.len() >= 6usize
{
  dt_meta[0usize] = 0usize
  dt_meta[1usize] = 0usize
  dt_meta[2usize] = 0usize
  dt_meta[3usize] = max_size
  dt_meta[4usize] = max_allowed
  dt_meta[5usize] = 0usize
}

fn dyn_evict_to(
  dt_meta: &mut [usize],
  target_size: usize,
  dt_nlen: &[usize],
  dt_vlen: &[usize],
  cap_mask: usize
) -> ()
  requires dt_meta.len() >= 6usize
{
  let mut cnt: usize = dt_meta[1usize]
  let mut cur: usize = dt_meta[2usize]
  let head: usize = dt_meta[0usize]
  while cur > target_size && cnt > 0usize {
    let oldest_slot: usize = (head - cnt) & cap_mask
    let esz: usize = dt_nlen[oldest_slot] + dt_vlen[oldest_slot] + 32usize
    cur = if cur >= esz { cur - esz } else { 0usize }
    cnt = cnt - 1usize
  }
  dt_meta[1usize] = cnt
  dt_meta[2usize] = cur
  if cnt == 0usize {
    dt_meta[5usize] = 0usize
  }
}

fn dyn_compact_pool(
  dt_meta: &mut [usize],
  dt_pool: &mut [u8],
  dt_noff: &mut [usize],
  dt_nlen: &[usize],
  dt_voff: &mut [usize],
  dt_vlen: &[usize],
  cap_mask: usize
) -> () {
  if dt_meta.len() < 6usize { return }
  let cnt: usize = dt_meta[DT_COUNT]
  if cnt == 0usize {
    dt_meta[DT_POOL_USED] = 0usize
    return
  }
  let head: usize = dt_meta[DT_HEAD]
  let mut live_bytes: usize = 0usize
  for i in 0usize..cnt {
    let slot: usize = (head - 1usize - i) & cap_mask
    if slot >= dt_nlen.len() || slot >= dt_vlen.len() { return }
    live_bytes = live_bytes + dt_nlen[slot] + dt_vlen[slot]
  }
  if live_bytes == 0usize {
    dt_meta[DT_POOL_USED] = 0usize
    return
  }
  region cr {
    let mut tmp = alloc<u8>(live_bytes) in cr
    let mut p: usize = 0usize
    for i in 0usize..cnt {
      let slot: usize = (head - 1usize - i) & cap_mask
      if slot >= dt_nlen.len() || slot >= dt_vlen.len() || slot >= dt_noff.len() || slot >= dt_voff.len() { return }
      let nl: usize = dt_nlen[slot]
      let vl: usize = dt_vlen[slot]
      copy_bytes(tmp, p, dt_pool, dt_noff[slot], nl)
      dt_noff[slot] = p
      p = p + nl
      copy_bytes(tmp, p, dt_pool, dt_voff[slot], vl)
      dt_voff[slot] = p
      p = p + vl
    }
    copy_bytes(dt_pool, 0usize, tmp, 0usize, p)
    dt_meta[DT_POOL_USED] = p
  }
}

fn dyn_insert_same_h(
  dt_meta: &mut [usize],
  dt_pool: &mut [u8],
  dt_noff: &mut [usize],
  dt_nlen: &mut [usize],
  dt_voff: &mut [usize],
  dt_vlen: &mut [usize],
  dt_nhash: &mut [u64],
  dt_phash: &mut [u64],
  cap_mask: usize,
  src: &[u8],
  noff: usize,
  nlen: usize,
  voff: usize,
  vlen: usize,
  nh: u64,
  ph: u64
) -> i32
  requires dt_meta.len() >= 6usize
{
  let esz: usize = nlen + vlen + 32usize
  let max_sz: usize = dt_meta[3usize]
  if esz > max_sz {
    dt_meta[1usize] = 0usize
    dt_meta[2usize] = 0usize
    dt_meta[5usize] = 0usize
    return H2_OK
  }
  dyn_evict_to(dt_meta, max_sz - esz, dt_nlen, dt_vlen, cap_mask)
  let cap: usize = cap_mask + 1usize
  if dt_meta[1usize] >= cap { return ERR_CAPACITY }
  let need: usize = nlen + vlen
  if dt_meta[5usize] + need > dt_pool.len() {
    dyn_compact_pool(dt_meta, dt_pool, dt_noff, dt_nlen, dt_voff, dt_vlen, cap_mask)
    if dt_meta[5usize] + need > dt_pool.len() { return ERR_CAPACITY }
  }
  let head: usize = dt_meta[0usize]
  let slot: usize = head & cap_mask
  let p: usize = dt_meta[5usize]
  if slot >= dt_noff.len() || slot >= dt_nlen.len() || slot >= dt_voff.len() || slot >= dt_vlen.len() || slot >= dt_nhash.len() || slot >= dt_phash.len() { return ERR_CAPACITY }
  copy_bytes(dt_pool, p, src, noff, nlen)
  copy_bytes(dt_pool, p + nlen, src, voff, vlen)
  dt_noff[slot] = p
  dt_nlen[slot] = nlen
  dt_voff[slot] = p + nlen
  dt_vlen[slot] = vlen
  dt_nhash[slot] = nh
  dt_phash[slot] = ph
  dt_meta[5usize] = p + need
  dt_meta[0usize] = head + 1usize
  dt_meta[1usize] = dt_meta[1usize] + 1usize
  dt_meta[2usize] = dt_meta[2usize] + esz
  H2_OK
}

fn dyn_insert_dec(
  dt_meta: &mut [usize],
  dt_pool: &mut [u8],
  dt_noff: &mut [usize],
  dt_nlen: &mut [usize],
  dt_voff: &mut [usize],
  dt_vlen: &mut [usize],
  cap_mask: usize,
  src: &[u8],
  noff: usize,
  nlen: usize,
  voff: usize,
  vlen: usize
) -> i32
  requires dt_meta.len() >= 6usize
{
  let esz: usize = nlen + vlen + 32usize
  let max_sz: usize = dt_meta[3usize]
  if esz > max_sz {
    dt_meta[1usize] = 0usize
    dt_meta[2usize] = 0usize
    dt_meta[5usize] = 0usize
    return H2_OK
  }
  dyn_evict_to(dt_meta, max_sz - esz, dt_nlen, dt_vlen, cap_mask)
  let cap: usize = cap_mask + 1usize
  if dt_meta[1usize] >= cap { return ERR_CAPACITY }
  let need: usize = nlen + vlen
  if dt_meta[5usize] + need > dt_pool.len() {
    dyn_compact_pool(dt_meta, dt_pool, dt_noff, dt_nlen, dt_voff, dt_vlen, cap_mask)
    if dt_meta[5usize] + need > dt_pool.len() { return ERR_CAPACITY }
  }
  let head: usize = dt_meta[0usize]
  let slot: usize = head & cap_mask
  let p: usize = dt_meta[5usize]
  copy_bytes(dt_pool, p, src, noff, nlen)
  copy_bytes(dt_pool, p + nlen, src, voff, vlen)
  dt_noff[slot] = p
  dt_nlen[slot] = nlen
  dt_voff[slot] = p + nlen
  dt_vlen[slot] = vlen
  dt_meta[5usize] = p + need
  dt_meta[0usize] = head + 1usize
  dt_meta[1usize] = dt_meta[1usize] + 1usize
  dt_meta[2usize] = dt_meta[2usize] + esz
  H2_OK
}

fn dyn_insert_same(
  dt_meta: &mut [usize],
  dt_pool: &mut [u8],
  dt_noff: &mut [usize],
  dt_nlen: &mut [usize],
  dt_voff: &mut [usize],
  dt_vlen: &mut [usize],
  _dt_nhash: &mut [u64],
  _dt_phash: &mut [u64],
  cap_mask: usize,
  src: &[u8],
  noff: usize,
  nlen: usize,
  voff: usize,
  vlen: usize
) -> i32
  requires dt_meta.len() >= 6usize
{
  dyn_insert_dec(dt_meta, dt_pool, dt_noff, dt_nlen, dt_voff, dt_vlen, cap_mask, src, noff, nlen, voff, vlen)
}

fn dyn_insert_h(
  dt_meta: &mut [usize],
  dt_pool: &mut [u8],
  dt_noff: &mut [usize],
  dt_nlen: &mut [usize],
  dt_voff: &mut [usize],
  dt_vlen: &mut [usize],
  dt_nhash: &mut [u64],
  dt_phash: &mut [u64],
  cap_mask: usize,
  name_buf: &[u8],
  noff: usize,
  nlen: usize,
  val_buf: &[u8],
  voff: usize,
  vlen: usize,
  nh: u64,
  ph: u64
) -> i32
  requires dt_meta.len() >= 6usize
{
  let esz: usize = nlen + vlen + 32usize
  let max_sz: usize = dt_meta[3usize]
  if esz > max_sz {
    dt_meta[1usize] = 0usize
    dt_meta[2usize] = 0usize
    dt_meta[5usize] = 0usize
    return H2_OK
  }
  dyn_evict_to(dt_meta, max_sz - esz, dt_nlen, dt_vlen, cap_mask)
  let cap: usize = cap_mask + 1usize
  if dt_meta[1usize] >= cap { return ERR_CAPACITY }
  let need: usize = nlen + vlen
  if dt_meta[5usize] + need > dt_pool.len() {
    dyn_compact_pool(dt_meta, dt_pool, dt_noff, dt_nlen, dt_voff, dt_vlen, cap_mask)
    if dt_meta[5usize] + need > dt_pool.len() { return ERR_CAPACITY }
  }
  let head: usize = dt_meta[0usize]
  let slot: usize = head & cap_mask
  let p: usize = dt_meta[5usize]
  copy_bytes(dt_pool, p, name_buf, noff, nlen)
  copy_bytes(dt_pool, p + nlen, val_buf, voff, vlen)
  dt_noff[slot] = p
  dt_nlen[slot] = nlen
  dt_voff[slot] = p + nlen
  dt_vlen[slot] = vlen
  dt_nhash[slot] = nh
  dt_phash[slot] = ph
  dt_meta[5usize] = p + need
  dt_meta[0usize] = head + 1usize
  dt_meta[1usize] = dt_meta[1usize] + 1usize
  dt_meta[2usize] = dt_meta[2usize] + esz
  H2_OK
}

fn hpack_encode_string(
  src: &[u8],
  soff: usize,
  slen: usize,
  use_huff: bool,
  hcodes: &[u32],
  hlens: &[u8],
  out: &mut [u8],
  pos0: usize,
  ocap: usize
) -> i64
  requires hcodes.len() >= 257usize && hlens.len() >= 257usize
{
  if use_huff {
    if slen <= 33usize && pos0 < ocap {
      let w: i64 = huff_encode(src, soff, slen, hcodes, hlens, out, pos0 + 1usize, ocap)
      if w < 0i64 { return w }
      let wu: usize = w as usize
      out[pos0] = 128u8 | (wu as u8)
      return (pos0 + 1usize + wu) as i64
    }
    let hlen: usize = huff_encoded_len(src, soff, slen, hlens)
    let p1: i64 = hpack_encode_int(hlen, 7u32, 128u8, out, pos0, ocap)
    if p1 < 0i64 { return p1 }
    let p1u: usize = p1 as usize
    if p1u + hlen > ocap { return ERR_CAPACITY as i64 }
    let w: i64 = huff_encode(src, soff, slen, hcodes, hlens, out, p1u, ocap)
    if w < 0i64 { return w }
    return (p1u + (w as usize)) as i64
  }
  let p1u: usize = if slen < 127usize && pos0 < ocap {
    out[pos0] = slen as u8
    pos0 + 1usize
  } else {
    let p1: i64 = hpack_encode_int(slen, 7u32, 0u8, out, pos0, ocap)
    if p1 < 0i64 { return p1 }
    p1 as usize
  }
  if p1u + slen > ocap { return ERR_CAPACITY as i64 }
  copy_bytes(out, p1u, src, soff, slen)
  (p1u + slen) as i64
}

fn hpack_decode_string(
  src: &[u8],
  pos0: usize,
  end: usize,
  dfa: &[u32],
  dfa_accept: &[u8],
  out_pool: &mut [u8],
  out_off: usize,
  out_cap: usize,
  dec_tmp: &mut [usize]
) -> i64
  requires dfa.len() >= 4096usize && dfa_accept.len() >= 256usize && dec_tmp.len() >= 3usize
{
  if pos0 >= end { return ERR_HPACK_STRING as i64 }
  let sb0: u8 = src[pos0]
  let is_huff: bool = (sb0 & 128u8) != 0u8
  let mut p1u: usize = pos0 + 1usize
  let mut raw_len: usize = (sb0 & 127u8) as usize
  if raw_len == 127usize {
    let p1: i64 = hpack_decode_int(src, pos0, end, 7u32, dec_tmp)
    if p1 < 0i64 { return ERR_HPACK_STRING as i64 }
    p1u = p1 as usize
    raw_len = dec_tmp[0usize]
  }
  if p1u + raw_len > end { return ERR_HPACK_STRING as i64 }
  if is_huff {
    let dl: i64 = huff_decode(src, p1u, raw_len, dfa, dfa_accept, out_pool, out_off, out_cap)
    if dl < 0i64 { return dl }
    dec_tmp[1usize] = dl as usize
    return (p1u + raw_len) as i64
  }
  if out_off + raw_len > out_cap { return ERR_CAPACITY as i64 }
  copy_bytes(out_pool, out_off, src, p1u, raw_len)
  dec_tmp[1usize] = raw_len
  (p1u + raw_len) as i64
}

fn init_static_hash(
  st_pool: &[u8],
  st_noff: &[usize],
  st_nlen: &[usize],
  st_nhash: &[u64],
  st_phash: &[u64],
  st_name_ht: &mut [u8],
  st_pair_ht: &mut [u8]
) -> () {
  if st_name_ht.len() < STATIC_HASH_CAP || st_pair_ht.len() < STATIC_HASH_CAP || st_nhash.len() < STATIC_SLOTS || st_phash.len() < STATIC_SLOTS || st_nlen.len() < STATIC_SLOTS || st_noff.len() < STATIC_SLOTS { return }
  for i in 0usize..STATIC_HASH_CAP {
    st_name_ht[i] = 0u8
    st_pair_ht[i] = 0u8
  }
  for idx in 1usize..STATIC_SLOTS {
    let nh: u64 = st_nhash[idx]
    let mut b: usize = (nh as usize) & STATIC_HASH_MASK
    let mut dup: bool = false
    for _p in 0usize..STATIC_HASH_CAP {
      if b >= st_name_ht.len() { return }
      let cur: usize = st_name_ht[b] as usize
      if cur == 0usize { break }
      if cur >= st_nhash.len() || cur >= st_nlen.len() || cur >= st_noff.len() { return }
      if st_nhash[cur] == nh && st_nlen[cur] == st_nlen[idx] && bytes_eq(st_pool, st_noff[cur], st_pool, st_noff[idx], st_nlen[idx]) {
        dup = true
        break
      }
      b = (b + 1usize) & STATIC_HASH_MASK
    }
    if !dup && b < st_name_ht.len() { st_name_ht[b] = idx as u8 }

    let ph: u64 = st_phash[idx]
    let mut pb: usize = (ph as usize) & STATIC_HASH_MASK
    for _p2 in 0usize..STATIC_HASH_CAP {
      if pb >= st_pair_ht.len() { return }
      if st_pair_ht[pb] == 0u8 {
        st_pair_ht[pb] = idx as u8
        break
      }
      pb = (pb + 1usize) & STATIC_HASH_MASK
    }
  }
}

fn static_lookup_pair(
  nh: u64,
  ph: u64,
  nbuf: &[u8],
  noff: usize,
  nlen: usize,
  vbuf: &[u8],
  voff: usize,
  vlen: usize,
  st_pool: &[u8],
  st_noff: &[usize],
  st_nlen: &[usize],
  st_voff: &[usize],
  st_vlen: &[usize],
  st_nhash: &[u64],
  st_phash: &[u64],
  st_pair_ht: &[u8]
) -> usize
  requires st_pair_ht.len() >= 256usize && st_noff.len() >= 64usize && st_nlen.len() >= 64usize && st_voff.len() >= 64usize && st_vlen.len() >= 64usize && st_nhash.len() >= 64usize && st_phash.len() >= 64usize
{
  let mut b: usize = (ph as usize) & 255usize
  for _p in 0usize..256usize {
    let raw_idx: usize = st_pair_ht[b & 255usize] as usize
    if raw_idx == 0usize || raw_idx >= 62usize { return 0usize }
    let idx: usize = raw_idx & 63usize
    if st_phash[idx] == ph && st_nhash[idx] == nh && st_nlen[idx] == nlen && st_vlen[idx] == vlen {
      if bytes_eq(st_pool, st_noff[idx], nbuf, noff, nlen) && bytes_eq(st_pool, st_voff[idx], vbuf, voff, vlen) {
        return idx
      }
    }
    b = (b + 1usize) & 255usize
  }
  0usize
}

fn static_lookup_name(
  nh: u64,
  nbuf: &[u8],
  noff: usize,
  nlen: usize,
  st_pool: &[u8],
  st_noff: &[usize],
  st_nlen: &[usize],
  st_nhash: &[u64],
  st_name_ht: &[u8]
) -> usize
  requires st_name_ht.len() >= 256usize && st_noff.len() >= 64usize && st_nlen.len() >= 64usize && st_nhash.len() >= 64usize
{
  let mut b: usize = (nh as usize) & 255usize
  for _p in 0usize..256usize {
    let raw_idx: usize = st_name_ht[b & 255usize] as usize
    if raw_idx == 0usize || raw_idx >= 62usize { return 0usize }
    let idx: usize = raw_idx & 63usize
    if st_nhash[idx] == nh && st_nlen[idx] == nlen && bytes_eq(st_pool, st_noff[idx], nbuf, noff, nlen) {
      return idx
    }
    b = (b + 1usize) & 255usize
  }
  0usize
}

fn hpack_encode_header_same(
  src: &[u8],
  noff: usize,
  nlen: usize,
  voff: usize,
  vlen: usize,
  idx_mode: u8,
  use_huff: bool,
  st_pool: &[u8],
  st_noff: &[usize],
  st_nlen: &[usize],
  st_voff: &[usize],
  st_vlen: &[usize],
  st_nhash: &[u64],
  st_phash: &[u64],
  st_name_ht: &[u8],
  st_pair_ht: &[u8],
  dt_meta: &mut [usize],
  dt_pool: &mut [u8],
  dt_noff: &mut [usize],
  dt_nlen: &mut [usize],
  dt_voff: &mut [usize],
  dt_vlen: &mut [usize],
  dt_nhash: &mut [u64],
  dt_phash: &mut [u64],
  cap_mask: usize,
  hcodes: &[u32],
  hlens: &[u8],
  out: &mut [u8],
  pos0: usize,
  ocap: usize
) -> i64
  requires st_pair_ht.len() >= 256usize && st_name_ht.len() >= 256usize && st_noff.len() >= 64usize && st_nlen.len() >= 64usize && st_voff.len() >= 64usize && st_vlen.len() >= 64usize && st_nhash.len() >= 64usize && st_phash.len() >= 64usize && dt_meta.len() >= 6usize && hcodes.len() >= 257usize && hlens.len() >= 257usize
{
  let nh: u64 = word_hash_slice(fnv1a_init(), src, noff, nlen)
  let mut exact_idx: usize = 0usize
  let mut name_idx: usize = 0usize
  let mut ph: u64 = 0u64

  if idx_mode != HPACK_IDX_NEVER {
    ph = hash_name_val(nh, src, voff, vlen)
    exact_idx = static_lookup_pair(nh, ph, src, noff, nlen, src, voff, vlen, st_pool, st_noff, st_nlen, st_voff, st_vlen, st_nhash, st_phash, st_pair_ht)
  }
  if exact_idx == 0usize {
    name_idx = static_lookup_name(nh, src, noff, nlen, st_pool, st_noff, st_nlen, st_nhash, st_name_ht)
    if idx_mode != HPACK_IDX_NEVER || name_idx == 0usize {
      let cnt: usize = dt_meta[1usize]
      let head: usize = dt_meta[0usize]
      for i in 0usize..cnt {
        let slot: usize = (head - 1usize - i) & cap_mask
        if dt_nhash[slot] == nh && dt_nlen[slot] == nlen && bytes_eq(dt_pool, dt_noff[slot], src, noff, nlen) {
          if name_idx == 0usize { name_idx = STATIC_COUNT + 1usize + i }
          if idx_mode != HPACK_IDX_NEVER && dt_phash[slot] == ph && dt_vlen[slot] == vlen && bytes_eq(dt_pool, dt_voff[slot], src, voff, vlen) {
            exact_idx = STATIC_COUNT + 1usize + i
            break
          }
        }
      }
    }
  }
  if exact_idx > 0usize && idx_mode == HPACK_IDX_INC {
    if exact_idx < 127usize && pos0 < ocap {
      out[pos0] = 128u8 | (exact_idx as u8)
      return (pos0 + 1usize) as i64
    }
    return hpack_encode_int(exact_idx, 7u32, 128u8, out, pos0, ocap)
  }
  let pbits: u32 = if idx_mode == HPACK_IDX_INC { 6u32 } else { 4u32 }
  let mhi: u8 = if idx_mode == HPACK_IDX_INC { 64u8 } else if idx_mode == HPACK_IDX_NEVER { 16u8 } else { 0u8 }
  let max_np: usize = if idx_mode == HPACK_IDX_INC { 63usize } else { 15usize }
  let mut pos_i: i64 = if name_idx < max_np && pos0 < ocap {
    out[pos0] = mhi | (name_idx as u8)
    (pos0 + 1usize) as i64
  } else {
    hpack_encode_int(name_idx, pbits, mhi, out, pos0, ocap)
  }
  if pos_i < 0i64 { return pos_i }
  if name_idx == 0usize {
    pos_i = hpack_encode_string(src, noff, nlen, use_huff, hcodes, hlens, out, pos_i as usize, ocap)
    if pos_i < 0i64 { return pos_i }
  }
  pos_i = hpack_encode_string(src, voff, vlen, use_huff, hcodes, hlens, out, pos_i as usize, ocap)
  if pos_i < 0i64 { return pos_i }
  if idx_mode == HPACK_IDX_INC {
    let irc: i32 = dyn_insert_same_h(
      dt_meta, dt_pool, dt_noff, dt_nlen, dt_voff, dt_vlen, dt_nhash, dt_phash, cap_mask,
      src, noff, nlen, voff, vlen, nh, ph
    )
    if irc != H2_OK { return irc as i64 }
  }
  pos_i
}

// Encode a single header (name, val, idx_mode) using static + dynamic tables
fn hpack_encode_header(
  name_buf: &[u8],
  noff: usize,
  nlen: usize,
  val_buf: &[u8],
  voff: usize,
  vlen: usize,
  idx_mode: u8,
  use_huff: bool,
  st_pool: &[u8],
  st_noff: &[usize],
  st_nlen: &[usize],
  st_voff: &[usize],
  st_vlen: &[usize],
  st_nhash: &[u64],
  st_phash: &[u64],
  st_name_ht: &[u8],
  st_pair_ht: &[u8],
  dt_meta: &mut [usize],
  dt_pool: &mut [u8],
  dt_noff: &mut [usize],
  dt_nlen: &mut [usize],
  dt_voff: &mut [usize],
  dt_vlen: &mut [usize],
  dt_nhash: &mut [u64],
  dt_phash: &mut [u64],
  cap_mask: usize,
  hcodes: &[u32],
  hlens: &[u8],
  out: &mut [u8],
  pos0: usize,
  ocap: usize
) -> i64
  requires st_pair_ht.len() >= 256usize && st_name_ht.len() >= 256usize && st_noff.len() >= 64usize && st_nlen.len() >= 64usize && st_voff.len() >= 64usize && st_vlen.len() >= 64usize && st_nhash.len() >= 64usize && st_phash.len() >= 64usize && dt_meta.len() >= 6usize && hcodes.len() >= 257usize && hlens.len() >= 257usize
{
  let nh: u64 = word_hash_slice(fnv1a_init(), name_buf, noff, nlen)
  let mut ph: u64 = 0u64

  let mut exact_idx: usize = 0usize
  let mut name_idx: usize = 0usize

  if idx_mode != HPACK_IDX_NEVER {
    ph = hash_name_val(nh, val_buf, voff, vlen)
    exact_idx = static_lookup_pair(nh, ph, name_buf, noff, nlen, val_buf, voff, vlen, st_pool, st_noff, st_nlen, st_voff, st_vlen, st_nhash, st_phash, st_pair_ht)
  }
  if exact_idx == 0usize {
    name_idx = static_lookup_name(nh, name_buf, noff, nlen, st_pool, st_noff, st_nlen, st_nhash, st_name_ht)
    if idx_mode != HPACK_IDX_NEVER || name_idx == 0usize {
      let cnt: usize = dt_meta[1usize]
      let head: usize = dt_meta[0usize]
      for i in 0usize..cnt {
        let slot: usize = (head - 1usize - i) & cap_mask
        if dt_nhash[slot] == nh && dt_nlen[slot] == nlen && bytes_eq(dt_pool, dt_noff[slot], name_buf, noff, nlen) {
          if name_idx == 0usize { name_idx = STATIC_COUNT + 1usize + i }
          if idx_mode != HPACK_IDX_NEVER && dt_phash[slot] == ph && dt_vlen[slot] == vlen && bytes_eq(dt_pool, dt_voff[slot], val_buf, voff, vlen) {
            exact_idx = STATIC_COUNT + 1usize + i
            break
          }
        }
      }
    }
  }

  // 3. Emit indexed representation if exact match and not NEVER_INDEXED
  if exact_idx > 0usize && idx_mode == HPACK_IDX_INC {
    if exact_idx < 127usize && pos0 < ocap {
      out[pos0] = 128u8 | (exact_idx as u8)
      return (pos0 + 1usize) as i64
    }
    return hpack_encode_int(exact_idx, 7u32, 128u8, out, pos0, ocap)
  }

  // 4. Emit literal representation
  let pbits: u32 = if idx_mode == HPACK_IDX_INC { 6u32 } else { 4u32 }
  let mhi: u8 = if idx_mode == HPACK_IDX_INC { 64u8 } else if idx_mode == HPACK_IDX_NEVER { 16u8 } else { 0u8 }
  let max_np: usize = if idx_mode == HPACK_IDX_INC { 63usize } else { 15usize }
  let mut pos_i: i64 = if name_idx < max_np && pos0 < ocap {
    out[pos0] = mhi | (name_idx as u8)
    (pos0 + 1usize) as i64
  } else {
    hpack_encode_int(name_idx, pbits, mhi, out, pos0, ocap)
  }
  if pos_i < 0i64 { return pos_i }
  if name_idx == 0usize {
    pos_i = hpack_encode_string(name_buf, noff, nlen, use_huff, hcodes, hlens, out, pos_i as usize, ocap)
    if pos_i < 0i64 { return pos_i }
  }
  pos_i = hpack_encode_string(val_buf, voff, vlen, use_huff, hcodes, hlens, out, pos_i as usize, ocap)
  if pos_i < 0i64 { return pos_i }

  if idx_mode == HPACK_IDX_INC {
    let irc: i32 = dyn_insert_h(
      dt_meta, dt_pool, dt_noff, dt_nlen, dt_voff, dt_vlen, dt_nhash, dt_phash, cap_mask,
      name_buf, noff, nlen, val_buf, voff, vlen, nh, ph
    )
    if irc != H2_OK { return irc as i64 }
  }
  pos_i
}

// Decode a complete HPACK header block into hdr_pool + hdr_meta (5 usize per header:
//   [0]=noff, [1]=nlen, [2]=voff, [3]=vlen, [4]=never_indexed)
// Returns decoded header count (>=0) or negative error code.
fn hpack_decode_block(
  src: &[u8],
  soff: usize,
  slen: usize,
  max_header_list_size: usize,
  max_headers: usize,
  st_pool: &[u8],
  st_noff: &[usize],
  st_nlen: &[usize],
  st_voff: &[usize],
  st_vlen: &[usize],
  dt_meta: &mut [usize],
  dt_pool: &mut [u8],
  dt_noff: &mut [usize],
  dt_nlen: &mut [usize],
  dt_voff: &mut [usize],
  dt_vlen: &mut [usize],
  dt_nhash: &mut [u64],
  dt_phash: &mut [u64],
  cap_mask: usize,
  dfa: &[u32],
  dfa_accept: &[u8],
  dec_tmp: &mut [usize],
  hdr_pool: &mut [u8],
  hdr_meta: &mut [usize]
) -> i32
  requires st_noff.len() >= 64usize && st_nlen.len() >= 64usize && st_voff.len() >= 64usize && st_vlen.len() >= 64usize && dt_meta.len() >= 6usize && dfa.len() >= 4096usize && dfa_accept.len() >= 256usize && dec_tmp.len() >= 3usize && hdr_meta.len() >= 320usize
{
  let end: usize = soff + slen
  let mut pos: usize = soff
  let mut hcnt: usize = 0usize
  let mut hpool_used: usize = 0usize
  let mut hlist_size: usize = 0usize
  let mut saw_header: bool = false
  let hpool_cap: usize = hdr_pool.len()

  while pos < end {
    if pos >= src.len() { return ERR_TRUNC_FRAME }
    let b: u8 = src[pos]
    if (b & 128u8) != 0u8 {
      // 6.1 Indexed Header Field (1xxxxxxx, N=7)
      saw_header = true
      let mut idx: usize = (b & 127u8) as usize
      if idx < 127usize {
        pos = pos + 1usize
      } else {
        let p1: i64 = hpack_decode_int(src, pos, end, 7u32, dec_tmp)
        if p1 < 0i64 { return p1 as i32 }
        pos = p1 as usize
        idx = dec_tmp[0usize]
      }
      if idx == 0usize { return ERR_HPACK_INDEX }
      if hcnt >= max_headers { return ERR_HEADER_LIST_LIMIT }

      let mut nl: usize = 0usize
      let mut vl: usize = 0usize
      if idx <= STATIC_COUNT {
        let si: usize = idx & 63usize
        nl = st_nlen[si]
        vl = st_vlen[si]
        hlist_size = hlist_size + nl + vl + 32usize
        if hlist_size > max_header_list_size { return ERR_HEADER_LIST_LIMIT }
        if hpool_used + nl + vl > hpool_cap { return ERR_CAPACITY }
        copy_bytes(hdr_pool, hpool_used, st_pool, st_noff[si], nl)
        copy_bytes(hdr_pool, hpool_used + nl, st_pool, st_voff[si], vl)
      } else {
        let di: usize = idx - STATIC_COUNT - 1usize
        if di >= dt_meta[1usize] { return ERR_HPACK_INDEX }
        let slot: usize = (dt_meta[0usize] - 1usize - di) & cap_mask
        if slot >= dt_nlen.len() || slot >= dt_vlen.len() || slot >= dt_noff.len() || slot >= dt_voff.len() { return ERR_CAPACITY }
        nl = dt_nlen[slot]
        vl = dt_vlen[slot]
        hlist_size = hlist_size + nl + vl + 32usize
        if hlist_size > max_header_list_size { return ERR_HEADER_LIST_LIMIT }
        if hpool_used + nl + vl > hpool_cap { return ERR_CAPACITY }
        copy_bytes(hdr_pool, hpool_used, dt_pool, dt_noff[slot], nl)
        copy_bytes(hdr_pool, hpool_used + nl, dt_pool, dt_voff[slot], vl)
      }
      let hb: usize = hcnt * 5usize
      let h1: usize = hb + 1usize; let h2: usize = hb + 2usize; let h3: usize = hb + 3usize; let h4: usize = hb + 4usize
      if h4 >= hdr_meta.len() || h3 >= hdr_meta.len() || h2 >= hdr_meta.len() || h1 >= hdr_meta.len() || hb >= hdr_meta.len() { return ERR_CAPACITY }
      hdr_meta[hb] = hpool_used
      hdr_meta[h1] = nl
      hdr_meta[h2] = hpool_used + nl
      hdr_meta[h3] = vl
      hdr_meta[h4] = 0usize
      hpool_used = hpool_used + nl + vl
      hcnt = hcnt + 1usize
    } else if (b & 224u8) == 32u8 {
      // 6.3 Dynamic Table Size Update (001xxxxx, N=5)
      if saw_header { return ERR_DYN_SIZE_POS }
      let p1: i64 = hpack_decode_int(src, pos, end, 5u32, dec_tmp)
      if p1 < 0i64 { return p1 as i32 }
      pos = p1 as usize
      let nsz: usize = dec_tmp[0usize]
      if nsz > dt_meta[4usize] { return ERR_DYN_SIZE_LIMIT }
      dt_meta[3usize] = nsz
      dyn_evict_to(dt_meta, nsz, dt_nlen, dt_vlen, cap_mask)
    } else {
      // 6.2.1 Incremental (01xxxxxx, N=6), 6.2.2 Without (0000xxxx, N=4), 6.2.3 Never (0001xxxx, N=4)
      saw_header = true
      if hcnt >= max_headers { return ERR_HEADER_LIST_LIMIT }
      let is_inc: bool = (b & 64u8) != 0u8
      let is_never: bool = !is_inc && ((b & 16u8) != 0u8)
      let pbits: u32 = if is_inc { 6u32 } else { 4u32 }
      let pmask: u8 = if is_inc { 63u8 } else { 15u8 }
      let mut nidx: usize = (b & pmask) as usize
      if nidx < (pmask as usize) {
        pos = pos + 1usize
      } else {
        let p1: i64 = hpack_decode_int(src, pos, end, pbits, dec_tmp)
        if p1 < 0i64 { return p1 as i32 }
        pos = p1 as usize
        nidx = dec_tmp[0usize]
      }

      let noff: usize = hpool_used
      let mut nl: usize = 0usize
      if nidx == 0usize {
        let p2: i64 = hpack_decode_string(src, pos, end, dfa, dfa_accept, hdr_pool, noff, hpool_cap, dec_tmp)
        if p2 < 0i64 { return p2 as i32 }
        pos = p2 as usize
        nl = dec_tmp[1usize]
      } else if nidx <= STATIC_COUNT {
        let si: usize = nidx & 63usize
        nl = st_nlen[si]
        if noff + nl > hpool_cap { return ERR_CAPACITY }
        copy_bytes(hdr_pool, noff, st_pool, st_noff[si], nl)
      } else {
        let di: usize = nidx - STATIC_COUNT - 1usize
        if di >= dt_meta[1usize] { return ERR_HPACK_INDEX }
        let slot: usize = (dt_meta[0usize] - 1usize - di) & cap_mask
        if slot >= dt_nlen.len() || slot >= dt_noff.len() { return ERR_CAPACITY }
        nl = dt_nlen[slot]
        if noff + nl > hpool_cap { return ERR_CAPACITY }
        copy_bytes(hdr_pool, noff, dt_pool, dt_noff[slot], nl)
      }
      hpool_used = noff + nl

      let voff: usize = hpool_used
      let p3: i64 = hpack_decode_string(src, pos, end, dfa, dfa_accept, hdr_pool, voff, hpool_cap, dec_tmp)
      if p3 < 0i64 { return p3 as i32 }
      pos = p3 as usize
      let vl: usize = dec_tmp[1usize]
      hpool_used = voff + vl

      hlist_size = hlist_size + nl + vl + 32usize
      if hlist_size > max_header_list_size { return ERR_HEADER_LIST_LIMIT }

      if is_inc {
        let irc: i32 = dyn_insert_same(
          dt_meta, dt_pool, dt_noff, dt_nlen, dt_voff, dt_vlen, dt_nhash, dt_phash, cap_mask,
          hdr_pool, noff, nl, voff, vl
        )
        if irc != H2_OK { return irc }
      }

      let hb: usize = hcnt * 5usize
      let h1: usize = hb + 1usize; let h2: usize = hb + 2usize; let h3: usize = hb + 3usize; let h4: usize = hb + 4usize
      if h4 >= hdr_meta.len() || h3 >= hdr_meta.len() || h2 >= hdr_meta.len() || h1 >= hdr_meta.len() || hb >= hdr_meta.len() { return ERR_CAPACITY }
      hdr_meta[hb] = noff
      hdr_meta[h1] = nl
      hdr_meta[h2] = voff
      hdr_meta[h3] = vl
      hdr_meta[h4] = if is_never { 1usize } else { 0usize }
      hcnt = hcnt + 1usize
    }
  }
  hcnt as i32
}

fn hpack_headers_digest(hdr_pool: &[u8], hdr_meta: &[usize], hcnt: usize) -> u64 {
  fnv1a_headers(fnv1a_init(), hdr_pool, hdr_meta, hcnt)
}

// ============================================================================
// 4. Full RFC 9113 HTTP/2 Frame Encoders (All 10 Frame Types)
// ============================================================================

fn h2_write_frame_hdr(
  out: &mut [u8],
  pos: usize,
  ocap: usize,
  payload_len: usize,
  ftype: u8,
  flags: u8,
  stream_id: u32
) -> i64 {
  if pos + 9usize > ocap { return ERR_CAPACITY as i64 }
  if payload_len > MAX_RFC_FRAME_SIZE { return ERR_FRAME_SIZE as i64 }
  wr_u24_be(out, pos, payload_len as u32)
  out[pos + 3usize] = ftype
  out[pos + 4usize] = flags
  wr_u32_be(out, pos + 5usize, stream_id & 2147483647u32)
  (pos + 9usize) as i64
}

fn h2_encode_data(
  out: &mut [u8],
  pos: usize,
  ocap: usize,
  stream_id: u32,
  end_stream: bool,
  pad_len: u8,
  data: &[u8],
  doff: usize,
  dlen: usize
) -> i64 {
  if stream_id == 0u32 { return ERR_STREAM_ID as i64 }
  let padded: bool = pad_len > 0u8
  let mut flags: u8 = if end_stream { FLAG_END_STREAM } else { 0u8 }
  let plen: usize = if padded {
    flags = flags | FLAG_PADDED
    1usize + dlen + (pad_len as usize)
  } else {
    dlen
  }
  if pos + 9usize + plen > ocap { return ERR_CAPACITY as i64 }
  let p1: i64 = h2_write_frame_hdr(out, pos, ocap, plen, FRAME_DATA, flags, stream_id)
  if p1 < 0i64 { return p1 }
  let mut p: usize = p1 as usize
  if padded {
    out[p] = pad_len
    p = p + 1usize
  }
  copy_bytes(out, p, data, doff, dlen)
  p = p + dlen
  if padded {
    let pl: usize = pad_len as usize
    for i in 0usize..pl { out[p + i] = 0u8 }
    p = p + pl
  }
  p as i64
}

fn h2_encode_headers(
  out: &mut [u8],
  pos: usize,
  ocap: usize,
  stream_id: u32,
  end_stream: bool,
  end_headers: bool,
  pad_len: u8,
  has_priority: bool,
  excl: bool,
  dep_stream: u32,
  weight: u8,
  frag: &[u8],
  foff: usize,
  flen: usize
) -> i64 {
  if stream_id == 0u32 { return ERR_STREAM_ID as i64 }
  if has_priority && (dep_stream & 2147483647u32) == (stream_id & 2147483647u32) {
    return ERR_SELF_DEPENDENCY as i64
  }
  let mut flags: u8 = 0u8
  if end_stream { flags = flags | FLAG_END_STREAM }
  if end_headers { flags = flags | FLAG_END_HEADERS }
  let padded: bool = pad_len > 0u8
  let mut plen: usize = flen
  if padded { flags = flags | FLAG_PADDED; plen = plen + 1usize + (pad_len as usize) }
  if has_priority { flags = flags | FLAG_PRIORITY; plen = plen + 5usize }
  if pos + 9usize + plen > ocap { return ERR_CAPACITY as i64 }
  let p1: i64 = h2_write_frame_hdr(out, pos, ocap, plen, FRAME_HEADERS, flags, stream_id)
  if p1 < 0i64 { return p1 }
  let mut p: usize = p1 as usize
  if padded {
    out[p] = pad_len
    p = p + 1usize
  }
  if has_priority {
    let dw: u32 = (dep_stream & 2147483647u32) | (if excl { 2147483648u32 } else { 0u32 })
    wr_u32_be(out, p, dw)
    out[p + 4usize] = weight
    p = p + 5usize
  }
  copy_bytes(out, p, frag, foff, flen)
  p = p + flen
  if padded {
    let pl: usize = pad_len as usize
    for i in 0usize..pl { out[p + i] = 0u8 }
    p = p + pl
  }
  p as i64
}

fn h2_encode_priority(
  out: &mut [u8],
  pos: usize,
  ocap: usize,
  stream_id: u32,
  excl: bool,
  dep_stream: u32,
  weight: u8
) -> i64 {
  if stream_id == 0u32 { return ERR_STREAM_ID as i64 }
  if (dep_stream & 2147483647u32) == (stream_id & 2147483647u32) {
    return ERR_SELF_DEPENDENCY as i64
  }
  if pos + 14usize > ocap { return ERR_CAPACITY as i64 }
  let p1: i64 = h2_write_frame_hdr(out, pos, ocap, 5usize, FRAME_PRIORITY, 0u8, stream_id)
  if p1 < 0i64 { return p1 }
  let p: usize = p1 as usize
  let dw: u32 = (dep_stream & 2147483647u32) | (if excl { 2147483648u32 } else { 0u32 })
  wr_u32_be(out, p, dw)
  out[p + 4usize] = weight
  (p + 5usize) as i64
}

fn h2_encode_rst_stream(
  out: &mut [u8],
  pos: usize,
  ocap: usize,
  stream_id: u32,
  error_code: u32
) -> i64 {
  if stream_id == 0u32 { return ERR_STREAM_ID as i64 }
  if pos + 13usize > ocap { return ERR_CAPACITY as i64 }
  let p1: i64 = h2_write_frame_hdr(out, pos, ocap, 4usize, FRAME_RST_STREAM, 0u8, stream_id)
  if p1 < 0i64 { return p1 }
  let p: usize = p1 as usize
  wr_u32_be(out, p, error_code)
  (p + 4usize) as i64
}

fn h2_encode_settings(
  out: &mut [u8],
  pos: usize,
  ocap: usize,
  ack: bool,
  ids: &[u16],
  vals: &[u32],
  n_pairs: usize
) -> i64 {
  if ack && n_pairs != 0usize { return ERR_FRAME_SIZE as i64 }
  let plen: usize = n_pairs * 6usize
  if pos + 9usize + plen > ocap { return ERR_CAPACITY as i64 }
  let flags: u8 = if ack { FLAG_ACK } else { 0u8 }
  let p1: i64 = h2_write_frame_hdr(out, pos, ocap, plen, FRAME_SETTINGS, flags, 0u32)
  if p1 < 0i64 { return p1 }
  let mut p: usize = p1 as usize
  for i in 0usize..n_pairs {
    wr_u16_be(out, p, ids[i])
    wr_u32_be(out, p + 2usize, vals[i])
    p = p + 6usize
  }
  p as i64
}

fn h2_encode_push_promise(
  out: &mut [u8],
  pos: usize,
  ocap: usize,
  stream_id: u32,
  promised_stream_id: u32,
  end_headers: bool,
  pad_len: u8,
  frag: &[u8],
  foff: usize,
  flen: usize
) -> i64 {
  if stream_id == 0u32 || promised_stream_id == 0u32 || (promised_stream_id & 1u32) == 1u32 {
    return ERR_STREAM_ID as i64
  }
  let mut flags: u8 = if end_headers { FLAG_END_HEADERS } else { 0u8 }
  let padded: bool = pad_len > 0u8
  let mut plen: usize = 4usize + flen
  if padded { flags = flags | FLAG_PADDED; plen = plen + 1usize + (pad_len as usize) }
  if pos + 9usize + plen > ocap { return ERR_CAPACITY as i64 }
  let p1: i64 = h2_write_frame_hdr(out, pos, ocap, plen, FRAME_PUSH_PROMISE, flags, stream_id)
  if p1 < 0i64 { return p1 }
  let mut p: usize = p1 as usize
  if padded { out[p] = pad_len; p = p + 1usize }
  wr_u32_be(out, p, promised_stream_id & 2147483647u32)
  p = p + 4usize
  copy_bytes(out, p, frag, foff, flen)
  p = p + flen
  if padded {
    let pl: usize = pad_len as usize
    for i in 0usize..pl { out[p + i] = 0u8 }
    p = p + pl
  }
  p as i64
}

fn h2_encode_ping(
  out: &mut [u8],
  pos: usize,
  ocap: usize,
  ack: bool,
  opaque_hi: u32,
  opaque_lo: u32
) -> i64 {
  if pos + 17usize > ocap { return ERR_CAPACITY as i64 }
  let flags: u8 = if ack { FLAG_ACK } else { 0u8 }
  let p1: i64 = h2_write_frame_hdr(out, pos, ocap, 8usize, FRAME_PING, flags, 0u32)
  if p1 < 0i64 { return p1 }
  let p: usize = p1 as usize
  wr_u32_be(out, p, opaque_hi)
  wr_u32_be(out, p + 4usize, opaque_lo)
  (p + 8usize) as i64
}

fn h2_encode_goaway(
  out: &mut [u8],
  pos: usize,
  ocap: usize,
  last_stream_id: u32,
  error_code: u32,
  dbg: &[u8],
  doff: usize,
  dlen: usize
) -> i64 {
  let plen: usize = 8usize + dlen
  if pos + 9usize + plen > ocap { return ERR_CAPACITY as i64 }
  let p1: i64 = h2_write_frame_hdr(out, pos, ocap, plen, FRAME_GOAWAY, 0u8, 0u32)
  if p1 < 0i64 { return p1 }
  let mut p: usize = p1 as usize
  wr_u32_be(out, p, last_stream_id & 2147483647u32)
  wr_u32_be(out, p + 4usize, error_code)
  p = p + 8usize
  copy_bytes(out, p, dbg, doff, dlen)
  (p + dlen) as i64
}

fn h2_encode_window_update(
  out: &mut [u8],
  pos: usize,
  ocap: usize,
  stream_id: u32,
  inc: u32
) -> i64 {
  let v: u32 = inc & 2147483647u32
  if v == 0u32 { return ERR_FLOW_CONTROL as i64 }
  if pos + 13usize > ocap { return ERR_CAPACITY as i64 }
  let p1: i64 = h2_write_frame_hdr(out, pos, ocap, 4usize, FRAME_WINDOW_UPDATE, 0u8, stream_id)
  if p1 < 0i64 { return p1 }
  let p: usize = p1 as usize
  wr_u32_be(out, p, v)
  (p + 4usize) as i64
}

fn h2_encode_continuation(
  out: &mut [u8],
  pos: usize,
  ocap: usize,
  stream_id: u32,
  end_headers: bool,
  frag: &[u8],
  foff: usize,
  flen: usize
) -> i64 {
  if stream_id == 0u32 { return ERR_STREAM_ID as i64 }
  if pos + 9usize + flen > ocap { return ERR_CAPACITY as i64 }
  let flags: u8 = if end_headers { FLAG_END_HEADERS } else { 0u8 }
  let p1: i64 = h2_write_frame_hdr(out, pos, ocap, flen, FRAME_CONTINUATION, flags, stream_id)
  if p1 < 0i64 { return p1 }
  let p: usize = p1 as usize
  copy_bytes(out, p, frag, foff, flen)
  (p + flen) as i64
}

// ============================================================================
// 5. Strict RFC 9113 Connection State Machine, Frame Parser & CVE Defenses
// ============================================================================

// Stream state hash table (open addressing, power-of-2 capacity mask)
fn stream_find_slot(st_ids: &[u32], st_used: &[u8], mask: usize, sid: u32) -> i32 {
  let mut idx: usize = wrapping_mul(sid as usize, 2654435761usize) & mask
  let cap: usize = mask + 1usize
  for _probe in 0usize..cap {
    if st_used[idx] == 0u8 { return -1i32 }
    if st_ids[idx] == sid { return idx as i32 }
    idx = (idx + 1usize) & mask
  }
  -1i32
}

fn stream_get_or_insert(
  st_ids: &mut [u32],
  st_state: &mut [u8],
  st_win: &mut [u64],
  st_used: &mut [u8],
  mask: usize,
  sid: u32,
  init_win: u64
) -> i32 {
  let mut idx: usize = wrapping_mul(sid as usize, 2654435761usize) & mask
  let cap: usize = mask + 1usize
  for _probe in 0usize..cap {
    if st_used[idx] == 0u8 {
      st_used[idx] = 1u8
      st_ids[idx] = sid
      st_state[idx] = ST_IDLE
      st_win[idx] = init_win
      return idx as i32
    }
    if st_ids[idx] == sid { return idx as i32 }
    idx = (idx + 1usize) & mask
  }
  -1i32
}

fn has_h2_preface_prefix(src: &[u8], slen: usize) -> i32 {
  // RFC 9113 Section 3.4: "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" (24 bytes), pure ASCII check
  if slen >= 4usize && src.len() >= 4usize && src[0usize] == 80u8 && src[1usize] == 82u8 && src[2usize] == 73u8 && src[3usize] == 32u8 {
    if slen < 24usize || src.len() < 24usize { return -1i32 }
    if src[4usize] != 42u8 || src[5usize] != 32u8 || src[6usize] != 72u8 || src[7usize] != 84u8 { return -1i32 }
    if src[8usize] != 84u8 || src[9usize] != 80u8 || src[10usize] != 47u8 || src[11usize] != 50u8 { return -1i32 }
    if src[12usize] != 46u8 || src[13usize] != 48u8 || src[14usize] != 13u8 || src[15usize] != 10u8 { return -1i32 }
    if src[16usize] != 13u8 || src[17usize] != 10u8 || src[18usize] != 83u8 || src[19usize] != 77u8 { return -1i32 }
    if src[20usize] != 13u8 || src[21usize] != 10u8 || src[22usize] != 13u8 || src[23usize] != 10u8 { return -1i32 }
    return 1i32
  }
  0i32
}

// Config array cfg[6]:
//   [0]=max_frame_size, [1]=max_header_list_size, [2]=max_headers,
//   [3]=max_rst_streams, [4]=max_continuations, [5]=max_hblock_bytes
// Out stats out_stats[6]:
//   [0]=digest, [1]=frame_count, [2]=header_count, [3]=cont_count,
//   [4]=rst_count, [5]=dyn_table_size
// If reenc_enabled == true, writes semantic re-encoded frames into reenc_buf
// and sets reenc_len_out[0].
fn h2_parse_stream(
  src: &[u8],
  slen: usize,
  cfg: &[usize],
  verbose: bool,
  color: bool,
  reenc_enabled: bool,
  reenc_huff: bool,
  st_pool: &[u8],
  st_noff: &[usize],
  st_nlen: &[usize],
  st_voff: &[usize],
  st_vlen: &[usize],
  st_nhash: &[u64],
  st_phash: &[u64],
  st_name_ht: &[u8],
  st_pair_ht: &[u8],
  hcodes: &[u32],
  hlens: &[u8],
  dfa: &[u32],
  dfa_accept: &[u8],
  // Decoder dynamic table
  dt_meta: &mut [usize],
  dt_pool: &mut [u8],
  dt_noff: &mut [usize],
  dt_nlen: &mut [usize],
  dt_voff: &mut [usize],
  dt_vlen: &mut [usize],
  dt_nhash: &mut [u64],
  dt_phash: &mut [u64],
  dt_cap_mask: usize,
  // Encoder dynamic table (used only if reenc_enabled)
  edt_meta: &mut [usize],
  edt_pool: &mut [u8],
  edt_noff: &mut [usize],
  edt_nlen: &mut [usize],
  edt_voff: &mut [usize],
  edt_vlen: &mut [usize],
  edt_nhash: &mut [u64],
  edt_phash: &mut [u64],
  edt_cap_mask: usize,
  // Per-connection scratch buffers
  st_ids: &mut [u32],
  st_state: &mut [u8],
  st_win: &mut [u64],
  st_used: &mut [u8],
  st_mask: usize,
  hblock_buf: &mut [u8],
  dec_tmp: &mut [usize],
  hdr_pool: &mut [u8],
  hdr_meta: &mut [usize],
  reenc_buf: &mut [u8],
  reenc_frag: &mut [u8],
  reenc_len_out: &mut [usize],
  out_stats: &mut [u64]
) -> i32
  requires cfg.len() >= 6usize && st_pair_ht.len() >= 256usize && st_name_ht.len() >= 256usize && st_noff.len() >= 64usize && st_nlen.len() >= 64usize && st_voff.len() >= 64usize && st_vlen.len() >= 64usize && st_nhash.len() >= 64usize && st_phash.len() >= 64usize && hcodes.len() >= 257usize && hlens.len() >= 257usize && dfa.len() >= 4096usize && dfa_accept.len() >= 256usize && dt_meta.len() >= 6usize && edt_meta.len() >= 6usize && dec_tmp.len() >= 3usize && hdr_meta.len() >= 320usize && reenc_len_out.len() >= 1usize && out_stats.len() >= 6usize
{
  let mut max_frame_size: usize = cfg[0usize]
  let mut max_header_list_size: usize = cfg[1usize]
  let max_headers: usize = cfg[2usize]
  let max_rst_streams: usize = cfg[3usize]
  let max_continuations: usize = cfg[4usize]
  let max_hblock_bytes: usize = cfg[5usize]

  let mut pos: usize = 0usize
  let pref_rc: i32 = has_h2_preface_prefix(src, slen)
  if pref_rc < 0i32 { return ERR_BAD_PREFACE }
  if pref_rc == 1i32 {
    pos = 24usize
  }

  let st_cap: usize = st_mask + 1usize
  if st_cap > st_used.len() { return ERR_CAPACITY }
  for i in 0usize..st_cap { st_used[i] = 0u8 }

  let mut conn_win: u64 = 65535u64
  let mut init_stream_win: u64 = 65535u64
  let mut expect_cont_sid: u32 = 0u32
  let mut expect_cont_type: u8 = 0u8
  let mut expect_cont_flags: u8 = 0u8
  let mut expect_cont_promised: u32 = 0u32
  let mut expect_cont_has_prio: bool = false
  let mut expect_cont_excl: bool = false
  let mut expect_cont_dep: u32 = 0u32
  let mut expect_cont_wt: u8 = 0u8
  let mut cur_cont_frames: usize = 0usize
  let mut hblock_len: usize = 0usize

  let mut digest: u64 = fnv1a_init()
  let mut frame_cnt: u64 = 0u64
  let mut total_hdrs: u64 = 0u64
  let mut total_conts: u64 = 0u64
  let mut total_rsts: u64 = 0u64
  let mut reenc_pos: usize = 0usize
  let reenc_cap: usize = reenc_buf.len()

  while pos < slen {
    let p3: usize = pos + 3usize
    let p4: usize = pos + 4usize
    if pos + 9usize > slen || p4 >= src.len() || p3 >= src.len() { return ERR_TRUNC_FRAME }
    let plen: usize = rd_u24_be(src, pos) as usize
    let ftype: u8 = src[p3]
    let flags: u8 = src[p4]
    let sid: u32 = rd_u32_be(src, pos + 5usize) & 2147483647u32
    pos = pos + 9usize

    if plen > max_frame_size { return ERR_FRAME_SIZE }
    if pos + plen > slen { return ERR_TRUNC_FRAME }
    let p_off: usize = pos
    pos = pos + plen
    frame_cnt = frame_cnt + 1u64

    // Enforce RFC 9113 Section 4.3 / 6.10 CONTINUATION ordering invariant
    if expect_cont_sid != 0u32 {
      if ftype != FRAME_CONTINUATION || sid != expect_cont_sid {
        return ERR_CONT_INTERLEAVE
      }
    } else {
      if ftype == FRAME_CONTINUATION {
        return ERR_UNEXPECTED_CONT
      }
    }

    if ftype == FRAME_DATA {
      if sid == 0u32 { return ERR_STREAM_ID }
      let slot: i32 = stream_find_slot(st_ids, st_used, st_mask, sid)
      if slot < 0i32 { return ERR_STREAM_STATE }
      let su: usize = slot as usize
      if su >= st_state.len() || st_state[su] != ST_OPEN { return ERR_STREAM_STATE }

      let mut doff: usize = p_off
      let mut dlen: usize = plen
      if (flags & FLAG_PADDED) != 0u8 {
        if plen < 1usize || p_off >= src.len() { return ERR_PADDING }
        let pad_len: usize = src[p_off] as usize
        if 1usize + pad_len > plen { return ERR_PADDING }
        doff = p_off + 1usize
        dlen = plen - 1usize - pad_len
      }
      if (flags & FLAG_END_STREAM) != 0u8 {
        st_state[su] = ST_HALF_CLOSED_REMOTE
      }
      let eff_flags: u8 = flags & FLAG_END_STREAM
      digest = fnv1a_byte(digest, FRAME_DATA)
      digest = fnv1a_byte(digest, eff_flags)
      digest = fnv1a_u32(digest, sid)
      digest = fnv1a_u32(digest, dlen as u32)
      digest = fnv1a_slice(digest, src, doff, dlen)

      if reenc_enabled {
        let rp: i64 = h2_encode_data(reenc_buf, reenc_pos, reenc_cap, sid, (eff_flags & FLAG_END_STREAM) != 0u8, 0u8, src, doff, dlen)
        if rp < 0i64 { return rp as i32 }
        reenc_pos = rp as usize
      }
    } else if ftype == FRAME_HEADERS {
      if sid == 0u32 { return ERR_STREAM_ID }
      let slot: i32 = stream_get_or_insert(st_ids, st_state, st_win, st_used, st_mask, sid, init_stream_win)
      if slot < 0i32 { return ERR_CAPACITY }
      let su: usize = slot as usize
      if su >= st_state.len() { return ERR_STREAM_STATE }
      if st_state[su] == ST_CLOSED || st_state[su] == ST_HALF_CLOSED_REMOTE {
        return ERR_STREAM_STATE
      }

      let mut off: usize = 0usize
      let mut pad_len: usize = 0usize
      if (flags & FLAG_PADDED) != 0u8 {
        if plen < 1usize || p_off >= src.len() { return ERR_PADDING }
        pad_len = src[p_off] as usize
        off = 1usize
      }
      let mut has_prio: bool = false
      let mut excl: bool = false
      let mut dep: u32 = 0u32
      let mut wt: u8 = 0u8
      if (flags & FLAG_PRIORITY) != 0u8 {
        let wp: usize = (p_off + off) + 4usize
        if off + 5usize > plen || wp >= src.len() { return ERR_FRAME_SIZE }
        has_prio = true
        let raw_dep: u32 = rd_u32_be(src, p_off + off)
        excl = (raw_dep & 2147483648u32) != 0u32
        dep = raw_dep & 2147483647u32
        wt = src[wp]
        if dep == sid { return ERR_SELF_DEPENDENCY }
        off = off + 5usize
      }
      if off + pad_len > plen { return ERR_PADDING }
      let flen: usize = plen - off - pad_len
      if flen > max_hblock_bytes || flen > hblock_buf.len() { return ERR_CONT_FLOOD }

      if st_state[su] == ST_IDLE { st_state[su] = ST_OPEN }
      if (flags & FLAG_END_STREAM) != 0u8 { st_state[su] = ST_HALF_CLOSED_REMOTE }

      if (flags & FLAG_END_HEADERS) != 0u8 {
        let hc: i32 = hpack_decode_block(
          src, p_off + off, flen, max_header_list_size, max_headers,
          st_pool, st_noff, st_nlen, st_voff, st_vlen,
          dt_meta, dt_pool, dt_noff, dt_nlen, dt_voff, dt_vlen, dt_nhash, dt_phash, dt_cap_mask,
          dfa, dfa_accept, dec_tmp, hdr_pool, hdr_meta
        )
        if hc < 0i32 { return hc }
        let hcu: usize = hc as usize
        total_hdrs = total_hdrs + (hcu as u64)

        let eff_flags: u8 = flags & (FLAG_END_STREAM | FLAG_END_HEADERS | FLAG_PRIORITY)
        digest = fnv1a_byte(digest, FRAME_HEADERS)
        digest = fnv1a_byte(digest, eff_flags)
        digest = fnv1a_u32(digest, sid)
        if has_prio {
          digest = fnv1a_byte(digest, if excl { 1u8 } else { 0u8 })
          digest = fnv1a_u32(digest, dep)
          digest = fnv1a_byte(digest, wt)
        }
        digest = fnv1a_headers(digest, hdr_pool, hdr_meta, hcu)

        if reenc_enabled {
          let mut fpos: usize = 0usize
          let fcap: usize = reenc_frag.len()
          for hi in 0usize..hcu {
            let hb: usize = hi * 5usize
            let h1: usize = hb + 1usize; let h2: usize = hb + 2usize; let h3: usize = hb + 3usize; let h4: usize = hb + 4usize
            if h4 >= hdr_meta.len() || h3 >= hdr_meta.len() || h2 >= hdr_meta.len() || h1 >= hdr_meta.len() || hb >= hdr_meta.len() { return ERR_CAPACITY }
            let im: u8 = if hdr_meta[h4] != 0usize { HPACK_IDX_NEVER } else { HPACK_IDX_INC }
            let np: i64 = hpack_encode_header_same(
              hdr_pool, hdr_meta[hb], hdr_meta[h1],
              hdr_meta[h2], hdr_meta[h3],
              im, reenc_huff,
              st_pool, st_noff, st_nlen, st_voff, st_vlen, st_nhash, st_phash, st_name_ht, st_pair_ht,
              edt_meta, edt_pool, edt_noff, edt_nlen, edt_voff, edt_vlen, edt_nhash, edt_phash, edt_cap_mask,
              hcodes, hlens, reenc_frag, fpos, fcap
            )
            if np < 0i64 { return np as i32 }
            fpos = np as usize
          }
          let rp: i64 = h2_encode_headers(
            reenc_buf, reenc_pos, reenc_cap, sid,
            (flags & FLAG_END_STREAM) != 0u8, true, 0u8,
            has_prio, excl, dep, wt, reenc_frag, 0usize, fpos
          )
          if rp < 0i64 { return rp as i32 }
          reenc_pos = rp as usize
        }
      } else {
        copy_bytes(hblock_buf, 0usize, src, p_off + off, flen)
        hblock_len = flen
        expect_cont_sid = sid
        expect_cont_type = FRAME_HEADERS
        expect_cont_flags = flags & (FLAG_END_STREAM | FLAG_PRIORITY)
        expect_cont_has_prio = has_prio
        expect_cont_excl = excl
        expect_cont_dep = dep
        expect_cont_wt = wt
        cur_cont_frames = 0usize
      }
    } else if ftype == FRAME_PRIORITY {
      if sid == 0u32 { return ERR_STREAM_ID }
      if plen != 5usize { return ERR_FRAME_SIZE }
      let raw_dep: u32 = rd_u32_be(src, p_off)
      let excl: bool = (raw_dep & 2147483648u32) != 0u32
      let dep: u32 = raw_dep & 2147483647u32
      let wp: usize = p_off + 4usize
      if wp >= src.len() { return ERR_FRAME_SIZE }
      let wt: u8 = src[wp]
      if dep == sid { return ERR_SELF_DEPENDENCY }
      digest = fnv1a_byte(digest, FRAME_PRIORITY)
      digest = fnv1a_byte(digest, 0u8)
      digest = fnv1a_u32(digest, sid)
      digest = fnv1a_byte(digest, if excl { 1u8 } else { 0u8 })
      digest = fnv1a_u32(digest, dep)
      digest = fnv1a_byte(digest, wt)
      if reenc_enabled {
        let rp: i64 = h2_encode_priority(reenc_buf, reenc_pos, reenc_cap, sid, excl, dep, wt)
        if rp < 0i64 { return rp as i32 }
        reenc_pos = rp as usize
      }
    } else if ftype == FRAME_RST_STREAM {
      if sid == 0u32 { return ERR_STREAM_ID }
      if plen != 4usize { return ERR_FRAME_SIZE }
      let slot: i32 = stream_find_slot(st_ids, st_used, st_mask, sid)
      if slot < 0i32 { return ERR_STREAM_STATE }
      let su: usize = slot as usize
      if su >= st_state.len() || st_state[su] == ST_IDLE { return ERR_STREAM_STATE }
      st_state[su] = ST_CLOSED

      // CVE-2023-44487 Rapid Reset defense
      total_rsts = total_rsts + 1u64
      if (total_rsts as usize) > max_rst_streams { return ERR_RAPID_RESET }

      let ecode: u32 = rd_u32_be(src, p_off)
      digest = fnv1a_byte(digest, FRAME_RST_STREAM)
      digest = fnv1a_byte(digest, 0u8)
      digest = fnv1a_u32(digest, sid)
      digest = fnv1a_u32(digest, ecode)
      if reenc_enabled {
        let rp: i64 = h2_encode_rst_stream(reenc_buf, reenc_pos, reenc_cap, sid, ecode)
        if rp < 0i64 { return rp as i32 }
        reenc_pos = rp as usize
      }
    } else if ftype == FRAME_SETTINGS {
      if sid != 0u32 { return ERR_STREAM_ID }
      let ack: bool = (flags & FLAG_ACK) != 0u8
      if ack {
        if plen != 0usize { return ERR_FRAME_SIZE }
      } else {
        if (plen % 6usize) != 0usize { return ERR_FRAME_SIZE }
      }
      let npairs: usize = plen / 6usize
      digest = fnv1a_byte(digest, FRAME_SETTINGS)
      digest = fnv1a_byte(digest, if ack { FLAG_ACK } else { 0u8 })
      digest = fnv1a_u32(digest, 0u32)
      digest = fnv1a_u32(digest, npairs as u32)

      for i in 0usize..npairs {
        let id: u16 = rd_u16_be(src, p_off + i * 6usize)
        let val: u32 = rd_u32_be(src, p_off + i * 6usize + 2usize)
        if id == SET_HEADER_TABLE_SIZE {
          let vu: usize = val as usize
          if vu > HARD_MAX_TABLE_SIZE { return ERR_DYN_SIZE_LIMIT }
          dt_meta[4usize] = vu
          if dt_meta[3usize] > vu {
            dt_meta[3usize] = vu
            dyn_evict_to(dt_meta, vu, dt_nlen, dt_vlen, dt_cap_mask)
          }
          if reenc_enabled {
            edt_meta[4usize] = vu
            if edt_meta[3usize] > vu {
              edt_meta[3usize] = vu
              dyn_evict_to(edt_meta, vu, edt_nlen, edt_vlen, edt_cap_mask)
            }
          }
        } else if id == SET_ENABLE_PUSH {
          if val > 1u32 { return ERR_SETTINGS_VALUE }
        } else if id == SET_INITIAL_WINDOW_SIZE {
          if (val as u64) > MAX_WINDOW_SIZE { return ERR_FLOW_CONTROL }
          init_stream_win = val as u64
        } else if id == SET_MAX_FRAME_SIZE {
          let vu: usize = val as usize
          if vu < DEFAULT_MAX_FRAME_SIZE || vu > MAX_RFC_FRAME_SIZE { return ERR_SETTINGS_VALUE }
          max_frame_size = vu
        } else if id == SET_MAX_HEADER_LIST_SIZE {
          let vu: usize = val as usize
          if vu < max_header_list_size { max_header_list_size = vu }
        }
        digest = fnv1a_u16(digest, id)
        digest = fnv1a_u32(digest, val)
      }
      if reenc_enabled {
        if pos + 9usize + plen > reenc_cap && reenc_pos + 9usize + plen > reenc_cap { return ERR_CAPACITY }
        let rp: i64 = h2_write_frame_hdr(reenc_buf, reenc_pos, reenc_cap, plen, FRAME_SETTINGS, if ack { FLAG_ACK } else { 0u8 }, 0u32)
        if rp < 0i64 { return rp as i32 }
        let rpu: usize = rp as usize
        if rpu + plen > reenc_cap { return ERR_CAPACITY }
        copy_bytes(reenc_buf, rpu, src, p_off, plen)
        reenc_pos = rpu + plen
      }
    } else if ftype == FRAME_PUSH_PROMISE {
      if sid == 0u32 { return ERR_STREAM_ID }
      let aslot: i32 = stream_find_slot(st_ids, st_used, st_mask, sid)
      if aslot < 0i32 { return ERR_STREAM_STATE }
      if st_state[aslot as usize] != ST_OPEN { return ERR_STREAM_STATE }
      let mut off: usize = 0usize
      let mut pad_len: usize = 0usize
      if (flags & FLAG_PADDED) != 0u8 {
        if plen < 1usize { return ERR_PADDING }
        pad_len = src[p_off] as usize
        off = 1usize
      }
      if off + 4usize + pad_len > plen { return ERR_PADDING }
      let promised: u32 = rd_u32_be(src, p_off + off) & 2147483647u32
      if promised == 0u32 || (promised & 1u32) == 1u32 { return ERR_STREAM_ID }
      off = off + 4usize
      let flen: usize = plen - off - pad_len
      if flen > max_hblock_bytes || flen > hblock_buf.len() { return ERR_CONT_FLOOD }

      // Reserve promised stream as open/reserved so subsequent frames can reference it
      let ps: i32 = stream_get_or_insert(st_ids, st_state, st_win, st_used, st_mask, promised, init_stream_win)
      if ps < 0i32 { return ERR_CAPACITY }

      if (flags & FLAG_END_HEADERS) != 0u8 {
        let hc: i32 = hpack_decode_block(
          src, p_off + off, flen, max_header_list_size, max_headers,
          st_pool, st_noff, st_nlen, st_voff, st_vlen,
          dt_meta, dt_pool, dt_noff, dt_nlen, dt_voff, dt_vlen, dt_nhash, dt_phash, dt_cap_mask,
          dfa, dfa_accept, dec_tmp, hdr_pool, hdr_meta
        )
        if hc < 0i32 { return hc }
        let hcu: usize = hc as usize
        total_hdrs = total_hdrs + (hcu as u64)

        digest = fnv1a_byte(digest, FRAME_PUSH_PROMISE)
        digest = fnv1a_byte(digest, FLAG_END_HEADERS)
        digest = fnv1a_u32(digest, sid)
        digest = fnv1a_u32(digest, promised)
        digest = fnv1a_headers(digest, hdr_pool, hdr_meta, hcu)

        if reenc_enabled {
          let mut fpos: usize = 0usize
          let fcap: usize = reenc_frag.len()
          for hi in 0usize..hcu {
            let hb: usize = hi * 5usize
            let h1: usize = hb + 1usize; let h2: usize = hb + 2usize; let h3: usize = hb + 3usize; let h4: usize = hb + 4usize
            if h4 >= hdr_meta.len() || h3 >= hdr_meta.len() || h2 >= hdr_meta.len() || h1 >= hdr_meta.len() || hb >= hdr_meta.len() { return ERR_CAPACITY }
            let im: u8 = if hdr_meta[h4] != 0usize { HPACK_IDX_NEVER } else { HPACK_IDX_INC }
            let np: i64 = hpack_encode_header_same(
              hdr_pool, hdr_meta[hb], hdr_meta[h1],
              hdr_meta[h2], hdr_meta[h3],
              im, reenc_huff,
              st_pool, st_noff, st_nlen, st_voff, st_vlen, st_nhash, st_phash, st_name_ht, st_pair_ht,
              edt_meta, edt_pool, edt_noff, edt_nlen, edt_voff, edt_vlen, edt_nhash, edt_phash, edt_cap_mask,
              hcodes, hlens, reenc_frag, fpos, fcap
            )
            if np < 0i64 { return np as i32 }
            fpos = np as usize
          }
          let rp: i64 = h2_encode_push_promise(reenc_buf, reenc_pos, reenc_cap, sid, promised, true, 0u8, reenc_frag, 0usize, fpos)
          if rp < 0i64 { return rp as i32 }
          reenc_pos = rp as usize
        }
      } else {
        copy_bytes(hblock_buf, 0usize, src, p_off + off, flen)
        hblock_len = flen
        expect_cont_sid = sid
        expect_cont_type = FRAME_PUSH_PROMISE
        expect_cont_flags = 0u8
        expect_cont_promised = promised
        cur_cont_frames = 0usize
      }
    } else if ftype == FRAME_PING {
      if sid != 0u32 { return ERR_STREAM_ID }
      if plen != 8usize { return ERR_FRAME_SIZE }
      let ack: bool = (flags & FLAG_ACK) != 0u8
      digest = fnv1a_byte(digest, FRAME_PING)
      digest = fnv1a_byte(digest, if ack { FLAG_ACK } else { 0u8 })
      digest = fnv1a_u32(digest, 0u32)
      digest = fnv1a_slice(digest, src, p_off, 8usize)
      if reenc_enabled {
        let rp: i64 = h2_encode_ping(reenc_buf, reenc_pos, reenc_cap, ack, rd_u32_be(src, p_off), rd_u32_be(src, p_off + 4usize))
        if rp < 0i64 { return rp as i32 }
        reenc_pos = rp as usize
      }
    } else if ftype == FRAME_GOAWAY {
      if sid != 0u32 { return ERR_STREAM_ID }
      if plen < 8usize { return ERR_FRAME_SIZE }
      let last_sid: u32 = rd_u32_be(src, p_off) & 2147483647u32
      let ecode: u32 = rd_u32_be(src, p_off + 4usize)
      let dlen: usize = plen - 8usize
      digest = fnv1a_byte(digest, FRAME_GOAWAY)
      digest = fnv1a_byte(digest, 0u8)
      digest = fnv1a_u32(digest, 0u32)
      digest = fnv1a_u32(digest, last_sid)
      digest = fnv1a_u32(digest, ecode)
      digest = fnv1a_u32(digest, dlen as u32)
      digest = fnv1a_slice(digest, src, p_off + 8usize, dlen)
      if reenc_enabled {
        let rp: i64 = h2_encode_goaway(reenc_buf, reenc_pos, reenc_cap, last_sid, ecode, src, p_off + 8usize, dlen)
        if rp < 0i64 { return rp as i32 }
        reenc_pos = rp as usize
      }
    } else if ftype == FRAME_WINDOW_UPDATE {
      if plen != 4usize { return ERR_FRAME_SIZE }
      let inc: u32 = rd_u32_be(src, p_off) & 2147483647u32
      if inc == 0u32 { return ERR_FLOW_CONTROL }
      if sid == 0u32 {
        conn_win = conn_win + (inc as u64)
        if conn_win > MAX_WINDOW_SIZE { return ERR_FLOW_CONTROL }
      } else {
        let slot: i32 = stream_find_slot(st_ids, st_used, st_mask, sid)
        if slot < 0i32 { return ERR_STREAM_STATE }
        let su: usize = slot as usize
        if st_state[su] == ST_IDLE { return ERR_STREAM_STATE }
        st_win[su] = st_win[su] + (inc as u64)
        if st_win[su] > MAX_WINDOW_SIZE { return ERR_FLOW_CONTROL }
      }
      digest = fnv1a_byte(digest, FRAME_WINDOW_UPDATE)
      digest = fnv1a_byte(digest, 0u8)
      digest = fnv1a_u32(digest, sid)
      digest = fnv1a_u32(digest, inc)
      if reenc_enabled {
        let rp: i64 = h2_encode_window_update(reenc_buf, reenc_pos, reenc_cap, sid, inc)
        if rp < 0i64 { return rp as i32 }
        reenc_pos = rp as usize
      }
    } else if ftype == FRAME_CONTINUATION {
      cur_cont_frames = cur_cont_frames + 1usize
      total_conts = total_conts + 1u64
      if cur_cont_frames > max_continuations { return ERR_CONT_FLOOD }
      if hblock_len + plen > max_hblock_bytes || hblock_len + plen > hblock_buf.len() {
        return ERR_CONT_FLOOD
      }
      copy_bytes(hblock_buf, hblock_len, src, p_off, plen)
      hblock_len = hblock_len + plen

      if (flags & FLAG_END_HEADERS) != 0u8 {
        let hc: i32 = hpack_decode_block(
          hblock_buf, 0usize, hblock_len, max_header_list_size, max_headers,
          st_pool, st_noff, st_nlen, st_voff, st_vlen,
          dt_meta, dt_pool, dt_noff, dt_nlen, dt_voff, dt_vlen, dt_nhash, dt_phash, dt_cap_mask,
          dfa, dfa_accept, dec_tmp, hdr_pool, hdr_meta
        )
        if hc < 0i32 { return hc }
        let hcu: usize = hc as usize
        total_hdrs = total_hdrs + (hcu as u64)

        if expect_cont_type == FRAME_HEADERS {
          let eff_flags: u8 = expect_cont_flags | FLAG_END_HEADERS
          digest = fnv1a_byte(digest, FRAME_HEADERS)
          digest = fnv1a_byte(digest, eff_flags)
          digest = fnv1a_u32(digest, expect_cont_sid)
          if expect_cont_has_prio {
            digest = fnv1a_byte(digest, if expect_cont_excl { 1u8 } else { 0u8 })
            digest = fnv1a_u32(digest, expect_cont_dep)
            digest = fnv1a_byte(digest, expect_cont_wt)
          }
        } else {
          digest = fnv1a_byte(digest, FRAME_PUSH_PROMISE)
          digest = fnv1a_byte(digest, FLAG_END_HEADERS)
          digest = fnv1a_u32(digest, expect_cont_sid)
          digest = fnv1a_u32(digest, expect_cont_promised)
        }
        digest = fnv1a_headers(digest, hdr_pool, hdr_meta, hcu)

        if reenc_enabled {
          let mut fpos: usize = 0usize
          let fcap: usize = reenc_frag.len()
          for hi in 0usize..hcu {
            let hb: usize = hi * 5usize
            let h1: usize = hb + 1usize; let h2: usize = hb + 2usize; let h3: usize = hb + 3usize; let h4: usize = hb + 4usize
            if h4 >= hdr_meta.len() || h3 >= hdr_meta.len() || h2 >= hdr_meta.len() || h1 >= hdr_meta.len() || hb >= hdr_meta.len() { return ERR_CAPACITY }
            let im: u8 = if hdr_meta[h4] != 0usize { HPACK_IDX_NEVER } else { HPACK_IDX_INC }
            let np: i64 = hpack_encode_header_same(
              hdr_pool, hdr_meta[hb], hdr_meta[h1],
              hdr_meta[h2], hdr_meta[h3],
              im, reenc_huff,
              st_pool, st_noff, st_nlen, st_voff, st_vlen, st_nhash, st_phash, st_name_ht, st_pair_ht,
              edt_meta, edt_pool, edt_noff, edt_nlen, edt_voff, edt_vlen, edt_nhash, edt_phash, edt_cap_mask,
              hcodes, hlens, reenc_frag, fpos, fcap
            )
            if np < 0i64 { return np as i32 }
            fpos = np as usize
          }
          let rp: i64 = if expect_cont_type == FRAME_HEADERS {
            h2_encode_headers(
              reenc_buf, reenc_pos, reenc_cap, expect_cont_sid,
              (expect_cont_flags & FLAG_END_STREAM) != 0u8, true, 0u8,
              expect_cont_has_prio, expect_cont_excl, expect_cont_dep, expect_cont_wt,
              reenc_frag, 0usize, fpos
            )
          } else {
            h2_encode_push_promise(
              reenc_buf, reenc_pos, reenc_cap, expect_cont_sid, expect_cont_promised,
              true, 0u8, reenc_frag, 0usize, fpos
            )
          }
          if rp < 0i64 { return rp as i32 }
          reenc_pos = rp as usize
        }
        expect_cont_sid = 0u32
        hblock_len = 0usize
      }
    } else {
      // RFC 9113 Section 4.1: unknown frame types ignored outside CONTINUATION blocks
    }
  }

  if expect_cont_sid != 0u32 { return ERR_INCOMPLETE_HBLOCK }

  reenc_len_out[0usize] = reenc_pos
  out_stats[0usize] = digest
  out_stats[1usize] = frame_cnt
  out_stats[2usize] = total_hdrs
  out_stats[3usize] = total_conts
  out_stats[4usize] = total_rsts
  out_stats[5usize] = dt_meta[2usize] as u64
  H2_OK
}

fn h2_print_stream_frames(src: &[u8], slen: usize, color: bool) -> () {
  let mut pos: usize = 0usize
  if has_h2_preface_prefix(src, slen) == 1i32 {
    pos = 24usize
    stdout_esc(color, "[38;2;56;189;248m")
    stdout_str("  PREFACE "); stdout_esc(color, "[0m")
    stdout_str("PRI * HTTP/2.0 (24 bytes)\n")
  }
  while pos + 9usize <= slen {
    let plen: usize = rd_u24_be(src, pos) as usize
    let ftype: u8 = src[pos + 3usize]
    let flags: u8 = src[pos + 4usize]
    let sid: u32 = rd_u32_be(src, pos + 5usize) & 2147483647u32
    pos = pos + 9usize
    if pos + plen > slen { break }
    stdout_esc(color, "[38;2;168;85;247m")
    stdout_str("  "); stdout_str(frame_type_name(ftype))
    stdout_esc(color, "[0m")
    stdout_str(" stream="); stdout_u64(sid as u64)
    stdout_str(" flags="); stdout_u64(flags as u64)
    stdout_str(" len="); stdout_u64(plen as u64)
    stdout_str("\n")
    pos = pos + plen
  }
}

// ============================================================================
// 6. Realistic Stateful HTTP/2 + HPACK Benchmark (Matched 1c & 15c par for)
// ============================================================================

fn write_hex8(dst: &mut [u8], off: usize, v: u32) -> usize {
  for i in 0usize..8usize {
    let sh: u32 = ((7usize - i) * 4usize) as u32
    let nib: u32 = (v >> sh) & 15u32
    dst[off + i] = if nib < 10u32 { (48u32 + nib) as u8 } else { (87u32 + nib) as u8 }
  }
  8usize
}

fn write_dec4(dst: &mut [u8], off: usize, v: usize) -> usize {
  dst[off] = (48usize + ((v / 1000usize) % 10usize)) as u8
  dst[off + 1usize] = (48usize + ((v / 100usize) % 10usize)) as u8
  dst[off + 2usize] = (48usize + ((v / 10usize) % 10usize)) as u8
  dst[off + 3usize] = (48usize + (v % 10usize)) as u8
  4usize
}

fn bench_route_str(r: usize) -> str {
  if r == 0usize { return "/api/v2/orders/" }
  if r == 1usize { return "/v1/users/profile/" }
  if r == 2usize { return "/assets/app.bundle.js?v=" }
  if r == 3usize { return "/graphql/query/" }
  if r == 4usize { return "/edge/healthz/" }
  if r == 5usize { return "/cdn/images/hero.webp?w=" }
  if r == 6usize { return "/auth/token/refresh/" }
  "/metrics/ingest/"
}

fn bench_host_str(h: usize) -> str {
  if h == 0usize { return "api.phase-edge.dev" }
  if h == 1usize { return "cdn.phase-edge.dev" }
  if h == 2usize { return "auth.phase-edge.dev" }
  "edge.example.com"
}

fn enc_hdr_lit(
  name: str,
  val_buf: &[u8],
  voff: usize,
  vlen: usize,
  idx_mode: u8,
  use_huff: bool,
  tmp_name: &mut [u8],
  st_pool: &[u8],
  st_noff: &[usize],
  st_nlen: &[usize],
  st_voff: &[usize],
  st_vlen: &[usize],
  st_nhash: &[u64],
  st_phash: &[u64],
  st_name_ht: &[u8],
  st_pair_ht: &[u8],
  dt_meta: &mut [usize],
  dt_pool: &mut [u8],
  dt_noff: &mut [usize],
  dt_nlen: &mut [usize],
  dt_voff: &mut [usize],
  dt_vlen: &mut [usize],
  dt_nhash: &mut [u64],
  dt_phash: &mut [u64],
  cap_mask: usize,
  hcodes: &[u32],
  hlens: &[u8],
  out: &mut [u8],
  pos: usize,
  ocap: usize
) -> i64
  requires st_pair_ht.len() >= 256usize
  requires st_name_ht.len() >= 256usize
  requires st_noff.len() >= 64usize
  requires st_nlen.len() >= 64usize
  requires st_voff.len() >= 64usize
  requires st_vlen.len() >= 64usize
  requires st_nhash.len() >= 64usize
  requires st_phash.len() >= 64usize
  requires dt_meta.len() >= 6usize
  requires hcodes.len() >= 257usize
  requires hlens.len() >= 257usize
{
  let nl: usize = copy_str(tmp_name, 0usize, name)
  hpack_encode_header(
    tmp_name, 0usize, nl, val_buf, voff, vlen, idx_mode, use_huff,
    st_pool, st_noff, st_nlen, st_voff, st_vlen, st_nhash, st_phash, st_name_ht, st_pair_ht,
    dt_meta, dt_pool, dt_noff, dt_nlen, dt_voff, dt_vlen, dt_nhash, dt_phash, cap_mask,
    hcodes, hlens, out, pos, ocap
  )
}

fn enc_hdr_ss(
  name: str,
  val: str,
  idx_mode: u8,
  use_huff: bool,
  tmp_name: &mut [u8],
  tmp_val: &mut [u8],
  st_pool: &[u8],
  st_noff: &[usize],
  st_nlen: &[usize],
  st_voff: &[usize],
  st_vlen: &[usize],
  st_nhash: &[u64],
  st_phash: &[u64],
  st_name_ht: &[u8],
  st_pair_ht: &[u8],
  dt_meta: &mut [usize],
  dt_pool: &mut [u8],
  dt_noff: &mut [usize],
  dt_nlen: &mut [usize],
  dt_voff: &mut [usize],
  dt_vlen: &mut [usize],
  dt_nhash: &mut [u64],
  dt_phash: &mut [u64],
  cap_mask: usize,
  hcodes: &[u32],
  hlens: &[u8],
  out: &mut [u8],
  pos: usize,
  ocap: usize
) -> i64
  requires st_pair_ht.len() >= 256usize
  requires st_name_ht.len() >= 256usize
  requires st_noff.len() >= 64usize
  requires st_nlen.len() >= 64usize
  requires st_voff.len() >= 64usize
  requires st_vlen.len() >= 64usize
  requires st_nhash.len() >= 64usize
  requires st_phash.len() >= 64usize
  requires dt_meta.len() >= 6usize
  requires hcodes.len() >= 257usize
  requires hlens.len() >= 257usize
{
  let nl: usize = copy_str(tmp_name, 0usize, name)
  let vl: usize = copy_str(tmp_val, 0usize, val)
  hpack_encode_header(
    tmp_name, 0usize, nl, tmp_val, 0usize, vl, idx_mode, use_huff,
    st_pool, st_noff, st_nlen, st_voff, st_vlen, st_nhash, st_phash, st_name_ht, st_pair_ht,
    dt_meta, dt_pool, dt_noff, dt_nlen, dt_voff, dt_vlen, dt_nhash, dt_phash, cap_mask,
    hcodes, hlens, out, pos, ocap
  )
}

fn init_bench_strings(bpool: &mut [u8], boff: &mut [usize], blen: &mut [usize]) -> usize {
  let tab: str = "/api/v2/orders/|/v1/users/profile/|/assets/app.bundle.js?v=|/graphql/query/|/edge/healthz/|/cdn/images/hero.webp?w=|/auth/token/refresh/|/metrics/ingest/|api.phase-edge.dev|cdn.phase-edge.dev|auth.phase-edge.dev|edge.example.com|:method|GET|POST|:scheme|https|:authority|:path|accept-encoding|gzip, deflate, br|user-agent|phase-h2/1.0|x-request-id|{\"ok\":true,\"sid\":|bearer-|authorization|cache-control|no-cache|:status|200|content-type|application/json; charset=utf-8|private, max-age=60|etag|set-cookie|sid=|; HttpOnly; Secure|x-served-by"
  let tlen: usize = tab.len()
  let mut p: usize = 0usize
  let mut i: usize = 0usize
  let mut idx: usize = 0usize
  while i < tlen && idx < 39usize {
    let s: usize = p
    while i < tlen && str_byte(tab, i) != 124u8 {
      bpool[p] = str_byte(tab, i)
      p = p + 1usize
      i = i + 1usize
    }
    boff[idx] = s
    blen[idx] = p - s
    if i < tlen { i = i + 1usize }
    idx = idx + 1usize
  }
  p
}

fn bench_worker_range(
  s_start: usize,
  s_end: usize,
  total_frames: usize,
  bpool: &[u8],
  boff: &[usize],
  blen: &[usize],
  st_pool: &[u8],
  st_noff: &[usize],
  st_nlen: &[usize],
  st_voff: &[usize],
  st_vlen: &[usize],
  st_nhash: &[u64],
  st_phash: &[u64],
  st_name_ht: &[u8],
  st_pair_ht: &[u8],
  hcodes: &[u32],
  hlens: &[u8],
  dfa: &[u32],
  dfa_accept: &[u8],
  res_out: &mut [u64]
) -> i32
  requires st_pair_ht.len() >= 256usize
  requires st_name_ht.len() >= 256usize
  requires st_noff.len() >= 64usize
  requires st_nlen.len() >= 64usize
  requires st_voff.len() >= 64usize
  requires st_vlen.len() >= 64usize
  requires st_nhash.len() >= 64usize
  requires st_phash.len() >= 64usize
  requires hcodes.len() >= 257usize
  requires hlens.len() >= 257usize
  requires dfa.len() >= 4096usize
  requires dfa_accept.len() >= 256usize
{
  if boff.len() < 39usize || blen.len() < 39usize || res_out.len() < 5usize { return 1i32 }
  region wr {
    let dt_cap: usize = 128usize
    let dt_mask: usize = 127usize
    let dt_pcap: usize = 4096usize
    let st_cap: usize = 32usize
    let st_mask: usize = 31usize

    let mut edt_meta = alloc<usize>(6usize) in wr
    let mut edt_pool = alloc<u8>(dt_pcap) in wr
    let mut edt_noff = alloc<usize>(dt_cap) in wr
    let mut edt_nlen = alloc<usize>(dt_cap) in wr
    let mut edt_voff = alloc<usize>(dt_cap) in wr
    let mut edt_vlen = alloc<usize>(dt_cap) in wr
    let mut edt_nhash = alloc<u64>(dt_cap) in wr
    let mut edt_phash = alloc<u64>(dt_cap) in wr

    let mut ddt_meta = alloc<usize>(6usize) in wr
    let mut ddt_pool = alloc<u8>(dt_pcap) in wr
    let mut ddt_noff = alloc<usize>(dt_cap) in wr
    let mut ddt_nlen = alloc<usize>(dt_cap) in wr
    let mut ddt_voff = alloc<usize>(dt_cap) in wr
    let mut ddt_vlen = alloc<usize>(dt_cap) in wr
    let mut ddt_nhash = alloc<u64>(1usize) in wr
    let mut ddt_phash = alloc<u64>(1usize) in wr

    let mut st_ids = alloc<u32>(st_cap) in wr
    let mut st_state = alloc<u8>(st_cap) in wr
    let mut st_win = alloc<u64>(st_cap) in wr
    let mut st_used = alloc<u8>(st_cap) in wr

    let mut wire = alloc<u8>(4096usize) in wr
    let mut frag = alloc<u8>(1024usize) in wr
    let mut hblock = alloc<u8>(2048usize) in wr
    let mut dec_tmp = alloc<usize>(3usize) in wr
    let mut hdr_pool = alloc<u8>(4096usize) in wr
    let mut hdr_meta = alloc<usize>(64usize * 5usize) in wr
    let mut dummy_reenc = alloc<u8>(8usize) in wr
    let mut dummy_rfrag = alloc<u8>(8usize) in wr
    let mut dummy_rlen = alloc<usize>(1usize) in wr
    let mut stats = alloc<u64>(6usize) in wr
    let mut cfg = alloc<usize>(6usize) in wr
    cfg[0usize] = DEFAULT_MAX_FRAME_SIZE
    cfg[1usize] = DEFAULT_MAX_HEADER_LIST
    cfg[2usize] = DEFAULT_MAX_HEADERS
    cfg[3usize] = DEFAULT_MAX_RST
    cfg[4usize] = DEFAULT_MAX_CONT
    cfg[5usize] = DEFAULT_MAX_HBLOCK

    let mut set_ids = alloc<u16>(4usize) in wr
    let mut set_vals = alloc<u32>(4usize) in wr
    set_ids[0usize] = SET_HEADER_TABLE_SIZE; set_vals[0usize] = 4096u32
    set_ids[1usize] = SET_MAX_CONCURRENT_STREAMS; set_vals[1usize] = 128u32
    set_ids[2usize] = SET_INITIAL_WINDOW_SIZE; set_vals[2usize] = 65535u32
    set_ids[3usize] = SET_MAX_FRAME_SIZE; set_vals[3usize] = 16384u32

    let mut path_buf = alloc<u8>(64usize) in wr
    let mut req_buf = alloc<u8>(16usize) in wr
    let mut auth_buf = alloc<u8>(32usize) in wr
    let mut etag_buf = alloc<u8>(32usize) in wr
    let mut cookie_buf = alloc<u8>(64usize) in wr
    let mut body_buf = alloc<u8>(32usize) in wr

    let body_pre: usize = blen[24usize]
    copy_bytes(body_buf, 0usize, bpool, boff[24usize], body_pre)
    let b_end: usize = body_pre + 4usize
    if b_end < body_buf.len() { body_buf[b_end] = 125u8 } else { return 1i32 }

    let auth_pre: usize = blen[25usize]
    copy_bytes(auth_buf, 0usize, bpool, boff[25usize], auth_pre)

    etag_buf[0usize] = 34u8
    etag_buf[9usize] = 34u8

    let ck_pre: usize = blen[36usize]
    let ck_suf: usize = blen[37usize]
    copy_bytes(cookie_buf, 0usize, bpool, boff[36usize], ck_pre)
    copy_bytes(cookie_buf, ck_pre + 8usize, bpool, boff[37usize], ck_suf)

    let mut acc_sum: u64 = 0u64
    let mut acc_xor: u64 = 0u64
    let mut acc_hdrs: u64 = 0u64
    let mut acc_bytes: u64 = 0u64
    let mut acc_frames: u64 = 0u64

    for sid in s_start..s_end {
      let rem: usize = total_frames - sid * 8usize
      let flim: usize = if rem < 8usize { rem } else { 8usize }
      if flim == 0usize { break }

      dyn_init(edt_meta, 4096usize, 4096usize)
      dyn_init(ddt_meta, 4096usize, 4096usize)

      let hi_idx: usize = 8usize + ((sid >> 3usize) & 3usize)
      let ri_idx: usize = sid & 7usize
      let rlen: usize = blen[ri_idx]
      copy_bytes(path_buf, 0usize, bpool, boff[ri_idx], rlen)
      let suf_val: usize = (sid % 9000usize) + 1000usize
      let _d4: usize = write_dec4(path_buf, rlen, suf_val)
      let path_len: usize = rlen + 4usize

      let req_u32: u32 = (wrapping_mul(sid as u64, 2654435761u64)) as u32
      let _rh: usize = write_hex8(req_buf, 0usize, req_u32)
      let etag_u32: u32 = (((sid as u64) * 2246822519u64) ^ 1515870810u64) as u32

      let mut wp: usize = 0usize

      // Frame 0: SETTINGS
      if flim >= 1usize {
        let p: i64 = h2_encode_settings(wire, wp, 4096usize, false, set_ids, set_vals, 4usize)
        if p < 0i64 { return p as i32 }
        wp = p as usize
      }

      // Frame 1: WINDOW_UPDATE (stream 0)
      if flim >= 2usize {
        let p: i64 = h2_encode_window_update(wire, wp, 4096usize, 0u32, 65536u32)
        if p < 0i64 { return p as i32 }
        wp = p as usize
      }

      // Frame 2: HEADERS (stream 1, GET, PRIORITY, HPACK Huffman)
      if flim >= 3usize {
        let mut fp: i64 = 0i64
        fp = hpack_encode_header_same(bpool, boff[12usize], blen[12usize], boff[13usize], blen[13usize], HPACK_IDX_INC, true, st_pool, st_noff, st_nlen, st_voff, st_vlen, st_nhash, st_phash, st_name_ht, st_pair_ht, edt_meta, edt_pool, edt_noff, edt_nlen, edt_voff, edt_vlen, edt_nhash, edt_phash, dt_mask, hcodes, hlens, frag, fp as usize, 1024usize)
        if fp < 0i64 { return fp as i32 }
        fp = hpack_encode_header_same(bpool, boff[15usize], blen[15usize], boff[16usize], blen[16usize], HPACK_IDX_INC, true, st_pool, st_noff, st_nlen, st_voff, st_vlen, st_nhash, st_phash, st_name_ht, st_pair_ht, edt_meta, edt_pool, edt_noff, edt_nlen, edt_voff, edt_vlen, edt_nhash, edt_phash, dt_mask, hcodes, hlens, frag, fp as usize, 1024usize)
        if fp < 0i64 { return fp as i32 }
        fp = hpack_encode_header_same(bpool, boff[17usize], blen[17usize], boff[hi_idx], blen[hi_idx], HPACK_IDX_INC, true, st_pool, st_noff, st_nlen, st_voff, st_vlen, st_nhash, st_phash, st_name_ht, st_pair_ht, edt_meta, edt_pool, edt_noff, edt_nlen, edt_voff, edt_vlen, edt_nhash, edt_phash, dt_mask, hcodes, hlens, frag, fp as usize, 1024usize)
        if fp < 0i64 { return fp as i32 }
        fp = hpack_encode_header(bpool, boff[18usize], blen[18usize], path_buf, 0usize, path_len, HPACK_IDX_INC, true, st_pool, st_noff, st_nlen, st_voff, st_vlen, st_nhash, st_phash, st_name_ht, st_pair_ht, edt_meta, edt_pool, edt_noff, edt_nlen, edt_voff, edt_vlen, edt_nhash, edt_phash, dt_mask, hcodes, hlens, frag, fp as usize, 1024usize)
        if fp < 0i64 { return fp as i32 }
        fp = hpack_encode_header_same(bpool, boff[19usize], blen[19usize], boff[20usize], blen[20usize], HPACK_IDX_INC, true, st_pool, st_noff, st_nlen, st_voff, st_vlen, st_nhash, st_phash, st_name_ht, st_pair_ht, edt_meta, edt_pool, edt_noff, edt_nlen, edt_voff, edt_vlen, edt_nhash, edt_phash, dt_mask, hcodes, hlens, frag, fp as usize, 1024usize)
        if fp < 0i64 { return fp as i32 }
        fp = hpack_encode_header_same(bpool, boff[21usize], blen[21usize], boff[22usize], blen[22usize], HPACK_IDX_INC, true, st_pool, st_noff, st_nlen, st_voff, st_vlen, st_nhash, st_phash, st_name_ht, st_pair_ht, edt_meta, edt_pool, edt_noff, edt_nlen, edt_voff, edt_vlen, edt_nhash, edt_phash, dt_mask, hcodes, hlens, frag, fp as usize, 1024usize)
        if fp < 0i64 { return fp as i32 }
        fp = hpack_encode_header(bpool, boff[23usize], blen[23usize], req_buf, 0usize, 8usize, HPACK_IDX_INC, true, st_pool, st_noff, st_nlen, st_voff, st_vlen, st_nhash, st_phash, st_name_ht, st_pair_ht, edt_meta, edt_pool, edt_noff, edt_nlen, edt_voff, edt_vlen, edt_nhash, edt_phash, dt_mask, hcodes, hlens, frag, fp as usize, 1024usize)
        if fp < 0i64 { return fp as i32 }

        let p: i64 = h2_encode_headers(wire, wp, 4096usize, 1u32, false, true, 0u8, true, false, 0u32, 16u8, frag, 0usize, fp as usize)
        if p < 0i64 { return p as i32 }
        wp = p as usize
      }

      // Frame 3: DATA (stream 1, PADDED=4, END_STREAM)
      if flim >= 4usize {
        let _bd: usize = write_dec4(body_buf, body_pre, suf_val)
        let p: i64 = h2_encode_data(wire, wp, 4096usize, 1u32, true, 4u8, body_buf, 0usize, body_pre + 5usize)
        if p < 0i64 { return p as i32 }
        wp = p as usize
      }

      // Frame 4 + 5: HEADERS + CONTINUATION (stream 3, POST, dynamic hits + NEVER_INDEXED auth)
      if flim >= 5usize {
        copy_bytes(auth_buf, auth_pre, req_buf, 0usize, 8usize)
        let mut fp: i64 = 0i64
        fp = hpack_encode_header_same(bpool, boff[12usize], blen[12usize], boff[14usize], blen[14usize], HPACK_IDX_INC, true, st_pool, st_noff, st_nlen, st_voff, st_vlen, st_nhash, st_phash, st_name_ht, st_pair_ht, edt_meta, edt_pool, edt_noff, edt_nlen, edt_voff, edt_vlen, edt_nhash, edt_phash, dt_mask, hcodes, hlens, frag, fp as usize, 1024usize)
        if fp < 0i64 { return fp as i32 }
        fp = hpack_encode_header_same(bpool, boff[15usize], blen[15usize], boff[16usize], blen[16usize], HPACK_IDX_INC, true, st_pool, st_noff, st_nlen, st_voff, st_vlen, st_nhash, st_phash, st_name_ht, st_pair_ht, edt_meta, edt_pool, edt_noff, edt_nlen, edt_voff, edt_vlen, edt_nhash, edt_phash, dt_mask, hcodes, hlens, frag, fp as usize, 1024usize)
        if fp < 0i64 { return fp as i32 }
        fp = hpack_encode_header_same(bpool, boff[17usize], blen[17usize], boff[hi_idx], blen[hi_idx], HPACK_IDX_INC, true, st_pool, st_noff, st_nlen, st_voff, st_vlen, st_nhash, st_phash, st_name_ht, st_pair_ht, edt_meta, edt_pool, edt_noff, edt_nlen, edt_voff, edt_vlen, edt_nhash, edt_phash, dt_mask, hcodes, hlens, frag, fp as usize, 1024usize)
        if fp < 0i64 { return fp as i32 }
        fp = hpack_encode_header(bpool, boff[18usize], blen[18usize], path_buf, 0usize, path_len, HPACK_IDX_INC, true, st_pool, st_noff, st_nlen, st_voff, st_vlen, st_nhash, st_phash, st_name_ht, st_pair_ht, edt_meta, edt_pool, edt_noff, edt_nlen, edt_voff, edt_vlen, edt_nhash, edt_phash, dt_mask, hcodes, hlens, frag, fp as usize, 1024usize)
        if fp < 0i64 { return fp as i32 }
        fp = hpack_encode_header_same(bpool, boff[19usize], blen[19usize], boff[20usize], blen[20usize], HPACK_IDX_INC, true, st_pool, st_noff, st_nlen, st_voff, st_vlen, st_nhash, st_phash, st_name_ht, st_pair_ht, edt_meta, edt_pool, edt_noff, edt_nlen, edt_voff, edt_vlen, edt_nhash, edt_phash, dt_mask, hcodes, hlens, frag, fp as usize, 1024usize)
        if fp < 0i64 { return fp as i32 }
        fp = hpack_encode_header_same(bpool, boff[21usize], blen[21usize], boff[22usize], blen[22usize], HPACK_IDX_INC, true, st_pool, st_noff, st_nlen, st_voff, st_vlen, st_nhash, st_phash, st_name_ht, st_pair_ht, edt_meta, edt_pool, edt_noff, edt_nlen, edt_voff, edt_vlen, edt_nhash, edt_phash, dt_mask, hcodes, hlens, frag, fp as usize, 1024usize)
        if fp < 0i64 { return fp as i32 }
        fp = hpack_encode_header(bpool, boff[26usize], blen[26usize], auth_buf, 0usize, auth_pre + 8usize, HPACK_IDX_NEVER, true, st_pool, st_noff, st_nlen, st_voff, st_vlen, st_nhash, st_phash, st_name_ht, st_pair_ht, edt_meta, edt_pool, edt_noff, edt_nlen, edt_voff, edt_vlen, edt_nhash, edt_phash, dt_mask, hcodes, hlens, frag, fp as usize, 1024usize)
        if fp < 0i64 { return fp as i32 }
        fp = hpack_encode_header_same(bpool, boff[27usize], blen[27usize], boff[28usize], blen[28usize], HPACK_IDX_INC, true, st_pool, st_noff, st_nlen, st_voff, st_vlen, st_nhash, st_phash, st_name_ht, st_pair_ht, edt_meta, edt_pool, edt_noff, edt_nlen, edt_voff, edt_vlen, edt_nhash, edt_phash, dt_mask, hcodes, hlens, frag, fp as usize, 1024usize)
        if fp < 0i64 { return fp as i32 }

        let flen: usize = fp as usize
        if flim >= 6usize {
          let mid: usize = flen >> 1usize
          let p1: i64 = h2_encode_headers(wire, wp, 4096usize, 3u32, true, false, 0u8, false, false, 0u32, 0u8, frag, 0usize, mid)
          if p1 < 0i64 { return p1 as i32 }
          let p2: i64 = h2_encode_continuation(wire, p1 as usize, 4096usize, 3u32, true, frag, mid, flen - mid)
          if p2 < 0i64 { return p2 as i32 }
          wp = p2 as usize
        } else {
          let p1: i64 = h2_encode_headers(wire, wp, 4096usize, 3u32, true, true, 0u8, false, false, 0u32, 0u8, frag, 0usize, flen)
          if p1 < 0i64 { return p1 as i32 }
          wp = p1 as usize
        }
      }

      // Frame 6: HEADERS (stream 5, 200 OK response headers, HPACK Huffman)
      if flim >= 7usize {
        let _eh: usize = write_hex8(etag_buf, 1usize, etag_u32)
        copy_bytes(cookie_buf, ck_pre, req_buf, 0usize, 8usize)

        let mut fp: i64 = 0i64
        fp = hpack_encode_header_same(bpool, boff[29usize], blen[29usize], boff[30usize], blen[30usize], HPACK_IDX_INC, true, st_pool, st_noff, st_nlen, st_voff, st_vlen, st_nhash, st_phash, st_name_ht, st_pair_ht, edt_meta, edt_pool, edt_noff, edt_nlen, edt_voff, edt_vlen, edt_nhash, edt_phash, dt_mask, hcodes, hlens, frag, fp as usize, 1024usize)
        if fp < 0i64 { return fp as i32 }
        fp = hpack_encode_header_same(bpool, boff[31usize], blen[31usize], boff[32usize], blen[32usize], HPACK_IDX_INC, true, st_pool, st_noff, st_nlen, st_voff, st_vlen, st_nhash, st_phash, st_name_ht, st_pair_ht, edt_meta, edt_pool, edt_noff, edt_nlen, edt_voff, edt_vlen, edt_nhash, edt_phash, dt_mask, hcodes, hlens, frag, fp as usize, 1024usize)
        if fp < 0i64 { return fp as i32 }
        fp = hpack_encode_header_same(bpool, boff[27usize], blen[27usize], boff[33usize], blen[33usize], HPACK_IDX_INC, true, st_pool, st_noff, st_nlen, st_voff, st_vlen, st_nhash, st_phash, st_name_ht, st_pair_ht, edt_meta, edt_pool, edt_noff, edt_nlen, edt_voff, edt_vlen, edt_nhash, edt_phash, dt_mask, hcodes, hlens, frag, fp as usize, 1024usize)
        if fp < 0i64 { return fp as i32 }
        fp = hpack_encode_header(bpool, boff[34usize], blen[34usize], etag_buf, 0usize, 10usize, HPACK_IDX_INC, true, st_pool, st_noff, st_nlen, st_voff, st_vlen, st_nhash, st_phash, st_name_ht, st_pair_ht, edt_meta, edt_pool, edt_noff, edt_nlen, edt_voff, edt_vlen, edt_nhash, edt_phash, dt_mask, hcodes, hlens, frag, fp as usize, 1024usize)
        if fp < 0i64 { return fp as i32 }
        fp = hpack_encode_header(bpool, boff[35usize], blen[35usize], cookie_buf, 0usize, ck_pre + 8usize + ck_suf, HPACK_IDX_INC, true, st_pool, st_noff, st_nlen, st_voff, st_vlen, st_nhash, st_phash, st_name_ht, st_pair_ht, edt_meta, edt_pool, edt_noff, edt_nlen, edt_voff, edt_vlen, edt_nhash, edt_phash, dt_mask, hcodes, hlens, frag, fp as usize, 1024usize)
        if fp < 0i64 { return fp as i32 }
        fp = hpack_encode_header_same(bpool, boff[38usize], blen[38usize], boff[hi_idx], blen[hi_idx], HPACK_IDX_INC, true, st_pool, st_noff, st_nlen, st_voff, st_vlen, st_nhash, st_phash, st_name_ht, st_pair_ht, edt_meta, edt_pool, edt_noff, edt_nlen, edt_voff, edt_vlen, edt_nhash, edt_phash, dt_mask, hcodes, hlens, frag, fp as usize, 1024usize)
        if fp < 0i64 { return fp as i32 }

        let p: i64 = h2_encode_headers(wire, wp, 4096usize, 5u32, true, true, 0u8, false, false, 0u32, 0u8, frag, 0usize, fp as usize)
        if p < 0i64 { return p as i32 }
        wp = p as usize
      }

      // Frame 7: PING
      if flim >= 8usize {
        let p: i64 = h2_encode_ping(wire, wp, 4096usize, false, req_u32, etag_u32)
        if p < 0i64 { return p as i32 }
        wp = p as usize
      }

      // Full strict RFC 9113 + RFC 7541 decode & CVE validation of session wire
      let rc: i32 = h2_parse_stream(
        wire, wp, cfg, false, false, false, true,
        st_pool, st_noff, st_nlen, st_voff, st_vlen, st_nhash, st_phash, st_name_ht, st_pair_ht,
        hcodes, hlens, dfa, dfa_accept,
        ddt_meta, ddt_pool, ddt_noff, ddt_nlen, ddt_voff, ddt_vlen, ddt_nhash, ddt_phash, dt_mask,
        edt_meta, edt_pool, edt_noff, edt_nlen, edt_voff, edt_vlen, edt_nhash, edt_phash, dt_mask,
        st_ids, st_state, st_win, st_used, st_mask,
        hblock, dec_tmp, hdr_pool, hdr_meta, dummy_reenc, dummy_rfrag, dummy_rlen, stats
      )
      if rc != H2_OK { return rc }

      let sh: u64 = splitmix64(stats[0usize] ^ (wp as u64) ^ (wrapping_mul(sid as u64, 1099511628211u64)))
      acc_sum = acc_sum + sh
      acc_xor = acc_xor ^ sh
      acc_hdrs = acc_hdrs + stats[2usize]
      acc_bytes = acc_bytes + (wp as u64)
      acc_frames = acc_frames + stats[1usize]
    }

    res_out[0usize] = acc_sum
    res_out[1usize] = acc_xor
    res_out[2usize] = acc_hdrs
    res_out[3usize] = acc_bytes
    res_out[4usize] = acc_frames
    H2_OK
  }
}

fn run_bench(
  count: usize,
  jobs: usize,
  color: bool,
  st_pool: &[u8],
  st_noff: &[usize],
  st_nlen: &[usize],
  st_voff: &[usize],
  st_vlen: &[usize],
  st_nhash: &[u64],
  st_phash: &[u64],
  st_name_ht: &[u8],
  st_pair_ht: &[u8],
  hcodes: &[u32],
  hlens: &[u8],
  dfa: &[u32],
  dfa_accept: &[u8]
) -> i32
  requires st_pair_ht.len() >= 256usize
  requires st_name_ht.len() >= 256usize
  requires st_noff.len() >= 64usize
  requires st_nlen.len() >= 64usize
  requires st_voff.len() >= 64usize
  requires st_vlen.len() >= 64usize
  requires st_nhash.len() >= 64usize
  requires st_phash.len() >= 64usize
  requires hcodes.len() >= 257usize
  requires hlens.len() >= 257usize
  requires dfa.len() >= 4096usize
  requires dfa_accept.len() >= 256usize
{
  region br {
    let mut bpool = alloc<u8>(1024usize) in br
    let mut boff = alloc<usize>(40usize) in br
    let mut blen = alloc<usize>(40usize) in br
    let _bused: usize = init_bench_strings(bpool, boff, blen)

    let n_sessions: usize = (count + 7usize) / 8usize
    let n_chunks: usize = if jobs <= 1usize { 1usize } else if n_sessions < 256usize { n_sessions } else { 256usize }
    let mut c_sum = alloc<u64>(n_chunks) in br
    let mut c_xor = alloc<u64>(n_chunks) in br
    let mut c_hdrs = alloc<u64>(n_chunks) in br
    let mut c_bytes = alloc<u64>(n_chunks) in br
    let mut c_frames = alloc<u64>(n_chunks) in br
    let mut c_err = alloc<i32>(n_chunks) in br

    let t0: u64 = now_ns()
    if jobs <= 1usize {
      let mut res = alloc<u64>(5usize) in br
      let er: i32 = bench_worker_range(
        0usize, n_sessions, count, bpool, boff, blen,
        st_pool, st_noff, st_nlen, st_voff, st_vlen, st_nhash, st_phash, st_name_ht, st_pair_ht,
        hcodes, hlens, dfa, dfa_accept, res
      )
      c_sum[0usize] = res[0usize]
      c_xor[0usize] = res[1usize]
      c_hdrs[0usize] = res[2usize]
      c_bytes[0usize] = res[3usize]
      c_frames[0usize] = res[4usize]
      c_err[0usize] = er
    } else {
      #tile(256)
      par for c in 0usize..n_chunks {
        let s: usize = (c * n_sessions) / n_chunks
        let e: usize = ((c + 1usize) * n_sessions) / n_chunks
        region cr {
          let mut res = alloc<u64>(5usize) in cr
          let er: i32 = bench_worker_range(
            s, e, count, bpool, boff, blen,
            st_pool, st_noff, st_nlen, st_voff, st_vlen, st_nhash, st_phash, st_name_ht, st_pair_ht,
            hcodes, hlens, dfa, dfa_accept, res
          )
          c_sum[c] = res[0usize]
          c_xor[c] = res[1usize]
          c_hdrs[c] = res[2usize]
          c_bytes[c] = res[3usize]
          c_frames[c] = res[4usize]
          c_err[c] = er
        }
      }
    }
    let t1: u64 = now_ns()

    let mut tot_sum: u64 = 0u64
    let mut tot_xor: u64 = 0u64
    let mut tot_hdrs: u64 = 0u64
    let mut tot_bytes: u64 = 0u64
    let mut tot_frames: u64 = 0u64
    for c in 0usize..n_chunks {
      if c_err[c] != H2_OK {
        stderr_str("phase_h2 bench: internal codec error ")
        stderr_str(err_name(c_err[c]))
        stderr_str("\n")
        return 1i32
      }
      tot_sum = tot_sum + c_sum[c]
      tot_xor = tot_xor ^ c_xor[c]
      tot_hdrs = tot_hdrs + c_hdrs[c]
      tot_bytes = tot_bytes + c_bytes[c]
      tot_frames = tot_frames + c_frames[c]
    }

    let final_digest: u64 = splitmix64(tot_sum ^ (wrapping_mul(tot_xor, 13787848793156543929u64)))
    let dt_ns: u64 = if t1 > t0 { t1 - t0 } else { 1u64 }
    let ms_100: u64 = (dt_ns + 5000u64) / 10000u64
    let fps: u64 = (tot_frames * 1000000000u64) / dt_ns

    stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;56;189;248m")
    stdout_str("PHASE_H2 BENCH"); stdout_esc(color, "[0m")
    stdout_str(" frames="); stdout_u64(tot_frames)
    stdout_str(" sessions="); stdout_u64(n_sessions as u64)
    stdout_str(" headers="); stdout_u64(tot_hdrs)
    stdout_str(" jobs="); stdout_u64(jobs as u64)
    stdout_str(" inner_ms="); stdout_fixed2(ms_100)
    stdout_str(" frames_per_sec="); stdout_u64(fps)
    stdout_str(" wire_bytes="); stdout_u64(tot_bytes)
    stdout_str(" digest="); stdout_hex_u64(final_digest)
    stdout_str("\n")
    0i32
  }
}

// ============================================================================
// 7. Official RFC 7541 Appendix C.1-C.6 + RFC 9113 + CVE Selftest Suite
// ============================================================================

fn check_hdr_eq(hdr_pool: &[u8], hdr_meta: &[usize], idx: usize, exp_n: str, exp_v: str) -> bool {
  let hb: usize = idx * 5usize
  bytes_eq_str(hdr_pool, hdr_meta[hb], hdr_meta[hb + 1usize], exp_n) &&
  bytes_eq_str(hdr_pool, hdr_meta[hb + 2usize], hdr_meta[hb + 3usize], exp_v)
}

fn check_wire_hex(buf: &[u8], len: usize, hex_expected: str) -> bool {
  region hr {
    let mut exp = alloc<u8>(512usize) in hr
    let el: i64 = decode_hex_str(hex_expected, exp, 512usize)
    if el < 0i64 || (el as usize) != len { return false }
    bytes_eq(buf, 0usize, exp, 0usize, len)
  }
}

fn st_enc_pairs(
  spec: str,
  idx_mode: u8,
  use_huff: bool,
  tmp_name: &mut [u8],
  tmp_val: &mut [u8],
  st_pool: &[u8],
  st_noff: &[usize],
  st_nlen: &[usize],
  st_voff: &[usize],
  st_vlen: &[usize],
  st_nhash: &[u64],
  st_phash: &[u64],
  st_name_ht: &[u8],
  st_pair_ht: &[u8],
  edt_meta: &mut [usize],
  edt_pool: &mut [u8],
  edt_noff: &mut [usize],
  edt_nlen: &mut [usize],
  edt_voff: &mut [usize],
  edt_vlen: &mut [usize],
  edt_nhash: &mut [u64],
  edt_phash: &mut [u64],
  dt_mask: usize,
  hcodes: &[u32],
  hlens: &[u8],
  enc: &mut [u8],
  ocap: usize
) -> i64
  requires st_pair_ht.len() >= 256usize
  requires st_name_ht.len() >= 256usize
  requires st_noff.len() >= 64usize
  requires st_nlen.len() >= 64usize
  requires st_voff.len() >= 64usize
  requires st_vlen.len() >= 64usize
  requires st_nhash.len() >= 64usize
  requires st_phash.len() >= 64usize
  requires edt_meta.len() >= 6usize
  requires hcodes.len() >= 257usize
  requires hlens.len() >= 257usize
{
  let slen: usize = spec.len()
  let mut i: usize = 0usize
  let mut ep: i64 = 0i64
  while i < slen {
    let mut nl: usize = 0usize
    while i < slen && str_byte(spec, i) != 61u8 {
      tmp_name[nl] = str_byte(spec, i)
      nl = nl + 1usize
      i = i + 1usize
    }
    if i < slen { i = i + 1usize }
    let mut vl: usize = 0usize
    while i < slen && str_byte(spec, i) != 124u8 {
      tmp_val[vl] = str_byte(spec, i)
      vl = vl + 1usize
      i = i + 1usize
    }
    if i < slen { i = i + 1usize }
    ep = hpack_encode_header(
      tmp_name, 0usize, nl, tmp_val, 0usize, vl, idx_mode, use_huff,
      st_pool, st_noff, st_nlen, st_voff, st_vlen, st_nhash, st_phash, st_name_ht, st_pair_ht,
      edt_meta, edt_pool, edt_noff, edt_nlen, edt_voff, edt_vlen, edt_nhash, edt_phash, dt_mask,
      hcodes, hlens, enc, ep as usize, ocap
    )
    if ep < 0i64 { return ep }
  }
  ep
}

fn st_check_hpack(
  hex_wire: str,
  pairs: str,
  idx_mode: u8,
  use_huff: bool,
  exp_hc: i32,
  exp_dsz: usize,
  chk_idx: usize,
  chk_n: str,
  chk_v: str,
  chk_never: bool,
  wire: &mut [u8],
  enc: &mut [u8],
  tmp_name: &mut [u8],
  tmp_val: &mut [u8],
  st_pool: &[u8],
  st_noff: &[usize],
  st_nlen: &[usize],
  st_voff: &[usize],
  st_vlen: &[usize],
  st_nhash: &[u64],
  st_phash: &[u64],
  st_name_ht: &[u8],
  st_pair_ht: &[u8],
  ddt_meta: &mut [usize],
  ddt_pool: &mut [u8],
  ddt_noff: &mut [usize],
  ddt_nlen: &mut [usize],
  ddt_voff: &mut [usize],
  ddt_vlen: &mut [usize],
  ddt_nhash: &mut [u64],
  ddt_phash: &mut [u64],
  edt_meta: &mut [usize],
  edt_pool: &mut [u8],
  edt_noff: &mut [usize],
  edt_nlen: &mut [usize],
  edt_voff: &mut [usize],
  edt_vlen: &mut [usize],
  edt_nhash: &mut [u64],
  edt_phash: &mut [u64],
  dt_mask: usize,
  hcodes: &[u32],
  hlens: &[u8],
  dfa: &[u32],
  dfa_accept: &[u8],
  dec_tmp: &mut [usize],
  hdr_pool: &mut [u8],
  hdr_meta: &mut [usize]
) -> bool
  requires st_pair_ht.len() >= 256usize
  requires st_name_ht.len() >= 256usize
  requires st_noff.len() >= 64usize
  requires st_nlen.len() >= 64usize
  requires st_voff.len() >= 64usize
  requires st_vlen.len() >= 64usize
  requires st_nhash.len() >= 64usize
  requires st_phash.len() >= 64usize
  requires ddt_meta.len() >= 6usize
  requires edt_meta.len() >= 6usize
  requires hcodes.len() >= 257usize
  requires hlens.len() >= 257usize
  requires dfa.len() >= 4096usize
  requires dfa_accept.len() >= 256usize
  requires dec_tmp.len() >= 3usize
  requires hdr_meta.len() >= 320usize
{
  let wl: i64 = decode_hex_str(hex_wire, wire, 4096usize)
  let hc: i32 = hpack_decode_block(
    wire, 0usize, wl as usize, 65536usize, 256usize,
    st_pool, st_noff, st_nlen, st_voff, st_vlen,
    ddt_meta, ddt_pool, ddt_noff, ddt_nlen, ddt_voff, ddt_vlen, ddt_nhash, ddt_phash, dt_mask,
    dfa, dfa_accept, dec_tmp, hdr_pool, hdr_meta
  )
  let ep: i64 = st_enc_pairs(
    pairs, idx_mode, use_huff, tmp_name, tmp_val,
    st_pool, st_noff, st_nlen, st_voff, st_vlen, st_nhash, st_phash, st_name_ht, st_pair_ht,
    edt_meta, edt_pool, edt_noff, edt_nlen, edt_voff, edt_vlen, edt_nhash, edt_phash, dt_mask,
    hcodes, hlens, enc, 4096usize
  )
  let nev_ok: bool = if chk_never { hdr_meta[chk_idx * 5usize + 4usize] == 1usize } else { true }
  hc == exp_hc && ddt_meta[DT_CUR_SIZE] == exp_dsz && nev_ok &&
  check_hdr_eq(hdr_pool, hdr_meta, chk_idx, chk_n, chk_v) &&
  ep > 0i64 && check_wire_hex(enc, ep as usize, hex_wire)
}

fn st_score(ok: bool, counts: &mut [usize]) -> () {
  if ok { counts[0usize] = counts[0usize] + 1usize } else { counts[1usize] = counts[1usize] + 1usize }
}

fn run_selftest(
  color: bool,
  st_pool: &[u8],
  st_noff: &[usize],
  st_nlen: &[usize],
  st_voff: &[usize],
  st_vlen: &[usize],
  st_nhash: &[u64],
  st_phash: &[u64],
  st_name_ht: &[u8],
  st_pair_ht: &[u8],
  hcodes: &[u32],
  hlens: &[u8],
  dfa: &[u32],
  dfa_accept: &[u8]
) -> i32
  requires st_pair_ht.len() >= 256usize
  requires st_name_ht.len() >= 256usize
  requires st_noff.len() >= 64usize
  requires st_nlen.len() >= 64usize
  requires st_voff.len() >= 64usize
  requires st_vlen.len() >= 64usize
  requires st_nhash.len() >= 64usize
  requires st_phash.len() >= 64usize
  requires hcodes.len() >= 257usize
  requires hlens.len() >= 257usize
  requires dfa.len() >= 4096usize
  requires dfa_accept.len() >= 256usize
{
  region tr {
    let mut counts = alloc<usize>(2usize) in tr
    counts[0usize] = 0usize
    counts[1usize] = 0usize

    let dt_cap: usize = 2048usize
    let dt_mask: usize = 2047usize
    let dt_pcap: usize = 131072usize
    let st_cap: usize = 512usize
    let st_mask: usize = 511usize

    let mut ddt_meta = alloc<usize>(6usize) in tr
    let mut ddt_pool = alloc<u8>(dt_pcap) in tr
    let mut ddt_noff = alloc<usize>(dt_cap) in tr
    let mut ddt_nlen = alloc<usize>(dt_cap) in tr
    let mut ddt_voff = alloc<usize>(dt_cap) in tr
    let mut ddt_vlen = alloc<usize>(dt_cap) in tr
    let mut ddt_nhash = alloc<u64>(dt_cap) in tr
    let mut ddt_phash = alloc<u64>(dt_cap) in tr

    let mut edt_meta = alloc<usize>(6usize) in tr
    let mut edt_pool = alloc<u8>(dt_pcap) in tr
    let mut edt_noff = alloc<usize>(dt_cap) in tr
    let mut edt_nlen = alloc<usize>(dt_cap) in tr
    let mut edt_voff = alloc<usize>(dt_cap) in tr
    let mut edt_vlen = alloc<usize>(dt_cap) in tr
    let mut edt_nhash = alloc<u64>(dt_cap) in tr
    let mut edt_phash = alloc<u64>(dt_cap) in tr

    let mut hdr_pool = alloc<u8>(65536usize) in tr
    let mut hdr_meta = alloc<usize>(256usize * 5usize) in tr
    let mut wire = alloc<u8>(65536usize) in tr
    let mut enc = alloc<u8>(65536usize) in tr
    let mut tmp_name = alloc<u8>(128usize) in tr
    let mut tmp_val = alloc<u8>(256usize) in tr
    let mut val_arr = alloc<usize>(1usize) in tr
    let mut dec_tmp = alloc<usize>(3usize) in tr

    // --- RFC 7541 Appendix C.1.1, C.1.2, C.1.3 (Integer Prefix Coding N=5, N=8) ---
    let p_c11: i64 = hpack_encode_int(10usize, 5u32, 0u8, enc, 0usize, 64usize)
    let d_c11: i64 = hpack_decode_int(enc, 0usize, 1usize, 5u32, val_arr)
    st_score(p_c11 == 1i64 && enc[0usize] == 10u8 && d_c11 == 1i64 && val_arr[0usize] == 10usize, counts)

    let p_c12: i64 = hpack_encode_int(1337usize, 5u32, 0u8, enc, 0usize, 64usize)
    let d_c12: i64 = hpack_decode_int(enc, 0usize, 3usize, 5u32, val_arr)
    st_score(p_c12 == 3i64 && enc[0usize] == 31u8 && enc[1usize] == 154u8 && enc[2usize] == 10u8 && d_c12 == 3i64 && val_arr[0usize] == 1337usize, counts)

    let p_c13: i64 = hpack_encode_int(42usize, 8u32, 0u8, enc, 0usize, 64usize)
    let d_c13: i64 = hpack_decode_int(enc, 0usize, 1usize, 8u32, val_arr)
    st_score(p_c13 == 1i64 && enc[0usize] == 42u8 && d_c13 == 1i64 && val_arr[0usize] == 42usize, counts)

    // --- RFC 7541 Appendix C.2.1 - C.2.4 ---
    dyn_init(ddt_meta, 4096usize, 4096usize); dyn_init(edt_meta, 4096usize, 4096usize)
    st_score(st_check_hpack("400a637573746f6d2d6b65790d637573746f6d2d686561646572", "custom-key=custom-header", HPACK_IDX_INC, false, 1i32, 55usize, 0usize, "custom-key", "custom-header", false, wire, enc, tmp_name, tmp_val, st_pool, st_noff, st_nlen, st_voff, st_vlen, st_nhash, st_phash, st_name_ht, st_pair_ht, ddt_meta, ddt_pool, ddt_noff, ddt_nlen, ddt_voff, ddt_vlen, ddt_nhash, ddt_phash, edt_meta, edt_pool, edt_noff, edt_nlen, edt_voff, edt_vlen, edt_nhash, edt_phash, dt_mask, hcodes, hlens, dfa, dfa_accept, dec_tmp, hdr_pool, hdr_meta), counts)

    dyn_init(ddt_meta, 4096usize, 4096usize); dyn_init(edt_meta, 4096usize, 4096usize)
    st_score(st_check_hpack("040c2f73616d706c652f70617468", ":path=/sample/path", HPACK_IDX_NONE, false, 1i32, 0usize, 0usize, ":path", "/sample/path", false, wire, enc, tmp_name, tmp_val, st_pool, st_noff, st_nlen, st_voff, st_vlen, st_nhash, st_phash, st_name_ht, st_pair_ht, ddt_meta, ddt_pool, ddt_noff, ddt_nlen, ddt_voff, ddt_vlen, ddt_nhash, ddt_phash, edt_meta, edt_pool, edt_noff, edt_nlen, edt_voff, edt_vlen, edt_nhash, edt_phash, dt_mask, hcodes, hlens, dfa, dfa_accept, dec_tmp, hdr_pool, hdr_meta), counts)

    dyn_init(ddt_meta, 4096usize, 4096usize); dyn_init(edt_meta, 4096usize, 4096usize)
    st_score(st_check_hpack("100870617373776f726406736563726574", "password=secret", HPACK_IDX_NEVER, false, 1i32, 0usize, 0usize, "password", "secret", true, wire, enc, tmp_name, tmp_val, st_pool, st_noff, st_nlen, st_voff, st_vlen, st_nhash, st_phash, st_name_ht, st_pair_ht, ddt_meta, ddt_pool, ddt_noff, ddt_nlen, ddt_voff, ddt_vlen, ddt_nhash, ddt_phash, edt_meta, edt_pool, edt_noff, edt_nlen, edt_voff, edt_vlen, edt_nhash, edt_phash, dt_mask, hcodes, hlens, dfa, dfa_accept, dec_tmp, hdr_pool, hdr_meta), counts)

    dyn_init(ddt_meta, 4096usize, 4096usize); dyn_init(edt_meta, 4096usize, 4096usize)
    st_score(st_check_hpack("82", ":method=GET", HPACK_IDX_INC, false, 1i32, 0usize, 0usize, ":method", "GET", false, wire, enc, tmp_name, tmp_val, st_pool, st_noff, st_nlen, st_voff, st_vlen, st_nhash, st_phash, st_name_ht, st_pair_ht, ddt_meta, ddt_pool, ddt_noff, ddt_nlen, ddt_voff, ddt_vlen, ddt_nhash, ddt_phash, edt_meta, edt_pool, edt_noff, edt_nlen, edt_voff, edt_vlen, edt_nhash, edt_phash, dt_mask, hcodes, hlens, dfa, dfa_accept, dec_tmp, hdr_pool, hdr_meta), counts)

    // --- RFC 7541 Appendix C.3.1 - C.3.3 (Requests without Huffman, stateful) ---
    let c31_hex: str = "828684410f7777772e6578616d706c652e636f6d"
    let c32_hex: str = "828684be58086e6f2d6361636865"
    let c33_hex: str = "828785bf400a637573746f6d2d6b65790c637573746f6d2d76616c7565"
    let r1_p: str = ":method=GET|:scheme=http|:path=/|:authority=www.example.com"
    let r2_p: str = ":method=GET|:scheme=http|:path=/|:authority=www.example.com|cache-control=no-cache"
    let r3_p: str = ":method=GET|:scheme=https|:path=/index.html|:authority=www.example.com|custom-key=custom-value"
    dyn_init(ddt_meta, 4096usize, 4096usize); dyn_init(edt_meta, 4096usize, 4096usize)
    st_score(st_check_hpack(c31_hex, r1_p, HPACK_IDX_INC, false, 4i32, 57usize, 3usize, ":authority", "www.example.com", false, wire, enc, tmp_name, tmp_val, st_pool, st_noff, st_nlen, st_voff, st_vlen, st_nhash, st_phash, st_name_ht, st_pair_ht, ddt_meta, ddt_pool, ddt_noff, ddt_nlen, ddt_voff, ddt_vlen, ddt_nhash, ddt_phash, edt_meta, edt_pool, edt_noff, edt_nlen, edt_voff, edt_vlen, edt_nhash, edt_phash, dt_mask, hcodes, hlens, dfa, dfa_accept, dec_tmp, hdr_pool, hdr_meta), counts)
    st_score(st_check_hpack(c32_hex, r2_p, HPACK_IDX_INC, false, 5i32, 110usize, 4usize, "cache-control", "no-cache", false, wire, enc, tmp_name, tmp_val, st_pool, st_noff, st_nlen, st_voff, st_vlen, st_nhash, st_phash, st_name_ht, st_pair_ht, ddt_meta, ddt_pool, ddt_noff, ddt_nlen, ddt_voff, ddt_vlen, ddt_nhash, ddt_phash, edt_meta, edt_pool, edt_noff, edt_nlen, edt_voff, edt_vlen, edt_nhash, edt_phash, dt_mask, hcodes, hlens, dfa, dfa_accept, dec_tmp, hdr_pool, hdr_meta), counts)
    st_score(st_check_hpack(c33_hex, r3_p, HPACK_IDX_INC, false, 5i32, 164usize, 4usize, "custom-key", "custom-value", false, wire, enc, tmp_name, tmp_val, st_pool, st_noff, st_nlen, st_voff, st_vlen, st_nhash, st_phash, st_name_ht, st_pair_ht, ddt_meta, ddt_pool, ddt_noff, ddt_nlen, ddt_voff, ddt_vlen, ddt_nhash, ddt_phash, edt_meta, edt_pool, edt_noff, edt_nlen, edt_voff, edt_vlen, edt_nhash, edt_phash, dt_mask, hcodes, hlens, dfa, dfa_accept, dec_tmp, hdr_pool, hdr_meta), counts)

    // --- RFC 7541 Appendix C.4.1 - C.4.3 (Requests WITH Huffman, stateful) ---
    let c41_hex: str = "828684418cf1e3c2e5f23a6ba0ab90f4ff"
    let c42_hex: str = "828684be5886a8eb10649cbf"
    let c43_hex: str = "828785bf408825a849e95ba97d7f8925a849e95bb8e8b4bf"
    dyn_init(ddt_meta, 4096usize, 4096usize); dyn_init(edt_meta, 4096usize, 4096usize)
    st_score(st_check_hpack(c41_hex, r1_p, HPACK_IDX_INC, true, 4i32, 57usize, 3usize, ":authority", "www.example.com", false, wire, enc, tmp_name, tmp_val, st_pool, st_noff, st_nlen, st_voff, st_vlen, st_nhash, st_phash, st_name_ht, st_pair_ht, ddt_meta, ddt_pool, ddt_noff, ddt_nlen, ddt_voff, ddt_vlen, ddt_nhash, ddt_phash, edt_meta, edt_pool, edt_noff, edt_nlen, edt_voff, edt_vlen, edt_nhash, edt_phash, dt_mask, hcodes, hlens, dfa, dfa_accept, dec_tmp, hdr_pool, hdr_meta), counts)
    st_score(st_check_hpack(c42_hex, r2_p, HPACK_IDX_INC, true, 5i32, 110usize, 4usize, "cache-control", "no-cache", false, wire, enc, tmp_name, tmp_val, st_pool, st_noff, st_nlen, st_voff, st_vlen, st_nhash, st_phash, st_name_ht, st_pair_ht, ddt_meta, ddt_pool, ddt_noff, ddt_nlen, ddt_voff, ddt_vlen, ddt_nhash, ddt_phash, edt_meta, edt_pool, edt_noff, edt_nlen, edt_voff, edt_vlen, edt_nhash, edt_phash, dt_mask, hcodes, hlens, dfa, dfa_accept, dec_tmp, hdr_pool, hdr_meta), counts)
    st_score(st_check_hpack(c43_hex, r3_p, HPACK_IDX_INC, true, 5i32, 164usize, 4usize, "custom-key", "custom-value", false, wire, enc, tmp_name, tmp_val, st_pool, st_noff, st_nlen, st_voff, st_vlen, st_nhash, st_phash, st_name_ht, st_pair_ht, ddt_meta, ddt_pool, ddt_noff, ddt_nlen, ddt_voff, ddt_vlen, ddt_nhash, ddt_phash, edt_meta, edt_pool, edt_noff, edt_nlen, edt_voff, edt_vlen, edt_nhash, edt_phash, dt_mask, hcodes, hlens, dfa, dfa_accept, dec_tmp, hdr_pool, hdr_meta), counts)

    // --- RFC 7541 Appendix C.5.1 - C.5.3 (Responses without Huffman, table=256) ---
    let c51_hex: str = "4803333032580770726976617465611d4d6f6e2c203231204f637420323031332032303a31333a323120474d546e1768747470733a2f2f7777772e6578616d706c652e636f6d"
    let c52_hex: str = "4803333037c1c0bf"
    let c53_hex: str = "88c1611d4d6f6e2c203231204f637420323031332032303a31333a323220474d54c05a04677a69707738666f6f3d4153444a4b48514b425a584f5157454f50495541585157454f49553b206d61782d6167653d333630303b2076657273696f6e3d31"
    let p51: str = ":status=302|cache-control=private|date=Mon, 21 Oct 2013 20:13:21 GMT|location=https://www.example.com"
    let p52: str = ":status=307|cache-control=private|date=Mon, 21 Oct 2013 20:13:21 GMT|location=https://www.example.com"
    let p53: str = ":status=200|cache-control=private|date=Mon, 21 Oct 2013 20:13:22 GMT|location=https://www.example.com|content-encoding=gzip|set-cookie=foo=ASDJKHQKBZXOQWEOPIUAXQWEOIU; max-age=3600; version=1"
    dyn_init(ddt_meta, 256usize, 256usize); dyn_init(edt_meta, 256usize, 256usize)
    st_score(st_check_hpack(c51_hex, p51, HPACK_IDX_INC, false, 4i32, 222usize, 3usize, "location", "https://www.example.com", false, wire, enc, tmp_name, tmp_val, st_pool, st_noff, st_nlen, st_voff, st_vlen, st_nhash, st_phash, st_name_ht, st_pair_ht, ddt_meta, ddt_pool, ddt_noff, ddt_nlen, ddt_voff, ddt_vlen, ddt_nhash, ddt_phash, edt_meta, edt_pool, edt_noff, edt_nlen, edt_voff, edt_vlen, edt_nhash, edt_phash, dt_mask, hcodes, hlens, dfa, dfa_accept, dec_tmp, hdr_pool, hdr_meta), counts)
    st_score(st_check_hpack(c52_hex, p52, HPACK_IDX_INC, false, 4i32, 222usize, 0usize, ":status", "307", false, wire, enc, tmp_name, tmp_val, st_pool, st_noff, st_nlen, st_voff, st_vlen, st_nhash, st_phash, st_name_ht, st_pair_ht, ddt_meta, ddt_pool, ddt_noff, ddt_nlen, ddt_voff, ddt_vlen, ddt_nhash, ddt_phash, edt_meta, edt_pool, edt_noff, edt_nlen, edt_voff, edt_vlen, edt_nhash, edt_phash, dt_mask, hcodes, hlens, dfa, dfa_accept, dec_tmp, hdr_pool, hdr_meta), counts)
    st_score(st_check_hpack(c53_hex, p53, HPACK_IDX_INC, false, 6i32, 215usize, 5usize, "set-cookie", "foo=ASDJKHQKBZXOQWEOPIUAXQWEOIU; max-age=3600; version=1", false, wire, enc, tmp_name, tmp_val, st_pool, st_noff, st_nlen, st_voff, st_vlen, st_nhash, st_phash, st_name_ht, st_pair_ht, ddt_meta, ddt_pool, ddt_noff, ddt_nlen, ddt_voff, ddt_vlen, ddt_nhash, ddt_phash, edt_meta, edt_pool, edt_noff, edt_nlen, edt_voff, edt_vlen, edt_nhash, edt_phash, dt_mask, hcodes, hlens, dfa, dfa_accept, dec_tmp, hdr_pool, hdr_meta) && ddt_meta[DT_COUNT] == 3usize, counts)

    // --- RFC 7541 Appendix C.6.1 - C.6.3 (Responses WITH Huffman, table=256) ---
    let c61_hex: str = "488264025885aec3771a4b6196d07abe941054d444a8200595040b8166e082a62d1bff6e919d29ad171863c78f0b97c8e9ae82ae43d3"
    let c62_hex: str = "4883640effc1c0bf"
    let c63_hex: str = "88c16196d07abe941054d444a8200595040b8166e084a62d1bffc05a839bd9ab77ad94e7821dd7f2e6c7b335dfdfcd5b3960d5af27087f3672c1ab270fb5291f9587316065c003ed4ee5b1063d5007"
    dyn_init(ddt_meta, 256usize, 256usize); dyn_init(edt_meta, 256usize, 256usize)
    st_score(st_check_hpack(c61_hex, p51, HPACK_IDX_INC, true, 4i32, 222usize, 3usize, "location", "https://www.example.com", false, wire, enc, tmp_name, tmp_val, st_pool, st_noff, st_nlen, st_voff, st_vlen, st_nhash, st_phash, st_name_ht, st_pair_ht, ddt_meta, ddt_pool, ddt_noff, ddt_nlen, ddt_voff, ddt_vlen, ddt_nhash, ddt_phash, edt_meta, edt_pool, edt_noff, edt_nlen, edt_voff, edt_vlen, edt_nhash, edt_phash, dt_mask, hcodes, hlens, dfa, dfa_accept, dec_tmp, hdr_pool, hdr_meta), counts)
    st_score(st_check_hpack(c62_hex, p52, HPACK_IDX_INC, true, 4i32, 222usize, 0usize, ":status", "307", false, wire, enc, tmp_name, tmp_val, st_pool, st_noff, st_nlen, st_voff, st_vlen, st_nhash, st_phash, st_name_ht, st_pair_ht, ddt_meta, ddt_pool, ddt_noff, ddt_nlen, ddt_voff, ddt_vlen, ddt_nhash, ddt_phash, edt_meta, edt_pool, edt_noff, edt_nlen, edt_voff, edt_vlen, edt_nhash, edt_phash, dt_mask, hcodes, hlens, dfa, dfa_accept, dec_tmp, hdr_pool, hdr_meta), counts)
    st_score(st_check_hpack(c63_hex, p53, HPACK_IDX_INC, true, 6i32, 215usize, 5usize, "set-cookie", "foo=ASDJKHQKBZXOQWEOPIUAXQWEOIU; max-age=3600; version=1", false, wire, enc, tmp_name, tmp_val, st_pool, st_noff, st_nlen, st_voff, st_vlen, st_nhash, st_phash, st_name_ht, st_pair_ht, ddt_meta, ddt_pool, ddt_noff, ddt_nlen, ddt_voff, ddt_vlen, ddt_nhash, ddt_phash, edt_meta, edt_pool, edt_noff, edt_nlen, edt_voff, edt_vlen, edt_nhash, edt_phash, dt_mask, hcodes, hlens, dfa, dfa_accept, dec_tmp, hdr_pool, hdr_meta) && ddt_meta[DT_COUNT] == 3usize, counts)

    // --- All 10 RFC 9113 Frame Types Full Connection Roundtrip ---
    let mut st_ids = alloc<u32>(st_cap) in tr
    let mut st_state = alloc<u8>(st_cap) in tr
    let mut st_win = alloc<u64>(st_cap) in tr
    let mut st_used = alloc<u8>(st_cap) in tr
    let mut hblock = alloc<u8>(65536usize) in tr
    let mut reenc = alloc<u8>(65536usize) in tr
    let mut rfrag = alloc<u8>(16384usize) in tr
    let mut rlen = alloc<usize>(1usize) in tr
    let mut stats1 = alloc<u64>(6usize) in tr
    let mut stats2 = alloc<u64>(6usize) in tr
    let mut cfg = alloc<usize>(6usize) in tr
    cfg[0usize] = DEFAULT_MAX_FRAME_SIZE
    cfg[1usize] = DEFAULT_MAX_HEADER_LIST
    cfg[2usize] = DEFAULT_MAX_HEADERS
    cfg[3usize] = DEFAULT_MAX_RST
    cfg[4usize] = DEFAULT_MAX_CONT
    cfg[5usize] = DEFAULT_MAX_HBLOCK

    let mut set_ids = alloc<u16>(2usize) in tr
    let mut set_vals = alloc<u32>(2usize) in tr
    set_ids[0usize] = SET_HEADER_TABLE_SIZE; set_vals[0usize] = 4096u32
    set_ids[1usize] = SET_MAX_FRAME_SIZE; set_vals[1usize] = 16384u32

    let mut wp: usize = copy_str(wire, 0usize, "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
    wp = h2_encode_settings(wire, wp, 65536usize, false, set_ids, set_vals, 2usize) as usize
    wp = h2_encode_settings(wire, wp, 65536usize, true, set_ids, set_vals, 0usize) as usize
    wp = h2_encode_window_update(wire, wp, 65536usize, 0u32, 32768u32) as usize
    wp = h2_encode_priority(wire, wp, 65536usize, 1u32, true, 0u32, 32u8) as usize
    let c41_l: usize = decode_hex_str(c41_hex, enc, 4096usize) as usize
    wp = h2_encode_headers(wire, wp, 65536usize, 1u32, false, false, 3u8, true, false, 0u32, 16u8, enc, 0usize, 8usize) as usize
    wp = h2_encode_continuation(wire, wp, 65536usize, 1u32, true, enc, 8usize, c41_l - 8usize) as usize
    let c42_l: usize = decode_hex_str(c42_hex, enc, 4096usize) as usize
    wp = h2_encode_push_promise(wire, wp, 65536usize, 1u32, 2u32, true, 2u8, enc, 0usize, c42_l) as usize
    let dlen0: usize = copy_str(tmp_val, 0usize, "hello-phase-h2")
    wp = h2_encode_data(wire, wp, 65536usize, 1u32, true, 5u8, tmp_val, 0usize, dlen0) as usize
    wp = h2_encode_rst_stream(wire, wp, 65536usize, 1u32, 8u32) as usize
    wp = h2_encode_ping(wire, wp, 65536usize, false, 305419896u32, 2596069104u32) as usize
    let gl0: usize = copy_str(tmp_val, 0usize, "shutdown")
    wp = h2_encode_goaway(wire, wp, 65536usize, 1u32, 0u32, tmp_val, 0usize, gl0) as usize

    // Roundtrip 0: 11-frame stream, 1: repeated literal-inc, 2: without-indexing
    let rep_hex: str = "000011010400000001828684418cf1e3c2e5f23a6ba0ab90f4ff00001505040000000100000002828684418cf1e3c2e5f23a6ba0ab90f4ff"
    let c22_hex: str = "040c2f73616d706c652f70617468"
    for rt_case in 0usize..3usize {
      let mut cw: usize = wp
      if rt_case == 1usize {
        cw = decode_hex_str(rep_hex, wire, 65536usize) as usize
      } else if rt_case == 2usize {
        let wl: usize = decode_hex_str(c22_hex, enc, 4096usize) as usize
        cw = h2_encode_headers(wire, 0usize, 65536usize, 1u32, true, true, 0u8, false, false, 0u32, 0u8, enc, 0usize, wl) as usize
      }
      dyn_init(ddt_meta, 4096usize, 4096usize); dyn_init(edt_meta, 4096usize, 4096usize)
      let r1: i32 = h2_parse_stream(
        wire, cw, cfg, false, false, true, true,
        st_pool, st_noff, st_nlen, st_voff, st_vlen, st_nhash, st_phash, st_name_ht, st_pair_ht,
        hcodes, hlens, dfa, dfa_accept,
        ddt_meta, ddt_pool, ddt_noff, ddt_nlen, ddt_voff, ddt_vlen, ddt_nhash, ddt_phash, dt_mask,
        edt_meta, edt_pool, edt_noff, edt_nlen, edt_voff, edt_vlen, edt_nhash, edt_phash, dt_mask,
        st_ids, st_state, st_win, st_used, st_mask, hblock, dec_tmp, hdr_pool, hdr_meta, reenc, rfrag, rlen, stats1
      )
      dyn_init(ddt_meta, 4096usize, 4096usize)
      let r2: i32 = if r1 == H2_OK {
        h2_parse_stream(
          reenc, rlen[0usize], cfg, false, false, false, true,
          st_pool, st_noff, st_nlen, st_voff, st_vlen, st_nhash, st_phash, st_name_ht, st_pair_ht,
          hcodes, hlens, dfa, dfa_accept,
          ddt_meta, ddt_pool, ddt_noff, ddt_nlen, ddt_voff, ddt_vlen, ddt_nhash, ddt_phash, dt_mask,
          edt_meta, edt_pool, edt_noff, edt_nlen, edt_voff, edt_vlen, edt_nhash, edt_phash, dt_mask,
          st_ids, st_state, st_win, st_used, st_mask, hblock, dec_tmp, hdr_pool, hdr_meta, wire, rfrag, rlen, stats2
        )
      } else { r1 }
      let ok: bool = if rt_case == 0usize {
        r1 == H2_OK && r2 == H2_OK && stats1[0usize] == stats2[0usize] && stats1[1usize] == 11u64 && stats1[3usize] == 1u64
      } else if rt_case == 1usize {
        r1 == H2_OK && r2 == H2_OK && stats1[0usize] == stats2[0usize] && stats1[5usize] == 114u64 && stats2[5usize] == 57u64
      } else {
        r1 == H2_OK && r2 == H2_OK && stats1[0usize] == stats2[0usize] && stats1[5usize] == 0u64
      }
      st_score(ok, counts)
    }

    // --- Adversarial & CVE Rejection Suite (16 distinct attack classes) ---
    wire[0usize] = 255u8
    st_score(huff_decode(wire, 0usize, 1usize, dfa, dfa_accept, enc, 0usize, 64usize) == (ERR_HUFFMAN as i64), counts)
    wire[1usize] = 255u8; wire[2usize] = 255u8; wire[3usize] = 255u8
    st_score(huff_decode(wire, 0usize, 4usize, dfa, dfa_accept, enc, 0usize, 64usize) == (ERR_HUFFMAN as i64), counts)
    wire[0usize] = 6u8
    st_score(huff_decode(wire, 0usize, 1usize, dfa, dfa_accept, enc, 0usize, 64usize) == (ERR_HUFFMAN as i64), counts)

    wire[0usize] = 128u8
    dyn_init(ddt_meta, 4096usize, 4096usize)
    st_score(hpack_decode_block(wire, 0usize, 1usize, 65536usize, 256usize, st_pool, st_noff, st_nlen, st_voff, st_vlen, ddt_meta, ddt_pool, ddt_noff, ddt_nlen, ddt_voff, ddt_vlen, ddt_nhash, ddt_phash, dt_mask, dfa, dfa_accept, dec_tmp, hdr_pool, hdr_meta) == ERR_HPACK_INDEX, counts)
    wire[0usize] = 130u8; wire[1usize] = 32u8
    dyn_init(ddt_meta, 4096usize, 4096usize)
    st_score(hpack_decode_block(wire, 0usize, 2usize, 65536usize, 256usize, st_pool, st_noff, st_nlen, st_voff, st_vlen, ddt_meta, ddt_pool, ddt_noff, ddt_nlen, ddt_voff, ddt_vlen, ddt_nhash, ddt_phash, dt_mask, dfa, dfa_accept, dec_tmp, hdr_pool, hdr_meta) == ERR_DYN_SIZE_POS, counts)
    let _szp: i64 = hpack_encode_int(8192usize, 5u32, 32u8, wire, 0usize, 64usize)
    dyn_init(ddt_meta, 4096usize, 4096usize)
    st_score(hpack_decode_block(wire, 0usize, _szp as usize, 65536usize, 256usize, st_pool, st_noff, st_nlen, st_voff, st_vlen, ddt_meta, ddt_pool, ddt_noff, ddt_nlen, ddt_voff, ddt_vlen, ddt_nhash, ddt_phash, dt_mask, dfa, dfa_accept, dec_tmp, hdr_pool, hdr_meta) == ERR_DYN_SIZE_LIMIT, counts)

    dyn_init(ddt_meta, 4096usize, 4096usize)
    let mut bp: usize = 0usize
    wire[bp] = 64u8; bp = bp + 1usize
    wire[bp] = 1u8; bp = bp + 1usize; wire[bp] = 97u8; bp = bp + 1usize
    bp = hpack_encode_int(3900usize, 7u32, 0u8, wire, bp, 8192usize) as usize
    for bi in 0usize..3900usize { wire[bp + bi] = 65u8 }
    bp = bp + 3900usize
    for _bi2 in 0usize..32usize { wire[bp] = 190u8; bp = bp + 1usize }
    st_score(hpack_decode_block(wire, 0usize, bp, 65536usize, 256usize, st_pool, st_noff, st_nlen, st_voff, st_vlen, ddt_meta, ddt_pool, ddt_noff, ddt_nlen, ddt_voff, ddt_vlen, ddt_nhash, ddt_phash, dt_mask, dfa, dfa_accept, dec_tmp, hdr_pool, hdr_meta) == ERR_HEADER_LIST_LIMIT, counts)

    // A8..A16: single loop over 9 HTTP/2 stream attacks
    enc[0usize] = 130u8
    for atk in 0usize..9usize {
      let mut awp: usize = 0usize
      let mut exp_rc: i32 = ERR_STREAM_ID
      if atk == 0usize {
        for ri in 0usize..101usize {
          let rsid: u32 = ((ri * 2usize) + 1usize) as u32
          awp = h2_encode_headers(wire, awp, 65536usize, rsid, true, true, 0u8, false, false, 0u32, 0u8, enc, 0usize, 1usize) as usize
          awp = h2_encode_rst_stream(wire, awp, 65536usize, rsid, 8u32) as usize
        }
        exp_rc = ERR_RAPID_RESET
      } else if atk == 1usize {
        awp = h2_encode_headers(wire, 0usize, 65536usize, 1u32, false, false, 0u8, false, false, 0u32, 0u8, enc, 0usize, 1usize) as usize
        for _ci in 0usize..9usize {
          awp = h2_encode_continuation(wire, awp, 65536usize, 1u32, false, enc, 0usize, 1usize) as usize
        }
        exp_rc = ERR_CONT_FLOOD
      } else if atk == 2usize {
        awp = h2_encode_headers(wire, 0usize, 65536usize, 1u32, false, false, 0u8, false, false, 0u32, 0u8, enc, 0usize, 1usize) as usize
        awp = h2_encode_ping(wire, awp, 65536usize, false, 0u32, 0u32) as usize
        exp_rc = ERR_CONT_INTERLEAVE
      } else if atk == 3usize {
        awp = h2_write_frame_hdr(wire, 0usize, 65536usize, 16385usize, FRAME_DATA, 0u8, 1u32) as usize
        exp_rc = ERR_FRAME_SIZE
      } else if atk == 4usize {
        awp = h2_encode_headers(wire, 0usize, 65536usize, 1u32, false, true, 0u8, false, false, 0u32, 0u8, enc, 0usize, 1usize) as usize
        awp = h2_write_frame_hdr(wire, awp, 65536usize, 4usize, FRAME_DATA, FLAG_PADDED, 1u32) as usize
        wire[awp] = 4u8; wire[awp + 1usize] = 0u8; wire[awp + 2usize] = 0u8; wire[awp + 3usize] = 0u8; awp = awp + 4usize
        exp_rc = ERR_PADDING
      } else if atk == 5usize {
        awp = h2_write_frame_hdr(wire, 0usize, 65536usize, 5usize, FRAME_PRIORITY, 0u8, 3u32) as usize
        wr_u32_be(wire, awp, 3u32); wire[awp + 4usize] = 16u8; awp = awp + 5usize
        exp_rc = ERR_SELF_DEPENDENCY
      } else if atk == 6usize {
        awp = h2_write_frame_hdr(wire, 0usize, 65536usize, 4usize, FRAME_WINDOW_UPDATE, 0u8, 0u32) as usize
        wr_u32_be(wire, awp, 0u32); awp = awp + 4usize
        exp_rc = ERR_FLOW_CONTROL
      } else if atk == 7usize {
        awp = h2_write_frame_hdr(wire, 0usize, 65536usize, 0usize, FRAME_DATA, 0u8, 0u32) as usize
        exp_rc = ERR_STREAM_ID
      } else {
        set_ids[0usize] = SET_ENABLE_PUSH; set_vals[0usize] = 2u32
        awp = h2_encode_settings(wire, 0usize, 65536usize, false, set_ids, set_vals, 1usize) as usize
        exp_rc = ERR_SETTINGS_VALUE
      }
      dyn_init(ddt_meta, 4096usize, 4096usize)
      let arc: i32 = h2_parse_stream(
        wire, awp, cfg, false, false, false, true,
        st_pool, st_noff, st_nlen, st_voff, st_vlen, st_nhash, st_phash, st_name_ht, st_pair_ht,
        hcodes, hlens, dfa, dfa_accept,
        ddt_meta, ddt_pool, ddt_noff, ddt_nlen, ddt_voff, ddt_vlen, ddt_nhash, ddt_phash, dt_mask,
        edt_meta, edt_pool, edt_noff, edt_nlen, edt_voff, edt_vlen, edt_nhash, edt_phash, dt_mask,
        st_ids, st_state, st_win, st_used, st_mask, hblock, dec_tmp, hdr_pool, hdr_meta, reenc, rfrag, rlen, stats1
      )
      st_score(arc == exp_rc, counts)
    }

    let pass: usize = counts[0usize]
    let fail: usize = counts[1usize]
    stdout_esc(color, "[1m")
    if fail == 0usize { stdout_esc(color, "[38;2;34;211;238m"); stdout_str("SELFTEST PASS") }
    else { stdout_esc(color, "[38;2;245;158;11m"); stdout_str("SELFTEST FAIL") }
    stdout_esc(color, "[0m")
    stdout_str(" passed="); stdout_u64(pass as u64)
    stdout_str("/"); stdout_u64((pass + fail) as u64)
    stdout_str("\n")
    if fail == 0usize { 0i32 } else { 1i32 }
  }
}

// ============================================================================
// 8. CLI Entrypoint (0=ok, 1=rejected wire/CVE, 2=CLI usage / unknown flag)
// ============================================================================

fn print_help(color: bool) -> () {
  stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;168;85;247m")
  stdout_str("phase_h2"); stdout_esc(color, "[0m")
  stdout_str(" - Pure-Phase RFC 9113 HTTP/2 Frame Codec & RFC 7541 HPACK Engine\n\n")
  stdout_str("Usage:\n")
  stdout_str("  phase_h2 selftest [--no-color]\n")
  stdout_str("  phase_h2 hpack-decode (<file> | --hex <hex>) [--table-size 4096] [--max-header-list 65536] [--no-color]\n")
  stdout_str("  phase_h2 hpack-encode (<file> | --hex <hex>) [--huffman 1|0] [--table-size 4096] [--no-color]\n")
  stdout_str("  phase_h2 inspect (<file> | --hex <hex>) [--max-frame 16384] [--max-rst 100] [--max-cont 8] [--max-header-list 65536] [--table-size 4096] [--no-color]\n")
  stdout_str("  phase_h2 roundtrip (<file> | --hex <hex>) [--huffman 1|0] [--no-color]\n")
  stdout_str("  phase_h2 bench [--count 1000000] [--jobs 1|15|par] [--no-color]\n")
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
    let mut hex_buf = alloc<u8>(262144usize) in mr
    let mut hex_len: usize = 0usize
    let mut has_hex: bool = false

    let mut count: usize = 1000000usize
    let mut jobs: usize = 15usize
    let mut table_size: usize = DEFAULT_TABLE_SIZE
    let mut max_frame_size: usize = DEFAULT_MAX_FRAME_SIZE
    let mut max_header_list: usize = DEFAULT_MAX_HEADER_LIST
    let mut max_rst: usize = DEFAULT_MAX_RST
    let mut max_cont: usize = DEFAULT_MAX_CONT
    let mut use_huff: bool = true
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
        if ai + 1usize >= argc { stderr_str("phase_h2: --hex requires an argument\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, hex_buf)
        if vn < 0i64 { stderr_str("phase_h2: invalid --hex value\n"); return 2i32 }
        hex_len = vn as usize
        has_hex = true
      } else if arg_eq(tmp, n, "--count") {
        if ai + 1usize >= argc { stderr_str("phase_h2: --count requires an integer\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, tmp)
        let pv: i64 = parse_u64_ascii(tmp, 0usize, if vn < 0i64 { 0usize } else { vn as usize })
        if pv <= 0i64 { stderr_str("phase_h2: --count must be > 0\n"); return 2i32 }
        count = pv as usize
      } else if arg_eq(tmp, n, "--jobs") {
        if ai + 1usize >= argc { stderr_str("phase_h2: --jobs requires 1, 15, or par\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, tmp)
        let vnu: usize = if vn < 0i64 { 0usize } else { vn as usize }
        if arg_eq(tmp, vnu, "par") {
          jobs = 15usize
        } else {
          let pv: i64 = parse_u64_ascii(tmp, 0usize, vnu)
          if pv <= 0i64 { stderr_str("phase_h2: invalid --jobs value\n"); return 2i32 }
          jobs = pv as usize
        }
      } else if arg_eq(tmp, n, "--table-size") {
        if ai + 1usize >= argc { stderr_str("phase_h2: --table-size requires an integer\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, tmp)
        let pv: i64 = parse_u64_ascii(tmp, 0usize, if vn < 0i64 { 0usize } else { vn as usize })
        if pv < 0i64 || (pv as usize) > HARD_MAX_TABLE_SIZE { stderr_str("phase_h2: invalid --table-size\n"); return 2i32 }
        table_size = pv as usize
      } else if arg_eq(tmp, n, "--max-frame") {
        if ai + 1usize >= argc { stderr_str("phase_h2: --max-frame requires an integer\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, tmp)
        let pv: i64 = parse_u64_ascii(tmp, 0usize, if vn < 0i64 { 0usize } else { vn as usize })
        if pv < 16384i64 || pv > 16777215i64 { stderr_str("phase_h2: --max-frame must be 16384..16777215\n"); return 2i32 }
        max_frame_size = pv as usize
      } else if arg_eq(tmp, n, "--max-header-list") {
        if ai + 1usize >= argc { stderr_str("phase_h2: --max-header-list requires an integer\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, tmp)
        let pv: i64 = parse_u64_ascii(tmp, 0usize, if vn < 0i64 { 0usize } else { vn as usize })
        if pv <= 0i64 { stderr_str("phase_h2: invalid --max-header-list\n"); return 2i32 }
        max_header_list = pv as usize
      } else if arg_eq(tmp, n, "--max-rst") {
        if ai + 1usize >= argc { stderr_str("phase_h2: --max-rst requires an integer\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, tmp)
        let pv: i64 = parse_u64_ascii(tmp, 0usize, if vn < 0i64 { 0usize } else { vn as usize })
        if pv < 0i64 { stderr_str("phase_h2: invalid --max-rst\n"); return 2i32 }
        max_rst = pv as usize
      } else if arg_eq(tmp, n, "--max-cont") {
        if ai + 1usize >= argc { stderr_str("phase_h2: --max-cont requires an integer\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, tmp)
        let pv: i64 = parse_u64_ascii(tmp, 0usize, if vn < 0i64 { 0usize } else { vn as usize })
        if pv < 0i64 { stderr_str("phase_h2: invalid --max-cont\n"); return 2i32 }
        max_cont = pv as usize
      } else if arg_eq(tmp, n, "--huffman") {
        if ai + 1usize >= argc { stderr_str("phase_h2: --huffman requires 0 or 1\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, tmp)
        let vnu: usize = if vn < 0i64 { 0usize } else { vn as usize }
        if arg_eq(tmp, vnu, "1") { use_huff = true }
        else if arg_eq(tmp, vnu, "0") { use_huff = false }
        else { stderr_str("phase_h2: --huffman must be 0 or 1\n"); return 2i32 }
      } else if n > 0usize && tmp[0usize] == 45u8 {
        stderr_str("phase_h2: unknown flag\n")
        return 2i32
      } else if cmd_len == 0usize {
        if n > 63usize { stderr_str("phase_h2: unknown command\n"); return 2i32 }
        for k in 0usize..n { cmd[k] = tmp[k] }
        cmd_len = n
      } else if in_len == 0usize {
        if n >= 4095usize { stderr_str("phase_h2: path too long\n"); return 2i32 }
        for k in 0usize..n { in_path[k] = tmp[k] }
        in_len = n
        in_path[in_len] = 0u8
      } else {
        stderr_str("phase_h2: unexpected positional argument\n")
        return 2i32
      }
      ai = ai + 1usize
    }

    if want_help || cmd_len == 0usize {
      print_help(color)
      return 0i32
    }

    // Initialize shared read-only RFC 7541 static table & Huffman nibble DFA
    let mut st_pool = alloc<u8>(STATIC_POOL_CAP) in mr
    let mut st_noff = alloc<usize>(STATIC_SLOTS) in mr
    let mut st_nlen = alloc<usize>(STATIC_SLOTS) in mr
    let mut st_voff = alloc<usize>(STATIC_SLOTS) in mr
    let mut st_vlen = alloc<usize>(STATIC_SLOTS) in mr
    let mut st_nhash = alloc<u64>(STATIC_SLOTS) in mr
    let mut st_phash = alloc<u64>(STATIC_SLOTS) in mr
    let mut st_name_ht = alloc<u8>(STATIC_HASH_CAP) in mr
    let mut st_pair_ht = alloc<u8>(STATIC_HASH_CAP) in mr
    let _st_used_b: usize = init_static_table(st_pool, st_noff, st_nlen, st_voff, st_vlen, st_nhash, st_phash)
    init_static_hash(st_pool, st_noff, st_nlen, st_nhash, st_phash, st_name_ht, st_pair_ht)

    let mut hcodes = alloc<u32>(HUFF_SYMS) in mr
    let mut hlens = alloc<u8>(HUFF_SYMS) in mr
    init_huff_codes(hcodes, hlens)
    let mut dfa = alloc<u32>(DFA_TABLE_LEN) in mr
    let mut dfa_accept = alloc<u8>(DFA_STATES) in mr
    init_huff_dfa(hcodes, hlens, dfa, dfa_accept)

    if arg_eq(cmd, cmd_len, "selftest") {
      return run_selftest(color, st_pool, st_noff, st_nlen, st_voff, st_vlen, st_nhash, st_phash, st_name_ht, st_pair_ht, hcodes, hlens, dfa, dfa_accept)
    }

    if arg_eq(cmd, cmd_len, "bench") {
      return run_bench(count, jobs, color, st_pool, st_noff, st_nlen, st_voff, st_vlen, st_nhash, st_phash, st_name_ht, st_pair_ht, hcodes, hlens, dfa, dfa_accept)
    }

    if arg_eq(cmd, cmd_len, "hpack-decode") || arg_eq(cmd, cmd_len, "hpack-encode") || arg_eq(cmd, cmd_len, "inspect") || arg_eq(cmd, cmd_len, "roundtrip") {
      let in_cap: usize = 524288usize
      let mut in_buf = alloc<u8>(in_cap) in mr
      let mut in_sz: usize = 0usize
      if has_hex {
        let dl: i64 = decode_hex_bytes(hex_buf, hex_len, in_buf, in_cap)
        if dl < 0i64 {
          stderr_str("phase_h2: invalid --hex payload\n")
          return 1i32
        }
        in_sz = dl as usize
      } else if in_len > 0usize {
        let rl: i64 = read_file_all(in_path, in_buf, in_cap)
        if rl < 0i64 {
          stderr_str("phase_h2: failed to read input file\n")
          return 1i32
        }
        in_sz = rl as usize
      } else {
        stderr_str("phase_h2: requires <file> or --hex <hex>\n")
        return 2i32
      }

      let dt_cap: usize = 2048usize
      let dt_mask: usize = 2047usize
      let dt_pcap: usize = 131072usize
      let mut ddt_meta = alloc<usize>(6usize) in mr
      let mut ddt_pool = alloc<u8>(dt_pcap) in mr
      let mut ddt_noff = alloc<usize>(dt_cap) in mr
      let mut ddt_nlen = alloc<usize>(dt_cap) in mr
      let mut ddt_voff = alloc<usize>(dt_cap) in mr
      let mut ddt_vlen = alloc<usize>(dt_cap) in mr
      let mut ddt_nhash = alloc<u64>(dt_cap) in mr
      let mut ddt_phash = alloc<u64>(dt_cap) in mr
      dyn_init(ddt_meta, table_size, table_size)

      let mut edt_meta = alloc<usize>(6usize) in mr
      let mut edt_pool = alloc<u8>(dt_pcap) in mr
      let mut edt_noff = alloc<usize>(dt_cap) in mr
      let mut edt_nlen = alloc<usize>(dt_cap) in mr
      let mut edt_voff = alloc<usize>(dt_cap) in mr
      let mut edt_vlen = alloc<usize>(dt_cap) in mr
      let mut edt_nhash = alloc<u64>(dt_cap) in mr
      let mut edt_phash = alloc<u64>(dt_cap) in mr
      dyn_init(edt_meta, table_size, table_size)

      let mut dec_tmp = alloc<usize>(3usize) in mr
      let mut hdr_pool = alloc<u8>(131072usize) in mr
      let mut hdr_meta = alloc<usize>(DEFAULT_MAX_HEADERS * 5usize) in mr

      if arg_eq(cmd, cmd_len, "hpack-decode") || arg_eq(cmd, cmd_len, "hpack-encode") {
        let hc: i32 = hpack_decode_block(
          in_buf, 0usize, in_sz, max_header_list, DEFAULT_MAX_HEADERS,
          st_pool, st_noff, st_nlen, st_voff, st_vlen,
          ddt_meta, ddt_pool, ddt_noff, ddt_nlen, ddt_voff, ddt_vlen, ddt_nhash, ddt_phash, dt_mask,
          dfa, dfa_accept, dec_tmp, hdr_pool, hdr_meta
        )
        if hc < 0i32 {
          stderr_str("phase_h2: REJECTED ")
          stderr_str(err_name(hc))
          stderr_str("\n")
          return 1i32
        }
        let hcu: usize = hc as usize
        let d1: u64 = hpack_headers_digest(hdr_pool, hdr_meta, hcu)
        if arg_eq(cmd, cmd_len, "hpack-decode") {
          stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;34;211;238m")
          stdout_str("HPACK OK"); stdout_esc(color, "[0m")
          stdout_str(" headers="); stdout_u64(hcu as u64)
          stdout_str(" dyn_size="); stdout_u64(ddt_meta[DT_CUR_SIZE] as u64)
          stdout_str(" digest="); stdout_hex_u64(d1)
          stdout_str("\n")
          for hi in 0usize..hcu {
            let hb: usize = hi * 5usize
            stdout_str("  ")
            stdout_slice(hdr_pool, hdr_meta[hb], hdr_meta[hb + 1usize])
            stdout_str(": ")
            stdout_slice(hdr_pool, hdr_meta[hb + 2usize], hdr_meta[hb + 3usize])
            if hdr_meta[hb + 4usize] != 0usize { stdout_str(" [never-indexed]") }
            stdout_str("\n")
          }
          return 0i32
        }
        let mut enc_out = alloc<u8>(131072usize) in mr
        let mut ep: usize = 0usize
        for hi in 0usize..hcu {
          let hb: usize = hi * 5usize
          let im: u8 = if hdr_meta[hb + 4usize] != 0usize { HPACK_IDX_NEVER } else { HPACK_IDX_INC }
          let np: i64 = hpack_encode_header_same(
            hdr_pool, hdr_meta[hb], hdr_meta[hb + 1usize],
            hdr_meta[hb + 2usize], hdr_meta[hb + 3usize],
            im, use_huff,
            st_pool, st_noff, st_nlen, st_voff, st_vlen, st_nhash, st_phash, st_name_ht, st_pair_ht,
            edt_meta, edt_pool, edt_noff, edt_nlen, edt_voff, edt_vlen, edt_nhash, edt_phash, dt_mask,
            hcodes, hlens, enc_out, ep, 131072usize
          )
          if np < 0i64 {
            stderr_str("phase_h2 hpack-encode: REJECTED ")
            stderr_str(err_name(np as i32)); stderr_str("\n")
            return 1i32
          }
          ep = np as usize
        }
        stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;56;189;248m")
        stdout_str("HPACK ENCODED"); stdout_esc(color, "[0m")
        stdout_str(" in_bytes="); stdout_u64(in_sz as u64)
        stdout_str(" out_bytes="); stdout_u64(ep as u64)
        stdout_str(" digest="); stdout_hex_u64(d1)
        stdout_str(" hex="); stdout_hex_bytes(enc_out, 0usize, ep)
        stdout_str("\n")
        return 0i32
      }

      // inspect or roundtrip
      let st_cap: usize = 512usize
      let st_mask: usize = 511usize
      let mut st_ids = alloc<u32>(st_cap) in mr
      let mut st_state = alloc<u8>(st_cap) in mr
      let mut st_win = alloc<u64>(st_cap) in mr
      let mut st_used = alloc<u8>(st_cap) in mr
      let mut hblock = alloc<u8>(DEFAULT_MAX_HBLOCK) in mr
      let mut reenc = alloc<u8>(in_cap) in mr
      let mut rfrag = alloc<u8>(DEFAULT_MAX_HBLOCK) in mr
      let mut rlen = alloc<usize>(1usize) in mr
      let mut stats1 = alloc<u64>(6usize) in mr
      let mut cfg = alloc<usize>(6usize) in mr
      cfg[0usize] = max_frame_size
      cfg[1usize] = max_header_list
      cfg[2usize] = DEFAULT_MAX_HEADERS
      cfg[3usize] = max_rst
      cfg[4usize] = max_cont
      cfg[5usize] = DEFAULT_MAX_HBLOCK

      let is_inspect: bool = arg_eq(cmd, cmd_len, "inspect")
      let rc1: i32 = h2_parse_stream(
        in_buf, in_sz, cfg, is_inspect, color, !is_inspect, use_huff,
        st_pool, st_noff, st_nlen, st_voff, st_vlen, st_nhash, st_phash, st_name_ht, st_pair_ht,
        hcodes, hlens, dfa, dfa_accept,
        ddt_meta, ddt_pool, ddt_noff, ddt_nlen, ddt_voff, ddt_vlen, ddt_nhash, ddt_phash, dt_mask,
        edt_meta, edt_pool, edt_noff, edt_nlen, edt_voff, edt_vlen, edt_nhash, edt_phash, dt_mask,
        st_ids, st_state, st_win, st_used, st_mask,
        hblock, dec_tmp, hdr_pool, hdr_meta, reenc, rfrag, rlen, stats1
      )
      if rc1 != H2_OK {
        stderr_str("phase_h2: REJECTED ")
        stderr_str(err_name(rc1))
        stderr_str("\n")
        return 1i32
      }
      if is_inspect {
        h2_print_stream_frames(in_buf, in_sz, color)
        stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;34;211;238m")
        stdout_str("H2 STREAM OK"); stdout_esc(color, "[0m")
        stdout_str(" bytes="); stdout_u64(in_sz as u64)
        stdout_str(" frames="); stdout_u64(stats1[1usize])
        stdout_str(" headers="); stdout_u64(stats1[2usize])
        stdout_str(" conts="); stdout_u64(stats1[3usize])
        stdout_str(" rsts="); stdout_u64(stats1[4usize])
        stdout_str(" dyn_size="); stdout_u64(stats1[5usize])
        stdout_str(" digest="); stdout_hex_u64(stats1[0usize])
        stdout_str("\n")
        return 0i32
      }

      // roundtrip re-parse verification
      let mut stats2 = alloc<u64>(6usize) in mr
      let mut rlen2 = alloc<usize>(1usize) in mr
      dyn_init(ddt_meta, table_size, table_size)
      let rc2: i32 = h2_parse_stream(
        reenc, rlen[0usize], cfg, false, false, false, use_huff,
        st_pool, st_noff, st_nlen, st_voff, st_vlen, st_nhash, st_phash, st_name_ht, st_pair_ht,
        hcodes, hlens, dfa, dfa_accept,
        ddt_meta, ddt_pool, ddt_noff, ddt_nlen, ddt_voff, ddt_vlen, ddt_nhash, ddt_phash, dt_mask,
        edt_meta, edt_pool, edt_noff, edt_nlen, edt_voff, edt_vlen, edt_nhash, edt_phash, dt_mask,
        st_ids, st_state, st_win, st_used, st_mask,
        hblock, dec_tmp, hdr_pool, hdr_meta, in_buf, rfrag, rlen2, stats2
      )
      if rc2 != H2_OK {
        stderr_str("phase_h2 roundtrip: REJECTED ")
        stderr_str(err_name(rc2))
        stderr_str("\n")
        return 1i32
      }
      if stats1[0usize] != stats2[0usize] {
        stderr_str("phase_h2 roundtrip: semantic digest mismatch\n")
        return 1i32
      }
      stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;34;211;238m")
      stdout_str("ROUNDTRIP OK"); stdout_esc(color, "[0m")
      stdout_str(" in_bytes="); stdout_u64(in_sz as u64)
      stdout_str(" out_bytes="); stdout_u64(rlen[0usize] as u64)
      stdout_str(" frames="); stdout_u64(stats2[1usize])
      stdout_str(" headers="); stdout_u64(stats2[2usize])
      stdout_str(" digest="); stdout_hex_u64(stats2[0usize])
      stdout_str("\n")
      return 0i32
    }

    stderr_str("phase_h2: unknown command (try --help)\n")
    2i32
  }
}
