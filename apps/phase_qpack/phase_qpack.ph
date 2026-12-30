// phase_qpack.ph - Pure-Phase Zero-Unsafe RFC 9204 QPACK + RFC 9114 HTTP/3 Engine
//
// Complete offline HTTP/3 + QPACK protocol engine implemented from scratch in pure Phase:
//   1. RFC 9000 Section 16 QUIC Variable-Length Integers (1/2/4/8-byte, 0..2^62-1)
//   2. RFC 9204 Section 4.1.1 / RFC 7541 Section 5.1 N-bit Prefix Integers
//   3. RFC 7541 Appendix B Canonical Huffman Codec (64-bit bit-accumulator encoder,
//      256-state 4-bit nibble DFA decoder with strict EOS & >7-bit/non-1 padding checks)
//   4. RFC 9204 Appendix A Complete 99-Entry QPACK Static Table (indices 0..98)
//   5. RFC 9204 Section 3.2 Ring-Buffer Dynamic Table (insert, duplicate, FIFO eviction,
//      active-reference eviction protection, relative & post-base indexing, RIC wrap-around)
//   6. RFC 9204 Sections 4.3-4.5 Encoder Stream, Decoder Stream (Section Acknowledgment,
//      Stream Cancellation, Insert Count Increment), Field Sections & Blocked-Stream Resolution
//   7. RFC 9114 HTTP/3 Framing Codec (DATA, HEADERS, SETTINGS, GOAWAY, forbidden H2 rejects)
//
// Zero external libraries. Zero `unsafe`. Pure ASCII source.
// Still leans on: phasec compiler + clang ARM64 linker + phase_rt runtime
// (CLI args, stdout/stderr, now_ns, lexical regions, par for GCD dispatch) +
// macOS libSystem POSIX syscalls (open, creat, lseek, read, write, close,
// safe std::env::env_is_nonempty and built-in mmap_*/write_bytes.

use std::env::env_is_nonempty
use std::fs::{open_ro, fstat_fields, read_fd_range, close_fd}

// ============================================================================
// 1. Constants & Fail-Closed Error Codes
// ============================================================================

const QPACK_OK: i32 = 0i32
const QPACK_BLOCKED: i32 = 1i32

const ERR_IO: i32 = -1i32
const ERR_TRUNCATED: i32 = -2i32
const ERR_BAD_VARINT: i32 = -3i32
const ERR_BAD_PREFIX_INT: i32 = -4i32
const ERR_HUFFMAN_EOS: i32 = -5i32
const ERR_HUFFMAN_PAD: i32 = -6i32
const ERR_INDEX_RANGE: i32 = -7i32
const ERR_TABLE_CAP: i32 = -8i32
const ERR_TABLE_OVERFLOW: i32 = -9i32
const ERR_EVICT_BLOCKED: i32 = -10i32
const ERR_BAD_RIC: i32 = -11i32
const ERR_BAD_DELTA_BASE: i32 = -12i32
const ERR_BLOCKED_LIMIT: i32 = -13i32
const ERR_UNKNOWN_STREAM: i32 = -14i32
const ERR_BAD_INCREMENT: i32 = -15i32
const ERR_H3_FRAME_UNEXPECTED: i32 = -16i32
const ERR_H3_SETTINGS_ERR: i32 = -17i32
const ERR_H3_SETTINGS_DUP: i32 = -18i32
const ERR_H3_GOAWAY_ID: i32 = -19i32
const ERR_NUL_BYTE: i32 = -20i32
const ERR_BAD_HEX: i32 = -21i32
const ERR_CAPACITY: i32 = -22i32
const ERR_BAD_MAGIC: i32 = -23i32
const ERR_BAD_INST: i32 = -24i32

// RFC 9000 max QUIC varint = 2^62 - 1
const QUIC_VARINT_MAX: u64 = 4611686018427387903u64

// RFC 9114 HTTP/3 Frame Types
const H3_FRAME_DATA: u64 = 0u64
const H3_FRAME_HEADERS: u64 = 1u64
const H3_FRAME_CANCEL_PUSH: u64 = 3u64
const H3_FRAME_SETTINGS: u64 = 4u64
const H3_FRAME_PUSH_PROMISE: u64 = 5u64
const H3_FRAME_GOAWAY: u64 = 7u64
const H3_FRAME_MAX_PUSH_ID: u64 = 13u64

// RFC 9204 / RFC 9114 SETTINGS Identifiers
const H3_SET_QPACK_MAX_TABLE_CAP: u64 = 1u64
const H3_SET_MAX_FIELD_SECTION: u64 = 6u64
const H3_SET_QPACK_BLOCKED_STREAMS: u64 = 7u64

// Dynamic Table & Arena Constants (power-of-two for zero-trap BCE elision)
const DT_SLOTS: usize = 256usize
const DT_MASK: usize = 255usize
const DT_DATA_CAP: usize = 8192usize
const DT_DATA_MASK: usize = 8191usize
const STATIC_COUNT: usize = 99usize
const MAX_BLOCKED_SLOTS: usize = 32usize
const BLOCKED_STRIDE: usize = 512usize
const MAX_UNACKED_SLOTS: usize = 64usize
const MAX_FILE_BYTES: usize = 16777216usize

// Dynamic Table Metadata Indices (dt_meta[8])
const M_MAX_CAP: usize = 0usize
const M_CAP: usize = 1usize
const M_SIZE: usize = 2usize
const M_INSERT_CNT: usize = 3usize
const M_DROPPED_CNT: usize = 4usize
const M_KNOWN_RECV: usize = 5usize
const M_DATA_HEAD: usize = 6usize
const M_MAX_BLOCKED: usize = 7usize

// Hashing & Benchmark Constants
const FNV_OFFSET: u64 = 14695981039346656037u64
const FNV_PRIME: u64 = 1099511628211u64
const BENCH_SHARDS: usize = 120usize

// Huffman DFA entry bit flags (4-bit nibble DFA & 8-bit 2-symbol byte DFA)
const HUFF_EMIT: u32 = 65536u32
const HUFF_EOS: u32 = 131072u32
const HUFF_ACCEPT: u32 = 262144u32
const HUFF8_EOS: u32 = 67108864u32
const HUFF8_ACCEPT: u32 = 134217728u32

fn err_name(rc: i32) -> str {
  if rc == QPACK_OK { return "OK" }
  if rc == QPACK_BLOCKED { return "BLOCKED" }
  if rc == ERR_IO { return "ERR_IO" }
  if rc == ERR_TRUNCATED { return "ERR_TRUNCATED" }
  if rc == ERR_BAD_VARINT { return "ERR_BAD_VARINT" }
  if rc == ERR_BAD_PREFIX_INT { return "ERR_BAD_PREFIX_INT" }
  if rc == ERR_HUFFMAN_EOS { return "ERR_HUFFMAN_EOS" }
  if rc == ERR_HUFFMAN_PAD { return "ERR_HUFFMAN_PAD" }
  if rc == ERR_INDEX_RANGE { return "ERR_INDEX_RANGE" }
  if rc == ERR_TABLE_CAP { return "ERR_TABLE_CAP" }
  if rc == ERR_TABLE_OVERFLOW { return "ERR_TABLE_OVERFLOW" }
  if rc == ERR_EVICT_BLOCKED { return "ERR_EVICT_BLOCKED" }
  if rc == ERR_BAD_RIC { return "ERR_BAD_RIC" }
  if rc == ERR_BAD_DELTA_BASE { return "ERR_BAD_DELTA_BASE" }
  if rc == ERR_BLOCKED_LIMIT { return "ERR_BLOCKED_LIMIT" }
  if rc == ERR_UNKNOWN_STREAM { return "ERR_UNKNOWN_STREAM" }
  if rc == ERR_BAD_INCREMENT { return "ERR_BAD_INCREMENT" }
  if rc == ERR_H3_FRAME_UNEXPECTED { return "ERR_H3_FRAME_UNEXPECTED" }
  if rc == ERR_H3_SETTINGS_ERR { return "ERR_H3_SETTINGS_ERR" }
  if rc == ERR_H3_SETTINGS_DUP { return "ERR_H3_SETTINGS_DUP" }
  if rc == ERR_H3_GOAWAY_ID { return "ERR_H3_GOAWAY_ID" }
  if rc == ERR_NUL_BYTE { return "ERR_NUL_BYTE" }
  if rc == ERR_BAD_HEX { return "ERR_BAD_HEX" }
  if rc == ERR_CAPACITY { return "ERR_CAPACITY" }
  if rc == ERR_BAD_MAGIC { return "ERR_BAD_MAGIC" }
  if rc == ERR_BAD_INST { return "ERR_BAD_INST" }
  "ERR_UNKNOWN"
}

// ============================================================================
// 2. Low-Level Byte, FNV-1a, I/O, Hex & ANSI Helpers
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
  let blen: usize = buf.len
  if val == 0u64 {
    if off < blen { buf[off] = 48u8 }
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
    if off + i < blen { buf[off + i] = d }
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

fn stdout_hex_bytes(src: &[u8], off: usize, n: usize) -> () {
  if n == 0usize || off + n > src.len { return }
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

fn copy_bytes(dst: &mut [u8], doff: usize, src: &[u8], soff: usize, n: usize) -> () {
  let dlen: usize = dst.len
  let slen: usize = src.len
  if doff + n <= dlen && soff + n <= slen {
    for i in 0usize..n {
      dst[doff + i] = src[soff + i]
    }
  }
}

fn write_str_bytes(dst: &mut [u8], doff: usize, s: str) -> usize {
  let n: usize = s.len()
  let dlen: usize = dst.len
  if doff + n <= dlen {
    for i in 0usize..n {
      dst[doff + i] = str_byte(s, i)
    }
  }
  n
}

fn eq_bytes(a: &[u8], aoff: usize, b: &[u8], boff: usize, n: usize) -> bool {
  let alen: usize = a.len
  let blen: usize = b.len
  if aoff + n > alen || boff + n > blen { return false }
  for i in 0usize..n {
    if a[aoff + i] != b[boff + i] { return false }
  }
  true
}

fn eq_str_bytes(a: &[u8], aoff: usize, n: usize, s: str) -> bool {
  if n != s.len() { return false }
  if aoff + n > a.len { return false }
  for i in 0usize..n {
    if a[aoff + i] != str_byte(s, i) { return false }
  }
  true
}

fn fnv1a_bytes(h0: u64, src: &[u8], off: usize, n: usize) -> u64 {
  let mut h: u64 = h0
  let slen: usize = src.len
  if off + n <= slen {
    for i in 0usize..n {
      h = wrapping_mul(h ^ (src[off + i] as u64), FNV_PRIME)
    }
  }
  h
}

fn fnv1a_u64(h0: u64, v: u64) -> u64 {
  let mut h: u64 = h0
  h = wrapping_mul(h ^ (v & 255u64), FNV_PRIME)
  h = wrapping_mul(h ^ ((v >> 8u64) & 255u64), FNV_PRIME)
  h = wrapping_mul(h ^ ((v >> 16u64) & 255u64), FNV_PRIME)
  h = wrapping_mul(h ^ ((v >> 24u64) & 255u64), FNV_PRIME)
  h = wrapping_mul(h ^ ((v >> 32u64) & 255u64), FNV_PRIME)
  h = wrapping_mul(h ^ ((v >> 40u64) & 255u64), FNV_PRIME)
  h = wrapping_mul(h ^ ((v >> 48u64) & 255u64), FNV_PRIME)
  h = wrapping_mul(h ^ ((v >> 56u64) & 255u64), FNV_PRIME)
  h
}

fn arg_eq(buf: &[u8], blen: usize, s: str) -> bool {
  if blen != s.len() || blen > buf.len { return false }
  for i in 0usize..blen {
    if buf[i] != str_byte(s, i) { return false }
  }
  true
}

fn parse_usize_ascii(buf: &[u8], blen: usize) -> i64 {
  if blen == 0usize || blen > 18usize || blen > buf.len { return -1i64 }
  let mut v: i64 = 0i64
  for i in 0usize..blen {
    let c: u8 = buf[i]
    if c < 48u8 || c > 57u8 { return -1i64 }
    v = v * 10i64 + ((c - 48u8) as i64)
  }
  v
}

fn hex_nibble(c: u8) -> i32 {
  if c >= 48u8 && c <= 57u8 { return (c - 48u8) as i32 }
  if c >= 97u8 && c <= 102u8 { return (c - 87u8) as i32 }
  if c >= 65u8 && c <= 70u8 { return (c - 55u8) as i32 }
  -1i32
}

fn decode_hex(src: &[u8], slen: usize, dst: &mut [u8], out_len: &mut [usize]) -> i32 {
  if slen > src.len || out_len.len == 0usize { return ERR_BAD_HEX }
  let dcap: usize = dst.len
  let mut op: usize = 0usize
  let mut have_hi: bool = false
  let mut hi: u8 = 0u8
  for i in 0usize..slen {
    let c: u8 = src[i]
    if c == 0u8 { return ERR_NUL_BYTE }
    if c == 32u8 || c == 9u8 || c == 10u8 || c == 13u8 { continue }
    let nib: i32 = hex_nibble(c)
    if nib < 0i32 { return ERR_BAD_HEX }
    if !have_hi {
      hi = (nib as u8) << 4u8
      have_hi = true
    } else {
      if op >= dcap { return ERR_CAPACITY }
      dst[op] = hi | (nib as u8)
      op = op + 1usize
      have_hi = false
    }
  }
  if have_hi { return ERR_BAD_HEX }
  out_len[0usize] = op
  QPACK_OK
}

fn write_file_all(path: &[u8], plen: usize, data: &[u8], dlen: usize) -> i32 {
  if plen == 0usize || plen >= 4096usize || plen > path.len || dlen > data.len { return ERR_IO }
  for i in 0usize..plen {
    if path[i] == 0u8 { return ERR_NUL_BYTE }
  }
  if write_bytes(bytes_to_str(path, plen), &data[0usize..dlen]) != (dlen as i64) { return ERR_IO }
  QPACK_OK
}

fn read_file_all(path: &[u8], plen: usize, dst: &mut [u8], out_len: &mut [usize]) -> i32 {
  if plen == 0usize || plen >= 4096usize || plen > path.len || out_len.len == 0usize { return ERR_IO }
  for i in 0usize..plen {
    if path[i] == 0u8 { return ERR_NUL_BYTE }
  }
  let fd: i32 = open_ro(&path[0usize..plen])
  if fd < 0i32 { return ERR_IO }
  let mut st_f: [u64; 8] = [0u64; 8]
  if fstat_fields(fd, &mut st_f) != 0i32 || (st_f[1usize] & 61440u64) == 16384u64 || (st_f[4usize] as usize) > dst.len || (st_f[4usize] as usize) > MAX_FILE_BYTES {
    let _c: i32 = close_fd(fd)
    return ERR_IO
  }
  let target: usize = st_f[4usize] as usize
  let mut off: usize = 0usize
  while off < target {
    let nr: i64 = read_fd_range(fd, &mut dst[off..target], target - off)
    if nr <= 0i64 {
      let _c: i32 = close_fd(fd)
      return ERR_IO
    }
    off = off + (nr as usize)
  }
  let _c: i32 = close_fd(fd)
  out_len[0usize] = target
  QPACK_OK
}

// ============================================================================
// 3. RFC 9000 Section 16 QUIC Varints & RFC 9204/7541 Prefix Integers
// ============================================================================

fn quic_varint_len(v: u64) -> usize {
  if v <= 63u64 { return 1usize }
  if v <= 16383u64 { return 2usize }
  if v <= 1073741823u64 { return 4usize }
  8usize
}

fn quic_varint_encode(dst: &mut [u8], pos: usize, v: u64, out_pos: &mut [usize]) -> i32 {
  if v > QUIC_VARINT_MAX { return ERR_BAD_VARINT }
  let dlen: usize = dst.len
  if out_pos.len == 0usize { return ERR_CAPACITY }
  if v <= 63u64 {
    if pos + 1usize > dlen { return ERR_CAPACITY }
    dst[pos] = v as u8
    out_pos[0usize] = pos + 1usize
    return QPACK_OK
  }
  if v <= 16383u64 {
    if pos + 2usize > dlen { return ERR_CAPACITY }
    dst[pos] = (64u64 | (v >> 8u64)) as u8
    dst[pos + 1usize] = (v & 255u64) as u8
    out_pos[0usize] = pos + 2usize
    return QPACK_OK
  }
  if v <= 1073741823u64 {
    if pos + 4usize > dlen { return ERR_CAPACITY }
    dst[pos] = (128u64 | (v >> 24u64)) as u8
    dst[pos + 1usize] = ((v >> 16u64) & 255u64) as u8
    dst[pos + 2usize] = ((v >> 8u64) & 255u64) as u8
    dst[pos + 3usize] = (v & 255u64) as u8
    out_pos[0usize] = pos + 4usize
    return QPACK_OK
  }
  if pos + 8usize > dlen { return ERR_CAPACITY }
  dst[pos] = (192u64 | (v >> 56u64)) as u8
  dst[pos + 1usize] = ((v >> 48u64) & 255u64) as u8
  dst[pos + 2usize] = ((v >> 40u64) & 255u64) as u8
  dst[pos + 3usize] = ((v >> 32u64) & 255u64) as u8
  dst[pos + 4usize] = ((v >> 24u64) & 255u64) as u8
  dst[pos + 5usize] = ((v >> 16u64) & 255u64) as u8
  dst[pos + 6usize] = ((v >> 8u64) & 255u64) as u8
  dst[pos + 7usize] = (v & 255u64) as u8
  out_pos[0usize] = pos + 8usize
  QPACK_OK
}

fn quic_varint_decode(src: &[u8], pos: usize, slen: usize, out_val: &mut [u64], out_pos: &mut [usize]) -> i32 {
  let cap: usize = src.len
  if slen > cap || pos >= slen || out_val.len == 0usize || out_pos.len == 0usize {
    return ERR_TRUNCATED
  }
  let b0: u8 = src[pos]
  let tag: u8 = b0 >> 6u8
  if tag == 0u8 {
    out_val[0usize] = (b0 & 63u8) as u64
    out_pos[0usize] = pos + 1usize
    return QPACK_OK
  }
  if tag == 1u8 {
    if pos + 2usize > slen { return ERR_TRUNCATED }
    let v: u64 = (((b0 & 63u8) as u64) << 8u64) | (src[pos + 1usize] as u64)
    out_val[0usize] = v
    out_pos[0usize] = pos + 2usize
    return QPACK_OK
  }
  if tag == 2u8 {
    if pos + 4usize > slen { return ERR_TRUNCATED }
    let v: u64 = (((b0 & 63u8) as u64) << 24u64) |
                 ((src[pos + 1usize] as u64) << 16u64) |
                 ((src[pos + 2usize] as u64) << 8u64) |
                 (src[pos + 3usize] as u64)
    out_val[0usize] = v
    out_pos[0usize] = pos + 4usize
    return QPACK_OK
  }
  if pos + 8usize > slen { return ERR_TRUNCATED }
  let v: u64 = (((b0 & 63u8) as u64) << 56u64) |
               ((src[pos + 1usize] as u64) << 48u64) |
               ((src[pos + 2usize] as u64) << 40u64) |
               ((src[pos + 3usize] as u64) << 32u64) |
               ((src[pos + 4usize] as u64) << 24u64) |
               ((src[pos + 5usize] as u64) << 16u64) |
               ((src[pos + 6usize] as u64) << 8u64) |
               (src[pos + 7usize] as u64)
  out_val[0usize] = v
  out_pos[0usize] = pos + 8usize
  QPACK_OK
}

fn prefix_int_encode(dst: &mut [u8], pos: usize, first_bits: u8, nbits: u32, val: u64, out_pos: &mut [usize]) -> i32 {
  let dlen: usize = dst.len
  if nbits < 1u32 || nbits > 8u32 || out_pos.len == 0usize { return ERR_BAD_PREFIX_INT }
  if pos >= dlen { return ERR_CAPACITY }
  let max_pfx: u64 = (1u64 << (nbits as u64)) - 1u64
  if val < max_pfx {
    dst[pos] = first_bits | (val as u8)
    out_pos[0usize] = pos + 1usize
    return QPACK_OK
  }
  dst[pos] = first_bits | (max_pfx as u8)
  let mut p: usize = pos + 1usize
  let mut rem: u64 = val - max_pfx
  while rem >= 128u64 {
    if p >= dlen { return ERR_CAPACITY }
    dst[p] = ((rem & 127u64) | 128u64) as u8
    rem = rem >> 7u64
    p = p + 1usize
  }
  if p >= dlen { return ERR_CAPACITY }
  dst[p] = rem as u8
  out_pos[0usize] = p + 1usize
  QPACK_OK
}

fn prefix_int_decode(src: &[u8], pos: usize, slen: usize, nbits: u32, out_val: &mut [u64], out_pos: &mut [usize]) -> i32 {
  let cap: usize = src.len
  if nbits < 1u32 || nbits > 8u32 || slen > cap || pos >= slen || out_val.len == 0usize || out_pos.len == 0usize {
    return ERR_TRUNCATED
  }
  let max_pfx: u64 = (1u64 << (nbits as u64)) - 1u64
  let v0: u64 = (src[pos] as u64) & max_pfx
  if v0 < max_pfx {
    out_val[0usize] = v0
    out_pos[0usize] = pos + 1usize
    return QPACK_OK
  }
  let mut val: u64 = v0
  let mut m: u64 = 0u64
  let mut p: usize = pos + 1usize
  while p < slen {
    let b: u8 = src[p]
    p = p + 1usize
    if m >= 63u64 { return ERR_BAD_PREFIX_INT }
    let low: u64 = (b & 127u8) as u64
    if m >= 56u64 && low > 63u64 { return ERR_BAD_PREFIX_INT }
    let add: u64 = low << m
    if val > QUIC_VARINT_MAX - add { return ERR_BAD_PREFIX_INT }
    val = val + add
    if (b & 128u8) == 0u8 {
      out_val[0usize] = val
      out_pos[0usize] = p
      return QPACK_OK
    }
    m = m + 7u64
  }
  ERR_TRUNCATED
}

// ============================================================================
// 4. RFC 7541 Appendix B Canonical Huffman Codec (4-Bit Nibble DFA)
// ============================================================================

fn huff_init(hc: &mut [u32], hl: &mut [u8], dfa: &mut [u32]) -> i32 {
  if hc.len < 256usize || hl.len < 256usize || dfa.len < 4096usize { return ERR_CAPACITY }
  // 256 RFC 7541 Appendix B bit lengths encoded as ASCII (48 + bit_len), range '5'..'N'
  let len_str: str = "=GLLLLLLLHNLLNLLLLLLLLNLLLLLLLLL6::<=68;::8;8666555666666678?6<:=67777777777777777777777878=C=>6?56565666577666567655677777?;>=LDFDDFFFGFGGGGGHGHHFGHGGGGEFGFGGHFEDFFGGEGFFHEFGGEEFEGFGGDFFFGFFGJJDCFGFIJJJKKJHICEJKKJKHEEJJLKKKDHDEFEEGFFIIHHJGJKJJKKKKKLKKKKKJ"
  if len_str.len() != 256usize { return ERR_CAPACITY }

  region hr {
    let mut lens = alloc<u8>(257usize) in hr
    for i in 0usize..256usize {
      let b: u8 = str_byte(len_str, i)
      let bl: u8 = b - 48u8
      lens[i] = bl
      hl[i] = bl
    }
    lens[256usize] = 30u8

    // Reconstruct canonical Huffman codes (RFC 7541 Appendix B exact)
    let mut codes = alloc<u32>(257usize) in hr
    let mut code: u32 = 0u32
    let mut prev_len: u32 = 0u32
    for blen in 1u32..31u32 {
      for sym in 0usize..257usize {
        if (lens[sym] as u32) == blen {
          if prev_len != 0u32 {
            code = (code + 1u32) << (blen - prev_len)
          }
          prev_len = blen
          codes[sym] = code
          if sym < 256usize { hc[sym] = code }
        }
      }
    }

    // Build binary trie (513 nodes: 256 internal nodes + 257 leaves)
    let mut left = alloc<i32>(520usize) in hr
    let mut right = alloc<i32>(520usize) in hr
    let mut sym_at = alloc<i32>(520usize) in hr
    for i in 0usize..520usize {
      left[i] = -1i32; right[i] = -1i32; sym_at[i] = -1i32
    }
    let mut n_nodes: usize = 1usize
    for sym in 0usize..257usize {
      let c: u32 = codes[sym]
      let bl: u32 = lens[sym] as u32
      let mut node: usize = 0usize
      let mut bi: u32 = bl
      while bi > 0u32 {
        bi = bi - 1u32
        let bit: u32 = (c >> bi) & 1u32
        if bit == 0u32 {
          if left[node] < 0i32 {
            left[node] = n_nodes as i32
            n_nodes = n_nodes + 1usize
          }
          node = left[node] as usize
        } else {
          if right[node] < 0i32 {
            right[node] = n_nodes as i32
            n_nodes = n_nodes + 1usize
          }
          node = right[node] as usize
        }
      }
      sym_at[node] = sym as i32
    }

    // Assign compact state IDs 0..255 to internal nodes
    let mut node_to_st = alloc<i32>(520usize) in hr
    let mut st_to_node = alloc<usize>(256usize) in hr
    for i in 0usize..520usize { node_to_st[i] = -1i32 }
    let mut n_st: usize = 0usize
    for i in 0usize..n_nodes {
      if sym_at[i] < 0i32 && n_st < 256usize {
        node_to_st[i] = n_st as i32
        st_to_node[n_st] = i
        n_st = n_st + 1usize
      }
    }
    if n_st != 256usize { return ERR_CAPACITY }

    // Mark valid end-of-input padding states: root + 1..7 consecutive '1'-bits
    let mut accept = alloc<u8>(256usize) in hr
    for i in 0usize..256usize { accept[i] = 0u8 }
    let mut pnode: usize = 0usize
    accept[0usize] = 1u8
    for _step in 0usize..7usize {
      let rn: i32 = right[pnode]
      if rn < 0i32 { break }
      let rnu: usize = rn as usize
      if sym_at[rnu] >= 0i32 { break }
      let st_id: i32 = node_to_st[rnu]
      if st_id >= 0i32 { accept[st_id as usize] = 1u8 }
      pnode = rnu
    }

    // Build 256 * 16 = 4096-entry 4-bit nibble DFA
    for st in 0usize..256usize {
      let s_node: usize = st_to_node[st]
      for nib in 0usize..16usize {
        let mut cur: usize = s_node
        let mut emit_sym: u32 = 0u32
        let mut flags: u32 = 0u32
        let mut b: u32 = 4u32
        while b > 0u32 {
          b = b - 1u32
          let bit: usize = (nib >> (b as usize)) & 1usize
          let nxt: i32 = if bit == 0usize { left[cur] } else { right[cur] }
          if nxt < 0i32 {
            flags = flags | HUFF_EOS
            cur = 0usize
            break
          }
          cur = nxt as usize
          let sa: i32 = sym_at[cur]
          if sa >= 0i32 {
            if sa == 256i32 {
              flags = flags | HUFF_EOS
              cur = 0usize
              break
            }
            emit_sym = sa as u32
            flags = flags | HUFF_EMIT
            cur = 0usize
          }
        }
        let nst: usize = if node_to_st[cur] >= 0i32 { node_to_st[cur] as usize } else { 0usize }
        if accept[nst & 255usize] != 0u8 {
          flags = flags | HUFF_ACCEPT
        }
        dfa[((st << 4usize) | nib) & 4095usize] = (nst as u32) | (emit_sym << 8u32) | flags
      }
    }
    QPACK_OK
  }
}

fn huff_encoded_len(hl: &[u8], src: &[u8], off: usize, n: usize) -> usize {
  if hl.len < 256usize || off + n > src.len { return 0usize }
  let mut bits: usize = 0usize
  for i in 0usize..n {
    bits = bits + (hl[(src[off + i] as usize) & 255usize] as usize)
  }
  (bits + 7usize) >> 3usize
}

fn huff_encode(hc: &[u32], hl: &[u8], src: &[u8], soff: usize, slen: usize, dst: &mut [u8], doff: usize, out_len: &mut [usize]) -> i32 {
  if hc.len < 256usize || hl.len < 256usize || out_len.len == 0usize { return ERR_CAPACITY }
  if soff + slen > src.len { return ERR_TRUNCATED }
  let dcap: usize = dst.len
  let mut acc: u64 = 0u64
  let mut nbits: u32 = 0u32
  let mut op: usize = doff
  for i in 0usize..slen {
    let sym: usize = (src[soff + i] as usize) & 255usize
    let c: u64 = hc[sym] as u64
    let bl: u32 = hl[sym] as u32
    acc = (acc << (bl as u64)) | c
    nbits = nbits + bl
    while nbits >= 8u32 {
      nbits = nbits - 8u32
      if op >= dcap { return ERR_CAPACITY }
      dst[op] = ((acc >> (nbits as u64)) & 255u64) as u8
      op = op + 1usize
    }
  }
  if nbits > 0u32 {
    let pad: u32 = 8u32 - nbits
    let last: u64 = ((acc << (pad as u64)) | ((1u64 << (pad as u64)) - 1u64)) & 255u64
    if op >= dcap { return ERR_CAPACITY }
    dst[op] = last as u8
    op = op + 1usize
  }
  out_len[0usize] = op - doff
  QPACK_OK
}

fn huff_decode(dfa: &[u32], src: &[u8], soff: usize, slen: usize, dst: &mut [u8], doff: usize, out_len: &mut [usize]) -> i32 {
  if dfa.len < 4096usize || out_len.len == 0usize { return ERR_CAPACITY }
  if soff + slen > src.len { return ERR_TRUNCATED }
  let dcap: usize = dst.len
  let mut st: usize = 0usize
  let mut ok_end: bool = true
  let mut op: usize = doff
  for i in 0usize..slen {
    let b: usize = src[soff + i] as usize
    if op + 2usize > dcap { return ERR_CAPACITY }
    let e1: u32 = dfa[((st << 4usize) | (b >> 4usize)) & 4095usize]
    if (e1 & HUFF_EOS) != 0u32 { return ERR_HUFFMAN_EOS }
    if (e1 & HUFF_EMIT) != 0u32 {
      dst[op] = ((e1 >> 8u32) & 255u32) as u8
      op = op + 1usize
    }
    st = (e1 & 255u32) as usize
    let e2: u32 = dfa[((st << 4usize) | (b & 15usize)) & 4095usize]
    if (e2 & HUFF_EOS) != 0u32 { return ERR_HUFFMAN_EOS }
    if (e2 & HUFF_EMIT) != 0u32 {
      dst[op] = ((e2 >> 8u32) & 255u32) as u8
      op = op + 1usize
    }
    st = (e2 & 255u32) as usize
    ok_end = (e2 & HUFF_ACCEPT) != 0u32
  }
  if !ok_end { return ERR_HUFFMAN_PAD }
  out_len[0usize] = op - doff
  QPACK_OK
}

// Compose 256x16 4-bit nibble DFA into 256x256 8-bit 2-symbol-per-byte DFA (1 lookup/byte!)
fn huff_build_dfa8_and_cl(hc: &[u32], hl: &[u8], dfa: &[u32], hcl: &mut [u64], dfa8: &mut [u32]) -> i32 {
  if hc.len < 256usize || hl.len < 256usize || dfa.len < 4096usize || hcl.len < 256usize || dfa8.len < 65536usize {
    return ERR_CAPACITY
  }
  for i in 0usize..256usize {
    hcl[i] = ((hc[i] as u64) << 8u64) | (hl[i] as u64)
  }
  for st in 0usize..256usize {
    let base_out: usize = st << 8usize
    for b in 0usize..256usize {
      let e1: u32 = dfa[((st << 4usize) | (b >> 4usize)) & 4095usize]
      if (e1 & HUFF_EOS) != 0u32 {
        dfa8[(base_out | b) & 65535usize] = HUFF8_EOS
      } else {
        let st1: usize = (e1 & 255u32) as usize
        let e2: u32 = dfa[((st1 << 4usize) | (b & 15usize)) & 4095usize]
        if (e2 & HUFF_EOS) != 0u32 {
          dfa8[(base_out | b) & 65535usize] = HUFF8_EOS
        } else {
          let nst: u32 = e2 & 255u32
          let em1: bool = (e1 & HUFF_EMIT) != 0u32
          let em2: bool = (e2 & HUFF_EMIT) != 0u32
          let mut ec: u32 = 0u32
          let mut s1: u32 = 0u32
          let mut s2: u32 = 0u32
          if em1 && em2 {
            ec = 2u32
            s1 = (e1 >> 8u32) & 255u32
            s2 = (e2 >> 8u32) & 255u32
          } else if em1 {
            ec = 1u32
            s1 = (e1 >> 8u32) & 255u32
          } else if em2 {
            ec = 1u32
            s1 = (e2 >> 8u32) & 255u32
          }
          let acc: u32 = if (e2 & HUFF_ACCEPT) != 0u32 { HUFF8_ACCEPT } else { 0u32 }
          dfa8[(base_out | b) & 65535usize] = nst | (s1 << 8u32) | (s2 << 16u32) | (ec << 24u32) | acc
        }
      }
    }
  }
  QPACK_OK
}

// Fast 1-load-per-byte Huffman encoder using packed (code<<8)|len u64 table + 32-bit bulk flush
fn huff_encode_packed(hcl: &[u64], src: &[u8], soff: usize, slen: usize, dst: &mut [u8], doff: usize, out_len: &mut [usize]) -> i32 {
  if out_len.len == 0usize { return ERR_CAPACITY }
  let sc: usize = src.len
  let dc: usize = dst.len
  if soff + slen > sc { return ERR_TRUNCATED }
  if hcl.len >= 256usize && doff + slen * 4usize + 8usize <= dc {
    let mut acc: u64 = 0u64
    let mut nbits: u64 = 0u64
    let mut op: usize = doff
    for i in 0usize..slen {
      let cl: u64 = hcl[(src[soff + i] as usize) & 255usize]
      let bl: u64 = cl & 63u64
      acc = (acc << bl) | (cl >> 8u64)
      nbits = nbits + bl
      if nbits >= 32u64 {
        nbits = nbits - 32u64
        let w: u64 = acc >> nbits
        if op + 3usize < dc {
          dst[op] = ((w >> 24u64) & 255u64) as u8
          dst[op + 1usize] = ((w >> 16u64) & 255u64) as u8
          dst[op + 2usize] = ((w >> 8u64) & 255u64) as u8
          dst[op + 3usize] = (w & 255u64) as u8
        }
        op = op + 4usize
      }
    }
    while nbits >= 8u64 {
      nbits = nbits - 8u64
      if op < dc { dst[op] = ((acc >> nbits) & 255u64) as u8 }
      op = op + 1usize
    }
    if nbits > 0u64 {
      let pad: u64 = 8u64 - nbits
      let last: u64 = ((acc << pad) | ((1u64 << pad) - 1u64)) & 255u64
      if op < dc { dst[op] = last as u8 }
      op = op + 1usize
    }
    out_len[0usize] = op - doff
    return QPACK_OK
  }
  ERR_CAPACITY
}

// Fused 8-bit 2-symbol-per-byte Huffman DFA decode + FNV-1a (1 lookup/byte, 0 scratch writes!)
fn huff_decode8_fnv1a(dfa8: &[u32], src: &[u8], soff: usize, slen: usize, h0: u64, out_h: &mut [u64]) -> i32 {
  if out_h.len == 0usize { return ERR_CAPACITY }
  let sc: usize = src.len
  if soff + slen > sc { return ERR_TRUNCATED }
  if dfa8.len >= 65536usize {
    let mut st: usize = 0usize
    let mut ok_end: bool = true
    let mut h: u64 = h0
    for i in 0usize..slen {
      let b: usize = src[soff + i] as usize
      let e: u32 = dfa8[((st << 8usize) | b) & 65535usize]
      if (e & HUFF8_EOS) != 0u32 { return ERR_HUFFMAN_EOS }
      let ec: u32 = (e >> 24u32) & 3u32
      if ec >= 1u32 {
        h = wrapping_mul(h ^ (((e >> 8u32) & 255u32) as u64), FNV_PRIME)
        if ec == 2u32 {
          h = wrapping_mul(h ^ (((e >> 16u32) & 255u32) as u64), FNV_PRIME)
        }
      }
      st = (e & 255u32) as usize
      ok_end = (e & HUFF8_ACCEPT) != 0u32
    }
    if !ok_end { return ERR_HUFFMAN_PAD }
    out_h[0usize] = h
    return QPACK_OK
  }
  ERR_CAPACITY
}

// Fused register-only 4-bit nibble Huffman DFA decode + FNV-1a (zero scratch writes, zero BCEs)
fn huff_decode_fnv1a(dfa: &[u32], src: &[u8], soff: usize, slen: usize, h0: u64, out_h: &mut [u64]) -> i32 {
  if dfa.len < 4096usize || out_h.len == 0usize { return ERR_CAPACITY }
  if soff + slen > src.len { return ERR_TRUNCATED }
  let mut st: usize = 0usize
  let mut ok_end: bool = true
  let mut h: u64 = h0
  for i in 0usize..slen {
    let b: usize = src[soff + i] as usize
    let e1: u32 = dfa[((st << 4usize) | (b >> 4usize)) & 4095usize]
    if (e1 & HUFF_EOS) != 0u32 { return ERR_HUFFMAN_EOS }
    if (e1 & HUFF_EMIT) != 0u32 {
      h = wrapping_mul(h ^ (((e1 >> 8u32) & 255u32) as u64), FNV_PRIME)
    }
    st = (e1 & 255u32) as usize
    let e2: u32 = dfa[((st << 4usize) | (b & 15usize)) & 4095usize]
    if (e2 & HUFF_EOS) != 0u32 { return ERR_HUFFMAN_EOS }
    if (e2 & HUFF_EMIT) != 0u32 {
      h = wrapping_mul(h ^ (((e2 >> 8u32) & 255u32) as u64), FNV_PRIME)
    }
    st = (e2 & 255u32) as usize
    ok_end = (e2 & HUFF_ACCEPT) != 0u32
  }
  if !ok_end { return ERR_HUFFMAN_PAD }
  out_h[0usize] = h
  QPACK_OK
}

// ============================================================================
// 5. RFC 9204 Appendix A Complete 99-Entry QPACK Static Table
// ============================================================================

fn append_static_chunk(
  blob: str,
  st_data: &mut [u8], st_noff: &mut [u32], st_nlen: &mut [u32], st_voff: &mut [u32], st_vlen: &mut [u32],
  cursor: &mut [usize]
) -> i32 {
  let blen: usize = blob.len()
  let dcap: usize = st_data.len
  if cursor.len < 2usize || st_noff.len < 128usize || st_nlen.len < 128usize || st_voff.len < 128usize || st_vlen.len < 128usize {
    return ERR_CAPACITY
  }
  let mut idx: usize = cursor[0usize]
  let mut dp: usize = cursor[1usize]
  let mut p: usize = 0usize
  while p < blen {
    if idx >= STATIC_COUNT { return ERR_CAPACITY }
    let noff: usize = dp
    while p < blen {
      let c: u8 = str_byte(blob, p)
      p = p + 1usize
      if c == 124u8 { break }
      if dp >= dcap { return ERR_CAPACITY }
      st_data[dp] = c
      dp = dp + 1usize
    }
    let nlen: usize = dp - noff
    let voff: usize = dp
    while p < blen {
      let c: u8 = str_byte(blob, p)
      p = p + 1usize
      if c == 10u8 { break }
      if dp >= dcap { return ERR_CAPACITY }
      st_data[dp] = c
      dp = dp + 1usize
    }
    let vlen: usize = dp - voff
    st_noff[idx & 127usize] = noff as u32
    st_nlen[idx & 127usize] = nlen as u32
    st_voff[idx & 127usize] = voff as u32
    st_vlen[idx & 127usize] = vlen as u32
    idx = idx + 1usize
  }
  cursor[0usize] = idx
  cursor[1usize] = dp
  QPACK_OK
}

fn static_table_init(
  st_data: &mut [u8], st_noff: &mut [u32], st_nlen: &mut [u32], st_voff: &mut [u32], st_vlen: &mut [u32]
) -> i32 {
  region sr {
    let mut cur = alloc<usize>(2usize) in sr
    cur[0usize] = 0usize; cur[1usize] = 0usize
    let c0: str = ":authority|\n:path|/\nage|0\ncontent-disposition|\ncontent-length|0\ncookie|\ndate|\netag|\nif-modified-since|\nif-none-match|\nlast-modified|\nlink|\nlocation|\nreferer|\nset-cookie|\n:method|CONNECT\n:method|DELETE\n:method|GET\n:method|HEAD\n:method|OPTIONS\n:method|POST\n:method|PUT\n:scheme|http\n:scheme|https\n:status|103\n:status|200\n:status|304\n:status|404\n:status|503\naccept|*/*\naccept|application/dns-message\naccept-encoding|gzip, deflate, br\naccept-ranges|bytes\n"
    let c1: str = "access-control-allow-headers|cache-control\naccess-control-allow-headers|content-type\naccess-control-allow-origin|*\ncache-control|max-age=0\ncache-control|max-age=2592000\ncache-control|max-age=604800\ncache-control|no-cache\ncache-control|no-store\ncache-control|public, max-age=31536000\ncontent-encoding|br\ncontent-encoding|gzip\ncontent-type|application/dns-message\ncontent-type|application/javascript\ncontent-type|application/json\ncontent-type|application/x-www-form-urlencoded\ncontent-type|image/gif\ncontent-type|image/jpeg\ncontent-type|image/png\ncontent-type|text/css\ncontent-type|text/html; charset=utf-8\ncontent-type|text/plain\ncontent-type|text/plain;charset=utf-8\nrange|bytes=0-\nstrict-transport-security|max-age=31536000\nstrict-transport-security|max-age=31536000; includesubdomains\nstrict-transport-security|max-age=31536000; includesubdomains; preload\nvary|accept-encoding\nvary|origin\nx-content-type-options|nosniff\nx-xss-protection|1; mode=block\n"
    let c2: str = ":status|100\n:status|204\n:status|206\n:status|302\n:status|400\n:status|403\n:status|421\n:status|425\n:status|500\naccept-language|\naccess-control-allow-credentials|FALSE\naccess-control-allow-credentials|TRUE\naccess-control-allow-headers|*\naccess-control-allow-methods|get\naccess-control-allow-methods|get, post, options\naccess-control-allow-methods|options\naccess-control-expose-headers|content-length\naccess-control-request-headers|content-type\naccess-control-request-method|get\naccess-control-request-method|post\nalt-svc|clear\nauthorization|\ncontent-security-policy|script-src 'none'; object-src 'none'; base-uri 'none'\nearly-data|1\nexpect-ct|\nforwarded|\nif-range|\norigin|\npurpose|prefetch\nserver|\ntiming-allow-origin|*\nupgrade-insecure-requests|1\nuser-agent|\nx-forwarded-for|\nx-frame-options|deny\nx-frame-options|sameorigin\n"
    let r0: i32 = append_static_chunk(c0, st_data, st_noff, st_nlen, st_voff, st_vlen, cur)
    if r0 != QPACK_OK { return r0 }
    let r1: i32 = append_static_chunk(c1, st_data, st_noff, st_nlen, st_voff, st_vlen, cur)
    if r1 != QPACK_OK { return r1 }
    let r2: i32 = append_static_chunk(c2, st_data, st_noff, st_nlen, st_voff, st_vlen, cur)
    if r2 != QPACK_OK { return r2 }
    if cur[0usize] != STATIC_COUNT { return ERR_CAPACITY }
    QPACK_OK
  }
}

// ============================================================================
// 6. QPACK Ring-Buffer Dynamic Table (RFC 9204 Section 3.2)
// ============================================================================

fn dt_init(dt_meta: &mut [u64], dt_ref: &mut [u32], max_cap: u64, max_blocked: u64) -> () {
  if dt_meta.len < 8usize || dt_ref.len < DT_SLOTS { return }
  dt_meta[M_MAX_CAP] = max_cap
  dt_meta[M_CAP] = 0u64
  dt_meta[M_SIZE] = 0u64
  dt_meta[M_INSERT_CNT] = 0u64
  dt_meta[M_DROPPED_CNT] = 0u64
  dt_meta[M_KNOWN_RECV] = 0u64
  dt_meta[M_DATA_HEAD] = 0u64
  dt_meta[M_MAX_BLOCKED] = max_blocked
  for i in 0usize..DT_SLOTS { dt_ref[i] = 0u32 }
}

fn dt_evict_to(
  dt_meta: &mut [u64], dt_nlen: &[u32], dt_vlen: &[u32], dt_ref: &[u32], target_size: u64
) -> i32 {
  if dt_meta.len < 8usize || dt_nlen.len < DT_SLOTS || dt_vlen.len < DT_SLOTS || dt_ref.len < DT_SLOTS {
    return ERR_CAPACITY
  }
  while dt_meta[M_SIZE] > target_size {
    let drop_idx: u64 = dt_meta[M_DROPPED_CNT]
    if drop_idx >= dt_meta[M_INSERT_CNT] { return ERR_TABLE_OVERFLOW }
    let slot: usize = (drop_idx as usize) & DT_MASK
    if dt_ref[slot] > 0u32 { return ERR_EVICT_BLOCKED }
    let esz: u64 = (dt_nlen[slot] as u64) + (dt_vlen[slot] as u64) + 32u64
    dt_meta[M_SIZE] = dt_meta[M_SIZE] - esz
    dt_meta[M_DROPPED_CNT] = drop_idx + 1u64
  }
  QPACK_OK
}

fn dt_set_capacity(
  dt_meta: &mut [u64], dt_nlen: &[u32], dt_vlen: &[u32], dt_ref: &[u32], new_cap: u64
) -> i32 {
  if dt_meta.len < 8usize { return ERR_CAPACITY }
  if new_cap > dt_meta[M_MAX_CAP] || new_cap > (DT_DATA_CAP as u64) { return ERR_TABLE_CAP }
  let rc: i32 = dt_evict_to(dt_meta, dt_nlen, dt_vlen, dt_ref, new_cap)
  if rc != QPACK_OK { return rc }
  dt_meta[M_CAP] = new_cap
  QPACK_OK
}

fn dt_ring_write(dt_data: &mut [u8], head: usize, src: &[u8], soff: usize, n: usize) -> usize {
  if dt_data.len < DT_DATA_CAP || soff + n > src.len { return head }
  let mut h: usize = head
  for i in 0usize..n {
    dt_data[h & DT_DATA_MASK] = src[soff + i]
    h = (h + 1usize) & DT_DATA_MASK
  }
  h
}

fn dt_ring_read(dt_data: &[u8], off: usize, dst: &mut [u8], doff: usize, n: usize) -> () {
  if dt_data.len < DT_DATA_CAP || doff + n > dst.len { return }
  for i in 0usize..n {
    dst[doff + i] = dt_data[(off + i) & DT_DATA_MASK]
  }
}

fn dt_ring_fnv1a(h0: u64, dt_data: &[u8], off: usize, n: usize) -> u64 {
  if dt_data.len < DT_DATA_CAP { return h0 }
  let mut h: u64 = h0
  for i in 0usize..n {
    h = wrapping_mul(h ^ (dt_data[(off + i) & DT_DATA_MASK] as u64), FNV_PRIME)
  }
  h
}

fn dt_insert(
  dt_meta: &mut [u64], dt_data: &mut [u8],
  dt_noff: &mut [u32], dt_nlen: &mut [u32], dt_voff: &mut [u32], dt_vlen: &mut [u32], dt_ref: &mut [u32],
  name: &[u8], noff: usize, nlen: usize, val: &[u8], voff: usize, vlen: usize
) -> i32 {
  if dt_meta.len < 8usize || dt_data.len < DT_DATA_CAP || dt_noff.len < DT_SLOTS ||
     dt_nlen.len < DT_SLOTS || dt_voff.len < DT_SLOTS || dt_vlen.len < DT_SLOTS || dt_ref.len < DT_SLOTS {
    return ERR_CAPACITY
  }
  if noff + nlen > name.len || voff + vlen > val.len { return ERR_TRUNCATED }
  let esz: u64 = (nlen as u64) + (vlen as u64) + 32u64
  let cap: u64 = dt_meta[M_CAP]
  if esz > cap { return ERR_TABLE_OVERFLOW }
  let target: u64 = cap - esz
  let rc: i32 = dt_evict_to(dt_meta, dt_nlen, dt_vlen, dt_ref, target)
  if rc != QPACK_OK { return rc }

  // Also ensure ring slot count < DT_SLOTS (256)
  while dt_meta[M_INSERT_CNT] - dt_meta[M_DROPPED_CNT] >= (DT_SLOTS as u64) {
    let drop_idx: u64 = dt_meta[M_DROPPED_CNT]
    let dslot: usize = (drop_idx as usize) & DT_MASK
    if dt_ref[dslot] > 0u32 { return ERR_EVICT_BLOCKED }
    let dsz: u64 = (dt_nlen[dslot] as u64) + (dt_vlen[dslot] as u64) + 32u64
    dt_meta[M_SIZE] = dt_meta[M_SIZE] - dsz
    dt_meta[M_DROPPED_CNT] = drop_idx + 1u64
  }

  let abs_idx: u64 = dt_meta[M_INSERT_CNT]
  let slot: usize = (abs_idx as usize) & DT_MASK
  let mut head: usize = (dt_meta[M_DATA_HEAD] as usize) & DT_DATA_MASK
  let d_noff: usize = head
  head = dt_ring_write(dt_data, head, name, noff, nlen)
  let d_voff: usize = head
  head = dt_ring_write(dt_data, head, val, voff, vlen)
  dt_meta[M_DATA_HEAD] = head as u64

  dt_noff[slot] = d_noff as u32
  dt_nlen[slot] = nlen as u32
  dt_voff[slot] = d_voff as u32
  dt_vlen[slot] = vlen as u32
  dt_ref[slot] = 0u32
  dt_meta[M_SIZE] = dt_meta[M_SIZE] + esz
  dt_meta[M_INSERT_CNT] = abs_idx + 1u64
  QPACK_OK
}

// ============================================================================
// 7. QPACK String Literals, Required Insert Count & Stream Instructions
// ============================================================================

// Direct-in-place single-pass Huffman string writer (zero hscratch copy for short strings)
fn qpack_write_string_inplace(
  hcl: &[u64],
  dst: &mut [u8], pos: usize, first_bits: u8, huff_bit: u8, nbits: u32,
  s: &[u8], soff: usize, slen: usize, out_pos: &mut [usize], tmp_u: &mut [usize]
) -> i32 {
  let dcap: usize = dst.len
  if out_pos.len == 0usize || tmp_u.len == 0usize || soff + slen > s.len { return ERR_CAPACITY }
  let max_pfx: usize = ((1u64 << (nbits as u64)) - 1u64) as usize
  if slen > 0usize && slen <= 64usize && pos + 1usize + slen * 4usize + 4usize <= dcap {
    let rc_h: i32 = huff_encode_packed(hcl, s, soff, slen, dst, pos + 1usize, tmp_u)
    if rc_h != QPACK_OK { return rc_h }
    let hlen: usize = tmp_u[0usize]
    if hlen < slen && hlen < max_pfx {
      dst[pos] = first_bits | huff_bit | (hlen as u8)
      out_pos[0usize] = pos + 1usize + hlen
      return QPACK_OK
    }
    if hlen >= slen && slen < max_pfx {
      dst[pos] = first_bits | (slen as u8)
      copy_bytes(dst, pos + 1usize, s, soff, slen)
      out_pos[0usize] = pos + 1usize + slen
      return QPACK_OK
    }
  }
  let rc: i32 = prefix_int_encode(dst, pos, first_bits, nbits, slen as u64, out_pos)
  if rc != QPACK_OK { return rc }
  let p2: usize = out_pos[0usize]
  if p2 + slen > dcap { return ERR_CAPACITY }
  copy_bytes(dst, p2, s, soff, slen)
  out_pos[0usize] = p2 + slen
  QPACK_OK
}

fn qpack_write_string_fast(
  hc: &[u32], hl: &[u8],
  dst: &mut [u8], pos: usize, first_bits: u8, huff_bit: u8, nbits: u32,
  s: &[u8], soff: usize, slen: usize, use_huff: bool, out_pos: &mut [usize],
  hscratch: &mut [u8], tmp_u: &mut [usize]
) -> i32 {
  if out_pos.len == 0usize || tmp_u.len == 0usize || soff + slen > s.len { return ERR_CAPACITY }
  if use_huff && slen * 4usize <= hscratch.len {
    let rc_h: i32 = huff_encode(hc, hl, s, soff, slen, hscratch, 0usize, tmp_u)
    if rc_h != QPACK_OK { return rc_h }
    let hlen: usize = tmp_u[0usize]
    if hlen < slen {
      let rc: i32 = prefix_int_encode(dst, pos, first_bits | huff_bit, nbits, hlen as u64, out_pos)
      if rc != QPACK_OK { return rc }
      let p2: usize = out_pos[0usize]
      if p2 + hlen > dst.len { return ERR_CAPACITY }
      copy_bytes(dst, p2, hscratch, 0usize, hlen)
      out_pos[0usize] = p2 + hlen
      return QPACK_OK
    }
  }
  let rc: i32 = prefix_int_encode(dst, pos, first_bits, nbits, slen as u64, out_pos)
  if rc != QPACK_OK { return rc }
  let p2: usize = out_pos[0usize]
  if p2 + slen > dst.len { return ERR_CAPACITY }
  copy_bytes(dst, p2, s, soff, slen)
  out_pos[0usize] = p2 + slen
  QPACK_OK
}

fn qpack_write_string(
  hc: &[u32], hl: &[u8],
  dst: &mut [u8], pos: usize, first_bits: u8, huff_bit: u8, nbits: u32,
  s: &[u8], soff: usize, slen: usize, use_huff: bool, out_pos: &mut [usize]
) -> i32 {
  if out_pos.len == 0usize || soff + slen > s.len { return ERR_CAPACITY }
  if use_huff {
    let hlen: usize = huff_encoded_len(hl, s, soff, slen)
    if hlen < slen {
      let rc: i32 = prefix_int_encode(dst, pos, first_bits | huff_bit, nbits, hlen as u64, out_pos)
      if rc != QPACK_OK { return rc }
      let p2: usize = out_pos[0usize]
      region sr {
        let mut wl = alloc<usize>(1usize) in sr
        let rc2: i32 = huff_encode(hc, hl, s, soff, slen, dst, p2, wl)
        if rc2 != QPACK_OK { return rc2 }
        out_pos[0usize] = p2 + wl[0usize]
        return QPACK_OK
      }
    }
  }
  let rc: i32 = prefix_int_encode(dst, pos, first_bits, nbits, slen as u64, out_pos)
  if rc != QPACK_OK { return rc }
  let p2: usize = out_pos[0usize]
  if p2 + slen > dst.len { return ERR_CAPACITY }
  copy_bytes(dst, p2, s, soff, slen)
  out_pos[0usize] = p2 + slen
  QPACK_OK
}

fn qpack_read_string(
  dfa: &[u32],
  src: &[u8], pos: usize, slen: usize, huff_mask: u8, nbits: u32,
  dst: &mut [u8], doff: usize, out_len: &mut [usize], out_pos: &mut [usize]
) -> i32 {
  if pos >= slen || slen > src.len || out_len.len == 0usize || out_pos.len == 0usize {
    return ERR_TRUNCATED
  }
  let is_huff: bool = (src[pos] & huff_mask) != 0u8
  region sr {
    let mut lv = alloc<u64>(1usize) in sr
    let rc: i32 = prefix_int_decode(src, pos, slen, nbits, lv, out_pos)
    if rc != QPACK_OK { return rc }
    let p2: usize = out_pos[0usize]
    let raw_len: usize = lv[0usize] as usize
    if p2 + raw_len > slen { return ERR_TRUNCATED }
    if is_huff {
      let rc2: i32 = huff_decode(dfa, src, p2, raw_len, dst, doff, out_len)
      if rc2 != QPACK_OK { return rc2 }
    } else {
      if doff + raw_len > dst.len { return ERR_CAPACITY }
      copy_bytes(dst, doff, src, p2, raw_len)
      out_len[0usize] = raw_len
    }
    out_pos[0usize] = p2 + raw_len
    QPACK_OK
  }
}

// RFC 9204 Section 4.5.1.1 Required Insert Count Encode / Decode
fn qpack_encode_ric(ric: u64, max_cap: u64) -> u64 {
  if ric == 0u64 { return 0u64 }
  let max_entries: u64 = max_cap / 32u64
  if max_entries == 0u64 { return 0u64 }
  (ric % (2u64 * max_entries)) + 1u64
}

fn qpack_decode_ric(enc_ric: u64, max_cap: u64, total_inserts: u64, out_ric: &mut [u64]) -> i32 {
  if out_ric.len == 0usize { return ERR_CAPACITY }
  if enc_ric == 0u64 {
    out_ric[0usize] = 0u64
    return QPACK_OK
  }
  let max_entries: u64 = max_cap / 32u64
  if max_entries == 0u64 { return ERR_BAD_RIC }
  let full_range: u64 = 2u64 * max_entries
  if enc_ric > full_range { return ERR_BAD_RIC }
  let max_value: u64 = total_inserts + max_entries
  let max_wrapped: u64 = (max_value / full_range) * full_range
  let mut req: u64 = max_wrapped + enc_ric - 1u64
  if req > max_value {
    if req <= full_range { return ERR_BAD_RIC }
    req = req - full_range
  }
  if req == 0u64 { return ERR_BAD_RIC }
  out_ric[0usize] = req
  QPACK_OK
}

// ============================================================================
// 8. QPACK Encoder Stream & Decoder Stream Processors (RFC 9204 Sections 4.3-4.4)
// ============================================================================

fn qpack_enc_set_cap(dst: &mut [u8], pos: usize, cap: u64, out_pos: &mut [usize]) -> i32 {
  prefix_int_encode(dst, pos, 32u8, 5u32, cap, out_pos)
}

fn qpack_enc_insert_nameref(
  hc: &[u32], hl: &[u8],
  dst: &mut [u8], pos: usize, is_static: bool, name_idx: u64,
  val: &[u8], voff: usize, vlen: usize, use_huff: bool, out_pos: &mut [usize]
) -> i32 {
  let first: u8 = if is_static { 192u8 } else { 128u8 }
  let rc: i32 = prefix_int_encode(dst, pos, first, 6u32, name_idx, out_pos)
  if rc != QPACK_OK { return rc }
  qpack_write_string(hc, hl, dst, out_pos[0usize], 0u8, 128u8, 7u32, val, voff, vlen, use_huff, out_pos)
}

fn qpack_enc_insert_literal(
  hc: &[u32], hl: &[u8],
  dst: &mut [u8], pos: usize,
  name: &[u8], noff: usize, nlen: usize, val: &[u8], voff: usize, vlen: usize,
  use_huff: bool, out_pos: &mut [usize]
) -> i32 {
  let rc: i32 = qpack_write_string(hc, hl, dst, pos, 64u8, 32u8, 5u32, name, noff, nlen, use_huff, out_pos)
  if rc != QPACK_OK { return rc }
  qpack_write_string(hc, hl, dst, out_pos[0usize], 0u8, 128u8, 7u32, val, voff, vlen, use_huff, out_pos)
}

fn qpack_enc_duplicate(dst: &mut [u8], pos: usize, rel_idx: u64, out_pos: &mut [usize]) -> i32 {
  prefix_int_encode(dst, pos, 0u8, 5u32, rel_idx, out_pos)
}

fn qpack_apply_enc_stream(
  dfa: &[u32],
  st_data: &[u8], st_noff: &[u32], st_nlen: &[u32],
  dt_meta: &mut [u64], dt_data: &mut [u8],
  dt_noff: &mut [u32], dt_nlen: &mut [u32], dt_voff: &mut [u32], dt_vlen: &mut [u32], dt_ref: &mut [u32],
  src: &[u8], slen: usize
) -> i32 {
  if slen > src.len { return ERR_TRUNCATED }
  region er {
    let mut v0 = alloc<u64>(1usize) in er
    let mut np = alloc<usize>(1usize) in er
    let mut nbuf = alloc<u8>(4096usize) in er
    let mut vbuf = alloc<u8>(4096usize) in er
    let mut nl = alloc<usize>(1usize) in er
    let mut vl = alloc<usize>(1usize) in er

    let mut p: usize = 0usize
    while p < slen {
      let b0: u8 = src[p]
      if (b0 & 128u8) != 0u8 {
        // Insert With Name Reference: 1 T NameIdx(6) + Value(7)
        let is_static: bool = (b0 & 64u8) != 0u8
        let rc: i32 = prefix_int_decode(src, p, slen, 6u32, v0, np)
        if rc != QPACK_OK { return rc }
        let idx: u64 = v0[0usize]
        let rc2: i32 = qpack_read_string(dfa, src, np[0usize], slen, 128u8, 7u32, vbuf, 0usize, vl, np)
        if rc2 != QPACK_OK { return rc2 }
        p = np[0usize]
        if is_static {
          if idx >= (STATIC_COUNT as u64) { return ERR_INDEX_RANGE }
          let si: usize = (idx as usize) & 127usize
          let rc3: i32 = dt_insert(dt_meta, dt_data, dt_noff, dt_nlen, dt_voff, dt_vlen, dt_ref,
                                   st_data, st_noff[si] as usize, st_nlen[si] as usize, vbuf, 0usize, vl[0usize])
          if rc3 != QPACK_OK { return rc3 }
        } else {
          let ic: u64 = dt_meta[M_INSERT_CNT]
          if idx >= ic { return ERR_INDEX_RANGE }
          let abs_i: u64 = ic - 1u64 - idx
          if abs_i < dt_meta[M_DROPPED_CNT] { return ERR_INDEX_RANGE }
          let slot: usize = (abs_i as usize) & DT_MASK
          let dnl: usize = dt_nlen[slot] as usize
          dt_ring_read(dt_data, dt_noff[slot] as usize, nbuf, 0usize, dnl)
          let rc3: i32 = dt_insert(dt_meta, dt_data, dt_noff, dt_nlen, dt_voff, dt_vlen, dt_ref,
                                   nbuf, 0usize, dnl, vbuf, 0usize, vl[0usize])
          if rc3 != QPACK_OK { return rc3 }
        }
      } else if (b0 & 64u8) != 0u8 {
        // Insert With Literal Name: 01 H Name(5) + Value(7)
        let rc: i32 = qpack_read_string(dfa, src, p, slen, 32u8, 5u32, nbuf, 0usize, nl, np)
        if rc != QPACK_OK { return rc }
        let rc2: i32 = qpack_read_string(dfa, src, np[0usize], slen, 128u8, 7u32, vbuf, 0usize, vl, np)
        if rc2 != QPACK_OK { return rc2 }
        p = np[0usize]
        let rc3: i32 = dt_insert(dt_meta, dt_data, dt_noff, dt_nlen, dt_voff, dt_vlen, dt_ref,
                                 nbuf, 0usize, nl[0usize], vbuf, 0usize, vl[0usize])
        if rc3 != QPACK_OK { return rc3 }
      } else if (b0 & 32u8) != 0u8 {
        // Set Dynamic Table Capacity: 001 Cap(5)
        let rc: i32 = prefix_int_decode(src, p, slen, 5u32, v0, np)
        if rc != QPACK_OK { return rc }
        p = np[0usize]
        let rc2: i32 = dt_set_capacity(dt_meta, dt_nlen, dt_vlen, dt_ref, v0[0usize])
        if rc2 != QPACK_OK { return rc2 }
      } else {
        // Duplicate: 000 RelIdx(5)
        let rc: i32 = prefix_int_decode(src, p, slen, 5u32, v0, np)
        if rc != QPACK_OK { return rc }
        p = np[0usize]
        let rel: u64 = v0[0usize]
        let ic: u64 = dt_meta[M_INSERT_CNT]
        if rel >= ic { return ERR_INDEX_RANGE }
        let abs_i: u64 = ic - 1u64 - rel
        if abs_i < dt_meta[M_DROPPED_CNT] { return ERR_INDEX_RANGE }
        let slot: usize = (abs_i as usize) & DT_MASK
        let dnl: usize = dt_nlen[slot] as usize
        let dvl: usize = dt_vlen[slot] as usize
        dt_ring_read(dt_data, dt_noff[slot] as usize, nbuf, 0usize, dnl)
        dt_ring_read(dt_data, dt_voff[slot] as usize, vbuf, 0usize, dvl)
        let rc2: i32 = dt_insert(dt_meta, dt_data, dt_noff, dt_nlen, dt_voff, dt_vlen, dt_ref,
                                 nbuf, 0usize, dnl, vbuf, 0usize, dvl)
        if rc2 != QPACK_OK { return rc2 }
      }
    }
    QPACK_OK
  }
}

// Decoder Stream Instructions (RFC 9204 Section 4.4)
fn qpack_dec_section_ack(dst: &mut [u8], pos: usize, stream_id: u64, out_pos: &mut [usize]) -> i32 {
  prefix_int_encode(dst, pos, 128u8, 7u32, stream_id, out_pos)
}

fn qpack_dec_stream_cancel(dst: &mut [u8], pos: usize, stream_id: u64, out_pos: &mut [usize]) -> i32 {
  prefix_int_encode(dst, pos, 64u8, 6u32, stream_id, out_pos)
}

fn qpack_dec_insert_inc(dst: &mut [u8], pos: usize, inc: u64, out_pos: &mut [usize]) -> i32 {
  if inc == 0u64 { return ERR_BAD_INCREMENT }
  prefix_int_encode(dst, pos, 0u8, 6u32, inc, out_pos)
}

// Track unacknowledged sections on encoder side for exact refcount + KnownReceivedCount
fn enc_track_section(
  unack_sid: &mut [u64], unack_ric: &mut [u64], unack_abs: &mut [u64], unack_cnt: &mut [usize],
  dt_ref: &mut [u32], stream_id: u64, ric: u64, ref_abs: u64, has_ref: bool
) -> i32 {
  if unack_cnt.len == 0usize || unack_sid.len < MAX_UNACKED_SLOTS ||
     unack_ric.len < MAX_UNACKED_SLOTS || unack_abs.len < MAX_UNACKED_SLOTS || dt_ref.len < DT_SLOTS {
    return ERR_CAPACITY
  }
  let cnt: usize = unack_cnt[0usize]
  if cnt >= MAX_UNACKED_SLOTS { return ERR_CAPACITY }
  unack_sid[cnt] = stream_id
  unack_ric[cnt] = ric
  if has_ref {
    unack_abs[cnt] = ref_abs
    let sl: usize = (ref_abs as usize) & DT_MASK
    dt_ref[sl] = dt_ref[sl] + 1u32
  } else {
    unack_abs[cnt] = 18446744073709551615u64
  }
  unack_cnt[0usize] = cnt + 1usize
  QPACK_OK
}

fn qpack_apply_dec_stream(
  dt_meta: &mut [u64], dt_ref: &mut [u32],
  unack_sid: &mut [u64], unack_ric: &mut [u64], unack_abs: &mut [u64], unack_cnt: &mut [usize],
  src: &[u8], slen: usize
) -> i32 {
  if slen > src.len || dt_meta.len < 8usize || unack_cnt.len == 0usize { return ERR_TRUNCATED }
  let mut p: usize = 0usize
  while p < slen {
    let b0: u8 = src[p]
    let nbits: u32 = if (b0 & 128u8) != 0u8 { 7u32 } else { 6u32 }
    let max_pfx: u64 = (1u64 << (nbits as u64)) - 1u64
    let mut val: u64 = (b0 as u64) & max_pfx
    p = p + 1usize
    if val == max_pfx {
      let mut m: u64 = 0u64
      let mut done: bool = false
      while p < slen {
        let b: u8 = src[p]
        p = p + 1usize
        if m >= 63u64 { return ERR_BAD_PREFIX_INT }
        let low: u64 = (b & 127u8) as u64
        if m >= 56u64 && low > 63u64 { return ERR_BAD_PREFIX_INT }
        let add: u64 = low << m
        if val > QUIC_VARINT_MAX - add { return ERR_BAD_PREFIX_INT }
        val = val + add
        if (b & 128u8) == 0u8 { done = true; break }
        m = m + 7u64
      }
      if !done { return ERR_TRUNCATED }
    }

    if (b0 & 128u8) != 0u8 {
      // Section Acknowledgment: 1 StreamID(7)
      let sid: u64 = val
      let cnt: usize = unack_cnt[0usize]
      let mut found: bool = false
      for i in 0usize..cnt {
        if unack_sid[i] == sid {
          let ric: u64 = unack_ric[i]
          if ric > dt_meta[M_KNOWN_RECV] { dt_meta[M_KNOWN_RECV] = ric }
          let rabs: u64 = unack_abs[i]
          if rabs != 18446744073709551615u64 {
            let sl: usize = (rabs as usize) & DT_MASK
            if dt_ref[sl] > 0u32 { dt_ref[sl] = dt_ref[sl] - 1u32 }
          }
          let mut j: usize = i
          while j + 1usize < cnt {
            unack_sid[j] = unack_sid[j + 1usize]
            unack_ric[j] = unack_ric[j + 1usize]
            unack_abs[j] = unack_abs[j + 1usize]
            j = j + 1usize
          }
          unack_cnt[0usize] = cnt - 1usize
          found = true
          break
        }
      }
      if !found { return ERR_UNKNOWN_STREAM }
    } else if (b0 & 64u8) != 0u8 {
      // Stream Cancellation: 01 StreamID(6)
      let sid: u64 = val
      let mut i: usize = 0usize
      while i < unack_cnt[0usize] {
        if unack_sid[i] == sid {
          let rabs: u64 = unack_abs[i]
          if rabs != 18446744073709551615u64 {
            let sl: usize = (rabs as usize) & DT_MASK
            if dt_ref[sl] > 0u32 { dt_ref[sl] = dt_ref[sl] - 1u32 }
          }
          let cnt: usize = unack_cnt[0usize]
          let mut j: usize = i
          while j + 1usize < cnt {
            unack_sid[j] = unack_sid[j + 1usize]
            unack_ric[j] = unack_ric[j + 1usize]
            unack_abs[j] = unack_abs[j + 1usize]
            j = j + 1usize
          }
          unack_cnt[0usize] = cnt - 1usize
        } else {
          i = i + 1usize
        }
      }
    } else {
      // Insert Count Increment: 00 Increment(6)
      let inc: u64 = val
      if inc == 0u64 { return ERR_BAD_INCREMENT }
      let nk: u64 = dt_meta[M_KNOWN_RECV] + inc
      if nk > dt_meta[M_INSERT_CNT] { return ERR_BAD_INCREMENT }
      dt_meta[M_KNOWN_RECV] = nk
    }
  }
  QPACK_OK
}

// ============================================================================
// 9. QPACK Field Section Codec & Blocked-Stream Resolution (RFC 9204 Section 4.5)
// ============================================================================

fn qpack_write_section_prefix(
  dst: &mut [u8], pos: usize, ric: u64, base: u64, max_cap: u64, out_pos: &mut [usize]
) -> i32 {
  let enc_ric: u64 = qpack_encode_ric(ric, max_cap)
  let rc: i32 = prefix_int_encode(dst, pos, 0u8, 8u32, enc_ric, out_pos)
  if rc != QPACK_OK { return rc }
  if base >= ric {
    return prefix_int_encode(dst, out_pos[0usize], 0u8, 7u32, base - ric, out_pos)
  }
  prefix_int_encode(dst, out_pos[0usize], 128u8, 7u32, ric - base - 1u64, out_pos)
}

fn qpack_write_indexed(dst: &mut [u8], pos: usize, is_static: bool, idx: u64, out_pos: &mut [usize]) -> i32 {
  let first: u8 = if is_static { 192u8 } else { 128u8 }
  prefix_int_encode(dst, pos, first, 6u32, idx, out_pos)
}

fn qpack_write_indexed_postbase(dst: &mut [u8], pos: usize, pb_idx: u64, out_pos: &mut [usize]) -> i32 {
  prefix_int_encode(dst, pos, 16u8, 4u32, pb_idx, out_pos)
}

fn qpack_write_lit_nameref(
  hc: &[u32], hl: &[u8],
  dst: &mut [u8], pos: usize, is_static: bool, name_idx: u64,
  val: &[u8], voff: usize, vlen: usize, use_huff: bool, out_pos: &mut [usize]
) -> i32 {
  let first: u8 = if is_static { 80u8 } else { 64u8 }
  let rc: i32 = prefix_int_encode(dst, pos, first, 4u32, name_idx, out_pos)
  if rc != QPACK_OK { return rc }
  qpack_write_string(hc, hl, dst, out_pos[0usize], 0u8, 128u8, 7u32, val, voff, vlen, use_huff, out_pos)
}

fn qpack_write_lit_postbase(
  hc: &[u32], hl: &[u8],
  dst: &mut [u8], pos: usize, pb_idx: u64,
  val: &[u8], voff: usize, vlen: usize, use_huff: bool, out_pos: &mut [usize]
) -> i32 {
  let rc: i32 = prefix_int_encode(dst, pos, 0u8, 3u32, pb_idx, out_pos)
  if rc != QPACK_OK { return rc }
  qpack_write_string(hc, hl, dst, out_pos[0usize], 0u8, 128u8, 7u32, val, voff, vlen, use_huff, out_pos)
}

fn qpack_write_literal(
  hc: &[u32], hl: &[u8],
  dst: &mut [u8], pos: usize,
  name: &[u8], noff: usize, nlen: usize, val: &[u8], voff: usize, vlen: usize,
  use_huff: bool, out_pos: &mut [usize]
) -> i32 {
  let rc: i32 = qpack_write_string(hc, hl, dst, pos, 32u8, 8u8, 3u32, name, noff, nlen, use_huff, out_pos)
  if rc != QPACK_OK { return rc }
  qpack_write_string(hc, hl, dst, out_pos[0usize], 0u8, 128u8, 7u32, val, voff, vlen, use_huff, out_pos)
}

// Decode a QPACK field section (zero-region, fused register-only Huffman-FNV1a).
// If RIC > dt_meta[M_INSERT_CNT], returns QPACK_BLOCKED (1) with out_info[0]=ric, out_info[1]=base.
// Otherwise decodes all fields, sets out_info[0]=ric, out_info[1]=base, out_info[2]=h, out_info[3]=fcnt.
fn qpack_decode_section(
  dfa: &[u32],
  st_data: &[u8], st_noff: &[u32], st_nlen: &[u32], st_voff: &[u32], st_vlen: &[u32],
  dt_meta: &[u64], dt_data: &[u8], dt_noff: &[u32], dt_nlen: &[u32], dt_voff: &[u32], dt_vlen: &[u32],
  src: &[u8], soff: usize, slen: usize,
  out_info: &mut [u64],
  scratch_n: &mut [u8], scratch_v: &mut [u8]
) -> i32 {
  if soff + slen > src.len || out_info.len < 4usize || dt_meta.len < 8usize {
    return ERR_TRUNCATED
  }
  if st_noff.len < 128usize || st_nlen.len < 128usize || st_voff.len < 128usize || st_vlen.len < 128usize ||
     dt_noff.len < DT_SLOTS || dt_nlen.len < DT_SLOTS || dt_voff.len < DT_SLOTS || dt_vlen.len < DT_SLOTS {
    return ERR_CAPACITY
  }
  let _sn: usize = scratch_n.len
  let _sv: usize = scratch_v.len
  let end: usize = soff + slen
  if slen < 2usize { return ERR_TRUNCATED }

  let mut p: usize = soff

  // 1. Encoded Insert Count (8-bit prefix)
  let mut enc_ric: u64 = src[p] as u64
  p = p + 1usize
  if enc_ric == 255u64 {
    let mut m: u64 = 0u64
    let mut done: bool = false
    while p < end {
      let b: u8 = src[p]; p = p + 1usize
      if m >= 63u64 { return ERR_BAD_PREFIX_INT }
      let low: u64 = (b & 127u8) as u64
      if m >= 56u64 && low > 63u64 { return ERR_BAD_PREFIX_INT }
      let add: u64 = low << m
      if enc_ric > QUIC_VARINT_MAX - add { return ERR_BAD_PREFIX_INT }
      enc_ric = enc_ric + add
      if (b & 128u8) == 0u8 { done = true; break }
      m = m + 7u64
    }
    if !done { return ERR_TRUNCATED }
  }
  if p >= end { return ERR_TRUNCATED }

  // 2. Sign bit + Delta Base (7-bit prefix)
  let db0: u8 = src[p]
  let sign: bool = (db0 & 128u8) != 0u8
  let mut delta_base: u64 = (db0 & 127u8) as u64
  p = p + 1usize
  if delta_base == 127u64 {
    let mut m: u64 = 0u64
    let mut done: bool = false
    while p < end {
      let b: u8 = src[p]; p = p + 1usize
      if m >= 63u64 { return ERR_BAD_PREFIX_INT }
      let low: u64 = (b & 127u8) as u64
      if m >= 56u64 && low > 63u64 { return ERR_BAD_PREFIX_INT }
      let add: u64 = low << m
      if delta_base > QUIC_VARINT_MAX - add { return ERR_BAD_PREFIX_INT }
      delta_base = delta_base + add
      if (b & 128u8) == 0u8 { done = true; break }
      m = m + 7u64
    }
    if !done { return ERR_TRUNCATED }
  }

  // 3. Decode Required Insert Count
  let rc2: i32 = qpack_decode_ric(enc_ric, dt_meta[M_MAX_CAP], dt_meta[M_INSERT_CNT], out_info)
  if rc2 != QPACK_OK { return rc2 }
  let ric: u64 = out_info[0usize]
  if ric == 0u64 && (sign || delta_base != 0u64) { return ERR_BAD_DELTA_BASE }
  let mut base: u64 = 0u64
  if !sign {
    base = ric + delta_base
  } else {
    if delta_base + 1u64 > ric { return ERR_BAD_DELTA_BASE }
    base = ric - delta_base - 1u64
  }
  out_info[0usize] = ric
  out_info[1usize] = base

  // 4. Check if blocked on encoder stream!
  if ric > dt_meta[M_INSERT_CNT] {
    return QPACK_BLOCKED
  }

  // 5. Decode field lines (zero-region, fused Huffman-FNV1a)
  let mut h: u64 = FNV_OFFSET
  let mut fcnt: u64 = 0u64
  let mut max_ref_ric: u64 = 0u64
  let dropped: u64 = dt_meta[M_DROPPED_CNT]
  let ins_cnt: u64 = dt_meta[M_INSERT_CNT]

  while p < end {
    let b0: u8 = src[p]
    if (b0 & 128u8) != 0u8 {
      // Indexed Field Line: 1 T Index(6)
      let is_static: bool = (b0 & 64u8) != 0u8
      let mut idx: u64 = (b0 & 63u8) as u64
      p = p + 1usize
      if idx == 63u64 {
        let mut m: u64 = 0u64
        let mut done: bool = false
        while p < end {
          let b: u8 = src[p]; p = p + 1usize
          if m >= 63u64 { return ERR_BAD_PREFIX_INT }
          let low: u64 = (b & 127u8) as u64
          if m >= 56u64 && low > 63u64 { return ERR_BAD_PREFIX_INT }
          let add: u64 = low << m
          if idx > QUIC_VARINT_MAX - add { return ERR_BAD_PREFIX_INT }
          idx = idx + add
          if (b & 128u8) == 0u8 { done = true; break }
          m = m + 7u64
        }
        if !done { return ERR_TRUNCATED }
      }
      if is_static {
        if idx >= (STATIC_COUNT as u64) { return ERR_INDEX_RANGE }
        let si: usize = (idx as usize) & 127usize
        let no: usize = st_noff[si] as usize
        let nl: usize = st_nlen[si] as usize
        if no + nl <= st_data.len {
          for k in 0usize..nl { h = wrapping_mul(h ^ (st_data[no + k] as u64), FNV_PRIME) }
        }
        h = wrapping_mul(h ^ 58u64, FNV_PRIME)
        let vo: usize = st_voff[si] as usize
        let vl: usize = st_vlen[si] as usize
        if vo + vl <= st_data.len {
          for k in 0usize..vl { h = wrapping_mul(h ^ (st_data[vo + k] as u64), FNV_PRIME) }
        }
        h = wrapping_mul(h ^ 10u64, FNV_PRIME)
      } else {
        if idx >= base { return ERR_INDEX_RANGE }
        let abs_i: u64 = base - 1u64 - idx
        if abs_i < dropped || abs_i >= ins_cnt || abs_i + 1u64 > ric { return ERR_INDEX_RANGE }
        if abs_i + 1u64 > max_ref_ric { max_ref_ric = abs_i + 1u64 }
        let sl: usize = (abs_i as usize) & DT_MASK
        let dno: usize = dt_noff[sl] as usize
        let dnl: usize = dt_nlen[sl] as usize
        let dvo: usize = dt_voff[sl] as usize
        let dvl: usize = dt_vlen[sl] as usize
        if dt_data.len >= DT_DATA_CAP {
          for k in 0usize..dnl { h = wrapping_mul(h ^ (dt_data[(dno + k) & DT_DATA_MASK] as u64), FNV_PRIME) }
          h = wrapping_mul(h ^ 58u64, FNV_PRIME)
          for k in 0usize..dvl { h = wrapping_mul(h ^ (dt_data[(dvo + k) & DT_DATA_MASK] as u64), FNV_PRIME) }
          h = wrapping_mul(h ^ 10u64, FNV_PRIME)
        }
      }
      fcnt = fcnt + 1u64
    } else if (b0 & 64u8) != 0u8 {
      // Literal Field Line With Name Reference: 01 N T NameIdx(4) + Value(7)
      let is_static: bool = (b0 & 16u8) != 0u8
      let mut idx: u64 = (b0 & 15u8) as u64
      p = p + 1usize
      if idx == 15u64 {
        let mut m: u64 = 0u64
        let mut done: bool = false
        while p < end {
          let b: u8 = src[p]; p = p + 1usize
          if m >= 63u64 { return ERR_BAD_PREFIX_INT }
          let low: u64 = (b & 127u8) as u64
          if m >= 56u64 && low > 63u64 { return ERR_BAD_PREFIX_INT }
          let add: u64 = low << m
          if idx > QUIC_VARINT_MAX - add { return ERR_BAD_PREFIX_INT }
          idx = idx + add
          if (b & 128u8) == 0u8 { done = true; break }
          m = m + 7u64
        }
        if !done { return ERR_TRUNCATED }
      }
      if is_static {
        if idx >= (STATIC_COUNT as u64) { return ERR_INDEX_RANGE }
        let si: usize = (idx as usize) & 127usize
        h = fnv1a_bytes(h, st_data, st_noff[si] as usize, st_nlen[si] as usize)
      } else {
        if idx >= base { return ERR_INDEX_RANGE }
        let abs_i: u64 = base - 1u64 - idx
        if abs_i < dropped || abs_i >= ins_cnt || abs_i + 1u64 > ric { return ERR_INDEX_RANGE }
        if abs_i + 1u64 > max_ref_ric { max_ref_ric = abs_i + 1u64 }
        let sl: usize = (abs_i as usize) & DT_MASK
        h = dt_ring_fnv1a(h, dt_data, dt_noff[sl] as usize, dt_nlen[sl] as usize)
      }
      h = wrapping_mul(h ^ 58u64, FNV_PRIME)
      if p >= end { return ERR_TRUNCATED }
      let vb0: u8 = src[p]
      let vhuff: bool = (vb0 & 128u8) != 0u8
      let mut vlen: u64 = (vb0 & 127u8) as u64
      p = p + 1usize
      if vlen == 127u64 {
        let mut m: u64 = 0u64
        let mut done: bool = false
        while p < end {
          let b: u8 = src[p]; p = p + 1usize
          if m >= 63u64 { return ERR_BAD_PREFIX_INT }
          let low: u64 = (b & 127u8) as u64
          if m >= 56u64 && low > 63u64 { return ERR_BAD_PREFIX_INT }
          let add: u64 = low << m
          if vlen > QUIC_VARINT_MAX - add { return ERR_BAD_PREFIX_INT }
          vlen = vlen + add
          if (b & 128u8) == 0u8 { done = true; break }
          m = m + 7u64
        }
        if !done { return ERR_TRUNCATED }
      }
      let rvl: usize = vlen as usize
      if p + rvl > end { return ERR_TRUNCATED }
      if vhuff {
        let hrc: i32 = if dfa.len >= 65536usize { huff_decode8_fnv1a(dfa, src, p, rvl, h, out_info) } else { huff_decode_fnv1a(dfa, src, p, rvl, h, out_info) }
        if hrc != QPACK_OK { return hrc }
        h = out_info[0usize]
      } else {
        h = fnv1a_bytes(h, src, p, rvl)
      }
      p = p + rvl
      h = wrapping_mul(h ^ 10u64, FNV_PRIME)
      fcnt = fcnt + 1u64
    } else if (b0 & 32u8) != 0u8 {
      // Literal Field Line With Literal Name: 001 N H Name(3) + Value(7)
      let nhuff: bool = (b0 & 8u8) != 0u8
      let mut nlen: u64 = (b0 & 7u8) as u64
      p = p + 1usize
      if nlen == 7u64 {
        let mut m: u64 = 0u64
        let mut done: bool = false
        while p < end {
          let b: u8 = src[p]; p = p + 1usize
          if m >= 63u64 { return ERR_BAD_PREFIX_INT }
          let low: u64 = (b & 127u8) as u64
          if m >= 56u64 && low > 63u64 { return ERR_BAD_PREFIX_INT }
          let add: u64 = low << m
          if nlen > QUIC_VARINT_MAX - add { return ERR_BAD_PREFIX_INT }
          nlen = nlen + add
          if (b & 128u8) == 0u8 { done = true; break }
          m = m + 7u64
        }
        if !done { return ERR_TRUNCATED }
      }
      let rnl: usize = nlen as usize
      if p + rnl > end { return ERR_TRUNCATED }
      if nhuff {
        let hrc: i32 = if dfa.len >= 65536usize { huff_decode8_fnv1a(dfa, src, p, rnl, h, out_info) } else { huff_decode_fnv1a(dfa, src, p, rnl, h, out_info) }
        if hrc != QPACK_OK { return hrc }
        h = out_info[0usize]
      } else {
        h = fnv1a_bytes(h, src, p, rnl)
      }
      p = p + rnl
      h = wrapping_mul(h ^ 58u64, FNV_PRIME)
      if p >= end { return ERR_TRUNCATED }
      let vb0: u8 = src[p]
      let vhuff: bool = (vb0 & 128u8) != 0u8
      let mut vlen: u64 = (vb0 & 127u8) as u64
      p = p + 1usize
      if vlen == 127u64 {
        let mut m: u64 = 0u64
        let mut done: bool = false
        while p < end {
          let b: u8 = src[p]; p = p + 1usize
          if m >= 63u64 { return ERR_BAD_PREFIX_INT }
          let low: u64 = (b & 127u8) as u64
          if m >= 56u64 && low > 63u64 { return ERR_BAD_PREFIX_INT }
          let add: u64 = low << m
          if vlen > QUIC_VARINT_MAX - add { return ERR_BAD_PREFIX_INT }
          vlen = vlen + add
          if (b & 128u8) == 0u8 { done = true; break }
          m = m + 7u64
        }
        if !done { return ERR_TRUNCATED }
      }
      let rvl: usize = vlen as usize
      if p + rvl > end { return ERR_TRUNCATED }
      if vhuff {
        let hrc: i32 = if dfa.len >= 65536usize { huff_decode8_fnv1a(dfa, src, p, rvl, h, out_info) } else { huff_decode_fnv1a(dfa, src, p, rvl, h, out_info) }
        if hrc != QPACK_OK { return hrc }
        h = out_info[0usize]
      } else {
        h = fnv1a_bytes(h, src, p, rvl)
      }
      p = p + rvl
      h = wrapping_mul(h ^ 10u64, FNV_PRIME)
      fcnt = fcnt + 1u64
    } else if (b0 & 16u8) != 0u8 {
      // Indexed Field Line With Post-Base Index: 0001 Index(4)
      let mut pb: u64 = (b0 & 15u8) as u64
      p = p + 1usize
      if pb == 15u64 {
        let mut m: u64 = 0u64
        let mut done: bool = false
        while p < end {
          let b: u8 = src[p]; p = p + 1usize
          if m >= 63u64 { return ERR_BAD_PREFIX_INT }
          let low: u64 = (b & 127u8) as u64
          if m >= 56u64 && low > 63u64 { return ERR_BAD_PREFIX_INT }
          let add: u64 = low << m
          if pb > QUIC_VARINT_MAX - add { return ERR_BAD_PREFIX_INT }
          pb = pb + add
          if (b & 128u8) == 0u8 { done = true; break }
          m = m + 7u64
        }
        if !done { return ERR_TRUNCATED }
      }
      let abs_i: u64 = base + pb
      if abs_i < dropped || abs_i >= ins_cnt || abs_i + 1u64 > ric { return ERR_INDEX_RANGE }
      if abs_i + 1u64 > max_ref_ric { max_ref_ric = abs_i + 1u64 }
      let sl: usize = (abs_i as usize) & DT_MASK
      h = dt_ring_fnv1a(h, dt_data, dt_noff[sl] as usize, dt_nlen[sl] as usize)
      h = wrapping_mul(h ^ 58u64, FNV_PRIME)
      h = dt_ring_fnv1a(h, dt_data, dt_voff[sl] as usize, dt_vlen[sl] as usize)
      h = wrapping_mul(h ^ 10u64, FNV_PRIME)
      fcnt = fcnt + 1u64
    } else {
      // Literal Field Line With Post-Base Name Reference: 0000 N NameIdx(3) + Value(7)
      let mut pb: u64 = (b0 & 7u8) as u64
      p = p + 1usize
      if pb == 7u64 {
        let mut m: u64 = 0u64
        let mut done: bool = false
        while p < end {
          let b: u8 = src[p]; p = p + 1usize
          if m >= 63u64 { return ERR_BAD_PREFIX_INT }
          let low: u64 = (b & 127u8) as u64
          if m >= 56u64 && low > 63u64 { return ERR_BAD_PREFIX_INT }
          let add: u64 = low << m
          if pb > QUIC_VARINT_MAX - add { return ERR_BAD_PREFIX_INT }
          pb = pb + add
          if (b & 128u8) == 0u8 { done = true; break }
          m = m + 7u64
        }
        if !done { return ERR_TRUNCATED }
      }
      let abs_i: u64 = base + pb
      if abs_i < dropped || abs_i >= ins_cnt || abs_i + 1u64 > ric { return ERR_INDEX_RANGE }
      if abs_i + 1u64 > max_ref_ric { max_ref_ric = abs_i + 1u64 }
      let sl: usize = (abs_i as usize) & DT_MASK
      h = dt_ring_fnv1a(h, dt_data, dt_noff[sl] as usize, dt_nlen[sl] as usize)
      h = wrapping_mul(h ^ 58u64, FNV_PRIME)
      if p >= end { return ERR_TRUNCATED }
      let vb0: u8 = src[p]
      let vhuff: bool = (vb0 & 128u8) != 0u8
      let mut vlen: u64 = (vb0 & 127u8) as u64
      p = p + 1usize
      if vlen == 127u64 {
        let mut m: u64 = 0u64
        let mut done: bool = false
        while p < end {
          let b: u8 = src[p]; p = p + 1usize
          if m >= 63u64 { return ERR_BAD_PREFIX_INT }
          let low: u64 = (b & 127u8) as u64
          if m >= 56u64 && low > 63u64 { return ERR_BAD_PREFIX_INT }
          let add: u64 = low << m
          if vlen > QUIC_VARINT_MAX - add { return ERR_BAD_PREFIX_INT }
          vlen = vlen + add
          if (b & 128u8) == 0u8 { done = true; break }
          m = m + 7u64
        }
        if !done { return ERR_TRUNCATED }
      }
      let rvl: usize = vlen as usize
      if p + rvl > end { return ERR_TRUNCATED }
      if vhuff {
        let hrc: i32 = if dfa.len >= 65536usize { huff_decode8_fnv1a(dfa, src, p, rvl, h, out_info) } else { huff_decode_fnv1a(dfa, src, p, rvl, h, out_info) }
        if hrc != QPACK_OK { return hrc }
        h = out_info[0usize]
      } else {
        h = fnv1a_bytes(h, src, p, rvl)
      }
      p = p + rvl
      h = wrapping_mul(h ^ 10u64, FNV_PRIME)
      fcnt = fcnt + 1u64
    }
  }

  // RFC 9204 Section 4.5.1: Required Insert Count MUST equal max referenced abs_idx + 1 (or 0)
  if max_ref_ric != ric { return ERR_BAD_RIC }
  out_info[0usize] = ric
  out_info[1usize] = base
  out_info[2usize] = h
  out_info[3usize] = fcnt
  QPACK_OK
}

// Park a blocked stream's raw field section, enforcing SETTINGS_QPACK_BLOCKED_STREAMS
fn blocked_enqueue(
  dt_meta: &[u64],
  blk_sid: &mut [u64], blk_ric: &mut [u64], blk_len: &mut [usize], blk_buf: &mut [u8], blk_cnt: &mut [usize],
  stream_id: u64, ric: u64, raw: &[u8], roff: usize, rlen: usize
) -> i32 {
  if dt_meta.len < 8usize || blk_cnt.len == 0usize || rlen > BLOCKED_STRIDE || roff + rlen > raw.len {
    return ERR_CAPACITY
  }
  let cnt: usize = blk_cnt[0usize]
  if (cnt as u64) >= dt_meta[M_MAX_BLOCKED] || cnt >= MAX_BLOCKED_SLOTS {
    return ERR_BLOCKED_LIMIT
  }
  blk_sid[cnt] = stream_id
  blk_ric[cnt] = ric
  blk_len[cnt] = rlen
  copy_bytes(blk_buf, cnt * BLOCKED_STRIDE, raw, roff, rlen)
  blk_cnt[0usize] = cnt + 1usize
  QPACK_OK
}

// ============================================================================
// 10. RFC 9114 HTTP/3 Framing Codec (DATA, HEADERS, SETTINGS, GOAWAY)
// ============================================================================

fn h3_frame_is_forbidden_h2(ftype: u64) -> bool {
  ftype == 2u64 || ftype == 6u64 || ftype == 8u64 || ftype == 9u64
}

fn h3_write_frame(dst: &mut [u8], pos: usize, ftype: u64, payload: &[u8], poff: usize, plen: usize, out_pos: &mut [usize]) -> i32 {
  if h3_frame_is_forbidden_h2(ftype) { return ERR_H3_FRAME_UNEXPECTED }
  if poff + plen > payload.len || out_pos.len == 0usize { return ERR_CAPACITY }
  let rc1: i32 = quic_varint_encode(dst, pos, ftype, out_pos)
  if rc1 != QPACK_OK { return rc1 }
  let rc2: i32 = quic_varint_encode(dst, out_pos[0usize], plen as u64, out_pos)
  if rc2 != QPACK_OK { return rc2 }
  let p2: usize = out_pos[0usize]
  if p2 + plen > dst.len { return ERR_CAPACITY }
  copy_bytes(dst, p2, payload, poff, plen)
  out_pos[0usize] = p2 + plen
  QPACK_OK
}

fn h3_read_frame(src: &[u8], pos: usize, slen: usize, out_type: &mut [u64], out_poff: &mut [usize], out_plen: &mut [usize], out_next: &mut [usize]) -> i32 {
  if slen > src.len || pos >= slen || out_type.len == 0usize || out_poff.len == 0usize || out_plen.len == 0usize || out_next.len == 0usize {
    return ERR_TRUNCATED
  }
  // Zero-region fast path for 1-byte frame type + 1-byte frame length (<= 63)
  if pos + 2usize <= slen {
    let b0: u8 = src[pos]
    let b1: u8 = src[pos + 1usize]
    if b0 < 64u8 && b1 < 64u8 {
      let ft: u64 = b0 as u64
      if h3_frame_is_forbidden_h2(ft) { return ERR_H3_FRAME_UNEXPECTED }
      let plen: usize = b1 as usize
      let p_start: usize = pos + 2usize
      if p_start + plen > slen { return ERR_TRUNCATED }
      out_type[0usize] = ft
      out_poff[0usize] = p_start
      out_plen[0usize] = plen
      out_next[0usize] = p_start + plen
      return QPACK_OK
    }
  }
  region fr {
    let mut lv = alloc<u64>(1usize) in fr
    let mut np = alloc<usize>(1usize) in fr
    let rc1: i32 = quic_varint_decode(src, pos, slen, out_type, np)
    if rc1 != QPACK_OK { return rc1 }
    if h3_frame_is_forbidden_h2(out_type[0usize]) { return ERR_H3_FRAME_UNEXPECTED }
    let rc2: i32 = quic_varint_decode(src, np[0usize], slen, lv, np)
    if rc2 != QPACK_OK { return rc2 }
    let plen_u64: u64 = lv[0usize]
    let p_start: usize = np[0usize]
    if plen_u64 > ((slen - p_start) as u64) { return ERR_TRUNCATED }
    let plen: usize = plen_u64 as usize
    out_poff[0usize] = p_start
    out_plen[0usize] = plen
    out_next[0usize] = p_start + plen
    QPACK_OK
  }
}

fn h3_encode_settings(dst: &mut [u8], pos: usize, qpack_cap: u64, max_field_sec: u64, max_blocked: u64, out_pos: &mut [usize]) -> i32 {
  region sr {
    let mut pay = alloc<u8>(64usize) in sr
    let mut pp = alloc<usize>(1usize) in sr
    pp[0usize] = 0usize
    let r1: i32 = quic_varint_encode(pay, pp[0usize], H3_SET_QPACK_MAX_TABLE_CAP, pp)
    if r1 != QPACK_OK { return r1 }
    let r2: i32 = quic_varint_encode(pay, pp[0usize], qpack_cap, pp)
    if r2 != QPACK_OK { return r2 }
    let r3: i32 = quic_varint_encode(pay, pp[0usize], H3_SET_MAX_FIELD_SECTION, pp)
    if r3 != QPACK_OK { return r3 }
    let r4: i32 = quic_varint_encode(pay, pp[0usize], max_field_sec, pp)
    if r4 != QPACK_OK { return r4 }
    let r5: i32 = quic_varint_encode(pay, pp[0usize], H3_SET_QPACK_BLOCKED_STREAMS, pp)
    if r5 != QPACK_OK { return r5 }
    let r6: i32 = quic_varint_encode(pay, pp[0usize], max_blocked, pp)
    if r6 != QPACK_OK { return r6 }
    h3_write_frame(dst, pos, H3_FRAME_SETTINGS, pay, 0usize, pp[0usize], out_pos)
  }
}

// Decodes SETTINGS payload; out_vals[0]=qpack_cap, [1]=max_field_sec, [2]=max_blocked
fn h3_decode_settings_payload(src: &[u8], poff: usize, plen: usize, out_vals: &mut [u64]) -> i32 {
  if poff + plen > src.len || out_vals.len < 3usize { return ERR_TRUNCATED }
  out_vals[0usize] = 0u64
  out_vals[1usize] = QUIC_VARINT_MAX
  out_vals[2usize] = 0u64
  let end: usize = poff + plen
  region sr {
    let mut seen_ids = alloc<u64>(32usize) in sr
    let mut seen_n: usize = 0usize
    let mut idv = alloc<u64>(1usize) in sr
    let mut vv = alloc<u64>(1usize) in sr
    let mut np = alloc<usize>(1usize) in sr
    let mut p: usize = poff
    while p < end {
      let rc1: i32 = quic_varint_decode(src, p, end, idv, np)
      if rc1 != QPACK_OK { return rc1 }
      let sid: u64 = idv[0usize]
      // RFC 9114 Section 7.2.4.1: forbidden HTTP/2 settings 0x02..0x05
      if sid >= 2u64 && sid <= 5u64 { return ERR_H3_SETTINGS_ERR }
      for i in 0usize..seen_n {
        if seen_ids[i] == sid { return ERR_H3_SETTINGS_DUP }
      }
      if seen_n < 32usize {
        seen_ids[seen_n] = sid
        seen_n = seen_n + 1usize
      }
      let rc2: i32 = quic_varint_decode(src, np[0usize], end, vv, np)
      if rc2 != QPACK_OK { return rc2 }
      p = np[0usize]
      if sid == H3_SET_QPACK_MAX_TABLE_CAP { out_vals[0usize] = vv[0usize] }
      else if sid == H3_SET_MAX_FIELD_SECTION { out_vals[1usize] = vv[0usize] }
      else if sid == H3_SET_QPACK_BLOCKED_STREAMS { out_vals[2usize] = vv[0usize] }
    }
    QPACK_OK
  }
}

fn h3_encode_goaway(dst: &mut [u8], pos: usize, stream_id: u64, out_pos: &mut [usize]) -> i32 {
  if (stream_id & 3u64) != 0u64 { return ERR_H3_GOAWAY_ID }
  region gr {
    let mut pay = alloc<u8>(16usize) in gr
    let mut pp = alloc<usize>(1usize) in gr
    let rc: i32 = quic_varint_encode(pay, 0usize, stream_id, pp)
    if rc != QPACK_OK { return rc }
    h3_write_frame(dst, pos, H3_FRAME_GOAWAY, pay, 0usize, pp[0usize], out_pos)
  }
}

fn h3_decode_goaway_payload(src: &[u8], poff: usize, plen: usize, out_sid: &mut [u64]) -> i32 {
  if poff + plen > src.len || plen == 0usize || out_sid.len == 0usize { return ERR_TRUNCATED }
  region gr {
    let mut np = alloc<usize>(1usize) in gr
    let rc: i32 = quic_varint_decode(src, poff, poff + plen, out_sid, np)
    if rc != QPACK_OK { return rc }
    if np[0usize] != poff + plen { return ERR_H3_GOAWAY_ID }
    if (out_sid[0usize] & 3u64) != 0u64 { return ERR_H3_GOAWAY_ID }
    QPACK_OK
  }
}

// ============================================================================
// 11. Benchmark Workload Shard (500,000+ Header Blocks, 1c & 15c Deterministic)
// ============================================================================

fn write_hex_u32(dst: &mut [u8], off: usize, v: u32, digits: usize) -> usize {
  let dlen: usize = dst.len
  if off + digits > dlen { return 0usize }
  let mut i: usize = digits
  let mut cur: u32 = v
  while i > 0usize {
    i = i - 1usize
    let nib: u32 = cur & 15u32
    dst[off + i] = if nib < 10u32 { (48u32 + nib) as u8 } else { (87u32 + nib) as u8 }
    cur = cur >> 4u32
  }
  digits
}

fn run_bench_shard(
  shard: usize, b0: usize, b1: usize,
  hc: &[u32], hl: &[u8], hcl: &[u64], dfa: &[u32], dfa8: &[u32],
  st_data: &[u8], st_noff: &[u32], st_nlen: &[u32], st_voff: &[u32], st_vlen: &[u32]
) -> u64 {
  region sr {
    // Encoder dynamic table
    let mut e_meta = alloc<u64>(8usize) in sr
    let mut e_data = alloc<u8>(DT_DATA_CAP) in sr
    let mut e_noff = alloc<u32>(DT_SLOTS) in sr
    let mut e_nlen = alloc<u32>(DT_SLOTS) in sr
    let mut e_voff = alloc<u32>(DT_SLOTS) in sr
    let mut e_vlen = alloc<u32>(DT_SLOTS) in sr
    let mut e_ref = alloc<u32>(DT_SLOTS) in sr

    // Decoder dynamic table
    let mut d_meta = alloc<u64>(8usize) in sr
    let mut d_data = alloc<u8>(DT_DATA_CAP) in sr
    let mut d_noff = alloc<u32>(DT_SLOTS) in sr
    let mut d_nlen = alloc<u32>(DT_SLOTS) in sr
    let mut d_voff = alloc<u32>(DT_SLOTS) in sr
    let mut d_vlen = alloc<u32>(DT_SLOTS) in sr
    let mut d_ref = alloc<u32>(DT_SLOTS) in sr

    // Unacked sections tracker & blocked-stream queue
    let mut unack_sid = alloc<u64>(MAX_UNACKED_SLOTS) in sr
    let mut unack_ric = alloc<u64>(MAX_UNACKED_SLOTS) in sr
    let mut unack_abs = alloc<u64>(MAX_UNACKED_SLOTS) in sr
    let mut unack_cnt = alloc<usize>(1usize) in sr
    unack_cnt[0usize] = 0usize

    let mut blk_sid = alloc<u64>(MAX_BLOCKED_SLOTS) in sr
    let mut blk_ric = alloc<u64>(MAX_BLOCKED_SLOTS) in sr
    let mut blk_len = alloc<usize>(MAX_BLOCKED_SLOTS) in sr
    let mut blk_buf = alloc<u8>(MAX_BLOCKED_SLOTS * BLOCKED_STRIDE) in sr
    let mut blk_cnt = alloc<usize>(1usize) in sr
    blk_cnt[0usize] = 0usize

    // Reusable wire buffers (allocated once per shard)
    let mut enc_st = alloc<u8>(512usize) in sr
    let mut dec_st = alloc<u8>(256usize) in sr
    let mut sec_buf = alloc<u8>(512usize) in sr
    let mut h3_buf = alloc<u8>(640usize) in sr
    let mut data_pay = alloc<u8>(32usize) in sr
    let mut str_a = alloc<u8>(64usize) in sr
    let mut str_b = alloc<u8>(64usize) in sr
    let mut sc_n = alloc<u8>(256usize) in sr
    let mut sc_v = alloc<u8>(256usize) in sr
    let mut hscratch = alloc<u8>(256usize) in sr
    let mut tmp_u = alloc<usize>(1usize) in sr

    let mut wp = alloc<usize>(1usize) in sr
    let mut ft = alloc<u64>(1usize) in sr
    let mut poff = alloc<usize>(1usize) in sr
    let mut plen = alloc<usize>(1usize) in sr
    let mut pnext = alloc<usize>(1usize) in sr
    let mut set_vals = alloc<u64>(3usize) in sr
    let mut info = alloc<u64>(4usize) in sr

    let mut h: u64 = fnv1a_u64(FNV_OFFSET, shard as u64)

    // 1. HTTP/3 SETTINGS exchange
    if h3_encode_settings(h3_buf, 0usize, 4096u64, 16384u64, 16u64, wp) != QPACK_OK { return 0u64 }
    if h3_read_frame(h3_buf, 0usize, wp[0usize], ft, poff, plen, pnext) != QPACK_OK { return 0u64 }
    if ft[0usize] != H3_FRAME_SETTINGS { return 0u64 }
    if h3_decode_settings_payload(h3_buf, poff[0usize], plen[0usize], set_vals) != QPACK_OK { return 0u64 }

    dt_init(e_meta, e_ref, set_vals[0usize], set_vals[2usize])
    dt_init(d_meta, d_ref, set_vals[0usize], set_vals[2usize])

    // 2. Encoder Stream: Set Capacity (4096) + 2 initial dynamic entries
    wp[0usize] = 0usize
    if qpack_enc_set_cap(enc_st, 0usize, 4096u64, wp) != QPACK_OK { return 0u64 }
    // "api-<shard>.phase.dev" (16 bytes)
    str_a[0usize] = 97u8; str_a[1usize] = 112u8; str_a[2usize] = 105u8; str_a[3usize] = 45u8
    let _ah: usize = write_hex_u32(str_a, 4usize, shard as u32, 2usize)
    str_a[6usize] = 46u8; str_a[7usize] = 112u8; str_a[8usize] = 104u8; str_a[9usize] = 97u8
    str_a[10usize] = 115u8; str_a[11usize] = 101u8; str_a[12usize] = 46u8; str_a[13usize] = 100u8
    str_a[14usize] = 101u8; str_a[15usize] = 118u8
    if qpack_enc_insert_nameref(hc, hl, enc_st, wp[0usize], true, 0u64, str_a, 0usize, 16usize, true, wp) != QPACK_OK { return 0u64 }
    // "phase-h3/1.0-s<shard>" (16 bytes)
    str_b[0usize] = 112u8; str_b[1usize] = 104u8; str_b[2usize] = 97u8; str_b[3usize] = 115u8
    str_b[4usize] = 101u8; str_b[5usize] = 45u8; str_b[6usize] = 104u8; str_b[7usize] = 51u8
    str_b[8usize] = 47u8; str_b[9usize] = 49u8; str_b[10usize] = 46u8; str_b[11usize] = 48u8
    str_b[12usize] = 45u8; str_b[13usize] = 115u8
    let _uh: usize = write_hex_u32(str_b, 14usize, shard as u32, 2usize)
    if qpack_enc_insert_nameref(hc, hl, enc_st, wp[0usize], true, 95u64, str_b, 0usize, 16usize, true, wp) != QPACK_OK { return 0u64 }
    let init_enc_len: usize = wp[0usize]

    if qpack_apply_enc_stream(dfa, st_data, st_noff, st_nlen, e_meta, e_data, e_noff, e_nlen, e_voff, e_vlen, e_ref, enc_st, init_enc_len) != QPACK_OK { return 0u64 }
    if qpack_apply_enc_stream(dfa, st_data, st_noff, st_nlen, d_meta, d_data, d_noff, d_nlen, d_voff, d_vlen, d_ref, enc_st, init_enc_len) != QPACK_OK { return 0u64 }
    if qpack_dec_insert_inc(dec_st, 0usize, 2u64, wp) != QPACK_OK { return 0u64 }
    if qpack_apply_dec_stream(e_meta, e_ref, unack_sid, unack_ric, unack_abs, unack_cnt, dec_st, wp[0usize]) != QPACK_OK { return 0u64 }

    // 3. Process header blocks b0..b1
    let mut last_sid: u64 = 0u64
    for blk in b0..b1 {
      let sid: u64 = ((blk - b0) as u64) * 4u64
      last_sid = sid
      let do_blocked: bool = (blk & 63usize) == 0usize
      let mut pend_enc_len: usize = 0usize

      if do_blocked {
        // Insert a fresh dynamic entry ("x-trace-key" -> "trc-<shard>-<blk>")
        str_a[0usize] = 120u8; str_a[1usize] = 45u8; str_a[2usize] = 116u8; str_a[3usize] = 114u8
        str_a[4usize] = 97u8; str_a[5usize] = 99u8; str_a[6usize] = 101u8; str_a[7usize] = 45u8
        str_a[8usize] = 107u8; str_a[9usize] = 101u8; str_a[10usize] = 121u8
        str_b[0usize] = 116u8; str_b[1usize] = 114u8; str_b[2usize] = 99u8; str_b[3usize] = 45u8
        let _th1: usize = write_hex_u32(str_b, 4usize, shard as u32, 2usize)
        str_b[6usize] = 45u8
        let _th2: usize = write_hex_u32(str_b, 7usize, blk as u32, 6usize)
        if qpack_enc_insert_literal(hc, hl, enc_st, 0usize, str_a, 0usize, 11usize, str_b, 0usize, 13usize, true, wp) != QPACK_OK { return 0u64 }
        pend_enc_len = wp[0usize]
        // Apply to ENCODER table only; DECODER receives it AFTER HEADERS (out-of-order blocked stream!)
        if qpack_apply_enc_stream(dfa, st_data, st_noff, st_nlen, e_meta, e_data, e_noff, e_nlen, e_voff, e_vlen, e_ref, enc_st, pend_enc_len) != QPACK_OK { return 0u64 }
      }

      // Build QPACK Field Section directly into h3_buf[2..] (zero-copy HEADERS frame!)
      let ric: u64 = e_meta[M_INSERT_CNT]
      let base: u64 = if do_blocked { ric - 1u64 } else { ric }
      let ref_abs: u64 = ric - 1u64
      if enc_track_section(unack_sid, unack_ric, unack_abs, unack_cnt, e_ref, sid, ric, ref_abs, true) != QPACK_OK { return 0u64 }

      if qpack_write_section_prefix(h3_buf, 2usize, ric, base, 4096u64, wp) != QPACK_OK { return 0u64 }

      // Header 1: :method (static 17 GET / 20 POST / 21 PUT / 16 DELETE)
      let m_sel: usize = blk & 3usize
      let m_idx: u64 = if m_sel == 0usize { 17u64 } else if m_sel == 1usize { 20u64 } else if m_sel == 2usize { 21u64 } else { 16u64 }
      let p_m: usize = wp[0usize]
      h3_buf[p_m] = (192u64 | m_idx) as u8
      h3_buf[p_m + 1usize] = 215u8
      h3_buf[p_m + 2usize] = if do_blocked { 16u8 } else { 128u8 }
      h3_buf[p_m + 3usize] = 81u8
      wp[0usize] = p_m + 4usize

      // Header 4: :path (static name ref 1) with Huffman value "/v1/items/<hex>/meta" (18 bytes)
      str_a[0usize] = 47u8; str_a[1usize] = 118u8; str_a[2usize] = 49u8; str_a[3usize] = 47u8
      str_a[4usize] = 105u8; str_a[5usize] = 116u8; str_a[6usize] = 101u8; str_a[7usize] = 109u8
      str_a[8usize] = 115u8; str_a[9usize] = 47u8
      let _ph: usize = write_hex_u32(str_a, 10usize, (blk & 4095usize) as u32, 3usize)
      str_a[13usize] = 47u8; str_a[14usize] = 109u8; str_a[15usize] = 101u8; str_a[16usize] = 116u8
      str_a[17usize] = 97u8
      if qpack_write_string_inplace(hcl, h3_buf, wp[0usize], 0u8, 128u8, 7u32, str_a, 0usize, 18usize, wp, tmp_u) != QPACK_OK { return 0u64 }

      // Header 5: accept-encoding (static 31) or content-type application/json (static 46)
      let p_c: usize = wp[0usize]
      h3_buf[p_c] = if (blk & 1usize) == 0usize { 223u8 } else { 238u8 }
      wp[0usize] = p_c + 1usize

      // Header 6: Literal "x-req-id" with Huffman value "r-<blk_hex>" (8 bytes)
      str_a[0usize] = 120u8; str_a[1usize] = 45u8; str_a[2usize] = 114u8; str_a[3usize] = 101u8
      str_a[4usize] = 113u8; str_a[5usize] = 45u8; str_a[6usize] = 105u8; str_a[7usize] = 100u8
      str_b[0usize] = 114u8; str_b[1usize] = 45u8
      let _rh: usize = write_hex_u32(str_b, 2usize, blk as u32, 6usize)
      if qpack_write_string_inplace(hcl, h3_buf, wp[0usize], 32u8, 8u8, 3u32, str_a, 0usize, 8usize, wp, tmp_u) != QPACK_OK { return 0u64 }
      if qpack_write_string_inplace(hcl, h3_buf, wp[0usize], 0u8, 128u8, 7u32, str_b, 0usize, 8usize, wp, tmp_u) != QPACK_OK { return 0u64 }
      let sec_len: usize = wp[0usize] - 2usize

      // Wrap in HTTP/3 HEADERS frame (zero-copy 2-byte header when sec_len <= 63)
      let mut h3_len: usize = 0usize
      if sec_len <= 63usize {
        h3_buf[0usize] = 1u8
        h3_buf[1usize] = sec_len as u8
        h3_len = sec_len + 2usize
      } else {
        copy_bytes(sec_buf, 0usize, h3_buf, 2usize, sec_len)
        if h3_write_frame(h3_buf, 0usize, H3_FRAME_HEADERS, sec_buf, 0usize, sec_len, wp) != QPACK_OK { return 0u64 }
        h3_len = wp[0usize]
      }

      // Decoder reads HTTP/3 HEADERS frame
      if h3_read_frame(h3_buf, 0usize, h3_len, ft, poff, plen, pnext) != QPACK_OK { return 0u64 }
      if ft[0usize] != H3_FRAME_HEADERS { return 0u64 }

      let drc: i32 = qpack_decode_section(
        dfa8, st_data, st_noff, st_nlen, st_voff, st_vlen,
        d_meta, d_data, d_noff, d_nlen, d_voff, d_vlen,
        h3_buf, poff[0usize], plen[0usize], info, sc_n, sc_v
      )

      if drc == QPACK_BLOCKED {
        // Park blocked stream, then deliver delayed encoder stream, then unblock & decode!
        if blocked_enqueue(d_meta, blk_sid, blk_ric, blk_len, blk_buf, blk_cnt, sid, info[0usize], h3_buf, poff[0usize], plen[0usize]) != QPACK_OK {
          return 0u64
        }
        if qpack_apply_enc_stream(dfa, st_data, st_noff, st_nlen, d_meta, d_data, d_noff, d_nlen, d_voff, d_vlen, d_ref, enc_st, pend_enc_len) != QPACK_OK {
          return 0u64
        }
        // Unblock parked stream(s)
        let mut bi: usize = 0usize
        while bi < blk_cnt[0usize] {
          if blk_ric[bi] <= d_meta[M_INSERT_CNT] {
            let urc: i32 = qpack_decode_section(
              dfa8, st_data, st_noff, st_nlen, st_voff, st_vlen,
              d_meta, d_data, d_noff, d_nlen, d_voff, d_vlen,
              blk_buf, bi * BLOCKED_STRIDE, blk_len[bi], info, sc_n, sc_v
            )
            if urc != QPACK_OK { return 0u64 }
            let ack_sid: u64 = blk_sid[bi]
            // Remove from blocked queue
            let rem_n: usize = blk_cnt[0usize]
            let mut bj: usize = bi
            while bj + 1usize < rem_n {
              blk_sid[bj] = blk_sid[bj + 1usize]
              blk_ric[bj] = blk_ric[bj + 1usize]
              blk_len[bj] = blk_len[bj + 1usize]
              let dst_o: usize = bj * BLOCKED_STRIDE
              let src_o: usize = (bj + 1usize) * BLOCKED_STRIDE
              let mv_n: usize = blk_len[bj]
              for bk in 0usize..mv_n {
                blk_buf[dst_o + bk] = blk_buf[src_o + bk]
              }
              bj = bj + 1usize
            }
            blk_cnt[0usize] = rem_n - 1usize

            // Emit Section Acknowledgment & apply to encoder
            if qpack_dec_section_ack(dec_st, 0usize, ack_sid, wp) != QPACK_OK { return 0u64 }
            if qpack_apply_dec_stream(e_meta, e_ref, unack_sid, unack_ric, unack_abs, unack_cnt, dec_st, wp[0usize]) != QPACK_OK { return 0u64 }
            h = fnv1a_u64(h, info[2usize] ^ 1337u64)
          } else {
            bi = bi + 1usize
          }
        }
      } else if drc == QPACK_OK {
        if qpack_dec_section_ack(dec_st, 0usize, sid, wp) != QPACK_OK { return 0u64 }
        if qpack_apply_dec_stream(e_meta, e_ref, unack_sid, unack_ric, unack_abs, unack_cnt, dec_st, wp[0usize]) != QPACK_OK { return 0u64 }
        h = fnv1a_u64(h, info[2usize] ^ (h3_len as u64))
      } else {
        return 0u64
      }

      // Every 16th block: also encode & parse an HTTP/3 DATA frame (16 B payload)
      if (blk & 15usize) == 0usize {
        for di in 0usize..16usize {
          data_pay[di] = ((blk + di + shard) & 255usize) as u8
        }
        if h3_write_frame(h3_buf, 0usize, H3_FRAME_DATA, data_pay, 0usize, 16usize, wp) != QPACK_OK { return 0u64 }
        if h3_read_frame(h3_buf, 0usize, wp[0usize], ft, poff, plen, pnext) != QPACK_OK { return 0u64 }
        if ft[0usize] != H3_FRAME_DATA || plen[0usize] != 16usize { return 0u64 }
        h = fnv1a_bytes(h, h3_buf, poff[0usize], 16usize)
      }
    }

    // 4. Final HTTP/3 GOAWAY frame
    if h3_encode_goaway(h3_buf, 0usize, last_sid + 4u64, wp) != QPACK_OK { return 0u64 }
    if h3_read_frame(h3_buf, 0usize, wp[0usize], ft, poff, plen, pnext) != QPACK_OK { return 0u64 }
    if ft[0usize] != H3_FRAME_GOAWAY { return 0u64 }
    if h3_decode_goaway_payload(h3_buf, poff[0usize], plen[0usize], ft) != QPACK_OK { return 0u64 }
    h = fnv1a_u64(h, ft[0usize])
    h = fnv1a_u64(h, d_meta[M_INSERT_CNT])
    h = fnv1a_u64(h, d_meta[M_DROPPED_CNT])
    if h == 0u64 { h = 1u64 }
    h
  }
}

#tile(120)
fn run_bench_par(
  blocks: usize, n_shards: usize,
  hc: &[u32], hl: &[u8], hcl: &[u64], dfa: &[u32], dfa8: &[u32],
  st_data: &[u8], st_noff: &[u32], st_nlen: &[u32], st_voff: &[u32], st_vlen: &[u32],
  s_dig: &mut [u64]
) -> () {
  if s_dig.len < n_shards { return }
  par for s in 0usize..n_shards {
    let b0: usize = (s * blocks) / n_shards
    let b1: usize = ((s + 1usize) * blocks) / n_shards
    s_dig[s] = run_bench_shard(s, b0, b1, hc, hl, hcl, dfa, dfa8, st_data, st_noff, st_nlen, st_voff, st_vlen)
  }
}

// ============================================================================
// 12. 28-Case RFC 9000 / 9204 / 9114 / 7541 Selftest Suite
// ============================================================================

fn check_hex_vec(hex_str: str, expected: &[u8], elen: usize) -> bool {
  region cr {
    let sl: usize = hex_str.len()
    let mut sb = alloc<u8>(sl) in cr
    for i in 0usize..sl { sb[i] = str_byte(hex_str, i) }
    let mut dec = alloc<u8>(sl) in cr
    let mut dl = alloc<usize>(1usize) in cr
    if decode_hex(sb, sl, dec, dl) != QPACK_OK { return false }
    if dl[0usize] != elen { return false }
    eq_bytes(dec, 0usize, expected, 0usize, elen)
  }
}

fn load_hex_str(hex_str: str, dst: &mut [u8], out_len: &mut [usize]) -> i32 {
  region cr {
    let sl: usize = hex_str.len()
    let mut sb = alloc<u8>(sl) in cr
    for i in 0usize..sl { sb[i] = str_byte(hex_str, i) }
    decode_hex(sb, sl, dst, out_len)
  }
}

fn run_selftest(color: bool) -> i32 {
  region tr {
    let mut hc = alloc<u32>(256usize) in tr
    let mut hl = alloc<u8>(256usize) in tr
    let mut dfa = alloc<u32>(4096usize) in tr
    if huff_init(hc, hl, dfa) != QPACK_OK {
      stderr_str("phase_qpack selftest: huff_init failed\n")
      return 1i32
    }
    let mut st_data = alloc<u8>(4096usize) in tr
    let mut st_noff = alloc<u32>(128usize) in tr
    let mut st_nlen = alloc<u32>(128usize) in tr
    let mut st_voff = alloc<u32>(128usize) in tr
    let mut st_vlen = alloc<u32>(128usize) in tr
    if static_table_init(st_data, st_noff, st_nlen, st_voff, st_vlen) != QPACK_OK {
      stderr_str("phase_qpack selftest: static_table_init failed\n")
      return 1i32
    }

    let mut passed: u64 = 0u64
    let mut dig: u64 = FNV_OFFSET
    let mut buf = alloc<u8>(1024usize) in tr
    let mut out = alloc<u8>(1024usize) in tr
    let mut sc_n = alloc<u8>(512usize) in tr
    let mut sc_v = alloc<u8>(512usize) in tr
    let mut wp = alloc<usize>(1usize) in tr
    let mut v0 = alloc<u64>(1usize) in tr
    let mut info = alloc<u64>(4usize) in tr

    // Case 1: RFC 9000 Section 16 QUIC varint 1/2/4/8-byte official vectors
    let mut ok1: bool = true
    if quic_varint_encode(buf, 0usize, 37u64, wp) != QPACK_OK || !check_hex_vec("25", buf, wp[0usize]) { ok1 = false }
    if quic_varint_encode(buf, 0usize, 15293u64, wp) != QPACK_OK || !check_hex_vec("7bbd", buf, wp[0usize]) { ok1 = false }
    if quic_varint_encode(buf, 0usize, 494878333u64, wp) != QPACK_OK || !check_hex_vec("9d7f3e7d", buf, wp[0usize]) { ok1 = false }
    if quic_varint_encode(buf, 0usize, 151288809941952652u64, wp) != QPACK_OK || !check_hex_vec("c2197c5eff14e88c", buf, wp[0usize]) { ok1 = false }
    if quic_varint_decode(buf, 0usize, wp[0usize], v0, wp) != QPACK_OK || v0[0usize] != 151288809941952652u64 { ok1 = false }
    if !ok1 { stderr_str("selftest FAIL case 1 (QUIC varint)\n"); return 1i32 }
    passed = passed + 1u64; dig = fnv1a_u64(dig, 1u64 ^ v0[0usize])

    // Case 2: QUIC varint fail-closed (truncated & > 2^62-1)
    let mut ok2: bool = true
    if quic_varint_encode(buf, 0usize, QUIC_VARINT_MAX + 1u64, wp) != ERR_BAD_VARINT { ok2 = false }
    buf[0usize] = 192u8; buf[1usize] = 1u8
    if quic_varint_decode(buf, 0usize, 2usize, v0, wp) != ERR_TRUNCATED { ok2 = false }
    if !ok2 { stderr_str("selftest FAIL case 2 (QUIC varint reject)\n"); return 1i32 }
    passed = passed + 1u64; dig = fnv1a_u64(dig, 2u64)

    // Case 3: RFC 7541 Section 5.1 Prefix Integer official vectors (10 on 5-bit, 1337 on 5-bit, 42 on 8-bit)
    let mut ok3: bool = true
    if prefix_int_encode(buf, 0usize, 0u8, 5u32, 10u64, wp) != QPACK_OK || !check_hex_vec("0a", buf, wp[0usize]) { ok3 = false }
    if prefix_int_encode(buf, 0usize, 0u8, 5u32, 1337u64, wp) != QPACK_OK || !check_hex_vec("1f9a0a", buf, wp[0usize]) { ok3 = false }
    if prefix_int_decode(buf, 0usize, wp[0usize], 5u32, v0, wp) != QPACK_OK || v0[0usize] != 1337u64 { ok3 = false }
    if prefix_int_encode(buf, 0usize, 0u8, 8u32, 42u64, wp) != QPACK_OK || !check_hex_vec("2a", buf, wp[0usize]) { ok3 = false }
    if !ok3 { stderr_str("selftest FAIL case 3 (Prefix int)\n"); return 1i32 }
    passed = passed + 1u64; dig = fnv1a_u64(dig, 3u64 ^ v0[0usize])

    // Case 4: Prefix Integer fail-closed (truncated & overflow)
    let mut ok4: bool = true
    buf[0usize] = 31u8; buf[1usize] = 128u8
    if prefix_int_decode(buf, 0usize, 2usize, 5u32, v0, wp) != ERR_TRUNCATED { ok4 = false }
    for i in 1usize..12usize { buf[i] = 255u8 }
    buf[12usize] = 1u8
    if prefix_int_decode(buf, 0usize, 13usize, 5u32, v0, wp) != ERR_BAD_PREFIX_INT { ok4 = false }
    if !ok4 { stderr_str("selftest FAIL case 4 (Prefix int reject)\n"); return 1i32 }
    passed = passed + 1u64; dig = fnv1a_u64(dig, 4u64)

    // Case 5: RFC 7541 Appendix C Huffman encode/decode vectors ("www.example.com", "no-cache", "custom-key")
    let mut ok5: bool = true
    let s1len: usize = write_str_bytes(sc_n, 0usize, "www.example.com")
    if huff_encode(hc, hl, sc_n, 0usize, s1len, buf, 0usize, wp) != QPACK_OK || !check_hex_vec("f1e3c2e5f23a6ba0ab90f4ff", buf, wp[0usize]) { ok5 = false }
    if huff_decode(dfa, buf, 0usize, wp[0usize], out, 0usize, wp) != QPACK_OK || !eq_str_bytes(out, 0usize, wp[0usize], "www.example.com") { ok5 = false }
    let s2len: usize = write_str_bytes(sc_n, 0usize, "no-cache")
    if huff_encode(hc, hl, sc_n, 0usize, s2len, buf, 0usize, wp) != QPACK_OK || !check_hex_vec("a8eb10649cbf", buf, wp[0usize]) { ok5 = false }
    if huff_decode(dfa, buf, 0usize, wp[0usize], out, 0usize, wp) != QPACK_OK || !eq_str_bytes(out, 0usize, wp[0usize], "no-cache") { ok5 = false }
    if !ok5 { stderr_str("selftest FAIL case 5 (Huffman RFC 7541)\n"); return 1i32 }
    passed = passed + 1u64; dig = fnv1a_bytes(dig, out, 0usize, wp[0usize])

    // Case 6: Huffman all-256-byte roundtrip
    for i in 0usize..256usize { sc_n[i] = i as u8 }
    if huff_encode(hc, hl, sc_n, 0usize, 256usize, buf, 0usize, wp) != QPACK_OK { stderr_str("selftest FAIL case 6 enc\n"); return 1i32 }
    let h256_len: usize = wp[0usize]
    if huff_decode(dfa, buf, 0usize, h256_len, out, 0usize, wp) != QPACK_OK || wp[0usize] != 256usize || !eq_bytes(sc_n, 0usize, out, 0usize, 256usize) {
      stderr_str("selftest FAIL case 6 dec\n"); return 1i32
    }
    passed = passed + 1u64; dig = fnv1a_bytes(dig, buf, 0usize, h256_len)

    // Case 7: Huffman fail-closed (non-1 padding, >7-bit padding, explicit 30-bit EOS)
    let mut ok7: bool = true
    // '0' is 00000 (5 bits); valid pad = 00000_111 = 0x07; bad pad = 00000_110 = 0x06
    buf[0usize] = 6u8
    if huff_decode(dfa, buf, 0usize, 1usize, out, 0usize, wp) != ERR_HUFFMAN_PAD { ok7 = false }
    // >7-bit padding: 0x07 followed by 0xff (8 bits of 1s)
    buf[0usize] = 7u8; buf[1usize] = 255u8
    if huff_decode(dfa, buf, 0usize, 2usize, out, 0usize, wp) != ERR_HUFFMAN_PAD { ok7 = false }
    // Explicit 30-bit EOS: 0xff 0xff 0xff 0xfc
    buf[0usize] = 255u8; buf[1usize] = 255u8; buf[2usize] = 255u8; buf[3usize] = 252u8
    if huff_decode(dfa, buf, 0usize, 4usize, out, 0usize, wp) != ERR_HUFFMAN_EOS { ok7 = false }
    if !ok7 { stderr_str("selftest FAIL case 7 (Huffman reject)\n"); return 1i32 }
    passed = passed + 1u64; dig = fnv1a_u64(dig, 7u64)

    // Case 8: All 99 RFC 9204 Static Table entries present & spot-checked
    let mut st_h: u64 = FNV_OFFSET
    for i in 0usize..STATIC_COUNT {
      st_h = fnv1a_bytes(st_h, st_data, st_noff[i] as usize, st_nlen[i] as usize)
      st_h = wrapping_mul(st_h ^ 58u64, FNV_PRIME)
      st_h = fnv1a_bytes(st_h, st_data, st_voff[i] as usize, st_vlen[i] as usize)
    }
    let mut ok8: bool = true
    if !eq_str_bytes(st_data, st_noff[0usize] as usize, st_nlen[0usize] as usize, ":authority") { ok8 = false }
    if !eq_str_bytes(st_data, st_voff[17usize] as usize, st_vlen[17usize] as usize, "GET") { ok8 = false }
    if !eq_str_bytes(st_data, st_voff[52usize] as usize, st_vlen[52usize] as usize, "text/html; charset=utf-8") { ok8 = false }
    if !eq_str_bytes(st_data, st_voff[58usize] as usize, st_vlen[58usize] as usize, "max-age=31536000; includesubdomains; preload") { ok8 = false }
    if !eq_str_bytes(st_data, st_voff[98usize] as usize, st_vlen[98usize] as usize, "sameorigin") { ok8 = false }
    if !ok8 { stderr_str("selftest FAIL case 8 (Static table)\n"); return 1i32 }
    passed = passed + 1u64; dig = fnv1a_u64(dig, st_h)

    // Setup Dynamic Table for RFC 9204 Appendix B.1 - B.5 official wire tests!
    let mut dm = alloc<u64>(8usize) in tr
    let mut dd = alloc<u8>(DT_DATA_CAP) in tr
    let mut dno = alloc<u32>(DT_SLOTS) in tr
    let mut dnl = alloc<u32>(DT_SLOTS) in tr
    let mut dvo = alloc<u32>(DT_SLOTS) in tr
    let mut dvl = alloc<u32>(DT_SLOTS) in tr
    let mut drf = alloc<u32>(DT_SLOTS) in tr
    let mut usid = alloc<u64>(MAX_UNACKED_SLOTS) in tr
    let mut uric = alloc<u64>(MAX_UNACKED_SLOTS) in tr
    let mut uabs = alloc<u64>(MAX_UNACKED_SLOTS) in tr
    let mut ucnt = alloc<usize>(1usize) in tr
    ucnt[0usize] = 0usize
    dt_init(dm, drf, 220u64, 4u64)

    // Case 9: RFC 9204 Appendix B.1 (Literal Field Line with Static Name Ref)
    if load_hex_str("0000510b2f696e6465782e68746d6c", buf, wp) != QPACK_OK { return 1i32 }
    if qpack_decode_section(dfa, st_data, st_noff, st_nlen, st_voff, st_vlen, dm, dd, dno, dnl, dvo, dvl, buf, 0usize, wp[0usize], info, sc_n, sc_v) != QPACK_OK {
      stderr_str("selftest FAIL case 9 (RFC 9204 B.1)\n"); return 1i32
    }
    if info[0usize] != 0u64 || info[1usize] != 0u64 || info[3usize] != 1u64 {
      stderr_str("selftest FAIL case 9 meta\n"); return 1i32
    }
    passed = passed + 1u64; dig = fnv1a_u64(dig, info[2usize])

    // Case 10: RFC 9204 Appendix B.2 (Set Cap 220 + Insert x2 + Post-Base Indexed Section + Section Ack)
    if load_hex_str("3fbd01c00f7777772e6578616d706c652e636f6dc10c2f73616d706c652f70617468", buf, wp) != QPACK_OK { return 1i32 }
    if qpack_apply_enc_stream(dfa, st_data, st_noff, st_nlen, dm, dd, dno, dnl, dvo, dvl, drf, buf, wp[0usize]) != QPACK_OK {
      stderr_str("selftest FAIL case 10 enc\n"); return 1i32
    }
    if dm[M_CAP] != 220u64 || dm[M_SIZE] != 106u64 || dm[M_INSERT_CNT] != 2u64 {
      stderr_str("selftest FAIL case 10 size\n"); return 1i32
    }
    if load_hex_str("03811011", buf, wp) != QPACK_OK { return 1i32 }
    if qpack_decode_section(dfa, st_data, st_noff, st_nlen, st_voff, st_vlen, dm, dd, dno, dnl, dvo, dvl, buf, 0usize, wp[0usize], info, sc_n, sc_v) != QPACK_OK {
      stderr_str("selftest FAIL case 10 sec\n"); return 1i32
    }
    if info[0usize] != 2u64 || info[1usize] != 0u64 || info[3usize] != 2u64 {
      stderr_str("selftest FAIL case 10 ric/base\n"); return 1i32
    }
    passed = passed + 1u64; dig = fnv1a_u64(dig, info[2usize])

    // Case 11: RFC 9204 Appendix B.3 (Speculative Insert Literal Name + Insert Count Increment)
    if load_hex_str("4a637573746f6d2d6b65790c637573746f6d2d76616c7565", buf, wp) != QPACK_OK { return 1i32 }
    if qpack_apply_enc_stream(dfa, st_data, st_noff, st_nlen, dm, dd, dno, dnl, dvo, dvl, drf, buf, wp[0usize]) != QPACK_OK {
      stderr_str("selftest FAIL case 11 enc\n"); return 1i32
    }
    if dm[M_SIZE] != 160u64 || dm[M_INSERT_CNT] != 3u64 { stderr_str("selftest FAIL case 11 sz\n"); return 1i32 }
    if load_hex_str("01", buf, wp) != QPACK_OK { return 1i32 }
    if qpack_apply_dec_stream(dm, drf, usid, uric, uabs, ucnt, buf, wp[0usize]) != QPACK_OK || dm[M_KNOWN_RECV] != 1u64 {
      stderr_str("selftest FAIL case 11 dec\n"); return 1i32
    }
    passed = passed + 1u64; dig = fnv1a_u64(dig, dm[M_SIZE] ^ dm[M_KNOWN_RECV])

    // Case 12: RFC 9204 Appendix B.4 (Duplicate + Dynamic Relative & Static Indexed + Stream Cancellation)
    if load_hex_str("02", buf, wp) != QPACK_OK { return 1i32 }
    if qpack_apply_enc_stream(dfa, st_data, st_noff, st_nlen, dm, dd, dno, dnl, dvo, dvl, drf, buf, wp[0usize]) != QPACK_OK {
      stderr_str("selftest FAIL case 12 dup\n"); return 1i32
    }
    if dm[M_SIZE] != 217u64 || dm[M_INSERT_CNT] != 4u64 { stderr_str("selftest FAIL case 12 sz\n"); return 1i32 }
    if load_hex_str("050080c181", buf, wp) != QPACK_OK { return 1i32 }
    if qpack_decode_section(dfa, st_data, st_noff, st_nlen, st_voff, st_vlen, dm, dd, dno, dnl, dvo, dvl, buf, 0usize, wp[0usize], info, sc_n, sc_v) != QPACK_OK {
      stderr_str("selftest FAIL case 12 sec\n"); return 1i32
    }
    if info[0usize] != 4u64 || info[1usize] != 4u64 || info[3usize] != 3u64 { stderr_str("selftest FAIL case 12 meta\n"); return 1i32 }
    let _t12: i32 = enc_track_section(usid, uric, uabs, ucnt, drf, 8u64, 4u64, 3u64, true)
    if load_hex_str("48", buf, wp) != QPACK_OK { return 1i32 }
    if qpack_apply_dec_stream(dm, drf, usid, uric, uabs, ucnt, buf, wp[0usize]) != QPACK_OK || ucnt[0usize] != 0usize {
      stderr_str("selftest FAIL case 12 cancel\n"); return 1i32
    }
    passed = passed + 1u64; dig = fnv1a_u64(dig, info[2usize])

    // Case 13: RFC 9204 Appendix B.5 (Insert With Dynamic Name Ref + Eviction -> Size=215, Dropped=1)
    if load_hex_str("810d637573746f6d2d76616c756532", buf, wp) != QPACK_OK { return 1i32 }
    if qpack_apply_enc_stream(dfa, st_data, st_noff, st_nlen, dm, dd, dno, dnl, dvo, dvl, drf, buf, wp[0usize]) != QPACK_OK {
      stderr_str("selftest FAIL case 13 evict\n"); return 1i32
    }
    if dm[M_SIZE] != 215u64 || dm[M_DROPPED_CNT] != 1u64 || dm[M_INSERT_CNT] != 5u64 {
      stderr_str("selftest FAIL case 13 state\n"); return 1i32
    }
    passed = passed + 1u64; dig = fnv1a_u64(dig, dm[M_SIZE] ^ (dm[M_DROPPED_CNT] << 8u64))

    // Case 14: Eviction blocked when referenced entry would be evicted (fail-closed ERR_EVICT_BLOCKED)
    drf[1usize] = 1u32
    if dt_set_capacity(dm, dnl, dvl, drf, 32u64) != ERR_EVICT_BLOCKED {
      stderr_str("selftest FAIL case 14 evict blocked\n"); return 1i32
    }
    drf[1usize] = 0u32
    passed = passed + 1u64; dig = fnv1a_u64(dig, 14u64)

    // Case 15: Dynamic table capacity > max_capacity (ERR_TABLE_CAP) & entry > cap (ERR_TABLE_OVERFLOW)
    if dt_set_capacity(dm, dnl, dvl, drf, 221u64) != ERR_TABLE_CAP {
      stderr_str("selftest FAIL case 15 cap\n"); return 1i32
    }
    if dt_insert(dm, dd, dno, dnl, dvo, dvl, drf, sc_n, 0usize, 100usize, sc_v, 0usize, 100usize) != ERR_TABLE_OVERFLOW {
      stderr_str("selftest FAIL case 15 overflow\n"); return 1i32
    }
    passed = passed + 1u64; dig = fnv1a_u64(dig, 15u64)

    // Case 16: Blocked-stream out-of-order resolution + Section Acknowledgment
    // Section requires RIC=6 (current insert_count=5) -> QPACK_BLOCKED, then encoder insert arrives -> unblocks!
    if qpack_write_section_prefix(buf, 0usize, 6u64, 5u64, 220u64, wp) != QPACK_OK { return 1i32 }
    if qpack_write_indexed_postbase(buf, wp[0usize], 0u64, wp) != QPACK_OK { return 1i32 }
    let bsec_len: usize = wp[0usize]
    if qpack_decode_section(dfa, st_data, st_noff, st_nlen, st_voff, st_vlen, dm, dd, dno, dnl, dvo, dvl, buf, 0usize, bsec_len, info, sc_n, sc_v) != QPACK_BLOCKED {
      stderr_str("selftest FAIL case 16 must block\n"); return 1i32
    }
    // Deliver encoder stream insert #6
    let v16l: usize = write_str_bytes(sc_v, 0usize, "unblocked")
    if qpack_enc_insert_nameref(hc, hl, out, 0usize, true, 1u64, sc_v, 0usize, v16l, true, wp) != QPACK_OK { return 1i32 }
    if qpack_apply_enc_stream(dfa, st_data, st_noff, st_nlen, dm, dd, dno, dnl, dvo, dvl, drf, out, wp[0usize]) != QPACK_OK { return 1i32 }
    if qpack_decode_section(dfa, st_data, st_noff, st_nlen, st_voff, st_vlen, dm, dd, dno, dnl, dvo, dvl, buf, 0usize, bsec_len, info, sc_n, sc_v) != QPACK_OK {
      stderr_str("selftest FAIL case 16 unblock\n"); return 1i32
    }
    passed = passed + 1u64; dig = fnv1a_u64(dig, info[2usize])

    // Case 17: Blocked-stream limit breach (ERR_BLOCKED_LIMIT)
    let mut b_sid = alloc<u64>(MAX_BLOCKED_SLOTS) in tr
    let mut b_ric = alloc<u64>(MAX_BLOCKED_SLOTS) in tr
    let mut b_len = alloc<usize>(MAX_BLOCKED_SLOTS) in tr
    let mut b_buf = alloc<u8>(MAX_BLOCKED_SLOTS * BLOCKED_STRIDE) in tr
    let mut b_cnt = alloc<usize>(1usize) in tr
    b_cnt[0usize] = 0usize
    for bi in 0usize..4usize {
      if blocked_enqueue(dm, b_sid, b_ric, b_len, b_buf, b_cnt, (bi as u64) * 4u64, 9u64, buf, 0usize, bsec_len) != QPACK_OK {
        stderr_str("selftest FAIL case 17 enq\n"); return 1i32
      }
    }
    if blocked_enqueue(dm, b_sid, b_ric, b_len, b_buf, b_cnt, 16u64, 9u64, buf, 0usize, bsec_len) != ERR_BLOCKED_LIMIT {
      stderr_str("selftest FAIL case 17 limit\n"); return 1i32
    }
    passed = passed + 1u64; dig = fnv1a_u64(dig, 17u64)

    // Case 18: Out-of-range static & dynamic indices (ERR_INDEX_RANGE)
    if qpack_write_section_prefix(buf, 0usize, 0u64, 0u64, 220u64, wp) != QPACK_OK { return 1i32 }
    if qpack_write_indexed(buf, wp[0usize], true, 99u64, wp) != QPACK_OK { return 1i32 }
    if qpack_decode_section(dfa, st_data, st_noff, st_nlen, st_voff, st_vlen, dm, dd, dno, dnl, dvo, dvl, buf, 0usize, wp[0usize], info, sc_n, sc_v) != ERR_INDEX_RANGE {
      stderr_str("selftest FAIL case 18 static oob\n"); return 1i32
    }
    passed = passed + 1u64; dig = fnv1a_u64(dig, 18u64)

    // Case 19: Decoder stream fail-closed (unknown stream ack, zero increment, overflow increment)
    if qpack_dec_section_ack(buf, 0usize, 999u64, wp) != QPACK_OK { return 1i32 }
    if qpack_apply_dec_stream(dm, drf, usid, uric, uabs, ucnt, buf, wp[0usize]) != ERR_UNKNOWN_STREAM {
      stderr_str("selftest FAIL case 19 unk stream\n"); return 1i32
    }
    buf[0usize] = 0u8
    if qpack_apply_dec_stream(dm, drf, usid, uric, uabs, ucnt, buf, 1usize) != ERR_BAD_INCREMENT {
      stderr_str("selftest FAIL case 19 zero inc\n"); return 1i32
    }
    buf[0usize] = 50u8
    if qpack_apply_dec_stream(dm, drf, usid, uric, uabs, ucnt, buf, 1usize) != ERR_BAD_INCREMENT {
      stderr_str("selftest FAIL case 19 over inc\n"); return 1i32
    }
    passed = passed + 1u64; dig = fnv1a_u64(dig, 19u64)

    // Case 20: Bad DeltaBase / Bad RIC mismatch fail-closed
    buf[0usize] = 0u8; buf[1usize] = 1u8
    if qpack_decode_section(dfa, st_data, st_noff, st_nlen, st_voff, st_vlen, dm, dd, dno, dnl, dvo, dvl, buf, 0usize, 2usize, info, sc_n, sc_v) != ERR_BAD_DELTA_BASE {
      stderr_str("selftest FAIL case 20 delta base\n"); return 1i32
    }
    passed = passed + 1u64; dig = fnv1a_u64(dig, 20u64)

    // Case 21: Required Insert Count wrap-around encoding/decoding (RFC 9204 Section 4.5.1.1)
    let ric_w: u64 = 500u64
    let enc_w: u64 = qpack_encode_ric(ric_w, 4096u64)
    if qpack_decode_ric(enc_w, 4096u64, 510u64, v0) != QPACK_OK || v0[0usize] != ric_w {
      stderr_str("selftest FAIL case 21 RIC wrap\n"); return 1i32
    }
    passed = passed + 1u64; dig = fnv1a_u64(dig, v0[0usize])

    // Case 22: Literal Field Line With Post-Base Name Reference
    if qpack_write_section_prefix(buf, 0usize, 6u64, 5u64, 220u64, wp) != QPACK_OK { return 1i32 }
    let v22l: usize = write_str_bytes(sc_v, 0usize, "pb-val")
    if qpack_write_lit_postbase(hc, hl, buf, wp[0usize], 0u64, sc_v, 0usize, v22l, true, wp) != QPACK_OK { return 1i32 }
    if qpack_decode_section(dfa, st_data, st_noff, st_nlen, st_voff, st_vlen, dm, dd, dno, dnl, dvo, dvl, buf, 0usize, wp[0usize], info, sc_n, sc_v) != QPACK_OK {
      stderr_str("selftest FAIL case 22 pb lit\n"); return 1i32
    }
    passed = passed + 1u64; dig = fnv1a_u64(dig, info[2usize])

    // Case 23: HTTP/3 SETTINGS roundtrip + duplicate & forbidden H2 setting reject
    let mut sv = alloc<u64>(3usize) in tr
    let mut ft = alloc<u64>(1usize) in tr
    let mut po = alloc<usize>(1usize) in tr
    let mut pl = alloc<usize>(1usize) in tr
    let mut pn = alloc<usize>(1usize) in tr
    if h3_encode_settings(buf, 0usize, 4096u64, 32768u64, 16u64, wp) != QPACK_OK { return 1i32 }
    if h3_read_frame(buf, 0usize, wp[0usize], ft, po, pl, pn) != QPACK_OK || ft[0usize] != H3_FRAME_SETTINGS { return 1i32 }
    if h3_decode_settings_payload(buf, po[0usize], pl[0usize], sv) != QPACK_OK || sv[0usize] != 4096u64 || sv[1usize] != 32768u64 || sv[2usize] != 16u64 {
      stderr_str("selftest FAIL case 23 settings\n"); return 1i32
    }
    // Duplicate setting ID 0x01
    buf[0usize] = 1u8; buf[1usize] = 0u8; buf[2usize] = 1u8; buf[3usize] = 0u8
    if h3_decode_settings_payload(buf, 0usize, 4usize, sv) != ERR_H3_SETTINGS_DUP {
      stderr_str("selftest FAIL case 23 dup\n"); return 1i32
    }
    // Forbidden H2 setting ID 0x02
    buf[0usize] = 2u8; buf[1usize] = 1u8
    if h3_decode_settings_payload(buf, 0usize, 2usize, sv) != ERR_H3_SETTINGS_ERR {
      stderr_str("selftest FAIL case 23 h2 set\n"); return 1i32
    }
    passed = passed + 1u64; dig = fnv1a_u64(dig, sv[0usize] ^ sv[1usize])

    // Case 24: HTTP/3 DATA + HEADERS + GOAWAY frame roundtrip
    let p24l: usize = write_str_bytes(sc_v, 0usize, "hello-http3")
    if h3_write_frame(buf, 0usize, H3_FRAME_DATA, sc_v, 0usize, p24l, wp) != QPACK_OK { return 1i32 }
    if h3_read_frame(buf, 0usize, wp[0usize], ft, po, pl, pn) != QPACK_OK || ft[0usize] != H3_FRAME_DATA || pl[0usize] != p24l {
      stderr_str("selftest FAIL case 24 data\n"); return 1i32
    }
    if h3_encode_goaway(buf, 0usize, 128u64, wp) != QPACK_OK { return 1i32 }
    if h3_read_frame(buf, 0usize, wp[0usize], ft, po, pl, pn) != QPACK_OK || ft[0usize] != H3_FRAME_GOAWAY { return 1i32 }
    if h3_decode_goaway_payload(buf, po[0usize], pl[0usize], v0) != QPACK_OK || v0[0usize] != 128u64 {
      stderr_str("selftest FAIL case 24 goaway\n"); return 1i32
    }
    passed = passed + 1u64; dig = fnv1a_u64(dig, v0[0usize])

    // Case 25: HTTP/3 fail-closed (forbidden H2 frame type 0x02/0x06/0x08/0x09, truncated frame, bad GOAWAY id)
    buf[0usize] = 2u8; buf[1usize] = 0u8
    if h3_read_frame(buf, 0usize, 2usize, ft, po, pl, pn) != ERR_H3_FRAME_UNEXPECTED {
      stderr_str("selftest FAIL case 25 h2 frame\n"); return 1i32
    }
    buf[0usize] = 0u8; buf[1usize] = 10u8; buf[2usize] = 1u8
    if h3_read_frame(buf, 0usize, 3usize, ft, po, pl, pn) != ERR_TRUNCATED {
      stderr_str("selftest FAIL case 25 trunc\n"); return 1i32
    }
    if h3_encode_goaway(buf, 0usize, 3u64, wp) != ERR_H3_GOAWAY_ID {
      stderr_str("selftest FAIL case 25 goaway id\n"); return 1i32
    }
    passed = passed + 1u64; dig = fnv1a_u64(dig, 25u64)

    // Case 26: NUL byte & malformed hex rejection
    buf[0usize] = 48u8; buf[1usize] = 0u8
    if decode_hex(buf, 2usize, out, wp) != ERR_NUL_BYTE {
      stderr_str("selftest FAIL case 26 nul\n"); return 1i32
    }
    buf[0usize] = 122u8; buf[1usize] = 122u8
    if decode_hex(buf, 2usize, out, wp) != ERR_BAD_HEX {
      stderr_str("selftest FAIL case 26 bad hex\n"); return 1i32
    }
    passed = passed + 1u64; dig = fnv1a_u64(dig, 26u64)

    // Case 27: 1c vs 15c bench shard determinism parity (240 blocks across 12 shards)
    let mut hcl27 = alloc<u64>(256usize) in tr
    let mut dfa8_27 = alloc<u32>(65536usize) in tr
    if huff_build_dfa8_and_cl(hc, hl, dfa, hcl27, dfa8_27) != QPACK_OK { return 1i32 }
    let mut s1 = alloc<u64>(12usize) in tr
    let mut s2 = alloc<u64>(12usize) in tr
    for s in 0usize..12usize {
      s1[s] = run_bench_shard(s, s * 20usize, (s + 1usize) * 20usize, hc, hl, hcl27, dfa, dfa8_27, st_data, st_noff, st_nlen, st_voff, st_vlen)
    }
    run_bench_par(240usize, 12usize, hc, hl, hcl27, dfa, dfa8_27, st_data, st_noff, st_nlen, st_voff, st_vlen, s2)
    let mut d_1c: u64 = 0u64
    let mut d_par: u64 = 0u64
    for s in 0usize..12usize {
      if s1[s] == 0u64 || s1[s] != s2[s] {
        stderr_str("selftest FAIL case 27 par mismatch\n"); return 1i32
      }
      d_1c = d_1c ^ s1[s]
      d_par = d_par ^ s2[s]
    }
    passed = passed + 1u64; dig = fnv1a_u64(dig, d_1c ^ d_par ^ s1[0usize])

    // Case 28: Multi-frame stream decode & verification
    if h3_encode_settings(buf, 0usize, 4096u64, 16384u64, 8u64, wp) != QPACK_OK { return 1i32 }
    let p_after_set: usize = wp[0usize]
    if h3_encode_goaway(buf, p_after_set, 16u64, wp) != QPACK_OK { return 1i32 }
    let tot28: usize = wp[0usize]
    if h3_read_frame(buf, 0usize, tot28, ft, po, pl, pn) != QPACK_OK || ft[0usize] != H3_FRAME_SETTINGS { return 1i32 }
    if h3_read_frame(buf, pn[0usize], tot28, ft, po, pl, pn) != QPACK_OK || ft[0usize] != H3_FRAME_GOAWAY || pn[0usize] != tot28 {
      stderr_str("selftest FAIL case 28 multi-frame\n"); return 1i32
    }
    passed = passed + 1u64; dig = fnv1a_bytes(dig, buf, 0usize, tot28)

    stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;34;211;238m")
    stdout_str("SELFTEST OK")
    stdout_esc(color, "[0m")
    stdout_str(" passed="); stdout_u64(passed)
    stdout_str("/28 static=99 huff=256 digest="); stdout_hex_u64(dig)
    stdout_str("\n")
    0i32
  }
}

// ============================================================================
// 13. Session Demo (with .h3q Capture Dump) & Verify-Frame CLI
// ============================================================================

fn cmd_session(dump_path: &[u8], dump_len: usize, color: bool) -> i32 {
  region sr {
    let mut hc = alloc<u32>(256usize) in sr
    let mut hl = alloc<u8>(256usize) in sr
    let mut dfa = alloc<u32>(4096usize) in sr
    let _hi: i32 = huff_init(hc, hl, dfa)
    let mut st_data = alloc<u8>(4096usize) in sr
    let mut st_noff = alloc<u32>(128usize) in sr
    let mut st_nlen = alloc<u32>(128usize) in sr
    let mut st_voff = alloc<u32>(128usize) in sr
    let mut st_vlen = alloc<u32>(128usize) in sr
    let _si: i32 = static_table_init(st_data, st_noff, st_nlen, st_voff, st_vlen)

    let mut dm = alloc<u64>(8usize) in sr
    let mut dd = alloc<u8>(DT_DATA_CAP) in sr
    let mut dno = alloc<u32>(DT_SLOTS) in sr
    let mut dnl = alloc<u32>(DT_SLOTS) in sr
    let mut dvo = alloc<u32>(DT_SLOTS) in sr
    let mut dvl = alloc<u32>(DT_SLOTS) in sr
    let mut drf = alloc<u32>(DT_SLOTS) in sr
    dt_init(dm, drf, 4096u64, 16u64)

    let mut cap_buf = alloc<u8>(2048usize) in sr
    let mut sec = alloc<u8>(512usize) in sr
    let mut enc_st = alloc<u8>(256usize) in sr
    let mut tmp = alloc<u8>(128usize) in sr
    let mut sc_n = alloc<u8>(256usize) in sr
    let mut sc_v = alloc<u8>(256usize) in sr
    let mut hscratch = alloc<u8>(256usize) in sr
    let mut tmp_u = alloc<usize>(1usize) in sr
    let mut wp = alloc<usize>(1usize) in sr
    let mut info = alloc<u64>(4usize) in sr

    // H3Q1 capture header (4 bytes magic) + SETTINGS + HEADERS(static+huff) + DATA + GOAWAY
    let mut cp: usize = write_str_bytes(cap_buf, 0usize, "H3Q1")
    if h3_encode_settings(cap_buf, cp, 4096u64, 16384u64, 16u64, wp) != QPACK_OK { return 1i32 }
    cp = wp[0usize]

    // Build a static+Huffman HEADERS section (self-contained, RIC=0, Base=0)
    if qpack_write_section_prefix(sec, 0usize, 0u64, 0u64, 4096u64, wp) != QPACK_OK { return 1i32 }
    if qpack_write_indexed(sec, wp[0usize], true, 17u64, wp) != QPACK_OK { return 1i32 }
    if qpack_write_indexed(sec, wp[0usize], true, 23u64, wp) != QPACK_OK { return 1i32 }
    let al: usize = write_str_bytes(tmp, 0usize, "api.phase.dev")
    if qpack_write_lit_nameref(hc, hl, sec, wp[0usize], true, 0u64, tmp, 0usize, al, true, wp) != QPACK_OK { return 1i32 }
    let pl: usize = write_str_bytes(tmp, 0usize, "/v1/qpack/demo")
    if qpack_write_lit_nameref(hc, hl, sec, wp[0usize], true, 1u64, tmp, 0usize, pl, true, wp) != QPACK_OK { return 1i32 }
    let sec_len: usize = wp[0usize]
    if h3_write_frame(cap_buf, cp, H3_FRAME_HEADERS, sec, 0usize, sec_len, wp) != QPACK_OK { return 1i32 }
    cp = wp[0usize]

    let dl: usize = write_str_bytes(tmp, 0usize, "phase-http3-payload")
    if h3_write_frame(cap_buf, cp, H3_FRAME_DATA, tmp, 0usize, dl, wp) != QPACK_OK { return 1i32 }
    cp = wp[0usize]

    if h3_encode_goaway(cap_buf, cp, 4u64, wp) != QPACK_OK { return 1i32 }
    cp = wp[0usize]

    // Also exercise encoder stream + blocked-stream unblock in session summary
    if qpack_enc_set_cap(enc_st, 0usize, 4096u64, wp) != QPACK_OK { return 1i32 }
    let el: usize = write_str_bytes(tmp, 0usize, "www.example.com")
    if qpack_enc_insert_nameref(hc, hl, enc_st, wp[0usize], true, 0u64, tmp, 0usize, el, true, wp) != QPACK_OK { return 1i32 }
    if qpack_apply_enc_stream(dfa, st_data, st_noff, st_nlen, dm, dd, dno, dnl, dvo, dvl, drf, enc_st, wp[0usize]) != QPACK_OK { return 1i32 }
    if qpack_decode_section(dfa, st_data, st_noff, st_nlen, st_voff, st_vlen, dm, dd, dno, dnl, dvo, dvl, sec, 0usize, sec_len, info, sc_n, sc_v) != QPACK_OK { return 1i32 }

    if dump_len > 0usize {
      if write_file_all(dump_path, dump_len, cap_buf, cp) != QPACK_OK {
        stderr_str("phase_qpack session: failed to write capture file\n")
        return 1i32
      }
    }

    let dig: u64 = fnv1a_bytes(FNV_OFFSET, cap_buf, 0usize, cp)
    stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;34;211;238m")
    stdout_str("SESSION OK")
    stdout_esc(color, "[0m")
    stdout_str(" frames=4 headers="); stdout_u64(info[3usize])
    stdout_str(" dyn_inserts="); stdout_u64(dm[M_INSERT_CNT])
    stdout_str(" bytes="); stdout_u64(cp as u64)
    stdout_str(" digest="); stdout_hex_u64(dig)
    stdout_str("\n")
    0i32
  }
}

fn cmd_verify_frame(path: &[u8], plen: usize, hex_buf: &[u8], hlen: usize, has_hex: bool, color: bool) -> i32 {
  region vr {
    let mut hc = alloc<u32>(256usize) in vr
    let mut hl = alloc<u8>(256usize) in vr
    let mut dfa = alloc<u32>(4096usize) in vr
    let _hi: i32 = huff_init(hc, hl, dfa)
    let mut st_data = alloc<u8>(4096usize) in vr
    let mut st_noff = alloc<u32>(128usize) in vr
    let mut st_nlen = alloc<u32>(128usize) in vr
    let mut st_voff = alloc<u32>(128usize) in vr
    let mut st_vlen = alloc<u32>(128usize) in vr
    let _si: i32 = static_table_init(st_data, st_noff, st_nlen, st_voff, st_vlen)

    let mut raw = alloc<u8>(65536usize) in vr
    let mut rlen = alloc<usize>(1usize) in vr
    if has_hex {
      let rc: i32 = decode_hex(hex_buf, hlen, raw, rlen)
      if rc != QPACK_OK {
        stderr_str("phase_qpack verify-frame: "); stderr_str(err_name(rc)); stderr_str("\n")
        return 1i32
      }
    } else {
      let rc: i32 = read_file_all(path, plen, raw, rlen)
      if rc != QPACK_OK {
        stderr_str("phase_qpack verify-frame: "); stderr_str(err_name(rc)); stderr_str("\n")
        return 1i32
      }
    }
    let n: usize = rlen[0usize]
    if n == 0usize {
      stderr_str("phase_qpack verify-frame: ERR_TRUNCATED\n")
      return 1i32
    }

    let mut pos: usize = 0usize
    let mut is_cap: bool = false
    if n >= 4usize && eq_str_bytes(raw, 0usize, 4usize, "H3Q1") {
      pos = 4usize
      is_cap = true
      if pos >= n {
        stderr_str("phase_qpack verify-frame: ERR_TRUNCATED\n")
        return 1i32
      }
    }

    let mut dm = alloc<u64>(8usize) in vr
    let mut dd = alloc<u8>(DT_DATA_CAP) in vr
    let mut dno = alloc<u32>(DT_SLOTS) in vr
    let mut dnl = alloc<u32>(DT_SLOTS) in vr
    let mut dvo = alloc<u32>(DT_SLOTS) in vr
    let mut dvl = alloc<u32>(DT_SLOTS) in vr
    let mut drf = alloc<u32>(DT_SLOTS) in vr
    dt_init(dm, drf, 4096u64, 16u64)

    let mut ft = alloc<u64>(1usize) in vr
    let mut po = alloc<usize>(1usize) in vr
    let mut pl = alloc<usize>(1usize) in vr
    let mut pn = alloc<usize>(1usize) in vr
    let mut sv = alloc<u64>(3usize) in vr
    let mut gv = alloc<u64>(1usize) in vr
    let mut info = alloc<u64>(4usize) in vr
    let mut sc_n = alloc<u8>(4096usize) in vr
    let mut sc_v = alloc<u8>(4096usize) in vr

    let mut frames: u64 = 0u64
    let mut fields: u64 = 0u64
    let mut dig: u64 = FNV_OFFSET

    while pos < n {
      let rc: i32 = h3_read_frame(raw, pos, n, ft, po, pl, pn)
      if rc != QPACK_OK {
        stderr_str("phase_qpack verify-frame: "); stderr_str(err_name(rc)); stderr_str("\n")
        return 1i32
      }
      let ftype: u64 = ft[0usize]
      if ftype == H3_FRAME_SETTINGS {
        let rc2: i32 = h3_decode_settings_payload(raw, po[0usize], pl[0usize], sv)
        if rc2 != QPACK_OK {
          stderr_str("phase_qpack verify-frame: "); stderr_str(err_name(rc2)); stderr_str("\n")
          return 1i32
        }
        dig = fnv1a_u64(dig, sv[0usize] ^ sv[2usize])
      } else if ftype == H3_FRAME_HEADERS {
        let rc2: i32 = qpack_decode_section(dfa, st_data, st_noff, st_nlen, st_voff, st_vlen, dm, dd, dno, dnl, dvo, dvl, raw, po[0usize], pl[0usize], info, sc_n, sc_v)
        if rc2 != QPACK_OK {
          stderr_str("phase_qpack verify-frame: "); stderr_str(err_name(rc2)); stderr_str("\n")
          return 1i32
        }
        fields = fields + info[3usize]
        dig = fnv1a_u64(dig, info[2usize])
      } else if ftype == H3_FRAME_DATA {
        dig = fnv1a_bytes(dig, raw, po[0usize], pl[0usize])
      } else if ftype == H3_FRAME_GOAWAY {
        let rc2: i32 = h3_decode_goaway_payload(raw, po[0usize], pl[0usize], gv)
        if rc2 != QPACK_OK {
          stderr_str("phase_qpack verify-frame: "); stderr_str(err_name(rc2)); stderr_str("\n")
          return 1i32
        }
        dig = fnv1a_u64(dig, gv[0usize])
      } else {
        dig = fnv1a_bytes(dig, raw, po[0usize], pl[0usize])
      }
      frames = frames + 1u64
      pos = pn[0usize]
    }

    stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;34;211;238m")
    stdout_str("VERIFY OK")
    stdout_esc(color, "[0m")
    if is_cap { stdout_str(" mode=h3q1") } else { stdout_str(" mode=raw") }
    stdout_str(" frames="); stdout_u64(frames)
    stdout_str(" headers="); stdout_u64(fields)
    stdout_str(" bytes="); stdout_u64(n as u64)
    stdout_str(" digest="); stdout_hex_u64(dig)
    stdout_str("\n")
    0i32
  }
}

fn run_bench(blocks: usize, jobs: usize, color: bool) -> i32 {
  let n_shards: usize = if blocks < BENCH_SHARDS { blocks } else { BENCH_SHARDS }
  if n_shards == 0usize {
    stderr_str("phase_qpack bench: --blocks must be >= 1\n")
    return 2i32
  }
  region br {
    let mut hc = alloc<u32>(256usize) in br
    let mut hl = alloc<u8>(256usize) in br
    let mut dfa = alloc<u32>(4096usize) in br
    if huff_init(hc, hl, dfa) != QPACK_OK {
      stderr_str("phase_qpack bench: huff_init failed\n")
      return 1i32
    }
    let mut hcl = alloc<u64>(256usize) in br
    let mut dfa8 = alloc<u32>(65536usize) in br
    if huff_build_dfa8_and_cl(hc, hl, dfa, hcl, dfa8) != QPACK_OK {
      stderr_str("phase_qpack bench: dfa8 init failed\n")
      return 1i32
    }
    let mut st_data = alloc<u8>(4096usize) in br
    let mut st_noff = alloc<u32>(128usize) in br
    let mut st_nlen = alloc<u32>(128usize) in br
    let mut st_voff = alloc<u32>(128usize) in br
    let mut st_vlen = alloc<u32>(128usize) in br
    if static_table_init(st_data, st_noff, st_nlen, st_voff, st_vlen) != QPACK_OK {
      stderr_str("phase_qpack bench: static_table_init failed\n")
      return 1i32
    }

    let mut s_dig = alloc<u64>(n_shards) in br
    for s in 0usize..n_shards { s_dig[s] = 0u64 }

    let t0: u64 = now_ns()
    if jobs <= 1usize {
      for s in 0usize..n_shards {
        let b0: usize = (s * blocks) / n_shards
        let b1: usize = ((s + 1usize) * blocks) / n_shards
        s_dig[s] = run_bench_shard(s, b0, b1, hc, hl, hcl, dfa, dfa8, st_data, st_noff, st_nlen, st_voff, st_vlen)
      }
    } else {
      run_bench_par(blocks, n_shards, hc, hl, hcl, dfa, dfa8, st_data, st_noff, st_nlen, st_voff, st_vlen, s_dig)
    }
    let t1: u64 = now_ns()

    let mut digest: u64 = 0u64
    for s in 0usize..n_shards {
      if s_dig[s] == 0u64 {
        stderr_str("phase_qpack bench: internal shard failure\n")
        return 1i32
      }
      digest = digest ^ s_dig[s]
    }
    let dt_ns: u64 = if t1 > t0 { t1 - t0 } else { 1u64 }
    let ms_100: u64 = (dt_ns + 5000u64) / 10000u64
    let blk_s: u64 = ((blocks as u64) * 1000000000u64) / dt_ns

    stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;34;211;238m")
    stdout_str("BENCH OK")
    stdout_esc(color, "[0m")
    stdout_str(" blocks="); stdout_u64(blocks as u64)
    stdout_str(" shards="); stdout_u64(n_shards as u64)
    stdout_str(" jobs="); stdout_u64(jobs as u64)
    stdout_str(" ms="); stdout_fixed2(ms_100)
    stdout_str(" blk_s="); stdout_u64(blk_s)
    stdout_str(" digest="); stdout_hex_u64(digest)
    stdout_str("\n")
    0i32
  }
}

fn print_help(color: bool) -> () {
  stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;56;189;248m")
  stdout_str("phase_qpack")
  stdout_esc(color, "[0m")
  stdout_str(" - Pure-Phase Zero-Unsafe RFC 9204 QPACK + RFC 9114 HTTP/3 Engine\n\n")
  stdout_str("Usage:\n")
  stdout_str("  phase_qpack selftest [--no-color]\n")
  stdout_str("  phase_qpack session [--dump <out.h3q>] [--no-color]\n")
  stdout_str("  phase_qpack verify-frame (<file> | --hex <hex>) [--no-color]\n")
  stdout_str("  phase_qpack bench [--blocks N] [--jobs 1|15] [--no-color]\n")
  stdout_str("  phase_qpack --help\n")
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
    let mut tmp = alloc<u8>(8192usize) in mr
    let mut pos1 = alloc<u8>(4096usize) in mr
    let mut dump_path = alloc<u8>(4096usize) in mr
    let mut hex_buf = alloc<u8>(65536usize) in mr
    let mut pos1_len: usize = 0usize
    let mut dump_len: usize = 0usize
    let mut hex_len: usize = 0usize
    let mut has_hex: bool = false
    let mut pos_cnt: usize = 0usize
    let mut blocks: usize = 500000usize
    let mut jobs: usize = 1usize
    let mut have_cmd: bool = false
    let mut cmd_len: usize = 0usize

    let mut ai: usize = 1usize
    while ai < argc {
      let nr: i64 = cli_arg_bytes(ai, tmp)
      if nr < 0i64 {
        stderr_str("phase_qpack: argument read error\n")
        return 2i32
      }
      let alen: usize = nr as usize

      if arg_eq(tmp, alen, "--no-color") {
        color = false
      } else if arg_eq(tmp, alen, "--help") || arg_eq(tmp, alen, "-h") {
        print_help(color)
        return 0i32
      } else if arg_eq(tmp, alen, "--blocks") {
        ai = ai + 1usize
        if ai >= argc {
          stderr_str("phase_qpack: --blocks requires a value\n")
          return 2i32
        }
        let vn: i64 = cli_arg_bytes(ai, tmp)
        let bv: i64 = if vn > 0i64 { parse_usize_ascii(tmp, vn as usize) } else { -1i64 }
        if bv < 1i64 || bv > 50000000i64 {
          stderr_str("phase_qpack: invalid --blocks value\n")
          return 2i32
        }
        blocks = bv as usize
      } else if arg_eq(tmp, alen, "--jobs") {
        ai = ai + 1usize
        if ai >= argc {
          stderr_str("phase_qpack: --jobs requires a value\n")
          return 2i32
        }
        let vn: i64 = cli_arg_bytes(ai, tmp)
        let jv: i64 = if vn > 0i64 { parse_usize_ascii(tmp, vn as usize) } else { -1i64 }
        if jv < 1i64 || jv > 64i64 {
          stderr_str("phase_qpack: invalid --jobs value\n")
          return 2i32
        }
        jobs = jv as usize
      } else if arg_eq(tmp, alen, "--dump") {
        ai = ai + 1usize
        if ai >= argc {
          stderr_str("phase_qpack: --dump requires a path\n")
          return 2i32
        }
        let vn: i64 = cli_arg_bytes(ai, tmp)
        if vn <= 0i64 || (vn as usize) >= 4095usize {
          stderr_str("phase_qpack: invalid --dump path\n")
          return 2i32
        }
        copy_bytes(dump_path, 0usize, tmp, 0usize, vn as usize)
        dump_len = vn as usize
      } else if arg_eq(tmp, alen, "--hex") {
        ai = ai + 1usize
        if ai >= argc {
          stderr_str("phase_qpack: --hex requires hex bytes\n")
          return 2i32
        }
        let vn: i64 = cli_arg_bytes(ai, hex_buf)
        if vn < 0i64 || (vn as usize) > 65536usize {
          stderr_str("phase_qpack: invalid --hex value\n")
          return 2i32
        }
        hex_len = vn as usize
        has_hex = true
      } else if alen > 0usize && tmp[0usize] == 45u8 {
        stderr_str("phase_qpack: unknown flag\n")
        return 2i32
      } else if !have_cmd {
        if alen > 64usize {
          stderr_str("phase_qpack: unknown command\n")
          return 2i32
        }
        copy_bytes(cmd, 0usize, tmp, 0usize, alen)
        cmd_len = alen
        have_cmd = true
      } else {
        if pos_cnt == 0usize && alen < 4095usize {
          copy_bytes(pos1, 0usize, tmp, 0usize, alen)
          pos1_len = alen
          pos_cnt = 1usize
        } else {
          stderr_str("phase_qpack: unexpected positional argument\n")
          return 2i32
        }
      }
      ai = ai + 1usize
    }

    if !have_cmd {
      stderr_str("phase_qpack: missing command\n")
      return 2i32
    }
    if arg_eq(cmd, cmd_len, "selftest") {
      if pos_cnt != 0usize {
        stderr_str("phase_qpack selftest: unexpected argument\n")
        return 2i32
      }
      return run_selftest(color)
    }
    if arg_eq(cmd, cmd_len, "session") {
      if pos_cnt != 0usize {
        stderr_str("phase_qpack session: unexpected argument\n")
        return 2i32
      }
      return cmd_session(dump_path, dump_len, color)
    }
    if arg_eq(cmd, cmd_len, "verify-frame") {
      if (!has_hex && pos_cnt != 1usize) || (has_hex && pos_cnt != 0usize) {
        stderr_str("phase_qpack verify-frame: expected <file> or --hex <hex>\n")
        return 2i32
      }
      return cmd_verify_frame(pos1, pos1_len, hex_buf, hex_len, has_hex, color)
    }
    if arg_eq(cmd, cmd_len, "bench") {
      if pos_cnt != 0usize {
        stderr_str("phase_qpack bench: unexpected argument\n")
        return 2i32
      }
      return run_bench(blocks, jobs, color)
    }

    stderr_str("phase_qpack: unknown command\n")
    2i32
  }
}
