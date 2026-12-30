// phase_resp.ph - Pure-Phase Zero-Unsafe Redis RESP2/RESP3 Wire Codec,
// Deterministic In-Memory Command Engine, Virtual-Clock TTL, AOF + CRC-32
// Crash-Recovery Replay, and 1M-Command Pipelined Race.
//
// Zero external dependencies. Zero unsafe. Pure ASCII source.
// Still leans on: phasec compiler + clang ARM64 link + phase_rt runtime +
// macOS libSystem POSIX syscalls (open, creat, lseek, read, write, close,
// ftruncate, getenv, strlen) and GCD dispatch_apply_f for `par for`.

use std::env::env_is_nonempty;
use std::fs::{open_ro, open_rw, open_flag_rdwr, creat_file, lseek_fd, seek_set, seek_end, read_fd_range, write_fd_range, ftruncate_fd, close_fd};

// ============================================================================
// 1. Constants, RESP Types, Error Codes, and Engine Limits
// ============================================================================

const FNV_OFFSET: u64 = 14695981039346656037u64
const FNV_PRIME: u64 = 1099511628211u64

// Parse / execution status codes
const RESP_OK: i32 = 0i32
const RESP_INCOMPLETE: i32 = 1i32
const ERR_BAD_PREFIX: i32 = -1i32
const ERR_MALFORMED_CRLF: i32 = -2i32
const ERR_BAD_INT: i32 = -3i32
const ERR_NEG_LEN: i32 = -4i32
const ERR_ALLOC_BOMB: i32 = -5i32
const ERR_NESTING: i32 = -6i32
const ERR_TRUNCATED: i32 = -7i32
const ERR_BAD_BOOL: i32 = -8i32
const ERR_BAD_DOUBLE: i32 = -9i32
const ERR_BAD_BIGNUM: i32 = -10i32
const ERR_BAD_VERBATIM: i32 = -11i32
const ERR_BAD_NULL: i32 = -12i32
const ERR_CAPACITY: i32 = -13i32
const ERR_IO: i32 = -14i32
const ERR_AOF_MAGIC: i32 = -15i32
const ERR_AOF_TORN: i32 = -16i32
const ERR_AOF_CRC: i32 = -17i32
const ERR_BAD_CMD_FRAME: i32 = -18i32

// RESP2 & RESP3 node kinds
const RK_SIMPLE_STR: u8 = 1u8
const RK_ERROR: u8 = 2u8
const RK_INT: u8 = 3u8
const RK_BULK: u8 = 4u8
const RK_ARRAY: u8 = 5u8
const RK_NULL_BULK: u8 = 6u8
const RK_NULL_ARRAY: u8 = 7u8
const RK_NULL3: u8 = 8u8
const RK_BOOL: u8 = 9u8
const RK_DOUBLE: u8 = 10u8
const RK_MAP: u8 = 11u8
const RK_SET: u8 = 12u8
const RK_BIGNUM: u8 = 13u8
const RK_VERBATIM: u8 = 14u8

// Safety caps (fail-closed, zero silent truncation)
const MAX_DEPTH: usize = 32usize
const MAX_BULK_LEN: usize = 65536usize
const MAX_CONTAINER_ELEMS: usize = 4096usize
const MAX_AOF_REC: usize = 65536usize

// Parser AST arena sizes
const AST_NODES_CAP: usize = 16384usize
const AST_CHILDREN_CAP: usize = 32768usize

// DB value types
const VT_NONE: u8 = 0u8
const VT_STRING: u8 = 1u8
const VT_HASH: u8 = 2u8
const VT_LIST: u8 = 3u8
const VT_SET: u8 = 4u8
const VT_ZSET: u8 = 5u8

// Key slot states
const KS_EMPTY: u8 = 0u8
const KS_LIVE: u8 = 1u8
const KS_TOMB: u8 = 2u8

// DB flat-arena capacities (per shard / instance)
const HT_CAP: usize = 2048usize
const HT_MASK: usize = 2047usize
const STR_POOL_CAP: usize = 131072usize

const MAX_HASHES: usize = 256usize
const HASH_NODE_CAP: usize = 4096usize
const HASH_IDX_CAP: usize = 8192usize
const HASH_IDX_MASK: usize = 8191usize

const MAX_LISTS: usize = 256usize
const LIST_NODE_CAP: usize = 8192usize

const MAX_SETS: usize = 256usize
const SET_NODE_CAP: usize = 4096usize
const SET_IDX_CAP: usize = 8192usize
const SET_IDX_MASK: usize = 8191usize

const MAX_ZSETS: usize = 256usize
const ZSET_MAX_ELEMS: usize = 128usize
const ZSET_TOTAL_CAP: usize = 32768usize

const TX_MAX_CMDS: usize = 128usize
const TX_BUF_CAP: usize = 32768usize

const ACTIVE_SWEEP_INTERVAL: u64 = 64u64
const INIT_CLOCK_MS: i64 = 1000000i64

// ============================================================================
// 2. Low-level Helpers, I/O, Hashing, and IEEE 802.3 CRC-32
// ============================================================================

fn err_name(rc: i32) -> str {
  if rc == RESP_OK { return "OK" }
  if rc == RESP_INCOMPLETE { return "INCOMPLETE" }
  if rc == ERR_BAD_PREFIX { return "ERR_BAD_PREFIX" }
  if rc == ERR_MALFORMED_CRLF { return "ERR_MALFORMED_CRLF" }
  if rc == ERR_BAD_INT { return "ERR_BAD_INT" }
  if rc == ERR_NEG_LEN { return "ERR_NEG_LEN" }
  if rc == ERR_ALLOC_BOMB { return "ERR_ALLOC_BOMB" }
  if rc == ERR_NESTING { return "ERR_NESTING" }
  if rc == ERR_TRUNCATED { return "ERR_TRUNCATED" }
  if rc == ERR_BAD_BOOL { return "ERR_BAD_BOOL" }
  if rc == ERR_BAD_DOUBLE { return "ERR_BAD_DOUBLE" }
  if rc == ERR_BAD_BIGNUM { return "ERR_BAD_BIGNUM" }
  if rc == ERR_BAD_VERBATIM { return "ERR_BAD_VERBATIM" }
  if rc == ERR_BAD_NULL { return "ERR_BAD_NULL" }
  if rc == ERR_CAPACITY { return "ERR_CAPACITY" }
  if rc == ERR_IO { return "ERR_IO" }
  if rc == ERR_AOF_MAGIC { return "ERR_AOF_MAGIC" }
  if rc == ERR_AOF_TORN { return "ERR_AOF_TORN" }
  if rc == ERR_AOF_CRC { return "ERR_AOF_CRC" }
  if rc == ERR_BAD_CMD_FRAME { return "ERR_BAD_CMD_FRAME" }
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

fn crc32_ieee(buf: &[u8], off: usize, len: usize) -> u32 {
  let mut crc: u32 = 4294967295u32
  let mut i: usize = 0usize
  while i < len {
    crc = crc ^ (buf[off + i] as u32)
    let mut b: usize = 0usize
    while b < 8usize {
      if (crc & 1u32) != 0u32 {
        crc = (crc >> 1u32) ^ 3988292384u32
      } else {
        crc = crc >> 1u32
      }
      b = b + 1usize
    }
    i = i + 1usize
  }
  crc ^ 4294967295u32
}

fn put_u32_le(dst: &mut [u8], off: usize, v: u32) -> () {
  dst[off] = (v & 255u32) as u8
  dst[off + 1usize] = ((v >> 8u32) & 255u32) as u8
  dst[off + 2usize] = ((v >> 16u32) & 255u32) as u8
  dst[off + 3usize] = ((v >> 24u32) & 255u32) as u8
}

fn get_u32_le(buf: &[u8], off: usize) -> u32 {
  let b0: u32 = buf[off] as u32
  let b1: u32 = (buf[off + 1usize] as u32) << 8u32
  let b2: u32 = (buf[off + 2usize] as u32) << 16u32
  let b3: u32 = (buf[off + 3usize] as u32) << 24u32
  b0 | b1 | b2 | b3
}

fn ascii_upper(b: u8) -> u8 {
  if b >= 97u8 && b <= 122u8 { b - 32u8 } else { b }
}

fn is_digit(b: u8) -> bool {
  b >= 48u8 && b <= 57u8
}

fn copy_bytes(dst: &mut [u8], doff: usize, src: &[u8], soff: usize, n: usize) -> usize {
  let mut i: usize = 0usize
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

fn bytes_cmp(a: &[u8], aoff: usize, alen: usize, b: &[u8], boff: usize, blen: usize) -> i32 {
  let m: usize = if alen < blen { alen } else { blen }
  let mut i: usize = 0usize
  while i < m {
    let ca: u8 = a[aoff + i]
    let cb: u8 = b[boff + i]
    if ca < cb { return -1i32 }
    if ca > cb { return 1i32 }
    i = i + 1usize
  }
  if alen < blen { return -1i32 }
  if alen > blen { return 1i32 }
  0i32
}

fn slice_eq_ci_str(buf: &[u8], off: usize, len: usize, s: str) -> bool {
  let sn: usize = s.len()
  if len != sn { return false }
  let mut i: usize = 0usize
  while i < len {
    if ascii_upper(buf[off + i]) != ascii_upper(str_byte(s, i)) { return false }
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

fn write_u64_dec(dst: &mut [u8], off: usize, val: u64) -> usize {
  if val == 0u64 {
    dst[off] = 48u8
    return 1usize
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

fn write_i64_dec(dst: &mut [u8], off: usize, val: i64) -> usize {
  if val >= 0i64 {
    return write_u64_dec(dst, off, val as u64)
  }
  dst[off] = 45u8
  if val == (-9223372036854775807i64 - 1i64) {
    let s: str = "9223372036854775808"
    return 1usize + copy_str(dst, off + 1usize, s)
  }
  1usize + write_u64_dec(dst, off + 1usize, (0i64 - val) as u64)
}

fn parse_i64_strict(buf: &[u8], off: usize, len: usize, out: &mut [i64]) -> bool {
  if len == 0usize { return false }
  let mut neg: bool = false
  let mut i: usize = 0usize
  if buf[off] == 45u8 {
    neg = true
    i = 1usize
    if len == 1usize { return false }
  }
  let mut acc: u64 = 0u64
  let limit: u64 = if neg { 9223372036854775808u64 } else { 9223372036854775807u64 }
  while i < len {
    let b: u8 = buf[off + i]
    if !is_digit(b) { return false }
    let d: u64 = (b - 48u8) as u64
    if acc > (limit - d) / 10u64 { return false }
    acc = acc * 10u64 + d
    i = i + 1usize
  }
  if neg {
    if acc == 9223372036854775808u64 {
      out[0usize] = -9223372036854775807i64 - 1i64
    } else {
      out[0usize] = 0i64 - (acc as i64)
    }
  } else {
    out[0usize] = acc as i64
  }
  true
}

fn parse_f64_strict(buf: &[u8], off: usize, len: usize, out: &mut [f64], allow_inf: bool) -> bool {
  if len == 0usize { return false }
  if allow_inf {
    if slice_eq_ci_str(buf, off, len, "inf") || slice_eq_ci_str(buf, off, len, "+inf") {
      out[0usize] = 1.0 / 0.0
      return true
    }
    if slice_eq_ci_str(buf, off, len, "-inf") {
      out[0usize] = -1.0 / 0.0
      return true
    }
  }
  let mut i: usize = 0usize
  let mut neg: bool = false
  if buf[off] == 45u8 {
    neg = true
    i = 1usize
  } else if buf[off] == 43u8 {
    i = 1usize
  }
  if i >= len { return false }
  let mut val: f64 = 0.0
  let mut digits: usize = 0usize
  while i < len && is_digit(buf[off + i]) {
    val = val * 10.0 + ((buf[off + i] - 48u8) as f64)
    digits = digits + 1usize
    i = i + 1usize
  }
  if i < len && buf[off + i] == 46u8 {
    i = i + 1usize
    let mut scale: f64 = 0.1
    while i < len && is_digit(buf[off + i]) {
      val = val + ((buf[off + i] - 48u8) as f64) * scale
      scale = scale * 0.1
      digits = digits + 1usize
      i = i + 1usize
    }
  }
  if digits == 0usize { return false }
  if i < len && (buf[off + i] == 101u8 || buf[off + i] == 69u8) {
    i = i + 1usize
    let mut eneg: bool = false
    if i < len && buf[off + i] == 45u8 { eneg = true; i = i + 1usize }
    else if i < len && buf[off + i] == 43u8 { i = i + 1usize }
    if i >= len || !is_digit(buf[off + i]) { return false }
    let mut exp: i32 = 0i32
    while i < len && is_digit(buf[off + i]) {
      if exp < 400i32 { exp = exp * 10i32 + ((buf[off + i] - 48u8) as i32) }
      i = i + 1usize
    }
    let mut k: i32 = 0i32
    while k < exp {
      if eneg { val = val * 0.1 } else { val = val * 10.0 }
      k = k + 1i32
    }
  }
  if i != len { return false }
  out[0usize] = if neg { 0.0 - val } else { val }
  true
}

fn format_f64_canon(dst: &mut [u8], off: usize, v: f64) -> usize {
  if v != v { return copy_str(dst, off, "nan") }
  if v > 1.0e308 { return copy_str(dst, off, "inf") }
  if v < -1.0e308 { return copy_str(dst, off, "-inf") }
  if v == 0.0 {
    dst[off] = 48u8
    return 1usize
  }
  let mut p: usize = off
  let mut x: f64 = v
  if x < 0.0 {
    dst[p] = 45u8
    p = p + 1usize
    x = 0.0 - x
  }
  // Round to 6 decimal places for exact cross-language canonical output
  let scaled: u64 = ((x * 1000000.0) + 0.5) as u64
  let ipart: u64 = scaled / 1000000u64
  let mut fpart: u64 = scaled % 1000000u64
  p = p + write_u64_dec(dst, p, ipart)
  if fpart > 0u64 {
    dst[p] = 46u8
    p = p + 1usize
    let mut fdigits: [u8; 6] = [48u8, 48u8, 48u8, 48u8, 48u8, 48u8]
    let mut idx: usize = 6usize
    while idx > 0usize {
      idx = idx - 1usize
      fdigits[idx] = (48u64 + (fpart % 10u64)) as u8
      fpart = fpart / 10u64
    }
    let mut flen: usize = 6usize
    while flen > 0usize && fdigits[flen - 1usize] == 48u8 {
      flen = flen - 1usize
    }
    let mut j: usize = 0usize
    while j < flen {
      dst[p] = fdigits[j]
      p = p + 1usize
      j = j + 1usize
    }
  }
  p - off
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

fn cstr_len(path_z: &[u8]) -> usize {
  let mut i: usize = 0usize
  while i < path_z.len() && path_z[i] != 0u8 { i = i + 1usize }
  i
}

fn read_file_all(path_z: &[u8], out: &mut [u8], cap: usize) -> i64 {
  let plen: usize = cstr_len(path_z)
  if plen == 0usize || plen == path_z.len() { return -1i64 }
  let fd: i32 = open_ro(&path_z[0usize..plen])
  if fd < 0i32 { return -1i64 }
  let sz: i64 = lseek_fd(fd, 0i64, seek_end())
  if sz < 0i64 { let _c: i32 = close_fd(fd); return -2i64 }
  let s0: i64 = lseek_fd(fd, 0i64, seek_set())
  if s0 < 0i64 { let _c: i32 = close_fd(fd); return -2i64 }
  let need: usize = sz as usize
  if need > cap || need > out.len() { let _c: i32 = close_fd(fd); return -3i64 }
  let mut got: usize = 0usize
  while got < need && need <= out.len() {
    let r: i64 = read_fd_range(fd, &mut out[got..need], need - got)
    if r <= 0i64 { let _c: i32 = close_fd(fd); return -4i64 }
    got = got + (r as usize)
  }
  let _c: i32 = close_fd(fd)
  got as i64
}

fn write_file_all(path_z: &[u8], data: &[u8], len: usize) -> i32 {
  let plen: usize = cstr_len(path_z)
  if plen == 0usize || plen == path_z.len() || len > data.len() { return ERR_IO }
  let fd: i32 = creat_file(&path_z[0usize..plen], 420i32)
  if fd < 0i32 { return ERR_IO }
  let mut sent: usize = 0usize
  while sent < len && len <= data.len() {
    let w: i64 = write_fd_range(fd, &data[sent..len], len - sent)
    if w <= 0i64 { let _c: i32 = close_fd(fd); return ERR_IO }
    sent = sent + (w as usize)
  }
  let _c: i32 = close_fd(fd)
  RESP_OK
}

fn truncate_file_to(path_z: &[u8], new_len: usize) -> i32 {
  let plen: usize = cstr_len(path_z)
  if plen == 0usize || plen == path_z.len() { return ERR_IO }
  let fd: i32 = open_rw(&path_z[0usize..plen], open_flag_rdwr())
  if fd < 0i32 { return ERR_IO }
  let rc: i32 = ftruncate_fd(fd, new_len as i64)
  let _c: i32 = close_fd(fd)
  if rc != 0i32 { return ERR_IO }
  RESP_OK
}

fn parse_u64_arg(buf: &[u8], len: usize) -> i64 {
  if len == 0usize || len > 18usize { return -1i64 }
  let mut v: i64 = 0i64
  let mut i: usize = 0usize
  while i < len {
    let b: u8 = buf[i]
    if !is_digit(b) { return -1i64 }
    v = v * 10i64 + ((b - 48u8) as i64)
    i = i + 1usize
  }
  v
}

// ============================================================================
// 3. Full RESP2 & RESP3 Wire Parser, Serializer, and AST Hasher
// ============================================================================

// Find CRLF starting from `pos` up to `end`.
// Returns line end index (index of '\r') in out_cr[0], or:
//   RESP_OK (0) if found
//   RESP_INCOMPLETE (1) if not enough bytes yet (no bare CR/LF seen)
//   ERR_MALFORMED_CRLF (-2) if bare '\n' or '\r' not followed by '\n'
fn find_crlf(buf: &[u8], pos: usize, end: usize, out_cr: &mut [usize]) -> i32 {
  let mut i: usize = pos
  while i < end {
    let b: u8 = buf[i]
    if b == 13u8 {
      if i + 1usize >= end { return RESP_INCOMPLETE }
      if buf[i + 1usize] != 10u8 { return ERR_MALFORMED_CRLF }
      out_cr[0usize] = i
      return RESP_OK
    }
    if b == 10u8 {
      return ERR_MALFORMED_CRLF
    }
    i = i + 1usize
  }
  RESP_INCOMPLETE
}

fn validate_bignum(buf: &[u8], off: usize, len: usize) -> bool {
  if len == 0usize { return false }
  let mut i: usize = 0usize
  if buf[off] == 45u8 {
    i = 1usize
    if len == 1usize { return false }
  }
  while i < len {
    if !is_digit(buf[off + i]) { return false }
    i = i + 1usize
  }
  true
}

fn validate_resp3_double(buf: &[u8], off: usize, len: usize) -> bool {
  if len == 0usize { return false }
  if slice_eq_ci_str(buf, off, len, "inf") || slice_eq_ci_str(buf, off, len, "+inf") || slice_eq_ci_str(buf, off, len, "-inf") || slice_eq_ci_str(buf, off, len, "nan") {
    return true
  }
  let mut fv: [f64; 1] = [0.0]
  parse_f64_strict(buf, off, len, &mut fv, false)
}

// Parse one RESP2/RESP3 value starting at `pos` within `buf[0..end]`.
// meta[0] = next free node index, meta[1] = output root node index, meta[2] = next byte pos.
fn resp_parse_node(
  buf: &[u8],
  pos: usize,
  end: usize,
  depth: usize,
  n_kind: &mut [u8],
  n_int: &mut [i64],
  n_off: &mut [usize],
  n_len: &mut [usize],
  n_first: &mut [i32],
  n_next: &mut [i32],
  n_count: &mut [usize],
  meta: &mut [usize]
) -> i32
  requires meta.len() >= 3usize
{
  if depth > MAX_DEPTH { return ERR_NESTING }
  if pos >= end { return RESP_INCOMPLETE }
  let nid: usize = meta[0usize]
  if nid >= AST_NODES_CAP || nid >= n_kind.len() || nid >= n_int.len() || nid >= n_off.len() || nid >= n_len.len() || nid >= n_first.len() || nid >= n_next.len() || nid >= n_count.len() {
    return ERR_CAPACITY
  }
  meta[0usize] = nid + 1usize
  n_kind[nid] = 0u8
  n_int[nid] = 0i64
  n_off[nid] = 0usize
  n_len[nid] = 0usize
  n_first[nid] = -1i32
  n_next[nid] = -1i32
  n_count[nid] = 0usize

  let prefix: u8 = buf[pos]
  let mut cr_out: [usize; 1] = [0usize]
  let cr_rc: i32 = find_crlf(buf, pos + 1usize, end, &mut cr_out)
  if cr_rc != RESP_OK { return cr_rc }
  let cr: usize = cr_out[0usize]
  let loff: usize = pos + 1usize
  let llen: usize = cr - loff
  let after_line: usize = cr + 2usize

  // '$' Bulk String or '=' Verbatim String (hot path first)
  if prefix == 36u8 || prefix == 61u8 {
    let mut lv: [i64; 1] = [0i64]
    if !parse_i64_strict(buf, loff, llen, &mut lv) { return ERR_BAD_INT }
    let blen_i: i64 = lv[0usize]
    if prefix == 36u8 && blen_i == -1i64 {
      n_kind[nid] = RK_NULL_BULK
      meta[1usize] = nid
      meta[2usize] = after_line
      return RESP_OK
    }
    if blen_i < 0i64 { return ERR_NEG_LEN }
    if (blen_i as usize) > MAX_BULK_LEN { return ERR_ALLOC_BOMB }
    let blen: usize = blen_i as usize
    if prefix == 61u8 && blen < 4usize { return ERR_BAD_VERBATIM }
    if after_line + blen + 2usize > end { return RESP_INCOMPLETE }
    if buf[after_line + blen] != 13u8 || buf[after_line + blen + 1usize] != 10u8 {
      return ERR_MALFORMED_CRLF
    }
    if prefix == 61u8 && buf[after_line + 3usize] != 58u8 {
      return ERR_BAD_VERBATIM
    }
    n_kind[nid] = if prefix == 36u8 { RK_BULK } else { RK_VERBATIM }
    n_off[nid] = after_line
    n_len[nid] = blen
    meta[1usize] = nid
    meta[2usize] = after_line + blen + 2usize
    return RESP_OK
  }
  // '*' Array, '%' Map, '~' Set (hot path second)
  if prefix == 42u8 || prefix == 37u8 || prefix == 126u8 {
    let mut cv: [i64; 1] = [0i64]
    if !parse_i64_strict(buf, loff, llen, &mut cv) { return ERR_BAD_INT }
    let cnt_i: i64 = cv[0usize]
    if prefix == 42u8 && cnt_i == -1i64 {
      n_kind[nid] = RK_NULL_ARRAY
      meta[1usize] = nid
      meta[2usize] = after_line
      return RESP_OK
    }
    if cnt_i < 0i64 { return ERR_NEG_LEN }
    let max_c: usize = if prefix == 37u8 { MAX_CONTAINER_ELEMS / 2usize } else { MAX_CONTAINER_ELEMS }
    if (cnt_i as usize) > max_c { return ERR_ALLOC_BOMB }
    let logical_cnt: usize = cnt_i as usize
    let total_children: usize = if prefix == 37u8 { logical_cnt * 2usize } else { logical_cnt }
    if depth >= MAX_DEPTH && total_children > 0usize { return ERR_NESTING }

    n_kind[nid] = if prefix == 42u8 { RK_ARRAY } else if prefix == 37u8 { RK_MAP } else { RK_SET }
    n_count[nid] = logical_cnt

    let mut cur: usize = after_line
    let mut head: i32 = -1i32
    let mut tail: i32 = -1i32
    let mut ci: usize = 0usize
    while ci < total_children {
      let rc: i32 = resp_parse_node(
        buf, cur, end, depth + 1usize,
        n_kind, n_int, n_off, n_len, n_first, n_next, n_count, meta
      )
      if rc != RESP_OK { return rc }
      let cid: i32 = meta[1usize] as i32
      if head < 0i32 {
        head = cid
        tail = cid
      } else {
        n_next[tail as usize] = cid
        tail = cid
      }
      cur = meta[2usize]
      ci = ci + 1usize
    }
    n_first[nid] = head
    meta[1usize] = nid
    meta[2usize] = cur
    return RESP_OK
  }
  // '+' Simple String
  if prefix == 43u8 {
    n_kind[nid] = RK_SIMPLE_STR
    n_off[nid] = loff
    n_len[nid] = llen
    meta[1usize] = nid
    meta[2usize] = after_line
    return RESP_OK
  }
  // '-' Error
  if prefix == 45u8 {
    n_kind[nid] = RK_ERROR
    n_off[nid] = loff
    n_len[nid] = llen
    meta[1usize] = nid
    meta[2usize] = after_line
    return RESP_OK
  }
  // ':' Integer
  if prefix == 58u8 {
    let mut iv: [i64; 1] = [0i64]
    if !parse_i64_strict(buf, loff, llen, &mut iv) { return ERR_BAD_INT }
    n_kind[nid] = RK_INT
    n_int[nid] = iv[0usize]
    meta[1usize] = nid
    meta[2usize] = after_line
    return RESP_OK
  }
  // '_' RESP3 Null
  if prefix == 95u8 {
    if llen != 0usize { return ERR_BAD_NULL }
    n_kind[nid] = RK_NULL3
    meta[1usize] = nid
    meta[2usize] = after_line
    return RESP_OK
  }
  // '#' RESP3 Boolean
  if prefix == 35u8 {
    if llen != 1usize { return ERR_BAD_BOOL }
    let b: u8 = buf[loff]
    if b == 116u8 {
      n_int[nid] = 1i64
    } else if b == 102u8 {
      n_int[nid] = 0i64
    } else {
      return ERR_BAD_BOOL
    }
    n_kind[nid] = RK_BOOL
    meta[1usize] = nid
    meta[2usize] = after_line
    return RESP_OK
  }
  // ',' RESP3 Double
  if prefix == 44u8 {
    if !validate_resp3_double(buf, loff, llen) { return ERR_BAD_DOUBLE }
    n_kind[nid] = RK_DOUBLE
    n_off[nid] = loff
    n_len[nid] = llen
    meta[1usize] = nid
    meta[2usize] = after_line
    return RESP_OK
  }
  // '(' RESP3 Big Number
  if prefix == 40u8 {
    if !validate_bignum(buf, loff, llen) { return ERR_BAD_BIGNUM }
    n_kind[nid] = RK_BIGNUM
    n_off[nid] = loff
    n_len[nid] = llen
    meta[1usize] = nid
    meta[2usize] = after_line
    return RESP_OK
  }

  ERR_BAD_PREFIX
}

// Canonical semantic hash of a parsed RESP2/RESP3 AST node
fn resp_hash_node(
  h: u64,
  nid: usize,
  buf: &[u8],
  n_kind: &[u8],
  n_int: &[i64],
  n_off: &[usize],
  n_len: &[usize],
  n_first: &[i32],
  n_next: &[i32],
  n_count: &[usize]
) -> u64 {
  let k: u8 = n_kind[nid]
  let mut x: u64 = fnv_byte(h, k)
  if k == RK_SIMPLE_STR || k == RK_ERROR || k == RK_BULK || k == RK_DOUBLE || k == RK_BIGNUM || k == RK_VERBATIM {
    x = fnv_u64(x, n_len[nid] as u64)
    x = fnv_slice(x, buf, n_off[nid], n_len[nid])
    return x
  }
  if k == RK_INT || k == RK_BOOL {
    return fnv_u64(x, n_int[nid] as u64)
  }
  if k == RK_ARRAY || k == RK_MAP || k == RK_SET {
    x = fnv_u64(x, n_count[nid] as u64)
    let mut c: i32 = n_first[nid]
    while c >= 0i32 {
      let cu: usize = c as usize
      x = resp_hash_node(x, cu, buf, n_kind, n_int, n_off, n_len, n_first, n_next, n_count)
      c = n_next[cu]
    }
    return x
  }
  x
}

// Serialize a parsed RESP2/RESP3 AST node back to wire bytes in `out[pos..cap]`.
// Returns new pos (>= 0) or negative ERR_CAPACITY.
fn resp_serialize_node(
  nid: usize,
  buf: &[u8],
  n_kind: &[u8],
  n_int: &[i64],
  n_off: &[usize],
  n_len: &[usize],
  n_first: &[i32],
  n_next: &[i32],
  n_count: &[usize],
  out: &mut [u8],
  pos: usize,
  cap: usize
) -> i32 {
  let k: u8 = n_kind[nid]
  let mut p: usize = pos

  if k == RK_SIMPLE_STR || k == RK_ERROR || k == RK_DOUBLE || k == RK_BIGNUM {
    let ln: usize = n_len[nid]
    if p + 1usize + ln + 2usize > cap { return ERR_CAPACITY }
    out[p] = if k == RK_SIMPLE_STR { 43u8 } else if k == RK_ERROR { 45u8 } else if k == RK_DOUBLE { 44u8 } else { 40u8 }
    p = p + 1usize
    p = p + copy_bytes(out, p, buf, n_off[nid], ln)
    out[p] = 13u8; out[p + 1usize] = 10u8
    return (p + 2usize) as i32
  }
  if k == RK_INT {
    if p + 26usize > cap { return ERR_CAPACITY }
    out[p] = 58u8; p = p + 1usize
    p = p + write_i64_dec(out, p, n_int[nid])
    out[p] = 13u8; out[p + 1usize] = 10u8
    return (p + 2usize) as i32
  }
  if k == RK_NULL_BULK {
    if p + 5usize > cap { return ERR_CAPACITY }
    p = p + copy_str(out, p, "$-1\r\n")
    return p as i32
  }
  if k == RK_NULL_ARRAY {
    if p + 5usize > cap { return ERR_CAPACITY }
    p = p + copy_str(out, p, "*-1\r\n")
    return p as i32
  }
  if k == RK_NULL3 {
    if p + 3usize > cap { return ERR_CAPACITY }
    p = p + copy_str(out, p, "_\r\n")
    return p as i32
  }
  if k == RK_BOOL {
    if p + 4usize > cap { return ERR_CAPACITY }
    out[p] = 35u8
    out[p + 1usize] = if n_int[nid] != 0i64 { 116u8 } else { 102u8 }
    out[p + 2usize] = 13u8
    out[p + 3usize] = 10u8
    return (p + 4usize) as i32
  }
  if k == RK_BULK || k == RK_VERBATIM {
    let ln: usize = n_len[nid]
    if p + 24usize + ln + 4usize > cap { return ERR_CAPACITY }
    out[p] = if k == RK_BULK { 36u8 } else { 61u8 }
    p = p + 1usize
    p = p + write_u64_dec(out, p, ln as u64)
    out[p] = 13u8; out[p + 1usize] = 10u8; p = p + 2usize
    p = p + copy_bytes(out, p, buf, n_off[nid], ln)
    out[p] = 13u8; out[p + 1usize] = 10u8
    return (p + 2usize) as i32
  }
  if k == RK_ARRAY || k == RK_MAP || k == RK_SET {
    if p + 26usize > cap { return ERR_CAPACITY }
    out[p] = if k == RK_ARRAY { 42u8 } else if k == RK_MAP { 37u8 } else { 126u8 }
    p = p + 1usize
    p = p + write_u64_dec(out, p, n_count[nid] as u64)
    out[p] = 13u8; out[p + 1usize] = 10u8; p = p + 2usize
    let mut c: i32 = n_first[nid]
    while c >= 0i32 {
      let cu: usize = c as usize
      let np: i32 = resp_serialize_node(
        cu, buf, n_kind, n_int, n_off, n_len, n_first, n_next, n_count, out, p, cap
      )
      if np < 0i32 { return np }
      p = np as usize
      c = n_next[cu]
    }
    return p as i32
  }
  ERR_BAD_PREFIX
}

// Reply writer helpers (strict capacity checked)
fn emit_raw(out: &mut [u8], opos: &mut [usize], cap: usize, s: str) -> i32
  requires cap <= out.len()
{
  let n: usize = s.len()
  let p: usize = opos[0usize]
  if p + n > cap { return ERR_CAPACITY }
  let _c: usize = copy_str(out, p, s)
  opos[0usize] = p + n
  RESP_OK
}

fn emit_int_reply(out: &mut [u8], opos: &mut [usize], cap: usize, v: i64) -> i32
  requires cap <= out.len()
{
  let p: usize = opos[0usize]
  if p + 26usize > cap { return ERR_CAPACITY }
  out[p] = 58u8
  let n: usize = write_i64_dec(out, p + 1usize, v)
  out[p + 1usize + n] = 13u8
  out[p + 2usize + n] = 10u8
  opos[0usize] = p + 3usize + n
  RESP_OK
}

fn emit_bulk_reply(out: &mut [u8], opos: &mut [usize], cap: usize, src: &[u8], off: usize, len: usize) -> i32
  requires cap <= out.len()
{
  let p: usize = opos[0usize]
  if p + 24usize + len + 4usize > cap { return ERR_CAPACITY }
  out[p] = 36u8
  let n: usize = write_u64_dec(out, p + 1usize, len as u64)
  let mut q: usize = p + 1usize + n
  out[q] = 13u8; out[q + 1usize] = 10u8; q = q + 2usize
  q = q + copy_bytes(out, q, src, off, len)
  out[q] = 13u8; out[q + 1usize] = 10u8; q = q + 2usize
  opos[0usize] = q
  RESP_OK
}

fn emit_array_hdr(out: &mut [u8], opos: &mut [usize], cap: usize, cnt: usize) -> i32
  requires cap <= out.len()
{
  let p: usize = opos[0usize]
  if p + 26usize > cap { return ERR_CAPACITY }
  out[p] = 42u8
  let n: usize = write_u64_dec(out, p + 1usize, cnt as u64)
  out[p + 1usize + n] = 13u8
  out[p + 2usize + n] = 10u8
  opos[0usize] = p + 3usize + n
  RESP_OK
}

// ============================================================================
// 4. Flat-Arena Database Engine (Open-Addressing HT, Hash, List, Set, ZSet, TTL)
// ============================================================================

fn db_init(
  db_meta: &mut [i64],
  k_state: &mut [u8],
  h_idx_state: &mut [u8],
  s_idx_state: &mut [u8],
  h_head: &mut [i32],
  h_tail: &mut [i32],
  h_len: &mut [usize],
  l_head: &mut [i32],
  l_tail: &mut [i32],
  l_len: &mut [usize],
  s_len: &mut [usize],
  z_len: &mut [usize]
) -> ()
  requires db_meta.len() >= 21usize
  requires k_state.len() >= HT_CAP
  requires h_idx_state.len() >= HASH_IDX_CAP
  requires s_idx_state.len() >= SET_IDX_CAP
  requires h_head.len() >= MAX_HASHES
  requires h_tail.len() >= MAX_HASHES
  requires h_len.len() >= MAX_HASHES
  requires l_head.len() >= MAX_LISTS
  requires l_tail.len() >= MAX_LISTS
  requires l_len.len() >= MAX_LISTS
  requires s_len.len() >= MAX_SETS
  requires z_len.len() >= MAX_ZSETS
{
  for i in 0usize..21usize { db_meta[i] = 0i64 }
  db_meta[2usize] = INIT_CLOCK_MS
  db_meta[8usize] = -1i64
  db_meta[20usize] = -1i64
  for i in 0usize..HT_CAP { k_state[i] = KS_EMPTY }
  for i in 0usize..HASH_IDX_CAP { h_idx_state[i] = KS_EMPTY }
  for i in 0usize..SET_IDX_CAP { s_idx_state[i] = KS_EMPTY }
  for i in 0usize..MAX_HASHES { h_head[i] = -1i32; h_tail[i] = -1i32; h_len[i] = 0usize }
  for i in 0usize..MAX_LISTS { l_head[i] = -1i32; l_tail[i] = -1i32; l_len[i] = 0usize }
  for i in 0usize..MAX_SETS { s_len[i] = 0usize }
  for i in 0usize..MAX_ZSETS { z_len[i] = 0usize }
}

fn pool_alloc(pool: &mut [u8], db_meta: &mut [i64], src: &[u8], off: usize, len: usize, cap_req: usize) -> i32 {
  let c: usize = if cap_req > len { cap_req } else { len }
  let used: usize = db_meta[0usize] as usize
  if used + c > STR_POOL_CAP { return ERR_CAPACITY }
  let _cp: usize = copy_bytes(pool, used, src, off, len)
  db_meta[0usize] = (used + c) as i64
  used as i32
}

// Compute 64-bit FNV-1a hash of a key
fn hash_key(buf: &[u8], off: usize, len: usize) -> u64 {
  fnv_slice(FNV_OFFSET, buf, off, len)
}

// Compute 64-bit FNV-1a hash of (obj_id, subkey)
fn hash_subkey(obj_id: usize, buf: &[u8], off: usize, len: usize) -> u64 {
  let h0: u64 = fnv_u64(FNV_OFFSET, obj_id as u64)
  fnv_slice(h0, buf, off, len)
}

// Delete a key slot (marks tombstone and decrements live_keys)
fn ht_delete_slot(
  slot: usize,
  db_meta: &mut [i64],
  k_state: &mut [u8],
  k_type: &mut [u8],
  k_exp: &mut [i64]
) -> ()
  requires db_meta.len() >= 2usize
  requires k_state.len() >= HT_CAP
  requires k_type.len() >= HT_CAP
  requires k_exp.len() >= HT_CAP
{
  if k_state[slot] == KS_LIVE {
    k_state[slot] = KS_TOMB
    k_type[slot] = VT_NONE
    k_exp[slot] = -1i64
    db_meta[1usize] = db_meta[1usize] - 1i64
  }
}

// Active expiration sweep across open-addressing table
fn db_active_expire_sweep(
  db_meta: &mut [i64],
  k_state: &mut [u8],
  k_type: &mut [u8],
  k_exp: &mut [i64]
) -> ()
  requires db_meta.len() >= 3usize
  requires k_state.len() >= HT_CAP
  requires k_type.len() >= HT_CAP
  requires k_exp.len() >= HT_CAP
{
  let now_ms: i64 = db_meta[2usize]
  let mut i: usize = 0usize
  while i < HT_CAP {
    if k_state[i] == KS_LIVE {
      let ex: i64 = k_exp[i]
      if ex >= 0i64 && now_ms >= ex {
        ht_delete_slot(i, db_meta, k_state, k_type, k_exp)
      }
    }
    i = i + 1usize
  }
}

// Lookup key in open-addressing hash table with lazy TTL expiration.
// Returns slot index >= 0 if found and live, or -1 if missing/expired.
fn ht_find(
  buf: &[u8],
  koff: usize,
  klen: usize,
  kh: u64,
  pool: &[u8],
  db_meta: &mut [i64],
  k_state: &mut [u8],
  k_hash: &[u64],
  k_off: &[usize],
  k_len: &[usize],
  k_type: &mut [u8],
  k_exp: &mut [i64]
) -> i32
  requires db_meta.len() >= 3usize
  requires k_state.len() >= HT_CAP
  requires k_hash.len() >= HT_CAP
  requires k_off.len() >= HT_CAP
  requires k_len.len() >= HT_CAP
  requires k_type.len() >= HT_CAP
  requires k_exp.len() >= HT_CAP
{
  let now_ms: i64 = db_meta[2usize]
  let mut idx: usize = (kh as usize) & HT_MASK
  let mut probes: usize = 0usize
  while probes < HT_CAP {
    let st: u8 = k_state[idx]
    if st == KS_EMPTY { return -1i32 }
    if st == KS_LIVE && k_hash[idx] == kh && k_len[idx] == klen {
      if bytes_eq(pool, k_off[idx], k_len[idx], buf, koff, klen) {
        let ex: i64 = k_exp[idx]
        if ex >= 0i64 && now_ms >= ex {
          ht_delete_slot(idx, db_meta, k_state, k_type, k_exp)
          return -1i32
        }
        return idx as i32
      }
    }
    idx = (idx + 1usize) & HT_MASK
    probes = probes + 1usize
  }
  -1i32
}

// Find existing live key OR allocate a slot for a new key.
// Sets out_created[0] = 1 if newly created, 0 if existing.
// Returns slot >= 0 or ERR_CAPACITY.
fn ht_find_or_create(
  buf: &[u8],
  koff: usize,
  klen: usize,
  kh: u64,
  pool: &mut [u8],
  db_meta: &mut [i64],
  k_state: &mut [u8],
  k_hash: &mut [u64],
  k_off: &mut [usize],
  k_len: &mut [usize],
  k_type: &mut [u8],
  k_exp: &mut [i64],
  out_created: &mut [u8]
) -> i32
  requires db_meta.len() >= 3usize
  requires k_state.len() >= HT_CAP
  requires k_hash.len() >= HT_CAP
  requires k_off.len() >= HT_CAP
  requires k_len.len() >= HT_CAP
  requires k_type.len() >= HT_CAP
  requires k_exp.len() >= HT_CAP
{
  let now_ms: i64 = db_meta[2usize]
  let mut idx: usize = (kh as usize) & HT_MASK
  let mut first_tomb: i32 = -1i32
  let mut probes: usize = 0usize
  while probes < HT_CAP {
    let st: u8 = k_state[idx]
    if st == KS_EMPTY {
      let dst: usize = if first_tomb >= 0i32 { first_tomb as usize } else { idx }
      let po: i32 = pool_alloc(pool, db_meta, buf, koff, klen, klen)
      if po < 0i32 { return po }
      k_state[dst] = KS_LIVE
      k_hash[dst] = kh
      k_off[dst] = po as usize
      k_len[dst] = klen
      k_type[dst] = VT_NONE
      k_exp[dst] = -1i64
      db_meta[1usize] = db_meta[1usize] + 1i64
      out_created[0usize] = 1u8
      return dst as i32
    }
    if st == KS_TOMB {
      if first_tomb < 0i32 { first_tomb = idx as i32 }
    } else if k_hash[idx] == kh && k_len[idx] == klen {
      if bytes_eq(pool, k_off[idx], k_len[idx], buf, koff, klen) {
        let ex: i64 = k_exp[idx]
        if ex >= 0i64 && now_ms >= ex {
          // Reuse expired slot directly
          k_type[idx] = VT_NONE
          k_exp[idx] = -1i64
          out_created[0usize] = 1u8
          return idx as i32
        }
        out_created[0usize] = 0u8
        return idx as i32
      }
    }
    idx = (idx + 1usize) & HT_MASK
    probes = probes + 1usize
  }
  if first_tomb >= 0i32 {
    let dst: usize = first_tomb as usize
    let po: i32 = pool_alloc(pool, db_meta, buf, koff, klen, klen)
    if po < 0i32 { return po }
    k_state[dst] = KS_LIVE
    k_hash[dst] = kh
    k_off[dst] = po as usize
    k_len[dst] = klen
    k_type[dst] = VT_NONE
    k_exp[dst] = -1i64
    db_meta[1usize] = db_meta[1usize] + 1i64
    out_created[0usize] = 1u8
    return dst as i32
  }
  ERR_CAPACITY
}

// ============================================================================
// 4b. Hash Container (O(1) open-addressing index + deterministic insertion order)
// ============================================================================

fn hash_idx_find(
  hid: usize,
  buf: &[u8],
  foff: usize,
  flen: usize,
  fh: u64,
  pool: &[u8],
  h_idx_state: &[u8],
  h_idx_hash: &[u64],
  h_idx_node: &[usize],
  hn_hid: &[usize],
  hn_foff: &[usize],
  hn_flen: &[usize]
) -> i32
  requires h_idx_state.len() >= HASH_IDX_CAP
  requires h_idx_hash.len() >= HASH_IDX_CAP
  requires h_idx_node.len() >= HASH_IDX_CAP
  requires hn_hid.len() >= HASH_NODE_CAP
  requires hn_foff.len() >= HASH_NODE_CAP
  requires hn_flen.len() >= HASH_NODE_CAP
{
  let mut idx: usize = (fh as usize) & HASH_IDX_MASK
  let mut probes: usize = 0usize
  while probes < HASH_IDX_CAP {
    let st: u8 = h_idx_state[idx]
    if st == KS_EMPTY { return -1i32 }
    if st == KS_LIVE && h_idx_hash[idx] == fh {
      let nid: usize = h_idx_node[idx]
      if hn_hid[nid] == hid && hn_flen[nid] == flen {
        if bytes_eq(pool, hn_foff[nid], hn_flen[nid], buf, foff, flen) {
          return idx as i32
        }
      }
    }
    idx = (idx + 1usize) & HASH_IDX_MASK
    probes = probes + 1usize
  }
  -1i32
}

// HSET single field; returns 1 if new field, 0 if updated, <0 on ERR_CAPACITY
fn hash_set_field(
  hid: usize,
  buf: &[u8],
  foff: usize,
  flen: usize,
  voff: usize,
  vlen: usize,
  pool: &mut [u8],
  db_meta: &mut [i64],
  h_head: &mut [i32],
  h_tail: &mut [i32],
  h_len: &mut [usize],
  h_idx_state: &mut [u8],
  h_idx_hash: &mut [u64],
  h_idx_node: &mut [usize],
  hn_hid: &mut [usize],
  hn_foff: &mut [usize],
  hn_flen: &mut [usize],
  hn_voff: &mut [usize],
  hn_vlen: &mut [usize],
  hn_vcap: &mut [usize],
  hn_prev: &mut [i32],
  hn_next: &mut [i32]
) -> i32
  requires db_meta.len() >= 6usize
  requires h_head.len() >= MAX_HASHES
  requires h_tail.len() >= MAX_HASHES
  requires h_len.len() >= MAX_HASHES
  requires h_idx_state.len() >= HASH_IDX_CAP
  requires h_idx_hash.len() >= HASH_IDX_CAP
  requires h_idx_node.len() >= HASH_IDX_CAP
  requires hn_hid.len() >= HASH_NODE_CAP
  requires hn_foff.len() >= HASH_NODE_CAP
  requires hn_flen.len() >= HASH_NODE_CAP
  requires hn_voff.len() >= HASH_NODE_CAP
  requires hn_vlen.len() >= HASH_NODE_CAP
  requires hn_vcap.len() >= HASH_NODE_CAP
  requires hn_prev.len() >= HASH_NODE_CAP
  requires hn_next.len() >= HASH_NODE_CAP
{
  let fh: u64 = hash_subkey(hid, buf, foff, flen)
  let mut idx: usize = (fh as usize) & HASH_IDX_MASK
  let mut first_tomb: i32 = -1i32
  let mut probes: usize = 0usize
  while probes < HASH_IDX_CAP {
    let st: u8 = h_idx_state[idx]
    if st == KS_EMPTY { break }
    if st == KS_TOMB {
      if first_tomb < 0i32 { first_tomb = idx as i32 }
    } else if h_idx_hash[idx] == fh {
      let nid: usize = h_idx_node[idx]
      if hn_hid[nid] == hid && hn_flen[nid] == flen {
        if bytes_eq(pool, hn_foff[nid], hn_flen[nid], buf, foff, flen) {
          // Update existing field in place if it fits
          if vlen <= hn_vcap[nid] {
            let _cp: usize = copy_bytes(pool, hn_voff[nid], buf, voff, vlen)
            hn_vlen[nid] = vlen
          } else {
            let cap_req: usize = if vlen < 24usize { 24usize } else { vlen }
            let vo: i32 = pool_alloc(pool, db_meta, buf, voff, vlen, cap_req)
            if vo < 0i32 { return vo }
            hn_voff[nid] = vo as usize
            hn_vlen[nid] = vlen
            hn_vcap[nid] = cap_req
          }
          return 0i32
        }
      }
    }
    idx = (idx + 1usize) & HASH_IDX_MASK
    probes = probes + 1usize
  }
  let dst: usize = if first_tomb >= 0i32 { first_tomb as usize } else { idx }
  if h_idx_state[dst] == KS_LIVE { return ERR_CAPACITY }
  let nid: usize = db_meta[5usize] as usize
  if nid >= HASH_NODE_CAP { return ERR_CAPACITY }
  let fo: i32 = pool_alloc(pool, db_meta, buf, foff, flen, flen)
  if fo < 0i32 { return fo }
  let vcap_req: usize = if vlen < 24usize { 24usize } else { vlen }
  let vo: i32 = pool_alloc(pool, db_meta, buf, voff, vlen, vcap_req)
  if vo < 0i32 { return vo }
  db_meta[5usize] = (nid + 1usize) as i64

  hn_hid[nid] = hid
  hn_foff[nid] = fo as usize
  hn_flen[nid] = flen
  hn_voff[nid] = vo as usize
  hn_vlen[nid] = vlen
  hn_vcap[nid] = vcap_req
  let old_tail: i32 = h_tail[hid]
  hn_prev[nid] = old_tail
  hn_next[nid] = -1i32
  if old_tail >= 0i32 {
    hn_next[old_tail as usize] = nid as i32
  } else {
    h_head[hid] = nid as i32
  }
  h_tail[hid] = nid as i32
  h_len[hid] = h_len[hid] + 1usize

  h_idx_state[dst] = KS_LIVE
  h_idx_hash[dst] = fh
  h_idx_node[dst] = nid
  1i32
}

fn hash_del_field(
  hid: usize,
  buf: &[u8],
  foff: usize,
  flen: usize,
  pool: &[u8],
  h_head: &mut [i32],
  h_tail: &mut [i32],
  h_len: &mut [usize],
  h_idx_state: &mut [u8],
  h_idx_hash: &[u64],
  h_idx_node: &[usize],
  hn_hid: &[usize],
  hn_foff: &[usize],
  hn_flen: &[usize],
  hn_prev: &mut [i32],
  hn_next: &mut [i32]
) -> i32
  requires h_head.len() >= MAX_HASHES
  requires h_tail.len() >= MAX_HASHES
  requires h_len.len() >= MAX_HASHES
  requires h_idx_state.len() >= HASH_IDX_CAP
  requires h_idx_hash.len() >= HASH_IDX_CAP
  requires h_idx_node.len() >= HASH_IDX_CAP
  requires hn_hid.len() >= HASH_NODE_CAP
  requires hn_foff.len() >= HASH_NODE_CAP
  requires hn_flen.len() >= HASH_NODE_CAP
  requires hn_prev.len() >= HASH_NODE_CAP
  requires hn_next.len() >= HASH_NODE_CAP
{
  let fh: u64 = hash_subkey(hid, buf, foff, flen)
  let slot: i32 = hash_idx_find(
    hid, buf, foff, flen, fh, pool,
    h_idx_state, h_idx_hash, h_idx_node, hn_hid, hn_foff, hn_flen
  )
  if slot < 0i32 { return 0i32 }
  let nid: usize = h_idx_node[slot as usize]
  h_idx_state[slot as usize] = KS_TOMB
  let pr: i32 = hn_prev[nid]
  let nx: i32 = hn_next[nid]
  if pr >= 0i32 { hn_next[pr as usize] = nx } else { h_head[hid] = nx }
  if nx >= 0i32 { hn_prev[nx as usize] = pr } else { h_tail[hid] = pr }
  h_len[hid] = h_len[hid] - 1usize
  1i32
}

// ============================================================================
// 4c. Doubly-Linked List Container (with node recycling)
// ============================================================================

fn list_alloc_node(
  buf: &[u8],
  voff: usize,
  vlen: usize,
  pool: &mut [u8],
  db_meta: &mut [i64],
  ln_voff: &mut [usize],
  ln_vlen: &mut [usize],
  ln_vcap: &mut [usize],
  ln_prev: &mut [i32],
  ln_next: &mut [i32]
) -> i32
  requires db_meta.len() >= 9usize
  requires ln_voff.len() >= LIST_NODE_CAP
  requires ln_vlen.len() >= LIST_NODE_CAP
  requires ln_vcap.len() >= LIST_NODE_CAP
  requires ln_prev.len() >= LIST_NODE_CAP
  requires ln_next.len() >= LIST_NODE_CAP
{
  let fh: i64 = db_meta[8usize]
  if fh >= 0i64 {
    let nid: usize = fh as usize
    db_meta[8usize] = ln_next[nid] as i64
    if vlen <= ln_vcap[nid] {
      let _cp: usize = copy_bytes(pool, ln_voff[nid], buf, voff, vlen)
      ln_vlen[nid] = vlen
    } else {
      let cap_req: usize = if vlen < 24usize { 24usize } else { vlen }
      let vo: i32 = pool_alloc(pool, db_meta, buf, voff, vlen, cap_req)
      if vo < 0i32 { return vo }
      ln_voff[nid] = vo as usize
      ln_vlen[nid] = vlen
      ln_vcap[nid] = cap_req
    }
    ln_prev[nid] = -1i32
    ln_next[nid] = -1i32
    return nid as i32
  }
  let nid: usize = db_meta[7usize] as usize
  if nid >= LIST_NODE_CAP { return ERR_CAPACITY }
  let cap_req: usize = if vlen < 24usize { 24usize } else { vlen }
  let vo: i32 = pool_alloc(pool, db_meta, buf, voff, vlen, cap_req)
  if vo < 0i32 { return vo }
  db_meta[7usize] = (nid + 1usize) as i64
  ln_voff[nid] = vo as usize
  ln_vlen[nid] = vlen
  ln_vcap[nid] = cap_req
  ln_prev[nid] = -1i32
  ln_next[nid] = -1i32
  nid as i32
}

fn list_free_node(nid: usize, db_meta: &mut [i64], ln_next: &mut [i32]) -> ()
  requires db_meta.len() >= 9usize
  requires ln_next.len() >= LIST_NODE_CAP
{
  ln_next[nid] = db_meta[8usize] as i32
  db_meta[8usize] = nid as i64
}

// ============================================================================
// 4d. Set Container (O(1) open-addressing index)
// ============================================================================

fn set_idx_find(
  sid: usize,
  buf: &[u8],
  moff: usize,
  mlen: usize,
  mh: u64,
  pool: &[u8],
  s_idx_state: &[u8],
  s_idx_hash: &[u64],
  s_idx_node: &[usize],
  sn_sid: &[usize],
  sn_moff: &[usize],
  sn_mlen: &[usize]
) -> i32
  requires s_idx_state.len() >= SET_IDX_CAP
  requires s_idx_hash.len() >= SET_IDX_CAP
  requires s_idx_node.len() >= SET_IDX_CAP
  requires sn_sid.len() >= SET_NODE_CAP
  requires sn_moff.len() >= SET_NODE_CAP
  requires sn_mlen.len() >= SET_NODE_CAP
{
  let mut idx: usize = (mh as usize) & SET_IDX_MASK
  let mut probes: usize = 0usize
  while probes < SET_IDX_CAP {
    let st: u8 = s_idx_state[idx]
    if st == KS_EMPTY { return -1i32 }
    if st == KS_LIVE && s_idx_hash[idx] == mh {
      let nid: usize = s_idx_node[idx]
      if sn_sid[nid] == sid && sn_mlen[nid] == mlen {
        if bytes_eq(pool, sn_moff[nid], sn_mlen[nid], buf, moff, mlen) {
          return idx as i32
        }
      }
    }
    idx = (idx + 1usize) & SET_IDX_MASK
    probes = probes + 1usize
  }
  -1i32
}

fn set_add_member(
  sid: usize,
  buf: &[u8],
  moff: usize,
  mlen: usize,
  pool: &mut [u8],
  db_meta: &mut [i64],
  s_len: &mut [usize],
  s_idx_state: &mut [u8],
  s_idx_hash: &mut [u64],
  s_idx_node: &mut [usize],
  sn_sid: &mut [usize],
  sn_moff: &mut [usize],
  sn_mlen: &mut [usize]
) -> i32
  requires db_meta.len() >= 11usize
  requires s_len.len() >= MAX_SETS
  requires s_idx_state.len() >= SET_IDX_CAP
  requires s_idx_hash.len() >= SET_IDX_CAP
  requires s_idx_node.len() >= SET_IDX_CAP
  requires sn_sid.len() >= SET_NODE_CAP
  requires sn_moff.len() >= SET_NODE_CAP
  requires sn_mlen.len() >= SET_NODE_CAP
{
  let mh: u64 = hash_subkey(sid, buf, moff, mlen)
  let mut idx: usize = (mh as usize) & SET_IDX_MASK
  let mut first_tomb: i32 = -1i32
  let mut probes: usize = 0usize
  while probes < SET_IDX_CAP {
    let st: u8 = s_idx_state[idx]
    if st == KS_EMPTY { break }
    if st == KS_TOMB {
      if first_tomb < 0i32 { first_tomb = idx as i32 }
    } else if s_idx_hash[idx] == mh {
      let nid: usize = s_idx_node[idx]
      if sn_sid[nid] == sid && sn_mlen[nid] == mlen {
        if bytes_eq(pool, sn_moff[nid], sn_mlen[nid], buf, moff, mlen) {
          return 0i32
        }
      }
    }
    idx = (idx + 1usize) & SET_IDX_MASK
    probes = probes + 1usize
  }
  let dst: usize = if first_tomb >= 0i32 { first_tomb as usize } else { idx }
  if s_idx_state[dst] == KS_LIVE { return ERR_CAPACITY }
  let nid: usize = db_meta[10usize] as usize
  if nid >= SET_NODE_CAP { return ERR_CAPACITY }
  let mo: i32 = pool_alloc(pool, db_meta, buf, moff, mlen, mlen)
  if mo < 0i32 { return mo }
  db_meta[10usize] = (nid + 1usize) as i64
  sn_sid[nid] = sid
  sn_moff[nid] = mo as usize
  sn_mlen[nid] = mlen
  s_idx_state[dst] = KS_LIVE
  s_idx_hash[dst] = mh
  s_idx_node[dst] = nid
  s_len[sid] = s_len[sid] + 1usize
  1i32
}

// ============================================================================
// 4e. Sorted Set (ZSET) Container - Exact Redis (score, lex member) ordering
// ============================================================================

fn zset_cmp_pool(
  s1: f64,
  off1: usize,
  len1: usize,
  s2: f64,
  off2: usize,
  len2: usize,
  pool: &[u8]
) -> i32 {
  if s1 < s2 { return -1i32 }
  if s1 > s2 { return 1i32 }
  let m: usize = if len1 < len2 { len1 } else { len2 }
  let mut i: usize = 0usize
  while i < m {
    let ca: u8 = pool[off1 + i]
    let cb: u8 = pool[off2 + i]
    if ca < cb { return -1i32 }
    if ca > cb { return 1i32 }
    i = i + 1usize
  }
  if len1 < len2 { return -1i32 }
  if len1 > len2 { return 1i32 }
  0i32
}

// ZADD single (score, member) into zset zid. Returns 1 if added, 0 if updated, <0 on ERR_CAPACITY.
fn zset_add_member(
  zid: usize,
  score: f64,
  buf: &[u8],
  moff: usize,
  mlen: usize,
  pool: &mut [u8],
  db_meta: &mut [i64],
  z_len: &mut [usize],
  z_score: &mut [f64],
  z_moff: &mut [usize],
  z_mlen: &mut [usize]
) -> i32
  requires z_len.len() >= MAX_ZSETS
  requires z_score.len() >= ZSET_TOTAL_CAP
  requires z_moff.len() >= ZSET_TOTAL_CAP
  requires z_mlen.len() >= ZSET_TOTAL_CAP
{
  let base: usize = zid * ZSET_MAX_ELEMS
  let mut cnt: usize = z_len[zid]
  // Check if member already exists
  let mut found: i32 = -1i32
  let mut i: usize = 0usize
  while i < cnt {
    if z_mlen[base + i] == mlen && bytes_eq(pool, z_moff[base + i], mlen, buf, moff, mlen) {
      found = i as i32
      break
    }
    i = i + 1usize
  }
  let mut added: i32 = 1i32
  let mut stored_off: usize = 0usize
  if found >= 0i32 {
    added = 0i32
    let fi: usize = found as usize
    stored_off = z_moff[base + fi]
    // Remove from current position
    let mut j: usize = fi
    while j + 1usize < cnt {
      z_score[base + j] = z_score[base + j + 1usize]
      z_moff[base + j] = z_moff[base + j + 1usize]
      z_mlen[base + j] = z_mlen[base + j + 1usize]
      j = j + 1usize
    }
    cnt = cnt - 1usize
  } else {
    if cnt >= ZSET_MAX_ELEMS { return ERR_CAPACITY }
    let mo: i32 = pool_alloc(pool, db_meta, buf, moff, mlen, mlen)
    if mo < 0i32 { return mo }
    stored_off = mo as usize
  }
  // Binary search insertion position matching exact (score, lex member) order
  let mut lo: usize = 0usize
  let mut hi: usize = cnt
  while lo < hi {
    let mid: usize = lo + ((hi - lo) / 2usize)
    let c: i32 = zset_cmp_pool(
      z_score[base + mid], z_moff[base + mid], z_mlen[base + mid],
      score, stored_off, mlen, pool
    )
    if c < 0i32 {
      lo = mid + 1usize
    } else {
      hi = mid
    }
  }
  // Shift right from lo..cnt
  let mut k: usize = cnt
  while k > lo {
    z_score[base + k] = z_score[base + k - 1usize]
    z_moff[base + k] = z_moff[base + k - 1usize]
    z_mlen[base + k] = z_mlen[base + k - 1usize]
    k = k - 1usize
  }
  z_score[base + lo] = score
  z_moff[base + lo] = stored_off
  z_mlen[base + lo] = mlen
  z_len[zid] = cnt + 1usize
  added
}

// ============================================================================
// 4f. AOF Framing & CRC-32 Append Helper
// ============================================================================

fn aof_init_buf(aof_buf: &mut [u8], db_meta: &mut [i64], cap: usize) -> i32
  requires db_meta.len() >= 20usize
{
  if cap < 8usize { return ERR_CAPACITY }
  let _c: usize = copy_str(aof_buf, 0usize, "PHAOF01\n")
  db_meta[16usize] = 1i64
  db_meta[17usize] = 8i64
  db_meta[18usize] = cap as i64
  db_meta[19usize] = 0i64
  RESP_OK
}

fn aof_append_frame(
  aof_buf: &mut [u8],
  db_meta: &mut [i64],
  raw: &[u8],
  roff: usize,
  rlen: usize
) -> i32
  requires db_meta.len() >= 20usize
{
  if db_meta[16usize] == 0i64 { return RESP_OK }
  if rlen == 0usize || rlen > MAX_AOF_REC { return ERR_CAPACITY }
  let used: usize = db_meta[17usize] as usize
  let cap: usize = db_meta[18usize] as usize
  if used + 4usize + rlen + 4usize > cap { return ERR_CAPACITY }
  put_u32_le(aof_buf, used, rlen as u32)
  let _cp: usize = copy_bytes(aof_buf, used + 4usize, raw, roff, rlen)
  let crc: u32 = crc32_ieee(aof_buf, used, 4usize + rlen)
  put_u32_le(aof_buf, used + 4usize + rlen, crc)
  db_meta[17usize] = (used + 8usize + rlen) as i64
  db_meta[19usize] = db_meta[19usize] + 1i64
  RESP_OK
}

// ============================================================================
// 5. Command Validation, Execution Engine, and MULTI/EXEC/DISCARD Transactions
// ============================================================================

// Returns true if command mutates DB state (should be logged to AOF)
fn is_write_cmd(buf: &[u8], off: usize, len: usize) -> bool {
  if slice_eq_ci_str(buf, off, len, "SET") { return true }
  if slice_eq_ci_str(buf, off, len, "DEL") { return true }
  if slice_eq_ci_str(buf, off, len, "MSET") { return true }
  if slice_eq_ci_str(buf, off, len, "INCR") { return true }
  if slice_eq_ci_str(buf, off, len, "DECR") { return true }
  if slice_eq_ci_str(buf, off, len, "INCRBY") { return true }
  if slice_eq_ci_str(buf, off, len, "HSET") { return true }
  if slice_eq_ci_str(buf, off, len, "HDEL") { return true }
  if slice_eq_ci_str(buf, off, len, "LPUSH") { return true }
  if slice_eq_ci_str(buf, off, len, "RPUSH") { return true }
  if slice_eq_ci_str(buf, off, len, "LPOP") { return true }
  if slice_eq_ci_str(buf, off, len, "RPOP") { return true }
  if slice_eq_ci_str(buf, off, len, "SADD") { return true }
  if slice_eq_ci_str(buf, off, len, "SREM") { return true }
  if slice_eq_ci_str(buf, off, len, "ZADD") { return true }
  if slice_eq_ci_str(buf, off, len, "EXPIRE") { return true }
  if slice_eq_ci_str(buf, off, len, "ADVANCE") { return true }
  false
}

// Command IDs returned by classify_cmd (single-pass length + first-char dispatch)
const CMD_UNKNOWN: i32 = 0i32
const CMD_BAD_ARITY: i32 = -1i32
const CMD_PING: i32 = 1i32
const CMD_ECHO: i32 = 2i32
const CMD_GET: i32 = 3i32
const CMD_SET: i32 = 4i32
const CMD_DEL: i32 = 5i32
const CMD_EXISTS: i32 = 6i32
const CMD_MGET: i32 = 7i32
const CMD_MSET: i32 = 8i32
const CMD_INCR: i32 = 9i32
const CMD_DECR: i32 = 10i32
const CMD_INCRBY: i32 = 11i32
const CMD_EXPIRE: i32 = 12i32
const CMD_TTL: i32 = 13i32
const CMD_ADVANCE: i32 = 14i32
const CMD_HSET: i32 = 15i32
const CMD_HGET: i32 = 16i32
const CMD_HDEL: i32 = 17i32
const CMD_HGETALL: i32 = 18i32
const CMD_LPUSH: i32 = 19i32
const CMD_RPUSH: i32 = 20i32
const CMD_LPOP: i32 = 21i32
const CMD_RPOP: i32 = 22i32
const CMD_LLEN: i32 = 23i32
const CMD_SADD: i32 = 24i32
const CMD_SREM: i32 = 25i32
const CMD_SISMEMBER: i32 = 26i32
const CMD_SCARD: i32 = 27i32
const CMD_ZADD: i32 = 28i32
const CMD_ZSCORE: i32 = 29i32
const CMD_ZRANGE: i32 = 30i32
const CMD_ZRANGEBYSCORE: i32 = 31i32
const CMD_MULTI: i32 = 32i32
const CMD_EXEC: i32 = 33i32
const CMD_DISCARD: i32 = 34i32

// Classify command name and check arity in a single pass using packed uppercase u64 tag.
// Returns CMD_* (> 0) if valid, CMD_UNKNOWN (0) if unknown, CMD_BAD_ARITY (-1) if wrong arity.
fn classify_cmd(buf: &[u8], c0: usize, l0: usize, argc: usize) -> i32 {
  if argc == 0usize || l0 < 3usize || l0 > 13usize { return CMD_UNKNOWN }
  let lim: usize = if l0 < 8usize { l0 } else { 8usize }
  let mut tag: u64 = 0u64
  let mut i: usize = 0usize
  while i < lim {
    let mut b: u8 = buf[c0 + i]
    if b >= 97u8 && b <= 122u8 { b = b - 32u8 }
    tag = (tag << 8u64) | (b as u64)
    i = i + 1usize
  }
  if l0 == 3usize {
    if tag == 5457236u64 { return if argc == 3usize || argc == 5usize { CMD_SET } else { CMD_BAD_ARITY } }
    if tag == 4670804u64 { return if argc == 2usize { CMD_GET } else { CMD_BAD_ARITY } }
    if tag == 5526604u64 { return if argc == 2usize { CMD_TTL } else { CMD_BAD_ARITY } }
    if tag == 4474188u64 { return if argc >= 2usize { CMD_DEL } else { CMD_BAD_ARITY } }
    return CMD_UNKNOWN
  }
  if l0 == 4usize {
    if tag == 1229865810u64 { return if argc == 2usize { CMD_INCR } else { CMD_BAD_ARITY } }
    if tag == 1213416788u64 { return if argc >= 4usize && ((argc - 2usize) % 2usize) == 0usize { CMD_HSET } else { CMD_BAD_ARITY } }
    if tag == 1212630356u64 { return if argc == 3usize { CMD_HGET } else { CMD_BAD_ARITY } }
    if tag == 1280331600u64 { return if argc == 2usize { CMD_LPOP } else { CMD_BAD_ARITY } }
    if tag == 1380994896u64 { return if argc == 2usize { CMD_RPOP } else { CMD_BAD_ARITY } }
    if tag == 1396786244u64 { return if argc >= 3usize { CMD_SADD } else { CMD_BAD_ARITY } }
    if tag == 1514226756u64 { return if argc >= 4usize && ((argc - 2usize) % 2usize) == 0usize { CMD_ZADD } else { CMD_BAD_ARITY } }
    if tag == 1297302868u64 { return if argc >= 3usize && ((argc - 1usize) % 2usize) == 0usize { CMD_MSET } else { CMD_BAD_ARITY } }
    if tag == 1296516436u64 { return if argc >= 2usize { CMD_MGET } else { CMD_BAD_ARITY } }
    if tag == 1346981447u64 { return if argc == 1usize || argc == 2usize { CMD_PING } else { CMD_BAD_ARITY } }
    if tag == 1212433740u64 { return if argc >= 3usize { CMD_HDEL } else { CMD_BAD_ARITY } }
    if tag == 1280066894u64 { return if argc == 2usize { CMD_LLEN } else { CMD_BAD_ARITY } }
    if tag == 1397900621u64 { return if argc >= 3usize { CMD_SREM } else { CMD_BAD_ARITY } }
    if tag == 1162037327u64 { return if argc == 2usize { CMD_ECHO } else { CMD_BAD_ARITY } }
    if tag == 1145389906u64 { return if argc == 2usize { CMD_DECR } else { CMD_BAD_ARITY } }
    if tag == 1163412803u64 { return if argc == 1usize { CMD_EXEC } else { CMD_BAD_ARITY } }
    return CMD_UNKNOWN
  }
  if l0 == 5usize {
    if tag == 327765283656u64 { return if argc >= 3usize { CMD_LPUSH } else { CMD_BAD_ARITY } }
    if tag == 353535087432u64 { return if argc >= 3usize { CMD_RPUSH } else { CMD_BAD_ARITY } }
    if tag == 357610639940u64 { return if argc == 2usize { CMD_SCARD } else { CMD_BAD_ARITY } }
    if tag == 332143547465u64 { return if argc == 1usize { CMD_MULTI } else { CMD_BAD_ARITY } }
    return CMD_UNKNOWN
  }
  if l0 == 6usize {
    if tag == 80600485741145u64 { return if argc == 3usize { CMD_INCRBY } else { CMD_BAD_ARITY } }
    if tag == 76245606421061u64 { return if argc == 3usize { CMD_EXPIRE } else { CMD_BAD_ARITY } }
    if tag == 76245489636435u64 { return if argc >= 2usize { CMD_EXISTS } else { CMD_BAD_ARITY } }
    if tag == 99313658057285u64 { return if argc == 3usize { CMD_ZSCORE } else { CMD_BAD_ARITY } }
    if tag == 99309329467205u64 { return if argc == 4usize || argc == 5usize { CMD_ZRANGE } else { CMD_BAD_ARITY } }
    return CMD_UNKNOWN
  }
  if l0 == 7usize {
    if tag == 18371010739716933u64 { return if argc == 2usize { CMD_ADVANCE } else { CMD_BAD_ARITY } }
    if tag == 20344561415048268u64 { return if argc == 2usize { CMD_HGETALL } else { CMD_BAD_ARITY } }
    if tag == 19220920375792196u64 { return if argc == 1usize { CMD_DISCARD } else { CMD_BAD_ARITY } }
    return CMD_UNKNOWN
  }
  if l0 == 9usize && tag == 6001419569788174917u64 && slice_eq_ci_str(buf, c0, l0, "SISMEMBER") {
    return if argc == 3usize { CMD_SISMEMBER } else { CMD_BAD_ARITY }
  }
  if l0 == 13usize && tag == 6508336215962763865u64 && slice_eq_ci_str(buf, c0, l0, "ZRANGEBYSCORE") {
    return if argc == 4usize || argc == 5usize { CMD_ZRANGEBYSCORE } else { CMD_BAD_ARITY }
  }
  CMD_UNKNOWN
}

// Validate command name and arity (used at queue time for MULTI syntax abort)
// Returns 0 if valid, 1 if unknown command, 2 if wrong arity.
fn check_cmd_arity(buf: &[u8], aoff: &[usize], alen: &[usize], argc: usize) -> i32 {
  if argc == 0usize { return 1i32 }
  let cid: i32 = classify_cmd(buf, aoff[0usize], alen[0usize], argc)
  if cid == CMD_UNKNOWN { return 1i32 }
  if cid == CMD_BAD_ARITY { return 2i32 }
  0i32
}

// Parse a ZRANGEBYSCORE bound: optional '(' exclusive prefix + f64 or -inf/+inf/inf
fn parse_zbound(buf: &[u8], off: usize, len: usize, out_val: &mut [f64], out_excl: &mut [u8]) -> bool {
  if len == 0usize { return false }
  if buf[off] == 40u8 {
    out_excl[0usize] = 1u8
    return parse_f64_strict(buf, off + 1usize, len - 1usize, out_val, true)
  }
  out_excl[0usize] = 0u8
  parse_f64_strict(buf, off, len, out_val, true)
}

// Execute a single parsed command (not MULTI/EXEC/DISCARD queueing) directly on the DB.
fn exec_single_direct(
  buf: &[u8],
  aoff: &[usize],
  alen: &[usize],
  argc: usize,
  raw_off: usize,
  raw_len: usize,
  log_aof: bool,
  out: &mut [u8],
  opos: &mut [usize],
  ocap: usize,
  numbuf: &mut [u8],
  pool: &mut [u8],
  db_meta: &mut [i64],
  k_state: &mut [u8],
  k_hash: &mut [u64],
  k_off: &mut [usize],
  k_len: &mut [usize],
  k_type: &mut [u8],
  k_exp: &mut [i64],
  k_voff: &mut [usize],
  k_vlen: &mut [usize],
  k_vcap: &mut [usize],
  k_obj: &mut [usize],
  h_head: &mut [i32],
  h_tail: &mut [i32],
  h_len: &mut [usize],
  h_idx_state: &mut [u8],
  h_idx_hash: &mut [u64],
  h_idx_node: &mut [usize],
  hn_hid: &mut [usize],
  hn_foff: &mut [usize],
  hn_flen: &mut [usize],
  hn_voff: &mut [usize],
  hn_vlen: &mut [usize],
  hn_vcap: &mut [usize],
  hn_prev: &mut [i32],
  hn_next: &mut [i32],
  l_head: &mut [i32],
  l_tail: &mut [i32],
  l_len: &mut [usize],
  ln_voff: &mut [usize],
  ln_vlen: &mut [usize],
  ln_vcap: &mut [usize],
  ln_prev: &mut [i32],
  ln_next: &mut [i32],
  s_len: &mut [usize],
  s_idx_state: &mut [u8],
  s_idx_hash: &mut [u64],
  s_idx_node: &mut [usize],
  sn_sid: &mut [usize],
  sn_moff: &mut [usize],
  sn_mlen: &mut [usize],
  z_len: &mut [usize],
  z_score: &mut [f64],
  z_moff: &mut [usize],
  z_mlen: &mut [usize],
  aof_buf: &mut [u8]
) -> i32
  requires aoff.len() >= 64usize
  requires alen.len() >= 64usize
  requires ocap <= out.len()
  requires db_meta.len() >= 21usize
  requires k_state.len() >= HT_CAP
  requires k_hash.len() >= HT_CAP
  requires k_off.len() >= HT_CAP
  requires k_len.len() >= HT_CAP
  requires k_type.len() >= HT_CAP
  requires k_exp.len() >= HT_CAP
  requires k_voff.len() >= HT_CAP
  requires k_vlen.len() >= HT_CAP
  requires k_vcap.len() >= HT_CAP
  requires k_obj.len() >= HT_CAP
  requires h_head.len() >= MAX_HASHES
  requires h_tail.len() >= MAX_HASHES
  requires h_len.len() >= MAX_HASHES
  requires h_idx_state.len() >= HASH_IDX_CAP
  requires h_idx_hash.len() >= HASH_IDX_CAP
  requires h_idx_node.len() >= HASH_IDX_CAP
  requires hn_hid.len() >= HASH_NODE_CAP
  requires hn_foff.len() >= HASH_NODE_CAP
  requires hn_flen.len() >= HASH_NODE_CAP
  requires hn_voff.len() >= HASH_NODE_CAP
  requires hn_vlen.len() >= HASH_NODE_CAP
  requires hn_vcap.len() >= HASH_NODE_CAP
  requires hn_prev.len() >= HASH_NODE_CAP
  requires hn_next.len() >= HASH_NODE_CAP
  requires l_head.len() >= MAX_LISTS
  requires l_tail.len() >= MAX_LISTS
  requires l_len.len() >= MAX_LISTS
  requires ln_voff.len() >= LIST_NODE_CAP
  requires ln_vlen.len() >= LIST_NODE_CAP
  requires ln_vcap.len() >= LIST_NODE_CAP
  requires ln_prev.len() >= LIST_NODE_CAP
  requires ln_next.len() >= LIST_NODE_CAP
  requires s_len.len() >= MAX_SETS
  requires s_idx_state.len() >= SET_IDX_CAP
  requires s_idx_hash.len() >= SET_IDX_CAP
  requires s_idx_node.len() >= SET_IDX_CAP
  requires sn_sid.len() >= SET_NODE_CAP
  requires sn_moff.len() >= SET_NODE_CAP
  requires sn_mlen.len() >= SET_NODE_CAP
  requires z_len.len() >= MAX_ZSETS
  requires z_score.len() >= ZSET_TOTAL_CAP
  requires z_moff.len() >= ZSET_TOTAL_CAP
  requires z_mlen.len() >= ZSET_TOTAL_CAP
{
  db_meta[3usize] = db_meta[3usize] + 1i64
  if ((db_meta[3usize] as u64) % ACTIVE_SWEEP_INTERVAL) == 0u64 {
    db_active_expire_sweep(db_meta, k_state, k_type, k_exp)
  }

  if argc > 64usize {
    return ERR_BAD_CMD_FRAME
  }
  let cid: i32 = if argc == 0usize { CMD_UNKNOWN } else { classify_cmd(buf, aoff[0usize], alen[0usize], argc) }
  if cid == CMD_UNKNOWN {
    return emit_raw(out, opos, ocap, "-ERR unknown command\r\n")
  }
  if cid == CMD_BAD_ARITY {
    return emit_raw(out, opos, ocap, "-ERR wrong number of arguments\r\n")
  }

  let mut created: [u8; 1] = [0u8]
  let mut iv: [i64; 1] = [0i64]
  let mut fv: [f64; 1] = [0.0]

  // PING
  if cid == CMD_PING {
    if argc == 1usize {
      return emit_raw(out, opos, ocap, "+PONG\r\n")
    }
    return emit_bulk_reply(out, opos, ocap, buf, aoff[1usize], alen[1usize])
  }

  // ECHO
  if cid == CMD_ECHO {
    return emit_bulk_reply(out, opos, ocap, buf, aoff[1usize], alen[1usize])
  }

  // ADVANCE <ms> (deterministic virtual clock)
  if cid == CMD_ADVANCE {
    if !parse_i64_strict(buf, aoff[1usize], alen[1usize], &mut iv) || iv[0usize] < 0i64 {
      return emit_raw(out, opos, ocap, "-ERR value is not a non-negative integer\r\n")
    }
    db_meta[2usize] = db_meta[2usize] + iv[0usize]
    db_active_expire_sweep(db_meta, k_state, k_type, k_exp)
    if log_aof {
      let arc: i32 = aof_append_frame(aof_buf, db_meta, buf, raw_off, raw_len)
      if arc != RESP_OK { return arc }
    }
    return emit_int_reply(out, opos, ocap, db_meta[2usize])
  }

  // GET <key>
  if cid == CMD_GET {
    let kh: u64 = hash_key(buf, aoff[1usize], alen[1usize])
    let slot: i32 = ht_find(
      buf, aoff[1usize], alen[1usize], kh, pool,
      db_meta, k_state, k_hash, k_off, k_len, k_type, k_exp
    )
    if slot < 0i32 { return emit_raw(out, opos, ocap, "$-1\r\n") }
    let su: usize = slot as usize
    if su >= HT_CAP { return ERR_CAPACITY }
    if k_type[su] != VT_STRING {
      return emit_raw(out, opos, ocap, "-WRONGTYPE Operation against a key holding the wrong kind of value\r\n")
    }
    return emit_bulk_reply(out, opos, ocap, pool, k_voff[su], k_vlen[su])
  }

  // SET <key> <val> [EX sec | PX ms]
  if cid == CMD_SET {
    let mut exp_ms: i64 = -1i64
    if argc == 5usize {
      if !parse_i64_strict(buf, aoff[4usize], alen[4usize], &mut iv) {
        return emit_raw(out, opos, ocap, "-ERR invalid expire time in 'set' command\r\n")
      }
      let exp_v: i64 = iv[0usize]
      if exp_v <= 0i64 {
        return emit_raw(out, opos, ocap, "-ERR invalid expire time in 'set' command\r\n")
      }
      if slice_eq_ci_str(buf, aoff[3usize], alen[3usize], "EX") {
        exp_ms = db_meta[2usize] + exp_v * 1000i64
      } else if slice_eq_ci_str(buf, aoff[3usize], alen[3usize], "PX") {
        exp_ms = db_meta[2usize] + exp_v
      } else {
        return emit_raw(out, opos, ocap, "-ERR syntax error\r\n")
      }
    }
    let kh: u64 = hash_key(buf, aoff[1usize], alen[1usize])
    let slot: i32 = ht_find_or_create(
      buf, aoff[1usize], alen[1usize], kh, pool,
      db_meta, k_state, k_hash, k_off, k_len, k_type, k_exp, &mut created
    )
    if slot < 0i32 { return slot }
    let su: usize = slot as usize
    if su >= HT_CAP { return ERR_CAPACITY }
    let voff: usize = aoff[2usize]
    let vlen: usize = alen[2usize]
    if created[0usize] == 0u8 && k_type[su] == VT_STRING && vlen <= k_vcap[su] {
      let _cp: usize = copy_bytes(pool, k_voff[su], buf, voff, vlen)
      k_vlen[su] = vlen
    } else {
      let cap_req: usize = if vlen < 24usize { 24usize } else { vlen }
      let vo: i32 = pool_alloc(pool, db_meta, buf, voff, vlen, cap_req)
      if vo < 0i32 { return vo }
      k_voff[su] = vo as usize
      k_vlen[su] = vlen
      k_vcap[su] = cap_req
    }
    k_type[su] = VT_STRING
    k_exp[su] = exp_ms
    if log_aof {
      let arc: i32 = aof_append_frame(aof_buf, db_meta, buf, raw_off, raw_len)
      if arc != RESP_OK { return arc }
    }
    return emit_raw(out, opos, ocap, "+OK\r\n")
  }

  // DEL <k1> [k2 ...]
  if cid == CMD_DEL {
    let mut removed: i64 = 0i64
    let mut i: usize = 1usize
    while i < argc {
      let kh: u64 = hash_key(buf, aoff[i], alen[i])
      let slot: i32 = ht_find(
        buf, aoff[i], alen[i], kh, pool,
        db_meta, k_state, k_hash, k_off, k_len, k_type, k_exp
      )
      if slot >= 0i32 {
        ht_delete_slot(slot as usize, db_meta, k_state, k_type, k_exp)
        removed = removed + 1i64
      }
      i = i + 1usize
    }
    if log_aof && removed > 0i64 {
      let arc: i32 = aof_append_frame(aof_buf, db_meta, buf, raw_off, raw_len)
      if arc != RESP_OK { return arc }
    }
    return emit_int_reply(out, opos, ocap, removed)
  }

  // EXISTS <k1> [k2 ...]
  if cid == CMD_EXISTS {
    let mut cnt: i64 = 0i64
    let mut i: usize = 1usize
    while i < argc {
      let kh: u64 = hash_key(buf, aoff[i], alen[i])
      let slot: i32 = ht_find(
        buf, aoff[i], alen[i], kh, pool,
        db_meta, k_state, k_hash, k_off, k_len, k_type, k_exp
      )
      if slot >= 0i32 { cnt = cnt + 1i64 }
      i = i + 1usize
    }
    return emit_int_reply(out, opos, ocap, cnt)
  }

  // MGET <k1> [k2 ...]
  if cid == CMD_MGET {
    let rc0: i32 = emit_array_hdr(out, opos, ocap, argc - 1usize)
    if rc0 != RESP_OK { return rc0 }
    let mut i: usize = 1usize
    while i < argc {
      let kh: u64 = hash_key(buf, aoff[i], alen[i])
      let slot: i32 = ht_find(
        buf, aoff[i], alen[i], kh, pool,
        db_meta, k_state, k_hash, k_off, k_len, k_type, k_exp
      )
      if slot < 0i32 {
        let rc1: i32 = emit_raw(out, opos, ocap, "$-1\r\n")
        if rc1 != RESP_OK { return rc1 }
      } else {
        let su: usize = slot as usize
        if su >= HT_CAP { return ERR_CAPACITY }
        if k_type[su] != VT_STRING {
          let rc1: i32 = emit_raw(out, opos, ocap, "$-1\r\n")
          if rc1 != RESP_OK { return rc1 }
        } else {
          let rc1: i32 = emit_bulk_reply(out, opos, ocap, pool, k_voff[su], k_vlen[su])
          if rc1 != RESP_OK { return rc1 }
        }
      }
      i = i + 1usize
    }
    return RESP_OK
  }

  // MSET <k1> <v1> ...
  if cid == CMD_MSET {
    let mut i: usize = 1usize
    while i + 1usize < argc {
      let kh: u64 = hash_key(buf, aoff[i], alen[i])
      let slot: i32 = ht_find_or_create(
        buf, aoff[i], alen[i], kh, pool,
        db_meta, k_state, k_hash, k_off, k_len, k_type, k_exp, &mut created
      )
      if slot < 0i32 { return slot }
      let su: usize = slot as usize
      if su >= HT_CAP { return ERR_CAPACITY }
      let voff: usize = aoff[i + 1usize]
      let vlen: usize = alen[i + 1usize]
      if created[0usize] == 0u8 && k_type[su] == VT_STRING && vlen <= k_vcap[su] {
        let _cp: usize = copy_bytes(pool, k_voff[su], buf, voff, vlen)
        k_vlen[su] = vlen
      } else {
        let cap_req: usize = if vlen < 24usize { 24usize } else { vlen }
        let vo: i32 = pool_alloc(pool, db_meta, buf, voff, vlen, cap_req)
        if vo < 0i32 { return vo }
        k_voff[su] = vo as usize
        k_vlen[su] = vlen
        k_vcap[su] = cap_req
      }
      k_type[su] = VT_STRING
      k_exp[su] = -1i64
      i = i + 2usize
    }
    if log_aof {
      let arc: i32 = aof_append_frame(aof_buf, db_meta, buf, raw_off, raw_len)
      if arc != RESP_OK { return arc }
    }
    return emit_raw(out, opos, ocap, "+OK\r\n")
  }

  // INCR / DECR / INCRBY
  if cid == CMD_INCR || cid == CMD_DECR || cid == CMD_INCRBY {
    let mut delta: i64 = 1i64
    if cid == CMD_DECR {
      delta = -1i64
    } else if cid == CMD_INCRBY {
      if !parse_i64_strict(buf, aoff[2usize], alen[2usize], &mut iv) {
        return emit_raw(out, opos, ocap, "-ERR value is not an integer or out of range\r\n")
      }
      delta = iv[0usize]
    }
    let kh: u64 = hash_key(buf, aoff[1usize], alen[1usize])
    let slot: i32 = ht_find_or_create(
      buf, aoff[1usize], alen[1usize], kh, pool,
      db_meta, k_state, k_hash, k_off, k_len, k_type, k_exp, &mut created
    )
    if slot < 0i32 { return slot }
    let su: usize = slot as usize
    if su >= HT_CAP { return ERR_CAPACITY }
    let was_created: bool = created[0usize] != 0u8
    let mut cur: i64 = 0i64
    if !was_created {
      if k_type[su] != VT_STRING {
        return emit_raw(out, opos, ocap, "-WRONGTYPE Operation against a key holding the wrong kind of value\r\n")
      }
      if !parse_i64_strict(pool, k_voff[su], k_vlen[su], &mut iv) {
        return emit_raw(out, opos, ocap, "-ERR value is not an integer or out of range\r\n")
      }
      cur = iv[0usize]
    }
    // Check signed overflow
    if delta > 0i64 && cur > (9223372036854775807i64 - delta) {
      return emit_raw(out, opos, ocap, "-ERR increment or decrement would overflow\r\n")
    }
    if delta < 0i64 && cur < ((-9223372036854775807i64 - 1i64) - delta) {
      return emit_raw(out, opos, ocap, "-ERR increment or decrement would overflow\r\n")
    }
    let nv: i64 = cur + delta
    let nlen: usize = write_i64_dec(numbuf, 0usize, nv)
    if !was_created && nlen <= k_vcap[su] {
      let _cp: usize = copy_bytes(pool, k_voff[su], numbuf, 0usize, nlen)
      k_vlen[su] = nlen
    } else {
      let vo: i32 = pool_alloc(pool, db_meta, numbuf, 0usize, nlen, 24usize)
      if vo < 0i32 { return vo }
      k_voff[su] = vo as usize
      k_vlen[su] = nlen
      k_vcap[su] = 24usize
    }
    k_type[su] = VT_STRING
    if log_aof {
      let arc: i32 = aof_append_frame(aof_buf, db_meta, buf, raw_off, raw_len)
      if arc != RESP_OK { return arc }
    }
    return emit_int_reply(out, opos, ocap, nv)
  }

  // EXPIRE <key> <sec>
  if cid == CMD_EXPIRE {
    if !parse_i64_strict(buf, aoff[2usize], alen[2usize], &mut iv) {
      return emit_raw(out, opos, ocap, "-ERR value is not an integer or out of range\r\n")
    }
    let kh: u64 = hash_key(buf, aoff[1usize], alen[1usize])
    let slot: i32 = ht_find(
      buf, aoff[1usize], alen[1usize], kh, pool,
      db_meta, k_state, k_hash, k_off, k_len, k_type, k_exp
    )
    if slot < 0i32 { return emit_int_reply(out, opos, ocap, 0i64) }
    let su: usize = slot as usize
    if su >= HT_CAP { return ERR_CAPACITY }
    let exp_arg: i64 = iv[0usize]
    if exp_arg <= 0i64 {
      ht_delete_slot(su, db_meta, k_state, k_type, k_exp)
    } else {
      k_exp[su] = db_meta[2usize] + exp_arg * 1000i64
    }
    if log_aof {
      let arc: i32 = aof_append_frame(aof_buf, db_meta, buf, raw_off, raw_len)
      if arc != RESP_OK { return arc }
    }
    return emit_int_reply(out, opos, ocap, 1i64)
  }

  // TTL <key>
  if cid == CMD_TTL {
    let kh: u64 = hash_key(buf, aoff[1usize], alen[1usize])
    let slot: i32 = ht_find(
      buf, aoff[1usize], alen[1usize], kh, pool,
      db_meta, k_state, k_hash, k_off, k_len, k_type, k_exp
    )
    if slot < 0i32 { return emit_int_reply(out, opos, ocap, -2i64) }
    let su: usize = slot as usize
    if su >= HT_CAP { return ERR_CAPACITY }
    let ex: i64 = k_exp[su]
    if ex < 0i64 { return emit_int_reply(out, opos, ocap, -1i64) }
    let rem_ms: i64 = ex - db_meta[2usize]
    let rem_s: i64 = if rem_ms <= 0i64 { 0i64 } else { rem_ms / 1000i64 }
    return emit_int_reply(out, opos, ocap, rem_s)
  }

  // HSET <key> <f1> <v1> ...
  if cid == CMD_HSET {
    let kh: u64 = hash_key(buf, aoff[1usize], alen[1usize])
    let slot: i32 = ht_find_or_create(
      buf, aoff[1usize], alen[1usize], kh, pool,
      db_meta, k_state, k_hash, k_off, k_len, k_type, k_exp, &mut created
    )
    if slot < 0i32 { return slot }
    let su: usize = slot as usize
    if su >= HT_CAP { return ERR_CAPACITY }
    let mut hid: usize = 0usize
    if created[0usize] == 1u8 {
      let nh: usize = db_meta[4usize] as usize
      if nh >= MAX_HASHES { return ERR_CAPACITY }
      db_meta[4usize] = (nh + 1usize) as i64
      k_type[su] = VT_HASH
      k_obj[su] = nh
      hid = nh
    } else {
      if k_type[su] != VT_HASH {
        return emit_raw(out, opos, ocap, "-WRONGTYPE Operation against a key holding the wrong kind of value\r\n")
      }
      hid = k_obj[su]
    }
    let mut added: i64 = 0i64
    let mut i: usize = 2usize
    while i + 1usize < argc {
      let r: i32 = hash_set_field(
        hid, buf, aoff[i], alen[i], aoff[i + 1usize], alen[i + 1usize],
        pool, db_meta, h_head, h_tail, h_len,
        h_idx_state, h_idx_hash, h_idx_node,
        hn_hid, hn_foff, hn_flen, hn_voff, hn_vlen, hn_vcap, hn_prev, hn_next
      )
      if r < 0i32 { return r }
      added = added + (r as i64)
      i = i + 2usize
    }
    if log_aof {
      let arc: i32 = aof_append_frame(aof_buf, db_meta, buf, raw_off, raw_len)
      if arc != RESP_OK { return arc }
    }
    return emit_int_reply(out, opos, ocap, added)
  }

  // HGET <key> <field>
  if cid == CMD_HGET {
    let kh: u64 = hash_key(buf, aoff[1usize], alen[1usize])
    let slot: i32 = ht_find(
      buf, aoff[1usize], alen[1usize], kh, pool,
      db_meta, k_state, k_hash, k_off, k_len, k_type, k_exp
    )
    if slot < 0i32 { return emit_raw(out, opos, ocap, "$-1\r\n") }
    let su: usize = slot as usize
    if su >= HT_CAP { return ERR_CAPACITY }
    if k_type[su] != VT_HASH {
      return emit_raw(out, opos, ocap, "-WRONGTYPE Operation against a key holding the wrong kind of value\r\n")
    }
    let hid: usize = k_obj[su]
    let fh: u64 = hash_subkey(hid, buf, aoff[2usize], alen[2usize])
    let hs: i32 = hash_idx_find(
      hid, buf, aoff[2usize], alen[2usize], fh, pool,
      h_idx_state, h_idx_hash, h_idx_node, hn_hid, hn_foff, hn_flen
    )
    if hs < 0i32 { return emit_raw(out, opos, ocap, "$-1\r\n") }
    let hsu: usize = hs as usize
    if hsu >= HASH_IDX_CAP { return ERR_CAPACITY }
    let nid: usize = h_idx_node[hsu]
    if nid >= HASH_NODE_CAP { return ERR_CAPACITY }
    return emit_bulk_reply(out, opos, ocap, pool, hn_voff[nid], hn_vlen[nid])
  }

  // HDEL <key> <f1> [f2 ...]
  if cid == CMD_HDEL {
    let kh: u64 = hash_key(buf, aoff[1usize], alen[1usize])
    let slot: i32 = ht_find(
      buf, aoff[1usize], alen[1usize], kh, pool,
      db_meta, k_state, k_hash, k_off, k_len, k_type, k_exp
    )
    if slot < 0i32 { return emit_int_reply(out, opos, ocap, 0i64) }
    let su: usize = slot as usize
    if su >= HT_CAP { return ERR_CAPACITY }
    if k_type[su] != VT_HASH {
      return emit_raw(out, opos, ocap, "-WRONGTYPE Operation against a key holding the wrong kind of value\r\n")
    }
    let hid: usize = k_obj[su]
    if hid >= MAX_HASHES { return ERR_CAPACITY }
    let mut del_cnt: i64 = 0i64
    let mut i: usize = 2usize
    while i < argc {
      let r: i32 = hash_del_field(
        hid, buf, aoff[i], alen[i], pool,
        h_head, h_tail, h_len, h_idx_state, h_idx_hash, h_idx_node,
        hn_hid, hn_foff, hn_flen, hn_prev, hn_next
      )
      del_cnt = del_cnt + (r as i64)
      i = i + 1usize
    }
    if h_len[hid] == 0usize {
      ht_delete_slot(su, db_meta, k_state, k_type, k_exp)
    }
    if log_aof && del_cnt > 0i64 {
      let arc: i32 = aof_append_frame(aof_buf, db_meta, buf, raw_off, raw_len)
      if arc != RESP_OK { return arc }
    }
    return emit_int_reply(out, opos, ocap, del_cnt)
  }

  // HGETALL <key>
  if cid == CMD_HGETALL {
    let kh: u64 = hash_key(buf, aoff[1usize], alen[1usize])
    let slot: i32 = ht_find(
      buf, aoff[1usize], alen[1usize], kh, pool,
      db_meta, k_state, k_hash, k_off, k_len, k_type, k_exp
    )
    if slot < 0i32 { return emit_raw(out, opos, ocap, "*0\r\n") }
    let su: usize = slot as usize
    if su >= HT_CAP { return ERR_CAPACITY }
    if k_type[su] != VT_HASH {
      return emit_raw(out, opos, ocap, "-WRONGTYPE Operation against a key holding the wrong kind of value\r\n")
    }
    let hid: usize = k_obj[su]
    if hid >= MAX_HASHES { return ERR_CAPACITY }
    let rc0: i32 = emit_array_hdr(out, opos, ocap, h_len[hid] * 2usize)
    if rc0 != RESP_OK { return rc0 }
    let mut cur: i32 = h_head[hid]
    while cur >= 0i32 {
      let cu: usize = cur as usize
      if cu >= HASH_NODE_CAP { return ERR_CAPACITY }
      let rc1: i32 = emit_bulk_reply(out, opos, ocap, pool, hn_foff[cu], hn_flen[cu])
      if rc1 != RESP_OK { return rc1 }
      let rc2: i32 = emit_bulk_reply(out, opos, ocap, pool, hn_voff[cu], hn_vlen[cu])
      if rc2 != RESP_OK { return rc2 }
      cur = hn_next[cu]
    }
    return RESP_OK
  }

  // LPUSH / RPUSH
  if cid == CMD_LPUSH || cid == CMD_RPUSH {
    let is_left: bool = cid == CMD_LPUSH
    let kh: u64 = hash_key(buf, aoff[1usize], alen[1usize])
    let slot: i32 = ht_find_or_create(
      buf, aoff[1usize], alen[1usize], kh, pool,
      db_meta, k_state, k_hash, k_off, k_len, k_type, k_exp, &mut created
    )
    if slot < 0i32 { return slot }
    let su: usize = slot as usize
    if su >= HT_CAP { return ERR_CAPACITY }
    let mut lid: usize = 0usize
    if created[0usize] == 1u8 {
      let mut nl: usize = 0usize
      if db_meta[20usize] >= 0i64 {
        nl = db_meta[20usize] as usize
        if nl >= MAX_LISTS { return ERR_CAPACITY }
        db_meta[20usize] = l_head[nl] as i64
        l_head[nl] = -1i32
        l_tail[nl] = -1i32
        l_len[nl] = 0usize
      } else {
        nl = db_meta[6usize] as usize
        if nl >= MAX_LISTS { return ERR_CAPACITY }
        db_meta[6usize] = (nl + 1usize) as i64
      }
      k_type[su] = VT_LIST
      k_obj[su] = nl
      lid = nl
    } else {
      if k_type[su] != VT_LIST {
        return emit_raw(out, opos, ocap, "-WRONGTYPE Operation against a key holding the wrong kind of value\r\n")
      }
      lid = k_obj[su]
    }
    if lid >= MAX_LISTS { return ERR_CAPACITY }
    let mut i: usize = 2usize
    while i < argc {
      let nid_i: i32 = list_alloc_node(
        buf, aoff[i], alen[i], pool, db_meta,
        ln_voff, ln_vlen, ln_vcap, ln_prev, ln_next
      )
      if nid_i < 0i32 { return nid_i }
      let nid: usize = nid_i as usize
      if nid >= LIST_NODE_CAP { return ERR_CAPACITY }
      if is_left {
        let oh: i32 = l_head[lid]
        ln_prev[nid] = -1i32
        ln_next[nid] = oh
        if oh >= 0i32 {
          let ohu: usize = oh as usize
          if ohu >= LIST_NODE_CAP { return ERR_CAPACITY }
          ln_prev[ohu] = nid_i
        } else {
          l_tail[lid] = nid_i
        }
        l_head[lid] = nid_i
      } else {
        let ot: i32 = l_tail[lid]
        ln_prev[nid] = ot
        ln_next[nid] = -1i32
        if ot >= 0i32 {
          let otu: usize = ot as usize
          if otu >= LIST_NODE_CAP { return ERR_CAPACITY }
          ln_next[otu] = nid_i
        } else {
          l_head[lid] = nid_i
        }
        l_tail[lid] = nid_i
      }
      l_len[lid] = l_len[lid] + 1usize
      i = i + 1usize
    }
    if log_aof {
      let arc: i32 = aof_append_frame(aof_buf, db_meta, buf, raw_off, raw_len)
      if arc != RESP_OK { return arc }
    }
    return emit_int_reply(out, opos, ocap, l_len[lid] as i64)
  }

  // LPOP / RPOP
  if cid == CMD_LPOP || cid == CMD_RPOP {
    let is_left: bool = cid == CMD_LPOP
    let kh: u64 = hash_key(buf, aoff[1usize], alen[1usize])
    let slot: i32 = ht_find(
      buf, aoff[1usize], alen[1usize], kh, pool,
      db_meta, k_state, k_hash, k_off, k_len, k_type, k_exp
    )
    if slot < 0i32 { return emit_raw(out, opos, ocap, "$-1\r\n") }
    let su: usize = slot as usize
    if su >= HT_CAP { return ERR_CAPACITY }
    if k_type[su] != VT_LIST {
      return emit_raw(out, opos, ocap, "-WRONGTYPE Operation against a key holding the wrong kind of value\r\n")
    }
    let lid: usize = k_obj[su]
    if lid >= MAX_LISTS { return ERR_CAPACITY }
    if l_len[lid] == 0usize { return emit_raw(out, opos, ocap, "$-1\r\n") }
    let nid_i: i32 = if is_left { l_head[lid] } else { l_tail[lid] }
    let nid: usize = nid_i as usize
    if nid >= LIST_NODE_CAP { return ERR_CAPACITY }
    let voff: usize = ln_voff[nid]
    let vlen: usize = ln_vlen[nid]
    if is_left {
      let nx: i32 = ln_next[nid]
      l_head[lid] = nx
      if nx >= 0i32 {
        let nxu: usize = nx as usize
        if nxu >= LIST_NODE_CAP { return ERR_CAPACITY }
        ln_prev[nxu] = -1i32
      } else {
        l_tail[lid] = -1i32
      }
    } else {
      let pr: i32 = ln_prev[nid]
      l_tail[lid] = pr
      if pr >= 0i32 {
        let pru: usize = pr as usize
        if pru >= LIST_NODE_CAP { return ERR_CAPACITY }
        ln_next[pru] = -1i32
      } else {
        l_head[lid] = -1i32
      }
    }
    l_len[lid] = l_len[lid] - 1usize
    let rc: i32 = emit_bulk_reply(out, opos, ocap, pool, voff, vlen)
    list_free_node(nid, db_meta, ln_next)
    if l_len[lid] == 0usize {
      ht_delete_slot(su, db_meta, k_state, k_type, k_exp)
      l_head[lid] = db_meta[20usize] as i32
      db_meta[20usize] = lid as i64
    }
    if log_aof {
      let arc: i32 = aof_append_frame(aof_buf, db_meta, buf, raw_off, raw_len)
      if arc != RESP_OK { return arc }
    }
    return rc
  }

  // LLEN
  if cid == CMD_LLEN {
    let kh: u64 = hash_key(buf, aoff[1usize], alen[1usize])
    let slot: i32 = ht_find(
      buf, aoff[1usize], alen[1usize], kh, pool,
      db_meta, k_state, k_hash, k_off, k_len, k_type, k_exp
    )
    if slot < 0i32 { return emit_int_reply(out, opos, ocap, 0i64) }
    let su: usize = slot as usize
    if su >= HT_CAP { return ERR_CAPACITY }
    if k_type[su] != VT_LIST {
      return emit_raw(out, opos, ocap, "-WRONGTYPE Operation against a key holding the wrong kind of value\r\n")
    }
    let lid: usize = k_obj[su]
    if lid >= MAX_LISTS { return ERR_CAPACITY }
    return emit_int_reply(out, opos, ocap, l_len[lid] as i64)
  }

  // SADD
  if cid == CMD_SADD {
    let kh: u64 = hash_key(buf, aoff[1usize], alen[1usize])
    let slot: i32 = ht_find_or_create(
      buf, aoff[1usize], alen[1usize], kh, pool,
      db_meta, k_state, k_hash, k_off, k_len, k_type, k_exp, &mut created
    )
    if slot < 0i32 { return slot }
    let su: usize = slot as usize
    if su >= HT_CAP { return ERR_CAPACITY }
    let mut sid: usize = 0usize
    if created[0usize] == 1u8 {
      let ns: usize = db_meta[9usize] as usize
      if ns >= MAX_SETS { return ERR_CAPACITY }
      db_meta[9usize] = (ns + 1usize) as i64
      k_type[su] = VT_SET
      k_obj[su] = ns
      sid = ns
    } else {
      if k_type[su] != VT_SET {
        return emit_raw(out, opos, ocap, "-WRONGTYPE Operation against a key holding the wrong kind of value\r\n")
      }
      sid = k_obj[su]
    }
    let mut added: i64 = 0i64
    let mut i: usize = 2usize
    while i < argc {
      let r: i32 = set_add_member(
        sid, buf, aoff[i], alen[i], pool, db_meta, s_len,
        s_idx_state, s_idx_hash, s_idx_node, sn_sid, sn_moff, sn_mlen
      )
      if r < 0i32 { return r }
      added = added + (r as i64)
      i = i + 1usize
    }
    if log_aof {
      let arc: i32 = aof_append_frame(aof_buf, db_meta, buf, raw_off, raw_len)
      if arc != RESP_OK { return arc }
    }
    return emit_int_reply(out, opos, ocap, added)
  }

  // SREM
  if cid == CMD_SREM {
    let kh: u64 = hash_key(buf, aoff[1usize], alen[1usize])
    let slot: i32 = ht_find(
      buf, aoff[1usize], alen[1usize], kh, pool,
      db_meta, k_state, k_hash, k_off, k_len, k_type, k_exp
    )
    if slot < 0i32 { return emit_int_reply(out, opos, ocap, 0i64) }
    let su: usize = slot as usize
    if su >= HT_CAP { return ERR_CAPACITY }
    if k_type[su] != VT_SET {
      return emit_raw(out, opos, ocap, "-WRONGTYPE Operation against a key holding the wrong kind of value\r\n")
    }
    let sid: usize = k_obj[su]
    if sid >= MAX_SETS { return ERR_CAPACITY }
    let mut rem: i64 = 0i64
    let mut i: usize = 2usize
    while i < argc {
      let mh: u64 = hash_subkey(sid, buf, aoff[i], alen[i])
      let ss: i32 = set_idx_find(
        sid, buf, aoff[i], alen[i], mh, pool,
        s_idx_state, s_idx_hash, s_idx_node, sn_sid, sn_moff, sn_mlen
      )
      if ss >= 0i32 {
        let ssu: usize = ss as usize
        if ssu >= SET_IDX_CAP { return ERR_CAPACITY }
        s_idx_state[ssu] = KS_TOMB
        s_len[sid] = s_len[sid] - 1usize
        rem = rem + 1i64
      }
      i = i + 1usize
    }
    if s_len[sid] == 0usize {
      ht_delete_slot(su, db_meta, k_state, k_type, k_exp)
    }
    if log_aof && rem > 0i64 {
      let arc: i32 = aof_append_frame(aof_buf, db_meta, buf, raw_off, raw_len)
      if arc != RESP_OK { return arc }
    }
    return emit_int_reply(out, opos, ocap, rem)
  }

  // SISMEMBER
  if cid == CMD_SISMEMBER {
    let kh: u64 = hash_key(buf, aoff[1usize], alen[1usize])
    let slot: i32 = ht_find(
      buf, aoff[1usize], alen[1usize], kh, pool,
      db_meta, k_state, k_hash, k_off, k_len, k_type, k_exp
    )
    if slot < 0i32 { return emit_int_reply(out, opos, ocap, 0i64) }
    let su: usize = slot as usize
    if su >= HT_CAP { return ERR_CAPACITY }
    if k_type[su] != VT_SET {
      return emit_raw(out, opos, ocap, "-WRONGTYPE Operation against a key holding the wrong kind of value\r\n")
    }
    let sid: usize = k_obj[su]
    let mh: u64 = hash_subkey(sid, buf, aoff[2usize], alen[2usize])
    let ss: i32 = set_idx_find(
      sid, buf, aoff[2usize], alen[2usize], mh, pool,
      s_idx_state, s_idx_hash, s_idx_node, sn_sid, sn_moff, sn_mlen
    )
    return emit_int_reply(out, opos, ocap, if ss >= 0i32 { 1i64 } else { 0i64 })
  }

  // SCARD
  if cid == CMD_SCARD {
    let kh: u64 = hash_key(buf, aoff[1usize], alen[1usize])
    let slot: i32 = ht_find(
      buf, aoff[1usize], alen[1usize], kh, pool,
      db_meta, k_state, k_hash, k_off, k_len, k_type, k_exp
    )
    if slot < 0i32 { return emit_int_reply(out, opos, ocap, 0i64) }
    let su: usize = slot as usize
    if su >= HT_CAP { return ERR_CAPACITY }
    if k_type[su] != VT_SET {
      return emit_raw(out, opos, ocap, "-WRONGTYPE Operation against a key holding the wrong kind of value\r\n")
    }
    let sid: usize = k_obj[su]
    if sid >= MAX_SETS { return ERR_CAPACITY }
    return emit_int_reply(out, opos, ocap, s_len[sid] as i64)
  }

  // ZADD <key> <score> <member> ...
  if cid == CMD_ZADD {
    // Validate all scores first (atomic error if any score is not a valid float)
    let mut vi: usize = 2usize
    while vi + 1usize < argc {
      if !parse_f64_strict(buf, aoff[vi], alen[vi], &mut fv, true) {
        return emit_raw(out, opos, ocap, "-ERR value is not a valid float\r\n")
      }
      vi = vi + 2usize
    }
    let kh: u64 = hash_key(buf, aoff[1usize], alen[1usize])
    let slot: i32 = ht_find_or_create(
      buf, aoff[1usize], alen[1usize], kh, pool,
      db_meta, k_state, k_hash, k_off, k_len, k_type, k_exp, &mut created
    )
    if slot < 0i32 { return slot }
    let su: usize = slot as usize
    if su >= HT_CAP { return ERR_CAPACITY }
    let mut zid: usize = 0usize
    if created[0usize] == 1u8 {
      let nz: usize = db_meta[11usize] as usize
      if nz >= MAX_ZSETS { return ERR_CAPACITY }
      db_meta[11usize] = (nz + 1usize) as i64
      k_type[su] = VT_ZSET
      k_obj[su] = nz
      zid = nz
    } else {
      if k_type[su] != VT_ZSET {
        return emit_raw(out, opos, ocap, "-WRONGTYPE Operation against a key holding the wrong kind of value\r\n")
      }
      zid = k_obj[su]
    }
    let mut added: i64 = 0i64
    let mut i: usize = 2usize
    while i + 1usize < argc {
      let _ok: bool = parse_f64_strict(buf, aoff[i], alen[i], &mut fv, true)
      let r: i32 = zset_add_member(
        zid, fv[0usize], buf, aoff[i + 1usize], alen[i + 1usize],
        pool, db_meta, z_len, z_score, z_moff, z_mlen
      )
      if r < 0i32 { return r }
      added = added + (r as i64)
      i = i + 2usize
    }
    if log_aof {
      let arc: i32 = aof_append_frame(aof_buf, db_meta, buf, raw_off, raw_len)
      if arc != RESP_OK { return arc }
    }
    return emit_int_reply(out, opos, ocap, added)
  }

  // ZSCORE <key> <member>
  if cid == CMD_ZSCORE {
    let kh: u64 = hash_key(buf, aoff[1usize], alen[1usize])
    let slot: i32 = ht_find(
      buf, aoff[1usize], alen[1usize], kh, pool,
      db_meta, k_state, k_hash, k_off, k_len, k_type, k_exp
    )
    if slot < 0i32 { return emit_raw(out, opos, ocap, "$-1\r\n") }
    let su: usize = slot as usize
    if su >= HT_CAP { return ERR_CAPACITY }
    if k_type[su] != VT_ZSET {
      return emit_raw(out, opos, ocap, "-WRONGTYPE Operation against a key holding the wrong kind of value\r\n")
    }
    let zid: usize = k_obj[su]
    if zid >= MAX_ZSETS { return ERR_CAPACITY }
    let base: usize = zid * ZSET_MAX_ELEMS
    let cnt: usize = z_len[zid]
    let mut i: usize = 0usize
    while i < cnt {
      if z_mlen[base + i] == alen[2usize] && bytes_eq(pool, z_moff[base + i], z_mlen[base + i], buf, aoff[2usize], alen[2usize]) {
        let slen: usize = format_f64_canon(numbuf, 0usize, z_score[base + i])
        return emit_bulk_reply(out, opos, ocap, numbuf, 0usize, slen)
      }
      i = i + 1usize
    }
    return emit_raw(out, opos, ocap, "$-1\r\n")
  }

  // ZRANGE <key> <start> <stop> [WITHSCORES]
  if cid == CMD_ZRANGE {
    let mut withscores: bool = false
    if argc == 5usize {
      if !slice_eq_ci_str(buf, aoff[4usize], alen[4usize], "WITHSCORES") {
        return emit_raw(out, opos, ocap, "-ERR syntax error\r\n")
      }
      withscores = true
    }
    if !parse_i64_strict(buf, aoff[2usize], alen[2usize], &mut iv) {
      return emit_raw(out, opos, ocap, "-ERR value is not an integer or out of range\r\n")
    }
    let mut start_i: i64 = iv[0usize]
    if !parse_i64_strict(buf, aoff[3usize], alen[3usize], &mut iv) {
      return emit_raw(out, opos, ocap, "-ERR value is not an integer or out of range\r\n")
    }
    let mut stop_i: i64 = iv[0usize]
    let kh: u64 = hash_key(buf, aoff[1usize], alen[1usize])
    let slot: i32 = ht_find(
      buf, aoff[1usize], alen[1usize], kh, pool,
      db_meta, k_state, k_hash, k_off, k_len, k_type, k_exp
    )
    if slot < 0i32 { return emit_raw(out, opos, ocap, "*0\r\n") }
    let su: usize = slot as usize
    if su >= HT_CAP { return ERR_CAPACITY }
    if k_type[su] != VT_ZSET {
      return emit_raw(out, opos, ocap, "-WRONGTYPE Operation against a key holding the wrong kind of value\r\n")
    }
    let zid: usize = k_obj[su]
    if zid >= MAX_ZSETS { return ERR_CAPACITY }
    let cnt: i64 = z_len[zid] as i64
    if cnt == 0i64 { return emit_raw(out, opos, ocap, "*0\r\n") }
    if start_i < 0i64 { start_i = cnt + start_i }
    if stop_i < 0i64 { stop_i = cnt + stop_i }
    if start_i < 0i64 { start_i = 0i64 }
    if stop_i >= cnt { stop_i = cnt - 1i64 }
    if start_i > stop_i || start_i >= cnt { return emit_raw(out, opos, ocap, "*0\r\n") }
    let n_out: usize = ((stop_i - start_i + 1i64) as usize) * (if withscores { 2usize } else { 1usize })
    let rc0: i32 = emit_array_hdr(out, opos, ocap, n_out)
    if rc0 != RESP_OK { return rc0 }
    let base: usize = zid * ZSET_MAX_ELEMS
    let mut idx: i64 = start_i
    while idx <= stop_i {
      let iu: usize = idx as usize
      let rc1: i32 = emit_bulk_reply(out, opos, ocap, pool, z_moff[base + iu], z_mlen[base + iu])
      if rc1 != RESP_OK { return rc1 }
      if withscores {
        let slen: usize = format_f64_canon(numbuf, 0usize, z_score[base + iu])
        let rc2: i32 = emit_bulk_reply(out, opos, ocap, numbuf, 0usize, slen)
        if rc2 != RESP_OK { return rc2 }
      }
      idx = idx + 1i64
    }
    return RESP_OK
  }

  // ZRANGEBYSCORE <key> <min> <max> [WITHSCORES]
  if cid == CMD_ZRANGEBYSCORE {
    let mut withscores: bool = false
    if argc == 5usize {
      if !slice_eq_ci_str(buf, aoff[4usize], alen[4usize], "WITHSCORES") {
        return emit_raw(out, opos, ocap, "-ERR syntax error\r\n")
      }
      withscores = true
    }
    let mut min_v: [f64; 1] = [0.0]
    let mut max_v: [f64; 1] = [0.0]
    let mut min_ex: [u8; 1] = [0u8]
    let mut max_ex: [u8; 1] = [0u8]
    if !parse_zbound(buf, aoff[2usize], alen[2usize], &mut min_v, &mut min_ex) || !parse_zbound(buf, aoff[3usize], alen[3usize], &mut max_v, &mut max_ex) {
      return emit_raw(out, opos, ocap, "-ERR min or max is not a float\r\n")
    }
    let kh: u64 = hash_key(buf, aoff[1usize], alen[1usize])
    let slot: i32 = ht_find(
      buf, aoff[1usize], alen[1usize], kh, pool,
      db_meta, k_state, k_hash, k_off, k_len, k_type, k_exp
    )
    if slot < 0i32 { return emit_raw(out, opos, ocap, "*0\r\n") }
    let su: usize = slot as usize
    if su >= HT_CAP { return ERR_CAPACITY }
    if k_type[su] != VT_ZSET {
      return emit_raw(out, opos, ocap, "-WRONGTYPE Operation against a key holding the wrong kind of value\r\n")
    }
    let zid: usize = k_obj[su]
    if zid >= MAX_ZSETS { return ERR_CAPACITY }
    let base: usize = zid * ZSET_MAX_ELEMS
    let cnt: usize = z_len[zid]
    let mut first_m: usize = cnt
    let mut last_m: usize = 0usize
    let mut match_cnt: usize = 0usize
    let mut i: usize = 0usize
    while i < cnt {
      let sc: f64 = z_score[base + i]
      let ok_lo: bool = if min_ex[0usize] != 0u8 { sc > min_v[0usize] } else { sc >= min_v[0usize] }
      let ok_hi: bool = if max_ex[0usize] != 0u8 { sc < max_v[0usize] } else { sc <= max_v[0usize] }
      if ok_lo && ok_hi {
        if match_cnt == 0usize { first_m = i }
        last_m = i
        match_cnt = match_cnt + 1usize
      }
      i = i + 1usize
    }
    if match_cnt == 0usize { return emit_raw(out, opos, ocap, "*0\r\n") }
    let n_out: usize = match_cnt * (if withscores { 2usize } else { 1usize })
    let rc0: i32 = emit_array_hdr(out, opos, ocap, n_out)
    if rc0 != RESP_OK { return rc0 }
    let mut j: usize = first_m
    while j <= last_m {
      let rc1: i32 = emit_bulk_reply(out, opos, ocap, pool, z_moff[base + j], z_mlen[base + j])
      if rc1 != RESP_OK { return rc1 }
      if withscores {
        let slen: usize = format_f64_canon(numbuf, 0usize, z_score[base + j])
        let rc2: i32 = emit_bulk_reply(out, opos, ocap, numbuf, 0usize, slen)
        if rc2 != RESP_OK { return rc2 }
      }
      j = j + 1usize
    }
    return RESP_OK
  }

  emit_raw(out, opos, ocap, "-ERR unknown command\r\n")
}

// Extract bulk/simple string arguments from a parsed RESP Array command node.
// Returns argc (>= 1) or negative ERR_BAD_CMD_FRAME.
fn extract_cmd_args(
  root: usize,
  n_kind: &[u8],
  n_off: &[usize],
  n_len: &[usize],
  n_first: &[i32],
  n_next: &[i32],
  n_count: &[usize],
  aoff: &mut [usize],
  alen: &mut [usize],
  max_args: usize
) -> i32 {
  if n_kind[root] != RK_ARRAY { return ERR_BAD_CMD_FRAME }
  let cnt: usize = n_count[root]
  if cnt == 0usize || cnt > max_args { return ERR_BAD_CMD_FRAME }
  let mut c: i32 = n_first[root]
  let mut idx: usize = 0usize
  while c >= 0i32 && idx < cnt {
    let cu: usize = c as usize
    if n_kind[cu] != RK_BULK && n_kind[cu] != RK_SIMPLE_STR {
      return ERR_BAD_CMD_FRAME
    }
    aoff[idx] = n_off[cu]
    alen[idx] = n_len[cu]
    c = n_next[cu]
    idx = idx + 1usize
  }
  if idx != cnt { return ERR_BAD_CMD_FRAME }
  cnt as i32
}

// Execute a command frame with MULTI/EXEC/DISCARD transaction handling.
fn exec_cmd_with_tx(
  buf: &[u8],
  aoff: &[usize],
  alen: &[usize],
  argc: usize,
  raw_off: usize,
  raw_len: usize,
  log_aof: bool,
  out: &mut [u8],
  opos: &mut [usize],
  ocap: usize,
  numbuf: &mut [u8],
  tx_buf: &mut [u8],
  tx_off: &mut [usize],
  tx_len: &mut [usize],
  pool: &mut [u8],
  db_meta: &mut [i64],
  k_state: &mut [u8],
  k_hash: &mut [u64],
  k_off: &mut [usize],
  k_len: &mut [usize],
  k_type: &mut [u8],
  k_exp: &mut [i64],
  k_voff: &mut [usize],
  k_vlen: &mut [usize],
  k_vcap: &mut [usize],
  k_obj: &mut [usize],
  h_head: &mut [i32],
  h_tail: &mut [i32],
  h_len: &mut [usize],
  h_idx_state: &mut [u8],
  h_idx_hash: &mut [u64],
  h_idx_node: &mut [usize],
  hn_hid: &mut [usize],
  hn_foff: &mut [usize],
  hn_flen: &mut [usize],
  hn_voff: &mut [usize],
  hn_vlen: &mut [usize],
  hn_vcap: &mut [usize],
  hn_prev: &mut [i32],
  hn_next: &mut [i32],
  l_head: &mut [i32],
  l_tail: &mut [i32],
  l_len: &mut [usize],
  ln_voff: &mut [usize],
  ln_vlen: &mut [usize],
  ln_vcap: &mut [usize],
  ln_prev: &mut [i32],
  ln_next: &mut [i32],
  s_len: &mut [usize],
  s_idx_state: &mut [u8],
  s_idx_hash: &mut [u64],
  s_idx_node: &mut [usize],
  sn_sid: &mut [usize],
  sn_moff: &mut [usize],
  sn_mlen: &mut [usize],
  z_len: &mut [usize],
  z_score: &mut [f64],
  z_moff: &mut [usize],
  z_mlen: &mut [usize],
  aof_buf: &mut [u8],
  n_kind: &mut [u8],
  n_int: &mut [i64],
  n_off: &mut [usize],
  n_len: &mut [usize],
  n_first: &mut [i32],
  n_next: &mut [i32],
  n_count: &mut [usize],
  pmeta: &mut [usize],
  qaoff: &mut [usize],
  qalen: &mut [usize]
) -> i32
  requires aoff.len() >= 64usize
  requires alen.len() >= 64usize
  requires qaoff.len() >= 64usize
  requires qalen.len() >= 64usize
  requires pmeta.len() >= 3usize
  requires ocap <= out.len()
  requires db_meta.len() >= 21usize
  requires tx_off.len() >= TX_MAX_CMDS
  requires tx_len.len() >= TX_MAX_CMDS
  requires k_state.len() >= HT_CAP
  requires k_hash.len() >= HT_CAP
  requires k_off.len() >= HT_CAP
  requires k_len.len() >= HT_CAP
  requires k_type.len() >= HT_CAP
  requires k_exp.len() >= HT_CAP
  requires k_voff.len() >= HT_CAP
  requires k_vlen.len() >= HT_CAP
  requires k_vcap.len() >= HT_CAP
  requires k_obj.len() >= HT_CAP
  requires h_head.len() >= MAX_HASHES
  requires h_tail.len() >= MAX_HASHES
  requires h_len.len() >= MAX_HASHES
  requires h_idx_state.len() >= HASH_IDX_CAP
  requires h_idx_hash.len() >= HASH_IDX_CAP
  requires h_idx_node.len() >= HASH_IDX_CAP
  requires hn_hid.len() >= HASH_NODE_CAP
  requires hn_foff.len() >= HASH_NODE_CAP
  requires hn_flen.len() >= HASH_NODE_CAP
  requires hn_voff.len() >= HASH_NODE_CAP
  requires hn_vlen.len() >= HASH_NODE_CAP
  requires hn_vcap.len() >= HASH_NODE_CAP
  requires hn_prev.len() >= HASH_NODE_CAP
  requires hn_next.len() >= HASH_NODE_CAP
  requires l_head.len() >= MAX_LISTS
  requires l_tail.len() >= MAX_LISTS
  requires l_len.len() >= MAX_LISTS
  requires ln_voff.len() >= LIST_NODE_CAP
  requires ln_vlen.len() >= LIST_NODE_CAP
  requires ln_vcap.len() >= LIST_NODE_CAP
  requires ln_prev.len() >= LIST_NODE_CAP
  requires ln_next.len() >= LIST_NODE_CAP
  requires s_len.len() >= MAX_SETS
  requires s_idx_state.len() >= SET_IDX_CAP
  requires s_idx_hash.len() >= SET_IDX_CAP
  requires s_idx_node.len() >= SET_IDX_CAP
  requires sn_sid.len() >= SET_NODE_CAP
  requires sn_moff.len() >= SET_NODE_CAP
  requires sn_mlen.len() >= SET_NODE_CAP
  requires z_len.len() >= MAX_ZSETS
  requires z_score.len() >= ZSET_TOTAL_CAP
  requires z_moff.len() >= ZSET_TOTAL_CAP
  requires z_mlen.len() >= ZSET_TOTAL_CAP
{
  let c0: usize = aoff[0usize]
  let l0: usize = alen[0usize]

  if slice_eq_ci_str(buf, c0, l0, "MULTI") {
    if argc != 1usize {
      if db_meta[12usize] != 0i64 { db_meta[13usize] = 1i64 }
      return emit_raw(out, opos, ocap, "-ERR wrong number of arguments\r\n")
    }
    if db_meta[12usize] != 0i64 {
      db_meta[13usize] = 1i64
      return emit_raw(out, opos, ocap, "-ERR MULTI calls can not be nested\r\n")
    }
    db_meta[12usize] = 1i64
    db_meta[13usize] = 0i64
    db_meta[14usize] = 0i64
    db_meta[15usize] = 0i64
    return emit_raw(out, opos, ocap, "+OK\r\n")
  }

  if slice_eq_ci_str(buf, c0, l0, "DISCARD") {
    if argc != 1usize {
      if db_meta[12usize] != 0i64 { db_meta[13usize] = 1i64 }
      return emit_raw(out, opos, ocap, "-ERR wrong number of arguments\r\n")
    }
    if db_meta[12usize] == 0i64 {
      return emit_raw(out, opos, ocap, "-ERR DISCARD without MULTI\r\n")
    }
    db_meta[12usize] = 0i64
    db_meta[13usize] = 0i64
    db_meta[14usize] = 0i64
    db_meta[15usize] = 0i64
    return emit_raw(out, opos, ocap, "+OK\r\n")
  }

  if slice_eq_ci_str(buf, c0, l0, "EXEC") {
    if argc != 1usize {
      if db_meta[12usize] != 0i64 { db_meta[13usize] = 1i64 }
      return emit_raw(out, opos, ocap, "-ERR wrong number of arguments\r\n")
    }
    if db_meta[12usize] == 0i64 {
      return emit_raw(out, opos, ocap, "-ERR EXEC without MULTI\r\n")
    }
    let aborted: bool = db_meta[13usize] != 0i64
    let qcnt: usize = db_meta[14usize] as usize
    db_meta[12usize] = 0i64
    db_meta[13usize] = 0i64
    db_meta[14usize] = 0i64
    db_meta[15usize] = 0i64
    if aborted {
      return emit_raw(out, opos, ocap, "-EXECABORT Transaction discarded because of previous errors.\r\n")
    }
    let rc0: i32 = emit_array_hdr(out, opos, ocap, qcnt)
    if rc0 != RESP_OK { return rc0 }
    let mut qi: usize = 0usize
    while qi < qcnt {
      let ro: usize = tx_off[qi]
      let rl: usize = tx_len[qi]
      pmeta[0usize] = 0usize
      let prc: i32 = resp_parse_node(
        tx_buf, ro, ro + rl, 0usize,
        n_kind, n_int, n_off, n_len, n_first, n_next, n_count, pmeta
      )
      if prc != RESP_OK { return prc }
      let qargc_i: i32 = extract_cmd_args(
        pmeta[1usize], n_kind, n_off, n_len, n_first, n_next, n_count, qaoff, qalen, 64usize
      )
      if qargc_i < 1i32 { return qargc_i }
      let erc: i32 = exec_single_direct(
        tx_buf, qaoff, qalen, qargc_i as usize, ro, rl, log_aof,
        out, opos, ocap, numbuf,
        pool, db_meta, k_state, k_hash, k_off, k_len, k_type, k_exp, k_voff, k_vlen, k_vcap, k_obj,
        h_head, h_tail, h_len, h_idx_state, h_idx_hash, h_idx_node,
        hn_hid, hn_foff, hn_flen, hn_voff, hn_vlen, hn_vcap, hn_prev, hn_next,
        l_head, l_tail, l_len, ln_voff, ln_vlen, ln_vcap, ln_prev, ln_next,
        s_len, s_idx_state, s_idx_hash, s_idx_node, sn_sid, sn_moff, sn_mlen,
        z_len, z_score, z_moff, z_mlen, aof_buf
      )
      if erc != RESP_OK { return erc }
      qi = qi + 1usize
    }
    return RESP_OK
  }

  // If currently inside MULTI, syntax-check and queue
  if db_meta[12usize] != 0i64 {
    let ar: i32 = check_cmd_arity(buf, aoff, alen, argc)
    if ar != 0i32 {
      db_meta[13usize] = 1i64
      if ar == 1i32 {
        return emit_raw(out, opos, ocap, "-ERR unknown command\r\n")
      }
      return emit_raw(out, opos, ocap, "-ERR wrong number of arguments\r\n")
    }
    let qcnt: usize = db_meta[14usize] as usize
    let qused: usize = db_meta[15usize] as usize
    if qcnt >= TX_MAX_CMDS || qused + raw_len > TX_BUF_CAP {
      db_meta[13usize] = 1i64
      return ERR_CAPACITY
    }
    let _cp: usize = copy_bytes(tx_buf, qused, buf, raw_off, raw_len)
    tx_off[qcnt] = qused
    tx_len[qcnt] = raw_len
    db_meta[14usize] = (qcnt + 1usize) as i64
    db_meta[15usize] = (qused + raw_len) as i64
    return emit_raw(out, opos, ocap, "+QUEUED\r\n")
  }

  // Direct execution outside MULTI
  exec_single_direct(
    buf, aoff, alen, argc, raw_off, raw_len, log_aof,
    out, opos, ocap, numbuf,
    pool, db_meta, k_state, k_hash, k_off, k_len, k_type, k_exp, k_voff, k_vlen, k_vcap, k_obj,
    h_head, h_tail, h_len, h_idx_state, h_idx_hash, h_idx_node,
    hn_hid, hn_foff, hn_flen, hn_voff, hn_vlen, hn_vcap, hn_prev, hn_next,
    l_head, l_tail, l_len, ln_voff, ln_vlen, ln_vcap, ln_prev, ln_next,
    s_len, s_idx_state, s_idx_hash, s_idx_node, sn_sid, sn_moff, sn_mlen,
    z_len, z_score, z_moff, z_mlen, aof_buf
  )
}

// ============================================================================
// 6. Streaming Decoder, AOF Replay, 1M-Command Sharded Benchmark, and Selftest
// ============================================================================

// Stream-decode `src[0..slen]` in chunks of `chunk_sz` bytes into a staging buffer.
// Returns RESP_OK + out_stats[0]=frame_count, out_stats[1]=semantic_digest,
// or negative error code (ERR_TRUNCATED on leftover partial frame at EOF).
fn resp_stream_decode_chunked(
  src: &[u8],
  slen: usize,
  chunk_sz: usize,
  stage: &mut [u8],
  stage_cap: usize,
  n_kind: &mut [u8],
  n_int: &mut [i64],
  n_off: &mut [usize],
  n_len: &mut [usize],
  n_first: &mut [i32],
  n_next: &mut [i32],
  n_count: &mut [usize],
  pmeta: &mut [usize],
  out_stats: &mut [u64]
) -> i32
  requires pmeta.len() >= 3usize
{
  let mut in_pos: usize = 0usize
  let mut pend: usize = 0usize
  let mut frames: u64 = 0u64
  let mut dig: u64 = FNV_OFFSET

  while in_pos < slen {
    let rem: usize = slen - in_pos
    let take: usize = if rem < chunk_sz { rem } else { chunk_sz }
    if pend + take > stage_cap { return ERR_CAPACITY }
    let _cp: usize = copy_bytes(stage, pend, src, in_pos, take)
    pend = pend + take
    in_pos = in_pos + take

    let mut consumed: usize = 0usize
    while consumed < pend {
      pmeta[0usize] = 0usize
      let rc: i32 = resp_parse_node(
        stage, consumed, pend, 0usize,
        n_kind, n_int, n_off, n_len, n_first, n_next, n_count, pmeta
      )
      if rc == RESP_INCOMPLETE { break }
      if rc != RESP_OK { return rc }
      dig = resp_hash_node(
        dig, pmeta[1usize], stage,
        n_kind, n_int, n_off, n_len, n_first, n_next, n_count
      )
      frames = frames + 1u64
      consumed = pmeta[2usize]
    }
    if consumed > 0usize {
      let left: usize = pend - consumed
      let mut i: usize = 0usize
      while i < left {
        stage[i] = stage[consumed + i]
        i = i + 1usize
      }
      pend = left
    }
  }
  if pend > 0usize { return ERR_TRUNCATED }
  out_stats[0usize] = frames
  out_stats[1usize] = dig
  RESP_OK
}

// Replay an AOF buffer `aof[0..alen]` against an initialized DB.
// If `truncate_torn` is false, fails closed on any torn/corrupt record (ERR_AOF_TORN / ERR_AOF_CRC).
// If `truncate_torn` is true, stops at last valid boundary and sets out_info[1] = truncated_bytes.
// out_info[0] = replayed_records, out_info[1] = truncated_bytes, out_info[2] = valid_end_offset, out_info[3] = reply_digest
fn aof_replay_buf(
  aof: &[u8],
  alen: usize,
  truncate_torn: bool,
  out_info: &mut [u64],
  out: &mut [u8],
  ocap: usize,
  numbuf: &mut [u8],
  tx_buf: &mut [u8],
  tx_off: &mut [usize],
  tx_len: &mut [usize],
  pool: &mut [u8],
  db_meta: &mut [i64],
  k_state: &mut [u8],
  k_hash: &mut [u64],
  k_off: &mut [usize],
  k_len: &mut [usize],
  k_type: &mut [u8],
  k_exp: &mut [i64],
  k_voff: &mut [usize],
  k_vlen: &mut [usize],
  k_vcap: &mut [usize],
  k_obj: &mut [usize],
  h_head: &mut [i32],
  h_tail: &mut [i32],
  h_len: &mut [usize],
  h_idx_state: &mut [u8],
  h_idx_hash: &mut [u64],
  h_idx_node: &mut [usize],
  hn_hid: &mut [usize],
  hn_foff: &mut [usize],
  hn_flen: &mut [usize],
  hn_voff: &mut [usize],
  hn_vlen: &mut [usize],
  hn_vcap: &mut [usize],
  hn_prev: &mut [i32],
  hn_next: &mut [i32],
  l_head: &mut [i32],
  l_tail: &mut [i32],
  l_len: &mut [usize],
  ln_voff: &mut [usize],
  ln_vlen: &mut [usize],
  ln_vcap: &mut [usize],
  ln_prev: &mut [i32],
  ln_next: &mut [i32],
  s_len: &mut [usize],
  s_idx_state: &mut [u8],
  s_idx_hash: &mut [u64],
  s_idx_node: &mut [usize],
  sn_sid: &mut [usize],
  sn_moff: &mut [usize],
  sn_mlen: &mut [usize],
  z_len: &mut [usize],
  z_score: &mut [f64],
  z_moff: &mut [usize],
  z_mlen: &mut [usize],
  aof_dummy: &mut [u8],
  n_kind: &mut [u8],
  n_int: &mut [i64],
  n_off: &mut [usize],
  n_len: &mut [usize],
  n_first: &mut [i32],
  n_next: &mut [i32],
  n_count: &mut [usize],
  pmeta: &mut [usize],
  aoff: &mut [usize],
  alen_a: &mut [usize],
  qaoff: &mut [usize],
  qalen: &mut [usize]
) -> i32
  requires aoff.len() >= 64usize
  requires alen_a.len() >= 64usize
  requires qaoff.len() >= 64usize
  requires qalen.len() >= 64usize
  requires pmeta.len() >= 3usize
  requires ocap <= out.len()
  requires db_meta.len() >= 21usize
  requires tx_off.len() >= TX_MAX_CMDS
  requires tx_len.len() >= TX_MAX_CMDS
  requires k_state.len() >= HT_CAP
  requires k_hash.len() >= HT_CAP
  requires k_off.len() >= HT_CAP
  requires k_len.len() >= HT_CAP
  requires k_type.len() >= HT_CAP
  requires k_exp.len() >= HT_CAP
  requires k_voff.len() >= HT_CAP
  requires k_vlen.len() >= HT_CAP
  requires k_vcap.len() >= HT_CAP
  requires k_obj.len() >= HT_CAP
  requires h_head.len() >= MAX_HASHES
  requires h_tail.len() >= MAX_HASHES
  requires h_len.len() >= MAX_HASHES
  requires h_idx_state.len() >= HASH_IDX_CAP
  requires h_idx_hash.len() >= HASH_IDX_CAP
  requires h_idx_node.len() >= HASH_IDX_CAP
  requires hn_hid.len() >= HASH_NODE_CAP
  requires hn_foff.len() >= HASH_NODE_CAP
  requires hn_flen.len() >= HASH_NODE_CAP
  requires hn_voff.len() >= HASH_NODE_CAP
  requires hn_vlen.len() >= HASH_NODE_CAP
  requires hn_vcap.len() >= HASH_NODE_CAP
  requires hn_prev.len() >= HASH_NODE_CAP
  requires hn_next.len() >= HASH_NODE_CAP
  requires l_head.len() >= MAX_LISTS
  requires l_tail.len() >= MAX_LISTS
  requires l_len.len() >= MAX_LISTS
  requires ln_voff.len() >= LIST_NODE_CAP
  requires ln_vlen.len() >= LIST_NODE_CAP
  requires ln_vcap.len() >= LIST_NODE_CAP
  requires ln_prev.len() >= LIST_NODE_CAP
  requires ln_next.len() >= LIST_NODE_CAP
  requires s_len.len() >= MAX_SETS
  requires s_idx_state.len() >= SET_IDX_CAP
  requires s_idx_hash.len() >= SET_IDX_CAP
  requires s_idx_node.len() >= SET_IDX_CAP
  requires sn_sid.len() >= SET_NODE_CAP
  requires sn_moff.len() >= SET_NODE_CAP
  requires sn_mlen.len() >= SET_NODE_CAP
  requires z_len.len() >= MAX_ZSETS
  requires z_score.len() >= ZSET_TOTAL_CAP
  requires z_moff.len() >= ZSET_TOTAL_CAP
  requires z_mlen.len() >= ZSET_TOTAL_CAP
{
  if alen < 8usize { return ERR_AOF_MAGIC }
  if !slice_eq_ci_str(aof, 0usize, 8usize, "PHAOF01\n") { return ERR_AOF_MAGIC }
  let mut pos: usize = 8usize
  let mut recs: u64 = 0u64
  let mut rdig: u64 = FNV_OFFSET
  let mut opos: [usize; 1] = [0usize]

  while pos < alen {
    if pos + 4usize > alen {
      if truncate_torn { break }
      return ERR_AOF_TORN
    }
    let rlen: usize = get_u32_le(aof, pos) as usize
    if rlen == 0usize || rlen > MAX_AOF_REC {
      if truncate_torn { break }
      return ERR_AOF_TORN
    }
    if pos + 4usize + rlen + 4usize > alen {
      if truncate_torn { break }
      return ERR_AOF_TORN
    }
    let expect_crc: u32 = get_u32_le(aof, pos + 4usize + rlen)
    let actual_crc: u32 = crc32_ieee(aof, pos, 4usize + rlen)
    if actual_crc != expect_crc {
      if truncate_torn { break }
      return ERR_AOF_CRC
    }
    let pay_off: usize = pos + 4usize
    pmeta[0usize] = 0usize
    let prc: i32 = resp_parse_node(
      aof, pay_off, pay_off + rlen, 0usize,
      n_kind, n_int, n_off, n_len, n_first, n_next, n_count, pmeta
    )
    if prc != RESP_OK || pmeta[2usize] != pay_off + rlen {
      if truncate_torn { break }
      return ERR_AOF_TORN
    }
    let argc_i: i32 = extract_cmd_args(
      pmeta[1usize], n_kind, n_off, n_len, n_first, n_next, n_count, aoff, alen_a, 64usize
    )
    if argc_i < 1i32 {
      if truncate_torn { break }
      return ERR_BAD_CMD_FRAME
    }
    opos[0usize] = 0usize
    let erc: i32 = exec_cmd_with_tx(
      aof, aoff, alen_a, argc_i as usize, pay_off, rlen, false,
      out, &mut opos, ocap, numbuf, tx_buf, tx_off, tx_len,
      pool, db_meta, k_state, k_hash, k_off, k_len, k_type, k_exp, k_voff, k_vlen, k_vcap, k_obj,
      h_head, h_tail, h_len, h_idx_state, h_idx_hash, h_idx_node,
      hn_hid, hn_foff, hn_flen, hn_voff, hn_vlen, hn_vcap, hn_prev, hn_next,
      l_head, l_tail, l_len, ln_voff, ln_vlen, ln_vcap, ln_prev, ln_next,
      s_len, s_idx_state, s_idx_hash, s_idx_node, sn_sid, sn_moff, sn_mlen,
      z_len, z_score, z_moff, z_mlen, aof_dummy,
      n_kind, n_int, n_off, n_len, n_first, n_next, n_count, pmeta, qaoff, qalen
    )
    if erc != RESP_OK { return erc }
    rdig = fnv_slice(rdig, out, 0usize, opos[0usize])
    recs = recs + 1u64
    pos = pos + 8usize + rlen
  }
  out_info[0usize] = recs
  out_info[1usize] = (alen - pos) as u64
  out_info[2usize] = pos as u64
  out_info[3usize] = rdig
  RESP_OK
}

// ============================================================================
// 6b. Benchmark Pipeline Generator & Sharded Runner (1,000,000 Pipelined Cmds)
// ============================================================================

fn append_bulk_str(dst: &mut [u8], pos: usize, s: str) -> usize {
  let n: usize = s.len()
  let mut p: usize = pos
  dst[p] = 36u8; p = p + 1usize
  p = p + write_u64_dec(dst, p, n as u64)
  dst[p] = 13u8; dst[p + 1usize] = 10u8; p = p + 2usize
  p = p + copy_str(dst, p, s)
  dst[p] = 13u8; dst[p + 1usize] = 10u8
  p + 2usize
}

fn append_bulk_pref_u64(dst: &mut [u8], pos: usize, pref: str, v: u64, tmp: &mut [u8]) -> usize {
  let pn: usize = copy_str(tmp, 0usize, pref)
  let vn: usize = write_u64_dec(tmp, pn, v)
  let tot: usize = pn + vn
  let mut p: usize = pos
  dst[p] = 36u8; p = p + 1usize
  p = p + write_u64_dec(dst, p, tot as u64)
  dst[p] = 13u8; dst[p + 1usize] = 10u8; p = p + 2usize
  p = p + copy_bytes(dst, p, tmp, 0usize, tot)
  dst[p] = 13u8; dst[p + 1usize] = 10u8
  p + 2usize
}

fn append_arr_hdr(dst: &mut [u8], pos: usize, n: usize) -> usize {
  let mut p: usize = pos
  dst[p] = 42u8; p = p + 1usize
  p = p + write_u64_dec(dst, p, n as u64)
  dst[p] = 13u8; dst[p + 1usize] = 10u8
  p + 2usize
}

// Generate one 25-command pipelined RESP2 batch for shard `s` and batch `b`
fn gen_bench_batch(dst: &mut [u8], shard: usize, batch: usize, tmp: &mut [u8]) -> usize {
  let seed: u64 = ((shard as u64) * 1000003u64) + ((batch as u64) * 9176u64) + 17u64
  let a0: u64 = seed % 64u64
  let a1: u64 = (seed / 7u64) % 32u64
  let a2: u64 = (seed / 13u64) % 16u64
  let a3: u64 = (seed / 19u64) % 16u64
  let a4: u64 = (seed / 23u64) % 16u64
  let a5: u64 = (seed / 29u64) % 32u64
  let a6: u64 = (seed / 31u64) % 16u64
  let a7: u64 = (seed / 37u64) % 32u64
  let a8: u64 = 64u64 + (seed % 32u64)
  let score: u64 = (seed % 100u64)
  let mut p: usize = 0usize

  // 1. SET k<a0> v<seed> EX 60
  p = append_arr_hdr(dst, p, 5usize)
  p = append_bulk_str(dst, p, "SET")
  p = append_bulk_pref_u64(dst, p, "k", a0, tmp)
  p = append_bulk_pref_u64(dst, p, "v", seed, tmp)
  p = append_bulk_str(dst, p, "EX")
  p = append_bulk_str(dst, p, "60")

  // 2. GET k<a0>
  p = append_arr_hdr(dst, p, 2usize)
  p = append_bulk_str(dst, p, "GET")
  p = append_bulk_pref_u64(dst, p, "k", a0, tmp)

  // 3. INCR ctr<a1>
  p = append_arr_hdr(dst, p, 2usize)
  p = append_bulk_str(dst, p, "INCR")
  p = append_bulk_pref_u64(dst, p, "ctr", a1, tmp)

  // 4. INCRBY ctr<a1> 3
  p = append_arr_hdr(dst, p, 3usize)
  p = append_bulk_str(dst, p, "INCRBY")
  p = append_bulk_pref_u64(dst, p, "ctr", a1, tmp)
  p = append_bulk_str(dst, p, "3")

  // 5. HSET h<a2> f0 <seed> f1 <a5>
  p = append_arr_hdr(dst, p, 6usize)
  p = append_bulk_str(dst, p, "HSET")
  p = append_bulk_pref_u64(dst, p, "h", a2, tmp)
  p = append_bulk_str(dst, p, "f0")
  p = append_bulk_pref_u64(dst, p, "", seed, tmp)
  p = append_bulk_str(dst, p, "f1")
  p = append_bulk_pref_u64(dst, p, "", a5, tmp)

  // 6. HGET h<a2> f0
  p = append_arr_hdr(dst, p, 3usize)
  p = append_bulk_str(dst, p, "HGET")
  p = append_bulk_pref_u64(dst, p, "h", a2, tmp)
  p = append_bulk_str(dst, p, "f0")

  // 7. LPUSH l<a3> item<seed>
  p = append_arr_hdr(dst, p, 3usize)
  p = append_bulk_str(dst, p, "LPUSH")
  p = append_bulk_pref_u64(dst, p, "l", a3, tmp)
  p = append_bulk_pref_u64(dst, p, "i", seed, tmp)

  // 8. RPUSH l<a3> tail<a5>
  p = append_arr_hdr(dst, p, 3usize)
  p = append_bulk_str(dst, p, "RPUSH")
  p = append_bulk_pref_u64(dst, p, "l", a3, tmp)
  p = append_bulk_pref_u64(dst, p, "t", a5, tmp)

  // 9. LPOP l<a3>
  p = append_arr_hdr(dst, p, 2usize)
  p = append_bulk_str(dst, p, "LPOP")
  p = append_bulk_pref_u64(dst, p, "l", a3, tmp)

  // 10. SADD s<a4> m<a5>
  p = append_arr_hdr(dst, p, 3usize)
  p = append_bulk_str(dst, p, "SADD")
  p = append_bulk_pref_u64(dst, p, "s", a4, tmp)
  p = append_bulk_pref_u64(dst, p, "m", a5, tmp)

  // 11. SISMEMBER s<a4> m<a5>
  p = append_arr_hdr(dst, p, 3usize)
  p = append_bulk_str(dst, p, "SISMEMBER")
  p = append_bulk_pref_u64(dst, p, "s", a4, tmp)
  p = append_bulk_pref_u64(dst, p, "m", a5, tmp)

  // 12. ZADD z<a6> <score> u<a7>
  p = append_arr_hdr(dst, p, 4usize)
  p = append_bulk_str(dst, p, "ZADD")
  p = append_bulk_pref_u64(dst, p, "z", a6, tmp)
  p = append_bulk_pref_u64(dst, p, "", score, tmp)
  p = append_bulk_pref_u64(dst, p, "u", a7, tmp)

  // 13. ZRANGEBYSCORE z<a6> 10 80
  p = append_arr_hdr(dst, p, 4usize)
  p = append_bulk_str(dst, p, "ZRANGEBYSCORE")
  p = append_bulk_pref_u64(dst, p, "z", a6, tmp)
  p = append_bulk_str(dst, p, "10")
  p = append_bulk_str(dst, p, "80")

  // 14. TTL k<a0>
  p = append_arr_hdr(dst, p, 2usize)
  p = append_bulk_str(dst, p, "TTL")
  p = append_bulk_pref_u64(dst, p, "k", a0, tmp)

  // 15. EXPIRE k<a0> 120
  p = append_arr_hdr(dst, p, 3usize)
  p = append_bulk_str(dst, p, "EXPIRE")
  p = append_bulk_pref_u64(dst, p, "k", a0, tmp)
  p = append_bulk_str(dst, p, "120")

  // 16. SET k<a8> p<seed> PX 500
  p = append_arr_hdr(dst, p, 5usize)
  p = append_bulk_str(dst, p, "SET")
  p = append_bulk_pref_u64(dst, p, "k", a8, tmp)
  p = append_bulk_pref_u64(dst, p, "p", seed, tmp)
  p = append_bulk_str(dst, p, "PX")
  p = append_bulk_str(dst, p, "500")

  // 17. ADVANCE 600
  p = append_arr_hdr(dst, p, 2usize)
  p = append_bulk_str(dst, p, "ADVANCE")
  p = append_bulk_str(dst, p, "600")

  // 18. GET k<a8> (expired -> null)
  p = append_arr_hdr(dst, p, 2usize)
  p = append_bulk_str(dst, p, "GET")
  p = append_bulk_pref_u64(dst, p, "k", a8, tmp)

  // 19. MSET m0<a1> x<a5> m1<a1> y<a7>
  p = append_arr_hdr(dst, p, 5usize)
  p = append_bulk_str(dst, p, "MSET")
  p = append_bulk_pref_u64(dst, p, "m0", a1, tmp)
  p = append_bulk_pref_u64(dst, p, "x", a5, tmp)
  p = append_bulk_pref_u64(dst, p, "m1", a1, tmp)
  p = append_bulk_pref_u64(dst, p, "y", a7, tmp)

  // 20. MGET m0<a1> m1<a1>
  p = append_arr_hdr(dst, p, 3usize)
  p = append_bulk_str(dst, p, "MGET")
  p = append_bulk_pref_u64(dst, p, "m0", a1, tmp)
  p = append_bulk_pref_u64(dst, p, "m1", a1, tmp)

  // 21. ZSCORE z<a6> u<a7>
  p = append_arr_hdr(dst, p, 3usize)
  p = append_bulk_str(dst, p, "ZSCORE")
  p = append_bulk_pref_u64(dst, p, "z", a6, tmp)
  p = append_bulk_pref_u64(dst, p, "u", a7, tmp)

  // 22. RPOP l<a3>
  p = append_arr_hdr(dst, p, 2usize)
  p = append_bulk_str(dst, p, "RPOP")
  p = append_bulk_pref_u64(dst, p, "l", a3, tmp)

  // 23. SCARD s<a4>
  p = append_arr_hdr(dst, p, 2usize)
  p = append_bulk_str(dst, p, "SCARD")
  p = append_bulk_pref_u64(dst, p, "s", a4, tmp)

  // 24. DEL m0<a1>
  p = append_arr_hdr(dst, p, 2usize)
  p = append_bulk_str(dst, p, "DEL")
  p = append_bulk_pref_u64(dst, p, "m0", a1, tmp)

  // 25. PING
  p = append_arr_hdr(dst, p, 1usize)
  p = append_bulk_str(dst, p, "PING")

  p
}

// Run one shard of `batches` 25-command pipelined batches (total cmds = batches * 25)
fn run_bench_shard(shard: usize, batches: usize) -> u64 {
  region sr {
    let mut pipe = alloc<u8>(4096usize) in sr
    let mut out = alloc<u8>(16384usize) in sr
    let mut numbuf = alloc<u8>(64usize) in sr
    let mut gtmp = alloc<u8>(32usize) in sr
    let mut tx_buf = alloc<u8>(1024usize) in sr
    let mut tx_off = alloc<usize>(8usize) in sr
    let mut tx_len = alloc<usize>(8usize) in sr
    let mut aof_dummy = alloc<u8>(16usize) in sr

    let mut n_kind = alloc<u8>(256usize) in sr
    let mut n_int = alloc<i64>(256usize) in sr
    let mut n_off = alloc<usize>(256usize) in sr
    let mut n_len = alloc<usize>(256usize) in sr
    let mut n_first = alloc<i32>(256usize) in sr
    let mut n_next = alloc<i32>(256usize) in sr
    let mut n_count = alloc<usize>(256usize) in sr
    let mut pmeta = alloc<usize>(4usize) in sr
    let mut aoff = alloc<usize>(64usize) in sr
    let mut alen = alloc<usize>(64usize) in sr
    let mut qaoff = alloc<usize>(64usize) in sr
    let mut qalen = alloc<usize>(64usize) in sr

    let mut pool = alloc<u8>(STR_POOL_CAP) in sr
    let mut db_meta = alloc<i64>(24usize) in sr
    let mut k_state = alloc<u8>(HT_CAP) in sr
    let mut k_hash = alloc<u64>(HT_CAP) in sr
    let mut k_off = alloc<usize>(HT_CAP) in sr
    let mut k_len = alloc<usize>(HT_CAP) in sr
    let mut k_type = alloc<u8>(HT_CAP) in sr
    let mut k_exp = alloc<i64>(HT_CAP) in sr
    let mut k_voff = alloc<usize>(HT_CAP) in sr
    let mut k_vlen = alloc<usize>(HT_CAP) in sr
    let mut k_vcap = alloc<usize>(HT_CAP) in sr
    let mut k_obj = alloc<usize>(HT_CAP) in sr

    let mut h_head = alloc<i32>(MAX_HASHES) in sr
    let mut h_tail = alloc<i32>(MAX_HASHES) in sr
    let mut h_len = alloc<usize>(MAX_HASHES) in sr
    let mut h_idx_state = alloc<u8>(HASH_IDX_CAP) in sr
    let mut h_idx_hash = alloc<u64>(HASH_IDX_CAP) in sr
    let mut h_idx_node = alloc<usize>(HASH_IDX_CAP) in sr
    let mut hn_hid = alloc<usize>(HASH_NODE_CAP) in sr
    let mut hn_foff = alloc<usize>(HASH_NODE_CAP) in sr
    let mut hn_flen = alloc<usize>(HASH_NODE_CAP) in sr
    let mut hn_voff = alloc<usize>(HASH_NODE_CAP) in sr
    let mut hn_vlen = alloc<usize>(HASH_NODE_CAP) in sr
    let mut hn_vcap = alloc<usize>(HASH_NODE_CAP) in sr
    let mut hn_prev = alloc<i32>(HASH_NODE_CAP) in sr
    let mut hn_next = alloc<i32>(HASH_NODE_CAP) in sr

    let mut l_head = alloc<i32>(MAX_LISTS) in sr
    let mut l_tail = alloc<i32>(MAX_LISTS) in sr
    let mut l_len = alloc<usize>(MAX_LISTS) in sr
    let mut ln_voff = alloc<usize>(LIST_NODE_CAP) in sr
    let mut ln_vlen = alloc<usize>(LIST_NODE_CAP) in sr
    let mut ln_vcap = alloc<usize>(LIST_NODE_CAP) in sr
    let mut ln_prev = alloc<i32>(LIST_NODE_CAP) in sr
    let mut ln_next = alloc<i32>(LIST_NODE_CAP) in sr

    let mut s_len = alloc<usize>(MAX_SETS) in sr
    let mut s_idx_state = alloc<u8>(SET_IDX_CAP) in sr
    let mut s_idx_hash = alloc<u64>(SET_IDX_CAP) in sr
    let mut s_idx_node = alloc<usize>(SET_IDX_CAP) in sr
    let mut sn_sid = alloc<usize>(SET_NODE_CAP) in sr
    let mut sn_moff = alloc<usize>(SET_NODE_CAP) in sr
    let mut sn_mlen = alloc<usize>(SET_NODE_CAP) in sr

    let mut z_len = alloc<usize>(MAX_ZSETS) in sr
    let mut z_score = alloc<f64>(ZSET_TOTAL_CAP) in sr
    let mut z_moff = alloc<usize>(ZSET_TOTAL_CAP) in sr
    let mut z_mlen = alloc<usize>(ZSET_TOTAL_CAP) in sr

    db_init(
      db_meta, k_state, h_idx_state, s_idx_state,
      h_head, h_tail, h_len, l_head, l_tail, l_len, s_len, z_len
    )

    let mut dig: u64 = FNV_OFFSET
    let mut opos: [usize; 1] = [0usize]
    let mut b: usize = 0usize
    while b < batches {
      let plen: usize = gen_bench_batch(pipe, shard, b, gtmp)
      let mut pos: usize = 0usize
      opos[0usize] = 0usize
      while pos < plen {
        pmeta[0usize] = 0usize
        let prc: i32 = resp_parse_node(
          pipe, pos, plen, 0usize,
          n_kind, n_int, n_off, n_len, n_first, n_next, n_count, pmeta
        )
        if prc != RESP_OK { return 0u64 }
        let next_pos: usize = pmeta[2usize]
        let argc_i: i32 = extract_cmd_args(
          pmeta[1usize], n_kind, n_off, n_len, n_first, n_next, n_count, aoff, alen, 64usize
        )
        if argc_i < 1i32 { return 0u64 }
        let erc: i32 = exec_single_direct(
          pipe, aoff, alen, argc_i as usize, pos, next_pos - pos, false,
          out, &mut opos, 16384usize, numbuf,
          pool, db_meta, k_state, k_hash, k_off, k_len, k_type, k_exp, k_voff, k_vlen, k_vcap, k_obj,
          h_head, h_tail, h_len, h_idx_state, h_idx_hash, h_idx_node,
          hn_hid, hn_foff, hn_flen, hn_voff, hn_vlen, hn_vcap, hn_prev, hn_next,
          l_head, l_tail, l_len, ln_voff, ln_vlen, ln_vcap, ln_prev, ln_next,
          s_len, s_idx_state, s_idx_hash, s_idx_node, sn_sid, sn_moff, sn_mlen,
          z_len, z_score, z_moff, z_mlen, aof_dummy
        )
        if erc != RESP_OK { return 0u64 }
        pos = next_pos
      }
      dig = fnv_slice(dig, out, 0usize, opos[0usize])
      b = b + 1usize
    }
    // Guarantee non-zero sentinel
    if dig == 0u64 { 1u64 } else { dig }
  }
}

fn run_bench(commands: usize, jobs: usize, color: bool) -> i32 {
  let shards: usize = 64usize
  let batches_per_shard: usize = commands / (shards * 25usize)
  if batches_per_shard == 0usize {
    stderr_str("phase_resp: --commands must be >= 1600\n")
    return 2i32
  }
  let actual_cmds: u64 = (shards as u64) * (batches_per_shard as u64) * 25u64
  region br {
    let mut s_dig = alloc<u64>(shards) in br
    for s in 0usize..shards { s_dig[s] = 0u64 }

    let t0: u64 = now_ns()
    if jobs <= 1usize {
      for s in 0usize..shards {
        s_dig[s] = run_bench_shard(s, batches_per_shard)
      }
    } else {
      #tile(64)
      par for s in 0usize..shards {
        s_dig[s] = run_bench_shard(s, batches_per_shard)
      }
    }
    let t1: u64 = now_ns()

    let mut digest: u64 = 0u64
    for s in 0usize..shards {
      if s_dig[s] == 0u64 {
        stderr_str("phase_resp bench: internal shard error\n")
        return 1i32
      }
      digest = digest ^ s_dig[s]
    }
    let dt_ns: u64 = if t1 > t0 { t1 - t0 } else { 1u64 }
    let ms_100: u64 = (dt_ns + 5000u64) / 10000u64
    let cmd_s: u64 = (actual_cmds * 1000000000u64) / dt_ns

    stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;34;211;238m")
    stdout_str("BENCH OK"); stdout_esc(color, "[0m")
    stdout_str(" commands="); stdout_u64(actual_cmds)
    stdout_str(" jobs="); stdout_u64(jobs as u64)
    stdout_str(" ms="); stdout_fixed2(ms_100)
    stdout_str(" cmd_s="); stdout_u64(cmd_s)
    stdout_str(" digest="); stdout_hex_u64(digest)
    stdout_str("\n")
    0i32
  }
}

// ============================================================================
// 7. Comprehensive 30-Case Selftest (RESP2/3, Streaming, Bombs, Engine, AOF)
// ============================================================================

fn run_pipeline_on_db(
  in_buf: &[u8],
  in_len: usize,
  log_aof: bool,
  out: &mut [u8],
  opos: &mut [usize],
  ocap: usize,
  numbuf: &mut [u8],
  tx_buf: &mut [u8],
  tx_off: &mut [usize],
  tx_len: &mut [usize],
  pool: &mut [u8],
  db_meta: &mut [i64],
  k_state: &mut [u8],
  k_hash: &mut [u64],
  k_off: &mut [usize],
  k_len: &mut [usize],
  k_type: &mut [u8],
  k_exp: &mut [i64],
  k_voff: &mut [usize],
  k_vlen: &mut [usize],
  k_vcap: &mut [usize],
  k_obj: &mut [usize],
  h_head: &mut [i32],
  h_tail: &mut [i32],
  h_len: &mut [usize],
  h_idx_state: &mut [u8],
  h_idx_hash: &mut [u64],
  h_idx_node: &mut [usize],
  hn_hid: &mut [usize],
  hn_foff: &mut [usize],
  hn_flen: &mut [usize],
  hn_voff: &mut [usize],
  hn_vlen: &mut [usize],
  hn_vcap: &mut [usize],
  hn_prev: &mut [i32],
  hn_next: &mut [i32],
  l_head: &mut [i32],
  l_tail: &mut [i32],
  l_len: &mut [usize],
  ln_voff: &mut [usize],
  ln_vlen: &mut [usize],
  ln_vcap: &mut [usize],
  ln_prev: &mut [i32],
  ln_next: &mut [i32],
  s_len: &mut [usize],
  s_idx_state: &mut [u8],
  s_idx_hash: &mut [u64],
  s_idx_node: &mut [usize],
  sn_sid: &mut [usize],
  sn_moff: &mut [usize],
  sn_mlen: &mut [usize],
  z_len: &mut [usize],
  z_score: &mut [f64],
  z_moff: &mut [usize],
  z_mlen: &mut [usize],
  aof_buf: &mut [u8],
  n_kind: &mut [u8],
  n_int: &mut [i64],
  n_off: &mut [usize],
  n_len: &mut [usize],
  n_first: &mut [i32],
  n_next: &mut [i32],
  n_count: &mut [usize],
  pmeta: &mut [usize],
  aoff: &mut [usize],
  alen: &mut [usize],
  qaoff: &mut [usize],
  qalen: &mut [usize]
) -> i32
  requires aoff.len() >= 64usize
  requires alen.len() >= 64usize
  requires qaoff.len() >= 64usize
  requires qalen.len() >= 64usize
  requires pmeta.len() >= 3usize
  requires ocap <= out.len()
  requires db_meta.len() >= 21usize
  requires tx_off.len() >= TX_MAX_CMDS
  requires tx_len.len() >= TX_MAX_CMDS
  requires k_state.len() >= HT_CAP
  requires k_hash.len() >= HT_CAP
  requires k_off.len() >= HT_CAP
  requires k_len.len() >= HT_CAP
  requires k_type.len() >= HT_CAP
  requires k_exp.len() >= HT_CAP
  requires k_voff.len() >= HT_CAP
  requires k_vlen.len() >= HT_CAP
  requires k_vcap.len() >= HT_CAP
  requires k_obj.len() >= HT_CAP
  requires h_head.len() >= MAX_HASHES
  requires h_tail.len() >= MAX_HASHES
  requires h_len.len() >= MAX_HASHES
  requires h_idx_state.len() >= HASH_IDX_CAP
  requires h_idx_hash.len() >= HASH_IDX_CAP
  requires h_idx_node.len() >= HASH_IDX_CAP
  requires hn_hid.len() >= HASH_NODE_CAP
  requires hn_foff.len() >= HASH_NODE_CAP
  requires hn_flen.len() >= HASH_NODE_CAP
  requires hn_voff.len() >= HASH_NODE_CAP
  requires hn_vlen.len() >= HASH_NODE_CAP
  requires hn_vcap.len() >= HASH_NODE_CAP
  requires hn_prev.len() >= HASH_NODE_CAP
  requires hn_next.len() >= HASH_NODE_CAP
  requires l_head.len() >= MAX_LISTS
  requires l_tail.len() >= MAX_LISTS
  requires l_len.len() >= MAX_LISTS
  requires ln_voff.len() >= LIST_NODE_CAP
  requires ln_vlen.len() >= LIST_NODE_CAP
  requires ln_vcap.len() >= LIST_NODE_CAP
  requires ln_prev.len() >= LIST_NODE_CAP
  requires ln_next.len() >= LIST_NODE_CAP
  requires s_len.len() >= MAX_SETS
  requires s_idx_state.len() >= SET_IDX_CAP
  requires s_idx_hash.len() >= SET_IDX_CAP
  requires s_idx_node.len() >= SET_IDX_CAP
  requires sn_sid.len() >= SET_NODE_CAP
  requires sn_moff.len() >= SET_NODE_CAP
  requires sn_mlen.len() >= SET_NODE_CAP
  requires z_len.len() >= MAX_ZSETS
  requires z_score.len() >= ZSET_TOTAL_CAP
  requires z_moff.len() >= ZSET_TOTAL_CAP
  requires z_mlen.len() >= ZSET_TOTAL_CAP
{
  let mut pos: usize = 0usize
  while pos < in_len {
    pmeta[0usize] = 0usize
    let prc: i32 = resp_parse_node(
      in_buf, pos, in_len, 0usize,
      n_kind, n_int, n_off, n_len, n_first, n_next, n_count, pmeta
    )
    if prc == RESP_INCOMPLETE { return ERR_TRUNCATED }
    if prc != RESP_OK { return prc }
    let next_pos: usize = pmeta[2usize]
    let argc_i: i32 = extract_cmd_args(
      pmeta[1usize], n_kind, n_off, n_len, n_first, n_next, n_count, aoff, alen, 64usize
    )
    if argc_i < 1i32 { return argc_i }
    let erc: i32 = exec_cmd_with_tx(
      in_buf, aoff, alen, argc_i as usize, pos, next_pos - pos, log_aof,
      out, opos, ocap, numbuf, tx_buf, tx_off, tx_len,
      pool, db_meta, k_state, k_hash, k_off, k_len, k_type, k_exp, k_voff, k_vlen, k_vcap, k_obj,
      h_head, h_tail, h_len, h_idx_state, h_idx_hash, h_idx_node,
      hn_hid, hn_foff, hn_flen, hn_voff, hn_vlen, hn_vcap, hn_prev, hn_next,
      l_head, l_tail, l_len, ln_voff, ln_vlen, ln_vcap, ln_prev, ln_next,
      s_len, s_idx_state, s_idx_hash, s_idx_node, sn_sid, sn_moff, sn_mlen,
      z_len, z_score, z_moff, z_mlen, aof_buf,
      n_kind, n_int, n_off, n_len, n_first, n_next, n_count, pmeta, qaoff, qalen
    )
    if erc != RESP_OK { return erc }
    pos = next_pos
  }
  RESP_OK
}

// Helper: roundtrip-test a RESP2/RESP3 wire string, returning FNV digest or 0 on failure
fn st_roundtrip_check(
  wire: &[u8],
  wlen: usize,
  out: &mut [u8],
  stage: &mut [u8],
  n_kind: &mut [u8],
  n_int: &mut [i64],
  n_off: &mut [usize],
  n_len: &mut [usize],
  n_first: &mut [i32],
  n_next: &mut [i32],
  n_count: &mut [usize],
  pmeta: &mut [usize]
) -> u64
  requires pmeta.len() >= 3usize
{
  let mut pos: usize = 0usize
  let mut out_pos: usize = 0usize
  let mut dig1: u64 = FNV_OFFSET
  while pos < wlen {
    pmeta[0usize] = 0usize
    let rc: i32 = resp_parse_node(
      wire, pos, wlen, 0usize,
      n_kind, n_int, n_off, n_len, n_first, n_next, n_count, pmeta
    )
    if rc != RESP_OK { return 0u64 }
    let root: usize = pmeta[1usize]
    dig1 = resp_hash_node(dig1, root, wire, n_kind, n_int, n_off, n_len, n_first, n_next, n_count)
    let np: i32 = resp_serialize_node(
      root, wire, n_kind, n_int, n_off, n_len, n_first, n_next, n_count, out, out_pos, 32768usize
    )
    if np < 0i32 { return 0u64 }
    out_pos = np as usize
    pos = pmeta[2usize]
  }
  // Exact wire equality + re-parse semantic equality
  if out_pos != wlen || !bytes_eq(wire, 0usize, wlen, out, 0usize, out_pos) {
    return 0u64
  }
  let mut stats: [u64; 2] = [0u64, 0u64]
  let src: i32 = resp_stream_decode_chunked(
    out, out_pos, 3usize, stage, 32768usize,
    n_kind, n_int, n_off, n_len, n_first, n_next, n_count, pmeta, &mut stats
  )
  if src != RESP_OK || stats[1usize] != dig1 { return 0u64 }
  dig1
}

fn st_expect_err(
  wire: &[u8],
  wlen: usize,
  want_err: i32,
  stage: &mut [u8],
  n_kind: &mut [u8],
  n_int: &mut [i64],
  n_off: &mut [usize],
  n_len: &mut [usize],
  n_first: &mut [i32],
  n_next: &mut [i32],
  n_count: &mut [usize],
  pmeta: &mut [usize]
) -> u64
  requires pmeta.len() >= 3usize
{
  let mut stats: [u64; 2] = [0u64, 0u64]
  let rc: i32 = resp_stream_decode_chunked(
    wire, wlen, 5usize, stage, 32768usize,
    n_kind, n_int, n_off, n_len, n_first, n_next, n_count, pmeta, &mut stats
  )
  if rc != want_err { return 0u64 }
  fnv_u64(FNV_OFFSET, (rc as i64) as u64)
}

fn run_selftest(color: bool, dump: bool) -> i32 {
  region sr {
    let mut w = alloc<u8>(32768usize) in sr
    let mut out = alloc<u8>(32768usize) in sr
    let mut out2 = alloc<u8>(32768usize) in sr
    let mut numbuf = alloc<u8>(64usize) in sr
    let mut stage = alloc<u8>(32768usize) in sr
    let mut aof_buf = alloc<u8>(65536usize) in sr
    let mut tx_buf = alloc<u8>(TX_BUF_CAP) in sr
    let mut tx_off = alloc<usize>(TX_MAX_CMDS) in sr
    let mut tx_len = alloc<usize>(TX_MAX_CMDS) in sr

    let mut n_kind = alloc<u8>(AST_NODES_CAP) in sr
    let mut n_int = alloc<i64>(AST_NODES_CAP) in sr
    let mut n_off = alloc<usize>(AST_NODES_CAP) in sr
    let mut n_len = alloc<usize>(AST_NODES_CAP) in sr
    let mut n_first = alloc<i32>(AST_NODES_CAP) in sr
    let mut n_next = alloc<i32>(AST_NODES_CAP) in sr
    let mut n_count = alloc<usize>(AST_NODES_CAP) in sr
    let mut pmeta = alloc<usize>(4usize) in sr
    let mut aoff = alloc<usize>(64usize) in sr
    let mut alen = alloc<usize>(64usize) in sr
    let mut qaoff = alloc<usize>(64usize) in sr
    let mut qalen = alloc<usize>(64usize) in sr

    let mut pool = alloc<u8>(STR_POOL_CAP) in sr
    let mut db_meta = alloc<i64>(24usize) in sr
    let mut k_state = alloc<u8>(HT_CAP) in sr
    let mut k_hash = alloc<u64>(HT_CAP) in sr
    let mut k_off = alloc<usize>(HT_CAP) in sr
    let mut k_len = alloc<usize>(HT_CAP) in sr
    let mut k_type = alloc<u8>(HT_CAP) in sr
    let mut k_exp = alloc<i64>(HT_CAP) in sr
    let mut k_voff = alloc<usize>(HT_CAP) in sr
    let mut k_vlen = alloc<usize>(HT_CAP) in sr
    let mut k_vcap = alloc<usize>(HT_CAP) in sr
    let mut k_obj = alloc<usize>(HT_CAP) in sr

    let mut h_head = alloc<i32>(MAX_HASHES) in sr
    let mut h_tail = alloc<i32>(MAX_HASHES) in sr
    let mut h_len = alloc<usize>(MAX_HASHES) in sr
    let mut h_idx_state = alloc<u8>(HASH_IDX_CAP) in sr
    let mut h_idx_hash = alloc<u64>(HASH_IDX_CAP) in sr
    let mut h_idx_node = alloc<usize>(HASH_IDX_CAP) in sr
    let mut hn_hid = alloc<usize>(HASH_NODE_CAP) in sr
    let mut hn_foff = alloc<usize>(HASH_NODE_CAP) in sr
    let mut hn_flen = alloc<usize>(HASH_NODE_CAP) in sr
    let mut hn_voff = alloc<usize>(HASH_NODE_CAP) in sr
    let mut hn_vlen = alloc<usize>(HASH_NODE_CAP) in sr
    let mut hn_vcap = alloc<usize>(HASH_NODE_CAP) in sr
    let mut hn_prev = alloc<i32>(HASH_NODE_CAP) in sr
    let mut hn_next = alloc<i32>(HASH_NODE_CAP) in sr

    let mut l_head = alloc<i32>(MAX_LISTS) in sr
    let mut l_tail = alloc<i32>(MAX_LISTS) in sr
    let mut l_len = alloc<usize>(MAX_LISTS) in sr
    let mut ln_voff = alloc<usize>(LIST_NODE_CAP) in sr
    let mut ln_vlen = alloc<usize>(LIST_NODE_CAP) in sr
    let mut ln_vcap = alloc<usize>(LIST_NODE_CAP) in sr
    let mut ln_prev = alloc<i32>(LIST_NODE_CAP) in sr
    let mut ln_next = alloc<i32>(LIST_NODE_CAP) in sr

    let mut s_len = alloc<usize>(MAX_SETS) in sr
    let mut s_idx_state = alloc<u8>(SET_IDX_CAP) in sr
    let mut s_idx_hash = alloc<u64>(SET_IDX_CAP) in sr
    let mut s_idx_node = alloc<usize>(SET_IDX_CAP) in sr
    let mut sn_sid = alloc<usize>(SET_NODE_CAP) in sr
    let mut sn_moff = alloc<usize>(SET_NODE_CAP) in sr
    let mut sn_mlen = alloc<usize>(SET_NODE_CAP) in sr

    let mut z_len = alloc<usize>(MAX_ZSETS) in sr
    let mut z_score = alloc<f64>(ZSET_TOTAL_CAP) in sr
    let mut z_moff = alloc<usize>(ZSET_TOTAL_CAP) in sr
    let mut z_mlen = alloc<usize>(ZSET_TOTAL_CAP) in sr

    let mut overall: u64 = FNV_OFFSET
    let mut pass: usize = 0usize
    let mut opos: [usize; 1] = [0usize]
    let mut aof_info: [u64; 4] = [0u64, 0u64, 0u64, 0u64]
    let mut saved_aof_len: usize = 0usize
    let mut saved_query_dig: u64 = 0u64

    let mut tc: usize = 0usize
    while tc < 30usize {
      let mut cdig: u64 = 0u64

      if tc <= 9usize {
        // Cases 0..9 share one st_roundtrip_check call site
        let mut wl: usize = 0usize
        if tc == 0usize {
          wl = copy_str(w, 0usize, "+OK\r\n+PONG\r\n+\r\n")
        } else if tc == 1usize {
          wl = copy_str(w, 0usize, "-ERR unknown command\r\n-WRONGTYPE bad\r\n")
        } else if tc == 2usize {
          wl = copy_str(w, 0usize, ":0\r\n:-42\r\n:9223372036854775807\r\n:-9223372036854775808\r\n")
        } else if tc == 3usize {
          wl = copy_str(w, 0usize, "$5\r\nhello\r\n$0\r\n\r\n$-1\r\n$5\r\na")
          w[wl] = 0u8; w[wl + 1usize] = 13u8; w[wl + 2usize] = 10u8; w[wl + 3usize] = 98u8
          w[wl + 4usize] = 13u8; w[wl + 5usize] = 10u8
          wl = wl + 6usize
        } else if tc == 4usize {
          wl = copy_str(w, 0usize, "*0\r\n*-1\r\n*2\r\n*2\r\n:1\r\n+two\r\n$-1\r\n")
        } else if tc == 5usize {
          wl = copy_str(w, 0usize, "_\r\n#t\r\n#f\r\n")
        } else if tc == 6usize {
          wl = copy_str(w, 0usize, ",3.14159\r\n,-0.25\r\n,inf\r\n,-inf\r\n,nan\r\n,1.5e-3\r\n")
        } else if tc == 7usize {
          wl = copy_str(w, 0usize, "%2\r\n+first\r\n:1\r\n+second\r\n~3\r\n$1\r\na\r\n#t\r\n_\r\n")
        } else if tc == 8usize {
          wl = copy_str(w, 0usize, "(3492890328409238509324850943850943825024385\r\n(-999999999999999999999999999\r\n")
        } else {
          wl = copy_str(w, 0usize, "=15\r\ntxt:Some string\r\n=11\r\nmkd:# Title\r\n")
        }
        cdig = st_roundtrip_check(w, wl, out, stage, n_kind, n_int, n_off, n_len, n_first, n_next, n_count, pmeta)
      } else if tc == 10usize {
        // Case 10: Chunk-split incremental streaming across 1B, 3B, 7B, and whole-buf
        let wl: usize = copy_str(w, 0usize, "*3\r\n$3\r\nSET\r\n$4\r\nkey1\r\n$6\r\nval123\r\n%1\r\n+k\r\n=8\r\ntxt:abcd\r\n")
        let mut s1: [u64; 2] = [0u64, 0u64]
        let mut s3: [u64; 2] = [0u64, 0u64]
        let mut s7: [u64; 2] = [0u64, 0u64]
        let mut s0: [u64; 2] = [0u64, 0u64]
        let r1: i32 = resp_stream_decode_chunked(w, wl, 1usize, stage, 32768usize, n_kind, n_int, n_off, n_len, n_first, n_next, n_count, pmeta, &mut s1)
        let r3: i32 = resp_stream_decode_chunked(w, wl, 3usize, stage, 32768usize, n_kind, n_int, n_off, n_len, n_first, n_next, n_count, pmeta, &mut s3)
        let r7: i32 = resp_stream_decode_chunked(w, wl, 7usize, stage, 32768usize, n_kind, n_int, n_off, n_len, n_first, n_next, n_count, pmeta, &mut s7)
        let r0: i32 = resp_stream_decode_chunked(w, wl, wl, stage, 32768usize, n_kind, n_int, n_off, n_len, n_first, n_next, n_count, pmeta, &mut s0)
        if r1 == RESP_OK && r3 == RESP_OK && r7 == RESP_OK && r0 == RESP_OK && s1[0usize] == 2u64 && s1[1usize] == s3[1usize] && s3[1usize] == s7[1usize] && s7[1usize] == s0[1usize] {
          cdig = s1[1usize]
        }
      } else if tc >= 11usize && tc <= 16usize {
        // Cases 11..16 share a single st_expect_err call site
        let nsub: usize = if tc == 11usize || tc == 12usize { 3usize } else if tc == 13usize || tc == 14usize { 2usize } else if tc == 15usize { 1usize } else { 5usize }
        let mut acc: u64 = 0u64
        let mut ok: bool = true
        let mut si: usize = 0usize
        while si < nsub {
          let mut sl: usize = 0usize
          let mut expected_err: i32 = ERR_MALFORMED_CRLF
          if tc == 11usize {
            sl = copy_str(w, 0usize, if si == 0usize { "+OK\n" } else if si == 1usize { "+OK\rX" } else { "$3\r\nabcXX" })
          } else if tc == 12usize {
            expected_err = ERR_NEG_LEN
            sl = copy_str(w, 0usize, if si == 0usize { "$-2\r\n" } else if si == 1usize { "*-2\r\n" } else { "%-1\r\n" })
          } else if tc == 13usize {
            expected_err = ERR_ALLOC_BOMB
            sl = copy_str(w, 0usize, if si == 0usize { "$999999999\r\n" } else { "*999999\r\n" })
          } else if tc == 14usize {
            expected_err = ERR_TRUNCATED
            sl = copy_str(w, 0usize, if si == 0usize { "$5\r\nabc" } else { "*2\r\n+a\r\n" })
          } else if tc == 15usize {
            expected_err = ERR_NESTING
            for _i in 0usize..35usize { sl = sl + copy_str(w, sl, "*1\r\n") }
            sl = sl + copy_str(w, sl, ":1\r\n")
          } else {
            if si == 0usize { expected_err = ERR_BAD_BOOL; sl = copy_str(w, 0usize, "#x\r\n") }
            else if si == 1usize { expected_err = ERR_BAD_NULL; sl = copy_str(w, 0usize, "_x\r\n") }
            else if si == 2usize { expected_err = ERR_BAD_DOUBLE; sl = copy_str(w, 0usize, ",abc\r\n") }
            else if si == 3usize { expected_err = ERR_BAD_BIGNUM; sl = copy_str(w, 0usize, "(12a\r\n") }
            else { expected_err = ERR_BAD_VERBATIM; sl = copy_str(w, 0usize, "=5\r\nabcde\r\n") }
          }
          let d: u64 = st_expect_err(w, sl, expected_err, stage, n_kind, n_int, n_off, n_len, n_first, n_next, n_count, pmeta)
          if d == 0u64 { ok = false } else if si == 0usize { acc = d } else { acc = fnv_u64(acc, d) }
          si = si + 1usize
        }
        if ok { cdig = acc }
      } else if tc >= 17usize && tc <= 26usize {
        // Cases 17..26 share a single run_pipeline_on_db call site and direct RESP2 literals
        db_init(db_meta, k_state, h_idx_state, s_idx_state, h_head, h_tail, h_len, l_head, l_tail, l_len, s_len, z_len)
        let mut p: usize = 0usize
        let mut exp: str = ""
        if tc == 17usize {
          p = copy_str(w, 0usize, "*1\r\n$4\r\nPING\r\n*2\r\n$4\r\nPING\r\n$2\r\nhi\r\n*2\r\n$4\r\nECHO\r\n$4\r\nresp\r\n*3\r\n$3\r\nSET\r\n$2\r\nk1\r\n$2\r\nv1\r\n*2\r\n$3\r\nGET\r\n$2\r\nk1\r\n*5\r\n$4\r\nMSET\r\n$2\r\nk2\r\n$2\r\nv2\r\n$2\r\nk3\r\n$2\r\nv3\r\n*4\r\n$4\r\nMGET\r\n$2\r\nk1\r\n$2\r\nk2\r\n$7\r\nmissing\r\n*4\r\n$6\r\nEXISTS\r\n$2\r\nk1\r\n$2\r\nk2\r\n$7\r\nmissing\r\n*3\r\n$3\r\nDEL\r\n$2\r\nk1\r\n$7\r\nmissing\r\n*2\r\n$3\r\nGET\r\n$2\r\nk1\r\n")
          exp = "+PONG\r\n$2\r\nhi\r\n$4\r\nresp\r\n+OK\r\n$2\r\nv1\r\n+OK\r\n*3\r\n$2\r\nv1\r\n$2\r\nv2\r\n$-1\r\n:2\r\n:1\r\n$-1\r\n"
        } else if tc == 18usize {
          p = copy_str(w, 0usize, "*2\r\n$4\r\nINCR\r\n$1\r\nc\r\n*3\r\n$6\r\nINCRBY\r\n$1\r\nc\r\n$2\r\n10\r\n*2\r\n$4\r\nDECR\r\n$1\r\nc\r\n*2\r\n$3\r\nGET\r\n$1\r\nc\r\n*3\r\n$3\r\nSET\r\n$3\r\nbad\r\n$3\r\nabc\r\n*2\r\n$4\r\nINCR\r\n$3\r\nbad\r\n*3\r\n$3\r\nSET\r\n$3\r\nbig\r\n$19\r\n9223372036854775807\r\n*2\r\n$4\r\nINCR\r\n$3\r\nbig\r\n")
          exp = ":1\r\n:11\r\n:10\r\n$2\r\n10\r\n+OK\r\n-ERR value is not an integer or out of range\r\n+OK\r\n-ERR increment or decrement would overflow\r\n"
        } else if tc == 19usize {
          p = copy_str(w, 0usize, "*5\r\n$3\r\nSET\r\n$2\r\nt1\r\n$1\r\na\r\n$2\r\nEX\r\n$1\r\n5\r\n*2\r\n$3\r\nTTL\r\n$2\r\nt1\r\n*2\r\n$7\r\nADVANCE\r\n$4\r\n3000\r\n*2\r\n$3\r\nTTL\r\n$2\r\nt1\r\n*2\r\n$7\r\nADVANCE\r\n$4\r\n2000\r\n*2\r\n$3\r\nGET\r\n$2\r\nt1\r\n*2\r\n$3\r\nTTL\r\n$2\r\nt1\r\n*5\r\n$3\r\nSET\r\n$2\r\nt2\r\n$1\r\nb\r\n$2\r\nPX\r\n$3\r\n250\r\n*2\r\n$7\r\nADVANCE\r\n$3\r\n250\r\n*2\r\n$3\r\nGET\r\n$2\r\nt2\r\n*3\r\n$3\r\nSET\r\n$2\r\nt3\r\n$1\r\nc\r\n*2\r\n$3\r\nTTL\r\n$2\r\nt3\r\n*3\r\n$6\r\nEXPIRE\r\n$2\r\nt3\r\n$1\r\n0\r\n*2\r\n$3\r\nGET\r\n$2\r\nt3\r\n")
          exp = "+OK\r\n:5\r\n:1003000\r\n:2\r\n:1005000\r\n$-1\r\n:-2\r\n+OK\r\n:1005250\r\n$-1\r\n+OK\r\n:-1\r\n:1\r\n$-1\r\n"
        } else if tc == 20usize {
          p = copy_str(w, 0usize, "*5\r\n$3\r\nSET\r\n$2\r\ne1\r\n$1\r\n1\r\n$2\r\nPX\r\n$3\r\n100\r\n*5\r\n$3\r\nSET\r\n$2\r\ne2\r\n$1\r\n2\r\n$2\r\nPX\r\n$3\r\n100\r\n*3\r\n$3\r\nSET\r\n$4\r\nkeep\r\n$1\r\n3\r\n*2\r\n$7\r\nADVANCE\r\n$3\r\n200\r\n")
        } else if tc == 21usize {
          p = copy_str(w, 0usize, "*6\r\n$4\r\nHSET\r\n$1\r\nh\r\n$1\r\na\r\n$1\r\n1\r\n$1\r\nb\r\n$1\r\n2\r\n*4\r\n$4\r\nHSET\r\n$1\r\nh\r\n$1\r\na\r\n$2\r\n10\r\n*3\r\n$4\r\nHGET\r\n$1\r\nh\r\n$1\r\na\r\n*2\r\n$7\r\nHGETALL\r\n$1\r\nh\r\n*3\r\n$4\r\nHDEL\r\n$1\r\nh\r\n$1\r\na\r\n*3\r\n$4\r\nHDEL\r\n$1\r\nh\r\n$1\r\nb\r\n*2\r\n$6\r\nEXISTS\r\n$1\r\nh\r\n*3\r\n$3\r\nSET\r\n$1\r\ns\r\n$1\r\nx\r\n*3\r\n$4\r\nHGET\r\n$1\r\ns\r\n$1\r\na\r\n")
          exp = ":2\r\n:0\r\n$2\r\n10\r\n*4\r\n$1\r\na\r\n$2\r\n10\r\n$1\r\nb\r\n$1\r\n2\r\n:1\r\n:1\r\n:0\r\n+OK\r\n-WRONGTYPE Operation against a key holding the wrong kind of value\r\n"
        } else if tc == 22usize {
          p = copy_str(w, 0usize, "*4\r\n$5\r\nLPUSH\r\n$1\r\nl\r\n$1\r\na\r\n$1\r\nb\r\n*3\r\n$5\r\nRPUSH\r\n$1\r\nl\r\n$1\r\nc\r\n*2\r\n$4\r\nLLEN\r\n$1\r\nl\r\n*2\r\n$4\r\nLPOP\r\n$1\r\nl\r\n*2\r\n$4\r\nRPOP\r\n$1\r\nl\r\n*2\r\n$4\r\nLPOP\r\n$1\r\nl\r\n*2\r\n$4\r\nLPOP\r\n$1\r\nl\r\n*2\r\n$6\r\nEXISTS\r\n$1\r\nl\r\n")
          exp = ":2\r\n:3\r\n:3\r\n$1\r\nb\r\n$1\r\nc\r\n$1\r\na\r\n$-1\r\n:0\r\n"
        } else if tc == 23usize {
          p = copy_str(w, 0usize, "*5\r\n$4\r\nSADD\r\n$1\r\ns\r\n$1\r\nx\r\n$1\r\ny\r\n$1\r\nx\r\n*2\r\n$5\r\nSCARD\r\n$1\r\ns\r\n*3\r\n$9\r\nSISMEMBER\r\n$1\r\ns\r\n$1\r\ny\r\n*3\r\n$9\r\nSISMEMBER\r\n$1\r\ns\r\n$1\r\nz\r\n*4\r\n$4\r\nSREM\r\n$1\r\ns\r\n$1\r\nx\r\n$1\r\nz\r\n*3\r\n$4\r\nSREM\r\n$1\r\ns\r\n$1\r\ny\r\n*2\r\n$6\r\nEXISTS\r\n$1\r\ns\r\n")
          exp = ":2\r\n:2\r\n:1\r\n:0\r\n:1\r\n:1\r\n:0\r\n"
        } else if tc == 24usize {
          p = copy_str(w, 0usize, "*6\r\n$4\r\nZADD\r\n$1\r\nz\r\n$2\r\n10\r\n$5\r\ngamma\r\n$2\r\n10\r\n$5\r\nalpha\r\n*6\r\n$4\r\nZADD\r\n$1\r\nz\r\n$2\r\n10\r\n$4\r\nbeta\r\n$3\r\n5.5\r\n$4\r\nzero\r\n*4\r\n$4\r\nZADD\r\n$1\r\nz\r\n$2\r\n20\r\n$5\r\nalpha\r\n*3\r\n$6\r\nZSCORE\r\n$1\r\nz\r\n$5\r\nalpha\r\n*5\r\n$6\r\nZRANGE\r\n$1\r\nz\r\n$1\r\n0\r\n$2\r\n-1\r\n$10\r\nWITHSCORES\r\n*4\r\n$13\r\nZRANGEBYSCORE\r\n$1\r\nz\r\n$2\r\n10\r\n$2\r\n10\r\n*4\r\n$13\r\nZRANGEBYSCORE\r\n$1\r\nz\r\n$4\r\n(5.5\r\n$3\r\n(20\r\n*4\r\n$13\r\nZRANGEBYSCORE\r\n$1\r\nz\r\n$4\r\n-inf\r\n$4\r\n+inf\r\n")
          exp = ":2\r\n:2\r\n:0\r\n$2\r\n20\r\n*8\r\n$4\r\nzero\r\n$3\r\n5.5\r\n$4\r\nbeta\r\n$2\r\n10\r\n$5\r\ngamma\r\n$2\r\n10\r\n$5\r\nalpha\r\n$2\r\n20\r\n*2\r\n$4\r\nbeta\r\n$5\r\ngamma\r\n*2\r\n$4\r\nbeta\r\n$5\r\ngamma\r\n*4\r\n$4\r\nzero\r\n$4\r\nbeta\r\n$5\r\ngamma\r\n$5\r\nalpha\r\n"
        } else if tc == 25usize {
          p = copy_str(w, 0usize, "*1\r\n$4\r\nEXEC\r\n*1\r\n$7\r\nDISCARD\r\n*1\r\n$5\r\nMULTI\r\n*3\r\n$3\r\nSET\r\n$3\r\ntxk\r\n$1\r\n1\r\n*2\r\n$4\r\nINCR\r\n$3\r\ntxk\r\n*1\r\n$4\r\nEXEC\r\n*1\r\n$5\r\nMULTI\r\n*3\r\n$3\r\nSET\r\n$3\r\ntxk\r\n$3\r\n999\r\n*1\r\n$7\r\nDISCARD\r\n*2\r\n$3\r\nGET\r\n$3\r\ntxk\r\n")
          exp = "-ERR EXEC without MULTI\r\n-ERR DISCARD without MULTI\r\n+OK\r\n+QUEUED\r\n+QUEUED\r\n*2\r\n+OK\r\n:2\r\n+OK\r\n+QUEUED\r\n+OK\r\n$1\r\n2\r\n"
        } else {
          p = copy_str(w, 0usize, "*1\r\n$5\r\nMULTI\r\n*3\r\n$3\r\nSET\r\n$5\r\nnever\r\n$7\r\nwritten\r\n*2\r\n$3\r\nSET\r\n$12\r\nonly_one_arg\r\n*1\r\n$4\r\nEXEC\r\n*2\r\n$3\r\nGET\r\n$5\r\nnever\r\n")
          exp = "+OK\r\n+QUEUED\r\n-ERR wrong number of arguments\r\n-EXECABORT Transaction discarded because of previous errors.\r\n$-1\r\n"
        }
        opos[0usize] = 0usize
        let rc: i32 = run_pipeline_on_db(
          w, p, false, out, &mut opos, 32768usize, numbuf, tx_buf, tx_off, tx_len,
          pool, db_meta, k_state, k_hash, k_off, k_len, k_type, k_exp, k_voff, k_vlen, k_vcap, k_obj,
          h_head, h_tail, h_len, h_idx_state, h_idx_hash, h_idx_node,
          hn_hid, hn_foff, hn_flen, hn_voff, hn_vlen, hn_vcap, hn_prev, hn_next,
          l_head, l_tail, l_len, ln_voff, ln_vlen, ln_vcap, ln_prev, ln_next,
          s_len, s_idx_state, s_idx_hash, s_idx_node, sn_sid, sn_moff, sn_mlen,
          z_len, z_score, z_moff, z_mlen, aof_buf,
          n_kind, n_int, n_off, n_len, n_first, n_next, n_count, pmeta, aoff, alen, qaoff, qalen
        )
        if tc == 20usize {
          if rc == RESP_OK && db_meta[1usize] == 1i64 {
            cdig = fnv_u64(fnv_slice(FNV_OFFSET, out, 0usize, opos[0usize]), db_meta[1usize] as u64)
          }
        } else {
          let el: usize = copy_str(out2, 0usize, exp)
          if rc == RESP_OK && opos[0usize] == el && bytes_eq(out, 0usize, opos[0usize], out2, 0usize, el) {
            cdig = fnv_slice(FNV_OFFSET, out, 0usize, opos[0usize])
          }
        }
      } else {
        // Cases 27..29 share ONE run_pipeline_on_db call site and ONE aof_replay_buf call site
        let mut p: usize = 0usize
        let mut qp: usize = 0usize
        let mut rc1: i32 = RESP_OK
        let mut rc2: i32 = RESP_OK
        let mut qdig2: u64 = 0u64
        let mut rc_torn: i32 = RESP_OK
        let mut rc_crc: i32 = RESP_OK
        if tc == 27usize {
          db_init(db_meta, k_state, h_idx_state, s_idx_state, h_head, h_tail, h_len, l_head, l_tail, l_len, s_len, z_len)
          let _ai: i32 = aof_init_buf(aof_buf, db_meta, 65536usize)
          p = copy_str(w, 0usize, "*3\r\n$3\r\nSET\r\n$2\r\nak\r\n$2\r\nav\r\n*3\r\n$6\r\nINCRBY\r\n$2\r\nac\r\n$1\r\n7\r\n*4\r\n$4\r\nHSET\r\n$2\r\nah\r\n$1\r\nf\r\n$1\r\n9\r\n*4\r\n$4\r\nZADD\r\n$2\r\naz\r\n$3\r\n3.5\r\n$2\r\nm1\r\n")
          qp = copy_str(w, p, "*2\r\n$3\r\nGET\r\n$2\r\nak\r\n*2\r\n$3\r\nGET\r\n$2\r\nac\r\n*3\r\n$4\r\nHGET\r\n$2\r\nah\r\n$1\r\nf\r\n*3\r\n$6\r\nZSCORE\r\n$2\r\naz\r\n$2\r\nm1\r\n")
        }
        let mut step: usize = 0usize
        let max_steps: usize = if tc == 27usize { 4usize } else if tc == 28usize { 2usize } else { 1usize }
        while step < max_steps {
          let is_pipe: bool = tc == 27usize && (step == 0usize || step == 1usize || step == 3usize)
          let is_replay: bool = (tc == 27usize && step == 2usize) || tc >= 28usize
          if is_pipe {
            let cur_len: usize = if step == 0usize { p } else { qp }
            if step == 1usize {
              let mut qi: usize = 0usize
              while qi < qp { w[qi] = w[p + qi]; qi = qi + 1usize }
            }
            opos[0usize] = 0usize
            let prc: i32 = run_pipeline_on_db(
              w, cur_len, step == 0usize, out, &mut opos, 32768usize, numbuf, tx_buf, tx_off, tx_len,
              pool, db_meta, k_state, k_hash, k_off, k_len, k_type, k_exp, k_voff, k_vlen, k_vcap, k_obj,
              h_head, h_tail, h_len, h_idx_state, h_idx_hash, h_idx_node,
              hn_hid, hn_foff, hn_flen, hn_voff, hn_vlen, hn_vcap, hn_prev, hn_next,
              l_head, l_tail, l_len, ln_voff, ln_vlen, ln_vcap, ln_prev, ln_next,
              s_len, s_idx_state, s_idx_hash, s_idx_node, sn_sid, sn_moff, sn_mlen,
              z_len, z_score, z_moff, z_mlen, aof_buf,
              n_kind, n_int, n_off, n_len, n_first, n_next, n_count, pmeta, aoff, alen, qaoff, qalen
            )
            if step == 0usize {
              rc1 = prc
              saved_aof_len = db_meta[17usize] as usize
            } else if step == 1usize {
              saved_query_dig = fnv_slice(FNV_OFFSET, out, 0usize, opos[0usize])
            } else {
              qdig2 = fnv_slice(FNV_OFFSET, out, 0usize, opos[0usize])
            }
          }
          if is_replay {
            let mut rlen: usize = saved_aof_len
            let mut rtrunc: bool = false
            if tc == 28usize {
              if step == 0usize {
                rlen = saved_aof_len - 3usize
              } else {
                aof_buf[saved_aof_len - 5usize] = aof_buf[saved_aof_len - 5usize] ^ 1u8
                rlen = saved_aof_len
              }
            } else if tc == 29usize {
              rlen = saved_aof_len - 3usize
              rtrunc = true
            }
            db_init(db_meta, k_state, h_idx_state, s_idx_state, h_head, h_tail, h_len, l_head, l_tail, l_len, s_len, z_len)
            let rrc: i32 = aof_replay_buf(
              aof_buf, rlen, rtrunc, &mut aof_info, out2, 32768usize, numbuf, tx_buf, tx_off, tx_len,
              pool, db_meta, k_state, k_hash, k_off, k_len, k_type, k_exp, k_voff, k_vlen, k_vcap, k_obj,
              h_head, h_tail, h_len, h_idx_state, h_idx_hash, h_idx_node,
              hn_hid, hn_foff, hn_flen, hn_voff, hn_vlen, hn_vcap, hn_prev, hn_next,
              l_head, l_tail, l_len, ln_voff, ln_vlen, ln_vcap, ln_prev, ln_next,
              s_len, s_idx_state, s_idx_hash, s_idx_node, sn_sid, sn_moff, sn_mlen,
              z_len, z_score, z_moff, z_mlen, stage,
              n_kind, n_int, n_off, n_len, n_first, n_next, n_count, pmeta, aoff, alen, qaoff, qalen
            )
            if tc == 27usize {
              rc2 = rrc
            } else if tc == 28usize {
              if step == 0usize {
                rc_torn = rrc
              } else {
                rc_crc = rrc
                aof_buf[saved_aof_len - 5usize] = aof_buf[saved_aof_len - 5usize] ^ 1u8
              }
            } else {
              if rrc == RESP_OK && aof_info[0usize] == 3u64 && aof_info[1usize] > 0u64 {
                cdig = fnv_u64(fnv_u64(FNV_OFFSET, aof_info[0usize]), aof_info[1usize])
              }
            }
          }
          step = step + 1usize
        }
        if tc == 27usize {
          if rc1 == RESP_OK && rc2 == RESP_OK && aof_info[0usize] == 4u64 && qdig2 == saved_query_dig {
            cdig = fnv_u64(qdig2, aof_info[0usize])
          }
        } else if tc == 28usize {
          if rc_torn == ERR_AOF_TORN && rc_crc == ERR_AOF_CRC {
            cdig = fnv_u64(fnv_u64(FNV_OFFSET, (rc_torn as i64) as u64), (rc_crc as i64) as u64)
          }
        }
      }

      if cdig == 0u64 {
        stderr_str("phase_resp selftest FAIL case=")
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
    stdout_str(" cases=30 pass="); stdout_u64(pass as u64)
    stdout_str(" digest="); stdout_hex_u64(overall)
    stdout_str("\n")
    0i32
  }
}

// ============================================================================
// 8. CLI Entry Point
// ============================================================================

fn print_help(color: bool) -> () {
  stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;34;211;238m")
  stdout_str("phase_resp"); stdout_esc(color, "[0m")
  stdout_str(" - Pure-Phase Zero-Unsafe Redis RESP2/RESP3 Codec, Engine & AOF Replay\n")
  stdout_str("Usage:\n")
  stdout_str("  phase_resp selftest   [--dump] [--no-color]\n")
  stdout_str("  phase_resp decode     [--no-color] <file.resp>\n")
  stdout_str("  phase_resp roundtrip  [--no-color] <file.resp>\n")
  stdout_str("  phase_resp exec       [--aof <file.aof>] [--no-color] <file.resp>\n")
  stdout_str("  phase_resp --aof-replay <file.aof> [--aof-truncate-torn] [--no-color]\n")
  stdout_str("  phase_resp bench      [--commands 1000000] [--jobs 1|15] [--no-color]\n")
}

fn main() -> i32 {
  region mr {
    let mut color: bool = !has_no_color_env()
    let mut want_help: bool = false
    let mut dump: bool = false
    let mut aof_truncate_torn: bool = false
    let mut commands: usize = 1000000usize
    let mut jobs: usize = 1usize

    let mut cmd = alloc<u8>(64usize) in mr
    let mut cmd_len: usize = 0usize
    let mut pos_arg = alloc<u8>(4096usize) in mr
    let mut pos_len: usize = 0usize
    let mut has_pos: bool = false
    let mut aof_path = alloc<u8>(4096usize) in mr
    let mut has_aof: bool = false
    let mut replay_mode: bool = false
    let mut tmp = alloc<u8>(4096usize) in mr

    let argc_i: i64 = cli_arg_count()
    let argc: usize = if argc_i < 0i64 { 0usize } else { argc_i as usize }
    let mut ai: usize = 1usize
    while ai < argc {
      let nr: i64 = cli_arg_bytes(ai, tmp)
      let n: usize = if nr < 0i64 { 0usize } else { nr as usize }
      if arg_eq(tmp, n, "--help") || arg_eq(tmp, n, "-h") {
        want_help = true
      } else if arg_eq(tmp, n, "--no-color") {
        color = false
      } else if arg_eq(tmp, n, "--dump") {
        dump = true
      } else if arg_eq(tmp, n, "--aof-truncate-torn") {
        aof_truncate_torn = true
      } else if arg_eq(tmp, n, "--aof-replay") {
        if ai + 1usize >= argc { stderr_str("phase_resp: --aof-replay requires a file path\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, tmp)
        let vnu: usize = if vn < 0i64 { 0usize } else { vn as usize }
        if vnu == 0usize || vnu >= 4095usize { stderr_str("phase_resp: invalid --aof-replay path\n"); return 2i32 }
        pos_len = copy_bytes(pos_arg, 0usize, tmp, 0usize, vnu)
        pos_arg[pos_len] = 0u8
        has_pos = true
        replay_mode = true
      } else if arg_eq(tmp, n, "--aof") {
        if ai + 1usize >= argc { stderr_str("phase_resp: --aof requires a file path\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, tmp)
        let vnu: usize = if vn < 0i64 { 0usize } else { vn as usize }
        if vnu == 0usize || vnu >= 4095usize { stderr_str("phase_resp: invalid --aof path\n"); return 2i32 }
        let al: usize = copy_bytes(aof_path, 0usize, tmp, 0usize, vnu)
        aof_path[al] = 0u8
        has_aof = true
      } else if arg_eq(tmp, n, "--commands") {
        if ai + 1usize >= argc { stderr_str("phase_resp: --commands requires a number\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, tmp)
        let vnu: usize = if vn < 0i64 { 0usize } else { vn as usize }
        let pv: i64 = parse_u64_arg(tmp, vnu)
        if pv < 1600i64 { stderr_str("phase_resp: invalid --commands\n"); return 2i32 }
        commands = pv as usize
      } else if arg_eq(tmp, n, "--jobs") {
        if ai + 1usize >= argc { stderr_str("phase_resp: --jobs requires a number\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, tmp)
        let vnu: usize = if vn < 0i64 { 0usize } else { vn as usize }
        let pv: i64 = parse_u64_arg(tmp, vnu)
        if pv < 1i64 { stderr_str("phase_resp: invalid --jobs\n"); return 2i32 }
        jobs = pv as usize
      } else if n > 0usize && tmp[0usize] == 45u8 {
        stderr_str("phase_resp: unknown flag\n")
        return 2i32
      } else if cmd_len == 0usize {
        if n > 63usize { stderr_str("phase_resp: unknown command\n"); return 2i32 }
        cmd_len = copy_bytes(cmd, 0usize, tmp, 0usize, n)
      } else if !has_pos {
        if n >= 4095usize { stderr_str("phase_resp: path too long\n"); return 2i32 }
        pos_len = copy_bytes(pos_arg, 0usize, tmp, 0usize, n)
        pos_arg[pos_len] = 0u8
        has_pos = true
      } else {
        stderr_str("phase_resp: unexpected positional argument\n")
        return 2i32
      }
      ai = ai + 1usize
    }

    if want_help || (cmd_len == 0usize && !replay_mode) {
      print_help(color)
      return 0i32
    }
    if arg_eq(cmd, cmd_len, "selftest") || arg_eq(cmd, cmd_len, "parity") {
      return run_selftest(color, dump)
    }
    if arg_eq(cmd, cmd_len, "bench") {
      return run_bench(commands, jobs, color)
    }
    let is_replay: bool = replay_mode || arg_eq(cmd, cmd_len, "aof-replay")
    let is_exec: bool = arg_eq(cmd, cmd_len, "exec")
    if is_replay || is_exec {
      if !has_pos { stderr_str(if is_replay { "phase_resp: AOF file path required\n" } else { "phase_resp: file path required\n" }); return 2i32 }
      let mut in_buf = alloc<u8>(524288usize) in mr
      let rl: i64 = read_file_all(pos_arg, in_buf, 524288usize)
      if rl < 0i64 { stderr_str(if is_replay { "phase_resp: failed to read AOF file\n" } else { "phase_resp: failed to read file\n" }); return 1i32 }

      let out_cap: usize = if is_replay { 65536usize } else { 524288usize }
      let mut out = alloc<u8>(out_cap) in mr
      let mut numbuf = alloc<u8>(64usize) in mr
      let aof_cap: usize = if is_exec && has_aof { 524288usize } else { 16usize }
      let mut aof_buf = alloc<u8>(aof_cap) in mr
      let mut tx_buf = alloc<u8>(TX_BUF_CAP) in mr
      let mut tx_off = alloc<usize>(TX_MAX_CMDS) in mr
      let mut tx_len = alloc<usize>(TX_MAX_CMDS) in mr
      let mut n_kind = alloc<u8>(AST_NODES_CAP) in mr
      let mut n_int = alloc<i64>(AST_NODES_CAP) in mr
      let mut n_off = alloc<usize>(AST_NODES_CAP) in mr
      let mut n_len = alloc<usize>(AST_NODES_CAP) in mr
      let mut n_first = alloc<i32>(AST_NODES_CAP) in mr
      let mut n_next = alloc<i32>(AST_NODES_CAP) in mr
      let mut n_count = alloc<usize>(AST_NODES_CAP) in mr
      let mut pmeta = alloc<usize>(4usize) in mr
      let mut aoff = alloc<usize>(64usize) in mr
      let mut alen = alloc<usize>(64usize) in mr
      let mut qaoff = alloc<usize>(64usize) in mr
      let mut qalen = alloc<usize>(64usize) in mr

      let mut pool = alloc<u8>(STR_POOL_CAP) in mr
      let mut db_meta = alloc<i64>(24usize) in mr
      let mut k_state = alloc<u8>(HT_CAP) in mr
      let mut k_hash = alloc<u64>(HT_CAP) in mr
      let mut k_off = alloc<usize>(HT_CAP) in mr
      let mut k_len = alloc<usize>(HT_CAP) in mr
      let mut k_type = alloc<u8>(HT_CAP) in mr
      let mut k_exp = alloc<i64>(HT_CAP) in mr
      let mut k_voff = alloc<usize>(HT_CAP) in mr
      let mut k_vlen = alloc<usize>(HT_CAP) in mr
      let mut k_vcap = alloc<usize>(HT_CAP) in mr
      let mut k_obj = alloc<usize>(HT_CAP) in mr
      let mut h_head = alloc<i32>(MAX_HASHES) in mr
      let mut h_tail = alloc<i32>(MAX_HASHES) in mr
      let mut h_len = alloc<usize>(MAX_HASHES) in mr
      let mut h_idx_state = alloc<u8>(HASH_IDX_CAP) in mr
      let mut h_idx_hash = alloc<u64>(HASH_IDX_CAP) in mr
      let mut h_idx_node = alloc<usize>(HASH_IDX_CAP) in mr
      let mut hn_hid = alloc<usize>(HASH_NODE_CAP) in mr
      let mut hn_foff = alloc<usize>(HASH_NODE_CAP) in mr
      let mut hn_flen = alloc<usize>(HASH_NODE_CAP) in mr
      let mut hn_voff = alloc<usize>(HASH_NODE_CAP) in mr
      let mut hn_vlen = alloc<usize>(HASH_NODE_CAP) in mr
      let mut hn_vcap = alloc<usize>(HASH_NODE_CAP) in mr
      let mut hn_prev = alloc<i32>(HASH_NODE_CAP) in mr
      let mut hn_next = alloc<i32>(HASH_NODE_CAP) in mr
      let mut l_head = alloc<i32>(MAX_LISTS) in mr
      let mut l_tail = alloc<i32>(MAX_LISTS) in mr
      let mut l_len = alloc<usize>(MAX_LISTS) in mr
      let mut ln_voff = alloc<usize>(LIST_NODE_CAP) in mr
      let mut ln_vlen = alloc<usize>(LIST_NODE_CAP) in mr
      let mut ln_vcap = alloc<usize>(LIST_NODE_CAP) in mr
      let mut ln_prev = alloc<i32>(LIST_NODE_CAP) in mr
      let mut ln_next = alloc<i32>(LIST_NODE_CAP) in mr
      let mut s_len = alloc<usize>(MAX_SETS) in mr
      let mut s_idx_state = alloc<u8>(SET_IDX_CAP) in mr
      let mut s_idx_hash = alloc<u64>(SET_IDX_CAP) in mr
      let mut s_idx_node = alloc<usize>(SET_IDX_CAP) in mr
      let mut sn_sid = alloc<usize>(SET_NODE_CAP) in mr
      let mut sn_moff = alloc<usize>(SET_NODE_CAP) in mr
      let mut sn_mlen = alloc<usize>(SET_NODE_CAP) in mr
      let mut z_len = alloc<usize>(MAX_ZSETS) in mr
      let mut z_score = alloc<f64>(ZSET_TOTAL_CAP) in mr
      let mut z_moff = alloc<usize>(ZSET_TOTAL_CAP) in mr
      let mut z_mlen = alloc<usize>(ZSET_TOTAL_CAP) in mr

      db_init(db_meta, k_state, h_idx_state, s_idx_state, h_head, h_tail, h_len, l_head, l_tail, l_len, s_len, z_len)
      if is_replay {
        let mut info: [u64; 4] = [0u64, 0u64, 0u64, 0u64]
        let rc: i32 = aof_replay_buf(
          in_buf, rl as usize, aof_truncate_torn, &mut info, out, out_cap, numbuf, tx_buf, tx_off, tx_len,
          pool, db_meta, k_state, k_hash, k_off, k_len, k_type, k_exp, k_voff, k_vlen, k_vcap, k_obj,
          h_head, h_tail, h_len, h_idx_state, h_idx_hash, h_idx_node,
          hn_hid, hn_foff, hn_flen, hn_voff, hn_vlen, hn_vcap, hn_prev, hn_next,
          l_head, l_tail, l_len, ln_voff, ln_vlen, ln_vcap, ln_prev, ln_next,
          s_len, s_idx_state, s_idx_hash, s_idx_node, sn_sid, sn_moff, sn_mlen,
          z_len, z_score, z_moff, z_mlen, aof_buf,
          n_kind, n_int, n_off, n_len, n_first, n_next, n_count, pmeta, aoff, alen, qaoff, qalen
        )
        if rc != RESP_OK {
          stderr_str("phase_resp: AOF REJECTED ")
          stderr_str(err_name(rc))
          stderr_str("\n")
          return 1i32
        }
        if aof_truncate_torn && info[1usize] > 0u64 {
          let trc: i32 = truncate_file_to(pos_arg, info[2usize] as usize)
          if trc != RESP_OK {
            stderr_str("phase_resp: failed to truncate torn AOF tail\n")
            return 1i32
          }
        }
        stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;34;211;238m")
        stdout_str("AOF REPLAY OK"); stdout_esc(color, "[0m")
        stdout_str(" records="); stdout_u64(info[0usize])
        stdout_str(" keys="); stdout_u64(db_meta[1usize] as u64)
        stdout_str(" truncated="); stdout_u64(info[1usize])
        stdout_str(" digest="); stdout_hex_u64(info[3usize])
        stdout_str("\n")
        return 0i32
      }
      if has_aof {
        let _ai: i32 = aof_init_buf(aof_buf, db_meta, aof_cap)
      }
      let mut opos: [usize; 1] = [0usize]
      let rc: i32 = run_pipeline_on_db(
        in_buf, rl as usize, has_aof, out, &mut opos, out_cap, numbuf, tx_buf, tx_off, tx_len,
        pool, db_meta, k_state, k_hash, k_off, k_len, k_type, k_exp, k_voff, k_vlen, k_vcap, k_obj,
        h_head, h_tail, h_len, h_idx_state, h_idx_hash, h_idx_node,
        hn_hid, hn_foff, hn_flen, hn_voff, hn_vlen, hn_vcap, hn_prev, hn_next,
        l_head, l_tail, l_len, ln_voff, ln_vlen, ln_vcap, ln_prev, ln_next,
        s_len, s_idx_state, s_idx_hash, s_idx_node, sn_sid, sn_moff, sn_mlen,
        z_len, z_score, z_moff, z_mlen, aof_buf,
        n_kind, n_int, n_off, n_len, n_first, n_next, n_count, pmeta, aoff, alen, qaoff, qalen
      )
      if rc != RESP_OK {
        stderr_str("phase_resp: EXEC REJECTED ")
        stderr_str(err_name(rc))
        stderr_str("\n")
        return 1i32
      }
      if has_aof {
        let wrc: i32 = write_file_all(aof_path, aof_buf, db_meta[17usize] as usize)
        if wrc != RESP_OK {
          stderr_str("phase_resp: failed to write AOF file\n")
          return 1i32
        }
      }
      stdout_slice(out, 0usize, opos[0usize])
      return 0i32
    }

    if arg_eq(cmd, cmd_len, "decode") || arg_eq(cmd, cmd_len, "roundtrip") {
      if !has_pos { stderr_str("phase_resp: file path required\n"); return 2i32 }
      let mut in_buf = alloc<u8>(524288usize) in mr
      let rl: i64 = read_file_all(pos_arg, in_buf, 524288usize)
      if rl < 0i64 { stderr_str("phase_resp: failed to read file\n"); return 1i32 }
      let rlu: usize = rl as usize

      let mut stage = alloc<u8>(524288usize) in mr
      let mut out = alloc<u8>(524288usize) in mr
      let mut n_kind = alloc<u8>(AST_NODES_CAP) in mr
      let mut n_int = alloc<i64>(AST_NODES_CAP) in mr
      let mut n_off = alloc<usize>(AST_NODES_CAP) in mr
      let mut n_len = alloc<usize>(AST_NODES_CAP) in mr
      let mut n_first = alloc<i32>(AST_NODES_CAP) in mr
      let mut n_next = alloc<i32>(AST_NODES_CAP) in mr
      let mut n_count = alloc<usize>(AST_NODES_CAP) in mr
      let mut pmeta = alloc<usize>(4usize) in mr

      if arg_eq(cmd, cmd_len, "decode") {
        let mut stats: [u64; 2] = [0u64, 0u64]
        let rc: i32 = resp_stream_decode_chunked(
          in_buf, rlu, 4096usize, stage, 524288usize,
          n_kind, n_int, n_off, n_len, n_first, n_next, n_count, pmeta, &mut stats
        )
        if rc != RESP_OK {
          stderr_str("phase_resp: REJECTED ")
          stderr_str(err_name(rc))
          stderr_str("\n")
          return 1i32
        }
        stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;34;211;238m")
        stdout_str("DECODE OK"); stdout_esc(color, "[0m")
        stdout_str(" frames="); stdout_u64(stats[0usize])
        stdout_str(" digest="); stdout_hex_u64(stats[1usize])
        stdout_str("\n")
        return 0i32
      }

      // roundtrip
      let mut pos: usize = 0usize
      let mut opos: usize = 0usize
      while pos < rlu {
        pmeta[0usize] = 0usize
        let rc: i32 = resp_parse_node(
          in_buf, pos, rlu, 0usize,
          n_kind, n_int, n_off, n_len, n_first, n_next, n_count, pmeta
        )
        if rc == RESP_INCOMPLETE {
          stderr_str("phase_resp: REJECTED ERR_TRUNCATED\n")
          return 1i32
        }
        if rc != RESP_OK {
          stderr_str("phase_resp: REJECTED ")
          stderr_str(err_name(rc))
          stderr_str("\n")
          return 1i32
        }
        let np: i32 = resp_serialize_node(
          pmeta[1usize], in_buf, n_kind, n_int, n_off, n_len, n_first, n_next, n_count, out, opos, 524288usize
        )
        if np < 0i32 {
          stderr_str("phase_resp: REJECTED ")
          stderr_str(err_name(np))
          stderr_str("\n")
          return 1i32
        }
        opos = np as usize
        pos = pmeta[2usize]
      }
      stdout_slice(out, 0usize, opos)
      return 0i32
    }

    stderr_str("phase_resp: unknown command (try --help)\n")
    2i32
  }
}
