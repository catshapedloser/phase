// LZ4 frame and legacy block streams, with a bounded whole-file API.
// Fast keeps the input word and position in each hash slot. HC uses
// contiguous match lists in rolling windows of up to 65535 positions.
// Both support independent and linked LZ4 blocks, with optional dictionaries.
// Linked blocks decode in order. Independent blocks can run in parallel.
//
// The codec, xxHash-32, PNG and DEFLATE are native Phase. The CLI still
// uses phasec, the Phase runtime, clang and macOS libSystem for file I/O,
// environment variables, time and parallel dispatch.

use std::fs::{
  open_ro, open_rw, creat_file, lseek_fd, read_fd_range, write_fd_range, close_fd,
  lstat_full_fields, fstat_full_fields, lstat_atime_nsec, fstat_atime_nsec,
  lstat_mtime_nsec, fstat_mtime_nsec, mkstemp_path, unlink_path, rename_path,
  link_path, ftruncate_fd, fchmod_fd, utimens_fd
};
use std::dir::{dir_fdopen, dir_next_entry, dir_close};
use std::env::{env_is_nonempty, env_get_bytes};
use std::proc::fd_is_tty;

fn lz_isatty(fd: i32) -> i32 { if fd_is_tty(fd) { 1i32 } else { 0i32 } }

fn lz_cstr_len(p: &[u8]) -> usize {
  let mut i: usize = 0usize
  while i < p.len() && p[i] != 0u8 { i = i + 1usize }
  i
}

fn lz_put_u32_le(out: &mut [u8], off: usize, v: u32) {
  if off + 4usize > out.len() { return }
  out[off] = (v & 255u32) as u8
  out[off + 1usize] = ((v >> 8u32) & 255u32) as u8
  out[off + 2usize] = ((v >> 16u32) & 255u32) as u8
  out[off + 3usize] = ((v >> 24u32) & 255u32) as u8
}

fn lz_put_u64_le(out: &mut [u8], off: usize, v: u64) {
  if off + 8usize > out.len() { return }
  for i in 0usize..8usize {
    out[off + i] = ((v >> ((i as u64) * 8u64)) & 255u64) as u8
  }
}

fn lz_fill_stat_buf(f: &[u64], ansec: i64, mnsec: i64, out: &mut [u8]) -> i32 {
  if f.len() < 15usize || ansec < 0i64 || mnsec < 0i64 || out.len() < 144usize {
    return -1i32
  }
  lz_put_u32_le(out, 0usize, f[0usize] as u32)
  lz_put_u32_le(out, 4usize, f[1usize] as u32)
  lz_put_u64_le(out, 8usize, f[3usize])
  lz_put_u64_le(out, 32usize, f[7usize])
  lz_put_u64_le(out, 40usize, ansec as u64)
  lz_put_u64_le(out, 48usize, f[8usize])
  lz_put_u64_le(out, 56usize, mnsec as u64)
  lz_put_u64_le(out, 96usize, f[11usize])
  0i32
}

fn lz_lstat_cstr(path: &[u8], out: &mut [u8]) -> i32 {
  let n: usize = lz_cstr_len(path)
  if n == 0usize { return -1i32 }
  let mut f = tensor<u64>[15usize](0u64)
  if lstat_full_fields(&path[0usize..n], f.as_flat_mut()) != 0i32 { return -1i32 }
  let an: i64 = lstat_atime_nsec(&path[0usize..n])
  let mn: i64 = lstat_mtime_nsec(&path[0usize..n])
  lz_fill_stat_buf(f.as_flat(), an, mn, out)
}

fn lz_fstat_fd(fd: i32, out: &mut [u8]) -> i32 {
  let mut f = tensor<u64>[15usize](0u64)
  if fstat_full_fields(fd, f.as_flat_mut()) != 0i32 { return -1i32 }
  let an: i64 = fstat_atime_nsec(fd)
  let mn: i64 = fstat_mtime_nsec(fd)
  lz_fill_stat_buf(f.as_flat(), an, mn, out)
}

// ============================================================================
// 1. Constants & Fail-Closed Error Codes
// ============================================================================

const LZ4_OK: i32 = 0i32
const ERR_IO: i32 = -1i32
const ERR_BAD_MAGIC: i32 = -2i32
const ERR_BAD_HEADER: i32 = -3i32
const ERR_BAD_HC: i32 = -4i32
const ERR_TRUNCATED: i32 = -5i32
const ERR_BAD_OFFSET: i32 = -6i32
const ERR_OOB_MATCH: i32 = -7i32
const ERR_MISSING_ENDMARK: i32 = -8i32
const ERR_BAD_CHECKSUM: i32 = -9i32
const ERR_TRAILING_GARBAGE: i32 = -10i32
const ERR_BOMB_CAP: i32 = -11i32
const ERR_DST_FULL: i32 = -12i32
const ERR_BAD_CLI: i32 = -13i32
const ERR_BAD_BLOCK: i32 = -14i32

const LZ4F_MAGIC: u32 = 0x184D2204u32
const LZ4_UNCOMPRESSED_FLAG: u32 = 0x80000000u32
const LZ4_BLOCK_SIZE_MASK: u32 = 0x7FFFFFFFu32

const XXH_P1: u32 = 2654435761u32
const XXH_P2: u32 = 2246822519u32
const XXH_P3: u32 = 3266489917u32
const XXH_P4: u32 = 668265263u32
const XXH_P5: u32 = 374761393u32

const FAST_HASH_LOG: u32 = 12u32
const FAST_HASH_SIZE: usize = 4096usize
const STREAM_HASH_SIZE: usize = 8192usize
const HC_HASH_LOG: u32 = 14u32
const HC_HASH_SIZE: usize = 16384usize
const HC_CHAIN_SIZE: usize = 65536usize
const MAX_DISTANCE: usize = 65535usize
const MFLIMIT: usize = 12usize
const LAST_LITERALS: usize = 5usize
const MIN_MATCH: usize = 4usize

const DEFAULT_MAX_OUT: usize = 134217728usize
const MAX_FILE_IN: usize = 67108864usize

const FNV_OFFSET: u64 = 14695981039346656037u64
const FNV_PRIME: u64 = 1099511628211u64

fn err_name(code: i32) -> str {
  let names = [
    "OK", "ERR_IO", "ERR_BAD_MAGIC", "ERR_BAD_HEADER", "ERR_BAD_HC",
    "ERR_TRUNCATED", "ERR_BAD_OFFSET", "ERR_OOB_MATCH", "ERR_MISSING_ENDMARK",
    "ERR_BAD_CHECKSUM", "ERR_TRAILING_GARBAGE", "ERR_BOMB_CAP",
    "ERR_DST_FULL", "ERR_BAD_CLI", "ERR_BAD_BLOCK"
  ]
  if code == 0i32 { return names[0usize] }
  let idx: i32 = 0i32 - code
  if idx >= 1i32 && idx <= 14i32 { return names[idx as usize] }
  "ERR_UNKNOWN"
}

// ============================================================================
// 2. Low-Level Byte, Formatting, FNV-1a, Copy & File I/O Helpers
// ============================================================================

fn read_u64_le(buf: &[u8], off: usize) -> u64 {
  let lo: u64 = load_le32(buf, off) as u64
  let hi: u64 = load_le32(buf, off + 4usize) as u64
  lo | (hi << 32u64)
}

fn write_u64_le(buf: &mut [u8], off: usize, v: u64) -> () {
  store_le32(buf, off, (v & 0xFFFFFFFFu64) as u32)
  store_le32(buf, off + 4usize, ((v >> 32u64) & 0xFFFFFFFFu64) as u32)
}

fn write_u32_be(b: &mut [u8], o: usize, v: u32) -> () {
  let o1: usize = o + 1usize
  let o2: usize = o + 2usize
  let o3: usize = o + 3usize
  if o >= b.len() || o1 >= b.len() || o2 >= b.len() || o3 >= b.len() { return }
  b[o] = ((v >> 24u32) & 255u32) as u8
  b[o1] = ((v >> 16u32) & 255u32) as u8
  b[o2] = ((v >> 8u32) & 255u32) as u8
  b[o3] = (v & 255u32) as u8
}

fn fnv1a_slice(h0: u64, buf: &[u8], len: usize) -> u64
  requires buf.len() >= len
{
  let mut h: u64 = h0
  for i in 0usize..len {
    h = wrapping_mul(h ^ (buf[i] as u64), FNV_PRIME)
  }
  h
}

fn fnv1a_bytes(h0: u64, buf: &[u8], off: usize, len: usize) -> u64 {
  if len == 0usize || off > buf.len || len > buf.len - off { return h0 }
  let sub: &[u8] = &buf[off..(off + len)]
  if sub.len() >= len { fnv1a_slice(h0, sub, len) } else { h0 }
}

fn fnv1a_u64(h0: u64, v: u64) -> u64 {
  let mut h: u64 = h0
  for i in 0usize..8usize {
    let sh: u64 = (i as u64) * 8u64
    h = wrapping_mul(h ^ ((v >> sh) & 255u64), FNV_PRIME)
  }
  h
}

fn copy_span(dst: &mut [u8], src: &[u8], len: usize) -> ()
  requires dst.len() >= len && src.len() >= len
{
  for i in 0usize..len { dst[i] = src[i] }
}

fn copy_bytes_fast(dst: &mut [u8], doff: usize, src: &[u8], soff: usize, len: usize) -> () {
  if len == 0usize { return }
  if doff > dst.len || len > dst.len - doff || soff > src.len || len > src.len - soff { return }
  let dsub: &mut [u8] = &mut dst[doff..(doff + len)]
  let ssub: &[u8] = &src[soff..(soff + len)]
  if dsub.len() >= len && ssub.len() >= len {
    copy_span(dsub, ssub, len)
  }
}

fn fill_span(dst: &mut [u8], val: u8, len: usize) -> ()
  requires dst.len() >= len
{
  for i in 0usize..len { dst[i] = val }
}

fn fill_bytes_fast(dst: &mut [u8], doff: usize, val: u8, len: usize) -> () {
  if len == 0usize { return }
  if doff > dst.len || len > dst.len - doff { return }
  let dsub: &mut [u8] = &mut dst[doff..(doff + len)]
  if dsub.len() >= len {
    fill_span(dsub, val, len)
  }
}

fn bytes_eq_fast(a: &[u8], aoff: usize, b: &[u8], boff: usize, len: usize) -> bool {
  let mut i: usize = 0usize
  while i + 4usize <= len {
    if load_le32(a, aoff + i) != load_le32(b, boff + i) { return false }
    i = i + 4usize
  }
  while i < len {
    if a[aoff + i] != b[boff + i] { return false }
    i = i + 1usize
  }
  true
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

fn append_u64_dec(buf: &mut [u8], pos: usize, v: u64) -> usize {
  if pos >= buf.len { return pos }
  if v == 0u64 {
    buf[pos] = 48u8
    return pos + 1usize
  }
  region _r {
    let mut tmp = alloc<u8>(24usize) in _r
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
}

fn append_fixed2(buf: &mut [u8], pos: usize, scaled100: u64) -> usize {
  let mut p: usize = append_u64_dec(buf, pos, scaled100 / 100u64)
  p = append_str(buf, p, ".")
  let frac: u64 = scaled100 % 100u64
  if frac < 10u64 { p = append_str(buf, p, "0") }
  append_u64_dec(buf, p, frac)
}

fn hex_nibble(v: u8) -> u8 {
  let x: u8 = v & 15u8
  if x < 10u8 { 48u8 + x } else { 87u8 + x }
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

// All numeric options require a positive value. Return zero for an
// invalid digit, overflow or an argument that filled the entire buffer
// (the CLI may have truncated it).
fn positive_arg(idx: usize, buf: &mut [u8]) -> usize {
  let len = arg_get(idx, buf)
  if len >= buf.len { return 0usize }
  let mut value = 0usize
  for i in 0usize..len {
    let c = buf[i]
    if c < 48u8 || c > 57u8 { return 0usize }
    let digit = (c - 48u8) as usize
    if value > 1844674407370955161usize || (value == 1844674407370955161usize && digit > 5usize) {
      return 0usize
    }
    value = value * 10usize + digit
  }
  value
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
    copy_bytes_fast(ob, p, line, 0usize, len)
    p = p + len
    if !no_color {
      ob[p] = 27u8; p = p + 1usize
      p = append_str(ob, p, "[0m")
    }
    ob[p] = 10u8; p = p + 1usize
    let _ = write_stdout_bytes(&ob[0usize..p])
  }
}

fn emit_err_msg(code: i32, detail: str) -> () {
  region _r {
    let mut eb = alloc<u8>(256usize) in _r
    let mut p: usize = append_str(eb, 0usize, "error: ")
    p = append_str(eb, p, err_name(code))
    p = append_str(eb, p, ": ")
    p = append_str(eb, p, detail)
    eb[p] = 10u8; p = p + 1usize
    let _ = write_stderr_bytes(&eb[0usize..p])
  }
}

fn read_file_all(path: &[u8], plen: usize, out: &mut [u8], max_len: usize) -> i64 {
  if plen == 0usize || plen > 1000usize { return -1i64 }
  region _r {
    let fd: i32 = open_ro(&path[0usize..plen])
    if fd < 0i32 { return -1i64 }
    let fsz: i64 = lseek_fd(fd, 0i64, 2i32)
    if fsz < 0i64 || (fsz as usize) > max_len || (fsz as usize) > out.len || lseek_fd(fd, 0i64, 0i32) != 0i64 {
      let _ = close_fd(fd)
      return -1i64
    }
    let need: usize = fsz as usize
    let mut total: usize = 0usize
    while total < need {
      let n: i64 = read_fd_range(fd, &mut out[total..need], need - total)
      if n <= 0i64 {
        let _ = close_fd(fd)
        return -1i64
      }
      total = total + (n as usize)
    }
    let _ = close_fd(fd)
    total as i64
  }
}

fn write_file_all(path: &[u8], plen: usize, data: &[u8], dlen: usize) -> bool {
  if plen == 0usize || plen > 1000usize || dlen > data.len { return false }
  region _r {
    let fd: i32 = creat_file(&path[0usize..plen], 420i32)
    if fd < 0i32 { return false }
    let mut total: usize = 0usize
    while total < dlen {
      let n: i64 = write_fd_range(fd, &data[total..dlen], dlen - total)
      if n <= 0i64 {
        let _ = close_fd(fd)
        return false
      }
      total = total + (n as usize)
    }
    close_fd(fd) == 0i32
  }
}

// ============================================================================
// 3. Exact xxHash-32 (Official Specification)
// ============================================================================

fn rotl32(x: u32, r: u32) -> u32 {
  (x << r) | (x >> (32u32 - r))
}

fn xxh32_round(acc: u32, lane: u32) -> u32 {
  wrapping_mul(rotl32(wrapping_add(acc, wrapping_mul(lane, XXH_P2)), 13u32), XXH_P1)
}

fn xxh32_buf(data: &[u8], off: usize, len: usize, seed: u32) -> u32 {
  xxh32_span(&data[off..(off + len)], seed)
}

fn xxh32_span(data: &[u8], seed: u32) -> u32 {
  let len = data.len
  let groups = len / 16usize
  let mut h: u32 = 0u32
  if len >= 16usize {
    let mut v1: u32 = wrapping_add(wrapping_add(seed, XXH_P1), XXH_P2)
    let mut v2: u32 = wrapping_add(seed, XXH_P2)
    let mut v3: u32 = seed
    let mut v4: u32 = wrapping_sub(seed, XXH_P1)
    let mut gi: usize = 0usize
    while gi + 4usize <= groups {
      let b0 = gi * 16usize
      v1 = xxh32_round(v1, load_le32(data, b0))
      v2 = xxh32_round(v2, load_le32(data, b0 + 4usize))
      v3 = xxh32_round(v3, load_le32(data, b0 + 8usize))
      v4 = xxh32_round(v4, load_le32(data, b0 + 12usize))
      v1 = xxh32_round(v1, load_le32(data, b0 + 16usize))
      v2 = xxh32_round(v2, load_le32(data, b0 + 20usize))
      v3 = xxh32_round(v3, load_le32(data, b0 + 24usize))
      v4 = xxh32_round(v4, load_le32(data, b0 + 28usize))
      v1 = xxh32_round(v1, load_le32(data, b0 + 32usize))
      v2 = xxh32_round(v2, load_le32(data, b0 + 36usize))
      v3 = xxh32_round(v3, load_le32(data, b0 + 40usize))
      v4 = xxh32_round(v4, load_le32(data, b0 + 44usize))
      v1 = xxh32_round(v1, load_le32(data, b0 + 48usize))
      v2 = xxh32_round(v2, load_le32(data, b0 + 52usize))
      v3 = xxh32_round(v3, load_le32(data, b0 + 56usize))
      v4 = xxh32_round(v4, load_le32(data, b0 + 60usize))
      gi = gi + 4usize
    }
    while gi < groups {
      let base = gi * 16usize
      v1 = xxh32_round(v1, load_le32(data, base))
      v2 = xxh32_round(v2, load_le32(data, base + 4usize))
      v3 = xxh32_round(v3, load_le32(data, base + 8usize))
      v4 = xxh32_round(v4, load_le32(data, base + 12usize))
      gi = gi + 1usize
    }
    h = wrapping_add(
      wrapping_add(rotl32(v1, 1u32), rotl32(v2, 7u32)),
      wrapping_add(rotl32(v3, 12u32), rotl32(v4, 18u32))
    )
  } else {
    h = wrapping_add(seed, XXH_P5)
  }
  xxh32_finish(data, groups * 16usize, wrapping_add(h, len as u32))
}

fn xxh32_finish(data: &[u8], start: usize, initial: u32) -> u32 {
  let mut h = initial
  let mut p = start
  let len = data.len
  while p + 4usize <= len {
    let w: u32 = load_le32(data, p)
    h = wrapping_mul(rotl32(wrapping_add(h, wrapping_mul(w, XXH_P3)), 17u32), XXH_P4)
    p = p + 4usize
  }
  while p < len {
    let b: u32 = data[p] as u32
    h = wrapping_mul(rotl32(wrapping_add(h, wrapping_mul(b, XXH_P5)), 11u32), XXH_P1)
    p = p + 1usize
  }
  h = wrapping_mul(h ^ (h >> 15u32), XXH_P2)
  h = wrapping_mul(h ^ (h >> 13u32), XXH_P3)
  h ^ (h >> 16u32)
}

// ============================================================================
// 4. LZ4 Block Codec: Fast, HC (Rolling Position Lists), Strict Decode
// ============================================================================

// The file commands retain their original four-byte key. For streamed
// frames, the fifth byte helps disambiguate short shared prefixes. Every
// lookup is at least MFLIMIT bytes before the end of the source.
fn fast_key(src: &[u8], pos: usize, v: u32, wide: bool) -> usize {
  if wide {
    let word = read_u64_le(src, pos) << 24u64
    return (wrapping_mul(word, 11400714819323198485u64) >> 51u64) as usize
  }
  (wrapping_mul(v, 2654435761u32) >> (32u32 - FAST_HASH_LOG)) as usize
}

fn hash4_hc(v: u32) -> usize {
  (wrapping_mul(v, 2654435761u32) >> (32u32 - HC_HASH_LOG)) as usize
}

fn extend_match(a: &[u8], b: &[u8], len: usize) -> usize
  requires a.len() >= len && b.len() >= len
{
  let chunks = len / 8usize
  for i in 0usize..chunks {
    let p = i * 8usize
    let diff = read_u64_le(a, p) ^ read_u64_le(b, p)
    if diff != 0u64 { return p + (((ctz64(diff) & 63u64) >> 3u64) as usize) }
  }
  let mut p = chunks * 8usize
  if p + 4usize <= len {
    let diff = load_le32(a, p) ^ load_le32(b, p)
    if diff != 0u32 { return p + (((ctz64(diff as u64) & 63u64) >> 3u64) as usize) }
    p = p + 4usize
  }
  while p < len && a[p] == b[p] { p = p + 1usize }
  p
}

fn match_len_fast(src: &[u8], base: usize, p1: usize, p2: usize, max_len: usize) -> usize {
  let l0 = base + p1 + MIN_MATCH
  let r0 = base + p2 + MIN_MATCH
  let rem = max_len - MIN_MATCH
  if rem >= 8usize {
    let diff = read_u64_le(src, l0) ^ read_u64_le(src, r0)
    if diff != 0u64 {
      return MIN_MATCH + (((ctz64(diff) & 63u64) >> 3u64) as usize)
    }
    if rem >= 16usize {
      let diff2 = read_u64_le(src, l0 + 8usize) ^ read_u64_le(src, r0 + 8usize)
      if diff2 != 0u64 {
        return MIN_MATCH + 8usize + (((ctz64(diff2) & 63u64) >> 3u64) as usize)
      }
      let n16 = rem - 16usize
      let a16: &[u8] = &src[(l0 + 16usize)..(l0 + rem)]
      let b16: &[u8] = &src[(r0 + 16usize)..(r0 + rem)]
      return MIN_MATCH + 16usize + (if a16.len() >= n16 && b16.len() >= n16 { extend_match(a16, b16, n16) } else { 0usize })
    }
    let n8 = rem - 8usize
    let a8: &[u8] = &src[(l0 + 8usize)..(l0 + rem)]
    let b8: &[u8] = &src[(r0 + 8usize)..(r0 + rem)]
    return MIN_MATCH + 8usize + (if a8.len() >= n8 && b8.len() >= n8 { extend_match(a8, b8, n8) } else { 0usize })
  }
  let a0: &[u8] = &src[l0..(l0 + rem)]
  let b0: &[u8] = &src[r0..(r0 + rem)]
  MIN_MATCH + (if a0.len() >= rem && b0.len() >= rem { extend_match(a0, b0, rem) } else { 0usize })
}

fn lz4_emit_seq(
  src: &[u8], src_off: usize, anchor: usize, lit_len: usize,
  offset: usize, match_len: usize,
  dst: &mut [u8], op0: usize, dst_end: usize
) -> i64 {
  let ml_base: usize = match_len - 4usize
  let need_lit: usize = if lit_len >= 15usize { (lit_len - 15usize) / 255usize + 1usize } else { 0usize }
  let need_ml: usize = if ml_base >= 15usize { (ml_base - 15usize) / 255usize + 1usize } else { 0usize }
  let total: usize = 1usize + need_lit + lit_len + 2usize + need_ml
  if total > dst_end - op0 { return ERR_DST_FULL as i64 }

  let mut op: usize = op0
  let tok_lit: u8 = if lit_len >= 15usize { 15u8 } else { lit_len as u8 }
  let tok_ml: u8 = if ml_base >= 15usize { 15u8 } else { ml_base as u8 }
  if op >= dst.len() { return ERR_DST_FULL as i64 }
  dst[op] = (tok_lit << 4u8) | tok_ml
  op = op + 1usize

  if lit_len >= 15usize {
    let mut rem: usize = lit_len - 15usize
    while rem >= 255usize {
      if op >= dst.len() { return ERR_DST_FULL as i64 }
      dst[op] = 255u8
      op = op + 1usize
      rem = rem - 255usize
    }
    if op >= dst.len() { return ERR_DST_FULL as i64 }
    dst[op] = rem as u8
    op = op + 1usize
  }
  if lit_len > 0usize {
    copy_bytes_fast(dst, op, src, src_off + anchor, lit_len)
    op = op + lit_len
  }
  let op1: usize = op + 1usize
  if op >= dst.len() || op1 >= dst.len() { return ERR_DST_FULL as i64 }
  dst[op] = (offset & 255usize) as u8
  dst[op1] = ((offset >> 8usize) & 255usize) as u8
  op = op + 2usize

  if ml_base >= 15usize {
    let mut rem: usize = ml_base - 15usize
    while rem >= 255usize {
      if op >= dst.len() { return ERR_DST_FULL as i64 }
      dst[op] = 255u8
      op = op + 1usize
      rem = rem - 255usize
    }
    if op >= dst.len() { return ERR_DST_FULL as i64 }
    dst[op] = rem as u8
    op = op + 1usize
  }
  op as i64
}

fn lz4_emit_last_lits(
  src: &[u8], src_off: usize, anchor: usize, lit_len: usize,
  dst: &mut [u8], op0: usize, dst_end: usize
) -> i64 {
  let need_lit: usize = if lit_len >= 15usize { (lit_len - 15usize) / 255usize + 1usize } else { 0usize }
  let total: usize = 1usize + need_lit + lit_len
  if total > dst_end - op0 { return ERR_DST_FULL as i64 }

  let mut op: usize = op0
  let tok_lit: u8 = if lit_len >= 15usize { 15u8 } else { lit_len as u8 }
  if op >= dst.len() { return ERR_DST_FULL as i64 }
  dst[op] = tok_lit << 4u8
  op = op + 1usize
  if lit_len >= 15usize {
    let mut rem: usize = lit_len - 15usize
    while rem >= 255usize {
      if op >= dst.len() { return ERR_DST_FULL as i64 }
      dst[op] = 255u8
      op = op + 1usize
      rem = rem - 255usize
    }
    if op >= dst.len() { return ERR_DST_FULL as i64 }
    dst[op] = rem as u8
    op = op + 1usize
  }
  if lit_len > 0usize {
    copy_bytes_fast(dst, op, src, src_off + anchor, lit_len)
    op = op + lit_len
  }
  op as i64
}

fn lz4_compress_block_fast(
  src: &[u8], src_off: usize, src_len: usize,
  dst: &mut [u8], dst_off: usize, dst_cap: usize,
  ht: &mut [u64], history: usize, acceleration: usize
) -> i64
  requires ht.len() >= FAST_HASH_SIZE
{
  let dst_end: usize = dst_off + dst_cap
  if src_len <= history { return 0i64 }
  if src_len - history < 13usize {
    let r = lz4_emit_last_lits(src, src_off, history, src_len - history, dst, dst_off, dst_end)
    if r < 0i64 { return r }
    return r - (dst_off as i64)
  }

  let wide = ht.len >= STREAM_HASH_SIZE
  for i in 0usize..ht.len { ht[i] = 0xFFFFFFFFFFFFFFFFu64 }

  let s = &src[src_off..(src_off + src_len)]
  let mflimit: usize = src_len - MFLIMIT
  let match_limit: usize = src_len - LAST_LITERALS
  let mut op: usize = dst_off
  let mut anchor = history
  let mut ip = if history > 0usize { history } else { 1usize }

  if !wide {
    for p in 0usize..ip {
      let w = load_le32(s, p)
      let h = (wrapping_mul(w, 2654435761u32) >> 20u32) as usize
      if h < ht.len() { ht[h] = ((w as u64) << 32u64) | (p as u64) }
    }
    while ip <= mflimit {
      let mut found_ref: usize = 0usize
      let mut matched: bool = false
      let mut search_nb = 64usize * acceleration

      while ip <= mflimit {
        let cur_w: u32 = load_le32(s, ip)
        let cur64: u64 = cur_w as u64
        let h: usize = (wrapping_mul(cur_w, 2654435761u32) >> 20u32) as usize
        if h >= ht.len() { return ERR_BAD_BLOCK as i64 }
        let entry = ht[h]
        ht[h] = (cur64 << 32u64) | (ip as u64)
        let rpos = (entry & 0xFFFFFFFFu64) as usize
        if (entry >> 32u64) == cur64 && ip > rpos && ip - rpos <= MAX_DISTANCE {
          found_ref = rpos
          matched = true
          break
        }
        let step: usize = search_nb >> 6usize
        search_nb = search_nb + 1usize
        ip = ip + step
      }
      if !matched { break }

      while ip > anchor && found_ref > 0usize {
        let ip1: usize = ip - 1usize
        let rf1: usize = found_ref - 1usize
        if ip1 >= s.len() || rf1 >= s.len() { break }
        if s[ip1] != s[rf1] { break }
        ip = ip1
        found_ref = rf1
      }

      let ml: usize = match_len_fast(s, 0usize, found_ref, ip, match_limit - ip)
      let r: i64 = lz4_emit_seq(s, 0usize, anchor, ip - anchor, ip - found_ref, ml, dst, op, dst_end)
      if r < 0i64 { return r }
      op = r as usize

      ip = ip + ml
      anchor = ip
      if ip <= mflimit {
        let prev_p: usize = ip - 2usize
        let prev = load_le32(s, prev_p)
        let h = (wrapping_mul(prev, 2654435761u32) >> 20u32) as usize
        if h < ht.len() { ht[h] = ((prev as u64) << 32u64) | (prev_p as u64) }
      }
    }
    let r_end: i64 = lz4_emit_last_lits(s, 0usize, anchor, src_len - anchor, dst, op, dst_end)
    if r_end < 0i64 { return r_end }
    return r_end - (dst_off as i64)
  }

  // Store the source word with its position, so a failed probe needs
  // one table lookup and no dependent read from an older source page.
  for p in 0usize..ip {
    let w = load_le32(s, p)
    let hk = fast_key(s, p, w, true)
    if hk < ht.len() { ht[hk] = ((w as u64) << 32u64) | (p as u64) }
  }

  while ip <= mflimit {
    let mut found_ref: usize = 0usize
    let mut matched: bool = false
    let mut search_nb = 64usize * acceleration

    while ip <= mflimit {
      let cur_w: u32 = load_le32(s, ip)
      let h: usize = fast_key(s, ip, cur_w, true)
      if h >= ht.len() { return ERR_BAD_BLOCK as i64 }
      let entry = ht[h]
      ht[h] = ((cur_w as u64) << 32u64) | (ip as u64)
      let rpos = (entry & 0xFFFFFFFFu64) as usize
      if (entry >> 32u64) == (cur_w as u64) && ip > rpos && ip - rpos <= MAX_DISTANCE {
        found_ref = rpos
        matched = true
        break
      }
      let step: usize = search_nb >> 6usize
      search_nb = search_nb + 1usize
      ip = ip + step
    }
    if !matched { break }

    while ip > anchor && found_ref > 0usize {
      let ip1: usize = ip - 1usize
      let rf1: usize = found_ref - 1usize
      if ip1 >= s.len() || rf1 >= s.len() { break }
      if s[ip1] != s[rf1] { break }
      ip = ip1
      found_ref = rf1
    }

    let ml: usize = match_len_fast(s, 0usize, found_ref, ip, match_limit - ip)
    let r: i64 = lz4_emit_seq(s, 0usize, anchor, ip - anchor, ip - found_ref, ml, dst, op, dst_end)
    if r < 0i64 { return r }
    op = r as usize

    ip = ip + ml
    anchor = ip
    if ip <= mflimit {
      let prev_p: usize = ip - 2usize
      let prev = load_le32(s, prev_p)
      let hk = fast_key(s, prev_p, prev, true)
      if hk < ht.len() { ht[hk] = ((prev as u64) << 32u64) | (prev_p as u64) }
    }
  }

  let r_end: i64 = lz4_emit_last_lits(s, 0usize, anchor, src_len - anchor, dst, op, dst_end)
  if r_end < 0i64 { return r_end }
  r_end - (dst_off as i64)
}

fn hc_max_attempts(level: usize) -> usize {
  let tbl = [4usize, 4usize, 8usize, 16usize, 32usize, 64usize, 96usize, 128usize, 192usize, 256usize]
  if level < tbl.len() && level <= 9usize { return tbl[level] }
  if level == 10usize { return 512usize }
  if level == 11usize { return 1024usize }
  2048usize
}

// A match can never refer farther back than 65535 bytes. Cover that
// history with the current page and the previous page. Positions, starts
// and end-exclusive counts within a page all fit in 16 bits.
fn hc_pages(len: usize) -> usize {
  if len >= MAX_DISTANCE + MFLIMIT { 2usize } else { 1usize }
}

fn hc_prepare_page(
  src: &[u8], off: usize, start: usize, limit: usize, ht: &mut [u32]
) -> ()
  requires ht.len() >= HC_HASH_SIZE
{
  let end = if start + MAX_DISTANCE < limit { start + MAX_DISTANCE } else { limit }
  for i in 0usize..HC_HASH_SIZE { ht[i] = 0u32 }
  let s = &src[off..(off + end + 4usize)]
  for i in start..end {
    let h = hash4_hc(load_le32(s, i))
    ht[h] = ht[h] + 1u32
  }
  // Low and high halves store the list start and its next free slot.
  let mut lo = 0u32
  for i in 0usize..HC_HASH_SIZE {
    let count = ht[i]
    ht[i] = lo | (lo << 16u32)
    lo = lo + count
  }
}

fn hc_insert_page(
  src: &[u8], off: usize, start: usize, end: usize, base: usize,
  ht: &mut [u32], chain: &mut [u16]
) -> ()
  requires ht.len() >= HC_HASH_SIZE && chain.len() >= HC_CHAIN_SIZE
{
  for i in start..end {
    let h = hash4_hc(load_le32(src, off + i))
    let slot = ht[h]
    chain[(slot >> 16u32) as usize] = (i - base) as u16
    ht[h] = slot + 65536u32
  }
}

fn hc_insert_range(
  src: &[u8], off: usize, start: usize, end: usize, limit: usize,
  ht: &mut [u32], chain: &mut [u16]
) -> ()
  requires ht.len() >= HC_HASH_SIZE && chain.len() >= HC_CHAIN_SIZE
{
  if end < MAX_DISTANCE {
    hc_insert_page(src, off, start, end, 0usize, ht, chain)
  } else {
    hc_roll_pages(src, off, start, end, limit, ht, chain)
  }
}

fn hc_insert_page_checked(
  src: &[u8], off: usize, p: usize, last: usize, base: usize, ht: &mut [u32], chain: &mut [u16]
) -> () {
  if ht.len() >= HC_HASH_SIZE && chain.len() >= HC_CHAIN_SIZE {
    hc_insert_page(src, off, p, last, base, ht, chain)
  }
}

fn hc_prepare_page_checked(
  src: &[u8], off: usize, next: usize, limit: usize, ht: &mut [u32]
) -> () {
  if ht.len() >= HC_HASH_SIZE {
    hc_prepare_page(src, off, next, limit, ht)
  }
}

fn hc_roll_pages(
  src: &[u8], off: usize, start: usize, end: usize, limit: usize,
  ht: &mut [u32], chain: &mut [u16]
) -> ()
  requires ht.len() >= HC_HASH_SIZE && chain.len() >= HC_CHAIN_SIZE
{
  let mut p = start
  while p < end {
    let page = p / MAX_DISTANCE
    let base = page * MAX_DISTANCE
    let h = (page & 1usize) * HC_HASH_SIZE
    let c = (page & 1usize) * HC_CHAIN_SIZE
    let next = base + MAX_DISTANCE
    let last = if end < next { end } else { next }
    hc_insert_page_checked(src, off, p, last, base, &mut ht[h..(h + HC_HASH_SIZE)], &mut chain[c..(c + HC_CHAIN_SIZE)])
    p = last
    if p == next {
      let swap = HC_HASH_SIZE - h
      hc_prepare_page_checked(src, off, next, limit, &mut ht[swap..(swap + HC_HASH_SIZE)])
    }
  }
}

struct HcMatch {
  length: usize,
  position: usize,
}

// If many candidates share a four-byte prefix, index by the last four
// bytes a longer match would have to cover. The original oldest and newest
// positions still bound the search, including the level's collision budget.
// Return the current input position as a sentinel if the prefix is cheaper.
fn hc_try_suffix(
  src: &[u8], off: usize, ip: usize, max_len: usize, needed: usize,
  lower: usize, upper: usize, budget: usize, ht: &[u32], chain: &[u16], favor: bool
) -> HcMatch {
  let shift = needed - 3usize
  let needle = load_le32(src, off + ip + shift)
  let h = hash4_hc(needle)
  let page = ip / MAX_DISTANCE
  let base = page * MAX_DISTANCE
  let bank = page & 1usize
  let head = ht[bank * HC_HASH_SIZE + h]
  let end = (head >> 16u32) as usize
  let count = end - ((head & 65535u32) as usize)
  let mut prev_end = 0usize
  let mut older = 0usize
  if page > 0usize {
    let prev = ht[(1usize - bank) * HC_HASH_SIZE + h]
    prev_end = (prev >> 16u32) as usize
    older = prev_end - ((prev & 65535u32) as usize)
  }
  // Overlap can place a candidate's suffix beyond the indexed prefix.
  // Check just those offsets directly, then resume from the hash list.
  let oldest = if ip > shift && ip - shift > lower { ip - shift } else { lower }
  let fresh = if upper > oldest { upper - oldest } else { 0usize }
  if fresh + count + older >= budget { return HcMatch(0usize, ip) }
  let word = load_le32(src, off + ip)
  let mut best = needed
  let mut pos = 0usize
  for i in 0usize..(fresh + count + older) {
    let mut p = 0usize
    if i < fresh { p = upper - 1usize - i + shift }
    else if i < fresh + count {
      p = base + (chain[bank * HC_CHAIN_SIZE + end - 1usize - (i - fresh)] as usize)
    } else {
      let slot = (1usize - bank) * HC_CHAIN_SIZE + prev_end - 1usize - (i - fresh - count)
      p = base - MAX_DISTANCE + (chain[slot] as usize)
    }
    if p < lower + shift { break }
    let cur = p - shift
    if cur >= upper || (favor && ip - cur < 8usize) { continue }
    if load_le32(src, off + p) != needle || load_le32(src, off + cur) != word { continue }
    let length = match_len_fast(src, off, cur, ip, max_len)
    if length > best {
      best = length
      pos = cur
      if best >= 256usize || best >= max_len { break }
    }
  }
  if best > needed { HcMatch(best, pos) } else { HcMatch(0usize, 0usize) }
}

// Only the cost-based parser at levels 10 through 12 needs these
// suffix lookups and the short-offset filter for --favor-decSpeed.
fn hc_find_priced(
  src: &[u8], src_off: usize, ip: usize, match_limit: usize,
  min_len: usize, max_att: usize, ht: &[u32], chain: &[u16], favor_decode: bool
) -> HcMatch
  requires ht.len() >= HC_HASH_SIZE && chain.len() >= HC_CHAIN_SIZE
{
  let max_m = match_limit - ip
  if min_len >= max_m { return HcMatch(0usize, 0usize) }
  let word = load_le32(src, src_off + ip)
  let h = hash4_hc(word)
  let mut head = if h < ht.len() { ht[h] } else { return HcMatch(0usize, 0usize) }
  let mut base = 0usize
  let mut list_base = 0usize
  let mut old_end = 0usize
  let mut older = 0usize
  if ip >= MAX_DISTANCE {
    let page = ip / MAX_DISTANCE
    base = page * MAX_DISTANCE
    list_base = (page & 1usize) * HC_CHAIN_SIZE
    let hi0 = (page & 1usize) * HC_HASH_SIZE + h
    let hi1 = ((page - 1usize) & 1usize) * HC_HASH_SIZE + h
    if hi0 >= ht.len() || hi1 >= ht.len() { return HcMatch(0usize, 0usize) }
    head = ht[hi0]
    let prev = ht[hi1]
    let end = (prev >> 16u32) as usize
    old_end = ((page - 1usize) & 1usize) * HC_CHAIN_SIZE + end
    older = end - ((prev & 65535u32) as usize)
  }
  let next = (head >> 16u32) as usize
  let count = next - ((head & 65535u32) as usize)
  let attempts = if count + older < max_att { count + older } else { max_att }
  if attempts == 0usize { return HcMatch(0usize, 0usize) }
  let mut lower = if ip > MAX_DISTANCE { ip - MAX_DISTANCE } else { 0usize }
  let deep = attempts > 20usize
  if deep && attempts == max_att {
    let last = if attempts <= count {
      let ci = list_base + next - attempts
      if ci >= chain.len() { return HcMatch(0usize, 0usize) }
      base + (chain[ci] as usize)
    } else {
      let ci = old_end - (attempts - count)
      if ci >= chain.len() { return HcMatch(0usize, 0usize) }
      base - MAX_DISTANCE + (chain[ci] as usize)
    }
    if last > lower { lower = last }
  }
  if deep && min_len > 3usize {
    let by_tail = hc_try_suffix(src, src_off, ip, max_m, min_len, lower, ip, attempts, ht, chain, favor_decode)
    if by_tail.position != ip { return by_tail }
  }
  let mut best_len = min_len
  let mut best_ref = 0usize

  // A longer match must contain this four-byte window ending at the
  // first byte beyond our best match. Check it before extending a prefix.
  let mut tail = best_len - 3usize
  let mut needle = if tail == 0usize { word } else { load_le32(src, src_off + ip + tail) }
  for attempt in 0usize..attempts {
    let mut cur = 0usize
    if ip < MAX_DISTANCE {
      let ci = (next - 1usize - attempt) & 65535usize
      if ci >= chain.len() { break }
      cur = chain[ci] as usize
    } else if attempt < count {
      let ci = list_base + next - 1usize - attempt
      if ci >= chain.len() { break }
      cur = base + (chain[ci] as usize)
    } else {
      let ci = old_end - 1usize - (attempt - count)
      if ci >= chain.len() { break }
      cur = base - MAX_DISTANCE + (chain[ci] as usize)
      if ip - cur > MAX_DISTANCE { break }
    }
    if favor_decode && ip - cur < 8usize { continue }
    if load_le32(src, src_off + cur + tail) != needle { continue }
    if tail != 0usize && load_le32(src, src_off + cur) != word { continue }
    let ml = match_len_fast(src, src_off, cur, ip, max_m)
    if ml > best_len {
      best_len = ml
      best_ref = cur
      if best_len >= 256usize || best_len >= max_m { break }
      if deep && attempts - attempt > 20usize {
        let better = hc_try_suffix(src, src_off, ip, max_m, best_len, lower, cur, attempts - attempt, ht, chain, favor_decode)
        if better.length > best_len { return better }
        if better.position != ip { break }
      }
      tail = best_len - 3usize
      needle = load_le32(src, src_off + ip + tail)
    }
  }
  if best_len > min_len { HcMatch(best_len, best_ref) } else { HcMatch(0usize, 0usize) }
}

// For a match to extend the current parse frontier, it must also
// reproduce the four bytes ending there. Walk occurrences of that suffix
// backwards once per frontier. All earlier starts can be ruled out until
// the frontier changes. Positions after 'at' are not indexed yet.
fn hc_earliest_extension(
  src: &[u8], off: usize, at: usize, goal: usize, ht: &[u32], chain: &[u16]
) -> usize {
  let key = load_le32(src, off + goal)
  let h = hash4_hc(key)
  let page = at / MAX_DISTANCE
  let base = page * MAX_DISTANCE
  let bank = page & 1usize
  let hi0 = bank * HC_HASH_SIZE + h
  if hi0 >= ht.len() { return at }
  let head = ht[hi0]
  let end = (head >> 16u32) as usize
  let count = end - ((head & 65535u32) as usize)
  let mut prev_end = 0usize
  let mut older = 0usize
  if page > 0usize {
    let hi1 = (1usize - bank) * HC_HASH_SIZE + h
    if hi1 >= ht.len() { return at }
    let prev = ht[hi1]
    prev_end = (prev >> 16u32) as usize
    older = prev_end - ((prev & 65535u32) as usize)
  }
  // An extremely common suffix is cheaper to leave to the normal search.
  if count + older > 256usize { return at }
  let mut earliest = goal
  let fresh = goal - at
  for i in 0usize..(fresh + count + older) {
    let mut p = 0usize
    if i < fresh { p = goal - 1usize - i }
    else if i < fresh + count {
      let slot = bank * HC_CHAIN_SIZE + end - 1usize - (i - fresh)
      if slot >= chain.len() { break }
      p = base + (chain[slot] as usize)
    } else {
      let slot = (1usize - bank) * HC_CHAIN_SIZE + prev_end - 1usize - (i - fresh - count)
      if slot >= chain.len() { break }
      p = base - MAX_DISTANCE + (chain[slot] as usize)
    }
    if goal - p > MAX_DISTANCE { break }
    if load_le32(src, off + p) != key { continue }
    let mut q = goal
    while q > at && p > 0usize {
      let qi = off + q - 1usize
      let pi = off + p - 1usize
      if qi >= src.len() || pi >= src.len() { break }
      if src[qi] != src[pi] { break }
      q = q - 1usize
      p = p - 1usize
    }
    if q < earliest { earliest = q }
    if q == at { break }
  }
  earliest
}

// High levels price literal and match extensions in bytes. The cheapest
// path through a bounded interval can, for example, shorten one match to
// expose a longer one. An early long match terminates the interval.
fn hc_parse_window(
  src: &[u8], src_off: usize, src_len: usize, dst: &mut [u8], dst_off: usize, dst_end: usize,
  level: usize, ht: &mut [u32], chain: &mut [u16], history: usize, favor_decode: bool
) -> i64 {
  if ht.len() < HC_HASH_SIZE || chain.len() < HC_CHAIN_SIZE { return 0i64 }
  region parse {
    let window = if level == 10usize { 128usize } else if level == 11usize { 512usize } else { 2048usize }
    let long_match = if level == 10usize { 40usize } else if level == 11usize { 96usize } else { 256usize }
    let mut price = alloc<usize>(window + 1usize) in parse
    let mut literal = alloc<usize>(window + 1usize) in parse
    let mut length = alloc<usize>(window + 1usize) in parse
    let mut distance = alloc<usize>(window + 1usize) in parse
    let mut path = alloc<usize>(window + 1usize) in parse
    let attempts = hc_max_attempts(level)
    let last = src_len - MFLIMIT
    let limit = src_len - LAST_LITERALS
    let mut anchor = history
    let mut ip = history
    let mut op = dst_off
    let mut next = 0usize
    while ip <= last {
      hc_insert_range(src, src_off, next, ip, last, ht, chain)
      next = ip
      let first = hc_find_priced(src, src_off, ip, limit, MIN_MATCH - 1usize, attempts, ht, chain, favor_decode)
      if first.length == 0usize { ip = ip + 1usize; continue }

      let mut reach = 0usize
      let mut finish = first.length
      let mut finish_at = first.position
      if first.length < long_match {
        if literal.len() < 1usize || price.len() < 1usize { return 0i64 }
        literal[0usize] = ip - anchor
        price[0usize] = literal[0usize] + (literal[0usize] + 240usize) / 255usize
        for j in 1usize..MIN_MATCH {
          if j < price.len() { price[j] = 4294967295usize }
        }
        finish = 0usize
        let mut bound_for = 0usize
        let mut earliest = ip
        let mut j = 0usize
        while j == 0usize || j < reach {
          let at = ip + j
          let j1 = j + 1usize
          if j >= literal.len() || j >= price.len() { break }
          let lit_j = literal[j]
          let price_j = price[j]
          let extension = if lit_j % 255usize == 14usize { 1usize } else { 0usize }
          let cost = price_j + 1usize + extension
          if j1 < price.len() && j1 < literal.len() && j1 < length.len() && cost < price[j1] {
            price[j1] = cost
            literal[j1] = lit_j + 1usize
            length[j1] = 0usize
          }
          let mut ml = first.length
          let mut ref_at = first.position
          if j > 0usize {
            if at > last { j = j + 1usize; continue }
            let left = reach - j
            if reach >= price.len() { break }
            let dominated = price_j + 3usize >= price[reach]
            let threshold = if (dominated && left >= MIN_MATCH) { left } else { MIN_MATCH - 1usize }
            hc_insert_range(src, src_off, next, at, last, ht, chain)
            next = at
            if threshold >= 8usize && at + threshold < limit {
              if reach != bound_for {
                earliest = hc_earliest_extension(src, src_off, at, ip + reach - 3usize, ht, chain)
                bound_for = reach
              }
              if at < earliest { j = j + 1usize; continue }
            }
            let found = hc_find_priced(src, src_off, at, limit, threshold, attempts, ht, chain, favor_decode)
            ml = found.length
            ref_at = found.position
          }
          if ml > 0usize {
            if ml >= long_match || j + ml >= window {
              finish = ml
              finish_at = ref_at
              reach = j
              break
            }
            // A new match may extend reach by more than one byte. Clear
            // the intervening literal-only nodes from the previous window.
            if j > 0usize && j + MIN_MATCH > reach + 1usize {
              for gap in (reach + 1usize)..(j + MIN_MATCH) {
                if gap < price.len() { price[gap] = 4294967295usize }
              }
            }
            if reach >= price.len() { break }
            let start = if j != 0usize && price_j + 3usize >= price[reach] && reach >= j + MIN_MATCH {
              reach - j + 1usize
            } else { MIN_MATCH }
            for k in start..(ml + 1usize) {
              let end = j + k
              let penalty = if favor_decode && k > 18usize && k < 32usize { 1usize } else { 0usize }
              let score = price_j + 3usize + (k + 236usize) / 255usize + penalty
              if end < price.len() && end < length.len() && end < literal.len() && end < distance.len() && (end > reach || score < price[end]) {
                price[end] = score
                length[end] = k
                literal[end] = 0usize
                distance[end] = at - ref_at
              }
            }
            if j + ml > reach { reach = j + ml }
          }
          j = j + 1usize
        }
        let mut k = reach
        let mut count = 0usize
        while k > 0usize {
          if k >= length.len() { break }
          let lk = length[k]
          if lk == 0usize { k = k - 1usize }
          else {
            if count >= path.len() { break }
            path[count] = k
            count = count + 1usize
            k = k - lk
          }
        }
        while count > 0usize {
          count = count - 1usize
          if count >= path.len() { break }
          let node = path[count]
          if node >= length.len() || node >= distance.len() { break }
          let ln = length[node]
          let dn = distance[node]
          let end = ip + node
          let written = lz4_emit_seq(src, src_off, anchor, end - ln - anchor,
                                     dn, ln, dst, op, dst_end)
          if written < 0i64 { return written }
          op = written as usize
          anchor = end
        }
        ip = ip + reach
      }
      if finish > 0usize {
        let written = lz4_emit_seq(src, src_off, anchor, ip - anchor, ip - finish_at, finish, dst, op, dst_end)
        if written < 0i64 { return written }
        op = written as usize
        ip = ip + finish
        anchor = ip
      }
    }
    let end = lz4_emit_last_lits(src, src_off, anchor, src_len - anchor, dst, op, dst_end)
    if end < 0i64 { return end }
    end - (dst_off as i64)
  }
}

// The two-step parser only needs the prefix lists. Keep the single-page
// loop separate so its hot path has no previous-bank or distance checks.
// In both loops, a longer match must reproduce the word ending at best.
fn hc_find_greedy(
  src: &[u8], off: usize, ip: usize, limit: usize,
  needed: usize, budget: usize, ht: &[u32], chain: &[u16]
) -> HcMatch
  requires ht.len() >= HC_HASH_SIZE && chain.len() >= HC_CHAIN_SIZE
{
  if ip >= MAX_DISTANCE {
    return hc_find_rolling(src, off, ip, limit, needed, budget, ht, chain)
  }
  let room = limit - ip
  if needed >= room { return HcMatch(0usize, 0usize) }
  let word = load_le32(src, off + ip)
  let head = ht[hash4_hc(word)]
  let end = (head >> 16u32) as usize
  let count = end - ((head & 65535u32) as usize)
  let attempts = if count < budget { count } else { budget }
  let mut best = needed
  let mut pos = 0usize
  let mut shift = needed - 3usize
  let mut tail = load_le32(src, off + ip + shift)
  for i in 0usize..attempts {
    let cur = chain[(end - i - 1usize) & 65535usize] as usize
    if load_le32(src, off + cur + shift) != tail || load_le32(src, off + cur) != word { continue }
    let length = match_len_fast(src, off, cur, ip, room)
    if length > best {
      best = length
      pos = cur
      if best >= 256usize || best >= room { break }
      shift = best - 3usize
      tail = load_le32(src, off + ip + shift)
    }
  }
  if best > needed { HcMatch(best, pos) } else { HcMatch(0usize, 0usize) }
}

// Every subsequent page has a second bank of older positions.
// Search newest first with a single collision budget across both pages.
fn hc_find_rolling(
  src: &[u8], off: usize, ip: usize, limit: usize,
  needed: usize, budget: usize, ht: &[u32], chain: &[u16]
) -> HcMatch
  requires ht.len() >= HC_HASH_SIZE && chain.len() >= HC_CHAIN_SIZE
{
  let room = limit - ip
  if needed >= room { return HcMatch(0usize, 0usize) }
  let word = load_le32(src, off + ip)
  let h = hash4_hc(word)
  let page = ip / MAX_DISTANCE
  let base = page * MAX_DISTANCE
  let bank = page & 1usize
  let hi0 = bank * HC_HASH_SIZE + h
  if hi0 >= ht.len() { return HcMatch(0usize, 0usize) }
  let head = ht[hi0]
  let end = (head >> 16u32) as usize
  let count = end - ((head & 65535u32) as usize)
  let next = bank * HC_CHAIN_SIZE + end
  let mut attempts = count
  let mut old = 0usize
  if count < budget {
    let hi1 = (1usize - bank) * HC_HASH_SIZE + h
    if hi1 >= ht.len() { return HcMatch(0usize, 0usize) }
    let prev = ht[hi1]
    let last = (prev >> 16u32) as usize
    // The loop counter runs across both lists. Bias the second end
    // by count so that old - 1 - count selects the newest older entry.
    old = (1usize - bank) * HC_CHAIN_SIZE + last + count
    attempts = count + last - ((prev & 65535u32) as usize)
  }
  if attempts > budget { attempts = budget }
  let mut best = needed
  let mut pos = 0usize
  let mut shift = needed - 3usize
  let mut tail = load_le32(src, off + ip + shift)
  for i in 0usize..attempts {
    let mut cur = 0usize
    if i < count {
      let c0 = next - 1usize - i
      if c0 >= chain.len() { break }
      cur = base + (chain[c0] as usize)
    } else {
      let c1 = old - 1usize - i
      if c1 >= chain.len() { break }
      cur = base - MAX_DISTANCE + (chain[c1] as usize)
      if ip - cur > MAX_DISTANCE { break }
    }
    if load_le32(src, off + cur + shift) != tail || load_le32(src, off + cur) != word { continue }
    let length = match_len_fast(src, off, cur, ip, room)
    if length > best {
      best = length
      pos = cur
      if best >= 256usize || best >= room { break }
      shift = best - 3usize
      tail = load_le32(src, off + ip + shift)
    }
  }
  if best > needed { HcMatch(best, pos) } else { HcMatch(0usize, 0usize) }
}

fn hc_find_single(
  src: &[u8], ip: usize, limit: usize,
  needed: usize, budget: usize, ht: &[u32], chain: &[u16]
) -> HcMatch
  requires ht.len() >= HC_HASH_SIZE && chain.len() >= HC_CHAIN_SIZE
{
  let room = limit - ip
  if needed >= room { return HcMatch(0usize, 0usize) }
  let word = load_le32(src, ip)
  let head = ht[hash4_hc(word)]
  let end = (head >> 16u32) as usize
  let count = end - ((head & 65535u32) as usize)
  let attempts = if count < budget { count } else { budget }
  let mut best = needed
  let mut pos = 0usize
  let mut shift = needed - 3usize
  let mut tail = load_le32(src, ip + shift)
  for i in 0usize..attempts {
    let cur = chain[(end - i - 1usize) & 65535usize] as usize
    if load_le32(src, cur + shift) != tail || load_le32(src, cur) != word { continue }
    let length = match_len_fast(src, 0usize, cur, ip, room)
    if length > best {
      best = length
      pos = cur
      if best >= 256usize || best >= room { break }
      shift = best - 3usize
      tail = load_le32(src, ip + shift)
    }
  }
  if best > needed { HcMatch(best, pos) } else { HcMatch(0usize, 0usize) }
}

fn lz4_compress_block_hc(
  src: &[u8], src_off: usize, src_len: usize,
  dst: &mut [u8], dst_off: usize, dst_cap: usize,
  level: usize,
  ht: &mut [u32], chain: &mut [u16], history: usize, favor_decode: bool
) -> i64
  requires ht.len() >= HC_HASH_SIZE && chain.len() >= HC_CHAIN_SIZE
{
  let dst_end: usize = dst_off + dst_cap
  if src_len <= history { return 0i64 }
  if src_len - history < 13usize {
    let r = lz4_emit_last_lits(src, src_off, history, src_len - history, dst, dst_off, dst_end)
    if r < 0i64 { return r }
    return r - (dst_off as i64)
  }

  let s = &src[src_off..(src_off + src_len)]
  // Only earlier positions enter the index. Each lookup preserves hash
  // collisions, the search budget and newest-first tie breaking.
  hc_prepare_page(s, 0usize, 0usize, src_len - MFLIMIT, ht)
  if level >= 10usize {
    return hc_parse_window(s, 0usize, src_len, dst, dst_off, dst_end, level, ht, chain, history, favor_decode)
  }
  let mut next_ins = 0usize
  let max_att: usize = hc_max_attempts(level)
  let mflimit: usize = src_len - MFLIMIT
  let match_limit: usize = src_len - LAST_LITERALS
  let mut op: usize = dst_off
  let mut anchor = history
  let mut ip = history

  if mflimit < MAX_DISTANCE {
    while ip <= mflimit {
      hc_insert_page(s, 0usize, next_ins, ip, 0usize, ht, chain)
      next_ins = ip
      let first = hc_find_single(s, ip, match_limit, MIN_MATCH - 1usize, max_att, ht, chain)
      if first.length < MIN_MATCH {
        ip = ip + 1usize
        continue
      }

      let mut ml = first.length
      let mut ref_p = first.position
      let mut shift = 0usize
      while shift < 2usize && ip < mflimit && ml < 128usize {
        hc_insert_page(s, 0usize, ip, ip + 1usize, 0usize, ht, chain)
        next_ins = ip + 1usize
        let better = hc_find_single(s, next_ins, match_limit, ml + shift, max_att, ht, chain)
        if better.length == 0usize { break }
        ip = next_ins
        ml = better.length
        ref_p = better.position
        shift = shift + 1usize
      }

      let r: i64 = lz4_emit_seq(s, 0usize, anchor, ip - anchor, ip - ref_p, ml, dst, op, dst_end)
      if r < 0i64 { return r }
      op = r as usize

      ip = ip + ml
      anchor = ip
    }
    let r_end: i64 = lz4_emit_last_lits(s, 0usize, anchor, src_len - anchor, dst, op, dst_end)
    if r_end < 0i64 { return r_end }
    return r_end - (dst_off as i64)
  }

  while ip <= mflimit {
    hc_insert_range(s, 0usize, next_ins, ip, mflimit, ht, chain)
    next_ins = ip
    let first = hc_find_greedy(s, 0usize, ip, match_limit, MIN_MATCH - 1usize, max_att, ht, chain)
    if first.length < MIN_MATCH {
      ip = ip + 1usize
      continue
    }

    // Preserve the two-step lookahead. Moving once needs a longer
    // match. Moving a second time needs two extra bytes.
    let mut ml = first.length
    let mut ref_p = first.position
    let mut shift = 0usize
    while shift < 2usize && ip < mflimit && ml < 128usize {
      hc_insert_range(s, 0usize, ip, ip + 1usize, mflimit, ht, chain)
      next_ins = ip + 1usize
      let better = hc_find_greedy(s, 0usize, next_ins, match_limit, ml + shift, max_att, ht, chain)
      if better.length == 0usize { break }
      ip = next_ins
      ml = better.length
      ref_p = better.position
      shift = shift + 1usize
    }

    let r: i64 = lz4_emit_seq(s, 0usize, anchor, ip - anchor, ip - ref_p, ml, dst, op, dst_end)
    if r < 0i64 { return r }
    op = r as usize

    ip = ip + ml
    anchor = ip
  }

  let r_end: i64 = lz4_emit_last_lits(s, 0usize, anchor, src_len - anchor, dst, op, dst_end)
  if r_end < 0i64 { return r_end }
  r_end - (dst_off as i64)
}

fn lz4_decompress_block(
  src: &[u8], src_off: usize, src_len: usize,
  dst: &mut [u8], dst_off: usize, dst_cap: usize,
  indep: bool
) -> i64 {
  let s_slice = &src[src_off..(src_off + src_len)]
  let dst_end: usize = dst_off + dst_cap
  let block_start: usize = if indep { dst_off } else { 0usize }
  let mut ip: usize = 0usize
  let mut op: usize = dst_off
  let mut last_match: usize = 0usize

  while ip < src_len {
    if ip >= s_slice.len() { return ERR_TRUNCATED as i64 }
    let tok: u8 = s_slice[ip]
    ip = ip + 1usize

    let mut lit_len: usize = (tok >> 4u8) as usize
    // A short token gives both lengths up front. Reserve room for the
    // rounded word copies before touching the destination. The distance
    // check means each match read is fully initialized, even with overlap.
    if lit_len < 15usize && (tok & 15u8) != 15u8 && src_len - ip >= 17usize && dst_end - op >= 38usize {
      let at = ip + lit_len
      let at1 = at + 1usize
      let start = op + lit_len
      if at1 >= s_slice.len() { return ERR_TRUNCATED as i64 }
      let gap = (s_slice[at] as usize) | ((s_slice[at1] as usize) << 8usize)
      if gap >= 8usize && gap <= start - block_start {
        let run = ((tok & 15u8) as usize) + MIN_MATCH
        if lit_len > 0usize {
          write_u64_le(dst, op, read_u64_le(s_slice, ip))
          if lit_len > 8usize { write_u64_le(dst, op + 8usize, read_u64_le(s_slice, ip + 8usize)) }
        }
        let from = start - gap
        write_u64_le(dst, start, read_u64_le(dst, from))
        if run > 8usize { write_u64_le(dst, start + 8usize, read_u64_le(dst, from + 8usize)) }
        if run > 16usize { write_u64_le(dst, start + 16usize, read_u64_le(dst, from + 16usize)) }
        ip = at + 2usize
        op = start + run
        last_match = run
        continue
      }
    }

    if lit_len == 15usize {
      while true {
        if ip >= src_len || ip >= s_slice.len() { return ERR_TRUNCATED as i64 }
        let s: usize = s_slice[ip] as usize
        ip = ip + 1usize
        if s > dst_end - op || lit_len > dst_end - op - s { return ERR_BOMB_CAP as i64 }
        lit_len = lit_len + s
        if s < 255usize { break }
      }
    }

    if lit_len > src_len - ip { return ERR_TRUNCATED as i64 }
    if lit_len > dst_end - op { return ERR_BOMB_CAP as i64 }
    if lit_len > 0usize {
      copy_bytes_fast(dst, op, s_slice, ip, lit_len)
      ip = ip + lit_len
      op = op + lit_len
    }

    if ip == src_len {
      // A matched block ends with five or more literals. The final match
      // must start at least twelve bytes before the end of the output.
      if last_match != 0usize && (lit_len < LAST_LITERALS || last_match + lit_len < MFLIMIT) {
        return ERR_BAD_BLOCK as i64
      }
      return (op - dst_off) as i64
    }
    let ip1 = ip + 1usize
    if src_len - ip < 2usize || ip1 >= s_slice.len() { return ERR_TRUNCATED as i64 }
    let offset: usize = (s_slice[ip] as usize) | ((s_slice[ip1] as usize) << 8usize)
    ip = ip + 2usize

    if offset == 0usize { return ERR_BAD_OFFSET as i64 }
    if offset > op - block_start { return ERR_OOB_MATCH as i64 }

    let mut match_len: usize = ((tok & 15u8) as usize) + MIN_MATCH
    if (tok & 15u8) == 15u8 {
      while true {
        if ip >= src_len || ip >= s_slice.len() { return ERR_TRUNCATED as i64 }
        let s: usize = s_slice[ip] as usize
        ip = ip + 1usize
        if s > dst_end - op || match_len > dst_end - op - s { return ERR_BOMB_CAP as i64 }
        match_len = match_len + s
        if s < 255usize { break }
      }
    }

    if match_len > dst_end - op { return ERR_BOMB_CAP as i64 }

    let msrc: usize = op - offset
    if offset == 1usize {
      if msrc >= dst.len() { return ERR_OOB_MATCH as i64 }
      fill_bytes_fast(dst, op, dst[msrc], match_len)
    } else if dst_end - op - match_len >= 7usize && (offset >= 8usize || match_len >= 8usize) {
      // For a short period, repeat just enough bytes to have a full word
      // of history. Start reading at msrc again because the prefix is an
      // exact multiple of the period. No read depends on a future byte.
      let mut k = 0usize
      if offset < 8usize {
        let prefix = if offset < 4usize { 6usize } else { offset }
        while k < prefix {
          let di = op + k
          let si = msrc + k
          if di >= dst.len() || si >= dst.len() { return ERR_BOMB_CAP as i64 }
          dst[di] = dst[si]
          k = k + 1usize
        }
      }
      // The final word can enter the next sequence by at most seven bytes.
      // It stays within the output cap, and only match_len bytes count.
      let mut from = msrc
      while k < match_len {
        let pair = read_u64_le(dst, from)
        write_u64_le(dst, op + k, pair)
        k = k + 8usize
        from = from + 8usize
      }
    } else {
      for k in 0usize..match_len {
        let di = op + k
        let si = msrc + k
        if di >= dst.len() || si >= dst.len() { return ERR_BOMB_CAP as i64 }
        dst[di] = dst[si]
      }
    }
    op = op + match_len
    last_match = match_len
  }
  // Reaching the end immediately after a match omits the literal sequence.
  ERR_TRUNCATED as i64
}

// ============================================================================
// 5. LZ4 Frame Format v1.6.x (Single-Thread + 15c `par for` Multi-Block)
// ============================================================================

fn block_max_from_bd_id(id: u8) -> usize {
  if id == 4u8 { return 65536usize }
  if id == 5u8 { return 262144usize }
  if id == 6u8 { return 1048576usize }
  if id == 7u8 { return 4194304usize }
  0usize
}

fn bd_id_from_block_size(bs: usize) -> u8 {
  if bs <= 65536usize { return 4u8 }
  if bs <= 262144usize { return 5u8 }
  if bs <= 1048576usize { return 6u8 }
  7u8
}

fn lz4_max_block_compressed(bs: usize) -> usize {
  bs + (bs / 255usize) + 32usize
}

fn lz4_write_header(
  dst: &mut [u8], src_len: usize, bd_id: u8, block_csum: bool,
  independent: bool, content_csum: bool, has_size: bool
) -> usize
  requires dst.len() >= 15usize
{
  store_le32(dst, 0usize, LZ4F_MAGIC)
  let mut flags = 0x40u8
  if independent { flags = flags | 0x20u8 }
  if block_csum { flags = flags | 0x10u8 }
  if has_size { flags = flags | 0x08u8 }
  if content_csum { flags = flags | 0x04u8 }
  dst[4usize] = flags
  dst[5usize] = bd_id << 4u8
  if has_size { write_u64_le(dst, 6usize, src_len as u64) }
  let end = if has_size { 14usize } else { 6usize }
  dst[end] = ((xxh32_buf(dst, 4usize, end - 4usize, 0u32) >> 8u32) & 255u32) as u8
  end + 1usize
}

// The file encoder and the timed round trip use exactly the same framing
// and raw-block fallback. The caller reserves room for the uncompressed block.
fn lz4_finish_block(
  src: &[u8], src_off: usize, b_len: usize,
  slot_out: &mut [u8], slot_off: usize, csize: i64, block_csum: bool
) -> usize {
  let mut payload_len: usize = 0usize
  if csize > 0i64 && (csize as usize) < b_len {
    payload_len = csize as usize
    store_le32(slot_out, slot_off, payload_len as u32)
  } else {
    payload_len = b_len
    store_le32(slot_out, slot_off, (b_len as u32) | LZ4_UNCOMPRESSED_FLAG)
    copy_bytes_fast(slot_out, slot_off + 4usize, src, src_off, b_len)
  }
  let mut total: usize = 4usize + payload_len
  if block_csum {
    let bck: u32 = xxh32_buf(slot_out, slot_off + 4usize, payload_len, 0u32)
    store_le32(slot_out, slot_off + total, bck)
    total = total + 4usize
  }
  total
}

// Each parallel worker writes a distinct maximum-size slot. The writer
// closes gaps in order. The destination never passes unread source, even
// when a partial decoded block overlaps the next slot.
fn compact_block(dst: &mut [u8], to: usize, from: usize, len: usize) -> ()
  requires to <= from && dst.len() >= from + len && dst.len() >= to + len
{
  if to == from { return }
  for i in 0usize..len { dst[to + i] = dst[from + i] }
}

fn lz4_compress_one_block_slot(
  src: &[u8], src_off: usize, b_len: usize, slot: &mut [u8],
  use_hc: bool, level: usize, block_csum: bool, acceleration: usize, favor_decode: bool, fast_slots: usize
) -> usize {
  region br {
    let csize = if use_hc {
      let mut ht = alloc<u32>(HC_HASH_SIZE * hc_pages(b_len)) in br
      let mut chain = alloc<u16>(HC_CHAIN_SIZE * hc_pages(b_len)) in br
      if ht.len() >= HC_HASH_SIZE && chain.len() >= HC_CHAIN_SIZE {
        lz4_compress_block_hc(src, src_off, b_len, slot, 4usize, slot.len - 8usize, level, ht, chain, 0usize, favor_decode)
      } else { 0i64 }
    } else {
      let mut ht = alloc<u64>(fast_slots) in br
      if ht.len() >= FAST_HASH_SIZE {
        lz4_compress_block_fast(src, src_off, b_len, slot, 4usize, slot.len - 8usize, ht, 0usize, acceleration)
      } else { 0i64 }
    }
    lz4_finish_block(src, src_off, b_len, slot, 0usize, csize, block_csum)
  }
}

#tile(120)
fn lz4_compress_blocks_par(
  src: &[u8], src_len: usize, block_size: usize, n_blocks: usize,
  stride: usize, slots: &mut [u8], slot_lens: &mut [usize],
  use_hc: bool, level: usize, block_csum: bool, acceleration: usize, group: usize, favor_decode: bool,
  fast_slots: usize
) -> ()
  requires slot_lens.len() >= n_blocks && slots.len() >= n_blocks * stride && group > 0usize
{
  // A worker owns a consecutive range of slots. Grouping makes even
  // two large blocks eligible for dispatch while respecting -T limits.
  let tasks = (n_blocks + group - 1usize) / group
  let step = stride * group
  par for w in 0usize..tasks {
    let chunk = &mut slots[(w * step)..((w + 1usize) * step)]
    let lens = &mut slot_lens[(w * group)..((w + 1usize) * group)]
    for i in 0usize..group {
      let bi = w * group + i
      if bi < n_blocks {
        let off = bi * block_size
        let rem = src_len - off
        let len = if rem < block_size { rem } else { block_size }
        lens[i] = lz4_compress_one_block_slot(
          src, off, len, &mut chunk[(i * stride)..((i + 1usize) * stride)],
          use_hc, level, block_csum, acceleration, favor_decode, fast_slots
        )
      }
    }
  }
}

fn lz4_compress_frame(
  src: &[u8], src_len: usize,
  dst: &mut [u8], dst_cap: usize,
  use_hc: bool, level: usize, block_size: usize,
  block_csum: bool, jobs: usize
) -> i64 {
  if dst_cap < 23usize || dst_cap > dst.len { return ERR_DST_FULL as i64 }
  let bd_id: u8 = bd_id_from_block_size(block_size)
  let bs: usize = block_max_from_bd_id(bd_id)

  let _ = lz4_write_header(dst, src_len, bd_id, block_csum, true, true, true)
  let mut op: usize = 15usize
  let n_blocks = (src_len + bs - 1usize) / bs

  let slot_stride = lz4_max_block_compressed(bs) + 16usize
  let slots_end = op + n_blocks * slot_stride
  if jobs > 1usize && n_blocks > 1usize && slots_end + 8usize <= dst_cap {
    region pr {
      let mut slot_lens = alloc<usize>(n_blocks) in pr
      let ssub: &mut [u8] = &mut dst[op..slots_end]
      if ssub.len() >= n_blocks * slot_stride {
        lz4_compress_blocks_par(
          src, src_len, bs, n_blocks, slot_stride, ssub, slot_lens,
          use_hc, level, block_csum, 1usize, 1usize, false, FAST_HASH_SIZE
        )
      }
      for bi in 0usize..n_blocks {
        let bl = slot_lens[bi]
        if bl == 0usize || bl > slot_stride { return ERR_DST_FULL as i64 }
        let cfrom = 15usize + bi * slot_stride
        if op <= cfrom && dst.len() >= cfrom + bl && dst.len() >= op + bl {
          compact_block(dst, op, cfrom, bl)
        }
        op = op + bl
      }
    }
  } else if n_blocks > 0usize {
    region sr {
      let mut ht_fast = alloc<u64>(FAST_HASH_SIZE) in sr
      let mut ht_hc = alloc<u32>(HC_HASH_SIZE * hc_pages(bs)) in sr
      let mut chain = alloc<u16>(HC_CHAIN_SIZE * hc_pages(bs)) in sr

      for bi in 0usize..n_blocks {
        let b_off: usize = bi * bs
        let rem: usize = src_len - b_off
        let b_len: usize = if rem < bs { rem } else { bs }
        let avail: usize = if dst_cap > op + 16usize { dst_cap - op - 16usize } else { 0usize }
        if avail < b_len { return ERR_DST_FULL as i64 }

        let csize: i64 = if use_hc {
          if ht_hc.len() >= HC_HASH_SIZE && chain.len() >= HC_CHAIN_SIZE {
            lz4_compress_block_hc(src, b_off, b_len, dst, op + 4usize, avail, level, ht_hc, chain, 0usize, false)
          } else { 0i64 }
        } else {
          lz4_compress_block_fast(src, b_off, b_len, dst, op + 4usize, avail, ht_fast, 0usize, 1usize)
        }

        op = op + lz4_finish_block(src, b_off, b_len, dst, op, csize, block_csum)
      }
    }
  }

  if op + 8usize > dst_cap { return ERR_DST_FULL as i64 }
  store_le32(dst, op, 0u32)
  op = op + 4usize
  let c_csum: u32 = xxh32_buf(src, 0usize, src_len, 0u32)
  store_le32(dst, op, c_csum)
  op = op + 4usize
  op as i64
}

fn lz4_decompress_one_block_slot(
  src: &[u8], off: usize, len: usize, raw: bool, slot: &mut [u8]
) -> i64 {
  if raw {
    if len > slot.len { return ERR_BOMB_CAP as i64 }
    copy_bytes_fast(slot, 0usize, src, off, len)
    return len as i64
  }
  lz4_decompress_block(src, off, len, slot, 0usize, slot.len, true)
}

#tile(120)
fn lz4_decompress_blocks_par(
  src: &[u8], b_offs: &[usize], b_lens: &[usize], b_uncomp: &[u8],
  n_blocks: usize, block_max: usize,
  slots: &mut [u8], out_lens: &mut [i64]
) -> ()
  requires b_offs.len() >= n_blocks && b_lens.len() >= n_blocks && b_uncomp.len() >= n_blocks && out_lens.len() >= n_blocks && slots.len() >= n_blocks * block_max
{
  par for bi in 0usize..n_blocks {
    out_lens[bi] = lz4_decompress_one_block_slot(
      src, b_offs[bi], b_lens[bi], b_uncomp[bi] != 0u8,
      &mut slots[(bi * block_max)..((bi + 1usize) * block_max)]
    )
  }
}

// Return the raw block word (zero marks the end) or a negative decoding
// error. Both serial and parallel paths must check the entire record.
fn lz4_next_block(
  src: &[u8], pos: usize, end: usize, block_max: usize, checksum: bool
) -> i64 {
  if end - pos < 4usize { return ERR_TRUNCATED as i64 }
  let word = load_le32(src, pos)
  if word == 0u32 { return 0i64 }
  let start = pos + 4usize
  let size = (word & LZ4_BLOCK_SIZE_MASK) as usize
  if size > block_max { return ERR_BOMB_CAP as i64 }
  if size > end - start { return ERR_TRUNCATED as i64 }
  if checksum {
    if end - start - size < 4usize { return ERR_TRUNCATED as i64 }
    if xxh32_buf(src, start, size, 0u32) != load_le32(src, start + size) { return ERR_BAD_CHECKSUM as i64 }
  }
  word as i64
}

fn lz4_decompress_frame(
  src: &[u8], src_len: usize,
  dst: &mut [u8], max_out: usize,
  jobs: usize
) -> i64 {
  let header = check_header(src, src_len, false)
  if header != LZ4_OK { return header as i64 }
  let flg = src[4usize]
  let block_max = block_max_from_bd_id(src[5usize] >> 4u8)
  let indep = (flg & 0x20u8) != 0u8
  let has_b_csum = (flg & 0x10u8) != 0u8
  let has_c_size = (flg & 0x08u8) != 0u8
  let has_c_csum = (flg & 0x04u8) != 0u8
  let expected_csize = if has_c_size { read_u64_le(src, 6usize) } else { 0u64 }
  if expected_csize > (max_out as u64) || expected_csize > (dst.len as u64) {
    return ERR_BOMB_CAP as i64
  }

  let eff_cap: usize = if max_out < dst.len { max_out } else { dst.len }
  let mut pos = frame_header_len(flg)
  let mut op: usize = 0usize

  if jobs > 1usize && indep && eff_cap >= 2usize * block_max {
    // First scan block descriptors and validate framing/checksums
    let max_blocks: usize = 4096usize
    region dr {
      let mut b_offs = alloc<usize>(max_blocks) in dr
      let mut b_lens = alloc<usize>(max_blocks) in dr
      let mut b_uncomp = alloc<u8>(max_blocks) in dr
      let mut n_blocks: usize = 0usize
      let mut saw_endmark: bool = false

      while pos < src_len {
        let record = lz4_next_block(src, pos, src_len, block_max, has_b_csum)
        if record < 0i64 { return record }
        pos = pos + 4usize
        if record == 0i64 {
          saw_endmark = true
          break
        }
        let is_uncomp = ((record as u32) & LZ4_UNCOMPRESSED_FLAG) != 0u32
        let bsize = ((record as u32) & LZ4_BLOCK_SIZE_MASK) as usize
        let boff = pos
        pos = pos + bsize + (if has_b_csum { 4usize } else { 0usize })
        // Bound the parallel index. Longer lists of short blocks can
        // restart in the serial path without growing memory.
        if n_blocks >= max_blocks {
          return lz4_decompress_frame(src, src_len, dst, max_out, 1usize)
        }
        b_offs[n_blocks] = boff
        b_lens[n_blocks] = bsize
        b_uncomp[n_blocks] = if is_uncomp { 1u8 } else { 0u8 }
        n_blocks = n_blocks + 1usize
      }

      if !saw_endmark { return ERR_MISSING_ENDMARK as i64 }

      if n_blocks > 1usize && n_blocks * block_max <= eff_cap {
        let mut out_lens = alloc<i64>(n_blocks) in dr
        if b_offs.len() >= n_blocks && b_lens.len() >= n_blocks && b_uncomp.len() >= n_blocks && out_lens.len() >= n_blocks && dst.len() >= n_blocks * block_max {
          lz4_decompress_blocks_par(src, b_offs, b_lens, b_uncomp, n_blocks, block_max, dst, out_lens)
        }
        for bi in 0usize..n_blocks {
          if out_lens[bi] < 0i64 { return out_lens[bi] }
          let dl: usize = out_lens[bi] as usize
          if dl > eff_cap - op { return ERR_BOMB_CAP as i64 }
          let dfrom = bi * block_max
          if op <= dfrom && dst.len() >= dfrom + dl && dst.len() >= op + dl {
            compact_block(dst, op, dfrom, dl)
          }
          op = op + dl
        }
      } else {
        for bi in 0usize..n_blocks {
          let avail: usize = eff_cap - op
          let bcap: usize = if avail < block_max { avail } else { block_max }
          let dl = lz4_decompress_one_block_slot(
            src, b_offs[bi], b_lens[bi], b_uncomp[bi] != 0u8, &mut dst[op..(op + bcap)]
          )
          if dl < 0i64 { return dl }
          op = op + (dl as usize)
        }
      }
    }
  } else {
    let mut saw_endmark: bool = false
    while pos < src_len {
      let record = lz4_next_block(src, pos, src_len, block_max, has_b_csum)
      if record < 0i64 { return record }
      pos = pos + 4usize
      if record == 0i64 {
        saw_endmark = true
        break
      }
      let is_uncomp = ((record as u32) & LZ4_UNCOMPRESSED_FLAG) != 0u32
      let bsize = ((record as u32) & LZ4_BLOCK_SIZE_MASK) as usize
      let boff = pos
      pos = pos + bsize + (if has_b_csum { 4usize } else { 0usize })
      let avail: usize = eff_cap - op
      let bcap: usize = if avail < block_max { avail } else { block_max }
      if is_uncomp {
        if bsize > bcap { return ERR_BOMB_CAP as i64 }
        copy_bytes_fast(dst, op, src, boff, bsize)
        op = op + bsize
      } else {
        let r: i64 = lz4_decompress_block(src, boff, bsize, dst, op, bcap, indep)
        if r < 0i64 { return r }
        op = op + (r as usize)
      }
    }
    if !saw_endmark { return ERR_MISSING_ENDMARK as i64 }
  }

  if has_c_csum {
    if src_len - pos < 4usize { return ERR_TRUNCATED as i64 }
    let want_cc: u32 = load_le32(src, pos)
    pos = pos + 4usize
    if xxh32_buf(dst, 0usize, op, 0u32) != want_cc { return ERR_BAD_CHECKSUM as i64 }
  }
  if pos != src_len { return ERR_TRAILING_GARBAGE as i64 }
  if has_c_size && (op as u64) != expected_csize { return ERR_BAD_HEADER as i64 }
  op as i64
}

// ============================================================================
// 6. Deterministic Structured Corpus Generator (Exact 3-Way Parity)
// ============================================================================

fn fill_corpus_block(buf: &mut [u8], off: usize, len: usize, seed_idx: usize, kind: usize) -> () {
  let dst = &mut buf[off..(off + len)]
  let mut s: u64 = wrapping_add(0x9E3779B97F4A7C15u64, wrapping_mul((seed_idx as u64) + 1u64, 0xBF58476D1CE4E5B9u64))
  let mut p: usize = 0usize
  if kind == 0usize {
    // Source-code-like structured ASCII with repeated identifiers & patterns
    let pat0: str = "fn compress_block(src: &[u8], dst: &mut [u8], len: usize) -> i64 { "
    let pat1: str = "let mut h: u32 = wrapping_mul(cur_w, 2654435761u32) >> 20u32; "
    let pat2: str = "if offset > 0 && offset <= 65535 { copy_match(dst, op, offset, ml); } "
    let pat3: str = "return (op - dst_off) as i64; } // block_id="
    while p < len {
      s = wrapping_add(wrapping_mul(s, 6364136223846793005u64), 1442695040888963407u64)
      let sel: usize = ((s >> 32u64) & 3u64) as usize
      let chosen: str = if sel == 0usize { pat0 } else if sel == 1usize { pat1 } else if sel == 2usize { pat2 } else { pat3 }
      let n: usize = chosen.len()
      let take: usize = if p + n <= len { n } else { len - p }
      for k in 0usize..take {
        let di: usize = p + k
        if di < dst.len() { dst[di] = str_byte(chosen, k) }
      }
      p = p + take
      if p + 4usize <= len {
        let b0 = (48u64 + ((s >> 8u64) % 10u64)) as u32
        let b1 = (48u64 + ((s >> 16u64) % 10u64)) as u32
        let b2 = (97u64 + ((s >> 24u64) % 26u64)) as u32
        store_le32(dst, p, b0 | (b1 << 8u32) | (b2 << 16u32) | (10u32 << 24u32))
        p = p + 4usize
      }
    }
  } else if kind == 1usize {
    // JSON telemetry records with repeating keys & varying numeric fields
    let j0: str = "{\"ts\":173517"
    let j1: str = ",\"node\":\"quantum-m5-core-"
    let j2: str = "\",\"codec\":\"lz4_hc\",\"ratio\":0."
    let j3: str = ",\"status\":\"VERIFIED\"}\n"
    while p < len {
      s = wrapping_add(wrapping_mul(s, 6364136223846793005u64), 1442695040888963407u64)
      let mut k: usize = 0usize
      let n0 = j0.len()
      let t0 = if p + n0 <= len { n0 } else { len - p }
      for i in 0usize..t0 {
        let di: usize = p + i
        if di < dst.len() { dst[di] = str_byte(j0, i) }
      }
      p = p + t0
      if p + 4usize <= len {
        let d0 = (48u64 + (s % 10u64)) as u32
        let d1 = (48u64 + ((s >> 4u64) % 10u64)) as u32
        let d2 = (48u64 + ((s >> 8u64) % 10u64)) as u32
        let d3 = (48u64 + ((s >> 12u64) % 10u64)) as u32
        store_le32(dst, p, d0 | (d1 << 8u32) | (d2 << 16u32) | (d3 << 24u32))
        p = p + 4usize
      } else {
        for d in 0usize..4usize {
          if p < len && p < dst.len() { dst[p] = (48u64 + ((s >> ((d * 4usize) as u64)) % 10u64)) as u8; p = p + 1usize }
        }
      }
      let n1 = j1.len()
      let t1 = if p + n1 <= len { n1 } else { len - p }
      for i in 0usize..t1 {
        let di: usize = p + i
        if di < dst.len() { dst[di] = str_byte(j1, i) }
      }
      p = p + t1
      if p < len && p < dst.len() { dst[p] = (48u64 + ((s >> 20u64) % 10u64)) as u8; p = p + 1usize }
      let n2 = j2.len()
      let t2 = if p + n2 <= len { n2 } else { len - p }
      for i in 0usize..t2 {
        let di: usize = p + i
        if di < dst.len() { dst[di] = str_byte(j2, i) }
      }
      p = p + t2
      for d in 0usize..3usize {
        if p < len && p < dst.len() { dst[p] = (48u64 + ((s >> ((28usize + d * 4usize) as u64)) % 10u64)) as u8; p = p + 1usize }
      }
      let n3 = j3.len()
      let t3 = if p + n3 <= len { n3 } else { len - p }
      for i in 0usize..t3 {
        let di: usize = p + i
        if di < dst.len() { dst[di] = str_byte(j3, i) }
      }
      p = p + t3
    }
  } else if kind == 2usize {
    // Repetitive RLE + periodic 2/3/4-byte wave telemetry (exercises overlapping RLE copy)
    while p < len {
      s = wrapping_add(wrapping_mul(s, 6364136223846793005u64), 1442695040888963407u64)
      let mode: usize = ((s >> 40u64) & 3u64) as usize
      let run: usize = 16usize + (((s >> 16u64) & 63u64) as usize)
      let b0: u8 = ((s >> 8u64) & 255u64) as u8
      let b1: u8 = ((s >> 24u64) & 255u64) as u8
      let b2: u8 = ((s >> 32u64) & 255u64) as u8
      let take: usize = if p + run <= len { run } else { len - p }
      if mode == 0usize {
        let fsub: &mut [u8] = &mut dst[p..(p + take)]
        if fsub.len() >= take { fill_span(fsub, b0, take) }
        p = p + take
      } else if mode == 1usize {
        let pair16: u32 = (b0 as u32) | ((b1 as u32) << 8u32)
        let w32: u32 = pair16 | (pair16 << 16u32)
        let mut k: usize = 0usize
        while k + 4usize <= take {
          store_le32(dst, p + k, w32)
          k = k + 4usize
        }
        while k < take {
          let di: usize = p + k
          if di < dst.len() { dst[di] = if (k & 1usize) == 0usize { b0 } else { b1 } }
          k = k + 1usize
        }
        p = p + take
      } else if mode == 2usize {
        let mut k: usize = 0usize
        while k + 3usize <= take {
          let d0: usize = p + k
          let d1: usize = d0 + 1usize
          let d2: usize = d0 + 2usize
          if d2 < dst.len() {
            dst[d0] = b0
            dst[d1] = b1
            dst[d2] = b2
          }
          k = k + 3usize
        }
        while k < take {
          let r3: usize = k % 3usize
          let di: usize = p + k
          if di < dst.len() { dst[di] = if r3 == 0usize { b0 } else if r3 == 1usize { b1 } else { b2 } }
          k = k + 1usize
        }
        p = p + take
      } else {
        for k in 0usize..take {
          let di: usize = p + k
          if di < dst.len() { dst[di] = ((k * 7usize + (b0 as usize)) & 255usize) as u8 }
        }
        p = p + take
      }
    }
  } else if kind == 3usize {
    // Mixed binary: 60% repeated 64-byte structs + 40% high-entropy payload
    while p < len {
      s = wrapping_add(wrapping_mul(s, 6364136223846793005u64), 1442695040888963407u64)
      if ((s >> 48u64) & 7u64) < 5u64 {
        let base_v: u8 = ((s >> 32u64) & 15u64) as u8
        let take = if p + 32usize <= len { 32usize } else { len - p }
        for k in 0usize..take {
          dst[p + k] = wrapping_add(base_v, (k * 3usize) as u8)
        }
        p = p + take
      } else {
        for k in 0usize..16usize {
          s = wrapping_add(wrapping_mul(s, 6364136223846793005u64), 1442695040888963407u64)
          if p < len {
            dst[p] = ((s >> 33u64) & 255u64) as u8
            p = p + 1usize
          }
        }
      }
    }
  } else {
    // Pure high-entropy incompressible bytes (tests uncompressed block fallback)
    while p < len {
      s = wrapping_add(wrapping_mul(s, 6364136223846793005u64), 1442695040888963407u64)
      dst[p] = ((s >> 33u64) & 255u64) as u8
      p = p + 1usize
    }
  }
}

// ============================================================================
// 7. 20-Case Selftest (Exact 3-Way Parity across Phase, C++20, Python 3)
// ============================================================================

fn run_selftest(out_digest: &mut [u64]) -> i32 {
  region sr {
    let mut passed: i32 = 0i32
    let mut h: u64 = FNV_OFFSET

    // 1. xxHash-32 official test vectors: "", "a", "abc", "123456789"
    let mut tb = alloc<u8>(128usize) in sr
    let x_empty: u32 = xxh32_buf(tb, 0usize, 0usize, 0u32)
    tb[0usize] = 97u8
    let x_a: u32 = xxh32_buf(tb, 0usize, 1usize, 0u32)
    let _ = append_str(tb, 0usize, "abc")
    let x_abc: u32 = xxh32_buf(tb, 0usize, 3usize, 0u32)
    let _ = append_str(tb, 0usize, "123456789")
    let x_129: u32 = xxh32_buf(tb, 0usize, 9usize, 0u32)
    if x_empty == 0x02CC5D05u32 && x_a == 0x550D7456u32 && x_abc == 0x32D153FFu32 && x_129 == 0x937BAD67u32 {
      passed = passed + 1i32
    }
    h = fnv1a_u64(h, (x_empty as u64) ^ ((x_129 as u64) << 32u64))

    // 2. xxHash-32 multi-lane (101-byte buffer, seed=0 and seed=0x9E3779B1)
    for i in 0usize..101usize { tb[i] = ((i * 37usize + 13usize) & 255usize) as u8 }
    let x_101a: u32 = xxh32_buf(tb, 0usize, 101usize, 0u32)
    let x_101b: u32 = xxh32_buf(tb, 0usize, 101usize, XXH_P1)
    if x_101a == 0x584CFC0Du32 && x_101b == 0x3492BCF8u32 { passed = passed + 1i32 }
    h = fnv1a_u64(h, (x_101a as u64) ^ ((x_101b as u64) << 32u64))

    // Buffers for codec tests
    let mut src = alloc<u8>(262144usize) in sr
    let mut comp = alloc<u8>(300000usize) in sr
    let mut comp2 = alloc<u8>(300000usize) in sr
    let mut dec = alloc<u8>(262144usize) in sr

    // 3. Empty 0-byte frame round-trip
    let c3: i64 = lz4_compress_frame(src, 0usize, comp, 300000usize, false, 1usize, 65536usize, false, 1usize)
    let d3: i64 = if c3 > 0i64 { lz4_decompress_frame(comp, c3 as usize, dec, 262144usize, 1usize) } else { -1i64 }
    if c3 == 23i64 && d3 == 0i64 { passed = passed + 1i32 }
    h = fnv1a_bytes(h, comp, 0usize, if c3 > 0i64 { c3 as usize } else { 0usize })

    // 4. Tiny (< 13 bytes) payload round-trip
    let _ = append_str(src, 0usize, "Hello LZ4!")
    let c4: i64 = lz4_compress_frame(src, 10usize, comp, 300000usize, false, 1usize, 65536usize, false, 1usize)
    let d4: i64 = if c4 > 0i64 { lz4_decompress_frame(comp, c4 as usize, dec, 262144usize, 1usize) } else { -1i64 }
    if d4 == 10i64 && bytes_eq_fast(src, 0usize, dec, 0usize, 10usize) { passed = passed + 1i32 }
    h = fnv1a_bytes(h, comp, 0usize, if c4 > 0i64 { c4 as usize } else { 0usize })

    // 5. Overlapping RLE match copy (offset=1, offset=2, offset=3)
    for i in 0usize..512usize { src[i] = 65u8 }
    for i in 512usize..1024usize { src[i] = if (i & 1usize) == 0usize { 66u8 } else { 67u8 } }
    for i in 1024usize..1536usize {
      let r3: usize = i % 3usize
      src[i] = if r3 == 0usize { 88u8 } else if r3 == 1usize { 89u8 } else { 90u8 }
    }
    let c5: i64 = lz4_compress_frame(src, 1536usize, comp, 300000usize, false, 1usize, 65536usize, false, 1usize)
    let d5: i64 = if c5 > 0i64 { lz4_decompress_frame(comp, c5 as usize, dec, 262144usize, 1usize) } else { -1i64 }
    if c5 > 0i64 && c5 < 100i64 && d5 == 1536i64 && bytes_eq_fast(src, 0usize, dec, 0usize, 1536usize) {
      passed = passed + 1i32
    }
    h = fnv1a_bytes(h, comp, 0usize, if c5 > 0i64 { c5 as usize } else { 0usize })

    // 6. LZ4 Fast round-trip on 64 KiB structured source corpus
    fill_corpus_block(src, 0usize, 65536usize, 7usize, 0usize)
    let c6: i64 = lz4_compress_frame(src, 65536usize, comp, 300000usize, false, 1usize, 65536usize, false, 1usize)
    let d6: i64 = if c6 > 0i64 { lz4_decompress_frame(comp, c6 as usize, dec, 262144usize, 1usize) } else { -1i64 }
    if c6 > 0i64 && c6 < 30000i64 && d6 == 65536i64 && bytes_eq_fast(src, 0usize, dec, 0usize, 65536usize) {
      passed = passed + 1i32
    }
    h = fnv1a_bytes(h, comp, 0usize, if c6 > 0i64 { c6 as usize } else { 0usize })

    // 7. LZ4-HC level 9 round-trip & strictly smaller than LZ4 Fast
    let c7: i64 = lz4_compress_frame(src, 65536usize, comp2, 300000usize, true, 9usize, 65536usize, false, 1usize)
    let d7: i64 = if c7 > 0i64 { lz4_decompress_frame(comp2, c7 as usize, dec, 262144usize, 1usize) } else { -1i64 }
    if c7 > 0i64 && c7 < c6 && d7 == 65536i64 && bytes_eq_fast(src, 0usize, dec, 0usize, 65536usize) {
      passed = passed + 1i32
    }
    h = fnv1a_bytes(h, comp2, 0usize, if c7 > 0i64 { c7 as usize } else { 0usize })

    // 8. High-entropy incompressible data -> uncompressed block fallback (0x80000000)
    fill_corpus_block(src, 0usize, 4096usize, 99usize, 4usize)
    let c8: i64 = lz4_compress_frame(src, 4096usize, comp, 300000usize, false, 1usize, 65536usize, false, 1usize)
    let bword8: u32 = if c8 >= 19i64 { load_le32(comp, 15usize) } else { 0u32 }
    let d8: i64 = if c8 > 0i64 { lz4_decompress_frame(comp, c8 as usize, dec, 262144usize, 1usize) } else { -1i64 }
    if (bword8 & LZ4_UNCOMPRESSED_FLAG) != 0u32 && d8 == 4096i64 && bytes_eq_fast(src, 0usize, dec, 0usize, 4096usize) {
      passed = passed + 1i32
    }
    h = fnv1a_u64(h, bword8 as u64)

    // 9. Multi-block (3 x 64 KiB = 196,608 B) independent framing + block checksums + par for
    fill_corpus_block(src, 0usize, 65536usize, 10usize, 0usize)
    fill_corpus_block(src, 65536usize, 65536usize, 11usize, 1usize)
    fill_corpus_block(src, 131072usize, 65536usize, 12usize, 2usize)
    let c9_1: i64 = lz4_compress_frame(src, 196608usize, comp, 300000usize, false, 1usize, 65536usize, true, 1usize)
    let c9_p: i64 = lz4_compress_frame(src, 196608usize, comp2, 300000usize, false, 1usize, 65536usize, true, 4usize)
    let d9: i64 = if c9_p > 0i64 { lz4_decompress_frame(comp2, c9_p as usize, dec, 262144usize, 4usize) } else { -1i64 }
    let fast_ok = c9_1 > 0i64 && c9_1 == c9_p && bytes_eq_fast(comp, 0usize, comp2, 0usize, c9_1 as usize) &&
                  d9 == 196608i64 && bytes_eq_fast(src, 0usize, dec, 0usize, 196608usize)
    h = fnv1a_bytes(h, comp, 0usize, if c9_1 > 0i64 { c9_1 as usize } else { 0usize })
    let hc_serial = lz4_compress_frame(src, 196608usize, comp, 300000usize, true, 9usize, 65536usize, true, 1usize)
    let hc_par = lz4_compress_frame(src, 196608usize, comp2, 300000usize, true, 9usize, 65536usize, true, 4usize)
    let hc_ok = hc_serial > 0i64 && hc_serial == hc_par && bytes_eq_fast(comp, 0usize, comp2, 0usize, hc_serial as usize) &&
                lz4_decompress_frame(comp2, hc_par as usize, dec, 262144usize, 4usize) == 196608i64 &&
                bytes_eq_fast(src, 0usize, dec, 0usize, 196608usize)

    // A short first block moves the second block one byte left. Verify the
    // overlapped move and the following block against the original bytes.
    let lengths = [65535usize, 65536usize, 2usize]
    let _ = lz4_write_header(comp, 131073usize, 4u8, false, true, true, true)
    let mut pos = 15usize
    let mut off = 0usize
    for i in 0usize..3usize {
      let size = lengths[i]
      pos = pos + lz4_finish_block(src, off, size, comp, pos, 0i64, false)
      off = off + size
    }
    store_le32(comp, pos, 0u32)
    store_le32(comp, pos + 4usize, xxh32_buf(src, 0usize, off, 0u32))
    if fast_ok && hc_ok && lz4_decompress_frame(comp, pos + 8usize, dec, 262144usize, 4usize) == (off as i64) &&
       bytes_eq_fast(src, 0usize, dec, 0usize, off) {
      passed = passed + 1i32
    }

    // 10. Round-trip every HC level. On this JSON corpus level 9 must
    // produce a frame at least as small as level 1.
    fill_corpus_block(src, 0usize, 16384usize, 21usize, 1usize)
    let mut first_size = 0i64
    let mut last_size = 0i64
    let mut levels_ok = true
    for level in 1usize..10usize {
      last_size = lz4_compress_frame(src, 16384usize, comp2, 300000usize, true, level, 65536usize, false, 1usize)
      if level == 1usize { first_size = last_size }
      if last_size <= 0i64 || lz4_decompress_frame(comp2, last_size as usize, dec, 262144usize, 1usize) != 16384i64 ||
         !bytes_eq_fast(src, 0usize, dec, 0usize, 16384usize) {
        levels_ok = false
        break
      }
    }
    if levels_ok && last_size <= first_size { passed = passed + 1i32 }
    h = fnv1a_bytes(h, comp2, 0usize, if last_size > 0i64 { last_size as usize } else { 0usize })

    // Build a clean reference frame in `comp` (with block checksum) for corruption tests
    fill_corpus_block(src, 0usize, 2048usize, 33usize, 0usize)
    let ref_len: usize = lz4_compress_frame(src, 2048usize, comp, 300000usize, false, 1usize, 65536usize, true, 1usize) as usize

    // 11. Bad magic -> ERR_BAD_MAGIC
    copy_bytes_fast(comp2, 0usize, comp, 0usize, ref_len)
    comp2[0usize] = comp2[0usize] ^ 1u8
    if lz4_decompress_frame(comp2, ref_len, dec, 262144usize, 1usize) == (ERR_BAD_MAGIC as i64) { passed = passed + 1i32 }
    h = fnv1a_u64(h, 11u64)

    // 12. Bad header checksum (HC) -> ERR_BAD_HC
    copy_bytes_fast(comp2, 0usize, comp, 0usize, ref_len)
    comp2[14usize] = comp2[14usize] ^ 1u8
    if lz4_decompress_frame(comp2, ref_len, dec, 262144usize, 1usize) == (ERR_BAD_HC as i64) { passed = passed + 1i32 }
    h = fnv1a_u64(h, 12u64)

    // 13. Bad content checksum -> ERR_BAD_CHECKSUM
    copy_bytes_fast(comp2, 0usize, comp, 0usize, ref_len)
    comp2[ref_len - 1usize] = comp2[ref_len - 1usize] ^ 1u8
    if lz4_decompress_frame(comp2, ref_len, dec, 262144usize, 1usize) == (ERR_BAD_CHECKSUM as i64) { passed = passed + 1i32 }
    h = fnv1a_u64(h, 13u64)

    // 14. Bad block checksum -> ERR_BAD_CHECKSUM
    copy_bytes_fast(comp2, 0usize, comp, 0usize, ref_len)
    comp2[ref_len - 9usize] = comp2[ref_len - 9usize] ^ 1u8
    if lz4_decompress_frame(comp2, ref_len, dec, 262144usize, 1usize) == (ERR_BAD_CHECKSUM as i64) { passed = passed + 1i32 }
    h = fnv1a_u64(h, 14u64)

    // 15. Reserved FLG/BD bits -> ERR_BAD_HEADER
    copy_bytes_fast(comp2, 0usize, comp, 0usize, ref_len)
    comp2[4usize] = comp2[4usize] | 0x02u8
    if lz4_decompress_frame(comp2, ref_len, dec, 262144usize, 1usize) == (ERR_BAD_HEADER as i64) { passed = passed + 1i32 }
    h = fnv1a_u64(h, 15u64)

    // 16. Offset 0 in LZ4 block -> ERR_BAD_OFFSET
    let mut bad_blk = alloc<u8>(16usize) in sr
    bad_blk[0usize] = 0x10u8; bad_blk[1usize] = 65u8; bad_blk[2usize] = 0u8; bad_blk[3usize] = 0u8
    if lz4_decompress_block(bad_blk, 0usize, 4usize, dec, 0usize, 64usize, true) == (ERR_BAD_OFFSET as i64) {
      passed = passed + 1i32
    }
    h = fnv1a_u64(h, 16u64)

    // 17. OOB match offset (> decoded bytes so far) -> ERR_OOB_MATCH
    bad_blk[0usize] = 0x10u8; bad_blk[1usize] = 65u8; bad_blk[2usize] = 5u8; bad_blk[3usize] = 0u8
    if lz4_decompress_block(bad_blk, 0usize, 4usize, dec, 0usize, 64usize, true) == (ERR_OOB_MATCH as i64) {
      passed = passed + 1i32
    }
    h = fnv1a_u64(h, 17u64)

    // 18. Truncation and malformed endings, plus the exact 12-byte boundary
    bad_blk[2usize] = 1u8
    let missing = lz4_decompress_block(bad_blk, 0usize, 4usize, dec, 0usize, 64usize, true)
    bad_blk[0usize] = 0x1Au8
    bad_blk[4usize] = 0x40u8
    for i in 5usize..10usize { bad_blk[i] = 66u8 }
    let short_tail = lz4_decompress_block(bad_blk, 0usize, 9usize, dec, 0usize, 64usize, true)
    bad_blk[0usize] = 0x10u8
    bad_blk[4usize] = 0x50u8
    let late_match = lz4_decompress_block(bad_blk, 0usize, 10usize, dec, 0usize, 64usize, true)
    bad_blk[0usize] = 0x13u8
    let boundary = lz4_decompress_block(bad_blk, 0usize, 10usize, dec, 0usize, 64usize, true)
    if missing == (ERR_TRUNCATED as i64) && short_tail == (ERR_BAD_BLOCK as i64) &&
        late_match == (ERR_BAD_BLOCK as i64) && boundary == 13i64 &&
        lz4_decompress_frame(comp, ref_len - 12usize, dec, 262144usize, 1usize) == (ERR_TRUNCATED as i64) {
      passed = passed + 1i32
    }
    h = fnv1a_u64(h, 18u64)

    // 19. Missing EndMark (EOF right after block + block_csum) -> ERR_MISSING_ENDMARK
    if lz4_decompress_frame(comp, ref_len - 8usize, dec, 262144usize, 1usize) == (ERR_MISSING_ENDMARK as i64) {
      passed = passed + 1i32
    }
    h = fnv1a_u64(h, 19u64)

    // 20. Trailing garbage -> ERR_TRAILING_GARBAGE & Bomb cap -> ERR_BOMB_CAP
    copy_bytes_fast(comp2, 0usize, comp, 0usize, ref_len)
    comp2[ref_len] = 0xAAu8
    let r20a: i64 = lz4_decompress_frame(comp2, ref_len + 1usize, dec, 262144usize, 1usize)
    let r20b: i64 = lz4_decompress_frame(comp, ref_len, dec, 512usize, 1usize)
    if r20a == (ERR_TRAILING_GARBAGE as i64) && r20b == (ERR_BOMB_CAP as i64) {
      passed = passed + 1i32
    }
    h = fnv1a_u64(h, 20u64)

    out_digest[0usize] = h
    passed
  }
}

// ============================================================================
// 8. Multi-Block Benchmark (1c & 15c `par for`, Reused Workspace per Block)
// ============================================================================

fn bench_finish_block(
  src: &[u8], src_off: usize, block_size: usize, csize: i64,
  comp: &mut [u8], dec: &mut [u8], out_csize: &mut [usize]
) -> u64
  requires out_csize.len() >= 1usize
{
  if csize < 0i64 || comp.len() < 15usize { return 0u64 }
  let _ = lz4_write_header(comp, block_size, bd_id_from_block_size(block_size), false, true, true, true)
  let op_end = 15usize + lz4_finish_block(src, src_off, block_size, comp, 15usize, csize, false)
  store_le32(comp, op_end, 0u32)
  let csum: u32 = xxh32_buf(src, src_off, block_size, 0u32)
  store_le32(comp, op_end + 4usize, csum)
  let frame_len: usize = op_end + 8usize

  // Strict decode + checksum verification
  let dlen: i64 = lz4_decompress_frame(comp, frame_len, dec, block_size, 1usize)
  if dlen != (block_size as i64) { return 0u64 }

  out_csize[0usize] = frame_len
  let mut h: u64 = FNV_OFFSET
  h = fnv1a_u64(h, frame_len as u64)
  h = fnv1a_u64(h, csum as u64)
  h = fnv1a_u64(h, xxh32_buf(comp, 0usize, frame_len, 0u32) as u64)
  // lz4_decompress_frame already verified xxh32(dec, 0..block_size) == csum.
  h = fnv1a_u64(h, csum as u64)
  h
}

#tile(120)
fn bench_par_blocks_fast(
  src: &[u8], n_blocks: usize, block_size: usize,
  b_dig: &mut [u64], b_csz: &mut [usize]
) -> ()
  requires b_dig.len() >= n_blocks && b_csz.len() >= n_blocks
{
  let total_slots: usize = if n_blocks >= 120usize { n_blocks } else { 120usize }
  let comp_cap: usize = lz4_max_block_compressed(block_size) + 64usize
  par for bi in 0usize..total_slots {
    if bi < n_blocks {
      region wr {
        let mut dec = alloc<u8>(block_size) in wr
        let mut comp = alloc<u8>(comp_cap) in wr
        let mut ht_fast = alloc<u64>(FAST_HASH_SIZE) in wr
        let mut csz = alloc<usize>(1usize) in wr
        let off = bi * block_size
        let r = lz4_compress_block_fast(src, off, block_size, comp, 19usize, comp_cap - 32usize, ht_fast, 0usize, 1usize)
        b_dig[bi] = bench_finish_block(src, off, block_size, r, comp, dec, csz)
        b_csz[bi] = csz[0usize]
      }
    }
  }
}

#tile(120)
fn bench_par_blocks_hc(
  src: &[u8], n_blocks: usize, block_size: usize,
  level: usize,
  b_dig: &mut [u64], b_csz: &mut [usize]
) -> ()
  requires b_dig.len() >= n_blocks && b_csz.len() >= n_blocks
{
  let total_slots: usize = if n_blocks >= 120usize { n_blocks } else { 120usize }
  let comp_cap: usize = lz4_max_block_compressed(block_size) + 64usize
  par for bi in 0usize..total_slots {
    if bi < n_blocks {
      region wr {
        let pages = hc_pages(block_size)
        let mut ht_hc = alloc<u32>(HC_HASH_SIZE * pages) in wr
        let mut csz = alloc<usize>(1usize) in wr
        region hist {
          let mut chain = alloc<u16>(HC_CHAIN_SIZE * pages) in hist
          region frame {
            let mut comp = alloc<u8>(comp_cap) in frame
            let off = bi * block_size
            let r = if ht_hc.len() >= HC_HASH_SIZE && chain.len() >= HC_CHAIN_SIZE {
              lz4_compress_block_hc(src, off, block_size, comp, 19usize, comp_cap - 32usize, level, ht_hc, chain, 0usize, false)
            } else { 0i64 }
            region output {
              let mut dec = alloc<u8>(block_size) in output
              b_dig[bi] = bench_finish_block(src, off, block_size, r, comp, dec, csz)
              b_csz[bi] = csz[0usize]
            }
          }
        }
      }
    }
  }
}

// ============================================================================
// 9. Pure-Phase 1600x900 RGBA8 DEFLATE Phase Quantum Dashboard PNG
// ============================================================================

fn crc32_ieee_slice(buf: &[u8], len: usize) -> u32
  requires buf.len() >= len
{
  let mut c: u32 = 0xFFFFFFFFu32
  for i in 0usize..len {
    c = c ^ (buf[i] as u32)
    for _b in 0usize..8usize {
      if (c & 1u32) != 0u32 { c = (c >> 1u32) ^ 0xEDB88320u32 } else { c = c >> 1u32 }
    }
  }
  c ^ 0xFFFFFFFFu32
}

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

fn bw_put_lsb(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], val: u32, count: u32) -> () {
  if pos.len() < 1usize || acc.len() < 1usize || nbits.len() < 1usize { return }
  acc[0usize] = acc[0usize] | ((val as u64) << (nbits[0usize] as u64))
  nbits[0usize] = nbits[0usize] + count
  while nbits[0usize] >= 8u32 {
    let op: usize = pos[0usize]
    if op < out.len() {
      out[op] = (acc[0usize] & 255u64) as u8
      pos[0usize] = op + 1usize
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
  if sym <= 143u32 { bw_put_msb(out, pos, acc, nbits, 0x30u32 + sym, 8u32) }
  else if sym <= 255u32 { bw_put_msb(out, pos, acc, nbits, 0x190u32 + (sym - 144u32), 9u32) }
  else if sym <= 279u32 { bw_put_msb(out, pos, acc, nbits, sym - 256u32, 7u32) }
  else { bw_put_msb(out, pos, acc, nbits, 0xc0u32 + (sym - 280u32), 8u32) }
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
    while li < 28usize {
      let li1: usize = li + 1usize
      if li1 >= lb.len() || lb[li1] > mlen { break }
      li = li1
    }
  }
  deflate_emit_lit(out, pos, acc, nbits, 257u32 + (li as u32))
  if li < le.len() && li < lb.len() && le[li] > 0u32 { bw_put_lsb(out, pos, acc, nbits, (mlen - lb[li]) as u32, le[li]) }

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
  while di < 29usize {
    let di1: usize = di + 1usize
    if di1 >= db.len() || db[di1] > dist { break }
    di = di1
  }
  bw_put_msb(out, pos, acc, nbits, di as u32, 5u32)
  if di < de.len() && di < db.len() && de[di] > 0u32 { bw_put_lsb(out, pos, acc, nbits, (dist - db[di]) as u32, de[di]) }
}

fn crc32_ieee_range(buf: &[u8], start: usize, len: usize) -> u32 {
  if start > buf.len() || len > buf.len() - start { return 0u32 }
  let s: &[u8] = &buf[start..(start + len)]
  if s.len() >= len { crc32_ieee_slice(s, len) } else { 0u32 }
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
      if drow >= fbuf.len() { return -1i64 }
      fbuf[drow] = 0u8
      copy_bytes_fast(fbuf, drow + 1usize, rgba, srow, row_bytes)
    }
    let adler: u32 = png_adler32(fbuf, raw_len)

    if out.len() < 8usize { return -1i64 }
    out[0usize] = 137u8; out[1usize] = 80u8; out[2usize] = 78u8; out[3usize] = 71u8
    out[4usize] = 13u8; out[5usize] = 10u8; out[6usize] = 26u8; out[7usize] = 10u8
    let mut p: usize = 8usize

    write_u32_be(out, p, 13u32); p = p + 4usize
    let ihdr_s: usize = p
    let p1: usize = p + 1usize
    let p2: usize = p + 2usize
    let p3: usize = p + 3usize
    if p >= out.len() || p1 >= out.len() || p2 >= out.len() || p3 >= out.len() { return -1i64 }
    out[p] = 73u8; out[p1] = 72u8; out[p2] = 68u8; out[p3] = 82u8; p = p + 4usize
    write_u32_be(out, p, w as u32); p = p + 4usize
    write_u32_be(out, p, h as u32); p = p + 4usize
    let q1: usize = p + 1usize
    let q2: usize = p + 2usize
    let q3: usize = p + 3usize
    let q4: usize = p + 4usize
    if p >= out.len() || q1 >= out.len() || q2 >= out.len() || q3 >= out.len() || q4 >= out.len() { return -1i64 }
    out[p] = 8u8; out[q1] = 6u8; out[q2] = 0u8; out[q3] = 0u8; out[q4] = 0u8; p = p + 5usize
    let ihdr_crc: u32 = crc32_ieee_range(out, ihdr_s, p - ihdr_s)
    write_u32_be(out, p, ihdr_crc); p = p + 4usize

    let idat_len_pos: usize = p; p = p + 4usize
    let idat_crc_s: usize = p
    let r1: usize = p + 1usize
    let r2: usize = p + 2usize
    let r3: usize = p + 3usize
    if p >= out.len() || r1 >= out.len() || r2 >= out.len() || r3 >= out.len() { return -1i64 }
    out[p] = 73u8; out[r1] = 68u8; out[r2] = 65u8; out[r3] = 84u8; p = p + 4usize
    let zlib_s: usize = p
    let z1: usize = p + 1usize
    if p >= out.len() || z1 >= out.len() { return -1i64 }
    out[p] = 120u8; out[z1] = 1u8; p = p + 2usize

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
          let d: usize = if di < dists.len() { dists[di] } else { 0usize }
          if d > 0usize && i >= d && d <= 32768usize {
            let mut m: usize = 0usize
            while m < max_m {
              let im: usize = i + m
              let dm: usize = i - d + m
              if im >= fbuf.len() || dm >= fbuf.len() { break }
              if fbuf[im] != fbuf[dm] { break }
              m = m + 1usize
            }
            if m >= 3usize && m > best_len { best_len = m; best_dist = d }
          }
        }
      }
      if best_len >= 3usize {
        deflate_emit_match(out, pos, acc, nbits, best_len, best_dist)
        i = i + best_len
      } else {
        if i >= fbuf.len() { return -1i64 }
        deflate_emit_lit(out, pos, acc, nbits, fbuf[i] as u32)
        i = i + 1usize
      }
    }
    deflate_emit_lit(out, pos, acc, nbits, 256u32)
    if nbits[0usize] > 0u32 { bw_put_lsb(out, pos, acc, nbits, 0u32, 8u32 - nbits[0usize]) }
    p = pos[0usize]
    write_u32_be(out, p, adler); p = p + 4usize
    write_u32_be(out, idat_len_pos, (p - zlib_s) as u32)
    let idat_crc: u32 = crc32_ieee_range(out, idat_crc_s, p - idat_crc_s)
    write_u32_be(out, p, idat_crc); p = p + 4usize

    write_u32_be(out, p, 0u32); p = p + 4usize
    let iend_s: usize = p
    let e1: usize = p + 1usize
    let e2: usize = p + 2usize
    let e3: usize = p + 3usize
    if p >= out.len() || e1 >= out.len() || e2 >= out.len() || e3 >= out.len() { return -1i64 }
    out[p] = 73u8; out[e1] = 69u8; out[e2] = 78u8; out[e3] = 68u8; p = p + 4usize
    let iend_crc: u32 = crc32_ieee_range(out, iend_s, 4usize)
    write_u32_be(out, p, iend_crc); p = p + 4usize
    p as i64
  }
}

fn fill_rect(rgba: &mut [u8], w: usize, h: usize, x0: usize, y0: usize, rw: usize, rh: usize, col: u32) -> () {
  let r: u8 = ((col >> 16u32) & 255u32) as u8
  let g: u8 = ((col >> 8u32) & 255u32) as u8
  let b: u8 = (col & 255u32) as u8
  let y1: usize = if y0 + rh < h { y0 + rh } else { h }
  let x1: usize = if x0 + rw < w { x0 + rw } else { w }
  let mut y: usize = y0
  while y < y1 {
    let mut x: usize = x0
    while x < x1 {
      let o: usize = (y * w + x) * 4usize
      let o1: usize = o + 1usize
      let o2: usize = o + 2usize
      let o3: usize = o + 3usize
      if o3 < rgba.len() && o < rgba.len() && o1 < rgba.len() && o2 < rgba.len() {
        rgba[o] = r; rgba[o1] = g; rgba[o2] = b; rgba[o3] = 255u8
      }
      x = x + 1usize
    }
    y = y + 1usize
  }
}

fn draw_box(rgba: &mut [u8], w: usize, h: usize, x0: usize, y0: usize, rw: usize, rh: usize, bw: usize, fill: u32, brd: u32) -> () {
  fill_rect(rgba, w, h, x0, y0, rw, rh, fill)
  fill_rect(rgba, w, h, x0, y0, rw, bw, brd)
  fill_rect(rgba, w, h, x0, y0 + rh - bw, rw, bw, brd)
  fill_rect(rgba, w, h, x0, y0, bw, rh, brd)
  fill_rect(rgba, w, h, x0 + rw - bw, y0, bw, rh, brd)
}

fn glyph_row(c: u8, row: usize) -> u8 {
  if row >= 7usize { return 0u8 }
  let ch: u8 = if c >= 97u8 && c <= 122u8 { c - 32u8 } else { c }
  if ch == 65u8 { let g = [14u8,17u8,17u8,31u8,17u8,17u8,17u8]; if row < g.len() { return g[row] } else { return 0u8 } }
  if ch == 66u8 { let g = [30u8,17u8,17u8,30u8,17u8,17u8,30u8]; if row < g.len() { return g[row] } else { return 0u8 } }
  if ch == 67u8 { let g = [14u8,17u8,16u8,16u8,16u8,17u8,14u8]; if row < g.len() { return g[row] } else { return 0u8 } }
  if ch == 68u8 { let g = [28u8,18u8,17u8,17u8,17u8,18u8,28u8]; if row < g.len() { return g[row] } else { return 0u8 } }
  if ch == 69u8 { let g = [31u8,16u8,16u8,30u8,16u8,16u8,31u8]; if row < g.len() { return g[row] } else { return 0u8 } }
  if ch == 70u8 { let g = [31u8,16u8,16u8,30u8,16u8,16u8,16u8]; if row < g.len() { return g[row] } else { return 0u8 } }
  if ch == 71u8 { let g = [14u8,17u8,16u8,23u8,17u8,17u8,14u8]; if row < g.len() { return g[row] } else { return 0u8 } }
  if ch == 72u8 { let g = [17u8,17u8,17u8,31u8,17u8,17u8,17u8]; if row < g.len() { return g[row] } else { return 0u8 } }
  if ch == 73u8 { let g = [14u8,4u8,4u8,4u8,4u8,4u8,14u8]; if row < g.len() { return g[row] } else { return 0u8 } }
  if ch == 74u8 { let g = [7u8,2u8,2u8,2u8,18u8,18u8,12u8]; if row < g.len() { return g[row] } else { return 0u8 } }
  if ch == 75u8 { let g = [17u8,18u8,20u8,24u8,20u8,18u8,17u8]; if row < g.len() { return g[row] } else { return 0u8 } }
  if ch == 76u8 { let g = [16u8,16u8,16u8,16u8,16u8,16u8,31u8]; if row < g.len() { return g[row] } else { return 0u8 } }
  if ch == 77u8 { let g = [17u8,27u8,21u8,21u8,17u8,17u8,17u8]; if row < g.len() { return g[row] } else { return 0u8 } }
  if ch == 78u8 { let g = [17u8,25u8,21u8,19u8,17u8,17u8,17u8]; if row < g.len() { return g[row] } else { return 0u8 } }
  if ch == 79u8 { let g = [14u8,17u8,17u8,17u8,17u8,17u8,14u8]; if row < g.len() { return g[row] } else { return 0u8 } }
  if ch == 80u8 { let g = [30u8,17u8,17u8,30u8,16u8,16u8,16u8]; if row < g.len() { return g[row] } else { return 0u8 } }
  if ch == 81u8 { let g = [14u8,17u8,17u8,17u8,21u8,18u8,13u8]; if row < g.len() { return g[row] } else { return 0u8 } }
  if ch == 82u8 { let g = [30u8,17u8,17u8,30u8,20u8,18u8,17u8]; if row < g.len() { return g[row] } else { return 0u8 } }
  if ch == 83u8 { let g = [15u8,16u8,16u8,14u8,1u8,1u8,30u8]; if row < g.len() { return g[row] } else { return 0u8 } }
  if ch == 84u8 { let g = [31u8,4u8,4u8,4u8,4u8,4u8,4u8]; if row < g.len() { return g[row] } else { return 0u8 } }
  if ch == 85u8 { let g = [17u8,17u8,17u8,17u8,17u8,17u8,14u8]; if row < g.len() { return g[row] } else { return 0u8 } }
  if ch == 86u8 { let g = [17u8,17u8,17u8,17u8,17u8,10u8,4u8]; if row < g.len() { return g[row] } else { return 0u8 } }
  if ch == 87u8 { let g = [17u8,17u8,17u8,21u8,21u8,27u8,17u8]; if row < g.len() { return g[row] } else { return 0u8 } }
  if ch == 88u8 { let g = [17u8,17u8,10u8,4u8,10u8,17u8,17u8]; if row < g.len() { return g[row] } else { return 0u8 } }
  if ch == 89u8 { let g = [17u8,17u8,10u8,4u8,4u8,4u8,4u8]; if row < g.len() { return g[row] } else { return 0u8 } }
  if ch == 90u8 { let g = [31u8,1u8,2u8,4u8,8u8,16u8,31u8]; if row < g.len() { return g[row] } else { return 0u8 } }
  if ch == 48u8 { let g = [14u8,17u8,19u8,21u8,25u8,17u8,14u8]; if row < g.len() { return g[row] } else { return 0u8 } }
  if ch == 49u8 { let g = [4u8,12u8,4u8,4u8,4u8,4u8,14u8]; if row < g.len() { return g[row] } else { return 0u8 } }
  if ch == 50u8 { let g = [14u8,17u8,1u8,6u8,8u8,16u8,31u8]; if row < g.len() { return g[row] } else { return 0u8 } }
  if ch == 51u8 { let g = [30u8,1u8,1u8,14u8,1u8,1u8,30u8]; if row < g.len() { return g[row] } else { return 0u8 } }
  if ch == 52u8 { let g = [2u8,6u8,10u8,18u8,31u8,2u8,2u8]; if row < g.len() { return g[row] } else { return 0u8 } }
  if ch == 53u8 { let g = [31u8,16u8,30u8,1u8,1u8,17u8,14u8]; if row < g.len() { return g[row] } else { return 0u8 } }
  if ch == 54u8 { let g = [14u8,16u8,30u8,17u8,17u8,17u8,14u8]; if row < g.len() { return g[row] } else { return 0u8 } }
  if ch == 55u8 { let g = [31u8,1u8,2u8,4u8,8u8,8u8,8u8]; if row < g.len() { return g[row] } else { return 0u8 } }
  if ch == 56u8 { let g = [14u8,17u8,17u8,14u8,17u8,17u8,14u8]; if row < g.len() { return g[row] } else { return 0u8 } }
  if ch == 57u8 { let g = [14u8,17u8,17u8,15u8,1u8,1u8,14u8]; if row < g.len() { return g[row] } else { return 0u8 } }
  if ch == 35u8 { let g = [10u8,10u8,31u8,10u8,31u8,10u8,10u8]; if row < g.len() { return g[row] } else { return 0u8 } }
  if ch == 45u8 { let g = [0u8,0u8,0u8,31u8,0u8,0u8,0u8]; if row < g.len() { return g[row] } else { return 0u8 } }
  if ch == 46u8 { let g = [0u8,0u8,0u8,0u8,0u8,12u8,12u8]; if row < g.len() { return g[row] } else { return 0u8 } }
  if ch == 58u8 { let g = [0u8,12u8,12u8,0u8,12u8,12u8,0u8]; if row < g.len() { return g[row] } else { return 0u8 } }
  if ch == 47u8 { let g = [1u8,2u8,2u8,4u8,8u8,8u8,16u8]; if row < g.len() { return g[row] } else { return 0u8 } }
  if ch == 37u8 { let g = [25u8,26u8,2u8,4u8,8u8,11u8,19u8]; if row < g.len() { return g[row] } else { return 0u8 } }
  if ch == 43u8 { let g = [0u8,4u8,4u8,31u8,4u8,4u8,0u8]; if row < g.len() { return g[row] } else { return 0u8 } }
  if ch == 61u8 { let g = [0u8,0u8,31u8,0u8,31u8,0u8,0u8]; if row < g.len() { return g[row] } else { return 0u8 } }
  if ch == 40u8 { let g = [2u8,4u8,8u8,8u8,8u8,4u8,2u8]; if row < g.len() { return g[row] } else { return 0u8 } }
  if ch == 41u8 { let g = [8u8,4u8,2u8,2u8,2u8,4u8,8u8]; if row < g.len() { return g[row] } else { return 0u8 } }
  if ch == 95u8 { let g = [0u8,0u8,0u8,0u8,0u8,0u8,31u8]; if row < g.len() { return g[row] } else { return 0u8 } }
  if ch == 124u8 { let g = [4u8,4u8,4u8,4u8,4u8,4u8,4u8]; if row < g.len() { return g[row] } else { return 0u8 } }
  if ch == 60u8 { let g = [2u8,4u8,8u8,16u8,8u8,4u8,2u8]; if row < g.len() { return g[row] } else { return 0u8 } }
  if ch == 62u8 { let g = [8u8,4u8,2u8,1u8,2u8,4u8,8u8]; if row < g.len() { return g[row] } else { return 0u8 } }
  0u8
}

fn draw_text_buf(rgba: &mut [u8], w: usize, h: usize, x0: usize, y0: usize, buf: &[u8], len: usize, scale: usize, col: u32) -> () {
  for i in 0usize..len {
    let ch: u8 = buf[i]
    let gx: usize = x0 + i * 6usize * scale
    for r in 0usize..7usize {
      let bits: u8 = glyph_row(ch, r)
      for c in 0usize..5usize {
        if ((bits >> (4usize - c)) & 1u8) != 0u8 {
          fill_rect(rgba, w, h, gx + c * scale, y0 + r * scale, scale, scale, col)
        }
      }
    }
  }
}

fn draw_text(rgba: &mut [u8], w: usize, h: usize, x0: usize, y0: usize, s: str, scale: usize, col: u32) -> () {
  region tr {
    let n: usize = s.len()
    let mut b = alloc<u8>(n + 1usize) in tr
    let _ = append_str(b, 0usize, s)
    draw_text_buf(rgba, w, h, x0, y0, b, n, scale, col)
  }
}

fn render_lz4_dashboard_png(path: &[u8], plen: usize) -> bool {
  let w: usize = 1600usize
  let h: usize = 900usize
  region pr {
    let mut rgba = alloc<u8>(w * h * 4usize) in pr
    let mut png = alloc<u8>(w * h * 4usize + 131072usize) in pr

    // palette
    let c_bg: u32 = 0x070913u32
    let c_panel: u32 = 0x0F152Bu32
    let c_card: u32 = 0x151D3Au32
    let c_blue: u32 = 0x2563EBu32
    let c_sky: u32 = 0x38BDF8u32
    let c_violet: u32 = 0x7C3AEDu32
    let c_purple: u32 = 0xA855F7u32
    let c_cyan: u32 = 0x22D3EEu32
    let c_white: u32 = 0xF1F5F9u32
    let c_muted: u32 = 0x94A3B8u32

    fill_rect(rgba, w, h, 0usize, 0usize, w, h, c_bg)
    // Top accent bar
    fill_rect(rgba, w, h, 0usize, 0usize, 533usize, 6usize, c_blue)
    fill_rect(rgba, w, h, 533usize, 0usize, 534usize, 6usize, c_purple)
    fill_rect(rgba, w, h, 1067usize, 0usize, 533usize, 6usize, c_cyan)

    // Header banner
    draw_text(rgba, w, h, 40usize, 26usize, "PHASE LZ4 + LZ4-HC ENGINE", 4usize, c_cyan)
    draw_text(rgba, w, h, 40usize, 66usize, "FRAME SIZE AS A PERCENT OF INPUT  |  SHORTER BARS MEAN SMALLER FILES", 2usize, c_sky)

    // Each sample is a complete frame
    draw_box(rgba, w, h, 1080usize, 22usize, 230usize, 56usize, 2usize, c_card, c_cyan)
    draw_text(rgba, w, h, 1118usize, 42usize, "64 KIB BLOCKS", 2usize, c_cyan)
    draw_box(rgba, w, h, 1330usize, 22usize, 230usize, 56usize, 2usize, c_card, c_purple)
    draw_text(rgba, w, h, 1386usize, 42usize, "HC LEVEL 9", 2usize, c_purple)

    // Run live 5-corpus LZ4 Fast vs LZ4-HC comparison (64 KiB each)
    let c_sz: usize = 65536usize
    let mut src = alloc<u8>(c_sz) in pr
    let mut comp = alloc<u8>(c_sz + 8192usize) in pr
    let mut fast_sz = alloc<usize>(5usize) in pr
    let mut hc_sz = alloc<usize>(5usize) in pr
    for k in 0usize..5usize {
      fill_corpus_block(src, 0usize, c_sz, k + 1usize, k)
      let cf: i64 = lz4_compress_frame(src, c_sz, comp, c_sz + 8192usize, false, 1usize, 65536usize, false, 1usize)
      let ch: i64 = lz4_compress_frame(src, c_sz, comp, c_sz + 8192usize, true, 9usize, 65536usize, false, 1usize)
      if cf <= 0i64 || ch <= 0i64 { return false }
      fast_sz[k] = cf as usize
      hc_sz[k] = ch as usize
    }

    // Panel 1: Live 5-Corpus Compression Ratio (LZ4 Fast vs LZ4-HC L9)
    draw_box(rgba, w, h, 40usize, 110usize, 980usize, 430usize, 2usize, c_panel, c_blue)
    draw_text(rgba, w, h, 64usize, 130usize, "COMPRESSED FRAME SIZE BY INPUT", 2usize, c_white)
    // Legend
    fill_rect(rgba, w, h, 64usize, 162usize, 18usize, 14usize, c_sky)
    draw_text(rgba, w, h, 90usize, 162usize, "LZ4 FAST (ONE PROBE)", 2usize, c_sky)
    fill_rect(rgba, w, h, 420usize, 162usize, 18usize, 14usize, c_purple)
    draw_text(rgba, w, h, 446usize, 162usize, "LZ4-HC (PACKED MATCH LISTS)", 2usize, c_purple)

    let labels = ["SOURCE CODE", "JSON TELEMETRY", "RLE WAVE", "MIXED BINARY", "HIGH ENTROPY"]
    let mut lb = alloc<u8>(64usize) in pr
    for k in 0usize..5usize {
      if k >= labels.len() { return false }
      let row_y: usize = 204usize + k * 64usize
      draw_text(rgba, w, h, 64usize, row_y + 10usize, labels[k], 2usize, c_white)
      let bar_x: usize = 270usize
      let bar_max: usize = 520usize

      let fw: usize = (fast_sz[k] * bar_max) / c_sz
      let hw: usize = (hc_sz[k] * bar_max) / c_sz
      let fw_c: usize = if fw > bar_max { bar_max } else if fw < 6usize { 6usize } else { fw }
      let hw_c: usize = if hw > bar_max { bar_max } else if hw < 6usize { 6usize } else { hw }

      fill_rect(rgba, w, h, bar_x, row_y, bar_max, 18usize, c_card)
      fill_rect(rgba, w, h, bar_x, row_y, fw_c, 18usize, c_sky)
      fill_rect(rgba, w, h, bar_x, row_y + 22usize, bar_max, 18usize, c_card)
      fill_rect(rgba, w, h, bar_x, row_y + 22usize, hw_c, 18usize, c_purple)

      let fpct: u64 = ((fast_sz[k] as u64) * 10000u64) / (c_sz as u64)
      let hpct: u64 = ((hc_sz[k] as u64) * 10000u64) / (c_sz as u64)
      let mut p: usize = append_str(lb, 0usize, "F:")
      p = append_fixed2(lb, p, fpct)
      p = append_str(lb, p, "%")
      draw_text_buf(rgba, w, h, 810usize, row_y + 2usize, lb, p, 2usize, c_sky)

      p = append_str(lb, 0usize, "H:")
      p = append_fixed2(lb, p, hpct)
      p = append_str(lb, p, "%")
      draw_text_buf(rgba, w, h, 810usize, row_y + 24usize, lb, p, 2usize, c_purple)
    }

    // Panel 2: Codec details
    draw_box(rgba, w, h, 1046usize, 110usize, 514usize, 430usize, 2usize, c_panel, c_violet)
    draw_text(rgba, w, h, 1070usize, 130usize, "FRAME AND SAFETY CHECKS", 2usize, c_white)

    let specs = [
      "LZ4 FRAME VERSION 1",
      "MAGIC 0X184D2204 (LE)",
      "XXHASH-32 HEADER AND CONTENT",
      "FAST USES 4K WORD/POSITION PAIRS",
      "HC USES 16K HASH SLOTS",
      "MATCH DISTANCE 1 TO 65535",
      "FINAL 5 BYTES STAY LITERAL",
      "PARALLEL INDEPENDENT BLOCKS",
      "LINKED BLOCKS DECODE IN ORDER",
      "MAX-OUT CAPS DECODED BYTES"
    ]
    for s in 0usize..10usize {
      if s >= specs.len() { return false }
      let sy: usize = 174usize + s * 35usize
      let scol: u32 = if (s & 1usize) == 0usize { c_cyan } else { c_sky }
      fill_rect(rgba, w, h, 1070usize, sy + 4usize, 8usize, 8usize, c_purple)
      draw_text(rgba, w, h, 1090usize, sy, specs[s], 2usize, scol)
    }

    // Panel 3 (Bottom): LZ4 Frame v1.6.x Wire Layout Diagram
    draw_box(rgba, w, h, 40usize, 566usize, 1520usize, 294usize, 2usize, c_panel, c_cyan)
    draw_text(rgba, w, h, 64usize, 588usize, "INSIDE THE FRAMES ABOVE", 2usize, c_white)

    let bx = [64usize, 270usize, 444usize, 636usize, 858usize, 1134usize, 1344usize]
    let bw = [194usize, 162usize, 180usize, 210usize, 264usize, 198usize, 192usize]
    let bcol = [c_blue, c_sky, c_purple, c_cyan, c_violet, c_blue, c_cyan]
    let btit = ["MAGIC 4B", "FLG+BD 2B", "CSIZE 8B", "HC 1B", "BLOCK #N (4B+DATA)", "ENDMARK 4B", "XXH32 4B"]
    let bsub = ["0X184D2204", "V01 INDEP", "ORIG LEN", "XXH32>>8", "BIT31=RAW", "0X00000000", "CONTENT"]

    for i in 0usize..7usize {
      if i >= bx.len() || i >= bw.len() || i >= bcol.len() || i >= btit.len() || i >= bsub.len() { return false }
      let xi: usize = bx[i]
      let wi: usize = bw[i]
      let ci: u32 = bcol[i]
      draw_box(rgba, w, h, xi, 636usize, wi, 112usize, 2usize, c_card, ci)
      draw_text(rgba, w, h, xi + 14usize, 660usize, btit[i], 2usize, c_white)
      draw_text(rgba, w, h, xi + 14usize, 704usize, bsub[i], 2usize, if ci == c_blue { c_sky } else { ci })
    }

    // Bottom status line
    draw_text(rgba, w, h, 64usize, 782usize, "BIT 31 MARKS BLOCKS STORED AS IS WHEN COMPRESSION SAVES NO SPACE.", 2usize, c_sky)
    draw_text(rgba, w, h, 64usize, 818usize, "THE HEADER AND CHECKSUMS ADD A FEW BYTES. THAT MAKES THE HIGH ENTROPY FRAME LARGER THAN ITS INPUT.", 2usize, c_muted)

    let plen_out: i64 = encode_png_rgba_deflate(rgba, w, h, png)
    if plen_out <= 0i64 { return false }
    write_file_all(path, plen, png, plen_out as usize)
  }
}

// ============================================================================
// 10. CLI Entrypoint (Zero Unsafe, Fail-Closed rc=1 / rc=2, NO_COLOR)
// ============================================================================

// Standard lz4 streams share the block codec, frame flags, and checksums
// with the strict single-frame commands. Lengths below count actual bytes.
const STREAM_AUTO: usize = 0usize
const STREAM_ENCODE: usize = 1usize
const STREAM_DECODE: usize = 2usize
const STREAM_TEST: usize = 3usize
const STREAM_LIST: usize = 4usize
const LEGACY_MAGIC: u32 = 0x184C2102u32
const LEGACY_BLOCK: usize = 8388608usize
const SKIP_MAGIC: u32 = 0x184D2A50u32

struct StreamOptions {
  mode: usize,
  level: usize,
  acceleration: usize,
  block: usize,
  jobs: usize,
  limit: usize,
  independent: bool,
  block_crc: bool,
  content_crc: bool,
  content_size: bool,
  legacy: bool,
  stdout: bool,
  force: bool,
  remove: bool,
  multiple: bool,
  sparse: bool,
  verbosity: i32,
  passthrough: bool,
  recursive: bool,
  favor_decode: bool,
  explicit_sparse: bool,
  benchmark: bool,
  end_level: usize,
  seconds: usize,
}

fn stream_defaults() -> StreamOptions {
  StreamOptions(STREAM_AUTO, 1usize, 1usize, 4194304usize, 0usize, 9223372036854775807usize,
                true, false, true, false, false, false, false, false, false, true, 1i32,
                false, false, false, false, false, 0usize, 3usize)
}

struct FrameHash {
  a: u32,
  b: u32,
  c: u32,
  d: u32,
  size: usize,
}

fn start_hash() -> FrameHash {
  FrameHash(wrapping_add(XXH_P1, XXH_P2), XXH_P2, 0u32, wrapping_sub(0u32, XXH_P1), 0usize)
}

fn hash_groups(state: &mut FrameHash, data: &[u8], start: usize, count: usize) -> () {
  let mut a = state.a
  let mut b = state.b
  let mut c = state.c
  let mut d = state.d
  for i in 0usize..count {
    let pos = start + i * 16usize
    a = xxh32_round(a, load_le32(data, pos))
    b = xxh32_round(b, load_le32(data, pos + 4usize))
    c = xxh32_round(c, load_le32(data, pos + 8usize))
    d = xxh32_round(d, load_le32(data, pos + 12usize))
  }
  state.a = a
  state.b = b
  state.c = c
  state.d = d
}

fn hash_add(state: &mut FrameHash, tail: &mut [u8], data: &[u8]) -> () {
  let held = state.size & 15usize
  state.size = state.size + data.len
  let mut start = 0usize
  if held > 0usize {
    let need = 16usize - held
    if data.len < need {
      copy_bytes_fast(tail, held, data, 0usize, data.len)
      return
    }
    copy_bytes_fast(tail, held, data, 0usize, need)
    hash_groups(state, tail, 0usize, 1usize)
    start = need
  }
  let groups = (data.len - start) / 16usize
  hash_groups(state, data, start, groups)
  let end = start + groups * 16usize
  if end < data.len { copy_bytes_fast(tail, 0usize, data, end, data.len - end) }
}

fn hash_done(state: &FrameHash, tail: &[u8]) -> u32 {
  let mut h = XXH_P5
  if state.size >= 16usize {
    h = wrapping_add(
      wrapping_add(rotl32(state.a, 1u32), rotl32(state.b, 7u32)),
      wrapping_add(rotl32(state.c, 12u32), rotl32(state.d, 18u32))
    )
  }
  xxh32_finish(&tail[0usize..(state.size & 15usize)], 0usize, wrapping_add(h, state.size as u32))
}

// Reads may be short on a pipe. Only a zero-byte read signals EOF.
fn read_chunk(fd: i32, dst: &mut [u8], off: usize, len: usize) -> i64 {
  if off > dst.len || len > dst.len - off { return ERR_IO as i64 }
  let mut got = 0usize
  while got < len {
    let n = read_fd_range(fd, &mut dst[(off + got)..(off + len)], len - got)
    if n < 0i64 { return ERR_IO as i64 }
    if n == 0i64 { break }
    got = got + (n as usize)
  }
  got as i64
}

fn write_chunk(fd: i32, data: &[u8], off: usize, len: usize) -> bool {
  if off > data.len || len > data.len - off { return false }
  if fd < 0i32 { return true }
  let mut sent = 0usize
  while sent < len {
    let n = write_fd_range(fd, &data[(off + sent)..(off + len)], len - sent)
    if n <= 0i64 { return false }
    sent = sent + (n as usize)
  }
  true
}

fn text_to_fd(fd: i32, s: str) -> () {
  region line {
    let mut buf = alloc<u8>(s.len()) in line
    let n = append_str(buf, 0usize, s)
    let _ = write_chunk(fd, buf, 0usize, n)
  }
}

fn match_arg(src: &[u8], pos: usize, len: usize, s: str) -> bool {
  if pos > len || len - pos != s.len() { return false }
  for i in 0usize..s.len() {
    if src[pos + i] != str_byte(s, i) { return false }
  }
  true
}

fn stream_total(fd: i32) -> i64 {
  let pos = lseek_fd(fd, 0i64, 1i32)
  if pos < 0i64 { return -1i64 }
  let size = lseek_fd(fd, 0i64, 2i32)
  if lseek_fd(fd, pos, 0i32) != pos || size < pos { return -1i64 }
  size - pos
}

// Keep only the bytes reachable by a 16-bit match distance. Moving left
// also works for short custom blocks, where source and target overlap.
fn keep_history(bytes: &mut [u8], end: usize) -> usize {
  if end <= MAX_DISTANCE { return end }
  let from = end - MAX_DISTANCE
  if bytes.len() >= from + MAX_DISTANCE && bytes.len() >= MAX_DISTANCE {
    compact_block(bytes, 0usize, from, MAX_DISTANCE)
  }
  MAX_DISTANCE
}

// A pipe cannot roll bytes back on a late checksum error. Keep a bounded
// prefix in RAM and spill larger verified output to an unlinked file.
fn temporary_fd() -> i32 {
  region tr {
    let mut path = alloc<u8>(1024usize) in tr
    let mut n = 0usize
    let en = env_get_bytes("TMPDIR", &mut path[0usize..991usize])
    if en > 0i64 {
      if (en as usize) >= 991usize { return -1i32 }
      n = en as usize
    }
    if n == 0usize { n = append_str(path, 0usize, "/tmp") }
    n = append_str(path, n, "/phase-lz4.XXXXXX")
    let fd = mkstemp_path(&mut path[0usize..n])
    if fd >= 0i32 && unlink_path(&path[0usize..n]) != 0i32 {
      let _ = close_fd(fd)
      return -1i32
    }
    fd
  }
}

struct DecodedOutput {
  fd: i32,
  scratch: i32,
  size: usize,
  limit: usize,
  sparse: bool,
  compare: i32,
}

fn decoded_write(out: &mut DecodedOutput, prefix: &mut [u8], data: &[u8]) -> i32 {
  if data.len > out.limit - out.size { return ERR_BOMB_CAP }
  if out.compare >= 0i32 {
    if read_chunk(out.compare, prefix, 0usize, data.len) != (data.len as i64) ||
       !bytes_eq_fast(prefix, 0usize, data, 0usize, data.len) { return ERR_BAD_CHECKSUM }
  } else if out.fd == 1i32 {
    if out.scratch < 0i32 && data.len <= prefix.len - out.size {
      copy_bytes_fast(prefix, out.size, data, 0usize, data.len)
    } else {
      if out.scratch < 0i32 {
        out.scratch = temporary_fd()
        if out.scratch < 0i32 || !write_chunk(out.scratch, prefix, 0usize, out.size) { return ERR_IO }
      }
      if !write_chunk(out.scratch, data, 0usize, data.len) { return ERR_IO }
    }
  } else if out.fd >= 0i32 {
    if out.sparse {
      if !write_sparse(out.fd, data) { return ERR_IO }
    } else if !write_chunk(out.fd, data, 0usize, data.len) { return ERR_IO }
  }
  out.size = out.size + data.len
  LZ4_OK
}

fn publish_decoded(out: &DecodedOutput, prefix: &mut [u8]) -> i32 {
  if out.fd != 1i32 || out.size == 0usize { return LZ4_OK }
  if out.scratch < 0i32 {
    if out.sparse {
      if !write_sparse(out.fd, &prefix[0usize..out.size]) || ftruncate_fd(out.fd, out.size as i64) != 0i32 { return ERR_IO }
    } else if !write_chunk(out.fd, prefix, 0usize, out.size) { return ERR_IO }
    return LZ4_OK
  }
  if lseek_fd(out.scratch, 0i64, 0i32) != 0i64 { return ERR_IO }
  let mut left = out.size
  while left > 0usize {
    let n = if left > prefix.len { prefix.len } else { left }
    if read_chunk(out.scratch, prefix, 0usize, n) != (n as i64) { return ERR_IO }
    if out.sparse {
      if !write_sparse(out.fd, &prefix[0usize..n]) { return ERR_IO }
    } else if !write_chunk(out.fd, prefix, 0usize, n) { return ERR_IO }
    left = left - n
  }
  if out.sparse && ftruncate_fd(out.fd, out.size as i64) != 0i32 { return ERR_IO }
  LZ4_OK
}

struct FrameStats {
  count: usize,
  skipped: usize,
  legacy: usize,
  packed: usize,
  plain: usize,
  block_id: u8,
  independent: bool,
  mixed: bool,
  checksummed: bool,
  has_size: bool,
  all_sizes: bool,
}

fn empty_stats() -> FrameStats {
  FrameStats(0usize, 0usize, 0usize, 0usize, 0usize, 0u8, true, false, false, false, true)
}

fn skip_payload(fd: i32, size: usize) -> i32 {
  region skip {
    let mut buf = alloc<u8>(65536usize) in skip
    let mut left = size
    while left > 0usize {
      let n = if left > buf.len { buf.len } else { left }
      if read_chunk(fd, buf, 0usize, n) != (n as i64) { return ERR_TRUNCATED }
      left = left - n
    }
    LZ4_OK
  }
}

fn frame_header_len(flags: u8) -> usize {
  let size = if (flags & 8u8) == 0u8 { 0usize } else { 8usize }
  let dict = if (flags & 1u8) == 0u8 { 0usize } else { 4usize }
  7usize + size + dict
}

fn check_header(src: &[u8], len: usize, has_dictionary: bool) -> i32 {
  if len < 7usize { return ERR_TRUNCATED }
  if load_le32(src, 0usize) != LZ4F_MAGIC { return ERR_BAD_MAGIC }
  let flags = src[4usize]
  let bd = src[5usize]
  if (flags & 0xC2u8) != 0x40u8 || ((flags & 1u8) != 0u8 && !has_dictionary) { return ERR_BAD_HEADER }
  if (bd & 0x8Fu8) != 0u8 || block_max_from_bd_id(bd >> 4u8) == 0usize { return ERR_BAD_HEADER }
  let header = frame_header_len(flags)
  if header > len { return ERR_TRUNCATED }
  let wanted = (xxh32_buf(src, 4usize, header - 5usize, 0u32) >> 8u32) & 255u32
  if src[header - 1usize] != (wanted as u8) { return ERR_BAD_HC }
  LZ4_OK
}

// The caller consumed the four-byte magic. Hold one block and at most
// one match window, regardless of the stream length or content-size field.
fn decode_member(
  fd: i32, out: &mut DecodedOutput, prefix: &mut [u8], dict: &[u8], stats: &mut FrameStats
) -> i32 {
  region member {
    let mut hdr = alloc<u8>(19usize) in member
    store_le32(hdr, 0usize, LZ4F_MAGIC)
    if read_chunk(fd, hdr, 4usize, 2usize) != 2i64 { return ERR_TRUNCATED }
    let flags = hdr[4usize]
    let hlen = frame_header_len(flags)
    if read_chunk(fd, hdr, 6usize, hlen - 6usize) != ((hlen - 6usize) as i64) { return ERR_TRUNCATED }
    let status = check_header(hdr, hlen, dict.len > 0usize)
    if status != LZ4_OK { return status }

    let id = hdr[5usize] >> 4u8
    let block = block_max_from_bd_id(id)
    let independent = (flags & 32u8) != 0u8
    let block_crc = (flags & 16u8) != 0u8
    let has_size = (flags & 8u8) != 0u8
    let checksum = (flags & 4u8) != 0u8
    let expected = if has_size { read_u64_le(hdr, 6usize) as usize } else { 0usize }
    if has_size && expected > out.limit - out.size { return ERR_BOMB_CAP }
    if stats.count != 0usize && (stats.block_id != id || stats.independent != independent) { stats.mixed = true }
    stats.block_id = id
    stats.independent = independent
    stats.checksummed = checksum
    stats.has_size = has_size
    if !has_size { stats.all_sizes = false }
    stats.packed = stats.packed + hlen
    let initial = out.size

    let mut hash = start_hash()
    let mut tail = alloc<u8>(16usize) in member
    let mut packed = alloc<u8>(block) in member
    let mut plain = alloc<u8>(block + MAX_DISTANCE) in member
    let mut history = dict.len
    if history != 0usize { copy_bytes_fast(plain, 0usize, dict, 0usize, history) }
    while true {
      if read_chunk(fd, hdr, 0usize, 4usize) != 4i64 { return ERR_MISSING_ENDMARK }
      stats.packed = stats.packed + 4usize
      let word = load_le32(hdr, 0usize)
      if word == 0u32 { break }
      let size = (word & LZ4_BLOCK_SIZE_MASK) as usize
      if size > block { return ERR_BOMB_CAP }
      if read_chunk(fd, packed, 0usize, size) != (size as i64) { return ERR_TRUNCATED }
      stats.packed = stats.packed + size
      if block_crc {
        if read_chunk(fd, hdr, 0usize, 4usize) != 4i64 { return ERR_TRUNCATED }
        if load_le32(hdr, 0usize) != xxh32_buf(packed, 0usize, size, 0u32) { return ERR_BAD_CHECKSUM }
        stats.packed = stats.packed + 4usize
      }
      let remaining = out.limit - out.size
      let cap = if remaining < block { remaining } else { block }
      let mut len = size
      if (word & LZ4_UNCOMPRESSED_FLAG) != 0u32 {
        if size > cap { return ERR_BOMB_CAP }
        copy_bytes_fast(plain, history, packed, 0usize, size)
      } else {
        let decoded = lz4_decompress_block(packed, 0usize, size, plain, history, cap, false)
        if decoded < 0i64 { return decoded as i32 }
        len = decoded as usize
      }
      let end = history + len
      if checksum { hash_add(&mut hash, tail, &plain[history..end]) }
      let result = decoded_write(out, prefix, &plain[history..end])
      if result != LZ4_OK { return result }
      if !independent { history = keep_history(plain, end) }
    }
    if checksum {
      if read_chunk(fd, hdr, 0usize, 4usize) != 4i64 { return ERR_TRUNCATED }
      if hash_done(&hash, tail) != load_le32(hdr, 0usize) { return ERR_BAD_CHECKSUM }
      stats.packed = stats.packed + 4usize
    }
    if has_size && expected != out.size - initial { return ERR_BAD_HEADER }
    stats.count = stats.count + 1usize
    stats.plain = stats.plain + (out.size - initial)
    LZ4_OK
  }
}

fn decode_legacy_block(
  fd: i32, n: usize, out: &mut DecodedOutput, prefix: &mut [u8], stats: &mut FrameStats
) -> i32 {
  if n == 0usize || n > lz4_max_block_compressed(LEGACY_BLOCK) { return ERR_BAD_BLOCK }
  region legacy {
    let mut src = alloc<u8>(n) in legacy
    let mut dst = alloc<u8>(LEGACY_BLOCK) in legacy
    if read_chunk(fd, src, 0usize, n) != (n as i64) { return ERR_TRUNCATED }
    let remaining = out.limit - out.size
    let mut cap = LEGACY_BLOCK
    if remaining < LEGACY_BLOCK { cap = remaining }
    let decoded = lz4_decompress_block(src, 0usize, n, dst, 0usize, cap, true)
    if decoded < 0i64 { return decoded as i32 }
    stats.packed = stats.packed + n + 4usize
    stats.plain = stats.plain + (decoded as usize)
    decoded_write(out, prefix, &dst[0usize..(decoded as usize)])
  }
}

fn decode_stream(
  fd: i32, out: &mut DecodedOutput, prefix: &mut [u8], dict: &[u8], stats: &mut FrameStats,
  pass_through: bool, listing: i32
) -> i32 {
  region stream {
    let mut buf = alloc<u8>(4usize) in stream
    let mut legacy = false
    let mut start = 0usize
    while true {
      let got = read_chunk(fd, buf, 0usize, 4usize)
      if got < 0i64 { return ERR_IO }
      if got != 0i64 && got != 4i64 { return ERR_TRUNCATED }
      let magic = if got == 0i64 { 0u32 } else { load_le32(buf, 0usize) }
      let skippable = (magic & 0xFFFFFFF0u32) == SKIP_MAGIC
      let number = stats.count + stats.skipped + stats.legacy
      if legacy && (got == 0i64 || magic == LZ4F_MAGIC || magic == LEGACY_MAGIC || skippable) {
        if listing >= 0i32 && !list_row(listing, number, LEGACY_MAGIC, 0u8, false, false,
             stats.packed - start, 0usize, false, &buf[0usize..0usize]) { return ERR_IO }
        legacy = false
      }
      if got == 0i64 { break }
      if !legacy { start = stats.packed }
      if magic == LZ4F_MAGIC {
        let before = stats.plain
        let rc = decode_member(fd, out, prefix, dict, stats)
        if rc != LZ4_OK { return rc }
        if listing >= 0i32 && !list_row(listing, number + 1usize, magic, stats.block_id,
             stats.independent, stats.checksummed, stats.packed - start, stats.plain - before,
             stats.has_size, &buf[0usize..0usize]) { return ERR_IO }
      } else if skippable {
        if read_chunk(fd, buf, 0usize, 4usize) != 4i64 { return ERR_TRUNCATED }
        let size = load_le32(buf, 0usize) as usize
        let rc = skip_payload(fd, size)
        if rc != LZ4_OK { return rc }
        stats.packed = stats.packed + size + 8usize
        stats.skipped = stats.skipped + 1usize
        if listing >= 0i32 && !list_row(listing, number + 1usize, SKIP_MAGIC, 0u8, false, false,
             stats.packed - start, 0usize, false, &buf[0usize..0usize]) { return ERR_IO }
      } else if magic == LEGACY_MAGIC {
        legacy = true
        stats.legacy = stats.legacy + 1usize
        stats.packed = stats.packed + 4usize
      } else if legacy {
        let rc = decode_legacy_block(fd, magic as usize, out, prefix, stats)
        if rc != LZ4_OK { return rc }
      } else if pass_through && stats.packed == 0usize {
        // Only -dcf and lz4cat accept a non-frame. A recognized but
        // damaged frame or an invalid trailing member must still fail.
        let first = decoded_write(out, prefix, buf)
        if first != LZ4_OK { return first }
        let mut chunk = alloc<u8>(65536usize) in stream
        while true {
          let bytes = read_chunk(fd, chunk, 0usize, chunk.len)
          if bytes < 0i64 { return ERR_IO }
          if bytes == 0i64 { return LZ4_OK }
          let rc = decoded_write(out, prefix, &chunk[0usize..(bytes as usize)])
          if rc != LZ4_OK { return rc }
        }
      } else {
        return ERR_BAD_MAGIC
      }
    }
    if stats.count + stats.legacy + stats.skipped == 0usize { return ERR_TRUNCATED }
    LZ4_OK
  }
}

// Bound both input and slot storage. Use at most 16 MiB of input for
// automatic pipe batches. -T1 is the low-latency, one-block option.
fn encode_batch_size(o: &StreamOptions, total: i64, dict: usize) -> usize {
  if o.legacy || !o.independent || dict > 0usize || o.jobs == 1usize {
    return 1usize
  }
  if total >= 0i64 && total <= (o.block as i64) { return 1usize }
  let stream_blocks = if o.jobs == 0usize { 16777216usize / o.block } else { o.jobs }
  let blocks = if total < 0i64 { stream_blocks } else { ((total as usize) + o.block - 1usize) / o.block }
  let mut n = 33554432usize / o.block
  if n > 256usize { n = 256usize }
  if n > blocks { n = blocks }
  n
}

fn encode_stream(
  fd: i32, output: i32, o: &StreamOptions, dict: &[u8], stats: &mut FrameStats
) -> i32 {
  region encoding {
    let total = stream_total(fd)
    let known = o.content_size && total >= 0i64
    let block = if o.legacy { LEGACY_BLOCK } else { o.block }
    let batch = encode_batch_size(o, total, dict.len)
    let stride = lz4_max_block_compressed(block) + 16usize
    let mut buf = alloc<u8>(block * batch + MAX_DISTANCE) in encoding
    let group = if o.jobs > 0usize && o.jobs < batch { (batch + o.jobs - 1usize) / o.jobs } else { 1usize }
    let padded = ((batch + group - 1usize) / group) * group
    let mut slots = alloc<u8>(padded * stride) in encoding
    let mut sizes = alloc<usize>(padded) in encoding
    let mut hash = start_hash()
    let mut tail = alloc<u8>(16usize) in encoding
    let mut fast = alloc<u64>(STREAM_HASH_SIZE) in encoding
    let mut heads = alloc<u32>(HC_HASH_SIZE * hc_pages(block + MAX_DISTANCE)) in encoding
    let mut chain = alloc<u16>(HC_CHAIN_SIZE * hc_pages(block + MAX_DISTANCE)) in encoding
    let mut history = dict.len
    if history > 0usize { copy_bytes_fast(buf, 0usize, dict, 0usize, history) }

    let id = bd_id_from_block_size(block)
    let mut header = 4usize
    if o.legacy {
      store_le32(slots, 0usize, LEGACY_MAGIC)
    } else if slots.len() >= 15usize {
      header = lz4_write_header(slots, total as usize, id, o.block_crc, o.independent, o.content_crc, known)
    }
    if !write_chunk(output, slots, 0usize, header) { return ERR_IO }
    stats.packed = header
    while true {
      let got = read_chunk(fd, buf, history, block * batch)
      if got < 0i64 { return ERR_IO }
      if got == 0i64 { break }
      let n = got as usize
      let end = history + n
      stats.plain = stats.plain + n
      if o.content_crc && !o.legacy { hash_add(&mut hash, tail, &buf[history..end]) }
      let count = (n + block - 1usize) / block
      if count > 1usize {
        if group > 0usize && sizes.len() >= count && slots.len() >= count * stride {
          lz4_compress_blocks_par(buf, n, block, count, stride, slots, sizes, o.level >= 3usize,
                                  o.level, o.block_crc, o.acceleration, group, o.favor_decode, STREAM_HASH_SIZE)
        }
        for i in 0usize..count {
          let size = sizes[i]
          if size > stride || size == 0usize { return ERR_DST_FULL }
          if !write_chunk(output, slots, i * stride, size) { return ERR_IO }
          stats.packed = stats.packed + size
        }
      } else {
        let compressed = if o.level >= 3usize {
          if heads.len() >= HC_HASH_SIZE && chain.len() >= HC_CHAIN_SIZE {
            lz4_compress_block_hc(buf, 0usize, end, slots, 4usize, stride - 8usize, o.level, heads, chain, history, o.favor_decode)
          } else { 0i64 }
        } else {
          lz4_compress_block_fast(buf, 0usize, end, slots, 4usize, stride - 8usize, fast, history, o.acceleration)
        }
        if compressed < 0i64 { return compressed as i32 }
        let mut size = 4usize + (compressed as usize)
        if o.legacy {
          store_le32(slots, 0usize, compressed as u32)
        } else {
          size = lz4_finish_block(buf, history, n, slots, 0usize, compressed, o.block_crc)
        }
        if !write_chunk(output, slots, 0usize, size) { return ERR_IO }
        stats.packed = stats.packed + size
        if !o.independent && !o.legacy { history = keep_history(buf, end) }
      }
    }
    if !o.legacy {
      if known && stats.plain != (total as usize) { return ERR_IO }
      store_le32(slots, 0usize, 0u32)
      let mut footer = 4usize
      if o.content_crc {
        store_le32(slots, 4usize, hash_done(&hash, tail))
        footer = 8usize
      }
      if !write_chunk(output, slots, 0usize, footer) { return ERR_IO }
      stats.packed = stats.packed + footer
    }
    LZ4_OK
  }
}

// Sparse files still need the correct length if the final page is a hole.
// Coalesce adjacent pages before writing, so ordinary data uses one write.
fn write_sparse(fd: i32, data: &[u8]) -> bool {
  let mut start = 0usize
  let mut pos = 0usize
  let mut hole = false
  while pos < data.len {
    let end = if data.len - pos > 16384usize { pos + 16384usize } else { data.len }
    let mut p = pos
    while p + 8usize <= end && read_u64_le(data, p) == 0u64 { p = p + 8usize }
    while p < end && data[p] == 0u8 { p = p + 1usize }
    let empty = p == end
    if empty != hole {
      if hole {
        if lseek_fd(fd, (pos - start) as i64, 1i32) < 0i64 { return false }
      } else if !write_chunk(fd, data, start, pos - start) { return false }
      start = pos
      hole = empty
    }
    pos = end
  }
  if hole { return lseek_fd(fd, (pos - start) as i64, 1i32) >= 0i64 }
  write_chunk(fd, data, start, pos - start)
}

// Darwin arm64 struct stat has st_dev at 0, st_mode at 4, st_ino at 8.
// Do not overwrite devices, symlinks, directories, or aliases of the input.
fn file_kind(st: &[u8]) -> u8 { st[5usize] & 0xf0u8 }

fn same_file(a: &[u8], b: &[u8]) -> bool {
  load_le32(a, 0usize) == load_le32(b, 0usize) && read_u64_le(a, 8usize) == read_u64_le(b, 8usize)
}

fn confirm_replace(path: &[u8], n: usize, source: &[u8]) -> bool {
  region prompt {
    let mut st = alloc<u8>(160usize) in prompt
    if lz_lstat_cstr(path, st) != 0i32 ||
       file_kind(st) != 0x80u8 || same_file(st, source) { return false }
    for i in 0usize..n { if path[i] < 32u8 || path[i] == 127u8 { return false } }
    if !write_chunk(2i32, path, 0usize, n) { return false }
    text_to_fd(2i32, " exists. Overwrite? [y/N] ")
    if read_chunk(0i32, st, 0usize, 1usize) != 1i64 { return false }
    let yes = st[0usize] == 89u8 || st[0usize] == 121u8
    while st[0usize] != 10u8 {
      if read_chunk(0i32, st, 0usize, 1usize) != 1i64 { break }
    }
    yes
  }
}

fn open_staged(path: &[u8], n: usize, tmp: &mut [u8], source: &[u8], force: bool) -> i32 {
  region stage {
    let mut dest = alloc<u8>(160usize) in stage
    if lz_lstat_cstr(path, dest) == 0i32 {
      if !force || file_kind(dest) != 0x80u8 || same_file(dest, source) { return -1i32 }
    }
    let mut dir = 0usize
    for i in 0usize..n { if path[i] == 47u8 { dir = i + 1usize } }
    if dir + 18usize > tmp.len { return -1i32 }
    copy_bytes_fast(tmp, 0usize, path, 0usize, dir)
    let end = append_str(tmp, dir, ".phase-lz4.XXXXXX")
    let fd_out = mkstemp_path(&mut tmp[0usize..end])
    if fd_out >= 0i32 { tmp[end] = 0u8 }
    fd_out
  }
}

fn finish_staged(tmp: &[u8], path: &[u8], fd: i32, force: bool, status: i32) -> i32 {
  let mut rc = status
  if close_fd(fd) != 0i32 && rc == LZ4_OK { rc = ERR_IO }
  let tlen = lz_cstr_len(tmp)
  let plen = lz_cstr_len(path)
  if rc == LZ4_OK {
    if tlen == 0usize || plen == 0usize {
      rc = ERR_IO
    } else if force {
      if rename_path(&tmp[0usize..tlen], &path[0usize..plen]) == 0i32 { return LZ4_OK }
      rc = ERR_IO
    } else if link_path(&tmp[0usize..tlen], &path[0usize..plen]) != 0i32 { rc = ERR_IO }
  }
  if tlen == 0usize || unlink_path(&tmp[0usize..tlen]) != 0i32 { return ERR_IO }
  rc
}

fn append_size(buf: &mut [u8], pos: usize, bytes: usize) -> usize {
  let units = ["", "K", "M", "G", "T", "P", "E"]
  let mut factor = 1usize
  let mut unit = 0usize
  while unit < 6usize && bytes / factor >= 1024usize {
    factor = factor * 1024usize
    unit = unit + 1usize
  }
  let scaled = ((bytes as f64) * 100.0 / (factor as f64) + 0.5) as u64
  let p = append_fixed2(buf, pos, scaled)
  append_str(buf, p, units[unit])
}

fn basename_start(name: &[u8]) -> usize {
  let mut base = 0usize
  for i in 0usize..name.len { if name[i] == 47u8 { base = i + 1usize } }
  base
}

fn list_row(
  fd: i32, number: usize, magic: u32, block: u8, independent: bool, checked: bool,
  packed: usize, plain: usize, known: bool, name: &[u8]
) -> bool {
  region row {
    let detailed = name.len == 0usize
    let mut line = alloc<u8>(name.len + 192usize) in row
    let mut p = append_u64_dec(line, 0usize, number as u64)
    if magic == LZ4F_MAGIC { p = append_str(line, p, " LZ4Frame ") }
    else if magic == LEGACY_MAGIC { p = append_str(line, p, " LegacyFrame ") }
    else if magic == SKIP_MAGIC { p = append_str(line, p, " SkippableFrame ") }
    else { p = append_str(line, p, " - ") }
    if block >= 4u8 && magic == LZ4F_MAGIC {
      p = append_str(line, p, "B")
      p = append_u64_dec(line, p, block as u64)
      p = append_str(line, p, if independent { "I " } else { "D " })
    } else { p = append_str(line, p, "- ") }
    if detailed {
      p = append_str(line, p, if checked { "XXH32 " } else { "- " })
      p = append_u64_dec(line, p, packed as u64)
    } else { p = append_size(line, p, packed) }
    p = append_str(line, p, " ")
    if known && plain > 0usize {
      if detailed { p = append_u64_dec(line, p, plain as u64) }
      else { p = append_size(line, p, plain) }
      p = append_str(line, p, " ")
      let ratio = ((packed as f64) * 10000.0 / (plain as f64) + 0.5) as u64
      p = append_fixed2(line, p, ratio)
      p = append_str(line, p, "%")
    } else { p = append_str(line, p, "- -") }
    if !detailed {
      let base = basename_start(name)
      p = append_str(line, p, " ")
      copy_bytes_fast(line, p, name, base, name.len - base)
      p = p + name.len - base
    }
    p = append_str(line, p, "\n")
    write_chunk(fd, line, 0usize, p)
  }
}

fn list_total(fd: i32, stats: &FrameStats, name: &[u8]) -> bool {
  let n = stats.count + stats.skipped + stats.legacy
  let mut kind = 0u32
  if stats.count == n { kind = LZ4F_MAGIC }
  if stats.skipped == n { kind = SKIP_MAGIC }
  if stats.legacy == n { kind = LEGACY_MAGIC }
  let id = if stats.mixed { 0u8 } else { stats.block_id }
  list_row(fd, n, kind, id, stats.independent, false, stats.packed, stats.plain,
           stats.all_sizes && kind == LZ4F_MAGIC, name)
}

fn stream_summary(stats: &FrameStats, name: &[u8], mode: usize) -> () {
  region report {
    let mut line = alloc<u8>(name.len + 160usize) in report
    let mut p = 0usize
    if mode == STREAM_ENCODE { p = append_str(line, p, "Compressed ") }
    else if mode == STREAM_TEST { p = append_str(line, p, "Verified ") }
    else { p = append_str(line, p, "Decoded ") }
    p = append_u64_dec(line, p, stats.plain as u64)
    p = append_str(line, p, " bytes, packed ")
    p = append_u64_dec(line, p, stats.packed as u64)
    p = append_str(line, p, " bytes  ")
    copy_bytes_fast(line, p, name, 0usize, name.len)
    p = append_str(line, p + name.len, "\n")
    let _ = write_chunk(2i32, line, 0usize, p)
  }
}

// -b measures the streaming implementation on the named input including
// stream I/O. Re-read the final compressed frame and compare every byte
// outside the timer, even if frame checksums were explicitly disabled.
fn measure_level(
  o: &StreamOptions, source: i32, packed: i32, name: &[u8], dict: &[u8], prefix: &mut [u8]
) -> i32 {
  region timing {
    let decoding = o.mode == STREAM_DECODE
    let duration = (o.seconds as u64) * 1000000000u64
    let mut enc_ns = 0u64
    let mut dec_ns = 0u64
    let mut raw_size = 0usize
    let mut frame_size = 0usize
    let mut rounds = 0usize
    while true {
      if lseek_fd(source, 0i64, 0i32) != 0i64 { return ERR_IO }
      if !decoding {
        if ftruncate_fd(packed, 0i64) != 0i32 || lseek_fd(packed, 0i64, 0i32) != 0i64 { return ERR_IO }
        let mut encoded = empty_stats()
        let start = now_ns()
        let written = encode_stream(source, packed, o, dict, &mut encoded)
        enc_ns = enc_ns + (now_ns() - start)
        if written != LZ4_OK { return written }
        if lseek_fd(packed, 0i64, 0i32) != 0i64 { return ERR_IO }
      }
      let mut stats = empty_stats()
      let mut out = DecodedOutput(-1i32, -1i32, 0usize, o.limit, false, -1i32)
      let start = now_ns()
      let rc = decode_stream(packed, &mut out, prefix, dict, &mut stats, false, -1i32)
      dec_ns = dec_ns + (now_ns() - start)
      if rc != LZ4_OK { return rc }
      raw_size = stats.plain
      frame_size = stats.packed
      rounds = rounds + 1usize
      if enc_ns + dec_ns >= duration { break }
    }
    if !decoding {
      if lseek_fd(source, 0i64, 0i32) != 0i64 || lseek_fd(packed, 0i64, 0i32) != 0i64 { return ERR_IO }
      let mut stats = empty_stats()
      let mut verify = DecodedOutput(-1i32, -1i32, 0usize, o.limit, false, source)
      let rc = decode_stream(packed, &mut verify, prefix, dict, &mut stats, false, -1i32)
      if rc != LZ4_OK || read_chunk(source, prefix, 0usize, 1usize) != 0i64 { return ERR_BAD_CHECKSUM }
    }
    let mut buf = alloc<u8>(name.len + 224usize) in timing
    let mut p = append_str(buf, 0usize, "level=")
    p = append_u64_dec(buf, p, o.level as u64)
    p = append_str(buf, p, " bytes=")
    p = append_u64_dec(buf, p, raw_size as u64)
    p = append_str(buf, p, " packed=")
    p = append_u64_dec(buf, p, frame_size as u64)
    p = append_str(buf, p, " rounds=")
    p = append_u64_dec(buf, p, rounds as u64)
    let scaled = (raw_size as f64) * (rounds as f64) * 100000.0
    if !decoding && enc_ns > 0u64 {
      p = append_str(buf, p, " compress_MB/s=")
      p = append_fixed2(buf, p, (scaled / (enc_ns as f64)) as u64)
    }
    if dec_ns > 0u64 {
      p = append_str(buf, p, " decompress_MB/s=")
      p = append_fixed2(buf, p, (scaled / (dec_ns as f64)) as u64)
    }
    p = append_str(buf, p, " ")
    if name.len == 0usize { p = append_str(buf, p, "generated") }
    else { copy_bytes_fast(buf, p, name, 0usize, name.len); p = p + name.len }
    p = append_str(buf, p, "\n")
    if !write_chunk(2i32, buf, 0usize, p) { return ERR_IO }
    LZ4_OK
  }
}

fn bench_stream(o: &StreamOptions, path: &[u8], n: usize, dict: &[u8], prefix: &mut [u8]) -> i32 {
  let generated = n == 0usize
  let standard = match_arg(path, 0usize, n, "-") || match_arg(path, 0usize, n, "stdin")
  if (standard && lz_isatty(0i32) != 0i32) || (generated && o.mode == STREAM_DECODE) { return ERR_BAD_CLI }
  let source = if generated || standard { temporary_fd() } else { open_ro(&path[0usize..lz_cstr_len(path)]) }
  if source < 0i32 { return ERR_IO }
  let mut rc = LZ4_OK
  if generated {
    for i in 0usize..64usize {
      fill_corpus_block(prefix, 0usize, 65536usize, i, i % 4usize)
      if !write_chunk(source, prefix, 0usize, 65536usize) { rc = ERR_IO; break }
    }
  } else if standard {
    while true {
      let got = read_chunk(0i32, prefix, 0usize, prefix.len)
      if got == 0i64 { break }
      if got < 0i64 || !write_chunk(source, prefix, 0usize, got as usize) { rc = ERR_IO; break }
    }
  }
  let mut packed: i32 = -1i32
  if o.mode == STREAM_DECODE { packed = source } else { packed = temporary_fd() }
  if packed < 0i32 { rc = ERR_IO }
  if rc == LZ4_OK {
    let mut config = *o
    let end = if o.end_level > o.level && o.mode != STREAM_DECODE { o.end_level } else { o.level }
    for level in o.level..(end + 1usize) {
      config.level = level
      rc = measure_level(&config, source, packed, &path[0usize..n], dict, prefix)
      if rc != LZ4_OK { break }
    }
  }
  if packed >= 0i32 && packed != source { let _ = close_fd(packed) }
  let _ = close_fd(source)
  rc
}

fn stream_file(
  o: &StreamOptions, path: &[u8], n: usize, dest_arg: usize, dict: &[u8],
  pipe: &mut DecodedOutput, prefix: &mut [u8]
) -> i32 {
  region file {
    if o.benchmark { return bench_stream(o, path, n, dict, prefix) }
    let standard = match_arg(path, 0usize, n, "-") || match_arg(path, 0usize, n, "stdin")
    let suffix = n >= 4usize && match_arg(path, n - 4usize, n, ".lz4")
    let mut mode = o.mode
    if mode == STREAM_AUTO { mode = if suffix { STREAM_DECODE } else { STREAM_ENCODE } }
    let mut dest = alloc<u8>(1024usize) in file
    let mut tmp = alloc<u8>(1024usize) in file
    let mut m = 0usize
    let mut output = -1i32
    let check_only = mode == STREAM_TEST || mode == STREAM_LIST
    if !check_only {
      if dest_arg != 0usize {
        m = arg_get(dest_arg, dest)
        if m == 0usize || m >= dest.len { return ERR_BAD_CLI }
      } else if o.stdout || standard {
        m = append_str(dest, 0usize, "-")
      } else {
        if mode == STREAM_DECODE {
          if !suffix || n <= 4usize { return ERR_BAD_CLI }
          m = n - 4usize
          copy_bytes_fast(dest, 0usize, path, 0usize, m)
        } else {
          if n + 4usize >= dest.len { return ERR_BAD_CLI }
          copy_bytes_fast(dest, 0usize, path, 0usize, n)
          m = append_str(dest, n, ".lz4")
        }
      }
      dest[m] = 0u8
      if match_arg(dest, 0usize, m, "-") || match_arg(dest, 0usize, m, "stdout") {
        if !o.stdout && lz_isatty(1i32) != 0i32 { return ERR_BAD_CLI }
        output = 1i32
      } else if !match_arg(dest, 0usize, m, "null") && !match_arg(dest, 0usize, m, "/dev/null") {
        output = -2i32
      }
    }
    if standard && lz_isatty(0i32) != 0i32 { return ERR_BAD_CLI }
    let fd = if standard { 0i32 } else { open_ro(&path[0usize..n]) }
    if fd < 0i32 { return ERR_IO }
    let mut status = LZ4_OK
    let mut src = alloc<u8>(160usize) in file
    if lz_fstat_fd(fd, src) != 0i32 || file_kind(src) == 0x40u8 { status = ERR_IO }
    let mut replace = o.force
    if output == -2i32 && status == LZ4_OK {
      if !replace && !standard && !o.multiple && o.verbosity > 0i32 && lz_isatty(0i32) != 0i32 {
        replace = confirm_replace(dest, m, src)
      }
      output = open_staged(dest, m, tmp, src, replace)
      if output < 3i32 {
        if output >= 0i32 {
          let _ = close_fd(output)
          let tlen = lz_cstr_len(tmp)
          if tlen > 0usize { let _ = unlink_path(&tmp[0usize..tlen]) }
        }
        output = -2i32
        status = ERR_IO
      }
    }
    let mut stats = empty_stats()
    if status == LZ4_OK {
      if mode == STREAM_ENCODE {
        status = encode_stream(fd, output, o, dict, &mut stats)
      } else if output == 1i32 {
        status = decode_stream(fd, pipe, prefix, dict, &mut stats, o.passthrough && o.force, -1i32)
      } else {
        let mut out = DecodedOutput(output, -1i32, 0usize, o.limit, o.sparse, -1i32)
        let mut listing = -1i32
        if mode == STREAM_LIST && o.verbosity > 1i32 {
          listing = pipe.scratch
          let base = basename_start(&path[0usize..n])
          if !write_chunk(listing, path, base, n - base) { status = ERR_IO }
          text_to_fd(listing, "\nFrame Type Block Checksum Compressed Uncompressed Ratio\n")
        }
        if status == LZ4_OK { status = decode_stream(fd, &mut out, prefix, dict, &mut stats, false, listing) }
        if status == LZ4_OK && mode == STREAM_LIST {
          if listing >= 0i32 { text_to_fd(listing, "\n") }
          else if !list_total(pipe.scratch, &stats, &path[0usize..n]) { status = ERR_IO }
        }
        if status == LZ4_OK && output >= 0i32 && o.sparse {
          if ftruncate_fd(output, out.size as i64) != 0i32 { status = ERR_IO }
        }
      }
    }
    if !standard && close_fd(fd) != 0i32 && status == LZ4_OK { status = ERR_IO }
    if output > 1i32 {
      if status == LZ4_OK && !standard && file_kind(src) == 0x80u8 {
        // Copy ordinary permission bits and access/modification timestamps.
        // Never copy set-id bits onto bytes produced by a decoder.
        let permissions = load_le32(src, 4usize) & 511u32
        let at_s = read_u64_le(src, 32usize) as i64
        let at_ns = read_u64_le(src, 40usize) as i64
        let mt_s = read_u64_le(src, 48usize) as i64
        let mt_ns = read_u64_le(src, 56usize) as i64
        if fchmod_fd(output, permissions) != 0i32 || utimens_fd(output, at_s, at_ns, mt_s, mt_ns) != 0i32 { status = ERR_IO }
      }
      status = finish_staged(tmp, dest, output, replace, status)
      if status == LZ4_OK && o.remove && !standard {
        let mut now = alloc<u8>(160usize) in file
        if lz_lstat_cstr(path, now) != 0i32 ||
           file_kind(now) != 0x80u8 || !same_file(now, src) ||
           !bytes_eq_fast(now, 48usize, src, 48usize, 16usize) || read_u64_le(now, 96usize) != read_u64_le(src, 96usize) ||
           unlink_path(&path[0usize..n]) != 0i32 {
          return ERR_IO
        }
      }
    }
    if status == LZ4_OK && mode != STREAM_LIST && (o.verbosity > 1i32 ||
        (o.verbosity > 0i32 && output != 1i32 && !standard && !o.multiple)) {
      stream_summary(&stats, &path[0usize..n], mode)
    }
    status
  }
}

// Take the directory snapshot first. Otherwise newly created .lz4 files
// could be mistaken for more input. Store paths in an unlinked stream,
// skipping links and devices, so memory grows only with directory depth.
fn scan_tree(path: &[u8], len: usize, list: i32) -> i32 {
  region scan {
    let mut st = alloc<u8>(160usize) in scan
    if lz_lstat_cstr(path, st) != 0i32 { return ERR_IO }
    let kind = file_kind(st)
    if kind == 0x80u8 {
      store_le32(st, 0usize, len as u32)
      if !write_chunk(list, st, 0usize, 4usize) || !write_chunk(list, path, 0usize, len) { return ERR_IO }
      return LZ4_OK
    }
    if kind != 0x40u8 { return LZ4_OK }

    // Darwin O_DIRECTORY | O_NOFOLLOW, and safe std::dir iteration.
    let fd = open_rw(&path[0usize..len], 0x00100100i32)
    if fd < 0i32 { return ERR_IO }
    let dir = dir_fdopen(fd)
    if dir <= 0i64 { let _ = close_fd(fd); return ERR_IO }
    let mut ent_name = alloc<u8>(256usize) in scan
    let mut ent_len = alloc<usize>(1usize) in scan
    let mut ent_type = alloc<u8>(1usize) in scan
    let mut child = alloc<u8>(1024usize) in scan
    copy_bytes_fast(child, 0usize, path, 0usize, len)
    let mut at = len
    if len > 0usize && path[len - 1usize] != 47u8 { at = append_str(child, at, "/") }
    let mut rc = LZ4_OK
    while true {
      let step = dir_next_entry(dir, ent_name, ent_len, ent_type)
      if step < 0i32 {
        rc = ERR_IO
        break
      }
      if step == 0i32 { break }
      let n = ent_len[0usize]
      if n == 0usize || n > 1023usize { rc = ERR_IO; break }
      if match_arg(ent_name, 0usize, n, ".") || match_arg(ent_name, 0usize, n, "..") { continue }
      if at + n >= child.len { rc = ERR_IO; break }
      copy_bytes_fast(child, at, ent_name, 0usize, n)
      child[at + n] = 0u8
      rc = scan_tree(child, at + n, list)
      if rc != LZ4_OK { break }
    }
    if dir_close(dir) != 0i32 { return ERR_IO }
    rc
  }
}

fn stream_tree(
  o: &StreamOptions, path: &[u8], len: usize, dict: &[u8],
  pipe: &mut DecodedOutput, prefix: &mut [u8]
) -> i32 {
  region tree {
    let list = temporary_fd()
    if list < 0i32 { return ERR_IO }
    let mut status = scan_tree(path, len, list)
    if lseek_fd(list, 0i64, 0i32) != 0i64 { status = ERR_IO }
    if status == LZ4_OK {
      let mut name = alloc<u8>(1024usize) in tree
      while true {
        let got = read_chunk(list, name, 0usize, 4usize)
        if got == 0i64 { break }
        if got != 4i64 { status = ERR_IO; break }
        let n = load_le32(name, 0usize) as usize
        if n == 0usize || n >= name.len || read_chunk(list, name, 0usize, n) != (n as i64) {
          status = ERR_IO
          break
        }
        name[n] = 0u8
        let rc = stream_file(o, name, n, 0usize, dict, pipe, prefix)
        if rc != LZ4_OK {
          status = rc
          if o.stdout { break }
        }
      }
    }
    let _ = close_fd(list)
    status
  }
}

fn decimal_end(data: &[u8], start: usize, len: usize) -> usize {
  let mut end = start
  while end < len && end < data.len() && data[end] >= 48u8 && data[end] <= 57u8 { end = end + 1usize }
  end
}

// The upstream numeric options are unsigned. Keep a sentinel larger than
// every legal value so a malformed or wrapped argument can never mean 0.
fn option_number(data: &[u8], start: usize, end: usize) -> usize {
  if end <= start { return 4294967296usize }
  let mut n = 0usize
  for i in start..end {
    if i >= data.len() { return 4294967296usize }
    let b = data[i]
    if b < 48u8 || b > 57u8 { return 4294967296usize }
    n = n * 10usize + ((b - 48u8) as usize)
    if n > 4294967295usize { return 4294967296usize }
  }
  n
}

fn option_env(key: str, default_value: usize, max_value: usize) -> usize {
  region env {
    let mut buf = alloc<u8>(33usize) in env
    let en = env_get_bytes(key, buf)
    if en <= 0i64 { return default_value }
    let n = en as usize
    if n >= 32usize { return default_value }
    let result = option_number(buf, 0usize, n)
    if result > max_value { return default_value }
    result
  }
}

fn long_option(o: &mut StreamOptions, arg: &[u8], len: usize) -> bool {
  if match_arg(arg, 2usize, len, "compress") { o.mode = STREAM_ENCODE }
  else if match_arg(arg, 2usize, len, "decompress") || match_arg(arg, 2usize, len, "uncompress") {
    o.mode = STREAM_DECODE
  } else if match_arg(arg, 2usize, len, "test") { o.mode = STREAM_TEST }
  else if match_arg(arg, 2usize, len, "list") { o.mode = STREAM_LIST; o.multiple = true }
  else if match_arg(arg, 2usize, len, "multiple") { o.multiple = true }
  else if match_arg(arg, 2usize, len, "stdout") || match_arg(arg, 2usize, len, "to-stdout") { o.stdout = true }
  else if match_arg(arg, 2usize, len, "force") { o.force = true }
  else if match_arg(arg, 2usize, len, "no-force") { o.force = false }
  else if match_arg(arg, 2usize, len, "keep") { o.remove = false }
  else if match_arg(arg, 2usize, len, "rm") { o.remove = true }
  else if match_arg(arg, 2usize, len, "sparse") { o.sparse = true; o.explicit_sparse = true }
  else if match_arg(arg, 2usize, len, "favor-decSpeed") { o.favor_decode = true }
  else if match_arg(arg, 2usize, len, "no-sparse") { o.sparse = false }
  else if match_arg(arg, 2usize, len, "frame-crc") { o.content_crc = true }
  else if match_arg(arg, 2usize, len, "no-frame-crc") { o.content_crc = false }
  else if match_arg(arg, 2usize, len, "no-crc") { o.content_crc = false; o.block_crc = false }
  else if match_arg(arg, 2usize, len, "content-size") { o.content_size = true }
  else if match_arg(arg, 2usize, len, "no-content-size") { o.content_size = false }
  else if match_arg(arg, 2usize, len, "verbose") { o.verbosity = o.verbosity + 1i32 }
  else if match_arg(arg, 2usize, len, "quiet") { o.verbosity = o.verbosity - 1i32 }
  else if match_arg(arg, 2usize, len, "best") { o.level = 12usize }
  else if match_arg(arg, 2usize, len, "fast") { o.level = 1usize; o.acceleration = 2usize }
  else if len >= 7usize && match_arg(arg, 2usize, 7usize, "fast=") {
    o.level = 1usize
    o.acceleration = option_number(arg, 7usize, len)
    if o.acceleration == 0usize || o.acceleration > 4294967295usize { return false }
    o.acceleration = if o.acceleration >= 65536usize { 65537usize } else { o.acceleration + 1usize }
  } else if len >= 10usize && match_arg(arg, 2usize, 10usize, "threads=") {
    o.jobs = option_number(arg, 10usize, len)
    if o.jobs > 4294967295usize { return false }
  } else if !match_arg(arg, 2usize, len, "no-color") { return false }
  true
}

fn block_option(o: &mut StreamOptions, arg: &[u8], start: usize, len: usize) -> usize {
  let mut i = start
  while i < len {
    let c = arg[i]
    if c == 68u8 { o.independent = false }
    else if c == 73u8 { o.independent = true }
    else if c == 88u8 { o.block_crc = true }
    else if c >= 48u8 && c <= 57u8 {
      let mut end = decimal_end(arg, i, len)
      let mut n = option_number(arg, i, end)
      if end < len && (arg[end] == 75u8 || arg[end] == 77u8) {
        n = n * (if arg[end] == 75u8 { 1024usize } else { 1048576usize })
        end = end + 1usize
        if end < len && arg[end] == 105u8 { end = end + 1usize }
        if end < len && arg[end] == 66u8 { end = end + 1usize }
      }
      if n >= 4usize && n <= 7usize { o.block = block_max_from_bd_id(n as u8) }
      else if n >= 32usize && n <= 4294967295usize {
        o.block = if n > 4194304usize { 4194304usize } else { n }
      }
      else { return 0usize }
      i = end
      continue
    } else { break }
    i = i + 1usize
  }
  if i == start { return 0usize }
  i
}

fn dictionary_bytes(path: &[u8], n: usize, bytes: &mut [u8]) -> i64 {
  let stdin = match_arg(path, 0usize, n, "stdin") || match_arg(path, 0usize, n, "-")
  if stdin && lz_isatty(0i32) != 0i32 { return -1i64 }
  let fd = if stdin { 0i32 } else { open(&path[0usize] as *u8, 0i32) }
  if fd < 0i32 { return -1i64 }
  let size = stream_total(fd)
  if size < 0i64 {
    region pipe {
      let mut window = alloc<u8>(MAX_DISTANCE * 2usize) in pipe
      let mut count = 0usize
      while true {
        let got = read_chunk(fd, window, count, MAX_DISTANCE)
        if got <= 0i64 {
          if !stdin { let _ = close_fd(fd) }
          if got < 0i64 { return -1i64 }
          copy_bytes_fast(bytes, 0usize, window, 0usize, count)
          return count as i64
        }
        count = keep_history(window, count + (got as usize))
      }
    }
  }
  let mut count = size
  if size > (MAX_DISTANCE as i64) {
    count = MAX_DISTANCE as i64
    if lseek_fd(fd, size - count, 0i32) < 0i64 { count = -1i64 }
  }
  if count > 0i64 && read_chunk(fd, bytes, 0usize, count as usize) != count { count = -1i64 }
  if !stdin { let _ = close_fd(fd) }
  count
}

fn run_stream_cli(argc: usize, no_color: bool) -> i32 {
  region cli {
    let mut o = stream_defaults()
    o.jobs = option_env("LZ4_NBWORKERS", 0usize, 4294967295usize)
    o.level = option_env("LZ4_CLEVEL", 1usize, 12usize)
    let mut names = alloc<usize>(argc + 1usize) in cli
    let mut arg = alloc<u8>(1024usize) in cli
    let mut dictionary = alloc<u8>(1024usize) in cli
    let mut dl = 0usize
    let mut nn = 0usize
    let mut literal = false
    let mut pause = false
    let mut legacy_cli = false
    let exe = arg_get(0usize, arg)
    if exe < arg.len {
      let mut base = 0usize
      for j in 0usize..exe { if arg[j] == 47u8 { base = j + 1usize } }
      if match_arg(arg, base, exe, "unlz4") { o.mode = STREAM_DECODE }
      legacy_cli = match_arg(arg, base, exe, "lz4c")
      if match_arg(arg, base, exe, "lz4cat") {
        o.mode = STREAM_DECODE; o.multiple = true; o.stdout = true; o.force = true; o.passthrough = true
      }
    }
    let mut i = 1usize
    while i < argc {
      let n = arg_get(i, arg)
      if n == 0usize || n >= arg.len { return ERR_BAD_CLI }
      if !literal && legacy_cli && match_arg(arg, 0usize, n, "-c0") { o.level = 0usize }
      else if !literal && legacy_cli && match_arg(arg, 0usize, n, "-c1") { o.level = 9usize }
      else if !literal && legacy_cli && (match_arg(arg, 0usize, n, "-c2") || match_arg(arg, 0usize, n, "-hc")) {
        o.level = 12usize
      } else if !literal && legacy_cli && match_arg(arg, 0usize, n, "-y") { o.force = true }
      else if literal || n == 1usize || arg[0usize] != 45u8 {
        names[nn] = i
        nn = nn + 1usize
      } else if arg[1usize] == 45u8 {
        if n == 2usize { literal = true }
        else if match_arg(arg, 2usize, n, "threads") {
          i = i + 1usize
          if i >= argc { return ERR_BAD_CLI }
          let len = arg_get(i, arg)
          if len >= arg.len { return ERR_BAD_CLI }
          o.jobs = option_number(arg, 0usize, len)
          if o.jobs > 4294967295usize { return ERR_BAD_CLI }
        } else if match_arg(arg, 2usize, n, "max-out") {
          i = i + 1usize
          if i >= argc { return ERR_BAD_CLI }
          o.limit = positive_arg(i, arg)
          if o.limit == 0usize || o.limit > 9223372036854775807usize { return ERR_BAD_CLI }
        } else if match_arg(arg, 2usize, n, "version") {
          text_to_fd(1i32, "phase_lz4_hc (LZ4 frame v1, native Phase)\n")
          return LZ4_OK
        } else if match_arg(arg, 2usize, n, "help") { print_help(no_color); return LZ4_OK }
        else if !long_option(&mut o, arg, n) { return ERR_BAD_CLI }
      } else {
        let mut j = 1usize
        while j < n {
          let c = arg[j]
          j = j + 1usize
          if c >= 48u8 && c <= 57u8 {
            let end = decimal_end(arg, j - 1usize, n)
            o.level = option_number(arg, j - 1usize, end)
            if o.level > 4294967295usize { return ERR_BAD_CLI }
            if o.level > 12usize { o.level = 12usize }
            o.acceleration = 1usize
            j = end
          } else if c == 66u8 {
            j = block_option(&mut o, arg, j, n)
            if j == 0usize { return ERR_BAD_CLI }
          } else if c == 84u8 {
            let end = decimal_end(arg, j, n)
            o.jobs = option_number(arg, j, end)
            if o.jobs > 4294967295usize { return ERR_BAD_CLI }
            j = end
          } else if c == 68u8 {
            if j == n {
              i = i + 1usize
              if i >= argc { return ERR_BAD_CLI }
              dl = arg_get(i, dictionary)
            } else {
              dl = n - j
              copy_bytes_fast(dictionary, 0usize, arg, j, dl)
              j = n
            }
            if dl == 0usize || dl >= dictionary.len { return ERR_BAD_CLI }
            dictionary[dl] = 0u8
          } else if c == 122u8 { o.mode = STREAM_ENCODE }
          else if c == 100u8 { o.mode = STREAM_DECODE }
          else if c == 116u8 { o.mode = STREAM_TEST }
          else if c == 99u8 { o.stdout = true; o.passthrough = true }
          else if c == 102u8 { o.force = true }
          else if c == 107u8 { o.remove = false }
          else if c == 113u8 { o.verbosity = o.verbosity - 1i32 }
          else if c == 118u8 { o.verbosity = o.verbosity + 1i32 }
          else if c == 109u8 { o.multiple = true }
          else if c == 114u8 { o.multiple = true; o.recursive = true }
          else if c == 98u8 { o.benchmark = true; o.multiple = true }
          else if c == 83u8 { o.multiple = true }
          else if c == 112u8 { pause = true }
          else if c == 101u8 || c == 105u8 {
            let end = decimal_end(arg, j, n)
            let number = option_number(arg, j, end)
            if c == 101u8 {
              if number > 12usize { return ERR_BAD_CLI }
              o.end_level = number
            } else {
              if number > 9usize { return ERR_BAD_CLI }
              o.seconds = number
            }
            j = end
          }
          else if c == 108u8 { o.legacy = true }
          else if c == 86u8 {
            text_to_fd(1i32, "phase_lz4_hc (LZ4 frame v1, native Phase)\n")
            return LZ4_OK
          } else if c == 104u8 || c == 72u8 { print_help(no_color); return LZ4_OK }
          else { return ERR_BAD_CLI }
        }
      }
      i = i + 1usize
    }
    if o.jobs > 200usize { o.jobs = 200usize }
    if o.mode == STREAM_TEST { o.multiple = true }
    if !o.multiple && nn > 2usize { return ERR_BAD_CLI }
    if !o.multiple && nn == 2usize && o.stdout && !arg_is(names[1usize], "-") && !arg_is(names[1usize], "stdout") {
      return ERR_BAD_CLI
    }
    if o.legacy && dl != 0usize && o.mode != STREAM_DECODE { return ERR_BAD_CLI }
    let mut dict = alloc<u8>(MAX_DISTANCE) in cli
    let mut history = 0usize
    if dl > 0usize {
      let size = dictionary_bytes(dictionary, dl, dict)
      if size < 0i64 { return ERR_IO }
      history = size as usize
    }
    let mut output_arg = 0usize
    if !o.multiple && nn == 2usize { output_arg = names[1usize]; nn = 1usize }
    let mut prefix = alloc<u8>(8388608usize) in cli
    if o.benchmark && nn == 0usize { return bench_stream(&o, arg, 0usize, &dict[0usize..history], prefix) }
    if nn == 0usize { names[0usize] = 0usize; nn = 1usize }
    let mut sparse_stdout = false
    if o.sparse && o.explicit_sparse && o.mode != STREAM_LIST && lseek_fd(1i32, 0i64, 1i32) == 0i64 {
      let mut st = alloc<u8>(160usize) in cli
      if fstat(1i32, &mut st[0usize] as *mut u8) == 0i32 {
        sparse_stdout = file_kind(st) == 0x80u8 && read_u64_le(st, 96usize) == 0u64
      }
    }
    let mut pipe = DecodedOutput(1i32, -1i32, 0usize, o.limit, sparse_stdout, -1i32)
    let mut status = LZ4_OK
    if o.mode == STREAM_LIST {
      pipe.scratch = temporary_fd()
      if pipe.scratch < 0i32 { return ERR_IO }
      if o.verbosity <= 1i32 { text_to_fd(pipe.scratch, "Frames Type Block Compressed Uncompressed Ratio Filename\n") }
    }
    for f in 0usize..nn {
      let index = names[f]
      let n = if index == 0usize { append_str(arg, 0usize, "-") } else { arg_get(index, arg) }
      arg[n] = 0u8
      // Preserve the original diagnostic for unknown bare subcommands.
      if argc == 2usize && o.mode == STREAM_AUTO && !literal && n > 0usize && arg[0usize] != 45u8 &&
         !match_arg(arg, 0usize, n, "stdin") {
        let mut bare = true
        for k in 0usize..n { if arg[k] == 47u8 || arg[k] == 46u8 { bare = false } }
        if bare {
          let mut st = alloc<u8>(160usize) in cli
          if lstat(&arg[0usize] as *u8, &mut st[0usize] as *mut u8) != 0i32 { return ERR_BAD_CLI }
        }
      }
      if o.multiple && !o.benchmark && o.mode == STREAM_AUTO {
        o.mode = if n > 4usize && match_arg(arg, n - 4usize, n, ".lz4") { STREAM_DECODE } else { STREAM_ENCODE }
      }
      let result = if o.recursive {
        stream_tree(&o, arg, n, &dict[0usize..history], &mut pipe, prefix)
      } else {
        stream_file(&o, arg, n, output_arg, &dict[0usize..history], &mut pipe, prefix)
      }
      if result != LZ4_OK {
        status = result
        if !o.multiple || o.stdout { break }
      }
    }
    if status == LZ4_OK && o.mode == STREAM_LIST {
      let size = lseek_fd(pipe.scratch, 0i64, 1i32)
      if size < 0i64 { status = ERR_IO } else { pipe.size = size as usize }
    }
    if status == LZ4_OK { status = publish_decoded(&pipe, prefix) }
    if pipe.scratch >= 0i32 { let _ = close_fd(pipe.scratch) }
    if pause && lz_isatty(0i32) != 0i32 {
      text_to_fd(2i32, "Press Return to finish.\n")
      let _ = read_chunk(0i32, arg, 0usize, 1usize)
    }
    if status != LZ4_OK && o.verbosity < 0i32 { return 1i32 }
    status
  }
}

fn print_help(no_color: bool) -> () {
  region _r {
    let mut ob = alloc<u8>(1024usize) in _r
    let mut p: usize = append_str(ob, 0usize, "phase_lz4_hc - Compress and decompress LZ4 files in Phase")
    emit_ansi_line(no_color, "[38;2;56;189;248m", ob, p)
    p = append_str(ob, 0usize, "Usage:")
    emit_ansi_line(no_color, "[38;2;168;85;247m", ob, p)
    p = append_str(ob, 0usize, "  phase_lz4_hc [options] [input|-] [output|-]")
    emit_ansi_line(no_color, "[38;2;34;211;238m", ob, p)
    text_to_fd(1i32, "  -z compress, -d decompress, -t test, --list inspect frames, -v show details\n")
    text_to_fd(1i32, "  No input reads stdin. Named input adds or removes .lz4. Use -c for stdout.\n")
    text_to_fd(1i32, "  -0..-2 Fast, -3..-12 HC, --fast[=#] more speed, --best highest level\n")
    text_to_fd(1i32, "  -B4..7 blocks from 64 KiB to 4 MiB, -B# bytes, -BI independent, -BD linked\n")
    text_to_fd(1i32, "  -BX block checksums, --[no-]frame-crc, --no-crc, --[no-]content-size\n")
    text_to_fd(1i32, "  -T# parallel jobs, -D FILE dictionary, -l legacy, --favor-decSpeed at levels 10..12\n")
    text_to_fd(1i32, "  -m multiple files, -r recursive, -f replace, -k keep originals, --rm remove originals\n")
    text_to_fd(1i32, "  -q quiet, -V version, --[no-]sparse, --max-out N limit decoded bytes\n")
    text_to_fd(1i32, "  -b# benchmark, -e# last level, -i# seconds, -bd decode only\n")
    text_to_fd(1i32, "  Example: phase_lz4_hc -9c source.tar | phase_lz4_hc -dc > restored.tar\n")
    p = append_str(ob, 0usize, "Phase commands:")
    emit_ansi_line(no_color, "[38;2;168;85;247m", ob, p)
    p = append_str(ob, 0usize, "  phase_lz4_hc selftest [--no-color]")
    emit_ansi_line(no_color, "[38;2;34;211;238m", ob, p)
    p = append_str(ob, 0usize, "  phase_lz4_hc compress <in> <out> [--fast|--hc] [--level 1..9] [--block-size 64k|256k|1m|4m] [--block-checksum] [--jobs N] [--no-color]")
    emit_ansi_line(no_color, "[38;2;34;211;238m", ob, p)
    p = append_str(ob, 0usize, "  phase_lz4_hc decompress <in> <out> [--max-out N] [--jobs N] [--no-color]")
    emit_ansi_line(no_color, "[38;2;34;211;238m", ob, p)
    p = append_str(ob, 0usize, "  phase_lz4_hc bench [--blocks N] [--block-size N] [--fast|--hc] [--level 1..9] [--jobs N] [--no-color]")
    emit_ansi_line(no_color, "[38;2;34;211;238m", ob, p)
    p = append_str(ob, 0usize, "  phase_lz4_hc render-png <out.png> [--no-color]")
    emit_ansi_line(no_color, "[38;2;34;211;238m", ob, p)
  }
}

fn parse_block_size_arg(idx: usize) -> usize {
  if arg_is(idx, "64k") || arg_is(idx, "65536") { return 65536usize }
  if arg_is(idx, "256k") || arg_is(idx, "262144") { return 262144usize }
  if arg_is(idx, "1m") || arg_is(idx, "1048576") { return 1048576usize }
  if arg_is(idx, "4m") || arg_is(idx, "4194304") { return 4194304usize }
  0usize
}

fn main() -> i32 {
  region mr {
    let n_args: usize = cli_arg_count() as usize
    let mut no_color: bool = env_no_color_set()
    let mut cmd_idx: usize = 0usize

    // Support --no-color before AND after subcommand
    for i in 1usize..n_args {
      if arg_is(i, "--no-color") {
        no_color = true
      } else if cmd_idx == 0usize {
        cmd_idx = i
      }
    }

    if (cmd_idx == 0usize && lz_isatty(0i32) != 0i32) || arg_is(cmd_idx, "--help") || arg_is(cmd_idx, "-h") {
      for i in 1usize..n_args {
        if i != cmd_idx && !arg_is(i, "--no-color") {
          emit_err_msg(ERR_BAD_CLI, "unexpected argument after help")
          return 2i32
        }
      }
      print_help(no_color)
      return 0i32
    }

    let mut ob = alloc<u8>(512usize) in mr
    let mut pbuf = alloc<u8>(1024usize) in mr
    let mut pbuf2 = alloc<u8>(1024usize) in mr

    if arg_is(cmd_idx, "selftest") {
      for i in 1usize..n_args {
        if i != cmd_idx && !arg_is(i, "--no-color") {
          emit_err_msg(ERR_BAD_CLI, "unknown flag")
          return 2i32
        }
      }
      let mut dig = alloc<u64>(1usize) in mr
      let passed: i32 = run_selftest(dig)
      if passed != 20i32 {
        emit_err_msg(ERR_BAD_HEADER, "selftest failed")
        return 1i32
      }
      let mut p: usize = append_str(ob, 0usize, "selftest PASS 20/20 digest=")
      p = append_hex_u64(ob, p, dig[0usize])
      emit_ansi_line(no_color, "[38;2;34;211;238m", ob, p)
      return 0i32
    }

    if arg_is(cmd_idx, "compress") {
      let mut in_idx: usize = 0usize
      let mut out_idx: usize = 0usize
      let mut use_hc: bool = false
      let mut level: usize = 9usize
      let mut block_size: usize = 65536usize
      let mut block_csum: bool = false
      let mut jobs: usize = 1usize
      let mut i: usize = cmd_idx + 1usize
      while i < n_args {
        if arg_is(i, "--no-color") { i = i + 1usize }
        else if arg_is(i, "--fast") { use_hc = false; i = i + 1usize }
        else if arg_is(i, "--hc") { use_hc = true; i = i + 1usize }
        else if arg_is(i, "--block-checksum") { block_csum = true; i = i + 1usize }
        else if arg_is(i, "--level") && i + 1usize < n_args {
          let value = positive_arg(i + 1usize, pbuf)
          if value == 0usize || value > 9usize {
            emit_err_msg(ERR_BAD_CLI, "bad --level (1..9)")
            return 2i32
          }
          level = value; use_hc = true; i = i + 2usize
        } else if arg_is(i, "--block-size") && i + 1usize < n_args {
          let bs: usize = parse_block_size_arg(i + 1usize)
          if bs == 0usize { emit_err_msg(ERR_BAD_CLI, "bad --block-size"); return 2i32 }
          block_size = bs; i = i + 2usize
        } else if arg_is(i, "--jobs") && i + 1usize < n_args {
          let value = positive_arg(i + 1usize, pbuf)
          if value == 0usize {
            emit_err_msg(ERR_BAD_CLI, "bad --jobs")
            return 2i32
          }
          jobs = value; i = i + 2usize
        } else {
          let al: usize = arg_get(i, pbuf)
          if al > 0usize && pbuf[0usize] == 45u8 {
            emit_err_msg(ERR_BAD_CLI, "unknown flag")
            return 2i32
          }
          if in_idx == 0usize { in_idx = i }
          else if out_idx == 0usize { out_idx = i }
          else { emit_err_msg(ERR_BAD_CLI, "extra positional arg"); return 2i32 }
          i = i + 1usize
        }
      }
      if in_idx == 0usize || out_idx == 0usize {
        emit_err_msg(ERR_BAD_CLI, "compress requires <in> <out>")
        return 2i32
      }
      let in_pl: usize = arg_get(in_idx, pbuf)
      let out_pl: usize = arg_get(out_idx, pbuf2)
      let mut in_buf = alloc<u8>(MAX_FILE_IN) in mr
      let fsz: i64 = read_file_all(pbuf, in_pl, in_buf, MAX_FILE_IN)
      if fsz < 0i64 { emit_err_msg(ERR_IO, "cannot read input file"); return 1i32 }
      let slen: usize = fsz as usize
      let out_cap = if jobs > 1usize && slen > block_size {
        let blocks = (slen + block_size - 1usize) / block_size
        23usize + blocks * (lz4_max_block_compressed(block_size) + 16usize)
      } else {
        slen + slen / 255usize + 65536usize
      }
      let mut out_buf = alloc<u8>(out_cap) in mr
      let clen: i64 = lz4_compress_frame(in_buf, slen, out_buf, out_cap, use_hc, level, block_size, block_csum, jobs)
      if clen < 0i64 { emit_err_msg(clen as i32, "compression failed"); return 1i32 }
      if !write_file_all(pbuf2, out_pl, out_buf, clen as usize) {
        emit_err_msg(ERR_IO, "cannot write output file")
        return 1i32
      }
      let dig: u64 = fnv1a_bytes(FNV_OFFSET, out_buf, 0usize, clen as usize)
      let mut p: usize = append_str(ob, 0usize, "compress OK mode=")
      p = append_str(ob, p, if use_hc { "hc" } else { "fast" })
      p = append_str(ob, p, " in=")
      p = append_u64_dec(ob, p, slen as u64)
      p = append_str(ob, p, " out=")
      p = append_u64_dec(ob, p, clen as u64)
      p = append_str(ob, p, " digest=")
      p = append_hex_u64(ob, p, dig)
      emit_ansi_line(no_color, "[38;2;34;211;238m", ob, p)
      return 0i32
    }

    if arg_is(cmd_idx, "decompress") {
      let mut in_idx: usize = 0usize
      let mut out_idx: usize = 0usize
      let mut max_out: usize = DEFAULT_MAX_OUT
      let mut jobs: usize = 1usize
      let mut i: usize = cmd_idx + 1usize
      while i < n_args {
        if arg_is(i, "--no-color") { i = i + 1usize }
        else if arg_is(i, "--max-out") && i + 1usize < n_args {
          let value = positive_arg(i + 1usize, pbuf)
          if value == 0usize {
            emit_err_msg(ERR_BAD_CLI, "bad --max-out")
            return 2i32
          }
          max_out = value; i = i + 2usize
        } else if arg_is(i, "--jobs") && i + 1usize < n_args {
          let value = positive_arg(i + 1usize, pbuf)
          if value == 0usize {
            emit_err_msg(ERR_BAD_CLI, "bad --jobs")
            return 2i32
          }
          jobs = value; i = i + 2usize
        } else {
          let al: usize = arg_get(i, pbuf)
          if al > 0usize && pbuf[0usize] == 45u8 {
            emit_err_msg(ERR_BAD_CLI, "unknown flag")
            return 2i32
          }
          if in_idx == 0usize { in_idx = i }
          else if out_idx == 0usize { out_idx = i }
          else { emit_err_msg(ERR_BAD_CLI, "extra positional arg"); return 2i32 }
          i = i + 1usize
        }
      }
      if in_idx == 0usize || out_idx == 0usize {
        emit_err_msg(ERR_BAD_CLI, "decompress requires <in> <out>")
        return 2i32
      }
      let in_pl: usize = arg_get(in_idx, pbuf)
      let out_pl: usize = arg_get(out_idx, pbuf2)
      // Reserve the 23-byte frame header and footer plus a block size
      // and checksum per 64 KiB, even for an incompressible input at the cap.
      let frame_cap = MAX_FILE_IN + 23usize + (MAX_FILE_IN / 65536usize) * 8usize
      let mut in_buf = alloc<u8>(frame_cap) in mr
      let fsz: i64 = read_file_all(pbuf, in_pl, in_buf, frame_cap)
      if fsz < 0i64 { emit_err_msg(ERR_IO, "cannot read input file"); return 1i32 }
      let mut cap: usize = DEFAULT_MAX_OUT
      if max_out < DEFAULT_MAX_OUT { cap = max_out }
      let mut out_buf = alloc<u8>(cap) in mr
      let dlen: i64 = lz4_decompress_frame(in_buf, fsz as usize, out_buf, max_out, jobs)
      if dlen < 0i64 { emit_err_msg(dlen as i32, "decompression rejected"); return 1i32 }
      if !write_file_all(pbuf2, out_pl, out_buf, dlen as usize) {
        emit_err_msg(ERR_IO, "cannot write output file")
        return 1i32
      }
      let dig: u64 = fnv1a_bytes(FNV_OFFSET, out_buf, 0usize, dlen as usize)
      let mut p: usize = append_str(ob, 0usize, "decompress OK in=")
      p = append_u64_dec(ob, p, fsz as u64)
      p = append_str(ob, p, " out=")
      p = append_u64_dec(ob, p, dlen as u64)
      p = append_str(ob, p, " digest=")
      p = append_hex_u64(ob, p, dig)
      emit_ansi_line(no_color, "[38;2;34;211;238m", ob, p)
      return 0i32
    }

    if arg_is(cmd_idx, "render-png") {
      let mut out_idx: usize = 0usize
      let mut i: usize = cmd_idx + 1usize
      while i < n_args {
        if arg_is(i, "--no-color") { i = i + 1usize }
        else {
          let al: usize = arg_get(i, pbuf)
          if al > 0usize && pbuf[0usize] == 45u8 { emit_err_msg(ERR_BAD_CLI, "unknown flag"); return 2i32 }
          if out_idx == 0usize { out_idx = i }
          else { emit_err_msg(ERR_BAD_CLI, "extra arg"); return 2i32 }
          i = i + 1usize
        }
      }
      if out_idx == 0usize { emit_err_msg(ERR_BAD_CLI, "missing PNG path"); return 2i32 }
      let pl: usize = arg_get(out_idx, pbuf)
      if !render_lz4_dashboard_png(pbuf, pl) { emit_err_msg(ERR_IO, "PNG write failed"); return 1i32 }
      let p: usize = append_str(ob, 0usize, "render-png OK 1600x900 RGBA8 DEFLATE")
      emit_ansi_line(no_color, "[38;2;34;211;238m", ob, p)
      return 0i32
    }

    if arg_is(cmd_idx, "bench") {
      let mut n_blocks: usize = 120usize
      let mut block_size: usize = 65536usize
      let mut use_hc: bool = false
      let mut level: usize = 9usize
      let mut jobs: usize = 1usize
      let mut i: usize = cmd_idx + 1usize
      while i < n_args {
        if arg_is(i, "--no-color") { i = i + 1usize }
        else if arg_is(i, "--fast") { use_hc = false; i = i + 1usize }
        else if arg_is(i, "--hc") { use_hc = true; i = i + 1usize }
        else if arg_is(i, "--blocks") && i + 1usize < n_args {
          let value = positive_arg(i + 1usize, pbuf)
          if value == 0usize || value > 1024usize {
            emit_err_msg(ERR_BAD_CLI, "bad --blocks")
            return 2i32
          }
          n_blocks = value; i = i + 2usize
        } else if arg_is(i, "--block-size") && i + 1usize < n_args {
          let value = positive_arg(i + 1usize, pbuf)
          if value < 1024usize || value > 262144usize {
            emit_err_msg(ERR_BAD_CLI, "bad --block-size")
            return 2i32
          }
          block_size = value; i = i + 2usize
        } else if arg_is(i, "--level") && i + 1usize < n_args {
          let value = positive_arg(i + 1usize, pbuf)
          if value == 0usize || value > 9usize {
            emit_err_msg(ERR_BAD_CLI, "bad --level (1..9)")
            return 2i32
          }
          level = value; use_hc = true; i = i + 2usize
        } else if arg_is(i, "--jobs") && i + 1usize < n_args {
          let value = positive_arg(i + 1usize, pbuf)
          if value == 0usize {
            emit_err_msg(ERR_BAD_CLI, "bad --jobs")
            return 2i32
          }
          jobs = value; i = i + 2usize
        } else {
          emit_err_msg(ERR_BAD_CLI, "unknown flag")
          return 2i32
        }
      }

      let total_bytes: usize = n_blocks * block_size
      let mut src = alloc<u8>(total_bytes) in mr
      for bi in 0usize..n_blocks {
        fill_corpus_block(src, bi * block_size, block_size, bi, bi % 4usize)
      }
      let mut b_dig = alloc<u64>(n_blocks) in mr
      let mut b_csz = alloc<usize>(n_blocks) in mr

      let t0: u64 = now_ns()
      if jobs <= 1usize {
        let comp_cap: usize = lz4_max_block_compressed(block_size) + 64usize
        let mut ht_fast = alloc<u64>(FAST_HASH_SIZE) in mr
        let mut ht_hc = alloc<u32>(HC_HASH_SIZE * hc_pages(block_size)) in mr
        let mut chain = alloc<u16>(HC_CHAIN_SIZE * hc_pages(block_size)) in mr
        let mut comp = alloc<u8>(comp_cap) in mr
        let mut dec = alloc<u8>(block_size) in mr
        let mut csz = alloc<usize>(1usize) in mr
        for bi in 0usize..n_blocks {
          let off = bi * block_size
          let r = if use_hc {
            if ht_hc.len() >= HC_HASH_SIZE && chain.len() >= HC_CHAIN_SIZE {
              lz4_compress_block_hc(src, off, block_size, comp, 19usize, comp_cap - 32usize, level, ht_hc, chain, 0usize, false)
            } else { 0i64 }
          } else {
            lz4_compress_block_fast(src, off, block_size, comp, 19usize, comp_cap - 32usize, ht_fast, 0usize, 1usize)
          }
          b_dig[bi] = bench_finish_block(src, off, block_size, r, comp, dec, csz)
          b_csz[bi] = csz[0usize]
        }
      } else {
        if use_hc {
          bench_par_blocks_hc(src, n_blocks, block_size, level, b_dig, b_csz)
        } else {
          bench_par_blocks_fast(src, n_blocks, block_size, b_dig, b_csz)
        }
      }
      let t1: u64 = now_ns()

      let mut d: u64 = FNV_OFFSET
      let mut total_comp: u64 = 0u64
      for bi in 0usize..n_blocks {
        if b_dig[bi] == 0u64 { emit_err_msg(ERR_BAD_CHECKSUM, "bench verification failed"); return 1i32 }
        d = fnv1a_u64(d, b_dig[bi])
        total_comp = total_comp + (b_csz[bi] as u64)
      }
      let el_ns: u64 = if t1 > t0 { t1 - t0 } else { 1u64 }
      let ratio_100: u64 = (total_comp * 10000u64 + (total_bytes as u64) / 2u64) / (total_bytes as u64)
      let mb_s_100: u64 = ((total_bytes as u64) * 100000u64) / el_ns

      let mut p: usize = append_str(ob, 0usize, "bench mode=")
      p = append_str(ob, p, if use_hc { "hc" } else { "fast" })
      p = append_str(ob, p, " blocks=")
      p = append_u64_dec(ob, p, n_blocks as u64)
      p = append_str(ob, p, " bytes=")
      p = append_u64_dec(ob, p, total_bytes as u64)
      p = append_str(ob, p, " comp=")
      p = append_u64_dec(ob, p, total_comp)
      p = append_str(ob, p, " ratio=")
      p = append_fixed2(ob, p, ratio_100)
      p = append_str(ob, p, "% jobs=")
      p = append_u64_dec(ob, p, jobs as u64)
      p = append_str(ob, p, " inner_ms=")
      p = append_fixed2(ob, p, el_ns / 10000u64)
      p = append_str(ob, p, " mb_s=")
      p = append_fixed2(ob, p, mb_s_100)
      p = append_str(ob, p, " digest=")
      p = append_hex_u64(ob, p, d)
      emit_ansi_line(no_color, "[38;2;34;211;238m", ob, p)
      return 0i32
    }

    let status = run_stream_cli(n_args, no_color)
    if status == 1i32 { return 1i32 }
    if status == ERR_BAD_CLI { emit_err_msg(status, "invalid option or path, see --help"); return 2i32 }
    if status != LZ4_OK { emit_err_msg(status, "stream operation failed"); return 1i32 }
    0i32
  }
}
