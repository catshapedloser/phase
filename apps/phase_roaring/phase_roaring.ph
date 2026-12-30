use std::arch::{trailing_zeros, leading_zeros}

// phase_roaring.ph - Pure-Phase Zero-Unsafe Portable Roaring Bitmap Codec &
// 100M-Bit Multi-Posting Inverted Index Engine.
//
// Conforms strictly to the official Roaring Format Specification:
//   - SERIAL_COOKIE_NO_RUNCONTAINER = 12346 (always has offset header)
//   - SERIAL_COOKIE = 12347 + run bitset (offset header iff size >= 4)
//   - Array containers (<= 4096 sorted u16), Bitset containers (1024 x u64,
//     card > 4096), and Run containers ([start, len-1] u16 pairs)
//   - All 9 container-pair combinations for AND, OR, XOR, ANDNOT, AND_CARD, OR_CARD
//   - Auto-promotion/demotion at the 4096 threshold + runOptimize shrink/expand
//   - rank(x), select(k), min, max, contains(x)
//   - Fail-closed deserialization on all malformed inputs (rc=3, stdout=0 B)
//
// Zero external dependencies. Zero unsafe. Pure ASCII source.

use std::env::{env_is_nonempty}
use std::fs::{open_ro, creat_file, lseek_fd, read_fd_range, write_fd_range, close_fd, seek_end}

// ============================================================================
// 1. Constants & Error Codes
// ============================================================================

const SERIAL_COOKIE_NO_RUN: u32 = 12346u32
const SERIAL_COOKIE_RUN: u32 = 12347u32
const NO_OFFSET_THRESHOLD: usize = 4usize
const ARRAY_MAX_CARD: usize = 4096usize
const BITSET_WORDS: usize = 1024usize
const BITSET_BYTES: usize = 8192usize
const MAX_CONTAINERS: usize = 65536usize
const MAX_RUNS_PER_CONT: usize = 32768usize

const KIND_ARRAY: u8 = 0u8
const KIND_BITSET: u8 = 1u8
const KIND_RUN: u8 = 2u8

const OP_AND: i32 = 0i32
const OP_OR: i32 = 1i32
const OP_XOR: i32 = 2i32
const OP_ANDNOT: i32 = 3i32

const U64_MAX: u64 = 18446744073709551615u64
const FNV_OFFSET: u64 = 14695981039346656037u64
const FNV_PRIME: u64 = 1099511628211u64

const OK: i32 = 0i32
const ERR_TRUNCATED: i32 = -1i32
const ERR_BAD_COOKIE: i32 = -2i32
const ERR_TOO_MANY_CONT: i32 = -3i32
const ERR_UNSORTED_KEY: i32 = -4i32
const ERR_BAD_OFFSET: i32 = -5i32
const ERR_UNSORTED_ARR: i32 = -6i32
const ERR_BITSET_CARD: i32 = -7i32
const ERR_BAD_RUN_CNT: i32 = -8i32
const ERR_BAD_RUN_ORDER: i32 = -9i32
const ERR_RUN_OVERFLOW: i32 = -10i32
const ERR_RUN_CARD: i32 = -11i32
const ERR_TRAILING: i32 = -12i32
const ERR_CAPACITY: i32 = -13i32
const ERR_BAD_RUN_BITS: i32 = -14i32

const BENCH_UNIVERSE: u32 = 100000000u32
const BENCH_MAX_KEYS: usize = 1526usize

fn err_name(rc: i32) -> str {
  if rc == OK { return "OK" }
  if rc == ERR_TRUNCATED { return "ERR_TRUNCATED" }
  if rc == ERR_BAD_COOKIE { return "ERR_BAD_COOKIE" }
  if rc == ERR_TOO_MANY_CONT { return "ERR_TOO_MANY_CONT" }
  if rc == ERR_UNSORTED_KEY { return "ERR_UNSORTED_KEY" }
  if rc == ERR_BAD_OFFSET { return "ERR_BAD_OFFSET" }
  if rc == ERR_UNSORTED_ARR { return "ERR_UNSORTED_ARR" }
  if rc == ERR_BITSET_CARD { return "ERR_BITSET_CARD" }
  if rc == ERR_BAD_RUN_CNT { return "ERR_BAD_RUN_CNT" }
  if rc == ERR_BAD_RUN_ORDER { return "ERR_BAD_RUN_ORDER" }
  if rc == ERR_RUN_OVERFLOW { return "ERR_RUN_OVERFLOW" }
  if rc == ERR_RUN_CARD { return "ERR_RUN_CARD" }
  if rc == ERR_TRAILING { return "ERR_TRAILING" }
  if rc == ERR_CAPACITY { return "ERR_CAPACITY" }
  if rc == ERR_BAD_RUN_BITS { return "ERR_BAD_RUN_BITS" }
  "ERR_UNKNOWN"
}

// ============================================================================
// 2. Pure Low-Level Byte, Bit, Hash, and Formatting Helpers (par-for safe)
// ============================================================================

fn read_u16_le(buf: &[u8], off: usize) -> u16 {
  ((buf[off] as u32) | ((buf[off + 1usize] as u32) << 8u32)) as u16
}

fn read_u32_le(buf: &[u8], off: usize) -> u32 {
  let b0: u32 = buf[off] as u32
  let b1: u32 = (buf[off + 1usize] as u32) << 8u32
  let b2: u32 = (buf[off + 2usize] as u32) << 16u32
  let b3: u32 = (buf[off + 3usize] as u32) << 24u32
  b0 | b1 | b2 | b3
}

fn read_u64_le(buf: &[u8], off: usize) -> u64 {
  let b0: u64 = buf[off] as u64
  let b1: u64 = (buf[off + 1usize] as u64) << 8u64
  let b2: u64 = (buf[off + 2usize] as u64) << 16u64
  let b3: u64 = (buf[off + 3usize] as u64) << 24u64
  let b4: u64 = (buf[off + 4usize] as u64) << 32u64
  let b5: u64 = (buf[off + 5usize] as u64) << 40u64
  let b6: u64 = (buf[off + 6usize] as u64) << 48u64
  let b7: u64 = (buf[off + 7usize] as u64) << 56u64
  b0 | b1 | b2 | b3 | b4 | b5 | b6 | b7
}

fn write_u16_le(buf: &mut [u8], off: usize, v: u16) -> () {
  let u: u32 = v as u32
  buf[off] = (u & 255u32) as u8
  buf[off + 1usize] = ((u >> 8u32) & 255u32) as u8
}

fn write_u32_le(buf: &mut [u8], off: usize, v: u32) -> () {
  buf[off] = (v & 255u32) as u8
  buf[off + 1usize] = ((v >> 8u32) & 255u32) as u8
  buf[off + 2usize] = ((v >> 16u32) & 255u32) as u8
  buf[off + 3usize] = ((v >> 24u32) & 255u32) as u8
}

fn write_u64_le(buf: &mut [u8], off: usize, v: u64) -> () {
  buf[off] = (v & 255u64) as u8
  buf[off + 1usize] = ((v >> 8u64) & 255u64) as u8
  buf[off + 2usize] = ((v >> 16u64) & 255u64) as u8
  buf[off + 3usize] = ((v >> 24u64) & 255u64) as u8
  buf[off + 4usize] = ((v >> 32u64) & 255u64) as u8
  buf[off + 5usize] = ((v >> 40u64) & 255u64) as u8
  buf[off + 6usize] = ((v >> 48u64) & 255u64) as u8
  buf[off + 7usize] = ((v >> 56u64) & 255u64) as u8
}

fn copy_u8(dst: &mut [u8], doff: usize, src: &[u8], soff: usize, n: usize) -> () {
  let mut i: usize = 0usize
  while i < n {
    dst[doff + i] = src[soff + i]
    i = i + 1usize
  }
}

fn copy_u16(dst: &mut [u16], doff: usize, src: &[u16], soff: usize, n: usize) -> () {
  let mut i: usize = 0usize
  while i < n {
    dst[doff + i] = src[soff + i]
    i = i + 1usize
  }
}

fn copy_u64(dst: &mut [u64], doff: usize, src: &[u64], soff: usize, n: usize) -> () {
  let mut i: usize = 0usize
  while i < n {
    dst[doff + i] = src[soff + i]
    i = i + 1usize
  }
}

fn zero_u64(dst: &mut [u64], off: usize, n: usize) -> () {
  let mut i: usize = 0usize
  while i < n {
    dst[off + i] = 0u64
    i = i + 1usize
  }
}

fn popcount_u64(x_in: u64) -> usize {
  let mut x: u64 = x_in
  x = x - ((x >> 1u64) & 6148914691236517205u64)
  x = (x & 3689348814741910323u64) + ((x >> 2u64) & 3689348814741910323u64)
  x = (x + (x >> 4u64)) & 1085102592571150095u64
  (wrapping_mul(x, 72340172838076673u64) >> 56u64) as usize
}

fn init_ctz_lut(lut: &mut [u8]) -> () {
  for i in 0usize..64usize {
    let idx: usize = (wrapping_mul(1u64 << (i as u64), 285870213051353865u64) >> 58u64) as usize
    lut[idx] = i as u8
  }
}

fn ctz_u64_tbl(x_in: u64, _lut: &[u8]) -> usize {
  if x_in == 0u64 { return 64usize }
  trailing_zeros(x_in) as usize
}

fn msb_u64(x_in: u64) -> usize {
  if x_in == 0u64 { return 0usize }
  (63u64 - leading_zeros(x_in)) as usize
}

fn word_range_mask(b0: usize, b1: usize) -> u64 {
  let lo: u64 = U64_MAX << (b0 as u64)
  let hi: u64 = U64_MAX >> ((63usize - b1) as u64)
  lo & hi
}

fn splitmix64(x_in: u64) -> u64 {
  let mut z: u64 = wrapping_add(x_in, 11400714819323198485u64)
  z = wrapping_mul(z ^ (z >> 30u64), 13787848793156543929u64)
  z = wrapping_mul(z ^ (z >> 27u64), 10723151780598845931u64)
  z ^ (z >> 31u64)
}

fn fnv1a_u64(h: u64, v: u64) -> u64 {
  wrapping_mul(h ^ v, FNV_PRIME)
}

fn fnv1a_bytes(h_in: u64, buf: &[u8], off: usize, len: usize) -> u64 {
  let mut h: u64 = h_in
  let mut i: usize = 0usize
  while i < len {
    h = wrapping_mul(h ^ (buf[off + i] as u64), FNV_PRIME)
    i = i + 1usize
  }
  h
}

// ============================================================================
// 3. Stdout/Stderr, ANSI Color, CLI, and File I/O Helpers
// ============================================================================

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
    if off + i < buf.len() { buf[off + i] = (48u64 + (v % 10u64)) as u8 }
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

fn arg_eq(buf: &[u8], len: usize, lit: str) -> bool {
  if len != lit.len() { return false }
  for i in 0usize..len {
    if buf[i] != str_byte(lit, i) { return false }
  }
  true
}

fn parse_u64_arg(buf: &[u8], len: usize) -> i64 {
  if len == 0usize { return -1i64 }
  let mut v: u64 = 0u64
  for i in 0usize..len {
    let b: u8 = buf[i]
    if b < 48u8 || b > 57u8 { return -1i64 }
    if v > 1000000000000u64 { return -1i64 }
    v = v * 10u64 + ((b - 48u8) as u64)
  }
  v as i64
}

fn file_size_of(path_z: &[u8]) -> i64 {
  let plen: usize = cstr_len(path_z)
  if plen == 0usize || plen == path_z.len() { return -1i64 }
  let fd: i32 = open_ro(&path_z[0usize..plen])
  if fd < 0i32 { return -1i64 }
  let sz: i64 = lseek_fd(fd, 0i64, seek_end())
  let _c: i32 = close_fd(fd)
  sz
}

fn read_file_exact(path_z: &[u8], out: &mut [u8], need: usize) -> i64 {
  let plen: usize = cstr_len(path_z)
  if plen == 0usize || plen == path_z.len() || need > out.len() { return -1i64 }
  let fd: i32 = open_ro(&path_z[0usize..plen])
  if fd < 0i32 { return -1i64 }
  let mut got: usize = 0usize
  while got < need {
    let chunk: usize = if (need - got) > 67108864usize { 67108864usize } else { need - got }
    let n: i64 = read_fd_range(fd, &mut out[got..got + chunk], chunk)
    if n <= 0i64 { break }
    got = got + (n as usize)
  }
  let _c: i32 = close_fd(fd)
  if got != need { return -1i64 }
  got as i64
}

fn write_file_all(path_z: &[u8], data: &[u8], len: usize) -> i32 {
  let plen: usize = cstr_len(path_z)
  if plen == 0usize || plen == path_z.len() || len > data.len() { return -1i32 }
  let fd: i32 = creat_file(&path_z[0usize..plen], 420i32)
  if fd < 0i32 { return -1i32 }
  let mut sent: usize = 0usize
  while sent < len {
    let chunk: usize = if (len - sent) > 67108864usize { 67108864usize } else { len - sent }
    let n: i64 = write_fd_range(fd, &data[sent..sent + chunk], chunk)
    if n <= 0i64 {
      let _c: i32 = close_fd(fd)
      return -1i32
    }
    sent = sent + (n as usize)
  }
  let _c: i32 = close_fd(fd)
  0i32
}

// ============================================================================
// 4. Container-Level Bitset, Array, and Run Primitives (All Pure)
// ============================================================================

fn bitset_popcount(bits: &[u64], off: usize) -> usize {
  let mut c: usize = 0usize
  let mut w: usize = 0usize
  while w < BITSET_WORDS {
    c = c + popcount_u64(bits[off + w])
    w = w + 1usize
  }
  c
}

fn bitset_set_range(bits: &mut [u64], off: usize, s: usize, e: usize) -> () {
  let ws: usize = s >> 6usize
  let we: usize = e >> 6usize
  if ws == we {
    bits[off + ws] = bits[off + ws] | word_range_mask(s & 63usize, e & 63usize)
    return
  }
  bits[off + ws] = bits[off + ws] | (U64_MAX << ((s & 63usize) as u64))
  let mut w: usize = ws + 1usize
  while w < we {
    bits[off + w] = U64_MAX
    w = w + 1usize
  }
  bits[off + we] = bits[off + we] | (U64_MAX >> ((63usize - (e & 63usize)) as u64))
}

fn bitset_clear_range(bits: &mut [u64], off: usize, s: usize, e: usize) -> () {
  let ws: usize = s >> 6usize
  let we: usize = e >> 6usize
  if ws == we {
    bits[off + ws] = bits[off + ws] & (word_range_mask(s & 63usize, e & 63usize) ^ U64_MAX)
    return
  }
  bits[off + ws] = bits[off + ws] & ((U64_MAX << ((s & 63usize) as u64)) ^ U64_MAX)
  let mut w: usize = ws + 1usize
  while w < we {
    bits[off + w] = 0u64
    w = w + 1usize
  }
  bits[off + we] = bits[off + we] & ((U64_MAX >> ((63usize - (e & 63usize)) as u64)) ^ U64_MAX)
}

fn bitset_xor_range(bits: &mut [u64], off: usize, s: usize, e: usize) -> () {
  let ws: usize = s >> 6usize
  let we: usize = e >> 6usize
  if ws == we {
    bits[off + ws] = bits[off + ws] ^ word_range_mask(s & 63usize, e & 63usize)
    return
  }
  bits[off + ws] = bits[off + ws] ^ (U64_MAX << ((s & 63usize) as u64))
  let mut w: usize = ws + 1usize
  while w < we {
    bits[off + w] = bits[off + w] ^ U64_MAX
    w = w + 1usize
  }
  bits[off + we] = bits[off + we] ^ (U64_MAX >> ((63usize - (e & 63usize)) as u64))
}

fn bitset_popcount_range(bits: &[u64], off: usize, s: usize, e: usize) -> usize {
  let ws: usize = s >> 6usize
  let we: usize = e >> 6usize
  if ws == we {
    return popcount_u64(bits[off + ws] & word_range_mask(s & 63usize, e & 63usize))
  }
  let mut c: usize = popcount_u64(bits[off + ws] & (U64_MAX << ((s & 63usize) as u64)))
  let mut w: usize = ws + 1usize
  while w < we {
    c = c + popcount_u64(bits[off + w])
    w = w + 1usize
  }
  c + popcount_u64(bits[off + we] & (U64_MAX >> ((63usize - (e & 63usize)) as u64)))
}

fn bitset_to_array(bits: &[u64], boff: usize, out: &mut [u16], ooff: usize, ctz_lut: &[u8]) -> usize {
  let mut k: usize = 0usize
  let mut w: usize = 0usize
  while w < BITSET_WORDS {
    let mut word: u64 = bits[boff + w]
    let base: u32 = (w << 6usize) as u32
    while word != 0u64 {
      let b: usize = ctz_u64_tbl(word, ctz_lut)
      out[ooff + k] = (base + (b as u32)) as u16
      k = k + 1usize
      word = word & (word - 1u64)
    }
    w = w + 1usize
  }
  k
}

fn array_to_bitset(arr: &[u16], aoff: usize, alen: usize, bits: &mut [u64], boff: usize) -> () {
  zero_u64(bits, boff, BITSET_WORDS)
  let mut i: usize = 0usize
  while i < alen {
    let v: usize = arr[aoff + i] as usize
    bits[boff + (v >> 6usize)] = bits[boff + (v >> 6usize)] | (1u64 << ((v & 63usize) as u64))
    i = i + 1usize
  }
}

fn run_to_bitset(runs: &[u16], roff: usize, nruns: usize, bits: &mut [u64], boff: usize) -> () {
  zero_u64(bits, boff, BITSET_WORDS)
  let mut i: usize = 0usize
  while i < nruns {
    let s: usize = runs[roff + (i << 1usize)] as usize
    let lm1: usize = runs[roff + (i << 1usize) + 1usize] as usize
    bitset_set_range(bits, boff, s, s + lm1)
    i = i + 1usize
  }
}

fn run_to_array(runs: &[u16], roff: usize, nruns: usize, out: &mut [u16], ooff: usize) -> usize {
  let mut k: usize = 0usize
  let mut i: usize = 0usize
  while i < nruns {
    let s: u32 = runs[roff + (i << 1usize)] as u32
    let lm1: u32 = runs[roff + (i << 1usize) + 1usize] as u32
    let e: u32 = s + lm1
    let mut v: u32 = s
    while v <= e {
      out[ooff + k] = v as u16
      k = k + 1usize
      v = v + 1u32
    }
    i = i + 1usize
  }
  k
}

// Count number of maximal contiguous runs in a sorted array container
fn array_count_runs(arr: &[u16], aoff: usize, alen: usize) -> usize {
  if alen == 0usize { return 0usize }
  let mut r: usize = 1usize
  let mut i: usize = 1usize
  while i < alen {
    if (arr[aoff + i] as u32) != (arr[aoff + i - 1usize] as u32) + 1u32 {
      r = r + 1usize
    }
    i = i + 1usize
  }
  r
}

fn array_to_runs(arr: &[u16], aoff: usize, alen: usize, out: &mut [u16], ooff: usize) -> usize {
  if alen == 0usize { return 0usize }
  let mut r: usize = 0usize
  let mut start: u32 = arr[aoff] as u32
  let mut prev: u32 = start
  let mut i: usize = 1usize
  while i < alen {
    let cur: u32 = arr[aoff + i] as u32
    if cur == prev + 1u32 {
      prev = cur
    } else {
      out[ooff + (r << 1usize)] = start as u16
      out[ooff + (r << 1usize) + 1usize] = (prev - start) as u16
      r = r + 1usize
      start = cur
      prev = cur
    }
    i = i + 1usize
  }
  out[ooff + (r << 1usize)] = start as u16
  out[ooff + (r << 1usize) + 1usize] = (prev - start) as u16
  r + 1usize
}

// Count number of maximal contiguous runs in a 1024-word bitset in O(1024)
fn bitset_count_runs(bits: &[u64], boff: usize) -> usize {
  let mut r: usize = 0usize
  let mut prev_hi: u64 = 0u64
  let mut w: usize = 0usize
  while w < BITSET_WORDS {
    let word: u64 = bits[boff + w]
    // Number of 0->1 transitions in this word (considering prev_hi as bit -1)
    let shifted: u64 = (word << 1u64) | prev_hi
    let starts: u64 = word & (shifted ^ U64_MAX)
    r = r + popcount_u64(starts)
    prev_hi = word >> 63u64
    w = w + 1usize
  }
  r
}

// Extract maximal runs from a bitset into `out` (assumes caller checked nruns <= capacity)
fn bitset_to_runs(bits: &[u64], boff: usize, out: &mut [u16], ooff: usize, ctz_lut: &[u8]) -> usize {
  let mut r: usize = 0usize
  let mut in_run: bool = false
  let mut run_start: usize = 0usize
  let mut w: usize = 0usize
  while w < BITSET_WORDS {
    let word: u64 = bits[boff + w]
    let base: usize = w << 6usize
    if word == 0u64 {
      if in_run {
        out[ooff + (r << 1usize)] = run_start as u16
        out[ooff + (r << 1usize) + 1usize] = (base - 1usize - run_start) as u16
        r = r + 1usize
        in_run = false
      }
      w = w + 1usize
      continue
    }
    if word == U64_MAX {
      if !in_run {
        run_start = base
        in_run = true
      }
      w = w + 1usize
      continue
    }
    // Partial word: walk transitions using ctz on word / ~word
    let mut bit: usize = 0usize
    while bit < 64usize {
      if !in_run {
        let rem: u64 = word >> (bit as u64)
        if rem == 0u64 { break }
        let step: usize = ctz_u64_tbl(rem, ctz_lut)
        bit = bit + step
        run_start = base + bit
        in_run = true
      } else {
        let rem_inv: u64 = (word ^ U64_MAX) >> (bit as u64)
        if rem_inv == 0u64 { break }
        let step: usize = ctz_u64_tbl(rem_inv, ctz_lut)
        bit = bit + step
        out[ooff + (r << 1usize)] = run_start as u16
        out[ooff + (r << 1usize) + 1usize] = (base + bit - 1usize - run_start) as u16
        r = r + 1usize
        in_run = false
      }
    }
    w = w + 1usize
  }
  if in_run {
    out[ooff + (r << 1usize)] = run_start as u16
    out[ooff + (r << 1usize) + 1usize] = (65535usize - run_start) as u16
    r = r + 1usize
  }
  r
}

fn push_or_merge_run(out: &mut [u16], ooff: usize, nruns: usize, s: u32, e: u32) -> usize {
  if nruns > 0usize {
    let last_idx: usize = ooff + ((nruns - 1usize) << 1usize)
    let ps: u32 = out[last_idx] as u32
    let pe: u32 = ps + (out[last_idx + 1usize] as u32)
    if s <= pe + 1u32 {
      if e > pe {
        out[last_idx + 1usize] = (e - ps) as u16
      }
      return nruns
    }
  }
  out[ooff + (nruns << 1usize)] = s as u16
  out[ooff + (nruns << 1usize) + 1usize] = (e - s) as u16
  nruns + 1usize
}

fn run_total_card(runs: &[u16], roff: usize, nruns: usize) -> usize {
  let mut c: usize = 0usize
  let mut i: usize = 0usize
  while i < nruns {
    c = c + (runs[roff + (i << 1usize) + 1usize] as usize) + 1usize
    i = i + 1usize
  }
  c
}

// ============================================================================
// 5. Query Primitives: contains, rank, select, min, max
// ============================================================================

fn find_key(keys: &[u16], kstart: usize, ncont: usize, target: u16) -> i32 {
  let mut lo: usize = 0usize
  let mut hi: usize = ncont
  while lo < hi {
    let mid: usize = lo + ((hi - lo) >> 1usize)
    let kv: u16 = keys[kstart + mid]
    if kv == target { return mid as i32 }
    if kv < target { lo = mid + 1usize } else { hi = mid }
  }
  -1i32
}

fn array_contains(arr: &[u16], off: usize, len: usize, val: u16) -> bool {
  let mut lo: usize = 0usize
  let mut hi: usize = len
  while lo < hi {
    let mid: usize = lo + ((hi - lo) >> 1usize)
    let v: u16 = arr[off + mid]
    if v == val { return true }
    if v < val { lo = mid + 1usize } else { hi = mid }
  }
  false
}

fn run_contains(runs: &[u16], off: usize, nruns: usize, val: u16) -> bool {
  let mut lo: usize = 0usize
  let mut hi: usize = nruns
  let v32: u32 = val as u32
  while lo < hi {
    let mid: usize = lo + ((hi - lo) >> 1usize)
    let s: u32 = runs[off + (mid << 1usize)] as u32
    let e: u32 = s + (runs[off + (mid << 1usize) + 1usize] as u32)
    if v32 < s {
      hi = mid
    } else if v32 > e {
      lo = mid + 1usize
    } else {
      return true
    }
  }
  false
}

fn bitmap_contains(
  keys: &[u16], kinds: &[u8], offs: &[usize], lens: &[u32],
  cstart: usize, ncont: usize,
  arr_pool: &[u16], bit_pool: &[u64], run_pool: &[u16],
  x: u32
) -> bool {
  let key: u16 = (x >> 16u32) as u16
  let val: u16 = (x & 65535u32) as u16
  let idx: i32 = find_key(keys, cstart, ncont, key)
  if idx < 0i32 { return false }
  let ci: usize = cstart + (idx as usize)
  let kd: u8 = kinds[ci]
  let off: usize = offs[ci]
  let ln: usize = lens[ci] as usize
  if kd == KIND_ARRAY {
    return array_contains(arr_pool, off, ln, val)
  }
  if kd == KIND_BITSET {
    let v: usize = val as usize
    return ((bit_pool[off + (v >> 6usize)] >> ((v & 63usize) as u64)) & 1u64) != 0u64
  }
  run_contains(run_pool, off, ln, val)
}

fn bitmap_card(cards: &[u32], cstart: usize, ncont: usize) -> u64 {
  let mut total: u64 = 0u64
  let mut i: usize = 0usize
  while i < ncont {
    total = total + (cards[cstart + i] as u64)
    i = i + 1usize
  }
  total
}

fn bitmap_min(
  keys: &[u16], kinds: &[u8], offs: &[usize],
  cstart: usize, ncont: usize,
  arr_pool: &[u16], bit_pool: &[u64], run_pool: &[u16],
  ctz_lut: &[u8]
) -> i64 {
  if ncont == 0usize { return -1i64 }
  let ci: usize = cstart
  let hi: u64 = (keys[ci] as u64) << 16u64
  let kd: u8 = kinds[ci]
  let off: usize = offs[ci]
  if kd == KIND_ARRAY {
    return (hi | (arr_pool[off] as u64)) as i64
  }
  if kd == KIND_RUN {
    return (hi | (run_pool[off] as u64)) as i64
  }
  let mut w: usize = 0usize
  while w < BITSET_WORDS {
    let word: u64 = bit_pool[off + w]
    if word != 0u64 {
      let b: usize = ctz_u64_tbl(word, ctz_lut)
      return (hi | (((w << 6usize) + b) as u64)) as i64
    }
    w = w + 1usize
  }
  -1i64
}

fn bitmap_max(
  keys: &[u16], kinds: &[u8], offs: &[usize], lens: &[u32],
  cstart: usize, ncont: usize,
  arr_pool: &[u16], bit_pool: &[u64], run_pool: &[u16]
) -> i64 {
  if ncont == 0usize { return -1i64 }
  let ci: usize = cstart + ncont - 1usize
  let hi: u64 = (keys[ci] as u64) << 16u64
  let kd: u8 = kinds[ci]
  let off: usize = offs[ci]
  let ln: usize = lens[ci] as usize
  if kd == KIND_ARRAY {
    return (hi | (arr_pool[off + ln - 1usize] as u64)) as i64
  }
  if kd == KIND_RUN {
    let s: u64 = run_pool[off + ((ln - 1usize) << 1usize)] as u64
    let lm1: u64 = run_pool[off + ((ln - 1usize) << 1usize) + 1usize] as u64
    return (hi | (s + lm1)) as i64
  }
  let mut w: usize = BITSET_WORDS
  while w > 0usize {
    w = w - 1usize
    let word: u64 = bit_pool[off + w]
    if word != 0u64 {
      let b: usize = msb_u64(word)
      return (hi | (((w << 6usize) + b) as u64)) as i64
    }
  }
  -1i64
}

// rank(x): number of elements <= x
fn bitmap_rank(
  keys: &[u16], kinds: &[u8], cards: &[u32], offs: &[usize], lens: &[u32],
  cstart: usize, ncont: usize,
  arr_pool: &[u16], bit_pool: &[u64], run_pool: &[u16],
  x: u32
) -> u64 {
  let key: u16 = (x >> 16u32) as u16
  let val: u16 = (x & 65535u32) as u16
  let mut total: u64 = 0u64
  let mut i: usize = 0usize
  while i < ncont {
    let ci: usize = cstart + i
    let k: u16 = keys[ci]
    if k < key {
      total = total + (cards[ci] as u64)
      i = i + 1usize
    } else if k == key {
      let kd: u8 = kinds[ci]
      let off: usize = offs[ci]
      let ln: usize = lens[ci] as usize
      if kd == KIND_ARRAY {
        // Upper bound of val
        let mut lo: usize = 0usize
        let mut hi: usize = ln
        while lo < hi {
          let mid: usize = lo + ((hi - lo) >> 1usize)
          if arr_pool[off + mid] <= val { lo = mid + 1usize } else { hi = mid }
        }
        return total + (lo as u64)
      } else if kd == KIND_BITSET {
        let v: usize = val as usize
        let wi: usize = v >> 6usize
        let mut w: usize = 0usize
        while w < wi {
          total = total + (popcount_u64(bit_pool[off + w]) as u64)
          w = w + 1usize
        }
        let mask: u64 = U64_MAX >> ((63usize - (v & 63usize)) as u64)
        total = total + (popcount_u64(bit_pool[off + wi] & mask) as u64)
        return total
      } else {
        let v32: u32 = val as u32
        let mut r: usize = 0usize
        while r < ln {
          let s: u32 = run_pool[off + (r << 1usize)] as u32
          let lm1: u32 = run_pool[off + (r << 1usize) + 1usize] as u32
          let e: u32 = s + lm1
          if e <= v32 {
            total = total + ((lm1 + 1u32) as u64)
          } else if s <= v32 {
            total = total + ((v32 - s + 1u32) as u64)
            return total
          } else {
            return total
          }
          r = r + 1usize
        }
        return total
      }
    } else {
      return total
    }
  }
  total
}

// select(k): 0-based k-th smallest element, or -1 if out of range
fn bitmap_select(
  keys: &[u16], kinds: &[u8], cards: &[u32], offs: &[usize], lens: &[u32],
  cstart: usize, ncont: usize,
  arr_pool: &[u16], bit_pool: &[u64], run_pool: &[u16],
  ctz_lut: &[u8],
  k_in: u64
) -> i64 {
  let mut rem: u64 = k_in
  let mut i: usize = 0usize
  while i < ncont {
    let ci: usize = cstart + i
    let c: u64 = cards[ci] as u64
    if rem >= c {
      rem = rem - c
      i = i + 1usize
    } else {
      let hi: u64 = (keys[ci] as u64) << 16u64
      let kd: u8 = kinds[ci]
      let off: usize = offs[ci]
      let ln: usize = lens[ci] as usize
      let mut r_u: usize = rem as usize
      if kd == KIND_ARRAY {
        return (hi | (arr_pool[off + r_u] as u64)) as i64
      } else if kd == KIND_BITSET {
        let mut w: usize = 0usize
        while w < BITSET_WORDS {
          let mut word: u64 = bit_pool[off + w]
          let pc: usize = popcount_u64(word)
          if r_u >= pc {
            r_u = r_u - pc
            w = w + 1usize
          } else {
            while r_u > 0usize {
              word = word & (word - 1u64)
              r_u = r_u - 1usize
            }
            let b: usize = ctz_u64_tbl(word, ctz_lut)
            return (hi | (((w << 6usize) + b) as u64)) as i64
          }
        }
        return -1i64
      } else {
        let mut r: usize = 0usize
        while r < ln {
          let s: usize = run_pool[off + (r << 1usize)] as usize
          let rlen: usize = (run_pool[off + (r << 1usize) + 1usize] as usize) + 1usize
          if r_u >= rlen {
            r_u = r_u - rlen
            r = r + 1usize
          } else {
            return (hi | ((s + r_u) as u64)) as i64
          }
        }
        return -1i64
      }
    }
  }
  -1i64
}

// ============================================================================
// 6. All 9 Container-Pair Operations (AND, OR, XOR, ANDNOT, AND_CARD)
// ============================================================================

// --- 6a. AND_CARD for all 9 container pairs (zero allocation) ---

fn and_card_aa(a: &[u16], aoff: usize, alen: usize, b: &[u16], boff: usize, blen: usize) -> usize {
  let mut i: usize = 0usize
  let mut j: usize = 0usize
  let mut c: usize = 0usize
  while i < alen && j < blen {
    let va: u16 = a[aoff + i]
    let vb: u16 = b[boff + j]
    if va == vb {
      c = c + 1usize
      i = i + 1usize
      j = j + 1usize
    } else if va < vb {
      i = i + 1usize
    } else {
      j = j + 1usize
    }
  }
  c
}

fn and_card_ab(a: &[u16], aoff: usize, alen: usize, bits: &[u64], boff: usize) -> usize {
  let mut c: usize = 0usize
  let mut i: usize = 0usize
  while i < alen {
    let v: usize = a[aoff + i] as usize
    if ((bits[boff + (v >> 6usize)] >> ((v & 63usize) as u64)) & 1u64) != 0u64 {
      c = c + 1usize
    }
    i = i + 1usize
  }
  c
}

fn and_card_ar(a: &[u16], aoff: usize, alen: usize, runs: &[u16], roff: usize, rlen: usize) -> usize {
  let mut i: usize = 0usize
  let mut r: usize = 0usize
  let mut c: usize = 0usize
  while i < alen && r < rlen {
    let va: u32 = a[aoff + i] as u32
    let rs: u32 = runs[roff + (r << 1usize)] as u32
    let re: u32 = rs + (runs[roff + (r << 1usize) + 1usize] as u32)
    if va < rs {
      i = i + 1usize
    } else if va > re {
      r = r + 1usize
    } else {
      c = c + 1usize
      i = i + 1usize
    }
  }
  c
}

fn and_card_bb(b1: &[u64], o1: usize, b2: &[u64], o2: usize) -> usize {
  let mut c: usize = 0usize
  let mut w: usize = 0usize
  while w < BITSET_WORDS {
    c = c + popcount_u64(b1[o1 + w] & b2[o2 + w])
    w = w + 1usize
  }
  c
}

fn and_card_br(bits: &[u64], boff: usize, runs: &[u16], roff: usize, rlen: usize) -> usize {
  let mut c: usize = 0usize
  let mut r: usize = 0usize
  while r < rlen {
    let s: usize = runs[roff + (r << 1usize)] as usize
    let lm1: usize = runs[roff + (r << 1usize) + 1usize] as usize
    c = c + bitset_popcount_range(bits, boff, s, s + lm1)
    r = r + 1usize
  }
  c
}

fn and_card_rr(r1: &[u16], o1: usize, n1: usize, r2: &[u16], o2: usize, n2: usize) -> usize {
  let mut i: usize = 0usize
  let mut j: usize = 0usize
  let mut c: usize = 0usize
  while i < n1 && j < n2 {
    let s1: u32 = r1[o1 + (i << 1usize)] as u32
    let e1: u32 = s1 + (r1[o1 + (i << 1usize) + 1usize] as u32)
    let s2: u32 = r2[o2 + (j << 1usize)] as u32
    let e2: u32 = s2 + (r2[o2 + (j << 1usize) + 1usize] as u32)
    let lo: u32 = if s1 > s2 { s1 } else { s2 }
    let hi: u32 = if e1 < e2 { e1 } else { e2 }
    if lo <= hi {
      c = c + ((hi - lo + 1u32) as usize)
    }
    if e1 < e2 { i = i + 1usize } else { j = j + 1usize }
  }
  c
}

fn container_and_card(
  k1: u8, o1: usize, l1: usize, a1: &[u16], b1: &[u64], r1: &[u16],
  k2: u8, o2: usize, l2: usize, a2: &[u16], b2: &[u64], r2: &[u16]
) -> usize {
  if k1 == KIND_ARRAY {
    if k2 == KIND_ARRAY { return and_card_aa(a1, o1, l1, a2, o2, l2) }
    if k2 == KIND_BITSET { return and_card_ab(a1, o1, l1, b2, o2) }
    return and_card_ar(a1, o1, l1, r2, o2, l2)
  }
  if k1 == KIND_BITSET {
    if k2 == KIND_ARRAY { return and_card_ab(a2, o2, l2, b1, o1) }
    if k2 == KIND_BITSET { return and_card_bb(b1, o1, b2, o2) }
    return and_card_br(b1, o1, r2, o2, l2)
  }
  if k2 == KIND_ARRAY { return and_card_ar(a2, o2, l2, r1, o1, l1) }
  if k2 == KIND_BITSET { return and_card_br(b2, o2, r1, o1, l1) }
  and_card_rr(r1, o1, l1, r2, o2, l2)
}

fn bitmap_and_card(
  k1: &[u16], kd1: &[u8], o1: &[usize], l1: &[u32], s1: usize, n1: usize,
  a1: &[u16], b1: &[u64], r1: &[u16],
  k2: &[u16], kd2: &[u8], o2: &[usize], l2: &[u32], s2: usize, n2: usize,
  a2: &[u16], b2: &[u64], r2: &[u16]
) -> u64 {
  let mut i: usize = 0usize
  let mut j: usize = 0usize
  let mut total: u64 = 0u64
  while i < n1 && j < n2 {
    let key1: u16 = k1[s1 + i]
    let key2: u16 = k2[s2 + j]
    if key1 == key2 {
      let c1: usize = s1 + i
      let c2: usize = s2 + j
      let cnt: usize = container_and_card(
        kd1[c1], o1[c1], l1[c1] as usize, a1, b1, r1,
        kd2[c2], o2[c2], l2[c2] as usize, a2, b2, r2
      )
      total = total + (cnt as u64)
      i = i + 1usize
      j = j + 1usize
    } else if key1 < key2 {
      i = i + 1usize
    } else {
      j = j + 1usize
    }
  }
  total
}

fn bitmap_or_card(
  k1: &[u16], kd1: &[u8], c1: &[u32], o1: &[usize], l1: &[u32], s1: usize, n1: usize,
  a1: &[u16], b1: &[u64], r1: &[u16],
  k2: &[u16], kd2: &[u8], c2: &[u32], o2: &[usize], l2: &[u32], s2: usize, n2: usize,
  a2: &[u16], b2: &[u64], r2: &[u16]
) -> u64 {
  let sum: u64 = bitmap_card(c1, s1, n1) + bitmap_card(c2, s2, n2)
  let inter: u64 = bitmap_and_card(k1, kd1, o1, l1, s1, n1, a1, b1, r1, k2, kd2, o2, l2, s2, n2, a2, b2, r2)
  sum - inter
}

// --- 6b. Container-Pair Materializing Ops (all 9 pairs x 4 ops) ---
// Returns resulting cardinality (0 if empty). Writes kind/len into meta[0]/meta[1]
// and payload into s_arr, s_bit, or s_run.

fn finalize_bitset_scratch(
  card: usize, s_bit: &[u64], s_arr: &mut [u16], ctz_lut: &[u8], meta: &mut [u32]
) -> usize {
  if card == 0usize {
    meta[0usize] = KIND_ARRAY as u32
    meta[1usize] = 0u32
    return 0usize
  }
  if card <= ARRAY_MAX_CARD {
    let n: usize = bitset_to_array(s_bit, 0usize, s_arr, 0usize, ctz_lut)
    meta[0usize] = KIND_ARRAY as u32
    meta[1usize] = n as u32
    return n
  }
  meta[0usize] = KIND_BITSET as u32
  meta[1usize] = BITSET_WORDS as u32
  card
}

fn finalize_run_scratch(
  nruns: usize, s_run: &[u16], s_arr: &mut [u16], s_bit: &mut [u64], meta: &mut [u32]
) -> usize {
  if nruns == 0usize {
    meta[0usize] = KIND_ARRAY as u32
    meta[1usize] = 0u32
    return 0usize
  }
  let card: usize = run_total_card(s_run, 0usize, nruns)
  if card == 0usize {
    meta[0usize] = KIND_ARRAY as u32
    meta[1usize] = 0u32
    return 0usize
  }
  let run_bytes: usize = 2usize + (nruns << 2usize)
  if card <= ARRAY_MAX_CARD {
    if run_bytes < (card << 1usize) {
      meta[0usize] = KIND_RUN as u32
      meta[1usize] = nruns as u32
      return card
    }
    let _k: usize = run_to_array(s_run, 0usize, nruns, s_arr, 0usize)
    meta[0usize] = KIND_ARRAY as u32
    meta[1usize] = card as u32
    return card
  }
  if run_bytes < BITSET_BYTES {
    meta[0usize] = KIND_RUN as u32
    meta[1usize] = nruns as u32
    return card
  }
  run_to_bitset(s_run, 0usize, nruns, s_bit, 0usize)
  meta[0usize] = KIND_BITSET as u32
  meta[1usize] = BITSET_WORDS as u32
  card
}

// Pair 1: Array x Array
fn op_aa(
  op: i32, a: &[u16], aoff: usize, alen: usize, b: &[u16], boff: usize, blen: usize,
  s_arr: &mut [u16], s_bit: &mut [u64], meta: &mut [u32]
) -> usize {
  if op == OP_AND {
    let mut i: usize = 0usize
    let mut j: usize = 0usize
    let mut k: usize = 0usize
    while i < alen && j < blen {
      let va: u16 = a[aoff + i]
      let vb: u16 = b[boff + j]
      if va == vb {
        s_arr[k] = va; k = k + 1usize; i = i + 1usize; j = j + 1usize
      } else if va < vb {
        i = i + 1usize
      } else {
        j = j + 1usize
      }
    }
    meta[0usize] = KIND_ARRAY as u32
    meta[1usize] = k as u32
    return k
  }
  if op == OP_ANDNOT {
    let mut i: usize = 0usize
    let mut j: usize = 0usize
    let mut k: usize = 0usize
    while i < alen && j < blen {
      let va: u16 = a[aoff + i]
      let vb: u16 = b[boff + j]
      if va < vb {
        s_arr[k] = va; k = k + 1usize; i = i + 1usize
      } else if va > vb {
        j = j + 1usize
      } else {
        i = i + 1usize; j = j + 1usize
      }
    }
    while i < alen {
      s_arr[k] = a[aoff + i]; k = k + 1usize; i = i + 1usize
    }
    meta[0usize] = KIND_ARRAY as u32
    meta[1usize] = k as u32
    return k
  }
  // OP_OR or OP_XOR: may promote to Bitset if result > 4096
  let mut i: usize = 0usize
  let mut j: usize = 0usize
  let mut k: usize = 0usize
  let mut promoted: bool = false
  while i < alen && j < blen {
    let va: u16 = a[aoff + i]
    let vb: u16 = b[boff + j]
    let mut emit: bool = false
    let mut val: u16 = 0u16
    if va < vb {
      val = va; emit = true; i = i + 1usize
    } else if vb < va {
      val = vb; emit = true; j = j + 1usize
    } else {
      if op == OP_OR { val = va; emit = true }
      i = i + 1usize; j = j + 1usize
    }
    if emit {
      if !promoted {
        if k < ARRAY_MAX_CARD {
          s_arr[k] = val
          k = k + 1usize
        } else {
          array_to_bitset(s_arr, 0usize, k, s_bit, 0usize)
          let vu: usize = val as usize
          s_bit[vu >> 6usize] = s_bit[vu >> 6usize] | (1u64 << ((vu & 63usize) as u64))
          k = k + 1usize
          promoted = true
        }
      } else {
        let vu: usize = val as usize
        s_bit[vu >> 6usize] = s_bit[vu >> 6usize] | (1u64 << ((vu & 63usize) as u64))
        k = k + 1usize
      }
    }
  }
  while i < alen {
    let val: u16 = a[aoff + i]
    if !promoted {
      if k < ARRAY_MAX_CARD {
        s_arr[k] = val; k = k + 1usize
      } else {
        array_to_bitset(s_arr, 0usize, k, s_bit, 0usize)
        let vu: usize = val as usize
        s_bit[vu >> 6usize] = s_bit[vu >> 6usize] | (1u64 << ((vu & 63usize) as u64))
        k = k + 1usize; promoted = true
      }
    } else {
      let vu: usize = val as usize
      s_bit[vu >> 6usize] = s_bit[vu >> 6usize] | (1u64 << ((vu & 63usize) as u64))
      k = k + 1usize
    }
    i = i + 1usize
  }
  while j < blen {
    let val: u16 = b[boff + j]
    if !promoted {
      if k < ARRAY_MAX_CARD {
        s_arr[k] = val; k = k + 1usize
      } else {
        array_to_bitset(s_arr, 0usize, k, s_bit, 0usize)
        let vu: usize = val as usize
        s_bit[vu >> 6usize] = s_bit[vu >> 6usize] | (1u64 << ((vu & 63usize) as u64))
        k = k + 1usize; promoted = true
      }
    } else {
      let vu: usize = val as usize
      s_bit[vu >> 6usize] = s_bit[vu >> 6usize] | (1u64 << ((vu & 63usize) as u64))
      k = k + 1usize
    }
    j = j + 1usize
  }
  if promoted {
    meta[0usize] = KIND_BITSET as u32
    meta[1usize] = BITSET_WORDS as u32
  } else {
    meta[0usize] = KIND_ARRAY as u32
    meta[1usize] = k as u32
  }
  k
}

// Pair 2 & 4: Array x Bitset and Bitset x Array
fn op_ab(
  op: i32, a: &[u16], aoff: usize, alen: usize, bits: &[u64], boff: usize, bcard: usize,
  s_arr: &mut [u16], s_bit: &mut [u64], ctz_lut: &[u8], meta: &mut [u32]
) -> usize {
  if op == OP_AND {
    let mut k: usize = 0usize
    let mut i: usize = 0usize
    while i < alen {
      let v: u16 = a[aoff + i]
      let vu: usize = v as usize
      if ((bits[boff + (vu >> 6usize)] >> ((vu & 63usize) as u64)) & 1u64) != 0u64 {
        s_arr[k] = v; k = k + 1usize
      }
      i = i + 1usize
    }
    meta[0usize] = KIND_ARRAY as u32
    meta[1usize] = k as u32
    return k
  }
  if op == OP_ANDNOT {
    // A \ B
    let mut k: usize = 0usize
    let mut i: usize = 0usize
    while i < alen {
      let v: u16 = a[aoff + i]
      let vu: usize = v as usize
      if ((bits[boff + (vu >> 6usize)] >> ((vu & 63usize) as u64)) & 1u64) == 0u64 {
        s_arr[k] = v; k = k + 1usize
      }
      i = i + 1usize
    }
    meta[0usize] = KIND_ARRAY as u32
    meta[1usize] = k as u32
    return k
  }
  // OP_OR or OP_XOR
  copy_u64(s_bit, 0usize, bits, boff, BITSET_WORDS)
  let mut card: usize = bcard
  let mut i: usize = 0usize
  if op == OP_OR {
    while i < alen {
      let vu: usize = a[aoff + i] as usize
      let wi: usize = vu >> 6usize
      let mask: u64 = 1u64 << ((vu & 63usize) as u64)
      if (s_bit[wi] & mask) == 0u64 {
        s_bit[wi] = s_bit[wi] | mask
        card = card + 1usize
      }
      i = i + 1usize
    }
    meta[0usize] = KIND_BITSET as u32
    meta[1usize] = BITSET_WORDS as u32
    return card
  }
  // OP_XOR
  while i < alen {
    let vu: usize = a[aoff + i] as usize
    let wi: usize = vu >> 6usize
    let mask: u64 = 1u64 << ((vu & 63usize) as u64)
    if (s_bit[wi] & mask) != 0u64 {
      card = card - 1usize
    } else {
      card = card + 1usize
    }
    s_bit[wi] = s_bit[wi] ^ mask
    i = i + 1usize
  }
  finalize_bitset_scratch(card, s_bit, s_arr, ctz_lut, meta)
}

fn op_ba_andnot(
  bits: &[u64], boff: usize, bcard: usize, a: &[u16], aoff: usize, alen: usize,
  s_arr: &mut [u16], s_bit: &mut [u64], ctz_lut: &[u8], meta: &mut [u32]
) -> usize {
  copy_u64(s_bit, 0usize, bits, boff, BITSET_WORDS)
  let mut card: usize = bcard
  let mut i: usize = 0usize
  while i < alen {
    let vu: usize = a[aoff + i] as usize
    let wi: usize = vu >> 6usize
    let mask: u64 = 1u64 << ((vu & 63usize) as u64)
    if (s_bit[wi] & mask) != 0u64 {
      s_bit[wi] = s_bit[wi] & (mask ^ U64_MAX)
      card = card - 1usize
    }
    i = i + 1usize
  }
  finalize_bitset_scratch(card, s_bit, s_arr, ctz_lut, meta)
}

// Pair 5: Bitset x Bitset
fn op_bb(
  op: i32, b1: &[u64], o1: usize, b2: &[u64], o2: usize,
  s_arr: &mut [u16], s_bit: &mut [u64], ctz_lut: &[u8], meta: &mut [u32]
) -> usize {
  let mut card: usize = 0usize
  let mut w: usize = 0usize
  if op == OP_AND {
    while w < BITSET_WORDS {
      let v: u64 = b1[o1 + w] & b2[o2 + w]
      s_bit[w] = v
      card = card + popcount_u64(v)
      w = w + 1usize
    }
  } else if op == OP_OR {
    while w < BITSET_WORDS {
      let v: u64 = b1[o1 + w] | b2[o2 + w]
      s_bit[w] = v
      card = card + popcount_u64(v)
      w = w + 1usize
    }
  } else if op == OP_XOR {
    while w < BITSET_WORDS {
      let v: u64 = b1[o1 + w] ^ b2[o2 + w]
      s_bit[w] = v
      card = card + popcount_u64(v)
      w = w + 1usize
    }
  } else {
    while w < BITSET_WORDS {
      let v: u64 = b1[o1 + w] & (b2[o2 + w] ^ U64_MAX)
      s_bit[w] = v
      card = card + popcount_u64(v)
      w = w + 1usize
    }
  }
  finalize_bitset_scratch(card, s_bit, s_arr, ctz_lut, meta)
}

// Pair 3 & 7: Array x Run and Run x Array
fn op_ar(
  op: i32, a: &[u16], aoff: usize, alen: usize, runs: &[u16], roff: usize, rlen: usize,
  s_arr: &mut [u16], s_bit: &mut [u64], ctz_lut: &[u8], meta: &mut [u32]
) -> usize {
  if op == OP_AND {
    let mut i: usize = 0usize
    let mut r: usize = 0usize
    let mut k: usize = 0usize
    while i < alen && r < rlen {
      let va: u32 = a[aoff + i] as u32
      let rs: u32 = runs[roff + (r << 1usize)] as u32
      let re: u32 = rs + (runs[roff + (r << 1usize) + 1usize] as u32)
      if va < rs {
        i = i + 1usize
      } else if va > re {
        r = r + 1usize
      } else {
        s_arr[k] = va as u16; k = k + 1usize; i = i + 1usize
      }
    }
    meta[0usize] = KIND_ARRAY as u32
    meta[1usize] = k as u32
    return k
  }
  if op == OP_ANDNOT {
    // A \ R
    let mut i: usize = 0usize
    let mut r: usize = 0usize
    let mut k: usize = 0usize
    while i < alen && r < rlen {
      let va: u32 = a[aoff + i] as u32
      let rs: u32 = runs[roff + (r << 1usize)] as u32
      let re: u32 = rs + (runs[roff + (r << 1usize) + 1usize] as u32)
      if va < rs {
        s_arr[k] = va as u16; k = k + 1usize; i = i + 1usize
      } else if va > re {
        r = r + 1usize
      } else {
        i = i + 1usize
      }
    }
    while i < alen {
      s_arr[k] = a[aoff + i]; k = k + 1usize; i = i + 1usize
    }
    meta[0usize] = KIND_ARRAY as u32
    meta[1usize] = k as u32
    return k
  }
  // OP_OR or OP_XOR: materialize run into s_bit, apply array, finalize
  run_to_bitset(runs, roff, rlen, s_bit, 0usize)
  let mut i: usize = 0usize
  if op == OP_OR {
    while i < alen {
      let vu: usize = a[aoff + i] as usize
      s_bit[vu >> 6usize] = s_bit[vu >> 6usize] | (1u64 << ((vu & 63usize) as u64))
      i = i + 1usize
    }
  } else {
    while i < alen {
      let vu: usize = a[aoff + i] as usize
      s_bit[vu >> 6usize] = s_bit[vu >> 6usize] ^ (1u64 << ((vu & 63usize) as u64))
      i = i + 1usize
    }
  }
  let card: usize = bitset_popcount(s_bit, 0usize)
  finalize_bitset_scratch(card, s_bit, s_arr, ctz_lut, meta)
}

fn op_ra_andnot(
  runs: &[u16], roff: usize, rlen: usize, a: &[u16], aoff: usize, alen: usize,
  s_arr: &mut [u16], s_bit: &mut [u64], ctz_lut: &[u8], meta: &mut [u32]
) -> usize {
  run_to_bitset(runs, roff, rlen, s_bit, 0usize)
  let mut i: usize = 0usize
  while i < alen {
    let vu: usize = a[aoff + i] as usize
    s_bit[vu >> 6usize] = s_bit[vu >> 6usize] & ((1u64 << ((vu & 63usize) as u64)) ^ U64_MAX)
    i = i + 1usize
  }
  let card: usize = bitset_popcount(s_bit, 0usize)
  finalize_bitset_scratch(card, s_bit, s_arr, ctz_lut, meta)
}

// Pair 6 & 8: Bitset x Run and Run x Bitset
fn op_br(
  op: i32, bits: &[u64], boff: usize, runs: &[u16], roff: usize, rlen: usize,
  s_arr: &mut [u16], s_bit: &mut [u64], ctz_lut: &[u8], meta: &mut [u32]
) -> usize {
  if op == OP_AND {
    zero_u64(s_bit, 0usize, BITSET_WORDS)
    let mut r: usize = 0usize
    while r < rlen {
      let s: usize = runs[roff + (r << 1usize)] as usize
      let e: usize = s + (runs[roff + (r << 1usize) + 1usize] as usize)
      let ws: usize = s >> 6usize
      let we: usize = e >> 6usize
      if ws == we {
        let m: u64 = word_range_mask(s & 63usize, e & 63usize)
        s_bit[ws] = s_bit[ws] | (bits[boff + ws] & m)
      } else {
        s_bit[ws] = s_bit[ws] | (bits[boff + ws] & (U64_MAX << ((s & 63usize) as u64)))
        let mut w: usize = ws + 1usize
        while w < we {
          s_bit[w] = bits[boff + w]
          w = w + 1usize
        }
        s_bit[we] = s_bit[we] | (bits[boff + we] & (U64_MAX >> ((63usize - (e & 63usize)) as u64)))
      }
      r = r + 1usize
    }
    let card: usize = bitset_popcount(s_bit, 0usize)
    return finalize_bitset_scratch(card, s_bit, s_arr, ctz_lut, meta)
  }
  copy_u64(s_bit, 0usize, bits, boff, BITSET_WORDS)
  let mut r: usize = 0usize
  if op == OP_OR {
    while r < rlen {
      let s: usize = runs[roff + (r << 1usize)] as usize
      let e: usize = s + (runs[roff + (r << 1usize) + 1usize] as usize)
      bitset_set_range(s_bit, 0usize, s, e)
      r = r + 1usize
    }
  } else if op == OP_XOR {
    while r < rlen {
      let s: usize = runs[roff + (r << 1usize)] as usize
      let e: usize = s + (runs[roff + (r << 1usize) + 1usize] as usize)
      bitset_xor_range(s_bit, 0usize, s, e)
      r = r + 1usize
    }
  } else {
    // B \ R
    while r < rlen {
      let s: usize = runs[roff + (r << 1usize)] as usize
      let e: usize = s + (runs[roff + (r << 1usize) + 1usize] as usize)
      bitset_clear_range(s_bit, 0usize, s, e)
      r = r + 1usize
    }
  }
  let card: usize = bitset_popcount(s_bit, 0usize)
  finalize_bitset_scratch(card, s_bit, s_arr, ctz_lut, meta)
}

fn op_rb_andnot(
  runs: &[u16], roff: usize, rlen: usize, bits: &[u64], boff: usize,
  s_arr: &mut [u16], s_bit: &mut [u64], ctz_lut: &[u8], meta: &mut [u32]
) -> usize {
  // R \ B
  zero_u64(s_bit, 0usize, BITSET_WORDS)
  let mut r: usize = 0usize
  while r < rlen {
    let s: usize = runs[roff + (r << 1usize)] as usize
    let e: usize = s + (runs[roff + (r << 1usize) + 1usize] as usize)
    let ws: usize = s >> 6usize
    let we: usize = e >> 6usize
    if ws == we {
      let m: u64 = word_range_mask(s & 63usize, e & 63usize)
      s_bit[ws] = s_bit[ws] | ((bits[boff + ws] ^ U64_MAX) & m)
    } else {
      s_bit[ws] = s_bit[ws] | ((bits[boff + ws] ^ U64_MAX) & (U64_MAX << ((s & 63usize) as u64)))
      let mut w: usize = ws + 1usize
      while w < we {
        s_bit[w] = bits[boff + w] ^ U64_MAX
        w = w + 1usize
      }
      s_bit[we] = s_bit[we] | ((bits[boff + we] ^ U64_MAX) & (U64_MAX >> ((63usize - (e & 63usize)) as u64)))
    }
    r = r + 1usize
  }
  let card: usize = bitset_popcount(s_bit, 0usize)
  finalize_bitset_scratch(card, s_bit, s_arr, ctz_lut, meta)
}

// Pair 9: Run x Run (direct O(r1 + r2) interval sweep, falls back to bitset if > 2047 runs)
fn op_rr_fallback_bitset(
  op: i32, r1: &[u16], o1: usize, n1: usize, r2: &[u16], o2: usize, n2: usize,
  s_arr: &mut [u16], s_bit: &mut [u64], ctz_lut: &[u8], meta: &mut [u32]
) -> usize {
  run_to_bitset(r1, o1, n1, s_bit, 0usize)
  if op == OP_OR {
    let mut j: usize = 0usize
    while j < n2 {
      let s: usize = r2[o2 + (j << 1usize)] as usize
      let e: usize = s + (r2[o2 + (j << 1usize) + 1usize] as usize)
      bitset_set_range(s_bit, 0usize, s, e)
      j = j + 1usize
    }
  } else if op == OP_XOR {
    let mut j: usize = 0usize
    while j < n2 {
      let s: usize = r2[o2 + (j << 1usize)] as usize
      let e: usize = s + (r2[o2 + (j << 1usize) + 1usize] as usize)
      bitset_xor_range(s_bit, 0usize, s, e)
      j = j + 1usize
    }
  } else if op == OP_ANDNOT {
    let mut j: usize = 0usize
    while j < n2 {
      let s: usize = r2[o2 + (j << 1usize)] as usize
      let e: usize = s + (r2[o2 + (j << 1usize) + 1usize] as usize)
      bitset_clear_range(s_bit, 0usize, s, e)
      j = j + 1usize
    }
  } else {
    // AND: use a local 1024-word region
    region fb {
      let mut tmp = alloc<u64>(BITSET_WORDS) in fb
      run_to_bitset(r2, o2, n2, tmp, 0usize)
      let mut w: usize = 0usize
      while w < BITSET_WORDS {
        s_bit[w] = s_bit[w] & tmp[w]
        w = w + 1usize
      }
    }
  }
  let card: usize = bitset_popcount(s_bit, 0usize)
  finalize_bitset_scratch(card, s_bit, s_arr, ctz_lut, meta)
}

fn op_rr(
  op: i32, r1: &[u16], o1: usize, n1: usize, r2: &[u16], o2: usize, n2: usize,
  s_arr: &mut [u16], s_bit: &mut [u64], s_run: &mut [u16], ctz_lut: &[u8], meta: &mut [u32]
) -> usize {
  let max_r: usize = 2047usize
  if op == OP_AND {
    let mut i: usize = 0usize
    let mut j: usize = 0usize
    let mut nr: usize = 0usize
    while i < n1 && j < n2 {
      let s1: u32 = r1[o1 + (i << 1usize)] as u32
      let e1: u32 = s1 + (r1[o1 + (i << 1usize) + 1usize] as u32)
      let s2: u32 = r2[o2 + (j << 1usize)] as u32
      let e2: u32 = s2 + (r2[o2 + (j << 1usize) + 1usize] as u32)
      let lo: u32 = if s1 > s2 { s1 } else { s2 }
      let hi: u32 = if e1 < e2 { e1 } else { e2 }
      if lo <= hi {
        if nr >= max_r { return op_rr_fallback_bitset(op, r1, o1, n1, r2, o2, n2, s_arr, s_bit, ctz_lut, meta) }
        nr = push_or_merge_run(s_run, 0usize, nr, lo, hi)
      }
      if e1 < e2 { i = i + 1usize } else { j = j + 1usize }
    }
    return finalize_run_scratch(nr, s_run, s_arr, s_bit, meta)
  }
  if op == OP_OR {
    let mut i: usize = 0usize
    let mut j: usize = 0usize
    let mut nr: usize = 0usize
    while i < n1 || j < n2 {
      let mut s: u32 = 0u32
      let mut e: u32 = 0u32
      if j >= n2 || (i < n1 && r1[o1 + (i << 1usize)] <= r2[o2 + (j << 1usize)]) {
        s = r1[o1 + (i << 1usize)] as u32
        e = s + (r1[o1 + (i << 1usize) + 1usize] as u32)
        i = i + 1usize
      } else {
        s = r2[o2 + (j << 1usize)] as u32
        e = s + (r2[o2 + (j << 1usize) + 1usize] as u32)
        j = j + 1usize
      }
      if nr >= max_r {
        // Check if it merges with previous before giving up
        let last_idx: usize = (nr - 1usize) << 1usize
        let pe: u32 = (s_run[last_idx] as u32) + (s_run[last_idx + 1usize] as u32)
        if s > pe + 1u32 {
          return op_rr_fallback_bitset(op, r1, o1, n1, r2, o2, n2, s_arr, s_bit, ctz_lut, meta)
        }
      }
      nr = push_or_merge_run(s_run, 0usize, nr, s, e)
    }
    return finalize_run_scratch(nr, s_run, s_arr, s_bit, meta)
  }
  if op == OP_ANDNOT {
    let mut i: usize = 0usize
    let mut j: usize = 0usize
    let mut nr: usize = 0usize
    while i < n1 {
      let mut cs: u32 = r1[o1 + (i << 1usize)] as u32
      let ce: u32 = cs + (r1[o1 + (i << 1usize) + 1usize] as u32)
      while j < n2 {
        let s2: u32 = r2[o2 + (j << 1usize)] as u32
        let e2: u32 = s2 + (r2[o2 + (j << 1usize) + 1usize] as u32)
        if e2 < cs {
          j = j + 1usize
        } else if s2 > ce {
          break
        } else {
          if s2 > cs {
            if nr >= max_r { return op_rr_fallback_bitset(op, r1, o1, n1, r2, o2, n2, s_arr, s_bit, ctz_lut, meta) }
            nr = push_or_merge_run(s_run, 0usize, nr, cs, s2 - 1u32)
          }
          if e2 >= ce {
            cs = ce + 1u32
            break
          }
          cs = e2 + 1u32
          j = j + 1usize
        }
      }
      if cs <= ce {
        if nr >= max_r { return op_rr_fallback_bitset(op, r1, o1, n1, r2, o2, n2, s_arr, s_bit, ctz_lut, meta) }
        nr = push_or_merge_run(s_run, 0usize, nr, cs, ce)
      }
      i = i + 1usize
    }
    return finalize_run_scratch(nr, s_run, s_arr, s_bit, meta)
  }
  // OP_XOR on two run containers: sweep endpoints cleanly
  let mut i: usize = 0usize
  let mut j: usize = 0usize
  let mut nr: usize = 0usize
  let mut in1: bool = false
  let mut in2: bool = false
  let mut e1_cur: u32 = 0u32
  let mut e2_cur: u32 = 0u32
  let mut pos: u32 = 0u32
  while i < n1 || j < n2 || in1 || in2 {
    let ev1: u32 = if in1 { e1_cur + 1u32 } else if i < n1 { r1[o1 + (i << 1usize)] as u32 } else { 65537u32 }
    let ev2: u32 = if in2 { e2_cur + 1u32 } else if j < n2 { r2[o2 + (j << 1usize)] as u32 } else { 65537u32 }
    let nxt: u32 = if ev1 < ev2 { ev1 } else { ev2 }
    if (in1 != in2) && nxt > pos {
      if nr >= max_r {
        let last_idx: usize = (nr - 1usize) << 1usize
        let pe: u32 = (s_run[last_idx] as u32) + (s_run[last_idx + 1usize] as u32)
        if pos > pe + 1u32 {
          return op_rr_fallback_bitset(op, r1, o1, n1, r2, o2, n2, s_arr, s_bit, ctz_lut, meta)
        }
      }
      nr = push_or_merge_run(s_run, 0usize, nr, pos, nxt - 1u32)
    }
    pos = nxt
    if ev1 == nxt {
      if in1 {
        in1 = false
      } else {
        let s: u32 = r1[o1 + (i << 1usize)] as u32
        e1_cur = s + (r1[o1 + (i << 1usize) + 1usize] as u32)
        in1 = true
        i = i + 1usize
      }
    }
    if ev2 == nxt {
      if in2 {
        in2 = false
      } else {
        let s: u32 = r2[o2 + (j << 1usize)] as u32
        e2_cur = s + (r2[o2 + (j << 1usize) + 1usize] as u32)
        in2 = true
        j = j + 1usize
      }
    }
  }
  finalize_run_scratch(nr, s_run, s_arr, s_bit, meta)
}

fn container_op(
  op: i32,
  k1: u8, c1: usize, o1: usize, l1: usize, a1: &[u16], b1: &[u64], r1: &[u16],
  k2: u8, c2: usize, o2: usize, l2: usize, a2: &[u16], b2: &[u64], r2: &[u16],
  s_arr: &mut [u16], s_bit: &mut [u64], s_run: &mut [u16], ctz_lut: &[u8], meta: &mut [u32]
) -> usize {
  if k1 == KIND_ARRAY {
    if k2 == KIND_ARRAY { return op_aa(op, a1, o1, l1, a2, o2, l2, s_arr, s_bit, meta) }
    if k2 == KIND_BITSET { return op_ab(op, a1, o1, l1, b2, o2, c2, s_arr, s_bit, ctz_lut, meta) }
    return op_ar(op, a1, o1, l1, r2, o2, l2, s_arr, s_bit, ctz_lut, meta)
  }
  if k1 == KIND_BITSET {
    if k2 == KIND_ARRAY {
      if op == OP_ANDNOT { return op_ba_andnot(b1, o1, c1, a2, o2, l2, s_arr, s_bit, ctz_lut, meta) }
      return op_ab(op, a2, o2, l2, b1, o1, c1, s_arr, s_bit, ctz_lut, meta)
    }
    if k2 == KIND_BITSET { return op_bb(op, b1, o1, b2, o2, s_arr, s_bit, ctz_lut, meta) }
    return op_br(op, b1, o1, r2, o2, l2, s_arr, s_bit, ctz_lut, meta)
  }
  if k2 == KIND_ARRAY {
    if op == OP_ANDNOT { return op_ra_andnot(r1, o1, l1, a2, o2, l2, s_arr, s_bit, ctz_lut, meta) }
    return op_ar(op, a2, o2, l2, r1, o1, l1, s_arr, s_bit, ctz_lut, meta)
  }
  if k2 == KIND_BITSET {
    if op == OP_ANDNOT { return op_rb_andnot(r1, o1, l1, b2, o2, s_arr, s_bit, ctz_lut, meta) }
    return op_br(op, b2, o2, r1, o1, l1, s_arr, s_bit, ctz_lut, meta)
  }
  op_rr(op, r1, o1, l1, r2, o2, l2, s_arr, s_bit, s_run, ctz_lut, meta)
}

// Helper to append a container into an output bitmap arena.
// cursor[0]=ncont, cursor[1]=arr_pos, cursor[2]=bit_pos, cursor[3]=run_pos
fn append_container_copy(
  key: u16, kd: u8, card: u32, off: usize, ln: usize,
  src_a: &[u16], src_b: &[u64], src_r: &[u16],
  ok: &mut [u16], okd: &mut [u8], oc: &mut [u32], oo: &mut [usize], ol: &mut [u32],
  oa: &mut [u16], ob: &mut [u64], orun: &mut [u16],
  cur: &mut [usize]
) -> i32 {
  let ci: usize = cur[0usize]
  if ci >= ok.len() { return ERR_CAPACITY }
  ok[ci] = key
  okd[ci] = kd
  oc[ci] = card
  ol[ci] = ln as u32
  if kd == KIND_ARRAY {
    let ap: usize = cur[1usize]
    if ap + ln > oa.len() { return ERR_CAPACITY }
    copy_u16(oa, ap, src_a, off, ln)
    oo[ci] = ap
    cur[1usize] = ap + ln
  } else if kd == KIND_BITSET {
    let bp: usize = cur[2usize]
    if bp + BITSET_WORDS > ob.len() { return ERR_CAPACITY }
    copy_u64(ob, bp, src_b, off, BITSET_WORDS)
    oo[ci] = bp
    cur[2usize] = bp + BITSET_WORDS
  } else {
    let rp: usize = cur[3usize]
    let r2: usize = ln << 1usize
    if rp + r2 > orun.len() { return ERR_CAPACITY }
    copy_u16(orun, rp, src_r, off, r2)
    oo[ci] = rp
    cur[3usize] = rp + r2
  }
  cur[0usize] = ci + 1usize
  OK
}

// Full bitmap binary op: out = B1 <op> B2. Returns OK or ERR_CAPACITY.
fn bitmap_op(
  op: i32,
  k1: &[u16], kd1: &[u8], c1: &[u32], o1: &[usize], l1: &[u32], s1: usize, n1: usize,
  a1: &[u16], b1: &[u64], r1: &[u16],
  k2: &[u16], kd2: &[u8], c2: &[u32], o2: &[usize], l2: &[u32], s2: usize, n2: usize,
  a2: &[u16], b2: &[u64], r2: &[u16],
  ok: &mut [u16], okd: &mut [u8], oc: &mut [u32], oo: &mut [usize], ol: &mut [u32],
  oa: &mut [u16], ob: &mut [u64], orun: &mut [u16],
  cur: &mut [usize],
  s_arr: &mut [u16], s_bit: &mut [u64], s_run: &mut [u16], ctz_lut: &[u8]
) -> i32 {
  cur[0usize] = 0usize
  cur[1usize] = 0usize
  cur[2usize] = 0usize
  cur[3usize] = 0usize
  let mut i: usize = 0usize
  let mut j: usize = 0usize
  region mr {
    let mut meta = alloc<u32>(2usize) in mr
    while i < n1 && j < n2 {
      let key1: u16 = k1[s1 + i]
      let key2: u16 = k2[s2 + j]
      if key1 == key2 {
        let p1: usize = s1 + i
        let p2: usize = s2 + j
        let card: usize = container_op(
          op,
          kd1[p1], c1[p1] as usize, o1[p1], l1[p1] as usize, a1, b1, r1,
          kd2[p2], c2[p2] as usize, o2[p2], l2[p2] as usize, a2, b2, r2,
          s_arr, s_bit, s_run, ctz_lut, meta
        )
        if card > 0usize {
          let rc: i32 = append_container_copy(
            key1, meta[0usize] as u8, card as u32, 0usize, meta[1usize] as usize,
            s_arr, s_bit, s_run, ok, okd, oc, oo, ol, oa, ob, orun, cur
          )
          if rc != OK { return rc }
        }
        i = i + 1usize
        j = j + 1usize
      } else if key1 < key2 {
        if op == OP_OR || op == OP_XOR || op == OP_ANDNOT {
          let p1: usize = s1 + i
          let rc: i32 = append_container_copy(
            key1, kd1[p1], c1[p1], o1[p1], l1[p1] as usize,
            a1, b1, r1, ok, okd, oc, oo, ol, oa, ob, orun, cur
          )
          if rc != OK { return rc }
        }
        i = i + 1usize
      } else {
        if op == OP_OR || op == OP_XOR {
          let p2: usize = s2 + j
          let rc: i32 = append_container_copy(
            key2, kd2[p2], c2[p2], o2[p2], l2[p2] as usize,
            a2, b2, r2, ok, okd, oc, oo, ol, oa, ob, orun, cur
          )
          if rc != OK { return rc }
        }
        j = j + 1usize
      }
    }
    if op == OP_OR || op == OP_XOR || op == OP_ANDNOT {
      while i < n1 {
        let p1: usize = s1 + i
        let rc: i32 = append_container_copy(
          k1[p1], kd1[p1], c1[p1], o1[p1], l1[p1] as usize,
          a1, b1, r1, ok, okd, oc, oo, ol, oa, ob, orun, cur
        )
        if rc != OK { return rc }
        i = i + 1usize
      }
    }
    if op == OP_OR || op == OP_XOR {
      while j < n2 {
        let p2: usize = s2 + j
        let rc: i32 = append_container_copy(
          k2[p2], kd2[p2], c2[p2], o2[p2], l2[p2] as usize,
          a2, b2, r2, ok, okd, oc, oo, ol, oa, ob, orun, cur
        )
        if rc != OK { return rc }
        j = j + 1usize
      }
    }
  }
  OK
}

// runOptimize: shrink Array/Bitset to Run when strictly smaller, expand Run back when not.
fn bitmap_run_optimize(
  k1: &[u16], kd1: &[u8], c1: &[u32], o1: &[usize], l1: &[u32], s1: usize, n1: usize,
  a1: &[u16], b1: &[u64], r1: &[u16],
  ok: &mut [u16], okd: &mut [u8], oc: &mut [u32], oo: &mut [usize], ol: &mut [u32],
  oa: &mut [u16], ob: &mut [u64], orun: &mut [u16],
  cur: &mut [usize],
  s_arr: &mut [u16], s_bit: &mut [u64], s_run: &mut [u16], ctz_lut: &[u8]
) -> i32 {
  cur[0usize] = 0usize
  cur[1usize] = 0usize
  cur[2usize] = 0usize
  cur[3usize] = 0usize
  let mut i: usize = 0usize
  while i < n1 {
    let p: usize = s1 + i
    let key: u16 = k1[p]
    let kd: u8 = kd1[p]
    let card: usize = c1[p] as usize
    let off: usize = o1[p]
    let ln: usize = l1[p] as usize
    if kd == KIND_ARRAY {
      let nr: usize = array_count_runs(a1, off, ln)
      if 2usize + (nr << 2usize) < (card << 1usize) {
        let got: usize = array_to_runs(a1, off, ln, s_run, 0usize)
        let rc: i32 = append_container_copy(key, KIND_RUN, card as u32, 0usize, got, s_arr, s_bit, s_run, ok, okd, oc, oo, ol, oa, ob, orun, cur)
        if rc != OK { return rc }
      } else {
        let rc: i32 = append_container_copy(key, KIND_ARRAY, card as u32, off, ln, a1, b1, r1, ok, okd, oc, oo, ol, oa, ob, orun, cur)
        if rc != OK { return rc }
      }
    } else if kd == KIND_BITSET {
      let nr: usize = bitset_count_runs(b1, off)
      if 2usize + (nr << 2usize) < BITSET_BYTES {
        let got: usize = bitset_to_runs(b1, off, s_run, 0usize, ctz_lut)
        let rc: i32 = append_container_copy(key, KIND_RUN, card as u32, 0usize, got, s_arr, s_bit, s_run, ok, okd, oc, oo, ol, oa, ob, orun, cur)
        if rc != OK { return rc }
      } else {
        let rc: i32 = append_container_copy(key, KIND_BITSET, card as u32, off, BITSET_WORDS, a1, b1, r1, ok, okd, oc, oo, ol, oa, ob, orun, cur)
        if rc != OK { return rc }
      }
    } else {
      // KIND_RUN: check if expanding back to Array or Bitset is smaller or equal
      let run_bytes: usize = 2usize + (ln << 2usize)
      if card <= ARRAY_MAX_CARD && (card << 1usize) <= run_bytes {
        let _k: usize = run_to_array(r1, off, ln, s_arr, 0usize)
        let rc: i32 = append_container_copy(key, KIND_ARRAY, card as u32, 0usize, card, s_arr, s_bit, s_run, ok, okd, oc, oo, ol, oa, ob, orun, cur)
        if rc != OK { return rc }
      } else if card > ARRAY_MAX_CARD && BITSET_BYTES <= run_bytes {
        run_to_bitset(r1, off, ln, s_bit, 0usize)
        let rc: i32 = append_container_copy(key, KIND_BITSET, card as u32, 0usize, BITSET_WORDS, s_arr, s_bit, s_run, ok, okd, oc, oo, ol, oa, ob, orun, cur)
        if rc != OK { return rc }
      } else {
        let rc: i32 = append_container_copy(key, KIND_RUN, card as u32, off, ln, a1, b1, r1, ok, okd, oc, oo, ol, oa, ob, orun, cur)
        if rc != OK { return rc }
      }
    }
    i = i + 1usize
  }
  OK
}

// ============================================================================
// 7. Official Roaring Binary Format Serialize & Fail-Closed Deserialize
// ============================================================================

fn bitmap_serialized_size(
  kinds: &[u8], cards: &[u32], lens: &[u32], cstart: usize, ncont: usize
) -> usize {
  if ncont == 0usize { return 8usize }
  let mut has_run: bool = false
  let mut i: usize = 0usize
  while i < ncont {
    if kinds[cstart + i] == KIND_RUN { has_run = true; break }
    i = i + 1usize
  }
  let mut sz: usize = 0usize
  if has_run {
    sz = 4usize + ((ncont + 7usize) >> 3usize) + (ncont << 2usize)
    if ncont >= NO_OFFSET_THRESHOLD {
      sz = sz + (ncont << 2usize)
    }
  } else {
    sz = 8usize + (ncont << 2usize) + (ncont << 2usize)
  }
  i = 0usize
  while i < ncont {
    let ci: usize = cstart + i
    let kd: u8 = kinds[ci]
    if kd == KIND_ARRAY {
      sz = sz + ((cards[ci] as usize) << 1usize)
    } else if kd == KIND_BITSET {
      sz = sz + BITSET_BYTES
    } else {
      sz = sz + 2usize + ((lens[ci] as usize) << 2usize)
    }
    i = i + 1usize
  }
  sz
}

fn bitmap_serialize(
  keys: &[u16], kinds: &[u8], cards: &[u32], offs: &[usize], lens: &[u32],
  cstart: usize, ncont: usize,
  arr_pool: &[u16], bit_pool: &[u64], run_pool: &[u16],
  out: &mut [u8], ooff: usize
) -> i64 {
  let need: usize = bitmap_serialized_size(kinds, cards, lens, cstart, ncont)
  if ooff + need > out.len() { return ERR_CAPACITY as i64 }
  if ncont == 0usize {
    write_u32_le(out, ooff, SERIAL_COOKIE_NO_RUN)
    write_u32_le(out, ooff + 4usize, 0u32)
    return 8i64
  }
  let mut has_run: bool = false
  let mut i: usize = 0usize
  while i < ncont {
    if kinds[cstart + i] == KIND_RUN { has_run = true; break }
    i = i + 1usize
  }
  let mut pos: usize = ooff
  let mut write_offsets: bool = true
  if has_run {
    let cookie_word: u32 = SERIAL_COOKIE_RUN | (((ncont - 1usize) as u32) << 16u32)
    write_u32_le(out, pos, cookie_word)
    pos = pos + 4usize
    let rb_len: usize = (ncont + 7usize) >> 3usize
    let mut b: usize = 0usize
    while b < rb_len {
      out[pos + b] = 0u8
      b = b + 1usize
    }
    i = 0usize
    while i < ncont {
      if kinds[cstart + i] == KIND_RUN {
        let bi: usize = pos + (i >> 3usize)
        out[bi] = out[bi] | ((1u32 << ((i & 7usize) as u32)) as u8)
      }
      i = i + 1usize
    }
    pos = pos + rb_len
    if ncont < NO_OFFSET_THRESHOLD { write_offsets = false }
  } else {
    write_u32_le(out, pos, SERIAL_COOKIE_NO_RUN)
    write_u32_le(out, pos + 4usize, ncont as u32)
    pos = pos + 8usize
  }
  // Descriptive header: (key: u16, card - 1: u16)
  i = 0usize
  while i < ncont {
    let ci: usize = cstart + i
    write_u16_le(out, pos, keys[ci])
    write_u16_le(out, pos + 2usize, (cards[ci] - 1u32) as u16)
    pos = pos + 4usize
    i = i + 1usize
  }
  // Offset header (if applicable)
  if write_offsets {
    let mut data_off: usize = (pos - ooff) + (ncont << 2usize)
    i = 0usize
    while i < ncont {
      write_u32_le(out, pos, data_off as u32)
      pos = pos + 4usize
      let ci: usize = cstart + i
      let kd: u8 = kinds[ci]
      if kd == KIND_ARRAY {
        data_off = data_off + ((cards[ci] as usize) << 1usize)
      } else if kd == KIND_BITSET {
        data_off = data_off + BITSET_BYTES
      } else {
        data_off = data_off + 2usize + ((lens[ci] as usize) << 2usize)
      }
      i = i + 1usize
    }
  }
  // Container payloads
  i = 0usize
  while i < ncont {
    let ci: usize = cstart + i
    let kd: u8 = kinds[ci]
    let off: usize = offs[ci]
    let ln: usize = lens[ci] as usize
    if kd == KIND_ARRAY {
      let mut j: usize = 0usize
      while j < ln {
        write_u16_le(out, pos, arr_pool[off + j])
        pos = pos + 2usize
        j = j + 1usize
      }
    } else if kd == KIND_BITSET {
      let mut w: usize = 0usize
      while w < BITSET_WORDS {
        write_u64_le(out, pos, bit_pool[off + w])
        pos = pos + 8usize
        w = w + 1usize
      }
    } else {
      write_u16_le(out, pos, ln as u16)
      pos = pos + 2usize
      let mut r: usize = 0usize
      while r < ln {
        write_u16_le(out, pos, run_pool[off + (r << 1usize)])
        write_u16_le(out, pos + 2usize, run_pool[off + (r << 1usize) + 1usize])
        pos = pos + 4usize
        r = r + 1usize
      }
    }
    i = i + 1usize
  }
  (pos - ooff) as i64
}

// Strict fail-closed deserialization per Roaring Format Spec.
// cur[0]=ncont, cur[1]=arr_pos, cur[2]=bit_pos, cur[3]=run_pos, cur[4]=cookie_lo
fn bitmap_deserialize(
  buf: &[u8], boff: usize, blen: usize,
  ok: &mut [u16], okd: &mut [u8], oc: &mut [u32], oo: &mut [usize], ol: &mut [u32],
  oa: &mut [u16], ob: &mut [u64], orun: &mut [u16],
  cur: &mut [usize]
) -> i32 {
  cur[0usize] = 0usize
  cur[1usize] = 0usize
  cur[2usize] = 0usize
  cur[3usize] = 0usize
  if cur.len() > 4usize { cur[4usize] = 0usize }
  if boff + blen > buf.len() || blen < 4usize { return ERR_TRUNCATED }
  let cookie_word: u32 = read_u32_le(buf, boff)
  let cookie_lo: u32 = cookie_word & 65535u32
  let mut has_run: bool = false
  let mut ncont: usize = 0usize
  let mut pos: usize = 4usize
  let mut rb_off: usize = 0usize
  let mut has_offsets: bool = true

  if cookie_word == SERIAL_COOKIE_NO_RUN {
    if blen < 8usize { return ERR_TRUNCATED }
    ncont = read_u32_le(buf, boff + 4usize) as usize
    if ncont > MAX_CONTAINERS { return ERR_TOO_MANY_CONT }
    pos = 8usize
    if cur.len() > 4usize { cur[4usize] = SERIAL_COOKIE_NO_RUN as usize }
  } else if cookie_lo == SERIAL_COOKIE_RUN {
    has_run = true
    ncont = ((cookie_word >> 16u32) as usize) + 1usize
    if ncont > MAX_CONTAINERS { return ERR_TOO_MANY_CONT }
    let rb_len: usize = (ncont + 7usize) >> 3usize
    if pos + rb_len > blen { return ERR_TRUNCATED }
    rb_off = pos
    // Reject nonzero unused high bits in run bitset
    let rem_bits: usize = ncont & 7usize
    if rem_bits != 0usize {
      let last_b: u32 = buf[boff + rb_off + rb_len - 1usize] as u32
      let mask: u32 = (1u32 << (rem_bits as u32)) - 1u32
      if (last_b & (mask ^ 255u32)) != 0u32 { return ERR_BAD_RUN_BITS }
    }
    pos = pos + rb_len
    if ncont < NO_OFFSET_THRESHOLD { has_offsets = false }
    if cur.len() > 4usize { cur[4usize] = SERIAL_COOKIE_RUN as usize }
  } else {
    return ERR_BAD_COOKIE
  }

  if ncont == 0usize {
    if pos != blen { return ERR_TRAILING }
    return OK
  }
  if ncont > ok.len() { return ERR_CAPACITY }

  let desc_bytes: usize = ncont << 2usize
  if pos + desc_bytes > blen { return ERR_TRUNCATED }
  let desc_off: usize = pos
  pos = pos + desc_bytes

  let mut off_tbl_off: usize = 0usize
  if has_offsets {
    if pos + desc_bytes > blen { return ERR_TRUNCATED }
    off_tbl_off = pos
    pos = pos + desc_bytes
  }

  // Validate descriptive header keys strictly ascending
  let mut i: usize = 0usize
  while i < ncont {
    let k: u16 = read_u16_le(buf, boff + desc_off + (i << 2usize))
    let cm1: u32 = read_u16_le(buf, boff + desc_off + (i << 2usize) + 2usize) as u32
    if i > 0usize && k <= ok[i - 1usize] { return ERR_UNSORTED_KEY }
    ok[i] = k
    oc[i] = cm1 + 1u32
    i = i + 1usize
  }

  // Decode each container and verify exact offsets and invariants
  i = 0usize
  while i < ncont {
    if has_offsets {
      let expected_off: usize = read_u32_le(buf, boff + off_tbl_off + (i << 2usize)) as usize
      if expected_off != pos { return ERR_BAD_OFFSET }
    }
    let card: usize = oc[i] as usize
    let mut is_run: bool = false
    if has_run {
      let rb: u32 = buf[boff + rb_off + (i >> 3usize)] as u32
      is_run = ((rb >> ((i & 7usize) as u32)) & 1u32) != 0u32
    }
    if is_run {
      if pos + 2usize > blen { return ERR_TRUNCATED }
      let nr: usize = read_u16_le(buf, boff + pos) as usize
      pos = pos + 2usize
      if nr == 0usize || nr > MAX_RUNS_PER_CONT { return ERR_BAD_RUN_CNT }
      let rbytes: usize = nr << 2usize
      if pos + rbytes > blen { return ERR_TRUNCATED }
      let rp: usize = cur[3usize]
      if rp + (nr << 1usize) > orun.len() { return ERR_CAPACITY }
      let mut prev_end: u32 = 0u32
      let mut sum_card: usize = 0usize
      let mut r: usize = 0usize
      while r < nr {
        let s: u32 = read_u16_le(buf, boff + pos) as u32
        let lm1: u32 = read_u16_le(buf, boff + pos + 2usize) as u32
        pos = pos + 4usize
        if s + lm1 > 65535u32 { return ERR_RUN_OVERFLOW }
        if r > 0usize && s <= prev_end { return ERR_BAD_RUN_ORDER }
        prev_end = s + lm1
        sum_card = sum_card + (lm1 as usize) + 1usize
        orun[rp + (r << 1usize)] = s as u16
        orun[rp + (r << 1usize) + 1usize] = lm1 as u16
        r = r + 1usize
      }
      if sum_card != card { return ERR_RUN_CARD }
      okd[i] = KIND_RUN
      oo[i] = rp
      ol[i] = nr as u32
      cur[3usize] = rp + (nr << 1usize)
    } else if card <= ARRAY_MAX_CARD {
      let abytes: usize = card << 1usize
      if pos + abytes > blen { return ERR_TRUNCATED }
      let ap: usize = cur[1usize]
      if ap + card > oa.len() { return ERR_CAPACITY }
      let mut j: usize = 0usize
      while j < card {
        let v: u16 = read_u16_le(buf, boff + pos)
        pos = pos + 2usize
        if j > 0usize && v <= oa[ap + j - 1usize] { return ERR_UNSORTED_ARR }
        oa[ap + j] = v
        j = j + 1usize
      }
      okd[i] = KIND_ARRAY
      oo[i] = ap
      ol[i] = card as u32
      cur[1usize] = ap + card
    } else {
      if pos + BITSET_BYTES > blen { return ERR_TRUNCATED }
      let bp: usize = cur[2usize]
      if bp + BITSET_WORDS > ob.len() { return ERR_CAPACITY }
      let mut pc: usize = 0usize
      let mut w: usize = 0usize
      while w < BITSET_WORDS {
        let word: u64 = read_u64_le(buf, boff + pos)
        pos = pos + 8usize
        ob[bp + w] = word
        pc = pc + popcount_u64(word)
        w = w + 1usize
      }
      if pc != card { return ERR_BITSET_CARD }
      okd[i] = KIND_BITSET
      oo[i] = bp
      ol[i] = BITSET_WORDS as u32
      cur[2usize] = bp + BITSET_WORDS
    }
    i = i + 1usize
  }
  if pos != blen { return ERR_TRAILING }
  cur[0usize] = ncont
  OK
}

// ============================================================================
// 8. Canonical Digest & Helper Builders
// ============================================================================

fn bitmap_logical_digest(
  keys: &[u16], kinds: &[u8], cards: &[u32], offs: &[usize], lens: &[u32],
  cstart: usize, ncont: usize,
  arr_pool: &[u16], bit_pool: &[u64], run_pool: &[u16],
  ctz_lut: &[u8]
) -> u64 {
  let mut h: u64 = FNV_OFFSET
  h = fnv1a_u64(h, ncont as u64)
  let mut i: usize = 0usize
  while i < ncont {
    let ci: usize = cstart + i
    let hi: u64 = (keys[ci] as u64) << 16u64
    let kd: u8 = kinds[ci]
    let off: usize = offs[ci]
    let ln: usize = lens[ci] as usize
    h = fnv1a_u64(h, keys[ci] as u64)
    h = fnv1a_u64(h, cards[ci] as u64)
    if kd == KIND_ARRAY {
      let mut j: usize = 0usize
      while j < ln {
        h = fnv1a_u64(h, hi | (arr_pool[off + j] as u64))
        j = j + 1usize
      }
    } else if kd == KIND_BITSET {
      let mut w: usize = 0usize
      while w < BITSET_WORDS {
        let mut word: u64 = bit_pool[off + w]
        let base: u64 = (w << 6usize) as u64
        while word != 0u64 {
          let b: usize = ctz_u64_tbl(word, ctz_lut)
          h = fnv1a_u64(h, hi | (base + (b as u64)))
          word = word & (word - 1u64)
        }
        w = w + 1usize
      }
    } else {
      let mut r: usize = 0usize
      while r < ln {
        let s: u64 = run_pool[off + (r << 1usize)] as u64
        let lm1: u64 = run_pool[off + (r << 1usize) + 1usize] as u64
        let e: u64 = s + lm1
        let mut v: u64 = s
        while v <= e {
          h = fnv1a_u64(h, hi | v)
          v = v + 1u64
        }
        r = r + 1usize
      }
    }
    i = i + 1usize
  }
  h
}

// Convert any single container to a 1024-word reference bitset (for selftest ground truth)
fn container_to_ref_bitset(
  kd: u8, off: usize, ln: usize,
  arr_pool: &[u16], bit_pool: &[u64], run_pool: &[u16],
  dst: &mut [u64]
) -> () {
  if kd == KIND_ARRAY {
    array_to_bitset(arr_pool, off, ln, dst, 0usize)
  } else if kd == KIND_BITSET {
    copy_u64(dst, 0usize, bit_pool, off, BITSET_WORDS)
  } else {
    run_to_bitset(run_pool, off, ln, dst, 0usize)
  }
}

// ============================================================================
// 9. Comprehensive Self-Test Suite (28+ Cases, All 9 Pairs + Fail-Closed)
// ============================================================================

fn run_selftest(color: bool) -> i32 {
  region sr {
    let mut ctz_lut = alloc<u8>(64usize) in sr
    init_ctz_lut(ctz_lut)

    let mut pass_cnt: u64 = 0u64
    let mut fail_cnt: u64 = 0u64
    let mut digest: u64 = FNV_OFFSET

    // --- Test Group 1: All 9 container-pair combinations x 4 ops + AND_CARD/OR_CARD ---
    // Build 3 left containers (A, B, R) and 3 right containers (A, B, R)
    let mut la = alloc<u16>(4096usize) in sr
    let mut lb = alloc<u64>(BITSET_WORDS) in sr
    let mut lr = alloc<u16>(64usize) in sr
    let mut ra = alloc<u16>(4096usize) in sr
    let mut rb = alloc<u64>(BITSET_WORDS) in sr
    let mut rr = alloc<u16>(64usize) in sr

    // Left Array: 2500 elements (0, 3, 6, ..., 7497)
    let la_len: usize = 2500usize
    for i in 0usize..la_len { la[i] = (i * 3usize) as u16 }
    // Right Array: 2500 elements (0, 2, 4, ..., 4998) -> OR promotes to 4167 (> 4096 -> Bitset!)
    let ra_len: usize = 2500usize
    for i in 0usize..ra_len { ra[i] = (i * 2usize) as u16 }

    // Left Bitset: 5000 elements (every 5th bit from 0..24995)
    zero_u64(lb, 0usize, BITSET_WORDS)
    for i in 0usize..5000usize {
      let v: usize = i * 5usize
      lb[v >> 6usize] = lb[v >> 6usize] | (1u64 << ((v & 63usize) as u64))
    }
    let lb_card: usize = bitset_popcount(lb, 0usize)

    // Right Bitset: 6000 elements (every 4th bit from 1000..24996)
    zero_u64(rb, 0usize, BITSET_WORDS)
    for i in 0usize..6000usize {
      let v: usize = 1000usize + i * 4usize
      rb[v >> 6usize] = rb[v >> 6usize] | (1u64 << ((v & 63usize) as u64))
    }
    let rb_card: usize = bitset_popcount(rb, 0usize)

    // Left Run: 4 runs [100..599], [2000..4999], [10000..11999], [65000..65535]
    let lr_n: usize = 4usize
    lr[0usize] = 100u16; lr[1usize] = 499u16
    lr[2usize] = 2000u16; lr[3usize] = 2999u16
    lr[4usize] = 10000u16; lr[5usize] = 1999u16
    lr[6usize] = 65000u16; lr[7usize] = 535u16
    let lr_card: usize = run_total_card(lr, 0usize, lr_n)

    // Right Run: 4 runs [300..799], [2500..3499], [11500..15499], [65500..65535]
    let rr_n: usize = 4usize
    rr[0usize] = 300u16; rr[1usize] = 499u16
    rr[2usize] = 2500u16; rr[3usize] = 999u16
    rr[4usize] = 11500u16; rr[5usize] = 3999u16
    rr[6usize] = 65500u16; rr[7usize] = 35u16
    let rr_card: usize = run_total_card(rr, 0usize, rr_n)

    let mut s_arr = alloc<u16>(ARRAY_MAX_CARD) in sr
    let mut s_bit = alloc<u64>(BITSET_WORDS) in sr
    let mut s_run = alloc<u16>(4096usize) in sr
    let mut meta = alloc<u32>(2usize) in sr
    let mut ref1 = alloc<u64>(BITSET_WORDS) in sr
    let mut ref2 = alloc<u64>(BITSET_WORDS) in sr
    let mut ref_out = alloc<u64>(BITSET_WORDS) in sr
    let mut got_bits = alloc<u64>(BITSET_WORDS) in sr

    for lk in 0usize..3usize {
      for rk in 0usize..3usize {
        let k1: u8 = lk as u8
        let c1: usize = if lk == 0usize { la_len } else if lk == 1usize { lb_card } else { lr_card }
        let l1: usize = if lk == 0usize { la_len } else if lk == 1usize { BITSET_WORDS } else { lr_n }
        let k2: u8 = rk as u8
        let c2: usize = if rk == 0usize { ra_len } else if rk == 1usize { rb_card } else { rr_card }
        let l2: usize = if rk == 0usize { ra_len } else if rk == 1usize { BITSET_WORDS } else { rr_n }
        container_to_ref_bitset(k1, 0usize, l1, la, lb, lr, ref1)
        container_to_ref_bitset(k2, 0usize, l2, ra, rb, rr, ref2)

        let mut pair_ok: bool = true
        for op in 0i32..4i32 {
          let card: usize = container_op(
            op, k1, c1, 0usize, l1, la, lb, lr,
            k2, c2, 0usize, l2, ra, rb, rr,
            s_arr, s_bit, s_run, ctz_lut, meta
          )
          // Compute ground truth
          let mut exp_card: usize = 0usize
          for w in 0usize..BITSET_WORDS {
            let v: u64 = if op == OP_AND { ref1[w] & ref2[w] }
              else if op == OP_OR { ref1[w] | ref2[w] }
              else if op == OP_XOR { ref1[w] ^ ref2[w] }
              else { ref1[w] & (ref2[w] ^ U64_MAX) }
            ref_out[w] = v
            exp_card = exp_card + popcount_u64(v)
          }
          if card != exp_card { pair_ok = false }
          if card > 0usize {
            let out_kd: u8 = meta[0usize] as u8
            let out_ln: usize = meta[1usize] as usize
            // Verify 4096 invariant for non-run outputs
            if out_kd == KIND_ARRAY && card > ARRAY_MAX_CARD { pair_ok = false }
            if out_kd == KIND_BITSET && card <= ARRAY_MAX_CARD { pair_ok = false }
            container_to_ref_bitset(out_kd, 0usize, out_ln, s_arr, s_bit, s_run, got_bits)
            for w in 0usize..BITSET_WORDS {
              if got_bits[w] != ref_out[w] { pair_ok = false }
            }
          }
          digest = fnv1a_u64(digest, (card as u64) | ((meta[0usize] as u64) << 32u64))
        }
        // Also check AND_CARD and OR_CARD
        let ac: usize = container_and_card(k1, 0usize, l1, la, lb, lr, k2, 0usize, l2, ra, rb, rr)
        let mut exp_ac: usize = 0usize
        for w in 0usize..BITSET_WORDS { exp_ac = exp_ac + popcount_u64(ref1[w] & ref2[w]) }
        if ac != exp_ac { pair_ok = false }
        let oc_val: usize = c1 + c2 - ac
        let mut exp_oc: usize = 0usize
        for w in 0usize..BITSET_WORDS { exp_oc = exp_oc + popcount_u64(ref1[w] | ref2[w]) }
        if oc_val != exp_oc { pair_ok = false }
        digest = fnv1a_u64(digest, ((ac as u64) << 20u64) ^ (oc_val as u64))

        if pair_ok { pass_cnt = pass_cnt + 1u64 } else { fail_cnt = fail_cnt + 1u64 }
      }
    }

    // --- Test Group 2: Exact 4095 / 4096 / 4097 Promotion & Demotion Boundary ---
    region tg2 {
      let mut a1 = alloc<u16>(4096usize) in sr
      let mut a2 = alloc<u16>(4096usize) in sr
      for i in 0usize..4095usize { a1[i] = (i * 2usize) as u16 }
      a2[0usize] = 1u16
      a2[1usize] = 3u16
      // 4095 OR 1 -> 4096 (must stay ARRAY)
      let c4096: usize = op_aa(OP_OR, a1, 0usize, 4095usize, a2, 0usize, 1usize, s_arr, s_bit, meta)
      let ok1: bool = (c4096 == 4096usize) && (meta[0usize] == (KIND_ARRAY as u32))
      // 4095 OR 2 -> 4097 (must promote to BITSET)
      let c4097: usize = op_aa(OP_OR, a1, 0usize, 4095usize, a2, 0usize, 2usize, s_arr, s_bit, meta)
      let ok2: bool = (c4097 == 4097usize) && (meta[0usize] == (KIND_BITSET as u32))
      // 4097 ANDNOT 1 -> 4096 (must demote back to ARRAY)
      let mut b4097 = alloc<u64>(BITSET_WORDS) in sr
      copy_u64(b4097, 0usize, s_bit, 0usize, BITSET_WORDS)
      let c_dem: usize = op_ba_andnot(b4097, 0usize, 4097usize, a2, 0usize, 1usize, s_arr, s_bit, ctz_lut, meta)
      let ok3: bool = (c_dem == 4096usize) && (meta[0usize] == (KIND_ARRAY as u32))
      digest = fnv1a_u64(digest, ((c4096 as u64) << 16u64) ^ (c4097 as u64) ^ ((c_dem as u64) << 32u64))
      if ok1 && ok2 && ok3 { pass_cnt = pass_cnt + 1u64 } else { fail_cnt = fail_cnt + 1u64 }
    }

    // --- Test Group 3: runOptimize shrink (Array->Run, Bitset->Run) + expand (Run->Array, Run->Bitset) ---
    region tg3 {
      let mut k1 = alloc<u16>(8usize) in sr
      let mut kd1 = alloc<u8>(8usize) in sr
      let mut c1 = alloc<u32>(8usize) in sr
      let mut o1 = alloc<usize>(8usize) in sr
      let mut l1 = alloc<u32>(8usize) in sr
      let mut ap1 = alloc<u16>(8192usize) in sr
      let mut bp1 = alloc<u64>(BITSET_WORDS * 2usize) in sr
      let mut rp1 = alloc<u16>(8192usize) in sr

      // Container 0: Array of 100 contiguous values [50..149] -> should shrink to Run (1 run, 6 B < 200 B)
      k1[0usize] = 0u16; kd1[0usize] = KIND_ARRAY; c1[0usize] = 100u32; o1[0usize] = 0usize; l1[0usize] = 100u32
      for i in 0usize..100usize { ap1[i] = (50usize + i) as u16 }

      // Container 1: Bitset of 10000 contiguous values [1000..10999] -> should shrink to Run (1 run, 6 B < 8192 B)
      k1[1usize] = 1u16; kd1[1usize] = KIND_BITSET; c1[1usize] = 10000u32; o1[1usize] = 0usize; l1[1usize] = BITSET_WORDS as u32
      zero_u64(bp1, 0usize, BITSET_WORDS)
      bitset_set_range(bp1, 0usize, 1000usize, 10999usize)

      // Container 2: Run of 10 isolated values (10 runs -> 42 B > 20 B) -> should expand to Array!
      k1[2usize] = 2u16; kd1[2usize] = KIND_RUN; c1[2usize] = 10u32; o1[2usize] = 0usize; l1[2usize] = 10u32
      for i in 0usize..10usize {
        rp1[i << 1usize] = (i * 10usize) as u16
        rp1[(i << 1usize) + 1usize] = 0u16
      }

      // Container 3: Run of 2048 runs of length 3 (card=6144 > 4096, 2+4*2048=8194 B > 8192 B) -> should expand to Bitset!
      k1[3usize] = 3u16; kd1[3usize] = KIND_RUN; c1[3usize] = 6144u32; o1[3usize] = 20usize; l1[3usize] = 2048u32
      for i in 0usize..2048usize {
        rp1[20usize + (i << 1usize)] = (i * 4usize) as u16
        rp1[20usize + (i << 1usize) + 1usize] = 2u16
      }

      let mut ok_k = alloc<u16>(8usize) in sr
      let mut ok_kd = alloc<u8>(8usize) in sr
      let mut ok_c = alloc<u32>(8usize) in sr
      let mut ok_o = alloc<usize>(8usize) in sr
      let mut ok_l = alloc<u32>(8usize) in sr
      let mut oap = alloc<u16>(8192usize) in sr
      let mut obp = alloc<u64>(BITSET_WORDS * 2usize) in sr
      let mut orp = alloc<u16>(8192usize) in sr
      let mut cur = alloc<usize>(5usize) in sr

      let d_before: u64 = bitmap_logical_digest(k1, kd1, c1, o1, l1, 0usize, 4usize, ap1, bp1, rp1, ctz_lut)
      let sz_before: usize = bitmap_serialized_size(kd1, c1, l1, 0usize, 4usize)
      let rc_opt: i32 = bitmap_run_optimize(
        k1, kd1, c1, o1, l1, 0usize, 4usize, ap1, bp1, rp1,
        ok_k, ok_kd, ok_c, ok_o, ok_l, oap, obp, orp, cur,
        s_arr, s_bit, s_run, ctz_lut
      )
      let d_after: u64 = bitmap_logical_digest(ok_k, ok_kd, ok_c, ok_o, ok_l, 0usize, cur[0usize], oap, obp, orp, ctz_lut)
      let sz_after: usize = bitmap_serialized_size(ok_kd, ok_c, ok_l, 0usize, cur[0usize])
      let opt_ok: bool = (rc_opt == OK) && (cur[0usize] == 4usize) && (d_before == d_after) &&
        (ok_kd[0usize] == KIND_RUN) && (ok_kd[1usize] == KIND_RUN) &&
        (ok_kd[2usize] == KIND_ARRAY) && (ok_kd[3usize] == KIND_BITSET) &&
        (sz_after < sz_before)
      digest = fnv1a_u64(digest, d_after ^ (sz_after as u64))
      if opt_ok { pass_cnt = pass_cnt + 1u64 } else { fail_cnt = fail_cnt + 1u64 }

      // Serialize & deserialize round-trip (cookie 12347, size=4 >= NO_OFFSET_THRESHOLD -> has offset header!)
      let mut ser = alloc<u8>(32768usize) in sr
      let slen: i64 = bitmap_serialize(ok_k, ok_kd, ok_c, ok_o, ok_l, 0usize, 4usize, oap, obp, orp, ser, 0usize)
      let mut dk = alloc<u16>(8usize) in sr
      let mut dkd = alloc<u8>(8usize) in sr
      let mut dc = alloc<u32>(8usize) in sr
      let mut doff = alloc<usize>(8usize) in sr
      let mut dl = alloc<u32>(8usize) in sr
      let mut dap = alloc<u16>(8192usize) in sr
      let mut dbp = alloc<u64>(BITSET_WORDS * 2usize) in sr
      let mut drp = alloc<u16>(8192usize) in sr
      let mut dcur = alloc<usize>(5usize) in sr
      let rc_de: i32 = bitmap_deserialize(ser, 0usize, slen as usize, dk, dkd, dc, doff, dl, dap, dbp, drp, dcur)
      let d_rt: u64 = bitmap_logical_digest(dk, dkd, dc, doff, dl, 0usize, dcur[0usize], dap, dbp, drp, ctz_lut)
      let rt4_ok: bool = (slen == (sz_after as i64)) && (rc_de == OK) && (dcur[4usize] == (SERIAL_COOKIE_RUN as usize)) && (d_rt == d_after)
      digest = fnv1a_u64(digest, fnv1a_bytes(FNV_OFFSET, ser, 0usize, slen as usize))
      if rt4_ok { pass_cnt = pass_cnt + 1u64 } else { fail_cnt = fail_cnt + 1u64 }

      // Serialize & deserialize round-trip with size=2 < NO_OFFSET_THRESHOLD (cookie 12347, NO offset header!)
      let slen2: i64 = bitmap_serialize(ok_k, ok_kd, ok_c, ok_o, ok_l, 0usize, 2usize, oap, obp, orp, ser, 0usize)
      let rc_de2: i32 = bitmap_deserialize(ser, 0usize, slen2 as usize, dk, dkd, dc, doff, dl, dap, dbp, drp, dcur)
      let d_rt2: u64 = bitmap_logical_digest(dk, dkd, dc, doff, dl, 0usize, dcur[0usize], dap, dbp, drp, ctz_lut)
      let d_exp2: u64 = bitmap_logical_digest(ok_k, ok_kd, ok_c, ok_o, ok_l, 0usize, 2usize, oap, obp, orp, ctz_lut)
      // Expected size: 4 (cookie) + 1 (run bitset) + 8 (desc) + 6 (run0) + 6 (run1) = 25 bytes (no offset header!)
      let rt2_ok: bool = (slen2 == 25i64) && (rc_de2 == OK) && (d_rt2 == d_exp2)
      digest = fnv1a_u64(digest, fnv1a_bytes(FNV_OFFSET, ser, 0usize, slen2 as usize))
      if rt2_ok { pass_cnt = pass_cnt + 1u64 } else { fail_cnt = fail_cnt + 1u64 }

      // Serialize & deserialize round-trip with cookie 12346 (no runs, size=2 -> MUST still have offset header!)
      let slen_nr: i64 = bitmap_serialize(ok_k, ok_kd, ok_c, ok_o, ok_l, 2usize, 2usize, oap, obp, orp, ser, 0usize)
      let rc_denr: i32 = bitmap_deserialize(ser, 0usize, slen_nr as usize, dk, dkd, dc, doff, dl, dap, dbp, drp, dcur)
      let d_rtnr: u64 = bitmap_logical_digest(dk, dkd, dc, doff, dl, 0usize, dcur[0usize], dap, dbp, drp, ctz_lut)
      let d_expnr: u64 = bitmap_logical_digest(ok_k, ok_kd, ok_c, ok_o, ok_l, 2usize, 2usize, oap, obp, orp, ctz_lut)
      // Expected size: 8 + 8 (desc) + 8 (offsets) + 20 (arr) + 8192 (bitset) = 8236 bytes
      let rtnr_ok: bool = (slen_nr == 8236i64) && (rc_denr == OK) && (dcur[4usize] == (SERIAL_COOKIE_NO_RUN as usize)) && (d_rtnr == d_expnr)
      digest = fnv1a_u64(digest, fnv1a_bytes(FNV_OFFSET, ser, 0usize, slen_nr as usize))
      if rtnr_ok { pass_cnt = pass_cnt + 1u64 } else { fail_cnt = fail_cnt + 1u64 }

      // --- Test Group 4: rank(x), select(k), contains(x), min, max boundaries ---
      let tot_c: u64 = bitmap_card(ok_c, 0usize, 4usize)
      let mn: i64 = bitmap_min(ok_k, ok_kd, ok_o, 0usize, 4usize, oap, obp, orp, ctz_lut)
      let mx: i64 = bitmap_max(ok_k, ok_kd, ok_o, ok_l, 0usize, 4usize, oap, obp, orp)
      let s0: i64 = bitmap_select(ok_k, ok_kd, ok_c, ok_o, ok_l, 0usize, 4usize, oap, obp, orp, ctz_lut, 0u64)
      let s_last: i64 = bitmap_select(ok_k, ok_kd, ok_c, ok_o, ok_l, 0usize, 4usize, oap, obp, orp, ctz_lut, tot_c - 1u64)
      let s_oob: i64 = bitmap_select(ok_k, ok_kd, ok_c, ok_o, ok_l, 0usize, 4usize, oap, obp, orp, ctz_lut, tot_c)
      let s_mid: i64 = bitmap_select(ok_k, ok_kd, ok_c, ok_o, ok_l, 0usize, 4usize, oap, obp, orp, ctz_lut, 10105u64)
      let r_mid: u64 = bitmap_rank(ok_k, ok_kd, ok_c, ok_o, ok_l, 0usize, 4usize, oap, obp, orp, s_mid as u32)
      let r_max: u64 = bitmap_rank(ok_k, ok_kd, ok_c, ok_o, ok_l, 0usize, 4usize, oap, obp, orp, 4294967295u32)
      let r_zero: u64 = bitmap_rank(ok_k, ok_kd, ok_c, ok_o, ok_l, 0usize, 4usize, oap, obp, orp, 0u32)
      let c_hit: bool = bitmap_contains(ok_k, ok_kd, ok_o, ok_l, 0usize, 4usize, oap, obp, orp, 65536u32 + 5000u32)
      let c_miss: bool = bitmap_contains(ok_k, ok_kd, ok_o, ok_l, 0usize, 4usize, oap, obp, orp, 65536u32 + 500u32)
      let rs_ok: bool = (tot_c == 16254u64) && (mn == 50i64) && (s0 == mn) && (s_last == mx) &&
        (s_oob == -1i64) && (r_mid == 10106u64) && (r_max == tot_c) && (r_zero == 0u64) &&
        c_hit && (!c_miss)
      digest = fnv1a_u64(digest, (mn as u64) ^ ((mx as u64) << 16u64) ^ (s_mid as u64))
      if rs_ok { pass_cnt = pass_cnt + 1u64 } else { fail_cnt = fail_cnt + 1u64 }

      // --- Test Group 5: Empty bitmap & Full 32-bit high-key sparse bitmap (0xFFFE0001, 0xFFFFFFFF) ---
      let slen_emp: i64 = bitmap_serialize(ok_k, ok_kd, ok_c, ok_o, ok_l, 0usize, 0usize, oap, obp, orp, ser, 0usize)
      let rc_emp: i32 = bitmap_deserialize(ser, 0usize, slen_emp as usize, dk, dkd, dc, doff, dl, dap, dbp, drp, dcur)
      let emp_ok: bool = (slen_emp == 8i64) && (rc_emp == OK) && (dcur[0usize] == 0usize) &&
        (bitmap_min(dk, dkd, doff, 0usize, 0usize, dap, dbp, drp, ctz_lut) == -1i64) &&
        (bitmap_max(dk, dkd, doff, dl, 0usize, 0usize, dap, dbp, drp) == -1i64) &&
        (bitmap_rank(dk, dkd, dc, doff, dl, 0usize, 0usize, dap, dbp, drp, 4294967295u32) == 0u64)
      if emp_ok { pass_cnt = pass_cnt + 1u64 } else { fail_cnt = fail_cnt + 1u64 }

      // High-key 0xFFFE (65534) and 0xFFFF (65535), max u32 = 0xFFFFFFFF
      k1[0usize] = 65534u16; kd1[0usize] = KIND_ARRAY; c1[0usize] = 1u32; o1[0usize] = 0usize; l1[0usize] = 1u32
      ap1[0usize] = 1u16
      k1[1usize] = 65535u16; kd1[1usize] = KIND_ARRAY; c1[1usize] = 2u32; o1[1usize] = 1usize; l1[1usize] = 2u32
      ap1[1usize] = 0u16; ap1[2usize] = 65535u16
      let slen_hi: i64 = bitmap_serialize(k1, kd1, c1, o1, l1, 0usize, 2usize, ap1, bp1, rp1, ser, 0usize)
      let rc_hi: i32 = bitmap_deserialize(ser, 0usize, slen_hi as usize, dk, dkd, dc, doff, dl, dap, dbp, drp, dcur)
      let hi_max: i64 = bitmap_max(dk, dkd, doff, dl, 0usize, dcur[0usize], dap, dbp, drp)
      let hi_sel2: i64 = bitmap_select(dk, dkd, dc, doff, dl, 0usize, dcur[0usize], dap, dbp, drp, ctz_lut, 2u64)
      let hi_rk: u64 = bitmap_rank(dk, dkd, dc, doff, dl, 0usize, dcur[0usize], dap, dbp, drp, 4294967295u32)
      let hi_ok: bool = (rc_hi == OK) && (hi_max == 4294967295i64) && (hi_sel2 == 4294967295i64) && (hi_rk == 3u64)
      digest = fnv1a_u64(digest, (hi_max as u64) ^ (slen_hi as u64))
      if hi_ok { pass_cnt = pass_cnt + 1u64 } else { fail_cnt = fail_cnt + 1u64 }

      // --- Test Group 6: 13 Fail-Closed Corrupt Buffer Rejections ---
      let mut bad = alloc<u8>(16384usize) in sr
      // 1. Empty 0-byte buffer -> ERR_TRUNCATED
      let r1: i32 = bitmap_deserialize(bad, 0usize, 0usize, dk, dkd, dc, doff, dl, dap, dbp, drp, dcur)
      if r1 == ERR_TRUNCATED { pass_cnt = pass_cnt + 1u64 } else { fail_cnt = fail_cnt + 1u64 }
      // 2. Bad cookie (12345) -> ERR_BAD_COOKIE
      write_u32_le(bad, 0usize, 12345u32); write_u32_le(bad, 4usize, 0u32)
      let r2: i32 = bitmap_deserialize(bad, 0usize, 8usize, dk, dkd, dc, doff, dl, dap, dbp, drp, dcur)
      if r2 == ERR_BAD_COOKIE { pass_cnt = pass_cnt + 1u64 } else { fail_cnt = fail_cnt + 1u64 }
      // 3. Container count > 65536 -> ERR_TOO_MANY_CONT
      write_u32_le(bad, 0usize, SERIAL_COOKIE_NO_RUN); write_u32_le(bad, 4usize, 70000u32)
      let r3: i32 = bitmap_deserialize(bad, 0usize, 8usize, dk, dkd, dc, doff, dl, dap, dbp, drp, dcur)
      if r3 == ERR_TOO_MANY_CONT { pass_cnt = pass_cnt + 1u64 } else { fail_cnt = fail_cnt + 1u64 }
      // 4. Trailing garbage after empty bitmap -> ERR_TRAILING
      write_u32_le(bad, 0usize, SERIAL_COOKIE_NO_RUN); write_u32_le(bad, 4usize, 0u32); bad[8usize] = 255u8
      let r4: i32 = bitmap_deserialize(bad, 0usize, 9usize, dk, dkd, dc, doff, dl, dap, dbp, drp, dcur)
      if r4 == ERR_TRAILING { pass_cnt = pass_cnt + 1u64 } else { fail_cnt = fail_cnt + 1u64 }
      // 5. Duplicate/unsorted keys -> ERR_UNSORTED_KEY
      copy_u8(bad, 0usize, ser, 0usize, slen_hi as usize)
      write_u16_le(bad, 12usize, 65534u16) // key[1] == key[0]
      let r5: i32 = bitmap_deserialize(bad, 0usize, slen_hi as usize, dk, dkd, dc, doff, dl, dap, dbp, drp, dcur)
      if r5 == ERR_UNSORTED_KEY { pass_cnt = pass_cnt + 1u64 } else { fail_cnt = fail_cnt + 1u64 }
      // 6. Bad offset table -> ERR_BAD_OFFSET
      copy_u8(bad, 0usize, ser, 0usize, slen_hi as usize)
      write_u32_le(bad, 16usize, 999u32) // off[0] wrong
      let r6: i32 = bitmap_deserialize(bad, 0usize, slen_hi as usize, dk, dkd, dc, doff, dl, dap, dbp, drp, dcur)
      if r6 == ERR_BAD_OFFSET { pass_cnt = pass_cnt + 1u64 } else { fail_cnt = fail_cnt + 1u64 }
      // 7. Unsorted/duplicate array elements -> ERR_UNSORTED_ARR
      copy_u8(bad, 0usize, ser, 0usize, slen_hi as usize)
      write_u16_le(bad, 26usize, 100u16); write_u16_le(bad, 28usize, 100u16)
      let r7: i32 = bitmap_deserialize(bad, 0usize, slen_hi as usize, dk, dkd, dc, doff, dl, dap, dbp, drp, dcur)
      if r7 == ERR_UNSORTED_ARR { pass_cnt = pass_cnt + 1u64 } else { fail_cnt = fail_cnt + 1u64 }
      // 8. Bitset popcount mismatch -> ERR_BITSET_CARD
      let slen_bs: i64 = bitmap_serialize(ok_k, ok_kd, ok_c, ok_o, ok_l, 3usize, 1usize, oap, obp, orp, bad, 0usize)
      bad[16usize] = bad[16usize] ^ 1u8 // flip 1 bit in bitset payload
      let r8: i32 = bitmap_deserialize(bad, 0usize, slen_bs as usize, dk, dkd, dc, doff, dl, dap, dbp, drp, dcur)
      if r8 == ERR_BITSET_CARD { pass_cnt = pass_cnt + 1u64 } else { fail_cnt = fail_cnt + 1u64 }
      // 9. Truncated bitset payload -> ERR_TRUNCATED
      let r9: i32 = bitmap_deserialize(bad, 0usize, (slen_bs as usize) - 8usize, dk, dkd, dc, doff, dl, dap, dbp, drp, dcur)
      if r9 == ERR_TRUNCATED { pass_cnt = pass_cnt + 1u64 } else { fail_cnt = fail_cnt + 1u64 }
      // 10. Run nbrruns == 0 -> ERR_BAD_RUN_CNT
      let slen_r1: i64 = bitmap_serialize(ok_k, ok_kd, ok_c, ok_o, ok_l, 0usize, 1usize, oap, obp, orp, bad, 0usize)
      write_u16_le(bad, 9usize, 0u16) // 4 cookie + 1 runbits + 4 desc = 9
      let r10: i32 = bitmap_deserialize(bad, 0usize, slen_r1 as usize, dk, dkd, dc, doff, dl, dap, dbp, drp, dcur)
      if r10 == ERR_BAD_RUN_CNT { pass_cnt = pass_cnt + 1u64 } else { fail_cnt = fail_cnt + 1u64 }
      // 11. Run overflow (start + len_m1 > 65535) -> ERR_RUN_OVERFLOW
      let _s11: i64 = bitmap_serialize(ok_k, ok_kd, ok_c, ok_o, ok_l, 0usize, 1usize, oap, obp, orp, bad, 0usize)
      write_u16_le(bad, 11usize, 65500u16) // start=65500, len_m1=99 -> 65599 > 65535
      let r11: i32 = bitmap_deserialize(bad, 0usize, slen_r1 as usize, dk, dkd, dc, doff, dl, dap, dbp, drp, dcur)
      if r11 == ERR_RUN_OVERFLOW { pass_cnt = pass_cnt + 1u64 } else { fail_cnt = fail_cnt + 1u64 }
      // 12. Overlapping/unsorted runs -> ERR_BAD_RUN_ORDER
      // Construct 1-container run bitmap with 2 overlapping runs: [10..20] and [20..30]
      write_u32_le(bad, 0usize, SERIAL_COOKIE_RUN) // size=1
      bad[4usize] = 1u8 // container 0 is run
      write_u16_le(bad, 5usize, 0u16); write_u16_le(bad, 7usize, 21u16) // card=22
      write_u16_le(bad, 9usize, 2u16) // nbrruns=2
      write_u16_le(bad, 11usize, 10u16); write_u16_le(bad, 13usize, 10u16) // [10..20]
      write_u16_le(bad, 15usize, 20u16); write_u16_le(bad, 17usize, 10u16) // [20..30] overlaps at 20!
      let r12: i32 = bitmap_deserialize(bad, 0usize, 19usize, dk, dkd, dc, doff, dl, dap, dbp, drp, dcur)
      if r12 == ERR_BAD_RUN_ORDER { pass_cnt = pass_cnt + 1u64 } else { fail_cnt = fail_cnt + 1u64 }
      // 13. Nonzero unused bits in run_bitset -> ERR_BAD_RUN_BITS
      let _s13: i64 = bitmap_serialize(ok_k, ok_kd, ok_c, ok_o, ok_l, 0usize, 1usize, oap, obp, orp, bad, 0usize)
      bad[4usize] = 129u8 // bit 7 unused when size=1
      let r13: i32 = bitmap_deserialize(bad, 0usize, slen_r1 as usize, dk, dkd, dc, doff, dl, dap, dbp, drp, dcur)
      if r13 == ERR_BAD_RUN_BITS { pass_cnt = pass_cnt + 1u64 } else { fail_cnt = fail_cnt + 1u64 }

      digest = fnv1a_u64(digest, pass_cnt)
    }

    if fail_cnt > 0u64 {
      stderr_str("phase_roaring selftest FAILED\n")
      return 1i32
    }
    stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;34;211;238m")
    stdout_str("SELFTEST OK"); stdout_esc(color, "[0m")
    stdout_str(" passed="); stdout_u64(pass_cnt)
    stdout_str(" failed="); stdout_u64(fail_cnt)
    stdout_str(" digest="); stdout_hex_u64(digest)
    stdout_str("\n")
    0i32
  }
}

// ============================================================================
// 10. 100,000,000-Bit Multi-Posting Inverted Index Benchmark (1c & 15c)
// ============================================================================

// Populate a single deterministic posting list p (0..n_postings-1) over 100M bits.
// Regime 0: Sparse (Array containers)
// Regime 1: Dense (Bitset containers)
// Regime 2: Clustered/Run (initially Bitset/Array -> shrinks dramatically via runOptimize!)
fn build_posting_list(
  p: usize,
  ok: &mut [u16], okd: &mut [u8], oc: &mut [u32], oo: &mut [usize], ol: &mut [u32],
  oa: &mut [u16], ob: &mut [u64], orun: &mut [u16],
  cur: &mut [usize]
) -> i32 {
  cur[0usize] = 0usize
  cur[1usize] = 0usize
  cur[2usize] = 0usize
  cur[3usize] = 0usize
  let regime: usize = p % 3usize
  let p_seed: u64 = splitmix64(wrapping_mul((p as u64) + 1u64, 2654435761u64))

  let mut k: usize = 0usize
  while k < BENCH_MAX_KEYS {
    let kh: u64 = splitmix64(p_seed ^ wrapping_mul(k as u64, 11400714819323198485u64))
    let max_val: usize = if k == (BENCH_MAX_KEYS - 1usize) { 57599usize } else { 65535usize }
    if regime == 0usize {
      // Sparse: present in ~1/3 of keys, 24..71 sorted elements -> Array container
      if (kh % 3u64) == 0u64 {
        let cnt: usize = 24usize + ((kh >> 8u64) % 48u64) as usize
        let ci: usize = cur[0usize]
        let ap: usize = cur[1usize]
        if ci >= ok.len() || ap + cnt > oa.len() { return ERR_CAPACITY }
        let mut v: usize = ((kh >> 16u64) % 400u64) as usize
        let mut h: u64 = kh
        let mut got: usize = 0usize
        let mut j: usize = 0usize
        while j < cnt {
          if v > max_val { break }
          oa[ap + got] = v as u16
          got = got + 1usize
          h = splitmix64(h)
          v = v + 1usize + ((h % 800u64) as usize)
          j = j + 1usize
        }
        if got > 0usize {
          ok[ci] = k as u16
          okd[ci] = KIND_ARRAY
          oc[ci] = got as u32
          oo[ci] = ap
          ol[ci] = got as u32
          cur[0usize] = ci + 1usize
          cur[1usize] = ap + got
        }
      }
    } else if regime == 1usize {
      // Dense: present in ~1/4 of keys, ~25% bitset density (~16,384 bits) -> Bitset container
      if (kh & 3u64) == 0u64 {
        let ci: usize = cur[0usize]
        let bp: usize = cur[2usize]
        if ci >= ok.len() || bp + BITSET_WORDS > ob.len() { return ERR_CAPACITY }
        let max_w: usize = if k == (BENCH_MAX_KEYS - 1usize) { 900usize } else { BITSET_WORDS }
        let mut pc: usize = 0usize
        let mut h: u64 = kh
        let mut w: usize = 0usize
        while w < max_w {
          h = splitmix64(h)
          let w1: u64 = h
          let w2: u64 = splitmix64(h ^ 11400714819323198485u64)
          let word: u64 = w1 & w2
          ob[bp + w] = word
          pc = pc + popcount_u64(word)
          w = w + 1usize
        }
        while w < BITSET_WORDS {
          ob[bp + w] = 0u64
          w = w + 1usize
        }
        if pc > ARRAY_MAX_CARD {
          ok[ci] = k as u16
          okd[ci] = KIND_BITSET
          oc[ci] = pc as u32
          oo[ci] = bp
          ol[ci] = BITSET_WORDS as u32
          cur[0usize] = ci + 1usize
          cur[2usize] = bp + BITSET_WORDS
        }
      }
    } else {
      // Clustered/Run: present in ~1/3 of keys, 6..15 contiguous runs of 450..1100 elements
      // Initially stored as Bitset (> 4096) so runOptimize compresses 8192 B -> ~46 B!
      if (kh % 3u64) == 0u64 {
        let ci: usize = cur[0usize]
        let bp: usize = cur[2usize]
        if ci >= ok.len() || bp + BITSET_WORDS > ob.len() { return ERR_CAPACITY }
        zero_u64(ob, bp, BITSET_WORDS)
        let nruns: usize = 6usize + ((kh >> 8u64) % 10u64) as usize
        let mut pos: usize = ((kh >> 16u64) % 600u64) as usize
        let mut h: u64 = kh
        let mut r: usize = 0usize
        while r < nruns {
          h = splitmix64(h)
          let rlen: usize = 450usize + ((h % 650u64) as usize)
          if pos + rlen > max_val { break }
          bitset_set_range(ob, bp, pos, pos + rlen - 1usize)
          h = splitmix64(h)
          pos = pos + rlen + 120usize + ((h % 1400u64) as usize)
          r = r + 1usize
        }
        let pc: usize = bitset_popcount(ob, bp)
        if pc > ARRAY_MAX_CARD {
          ok[ci] = k as u16
          okd[ci] = KIND_BITSET
          oc[ci] = pc as u32
          oo[ci] = bp
          ol[ci] = BITSET_WORDS as u32
          cur[0usize] = ci + 1usize
          cur[2usize] = bp + BITSET_WORDS
        }
      }
    }
    k = k + 1usize
  }
  OK
}

// Execute a single deterministic query qi over the 48-posting inverted index and return its 64-bit hash.
fn exec_bench_query(
  qi: usize, n_postings: usize,
  p_cstart: &[usize], p_ncont: &[usize],
  keys: &[u16], kinds: &[u8], cards: &[u32], offs: &[usize], lens: &[u32],
  arr_pool: &[u16], bit_pool: &[u64], run_pool: &[u16],
  // Per-worker reusable output + scratch arenas
  ok: &mut [u16], okd: &mut [u8], oc: &mut [u32], oo: &mut [usize], ol: &mut [u32],
  oa: &mut [u16], ob: &mut [u64], orun: &mut [u16], cur: &mut [usize],
  s_arr: &mut [u16], s_bit: &mut [u64], s_run: &mut [u16], ctz_lut: &[u8]
) -> u64 {
  if n_postings == 0usize {
    return 0u64
  }
  let hq: u64 = splitmix64(wrapping_mul((qi as u64) + 1u64, 11400714819323198485u64))
  let p1: usize = (hq as usize) % n_postings
  let mut p2: usize = ((hq >> 16u64) as usize) % n_postings
  if p2 == p1 { p2 = (p1 + 1usize) % n_postings }
  let qtype: usize = qi % 6usize

  let s1: usize = p_cstart[p1]; let n1: usize = p_ncont[p1]
  let s2: usize = p_cstart[p2]; let n2: usize = p_ncont[p2]

  if qtype == 4usize {
    // AND_CARD + OR_CARD + contains + rank on posting lists
    let ac: u64 = bitmap_and_card(keys, kinds, offs, lens, s1, n1, arr_pool, bit_pool, run_pool,
                                  keys, kinds, offs, lens, s2, n2, arr_pool, bit_pool, run_pool)
    let oc_v: u64 = bitmap_or_card(keys, kinds, cards, offs, lens, s1, n1, arr_pool, bit_pool, run_pool,
                                   keys, kinds, cards, offs, lens, s2, n2, arr_pool, bit_pool, run_pool)
    let probe: u32 = ((hq >> 32u64) % (BENCH_UNIVERSE as u64)) as u32
    let rk: u64 = bitmap_rank(keys, kinds, cards, offs, lens, s1, n1, arr_pool, bit_pool, run_pool, probe)
    let ct: u64 = if bitmap_contains(keys, kinds, offs, lens, s2, n2, arr_pool, bit_pool, run_pool, probe) { 1u64 } else { 0u64 }
    let mut r: u64 = fnv1a_u64(FNV_OFFSET, ac)
    r = fnv1a_u64(r, oc_v)
    r = fnv1a_u64(r, rk)
    return fnv1a_u64(r, ct)
  }

  let op: i32 = if qtype == 0usize { OP_AND }
    else if qtype == 1usize { OP_OR }
    else if qtype == 2usize { OP_XOR }
    else if qtype == 3usize { OP_ANDNOT }
    else { OP_AND }

  let rc_op: i32 = bitmap_op(
    op,
    keys, kinds, cards, offs, lens, s1, n1, arr_pool, bit_pool, run_pool,
    keys, kinds, cards, offs, lens, s2, n2, arr_pool, bit_pool, run_pool,
    ok, okd, oc, oo, ol, oa, ob, orun, cur,
    s_arr, s_bit, s_run, ctz_lut
  )
  if rc_op != OK {
    return 0u64
  }
  let rn: usize = cur[0usize]
  let rcard: u64 = bitmap_card(oc, 0usize, rn)
  let rmin: i64 = bitmap_min(ok, okd, oo, 0usize, rn, oa, ob, orun, ctz_lut)
  let rmax: i64 = bitmap_max(ok, okd, oo, ol, 0usize, rn, oa, ob, orun)
  let mut rsel: i64 = -1i64
  let mut rrk: u64 = 0u64
  if rcard > 0u64 {
    let target_k: u64 = ((hq >> 24u64) % rcard)
    rsel = bitmap_select(ok, okd, oc, oo, ol, 0usize, rn, oa, ob, orun, ctz_lut, target_k)
    if rsel < 0i64 {
      return 0u64
    }
    rrk = bitmap_rank(ok, okd, oc, oo, ol, 0usize, rn, oa, ob, orun, rsel as u32)
  }
  let mut r: u64 = fnv1a_u64(FNV_OFFSET, rcard)
  r = fnv1a_u64(r, rmin as u64)
  r = fnv1a_u64(r, rmax as u64)
  r = fnv1a_u64(r, rsel as u64)
  fnv1a_u64(r, rrk)
}

fn run_bench(n_postings: usize, n_queries: usize, jobs: usize, color: bool) -> i32 {
  region br {
    let mut ctz_lut = alloc<u8>(64usize) in br
    init_ctz_lut(ctz_lut)

    // Pre-build raw posting lists outside timed codec/query loop
    let max_c_per_p: usize = BENCH_MAX_KEYS
    let max_a_per_p: usize = 65536usize
    let max_b_per_p: usize = 640usize * BITSET_WORDS
    let mut raw_k = alloc<u16>(n_postings * max_c_per_p) in br
    let mut raw_kd = alloc<u8>(n_postings * max_c_per_p) in br
    let mut raw_c = alloc<u32>(n_postings * max_c_per_p) in br
    let mut raw_o = alloc<usize>(n_postings * max_c_per_p) in br
    let mut raw_l = alloc<u32>(n_postings * max_c_per_p) in br
    let mut raw_nc = alloc<usize>(n_postings) in br
    let mut raw_ap = alloc<u16>(n_postings * max_a_per_p) in br
    let mut raw_bp = alloc<u64>(n_postings * max_b_per_p) in br
    let mut raw_rp = alloc<u16>(16usize) in br

    if jobs <= 1usize {
      region b1 {
        let mut lk = alloc<u16>(max_c_per_p) in b1
        let mut lkd = alloc<u8>(max_c_per_p) in b1
        let mut lc = alloc<u32>(max_c_per_p) in b1
        let mut lo = alloc<usize>(max_c_per_p) in b1
        let mut ll = alloc<u32>(max_c_per_p) in b1
        let mut lap = alloc<u16>(max_a_per_p) in b1
        let mut lbp = alloc<u64>(max_b_per_p) in b1
        let mut lcur = alloc<usize>(5usize) in b1
        for p in 0usize..n_postings {
          let _rc: i32 = build_posting_list(p, lk, lkd, lc, lo, ll, lap, lbp, raw_rp, lcur)
          let nc: usize = lcur[0usize]
          let cbase: usize = p * max_c_per_p
          let abase: usize = p * max_a_per_p
          let bbase: usize = p * max_b_per_p
          raw_nc[p] = nc
          for i in 0usize..max_c_per_p {
            if i >= nc { break }
            raw_k[cbase + i] = lk[i]
            raw_kd[cbase + i] = lkd[i]
            raw_c[cbase + i] = lc[i]
            raw_l[cbase + i] = ll[i]
            if lkd[i] == KIND_ARRAY {
              raw_o[cbase + i] = abase + lo[i]
            } else {
              raw_o[cbase + i] = bbase + lo[i]
            }
          }
          let n_a: usize = lcur[1usize]
          for i in 0usize..max_a_per_p {
            if i >= n_a { break }
            raw_ap[abase + i] = lap[i]
          }
          let n_b: usize = lcur[2usize]
          for i in 0usize..max_b_per_p {
            if i >= n_b { break }
            raw_bp[bbase + i] = lbp[i]
          }
        }
      }
    } else {
      par for p in 0usize..n_postings {
        region bp {
          let mut lk = alloc<u16>(max_c_per_p) in bp
          let mut lkd = alloc<u8>(max_c_per_p) in bp
          let mut lc = alloc<u32>(max_c_per_p) in bp
          let mut lo = alloc<usize>(max_c_per_p) in bp
          let mut ll = alloc<u32>(max_c_per_p) in bp
          let mut lap = alloc<u16>(max_a_per_p) in bp
          let mut lbp = alloc<u64>(max_b_per_p) in bp
          let mut lrp = alloc<u16>(16usize) in bp
          let mut lcur = alloc<usize>(5usize) in bp
          let _rc: i32 = build_posting_list(p, lk, lkd, lc, lo, ll, lap, lbp, lrp, lcur)
          let nc: usize = lcur[0usize]
          let cbase: usize = p * max_c_per_p
          let abase: usize = p * max_a_per_p
          let bbase: usize = p * max_b_per_p
          raw_nc[p] = nc
          for i in 0usize..max_c_per_p {
            if i >= nc { break }
            raw_k[cbase + i] = lk[i]
            raw_kd[cbase + i] = lkd[i]
            raw_c[cbase + i] = lc[i]
            raw_l[cbase + i] = ll[i]
            if lkd[i] == KIND_ARRAY {
              raw_o[cbase + i] = abase + lo[i]
            } else {
              raw_o[cbase + i] = bbase + lo[i]
            }
          }
          let n_a: usize = lcur[1usize]
          for i in 0usize..max_a_per_p {
            if i >= n_a { break }
            raw_ap[abase + i] = lap[i]
          }
          let n_b: usize = lcur[2usize]
          for i in 0usize..max_b_per_p {
            if i >= n_b { break }
            raw_bp[bbase + i] = lbp[i]
          }
        }
      }
    }

    // Prepare optimized & round-tripped inverted index pools
    let max_r_per_p: usize = 32768usize
    let mut idx_k = alloc<u16>(n_postings * max_c_per_p) in br
    let mut idx_kd = alloc<u8>(n_postings * max_c_per_p) in br
    let mut idx_c = alloc<u32>(n_postings * max_c_per_p) in br
    let mut idx_o = alloc<usize>(n_postings * max_c_per_p) in br
    let mut idx_l = alloc<u32>(n_postings * max_c_per_p) in br
    let mut idx_cstart = alloc<usize>(n_postings) in br
    let mut idx_ncont = alloc<usize>(n_postings) in br
    let mut idx_ap = alloc<u16>(n_postings * max_a_per_p) in br
    let mut idx_bp = alloc<u64>(n_postings * max_b_per_p) in br
    let mut idx_rp = alloc<u16>(n_postings * max_r_per_p) in br
    let mut p_raw_ser = alloc<u64>(n_postings) in br
    let mut p_opt_ser = alloc<u64>(n_postings) in br
    let mut p_ser_hash = alloc<u64>(n_postings) in br
    let mut p_rc = alloc<i32>(n_postings) in br

    // --- Timed Phase 1: runOptimize + Binary Serialize + Strict Fail-Closed Deserialize ---
    let t0: u64 = now_ns()
    if jobs <= 1usize {
      region w1 {
        let mut ok = alloc<u16>(max_c_per_p) in w1
        let mut okd = alloc<u8>(max_c_per_p) in w1
        let mut oc = alloc<u32>(max_c_per_p) in w1
        let mut oo = alloc<usize>(max_c_per_p) in w1
        let mut ol = alloc<u32>(max_c_per_p) in w1
        let mut oap = alloc<u16>(max_a_per_p) in w1
        let mut obp = alloc<u64>(max_b_per_p) in w1
        let mut orp = alloc<u16>(max_r_per_p) in w1
        let mut cur = alloc<usize>(5usize) in w1
        let mut dk = alloc<u16>(max_c_per_p) in w1
        let mut dkd = alloc<u8>(max_c_per_p) in w1
        let mut dc = alloc<u32>(max_c_per_p) in w1
        let mut doff = alloc<usize>(max_c_per_p) in w1
        let mut dl = alloc<u32>(max_c_per_p) in w1
        let mut dap = alloc<u16>(max_a_per_p) in w1
        let mut dbp = alloc<u64>(max_b_per_p) in w1
        let mut drp = alloc<u16>(max_r_per_p) in w1
        let mut dcur = alloc<usize>(5usize) in w1
        let mut s_arr = alloc<u16>(ARRAY_MAX_CARD) in w1
        let mut s_bit = alloc<u64>(BITSET_WORDS) in w1
        let mut s_run = alloc<u16>(4096usize) in w1
        let mut ser = alloc<u8>(6291456usize) in w1
        for p in 0usize..n_postings {
          let cbase: usize = p * max_c_per_p
          let abase: usize = p * max_a_per_p
          let bbase: usize = p * max_b_per_p
          let rbase: usize = p * max_r_per_p
          let nc: usize = raw_nc[p]
          p_raw_ser[p] = bitmap_serialized_size(raw_kd, raw_c, raw_l, cbase, nc) as u64
          let rc1: i32 = bitmap_run_optimize(
            raw_k, raw_kd, raw_c, raw_o, raw_l, cbase, nc, raw_ap, raw_bp, raw_rp,
            ok, okd, oc, oo, ol, oap, obp, orp, cur,
            s_arr, s_bit, s_run, ctz_lut
          )
          let slen: i64 = bitmap_serialize(ok, okd, oc, oo, ol, 0usize, cur[0usize], oap, obp, orp, ser, 0usize)
          let rc2: i32 = bitmap_deserialize(ser, 0usize, slen as usize, dk, dkd, dc, doff, dl, dap, dbp, drp, dcur)
          p_rc[p] = if rc1 != OK { rc1 } else if slen < 0i64 { ERR_CAPACITY } else { rc2 }
          p_opt_ser[p] = slen as u64
          p_ser_hash[p] = fnv1a_bytes(FNV_OFFSET, ser, 0usize, slen as usize)
          idx_cstart[p] = cbase
          let dnc: usize = dcur[0usize]
          idx_ncont[p] = dnc
          for i in 0usize..max_c_per_p {
            if i >= dnc { break }
            idx_k[cbase + i] = dk[i]
            idx_kd[cbase + i] = dkd[i]
            idx_c[cbase + i] = dc[i]
            idx_l[cbase + i] = dl[i]
            if dkd[i] == KIND_ARRAY {
              idx_o[cbase + i] = abase + doff[i]
            } else if dkd[i] == KIND_BITSET {
              idx_o[cbase + i] = bbase + doff[i]
            } else {
              idx_o[cbase + i] = rbase + doff[i]
            }
          }
          let dn_a: usize = dcur[1usize]
          for i in 0usize..max_a_per_p {
            if i >= dn_a { break }
            idx_ap[abase + i] = dap[i]
          }
          let dn_b: usize = dcur[2usize]
          for i in 0usize..max_b_per_p {
            if i >= dn_b { break }
            idx_bp[bbase + i] = dbp[i]
          }
          let dn_r: usize = dcur[3usize]
          for i in 0usize..max_r_per_p {
            if i >= dn_r { break }
            idx_rp[rbase + i] = drp[i]
          }
        }
      }
    } else {
      par for p in 0usize..n_postings {
        region wp {
          let mut ok = alloc<u16>(max_c_per_p) in wp
          let mut okd = alloc<u8>(max_c_per_p) in wp
          let mut oc = alloc<u32>(max_c_per_p) in wp
          let mut oo = alloc<usize>(max_c_per_p) in wp
          let mut ol = alloc<u32>(max_c_per_p) in wp
          let mut oap = alloc<u16>(max_a_per_p) in wp
          let mut obp = alloc<u64>(max_b_per_p) in wp
          let mut orp = alloc<u16>(max_r_per_p) in wp
          let mut cur = alloc<usize>(5usize) in wp
          let mut dk = alloc<u16>(max_c_per_p) in wp
          let mut dkd = alloc<u8>(max_c_per_p) in wp
          let mut dc = alloc<u32>(max_c_per_p) in wp
          let mut doff = alloc<usize>(max_c_per_p) in wp
          let mut dl = alloc<u32>(max_c_per_p) in wp
          let mut dap = alloc<u16>(max_a_per_p) in wp
          let mut dbp = alloc<u64>(max_b_per_p) in wp
          let mut drp = alloc<u16>(max_r_per_p) in wp
          let mut dcur = alloc<usize>(5usize) in wp
          let mut s_arr = alloc<u16>(ARRAY_MAX_CARD) in wp
          let mut s_bit = alloc<u64>(BITSET_WORDS) in wp
          let mut s_run = alloc<u16>(4096usize) in wp
          let mut ser = alloc<u8>(6291456usize) in wp
          let cbase: usize = p * max_c_per_p
          let abase: usize = p * max_a_per_p
          let bbase: usize = p * max_b_per_p
          let rbase: usize = p * max_r_per_p
          let nc: usize = raw_nc[p]
          p_raw_ser[p] = bitmap_serialized_size(raw_kd, raw_c, raw_l, cbase, nc) as u64
          let rc1: i32 = bitmap_run_optimize(
            raw_k, raw_kd, raw_c, raw_o, raw_l, cbase, nc, raw_ap, raw_bp, raw_rp,
            ok, okd, oc, oo, ol, oap, obp, orp, cur,
            s_arr, s_bit, s_run, ctz_lut
          )
          let slen: i64 = bitmap_serialize(ok, okd, oc, oo, ol, 0usize, cur[0usize], oap, obp, orp, ser, 0usize)
          let rc2: i32 = bitmap_deserialize(ser, 0usize, slen as usize, dk, dkd, dc, doff, dl, dap, dbp, drp, dcur)
          p_rc[p] = if rc1 != OK { rc1 } else if slen < 0i64 { ERR_CAPACITY } else { rc2 }
          p_opt_ser[p] = slen as u64
          p_ser_hash[p] = fnv1a_bytes(FNV_OFFSET, ser, 0usize, slen as usize)
          idx_cstart[p] = cbase
          let dnc: usize = dcur[0usize]
          idx_ncont[p] = dnc
          for i in 0usize..max_c_per_p {
            if i >= dnc { break }
            idx_k[cbase + i] = dk[i]
            idx_kd[cbase + i] = dkd[i]
            idx_c[cbase + i] = dc[i]
            idx_l[cbase + i] = dl[i]
            if dkd[i] == KIND_ARRAY {
              idx_o[cbase + i] = abase + doff[i]
            } else if dkd[i] == KIND_BITSET {
              idx_o[cbase + i] = bbase + doff[i]
            } else {
              idx_o[cbase + i] = rbase + doff[i]
            }
          }
          let dn_a: usize = dcur[1usize]
          for i in 0usize..max_a_per_p {
            if i >= dn_a { break }
            idx_ap[abase + i] = dap[i]
          }
          let dn_b: usize = dcur[2usize]
          for i in 0usize..max_b_per_p {
            if i >= dn_b { break }
            idx_bp[bbase + i] = dbp[i]
          }
          let dn_r: usize = dcur[3usize]
          for i in 0usize..max_r_per_p {
            if i >= dn_r { break }
            idx_rp[rbase + i] = drp[i]
          }
        }
      }
    }
    let t1: u64 = now_ns()

    // Verify all postings deserialized cleanly
    let mut tot_raw_ser: u64 = 0u64
    let mut tot_opt_ser: u64 = 0u64
    let mut ser_digest: u64 = FNV_OFFSET
    for p in 0usize..n_postings {
      if p_rc[p] != OK {
        stderr_str("phase_roaring bench: posting roundtrip failed\n")
        return 1i32
      }
      tot_raw_ser = tot_raw_ser + p_raw_ser[p]
      tot_opt_ser = tot_opt_ser + p_opt_ser[p]
      ser_digest = fnv1a_u64(ser_digest, p_ser_hash[p])
    }

    // --- Timed Phase 2: Multi-Posting Inverted-Index Queries ---
    let n_shards: usize = if jobs <= 1usize { 1usize } else { 64usize }
    let mut q_hashes = alloc<u64>(n_queries) in br

    let t2: u64 = now_ns()
    if jobs <= 1usize {
      region q1 {
        let mut ok = alloc<u16>(BENCH_MAX_KEYS) in q1
        let mut okd = alloc<u8>(BENCH_MAX_KEYS) in q1
        let mut oc = alloc<u32>(BENCH_MAX_KEYS) in q1
        let mut oo = alloc<usize>(BENCH_MAX_KEYS) in q1
        let mut ol = alloc<u32>(BENCH_MAX_KEYS) in q1
        let mut oa = alloc<u16>(2097152usize) in q1
        let mut ob = alloc<u64>(BENCH_MAX_KEYS * BITSET_WORDS) in q1
        let mut orun = alloc<u16>(65536usize) in q1
        let mut cur = alloc<usize>(5usize) in q1
        let mut s_arr = alloc<u16>(ARRAY_MAX_CARD) in q1
        let mut s_bit = alloc<u64>(BITSET_WORDS) in q1
        let mut s_run = alloc<u16>(4096usize) in q1
        for qi in 0usize..n_queries {
          q_hashes[qi] = exec_bench_query(
            qi, n_postings, idx_cstart, idx_ncont,
            idx_k, idx_kd, idx_c, idx_o, idx_l, idx_ap, idx_bp, idx_rp,
            ok, okd, oc, oo, ol, oa, ob, orun, cur,
            s_arr, s_bit, s_run, ctz_lut
          )
        }
      }
    } else {
      let q_per_sh: usize = (n_queries + n_shards - 1usize) / n_shards
      par for sh in 0usize..n_shards {
        region qs {
          let mut ok = alloc<u16>(BENCH_MAX_KEYS) in qs
          let mut okd = alloc<u8>(BENCH_MAX_KEYS) in qs
          let mut oc = alloc<u32>(BENCH_MAX_KEYS) in qs
          let mut oo = alloc<usize>(BENCH_MAX_KEYS) in qs
          let mut ol = alloc<u32>(BENCH_MAX_KEYS) in qs
          let mut oa = alloc<u16>(2097152usize) in qs
          let mut ob = alloc<u64>(BENCH_MAX_KEYS * BITSET_WORDS) in qs
          let mut orun = alloc<u16>(65536usize) in qs
          let mut cur = alloc<usize>(5usize) in qs
          let mut s_arr = alloc<u16>(ARRAY_MAX_CARD) in qs
          let mut s_bit = alloc<u64>(BITSET_WORDS) in qs
          let mut s_run = alloc<u16>(4096usize) in qs
          let qbase: usize = sh * q_per_sh
          for t in 0usize..q_per_sh {
            let qi: usize = qbase + t
            if qi >= n_queries { break }
            q_hashes[qbase + t] = exec_bench_query(
              qi, n_postings, idx_cstart, idx_ncont,
              idx_k, idx_kd, idx_c, idx_o, idx_l, idx_ap, idx_bp, idx_rp,
              ok, okd, oc, oo, ol, oa, ob, orun, cur,
              s_arr, s_bit, s_run, ctz_lut
            )
          }
        }
      }
    }
    let t3: u64 = now_ns()

    let mut q_digest: u64 = ser_digest
    for qi in 0usize..n_queries {
      if q_hashes[qi] == 0u64 {
        stderr_str("phase_roaring bench: query capacity exceeded\n")
        return 1i32
      }
      q_digest = fnv1a_u64(q_digest, q_hashes[qi])
    }

    let codec_ns: u64 = t1 - t0
    let query_ns: u64 = t3 - t2
    let total_ns: u64 = codec_ns + query_ns
    let raw_bitset_bytes: u64 = (n_postings as u64) * 12500000u64
    let ratio_x100: u64 = if tot_opt_ser > 0u64 { (raw_bitset_bytes * 100u64) / tot_opt_ser } else { 0u64 }

    stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;34;211;238m")
    stdout_str("BENCH OK"); stdout_esc(color, "[0m")
    stdout_str(" postings="); stdout_u64(n_postings as u64)
    stdout_str(" queries="); stdout_u64(n_queries as u64)
    stdout_str(" jobs="); stdout_u64(jobs as u64)
    stdout_str(" total_ms="); stdout_fixed2(total_ns / 10000u64)
    stdout_str(" codec_ms="); stdout_fixed2(codec_ns / 10000u64)
    stdout_str(" query_ms="); stdout_fixed2(query_ns / 10000u64)
    stdout_str(" raw_roar_B="); stdout_u64(tot_raw_ser)
    stdout_str(" opt_roar_B="); stdout_u64(tot_opt_ser)
    stdout_str(" vs_bitset="); stdout_fixed2(ratio_x100); stdout_str("x")
    stdout_str(" digest="); stdout_hex_u64(q_digest)
    stdout_str("\n")
    0i32
  }
}

// ============================================================================
// 11. CLI Commands & Entry Point
// ============================================================================

fn print_help(color: bool) -> () {
  stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;34;211;238m")
  stdout_str("phase_roaring"); stdout_esc(color, "[0m")
  stdout_str(" - Pure-Phase Portable Roaring Bitmap Codec & 100M-Bit Inverted Index\n")
  stdout_str("Usage:\n")
  stdout_str("  phase_roaring selftest [--no-color]\n")
  stdout_str("  phase_roaring gen <out.roar> [--mode mixed|sparse|dense|runs|empty] [--optimize] [--no-color]\n")
  stdout_str("  phase_roaring inspect <in.roar> [--no-color]\n")
  stdout_str("  phase_roaring optimize <in.roar> --out <out.roar> [--no-color]\n")
  stdout_str("  phase_roaring op <and|or|xor|andnot> <a.roar> <b.roar> --out <out.roar> [--optimize] [--no-color]\n")
  stdout_str("  phase_roaring bench [--postings 64] [--queries 1280] [--jobs 1] [--no-color]\n")
}

fn build_gen_bitmap(
  mode: i32,
  ok: &mut [u16], okd: &mut [u8], oc: &mut [u32], oo: &mut [usize], ol: &mut [u32],
  oa: &mut [u16], ob: &mut [u64], orun: &mut [u16], cur: &mut [usize]
) -> () {
  cur[0usize] = 0usize; cur[1usize] = 0usize; cur[2usize] = 0usize; cur[3usize] = 0usize
  if mode == 4i32 { return } // empty
  if mode == 1i32 || mode == 0i32 {
    // Key 0: Array of 120 values (0, 7, 14, ...)
    let ci: usize = cur[0usize]; let ap: usize = cur[1usize]
    ok[ci] = 0u16; okd[ci] = KIND_ARRAY; oc[ci] = 120u32; oo[ci] = ap; ol[ci] = 120u32
    for i in 0usize..120usize { oa[ap + i] = (i * 7usize) as u16 }
    cur[0usize] = ci + 1usize; cur[1usize] = ap + 120usize
  }
  if mode == 2i32 || mode == 0i32 {
    // Key 5: Bitset of 6000 values (every 5th bit)
    let ci: usize = cur[0usize]; let bp: usize = cur[2usize]
    zero_u64(ob, bp, BITSET_WORDS)
    for i in 0usize..6000usize {
      let v: usize = i * 5usize
      ob[bp + (v >> 6usize)] = ob[bp + (v >> 6usize)] | (1u64 << ((v & 63usize) as u64))
    }
    ok[ci] = 5u16; okd[ci] = KIND_BITSET; oc[ci] = 6000u32; oo[ci] = bp; ol[ci] = BITSET_WORDS as u32
    cur[0usize] = ci + 1usize; cur[2usize] = bp + BITSET_WORDS
  }
  if mode == 3i32 || mode == 0i32 {
    // Key 12: Bitset of 3 contiguous runs [100..2099], [10000..12999], [40000..41999] (card=7000)
    let ci: usize = cur[0usize]; let bp: usize = cur[2usize]
    zero_u64(ob, bp, BITSET_WORDS)
    bitset_set_range(ob, bp, 100usize, 2099usize)
    bitset_set_range(ob, bp, 10000usize, 12999usize)
    bitset_set_range(ob, bp, 40000usize, 41999usize)
    ok[ci] = 12u16; okd[ci] = KIND_BITSET; oc[ci] = 7000u32; oo[ci] = bp; ol[ci] = BITSET_WORDS as u32
    cur[0usize] = ci + 1usize; cur[2usize] = bp + BITSET_WORDS
  }
  if mode == 0i32 {
    // Key 65535: Array of 3 high-key values [0, 1000, 65535]
    let ci: usize = cur[0usize]; let ap: usize = cur[1usize]
    ok[ci] = 65535u16; okd[ci] = KIND_ARRAY; oc[ci] = 3u32; oo[ci] = ap; ol[ci] = 3u32
    oa[ap] = 0u16; oa[ap + 1usize] = 1000u16; oa[ap + 2usize] = 65535u16
    cur[0usize] = ci + 1usize; cur[1usize] = ap + 3usize
  }
  let _unused: usize = orun.len()
}

fn main() -> i32 {
  region mr {
    let argc: usize = cli_arg_count() as usize
    let mut tmp = alloc<u8>(4096usize) in mr
    let mut cmd = alloc<u8>(64usize) in mr
    let mut cmd_len: usize = 0usize
    let mut pos1 = alloc<u8>(4096usize) in mr
    let mut pos1_len: usize = 0usize
    let mut pos2 = alloc<u8>(4096usize) in mr
    let mut pos2_len: usize = 0usize
    let mut pos3 = alloc<u8>(4096usize) in mr
    let mut pos3_len: usize = 0usize
    let mut out_path = alloc<u8>(4096usize) in mr
    let mut out_len: usize = 0usize

    let mut color: bool = !has_no_color_env()
    let mut want_help: bool = false
    let mut want_opt: bool = false
    let mut gen_mode: i32 = 0i32
    let mut n_postings: usize = 64usize
    let mut n_queries: usize = 1280usize
    let mut jobs: usize = 1usize

    let mut ai: usize = 1usize
    while ai < argc {
      let n: usize = cli_arg_bytes(ai, tmp) as usize
      if arg_eq(tmp, n, "--help") || arg_eq(tmp, n, "-h") {
        want_help = true
      } else if arg_eq(tmp, n, "--no-color") {
        color = false
      } else if arg_eq(tmp, n, "--optimize") {
        want_opt = true
      } else if arg_eq(tmp, n, "--out") {
        if ai + 1usize >= argc { stderr_str("phase_roaring: --out requires a path\n"); return 2i32 }
        ai = ai + 1usize
        let vn: usize = cli_arg_bytes(ai, tmp) as usize
        if vn == 0usize || vn >= 4095usize { stderr_str("phase_roaring: invalid --out\n"); return 2i32 }
        copy_u8(out_path, 0usize, tmp, 0usize, vn)
        out_path[vn] = 0u8
        out_len = vn
      } else if arg_eq(tmp, n, "--mode") {
        if ai + 1usize >= argc { stderr_str("phase_roaring: --mode requires a value\n"); return 2i32 }
        ai = ai + 1usize
        let vn: usize = cli_arg_bytes(ai, tmp) as usize
        if arg_eq(tmp, vn, "mixed") { gen_mode = 0i32 }
        else if arg_eq(tmp, vn, "sparse") { gen_mode = 1i32 }
        else if arg_eq(tmp, vn, "dense") { gen_mode = 2i32 }
        else if arg_eq(tmp, vn, "runs") { gen_mode = 3i32 }
        else if arg_eq(tmp, vn, "empty") { gen_mode = 4i32 }
        else { stderr_str("phase_roaring: invalid --mode\n"); return 2i32 }
      } else if arg_eq(tmp, n, "--postings") {
        if ai + 1usize >= argc { stderr_str("phase_roaring: --postings requires a number\n"); return 2i32 }
        ai = ai + 1usize
        let vn: usize = cli_arg_bytes(ai, tmp) as usize
        let pv: i64 = parse_u64_arg(tmp, vn)
        if pv < 3i64 || pv > 128i64 { stderr_str("phase_roaring: invalid --postings\n"); return 2i32 }
        n_postings = pv as usize
      } else if arg_eq(tmp, n, "--queries") {
        if ai + 1usize >= argc { stderr_str("phase_roaring: --queries requires a number\n"); return 2i32 }
        ai = ai + 1usize
        let vn: usize = cli_arg_bytes(ai, tmp) as usize
        let pv: i64 = parse_u64_arg(tmp, vn)
        if pv < 1i64 || pv > 100000i64 { stderr_str("phase_roaring: invalid --queries\n"); return 2i32 }
        n_queries = pv as usize
      } else if arg_eq(tmp, n, "--jobs") {
        if ai + 1usize >= argc { stderr_str("phase_roaring: --jobs requires a number\n"); return 2i32 }
        ai = ai + 1usize
        let vn: usize = cli_arg_bytes(ai, tmp) as usize
        let pv: i64 = parse_u64_arg(tmp, vn)
        if pv < 1i64 { stderr_str("phase_roaring: invalid --jobs\n"); return 2i32 }
        jobs = pv as usize
      } else if n > 0usize && tmp[0usize] == 45u8 {
        stderr_str("phase_roaring: unknown flag\n")
        return 2i32
      } else if cmd_len == 0usize {
        if n > 63usize { stderr_str("phase_roaring: unknown command\n"); return 2i32 }
        copy_u8(cmd, 0usize, tmp, 0usize, n)
        cmd_len = n
      } else if pos1_len == 0usize {
        if n >= 4095usize { stderr_str("phase_roaring: arg too long\n"); return 2i32 }
        copy_u8(pos1, 0usize, tmp, 0usize, n)
        pos1[n] = 0u8
        pos1_len = n
      } else if pos2_len == 0usize {
        if n >= 4095usize { stderr_str("phase_roaring: arg too long\n"); return 2i32 }
        copy_u8(pos2, 0usize, tmp, 0usize, n)
        pos2[n] = 0u8
        pos2_len = n
      } else if pos3_len == 0usize {
        if n >= 4095usize { stderr_str("phase_roaring: arg too long\n"); return 2i32 }
        copy_u8(pos3, 0usize, tmp, 0usize, n)
        pos3[n] = 0u8
        pos3_len = n
      } else {
        stderr_str("phase_roaring: unexpected argument\n")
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
      return run_bench(n_postings, n_queries, jobs, color)
    }

    if arg_eq(cmd, cmd_len, "selftest-bad-exec") {
      region bt {
        let mut ctz_lut = alloc<u8>(64usize) in bt
        init_ctz_lut(ctz_lut)
        let mut cs = alloc<usize>(1usize) in bt
        let mut nc = alloc<usize>(1usize) in bt
        cs[0usize] = 0usize; nc[0usize] = 1usize
        let mut k = alloc<u16>(1usize) in bt
        let mut kd = alloc<u8>(1usize) in bt
        let mut c = alloc<u32>(1usize) in bt
        let mut o = alloc<usize>(1usize) in bt
        let mut l = alloc<u32>(1usize) in bt
        k[0usize] = 0u16; kd[0usize] = KIND_ARRAY; c[0usize] = 1u32; o[0usize] = 0usize; l[0usize] = 1u32
        let mut ap = alloc<u16>(1usize) in bt
        let mut bp = alloc<u64>(1usize) in bt
        let mut rp = alloc<u16>(1usize) in bt
        ap[0usize] = 42u16
        let mut ok_tiny = alloc<u16>(0usize) in bt
        let mut okd_t = alloc<u8>(1usize) in bt
        let mut oc_t = alloc<u32>(1usize) in bt
        let mut oo_t = alloc<usize>(1usize) in bt
        let mut ol_t = alloc<u32>(1usize) in bt
        let mut oa_t = alloc<u16>(1usize) in bt
        let mut ob_t = alloc<u64>(1usize) in bt
        let mut orun_t = alloc<u16>(1usize) in bt
        let mut cur_t = alloc<usize>(5usize) in bt
        let mut sa = alloc<u16>(ARRAY_MAX_CARD) in bt
        let mut sb = alloc<u64>(BITSET_WORDS) in bt
        let mut sr = alloc<u16>(16usize) in bt
        let _bad: u64 = exec_bench_query(
          0usize, 1usize, cs, nc, k, kd, c, o, l, ap, bp, rp,
          ok_tiny, okd_t, oc_t, oo_t, ol_t, oa_t, ob_t, orun_t, cur_t,
          sa, sb, sr, ctz_lut
        )
      }
      return 0i32
    }

    if arg_eq(cmd, cmd_len, "gen") {
      if pos1_len == 0usize { stderr_str("phase_roaring: gen requires <out.roar>\n"); return 2i32 }
      let mut ctz_lut = alloc<u8>(64usize) in mr
      init_ctz_lut(ctz_lut)
      let mut k1 = alloc<u16>(16usize) in mr
      let mut kd1 = alloc<u8>(16usize) in mr
      let mut c1 = alloc<u32>(16usize) in mr
      let mut o1 = alloc<usize>(16usize) in mr
      let mut l1 = alloc<u32>(16usize) in mr
      let mut ap1 = alloc<u16>(8192usize) in mr
      let mut bp1 = alloc<u64>(BITSET_WORDS * 4usize) in mr
      let mut rp1 = alloc<u16>(8192usize) in mr
      let mut cur1 = alloc<usize>(5usize) in mr
      build_gen_bitmap(gen_mode, k1, kd1, c1, o1, l1, ap1, bp1, rp1, cur1)

      let mut ser = alloc<u8>(65536usize) in mr
      let mut slen: i64 = 0i64
      if want_opt {
        let mut k2 = alloc<u16>(16usize) in mr
        let mut kd2 = alloc<u8>(16usize) in mr
        let mut c2 = alloc<u32>(16usize) in mr
        let mut o2 = alloc<usize>(16usize) in mr
        let mut l2 = alloc<u32>(16usize) in mr
        let mut ap2 = alloc<u16>(8192usize) in mr
        let mut bp2 = alloc<u64>(BITSET_WORDS * 4usize) in mr
        let mut rp2 = alloc<u16>(8192usize) in mr
        let mut cur2 = alloc<usize>(5usize) in mr
        let mut s_arr = alloc<u16>(ARRAY_MAX_CARD) in mr
        let mut s_bit = alloc<u64>(BITSET_WORDS) in mr
        let mut s_run = alloc<u16>(4096usize) in mr
        let _rc: i32 = bitmap_run_optimize(k1, kd1, c1, o1, l1, 0usize, cur1[0usize], ap1, bp1, rp1,
                                           k2, kd2, c2, o2, l2, ap2, bp2, rp2, cur2,
                                           s_arr, s_bit, s_run, ctz_lut)
        slen = bitmap_serialize(k2, kd2, c2, o2, l2, 0usize, cur2[0usize], ap2, bp2, rp2, ser, 0usize)
      } else {
        slen = bitmap_serialize(k1, kd1, c1, o1, l1, 0usize, cur1[0usize], ap1, bp1, rp1, ser, 0usize)
      }
      if slen < 0i64 || write_file_all(pos1, ser, slen as usize) != 0i32 {
        stderr_str("phase_roaring: write failed\n"); return 1i32
      }
      let fhash: u64 = fnv1a_bytes(FNV_OFFSET, ser, 0usize, slen as usize)
      stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;34;211;238m")
      stdout_str("GEN OK"); stdout_esc(color, "[0m")
      stdout_str(" bytes="); stdout_u64(slen as u64)
      stdout_str(" sha_fnv="); stdout_hex_u64(fhash)
      stdout_str("\n")
      return 0i32
    }

    if arg_eq(cmd, cmd_len, "inspect") || arg_eq(cmd, cmd_len, "optimize") {
      if pos1_len == 0usize { stderr_str("phase_roaring: missing <in.roar>\n"); return 2i32 }
      let is_opt: bool = arg_eq(cmd, cmd_len, "optimize")
      if is_opt && out_len == 0usize { stderr_str("phase_roaring: optimize requires --out <path>\n"); return 2i32 }
      let fsz_i: i64 = file_size_of(pos1)
      if fsz_i < 0i64 { stderr_str("phase_roaring: cannot open input file\n"); return 1i32 }
      let fsz: usize = fsz_i as usize
      let mut in_buf = alloc<u8>(if fsz == 0usize { 1usize } else { fsz }) in mr
      if fsz > 0usize {
        if read_file_exact(pos1, in_buf, fsz) < 0i64 { stderr_str("phase_roaring: read failed\n"); return 1i32 }
      }
      let mut ctz_lut = alloc<u8>(64usize) in mr
      init_ctz_lut(ctz_lut)
      let mut dk = alloc<u16>(4096usize) in mr
      let mut dkd = alloc<u8>(4096usize) in mr
      let mut dc = alloc<u32>(4096usize) in mr
      let mut doff = alloc<usize>(4096usize) in mr
      let mut dl = alloc<u32>(4096usize) in mr
      let mut dap = alloc<u16>(524288usize) in mr
      let mut dbp = alloc<u64>(2048usize * BITSET_WORDS) in mr
      let mut drp = alloc<u16>(524288usize) in mr
      let mut dcur = alloc<usize>(5usize) in mr
      let rc: i32 = bitmap_deserialize(in_buf, 0usize, fsz, dk, dkd, dc, doff, dl, dap, dbp, drp, dcur)
      if rc != OK {
        stderr_str("phase_roaring: invalid roaring file: ")
        stderr_str(err_name(rc))
        stderr_str("\n")
        return 3i32
      }
      let nc: usize = dcur[0usize]
      if is_opt {
        let mut k2 = alloc<u16>(4096usize) in mr
        let mut kd2 = alloc<u8>(4096usize) in mr
        let mut c2 = alloc<u32>(4096usize) in mr
        let mut o2 = alloc<usize>(4096usize) in mr
        let mut l2 = alloc<u32>(4096usize) in mr
        let mut ap2 = alloc<u16>(524288usize) in mr
        let mut bp2 = alloc<u64>(2048usize * BITSET_WORDS) in mr
        let mut rp2 = alloc<u16>(524288usize) in mr
        let mut cur2 = alloc<usize>(5usize) in mr
        let mut s_arr = alloc<u16>(ARRAY_MAX_CARD) in mr
        let mut s_bit = alloc<u64>(BITSET_WORDS) in mr
        let mut s_run = alloc<u16>(4096usize) in mr
        let rco: i32 = bitmap_run_optimize(dk, dkd, dc, doff, dl, 0usize, nc, dap, dbp, drp,
                                           k2, kd2, c2, o2, l2, ap2, bp2, rp2, cur2,
                                           s_arr, s_bit, s_run, ctz_lut)
        if rco != OK { stderr_str("phase_roaring: optimize capacity exceeded\n"); return 3i32 }
        let need: usize = bitmap_serialized_size(kd2, c2, l2, 0usize, cur2[0usize])
        let mut obuf = alloc<u8>(need + 16usize) in mr
        let slen: i64 = bitmap_serialize(k2, kd2, c2, o2, l2, 0usize, cur2[0usize], ap2, bp2, rp2, obuf, 0usize)
        if slen < 0i64 || write_file_all(out_path, obuf, slen as usize) != 0i32 {
          stderr_str("phase_roaring: write failed\n"); return 1i32
        }
        stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;34;211;238m")
        stdout_str("OPTIMIZE OK"); stdout_esc(color, "[0m")
        stdout_str(" in_bytes="); stdout_u64(fsz as u64)
        stdout_str(" out_bytes="); stdout_u64(slen as u64)
        stdout_str(" sha_fnv="); stdout_hex_u64(fnv1a_bytes(FNV_OFFSET, obuf, 0usize, slen as usize))
        stdout_str("\n")
        return 0i32
      }
      let mut n_arr: u64 = 0u64
      let mut n_bit: u64 = 0u64
      let mut n_run: u64 = 0u64
      for i in 0usize..nc {
        if dkd[i] == KIND_ARRAY { n_arr = n_arr + 1u64 }
        else if dkd[i] == KIND_BITSET { n_bit = n_bit + 1u64 }
        else { n_run = n_run + 1u64 }
      }
      let tot_c: u64 = bitmap_card(dc, 0usize, nc)
      let mn: i64 = bitmap_min(dk, dkd, doff, 0usize, nc, dap, dbp, drp, ctz_lut)
      let mx: i64 = bitmap_max(dk, dkd, doff, dl, 0usize, nc, dap, dbp, drp)
      let dig: u64 = bitmap_logical_digest(dk, dkd, dc, doff, dl, 0usize, nc, dap, dbp, drp, ctz_lut)
      stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;34;211;238m")
      stdout_str("INSPECT OK"); stdout_esc(color, "[0m")
      stdout_str(" cookie="); stdout_u64(dcur[4usize] as u64)
      stdout_str(" containers="); stdout_u64(nc as u64)
      stdout_str(" (arr="); stdout_u64(n_arr)
      stdout_str(" bit="); stdout_u64(n_bit)
      stdout_str(" run="); stdout_u64(n_run); stdout_str(")")
      stdout_str(" card="); stdout_u64(tot_c)
      stdout_str(" min="); if mn < 0i64 { stdout_str("none") } else { stdout_u64(mn as u64) }
      stdout_str(" max="); if mx < 0i64 { stdout_str("none") } else { stdout_u64(mx as u64) }
      stdout_str(" bytes="); stdout_u64(fsz as u64)
      stdout_str(" digest="); stdout_hex_u64(dig)
      stdout_str("\n")
      return 0i32
    }

    if arg_eq(cmd, cmd_len, "op") {
      if pos1_len == 0usize || pos2_len == 0usize || pos3_len == 0usize || out_len == 0usize {
        stderr_str("phase_roaring: op requires <and|or|xor|andnot> <a.roar> <b.roar> --out <out.roar>\n")
        return 2i32
      }
      let mut op_code: i32 = -1i32
      if arg_eq(pos1, pos1_len, "and") { op_code = OP_AND }
      else if arg_eq(pos1, pos1_len, "or") { op_code = OP_OR }
      else if arg_eq(pos1, pos1_len, "xor") { op_code = OP_XOR }
      else if arg_eq(pos1, pos1_len, "andnot") { op_code = OP_ANDNOT }
      else { stderr_str("phase_roaring: unknown op\n"); return 2i32 }

      let f1_i: i64 = file_size_of(pos2)
      let f2_i: i64 = file_size_of(pos3)
      if f1_i < 0i64 || f2_i < 0i64 { stderr_str("phase_roaring: cannot open input file\n"); return 1i32 }
      let f1: usize = f1_i as usize
      let f2: usize = f2_i as usize
      let mut b1 = alloc<u8>(if f1 == 0usize { 1usize } else { f1 }) in mr
      let mut b2 = alloc<u8>(if f2 == 0usize { 1usize } else { f2 }) in mr
      if f1 > 0usize && read_file_exact(pos2, b1, f1) < 0i64 { stderr_str("phase_roaring: read failed\n"); return 1i32 }
      if f2 > 0usize && read_file_exact(pos3, b2, f2) < 0i64 { stderr_str("phase_roaring: read failed\n"); return 1i32 }

      let mut ctz_lut = alloc<u8>(64usize) in mr
      init_ctz_lut(ctz_lut)
      let mut k1 = alloc<u16>(4096usize) in mr; let mut kd1 = alloc<u8>(4096usize) in mr
      let mut c1 = alloc<u32>(4096usize) in mr; let mut o1 = alloc<usize>(4096usize) in mr; let mut l1 = alloc<u32>(4096usize) in mr
      let mut ap1 = alloc<u16>(262144usize) in mr; let mut bp1 = alloc<u64>(1024usize * BITSET_WORDS) in mr; let mut rp1 = alloc<u16>(262144usize) in mr
      let mut cur1 = alloc<usize>(5usize) in mr
      let rc1: i32 = bitmap_deserialize(b1, 0usize, f1, k1, kd1, c1, o1, l1, ap1, bp1, rp1, cur1)
      if rc1 != OK { stderr_str("phase_roaring: invalid input A\n"); return 3i32 }

      let mut k2 = alloc<u16>(4096usize) in mr; let mut kd2 = alloc<u8>(4096usize) in mr
      let mut c2 = alloc<u32>(4096usize) in mr; let mut o2 = alloc<usize>(4096usize) in mr; let mut l2 = alloc<u32>(4096usize) in mr
      let mut ap2 = alloc<u16>(262144usize) in mr; let mut bp2 = alloc<u64>(1024usize * BITSET_WORDS) in mr; let mut rp2 = alloc<u16>(262144usize) in mr
      let mut cur2 = alloc<usize>(5usize) in mr
      let rc2: i32 = bitmap_deserialize(b2, 0usize, f2, k2, kd2, c2, o2, l2, ap2, bp2, rp2, cur2)
      if rc2 != OK { stderr_str("phase_roaring: invalid input B\n"); return 3i32 }

      let mut ok = alloc<u16>(4096usize) in mr; let mut okd = alloc<u8>(4096usize) in mr
      let mut oc = alloc<u32>(4096usize) in mr; let mut oo = alloc<usize>(4096usize) in mr; let mut ol = alloc<u32>(4096usize) in mr
      let mut oap = alloc<u16>(262144usize) in mr; let mut obp = alloc<u64>(1024usize * BITSET_WORDS) in mr; let mut orp = alloc<u16>(262144usize) in mr
      let mut ocur = alloc<usize>(5usize) in mr
      let mut s_arr = alloc<u16>(ARRAY_MAX_CARD) in mr; let mut s_bit = alloc<u64>(BITSET_WORDS) in mr; let mut s_run = alloc<u16>(4096usize) in mr

      let rcop: i32 = bitmap_op(
        op_code, k1, kd1, c1, o1, l1, 0usize, cur1[0usize], ap1, bp1, rp1,
        k2, kd2, c2, o2, l2, 0usize, cur2[0usize], ap2, bp2, rp2,
        ok, okd, oc, oo, ol, oap, obp, orp, ocur, s_arr, s_bit, s_run, ctz_lut
      )
      if rcop != OK { stderr_str("phase_roaring: op capacity exceeded\n"); return 3i32 }

      if want_opt {
        let rco: i32 = bitmap_run_optimize(
          ok, okd, oc, oo, ol, 0usize, ocur[0usize], oap, obp, orp,
          k1, kd1, c1, o1, l1, ap1, bp1, rp1, cur1, s_arr, s_bit, s_run, ctz_lut
        )
        if rco != OK { stderr_str("phase_roaring: optimize capacity exceeded\n"); return 3i32 }
        let need: usize = bitmap_serialized_size(kd1, c1, l1, 0usize, cur1[0usize])
        let mut obuf = alloc<u8>(need + 16usize) in mr
        let slen: i64 = bitmap_serialize(k1, kd1, c1, o1, l1, 0usize, cur1[0usize], ap1, bp1, rp1, obuf, 0usize)
        if slen < 0i64 || write_file_all(out_path, obuf, slen as usize) != 0i32 {
          stderr_str("phase_roaring: write failed\n"); return 1i32
        }
        stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;34;211;238m")
        stdout_str("OP OK"); stdout_esc(color, "[0m")
        stdout_str(" card="); stdout_u64(bitmap_card(c1, 0usize, cur1[0usize]))
        stdout_str(" bytes="); stdout_u64(slen as u64)
        stdout_str(" digest="); stdout_hex_u64(bitmap_logical_digest(k1, kd1, c1, o1, l1, 0usize, cur1[0usize], ap1, bp1, rp1, ctz_lut))
        stdout_str("\n")
        return 0i32
      }

      let need: usize = bitmap_serialized_size(okd, oc, ol, 0usize, ocur[0usize])
      let mut obuf = alloc<u8>(need + 16usize) in mr
      let slen: i64 = bitmap_serialize(ok, okd, oc, oo, ol, 0usize, ocur[0usize], oap, obp, orp, obuf, 0usize)
      if slen < 0i64 || write_file_all(out_path, obuf, slen as usize) != 0i32 {
        stderr_str("phase_roaring: write failed\n"); return 1i32
      }
      stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;34;211;238m")
      stdout_str("OP OK"); stdout_esc(color, "[0m")
      stdout_str(" card="); stdout_u64(bitmap_card(oc, 0usize, ocur[0usize]))
      stdout_str(" bytes="); stdout_u64(slen as u64)
      stdout_str(" digest="); stdout_hex_u64(bitmap_logical_digest(ok, okd, oc, oo, ol, 0usize, ocur[0usize], oap, obp, orp, ctz_lut))
      stdout_str("\n")
      return 0i32
    }

    stderr_str("phase_roaring: unknown command\n")
    2i32
  }
}
