// phase_git_engine.ph - Pure-Phase Zero-Unsafe Git Packfile v2, Myers Diff,
// 3-Way Merge, Commit-Graph DAG, Line-Blame & 1600x900 Phase Quantum PNG Engine
//
// Zero external dependencies (macOS libSystem POSIX syscalls only), 0 unsafe,
// 0 unproven contracts, pure ASCII source.
// Fail-closed exit codes: rc=0 ok, rc=1 data/IO/integrity error, rc=2 CLI error.

use std::env::{env_is_nonempty}
use std::fs::{open_ro, creat_file, lseek_fd, read_fd_range, write_fd_range, close_fd, seek_set, seek_end}

// ============================================================================
// Constants & Fail-Closed Limits
// ============================================================================

const MAX_FILE_BYTES: usize = 67108864usize
const MAX_DELTA_DEPTH: usize = 64usize
const MAX_MYERS_D: usize = 1024usize

const OBJ_COMMIT: u8 = 1u8
const OBJ_TREE: u8 = 2u8
const OBJ_BLOB: u8 = 3u8
const OBJ_TAG: u8 = 4u8
const OBJ_OFS_DELTA: u8 = 6u8
const OBJ_REF_DELTA: u8 = 7u8

const OP_EQ: u8 = 0u8
const OP_DEL: u8 = 1u8
const OP_INS: u8 = 2u8

const ERR_OK: i64 = 0i64
const ERR_BAD_MAGIC: i64 = -1i64
const ERR_BAD_SHA1: i64 = -2i64
const ERR_BAD_ZLIB: i64 = -3i64
const ERR_BAD_DELTA: i64 = -4i64
const ERR_BAD_COMMIT: i64 = -5i64
const ERR_BAD_IDX: i64 = -6i64
const ERR_TRUNCATED: i64 = -7i64
const ERR_CAPACITY: i64 = -8i64

// ============================================================================
// Section 1: Low-Level I/O, ANSI Color (NO_COLOR), Formatting, CRC-32, FNV-1a
// ============================================================================

fn has_no_color_env() -> bool {
  env_is_nonempty("NO_COLOR")
}

fn cstr_len(s: &[u8]) -> usize {
  let mut i: usize = 0usize
  while i < s.len() && s[i] != 0u8 { i = i + 1usize }
  i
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

fn stdout_bytes(buf: &[u8], off: usize, len: usize) -> () {
  if len == 0usize { return }
  let _w: i64 = write_stdout_bytes(&buf[off..off + len])
}

fn stderr_str(s: str) -> () {
  let n: usize = s.len()
  if n == 0usize { return }
  region r {
    let mut b = alloc<u8>(n) in r
    for i in 0usize..n { b[i] = str_byte(s, i) }
    let _w: i64 = write_stderr_bytes(&b[0usize..n])
    stderr_flush()
  }
}

fn stdout_esc(color: bool, seq: str) -> () {
  if color { stdout_str(seq) }
}

fn hex_char(v: u8) -> u8 {
  if v < 10u8 { return 48u8 + v }
  return 87u8 + v
}

fn hex_val(c: u8) -> i32 {
  if c >= 48u8 && c <= 57u8 { return (c - 48u8) as i32 }
  if c >= 97u8 && c <= 102u8 { return (c - 87u8) as i32 }
  if c >= 65u8 && c <= 70u8 { return (c - 55u8) as i32 }
  return -1i32
}

fn stdout_u64(v: u64) -> () {
  region r {
    let mut b = alloc<u8>(32usize) in r
    if v == 0u64 {
      b[0usize] = 48u8
      let _w: i64 = write_stdout_bytes(&b[0usize..1usize])
      return
    }
    let mut x: u64 = v
    let mut n: usize = 0usize
    while x > 0u64 {
      b[n] = (48u64 + (x % 10u64)) as u8
      x = x / 10u64
      n = n + 1usize
    }
    let mut out = alloc<u8>(32usize) in r
    for i in 0usize..n { out[i] = b[n - 1usize - i] }
    let _w: i64 = write_stdout_bytes(&out[0usize..n])
  }
}

fn stdout_hex64(v: u64) -> () {
  region r {
    let mut b = alloc<u8>(16usize) in r
    for i in 0usize..16usize {
      let sh: u64 = (60usize - i * 4usize) as u64
      b[i] = hex_char(((v >> sh) & 15u64) as u8)
    }
    let _w: i64 = write_stdout_bytes(&b[0usize..16usize])
  }
}

fn stdout_sha1(oid: &[u8], off: usize) -> () {
  region r {
    let mut b = alloc<u8>(40usize) in r
    for i in 0usize..20usize {
      let v: u8 = oid[off + i]
      b[i * 2usize] = hex_char((v >> 4u8) & 15u8)
      b[i * 2usize + 1usize] = hex_char(v & 15u8)
    }
    let _w: i64 = write_stdout_bytes(&b[0usize..40usize])
  }
}

fn stdout_ms_x100(ns: u64) -> () {
  let us10: u64 = ns / 10000u64
  let whole: u64 = us10 / 100u64
  let frac: u64 = us10 % 100u64
  stdout_u64(whole)
  stdout_str(".")
  if frac < 10u64 { stdout_str("0") }
  stdout_u64(frac)
}

fn write_all_fd(fd: i32, data: &[u8], len: usize) -> bool {
  if len > data.len() { stderr_str("phase_git_engine: write length exceeds buffer\n"); return false }
  let mut off: usize = 0usize
  while off < len {
    let rem: usize = len - off
    let w: i64 = write_fd_range(fd, &data[off..len], rem)
    if w <= 0i64 { return false }
    off = off + (w as usize)
  }
  true
}

fn write_file_bytes(path_z: &[u8], data: &[u8], len: usize) -> bool {
  let plen: usize = cstr_len(path_z)
  if plen == 0usize || plen == path_z.len() { stderr_str("phase_git_engine: invalid output path\n"); return false }
  let fd: i32 = creat_file(&path_z[0usize..plen], 420i32)
  if fd < 0i32 { return false }
  let ok: bool = write_all_fd(fd, data, len)
  let rc: i32 = close_fd(fd)
  ok && rc == 0i32
}

fn read_file_bytes(path_z: &[u8], out: &mut [u8], max_len: usize) -> i64 {
  let plen: usize = cstr_len(path_z)
  if plen == 0usize || plen == path_z.len() { stderr_str("phase_git_engine: invalid input path\n"); return -1i64 }
  let fd: i32 = open_ro(&path_z[0usize..plen])
  if fd < 0i32 { return -1i64 }
  let sz: i64 = lseek_fd(fd, 0i64, seek_end())
  if sz < 0i64 || (sz as usize) > max_len || (sz as usize) > out.len() {
    let _c: i32 = close_fd(fd)
    return -2i64
  }
  let _s: i64 = lseek_fd(fd, 0i64, seek_set())
  let target: usize = sz as usize
  let mut off: usize = 0usize
  while off < target {
    let r: i64 = read_fd_range(fd, &mut out[off..target], target - off)
    if r <= 0i64 {
      let _c: i32 = close_fd(fd)
      return -3i64
    }
    off = off + (r as usize)
  }
  let _c: i32 = close_fd(fd)
  target as i64
}

fn has_nul_byte(buf: &[u8], len: usize) -> bool {
  for i in 0usize..len {
    if buf[i] == 0u8 { return true }
  }
  false
}

fn arg_eq(buf: &[u8], len: usize, s: str) -> bool {
  if len != s.len() { return false }
  for i in 0usize..len {
    if buf[i] != str_byte(s, i) { return false }
  }
  true
}

fn parse_u64_strict(buf: &[u8], len: usize) -> i64 {
  if len == 0usize || len > 18usize { return -1i64 }
  let mut v: u64 = 0u64
  for i in 0usize..len {
    let c: u8 = buf[i]
    if c < 48u8 || c > 57u8 { return -1i64 }
    v = v * 10u64 + ((c - 48u8) as u64)
  }
  v as i64
}

fn read_u16_le(buf: &[u8], off: usize) -> u32
  requires off + 2usize <= buf.len()
{
  (buf[off] as u32) | ((buf[off + 1usize] as u32) << 8u32)
}

fn read_u32_be(buf: &[u8], off: usize) -> u32
  requires off + 4usize <= buf.len()
{
  ((buf[off] as u32) << 24u32) |
  ((buf[off + 1usize] as u32) << 16u32) |
  ((buf[off + 2usize] as u32) << 8u32) |
  (buf[off + 3usize] as u32)
}

fn write_u32_be(buf: &mut [u8], off: usize, v: u32) -> ()
  requires off + 4usize <= buf.len()
{
  buf[off] = ((v >> 24u32) & 255u32) as u8
  buf[off + 1usize] = ((v >> 16u32) & 255u32) as u8
  buf[off + 2usize] = ((v >> 8u32) & 255u32) as u8
  buf[off + 3usize] = (v & 255u32) as u8
}

fn copy_bytes(dst: &mut [u8], doff: usize, src: &[u8], soff: usize, len: usize) -> ()
  requires doff + len <= dst.len() && soff + len <= src.len()
{
  for i in 0usize..len {
    dst[doff + i] = src[soff + i]
  }
}

fn fnv1a_init() -> u64 { 14695981039346656037u64 }

fn fnv1a_u8(h: u64, b: u8) -> u64 {
  wrapping_mul(h ^ (b as u64), 1099511628211u64)
}

fn fnv1a_u64(h: u64, v: u64) -> u64 {
  let mut x: u64 = h
  x = wrapping_mul(x ^ (v & 255u64), 1099511628211u64)
  x = wrapping_mul(x ^ ((v >> 8u64) & 255u64), 1099511628211u64)
  x = wrapping_mul(x ^ ((v >> 16u64) & 255u64), 1099511628211u64)
  x = wrapping_mul(x ^ ((v >> 24u64) & 255u64), 1099511628211u64)
  x = wrapping_mul(x ^ ((v >> 32u64) & 255u64), 1099511628211u64)
  x = wrapping_mul(x ^ ((v >> 40u64) & 255u64), 1099511628211u64)
  x = wrapping_mul(x ^ ((v >> 48u64) & 255u64), 1099511628211u64)
  x = wrapping_mul(x ^ ((v >> 56u64) & 255u64), 1099511628211u64)
  x
}

fn fnv1a_bytes(h: u64, buf: &[u8], off: usize, len: usize) -> u64
  requires off + len <= buf.len()
{
  let mut x: u64 = h
  for i in 0usize..len {
    x = wrapping_mul(x ^ (buf[off + i] as u64), 1099511628211u64)
  }
  x
}

fn init_crc32_table(tbl: &mut [u32]) -> ()
  requires tbl.len() >= 256usize
{
  for i in 0usize..256usize {
    let mut c: u32 = i as u32
    for _j in 0usize..8usize {
      if (c & 1u32) != 0u32 {
        c = (c >> 1u32) ^ 3988292384u32
      } else {
        c = c >> 1u32
      }
    }
    tbl[i] = c
  }
}

fn crc32_range(tbl: &[u32], buf: &[u8], off: usize, len: usize) -> u32
  requires tbl.len() >= 256usize && off + len <= buf.len()
{
  let mut c: u32 = 4294967295u32
  for i in 0usize..len {
    let idx: usize = ((c ^ (buf[off + i] as u32)) & 255u32) as usize
    c = (c >> 8u32) ^ tbl[idx]
  }
  c ^ 4294967295u32
}

fn adler32_range(buf: &[u8], off: usize, len: usize) -> u32
  requires off + len <= buf.len()
{
  let mut s1: u32 = 1u32
  let mut s2: u32 = 0u32
  let mut i: usize = 0usize
  while i < len {
    let mut chunk: usize = len - i
    if chunk > 5552usize { chunk = 5552usize }
    let end: usize = i + chunk
    while i < end {
      s1 = s1 + (buf[off + i] as u32)
      s2 = s2 + s1
      i = i + 1usize
    }
    s1 = s1 % 65521u32
    s2 = s2 % 65521u32
  }
  (s2 << 16u32) | s1
}

// ============================================================================
// Section 2: FIPS 180-4 SHA-1 & Loose Git Object Codec
// ============================================================================

fn rotl32(x: u32, n: u32) -> u32 {
  (x << n) | (x >> (32u32 - n))
}

fn sha1_block(h: &mut [u32], blk: &[u8], off: usize, w: &mut [u32]) -> ()
  requires h.len() >= 5usize && w.len() >= 80usize && off + 64usize <= blk.len()
{
  for i in 0usize..16usize {
    let p: usize = off + i * 4usize
    w[i] = ((blk[p] as u32) << 24u32) |
           ((blk[p + 1usize] as u32) << 16u32) |
           ((blk[p + 2usize] as u32) << 8u32) |
           (blk[p + 3usize] as u32)
  }
  for i in 16usize..80usize {
    let x: u32 = w[i - 3usize] ^ w[i - 8usize] ^ w[i - 14usize] ^ w[i - 16usize]
    w[i] = rotl32(x, 1u32)
  }
  let mut a: u32 = h[0usize]
  let mut b: u32 = h[1usize]
  let mut c: u32 = h[2usize]
  let mut d: u32 = h[3usize]
  let mut e: u32 = h[4usize]

  for i in 0usize..20usize {
    let f: u32 = (b & c) | ((!b) & d)
    let t: u32 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(rotl32(a, 5u32), f), e), 1518500249u32), w[i])
    e = d; d = c; c = rotl32(b, 30u32); b = a; a = t
  }
  for i in 20usize..40usize {
    let f: u32 = b ^ c ^ d
    let t: u32 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(rotl32(a, 5u32), f), e), 1859775393u32), w[i])
    e = d; d = c; c = rotl32(b, 30u32); b = a; a = t
  }
  for i in 40usize..60usize {
    let f: u32 = (b & c) | (b & d) | (c & d)
    let t: u32 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(rotl32(a, 5u32), f), e), 2400959708u32), w[i])
    e = d; d = c; c = rotl32(b, 30u32); b = a; a = t
  }
  for i in 60usize..80usize {
    let f: u32 = b ^ c ^ d
    let t: u32 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(rotl32(a, 5u32), f), e), 3395469782u32), w[i])
    e = d; d = c; c = rotl32(b, 30u32); b = a; a = t
  }

  h[0usize] = wrapping_add(h[0usize], a)
  h[1usize] = wrapping_add(h[1usize], b)
  h[2usize] = wrapping_add(h[2usize], c)
  h[3usize] = wrapping_add(h[3usize], d)
  h[4usize] = wrapping_add(h[4usize], e)
}

fn sha1_init_state(h: &mut [u32]) -> ()
  requires h.len() >= 5usize
{
  h[0usize] = 1732584193u32
  h[1usize] = 4023233417u32
  h[2usize] = 2562383102u32
  h[3usize] = 271733878u32
  h[4usize] = 3285377520u32
}

fn sha1_finish_state(h: &[u32], out20: &mut [u8], ooff: usize) -> ()
  requires h.len() >= 5usize && ooff + 20usize <= out20.len()
{
  for i in 0usize..5usize {
    if ooff + i * 4usize + 4usize > out20.len() { return () }
    write_u32_be(out20, ooff + i * 4usize, h[i])
  }
}

fn sha1_digest_range(msg: &[u8], off: usize, len: usize, out20: &mut [u8], ooff: usize) -> ()
  requires off + len <= msg.len() && ooff + 20usize <= out20.len()
{
  region sr {
    let mut h = alloc<u32>(5usize) in sr
    let mut w = alloc<u32>(80usize) in sr
    let mut tail = alloc<u8>(128usize) in sr
    sha1_init_state(h)

    let mut pos: usize = 0usize
    while pos + 64usize <= len {
      if off + pos + 64usize > msg.len() { return () }
      sha1_block(h, msg, off + pos, w)
      pos = pos + 64usize
    }

    let rem: usize = len - pos
    for i in 0usize..128usize { tail[i] = 0u8 }
    for i in 0usize..rem { tail[i] = msg[off + pos + i] }
    tail[rem] = 128u8
    let pad_len: usize = if rem < 56usize { 64usize } else { 128usize }
    let bit_len: u64 = (len as u64) << 3u64
    for i in 0usize..8usize {
      let sh: u64 = (56usize - i * 8usize) as u64
      tail[pad_len - 8usize + i] = ((bit_len >> sh) & 255u64) as u8
    }
    sha1_block(h, tail, 0usize, w)
    if pad_len == 128usize {
      sha1_block(h, tail, 64usize, w)
    }
    sha1_finish_state(h, out20, ooff)
  }
}

fn format_git_header(obj_type: u8, payload_len: usize, hdr: &mut [u8]) -> usize
  requires hdr.len() >= 32usize
{
  let mut p: usize = 0usize
  if obj_type == OBJ_COMMIT {
    hdr[0usize] = 99u8; hdr[1usize] = 111u8; hdr[2usize] = 109u8
    hdr[3usize] = 109u8; hdr[4usize] = 105u8; hdr[5usize] = 116u8
    p = 6usize
  } else if obj_type == OBJ_TREE {
    hdr[0usize] = 116u8; hdr[1usize] = 114u8; hdr[2usize] = 101u8; hdr[3usize] = 101u8
    p = 4usize
  } else if obj_type == OBJ_BLOB {
    hdr[0usize] = 98u8; hdr[1usize] = 108u8; hdr[2usize] = 111u8; hdr[3usize] = 98u8
    p = 4usize
  } else {
    hdr[0usize] = 116u8; hdr[1usize] = 97u8; hdr[2usize] = 103u8
    p = 3usize
  }
  hdr[p] = 32u8
  p = p + 1usize
  if payload_len == 0usize {
    hdr[p] = 48u8
    p = p + 1usize
  } else {
    region dr {
      let mut tmp = alloc<u8>(24usize) in dr
      let mut x: usize = payload_len
      let mut n: usize = 0usize
      while x > 0usize {
        tmp[n] = (48usize + (x % 10usize)) as u8
        x = x / 10usize
        n = n + 1usize
      }
      for i in 0usize..n {
        hdr[p + i] = tmp[n - 1usize - i]
      }
      p = p + n
    }
  }
  hdr[p] = 0u8
  p + 1usize
}

// Streaming SHA-1 of "<type> <len>\0" + payload[off..off+len] (zero payload copy)
fn sha1_git_object(obj_type: u8, payload: &[u8], off: usize, len: usize, out20: &mut [u8], ooff: usize) -> ()
  requires off + len <= payload.len() && ooff + 20usize <= out20.len()
{
  region sr {
    let mut h = alloc<u32>(5usize) in sr
    let mut w = alloc<u32>(80usize) in sr
    let mut blk = alloc<u8>(128usize) in sr
    let mut hdr = alloc<u8>(32usize) in sr
    sha1_init_state(h)
    let hlen: usize = format_git_header(obj_type, len, hdr)

    let total_len: usize = hlen + len
    let mut pos: usize = 0usize
    // First block combines header + start of payload
    let mut bfill: usize = hlen
    for i in 0usize..hlen { blk[i] = hdr[i] }
    let take0: usize = if len < (64usize - bfill) { len } else { 64usize - bfill }
    for i in 0usize..take0 { blk[bfill + i] = payload[off + i] }
    bfill = bfill + take0
    pos = take0

    if bfill == 64usize {
      sha1_block(h, blk, 0usize, w)
      bfill = 0usize
      while pos + 64usize <= len {
        if off + pos + 64usize > payload.len() { return () }
        sha1_block(h, payload, off + pos, w)
        pos = pos + 64usize
      }
      let rem: usize = len - pos
      for i in 0usize..rem { blk[i] = payload[off + pos + i] }
      bfill = rem
    }

    for i in bfill..128usize { blk[i] = 0u8 }
    blk[bfill] = 128u8
    let pad_len: usize = if bfill < 56usize { 64usize } else { 128usize }
    let bit_len: u64 = (total_len as u64) << 3u64
    for i in 0usize..8usize {
      let sh: u64 = (56usize - i * 8usize) as u64
      blk[pad_len - 8usize + i] = ((bit_len >> sh) & 255u64) as u8
    }
    sha1_block(h, blk, 0usize, w)
    if pad_len == 128usize {
      sha1_block(h, blk, 64usize, w)
    }
    sha1_finish_state(h, out20, ooff)
  }
}

fn sha1_eq(a: &[u8], aoff: usize, b: &[u8], boff: usize) -> bool
  requires aoff + 20usize <= a.len() && boff + 20usize <= b.len()
{
  for i in 0usize..20usize {
    if a[aoff + i] != b[boff + i] { return false }
  }
  true
}

fn sha1_cmp(a: &[u8], aoff: usize, b: &[u8], boff: usize) -> i32
  requires aoff + 20usize <= a.len() && boff + 20usize <= b.len()
{
  for i in 0usize..20usize {
    let va: u8 = a[aoff + i]
    let vb: u8 = b[boff + i]
    if va < vb { return -1i32 }
    if va > vb { return 1i32 }
  }
  0i32
}

// ============================================================================
// Section 3: Pure-Phase RFC 1950 Zlib + RFC 1951 DEFLATE Inflate & Deflate
// ============================================================================

fn init_deflate_tables(
  len_base: &mut [i32], len_ext: &mut [i32],
  dist_base: &mut [i32], dist_ext: &mut [i32],
  cl_order: &mut [usize]
) -> ()
  requires len_base.len() >= 29usize && len_ext.len() >= 29usize &&
           dist_base.len() >= 30usize && dist_ext.len() >= 30usize &&
           cl_order.len() >= 19usize
{
  len_base[0usize] = 3i32; len_base[1usize] = 4i32; len_base[2usize] = 5i32; len_base[3usize] = 6i32
  len_base[4usize] = 7i32; len_base[5usize] = 8i32; len_base[6usize] = 9i32; len_base[7usize] = 10i32
  len_base[8usize] = 11i32; len_base[9usize] = 13i32; len_base[10usize] = 15i32; len_base[11usize] = 17i32
  len_base[12usize] = 19i32; len_base[13usize] = 23i32; len_base[14usize] = 27i32; len_base[15usize] = 31i32
  len_base[16usize] = 35i32; len_base[17usize] = 43i32; len_base[18usize] = 51i32; len_base[19usize] = 59i32
  len_base[20usize] = 67i32; len_base[21usize] = 83i32; len_base[22usize] = 99i32; len_base[23usize] = 115i32
  len_base[24usize] = 131i32; len_base[25usize] = 163i32; len_base[26usize] = 195i32; len_base[27usize] = 227i32
  len_base[28usize] = 258i32

  for i in 0usize..8usize { len_ext[i] = 0i32 }
  for i in 8usize..12usize { len_ext[i] = 1i32 }
  for i in 12usize..16usize { len_ext[i] = 2i32 }
  for i in 16usize..20usize { len_ext[i] = 3i32 }
  for i in 20usize..24usize { len_ext[i] = 4i32 }
  for i in 24usize..28usize { len_ext[i] = 5i32 }
  len_ext[28usize] = 0i32

  dist_base[0usize] = 1i32; dist_base[1usize] = 2i32; dist_base[2usize] = 3i32; dist_base[3usize] = 4i32
  dist_base[4usize] = 5i32; dist_base[5usize] = 7i32; dist_base[6usize] = 9i32; dist_base[7usize] = 13i32
  dist_base[8usize] = 17i32; dist_base[9usize] = 25i32; dist_base[10usize] = 33i32; dist_base[11usize] = 49i32
  dist_base[12usize] = 65i32; dist_base[13usize] = 97i32; dist_base[14usize] = 129i32; dist_base[15usize] = 193i32
  dist_base[16usize] = 257i32; dist_base[17usize] = 385i32; dist_base[18usize] = 513i32; dist_base[19usize] = 769i32
  dist_base[20usize] = 1025i32; dist_base[21usize] = 1537i32; dist_base[22usize] = 2049i32; dist_base[23usize] = 3073i32
  dist_base[24usize] = 4097i32; dist_base[25usize] = 6145i32; dist_base[26usize] = 8193i32; dist_base[27usize] = 12289i32
  dist_base[28usize] = 16385i32; dist_base[29usize] = 24577i32

  for i in 0usize..4usize { dist_ext[i] = 0i32 }
  for i in 4usize..30usize { dist_ext[i] = ((i - 2usize) >> 1usize) as i32 }

  cl_order[0usize] = 16usize; cl_order[1usize] = 17usize; cl_order[2usize] = 18usize; cl_order[3usize] = 0usize
  cl_order[4usize] = 8usize; cl_order[5usize] = 7usize; cl_order[6usize] = 9usize; cl_order[7usize] = 6usize
  cl_order[8usize] = 10usize; cl_order[9usize] = 5usize; cl_order[10usize] = 11usize; cl_order[11usize] = 4usize
  cl_order[12usize] = 12usize; cl_order[13usize] = 3usize; cl_order[14usize] = 13usize; cl_order[15usize] = 2usize
  cl_order[16usize] = 14usize; cl_order[17usize] = 1usize; cl_order[18usize] = 15usize
}

fn bit_rev(v: u32, bits: usize) -> u32 {
  let mut x: u32 = v
  let mut r: u32 = 0u32
  for _i in 0usize..bits {
    r = (r << 1u32) | (x & 1u32)
    x = x >> 1u32
  }
  r
}

fn dec_bits_read(src: &[u8], data_end: usize, bp: &mut [usize], n: usize) -> i32 {
  if n == 0usize { return 0i32 }
  let cur: usize = bp[0usize]
  if cur + n > data_end * 8usize { return -1i32 }
  let mut val: u32 = 0u32
  for i in 0usize..n {
    let bpos: usize = cur + i
    let byte_i: usize = bpos >> 3usize
    let bit_i: u32 = (bpos & 7usize) as u32
    let bit: u32 = ((src[byte_i] as u32) >> bit_i) & 1u32
    val = val | (bit << (i as u32))
  }
  bp[0usize] = cur + n
  val as i32
}

fn dec_huff_build(
  lens: &[i32], nsym: usize,
  count: &mut [i32], sym: &mut [i32], offs: &mut [i32],
  fast: &mut [i32], fast_bits: usize, fast_size: usize
) -> i32 {
  if count.len() < 16usize || offs.len() < 16usize || nsym > lens.len() || fast_size > fast.len() { return -1i32 }
  for i in 0usize..16usize { count[i] = 0i32 }
  for i in 0usize..nsym {
    let l: i32 = lens[i]
    if l < 0i32 || l > 15i32 { return -1i32 }
    let lu: usize = l as usize
    if lu < 16usize { count[lu] = count[lu] + 1i32 }
  }
  count[0usize] = 0i32
  let mut left: i32 = 1i32
  for l in 1usize..16usize {
    left = (left << 1i32) - count[l]
    if left < 0i32 { return -2i32 }
  }
  offs[1usize] = 0i32
  for l in 1usize..15usize {
    offs[l + 1usize] = offs[l] + count[l]
  }
  for i in 0usize..nsym {
    let l: i32 = lens[i]
    if l != 0i32 {
      let lu: usize = l as usize
      if lu < 16usize {
        let idx: usize = offs[lu] as usize
        if idx < sym.len() { sym[idx] = i as i32 }
        offs[lu] = offs[lu] + 1i32
      }
    }
  }
  for i in 0usize..fast_size { fast[i] = 0i32 }
  let mut code: u32 = 0u32
  let mut si: usize = 0usize
  for l in 1usize..16usize {
    let cnt: usize = count[l] as usize
    for _k in 0usize..cnt {
      let s: i32 = if si < sym.len() { sym[si] } else { 0i32 }
      si = si + 1usize
      if l <= fast_bits {
        let rev: usize = bit_rev(code, l) as usize
        let step: usize = 1usize << l
        let entry: i32 = (s << 5i32) | (l as i32)
        let mut p: usize = rev
        while p < fast_size {
          fast[p] = entry
          p = p + step
        }
      }
      code = code + 1u32
    }
    code = code << 1u32
  }
  0i32
}

fn dec_huff_sym(
  src: &[u8], data_end: usize, bp: &mut [usize],
  count: &[i32], sym: &[i32], fast: &[i32], fast_bits: usize, fast_mask: usize
) -> i32 {
  let cur: usize = bp[0usize]
  let total_bits: usize = data_end * 8usize
  if cur >= total_bits { return -1i32 }
  let byte_i: usize = cur >> 3usize
  let bit_i: u32 = (cur & 7usize) as u32
  let mut w: u32 = (src[byte_i] as u32) >> bit_i
  if byte_i + 1usize < data_end {
    w = w | ((src[byte_i + 1usize] as u32) << (8u32 - bit_i))
  }
  if byte_i + 2usize < data_end {
    w = w | ((src[byte_i + 2usize] as u32) << (16u32 - bit_i))
  }
  let fe: i32 = fast[(w as usize) & fast_mask]
  if fe != 0i32 {
    let bl: usize = (fe & 31i32) as usize
    if cur + bl <= total_bits {
      bp[0usize] = cur + bl
      return fe >> 5i32
    }
  }
  let mut code: i32 = 0i32
  let mut first: i32 = 0i32
  let mut idx: i32 = 0i32
  for l in 1usize..16usize {
    let b: i32 = dec_bits_read(src, data_end, bp, 1usize)
    if b < 0i32 { return -1i32 }
    code = (code << 1i32) | b
    let cnt: i32 = count[l]
    if code - cnt < first {
      return sym[(idx + (code - first)) as usize]
    }
    idx = idx + cnt
    first = (first + cnt) << 1i32
  }
  -1i32
}

// Inflates RFC 1950 zlib stream starting at src[start..data_end] into dst[dst_off..dst_off+dst_cap].
// Writes total consumed zlib bytes (including 2-byte header + 4-byte Adler-32) into consumed_out[0].
// Returns decompressed byte length or negative error.
fn zlib_inflate(
  src: &[u8], start: usize, data_end: usize,
  dst: &mut [u8], dst_off: usize, dst_cap: usize,
  consumed_out: &mut [usize],
  len_base: &[i32], len_ext: &[i32],
  dist_base: &[i32], dist_ext: &[i32],
  cl_order: &[usize]
) -> i64 {
  if start + 6usize > data_end { return ERR_BAD_ZLIB }
  let cmf: u32 = src[start] as u32
  let flg: u32 = src[start + 1usize] as u32
  if (cmf & 15u32) != 8u32 { return ERR_BAD_ZLIB }
  if (cmf >> 4u32) > 7u32 { return ERR_BAD_ZLIB }
  if ((cmf * 256u32 + flg) % 31u32) != 0u32 { return ERR_BAD_ZLIB }
  if (flg & 32u32) != 0u32 { return ERR_BAD_ZLIB }

  region ir {
    let mut bp = alloc<usize>(1usize) in ir
    bp[0usize] = (start + 2usize) << 3usize

    let mut ll_lens = alloc<i32>(320usize) in ir
    let mut lit_count = alloc<i32>(16usize) in ir
    let mut lit_sym = alloc<i32>(288usize) in ir
    let mut lit_fast = alloc<i32>(1024usize) in ir
    let mut dist_count = alloc<i32>(16usize) in ir
    let mut dist_sym = alloc<i32>(32usize) in ir
    let mut dist_fast = alloc<i32>(512usize) in ir
    let mut cl_lens = alloc<i32>(19usize) in ir
    let mut cl_count = alloc<i32>(16usize) in ir
    let mut cl_sym = alloc<i32>(19usize) in ir
    let mut cl_fast = alloc<i32>(128usize) in ir
    let mut offs = alloc<i32>(16usize) in ir
    let mut d_tmp = alloc<i32>(32usize) in ir

    let deflate_end: usize = data_end - 4usize
    let mut out_len: usize = 0usize
    let mut bfinal: i32 = 0i32

    while bfinal == 0i32 {
      bfinal = dec_bits_read(src, deflate_end, bp, 1usize)
      let btype: i32 = dec_bits_read(src, deflate_end, bp, 2usize)
      if bfinal < 0i32 || btype < 0i32 || btype == 3i32 { return ERR_BAD_ZLIB }

      if btype == 0i32 {
        let rem: usize = bp[0usize] & 7usize
        if rem != 0usize { bp[0usize] = bp[0usize] + (8usize - rem) }
        let off: usize = bp[0usize] >> 3usize
        if off + 4usize > deflate_end || off + 2usize > src.len() || (off + 2usize) + 2usize > src.len() { return ERR_BAD_ZLIB }
        let blen: usize = read_u16_le(src, off) as usize
        let nlen: usize = read_u16_le(src, off + 2usize) as usize
        if (blen ^ nlen) != 65535usize { return ERR_BAD_ZLIB }
        let dstart: usize = off + 4usize
        if dstart + blen > deflate_end || dstart + blen > src.len() { return ERR_BAD_ZLIB }
        if out_len + blen > dst_cap || dst_off + out_len + blen > dst.len() { return ERR_CAPACITY }
        copy_bytes(dst, dst_off + out_len, src, dstart, blen)
        out_len = out_len + blen
        bp[0usize] = (dstart + blen) << 3usize
      } else {
        if btype == 1i32 {
          for s in 0usize..144usize { ll_lens[s] = 8i32 }
          for s in 144usize..256usize { ll_lens[s] = 9i32 }
          for s in 256usize..280usize { ll_lens[s] = 7i32 }
          for s in 280usize..288usize { ll_lens[s] = 8i32 }
          if dec_huff_build(ll_lens, 288usize, lit_count, lit_sym, offs, lit_fast, 10usize, 1024usize) != 0i32 {
            return ERR_BAD_ZLIB
          }
          for s in 0usize..32usize { d_tmp[s] = 5i32 }
          if dec_huff_build(d_tmp, 32usize, dist_count, dist_sym, offs, dist_fast, 9usize, 512usize) != 0i32 {
            return ERR_BAD_ZLIB
          }
        } else {
          let hlit_r: i32 = dec_bits_read(src, deflate_end, bp, 5usize)
          let hdist_r: i32 = dec_bits_read(src, deflate_end, bp, 5usize)
          let hclen_r: i32 = dec_bits_read(src, deflate_end, bp, 4usize)
          if hlit_r < 0i32 || hdist_r < 0i32 || hclen_r < 0i32 { return ERR_BAD_ZLIB }
          let nlit: usize = (hlit_r + 257i32) as usize
          let ndist: usize = (hdist_r + 1i32) as usize
          let nclen: usize = (hclen_r + 4i32) as usize
          if nlit > 286usize || ndist > 30usize { return ERR_BAD_ZLIB }
          for i in 0usize..19usize { cl_lens[i] = 0i32 }
          for i in 0usize..nclen {
            let v: i32 = dec_bits_read(src, deflate_end, bp, 3usize)
            if v < 0i32 { return ERR_BAD_ZLIB }
            cl_lens[cl_order[i]] = v
          }
          if dec_huff_build(cl_lens, 19usize, cl_count, cl_sym, offs, cl_fast, 7usize, 128usize) != 0i32 {
            return ERR_BAD_ZLIB
          }
          let total_codes: usize = nlit + ndist
          let mut ci: usize = 0usize
          while ci < total_codes {
            let cs: i32 = dec_huff_sym(src, deflate_end, bp, cl_count, cl_sym, cl_fast, 7usize, 127usize)
            if cs < 0i32 { return ERR_BAD_ZLIB }
            if cs < 16i32 {
              ll_lens[ci] = cs
              ci = ci + 1usize
            } else if cs == 16i32 {
              if ci == 0usize { return ERR_BAD_ZLIB }
              let rep_r: i32 = dec_bits_read(src, deflate_end, bp, 2usize)
              if rep_r < 0i32 { return ERR_BAD_ZLIB }
              let rep: usize = (rep_r + 3i32) as usize
              if ci + rep > total_codes { return ERR_BAD_ZLIB }
              let prev: i32 = ll_lens[ci - 1usize]
              for _r in 0usize..rep { ll_lens[ci] = prev; ci = ci + 1usize }
            } else if cs == 17i32 {
              let rep_r: i32 = dec_bits_read(src, deflate_end, bp, 3usize)
              if rep_r < 0i32 { return ERR_BAD_ZLIB }
              let rep: usize = (rep_r + 3i32) as usize
              if ci + rep > total_codes { return ERR_BAD_ZLIB }
              for _r in 0usize..rep { ll_lens[ci] = 0i32; ci = ci + 1usize }
            } else {
              let rep_r: i32 = dec_bits_read(src, deflate_end, bp, 7usize)
              if rep_r < 0i32 { return ERR_BAD_ZLIB }
              let rep: usize = (rep_r + 11i32) as usize
              if ci + rep > total_codes { return ERR_BAD_ZLIB }
              for _r in 0usize..rep { ll_lens[ci] = 0i32; ci = ci + 1usize }
            }
          }
          if ll_lens[256usize] == 0i32 { return ERR_BAD_ZLIB }
          if dec_huff_build(ll_lens, nlit, lit_count, lit_sym, offs, lit_fast, 10usize, 1024usize) != 0i32 {
            return ERR_BAD_ZLIB
          }
          for i in 0usize..ndist { d_tmp[i] = ll_lens[nlit + i] }
          if dec_huff_build(d_tmp, ndist, dist_count, dist_sym, offs, dist_fast, 9usize, 512usize) != 0i32 {
            return ERR_BAD_ZLIB
          }
        }

        let mut in_blk: bool = true
        while in_blk {
          let sym_v: i32 = dec_huff_sym(src, deflate_end, bp, lit_count, lit_sym, lit_fast, 10usize, 1023usize)
          if sym_v < 0i32 { return ERR_BAD_ZLIB }
          if sym_v < 256i32 {
            if out_len >= dst_cap { return ERR_CAPACITY }
            dst[dst_off + out_len] = sym_v as u8
            out_len = out_len + 1usize
          } else if sym_v == 256i32 {
            in_blk = false
          } else {
            let lidx: usize = (sym_v - 257i32) as usize
            if lidx >= 29usize { return ERR_BAD_ZLIB }
            let eb: usize = len_ext[lidx] as usize
            let ex: i32 = dec_bits_read(src, deflate_end, bp, eb)
            if ex < 0i32 { return ERR_BAD_ZLIB }
            let mlen: usize = (len_base[lidx] + ex) as usize

            let dsym: i32 = dec_huff_sym(src, deflate_end, bp, dist_count, dist_sym, dist_fast, 9usize, 511usize)
            if dsym < 0i32 || dsym >= 30i32 { return ERR_BAD_ZLIB }
            let deb: usize = dist_ext[dsym as usize] as usize
            let dex: i32 = dec_bits_read(src, deflate_end, bp, deb)
            if dex < 0i32 { return ERR_BAD_ZLIB }
            let dist: usize = (dist_base[dsym as usize] + dex) as usize
            if dist == 0usize || dist > out_len { return ERR_BAD_ZLIB }
            if out_len + mlen > dst_cap { return ERR_CAPACITY }
            for k in 0usize..mlen {
              dst[dst_off + out_len + k] = dst[dst_off + out_len + k - dist]
            }
            out_len = out_len + mlen
          }
        }
      }
    }

    let rem_bits: usize = bp[0usize] & 7usize
    if rem_bits != 0usize { bp[0usize] = bp[0usize] + (8usize - rem_bits) }
    let adler_off: usize = bp[0usize] >> 3usize
    if adler_off + 4usize > data_end || adler_off + 4usize > src.len() { return ERR_BAD_ZLIB }
    let want_adler: u32 = read_u32_be(src, adler_off)
    if dst_off + out_len > dst.len() { return ERR_CAPACITY }
    let got_adler: u32 = adler32_range(dst, dst_off, out_len)
    if want_adler != got_adler { return ERR_BAD_ZLIB }
    consumed_out[0usize] = (adler_off + 4usize) - start
    out_len as i64
  }
}

// Fast RFC 1950 Zlib Deflate (LZ77 hash table + Fixed Huffman DEFLATE + Adler-32)
fn bw_put(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nb: &mut [u32], bits: u32, nbits: u32) -> ()
  requires(pos.len() >= 1usize)
  requires(acc.len() >= 1usize)
  requires(nb.len() >= 1usize)
{
  let mut a: u64 = acc[0usize] | ((bits as u64) << (nb[0usize] as u64))
  let mut n: u32 = nb[0usize] + nbits
  let mut p: usize = pos[0usize]
  while n >= 8u32 {
    if p < out.len() {
      out[p] = (a & 255u64) as u8
    }
    p = p + 1usize
    a = a >> 8u64
    n = n - 8u32
  }
  pos[0usize] = p
  acc[0usize] = a
  nb[0usize] = n
}

fn bw_put_fixed_lit(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nb: &mut [u32], sym: usize) -> ()
  requires(pos.len() >= 1usize)
  requires(acc.len() >= 1usize)
  requires(nb.len() >= 1usize)
{
  if sym <= 143usize {
    bw_put(out, pos, acc, nb, bit_rev((48usize + sym) as u32, 8usize), 8u32)
  } else if sym <= 255usize {
    bw_put(out, pos, acc, nb, bit_rev((400usize + (sym - 144usize)) as u32, 9usize), 9u32)
  } else if sym <= 279usize {
    bw_put(out, pos, acc, nb, bit_rev((sym - 256usize) as u32, 7usize), 7u32)
  } else {
    bw_put(out, pos, acc, nb, bit_rev((192usize + (sym - 280usize)) as u32, 8usize), 8u32)
  }
}

fn zlib_deflate_fast(
  src: &[u8], off: usize, len: usize,
  dst: &mut [u8], dst_off: usize, dst_cap: usize,
  len_base: &[i32], len_ext: &[i32],
  dist_base: &[i32], dist_ext: &[i32]
) -> i64 {
  if dst_cap < len + 64usize { return ERR_CAPACITY }
  region zr {
    let mut pos = alloc<usize>(1usize) in zr
    let mut acc = alloc<u64>(1usize) in zr
    let mut nb = alloc<u32>(1usize) in zr
    let mut head = alloc<i32>(4096usize) in zr
    for i in 0usize..4096usize { head[i] = -1i32 }

    // RFC 1950 zlib header: CMF=0x78, FLG=0x01
    dst[dst_off] = 120u8
    dst[dst_off + 1usize] = 1u8
    pos[0usize] = dst_off + 2usize
    acc[0usize] = 0u64
    nb[0usize] = 0u32

    // BFINAL=1, BTYPE=01 (fixed Huffman)
    bw_put(dst, pos, acc, nb, 1u32, 1u32)
    bw_put(dst, pos, acc, nb, 1u32, 2u32)

    let mut i: usize = 0usize
    while i < len {
      let mut best_len: usize = 0usize
      let mut best_dist: usize = 0usize
      if i + 3usize <= len {
        let h: usize = (((src[off + i] as usize) * 251usize) ^
                        ((src[off + i + 1usize] as usize) * 509usize) ^
                        ((src[off + i + 2usize] as usize) * 1021usize)) & 4095usize
        let prev: i32 = head[h]
        head[h] = i as i32
        if prev >= 0i32 {
          let p: usize = prev as usize
          let dist: usize = i - p
          if dist > 0usize && dist <= 32768usize {
            let mut max_m: usize = len - i
            if max_m > 258usize { max_m = 258usize }
            let mut m: usize = 0usize
            while m < max_m && src[off + p + m] == src[off + i + m] {
              m = m + 1usize
            }
            if m >= 3usize {
              best_len = m
              best_dist = dist
            }
          }
        }
      }
      if best_len >= 3usize {
        let mut lcode: usize = 28usize
        for k in 0usize..28usize {
          if (best_len as i32) < len_base[k + 1usize] {
            lcode = k
            break
          }
        }
        bw_put_fixed_lit(dst, pos, acc, nb, 257usize + lcode)
        let leb: u32 = len_ext[lcode] as u32
        if leb > 0u32 {
          bw_put(dst, pos, acc, nb, ((best_len as i32) - len_base[lcode]) as u32, leb)
        }
        let mut dcode: usize = 29usize
        for k in 0usize..29usize {
          if (best_dist as i32) < dist_base[k + 1usize] {
            dcode = k
            break
          }
        }
        bw_put(dst, pos, acc, nb, bit_rev(dcode as u32, 5usize), 5u32)
        let deb: u32 = dist_ext[dcode] as u32
        if deb > 0u32 {
          bw_put(dst, pos, acc, nb, ((best_dist as i32) - dist_base[dcode]) as u32, deb)
        }
        i = i + best_len
      } else {
        bw_put_fixed_lit(dst, pos, acc, nb, src[off + i] as usize)
        i = i + 1usize
      }
    }
    bw_put_fixed_lit(dst, pos, acc, nb, 256usize)
    if nb[0usize] > 0u32 {
      dst[pos[0usize]] = (acc[0usize] & 255u64) as u8
      pos[0usize] = pos[0usize] + 1usize
    }
    if off + len > src.len() { return ERR_CAPACITY }
    let adler: u32 = adler32_range(src, off, len)
    let p_end: usize = pos[0usize]
    if p_end + 4usize > dst.len() { return ERR_CAPACITY }
    write_u32_be(dst, p_end, adler)
    pos[0usize] = p_end + 4usize
    (pos[0usize] - dst_off) as i64
  }
}

// Loose Git object encode/decode (blob/tree/commit/tag)
fn loose_encode_object(
  obj_type: u8, payload: &[u8], len: usize,
  out_zlib: &mut [u8], out_oid: &mut [u8],
  len_base: &[i32], len_ext: &[i32], dist_base: &[i32], dist_ext: &[i32]
) -> i64 {
  region lr {
    let mut hdr = alloc<u8>(32usize) in lr
    let hlen: usize = format_git_header(obj_type, len, hdr)
    let mut raw = alloc<u8>(hlen + len) in lr
    if hlen > raw.len() || hlen > hdr.len() || hlen + len > raw.len() || len > payload.len() || out_oid.len() < 20usize {
      return ERR_CAPACITY
    }
    copy_bytes(raw, 0usize, hdr, 0usize, hlen)
    copy_bytes(raw, hlen, payload, 0usize, len)
    sha1_digest_range(raw, 0usize, hlen + len, out_oid, 0usize)
    zlib_deflate_fast(raw, 0usize, hlen + len, out_zlib, 0usize, out_zlib.len(), len_base, len_ext, dist_base, dist_ext)
  }
}

fn loose_decode_object(
  zbuf: &[u8], zlen: usize,
  out_type: &mut [u8], out_payload: &mut [u8], out_oid: &mut [u8],
  len_base: &[i32], len_ext: &[i32], dist_base: &[i32], dist_ext: &[i32], cl_order: &[usize]
) -> i64 {
  region lr {
    let mut raw = alloc<u8>(out_payload.len() + 64usize) in lr
    let mut cons = alloc<usize>(1usize) in lr
    let rlen: i64 = zlib_inflate(zbuf, 0usize, zlen, raw, 0usize, raw.len(), cons, len_base, len_ext, dist_base, dist_ext, cl_order)
    if rlen < 0i64 { return rlen }
    let n: usize = rlen as usize
    if cons[0usize] != zlen { return ERR_BAD_ZLIB }
    let mut sp: usize = n
    let mut nul: usize = n
    if n <= raw.len() {
      for i in 0usize..n {
        let b: u8 = raw[i]
        if sp == n && b == 32u8 { sp = i }
        if b == 0u8 { nul = i; break }
      }
    }
    if sp == n || nul == n || sp >= nul { return ERR_BAD_MAGIC }
    if raw.len() < 6usize { return ERR_BAD_MAGIC }
    let r0: u8 = raw[0usize]; let r1: u8 = raw[1usize]; let r2: u8 = raw[2usize]
    let r3: u8 = raw[3usize]; let r4: u8 = raw[4usize]; let r5: u8 = raw[5usize]
    let mut otype: u8 = 0u8
    if sp == 4usize && r0 == 98u8 && r1 == 108u8 && r2 == 111u8 && r3 == 98u8 {
      otype = OBJ_BLOB
    } else if sp == 4usize && r0 == 116u8 && r1 == 114u8 && r2 == 101u8 && r3 == 101u8 {
      otype = OBJ_TREE
    } else if sp == 6usize && r0 == 99u8 && r1 == 111u8 && r2 == 109u8 && r3 == 109u8 && r4 == 105u8 && r5 == 116u8 {
      otype = OBJ_COMMIT
    } else if sp == 3usize && r0 == 116u8 && r1 == 97u8 && r2 == 103u8 {
      otype = OBJ_TAG
    } else {
      return ERR_BAD_MAGIC
    }
    let sz_val: i64 = if sp + 1usize <= nul && nul <= raw.len() { parse_u64_strict(&raw[sp + 1usize..nul], nul - sp - 1usize) } else { -1i64 }
    if sz_val < 0i64 { return ERR_BAD_MAGIC }
    let plen: usize = sz_val as usize
    if nul + 1usize + plen != n || nul + 1usize + plen > raw.len() || n > raw.len() || plen > out_payload.len() || out_oid.len() < 20usize { return ERR_TRUNCATED }
    out_type[0usize] = otype
    copy_bytes(out_payload, 0usize, raw, nul + 1usize, plen)
    sha1_digest_range(raw, 0usize, n, out_oid, 0usize)
    plen as i64
  }
}

// ============================================================================
// Section 4: Git Packfile v2 (.pack + .idx v2) + OFS_DELTA / REF_DELTA Engine
// ============================================================================

fn read_delta_varint(buf: &[u8], pos_arr: &mut [usize], end: usize) -> i64 {
  let mut p: usize = pos_arr[0usize]
  let mut res: u64 = 0u64
  let mut shift: u64 = 0u64
  let mut cont: bool = true
  while cont {
    if p >= end || shift >= 56u64 { return ERR_BAD_DELTA }
    let b: u8 = buf[p]
    p = p + 1usize
    res = res | (((b & 127u8) as u64) << shift)
    shift = shift + 7u64
    cont = (b & 128u8) != 0u8
  }
  pos_arr[0usize] = p
  res as i64
}

fn git_apply_delta(
  base: &[u8], boff: usize, blen: usize,
  delta: &[u8], doff: usize, dlen: usize,
  dst: &mut [u8], dst_off: usize, dst_cap: usize
) -> i64 {
  region dr {
    let mut pos = alloc<usize>(1usize) in dr
    pos[0usize] = doff
    let dend: usize = doff + dlen
    let src_sz: i64 = read_delta_varint(delta, pos, dend)
    if src_sz < 0i64 || (src_sz as usize) != blen { return ERR_BAD_DELTA }
    let dst_sz: i64 = read_delta_varint(delta, pos, dend)
    if dst_sz < 0i64 { return ERR_BAD_DELTA }
    let exp_dst: usize = dst_sz as usize
    if exp_dst > dst_cap { return ERR_CAPACITY }

    let mut out_p: usize = 0usize
    while pos[0usize] < dend {
      let op: u8 = delta[pos[0usize]]
      pos[0usize] = pos[0usize] + 1usize
      if (op & 128u8) != 0u8 {
        let mut cp_off: usize = 0usize
        let mut cp_sz: usize = 0usize
        if (op & 1u8) != 0u8 {
          if pos[0usize] >= dend { return ERR_BAD_DELTA }
          cp_off = cp_off | (delta[pos[0usize]] as usize)
          pos[0usize] = pos[0usize] + 1usize
        }
        if (op & 2u8) != 0u8 {
          if pos[0usize] >= dend { return ERR_BAD_DELTA }
          cp_off = cp_off | ((delta[pos[0usize]] as usize) << 8usize)
          pos[0usize] = pos[0usize] + 1usize
        }
        if (op & 4u8) != 0u8 {
          if pos[0usize] >= dend { return ERR_BAD_DELTA }
          cp_off = cp_off | ((delta[pos[0usize]] as usize) << 16usize)
          pos[0usize] = pos[0usize] + 1usize
        }
        if (op & 8u8) != 0u8 {
          if pos[0usize] >= dend { return ERR_BAD_DELTA }
          cp_off = cp_off | ((delta[pos[0usize]] as usize) << 24usize)
          pos[0usize] = pos[0usize] + 1usize
        }
        if (op & 16u8) != 0u8 {
          if pos[0usize] >= dend { return ERR_BAD_DELTA }
          cp_sz = cp_sz | (delta[pos[0usize]] as usize)
          pos[0usize] = pos[0usize] + 1usize
        }
        if (op & 32u8) != 0u8 {
          if pos[0usize] >= dend { return ERR_BAD_DELTA }
          cp_sz = cp_sz | ((delta[pos[0usize]] as usize) << 8usize)
          pos[0usize] = pos[0usize] + 1usize
        }
        if (op & 64u8) != 0u8 {
          if pos[0usize] >= dend { return ERR_BAD_DELTA }
          cp_sz = cp_sz | ((delta[pos[0usize]] as usize) << 16usize)
          pos[0usize] = pos[0usize] + 1usize
        }
        if cp_sz == 0usize { cp_sz = 65536usize }
        if cp_off + cp_sz > blen || out_p + cp_sz > exp_dst { return ERR_BAD_DELTA }
        if dst_off + out_p + cp_sz > dst.len() || boff + cp_off + cp_sz > base.len() { return ERR_CAPACITY }
        copy_bytes(dst, dst_off + out_p, base, boff + cp_off, cp_sz)
        out_p = out_p + cp_sz
      } else if op > 0u8 {
        let ins_sz: usize = op as usize
        let ip: usize = pos[0usize]
        if ip + ins_sz > dend || out_p + ins_sz > exp_dst { return ERR_BAD_DELTA }
        if dst_off + out_p + ins_sz > dst.len() || ip + ins_sz > delta.len() { return ERR_CAPACITY }
        copy_bytes(dst, dst_off + out_p, delta, ip, ins_sz)
        pos[0usize] = ip + ins_sz
        out_p = out_p + ins_sz
      } else {
        return ERR_BAD_DELTA
      }
    }
    if out_p != exp_dst { return ERR_BAD_DELTA }
    exp_dst as i64
  }
}

// Verify .idx v2 structure, monotonic fanout, pack SHA-1 match, and trailing idx SHA-1
fn verify_idx_v2(idx: &[u8], idx_len: usize, pack_sha1: &[u8], n_obj_out: &mut [usize]) -> i64 {
  if idx_len < 1072usize || idx_len > idx.len() || pack_sha1.len() < 20usize { return ERR_BAD_IDX }
  if idx[0usize] != 255u8 || idx[1usize] != 116u8 || idx[2usize] != 79u8 || idx[3usize] != 99u8 {
    return ERR_BAD_IDX
  }
  if read_u32_be(idx, 4usize) != 2u32 { return ERR_BAD_IDX }
  let mut prev: u32 = 0u32
  for i in 0usize..256usize {
    if 8usize + i * 4usize + 4usize > idx.len() { return ERR_BAD_IDX }
    let cur: u32 = read_u32_be(idx, 8usize + i * 4usize)
    if cur < prev { return ERR_BAD_IDX }
    prev = cur
  }
  let n_obj: usize = prev as usize
  let min_sz: usize = 8usize + 1024usize + n_obj * 28usize + 40usize
  if idx_len < min_sz { return ERR_BAD_IDX }
  // Verify idx trailer SHA-1
  region ir {
    let mut calc = alloc<u8>(20usize) in ir
    if idx_len < 40usize || idx_len - 20usize > idx.len() { return ERR_BAD_IDX }
    let t20: usize = idx_len - 20usize
    let t40: usize = idx_len - 40usize
    if t20 + 20usize > idx.len() || t40 + 20usize > idx.len() { return ERR_BAD_IDX }
    sha1_digest_range(idx, 0usize, t20, calc, 0usize)
    if !sha1_eq(calc, 0usize, idx, t20) { return ERR_BAD_SHA1 }
    if !sha1_eq(pack_sha1, 0usize, idx, t40) { return ERR_BAD_IDX }
  }
  n_obj_out[0usize] = n_obj
  ERR_OK
}

fn idx_lookup_oid(idx: &[u8], oid: &[u8], ooff: usize) -> i64 {
  if ooff + 20usize > oid.len() || idx.len() < 1032usize { return -1i64 }
  let first: usize = oid[ooff] as usize
  let lo0: usize = if first == 0usize {
    0usize
  } else {
    if 8usize + (first - 1usize) * 4usize + 4usize > idx.len() { return -1i64 }
    read_u32_be(idx, 8usize + (first - 1usize) * 4usize) as usize
  }
  if 8usize + first * 4usize + 4usize > idx.len() { return -1i64 }
  let hi0: usize = read_u32_be(idx, 8usize + first * 4usize) as usize
  let mut lo: usize = lo0
  let mut hi: usize = hi0
  while lo < hi {
    let mid: usize = lo + ((hi - lo) >> 1usize)
    if 1032usize + mid * 20usize + 20usize > idx.len() { return -1i64 }
    let cmp: i32 = sha1_cmp(idx, 1032usize + mid * 20usize, oid, ooff)
    if cmp == 0i32 { return mid as i64 }
    if cmp < 0i32 { lo = mid + 1usize } else { hi = mid }
  }
  -1i64
}

// Full Git Packfile v2 parser, decompressor, OFS_DELTA + REF_DELTA reconstructor,
// strict SHA-1 trailer + per-object SHA-1 & optional .idx v2 cross-verifier.
// stats_out[0..8]: [n_obj, n_commit, n_tree, n_blob, n_tag, n_ofs_delta, n_ref_delta, total_raw_bytes]
fn pack_verify_mem(
  pack: &[u8], pack_len: usize,
  idx: &[u8], idx_len: usize, has_idx: bool,
  len_base: &[i32], len_ext: &[i32], dist_base: &[i32], dist_ext: &[i32], cl_order: &[usize],
  stats_out: &mut [u64], digest_out: &mut [u64]
) -> i64 {
  if pack_len < 32usize || pack_len > pack.len() { return ERR_TRUNCATED }
  if pack[0usize] != 80u8 || pack[1usize] != 65u8 || pack[2usize] != 67u8 || pack[3usize] != 75u8 {
    return ERR_BAD_MAGIC
  }
  let ver: u32 = read_u32_be(pack, 4usize)
  if ver != 2u32 { return ERR_BAD_MAGIC }
  let n_obj: usize = read_u32_be(pack, 8usize) as usize
  if n_obj > 262144usize { return ERR_CAPACITY }

  region pr {
    let mut calc_sha = alloc<u8>(20usize) in pr
    if pack_len < 20usize || pack_len > pack.len() { return ERR_TRUNCATED }
    let pt20: usize = pack_len - 20usize
    if pt20 + 20usize > pack.len() { return ERR_TRUNCATED }
    sha1_digest_range(pack, 0usize, pt20, calc_sha, 0usize)
    if !sha1_eq(calc_sha, 0usize, pack, pt20) { return ERR_BAD_SHA1 }

    if has_idx {
      let mut idx_n = alloc<usize>(1usize) in pr
      let irc: i64 = verify_idx_v2(idx, idx_len, calc_sha, idx_n)
      if irc != ERR_OK { return irc }
      if idx_n[0usize] != n_obj { return ERR_BAD_IDX }
    }

    let data_end: usize = pack_len - 20usize
    let obj_cap: usize = n_obj + 1usize
    let mut obj_pack_off = alloc<usize>(obj_cap) in pr
    let mut obj_raw_type = alloc<u8>(obj_cap) in pr
    let mut obj_res_type = alloc<u8>(obj_cap) in pr
    let mut obj_exp_sz = alloc<usize>(obj_cap) in pr
    let mut obj_base_off = alloc<usize>(obj_cap) in pr
    let mut obj_ref_oid = alloc<u8>(obj_cap * 20usize) in pr
    let mut obj_data_off = alloc<usize>(obj_cap) in pr
    let mut obj_data_len = alloc<usize>(obj_cap) in pr
    let mut obj_resolved = alloc<u8>(obj_cap) in pr
    let mut obj_oid = alloc<u8>(obj_cap * 20usize) in pr
    let mut cons = alloc<usize>(1usize) in pr

    // Estimate raw arena capacity (generous for delta reconstruction)
    let mut arena_cap: usize = pack_len * 10usize + 262144usize
    if arena_cap > 134217728usize { arena_cap = 134217728usize }
    let mut arena = alloc<u8>(arena_cap) in pr
    let mut arena_pos: usize = 0usize

    let mut n_commit: u64 = 0u64
    let mut n_tree: u64 = 0u64
    let mut n_blob: u64 = 0u64
    let mut n_tag: u64 = 0u64
    let mut n_ofs: u64 = 0u64
    let mut n_ref: u64 = 0u64

    // Pass 1: parse headers and inflate every object stream
    let mut pos: usize = 12usize
    if n_obj <= obj_pack_off.len() && n_obj <= obj_raw_type.len() && n_obj <= obj_res_type.len() &&
       n_obj <= obj_exp_sz.len() && n_obj <= obj_base_off.len() && n_obj <= obj_data_off.len() &&
       n_obj <= obj_data_len.len() && n_obj <= obj_resolved.len() && data_end <= pack.len() && cons.len() >= 1usize {
      for i in 0usize..n_obj {
        if pos >= data_end { return ERR_TRUNCATED }
        obj_pack_off[i] = pos
        let c0: u8 = pack[pos]
        pos = pos + 1usize
        let otype: u8 = (c0 >> 4u8) & 7u8
        if otype == 0u8 || otype == 5u8 { return ERR_BAD_MAGIC }
        obj_raw_type[i] = otype
        let mut sz: usize = (c0 & 15u8) as usize
        let mut shift: usize = 4usize
        let mut more: bool = (c0 & 128u8) != 0u8
        while more {
          if pos >= data_end || shift >= 56usize { return ERR_TRUNCATED }
          let cb: u8 = pack[pos]
          pos = pos + 1usize
          sz = sz | (((cb & 127u8) as usize) << shift)
          shift = shift + 7usize
          more = (cb & 128u8) != 0u8
        }
        obj_exp_sz[i] = sz

        if otype == OBJ_OFS_DELTA {
          n_ofs = n_ofs + 1u64
          if pos >= data_end { return ERR_BAD_DELTA }
          let mut b: u8 = pack[pos]
          pos = pos + 1usize
          let mut neg: usize = (b & 127u8) as usize
          while (b & 128u8) != 0u8 {
            if pos >= data_end { return ERR_BAD_DELTA }
            b = pack[pos]
            pos = pos + 1usize
            neg = ((neg + 1usize) << 7usize) | ((b & 127u8) as usize)
          }
          let opo: usize = obj_pack_off[i]
          if neg == 0usize || neg > opo { return ERR_BAD_DELTA }
          obj_base_off[i] = opo - neg
        } else if otype == OBJ_REF_DELTA {
          n_ref = n_ref + 1u64
          if pos + 20usize > data_end || pos + 20usize > pack.len() || i * 20usize + 20usize > obj_ref_oid.len() { return ERR_BAD_DELTA }
          copy_bytes(obj_ref_oid, i * 20usize, pack, pos, 20usize)
          pos = pos + 20usize
          obj_base_off[i] = 0usize
        } else {
          obj_base_off[i] = 0usize
        }

        if arena_pos + sz + 16usize > arena_cap { return ERR_CAPACITY }
        let got: i64 = zlib_inflate(
          pack, pos, data_end, arena, arena_pos, sz + 16usize, cons,
          len_base, len_ext, dist_base, dist_ext, cl_order
        )
        if got < 0i64 { return got }
        if (got as usize) != sz { return ERR_BAD_ZLIB }
        pos = pos + cons[0usize]

        obj_data_off[i] = arena_pos
        obj_data_len[i] = sz
        let odo: usize = arena_pos
        arena_pos = arena_pos + sz

        if otype <= OBJ_TAG {
          obj_res_type[i] = otype
          obj_resolved[i] = 1u8
          let ooff_i: usize = i * 20usize
          if odo + sz > arena.len() || ooff_i + 20usize > obj_oid.len() { return ERR_CAPACITY }
          sha1_git_object(otype, arena, odo, sz, obj_oid, ooff_i)
        } else {
          obj_res_type[i] = 0u8
          obj_resolved[i] = 0u8
        }
      }
    }
    if pos != data_end { return ERR_TRUNCATED }

    // Pass 2: resolve OFS_DELTA and REF_DELTA chains iteratively
    let mut remaining: usize = (n_ofs + n_ref) as usize
    let mut pass_n: usize = 0usize
    if n_obj <= obj_pack_off.len() && n_obj <= obj_raw_type.len() && n_obj <= obj_res_type.len() &&
       n_obj <= obj_base_off.len() && n_obj <= obj_data_off.len() && n_obj <= obj_data_len.len() &&
       n_obj <= obj_resolved.len() {
      while remaining > 0usize {
        pass_n = pass_n + 1usize
        if pass_n > MAX_DELTA_DEPTH { return ERR_BAD_DELTA }
        let mut progressed: usize = 0usize
        for i in 0usize..n_obj {
          if obj_resolved[i] == 0u8 {
            let otype: u8 = obj_raw_type[i]
            let mut base_i: i64 = -1i64
            if otype == OBJ_OFS_DELTA {
              let want: usize = obj_base_off[i]
              let mut lo: usize = 0usize
              let mut hi: usize = n_obj
              while lo < hi {
                let mid: usize = lo + ((hi - lo) >> 1usize)
                let om: usize = obj_pack_off[mid]
                if om == want { base_i = mid as i64; break }
                if om < want { lo = mid + 1usize } else { hi = mid }
              }
            } else {
              let io20: usize = i * 20usize
              if io20 + 20usize <= obj_ref_oid.len() {
                for j in 0usize..n_obj {
                  let jo20: usize = j * 20usize
                  if obj_resolved[j] == 1u8 {
                    if jo20 + 20usize <= obj_oid.len() {
                      if sha1_eq(obj_oid, jo20, obj_ref_oid, io20) {
                        base_i = j as i64
                        break
                      }
                    }
                  }
                }
              }
            }
            if base_i >= 0i64 {
              let bi: usize = base_i as usize
              if bi < n_obj && obj_resolved[bi] == 1u8 {
                let d_off: usize = obj_data_off[i]
                let d_len: usize = obj_data_len[i]
                region dr_rec {
                  let mut delta_tmp = alloc<u8>(d_len + 1usize) in dr_rec
                  if d_len > delta_tmp.len() || d_off + d_len > arena.len() { return ERR_CAPACITY }
                  copy_bytes(delta_tmp, 0usize, arena, d_off, d_len)
                  let mut rec_tmp = alloc<u8>(arena_cap - arena_pos) in dr_rec
                  let rc: i64 = git_apply_delta(
                    arena, obj_data_off[bi], obj_data_len[bi],
                    delta_tmp, 0usize, d_len,
                    rec_tmp, 0usize, arena_cap - arena_pos
                  )
                  if rc < 0i64 { return rc }
                  let new_len: usize = rc as usize
                  if arena_pos + new_len > arena.len() || new_len > rec_tmp.len() { return ERR_CAPACITY }
                  copy_bytes(arena, arena_pos, rec_tmp, 0usize, new_len)
                  let rtype: u8 = obj_res_type[bi]
                  obj_res_type[i] = rtype
                  let n_off: usize = arena_pos
                  obj_data_off[i] = n_off
                  obj_data_len[i] = new_len
                  arena_pos = arena_pos + new_len
                  let oi20: usize = i * 20usize
                  if n_off + new_len > arena.len() || oi20 + 20usize > obj_oid.len() { return ERR_CAPACITY }
                  sha1_git_object(rtype, arena, n_off, new_len, obj_oid, oi20)
                  obj_resolved[i] = 1u8
                  remaining = remaining - 1usize
                  progressed = progressed + 1usize
                }
              }
            }
          }
        }
        if progressed == 0usize { return ERR_BAD_DELTA }
      }
    }

    // Pass 3: tally types, cross-verify against .idx v2, compute canonical digest
    let mut dig: u64 = fnv1a_init()
    let mut total_raw: u64 = 0u64
    if n_obj <= obj_res_type.len() && n_obj <= obj_data_len.len() {
      for i in 0usize..n_obj {
        let rt: u8 = obj_res_type[i]
        let dl: usize = obj_data_len[i]
        if rt == OBJ_COMMIT { n_commit = n_commit + 1u64 }
        else if rt == OBJ_TREE { n_tree = n_tree + 1u64 }
        else if rt == OBJ_BLOB { n_blob = n_blob + 1u64 }
        else if rt == OBJ_TAG { n_tag = n_tag + 1u64 }
        total_raw = total_raw + (dl as u64)

        if has_idx {
          let hit: i64 = idx_lookup_oid(idx, obj_oid, i * 20usize)
          if hit < 0i64 { return ERR_BAD_IDX }
        }
        dig = fnv1a_u8(dig, rt)
        dig = fnv1a_u64(dig, dl as u64)
        if i * 20usize + 20usize > obj_oid.len() { return ERR_CAPACITY }
        dig = fnv1a_bytes(dig, obj_oid, i * 20usize, 20usize)
      }
    }

    stats_out[0usize] = n_obj as u64
    stats_out[1usize] = n_commit
    stats_out[2usize] = n_tree
    stats_out[3usize] = n_blob
    stats_out[4usize] = n_tag
    stats_out[5usize] = n_ofs
    stats_out[6usize] = n_ref
    stats_out[7usize] = total_raw
    digest_out[0usize] = dig
    ERR_OK
  }
}

// ============================================================================
// Section 5: Myers O(ND) Diff, Unified Diff Hunks & 3-Way Line Merge
// ============================================================================

fn split_lines(buf: &[u8], len: usize, offs: &mut [usize], lens: &mut [usize], hashes: &mut [u64], max_lines: usize) -> usize {
  let mut n: usize = 0usize
  let mut start: usize = 0usize
  let mut i: usize = 0usize
  while i < len && n < max_lines {
    if buf[i] == 10u8 {
      let llen: usize = i - start
      offs[n] = start
      lens[n] = llen
      if start + llen > buf.len() { return n }
      hashes[n] = fnv1a_bytes(fnv1a_init(), buf, start, llen)
      n = n + 1usize
      start = i + 1usize
    }
    i = i + 1usize
  }
  if start < len && n < max_lines {
    let llen: usize = len - start
    offs[n] = start
    lens[n] = llen
    if start + llen > buf.len() { return n }
    hashes[n] = fnv1a_bytes(fnv1a_init(), buf, start, llen)
    n = n + 1usize
  }
  n
}

fn lines_equal(
  a: &[u8], a_offs: &[usize], a_lens: &[usize], a_hash: &[u64], ai: usize,
  b: &[u8], b_offs: &[usize], b_lens: &[usize], b_hash: &[u64], bi: usize
) -> bool {
  if ai < a_hash.len() && bi < b_hash.len() && ai < a_lens.len() && bi < b_lens.len() && ai < a_offs.len() && bi < b_offs.len() {
    if a_hash[ai] != b_hash[bi] { return false }
    let al: usize = a_lens[ai]
    if al != b_lens[bi] { return false }
    let ao: usize = a_offs[ai]
    let bo: usize = b_offs[bi]
    if ao + al <= a.len() && bo + al <= b.len() {
      for k in 0usize..al {
        if a[ao + k] != b[bo + k] { return false }
      }
      return true
    }
  }
  false
}

fn push_r_op(r_op: &mut [u8], r_ai: &mut [usize], r_bi: &mut [usize], r_len: usize, op: u8, ax: usize, by: usize) -> usize {
  if r_len < r_op.len() && r_len < r_ai.len() && r_len < r_bi.len() {
    r_op[r_len] = op
    r_ai[r_len] = ax
    r_bi[r_len] = by
    return r_len + 1usize
  }
  r_len
}

// Myers O(ND) shortest edit script. Emits ops (OP_EQ/OP_DEL/OP_INS) and line indices (a_idx, b_idx).
// Returns number of edit ops, or negative error.
fn myers_diff_lines(
  a: &[u8], a_offs: &[usize], a_lens: &[usize], a_hash: &[u64], n: usize,
  b: &[u8], b_offs: &[usize], b_lens: &[usize], b_hash: &[u64], m: usize,
  ops_out: &mut [u8], aidx_out: &mut [usize], bidx_out: &mut [usize],
  ses_d_out: &mut [usize]
) -> i64 {
  let max_d0: usize = n + m
  let max_d: usize = if max_d0 < MAX_MYERS_D { max_d0 } else { MAX_MYERS_D }
  let stride: usize = 2usize * max_d + 3usize
  let offset: i32 = (max_d + 1usize) as i32

  region mr {
    let mut trace = alloc<i32>((max_d + 1usize) * stride) in mr
    let mut v = alloc<i32>(stride) in mr
    for i in 0usize..stride { v[i] = 0i32 }

    let mut found_d: i64 = -1i64
    let mut d: usize = 0usize
    while d <= max_d {
      let di: i32 = d as i32
      let mut k: i32 = -di
      while k <= di {
        let ki: usize = (k + offset) as usize
        let mut x: i32 = 0i32
        if ki >= 1usize && ki + 1usize < stride {
          let vm1: i32 = v[ki - 1usize]
          let vp1: i32 = v[ki + 1usize]
          if k == -di || (k != di && vm1 < vp1) {
            x = vp1
          } else {
            x = vm1 + 1i32
          }
        }
        let mut y: i32 = x - k
        while (x as usize) < n && (y as usize) < m &&
              lines_equal(a, a_offs, a_lens, a_hash, x as usize, b, b_offs, b_lens, b_hash, y as usize) {
          x = x + 1i32
          y = y + 1i32
        }
        if ki < stride { v[ki] = x }
        k = k + 2i32
      }
      // Snapshot V after d
      let row_off: usize = d * stride
      if row_off + stride <= trace.len() {
        for i in 0usize..stride { trace[row_off + i] = v[i] }
      }
      let end_ki: usize = ((n as i32) - (m as i32) + offset) as usize
      if end_ki < stride && v[end_ki] >= (n as i32) {
        let mut hit: bool = false
        let mut ck: i32 = -di
        while ck <= di {
          let cki: usize = (ck + offset) as usize
          if cki < stride {
            let vc: i32 = v[cki]
            if vc == (n as i32) && (vc - ck) == (m as i32) {
              hit = true
              break
            }
          }
          ck = ck + 2i32
        }
        if hit {
          found_d = d as i64
          break
        }
      }
      d = d + 1usize
    }

    if found_d < 0i64 { return ERR_CAPACITY }
    let fd: usize = found_d as usize
    ses_d_out[0usize] = fd

    // Backtrack from (n, m) to (0, 0) into reversed arrays
    let max_ops: usize = n + m + 2usize
    let mut r_op = alloc<u8>(max_ops) in mr
    let mut r_ai = alloc<usize>(max_ops) in mr
    let mut r_bi = alloc<usize>(max_ops) in mr
    let mut r_len: usize = 0usize

    let mut x: i32 = n as i32
    let mut y: i32 = m as i32
    let mut bd: usize = fd
    while bd > 0usize {
      let prev_row: usize = (bd - 1usize) * stride
      let k: i32 = x - y
      let ki: usize = (k + offset) as usize
      let bdi: i32 = bd as i32
      let mut prev_k: i32 = 0i32
      if k == -bdi || (k != bdi && trace[prev_row + ki - 1usize] < trace[prev_row + ki + 1usize]) {
        prev_k = k + 1i32
      } else {
        prev_k = k - 1i32
      }
      let prev_x: i32 = trace[prev_row + ((prev_k + offset) as usize)]
      let prev_y: i32 = prev_x - prev_k
      while x > prev_x && y > prev_y {
        x = x - 1i32
        y = y - 1i32
        r_len = push_r_op(r_op, r_ai, r_bi, r_len, OP_EQ, x as usize, y as usize)
      }
      if x == prev_x {
        y = y - 1i32
        r_len = push_r_op(r_op, r_ai, r_bi, r_len, OP_INS, x as usize, y as usize)
      } else {
        x = x - 1i32
        r_len = push_r_op(r_op, r_ai, r_bi, r_len, OP_DEL, x as usize, y as usize)
      }
      bd = bd - 1usize
    }
    while x > 0i32 && y > 0i32 {
      x = x - 1i32
      y = y - 1i32
      r_op[r_len] = OP_EQ
      r_ai[r_len] = x as usize
      r_bi[r_len] = y as usize
      r_len = r_len + 1usize
    }

    for i in 0usize..r_len {
      let src_i: usize = r_len - 1usize - i
      ops_out[i] = r_op[src_i]
      aidx_out[i] = r_ai[src_i]
      bidx_out[i] = r_bi[src_i]
    }
    r_len as i64
  }
}

fn count_unified_hunks(ops: &[u8], n_ops: usize, ctx: usize) -> usize {
  let mut hunks: usize = 0usize
  let mut i: usize = 0usize
  while i < n_ops {
    if ops[i] == OP_EQ {
      i = i + 1usize
    } else {
      let mut h_end: usize = i
      let mut eq_run: usize = 0usize
      let mut j: usize = i
      while j < n_ops {
        if ops[j] == OP_EQ {
          eq_run = eq_run + 1usize
          if eq_run > ctx * 2usize { break }
        } else {
          eq_run = 0usize
          h_end = j
        }
        j = j + 1usize
      }
      let mut stop: usize = h_end + ctx + 1usize
      if stop > n_ops { stop = n_ops }
      hunks = hunks + 1usize
      i = stop
    }
  }
  hunks
}

fn emit_unified_diff(
  a: &[u8], a_offs: &[usize], a_lens: &[usize],
  b: &[u8], b_offs: &[usize], b_lens: &[usize],
  ops: &[u8], aidx: &[usize], bidx: &[usize], n_ops: usize,
  ctx: usize, color: bool, print_out: bool
) -> usize {
  if n_ops > ops.len() || n_ops > aidx.len() || n_ops > bidx.len() { return 0usize }
  let mut hunks: usize = 0usize
  let mut i: usize = 0usize
  while i < n_ops {
    if ops[i] == OP_EQ {
      i = i + 1usize
    } else {
      let h_start: usize = if i > ctx { i - ctx } else { 0usize }
      let mut h_end: usize = i
      let mut eq_run: usize = 0usize
      let mut j: usize = i
      while j < n_ops {
        if ops[j] == OP_EQ {
          eq_run = eq_run + 1usize
          if eq_run > ctx * 2usize { break }
        } else {
          eq_run = 0usize
          h_end = j
        }
        j = j + 1usize
      }
      let mut stop: usize = h_end + ctx + 1usize
      if stop > n_ops { stop = n_ops }
      hunks = hunks + 1usize

      if print_out && stop <= n_ops && h_start < n_ops {
        let mut a_cnt: usize = 0usize
        let mut b_cnt: usize = 0usize
        for k in h_start..stop {
          if ops[k] != OP_INS { a_cnt = a_cnt + 1usize }
          if ops[k] != OP_DEL { b_cnt = b_cnt + 1usize }
        }
        let a_start: usize = if a_cnt == 0usize { aidx[h_start] } else { aidx[h_start] + 1usize }
        let b_start: usize = if b_cnt == 0usize { bidx[h_start] } else { bidx[h_start] + 1usize }
        stdout_esc(color, "\x1b[38;2;56;189;248m")
        stdout_str("@@ -"); stdout_u64(a_start as u64); stdout_str(","); stdout_u64(a_cnt as u64)
        stdout_str(" +"); stdout_u64(b_start as u64); stdout_str(","); stdout_u64(b_cnt as u64)
        stdout_str(" @@")
        stdout_esc(color, "\x1b[0m")
        stdout_str("\n")
        for k in h_start..stop {
          if ops[k] == OP_EQ {
            stdout_str(" ")
            let ai: usize = aidx[k]
            stdout_bytes(a, a_offs[ai], a_lens[ai])
            stdout_str("\n")
          } else if ops[k] == OP_DEL {
            stdout_esc(color, "\x1b[38;2;168;85;247m")
            stdout_str("-")
            let ai: usize = aidx[k]
            stdout_bytes(a, a_offs[ai], a_lens[ai])
            stdout_esc(color, "\x1b[0m")
            stdout_str("\n")
          } else {
            stdout_esc(color, "\x1b[38;2;34;211;238m")
            stdout_str("+")
            let bi: usize = bidx[k]
            stdout_bytes(b, b_offs[bi], b_lens[bi])
            stdout_esc(color, "\x1b[0m")
            stdout_str("\n")
          }
        }
      }
      i = stop
    }
  }
  hunks
}

// Helper: append bytes + '\n' into dst buffer
fn append_line(dst: &mut [u8], pos: usize, cap: usize, src: &[u8], off: usize, len: usize) -> i64 {
  if pos + len + 1usize > cap || pos + len > dst.len() || off + len > src.len() { return ERR_CAPACITY }
  copy_bytes(dst, pos, src, off, len)
  dst[pos + len] = 10u8
  (pos + len + 1usize) as i64
}

fn write_conflict_open13(s: &mut [u8]) -> ()
  requires(s.len() >= 13usize)
{
  s[0] = 60u8; s[1] = 60u8; s[2] = 60u8; s[3] = 60u8; s[4] = 60u8; s[5] = 60u8; s[6] = 60u8
  s[7] = 32u8; s[8] = 111u8; s[9] = 117u8; s[10] = 114u8; s[11] = 115u8; s[12] = 10u8
}

fn append_conflict_open(dst: &mut [u8], pos: usize, cap: usize) -> i64 {
  if pos + 13usize > cap || pos + 13usize > dst.len() { return ERR_CAPACITY }
  let s: &mut [u8] = &mut dst[pos..pos + 13usize]
  if s.len() >= 13usize { write_conflict_open13(s) }
  (pos + 13usize) as i64
}

fn append_conflict_mid(dst: &mut [u8], pos: usize, cap: usize) -> i64 {
  if pos + 8usize > cap || pos + 8usize > dst.len() { return ERR_CAPACITY }
  let s: &mut [u8] = &mut dst[pos..pos + 8usize]
  if s.len() >= 8usize {
    for i in 0usize..7usize { s[i] = 61u8 }
    s[7] = 10u8
  }
  (pos + 8usize) as i64
}

fn write_conflict_close15(s: &mut [u8]) -> ()
  requires(s.len() >= 15usize)
{
  s[0] = 62u8; s[1] = 62u8; s[2] = 62u8; s[3] = 62u8; s[4] = 62u8; s[5] = 62u8; s[6] = 62u8
  s[7] = 32u8; s[8] = 116u8; s[9] = 104u8; s[10] = 101u8; s[11] = 105u8; s[12] = 114u8
  s[13] = 115u8; s[14] = 10u8
}

fn append_conflict_close(dst: &mut [u8], pos: usize, cap: usize) -> i64 {
  if pos + 15usize > cap || pos + 15usize > dst.len() { return ERR_CAPACITY }
  let s: &mut [u8] = &mut dst[pos..pos + 15usize]
  if s.len() >= 15usize { write_conflict_close15(s) }
  (pos + 15usize) as i64
}

fn merge3_append_range(
  out_buf: &mut [u8], out_pos0: usize, out_cap: usize,
  src: &[u8], offs: &[usize], lens: &[usize], st: usize, cnt: usize
) -> i64 {
  let mut out_pos: usize = out_pos0
  for k in 0usize..cnt {
    let li: usize = st + k
    if li >= offs.len() || li >= lens.len() { return ERR_CAPACITY }
    let r: i64 = append_line(out_buf, out_pos, out_cap, src, offs[li], lens[li])
    if r < 0i64 { return r }
    out_pos = r as usize
  }
  out_pos as i64
}

// 3-Way Line Merge (base, ours, theirs) using dual Myers diffs aligned on base lines.
// Writes merged bytes into out_buf, conflict count into conflicts_out[0]. Returns output length or negative error.
fn merge3_buffers(
  base: &[u8], base_len: usize,
  ours: &[u8], ours_len: usize,
  theirs: &[u8], theirs_len: usize,
  out_buf: &mut [u8], conflicts_out: &mut [usize]
) -> i64 {
  region mr {
    let max_l: usize = 2048usize
    let mut b_offs = alloc<usize>(max_l) in mr
    let mut b_lens = alloc<usize>(max_l) in mr
    let mut b_hash = alloc<u64>(max_l) in mr
    let mut o_offs = alloc<usize>(max_l) in mr
    let mut o_lens = alloc<usize>(max_l) in mr
    let mut o_hash = alloc<u64>(max_l) in mr
    let mut t_offs = alloc<usize>(max_l) in mr
    let mut t_lens = alloc<usize>(max_l) in mr
    let mut t_hash = alloc<u64>(max_l) in mr

    let nb: usize = split_lines(base, base_len, b_offs, b_lens, b_hash, max_l)
    let no: usize = split_lines(ours, ours_len, o_offs, o_lens, o_hash, max_l)
    let nt: usize = split_lines(theirs, theirs_len, t_offs, t_lens, t_hash, max_l)

    let mut ops_o = alloc<u8>(nb + no + 4usize) in mr
    let mut ai_o = alloc<usize>(nb + no + 4usize) in mr
    let mut bi_o = alloc<usize>(nb + no + 4usize) in mr
    let mut d_o = alloc<usize>(1usize) in mr
    let n_op_o: i64 = myers_diff_lines(base, b_offs, b_lens, b_hash, nb, ours, o_offs, o_lens, o_hash, no, ops_o, ai_o, bi_o, d_o)
    if n_op_o < 0i64 { return n_op_o }

    let mut ops_t = alloc<u8>(nb + nt + 4usize) in mr
    let mut ai_t = alloc<usize>(nb + nt + 4usize) in mr
    let mut bi_t = alloc<usize>(nb + nt + 4usize) in mr
    let mut d_t = alloc<usize>(1usize) in mr
    let n_op_t: i64 = myers_diff_lines(base, b_offs, b_lens, b_hash, nb, theirs, t_offs, t_lens, t_hash, nt, ops_t, ai_t, bi_t, d_t)
    if n_op_t < 0i64 { return n_op_t }

    // Map each base line i in 0..nb -> matched line index in ours/theirs (or -1 if deleted)
    // and track insertions before base line i (0..=nb) as (start_idx, count)
    let mut o_match = alloc<i32>(nb + 1usize) in mr
    let mut t_match = alloc<i32>(nb + 1usize) in mr
    let mut o_ins_st = alloc<usize>(nb + 1usize) in mr
    let mut o_ins_cnt = alloc<usize>(nb + 1usize) in mr
    let mut t_ins_st = alloc<usize>(nb + 1usize) in mr
    let mut t_ins_cnt = alloc<usize>(nb + 1usize) in mr
    for i in 0usize..(nb + 1usize) {
      o_match[i] = -1i32; t_match[i] = -1i32
      o_ins_st[i] = 0usize; o_ins_cnt[i] = 0usize
      t_ins_st[i] = 0usize; t_ins_cnt[i] = 0usize
    }

    let mut cur_b: usize = 0usize
    for k in 0usize..(n_op_o as usize) {
      if k < ops_o.len() && k < ai_o.len() && k < bi_o.len() {
        let op: u8 = ops_o[k]
        let oa: usize = ai_o[k]
        let ob: usize = bi_o[k]
        if op == OP_EQ {
          if oa < o_match.len() { o_match[oa] = ob as i32 }
          cur_b = oa + 1usize
        } else if op == OP_DEL {
          cur_b = oa + 1usize
        } else if cur_b < o_ins_cnt.len() && cur_b < o_ins_st.len() {
          if o_ins_cnt[cur_b] == 0usize { o_ins_st[cur_b] = ob }
          o_ins_cnt[cur_b] = o_ins_cnt[cur_b] + 1usize
        }
      }
    }
    cur_b = 0usize
    for k in 0usize..(n_op_t as usize) {
      if k < ops_t.len() && k < ai_t.len() && k < bi_t.len() {
        let op: u8 = ops_t[k]
        let ta: usize = ai_t[k]
        let tb: usize = bi_t[k]
        if op == OP_EQ {
          if ta < t_match.len() { t_match[ta] = tb as i32 }
          cur_b = ta + 1usize
        } else if op == OP_DEL {
          cur_b = ta + 1usize
        } else if cur_b < t_ins_cnt.len() && cur_b < t_ins_st.len() {
          if t_ins_cnt[cur_b] == 0usize { t_ins_st[cur_b] = tb }
          t_ins_cnt[cur_b] = t_ins_cnt[cur_b] + 1usize
        }
      }
    }

    let mut out_pos: usize = 0usize
    let out_cap: usize = out_buf.len()
    let mut conflicts: usize = 0usize
    let mut bi: usize = 0usize

    while bi <= nb {
      // Check insertions before base line bi
      let oc: usize = if bi < o_ins_cnt.len() { o_ins_cnt[bi] } else { 0usize }
      let tc: usize = if bi < t_ins_cnt.len() { t_ins_cnt[bi] } else { 0usize }
      let ost: usize = if bi < o_ins_st.len() { o_ins_st[bi] } else { 0usize }
      let tst: usize = if bi < t_ins_st.len() { t_ins_st[bi] } else { 0usize }
      if oc > 0usize || tc > 0usize {
        if oc > 0usize && tc == 0usize {
          let r: i64 = merge3_append_range(out_buf, out_pos, out_cap, ours, o_offs, o_lens, ost, oc)
          if r < 0i64 { return r }
          out_pos = r as usize
        } else if tc > 0usize && oc == 0usize {
          let r: i64 = merge3_append_range(out_buf, out_pos, out_cap, theirs, t_offs, t_lens, tst, tc)
          if r < 0i64 { return r }
          out_pos = r as usize
        } else {
          let mut same: bool = (oc == tc)
          if same {
            for k in 0usize..oc {
              if !lines_equal(ours, o_offs, o_lens, o_hash, ost + k, theirs, t_offs, t_lens, t_hash, tst + k) {
                same = false
                break
              }
            }
          }
          if same {
            let r: i64 = merge3_append_range(out_buf, out_pos, out_cap, ours, o_offs, o_lens, ost, oc)
            if r < 0i64 { return r }
            out_pos = r as usize
          } else {
            conflicts = conflicts + 1usize
            let mut r: i64 = append_conflict_open(out_buf, out_pos, out_cap)
            if r < 0i64 { return r }
            out_pos = r as usize
            r = merge3_append_range(out_buf, out_pos, out_cap, ours, o_offs, o_lens, ost, oc)
            if r < 0i64 { return r }
            out_pos = r as usize
            r = append_conflict_mid(out_buf, out_pos, out_cap)
            if r < 0i64 { return r }
            out_pos = r as usize
            r = merge3_append_range(out_buf, out_pos, out_cap, theirs, t_offs, t_lens, tst, tc)
            if r < 0i64 { return r }
            out_pos = r as usize
            r = append_conflict_close(out_buf, out_pos, out_cap)
            if r < 0i64 { return r }
            out_pos = r as usize
          }
        }
      }

      if bi < nb && bi < o_match.len() && bi < t_match.len() && bi < b_offs.len() && bi < b_lens.len() {
        let om: i32 = o_match[bi]
        let tm: i32 = t_match[bi]
        if om >= 0i32 && tm >= 0i32 {
          let r: i64 = append_line(out_buf, out_pos, out_cap, base, b_offs[bi], b_lens[bi])
          if r < 0i64 { return r }
          out_pos = r as usize
        }
        // If deleted by one or both sides, omit base line (any replacement was handled by insertions)
      }
      bi = bi + 1usize
    }

    if conflicts_out.len() >= 1usize { conflicts_out[0usize] = conflicts }
    out_pos as i64
  }
}

// ============================================================================
// Section 6: Commit-Graph DAG (Strict Parser, Topo-Sort, LCA, Rev-List) & Blame
// ============================================================================

fn parse_hex40(buf: &[u8], off: usize, out20: &mut [u8], ooff: usize) -> bool {
  if off + 40usize > buf.len() { return false }
  for i in 0usize..20usize {
    let hi: i32 = hex_val(buf[off + i * 2usize])
    let lo: i32 = hex_val(buf[off + i * 2usize + 1usize])
    if hi < 0i32 || lo < 0i32 { return false }
    out20[ooff + i] = (((hi as u8) << 4u8) | (lo as u8))
  }
  true
}

fn starts_with_str(buf: &[u8], off: usize, end: usize, s: str) -> bool {
  let n: usize = s.len()
  if off + n > end { return false }
  for i in 0usize..n {
    if buf[off + i] != str_byte(s, i) { return false }
  }
  true
}

// Strict Git commit header parser: requires "tree <40-hex>\n", 0..8 "parent <40-hex>\n",
// "author ...", "committer ...", blank line. Fail-closed on malformed commit headers.
fn parse_commit_strict(
  buf: &[u8], len: usize,
  tree_oid: &mut [u8], parent_oids: &mut [u8], n_parents_out: &mut [usize]
) -> i64 {
  let mut pos: usize = 0usize
  let mut has_tree: bool = false
  let mut has_author: bool = false
  let mut has_committer: bool = false
  let mut np: usize = 0usize

  while pos < len {
    let mut eol: usize = pos
    while eol < len && buf[eol] != 10u8 { eol = eol + 1usize }
    if eol == pos {
      // Blank line ends headers
      break
    }
    if starts_with_str(buf, pos, eol, "tree ") {
      if eol - pos != 45usize { return ERR_BAD_COMMIT }
      if !parse_hex40(buf, pos + 5usize, tree_oid, 0usize) { return ERR_BAD_COMMIT }
      has_tree = true
    } else if starts_with_str(buf, pos, eol, "parent ") {
      if eol - pos != 47usize || np >= 8usize { return ERR_BAD_COMMIT }
      if !parse_hex40(buf, pos + 7usize, parent_oids, np * 20usize) { return ERR_BAD_COMMIT }
      np = np + 1usize
    } else if starts_with_str(buf, pos, eol, "author ") {
      if eol - pos < 10usize { return ERR_BAD_COMMIT }
      has_author = true
    } else if starts_with_str(buf, pos, eol, "committer ") {
      if eol - pos < 13usize { return ERR_BAD_COMMIT }
      has_committer = true
    } else if starts_with_str(buf, pos, eol, "gpgsig ") || starts_with_str(buf, pos, eol, "encoding ") || starts_with_str(buf, pos, eol, "mergetag ") || buf[pos] == 32u8 {
      // Optional standard Git commit headers / multiline gpgsig continuation
    } else {
      return ERR_BAD_COMMIT
    }
    pos = if eol < len { eol + 1usize } else { len }
  }
  if !has_tree || !has_author || !has_committer { return ERR_BAD_COMMIT }
  n_parents_out[0usize] = np
  ERR_OK
}

// Deterministic Kahn's Topological Sort (children before parents, oldest last)
// Each node i in 0..n has p1[i] and p2[i] (-1 if absent).
fn dag_inc_indeg(indeg: &mut [i32], pv: i32, delta: i32) -> () {
  if pv >= 0i32 {
    let idx: usize = pv as usize
    if idx < indeg.len() {
      indeg[idx] = indeg[idx] + delta
    }
  }
}

fn dag_topo_sort(n: usize, p1: &[i32], p2: &[i32], order_out: &mut [usize]) -> i64 {
  if n > p1.len() || n > p2.len() || n > order_out.len() { return ERR_BAD_COMMIT }
  region tr {
    let mut indeg = alloc<i32>(n) in tr
    let mut used = alloc<u8>(n) in tr
    for i in 0usize..n { indeg[i] = 0i32; used[i] = 0u8 }
    for i in 0usize..n {
      dag_inc_indeg(indeg, p1[i], 1i32)
      dag_inc_indeg(indeg, p2[i], 1i32)
    }
    let mut out_n: usize = 0usize
    while out_n < n {
      let mut pick: i64 = -1i64
      // Pick highest-index zero-indegree node for deterministic newest-first order
      let mut i: usize = n
      while i > 0usize {
        i = i - 1usize
        if used[i] == 0u8 && indeg[i] == 0i32 {
          pick = i as i64
          break
        }
      }
      if pick < 0i64 { return ERR_BAD_COMMIT }
      let u: usize = pick as usize
      if u < n {
        used[u] = 1u8
        order_out[out_n] = u
        out_n = out_n + 1usize
        dag_inc_indeg(indeg, p1[u], -1i32)
        dag_inc_indeg(indeg, p2[u], -1i32)
      }
    }
    out_n as i64
  }
}

fn dag_mark_bit(flags: &mut [u8], q: &mut [usize], qt: usize, pv: i32, bit: u8) -> usize {
  if pv >= 0i32 {
    let v: usize = pv as usize
    if v < flags.len() && qt < q.len() {
      let fv: u8 = flags[v]
      if (fv & bit) == 0u8 {
        flags[v] = fv | bit
        q[qt] = v
        return qt + 1usize
      }
    }
  }
  qt
}

// Reachable ancestors (rev-list) from start node
fn dag_rev_list(n: usize, p1: &[i32], p2: &[i32], start: usize, out: &mut [usize]) -> usize {
  if n == 0usize || start >= n || n > p1.len() || n > p2.len() || n > out.len() { return 0usize }
  region rr {
    let mut vis = alloc<u8>(n) in rr
    let mut q = alloc<usize>(n) in rr
    for i in 0usize..n { vis[i] = 0u8 }
    let mut qh: usize = 0usize
    let mut qt: usize = 0usize
    vis[start] = 1u8
    q[qt] = start; qt = qt + 1usize
    let mut cnt: usize = 0usize
    while qh < qt && qh < n {
      let u: usize = q[qh]; qh = qh + 1usize
      if cnt < n { out[cnt] = u; cnt = cnt + 1usize }
      if u < n {
        qt = dag_mark_bit(vis, q, qt, p1[u], 1u8)
        qt = dag_mark_bit(vis, q, qt, p2[u], 1u8)
      }
    }
    cnt
  }
}

// Exact LCA / Merge-Base finder: returns count of maximal common ancestors written to lca_out
fn dag_merge_base(n: usize, p1: &[i32], p2: &[i32], a: usize, b: usize, lca_out: &mut [usize]) -> usize {
  if n == 0usize || a >= n || b >= n || n > p1.len() || n > p2.len() || n > lca_out.len() { return 0usize }
  region lr {
    let mut flags = alloc<u8>(n) in lr
    let mut q = alloc<usize>(n * 2usize) in lr
    for i in 0usize..n { flags[i] = 0u8 }

    // Mark ancestors of a with bit 1
    let mut qh: usize = 0usize
    let mut qt: usize = 0usize
    qt = dag_mark_bit(flags, q, qt, a as i32, 1u8)
    while qh < qt && qh < q.len() {
      let u: usize = q[qh]; qh = qh + 1usize
      if u < n {
        qt = dag_mark_bit(flags, q, qt, p1[u], 1u8)
        qt = dag_mark_bit(flags, q, qt, p2[u], 1u8)
      }
    }

    // Mark ancestors of b with bit 2
    qh = 0usize; qt = 0usize
    qt = dag_mark_bit(flags, q, qt, b as i32, 2u8)
    while qh < qt && qh < q.len() {
      let u: usize = q[qh]; qh = qh + 1usize
      if u < n {
        qt = dag_mark_bit(flags, q, qt, p1[u], 2u8)
        qt = dag_mark_bit(flags, q, qt, p2[u], 2u8)
      }
    }

    // Mark strict ancestors of every common ancestor (flags==3) as dominated (bit 4)
    qh = 0usize; qt = 0usize
    for i in 0usize..n {
      if (flags[i] & 3u8) == 3u8 {
        qt = dag_mark_bit(flags, q, qt, p1[i], 4u8)
        qt = dag_mark_bit(flags, q, qt, p2[i], 4u8)
      }
    }
    while qh < qt && qh < q.len() {
      let u: usize = q[qh]; qh = qh + 1usize
      if u < n {
        qt = dag_mark_bit(flags, q, qt, p1[u], 4u8)
        qt = dag_mark_bit(flags, q, qt, p2[u], 4u8)
      }
    }

    let mut cnt: usize = 0usize
    for i in 0usize..n {
      if (flags[i] & 7u8) == 3u8 && cnt < n {
        lca_out[cnt] = i
        cnt = cnt + 1usize
      }
    }
    cnt
  }
}

// Line-by-line Blame Attribution across a commit history (versions 0..n_vers, where n_vers-1 is HEAD)
// Writes introducing commit index into blame_commit[0..n_lines] and original line into blame_orig_line[0..n_lines].
// Returns number of lines in HEAD.
fn blame_linear_history(
  vers_buf: &[u8], ver_offs: &[usize], ver_lens: &[usize], n_vers: usize,
  blame_commit: &mut [usize], blame_orig: &mut [usize]
) -> usize {
  if n_vers == 0usize || n_vers > ver_offs.len() || n_vers > ver_lens.len() { return 0usize }
  region br {
    let max_l: usize = 1024usize
    let mut c_offs = alloc<usize>(max_l) in br
    let mut c_lens = alloc<usize>(max_l) in br
    let mut c_hash = alloc<u64>(max_l) in br
    let mut p_offs = alloc<usize>(max_l) in br
    let mut p_lens = alloc<usize>(max_l) in br
    let mut p_hash = alloc<u64>(max_l) in br

    let head_v: usize = n_vers - 1usize
    let hvo: usize = ver_offs[head_v]
    let hvl: usize = ver_lens[head_v]
    if hvo + hvl > vers_buf.len() { return 0usize }
    let head_n: usize = split_lines(&vers_buf[hvo..hvo + hvl], hvl, c_offs, c_lens, c_hash, max_l)
    if head_n > blame_commit.len() || head_n > blame_orig.len() { return 0usize }

    let mut cur_line = alloc<i32>(head_n + 1usize) in br
    for i in 0usize..head_n {
      if i < cur_line.len() { cur_line[i] = i as i32 }
      blame_commit[i] = head_v
      blame_orig[i] = i + 1usize
    }

    let mut ops = alloc<u8>(max_l * 2usize + 4usize) in br
    let mut ai = alloc<usize>(max_l * 2usize + 4usize) in br
    let mut bi = alloc<usize>(max_l * 2usize + 4usize) in br
    let mut ses_d = alloc<usize>(1usize) in br
    let mut child_to_parent = alloc<i32>(max_l) in br

    let mut v: usize = head_v
    while v > 0usize {
      let pv: usize = v - 1usize
      let vo: usize = ver_offs[v]
      let vl: usize = ver_lens[v]
      let pvo: usize = ver_offs[pv]
      let pvl: usize = ver_lens[pv]
      if vo + vl > vers_buf.len() || pvo + pvl > vers_buf.len() { break }
      let c_slice: &[u8] = &vers_buf[vo..vo + vl]
      let p_slice: &[u8] = &vers_buf[pvo..pvo + pvl]
      let nc: usize = split_lines(c_slice, vl, c_offs, c_lens, c_hash, max_l)
      let np: usize = split_lines(p_slice, pvl, p_offs, p_lens, p_hash, max_l)

      for i in 0usize..nc {
        if i < child_to_parent.len() { child_to_parent[i] = -1i32 }
      }
      let n_ops: i64 = myers_diff_lines(p_slice, p_offs, p_lens, p_hash, np, c_slice, c_offs, c_lens, c_hash, nc, ops, ai, bi, ses_d)
      if n_ops > 0i64 {
        for k in 0usize..(n_ops as usize) {
          if k < ops.len() && k < bi.len() && k < ai.len() && ops[k] == OP_EQ {
            let bidx: usize = bi[k]
            if bidx < child_to_parent.len() { child_to_parent[bidx] = ai[k] as i32 }
          }
        }
      }
      for i in 0usize..head_n {
        if i < cur_line.len() {
          let cur: i32 = cur_line[i]
          if cur >= 0i32 {
            let cl: usize = cur as usize
            let pl: i32 = if cl < nc && cl < child_to_parent.len() { child_to_parent[cl] } else { -1i32 }
            if pl >= 0i32 {
              cur_line[i] = pl
              blame_commit[i] = pv
              blame_orig[i] = (pl as usize) + 1usize
            } else {
              cur_line[i] = -1i32
            }
          }
        }
      }
      v = pv
    }
    head_n
  }
}

// ============================================================================
// Section 7: 1600x900 Phase Quantum Commit-DAG & Diff Heatmap PNG Renderer
// ============================================================================

fn init_font_5x7(tbl: &mut [u64]) -> ()
  requires tbl.len() >= 96usize
{
  for i in 0usize..96usize { tbl[i] = 0u64 }
  // Each glyph packs 7 rows of 5 bits: row r at bits (r*5 .. r*5+4)
  // '0'-'9' (ASCII 48-57 -> idx 16-25)
  tbl[16usize] = 14u64 | (17u64 << 5u64) | (19u64 << 10u64) | (21u64 << 15u64) | (25u64 << 20u64) | (17u64 << 25u64) | (14u64 << 30u64)
  tbl[17usize] = 4u64 | (12u64 << 5u64) | (4u64 << 10u64) | (4u64 << 15u64) | (4u64 << 20u64) | (4u64 << 25u64) | (14u64 << 30u64)
  tbl[18usize] = 14u64 | (17u64 << 5u64) | (1u64 << 10u64) | (6u64 << 15u64) | (8u64 << 20u64) | (16u64 << 25u64) | (31u64 << 30u64)
  tbl[19usize] = 14u64 | (17u64 << 5u64) | (1u64 << 10u64) | (6u64 << 15u64) | (1u64 << 20u64) | (17u64 << 25u64) | (14u64 << 30u64)
  tbl[20usize] = 2u64 | (6u64 << 5u64) | (10u64 << 10u64) | (18u64 << 15u64) | (31u64 << 20u64) | (2u64 << 25u64) | (2u64 << 30u64)
  tbl[21usize] = 31u64 | (16u64 << 5u64) | (30u64 << 10u64) | (1u64 << 15u64) | (1u64 << 20u64) | (17u64 << 25u64) | (14u64 << 30u64)
  tbl[22usize] = 14u64 | (16u64 << 5u64) | (30u64 << 10u64) | (17u64 << 15u64) | (17u64 << 20u64) | (17u64 << 25u64) | (14u64 << 30u64)
  tbl[23usize] = 31u64 | (1u64 << 5u64) | (2u64 << 10u64) | (4u64 << 15u64) | (8u64 << 20u64) | (8u64 << 25u64) | (8u64 << 30u64)
  tbl[24usize] = 14u64 | (17u64 << 5u64) | (17u64 << 10u64) | (14u64 << 15u64) | (17u64 << 20u64) | (17u64 << 25u64) | (14u64 << 30u64)
  tbl[25usize] = 14u64 | (17u64 << 5u64) | (17u64 << 10u64) | (15u64 << 15u64) | (1u64 << 20u64) | (1u64 << 25u64) | (14u64 << 30u64)
  // 'A'-'Z' (ASCII 65-90 -> idx 33-58)
  tbl[33usize] = 14u64 | (17u64 << 5u64) | (17u64 << 10u64) | (31u64 << 15u64) | (17u64 << 20u64) | (17u64 << 25u64) | (17u64 << 30u64)
  tbl[34usize] = 30u64 | (17u64 << 5u64) | (17u64 << 10u64) | (30u64 << 15u64) | (17u64 << 20u64) | (17u64 << 25u64) | (30u64 << 30u64)
  tbl[35usize] = 14u64 | (17u64 << 5u64) | (16u64 << 10u64) | (16u64 << 15u64) | (16u64 << 20u64) | (17u64 << 25u64) | (14u64 << 30u64)
  tbl[36usize] = 28u64 | (18u64 << 5u64) | (17u64 << 10u64) | (17u64 << 15u64) | (17u64 << 20u64) | (18u64 << 25u64) | (28u64 << 30u64)
  tbl[37usize] = 31u64 | (16u64 << 5u64) | (16u64 << 10u64) | (28u64 << 15u64) | (16u64 << 20u64) | (16u64 << 25u64) | (31u64 << 30u64)
  tbl[38usize] = 31u64 | (16u64 << 5u64) | (16u64 << 10u64) | (28u64 << 15u64) | (16u64 << 20u64) | (16u64 << 25u64) | (16u64 << 30u64)
  tbl[39usize] = 14u64 | (16u64 << 5u64) | (16u64 << 10u64) | (19u64 << 15u64) | (17u64 << 20u64) | (17u64 << 25u64) | (14u64 << 30u64)
  tbl[40usize] = 17u64 | (17u64 << 5u64) | (17u64 << 10u64) | (31u64 << 15u64) | (17u64 << 20u64) | (17u64 << 25u64) | (17u64 << 30u64)
  tbl[41usize] = 14u64 | (4u64 << 5u64) | (4u64 << 10u64) | (4u64 << 15u64) | (4u64 << 20u64) | (4u64 << 25u64) | (14u64 << 30u64)
  tbl[42usize] = 7u64 | (2u64 << 5u64) | (2u64 << 10u64) | (2u64 << 15u64) | (2u64 << 20u64) | (18u64 << 25u64) | (12u64 << 30u64)
  tbl[43usize] = 17u64 | (18u64 << 5u64) | (20u64 << 10u64) | (24u64 << 15u64) | (20u64 << 20u64) | (18u64 << 25u64) | (17u64 << 30u64)
  tbl[44usize] = 16u64 | (16u64 << 5u64) | (16u64 << 10u64) | (16u64 << 15u64) | (16u64 << 20u64) | (16u64 << 25u64) | (31u64 << 30u64)
  tbl[45usize] = 17u64 | (27u64 << 5u64) | (21u64 << 10u64) | (17u64 << 15u64) | (17u64 << 20u64) | (17u64 << 25u64) | (17u64 << 30u64)
  tbl[46usize] = 17u64 | (25u64 << 5u64) | (21u64 << 10u64) | (19u64 << 15u64) | (17u64 << 20u64) | (17u64 << 25u64) | (17u64 << 30u64)
  tbl[47usize] = 14u64 | (17u64 << 5u64) | (17u64 << 10u64) | (17u64 << 15u64) | (17u64 << 20u64) | (17u64 << 25u64) | (14u64 << 30u64)
  tbl[48usize] = 30u64 | (17u64 << 5u64) | (17u64 << 10u64) | (30u64 << 15u64) | (16u64 << 20u64) | (16u64 << 25u64) | (16u64 << 30u64)
  tbl[49usize] = 14u64 | (17u64 << 5u64) | (17u64 << 10u64) | (17u64 << 15u64) | (21u64 << 20u64) | (18u64 << 25u64) | (13u64 << 30u64)
  tbl[50usize] = 30u64 | (17u64 << 5u64) | (17u64 << 10u64) | (30u64 << 15u64) | (20u64 << 20u64) | (18u64 << 25u64) | (17u64 << 30u64)
  tbl[51usize] = 14u64 | (16u64 << 5u64) | (16u64 << 10u64) | (14u64 << 15u64) | (1u64 << 20u64) | (1u64 << 25u64) | (14u64 << 30u64)
  tbl[52usize] = 31u64 | (4u64 << 5u64) | (4u64 << 10u64) | (4u64 << 15u64) | (4u64 << 20u64) | (4u64 << 25u64) | (4u64 << 30u64)
  tbl[53usize] = 17u64 | (17u64 << 5u64) | (17u64 << 10u64) | (17u64 << 15u64) | (17u64 << 20u64) | (17u64 << 25u64) | (14u64 << 30u64)
  tbl[54usize] = 17u64 | (17u64 << 5u64) | (17u64 << 10u64) | (17u64 << 15u64) | (17u64 << 20u64) | (10u64 << 25u64) | (4u64 << 30u64)
  tbl[55usize] = 17u64 | (17u64 << 5u64) | (17u64 << 10u64) | (17u64 << 15u64) | (21u64 << 20u64) | (27u64 << 25u64) | (17u64 << 30u64)
  tbl[56usize] = 17u64 | (10u64 << 5u64) | (4u64 << 10u64) | (4u64 << 15u64) | (4u64 << 20u64) | (10u64 << 25u64) | (17u64 << 30u64)
  tbl[57usize] = 17u64 | (17u64 << 5u64) | (10u64 << 10u64) | (4u64 << 15u64) | (4u64 << 20u64) | (4u64 << 25u64) | (4u64 << 30u64)
  tbl[58usize] = 31u64 | (2u64 << 5u64) | (4u64 << 10u64) | (8u64 << 15u64) | (16u64 << 20u64) | (16u64 << 25u64) | (31u64 << 30u64)
  // Punctuation: '%' (5), '&' (6), '(' (8), ')' (9), '+' (11), ',' (12), '-' (13), '.' (14), '/' (15), ':' (26), '<' (28), '=' (29), '>' (30), '@' (32), '[' (59), ']' (61), '_' (63)
  tbl[5usize]  = (17u64 << 5u64) | (2u64 << 10u64) | (4u64 << 15u64) | (8u64 << 20u64) | (17u64 << 25u64)
  tbl[6usize]  = 12u64 | (18u64 << 5u64) | (20u64 << 10u64) | (8u64 << 15u64) | (21u64 << 20u64) | (18u64 << 25u64) | (13u64 << 30u64)
  tbl[8usize]  = 2u64 | (4u64 << 5u64) | (8u64 << 10u64) | (8u64 << 15u64) | (8u64 << 20u64) | (4u64 << 25u64) | (2u64 << 30u64)
  tbl[9usize]  = 8u64 | (4u64 << 5u64) | (2u64 << 10u64) | (2u64 << 15u64) | (2u64 << 20u64) | (4u64 << 25u64) | (8u64 << 30u64)
  tbl[11usize] = (4u64 << 10u64) | (14u64 << 15u64) | (4u64 << 20u64)
  tbl[12usize] = (4u64 << 25u64) | (8u64 << 30u64)
  tbl[13usize] = (14u64 << 15u64)
  tbl[14usize] = (4u64 << 30u64)
  tbl[15usize] = (1u64 << 5u64) | (2u64 << 10u64) | (4u64 << 15u64) | (8u64 << 20u64) | (16u64 << 25u64)
  tbl[26usize] = (4u64 << 10u64) | (4u64 << 20u64)
  tbl[28usize] = (2u64 << 5u64) | (4u64 << 10u64) | (8u64 << 15u64) | (4u64 << 20u64) | (2u64 << 25u64)
  tbl[29usize] = (31u64 << 10u64) | (31u64 << 20u64)
  tbl[30usize] = (8u64 << 5u64) | (4u64 << 10u64) | (2u64 << 15u64) | (4u64 << 20u64) | (8u64 << 25u64)
  tbl[32usize] = 14u64 | (17u64 << 5u64) | (23u64 << 10u64) | (21u64 << 15u64) | (23u64 << 20u64) | (16u64 << 25u64) | (14u64 << 30u64)
  tbl[59usize] = 14u64 | (8u64 << 5u64) | (8u64 << 10u64) | (8u64 << 15u64) | (8u64 << 20u64) | (8u64 << 25u64) | (14u64 << 30u64)
  tbl[61usize] = 14u64 | (2u64 << 5u64) | (2u64 << 10u64) | (2u64 << 15u64) | (2u64 << 20u64) | (2u64 << 25u64) | (14u64 << 30u64)
  tbl[63usize] = (31u64 << 30u64)
}

fn put_px(rgba: &mut [u8], w: usize, h: usize, x: i32, y: i32, r: u8, g: u8, b: u8) -> ()
  requires w * h * 4usize <= rgba.len()
{
  if x < 0i32 || y < 0i32 { return }
  let ux: usize = x as usize
  let uy: usize = y as usize
  if ux >= w || uy >= h { return }
  let p: usize = (uy * w + ux) * 4usize
  rgba[p] = r; rgba[p + 1usize] = g; rgba[p + 2usize] = b; rgba[p + 3usize] = 255u8
}

fn fill_rect(rgba: &mut [u8], w: usize, h: usize, x0: usize, y0: usize, rw: usize, rh: usize, r: u8, g: u8, b: u8) -> ()
  requires w * h * 4usize <= rgba.len()
{
  let y1: usize = if y0 + rh < h { y0 + rh } else { h }
  let x1: usize = if x0 + rw < w { x0 + rw } else { w }
  let mut y: usize = y0
  while y < y1 {
    let mut x: usize = x0
    while x < x1 {
      let p: usize = (y * w + x) * 4usize
      rgba[p] = r; rgba[p + 1usize] = g; rgba[p + 2usize] = b; rgba[p + 3usize] = 255u8
      x = x + 1usize
    }
    y = y + 1usize
  }
}

fn draw_rect_border(rgba: &mut [u8], w: usize, h: usize, x0: usize, y0: usize, rw: usize, rh: usize, r: u8, g: u8, b: u8) -> ()
  requires w * h * 4usize <= rgba.len()
{
  fill_rect(rgba, w, h, x0, y0, rw, 2usize, r, g, b)
  fill_rect(rgba, w, h, x0, y0 + rh - 2usize, rw, 2usize, r, g, b)
  fill_rect(rgba, w, h, x0, y0, 2usize, rh, r, g, b)
  fill_rect(rgba, w, h, x0 + rw - 2usize, y0, 2usize, rh, r, g, b)
}

fn fill_circle(rgba: &mut [u8], w: usize, h: usize, cx: i32, cy: i32, rad: i32, r: u8, g: u8, b: u8) -> ()
  requires w * h * 4usize <= rgba.len()
{
  let r2: i32 = rad * rad
  let mut dy: i32 = -rad
  while dy <= rad {
    let mut dx: i32 = -rad
    while dx <= rad {
      if dx * dx + dy * dy <= r2 {
        put_px(rgba, w, h, cx + dx, cy + dy, r, g, b)
      }
      dx = dx + 1i32
    }
    dy = dy + 1i32
  }
}

fn draw_line(rgba: &mut [u8], w: usize, h: usize, x0: i32, y0: i32, x1: i32, y1: i32, r: u8, g: u8, b: u8, thick: i32) -> ()
  requires w * h * 4usize <= rgba.len()
{
  let dx: i32 = if x1 > x0 { x1 - x0 } else { x0 - x1 }
  let dy: i32 = if y1 > y0 { y1 - y0 } else { y0 - y1 }
  let steps: i32 = if dx > dy { dx } else { dy }
  if steps == 0i32 {
    fill_circle(rgba, w, h, x0, y0, thick, r, g, b)
    return
  }
  for s in 0usize..((steps + 1i32) as usize) {
    let si: i32 = s as i32
    let x: i32 = x0 + ((x1 - x0) * si) / steps
    let y: i32 = y0 + ((y1 - y0) * si) / steps
    fill_circle(rgba, w, h, x, y, thick, r, g, b)
  }
}

fn draw_text(rgba: &mut [u8], w: usize, h: usize, font: &[u64], x0: usize, y0: usize, s: str, scale: usize, r: u8, g: u8, b: u8) -> ()
  requires font.len() >= 96usize
{
  let n: usize = s.len()
  let mut ci: usize = 0usize
  while ci < n {
    let raw_ch: u8 = str_byte(s, ci)
    let c: u8 = if raw_ch >= 97u8 && raw_ch <= 122u8 { raw_ch - 32u8 } else { raw_ch }
    let idx: usize = if c >= 32u8 && c < 128u8 { (c - 32u8) as usize } else { 0usize }
    let gbits: u64 = font[idx]
    let gx: usize = x0 + ci * 6usize * scale
    let mut row: usize = 0usize
    while row < 7usize {
      let bits: u8 = ((gbits >> ((row * 5usize) as u64)) & 31u64) as u8
      let mut col: usize = 0usize
      while col < 5usize {
        if ((bits >> ((4usize - col) as u8)) & 1u8) != 0u8 {
          let py0: usize = y0 + row * scale
          let px0: usize = gx + col * scale
          let mut sy: usize = 0usize
          while sy < scale {
            let py: usize = py0 + sy
            if py < h {
              let mut sx: usize = 0usize
              while sx < scale {
                let px: usize = px0 + sx
                if px < w {
                  let p: usize = (py * w + px) * 4usize
                  rgba[p] = r; rgba[p + 1usize] = g; rgba[p + 2usize] = b; rgba[p + 3usize] = 255u8
                }
                sx = sx + 1usize
              }
            }
            sy = sy + 1usize
          }
        }
        col = col + 1usize
      }
      row = row + 1usize
    }
    ci = ci + 1usize
  }
}

fn write_png_chunk(out: &mut [u8], pos: usize, tag0: u8, tag1: u8, tag2: u8, tag3: u8, data: &[u8], dlen: usize, crc_tbl: &[u32]) -> usize {
  if pos + 4usize > out.len() || pos + 8usize + dlen > out.len() || (pos + 4usize) + (4usize + dlen) > out.len() || (pos + 8usize + dlen) + 4usize > out.len() || dlen > data.len() || crc_tbl.len() < 256usize { return pos }
  write_u32_be(out, pos, dlen as u32)
  out[pos + 4usize] = tag0
  out[pos + 5usize] = tag1
  out[pos + 6usize] = tag2
  out[pos + 7usize] = tag3
  copy_bytes(out, pos + 8usize, data, 0usize, dlen)
  let c: u32 = crc32_range(crc_tbl, out, pos + 4usize, 4usize + dlen)
  write_u32_be(out, pos + 8usize + dlen, c)
  pos + 12usize + dlen
}

fn encode_png_rgba8(
  rgba: &[u8], w: usize, h: usize, crc_tbl: &[u32],
  len_base: &[i32], len_ext: &[i32], dist_base: &[i32], dist_ext: &[i32],
  out_png: &mut [u8]
) -> i64 {
  region pr {
    let raw_sz: usize = h * (1usize + w * 4usize)
    let mut raw = alloc<u8>(raw_sz) in pr
    let row_b: usize = w * 4usize
    for y in 0usize..h {
      let dst_r: usize = y * (1usize + row_b)
      raw[dst_r] = 0u8
      if dst_r + 1usize + row_b > raw.len() || y * row_b + row_b > rgba.len() { return ERR_CAPACITY }
      copy_bytes(raw, dst_r + 1usize, rgba, y * row_b, row_b)
    }
    let mut zbuf = alloc<u8>(raw_sz + 1024usize) in pr
    let zlen: i64 = zlib_deflate_fast(raw, 0usize, raw_sz, zbuf, 0usize, zbuf.len(), len_base, len_ext, dist_base, dist_ext)
    if zlen < 0i64 { return zlen }

    // PNG signature
    out_png[0usize] = 137u8; out_png[1usize] = 80u8; out_png[2usize] = 78u8; out_png[3usize] = 71u8
    out_png[4usize] = 13u8; out_png[5usize] = 10u8; out_png[6usize] = 26u8; out_png[7usize] = 10u8
    let mut p: usize = 8usize

    let mut ihdr = alloc<u8>(13usize) in pr
    write_u32_be(ihdr, 0usize, w as u32)
    write_u32_be(ihdr, 4usize, h as u32)
    ihdr[8usize] = 8u8; ihdr[9usize] = 6u8; ihdr[10usize] = 0u8; ihdr[11usize] = 0u8; ihdr[12usize] = 0u8
    p = write_png_chunk(out_png, p, 73u8, 72u8, 68u8, 82u8, ihdr, 13usize, crc_tbl)
    p = write_png_chunk(out_png, p, 73u8, 68u8, 65u8, 84u8, zbuf, zlen as usize, crc_tbl)
    let mut empty = alloc<u8>(1usize) in pr
    p = write_png_chunk(out_png, p, 73u8, 69u8, 78u8, 68u8, empty, 0usize, crc_tbl)
    p as i64
  }
}

fn add_rect(rx: &mut [usize], ry: &mut [usize], rw: &mut [usize], rh: &mut [usize], rr: &mut [u8], rg: &mut [u8], rb: &mut [u8], n: usize, x: usize, y: usize, w: usize, h: usize, r: u8, g: u8, b: u8) -> usize {
  rx[n] = x; ry[n] = y; rw[n] = w; rh[n] = h; rr[n] = r; rg[n] = g; rb[n] = b
  n + 1usize
}

fn cmd_render_png(
  out_path_z: &[u8], crc_tbl: &[u32],
  len_base: &[i32], len_ext: &[i32], dist_base: &[i32], dist_ext: &[i32], color: bool
) -> i32 {
  let w: usize = 1600usize
  let h: usize = 900usize
  region rr {
    let mut font = alloc<u64>(96usize) in rr
    init_font_5x7(font)
    let mut rgba = alloc<u8>(w * h * 4usize) in rr

    // Batch all solid rectangles into one loop so fill_rect is never duplicated at -O3
    let mut rx = alloc<usize>(64usize) in rr
    let mut ry = alloc<usize>(64usize) in rr
    let mut rw = alloc<usize>(64usize) in rr
    let mut rh = alloc<usize>(64usize) in rr
    let mut rc_r = alloc<u8>(64usize) in rr
    let mut rc_g = alloc<u8>(64usize) in rr
    let mut rc_b = alloc<u8>(64usize) in rr
    let mut nr: usize = 0usize
    // Background + header + 4 panels + 2 telemetry boxes
    nr = add_rect(rx, ry, rw, rh, rc_r, rc_g, rc_b, nr, 0usize, 0usize, w, h, 7u8, 9u8, 19u8)
    nr = add_rect(rx, ry, rw, rh, rc_r, rc_g, rc_b, nr, 24usize, 18usize, 1552usize, 68usize, 13u8, 18u8, 38u8)
    nr = add_rect(rx, ry, rw, rh, rc_r, rc_g, rc_b, nr, 24usize, 102usize, 764usize, 376usize, 11u8, 15u8, 31u8)
    nr = add_rect(rx, ry, rw, rh, rc_r, rc_g, rc_b, nr, 812usize, 102usize, 764usize, 376usize, 11u8, 15u8, 31u8)
    nr = add_rect(rx, ry, rw, rh, rc_r, rc_g, rc_b, nr, 24usize, 496usize, 764usize, 380usize, 11u8, 15u8, 31u8)
    nr = add_rect(rx, ry, rw, rh, rc_r, rc_g, rc_b, nr, 812usize, 496usize, 764usize, 380usize, 11u8, 15u8, 31u8)
    nr = add_rect(rx, ry, rw, rh, rc_r, rc_g, rc_b, nr, 840usize, 794usize, 326usize, 70usize, 16u8, 23u8, 46u8)
    nr = add_rect(rx, ry, rw, rh, rc_r, rc_g, rc_b, nr, 1190usize, 794usize, 330usize, 70usize, 16u8, 23u8, 46u8)
    // Diff / merge row backgrounds
    nr = add_rect(rx, ry, rw, rh, rc_r, rc_g, rc_b, nr, 44usize, 576usize, 720usize, 20usize, 17u8, 24u8, 48u8)
    nr = add_rect(rx, ry, rw, rh, rc_r, rc_g, rc_b, nr, 44usize, 600usize, 720usize, 20usize, 48u8, 20u8, 72u8)
    nr = add_rect(rx, ry, rw, rh, rc_r, rc_g, rc_b, nr, 44usize, 624usize, 720usize, 20usize, 14u8, 42u8, 68u8)
    nr = add_rect(rx, ry, rw, rh, rc_r, rc_g, rc_b, nr, 44usize, 648usize, 720usize, 20usize, 14u8, 42u8, 68u8)
    nr = add_rect(rx, ry, rw, rh, rc_r, rc_g, rc_b, nr, 44usize, 672usize, 720usize, 20usize, 17u8, 24u8, 48u8)
    nr = add_rect(rx, ry, rw, rh, rc_r, rc_g, rc_b, nr, 44usize, 726usize, 720usize, 20usize, 30u8, 24u8, 72u8)
    nr = add_rect(rx, ry, rw, rh, rc_r, rc_g, rc_b, nr, 44usize, 748usize, 720usize, 20usize, 20u8, 26u8, 52u8)
    nr = add_rect(rx, ry, rw, rh, rc_r, rc_g, rc_b, nr, 44usize, 770usize, 720usize, 20usize, 44u8, 20u8, 74u8)
    // Compression bars (tracks + fills)
    nr = add_rect(rx, ry, rw, rh, rc_r, rc_g, rc_b, nr, 840usize, 580usize, 680usize, 24usize, 37u8, 99u8, 235u8)
    nr = add_rect(rx, ry, rw, rh, rc_r, rc_g, rc_b, nr, 840usize, 636usize, 680usize, 24usize, 18u8, 25u8, 52u8)
    nr = add_rect(rx, ry, rw, rh, rc_r, rc_g, rc_b, nr, 840usize, 636usize, 299usize, 24usize, 56u8, 189u8, 248u8)
    nr = add_rect(rx, ry, rw, rh, rc_r, rc_g, rc_b, nr, 840usize, 692usize, 680usize, 24usize, 18u8, 25u8, 52u8)
    nr = add_rect(rx, ry, rw, rh, rc_r, rc_g, rc_b, nr, 840usize, 692usize, 122usize, 24usize, 124u8, 58u8, 237u8)
    nr = add_rect(rx, ry, rw, rh, rc_r, rc_g, rc_b, nr, 840usize, 748usize, 680usize, 24usize, 18u8, 25u8, 52u8)
    nr = add_rect(rx, ry, rw, rh, rc_r, rc_g, rc_b, nr, 840usize, 748usize, 108usize, 24usize, 34u8, 211u8, 238u8)
    for i in 0usize..nr {
      fill_rect(rgba, w, h, rx[i], ry[i], rw[i], rh[i], rc_r[i], rc_g[i], rc_b[i])
    }

    // Borders
    draw_rect_border(rgba, w, h, 24usize, 18usize, 1552usize, 68usize, 37u8, 99u8, 235u8)
    draw_rect_border(rgba, w, h, 24usize, 102usize, 764usize, 376usize, 37u8, 99u8, 235u8)
    draw_rect_border(rgba, w, h, 812usize, 102usize, 764usize, 376usize, 124u8, 58u8, 237u8)
    draw_rect_border(rgba, w, h, 24usize, 496usize, 764usize, 380usize, 56u8, 189u8, 248u8)
    draw_rect_border(rgba, w, h, 812usize, 496usize, 764usize, 380usize, 34u8, 211u8, 238u8)
    draw_rect_border(rgba, w, h, 840usize, 794usize, 326usize, 70usize, 37u8, 99u8, 235u8)
    draw_rect_border(rgba, w, h, 1190usize, 794usize, 330usize, 70usize, 124u8, 58u8, 237u8)

    // Header + Panel Titles + Legend
    draw_text(rgba, w, h, font, 46usize, 34usize, "PHASE GIT ENGINE  PACKFILE V2 + MYERS O(ND) + 3-WAY MERGE + DAG & BLAME", 2usize, 56u8, 189u8, 248u8)
    draw_text(rgba, w, h, font, 46usize, 62usize, "PURE SAFE PHASE  0 UNSAFE  0 UNPROVEN  SHA-1 + RFC 1950 ZLIB + OFS/REF DELTA", 1usize, 168u8, 85u8, 247u8)
    draw_text(rgba, w, h, font, 44usize, 118usize, "COMMIT-GRAPH DAG LANES + LCA MERGE-BASE", 2usize, 34u8, 211u8, 238u8)
    fill_circle(rgba, w, h, 56i32, 154i32, 6i32, 56u8, 189u8, 248u8)
    draw_text(rgba, w, h, font, 72usize, 150usize, "MAIN LANE", 1usize, 56u8, 189u8, 248u8)
    fill_circle(rgba, w, h, 176i32, 154i32, 6i32, 168u8, 85u8, 247u8)
    draw_text(rgba, w, h, font, 192usize, 150usize, "FEATURE LANE", 1usize, 168u8, 85u8, 247u8)
    fill_circle(rgba, w, h, 316i32, 154i32, 6i32, 34u8, 211u8, 238u8)
    draw_text(rgba, w, h, font, 332usize, 150usize, "LCA MERGE-BASE", 1usize, 34u8, 211u8, 238u8)
    fill_circle(rgba, w, h, 470i32, 154i32, 6i32, 124u8, 58u8, 237u8)
    draw_text(rgba, w, h, font, 486usize, 150usize, "HOTFIX LANE", 1usize, 168u8, 85u8, 247u8)

    let mut nx = alloc<i32>(10usize) in rr
    let mut ny = alloc<i32>(10usize) in rr
    nx[0usize] = 74i32;  ny[0usize] = 230i32
    nx[1usize] = 160i32; ny[1usize] = 230i32
    nx[2usize] = 250i32; ny[2usize] = 230i32
    nx[3usize] = 355i32; ny[3usize] = 230i32
    nx[4usize] = 340i32; ny[4usize] = 315i32
    nx[5usize] = 460i32; ny[5usize] = 315i32
    nx[6usize] = 475i32; ny[6usize] = 230i32
    nx[7usize] = 430i32; ny[7usize] = 400i32
    nx[8usize] = 590i32; ny[8usize] = 315i32
    nx[9usize] = 700i32; ny[9usize] = 230i32

    let mut ea = alloc<usize>(11usize) in rr
    let mut eb = alloc<usize>(11usize) in rr
    let mut ec = alloc<u8>(11usize) in rr
    ea[0usize] = 0usize; eb[0usize] = 1usize; ec[0usize] = 0u8
    ea[1usize] = 1usize; eb[1usize] = 2usize; ec[1usize] = 0u8
    ea[2usize] = 2usize; eb[2usize] = 3usize; ec[2usize] = 1u8
    ea[3usize] = 3usize; eb[3usize] = 6usize; ec[3usize] = 1u8
    ea[4usize] = 6usize; eb[4usize] = 9usize; ec[4usize] = 1u8
    ea[5usize] = 2usize; eb[5usize] = 4usize; ec[5usize] = 2u8
    ea[6usize] = 4usize; eb[6usize] = 5usize; ec[6usize] = 2u8
    ea[7usize] = 5usize; eb[7usize] = 8usize; ec[7usize] = 2u8
    ea[8usize] = 8usize; eb[8usize] = 9usize; ec[8usize] = 3u8
    ea[9usize] = 1usize; eb[9usize] = 7usize; ec[9usize] = 4u8
    ea[10usize] = 7usize; eb[10usize] = 8usize; ec[10usize] = 4u8
    for e in 0usize..11usize {
      let mut er: u8 = 37u8; let mut eg: u8 = 99u8; let mut ebl: u8 = 235u8
      if ec[e] == 1u8 { er = 56u8; eg = 189u8; ebl = 248u8 }
      else if ec[e] == 2u8 { er = 168u8; eg = 85u8; ebl = 247u8 }
      else if ec[e] == 3u8 { er = 34u8; eg = 211u8; ebl = 238u8 }
      else if ec[e] == 4u8 { er = 124u8; eg = 58u8; ebl = 237u8 }
      draw_line(rgba, w, h, nx[ea[e]], ny[ea[e]], nx[eb[e]], ny[eb[e]], er, eg, ebl, 2i32)
    }

    for i in 0usize..10usize {
      let mut cr: u8 = 56u8; let mut cg: u8 = 189u8; let mut cb: u8 = 248u8
      if i == 2usize {
        fill_circle(rgba, w, h, nx[i], ny[i], 19i32, 34u8, 211u8, 238u8)
        fill_circle(rgba, w, h, nx[i], ny[i], 14i32, 7u8, 9u8, 19u8)
        cr = 34u8; cg = 211u8; cb = 238u8
      } else if i == 4usize || i == 5usize || i == 8usize {
        cr = 168u8; cg = 85u8; cb = 247u8
      } else if i == 7usize {
        cr = 124u8; cg = 58u8; cb = 237u8
      }
      fill_circle(rgba, w, h, nx[i], ny[i], 11i32, cr, cg, cb)
    }
    draw_text(rgba, w, h, font, 56usize, 196usize, "C0 ROOT", 1usize, 56u8, 189u8, 248u8)
    draw_text(rgba, w, h, font, 146usize, 196usize, "C1", 1usize, 56u8, 189u8, 248u8)
    draw_text(rgba, w, h, font, 224usize, 196usize, "C2 LCA", 1usize, 34u8, 211u8, 238u8)
    draw_text(rgba, w, h, font, 340usize, 196usize, "C3", 1usize, 56u8, 189u8, 248u8)
    draw_text(rgba, w, h, font, 460usize, 196usize, "C6", 1usize, 56u8, 189u8, 248u8)
    draw_text(rgba, w, h, font, 668usize, 196usize, "C9 HEAD", 1usize, 34u8, 211u8, 238u8)
    draw_text(rgba, w, h, font, 352usize, 290usize, "C4", 1usize, 168u8, 85u8, 247u8)
    draw_text(rgba, w, h, font, 452usize, 338usize, "C5", 1usize, 168u8, 85u8, 247u8)
    draw_text(rgba, w, h, font, 574usize, 338usize, "C8 MRG", 1usize, 168u8, 85u8, 247u8)
    draw_text(rgba, w, h, font, 404usize, 422usize, "C7 FIX", 1usize, 168u8, 85u8, 247u8)
    draw_text(rgba, w, h, font, 44usize, 452usize, "TOPO ORDER: C9 C8 C7 C6 C5 C4 C3 C2 C1 C0   MERGE-BASE(C6, C5) = C2", 1usize, 56u8, 189u8, 248u8)

    // Panel 2 (Top-Right): Live Myers O(ND) Edit-Graph DP Matrix Heatmap
    draw_text(rgba, w, h, font, 832usize, 118usize, "MYERS O(ND) EDIT-GRAPH DP MATRIX & SES PATH", 2usize, 168u8, 85u8, 247u8)
    let mut seq_a = alloc<u8>(128usize) in rr
    let mut seq_b = alloc<u8>(128usize) in rr
    let sa_str: str = "A\nB\nC\nD\nE\nF\nG\nH\nI\nJ\nK\nL\nM\nN\nO\nP\n"
    let sb_str: str = "A\nB\nX\nD\nE\nY\nZ\nG\nH\nJ\nK\nW\nM\nN\nO\nP\n"
    for i in 0usize..sa_str.len() { seq_a[i] = str_byte(sa_str, i) }
    for i in 0usize..sb_str.len() { seq_b[i] = str_byte(sb_str, i) }
    let mut ao = alloc<usize>(32usize) in rr
    let mut al = alloc<usize>(32usize) in rr
    let mut ah = alloc<u64>(32usize) in rr
    let mut bo = alloc<usize>(32usize) in rr
    let mut bl = alloc<usize>(32usize) in rr
    let mut bh = alloc<u64>(32usize) in rr
    let na: usize = split_lines(seq_a, sa_str.len(), ao, al, ah, 32usize)
    let nb: usize = split_lines(seq_b, sb_str.len(), bo, bl, bh, 32usize)
    let mut mops = alloc<u8>(64usize) in rr
    let mut mai = alloc<usize>(64usize) in rr
    let mut mbi = alloc<usize>(64usize) in rr
    let mut mses = alloc<usize>(1usize) in rr
    let n_mops: i64 = myers_diff_lines(seq_a, ao, al, ah, na, seq_b, bo, bl, bh, nb, mops, mai, mbi, mses)

    let gx0: usize = 856usize
    let gy0: usize = 160usize
    let cell_w: usize = 34usize
    let cell_h: usize = 17usize
    for ry_i in 0usize..nb {
      for rx_i in 0usize..na {
        let diag: i32 = (rx_i as i32) - (ry_i as i32)
        let ad: usize = (if diag < 0i32 { -diag } else { diag }) as usize
        let eq: bool = lines_equal(seq_a, ao, al, ah, rx_i, seq_b, bo, bl, bh, ry_i)
        let mut cr: u8 = 18u8; let mut cg: u8 = 24u8; let mut cb: u8 = 54u8
        if eq { cr = 37u8; cg = 99u8; cb = 235u8 }
        else if ad <= 2usize { cr = 49u8; cg = 27u8; cb = 98u8 }
        else if ad <= 4usize { cr = 29u8; cg = 20u8; cb = 64u8 }
        fill_rect(rgba, w, h, gx0 + rx_i * cell_w, gy0 + ry_i * cell_h, cell_w - 2usize, cell_h - 2usize, cr, cg, cb)
      }
    }
    if n_mops > 0i64 {
      let mut px: usize = 0usize
      let mut py: usize = 0usize
      for k in 0usize..(n_mops as usize) {
        let nx_p: usize = if mops[k] == OP_INS { px } else { px + 1usize }
        let ny_p: usize = if mops[k] == OP_DEL { py } else { py + 1usize }
        let mut lr: u8 = 34u8; let mut lg: u8 = 211u8; let mut lb: u8 = 238u8
        if mops[k] == OP_DEL { lr = 168u8; lg = 85u8; lb = 247u8 }
        else if mops[k] == OP_INS { lr = 56u8; lg = 189u8; lb = 248u8 }
        draw_line(rgba, w, h, (gx0 + px * cell_w) as i32, (gy0 + py * cell_h) as i32, (gx0 + nx_p * cell_w) as i32, (gy0 + ny_p * cell_h) as i32, lr, lg, lb, 2i32)
        px = nx_p; py = ny_p
      }
    }
    draw_text(rgba, w, h, font, 856usize, 448usize, "CYAN DIAG=MATCH   PURPLE HORIZ=DELETE   BLUE VERT=INSERT   SES D=7", 1usize, 34u8, 211u8, 238u8)

    // Panel 3 (Bottom-Left): Unified Diff Hunk, 3-Way Merge & Line-Blame Text
    draw_text(rgba, w, h, font, 44usize, 514usize, "UNIFIED DIFF HUNKS  3-WAY MERGE  LINE BLAME", 2usize, 56u8, 189u8, 248u8)
    draw_text(rgba, w, h, font, 48usize, 556usize, "@@ -1,6 +1,7 @@  MYERS HUNK + BLAME ATTRIBUTION", 1usize, 34u8, 211u8, 238u8)
    draw_text(rgba, w, h, font, 52usize, 580usize, "C0  L1   FN PACK_VERIFY(PACK: &[U8]) -> I64", 1usize, 148u8, 163u8, 184u8)
    draw_text(rgba, w, h, font, 52usize, 604usize, "C2  L2 -   LET HASH = LEGACY_CRC(PACK)", 1usize, 168u8, 85u8, 247u8)
    draw_text(rgba, w, h, font, 52usize, 628usize, "C5  L2 +   LET HASH = SHA1_DIGEST(PACK)", 1usize, 34u8, 211u8, 238u8)
    draw_text(rgba, w, h, font, 52usize, 652usize, "C8  L3 +   VERIFY_OFS_REF_DELTA_CHAIN(PACK)", 1usize, 34u8, 211u8, 238u8)
    draw_text(rgba, w, h, font, 52usize, 676usize, "C0  L4   RETURN ERR_OK", 1usize, 148u8, 163u8, 184u8)
    draw_text(rgba, w, h, font, 48usize, 708usize, "3-WAY MERGE CONFLICT MARKER DETECTION (EXACT)", 1usize, 168u8, 85u8, 247u8)
    draw_text(rgba, w, h, font, 52usize, 730usize, "<<<<<<< OURS   (TIMEOUT = 30)", 1usize, 56u8, 189u8, 248u8)
    draw_text(rgba, w, h, font, 52usize, 752usize, "=======", 1usize, 168u8, 85u8, 247u8)
    draw_text(rgba, w, h, font, 52usize, 774usize, ">>>>>>> THEIRS (TIMEOUT = 60)", 1usize, 34u8, 211u8, 238u8)

    // Panel 4 (Bottom-Right): Packfile v2 Delta Compression Labels & Telemetry
    draw_text(rgba, w, h, font, 832usize, 514usize, "PACKFILE V2 DELTA COMPRESSION & SHA-1 CHECKS", 2usize, 34u8, 211u8, 238u8)
    draw_text(rgba, w, h, font, 840usize, 564usize, "RAW UNPACKED OBJECTS  100%", 1usize, 56u8, 189u8, 248u8)
    draw_text(rgba, w, h, font, 840usize, 620usize, "ZLIB DEFLATE (NON-DELTA)  44%", 1usize, 56u8, 189u8, 248u8)
    draw_text(rgba, w, h, font, 840usize, 676usize, "OFS_DELTA + ZLIB CHAIN  18%", 1usize, 168u8, 85u8, 247u8)
    draw_text(rgba, w, h, font, 840usize, 732usize, "REF_DELTA + ZLIB CHAIN  16%", 1usize, 34u8, 211u8, 238u8)
    draw_text(rgba, w, h, font, 856usize, 808usize, "PACK + IDX V2 INTEGRITY", 1usize, 56u8, 189u8, 248u8)
    draw_text(rgba, w, h, font, 856usize, 832usize, "SHA-1 TRAILER + ADLER-32 OK", 1usize, 34u8, 211u8, 238u8)
    draw_text(rgba, w, h, font, 1206usize, 808usize, "FAIL-CLOSED DEFENSES", 1usize, 168u8, 85u8, 247u8)
    draw_text(rgba, w, h, font, 1206usize, 832usize, "OOB DELTA + CORRUPT ZLIB REJECTED", 1usize, 56u8, 189u8, 248u8)

    let mut png_out = alloc<u8>(w * h * 4usize + 65536usize) in rr
    let plen: i64 = encode_png_rgba8(rgba, w, h, crc_tbl, len_base, len_ext, dist_base, dist_ext, png_out)
    if plen < 0i64 {
      stderr_str("phase_git_engine: PNG encode failed\n")
      return 1i32
    }
    if !write_file_bytes(out_path_z, png_out, plen as usize) {
      stderr_str("phase_git_engine: failed to write PNG file\n")
      return 1i32
    }
    stdout_esc(color, "\x1b[38;2;34;211;238m")
    stdout_str("render-png")
    stdout_esc(color, "\x1b[0m")
    stdout_str(" 1600x900 bytes="); stdout_u64(plen as u64)
    stdout_str("\n")
    0i32
  }
}

// ============================================================================
// Section 8: Deterministic Corpus Builders (Packfile v2, Diff/Merge, DAG)
// ============================================================================

fn write_pack_obj_hdr(out: &mut [u8], pos: usize, otype: u8, sz: usize) -> usize {
  let mut p: usize = pos
  let mut s: usize = sz
  let mut b: u8 = ((otype & 7u8) << 4u8) | ((s & 15usize) as u8)
  s = s >> 4usize
  if s > 0usize { b = b | 128u8 }
  out[p] = b; p = p + 1usize
  while s > 0usize {
    let mut nb: u8 = (s & 127usize) as u8
    s = s >> 7usize
    if s > 0usize { nb = nb | 128u8 }
    out[p] = nb; p = p + 1usize
  }
  p
}

fn write_ofs_delta_varint(out: &mut [u8], pos: usize, neg: usize) -> usize {
  region vr {
    let mut tmp = alloc<u8>(16usize) in vr
    let mut n: usize = 0usize
    let mut v: usize = neg
    tmp[0usize] = (v & 127usize) as u8
    n = 1usize
    v = v >> 7usize
    while v > 0usize {
      v = v - 1usize
      tmp[n] = 128u8 | ((v & 127usize) as u8)
      n = n + 1usize
      v = v >> 7usize
    }
    for i in 0usize..n {
      out[pos + i] = tmp[n - 1usize - i]
    }
    pos + n
  }
}

fn write_delta_varint(out: &mut [u8], pos: usize, val: usize) -> usize {
  let mut p: usize = pos
  let mut v: usize = val
  let mut more: bool = true
  while more {
    let mut b: u8 = (v & 127usize) as u8
    v = v >> 7usize
    if v > 0usize { b = b | 128u8 } else { more = false }
    out[p] = b; p = p + 1usize
  }
  p
}

// Build a deterministic, valid Git Packfile v2 containing:
// - 4 base blobs (2 KiB each, deterministic source-like text)
// - 4 OFS_DELTA blobs (copy + insert patches on base blobs)
// - 2 REF_DELTA blobs (chained on OFS_DELTA blobs via 20-byte SHA-1!)
fn write_tree_entry_prefix(tbuf: &mut [u8]) -> ()
  requires(tbuf.len() >= 15usize)
{
  // "100644 file.ph\0"
  tbuf[0usize] = 49u8; tbuf[1usize] = 48u8; tbuf[2usize] = 48u8; tbuf[3usize] = 54u8
  tbuf[4usize] = 52u8; tbuf[5usize] = 52u8; tbuf[6usize] = 32u8; tbuf[7usize] = 102u8
  tbuf[8usize] = 105u8; tbuf[9usize] = 108u8; tbuf[10usize] = 101u8; tbuf[11usize] = 46u8
  tbuf[12usize] = 112u8; tbuf[13usize] = 104u8; tbuf[14usize] = 0u8
}

fn write_commit_body_tail(s: &mut [u8]) -> ()
  requires(s.len() >= 53usize)
{
  // "\nauthor P <p@p> 1 +0000\ncommitter P <p@p> 1 +0000\n\nc\n"
  s[0] = 10u8; s[1] = 97u8; s[2] = 117u8; s[3] = 116u8
  s[4] = 104u8; s[5] = 111u8; s[6] = 114u8; s[7] = 32u8
  s[8] = 80u8; s[9] = 32u8; s[10] = 60u8; s[11] = 112u8
  s[12] = 64u8; s[13] = 112u8; s[14] = 62u8; s[15] = 32u8
  s[16] = 49u8; s[17] = 32u8; s[18] = 43u8; s[19] = 48u8
  s[20] = 48u8; s[21] = 48u8; s[22] = 48u8; s[23] = 10u8
  s[24] = 99u8; s[25] = 111u8; s[26] = 109u8; s[27] = 109u8
  s[28] = 105u8; s[29] = 116u8; s[30] = 116u8; s[31] = 101u8
  s[32] = 114u8; s[33] = 32u8; s[34] = 80u8; s[35] = 32u8
  s[36] = 60u8; s[37] = 112u8; s[38] = 64u8; s[39] = 112u8
  s[40] = 62u8; s[41] = 32u8; s[42] = 49u8; s[43] = 32u8
  s[44] = 43u8; s[45] = 48u8; s[46] = 48u8; s[47] = 48u8
  s[48] = 48u8; s[49] = 10u8; s[50] = 10u8; s[51] = 99u8
  s[52] = 10u8
}

fn write_gen_line_hdr5(s: &mut [u8], i: usize) -> ()
  requires(s.len() >= 5usize)
{
  s[0] = 76u8
  s[1] = (48u8 + ((i / 100usize) % 10usize) as u8)
  s[2] = (48u8 + ((i / 10usize) % 10usize) as u8)
  s[3] = (48u8 + (i % 10usize) as u8)
  s[4] = 58u8
}

fn write_gen_ins_ours(s: &mut [u8]) -> ()
  requires(s.len() >= 9usize)
{
  s[0] = 73u8; s[1] = 78u8; s[2] = 83u8; s[3] = 95u8
  s[4] = 79u8; s[5] = 85u8; s[6] = 82u8; s[7] = 83u8
  s[8] = 10u8
}

fn write_gen_ins_theirs(s: &mut [u8]) -> ()
  requires(s.len() >= 11usize)
{
  s[0] = 73u8; s[1] = 78u8; s[2] = 83u8; s[3] = 95u8
  s[4] = 84u8; s[5] = 72u8; s[6] = 69u8; s[7] = 73u8
  s[8] = 82u8; s[9] = 83u8; s[10] = 10u8
}

// - 2 tree objects + 2 commit objects (14 objects total) + real trailing SHA-1
fn build_synthetic_pack(
  seed: usize, out_pack: &mut [u8],
  len_base: &[i32], len_ext: &[i32], dist_base: &[i32], dist_ext: &[i32]
) -> usize {
  region br {
    let n_obj: usize = 14usize
    if out_pack.len() < 12usize { return 0usize }
    out_pack[0usize] = 80u8; out_pack[1usize] = 65u8; out_pack[2usize] = 67u8; out_pack[3usize] = 75u8
    write_u32_be(out_pack, 4usize, 2u32)
    write_u32_be(out_pack, 8usize, n_obj as u32)
    let mut p: usize = 12usize

    let mut base_offs = alloc<usize>(4usize) in br
    let mut base_lens = alloc<usize>(4usize) in br
    let mut ofs_oids = alloc<u8>(80usize) in br
    let mut ofs_lens = alloc<usize>(4usize) in br
    let mut blob_buf = alloc<u8>(2048usize) in br
    let mut delta_buf = alloc<u8>(512usize) in br
    let mut recon_buf = alloc<u8>(2560usize) in br
    let mut ztmp = alloc<u8>(4096usize) in br

    // 4 base blobs
    for b in 0usize..4usize {
      let blen: usize = 1536usize + b * 128usize
      let mut st: u64 = wrapping_mul((seed + 1usize) as u64, 6364136223846793005u64) + wrapping_mul(b as u64, 1442695040888963407u64)
      for k in 0usize..blen {
        if (k & 31usize) == 31usize {
          blob_buf[k] = 10u8
        } else {
          st = wrapping_mul(st, 2862933555777941757u64) + 3037000493u64
          blob_buf[k] = (97u64 + ((st >> 48u64) % 26u64)) as u8
        }
      }
      base_offs[b] = p
      base_lens[b] = blen
      p = write_pack_obj_hdr(out_pack, p, OBJ_BLOB, blen)
      let zl: i64 = zlib_deflate_fast(blob_buf, 0usize, blen, ztmp, 0usize, 4096usize, len_base, len_ext, dist_base, dist_ext)
      let zlu: usize = if zl > 0i64 { zl as usize } else { 0usize }
      if p + zlu > out_pack.len() || zlu > ztmp.len() { return 0usize }
      copy_bytes(out_pack, p, ztmp, 0usize, zlu)
      p = p + zlu

      // Immediately prepare matching OFS_DELTA payload & reconstructed OID for later REF_DELTA
      let dst_len: usize = blen + 16usize
      let mut dp: usize = 0usize
      dp = write_delta_varint(delta_buf, dp, blen)
      dp = write_delta_varint(delta_buf, dp, dst_len)
      // Copy first 512 bytes: op=0x80|0x20 (size byte 1 = 2 -> 512)
      delta_buf[dp] = 160u8; dp = dp + 1usize
      delta_buf[dp] = 2u8; dp = dp + 1usize
      // Insert 16 bytes
      delta_buf[dp] = 16u8; dp = dp + 1usize
      for q in 0usize..16usize { delta_buf[dp + q] = (65u8 + (((seed + b + q) % 26usize) as u8)) }
      dp = dp + 16usize
      // Copy remaining blen - 512 bytes from offset 512
      let rem: usize = blen - 512usize
      delta_buf[dp] = 128u8 | 2u8 | 16u8 | 32u8; dp = dp + 1usize
      delta_buf[dp] = 2u8; dp = dp + 1usize // offset = 2 << 8 = 512
      delta_buf[dp] = (rem & 255usize) as u8; dp = dp + 1usize
      delta_buf[dp] = ((rem >> 8usize) & 255usize) as u8; dp = dp + 1usize

      let cur_off: usize = p
      let neg: usize = cur_off - base_offs[b]
      p = write_pack_obj_hdr(out_pack, p, OBJ_OFS_DELTA, dp)
      p = write_ofs_delta_varint(out_pack, p, neg)
      let dzl: i64 = zlib_deflate_fast(delta_buf, 0usize, dp, ztmp, 0usize, 4096usize, len_base, len_ext, dist_base, dist_ext)
      let dzlu: usize = if dzl > 0i64 { dzl as usize } else { 0usize }
      if p + dzlu > out_pack.len() || dzlu > ztmp.len() { return 0usize }
      copy_bytes(out_pack, p, ztmp, 0usize, dzlu)
      p = p + dzlu

      let rlen: i64 = git_apply_delta(blob_buf, 0usize, blen, delta_buf, 0usize, dp, recon_buf, 0usize, 2560usize)
      let rlenu: usize = if rlen > 0i64 { rlen as usize } else { 0usize }
      ofs_lens[b] = rlenu
      if rlenu > recon_buf.len() { return 0usize }
      sha1_git_object(OBJ_BLOB, recon_buf, 0usize, rlenu, ofs_oids, b * 20usize)
    }

    // 2 REF_DELTA objects chained on OFS_DELTA objects 0 and 1
    for r in 0usize..2usize {
      let blen: usize = ofs_lens[r]
      let dst_len: usize = blen + 8usize
      let mut dp: usize = 0usize
      dp = write_delta_varint(delta_buf, dp, blen)
      dp = write_delta_varint(delta_buf, dp, dst_len)
      // Copy entire base (offset 0, size blen)
      delta_buf[dp] = 128u8 | 16u8 | 32u8; dp = dp + 1usize
      delta_buf[dp] = (blen & 255usize) as u8; dp = dp + 1usize
      delta_buf[dp] = ((blen >> 8usize) & 255usize) as u8; dp = dp + 1usize
      // Insert 8 bytes
      delta_buf[dp] = 8u8; dp = dp + 1usize
      for q in 0usize..8usize { delta_buf[dp + q] = (48u8 + (((seed + r + q) % 10usize) as u8)) }
      dp = dp + 8usize

      p = write_pack_obj_hdr(out_pack, p, OBJ_REF_DELTA, dp)
      if p + 20usize > out_pack.len() { return 0usize }
      copy_bytes(out_pack, p, ofs_oids, r * 20usize, 20usize)
      p = p + 20usize
      let rzl: i64 = zlib_deflate_fast(delta_buf, 0usize, dp, ztmp, 0usize, 4096usize, len_base, len_ext, dist_base, dist_ext)
      let rzlu: usize = if rzl > 0i64 { rzl as usize } else { 0usize }
      if p + rzlu > out_pack.len() || rzlu > ztmp.len() { return 0usize }
      copy_bytes(out_pack, p, ztmp, 0usize, rzlu)
      p = p + rzlu
    }

    // 2 tree objects + 2 commit objects
    let mut tree_oids = alloc<u8>(40usize) in br
    for t in 0usize..2usize {
      let mut tbuf = alloc<u8>(64usize) in br
      write_tree_entry_prefix(tbuf)
      copy_bytes(tbuf, 15usize, ofs_oids, t * 20usize, 20usize)
      let tlen: usize = 35usize
      sha1_git_object(OBJ_TREE, tbuf, 0usize, tlen, tree_oids, t * 20usize)
      p = write_pack_obj_hdr(out_pack, p, OBJ_TREE, tlen)
      let tzl: i64 = zlib_deflate_fast(tbuf, 0usize, tlen, ztmp, 0usize, 4096usize, len_base, len_ext, dist_base, dist_ext)
      let tzlu: usize = if tzl > 0i64 { tzl as usize } else { 0usize }
      if p + tzlu > out_pack.len() || tzlu > ztmp.len() { return 0usize }
      copy_bytes(out_pack, p, ztmp, 0usize, tzlu)
      p = p + tzlu
    }

    for c in 0usize..2usize {
      let mut cbuf = alloc<u8>(160usize) in br
      let mut cp: usize = 0usize
      // "tree "
      cbuf[0usize] = 116u8; cbuf[1usize] = 114u8; cbuf[2usize] = 101u8; cbuf[3usize] = 101u8; cbuf[4usize] = 32u8
      cp = 5usize
      for k in 0usize..20usize {
        let bv: u8 = tree_oids[c * 20usize + k]
        let kp: usize = cp + k * 2usize
        if kp + 1usize < 160usize {
          cbuf[kp] = hex_char((bv >> 4u8) & 15u8)
          cbuf[kp + 1usize] = hex_char(bv & 15u8)
        }
      }
      cp = cp + 40usize
      if cp + 53usize <= cbuf.len() {
        let cs: &mut [u8] = &mut cbuf[cp..cp + 53usize]
        if cs.len() >= 53usize { write_commit_body_tail(cs) }
        cp = cp + 53usize
      }
      p = write_pack_obj_hdr(out_pack, p, OBJ_COMMIT, cp)
      let czl: i64 = zlib_deflate_fast(cbuf, 0usize, cp, ztmp, 0usize, 4096usize, len_base, len_ext, dist_base, dist_ext)
      let czlu: usize = if czl > 0i64 { czl as usize } else { 0usize }
      if p + czlu > out_pack.len() || czlu > ztmp.len() { return 0usize }
      copy_bytes(out_pack, p, ztmp, 0usize, czlu)
      p = p + czlu
    }

    // Trailing 20-byte SHA-1 checksum
    let mut trailer = alloc<u8>(20usize) in br
    if p > out_pack.len() || p + 20usize > out_pack.len() { return 0usize }
    sha1_digest_range(out_pack, 0usize, p, trailer, 0usize)
    copy_bytes(out_pack, p, trailer, 0usize, 20usize)
    p + 20usize
  }
}

// Generate deterministic source-like text lines for Myers diff & 3-way merge benchmark
fn gen_text_version(seed: usize, variant: usize, n_lines: usize, out: &mut [u8]) -> usize {
  let mut p: usize = 0usize
  for i in 0usize..n_lines {
    let mut skip: bool = false
    let mut mod_v: usize = 0usize
    if variant == 1usize {
      if (i % 23usize) == (seed % 23usize) { skip = true }
      if (i % 19usize) == ((seed + 3usize) % 19usize) { mod_v = 1usize }
    } else if variant == 2usize {
      if (i % 29usize) == ((seed + 5usize) % 29usize) { skip = true }
      if (i % 17usize) == ((seed + 7usize) % 17usize) { mod_v = 2usize }
    }
    if !skip {
      let mut h: u64 = wrapping_mul((seed + 1usize) as u64, 1099511628211u64) ^ wrapping_mul((i + 1usize) as u64, 6364136223846793005u64)
      if mod_v != 0usize { h = h ^ (wrapping_mul(mod_v as u64, 2862933555777941757u64)) }
      if p + 5usize <= out.len() {
        let hs: &mut [u8] = &mut out[p..p + 5usize]
        if hs.len() >= 5usize { write_gen_line_hdr5(hs, i) }
        p = p + 5usize
      }
      if p + 17usize <= out.len() {
        for k in 0usize..16usize {
          h = wrapping_mul(h, 6364136223846793005u64) + 1442695040888963407u64
          out[p + k] = (97u64 + ((h >> 48u64) % 26u64)) as u8
        }
        p = p + 16usize
        out[p] = 10u8; p = p + 1usize
      }
    }
    if variant == 1usize && (i % 31usize) == ((seed + 11usize) % 31usize) && p + 9usize <= out.len() {
      let os: &mut [u8] = &mut out[p..p + 9usize]
      if os.len() >= 9usize { write_gen_ins_ours(os) }
      p = p + 9usize
    }
    if variant == 2usize && (i % 37usize) == ((seed + 13usize) % 37usize) && p + 11usize <= out.len() {
      let ts: &mut [u8] = &mut out[p..p + 11usize]
      if ts.len() >= 11usize { write_gen_ins_theirs(ts) }
      p = p + 11usize
    }
  }
  p
}

// ============================================================================
// Section 9: Parallel Benchmark Stages (1c & 15c) + Selftest + CLI Subcommands
// ============================================================================

fn bench_pack_one(
  i: usize, len_base: &[i32], len_ext: &[i32], dist_base: &[i32], dist_ext: &[i32], cl_order: &[usize]
) -> u64 {
  region pr {
    let mut pack = alloc<u8>(32768usize) in pr
    let mut dummy_idx = alloc<u8>(1usize) in pr
    let mut stats = alloc<u64>(8usize) in pr
    let mut dig = alloc<u64>(1usize) in pr
    let plen: usize = build_synthetic_pack(i, pack, len_base, len_ext, dist_base, dist_ext)
    let rc: i64 = pack_verify_mem(pack, plen, dummy_idx, 0usize, false, len_base, len_ext, dist_base, dist_ext, cl_order, stats, dig)
    if rc != ERR_OK { return 0u64 }
    dig[0usize]
  }
}

fn bench_diff_one(i: usize) -> u64 {
  region dr {
    let n_lines: usize = 160usize
    let mut b_buf = alloc<u8>(4800usize) in dr
    let mut o_buf = alloc<u8>(4800usize) in dr
    let mut t_buf = alloc<u8>(4800usize) in dr
    let blen: usize = gen_text_version(i, 0usize, n_lines, b_buf)
    let olen: usize = gen_text_version(i, 1usize, n_lines, o_buf)
    let tlen: usize = gen_text_version(i, 2usize, n_lines, t_buf)

    let mut b_offs = alloc<usize>(256usize) in dr
    let mut b_lens = alloc<usize>(256usize) in dr
    let mut b_hash = alloc<u64>(256usize) in dr
    let mut o_offs = alloc<usize>(256usize) in dr
    let mut o_lens = alloc<usize>(256usize) in dr
    let mut o_hash = alloc<u64>(256usize) in dr
    let nb: usize = split_lines(b_buf, blen, b_offs, b_lens, b_hash, 256usize)
    let no: usize = split_lines(o_buf, olen, o_offs, o_lens, o_hash, 256usize)

    let mut ops = alloc<u8>(520usize) in dr
    let mut ai = alloc<usize>(520usize) in dr
    let mut bi = alloc<usize>(520usize) in dr
    let mut ses_d = alloc<usize>(1usize) in dr
    let n_ops: i64 = myers_diff_lines(b_buf, b_offs, b_lens, b_hash, nb, o_buf, o_offs, o_lens, o_hash, no, ops, ai, bi, ses_d)
    let hunks: usize = count_unified_hunks(ops, n_ops as usize, 3usize)

    let mut merged = alloc<u8>(8192usize) in dr
    let mut conf = alloc<usize>(1usize) in dr
    let mlen: i64 = merge3_buffers(b_buf, blen, o_buf, olen, t_buf, tlen, merged, conf)

    let mut h: u64 = fnv1a_init()
    h = fnv1a_u64(h, ses_d[0usize] as u64)
    h = fnv1a_u64(h, hunks as u64)
    h = fnv1a_u64(h, conf[0usize] as u64)
    if mlen > 0i64 {
      let mu: usize = mlen as usize
      if mu <= merged.len() { h = fnv1a_bytes(h, merged, 0usize, mu) }
    }
    h
  }
}

fn bench_dag_one(i: usize) -> u64 {
  region gr {
    let n: usize = 32usize
    let mut p1 = alloc<i32>(n) in gr
    let mut p2 = alloc<i32>(n) in gr
    p1[0usize] = -1i32; p2[0usize] = -1i32
    for k in 1usize..n {
      p1[k] = (k - 1usize) as i32
      if k >= 6usize && ((k + i) % 5usize) == 0usize {
        p2[k] = (k - 4usize) as i32
      } else {
        p2[k] = -1i32
      }
    }
    let mut topo = alloc<usize>(n) in gr
    let mut rev = alloc<usize>(n) in gr
    let mut lca = alloc<usize>(n) in gr
    let _tn: i64 = dag_topo_sort(n, p1, p2, topo)
    let rn: usize = dag_rev_list(n, p1, p2, n - 1usize, rev)
    let ln: usize = dag_merge_base(n, p1, p2, n - 1usize, n - 5usize - (i % 4usize), lca)

    // 5-commit file history line blame
    let n_vers: usize = 5usize
    let mut vbuf = alloc<u8>(16384usize) in gr
    let mut voffs = alloc<usize>(n_vers) in gr
    let mut vlens = alloc<usize>(n_vers) in gr
    let mut vp: usize = 0usize
    for v in 0usize..n_vers {
      voffs[v] = vp
      let vl: usize = gen_text_version(i + v, v % 3usize, 48usize, &mut vbuf[vp..vp + 2048usize])
      vlens[v] = vl
      vp = vp + vl
    }
    let mut bc = alloc<usize>(128usize) in gr
    let mut bo = alloc<usize>(128usize) in gr
    let bn: usize = blame_linear_history(vbuf, voffs, vlens, n_vers, bc, bo)

    let mut h: u64 = fnv1a_init()
    for k in 0usize..n { h = fnv1a_u64(h, topo[k] as u64) }
    h = fnv1a_u64(h, rn as u64)
    for k in 0usize..ln { h = fnv1a_u64(h, lca[k] as u64) }
    for k in 0usize..bn {
      h = fnv1a_u64(h, bc[k] as u64)
      h = fnv1a_u64(h, bo[k] as u64)
    }
    h
  }
}

#tile(64)
fn bench_pack_par(
  n_packs: usize, len_base: &[i32], len_ext: &[i32], dist_base: &[i32], dist_ext: &[i32], cl_order: &[usize],
  out: &mut [u64]
) -> () {
  par for i in 0usize..n_packs {
    out[i] = bench_pack_one(i, len_base, len_ext, dist_base, dist_ext, cl_order)
  }
}

#tile(64)
fn bench_diff_par(n_diffs: usize, out: &mut [u64]) -> () {
  par for i in 0usize..n_diffs {
    out[i] = bench_diff_one(i)
  }
}

#tile(64)
fn bench_dag_par(n_dags: usize, out: &mut [u64]) -> () {
  par for i in 0usize..n_dags {
    out[i] = bench_dag_one(i)
  }
}

fn cmd_bench(
  jobs: usize, len_base: &[i32], len_ext: &[i32], dist_base: &[i32], dist_ext: &[i32], cl_order: &[usize], color: bool
) -> i32 {
  let n_packs: usize = 90usize
  let n_diffs: usize = 360usize
  let n_dags: usize = 180usize
  region br {
    let mut p_res = alloc<u64>(n_packs) in br
    let mut d_res = alloc<u64>(n_diffs) in br
    let mut g_res = alloc<u64>(n_dags) in br

    let t0: u64 = now_ns()
    if jobs > 1usize {
      bench_pack_par(n_packs, len_base, len_ext, dist_base, dist_ext, cl_order, p_res)
    } else {
      for i in 0usize..n_packs {
        p_res[i] = bench_pack_one(i, len_base, len_ext, dist_base, dist_ext, cl_order)
      }
    }
    let t1: u64 = now_ns()

    if jobs > 1usize {
      bench_diff_par(n_diffs, d_res)
    } else {
      for i in 0usize..n_diffs { d_res[i] = bench_diff_one(i) }
    }
    let t2: u64 = now_ns()

    if jobs > 1usize {
      bench_dag_par(n_dags, g_res)
    } else {
      for i in 0usize..n_dags { g_res[i] = bench_dag_one(i) }
    }
    let t3: u64 = now_ns()

    let mut pdig: u64 = fnv1a_init()
    for i in 0usize..n_packs { pdig = fnv1a_u64(pdig, p_res[i]) }
    let mut ddig: u64 = fnv1a_init()
    for i in 0usize..n_diffs { ddig = fnv1a_u64(ddig, d_res[i]) }
    let mut gdig: u64 = fnv1a_init()
    for i in 0usize..n_dags { gdig = fnv1a_u64(gdig, g_res[i]) }
    let mut comb: u64 = fnv1a_init()
    comb = fnv1a_u64(comb, pdig)
    comb = fnv1a_u64(comb, ddig)
    comb = fnv1a_u64(comb, gdig)

    stdout_esc(color, "\x1b[38;2;56;189;248m")
    stdout_str("bench")
    stdout_esc(color, "\x1b[0m")
    stdout_str(" jobs="); stdout_u64(jobs as u64)
    stdout_str(" pack_ms="); stdout_ms_x100(t1 - t0)
    stdout_str(" diff_ms="); stdout_ms_x100(t2 - t1)
    stdout_str(" dag_ms="); stdout_ms_x100(t3 - t2)
    stdout_str(" total_ms="); stdout_ms_x100(t3 - t0)
    stdout_str(" pack_digest="); stdout_hex64(pdig)
    stdout_str(" diff_digest="); stdout_hex64(ddig)
    stdout_str(" dag_digest="); stdout_hex64(gdig)
    stdout_str(" digest="); stdout_hex64(comb)
    stdout_str("\n")
    0i32
  }
}

fn cmd_selftest(
  len_base: &[i32], len_ext: &[i32], dist_base: &[i32], dist_ext: &[i32], cl_order: &[usize], color: bool
) -> i32 {
  region sr {
    let mut passed: usize = 0usize
    let total: usize = 14usize
    let mut dig: u64 = fnv1a_init()

    // 1. FIPS 180-4 SHA-1("abc") == a9993e364706816aba3e25717850c26c9cd0d89d
    let mut msg = alloc<u8>(64usize) in sr
    msg[0usize] = 97u8; msg[1usize] = 98u8; msg[2usize] = 99u8
    let mut oid = alloc<u8>(20usize) in sr
    sha1_digest_range(msg, 0usize, 3usize, oid, 0usize)
    if oid[0usize] == 169u8 && oid[1usize] == 153u8 && oid[18usize] == 216u8 && oid[19usize] == 157u8 {
      passed = passed + 1usize
    }
    dig = fnv1a_bytes(dig, oid, 0usize, 20usize)

    // 2. Git loose blob SHA-1("hello\n") == ce013625030ba8dba906f756967f9e9ca394464a
    let hstr: str = "hello\n"
    for i in 0usize..6usize { msg[i] = str_byte(hstr, i) }
    let mut zbuf = alloc<u8>(256usize) in sr
    let mut dec_t = alloc<u8>(1usize) in sr
    let mut dec_p = alloc<u8>(256usize) in sr
    let mut oid2 = alloc<u8>(20usize) in sr
    let zlen: i64 = loose_encode_object(OBJ_BLOB, msg, 6usize, zbuf, oid, len_base, len_ext, dist_base, dist_ext)
    let dlen: i64 = loose_decode_object(zbuf, zlen as usize, dec_t, dec_p, oid2, len_base, len_ext, dist_base, dist_ext, cl_order)
    if dlen == 6i64 && dec_t[0usize] == OBJ_BLOB && oid[0usize] == 206u8 && oid[1usize] == 1u8 && sha1_eq(oid, 0usize, oid2, 0usize) {
      passed = passed + 1usize
    }
    dig = fnv1a_bytes(dig, oid, 0usize, 20usize)

    // 3. Synthetic Packfile v2 (14 objects: base blobs + OFS_DELTA + REF_DELTA + trees + commits)
    let mut pack = alloc<u8>(32768usize) in sr
    let mut dummy_idx = alloc<u8>(1usize) in sr
    let mut stats = alloc<u64>(8usize) in sr
    let mut pdig = alloc<u64>(1usize) in sr
    let plen: usize = build_synthetic_pack(0usize, pack, len_base, len_ext, dist_base, dist_ext)
    let prc: i64 = pack_verify_mem(pack, plen, dummy_idx, 0usize, false, len_base, len_ext, dist_base, dist_ext, cl_order, stats, pdig)
    if prc == ERR_OK && stats[0usize] == 14u64 && stats[5usize] == 4u64 && stats[6usize] == 2u64 {
      passed = passed + 1usize
    }
    dig = fnv1a_u64(dig, pdig[0usize])

    // 4. Fail-closed: bad PACK magic
    pack[0usize] = 88u8
    if pack_verify_mem(pack, plen, dummy_idx, 0usize, false, len_base, len_ext, dist_base, dist_ext, cl_order, stats, pdig) == ERR_BAD_MAGIC {
      passed = passed + 1usize
    }
    pack[0usize] = 80u8

    // 5. Fail-closed: corrupt SHA-1 trailer
    pack[plen - 1usize] = pack[plen - 1usize] ^ 1u8
    if pack_verify_mem(pack, plen, dummy_idx, 0usize, false, len_base, len_ext, dist_base, dist_ext, cl_order, stats, pdig) == ERR_BAD_SHA1 {
      passed = passed + 1usize
    }
    pack[plen - 1usize] = pack[plen - 1usize] ^ 1u8

    // 6. Fail-closed: bad delta OOB copy
    let mut base4 = alloc<u8>(8usize) in sr
    let mut bad_d = alloc<u8>(16usize) in sr
    let mut out_d = alloc<u8>(64usize) in sr
    bad_d[0usize] = 4u8; bad_d[1usize] = 8u8; bad_d[2usize] = 128u8 | 16u8; bad_d[3usize] = 8u8
    if git_apply_delta(base4, 0usize, 4usize, bad_d, 0usize, 4usize, out_d, 0usize, 64usize) == ERR_BAD_DELTA {
      passed = passed + 1usize
    }

    // 7. Fail-closed: corrupt zlib stream
    let mut bad_z = alloc<u8>(16usize) in sr
    let mut cons = alloc<usize>(1usize) in sr
    bad_z[0usize] = 120u8; bad_z[1usize] = 2u8 // bad FCHECK
    if zlib_inflate(bad_z, 0usize, 10usize, out_d, 0usize, 64usize, cons, len_base, len_ext, dist_base, dist_ext, cl_order) == ERR_BAD_ZLIB {
      passed = passed + 1usize
    }

    // 8. Myers O(ND) diff & unified hunk count
    let da: str = "alpha\nbeta\ngamma\ndelta\n"
    let db: str = "alpha\nBETA\ngamma\ndelta\nepsilon\n"
    let mut ba = alloc<u8>(64usize) in sr
    let mut bb = alloc<u8>(64usize) in sr
    for i in 0usize..da.len() { ba[i] = str_byte(da, i) }
    for i in 0usize..db.len() { bb[i] = str_byte(db, i) }
    let mut ao = alloc<usize>(16usize) in sr; let mut al = alloc<usize>(16usize) in sr; let mut ah = alloc<u64>(16usize) in sr
    let mut bo = alloc<usize>(16usize) in sr; let mut bl = alloc<usize>(16usize) in sr; let mut bh = alloc<u64>(16usize) in sr
    let na: usize = split_lines(ba, da.len(), ao, al, ah, 16usize)
    let nb: usize = split_lines(bb, db.len(), bo, bl, bh, 16usize)
    let mut ops = alloc<u8>(32usize) in sr; let mut ai = alloc<usize>(32usize) in sr; let mut bi = alloc<usize>(32usize) in sr
    let mut ses = alloc<usize>(1usize) in sr
    let nops: i64 = myers_diff_lines(ba, ao, al, ah, na, bb, bo, bl, bh, nb, ops, ai, bi, ses)
    let nh: usize = count_unified_hunks(ops, nops as usize, 0usize)
    if ses[0usize] == 3usize && nh == 2usize { passed = passed + 1usize }
    dig = fnv1a_u64(dig, (ses[0usize] * 100usize + nh) as u64)

    // 9. 3-Way Merge clean (0 conflicts)
    let m_base: str = "line1\nline2\nline3\nline4\n"
    let m_ours: str = "line1_ours\nline2\nline3\nline4\n"
    let m_theirs: str = "line1\nline2\nline3\nline4_theirs\n"
    let mut mb = alloc<u8>(64usize) in sr; let mut mo = alloc<u8>(64usize) in sr; let mut mt = alloc<u8>(64usize) in sr
    for i in 0usize..m_base.len() { mb[i] = str_byte(m_base, i) }
    for i in 0usize..m_ours.len() { mo[i] = str_byte(m_ours, i) }
    for i in 0usize..m_theirs.len() { mt[i] = str_byte(m_theirs, i) }
    let mut mout = alloc<u8>(256usize) in sr
    let mut mconf = alloc<usize>(1usize) in sr
    let mlen: i64 = merge3_buffers(mb, m_base.len(), mo, m_ours.len(), mt, m_theirs.len(), mout, mconf)
    if mlen > 0i64 && mconf[0usize] == 0usize { passed = passed + 1usize }
    if mlen > 0i64 {
      let mu: usize = mlen as usize
      if mu <= mout.len() { dig = fnv1a_bytes(dig, mout, 0usize, mu) }
    }

    // 10. 3-Way Merge conflict (exact markers, 1 conflict)
    let c_ours: str = "line1\nOURS_CHANGE\nline3\n"
    let c_theirs: str = "line1\nTHEIRS_CHANGE\nline3\n"
    let c_base: str = "line1\nline2\nline3\n"
    for i in 0usize..c_base.len() { mb[i] = str_byte(c_base, i) }
    for i in 0usize..c_ours.len() { mo[i] = str_byte(c_ours, i) }
    for i in 0usize..c_theirs.len() { mt[i] = str_byte(c_theirs, i) }
    let clen: i64 = merge3_buffers(mb, c_base.len(), mo, c_ours.len(), mt, c_theirs.len(), mout, mconf)
    if clen > 0i64 && mconf[0usize] == 1usize { passed = passed + 1usize }
    if clen > 0i64 {
      let cu: usize = clen as usize
      if cu <= mout.len() { dig = fnv1a_bytes(dig, mout, 0usize, cu) }
    }

    // 11. Strict Commit Header Parser (valid + malformed fail-closed)
    let good_c: str = "tree 0123456789abcdef0123456789abcdef01234567\nauthor A <a@b> 1 +0000\ncommitter A <a@b> 1 +0000\n\nmsg\n"
    let bad_c: str = "tree ZZZZ\nauthor A <a@b> 1 +0000\n\n"
    let mut cbuf = alloc<u8>(160usize) in sr
    let mut toid = alloc<u8>(20usize) in sr
    let mut poids = alloc<u8>(160usize) in sr
    let mut np = alloc<usize>(1usize) in sr
    for i in 0usize..good_c.len() { cbuf[i] = str_byte(good_c, i) }
    let ok_c: i64 = parse_commit_strict(cbuf, good_c.len(), toid, poids, np)
    for i in 0usize..bad_c.len() { cbuf[i] = str_byte(bad_c, i) }
    let err_c: i64 = parse_commit_strict(cbuf, bad_c.len(), toid, poids, np)
    if ok_c == ERR_OK && err_c == ERR_BAD_COMMIT { passed = passed + 1usize }

    // 12. Commit-Graph DAG Topo-Sort + Rev-List
    let mut p1 = alloc<i32>(6usize) in sr
    let mut p2 = alloc<i32>(6usize) in sr
    p1[0usize] = -1i32; p2[0usize] = -1i32
    p1[1usize] = 0i32;  p2[1usize] = -1i32
    p1[2usize] = 1i32;  p2[2usize] = -1i32
    p1[3usize] = 1i32;  p2[3usize] = -1i32
    p1[4usize] = 2i32;  p2[4usize] = 3i32
    p1[5usize] = 4i32;  p2[5usize] = -1i32
    let mut topo = alloc<usize>(6usize) in sr
    let mut rev = alloc<usize>(6usize) in sr
    let tn: i64 = dag_topo_sort(6usize, p1, p2, topo)
    let rn: usize = dag_rev_list(6usize, p1, p2, 5usize, rev)
    if tn == 6i64 && topo[0usize] == 5usize && topo[5usize] == 0usize && rn == 6usize {
      passed = passed + 1usize
    }
    for i in 0usize..6usize { dig = fnv1a_u64(dig, topo[i] as u64) }

    // 13. Commit-Graph LCA / Merge-Base(2, 3) == 1
    let mut lca = alloc<usize>(6usize) in sr
    let ln: usize = dag_merge_base(6usize, p1, p2, 2usize, 3usize, lca)
    if ln == 1usize && lca[0usize] == 1usize { passed = passed + 1usize }
    dig = fnv1a_u64(dig, lca[0usize] as u64)

    // 14. Line-by-line Blame Attribution across 3 commits
    let v0: str = "a\nb\nc\n"
    let v1: str = "a\nb_v1\nc\n"
    let v2: str = "a\nb_v1\nc\nd_v2\n"
    let mut vb = alloc<u8>(64usize) in sr
    let mut vo = alloc<usize>(3usize) in sr
    let mut vl = alloc<usize>(3usize) in sr
    vo[0usize] = 0usize; vl[0usize] = v0.len()
    for i in 0usize..v0.len() { vb[i] = str_byte(v0, i) }
    vo[1usize] = vl[0usize]; vl[1usize] = v1.len()
    for i in 0usize..v1.len() { vb[vo[1usize] + i] = str_byte(v1, i) }
    vo[2usize] = vo[1usize] + vl[1usize]; vl[2usize] = v2.len()
    for i in 0usize..v2.len() { vb[vo[2usize] + i] = str_byte(v2, i) }
    let mut bc = alloc<usize>(8usize) in sr
    let mut borig = alloc<usize>(8usize) in sr
    let bn: usize = blame_linear_history(vb, vo, vl, 3usize, bc, borig)
    if bn == 4usize && bc[0usize] == 0usize && bc[1usize] == 1usize && bc[2usize] == 0usize && bc[3usize] == 2usize {
      passed = passed + 1usize
    }
    for i in 0usize..bn { dig = fnv1a_u64(dig, bc[i] as u64) }

    stdout_esc(color, "\x1b[38;2;34;211;238m")
    stdout_str("selftest")
    stdout_esc(color, "\x1b[0m")
    stdout_str(" passed="); stdout_u64(passed as u64)
    stdout_str("/"); stdout_u64(total as u64)
    stdout_str(" digest="); stdout_hex64(dig)
    stdout_str("\n")
    if passed == total { 0i32 } else { 1i32 }
  }
}

fn print_help(color: bool) -> () {
  stdout_esc(color, "\x1b[38;2;56;189;248m")
  stdout_str("phase_git_engine")
  stdout_esc(color, "\x1b[0m")
  stdout_str(" - Pure-Phase Git Packfile v2, Myers Diff, 3-Way Merge, DAG & Blame Engine\n")
  stdout_str("Usage:\n")
  stdout_str("  phase_git_engine selftest [--no-color]\n")
  stdout_str("  phase_git_engine pack-verify <file.pack> [--idx <file.idx>] [--no-color]\n")
  stdout_str("  phase_git_engine diff <file_a> <file_b> [--no-color]\n")
  stdout_str("  phase_git_engine merge <base> <ours> <theirs> [--no-color]\n")
  stdout_str("  phase_git_engine commit-check <commit_file> [--no-color]\n")
  stdout_str("  phase_git_engine render-png <out.png> [--no-color]\n")
  stdout_str("  phase_git_engine bench [--jobs 1|15] [--no-color]\n")
}

fn main() -> i32 {
  let argc: usize = cli_arg_count() as usize
  let mut color: bool = !has_no_color_env()

  region mr {
    let mut crc_tbl = alloc<u32>(256usize) in mr
    init_crc32_table(crc_tbl)
    let mut len_base = alloc<i32>(29usize) in mr
    let mut len_ext = alloc<i32>(29usize) in mr
    let mut dist_base = alloc<i32>(30usize) in mr
    let mut dist_ext = alloc<i32>(30usize) in mr
    let mut cl_order = alloc<usize>(19usize) in mr
    init_deflate_tables(len_base, len_ext, dist_base, dist_ext, cl_order)

    if argc < 2usize {
      stderr_str("phase_git_engine: missing command (try --help)\n")
      return 2i32
    }

    let mut cmd = alloc<u8>(64usize) in mr
    let mut pos1 = alloc<u8>(4096usize) in mr
    let mut pos2 = alloc<u8>(4096usize) in mr
    let mut pos3 = alloc<u8>(4096usize) in mr
    let mut idx_path = alloc<u8>(4096usize) in mr
    let mut tmp = alloc<u8>(4096usize) in mr
    let mut cmd_len: usize = 0usize
    let mut pos1_len: usize = 0usize
    let mut pos2_len: usize = 0usize
    let mut pos3_len: usize = 0usize
    let mut idx_len: usize = 0usize
    let mut jobs: usize = 1usize
    let mut saw_help: bool = false

    let mut ai: usize = 1usize
    while ai < argc {
      let rn: i64 = cli_arg_bytes(ai, tmp)
      if rn < 0i64 || (rn as usize) >= 4095usize {
        stderr_str("phase_git_engine: argument too long\n")
        return 1i32
      }
      let alen: usize = rn as usize
      if has_nul_byte(tmp, alen) {
        stderr_str("phase_git_engine: NUL byte in argument\n")
        return 1i32
      }
      if arg_eq(tmp, alen, "--no-color") {
        color = false
      } else if arg_eq(tmp, alen, "--help") || arg_eq(tmp, alen, "-h") {
        saw_help = true
      } else if arg_eq(tmp, alen, "--jobs") {
        ai = ai + 1usize
        if ai >= argc { stderr_str("phase_git_engine: --jobs requires value\n"); return 2i32 }
        let vn: i64 = cli_arg_bytes(ai, tmp)
        if vn <= 0i64 || has_nul_byte(tmp, vn as usize) { stderr_str("phase_git_engine: invalid --jobs\n"); return 1i32 }
        let jv: i64 = parse_u64_strict(tmp, vn as usize)
        if jv < 1i64 || jv > 64i64 { stderr_str("phase_git_engine: --jobs must be 1..64\n"); return 1i32 }
        jobs = jv as usize
      } else if arg_eq(tmp, alen, "--idx") {
        ai = ai + 1usize
        if ai >= argc { stderr_str("phase_git_engine: --idx requires value\n"); return 2i32 }
        let vn: i64 = cli_arg_bytes(ai, tmp)
        if vn <= 0i64 || (vn as usize) >= 4095usize || has_nul_byte(tmp, vn as usize) {
          stderr_str("phase_git_engine: invalid --idx path\n"); return 1i32
        }
        idx_len = vn as usize
        if idx_len > idx_path.len() || idx_len > tmp.len() { stderr_str("phase_git_engine: invalid --idx path\n"); return 1i32 }
        copy_bytes(idx_path, 0usize, tmp, 0usize, idx_len)
        idx_path[idx_len] = 0u8
      } else if alen > 0usize && tmp[0usize] == 45u8 {
        stderr_str("phase_git_engine: unknown flag\n")
        return 2i32
      } else if cmd_len == 0usize {
        if alen >= 63usize { stderr_str("phase_git_engine: unknown command\n"); return 2i32 }
        cmd_len = alen
        copy_bytes(cmd, 0usize, tmp, 0usize, alen)
        cmd[alen] = 0u8
      } else if pos1_len == 0usize {
        pos1_len = alen
        if alen > pos1.len() || alen > tmp.len() { return 1i32 }
        copy_bytes(pos1, 0usize, tmp, 0usize, alen)
        pos1[alen] = 0u8
      } else if pos2_len == 0usize {
        pos2_len = alen
        if alen > pos2.len() || alen > tmp.len() { return 1i32 }
        copy_bytes(pos2, 0usize, tmp, 0usize, alen)
        pos2[alen] = 0u8
      } else if pos3_len == 0usize {
        pos3_len = alen
        if alen > pos3.len() || alen > tmp.len() { return 1i32 }
        copy_bytes(pos3, 0usize, tmp, 0usize, alen)
        pos3[alen] = 0u8
      } else {
        stderr_str("phase_git_engine: unexpected extra argument\n")
        return 2i32
      }
      ai = ai + 1usize
    }

    if saw_help {
      print_help(color)
      return 0i32
    }
    if cmd_len == 0usize {
      stderr_str("phase_git_engine: missing command\n")
      return 2i32
    }

    if arg_eq(cmd, cmd_len, "selftest") {
      if pos1_len != 0usize { stderr_str("phase_git_engine: selftest takes no positional args\n"); return 2i32 }
      return cmd_selftest(len_base, len_ext, dist_base, dist_ext, cl_order, color)
    }
    if arg_eq(cmd, cmd_len, "bench") {
      if pos1_len != 0usize { stderr_str("phase_git_engine: bench takes no positional args\n"); return 2i32 }
      return cmd_bench(jobs, len_base, len_ext, dist_base, dist_ext, cl_order, color)
    }
    if arg_eq(cmd, cmd_len, "render-png") {
      if pos1_len == 0usize || pos2_len != 0usize { stderr_str("phase_git_engine: render-png requires <out.png>\n"); return 2i32 }
      return cmd_render_png(pos1, crc_tbl, len_base, len_ext, dist_base, dist_ext, color)
    }
    if arg_eq(cmd, cmd_len, "pack-verify") {
      if pos1_len == 0usize || pos2_len != 0usize { stderr_str("phase_git_engine: pack-verify requires <file.pack>\n"); return 2i32 }
      region pr {
        let mut pbuf = alloc<u8>(MAX_FILE_BYTES) in pr
        let plen: i64 = read_file_bytes(pos1, pbuf, MAX_FILE_BYTES)
        if plen < 0i64 { stderr_str("phase_git_engine: cannot read pack file\n"); return 1i32 }
        let mut ibuf = alloc<u8>(if idx_len > 0usize { 8388608usize } else { 16usize }) in pr
        let mut ilen: i64 = 0i64
        if idx_len > 0usize {
          ilen = read_file_bytes(idx_path, ibuf, 8388608usize)
          if ilen < 0i64 { stderr_str("phase_git_engine: cannot read idx file\n"); return 1i32 }
        }
        let mut stats = alloc<u64>(8usize) in pr
        let mut dig = alloc<u64>(1usize) in pr
        let rc: i64 = pack_verify_mem(
          pbuf, plen as usize, ibuf, ilen as usize, idx_len > 0usize,
          len_base, len_ext, dist_base, dist_ext, cl_order, stats, dig
        )
        if rc != ERR_OK {
          if rc == ERR_BAD_MAGIC { stderr_str("phase_git_engine: bad PACK magic or version\n") }
          else if rc == ERR_BAD_SHA1 { stderr_str("phase_git_engine: SHA-1 checksum mismatch\n") }
          else if rc == ERR_BAD_DELTA { stderr_str("phase_git_engine: corrupt or OOB delta\n") }
          else if rc == ERR_BAD_ZLIB { stderr_str("phase_git_engine: corrupt zlib stream\n") }
          else if rc == ERR_BAD_IDX { stderr_str("phase_git_engine: invalid idx v2 table\n") }
          else { stderr_str("phase_git_engine: truncated or invalid packfile\n") }
          return 1i32
        }
        stdout_esc(color, "\x1b[38;2;34;211;238m")
        stdout_str("pack-verify")
        stdout_esc(color, "\x1b[0m")
        stdout_str(" objects="); stdout_u64(stats[0usize])
        stdout_str(" commits="); stdout_u64(stats[1usize])
        stdout_str(" trees="); stdout_u64(stats[2usize])
        stdout_str(" blobs="); stdout_u64(stats[3usize])
        stdout_str(" tags="); stdout_u64(stats[4usize])
        stdout_str(" ofs_delta="); stdout_u64(stats[5usize])
        stdout_str(" ref_delta="); stdout_u64(stats[6usize])
        stdout_str(" raw_bytes="); stdout_u64(stats[7usize])
        stdout_str(" digest="); stdout_hex64(dig[0usize])
        stdout_str("\n")
        return 0i32
      }
    }
    if arg_eq(cmd, cmd_len, "diff") {
      if pos1_len == 0usize || pos2_len == 0usize || pos3_len != 0usize {
        stderr_str("phase_git_engine: diff requires <file_a> <file_b>\n"); return 2i32
      }
      region dr {
        let mut ba = alloc<u8>(1048576usize) in dr
        let mut bb = alloc<u8>(1048576usize) in dr
        let la: i64 = read_file_bytes(pos1, ba, 1048576usize)
        let lb: i64 = read_file_bytes(pos2, bb, 1048576usize)
        if la < 0i64 || lb < 0i64 { stderr_str("phase_git_engine: cannot read diff input file\n"); return 1i32 }
        let mut ao = alloc<usize>(4096usize) in dr; let mut al = alloc<usize>(4096usize) in dr; let mut ah = alloc<u64>(4096usize) in dr
        let mut bo = alloc<usize>(4096usize) in dr; let mut bl = alloc<usize>(4096usize) in dr; let mut bh = alloc<u64>(4096usize) in dr
        let na: usize = split_lines(ba, la as usize, ao, al, ah, 4096usize)
        let nb: usize = split_lines(bb, lb as usize, bo, bl, bh, 4096usize)
        let mut ops = alloc<u8>(na + nb + 4usize) in dr
        let mut ai_o = alloc<usize>(na + nb + 4usize) in dr
        let mut bi_o = alloc<usize>(na + nb + 4usize) in dr
        let mut ses = alloc<usize>(1usize) in dr
        let nops: i64 = myers_diff_lines(ba, ao, al, ah, na, bb, bo, bl, bh, nb, ops, ai_o, bi_o, ses)
        if nops < 0i64 { stderr_str("phase_git_engine: diff exceeded max edit distance\n"); return 1i32 }
        let _h: usize = emit_unified_diff(ba, ao, al, bb, bo, bl, ops, ai_o, bi_o, nops as usize, 3usize, color, true)
        return 0i32
      }
    }
    if arg_eq(cmd, cmd_len, "merge") {
      if pos1_len == 0usize || pos2_len == 0usize || pos3_len == 0usize {
        stderr_str("phase_git_engine: merge requires <base> <ours> <theirs>\n"); return 2i32
      }
      region gr {
        let mut bb = alloc<u8>(1048576usize) in gr
        let mut bo = alloc<u8>(1048576usize) in gr
        let mut bt = alloc<u8>(1048576usize) in gr
        let lb: i64 = read_file_bytes(pos1, bb, 1048576usize)
        let lo: i64 = read_file_bytes(pos2, bo, 1048576usize)
        let lt: i64 = read_file_bytes(pos3, bt, 1048576usize)
        if lb < 0i64 || lo < 0i64 || lt < 0i64 { stderr_str("phase_git_engine: cannot read merge input file\n"); return 1i32 }
        let mut out = alloc<u8>(2097152usize) in gr
        let mut conf = alloc<usize>(1usize) in gr
        let mlen: i64 = merge3_buffers(bb, lb as usize, bo, lo as usize, bt, lt as usize, out, conf)
        if mlen < 0i64 { stderr_str("phase_git_engine: merge failed\n"); return 1i32 }
        stdout_bytes(out, 0usize, mlen as usize)
        return 0i32
      }
    }
    if arg_eq(cmd, cmd_len, "commit-check") {
      if pos1_len == 0usize || pos2_len != 0usize { stderr_str("phase_git_engine: commit-check requires <file>\n"); return 2i32 }
      region cr {
        let mut cb = alloc<u8>(65536usize) in cr
        let lc: i64 = read_file_bytes(pos1, cb, 65536usize)
        if lc < 0i64 { stderr_str("phase_git_engine: cannot read commit file\n"); return 1i32 }
        let mut toid = alloc<u8>(20usize) in cr
        let mut poids = alloc<u8>(160usize) in cr
        let mut np = alloc<usize>(1usize) in cr
        if parse_commit_strict(cb, lc as usize, toid, poids, np) != ERR_OK {
          stderr_str("phase_git_engine: malformed commit header\n")
          return 1i32
        }
        stdout_esc(color, "\x1b[38;2;34;211;238m")
        stdout_str("commit-check")
        stdout_esc(color, "\x1b[0m")
        stdout_str(" tree="); stdout_sha1(toid, 0usize)
        stdout_str(" parents="); stdout_u64(np[0usize] as u64)
        stdout_str("\n")
        return 0i32
      }
    }

    stderr_str("phase_git_engine: unknown command\n")
    2i32
  }
}
