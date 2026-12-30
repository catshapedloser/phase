// phase_oci.ph - Pure-Phase Zero-Unsafe OCI v1.1 Container Image Inspector,
// Overlayfs Whiteout Resolver, SHA-256 Content-Addressable Verifier & Layer-Bloat Squasher.
//
// Zero external libraries. Zero unsafe. Pure ASCII source.
// Still leans on: phasec compiler + clang ARM64 link + phase_rt runtime +
// macOS libSystem POSIX syscalls (open, creat, lseek, read, write, close, mkdir, getenv, strlen)
// and GCD dispatch_apply_f for `par for`.

use std::env::{env_is_nonempty}
use std::fs::{open_ro, creat_file, lseek_fd, read_fd_range, write_fd_range, close_fd, mkdir_path, seek_set, seek_end}

// ============================================================================
// 1. Constants & Fail-Closed Error Codes
// ============================================================================

const OK: i32 = 0i32
const ERR_IO: i32 = -1i32
const ERR_NUL_BYTE: i32 = -2i32
const ERR_JSON_SYNTAX: i32 = -3i32
const ERR_JSON_DUP_KEY: i32 = -4i32
const ERR_OCI_SCHEMA: i32 = -5i32
const ERR_PLATFORM_NOT_FOUND: i32 = -6i32
const ERR_DIGEST_FORMAT: i32 = -7i32
const ERR_DIGEST_MISMATCH: i32 = -8i32
const ERR_TAR_TRUNCATED: i32 = -9i32
const ERR_TAR_MAGIC: i32 = -10i32
const ERR_TAR_CHECKSUM: i32 = -11i32
const ERR_TAR_OCTAL: i32 = -12i32
const ERR_PAX_FORMAT: i32 = -13i32
const ERR_PATH_ABSOLUTE: i32 = -14i32
const ERR_PATH_TRAVERSAL: i32 = -15i32
const ERR_SYMLINK_ESCAPE: i32 = -16i32
const ERR_HARDLINK_ESCAPE: i32 = -17i32
const ERR_INVALID_WHITEOUT: i32 = -18i32
const ERR_ARENA_OVERFLOW: i32 = -19i32

const MAX_LAYERS: usize = 16usize
const MAX_ENTRIES: usize = 512usize
const HT_CAP: usize = 1024usize
const HT_MASK: usize = 1023usize
const PATH_ARENA_CAP: usize = 65536usize
const LINK_ARENA_CAP: usize = 16384usize

const STATE_EMPTY: u8 = 0u8
const STATE_LIVE: u8 = 1u8
const STATE_WHITEOUT: u8 = 2u8

const FNV_OFFSET: u64 = 14695981039346656037u64
const FNV_PRIME: u64 = 1099511628211u64

// ============================================================================
// 2. Low-Level I/O, ANSI Color (NO_COLOR), String & Hex Helpers
// ============================================================================

fn err_name(code: i32) -> str {
  if code == OK { return "OK" }
  if code == ERR_IO { return "ERR_IO" }
  if code == ERR_NUL_BYTE { return "ERR_NUL_BYTE" }
  if code == ERR_JSON_SYNTAX { return "ERR_JSON_SYNTAX" }
  if code == ERR_JSON_DUP_KEY { return "ERR_JSON_DUP_KEY" }
  if code == ERR_OCI_SCHEMA { return "ERR_OCI_SCHEMA" }
  if code == ERR_PLATFORM_NOT_FOUND { return "ERR_PLATFORM_NOT_FOUND" }
  if code == ERR_DIGEST_FORMAT { return "ERR_DIGEST_FORMAT" }
  if code == ERR_DIGEST_MISMATCH { return "ERR_DIGEST_MISMATCH" }
  if code == ERR_TAR_TRUNCATED { return "ERR_TAR_TRUNCATED" }
  if code == ERR_TAR_MAGIC { return "ERR_TAR_MAGIC" }
  if code == ERR_TAR_CHECKSUM { return "ERR_TAR_CHECKSUM" }
  if code == ERR_TAR_OCTAL { return "ERR_TAR_OCTAL" }
  if code == ERR_PAX_FORMAT { return "ERR_PAX_FORMAT" }
  if code == ERR_PATH_ABSOLUTE { return "ERR_PATH_ABSOLUTE" }
  if code == ERR_PATH_TRAVERSAL { return "ERR_PATH_TRAVERSAL" }
  if code == ERR_SYMLINK_ESCAPE { return "ERR_SYMLINK_ESCAPE" }
  if code == ERR_HARDLINK_ESCAPE { return "ERR_HARDLINK_ESCAPE" }
  if code == ERR_INVALID_WHITEOUT { return "ERR_INVALID_WHITEOUT" }
  if code == ERR_ARENA_OVERFLOW { return "ERR_ARENA_OVERFLOW" }
  "ERR_UNKNOWN"
}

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
    let mut b = alloc<u8>(32usize) in r
    let n: usize = write_u64_dec(b, 0usize, val)
    let _w: i64 = write_stdout_bytes(&b[0usize..n])
  }
}

fn stdout_fixed2(val_x100: u64) -> () {
  stdout_u64(val_x100 / 100u64)
  stdout_str(".")
  let frac: u64 = val_x100 % 100u64
  if frac < 10u64 { stdout_str("0") }
  stdout_u64(frac)
}

fn hex_nibble(v: u8) -> u8 {
  if v < 10u8 { 48u8 + v } else { 87u8 + v }
}

fn hex_val_lower(c: u8) -> i32 {
  if c >= 48u8 && c <= 57u8 { return (c - 48u8) as i32 }
  if c >= 97u8 && c <= 102u8 { return (c - 87u8) as i32 }
  -1i32
}

fn write_hex64(buf: &mut [u8], off: usize, val: u64) -> () {
  if off + 16usize > buf.len() { return }
  let mut i: usize = 0usize
  while i < 16usize {
    let sh: u64 = (60usize - i * 4usize) as u64
    buf[off + i] = hex_nibble(((val >> sh) & 15u64) as u8)
    i = i + 1usize
  }
}

fn stdout_hex64(val: u64) -> () {
  region r {
    let mut b = alloc<u8>(16usize) in r
    write_hex64(b, 0usize, val)
    let _w: i64 = write_stdout_bytes(&b[0usize..16usize])
  }
}

fn bytes_to_hex(src: &[u8], off: usize, n: usize, dst: &mut [u8], doff: usize) -> () {
  if off + n > src.len() || doff + n * 2usize > dst.len() { return }
  let mut i: usize = 0usize
  while i < n {
    let b: u8 = src[off + i]
    dst[doff + i * 2usize] = hex_nibble((b >> 4u8) & 15u8)
    dst[doff + i * 2usize + 1usize] = hex_nibble(b & 15u8)
    i = i + 1usize
  }
}

fn stdout_hex_bytes(src: &[u8], off: usize, n: usize) -> () {
  region r {
    let mut b = alloc<u8>(n * 2usize + 2usize) in r
    bytes_to_hex(src, off, n, b, 0usize)
    let _w: i64 = write_stdout_bytes(&b[0usize..(n * 2usize)])
  }
}

fn arg_eq(buf: &[u8], len: usize, lit: str) -> bool {
  if len != lit.len() { return false }
  let mut i: usize = 0usize
  while i < len {
    if buf[i] != str_byte(lit, i) { return false }
    i = i + 1usize
  }
  true
}

fn slice_eq_req(a: &[u8], aoff: usize, b: &[u8], boff: usize, n: usize) -> bool
  requires aoff + n <= a.len && boff + n <= b.len
{
  for i in 0usize..n {
    if a[aoff + i] != b[boff + i] { return false }
  }
  true
}

fn slice_eq(a: &[u8], aoff: usize, alen: usize, b: &[u8], boff: usize, blen: usize) -> bool {
  if alen != blen { return false }
  if aoff > a.len() || alen > a.len() - aoff || boff > b.len() || blen > b.len() - boff { return false }
  if aoff + alen > a.len() || boff + alen > b.len() { return false }
  slice_eq_req(a, aoff, b, boff, alen)
}

fn slice_cmp_req(a: &[u8], aoff: usize, b: &[u8], boff: usize, m: usize) -> i32
  requires aoff + m <= a.len && boff + m <= b.len
{
  for i in 0usize..m {
    let ca: u8 = a[aoff + i]
    let cb: u8 = b[boff + i]
    if ca < cb { return -1i32 }
    if ca > cb { return 1i32 }
  }
  0i32
}

fn slice_cmp_same(a: &[u8], off1: usize, len1: usize, off2: usize, len2: usize) -> i32 {
  if off1 + len1 > a.len() || off2 + len2 > a.len() { return 0i32 }
  let m: usize = if len1 < len2 { len1 } else { len2 }
  if off1 + m > a.len() || off2 + m > a.len() { return 0i32 }
  let c: i32 = slice_cmp_req(a, off1, a, off2, m)
  if c != 0i32 { return c }
  if len1 < len2 { return -1i32 }
  if len1 > len2 { return 1i32 }
  0i32
}

fn slice_has_prefix(buf: &[u8], off: usize, len: usize, pref: &[u8], poff: usize, plen: usize) -> bool {
  if plen > len { return false }
  slice_eq(buf, off, plen, pref, poff, plen)
}

fn parse_u64_arg(buf: &[u8], len: usize) -> i64 {
  if len == 0usize || len > 18usize { return -1i64 }
  let mut acc: u64 = 0u64
  let mut i: usize = 0usize
  while i < len {
    let c: u8 = buf[i]
    if c < 48u8 || c > 57u8 { return -1i64 }
    acc = acc * 10u64 + ((c - 48u8) as u64)
    i = i + 1usize
  }
  acc as i64
}

fn buf_push_str(dst: &mut [u8], pos: usize, s: str) -> usize {
  let n: usize = s.len()
  if pos + n > dst.len() { return pos }
  let mut i: usize = 0usize
  while i < n {
    dst[pos + i] = str_byte(s, i)
    i = i + 1usize
  }
  pos + n
}

fn copy_bytes_req(dst: &mut [u8], pos: usize, src: &[u8], soff: usize, slen: usize) -> ()
  requires pos + slen <= dst.len && soff + slen <= src.len
{
  let mut i: usize = 0usize
  while i + 4usize <= slen {
    store_le32(dst, pos + i, load_le32(src, soff + i))
    i = i + 4usize
  }
  while i < slen {
    dst[pos + i] = src[soff + i]
    i = i + 1usize
  }
}

fn buf_push_bytes(dst: &mut [u8], pos: usize, src: &[u8], soff: usize, slen: usize) -> usize {
  if pos + slen > dst.len() || soff + slen > src.len() { return pos }
  copy_bytes_req(dst, pos, src, soff, slen)
  pos + slen
}

fn fnv1a_range(buf: &[u8], off: usize, end: usize) -> u64
  requires off <= end && end <= buf.len
{
  let mut h: u64 = FNV_OFFSET
  let mut i: usize = off
  while i + 4usize <= end {
    let w: u32 = load_le32(buf, i)
    h = wrapping_mul(h ^ ((w & 255u32) as u64), FNV_PRIME)
    h = wrapping_mul(h ^ (((w >> 8u32) & 255u32) as u64), FNV_PRIME)
    h = wrapping_mul(h ^ (((w >> 16u32) & 255u32) as u64), FNV_PRIME)
    h = wrapping_mul(h ^ (((w >> 24u32) & 255u32) as u64), FNV_PRIME)
    i = i + 4usize
  }
  while i < end {
    h = wrapping_mul(h ^ (buf[i] as u64), FNV_PRIME)
    i = i + 1usize
  }
  h
}

fn fnv1a_bytes(buf: &[u8], off: usize, len: usize) -> u64 {
  let blen: usize = buf.len()
  if off > blen || len > blen - off { return FNV_OFFSET }
  let end: usize = off + len
  if off > end || end > buf.len() { return FNV_OFFSET }
  fnv1a_range(buf, off, end)
}

fn fnv1a_mix_u64(h_in: u64, v: u64) -> u64 {
  let mut h: u64 = h_in
  let mut k: u64 = 0u64
  while k < 8u64 {
    let b: u64 = (v >> (k * 8u64)) & 255u64
    h = wrapping_mul(h ^ b, FNV_PRIME)
    k = k + 1u64
  }
  h
}

fn read_file_exact(path_z: &[u8], out: &mut [u8]) -> i64 {
  let plen: usize = cstr_len(path_z)
  if plen == 0usize || plen == path_z.len() { stderr_str("phase_oci: invalid input path\n"); return -1i64 }
  let fd: i32 = open_ro(&path_z[0usize..plen])
  if fd < 0i32 { return -1i64 }
  let sz: i64 = lseek_fd(fd, 0i64, seek_end())
  if sz < 0i64 || (sz as usize) > out.len() {
    let _c: i32 = close_fd(fd)
    return -2i64
  }
  let _s: i64 = lseek_fd(fd, 0i64, seek_set())
  let mut got: usize = 0usize
  let need: usize = sz as usize
  while got < need {
    let r: i64 = read_fd_range(fd, &mut out[got..need], need - got)
    if r <= 0i64 {
      let _c: i32 = close_fd(fd)
      return -3i64
    }
    got = got + (r as usize)
  }
  let _c: i32 = close_fd(fd)
  need as i64
}

fn write_file_exact(path_z: &[u8], data: &[u8], len: usize) -> i32 {
  let plen: usize = cstr_len(path_z)
  if plen == 0usize || plen == path_z.len() || len > data.len() { stderr_str("phase_oci: invalid output path or length\n"); return ERR_IO }
  let fd: i32 = creat_file(&path_z[0usize..plen], 420i32)
  if fd < 0i32 { return ERR_IO }
  let mut sent: usize = 0usize
  while sent < len {
    let w: i64 = write_fd_range(fd, &data[sent..len], len - sent)
    if w <= 0i64 {
      let _c: i32 = close_fd(fd)
      return ERR_IO
    }
    sent = sent + (w as usize)
  }
  let _c: i32 = close_fd(fd)
  OK
}

fn make_dir_ok(path_z: &[u8]) -> () {
  let plen: usize = cstr_len(path_z)
  if plen > 0usize {
    let _r: i32 = mkdir_path(&path_z[0usize..plen], 493i32)
  }
}

// ============================================================================
// 3. Fast Hoisted-BCE SHA-256 (FIPS 180-4) with Rolling 16-Word Schedule
// ============================================================================

fn rotr32(x: u32, n: u32) -> u32 {
  (x >> n) | (x << (32u32 - n))
}

fn write_u32_be(buf: &mut [u8], off: usize, v: u32) -> () {
  if off + 4usize > buf.len() { return }
  store_be32(buf, off, v)
}

fn sha256_compress_blk(
  blk: &[u8], boff: usize,
  st: &mut [u32]
) -> ()
  requires st.len >= 8
{
  let blen: usize = blk.len()
  if boff > blen || 64usize > blen - boff { return }
  let mut w0: u32 = load_be32(blk, boff)
  let mut w1: u32 = load_be32(blk, boff + 4usize)
  let mut w2: u32 = load_be32(blk, boff + 8usize)
  let mut w3: u32 = load_be32(blk, boff + 12usize)
  let mut w4: u32 = load_be32(blk, boff + 16usize)
  let mut w5: u32 = load_be32(blk, boff + 20usize)
  let mut w6: u32 = load_be32(blk, boff + 24usize)
  let mut w7: u32 = load_be32(blk, boff + 28usize)
  let mut w8: u32 = load_be32(blk, boff + 32usize)
  let mut w9: u32 = load_be32(blk, boff + 36usize)
  let mut w10: u32 = load_be32(blk, boff + 40usize)
  let mut w11: u32 = load_be32(blk, boff + 44usize)
  let mut w12: u32 = load_be32(blk, boff + 48usize)
  let mut w13: u32 = load_be32(blk, boff + 52usize)
  let mut w14: u32 = load_be32(blk, boff + 56usize)
  let mut w15: u32 = load_be32(blk, boff + 60usize)

  let mut a: u32 = st[0usize]; let mut b: u32 = st[1usize]
  let mut c: u32 = st[2usize]; let mut d: u32 = st[3usize]
  let mut e: u32 = st[4usize]; let mut f: u32 = st[5usize]
  let mut g: u32 = st[6usize]; let mut h: u32 = st[7usize]
  let mut t1: u32 = 0u32
  let mut t2: u32 = 0u32

  // Rounds 0..15 (inline K, pure registers, zero BCE)
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(h, rotr32(e, 6u32) ^ rotr32(e, 11u32) ^ rotr32(e, 25u32)), g ^ (e & (f ^ g))), 0x428a2f98u32), w0)
  t2 = wrapping_add(rotr32(a, 2u32) ^ rotr32(a, 13u32) ^ rotr32(a, 22u32), (a & b) | (c & (a | b)))
  d = wrapping_add(d, t1); h = wrapping_add(t1, t2)
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(g, rotr32(d, 6u32) ^ rotr32(d, 11u32) ^ rotr32(d, 25u32)), f ^ (d & (e ^ f))), 0x71374491u32), w1)
  t2 = wrapping_add(rotr32(h, 2u32) ^ rotr32(h, 13u32) ^ rotr32(h, 22u32), (h & a) | (b & (h | a)))
  c = wrapping_add(c, t1); g = wrapping_add(t1, t2)
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(f, rotr32(c, 6u32) ^ rotr32(c, 11u32) ^ rotr32(c, 25u32)), e ^ (c & (d ^ e))), 0xb5c0fbcfu32), w2)
  t2 = wrapping_add(rotr32(g, 2u32) ^ rotr32(g, 13u32) ^ rotr32(g, 22u32), (g & h) | (a & (g | h)))
  b = wrapping_add(b, t1); f = wrapping_add(t1, t2)
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(e, rotr32(b, 6u32) ^ rotr32(b, 11u32) ^ rotr32(b, 25u32)), d ^ (b & (c ^ d))), 0xe9b5dba5u32), w3)
  t2 = wrapping_add(rotr32(f, 2u32) ^ rotr32(f, 13u32) ^ rotr32(f, 22u32), (f & g) | (h & (f | g)))
  a = wrapping_add(a, t1); e = wrapping_add(t1, t2)
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(d, rotr32(a, 6u32) ^ rotr32(a, 11u32) ^ rotr32(a, 25u32)), c ^ (a & (b ^ c))), 0x3956c25bu32), w4)
  t2 = wrapping_add(rotr32(e, 2u32) ^ rotr32(e, 13u32) ^ rotr32(e, 22u32), (e & f) | (g & (e | f)))
  h = wrapping_add(h, t1); d = wrapping_add(t1, t2)
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(c, rotr32(h, 6u32) ^ rotr32(h, 11u32) ^ rotr32(h, 25u32)), b ^ (h & (a ^ b))), 0x59f111f1u32), w5)
  t2 = wrapping_add(rotr32(d, 2u32) ^ rotr32(d, 13u32) ^ rotr32(d, 22u32), (d & e) | (f & (d | e)))
  g = wrapping_add(g, t1); c = wrapping_add(t1, t2)
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(b, rotr32(g, 6u32) ^ rotr32(g, 11u32) ^ rotr32(g, 25u32)), a ^ (g & (h ^ a))), 0x923f82a4u32), w6)
  t2 = wrapping_add(rotr32(c, 2u32) ^ rotr32(c, 13u32) ^ rotr32(c, 22u32), (c & d) | (e & (c | d)))
  f = wrapping_add(f, t1); b = wrapping_add(t1, t2)
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(a, rotr32(f, 6u32) ^ rotr32(f, 11u32) ^ rotr32(f, 25u32)), h ^ (f & (g ^ h))), 0xab1c5ed5u32), w7)
  t2 = wrapping_add(rotr32(b, 2u32) ^ rotr32(b, 13u32) ^ rotr32(b, 22u32), (b & c) | (d & (b | c)))
  e = wrapping_add(e, t1); a = wrapping_add(t1, t2)
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(h, rotr32(e, 6u32) ^ rotr32(e, 11u32) ^ rotr32(e, 25u32)), g ^ (e & (f ^ g))), 0xd807aa98u32), w8)
  t2 = wrapping_add(rotr32(a, 2u32) ^ rotr32(a, 13u32) ^ rotr32(a, 22u32), (a & b) | (c & (a | b)))
  d = wrapping_add(d, t1); h = wrapping_add(t1, t2)
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(g, rotr32(d, 6u32) ^ rotr32(d, 11u32) ^ rotr32(d, 25u32)), f ^ (d & (e ^ f))), 0x12835b01u32), w9)
  t2 = wrapping_add(rotr32(h, 2u32) ^ rotr32(h, 13u32) ^ rotr32(h, 22u32), (h & a) | (b & (h | a)))
  c = wrapping_add(c, t1); g = wrapping_add(t1, t2)
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(f, rotr32(c, 6u32) ^ rotr32(c, 11u32) ^ rotr32(c, 25u32)), e ^ (c & (d ^ e))), 0x243185beu32), w10)
  t2 = wrapping_add(rotr32(g, 2u32) ^ rotr32(g, 13u32) ^ rotr32(g, 22u32), (g & h) | (a & (g | h)))
  b = wrapping_add(b, t1); f = wrapping_add(t1, t2)
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(e, rotr32(b, 6u32) ^ rotr32(b, 11u32) ^ rotr32(b, 25u32)), d ^ (b & (c ^ d))), 0x550c7dc3u32), w11)
  t2 = wrapping_add(rotr32(f, 2u32) ^ rotr32(f, 13u32) ^ rotr32(f, 22u32), (f & g) | (h & (f | g)))
  a = wrapping_add(a, t1); e = wrapping_add(t1, t2)
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(d, rotr32(a, 6u32) ^ rotr32(a, 11u32) ^ rotr32(a, 25u32)), c ^ (a & (b ^ c))), 0x72be5d74u32), w12)
  t2 = wrapping_add(rotr32(e, 2u32) ^ rotr32(e, 13u32) ^ rotr32(e, 22u32), (e & f) | (g & (e | f)))
  h = wrapping_add(h, t1); d = wrapping_add(t1, t2)
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(c, rotr32(h, 6u32) ^ rotr32(h, 11u32) ^ rotr32(h, 25u32)), b ^ (h & (a ^ b))), 0x80deb1feu32), w13)
  t2 = wrapping_add(rotr32(d, 2u32) ^ rotr32(d, 13u32) ^ rotr32(d, 22u32), (d & e) | (f & (d | e)))
  g = wrapping_add(g, t1); c = wrapping_add(t1, t2)
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(b, rotr32(g, 6u32) ^ rotr32(g, 11u32) ^ rotr32(g, 25u32)), a ^ (g & (h ^ a))), 0x9bdc06a7u32), w14)
  t2 = wrapping_add(rotr32(c, 2u32) ^ rotr32(c, 13u32) ^ rotr32(c, 22u32), (c & d) | (e & (c | d)))
  f = wrapping_add(f, t1); b = wrapping_add(t1, t2)
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(a, rotr32(f, 6u32) ^ rotr32(f, 11u32) ^ rotr32(f, 25u32)), h ^ (f & (g ^ h))), 0xc19bf174u32), w15)
  t2 = wrapping_add(rotr32(b, 2u32) ^ rotr32(b, 13u32) ^ rotr32(b, 22u32), (b & c) | (d & (b | c)))
  e = wrapping_add(e, t1); a = wrapping_add(t1, t2)

  // Rounds 16..31 (inline K, sliding register schedule, zero memory/BCE)
  w0 = wrapping_add(wrapping_add(wrapping_add(w0, rotr32(w1, 7u32) ^ rotr32(w1, 18u32) ^ (w1 >> 3u32)), w9), rotr32(w14, 17u32) ^ rotr32(w14, 19u32) ^ (w14 >> 10u32))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(h, rotr32(e, 6u32) ^ rotr32(e, 11u32) ^ rotr32(e, 25u32)), g ^ (e & (f ^ g))), 0xe49b69c1u32), w0)
  t2 = wrapping_add(rotr32(a, 2u32) ^ rotr32(a, 13u32) ^ rotr32(a, 22u32), (a & b) | (c & (a | b)))
  d = wrapping_add(d, t1); h = wrapping_add(t1, t2)
  w1 = wrapping_add(wrapping_add(wrapping_add(w1, rotr32(w2, 7u32) ^ rotr32(w2, 18u32) ^ (w2 >> 3u32)), w10), rotr32(w15, 17u32) ^ rotr32(w15, 19u32) ^ (w15 >> 10u32))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(g, rotr32(d, 6u32) ^ rotr32(d, 11u32) ^ rotr32(d, 25u32)), f ^ (d & (e ^ f))), 0xefbe4786u32), w1)
  t2 = wrapping_add(rotr32(h, 2u32) ^ rotr32(h, 13u32) ^ rotr32(h, 22u32), (h & a) | (b & (h | a)))
  c = wrapping_add(c, t1); g = wrapping_add(t1, t2)
  w2 = wrapping_add(wrapping_add(wrapping_add(w2, rotr32(w3, 7u32) ^ rotr32(w3, 18u32) ^ (w3 >> 3u32)), w11), rotr32(w0, 17u32) ^ rotr32(w0, 19u32) ^ (w0 >> 10u32))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(f, rotr32(c, 6u32) ^ rotr32(c, 11u32) ^ rotr32(c, 25u32)), e ^ (c & (d ^ e))), 0x0fc19dc6u32), w2)
  t2 = wrapping_add(rotr32(g, 2u32) ^ rotr32(g, 13u32) ^ rotr32(g, 22u32), (g & h) | (a & (g | h)))
  b = wrapping_add(b, t1); f = wrapping_add(t1, t2)
  w3 = wrapping_add(wrapping_add(wrapping_add(w3, rotr32(w4, 7u32) ^ rotr32(w4, 18u32) ^ (w4 >> 3u32)), w12), rotr32(w1, 17u32) ^ rotr32(w1, 19u32) ^ (w1 >> 10u32))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(e, rotr32(b, 6u32) ^ rotr32(b, 11u32) ^ rotr32(b, 25u32)), d ^ (b & (c ^ d))), 0x240ca1ccu32), w3)
  t2 = wrapping_add(rotr32(f, 2u32) ^ rotr32(f, 13u32) ^ rotr32(f, 22u32), (f & g) | (h & (f | g)))
  a = wrapping_add(a, t1); e = wrapping_add(t1, t2)
  w4 = wrapping_add(wrapping_add(wrapping_add(w4, rotr32(w5, 7u32) ^ rotr32(w5, 18u32) ^ (w5 >> 3u32)), w13), rotr32(w2, 17u32) ^ rotr32(w2, 19u32) ^ (w2 >> 10u32))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(d, rotr32(a, 6u32) ^ rotr32(a, 11u32) ^ rotr32(a, 25u32)), c ^ (a & (b ^ c))), 0x2de92c6fu32), w4)
  t2 = wrapping_add(rotr32(e, 2u32) ^ rotr32(e, 13u32) ^ rotr32(e, 22u32), (e & f) | (g & (e | f)))
  h = wrapping_add(h, t1); d = wrapping_add(t1, t2)
  w5 = wrapping_add(wrapping_add(wrapping_add(w5, rotr32(w6, 7u32) ^ rotr32(w6, 18u32) ^ (w6 >> 3u32)), w14), rotr32(w3, 17u32) ^ rotr32(w3, 19u32) ^ (w3 >> 10u32))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(c, rotr32(h, 6u32) ^ rotr32(h, 11u32) ^ rotr32(h, 25u32)), b ^ (h & (a ^ b))), 0x4a7484aau32), w5)
  t2 = wrapping_add(rotr32(d, 2u32) ^ rotr32(d, 13u32) ^ rotr32(d, 22u32), (d & e) | (f & (d | e)))
  g = wrapping_add(g, t1); c = wrapping_add(t1, t2)
  w6 = wrapping_add(wrapping_add(wrapping_add(w6, rotr32(w7, 7u32) ^ rotr32(w7, 18u32) ^ (w7 >> 3u32)), w15), rotr32(w4, 17u32) ^ rotr32(w4, 19u32) ^ (w4 >> 10u32))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(b, rotr32(g, 6u32) ^ rotr32(g, 11u32) ^ rotr32(g, 25u32)), a ^ (g & (h ^ a))), 0x5cb0a9dcu32), w6)
  t2 = wrapping_add(rotr32(c, 2u32) ^ rotr32(c, 13u32) ^ rotr32(c, 22u32), (c & d) | (e & (c | d)))
  f = wrapping_add(f, t1); b = wrapping_add(t1, t2)
  w7 = wrapping_add(wrapping_add(wrapping_add(w7, rotr32(w8, 7u32) ^ rotr32(w8, 18u32) ^ (w8 >> 3u32)), w0), rotr32(w5, 17u32) ^ rotr32(w5, 19u32) ^ (w5 >> 10u32))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(a, rotr32(f, 6u32) ^ rotr32(f, 11u32) ^ rotr32(f, 25u32)), h ^ (f & (g ^ h))), 0x76f988dau32), w7)
  t2 = wrapping_add(rotr32(b, 2u32) ^ rotr32(b, 13u32) ^ rotr32(b, 22u32), (b & c) | (d & (b | c)))
  e = wrapping_add(e, t1); a = wrapping_add(t1, t2)
  w8 = wrapping_add(wrapping_add(wrapping_add(w8, rotr32(w9, 7u32) ^ rotr32(w9, 18u32) ^ (w9 >> 3u32)), w1), rotr32(w6, 17u32) ^ rotr32(w6, 19u32) ^ (w6 >> 10u32))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(h, rotr32(e, 6u32) ^ rotr32(e, 11u32) ^ rotr32(e, 25u32)), g ^ (e & (f ^ g))), 0x983e5152u32), w8)
  t2 = wrapping_add(rotr32(a, 2u32) ^ rotr32(a, 13u32) ^ rotr32(a, 22u32), (a & b) | (c & (a | b)))
  d = wrapping_add(d, t1); h = wrapping_add(t1, t2)
  w9 = wrapping_add(wrapping_add(wrapping_add(w9, rotr32(w10, 7u32) ^ rotr32(w10, 18u32) ^ (w10 >> 3u32)), w2), rotr32(w7, 17u32) ^ rotr32(w7, 19u32) ^ (w7 >> 10u32))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(g, rotr32(d, 6u32) ^ rotr32(d, 11u32) ^ rotr32(d, 25u32)), f ^ (d & (e ^ f))), 0xa831c66du32), w9)
  t2 = wrapping_add(rotr32(h, 2u32) ^ rotr32(h, 13u32) ^ rotr32(h, 22u32), (h & a) | (b & (h | a)))
  c = wrapping_add(c, t1); g = wrapping_add(t1, t2)
  w10 = wrapping_add(wrapping_add(wrapping_add(w10, rotr32(w11, 7u32) ^ rotr32(w11, 18u32) ^ (w11 >> 3u32)), w3), rotr32(w8, 17u32) ^ rotr32(w8, 19u32) ^ (w8 >> 10u32))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(f, rotr32(c, 6u32) ^ rotr32(c, 11u32) ^ rotr32(c, 25u32)), e ^ (c & (d ^ e))), 0xb00327c8u32), w10)
  t2 = wrapping_add(rotr32(g, 2u32) ^ rotr32(g, 13u32) ^ rotr32(g, 22u32), (g & h) | (a & (g | h)))
  b = wrapping_add(b, t1); f = wrapping_add(t1, t2)
  w11 = wrapping_add(wrapping_add(wrapping_add(w11, rotr32(w12, 7u32) ^ rotr32(w12, 18u32) ^ (w12 >> 3u32)), w4), rotr32(w9, 17u32) ^ rotr32(w9, 19u32) ^ (w9 >> 10u32))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(e, rotr32(b, 6u32) ^ rotr32(b, 11u32) ^ rotr32(b, 25u32)), d ^ (b & (c ^ d))), 0xbf597fc7u32), w11)
  t2 = wrapping_add(rotr32(f, 2u32) ^ rotr32(f, 13u32) ^ rotr32(f, 22u32), (f & g) | (h & (f | g)))
  a = wrapping_add(a, t1); e = wrapping_add(t1, t2)
  w12 = wrapping_add(wrapping_add(wrapping_add(w12, rotr32(w13, 7u32) ^ rotr32(w13, 18u32) ^ (w13 >> 3u32)), w5), rotr32(w10, 17u32) ^ rotr32(w10, 19u32) ^ (w10 >> 10u32))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(d, rotr32(a, 6u32) ^ rotr32(a, 11u32) ^ rotr32(a, 25u32)), c ^ (a & (b ^ c))), 0xc6e00bf3u32), w12)
  t2 = wrapping_add(rotr32(e, 2u32) ^ rotr32(e, 13u32) ^ rotr32(e, 22u32), (e & f) | (g & (e | f)))
  h = wrapping_add(h, t1); d = wrapping_add(t1, t2)
  w13 = wrapping_add(wrapping_add(wrapping_add(w13, rotr32(w14, 7u32) ^ rotr32(w14, 18u32) ^ (w14 >> 3u32)), w6), rotr32(w11, 17u32) ^ rotr32(w11, 19u32) ^ (w11 >> 10u32))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(c, rotr32(h, 6u32) ^ rotr32(h, 11u32) ^ rotr32(h, 25u32)), b ^ (h & (a ^ b))), 0xd5a79147u32), w13)
  t2 = wrapping_add(rotr32(d, 2u32) ^ rotr32(d, 13u32) ^ rotr32(d, 22u32), (d & e) | (f & (d | e)))
  g = wrapping_add(g, t1); c = wrapping_add(t1, t2)
  w14 = wrapping_add(wrapping_add(wrapping_add(w14, rotr32(w15, 7u32) ^ rotr32(w15, 18u32) ^ (w15 >> 3u32)), w7), rotr32(w12, 17u32) ^ rotr32(w12, 19u32) ^ (w12 >> 10u32))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(b, rotr32(g, 6u32) ^ rotr32(g, 11u32) ^ rotr32(g, 25u32)), a ^ (g & (h ^ a))), 0x06ca6351u32), w14)
  t2 = wrapping_add(rotr32(c, 2u32) ^ rotr32(c, 13u32) ^ rotr32(c, 22u32), (c & d) | (e & (c | d)))
  f = wrapping_add(f, t1); b = wrapping_add(t1, t2)
  w15 = wrapping_add(wrapping_add(wrapping_add(w15, rotr32(w0, 7u32) ^ rotr32(w0, 18u32) ^ (w0 >> 3u32)), w8), rotr32(w13, 17u32) ^ rotr32(w13, 19u32) ^ (w13 >> 10u32))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(a, rotr32(f, 6u32) ^ rotr32(f, 11u32) ^ rotr32(f, 25u32)), h ^ (f & (g ^ h))), 0x14292967u32), w15)
  t2 = wrapping_add(rotr32(b, 2u32) ^ rotr32(b, 13u32) ^ rotr32(b, 22u32), (b & c) | (d & (b | c)))
  e = wrapping_add(e, t1); a = wrapping_add(t1, t2)

  // Rounds 32..47
  w0 = wrapping_add(wrapping_add(wrapping_add(w0, rotr32(w1, 7u32) ^ rotr32(w1, 18u32) ^ (w1 >> 3u32)), w9), rotr32(w14, 17u32) ^ rotr32(w14, 19u32) ^ (w14 >> 10u32))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(h, rotr32(e, 6u32) ^ rotr32(e, 11u32) ^ rotr32(e, 25u32)), g ^ (e & (f ^ g))), 0x27b70a85u32), w0)
  t2 = wrapping_add(rotr32(a, 2u32) ^ rotr32(a, 13u32) ^ rotr32(a, 22u32), (a & b) | (c & (a | b)))
  d = wrapping_add(d, t1); h = wrapping_add(t1, t2)
  w1 = wrapping_add(wrapping_add(wrapping_add(w1, rotr32(w2, 7u32) ^ rotr32(w2, 18u32) ^ (w2 >> 3u32)), w10), rotr32(w15, 17u32) ^ rotr32(w15, 19u32) ^ (w15 >> 10u32))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(g, rotr32(d, 6u32) ^ rotr32(d, 11u32) ^ rotr32(d, 25u32)), f ^ (d & (e ^ f))), 0x2e1b2138u32), w1)
  t2 = wrapping_add(rotr32(h, 2u32) ^ rotr32(h, 13u32) ^ rotr32(h, 22u32), (h & a) | (b & (h | a)))
  c = wrapping_add(c, t1); g = wrapping_add(t1, t2)
  w2 = wrapping_add(wrapping_add(wrapping_add(w2, rotr32(w3, 7u32) ^ rotr32(w3, 18u32) ^ (w3 >> 3u32)), w11), rotr32(w0, 17u32) ^ rotr32(w0, 19u32) ^ (w0 >> 10u32))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(f, rotr32(c, 6u32) ^ rotr32(c, 11u32) ^ rotr32(c, 25u32)), e ^ (c & (d ^ e))), 0x4d2c6dfcu32), w2)
  t2 = wrapping_add(rotr32(g, 2u32) ^ rotr32(g, 13u32) ^ rotr32(g, 22u32), (g & h) | (a & (g | h)))
  b = wrapping_add(b, t1); f = wrapping_add(t1, t2)
  w3 = wrapping_add(wrapping_add(wrapping_add(w3, rotr32(w4, 7u32) ^ rotr32(w4, 18u32) ^ (w4 >> 3u32)), w12), rotr32(w1, 17u32) ^ rotr32(w1, 19u32) ^ (w1 >> 10u32))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(e, rotr32(b, 6u32) ^ rotr32(b, 11u32) ^ rotr32(b, 25u32)), d ^ (b & (c ^ d))), 0x53380d13u32), w3)
  t2 = wrapping_add(rotr32(f, 2u32) ^ rotr32(f, 13u32) ^ rotr32(f, 22u32), (f & g) | (h & (f | g)))
  a = wrapping_add(a, t1); e = wrapping_add(t1, t2)
  w4 = wrapping_add(wrapping_add(wrapping_add(w4, rotr32(w5, 7u32) ^ rotr32(w5, 18u32) ^ (w5 >> 3u32)), w13), rotr32(w2, 17u32) ^ rotr32(w2, 19u32) ^ (w2 >> 10u32))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(d, rotr32(a, 6u32) ^ rotr32(a, 11u32) ^ rotr32(a, 25u32)), c ^ (a & (b ^ c))), 0x650a7354u32), w4)
  t2 = wrapping_add(rotr32(e, 2u32) ^ rotr32(e, 13u32) ^ rotr32(e, 22u32), (e & f) | (g & (e | f)))
  h = wrapping_add(h, t1); d = wrapping_add(t1, t2)
  w5 = wrapping_add(wrapping_add(wrapping_add(w5, rotr32(w6, 7u32) ^ rotr32(w6, 18u32) ^ (w6 >> 3u32)), w14), rotr32(w3, 17u32) ^ rotr32(w3, 19u32) ^ (w3 >> 10u32))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(c, rotr32(h, 6u32) ^ rotr32(h, 11u32) ^ rotr32(h, 25u32)), b ^ (h & (a ^ b))), 0x766a0abbu32), w5)
  t2 = wrapping_add(rotr32(d, 2u32) ^ rotr32(d, 13u32) ^ rotr32(d, 22u32), (d & e) | (f & (d | e)))
  g = wrapping_add(g, t1); c = wrapping_add(t1, t2)
  w6 = wrapping_add(wrapping_add(wrapping_add(w6, rotr32(w7, 7u32) ^ rotr32(w7, 18u32) ^ (w7 >> 3u32)), w15), rotr32(w4, 17u32) ^ rotr32(w4, 19u32) ^ (w4 >> 10u32))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(b, rotr32(g, 6u32) ^ rotr32(g, 11u32) ^ rotr32(g, 25u32)), a ^ (g & (h ^ a))), 0x81c2c92eu32), w6)
  t2 = wrapping_add(rotr32(c, 2u32) ^ rotr32(c, 13u32) ^ rotr32(c, 22u32), (c & d) | (e & (c | d)))
  f = wrapping_add(f, t1); b = wrapping_add(t1, t2)
  w7 = wrapping_add(wrapping_add(wrapping_add(w7, rotr32(w8, 7u32) ^ rotr32(w8, 18u32) ^ (w8 >> 3u32)), w0), rotr32(w5, 17u32) ^ rotr32(w5, 19u32) ^ (w5 >> 10u32))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(a, rotr32(f, 6u32) ^ rotr32(f, 11u32) ^ rotr32(f, 25u32)), h ^ (f & (g ^ h))), 0x92722c85u32), w7)
  t2 = wrapping_add(rotr32(b, 2u32) ^ rotr32(b, 13u32) ^ rotr32(b, 22u32), (b & c) | (d & (b | c)))
  e = wrapping_add(e, t1); a = wrapping_add(t1, t2)
  w8 = wrapping_add(wrapping_add(wrapping_add(w8, rotr32(w9, 7u32) ^ rotr32(w9, 18u32) ^ (w9 >> 3u32)), w1), rotr32(w6, 17u32) ^ rotr32(w6, 19u32) ^ (w6 >> 10u32))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(h, rotr32(e, 6u32) ^ rotr32(e, 11u32) ^ rotr32(e, 25u32)), g ^ (e & (f ^ g))), 0xa2bfe8a1u32), w8)
  t2 = wrapping_add(rotr32(a, 2u32) ^ rotr32(a, 13u32) ^ rotr32(a, 22u32), (a & b) | (c & (a | b)))
  d = wrapping_add(d, t1); h = wrapping_add(t1, t2)
  w9 = wrapping_add(wrapping_add(wrapping_add(w9, rotr32(w10, 7u32) ^ rotr32(w10, 18u32) ^ (w10 >> 3u32)), w2), rotr32(w7, 17u32) ^ rotr32(w7, 19u32) ^ (w7 >> 10u32))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(g, rotr32(d, 6u32) ^ rotr32(d, 11u32) ^ rotr32(d, 25u32)), f ^ (d & (e ^ f))), 0xa81a664bu32), w9)
  t2 = wrapping_add(rotr32(h, 2u32) ^ rotr32(h, 13u32) ^ rotr32(h, 22u32), (h & a) | (b & (h | a)))
  c = wrapping_add(c, t1); g = wrapping_add(t1, t2)
  w10 = wrapping_add(wrapping_add(wrapping_add(w10, rotr32(w11, 7u32) ^ rotr32(w11, 18u32) ^ (w11 >> 3u32)), w3), rotr32(w8, 17u32) ^ rotr32(w8, 19u32) ^ (w8 >> 10u32))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(f, rotr32(c, 6u32) ^ rotr32(c, 11u32) ^ rotr32(c, 25u32)), e ^ (c & (d ^ e))), 0xc24b8b70u32), w10)
  t2 = wrapping_add(rotr32(g, 2u32) ^ rotr32(g, 13u32) ^ rotr32(g, 22u32), (g & h) | (a & (g | h)))
  b = wrapping_add(b, t1); f = wrapping_add(t1, t2)
  w11 = wrapping_add(wrapping_add(wrapping_add(w11, rotr32(w12, 7u32) ^ rotr32(w12, 18u32) ^ (w12 >> 3u32)), w4), rotr32(w9, 17u32) ^ rotr32(w9, 19u32) ^ (w9 >> 10u32))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(e, rotr32(b, 6u32) ^ rotr32(b, 11u32) ^ rotr32(b, 25u32)), d ^ (b & (c ^ d))), 0xc76c51a3u32), w11)
  t2 = wrapping_add(rotr32(f, 2u32) ^ rotr32(f, 13u32) ^ rotr32(f, 22u32), (f & g) | (h & (f | g)))
  a = wrapping_add(a, t1); e = wrapping_add(t1, t2)
  w12 = wrapping_add(wrapping_add(wrapping_add(w12, rotr32(w13, 7u32) ^ rotr32(w13, 18u32) ^ (w13 >> 3u32)), w5), rotr32(w10, 17u32) ^ rotr32(w10, 19u32) ^ (w10 >> 10u32))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(d, rotr32(a, 6u32) ^ rotr32(a, 11u32) ^ rotr32(a, 25u32)), c ^ (a & (b ^ c))), 0xd192e819u32), w12)
  t2 = wrapping_add(rotr32(e, 2u32) ^ rotr32(e, 13u32) ^ rotr32(e, 22u32), (e & f) | (g & (e | f)))
  h = wrapping_add(h, t1); d = wrapping_add(t1, t2)
  w13 = wrapping_add(wrapping_add(wrapping_add(w13, rotr32(w14, 7u32) ^ rotr32(w14, 18u32) ^ (w14 >> 3u32)), w6), rotr32(w11, 17u32) ^ rotr32(w11, 19u32) ^ (w11 >> 10u32))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(c, rotr32(h, 6u32) ^ rotr32(h, 11u32) ^ rotr32(h, 25u32)), b ^ (h & (a ^ b))), 0xd6990624u32), w13)
  t2 = wrapping_add(rotr32(d, 2u32) ^ rotr32(d, 13u32) ^ rotr32(d, 22u32), (d & e) | (f & (d | e)))
  g = wrapping_add(g, t1); c = wrapping_add(t1, t2)
  w14 = wrapping_add(wrapping_add(wrapping_add(w14, rotr32(w15, 7u32) ^ rotr32(w15, 18u32) ^ (w15 >> 3u32)), w7), rotr32(w12, 17u32) ^ rotr32(w12, 19u32) ^ (w12 >> 10u32))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(b, rotr32(g, 6u32) ^ rotr32(g, 11u32) ^ rotr32(g, 25u32)), a ^ (g & (h ^ a))), 0xf40e3585u32), w14)
  t2 = wrapping_add(rotr32(c, 2u32) ^ rotr32(c, 13u32) ^ rotr32(c, 22u32), (c & d) | (e & (c | d)))
  f = wrapping_add(f, t1); b = wrapping_add(t1, t2)
  w15 = wrapping_add(wrapping_add(wrapping_add(w15, rotr32(w0, 7u32) ^ rotr32(w0, 18u32) ^ (w0 >> 3u32)), w8), rotr32(w13, 17u32) ^ rotr32(w13, 19u32) ^ (w13 >> 10u32))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(a, rotr32(f, 6u32) ^ rotr32(f, 11u32) ^ rotr32(f, 25u32)), h ^ (f & (g ^ h))), 0x106aa070u32), w15)
  t2 = wrapping_add(rotr32(b, 2u32) ^ rotr32(b, 13u32) ^ rotr32(b, 22u32), (b & c) | (d & (b | c)))
  e = wrapping_add(e, t1); a = wrapping_add(t1, t2)

  // Rounds 48..63
  w0 = wrapping_add(wrapping_add(wrapping_add(w0, rotr32(w1, 7u32) ^ rotr32(w1, 18u32) ^ (w1 >> 3u32)), w9), rotr32(w14, 17u32) ^ rotr32(w14, 19u32) ^ (w14 >> 10u32))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(h, rotr32(e, 6u32) ^ rotr32(e, 11u32) ^ rotr32(e, 25u32)), g ^ (e & (f ^ g))), 0x19a4c116u32), w0)
  t2 = wrapping_add(rotr32(a, 2u32) ^ rotr32(a, 13u32) ^ rotr32(a, 22u32), (a & b) | (c & (a | b)))
  d = wrapping_add(d, t1); h = wrapping_add(t1, t2)
  w1 = wrapping_add(wrapping_add(wrapping_add(w1, rotr32(w2, 7u32) ^ rotr32(w2, 18u32) ^ (w2 >> 3u32)), w10), rotr32(w15, 17u32) ^ rotr32(w15, 19u32) ^ (w15 >> 10u32))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(g, rotr32(d, 6u32) ^ rotr32(d, 11u32) ^ rotr32(d, 25u32)), f ^ (d & (e ^ f))), 0x1e376c08u32), w1)
  t2 = wrapping_add(rotr32(h, 2u32) ^ rotr32(h, 13u32) ^ rotr32(h, 22u32), (h & a) | (b & (h | a)))
  c = wrapping_add(c, t1); g = wrapping_add(t1, t2)
  w2 = wrapping_add(wrapping_add(wrapping_add(w2, rotr32(w3, 7u32) ^ rotr32(w3, 18u32) ^ (w3 >> 3u32)), w11), rotr32(w0, 17u32) ^ rotr32(w0, 19u32) ^ (w0 >> 10u32))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(f, rotr32(c, 6u32) ^ rotr32(c, 11u32) ^ rotr32(c, 25u32)), e ^ (c & (d ^ e))), 0x2748774cu32), w2)
  t2 = wrapping_add(rotr32(g, 2u32) ^ rotr32(g, 13u32) ^ rotr32(g, 22u32), (g & h) | (a & (g | h)))
  b = wrapping_add(b, t1); f = wrapping_add(t1, t2)
  w3 = wrapping_add(wrapping_add(wrapping_add(w3, rotr32(w4, 7u32) ^ rotr32(w4, 18u32) ^ (w4 >> 3u32)), w12), rotr32(w1, 17u32) ^ rotr32(w1, 19u32) ^ (w1 >> 10u32))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(e, rotr32(b, 6u32) ^ rotr32(b, 11u32) ^ rotr32(b, 25u32)), d ^ (b & (c ^ d))), 0x34b0bcb5u32), w3)
  t2 = wrapping_add(rotr32(f, 2u32) ^ rotr32(f, 13u32) ^ rotr32(f, 22u32), (f & g) | (h & (f | g)))
  a = wrapping_add(a, t1); e = wrapping_add(t1, t2)
  w4 = wrapping_add(wrapping_add(wrapping_add(w4, rotr32(w5, 7u32) ^ rotr32(w5, 18u32) ^ (w5 >> 3u32)), w13), rotr32(w2, 17u32) ^ rotr32(w2, 19u32) ^ (w2 >> 10u32))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(d, rotr32(a, 6u32) ^ rotr32(a, 11u32) ^ rotr32(a, 25u32)), c ^ (a & (b ^ c))), 0x391c0cb3u32), w4)
  t2 = wrapping_add(rotr32(e, 2u32) ^ rotr32(e, 13u32) ^ rotr32(e, 22u32), (e & f) | (g & (e | f)))
  h = wrapping_add(h, t1); d = wrapping_add(t1, t2)
  w5 = wrapping_add(wrapping_add(wrapping_add(w5, rotr32(w6, 7u32) ^ rotr32(w6, 18u32) ^ (w6 >> 3u32)), w14), rotr32(w3, 17u32) ^ rotr32(w3, 19u32) ^ (w3 >> 10u32))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(c, rotr32(h, 6u32) ^ rotr32(h, 11u32) ^ rotr32(h, 25u32)), b ^ (h & (a ^ b))), 0x4ed8aa4au32), w5)
  t2 = wrapping_add(rotr32(d, 2u32) ^ rotr32(d, 13u32) ^ rotr32(d, 22u32), (d & e) | (f & (d | e)))
  g = wrapping_add(g, t1); c = wrapping_add(t1, t2)
  w6 = wrapping_add(wrapping_add(wrapping_add(w6, rotr32(w7, 7u32) ^ rotr32(w7, 18u32) ^ (w7 >> 3u32)), w15), rotr32(w4, 17u32) ^ rotr32(w4, 19u32) ^ (w4 >> 10u32))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(b, rotr32(g, 6u32) ^ rotr32(g, 11u32) ^ rotr32(g, 25u32)), a ^ (g & (h ^ a))), 0x5b9cca4fu32), w6)
  t2 = wrapping_add(rotr32(c, 2u32) ^ rotr32(c, 13u32) ^ rotr32(c, 22u32), (c & d) | (e & (c | d)))
  f = wrapping_add(f, t1); b = wrapping_add(t1, t2)
  w7 = wrapping_add(wrapping_add(wrapping_add(w7, rotr32(w8, 7u32) ^ rotr32(w8, 18u32) ^ (w8 >> 3u32)), w0), rotr32(w5, 17u32) ^ rotr32(w5, 19u32) ^ (w5 >> 10u32))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(a, rotr32(f, 6u32) ^ rotr32(f, 11u32) ^ rotr32(f, 25u32)), h ^ (f & (g ^ h))), 0x682e6ff3u32), w7)
  t2 = wrapping_add(rotr32(b, 2u32) ^ rotr32(b, 13u32) ^ rotr32(b, 22u32), (b & c) | (d & (b | c)))
  e = wrapping_add(e, t1); a = wrapping_add(t1, t2)
  w8 = wrapping_add(wrapping_add(wrapping_add(w8, rotr32(w9, 7u32) ^ rotr32(w9, 18u32) ^ (w9 >> 3u32)), w1), rotr32(w6, 17u32) ^ rotr32(w6, 19u32) ^ (w6 >> 10u32))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(h, rotr32(e, 6u32) ^ rotr32(e, 11u32) ^ rotr32(e, 25u32)), g ^ (e & (f ^ g))), 0x748f82eeu32), w8)
  t2 = wrapping_add(rotr32(a, 2u32) ^ rotr32(a, 13u32) ^ rotr32(a, 22u32), (a & b) | (c & (a | b)))
  d = wrapping_add(d, t1); h = wrapping_add(t1, t2)
  w9 = wrapping_add(wrapping_add(wrapping_add(w9, rotr32(w10, 7u32) ^ rotr32(w10, 18u32) ^ (w10 >> 3u32)), w2), rotr32(w7, 17u32) ^ rotr32(w7, 19u32) ^ (w7 >> 10u32))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(g, rotr32(d, 6u32) ^ rotr32(d, 11u32) ^ rotr32(d, 25u32)), f ^ (d & (e ^ f))), 0x78a5636fu32), w9)
  t2 = wrapping_add(rotr32(h, 2u32) ^ rotr32(h, 13u32) ^ rotr32(h, 22u32), (h & a) | (b & (h | a)))
  c = wrapping_add(c, t1); g = wrapping_add(t1, t2)
  w10 = wrapping_add(wrapping_add(wrapping_add(w10, rotr32(w11, 7u32) ^ rotr32(w11, 18u32) ^ (w11 >> 3u32)), w3), rotr32(w8, 17u32) ^ rotr32(w8, 19u32) ^ (w8 >> 10u32))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(f, rotr32(c, 6u32) ^ rotr32(c, 11u32) ^ rotr32(c, 25u32)), e ^ (c & (d ^ e))), 0x84c87814u32), w10)
  t2 = wrapping_add(rotr32(g, 2u32) ^ rotr32(g, 13u32) ^ rotr32(g, 22u32), (g & h) | (a & (g | h)))
  b = wrapping_add(b, t1); f = wrapping_add(t1, t2)
  w11 = wrapping_add(wrapping_add(wrapping_add(w11, rotr32(w12, 7u32) ^ rotr32(w12, 18u32) ^ (w12 >> 3u32)), w4), rotr32(w9, 17u32) ^ rotr32(w9, 19u32) ^ (w9 >> 10u32))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(e, rotr32(b, 6u32) ^ rotr32(b, 11u32) ^ rotr32(b, 25u32)), d ^ (b & (c ^ d))), 0x8cc70208u32), w11)
  t2 = wrapping_add(rotr32(f, 2u32) ^ rotr32(f, 13u32) ^ rotr32(f, 22u32), (f & g) | (h & (f | g)))
  a = wrapping_add(a, t1); e = wrapping_add(t1, t2)
  w12 = wrapping_add(wrapping_add(wrapping_add(w12, rotr32(w13, 7u32) ^ rotr32(w13, 18u32) ^ (w13 >> 3u32)), w5), rotr32(w10, 17u32) ^ rotr32(w10, 19u32) ^ (w10 >> 10u32))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(d, rotr32(a, 6u32) ^ rotr32(a, 11u32) ^ rotr32(a, 25u32)), c ^ (a & (b ^ c))), 0x90befffau32), w12)
  t2 = wrapping_add(rotr32(e, 2u32) ^ rotr32(e, 13u32) ^ rotr32(e, 22u32), (e & f) | (g & (e | f)))
  h = wrapping_add(h, t1); d = wrapping_add(t1, t2)
  w13 = wrapping_add(wrapping_add(wrapping_add(w13, rotr32(w14, 7u32) ^ rotr32(w14, 18u32) ^ (w14 >> 3u32)), w6), rotr32(w11, 17u32) ^ rotr32(w11, 19u32) ^ (w11 >> 10u32))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(c, rotr32(h, 6u32) ^ rotr32(h, 11u32) ^ rotr32(h, 25u32)), b ^ (h & (a ^ b))), 0xa4506cebu32), w13)
  t2 = wrapping_add(rotr32(d, 2u32) ^ rotr32(d, 13u32) ^ rotr32(d, 22u32), (d & e) | (f & (d | e)))
  g = wrapping_add(g, t1); c = wrapping_add(t1, t2)
  w14 = wrapping_add(wrapping_add(wrapping_add(w14, rotr32(w15, 7u32) ^ rotr32(w15, 18u32) ^ (w15 >> 3u32)), w7), rotr32(w12, 17u32) ^ rotr32(w12, 19u32) ^ (w12 >> 10u32))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(b, rotr32(g, 6u32) ^ rotr32(g, 11u32) ^ rotr32(g, 25u32)), a ^ (g & (h ^ a))), 0xbef9a3f7u32), w14)
  t2 = wrapping_add(rotr32(c, 2u32) ^ rotr32(c, 13u32) ^ rotr32(c, 22u32), (c & d) | (e & (c | d)))
  f = wrapping_add(f, t1); b = wrapping_add(t1, t2)
  w15 = wrapping_add(wrapping_add(wrapping_add(w15, rotr32(w0, 7u32) ^ rotr32(w0, 18u32) ^ (w0 >> 3u32)), w8), rotr32(w13, 17u32) ^ rotr32(w13, 19u32) ^ (w13 >> 10u32))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(a, rotr32(f, 6u32) ^ rotr32(f, 11u32) ^ rotr32(f, 25u32)), h ^ (f & (g ^ h))), 0xc67178f2u32), w15)
  t2 = wrapping_add(rotr32(b, 2u32) ^ rotr32(b, 13u32) ^ rotr32(b, 22u32), (b & c) | (d & (b | c)))
  e = wrapping_add(e, t1); a = wrapping_add(t1, t2)

  st[0] = wrapping_add(st[0], a); st[1] = wrapping_add(st[1], b); st[2] = wrapping_add(st[2], c); st[3] = wrapping_add(st[3], d)
  st[4] = wrapping_add(st[4], e); st[5] = wrapping_add(st[5], f); st[6] = wrapping_add(st[6], g); st[7] = wrapping_add(st[7], h)
}

// High-speed register-resident SHA-256 (FIPS 180-4) with zero-alloc sliding schedule
// and statically elided bounds checks.
fn sha256_slice_sc(
  data: &[u8], off: usize, len: usize,
  k: &[u32], out32: &mut [u8],
  w: &mut [u32], tail: &mut [u8]
) -> ()
  requires k.len >= 64 && out32.len >= 32 && w.len >= 16 && tail.len >= 64
{
  let dlen: usize = data.len()
  if off > dlen || len > dlen - off { return }
  w[0] = 0x6a09e667u32; w[1] = 0xbb67ae85u32
  w[2] = 0x3c6ef372u32; w[3] = 0xa54ff53au32
  w[4] = 0x510e527fu32; w[5] = 0x9b05688cu32
  w[6] = 0x1f83d9abu32; w[7] = 0x5be0cd19u32

  let mut p: usize = off
  let end: usize = off + len
  while p + 64usize <= end {
    sha256_compress_blk(data, p, w)
    p = p + 64usize
  }

  let rem: usize = end - p
  if rem > 0usize && rem <= 64usize && p + rem <= data.len() {
    copy_bytes_req(tail, 0usize, data, p, rem)
  }
  tail[rem & 63usize] = 0x80u8
  let z0: usize = rem + 1usize
  if z0 > 56usize {
    for z in z0..64usize { tail[z] = 0u8 }
    sha256_compress_blk(tail, 0usize, w)
    for z in 0usize..56usize { tail[z] = 0u8 }
  } else {
    for z in z0..56usize { tail[z] = 0u8 }
  }
  let bit_len: u64 = (len as u64) * 8u64
  store_be32(tail, 56usize, (bit_len >> 32u64) as u32)
  store_be32(tail, 60usize, bit_len as u32)
  sha256_compress_blk(tail, 0usize, w)
  store_be32(out32, 0usize, w[0]); store_be32(out32, 4usize, w[1])
  store_be32(out32, 8usize, w[2]); store_be32(out32, 12usize, w[3])
  store_be32(out32, 16usize, w[4]); store_be32(out32, 20usize, w[5])
  store_be32(out32, 24usize, w[6]); store_be32(out32, 28usize, w[7])
}

fn eq_arr(buf: &[u8], off: usize, len: usize, pat: &[u8]) -> bool {
  let plen: usize = pat.len()
  if len != plen || off > buf.len() || len > buf.len() - off { return false }
  let mut i: usize = 0usize
  while i < plen {
    if buf[off + i] != pat[i] { return false }
    i = i + 1usize
  }
  true
}

fn push_arr(dst: &mut [u8], pos: usize, pat: &[u8]) -> usize {
  let n: usize = pat.len()
  if pos + n > dst.len() { return pos }
  let mut i: usize = 0usize
  while i < n { dst[pos + i] = pat[i]; i = i + 1usize }
  pos + n
}

// Validate "sha256:<64 lower hex>" and decode 32 bytes into out32.
fn parse_sha256_digest(buf: &[u8], off: usize, len: usize, out32: &mut [u8], doff: usize) -> i32 {
  if len != 71usize || off + 71usize > buf.len() || doff + 32usize > out32.len() {
    return ERR_DIGEST_FORMAT
  }
  if buf[off] != 115u8 || buf[off + 1usize] != 104u8 || buf[off + 2usize] != 97u8 ||
     buf[off + 3usize] != 50u8 || buf[off + 4usize] != 53u8 || buf[off + 5usize] != 54u8 ||
     buf[off + 6usize] != 58u8 {
    return ERR_DIGEST_FORMAT
  }
  let mut i: usize = 0usize
  while i < 32usize {
    let hi: i32 = hex_val_lower(buf[off + 7usize + i * 2usize])
    let lo: i32 = hex_val_lower(buf[off + 7usize + i * 2usize + 1usize])
    if hi < 0i32 || lo < 0i32 { return ERR_DIGEST_FORMAT }
    out32[doff + i] = ((hi << 4i32) | lo) as u8
    i = i + 1usize
  }
  OK
}

// ============================================================================
// 4. Strict Fail-Closed JSON Lexer & OCI v1.1 Index/Manifest/Config Parser
// ============================================================================

fn json_has_nul(buf: &[u8], off: usize, len: usize) -> bool {
  let end: usize = off + len
  if end > buf.len() { return true }
  let mut i: usize = off
  while i < end {
    if buf[i] == 0u8 { return true }
    i = i + 1usize
  }
  false
}

fn json_skip_ws(buf: &[u8], pos_in: usize, end: usize) -> usize {
  let mut p: usize = pos_in
  while p < end {
    let c: u8 = buf[p]
    if c == 32u8 || c == 9u8 || c == 10u8 || c == 13u8 {
      p = p + 1usize
    } else {
      break
    }
  }
  p
}

// Parse a JSON string token at buf[pos..end]; writes raw unescaped bytes into out[0..],
// stores next position in next_pos[0], returns byte len or negative error.
fn json_parse_string(buf: &[u8], pos_in: usize, end: usize, out: &mut [u8], next_pos: &mut [usize]) -> i32 {
  let mut p: usize = json_skip_ws(buf, pos_in, end)
  if p >= end || buf[p] != 34u8 { return ERR_JSON_SYNTAX }
  p = p + 1usize
  let mut olen: usize = 0usize
  while p < end {
    let c: u8 = buf[p]
    if c == 34u8 {
      next_pos[0usize] = p + 1usize
      return olen as i32
    }
    if c < 32u8 { return ERR_JSON_SYNTAX }
    if c == 92u8 {
      p = p + 1usize
      if p >= end { return ERR_JSON_SYNTAX }
      let e: u8 = buf[p]
      let mut ch: u8 = 0u8
      if e == 34u8 { ch = 34u8 }
      else if e == 92u8 { ch = 92u8 }
      else if e == 47u8 { ch = 47u8 }
      else if e == 110u8 { ch = 10u8 }
      else if e == 114u8 { ch = 13u8 }
      else if e == 116u8 { ch = 9u8 }
      else if e == 98u8 { ch = 8u8 }
      else if e == 102u8 { ch = 12u8 }
      else { return ERR_JSON_SYNTAX }
      if olen >= out.len() { return ERR_ARENA_OVERFLOW }
      out[olen] = ch
      olen = olen + 1usize
      p = p + 1usize
    } else {
      if olen >= out.len() { return ERR_ARENA_OVERFLOW }
      out[olen] = c
      olen = olen + 1usize
      p = p + 1usize
    }
  }
  ERR_JSON_SYNTAX
}

fn json_parse_u64(buf: &[u8], pos_in: usize, end: usize, out_val: &mut [u64], next_pos: &mut [usize]) -> i32 {
  let mut p: usize = json_skip_ws(buf, pos_in, end)
  if p >= end { return ERR_JSON_SYNTAX }
  let c0: u8 = buf[p]
  if c0 < 48u8 || c0 > 57u8 { return ERR_JSON_SYNTAX }
  if c0 == 48u8 && p + 1usize < end && buf[p + 1usize] >= 48u8 && buf[p + 1usize] <= 57u8 {
    return ERR_JSON_SYNTAX
  }
  let mut acc: u64 = 0u64
  let mut digits: usize = 0usize
  while p < end && buf[p] >= 48u8 && buf[p] <= 57u8 {
    if digits >= 18usize { return ERR_JSON_SYNTAX }
    acc = acc * 10u64 + ((buf[p] - 48u8) as u64)
    digits = digits + 1usize
    p = p + 1usize
  }
  if p < end && (buf[p] == 46u8 || buf[p] == 101u8 || buf[p] == 69u8) {
    return ERR_JSON_SYNTAX
  }
  out_val[0usize] = acc
  next_pos[0usize] = p
  OK
}

// Strict iterative skip of any JSON value (validating syntax, duplicate keys in nested objects, depth <= 32).
fn json_skip_value(buf: &[u8], pos_in: usize, end: usize, depth_in: usize, next_pos: &mut [usize]) -> i32 {
  if depth_in > 32usize { return ERR_JSON_SYNTAX }
  region jr {
    let mut stack = alloc<u8>(40usize) in jr // 1 = expecting obj value/comma/close, 2 = expecting arr elem/comma/close
    let mut sp: usize = 0usize
    let mut p: usize = pos_in
    let mut kbuf = alloc<u8>(256usize) in jr
    let mut tmp = alloc<u8>(4096usize) in jr
    let mut key_hashes = alloc<u64>(64usize) in jr
    let mut key_base = alloc<usize>(40usize) in jr
    let mut key_cnt = alloc<usize>(40usize) in jr
    let mut total_k: usize = 0usize

    let mut need_val: bool = true
    while true {
      if need_val {
        if depth_in + sp > 32usize { return ERR_JSON_SYNTAX }
        p = json_skip_ws(buf, p, end)
        if p >= end { return ERR_JSON_SYNTAX }
        if p >= buf.len() { return ERR_JSON_SYNTAX }
        let c: u8 = buf[p]
        if c == 34u8 {
          let rc: i32 = json_parse_string(buf, p, end, tmp, next_pos)
          if rc < 0i32 { return rc }
          if next_pos.len() < 1usize { return ERR_JSON_SYNTAX }
          p = next_pos[0usize]
          need_val = false
        } else if c == 123u8 {
          p = json_skip_ws(buf, p + 1usize, end)
          let mut closed_obj: bool = false
          if p < end {
            if p < buf.len() {
              if buf[p] == 125u8 { closed_obj = true }
            }
          }
          if closed_obj {
            p = p + 1usize
            need_val = false
          } else {
            if sp >= 32usize { return ERR_JSON_SYNTAX }
            stack[sp] = 1u8
            key_base[sp] = total_k
            key_cnt[sp] = 0usize
            let sp_prev: usize = sp
            sp = sp + 1usize
            let klen: i32 = json_parse_string(buf, p, end, kbuf, next_pos)
            if klen < 0i32 { return klen }
            let kh: u64 = fnv1a_bytes(kbuf, 0usize, klen as usize)
            if total_k >= 64usize { return ERR_ARENA_OVERFLOW }
            key_hashes[total_k] = kh
            total_k = total_k + 1usize
            key_cnt[sp_prev] = 1usize
            if next_pos.len() < 1usize { return ERR_JSON_SYNTAX }
            p = json_skip_ws(buf, next_pos[0usize], end)
            if p >= end { return ERR_JSON_SYNTAX }
            if p >= buf.len() { return ERR_JSON_SYNTAX }
            if buf[p] != 58u8 { return ERR_JSON_SYNTAX }
            p = p + 1usize
            need_val = true
          }
        } else if c == 91u8 {
          p = json_skip_ws(buf, p + 1usize, end)
          let mut closed_arr: bool = false
          if p < end {
            if p < buf.len() {
              if buf[p] == 93u8 { closed_arr = true }
            }
          }
          if closed_arr {
            p = p + 1usize
            need_val = false
          } else {
            if sp >= 32usize { return ERR_JSON_SYNTAX }
            stack[sp] = 2u8
            sp = sp + 1usize
            need_val = true
          }
        } else if c == 116u8 {
          let p1: usize = p + 1usize
          let p2: usize = p + 2usize
          let p3: usize = p + 3usize
          if p + 4usize > end { return ERR_JSON_SYNTAX }
          if p3 >= buf.len() { return ERR_JSON_SYNTAX }
          if p2 >= buf.len() { return ERR_JSON_SYNTAX }
          if p1 >= buf.len() { return ERR_JSON_SYNTAX }
          if p >= buf.len() { return ERR_JSON_SYNTAX }
          if buf[p] == 116u8 && buf[p1] == 114u8 && buf[p2] == 117u8 && buf[p3] == 101u8 {
            p = p + 4usize; need_val = false
          } else { return ERR_JSON_SYNTAX }
        } else if c == 102u8 {
          let p1: usize = p + 1usize
          let p2: usize = p + 2usize
          let p3: usize = p + 3usize
          let p4: usize = p + 4usize
          if p + 5usize > end { return ERR_JSON_SYNTAX }
          if p4 >= buf.len() { return ERR_JSON_SYNTAX }
          if p3 >= buf.len() { return ERR_JSON_SYNTAX }
          if p2 >= buf.len() { return ERR_JSON_SYNTAX }
          if p1 >= buf.len() { return ERR_JSON_SYNTAX }
          if p >= buf.len() { return ERR_JSON_SYNTAX }
          if buf[p] == 102u8 && buf[p1] == 97u8 && buf[p2] == 108u8 && buf[p3] == 115u8 && buf[p4] == 101u8 {
            p = p + 5usize; need_val = false
          } else { return ERR_JSON_SYNTAX }
        } else if c == 110u8 {
          let p1: usize = p + 1usize
          let p2: usize = p + 2usize
          let p3: usize = p + 3usize
          if p + 4usize > end { return ERR_JSON_SYNTAX }
          if p3 >= buf.len() { return ERR_JSON_SYNTAX }
          if p2 >= buf.len() { return ERR_JSON_SYNTAX }
          if p1 >= buf.len() { return ERR_JSON_SYNTAX }
          if p >= buf.len() { return ERR_JSON_SYNTAX }
          if buf[p] == 110u8 && buf[p1] == 117u8 && buf[p2] == 108u8 && buf[p3] == 108u8 {
            p = p + 4usize; need_val = false
          } else { return ERR_JSON_SYNTAX }
        } else if c == 45u8 || (c >= 48u8 && c <= 57u8) {
          if c == 45u8 { p = p + 1usize }
          if p >= end { return ERR_JSON_SYNTAX }
          if p >= buf.len() { return ERR_JSON_SYNTAX }
          let cd0: u8 = buf[p]
          if cd0 < 48u8 || cd0 > 57u8 { return ERR_JSON_SYNTAX }
          while p < end {
            if p >= buf.len() { break }
            let ch: u8 = buf[p]
            if ch < 48u8 || ch > 57u8 { break }
            p = p + 1usize
          }
          if p < end {
            if p < buf.len() {
              if buf[p] == 46u8 {
                p = p + 1usize
                if p >= end { return ERR_JSON_SYNTAX }
                if p >= buf.len() { return ERR_JSON_SYNTAX }
                let cf0: u8 = buf[p]
                if cf0 < 48u8 || cf0 > 57u8 { return ERR_JSON_SYNTAX }
                while p < end {
                  if p >= buf.len() { break }
                  let ch: u8 = buf[p]
                  if ch < 48u8 || ch > 57u8 { break }
                  p = p + 1usize
                }
              }
            }
          }
          if p < end {
            if p < buf.len() {
              let ce: u8 = buf[p]
              if ce == 101u8 || ce == 69u8 {
                p = p + 1usize
                if p < end {
                  if p < buf.len() {
                    let cs: u8 = buf[p]
                    if cs == 43u8 || cs == 45u8 { p = p + 1usize }
                  }
                }
                if p >= end { return ERR_JSON_SYNTAX }
                if p >= buf.len() { return ERR_JSON_SYNTAX }
                let ce0: u8 = buf[p]
                if ce0 < 48u8 || ce0 > 57u8 { return ERR_JSON_SYNTAX }
                while p < end {
                  if p >= buf.len() { break }
                  let ch: u8 = buf[p]
                  if ch < 48u8 || ch > 57u8 { break }
                  p = p + 1usize
                }
              }
            }
          }
          need_val = false
        } else {
          return ERR_JSON_SYNTAX
        }
      } else {
        if sp == 0usize {
          if next_pos.len() < 1usize { return ERR_JSON_SYNTAX }
          next_pos[0usize] = p
          return OK
        }
        p = json_skip_ws(buf, p, end)
        if p >= end { return ERR_JSON_SYNTAX }
        if p >= buf.len() { return ERR_JSON_SYNTAX }
        let spm1: usize = sp - 1usize
        if spm1 >= stack.len() { return ERR_JSON_SYNTAX }
        if spm1 >= key_base.len() { return ERR_JSON_SYNTAX }
        if spm1 >= key_cnt.len() { return ERR_JSON_SYNTAX }
        let top: u8 = stack[spm1]
        let cp: u8 = buf[p]
        if top == 1u8 {
          if cp == 44u8 {
            p = p + 1usize
            let klen: i32 = json_parse_string(buf, p, end, kbuf, next_pos)
            if klen < 0i32 { return klen }
            let kh: u64 = fnv1a_bytes(kbuf, 0usize, klen as usize)
            let kb: usize = key_base[spm1]
            let kc: usize = key_cnt[spm1]
            let mut ki: usize = 0usize
            while ki < kc {
              let kidx: usize = kb + ki
              if kidx >= key_hashes.len() { return ERR_ARENA_OVERFLOW }
              if key_hashes[kidx] == kh { return ERR_JSON_DUP_KEY }
              ki = ki + 1usize
            }
            if total_k >= 64usize { return ERR_ARENA_OVERFLOW }
            key_hashes[total_k] = kh
            total_k = total_k + 1usize
            key_cnt[spm1] = kc + 1usize
            if next_pos.len() < 1usize { return ERR_JSON_SYNTAX }
            p = json_skip_ws(buf, next_pos[0usize], end)
            if p >= end { return ERR_JSON_SYNTAX }
            if p >= buf.len() { return ERR_JSON_SYNTAX }
            if buf[p] != 58u8 { return ERR_JSON_SYNTAX }
            p = p + 1usize
            need_val = true
          } else if cp == 125u8 {
            p = p + 1usize
            total_k = key_base[spm1]
            sp = spm1
            need_val = false
          } else {
            return ERR_JSON_SYNTAX
          }
        } else {
          if cp == 44u8 {
            p = p + 1usize
            need_val = true
          } else if cp == 93u8 {
            p = p + 1usize
            sp = spm1
            need_val = false
          } else {
            return ERR_JSON_SYNTAX
          }
        }
      }
    }
    ERR_JSON_SYNTAX
  }
}

fn is_valid_index_mt(buf: &[u8], len: usize) -> bool {
  let h: u64 = fnv1a_bytes(buf, 0usize, len)
  (len == 39usize && h == 1115439148394243930u64) || (len == 57usize && h == 12526898875710490686u64)
}

fn is_valid_manifest_mt(buf: &[u8], len: usize) -> bool {
  let h: u64 = fnv1a_bytes(buf, 0usize, len)
  (len == 42usize && h == 14150918729510005043u64) || (len == 52usize && h == 15893611450772783218u64)
}

fn is_valid_config_mt(buf: &[u8], len: usize) -> bool {
  let h: u64 = fnv1a_bytes(buf, 0usize, len)
  (len == 40usize && h == 15594956234108410656u64) || (len == 46usize && h == 15747390955613034108u64)
}

fn is_valid_layer_mt(buf: &[u8], len: usize) -> bool {
  let h: u64 = fnv1a_bytes(buf, 0usize, len)
  (len == 38usize && h == 11163660926960125493u64) || (len == 44usize && h == 17194404548395059836u64)
}

fn k_is(buf: &[u8], len: usize, id: u8) -> bool {
  let h: u64 = fnv1a_bytes(buf, 0usize, len)
  if id == 1u8 { return len == 13usize && h == 12834574199850658938u64 } // schemaVersion
  if id == 2u8 { return len == 9usize && h == 17524622013226304859u64 } // mediaType
  if id == 3u8 { return len == 9usize && h == 16363495631889076629u64 } // manifests
  if id == 4u8 { return len == 6usize && h == 14371545691311500029u64 } // digest
  if id == 5u8 { return len == 4usize && h == 5614464919154503228u64 } // size
  if id == 6u8 { return len == 8usize && h == 4488915525503302354u64 } // platform
  if id == 7u8 { return len == 2usize && h == 626093839799967319u64 } // os
  if id == 8u8 { return len == 12usize && h == 1912766142542557058u64 } // architecture
  if id == 9u8 { return len == 6usize && h == 8647918943046272295u64 } // config
  if id == 10u8 { return len == 6usize && h == 4995867795581313759u64 } // layers
  if id == 11u8 { return len == 6usize && h == 17835170574450517374u64 } // rootfs
  if id == 12u8 { return len == 4usize && h == 12075340201627130925u64 } // type
  if id == 13u8 { return len == 8usize && h == 16362908051601539443u64 } // diff_ids
  false
}

// Parse OCI index.json and select manifest descriptor (optional want_os / want_arch).
// Outputs selected manifest sha256 (32B in out_dig) and expected size in out_size[0].
fn parse_oci_index(
  buf: &[u8], off: usize, len: usize,
  want_os: &[u8], want_os_len: usize,
  want_arch: &[u8], want_arch_len: usize,
  out_dig: &mut [u8], out_size: &mut [u64]
) -> i32 {
  if json_has_nul(buf, off, len) { return ERR_NUL_BYTE }
  let end: usize = off + len
  let mut p: usize = json_skip_ws(buf, off, end)
  if p >= end { return ERR_JSON_SYNTAX }
  if p >= buf.len() { return ERR_JSON_SYNTAX }
  if buf[p] != 123u8 { return ERR_JSON_SYNTAX }
  p = p + 1usize

  region ir {
    let mut next_pos = alloc<usize>(2usize) in ir
    let mut uval = alloc<u64>(2usize) in ir
    let mut kbuf = alloc<u8>(128usize) in ir
    let mut sbuf = alloc<u8>(256usize) in ir
    let mut key_hashes = alloc<u64>(32usize) in ir
    let mut kcount: usize = 0usize

    let mut schema_ver: u64 = 0u64
    let mut has_schema: bool = false
    let mut has_manifests: bool = false
    let mut found_match: bool = false
    let mut closed: bool = false

    p = json_skip_ws(buf, p, end)
    if p < end {
      if p < buf.len() {
        if buf[p] == 125u8 { return ERR_OCI_SCHEMA }
      }
    }

    while p < end {
      let klen: i32 = json_parse_string(buf, p, end, kbuf, next_pos)
      if klen < 0i32 { return klen }
      let kh: u64 = fnv1a_bytes(kbuf, 0usize, klen as usize)
      let mut ki: usize = 0usize
      while ki < kcount {
        if ki >= key_hashes.len() { return ERR_ARENA_OVERFLOW }
        if key_hashes[ki] == kh { return ERR_JSON_DUP_KEY }
        ki = ki + 1usize
      }
      if kcount >= 32usize { return ERR_ARENA_OVERFLOW }
      key_hashes[kcount] = kh
      kcount = kcount + 1usize

      p = json_skip_ws(buf, next_pos[0usize], end)
      if p >= end { return ERR_JSON_SYNTAX }
      if p >= buf.len() { return ERR_JSON_SYNTAX }
      if buf[p] != 58u8 { return ERR_JSON_SYNTAX }
      p = json_skip_ws(buf, p + 1usize, end)

      if k_is(kbuf, klen as usize, 1u8) {
        let rc: i32 = json_parse_u64(buf, p, end, uval, next_pos)
        if rc != OK { return rc }
        schema_ver = uval[0usize]
        has_schema = true
        p = next_pos[0usize]
      } else if k_is(kbuf, klen as usize, 2u8) {
        let slen: i32 = json_parse_string(buf, p, end, sbuf, next_pos)
        if slen < 0i32 { return slen }
        if !is_valid_index_mt(sbuf, slen as usize) {
          return ERR_OCI_SCHEMA
        }
        p = next_pos[0usize]
      } else if k_is(kbuf, klen as usize, 3u8) {
        has_manifests = true
        if p >= end { return ERR_OCI_SCHEMA }
        if p >= buf.len() { return ERR_OCI_SCHEMA }
        if buf[p] != 91u8 { return ERR_OCI_SCHEMA }
        p = json_skip_ws(buf, p + 1usize, end)
        if p < end {
          if p < buf.len() {
            if buf[p] == 93u8 { return ERR_OCI_SCHEMA }
          }
        }
        let mut m_idx: usize = 0usize
        while p < end {
          if p >= buf.len() { return ERR_JSON_SYNTAX }
          if buf[p] != 123u8 { return ERR_JSON_SYNTAX }
          p = json_skip_ws(buf, p + 1usize, end)
          let mut mk_hashes = alloc<u64>(16usize) in ir
          let mut mk_cnt: usize = 0usize
          let mut m_dig = alloc<u8>(32usize) in ir
          let mut m_has_dig: bool = false
          let mut m_has_mt: bool = false
          let mut m_has_sz: bool = false
          let mut m_sz: u64 = 0u64
          let mut m_os = alloc<u8>(64usize) in ir
          let mut m_os_len: usize = 0usize
          let mut m_arch = alloc<u8>(64usize) in ir
          let mut m_arch_len: usize = 0usize

          while p < end {
            let mklen: i32 = json_parse_string(buf, p, end, kbuf, next_pos)
            if mklen < 0i32 { return mklen }
            let mkh: u64 = fnv1a_bytes(kbuf, 0usize, mklen as usize)
            let mut mki: usize = 0usize
            while mki < mk_cnt {
              if mki >= mk_hashes.len() { return ERR_ARENA_OVERFLOW }
              if mk_hashes[mki] == mkh { return ERR_JSON_DUP_KEY }
              mki = mki + 1usize
            }
            if mk_cnt >= 16usize { return ERR_ARENA_OVERFLOW }
            mk_hashes[mk_cnt] = mkh
            mk_cnt = mk_cnt + 1usize

            p = json_skip_ws(buf, next_pos[0usize], end)
            if p >= end { return ERR_JSON_SYNTAX }
            if p >= buf.len() { return ERR_JSON_SYNTAX }
            if buf[p] != 58u8 { return ERR_JSON_SYNTAX }
            p = json_skip_ws(buf, p + 1usize, end)

            if k_is(kbuf, mklen as usize, 2u8) {
              let slen: i32 = json_parse_string(buf, p, end, sbuf, next_pos)
              if slen < 0i32 { return slen }
              if !is_valid_manifest_mt(sbuf, slen as usize) { return ERR_OCI_SCHEMA }
              m_has_mt = true
              p = next_pos[0usize]
            } else if k_is(kbuf, mklen as usize, 4u8) {
              let slen: i32 = json_parse_string(buf, p, end, sbuf, next_pos)
              if slen < 0i32 { return slen }
              let drc: i32 = parse_sha256_digest(sbuf, 0usize, slen as usize, m_dig, 0usize)
              if drc != OK { return drc }
              m_has_dig = true
              p = next_pos[0usize]
            } else if k_is(kbuf, mklen as usize, 5u8) {
              let rc: i32 = json_parse_u64(buf, p, end, uval, next_pos)
              if rc != OK { return rc }
              m_sz = uval[0usize]
              m_has_sz = true
              p = next_pos[0usize]
            } else if k_is(kbuf, mklen as usize, 6u8) {
              if p >= end { return ERR_JSON_SYNTAX }
              if p >= buf.len() { return ERR_JSON_SYNTAX }
              if buf[p] != 123u8 { return ERR_JSON_SYNTAX }
              p = json_skip_ws(buf, p + 1usize, end)
              let mut pk_hashes = alloc<u64>(16usize) in ir
              let mut pk_cnt: usize = 0usize
              while p < end {
                if p >= buf.len() { return ERR_JSON_SYNTAX }
                if buf[p] == 125u8 { break }
                let pklen: i32 = json_parse_string(buf, p, end, kbuf, next_pos)
                if pklen < 0i32 { return pklen }
                let pkh: u64 = fnv1a_bytes(kbuf, 0usize, pklen as usize)
                let mut pki: usize = 0usize
                while pki < pk_cnt {
                  if pki >= pk_hashes.len() { return ERR_ARENA_OVERFLOW }
                  if pk_hashes[pki] == pkh { return ERR_JSON_DUP_KEY }
                  pki = pki + 1usize
                }
                if pk_cnt >= 16usize { return ERR_ARENA_OVERFLOW }
                pk_hashes[pk_cnt] = pkh
                pk_cnt = pk_cnt + 1usize
                p = json_skip_ws(buf, next_pos[0usize], end)
                if p >= end { return ERR_JSON_SYNTAX }
                if p >= buf.len() { return ERR_JSON_SYNTAX }
                if buf[p] != 58u8 { return ERR_JSON_SYNTAX }
                p = json_skip_ws(buf, p + 1usize, end)
                if k_is(kbuf, pklen as usize, 7u8) {
                  let slen: i32 = json_parse_string(buf, p, end, m_os, next_pos)
                  if slen < 0i32 { return slen }
                  m_os_len = slen as usize
                  p = next_pos[0usize]
                } else if k_is(kbuf, pklen as usize, 8u8) {
                  let slen: i32 = json_parse_string(buf, p, end, m_arch, next_pos)
                  if slen < 0i32 { return slen }
                  m_arch_len = slen as usize
                  p = next_pos[0usize]
                } else {
                  let vrc: i32 = json_skip_value(buf, p, end, 3usize, next_pos)
                  if vrc != OK { return vrc }
                  p = next_pos[0usize]
                }
                p = json_skip_ws(buf, p, end)
                if p >= end { return ERR_JSON_SYNTAX }
                if p >= buf.len() { return ERR_JSON_SYNTAX }
                if buf[p] == 44u8 { p = json_skip_ws(buf, p + 1usize, end) }
                else if buf[p] == 125u8 { break }
                else { return ERR_JSON_SYNTAX }
              }
              if p >= end { return ERR_JSON_SYNTAX }
              if p >= buf.len() { return ERR_JSON_SYNTAX }
              if buf[p] != 125u8 { return ERR_JSON_SYNTAX }
              p = p + 1usize
            } else {
              let vrc: i32 = json_skip_value(buf, p, end, 2usize, next_pos)
              if vrc != OK { return vrc }
              p = next_pos[0usize]
            }
            p = json_skip_ws(buf, p, end)
            if p >= end { return ERR_JSON_SYNTAX }
            if p >= buf.len() { return ERR_JSON_SYNTAX }
            if buf[p] == 44u8 {
              p = json_skip_ws(buf, p + 1usize, end)
            } else if buf[p] == 125u8 {
              p = p + 1usize
              break
            } else {
              return ERR_JSON_SYNTAX
            }
          }
          if !m_has_mt || !m_has_dig || !m_has_sz { return ERR_OCI_SCHEMA }
          let want_any: bool = want_os_len == 0usize && want_arch_len == 0usize
          let plat_ok: bool = want_any || (
            slice_eq(m_os, 0usize, m_os_len, want_os, 0usize, want_os_len) &&
            slice_eq(m_arch, 0usize, m_arch_len, want_arch, 0usize, want_arch_len)
          )
          if plat_ok && !found_match {
            for di in 0usize..32usize {
              if di < out_dig.len() { out_dig[di] = m_dig[di] }
            }
            if out_size.len() >= 1usize { out_size[0usize] = m_sz }
            found_match = true
          }
          m_idx = m_idx + 1usize
          p = json_skip_ws(buf, p, end)
          if p >= end { return ERR_JSON_SYNTAX }
          if p >= buf.len() { return ERR_JSON_SYNTAX }
          if buf[p] == 44u8 {
            p = json_skip_ws(buf, p + 1usize, end)
          } else if buf[p] == 93u8 {
            p = p + 1usize
            break
          } else {
            return ERR_JSON_SYNTAX
          }
        }
        if m_idx == 0usize { return ERR_OCI_SCHEMA }
      } else {
        let vrc: i32 = json_skip_value(buf, p, end, 1usize, next_pos)
        if vrc != OK { return vrc }
        p = next_pos[0usize]
      }

      p = json_skip_ws(buf, p, end)
      if p >= end { return ERR_JSON_SYNTAX }
      if p >= buf.len() { return ERR_JSON_SYNTAX }
      if buf[p] == 44u8 {
        p = json_skip_ws(buf, p + 1usize, end)
      } else if buf[p] == 125u8 {
        p = p + 1usize
        closed = true
        break
      } else {
        return ERR_JSON_SYNTAX
      }
    }
    if !closed { return ERR_JSON_SYNTAX }
    p = json_skip_ws(buf, p, end)
    if p != end { return ERR_JSON_SYNTAX }
    if !has_schema || schema_ver != 2u64 || !has_manifests { return ERR_OCI_SCHEMA }
    if !found_match { return ERR_PLATFORM_NOT_FOUND }
    OK
  }
}

// Parse OCI manifest.json: outputs config digest (32B), config size, layer count, layer digests (MAX_LAYERS*32B), layer sizes.
fn parse_oci_manifest(
  buf: &[u8], off: usize, len: usize,
  cfg_dig: &mut [u8], cfg_sz: &mut [u64],
  layer_digs: &mut [u8], layer_szs: &mut [u64], layer_cnt: &mut [usize]
) -> i32 {
  if json_has_nul(buf, off, len) { return ERR_NUL_BYTE }
  let end: usize = off + len
  let mut p: usize = json_skip_ws(buf, off, end)
  if p >= end { return ERR_JSON_SYNTAX }
  if p >= buf.len() { return ERR_JSON_SYNTAX }
  if buf[p] != 123u8 { return ERR_JSON_SYNTAX }
  p = json_skip_ws(buf, p + 1usize, end)

  region mr {
    let mut next_pos = alloc<usize>(2usize) in mr
    let mut uval = alloc<u64>(2usize) in mr
    let mut kbuf = alloc<u8>(128usize) in mr
    let mut sbuf = alloc<u8>(256usize) in mr
    let mut key_hashes = alloc<u64>(32usize) in mr
    let mut kcount: usize = 0usize

    let mut has_schema: bool = false
    let mut schema_ver: u64 = 0u64
    let mut has_cfg: bool = false
    let mut has_layers: bool = false
    let mut lcnt: usize = 0usize
    let mut closed: bool = false

    while p < end {
      let klen: i32 = json_parse_string(buf, p, end, kbuf, next_pos)
      if klen < 0i32 { return klen }
      let kh: u64 = fnv1a_bytes(kbuf, 0usize, klen as usize)
      let mut ki: usize = 0usize
      while ki < kcount {
        if ki >= key_hashes.len() { return ERR_ARENA_OVERFLOW }
        if key_hashes[ki] == kh { return ERR_JSON_DUP_KEY }
        ki = ki + 1usize
      }
      if kcount >= 32usize { return ERR_ARENA_OVERFLOW }
      key_hashes[kcount] = kh
      kcount = kcount + 1usize

      p = json_skip_ws(buf, next_pos[0usize], end)
      if p >= end { return ERR_JSON_SYNTAX }
      if p >= buf.len() { return ERR_JSON_SYNTAX }
      if buf[p] != 58u8 { return ERR_JSON_SYNTAX }
      p = json_skip_ws(buf, p + 1usize, end)

      if k_is(kbuf, klen as usize, 1u8) {
        let rc: i32 = json_parse_u64(buf, p, end, uval, next_pos)
        if rc != OK { return rc }
        schema_ver = uval[0usize]; has_schema = true; p = next_pos[0usize]
      } else if k_is(kbuf, klen as usize, 2u8) {
        let slen: i32 = json_parse_string(buf, p, end, sbuf, next_pos)
        if slen < 0i32 { return slen }
        if !is_valid_manifest_mt(sbuf, slen as usize) { return ERR_OCI_SCHEMA }
        p = next_pos[0usize]
      } else if k_is(kbuf, klen as usize, 9u8) {
        if p >= end { return ERR_OCI_SCHEMA }
        if p >= buf.len() { return ERR_OCI_SCHEMA }
        if buf[p] != 123u8 { return ERR_OCI_SCHEMA }
        p = json_skip_ws(buf, p + 1usize, end)
        let mut ck_hashes = alloc<u64>(16usize) in mr
        let mut ck_cnt: usize = 0usize
        let mut c_mt: bool = false; let mut c_dig: bool = false; let mut c_sz: bool = false
        while p < end {
          let cklen: i32 = json_parse_string(buf, p, end, kbuf, next_pos)
          if cklen < 0i32 { return cklen }
          let ckh: u64 = fnv1a_bytes(kbuf, 0usize, cklen as usize)
          let mut cki: usize = 0usize
          while cki < ck_cnt {
            if cki >= ck_hashes.len() { return ERR_ARENA_OVERFLOW }
            if ck_hashes[cki] == ckh { return ERR_JSON_DUP_KEY }
            cki = cki + 1usize
          }
          if ck_cnt >= 16usize { return ERR_ARENA_OVERFLOW }
          ck_hashes[ck_cnt] = ckh; ck_cnt = ck_cnt + 1usize
          p = json_skip_ws(buf, next_pos[0usize], end)
          if p >= end { return ERR_JSON_SYNTAX }
          if p >= buf.len() { return ERR_JSON_SYNTAX }
          if buf[p] != 58u8 { return ERR_JSON_SYNTAX }
          p = json_skip_ws(buf, p + 1usize, end)
          if k_is(kbuf, cklen as usize, 2u8) {
            let slen: i32 = json_parse_string(buf, p, end, sbuf, next_pos)
            if slen < 0i32 { return slen }
            if !is_valid_config_mt(sbuf, slen as usize) { return ERR_OCI_SCHEMA }
            c_mt = true; p = next_pos[0usize]
          } else if k_is(kbuf, cklen as usize, 4u8) {
            let slen: i32 = json_parse_string(buf, p, end, sbuf, next_pos)
            if slen < 0i32 { return slen }
            let drc: i32 = parse_sha256_digest(sbuf, 0usize, slen as usize, cfg_dig, 0usize)
            if drc != OK { return drc }
            c_dig = true; p = next_pos[0usize]
          } else if k_is(kbuf, cklen as usize, 5u8) {
            let rc: i32 = json_parse_u64(buf, p, end, uval, next_pos)
            if rc != OK { return rc }
            if cfg_sz.len() >= 1usize { cfg_sz[0usize] = uval[0usize] }
            c_sz = true; p = next_pos[0usize]
          } else {
            let vrc: i32 = json_skip_value(buf, p, end, 2usize, next_pos)
            if vrc != OK { return vrc }
            p = next_pos[0usize]
          }
          p = json_skip_ws(buf, p, end)
          if p >= end { return ERR_JSON_SYNTAX }
          if p >= buf.len() { return ERR_JSON_SYNTAX }
          if buf[p] == 44u8 { p = json_skip_ws(buf, p + 1usize, end) }
          else if buf[p] == 125u8 { p = p + 1usize; break }
          else { return ERR_JSON_SYNTAX }
        }
        if !c_mt || !c_dig || !c_sz { return ERR_OCI_SCHEMA }
        has_cfg = true
      } else if k_is(kbuf, klen as usize, 10u8) {
        has_layers = true
        if p >= end { return ERR_OCI_SCHEMA }
        if p >= buf.len() { return ERR_OCI_SCHEMA }
        if buf[p] != 91u8 { return ERR_OCI_SCHEMA }
        p = json_skip_ws(buf, p + 1usize, end)
        if p < end {
          if p < buf.len() {
            if buf[p] == 93u8 { return ERR_OCI_SCHEMA }
          }
        }
        while p < end {
          if lcnt >= MAX_LAYERS { return ERR_ARENA_OVERFLOW }
          if p >= buf.len() { return ERR_JSON_SYNTAX }
          if buf[p] != 123u8 { return ERR_JSON_SYNTAX }
          p = json_skip_ws(buf, p + 1usize, end)
          let mut lk_hashes = alloc<u64>(16usize) in mr
          let mut lk_cnt: usize = 0usize
          let mut l_mt: bool = false; let mut l_dig: bool = false; let mut l_sz: bool = false
          while p < end {
            let lklen: i32 = json_parse_string(buf, p, end, kbuf, next_pos)
            if lklen < 0i32 { return lklen }
            let lkh: u64 = fnv1a_bytes(kbuf, 0usize, lklen as usize)
            let mut lki: usize = 0usize
            while lki < lk_cnt {
              if lki >= lk_hashes.len() { return ERR_ARENA_OVERFLOW }
              if lk_hashes[lki] == lkh { return ERR_JSON_DUP_KEY }
              lki = lki + 1usize
            }
            if lk_cnt >= 16usize { return ERR_ARENA_OVERFLOW }
            lk_hashes[lk_cnt] = lkh; lk_cnt = lk_cnt + 1usize
            p = json_skip_ws(buf, next_pos[0usize], end)
            if p >= end { return ERR_JSON_SYNTAX }
            if p >= buf.len() { return ERR_JSON_SYNTAX }
            if buf[p] != 58u8 { return ERR_JSON_SYNTAX }
            p = json_skip_ws(buf, p + 1usize, end)
            if k_is(kbuf, lklen as usize, 2u8) {
              let slen: i32 = json_parse_string(buf, p, end, sbuf, next_pos)
              if slen < 0i32 { return slen }
              if !is_valid_layer_mt(sbuf, slen as usize) { return ERR_OCI_SCHEMA }
              l_mt = true; p = next_pos[0usize]
            } else if k_is(kbuf, lklen as usize, 4u8) {
              let slen: i32 = json_parse_string(buf, p, end, sbuf, next_pos)
              if slen < 0i32 { return slen }
              let drc: i32 = parse_sha256_digest(sbuf, 0usize, slen as usize, layer_digs, lcnt * 32usize)
              if drc != OK { return drc }
              l_dig = true; p = next_pos[0usize]
            } else if k_is(kbuf, lklen as usize, 5u8) {
              let rc: i32 = json_parse_u64(buf, p, end, uval, next_pos)
              if rc != OK { return rc }
              if lcnt < layer_szs.len() { layer_szs[lcnt] = uval[0usize] }
              l_sz = true; p = next_pos[0usize]
            } else {
              let vrc: i32 = json_skip_value(buf, p, end, 2usize, next_pos)
              if vrc != OK { return vrc }
              p = next_pos[0usize]
            }
            p = json_skip_ws(buf, p, end)
            if p >= end { return ERR_JSON_SYNTAX }
            if p >= buf.len() { return ERR_JSON_SYNTAX }
            if buf[p] == 44u8 { p = json_skip_ws(buf, p + 1usize, end) }
            else if buf[p] == 125u8 { p = p + 1usize; break }
            else { return ERR_JSON_SYNTAX }
          }
          if !l_mt || !l_dig || !l_sz { return ERR_OCI_SCHEMA }
          lcnt = lcnt + 1usize
          p = json_skip_ws(buf, p, end)
          if p >= end { return ERR_JSON_SYNTAX }
          if p >= buf.len() { return ERR_JSON_SYNTAX }
          if buf[p] == 44u8 { p = json_skip_ws(buf, p + 1usize, end) }
          else if buf[p] == 93u8 { p = p + 1usize; break }
          else { return ERR_JSON_SYNTAX }
        }
      } else {
        let vrc: i32 = json_skip_value(buf, p, end, 1usize, next_pos)
        if vrc != OK { return vrc }
        p = next_pos[0usize]
      }
      p = json_skip_ws(buf, p, end)
      if p >= end { return ERR_JSON_SYNTAX }
      if p >= buf.len() { return ERR_JSON_SYNTAX }
      if buf[p] == 44u8 { p = json_skip_ws(buf, p + 1usize, end) }
      else if buf[p] == 125u8 { p = p + 1usize; closed = true; break }
      else { return ERR_JSON_SYNTAX }
    }
    if !closed { return ERR_JSON_SYNTAX }
    p = json_skip_ws(buf, p, end)
    if p != end { return ERR_JSON_SYNTAX }
    if !has_schema || schema_ver != 2u64 || !has_cfg || !has_layers || lcnt == 0usize {
      return ERR_OCI_SCHEMA
    }
    if layer_cnt.len() >= 1usize { layer_cnt[0usize] = lcnt }
    OK
  }
}

// Parse OCI config.json: verify rootfs.type == "layers", extract os, arch, and verify diff_ids == layer_digs.
fn parse_oci_config(
  buf: &[u8], off: usize, len: usize,
  expected_layers: usize, layer_digs: &[u8],
  out_os: &mut [u8], out_os_len: &mut [usize],
  out_arch: &mut [u8], out_arch_len: &mut [usize]
) -> i32 {
  if json_has_nul(buf, off, len) { return ERR_NUL_BYTE }
  let end: usize = off + len
  let mut p: usize = json_skip_ws(buf, off, end)
  if p >= end { return ERR_JSON_SYNTAX }
  if p >= buf.len() { return ERR_JSON_SYNTAX }
  if buf[p] != 123u8 { return ERR_JSON_SYNTAX }
  p = json_skip_ws(buf, p + 1usize, end)

  region cr {
    let mut next_pos = alloc<usize>(2usize) in cr
    let mut kbuf = alloc<u8>(128usize) in cr
    let mut sbuf = alloc<u8>(256usize) in cr
    let mut key_hashes = alloc<u64>(32usize) in cr
    let mut kcount: usize = 0usize
    let mut has_rootfs: bool = false
    let mut rootfs_ok: bool = false
    let mut diff_cnt: usize = 0usize
    let mut closed: bool = false
    let mut diff_dig = alloc<u8>(32usize) in cr
    if out_os_len.len() >= 1usize { out_os_len[0usize] = 0usize }
    if out_arch_len.len() >= 1usize { out_arch_len[0usize] = 0usize }

    while p < end {
      let klen: i32 = json_parse_string(buf, p, end, kbuf, next_pos)
      if klen < 0i32 { return klen }
      let kh: u64 = fnv1a_bytes(kbuf, 0usize, klen as usize)
      let mut ki: usize = 0usize
      while ki < kcount {
        if ki >= key_hashes.len() { return ERR_ARENA_OVERFLOW }
        if key_hashes[ki] == kh { return ERR_JSON_DUP_KEY }
        ki = ki + 1usize
      }
      if kcount >= 32usize { return ERR_ARENA_OVERFLOW }
      key_hashes[kcount] = kh; kcount = kcount + 1usize

      p = json_skip_ws(buf, next_pos[0usize], end)
      if p >= end { return ERR_JSON_SYNTAX }
      if p >= buf.len() { return ERR_JSON_SYNTAX }
      if buf[p] != 58u8 { return ERR_JSON_SYNTAX }
      p = json_skip_ws(buf, p + 1usize, end)

      if k_is(kbuf, klen as usize, 7u8) {
        let slen: i32 = json_parse_string(buf, p, end, out_os, next_pos)
        if slen < 0i32 { return slen }
        if out_os_len.len() >= 1usize { out_os_len[0usize] = slen as usize }
        p = next_pos[0usize]
      } else if k_is(kbuf, klen as usize, 8u8) {
        let slen: i32 = json_parse_string(buf, p, end, out_arch, next_pos)
        if slen < 0i32 { return slen }
        if out_arch_len.len() >= 1usize { out_arch_len[0usize] = slen as usize }
        p = next_pos[0usize]
      } else if k_is(kbuf, klen as usize, 11u8) {
        has_rootfs = true
        if p >= end { return ERR_OCI_SCHEMA }
        if p >= buf.len() { return ERR_OCI_SCHEMA }
        if buf[p] != 123u8 { return ERR_OCI_SCHEMA }
        p = json_skip_ws(buf, p + 1usize, end)
        let mut rk_hashes = alloc<u64>(16usize) in cr
        let mut rk_cnt: usize = 0usize
        while p < end {
          let rklen: i32 = json_parse_string(buf, p, end, kbuf, next_pos)
          if rklen < 0i32 { return rklen }
          let rkh: u64 = fnv1a_bytes(kbuf, 0usize, rklen as usize)
          let mut rki: usize = 0usize
          while rki < rk_cnt {
            if rki >= rk_hashes.len() { return ERR_ARENA_OVERFLOW }
            if rk_hashes[rki] == rkh { return ERR_JSON_DUP_KEY }
            rki = rki + 1usize
          }
          if rk_cnt >= 16usize { return ERR_ARENA_OVERFLOW }
          rk_hashes[rk_cnt] = rkh; rk_cnt = rk_cnt + 1usize
          p = json_skip_ws(buf, next_pos[0usize], end)
          if p >= end { return ERR_JSON_SYNTAX }
          if p >= buf.len() { return ERR_JSON_SYNTAX }
          if buf[p] != 58u8 { return ERR_JSON_SYNTAX }
          p = json_skip_ws(buf, p + 1usize, end)
          if k_is(kbuf, rklen as usize, 12u8) {
            let slen: i32 = json_parse_string(buf, p, end, sbuf, next_pos)
            if slen < 0i32 { return slen }
            if !k_is(sbuf, slen as usize, 10u8) { return ERR_OCI_SCHEMA }
            rootfs_ok = true
            p = next_pos[0usize]
          } else if k_is(kbuf, rklen as usize, 13u8) {
            if p >= end { return ERR_OCI_SCHEMA }
            if p >= buf.len() { return ERR_OCI_SCHEMA }
            if buf[p] != 91u8 { return ERR_OCI_SCHEMA }
            p = json_skip_ws(buf, p + 1usize, end)
            if p < end {
              if p < buf.len() {
                if buf[p] == 93u8 { return ERR_OCI_SCHEMA }
              }
            }
            while p < end {
              let slen: i32 = json_parse_string(buf, p, end, sbuf, next_pos)
              if slen < 0i32 { return slen }
              let drc: i32 = parse_sha256_digest(sbuf, 0usize, slen as usize, diff_dig, 0usize)
              if drc != OK { return drc }
              if diff_cnt >= expected_layers { return ERR_DIGEST_MISMATCH }
              if !slice_eq(diff_dig, 0usize, 32usize, layer_digs, diff_cnt * 32usize, 32usize) {
                return ERR_DIGEST_MISMATCH
              }
              diff_cnt = diff_cnt + 1usize
              p = json_skip_ws(buf, next_pos[0usize], end)
              if p >= end { return ERR_JSON_SYNTAX }
              if p >= buf.len() { return ERR_JSON_SYNTAX }
              if buf[p] == 44u8 { p = json_skip_ws(buf, p + 1usize, end) }
              else if buf[p] == 93u8 { p = p + 1usize; break }
              else { return ERR_JSON_SYNTAX }
            }
          } else {
            let vrc: i32 = json_skip_value(buf, p, end, 2usize, next_pos)
            if vrc != OK { return vrc }
            p = next_pos[0usize]
          }
          p = json_skip_ws(buf, p, end)
          if p >= end { return ERR_JSON_SYNTAX }
          if p >= buf.len() { return ERR_JSON_SYNTAX }
          if buf[p] == 44u8 { p = json_skip_ws(buf, p + 1usize, end) }
          else if buf[p] == 125u8 { p = p + 1usize; break }
          else { return ERR_JSON_SYNTAX }
        }
      } else {
        let vrc: i32 = json_skip_value(buf, p, end, 1usize, next_pos)
        if vrc != OK { return vrc }
        p = next_pos[0usize]
      }
      p = json_skip_ws(buf, p, end)
      if p >= end { return ERR_JSON_SYNTAX }
      if p >= buf.len() { return ERR_JSON_SYNTAX }
      if buf[p] == 44u8 { p = json_skip_ws(buf, p + 1usize, end) }
      else if buf[p] == 125u8 { p = p + 1usize; closed = true; break }
      else { return ERR_JSON_SYNTAX }
    }
    if !closed { return ERR_JSON_SYNTAX }
    p = json_skip_ws(buf, p, end)
    if p != end { return ERR_JSON_SYNTAX }
    if !has_rootfs || !rootfs_ok || diff_cnt != expected_layers { return ERR_DIGEST_MISMATCH }
    OK
  }
}

// ============================================================================
// 5. POSIX ustar/pax Tar Parser, Security Checks & Overlayfs Whiteout Resolver
// ============================================================================

fn is_zero_block512(buf: &[u8], off: usize) -> bool {
  let blen: usize = buf.len()
  if off > blen || 512usize > blen - off { return false }
  let mut i: usize = 0usize
  while i < 512usize {
    if load_le32(buf, off + i) != 0u32 { return false }
    i = i + 4usize
  }
  true
}

fn parse_tar_octal(buf: &[u8], off: usize, field_len: usize, out_val: &mut [u64]) -> i32 {
  let blen: usize = buf.len()
  if off > blen || field_len > blen - off { return ERR_TAR_OCTAL }
  let mut i: usize = 0usize
  while i < field_len && (buf[off + i] == 32u8 || buf[off + i] == 0u8) { i = i + 1usize }
  if i == field_len { out_val[0usize] = 0u64; return OK }
  let mut acc: u64 = 0u64
  let mut seen: bool = false
  while i < field_len {
    let c: u8 = buf[off + i]
    if c == 0u8 || c == 32u8 { break }
    if c < 48u8 || c > 55u8 { return ERR_TAR_OCTAL }
    if acc > (0x1fffffffffffffffu64) { return ERR_TAR_OCTAL }
    acc = (acc << 3u64) | ((c - 48u8) as u64)
    seen = true
    i = i + 1usize
  }
  while i < field_len {
    let c: u8 = buf[off + i]
    if c != 0u8 && c != 32u8 { return ERR_TAR_OCTAL }
    i = i + 1usize
  }
  if !seen { out_val[0usize] = 0u64; return OK }
  out_val[0usize] = acc
  OK
}

fn verify_tar_header_checksum(buf: &[u8], off: usize) -> i32 {
  let blen: usize = buf.len()
  if off > blen || 512usize > blen - off { return ERR_TAR_TRUNCATED }
  let mut sum: u64 = 0u64
  let mut i: usize = 0usize
  while i < 148usize { sum = sum + (buf[off + i] as u64); i = i + 1usize }
  sum = sum + 256u64 // 8 spaces (8 * 32)
  i = 156usize
  while i < 512usize { sum = sum + (buf[off + i] as u64); i = i + 1usize }
  region cr {
    let mut stored = alloc<u64>(2usize) in cr
    let rc: i32 = parse_tar_octal(buf, off + 148usize, 8usize, stored)
    if rc != OK { return ERR_TAR_CHECKSUM }
    if stored[0usize] != sum { return ERR_TAR_CHECKSUM }
    OK
  }
}

fn cstr_len_in(buf: &[u8], off: usize, max_len: usize) -> usize {
  let blen: usize = buf.len()
  if off > blen || max_len > blen - off { return 0usize }
  let mut i: usize = 0usize
  while i < max_len && buf[off + i] != 0u8 { i = i + 1usize }
  i
}

// Canonicalize relative tar path, rejecting NUL, leading '/', or any '..' component.
// Returns canonical length (>= 0) or negative error.
fn canonicalize_tar_path(raw: &[u8], raw_len: usize, out: &mut [u8]) -> i32 {
  if raw_len == 0usize { return ERR_PATH_TRAVERSAL }
  if raw[0usize] == 47u8 { return ERR_PATH_ABSOLUTE }
  let mut i: usize = 0usize
  while i < raw_len {
    if raw[i] == 0u8 { return ERR_NUL_BYTE }
    i = i + 1usize
  }
  let mut olen: usize = 0usize
  let mut p: usize = 0usize
  while p < raw_len {
    while p < raw_len && raw[p] == 47u8 { p = p + 1usize }
    if p >= raw_len { break }
    let seg_start: usize = p
    while p < raw_len && raw[p] != 47u8 { p = p + 1usize }
    let seg_len: usize = p - seg_start
    if seg_len == 1usize && raw[seg_start] == 46u8 {
      // skip "."
    } else if seg_len == 2usize && raw[seg_start] == 46u8 && raw[seg_start + 1usize] == 46u8 {
      return ERR_PATH_TRAVERSAL
    } else {
      if olen > 0usize {
        if olen >= out.len() { return ERR_ARENA_OVERFLOW }
        out[olen] = 47u8
        olen = olen + 1usize
      }
      if olen + seg_len > out.len() { return ERR_ARENA_OVERFLOW }
      let mut k: usize = 0usize
      while k < seg_len {
        out[olen + k] = raw[seg_start + k]
        k = k + 1usize
      }
      olen = olen + seg_len
    }
  }
  olen as i32
}

// Validate symlink target relative to parent of `canon_path`; reject absolute or root escape.
fn validate_symlink_target(canon_path: &[u8], cplen: usize, link: &[u8], llen: usize) -> i32 {
  if llen == 0usize { return ERR_SYMLINK_ESCAPE }
  let mut i: usize = 0usize
  while i < llen {
    if link[i] == 0u8 { return ERR_NUL_BYTE }
    i = i + 1usize
  }
  if link[0usize] == 47u8 { return ERR_SYMLINK_ESCAPE }
  // Count directory depth of parent of canon_path (number of '/' in canon_path)
  let mut depth: i32 = 0i32
  i = 0usize
  while i < cplen {
    if canon_path[i] == 47u8 { depth = depth + 1i32 }
    i = i + 1usize
  }
  let mut p: usize = 0usize
  while p < llen {
    while p < llen && link[p] == 47u8 { p = p + 1usize }
    if p >= llen { break }
    let s: usize = p
    while p < llen && link[p] != 47u8 { p = p + 1usize }
    let slen: usize = p - s
    if slen == 1usize && link[s] == 46u8 {
      // stay
    } else if slen == 2usize && link[s] == 46u8 && link[s + 1usize] == 46u8 {
      depth = depth - 1i32
      if depth < 0i32 { return ERR_SYMLINK_ESCAPE }
    } else {
      depth = depth + 1i32
    }
  }
  OK
}

// Validate hardlink target: reject NUL, leading '/', or any '..' component.
fn validate_hardlink_target(link: &[u8], llen: usize) -> i32 {
  if llen == 0usize { return ERR_HARDLINK_ESCAPE }
  let mut i: usize = 0usize
  while i < llen {
    if link[i] == 0u8 { return ERR_NUL_BYTE }
    i = i + 1usize
  }
  if link[0usize] == 47u8 { return ERR_HARDLINK_ESCAPE }
  let mut p: usize = 0usize
  while p < llen {
    while p < llen && link[p] == 47u8 { p = p + 1usize }
    if p >= llen { break }
    let s: usize = p
    while p < llen && link[p] != 47u8 { p = p + 1usize }
    let slen: usize = p - s
    if slen == 2usize && link[s] == 46u8 && link[s + 1usize] == 46u8 {
      return ERR_HARDLINK_ESCAPE
    }
  }
  OK
}

// Parse PAX extended header records "<len> <key>=<val>\n" from buf[off..off+plen].
fn parse_pax_records(
  buf: &[u8], off: usize, plen: usize,
  pax_path: &mut [u8], pax_path_len: &mut [usize],
  pax_link: &mut [u8], pax_link_len: &mut [usize],
  pax_size: &mut [u64], has_pax_size: &mut [u8]
) -> i32 {
  let end: usize = off + plen
  if end > buf.len() { return ERR_TAR_TRUNCATED }
  let mut p: usize = off
  while p < end {
    let rec_start: usize = p
    let mut rec_len: usize = 0usize
    let mut digits: usize = 0usize
    while p < end {
      if p >= buf.len() { break }
      let ch: u8 = buf[p]
      if ch < 48u8 || ch > 57u8 { break }
      rec_len = rec_len * 10usize + ((ch - 48u8) as usize)
      digits = digits + 1usize
      p = p + 1usize
    }
    if digits == 0usize { return ERR_PAX_FORMAT }
    if p >= end { return ERR_PAX_FORMAT }
    if p >= buf.len() { return ERR_PAX_FORMAT }
    if buf[p] != 32u8 { return ERR_PAX_FORMAT }
    if rec_len < (p - rec_start) + 3usize || rec_start + rec_len > end { return ERR_PAX_FORMAT }
    let rec_end: usize = rec_start + rec_len
    let rm1: usize = rec_end - 1usize
    if rm1 >= buf.len() { return ERR_PAX_FORMAT }
    if buf[rm1] != 10u8 { return ERR_PAX_FORMAT }
    p = p + 1usize // skip space
    let key_start: usize = p
    while p < rm1 {
      if p >= buf.len() { break }
      if buf[p] == 61u8 { break }
      p = p + 1usize
    }
    if p >= rm1 { return ERR_PAX_FORMAT }
    if p >= buf.len() { return ERR_PAX_FORMAT }
    if buf[p] != 61u8 { return ERR_PAX_FORMAT }
    let key_len: usize = p - key_start
    let val_start: usize = p + 1usize
    let val_len: usize = rm1 - val_start
    let p_path = [112u8,97u8,116u8,104u8]
    let p_lpath = [108u8,105u8,110u8,107u8,112u8,97u8,116u8,104u8]
    let p_size = [115u8,105u8,122u8,101u8]
    if eq_arr(buf, key_start, key_len, &p_path[0usize..4usize]) {
      if val_len > pax_path.len() { return ERR_ARENA_OVERFLOW }
      let mut i: usize = 0usize
      while i < val_len {
        let s_idx: usize = val_start + i
        if s_idx >= buf.len() { return ERR_TAR_TRUNCATED }
        if i >= pax_path.len() { return ERR_ARENA_OVERFLOW }
        let b: u8 = buf[s_idx]
        if b == 0u8 { return ERR_NUL_BYTE }
        pax_path[i] = b
        i = i + 1usize
      }
      if pax_path_len.len() >= 1usize { pax_path_len[0usize] = val_len }
    } else if eq_arr(buf, key_start, key_len, &p_lpath[0usize..8usize]) {
      if val_len > pax_link.len() { return ERR_ARENA_OVERFLOW }
      let mut i: usize = 0usize
      while i < val_len {
        let s_idx: usize = val_start + i
        if s_idx >= buf.len() { return ERR_TAR_TRUNCATED }
        if i >= pax_link.len() { return ERR_ARENA_OVERFLOW }
        let b: u8 = buf[s_idx]
        if b == 0u8 { return ERR_NUL_BYTE }
        pax_link[i] = b
        i = i + 1usize
      }
      if pax_link_len.len() >= 1usize { pax_link_len[0usize] = val_len }
    } else if eq_arr(buf, key_start, key_len, &p_size[0usize..4usize]) {
      if val_start > rm1 { return ERR_PAX_FORMAT }
      let sv: i64 = parse_u64_arg(&buf[val_start..rm1], val_len)
      if sv < 0i64 { return ERR_PAX_FORMAT }
      if pax_size.len() >= 1usize { pax_size[0usize] = sv as u64 }
      if has_pax_size.len() >= 1usize { has_pax_size[0usize] = 1u8 }
    }
    p = rec_end
  }
  OK
}

// Open-addressed hash table lookup in flat path_arena (power-of-two HT_CAP = 1024).
fn ht_find(
  ht_slots: &[i32],
  e_path_off: &[usize], e_path_len: &[usize], e_hash: &[u64],
  path_arena: &[u8],
  key: &[u8], klen: usize, kh: u64
) -> i32
  requires ht_slots.len >= 1024 && e_path_off.len >= 512 && e_path_len.len >= 512 && e_hash.len >= 512
{
  let mut slot: usize = (kh as usize) & 1023usize
  for _probes in 0usize..1024usize {
    let idx: i32 = ht_slots[slot & 1023usize]
    if idx < 0i32 { return -1i32 }
    let ui: usize = (idx as usize) & 511usize
    if e_hash[ui] == kh && slice_eq(path_arena, e_path_off[ui], e_path_len[ui], key, 0usize, klen) {
      return idx
    }
    slot = (slot + 1usize) & 1023usize
  }
  -1i32
}

fn ht_insert(ht_slots: &mut [i32], kh: u64, entry_idx: i32) -> i32
  requires ht_slots.len >= 1024
{
  let mut slot: usize = (kh as usize) & 1023usize
  for _probes in 0usize..1024usize {
    if ht_slots[slot & 1023usize] < 0i32 {
      ht_slots[slot & 1023usize] = entry_idx
      return OK
    }
    slot = (slot + 1usize) & 1023usize
  }
  ERR_ARENA_OVERFLOW
}

// Apply a single tar layer `layer_idx` into the flat overlayfs table.
// Tracks per-layer raw/shadowed/whiteout bytes and total counters.
fn apply_tar_layer(
  tar_buf: &[u8], tar_off: usize, tar_len: usize,
  layer_idx: usize,
  // Flat entry table (parallel SoA arrays for zero struct padding & fast access)
  e_state: &mut [u8], e_layer: &mut [u16], e_type: &mut [u8], e_mode: &mut [u32],
  e_size: &mut [u64], e_data_off: &mut [usize], e_path_off: &mut [usize], e_path_len: &mut [usize],
  e_link_off: &mut [usize], e_link_len: &mut [usize], e_hash: &mut [u64],
  entry_cnt: &mut [usize],
  ht_slots: &mut [i32],
  path_arena: &mut [u8], path_arena_pos: &mut [usize],
  link_arena: &mut [u8], link_arena_pos: &mut [usize],
  // Per-layer & aggregate stats
  layer_raw_bytes: &mut [u64], layer_shadowed: &mut [u64], layer_whiteout: &mut [u64],
  stats_u64: &mut [u64] // [0]=shadowed_cnt, [1]=whiteout_cnt, [2]=entries_parsed
) -> i32 {
  if tar_len < 1024usize || (tar_len & 511usize) != 0usize { return ERR_TAR_TRUNCATED }
  if tar_off + tar_len > tar_buf.len() { return ERR_TAR_TRUNCATED }

  region tr {
    let mut oct = alloc<u64>(2usize) in tr
    let mut raw_path = alloc<u8>(512usize) in tr
    let mut canon = alloc<u8>(512usize) in tr
    let mut raw_link = alloc<u8>(512usize) in tr
    let mut wh_target = alloc<u8>(512usize) in tr

    let mut pax_path = alloc<u8>(512usize) in tr
    let mut pax_path_len = alloc<usize>(2usize) in tr
    let mut pax_link = alloc<u8>(512usize) in tr
    let mut pax_link_len = alloc<usize>(2usize) in tr
    let mut pax_size = alloc<u64>(2usize) in tr
    let mut has_pax_size = alloc<u8>(2usize) in tr
    pax_path_len[0usize] = 0usize
    pax_link_len[0usize] = 0usize
    has_pax_size[0usize] = 0u8

    let mut pos: usize = tar_off
    let end: usize = tar_off + tar_len
    let mut saw_eof: bool = false

    while pos < end {
      if pos + 512usize > end { return ERR_TAR_TRUNCATED }
      if is_zero_block512(tar_buf, pos) {
        if pos + 1024usize <= end && is_zero_block512(tar_buf, pos + 512usize) {
          saw_eof = true
          break
        }
        // Single zero block at exact EOF is tolerated if rest is zero
        let mut zp: usize = pos + 512usize
        let mut all_z: bool = true
        while zp < end {
          if zp >= tar_buf.len() { break }
          if tar_buf[zp] != 0u8 { all_z = false; break }
          zp = zp + 1usize
        }
        if all_z { saw_eof = true; break }
        return ERR_TAR_TRUNCATED
      }

      // Verify ustar magic ("ustar\0" or "ustar ")
      let u0: usize = pos + 257usize
      let u1: usize = pos + 258usize
      let u2: usize = pos + 259usize
      let u3: usize = pos + 260usize
      let u4: usize = pos + 261usize
      let u5: usize = pos + 262usize
      if u5 >= tar_buf.len() { return ERR_TAR_TRUNCATED }
      if u4 >= tar_buf.len() { return ERR_TAR_TRUNCATED }
      if u3 >= tar_buf.len() { return ERR_TAR_TRUNCATED }
      if u2 >= tar_buf.len() { return ERR_TAR_TRUNCATED }
      if u1 >= tar_buf.len() { return ERR_TAR_TRUNCATED }
      if u0 >= tar_buf.len() { return ERR_TAR_TRUNCATED }
      if tar_buf[u0] != 117u8 || tar_buf[u1] != 115u8 ||
         tar_buf[u2] != 116u8 || tar_buf[u3] != 97u8 ||
         tar_buf[u4] != 114u8 { return ERR_TAR_MAGIC }
      let m5: u8 = tar_buf[u5]
      if m5 != 0u8 && m5 != 32u8 { return ERR_TAR_MAGIC }

      let crc_rc: i32 = verify_tar_header_checksum(tar_buf, pos)
      if crc_rc != OK { return crc_rc }

      let mrc: i32 = parse_tar_octal(tar_buf, pos + 100usize, 8usize, oct)
      if mrc != OK { return mrc }
      let mode_v: u32 = (oct[0usize] & 0xfffu64) as u32

      let src: i32 = parse_tar_octal(tar_buf, pos + 124usize, 12usize, oct)
      if src != OK { return src }
      let mut fsize: u64 = oct[0usize]
      if has_pax_size[0usize] != 0u8 {
        fsize = pax_size[0usize]
      }

      let tfi: usize = pos + 156usize
      if tfi >= tar_buf.len() { return ERR_TAR_TRUNCATED }
      let mut tf: u8 = tar_buf[tfi]
      if tf == 0u8 { tf = 48u8 } // '\0' -> '0' regular file

      let data_pos: usize = pos + 512usize
      let padded: usize = (((fsize as usize) + 511usize) / 512usize) * 512usize
      if data_pos + padded > end { return ERR_TAR_TRUNCATED }

      if tf == 120u8 || tf == 103u8 {
        // PAX extended header ('x' or 'g')
        let prc: i32 = parse_pax_records(
          tar_buf, data_pos, fsize as usize,
          pax_path, pax_path_len, pax_link, pax_link_len, pax_size, has_pax_size
        )
        if prc != OK { return prc }
        pos = data_pos + padded
        continue
      }

      // Assemble raw path from PAX or ustar prefix + name
      let mut rplen: usize = 0usize
      if pax_path_len[0usize] > 0usize {
        rplen = pax_path_len[0usize]
        for k in 0usize..rplen {
          if k < raw_path.len() {
            if k < pax_path.len() { raw_path[k] = pax_path[k] }
          }
        }
      } else {
        let pref_len: usize = cstr_len_in(tar_buf, pos + 345usize, 155usize)
        let name_len: usize = cstr_len_in(tar_buf, pos, 100usize)
        if pref_len > 0usize {
          for k in 0usize..pref_len {
            let s_idx: usize = pos + 345usize + k
            if k < raw_path.len() {
              if s_idx < tar_buf.len() { raw_path[k] = tar_buf[s_idx] }
            }
          }
          if pref_len < raw_path.len() { raw_path[pref_len] = 47u8 }
          rplen = pref_len + 1usize
        }
        for k in 0usize..name_len {
          let d_idx: usize = rplen + k
          let s_idx: usize = pos + k
          if d_idx < raw_path.len() {
            if s_idx < tar_buf.len() { raw_path[d_idx] = tar_buf[s_idx] }
          }
        }
        rplen = rplen + name_len
      }

      // Assemble raw linkname
      let mut rllen: usize = 0usize
      if pax_link_len[0usize] > 0usize {
        rllen = pax_link_len[0usize]
        for k in 0usize..rllen {
          if k < raw_link.len() {
            if k < pax_link.len() { raw_link[k] = pax_link[k] }
          }
        }
      } else {
        rllen = cstr_len_in(tar_buf, pos + 157usize, 100usize)
        for k in 0usize..rllen {
          let s_idx: usize = pos + 157usize + k
          if k < raw_link.len() {
            if s_idx < tar_buf.len() { raw_link[k] = tar_buf[s_idx] }
          }
        }
      }

      // Reset single-entry PAX overrides
      pax_path_len[0usize] = 0usize
      pax_link_len[0usize] = 0usize
      has_pax_size[0usize] = 0u8

      let cplen_i: i32 = canonicalize_tar_path(raw_path, rplen, canon)
      if cplen_i < 0i32 { return cplen_i }
      let cplen: usize = cplen_i as usize
      if cplen == 0usize {
        // root "." directory entry, skip cleanly
        pos = data_pos + padded
        continue
      }

      if tf == 50u8 {
        // symlink '2'
        let lrc: i32 = validate_symlink_target(canon, cplen, raw_link, rllen)
        if lrc != OK { return lrc }
      } else if tf == 49u8 {
        // hardlink '1'
        let lrc: i32 = validate_hardlink_target(raw_link, rllen)
        if lrc != OK { return lrc }
      } else if tf != 48u8 && tf != 53u8 {
        return ERR_TAR_MAGIC
      }

      if stats_u64.len() >= 3usize { stats_u64[2usize] = stats_u64[2usize] + 1u64 }

      // Split canon into parent_dir and basename
      let mut last_slash: i32 = -1i32
      let mut si: usize = 0usize
      while si < cplen {
        if si < canon.len() {
          if canon[si] == 47u8 { last_slash = si as i32 }
        }
        si = si + 1usize
      }
      let base_off: usize = if last_slash < 0i32 { 0usize } else { (last_slash as usize) + 1usize }
      let base_len: usize = cplen - base_off
      let dir_len: usize = if last_slash < 0i32 { 0usize } else { last_slash as usize }

      // Check overlayfs whiteout markers
      let p_opq = [46u8,119u8,104u8,46u8,46u8,119u8,104u8,46u8,46u8,111u8,112u8,113u8]
      let p_wh = [46u8,119u8,104u8,46u8]
      if base_len == 12usize && eq_arr(canon, base_off, 12usize, &p_opq[0usize..12usize]) {
        // Opaque directory marker: delete all LIVE entries from earlier layers strictly under dir
        if entry_cnt.len() < 1usize { return ERR_ARENA_OVERFLOW }
        let n_cur: usize = entry_cnt[0usize]
        let mut ei: usize = 0usize
        while ei < n_cur {
          if ei >= e_state.len() { break }
          if ei >= e_layer.len() { break }
          if ei >= e_path_off.len() { break }
          if ei >= e_path_len.len() { break }
          if ei >= e_type.len() { break }
          if ei >= e_size.len() { break }
          if e_state[ei] == STATE_LIVE && (e_layer[ei] as usize) < layer_idx {
            let epo: usize = e_path_off[ei]
            let epl: usize = e_path_len[ei]
            let mut under: bool = false
            if dir_len == 0usize {
              under = true
            } else {
              let d_idx: usize = epo + dir_len
              if epl > dir_len {
                if d_idx < path_arena.len() {
                  if path_arena[d_idx] == 47u8 {
                    under = slice_has_prefix(path_arena, epo, epl, canon, 0usize, dir_len)
                  }
                }
              }
            }
            if under {
              e_state[ei] = STATE_WHITEOUT
              if e_type[ei] == 48u8 {
                let old_l: usize = e_layer[ei] as usize
                if old_l < layer_whiteout.len() {
                  layer_whiteout[old_l] = layer_whiteout[old_l] + e_size[ei]
                }
              }
              if stats_u64.len() >= 2usize { stats_u64[1usize] = stats_u64[1usize] + 1u64 }
            }
          }
          ei = ei + 1usize
        }
        pos = data_pos + padded
        continue
      }

      if base_len >= 4usize && eq_arr(canon, base_off, 4usize, &p_wh[0usize..4usize]) {
        // Explicit whiteout marker
        let tname_len: usize = base_len - 4usize
        if tname_len == 0usize { return ERR_INVALID_WHITEOUT }
        if tname_len >= 4usize && eq_arr(canon, base_off + 4usize, 4usize, &p_wh[0usize..4usize]) {
          return ERR_INVALID_WHITEOUT
        }
        let b4: usize = base_off + 4usize
        let b5: usize = base_off + 5usize
        if b4 < canon.len() {
          if tname_len == 1usize {
            if canon[b4] == 46u8 { return ERR_INVALID_WHITEOUT }
          }
          if tname_len == 2usize {
            if b5 < canon.len() {
              if canon[b4] == 46u8 && canon[b5] == 46u8 { return ERR_INVALID_WHITEOUT }
            }
          }
        }
        // Build target path
        let mut tlen: usize = 0usize
        if dir_len > 0usize {
          for k in 0usize..dir_len {
            if k < wh_target.len() {
              if k < canon.len() { wh_target[k] = canon[k] }
            }
          }
          if dir_len < wh_target.len() { wh_target[dir_len] = 47u8 }
          tlen = dir_len + 1usize
        }
        for k in 0usize..tname_len {
          let d_idx: usize = tlen + k
          let s_idx: usize = b4 + k
          if d_idx < wh_target.len() {
            if s_idx < canon.len() { wh_target[d_idx] = canon[s_idx] }
          }
        }
        tlen = tlen + tname_len

        // Delete matching entry and any descendants from earlier layers
        if entry_cnt.len() < 1usize { return ERR_ARENA_OVERFLOW }
        let n_cur: usize = entry_cnt[0usize]
        let mut ei: usize = 0usize
        while ei < n_cur {
          if ei >= e_state.len() { break }
          if ei >= e_layer.len() { break }
          if ei >= e_path_off.len() { break }
          if ei >= e_path_len.len() { break }
          if ei >= e_type.len() { break }
          if ei >= e_size.len() { break }
          if e_state[ei] == STATE_LIVE && (e_layer[ei] as usize) < layer_idx {
            let epo: usize = e_path_off[ei]
            let epl: usize = e_path_len[ei]
            let exact: bool = slice_eq(path_arena, epo, epl, wh_target, 0usize, tlen)
            let mut desc: bool = false
            let t_idx: usize = epo + tlen
            if epl > tlen {
              if t_idx < path_arena.len() {
                if path_arena[t_idx] == 47u8 {
                  desc = slice_has_prefix(path_arena, epo, epl, wh_target, 0usize, tlen)
                }
              }
            }
            if exact || desc {
              e_state[ei] = STATE_WHITEOUT
              if e_type[ei] == 48u8 {
                let old_l: usize = e_layer[ei] as usize
                if old_l < layer_whiteout.len() {
                  layer_whiteout[old_l] = layer_whiteout[old_l] + e_size[ei]
                }
              }
              if stats_u64.len() >= 2usize { stats_u64[1usize] = stats_u64[1usize] + 1u64 }
            }
          }
          ei = ei + 1usize
        }
        pos = data_pos + padded
        continue
      }

      // Normal entry: track raw bytes for regular files
      if tf == 48u8 {
        if layer_idx < layer_raw_bytes.len() {
          layer_raw_bytes[layer_idx] = layer_raw_bytes[layer_idx] + fsize
        }
      }

      // Store linkname in link_arena if present
      let mut loff: usize = 0usize
      if rllen > 0usize {
        if link_arena_pos.len() < 1usize { return ERR_ARENA_OVERFLOW }
        loff = link_arena_pos[0usize]
        if loff + rllen > LINK_ARENA_CAP { return ERR_ARENA_OVERFLOW }
        for k in 0usize..rllen {
          let d_idx: usize = loff + k
          if d_idx < link_arena.len() {
            if k < raw_link.len() { link_arena[d_idx] = raw_link[k] }
          }
        }
        link_arena_pos[0usize] = loff + rllen
      }

      let kh: u64 = fnv1a_bytes(canon, 0usize, cplen)
      if ht_slots.len() < 1024usize || e_path_off.len() < 512usize || e_path_len.len() < 512usize || e_hash.len() < 512usize {
        return ERR_ARENA_OVERFLOW
      }
      let existing: i32 = ht_find(ht_slots, e_path_off, e_path_len, e_hash, path_arena, canon, cplen, kh)
      if existing >= 0i32 {
        let ui: usize = existing as usize
        if ui >= e_state.len() { return ERR_ARENA_OVERFLOW }
        if ui >= e_layer.len() { return ERR_ARENA_OVERFLOW }
        if ui >= e_type.len() { return ERR_ARENA_OVERFLOW }
        if ui >= e_mode.len() { return ERR_ARENA_OVERFLOW }
        if ui >= e_size.len() { return ERR_ARENA_OVERFLOW }
        if ui >= e_data_off.len() { return ERR_ARENA_OVERFLOW }
        if ui >= e_link_off.len() { return ERR_ARENA_OVERFLOW }
        if ui >= e_link_len.len() { return ERR_ARENA_OVERFLOW }
        if e_state[ui] == STATE_LIVE {
          if e_type[ui] == 48u8 {
            let old_l: usize = e_layer[ui] as usize
            if old_l < layer_shadowed.len() {
              layer_shadowed[old_l] = layer_shadowed[old_l] + e_size[ui]
            }
            if stats_u64.len() >= 1usize { stats_u64[0usize] = stats_u64[0usize] + 1u64 }
          }
          // If replacing a directory with a non-directory, shadow descendants
          if e_type[ui] == 53u8 && tf != 53u8 {
            if entry_cnt.len() < 1usize { return ERR_ARENA_OVERFLOW }
            let n_cur: usize = entry_cnt[0usize]
            let mut ei: usize = 0usize
            while ei < n_cur {
              if ei >= e_state.len() { break }
              if ei >= e_layer.len() { break }
              if ei >= e_path_off.len() { break }
              if ei >= e_path_len.len() { break }
              if ei >= e_type.len() { break }
              if ei >= e_size.len() { break }
              if e_state[ei] == STATE_LIVE {
                let epo: usize = e_path_off[ei]
                let epl: usize = e_path_len[ei]
                let c_idx: usize = epo + cplen
                if epl > cplen {
                  if c_idx < path_arena.len() {
                    if path_arena[c_idx] == 47u8 {
                      if slice_has_prefix(path_arena, epo, epl, canon, 0usize, cplen) {
                        e_state[ei] = STATE_WHITEOUT
                        if e_type[ei] == 48u8 {
                          let old_l: usize = e_layer[ei] as usize
                          if old_l < layer_shadowed.len() {
                            layer_shadowed[old_l] = layer_shadowed[old_l] + e_size[ei]
                          }
                          if stats_u64.len() >= 1usize { stats_u64[0usize] = stats_u64[0usize] + 1u64 }
                        }
                      }
                    }
                  }
                }
              }
              ei = ei + 1usize
            }
          }
        }
        e_state[ui] = STATE_LIVE
        e_layer[ui] = layer_idx as u16
        e_type[ui] = tf
        e_mode[ui] = mode_v
        e_size[ui] = fsize
        e_data_off[ui] = data_pos
        e_link_off[ui] = loff
        e_link_len[ui] = rllen
      } else {
        if entry_cnt.len() < 1usize { return ERR_ARENA_OVERFLOW }
        if path_arena_pos.len() < 1usize { return ERR_ARENA_OVERFLOW }
        let idx: usize = entry_cnt[0usize]
        if idx >= MAX_ENTRIES { return ERR_ARENA_OVERFLOW }
        let poff: usize = path_arena_pos[0usize]
        if poff + cplen > PATH_ARENA_CAP { return ERR_ARENA_OVERFLOW }
        for k in 0usize..cplen {
          let d_idx: usize = poff + k
          if d_idx < path_arena.len() {
            if k < canon.len() { path_arena[d_idx] = canon[k] }
          }
        }
        path_arena_pos[0usize] = poff + cplen

        if idx >= e_state.len() { return ERR_ARENA_OVERFLOW }
        if idx >= e_layer.len() { return ERR_ARENA_OVERFLOW }
        if idx >= e_type.len() { return ERR_ARENA_OVERFLOW }
        if idx >= e_mode.len() { return ERR_ARENA_OVERFLOW }
        if idx >= e_size.len() { return ERR_ARENA_OVERFLOW }
        if idx >= e_data_off.len() { return ERR_ARENA_OVERFLOW }
        if idx >= e_path_off.len() { return ERR_ARENA_OVERFLOW }
        if idx >= e_path_len.len() { return ERR_ARENA_OVERFLOW }
        if idx >= e_link_off.len() { return ERR_ARENA_OVERFLOW }
        if idx >= e_link_len.len() { return ERR_ARENA_OVERFLOW }
        if idx >= e_hash.len() { return ERR_ARENA_OVERFLOW }
        e_state[idx] = STATE_LIVE
        e_layer[idx] = layer_idx as u16
        e_type[idx] = tf
        e_mode[idx] = mode_v
        e_size[idx] = fsize
        e_data_off[idx] = data_pos
        e_path_off[idx] = poff
        e_path_len[idx] = cplen
        e_link_off[idx] = loff
        e_link_len[idx] = rllen
        e_hash[idx] = kh
        entry_cnt[0usize] = idx + 1usize

        let irc: i32 = ht_insert(ht_slots, kh, idx as i32)
        if irc != OK { return irc }
      }

      pos = data_pos + padded
    }

    if !saw_eof { return ERR_TAR_TRUNCATED }
    OK
  }
}

// ============================================================================
// 6. POSIX ustar / PAX Tar Writer (Layer-Bloat Squasher & Corpus Generator)
// ============================================================================

fn write_tar_octal(buf: &mut [u8], off: usize, field_len: usize, val: u64) -> () {
  if off + field_len > buf.len() || field_len < 2usize { return }
  let digits: usize = field_len - 1usize
  let mut v: u64 = val
  let mut i: usize = digits
  while i > 0usize {
    i = i - 1usize
    buf[off + i] = (48u64 + (v & 7u64)) as u8
    v = v >> 3u64
  }
  buf[off + digits] = 0u8
}

fn finalize_tar_header(buf: &mut [u8], off: usize) -> () {
  if off + 512usize > buf.len() { return }
  for i in 0usize..8usize { buf[off + 148usize + i] = 32u8 }
  let mut sum: u64 = 0u64
  let mut i: usize = 0usize
  while i < 512usize { sum = sum + (buf[off + i] as u64); i = i + 1usize }
  write_tar_octal(buf, off + 148usize, 7usize, sum)
  buf[off + 155usize] = 32u8
}

fn write_pax_header_if_needed(
  out: &mut [u8], pos_in: usize,
  path: &[u8], poff: usize, plen: usize,
  link: &[u8], loff: usize, llen: usize
) -> i64 {
  if plen <= 100usize && llen <= 100usize { return pos_in as i64 }
  region pr {
    let mut pax_body = alloc<u8>(1024usize) in pr
    let mut bpos: usize = 0usize
    let k_path = [32u8,112u8,97u8,116u8,104u8,61u8]
    let k_lpath = [32u8,108u8,105u8,110u8,107u8,112u8,97u8,116u8,104u8,61u8]
    let k_paxh = [80u8,97u8,120u8,72u8,101u8,97u8,100u8,101u8,114u8]
    let k_ustar = [117u8,115u8,116u8,97u8,114u8]
    if plen > 100usize {
      // "<len> path=<path>\n"
      let body_rest: usize = 1usize + 5usize + plen + 1usize
      let mut rec_len: usize = body_rest + 2usize
      if rec_len >= 100usize { rec_len = body_rest + 3usize }
      if rec_len >= 1000usize { rec_len = body_rest + 4usize }
      bpos = bpos + write_u64_dec(pax_body, bpos, rec_len as u64)
      bpos = push_arr(pax_body, bpos, &k_path[0usize..6usize])
      bpos = buf_push_bytes(pax_body, bpos, path, poff, plen)
      pax_body[bpos] = 10u8; bpos = bpos + 1usize
    }
    if llen > 100usize {
      let body_rest: usize = 1usize + 9usize + llen + 1usize
      let mut rec_len: usize = body_rest + 2usize
      if rec_len >= 100usize { rec_len = body_rest + 3usize }
      if rec_len >= 1000usize { rec_len = body_rest + 4usize }
      bpos = bpos + write_u64_dec(pax_body, bpos, rec_len as u64)
      bpos = push_arr(pax_body, bpos, &k_lpath[0usize..10usize])
      bpos = buf_push_bytes(pax_body, bpos, link, loff, llen)
      pax_body[bpos] = 10u8; bpos = bpos + 1usize
    }
    let padded: usize = ((bpos + 511usize) / 512usize) * 512usize
    if pos_in + 512usize + padded > out.len() { return -1i64 }
    for i in 0usize..(512usize + padded) {
      let d_idx: usize = pos_in + i
      if d_idx < out.len() { out[d_idx] = 0u8 }
    }
    let _p: usize = push_arr(out, pos_in, &k_paxh[0usize..9usize])
    write_tar_octal(out, pos_in + 100usize, 8usize, 420u64)
    write_tar_octal(out, pos_in + 108usize, 8usize, 0u64)
    write_tar_octal(out, pos_in + 116usize, 8usize, 0u64)
    write_tar_octal(out, pos_in + 124usize, 12usize, bpos as u64)
    write_tar_octal(out, pos_in + 136usize, 12usize, 0u64)
    let o156: usize = pos_in + 156usize
    if o156 < out.len() { out[o156] = 120u8 } // 'x'
    let _u: usize = push_arr(out, pos_in + 257usize, &k_ustar[0usize..5usize])
    let o262: usize = pos_in + 262usize
    let o263: usize = pos_in + 263usize
    let o264: usize = pos_in + 264usize
    if o262 < out.len() { out[o262] = 0u8 }
    if o263 < out.len() { out[o263] = 48u8 }
    if o264 < out.len() { out[o264] = 48u8 }
    finalize_tar_header(out, pos_in)
    for i in 0usize..bpos {
      let d_idx: usize = pos_in + 512usize + i
      if d_idx < out.len() {
        if i < pax_body.len() { out[d_idx] = pax_body[i] }
      }
    }
    (pos_in + 512usize + padded) as i64
  }
}

fn append_tar_entry(
  out: &mut [u8], pos_in: usize,
  path: &[u8], poff: usize, plen: usize,
  tf: u8, mode: u32,
  data: &[u8], doff: usize, dlen: usize,
  link: &[u8], loff: usize, llen: usize
) -> i64 {
  let pos_after_pax: i64 = write_pax_header_if_needed(out, pos_in, path, poff, plen, link, loff, llen)
  if pos_after_pax < 0i64 { return -1i64 }
  let pos: usize = pos_after_pax as usize
  let padded: usize = if tf == 48u8 { ((dlen + 511usize) / 512usize) * 512usize } else { 0usize }
  if pos + 512usize + padded > out.len() { return -1i64 }
  for i in 0usize..512usize {
    let d_idx: usize = pos + i
    if d_idx < out.len() { out[d_idx] = 0u8 }
  }
  let name_copy: usize = if plen > 100usize { 100usize } else { plen }
  for i in 0usize..name_copy {
    let d_idx: usize = pos + i
    let s_idx: usize = poff + i
    if d_idx < out.len() {
      if s_idx < path.len() { out[d_idx] = path[s_idx] }
    }
  }
  write_tar_octal(out, pos + 100usize, 8usize, mode as u64)
  write_tar_octal(out, pos + 108usize, 8usize, 0u64)
  write_tar_octal(out, pos + 116usize, 8usize, 0u64)
  let sz_field: u64 = if tf == 48u8 { dlen as u64 } else { 0u64 }
  write_tar_octal(out, pos + 124usize, 12usize, sz_field)
  write_tar_octal(out, pos + 136usize, 12usize, 0u64)
  let o156: usize = pos + 156usize
  if o156 < out.len() { out[o156] = tf }
  let link_copy: usize = if llen > 100usize { 100usize } else { llen }
  for i in 0usize..link_copy {
    let d_idx: usize = pos + 157usize + i
    let s_idx: usize = loff + i
    if d_idx < out.len() {
      if s_idx < link.len() { out[d_idx] = link[s_idx] }
    }
  }
  let u0: usize = pos + 257usize
  let u1: usize = pos + 258usize
  let u2: usize = pos + 259usize
  let u3: usize = pos + 260usize
  let u4: usize = pos + 261usize
  let u5: usize = pos + 262usize
  let u6: usize = pos + 263usize
  let u7: usize = pos + 264usize
  if u0 < out.len() { out[u0] = 117u8 }
  if u1 < out.len() { out[u1] = 115u8 }
  if u2 < out.len() { out[u2] = 116u8 }
  if u3 < out.len() { out[u3] = 97u8 }
  if u4 < out.len() { out[u4] = 114u8 }
  if u5 < out.len() { out[u5] = 0u8 }
  if u6 < out.len() { out[u6] = 48u8 }
  if u7 < out.len() { out[u7] = 48u8 }
  finalize_tar_header(out, pos)
  if tf == 48u8 && dlen > 0usize {
    let mut i: usize = 0usize
    while i < dlen {
      let d_idx: usize = pos + 512usize + i
      let s_idx: usize = doff + i
      if d_idx < out.len() {
        if s_idx < data.len() { out[d_idx] = data[s_idx] }
      }
      i = i + 1usize
    }
    while i < padded {
      let d_idx: usize = pos + 512usize + i
      if d_idx < out.len() { out[d_idx] = 0u8 }
      i = i + 1usize
    }
  }
  (pos + 512usize + padded) as i64
}

fn finish_tar_archive(out: &mut [u8], pos: usize) -> i64 {
  if pos + 1024usize > out.len() { return -1i64 }
  for i in 0usize..1024usize { out[pos + i] = 0u8 }
  (pos + 1024usize) as i64
}

// ============================================================================
// 7. Full In-Memory OCI Image Verification, Resolution & Squashing Pipeline
// ============================================================================

// Verify an in-memory OCI image (index + manifest + config + N tar layers),
// resolve overlayfs whiteouts, compute exact tree digest, and optionally emit
// squashed ustar layer + compute its SHA-256.
//
// `res_u64` (len >= 12):
//   [0]=num_layers, [1]=total_tar_bytes, [2]=total_raw_file_bytes, [3]=live_bytes,
//   [4]=shadowed_bytes, [5]=whiteout_bytes, [6]=live_files, [7]=live_other,
//   [8]=shadowed_cnt, [9]=whiteout_cnt, [10]=tree_digest, [11]=squashed_tar_len
fn process_oci_mem_ws(
  index_buf: &[u8], index_off: usize, index_len: usize,
  man_buf: &[u8], man_off: usize, man_len: usize,
  cfg_buf: &[u8], cfg_off: usize, cfg_len: usize,
  layers_arena: &[u8], layer_offs: &[usize], layer_lens: &[usize], avail_layers: usize,
  want_os: &[u8], want_os_len: usize,
  want_arch: &[u8], want_arch_len: usize,
  k256: &[u32],
  do_squash: bool,
  out_squash_tar: &mut [u8],
  out_squash_sha256: &mut [u8],
  layer_raw_out: &mut [u64], layer_shad_out: &mut [u64], layer_wh_out: &mut [u64],
  res_u64: &mut [u64],
  sc_u32: &mut [u32], sha_tail: &mut [u8], got_dig: &mut [u8],
  man_dig: &mut [u8], man_sz: &mut [u64],
  cfg_dig: &mut [u8], cfg_sz: &mut [u64],
  l_digs: &mut [u8], l_szs: &mut [u64], l_cnt: &mut [usize],
  cfg_os: &mut [u8], cfg_os_len: &mut [usize], cfg_arch: &mut [u8], cfg_arch_len: &mut [usize],
  e_state: &mut [u8], e_layer: &mut [u16], e_type: &mut [u8], e_mode: &mut [u32],
  e_size: &mut [u64], e_data_off: &mut [usize], e_path_off: &mut [usize], e_path_len: &mut [usize],
  e_link_off: &mut [usize], e_link_len: &mut [usize], e_hash: &mut [u64],
  entry_cnt: &mut [usize], ht_slots: &mut [i32],
  path_arena: &mut [u8], path_arena_pos: &mut [usize],
  link_arena: &mut [u8], link_arena_pos: &mut [usize],
  stats: &mut [u64], live_idx: &mut [usize]
) -> i32
  requires k256.len >= 64 && out_squash_sha256.len >= 32 &&
           layer_offs.len >= 16 && layer_lens.len >= 16 &&
           layer_raw_out.len >= 16 && layer_shad_out.len >= 16 && layer_wh_out.len >= 16 &&
           res_u64.len >= 16 && sc_u32.len >= 16 && sha_tail.len >= 64 && got_dig.len >= 32 &&
           man_dig.len >= 32 && man_sz.len >= 2 && cfg_dig.len >= 32 && cfg_sz.len >= 2 &&
           l_digs.len >= 512 && l_szs.len >= 16 && l_cnt.len >= 2 &&
           cfg_os.len >= 64 && cfg_os_len.len >= 2 && cfg_arch.len >= 64 && cfg_arch_len.len >= 2 &&
           e_state.len >= 512 && e_layer.len >= 512 && e_type.len >= 512 && e_mode.len >= 512 &&
           e_size.len >= 512 && e_data_off.len >= 512 && e_path_off.len >= 512 && e_path_len.len >= 512 &&
           e_link_off.len >= 512 && e_link_len.len >= 512 && e_hash.len >= 512 &&
           entry_cnt.len >= 2 && ht_slots.len >= 1024 &&
           path_arena.len >= 65536 && path_arena_pos.len >= 2 &&
           link_arena.len >= 16384 && link_arena_pos.len >= 2 &&
           stats.len >= 4 && live_idx.len >= 512
{
  // 1. Parse index.json
  let irc: i32 = parse_oci_index(index_buf, index_off, index_len, want_os, want_os_len, want_arch, want_arch_len, man_dig, man_sz)
  if irc != OK { return irc }

  // 2. Verify manifest blob size & SHA-256
  if (man_len as u64) != man_sz[0usize] { return ERR_DIGEST_MISMATCH }
  sha256_slice_sc(man_buf, man_off, man_len, k256, got_dig, sc_u32, sha_tail)
  if !slice_eq(got_dig, 0usize, 32usize, man_dig, 0usize, 32usize) { return ERR_DIGEST_MISMATCH }

  // 3. Parse manifest.json
  let mrc: i32 = parse_oci_manifest(man_buf, man_off, man_len, cfg_dig, cfg_sz, l_digs, l_szs, l_cnt)
  if mrc != OK { return mrc }
  let num_layers: usize = l_cnt[0usize]
  if num_layers > avail_layers || num_layers > MAX_LAYERS { return ERR_IO }

  // 4. Verify config blob size & SHA-256
  if (cfg_len as u64) != cfg_sz[0usize] { return ERR_DIGEST_MISMATCH }
  sha256_slice_sc(cfg_buf, cfg_off, cfg_len, k256, got_dig, sc_u32, sha_tail)
  if !slice_eq(got_dig, 0usize, 32usize, cfg_dig, 0usize, 32usize) { return ERR_DIGEST_MISMATCH }

  // 5. Parse config.json & verify rootfs.diff_ids == manifest layers[].digest
  let crc: i32 = parse_oci_config(cfg_buf, cfg_off, cfg_len, num_layers, l_digs, cfg_os, cfg_os_len, cfg_arch, cfg_arch_len)
  if crc != OK { return crc }

  // 6. Verify every layer blob size & SHA-256 + apply tar & whiteouts
  entry_cnt[0usize] = 0usize
  for hi in 0usize..1024usize { ht_slots[hi] = -1i32 }
  path_arena_pos[0usize] = 0usize
  link_arena_pos[0usize] = 0usize

  for li in 0usize..16usize {
    layer_raw_out[li] = 0u64
    layer_shad_out[li] = 0u64
    layer_wh_out[li] = 0u64
  }
  stats[0usize] = 0u64; stats[1usize] = 0u64; stats[2usize] = 0u64

  let mut total_tar_bytes: u64 = 0u64
  for li in 0usize..num_layers {
    let li_m: usize = li & 15usize
    let loff: usize = layer_offs[li_m]
    let llen: usize = layer_lens[li_m]
    if (llen as u64) != l_szs[li_m] { return ERR_DIGEST_MISMATCH }
    sha256_slice_sc(layers_arena, loff, llen, k256, got_dig, sc_u32, sha_tail)
    if !slice_eq(got_dig, 0usize, 32usize, l_digs, li * 32usize, 32usize) {
      return ERR_DIGEST_MISMATCH
    }
    total_tar_bytes = total_tar_bytes + (llen as u64)
    let trc: i32 = apply_tar_layer(
      layers_arena, loff, llen, li,
      e_state, e_layer, e_type, e_mode, e_size, e_data_off,
      e_path_off, e_path_len, e_link_off, e_link_len, e_hash,
      entry_cnt, ht_slots, path_arena, path_arena_pos, link_arena, link_arena_pos,
      layer_raw_out, layer_shad_out, layer_wh_out, stats
    )
    if trc != OK { return trc }
  }

  // 7. Collect LIVE entries and sort lexicographically by canonical path
  let n_ent: usize = entry_cnt[0usize]
  if n_ent > MAX_ENTRIES { return ERR_ARENA_OVERFLOW }
  let mut live_cnt: usize = 0usize
  let mut live_bytes: u64 = 0u64
  let mut live_files: u64 = 0u64
  let mut live_other: u64 = 0u64
  for ei in 0usize..n_ent {
    let eim: usize = ei & 511usize
    if e_state[eim] == STATE_LIVE {
      live_idx[live_cnt & 511usize] = eim
      live_cnt = live_cnt + 1usize
      if e_type[eim] == 48u8 {
        live_bytes = live_bytes + e_size[eim]
        live_files = live_files + 1u64
      } else {
        live_other = live_other + 1u64
      }
    }
  }

  // Insertion sort on live_idx (live_cnt <= 512, deterministic & zero alloc)
  let mut si: usize = 1usize
  while si < live_cnt {
    let key_i: usize = live_idx[si & 511usize] & 511usize
    let mut j: usize = si
    while j > 0usize {
      let prev_i: usize = live_idx[(j - 1usize) & 511usize] & 511usize
      if slice_cmp_same(path_arena, e_path_off[prev_i], e_path_len[prev_i],
                        e_path_off[key_i], e_path_len[key_i]) > 0i32 {
        live_idx[j & 511usize] = prev_i
        j = j - 1usize
      } else {
        break
      }
    }
    live_idx[j & 511usize] = key_i
    si = si + 1usize
  }

  // 8. Compute deterministic effective tree digest + optional squashed ustar emission
  let mut tdig: u64 = FNV_OFFSET
  let mut spos: usize = 0usize
  for k in 0usize..live_cnt {
    let ui: usize = live_idx[k & 511usize] & 511usize
    let po: usize = e_path_off[ui]
    let pl: usize = e_path_len[ui]
    let lo: usize = e_link_off[ui]
    let ll: usize = e_link_len[ui]
    let tf: u8 = e_type[ui]
    let md: u32 = e_mode[ui]
    let sz: u64 = e_size[ui]
    let doff: usize = e_data_off[ui]

    tdig = fnv1a_mix_u64(tdig, fnv1a_bytes(path_arena, po, pl))
    tdig = fnv1a_mix_u64(tdig, (tf as u64) | ((md as u64) << 8u64))
    tdig = fnv1a_mix_u64(tdig, sz)
    if tf == 48u8 && sz > 0u64 {
      tdig = fnv1a_mix_u64(tdig, fnv1a_bytes(layers_arena, doff, sz as usize))
    } else if ll > 0usize {
      tdig = fnv1a_mix_u64(tdig, fnv1a_bytes(link_arena, lo, ll))
    }

    if do_squash {
      let next_s: i64 = append_tar_entry(
        out_squash_tar, spos,
        path_arena, po, pl, tf, md,
        layers_arena, doff, sz as usize,
        link_arena, lo, ll
      )
      if next_s < 0i64 { return ERR_ARENA_OVERFLOW }
      spos = next_s as usize
    }
  }

  let mut squash_len: u64 = 0u64
  if do_squash {
    let fin_s: i64 = finish_tar_archive(out_squash_tar, spos)
    if fin_s < 0i64 { return ERR_ARENA_OVERFLOW }
    squash_len = fin_s as u64
    sha256_slice_sc(out_squash_tar, 0usize, squash_len as usize, k256, out_squash_sha256, sc_u32, sha_tail)
  }

  let mut total_raw: u64 = 0u64
  let mut total_shad: u64 = 0u64
  let mut total_wh: u64 = 0u64
  for i in 0usize..num_layers {
    let im: usize = i & 15usize
    total_raw = total_raw + layer_raw_out[im]
    total_shad = total_shad + layer_shad_out[im]
    total_wh = total_wh + layer_wh_out[im]
  }

  res_u64[0usize] = num_layers as u64
  res_u64[1usize] = total_tar_bytes
  res_u64[2usize] = total_raw
  res_u64[3usize] = live_bytes
  res_u64[4usize] = total_shad
  res_u64[5usize] = total_wh
  res_u64[6usize] = live_files
  res_u64[7usize] = live_other
  res_u64[8usize] = stats[0usize]
  res_u64[9usize] = stats[1usize]
  res_u64[10usize] = tdig
  res_u64[11usize] = squash_len
  OK
}

fn process_oci_mem(
  index_buf: &[u8], index_off: usize, index_len: usize,
  man_buf: &[u8], man_off: usize, man_len: usize,
  cfg_buf: &[u8], cfg_off: usize, cfg_len: usize,
  layers_arena: &[u8], layer_offs: &[usize], layer_lens: &[usize], avail_layers: usize,
  want_os: &[u8], want_os_len: usize,
  want_arch: &[u8], want_arch_len: usize,
  k256: &[u32],
  do_squash: bool,
  out_squash_tar: &mut [u8],
  out_squash_sha256: &mut [u8],
  layer_raw_out: &mut [u64], layer_shad_out: &mut [u64], layer_wh_out: &mut [u64],
  res_u64: &mut [u64]
) -> i32
  requires k256.len >= 64 && out_squash_sha256.len >= 32 &&
           layer_offs.len >= 16 && layer_lens.len >= 16 &&
           layer_raw_out.len >= 16 && layer_shad_out.len >= 16 && layer_wh_out.len >= 16 &&
           res_u64.len >= 16
{
  region pr {
    let mut sc_u32 = alloc<u32>(24usize) in pr
    let mut sha_tail = alloc<u8>(64usize) in pr
    let mut got_dig = alloc<u8>(32usize) in pr
    let mut man_dig = alloc<u8>(32usize) in pr
    let mut man_sz = alloc<u64>(2usize) in pr
    let mut cfg_dig = alloc<u8>(32usize) in pr
    let mut cfg_sz = alloc<u64>(2usize) in pr
    let mut l_digs = alloc<u8>(MAX_LAYERS * 32usize) in pr
    let mut l_szs = alloc<u64>(MAX_LAYERS) in pr
    let mut l_cnt = alloc<usize>(2usize) in pr
    let mut cfg_os = alloc<u8>(64usize) in pr
    let mut cfg_os_len = alloc<usize>(2usize) in pr
    let mut cfg_arch = alloc<u8>(64usize) in pr
    let mut cfg_arch_len = alloc<usize>(2usize) in pr
    let mut e_state = alloc<u8>(MAX_ENTRIES) in pr
    let mut e_layer = alloc<u16>(MAX_ENTRIES) in pr
    let mut e_type = alloc<u8>(MAX_ENTRIES) in pr
    let mut e_mode = alloc<u32>(MAX_ENTRIES) in pr
    let mut e_size = alloc<u64>(MAX_ENTRIES) in pr
    let mut e_data_off = alloc<usize>(MAX_ENTRIES) in pr
    let mut e_path_off = alloc<usize>(MAX_ENTRIES) in pr
    let mut e_path_len = alloc<usize>(MAX_ENTRIES) in pr
    let mut e_link_off = alloc<usize>(MAX_ENTRIES) in pr
    let mut e_link_len = alloc<usize>(MAX_ENTRIES) in pr
    let mut e_hash = alloc<u64>(MAX_ENTRIES) in pr
    let mut entry_cnt = alloc<usize>(2usize) in pr
    let mut ht_slots = alloc<i32>(HT_CAP) in pr
    let mut path_arena = alloc<u8>(PATH_ARENA_CAP) in pr
    let mut path_arena_pos = alloc<usize>(2usize) in pr
    let mut link_arena = alloc<u8>(LINK_ARENA_CAP) in pr
    let mut link_arena_pos = alloc<usize>(2usize) in pr
    let mut stats = alloc<u64>(4usize) in pr
    let mut live_idx = alloc<usize>(MAX_ENTRIES) in pr
    process_oci_mem_ws(
      index_buf, index_off, index_len, man_buf, man_off, man_len, cfg_buf, cfg_off, cfg_len,
      layers_arena, layer_offs, layer_lens, avail_layers, want_os, want_os_len, want_arch, want_arch_len,
      k256, do_squash, out_squash_tar, out_squash_sha256, layer_raw_out, layer_shad_out, layer_wh_out, res_u64,
      sc_u32, sha_tail, got_dig, man_dig, man_sz, cfg_dig, cfg_sz, l_digs, l_szs, l_cnt,
      cfg_os, cfg_os_len, cfg_arch, cfg_arch_len,
      e_state, e_layer, e_type, e_mode, e_size, e_data_off, e_path_off, e_path_len,
      e_link_off, e_link_len, e_hash, entry_cnt, ht_slots,
      path_arena, path_arena_pos, link_arena, link_arena_pos, stats, live_idx
    )
  }
}

// ============================================================================
// 8. JSON Builders for OCI Config / Manifest / Index (Squash & Synthetic Corpus)
// ============================================================================

fn build_config_json(
  out: &mut [u8], os_s: str, arch_s: str,
  layer_digs: &[u8], num_layers: usize
) -> usize {
  let mut p: usize = 0usize
  p = buf_push_str(out, p, "{\"architecture\":\"")
  p = buf_push_str(out, p, arch_s)
  p = buf_push_str(out, p, "\",\"os\":\"")
  p = buf_push_str(out, p, os_s)
  p = buf_push_str(out, p, "\",\"rootfs\":{\"type\":\"layers\",\"diff_ids\":[")
  let mut i: usize = 0usize
  while i < num_layers {
    if i > 0usize { p = buf_push_str(out, p, ",") }
    p = buf_push_str(out, p, "\"sha256:")
    bytes_to_hex(layer_digs, i * 32usize, 32usize, out, p)
    p = p + 64usize
    p = buf_push_str(out, p, "\"")
    i = i + 1usize
  }
  p = buf_push_str(out, p, "]}}")
  p
}

fn build_manifest_json(
  out: &mut [u8],
  cfg_dig: &[u8], cfg_sz: u64,
  layer_digs: &[u8], layer_szs: &[u64], num_layers: usize
) -> usize {
  let mut p: usize = 0usize
  p = buf_push_str(out, p, "{\"schemaVersion\":2,\"mediaType\":\"application/vnd.oci.image.manifest.v1+json\",\"config\":{\"mediaType\":\"application/vnd.oci.image.config.v1+json\",\"digest\":\"sha256:")
  bytes_to_hex(cfg_dig, 0usize, 32usize, out, p); p = p + 64usize
  p = buf_push_str(out, p, "\",\"size\":")
  p = p + write_u64_dec(out, p, cfg_sz)
  p = buf_push_str(out, p, "},\"layers\":[")
  let mut i: usize = 0usize
  while i < num_layers {
    if i > 0usize { p = buf_push_str(out, p, ",") }
    p = buf_push_str(out, p, "{\"mediaType\":\"application/vnd.oci.image.layer.v1.tar\",\"digest\":\"sha256:")
    bytes_to_hex(layer_digs, i * 32usize, 32usize, out, p); p = p + 64usize
    p = buf_push_str(out, p, "\",\"size\":")
    p = p + write_u64_dec(out, p, layer_szs[i])
    p = buf_push_str(out, p, "}")
    i = i + 1usize
  }
  p = buf_push_str(out, p, "]}")
  p
}

fn build_index_json(
  out: &mut [u8], man_dig: &[u8], man_sz: u64, os_s: str, arch_s: str
) -> usize {
  let mut p: usize = 0usize
  p = buf_push_str(out, p, "{\"schemaVersion\":2,\"mediaType\":\"application/vnd.oci.image.index.v1+json\",\"manifests\":[{\"mediaType\":\"application/vnd.oci.image.manifest.v1+json\",\"digest\":\"sha256:")
  bytes_to_hex(man_dig, 0usize, 32usize, out, p); p = p + 64usize
  p = buf_push_str(out, p, "\",\"size\":")
  p = p + write_u64_dec(out, p, man_sz)
  p = buf_push_str(out, p, ",\"platform\":{\"architecture\":\"")
  p = buf_push_str(out, p, arch_s)
  p = buf_push_str(out, p, "\",\"os\":\"")
  p = buf_push_str(out, p, os_s)
  p = buf_push_str(out, p, "\"}}]}")
  p
}

// ============================================================================
// 9. Deterministic 6-Layer Realistic OCI Image Synthesizer (Shared 3-Way!)
// ============================================================================

fn fill_det_payload_req(buf: &mut [u8], len: usize, seed: u64) -> ()
  requires len <= buf.len
{
  let mut s: u64 = seed ^ 0x9e3779b97f4a7c15u64
  for i in 0usize..len {
    s = wrapping_add(wrapping_mul(s, 6364136223846793005u64), 1442695040888963407u64)
    buf[i] = ((s >> 32u64) & 255u64) as u8
  }
}

fn fill_det_payload(buf: &mut [u8], len: usize, seed: u64) -> () {
  if len <= buf.len() { fill_det_payload_req(buf, len, seed) }
}

fn add_synth_file(
  tar: &mut [u8], pos: usize, path_s: str, mode: u32,
  payload: &mut [u8], sz: usize, seed: u64
) -> usize {
  region fr {
    let mut pb = alloc<u8>(256usize) in fr
    let plen: usize = buf_push_str(pb, 0usize, path_s)
    fill_det_payload(payload, sz, seed)
    let mut dummy = alloc<u8>(4usize) in fr
    let nxt: i64 = append_tar_entry(tar, pos, pb, 0usize, plen, 48u8, mode, payload, 0usize, sz, dummy, 0usize, 0usize)
    if nxt < 0i64 { return pos }
    nxt as usize
  }
}

fn add_synth_link(tar: &mut [u8], pos: usize, path_s: str, tf: u8, link_s: str) -> usize {
  region lr {
    let mut pb = alloc<u8>(256usize) in lr
    let mut lb = alloc<u8>(256usize) in lr
    let plen: usize = buf_push_str(pb, 0usize, path_s)
    let llen: usize = buf_push_str(lb, 0usize, link_s)
    let mut dummy = alloc<u8>(4usize) in lr
    let nxt: i64 = append_tar_entry(tar, pos, pb, 0usize, plen, tf, 511u32, dummy, 0usize, 0usize, lb, 0usize, llen)
    if nxt < 0i64 { return pos }
    nxt as usize
  }
}

fn add_synth_dir(tar: &mut [u8], pos: usize, path_s: str) -> usize {
  region dr {
    let mut pb = alloc<u8>(256usize) in dr
    let plen: usize = buf_push_str(pb, 0usize, path_s)
    let mut dummy1 = alloc<u8>(4usize) in dr
    let mut dummy2 = alloc<u8>(4usize) in dr
    let nxt: i64 = append_tar_entry(tar, pos, pb, 0usize, plen, 53u8, 493u32, dummy1, 0usize, 0usize, dummy2, 0usize, 0usize)
    if nxt < 0i64 { return pos }
    nxt as usize
  }
}

// Synthesize a deterministic 6-layer OCI image (~520 KiB total tar layers, heavy overwrites + whiteouts + PAX).
// `scale`: 1 = compact (~28 KiB for selftest), 16 = full benchmark (~520 KiB per image).
fn synth_oci_image(
  seed_idx: u64, scale: usize, k256: &[u32],
  idx_buf: &mut [u8], idx_len_out: &mut [usize],
  man_buf: &mut [u8], man_len_out: &mut [usize],
  cfg_buf: &mut [u8], cfg_len_out: &mut [usize],
  layers_arena: &mut [u8], layer_offs: &mut [usize], layer_lens: &mut [usize]
) -> () {
  if k256.len() < 64usize { return }
  region sr {
    let mut payload = alloc<u8>(65536usize) in sr
    let mut l_digs = alloc<u8>(MAX_LAYERS * 32usize) in sr
    let mut l_szs = alloc<u64>(MAX_LAYERS) in sr
    let mut sc_u32 = alloc<u32>(24usize) in sr
    let mut sha_tail = alloc<u8>(64usize) in sr

    let s: u64 = wrapping_mul(seed_idx + 1u64, 0x517cc1b727220a95u64)
    let mut apos: usize = 0usize

    // Layer 0: base-os (base libs + pkg cache + legacy + PAX long path > 100B)
    layer_offs[0usize] = apos
    let mut p: usize = apos
    p = add_synth_dir(layers_arena, p, "etc")
    p = add_synth_dir(layers_arena, p, "usr/lib")
    p = add_synth_dir(layers_arena, p, "var/cache/pkg")
    p = add_synth_dir(layers_arena, p, "tmp/build")
    p = add_synth_file(layers_arena, p, "etc/os-release", 420u32, payload, 128usize * scale, s + 1u64)
    p = add_synth_file(layers_arena, p, "usr/lib/libc.so", 493u32, payload, 3072usize * scale, s + 2u64)
    p = add_synth_file(layers_arena, p, "usr/bin/sh", 493u32, payload, 1536usize * scale, s + 3u64)
    p = add_synth_file(layers_arena, p, "var/cache/pkg/idx0.db", 420u32, payload, 1536usize * scale, s + 4u64)
    p = add_synth_file(layers_arena, p, "var/cache/pkg/idx1.db", 420u32, payload, 1536usize * scale, s + 5u64)
    p = add_synth_file(layers_arena, p, "opt/legacy/old.bin", 493u32, payload, 2048usize * scale, s + 6u64)
    p = add_synth_file(layers_arena, p, "usr/share/doc/phase-oci-container-runtime/v1.1/specification/long-pax-header-filename-exceeding-100-bytes-test.txt", 420u32, payload, 256usize * scale, s + 7u64)
    p = finish_tar_archive(layers_arena, p) as usize
    layer_lens[0usize] = p - apos
    apos = p

    // Layer 1: pkg-cache (overwrites idx0/idx1 -> shadowed bloat; adds var/cache/apt/*)
    layer_offs[1usize] = apos
    p = apos
    p = add_synth_dir(layers_arena, p, "var/cache/apt")
    p = add_synth_file(layers_arena, p, "var/cache/pkg/idx0.db", 420u32, payload, 1536usize * scale, s + 11u64)
    p = add_synth_file(layers_arena, p, "var/cache/pkg/idx1.db", 420u32, payload, 1536usize * scale, s + 12u64)
    p = add_synth_file(layers_arena, p, "var/cache/apt/pkg_a.deb", 420u32, payload, 2560usize * scale, s + 13u64)
    p = add_synth_file(layers_arena, p, "var/cache/apt/pkg_b.deb", 420u32, payload, 2560usize * scale, s + 14u64)
    p = add_synth_file(layers_arena, p, "usr/lib/libssl.so", 493u32, payload, 1536usize * scale, s + 15u64)
    p = finish_tar_archive(layers_arena, p) as usize
    layer_lens[1usize] = p - apos
    apos = p

    // Layer 2: toolchain-build (adds tmp/build/* artifacts + initial app binary + symlink)
    layer_offs[2usize] = apos
    p = apos
    p = add_synth_dir(layers_arena, p, "opt/app/bin")
    p = add_synth_file(layers_arena, p, "tmp/build/cc_obj0.o", 420u32, payload, 2048usize * scale, s + 21u64)
    p = add_synth_file(layers_arena, p, "tmp/build/cc_obj1.o", 420u32, payload, 2048usize * scale, s + 22u64)
    p = add_synth_file(layers_arena, p, "opt/app/bin/server", 493u32, payload, 2560usize * scale, s + 23u64)
    p = add_synth_file(layers_arena, p, "opt/app/lib/core.so", 493u32, payload, 1024usize * scale, s + 24u64)
    p = add_synth_link(layers_arena, p, "usr/bin/app", 50u8, "../../opt/app/bin/server")
    p = finish_tar_archive(layers_arena, p) as usize
    layer_lens[2usize] = p - apos
    apos = p

    // Layer 3: app-assets (overwrites opt/app/bin/server -> shadowed; adds assets & hardlink)
    layer_offs[3usize] = apos
    p = apos
    p = add_synth_file(layers_arena, p, "opt/app/bin/server", 493u32, payload, 2048usize * scale, s + 31u64)
    p = add_synth_file(layers_arena, p, "opt/app/assets/bundle.dat", 420u32, payload, 1024usize * scale, s + 32u64)
    p = add_synth_file(layers_arena, p, "opt/app/config/default.toml", 420u32, payload, 512usize * scale, s + 33u64)
    p = add_synth_link(layers_arena, p, "opt/app/bin/server_hl", 49u8, "opt/app/bin/server")
    p = finish_tar_archive(layers_arena, p) as usize
    layer_lens[3usize] = p - apos
    apos = p

    // Layer 4: cleanup-whiteouts (opaque dirs + explicit .wh. deletions)
    layer_offs[4usize] = apos
    p = apos
    p = add_synth_file(layers_arena, p, "var/cache/apt/.wh..wh..opq", 420u32, payload, 0usize, s + 41u64)
    p = add_synth_file(layers_arena, p, "tmp/build/.wh..wh..opq", 420u32, payload, 0usize, s + 42u64)
    p = add_synth_file(layers_arena, p, "opt/legacy/.wh.old.bin", 420u32, payload, 0usize, s + 43u64)
    p = add_synth_file(layers_arena, p, "var/cache/pkg/.wh.idx1.db", 420u32, payload, 0usize, s + 44u64)
    p = finish_tar_archive(layers_arena, p) as usize
    layer_lens[4usize] = p - apos
    apos = p

    // Layer 5: prod-config (overwrites default.toml -> shadowed; adds fresh file AFTER opaque dir)
    layer_offs[5usize] = apos
    p = apos
    p = add_synth_file(layers_arena, p, "opt/app/config/default.toml", 420u32, payload, 512usize * scale, s + 51u64)
    p = add_synth_file(layers_arena, p, "etc/app/prod.conf", 420u32, payload, 256usize * scale, s + 52u64)
    p = add_synth_file(layers_arena, p, "var/cache/apt/fresh.list", 420u32, payload, 256usize * scale, s + 53u64)
    p = finish_tar_archive(layers_arena, p) as usize
    layer_lens[5usize] = p - apos

    // Hash all 6 layers
    for i in 0usize..6usize {
      let mut d32 = alloc<u8>(32usize) in sr
      sha256_slice_sc(layers_arena, layer_offs[i], layer_lens[i], k256, d32, sc_u32, sha_tail)
      for j in 0usize..32usize { l_digs[i * 32usize + j] = d32[j] }
      l_szs[i] = layer_lens[i] as u64
    }

    // Build config, manifest, index JSONs
    let clen: usize = build_config_json(cfg_buf, "linux", "arm64", l_digs, 6usize)
    cfg_len_out[0usize] = clen
    let mut cfg_dig = alloc<u8>(32usize) in sr
    sha256_slice_sc(cfg_buf, 0usize, clen, k256, cfg_dig, sc_u32, sha_tail)

    let mlen: usize = build_manifest_json(man_buf, cfg_dig, clen as u64, l_digs, l_szs, 6usize)
    man_len_out[0usize] = mlen
    let mut man_dig = alloc<u8>(32usize) in sr
    sha256_slice_sc(man_buf, 0usize, mlen, k256, man_dig, sc_u32, sha_tail)

    let ilen: usize = build_index_json(idx_buf, man_dig, mlen as u64, "linux", "arm64")
    idx_len_out[0usize] = ilen
  }
}

// ============================================================================
// 10. Disk OCI Bundle Loader & Squash Writer (inspect / verify-image / squash)
// ============================================================================

fn build_blob_path(dir: &[u8], dlen: usize, dig32: &[u8], doff: usize, out_z: &mut [u8]) -> usize {
  let mut p: usize = 0usize
  p = buf_push_bytes(out_z, p, dir, 0usize, dlen)
  p = buf_push_str(out_z, p, "/blobs/sha256/")
  bytes_to_hex(dig32, doff, 32usize, out_z, p); p = p + 64usize
  out_z[p] = 0u8
  p
}

fn run_disk_oci(
  dir: &[u8], dlen: usize,
  out_dir: &[u8], odlen: usize,
  want_os: &[u8], want_os_len: usize,
  want_arch: &[u8], want_arch_len: usize,
  mode: i32, // 0=inspect, 1=verify-image, 2=squash
  color: bool, k256: &[u32]
) -> i32 {
  if k256.len() < 64usize { return ERR_IO }
  region dr {
    let mut path_z = alloc<u8>(2048usize) in dr
    let mut p: usize = buf_push_bytes(path_z, 0usize, dir, 0usize, dlen)
    p = buf_push_str(path_z, p, "/index.json")
    path_z[p] = 0u8

    let mut idx_buf = alloc<u8>(65536usize) in dr
    let idx_n: i64 = read_file_exact(path_z, idx_buf)
    if idx_n < 0i64 { return ERR_IO }

    let mut man_dig = alloc<u8>(32usize) in dr
    let mut man_sz = alloc<u64>(2usize) in dr
    let irc: i32 = parse_oci_index(idx_buf, 0usize, idx_n as usize, want_os, want_os_len, want_arch, want_arch_len, man_dig, man_sz)
    if irc != OK { return irc }

    let _bp1: usize = build_blob_path(dir, dlen, man_dig, 0usize, path_z)
    let mut man_buf = alloc<u8>(131072usize) in dr
    let man_n: i64 = read_file_exact(path_z, man_buf)
    if man_n < 0i64 { return ERR_IO }

    let mut cfg_dig = alloc<u8>(32usize) in dr
    let mut cfg_sz = alloc<u64>(2usize) in dr
    let mut l_digs = alloc<u8>(MAX_LAYERS * 32usize) in dr
    let mut l_szs = alloc<u64>(MAX_LAYERS) in dr
    let mut l_cnt = alloc<usize>(2usize) in dr
    let mrc: i32 = parse_oci_manifest(man_buf, 0usize, man_n as usize, cfg_dig, cfg_sz, l_digs, l_szs, l_cnt)
    if mrc != OK { return mrc }

    let _bp2: usize = build_blob_path(dir, dlen, cfg_dig, 0usize, path_z)
    let mut cfg_buf = alloc<u8>(131072usize) in dr
    let cfg_n: i64 = read_file_exact(path_z, cfg_buf)
    if cfg_n < 0i64 { return ERR_IO }

    let num_layers: usize = l_cnt[0usize]
    let mut layers_arena = alloc<u8>(16777216usize) in dr // 16 MiB max bundle layers
    let mut l_offs = alloc<usize>(MAX_LAYERS) in dr
    let mut l_lens = alloc<usize>(MAX_LAYERS) in dr
    let mut apos: usize = 0usize
    let mut li: usize = 0usize
    while li < num_layers {
      let _bp: usize = build_blob_path(dir, dlen, l_digs, li * 32usize, path_z)
      let rem: usize = layers_arena.len() - apos
      let rn: i64 = read_file_exact(path_z, &mut layers_arena[apos..(apos + rem)])
      if rn < 0i64 { return ERR_IO }
      l_offs[li] = apos
      l_lens[li] = rn as usize
      apos = apos + (rn as usize)
      li = li + 1usize
    }

    let do_sq: bool = mode == 2i32
    let mut sq_tar = alloc<u8>(if do_sq { 8388608usize } else { 64usize }) in dr
    let mut sq_sha = alloc<u8>(32usize) in dr
    let mut l_raw = alloc<u64>(MAX_LAYERS) in dr
    let mut l_shad = alloc<u64>(MAX_LAYERS) in dr
    let mut l_wh = alloc<u64>(MAX_LAYERS) in dr
    let mut res = alloc<u64>(16usize) in dr

    let prc: i32 = process_oci_mem(
      idx_buf, 0usize, idx_n as usize,
      man_buf, 0usize, man_n as usize,
      cfg_buf, 0usize, cfg_n as usize,
      layers_arena, l_offs, l_lens, num_layers,
      want_os, want_os_len, want_arch, want_arch_len,
      k256, do_sq, sq_tar, sq_sha,
      l_raw, l_shad, l_wh, res
    )
    if prc != OK { return prc }

    let total_raw: u64 = res[2usize]
    let live_b: u64 = res[3usize]
    let shad_b: u64 = res[4usize]
    let wh_b: u64 = res[5usize]
    let wasted_b: u64 = shad_b + wh_b
    let bloat_bp: u64 = if total_raw > 0u64 { (wasted_b * 10000u64) / total_raw } else { 0u64 }

    if mode == 2i32 {
      // Write squashed OCI bundle to out_dir
      let mut sc_u32 = alloc<u32>(24usize) in dr
      let mut sha_tail = alloc<u8>(64usize) in dr
      let sq_len: usize = res[11usize] as usize

      let mut dpath = alloc<u8>(2048usize) in dr
      let mut dp: usize = buf_push_bytes(dpath, 0usize, out_dir, 0usize, odlen); dpath[dp] = 0u8
      make_dir_ok(dpath)
      dp = buf_push_str(dpath, dp, "/blobs"); dpath[dp] = 0u8
      make_dir_ok(dpath)
      dp = buf_push_str(dpath, dp, "/sha256"); dpath[dp] = 0u8
      make_dir_ok(dpath)

      // 1. Write oci-layout
      let mut lay_z = alloc<u8>(2048usize) in dr
      let lp: usize = buf_push_str(lay_z, buf_push_bytes(lay_z, 0usize, out_dir, 0usize, odlen), "/oci-layout")
      lay_z[lp] = 0u8
      let mut lay_body = alloc<u8>(64usize) in dr
      let lb_len: usize = buf_push_str(lay_body, 0usize, "{\"imageLayoutVersion\":\"1.0.0\"}")
      if write_file_exact(lay_z, lay_body, lb_len) != OK { return ERR_IO }

      // 2. Write squashed layer blob
      let _bp3: usize = build_blob_path(out_dir, odlen, sq_sha, 0usize, path_z)
      if write_file_exact(path_z, sq_tar, sq_len) != OK { return ERR_IO }

      // 3. Build & write squashed config.json
      let mut sq_cfg = alloc<u8>(4096usize) in dr
      let sq_cfg_len: usize = build_config_json(sq_cfg, "linux", "arm64", sq_sha, 1usize)
      let mut sq_cfg_dig = alloc<u8>(32usize) in dr
      sha256_slice_sc(sq_cfg, 0usize, sq_cfg_len, k256, sq_cfg_dig, sc_u32, sha_tail)
      let _bp4: usize = build_blob_path(out_dir, odlen, sq_cfg_dig, 0usize, path_z)
      if write_file_exact(path_z, sq_cfg, sq_cfg_len) != OK { return ERR_IO }

      // 4. Build & write squashed manifest.json
      let mut sq_man = alloc<u8>(4096usize) in dr
      let mut sq_lsz = alloc<u64>(2usize) in dr
      sq_lsz[0usize] = sq_len as u64
      let sq_man_len: usize = build_manifest_json(sq_man, sq_cfg_dig, sq_cfg_len as u64, sq_sha, sq_lsz, 1usize)
      let mut sq_man_dig = alloc<u8>(32usize) in dr
      sha256_slice_sc(sq_man, 0usize, sq_man_len, k256, sq_man_dig, sc_u32, sha_tail)
      let _bp5: usize = build_blob_path(out_dir, odlen, sq_man_dig, 0usize, path_z)
      if write_file_exact(path_z, sq_man, sq_man_len) != OK { return ERR_IO }

      // 5. Build & write squashed index.json
      let mut sq_idx = alloc<u8>(4096usize) in dr
      let sq_idx_len: usize = build_index_json(sq_idx, sq_man_dig, sq_man_len as u64, "linux", "arm64")
      let ip: usize = buf_push_str(path_z, buf_push_bytes(path_z, 0usize, out_dir, 0usize, odlen), "/index.json")
      path_z[ip] = 0u8
      if write_file_exact(path_z, sq_idx, sq_idx_len) != OK { return ERR_IO }

      let reclaimed: u64 = if res[1usize] > (sq_len as u64) { res[1usize] - (sq_len as u64) } else { 0u64 }
      stdout_esc(color, "[38;2;34;211;238m")
      stdout_str("SQUASHED")
      stdout_esc(color, "[0m")
      stdout_str(" layers="); stdout_u64(res[0usize]); stdout_str("->1")
      stdout_str(" raw_tar="); stdout_u64(res[1usize])
      stdout_str(" squashed_tar="); stdout_u64(sq_len as u64)
      stdout_str(" reclaimed="); stdout_u64(reclaimed)
      stdout_str(" bloat_pct="); stdout_fixed2(bloat_bp)
      stdout_str("% tree_digest="); stdout_hex64(res[10usize])
      stdout_str(" layer_sha256="); stdout_hex_bytes(sq_sha, 0usize, 32usize)
      stdout_str("\n")
      return OK
    }

    if mode == 1i32 {
      stdout_esc(color, "[38;2;34;211;238m")
      stdout_str("VERIFIED")
      stdout_esc(color, "[0m")
      stdout_str(" layers="); stdout_u64(res[0usize])
      stdout_str(" tar_bytes="); stdout_u64(res[1usize])
      stdout_str(" live_bytes="); stdout_u64(live_b)
      stdout_str(" wasted_bytes="); stdout_u64(wasted_b)
      stdout_str(" bloat_pct="); stdout_fixed2(bloat_bp)
      stdout_str("% tree_digest="); stdout_hex64(res[10usize])
      stdout_str("\n")
      return OK
    }

    // mode == 0: inspect
    stdout_esc(color, "[38;2;56;189;248m")
    stdout_str("phase_oci inspect")
    stdout_esc(color, "[0m")
    stdout_str(" layers="); stdout_u64(res[0usize])
    stdout_str(" raw_files="); stdout_u64(total_raw)
    stdout_str(" live="); stdout_u64(live_b)
    stdout_str(" shadowed="); stdout_u64(shad_b)
    stdout_str(" whiteout="); stdout_u64(wh_b)
    stdout_str(" bloat_pct="); stdout_fixed2(bloat_bp)
    stdout_str("% live_files="); stdout_u64(res[6usize])
    stdout_str(" tree_digest="); stdout_hex64(res[10usize])
    stdout_str("\n")
    for i in 0usize..num_layers {
      let lr: u64 = l_raw[i]
      let ls: u64 = l_shad[i]
      let lw: u64 = l_wh[i]
      let ll: u64 = if lr > ls + lw { lr - ls - lw } else { 0u64 }
      stdout_str("  layer["); stdout_u64(i as u64); stdout_str("] raw="); stdout_u64(lr)
      stdout_str(" live="); stdout_u64(ll)
      stdout_str(" shadowed="); stdout_u64(ls)
      stdout_str(" whiteout="); stdout_u64(lw)
      stdout_str("\n")
    }
    OK
  }
}

// ============================================================================
// 11. 22-Case Built-In Selftest (Exact 3-Way Digest Parity!)
// ============================================================================

fn selftest_expect_err(name: str, got: i32, want: i32, digest: &mut [u64], pass: &mut [u64]) -> bool {
  if got != want {
    stderr_str("selftest FAIL ")
    stderr_str(name)
    stderr_str(": got="); stderr_str(err_name(got))
    stderr_str(" want="); stderr_str(err_name(want))
    stderr_str("\n")
    return false
  }
  digest[0usize] = fnv1a_mix_u64(digest[0usize], (want as i64) as u64)
  pass[0usize] = pass[0usize] + 1u64
  true
}

fn run_selftest(color: bool, k256: &[u32]) -> i32 {
  if k256.len() < 64usize { return ERR_IO }
  region sr {
    let mut dig = alloc<u64>(2usize) in sr
    let mut pass = alloc<u64>(2usize) in sr
    dig[0usize] = FNV_OFFSET
    pass[0usize] = 0u64

    let mut idx_buf = alloc<u8>(4096usize) in sr
    let mut man_buf = alloc<u8>(4096usize) in sr
    let mut cfg_buf = alloc<u8>(4096usize) in sr
    let mut idx_len = alloc<usize>(2usize) in sr
    let mut man_len = alloc<usize>(2usize) in sr
    let mut cfg_len = alloc<usize>(2usize) in sr
    let mut layers = alloc<u8>(131072usize) in sr
    let mut l_offs = alloc<usize>(MAX_LAYERS) in sr
    let mut l_lens = alloc<usize>(MAX_LAYERS) in sr
    let mut sq_tar = alloc<u8>(131072usize) in sr
    let mut sq_sha = alloc<u8>(32usize) in sr
    let mut l_raw = alloc<u64>(MAX_LAYERS) in sr
    let mut l_shad = alloc<u64>(MAX_LAYERS) in sr
    let mut l_wh = alloc<u64>(MAX_LAYERS) in sr
    let mut res = alloc<u64>(16usize) in sr
    let mut empty_os = alloc<u8>(4usize) in sr
    let mut empty_arch = alloc<u8>(4usize) in sr
    let mut empty_sq = alloc<u8>(4usize) in sr
    let mut sc_u32 = alloc<u32>(24usize) in sr
    let mut sha_tail = alloc<u8>(64usize) in sr

    // Case 1: Full 6-layer OCI image (PAX > 100B, overwrites, .wh., .wh..wh..opq, symlink, hardlink) + squash
    synth_oci_image(0u64, 1usize, k256, idx_buf, idx_len, man_buf, man_len, cfg_buf, cfg_len, layers, l_offs, l_lens)
    let rc1: i32 = process_oci_mem(
      idx_buf, 0usize, idx_len[0usize], man_buf, 0usize, man_len[0usize], cfg_buf, 0usize, cfg_len[0usize],
      layers, l_offs, l_lens, 6usize, empty_os, 0usize, empty_arch, 0usize,
      k256, true, sq_tar, sq_sha, l_raw, l_shad, l_wh, res
    )
    if !selftest_expect_err("valid_6layer_squash", rc1, OK, dig, pass) { return 1i32 }
    if res[4usize] == 0u64 || res[5usize] == 0u64 || res[3usize] == 0u64 {
      stderr_str("selftest FAIL: expected nonzero live/shadowed/whiteout bytes\n"); return 1i32
    }
    dig[0usize] = fnv1a_mix_u64(dig[0usize], res[10usize])
    dig[0usize] = fnv1a_mix_u64(dig[0usize], res[3usize])
    dig[0usize] = fnv1a_mix_u64(dig[0usize], res[4usize])
    dig[0usize] = fnv1a_mix_u64(dig[0usize], res[5usize])
    dig[0usize] = fnv1a_mix_u64(dig[0usize], fnv1a_bytes(sq_sha, 0usize, 32usize))
    let orig_tree_dig: u64 = res[10usize]
    let orig_live: u64 = res[3usize]

    // Case 2: Re-verify the squashed 1-layer image -> must have 0 bloat and IDENTICAL tree_digest!
    let sq_len: usize = res[11usize] as usize
    let mut sq_cfg = alloc<u8>(4096usize) in sr
    let sq_clen: usize = build_config_json(sq_cfg, "linux", "arm64", sq_sha, 1usize)
    let mut sq_cdig = alloc<u8>(32usize) in sr
    sha256_slice_sc(sq_cfg, 0usize, sq_clen, k256, sq_cdig, sc_u32, sha_tail)
    let mut sq_man = alloc<u8>(4096usize) in sr
    let mut sq_lsz = alloc<u64>(2usize) in sr
    sq_lsz[0usize] = sq_len as u64
    let sq_mlen: usize = build_manifest_json(sq_man, sq_cdig, sq_clen as u64, sq_sha, sq_lsz, 1usize)
    let mut sq_mdig = alloc<u8>(32usize) in sr
    sha256_slice_sc(sq_man, 0usize, sq_mlen, k256, sq_mdig, sc_u32, sha_tail)
    let mut sq_idx = alloc<u8>(4096usize) in sr
    let sq_ilen: usize = build_index_json(sq_idx, sq_mdig, sq_mlen as u64, "linux", "arm64")
    let mut sq_offs = alloc<usize>(MAX_LAYERS) in sr; sq_offs[0usize] = 0usize
    let mut sq_lens = alloc<usize>(MAX_LAYERS) in sr; sq_lens[0usize] = sq_len
    let mut res2 = alloc<u64>(16usize) in sr
    let rc2: i32 = process_oci_mem(
      sq_idx, 0usize, sq_ilen, sq_man, 0usize, sq_mlen, sq_cfg, 0usize, sq_clen,
      sq_tar, sq_offs, sq_lens, 1usize, empty_os, 0usize, empty_arch, 0usize,
      k256, false, empty_sq, sq_sha, l_raw, l_shad, l_wh, res2
    )
    if !selftest_expect_err("squash_roundtrip", rc2, OK, dig, pass) { return 1i32 }
    if res2[10usize] != orig_tree_dig || res2[3usize] != orig_live || res2[4usize] != 0u64 || res2[5usize] != 0u64 {
      stderr_str("selftest FAIL: squash roundtrip mismatch\n"); return 1i32
    }
    dig[0usize] = fnv1a_mix_u64(dig[0usize], res2[10usize])

    // Case 3: Platform filter match (linux/arm64) & Case 4: Platform filter miss (linux/amd64)
    let mut os_l = alloc<u8>(16usize) in sr; let osl: usize = buf_push_str(os_l, 0usize, "linux")
    let mut ar_ok = alloc<u8>(16usize) in sr; let aok: usize = buf_push_str(ar_ok, 0usize, "arm64")
    let mut ar_bad = alloc<u8>(16usize) in sr; let abad: usize = buf_push_str(ar_bad, 0usize, "amd64")
    let rc3: i32 = process_oci_mem(
      idx_buf, 0usize, idx_len[0usize], man_buf, 0usize, man_len[0usize], cfg_buf, 0usize, cfg_len[0usize],
      layers, l_offs, l_lens, 6usize, os_l, osl, ar_ok, aok, k256, false, empty_sq, sq_sha, l_raw, l_shad, l_wh, res
    )
    if !selftest_expect_err("platform_match", rc3, OK, dig, pass) { return 1i32 }
    let rc4: i32 = process_oci_mem(
      idx_buf, 0usize, idx_len[0usize], man_buf, 0usize, man_len[0usize], cfg_buf, 0usize, cfg_len[0usize],
      layers, l_offs, l_lens, 6usize, os_l, osl, ar_bad, abad, k256, false, empty_sq, sq_sha, l_raw, l_shad, l_wh, res
    )
    if !selftest_expect_err("platform_miss", rc4, ERR_PLATFORM_NOT_FOUND, dig, pass) { return 1i32 }

    // Case 5: Tampered manifest blob (1-bit flip) -> ERR_DIGEST_MISMATCH
    man_buf[10usize] = man_buf[10usize] ^ 1u8
    let rc5: i32 = process_oci_mem(
      idx_buf, 0usize, idx_len[0usize], man_buf, 0usize, man_len[0usize], cfg_buf, 0usize, cfg_len[0usize],
      layers, l_offs, l_lens, 6usize, empty_os, 0usize, empty_arch, 0usize, k256, false, empty_sq, sq_sha, l_raw, l_shad, l_wh, res
    )
    man_buf[10usize] = man_buf[10usize] ^ 1u8
    if !selftest_expect_err("tamper_manifest", rc5, ERR_DIGEST_MISMATCH, dig, pass) { return 1i32 }

    // Case 6: Tampered config blob -> ERR_DIGEST_MISMATCH
    cfg_buf[5usize] = cfg_buf[5usize] ^ 1u8
    let rc6: i32 = process_oci_mem(
      idx_buf, 0usize, idx_len[0usize], man_buf, 0usize, man_len[0usize], cfg_buf, 0usize, cfg_len[0usize],
      layers, l_offs, l_lens, 6usize, empty_os, 0usize, empty_arch, 0usize, k256, false, empty_sq, sq_sha, l_raw, l_shad, l_wh, res
    )
    cfg_buf[5usize] = cfg_buf[5usize] ^ 1u8
    if !selftest_expect_err("tamper_config", rc6, ERR_DIGEST_MISMATCH, dig, pass) { return 1i32 }

    // Case 7: Tampered layer blob -> ERR_DIGEST_MISMATCH
    layers[l_offs[2usize] + 10usize] = layers[l_offs[2usize] + 10usize] ^ 1u8
    let rc7: i32 = process_oci_mem(
      idx_buf, 0usize, idx_len[0usize], man_buf, 0usize, man_len[0usize], cfg_buf, 0usize, cfg_len[0usize],
      layers, l_offs, l_lens, 6usize, empty_os, 0usize, empty_arch, 0usize, k256, false, empty_sq, sq_sha, l_raw, l_shad, l_wh, res
    )
    layers[l_offs[2usize] + 10usize] = layers[l_offs[2usize] + 10usize] ^ 1u8
    if !selftest_expect_err("tamper_layer", rc7, ERR_DIGEST_MISMATCH, dig, pass) { return 1i32 }

    // Case 8: Malformed JSON -> ERR_JSON_SYNTAX
    let mut bad_j = alloc<u8>(128usize) in sr
    let bj_len: usize = buf_push_str(bad_j, 0usize, "{\"schemaVersion\":2,")
    let rc8: i32 = process_oci_mem(
      bad_j, 0usize, bj_len, man_buf, 0usize, man_len[0usize], cfg_buf, 0usize, cfg_len[0usize],
      layers, l_offs, l_lens, 6usize, empty_os, 0usize, empty_arch, 0usize, k256, false, empty_sq, sq_sha, l_raw, l_shad, l_wh, res
    )
    if !selftest_expect_err("malformed_json", rc8, ERR_JSON_SYNTAX, dig, pass) { return 1i32 }

    // Case 9: Duplicate JSON key -> ERR_JSON_DUP_KEY
    let dk_len: usize = buf_push_str(bad_j, 0usize, "{\"schemaVersion\":2,\"schemaVersion\":2}")
    let rc9: i32 = process_oci_mem(
      bad_j, 0usize, dk_len, man_buf, 0usize, man_len[0usize], cfg_buf, 0usize, cfg_len[0usize],
      layers, l_offs, l_lens, 6usize, empty_os, 0usize, empty_arch, 0usize, k256, false, empty_sq, sq_sha, l_raw, l_shad, l_wh, res
    )
    if !selftest_expect_err("dup_json_key", rc9, ERR_JSON_DUP_KEY, dig, pass) { return 1i32 }

    // Case 10: NUL byte in JSON -> ERR_NUL_BYTE
    bad_j[5usize] = 0u8
    let rc10: i32 = process_oci_mem(
      bad_j, 0usize, dk_len, man_buf, 0usize, man_len[0usize], cfg_buf, 0usize, cfg_len[0usize],
      layers, l_offs, l_lens, 6usize, empty_os, 0usize, empty_arch, 0usize, k256, false, empty_sq, sq_sha, l_raw, l_shad, l_wh, res
    )
    if !selftest_expect_err("nul_in_json", rc10, ERR_NUL_BYTE, dig, pass) { return 1i32 }

    // Adversarial tar layer tests (using a helper single-layer table)
    let mut e_state = alloc<u8>(MAX_ENTRIES) in sr
    let mut e_layer = alloc<u16>(MAX_ENTRIES) in sr
    let mut e_type = alloc<u8>(MAX_ENTRIES) in sr
    let mut e_mode = alloc<u32>(MAX_ENTRIES) in sr
    let mut e_size = alloc<u64>(MAX_ENTRIES) in sr
    let mut e_data_off = alloc<usize>(MAX_ENTRIES) in sr
    let mut e_path_off = alloc<usize>(MAX_ENTRIES) in sr
    let mut e_path_len = alloc<usize>(MAX_ENTRIES) in sr
    let mut e_link_off = alloc<usize>(MAX_ENTRIES) in sr
    let mut e_link_len = alloc<usize>(MAX_ENTRIES) in sr
    let mut e_hash = alloc<u64>(MAX_ENTRIES) in sr
    let mut ecnt = alloc<usize>(2usize) in sr
    let mut hts = alloc<i32>(HT_CAP) in sr
    let mut pa = alloc<u8>(PATH_ARENA_CAP) in sr
    let mut pap = alloc<usize>(2usize) in sr
    let mut la = alloc<u8>(LINK_ARENA_CAP) in sr
    let mut lap = alloc<usize>(2usize) in sr
    let mut st = alloc<u64>(4usize) in sr
    let mut bad_tar = alloc<u8>(4096usize) in sr
    let mut pay = alloc<u8>(512usize) in sr

    // Helper reset closure-like pattern: Case 11: Path traversal "../etc/passwd"
    ecnt[0usize] = 0usize; pap[0usize] = 0usize; lap[0usize] = 0usize
    for hi in 0usize..HT_CAP { hts[hi] = -1i32 }
    let mut tp: usize = add_synth_file(bad_tar, 0usize, "a/../../etc/passwd", 420u32, pay, 16usize, 1u64)
    tp = finish_tar_archive(bad_tar, tp) as usize
    let rc11: i32 = apply_tar_layer(bad_tar, 0usize, tp, 0usize, e_state, e_layer, e_type, e_mode, e_size, e_data_off, e_path_off, e_path_len, e_link_off, e_link_len, e_hash, ecnt, hts, pa, pap, la, lap, l_raw, l_shad, l_wh, st)
    if !selftest_expect_err("tar_path_traversal", rc11, ERR_PATH_TRAVERSAL, dig, pass) { return 1i32 }

    // Case 12: Absolute path "/etc/shadow"
    ecnt[0usize] = 0usize; pap[0usize] = 0usize; lap[0usize] = 0usize
    for hi in 0usize..HT_CAP { hts[hi] = -1i32 }
    tp = add_synth_file(bad_tar, 0usize, "/etc/shadow", 420u32, pay, 16usize, 2u64)
    tp = finish_tar_archive(bad_tar, tp) as usize
    let rc12: i32 = apply_tar_layer(bad_tar, 0usize, tp, 0usize, e_state, e_layer, e_type, e_mode, e_size, e_data_off, e_path_off, e_path_len, e_link_off, e_link_len, e_hash, ecnt, hts, pa, pap, la, lap, l_raw, l_shad, l_wh, st)
    if !selftest_expect_err("tar_absolute_path", rc12, ERR_PATH_ABSOLUTE, dig, pass) { return 1i32 }

    // Case 13: Symlink escape "a/link -> ../../etc/passwd"
    ecnt[0usize] = 0usize; pap[0usize] = 0usize; lap[0usize] = 0usize
    for hi in 0usize..HT_CAP { hts[hi] = -1i32 }
    tp = add_synth_link(bad_tar, 0usize, "a/link", 50u8, "../../etc/passwd")
    tp = finish_tar_archive(bad_tar, tp) as usize
    let rc13: i32 = apply_tar_layer(bad_tar, 0usize, tp, 0usize, e_state, e_layer, e_type, e_mode, e_size, e_data_off, e_path_off, e_path_len, e_link_off, e_link_len, e_hash, ecnt, hts, pa, pap, la, lap, l_raw, l_shad, l_wh, st)
    if !selftest_expect_err("tar_symlink_escape", rc13, ERR_SYMLINK_ESCAPE, dig, pass) { return 1i32 }

    // Case 14: Symlink absolute escape "a/link -> /etc/passwd"
    ecnt[0usize] = 0usize; pap[0usize] = 0usize; lap[0usize] = 0usize
    for hi in 0usize..HT_CAP { hts[hi] = -1i32 }
    tp = add_synth_link(bad_tar, 0usize, "a/link", 50u8, "/etc/passwd")
    tp = finish_tar_archive(bad_tar, tp) as usize
    let rc14: i32 = apply_tar_layer(bad_tar, 0usize, tp, 0usize, e_state, e_layer, e_type, e_mode, e_size, e_data_off, e_path_off, e_path_len, e_link_off, e_link_len, e_hash, ecnt, hts, pa, pap, la, lap, l_raw, l_shad, l_wh, st)
    if !selftest_expect_err("tar_symlink_abs", rc14, ERR_SYMLINK_ESCAPE, dig, pass) { return 1i32 }

    // Case 15: Hardlink escape "a/hl -> ../secret"
    ecnt[0usize] = 0usize; pap[0usize] = 0usize; lap[0usize] = 0usize
    for hi in 0usize..HT_CAP { hts[hi] = -1i32 }
    tp = add_synth_link(bad_tar, 0usize, "a/hl", 49u8, "../secret")
    tp = finish_tar_archive(bad_tar, tp) as usize
    let rc15: i32 = apply_tar_layer(bad_tar, 0usize, tp, 0usize, e_state, e_layer, e_type, e_mode, e_size, e_data_off, e_path_off, e_path_len, e_link_off, e_link_len, e_hash, ecnt, hts, pa, pap, la, lap, l_raw, l_shad, l_wh, st)
    if !selftest_expect_err("tar_hardlink_escape", rc15, ERR_HARDLINK_ESCAPE, dig, pass) { return 1i32 }

    // Case 16: Invalid empty whiteout "dir/.wh."
    ecnt[0usize] = 0usize; pap[0usize] = 0usize; lap[0usize] = 0usize
    for hi in 0usize..HT_CAP { hts[hi] = -1i32 }
    tp = add_synth_file(bad_tar, 0usize, "dir/.wh.", 420u32, pay, 0usize, 3u64)
    tp = finish_tar_archive(bad_tar, tp) as usize
    let rc16: i32 = apply_tar_layer(bad_tar, 0usize, tp, 0usize, e_state, e_layer, e_type, e_mode, e_size, e_data_off, e_path_off, e_path_len, e_link_off, e_link_len, e_hash, ecnt, hts, pa, pap, la, lap, l_raw, l_shad, l_wh, st)
    if !selftest_expect_err("invalid_whiteout_empty", rc16, ERR_INVALID_WHITEOUT, dig, pass) { return 1i32 }

    // Case 17: Invalid reserved whiteout "dir/.wh..wh.foo"
    ecnt[0usize] = 0usize; pap[0usize] = 0usize; lap[0usize] = 0usize
    for hi in 0usize..HT_CAP { hts[hi] = -1i32 }
    tp = add_synth_file(bad_tar, 0usize, "dir/.wh..wh.foo", 420u32, pay, 0usize, 4u64)
    tp = finish_tar_archive(bad_tar, tp) as usize
    let rc17: i32 = apply_tar_layer(bad_tar, 0usize, tp, 0usize, e_state, e_layer, e_type, e_mode, e_size, e_data_off, e_path_off, e_path_len, e_link_off, e_link_len, e_hash, ecnt, hts, pa, pap, la, lap, l_raw, l_shad, l_wh, st)
    if !selftest_expect_err("invalid_whiteout_reserved", rc17, ERR_INVALID_WHITEOUT, dig, pass) { return 1i32 }

    // Case 18: Bad tar checksum
    ecnt[0usize] = 0usize; pap[0usize] = 0usize; lap[0usize] = 0usize
    for hi in 0usize..HT_CAP { hts[hi] = -1i32 }
    tp = add_synth_file(bad_tar, 0usize, "ok.txt", 420u32, pay, 16usize, 5u64)
    tp = finish_tar_archive(bad_tar, tp) as usize
    bad_tar[0usize] = bad_tar[0usize] ^ 1u8
    let rc18: i32 = apply_tar_layer(bad_tar, 0usize, tp, 0usize, e_state, e_layer, e_type, e_mode, e_size, e_data_off, e_path_off, e_path_len, e_link_off, e_link_len, e_hash, ecnt, hts, pa, pap, la, lap, l_raw, l_shad, l_wh, st)
    if !selftest_expect_err("bad_tar_checksum", rc18, ERR_TAR_CHECKSUM, dig, pass) { return 1i32 }

    // Case 19: Bad tar ustar magic
    bad_tar[0usize] = bad_tar[0usize] ^ 1u8
    bad_tar[257usize] = 88u8
    let rc19: i32 = apply_tar_layer(bad_tar, 0usize, tp, 0usize, e_state, e_layer, e_type, e_mode, e_size, e_data_off, e_path_off, e_path_len, e_link_off, e_link_len, e_hash, ecnt, hts, pa, pap, la, lap, l_raw, l_shad, l_wh, st)
    if !selftest_expect_err("bad_tar_magic", rc19, ERR_TAR_MAGIC, dig, pass) { return 1i32 }

    // Case 20: Truncated tar (not multiple of 512 / < 1024)
    let rc20: i32 = apply_tar_layer(bad_tar, 0usize, 700usize, 0usize, e_state, e_layer, e_type, e_mode, e_size, e_data_off, e_path_off, e_path_len, e_link_off, e_link_len, e_hash, ecnt, hts, pa, pap, la, lap, l_raw, l_shad, l_wh, st)
    if !selftest_expect_err("truncated_tar", rc20, ERR_TAR_TRUNCATED, dig, pass) { return 1i32 }

    stdout_esc(color, "[38;2;34;211;238m")
    stdout_str("SELFTEST PASS")
    stdout_esc(color, "[0m")
    stdout_str(" cases="); stdout_u64(pass[0usize]); stdout_str("/20")
    stdout_str(" digest="); stdout_hex64(dig[0usize])
    stdout_str("\n")
    OK
  }
}

// ============================================================================
// 12. Pure-Phase 1600x900 RGBA8 DEFLATE Phase Quantum PNG Renderer
// ============================================================================

fn png_crc_init(tbl: &mut [u32]) -> () {
  if tbl.len() < 256usize { return }
  let mut i: usize = 0usize
  while i < 256usize {
    let mut c: u32 = i as u32
    let mut k: usize = 0usize
    while k < 8usize {
      if (c & 1u32) != 0u32 { c = 0xedb88320u32 ^ (c >> 1u32) } else { c = c >> 1u32 }
      k = k + 1usize
    }
    tbl[i] = c
    i = i + 1usize
  }
}

fn png_crc_range(tbl: &[u32], buf: &[u8], s: usize, e: usize) -> u32 {
  let mut c: u32 = 0xffffffffu32
  let mut i: usize = s
  while i < e {
    c = tbl[((c ^ (buf[i] as u32)) & 255u32) as usize] ^ (c >> 8u32)
    i = i + 1usize
  }
  c ^ 0xffffffffu32
}

fn png_adler32(buf: &[u8], len: usize) -> u32 {
  let mut s1: u32 = 1u32
  let mut s2: u32 = 0u32
  let mut i: usize = 0usize
  while i < len {
    s1 = (s1 + (buf[i] as u32)) % 65521u32
    s2 = (s2 + s1) % 65521u32
    i = i + 1usize
  }
  (s2 << 16u32) | s1
}

fn bw_put_lsb(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], val: u32, cnt: u32) -> ()
  requires pos.len >= 1 && acc.len >= 1 && nbits.len >= 1
{
  let mut a: u64 = acc[0usize] | ((val as u64) << (nbits[0usize] as u64))
  let mut nb: u32 = nbits[0usize] + cnt
  let mut p: usize = pos[0usize]
  while nb >= 8u32 {
    out[p] = (a & 255u64) as u8
    p = p + 1usize
    a = (a >> 8u64)
    nb = nb - 8u32
  }
  acc[0usize] = a
  nbits[0usize] = nb
  pos[0usize] = p
}

fn bw_put_msb(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], code: u32, cnt: u32) -> ()
  requires pos.len >= 1 && acc.len >= 1 && nbits.len >= 1
{
  let mut rev: u32 = 0u32
  let mut i: u32 = 0u32
  while i < cnt {
    rev = (rev << 1u32) | ((code >> i) & 1u32)
    i = i + 1u32
  }
  bw_put_lsb(out, pos, acc, nbits, rev, cnt)
}

fn deflate_lit(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], sym: u32) -> ()
  requires pos.len >= 1 && acc.len >= 1 && nbits.len >= 1
{
  if sym <= 143u32 { bw_put_msb(out, pos, acc, nbits, 48u32 + sym, 8u32) }
  else if sym <= 255u32 { bw_put_msb(out, pos, acc, nbits, 400u32 + (sym - 144u32), 9u32) }
  else if sym <= 279u32 { bw_put_msb(out, pos, acc, nbits, sym - 256u32, 7u32) }
  else { bw_put_msb(out, pos, acc, nbits, 192u32 + (sym - 280u32), 8u32) }
}

fn deflate_match(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], mlen: usize, dist: usize) -> ()
  requires pos.len >= 1 && acc.len >= 1 && nbits.len >= 1
{
  let len_base = [3usize,4usize,5usize,6usize,7usize,8usize,9usize,10usize,11usize,13usize,15usize,17usize,19usize,23usize,27usize,31usize,35usize,43usize,51usize,59usize,67usize,83usize,99usize,115usize,131usize,163usize,195usize,227usize,258usize]
  let len_eb   = [0u32,0u32,0u32,0u32,0u32,0u32,0u32,0u32,1u32,1u32,1u32,1u32,2u32,2u32,2u32,2u32,3u32,3u32,3u32,3u32,4u32,4u32,4u32,4u32,5u32,5u32,5u32,5u32,0u32]
  let mut li: usize = 28usize
  for k in 0usize..28usize { if mlen < len_base[k + 1usize] { li = k; break } }
  deflate_lit(out, pos, acc, nbits, 257u32 + (li as u32))
  if len_eb[li] > 0u32 { bw_put_lsb(out, pos, acc, nbits, (mlen - len_base[li]) as u32, len_eb[li]) }

  let dst_base = [1usize,2usize,3usize,4usize,5usize,7usize,9usize,13usize,17usize,25usize,33usize,49usize,65usize,97usize,129usize,193usize,257usize,385usize,513usize,769usize,1025usize,1537usize,2049usize,3073usize,4097usize,6145usize,8193usize,12289usize,16385usize,24577usize]
  let dst_eb   = [0u32,0u32,0u32,0u32,1u32,1u32,2u32,2u32,3u32,3u32,4u32,4u32,5u32,5u32,6u32,6u32,7u32,7u32,8u32,8u32,9u32,9u32,10u32,10u32,11u32,11u32,12u32,12u32,13u32,13u32]
  let mut di: usize = 29usize
  for k in 0usize..29usize { if dist < dst_base[k + 1usize] { di = k; break } }
  bw_put_msb(out, pos, acc, nbits, di as u32, 5u32)
  if dst_eb[di] > 0u32 { bw_put_lsb(out, pos, acc, nbits, (dist - dst_base[di]) as u32, dst_eb[di]) }
}

fn lz_h3(b0: u8, b1: u8, b2: u8) -> usize {
  let h: u32 = ((b0 as u32) * 131u32) ^ ((b1 as u32) * 31u32) ^ (b2 as u32)
  (((wrapping_mul(h, 2654435761u32)) >> 17u32) & 32767u32) as usize
}

fn encode_png_rgba8(rgba: &[u8], w: usize, h: usize, out: &mut [u8]) -> i64 {
  let row_b: usize = w * 4usize
  let row_r: usize = 1usize + row_b
  let raw_len: usize = row_r * h
  if out.len() < raw_len + 65536usize { return -1i64 }
  region pr {
    let mut crc_tbl = alloc<u32>(256usize) in pr
    png_crc_init(crc_tbl)
    let mut fbuf = alloc<u8>(raw_len) in pr
    for y in 0usize..h {
      let sr: usize = y * row_b
      let dr: usize = y * row_r
      if dr < fbuf.len() { fbuf[dr] = 1u8 }
      for bx in 0usize..row_b {
        let sidx: usize = sr + bx
        let mut cur: i32 = 0i32
        if sidx < rgba.len() { cur = rgba[sidx] as i32 }
        let mut lf: i32 = 0i32
        if bx >= 4usize {
          let lidx: usize = sidx - 4usize
          if lidx < rgba.len() { lf = rgba[lidx] as i32 }
        }
        let didx: usize = dr + 1usize + bx
        if didx < fbuf.len() { fbuf[didx] = ((cur - lf) & 255i32) as u8 }
      }
    }
    let adler: u32 = png_adler32(fbuf, raw_len)

    if out.len() < 64usize { return -1i64 }
    out[0usize] = 137u8; out[1usize] = 80u8; out[2usize] = 78u8; out[3usize] = 71u8
    out[4usize] = 13u8; out[5usize] = 10u8; out[6usize] = 26u8; out[7usize] = 10u8
    let mut p: usize = 8usize
    write_u32_be(out, p, 13u32); p = p + 4usize
    let ihdr_s: usize = p
    p = buf_push_str(out, p, "IHDR")
    write_u32_be(out, p, w as u32); p = p + 4usize
    write_u32_be(out, p, h as u32); p = p + 4usize
    let p1: usize = p + 1usize
    let p2: usize = p + 2usize
    let p3: usize = p + 3usize
    let p4: usize = p + 4usize
    if p < out.len() { out[p] = 8u8 }
    if p1 < out.len() { out[p1] = 6u8 }
    if p2 < out.len() { out[p2] = 0u8 }
    if p3 < out.len() { out[p3] = 0u8 }
    if p4 < out.len() { out[p4] = 0u8 }
    p = p + 5usize
    write_u32_be(out, p, png_crc_range(crc_tbl, out, ihdr_s, p)); p = p + 4usize

    let idat_len_pos: usize = p; p = p + 4usize
    let idat_crc_s: usize = p
    p = buf_push_str(out, p, "IDAT")
    let zlib_s: usize = p
    let z1: usize = p + 1usize
    if p < out.len() { out[p] = 120u8 }
    if z1 < out.len() { out[z1] = 1u8 }
    p = p + 2usize

    let mut pos = alloc<usize>(2usize) in pr; pos[0usize] = p
    let mut acc = alloc<u64>(2usize) in pr; acc[0usize] = 0u64
    let mut nbits = alloc<u32>(2usize) in pr; nbits[0usize] = 0u32
    bw_put_lsb(out, pos, acc, nbits, 1u32, 1u32) // BFINAL=1
    bw_put_lsb(out, pos, acc, nbits, 1u32, 2u32) // BTYPE=01 (fixed Huffman)

    let mut head = alloc<i32>(32768usize) in pr
    let mut prev = alloc<i32>(32768usize) in pr
    for hi in 0usize..32768usize { head[hi] = -1i32; prev[hi] = -1i32 }

    let mut i: usize = 0usize
    while i < raw_len {
      let mut best_len: usize = 0usize
      let mut best_dist: usize = 0usize
      if i + 2usize < raw_len {
        let i1: usize = i + 1usize
        let i2: usize = i + 2usize
        if i2 < fbuf.len() {
          if i1 < fbuf.len() {
            if i < fbuf.len() {
              let hh: usize = lz_h3(fbuf[i], fbuf[i1], fbuf[i2])
              if hh < head.len() {
                let mut cand: i32 = head[hh]
                prev[i & 32767usize] = cand
                head[hh] = i as i32
                let mut max_m: usize = raw_len - i
                if max_m > 258usize { max_m = 258usize }
                let mut probes: usize = 0usize
                while cand >= 0i32 && probes < 8usize {
                  let cpos: usize = cand as usize
                  let dist: usize = i - cpos
                  if dist == 0usize || dist > 32768usize { break }
                  let c1: usize = cpos + 1usize
                  let c2: usize = cpos + 2usize
                  if c2 < fbuf.len() {
                    if c1 < fbuf.len() {
                      if cpos < fbuf.len() {
                        if fbuf[cpos] == fbuf[i] && fbuf[c1] == fbuf[i1] && fbuf[c2] == fbuf[i2] {
                          let mut ml: usize = 3usize
                          while ml < max_m {
                            let ca: usize = cpos + ml
                            let ia: usize = i + ml
                            if ca >= fbuf.len() { break }
                            if ia >= fbuf.len() { break }
                            if fbuf[ca] != fbuf[ia] { break }
                            ml = ml + 1usize
                          }
                          if ml > best_len { best_len = ml; best_dist = dist }
                        }
                      }
                    }
                  }
                  cand = prev[cpos & 32767usize]
                  probes = probes + 1usize
                }
              }
            }
          }
        }
      }
      if best_len >= 3usize {
        deflate_match(out, pos, acc, nbits, best_len, best_dist)
        let mut skip_end: usize = i + best_len
        if best_len > 12usize { skip_end = i + 12usize }
        let mut k: usize = i + 1usize
        while k < skip_end && k + 2usize < raw_len {
          let k1: usize = k + 1usize
          let k2: usize = k + 2usize
          if k2 >= fbuf.len() { break }
          if k1 >= fbuf.len() { break }
          if k >= fbuf.len() { break }
          let kh: usize = lz_h3(fbuf[k], fbuf[k1], fbuf[k2])
          if kh < head.len() {
            prev[k & 32767usize] = head[kh]; head[kh] = k as i32
          }
          k = k + 1usize
        }
        i = i + best_len
      } else {
        deflate_lit(out, pos, acc, nbits, fbuf[i] as u32)
        i = i + 1usize
      }
    }

    deflate_lit(out, pos, acc, nbits, 256u32)
    if nbits[0usize] > 0u32 {
      let fp: usize = pos[0usize]
      if fp < out.len() { out[fp] = (acc[0usize] & 255u64) as u8 }
      pos[0usize] = fp + 1usize
    }
    p = pos[0usize]
    write_u32_be(out, p, adler); p = p + 4usize
    write_u32_be(out, idat_len_pos, (p - zlib_s) as u32)
    write_u32_be(out, p, png_crc_range(crc_tbl, out, idat_crc_s, p)); p = p + 4usize

    write_u32_be(out, p, 0u32); p = p + 4usize
    let iend_s: usize = p
    p = buf_push_str(out, p, "IEND")
    write_u32_be(out, p, png_crc_range(crc_tbl, out, iend_s, p)); p = p + 4usize
    p as i64
  }
}

fn blend_px(img: &mut [u8], w: usize, h: usize, x: i32, y: i32, r: u8, g: u8, b: u8, a: u8) -> () {
  if x < 0i32 || y < 0i32 { return }
  let ux: usize = x as usize; let uy: usize = y as usize
  if ux >= w || uy >= h { return }
  let idx: usize = (uy * w + ux) * 4usize
  let i1: usize = idx + 1usize
  let i2: usize = idx + 2usize
  let i3: usize = idx + 3usize
  if i3 >= img.len() { return }
  if i2 >= img.len() { return }
  if i1 >= img.len() { return }
  if idx >= img.len() { return }
  if a == 255u8 {
    img[idx] = r; img[i1] = g; img[i2] = b; img[i3] = 255u8
    return
  }
  let af: u32 = a as u32; let inv: u32 = 255u32 - af
  img[idx] = (((r as u32) * af + (img[idx] as u32) * inv) / 255u32) as u8
  img[i1] = (((g as u32) * af + (img[i1] as u32) * inv) / 255u32) as u8
  img[i2] = (((b as u32) * af + (img[i2] as u32) * inv) / 255u32) as u8
  img[i3] = 255u8
}

fn fill_rect(img: &mut [u8], w: usize, h: usize, x0: i32, y0: i32, rw: i32, rh: i32, r: u8, g: u8, b: u8, a: u8) -> () {
  if rw <= 0i32 || rh <= 0i32 { return }
  let mut y: i32 = y0
  while y < y0 + rh {
    let mut x: i32 = x0
    while x < x0 + rw {
      blend_px(img, w, h, x, y, r, g, b, a)
      x = x + 1i32
    }
    y = y + 1i32
  }
}

fn draw_box(img: &mut [u8], w: usize, h: usize, x0: i32, y0: i32, rw: i32, rh: i32, br: u8, bg: u8, bb: u8, ba: u8) -> () {
  fill_rect(img, w, h, x0, y0, rw, 1i32, br, bg, bb, ba)
  fill_rect(img, w, h, x0, y0 + rh - 1i32, rw, 1i32, br, bg, bb, ba)
  fill_rect(img, w, h, x0, y0, 1i32, rh, br, bg, bb, ba)
  fill_rect(img, w, h, x0 + rw - 1i32, y0, 1i32, rh, br, bg, bb, ba)
}

fn glyph_bits(ch_in: u8) -> u64 {
  let ch: u8 = if ch_in >= 97u8 && ch_in <= 122u8 { ch_in - 32u8 } else { ch_in }
  if ch == 65u8 { return 15621670449u64 } // A
  if ch == 66u8 { return 32801506878u64 } // B
  if ch == 67u8 { return 15620129326u64 } // C
  if ch == 68u8 { return 30687151708u64 } // D
  if ch == 69u8 { return 33840644639u64 } // E
  if ch == 70u8 { return 33840644624u64 } // F
  if ch == 71u8 { return 15620359726u64 } // G
  if ch == 72u8 { return 18842895921u64 } // H
  if ch == 73u8 { return 15170932878u64 } // I
  if ch == 74u8 { return 7585483340u64 } // J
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
  if ch == 48u8 { return 15623448110u64 } // 0
  if ch == 49u8 { return 4701950094u64 } // 1
  if ch == 50u8 { return 15604064799u64 } // 2
  if ch == 51u8 { return 32247317566u64 } // 3
  if ch == 52u8 { return 2359917634u64 } // 4
  if ch == 53u8 { return 33854359086u64 } // 5
  if ch == 54u8 { return 15601288750u64 } // 6
  if ch == 55u8 { return 33321787656u64 } // 7
  if ch == 56u8 { return 15621113390u64 } // 8
  if ch == 57u8 { return 15621129292u64 } // 9
  if ch == 45u8 { return 1015808u64 } // -
  if ch == 95u8 { return 31u64 } // _
  if ch == 46u8 { return 396u64 } // .
  if ch == 58u8 { return 138416256u64 } // :
  if ch == 47u8 { return 1143087376u64 } // /
  if ch == 43u8 { return 139432064u64 } // +
  if ch == 61u8 { return 32537600u64 } // =
  if ch == 44u8 { return 4232u64 } // ,
  if ch == 37u8 { return 27718197619u64 } // %
  if ch == 40u8 { return 2290360450u64 } // (
  if ch == 41u8 { return 8726317192u64 } // )
  if ch == 91u8 { return 15309480206u64 } // [
  if ch == 93u8 { return 15101659214u64 } // ]
  if ch == 124u8 { return 4433514628u64 } // |
  if ch == 38u8 { return 13510137421u64 } // &
  if ch == 62u8 { return 17452568848u64 } // >
  0u64
}

fn draw_char(img: &mut [u8], w: usize, h: usize, x0: i32, y0: i32, ch: u8, scale: i32, r: u8, g: u8, b: u8) -> () {
  let bits: u64 = glyph_bits(ch)
  if bits == 0u64 { return }
  let mut row: i32 = 0i32
  while row < 7i32 {
    let mut col: i32 = 0i32
    while col < 5i32 {
      let sh: u64 = ((6i32 - row) * 5i32 + (4i32 - col)) as u64
      if ((bits >> sh) & 1u64) != 0u64 {
        fill_rect(img, w, h, x0 + col * scale, y0 + row * scale, scale, scale, r, g, b, 255u8)
      }
      col = col + 1i32
    }
    row = row + 1i32
  }
}

fn draw_text(img: &mut [u8], w: usize, h: usize, x0: i32, y0: i32, s: str, scale: i32, r: u8, g: u8, b: u8) -> () {
  let n: usize = s.len()
  let step: i32 = 6i32 * scale
  let mut i: usize = 0usize
  while i < n {
    draw_char(img, w, h, x0 + (i as i32) * step, y0, str_byte(s, i), scale, r, g, b)
    i = i + 1usize
  }
}

fn draw_text_buf(img: &mut [u8], w: usize, h: usize, x0: i32, y0: i32, buf: &[u8], len: usize, scale: i32, r: u8, g: u8, b: u8) -> () {
  let step: i32 = 6i32 * scale
  let mut i: usize = 0usize
  while i < len {
    draw_char(img, w, h, x0 + (i as i32) * step, y0, buf[i], scale, r, g, b)
    i = i + 1usize
  }
}

fn draw_card(
  img: &mut [u8], w: usize, h: usize,
  x0: i32, y0: i32, rw: i32, rh: i32,
  br: u8, bg: u8, bb: u8, ba: u8
) -> () {
  fill_rect(img, w, h, x0, y0, rw, rh, 13u8, 19u8, 38u8, 235u8)
  draw_box(img, w, h, x0, y0, rw, rh, br, bg, bb, ba)
}

fn draw_num_label(
  img: &mut [u8], w: usize, h: usize,
  tb: &mut [u8], x0: i32, y0: i32,
  pref: str, val: u64, suf: str,
  r: u8, g: u8, b: u8
) -> () {
  let mut n: usize = 0usize
  if pref.len() > 0usize { n = buf_push_str(tb, n, pref) }
  n = n + write_u64_dec(tb, n, val)
  if suf.len() > 0usize { n = buf_push_str(tb, n, suf) }
  draw_text_buf(img, w, h, x0, y0, tb, n, 2i32, r, g, b)
}

fn render_quantum_png(out_path_z: &[u8], color: bool, k256: &[u32]) -> i32 {
  if k256.len() < 64usize { return ERR_IO }
  region rr {
    // Run LIVE 6-layer OCI image analysis + squash (scale=16 -> ~520 KiB realistic image)
    let mut idx_buf = alloc<u8>(4096usize) in rr
    let mut man_buf = alloc<u8>(4096usize) in rr
    let mut cfg_buf = alloc<u8>(4096usize) in rr
    let mut idx_len = alloc<usize>(2usize) in rr
    let mut man_len = alloc<usize>(2usize) in rr
    let mut cfg_len = alloc<usize>(2usize) in rr
    let mut layers = alloc<u8>(1048576usize) in rr
    let mut l_offs = alloc<usize>(MAX_LAYERS) in rr
    let mut l_lens = alloc<usize>(MAX_LAYERS) in rr
    let mut sq_tar = alloc<u8>(1048576usize) in rr
    let mut sq_sha = alloc<u8>(32usize) in rr
    let mut l_raw = alloc<u64>(MAX_LAYERS) in rr
    let mut l_shad = alloc<u64>(MAX_LAYERS) in rr
    let mut l_wh = alloc<u64>(MAX_LAYERS) in rr
    let mut res = alloc<u64>(16usize) in rr
    let mut empty_os = alloc<u8>(4usize) in rr
    let mut empty_arch = alloc<u8>(4usize) in rr

    synth_oci_image(7u64, 16usize, k256, idx_buf, idx_len, man_buf, man_len, cfg_buf, cfg_len, layers, l_offs, l_lens)
    let rc: i32 = process_oci_mem(
      idx_buf, 0usize, idx_len[0usize], man_buf, 0usize, man_len[0usize], cfg_buf, 0usize, cfg_len[0usize],
      layers, l_offs, l_lens, 6usize, empty_os, 0usize, empty_arch, 0usize,
      k256, true, sq_tar, sq_sha, l_raw, l_shad, l_wh, res
    )
    if rc != OK { return rc }

    let w: usize = 1600usize
    let h: usize = 900usize
    let mut img = alloc<u8>(w * h * 4usize) in rr

    // Deep Phase Quantum void background (#070913) with subtle radial cobalt/violet glow
    for y in 0usize..h {
      let mut x: usize = 0usize
      while x < w {
        let idx: usize = (y * w + x) * 4usize
        let gx: i32 = (x as i32) - 320i32
        let gy: i32 = (y as i32) - 180i32
        let d2: i32 = (gx * gx + gy * gy) / 6000i32
        let glow: i32 = if d2 < 24i32 { 24i32 - d2 } else { 0i32 }
        img[idx] = (7i32 + glow / 3i32) as u8
        img[idx + 1usize] = (9i32 + glow / 2i32) as u8
        img[idx + 2usize] = (19i32 + glow) as u8
        img[idx + 3usize] = 255u8
        x = x + 1usize
      }
    }

    // Subtle background grid lines
    let mut gx: i32 = 40i32
    while gx < 1600i32 {
      fill_rect(img, w, h, gx, 0i32, 1i32, 900i32, 37u8, 99u8, 235u8, 18u8)
      gx = gx + 80i32
    }
    let mut gy: i32 = 40i32
    while gy < 900i32 {
      fill_rect(img, w, h, 0i32, gy, 1600i32, 1i32, 124u8, 58u8, 237u8, 16u8)
      gy = gy + 80i32
    }

    // Header bar
    draw_card(img, w, h, 36i32, 26i32, 1528i32, 84i32, 56u8, 189u8, 248u8, 160u8)
    fill_rect(img, w, h, 36i32, 26i32, 8i32, 84i32, 34u8, 211u8, 238u8, 255u8)
    draw_text(img, w, h, 62i32, 42i32, "PHASE_OCI // OCI V1.1 CONTAINER LAYER BLOAT & SQUASH ANALYZER", 3i32, 241u8, 245u8, 249u8)
    draw_text(img, w, h, 62i32, 76i32, "PURE SAFE PHASE | ZERO UNSAFE | SHA-256 VERIFIED | OVERLAYFS .WH. + .WH..WH..OPQ RESOLVER", 2i32, 56u8, 189u8, 248u8)

    // Left Top Card: Stacked Layer Composition Bars (L0..L5)
    draw_card(img, w, h, 36i32, 130i32, 800i32, 430i32, 37u8, 99u8, 235u8, 180u8)
    draw_text(img, w, h, 58i32, 150i32, "STACKED LAYER COMPOSITION (LIVE VS SHADOWED VS WHITEOUT BLOAT)", 2i32, 56u8, 189u8, 248u8)

    // Legend
    fill_rect(img, w, h, 58i32, 182i32, 16i32, 14i32, 34u8, 211u8, 238u8, 255u8)
    draw_text(img, w, h, 82i32, 182i32, "LIVE EFFECTIVE", 2i32, 226u8, 232u8, 240u8)
    fill_rect(img, w, h, 276i32, 182i32, 16i32, 14i32, 124u8, 58u8, 237u8, 255u8)
    draw_text(img, w, h, 300i32, 182i32, "SHADOWED OVERWRITE", 2i32, 226u8, 232u8, 240u8)
    fill_rect(img, w, h, 542i32, 182i32, 16i32, 14i32, 168u8, 85u8, 247u8, 255u8)
    draw_text(img, w, h, 566i32, 182i32, ".WH. WHITEOUT BLOAT", 2i32, 226u8, 232u8, 240u8)

    let mut max_lr: u64 = 1u64
    for li in 0usize..6usize { if l_raw[li] > max_lr { max_lr = l_raw[li] } }
    let mut tb = alloc<u8>(128usize) in rr

    let mut li: usize = 0usize
    while li < 6usize {
      let row_y: i32 = 222i32 + (li as i32) * 52i32
      let lname: str = if li == 0usize { "L0 BASE-OS" }
        else if li == 1usize { "L1 PKG-CACHE" }
        else if li == 2usize { "L2 TOOLCHAIN" }
        else if li == 3usize { "L3 APP-BUILD" }
        else if li == 4usize { "L4 .WH. CLEAN" }
        else { "L5 PROD-CONF" }
      draw_text(img, w, h, 58i32, row_y + 8i32, lname, 2i32, 226u8, 232u8, 240u8)

      let bx0: i32 = 236i32
      let bar_max: i32 = 440i32
      fill_rect(img, w, h, bx0, row_y, bar_max, 30i32, 19u8, 28u8, 54u8, 255u8)
      draw_box(img, w, h, bx0, row_y, bar_max, 30i32, 37u8, 99u8, 235u8, 110u8)

      let lr: u64 = l_raw[li]
      let ls: u64 = l_shad[li]
      let lw: u64 = l_wh[li]
      let ll: u64 = if lr > ls + lw { lr - ls - lw } else { 0u64 }

      let wl: i32 = ((ll * (bar_max as u64)) / max_lr) as i32
      let ws: i32 = ((ls * (bar_max as u64)) / max_lr) as i32
      let ww: i32 = ((lw * (bar_max as u64)) / max_lr) as i32

      if wl > 0i32 { fill_rect(img, w, h, bx0, row_y + 2i32, wl, 26i32, 34u8, 211u8, 238u8, 255u8) }
      if ws > 0i32 { fill_rect(img, w, h, bx0 + wl, row_y + 2i32, ws, 26i32, 124u8, 58u8, 237u8, 255u8) }
      if ww > 0i32 { fill_rect(img, w, h, bx0 + wl + ws, row_y + 2i32, ww, 26i32, 168u8, 85u8, 247u8, 255u8) }

      let mut tl: usize = 0usize
      tl = tl + write_u64_dec(tb, tl, lr / 1024u64)
      tl = buf_push_str(tb, tl, " KIB")
      if li == 4usize { tl = buf_push_str(tb, 0usize, "4 .WH. OPS") }
      draw_text_buf(img, w, h, 692i32, row_y + 8i32, tb, tl, 2i32, 148u8, 163u8, 184u8)
      li = li + 1usize
    }

    // Right Top Card: Wasted-Byte Waterfall & Bloat Breakdown
    draw_card(img, w, h, 856i32, 130i32, 708i32, 430i32, 124u8, 58u8, 237u8, 180u8)
    draw_text(img, w, h, 878i32, 150i32, "WASTED-BYTE WATERFALL: RAW -> OVERWRITES -> .WH. -> LIVE", 2i32, 168u8, 85u8, 247u8)

    let total_raw: u64 = res[2usize]
    let live_b: u64 = res[3usize]
    let shad_b: u64 = res[4usize]
    let wh_b: u64 = res[5usize]
    let wf_y_base: i32 = 490i32
    let wf_max_h: i32 = 260i32

    // 4 waterfall columns: RAW TOTAL, -SHADOWED, -WHITEOUT, =EFFECTIVE LIVE
    let h_raw: i32 = wf_max_h
    let h_shad: i32 = if total_raw > 0u64 { ((shad_b * (wf_max_h as u64)) / total_raw) as i32 } else { 0i32 }
    let h_wh: i32 = if total_raw > 0u64 { ((wh_b * (wf_max_h as u64)) / total_raw) as i32 } else { 0i32 }
    let h_live: i32 = if total_raw > 0u64 { ((live_b * (wf_max_h as u64)) / total_raw) as i32 } else { 0i32 }

    // Baseline axis
    fill_rect(img, w, h, 886i32, wf_y_base, 648i32, 2i32, 56u8, 189u8, 248u8, 140u8)

    // Col 0: Raw Total (#2563eb)
    fill_rect(img, w, h, 906i32, wf_y_base - h_raw, 120i32, h_raw, 37u8, 99u8, 235u8, 255u8)
    draw_box(img, w, h, 906i32, wf_y_base - h_raw, 120i32, h_raw, 56u8, 189u8, 248u8, 220u8)
    draw_text(img, w, h, 916i32, wf_y_base + 12i32, "RAW TOTAL", 2i32, 226u8, 232u8, 240u8)
    draw_num_label(img, w, h, tb, 922i32, wf_y_base - h_raw - 22i32, "", total_raw / 1024u64, " KIB", 56u8, 189u8, 248u8)

    // Col 1: -Shadowed (#7c3aed) hanging from top
    let y_shad_top: i32 = wf_y_base - h_raw
    fill_rect(img, w, h, 1066i32, y_shad_top, 120i32, h_shad, 124u8, 58u8, 237u8, 255u8)
    draw_text(img, w, h, 1072i32, wf_y_base + 12i32, "-SHADOWED", 2i32, 226u8, 232u8, 240u8)
    draw_num_label(img, w, h, tb, 1086i32, y_shad_top - 22i32, "-", shad_b / 1024u64, "K", 168u8, 85u8, 247u8)

    // Col 2: -Whiteout (#a855f7) stepping down from shadowed bottom
    let y_wh_top: i32 = y_shad_top + h_shad
    fill_rect(img, w, h, 1226i32, y_wh_top, 120i32, h_wh, 168u8, 85u8, 247u8, 255u8)
    draw_text(img, w, h, 1232i32, wf_y_base + 12i32, "-WHITEOUT", 2i32, 226u8, 232u8, 240u8)
    draw_num_label(img, w, h, tb, 1246i32, y_wh_top - 22i32, "-", wh_b / 1024u64, "K", 168u8, 85u8, 247u8)

    // Col 3: =Live Effective (#22d3ee)
    fill_rect(img, w, h, 1386i32, wf_y_base - h_live, 120i32, h_live, 34u8, 211u8, 238u8, 255u8)
    draw_box(img, w, h, 1386i32, wf_y_base - h_live, 120i32, h_live, 241u8, 245u8, 249u8, 220u8)
    draw_text(img, w, h, 1396i32, wf_y_base + 12i32, "LIVE TREE", 2i32, 34u8, 211u8, 238u8)
    draw_num_label(img, w, h, tb, 1402i32, wf_y_base - h_live - 22i32, "", live_b / 1024u64, " KIB", 34u8, 211u8, 238u8)

    // Bottom Card: Before vs After Squash Savings + Verified Telemetry
    draw_card(img, w, h, 36i32, 580i32, 1528i32, 290i32, 34u8, 211u8, 238u8, 170u8)
    draw_text(img, w, h, 58i32, 600i32, "BEFORE VS AFTER LAYER-BLOAT SQUASH (USTAR + PAX + SHA-256 VERIFIED)", 2i32, 34u8, 211u8, 238u8)

    let raw_tar: u64 = res[1usize]
    let sq_tar_b: u64 = res[11usize]
    let reclaimed: u64 = if raw_tar > sq_tar_b { raw_tar - sq_tar_b } else { 0u64 }
    let save_pct: u64 = if raw_tar > 0u64 { (reclaimed * 100u64) / raw_tar } else { 0u64 }

    // Before bar
    draw_text(img, w, h, 58i32, 646i32, "BEFORE (6 LAYERS)", 2i32, 226u8, 232u8, 240u8)
    fill_rect(img, w, h, 310i32, 638i32, 920i32, 36i32, 37u8, 99u8, 235u8, 255u8)
    draw_num_label(img, w, h, tb, 1252i32, 648i32, "", raw_tar / 1024u64, " KIB TAR", 56u8, 189u8, 248u8)

    // After bar
    let after_w: i32 = if raw_tar > 0u64 { ((sq_tar_b * 920u64) / raw_tar) as i32 } else { 10i32 }
    draw_text(img, w, h, 58i32, 704i32, "AFTER  (1 LAYER)", 2i32, 34u8, 211u8, 238u8)
    fill_rect(img, w, h, 310i32, 696i32, 920i32, 36i32, 19u8, 28u8, 54u8, 255u8)
    fill_rect(img, w, h, 310i32, 696i32, after_w, 36i32, 34u8, 211u8, 238u8, 255u8)
    fill_rect(img, w, h, 310i32 + after_w, 696i32, 920i32 - after_w, 36i32, 168u8, 85u8, 247u8, 80u8)
    let mut b2: usize = write_u64_dec(tb, 0usize, sq_tar_b / 1024u64)
    b2 = buf_push_str(tb, b2, " KIB (-")
    b2 = b2 + write_u64_dec(tb, b2, save_pct)
    b2 = buf_push_str(tb, b2, "%)")
    draw_text_buf(img, w, h, 1252i32, 706i32, tb, b2, 2i32, 34u8, 211u8, 238u8)

    // Telemetry strip at bottom
    let mut s1: usize = buf_push_str(tb, 0usize, "RECLAIMED: ")
    s1 = s1 + write_u64_dec(tb, s1, reclaimed / 1024u64)
    s1 = buf_push_str(tb, s1, " KIB  |  SHADOWED OPS: ")
    s1 = s1 + write_u64_dec(tb, s1, res[8usize])
    s1 = buf_push_str(tb, s1, "  |  WHITEOUT OPS: ")
    s1 = s1 + write_u64_dec(tb, s1, res[9usize])
    s1 = buf_push_str(tb, s1, "  |  LIVE FILES: ")
    s1 = s1 + write_u64_dec(tb, s1, res[6usize])
    draw_text_buf(img, w, h, 58i32, 768i32, tb, s1, 2i32, 241u8, 245u8, 249u8)

    let mut s2: usize = buf_push_str(tb, 0usize, "SQUASHED LAYER SHA256: ")
    bytes_to_hex(sq_sha, 0usize, 16usize, tb, s2); s2 = s2 + 32usize
    s2 = buf_push_str(tb, s2, "...  |  TREE DIGEST: ")
    write_hex64(tb, s2, res[10usize]); s2 = s2 + 16usize
    draw_text_buf(img, w, h, 58i32, 814i32, tb, s2, 2i32, 148u8, 163u8, 184u8)

    let mut png_out = alloc<u8>(w * h * 4usize + 131072usize) in rr
    let png_len: i64 = encode_png_rgba8(img, w, h, png_out)
    if png_len <= 0i64 { return ERR_IO }
    let wrc: i32 = write_file_exact(out_path_z, png_out, png_len as usize)
    if wrc != OK { return wrc }

    stdout_esc(color, "[38;2;34;211;238m")
    stdout_str("PNG RENDERED")
    stdout_esc(color, "[0m")
    stdout_str(" 1600x900 bytes="); stdout_u64(png_len as u64)
    stdout_str(" reclaimed="); stdout_u64(reclaimed)
    stdout_str(" save_pct="); stdout_u64(save_pct); stdout_str("%")
    stdout_str(" tree_digest="); stdout_hex64(res[10usize])
    stdout_str("\n")
    OK
  }
}

// ============================================================================
// 13. Matched-Core Benchmark (128+ Unique 6-Layer OCI Images, 64+ MiB, 1c & 15c)
// ============================================================================

// Process a range [s..e) of OCI images reusing one scratch buffer per worker thread.
// Folds per-image 64-bit digests via commutative sum + xor so chunking by 1 or 15 gives
// exact bit-identical 6-mode digest!
fn bench_oci_range(
  start_i: usize, end_i: usize,
  idx_pool: &[u8], idx_lens: &[usize],
  man_pool: &[u8], man_lens: &[usize],
  cfg_pool: &[u8], cfg_lens: &[usize],
  layers_pool: &[u8], l_offs_pool: &[usize], l_lens_pool: &[usize],
  layer_stride: usize,
  k256: &[u32],
  r5: &mut [u64] // [0]=dig_sum, [1]=dig_xor, [2]=raw, [3]=live, [4]=recl
) -> i32
  requires k256.len >= 64 && r5.len >= 5
{
  region wr {
    let mut sq_tar = alloc<u8>(655360usize) in wr
    let mut sq_sha = alloc<u8>(32usize) in wr
    let mut l_raw = alloc<u64>(MAX_LAYERS) in wr
    let mut l_shad = alloc<u64>(MAX_LAYERS) in wr
    let mut l_wh = alloc<u64>(MAX_LAYERS) in wr
    let mut res = alloc<u64>(16usize) in wr
    let mut empty_os = alloc<u8>(4usize) in wr
    let mut empty_arch = alloc<u8>(4usize) in wr
    let mut local_offs = alloc<usize>(MAX_LAYERS) in wr
    let mut local_lens = alloc<usize>(MAX_LAYERS) in wr
    // Reusable per-worker OCI workspace (eliminates 14 MiB of repeated zero-init!)
    let mut sc_u32 = alloc<u32>(24usize) in wr
    let mut sha_tail = alloc<u8>(64usize) in wr
    let mut got_dig = alloc<u8>(32usize) in wr
    let mut man_dig = alloc<u8>(32usize) in wr
    let mut man_sz = alloc<u64>(2usize) in wr
    let mut cfg_dig = alloc<u8>(32usize) in wr
    let mut cfg_sz = alloc<u64>(2usize) in wr
    let mut l_digs = alloc<u8>(MAX_LAYERS * 32usize) in wr
    let mut l_szs = alloc<u64>(MAX_LAYERS) in wr
    let mut l_cnt = alloc<usize>(2usize) in wr
    let mut cfg_os = alloc<u8>(64usize) in wr
    let mut cfg_os_len = alloc<usize>(2usize) in wr
    let mut cfg_arch = alloc<u8>(64usize) in wr
    let mut cfg_arch_len = alloc<usize>(2usize) in wr
    let mut e_state = alloc<u8>(MAX_ENTRIES) in wr
    let mut e_layer = alloc<u16>(MAX_ENTRIES) in wr
    let mut e_type = alloc<u8>(MAX_ENTRIES) in wr
    let mut e_mode = alloc<u32>(MAX_ENTRIES) in wr
    let mut e_size = alloc<u64>(MAX_ENTRIES) in wr
    let mut e_data_off = alloc<usize>(MAX_ENTRIES) in wr
    let mut e_path_off = alloc<usize>(MAX_ENTRIES) in wr
    let mut e_path_len = alloc<usize>(MAX_ENTRIES) in wr
    let mut e_link_off = alloc<usize>(MAX_ENTRIES) in wr
    let mut e_link_len = alloc<usize>(MAX_ENTRIES) in wr
    let mut e_hash = alloc<u64>(MAX_ENTRIES) in wr
    let mut entry_cnt = alloc<usize>(2usize) in wr
    let mut ht_slots = alloc<i32>(HT_CAP) in wr
    let mut path_arena = alloc<u8>(PATH_ARENA_CAP) in wr
    let mut path_arena_pos = alloc<usize>(2usize) in wr
    let mut link_arena = alloc<u8>(LINK_ARENA_CAP) in wr
    let mut link_arena_pos = alloc<usize>(2usize) in wr
    let mut stats = alloc<u64>(4usize) in wr
    let mut live_idx = alloc<usize>(MAX_ENTRIES) in wr

    let mut d_sum: u64 = 0u64
    let mut d_xor: u64 = 0u64
    let mut s_raw: u64 = 0u64
    let mut s_live: u64 = 0u64
    let mut s_recl: u64 = 0u64

    let mut i: usize = start_i
    while i < end_i {
      let base: usize = i * layer_stride
      for li in 0usize..6usize {
        local_offs[li] = base + l_offs_pool[i * 6usize + li]
        local_lens[li] = l_lens_pool[i * 6usize + li]
      }
      let rc: i32 = process_oci_mem_ws(
        idx_pool, i * 1024usize, idx_lens[i],
        man_pool, i * 2048usize, man_lens[i],
        cfg_pool, i * 2048usize, cfg_lens[i],
        layers_pool, local_offs, local_lens, 6usize,
        empty_os, 0usize, empty_arch, 0usize,
        k256, true, sq_tar, sq_sha,
        l_raw, l_shad, l_wh, res,
        sc_u32, sha_tail, got_dig, man_dig, man_sz, cfg_dig, cfg_sz, l_digs, l_szs, l_cnt,
        cfg_os, cfg_os_len, cfg_arch, cfg_arch_len,
        e_state, e_layer, e_type, e_mode, e_size, e_data_off, e_path_off, e_path_len,
        e_link_off, e_link_len, e_hash, entry_cnt, ht_slots,
        path_arena, path_arena_pos, link_arena, link_arena_pos, stats, live_idx
      )
      if rc != OK { return rc }
      let mut d: u64 = FNV_OFFSET
      d = fnv1a_mix_u64(d, i as u64)
      d = fnv1a_mix_u64(d, res[10usize])
      d = fnv1a_mix_u64(d, fnv1a_bytes(sq_sha, 0usize, 32usize))
      d = fnv1a_mix_u64(d, res[3usize])
      d = fnv1a_mix_u64(d, res[4usize])
      d = fnv1a_mix_u64(d, res[5usize])
      d = fnv1a_mix_u64(d, res[11usize])
      d_sum = d_sum + d
      d_xor = d_xor ^ d
      s_raw = s_raw + res[1usize]
      s_live = s_live + res[3usize]
      if res[1usize] > res[11usize] { s_recl = s_recl + (res[1usize] - res[11usize]) }
      i = i + 1usize
    }
    r5[0usize] = d_sum
    r5[1usize] = d_xor
    r5[2usize] = s_raw
    r5[3usize] = s_live
    r5[4usize] = s_recl
    OK
  }
}

fn run_bench(n_images: usize, jobs: usize, color: bool, k256: &[u32]) -> i32
  requires k256.len >= 64
{
  if n_images == 0usize || n_images > 1024usize {
    stderr_str("phase_oci: --images must be 1..1024\n")
    return 2i32
  }
  region br {
    let layer_stride: usize = 655360usize
    let mut idx_pool = alloc<u8>(n_images * 1024usize) in br
    let mut idx_lens = alloc<usize>(n_images) in br
    let mut man_pool = alloc<u8>(n_images * 2048usize) in br
    let mut man_lens = alloc<usize>(n_images) in br
    let mut cfg_pool = alloc<u8>(n_images * 2048usize) in br
    let mut cfg_lens = alloc<usize>(n_images) in br
    let mut layers_pool = alloc<u8>(n_images * layer_stride) in br
    let mut l_offs_pool = alloc<usize>(n_images * 6usize) in br
    let mut l_lens_pool = alloc<usize>(n_images * 6usize) in br

    // Deterministic corpus synthesis (outside inner timer; single hoisted scratch!)
    let mut il = alloc<usize>(2usize) in br
    let mut ml = alloc<usize>(2usize) in br
    let mut cl = alloc<usize>(2usize) in br
    let mut lo = alloc<usize>(MAX_LAYERS) in br
    let mut ll = alloc<usize>(MAX_LAYERS) in br
    for i in 0usize..n_images {
      synth_oci_image(
        i as u64, 16usize, k256,
        &mut idx_pool[(i * 1024usize)..((i + 1usize) * 1024usize)], il,
        &mut man_pool[(i * 2048usize)..((i + 1usize) * 2048usize)], ml,
        &mut cfg_pool[(i * 2048usize)..((i + 1usize) * 2048usize)], cl,
        &mut layers_pool[(i * layer_stride)..((i + 1usize) * layer_stride)], lo, ll
      )
      idx_lens[i] = il[0usize]
      man_lens[i] = ml[0usize]
      cfg_lens[i] = cl[0usize]
      for k in 0usize..6usize {
        l_offs_pool[i * 6usize + k] = lo[k]
        l_lens_pool[i * 6usize + k] = ll[k]
      }
    }

    let n_tasks: usize = if jobs <= 1usize { 1usize } else if jobs > n_images { n_images } else { jobs }
    let par_span: usize = n_tasks * 1024usize
    let cap: usize = if jobs <= 1usize { 1usize } else { par_span }
    let mut out_dsum = alloc<u64>(cap) in br
    let mut out_dxor = alloc<u64>(cap) in br
    let mut out_raw = alloc<u64>(cap) in br
    let mut out_live = alloc<u64>(cap) in br
    let mut out_recl = alloc<u64>(cap) in br
    let mut out_err = alloc<i32>(cap) in br

    let t0: u64 = now_ns()
    if jobs <= 1usize {
      let mut r5 = alloc<u64>(6usize) in br
      out_err[0usize] = bench_oci_range(
        0usize, n_images, idx_pool, idx_lens, man_pool, man_lens, cfg_pool, cfg_lens,
        layers_pool, l_offs_pool, l_lens_pool, layer_stride, k256, r5
      )
      out_dsum[0usize] = r5[0usize]; out_dxor[0usize] = r5[1usize]
      out_raw[0usize] = r5[2usize]; out_live[0usize] = r5[3usize]; out_recl[0usize] = r5[4usize]
    } else {
      par for c in 0usize..par_span {
        if (c & 1023usize) == 0usize {
          let tid: usize = c >> 10usize
          let s: usize = (tid * n_images) / n_tasks
          let e: usize = ((tid + 1usize) * n_images) / n_tasks
          region cr {
            let mut r5 = alloc<u64>(6usize) in cr
            out_err[c] = bench_oci_range(
              s, e, idx_pool, idx_lens, man_pool, man_lens, cfg_pool, cfg_lens,
              layers_pool, l_offs_pool, l_lens_pool, layer_stride, k256, r5
            )
            out_dsum[c] = r5[0usize]; out_dxor[c] = r5[1usize]
            out_raw[c] = r5[2usize]; out_live[c] = r5[3usize]; out_recl[c] = r5[4usize]
          }
        }
      }
    }
    let t1: u64 = now_ns()

    let mut tot_sum: u64 = 0u64
    let mut tot_xor: u64 = 0u64
    let mut sum_raw: u64 = 0u64
    let mut sum_live: u64 = 0u64
    let mut sum_recl: u64 = 0u64
    let mut t: usize = 0usize
    while t < n_tasks {
      let slot: usize = if jobs <= 1usize { 0usize } else { t * 1024usize }
      if out_err[slot] != OK {
        stderr_str("phase_oci bench error: ")
        stderr_str(err_name(out_err[slot]))
        stderr_str("\n")
        return 1i32
      }
      tot_sum = tot_sum + out_dsum[slot]
      tot_xor = tot_xor ^ out_dxor[slot]
      sum_raw = sum_raw + out_raw[slot]
      sum_live = sum_live + out_live[slot]
      sum_recl = sum_recl + out_recl[slot]
      t = t + 1usize
    }
    let final_dig: u64 = fnv1a_mix_u64(fnv1a_mix_u64(FNV_OFFSET, tot_sum), tot_xor)

    let dt_ns: u64 = if t1 > t0 { t1 - t0 } else { 1u64 }
    let inner_ms_x100: u64 = dt_ns / 10000u64
    let mib_s_x100: u64 = ((sum_raw * 100000u64) / 1048576u64) * 1000000u64 / dt_ns

    stdout_esc(color, "[38;2;34;211;238m")
    stdout_str("BENCH")
    stdout_esc(color, "[0m")
    stdout_str(" images="); stdout_u64(n_images as u64)
    stdout_str(" layers="); stdout_u64((n_images * 6usize) as u64)
    stdout_str(" jobs="); stdout_u64(jobs as u64)
    stdout_str(" raw_bytes="); stdout_u64(sum_raw)
    stdout_str(" live_bytes="); stdout_u64(sum_live)
    stdout_str(" reclaimed="); stdout_u64(sum_recl)
    stdout_str(" inner_ms="); stdout_fixed2(inner_ms_x100)
    stdout_str(" mib_s="); stdout_fixed2(mib_s_x100)
    stdout_str(" digest="); stdout_hex64(final_dig)
    stdout_str("\n")
    OK
  }
}

// ============================================================================
// 14. CLI Entrypoint (Fail-Closed Exit Codes: 0=OK, 1=Data/IO, 2=Bad CLI)
// ============================================================================

fn print_usage() -> () {
  stdout_str("phase_oci - Pure-Phase OCI v1.1 Container Inspector, Whiteout Resolver, Verifier & Squasher\n")
  stdout_str("Usage:\n")
  stdout_str("  phase_oci selftest [--no-color]\n")
  stdout_str("  phase_oci inspect <bundle_dir> [--platform <os>/<arch>] [--no-color]\n")
  stdout_str("  phase_oci verify-image <bundle_dir> [--platform <os>/<arch>] [--no-color]\n")
  stdout_str("  phase_oci squash <bundle_dir> <out_dir> [--platform <os>/<arch>] [--no-color]\n")
  stdout_str("  phase_oci render-png <out.png> [--no-color]\n")
  stdout_str("  phase_oci bench [--images 128] [--jobs 1|15] [--no-color]\n")
}

fn main() -> i32 {
  region mr {
    let argc_i: i64 = cli_arg_count()
    let argc: usize = if argc_i < 0i64 { 0usize } else { argc_i as usize }
    let mut color: bool = !has_no_color_env()

    let mut tmp = alloc<u8>(4096usize) in mr
    let mut cmd = alloc<u8>(64usize) in mr; let mut cmd_len: usize = 0usize
    let mut pos1 = alloc<u8>(2048usize) in mr; let mut pos1_len: usize = 0usize
    let mut pos2 = alloc<u8>(2048usize) in mr; let mut pos2_len: usize = 0usize
    let mut want_os = alloc<u8>(64usize) in mr; let mut want_os_len: usize = 0usize
    let mut want_arch = alloc<u8>(64usize) in mr; let mut want_arch_len: usize = 0usize

    let mut n_images: usize = 128usize
    let mut jobs: usize = 15usize
    let mut want_help: bool = false

    let mut ai: usize = 1usize
    while ai < argc {
      let ni: i64 = cli_arg_bytes(ai, tmp)
      let n: usize = if ni < 0i64 { 0usize } else { ni as usize }
      if arg_eq(tmp, n, "--no-color") {
        color = false
      } else if arg_eq(tmp, n, "-h") || arg_eq(tmp, n, "--help") {
        want_help = true
      } else if arg_eq(tmp, n, "--images") {
        if ai + 1usize >= argc { stderr_str("phase_oci: --images requires a value\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, tmp)
        let pv: i64 = if vn > 0i64 { parse_u64_arg(tmp, vn as usize) } else { -1i64 }
        if pv <= 0i64 || pv > 1024i64 { stderr_str("phase_oci: invalid --images\n"); return 2i32 }
        n_images = pv as usize
      } else if arg_eq(tmp, n, "--jobs") {
        if ai + 1usize >= argc { stderr_str("phase_oci: --jobs requires a value\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, tmp)
        if vn > 0i64 && arg_eq(tmp, vn as usize, "par") {
          jobs = 15usize
        } else {
          let pv: i64 = if vn > 0i64 { parse_u64_arg(tmp, vn as usize) } else { -1i64 }
          if pv <= 0i64 || pv > 64i64 { stderr_str("phase_oci: invalid --jobs\n"); return 2i32 }
          jobs = pv as usize
        }
      } else if arg_eq(tmp, n, "--platform") {
        if ai + 1usize >= argc { stderr_str("phase_oci: --platform requires <os>/<arch>\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, tmp)
        if vn <= 0i64 || (vn as usize) >= 128usize { stderr_str("phase_oci: invalid --platform\n"); return 2i32 }
        let plen: usize = vn as usize
        let mut sl: i32 = -1i32
        for k in 0usize..plen { if tmp[k] == 47u8 { sl = k as i32; break } }
        if sl <= 0i32 || (sl as usize) + 1usize >= plen { stderr_str("phase_oci: --platform must be <os>/<arch>\n"); return 2i32 }
        want_os_len = sl as usize
        for k in 0usize..want_os_len { want_os[k] = tmp[k] }
        want_arch_len = plen - want_os_len - 1usize
        for k in 0usize..want_arch_len { want_arch[k] = tmp[want_os_len + 1usize + k] }
      } else if arg_eq(tmp, n, "--render-png") {
        if ai + 1usize >= argc { stderr_str("phase_oci: --render-png requires <out.png>\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, pos1)
        if vn <= 0i64 || (vn as usize) >= 2047usize { stderr_str("phase_oci: invalid output path\n"); return 2i32 }
        pos1_len = vn as usize; pos1[pos1_len] = 0u8
        cmd_len = buf_push_str(cmd, 0usize, "render-png")
      } else if n > 0usize && tmp[0usize] == 45u8 {
        stderr_str("phase_oci: unknown flag\n")
        return 2i32
      } else if cmd_len == 0usize {
        if n >= 64usize { stderr_str("phase_oci: unknown command\n"); return 2i32 }
        for k in 0usize..n { cmd[k] = tmp[k] }
        cmd_len = n
      } else if pos1_len == 0usize {
        if n >= 2047usize { stderr_str("phase_oci: path too long\n"); return 2i32 }
        for k in 0usize..n { pos1[k] = tmp[k] }
        pos1_len = n; pos1[n] = 0u8
      } else if pos2_len == 0usize {
        if n >= 2047usize { stderr_str("phase_oci: path too long\n"); return 2i32 }
        for k in 0usize..n { pos2[k] = tmp[k] }
        pos2_len = n; pos2[n] = 0u8
      } else {
        stderr_str("phase_oci: too many positional arguments\n")
        return 2i32
      }
      ai = ai + 1usize
    }

    if want_help || cmd_len == 0usize {
      print_usage()
      return 0i32
    }

    let mut k256 = alloc<u32>(64usize) in mr

    if arg_eq(cmd, cmd_len, "selftest") {
      if pos1_len != 0usize { stderr_str("phase_oci selftest: unexpected positional arg\n"); return 2i32 }
      return run_selftest(color, k256)
    }
    if arg_eq(cmd, cmd_len, "bench") {
      if pos1_len != 0usize { stderr_str("phase_oci bench: unexpected positional arg\n"); return 2i32 }
      return run_bench(n_images, jobs, color, k256)
    }
    if arg_eq(cmd, cmd_len, "render-png") {
      if pos1_len == 0usize || pos2_len != 0usize { stderr_str("phase_oci render-png: requires <out.png>\n"); return 2i32 }
      let rc: i32 = render_quantum_png(pos1, color, k256)
      if rc != OK { stderr_str("phase_oci render-png error: "); stderr_str(err_name(rc)); stderr_str("\n"); return 1i32 }
      return 0i32
    }
    if arg_eq(cmd, cmd_len, "inspect") {
      if pos1_len == 0usize || pos2_len != 0usize { stderr_str("phase_oci inspect: requires <bundle_dir>\n"); return 2i32 }
      let rc: i32 = run_disk_oci(pos1, pos1_len, pos2, 0usize, want_os, want_os_len, want_arch, want_arch_len, 0i32, color, k256)
      if rc != OK { stderr_str("phase_oci inspect error: "); stderr_str(err_name(rc)); stderr_str("\n"); return 1i32 }
      return 0i32
    }
    if arg_eq(cmd, cmd_len, "verify-image") {
      if pos1_len == 0usize || pos2_len != 0usize { stderr_str("phase_oci verify-image: requires <bundle_dir>\n"); return 2i32 }
      let rc: i32 = run_disk_oci(pos1, pos1_len, pos2, 0usize, want_os, want_os_len, want_arch, want_arch_len, 1i32, color, k256)
      if rc != OK { stderr_str("phase_oci verify-image error: "); stderr_str(err_name(rc)); stderr_str("\n"); return 1i32 }
      return 0i32
    }
    if arg_eq(cmd, cmd_len, "squash") {
      if pos1_len == 0usize || pos2_len == 0usize { stderr_str("phase_oci squash: requires <bundle_dir> <out_dir>\n"); return 2i32 }
      let rc: i32 = run_disk_oci(pos1, pos1_len, pos2, pos2_len, want_os, want_os_len, want_arch, want_arch_len, 2i32, color, k256)
      if rc != OK { stderr_str("phase_oci squash error: "); stderr_str(err_name(rc)); stderr_str("\n"); return 1i32 }
      return 0i32
    }

    stderr_str("phase_oci: unknown command (try --help)\n")
    2i32
  }
}
