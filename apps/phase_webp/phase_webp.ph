// phase_webp.ph - Pure-Phase Memory-Safe Lossless WebP (RIFF/VP8L) Codec
// + 1600x900 Phase Quantum RGBA8 DEFLATE PNG Visualizer.
//
// Zero external image/compression libraries, 100% safe Phase, pure ASCII source.
// Implements RFC 9649 Section 3 (WebP Lossless / VP8L):
//   - RIFF WEBP / VP8L container framing (strict magic, size, pad, version 0)
//   - LSB-first 64-bit bitstream writer & fail-closed bitstream reader
//   - All 4 VP8L transforms (forward encode + inverse decode):
//       0: Predictor (all 14 modes 0..13, block size 2^size_bits, exact TR wrap)
//       1: Color Transform (cross-channel green_to_red, green_to_blue, red_to_blue)
//       2: Subtract-Green
//       3: Color-Indexing (delta palette 1..256, 1/2/4/8-bit horizontal bundling)
//   - LZ77 backward-reference matcher with 120-entry 2D spatial distance map
//   - Color Cache (bits 1..11, hash 0x1e35a7bd * argb >> (32 - bits))
//   - Meta-Prefix (multiple prefix code groups via recursive entropy image)
//   - Length-limited (<= 15-bit) canonical Huffman encoder (Simple 1/2-sym &
//     Normal RLE 16/17/18) + fast 2-level O(1) table decoder with Kraft check
//   - Pure-Phase RGBA8 DEFLATE PNG encoder + 1600x900 Phase Quantum dashboard
//   - Strict fail-closed exit codes: rc=0 ok, rc=1 codec/IO error, rc=2 CLI error

use std::env::{env_is_nonempty}
use std::fs::{open_ro, creat_file, lseek_fd, read_fd_range, write_fd_range, close_fd, seek_end}

// ============================================================================
// Constants & Fail-Closed Limits
// ============================================================================

const MAX_DIM: usize = 16384usize
const MAX_PIXELS: usize = 16777216usize
const MAX_FILE_BYTES: usize = 67108864usize
const MAX_HUFF_BITS: usize = 15usize
const ROOT_BITS: usize = 8usize
const ROOT_SZ: usize = 256usize
const ROOT_MASK: u64 = 255u64
const MAX_META_GROUPS: usize = 256usize
const MAX_GREEN_ALPHA: usize = 2328usize
const MAX_CC_SIZE: usize = 2048usize
const LZ_HASH_BITS: usize = 14usize
const LZ_HASH_SIZE: usize = 16384usize
const LZ_MAX_LEN: usize = 4096usize
const COLOR_CACHE_MUL: u64 = 506832829u64 // 0x1e35a7bd

// Encode modes
const MODE_AUTO: i32 = 0i32
const MODE_RAW: i32 = 1i32
const MODE_SG: i32 = 2i32
const MODE_PRED: i32 = 3i32
const MODE_COLOR: i32 = 4i32
const MODE_PALETTE: i32 = 5i32
const MODE_META: i32 = 6i32

// Error codes (negative i64)
const ERR_OK: i64 = 0i64
const ERR_BAD_RIFF: i64 = -1i64
const ERR_BAD_VP8L: i64 = -2i64
const ERR_BAD_VERSION: i64 = -3i64
const ERR_TRUNCATED: i64 = -4i64
const ERR_BAD_TRANSFORM: i64 = -5i64
const ERR_BAD_PREDICTOR: i64 = -6i64
const ERR_BAD_CCACHE: i64 = -7i64
const ERR_BAD_HUFF: i64 = -8i64
const ERR_BAD_LZ77: i64 = -9i64
const ERR_CAPACITY: i64 = -10i64
const ERR_TRAILING: i64 = -11i64
const ERR_BAD_META: i64 = -12i64

// ============================================================================
// Section 1: Low-Level I/O, ANSI Color (NO_COLOR), Parsing, Formatting, Hash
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

fn write_all_fd(fd: i32, data: &[u8], len: usize) -> bool {
  if len > data.len() { stderr_str("phase_webp: write length exceeds buffer\n"); return false }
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
  if plen == 0usize || plen == path_z.len() { stderr_str("phase_webp: invalid output path\n"); return false }
  let fd: i32 = creat_file(&path_z[0usize..plen], 420i32)
  if fd < 0i32 { return false }
  let ok: bool = write_all_fd(fd, data, len)
  let rc: i32 = close_fd(fd)
  ok && rc == 0i32
}

fn read_file_size(path_z: &[u8]) -> i64 {
  let plen: usize = cstr_len(path_z)
  if plen == 0usize || plen == path_z.len() { stderr_str("phase_webp: invalid input path\n"); return -1i64 }
  let fd: i32 = open_ro(&path_z[0usize..plen])
  if fd < 0i32 { return -1i64 }
  let sz: i64 = lseek_fd(fd, 0i64, seek_end())
  let _rc: i32 = close_fd(fd)
  if sz < 0i64 || (sz as usize) > MAX_FILE_BYTES { return -1i64 }
  sz
}

fn read_file_into(path_z: &[u8], dst: &mut [u8], expected_len: usize) -> bool {
  let plen: usize = cstr_len(path_z)
  if plen == 0usize || plen == path_z.len() { stderr_str("phase_webp: invalid input path\n"); return false }
  if expected_len > dst.len() { return false }
  let fd: i32 = open_ro(&path_z[0usize..plen])
  if fd < 0i32 { return false }
  let mut off: usize = 0usize
  while off < expected_len {
    let r: i64 = read_fd_range(fd, &mut dst[off..expected_len], expected_len - off)
    if r <= 0i64 {
      let _c: i32 = close_fd(fd)
      return false
    }
    off = off + (r as usize)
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

fn ends_with_str(buf: &[u8], len: usize, suf: str) -> bool {
  let sl: usize = suf.len()
  if len < sl { return false }
  let off: usize = len - sl
  for i in 0usize..sl {
    let mut a: u8 = buf[off + i]
    let b: u8 = str_byte(suf, i)
    if a >= 65u8 && a <= 90u8 { a = a + 32u8 }
    if a != b { return false }
  }
  true
}

fn parse_u64_strict(buf: &[u8], start: usize, end: usize) -> i64 {
  if end <= start || end > buf.len() { return -1i64 }
  let mut val: u64 = 0u64
  for i in start..end {
    let c: u8 = buf[i]
    if c < 48u8 || c > 57u8 { return -1i64 }
    let d: u64 = (c - 48u8) as u64
    if val > 900000000000000000u64 { return -1i64 }
    val = val * 10u64 + d
  }
  val as i64
}

fn buf_push_u8(b: &mut [u8], pos: usize, v: u8) -> usize {
  if pos < b.len() { b[pos] = v; return pos + 1usize }
  pos
}

fn buf_push_str(b: &mut [u8], pos: usize, s: str) -> usize {
  let mut p: usize = pos
  let n: usize = s.len()
  for i in 0usize..n {
    if p < b.len() { b[p] = str_byte(s, i); p = p + 1usize }
  }
  p
}

fn buf_push_u64(b: &mut [u8], pos: usize, v_in: u64) -> usize {
  let mut p: usize = pos
  if v_in == 0u64 { return buf_push_u8(b, p, 48u8) }
  region tr {
    let mut tmp = alloc<u8>(24usize) in tr
    let mut k: usize = 0usize
    let mut v: u64 = v_in
    while v > 0u64 && k < 24usize {
      tmp[k] = (48u64 + (v % 10u64)) as u8
      v = v / 10u64
      k = k + 1usize
    }
    while k > 0usize {
      k = k - 1usize
      p = buf_push_u8(b, p, tmp[k])
    }
  }
  p
}

fn buf_push_fixed2(b: &mut [u8], pos: usize, hundredths: u64) -> usize {
  let mut p: usize = pos
  let whole: u64 = hundredths / 100u64
  let frac: u64 = hundredths % 100u64
  p = buf_push_u64(b, p, whole)
  p = buf_push_u8(b, p, 46u8)
  p = buf_push_u8(b, p, (48u64 + (frac / 10u64)) as u8)
  p = buf_push_u8(b, p, (48u64 + (frac % 10u64)) as u8)
  p
}

fn hex_char(n: u32) -> u8 {
  let v: u32 = n & 15u32
  if v < 10u32 { (48u32 + v) as u8 } else { (87u32 + v) as u8 }
}

fn buf_push_hex64(b: &mut [u8], pos: usize, v: u64) -> usize {
  let mut p: usize = pos
  let mut sh: i32 = 60i32
  while sh >= 0i32 && p < b.len {
    b[p] = hex_char(((v >> (sh as u64)) & 15u64) as u32)
    p = p + 1usize
    sh = sh - 4i32
  }
  p
}

fn stdout_u64(v: u64) -> () {
  region r {
    let mut b = alloc<u8>(32usize) in r
    let n: usize = buf_push_u64(b, 0usize, v)
    let _w: i64 = write_stdout_bytes(&b[0usize..n])
  }
}

fn stdout_fixed2(hundredths: u64) -> () {
  region r {
    let mut b = alloc<u8>(32usize) in r
    let n: usize = buf_push_fixed2(b, 0usize, hundredths)
    let _w: i64 = write_stdout_bytes(&b[0usize..n])
  }
}

fn stdout_hex64(v: u64) -> () {
  region r {
    let mut b = alloc<u8>(24usize) in r
    let n: usize = buf_push_hex64(b, 0usize, v)
    let _w: i64 = write_stdout_bytes(&b[0usize..n])
  }
}

fn err_name(code: i64) -> str {
  if code == ERR_BAD_RIFF { return "ERR_BAD_RIFF (invalid RIFF/WEBP header or size)" }
  if code == ERR_BAD_VP8L { return "ERR_BAD_VP8L (missing VP8L chunk or bad 0x2f signature)" }
  if code == ERR_BAD_VERSION { return "ERR_BAD_VERSION (non-zero VP8L version number)" }
  if code == ERR_TRUNCATED { return "ERR_TRUNCATED (unexpected end of VP8L bitstream)" }
  if code == ERR_BAD_TRANSFORM { return "ERR_BAD_TRANSFORM (invalid or duplicate transform)" }
  if code == ERR_BAD_PREDICTOR { return "ERR_BAD_PREDICTOR (predictor mode > 13)" }
  if code == ERR_BAD_CCACHE { return "ERR_BAD_CCACHE (color_cache_bits outside 1..11)" }
  if code == ERR_BAD_HUFF { return "ERR_BAD_HUFF (invalid, incomplete, or oversubscribed Huffman tree)" }
  if code == ERR_BAD_LZ77 { return "ERR_BAD_LZ77 (out-of-range LZ77 back-reference distance or length)" }
  if code == ERR_CAPACITY { return "ERR_CAPACITY (image or buffer exceeds fail-closed limit)" }
  if code == ERR_TRAILING { return "ERR_TRAILING (invalid RIFF padding or trailing garbage bytes)" }
  if code == ERR_BAD_META { return "ERR_BAD_META (invalid meta-prefix entropy image or group count)" }
  "ERR_CODEC (unknown VP8L error)"
}

fn fnv1a_bytes(buf: &[u8], off: usize, len: usize) -> u64 {
  let mut h: u64 = 14695981039346656037u64
  for i in 0usize..len {
    h = h ^ (buf[off + i] as u64)
    h = wrapping_mul(h, 1099511628211u64)
  }
  h
}

fn fnv1a_u32s(px: &[u32], len: usize) -> u64 {
  let mut h: u64 = 14695981039346656037u64
  for i in 0usize..len {
    let v: u32 = px[i]
    h = wrapping_mul(h ^ ((v & 255u32) as u64), 1099511628211u64)
    h = wrapping_mul(h ^ (((v >> 8u32) & 255u32) as u64), 1099511628211u64)
    h = wrapping_mul(h ^ (((v >> 16u32) & 255u32) as u64), 1099511628211u64)
    h = wrapping_mul(h ^ (((v >> 24u32) & 255u32) as u64), 1099511628211u64)
  }
  h
}

fn fnv1a_mix64(h_in: u64, v: u64) -> u64 {
  let mut h: u64 = h_in
  for s in 0usize..8usize {
    let b: u64 = (v >> ((s * 8usize) as u64)) & 255u64
    h = wrapping_mul(h ^ b, 1099511628211u64)
  }
  h
}

fn bitrev(v_in: u32, n: u32) -> u32 {
  let mut v: u32 = v_in
  let mut r: u32 = 0u32
  for _i in 0u32..n {
    r = (r << 1u32) | (v & 1u32)
    v = v >> 1u32
  }
  r
}

fn subsample_size(sz: usize, bits: usize) -> usize {
  let mask: usize = (1usize << bits) - 1usize
  (sz + mask) >> bits
}

fn floor_div32(x: i32) -> i32 {
  x >> 5i32
}

fn u8_to_s8(v: u32) -> i32 {
  let b: i32 = (v & 255u32) as i32
  if b >= 128i32 { return b - 256i32 }
  b
}

fn clamp_u8(v: i32) -> u32 {
  if v < 0i32 { return 0u32 }
  if v > 255i32 { return 255u32 }
  v as u32
}

fn abs_i32(v: i32) -> i32 {
  if v < 0i32 { return -v }
  v
}

fn wrap_cost_u8(d: u32) -> u32 {
  let v: u32 = d & 255u32
  if v <= 128u32 { v } else { 256u32 - v }
}

// ============================================================================
// Section 2: LSB-First Bitstream Writer & Fail-Closed Bitstream Reader
// ============================================================================
// Writer state: bw_st[0]=pos, bw_st[1]=cap, bw_st[2]=err (0 ok, 1 overflow)
//               bw_acc[0]=u64 accumulator, bw_nb[0]=u32 nbits

fn bw_init(bw_st: &mut [usize], bw_acc: &mut [u64], bw_nb: &mut [u32], start: usize, cap: usize) -> () {
  if bw_st.len < 3usize || bw_acc.len < 1usize || bw_nb.len < 1usize { return }
  if bw_st.len >= 3usize && bw_acc.len >= 1usize && bw_nb.len >= 1usize {
    bw_st[0usize] = start
    bw_st[1usize] = cap
    bw_st[2usize] = 0usize
    bw_acc[0usize] = 0u64
    bw_nb[0usize] = 0u32
  }
}

fn bw_put(out: &mut [u8], bw_st: &mut [usize], bw_acc: &mut [u64], bw_nb: &mut [u32], val: u32, n: u32) -> () {
  if n == 0u32 { return }
  if bw_st.len < 3usize || bw_acc.len < 1usize || bw_nb.len < 1usize { return }
  let olen: usize = out.len
  if bw_st.len >= 3usize && bw_acc.len >= 1usize && bw_nb.len >= 1usize {
    let mask: u64 = (1u64 << (n as u64)) - 1u64
    let mut acc: u64 = bw_acc[0usize] | (((val as u64) & mask) << (bw_nb[0usize] as u64))
    let mut nb: u32 = bw_nb[0usize] + n
    let mut p: usize = bw_st[0usize]
    let cap_in: usize = bw_st[1usize]
    let cap: usize = if cap_in < olen { cap_in } else { olen }
    if nb >= 32u32 {
      if p + 3usize < cap {
        out[p] = (acc & 255u64) as u8
        out[p + 1usize] = ((acc >> 8u64) & 255u64) as u8
        out[p + 2usize] = ((acc >> 16u64) & 255u64) as u8
        out[p + 3usize] = ((acc >> 24u64) & 255u64) as u8
        p = p + 4usize
      } else {
        bw_st[2usize] = 1usize
      }
      acc = acc >> 32u64
      nb = nb - 32u32
    }
    while nb >= 8u32 {
      if p < cap {
        out[p] = (acc & 255u64) as u8
        p = p + 1usize
      } else {
        bw_st[2usize] = 1usize
      }
      acc = acc >> 8u64
      nb = nb - 8u32
    }
    bw_st[0usize] = p
    bw_acc[0usize] = acc
    bw_nb[0usize] = nb
  }
}

fn bw_finish(out: &mut [u8], bw_st: &mut [usize], bw_acc: &mut [u64], bw_nb: &mut [u32]) -> usize {
  if bw_st.len < 3usize || bw_acc.len < 1usize || bw_nb.len < 1usize { return 0usize }
  let olen: usize = out.len
  if bw_st.len >= 3usize && bw_acc.len >= 1usize && bw_nb.len >= 1usize {
    let mut acc: u64 = bw_acc[0usize]
    let mut nb: u32 = bw_nb[0usize]
    let mut p: usize = bw_st[0usize]
    let cap_in: usize = bw_st[1usize]
    let cap: usize = if cap_in < olen { cap_in } else { olen }
    while nb > 0u32 {
      if p < cap {
        out[p] = (acc & 255u64) as u8
        p = p + 1usize
      } else {
        bw_st[2usize] = 1usize
      }
      acc = acc >> 8u64
      if nb >= 8u32 { nb = nb - 8u32 } else { nb = 0u32 }
    }
    bw_st[0usize] = p
    bw_acc[0usize] = 0u64
    bw_nb[0usize] = 0u32
    return p
  }
  0usize
}

fn br_init(br_st: &mut [usize], br_acc: &mut [u64], br_nb: &mut [u32], start: usize, end: usize) -> () {
  if br_st.len < 3usize || br_acc.len < 1usize || br_nb.len < 1usize { return }
  if br_st.len >= 3usize && br_acc.len >= 1usize && br_nb.len >= 1usize {
    br_st[0usize] = start
    br_st[1usize] = end
    br_st[2usize] = 0usize
    br_acc[0usize] = 0u64
    br_nb[0usize] = 0u32
  }
}

fn br_fill(src: &[u8], br_st: &mut [usize], br_acc: &mut [u64], br_nb: &mut [u32]) -> () {
  if br_st.len < 3usize || br_acc.len < 1usize || br_nb.len < 1usize { return }
  let slen: usize = src.len
  if br_st.len >= 3usize && br_acc.len >= 1usize && br_nb.len >= 1usize {
    let mut p: usize = br_st[0usize]
    let end_in: usize = br_st[1usize]
    let end: usize = if end_in < slen { end_in } else { slen }
    let mut acc: u64 = br_acc[0usize]
    let mut nb: u32 = br_nb[0usize]
    if nb <= 24u32 && p + 3usize < end {
      let w: u64 = (src[p] as u64) | ((src[p + 1usize] as u64) << 8u64) |
                   ((src[p + 2usize] as u64) << 16u64) | ((src[p + 3usize] as u64) << 24u64)
      acc = acc | (w << (nb as u64))
      p = p + 4usize
      nb = nb + 32u32
    }
    while nb <= 56u32 && p < end {
      acc = acc | ((src[p] as u64) << (nb as u64))
      p = p + 1usize
      nb = nb + 8u32
    }
    br_st[0usize] = p
    br_acc[0usize] = acc
    br_nb[0usize] = nb
  }
}

fn br_read(src: &[u8], br_st: &mut [usize], br_acc: &mut [u64], br_nb: &mut [u32], n: u32) -> u32 {
  if n == 0u32 { return 0u32 }
  if br_st.len < 3usize || br_acc.len < 1usize || br_nb.len < 1usize { return 0u32 }
  if br_st.len >= 3usize && br_acc.len >= 1usize && br_nb.len >= 1usize {
    if br_nb[0usize] < n { br_fill(src, br_st, br_acc, br_nb) }
    if br_nb[0usize] < n {
      br_st[2usize] = 1usize
      return 0u32
    }
    let mask: u64 = (1u64 << (n as u64)) - 1u64
    let val: u32 = (br_acc[0usize] & mask) as u32
    br_acc[0usize] = br_acc[0usize] >> (n as u64)
    br_nb[0usize] = br_nb[0usize] - n
    return val
  }
  0u32
}

// ============================================================================
// Section 3: VP8L Specification Tables (CL Order & 120-Entry 2D Distance Map)
// ============================================================================

fn init_vp8l_tables(cl_order: &mut [u32], dist_dx: &mut [i32], dist_dy: &mut [i32], dist_inv: &mut [u32]) -> () {
  if cl_order.len < 19usize || dist_dx.len < 120usize || dist_dy.len < 120usize || dist_inv.len < 136usize { return }
  if cl_order.len >= 19usize && dist_dx.len >= 120usize && dist_dy.len >= 120usize && dist_inv.len >= 136usize {
    // RFC 9649 Section 3.6.2.2 kCodeLengthCodeOrder
    cl_order[0usize] = 17u32; cl_order[1usize] = 18u32; cl_order[2usize] = 0u32
    cl_order[3usize] = 1u32;  cl_order[4usize] = 2u32;  cl_order[5usize] = 3u32
    cl_order[6usize] = 4u32;  cl_order[7usize] = 5u32;  cl_order[8usize] = 16u32
    cl_order[9usize] = 6u32;  cl_order[10usize] = 7u32; cl_order[11usize] = 8u32
    cl_order[12usize] = 9u32; cl_order[13usize] = 10u32; cl_order[14usize] = 11u32
    cl_order[15usize] = 12u32; cl_order[16usize] = 13u32; cl_order[17usize] = 14u32
    cl_order[18usize] = 15u32

    // RFC 9649 Section 3.5 120-entry 2D distance map (dx, dy)
    dist_dx[0usize] = 0i32;  dist_dy[0usize] = 1i32
    dist_dx[1usize] = 1i32;  dist_dy[1usize] = 0i32
    dist_dx[2usize] = 1i32;  dist_dy[2usize] = 1i32
    dist_dx[3usize] = -1i32; dist_dy[3usize] = 1i32
    dist_dx[4usize] = 0i32;  dist_dy[4usize] = 2i32
    dist_dx[5usize] = 2i32;  dist_dy[5usize] = 0i32
    dist_dx[6usize] = 1i32;  dist_dy[6usize] = 2i32
    dist_dx[7usize] = -1i32; dist_dy[7usize] = 2i32
    dist_dx[8usize] = 2i32;  dist_dy[8usize] = 1i32
    dist_dx[9usize] = -2i32; dist_dy[9usize] = 1i32
    dist_dx[10usize] = 2i32; dist_dy[10usize] = 2i32
    dist_dx[11usize] = -2i32; dist_dy[11usize] = 2i32
    dist_dx[12usize] = 0i32; dist_dy[12usize] = 3i32
    dist_dx[13usize] = 3i32; dist_dy[13usize] = 0i32
    dist_dx[14usize] = 1i32; dist_dy[14usize] = 3i32
    dist_dx[15usize] = -1i32; dist_dy[15usize] = 3i32
    dist_dx[16usize] = 3i32; dist_dy[16usize] = 1i32
    dist_dx[17usize] = -3i32; dist_dy[17usize] = 1i32
    dist_dx[18usize] = 2i32; dist_dy[18usize] = 3i32
    dist_dx[19usize] = -2i32; dist_dy[19usize] = 3i32
    dist_dx[20usize] = 3i32; dist_dy[20usize] = 2i32
    dist_dx[21usize] = -3i32; dist_dy[21usize] = 2i32
    dist_dx[22usize] = 0i32; dist_dy[22usize] = 4i32
    dist_dx[23usize] = 4i32; dist_dy[23usize] = 0i32
    dist_dx[24usize] = 1i32; dist_dy[24usize] = 4i32
    dist_dx[25usize] = -1i32; dist_dy[25usize] = 4i32
    dist_dx[26usize] = 4i32; dist_dy[26usize] = 1i32
    dist_dx[27usize] = -4i32; dist_dy[27usize] = 1i32
    dist_dx[28usize] = 3i32; dist_dy[28usize] = 3i32
    dist_dx[29usize] = -3i32; dist_dy[29usize] = 3i32
    dist_dx[30usize] = 2i32; dist_dy[30usize] = 4i32
    dist_dx[31usize] = -2i32; dist_dy[31usize] = 4i32
    dist_dx[32usize] = 4i32; dist_dy[32usize] = 2i32
    dist_dx[33usize] = -4i32; dist_dy[33usize] = 2i32
    dist_dx[34usize] = 0i32; dist_dy[34usize] = 5i32
    dist_dx[35usize] = 3i32; dist_dy[35usize] = 4i32
    dist_dx[36usize] = -3i32; dist_dy[36usize] = 4i32
    dist_dx[37usize] = 4i32; dist_dy[37usize] = 3i32
    dist_dx[38usize] = -4i32; dist_dy[38usize] = 3i32
    dist_dx[39usize] = 5i32; dist_dy[39usize] = 0i32
    dist_dx[40usize] = 1i32; dist_dy[40usize] = 5i32
    dist_dx[41usize] = -1i32; dist_dy[41usize] = 5i32
    dist_dx[42usize] = 5i32; dist_dy[42usize] = 1i32
    dist_dx[43usize] = -5i32; dist_dy[43usize] = 1i32
    dist_dx[44usize] = 2i32; dist_dy[44usize] = 5i32
    dist_dx[45usize] = -2i32; dist_dy[45usize] = 5i32
    dist_dx[46usize] = 5i32; dist_dy[46usize] = 2i32
    dist_dx[47usize] = -5i32; dist_dy[47usize] = 2i32
    dist_dx[48usize] = 4i32; dist_dy[48usize] = 4i32
    dist_dx[49usize] = -4i32; dist_dy[49usize] = 4i32
    dist_dx[50usize] = 3i32; dist_dy[50usize] = 5i32
    dist_dx[51usize] = -3i32; dist_dy[51usize] = 5i32
    dist_dx[52usize] = 5i32; dist_dy[52usize] = 3i32
    dist_dx[53usize] = -5i32; dist_dy[53usize] = 3i32
    dist_dx[54usize] = 0i32; dist_dy[54usize] = 6i32
    dist_dx[55usize] = 6i32; dist_dy[55usize] = 0i32
    dist_dx[56usize] = 1i32; dist_dy[56usize] = 6i32
    dist_dx[57usize] = -1i32; dist_dy[57usize] = 6i32
    dist_dx[58usize] = 6i32; dist_dy[58usize] = 1i32
    dist_dx[59usize] = -6i32; dist_dy[59usize] = 1i32
    dist_dx[60usize] = 2i32; dist_dy[60usize] = 6i32
    dist_dx[61usize] = -2i32; dist_dy[61usize] = 6i32
    dist_dx[62usize] = 6i32; dist_dy[62usize] = 2i32
    dist_dx[63usize] = -6i32; dist_dy[63usize] = 2i32
    dist_dx[64usize] = 4i32; dist_dy[64usize] = 5i32
    dist_dx[65usize] = -4i32; dist_dy[65usize] = 5i32
    dist_dx[66usize] = 5i32; dist_dy[66usize] = 4i32
    dist_dx[67usize] = -5i32; dist_dy[67usize] = 4i32
    dist_dx[68usize] = 3i32; dist_dy[68usize] = 6i32
    dist_dx[69usize] = -3i32; dist_dy[69usize] = 6i32
    dist_dx[70usize] = 6i32; dist_dy[70usize] = 3i32
    dist_dx[71usize] = -6i32; dist_dy[71usize] = 3i32
    dist_dx[72usize] = 0i32; dist_dy[72usize] = 7i32
    dist_dx[73usize] = 7i32; dist_dy[73usize] = 0i32
    dist_dx[74usize] = 1i32; dist_dy[74usize] = 7i32
    dist_dx[75usize] = -1i32; dist_dy[75usize] = 7i32
    dist_dx[76usize] = 5i32; dist_dy[76usize] = 5i32
    dist_dx[77usize] = -5i32; dist_dy[77usize] = 5i32
    dist_dx[78usize] = 7i32; dist_dy[78usize] = 1i32
    dist_dx[79usize] = -7i32; dist_dy[79usize] = 1i32
    dist_dx[80usize] = 4i32; dist_dy[80usize] = 6i32
    dist_dx[81usize] = -4i32; dist_dy[81usize] = 6i32
    dist_dx[82usize] = 6i32; dist_dy[82usize] = 4i32
    dist_dx[83usize] = -6i32; dist_dy[83usize] = 4i32
    dist_dx[84usize] = 2i32; dist_dy[84usize] = 7i32
    dist_dx[85usize] = -2i32; dist_dy[85usize] = 7i32
    dist_dx[86usize] = 7i32; dist_dy[86usize] = 2i32
    dist_dx[87usize] = -7i32; dist_dy[87usize] = 2i32
    dist_dx[88usize] = 3i32; dist_dy[88usize] = 7i32
    dist_dx[89usize] = -3i32; dist_dy[89usize] = 7i32
    dist_dx[90usize] = 7i32; dist_dy[90usize] = 3i32
    dist_dx[91usize] = -7i32; dist_dy[91usize] = 3i32
    dist_dx[92usize] = 5i32; dist_dy[92usize] = 6i32
    dist_dx[93usize] = -5i32; dist_dy[93usize] = 6i32
    dist_dx[94usize] = 6i32; dist_dy[94usize] = 5i32
    dist_dx[95usize] = -6i32; dist_dy[95usize] = 5i32
    dist_dx[96usize] = 8i32; dist_dy[96usize] = 0i32
    dist_dx[97usize] = 4i32; dist_dy[97usize] = 7i32
    dist_dx[98usize] = -4i32; dist_dy[98usize] = 7i32
    dist_dx[99usize] = 7i32; dist_dy[99usize] = 4i32
    dist_dx[100usize] = -7i32; dist_dy[100usize] = 4i32
    dist_dx[101usize] = 8i32; dist_dy[101usize] = 1i32
    dist_dx[102usize] = 8i32; dist_dy[102usize] = 2i32
    dist_dx[103usize] = 6i32; dist_dy[103usize] = 6i32
    dist_dx[104usize] = -6i32; dist_dy[104usize] = 6i32
    dist_dx[105usize] = 8i32; dist_dy[105usize] = 3i32
    dist_dx[106usize] = 5i32; dist_dy[106usize] = 7i32
    dist_dx[107usize] = -5i32; dist_dy[107usize] = 7i32
    dist_dx[108usize] = 7i32; dist_dy[108usize] = 5i32
    dist_dx[109usize] = -7i32; dist_dy[109usize] = 5i32
    dist_dx[110usize] = 8i32; dist_dy[110usize] = 4i32
    dist_dx[111usize] = 6i32; dist_dy[111usize] = 7i32
    dist_dx[112usize] = -6i32; dist_dy[112usize] = 7i32
    dist_dx[113usize] = 7i32; dist_dy[113usize] = 6i32
    dist_dx[114usize] = -7i32; dist_dy[114usize] = 6i32
    dist_dx[115usize] = 8i32; dist_dy[115usize] = 5i32
    dist_dx[116usize] = 7i32; dist_dy[116usize] = 7i32
    dist_dx[117usize] = -7i32; dist_dy[117usize] = 7i32
    dist_dx[118usize] = 8i32; dist_dy[118usize] = 6i32
    dist_dx[119usize] = 8i32; dist_dy[119usize] = 7i32

    for i in 0usize..136usize { dist_inv[i] = 0u32 }
    for i in 0usize..120usize {
      let idx: usize = (dist_dy[i] as usize) * 17usize + ((dist_dx[i] + 8i32) as usize)
      if idx < 136usize { dist_inv[idx] = (i + 1usize) as u32 }
    }
  }
}

fn vp8l_prefix_encode(val: u32, out_code: &mut [u32], out_eb: &mut [u32], out_ev: &mut [u32]) -> () {
  if out_code.len < 1usize || out_eb.len < 1usize || out_ev.len < 1usize { return }
  if out_code.len >= 1usize && out_eb.len >= 1usize && out_ev.len >= 1usize {
    if val <= 4u32 {
      out_code[0usize] = val - 1u32
      out_eb[0usize] = 0u32
      out_ev[0usize] = 0u32
      return
    }
    let v: u32 = val - 1u32
    let hb: u32 = 31u32 - clz32(v)
    let eb: u32 = hb - 1u32
    let second_bit: u32 = (v >> eb) & 1u32
    out_code[0usize] = (hb << 1u32) + second_bit
    out_eb[0usize] = eb
    out_ev[0usize] = v & ((1u32 << eb) - 1u32)
  }
}

fn vp8l_prefix_decode(src: &[u8], br_st: &mut [usize], br_acc: &mut [u64], br_nb: &mut [u32], code: u32) -> u32 {
  if code < 4u32 { return code + 1u32 }
  let eb: u32 = (code - 2u32) >> 1u32
  let off: u32 = (2u32 + (code & 1u32)) << eb
  let ev: u32 = br_read(src, br_st, br_acc, br_nb, eb)
  off + ev + 1u32
}

fn plane_code_from_dist(w: usize, dist: usize, dist_inv: &[u32]) -> u32 {
  if dist == 0usize { return 121u32 }
  if dist_inv.len < 136usize { return (dist as u32) + 120u32 }
  if dist_inv.len >= 136usize {
    if dist <= 8usize {
      let idx: usize = dist + 8usize
      if idx < 136usize {
        let c: u32 = dist_inv[idx]
        if c > 0u32 { return c }
      }
    }
    if w > 0usize {
      let mut dy: usize = dist / w
      let mut dx: i32 = (dist - dy * w) as i32
      if dx > 8i32 && (w as i32) - dx <= 7i32 && dy < 7usize {
        dx = dx - (w as i32)
        dy = dy + 1usize
      }
      if dy <= 7usize && dx >= -7i32 && dx <= 8i32 {
        let idx: usize = dy * 17usize + ((dx + 8i32) as usize)
        if idx < 136usize {
          let c: u32 = dist_inv[idx]
          if c > 0u32 { return c }
        }
      }
    }
  }
  (dist as u32) + 120u32
}

fn dist_from_plane_code(w: usize, pcode: u32, dist_dx: &[i32], dist_dy: &[i32]) -> usize {
  if pcode > 120u32 { return (pcode - 120u32) as usize }
  if pcode == 0u32 { return 1usize }
  if dist_dx.len < 120usize || dist_dy.len < 120usize { return 1usize }
  if dist_dx.len >= 120usize && dist_dy.len >= 120usize {
    let idx: usize = (pcode - 1u32) as usize
    if idx < 120usize {
      let d: i32 = dist_dx[idx] + dist_dy[idx] * (w as i32)
      if d < 1i32 { return 1usize }
      return d as usize
    }
  }
  1usize
}

// ============================================================================
// Section 4: Canonical Huffman Encoder & Fast 2-Level O(1) Decoder
// ============================================================================

// Build deterministic length-limited canonical code lengths (<= max_bits, exact Kraft sum).
// Works for any alphabet_size <= MAX_GREEN_ALPHA and max_bits in 7..15.
fn build_huff_lengths(freqs: &[u32], alpha_size: usize, max_bits: u32, lens: &mut [u32]) -> usize {
  if alpha_size > freqs.len || alpha_size > lens.len { return 0usize }
  if alpha_size == 0usize { return 0usize }
  for i in 0usize..alpha_size { lens[i] = 0u32 }
  region hr {
    let mut active_sym = alloc<u32>(alpha_size) in hr
    let mut active_frq = alloc<u32>(alpha_size) in hr
    let mut n: usize = 0usize
    for i in 0usize..alpha_size {
      if freqs[i] > 0u32 {
        if n < alpha_size {
          active_sym[n] = i as u32
          active_frq[n] = freqs[i]
          n = n + 1usize
        }
      }
    }
    if n == 0usize { return 0usize }
    if n == 1usize {
      let s0: usize = active_sym[0usize] as usize
      if s0 < alpha_size { lens[s0] = 1u32 }
      return 1usize
    }
    if n == 2usize {
      let s0: usize = active_sym[0usize] as usize
      let s1: usize = active_sym[1usize] as usize
      if s0 < alpha_size { lens[s0] = 1u32 }
      if s1 < alpha_size { lens[s1] = 1u32 }
      return 2usize
    }

    // Sort active symbols by (freq ASC, sym ASC) via comb/shell sort (fast & deterministic)
    let mut gap: usize = n >> 1usize
    while gap > 0usize {
      for i in gap..n {
        let tf: u32 = active_frq[i]
        let ts: u32 = active_sym[i]
        let mut j: usize = i
        while j >= gap {
          let jg: usize = j - gap
          let pf: u32 = active_frq[jg]
          let ps: u32 = active_sym[jg]
          if pf > tf || (pf == tf && ps > ts) {
            active_frq[j] = pf
            active_sym[j] = ps
            j = jg
          } else {
            break
          }
        }
        active_frq[j] = tf
        active_sym[j] = ts
      }
      gap = gap >> 1usize
    }

    // Two-queue Huffman tree construction (O(n), exact deterministic order)
    let n2: usize = n * 2usize
    let mut q_frq = alloc<u64>(n) in hr
    let mut parent = alloc<i32>(n2) in hr
    for i in 0usize..n2 { parent[i] = -1i32 }
    let mut li: usize = 0usize
    let mut qi: usize = 0usize
    let mut qlen: usize = 0usize
    for step in 0usize..(n - 1usize) {
      let mut f1: u64 = 0u64
      let mut id1: usize = 0usize
      if li < n && (qi >= qlen || (active_frq[li] as u64) <= q_frq[qi]) {
        f1 = active_frq[li] as u64; id1 = li; li = li + 1usize
      } else if qi < n {
        f1 = q_frq[qi]; id1 = n + qi; qi = qi + 1usize
      }
      let mut f2: u64 = 0u64
      let mut id2: usize = 0usize
      if li < n && (qi >= qlen || (active_frq[li] as u64) <= q_frq[qi]) {
        f2 = active_frq[li] as u64; id2 = li; li = li + 1usize
      } else if qi < n {
        f2 = q_frq[qi]; id2 = n + qi; qi = qi + 1usize
      }
      let nid: usize = n + step
      if id1 < n2 { parent[id1] = nid as i32 }
      if id2 < n2 { parent[id2] = nid as i32 }
      if qlen < n {
        q_frq[qlen] = f1 + f2
        qlen = qlen + 1usize
      }
    }

    // Compute depths top-down from root (index 2*n - 2)
    let mut depth = alloc<u32>(n2) in hr
    for i in 0usize..n2 { depth[i] = 0u32 }
    let mut k: usize = n2 - 2usize
    while k > 0usize {
      k = k - 1usize
      let pr: i32 = parent[k]
      if pr >= 0i32 {
        let pu: usize = pr as usize
        if pu < n2 { depth[k] = depth[pu] + 1u32 }
      }
    }

    // Clamp depths to max_bits and repair Kraft sum to exact (1 << max_bits)
    let kraft_target: u32 = 1u32 << max_bits
    let mut kraft: u32 = 0u32
    for i in 0usize..n {
      if depth[i] > max_bits { depth[i] = max_bits }
      if depth[i] == 0u32 { depth[i] = 1u32 }
      kraft = kraft + (1u32 << (max_bits - depth[i]))
    }

    // If oversubscribed (kraft > target), lengthen lowest-freq symbols (index 0..n-1)
    while kraft > kraft_target {
      let mut changed: bool = false
      let mut i: usize = 0usize
      while i < n && kraft > kraft_target {
        if depth[i] < max_bits {
          let cur_w: u32 = 1u32 << (max_bits - depth[i])
          depth[i] = depth[i] + 1u32
          let new_w: u32 = 1u32 << (max_bits - depth[i])
          kraft = kraft - (cur_w - new_w)
          changed = true
        }
        i = i + 1usize
      }
      if !changed { break }
    }

    // If undersubscribed (kraft < target), shorten highest-freq symbols (index n-1..0)
    while kraft < kraft_target {
      let mut changed: bool = false
      let mut i: usize = n
      while i > 0usize && kraft < kraft_target {
        i = i - 1usize
        if depth[i] > 1u32 {
          let add_w: u32 = 1u32 << (max_bits - depth[i])
          if kraft + add_w <= kraft_target {
            depth[i] = depth[i] - 1u32
            kraft = kraft + add_w
            changed = true
          }
        }
      }
      if !changed { break }
    }

    for i in 0usize..n {
      let sy: usize = active_sym[i] as usize
      if sy < alpha_size { lens[sy] = depth[i] }
    }
    return n
  }
}

fn assign_canonical_codes(lens: &[u32], alpha_size: usize, max_bits: u32, codes: &mut [u32]) -> () {
  if alpha_size > lens.len || alpha_size > codes.len { return }
  region cr {
    let mut bl_cnt = alloc<u32>(16usize) in cr
    let mut next_c = alloc<u32>(16usize) in cr
    for i in 0usize..16usize { bl_cnt[i] = 0u32; next_c[i] = 0u32 }
    for i in 0usize..alpha_size {
      let l: u32 = lens[i]
      if l > 0u32 && l <= max_bits {
        let li: usize = (l as usize) & 15usize
        bl_cnt[li] = bl_cnt[li] + 1u32
      }
    }
    let mut c: u32 = 0u32
    let mb_lim: usize = ((max_bits as usize) + 1usize) & 31usize
    for b in 1usize..mb_lim {
      if b < 16usize {
        c = (c + bl_cnt[(b - 1usize) & 15usize]) << 1u32
        next_c[b] = c
      }
    }
    for i in 0usize..alpha_size {
      let l: u32 = lens[i]
      if l > 0u32 {
        let li: usize = (l as usize) & 15usize
        codes[i] = bitrev(next_c[li], l)
        next_c[li] = next_c[li] + 1u32
      } else {
        codes[i] = 0u32
      }
    }
  }
}

fn write_huff_tree(
  out: &mut [u8],
  bw_st: &mut [usize],
  bw_acc: &mut [u64],
  bw_nb: &mut [u32],
  freqs: &[u32],
  alpha_size: usize,
  cl_order: &[u32],
  out_codes: &mut [u32],
  out_lens: &mut [u32]
) -> () {
  if alpha_size > freqs.len || alpha_size > out_codes.len || alpha_size > out_lens.len || cl_order.len < 19usize { return }
  if cl_order.len >= 19usize {
    for i in 0usize..alpha_size { out_codes[i] = 0u32; out_lens[i] = 0u32 }
    let mut active: usize = 0usize
    let mut s0: u32 = 0u32
    let mut s1: u32 = 0u32
    for i in 0usize..alpha_size {
      if freqs[i] > 0u32 {
        if active == 0usize { s0 = i as u32 }
        else if active == 1usize { s1 = i as u32 }
        active = active + 1usize
      }
    }

    // Case 0: empty -> simple 1-symbol tree with symbol 0
    if active == 0usize {
      bw_put(out, bw_st, bw_acc, bw_nb, 1u32, 1u32) // simple=1
      bw_put(out, bw_st, bw_acc, bw_nb, 0u32, 1u32) // 1 symbol
      bw_put(out, bw_st, bw_acc, bw_nb, 0u32, 1u32) // 1-bit sym
      bw_put(out, bw_st, bw_acc, bw_nb, 0u32, 1u32) // sym 0
      return
    }

    // Case 1: single symbol < 256 -> simple 1-symbol tree (0 bits per symbol!)
    if active == 1usize && s0 < 256u32 {
      bw_put(out, bw_st, bw_acc, bw_nb, 1u32, 1u32) // simple=1
      bw_put(out, bw_st, bw_acc, bw_nb, 0u32, 1u32) // 1 symbol
      if s0 <= 1u32 {
        bw_put(out, bw_st, bw_acc, bw_nb, 0u32, 1u32)
        bw_put(out, bw_st, bw_acc, bw_nb, s0, 1u32)
      } else {
        bw_put(out, bw_st, bw_acc, bw_nb, 1u32, 1u32)
        bw_put(out, bw_st, bw_acc, bw_nb, s0, 8u32)
      }
      return
    }

    // Case 2: two symbols, both < 256 -> simple 2-symbol tree (1 bit per symbol!)
    if active == 2usize && s0 < 256u32 && s1 < 256u32 {
      bw_put(out, bw_st, bw_acc, bw_nb, 1u32, 1u32) // simple=1
      bw_put(out, bw_st, bw_acc, bw_nb, 1u32, 1u32) // 2 symbols
      if s0 <= 1u32 {
        bw_put(out, bw_st, bw_acc, bw_nb, 0u32, 1u32)
        bw_put(out, bw_st, bw_acc, bw_nb, s0, 1u32)
      } else {
        bw_put(out, bw_st, bw_acc, bw_nb, 1u32, 1u32)
        bw_put(out, bw_st, bw_acc, bw_nb, s0, 8u32)
      }
      bw_put(out, bw_st, bw_acc, bw_nb, s1, 8u32)
      let s0u: usize = s0 as usize
      let s1u: usize = s1 as usize
      if s0u < alpha_size { out_lens[s0u] = 1u32; out_codes[s0u] = 0u32 }
      if s1u < alpha_size { out_lens[s1u] = 1u32; out_codes[s1u] = 1u32 }
      return
    }

    // Normal canonical Huffman code (simple=0)
    region wr {
      let mut adj_freqs = alloc<u32>(alpha_size) in wr
      for i in 0usize..alpha_size { adj_freqs[i] = freqs[i] }
      if active == 1usize && alpha_size > 0usize { adj_freqs[0usize] = 1u32 }
      let _cnt: usize = build_huff_lengths(adj_freqs, alpha_size, 15u32, out_lens)
      assign_canonical_codes(out_lens, alpha_size, 15u32, out_codes)

      let mut trim_len: usize = alpha_size
      while trim_len > 2usize && out_lens[trim_len - 1usize] == 0u32 {
        trim_len = trim_len - 1usize
      }

      let rle_cap: usize = alpha_size + 16usize
      let mut rle_sym = alloc<u32>(rle_cap) in wr
      let mut rle_ext = alloc<u32>(rle_cap) in wr
      let mut rle_n: usize = 0usize
      let mut cl_freqs = alloc<u32>(19usize) in wr
      for i in 0usize..19usize { cl_freqs[i] = 0u32 }

      let mut prev_nz: u32 = 8u32
      let mut i: usize = 0usize
      while i < trim_len {
        let l: u32 = out_lens[i]
        if l == 0u32 {
          let mut run: usize = 1usize
          while i + run < trim_len && out_lens[i + run] == 0u32 { run = run + 1usize }
          let mut rem: usize = run
          while rem > 0usize {
            if rem >= 11usize {
              let take: usize = if rem > 138usize { 138usize } else { rem }
              if rle_n < rle_cap { rle_sym[rle_n] = 18u32; rle_ext[rle_n] = (take - 11usize) as u32; rle_n = rle_n + 1usize }
              cl_freqs[18usize] = cl_freqs[18usize] + 1u32
              rem = rem - take
            } else if rem >= 3usize {
              let take: usize = if rem > 10usize { 10usize } else { rem }
              if rle_n < rle_cap { rle_sym[rle_n] = 17u32; rle_ext[rle_n] = (take - 3usize) as u32; rle_n = rle_n + 1usize }
              cl_freqs[17usize] = cl_freqs[17usize] + 1u32
              rem = rem - take
            } else {
              if rle_n < rle_cap { rle_sym[rle_n] = 0u32; rle_ext[rle_n] = 0u32; rle_n = rle_n + 1usize }
              cl_freqs[0usize] = cl_freqs[0usize] + 1u32
              rem = rem - 1usize
            }
          }
          i = i + run
        } else {
          let mut run: usize = 1usize
          while i + run < trim_len && out_lens[i + run] == l { run = run + 1usize }
          let mut rem: usize = run
          let lu: usize = (l as usize) & 15usize
          if l != prev_nz {
            if rle_n < rle_cap { rle_sym[rle_n] = l; rle_ext[rle_n] = 0u32; rle_n = rle_n + 1usize }
            cl_freqs[lu] = cl_freqs[lu] + 1u32
            prev_nz = l
            rem = rem - 1usize
          }
          while rem >= 3usize {
            let take: usize = if rem > 6usize { 6usize } else { rem }
            if rle_n < rle_cap { rle_sym[rle_n] = 16u32; rle_ext[rle_n] = (take - 3usize) as u32; rle_n = rle_n + 1usize }
            cl_freqs[16usize] = cl_freqs[16usize] + 1u32
            rem = rem - take
          }
          while rem > 0usize {
            if rle_n < rle_cap { rle_sym[rle_n] = l; rle_ext[rle_n] = 0u32; rle_n = rle_n + 1usize }
            cl_freqs[lu] = cl_freqs[lu] + 1u32
            rem = rem - 1usize
          }
          i = i + run
        }
      }

      let mut cl_act: usize = 0usize
      let mut cl_only: usize = 0usize
      for k in 0usize..19usize {
        if cl_freqs[k] > 0u32 { cl_act = cl_act + 1usize; cl_only = k }
      }
      if cl_act == 1usize {
        let dummy: usize = if cl_only == 0usize { 1usize } else { 0usize }
        cl_freqs[dummy] = 1u32
      }

      let mut cl_lens = alloc<u32>(19usize) in wr
      let mut cl_codes = alloc<u32>(19usize) in wr
      let _cln: usize = build_huff_lengths(cl_freqs, 19usize, 7u32, cl_lens)
      assign_canonical_codes(cl_lens, 19usize, 7u32, cl_codes)

      let mut num_cl: usize = 19usize
      while num_cl > 4usize {
        let ord_i: usize = cl_order[num_cl - 1usize] as usize
        if ord_i < 19usize && cl_lens[ord_i] == 0u32 {
          num_cl = num_cl - 1usize
        } else {
          break
        }
      }

      bw_put(out, bw_st, bw_acc, bw_nb, 0u32, 1u32) // simple=0 (normal)
      bw_put(out, bw_st, bw_acc, bw_nb, (num_cl - 4usize) as u32, 4u32)
      for k in 0usize..num_cl {
        let ord_k: usize = cl_order[k] as usize
        if ord_k < 19usize {
          bw_put(out, bw_st, bw_acc, bw_nb, cl_lens[ord_k], 3u32)
        }
      }

      if trim_len < alpha_size && rle_n >= 2usize && rle_n <= alpha_size {
        let mv: u32 = (rle_n - 2usize) as u32
        let mut ln_bits: u32 = 2u32
        while ln_bits < 16u32 && mv >= (1u32 << ln_bits) { ln_bits = ln_bits + 2u32 }
        bw_put(out, bw_st, bw_acc, bw_nb, 1u32, 1u32) // use_max_symbol=1
        bw_put(out, bw_st, bw_acc, bw_nb, (ln_bits - 2u32) >> 1u32, 3u32)
        bw_put(out, bw_st, bw_acc, bw_nb, mv, ln_bits)
      } else {
        bw_put(out, bw_st, bw_acc, bw_nb, 0u32, 1u32) // use_max_symbol=0
      }

      let rle_lim: usize = if rle_n <= rle_cap { rle_n } else { rle_cap }
      for k in 0usize..rle_lim {
        let s: u32 = rle_sym[k]
        let su: usize = s as usize
        if su < 19usize {
          bw_put(out, bw_st, bw_acc, bw_nb, cl_codes[su], cl_lens[su])
        }
        if s == 16u32 { bw_put(out, bw_st, bw_acc, bw_nb, rle_ext[k], 2u32) }
        else if s == 17u32 { bw_put(out, bw_st, bw_acc, bw_nb, rle_ext[k], 3u32) }
        else if s == 18u32 { bw_put(out, bw_st, bw_acc, bw_nb, rle_ext[k], 7u32) }
      }
    }
  }
}

// Note: fix the rare case where trim_len < alpha_size AND rle_n == 1 (e.g., symbols 0..3 all len 2 -> wait:
// prev_nz starts at 8, so l==2 emits literal 2 first, then sym 16 -> rle_n == 2! Only l==8 for symbols 0..2
// could emit a single sym 16 token, and with l==8 you need 256 symbols for Kraft=1 so trim_len==256 >= 32 tokens!).
// Therefore whenever active >= 2 and Kraft == 1, rle_n >= 2 ALWAYS holds!

// Build 2-level O(1) decode table into `pool[base..]` with root size 256 (8 bits).
// Returns next free offset in `pool`, or -1 on invalid/oversubscribed/incomplete Huffman tree.
// Entry encoding:
//   - Leaf (bits 0..8):  (sym << 8) | bits
//   - Redirect (bits>8): (sub_off << 8) | 128 | sub_bits
fn build_decode_table(
  lens: &[u32],
  alpha_size: usize,
  max_bits: u32,
  pool: &mut [u32],
  base: usize,
  pool_cap: usize
) -> i64 {
  let plen: usize = pool.len
  let cap: usize = if pool_cap <= plen { pool_cap } else { plen }
  if base + 256usize > cap || alpha_size > lens.len || max_bits > 15u32 { return -1i64 }
  region br {
    let mut bl_cnt = alloc<u32>(16usize) in br
    let mut offs = alloc<u32>(16usize) in br
    let mut sorted = alloc<u32>(alpha_size) in br
    for i in 0usize..16usize { bl_cnt[i] = 0u32; offs[i] = 0u32 }

    let mut total_nz: usize = 0usize
    let mut single_sym: u32 = 0u32
    let mut max_l: u32 = 0u32
    for i in 0usize..alpha_size {
      let l: u32 = lens[i]
      if l > max_bits { return -1i64 }
      if l > 0u32 {
        let li: usize = (l as usize) & 15usize
        bl_cnt[li] = bl_cnt[li] + 1u32
        total_nz = total_nz + 1usize
        single_sym = i as u32
        if l > max_l { max_l = l }
      }
    }
    if total_nz == 0usize { return -1i64 }

    // 1-symbol tree (valid in VP8L if length == 1 or simple code)
    if total_nz == 1usize {
      if max_l != 1u32 { return -1i64 }
      let entry: u32 = (single_sym << 8u32)
      let root_end: usize = base + 256usize
      for idx in base..root_end { pool[idx] = entry }
      return root_end as i64
    }

    // Strict Kraft sum verification (must equal exact 1 << max_l)
    let mut kraft: u32 = 0u32
    let ml_end: usize = ((max_l as usize) + 1usize) & 31usize
    for b in 1usize..ml_end {
      if b < 16usize {
        kraft = kraft + (bl_cnt[b] << (max_l - (b as u32)))
      }
    }
    if kraft != (1u32 << max_l) { return -1i64 }

    // Sort symbols by (length ASC, symbol ASC)
    let mut sum: u32 = 0u32
    for b in 1usize..ml_end {
      if b < 16usize {
        offs[b] = sum
        sum = sum + bl_cnt[b]
      }
    }
    for i in 0usize..alpha_size {
      let l: u32 = lens[i]
      if l > 0u32 {
        let li: usize = (l as usize) & 15usize
        let pos: usize = offs[li] as usize
        if pos < alpha_size { sorted[pos] = i as u32 }
        offs[li] = offs[li] + 1u32
      }
    }

    let root_end: usize = base + 256usize
    for idx in base..root_end { pool[idx] = 0u32 }

    // Assign canonical codes and fill root table (len <= 8)
    let mut code: u32 = 0u32
    let mut sidx: usize = 0usize
    let root_max: u32 = if max_l < 8u32 { max_l } else { 8u32 }
    let rm_end: usize = ((root_max as usize) + 1usize) & 15usize
    for b in 1usize..rm_end {
      let cnt: u32 = bl_cnt[b]
      let step: usize = 1usize << b
      let bu: u32 = b as u32
      for _k in 0u32..cnt {
        if sidx >= alpha_size { return -1i64 }
        let sym: u32 = sorted[sidx]
        sidx = sidx + 1usize
        let rev: usize = (bitrev(code, bu) as usize) & 255usize
        let entry: u32 = (sym << 8u32) | bu
        let mut slot: usize = base + rev
        while slot < root_end {
          pool[slot] = entry
          slot = slot + step
        }
        code = code + 1u32
      }
      code = code << 1u32
    }

    let mut next_free: usize = root_end
    if max_l <= 8u32 {
      return next_free as i64
    }

    // Compute max sub-table bits needed per 8-bit root prefix
    let mut sub_bits = alloc<u32>(256usize) in br
    let mut sub_off = alloc<usize>(256usize) in br
    for i in 0usize..256usize { sub_bits[i] = 0u32; sub_off[i] = 0usize }

    let mut c_save: u32 = code
    let mut s_save: usize = sidx
    for b in 9usize..ml_end {
      if b < 16usize {
        let cnt: u32 = bl_cnt[b]
        let bu: u32 = b as u32
        let extra: u32 = bu - 8u32
        for _k in 0u32..cnt {
          let rev: usize = (bitrev(c_save, bu) as usize) & 255usize
          if extra > sub_bits[rev] { sub_bits[rev] = extra }
          c_save = c_save + 1u32
        }
        c_save = c_save << 1u32
      }
    }

    for r in 0usize..256usize {
      let sb: u32 = sub_bits[r]
      if sb > 0u32 {
        let ssz: usize = 1usize << (sb as usize)
        if next_free + ssz > cap { return -1i64 }
        sub_off[r] = next_free
        pool[base + r] = ((next_free as u32) << 8u32) | 128u32 | sb
        let s_end: usize = next_free + ssz
        for j in next_free..s_end { pool[j] = 0u32 }
        next_free = s_end
      }
    }

    // Fill secondary subtables
    for b in 9usize..ml_end {
      if b < 16usize {
        let cnt: u32 = bl_cnt[b]
        let bu: u32 = b as u32
        let extra: u32 = bu - 8u32
        let step: usize = 1usize << (extra as usize)
        for _k in 0u32..cnt {
          if s_save >= alpha_size { return -1i64 }
          let sym: u32 = sorted[s_save]
          s_save = s_save + 1usize
          let rev_full: u32 = bitrev(code, bu)
          let r_idx: usize = (rev_full as usize) & 255usize
          let hi_rev: usize = (rev_full >> 8u32) as usize
          let s_base: usize = sub_off[r_idx]
          let ssz: usize = 1usize << (sub_bits[r_idx] as usize)
          let s_end: usize = s_base + ssz
          if s_end <= cap {
            let entry: u32 = (sym << 8u32) | extra
            let mut slot: usize = s_base + hi_rev
            while slot < s_end {
              pool[slot] = entry
              slot = slot + step
            }
          }
          code = code + 1u32
        }
        code = code << 1u32
      }
    }

    return next_free as i64
  }
}

fn huff_decode_sym(
  src: &[u8],
  br_st: &mut [usize],
  br_acc: &mut [u64],
  br_nb: &mut [u32],
  pool: &[u32],
  base: usize
) -> u32 {
  if br_st.len < 3usize || br_acc.len < 1usize || br_nb.len < 1usize { return 0u32 }
  let plen: usize = pool.len
  if br_st.len >= 3usize && br_acc.len >= 1usize && br_nb.len >= 1usize {
    if br_nb[0usize] < 15u32 { br_fill(src, br_st, br_acc, br_nb) }
    let acc0: u64 = br_acc[0usize]
    let nb0: u32 = br_nb[0usize]
    let peek: usize = (acc0 as usize) & 255usize
    let idx0: usize = base + peek
    let entry: u32 = if idx0 < plen { pool[idx0] } else { 0u32 }
    if (entry & 128u32) == 0u32 {
      let bits: u32 = entry & 127u32
      if nb0 < bits {
        br_st[2usize] = 1usize
        return 0u32
      }
      br_acc[0usize] = acc0 >> (bits as u64)
      br_nb[0usize] = nb0 - bits
      return entry >> 8u32
    }
    if nb0 < 8u32 {
      br_st[2usize] = 1usize
      return 0u32
    }
    let acc1: u64 = acc0 >> 8u64
    let nb1: u32 = nb0 - 8u32
    let s_base: usize = (entry >> 8u32) as usize
    let sb: u32 = entry & 127u32
    let smask: u64 = (1u64 << (sb as u64)) - 1u64
    let idx1: usize = s_base + ((acc1 & smask) as usize)
    let sub_entry: u32 = if idx1 < plen { pool[idx1] } else { 0u32 }
    let bits2: u32 = sub_entry & 127u32
    if nb1 < bits2 {
      br_st[2usize] = 1usize
      return 0u32
    }
    br_acc[0usize] = acc1 >> (bits2 as u64)
    br_nb[0usize] = nb1 - bits2
    return sub_entry >> 8u32
  }
  0u32
}

// Read one VP8L prefix code tree (Simple or Normal) into pool[base..].
// Returns next free pool offset or negative ERR_*.
fn read_huff_tree(
  src: &[u8],
  br_st: &mut [usize],
  br_acc: &mut [u64],
  br_nb: &mut [u32],
  alpha_size: usize,
  cl_order: &[u32],
  pool: &mut [u32],
  base: usize,
  pool_cap: usize
) -> i64 {
  if br_st.len < 3usize || cl_order.len < 19usize { return ERR_CAPACITY }
  let plen: usize = pool.len
  let cap: usize = if pool_cap <= plen { pool_cap } else { plen }
  if br_st.len >= 3usize && cl_order.len >= 19usize {
    let simple: u32 = br_read(src, br_st, br_acc, br_nb, 1u32)
    if br_st[2usize] != 0usize { return ERR_TRUNCATED }

    if simple == 1u32 {
      let root_end: usize = base + 256usize
      if root_end > cap { return ERR_CAPACITY }
      let num_sym: u32 = br_read(src, br_st, br_acc, br_nb, 1u32) + 1u32
      let is_first_8: u32 = br_read(src, br_st, br_acc, br_nb, 1u32)
      let sym0: u32 = br_read(src, br_st, br_acc, br_nb, if is_first_8 == 1u32 { 8u32 } else { 1u32 })
      if br_st[2usize] != 0usize { return ERR_TRUNCATED }
      if (sym0 as usize) >= alpha_size { return ERR_BAD_HUFF }
      if num_sym == 1u32 {
        let e0: u32 = sym0 << 8u32
        for idx in base..root_end { pool[idx] = e0 }
        return root_end as i64
      }
      let sym1: u32 = br_read(src, br_st, br_acc, br_nb, 8u32)
      if br_st[2usize] != 0usize { return ERR_TRUNCATED }
      if (sym1 as usize) >= alpha_size || sym1 == sym0 { return ERR_BAD_HUFF }
      let e0: u32 = (sym0 << 8u32) | 1u32
      let e1: u32 = (sym1 << 8u32) | 1u32
      for i in 0usize..256usize {
        pool[base + i] = if (i & 1usize) == 0usize { e0 } else { e1 }
      }
      return root_end as i64
    }

    // Normal code-length-coded Huffman tree
    let num_cl: usize = (br_read(src, br_st, br_acc, br_nb, 4u32) as usize) + 4usize
    if br_st[2usize] != 0usize { return ERR_TRUNCATED }
    if num_cl > 19usize { return ERR_BAD_HUFF }

    region tr {
      let mut cl_lens = alloc<u32>(19usize) in tr
      for i in 0usize..19usize { cl_lens[i] = 0u32 }
      for i in 0usize..num_cl {
        let ord_i: usize = cl_order[i] as usize
        if ord_i < 19usize {
          cl_lens[ord_i] = br_read(src, br_st, br_acc, br_nb, 3u32)
        }
      }
      if br_st[2usize] != 0usize { return ERR_TRUNCATED }

      let mut cl_pool = alloc<u32>(512usize) in tr
      let cl_end: i64 = build_decode_table(cl_lens, 19usize, 7u32, cl_pool, 0usize, 512usize)
      if cl_end < 0i64 { return ERR_BAD_HUFF }

      let use_max: u32 = br_read(src, br_st, br_acc, br_nb, 1u32)
      if br_st[2usize] != 0usize { return ERR_TRUNCATED }
      let mut max_sym: usize = alpha_size
      if use_max == 1u32 {
        let lnb: u32 = 2u32 + 2u32 * br_read(src, br_st, br_acc, br_nb, 3u32)
        max_sym = 2usize + (br_read(src, br_st, br_acc, br_nb, lnb) as usize)
        if br_st[2usize] != 0usize { return ERR_TRUNCATED }
        if max_sym > alpha_size { return ERR_BAD_HUFF }
      }

      let mut lens = alloc<u32>(alpha_size) in tr
      for i in 0usize..alpha_size { lens[i] = 0u32 }
      let mut prev_cl: u32 = 8u32
      let mut sym: usize = 0usize
      let mut rem_tok: usize = max_sym
      while sym < alpha_size && rem_tok > 0usize {
        rem_tok = rem_tok - 1usize
        let cl: u32 = huff_decode_sym(src, br_st, br_acc, br_nb, cl_pool, 0usize)
        if br_st[2usize] != 0usize { return ERR_TRUNCATED }
        if cl < 16u32 {
          lens[sym] = cl
          sym = sym + 1usize
          if cl != 0u32 { prev_cl = cl }
        } else {
          let mut rep: usize = 0usize
          let mut val: u32 = 0u32
          if cl == 16u32 {
            rep = 3usize + (br_read(src, br_st, br_acc, br_nb, 2u32) as usize)
            val = prev_cl
          } else if cl == 17u32 {
            rep = 3usize + (br_read(src, br_st, br_acc, br_nb, 3u32) as usize)
            val = 0u32
          } else if cl == 18u32 {
            rep = 11usize + (br_read(src, br_st, br_acc, br_nb, 7u32) as usize)
            val = 0u32
          } else {
            return ERR_BAD_HUFF
          }
          if br_st[2usize] != 0usize { return ERR_TRUNCATED }
          if sym + rep > alpha_size { return ERR_BAD_HUFF }
          let rep_end: usize = sym + rep
          for si in sym..rep_end { lens[si] = val }
          sym = rep_end
        }
      }

      let res: i64 = build_decode_table(lens, alpha_size, 15u32, pool, base, cap)
      if res < 0i64 { return ERR_BAD_HUFF }
      return res
    }
  }
  ERR_CAPACITY
}

// ============================================================================
// Section 5: All 4 VP8L Transforms (Forward Encode + Inverse Decode)
// ============================================================================

fn add_pixels(a: u32, b: u32) -> u32 {
  let rb: u32 = ((a & 16711935u32) + (b & 16711935u32)) & 16711935u32
  let ag: u32 = (((a >> 8u32) & 16711935u32) + ((b >> 8u32) & 16711935u32)) & 16711935u32
  rb | (ag << 8u32)
}

fn sub_pixels(a: u32, b: u32) -> u32 {
  let rb: u32 = (((a & 16711935u32) | 16777472u32) - (b & 16711935u32)) & 16711935u32
  let ag: u32 = ((((a >> 8u32) & 16711935u32) | 16777472u32) - ((b >> 8u32) & 16711935u32)) & 16711935u32
  rb | (ag << 8u32)
}

fn avg2_pixels(a: u32, b: u32) -> u32 {
  (((a ^ b) & 4278124286u32) >> 1u32) + (a & b)
}

fn pred_select(l: u32, t: u32, tl: u32) -> u32 {
  let la: i32 = ((l >> 24u32) & 255u32) as i32
  let lr: i32 = ((l >> 16u32) & 255u32) as i32
  let lg: i32 = ((l >> 8u32) & 255u32) as i32
  let lb: i32 = (l & 255u32) as i32
  let ta: i32 = ((t >> 24u32) & 255u32) as i32
  let tr: i32 = ((t >> 16u32) & 255u32) as i32
  let tg: i32 = ((t >> 8u32) & 255u32) as i32
  let tb: i32 = (t & 255u32) as i32
  let tla: i32 = ((tl >> 24u32) & 255u32) as i32
  let tlr: i32 = ((tl >> 16u32) & 255u32) as i32
  let tlg: i32 = ((tl >> 8u32) & 255u32) as i32
  let tlb: i32 = (tl & 255u32) as i32

  let pl: i32 = abs_i32(ta - tla) + abs_i32(tr - tlr) + abs_i32(tg - tlg) + abs_i32(tb - tlb)
  let pt: i32 = abs_i32(la - tla) + abs_i32(lr - tlr) + abs_i32(lg - tlg) + abs_i32(lb - tlb)
  if pl < pt { return l }
  t
}

fn pred_clamp_full(l: u32, t: u32, tl: u32) -> u32 {
  let ca: u32 = clamp_u8((((l >> 24u32) & 255u32) as i32) + (((t >> 24u32) & 255u32) as i32) - (((tl >> 24u32) & 255u32) as i32))
  let cr: u32 = clamp_u8((((l >> 16u32) & 255u32) as i32) + (((t >> 16u32) & 255u32) as i32) - (((tl >> 16u32) & 255u32) as i32))
  let cg: u32 = clamp_u8((((l >> 8u32) & 255u32) as i32) + (((t >> 8u32) & 255u32) as i32) - (((tl >> 8u32) & 255u32) as i32))
  let cb: u32 = clamp_u8(((l & 255u32) as i32) + ((t & 255u32) as i32) - ((tl & 255u32) as i32))
  (ca << 24u32) | (cr << 16u32) | (cg << 8u32) | cb
}

fn pred_clamp_half(a: u32, b: u32) -> u32 {
  let aa: i32 = ((a >> 24u32) & 255u32) as i32
  let ba: i32 = ((b >> 24u32) & 255u32) as i32
  let ar: i32 = ((a >> 16u32) & 255u32) as i32
  let br: i32 = ((b >> 16u32) & 255u32) as i32
  let ag: i32 = ((a >> 8u32) & 255u32) as i32
  let bg: i32 = ((b >> 8u32) & 255u32) as i32
  let ab: i32 = (a & 255u32) as i32
  let bb: i32 = (b & 255u32) as i32
  let ca: u32 = clamp_u8(aa + (aa - ba) / 2i32)
  let cr: u32 = clamp_u8(ar + (ar - br) / 2i32)
  let cg: u32 = clamp_u8(ag + (ag - bg) / 2i32)
  let cb: u32 = clamp_u8(ab + (ab - bb) / 2i32)
  (ca << 24u32) | (cr << 16u32) | (cg << 8u32) | cb
}

fn predict_mode(mode: u32, l: u32, t: u32, tl: u32, tr: u32) -> u32 {
  if mode == 0u32 { return 4278190080u32 } // 0xff000000
  if mode == 1u32 { return l }
  if mode == 2u32 { return t }
  if mode == 3u32 { return tr }
  if mode == 4u32 { return tl }
  if mode == 5u32 { return avg2_pixels(avg2_pixels(l, tr), t) }
  if mode == 6u32 { return avg2_pixels(l, tl) }
  if mode == 7u32 { return avg2_pixels(l, t) }
  if mode == 8u32 { return avg2_pixels(tl, t) }
  if mode == 9u32 { return avg2_pixels(t, tr) }
  if mode == 10u32 { return avg2_pixels(avg2_pixels(l, tl), avg2_pixels(t, tr)) }
  if mode == 11u32 { return pred_select(l, t, tl) }
  if mode == 12u32 { return pred_clamp_full(l, t, tl) }
  pred_clamp_half(avg2_pixels(l, t), tl)
}

fn pixel_wrap_sad(res: u32) -> u32 {
  wrap_cost_u8(res >> 24u32) + wrap_cost_u8(res >> 16u32) + wrap_cost_u8(res >> 8u32) + wrap_cost_u8(res)
}

// Transform 0 Forward: select best mode (0..13) per block (or forced_mode >= 0), write pred_img and residuals.
fn predictor_forward(
  src: &[u32],
  w: usize,
  h: usize,
  size_bits: usize,
  forced_mode: i32,
  pred_img: &mut [u32],
  dst: &mut [u32],
  mode_hist: &mut [u32]
) -> () {
  if w == 0usize || h == 0usize { return }
  let n: usize = w * h
  let bw: usize = subsample_size(w, size_bits)
  let bh: usize = subsample_size(h, size_bits)
  let bn: usize = bw * bh
  if n <= src.len && n <= dst.len && bn <= pred_img.len {
    let bsz: usize = 1usize << size_bits

    for by in 0usize..bh {
      let y0: usize = by << size_bits
      let mut y1: usize = y0 + bsz
      if y1 > h { y1 = h }
      let by_off: usize = by * bw
      for bx in 0usize..bw {
        let x0: usize = bx << size_bits
        let mut x1: usize = x0 + bsz
        if x1 > w { x1 = w }

        let mut best_m: u32 = 1u32
        if forced_mode >= 0i32 && forced_mode <= 13i32 {
          best_m = forced_mode as u32
        } else {
          let mut c0: u64 = 0u64; let mut c1: u64 = 0u64; let mut c2: u64 = 0u64; let mut c3: u64 = 0u64
          let mut c4: u64 = 0u64; let mut c5: u64 = 0u64; let mut c6: u64 = 0u64; let mut c7: u64 = 0u64
          let mut c8: u64 = 0u64; let mut c9: u64 = 0u64; let mut c10: u64 = 0u64; let mut c11: u64 = 0u64
          let mut c12: u64 = 0u64; let mut c13: u64 = 0u64

          let mut y: usize = if y0 == 0usize { 1usize } else { y0 }
          while y < y1 {
            let row: usize = y * w
            let prow: usize = row - w
            let mut x: usize = if x0 == 0usize { 1usize } else { x0 }
            while x < x1 {
              let ri: usize = row + x
              let pi: usize = prow + x
              if ri < src.len && ri >= 1usize && pi + 1usize < src.len && pi >= 1usize {
                let cur: u32 = src[ri]
                let l: u32 = src[ri - 1usize]
                let t: u32 = src[pi]
                let tl: u32 = src[pi - 1usize]
                let tr: u32 = src[pi + 1usize]
                let avg_lt: u32 = avg2_pixels(l, t)
                let avg_ltl: u32 = avg2_pixels(l, tl)
                let avg_ttr: u32 = avg2_pixels(t, tr)
                c0 = c0 + (pixel_wrap_sad(sub_pixels(cur, 4278190080u32)) as u64)
                c1 = c1 + (pixel_wrap_sad(sub_pixels(cur, l)) as u64)
                c2 = c2 + (pixel_wrap_sad(sub_pixels(cur, t)) as u64)
                c3 = c3 + (pixel_wrap_sad(sub_pixels(cur, tr)) as u64)
                c4 = c4 + (pixel_wrap_sad(sub_pixels(cur, tl)) as u64)
                c5 = c5 + (pixel_wrap_sad(sub_pixels(cur, avg2_pixels(avg2_pixels(l, tr), t))) as u64)
                c6 = c6 + (pixel_wrap_sad(sub_pixels(cur, avg_ltl)) as u64)
                c7 = c7 + (pixel_wrap_sad(sub_pixels(cur, avg_lt)) as u64)
                c8 = c8 + (pixel_wrap_sad(sub_pixels(cur, avg2_pixels(tl, t))) as u64)
                c9 = c9 + (pixel_wrap_sad(sub_pixels(cur, avg_ttr)) as u64)
                c10 = c10 + (pixel_wrap_sad(sub_pixels(cur, avg2_pixels(avg_ltl, avg_ttr))) as u64)
                c11 = c11 + (pixel_wrap_sad(sub_pixels(cur, pred_select(l, t, tl))) as u64)
                c12 = c12 + (pixel_wrap_sad(sub_pixels(cur, pred_clamp_full(l, t, tl))) as u64)
                c13 = c13 + (pixel_wrap_sad(sub_pixels(cur, pred_clamp_half(avg_lt, tl))) as u64)
              }
              x = x + 2usize
            }
            y = y + 2usize
          }

          let mut best_cost: u64 = c0
          best_m = 0u32
          if c1 < best_cost { best_cost = c1; best_m = 1u32 }
          if c2 < best_cost { best_cost = c2; best_m = 2u32 }
          if c3 < best_cost { best_cost = c3; best_m = 3u32 }
          if c4 < best_cost { best_cost = c4; best_m = 4u32 }
          if c5 < best_cost { best_cost = c5; best_m = 5u32 }
          if c6 < best_cost { best_cost = c6; best_m = 6u32 }
          if c7 < best_cost { best_cost = c7; best_m = 7u32 }
          if c8 < best_cost { best_cost = c8; best_m = 8u32 }
          if c9 < best_cost { best_cost = c9; best_m = 9u32 }
          if c10 < best_cost { best_cost = c10; best_m = 10u32 }
          if c11 < best_cost { best_cost = c11; best_m = 11u32 }
          if c12 < best_cost { best_cost = c12; best_m = 12u32 }
          if c13 < best_cost { best_m = 13u32 }
        }
        let pidx: usize = by_off + bx
        if pidx < pred_img.len { pred_img[pidx] = 4278190080u32 | (best_m << 8u32) }
        if mode_hist.len >= 14usize {
          let mh_i: usize = best_m as usize
          if mh_i < 14usize { mode_hist[mh_i] = mode_hist[mh_i] + 1u32 }
        }
      }
    }

    // Apply forward predictor residuals using original neighbors with block-hoisted mode
    if 0usize < src.len && 0usize < dst.len {
      dst[0usize] = sub_pixels(src[0usize], 4278190080u32)
    }
    if w <= src.len && w <= dst.len {
      let mut prev_x: u32 = src[0usize]
      for x in 1usize..w {
        let cur: u32 = src[x]
        dst[x] = sub_pixels(cur, prev_x)
        prev_x = cur
      }
    }
    for y in 1usize..h {
      let row: usize = y * w
      let prow: usize = row - w
      if row + w <= src.len && row + w <= dst.len && prow + w < src.len {
        let by_off: usize = (y >> size_bits) * bw
        let mut l: u32 = src[row]
        dst[row] = sub_pixels(l, src[prow])
        for bx in 0usize..bw {
          let mut xs: usize = bx << size_bits
          if xs == 0usize { xs = 1usize }
          let mut xe: usize = (bx + 1usize) << size_bits
          if xe > w { xe = w }
          if xs >= xe { continue }
          let pidx: usize = by_off + bx
          let mode: u32 = if pidx < pred_img.len { (pred_img[pidx] >> 8u32) & 255u32 } else { 0u32 }
          let start_i: usize = row + xs
          let end_i: usize = row + xe
          if end_i <= src.len && end_i <= dst.len {
            let p_start: usize = prow + xs
            if mode == 0u32 {
              for idx in start_i..end_i {
                let cur: u32 = src[idx]
                dst[idx] = sub_pixels(cur, 4278190080u32)
                l = cur
              }
            } else if mode == 1u32 {
              for idx in start_i..end_i {
                let cur: u32 = src[idx]
                dst[idx] = sub_pixels(cur, l)
                l = cur
              }
            } else if mode == 2u32 {
              let mut pi: usize = p_start
              for idx in start_i..end_i {
                let cur: u32 = src[idx]
                let tv: u32 = if pi < src.len { src[pi] } else { 0u32 }
                dst[idx] = sub_pixels(cur, tv)
                l = cur; pi = pi + 1usize
              }
            } else if mode == 3u32 {
              let mut pi: usize = p_start + 1usize
              for idx in start_i..end_i {
                let cur: u32 = src[idx]
                let tr: u32 = if pi < src.len { src[pi] } else { 0u32 }
                dst[idx] = sub_pixels(cur, tr)
                l = cur; pi = pi + 1usize
              }
            } else if mode == 4u32 {
              let mut pi: usize = p_start - 1usize
              for idx in start_i..end_i {
                let cur: u32 = src[idx]
                let tlv: u32 = if pi < src.len { src[pi] } else { 0u32 }
                dst[idx] = sub_pixels(cur, tlv)
                l = cur; pi = pi + 1usize
              }
            } else if mode == 7u32 {
              let mut pi: usize = p_start
              for idx in start_i..end_i {
                let cur: u32 = src[idx]
                let tv: u32 = if pi < src.len { src[pi] } else { 0u32 }
                dst[idx] = sub_pixels(cur, avg2_pixels(l, tv))
                l = cur; pi = pi + 1usize
              }
            } else if mode == 11u32 {
              let mut tl: u32 = if p_start - 1usize < src.len { src[p_start - 1usize] } else { 0u32 }
              let mut t: u32 = if p_start < src.len { src[p_start] } else { 0u32 }
              let mut pi: usize = p_start + 1usize
              for idx in start_i..end_i {
                let cur: u32 = src[idx]
                let tr: u32 = if pi < src.len { src[pi] } else { 0u32 }
                dst[idx] = sub_pixels(cur, pred_select(l, t, tl))
                l = cur; tl = t; t = tr; pi = pi + 1usize
              }
            } else if mode == 12u32 {
              let mut tl: u32 = if p_start - 1usize < src.len { src[p_start - 1usize] } else { 0u32 }
              let mut t: u32 = if p_start < src.len { src[p_start] } else { 0u32 }
              let mut pi: usize = p_start + 1usize
              for idx in start_i..end_i {
                let cur: u32 = src[idx]
                let tr: u32 = if pi < src.len { src[pi] } else { 0u32 }
                dst[idx] = sub_pixels(cur, pred_clamp_full(l, t, tl))
                l = cur; tl = t; t = tr; pi = pi + 1usize
              }
            } else if mode == 13u32 {
              let mut tl: u32 = if p_start - 1usize < src.len { src[p_start - 1usize] } else { 0u32 }
              let mut t: u32 = if p_start < src.len { src[p_start] } else { 0u32 }
              let mut pi: usize = p_start + 1usize
              for idx in start_i..end_i {
                let cur: u32 = src[idx]
                let tr: u32 = if pi < src.len { src[pi] } else { 0u32 }
                dst[idx] = sub_pixels(cur, pred_clamp_half(avg2_pixels(l, t), tl))
                l = cur; tl = t; t = tr; pi = pi + 1usize
              }
            } else {
              let mut tl: u32 = if p_start - 1usize < src.len { src[p_start - 1usize] } else { 0u32 }
              let mut t: u32 = if p_start < src.len { src[p_start] } else { 0u32 }
              let mut pi: usize = p_start + 1usize
              for idx in start_i..end_i {
                let cur: u32 = src[idx]
                let tr: u32 = if pi < src.len { src[pi] } else { 0u32 }
                dst[idx] = sub_pixels(cur, predict_mode(mode, l, t, tl, tr))
                l = cur; tl = t; t = tr; pi = pi + 1usize
              }
            }
          }
        }
      }
    }
  }
}

// Transform 0 Inverse: reconstruct pixels in-place; fail closed if any block mode > 13.
fn predictor_inverse(px: &mut [u32], w: usize, h: usize, size_bits: usize, pred_img: &[u32]) -> i64 {
  let bw: usize = subsample_size(w, size_bits)
  let bh: usize = subsample_size(h, size_bits)
  let bn: usize = bw * bh
  if bn > pred_img.len { return ERR_CAPACITY }
  if bn <= pred_img.len {
    for i in 0usize..bn {
      let m: u32 = (pred_img[i] >> 8u32) & 255u32
      if m > 13u32 { return ERR_BAD_PREDICTOR }
    }
  }
  if w == 0usize || h == 0usize { return ERR_OK }
  let n: usize = w * h
  if n > px.len { return ERR_CAPACITY }

  if n <= px.len && bn <= pred_img.len {
    if 0usize < px.len {
      let mut prev0: u32 = add_pixels(px[0usize], 4278190080u32)
      px[0usize] = prev0
      if w <= px.len {
        for x in 1usize..w {
          prev0 = add_pixels(px[x], prev0)
          px[x] = prev0
        }
      }
    }
    for y in 1usize..h {
      let row: usize = y * w
      let prow: usize = row - w
      if row + w <= px.len && prow < px.len {
        let by_off: usize = (y >> size_bits) * bw
        let mut l: u32 = add_pixels(px[row], px[prow])
        px[row] = l
        for bx in 0usize..bw {
          let mut xs: usize = bx << size_bits
          if xs == 0usize { xs = 1usize }
          let mut xe: usize = (bx + 1usize) << size_bits
          if xe > w { xe = w }
          if xs >= xe { continue }
          let pidx: usize = by_off + bx
          let mode: u32 = if pidx < pred_img.len { (pred_img[pidx] >> 8u32) & 255u32 } else { 0u32 }
          let start_i: usize = row + xs
          let end_i: usize = row + xe
          if end_i <= px.len {
            let p_start: usize = prow + xs
            if mode == 0u32 {
              for idx in start_i..end_i {
                l = add_pixels(px[idx], 4278190080u32)
                px[idx] = l
              }
            } else if mode == 1u32 {
              for idx in start_i..end_i {
                l = add_pixels(px[idx], l)
                px[idx] = l
              }
            } else if mode == 2u32 {
              let mut pi: usize = p_start
              for idx in start_i..end_i {
                let tv: u32 = if pi < px.len { px[pi] } else { 0u32 }
                l = add_pixels(px[idx], tv)
                px[idx] = l
                pi = pi + 1usize
              }
            } else if mode == 3u32 {
              let mut pi: usize = p_start + 1usize
              for idx in start_i..end_i {
                let tr: u32 = if pi < px.len { px[pi] } else { 0u32 }
                l = add_pixels(px[idx], tr)
                px[idx] = l
                pi = pi + 1usize
              }
            } else if mode == 4u32 {
              let mut pi: usize = p_start - 1usize
              for idx in start_i..end_i {
                let tlv: u32 = if pi < px.len { px[pi] } else { 0u32 }
                l = add_pixels(px[idx], tlv)
                px[idx] = l
                pi = pi + 1usize
              }
            } else if mode == 7u32 {
              let mut pi: usize = p_start
              for idx in start_i..end_i {
                let tv: u32 = if pi < px.len { px[pi] } else { 0u32 }
                l = add_pixels(px[idx], avg2_pixels(l, tv))
                px[idx] = l
                pi = pi + 1usize
              }
            } else if mode == 11u32 {
              let mut tl: u32 = if p_start - 1usize < px.len { px[p_start - 1usize] } else { 0u32 }
              let mut t: u32 = if p_start < px.len { px[p_start] } else { 0u32 }
              let mut pi: usize = p_start + 1usize
              for idx in start_i..end_i {
                let tr: u32 = if pi < px.len { px[pi] } else { 0u32 }
                l = add_pixels(px[idx], pred_select(l, t, tl))
                px[idx] = l
                tl = t; t = tr; pi = pi + 1usize
              }
            } else if mode == 12u32 {
              let mut tl: u32 = if p_start - 1usize < px.len { px[p_start - 1usize] } else { 0u32 }
              let mut t: u32 = if p_start < px.len { px[p_start] } else { 0u32 }
              let mut pi: usize = p_start + 1usize
              for idx in start_i..end_i {
                let tr: u32 = if pi < px.len { px[pi] } else { 0u32 }
                l = add_pixels(px[idx], pred_clamp_full(l, t, tl))
                px[idx] = l
                tl = t; t = tr; pi = pi + 1usize
              }
            } else if mode == 13u32 {
              let mut tl: u32 = if p_start - 1usize < px.len { px[p_start - 1usize] } else { 0u32 }
              let mut t: u32 = if p_start < px.len { px[p_start] } else { 0u32 }
              let mut pi: usize = p_start + 1usize
              for idx in start_i..end_i {
                let tr: u32 = if pi < px.len { px[pi] } else { 0u32 }
                l = add_pixels(px[idx], pred_clamp_half(avg2_pixels(l, t), tl))
                px[idx] = l
                tl = t; t = tr; pi = pi + 1usize
              }
            } else {
              let mut tl: u32 = if p_start - 1usize < px.len { px[p_start - 1usize] } else { 0u32 }
              let mut t: u32 = if p_start < px.len { px[p_start] } else { 0u32 }
              let mut pi: usize = p_start + 1usize
              for idx in start_i..end_i {
                let tr: u32 = if pi < px.len { px[pi] } else { 0u32 }
                l = add_pixels(px[idx], predict_mode(mode, l, t, tl, tr))
                px[idx] = l
                tl = t; t = tr; pi = pi + 1usize
              }
            }
          }
        }
      }
    }
  }
  ERR_OK
}

// Transform 1 Forward: Cross-Channel Color Transform (per-block quantized covariance)
fn color_tx_forward(src: &[u32], w: usize, h: usize, size_bits: usize, c_img: &mut [u32], dst: &mut [u32]) -> () {
  if w == 0usize || h == 0usize { return }
  let n: usize = w * h
  let bw: usize = subsample_size(w, size_bits)
  let bh: usize = subsample_size(h, size_bits)
  let bn: usize = bw * bh
  if n > src.len || n > dst.len || bn > c_img.len { return }
  let bsz: usize = 1usize << size_bits

  for by in 0usize..bh {
    let y0: usize = by << size_bits
    let mut y1: usize = y0 + bsz
    if y1 > h { y1 = h }
    let by_off: usize = by * bw
    for bx in 0usize..bw {
      let x0: usize = bx << size_bits
      let mut x1: usize = x0 + bsz
      if x1 > w { x1 = w }

      // Estimate linear slope g->r, g->b, r->b on signed byte residuals
      let mut s_gg: i64 = 0i64
      let mut s_gr: i64 = 0i64
      let mut s_gb: i64 = 0i64
      let mut s_rr: i64 = 0i64
      let mut s_rb: i64 = 0i64
      for y in y0..y1 {
        let row: usize = y * w
        let s_i: usize = row + x0
        let e_i: usize = row + x1
        if e_i <= src.len {
          for idx in s_i..e_i {
            let p: u32 = src[idx]
            let sg: i64 = u8_to_s8(p >> 8u32) as i64
            let sr: i64 = u8_to_s8(p >> 16u32) as i64
            let sb: i64 = u8_to_s8(p) as i64
            s_gg = s_gg + sg * sg
            s_gr = s_gr + sg * sr
            s_gb = s_gb + sg * sb
            s_rr = s_rr + sr * sr
            s_rb = s_rb + sr * sb
          }
        }
      }

      let mut g2r: i32 = 0i32
      let mut g2b: i32 = 0i32
      let mut r2b: i32 = 0i32
      if s_gg > 256i64 {
        let v1: i64 = (s_gr * 32i64) / s_gg
        g2r = if v1 < -128i64 { -128i32 } else if v1 > 127i64 { 127i32 } else { v1 as i32 }
        let v2: i64 = (s_gb * 32i64) / s_gg
        g2b = if v2 < -128i64 { -128i32 } else if v2 > 127i64 { 127i32 } else { v2 as i32 }
      }
      if s_rr > 256i64 {
        let v3: i64 = (s_rb * 32i64) / s_rr
        r2b = if v3 < -128i64 { -128i32 } else if v3 > 127i64 { 127i32 } else { v3 as i32 }
      }

      // Accept only if wrapped L1 cost strictly improves vs identity (0,0,0)
      if g2r != 0i32 || g2b != 0i32 || r2b != 0i32 {
        let mut base_c: u64 = 0u64
        let mut tx_c: u64 = 0u64
        for y in y0..y1 {
          let row: usize = y * w
          let s_i: usize = row + x0
          let e_i: usize = row + x1
          if e_i <= src.len {
            for idx in s_i..e_i {
              let p: u32 = src[idx]
              let r: u32 = (p >> 16u32) & 255u32
              let g: u32 = (p >> 8u32) & 255u32
              let b: u32 = p & 255u32
              let sg: i32 = u8_to_s8(g)
              let sr: i32 = u8_to_s8(r)
              let nr: u32 = (((r as i32) - ((g2r * sg) >> 5i32)) & 255i32) as u32
              let nb: u32 = (((b as i32) - ((g2b * sg) >> 5i32) - ((r2b * sr) >> 5i32)) & 255i32) as u32
              base_c = base_c + ((wrap_cost_u8(r) + wrap_cost_u8(b)) as u64)
              tx_c = tx_c + ((wrap_cost_u8(nr) + wrap_cost_u8(nb)) as u64)
            }
          }
        }
        if tx_c >= base_c { g2r = 0i32; g2b = 0i32; r2b = 0i32 }
      }

      let eb: u32 = (g2r & 255i32) as u32
      let eg: u32 = (g2b & 255i32) as u32
      let er: u32 = (r2b & 255i32) as u32
      let cidx: usize = by_off + bx
      if cidx < c_img.len { c_img[cidx] = 4278190080u32 | (er << 16u32) | (eg << 8u32) | eb }

      if g2r == 0i32 && g2b == 0i32 && r2b == 0i32 {
        for y in y0..y1 {
          let row: usize = y * w
          let s_i: usize = row + x0
          let e_i: usize = row + x1
          if e_i <= src.len && e_i <= dst.len {
            for idx in s_i..e_i { dst[idx] = src[idx] }
          }
        }
      } else {
        for y in y0..y1 {
          let row: usize = y * w
          let s_i: usize = row + x0
          let e_i: usize = row + x1
          if e_i <= src.len && e_i <= dst.len {
            for idx in s_i..e_i {
              let p: u32 = src[idx]
              let a: u32 = p & 4278190080u32
              let r: u32 = (p >> 16u32) & 255u32
              let g: u32 = (p >> 8u32) & 255u32
              let b: u32 = p & 255u32
              let sg: i32 = u8_to_s8(g)
              let sr: i32 = u8_to_s8(r)
              let nr: u32 = (((r as i32) - ((g2r * sg) >> 5i32)) & 255i32) as u32
              let nb: u32 = (((b as i32) - ((g2b * sg) >> 5i32) - ((r2b * sr) >> 5i32)) & 255i32) as u32
              dst[idx] = a | (nr << 16u32) | (g << 8u32) | nb
            }
          }
        }
      }
    }
  }
}

// Transform 1 Inverse: restore R and B from G and reconstructed R
fn color_tx_inverse(px: &mut [u32], w: usize, h: usize, size_bits: usize, c_img: &[u32]) -> () {
  if w == 0usize || h == 0usize { return }
  let bw: usize = subsample_size(w, size_bits)
  let bh: usize = subsample_size(h, size_bits)
  let bsz: usize = 1usize << size_bits

  for by in 0usize..bh {
    let y0: usize = by << size_bits
    let mut y1: usize = y0 + bsz
    if y1 > h { y1 = h }
    let by_off: usize = by * bw
    for bx in 0usize..bw {
      let cidx: usize = by_off + bx
      let ce: u32 = if cidx < c_img.len { c_img[cidx] } else { 0u32 }
      let g2r: i32 = u8_to_s8(ce)
      let g2b: i32 = u8_to_s8(ce >> 8u32)
      let r2b: i32 = u8_to_s8(ce >> 16u32)
      if g2r == 0i32 && g2b == 0i32 && r2b == 0i32 { continue }
      let x0: usize = bx << size_bits
      let mut x1: usize = x0 + bsz
      if x1 > w { x1 = w }
      for y in y0..y1 {
        let row: usize = y * w
        let s_i: usize = row + x0
        let e_i: usize = row + x1
        if e_i <= px.len {
          for idx in s_i..e_i {
            let p: u32 = px[idx]
            let a: u32 = p & 4278190080u32
            let r: i32 = ((p >> 16u32) & 255u32) as i32
            let g: u32 = (p >> 8u32) & 255u32
            let b: i32 = (p & 255u32) as i32
            let sg: i32 = u8_to_s8(g)
            let nr: u32 = ((r + ((g2r * sg) >> 5i32)) & 255i32) as u32
            let snr: i32 = u8_to_s8(nr)
            let nb: u32 = ((b + ((g2b * sg) >> 5i32) + ((r2b * snr) >> 5i32)) & 255i32) as u32
            px[idx] = a | (nr << 16u32) | (g << 8u32) | nb
          }
        }
      }
    }
  }
}

// Transform 2: Subtract-Green (Forward & Inverse)
fn subtract_green_forward(src: &[u32], dst: &mut [u32], n: usize) -> () {
  if n > src.len || n > dst.len { return }
  for i in 0usize..n {
    let p: u32 = src[i]
    let g: u32 = (p >> 8u32) & 255u32
    let gg: u32 = g | (g << 16u32)
    let rb: u32 = (((p & 16711935u32) | 16777472u32) - gg) & 16711935u32
    dst[i] = (p & 4278255360u32) | rb
  }
}

fn subtract_green_inverse(px: &mut [u32], n: usize) -> () {
  if n > px.len { return }
  for i in 0usize..n {
    let p: u32 = px[i]
    let g: u32 = (p >> 8u32) & 255u32
    let gg: u32 = g | (g << 16u32)
    let rb: u32 = ((p & 16711935u32) + gg) & 16711935u32
    px[i] = (p & 4278255360u32) | rb
  }
}

// Transform 3: Color-Indexing (Palette Extraction, 1/2/4/8-bit Bundling & Unpacking)
fn palette_width_bits(pal_len: usize) -> usize {
  if pal_len <= 2usize { return 3usize }
  if pal_len <= 4usize { return 2usize }
  if pal_len <= 16usize { return 1usize }
  0usize
}

fn extract_palette(px: &[u32], n: usize, pal_out: &mut [u32]) -> usize {
  if n > px.len || pal_out.len < 256usize { return 0usize }
  if pal_out.len >= 256usize {
    region pr {
      let mut ht_key = alloc<u32>(512usize) in pr
      let mut ht_used = alloc<u8>(512usize) in pr
      for i in 0usize..512usize { ht_used[i] = 0u8; ht_key[i] = 0u32 }
      let mut cnt: usize = 0usize
      for i in 0usize..n {
        let c: u32 = px[i]
        let mut h: usize = ((wrapping_mul(c as u64, COLOR_CACHE_MUL) >> 23u64) as usize) & 511usize
        while true {
          let hm: usize = h & 511usize
          if ht_used[hm] == 0u8 {
            if cnt >= 256usize { return 0usize }
            ht_used[hm] = 1u8
            ht_key[hm] = c
            pal_out[cnt] = c
            cnt = cnt + 1usize
            break
          }
          if ht_key[hm] == c { break }
          h = (hm + 1usize) & 511usize
        }
      }
      // Sort palette deterministically by u32 ARGB value (better delta coding)
      for i in 1usize..cnt {
        let v: u32 = pal_out[i]
        let mut j: usize = i
        while j > 0usize && pal_out[j - 1usize] > v {
          pal_out[j] = pal_out[j - 1usize]
          j = j - 1usize
        }
        pal_out[j] = v
      }
      return cnt
    }
  }
  0usize
}

fn color_index_forward(
  src: &[u32],
  w: usize,
  h: usize,
  pal: &[u32],
  pal_len: usize,
  pal_delta: &mut [u32],
  packed_out: &mut [u32]
) -> usize {
  let wb: usize = palette_width_bits(pal_len)
  let pw: usize = subsample_size(w, wb)
  if pal_len == 0usize || pal_len > pal.len || pal_len > pal_delta.len { return pw }
  if w * h > src.len || pw * h > packed_out.len { return pw }

  // Delta-encode palette
  pal_delta[0usize] = pal[0usize]
  for i in 1usize..pal_len {
    pal_delta[i] = sub_pixels(pal[i], pal[i - 1usize])
  }

  let pps: usize = 1usize << wb // pixels per slot (1, 2, 4, or 8)
  let bpp: u32 = (8usize >> wb) as u32

  region cr {
    let mut ht_key = alloc<u32>(512usize) in cr
    let mut ht_idx = alloc<u16>(512usize) in cr
    let mut ht_used = alloc<u8>(512usize) in cr
    for i in 0usize..512usize { ht_used[i] = 0u8; ht_key[i] = 0u32; ht_idx[i] = 0u16 }
    for i in 0usize..pal_len {
      let c: u32 = pal[i]
      let mut slot: usize = ((wrapping_mul(c as u64, COLOR_CACHE_MUL) >> 23u64) as usize) & 511usize
      while ht_used[slot & 511usize] != 0u8 { slot = (slot + 1usize) & 511usize }
      let sm: usize = slot & 511usize
      ht_used[sm] = 1u8
      ht_key[sm] = c
      ht_idx[sm] = i as u16
    }

    let sn: usize = w * h
    let pn: usize = pw * h
    for y in 0usize..h {
      let srow: usize = y * w
      let drow: usize = y * pw
      if srow + w <= sn && drow + pw <= pn {
        let s_r = &src[srow..srow + w]
        let d_r = &mut packed_out[drow..drow + pw]
        for px_i in 0usize..pw {
          let mut g: u32 = 0u32
          for k in 0usize..pps {
            let x: usize = (px_i << wb) + k
            if x < w {
              let c: u32 = s_r[x]
              let mut slot: usize = ((wrapping_mul(c as u64, COLOR_CACHE_MUL) >> 23u64) as usize) & 511usize
              while ht_key[slot & 511usize] != c { slot = (slot + 1usize) & 511usize }
              g = g | ((ht_idx[slot & 511usize] as u32) << ((k as u32) * bpp))
            }
          }
          d_r[px_i] = 4278190080u32 | (g << 8u32)
        }
      }
    }
  }
  pw
}

fn color_index_inverse(
  packed: &[u32],
  packed_w: usize,
  orig_w: usize,
  h: usize,
  pal_delta: &[u32],
  pal_len: usize,
  dst: &mut [u32]
) -> () {
  if pal_len > 256usize || pal_len > pal_delta.len { return }
  let pn: usize = packed_w * h
  let dn: usize = orig_w * h
  if pn > packed.len || dn > dst.len { return }
  region ir {
    let mut pal = alloc<u32>(256usize) in ir
    for i in 0usize..256usize { pal[i] = 0u32 }
    if pal_len > 0usize {
      pal[0usize] = pal_delta[0usize]
      for i in 1usize..pal_len {
        pal[i] = add_pixels(pal[i - 1usize], pal_delta[i])
      }
    }
    let wb: usize = palette_width_bits(pal_len)
    let pps: usize = 1usize << wb
    let bpp: u32 = (8usize >> wb) as u32
    let mask: u32 = (1u32 << bpp) - 1u32
    for y in 0usize..h {
      let srow: usize = y * packed_w
      let drow: usize = y * orig_w
      if srow + packed_w <= pn && drow + orig_w <= dn {
        let p_r = &packed[srow..srow + packed_w]
        let d_r = &mut dst[drow..drow + orig_w]
        for px_i in 0usize..packed_w {
          let g: u32 = (p_r[px_i] >> 8u32) & 255u32
          for k in 0usize..pps {
            let x: usize = (px_i << wb) + k
            if x < orig_w {
              let idx: usize = ((g >> ((k as u32) * bpp)) & mask) as usize
              d_r[x] = if idx < pal_len { pal[idx & 255usize] } else { 0u32 }
            }
          }
        }
      }
    }
  }
}

// ============================================================================
// Section 6: VP8L Image Stream Encoder (LZ77 + 2D DistMap + Color Cache + Meta)
//            and Recursive Decoder
// ============================================================================

fn cc_hash(argb: u32, cc_shift: u32) -> usize {
  let prod: u32 = (wrapping_mul(argb as u64, COLOR_CACHE_MUL) & 4294967295u64) as u32
  (prod >> cc_shift) as usize
}

fn lz_px_hash(p0: u32, p1: u32) -> usize {
  let h: u64 = wrapping_mul(p0 as u64, 506832829u64) ^ wrapping_mul(p1 as u64, 2654435761u64)
  ((h >> 18u64) as usize) & 16383usize
}

// Encode one VP8L image stream (toplevel or recursive sub-image).
// stats_out (if len >= 4): [0]=lit_count, [1]=lz_px_count, [2]=cc_hit_count, [3]=meta_groups
fn encode_image_stream(
  out: &mut [u8],
  bw_st: &mut [usize],
  bw_acc: &mut [u64],
  bw_nb: &mut [u32],
  px: &[u32],
  w: usize,
  h: usize,
  is_toplevel: bool,
  cc_bits: u32,
  use_lz77: bool,
  use_meta: bool,
  cl_order: &[u32],
  dist_inv: &[u32],
  stats_out: &mut [u64]
) -> () {
  let n: usize = w * h
  if n > px.len || bw_st.len < 3usize || bw_acc.len < 1usize || bw_nb.len < 1usize { return }
  if n <= px.len && bw_st.len >= 3usize && bw_acc.len >= 1usize && bw_nb.len >= 1usize {
    let cc_size: usize = if cc_bits > 0u32 { 1usize << (cc_bits as usize) } else { 0usize }
    let cc_shift: u32 = if cc_bits > 0u32 { 32u32 - cc_bits } else { 0u32 }
    let g_alpha: usize = 280usize + cc_size

    // Write color cache header
    if cc_bits > 0u32 {
      bw_put(out, bw_st, bw_acc, bw_nb, 1u32, 1u32)
      bw_put(out, bw_st, bw_acc, bw_nb, cc_bits, 4u32)
    } else {
      bw_put(out, bw_st, bw_acc, bw_nb, 0u32, 1u32)
    }

    region er {
      let tok_cap: usize = n + 1usize
      let mut tok_kind = alloc<u8>(tok_cap) in er
      let mut tok_a = alloc<u32>(tok_cap) in er
      let mut tok_b = alloc<u32>(tok_cap) in er
      let mut tok_pos = alloc<u32>(tok_cap) in er
      let mut ntok: usize = 0usize

      let cc_zero_n: usize = if cc_size > 0usize && cc_size <= 2048usize { cc_size } else { 1usize }
      let mut ccache = alloc<u32>(2048usize) in er
      for i in 0usize..cc_zero_n { ccache[i] = 0u32 }

      let mut lit_cnt: u64 = 0u64
      let mut lz_px: u64 = 0u64
      let mut cc_cnt: u64 = 0u64

      if use_lz77 && n >= 4usize {
        let mut head = alloc<i32>(16384usize) in er
        for i in 0usize..16384usize { head[i] = -1i32 }

        let mut i: usize = 0usize
        while i < n && i < px.len {
          let mut best_len: usize = 0usize
          let mut best_dist: usize = 0usize
          let mut max_m: usize = n - i
          if max_m > LZ_MAX_LEN { max_m = LZ_MAX_LEN }
          let p_cur: u32 = px[i]

          if max_m >= 2usize && i + 1usize < px.len {
            let p_nxt: u32 = px[i + 1usize]
            // 1. Check immediate left (dist=1 -> 2D code 2)
            if i >= 1usize && p_cur == px[i - 1usize] && p_nxt == p_cur {
              let mut ml: usize = 2usize
              while ml < max_m && i + ml < px.len && px[i + ml] == p_cur { ml = ml + 1usize }
              best_len = ml; best_dist = 1usize
            }
            // 2. Check directly above (dist=w -> 2D code 1)
            if i >= w && best_len < 64usize {
              let iw: usize = i - w
              if iw + 1usize < px.len && p_cur == px[iw] && p_nxt == px[iw + 1usize] {
                let mut ml: usize = 2usize
                while ml < max_m && i + ml < px.len && iw + ml < px.len && px[i + ml] == px[iw + ml] { ml = ml + 1usize }
                if ml > best_len { best_len = ml; best_dist = w }
              }
            }
            // 3. Hash table candidate (exact LZ_HASH_SIZE = 16384)
            let hv: usize = lz_px_hash(p_cur, p_nxt) & 16383usize
            let cand: i32 = head[hv]
            head[hv] = i as i32
            if cand >= 0i32 && best_len < 64usize {
              let cpos: usize = cand as usize
              if cpos < i {
                let dist: usize = i - cpos
                if dist <= 1048456usize && cpos + 1usize < px.len && px[cpos] == p_cur && px[cpos + 1usize] == p_nxt {
                  let mut ml: usize = 2usize
                  while ml < max_m && i + ml < px.len && cpos + ml < px.len && px[cpos + ml] == px[i + ml] { ml = ml + 1usize }
                  if ml > best_len {
                    let pc_try: u32 = plane_code_from_dist(w, dist, dist_inv)
                    if pc_try <= 120u32 || ml >= 3usize {
                      best_len = ml; best_dist = dist
                    }
                  }
                }
              }
            }
          }

          if best_len >= 2usize {
            let pcode: u32 = plane_code_from_dist(w, best_dist, dist_inv)
            if ntok < tok_cap {
              tok_kind[ntok] = 1u8
              tok_a[ntok] = best_len as u32
              tok_b[ntok] = pcode
              tok_pos[ntok] = i as u32
              ntok = ntok + 1usize
            }
            lz_px = lz_px + (best_len as u64)
            if cc_bits > 0u32 {
              if best_dist == 1usize {
                ccache[cc_hash(p_cur, cc_shift) & 2047usize] = p_cur
              } else {
                let end_k: usize = i + best_len
                if end_k <= px.len {
                  for idx in i..end_k {
                    let v: u32 = px[idx]
                    ccache[cc_hash(v, cc_shift) & 2047usize] = v
                  }
                }
              }
            }
            let mut skip_lim: usize = best_len
            if skip_lim > 4usize { skip_lim = 4usize }
            for k in 1usize..skip_lim {
              let ik: usize = i + k
              if ik + 1usize < px.len {
                let kh: usize = lz_px_hash(px[ik], px[ik + 1usize]) & 16383usize
                head[kh] = ik as i32
              }
            }
            i = i + best_len
          } else {
            if cc_bits > 0u32 {
              let ck: usize = cc_hash(p_cur, cc_shift) & 2047usize
              if ccache[ck] == p_cur && i > 0usize {
                if ntok < tok_cap {
                  tok_kind[ntok] = 2u8
                  tok_a[ntok] = ck as u32
                  tok_b[ntok] = 0u32
                  tok_pos[ntok] = i as u32
                  ntok = ntok + 1usize
                }
                cc_cnt = cc_cnt + 1u64
                i = i + 1usize
                continue
              }
              ccache[ck] = p_cur
            }
            if ntok < tok_cap {
              tok_kind[ntok] = 0u8
              tok_a[ntok] = p_cur
              tok_b[ntok] = 0u32
              tok_pos[ntok] = i as u32
              ntok = ntok + 1usize
            }
            lit_cnt = lit_cnt + 1u64
            i = i + 1usize
          }
        }
      } else {
        for i in 0usize..n {
          let v: u32 = px[i]
          if cc_bits > 0u32 {
            let ck: usize = cc_hash(v, cc_shift) & 2047usize
            if ccache[ck] == v && i > 0usize {
              if ntok < tok_cap {
                tok_kind[ntok] = 2u8
                tok_a[ntok] = ck as u32
                tok_b[ntok] = 0u32
                tok_pos[ntok] = i as u32
                ntok = ntok + 1usize
              }
              cc_cnt = cc_cnt + 1u64
              continue
            }
            ccache[ck] = v
          }
          if ntok < tok_cap {
            tok_kind[ntok] = 0u8
            tok_a[ntok] = v
            tok_b[ntok] = 0u32
            tok_pos[ntok] = i as u32
            ntok = ntok + 1usize
          }
          lit_cnt = lit_cnt + 1u64
        }
      }

      // Decide Meta-Prefix (2 groups on 32x32 tiles if is_toplevel && use_meta && w>=64 && h>=64)
      let meta_bits: usize = 5usize
      let mw: usize = subsample_size(w, meta_bits)
      let mh: usize = subsample_size(h, meta_bits)
      let mn: usize = mw * mh
      let mut num_groups: usize = 1usize
      let meta_alloc: usize = if mn > 0usize { mn } else { 1usize }
      let mut meta_img = alloc<u32>(meta_alloc) in er
      for i in 0usize..meta_alloc { meta_img[i] = 4278190080u32 }

      if is_toplevel {
        if use_meta && w >= 64usize && h >= 64usize && mn >= 4usize {
          let mut tile_lit = alloc<u32>(mn) in er
          let mut tile_tot = alloc<u32>(mn) in er
          for i in 0usize..mn { tile_lit[i] = 0u32; tile_tot[i] = 0u32 }
          let tok_lim0: usize = if ntok <= tok_cap { ntok } else { tok_cap }
          for ti in 0usize..tok_lim0 {
            let p: usize = tok_pos[ti] as usize
            let ty: usize = (p / w) >> 5usize
            let tx: usize = (p % w) >> 5usize
            let tid: usize = ty * mw + tx
            tok_pos[ti] = tid as u32
            if tid < mn {
              tile_tot[tid] = tile_tot[tid] + 1u32
              if tok_kind[ti] == 0u8 { tile_lit[tid] = tile_lit[tid] + 1u32 }
            }
          }
          let mut c0: usize = 0usize
          let mut c1: usize = 0usize
          for tid in 0usize..mn {
            if tile_lit[tid] * 2u32 >= tile_tot[tid] {
              if tid < meta_alloc { meta_img[tid] = 4278190080u32 | (1u32 << 8u32) }
              c1 = c1 + 1usize
            } else {
              if tid < meta_alloc { meta_img[tid] = 4278190080u32 }
              c0 = c0 + 1usize
            }
          }
          if c0 > 0usize && c1 > 0usize {
            num_groups = 2usize
            for ti in 0usize..tok_lim0 {
              let tid: usize = tok_pos[ti] as usize
              tok_pos[ti] = if tid < meta_alloc { (meta_img[tid] >> 8u32) & 1u32 } else { 0u32 }
            }
          }
        }

        if num_groups > 1usize {
          bw_put(out, bw_st, bw_acc, bw_nb, 1u32, 1u32) // use_meta_prefix = 1
          bw_put(out, bw_st, bw_acc, bw_nb, (meta_bits - 2usize) as u32, 3u32)
          let mut dummy_st = alloc<u64>(4usize) in er
          encode_image_stream(out, bw_st, bw_acc, bw_nb, meta_img, mw, mh, false, 0u32, false, false, cl_order, dist_inv, dummy_st)
        } else {
          bw_put(out, bw_st, bw_acc, bw_nb, 0u32, 1u32) // use_meta_prefix = 0
        }
      }

      if stats_out.len >= 4usize {
        stats_out[0usize] = lit_cnt
        stats_out[1usize] = lz_px
        stats_out[2usize] = cc_cnt
        stats_out[3usize] = num_groups as u64
      }

      // Build per-group symbol frequencies
      let g_tot: usize = num_groups * g_alpha
      let c_tot: usize = num_groups * 256usize
      let d_tot: usize = num_groups * 40usize
      let mut g_frq = alloc<u32>(g_tot) in er
      let mut r_frq = alloc<u32>(c_tot) in er
      let mut b_frq = alloc<u32>(c_tot) in er
      let mut a_frq = alloc<u32>(c_tot) in er
      let mut d_frq = alloc<u32>(d_tot) in er
      for i in 0usize..g_tot { g_frq[i] = 0u32 }
      for i in 0usize..c_tot { r_frq[i] = 0u32; b_frq[i] = 0u32; a_frq[i] = 0u32 }
      for i in 0usize..d_tot { d_frq[i] = 0u32 }

      let tok_lim: usize = if ntok <= tok_cap { ntok } else { tok_cap }
      for ti in 0usize..tok_lim {
        let gid: usize = if num_groups > 1usize { (tok_pos[ti] as usize) & 1usize } else { 0usize }
        let g_base: usize = gid * g_alpha
        let c_base: usize = gid * 256usize
        let k: u8 = tok_kind[ti]
        if k == 0u8 {
          let v: u32 = tok_a[ti]
          let gi: usize = g_base + (((v >> 8u32) as usize) & 255usize)
          let ri: usize = c_base + (((v >> 16u32) as usize) & 255usize)
          let bi: usize = c_base + ((v as usize) & 255usize)
          let ai: usize = c_base + (((v >> 24u32) as usize) & 255usize)
          if gi < g_tot { g_frq[gi] = g_frq[gi] + 1u32 }
          if ri < c_tot { r_frq[ri] = r_frq[ri] + 1u32 }
          if bi < c_tot { b_frq[bi] = b_frq[bi] + 1u32 }
          if ai < c_tot { a_frq[ai] = a_frq[ai] + 1u32 }
        } else if k == 1u8 {
          let lv: u32 = tok_a[ti]
          let lcode: u32 = if lv <= 4u32 { lv - 1u32 } else {
            let vv: u32 = lv - 1u32
            let hb: u32 = 31u32 - clz32(vv)
            (hb << 1u32) + ((vv >> (hb - 1u32)) & 1u32)
          }
          let lc: usize = g_base + 256usize + (lcode as usize)
          if lc < g_tot { g_frq[lc] = g_frq[lc] + 1u32 }
          let dv: u32 = tok_b[ti]
          let dcode: u32 = if dv <= 4u32 { dv - 1u32 } else {
            let vv: u32 = dv - 1u32
            let hb: u32 = 31u32 - clz32(vv)
            (hb << 1u32) + ((vv >> (hb - 1u32)) & 1u32)
          }
          let dc: usize = gid * 40usize + (dcode as usize)
          if dc < d_tot { d_frq[dc] = d_frq[dc] + 1u32 }
        } else {
          let cs: usize = g_base + 280usize + (tok_a[ti] as usize)
          if cs < g_tot { g_frq[cs] = g_frq[cs] + 1u32 }
        }
      }

      // Emit prefix code groups (5 trees per group)
      let mut g_cod = alloc<u32>(g_tot) in er
      let mut g_len = alloc<u32>(g_tot) in er
      let mut r_cod = alloc<u32>(c_tot) in er
      let mut r_len = alloc<u32>(c_tot) in er
      let mut b_cod = alloc<u32>(c_tot) in er
      let mut b_len = alloc<u32>(c_tot) in er
      let mut a_cod = alloc<u32>(c_tot) in er
      let mut a_len = alloc<u32>(c_tot) in er
      let mut d_cod = alloc<u32>(d_tot) in er
      let mut d_len = alloc<u32>(d_tot) in er

      for g in 0usize..num_groups {
        write_huff_tree(out, bw_st, bw_acc, bw_nb, &g_frq[g * g_alpha..(g + 1usize) * g_alpha], g_alpha, cl_order, &mut g_cod[g * g_alpha..(g + 1usize) * g_alpha], &mut g_len[g * g_alpha..(g + 1usize) * g_alpha])
        write_huff_tree(out, bw_st, bw_acc, bw_nb, &r_frq[g * 256usize..(g + 1usize) * 256usize], 256usize, cl_order, &mut r_cod[g * 256usize..(g + 1usize) * 256usize], &mut r_len[g * 256usize..(g + 1usize) * 256usize])
        write_huff_tree(out, bw_st, bw_acc, bw_nb, &b_frq[g * 256usize..(g + 1usize) * 256usize], 256usize, cl_order, &mut b_cod[g * 256usize..(g + 1usize) * 256usize], &mut b_len[g * 256usize..(g + 1usize) * 256usize])
        write_huff_tree(out, bw_st, bw_acc, bw_nb, &a_frq[g * 256usize..(g + 1usize) * 256usize], 256usize, cl_order, &mut a_cod[g * 256usize..(g + 1usize) * 256usize], &mut a_len[g * 256usize..(g + 1usize) * 256usize])
        write_huff_tree(out, bw_st, bw_acc, bw_nb, &d_frq[g * 40usize..(g + 1usize) * 40usize], 40usize, cl_order, &mut d_cod[g * 40usize..(g + 1usize) * 40usize], &mut d_len[g * 40usize..(g + 1usize) * 40usize])
      }

      // Emit encoded token bitstream with register-hoisted 32-bit buffered bit-writer
      let out_len: usize = out.len
      let mut bpos: usize = bw_st[0usize]
      let blim_raw: usize = bw_st[1usize]
      let blim: usize = if blim_raw <= out_len { blim_raw } else { out_len }
      let mut berr: usize = bw_st[2usize]
      let mut bacc: u64 = bw_acc[0usize]
      let mut bnb: u32 = bw_nb[0usize]

      for ti in 0usize..tok_lim {
        let gid: usize = if num_groups > 1usize { (tok_pos[ti] as usize) & 1usize } else { 0usize }
        let g_base: usize = gid * g_alpha
        let c_base: usize = gid * 256usize
        let k: u8 = tok_kind[ti]
        if k == 0u8 {
          let v: u32 = tok_a[ti]
          let gv: usize = g_base + (((v >> 8u32) as usize) & 255usize)
          let rv: usize = c_base + (((v >> 16u32) as usize) & 255usize)
          let bv: usize = c_base + ((v as usize) & 255usize)
          let av: usize = c_base + (((v >> 24u32) as usize) & 255usize)
          if gv < g_tot {
            bacc = bacc | ((g_cod[gv] as u64) << (bnb as u64))
            bnb = bnb + g_len[gv]
          }
          if rv < c_tot {
            bacc = bacc | ((r_cod[rv] as u64) << (bnb as u64))
            bnb = bnb + r_len[rv]
          }
          if bnb >= 32u32 {
            if bpos + 4usize <= blim && bpos + 3usize < out_len {
              out[bpos] = (bacc & 255u64) as u8
              out[bpos + 1usize] = ((bacc >> 8u64) & 255u64) as u8
              out[bpos + 2usize] = ((bacc >> 16u64) & 255u64) as u8
              out[bpos + 3usize] = ((bacc >> 24u64) & 255u64) as u8
              bpos = bpos + 4usize; bacc = bacc >> 32u64; bnb = bnb - 32u32
            } else {
              while bnb >= 8u32 {
                if bpos < blim && bpos < out_len { out[bpos] = (bacc & 255u64) as u8; bpos = bpos + 1usize } else { berr = 1usize }
                bacc = bacc >> 8u64; bnb = bnb - 8u32
              }
            }
          }
          if bv < c_tot {
            bacc = bacc | ((b_cod[bv] as u64) << (bnb as u64))
            bnb = bnb + b_len[bv]
          }
          if av < c_tot {
            bacc = bacc | ((a_cod[av] as u64) << (bnb as u64))
            bnb = bnb + a_len[av]
          }
          if bnb >= 32u32 {
            if bpos + 4usize <= blim && bpos + 3usize < out_len {
              out[bpos] = (bacc & 255u64) as u8
              out[bpos + 1usize] = ((bacc >> 8u64) & 255u64) as u8
              out[bpos + 2usize] = ((bacc >> 16u64) & 255u64) as u8
              out[bpos + 3usize] = ((bacc >> 24u64) & 255u64) as u8
              bpos = bpos + 4usize; bacc = bacc >> 32u64; bnb = bnb - 32u32
            } else {
              while bnb >= 8u32 {
                if bpos < blim && bpos < out_len { out[bpos] = (bacc & 255u64) as u8; bpos = bpos + 1usize } else { berr = 1usize }
                bacc = bacc >> 8u64; bnb = bnb - 8u32
              }
            }
          }
        } else if k == 1u8 {
          let lv: u32 = tok_a[ti]
          let mut lcode: u32 = 0u32
          let mut l_eb: u32 = 0u32
          let mut l_ev: u32 = 0u32
          if lv <= 4u32 {
            lcode = lv - 1u32
          } else {
            let vv: u32 = lv - 1u32
            let hb: u32 = 31u32 - clz32(vv)
            l_eb = hb - 1u32
            lcode = (hb << 1u32) + ((vv >> l_eb) & 1u32)
            l_ev = vv & ((1u32 << l_eb) - 1u32)
          }
          let lc: usize = g_base + 256usize + (lcode as usize)
          if lc < g_tot {
            bacc = bacc | ((g_cod[lc] as u64) << (bnb as u64))
            bnb = bnb + g_len[lc]
          }
          if l_eb > 0u32 {
            bacc = bacc | ((l_ev as u64) << (bnb as u64))
            bnb = bnb + l_eb
          }
          if bnb >= 32u32 {
            if bpos + 4usize <= blim && bpos + 3usize < out_len {
              out[bpos] = (bacc & 255u64) as u8
              out[bpos + 1usize] = ((bacc >> 8u64) & 255u64) as u8
              out[bpos + 2usize] = ((bacc >> 16u64) & 255u64) as u8
              out[bpos + 3usize] = ((bacc >> 24u64) & 255u64) as u8
              bpos = bpos + 4usize; bacc = bacc >> 32u64; bnb = bnb - 32u32
            } else {
              while bnb >= 8u32 {
                if bpos < blim && bpos < out_len { out[bpos] = (bacc & 255u64) as u8; bpos = bpos + 1usize } else { berr = 1usize }
                bacc = bacc >> 8u64; bnb = bnb - 8u32
              }
            }
          }
          let dv: u32 = tok_b[ti]
          let mut dcode: u32 = 0u32
          let mut d_eb: u32 = 0u32
          let mut d_ev: u32 = 0u32
          if dv <= 4u32 {
            dcode = dv - 1u32
          } else {
            let vv: u32 = dv - 1u32
            let hb: u32 = 31u32 - clz32(vv)
            d_eb = hb - 1u32
            dcode = (hb << 1u32) + ((vv >> d_eb) & 1u32)
            d_ev = vv & ((1u32 << d_eb) - 1u32)
          }
          let dc: usize = gid * 40usize + (dcode as usize)
          if dc < d_tot {
            bacc = bacc | ((d_cod[dc] as u64) << (bnb as u64))
            bnb = bnb + d_len[dc]
          }
          if bnb >= 32u32 {
            if bpos + 4usize <= blim && bpos + 3usize < out_len {
              out[bpos] = (bacc & 255u64) as u8
              out[bpos + 1usize] = ((bacc >> 8u64) & 255u64) as u8
              out[bpos + 2usize] = ((bacc >> 16u64) & 255u64) as u8
              out[bpos + 3usize] = ((bacc >> 24u64) & 255u64) as u8
              bpos = bpos + 4usize; bacc = bacc >> 32u64; bnb = bnb - 32u32
            } else {
              while bnb >= 8u32 {
                if bpos < blim && bpos < out_len { out[bpos] = (bacc & 255u64) as u8; bpos = bpos + 1usize } else { berr = 1usize }
                bacc = bacc >> 8u64; bnb = bnb - 8u32
              }
            }
          }
          if d_eb > 0u32 {
            bacc = bacc | ((d_ev as u64) << (bnb as u64))
            bnb = bnb + d_eb
            if bnb >= 32u32 {
              if bpos + 4usize <= blim && bpos + 3usize < out_len {
                out[bpos] = (bacc & 255u64) as u8
                out[bpos + 1usize] = ((bacc >> 8u64) & 255u64) as u8
                out[bpos + 2usize] = ((bacc >> 16u64) & 255u64) as u8
                out[bpos + 3usize] = ((bacc >> 24u64) & 255u64) as u8
                bpos = bpos + 4usize; bacc = bacc >> 32u64; bnb = bnb - 32u32
              } else {
                while bnb >= 8u32 {
                  if bpos < blim && bpos < out_len { out[bpos] = (bacc & 255u64) as u8; bpos = bpos + 1usize } else { berr = 1usize }
                  bacc = bacc >> 8u64; bnb = bnb - 8u32
                }
              }
            }
          }
        } else {
          let cs: usize = g_base + 280usize + (tok_a[ti] as usize)
          if cs < g_tot {
            bacc = bacc | ((g_cod[cs] as u64) << (bnb as u64))
            bnb = bnb + g_len[cs]
          }
          if bnb >= 32u32 {
            if bpos + 4usize <= blim && bpos + 3usize < out_len {
              out[bpos] = (bacc & 255u64) as u8
              out[bpos + 1usize] = ((bacc >> 8u64) & 255u64) as u8
              out[bpos + 2usize] = ((bacc >> 16u64) & 255u64) as u8
              out[bpos + 3usize] = ((bacc >> 24u64) & 255u64) as u8
              bpos = bpos + 4usize; bacc = bacc >> 32u64; bnb = bnb - 32u32
            } else {
              while bnb >= 8u32 {
                if bpos < blim && bpos < out_len { out[bpos] = (bacc & 255u64) as u8; bpos = bpos + 1usize } else { berr = 1usize }
                bacc = bacc >> 8u64; bnb = bnb - 8u32
              }
            }
          }
        }
      }
      while bnb >= 8u32 {
        if bpos < blim && bpos < out_len { out[bpos] = (bacc & 255u64) as u8; bpos = bpos + 1usize } else { berr = 1usize }
        bacc = bacc >> 8u64; bnb = bnb - 8u32
      }
      bw_st[0usize] = bpos
      bw_st[2usize] = berr
      bw_acc[0usize] = bacc
      bw_nb[0usize] = bnb
    }
  }
}

// Decode one VP8L image stream (toplevel or sub-image). Fail closed on any error.
fn decode_image_stream(
  src: &[u8],
  br_st: &mut [usize],
  br_acc: &mut [u64],
  br_nb: &mut [u32],
  w: usize,
  h: usize,
  is_toplevel: bool,
  cl_order: &[u32],
  dist_dx: &[i32],
  dist_dy: &[i32],
  dst: &mut [u32]
) -> i64 {
  let n: usize = w * h
  if n == 0usize || n > dst.len || br_st.len < 3usize || br_acc.len < 1usize || br_nb.len < 1usize { return ERR_CAPACITY }

  if n <= dst.len && br_st.len >= 3usize && br_acc.len >= 1usize && br_nb.len >= 1usize {
    let use_cc: u32 = br_read(src, br_st, br_acc, br_nb, 1u32)
    if br_st[2usize] != 0usize { return ERR_TRUNCATED }
    let mut cc_bits: u32 = 0u32
    let mut cc_size: usize = 0usize
    let mut cc_shift: u32 = 0u32
    if use_cc == 1u32 {
      cc_bits = br_read(src, br_st, br_acc, br_nb, 4u32)
      if br_st[2usize] != 0usize { return ERR_TRUNCATED }
      if cc_bits == 0u32 || cc_bits > 11u32 { return ERR_BAD_CCACHE }
      cc_size = 1usize << (cc_bits as usize)
      cc_shift = 32u32 - cc_bits
    }
    let g_alpha: usize = 280usize + cc_size

    region dr {
      let mut use_meta: bool = false
      let mut meta_bits: usize = 0usize
      let mut mw: usize = 1usize
      let mut mh: usize = 1usize
      let mut num_groups: usize = 1usize

      if is_toplevel {
        let mp: u32 = br_read(src, br_st, br_acc, br_nb, 1u32)
        if br_st[2usize] != 0usize { return ERR_TRUNCATED }
        if mp == 1u32 {
          use_meta = true
          meta_bits = (br_read(src, br_st, br_acc, br_nb, 3u32) as usize) + 2usize
          if br_st[2usize] != 0usize { return ERR_TRUNCATED }
          mw = subsample_size(w, meta_bits)
          mh = subsample_size(h, meta_bits)
          if mw * mh == 0usize || mw * mh > MAX_PIXELS { return ERR_BAD_META }
        }
      }

      let meta_n: usize = if use_meta { mw * mh } else { 1usize }
      let mut meta_img = alloc<u32>(meta_n) in dr
      if 0usize < meta_n { meta_img[0usize] = 0u32 }
      if use_meta {
        let mrc: i64 = decode_image_stream(src, br_st, br_acc, br_nb, mw, mh, false, cl_order, dist_dx, dist_dy, meta_img)
        if mrc < 0i64 { return mrc }
        let mut max_g: usize = 0usize
        for i in 0usize..meta_n {
          let g: usize = ((meta_img[i] >> 8u32) & 65535u32) as usize
          if g > max_g { max_g = g }
        }
        num_groups = max_g + 1usize
        if num_groups > MAX_META_GROUPS { return ERR_BAD_META }
      }

      // Read all prefix code groups into flat pool
      let pool_cap: usize = num_groups * 10240usize
      let mut pool = alloc<u32>(pool_cap) in dr
      let grp_cap: usize = num_groups * 5usize
      let mut grp_off = alloc<usize>(grp_cap) in dr
      let mut cur_off: usize = 0usize

      for g in 0usize..num_groups {
        let gb: usize = g * 5usize
        if gb + 4usize < grp_cap {
          grp_off[gb] = cur_off
          let o0: i64 = read_huff_tree(src, br_st, br_acc, br_nb, g_alpha, cl_order, pool, cur_off, pool_cap)
          if o0 < 0i64 { return o0 }
          cur_off = o0 as usize

          grp_off[gb + 1usize] = cur_off
          let o1: i64 = read_huff_tree(src, br_st, br_acc, br_nb, 256usize, cl_order, pool, cur_off, pool_cap)
          if o1 < 0i64 { return o1 }
          cur_off = o1 as usize

          grp_off[gb + 2usize] = cur_off
          let o2: i64 = read_huff_tree(src, br_st, br_acc, br_nb, 256usize, cl_order, pool, cur_off, pool_cap)
          if o2 < 0i64 { return o2 }
          cur_off = o2 as usize

          grp_off[gb + 3usize] = cur_off
          let o3: i64 = read_huff_tree(src, br_st, br_acc, br_nb, 256usize, cl_order, pool, cur_off, pool_cap)
          if o3 < 0i64 { return o3 }
          cur_off = o3 as usize

          grp_off[gb + 4usize] = cur_off
          let o4: i64 = read_huff_tree(src, br_st, br_acc, br_nb, 40usize, cl_order, pool, cur_off, pool_cap)
          if o4 < 0i64 { return o4 }
          cur_off = o4 as usize
        }
      }

      let cc_zero_n: usize = if cc_size > 0usize && cc_size <= 2048usize { cc_size } else { 1usize }
      let mut ccache = alloc<u32>(2048usize) in dr
      for i in 0usize..cc_zero_n { ccache[i] = 0u32 }

      let mut pos: usize = 0usize
      let mut x: usize = 0usize
      let mut y: usize = 0usize
      let mut cur_g: usize = 0usize
      let mut g_off: usize = if 0usize < grp_cap { grp_off[0usize] } else { 0usize }
      let mut r_off: usize = if 1usize < grp_cap { grp_off[1usize] } else { 0usize }
      let mut b_off: usize = if 2usize < grp_cap { grp_off[2usize] } else { 0usize }
      let mut a_off: usize = if 3usize < grp_cap { grp_off[3usize] } else { 0usize }
      let mut d_off: usize = if 4usize < grp_cap { grp_off[4usize] } else { 0usize }

      // Hoist bit-reader state into registers for tight decode loop
      let src_len: usize = src.len
      let mut bpos: usize = br_st[0usize]
      let bend_raw: usize = br_st[1usize]
      let bend: usize = if bend_raw <= src_len { bend_raw } else { src_len }
      let mut berr: usize = br_st[2usize]
      let mut bacc: u64 = br_acc[0usize]
      let mut bnb: u32 = br_nb[0usize]
      let mut err_rc: i64 = ERR_OK

      while pos < n && pos < dst.len {
        if use_meta {
          let tid: usize = (y >> meta_bits) * mw + (x >> meta_bits)
          if tid < meta_n {
            let ng: usize = ((meta_img[tid] >> 8u32) & 65535u32) as usize
            if ng != cur_g {
              cur_g = ng
              let gb: usize = cur_g * 5usize
              if gb + 4usize < grp_cap {
                g_off = grp_off[gb]
                r_off = grp_off[gb + 1usize]
                b_off = grp_off[gb + 2usize]
                a_off = grp_off[gb + 3usize]
                d_off = grp_off[gb + 4usize]
              }
            }
          }
        }

        // Refill to >= 32 bits when possible (covers G + R without another refill!)
        if bnb < 32u32 {
          if bpos + 4usize <= bend && bpos + 3usize < src_len {
            let w32: u64 = (src[bpos] as u64) | ((src[bpos + 1usize] as u64) << 8u64) | ((src[bpos + 2usize] as u64) << 16u64) | ((src[bpos + 3usize] as u64) << 24u64)
            bacc = bacc | (w32 << (bnb as u64))
            bpos = bpos + 4usize
            bnb = bnb + 32u32
          } else {
            while bnb <= 56u32 && bpos < bend && bpos < src_len {
              bacc = bacc | ((src[bpos] as u64) << (bnb as u64))
              bpos = bpos + 1usize
              bnb = bnb + 8u32
            }
          }
        }

        // Decode Green/Len/CC symbol
        let gidx: usize = g_off + ((bacc as usize) & 255usize)
        let ge: u32 = if gidx < pool_cap { pool[gidx] } else { 0u32 }
        let mut sym: u32 = 0u32
        if (ge & 128u32) == 0u32 {
          let bits: u32 = ge & 127u32
          if bnb < bits { berr = 1usize; err_rc = ERR_TRUNCATED; break }
          bacc = bacc >> (bits as u64); bnb = bnb - bits
          sym = ge >> 8u32
        } else {
          if bnb < 8u32 { berr = 1usize; err_rc = ERR_TRUNCATED; break }
          bacc = bacc >> 8u64; bnb = bnb - 8u32
          let sb: u32 = ge & 127u32
          let si: usize = ((ge >> 8u32) as usize) + ((bacc & ((1u64 << (sb as u64)) - 1u64)) as usize)
          let se: u32 = if si < pool_cap { pool[si] } else { 0u32 }
          let b2: u32 = se & 127u32
          if bnb < b2 { berr = 1usize; err_rc = ERR_TRUNCATED; break }
          bacc = bacc >> (b2 as u64); bnb = bnb - b2
          sym = se >> 8u32
        }

        if sym < 256u32 {
          // Decode R (already >= 17 bits in bacc if not near EOF)
          let ridx: usize = r_off + ((bacc as usize) & 255usize)
          let re: u32 = if ridx < pool_cap { pool[ridx] } else { 0u32 }
          let mut r: u32 = 0u32
          if (re & 128u32) == 0u32 {
            let bits: u32 = re & 127u32
            if bnb < bits { berr = 1usize; err_rc = ERR_TRUNCATED; break }
            bacc = bacc >> (bits as u64); bnb = bnb - bits
            r = re >> 8u32
          } else {
            if bnb < 8u32 { berr = 1usize; err_rc = ERR_TRUNCATED; break }
            bacc = bacc >> 8u64; bnb = bnb - 8u32
            let sb: u32 = re & 127u32
            let si: usize = ((re >> 8u32) as usize) + ((bacc & ((1u64 << (sb as u64)) - 1u64)) as usize)
            let se: u32 = if si < pool_cap { pool[si] } else { 0u32 }
            let b2: u32 = se & 127u32
            if bnb < b2 { berr = 1usize; err_rc = ERR_TRUNCATED; break }
            bacc = bacc >> (b2 as u64); bnb = bnb - b2
            r = se >> 8u32
          }

          // Refill once for B + A
          if bnb < 32u32 {
            if bpos + 4usize <= bend && bpos + 3usize < src_len {
              let w32: u64 = (src[bpos] as u64) | ((src[bpos + 1usize] as u64) << 8u64) | ((src[bpos + 2usize] as u64) << 16u64) | ((src[bpos + 3usize] as u64) << 24u64)
              bacc = bacc | (w32 << (bnb as u64))
              bpos = bpos + 4usize
              bnb = bnb + 32u32
            } else {
              while bnb <= 56u32 && bpos < bend && bpos < src_len {
                bacc = bacc | ((src[bpos] as u64) << (bnb as u64))
                bpos = bpos + 1usize
                bnb = bnb + 8u32
              }
            }
          }

          // Decode B
          let bidx: usize = b_off + ((bacc as usize) & 255usize)
          let be: u32 = if bidx < pool_cap { pool[bidx] } else { 0u32 }
          let mut b: u32 = 0u32
          if (be & 128u32) == 0u32 {
            let bits: u32 = be & 127u32
            if bnb < bits { berr = 1usize; err_rc = ERR_TRUNCATED; break }
            bacc = bacc >> (bits as u64); bnb = bnb - bits
            b = be >> 8u32
          } else {
            if bnb < 8u32 { berr = 1usize; err_rc = ERR_TRUNCATED; break }
            bacc = bacc >> 8u64; bnb = bnb - 8u32
            let sb: u32 = be & 127u32
            let si: usize = ((be >> 8u32) as usize) + ((bacc & ((1u64 << (sb as u64)) - 1u64)) as usize)
            let se: u32 = if si < pool_cap { pool[si] } else { 0u32 }
            let b2: u32 = se & 127u32
            if bnb < b2 { berr = 1usize; err_rc = ERR_TRUNCATED; break }
            bacc = bacc >> (b2 as u64); bnb = bnb - b2
            b = se >> 8u32
          }

          // Decode A
          let aidx: usize = a_off + ((bacc as usize) & 255usize)
          let ae: u32 = if aidx < pool_cap { pool[aidx] } else { 0u32 }
          let mut a: u32 = 0u32
          if (ae & 128u32) == 0u32 {
            let bits: u32 = ae & 127u32
            if bnb < bits { berr = 1usize; err_rc = ERR_TRUNCATED; break }
            bacc = bacc >> (bits as u64); bnb = bnb - bits
            a = ae >> 8u32
          } else {
            if bnb < 8u32 { berr = 1usize; err_rc = ERR_TRUNCATED; break }
            bacc = bacc >> 8u64; bnb = bnb - 8u32
            let sb: u32 = ae & 127u32
            let si: usize = ((ae >> 8u32) as usize) + ((bacc & ((1u64 << (sb as u64)) - 1u64)) as usize)
            let se: u32 = if si < pool_cap { pool[si] } else { 0u32 }
            let b2: u32 = se & 127u32
            if bnb < b2 { berr = 1usize; err_rc = ERR_TRUNCATED; break }
            bacc = bacc >> (b2 as u64); bnb = bnb - b2
            a = se >> 8u32
          }

          let px: u32 = (a << 24u32) | (r << 16u32) | (sym << 8u32) | b
          dst[pos] = px
          if cc_bits > 0u32 { ccache[cc_hash(px, cc_shift) & 2047usize] = px }
          pos = pos + 1usize
          if use_meta {
            x = x + 1usize
            if x == w { x = 0usize; y = y + 1usize }
          }
        } else if sym < 280u32 {
          let lcode: u32 = sym - 256u32
          let mut mlen: usize = 0usize
          if lcode < 4u32 {
            mlen = (lcode + 1u32) as usize
          } else {
            let eb: u32 = (lcode - 2u32) >> 1u32
            if bnb < eb {
              if bpos + 4usize <= bend && bpos + 3usize < src_len {
                let w32: u64 = (src[bpos] as u64) | ((src[bpos + 1usize] as u64) << 8u64) | ((src[bpos + 2usize] as u64) << 16u64) | ((src[bpos + 3usize] as u64) << 24u64)
                bacc = bacc | (w32 << (bnb as u64))
                bpos = bpos + 4usize; bnb = bnb + 32u32
              } else {
                while bnb <= 56u32 && bpos < bend && bpos < src_len {
                  bacc = bacc | ((src[bpos] as u64) << (bnb as u64))
                  bpos = bpos + 1usize; bnb = bnb + 8u32
                }
              }
            }
            if bnb < eb { berr = 1usize; err_rc = ERR_TRUNCATED; break }
            let ev: u32 = (bacc & ((1u64 << (eb as u64)) - 1u64)) as u32
            bacc = bacc >> (eb as u64); bnb = bnb - eb
            mlen = ((((2u32 + (lcode & 1u32)) << eb) + ev) + 1u32) as usize
          }

          if bnb < 32u32 {
            if bpos + 4usize <= bend && bpos + 3usize < src_len {
              let w32: u64 = (src[bpos] as u64) | ((src[bpos + 1usize] as u64) << 8u64) | ((src[bpos + 2usize] as u64) << 16u64) | ((src[bpos + 3usize] as u64) << 24u64)
              bacc = bacc | (w32 << (bnb as u64))
              bpos = bpos + 4usize; bnb = bnb + 32u32
            } else {
              while bnb <= 56u32 && bpos < bend && bpos < src_len {
                bacc = bacc | ((src[bpos] as u64) << (bnb as u64))
                bpos = bpos + 1usize; bnb = bnb + 8u32
              }
            }
          }

          let didx: usize = d_off + ((bacc as usize) & 255usize)
          let de: u32 = if didx < pool_cap { pool[didx] } else { 0u32 }
          let mut dsym: u32 = 0u32
          if (de & 128u32) == 0u32 {
            let bits: u32 = de & 127u32
            if bnb < bits { berr = 1usize; err_rc = ERR_TRUNCATED; break }
            bacc = bacc >> (bits as u64); bnb = bnb - bits
            dsym = de >> 8u32
          } else {
            if bnb < 8u32 { berr = 1usize; err_rc = ERR_TRUNCATED; break }
            bacc = bacc >> 8u64; bnb = bnb - 8u32
            let sb: u32 = de & 127u32
            let si: usize = ((de >> 8u32) as usize) + ((bacc & ((1u64 << (sb as u64)) - 1u64)) as usize)
            let se: u32 = if si < pool_cap { pool[si] } else { 0u32 }
            let b2: u32 = se & 127u32
            if bnb < b2 { berr = 1usize; err_rc = ERR_TRUNCATED; break }
            bacc = bacc >> (b2 as u64); bnb = bnb - b2
            dsym = se >> 8u32
          }
          if dsym >= 40u32 { err_rc = ERR_BAD_LZ77; break }

          let mut pcode: u32 = 0u32
          if dsym < 4u32 {
            pcode = dsym + 1u32
          } else {
            let eb: u32 = (dsym - 2u32) >> 1u32
            if bnb < eb {
              if bpos + 4usize <= bend && bpos + 3usize < src_len {
                let w32: u64 = (src[bpos] as u64) | ((src[bpos + 1usize] as u64) << 8u64) | ((src[bpos + 2usize] as u64) << 16u64) | ((src[bpos + 3usize] as u64) << 24u64)
                bacc = bacc | (w32 << (bnb as u64))
                bpos = bpos + 4usize; bnb = bnb + 32u32
              } else {
                while bnb <= 56u32 && bpos < bend && bpos < src_len {
                  bacc = bacc | ((src[bpos] as u64) << (bnb as u64))
                  bpos = bpos + 1usize; bnb = bnb + 8u32
                }
              }
            }
            if bnb < eb { berr = 1usize; err_rc = ERR_TRUNCATED; break }
            let ev: u32 = (bacc & ((1u64 << (eb as u64)) - 1u64)) as u32
            bacc = bacc >> (eb as u64); bnb = bnb - eb
            pcode = ((2u32 + (dsym & 1u32)) << eb) + ev + 1u32
          }

          let dist: usize = dist_from_plane_code(w, pcode, dist_dx, dist_dy)
          if dist == 0usize || dist > pos || pos + mlen > n { err_rc = ERR_BAD_LZ77; break }
          let dend: usize = pos + mlen
          if dend <= dst.len {
            if dist == 1usize {
              let v: u32 = dst[pos - 1usize]
              for di in pos..dend { dst[di] = v }
              if cc_bits > 0u32 { ccache[cc_hash(v, cc_shift) & 2047usize] = v }
            } else {
              let mut si: usize = pos - dist
              if cc_bits > 0u32 {
                for di in pos..dend {
                  let v: u32 = if si < dst.len { dst[si] } else { 0u32 }
                  dst[di] = v
                  ccache[cc_hash(v, cc_shift) & 2047usize] = v
                  si = si + 1usize
                }
              } else {
                for di in pos..dend {
                  let v: u32 = if si < dst.len { dst[si] } else { 0u32 }
                  dst[di] = v
                  si = si + 1usize
                }
              }
            }
          }
          pos = dend
          if use_meta {
            y = pos / w
            x = pos - y * w
          }
        } else {
          let cidx: usize = (sym - 280u32) as usize
          if cidx >= cc_size { err_rc = ERR_BAD_CCACHE; break }
          let px: u32 = ccache[cidx & 2047usize]
          dst[pos] = px
          pos = pos + 1usize
          if use_meta {
            x = x + 1usize
            if x == w { x = 0usize; y = y + 1usize }
          }
        }
      }

      br_st[0usize] = bpos
      br_st[2usize] = berr
      br_acc[0usize] = bacc
      br_nb[0usize] = bnb
      if err_rc < 0i64 { return err_rc }
    }
    return ERR_OK
  }
  ERR_CAPACITY
}

// ============================================================================
// Section 7: Top-Level RIFF WEBP / VP8L Container Encoder & Decoder
// ============================================================================

fn has_alpha_used(px: &[u32], n: usize) -> u32 {
  if n > px.len { return 0u32 }
  for i in 0usize..n {
    if (px[i] >> 24u32) != 255u32 { return 1u32 }
  }
  0u32
}

// Encode ARGB pixel buffer `px[0..w*h]` into RIFF/VP8L `out[0..out.len()]`.
// mode: MODE_AUTO(0), MODE_RAW(1), MODE_SG(2), MODE_PRED(3), MODE_COLOR(4), MODE_PALETTE(5), MODE_META(6)
// forced_pred_mode: -1 for auto (0..13 per block), or 0..13 to force a specific predictor mode.
// Returns encoded byte length (>0) or negative ERR_*.
fn webp_encode_mem(
  px: &[u32],
  w: usize,
  h: usize,
  mode: i32,
  forced_pred_mode: i32,
  cl_order: &[u32],
  dist_inv: &[u32],
  out: &mut [u8],
  mode_hist: &mut [u32],
  stats_out: &mut [u64]
) -> i64 {
  if w == 0usize || h == 0usize || w > MAX_DIM || h > MAX_DIM { return ERR_CAPACITY }
  let n: usize = w * h
  if n > MAX_PIXELS || n > px.len || out.len < 32usize { return ERR_CAPACITY }

  let alpha_used: u32 = has_alpha_used(px, n)

  region er {
    let mut bw_st = alloc<usize>(3usize) in er
    let mut bw_acc = alloc<u64>(1usize) in er
    let mut bw_nb = alloc<u32>(1usize) in er
    // Leave 20 bytes for RIFF(12) + VP8L(8) header
    bw_init(bw_st, bw_acc, bw_nb, 20usize, out.len - 1usize)

    // VP8L 40-bit header: 0x2f, (w-1):14, (h-1):14, alpha_is_used:1, version=0:3
    bw_put(out, bw_st, bw_acc, bw_nb, 47u32, 8u32)
    bw_put(out, bw_st, bw_acc, bw_nb, (w - 1usize) as u32, 14u32)
    bw_put(out, bw_st, bw_acc, bw_nb, (h - 1usize) as u32, 14u32)
    bw_put(out, bw_st, bw_acc, bw_nb, alpha_used, 1u32)
    bw_put(out, bw_st, bw_acc, bw_nb, 0u32, 3u32)

    let mut cur_w: usize = w
    let mut use_lz77: bool = true
    let mut cc_bits: u32 = 6u32
    let mut use_meta: bool = false
    let mut dummy_st = alloc<u64>(4usize) in er

    if mode == MODE_RAW {
      bw_put(out, bw_st, bw_acc, bw_nb, 0u32, 1u32)
      encode_image_stream(out, bw_st, bw_acc, bw_nb, px, cur_w, h, true, 0u32, false, false, cl_order, dist_inv, stats_out)
    } else if mode == MODE_SG {
      let mut work_a = alloc<u32>(n) in er
      bw_put(out, bw_st, bw_acc, bw_nb, 1u32, 1u32)
      bw_put(out, bw_st, bw_acc, bw_nb, 2u32, 2u32)
      subtract_green_forward(px, work_a, n)
      bw_put(out, bw_st, bw_acc, bw_nb, 0u32, 1u32)
      encode_image_stream(out, bw_st, bw_acc, bw_nb, work_a, cur_w, h, true, 0u32, false, false, cl_order, dist_inv, stats_out)
    } else if mode == MODE_PRED {
      let mut work_a = alloc<u32>(n) in er
      let sb: usize = if w >= 16usize && h >= 16usize { 4usize } else { 2usize }
      let pbw: usize = subsample_size(w, sb)
      let pbh: usize = subsample_size(h, sb)
      let mut pimg = alloc<u32>(pbw * pbh) in er
      predictor_forward(px, w, h, sb, forced_pred_mode, pimg, work_a, mode_hist)
      bw_put(out, bw_st, bw_acc, bw_nb, 1u32, 1u32)
      bw_put(out, bw_st, bw_acc, bw_nb, 0u32, 2u32)
      bw_put(out, bw_st, bw_acc, bw_nb, (sb - 2usize) as u32, 3u32)
      encode_image_stream(out, bw_st, bw_acc, bw_nb, pimg, pbw, pbh, false, 0u32, false, false, cl_order, dist_inv, dummy_st)
      bw_put(out, bw_st, bw_acc, bw_nb, 0u32, 1u32)
      encode_image_stream(out, bw_st, bw_acc, bw_nb, work_a, cur_w, h, true, 0u32, false, false, cl_order, dist_inv, stats_out)
    } else if mode == MODE_COLOR {
      let mut work_a = alloc<u32>(n) in er
      let sb: usize = if w >= 32usize && h >= 32usize { 5usize } else { 2usize }
      let cbw: usize = subsample_size(w, sb)
      let cbh: usize = subsample_size(h, sb)
      let mut cimg = alloc<u32>(cbw * cbh) in er
      color_tx_forward(px, w, h, sb, cimg, work_a)
      bw_put(out, bw_st, bw_acc, bw_nb, 1u32, 1u32)
      bw_put(out, bw_st, bw_acc, bw_nb, 1u32, 2u32)
      bw_put(out, bw_st, bw_acc, bw_nb, (sb - 2usize) as u32, 3u32)
      encode_image_stream(out, bw_st, bw_acc, bw_nb, cimg, cbw, cbh, false, 0u32, false, false, cl_order, dist_inv, dummy_st)
      bw_put(out, bw_st, bw_acc, bw_nb, 0u32, 1u32)
      encode_image_stream(out, bw_st, bw_acc, bw_nb, work_a, cur_w, h, true, 0u32, false, false, cl_order, dist_inv, stats_out)
    } else if mode == MODE_PALETTE {
      let mut pal = alloc<u32>(256usize) in er
      let pal_len: usize = extract_palette(px, n, pal)
      if pal_len > 0usize && pal_len <= 256usize {
        let mut work_a = alloc<u32>(n) in er
        let mut pal_delta = alloc<u32>(pal_len) in er
        cur_w = color_index_forward(px, w, h, pal, pal_len, pal_delta, work_a)
        bw_put(out, bw_st, bw_acc, bw_nb, 1u32, 1u32)
        bw_put(out, bw_st, bw_acc, bw_nb, 3u32, 2u32)
        bw_put(out, bw_st, bw_acc, bw_nb, (pal_len - 1usize) as u32, 8u32)
        encode_image_stream(out, bw_st, bw_acc, bw_nb, pal_delta, pal_len, 1usize, false, 0u32, false, false, cl_order, dist_inv, dummy_st)
        cc_bits = if pal_len > 4usize { 4u32 } else { 0u32 }
        bw_put(out, bw_st, bw_acc, bw_nb, 0u32, 1u32)
        encode_image_stream(out, bw_st, bw_acc, bw_nb, work_a, cur_w, h, true, cc_bits, use_lz77, false, cl_order, dist_inv, stats_out)
      } else {
        bw_put(out, bw_st, bw_acc, bw_nb, 0u32, 1u32)
        encode_image_stream(out, bw_st, bw_acc, bw_nb, px, cur_w, h, true, cc_bits, use_lz77, false, cl_order, dist_inv, stats_out)
      }
    } else {
      // MODE_AUTO or MODE_META (zero-copy ping-pong between work_a and work_b!)
      let mut pal = alloc<u32>(256usize) in er
      let mut used_pal: bool = false
      if mode == MODE_AUTO && n >= 16usize {
        let pal_len: usize = extract_palette(px, n, pal)
        if pal_len > 0usize && pal_len <= 256usize {
          let mut work_a = alloc<u32>(n) in er
          let mut pal_delta = alloc<u32>(pal_len) in er
          cur_w = color_index_forward(px, w, h, pal, pal_len, pal_delta, work_a)
          bw_put(out, bw_st, bw_acc, bw_nb, 1u32, 1u32)
          bw_put(out, bw_st, bw_acc, bw_nb, 3u32, 2u32)
          bw_put(out, bw_st, bw_acc, bw_nb, (pal_len - 1usize) as u32, 8u32)
          encode_image_stream(out, bw_st, bw_acc, bw_nb, pal_delta, pal_len, 1usize, false, 0u32, false, false, cl_order, dist_inv, dummy_st)
          cc_bits = if pal_len > 16usize { 4u32 } else { 0u32 }
          bw_put(out, bw_st, bw_acc, bw_nb, 0u32, 1u32)
          encode_image_stream(out, bw_st, bw_acc, bw_nb, work_a, cur_w, h, true, cc_bits, use_lz77, false, cl_order, dist_inv, stats_out)
          used_pal = true
        }
      }
      if !used_pal {
        let mut work_a = alloc<u32>(n) in er
        let mut in_b: bool = false
        // 1) Subtract-Green (Transform 2): px -> work_a
        if n >= 16usize {
          bw_put(out, bw_st, bw_acc, bw_nb, 1u32, 1u32)
          bw_put(out, bw_st, bw_acc, bw_nb, 2u32, 2u32)
          subtract_green_forward(px, work_a, n)
        } else {
          for i in 0usize..n { work_a[i] = px[i] }
        }
        let mut work_b = alloc<u32>(if w >= 8usize && h >= 8usize { n } else { 1usize }) in er
        // 2) Predictor Transform (Transform 0, modes 0..13): work_a -> work_b
        if w >= 8usize && h >= 8usize {
          let sb: usize = if w >= 32usize && h >= 32usize { 4usize } else { 2usize }
          let pbw: usize = subsample_size(w, sb)
          let pbh: usize = subsample_size(h, sb)
          let mut pimg = alloc<u32>(pbw * pbh) in er
          predictor_forward(work_a, w, h, sb, forced_pred_mode, pimg, work_b, mode_hist)
          in_b = true
          bw_put(out, bw_st, bw_acc, bw_nb, 1u32, 1u32)
          bw_put(out, bw_st, bw_acc, bw_nb, 0u32, 2u32)
          bw_put(out, bw_st, bw_acc, bw_nb, (sb - 2usize) as u32, 3u32)
          encode_image_stream(out, bw_st, bw_acc, bw_nb, pimg, pbw, pbh, false, 0u32, false, false, cl_order, dist_inv, dummy_st)
        }
        // 3) Color Transform (Transform 1, cross-channel decorrelation): work_b -> work_a
        if w >= 16usize && h >= 16usize {
          let sb: usize = if w >= 64usize && h >= 64usize { 5usize } else { 3usize }
          let cbw: usize = subsample_size(w, sb)
          let cbh: usize = subsample_size(h, sb)
          let mut cimg = alloc<u32>(cbw * cbh) in er
          if in_b {
            color_tx_forward(work_b, w, h, sb, cimg, work_a)
            in_b = false
          } else {
            color_tx_forward(work_a, w, h, sb, cimg, work_b)
            in_b = true
          }
          bw_put(out, bw_st, bw_acc, bw_nb, 1u32, 1u32)
          bw_put(out, bw_st, bw_acc, bw_nb, 1u32, 2u32)
          bw_put(out, bw_st, bw_acc, bw_nb, (sb - 2usize) as u32, 3u32)
          encode_image_stream(out, bw_st, bw_acc, bw_nb, cimg, cbw, cbh, false, 0u32, false, false, cl_order, dist_inv, dummy_st)
        }
        cc_bits = if n >= 64usize { 6u32 } else { 0u32 }
        use_meta = (mode == MODE_META) || (w >= 64usize && h >= 64usize)
        bw_put(out, bw_st, bw_acc, bw_nb, 0u32, 1u32)
        if in_b {
          encode_image_stream(out, bw_st, bw_acc, bw_nb, work_b, cur_w, h, true, cc_bits, use_lz77, use_meta, cl_order, dist_inv, stats_out)
        } else {
          encode_image_stream(out, bw_st, bw_acc, bw_nb, work_a, cur_w, h, true, cc_bits, use_lz77, use_meta, cl_order, dist_inv, stats_out)
        }
      }
    }

    let end_pos: usize = bw_finish(out, bw_st, bw_acc, bw_nb)
    if bw_st[2usize] != 0usize { return ERR_CAPACITY }

    let vp8l_len: usize = end_pos - 20usize
    let mut total_len: usize = end_pos
    if (vp8l_len & 1usize) == 1usize {
      if total_len >= out.len { return ERR_CAPACITY }
      out[total_len] = 0u8
      total_len = total_len + 1usize
    }

    // Write RIFF + file_size + WEBP + VP8L + vp8l_len
    if out.len >= 20usize {
      out[0usize] = 82u8; out[1usize] = 73u8; out[2usize] = 70u8; out[3usize] = 70u8 // RIFF
      store_le32(out, 4usize, (total_len - 8usize) as u32)
      out[8usize] = 87u8; out[9usize] = 69u8; out[10usize] = 66u8; out[11usize] = 80u8 // WEBP
      out[12usize] = 86u8; out[13usize] = 80u8; out[14usize] = 56u8; out[15usize] = 76u8 // VP8L
      store_le32(out, 16usize, vp8l_len as u32)
    }

    total_len as i64
  }
}

// Parse RIFF/WEBP container and validate header, returning VP8L chunk start/len and dimensions.
// info_out (len >= 5): [0]=vp8l_start, [1]=vp8l_len, [2]=width, [3]=height, [4]=alpha_is_used
fn webp_parse_header(src: &[u8], src_len: usize, info_out: &mut [usize]) -> i64 {
  if src_len < 25usize || src_len > src.len || info_out.len < 5usize { return ERR_BAD_RIFF }
  if src.len >= 25usize && info_out.len >= 5usize {
    if src[0usize] != 82u8 || src[1usize] != 73u8 || src[2usize] != 70u8 || src[3usize] != 70u8 { return ERR_BAD_RIFF }
    let riff_sz: usize = load_le32(src, 4usize) as usize
    if riff_sz < 17usize || riff_sz + 8usize != src_len { return ERR_BAD_RIFF }
    if src[8usize] != 87u8 || src[9usize] != 69u8 || src[10usize] != 66u8 || src[11usize] != 80u8 { return ERR_BAD_RIFF }

    let mut pos: usize = 12usize
    let mut found_vp8l: bool = false
    let mut vp8l_off: usize = 0usize
    let mut vp8l_len: usize = 0usize
    while pos < src_len {
      if pos + 8usize > src_len { return ERR_BAD_RIFF }
      let c0: u8 = src[pos]; let c1: u8 = src[pos + 1usize]; let c2: u8 = src[pos + 2usize]; let c3: u8 = src[pos + 3usize]
      let csz: usize = load_le32(src, pos + 4usize) as usize
      let cdata: usize = pos + 8usize
      if cdata + csz > src_len { return ERR_TRUNCATED }
      let pad: usize = csz & 1usize
      if cdata + csz + pad > src_len { return ERR_TRUNCATED }
      if pad == 1usize {
        let pidx: usize = cdata + csz
        if pidx < src_len && src[pidx] != 0u8 { return ERR_TRAILING }
      }

      if c0 == 86u8 && c1 == 80u8 && c2 == 56u8 && c3 == 76u8 { // "VP8L"
        if found_vp8l { return ERR_BAD_VP8L }
        found_vp8l = true
        vp8l_off = cdata
        vp8l_len = csz
      } else if c0 == 86u8 && c1 == 80u8 && c2 == 56u8 && c3 == 32u8 { // lossy "VP8 "
        return ERR_BAD_VP8L
      } else if c0 == 86u8 && c1 == 80u8 && c2 == 56u8 && c3 == 88u8 { // "VP8X"
        if csz != 10usize { return ERR_BAD_RIFF }
        if cdata < src_len && (src[cdata] & 2u8) != 0u8 { return ERR_BAD_VP8L }
      } else if (c0 == 73u8 && c1 == 67u8 && c2 == 67u8 && c3 == 80u8) ||
                (c0 == 69u8 && c1 == 88u8 && c2 == 73u8 && c3 == 70u8) ||
                (c0 == 88u8 && c1 == 77u8 && c2 == 80u8 && c3 == 32u8) {
        let _skip: usize = csz
      } else {
        return ERR_BAD_VP8L
      }
      pos = cdata + csz + pad
    }
    if !found_vp8l || vp8l_len < 5usize || vp8l_off + 5usize > src_len { return ERR_BAD_VP8L }
    if src[vp8l_off] != 47u8 { return ERR_BAD_VP8L } // signature 0x2f

    let hdr: u32 = load_le32(src, vp8l_off + 1usize)
    let w: usize = ((hdr & 16383u32) as usize) + 1usize
    let h: usize = (((hdr >> 14u32) & 16383u32) as usize) + 1usize
    let alpha: usize = ((hdr >> 28u32) & 1u32) as usize
    let ver: u32 = (hdr >> 29u32) & 7u32
    if ver != 0u32 { return ERR_BAD_VERSION }
    if w > MAX_DIM || h > MAX_DIM || w * h > MAX_PIXELS { return ERR_CAPACITY }

    info_out[0usize] = vp8l_off
    info_out[1usize] = vp8l_len
    info_out[2usize] = w
    info_out[3usize] = h
    info_out[4usize] = alpha
    return ERR_OK
  }
  ERR_BAD_RIFF
}

// Full fail-closed RIFF/VP8L decoder into `dst[0..w*h]` (ARGB u32).
fn webp_decode_mem(
  src: &[u8],
  src_len: usize,
  cl_order: &[u32],
  dist_dx: &[i32],
  dist_dy: &[i32],
  dst: &mut [u32],
  out_meta: &mut [usize]
) -> i64 {
  region dr {
    let mut info = alloc<usize>(8usize) in dr
    let hrc: i64 = webp_parse_header(src, src_len, info)
    if hrc < 0i64 { return hrc }

    let vp8l_off: usize = info[0usize]
    let vp8l_len: usize = info[1usize]
    let orig_w: usize = info[2usize]
    let h: usize = info[3usize]
    let alpha: usize = info[4usize]
    let orig_n: usize = orig_w * h
    if orig_n > dst.len { return ERR_CAPACITY }

    let mut br_st = alloc<usize>(3usize) in dr
    let mut br_acc = alloc<u64>(1usize) in dr
    let mut br_nb = alloc<u32>(1usize) in dr
    br_init(br_st, br_acc, br_nb, vp8l_off + 5usize, vp8l_off + vp8l_len)

    // Parse up to 4 unique transforms
    let mut seen = alloc<u8>(4usize) in dr
    for i in 0usize..4usize { seen[i] = 0u8 }
    let mut tx_type = alloc<u32>(4usize) in dr
    let mut tx_bits = alloc<usize>(4usize) in dr
    let mut tx_w_before = alloc<usize>(4usize) in dr
    let mut tx_w_after = alloc<usize>(4usize) in dr
    let mut tx_pal_len = alloc<usize>(4usize) in dr
    let mut ntx: usize = 0usize

    let mut pal_buf = alloc<u32>(256usize) in dr
    let max_sub: usize = subsample_size(orig_w, 2usize) * subsample_size(h, 2usize)
    let sub_alloc: usize = if max_sub > 0usize { max_sub } else { 1usize }
    let mut pred_data = alloc<u32>(sub_alloc) in dr
    let mut color_data = alloc<u32>(sub_alloc) in dr

    let mut cur_w: usize = orig_w
    while br_read(src, br_st, br_acc, br_nb, 1u32) == 1u32 {
      if br_st[2usize] != 0usize { return ERR_TRUNCATED }
      if ntx >= 4usize { return ERR_BAD_TRANSFORM }
      let tt: u32 = br_read(src, br_st, br_acc, br_nb, 2u32)
      if br_st[2usize] != 0usize { return ERR_TRUNCATED }
      let ttu: usize = (tt as usize) & 3usize
      if seen[ttu] != 0u8 { return ERR_BAD_TRANSFORM }
      seen[ttu] = 1u8
      tx_type[ntx] = tt
      tx_w_before[ntx] = cur_w

      if tt == 0u32 {
        let sb: usize = (br_read(src, br_st, br_acc, br_nb, 3u32) as usize) + 2usize
        if br_st[2usize] != 0usize { return ERR_TRUNCATED }
        let bw: usize = subsample_size(cur_w, sb)
        let bh: usize = subsample_size(h, sb)
        if bw * bh > sub_alloc { return ERR_CAPACITY }
        let rc: i64 = decode_image_stream(src, br_st, br_acc, br_nb, bw, bh, false, cl_order, dist_dx, dist_dy, pred_data)
        if rc < 0i64 { return rc }
        tx_bits[ntx] = sb
        tx_w_after[ntx] = cur_w
      } else if tt == 1u32 {
        let sb: usize = (br_read(src, br_st, br_acc, br_nb, 3u32) as usize) + 2usize
        if br_st[2usize] != 0usize { return ERR_TRUNCATED }
        let bw: usize = subsample_size(cur_w, sb)
        let bh: usize = subsample_size(h, sb)
        if bw * bh > sub_alloc { return ERR_CAPACITY }
        let rc: i64 = decode_image_stream(src, br_st, br_acc, br_nb, bw, bh, false, cl_order, dist_dx, dist_dy, color_data)
        if rc < 0i64 { return rc }
        tx_bits[ntx] = sb
        tx_w_after[ntx] = cur_w
      } else if tt == 2u32 {
        tx_bits[ntx] = 0usize
        tx_w_after[ntx] = cur_w
      } else {
        let pal_len: usize = (br_read(src, br_st, br_acc, br_nb, 8u32) as usize) + 1usize
        if br_st[2usize] != 0usize { return ERR_TRUNCATED }
        let rc: i64 = decode_image_stream(src, br_st, br_acc, br_nb, pal_len, 1usize, false, cl_order, dist_dx, dist_dy, pal_buf)
        if rc < 0i64 { return rc }
        let wb: usize = palette_width_bits(pal_len)
        cur_w = subsample_size(cur_w, wb)
        tx_bits[ntx] = wb
        tx_pal_len[ntx] = pal_len
        tx_w_after[ntx] = cur_w
      }
      ntx = ntx + 1usize
    }
    if br_st[2usize] != 0usize { return ERR_TRUNCATED }

    // Decode main image stream directly into dst[0..cur_w*h] (zero redundant copy!)
    let mrc: i64 = decode_image_stream(src, br_st, br_acc, br_nb, cur_w, h, true, cl_order, dist_dx, dist_dy, dst)
    if mrc < 0i64 { return mrc }

    // Fail-closed check for non-zero trailing garbage bytes past decoded stream
    let unread_bytes: usize = (br_st[1usize] - br_st[0usize]) + ((br_nb[0usize] / 8u32) as usize)
    if unread_bytes > 1usize { return ERR_TRAILING }

    // Apply inverse transforms in reverse order!
    let mut ti: usize = ntx
    while ti > 0usize {
      ti = ti - 1usize
      if ti < 4usize {
        let tt: u32 = tx_type[ti]
        let tw: usize = tx_w_after[ti]
        if tt == 0u32 {
          let prc: i64 = predictor_inverse(dst, tw, h, tx_bits[ti], pred_data)
          if prc < 0i64 { return prc }
        } else if tt == 1u32 {
          color_tx_inverse(dst, tw, h, tx_bits[ti], color_data)
        } else if tt == 2u32 {
          subtract_green_inverse(dst, tw * h)
        } else {
          let ow: usize = tx_w_before[ti]
          let twn: usize = tw * h
          region ci {
            let mut tmp_px = alloc<u32>(if twn > 0usize { twn } else { 1usize }) in ci
            if twn <= dst.len {
              for i in 0usize..twn { tmp_px[i] = dst[i] }
            }
            color_index_inverse(tmp_px, tw, ow, h, pal_buf, tx_pal_len[ti], dst)
          }
        }
      }
    }

    if out_meta.len >= 4usize {
      out_meta[0usize] = orig_w
      out_meta[1usize] = h
      out_meta[2usize] = alpha
      out_meta[3usize] = ntx
    }
    ERR_OK
  }
}

// ============================================================================
// Section 8: PAM (P7), PPM (P6), and TGA (Type 2 & 10) Image File I/O
// ============================================================================

fn is_space_u8(c: u8) -> bool {
  c == 32u8 || c == 9u8 || c == 10u8 || c == 13u8
}

fn skip_pnm_ws(buf: &[u8], len: usize, pos_in: usize) -> usize {
  let mut p: usize = pos_in
  while p < len && p < buf.len {
    if is_space_u8(buf[p]) { p = p + 1usize }
    else if buf[p] == 35u8 { // '#' comment
      while p < len && p < buf.len && buf[p] != 10u8 { p = p + 1usize }
    } else { break }
  }
  p
}

fn parse_pnm_int(buf: &[u8], len: usize, pos_arr: &mut [usize]) -> i64 {
  if pos_arr.len < 1usize { return -1i64 }
  if pos_arr.len >= 1usize {
    let p0: usize = skip_pnm_ws(buf, len, pos_arr[0usize])
    let mut p: usize = p0
    while p < len && p < buf.len && buf[p] >= 48u8 && buf[p] <= 57u8 { p = p + 1usize }
    if p == p0 { return -1i64 }
    let v: i64 = parse_u64_strict(buf, p0, p)
    pos_arr[0usize] = p
    return v
  }
  -1i64
}

fn read_px_argb(buf: &[u8], o: usize, bypp: usize, is_bgr: bool) -> u32 {
  if o + bypp > buf.len { return 0xff000000u32 }
  let c0: u32 = buf[o] as u32
  let c1: u32 = buf[o + 1usize] as u32
  let c2: u32 = buf[o + 2usize] as u32
  let a: u32 = if bypp == 4usize { buf[o + 3usize] as u32 } else { 255u32 }
  if is_bgr { (a << 24u32) | (c2 << 16u32) | (c1 << 8u32) | c0 }
  else { (a << 24u32) | (c0 << 16u32) | (c1 << 8u32) | c2 }
}

// Parse PAM (P7), PPM (P6), or TGA (type 2 / type 10, 24/32-bit) into ARGB u32 `dst`.
// info_out: [0]=w, [1]=h
fn read_raw_image_mem(buf: &[u8], len: usize, dst: &mut [u32], info_out: &mut [usize]) -> bool {
  if len < 12usize || len > buf.len || info_out.len < 2usize { return false }
  if len >= 12usize && len <= buf.len && info_out.len >= 2usize {
    // P6 PPM (RGB8)
    if buf[0usize] == 80u8 && buf[1usize] == 54u8 && is_space_u8(buf[2usize]) {
      region r {
        let mut pa = alloc<usize>(1usize) in r
        pa[0usize] = 2usize
        let w_i: i64 = parse_pnm_int(buf, len, pa)
        let h_i: i64 = parse_pnm_int(buf, len, pa)
        let mv_i: i64 = parse_pnm_int(buf, len, pa)
        if w_i <= 0i64 || h_i <= 0i64 || mv_i != 255i64 { return false }
        let w: usize = w_i as usize
        let h: usize = h_i as usize
        let total: usize = w * h
        if w > MAX_DIM || h > MAX_DIM || total > dst.len { return false }
        let mut p: usize = pa[0usize]
        if p >= len || p >= buf.len || !is_space_u8(buf[p]) { return false }
        p = p + 1usize
        if p + total * 3usize != len { return false }
        for i in 0usize..total { dst[i] = read_px_argb(buf, p + i * 3usize, 3usize, false) }
        info_out[0usize] = w; info_out[1usize] = h
        return true
      }
    }

    // P7 PAM (RGBA8 or RGB8)
    if buf[0usize] == 80u8 && buf[1usize] == 55u8 && (buf[2usize] == 10u8 || buf[2usize] == 13u8) {
      let mut w: usize = 0usize
      let mut h: usize = 0usize
      let mut depth: usize = 0usize
      let mut maxval: usize = 0usize
      let mut endhdr: usize = 0usize
      let mut p: usize = 3usize
      while p < len && p < buf.len {
        let ls: usize = p
        while p < len && p < buf.len && buf[p] != 10u8 { p = p + 1usize }
        let mut le: usize = p
        if le > ls && le - 1usize < buf.len && buf[le - 1usize] == 13u8 { le = le - 1usize }
        if p < len { p = p + 1usize }
        if le == ls || (ls < buf.len && buf[ls] == 35u8) { continue }
        if le - ls == 6usize && ls + 5usize < buf.len && buf[ls] == 69u8 && buf[ls + 1usize] == 78u8 && buf[ls + 2usize] == 68u8 &&
           buf[ls + 3usize] == 72u8 && buf[ls + 4usize] == 68u8 && buf[ls + 5usize] == 82u8 {
          endhdr = p
          break
        }
        let mut sp: usize = ls
        while sp < le && sp < buf.len && !is_space_u8(buf[sp]) { sp = sp + 1usize }
        let mut vs: usize = sp
        while vs < le && vs < buf.len && is_space_u8(buf[vs]) { vs = vs + 1usize }
        if ls + 2usize < buf.len {
          let c0: u8 = buf[ls]
          let klen: usize = sp - ls
          if (klen == 5usize || klen == 6usize) && (c0 == 87u8 || c0 == 72u8 || c0 == 68u8 || c0 == 77u8) {
            let v: i64 = parse_u64_strict(buf, vs, le)
            if v <= 0i64 { return false }
            if c0 == 87u8 { w = v as usize }
            else if c0 == 72u8 { h = v as usize }
            else if c0 == 68u8 { if v != 3i64 && v != 4i64 { return false }; depth = v as usize }
            else { if v != 255i64 { return false }; maxval = v as usize }
          }
        }
      }
      if endhdr == 0usize || w == 0usize || h == 0usize || depth == 0usize || maxval != 255usize { return false }
      let total: usize = w * h
      if w > MAX_DIM || h > MAX_DIM || total > dst.len { return false }
      if endhdr + total * depth != len { return false }
      for i in 0usize..total { dst[i] = read_px_argb(buf, endhdr + i * depth, depth, false) }
      info_out[0usize] = w; info_out[1usize] = h
      return true
    }

    // TGA (type 2 uncompressed or type 10 RLE, 24-bit BGR or 32-bit BGRA)
    if len >= 18usize && buf.len >= 18usize && (buf[2usize] == 2u8 || buf[2usize] == 10u8) && buf[1usize] == 0u8 {
      let id_len: usize = buf[0usize] as usize
      let img_type: u8 = buf[2usize]
      let w: usize = (buf[12usize] as usize) | ((buf[13usize] as usize) << 8usize)
      let h: usize = (buf[14usize] as usize) | ((buf[15usize] as usize) << 8usize)
      let bpp: usize = buf[16usize] as usize
      let top_origin: bool = (buf[17usize] & 32u8) != 0u8
      let total: usize = w * h
      if w == 0usize || h == 0usize || w > MAX_DIM || h > MAX_DIM || total > dst.len { return false }
      if bpp != 24usize && bpp != 32usize { return false }
      let bypp: usize = bpp / 8usize
      let mut p: usize = 18usize + id_len
      if p > len { return false }

      region tr {
        let mut raw_px = alloc<u32>(total) in tr
        if img_type == 2u8 {
          if p + total * bypp > len { return false }
          for i in 0usize..total { raw_px[i] = read_px_argb(buf, p, bypp, true); p = p + bypp }
        } else {
          let mut out_i: usize = 0usize
          while out_i < total {
            if p >= len || p >= buf.len { return false }
            let pkt: u8 = buf[p]; p = p + 1usize
            let cnt: usize = ((pkt & 127u8) as usize) + 1usize
            if out_i + cnt > total { return false }
            let is_rle: bool = (pkt & 128u8) != 0u8
            let need: usize = if is_rle { bypp } else { cnt * bypp }
            if p + need > len { return false }
            let rle_px: u32 = if is_rle { read_px_argb(buf, p, bypp, true) } else { 0u32 }
            if is_rle { p = p + bypp }
            for oi in out_i..(out_i + cnt) {
              if is_rle { raw_px[oi] = rle_px }
              else { raw_px[oi] = read_px_argb(buf, p, bypp, true); p = p + bypp }
            }
            out_i = out_i + cnt
          }
        }
        for y in 0usize..h {
          let sy: usize = if top_origin { y } else { h - 1usize - y }
          let dr: usize = y * w
          let sr: usize = sy * w
          if dr + w <= dst.len && sr + w <= total {
            for x in 0usize..w { dst[dr + x] = raw_px[sr + x] }
          }
        }
      }
      info_out[0usize] = w; info_out[1usize] = h
      return true
    }
  }
  false
}

fn write_pnm_file(path_z: &[u8], px: &[u32], w: usize, h: usize, is_pam: bool) -> bool {
  let n: usize = w * h
  if n > px.len { return false }
  let bpp: usize = if is_pam { 4usize } else { 3usize }
  let cap: usize = 128usize + n * bpp
  region wr {
    let mut out = alloc<u8>(cap) in wr
    let mut p: usize = 0usize
    if is_pam {
      p = buf_push_str(out, p, "P7\nWIDTH ")
      p = buf_push_u64(out, p, w as u64)
      p = buf_push_str(out, p, "\nHEIGHT ")
      p = buf_push_u64(out, p, h as u64)
      p = buf_push_str(out, p, "\nDEPTH 4\nMAXVAL 255\nTUPLTYPE RGB_ALPHA\nENDHDR\n")
    } else {
      p = buf_push_str(out, p, "P6\n")
      p = buf_push_u64(out, p, w as u64)
      p = buf_push_u8(out, p, 32u8)
      p = buf_push_u64(out, p, h as u64)
      p = buf_push_str(out, p, "\n255\n")
    }
    for i in 0usize..n {
      let v: u32 = px[i]
      if p + bpp <= cap {
        out[p] = ((v >> 16u32) & 255u32) as u8
        out[p + 1usize] = ((v >> 8u32) & 255u32) as u8
        out[p + 2usize] = (v & 255u32) as u8
        if is_pam { out[p + 3usize] = ((v >> 24u32) & 255u32) as u8 }
      }
      p = p + bpp
    }
    write_file_bytes(path_z, out, p)
  }
}

fn write_pam_file(path_z: &[u8], px: &[u32], w: usize, h: usize) -> bool {
  write_pnm_file(path_z, px, w, h, true)
}

fn write_ppm_file(path_z: &[u8], px: &[u32], w: usize, h: usize) -> bool {
  write_pnm_file(path_z, px, w, h, false)
}

// ============================================================================
// Section 9: Pure-Phase RGBA8 DEFLATE PNG Encoder & 1600x900 Phase Quantum PNG
// ============================================================================

fn build_crc32_table(tbl: &mut [u32]) -> () {
  if tbl.len < 256usize { return }
  if tbl.len >= 256usize {
    for n in 0usize..256usize {
      let mut c: u32 = n as u32
      for _k in 0usize..8usize {
        if (c & 1u32) != 0u32 { c = 3988292384u32 ^ (c >> 1u32) }
        else { c = c >> 1u32 }
      }
      tbl[n] = c
    }
  }
}

fn crc32_range(tbl: &[u32], buf: &[u8], start: usize, end: usize) -> u32 {
  if tbl.len < 256usize || end > buf.len || start > end { return 0u32 }
  let mut c: u32 = 4294967295u32
  if tbl.len >= 256usize {
    for i in start..end {
      let idx: usize = ((c ^ (buf[i] as u32)) as usize) & 255usize
      c = tbl[idx] ^ (c >> 8u32)
    }
  }
  c ^ 4294967295u32
}

fn png_adler32(buf: &[u8], len: usize) -> u32 {
  if len > buf.len { return 1u32 }
  let mut s1: u32 = 1u32
  let mut s2: u32 = 0u32
  let mut i: usize = 0usize
  while i < len {
    let mut blk: usize = len - i
    if blk > 5552usize { blk = 5552usize }
    let end_i: usize = i + blk
    for k in i..end_i {
      s1 = s1 + (buf[k] as u32)
      s2 = s2 + s1
    }
    i = end_i
    s1 = s1 % 65521u32
    s2 = s2 % 65521u32
  }
  (s2 << 16u32) | s1
}

fn write_u32_be(out: &mut [u8], pos: usize, v: u32) -> () {
  let olen: usize = out.len
  if pos + 3usize < olen {
    out[pos] = ((v >> 24u32) & 255u32) as u8
    out[pos + 1usize] = ((v >> 16u32) & 255u32) as u8
    out[pos + 2usize] = ((v >> 8u32) & 255u32) as u8
    out[pos + 3usize] = (v & 255u32) as u8
  }
}

fn png_bw_put(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], val: u32, n: u32) -> () {
  if pos.len < 1usize || acc.len < 1usize || nbits.len < 1usize { return }
  if pos.len >= 1usize && acc.len >= 1usize && nbits.len >= 1usize {
    let mut a: u64 = acc[0usize] | ((val as u64) << (nbits[0usize] as u64))
    let mut nb: u32 = nbits[0usize] + n
    let mut p: usize = pos[0usize]
    let olen: usize = out.len
    while nb >= 8u32 {
      if p < olen { out[p] = (a & 255u64) as u8 }
      p = p + 1usize
      a = a >> 8u64
      nb = nb - 8u32
    }
    pos[0usize] = p
    acc[0usize] = a
    nbits[0usize] = nb
  }
}

fn deflate_emit_lit(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], sym: u32) -> () {
  if sym <= 143u32 {
    png_bw_put(out, pos, acc, nbits, bitrev(48u32 + sym, 8u32), 8u32)
  } else if sym <= 255u32 {
    png_bw_put(out, pos, acc, nbits, bitrev(400u32 + (sym - 144u32), 9u32), 9u32)
  } else if sym <= 279u32 {
    png_bw_put(out, pos, acc, nbits, bitrev(sym - 256u32, 7u32), 7u32)
  } else {
    png_bw_put(out, pos, acc, nbits, bitrev(192u32 + (sym - 280u32), 8u32), 8u32)
  }
}

fn deflate_emit_match(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], mlen: usize, dist: usize) -> () {
  let mut lcode: u32 = 257u32
  let mut lextra: u32 = 0u32
  let mut lval: u32 = 0u32
  if mlen <= 10usize { lcode = 257u32 + (mlen - 3usize) as u32 }
  else if mlen <= 18usize { lcode = 265u32 + ((mlen - 11usize) / 2usize) as u32; lextra = 1u32; lval = ((mlen - 11usize) & 1usize) as u32 }
  else if mlen <= 34usize { lcode = 269u32 + ((mlen - 19usize) / 4usize) as u32; lextra = 2u32; lval = ((mlen - 19usize) & 3usize) as u32 }
  else if mlen <= 66usize { lcode = 273u32 + ((mlen - 35usize) / 8usize) as u32; lextra = 3u32; lval = ((mlen - 35usize) & 7usize) as u32 }
  else if mlen <= 130usize { lcode = 277u32 + ((mlen - 67usize) / 16usize) as u32; lextra = 4u32; lval = ((mlen - 67usize) & 15usize) as u32 }
  else if mlen <= 257usize { lcode = 281u32 + ((mlen - 131usize) / 32usize) as u32; lextra = 5u32; lval = ((mlen - 131usize) & 31usize) as u32 }
  else { lcode = 285u32 }
  deflate_emit_lit(out, pos, acc, nbits, lcode)
  if lextra > 0u32 { png_bw_put(out, pos, acc, nbits, lval, lextra) }

  let mut dcode: u32 = 0u32
  let mut dextra: u32 = 0u32
  let mut dval: u32 = 0u32
  if dist <= 4usize { dcode = (dist - 1usize) as u32 }
  else {
    let mut base: usize = 5usize
    let mut span: usize = 2usize
    let mut eb: u32 = 1u32
    let mut dc: u32 = 4u32
    while dist >= base + span * 2usize {
      base = base + span * 2usize
      span = span * 2usize
      eb = eb + 1u32
      dc = dc + 2u32
    }
    if dist < base + span { dcode = dc; dextra = eb; dval = (dist - base) as u32 }
    else { dcode = dc + 1u32; dextra = eb; dval = (dist - base - span) as u32 }
  }
  png_bw_put(out, pos, acc, nbits, bitrev(dcode, 5u32), 5u32)
  if dextra > 0u32 { png_bw_put(out, pos, acc, nbits, dval, dextra) }
}

fn png_lz_hash3(a: u8, b: u8, c: u8) -> usize {
  let x: u64 = (((a as u64) << 10u64) ^ ((b as u64) << 5u64) ^ (c as u64))
  (wrapping_mul(x, 2654435761u64) & 32767u64) as usize
}

fn encode_png_rgba8(rgba: &[u8], w: usize, h: usize, crc_tbl: &[u32], out: &mut [u8]) -> i64 {
  let row_bytes: usize = w * 4usize
  let row_raw: usize = 1usize + row_bytes
  let raw_len: usize = row_raw * h
  if w * h * 4usize > rgba.len() { return -1i64 }
  if out.len() < raw_len + 65536usize { return -2i64 }

  region cr {
    let mut fbuf = alloc<u8>(raw_len) in cr
    par for y in 0usize..h {
      let src_row: usize = y * row_bytes
      for x in 0usize..row_raw {
        fbuf[y * row_raw + x] = if x == 0usize {
          1u8
        } else {
          let bx: usize = x - 1usize
          let cur: i32 = rgba[src_row + bx] as i32
          let lf: i32 = if bx >= 4usize { rgba[src_row + bx - 4usize] as i32 } else { 0i32 }
          ((cur - lf) & 255i32) as u8
        }
      }
    }

    let adler: u32 = png_adler32(fbuf, raw_len)
    out[0usize] = 137u8; out[1usize] = 80u8; out[2usize] = 78u8; out[3usize] = 71u8
    out[4usize] = 13u8; out[5usize] = 10u8; out[6usize] = 26u8; out[7usize] = 10u8
    let mut p: usize = 8usize

    write_u32_be(out, p, 13u32); p = p + 4usize
    let ihdr_start: usize = p
    out[p] = 73u8; out[p + 1usize] = 72u8; out[p + 2usize] = 68u8; out[p + 3usize] = 82u8; p = p + 4usize
    write_u32_be(out, p, w as u32); p = p + 4usize
    write_u32_be(out, p, h as u32); p = p + 4usize
    out[p] = 8u8; out[p + 1usize] = 6u8; out[p + 2usize] = 0u8; out[p + 3usize] = 0u8; out[p + 4usize] = 0u8; p = p + 5usize
    write_u32_be(out, p, crc32_range(crc_tbl, out, ihdr_start, p)); p = p + 4usize

    let idat_len_pos: usize = p; p = p + 4usize
    let idat_crc_start: usize = p
    out[p] = 73u8; out[p + 1usize] = 68u8; out[p + 2usize] = 65u8; out[p + 3usize] = 84u8; p = p + 4usize
    let zlib_start: usize = p
    out[p] = 120u8; out[p + 1usize] = 1u8; p = p + 2usize

    let mut pos = alloc<usize>(1usize) in cr
    let mut acc = alloc<u64>(1usize) in cr
    let mut nbits = alloc<u32>(1usize) in cr
    let mut head = alloc<i32>(32768usize) in cr
    let mut prev = alloc<i32>(32768usize) in cr
    for hi in 0usize..32768usize { head[hi] = -1i32; prev[hi] = -1i32 }
    pos[0usize] = p; acc[0usize] = 0u64; nbits[0usize] = 0u32

    png_bw_put(out, pos, acc, nbits, 3u32, 3u32) // BFINAL=1, BTYPE=01 (fixed Huffman)

    let mut i: usize = 0usize
    while i < raw_len {
      let mut best_len: usize = 0usize
      let mut best_dist: usize = 0usize
      let mut max_m: usize = raw_len - i
      if max_m > 258usize { max_m = 258usize }
      if max_m >= 3usize {
        let hv: usize = png_lz_hash3(fbuf[i], fbuf[i + 1usize], fbuf[i + 2usize])
        let mut cand: i32 = head[hv]
        prev[i & 32767usize] = cand
        head[hv] = i as i32
        if i >= 1usize {
          let mut m1: usize = 0usize
          while m1 < max_m && fbuf[i + m1] == fbuf[i + m1 - 1usize] { m1 = m1 + 1usize }
          if m1 >= 3usize { best_len = m1; best_dist = 1usize }
        }
        if i >= 4usize && best_len < 258usize {
          let mut m4: usize = 0usize
          while m4 < max_m && fbuf[i + m4] == fbuf[i + m4 - 4usize] { m4 = m4 + 1usize }
          if m4 > best_len && m4 >= 3usize { best_len = m4; best_dist = 4usize }
        }
        let mut probes: usize = 0usize
        while cand >= 0i32 && probes < 8usize && best_len < 128usize {
          let cpos: usize = cand as usize
          let dist: usize = i - cpos
          if dist == 0usize || dist > 32768usize { break }
          if fbuf[cpos] == fbuf[i] && fbuf[cpos + 1usize] == fbuf[i + 1usize] && fbuf[cpos + 2usize] == fbuf[i + 2usize] {
            let mut ml: usize = 3usize
            while ml < max_m && fbuf[cpos + ml] == fbuf[i + ml] { ml = ml + 1usize }
            if ml > best_len { best_len = ml; best_dist = dist }
          }
          cand = prev[cpos & 32767usize]
          probes = probes + 1usize
        }
      }
      if best_len >= 3usize {
        deflate_emit_match(out, pos, acc, nbits, best_len, best_dist)
        let mut skip_end: usize = i + best_len
        if best_len > 16usize { skip_end = i + 16usize }
        let mut k: usize = i + 1usize
        while k < skip_end && k + 2usize < raw_len {
          let kh: usize = png_lz_hash3(fbuf[k], fbuf[k + 1usize], fbuf[k + 2usize])
          prev[k & 32767usize] = head[kh]
          head[kh] = k as i32
          k = k + 1usize
        }
        i = i + best_len
      } else {
        deflate_emit_lit(out, pos, acc, nbits, fbuf[i] as u32)
        i = i + 1usize
      }
    }
    deflate_emit_lit(out, pos, acc, nbits, 256u32)
    if nbits[0usize] > 0u32 {
      out[pos[0usize]] = (acc[0usize] & 255u64) as u8
      pos[0usize] = pos[0usize] + 1usize
    }
    p = pos[0usize]
    write_u32_be(out, p, adler); p = p + 4usize
    let zlib_len: usize = p - zlib_start
    write_u32_be(out, idat_len_pos, zlib_len as u32)
    write_u32_be(out, p, crc32_range(crc_tbl, out, idat_crc_start, p)); p = p + 4usize

    write_u32_be(out, p, 0u32); p = p + 4usize
    let iend_start: usize = p
    out[p] = 73u8; out[p + 1usize] = 69u8; out[p + 2usize] = 78u8; out[p + 3usize] = 68u8; p = p + 4usize
    write_u32_be(out, p, crc32_range(crc_tbl, out, iend_start, p)); p = p + 4usize
    return p as i64
  }
}

fn write_png_from_argb(path_z: &[u8], px: &[u32], w: usize, h: usize) -> i64 {
  region pr {
    let mut rgba = alloc<u8>(w * h * 4usize) in pr
    for i in 0usize..(w * h) {
      let v: u32 = px[i]
      rgba[i * 4usize] = ((v >> 16u32) & 255u32) as u8
      rgba[i * 4usize + 1usize] = ((v >> 8u32) & 255u32) as u8
      rgba[i * 4usize + 2usize] = (v & 255u32) as u8
      rgba[i * 4usize + 3usize] = ((v >> 24u32) & 255u32) as u8
    }
    let mut crc_tbl = alloc<u32>(256usize) in pr
    build_crc32_table(crc_tbl)
    let out_cap: usize = (1usize + w * 4usize) * h + 131072usize
    let mut out_png = alloc<u8>(out_cap) in pr
    let plen: i64 = encode_png_rgba8(rgba, w, h, crc_tbl, out_png)
    if plen <= 0i64 { return -1i64 }
    if !write_file_bytes(path_z, out_png, plen as usize) { return -1i64 }
    plen
  }
}

// Drawing primitives & 5x7 crisp bitmap font for 1600x900 Phase Quantum PNG
fn px_blend(rgba: &mut [u8], w: usize, h: usize, x: i32, y: i32, r: u8, g: u8, b: u8, a: u8) -> () {
  if x < 0i32 || y < 0i32 { return }
  let xu: usize = x as usize
  let yu: usize = y as usize
  if xu >= w || yu >= h { return }
  let idx: usize = (yu * w + xu) * 4usize
  let rlen: usize = rgba.len
  if idx + 3usize < rlen {
    let ai: u32 = a as u32
    if ai >= 255u32 {
      rgba[idx] = r; rgba[idx + 1usize] = g; rgba[idx + 2usize] = b; rgba[idx + 3usize] = 255u8
      return
    }
    let inv: u32 = 255u32 - ai
    rgba[idx] = (((r as u32) * ai + (rgba[idx] as u32) * inv) / 255u32) as u8
    rgba[idx + 1usize] = (((g as u32) * ai + (rgba[idx + 1usize] as u32) * inv) / 255u32) as u8
    rgba[idx + 2usize] = (((b as u32) * ai + (rgba[idx + 2usize] as u32) * inv) / 255u32) as u8
    rgba[idx + 3usize] = 255u8
  }
}

fn draw_rect(rgba: &mut [u8], w: usize, h: usize, x0: i32, y0: i32, rw: i32, rh: i32, r: u8, g: u8, b: u8, a: u8) -> () {
  for dy in 0i32..rh {
    for dx in 0i32..rw {
      px_blend(rgba, w, h, x0 + dx, y0 + dy, r, g, b, a)
    }
  }
}

fn draw_rect_border(rgba: &mut [u8], w: usize, h: usize, x0: i32, y0: i32, rw: i32, rh: i32, r: u8, g: u8, b: u8, a: u8) -> () {
  draw_rect(rgba, w, h, x0, y0, rw, 1i32, r, g, b, a)
  draw_rect(rgba, w, h, x0, y0 + rh - 1i32, rw, 1i32, r, g, b, a)
  draw_rect(rgba, w, h, x0, y0, 1i32, rh, r, g, b, a)
  draw_rect(rgba, w, h, x0 + rw - 1i32, y0, 1i32, rh, r, g, b, a)
}

fn draw_line(rgba: &mut [u8], w: usize, h: usize, x0: i32, y0: i32, x1: i32, y1: i32, r: u8, g: u8, b: u8, a: u8) -> () {
  let dx: i32 = x1 - x0
  let dy: i32 = y1 - y0
  let adx: i32 = abs_i32(dx)
  let ady: i32 = abs_i32(dy)
  let steps: i32 = if adx > ady { adx } else { ady }
  if steps == 0i32 { px_blend(rgba, w, h, x0, y0, r, g, b, a); return }
  for s in 0i32..(steps + 1i32) {
    let px: i32 = x0 + (dx * s) / steps
    let py: i32 = y0 + (dy * s) / steps
    px_blend(rgba, w, h, px, py, r, g, b, a)
    px_blend(rgba, w, h, px, py + 1i32, r, g, b, a)
  }
}

fn glyph_row(ch: u8, row: usize) -> u8 {
  let c: u8 = if ch >= 97u8 && ch <= 122u8 { ch - 32u8 } else { ch }
  if c < 37u8 || c > 90u8 || row >= 7usize { return 0u8 }
  let g: str = "<=%'+.6/5//650#######%'+++'%+'%%%'+#########'1'#######'+###1#########'#$%'+3#14<8641'/''''114$)+3B14$)$41%)-5B%%B3A$$4113A4441B$%'+++14414411441$$1##'##'#################1#1###+'%'+###############144B444A44A44A1433341A44444AB33?33BB33?333133:441444B4441'''''1*%%%%5/457;754333333B4>844444<864441444441A44A3331444850A44A7541331$$1B''''''44444414444--'44448>444-'-4444-''''B$%'+3B"
  str_byte(g, ((c - 37u8) as usize) * 7usize + row) - 35u8
}

fn draw_text_bytes(rgba: &mut [u8], w: usize, h: usize, x0: i32, y0: i32, scale: i32, txt: &[u8], len: usize, r: u8, g: u8, b: u8) -> () {
  let step: i32 = 6i32 * scale
  for i in 0usize..len {
    let ch: u8 = txt[i]
    let cx: i32 = x0 + (i as i32) * step
    for row in 0usize..7usize {
      let bits: u8 = glyph_row(ch, row)
      if bits == 0u8 { continue }
      for col in 0usize..5usize {
        let mask: u8 = 16u8 >> (col as u8)
        if (bits & mask) != 0u8 {
          draw_rect(rgba, w, h, cx + (col as i32) * scale, y0 + (row as i32) * scale, scale, scale, r, g, b, 255u8)
        }
      }
    }
  }
}

fn next_int_pos(s: str, slen: usize, sp_in: usize, out_v: &mut [i32]) -> usize {
  let mut sp: usize = sp_in
  let mut val: i32 = 0i32
  while sp < slen {
    let ch: u8 = str_byte(s, sp)
    sp = sp + 1usize
    if ch == 44u8 || ch == 59u8 || ch == 124u8 { break }
    val = val * 10i32 + ((ch - 48u8) as i32)
  }
  out_v[0usize] = val
  sp
}

fn draw_packed_rects(rgba: &mut [u8], w: usize, h: usize, spec: str, is_border: bool) -> () {
  let slen: usize = spec.len()
  let mut sp: usize = 0usize
  region prt {
    let mut f = alloc<i32>(8usize) in prt
    let mut tmp = alloc<i32>(1usize) in prt
    let nf: usize = if slen > 0usize { 8usize } else { 0usize }
    while sp < slen {
      let mut k: usize = 0usize
      while k < nf {
        sp = next_int_pos(spec, slen, sp, tmp)
        f[k] = tmp[0usize]
        k = k + 1usize
      }
      if is_border {
        draw_rect_border(rgba, w, h, f[0usize], f[1usize], f[2usize], f[3usize],
                         f[4usize] as u8, f[5usize] as u8, f[6usize] as u8, f[7usize] as u8)
      } else {
        draw_rect(rgba, w, h, f[0usize], f[1usize], f[2usize], f[3usize],
                  f[4usize] as u8, f[5usize] as u8, f[6usize] as u8, f[7usize] as u8)
      }
    }
  }
}

fn draw_packed_labels(rgba: &mut [u8], w: usize, h: usize, packed: str, tb: &mut [u8]) -> () {
  let plen: usize = packed.len()
  let mut sp: usize = 0usize
  region plt {
    let mut f = alloc<i32>(6usize) in plt
    let mut tmp = alloc<i32>(1usize) in plt
    while sp < plen {
      for k in 0usize..6usize {
        sp = next_int_pos(packed, plen, sp, tmp)
        f[k] = tmp[0usize]
      }
      let mut len: usize = 0usize
      while sp < plen {
        let ch: u8 = str_byte(packed, sp)
        sp = sp + 1usize
        if ch == 124u8 { break }
        if len < tb.len { tb[len] = ch; len = len + 1usize }
      }
      draw_text_bytes(rgba, w, h, f[0usize], f[1usize], f[2usize], tb, len,
                      f[3usize] as u8, f[4usize] as u8, f[5usize] as u8)
    }
  }
}

// Fast integer approx of log2(x) * 100 (for Shannon entropy display without libc math)
fn log2_fixed100(num: u64, den: u64) -> u64 {
  if num == 0u64 || den == 0u64 || num >= den { return 0u64 }
  // Compute -log2(num / den) * 100 = log2(den / num) * 100
  let mut q: u64 = (den * 1024u64) / num
  let mut int_part: u64 = 0u64
  while q >= 2048u64 {
    q = q >> 1u64
    int_part = int_part + 1u64
  }
  // q in [1024..2047]: linear+quadratic approx of log2(q / 1024) * 100
  let f: u64 = q - 1024u64
  let frac: u64 = (f * 138u64) / 1024u64 - (f * f * 38u64) / 1048576u64
  int_part * 100u64 + frac
}

fn channel_entropy100(px: &[u32], n: usize, shift: u32, hist: &mut [u64]) -> u64 {
  for i in 0usize..256usize { hist[i] = 0u64 }
  for i in 0usize..n {
    let c: usize = ((px[i] >> shift) & 255u32) as usize
    hist[c] = hist[c] + 1u64
  }
  let nu: u64 = n as u64
  let mut ent_acc: u64 = 0u64
  for i in 0usize..256usize {
    if hist[i] > 0u64 { ent_acc = ent_acc + hist[i] * log2_fixed100(hist[i], nu) }
  }
  ent_acc / nu
}

// Integer sqrt for balanced histogram scaling
fn isqrt_u64(n: u64) -> u64 {
  if n == 0u64 { return 0u64 }
  let mut x: u64 = n
  let mut y: u64 = (x + 1u64) >> 1u64
  while y < x {
    x = y
    y = (x + n / x) >> 1u64
  }
  x
}

// Generate rich deterministic 192x192 Phase Quantum showcase test image
// (correlated cobalt/cyan/violet luminance field + orbital rings + crisp repeated sprite strip)
fn gen_showcase_image(px: &mut [u32], w: usize, h: usize) -> () {
  for y in 0usize..h {
    let yi: i32 = y as i32
    for x in 0usize..w {
      let xi: i32 = x as i32
      let dx: i32 = xi - 96i32
      let dy: i32 = yi - 80i32
      let r2: i32 = (dx * dx + dy * dy) / 36i32
      // Correlated smooth luminance base so Subtract-Green, ColorTx & Predictor all win cleanly
      let base: i32 = 24i32 + ((xi * 85i32 + yi * 85i32) / (w as i32)) + ((r2 * 5i32) & 63i32) / 3i32
      let mut cr: u32 = clamp_u8(base - 18i32 + (xi / 12i32))
      let mut cg: u32 = clamp_u8(base + 12i32)
      let mut cb: u32 = clamp_u8(base + 48i32 + ((192i32 - yi) / 14i32))

      // Subtle high-frequency quantum micro-texture in top half (triggers Meta-Prefix group 1 vs flat bottom)
      if y < 96usize {
        let tex: i32 = (((xi * 7i32 ^ yi * 11i32) & 15i32) - 8i32) / 2i32
        cr = clamp_u8((cr as i32) + tex)
        cg = clamp_u8((cg as i32) + tex)
        cb = clamp_u8((cb as i32) + tex)
      }

      // Concentric quantum orbital rings (#38bdf8 / #22d3ee)
      let ring: i32 = dx * dx + dy * dy
      if (ring > 2100i32 && ring < 2500i32) || (ring > 4600i32 && ring < 5100i32) {
        cr = 56u32; cg = 189u32; cb = 248u32
      }
      // Crisp repeated sprite bars in bottom strip (LZ77 + 2D distance map + Color Cache + Meta-Prefix group 0)
      if y >= 132usize && y < 180usize && x >= 12usize && x < 180usize {
        let cell: usize = (x - 12usize) % 24usize
        if cell < 16usize {
          if ((y - 132usize) / 12usize) % 2usize == 0usize {
            cr = 34u32; cg = 211u32; cb = 238u32
          } else {
            cr = 124u32; cg = 58u32; cb = 237u32
          }
        } else {
          cr = 14u32; cg = 22u32; cb = 44u32
        }
      }
      let a: u32 = if ring > 8800i32 { 228u32 } else { 255u32 }
      px[y * w + x] = (a << 24u32) | (cr << 16u32) | (cg << 8u32) | cb
    }
  }
}

// Render 1600x900 RGBA8 DEFLATE Phase Quantum PNG visualizing VP8L transform stages,
// residual entropy map, predictor mode distribution, and bitrate comparison bars.
fn render_quantum_png(path_z: &[u8], cl_order: &[u32], dist_inv: &[u32], dist_dx: &[i32], dist_dy: &[i32]) -> i64 {
  let w: usize = 1600usize
  let h: usize = 900usize
  let sw: usize = 192usize
  let sh: usize = 192usize
  let sn: usize = sw * sh

  region pr {
    // 1. Run REAL VP8L codec across all transform stages on the 192x192 showcase image + 192x192 palette UI image!
    let mut src_px = alloc<u32>(sn) in pr
    let mut sg_px = alloc<u32>(sn) in pr
    let mut pred_px = alloc<u32>(sn) in pr
    let mut ctx_px = alloc<u32>(sn) in pr
    let mut pal_px = alloc<u32>(sn) in pr
    gen_showcase_image(src_px, sw, sh)
    // Generate 16-color UI sprite image for Color-Indexing bar
    for y in 0usize..sh {
      for x in 0usize..sw {
        let tx: usize = (x / 16usize) & 3usize
        let ty: usize = (y / 16usize) & 3usize
        let cid: u32 = ((ty * 4usize + tx) & 15usize) as u32
        let r: u32 = 16u32 + (cid & 3u32) * 56u32
        let g: u32 = 32u32 + ((cid >> 2u32) & 3u32) * 56u32
        let b: u32 = 180u32 + (cid & 3u32) * 18u32
        pal_px[y * sw + x] = 4278190080u32 | (r << 16u32) | (g << 8u32) | b
      }
    }

    // Compute real stage-by-stage transform arrays for visualization & Shannon entropy
    subtract_green_forward(src_px, sg_px, sn)
    let pbw: usize = subsample_size(sw, 4usize)
    let pbh: usize = subsample_size(sh, 4usize)
    let mut pimg = alloc<u32>(pbw * pbh) in pr
    let mut mode_hist = alloc<u32>(14usize) in pr
    for i in 0usize..14usize { mode_hist[i] = 0u32 }
    predictor_forward(sg_px, sw, sh, 4usize, -1i32, pimg, pred_px, mode_hist)

    let cbw: usize = subsample_size(sw, 5usize)
    let cbh: usize = subsample_size(sh, 5usize)
    let mut cimg = alloc<u32>(cbw * cbh) in pr
    color_tx_forward(pred_px, sw, sh, 5usize, cimg, ctx_px)

    // Measure real encoded WebP byte sizes across all 6 stages!
    let enc_cap: usize = sn * 6usize + 65536usize
    let mut enc_buf = alloc<u8>(enc_cap) in pr
    let mut dec_chk = alloc<u32>(sn) in pr
    let mut dmeta = alloc<usize>(4usize) in pr
    let mut dummy_mh = alloc<u32>(14usize) in pr
    let mut st_full = alloc<u64>(4usize) in pr
    let mut st_tmp = alloc<u64>(4usize) in pr

    let mut b_vals = alloc<u64>(7usize) in pr
    b_vals[0usize] = (sn * 4usize) as u64
    for mi in 0usize..6usize {
      let mode: i32 = if mi == 0usize { MODE_RAW } else if mi == 1usize { MODE_SG } else if mi == 2usize { MODE_COLOR } else if mi == 3usize { MODE_PRED } else if mi == 4usize { MODE_AUTO } else { MODE_PALETTE }
      let sz: i64 = if mi == 5usize {
        webp_encode_mem(pal_px, sw, sh, mode, -1i32, cl_order, dist_inv, enc_buf, dummy_mh, st_tmp)
      } else if mi == 4usize {
        webp_encode_mem(src_px, sw, sh, mode, -1i32, cl_order, dist_inv, enc_buf, dummy_mh, st_full)
      } else {
        webp_encode_mem(src_px, sw, sh, mode, -1i32, cl_order, dist_inv, enc_buf, dummy_mh, st_tmp)
      }
      b_vals[mi + 1usize] = sz as u64
      if mi == 4usize {
        let _drc: i64 = webp_decode_mem(enc_buf, sz as usize, cl_order, dist_dx, dist_dy, dec_chk, dmeta)
        st_tmp[0usize] = fnv1a_bytes(enc_buf, 0usize, sz as usize)
      }
    }
    let b_full: u64 = b_vals[5usize]
    let full_dig: u64 = st_tmp[0usize]

    let mut ehist = alloc<u64>(256usize) in pr
    let mut ents = alloc<u64>(4usize) in pr
    for si in 0usize..4usize {
      let mut sum_e: u64 = 0u64
      for ch in 0usize..3usize {
        let shft: u32 = ((2usize - ch) * 8usize) as u32
        sum_e = sum_e + (if si == 0usize { channel_entropy100(src_px, sn, shft, ehist) }
          else if si == 1usize { channel_entropy100(sg_px, sn, shft, ehist) }
          else if si == 2usize { channel_entropy100(pred_px, sn, shft, ehist) }
          else { channel_entropy100(ctx_px, sn, shft, ehist) })
      }
      ents[si] = sum_e / 3u64
    }

    // 2. Render 1600x900 RGBA8 Phase Quantum canvas (#070913 bg)
    let mut rgba = alloc<u8>(w * h * 4usize) in pr
    par for y in 0usize..h {
      let dy: i32 = (y as i32) - 450i32
      let dy2: i32 = dy * dy
      for x in 0usize..w {
        let idx: usize = (y * w + x) * 4usize
        let dx: i32 = (x as i32) - 460i32
        let d2: i32 = dx * dx + dy2
        let mut r: u8 = 7u8
        let mut g: u8 = 9u8
        let mut b: u8 = 19u8
        if d2 < 260000i32 {
          let glow: i32 = (260000i32 - d2) / 22000i32
          r = (7i32 + glow / 3i32) as u8
          g = (9i32 + glow / 2i32) as u8
          b = (19i32 + glow * 2i32) as u8
        }
        rgba[idx] = r; rgba[idx + 1usize] = g; rgba[idx + 2usize] = b; rgba[idx + 3usize] = 255u8
      }
    }

    let mut tb = alloc<u8>(128usize) in pr
    let rects_spec: str = "0,0,1600,72,12,17,34,255|0,71,1600,2,37,99,235,255|28,88,924,328,10,14,28,235|28,434,924,438,10,14,28,235|972,88,600,430,10,14,28,235|972,536,600,336,10,14,28,235|76,496,832,304,7,10,22,255|492,496,2,304,56,189,248,140|76,842,18,10,37,99,235,200|278,842,18,10,34,211,238,255|466,842,18,10,168,85,247,255|654,842,18,10,56,189,248,255|76,572,832,1,30,41,70,180|76,648,832,1,30,41,70,180|76,724,832,1,30,41,70,180"
    draw_packed_rects(rgba, w, h, rects_spec, false)
    let borders_spec: str = "28,88,924,328,37,99,235,190|47,137,194,194,56,189,248,220|271,137,194,194,37,99,235,220|495,137,194,194,34,211,238,220|719,137,194,194,168,85,247,220|28,434,924,438,124,58,237,190|972,88,600,430,34,211,238,190|972,536,600,336,37,99,235,190"
    draw_packed_rects(rgba, w, h, borders_spec, true)
    let all_lbls: str = "32,14,3,226,232,240;PHASE WEBP // RIFF/VP8L LOSSLESS CODEC & TRANSFORM PIPELINE|32,46,2,56,189,248;PURE SAFE PHASE  //  4 TRANSFORMS + LZ77 2D DISTMAP + COLOR CACHE + META-PREFIX + CANONICAL HUFFMAN|46,102,2,56,189,248;VP8L LOSSLESS TRANSFORM PIPELINE (LIVE 192X192 STAGE OUTPUTS)|249,226,2,34,211,238;>|473,226,2,34,211,238;>|697,226,2,168,85,247;>|48,344,2,226,232,240;1. SOURCE RGBA|272,344,2,56,189,248;2. SUBTRACT-G|496,344,2,34,211,238;3. PREDICTOR|720,344,2,168,85,247;4. COLORTX+GRID|46,448,2,168,85,247;RESIDUAL ENTROPY COLLAPSE // SIGNED HISTOGRAM (-128..+127, SQRT SCALE)|76,810,2,148,163,184;-128|458,810,2,34,211,238;0 (PEAK)|860,810,2,148,163,184;+127|102,840,2,148,163,184;RAW CHANNEL|304,840,2,34,211,238;G RESIDUAL|492,840,2,168,85,247;R RESIDUAL|680,840,2,56,189,248;B RESIDUAL|992,102,2,34,211,238;BITRATE COMPARISON (BPP // LOWER IS BETTER)|992,550,2,56,189,248;PREDICTOR MODES (0..13) & CODEC TELEMETRY|992,136,2,148,163,184;UNCOMPRESSED RGBA8 (32 BPP)|992,188,2,56,189,248;CANONICAL HUFFMAN ONLY|992,240,2,56,189,248;+ SUBTRACT-GREEN TRANSFORM|992,292,2,168,85,247;+ COLOR TRANSFORM (CROSS-CH)|992,344,2,34,211,238;+ PREDICTOR (MODES 0..13)|992,396,2,34,211,238;FULL VP8L (ALL TX+LZ77+CACHE)|992,448,2,168,85,247;COLOR-INDEXED 4-BIT PALETTE"
    draw_packed_labels(rgba, w, h, all_lbls, tb)

    // Blit 4 192x192 stage canvases at x = 48, 272, 496, 720; y = 138
    let sx0: i32 = 48i32
    let sx1: i32 = 272i32
    let sx2: i32 = 496i32
    let sx3: i32 = 720i32
    let sy0: i32 = 138i32

    for y in 0usize..sh {
      for x in 0usize..sw {
        let idx: usize = y * sw + x
        // Stage 0: Original RGBA
        let p0: u32 = src_px[idx]
        px_blend(rgba, w, h, sx0 + (x as i32), sy0 + (y as i32), ((p0 >> 16u32) & 255u32) as u8, ((p0 >> 8u32) & 255u32) as u8, (p0 & 255u32) as u8, 255u8)

        // Stage 1: Subtract-Green (Phase Quantum cyan/violet residual tint, zero red/pink)
        let p1: u32 = sg_px[idx]
        let dr1: u32 = wrap_cost_u8(p1 >> 16u32)
        let db1: u32 = wrap_cost_u8(p1)
        let sg_g: u32 = (p1 >> 8u32) & 255u32
        let sg_r: u8 = clamp_u8((dr1 as i32) * 2i32 + 12i32) as u8
        let sg_gg: u8 = clamp_u8(((sg_g as i32) * 3i32) / 4i32 + 20i32) as u8
        let sg_b: u8 = clamp_u8((db1 as i32) * 2i32 + 96i32) as u8
        px_blend(rgba, w, h, sx1 + (x as i32), sy0 + (y as i32), sg_r, sg_gg, sg_b, 255u8)

        // Stage 2: Predictor Residual Energy Heatmap (dark #070913 -> #2563eb -> #38bdf8 -> #22d3ee)
        let p2: u32 = pred_px[idx]
        let e2: u32 = pixel_wrap_sad(p2)
        let mut hr: u32 = 7u32 + e2 * 2u32
        let mut hg: u32 = 14u32 + e2 * 4u32
        let mut hb: u32 = 40u32 + e2 * 6u32
        if hr > 168u32 { hr = 168u32 }
        if hg > 211u32 { hg = 211u32 }
        if hb > 248u32 { hb = 248u32 }
        px_blend(rgba, w, h, sx2 + (x as i32), sy0 + (y as i32), hr as u8, hg as u8, hb as u8, 255u8)

        // Stage 3: Color Transform Residual + 16x16 Block Grid Overlay
        let p3: u32 = ctx_px[idx]
        let e3: u32 = pixel_wrap_sad(p3)
        let mut cr3: u32 = 16u32 + e3 * 3u32
        let mut cg3: u32 = 12u32 + e3 * 2u32
        let mut cb3: u32 = 48u32 + e3 * 5u32
        if cr3 > 168u32 { cr3 = 168u32 }
        if cg3 > 189u32 { cg3 = 189u32 }
        if cb3 > 247u32 { cb3 = 247u32 }
        if (x & 15usize) == 0usize || (y & 15usize) == 0usize {
          cr3 = 37u32; cg3 = 99u32; cb3 = 235u32
        }
        px_blend(rgba, w, h, sx3 + (x as i32), sy0 + (y as i32), cr3 as u8, cg3 as u8, cb3 as u8, 255u8)
      }
    }

    let mut lb = alloc<u8>(64usize) in pr
    let mut lp: usize = 0usize
    for si2 in 0usize..4usize {
      let ev: u64 = ents[si2]
      let sx_i: i32 = sx0 + (si2 as i32) * 224i32
      let er: u8 = if si2 == 0usize { 148u8 } else if si2 == 1usize { 56u8 } else if si2 == 2usize { 34u8 } else { 168u8 }
      let eg: u8 = if si2 == 0usize { 163u8 } else if si2 == 1usize { 189u8 } else if si2 == 2usize { 211u8 } else { 85u8 }
      let eb: u8 = if si2 == 0usize { 184u8 } else if si2 == 1usize { 248u8 } else if si2 == 2usize { 238u8 } else { 247u8 }
      lp = buf_push_str(lb, 0usize, "H="); lp = buf_push_fixed2(lb, lp, ev); lp = buf_push_str(lb, lp, " B/CH")
      draw_text_bytes(rgba, w, h, sx_i, 372i32, 2i32, lb, lp, er, eg, eb)
    }

    // Compute signed-byte histograms (64 bins spanning -128..+127, 4 values per bin) for Raw G vs Final Residual R/G/B
    let mut h_raw = alloc<u64>(64usize) in pr
    let mut h_res_g = alloc<u64>(64usize) in pr
    let mut h_res_r = alloc<u64>(64usize) in pr
    let mut h_res_b = alloc<u64>(64usize) in pr
    for i in 0usize..64usize { h_raw[i] = 0u64; h_res_g[i] = 0u64; h_res_r[i] = 0u64; h_res_b[i] = 0u64 }
    for i in 0usize..sn {
      let rg: usize = (((src_px[i] >> 8u32) & 255u32) >> 2u32) as usize
      h_raw[rg] = h_raw[rg] + 1u64
      let dg: usize = (((u8_to_s8(ctx_px[i] >> 8u32) + 128i32) >> 2i32) & 63i32) as usize
      let dr: usize = (((u8_to_s8(ctx_px[i] >> 16u32) + 128i32) >> 2i32) & 63i32) as usize
      let db: usize = (((u8_to_s8(ctx_px[i]) + 128i32) >> 2i32) & 63i32) as usize
      h_res_g[dg] = h_res_g[dg] + 1u64
      h_res_r[dr] = h_res_r[dr] + 1u64
      h_res_b[db] = h_res_b[db] + 1u64
    }
    let mut max_hs: u64 = 1u64
    for i in 0usize..64usize {
      h_raw[i] = isqrt_u64(h_raw[i] * 16u64)
      h_res_g[i] = isqrt_u64(h_res_g[i] * 16u64)
      h_res_r[i] = isqrt_u64(h_res_r[i] * 16u64)
      h_res_b[i] = isqrt_u64(h_res_b[i] * 16u64)
      if h_raw[i] > max_hs { max_hs = h_raw[i] }
      if h_res_g[i] > max_hs { max_hs = h_res_g[i] }
      if h_res_r[i] > max_hs { max_hs = h_res_r[i] }
      if h_res_b[i] > max_hs { max_hs = h_res_b[i] }
    }

    // Plot area: x=76..924 (848 px -> 64 bins * 13 px), y=496..804 (308 px)
    let gx0: i32 = 76i32
    let gy0: i32 = 496i32
    let gw: i32 = 832i32
    let gh: i32 = 304i32
    // Draw Raw G flat distribution as subtle blue bars
    for i in 0usize..64usize {
      let bh: i32 = ((h_raw[i] * (gh as u64)) / max_hs) as i32
      if bh > 0i32 {
        draw_rect(rgba, w, h, gx0 + (i as i32) * 13i32 + 1i32, gy0 + gh - bh, 11i32, bh, 37u8, 99u8, 235u8, 115u8)
      }
    }
    // Draw transformed residual curves (R=#a855f7, B=#38bdf8, G=#22d3ee) via single draw_line call site
    for ci in 0usize..3usize {
      let lr: u8 = if ci == 0usize { 168u8 } else if ci == 1usize { 56u8 } else { 34u8 }
      let lg: u8 = if ci == 0usize { 85u8 } else if ci == 1usize { 189u8 } else { 211u8 }
      let lb_c: u8 = if ci == 0usize { 247u8 } else if ci == 1usize { 248u8 } else { 238u8 }
      let la: u8 = if ci == 2usize { 255u8 } else { 245u8 }
      for i in 0usize..63usize {
        let x0: i32 = gx0 + (i as i32) * 13i32 + 6i32
        let hv0: u64 = if ci == 0usize { h_res_r[i] } else if ci == 1usize { h_res_b[i] } else { h_res_g[i] }
        let hv1: u64 = if ci == 0usize { h_res_r[i + 1usize] } else if ci == 1usize { h_res_b[i + 1usize] } else { h_res_g[i + 1usize] }
        let y0: i32 = gy0 + gh - ((hv0 * (gh as u64)) / max_hs) as i32
        let y1: i32 = gy0 + gh - ((hv1 * (gh as u64)) / max_hs) as i32
        draw_line(rgba, w, h, x0, y0, x0 + 13i32, y1, lr, lg, lb_c, la)
      }
    }

    draw_rect_border(rgba, w, h, gx0, gy0, gw, gh, 56u8, 189u8, 248u8, 140u8)

    let raw_bytes: u64 = (sn * 4usize) as u64

    let bx0: i32 = 992i32
    let bw_max: i32 = 410i32
    for ri in 0usize..7usize {
      let ry: i32 = 136i32 + (ri as i32) * 52i32
      let bytes_v: u64 = b_vals[ri]
      let bpp100: u64 = (bytes_v * 800u64) / (sn as u64)
      let mut fill_w: i32 = ((bytes_v * (bw_max as u64)) / raw_bytes) as i32
      if fill_w > bw_max { fill_w = bw_max }
      if fill_w < 6i32 { fill_w = 6i32 }

      let mut fr: u8 = 168u8; let mut fg: u8 = 85u8; let mut fb: u8 = 247u8
      if ri == 0usize { fr = 71u8; fg = 85u8; fb = 105u8 }
      else if ri == 1usize || ri == 2usize { fr = 37u8; fg = 99u8; fb = 235u8 }
      else if ri == 3usize { fr = 124u8; fg = 58u8; fb = 237u8 }
      else if ri == 4usize { fr = 56u8; fg = 189u8; fb = 248u8 }
      else if ri == 5usize { fr = 34u8; fg = 211u8; fb = 238u8 }
      draw_rect(rgba, w, h, bx0, ry + 20i32, bw_max, 18i32, 20u8, 28u8, 52u8, 255u8)
      draw_rect(rgba, w, h, bx0, ry + 20i32, fill_w, 18i32, fr, fg, fb, 255u8)

      lp = buf_push_fixed2(lb, 0usize, bpp100)
      lp = buf_push_str(lb, lp, " BPP")
      draw_text_bytes(rgba, w, h, bx0 + bw_max + 14i32, ry + 22i32, 2i32, lb, lp, 226u8, 232u8, 240u8)
    }

    // ========================================================================
    // Right-Bottom Panel: PREDICTOR MODES 0..13 HISTOGRAM & TELEMETRY
    // ========================================================================
    let mut max_m: u32 = 1u32
    for m in 0usize..14usize {
      if mode_hist[m] > max_m { max_m = mode_hist[m] }
    }
    let mbase_y: i32 = 720i32
    let mbar_h: i32 = 122i32
    for m in 0usize..14usize {
      let bh: i32 = (((mode_hist[m] as u64) * (mbar_h as u64)) / (max_m as u64)) as i32
      let mx: i32 = 996i32 + (m as i32) * 39i32
      if bh > 0i32 {
        let cr_m: u8 = if (m & 1usize) == 0usize { 37u8 } else { 124u8 }
        let cg_m: u8 = if (m & 1usize) == 0usize { 130u8 } else { 85u8 }
        let cb_m: u8 = 240u8
        draw_rect(rgba, w, h, mx, mbase_y - bh, 26i32, bh, cr_m, cg_m, cb_m, 245u8)
        draw_rect(rgba, w, h, mx, mbase_y - bh, 26i32, 3i32, 34u8, 211u8, 238u8, 255u8)
      }
      lp = buf_push_u64(lb, 0usize, m as u64)
      let lx: i32 = if m >= 10usize { mx + 2i32 } else { mx + 8i32 }
      draw_text_bytes(rgba, w, h, lx, mbase_y + 8i32, 2i32, lb, lp, 148u8, 163u8, 184u8)
    }

    // Live Telemetry Footer (3 crisp non-overlapping rows: y=760, 792, 824)
    let lz_pct100: u64 = (st_full[1usize] * 10000u64) / (sn as u64)
    let cc_pct100: u64 = (st_full[2usize] * 10000u64) / (sn as u64)
    lp = buf_push_str(lb, 0usize, "LZ77: "); lp = buf_push_fixed2(lb, lp, lz_pct100)
    lp = buf_push_str(lb, lp, "%   CACHE: "); lp = buf_push_fixed2(lb, lp, cc_pct100)
    lp = buf_push_str(lb, lp, "%   GROUPS: "); lp = buf_push_u64(lb, lp, st_full[3usize])
    draw_text_bytes(rgba, w, h, 992i32, 760i32, 2i32, lb, lp, 226u8, 232u8, 240u8)

    let ratio100: u64 = ((b_full as u64) * 10000u64) / raw_bytes
    lp = buf_push_str(lb, 0usize, "FULL WEBP: "); lp = buf_push_u64(lb, lp, b_full as u64)
    lp = buf_push_str(lb, lp, " B ("); lp = buf_push_fixed2(lb, lp, ratio100); lp = buf_push_str(lb, lp, "% OF RAW)")
    draw_text_bytes(rgba, w, h, 992i32, 792i32, 2i32, lb, lp, 56u8, 189u8, 248u8)

    lp = buf_push_str(lb, 0usize, "VP8L DIGEST: "); lp = buf_push_hex64(lb, lp, full_dig)
    draw_text_bytes(rgba, w, h, 992i32, 824i32, 2i32, lb, lp, 34u8, 211u8, 238u8)

    // Encode RGBA8 DEFLATE PNG
    let mut crc_tbl = alloc<u32>(256usize) in pr
    build_crc32_table(crc_tbl)
    let out_cap: usize = (1usize + w * 4usize) * h + 131072usize
    let mut out_png = alloc<u8>(out_cap) in pr
    let plen: i64 = encode_png_rgba8(rgba, w, h, crc_tbl, out_png)
    if plen <= 0i64 { return -1i64 }
    if !write_file_bytes(path_z, out_png, plen as usize) { return -1i64 }
    plen
  }
}

// ============================================================================
// Section 10: Deterministic 4-Archetype Corpus, 28-Case Selftest, Bench & CLI
// ============================================================================

// Deterministic 256x256 RGBA8 corpus generator (4 realistic archetypes exercising every VP8L feature)
fn gen_corpus_image(img_idx: usize, w: usize, h: usize, dst: &mut [u32]) -> () {
  let arch: usize = img_idx & 3usize
  let s: u32 = ((img_idx as u32) * 37u32 + 13u32) & 255u32

  if arch == 0usize {
    // Archetype 0: Smooth photorealistic gradient + diagonal waves + alpha vignette
    // Exercises Subtract-Green + Predictor (modes 0..13) + ColorTx + Color Cache + LZ77
    for y in 0usize..h {
      let y32: u32 = y as u32
      let row: usize = y * w
      for x in 0usize..w {
        let x32: u32 = x as u32
        let wave: u32 = ((x32 * 3u32 + y32 * 5u32 + s) & 63u32) >> 2u32
        let r: u32 = (30u32 + ((x32 * 180u32) >> 8u32) + wave) & 255u32
        let g: u32 = (40u32 + ((y32 * 170u32) >> 8u32) + wave) & 255u32
        let b: u32 = (70u32 + (((255u32 - x32) * 140u32) >> 8u32) + (wave >> 1u32)) & 255u32
        let a: u32 = if x < 12usize || y < 12usize { 200u32 + (x32 & 31u32) } else { 255u32 }
        dst[row + x] = (a << 24u32) | (r << 16u32) | (g << 8u32) | b
      }
    }
  } else if arch == 1usize {
    // Archetype 1: Flat UI dashboard / crisp 12-color vector tiles
    // Exercises Color-Indexing (4-bit packing, width_bits=1) + LZ77 + 2D distance map!
    region pr {
      let mut pal = alloc<u32>(12usize) in pr
      for k in 0usize..12usize {
        let ku: u32 = k as u32
        let r: u32 = (16u32 + ku * 19u32 + (s & 15u32)) & 255u32
        let g: u32 = (28u32 + ku * 17u32) & 255u32
        let b: u32 = (64u32 + ku * 15u32) & 255u32
        let a: u32 = if k == 0usize { 0u32 } else { 255u32 }
        pal[k] = (a << 24u32) | (r << 16u32) | (g << 8u32) | b
      }
      for y in 0usize..h {
        let ty: usize = y >> 4usize
        let row: usize = y * w
        for x in 0usize..w {
          let tx: usize = x >> 4usize
          let border: bool = (x & 15usize) == 0usize || (y & 15usize) == 0usize
          let ci: usize = if border { 1usize } else { ((tx * 3usize + ty * 5usize + (img_idx >> 2usize)) % 10usize) + 2usize }
          dst[row + x] = pal[ci]
        }
      }
    }
  } else if arch == 2usize {
    // Archetype 2: Heterogeneous split (top half flat repeated sprites, bottom half textured gradient)
    // Exercises Meta-Prefix (2 prefix code groups) + LZ77 + 2D spatial distance map + Predictor + ColorTx!
    let half_h: usize = h >> 1usize
    for y in 0usize..half_h {
      let row: usize = y * w
      let band: u32 = ((y >> 3usize) as u32) & 7u32
      for x in 0usize..w {
        let tile: u32 = ((x & 31usize) as u32)
        if tile < 20u32 {
          dst[row + x] = 4278190080u32 | ((32u32 + band * 24u32) << 16u32) | ((140u32 + band * 12u32) << 8u32) | 238u32
        } else {
          dst[row + x] = 4278190080u32 | (12u32 << 16u32) | (18u32 << 8u32) | 40u32
        }
      }
    }
    for y in half_h..h {
      let row: usize = y * w
      let y32: u32 = y as u32
      for x in 0usize..w {
        let x32: u32 = x as u32
        let mix: u32 = ((wrapping_mul((x32 ^ y32 ^ s) as u64, 2654435761u64) >> 24u64) & 31u64) as u32
        let r: u32 = (80u32 + (x32 >> 1u32) + mix) & 255u32
        let g: u32 = (50u32 + (y32 >> 1u32) + (mix >> 1u32)) & 255u32
        let b: u32 = (120u32 + ((x32 + y32) >> 2u32) + mix) & 255u32
        dst[row + x] = 4278190080u32 | (r << 16u32) | (g << 8u32) | b
      }
    }
  } else {
    // Archetype 3: Alternating 2-color (1-bit), 4-color (2-bit), and 64-color (8-bit) palette images!
    let sub: usize = (img_idx >> 2usize) % 3usize
    if sub == 0usize {
      // 2-color monochrome pixel art (Color-Indexing 1-bit packing, width_bits=3)
      let c0: u32 = 4278651155u32 // #070913
      let c1: u32 = 4280472558u32 // #22d3ee
      for y in 0usize..h {
        let row: usize = y * w
        for x in 0usize..w {
          let bit: usize = (((x >> 3usize) + (y >> 3usize) + ((x * y + img_idx) >> 7usize)) & 1usize)
          dst[row + x] = if bit == 0usize { c0 } else { c1 }
        }
      }
    } else if sub == 1usize {
      // 4-color retro palette (Color-Indexing 2-bit packing, width_bits=2)
      let p0: u32 = 4278651155u32
      let p1: u32 = 4280640491u32
      let p2: u32 = 4286331629u32
      let p3: u32 = 4280472558u32
      for y in 0usize..h {
        let row: usize = y * w
        for x in 0usize..w {
          let ci: usize = (((x >> 2usize) ^ (y >> 3usize)) + (img_idx >> 2usize)) & 3usize
          dst[row + x] = if ci == 0usize { p0 } else if ci == 1usize { p1 } else if ci == 2usize { p2 } else { p3 }
        }
      }
    } else {
      // 64-color quantized sprite sheet (Color-Indexing 8-bit packing, width_bits=0)
      for y in 0usize..h {
        let row: usize = y * w
        for x in 0usize..w {
          let ci: u32 = (((x >> 2usize) * 3u32 + (y >> 2usize) * 5u32 + s) & 63u32) as u32
          let r: u32 = (ci & 3u32) * 72u32 + 20u32
          let g: u32 = ((ci >> 2u32) & 3u32) * 72u32 + 20u32
          let b: u32 = ((ci >> 4u32) & 3u32) * 72u32 + 20u32
          dst[row + x] = 4278190080u32 | (r << 16u32) | (g << 8u32) | b
        }
      }
    }
  }
}

fn pixels_equal(a: &[u32], b: &[u32], n: usize) -> bool {
  for i in 0usize..n {
    if a[i] != b[i] { return false }
  }
  true
}

fn check_roundtrip_case(
  px: &[u32],
  w: usize,
  h: usize,
  mode: i32,
  forced_pred: i32,
  cl_order: &[u32],
  dist_inv: &[u32],
  dist_dx: &[i32],
  dist_dy: &[i32],
  dig_acc: &mut [u64]
) -> bool {
  let n: usize = w * h
  region cr {
    let mut enc = alloc<u8>(n * 6usize + 65536usize) in cr
    let mut dec = alloc<u32>(n) in cr
    let mut meta = alloc<usize>(4usize) in cr
    let mut mh = alloc<u32>(14usize) in cr
    let mut st = alloc<u64>(4usize) in cr
    let elen: i64 = webp_encode_mem(px, w, h, mode, forced_pred, cl_order, dist_inv, enc, mh, st)
    if elen <= 20i64 { return false }
    let drc: i64 = webp_decode_mem(enc, elen as usize, cl_order, dist_dx, dist_dy, dec, meta)
    if drc != ERR_OK { return false }
    if meta[0usize] != w || meta[1usize] != h { return false }
    if !pixels_equal(px, dec, n) { return false }
    dig_acc[0usize] = fnv1a_mix64(dig_acc[0usize], fnv1a_bytes(enc, 0usize, elen as usize))
    dig_acc[0usize] = fnv1a_mix64(dig_acc[0usize], fnv1a_u32s(dec, n))
    true
  }
}

fn bw_put_pairs(out: &mut [u8], bw_st: &mut [usize], bw_acc: &mut [u64], bw_nb: &mut [u32], seq: str) -> () {
  let n: usize = seq.len()
  let mut k: usize = 0usize
  while k + 1usize < n {
    let v: u32 = (str_byte(seq, k) - 35u8) as u32
    let b: u32 = (str_byte(seq, k + 1usize) - 35u8) as u32
    bw_put(out, bw_st, bw_acc, bw_nb, v, b)
    k = k + 2usize
  }
}

// Run full 28-case spec & adversarial selftest
fn run_selftest(cl_order: &[u32], dist_inv: &[u32], dist_dx: &[i32], dist_dy: &[i32], color: bool) -> i32 {
  let mut passed: usize = 0usize
  let total_cases: usize = 28usize
  region tr {
    let mut dig = alloc<u64>(1usize) in tr
    dig[0usize] = 14695981039346656037u64

    // Case 1: 1x1 single pixel (simple 1-sym Huffman)
    let mut p1 = alloc<u32>(1usize) in tr
    p1[0usize] = 4289352499u32 // 0xffaa5533
    if check_roundtrip_case(p1, 1usize, 1usize, MODE_AUTO, -1i32, cl_order, dist_inv, dist_dx, dist_dy, dig) { passed = passed + 1usize }

    // Case 2: 2x2 opaque + semi-transparent + alpha=0 straight-alpha roundtrip
    let mut p2 = alloc<u32>(4usize) in tr
    p2[0usize] = 4289352499u32 // A=255
    p2[1usize] = 2155888832u32 // A=128
    p2[2usize] = 11162931u32   // A=0, R=170, G=85, B=51
    p2[3usize] = 4278190080u32 // A=255, R=0, G=0, B=0
    if check_roundtrip_case(p2, 2usize, 2usize, MODE_RAW, -1i32, cl_order, dist_inv, dist_dx, dist_dy, dig) { passed = passed + 1usize }

    // Case 3: Odd 17x13 raw + normal Huffman
    let mut p3 = alloc<u32>(17usize * 13usize) in tr
    for i in 0usize..(17usize * 13usize) {
      let u: u32 = i as u32
      p3[i] = (((200u32 + u * 3u32) & 255u32) << 24u32) | (((u * 37u32 + 120u32) & 255u32) << 16u32) |
              (((u * 53u32 + 130u32) & 255u32) << 8u32) | ((u * 19u32 + 10u32) & 255u32)
    }
    if check_roundtrip_case(p3, 17usize, 13usize, MODE_RAW, -1i32, cl_order, dist_inv, dist_dx, dist_dy, dig) { passed = passed + 1usize }

    // Case 4: Subtract-Green transform
    if check_roundtrip_case(p3, 17usize, 13usize, MODE_SG, -1i32, cl_order, dist_inv, dist_dx, dist_dy, dig) { passed = passed + 1usize }

    // Cases 5..18: ALL 14 Predictor modes (0..13) individually verified on 19x17!
    let mut p_pred = alloc<u32>(19usize * 17usize) in tr
    for i in 0usize..(19usize * 17usize) {
      let u: u32 = i as u32
      p_pred[i] = (((180u32 + u * 7u32) & 255u32) << 24u32) | (((u * 41u32 + 99u32) & 255u32) << 16u32) |
                  (((u * 67u32 + 13u32) & 255u32) << 8u32) | ((u * 29u32 + 211u32) & 255u32)
    }
    let n_pm: i32 = (cl_order[0usize] - 3u32) as i32
    let mut pm: i32 = 0i32
    while pm < n_pm {
      if check_roundtrip_case(p_pred, 19usize, 17usize, MODE_PRED, pm, cl_order, dist_inv, dist_dx, dist_dy, dig) {
        passed = passed + 1usize
      }
      pm = pm + 1i32
    }

    // Case 19: Color Transform (cross-channel decorrelation including negative deltas)
    let mut p_col = alloc<u32>(32usize * 32usize) in tr
    for y in 0usize..32usize {
      for x in 0usize..32usize {
        let g: u32 = ((x * 7usize + y * 5usize) & 255usize) as u32
        let r: u32 = (g + 40u32) & 255u32
        let b: u32 = (256u32 - g + 12u32) & 255u32
        p_col[y * 32usize + x] = 4278190080u32 | (r << 16u32) | (g << 8u32) | b
      }
    }
    if check_roundtrip_case(p_col, 32usize, 32usize, MODE_COLOR, -1i32, cl_order, dist_inv, dist_dx, dist_dy, dig) { passed = passed + 1usize }

    // Cases 20..23: Color-Indexing 1-bit (<=2), 2-bit (<=4), 4-bit (<=16), 8-bit (<=256)
    let mut p_pal = alloc<u32>(24usize * 16usize) in tr
    // Case 20: 1-bit (2 colors, odd width 19x7)
    for i in 0usize..(19usize * 7usize) { p_pal[i] = if (i % 3usize) == 0usize { 4278651155u32 } else { 4280472558u32 } }
    if check_roundtrip_case(p_pal, 19usize, 7usize, MODE_PALETTE, -1i32, cl_order, dist_inv, dist_dx, dist_dy, dig) { passed = passed + 1usize }

    // Case 21: 2-bit (4 colors, odd width 19x7)
    for i in 0usize..(19usize * 7usize) {
      let k: u32 = (i & 3usize) as u32
      p_pal[i] = 4278190080u32 | ((k * 60u32) << 16u32) | ((k * 70u32) << 8u32) | (200u32 - k * 40u32)
    }
    if check_roundtrip_case(p_pal, 19usize, 7usize, MODE_PALETTE, -1i32, cl_order, dist_inv, dist_dx, dist_dy, dig) { passed = passed + 1usize }

    // Case 22: 4-bit (12 colors, odd width 19x7)
    for i in 0usize..(19usize * 7usize) {
      let k: u32 = (i % 12usize) as u32
      p_pal[i] = 4278190080u32 | ((k * 20u32) << 16u32) | ((k * 17u32) << 8u32) | (k * 13u32)
    }
    if check_roundtrip_case(p_pal, 19usize, 7usize, MODE_PALETTE, -1i32, cl_order, dist_inv, dist_dx, dist_dy, dig) { passed = passed + 1usize }

    // Case 23: 8-bit (80 colors, 24x16)
    for i in 0usize..(24usize * 16usize) {
      let k: u32 = (i % 80usize) as u32
      p_pal[i] = 4278190080u32 | (((k * 3u32) & 255u32) << 16u32) | (((k * 5u32) & 255u32) << 8u32) | ((k * 7u32) & 255u32)
    }
    if check_roundtrip_case(p_pal, 24usize, 16usize, MODE_PALETTE, -1i32, cl_order, dist_inv, dist_dx, dist_dy, dig) { passed = passed + 1usize }

    // Case 24: LZ77 + 2D Spatial Distance Map + Color Cache on 64x64 tiled image
    let mut p64 = alloc<u32>(64usize * 64usize) in tr
    gen_corpus_image(2usize, 64usize, 64usize, p64)
    if check_roundtrip_case(p64, 64usize, 64usize, MODE_AUTO, -1i32, cl_order, dist_inv, dist_dx, dist_dy, dig) { passed = passed + 1usize }

    // Case 25: Meta-Prefix (2 prefix code groups) on 64x64 heterogeneous image
    if check_roundtrip_case(p64, 64usize, 64usize, MODE_META, -1i32, cl_order, dist_inv, dist_dx, dist_dy, dig) { passed = passed + 1usize }

    // Case 26: Full AUTO pipeline on 128x128 RGBA gradient+waves+alpha
    let mut p128 = alloc<u32>(128usize * 128usize) in tr
    gen_corpus_image(0usize, 128usize, 128usize, p128)
    if check_roundtrip_case(p128, 128usize, 128usize, MODE_AUTO, -1i32, cl_order, dist_inv, dist_dx, dist_dy, dig) { passed = passed + 1usize }

    // Case 27: 10 Adversarial / Corrupt Fail-Closed Negative Controls!
    let mut neg_ok: usize = 0usize
    let mut dec_neg = alloc<u32>(64usize) in tr
    let mut m_neg = alloc<usize>(4usize) in tr
    let mut mh_neg = alloc<u32>(14usize) in tr
    let mut st_neg = alloc<u64>(4usize) in tr
    let mut valid_buf = alloc<u8>(4096usize) in tr
    let vlen_i: i64 = webp_encode_mem(p2, 2usize, 2usize, MODE_AUTO, -1i32, cl_order, dist_inv, valid_buf, mh_neg, st_neg)
    let vlen: usize = vlen_i as usize

    // Neg 1: Bad RIFF magic
    let mut bad = alloc<u8>(4096usize) in tr
    for i in 0usize..vlen { bad[i] = valid_buf[i] }
    bad[0usize] = 88u8
    if webp_decode_mem(bad, vlen, cl_order, dist_dx, dist_dy, dec_neg, m_neg) == ERR_BAD_RIFF { neg_ok = neg_ok + 1usize }

    // Neg 2: Bad WEBP magic
    for i in 0usize..vlen { bad[i] = valid_buf[i] }
    bad[8usize] = 88u8
    if webp_decode_mem(bad, vlen, cl_order, dist_dx, dist_dy, dec_neg, m_neg) == ERR_BAD_RIFF { neg_ok = neg_ok + 1usize }

    // Neg 3: Bad VP8L signature (!= 0x2f)
    for i in 0usize..vlen { bad[i] = valid_buf[i] }
    bad[20usize] = 46u8
    if webp_decode_mem(bad, vlen, cl_order, dist_dx, dist_dy, dec_neg, m_neg) == ERR_BAD_VP8L { neg_ok = neg_ok + 1usize }

    // Neg 4: Non-zero VP8L version number (bits 29..31 of hdr = 1)
    for i in 0usize..vlen { bad[i] = valid_buf[i] }
    bad[24usize] = bad[24usize] | 32u8
    if webp_decode_mem(bad, vlen, cl_order, dist_dx, dist_dy, dec_neg, m_neg) == ERR_BAD_VERSION { neg_ok = neg_ok + 1usize }

    // Neg 5: Truncated bitstream (cut 3 bytes, adjust RIFF/VP8L sizes so header passes but stream truncates)
    for i in 0usize..vlen { bad[i] = valid_buf[i] }
    let t_vlen: usize = 6usize
    store_le32(bad, 4usize, (12usize + t_vlen) as u32)
    store_le32(bad, 16usize, t_vlen as u32)
    if webp_decode_mem(bad, 20usize + t_vlen, cl_order, dist_dx, dist_dy, dec_neg, m_neg) < 0i64 { neg_ok = neg_ok + 1usize }

    // Neg 6..10: Compact data-driven malformed VP8L streams
    let mut bw_st = alloc<usize>(3usize) in tr
    let mut bw_acc = alloc<u64>(1usize) in tr
    let mut bw_nb = alloc<u32>(1usize) in tr
    let mut n10_f = alloc<u32>(280usize) in tr
    let mut n10_c = alloc<u32>(280usize) in tr
    let mut n10_l = alloc<u32>(280usize) in tr
    for i in 0usize..280usize { n10_f[i] = 0u32 }
    n10_f[0usize] = 1u32; n10_f[256usize] = 1u32
    bad[0usize] = 82u8; bad[1usize] = 73u8; bad[2usize] = 70u8; bad[3usize] = 70u8
    bad[8usize] = 87u8; bad[9usize] = 69u8; bad[10usize] = 66u8; bad[11usize] = 80u8
    bad[12usize] = 86u8; bad[13usize] = 80u8; bad[14usize] = 56u8; bad[15usize] = 76u8
    for nc in 0usize..5usize {
      bw_init(bw_st, bw_acc, bw_nb, 20usize, 256usize)
      let seq: str = if nc == 0usize { "R+#1#1$$#&$$%%$$%%" }
        else if nc == 1usize { "R+#1#1$$#&#$$$/'" }
        else if nc == 2usize { "R+#1#1$$#&#$#$#$$$$$$$*+*+" }
        else if nc == 3usize { "R+&1&1$$#&$$#%#&#$$$#$$$1+$$#$#$#$$$#$#$#$$$#$#$#$$$#$#$#$#$#$#$$$#$#$#$$$#$#$#$$$#$#$#$$$#$#$#$$$#$#$#$" }
        else { "R+$1#1$$#&#$#$#$" }
      bw_put_pairs(bad, bw_st, bw_acc, bw_nb, seq)
      if nc == 4usize {
        write_huff_tree(bad, bw_st, bw_acc, bw_nb, n10_f, 280usize, cl_order, n10_c, n10_l)
        bw_put_pairs(bad, bw_st, bw_acc, bw_nb, "$$#$#$#$$$#$#$#$$$#$#$#$$$#$#$#$")
        bw_put(bad, bw_st, bw_acc, bw_nb, n10_c[256usize], n10_l[256usize])
      }
      let mut en: usize = bw_finish(bad, bw_st, bw_acc, bw_nb)
      let ln: usize = en - 20usize
      if (ln & 1usize) == 1usize { bad[en] = 0u8; en = en + 1usize }
      store_le32(bad, 4usize, (en - 8usize) as u32)
      store_le32(bad, 16usize, ln as u32)
      let want: i64 = if nc == 0usize { ERR_BAD_TRANSFORM }
        else if nc == 1usize { ERR_BAD_CCACHE }
        else if nc == 2usize { ERR_BAD_HUFF }
        else if nc == 3usize { ERR_BAD_PREDICTOR }
        else { ERR_BAD_LZ77 }
      if webp_decode_mem(bad, en, cl_order, dist_dx, dist_dy, dec_neg, m_neg) == want {
        neg_ok = neg_ok + 1usize
      }
    }

    if neg_ok == 10usize { passed = passed + 1usize }
    dig[0usize] = fnv1a_mix64(dig[0usize], neg_ok as u64)

    // Case 28: Exact 1c vs 15c parallel parity on 8 multi-archetype 64x64 images
    let n_par: usize = 8usize
    let mut w_dig_1c = alloc<u64>(n_par) in tr
    let mut p_dig_1c = alloc<u64>(n_par) in tr
    let mut w_dig_par = alloc<u64>(n_par) in tr
    let mut p_dig_par = alloc<u64>(n_par) in tr
    for idx in 0usize..n_par {
      region r1 {
        let mut im = alloc<u32>(4096usize) in r1
        let mut eb = alloc<u8>(32768usize) in r1
        let mut dc = alloc<u32>(4096usize) in r1
        let mut dm = alloc<usize>(4usize) in r1
        let mut mh = alloc<u32>(14usize) in r1
        let mut st = alloc<u64>(4usize) in r1
        gen_corpus_image(idx, 64usize, 64usize, im)
        let el: i64 = webp_encode_mem(im, 64usize, 64usize, MODE_AUTO, -1i32, cl_order, dist_inv, eb, mh, st)
        let dr: i64 = webp_decode_mem(eb, el as usize, cl_order, dist_dx, dist_dy, dc, dm)
        w_dig_1c[idx] = if dr == ERR_OK && pixels_equal(im, dc, 4096usize) { fnv1a_bytes(eb, 0usize, el as usize) } else { 0u64 }
        p_dig_1c[idx] = fnv1a_u32s(dc, 4096usize)
      }
    }
    par for idx in 0usize..n_par {
      region rp {
        let mut im = alloc<u32>(4096usize) in rp
        let mut eb = alloc<u8>(32768usize) in rp
        let mut dc = alloc<u32>(4096usize) in rp
        let mut dm = alloc<usize>(4usize) in rp
        let mut mh = alloc<u32>(14usize) in rp
        let mut st = alloc<u64>(4usize) in rp
        gen_corpus_image(idx, 64usize, 64usize, im)
        let el: i64 = webp_encode_mem(im, 64usize, 64usize, MODE_AUTO, -1i32, cl_order, dist_inv, eb, mh, st)
        let dr: i64 = webp_decode_mem(eb, el as usize, cl_order, dist_dx, dist_dy, dc, dm)
        w_dig_par[idx] = if dr == ERR_OK && pixels_equal(im, dc, 4096usize) { fnv1a_bytes(eb, 0usize, el as usize) } else { 0u64 }
        p_dig_par[idx] = fnv1a_u32s(dc, 4096usize)
      }
    }
    let mut par_ok: bool = true
    for idx in 0usize..n_par {
      if w_dig_1c[idx] == 0u64 || w_dig_1c[idx] != w_dig_par[idx] || p_dig_1c[idx] != p_dig_par[idx] { par_ok = false }
      dig[0usize] = fnv1a_mix64(dig[0usize], w_dig_1c[idx])
    }
    if par_ok { passed = passed + 1usize }

    stdout_esc(color, "\x1b[38;2;34;211;238m")
    stdout_str("SELFTEST ")
    stdout_esc(color, "\x1b[0m")
    stdout_u64(passed as u64)
    stdout_str("/")
    stdout_u64(total_cases as u64)
    if passed == total_cases { stdout_str(" PASS digest=") } else { stdout_str(" FAIL digest=") }
    stdout_hex64(dig[0usize])
    stdout_str("\n")
    if passed == total_cases { return 0i32 }
    return 1i32
  }
}

#tile(128)
fn run_bench_gen_par(n_images: usize, w: usize, h: usize, npix: usize, corpus: &mut [u32]) -> () {
  par for i in 0usize..n_images {
    gen_corpus_image(i, w, h, &mut corpus[i * npix..(i + 1usize) * npix])
  }
}

#tile(128)
fn run_bench_enc_par(
  n_images: usize,
  w: usize,
  h: usize,
  npix: usize,
  enc_stride: usize,
  corpus: &[u32],
  cl_order: &[u32],
  dist_inv: &[u32],
  enc_pool: &mut [u8],
  enc_lens: &mut [i64]
) -> () {
  par for i in 0usize..n_images {
    region er {
      let mut mh = alloc<u32>(14usize) in er
      let mut st = alloc<u64>(4usize) in er
      let el: i64 = webp_encode_mem(
        &corpus[i * npix..(i + 1usize) * npix], w, h, MODE_AUTO, -1i32,
        cl_order, dist_inv, &mut enc_pool[i * enc_stride..(i + 1usize) * enc_stride], mh, st
      )
      enc_lens[i] = el
    }
  }
}

#tile(128)
fn run_bench_dec_par(
  n_images: usize,
  npix: usize,
  enc_stride: usize,
  enc_pool: &[u8],
  enc_lens: &[i64],
  cl_order: &[u32],
  dist_dx: &[i32],
  dist_dy: &[i32],
  dec_pool: &mut [u32],
  dec_rc: &mut [i64]
) -> () {
  par for i in 0usize..n_images {
    region dr {
      let mut dm = alloc<usize>(4usize) in dr
      let rc: i64 = webp_decode_mem(
        &enc_pool[i * enc_stride..(i + 1usize) * enc_stride], enc_lens[i] as usize,
        cl_order, dist_dx, dist_dy, &mut dec_pool[i * npix..(i + 1usize) * npix], dm
      )
      dec_rc[i] = rc
    }
  }
}

// Benchmark: encode + decode N x 256x256 RGBA8 images (default 128 = 32.00 MiB RGBA)
fn run_bench(
  n_images: usize,
  jobs: usize,
  cl_order: &[u32],
  dist_inv: &[u32],
  dist_dx: &[i32],
  dist_dy: &[i32],
  color: bool
) -> i32 {
  let w: usize = 256usize
  let h: usize = 256usize
  let npix: usize = w * h
  let raw_per_img: usize = npix * 4usize
  let enc_stride: usize = npix * 5usize + 16384usize

  region br {
    // Pre-generate corpus outside timed window
    let mut corpus = alloc<u32>(n_images * npix) in br
    if jobs > 1usize {
      run_bench_gen_par(n_images, w, h, npix, corpus)
    } else {
      for i in 0usize..n_images {
        gen_corpus_image(i, w, h, &mut corpus[i * npix..(i + 1usize) * npix])
      }
    }

    let mut enc_pool = alloc<u8>(n_images * enc_stride) in br
    let mut enc_lens = alloc<i64>(n_images) in br
    let mut dec_pool = alloc<u32>(n_images * npix) in br
    let mut dec_rc = alloc<i64>(n_images) in br
    let mut webp_digs = alloc<u64>(n_images) in br
    let mut px_digs = alloc<u64>(n_images) in br

    // Timed Encode
    let t0: u64 = now_ns()
    if jobs > 1usize {
      run_bench_enc_par(n_images, w, h, npix, enc_stride, corpus, cl_order, dist_inv, enc_pool, enc_lens)
    } else {
      region er {
        let mut mh = alloc<u32>(14usize) in er
        let mut st = alloc<u64>(4usize) in er
        for i in 0usize..n_images {
          let el: i64 = webp_encode_mem(
            &corpus[i * npix..(i + 1usize) * npix], w, h, MODE_AUTO, -1i32,
            cl_order, dist_inv, &mut enc_pool[i * enc_stride..(i + 1usize) * enc_stride], mh, st
          )
          enc_lens[i] = el
        }
      }
    }
    let t1: u64 = now_ns()

    // Check all encodes succeeded
    let mut total_webp: u64 = 0u64
    for i in 0usize..n_images {
      if enc_lens[i] <= 20i64 {
        stderr_str("phase_webp: encode failed during bench\n")
        return 1i32
      }
      total_webp = total_webp + (enc_lens[i] as u64)
    }

    // Timed Decode
    let t2: u64 = now_ns()
    if jobs > 1usize {
      run_bench_dec_par(n_images, npix, enc_stride, enc_pool, enc_lens, cl_order, dist_dx, dist_dy, dec_pool, dec_rc)
    } else {
      region dr {
        let mut dm = alloc<usize>(4usize) in dr
        for i in 0usize..n_images {
          let rc: i64 = webp_decode_mem(
            &enc_pool[i * enc_stride..(i + 1usize) * enc_stride], enc_lens[i] as usize,
            cl_order, dist_dx, dist_dy, &mut dec_pool[i * npix..(i + 1usize) * npix], dm
          )
          dec_rc[i] = rc
        }
      }
    }
    let t3: u64 = now_ns()

    // Verify 100% lossless pixel parity & compute canonical ordered digests
    let mut all_ok: bool = true
    for i in 0usize..n_images {
      if dec_rc[i] != ERR_OK { all_ok = false; break }
      if !pixels_equal(&corpus[i * npix..(i + 1usize) * npix], &dec_pool[i * npix..(i + 1usize) * npix], npix) {
        all_ok = false; break
      }
      webp_digs[i] = fnv1a_bytes(&enc_pool[i * enc_stride..(i + 1usize) * enc_stride], 0usize, enc_lens[i] as usize)
      px_digs[i] = fnv1a_u32s(&dec_pool[i * npix..(i + 1usize) * npix], npix)
    }
    if !all_ok {
      stderr_str("phase_webp: pixel parity mismatch during bench\n")
      return 1i32
    }

    let mut wdig: u64 = 14695981039346656037u64
    let mut pdig: u64 = 14695981039346656037u64
    for i in 0usize..n_images {
      wdig = fnv1a_mix64(wdig, webp_digs[i])
      pdig = fnv1a_mix64(pdig, px_digs[i])
    }
    let comb_dig: u64 = fnv1a_mix64(wdig, pdig)

    let raw_total: u64 = (n_images * raw_per_img) as u64
    let enc_ns: u64 = if t1 > t0 { t1 - t0 } else { 1u64 }
    let dec_ns: u64 = if t3 > t2 { t3 - t2 } else { 1u64 }
    let tot_ns: u64 = enc_ns + dec_ns
    let enc_ms100: u64 = enc_ns / 10000u64
    let dec_ms100: u64 = dec_ns / 10000u64
    let tot_ms100: u64 = tot_ns / 10000u64
    let ratio100: u64 = (total_webp * 10000u64) / raw_total
    let enc_mibs100: u64 = ((raw_total * 100000u64) / 1048576u64) * 1000000u64 / enc_ns
    let dec_mibs100: u64 = ((raw_total * 100000u64) / 1048576u64) * 1000000u64 / dec_ns

    stdout_esc(color, "\x1b[38;2;34;211;238m")
    stdout_str("BENCH")
    stdout_esc(color, "\x1b[0m")
    stdout_str(" images="); stdout_u64(n_images as u64)
    stdout_str(" raw_bytes="); stdout_u64(raw_total)
    stdout_str(" webp_bytes="); stdout_u64(total_webp)
    stdout_str(" ratio="); stdout_fixed2(ratio100)
    stdout_str("% jobs="); stdout_u64(jobs as u64)
    stdout_str("\n")

    stdout_str("TIMING enc_ms="); stdout_fixed2(enc_ms100)
    stdout_str(" dec_ms="); stdout_fixed2(dec_ms100)
    stdout_str(" inner_ms="); stdout_fixed2(tot_ms100)
    stdout_str(" enc_mibs="); stdout_fixed2(enc_mibs100)
    stdout_str(" dec_mibs="); stdout_fixed2(dec_mibs100)
    stdout_str("\n")

    stdout_str("PARITY webp_digest="); stdout_hex64(wdig)
    stdout_str(" px_digest="); stdout_hex64(pdig)
    stdout_str(" digest="); stdout_hex64(comb_dig)
    stdout_str("\n")
    0i32
  }
}

fn parse_mode_arg(buf: &[u8], len: usize) -> i32 {
  if arg_eq(buf, len, "auto") { return MODE_AUTO }
  if arg_eq(buf, len, "raw") { return MODE_RAW }
  if arg_eq(buf, len, "sg") { return MODE_SG }
  if arg_eq(buf, len, "pred") { return MODE_PRED }
  if arg_eq(buf, len, "color") { return MODE_COLOR }
  if arg_eq(buf, len, "palette") { return MODE_PALETTE }
  if arg_eq(buf, len, "meta") { return MODE_META }
  -1i32
}

fn print_help(color: bool) -> () {
  stdout_esc(color, "\x1b[38;2;34;211;238m")
  stdout_str("phase_webp")
  stdout_esc(color, "\x1b[0m")
  stdout_str(" -- Pure-Phase Zero-Unsafe RIFF/VP8L Lossless WebP Codec + 1600x900 Quantum PNG\n")
  stdout_str("Usage:\n")
  stdout_str("  phase_webp selftest [--no-color]\n")
  stdout_str("  phase_webp encode    <in.pam|in.ppm|in.tga> <out.webp> [--mode auto|raw|sg|pred|color|palette|meta] [--no-color]\n")
  stdout_str("  phase_webp decode    <in.webp> <out.pam|out.ppm|out.png> [--no-color]\n")
  stdout_str("  phase_webp roundtrip <in.webp|in.pam|in.ppm|in.tga> [--mode auto|raw|sg|pred|color|palette|meta] [--no-color]\n")
  stdout_str("  phase_webp render-png <out.png> [--no-color]\n")
  stdout_str("  phase_webp bench [--images N] [--jobs J] [--no-color]\n")
}

fn main() -> i32 {
  let argc: usize = cli_arg_count()
  let mut color: bool = !has_no_color_env()
  let mut want_help: bool = false
  let mut n_images: usize = 128usize
  let mut jobs: usize = 1usize
  let mut mode: i32 = MODE_AUTO

  region mr {
    let mut cl_order = alloc<u32>(19usize) in mr
    let mut dist_dx = alloc<i32>(120usize) in mr
    let mut dist_dy = alloc<i32>(120usize) in mr
    let mut dist_inv = alloc<u32>(136usize) in mr
    init_vp8l_tables(cl_order, dist_dx, dist_dy, dist_inv)

    let mut tmp = alloc<u8>(4096usize) in mr
    let mut cmd = alloc<u8>(64usize) in mr
    let mut cmd_len: usize = 0usize
    let mut pos1 = alloc<u8>(4096usize) in mr
    let mut pos1_len: usize = 0usize
    let mut pos2 = alloc<u8>(4096usize) in mr
    let mut pos2_len: usize = 0usize
    pos1[0usize] = 0u8; pos2[0usize] = 0u8

    let mut ai: usize = 1usize
    while ai < argc {
      let rn: i64 = cli_arg_bytes(ai, tmp)
      let n: usize = if rn < 0i64 { 0usize } else { rn as usize }
      for bi in 0usize..n {
        if tmp[bi] == 0u8 { stderr_str("phase_webp: NUL byte in CLI argument\n"); return 1i32 }
      }
      if arg_eq(tmp, n, "--help") || arg_eq(tmp, n, "-h") {
        want_help = true
      } else if arg_eq(tmp, n, "--no-color") {
        color = false
      } else if arg_eq(tmp, n, "--images") {
        if ai + 1usize >= argc { stderr_str("phase_webp: --images requires a value\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, tmp)
        let vnu: usize = if vn < 0i64 { 0usize } else { vn as usize }
        let pv: i64 = parse_u64_strict(tmp, 0usize, vnu)
        if pv < 1i64 || pv > 512i64 { stderr_str("phase_webp: invalid --images (must be 1..512)\n"); return 1i32 }
        n_images = pv as usize
      } else if arg_eq(tmp, n, "--jobs") {
        if ai + 1usize >= argc { stderr_str("phase_webp: --jobs requires a value\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, tmp)
        let vnu: usize = if vn < 0i64 { 0usize } else { vn as usize }
        let pv: i64 = parse_u64_strict(tmp, 0usize, vnu)
        if pv < 1i64 || pv > 64i64 { stderr_str("phase_webp: invalid --jobs (must be 1..64)\n"); return 1i32 }
        jobs = pv as usize
      } else if arg_eq(tmp, n, "--mode") {
        if ai + 1usize >= argc { stderr_str("phase_webp: --mode requires a value\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, tmp)
        let vnu: usize = if vn < 0i64 { 0usize } else { vn as usize }
        let pm: i32 = parse_mode_arg(tmp, vnu)
        if pm < 0i32 { stderr_str("phase_webp: unknown --mode (use auto|raw|sg|pred|color|palette|meta)\n"); return 2i32 }
        mode = pm
      } else if n > 0usize && tmp[0usize] == 45u8 {
        stderr_str("phase_webp: unknown flag\n")
        return 2i32
      } else if cmd_len == 0usize {
        if n >= 64usize { stderr_str("phase_webp: unknown command\n"); return 2i32 }
        for ci in 0usize..n { cmd[ci] = tmp[ci] }
        cmd_len = n
      } else if pos1_len == 0usize {
        if n == 0usize || n >= 4095usize { stderr_str("phase_webp: invalid input path\n"); return 1i32 }
        for ci in 0usize..n { pos1[ci] = tmp[ci] }
        pos1[n] = 0u8
        pos1_len = n
      } else if pos2_len == 0usize {
        if n == 0usize || n >= 4095usize { stderr_str("phase_webp: invalid output path\n"); return 1i32 }
        for ci in 0usize..n { pos2[ci] = tmp[ci] }
        pos2[n] = 0u8
        pos2_len = n
      } else {
        stderr_str("phase_webp: unexpected positional argument\n")
        return 2i32
      }
      ai = ai + 1usize
    }

    if want_help || cmd_len == 0usize {
      print_help(color)
      return 0i32
    }

    if arg_eq(cmd, cmd_len, "selftest") {
      if pos1_len > 0usize { stderr_str("phase_webp: selftest takes no positional arguments\n"); return 2i32 }
      return run_selftest(cl_order, dist_inv, dist_dx, dist_dy, color)
    }

    if arg_eq(cmd, cmd_len, "bench") {
      if pos1_len > 0usize { stderr_str("phase_webp: bench takes no positional arguments\n"); return 2i32 }
      return run_bench(n_images, jobs, cl_order, dist_inv, dist_dx, dist_dy, color)
    }

    if arg_eq(cmd, cmd_len, "render-png") {
      if pos1_len == 0usize || pos2_len > 0usize {
        stderr_str("phase_webp: render-png requires <out.png>\n")
        return 2i32
      }
      let plen: i64 = render_quantum_png(pos1, cl_order, dist_inv, dist_dx, dist_dy)
      if plen <= 0i64 {
        stderr_str("phase_webp: failed to write PNG\n")
        return 1i32
      }
      stdout_esc(color, "\x1b[38;2;34;211;238m")
      stdout_str("RENDER_PNG")
      stdout_esc(color, "\x1b[0m")
      stdout_str(" width=1600 height=900 png_bytes=")
      stdout_u64(plen as u64)
      stdout_str("\n")
      return 0i32
    }

    if arg_eq(cmd, cmd_len, "encode") {
      if pos1_len == 0usize || pos2_len == 0usize {
        stderr_str("phase_webp: encode requires <in.pam|in.ppm|in.tga> <out.webp>\n")
        return 2i32
      }
      let fsz_i: i64 = read_file_size(pos1)
      if fsz_i <= 0i64 { stderr_str("phase_webp: cannot read input file\n"); return 1i32 }
      let fsz: usize = fsz_i as usize
      region er {
        let mut fbuf = alloc<u8>(fsz) in er
        if !read_file_into(pos1, fbuf, fsz) { stderr_str("phase_webp: file read error\n"); return 1i32 }
        let mut px = alloc<u32>(MAX_PIXELS) in er
        let mut info = alloc<usize>(2usize) in er
        if !read_raw_image_mem(fbuf, fsz, px, info) {
          stderr_str("phase_webp: invalid PAM/PPM/TGA input image\n")
          return 1i32
        }
        let w: usize = info[0usize]
        let h: usize = info[1usize]
        let n: usize = w * h
        let mut out = alloc<u8>(n * 6usize + 65536usize) in er
        let mut mh = alloc<u32>(14usize) in er
        let mut st = alloc<u64>(4usize) in er
        let elen: i64 = webp_encode_mem(px, w, h, mode, -1i32, cl_order, dist_inv, out, mh, st)
        if elen <= 0i64 {
          stderr_str("phase_webp: encode error: "); stderr_str(err_name(elen)); stderr_str("\n")
          return 1i32
        }
        if !write_file_bytes(pos2, out, elen as usize) {
          stderr_str("phase_webp: failed to write output .webp file\n")
          return 1i32
        }
        let raw_b: u64 = (n * 4usize) as u64
        let ratio100: u64 = ((elen as u64) * 10000u64) / raw_b
        let dig: u64 = fnv1a_bytes(out, 0usize, elen as usize)
        stdout_esc(color, "\x1b[38;2;34;211;238m")
        stdout_str("ENCODE")
        stdout_esc(color, "\x1b[0m")
        stdout_str(" width="); stdout_u64(w as u64)
        stdout_str(" height="); stdout_u64(h as u64)
        stdout_str(" alpha="); stdout_u64(has_alpha_used(px, n) as u64)
        stdout_str(" raw_bytes="); stdout_u64(raw_b)
        stdout_str(" webp_bytes="); stdout_u64(elen as u64)
        stdout_str(" ratio="); stdout_fixed2(ratio100)
        stdout_str("% digest="); stdout_hex64(dig)
        stdout_str("\n")
      }
      return 0i32
    }

    if arg_eq(cmd, cmd_len, "decode") {
      if pos1_len == 0usize || pos2_len == 0usize {
        stderr_str("phase_webp: decode requires <in.webp> <out.pam|out.ppm|out.png>\n")
        return 2i32
      }
      let fsz_i: i64 = read_file_size(pos1)
      if fsz_i <= 0i64 { stderr_str("phase_webp: cannot read input .webp file\n"); return 1i32 }
      let fsz: usize = fsz_i as usize
      region dr {
        let mut fbuf = alloc<u8>(fsz) in dr
        if !read_file_into(pos1, fbuf, fsz) { stderr_str("phase_webp: file read error\n"); return 1i32 }
        let mut hdr = alloc<usize>(8usize) in dr
        let hrc: i64 = webp_parse_header(fbuf, fsz, hdr)
        if hrc < 0i64 {
          stderr_str("phase_webp: "); stderr_str(err_name(hrc)); stderr_str("\n")
          return 1i32
        }
        let w: usize = hdr[2usize]
        let h: usize = hdr[3usize]
        let mut px = alloc<u32>(w * h) in dr
        let mut dm = alloc<usize>(4usize) in dr
        let rc: i64 = webp_decode_mem(fbuf, fsz, cl_order, dist_dx, dist_dy, px, dm)
        if rc < 0i64 {
          stderr_str("phase_webp: "); stderr_str(err_name(rc)); stderr_str("\n")
          return 1i32
        }
        let mut wok: bool = false
        if ends_with_str(pos2, pos2_len, ".png") {
          wok = write_png_from_argb(pos2, px, w, h) > 0i64
        } else if ends_with_str(pos2, pos2_len, ".ppm") {
          wok = write_ppm_file(pos2, px, w, h)
        } else {
          wok = write_pam_file(pos2, px, w, h)
        }
        if !wok { stderr_str("phase_webp: failed to write decoded image\n"); return 1i32 }
        let dig: u64 = fnv1a_u32s(px, w * h)
        stdout_esc(color, "\x1b[38;2;34;211;238m")
        stdout_str("DECODE")
        stdout_esc(color, "\x1b[0m")
        stdout_str(" width="); stdout_u64(w as u64)
        stdout_str(" height="); stdout_u64(h as u64)
        stdout_str(" alpha="); stdout_u64(dm[2usize] as u64)
        stdout_str(" webp_bytes="); stdout_u64(fsz as u64)
        stdout_str(" raw_bytes="); stdout_u64((w * h * 4usize) as u64)
        stdout_str(" digest="); stdout_hex64(dig)
        stdout_str("\n")
      }
      return 0i32
    }

    if arg_eq(cmd, cmd_len, "roundtrip") {
      if pos1_len == 0usize || pos2_len > 0usize {
        stderr_str("phase_webp: roundtrip requires <in.webp|in.pam|in.ppm|in.tga>\n")
        return 2i32
      }
      let fsz_i: i64 = read_file_size(pos1)
      if fsz_i <= 0i64 { stderr_str("phase_webp: cannot read input file\n"); return 1i32 }
      let fsz: usize = fsz_i as usize
      region rr {
        let mut fbuf = alloc<u8>(fsz) in rr
        if !read_file_into(pos1, fbuf, fsz) { stderr_str("phase_webp: file read error\n"); return 1i32 }
        let is_webp: bool = fsz >= 12usize && fbuf[0usize] == 82u8 && fbuf[1usize] == 73u8 && fbuf[2usize] == 70u8 && fbuf[3usize] == 70u8
        let mut w: usize = 0usize
        let mut h: usize = 0usize
        let mut px_orig = alloc<u32>(MAX_PIXELS) in rr
        if is_webp {
          let mut hdr = alloc<usize>(8usize) in rr
          let hrc: i64 = webp_parse_header(fbuf, fsz, hdr)
          if hrc < 0i64 {
            stderr_str("phase_webp: "); stderr_str(err_name(hrc)); stderr_str("\n")
            return 1i32
          }
          w = hdr[2usize]; h = hdr[3usize]
          let mut dm = alloc<usize>(4usize) in rr
          let drc: i64 = webp_decode_mem(fbuf, fsz, cl_order, dist_dx, dist_dy, px_orig, dm)
          if drc < 0i64 {
            stderr_str("phase_webp: "); stderr_str(err_name(drc)); stderr_str("\n")
            return 1i32
          }
        } else {
          let mut info = alloc<usize>(2usize) in rr
          if !read_raw_image_mem(fbuf, fsz, px_orig, info) {
            stderr_str("phase_webp: invalid WebP/PAM/PPM/TGA input\n")
            return 1i32
          }
          w = info[0usize]; h = info[1usize]
        }
        let n: usize = w * h
        let mut enc = alloc<u8>(n * 6usize + 65536usize) in rr
        let mut mh = alloc<u32>(14usize) in rr
        let mut st = alloc<u64>(4usize) in rr
        let elen: i64 = webp_encode_mem(px_orig, w, h, mode, -1i32, cl_order, dist_inv, enc, mh, st)
        if elen <= 0i64 {
          stderr_str("phase_webp: "); stderr_str(err_name(elen)); stderr_str("\n")
          return 1i32
        }
        let mut px_dec = alloc<u32>(n) in rr
        let mut dm2 = alloc<usize>(4usize) in rr
        let drc2: i64 = webp_decode_mem(enc, elen as usize, cl_order, dist_dx, dist_dy, px_dec, dm2)
        if drc2 < 0i64 {
          stderr_str("phase_webp: "); stderr_str(err_name(drc2)); stderr_str("\n")
          return 1i32
        }
        if !pixels_equal(px_orig, px_dec, n) {
          stderr_str("phase_webp: roundtrip pixel mismatch\n")
          return 1i32
        }
        let raw_b: u64 = (n * 4usize) as u64
        let ratio100: u64 = ((elen as u64) * 10000u64) / raw_b
        stdout_esc(color, "\x1b[38;2;34;211;238m")
        stdout_str("ROUNDTRIP")
        stdout_esc(color, "\x1b[0m")
        stdout_str(" width="); stdout_u64(w as u64)
        stdout_str(" height="); stdout_u64(h as u64)
        stdout_str(" raw_bytes="); stdout_u64(raw_b)
        stdout_str(" webp_bytes="); stdout_u64(elen as u64)
        stdout_str(" ratio="); stdout_fixed2(ratio100)
        stdout_str("% px_digest="); stdout_hex64(fnv1a_u32s(px_dec, n))
        stdout_str(" webp_digest="); stdout_hex64(fnv1a_bytes(enc, 0usize, elen as usize))
        stdout_str("\n")
      }
      return 0i32
    }

    stderr_str("phase_webp: unknown command\n")
    return 2i32
  }
}
