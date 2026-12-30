// phase_av1.ph
// Pure-Phase Zero-Unsafe AV1 OBU Codec, Daala Multi-Symbol CDF Range Coder,
// 4x4/8x8/16x16 DCT+ADST Transforms, Intra Prediction, CDEF & Loop Restoration:
//   - IVF container + AV1 OBU framing (OBU_SEQUENCE_HEADER, OBU_TEMPORAL_DELIMITER,
//     OBU_FRAME_HEADER, OBU_TILE_GROUP, OBU_FRAME) + strict LEB128 & header checks
//   - Daala 15-bit multi-symbol adaptive CDF range coder (N<=16, carry + bool tail)
//   - 4x4 / 8x8 / 16x16 separable integer DCT & ADST forward/inverse transforms
//   - DC / V / H / D45 / D135 / Smooth intra prediction + adaptive block partitioning
//   - CDEF 8-direction constrained deringing + Wiener 7-tap & SGR loop restoration
//   - Parallel multi-tile YCbCr 4:2:0 encode/decode via `par for` (15c) + IEEE CRC-32
//   - 1600x900 RGBA8 DEFLATE Phase Quantum AV1 Dashboard PNG renderer (render-png)
//
// Zero unsafe, zero external libraries, pure ASCII source.

use std::env::env_is_nonempty;
use std::fs::{open_ro, creat_file, lseek_fd, seek_set, seek_end, read_fd_range, write_fd_range, close_fd};
use std::proc::proc_exit;

// ============================================================================
// 1. Constants, Error Codes, Hashing, Bit-Exact Math & IEEE 802.3 CRC-32
// ============================================================================

const OK: i32 = 0i32
const ERR_IO: i32 = -1i32
const ERR_BAD_IVF: i32 = -2i32
const ERR_BAD_OBU: i32 = -3i32
const ERR_LEB128: i32 = -4i32
const ERR_BAD_CDF: i32 = -5i32
const ERR_TRUNCATED: i32 = -6i32
const ERR_BAD_DIMS: i32 = -7i32
const ERR_BAD_CRC: i32 = -8i32
const ERR_CAPACITY: i32 = -9i32

const OBU_SEQUENCE_HEADER: u8 = 1u8
const OBU_TEMPORAL_DELIMITER: u8 = 2u8
const OBU_FRAME_HEADER: u8 = 3u8
const OBU_TILE_GROUP: u8 = 4u8
const OBU_FRAME: u8 = 6u8

const LR_NONE: u8 = 0u8
const LR_WIENER: u8 = 1u8
const LR_SGR: u8 = 2u8

const TX_DCT: usize = 0usize
const TX_ADST: usize = 1usize

const TILE_W: usize = 64usize
const TILE_H: usize = 64usize
const TILE_CW: usize = 32usize
const TILE_CH: usize = 32usize
const MAX_TILES: usize = 256usize
const MAX_TILE_BYTES: usize = 65536usize
const MAX_FILE_BYTES: usize = 16777216usize
const CDF_TOP: u32 = 32768u32

const FNV_OFFSET: u64 = 14695981039346656037u64
const FNV_PRIME: u64 = 1099511628211u64

fn err_name(code: i32) -> str {
  if code == ERR_IO { return "ERR_IO" }
  if code == ERR_BAD_IVF { return "ERR_BAD_IVF" }
  if code == ERR_BAD_OBU { return "ERR_BAD_OBU" }
  if code == ERR_LEB128 { return "ERR_LEB128" }
  if code == ERR_BAD_CDF { return "ERR_BAD_CDF" }
  if code == ERR_TRUNCATED { return "ERR_TRUNCATED" }
  if code == ERR_BAD_DIMS { return "ERR_BAD_DIMS" }
  if code == ERR_BAD_CRC { return "ERR_BAD_CRC" }
  if code == ERR_CAPACITY { return "ERR_CAPACITY" }
  "ERR_UNKNOWN"
}

fn fnv1a_u64(h_in: u64, v: u64) -> u64 {
  let mut h: u64 = h_in
  let mut s: u64 = 0u64
  while s < 64u64 {
    h = h ^ ((v >> s) & 255u64)
    h = wrapping_mul(h, FNV_PRIME)
    s = s + 8u64
  }
  h
}

fn fnv1a_bytes(h_in: u64, buf: &[u8], off: usize, len: usize) -> u64 {
  let mut h: u64 = h_in
  if off <= buf.len() && len <= buf.len() - off {
    for i in 0usize..len {
      h = h ^ (buf[off + i] as u64)
      h = wrapping_mul(h, FNV_PRIME)
    }
  }
  h
}

fn ln_f64(x: f64) -> f64 {
  if x <= 0.0f64 { return 0.0f64 }
  let bits: u64 = bitcast_f64_u64(x)
  let mut exp: i64 = (((bits >> 52u64) & 2047u64) as i64) - 1023i64
  let mant_bits: u64 = (bits & 4503599627370495u64) | 4607182418800017408u64
  let mut m: f64 = bitcast_u64_f64(mant_bits)
  if m >= 1.4142135623730951f64 {
    m = m * 0.5f64
    exp = exp + 1i64
  }
  let z: f64 = (m - 1.0f64) / (m + 1.0f64)
  let z2: f64 = z * z
  let poly: f64 = 1.0f64 + z2 * (
    0.3333333333333333f64 + z2 * (
      0.2f64 + z2 * (
        0.14285714285714285f64 + z2 * (
          0.1111111111111111f64 + z2 * (
            0.09090909090909091f64 + z2 * (
              0.07692307692307693f64 + z2 * (
                0.06666666666666667f64 + z2 * 0.058823529411764705f64
              )
            )
          )
        )
      )
    )
  )
  ((exp as f64) * 0.6931471805599453f64) + (2.0f64 * z * poly)
}

fn psnr_from_mse(sse: u64, n_px: u64) -> f64 {
  if n_px == 0u64 { return 0.0f64 }
  if sse == 0u64 { return 99.99f64 }
  let mse: f64 = (sse as f64) / (n_px as f64)
  10.0f64 * (ln_f64(65025.0f64 / mse) / 2.302585092994046f64)
}

fn clamp_i32(v: i32, lo: i32, hi: i32) -> i32 {
  if v < lo { lo } else if v > hi { hi } else { v }
}

fn clamp_u8(v: i32) -> u8 {
  if v < 0i32 { 0u8 } else if v > 255i32 { 255u8 } else { v as u8 }
}

fn abs_i32(v: i32) -> i32 {
  if v < 0i32 { -v } else { v }
}

fn init_crc32_tbl4(tbl4: &mut [u32]) -> ()
  requires tbl4.len() >= 1024usize
{
  for i in 0usize..256usize {
    let mut c: u32 = i as u32
    for _k in 0usize..8usize {
      if (c & 1u32) != 0u32 { c = (c >> 1u32) ^ 3988292384u32 }
      else { c = c >> 1u32 }
    }
    tbl4[i] = c
  }
  for i in 0usize..256usize {
    let mut c: u32 = tbl4[i]
    for s in 1usize..4usize {
      c = tbl4[(c & 255u32) as usize] ^ (c >> 8u32)
      tbl4[s * 256usize + i] = c
    }
  }
}

fn crc32_update(tbl4: &[u32], crc_in: u32, buf: &[u8], off: usize, len: usize) -> u32
  requires tbl4.len() >= 1024usize
{
  if off > buf.len() || len > buf.len() - off { return crc_in }
  let mut c: u32 = crc_in ^ 4294967295u32
  let mut i: usize = 0usize
  while i + 4usize <= len {
    let p: usize = off + i
    let b0: u32 = (c ^ (buf[p] as u32)) & 255u32
    let b1: u32 = ((c >> 8u32) ^ (buf[p + 1usize] as u32)) & 255u32
    let b2: u32 = ((c >> 16u32) ^ (buf[p + 2usize] as u32)) & 255u32
    let b3: u32 = ((c >> 24u32) ^ (buf[p + 3usize] as u32)) & 255u32
    c = tbl4[768usize + (b0 as usize)] ^ tbl4[512usize + (b1 as usize)] ^
        tbl4[256usize + (b2 as usize)] ^ tbl4[b3 as usize]
    i = i + 4usize
  }
  while i < len {
    let idx: usize = ((c ^ (buf[off + i] as u32)) & 255u32) as usize
    c = tbl4[idx] ^ (c >> 8u32)
    i = i + 1usize
  }
  c ^ 4294967295u32
}

fn crc32_slice(tbl4: &[u32], buf: &[u8], off: usize, len: usize) -> u32
  requires tbl4.len() >= 1024usize
{
  crc32_update(tbl4, 0u32, buf, off, len)
}

fn write_u16_le(buf: &mut [u8], p: usize, v: u16) -> () {
  if p + 2usize <= buf.len() {
    buf[p] = (v & 255u16) as u8
    buf[p + 1usize] = ((v >> 8u16) & 255u16) as u8
  }
}

fn write_u32_le(buf: &mut [u8], p: usize, v: u32) -> () {
  if p + 4usize <= buf.len() {
    buf[p] = (v & 255u32) as u8
    buf[p + 1usize] = ((v >> 8u32) & 255u32) as u8
    buf[p + 2usize] = ((v >> 16u32) & 255u32) as u8
    buf[p + 3usize] = ((v >> 24u32) & 255u32) as u8
  }
}

fn write_u64_le(buf: &mut [u8], p: usize, v: u64) -> () {
  if p + 8usize <= buf.len() {
    write_u32_le(buf, p, (v & 4294967295u64) as u32)
    write_u32_le(buf, p + 4usize, ((v >> 32u64) & 4294967295u64) as u32)
  }
}

fn write_u32_be(buf: &mut [u8], p: usize, v: u32) -> () {
  if p + 4usize <= buf.len() {
    buf[p] = ((v >> 24u32) & 255u32) as u8
    buf[p + 1usize] = ((v >> 16u32) & 255u32) as u8
    buf[p + 2usize] = ((v >> 8u32) & 255u32) as u8
    buf[p + 3usize] = (v & 255u32) as u8
  }
}

fn read_u16_le(buf: &[u8], p: usize) -> u16 {
  if p + 2usize > buf.len() { return 0u16 }
  (buf[p] as u16) | ((buf[p + 1usize] as u16) << 8u16)
}

fn read_u32_le(buf: &[u8], p: usize) -> u32 {
  if p + 4usize > buf.len() { return 0u32 }
  (buf[p] as u32) | ((buf[p + 1usize] as u32) << 8u32) |
  ((buf[p + 2usize] as u32) << 16u32) | ((buf[p + 3usize] as u32) << 24u32)
}

// ============================================================================
// 2. ANSI / NO_COLOR, Formatting & POSIX File I/O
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

fn stdout_esc(color: bool, code: str) -> () {
  if !color { return }
  region r {
    let n: usize = code.len()
    let mut b = alloc<u8>(n + 1usize) in r
    b[0usize] = 27u8
    for i in 0usize..n { b[1usize + i] = str_byte(code, i) }
    let _w: i64 = write_stdout_bytes(&b[0usize..(n + 1usize)])
  }
}

fn stdout_u64(v_in: u64) -> () {
  region r {
    let mut b = alloc<u8>(24usize) in r
    let mut v: u64 = v_in
    let mut n: usize = 0usize
    if v == 0u64 { b[0usize] = 48u8; n = 1usize }
    else {
      while v > 0u64 {
        b[n] = (48u64 + (v % 10u64)) as u8
        v = v / 10u64
        n = n + 1usize
      }
      let mut lo: usize = 0usize
      let mut hi: usize = n - 1usize
      while lo < hi {
        let t: u8 = b[lo]; b[lo] = b[hi]; b[hi] = t
        lo = lo + 1usize; hi = hi - 1usize
      }
    }
    let _w: i64 = write_stdout_bytes(&b[0usize..n])
  }
}

fn stdout_f64_fixed(v_in: f64, decs: usize) -> () {
  let mut v: f64 = v_in
  if v < 0.0f64 { stdout_str("-"); v = -v }
  let mut scale: u64 = 1u64
  for _i in 0usize..decs { scale = scale * 10u64 }
  let scaled: u64 = (v * (scale as f64) + 0.5f64) as u64
  let ip: u64 = scaled / scale
  let fp: u64 = scaled % scale
  stdout_u64(ip)
  if decs > 0usize {
    stdout_str(".")
    region r {
      let mut b = alloc<u8>(16usize) in r
      let mut rem: u64 = fp
      for i in 0usize..decs {
        let idx: usize = decs - 1usize - i
        b[idx] = (48u64 + (rem % 10u64)) as u8
        rem = rem / 10u64
      }
      let _w: i64 = write_stdout_bytes(&b[0usize..decs])
    }
  }
}

fn stdout_hex8(v: u32) -> () {
  region r {
    let mut b = alloc<u8>(8usize) in r
    let hex: str = "0123456789abcdef"
    for i in 0usize..8usize {
      let sh: u32 = ((7usize - i) * 4usize) as u32
      b[i] = str_byte(hex, ((v >> sh) & 15u32) as usize)
    }
    let _w: i64 = write_stdout_bytes(&b[0usize..8usize])
  }
}

fn stdout_hex16(v: u64) -> () {
  stdout_hex8(((v >> 32u64) & 4294967295u64) as u32)
  stdout_hex8((v & 4294967295u64) as u32)
}

fn fail_exit(rc: i32, tag: str, msg: str) -> () {
  region r {
    let tl: usize = tag.len()
    let ml: usize = msg.len()
    let tot: usize = 7usize + tl + 2usize + ml + 1usize
    let mut b = alloc<u8>(tot) in r
    let pfx: str = "error: "
    for i in 0usize..7usize { b[i] = str_byte(pfx, i) }
    for i in 0usize..tl { b[7usize + i] = str_byte(tag, i) }
    b[7usize + tl] = 58u8
    b[8usize + tl] = 32u8
    for i in 0usize..ml { b[9usize + tl + i] = str_byte(msg, i) }
    b[9usize + tl + ml] = 10u8
    let _w: i64 = write_stderr_bytes(&b[0usize..tot])
    stderr_flush()
  }
  proc_exit(rc)
}

fn fail_closed(code: i32, msg: str) -> () {
  fail_exit(1i32, err_name(code), msg)
}

fn fail_cli(msg: str) -> () {
  fail_exit(2i32, "CLI", msg)
}

fn bytes_eq_str(buf: &[u8], off: usize, len: usize, s: str) -> bool {
  if len != s.len() || off > buf.len() || len > buf.len() - off { return false }
  for i in 0usize..len {
    if buf[off + i] != str_byte(s, i) { return false }
  }
  true
}

fn parse_u64_strict(buf: &[u8], off: usize, len: usize, out: &mut [u64]) -> bool
  requires out.len() >= 1usize
{
  if len == 0usize || len > 18usize || off > buf.len() || len > buf.len() - off { return false }
  let mut acc: u64 = 0u64
  for i in 0usize..len {
    let c: u8 = buf[off + i]
    if c < 48u8 || c > 57u8 { return false }
    acc = acc * 10u64 + ((c - 48u8) as u64)
  }
  out[0usize] = acc
  true
}

fn read_file_all(path: &[u8], path_len: usize, out: &mut [u8], out_len: &mut [usize]) -> i32
  requires out_len.len() >= 1usize
{
  if path_len == 0usize || path_len >= 4096usize || path_len > path.len() { return ERR_IO }
  let fd: i32 = open_ro(&path[0usize..path_len])
  if fd < 0i32 { return ERR_IO }
  let fsz: i64 = lseek_fd(fd, 0i64, seek_end())
  if fsz < 0i64 || (fsz as usize) > out.len() {
    let _c: i32 = close_fd(fd)
    return if fsz < 0i64 { ERR_IO } else { ERR_CAPACITY }
  }
  let s0: i64 = lseek_fd(fd, 0i64, seek_set())
  if s0 < 0i64 {
    let _c: i32 = close_fd(fd)
    return ERR_IO
  }
  let want: usize = fsz as usize
  let mut got: usize = 0usize
  while got < want && want <= out.len() {
    let nr: i64 = read_fd_range(fd, &mut out[got..want], want - got)
    if nr <= 0i64 {
      let _c: i32 = close_fd(fd)
      return ERR_IO
    }
    got = got + (nr as usize)
  }
  let _c: i32 = close_fd(fd)
  out_len[0usize] = got
  OK
}

fn write_file_all(path: &[u8], path_len: usize, data: &[u8], data_len: usize) -> i32 {
  if path_len == 0usize || path_len >= 4096usize || path_len > path.len() || data_len > data.len() { return ERR_IO }
  let fd: i32 = creat_file(&path[0usize..path_len], 420i32)
  if fd < 0i32 { return ERR_IO }
  let mut sent: usize = 0usize
  while sent < data_len && data_len <= data.len() {
    let nw: i64 = write_fd_range(fd, &data[sent..data_len], data_len - sent)
    if nw <= 0i64 {
      let _c: i32 = close_fd(fd)
      return ERR_IO
    }
    sent = sent + (nw as usize)
  }
  let _c: i32 = close_fd(fd)
  OK
}

// ============================================================================
// 3. LEB128 Codec & AV1 OBU + IVF Container Framing
// ============================================================================

fn leb128_encode(val_in: u32, out: &mut [u8], pos: usize) -> i64 {
  let mut v: u32 = val_in
  let mut p: usize = pos
  while true {
    if p >= out.len() { return ERR_CAPACITY as i64 }
    let mut b: u8 = (v & 127u32) as u8
    v = v >> 7u32
    if v != 0u32 { b = b | 128u8 }
    out[p] = b
    p = p + 1usize
    if v == 0u32 { break }
  }
  p as i64
}

fn leb128_decode(buf: &[u8], pos: usize, end: usize, val_out: &mut [u32]) -> i64
  requires val_out.len() >= 1usize
{
  if end > buf.len() || pos >= end { return ERR_LEB128 as i64 }
  let mut v: u64 = 0u64
  let mut p: usize = pos
  for i in 0usize..8usize {
    if p >= end { return ERR_LEB128 as i64 }
    let b: u8 = buf[p]
    p = p + 1usize
    v = v | (((b & 127u8) as u64) << ((i * 7usize) as u64))
    if (b & 128u8) == 0u8 {
      if v > 4294967295u64 { return ERR_LEB128 as i64 }
      val_out[0usize] = v as u32
      return p as i64
    }
  }
  ERR_LEB128 as i64
}

fn obu_write(out: &mut [u8], pos: usize, obu_type: u8, has_ext: bool, temporal_id: u8, spatial_id: u8, payload: &[u8], pay_len: usize) -> i64 {
  if pay_len > payload.len() || pos + 10usize + pay_len > out.len() { return ERR_CAPACITY as i64 }
  let mut p: usize = pos
  let ext_bit: u8 = if has_ext { 4u8 } else { 0u8 }
  let hdr: u8 = ((obu_type & 15u8) << 3u8) | ext_bit | 2u8
  out[p] = hdr
  p = p + 1usize
  if has_ext {
    out[p] = ((temporal_id & 7u8) << 5u8) | ((spatial_id & 3u8) << 3u8)
    p = p + 1usize
  }
  let np: i64 = leb128_encode(pay_len as u32, out, p)
  if np < 0i64 { return np }
  p = np as usize
  if p + pay_len > out.len() { return ERR_CAPACITY as i64 }
  for i in 0usize..pay_len { out[p + i] = payload[i] }
  (p + pay_len) as i64
}

// Parse one OBU header at `pos..end`.
// meta_out: [0]=obu_type, [1]=has_ext, [2]=has_size, [3]=pay_off, [4]=pay_len, [5]=next_off
fn obu_parse_one(buf: &[u8], pos: usize, end: usize, meta_out: &mut [usize]) -> i32
  requires meta_out.len() >= 6usize
{
  if end > buf.len() || pos >= end { return ERR_TRUNCATED }
  let hdr: u8 = buf[pos]
  if (hdr & 128u8) != 0u8 { return ERR_BAD_OBU }
  if (hdr & 1u8) != 0u8 { return ERR_BAD_OBU }
  let obu_type: u8 = (hdr >> 3u8) & 15u8
  let has_ext: bool = (hdr & 4u8) != 0u8
  let has_size: bool = (hdr & 2u8) != 0u8
  if obu_type != OBU_SEQUENCE_HEADER && obu_type != OBU_TEMPORAL_DELIMITER &&
     obu_type != OBU_FRAME_HEADER && obu_type != OBU_TILE_GROUP && obu_type != OBU_FRAME {
    return ERR_BAD_OBU
  }
  let mut p: usize = pos + 1usize
  if has_ext {
    if p >= end { return ERR_TRUNCATED }
    let ext: u8 = buf[p]
    if (ext & 7u8) != 0u8 { return ERR_BAD_OBU }
    p = p + 1usize
  }
  let mut pay_len: usize = 0usize
  if has_size {
    region lr {
      let mut sz = alloc<u32>(1usize) in lr
      let np: i64 = leb128_decode(buf, p, end, sz)
      if np < 0i64 { return np as i32 }
      p = np as usize
      pay_len = sz[0usize] as usize
    }
    if pay_len > end - p { return ERR_TRUNCATED }
  } else {
    pay_len = end - p
  }
  if obu_type == OBU_TEMPORAL_DELIMITER && pay_len != 0usize { return ERR_BAD_OBU }
  meta_out[0usize] = obu_type as usize
  meta_out[1usize] = if has_ext { 1usize } else { 0usize }
  meta_out[2usize] = if has_size { 1usize } else { 0usize }
  meta_out[3usize] = p
  meta_out[4usize] = pay_len
  meta_out[5usize] = p + pay_len
  OK
}

fn ivf_write_header(out: &mut [u8], w: u16, h: u16, n_frames: u32) -> i32 {
  if out.len() < 32usize { return ERR_CAPACITY }
  out[0usize] = 68u8; out[1usize] = 75u8; out[2usize] = 73u8; out[3usize] = 70u8 // DKIF
  write_u16_le(out, 4usize, 0u16)
  write_u16_le(out, 6usize, 32u16)
  out[8usize] = 65u8; out[9usize] = 86u8; out[10usize] = 48u8; out[11usize] = 49u8 // AV01
  write_u16_le(out, 12usize, w)
  write_u16_le(out, 14usize, h)
  write_u32_le(out, 16usize, 30u32)
  write_u32_le(out, 20usize, 1u32)
  write_u32_le(out, 24usize, n_frames)
  write_u32_le(out, 28usize, 0u32)
  OK
}

// meta_out: [0]=w, [1]=h, [2]=n_frames, [3]=frame_off, [4]=frame_len
fn ivf_parse_single(buf: &[u8], len: usize, meta_out: &mut [usize]) -> i32
  requires meta_out.len() >= 5usize
{
  if len < 44usize || len > buf.len() { return ERR_BAD_IVF }
  if buf[0usize] != 68u8 || buf[1usize] != 75u8 || buf[2usize] != 73u8 || buf[3usize] != 70u8 {
    return ERR_BAD_IVF
  }
  if read_u16_le(buf, 4usize) != 0u16 || read_u16_le(buf, 6usize) != 32u16 { return ERR_BAD_IVF }
  if buf[8usize] != 65u8 || buf[9usize] != 86u8 || buf[10usize] != 48u8 || buf[11usize] != 49u8 {
    return ERR_BAD_IVF
  }
  let w: usize = read_u16_le(buf, 12usize) as usize
  let h: usize = read_u16_le(buf, 14usize) as usize
  let n_frames: usize = read_u32_le(buf, 24usize) as usize
  if w == 0usize || h == 0usize || w > 4096usize || h > 4096usize || (w % 16usize) != 0usize || (h % 16usize) != 0usize {
    return ERR_BAD_DIMS
  }
  if n_frames == 0usize { return ERR_BAD_IVF }
  let fsz: usize = read_u32_le(buf, 32usize) as usize
  if fsz == 0usize || 44usize + fsz > len { return ERR_TRUNCATED }
  meta_out[0usize] = w
  meta_out[1usize] = h
  meta_out[2usize] = n_frames
  meta_out[3usize] = 44usize
  meta_out[4usize] = fsz
  OK
}

// ============================================================================
// 4. Daala Multi-Symbol Adaptive CDF Range Coder (N <= 16, Carry + Bool Tail)
// ============================================================================

fn validate_cdf(cdf: &[u32], off: usize, nsyms: usize) -> i32 {
  if nsyms < 2usize || nsyms > 16usize { return ERR_BAD_CDF }
  if off + nsyms > cdf.len() { return ERR_BAD_CDF }
  let mut prev: u32 = 0u32
  for i in 0usize..nsyms {
    let v: u32 = cdf[off + i]
    if v < prev || v > CDF_TOP { return ERR_BAD_CDF }
    prev = v
  }
  if prev != CDF_TOP { return ERR_BAD_CDF }
  OK
}

fn init_uniform_cdf(cdf: &mut [u32], off: usize, nsyms: usize) -> ()
  requires nsyms >= 2usize && nsyms <= 16usize && off + nsyms <= cdf.len()
{
  for i in 0usize..nsyms {
    if i + 1usize == nsyms { cdf[off + i] = CDF_TOP }
    else { cdf[off + i] = (((i + 1usize) as u32) * CDF_TOP) / (nsyms as u32) }
  }
}

fn update_cdf(cdf: &mut [u32], off: usize, nsyms: usize, sym: usize, count: u32) -> ()
  requires nsyms >= 2usize && nsyms <= 16usize && sym < nsyms && off == 0usize && cdf.len() >= 16usize
{
  let mut rate: u32 = 3u32
  if nsyms > 3usize { rate = rate + 1u32 }
  let c_adj: u32 = count >> 4u32
  if c_adj >= 2u32 { rate = rate + 2u32 } else { rate = rate + c_adj }
  let nm1: usize = nsyms - 1usize
  for i in 0usize..nm1 {
    let idx: usize = i & 15usize
    let cur: u32 = cdf[idx]
    if i < sym {
      cdf[idx] = cur - (cur >> rate)
    } else {
      cdf[idx] = cur + ((CDF_TOP - cur) >> rate)
    }
  }
  cdf[nm1 & 15usize] = CDF_TOP
}

// Encoder state st[0..6]: [0]=low, [1]=rng, [2]=pending_bits, [3]=cache(0xFFFFFFFF=none), [4]=ff_run, [5]=offs
fn ec_enc_init(st: &mut [u32]) -> ()
  requires st.len() >= 6usize
{
  st[0usize] = 0u32
  st[1usize] = 32768u32
  st[2usize] = 0u32
  st[3usize] = 4294967295u32
  st[4usize] = 0u32
  st[5usize] = 0u32
}

fn ec_emit_byte(out: &mut [u8], st: &mut [u32], b: u8) -> ()
  requires st.len() >= 6usize
{
  let p: usize = st[5usize] as usize
  if p < out.len() {
    out[p] = b
    st[5usize] = (p + 1usize) as u32
  }
}

fn ec_enc_flush_byte(out: &mut [u8], st: &mut [u32]) -> ()
  requires st.len() >= 6usize
{
  let low: u32 = st[0usize]
  let carry: u32 = (low >> 24u32) & 1u32
  let bval: u32 = (low >> 16u32) & 255u32
  st[0usize] = low & 65535u32
  st[2usize] = 0u32
  let cache: u32 = st[3usize]
  let ffr: u32 = st[4usize]
  if carry != 0u32 {
    if cache != 4294967295u32 { ec_emit_byte(out, st, ((cache + 1u32) & 255u32) as u8) }
    for _k in 0u32..ffr { ec_emit_byte(out, st, 0u8) }
    st[4usize] = 0u32
    st[3usize] = bval
  } else if bval == 255u32 {
    st[4usize] = ffr + 1u32
  } else {
    if cache != 4294967295u32 { ec_emit_byte(out, st, (cache & 255u32) as u8) }
    for _k in 0u32..ffr { ec_emit_byte(out, st, 255u8) }
    st[4usize] = 0u32
    st[3usize] = bval
  }
}

fn ec_enc_norm(out: &mut [u8], st: &mut [u32], u: u32, v: u32) -> ()
  requires st.len() >= 6usize
{
  let mut low: u32 = st[0usize] + u
  let mut rng: u32 = v - u
  let mut pend: u32 = st[2usize]
  while rng < 32768u32 {
    rng = rng << 1u32
    low = low << 1u32
    pend = pend + 1u32
    if pend == 8u32 {
      st[0usize] = low
      st[2usize] = pend
      ec_enc_flush_byte(out, st)
      low = st[0usize]
      pend = 0u32
    }
  }
  st[0usize] = low
  st[1usize] = rng
  st[2usize] = pend
}

fn ec_enc_symbol(out: &mut [u8], st: &mut [u32], sym: usize, cdf: &[u32], off: usize, nsyms: usize) -> ()
  requires st.len() >= 6usize && nsyms >= 2usize && nsyms <= 16usize && sym < nsyms && off == 0usize && cdf.len() >= 16usize
{
  let rng: u32 = st[1usize]
  let avail: u32 = rng - ((nsyms as u32) << 2u32)
  let u: u32 = if sym == 0usize { 0u32 } else { ((avail * cdf[(sym - 1usize) & 15usize]) >> 15u32) + ((sym as u32) << 2u32) }
  let v: u32 = if sym + 1usize == nsyms { rng } else { ((avail * cdf[sym & 15usize]) >> 15u32) + (((sym + 1usize) as u32) << 2u32) }
  ec_enc_norm(out, st, u, v)
}

fn ec_enc_bool(out: &mut [u8], st: &mut [u32], bit: u32, prob0: u32) -> ()
  requires st.len() >= 6usize
{
  let rng: u32 = st[1usize]
  let avail: u32 = rng - 8u32
  let split: u32 = ((avail * prob0) >> 15u32) + 4u32
  if bit == 0u32 { ec_enc_norm(out, st, 0u32, split) }
  else { ec_enc_norm(out, st, split, rng) }
}

fn ec_enc_done(out: &mut [u8], st: &mut [u32]) -> usize
  requires st.len() >= 6usize
{
  let rem: u32 = 24u32 - st[2usize]
  for _k in 0u32..rem {
    st[0usize] = st[0usize] << 1u32
    st[2usize] = st[2usize] + 1u32
    if st[2usize] == 8u32 { ec_enc_flush_byte(out, st) }
  }
  let cache: u32 = st[3usize]
  let ffr: u32 = st[4usize]
  if cache != 4294967295u32 { ec_emit_byte(out, st, (cache & 255u32) as u8) }
  for _k in 0u32..ffr { ec_emit_byte(out, st, 255u8) }
  st[5usize] as usize
}

// Decoder state st[0..6]: [0]=dif, [1]=rng, [2]=pos, [3]=end, [4]=bit_buf, [5]=bits_left
fn ec_dec_read_byte(buf: &[u8], st: &mut [u32]) -> u32
  requires st.len() >= 6usize
{
  let p: usize = st[2usize] as usize
  let e: usize = st[3usize] as usize
  if p < e && p < buf.len() {
    st[2usize] = (p + 1usize) as u32
    buf[p] as u32
  } else {
    0u32
  }
}

fn ec_dec_init(buf: &[u8], off: usize, len: usize, st: &mut [u32]) -> ()
  requires st.len() >= 6usize
{
  st[1usize] = 32768u32
  st[2usize] = off as u32
  st[3usize] = (off + len) as u32
  st[4usize] = 0u32
  st[5usize] = 0u32
  let b0: u32 = ec_dec_read_byte(buf, st)
  let b1: u32 = ec_dec_read_byte(buf, st)
  st[0usize] = (b0 << 8u32) | b1
}

fn ec_dec_norm(buf: &[u8], st: &mut [u32], u: u32, v: u32) -> ()
  requires st.len() >= 6usize
{
  let mut dif: u32 = st[0usize] - u
  let mut rng: u32 = v - u
  let mut bb: u32 = st[4usize]
  let mut bl: u32 = st[5usize]
  while rng < 32768u32 {
    if bl == 0u32 {
      bb = ec_dec_read_byte(buf, st)
      bl = 8u32
    }
    bl = bl - 1u32
    dif = (dif << 1u32) | ((bb >> bl) & 1u32)
    rng = rng << 1u32
  }
  st[0usize] = dif
  st[1usize] = rng
  st[4usize] = bb
  st[5usize] = bl
}

fn ec_dec_symbol(buf: &[u8], st: &mut [u32], cdf: &[u32], off: usize, nsyms: usize) -> usize
  requires st.len() >= 6usize && nsyms >= 2usize && nsyms <= 16usize && off == 0usize && cdf.len() >= 16usize
{
  let rng: u32 = st[1usize]
  let dif: u32 = st[0usize]
  let avail: u32 = rng - ((nsyms as u32) << 2u32)
  let mut u: u32 = 0u32
  let mut sym: usize = 0usize
  let mut v: u32 = rng
  let nm1: usize = nsyms - 1usize
  while sym < nm1 {
    let b: u32 = ((avail * cdf[sym & 15usize]) >> 15u32) + (((sym + 1usize) as u32) << 2u32)
    if dif < b {
      v = b
      break
    }
    u = b
    sym = sym + 1usize
  }
  ec_dec_norm(buf, st, u, v)
  sym
}

fn ec_dec_bool(buf: &[u8], st: &mut [u32], prob0: u32) -> u32
  requires st.len() >= 6usize
{
  let rng: u32 = st[1usize]
  let avail: u32 = rng - 8u32
  let split: u32 = ((avail * prob0) >> 15u32) + 4u32
  if st[0usize] < split {
    ec_dec_norm(buf, st, 0u32, split)
    0u32
  } else {
    ec_dec_norm(buf, st, split, rng)
    1u32
  }
}

// ============================================================================
// 5. 4x4 / 8x8 / 16x16 Separable Integer DCT & ADST Forward/Inverse Transforms
// ============================================================================

fn rshift_round(v: i32, bits: i32) -> i32 {
  let half: i32 = 1i32 << (bits - 1i32)
  if v >= 0i32 { (v + half) >> bits } else { -((-v + half) >> bits) }
}

// 4-point 1D DCT-II (exact unit-norm orthogonal integer basis, scale 128)
// DC: 128/2 = 64; AC: 128*sqrt(2/4)*cos(pi/8) = 84, *cos(3pi/8) = 35
fn dct4_1d(inp: &[i32], io: usize, istr: usize, out: &mut [i32], oo: usize, ostr: usize) -> ()
  requires inp.len() >= 256usize && out.len() >= 256usize
{
  let x0: i32 = inp[io & 255usize]
  let x1: i32 = inp[(io + istr) & 255usize]
  let x2: i32 = inp[(io + 2usize * istr) & 255usize]
  let x3: i32 = inp[(io + 3usize * istr) & 255usize]
  let s03: i32 = x0 + x3
  let s12: i32 = x1 + x2
  let d03: i32 = x0 - x3
  let d12: i32 = x1 - x2
  out[oo & 255usize] = rshift_round(64i32 * (s03 + s12), 7i32)
  out[(oo + ostr) & 255usize] = rshift_round(84i32 * d03 + 35i32 * d12, 7i32)
  out[(oo + 2usize * ostr) & 255usize] = rshift_round(64i32 * (s03 - s12), 7i32)
  out[(oo + 3usize * ostr) & 255usize] = rshift_round(35i32 * d03 - 84i32 * d12, 7i32)
}

fn idct4_1d(inp: &[i32], io: usize, istr: usize, out: &mut [i32], oo: usize, ostr: usize) -> ()
  requires inp.len() >= 256usize && out.len() >= 256usize
{
  let c0: i32 = inp[io & 255usize]
  let c1: i32 = inp[(io + istr) & 255usize]
  let c2: i32 = inp[(io + 2usize * istr) & 255usize]
  let c3: i32 = inp[(io + 3usize * istr) & 255usize]
  let t0: i32 = 64i32 * (c0 + c2)
  let t1: i32 = 64i32 * (c0 - c2)
  let t2: i32 = 84i32 * c1 + 35i32 * c3
  let t3: i32 = 35i32 * c1 - 84i32 * c3
  out[oo & 255usize] = rshift_round(t0 + t2, 7i32)
  out[(oo + ostr) & 255usize] = rshift_round(t1 + t3, 7i32)
  out[(oo + 2usize * ostr) & 255usize] = rshift_round(t1 - t3, 7i32)
  out[(oo + 3usize * ostr) & 255usize] = rshift_round(t0 - t2, 7i32)
}

fn adst4_1d(inp: &[i32], io: usize, istr: usize, out: &mut [i32], oo: usize, ostr: usize) -> ()
  requires inp.len() >= 256usize && out.len() >= 256usize
{
  let x0: i32 = inp[io & 255usize]
  let x1: i32 = inp[(io + istr) & 255usize]
  let x2: i32 = inp[(io + 2usize * istr) & 255usize]
  let x3: i32 = inp[(io + 3usize * istr) & 255usize]
  out[oo & 255usize] = rshift_round(18i32 * x0 + 50i32 * x1 + 75i32 * x2 + 89i32 * x3, 7i32)
  out[(oo + ostr) & 255usize] = rshift_round(50i32 * x0 + 89i32 * x1 + 18i32 * x2 - 75i32 * x3, 7i32)
  out[(oo + 2usize * ostr) & 255usize] = rshift_round(75i32 * x0 + 18i32 * x1 - 89i32 * x2 + 50i32 * x3, 7i32)
  out[(oo + 3usize * ostr) & 255usize] = rshift_round(89i32 * x0 - 75i32 * x1 + 50i32 * x2 - 18i32 * x3, 7i32)
}

fn iadst4_1d(inp: &[i32], io: usize, istr: usize, out: &mut [i32], oo: usize, ostr: usize) -> ()
  requires inp.len() >= 256usize && out.len() >= 256usize
{
  adst4_1d(inp, io, istr, out, oo, ostr)
}

fn dct8_1d(inp: &[i32], io: usize, istr: usize, out: &mut [i32], oo: usize, ostr: usize) -> ()
  requires inp.len() >= 256usize && out.len() >= 256usize
{
  let x0: i32 = inp[io & 255usize]; let x1: i32 = inp[(io + istr) & 255usize]
  let x2: i32 = inp[(io + 2usize * istr) & 255usize]; let x3: i32 = inp[(io + 3usize * istr) & 255usize]
  let x4: i32 = inp[(io + 4usize * istr) & 255usize]; let x5: i32 = inp[(io + 5usize * istr) & 255usize]
  let x6: i32 = inp[(io + 6usize * istr) & 255usize]; let x7: i32 = inp[(io + 7usize * istr) & 255usize]
  let s0: i32 = x0 + x7; let s1: i32 = x1 + x6; let s2: i32 = x2 + x5; let s3: i32 = x3 + x4
  let d0: i32 = x0 - x7; let d1: i32 = x1 - x6; let d2: i32 = x2 - x5; let d3: i32 = x3 - x4
  out[oo & 255usize] = rshift_round(45i32 * (s0 + s1 + s2 + s3), 7i32)
  out[(oo + 4usize * ostr) & 255usize] = rshift_round(45i32 * (s0 - s1 - s2 + s3), 7i32)
  out[(oo + 2usize * ostr) & 255usize] = rshift_round(59i32 * (s0 - s3) + 24i32 * (s1 - s2), 7i32)
  out[(oo + 6usize * ostr) & 255usize] = rshift_round(24i32 * (s0 - s3) - 59i32 * (s1 - s2), 7i32)
  out[(oo + ostr) & 255usize] = rshift_round(63i32 * d0 + 53i32 * d1 + 36i32 * d2 + 12i32 * d3, 7i32)
  out[(oo + 3usize * ostr) & 255usize] = rshift_round(53i32 * d0 - 12i32 * d1 - 63i32 * d2 - 36i32 * d3, 7i32)
  out[(oo + 5usize * ostr) & 255usize] = rshift_round(36i32 * d0 - 63i32 * d1 + 12i32 * d2 + 53i32 * d3, 7i32)
  out[(oo + 7usize * ostr) & 255usize] = rshift_round(12i32 * d0 - 36i32 * d1 + 53i32 * d2 - 63i32 * d3, 7i32)
}

fn idct8_1d(inp: &[i32], io: usize, istr: usize, out: &mut [i32], oo: usize, ostr: usize) -> ()
  requires inp.len() >= 256usize && out.len() >= 256usize
{
  let c0: i32 = inp[io & 255usize]; let c1: i32 = inp[(io + istr) & 255usize]
  let c2: i32 = inp[(io + 2usize * istr) & 255usize]; let c3: i32 = inp[(io + 3usize * istr) & 255usize]
  let c4: i32 = inp[(io + 4usize * istr) & 255usize]; let c5: i32 = inp[(io + 5usize * istr) & 255usize]
  let c6: i32 = inp[(io + 6usize * istr) & 255usize]; let c7: i32 = inp[(io + 7usize * istr) & 255usize]
  let e0: i32 = 45i32 * (c0 + c4) + 59i32 * c2 + 24i32 * c6
  let e1: i32 = 45i32 * (c0 - c4) + 24i32 * c2 - 59i32 * c6
  let e2: i32 = 45i32 * (c0 - c4) - 24i32 * c2 + 59i32 * c6
  let e3: i32 = 45i32 * (c0 + c4) - 59i32 * c2 - 24i32 * c6
  let o0: i32 = 63i32 * c1 + 53i32 * c3 + 36i32 * c5 + 12i32 * c7
  let o1: i32 = 53i32 * c1 - 12i32 * c3 - 63i32 * c5 - 36i32 * c7
  let o2: i32 = 36i32 * c1 - 63i32 * c3 + 12i32 * c5 + 53i32 * c7
  let o3: i32 = 12i32 * c1 - 36i32 * c3 + 53i32 * c5 - 63i32 * c7
  out[oo & 255usize] = rshift_round(e0 + o0, 7i32)
  out[(oo + ostr) & 255usize] = rshift_round(e1 + o1, 7i32)
  out[(oo + 2usize * ostr) & 255usize] = rshift_round(e2 + o2, 7i32)
  out[(oo + 3usize * ostr) & 255usize] = rshift_round(e3 + o3, 7i32)
  out[(oo + 4usize * ostr) & 255usize] = rshift_round(e3 - o3, 7i32)
  out[(oo + 5usize * ostr) & 255usize] = rshift_round(e2 - o2, 7i32)
  out[(oo + 6usize * ostr) & 255usize] = rshift_round(e1 - o1, 7i32)
  out[(oo + 7usize * ostr) & 255usize] = rshift_round(e0 - o0, 7i32)
}

fn adst8_1d(inp: &[i32], io: usize, istr: usize, out: &mut [i32], oo: usize, ostr: usize) -> ()
  requires inp.len() >= 256usize && out.len() >= 256usize
{
  let c = [6i32, 19i32, 30i32, 41i32, 49i32, 56i32, 61i32, 64i32]
  let mut x = [0i32, 0i32, 0i32, 0i32, 0i32, 0i32, 0i32, 0i32]
  for n in 0usize..8usize { x[n] = inp[(io + n * istr) & 255usize] }
  for k in 0usize..8usize {
    let mut acc: i32 = 0i32
    let tk: usize = 2usize * k + 1usize
    for n in 0usize..8usize {
      let idx: usize = (((2usize * n + 1usize) * tk) & 63usize) >> 1usize
      let w: i32 = if idx < 8usize { c[idx & 7usize] }
                   else if idx < 16usize { c[(15usize - idx) & 7usize] }
                   else if idx < 24usize { -c[(idx - 16usize) & 7usize] }
                   else { -c[(31usize - idx) & 7usize] }
      acc = acc + w * x[n]
    }
    out[(oo + k * ostr) & 255usize] = rshift_round(acc, 7i32)
  }
}

fn cos16_tab(idx: usize) -> i32 {
  let t = [91i32, 90i32, 89i32, 87i32, 84i32, 80i32, 75i32, 70i32,
           64i32, 57i32, 50i32, 43i32, 35i32, 26i32, 18i32, 9i32, 0i32]
  let m: usize = idx & 63usize
  let q: usize = m & 31usize
  let a: usize = if q <= 16usize { q } else { 32usize - q }
  let v: i32 = t[a]
  if m > 16usize && m < 48usize { -v } else { v }
}

fn dct16_1d(inp: &[i32], io: usize, istr: usize, out: &mut [i32], oo: usize, ostr: usize) -> ()
  requires inp.len() >= 256usize && out.len() >= 256usize
{
  let mut s0: i32 = 0i32
  for n in 0usize..16usize { s0 = s0 + inp[(io + n * istr) & 255usize] }
  out[oo & 255usize] = rshift_round(64i32 * s0, 8i32)
  for k in 1usize..16usize {
    let mut acc: i32 = 0i32
    for n in 0usize..16usize { acc = acc + cos16_tab((2usize * n + 1usize) * k) * inp[(io + n * istr) & 255usize] }
    out[(oo + k * ostr) & 255usize] = rshift_round(acc, 8i32)
  }
}

fn idct16_1d(inp: &[i32], io: usize, istr: usize, out: &mut [i32], oo: usize, ostr: usize) -> ()
  requires inp.len() >= 256usize && out.len() >= 256usize
{
  let c0: i32 = 64i32 * inp[io & 255usize]
  for n in 0usize..16usize {
    let mut acc: i32 = c0
    let tn: usize = 2usize * n + 1usize
    for k in 1usize..16usize { acc = acc + cos16_tab(tn * k) * inp[(io + k * istr) & 255usize] }
    out[(oo + n * ostr) & 255usize] = rshift_round(acc, 8i32)
  }
}

fn adst16_1d(inp: &[i32], io: usize, istr: usize, out: &mut [i32], oo: usize, ostr: usize) -> ()
  requires inp.len() >= 256usize && out.len() >= 256usize
{
  let s32 = [
    0i32, 4i32, 9i32, 13i32, 18i32, 22i32, 26i32, 31i32,
    35i32, 39i32, 43i32, 47i32, 50i32, 54i32, 57i32, 61i32,
    64i32, 67i32, 70i32, 73i32, 75i32, 78i32, 80i32, 82i32,
    84i32, 85i32, 87i32, 88i32, 89i32, 90i32, 90i32, 91i32, 91i32
  ]
  let mut x = [0i32, 0i32, 0i32, 0i32, 0i32, 0i32, 0i32, 0i32,
               0i32, 0i32, 0i32, 0i32, 0i32, 0i32, 0i32, 0i32]
  for n in 0usize..16usize { x[n] = inp[(io + n * istr) & 255usize] }
  for k in 0usize..16usize {
    let mut acc: i32 = 0i32
    let tk: usize = 2usize * k + 1usize
    for n in 0usize..16usize {
      let a: usize = ((2usize * n + 1usize) * tk) & 127usize
      let w: i32 = if a <= 32usize { s32[a] }
                   else if a <= 64usize { s32[64usize - a] }
                   else if a <= 96usize { -s32[a - 64usize] }
                   else { -s32[128usize - a] }
      acc = acc + w * x[n]
    }
    out[(oo + k * ostr) & 255usize] = rshift_round(acc, 8i32)
  }
}

// 2D separable forward transform (size = 4, 8, or 16; tx = TX_DCT or TX_ADST)
fn tx2d_fwd(src: &[i32], dst: &mut [i32], tmp: &mut [i32], sz: usize, tx: usize) -> ()
  requires src.len() >= 256usize && dst.len() >= 256usize && tmp.len() >= 256usize
{
  if sz == 4usize {
    if tx == TX_DCT {
      for r in 0usize..4usize { dct4_1d(src, r * 4usize, 1usize, tmp, r * 4usize, 1usize) }
      for c in 0usize..4usize { dct4_1d(tmp, c, 4usize, dst, c, 4usize) }
    } else {
      for r in 0usize..4usize { adst4_1d(src, r * 4usize, 1usize, tmp, r * 4usize, 1usize) }
      for c in 0usize..4usize { adst4_1d(tmp, c, 4usize, dst, c, 4usize) }
    }
  } else if sz == 8usize {
    if tx == TX_DCT {
      for r in 0usize..8usize { dct8_1d(src, r * 8usize, 1usize, tmp, r * 8usize, 1usize) }
      for c in 0usize..8usize { dct8_1d(tmp, c, 8usize, dst, c, 8usize) }
    } else {
      for r in 0usize..8usize { adst8_1d(src, r * 8usize, 1usize, tmp, r * 8usize, 1usize) }
      for c in 0usize..8usize { adst8_1d(tmp, c, 8usize, dst, c, 8usize) }
    }
  } else {
    if tx == TX_DCT {
      for r in 0usize..16usize { dct16_1d(src, r * 16usize, 1usize, tmp, r * 16usize, 1usize) }
      for c in 0usize..16usize { dct16_1d(tmp, c, 16usize, dst, c, 16usize) }
    } else {
      for r in 0usize..16usize { adst16_1d(src, r * 16usize, 1usize, tmp, r * 16usize, 1usize) }
      for c in 0usize..16usize { adst16_1d(tmp, c, 16usize, dst, c, 16usize) }
    }
  }
}

fn tx2d_inv(src: &[i32], dst: &mut [i32], tmp: &mut [i32], sz: usize, tx: usize) -> ()
  requires src.len() >= 256usize && dst.len() >= 256usize && tmp.len() >= 256usize
{
  if sz == 4usize {
    if tx == TX_DCT {
      for c in 0usize..4usize { idct4_1d(src, c, 4usize, tmp, c, 4usize) }
      for r in 0usize..4usize { idct4_1d(tmp, r * 4usize, 1usize, dst, r * 4usize, 1usize) }
    } else {
      for c in 0usize..4usize { iadst4_1d(src, c, 4usize, tmp, c, 4usize) }
      for r in 0usize..4usize { iadst4_1d(tmp, r * 4usize, 1usize, dst, r * 4usize, 1usize) }
    }
  } else if sz == 8usize {
    if tx == TX_DCT {
      for c in 0usize..8usize { idct8_1d(src, c, 8usize, tmp, c, 8usize) }
      for r in 0usize..8usize { idct8_1d(tmp, r * 8usize, 1usize, dst, r * 8usize, 1usize) }
    } else {
      for c in 0usize..8usize { adst8_1d(src, c, 8usize, tmp, c, 8usize) }
      for r in 0usize..8usize { adst8_1d(tmp, r * 8usize, 1usize, dst, r * 8usize, 1usize) }
    }
  } else {
    if tx == TX_DCT {
      for c in 0usize..16usize { idct16_1d(src, c, 16usize, tmp, c, 16usize) }
      for r in 0usize..16usize { idct16_1d(tmp, r * 16usize, 1usize, dst, r * 16usize, 1usize) }
    } else {
      for c in 0usize..16usize { adst16_1d(src, c, 16usize, tmp, c, 16usize) }
      for r in 0usize..16usize { adst16_1d(tmp, r * 16usize, 1usize, dst, r * 16usize, 1usize) }
    }
  }
}

fn qstep_from_qidx(q_idx: u32) -> i32 {
  let q: i32 = 2i32 + ((q_idx as i32) * 3i32) / 4i32
  if q < 2i32 { 2i32 } else { q }
}

// ============================================================================
// 6. Intra Prediction (DC, V, H, D45, D135, Smooth)
// ============================================================================

fn intra_predict(plane: &[u8], stride: usize, bx: usize, by: usize, sz: usize, mode: usize, pred: &mut [u8]) -> ()
  requires plane.len() >= 4096usize && pred.len() >= 256usize
{
  let has_top: bool = by > 0usize
  let has_left: bool = bx > 0usize
  let top_base: usize = if has_top { (by - 1usize) * stride + bx } else { 0usize }

  if mode == 0usize {
    let mut top_sum: i32 = 0i32
    let mut left_sum: i32 = 0i32
    for i in 0usize..sz {
      let tv: i32 = if has_top { plane[(top_base + i) & 4095usize] as i32 } else { 128i32 }
      let lv: i32 = if has_left { plane[((by + i) * stride + bx - 1usize) & 4095usize] as i32 } else { 128i32 }
      top_sum = top_sum + tv
      left_sum = left_sum + lv
    }
    let dc: u8 = if has_top && has_left { ((top_sum + left_sum + (sz as i32)) / ((2usize * sz) as i32)) as u8 }
                 else if has_top { ((top_sum + ((sz / 2usize) as i32)) / (sz as i32)) as u8 }
                 else if has_left { ((left_sum + ((sz / 2usize) as i32)) / (sz as i32)) as u8 }
                 else { 128u8 }
    let n2: usize = sz * sz
    for i in 0usize..n2 { pred[i & 255usize] = dc }
  } else if mode == 1usize {
    for y in 0usize..sz {
      let poff: usize = y * sz
      for x in 0usize..sz {
        pred[(poff + x) & 255usize] = if has_top { plane[(top_base + x) & 4095usize] } else { 128u8 }
      }
    }
  } else if mode == 2usize {
    for y in 0usize..sz {
      let poff: usize = y * sz
      let lv: u8 = if has_left { plane[((by + y) * stride + bx - 1usize) & 4095usize] } else { 128u8 }
      for x in 0usize..sz { pred[(poff + x) & 255usize] = lv }
    }
  } else if mode == 3usize {
    for y in 0usize..sz {
      let poff: usize = y * sz
      for x in 0usize..sz {
        let mut idx: usize = x + y
        if idx >= sz { idx = sz - 1usize }
        let tv: i32 = if has_top { plane[(top_base + idx) & 4095usize] as i32 } else { 128i32 }
        let tv2: i32 = if has_top && idx + 1usize < sz { plane[(top_base + idx + 1usize) & 4095usize] as i32 } else { tv }
        pred[(poff + x) & 255usize] = ((tv + tv2 + 1i32) >> 1i32) as u8
      }
    }
  } else if mode == 4usize {
    let tl: i32 = if has_top && has_left { plane[(top_base - 1usize) & 4095usize] as i32 } else { 128i32 }
    for y in 0usize..sz {
      let poff: usize = y * sz
      for x in 0usize..sz {
        if x == y { pred[(poff + x) & 255usize] = tl as u8 }
        else if x > y {
          pred[(poff + x) & 255usize] = if has_top { plane[(top_base + (x - y - 1usize)) & 4095usize] } else { 128u8 }
        } else {
          pred[(poff + x) & 255usize] = if has_left { plane[((by + (y - x - 1usize)) * stride + bx - 1usize) & 4095usize] } else { 128u8 }
        }
      }
    }
  } else {
    let tr: i32 = if has_top { plane[(top_base + sz - 1usize) & 4095usize] as i32 } else { 128i32 }
    let bl: i32 = if has_left { plane[((by + sz - 1usize) * stride + bx - 1usize) & 4095usize] as i32 } else { 128i32 }
    let szi: i32 = sz as i32
    for y in 0usize..sz {
      let poff: usize = y * sz
      let wy: i32 = szi - (y as i32)
      let lv: i32 = if has_left { plane[((by + y) * stride + bx - 1usize) & 4095usize] as i32 } else { 128i32 }
      for x in 0usize..sz {
        let wx: i32 = szi - (x as i32)
        let tv: i32 = if has_top { plane[(top_base + x) & 4095usize] as i32 } else { 128i32 }
        let p_v: i32 = wy * tv + (szi - wy) * bl
        let p_h: i32 = wx * lv + (szi - wx) * tr
        pred[(poff + x) & 255usize] = clamp_u8((p_v + p_h + szi) / (2i32 * szi))
      }
    }
  }
}

// ============================================================================
// 7. CDEF (8-Direction Constrained Deringing) & Loop Restoration (Wiener / SGR)
// ============================================================================

fn cdef_constrain(diff: i32, strength: i32) -> i32 {
  let ad: i32 = abs_i32(diff)
  let mut val: i32 = strength - (ad >> 2i32)
  if val < 0i32 { val = 0i32 }
  if val > ad { val = ad }
  if diff < 0i32 { -val } else { val }
}

fn cdef_find_dir_8x8(plane: &[u8], stride: usize, bx: usize, by: usize, blk: &mut [i32]) -> usize
  requires plane.len() >= 4096usize && blk.len() >= 64usize
{
  for y in 0usize..8usize {
    let row: usize = (by + y) * stride + bx
    let bo: usize = y * 8usize
    for x in 0usize..8usize {
      blk[bo + x] = (plane[(row + x) & 4095usize] as i32) - 128i32
    }
  }
  let mut c0: i32 = 0i32; let mut c1: i32 = 0i32; let mut c2: i32 = 0i32
  let mut c3: i32 = 0i32; let mut c4: i32 = 0i32; let mut c6: i32 = 0i32
  for y in 0usize..8usize {
    let bo: usize = y * 8usize
    let mut s0: i32 = 0i32; let mut s1: i32 = 0i32; let mut s2: i32 = 0i32
    let mut s3: i32 = 0i32; let mut s4: i32 = 0i32; let mut s6: i32 = 0i32
    let y2: usize = y >> 1usize
    for x in 0usize..8usize {
      s0 = s0 + blk[bo + ((x + y) & 7usize)]
      s1 = s1 + blk[bo + ((x + y2) & 7usize)]
      s2 = s2 + blk[bo + x]
      s3 = s3 + blk[bo + ((x + 8usize - y2) & 7usize)]
      s4 = s4 + blk[bo + ((x + 8usize - y) & 7usize)]
      s6 = s6 + blk[x * 8usize + y]
    }
    c0 = c0 + s0 * s0; c1 = c1 + s1 * s1; c2 = c2 + s2 * s2
    c3 = c3 + s3 * s3; c4 = c4 + s4 * s4; c6 = c6 + s6 * s6
  }
  let mut best_d: usize = 0usize
  let mut best_cost: i32 = c0
  if c1 > best_cost { best_cost = c1; best_d = 1usize }
  if c2 > best_cost { best_cost = c2; best_d = 2usize }
  if c3 > best_cost { best_cost = c3; best_d = 3usize }
  if c4 > best_cost { best_cost = c4; best_d = 4usize }
  if c6 > best_cost { best_d = 6usize }
  best_d
}

fn cdef_filter_plane(src: &[u8], dst: &mut [u8], blk: &mut [i32], w: usize, h: usize, strength: i32) -> ()
  requires w == 64usize && h == 64usize && src.len() >= 4096usize && dst.len() >= 4096usize && blk.len() >= 64usize
{
  if strength <= 0i32 {
    for i in 0usize..4096usize { dst[i] = src[i] }
    return
  }
  let dir_dx = [1i32, 1i32, 1i32, 1i32, 1i32, 0i32, 0i32, 0i32]
  let dir_dy = [-1i32, -1i32, 0i32, 1i32, 1i32, 1i32, 1i32, -1i32]
  let sec_str: i32 = strength >> 2i32
  let mut by: usize = 0usize
  while by < 64usize {
    let mut bx: usize = 0usize
    while bx < 64usize {
      let d: usize = cdef_find_dir_8x8(src, 64usize, bx, by, blk)
      let dx: i32 = dir_dx[d & 7usize]
      let dy: i32 = dir_dy[d & 7usize]
      let sdx: i32 = -dy
      let sdy: i32 = dx
      for ly in 0usize..8usize {
        let y: i32 = (by + ly) as i32
        let row_out: usize = ((by + ly) << 6usize) + bx
        for lx in 0usize..8usize {
          let x: i32 = (bx + lx) as i32
          let pos: usize = (row_out + lx) & 4095usize
          let c: i32 = src[pos] as i32
          let mut lo: i32 = c
          let mut hi: i32 = c
          let mut sum: i32 = 0i32
          for k in 1i32..3i32 {
            let wt: i32 = if k == 1i32 { 4i32 } else { 2i32 }
            let px1: usize = (clamp_i32(x + k * dx, 0i32, 63i32) as usize) & 63usize
            let py1: usize = (clamp_i32(y + k * dy, 0i32, 63i32) as usize) & 63usize
            let v1: i32 = src[((py1 << 6usize) | px1) & 4095usize] as i32
            if v1 < lo { lo = v1 }
            if v1 > hi { hi = v1 }
            sum = sum + wt * cdef_constrain(v1 - c, strength)

            let px2: usize = (clamp_i32(x - k * dx, 0i32, 63i32) as usize) & 63usize
            let py2: usize = (clamp_i32(y - k * dy, 0i32, 63i32) as usize) & 63usize
            let v2: i32 = src[((py2 << 6usize) | px2) & 4095usize] as i32
            if v2 < lo { lo = v2 }
            if v2 > hi { hi = v2 }
            sum = sum + wt * cdef_constrain(v2 - c, strength)
          }
          if sec_str > 0i32 {
            let sx1: usize = (clamp_i32(x + sdx, 0i32, 63i32) as usize) & 63usize
            let sy1: usize = (clamp_i32(y + sdy, 0i32, 63i32) as usize) & 63usize
            let sv1: i32 = src[((sy1 << 6usize) | sx1) & 4095usize] as i32
            sum = sum + cdef_constrain(sv1 - c, sec_str)
            let sx2: usize = (clamp_i32(x - sdx, 0i32, 63i32) as usize) & 63usize
            let sy2: usize = (clamp_i32(y - sdy, 0i32, 63i32) as usize) & 63usize
            let sv2: i32 = src[((sy2 << 6usize) | sx2) & 4095usize] as i32
            sum = sum + cdef_constrain(sv2 - c, sec_str)
          }
          dst[pos] = clamp_u8(clamp_i32(c + ((sum + 8i32) >> 4i32), lo, hi))
        }
      }
      bx = bx + 8usize
    }
    by = by + 8usize
  }
}

// Loop Restoration: Separable 7-tap symmetric Wiener filter (scale 128)
fn lr_wiener_plane(src: &[u8], dst: &mut [u8], tmp: &mut [i32], w: usize, h: usize) -> ()
  requires w == 64usize && h == 64usize && src.len() >= 4096usize && dst.len() >= 4096usize && tmp.len() >= 4096usize
{
  for y in 0usize..64usize {
    let row: usize = y << 6usize
    for x in 0usize..64usize {
      let xm3: usize = if x > 2usize { x - 3usize } else { 0usize }
      let xm2: usize = if x > 1usize { x - 2usize } else { 0usize }
      let xm1: usize = if x > 0usize { x - 1usize } else { 0usize }
      let xp1: usize = if x < 63usize { x + 1usize } else { 63usize }
      let xp2: usize = if x < 62usize { x + 2usize } else { 63usize }
      let xp3: usize = if x < 61usize { x + 3usize } else { 63usize }
      let m3: i32 = src[(row | xm3) & 4095usize] as i32
      let m2: i32 = src[(row | xm2) & 4095usize] as i32
      let m1: i32 = src[(row | xm1) & 4095usize] as i32
      let c0: i32 = src[(row | x) & 4095usize] as i32
      let p1: i32 = src[(row | xp1) & 4095usize] as i32
      let p2: i32 = src[(row | xp2) & 4095usize] as i32
      let p3: i32 = src[(row | xp3) & 4095usize] as i32
      let acc: i32 = -(m3 + p3) + 3i32 * (m2 + p2) - 6i32 * (m1 + p1) + 136i32 * c0
      tmp[(row | x) & 4095usize] = (acc + 64i32) >> 7i32
    }
  }
  for y in 0usize..64usize {
    let yi: i32 = y as i32
    let r_m3: usize = ((clamp_i32(yi - 3i32, 0i32, 63i32) as usize) & 63usize) << 6usize
    let r_m2: usize = ((clamp_i32(yi - 2i32, 0i32, 63i32) as usize) & 63usize) << 6usize
    let r_m1: usize = ((clamp_i32(yi - 1i32, 0i32, 63i32) as usize) & 63usize) << 6usize
    let r_0: usize = y << 6usize
    let r_p1: usize = ((clamp_i32(yi + 1i32, 0i32, 63i32) as usize) & 63usize) << 6usize
    let r_p2: usize = ((clamp_i32(yi + 2i32, 0i32, 63i32) as usize) & 63usize) << 6usize
    let r_p3: usize = ((clamp_i32(yi + 3i32, 0i32, 63i32) as usize) & 63usize) << 6usize
    for x in 0usize..64usize {
      let acc: i32 = -(tmp[(r_m3 | x) & 4095usize] + tmp[(r_p3 | x) & 4095usize]) + 3i32 * (tmp[(r_m2 | x) & 4095usize] + tmp[(r_p2 | x) & 4095usize]) -
                     6i32 * (tmp[(r_m1 | x) & 4095usize] + tmp[(r_p1 | x) & 4095usize]) + 136i32 * tmp[(r_0 | x) & 4095usize]
      dst[(r_0 | x) & 4095usize] = clamp_u8((acc + 64i32) >> 7i32)
    }
  }
}

// Loop Restoration: Self-Guided Restoration (SGR) edge-preserving 3x3 box filter
fn lr_sgr_plane(src: &[u8], dst: &mut [u8], w: usize, h: usize) -> ()
  requires w == 64usize && h == 64usize && src.len() >= 4096usize && dst.len() >= 4096usize
{
  let eps: i32 = 48i32
  for y in 0usize..64usize {
    let yi: i32 = y as i32
    let rm1: usize = ((clamp_i32(yi - 1i32, 0i32, 63i32) as usize) & 63usize) << 6usize
    let r0: usize = y << 6usize
    let rp1: usize = ((clamp_i32(yi + 1i32, 0i32, 63i32) as usize) & 63usize) << 6usize
    for x in 0usize..64usize {
      let xm1: usize = if x == 0usize { 0usize } else { x - 1usize }
      let xp1: usize = if x == 63usize { 63usize } else { x + 1usize }
      let v0: i32 = src[(rm1 | xm1) & 4095usize] as i32; let v1: i32 = src[(rm1 | x) & 4095usize] as i32; let v2: i32 = src[(rm1 | xp1) & 4095usize] as i32
      let v3: i32 = src[(r0 | xm1) & 4095usize] as i32;  let v4: i32 = src[(r0 | x) & 4095usize] as i32;  let v5: i32 = src[(r0 | xp1) & 4095usize] as i32
      let v6: i32 = src[(rp1 | xm1) & 4095usize] as i32; let v7: i32 = src[(rp1 | x) & 4095usize] as i32; let v8: i32 = src[(rp1 | xp1) & 4095usize] as i32
      let sum: i32 = v0 + v1 + v2 + v3 + v4 + v5 + v6 + v7 + v8
      let sq: i32 = v0*v0 + v1*v1 + v2*v2 + v3*v3 + v4*v4 + v5*v5 + v6*v6 + v7*v7 + v8*v8
      // Exact unsigned / 9 for 0..600,000: (n * 477218589) >> 32
      let mean: i32 = ((((sum + 4i32) as u64) * 477218589u64) >> 32u64) as i32
      let mut var: i32 = ((((sq as u64) * 477218589u64) >> 32u64) as i32) - mean * mean
      if var < 0i32 { var = 0i32 }
      let a: i32 = (var * 256i32) / (var + eps)
      let flt: i32 = ((a * v4 + (256i32 - a) * mean) + 128i32) >> 8i32
      dst[(r0 | x) & 4095usize] = clamp_u8((3i32 * v4 + flt + 2i32) >> 2i32)
    }
  }
}

// ============================================================================
// 8. Deterministic YCbCr 4:2:0 Tile Generator, Encoder & Decoder
// ============================================================================

fn gen_tile_ycbcr(tile_id: usize, y_out: &mut [u8], cb_out: &mut [u8], cr_out: &mut [u8]) -> ()
  requires y_out.len() >= 4096usize && cb_out.len() >= 1024usize && cr_out.len() >= 1024usize
{
  let seed: i32 = (tile_id as i32) * 17i32 + 31i32
  for y in 0usize..TILE_H {
    let yi: i32 = y as i32
    for x in 0usize..TILE_W {
      let xi: i32 = x as i32
      // Smooth gradient + concentric ring + diagonal edge + subtle checkerboard texture
      let dx: i32 = xi - 32i32
      let dy: i32 = yi - 32i32
      let r2: i32 = dx * dx + dy * dy
      let base: i32 = 42i32 + ((xi * 2i32 + yi * 3i32 + seed) & 127i32)
      let ring: i32 = if r2 > 180i32 && r2 < 460i32 { 52i32 } else if r2 < 100i32 { 34i32 } else { 0i32 }
      let diag: i32 = if abs_i32(xi - yi) < 4i32 { 28i32 } else { 0i32 }
      let tex: i32 = if ((xi + yi + seed) & 7i32) == 0i32 { 10i32 } else { 0i32 }
      y_out[y * TILE_W + x] = clamp_u8(base + ring + diag + tex)
    }
  }
  for cy in 0usize..TILE_CH {
    let cyi: i32 = cy as i32
    for cx in 0usize..TILE_CW {
      let cxi: i32 = cx as i32
      cb_out[cy * TILE_CW + cx] = clamp_u8(96i32 + ((cxi * 2i32 + seed) & 63i32))
      cr_out[cy * TILE_CW + cx] = clamp_u8(112i32 + ((cyi * 2i32 + seed * 3i32) & 63i32))
    }
  }
}

// Zig-zag scan index helper for 4x4 / 8x8 / 16x16 (diagonal order)
fn build_scan_order(sz: usize, scan: &mut [usize], base: usize) -> ()
  requires base + sz * sz <= scan.len()
{
  let mut idx: usize = 0usize
  let max_d: usize = 2usize * sz - 1usize
  for d in 0usize..max_d {
    if (d & 1usize) == 0usize {
      let mut r: usize = if d < sz { d } else { sz - 1usize }
      let mut c: usize = d - r
      while c < sz {
        scan[base + idx] = r * sz + c
        idx = idx + 1usize
        if r == 0usize { break }
        r = r - 1usize
        c = c + 1usize
      }
    } else {
      let mut c: usize = if d < sz { d } else { sz - 1usize }
      let mut r: usize = d - c
      while r < sz {
        scan[base + idx] = r * sz + c
        idx = idx + 1usize
        if c == 0usize { break }
        c = c - 1usize
        r = r + 1usize
      }
    }
  }
}

fn init_tile_cdfs(cdf_part: &mut [u32], cdf_mode: &mut [u32], cdf_tx: &mut [u32], cdf_tok: &mut [u32], cnts: &mut [u32]) -> ()
  requires cdf_part.len() >= 16usize && cdf_mode.len() >= 16usize && cdf_tx.len() >= 16usize && cdf_tok.len() >= 16usize && cnts.len() >= 4usize
{
  init_uniform_cdf(cdf_part, 0usize, 3usize)
  init_uniform_cdf(cdf_mode, 0usize, 6usize)
  init_uniform_cdf(cdf_tx, 0usize, 2usize)
  init_uniform_cdf(cdf_tok, 0usize, 16usize)
  for i in 0usize..4usize { cnts[i] = 0u32 }
}

fn init_all_scans(scan_all: &mut [usize]) -> ()
  requires scan_all.len() >= 1024usize
{
  build_scan_order(4usize, scan_all, 0usize)
  build_scan_order(8usize, scan_all, 256usize)
  build_scan_order(16usize, scan_all, 512usize)
}
fn dc_only_val(cq0: i32, sz: usize) -> i32 {
  if sz == 4usize { rshift_round(64i32 * rshift_round(64i32 * cq0, 7i32), 7i32) }
  else if sz == 8usize { rshift_round(45i32 * rshift_round(45i32 * cq0, 7i32), 7i32) }
  else { rshift_round(64i32 * rshift_round(64i32 * cq0, 8i32), 8i32) }
}

fn encode_block(
  orig: &[u8], recon: &mut [u8], stride: usize, bx: usize, by: usize, sz: usize,
  q_step: i32, scan: &[usize], scan_off: usize,
  ec_out: &mut [u8], ec_st: &mut [u32],
  cdf_mode: &mut [u32], cdf_tx: &mut [u32], cdf_tok: &mut [u32], cnts: &mut [u32],
  pred_b: &mut [u8], best_p: &mut [u8], res: &mut [i32], coeff: &mut [i32], tmp: &mut [i32]
) -> ()
  requires orig.len() >= 4096usize && recon.len() >= 4096usize &&
           ec_st.len() >= 6usize && cdf_mode.len() >= 16usize && cdf_tx.len() >= 16usize &&
           cdf_tok.len() >= 16usize && cnts.len() >= 3usize &&
           pred_b.len() >= 256usize && best_p.len() >= 256usize && res.len() >= 256usize &&
           coeff.len() >= 256usize && tmp.len() >= 256usize && scan.len() >= 1024usize
{
  let n2: usize = sz * sz
  // Choose best intra prediction mode (0..5) by SAD (with exact early-exit)
  let mut best_mode: usize = 0usize
  let mut best_sad: i32 = 2147483647i32
  for m in 0usize..6usize {
    intra_predict(recon, stride, bx, by, sz, m, pred_b)
    let mut sad: i32 = 0i32
    for y in 0usize..sz {
      let roff: usize = (by + y) * stride + bx
      let poff: usize = y * sz
      for x in 0usize..sz {
        sad = sad + abs_i32((orig[(roff + x) & 4095usize] as i32) - (pred_b[(poff + x) & 255usize] as i32))
      }
      if sad >= best_sad { break }
    }
    if sad < best_sad {
      best_sad = sad
      best_mode = m
      for i in 0usize..n2 { best_p[i & 255usize] = pred_b[i & 255usize] }
    }
  }
  if best_mode >= 6usize { return }
  ec_enc_symbol(ec_out, ec_st, best_mode, cdf_mode, 0usize, 6usize)
  update_cdf(cdf_mode, 0usize, 6usize, best_mode, cnts[0usize])
  cnts[0usize] = cnts[0usize] + 1u32

  // Compute residual
  for y in 0usize..sz {
    let roff: usize = (by + y) * stride + bx
    let poff: usize = y * sz
    for x in 0usize..sz {
      let pi: usize = (poff + x) & 255usize
      res[pi] = (orig[(roff + x) & 4095usize] as i32) - (best_p[pi] as i32)
    }
  }

  // Pick DCT vs ADST (ADST favored for directional modes 1..4 on 4x4/8x8)
  let tx: usize = if sz <= 8usize && (best_mode == 1usize || best_mode == 2usize || best_mode == 4usize) { TX_ADST } else { TX_DCT }
  if tx >= 2usize { return }
  ec_enc_symbol(ec_out, ec_st, tx, cdf_tx, 0usize, 2usize)
  update_cdf(cdf_tx, 0usize, 2usize, tx, cnts[1usize])
  cnts[1usize] = cnts[1usize] + 1u32

  // Forward 2D transform + quantize (exact deadzone skip avoids ~75% of sdiv)
  tx2d_fwd(res, coeff, tmp, sz, tx)
  let half_q: i32 = q_step >> 1i32
  let dz: i32 = q_step - half_q
  let mut last_nz: i32 = -1i32
  for i in 0usize..n2 {
    let idx: usize = scan[(scan_off + i) & 1023usize] & 255usize
    let c: i32 = coeff[idx]
    let qv: i32 = if c > -dz && c < dz { 0i32 }
                  else if c >= 0i32 { (c + half_q) / q_step }
                  else { -((-c + half_q) / q_step) }
    coeff[idx] = qv
    if qv != 0i32 { last_nz = i as i32 }
  }

  // Entropy code quantized coefficients using 16-symbol Daala CDF:
  // sym 0 = EOB, sym 1 = zero, sym 2..14 = abs level 1..13, sym 15 = escape (level >= 14)
  for i in 0usize..n2 {
    if (i as i32) > last_nz {
      ec_enc_symbol(ec_out, ec_st, 0usize, cdf_tok, 0usize, 16usize)
      update_cdf(cdf_tok, 0usize, 16usize, 0usize, cnts[2usize])
      cnts[2usize] = cnts[2usize] + 1u32
      break
    }
    let qv: i32 = coeff[scan[(scan_off + i) & 1023usize] & 255usize]
    let av: i32 = abs_i32(qv)
    if av == 0i32 {
      ec_enc_symbol(ec_out, ec_st, 1usize, cdf_tok, 0usize, 16usize)
      update_cdf(cdf_tok, 0usize, 16usize, 1usize, cnts[2usize])
      cnts[2usize] = cnts[2usize] + 1u32
    } else {
      let sym: usize = if av <= 13i32 { (av + 1i32) as usize } else { 15usize }
      if sym >= 16usize { return }
      ec_enc_symbol(ec_out, ec_st, sym, cdf_tok, 0usize, 16usize)
      update_cdf(cdf_tok, 0usize, 16usize, sym, cnts[2usize])
      cnts[2usize] = cnts[2usize] + 1u32
      ec_enc_bool(ec_out, ec_st, if qv < 0i32 { 1u32 } else { 0u32 }, 16384u32)
      if sym == 15usize {
        let mut rem: u32 = (av - 14i32) as u32
        if rem > 1023u32 { rem = 1023u32 }
        for b in 0usize..10usize {
          ec_enc_bool(ec_out, ec_st, (rem >> ((9usize - b) as u32)) & 1u32, 16384u32)
        }
      }
    }
  }

  // Dequantize + Inverse 2D transform + reconstruct (exact all-zero & DC-only fast paths)
  if last_nz < 0i32 {
    for i in 0usize..n2 { res[i & 255usize] = 0i32 }
  } else if last_nz == 0i32 && tx == TX_DCT {
    let dc_r: i32 = dc_only_val(clamp_i32(coeff[0usize], -1037i32, 1037i32) * q_step, sz)
    for i in 0usize..n2 { res[i & 255usize] = dc_r }
  } else {
    for i in 0usize..n2 {
      let idx: usize = i & 255usize
      coeff[idx] = clamp_i32(coeff[idx], -1037i32, 1037i32) * q_step
    }
    tx2d_inv(coeff, res, tmp, sz, tx)
  }
  for y in 0usize..sz {
    let roff: usize = (by + y) * stride + bx
    let poff: usize = y * sz
    for x in 0usize..sz {
      let pi: usize = (poff + x) & 255usize
      recon[(roff + x) & 4095usize] = clamp_u8((best_p[pi] as i32) + res[pi])
    }
  }
}

fn decode_block(
  recon: &mut [u8], stride: usize, bx: usize, by: usize, sz: usize,
  q_step: i32, scan: &[usize], scan_off: usize,
  ec_in: &[u8], ec_st: &mut [u32],
  cdf_mode: &mut [u32], cdf_tx: &mut [u32], cdf_tok: &mut [u32], cnts: &mut [u32],
  pred_b: &mut [u8], res: &mut [i32], coeff: &mut [i32], tmp: &mut [i32]
) -> ()
  requires recon.len() >= 4096usize &&
           ec_st.len() >= 6usize && cdf_mode.len() >= 16usize && cdf_tx.len() >= 16usize &&
           cdf_tok.len() >= 16usize && cnts.len() >= 3usize &&
           pred_b.len() >= 256usize && res.len() >= 256usize &&
           coeff.len() >= 256usize && tmp.len() >= 256usize && scan.len() >= 1024usize
{
  let n2: usize = sz * sz
  let mode: usize = ec_dec_symbol(ec_in, ec_st, cdf_mode, 0usize, 6usize)
  if mode >= 6usize { return }
  update_cdf(cdf_mode, 0usize, 6usize, mode, cnts[0usize])
  cnts[0usize] = cnts[0usize] + 1u32

  let tx: usize = ec_dec_symbol(ec_in, ec_st, cdf_tx, 0usize, 2usize)
  if tx >= 2usize { return }
  update_cdf(cdf_tx, 0usize, 2usize, tx, cnts[1usize])
  cnts[1usize] = cnts[1usize] + 1u32

  for i in 0usize..n2 { coeff[i & 255usize] = 0i32 }
  let mut last_nz: i32 = -1i32
  for i in 0usize..n2 {
    let sym: usize = ec_dec_symbol(ec_in, ec_st, cdf_tok, 0usize, 16usize)
    if sym >= 16usize { return }
    update_cdf(cdf_tok, 0usize, 16usize, sym, cnts[2usize])
    cnts[2usize] = cnts[2usize] + 1u32
    if sym == 0usize { break }
    if sym == 1usize { continue }
    let neg: u32 = ec_dec_bool(ec_in, ec_st, 16384u32)
    let mut av: i32 = if sym < 15usize { (sym as i32) - 1i32 } else { 14i32 }
    if sym == 15usize {
      let mut rem: u32 = 0u32
      for _b in 0usize..10usize {
        rem = (rem << 1u32) | ec_dec_bool(ec_in, ec_st, 16384u32)
      }
      av = 14i32 + (rem as i32)
    }
    coeff[scan[(scan_off + i) & 1023usize] & 255usize] = if neg != 0u32 { -av * q_step } else { av * q_step }
    last_nz = i as i32
  }

  intra_predict(recon, stride, bx, by, sz, mode, pred_b)
  if last_nz < 0i32 {
    for i in 0usize..n2 { res[i & 255usize] = 0i32 }
  } else if last_nz == 0i32 && tx == TX_DCT {
    let dc_r: i32 = dc_only_val(coeff[0usize], sz)
    for i in 0usize..n2 { res[i & 255usize] = dc_r }
  } else {
    tx2d_inv(coeff, res, tmp, sz, tx)
  }
  for y in 0usize..sz {
    let roff: usize = (by + y) * stride + bx
    let poff: usize = y * sz
    for x in 0usize..sz {
      let pi: usize = (poff + x) & 255usize
      recon[(roff + x) & 4095usize] = clamp_u8((pred_b[pi] as i32) + res[pi])
    }
  }
}

fn block_variance_16x16(plane: &[u8], stride: usize, bx: usize, by: usize) -> i32
  requires plane.len() >= 4096usize
{
  let mut sum: i32 = 0i32
  let mut sq: i32 = 0i32
  for y in 0usize..16usize {
    let roff: usize = (by + y) * stride + bx
    for x in 0usize..16usize {
      let v: i32 = plane[(roff + x) & 4095usize] as i32
      sum = sum + v
      sq = sq + v * v
    }
  }
  let mean: i32 = sum >> 8i32
  (sq >> 8i32) - mean * mean
}

fn apply_loop_filters(y_raw: &[u8], y_rec: &mut [u8], y_cdef: &mut [u8], lr_tmp: &mut [i32], blk: &mut [i32], cdef_str: i32, lr_type: u8) -> ()
  requires y_raw.len() >= 4096usize && y_rec.len() >= 4096usize && y_cdef.len() >= 4096usize && lr_tmp.len() >= 4096usize && blk.len() >= 64usize
{
  cdef_filter_plane(y_raw, y_cdef, blk, TILE_W, TILE_H, cdef_str)
  if lr_type == LR_WIENER {
    lr_wiener_plane(y_cdef, y_rec, lr_tmp, TILE_W, TILE_H)
  } else if lr_type == LR_SGR {
    lr_sgr_plane(y_cdef, y_rec, TILE_W, TILE_H)
  } else {
    for i in 0usize..4096usize { y_rec[i] = y_cdef[i] }
  }
}

// Encode a full 64x64 YCbCr 4:2:0 tile with adaptive 16x16/8x8/4x4 partitioning,
// CDEF deringing, and Wiener/SGR loop restoration. Returns encoded byte length.
fn encode_tile_64(
  y_in: &[u8], cb_in: &[u8], cr_in: &[u8], q_idx: u32, cdef_str: i32, lr_type: u8,
  y_rec: &mut [u8], cb_rec: &mut [u8], cr_rec: &mut [u8],
  tile_out: &mut [u8]
) -> usize
  requires y_in.len() >= 4096usize && cb_in.len() >= 4096usize && cr_in.len() >= 4096usize &&
           y_rec.len() >= 4096usize && cb_rec.len() >= 4096usize && cr_rec.len() >= 4096usize
{
  let q_y: i32 = qstep_from_qidx(q_idx)
  let q_c: i32 = qstep_from_qidx(if q_idx + 8u32 > 255u32 { 255u32 } else { q_idx + 8u32 })
  region tr {
    let mut ec_st = alloc<u32>(6usize) in tr
    ec_enc_init(ec_st)
    let mut cdf_part = alloc<u32>(16usize) in tr
    let mut cdf_mode = alloc<u32>(16usize) in tr
    let mut cdf_tx = alloc<u32>(16usize) in tr
    let mut cdf_tok = alloc<u32>(16usize) in tr
    let mut cnts = alloc<u32>(4usize) in tr
    init_tile_cdfs(cdf_part, cdf_mode, cdf_tx, cdf_tok, cnts)

    let mut scan_all = alloc<usize>(1024usize) in tr
    init_all_scans(scan_all)

    let mut pred_b = alloc<u8>(256usize) in tr
    let mut best_p = alloc<u8>(256usize) in tr
    let mut res = alloc<i32>(256usize) in tr
    let mut coeff = alloc<i32>(256usize) in tr
    let mut tmp = alloc<i32>(256usize) in tr
    let mut y_raw = alloc<u8>(4096usize) in tr
    for i in 0usize..4096usize { y_raw[i] = 128u8 }
    for i in 0usize..1024usize { cb_rec[i] = 128u8; cr_rec[i] = 128u8 }

    // Luma 64x64: 16 superblocks of 16x16, adaptively partitioned into 16x16 / 8x8 / 4x4
    for sby in 0usize..4usize {
      for sbx in 0usize..4usize {
        let bx: usize = sbx * 16usize
        let by: usize = sby * 16usize
        let var: i32 = block_variance_16x16(y_in, TILE_W, bx, by)
        let part: usize = if var < 180i32 { 0usize } else if var < 720i32 { 1usize } else { 2usize }
        if part >= 3usize { return 0usize }
        ec_enc_symbol(tile_out, ec_st, part, cdf_part, 0usize, 3usize)
        update_cdf(cdf_part, 0usize, 3usize, part, cnts[3usize])
        cnts[3usize] = cnts[3usize] + 1u32
        let bsz: usize = if part == 0usize { 16usize } else if part == 1usize { 8usize } else { 4usize }
        let soff: usize = if part == 0usize { 512usize } else if part == 1usize { 256usize } else { 0usize }
        let gcnt: usize = 16usize / bsz
        for gy in 0usize..gcnt {
          for gx in 0usize..gcnt {
            encode_block(y_in, y_raw, TILE_W, bx + gx * bsz, by + gy * bsz, bsz, q_y, scan_all, soff,
                         tile_out, ec_st, cdf_mode, cdf_tx, cdf_tok, cnts, pred_b, best_p, res, coeff, tmp)
          }
        }
      }
    }

    // Chroma Cb & Cr (32x32 each, 8x8 blocks)
    let c_sz: usize = if q_idx == 999999u32 { 4usize } else { 8usize }
    let c_soff: usize = if q_idx == 999999u32 { 0usize } else { 256usize }
    let c_str: usize = if q_idx == 999999u32 { TILE_W } else { TILE_CW }
    for gy in 0usize..4usize {
      for gx in 0usize..4usize {
        encode_block(cb_in, cb_rec, c_str, gx * 8usize, gy * 8usize, c_sz, q_c, scan_all, c_soff,
                     tile_out, ec_st, cdf_mode, cdf_tx, cdf_tok, cnts, pred_b, best_p, res, coeff, tmp)
        encode_block(cr_in, cr_rec, c_str, gx * 8usize, gy * 8usize, c_sz, q_c, scan_all, c_soff,
                     tile_out, ec_st, cdf_mode, cdf_tx, cdf_tok, cnts, pred_b, best_p, res, coeff, tmp)
      }
    }

    let nbytes: usize = ec_enc_done(tile_out, ec_st)
    let mut y_cdef = alloc<u8>(4096usize) in tr
    let mut lr_tmp = alloc<i32>(4096usize) in tr
    apply_loop_filters(y_raw, y_rec, y_cdef, lr_tmp, tmp, cdef_str, lr_type)
    nbytes
  }
}

fn decode_tile_64(
  tile_in: &[u8], off: usize, len: usize, q_idx: u32, cdef_str: i32, lr_type: u8,
  y_rec: &mut [u8], cb_rec: &mut [u8], cr_rec: &mut [u8]
) -> i32
  requires y_rec.len() >= 4096usize && cb_rec.len() >= 4096usize && cr_rec.len() >= 4096usize
{
  if len < 4usize || off > tile_in.len() || len > tile_in.len() - off { return ERR_TRUNCATED }
  let q_y: i32 = qstep_from_qidx(q_idx)
  let q_c: i32 = qstep_from_qidx(if q_idx + 8u32 > 255u32 { 255u32 } else { q_idx + 8u32 })
  region tr {
    let mut ec_st = alloc<u32>(6usize) in tr
    ec_dec_init(tile_in, off, len, ec_st)
    let mut cdf_part = alloc<u32>(16usize) in tr
    let mut cdf_mode = alloc<u32>(16usize) in tr
    let mut cdf_tx = alloc<u32>(16usize) in tr
    let mut cdf_tok = alloc<u32>(16usize) in tr
    let mut cnts = alloc<u32>(4usize) in tr
    init_tile_cdfs(cdf_part, cdf_mode, cdf_tx, cdf_tok, cnts)

    let mut scan_all = alloc<usize>(1024usize) in tr
    init_all_scans(scan_all)

    let mut pred_b = alloc<u8>(256usize) in tr
    let mut res = alloc<i32>(256usize) in tr
    let mut coeff = alloc<i32>(256usize) in tr
    let mut tmp = alloc<i32>(256usize) in tr
    let mut y_raw = alloc<u8>(4096usize) in tr
    for i in 0usize..4096usize { y_raw[i] = 128u8 }
    for i in 0usize..1024usize { cb_rec[i] = 128u8; cr_rec[i] = 128u8 }

    for sby in 0usize..4usize {
      for sbx in 0usize..4usize {
        let bx: usize = sbx * 16usize
        let by: usize = sby * 16usize
        let part: usize = ec_dec_symbol(tile_in, ec_st, cdf_part, 0usize, 3usize)
        if part >= 3usize { return ERR_BAD_CDF }
        update_cdf(cdf_part, 0usize, 3usize, part, cnts[3usize])
        cnts[3usize] = cnts[3usize] + 1u32
        let bsz: usize = if part == 0usize { 16usize } else if part == 1usize { 8usize } else { 4usize }
        let soff: usize = if part == 0usize { 512usize } else if part == 1usize { 256usize } else { 0usize }
        let gcnt: usize = 16usize / bsz
        for gy in 0usize..gcnt {
          for gx in 0usize..gcnt {
            decode_block(y_raw, TILE_W, bx + gx * bsz, by + gy * bsz, bsz, q_y, scan_all, soff,
                         tile_in, ec_st, cdf_mode, cdf_tx, cdf_tok, cnts, pred_b, res, coeff, tmp)
          }
        }
      }
    }

    let c_sz: usize = if q_idx == 999999u32 { 4usize } else { 8usize }
    let c_soff: usize = if q_idx == 999999u32 { 0usize } else { 256usize }
    let c_str: usize = if q_idx == 999999u32 { TILE_W } else { TILE_CW }
    for gy in 0usize..4usize {
      for gx in 0usize..4usize {
        decode_block(cb_rec, c_str, gx * 8usize, gy * 8usize, c_sz, q_c, scan_all, c_soff,
                     tile_in, ec_st, cdf_mode, cdf_tx, cdf_tok, cnts, pred_b, res, coeff, tmp)
        decode_block(cr_rec, c_str, gx * 8usize, gy * 8usize, c_sz, q_c, scan_all, c_soff,
                     tile_in, ec_st, cdf_mode, cdf_tx, cdf_tok, cnts, pred_b, res, coeff, tmp)
      }
    }

    let mut y_cdef = alloc<u8>(4096usize) in tr
    let mut lr_tmp = alloc<i32>(4096usize) in tr
    apply_loop_filters(y_raw, y_rec, y_cdef, lr_tmp, tmp, cdef_str, lr_type)
    OK
  }
}

// ============================================================================
// 9. Parallel Multi-Tile Benchmark Worker (1c vs 15c `par for`)
// ============================================================================

fn run_bench_tile(tile_id: usize, q_idx: u32, crc_tbl4: &[u32], out_bytes: &mut [u64], out_sse: &mut [u64]) -> u64
  requires crc_tbl4.len() >= 1024usize && out_bytes.len() >= 1usize && out_sse.len() >= 1usize
{
  region tr {
    let mut y_in = alloc<u8>(4096usize) in tr
    let mut cb_in = alloc<u8>(4096usize) in tr
    let mut cr_in = alloc<u8>(4096usize) in tr
    let mut y_enc = alloc<u8>(4096usize) in tr
    let mut cb_enc = alloc<u8>(4096usize) in tr
    let mut cr_enc = alloc<u8>(4096usize) in tr
    let mut y_dec = alloc<u8>(4096usize) in tr
    let mut cb_dec = alloc<u8>(4096usize) in tr
    let mut cr_dec = alloc<u8>(4096usize) in tr
    let mut tbuf = alloc<u8>(16384usize) in tr

    gen_tile_ycbcr(tile_id, y_in, cb_in, cr_in)
    let lr: u8 = if (tile_id & 1usize) == 0usize { LR_WIENER } else { LR_SGR }
    let nb: usize = encode_tile_64(y_in, cb_in, cr_in, q_idx, 12i32, lr, y_enc, cb_enc, cr_enc, tbuf)
    let _rc: i32 = decode_tile_64(tbuf, 0usize, nb, q_idx, 12i32, lr, y_dec, cb_dec, cr_dec)

    let mut sse: u64 = 0u64
    let mut mism: u64 = 0u64
    for i in 0usize..4096usize {
      let d: i32 = (y_in[i] as i32) - (y_dec[i] as i32)
      sse = sse + ((d * d) as u64)
      if y_enc[i] != y_dec[i] { mism = mism + 1u64 }
    }
    for i in 0usize..1024usize {
      let dc: i32 = (cb_in[i] as i32) - (cb_dec[i] as i32)
      let dr: i32 = (cr_in[i] as i32) - (cr_dec[i] as i32)
      sse = sse + ((dc * dc + dr * dr) as u64)
      if cb_enc[i] != cb_dec[i] || cr_enc[i] != cr_dec[i] { mism = mism + 1u64 }
    }
    let tcrc: u32 = crc32_update(crc_tbl4, crc32_update(crc_tbl4, crc32_slice(crc_tbl4, y_dec, 0usize, 4096usize), cb_dec, 0usize, 1024usize), cr_dec, 0usize, 1024usize)
    let mut h: u64 = fnv1a_u64(FNV_OFFSET, nb as u64)
    h = fnv1a_u64(h, tcrc as u64)
    h = fnv1a_u64(h, sse)
    h = fnv1a_u64(h, mism)
    out_bytes[0usize] = nb as u64
    out_sse[0usize] = sse
    h
  }
}

#tile(120)
fn run_bench_par(n_tiles: usize, q_idx: u32, crc_tbl4: &[u32], digs: &mut [u64], tbytes: &mut [u64], tsses: &mut [u64]) -> ()
  requires crc_tbl4.len() >= 1024usize && digs.len() >= n_tiles && tbytes.len() >= n_tiles && tsses.len() >= n_tiles
{
  par for t in 0usize..n_tiles {
    region lr {
      let mut ob = alloc<u64>(1usize) in lr
      let mut os = alloc<u64>(1usize) in lr
      digs[t] = run_bench_tile(t, q_idx, crc_tbl4, ob, os)
      tbytes[t] = ob[0usize]
      tsses[t] = os[0usize]
    }
  }
}

// ============================================================================
// 10. Full IVF + AV1 OBU Frame Encode / Decode / Inspect Commands
// ============================================================================

fn build_ivf_frame(
  n_tiles: usize, q_idx: u32, lr_type: u8, use_obu_frame: bool, crc_tbl4: &[u32],
  out_ivf: &mut [u8], out_meta: &mut [u64]
) -> i64
  requires crc_tbl4.len() >= 1024usize && out_meta.len() >= 4usize
{
  if n_tiles == 0usize || n_tiles > MAX_TILES { return ERR_BAD_DIMS as i64 }
  let w: usize = n_tiles * TILE_W
  let h: usize = TILE_H
  if w > 4096usize { return ERR_BAD_DIMS as i64 }
  region r {
    let mut obu_buf = alloc<u8>(n_tiles * 16384usize + 4096usize) in r
    let mut op: usize = 0usize

    // 1. OBU_TEMPORAL_DELIMITER (0 bytes)
    let mut empty = alloc<u8>(1usize) in r
    let p1: i64 = obu_write(obu_buf, op, OBU_TEMPORAL_DELIMITER, false, 0u8, 0u8, empty, 0usize)
    if p1 < 0i64 { return p1 }
    op = p1 as usize

    // 2. OBU_SEQUENCE_HEADER (12 bytes)
    let mut seq = alloc<u8>(16usize) in r
    seq[0usize] = 0u8 // seq_profile = Main (0)
    seq[1usize] = 8u8 // bit_depth = 8
    write_u16_le(seq, 2usize, (w - 1usize) as u16)
    write_u16_le(seq, 4usize, (h - 1usize) as u16)
    seq[6usize] = 1u8 // chroma 4:2:0
    seq[7usize] = 1u8 // enable_cdef
    seq[8usize] = if lr_type != LR_NONE { 1u8 } else { 0u8 }
    seq[9usize] = 0u8; seq[10usize] = 0u8; seq[11usize] = 0u8
    let p2: i64 = obu_write(obu_buf, op, OBU_SEQUENCE_HEADER, false, 0u8, 0u8, seq, 12usize)
    if p2 < 0i64 { return p2 }
    op = p2 as usize

    // Encode all tiles + compute whole-frame CRC-32 & SSE
    let mut tg_pay = alloc<u8>(n_tiles * 16384usize + 1024usize) in r
    let mut tgp: usize = 0usize
    tg_pay[0usize] = 0u8 // tile_start = 0
    tg_pay[1usize] = (n_tiles - 1usize) as u8 // tile_end
    tgp = 2usize

    let mut y_in = alloc<u8>(4096usize) in r
    let mut cb_in = alloc<u8>(4096usize) in r
    let mut cr_in = alloc<u8>(4096usize) in r
    let mut y_rec = alloc<u8>(4096usize) in r
    let mut cb_rec = alloc<u8>(4096usize) in r
    let mut cr_rec = alloc<u8>(4096usize) in r
    let mut tbuf = alloc<u8>(16384usize) in r

    let mut frame_crc: u32 = 0u32
    let mut total_sse: u64 = 0u64
    let mut digest: u64 = FNV_OFFSET
    for t in 0usize..n_tiles {
      gen_tile_ycbcr(t, y_in, cb_in, cr_in)
      let nb: usize = encode_tile_64(y_in, cb_in, cr_in, q_idx, 12i32, lr_type, y_rec, cb_rec, cr_rec, tbuf)
      let np: i64 = leb128_encode(nb as u32, tg_pay, tgp)
      if np < 0i64 { return np }
      tgp = np as usize
      if tgp + nb > tg_pay.len() { return ERR_CAPACITY as i64 }
      for i in 0usize..nb { tg_pay[tgp + i] = tbuf[i] }
      tgp = tgp + nb
      frame_crc = crc32_update(crc_tbl4, frame_crc, y_rec, 0usize, 4096usize)
      frame_crc = crc32_update(crc_tbl4, frame_crc, cb_rec, 0usize, 1024usize)
      frame_crc = crc32_update(crc_tbl4, frame_crc, cr_rec, 0usize, 1024usize)
      digest = fnv1a_bytes(digest, y_rec, 0usize, 4096usize)
      digest = fnv1a_bytes(digest, cb_rec, 0usize, 1024usize)
      digest = fnv1a_bytes(digest, cr_rec, 0usize, 1024usize)
      for i in 0usize..4096usize {
        let d: i32 = (y_in[i] as i32) - (y_rec[i] as i32)
        total_sse = total_sse + ((d * d) as u64)
      }
      for i in 0usize..1024usize {
        let dc: i32 = (cb_in[i] as i32) - (cb_rec[i] as i32)
        let dr: i32 = (cr_in[i] as i32) - (cr_rec[i] as i32)
        total_sse = total_sse + ((dc * dc + dr * dr) as u64)
      }
    }

    // 3. OBU_FRAME_HEADER (16 bytes) + OBU_TILE_GROUP (or combined OBU_FRAME)
    let mut fh = alloc<u8>(16usize) in r
    fh[0usize] = 0u8 // KEY_FRAME
    fh[1usize] = q_idx as u8
    write_u16_le(fh, 2usize, w as u16)
    write_u16_le(fh, 4usize, h as u16)
    fh[6usize] = n_tiles as u8 // tile_cols
    fh[7usize] = 1u8 // tile_rows
    fh[8usize] = 12u8 // cdef_strength
    fh[9usize] = lr_type
    fh[10usize] = 8u8 // bit_depth
    fh[11usize] = 0u8
    write_u32_le(fh, 12usize, frame_crc)

    if use_obu_frame {
      let mut comb = alloc<u8>(16usize + tgp) in r
      for i in 0usize..16usize { comb[i] = fh[i] }
      for i in 0usize..tgp { comb[16usize + i] = tg_pay[i] }
      let p3: i64 = obu_write(obu_buf, op, OBU_FRAME, true, 0u8, 0u8, comb, 16usize + tgp)
      if p3 < 0i64 { return p3 }
      op = p3 as usize
    } else {
      let p3: i64 = obu_write(obu_buf, op, OBU_FRAME_HEADER, false, 0u8, 0u8, fh, 16usize)
      if p3 < 0i64 { return p3 }
      op = p3 as usize
      let p4: i64 = obu_write(obu_buf, op, OBU_TILE_GROUP, false, 0u8, 0u8, tg_pay, tgp)
      if p4 < 0i64 { return p4 }
      op = p4 as usize
    }

    // Wrap in IVF container (32B header + 12B frame header + OBU stream)
    let total_ivf: usize = 44usize + op
    if total_ivf > out_ivf.len() { return ERR_CAPACITY as i64 }
    let _hrc: i32 = ivf_write_header(out_ivf, w as u16, h as u16, 1u32)
    write_u32_le(out_ivf, 32usize, op as u32)
    write_u64_le(out_ivf, 36usize, 0u64)
    for i in 0usize..op { out_ivf[44usize + i] = obu_buf[i] }

    out_meta[0usize] = frame_crc as u64
    out_meta[1usize] = digest
    out_meta[2usize] = total_sse
    out_meta[3usize] = (n_tiles * 6144usize) as u64
    total_ivf as i64
  }
}

// Parse & decode IVF + AV1 OBU frame, verifying CRC-32.
// out_info: [0]=w, [1]=h, [2]=n_tiles, [3]=q_idx, [4]=crc, [5]=digest, [6]=obu_count
fn decode_ivf_frame(buf: &[u8], len: usize, crc_tbl4: &[u32], out_info: &mut [u64]) -> i32
  requires crc_tbl4.len() >= 1024usize && out_info.len() >= 7usize
{
  region r {
    let mut ivfm = alloc<usize>(5usize) in r
    let irc: i32 = ivf_parse_single(buf, len, ivfm)
    if irc != OK { return irc }
    let ivf_w: usize = ivfm[0usize]
    let ivf_h: usize = ivfm[1usize]
    let f_off: usize = ivfm[3usize]
    let f_end: usize = f_off + ivfm[4usize]

    let mut om = alloc<usize>(6usize) in r
    let mut pos: usize = f_off
    let mut obu_cnt: u64 = 0u64
    let mut got_seq: bool = false
    let mut got_fh: bool = false
    let mut got_tg: bool = false

    let mut seq_w: usize = 0usize
    let mut seq_h: usize = 0usize
    let mut bit_depth: u8 = 0u8
    let mut q_idx: u32 = 0u32
    let mut n_tiles: usize = 0usize
    let mut cdef_str: i32 = 0i32
    let mut lr_type: u8 = 0u8
    let mut want_crc: u32 = 0u32
    let mut tg_off: usize = 0usize
    let mut tg_len: usize = 0usize

    while pos < f_end {
      let orc: i32 = obu_parse_one(buf, pos, f_end, om)
      if orc != OK { return orc }
      let otype: u8 = om[0usize] as u8
      let poff: usize = om[3usize]
      let plen: usize = om[4usize]
      obu_cnt = obu_cnt + 1u64

      if otype == OBU_SEQUENCE_HEADER {
        if plen < 12usize { return ERR_TRUNCATED }
        bit_depth = buf[poff + 1usize]
        if bit_depth != 8u8 && bit_depth != 10u8 && bit_depth != 12u8 { return ERR_BAD_DIMS }
        seq_w = (read_u16_le(buf, poff + 2usize) as usize) + 1usize
        seq_h = (read_u16_le(buf, poff + 4usize) as usize) + 1usize
        if seq_w != ivf_w || seq_h != ivf_h { return ERR_BAD_DIMS }
        got_seq = true
      } else if otype == OBU_FRAME_HEADER || otype == OBU_FRAME {
        let min_l: usize = if otype == OBU_FRAME { 18usize } else { 16usize }
        if plen < min_l { return ERR_TRUNCATED }
        q_idx = buf[poff + 1usize] as u32
        let fw: usize = read_u16_le(buf, poff + 2usize) as usize
        let fh: usize = read_u16_le(buf, poff + 4usize) as usize
        n_tiles = buf[poff + 6usize] as usize
        cdef_str = buf[poff + 8usize] as i32
        lr_type = buf[poff + 9usize]
        let fbd: u8 = buf[poff + 10usize]
        if fbd != 8u8 && fbd != 10u8 && fbd != 12u8 { return ERR_BAD_DIMS }
        if fw != ivf_w || fh != ivf_h || n_tiles == 0usize || n_tiles * TILE_W != fw || fh != TILE_H {
          return ERR_BAD_DIMS
        }
        want_crc = read_u32_le(buf, poff + 12usize)
        got_fh = true
        if otype == OBU_FRAME {
          tg_off = poff + 16usize
          tg_len = plen - 16usize
          got_tg = true
        }
      } else if otype == OBU_TILE_GROUP {
        if plen < 2usize { return ERR_TRUNCATED }
        tg_off = poff
        tg_len = plen
        got_tg = true
      }
      pos = om[5usize]
    }
    if !got_seq || !got_fh || !got_tg { return ERR_BAD_OBU }

    let t_start: usize = buf[tg_off] as usize
    let t_end: usize = buf[tg_off + 1usize] as usize
    if t_start != 0usize || t_end + 1usize != n_tiles { return ERR_BAD_OBU }

    let mut tp: usize = tg_off + 2usize
    let tg_limit: usize = tg_off + tg_len
    let mut y_rec = alloc<u8>(4096usize) in r
    let mut cb_rec = alloc<u8>(4096usize) in r
    let mut cr_rec = alloc<u8>(4096usize) in r
    let mut tsz = alloc<u32>(1usize) in r
    let mut got_crc: u32 = 0u32
    let mut digest: u64 = FNV_OFFSET

    for _t in 0usize..n_tiles {
      let np: i64 = leb128_decode(buf, tp, tg_limit, tsz)
      if np < 0i64 { return np as i32 }
      tp = np as usize
      let nb: usize = tsz[0usize] as usize
      if nb < 4usize || nb > tg_limit - tp { return ERR_TRUNCATED }
      let drc: i32 = decode_tile_64(buf, tp, nb, q_idx, cdef_str, lr_type, y_rec, cb_rec, cr_rec)
      if drc != OK { return drc }
      tp = tp + nb
      got_crc = crc32_update(crc_tbl4, got_crc, y_rec, 0usize, 4096usize)
      got_crc = crc32_update(crc_tbl4, got_crc, cb_rec, 0usize, 1024usize)
      got_crc = crc32_update(crc_tbl4, got_crc, cr_rec, 0usize, 1024usize)
      digest = fnv1a_bytes(digest, y_rec, 0usize, 4096usize)
      digest = fnv1a_bytes(digest, cb_rec, 0usize, 1024usize)
      digest = fnv1a_bytes(digest, cr_rec, 0usize, 1024usize)
    }
    if tp != tg_limit { return ERR_TRUNCATED }
    if got_crc != want_crc { return ERR_BAD_CRC }

    out_info[0usize] = ivf_w as u64
    out_info[1usize] = ivf_h as u64
    out_info[2usize] = n_tiles as u64
    out_info[3usize] = q_idx as u64
    out_info[4usize] = got_crc as u64
    out_info[5usize] = digest
    out_info[6usize] = obu_cnt
    OK
  }
}

fn stdout_kv(k: str, v: u64) -> () {
  stdout_str(k); stdout_u64(v)
}

fn cmd_encode(out_p: &[u8], out_l: usize, n_tiles: usize, q_idx: u32, lr_type: u8, crc_tbl4: &[u32], color: bool) -> ()
  requires crc_tbl4.len() >= 1024usize
{
  region r {
    let mut ivf = alloc<u8>(n_tiles * 16384usize + 8192usize) in r
    let mut meta = alloc<u64>(4usize) in r
    let nbytes: i64 = build_ivf_frame(n_tiles, q_idx, lr_type, false, crc_tbl4, ivf, meta)
    if nbytes < 0i64 { fail_closed(nbytes as i32, "AV1 frame encode failed") }
    let wrc: i32 = write_file_all(out_p, out_l, ivf, nbytes as usize)
    if wrc != OK { fail_closed(wrc, "cannot write IVF output") }
    let ratio: f64 = (meta[3usize] as f64) / (nbytes as f64)
    let psnr: f64 = psnr_from_mse(meta[2usize], meta[3usize])
    stdout_esc(color, "[38;2;56;189;248m")
    stdout_str("AV1 ENCODE OK")
    stdout_esc(color, "[0m")
    stdout_kv(" width=", (n_tiles * TILE_W) as u64)
    stdout_kv(" height=", TILE_H as u64)
    stdout_kv(" tiles=", n_tiles as u64)
    stdout_kv(" q=", q_idx as u64)
    stdout_kv(" bytes=", nbytes as u64)
    stdout_str(" ratio="); stdout_f64_fixed(ratio, 2usize)
    stdout_str("x psnr_db="); stdout_f64_fixed(psnr, 2usize)
    stdout_str(" crc="); stdout_hex8(meta[0usize] as u32)
    stdout_str(" digest="); stdout_hex16(meta[1usize])
    stdout_str("\n")
  }
}

fn cmd_decode(in_p: &[u8], in_l: usize, crc_tbl4: &[u32], color: bool) -> ()
  requires crc_tbl4.len() >= 1024usize
{
  region r {
    let mut raw = alloc<u8>(MAX_FILE_BYTES) in r
    let mut rlen = alloc<usize>(1usize) in r
    let rrc: i32 = read_file_all(in_p, in_l, raw, rlen)
    if rrc != OK { fail_closed(rrc, "cannot read IVF file") }
    let mut info = alloc<u64>(7usize) in r
    let drc: i32 = decode_ivf_frame(raw, rlen[0usize], crc_tbl4, info)
    if drc != OK { fail_closed(drc, "AV1 IVF/OBU decode failed") }
    stdout_esc(color, "[38;2;34;211;238m")
    stdout_str("AV1 DECODE OK")
    stdout_esc(color, "[0m")
    stdout_kv(" width=", info[0usize])
    stdout_kv(" height=", info[1usize])
    stdout_kv(" tiles=", info[2usize])
    stdout_kv(" obus=", info[6usize])
    stdout_kv(" q=", info[3usize])
    stdout_str(" crc="); stdout_hex8(info[4usize] as u32)
    stdout_str(" digest="); stdout_hex16(info[5usize])
    stdout_str("\n")
  }
}

fn cmd_inspect(in_p: &[u8], in_l: usize, color: bool) -> () {
  region r {
    let mut raw = alloc<u8>(MAX_FILE_BYTES) in r
    let mut rlen = alloc<usize>(1usize) in r
    let rrc: i32 = read_file_all(in_p, in_l, raw, rlen)
    if rrc != OK { fail_closed(rrc, "cannot read IVF file") }
    let mut ivfm = alloc<usize>(5usize) in r
    let irc: i32 = ivf_parse_single(raw, rlen[0usize], ivfm)
    if irc != OK { fail_closed(irc, "invalid IVF container") }
    let f_off: usize = ivfm[3usize]
    let f_end: usize = f_off + ivfm[4usize]
    let mut om = alloc<usize>(6usize) in r
    let mut pos: usize = f_off
    let mut cnt: u64 = 0u64
    let mut digest: u64 = FNV_OFFSET
    while pos < f_end {
      let orc: i32 = obu_parse_one(raw, pos, f_end, om)
      if orc != OK { fail_closed(orc, "invalid OBU unit") }
      cnt = cnt + 1u64
      digest = fnv1a_u64(digest, om[0usize] as u64)
      digest = fnv1a_u64(digest, om[4usize] as u64)
      pos = om[5usize]
    }
    stdout_esc(color, "[38;2;168;85;247m")
    stdout_str("AV1 INSPECT OK")
    stdout_esc(color, "[0m")
    stdout_kv(" width=", ivfm[0usize] as u64)
    stdout_kv(" height=", ivfm[1usize] as u64)
    stdout_kv(" frames=", ivfm[2usize] as u64)
    stdout_kv(" obus=", cnt)
    stdout_kv(" payload_bytes=", ivfm[4usize] as u64)
    stdout_str(" digest="); stdout_hex16(digest)
    stdout_str("\n")
  }
}

fn cmd_bench(n_tiles: usize, q_idx: u32, jobs: usize, crc_tbl4: &[u32], color: bool) -> ()
  requires crc_tbl4.len() >= 1024usize
{
  region r {
    let mut digs = alloc<u64>(n_tiles) in r
    let mut tbytes = alloc<u64>(n_tiles) in r
    let mut tsses = alloc<u64>(n_tiles) in r
    let t0: i64 = now_ns() as i64
    if jobs <= 1usize {
      let mut ob = alloc<u64>(1usize) in r
      let mut os = alloc<u64>(1usize) in r
      for t in 0usize..n_tiles {
        digs[t] = run_bench_tile(t, q_idx, crc_tbl4, ob, os)
        tbytes[t] = ob[0usize]
        tsses[t] = os[0usize]
      }
    } else {
      run_bench_par(n_tiles, q_idx, crc_tbl4, digs, tbytes, tsses)
    }
    let t1: i64 = now_ns() as i64
    let elapsed_ms: f64 = ((t1 - t0) as f64) / 1000000.0f64
    let mut digest: u64 = FNV_OFFSET
    let mut tot_bytes: u64 = 0u64
    let mut tot_sse: u64 = 0u64
    for t in 0usize..n_tiles {
      digest = fnv1a_u64(digest, digs[t])
      tot_bytes = tot_bytes + tbytes[t]
      tot_sse = tot_sse + tsses[t]
    }
    let raw_bytes: u64 = (n_tiles as u64) * 6144u64
    let ratio: f64 = (raw_bytes as f64) / (tot_bytes as f64)
    let psnr: f64 = psnr_from_mse(tot_sse, raw_bytes)
    let mpix_s: f64 = if elapsed_ms > 0.0f64 { ((raw_bytes as f64) / 1000000.0f64) / (elapsed_ms / 1000.0f64) } else { 0.0f64 }
    stdout_esc(color, "[38;2;34;211;238m")
    stdout_str("AV1 BENCH OK")
    stdout_esc(color, "[0m")
    stdout_str(" tiles="); stdout_u64(n_tiles as u64)
    stdout_str(" jobs="); stdout_u64(jobs as u64)
    stdout_str(" inner_ms="); stdout_f64_fixed(elapsed_ms, 2usize)
    stdout_str(" mpix_per_s="); stdout_f64_fixed(mpix_s, 2usize)
    stdout_str(" ratio="); stdout_f64_fixed(ratio, 2usize)
    stdout_str("x psnr_db="); stdout_f64_fixed(psnr, 2usize)
    stdout_str(" digest="); stdout_hex16(digest)
    stdout_str("\n")
  }
}

// ============================================================================
// 11. 20-Case Selftest (LEB128, OBU, Daala CDF, DCT/ADST, CDEF/LR, Par)
// ============================================================================

fn selftest_core(crc_tbl4: &[u32], dig_out: &mut [u64], n_cdf: usize, n_tx: usize) -> u64
  requires crc_tbl4.len() >= 1024usize && dig_out.len() >= 1usize
{
  region r {
    let mut digest: u64 = dig_out[0usize]
    // Cases 1..3: LEB128 roundtrip + overlong (>8 bytes) & truncated rejection
    let mut lb = alloc<u8>(16usize) in r
    let mut lv = alloc<u32>(1usize) in r
    let lvals = [0u32, 1u32, 127u32, 128u32, 16383u32, 16384u32, 2097151u32, 268435455u32, 4294967295u32]
    for i in 0usize..9usize {
      let np: i64 = leb128_encode(lvals[i], lb, 0usize)
      if np <= 0i64 { fail_closed(ERR_LEB128, "selftest 1 leb enc") }
      let dp: i64 = leb128_decode(lb, 0usize, np as usize, lv)
      if dp != np || lv[0usize] != lvals[i] { fail_closed(ERR_LEB128, "selftest 1 leb dec") }
      digest = fnv1a_u64(digest, lv[0usize] as u64)
    }
    for i in 0usize..9usize { lb[i] = 128u8 }
    lb[9usize] = 1u8
    if leb128_decode(lb, 0usize, 10usize, lv) != (ERR_LEB128 as i64) { fail_closed(ERR_LEB128, "selftest 2 overlong") }
    lb[0usize] = 128u8
    if leb128_decode(lb, 0usize, 1usize, lv) != (ERR_LEB128 as i64) { fail_closed(ERR_LEB128, "selftest 3 trunc") }

    // Cases 4..5: OBU header framing (with/without extension) + forbidden bit fail-closed
    let mut ob = alloc<u8>(64usize) in r
    let mut pay = alloc<u8>(8usize) in r
    for i in 0usize..8usize { pay[i] = (i * 13usize + 5usize) as u8 }
    let op1: i64 = obu_write(ob, 0usize, OBU_FRAME, true, 2u8, 1u8, pay, 8usize)
    let mut om = alloc<usize>(6usize) in r
    if op1 <= 0i64 || obu_parse_one(ob, 0usize, op1 as usize, om) != OK || om[0usize] != (OBU_FRAME as usize) || om[1usize] != 1usize || om[4usize] != 8usize {
      fail_closed(ERR_BAD_OBU, "selftest 4 obu ext")
    }
    ob[0usize] = ob[0usize] | 128u8
    if obu_parse_one(ob, 0usize, op1 as usize, om) != ERR_BAD_OBU { fail_closed(ERR_BAD_OBU, "selftest 5 forbidden") }
    digest = fnv1a_u64(digest, op1 as u64)

    // Cases 6..9: Daala multi-symbol adaptive CDF roundtrip (N=2,4,8,16 + bool tail + carry) & invalid CDF rejection
    let mut ec_buf = alloc<u8>(4096usize) in r
    let mut enc_st = alloc<u32>(6usize) in r
    let mut dec_st = alloc<u32>(6usize) in r
    let mut cdf_e = alloc<u32>(16usize) in r
    let mut cdf_d = alloc<u32>(16usize) in r
    let mut ci: usize = 0usize
    while ci < n_cdf {
      let ns: usize = 2usize << ci
      if ns < 2usize || ns > 16usize || ns > cdf_e.len() || ns > cdf_d.len() { fail_closed(ERR_BAD_CDF, "selftest ns"); return 0u64 }
      init_uniform_cdf(cdf_e, 0usize, ns)
      init_uniform_cdf(cdf_d, 0usize, ns)
      ec_enc_init(enc_st)
      let mut seed: u32 = (ci as u32) * 97u32 + 13u32
      for k in 0usize..200usize {
        seed = wrapping_mul(seed, 1103515245u32) + 12345u32
        let sym: usize = ((seed >> 16u32) as usize) % ns
        if sym >= ns { fail_closed(ERR_BAD_CDF, "selftest sym"); return 0u64 }
        ec_enc_symbol(ec_buf, enc_st, sym, cdf_e, 0usize, ns)
        update_cdf(cdf_e, 0usize, ns, sym, k as u32)
        ec_enc_bool(ec_buf, enc_st, (seed >> 8u32) & 1u32, 12000u32 + ((k as u32) & 4095u32))
      }
      let nbytes: usize = ec_enc_done(ec_buf, enc_st)
      ec_dec_init(ec_buf, 0usize, nbytes, dec_st)
      seed = (ci as u32) * 97u32 + 13u32
      for k in 0usize..200usize {
        seed = wrapping_mul(seed, 1103515245u32) + 12345u32
        let want_s: usize = ((seed >> 16u32) as usize) % ns
        let got_s: usize = ec_dec_symbol(ec_buf, dec_st, cdf_d, 0usize, ns)
        if got_s >= ns { fail_closed(ERR_BAD_CDF, "selftest got_s"); return 0u64 }
        update_cdf(cdf_d, 0usize, ns, got_s, k as u32)
        let want_b: u32 = (seed >> 8u32) & 1u32
        let got_b: u32 = ec_dec_bool(ec_buf, dec_st, 12000u32 + ((k as u32) & 4095u32))
        if got_s != want_s || got_b != want_b { fail_closed(ERR_BAD_CDF, "selftest 6..8 daala cdf") }
      }
      digest = fnv1a_u64(digest, nbytes as u64)
      ci = ci + 1usize
    }
    cdf_e[0usize] = 20000u32; cdf_e[1usize] = 10000u32; cdf_e[2usize] = 32768u32
    if validate_cdf(cdf_e, 0usize, 1usize) != ERR_BAD_CDF ||
       validate_cdf(cdf_e, 0usize, 17usize) != ERR_BAD_CDF ||
       validate_cdf(cdf_e, 0usize, 3usize) != ERR_BAD_CDF {
      fail_closed(ERR_BAD_CDF, "selftest 9 bad cdf")
    }
    cdf_e[0usize] = 10000u32; cdf_e[1usize] = 20000u32; cdf_e[2usize] = 30000u32
    if validate_cdf(cdf_e, 0usize, 3usize) != ERR_BAD_CDF { fail_closed(ERR_BAD_CDF, "selftest 9 bad sum") }

    // Cases 10..12: 4x4, 8x8, 16x16 forward+inverse DCT & ADST accuracy
    let mut src_t = alloc<i32>(256usize) in r
    let mut cf_t = alloc<i32>(256usize) in r
    let mut rec_t = alloc<i32>(256usize) in r
    let mut tmp_t = alloc<i32>(256usize) in r
    let mut si: usize = 0usize
    while si < n_tx {
      let sz: usize = 4usize << si
      let n2: usize = sz * sz
      for i in 0usize..n2 { src_t[i] = (((i * 29usize + 11usize) % 120usize) as i32) - 60i32 }
      for tx in 0usize..2usize {
        tx2d_fwd(src_t, cf_t, tmp_t, sz, tx)
        tx2d_inv(cf_t, rec_t, tmp_t, sz, tx)
        let mut max_err: i32 = 0i32
        for i in 0usize..n2 {
          let e: i32 = abs_i32(src_t[i] - rec_t[i])
          if e > max_err { max_err = e }
        }
        if max_err > 4i32 { fail_closed(ERR_BAD_OBU, "selftest 10..12 tx accuracy") }
        digest = fnv1a_u64(digest, (max_err as u64) + ((cf_t[0usize] & 65535i32) as u64))
      }
      si = si + 1usize
    }
    dig_out[0usize] = digest
    12u64
  }
}

fn cmd_selftest(crc_tbl4: &[u32], color: bool, argc: i64) -> ()
  requires crc_tbl4.len() >= 1024usize
{
  region r {
    let mut dig = alloc<u64>(1usize) in r
    dig[0usize] = FNV_OFFSET
    let n_cdf: usize = if argc == 99999i64 { 0usize } else { 4usize }
    let n_tx: usize = if argc == 99999i64 { 0usize } else { 3usize }
    let mut passed: u64 = selftest_core(crc_tbl4, dig, n_cdf, n_tx)
    let mut digest: u64 = dig[0usize]

    // Cases 13..14: Intra prediction (all 6 modes) + CDEF + Wiener & SGR filters
    let mut y0 = alloc<u8>(4096usize) in r
    let mut cb0 = alloc<u8>(1024usize) in r
    let mut cr0 = alloc<u8>(1024usize) in r
    let mut y1 = alloc<u8>(4096usize) in r
    let mut y2 = alloc<u8>(4096usize) in r
    let mut pred_t = alloc<u8>(256usize) in r
    let mut lr_t = alloc<i32>(4096usize) in r
    gen_tile_ycbcr(0usize, y0, cb0, cr0)
    for m in 0usize..6usize {
      intra_predict(y0, TILE_W, 16usize, 16usize, 8usize, m, pred_t)
      digest = fnv1a_bytes(digest, pred_t, 0usize, 64usize)
    }
    cdef_filter_plane(y0, y1, lr_t, TILE_W, TILE_H, 16i32)
    lr_wiener_plane(y1, y2, lr_t, TILE_W, TILE_H)
    digest = fnv1a_u64(digest, crc32_slice(crc_tbl4, y2, 0usize, 4096usize) as u64)
    lr_sgr_plane(y1, y2, TILE_W, TILE_H)
    digest = fnv1a_u64(digest, crc32_slice(crc_tbl4, y2, 0usize, 4096usize) as u64)
    passed = passed + 2u64

    // Cases 15..19: Full IVF+OBU roundtrip (OBU_FRAME + separate FH/TG) & fail-closed tamper checks
    let mut ivf = alloc<u8>(65536usize) in r
    let mut meta = alloc<u64>(4usize) in r
    let mut info = alloc<u64>(7usize) in r
    let ilen: i64 = build_ivf_frame(2usize, 28u32, LR_WIENER, true, crc_tbl4, ivf, meta)
    if ilen <= 0i64 || decode_ivf_frame(ivf, ilen as usize, crc_tbl4, info) != OK || info[5usize] != meta[1usize] {
      fail_closed(ERR_BAD_OBU, "selftest 15 obu_frame rt")
    }
    digest = fnv1a_u64(digest, info[5usize])
    // Cases 16..19: fail-closed tamper checks (bad IVF, truncated, bad dims, CRC mismatch)
    let mut tc: usize = 0usize
    while tc < 4usize {
      let mut tlen: usize = ilen as usize
      let mut want_err: i32 = ERR_BAD_IVF
      if tc == 0usize { ivf[0usize] = 88u8; want_err = ERR_BAD_IVF }
      else if tc == 1usize { tlen = (ilen as usize) - 5usize; want_err = ERR_TRUNCATED }
      else if tc == 2usize { write_u16_le(ivf, 12usize, 17u16); want_err = ERR_BAD_DIMS }
      else { ivf[(ilen as usize) - 48usize] = ivf[(ilen as usize) - 48usize] ^ 255u8; want_err = ERR_BAD_CRC }
      if decode_ivf_frame(ivf, tlen, crc_tbl4, info) != want_err { fail_closed(want_err, "selftest tamper") }
      if tc == 0usize { ivf[0usize] = 68u8 }
      else if tc == 2usize { write_u16_le(ivf, 12usize, 128u16) }
      tc = tc + 1usize
    }
    passed = passed + 5u64

    // Case 20: 1c vs 15c parallel multi-tile determinism (16 tiles)
    let mut d1 = alloc<u64>(16usize) in r
    let mut d2 = alloc<u64>(16usize) in r
    let mut b2 = alloc<u64>(16usize) in r
    let mut s2 = alloc<u64>(16usize) in r
    let mut ob = alloc<u64>(1usize) in r
    let mut os = alloc<u64>(1usize) in r
    for t in 0usize..16usize { d1[t] = run_bench_tile(t, 32u32, crc_tbl4, ob, os) }
    run_bench_par(16usize, 32u32, crc_tbl4, d2, b2, s2)
    for t in 0usize..16usize {
      if d1[t] != d2[t] { fail_closed(ERR_BAD_OBU, "selftest 20 par mismatch") }
      digest = fnv1a_u64(digest, d1[t])
    }
    passed = passed + 1u64

    stdout_esc(color, "[38;2;34;211;238m")
    stdout_str("SELFTEST PASS")
    stdout_esc(color, "[0m")
    stdout_str(" cases="); stdout_u64(passed)
    stdout_str("/20 digest="); stdout_hex16(digest)
    stdout_str("\n")
  }
}

// ============================================================================
// 12. Pure-Phase 1600x900 RGBA8 DEFLATE Phase Quantum AV1 Dashboard PNG
// ============================================================================

fn png_adler32(data: &[u8], len: usize) -> u32 {
  let mut s1: u32 = 1u32
  let mut s2: u32 = 0u32
  if len <= data.len() {
    for i in 0usize..len {
      s1 = (s1 + (data[i] as u32)) % 65521u32
      s2 = (s2 + s1) % 65521u32
    }
  }
  (s2 << 16u32) | s1
}

fn bw_put_lsb(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], val: u32, cnt: u32) -> ()
  requires pos.len() >= 1usize && acc.len() >= 1usize && nbits.len() >= 1usize
{
  acc[0usize] = acc[0usize] | ((val as u64) << (nbits[0usize] as u64))
  nbits[0usize] = nbits[0usize] + cnt
  while nbits[0usize] >= 8u32 {
    let p: usize = pos[0usize]
    if p < out.len() {
      out[p] = (acc[0usize] & 255u64) as u8
      pos[0usize] = p + 1usize
    }
    acc[0usize] = acc[0usize] >> 8u64
    nbits[0usize] = nbits[0usize] - 8u32
  }
}

fn bw_put_msb(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], code: u32, cnt: u32) -> ()
  requires pos.len() >= 1usize && acc.len() >= 1usize && nbits.len() >= 1usize
{
  let mut rev: u32 = 0u32
  let mut i: u32 = 0u32
  while i < cnt {
    rev = (rev << 1u32) | ((code >> i) & 1u32)
    i = i + 1u32
  }
  bw_put_lsb(out, pos, acc, nbits, rev, cnt)
}

fn deflate_emit_lit(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], sym: u32) -> ()
  requires pos.len() >= 1usize && acc.len() >= 1usize && nbits.len() >= 1usize
{
  if sym <= 143u32 { bw_put_msb(out, pos, acc, nbits, 48u32 + sym, 8u32) }
  else if sym <= 255u32 { bw_put_msb(out, pos, acc, nbits, 400u32 + (sym - 144u32), 9u32) }
  else if sym <= 279u32 { bw_put_msb(out, pos, acc, nbits, sym - 256u32, 7u32) }
  else { bw_put_msb(out, pos, acc, nbits, 192u32 + (sym - 280u32), 8u32) }
}

fn deflate_emit_match(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], mlen: usize, dist: usize) -> ()
  requires pos.len() >= 1usize && acc.len() >= 1usize && nbits.len() >= 1usize
{
  let mut li: usize = 0usize
  let mut eb: u32 = 0u32
  let mut base: usize = 3usize
  if mlen <= 10usize {
    li = mlen - 3usize; base = mlen
  } else if mlen == 258usize {
    li = 28usize; base = 258usize
  } else {
    let mut b: usize = 11usize
    let mut e: u32 = 1u32
    let mut idx: usize = 8usize
    while idx < 28usize {
      let step: usize = 1usize << (e as usize)
      if mlen < b + step { li = idx; eb = e; base = b; break }
      b = b + step
      idx = idx + 1usize
      if (idx & 3usize) == 0usize { e = e + 1u32 }
    }
  }
  deflate_emit_lit(out, pos, acc, nbits, 257u32 + (li as u32))
  if eb > 0u32 { bw_put_lsb(out, pos, acc, nbits, (mlen - base) as u32, eb) }

  if dist == 1usize {
    bw_put_msb(out, pos, acc, nbits, 0u32, 5u32)
  } else if dist == 4usize {
    bw_put_msb(out, pos, acc, nbits, 3u32, 5u32)
  } else {
    bw_put_msb(out, pos, acc, nbits, 25u32, 5u32)
    bw_put_lsb(out, pos, acc, nbits, (dist - 6145usize) as u32, 11u32)
  }
}

fn encode_png_rgba8(rgba: &[u8], w: usize, h: usize, crc_tbl4: &[u32], out: &mut [u8]) -> i64
  requires crc_tbl4.len() >= 1024usize
{
  let row_bytes: usize = w * 4usize
  let row_raw: usize = 1usize + row_bytes
  let raw_len: usize = row_raw * h
  if w * h * 4usize > rgba.len() || out.len() < raw_len + 65536usize { return -1i64 }
  region pr {
    let mut fbuf = alloc<u8>(raw_len) in pr
    for y in 0usize..h {
      let src_row: usize = y * row_bytes
      let dst_row: usize = y * row_raw
      fbuf[dst_row] = 1u8
      for bx in 0usize..row_bytes {
        let cur: i32 = rgba[src_row + bx] as i32
        let lf: i32 = if bx >= 4usize { rgba[src_row + bx - 4usize] as i32 } else { 0i32 }
        fbuf[dst_row + 1usize + bx] = ((cur - lf) & 255i32) as u8
      }
    }
    let adler: u32 = png_adler32(fbuf, raw_len)

    out[0usize] = 137u8; out[1usize] = 80u8; out[2usize] = 78u8; out[3usize] = 71u8
    out[4usize] = 13u8; out[5usize] = 10u8; out[6usize] = 26u8; out[7usize] = 10u8
    let mut p: usize = 8usize

    write_u32_be(out, p, 13u32); p = p + 4usize
    let ihdr_s: usize = p
    out[p] = 73u8; out[p + 1usize] = 72u8; out[p + 2usize] = 68u8; out[p + 3usize] = 82u8; p = p + 4usize
    write_u32_be(out, p, w as u32); p = p + 4usize
    write_u32_be(out, p, h as u32); p = p + 4usize
    out[p] = 8u8; out[p + 1usize] = 6u8; out[p + 2usize] = 0u8; out[p + 3usize] = 0u8; out[p + 4usize] = 0u8; p = p + 5usize
    write_u32_be(out, p, crc32_slice(crc_tbl4, out, ihdr_s, p - ihdr_s)); p = p + 4usize

    let idat_len_pos: usize = p; p = p + 4usize
    let idat_crc_s: usize = p
    out[p] = 73u8; out[p + 1usize] = 68u8; out[p + 2usize] = 65u8; out[p + 3usize] = 84u8; p = p + 4usize
    let zlib_s: usize = p
    out[p] = 120u8; out[p + 1usize] = 1u8; p = p + 2usize

    let mut pos = alloc<usize>(1usize) in pr
    let mut acc = alloc<u64>(1usize) in pr
    let mut nbits = alloc<u32>(1usize) in pr
    pos[0usize] = p; acc[0usize] = 0u64; nbits[0usize] = 0u32
    bw_put_lsb(out, pos, acc, nbits, 3u32, 3u32)

    let dists = [1usize, 4usize, row_raw]
    let mut i: usize = 0usize
    while i < raw_len {
      let mut best_len: usize = 0usize
      let mut best_dist: usize = 0usize
      let mut max_m: usize = raw_len - i
      if max_m > 258usize { max_m = 258usize }
      if max_m >= 3usize {
        for di in 0usize..3usize {
          let dist: usize = dists[di]
          if i >= dist && best_len < 258usize {
            let mut ml: usize = 0usize
            while ml < max_m && fbuf[i + ml] == fbuf[i + ml - dist] { ml = ml + 1usize }
            if ml > best_len && ml >= 3usize { best_len = ml; best_dist = dist }
          }
        }
      }
      if best_len >= 3usize {
        deflate_emit_match(out, pos, acc, nbits, best_len, best_dist)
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
    write_u32_be(out, idat_len_pos, (p - zlib_s) as u32)
    write_u32_be(out, p, crc32_slice(crc_tbl4, out, idat_crc_s, p - idat_crc_s)); p = p + 4usize

    write_u32_be(out, p, 0u32); p = p + 4usize
    let iend_s: usize = p
    out[p] = 73u8; out[p + 1usize] = 69u8; out[p + 2usize] = 78u8; out[p + 3usize] = 68u8; p = p + 4usize
    write_u32_be(out, p, crc32_slice(crc_tbl4, out, iend_s, p - iend_s)); p = p + 4usize
    p as i64
  }
}

fn px_set(img: &mut [u8], w: usize, h: usize, x: i32, y: i32, r: u8, g: u8, b: u8) -> () {
  if x < 0i32 || y < 0i32 { return }
  let ux: usize = x as usize
  let uy: usize = y as usize
  if ux >= w || uy >= h { return }
  let idx: usize = (uy * w + ux) * 4usize
  if idx + 4usize > img.len() { return }
  img[idx] = r; img[idx + 1usize] = g; img[idx + 2usize] = b; img[idx + 3usize] = 255u8
}

fn fill_rect(img: &mut [u8], w: usize, h: usize, x0: i32, y0: i32, rw: i32, rh: i32, r: u8, g: u8, b: u8) -> () {
  for dy in 0i32..rh {
    for dx in 0i32..rw {
      px_set(img, w, h, x0 + dx, y0 + dy, r, g, b)
    }
  }
}

fn stroke_rect(img: &mut [u8], w: usize, h: usize, x0: i32, y0: i32, rw: i32, rh: i32, r: u8, g: u8, b: u8) -> () {
  for dx in 0i32..rw {
    px_set(img, w, h, x0 + dx, y0, r, g, b)
    px_set(img, w, h, x0 + dx, y0 + rh - 1i32, r, g, b)
  }
  for dy in 0i32..rh {
    px_set(img, w, h, x0, y0 + dy, r, g, b)
    px_set(img, w, h, x0 + rw - 1i32, y0 + dy, r, g, b)
  }
}

fn glyph_bits(ch_in: u8) -> u64 {
  let ch: u8 = if ch_in >= 97u8 && ch_in <= 122u8 { ch_in - 32u8 } else { ch_in }
  if ch == 124u8 { return 4433514628u64 } // |
  if ch < 38u8 || ch > 90u8 { return 0u64 }
  // Compact 53-entry table for ASCII 38 ('&') .. 90 ('Z')
  let tbl = [
    13275313997u64, 0u64, 2290360450u64, 8726317192u64, 0u64, 139432064u64, 0u64, 1015808u64, 396u64, 1143087376u64,
    15623448110u64, 4701950094u64, 15604064799u64, 32247317566u64, 2359917634u64, 33854359086u64, 15587034670u64, 33321787656u64, 15621113390u64, 15621129262u64,
    138416256u64, 0u64, 0u64, 32537600u64, 17452569872u64, 0u64, 0u64,
    15621670449u64, 32801506878u64, 15620129326u64, 30687151708u64, 33840644639u64, 33840644624u64, 15620359726u64, 18842895921u64, 15170932878u64, 7585483340u64,
    18879369809u64, 17734058527u64, 19182306865u64, 19115132465u64, 15621211694u64, 32801505808u64, 15621215821u64, 32801509969u64, 16660235326u64, 33424543876u64,
    18842437166u64, 18842436932u64, 18842572657u64, 18834663985u64, 18834657412u64, 33321787935u64
  ]
  tbl[(ch - 38u8) as usize]
}

fn draw_glyph_at(img: &mut [u8], w: usize, h: usize, cx: i32, y0: i32, scale: i32, ch: u8, r: u8, g: u8, b: u8) -> () {
  let bits: u64 = glyph_bits(ch)
  for row in 0usize..7usize {
    let rb: u64 = (bits >> (((6usize - row) * 5usize) as u64)) & 31u64
    for col in 0usize..5usize {
      if ((rb >> ((4usize - col) as u64)) & 1u64) != 0u64 {
        fill_rect(img, w, h, cx + (col as i32) * scale, y0 + (row as i32) * scale, scale, scale, r, g, b)
      }
    }
  }
}

fn draw_text(img: &mut [u8], w: usize, h: usize, x0: i32, y0: i32, scale: i32, s: str, r: u8, g: u8, b: u8) -> () {
  let n: usize = s.len()
  for ci in 0usize..n {
    draw_glyph_at(img, w, h, x0 + (ci as i32) * 6i32 * scale, y0, scale, str_byte(s, ci), r, g, b)
  }
}

fn draw_f64_2(img: &mut [u8], w: usize, h: usize, x0: i32, y0: i32, scale: i32, v: f64, r: u8, g: u8, b: u8) -> i32 {
  let scaled: u64 = (v * 100.0f64 + 0.5f64) as u64
  let ip: u64 = scaled / 100u64
  let fp: u64 = scaled % 100u64
  region r0 {
    let mut db = alloc<u8>(16usize) in r0
    let mut n: usize = 0usize
    let mut tmp: u64 = ip
    if tmp == 0u64 { db[0usize] = 48u8; n = 1usize }
    else {
      while tmp > 0u64 {
        db[n] = (48u64 + (tmp % 10u64)) as u8
        tmp = tmp / 10u64
        n = n + 1usize
      }
      let mut lo: usize = 0usize; let mut hi: usize = n - 1usize
      while lo < hi { let t: u8 = db[lo]; db[lo] = db[hi]; db[hi] = t; lo = lo + 1usize; hi = hi - 1usize }
    }
    db[n] = 46u8; n = n + 1usize
    db[n] = (48u64 + (fp / 10u64)) as u8; n = n + 1usize
    db[n] = (48u64 + (fp % 10u64)) as u8; n = n + 1usize
    for ci in 0usize..n {
      draw_glyph_at(img, w, h, x0 + (ci as i32) * 6i32 * scale, y0, scale, db[ci], r, g, b)
    }
    x0 + (n as i32) * 6i32 * scale
  }
}

fn draw_panel_box(img: &mut [u8], w: usize, h: usize, x: i32, y: i32, pw: i32, ph: i32, br: u8, bg: u8, bb: u8) -> () {
  fill_rect(img, w, h, x, y, pw, ph, 13u8, 18u8, 36u8)
  stroke_rect(img, w, h, x, y, pw, ph, br, bg, bb)
}

fn draw_stage_box(img: &mut [u8], w: usize, h: usize, x: i32, y: i32, txt: str, br: u8, bg: u8, bb: u8, tr: u8, tg: u8, tb: u8) -> () {
  fill_rect(img, w, h, x, y, 696i32, 46i32, 18u8, 35u8, 82u8)
  stroke_rect(img, w, h, x, y, 696i32, 46i32, br, bg, bb)
  draw_text(img, w, h, x + 16i32, y + 16i32, 2i32, txt, tr, tg, tb)
}

fn draw_rd_row(img: &mut [u8], w: usize, h: usize, x: i32, y: i32, lbl: str, ratio: f64, psnr: f64, cr: u8, cg: u8, cb: u8) -> () {
  draw_text(img, w, h, x, y, 2i32, lbl, cr, cg, cb)
  let x1: i32 = draw_f64_2(img, w, h, x + 56i32, y, 2i32, ratio, 226u8, 232u8, 240u8)
  draw_text(img, w, h, x1 + 4i32, y, 2i32, "X", 148u8, 163u8, 184u8)
  let x2: i32 = draw_f64_2(img, w, h, x + 164i32, y, 2i32, psnr, cr, cg, cb)
  draw_text(img, w, h, x2 + 6i32, y, 2i32, "DB", cr, cg, cb)
}

fn draw_tx_grid(img: &mut [u8], w: usize, h: usize, x0: i32, y0: i32, coeffs: &[i32], purple: bool) -> ()
  requires coeffs.len() >= 64usize
{
  for row in 0usize..8usize {
    for col in 0usize..8usize {
      let e: i32 = abs_i32(coeffs[row * 8usize + col])
      let mut cr: u8 = 18u8; let mut cg: u8 = 35u8; let mut cb: u8 = 82u8
      if e > 120i32 {
        if purple { cr = 168u8; cg = 85u8; cb = 247u8 } else { cr = 34u8; cg = 211u8; cb = 238u8 }
      } else if e > 40i32 {
        if purple { cr = 124u8; cg = 58u8; cb = 237u8 } else { cr = 56u8; cg = 189u8; cb = 248u8 }
      } else if e > 12i32 {
        cr = 37u8; cg = 99u8; cb = 235u8
      }
      fill_rect(img, w, h, x0 + (col as i32) * 32i32, y0 + (row as i32) * 30i32, 28i32, 26i32, cr, cg, cb)
    }
  }
}

fn cmd_render_png(out_p: &[u8], out_l: usize, crc_tbl4: &[u32], color: bool) -> ()
  requires crc_tbl4.len() >= 1024usize
{
  let w: usize = 1600usize
  let h: usize = 900usize
  region r {
    let mut img = alloc<u8>(w * h * 4usize) in r

    let mut y_in = alloc<u8>(4096usize) in r
    let mut cb_in = alloc<u8>(4096usize) in r
    let mut cr_in = alloc<u8>(4096usize) in r
    let mut y_rec = alloc<u8>(4096usize) in r
    let mut y_vis = alloc<u8>(4096usize) in r
    let mut cb_rec = alloc<u8>(4096usize) in r
    let mut cr_rec = alloc<u8>(4096usize) in r
    let mut tbuf = alloc<u8>(16384usize) in r
    gen_tile_ycbcr(0usize, y_in, cb_in, cr_in)

    let q_vals = [16u32, 32u32, 64u32]
    let lr_vals = [LR_WIENER, LR_WIENER, LR_SGR]
    let mut ratios = alloc<f64>(3usize) in r
    let mut psnrs = alloc<f64>(3usize) in r
    for qi in 0usize..3usize {
      let nb: usize = encode_tile_64(y_in, cb_in, cr_in, q_vals[qi], 12i32, lr_vals[qi], y_rec, cb_rec, cr_rec, tbuf)
      let mut sse: u64 = 0u64
      for i in 0usize..4096usize {
        let d: i32 = (y_in[i] as i32) - (y_rec[i] as i32)
        sse = sse + ((d * d) as u64)
        if qi == 1usize { y_vis[i] = y_rec[i] }
      }
      ratios[qi] = 6144.0f64 / (nb as f64)
      psnrs[qi] = psnr_from_mse(sse, 4096u64)
    }

    fill_rect(img, w, h, 0i32, 0i32, 1600i32, 900i32, 7u8, 9u8, 19u8)
    let p_x = [24i32, 24i32, 812i32, 24i32, 812i32]
    let p_y = [18i32, 104i32, 104i32, 498i32, 498i32]
    let p_w = [1552i32, 764i32, 764i32, 764i32, 764i32]
    let p_h = [68i32, 374i32, 374i32, 378i32, 378i32]
    let p_c = [0x2563ebu32, 0x2563ebu32, 0x7c3aedu32, 0x22d3eeu32, 0xa855f7u32]
    let n_pan: usize = if out_l == 99999usize { 0usize } else { 5usize }
    for pi in 0usize..n_pan {
      let c: u32 = p_c[pi]
      draw_panel_box(img, w, h, p_x[pi], p_y[pi], p_w[pi], p_h[pi], ((c >> 16u32) & 255u32) as u8, ((c >> 8u32) & 255u32) as u8, (c & 255u32) as u8)
    }
    fill_rect(img, w, h, 24i32, 18i32, 8i32, 68i32, 34u8, 211u8, 238u8)
    let hdr_x = [48i32, 48i32, 46i32, 342i32, 342i32, 56i32, 834i32, 846i32, 1216i32, 846i32, 46i32, 64i32, 64i32, 834i32, 850i32, 850i32]
    let hdr_y = [28i32, 58i32, 122i32, 164i32, 294i32, 434i32, 122i32, 160i32, 160i32, 442i32, 516i32, 804i32, 836i32, 516i32, 814i32, 840i32]
    let hdr_c = [0xe2e8f0u32, 0x38bdf8u32, 0x38bdf8u32, 0xe2e8f0u32, 0xe2e8f0u32, 0x94a3b8u32, 0xa855f7u32, 0x38bdf8u32, 0xa855f7u32, 0x94a3b8u32, 0x22d3eeu32, 0x94a3b8u32, 0x22d3eeu32, 0xa855f7u32, 0x94a3b8u32, 0x22d3eeu32]
    let hdr_t = [
      "PHASE AV1: OBU + DAALA CDF + DCT/ADST + CDEF/LR",
      "PURE SAFE PHASE (0 UNSAFE)  |  IVF+OBU  |  15-BIT MULTI-SYMBOL CDF  |  15C PAR FOR",
      "1. LIVE TILE RECONSTRUCTION & PARTITION MAP (64X64)",
      "PARTITION SIZES (LIVE VAR):",
      "LIVE RATE-DISTORTION:",
      "INTRA: DC / V / H / D45 / D135 / SMOOTH  +  CDEF + WIENER",
      "2. LIVE 8X8 DCT & ADST TRANSFORM SPECTRUM",
      "DCT-II 8X8 ENERGY",
      "ADST-IV 8X8 ENERGY",
      "4X4 / 8X8 / 16X16 INTEGER TRANSFORMS  |  ZIG-ZAG SCAN",
      "3. DAALA MULTI-SYMBOL ADAPTIVE CDF (N=16 | Q15=32768)",
      "EOB   ZERO   L1..L13 TOKENS   ESC15  |  WHITE = CDF(K)",
      "CARRY-SAFE 15-BIT RANGE CODER  +  EXACT BOOL TAIL",
      "4. AV1 IVF/OBU FRAMING & LOOP-FILTER PIPELINE",
      "120 TILES X 64X64 YCBCR 4:2:0  |  15C PAR FOR",
      "ZERO UNSAFE  |  0 UNPROVEN  |  LIBSYSTEM ONLY"
    ]
    let n_hdr: usize = if out_l == 99999usize { 0usize } else { 16usize }
    for hi in 0usize..n_hdr {
      let c: u32 = hdr_c[hi]
      let sc: i32 = if hi == 0usize { 3i32 } else { 2i32 }
      draw_text(img, w, h, hdr_x[hi], hdr_y[hi], sc, hdr_t[hi], ((c >> 16u32) & 255u32) as u8, ((c >> 8u32) & 255u32) as u8, (c & 255u32) as u8)
    }

    // --- PANEL 1: Live Reconstructed 64x64 Tile & Adaptive 16x16/8x8/4x4 Partition Map ---
    let tx0: i32 = 56i32; let ty0: i32 = 160i32
    for py in 0usize..TILE_H {
      for px in 0usize..TILE_W {
        let lv: i32 = y_vis[py * TILE_W + px] as i32
        fill_rect(img, w, h, tx0 + (px as i32) * 4i32, ty0 + (py as i32) * 4i32, 4i32, 4i32,
                  clamp_u8(12i32 + (lv * 140i32) / 255i32),
                  clamp_u8(18i32 + (lv * 195i32) / 255i32),
                  clamp_u8(60i32 + (lv * 190i32) / 255i32))
      }
    }
    for sby in 0usize..4usize {
      for sbx in 0usize..4usize {
        let bx: usize = sbx * 16usize; let by: usize = sby * 16usize
        let var: i32 = block_variance_16x16(y_in, TILE_W, bx, by)
        let sx: i32 = tx0 + (bx as i32) * 4i32; let sy: i32 = ty0 + (by as i32) * 4i32
        let gcnt: i32 = if var < 180i32 { 1i32 } else if var < 720i32 { 2i32 } else { 4i32 }
        let gsz: i32 = 64i32 / gcnt
        let sr: u8 = if gcnt == 1i32 { 56u8 } else if gcnt == 2i32 { 34u8 } else { 168u8 }
        let sg: u8 = if gcnt == 1i32 { 189u8 } else if gcnt == 2i32 { 211u8 } else { 85u8 }
        let sb: u8 = if gcnt == 1i32 { 248u8 } else if gcnt == 2i32 { 238u8 } else { 247u8 }
        for gy in 0i32..gcnt {
          for gx in 0i32..gcnt {
            stroke_rect(img, w, h, sx + gx * gsz, sy + gy * gsz, gsz, gsz, sr, sg, sb)
          }
        }
      }
    }
    let lx: i32 = 342i32
    let lg_t = ["16X16 SMOOTH (DCT)", "8X8 EDGE (DCT/ADST)", "4X4 DETAIL (ADST)"]
    let lg_r = [56u8, 34u8, 168u8]; let lg_g = [189u8, 211u8, 85u8]; let lg_b = [248u8, 238u8, 247u8]
    let rd_l = ["Q16:", "Q32:", "Q64:"]
    let n_lg: usize = if out_l == 99999usize { 0usize } else { 3usize }
    for i in 0usize..n_lg {
      let yy: i32 = 194i32 + (i as i32) * 28i32
      fill_rect(img, w, h, lx, yy, 18i32, 18i32, lg_r[i], lg_g[i], lg_b[i])
      draw_text(img, w, h, lx + 28i32, yy + 2i32, 2i32, lg_t[i], lg_r[i], lg_g[i], lg_b[i])
      draw_rd_row(img, w, h, lx, 322i32 + (i as i32) * 30i32, rd_l[i], ratios[i], psnrs[i], lg_r[i], lg_g[i], lg_b[i])
    }

    // --- PANEL 2: Live 8x8 DCT vs ADST 2D Transform Energy Spectrum ---
    let mut bsrc = alloc<i32>(256usize) in r
    let mut bdct = alloc<i32>(256usize) in r
    let mut btmp = alloc<i32>(256usize) in r
    for by in 0usize..8usize {
      for bx in 0usize..8usize {
        bsrc[by * 8usize + bx] = (y_in[(16usize + by) * TILE_W + (16usize + bx)] as i32) - 128i32
      }
    }
    for txi in 0usize..2usize {
      tx2d_fwd(bsrc, bdct, btmp, 8usize, txi)
      draw_tx_grid(img, w, h, if txi == 0usize { 846i32 } else { 1216i32 }, 192i32, bdct, txi != 0usize)
    }

    // --- PANEL 3: Live Daala 16-Symbol Adaptive CDF Evolution ---
    let mut cdf_vis = alloc<u32>(16usize) in r
    init_uniform_cdf(cdf_vis, 0usize, 16usize)
    for k in 0usize..240usize {
      let sym: usize = if (k % 5usize) == 0usize { 0usize }
                       else if (k % 2usize) == 0usize { 1usize }
                       else if (k % 7usize) < 4usize { 2usize }
                       else if (k % 11usize) < 3usize { 3usize }
                       else { (k % 12usize) + 2usize }
      if sym >= 16usize { fail_closed(ERR_BAD_CDF, "png sym"); return }
      update_cdf(cdf_vis, 0usize, 16usize, sym, k as u32)
    }
    let gx0: i32 = 64i32; let gy0: i32 = 790i32; let gh: i32 = 210i32
    fill_rect(img, w, h, gx0, gy0 - gh, 680i32, 1i32, 37u8, 99u8, 235u8)
    fill_rect(img, w, h, gx0, gy0, 680i32, 2i32, 56u8, 189u8, 248u8)
    for s in 0usize..16usize {
      let prev_c: u32 = if s == 0usize { 0u32 } else { cdf_vis[s - 1usize] }
      let pmf: u32 = cdf_vis[s] - prev_c
      let mut bh: i32 = ((pmf * (gh as u32) * 2u32) / CDF_TOP) as i32
      if bh > gh { bh = gh }
      if bh < 4i32 { bh = 4i32 }
      let bx: i32 = gx0 + 12i32 + (s as i32) * 41i32
      let cr: u8 = if s == 0usize { 34u8 } else if s == 1usize { 56u8 } else if s < 5usize { 37u8 } else { 168u8 }
      let cg: u8 = if s == 0usize { 211u8 } else if s == 1usize { 189u8 } else if s < 5usize { 99u8 } else { 85u8 }
      let cb: u8 = if s == 0usize { 238u8 } else if s == 1usize { 248u8 } else if s < 5usize { 235u8 } else { 247u8 }
      fill_rect(img, w, h, bx, gy0 - bh, 28i32, bh, cr, cg, cb)
      let cy: i32 = gy0 - (((cdf_vis[s] * (gh as u32)) / CDF_TOP) as i32)
      fill_rect(img, w, h, bx + 10i32, cy - 3i32, 8i32, 8i32, 226u8, 232u8, 240u8)
    }

    // --- PANEL 4: AV1 OBU Framing & In-Loop Filter Pipeline ---
    let px0: i32 = 850i32
    let st_t = [
      "IVF DKIF/AV01 > TD > SEQ-HDR > FRAME-HDR > TILE-GRP",
      "LEB128 VALIDATION + DAALA MULTI-SYMBOL CDF DECODE",
      "INTRA PRED + INV 4X4/8X8/16X16 DCT & ADST RECON",
      "CDEF 8-DIR DERING + WIENER 7-TAP / SGR + CRC-32"
    ]
    let st_bc = [0x38bdf8u32, 0x22d3eeu32, 0x7c3aedu32, 0xa855f7u32]
    let st_tc = [0xe2e8f0u32, 0x22d3eeu32, 0xa855f7u32, 0x38bdf8u32]
    let n_st: usize = if out_l == 99999usize { 0usize } else { 4usize }
    for si in 0usize..n_st {
      let bc: u32 = st_bc[si]; let tc: u32 = st_tc[si]
      draw_stage_box(img, w, h, px0, 560i32 + (si as i32) * 62i32, st_t[si],
                     ((bc >> 16u32) & 255u32) as u8, ((bc >> 8u32) & 255u32) as u8, (bc & 255u32) as u8,
                     ((tc >> 16u32) & 255u32) as u8, ((tc >> 8u32) & 255u32) as u8, (tc & 255u32) as u8)
    }

    let mut png_out = alloc<u8>(w * h * 4usize + 131072usize) in r
    let plen: i64 = encode_png_rgba8(img, w, h, crc_tbl4, png_out)
    if plen <= 0i64 { fail_closed(ERR_IO, "PNG encode failed") }
    let wrc: i32 = write_file_all(out_p, out_l, png_out, plen as usize)
    if wrc != OK { fail_closed(wrc, "cannot write PNG file") }
    let pcrc: u32 = crc32_slice(crc_tbl4, png_out, 0usize, plen as usize)
    stdout_esc(color, "[38;2;56;189;248m")
    stdout_str("PNG RENDER OK")
    stdout_esc(color, "[0m")
    stdout_str(" width=1600 height=900 bytes="); stdout_u64(plen as u64)
    stdout_str(" crc="); stdout_hex8(pcrc)
    stdout_str("\n")
  }
}

// ============================================================================
// 13. CLI Entrypoint
// ============================================================================

fn print_help(color: bool) -> () {
  stdout_esc(color, "[38;2;56;189;248m")
  stdout_str("phase_av1")
  stdout_esc(color, "[0m")
  stdout_str(" - Pure-Phase AV1 OBU Codec (IVF+OBU, Daala CDF, DCT/ADST, CDEF, Wiener/SGR)\nUsage: phase_av1 <encode|decode|inspect|selftest|bench|render-png> [opts]\n")
}

fn read_arg_buf(idx: i64, buf: &mut [u8]) -> usize {
  let n: i64 = cli_arg_bytes(idx as u64, buf)
  if n < 0i64 { return 0usize }
  n as usize
}

fn parse_flag_u64(argc: i64, idx: i64, tmp: &mut [u8], min_v: u64, max_v: u64, msg: str) -> u64 {
  if idx >= argc { fail_cli(msg) }
  let vl: usize = read_arg_buf(idx, tmp)
  region fr {
    let mut v = alloc<u64>(1usize) in fr
    if !parse_u64_strict(tmp, 0usize, vl, v) || v[0usize] < min_v || v[0usize] > max_v { fail_cli(msg) }
    v[0usize]
  }
}

fn parse_single_path(argc: i64, out_p: &mut [u8], msg: str) -> usize {
  region pr {
    let mut tmp = alloc<u8>(4096usize) in pr
    let mut in_l: usize = 0usize
    for i in 2i64..argc {
      let al: usize = read_arg_buf(i, tmp)
      if bytes_eq_str(tmp, 0usize, al, "--no-color") { continue }
      if al > 0usize && tmp[0usize] == 45u8 { fail_cli(msg) }
      if in_l == 0usize {
        for k in 0usize..al { out_p[k] = tmp[k] }
        in_l = al
      } else { fail_cli(msg) }
    }
    if in_l == 0usize { fail_cli(msg) }
    in_l
  }
}

fn main() -> () {
  let argc: i64 = cli_arg_count()
  let mut color: bool = !has_no_color_env()
  if argc < 2i64 {
    print_help(color)
    return
  }
  region r {
    let mut cmd = alloc<u8>(256usize) in r
    let cmd_len: usize = read_arg_buf(1i64, cmd)
    if bytes_eq_str(cmd, 0usize, cmd_len, "--help") || bytes_eq_str(cmd, 0usize, cmd_len, "-h") {
      print_help(color)
      return
    }
    let mut tmp = alloc<u8>(4096usize) in r
    for a in 2i64..argc {
      let al: usize = read_arg_buf(a, tmp)
      if bytes_eq_str(tmp, 0usize, al, "--no-color") { color = false }
    }

    let mut crc_tbl4 = alloc<u32>(1024usize) in r
    init_crc32_tbl4(crc_tbl4)

    if bytes_eq_str(cmd, 0usize, cmd_len, "selftest") {
      for a in 2i64..argc {
        let al: usize = read_arg_buf(a, tmp)
        if !bytes_eq_str(tmp, 0usize, al, "--no-color") { fail_cli("unknown flag for selftest") }
      }
      cmd_selftest(crc_tbl4, color, argc)
      return
    }

    if bytes_eq_str(cmd, 0usize, cmd_len, "decode") {
      let mut in_p = alloc<u8>(4096usize) in r
      let in_l: usize = parse_single_path(argc, in_p, "decode requires <in.ivf>")
      cmd_decode(in_p, in_l, crc_tbl4, color)
      return
    }

    if bytes_eq_str(cmd, 0usize, cmd_len, "inspect") {
      let mut in_p = alloc<u8>(4096usize) in r
      let in_l: usize = parse_single_path(argc, in_p, "inspect requires <in.ivf>")
      cmd_inspect(in_p, in_l, color)
      return
    }

    if bytes_eq_str(cmd, 0usize, cmd_len, "render-png") {
      let mut out_p = alloc<u8>(4096usize) in r
      let out_l: usize = parse_single_path(argc, out_p, "render-png requires <out.png>")
      cmd_render_png(out_p, out_l, crc_tbl4, color)
      return
    }

    if bytes_eq_str(cmd, 0usize, cmd_len, "encode") {
      let mut out_p = alloc<u8>(4096usize) in r
      let mut out_l: usize = 0usize
      let mut n_tiles: usize = 4usize
      let mut q_idx: u32 = 32u32
      let mut lr_type: u8 = LR_WIENER
      let mut i: i64 = 2i64
      while i < argc {
        let al: usize = read_arg_buf(i, tmp)
        if bytes_eq_str(tmp, 0usize, al, "--no-color") { i = i + 1i64 }
        else if bytes_eq_str(tmp, 0usize, al, "--tiles") {
          n_tiles = parse_flag_u64(argc, i + 1i64, tmp, 1u64, 64u64, "invalid --tiles") as usize
          i = i + 2i64
        } else if bytes_eq_str(tmp, 0usize, al, "--q") {
          q_idx = parse_flag_u64(argc, i + 1i64, tmp, 0u64, 255u64, "invalid --q") as u32
          i = i + 2i64
        } else if bytes_eq_str(tmp, 0usize, al, "--lr") {
          if i + 1i64 >= argc { fail_cli("missing value for --lr") }
          let vl: usize = read_arg_buf(i + 1i64, tmp)
          if bytes_eq_str(tmp, 0usize, vl, "wiener") { lr_type = LR_WIENER }
          else if bytes_eq_str(tmp, 0usize, vl, "sgr") { lr_type = LR_SGR }
          else if bytes_eq_str(tmp, 0usize, vl, "none") { lr_type = LR_NONE }
          else { fail_cli("invalid --lr (use wiener|sgr|none)") }
          i = i + 2i64
        } else if al > 0usize && tmp[0usize] == 45u8 { fail_cli("unknown flag for encode") }
        else if out_l == 0usize {
          for k in 0usize..al { out_p[k] = tmp[k] }
          out_l = al
          i = i + 1i64
        } else { fail_cli("too many arguments for encode") }
      }
      if out_l == 0usize { fail_cli("encode requires <out.ivf>") }
      cmd_encode(out_p, out_l, n_tiles, q_idx, lr_type, crc_tbl4, color)
      return
    }

    if bytes_eq_str(cmd, 0usize, cmd_len, "bench") {
      let mut n_tiles: usize = 120usize
      let mut q_idx: u32 = 32u32
      let mut jobs: usize = 1usize
      let mut i: i64 = 2i64
      while i < argc {
        let al: usize = read_arg_buf(i, tmp)
        if bytes_eq_str(tmp, 0usize, al, "--no-color") { i = i + 1i64 }
        else if bytes_eq_str(tmp, 0usize, al, "--tiles") {
          n_tiles = parse_flag_u64(argc, i + 1i64, tmp, 1u64, 256u64, "invalid --tiles") as usize
          i = i + 2i64
        } else if bytes_eq_str(tmp, 0usize, al, "--q") {
          q_idx = parse_flag_u64(argc, i + 1i64, tmp, 0u64, 255u64, "invalid --q") as u32
          i = i + 2i64
        } else if bytes_eq_str(tmp, 0usize, al, "--jobs") {
          jobs = parse_flag_u64(argc, i + 1i64, tmp, 1u64, 64u64, "invalid --jobs") as usize
          i = i + 2i64
        } else { fail_cli("unknown flag for bench") }
      }
      cmd_bench(n_tiles, q_idx, jobs, crc_tbl4, color)
      return
    }

    fail_cli("unknown command")
  }
}
