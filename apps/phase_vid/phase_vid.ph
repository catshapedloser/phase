// phase_vid.ph - Pure-Phase Zero-Unsafe Intra+Inter Motion-Compensated Block Video Codec
// (YCbCr 4:2:0 BT.601/BT.709 + 8x8 Separable DCT-II/IDCT + Diamond-Search ME/MC +
//  CBP Zero-Tree & RLE Exp-Golomb Entropy Coder + PVD1 CRC-32 Container +
//  1600x900 Phase Quantum Motion-Vector & Frame-Delta PNG Visualizer)
//
// Zero external libraries, 100% safe Phase (0 unsafe, 0 unproven), pure ASCII source.
// Fail-closed exit codes: rc=0 ok, rc=1 codec/IO/validation error, rc=2 CLI error.

use std::env::{env_is_nonempty}
use std::fs::{open_ro, creat_file, lseek_fd, read_fd_range, write_fd_range, close_fd, seek_end}

// ============================================================================
// Constants & Fail-Closed Limits
// ============================================================================

const MAX_DIM_W: usize = 1920usize
const MAX_DIM_H: usize = 1088usize
const MAX_FRAMES: usize = 1024usize
const MAX_FILE_BYTES: usize = 67108864usize
const PVD_HDR_SIZE: usize = 40usize
const FRAME_HDR_SIZE: usize = 9usize

const MAT_BT601: u8 = 0u8
const MAT_BT709: u8 = 1u8

const FRAME_I: u8 = 0u8
const FRAME_P: u8 = 1u8

const MV_RANGE: i32 = 16i32

// Error codes
const ERR_OK: i64 = 0i64
const ERR_BAD_MAGIC: i64 = -1i64
const ERR_BAD_HEADER: i64 = -2i64
const ERR_BAD_CRC: i64 = -3i64
const ERR_TRUNCATED: i64 = -4i64
const ERR_TRAILING: i64 = -5i64
const ERR_BAD_DIMS: i64 = -6i64
const ERR_BAD_STREAM: i64 = -7i64
const ERR_MV_OOB: i64 = -8i64
const ERR_CAPACITY: i64 = -9i64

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
  if len > data.len() { stderr_str("phase_vid: write length exceeds buffer\n"); return false }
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
  if plen == 0usize || plen == path_z.len() { stderr_str("phase_vid: invalid output path\n"); return false }
  let fd: i32 = creat_file(&path_z[0usize..plen], 420i32)
  if fd < 0i32 { return false }
  let ok: bool = write_all_fd(fd, data, len)
  let rc: i32 = close_fd(fd)
  ok && rc == 0i32
}

fn read_file_size(path_z: &[u8]) -> i64 {
  let plen: usize = cstr_len(path_z)
  if plen == 0usize || plen == path_z.len() { stderr_str("phase_vid: invalid input path\n"); return -1i64 }
  let fd: i32 = open_ro(&path_z[0usize..plen])
  if fd < 0i32 { return -1i64 }
  let sz: i64 = lseek_fd(fd, 0i64, seek_end())
  let _rc: i32 = close_fd(fd)
  if sz < 0i64 || (sz as usize) > MAX_FILE_BYTES { return -1i64 }
  sz
}

fn read_file_into(path_z: &[u8], dst: &mut [u8], expected_len: usize) -> bool {
  let plen: usize = cstr_len(path_z)
  if plen == 0usize || plen == path_z.len() { stderr_str("phase_vid: invalid input path\n"); return false }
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

fn stdout_u64(v: u64) -> () {
  region r {
    let mut b = alloc<u8>(32usize) in r
    let mut x: u64 = v
    let mut n: usize = 0usize
    if x == 0u64 {
      b[0usize] = 48u8
      n = 1usize
    } else {
      while x > 0u64 {
        b[n] = (48u64 + (x % 10u64)) as u8
        x = x / 10u64
        n = n + 1usize
      }
      let mut i: usize = 0usize
      while i < n / 2usize {
        let t: u8 = b[i]
        b[i] = b[n - 1usize - i]
        b[n - 1usize - i] = t
        i = i + 1usize
      }
    }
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

fn stdout_fixed4(val_x10000: u64) -> () {
  stdout_u64(val_x10000 / 10000u64)
  stdout_str(".")
  let frac: u64 = val_x10000 % 10000u64
  if frac < 1000u64 { stdout_str("0") }
  if frac < 100u64 { stdout_str("0") }
  if frac < 10u64 { stdout_str("0") }
  stdout_u64(frac)
}

fn stdout_hex64(v: u64) -> () {
  region r {
    let mut b = alloc<u8>(16usize) in r
    let hex: str = "0123456789abcdef"
    for i in 0usize..16usize {
      let sh: u64 = ((15usize - i) * 4usize) as u64
      let nib: usize = ((v >> sh) & 15u64) as usize
      b[i] = str_byte(hex, nib)
    }
    let _w: i64 = write_stdout_bytes(&b[0usize..16usize])
  }
}

fn err_name(code: i64) -> str {
  if code == ERR_BAD_MAGIC { return "bad_magic" }
  if code == ERR_BAD_HEADER { return "bad_header" }
  if code == ERR_BAD_CRC { return "bad_crc" }
  if code == ERR_TRUNCATED { return "truncated" }
  if code == ERR_TRAILING { return "trailing_bytes" }
  if code == ERR_BAD_DIMS { return "bad_dims" }
  if code == ERR_BAD_STREAM { return "bad_stream" }
  if code == ERR_MV_OOB { return "mv_oob" }
  if code == ERR_CAPACITY { return "capacity" }
  "unknown_error"
}

fn arg_eq(buf: &[u8], len: usize, lit: str) -> bool {
  if len != lit.len() { return false }
  for i in 0usize..len {
    if buf[i] != str_byte(lit, i) { return false }
  }
  true
}

fn has_nul_byte(buf: &[u8], len: usize) -> bool {
  for i in 0usize..len {
    if buf[i] == 0u8 { return true }
  }
  false
}

fn parse_u64_strict(buf: &[u8], len: usize) -> i64 {
  if len == 0usize || len > 18usize { return -1i64 }
  let mut acc: u64 = 0u64
  for i in 0usize..len {
    let c: u8 = buf[i]
    if c < 48u8 || c > 57u8 { return -1i64 }
    acc = acc * 10u64 + ((c - 48u8) as u64)
  }
  acc as i64
}

fn init_crc32_table(tbl: &mut [u32]) -> ()
  requires tbl.len() >= 256usize
{
  for i in 0usize..256usize {
    let mut c: u32 = i as u32
    for _k in 0usize..8usize {
      if (c & 1u32) != 0u32 {
        c = 3988292384u32 ^ (c >> 1u32)
      } else {
        c = c >> 1u32
      }
    }
    tbl[i] = c
  }
}

fn crc32_range(tbl: &[u32], data: &[u8], start: usize, end: usize) -> u32
  requires tbl.len() >= 256usize
{
  let mut c: u32 = 4294967295u32
  if start <= end && end <= data.len() {
    for i in start..end {
      let idx: usize = ((c ^ (data[i] as u32)) & 255u32) as usize
      c = tbl[idx] ^ (c >> 8u32)
    }
  } else {
    let mut i: usize = start
    while i < end && i < data.len() {
      let idx: usize = ((c ^ (data[i] as u32)) & 255u32) as usize
      c = tbl[idx] ^ (c >> 8u32)
      i = i + 1usize
    }
  }
  c ^ 4294967295u32
}

fn fnv1a_bytes(data: &[u8], start: usize, len: usize) -> u64 {
  let mut h: u64 = 14695981039346656037u64
  if start == 0usize && len <= data.len() {
    for i in 0usize..len {
      h = wrapping_mul(h ^ (data[i] as u64), 1099511628211u64)
    }
    return h
  }
  let lim: usize = if start + len <= data.len() { start + len } else { data.len() }
  let mut i: usize = start
  while i < lim {
    h = wrapping_mul(h ^ (data[i] as u64), 1099511628211u64)
    i = i + 1usize
  }
  h
}

fn write_u32_le(dst: &mut [u8], off: usize, v: u32) -> () {
  if off + 4usize > dst.len() { return }
  dst[off] = (v & 255u32) as u8
  dst[off + 1usize] = ((v >> 8u32) & 255u32) as u8
  dst[off + 2usize] = ((v >> 16u32) & 255u32) as u8
  dst[off + 3usize] = ((v >> 24u32) & 255u32) as u8
}

fn read_u32_le(src: &[u8], off: usize) -> u32 {
  if off + 4usize > src.len() { return 0u32 }
  (src[off] as u32) | ((src[off + 1usize] as u32) << 8u32) | ((src[off + 2usize] as u32) << 16u32) | ((src[off + 3usize] as u32) << 24u32)
}

fn write_u32_be(dst: &mut [u8], off: usize, v: u32) -> () {
  if off + 4usize > dst.len() { return }
  dst[off] = ((v >> 24u32) & 255u32) as u8
  dst[off + 1usize] = ((v >> 16u32) & 255u32) as u8
  dst[off + 2usize] = ((v >> 8u32) & 255u32) as u8
  dst[off + 3usize] = (v & 255u32) as u8
}

fn clamp_u8(v: i32) -> u8 {
  if v < 0i32 { return 0u8 }
  if v > 255i32 { return 255u8 }
  v as u8
}

fn clamp_i32(v: i32, lo: i32, hi: i32) -> i32 {
  if v < lo { return lo }
  if v > hi { return hi }
  v
}

fn abs_i32(v: i32) -> i32 {
  if v < 0i32 { -v } else { v }
}

fn sqrt_f64(x: f64) -> f64 {
  if x <= 0.0 { return 0.0 }
  let mut g: f64 = if x > 1.0 { x * 0.5 } else { 1.0 }
  for _i in 0usize..24usize {
    g = 0.5 * (g + x / g)
  }
  g
}

fn ln_f64(x: f64) -> f64 {
  if x <= 0.0 { return -1000.0 }
  let mut y: f64 = x
  let mut k: i32 = 0i32
  while y >= 2.0 { y = y * 0.5; k = k + 1i32 }
  while y < 1.0 { y = y * 2.0; k = k - 1i32 }
  let t: f64 = (y - 1.0) / (y + 1.0)
  let t2: f64 = t * t
  let mut p: f64 = t
  let mut sum: f64 = 0.0
  for i in 0usize..12usize {
    sum = sum + p / ((2usize * i + 1usize) as f64)
    p = p * t2
  }
  2.0 * sum + (k as f64) * 0.6931471805599453
}

fn log10_f64(x: f64) -> f64 {
  ln_f64(x) / 2.302585092994046
}

// ============================================================================
// Section 2: Multi-Frame Binary PPM (P6) Reader & Writer
// ============================================================================

fn skip_ppm_ws(buf: &[u8], n: usize, pos: usize) -> usize {
  let mut p: usize = pos
  while p < n {
    let c: u8 = buf[p]
    if c == 32u8 || c == 9u8 || c == 10u8 || c == 13u8 {
      p = p + 1usize
    } else if c == 35u8 {
      while p < n && buf[p] != 10u8 { p = p + 1usize }
    } else {
      break
    }
  }
  p
}

fn parse_ppm_uint(buf: &[u8], n: usize, pos: usize, out_pos: &mut [usize]) -> i64 {
  let mut p: usize = skip_ppm_ws(buf, n, pos)
  if p >= n || buf[p] < 48u8 || buf[p] > 57u8 { return -1i64 }
  let mut val: u64 = 0u64
  let mut digits: usize = 0usize
  while p < n && buf[p] >= 48u8 && buf[p] <= 57u8 {
    if digits >= 9usize { return -1i64 }
    val = val * 10u64 + ((buf[p] - 48u8) as u64)
    p = p + 1usize
    digits = digits + 1usize
  }
  out_pos[0usize] = p
  val as i64
}

// Reads 1..MAX_FRAMES concatenated binary P6 PPM frames of identical (w,h)
// info[0]=w, info[1]=h, info[2]=num_frames
fn read_ppm_seq_mem(buf: &[u8], n: usize, dst_rgb: &mut [u8], info: &mut [usize]) -> bool {
  if n < 11usize || info.len() < 3usize { return false }
  let mut p: usize = 0usize
  let mut w0: usize = 0usize
  let mut h0: usize = 0usize
  let mut nf: usize = 0usize
  let mut dst_off: usize = 0usize
  region pr {
    let mut np = alloc<usize>(1usize) in pr
    while p < n {
      p = skip_ppm_ws(buf, n, p)
      if p >= n { break }
      if p + 2usize > n || buf[p] != 80u8 || buf[p + 1usize] != 54u8 { return false }
      p = p + 2usize
      let wi: i64 = parse_ppm_uint(buf, n, p, np)
      if wi <= 0i64 { return false }
      p = np[0usize]
      let hi: i64 = parse_ppm_uint(buf, n, p, np)
      if hi <= 0i64 { return false }
      p = np[0usize]
      let mv: i64 = parse_ppm_uint(buf, n, p, np)
      if mv != 255i64 { return false }
      p = np[0usize]
      if p >= n { return false }
      let ws: u8 = buf[p]
      if ws != 32u8 && ws != 9u8 && ws != 10u8 && ws != 13u8 { return false }
      p = p + 1usize
      let w: usize = wi as usize
      let h: usize = hi as usize
      if w < 16usize || h < 16usize || w > MAX_DIM_W || h > MAX_DIM_H { return false }
      if (w & 15usize) != 0usize || (h & 15usize) != 0usize { return false }
      if nf == 0usize { w0 = w; h0 = h }
      else if w != w0 || h != h0 { return false }
      if nf >= MAX_FRAMES { return false }
      let fbytes: usize = w * h * 3usize
      if p + fbytes > n || dst_off + fbytes > dst_rgb.len() { return false }
      for k in 0usize..fbytes { dst_rgb[dst_off + k] = buf[p + k] }
      p = p + fbytes
      dst_off = dst_off + fbytes
      nf = nf + 1usize
    }
  }
  if nf == 0usize { return false }
  info[0usize] = w0
  info[1usize] = h0
  info[2usize] = nf
  true
}

fn append_u64_buf(dst: &mut [u8], pos: usize, v: u64) -> usize {
  let mut p: usize = pos
  if v == 0u64 {
    if p < dst.len() { dst[p] = 48u8; p = p + 1usize }
    return p
  }
  region r {
    let mut tmp = alloc<u8>(24usize) in r
    let mut x: u64 = v
    let mut n: usize = 0usize
    while x > 0u64 {
      tmp[n] = (48u64 + (x % 10u64)) as u8
      x = x / 10u64
      n = n + 1usize
    }
    let mut i: usize = 0usize
    while i < n {
      if p < dst.len() { dst[p] = tmp[n - 1usize - i]; p = p + 1usize }
      i = i + 1usize
    }
  }
  p
}

fn append_str_buf(dst: &mut [u8], pos: usize, s: str) -> usize {
  let mut p: usize = pos
  let n: usize = s.len()
  for i in 0usize..n {
    if p < dst.len() { dst[p] = str_byte(s, i); p = p + 1usize }
  }
  p
}

fn append_fixed2_buf(dst: &mut [u8], pos: usize, val_x100: u64) -> usize {
  let mut p: usize = append_u64_buf(dst, pos, val_x100 / 100u64)
  p = append_str_buf(dst, p, ".")
  let frac: u64 = val_x100 % 100u64
  if frac < 10u64 { p = append_str_buf(dst, p, "0") }
  append_u64_buf(dst, p, frac)
}

fn write_ppm_seq_file(path_z: &[u8], rgb: &[u8], w: usize, h: usize, nf: usize) -> bool {
  let fbytes: usize = w * h * 3usize
  if nf == 0usize || nf * fbytes > rgb.len() { return false }
  region wr {
    let mut hdr = alloc<u8>(64usize) in wr
    let mut hp: usize = append_str_buf(hdr, 0usize, "P6\n")
    hp = append_u64_buf(hdr, hp, w as u64)
    hp = append_str_buf(hdr, hp, " ")
    hp = append_u64_buf(hdr, hp, h as u64)
    hp = append_str_buf(hdr, hp, "\n255\n")
    let total: usize = nf * (hp + fbytes)
    let mut out = alloc<u8>(total) in wr
    let mut op: usize = 0usize
    for f in 0usize..nf {
      for k in 0usize..hp { out[op + k] = hdr[k] }
      op = op + hp
      let base: usize = f * fbytes
      for k in 0usize..fbytes { out[op + k] = rgb[base + k] }
      op = op + fbytes
    }
    write_file_bytes(path_z, out, op)
  }
}

// ============================================================================
// Section 3: MSB-First Buffered BitWriter / BitReader & Exp-Golomb Coding
// ============================================================================

fn bw_put(out: &mut [u8], st: &mut [u64], bits: u64, nbits: u32) -> bool
  requires st.len() >= 3usize
{
  // st[0]=byte_pos, st[1]=acc, st[2]=nbits_in_acc
  let mut nb: u64 = st[2usize] + (nbits as u64)
  let mask: u64 = if nbits == 32u32 { 4294967295u64 } else { (1u64 << (nbits as u64)) - 1u64 }
  let mut acc: u64 = (st[1usize] << (nbits as u64)) | (bits & mask)
  let mut pos: usize = st[0usize] as usize
  let olen: usize = out.len()
  while nb >= 32u64 {
    if pos + 3usize >= olen { return false }
    nb = nb - 32u64
    let w: u64 = (acc >> nb) & 4294967295u64
    out[pos] = ((w >> 24u64) & 255u64) as u8
    out[pos + 1usize] = ((w >> 16u64) & 255u64) as u8
    out[pos + 2usize] = ((w >> 8u64) & 255u64) as u8
    out[pos + 3usize] = (w & 255u64) as u8
    pos = pos + 4usize
  }
  st[0usize] = pos as u64
  st[1usize] = acc
  st[2usize] = nb
  true
}

fn bw_flush(out: &mut [u8], st: &mut [u64]) -> bool
  requires st.len() >= 3usize
{
  let mut pos: usize = st[0usize] as usize
  let mut acc: u64 = st[1usize]
  let mut nb: u64 = st[2usize]
  let olen: usize = out.len()
  while nb >= 8u64 {
    if pos >= olen { return false }
    nb = nb - 8u64
    out[pos] = ((acc >> nb) & 255u64) as u8
    pos = pos + 1usize
  }
  if nb > 0u64 {
    if pos >= olen { return false }
    out[pos] = ((acc << (8u64 - nb)) & 255u64) as u8
    pos = pos + 1usize
    nb = 0u64
  }
  st[0usize] = pos as u64
  st[1usize] = 0u64
  st[2usize] = 0u64
  true
}

fn bw_put_ue(out: &mut [u8], st: &mut [u64], val: u32) -> bool
  requires st.len() >= 3usize
{
  let code_num: u64 = (val as u64) + 1u64
  let mut len: u32 = 0u32
  let mut t: u64 = code_num
  while t > 1u64 {
    t = t >> 1u64
    len = len + 1u32
  }
  let total_bits: u32 = len * 2u32 + 1u32
  if total_bits > 32u32 { return false }
  bw_put(out, st, code_num, total_bits)
}

fn bw_put_se(out: &mut [u8], st: &mut [u64], v: i32) -> bool
  requires st.len() >= 3usize
{
  let u: u32 = if v == 0i32 {
    0u32
  } else if v > 0i32 {
    ((v as u32) << 1u32) - 1u32
  } else {
    ((-v) as u32) << 1u32
  }
  bw_put_ue(out, st, u)
}

fn bw_put_se_nz(out: &mut [u8], st: &mut [u64], v: i32) -> bool
  requires st.len() >= 3usize
{
  // Maps +1->0, -1->1, +2->2, -2->3, ...
  let u: u32 = if v > 0i32 {
    ((v - 1i32) as u32) << 1u32
  } else {
    ((((-v) - 1i32) as u32) << 1u32) | 1u32
  }
  bw_put_ue(out, st, u)
}

fn rd_u32_be(b: &[u8]) -> u64
  requires b.len() >= 4usize
{
  ((b[0usize] as u64) << 24u64) | ((b[1usize] as u64) << 16u64) | ((b[2usize] as u64) << 8u64) | (b[3usize] as u64)
}

fn wr_u32_be(b: &mut [u8], w: u64) -> ()
  requires b.len() >= 4usize
{
  b[0usize] = ((w >> 24u64) & 255u64) as u8
  b[1usize] = ((w >> 16u64) & 255u64) as u8
  b[2usize] = ((w >> 8u64) & 255u64) as u8
  b[3usize] = (w & 255u64) as u8
}

fn br_refill(src: &[u8], st: &mut [u64]) -> ()
  requires st.len() >= 4usize
{
  // st[0]=byte_pos, st[1]=acc, st[2]=nbits, st[3]=err_flag
  let mut pos: usize = st[0usize] as usize
  let mut acc: u64 = st[1usize]
  let mut nb: u64 = st[2usize]
  let slen: usize = src.len()
  if nb <= 32u64 && pos + 4usize <= slen {
    let s4: &[u8] = &src[pos..pos + 4usize]
    if s4.len() >= 4usize {
      acc = (acc << 32u64) | rd_u32_be(s4)
    }
    nb = nb + 32u64
    pos = pos + 4usize
  }
  while nb <= 56u64 && pos < slen {
    if pos < src.len() {
      acc = (acc << 8u64) | (src[pos] as u64)
    }
    nb = nb + 8u64
    pos = pos + 1usize
  }
  st[0usize] = pos as u64
  st[1usize] = acc
  st[2usize] = nb
}

fn br_get(src: &[u8], st: &mut [u64], nbits: u32) -> u64
  requires st.len() >= 4usize
{
  if st[2usize] < (nbits as u64) { br_refill(src, st) }
  if st[2usize] < (nbits as u64) {
    st[3usize] = 1u64
    return 0u64
  }
  let nb: u64 = st[2usize] - (nbits as u64)
  let mask: u64 = if nbits == 32u32 { 4294967295u64 } else { (1u64 << (nbits as u64)) - 1u64 }
  let v: u64 = (st[1usize] >> nb) & mask
  st[2usize] = nb
  v
}

fn br_get_ue(src: &[u8], st: &mut [u64]) -> u32
  requires st.len() >= 4usize
{
  let mut zeros: u32 = 0u32
  while zeros <= 20u32 {
    let b: u64 = br_get(src, st, 1u32)
    if st[3usize] != 0u64 { return 0u32 }
    if b != 0u64 { break }
    zeros = zeros + 1u32
  }
  if zeros > 20u32 {
    st[3usize] = 1u64
    return 0u32
  }
  if zeros == 0u32 { return 0u32 }
  let suffix: u64 = br_get(src, st, zeros)
  if st[3usize] != 0u64 { return 0u32 }
  (((1u64 << (zeros as u64)) - 1u64) + suffix) as u32
}

fn br_get_se(src: &[u8], st: &mut [u64]) -> i32
  requires st.len() >= 4usize
{
  let u: u32 = br_get_ue(src, st)
  if u == 0u32 { return 0i32 }
  if (u & 1u32) != 0u32 {
    ((u + 1u32) >> 1u32) as i32
  } else {
    -((u >> 1u32) as i32)
  }
}

// ============================================================================
// Section 4: YCbCr 4:2:0 Color Conversion (BT.601 / BT.709 Integer Exact)
// ============================================================================

fn ycbcr_row_pair_fwd_16(
  r0: &[u8], r1: &[u8], y0: &mut [u8], y1: &mut [u8], cb: &mut [u8], cr: &mut [u8],
  cy_r: i32, cy_g: i32, cy_b: i32, cb_r: i32, cb_g: i32, cr_g: i32, cr_b: i32
) -> ()
  requires r0.len() >= 48usize && r1.len() >= 48usize
  requires y0.len() >= 16usize && y1.len() >= 16usize
  requires cb.len() >= 8usize && cr.len() >= 8usize
{
  for cx in 0usize..8usize {
    let x0: usize = cx * 2usize
    let p0: usize = cx * 6usize
    let r00: i32 = r0[p0] as i32; let g00: i32 = r0[p0 + 1usize] as i32; let b00: i32 = r0[p0 + 2usize] as i32
    let r01: i32 = r0[p0 + 3usize] as i32; let g01: i32 = r0[p0 + 4usize] as i32; let b01: i32 = r0[p0 + 5usize] as i32
    let r10: i32 = r1[p0] as i32; let g10: i32 = r1[p0 + 1usize] as i32; let b10: i32 = r1[p0 + 2usize] as i32
    let r11: i32 = r1[p0 + 3usize] as i32; let g11: i32 = r1[p0 + 4usize] as i32; let b11: i32 = r1[p0 + 5usize] as i32

    y0[x0] = clamp_u8((cy_r * r00 + cy_g * g00 + cy_b * b00 + 128i32) >> 8i32)
    y0[x0 + 1usize] = clamp_u8((cy_r * r01 + cy_g * g01 + cy_b * b01 + 128i32) >> 8i32)
    y1[x0] = clamp_u8((cy_r * r10 + cy_g * g10 + cy_b * b10 + 128i32) >> 8i32)
    y1[x0 + 1usize] = clamp_u8((cy_r * r11 + cy_g * g11 + cy_b * b11 + 128i32) >> 8i32)

    let cb00: i32 = clamp_i32(((cb_r * r00 + cb_g * g00 + 128i32 * b00 + 128i32) >> 8i32) + 128i32, 0i32, 255i32)
    let cb01: i32 = clamp_i32(((cb_r * r01 + cb_g * g01 + 128i32 * b01 + 128i32) >> 8i32) + 128i32, 0i32, 255i32)
    let cb10: i32 = clamp_i32(((cb_r * r10 + cb_g * g10 + 128i32 * b10 + 128i32) >> 8i32) + 128i32, 0i32, 255i32)
    let cb11: i32 = clamp_i32(((cb_r * r11 + cb_g * g11 + 128i32 * b11 + 128i32) >> 8i32) + 128i32, 0i32, 255i32)

    let cr00: i32 = clamp_i32(((128i32 * r00 + cr_g * g00 + cr_b * b00 + 128i32) >> 8i32) + 128i32, 0i32, 255i32)
    let cr01: i32 = clamp_i32(((128i32 * r01 + cr_g * g01 + cr_b * b01 + 128i32) >> 8i32) + 128i32, 0i32, 255i32)
    let cr10: i32 = clamp_i32(((128i32 * r10 + cr_g * g10 + cr_b * b10 + 128i32) >> 8i32) + 128i32, 0i32, 255i32)
    let cr11: i32 = clamp_i32(((128i32 * r11 + cr_g * g11 + cr_b * b11 + 128i32) >> 8i32) + 128i32, 0i32, 255i32)

    cb[cx] = ((cb00 + cb01 + cb10 + cb11 + 2i32) >> 2i32) as u8
    cr[cx] = ((cr00 + cr01 + cr10 + cr11 + 2i32) >> 2i32) as u8
  }
}

fn rgb24_to_ycbcr420(
  rgb: &[u8], w: usize, h: usize, matrix_id: u8,
  y_out: &mut [u8], cb_out: &mut [u8], cr_out: &mut [u8]
) -> ()
  requires w >= 16usize && h >= 16usize
  requires rgb.len() >= w * h * 3usize
  requires y_out.len() >= w * h
  requires cb_out.len() >= (w / 2usize) * (h / 2usize)
  requires cr_out.len() >= (w / 2usize) * (h / 2usize)
{
  let cw: usize = w / 2usize
  let ch: usize = h / 2usize
  let mb_w: usize = w / 16usize
  let cy_r: i32 = if matrix_id == MAT_BT709 { 54i32 } else { 77i32 }
  let cy_g: i32 = if matrix_id == MAT_BT709 { 183i32 } else { 150i32 }
  let cy_b: i32 = if matrix_id == MAT_BT709 { 18i32 } else { 29i32 }
  let cb_r: i32 = if matrix_id == MAT_BT709 { -29i32 } else { -43i32 }
  let cb_g: i32 = if matrix_id == MAT_BT709 { -99i32 } else { -85i32 }
  let cr_g: i32 = if matrix_id == MAT_BT709 { -116i32 } else { -107i32 }
  let cr_b: i32 = if matrix_id == MAT_BT709 { -12i32 } else { -21i32 }

  for cy in 0usize..ch {
    let y0: usize = cy * 2usize
    let y1: usize = y0 + 1usize
    let r0_base: usize = y0 * w * 3usize
    let r1_base: usize = y1 * w * 3usize
    let y0_base: usize = y0 * w
    let y1_base: usize = y1 * w
    let c_base: usize = cy * cw
    for mbx in 0usize..mb_w {
      let r0_off: usize = r0_base + mbx * 48usize
      let r1_off: usize = r1_base + mbx * 48usize
      let y0_off: usize = y0_base + mbx * 16usize
      let y1_off: usize = y1_base + mbx * 16usize
      let c_off: usize = c_base + mbx * 8usize
      if r1_off + 48usize <= rgb.len() && y1_off + 16usize <= y_out.len() && c_off + 8usize <= cb_out.len() && c_off + 8usize <= cr_out.len() {
        for cx in 0usize..8usize {
          let x0: usize = cx * 2usize
          let p0: usize = cx * 6usize
          let r00: i32 = rgb[r0_off + p0] as i32
          let g00: i32 = rgb[r0_off + p0 + 1usize] as i32
          let b00: i32 = rgb[r0_off + p0 + 2usize] as i32
          let r01: i32 = rgb[r0_off + p0 + 3usize] as i32
          let g01: i32 = rgb[r0_off + p0 + 4usize] as i32
          let b01: i32 = rgb[r0_off + p0 + 5usize] as i32
          let r10: i32 = rgb[r1_off + p0] as i32
          let g10: i32 = rgb[r1_off + p0 + 1usize] as i32
          let b10: i32 = rgb[r1_off + p0 + 2usize] as i32
          let r11: i32 = rgb[r1_off + p0 + 3usize] as i32
          let g11: i32 = rgb[r1_off + p0 + 4usize] as i32
          let b11: i32 = rgb[r1_off + p0 + 5usize] as i32

          y_out[y0_off + x0] = clamp_u8((cy_r * r00 + cy_g * g00 + cy_b * b00 + 128i32) >> 8i32)
          y_out[y0_off + x0 + 1usize] = clamp_u8((cy_r * r01 + cy_g * g01 + cy_b * b01 + 128i32) >> 8i32)
          y_out[y1_off + x0] = clamp_u8((cy_r * r10 + cy_g * g10 + cy_b * b10 + 128i32) >> 8i32)
          y_out[y1_off + x0 + 1usize] = clamp_u8((cy_r * r11 + cy_g * g11 + cy_b * b11 + 128i32) >> 8i32)

          let cb00: i32 = clamp_i32(((cb_r * r00 + cb_g * g00 + 128i32 * b00 + 128i32) >> 8i32) + 128i32, 0i32, 255i32)
          let cb01: i32 = clamp_i32(((cb_r * r01 + cb_g * g01 + 128i32 * b01 + 128i32) >> 8i32) + 128i32, 0i32, 255i32)
          let cb10: i32 = clamp_i32(((cb_r * r10 + cb_g * g10 + 128i32 * b10 + 128i32) >> 8i32) + 128i32, 0i32, 255i32)
          let cb11: i32 = clamp_i32(((cb_r * r11 + cb_g * g11 + 128i32 * b11 + 128i32) >> 8i32) + 128i32, 0i32, 255i32)

          let cr00: i32 = clamp_i32(((128i32 * r00 + cr_g * g00 + cr_b * b00 + 128i32) >> 8i32) + 128i32, 0i32, 255i32)
          let cr01: i32 = clamp_i32(((128i32 * r01 + cr_g * g01 + cr_b * b01 + 128i32) >> 8i32) + 128i32, 0i32, 255i32)
          let cr10: i32 = clamp_i32(((128i32 * r10 + cr_g * g10 + cr_b * b10 + 128i32) >> 8i32) + 128i32, 0i32, 255i32)
          let cr11: i32 = clamp_i32(((128i32 * r11 + cr_g * g11 + cr_b * b11 + 128i32) >> 8i32) + 128i32, 0i32, 255i32)

          cb_out[c_off + cx] = ((cb00 + cb01 + cb10 + cb11 + 2i32) >> 2i32) as u8
          cr_out[c_off + cx] = ((cr00 + cr01 + cr10 + cr11 + 2i32) >> 2i32) as u8
        }
      }
    }
  }
}

fn ycbcr_row_pair_inv_16(
  y0: &[u8], y1: &[u8], cb: &[u8], cr: &[u8],
  r0: &mut [u8], r1: &mut [u8],
  r_cr: i32, g_cb: i32, g_cr: i32, b_cb: i32
) -> ()
  requires y0.len() >= 16usize && y1.len() >= 16usize
  requires cb.len() >= 8usize && cr.len() >= 8usize
  requires r0.len() >= 48usize && r1.len() >= 48usize
{
  for cx in 0usize..8usize {
    let cbv: i32 = (cb[cx] as i32) - 128i32
    let crv: i32 = (cr[cx] as i32) - 128i32
    let dr: i32 = (r_cr * crv + 128i32) >> 8i32
    let dg: i32 = (g_cb * cbv + g_cr * crv + 128i32) >> 8i32
    let db: i32 = (b_cb * cbv + 128i32) >> 8i32
    let x0: usize = cx * 2usize
    let p0: usize = cx * 6usize

    let l00: i32 = y0[x0] as i32
    r0[p0] = clamp_u8(l00 + dr); r0[p0 + 1usize] = clamp_u8(l00 - dg); r0[p0 + 2usize] = clamp_u8(l00 + db)
    let l01: i32 = y0[x0 + 1usize] as i32
    r0[p0 + 3usize] = clamp_u8(l01 + dr); r0[p0 + 4usize] = clamp_u8(l01 - dg); r0[p0 + 5usize] = clamp_u8(l01 + db)
    let l10: i32 = y1[x0] as i32
    r1[p0] = clamp_u8(l10 + dr); r1[p0 + 1usize] = clamp_u8(l10 - dg); r1[p0 + 2usize] = clamp_u8(l10 + db)
    let l11: i32 = y1[x0 + 1usize] as i32
    r1[p0 + 3usize] = clamp_u8(l11 + dr); r1[p0 + 4usize] = clamp_u8(l11 - dg); r1[p0 + 5usize] = clamp_u8(l11 + db)
  }
}

fn ycbcr420_to_rgb24(
  y_in: &[u8], cb_in: &[u8], cr_in: &[u8], w: usize, h: usize, matrix_id: u8,
  rgb_out: &mut [u8]
) -> ()
  requires w >= 16usize && h >= 16usize
  requires y_in.len() >= w * h
  requires cb_in.len() >= (w / 2usize) * (h / 2usize)
  requires cr_in.len() >= (w / 2usize) * (h / 2usize)
  requires rgb_out.len() >= w * h * 3usize
{
  let cw: usize = w / 2usize
  let ch: usize = h / 2usize
  let mb_w: usize = w / 16usize
  let r_cr: i32 = if matrix_id == MAT_BT709 { 403i32 } else { 359i32 }
  let g_cb: i32 = if matrix_id == MAT_BT709 { 48i32 } else { 88i32 }
  let g_cr: i32 = if matrix_id == MAT_BT709 { 120i32 } else { 183i32 }
  let b_cb: i32 = if matrix_id == MAT_BT709 { 475i32 } else { 454i32 }

  for cy in 0usize..ch {
    let y0: usize = cy * 2usize
    let y1: usize = y0 + 1usize
    let y0_base: usize = y0 * w
    let y1_base: usize = y1 * w
    let r0_base: usize = y0 * w * 3usize
    let r1_base: usize = y1 * w * 3usize
    let c_base: usize = cy * cw
    for mbx in 0usize..mb_w {
      let y0_off: usize = y0_base + mbx * 16usize
      let y1_off: usize = y1_base + mbx * 16usize
      let r0_off: usize = r0_base + mbx * 48usize
      let r1_off: usize = r1_base + mbx * 48usize
      let c_off: usize = c_base + mbx * 8usize
      if y1_off + 16usize <= y_in.len() && c_off + 8usize <= cb_in.len() && c_off + 8usize <= cr_in.len() && r1_off + 48usize <= rgb_out.len() {
        for cx in 0usize..8usize {
          let cbv: i32 = (cb_in[c_off + cx] as i32) - 128i32
          let crv: i32 = (cr_in[c_off + cx] as i32) - 128i32
          let dr: i32 = (r_cr * crv + 128i32) >> 8i32
          let dg: i32 = (g_cb * cbv + g_cr * crv + 128i32) >> 8i32
          let db: i32 = (b_cb * cbv + 128i32) >> 8i32
          let x0: usize = cx * 2usize
          let p0: usize = cx * 6usize

          let l00: i32 = y_in[y0_off + x0] as i32
          rgb_out[r0_off + p0] = clamp_u8(l00 + dr); rgb_out[r0_off + p0 + 1usize] = clamp_u8(l00 - dg); rgb_out[r0_off + p0 + 2usize] = clamp_u8(l00 + db)
          let l01: i32 = y_in[y0_off + x0 + 1usize] as i32
          rgb_out[r0_off + p0 + 3usize] = clamp_u8(l01 + dr); rgb_out[r0_off + p0 + 4usize] = clamp_u8(l01 - dg); rgb_out[r0_off + p0 + 5usize] = clamp_u8(l01 + db)
          let l10: i32 = y_in[y1_off + x0] as i32
          rgb_out[r1_off + p0] = clamp_u8(l10 + dr); rgb_out[r1_off + p0 + 1usize] = clamp_u8(l10 - dg); rgb_out[r1_off + p0 + 2usize] = clamp_u8(l10 + db)
          let l11: i32 = y_in[y1_off + x0 + 1usize] as i32
          rgb_out[r1_off + p0 + 3usize] = clamp_u8(l11 + dr); rgb_out[r1_off + p0 + 4usize] = clamp_u8(l11 - dg); rgb_out[r1_off + p0 + 5usize] = clamp_u8(l11 + db)
        }
      }
    }
  }
}

// ============================================================================
// Section 5: 8x8 Separable 2D DCT-II & IDCT (Exact Integer Butterfly)
// ============================================================================

fn dct8x8_fwd(src: &[i32], dst: &mut [i32], tmp: &mut [i32]) -> ()
  requires src.len() >= 64usize && dst.len() >= 64usize && tmp.len() >= 64usize
{
  // Row pass: scale = 4x orthonormal ((val + 512) >> 10)
  for r in 0usize..8usize {
    let o: usize = r * 8usize
    let x0: i32 = src[o]; let x1: i32 = src[o + 1usize]; let x2: i32 = src[o + 2usize]; let x3: i32 = src[o + 3usize]
    let x4: i32 = src[o + 4usize]; let x5: i32 = src[o + 5usize]; let x6: i32 = src[o + 6usize]; let x7: i32 = src[o + 7usize]
    let a0: i32 = x0 + x7; let a1: i32 = x1 + x6; let a2: i32 = x2 + x5; let a3: i32 = x3 + x4
    let b0: i32 = x0 - x7; let b1: i32 = x1 - x6; let b2: i32 = x2 - x5; let b3: i32 = x3 - x4
    let e0: i32 = a0 + a3; let e1: i32 = a1 + a2; let e2: i32 = a1 - a2; let e3: i32 = a0 - a3

    tmp[o]          = ((e0 + e1) * 1448i32 + 512i32) >> 10i32
    tmp[o + 4usize] = ((e0 - e1) * 1448i32 + 512i32) >> 10i32
    tmp[o + 2usize] = (e3 * 1892i32 + e2 * 784i32 + 512i32) >> 10i32
    tmp[o + 6usize] = (e3 * 784i32 - e2 * 1892i32 + 512i32) >> 10i32

    tmp[o + 1usize] = (b0 * 2009i32 + b1 * 1703i32 + b2 * 1138i32 + b3 * 400i32 + 512i32) >> 10i32
    tmp[o + 3usize] = (b0 * 1703i32 - b1 * 400i32 - b2 * 2009i32 - b3 * 1138i32 + 512i32) >> 10i32
    tmp[o + 5usize] = (b0 * 1138i32 - b1 * 2009i32 + b2 * 400i32 + b3 * 1703i32 + 512i32) >> 10i32
    tmp[o + 7usize] = (b0 * 400i32 - b1 * 1138i32 + b2 * 1703i32 - b3 * 2009i32 + 512i32) >> 10i32
  }
  // Col pass: scale = 1x orthonormal ((val + 8192) >> 14)
  for c in 0usize..8usize {
    let x0: i32 = tmp[c]; let x1: i32 = tmp[c + 8usize]; let x2: i32 = tmp[c + 16usize]; let x3: i32 = tmp[c + 24usize]
    let x4: i32 = tmp[c + 32usize]; let x5: i32 = tmp[c + 40usize]; let x6: i32 = tmp[c + 48usize]; let x7: i32 = tmp[c + 56usize]
    let a0: i32 = x0 + x7; let a1: i32 = x1 + x6; let a2: i32 = x2 + x5; let a3: i32 = x3 + x4
    let b0: i32 = x0 - x7; let b1: i32 = x1 - x6; let b2: i32 = x2 - x5; let b3: i32 = x3 - x4
    let e0: i32 = a0 + a3; let e1: i32 = a1 + a2; let e2: i32 = a1 - a2; let e3: i32 = a0 - a3

    dst[c]           = ((e0 + e1) * 1448i32 + 8192i32) >> 14i32
    dst[c + 32usize] = ((e0 - e1) * 1448i32 + 8192i32) >> 14i32
    dst[c + 16usize] = (e3 * 1892i32 + e2 * 784i32 + 8192i32) >> 14i32
    dst[c + 48usize] = (e3 * 784i32 - e2 * 1892i32 + 8192i32) >> 14i32

    dst[c + 8usize]  = (b0 * 2009i32 + b1 * 1703i32 + b2 * 1138i32 + b3 * 400i32 + 8192i32) >> 14i32
    dst[c + 24usize] = (b0 * 1703i32 - b1 * 400i32 - b2 * 2009i32 - b3 * 1138i32 + 8192i32) >> 14i32
    dst[c + 40usize] = (b0 * 1138i32 - b1 * 2009i32 + b2 * 400i32 + b3 * 1703i32 + 8192i32) >> 14i32
    dst[c + 56usize] = (b0 * 400i32 - b1 * 1138i32 + b2 * 1703i32 - b3 * 2009i32 + 8192i32) >> 14i32
  }
}

fn idct8x8_inv(src: &[i32], dst: &mut [i32], tmp: &mut [i32]) -> ()
  requires src.len() >= 64usize && dst.len() >= 64usize && tmp.len() >= 64usize
{
  // Row pass: scale = 4x ((val + 512) >> 10)
  for r in 0usize..8usize {
    let o: usize = r * 8usize
    let c0: i32 = src[o]; let c1: i32 = src[o + 1usize]; let c2: i32 = src[o + 2usize]; let c3: i32 = src[o + 3usize]
    let c4: i32 = src[o + 4usize]; let c5: i32 = src[o + 5usize]; let c6: i32 = src[o + 6usize]; let c7: i32 = src[o + 7usize]

    let t0: i32 = (c0 + c4) * 1448i32
    let t1: i32 = (c0 - c4) * 1448i32
    let t2: i32 = c2 * 784i32 - c6 * 1892i32
    let t3: i32 = c2 * 1892i32 + c6 * 784i32
    let e0: i32 = t0 + t3; let e1: i32 = t1 + t2; let e2: i32 = t1 - t2; let e3: i32 = t0 - t3

    let o0: i32 = c1 * 2009i32 + c3 * 1703i32 + c5 * 1138i32 + c7 * 400i32
    let o1: i32 = c1 * 1703i32 - c3 * 400i32 - c5 * 2009i32 - c7 * 1138i32
    let o2: i32 = c1 * 1138i32 - c3 * 2009i32 + c5 * 400i32 + c7 * 1703i32
    let o3: i32 = c1 * 400i32 - c3 * 1138i32 + c5 * 1703i32 - c7 * 2009i32

    tmp[o]          = (e0 + o0 + 512i32) >> 10i32
    tmp[o + 7usize] = (e0 - o0 + 512i32) >> 10i32
    tmp[o + 1usize] = (e1 + o1 + 512i32) >> 10i32
    tmp[o + 6usize] = (e1 - o1 + 512i32) >> 10i32
    tmp[o + 2usize] = (e2 + o2 + 512i32) >> 10i32
    tmp[o + 5usize] = (e2 - o2 + 512i32) >> 10i32
    tmp[o + 3usize] = (e3 + o3 + 512i32) >> 10i32
    tmp[o + 4usize] = (e3 - o3 + 512i32) >> 10i32
  }
  // Col pass: scale = 1x ((val + 8192) >> 14)
  for c in 0usize..8usize {
    let c0: i32 = tmp[c]; let c1: i32 = tmp[c + 8usize]; let c2: i32 = tmp[c + 16usize]; let c3: i32 = tmp[c + 24usize]
    let c4: i32 = tmp[c + 32usize]; let c5: i32 = tmp[c + 40usize]; let c6: i32 = tmp[c + 48usize]; let c7: i32 = tmp[c + 56usize]

    let t0: i32 = (c0 + c4) * 1448i32
    let t1: i32 = (c0 - c4) * 1448i32
    let t2: i32 = c2 * 784i32 - c6 * 1892i32
    let t3: i32 = c2 * 1892i32 + c6 * 784i32
    let e0: i32 = t0 + t3; let e1: i32 = t1 + t2; let e2: i32 = t1 - t2; let e3: i32 = t0 - t3

    let o0: i32 = c1 * 2009i32 + c3 * 1703i32 + c5 * 1138i32 + c7 * 400i32
    let o1: i32 = c1 * 1703i32 - c3 * 400i32 - c5 * 2009i32 - c7 * 1138i32
    let o2: i32 = c1 * 1138i32 - c3 * 2009i32 + c5 * 400i32 + c7 * 1703i32
    let o3: i32 = c1 * 400i32 - c3 * 1138i32 + c5 * 1703i32 - c7 * 2009i32

    dst[c]           = (e0 + o0 + 8192i32) >> 14i32
    dst[c + 56usize] = (e0 - o0 + 8192i32) >> 14i32
    dst[c + 8usize]  = (e1 + o1 + 8192i32) >> 14i32
    dst[c + 48usize] = (e1 - o1 + 8192i32) >> 14i32
    dst[c + 16usize] = (e2 + o2 + 8192i32) >> 14i32
    dst[c + 40usize] = (e2 - o2 + 8192i32) >> 14i32
    dst[c + 24usize] = (e3 + o3 + 8192i32) >> 14i32
    dst[c + 32usize] = (e3 - o3 + 8192i32) >> 14i32
  }
}

// ============================================================================
// Section 6: Quantization Matrices, Zigzag Scan, Block RLE/Zero-Tree Coding
// ============================================================================

fn init_zigzag(zz: &mut [usize]) -> ()
  requires zz.len() >= 64usize
{
  zz[0usize]=0usize;  zz[1usize]=1usize;  zz[2usize]=8usize;  zz[3usize]=16usize
  zz[4usize]=9usize;  zz[5usize]=2usize;  zz[6usize]=3usize;  zz[7usize]=10usize
  zz[8usize]=17usize; zz[9usize]=24usize; zz[10usize]=32usize; zz[11usize]=25usize
  zz[12usize]=18usize; zz[13usize]=11usize; zz[14usize]=4usize; zz[15usize]=5usize
  zz[16usize]=12usize; zz[17usize]=19usize; zz[18usize]=26usize; zz[19usize]=33usize
  zz[20usize]=40usize; zz[21usize]=48usize; zz[22usize]=41usize; zz[23usize]=34usize
  zz[24usize]=27usize; zz[25usize]=20usize; zz[26usize]=13usize; zz[27usize]=6usize
  zz[28usize]=7usize;  zz[29usize]=14usize; zz[30usize]=21usize; zz[31usize]=28usize
  zz[32usize]=35usize; zz[33usize]=42usize; zz[34usize]=49usize; zz[35usize]=56usize
  zz[36usize]=57usize; zz[37usize]=50usize; zz[38usize]=43usize; zz[39usize]=36usize
  zz[40usize]=29usize; zz[41usize]=22usize; zz[42usize]=15usize; zz[43usize]=23usize
  zz[44usize]=30usize; zz[45usize]=37usize; zz[46usize]=44usize; zz[47usize]=51usize
  zz[48usize]=58usize; zz[49usize]=59usize; zz[50usize]=52usize; zz[51usize]=45usize
  zz[52usize]=38usize; zz[53usize]=31usize; zz[54usize]=39usize; zz[55usize]=46usize
  zz[56usize]=53usize; zz[57usize]=60usize; zz[58usize]=61usize; zz[59usize]=54usize
  zz[60usize]=47usize; zz[61usize]=55usize; zz[62usize]=62usize; zz[63usize]=63usize
}

fn init_qmat(qscale: u8, is_intra: bool, qmat: &mut [i32]) -> ()
  requires qmat.len() >= 64usize
{
  let qs: i32 = qscale as i32
  for r in 0usize..8usize {
    for c in 0usize..8usize {
      let freq: i32 = (r + c) as i32
      let base: i32 = if is_intra {
        if r == 0usize && c == 0usize { 8i32 } else { 10i32 + freq * 4i32 }
      } else {
        12i32 + freq * 2i32
      }
      let mut q: i32 = (base * qs + 8i32) >> 4i32
      if q < 1i32 { q = 1i32 }
      if q > 255i32 { q = 255i32 }
      qmat[r * 8usize + c] = q
    }
  }
}

// Quantizes 8x8 DCT block into zigzag order, dequantizes in-place into dq_out,
// returns last_nz index (0..63), or -1 if all-zero.
fn init_qmat_fast(qscale: u8, is_intra: bool, qmat: &mut [i32], qmul: &mut [i32], qdz: &mut [i32]) -> ()
  requires qmat.len() >= 64usize && qmul.len() >= 64usize && qdz.len() >= 64usize
{
  let qs: i32 = qscale as i32
  for r in 0usize..8usize {
    for c in 0usize..8usize {
      let freq: i32 = (r + c) as i32
      let base: i32 = if is_intra {
        if r == 0usize && c == 0usize { 8i32 } else { 10i32 + freq * 4i32 }
      } else {
        12i32 + freq * 2i32
      }
      let mut q: i32 = (base * qs + 8i32) >> 4i32
      if q < 1i32 { q = 1i32 }
      if q > 255i32 { q = 255i32 }
      let idx: usize = r * 8usize + c
      qmat[idx] = q
      let rem: i32 = 1048576i32 % q
      qmul[idx] = (1048576i32 / q) + (if rem == 0i32 { 0i32 } else { 1i32 })
      qdz[idx] = if is_intra { q / 3i32 } else { q / 4i32 }
    }
  }
}

// Quantizes 8x8 DCT block into zigzag order (zero divisions via exact 20-bit reciprocal),
// dequantizes in-place into dq_out, returns last_nz index (0..63), or -1 if all-zero.
fn quant_block_zz(
  dct: &[i32], qmat: &[i32], qmul: &[i32], qdz: &[i32], zz: &[usize],
  qzz: &mut [i32], dq: &mut [i32]
) -> i32
  requires dct.len() >= 64usize && qmat.len() >= 64usize && qmul.len() >= 64usize && qdz.len() >= 64usize
  requires zz.len() >= 64usize && qzz.len() >= 64usize && dq.len() >= 64usize
{
  let mut last_nz: i32 = -1i32
  for k in 0usize..64usize {
    let idx: usize = zz[k] & 63usize
    let c: i32 = dct[idx]
    let q: i32 = qmat[idx]
    let dz: i32 = qdz[idx]
    let m: i32 = qmul[idx]
    let qv: i32 = if c >= 0i32 { ((c + dz) * m) >> 20i32 } else { -(((-c + dz) * m) >> 20i32) }
    qzz[k] = qv
    dq[idx] = qv * q
    if qv != 0i32 { last_nz = k as i32 }
  }
  last_nz
}

fn encode_block_rle(out: &mut [u8], st: &mut [u64], qzz: &[i32], last_nz: i32) -> bool
  requires st.len() >= 3usize && qzz.len() >= 64usize
{
  if last_nz < 0i32 || last_nz >= 64i32 { return false }
  let mut pos: usize = st[0usize] as usize
  let mut acc: u64 = st[1usize]
  let mut nb: u64 = st[2usize]
  let olen: usize = out.len()

  // Emit 6-bit last_nz
  acc = (acc << 6u64) | ((last_nz as u64) & 63u64)
  nb = nb + 6u64
  if nb >= 32u64 {
    if pos + 4usize > olen { return false }
    nb = nb - 32u64
    let o4: &mut [u8] = &mut out[pos..pos + 4usize]
    if o4.len() < 4usize { return false }
    wr_u32_be(o4, (acc >> nb) & 4294967295u64)
    pos = pos + 4usize
  }

  let lim: usize = (last_nz as usize) + 1usize
  let mut run: u32 = 0u32
  for k in 0usize..lim {
    let v: i32 = qzz[k & 63usize]
    if v == 0i32 {
      run = run + 1u32
    } else {
      if run == 0u32 {
        acc = (acc << 1u64) | 1u64
        nb = nb + 1u64
      } else {
        let cn1: u64 = (run as u64) + 1u64
        let mut l1: u64 = 0u64
        let mut t1: u64 = cn1
        while t1 > 1u64 { t1 = t1 >> 1u64; l1 = l1 + 1u64 }
        let tb1: u64 = l1 * 2u64 + 1u64
        acc = (acc << tb1) | cn1
        nb = nb + tb1
      }
      if nb >= 32u64 {
        if pos + 4usize > olen { return false }
        nb = nb - 32u64
        let o4: &mut [u8] = &mut out[pos..pos + 4usize]
        if o4.len() < 4usize { return false }
        wr_u32_be(o4, (acc >> nb) & 4294967295u64)
        pos = pos + 4usize
      }
      let u2: u64 = if v > 0i32 { ((v - 1i32) as u64) << 1u64 } else { ((((-v) - 1i32) as u64) << 1u64) | 1u64 }
      let cn2: u64 = u2 + 1u64
      let mut l2: u64 = 0u64
      let mut t2: u64 = cn2
      while t2 > 1u64 { t2 = t2 >> 1u64; l2 = l2 + 1u64 }
      let tb2: u64 = l2 * 2u64 + 1u64
      acc = (acc << tb2) | cn2
      nb = nb + tb2
      if nb >= 32u64 {
        if pos + 4usize > olen { return false }
        nb = nb - 32u64
        let o4: &mut [u8] = &mut out[pos..pos + 4usize]
        if o4.len() < 4usize { return false }
        wr_u32_be(o4, (acc >> nb) & 4294967295u64)
        pos = pos + 4usize
      }
      run = 0u32
    }
  }
  st[0usize] = pos as u64
  st[1usize] = acc
  st[2usize] = nb
  true
}

// Returns: -1 on error, 0 if full 8x8 dq decoded, 1 if DC-only (dc stored in dq[0])
fn decode_block_rle_fast(
  src: &[u8], st: &mut [u64],
  qmat: &[i32], zz: &[usize], dq: &mut [i32]
) -> i32
  requires st.len() >= 4usize && qmat.len() >= 64usize && zz.len() >= 64usize && dq.len() >= 64usize
{
  if st[2usize] < 6u64 { br_refill(src, st) }
  let mut acc: u64 = st[1usize]
  let mut nb: u64 = st[2usize]
  if nb < 6u64 { st[3usize] = 1u64; return -1i32 }
  nb = nb - 6u64
  let last_nz: usize = ((acc >> nb) & 63u64) as usize

  if last_nz == 0usize {
    if nb < 32u64 {
      st[1usize] = acc; st[2usize] = nb
      br_refill(src, st)
      acc = st[1usize]; nb = st[2usize]
    }
    if nb == 0u64 { st[3usize] = 1u64; return -1i32 }
    nb = nb - 1u64
    if ((acc >> nb) & 1u64) == 0u64 { st[3usize] = 1u64; return -1i32 }
    if nb == 0u64 { st[3usize] = 1u64; return -1i32 }
    nb = nb - 1u64
    let u2: u32 = if ((acc >> nb) & 1u64) != 0u64 {
      0u32
    } else {
      let mut z2: u64 = 1u64
      while z2 <= 20u64 {
        if nb == 0u64 { st[3usize] = 1u64; return -1i32 }
        nb = nb - 1u64
        if ((acc >> nb) & 1u64) != 0u64 { break }
        z2 = z2 + 1u64
      }
      if z2 > 20u64 || nb < z2 { st[3usize] = 1u64; return -1i32 }
      nb = nb - z2
      (((1u64 << z2) - 1u64) + ((acc >> nb) & ((1u64 << z2) - 1u64))) as u32
    }
    let mag: i32 = ((u2 >> 1u32) as i32) + 1i32
    let lv: i32 = if (u2 & 1u32) == 0u32 { mag } else { -mag }
    dq[0usize] = lv * qmat[0usize]
    st[1usize] = acc; st[2usize] = nb
    return 1i32
  }

  for i in 0usize..64usize { dq[i] = 0i32 }
  let mut k: usize = 0usize
  while k <= last_nz {
    if nb < 32u64 {
      st[1usize] = acc; st[2usize] = nb
      br_refill(src, st)
      acc = st[1usize]; nb = st[2usize]
    }
    if nb == 0u64 { st[3usize] = 1u64; return -1i32 }
    nb = nb - 1u64
    let run: usize = if ((acc >> nb) & 1u64) != 0u64 {
      0usize
    } else {
      let mut z1: u64 = 1u64
      while z1 <= 20u64 {
        if nb == 0u64 { st[3usize] = 1u64; return -1i32 }
        nb = nb - 1u64
        if ((acc >> nb) & 1u64) != 0u64 { break }
        z1 = z1 + 1u64
      }
      if z1 > 20u64 || nb < z1 { st[3usize] = 1u64; return -1i32 }
      nb = nb - z1
      (((1u64 << z1) - 1u64) + ((acc >> nb) & ((1u64 << z1) - 1u64))) as usize
    }
    k = k + run
    if k > last_nz { st[3usize] = 1u64; return -1i32 }

    if nb < 32u64 {
      st[1usize] = acc; st[2usize] = nb
      br_refill(src, st)
      acc = st[1usize]; nb = st[2usize]
    }
    if nb == 0u64 { st[3usize] = 1u64; return -1i32 }
    nb = nb - 1u64
    let u2: u32 = if ((acc >> nb) & 1u64) != 0u64 {
      0u32
    } else {
      let mut z2: u64 = 1u64
      while z2 <= 20u64 {
        if nb == 0u64 { st[3usize] = 1u64; return -1i32 }
        nb = nb - 1u64
        if ((acc >> nb) & 1u64) != 0u64 { break }
        z2 = z2 + 1u64
      }
      if z2 > 20u64 || nb < z2 { st[3usize] = 1u64; return -1i32 }
      nb = nb - z2
      (((1u64 << z2) - 1u64) + ((acc >> nb) & ((1u64 << z2) - 1u64))) as u32
    }
    let mag: i32 = ((u2 >> 1u32) as i32) + 1i32
    let lv: i32 = if (u2 & 1u32) == 0u32 { mag } else { -mag }
    let idx: usize = zz[k & 63usize] & 63usize
    dq[idx] = lv * qmat[idx]
    k = k + 1usize
  }
  st[1usize] = acc; st[2usize] = nb
  0i32
}

// ============================================================================
// Section 7: Diamond-Search Motion Estimation & Compensation (16x16 Luma + 8x8 Chroma)
// ============================================================================

fn sad_row16(c: &[u8], r: &[u8]) -> i32
  requires c.len() >= 16usize && r.len() >= 16usize
{
  let mut s: i32 = 0i32
  for dx in 0usize..16usize {
    let d: i32 = (c[dx] as i32) - (r[dx] as i32)
    s = s + (if d < 0i32 { -d } else { d })
  }
  s
}

fn sad_16x16_lim(cur: &[u8], ref_p: &[u8], w: usize, bx: usize, by: usize, rx: usize, ry: usize, limit: i32) -> i32
  requires w >= 16usize
{
  let clen: usize = cur.len()
  let rlen: usize = ref_p.len()
  let mut sad: i32 = 0i32
  let mut co: usize = by * w + bx
  let mut ro: usize = ry * w + rx
  for dy in 0usize..16usize {
    if co + 16usize <= clen && ro + 16usize <= rlen {
      let sc: &[u8] = &cur[co..co + 16usize]
      let sr: &[u8] = &ref_p[ro..ro + 16usize]
      if sc.len() >= 16usize && sr.len() >= 16usize {
        sad = sad + sad_row16(sc, sr)
      }
    }
    if sad >= limit { return sad }
    co = co + w
    ro = ro + w
  }
  sad
}

fn intra_row16_sum(c: &[u8]) -> i32
  requires c.len() >= 16usize
{
  let mut s: i32 = 0i32
  for dx in 0usize..16usize { s = s + (c[dx] as i32) }
  s
}

fn intra_row16_sad(c: &[u8], mean: i32) -> i32
  requires c.len() >= 16usize
{
  let mut s: i32 = 0i32
  for dx in 0usize..16usize {
    let d: i32 = (c[dx] as i32) - mean
    s = s + (if d < 0i32 { -d } else { d })
  }
  s
}

fn intra_cost_16x16(cur: &[u8], w: usize, bx: usize, by: usize) -> i32
  requires w >= 16usize
{
  let clen: usize = cur.len()
  let mut sum: i32 = 0i32
  for dy in 0usize..16usize {
    let co: usize = (by + dy) * w + bx
    if co + 16usize <= clen {
      let sc: &[u8] = &cur[co..co + 16usize]
      if sc.len() >= 16usize {
        sum = sum + intra_row16_sum(sc)
      }
    }
  }
  let mean: i32 = (sum + 128i32) >> 8i32
  let mut sad: i32 = 0i32
  for dy in 0usize..16usize {
    let co: usize = (by + dy) * w + bx
    if co + 16usize <= clen {
      let sc: &[u8] = &cur[co..co + 16usize]
      if sc.len() >= 16usize {
        sad = sad + intra_row16_sad(sc, mean)
      }
    }
  }
  sad
}

fn median3_i32(a: i32, b: i32, c: i32) -> i32 {
  if a <= b {
    if b <= c { return b }
    if a <= c { return c }
    return a
  }
  if a <= c { return a }
  if b <= c { return c }
  b
}

fn predict_mv(
  mvs_x: &[i32], mvs_y: &[i32], mb_w: usize, mbx: usize, mby: usize,
  out_pmv: &mut [i32]
) -> ()
  requires out_pmv.len() >= 2usize
{
  let mut px: i32 = 0i32
  let mut py: i32 = 0i32
  if mbx > 0usize && mby == 0usize {
    let i: usize = mby * mb_w + (mbx - 1usize)
    if i < mvs_x.len() && i < mvs_y.len() { px = mvs_x[i]; py = mvs_y[i] }
  } else if mbx == 0usize && mby > 0usize {
    let i: usize = (mby - 1usize) * mb_w + mbx
    if i < mvs_x.len() && i < mvs_y.len() { px = mvs_x[i]; py = mvs_y[i] }
  } else if mbx > 0usize && mby > 0usize {
    let il: usize = mby * mb_w + (mbx - 1usize)
    let it: usize = (mby - 1usize) * mb_w + mbx
    let itr: usize = if mbx + 1usize < mb_w { (mby - 1usize) * mb_w + (mbx + 1usize) } else { (mby - 1usize) * mb_w + (mbx - 1usize) }
    if il < mvs_x.len() && it < mvs_x.len() && itr < mvs_x.len() && il < mvs_y.len() && it < mvs_y.len() && itr < mvs_y.len() {
      px = median3_i32(mvs_x[il], mvs_x[it], mvs_x[itr])
      py = median3_i32(mvs_y[il], mvs_y[it], mvs_y[itr])
    }
  }
  out_pmv[0usize] = px
  out_pmv[1usize] = py
}

// Diamond Search (LDSP + SDSP) returning best (mvx, mvy, cost) in out_res[0..3]
fn diamond_search_mb(
  cur_y: &[u8], ref_y: &[u8], w: usize, h: usize,
  bx: usize, by: usize, pmvx: i32, pmvy: i32,
  out_res: &mut [i32]
) -> ()
  requires w >= 16usize && h >= 16usize && out_res.len() >= 3usize
{
  let min_dx: i32 = if -(bx as i32) > -MV_RANGE { -(bx as i32) } else { -MV_RANGE }
  let max_dx: i32 = if ((w - 16usize - bx) as i32) < MV_RANGE { (w - 16usize - bx) as i32 } else { MV_RANGE }
  let min_dy: i32 = if -(by as i32) > -MV_RANGE { -(by as i32) } else { -MV_RANGE }
  let max_dy: i32 = if ((h - 16usize - by) as i32) < MV_RANGE { (h - 16usize - by) as i32 } else { MV_RANGE }

  let mut cx: i32 = clamp_i32(pmvx, min_dx, max_dx)
  let mut cy: i32 = clamp_i32(pmvy, min_dy, max_dy)
  let mut best_cost: i32 = sad_16x16_lim(cur_y, ref_y, w, bx, by, ((bx as i32) + cx) as usize, ((by as i32) + cy) as usize, 1000000i32) + (abs_i32(cx - pmvx) + abs_i32(cy - pmvy)) * 6i32
  if best_cost == 0i32 {
    out_res[0usize] = cx; out_res[1usize] = cy; out_res[2usize] = 0i32
    return
  }

  // Also test (0, 0) predictor
  if cx != 0i32 || cy != 0i32 {
    let pen0: i32 = (abs_i32(pmvx) + abs_i32(pmvy)) * 6i32
    if pen0 < best_cost {
      let c0: i32 = sad_16x16_lim(cur_y, ref_y, w, bx, by, bx, by, best_cost - pen0) + pen0
      if c0 < best_cost { best_cost = c0; cx = 0i32; cy = 0i32 }
    }
  }

  // LDSP (Large Diamond Search Pattern: 8 points at L1=2), up to 8 iterations
  let mut iter: usize = 0usize
  while iter < 8usize {
    let mut moved: bool = false
    let mut ncx: i32 = cx
    let mut ncy: i32 = cy
    for p in 0usize..8usize {
      let odx: i32 = if p == 0usize { 0i32 } else if p == 1usize { 1i32 } else if p == 2usize { 2i32 }
        else if p == 3usize { 1i32 } else if p == 4usize { 0i32 } else if p == 5usize { -1i32 }
        else if p == 6usize { -2i32 } else { -1i32 }
      let ody: i32 = if p == 0usize { -2i32 } else if p == 1usize { -1i32 } else if p == 2usize { 0i32 }
        else if p == 3usize { 1i32 } else if p == 4usize { 2i32 } else if p == 5usize { 1i32 }
        else if p == 6usize { 0i32 } else { -1i32 }
      let tx: i32 = cx + odx
      let ty: i32 = cy + ody
      if tx >= min_dx && tx <= max_dx && ty >= min_dy && ty <= max_dy {
        let pen: i32 = (abs_i32(tx - pmvx) + abs_i32(ty - pmvy)) * 6i32
        if pen < best_cost {
          let tc: i32 = sad_16x16_lim(cur_y, ref_y, w, bx, by, ((bx as i32) + tx) as usize, ((by as i32) + ty) as usize, best_cost - pen) + pen
          if tc < best_cost {
            best_cost = tc; ncx = tx; ncy = ty; moved = true
          }
        }
      }
    }
    cx = ncx; cy = ncy
    if !moved { break }
    iter = iter + 1usize
  }

  // SDSP (Small Diamond Search Pattern: 4 cardinal points at L1=1)
  let mut ncx2: i32 = cx
  let mut ncy2: i32 = cy
  for p in 0usize..4usize {
    let odx: i32 = if p == 0usize { 0i32 } else if p == 1usize { 1i32 } else if p == 2usize { 0i32 } else { -1i32 }
    let ody: i32 = if p == 0usize { -1i32 } else if p == 1usize { 0i32 } else if p == 2usize { 1i32 } else { 0i32 }
    let tx: i32 = cx + odx
    let ty: i32 = cy + ody
    if tx >= min_dx && tx <= max_dx && ty >= min_dy && ty <= max_dy {
      let pen: i32 = (abs_i32(tx - pmvx) + abs_i32(ty - pmvy)) * 6i32
      if pen < best_cost {
        let tc: i32 = sad_16x16_lim(cur_y, ref_y, w, bx, by, ((bx as i32) + tx) as usize, ((by as i32) + ty) as usize, best_cost - pen) + pen
        if tc < best_cost {
          best_cost = tc; ncx2 = tx; ncy2 = ty
        }
      }
    }
  }
  out_res[0usize] = ncx2
  out_res[1usize] = ncy2
  out_res[2usize] = best_cost
}

// ============================================================================
// Section 8: PVD1 Container Encode, Decode, Inspect, PSNR/SSIM & Video Generator
// ============================================================================

fn extract_row8_intra(c: &[u8], out_blk: &mut [i32], bo: usize) -> ()
  requires c.len() >= 8usize && out_blk.len() >= bo + 8usize
{
  for dx in 0usize..8usize { out_blk[bo + dx] = (c[dx] as i32) - 128i32 }
}

fn extract_row8_inter(c: &[u8], p: &[u8], out_blk: &mut [i32], bo: usize) -> ()
  requires c.len() >= 8usize && p.len() >= 8usize && out_blk.len() >= bo + 8usize
{
  for dx in 0usize..8usize { out_blk[bo + dx] = (c[dx] as i32) - (p[dx] as i32) }
}

fn extract_8x8_residual(
  cur: &[u8], pred: &[u8], stride: usize, x0: usize, y0: usize,
  rx0: usize, ry0: usize, is_intra: bool, out_blk: &mut [i32]
) -> ()
  requires out_blk.len() >= 64usize
{
  let clen: usize = cur.len()
  let plen: usize = pred.len()
  if is_intra {
    for dy in 0usize..8usize {
      let co: usize = (y0 + dy) * stride + x0
      let bo: usize = dy * 8usize
      if co + 8usize <= clen {
        let sc: &[u8] = &cur[co..co + 8usize]
        if sc.len() >= 8usize { extract_row8_intra(sc, out_blk, bo) }
      }
    }
  } else {
    for dy in 0usize..8usize {
      let co: usize = (y0 + dy) * stride + x0
      let ro: usize = (ry0 + dy) * stride + rx0
      let bo: usize = dy * 8usize
      if co + 8usize <= clen && ro + 8usize <= plen {
        let sc: &[u8] = &cur[co..co + 8usize]
        let sp: &[u8] = &pred[ro..ro + 8usize]
        if sc.len() >= 8usize && sp.len() >= 8usize { extract_row8_inter(sc, sp, out_blk, bo) }
      }
    }
  }
}

fn recon_row8_intra(res_blk: &[i32], bo: usize, has_res: bool, d: &mut [u8]) -> ()
  requires res_blk.len() >= bo + 8usize && d.len() >= 8usize
{
  for dx in 0usize..8usize {
    let v: i32 = if has_res { 128i32 + res_blk[bo + dx] } else { 128i32 }
    d[dx] = clamp_u8(v)
  }
}

fn recon_row8_inter(p: &[u8], res_blk: &[i32], bo: usize, has_res: bool, d: &mut [u8]) -> ()
  requires p.len() >= 8usize && res_blk.len() >= bo + 8usize && d.len() >= 8usize
{
  for dx in 0usize..8usize {
    let pv: i32 = p[dx] as i32
    let v: i32 = if has_res { pv + res_blk[bo + dx] } else { pv }
    d[dx] = clamp_u8(v)
  }
}

fn recon_row8_dc_intra(px: u8, d: &mut [u8]) -> ()
  requires d.len() >= 8usize
{
  for dx in 0usize..8usize { d[dx] = px }
}

fn recon_row8_dc_inter(p: &[u8], dc_val: i32, d: &mut [u8]) -> ()
  requires p.len() >= 8usize && d.len() >= 8usize
{
  for dx in 0usize..8usize { d[dx] = clamp_u8((p[dx] as i32) + dc_val) }
}

fn recon_8x8_dc_only(
  pred: &[u8], stride: usize, x0: usize, y0: usize,
  rx0: usize, ry0: usize, is_intra: bool, dc_coef: i32,
  dst: &mut [u8]
) -> () {
  let t0: i32 = (dc_coef * 1448i32 + 512i32) >> 10i32
  let dc_val: i32 = (t0 * 1448i32 + 8192i32) >> 14i32
  let dlen: usize = dst.len()
  let plen: usize = pred.len()
  if is_intra {
    let px: u8 = clamp_u8(128i32 + dc_val)
    for dy in 0usize..8usize {
      let doff: usize = (y0 + dy) * stride + x0
      if doff + 8usize <= dlen {
        let sd: &mut [u8] = &mut dst[doff..doff + 8usize]
        if sd.len() >= 8usize { recon_row8_dc_intra(px, sd) }
      }
    }
  } else {
    for dy in 0usize..8usize {
      let doff: usize = (y0 + dy) * stride + x0
      let ro: usize = (ry0 + dy) * stride + rx0
      if doff + 8usize <= dlen && ro + 8usize <= plen {
        let sp: &[u8] = &pred[ro..ro + 8usize]
        let sd: &mut [u8] = &mut dst[doff..doff + 8usize]
        if sp.len() >= 8usize && sd.len() >= 8usize { recon_row8_dc_inter(sp, dc_val, sd) }
      }
    }
  }
}

fn recon_8x8_block(
  pred: &[u8], stride: usize, x0: usize, y0: usize,
  rx0: usize, ry0: usize, is_intra: bool, res_blk: &[i32], has_res: bool,
  dst: &mut [u8]
) -> ()
  requires res_blk.len() >= 64usize
{
  let dlen: usize = dst.len()
  let plen: usize = pred.len()
  if is_intra {
    for dy in 0usize..8usize {
      let doff: usize = (y0 + dy) * stride + x0
      let bo: usize = dy * 8usize
      if doff + 8usize <= dlen {
        let sd: &mut [u8] = &mut dst[doff..doff + 8usize]
        if sd.len() >= 8usize { recon_row8_intra(res_blk, bo, has_res, sd) }
      }
    }
  } else {
    for dy in 0usize..8usize {
      let doff: usize = (y0 + dy) * stride + x0
      let ro: usize = (ry0 + dy) * stride + rx0
      let bo: usize = dy * 8usize
      if doff + 8usize <= dlen && ro + 8usize <= plen {
        let sp: &[u8] = &pred[ro..ro + 8usize]
        let sd: &mut [u8] = &mut dst[doff..doff + 8usize]
        if sp.len() >= 8usize && sd.len() >= 8usize { recon_row8_inter(sp, res_blk, bo, has_res, sd) }
      }
    }
  }
}

// Encodes multi-frame RGB24 sequence into PVD1 container.
// Optional out_mv_dump (if len >= mb_count*2) captures MVs of the last P-frame for render-png.
// Optional out_frame_bytes (if len >= nf) captures per-frame encoded byte sizes.
fn pvd_encode_frame(
  rgb_frame: &[u8], w: usize, h: usize, cw: usize, ch: usize,
  mb_w: usize, mb_h: usize, mb_cnt: usize,
  matrix_id: u8, is_i_frame: bool, ftype: u8,
  crc_tbl: &[u32], zz: &[usize],
  q_intra: &[i32], q_intra_mul: &[i32], q_intra_dz: &[i32],
  q_inter: &[i32], q_inter_mul: &[i32], q_inter_dz: &[i32],
  cur_y: &mut [u8], cur_cb: &mut [u8], cur_cr: &mut [u8],
  ref_y: &[u8], ref_cb: &[u8], ref_cr: &[u8],
  rec_y: &mut [u8], rec_cb: &mut [u8], rec_cr: &mut [u8],
  mvs_x: &mut [i32], mvs_y: &mut [i32], pmv: &mut [i32], ds_res: &mut [i32],
  blk_in: &mut [i32], blk_dct: &mut [i32], blk_tmp: &mut [i32], blk_dq: &mut [i32], blk_idct: &mut [i32],
  qzz_all: &mut [i32], last_nz_all: &mut [i32], bw_st: &mut [u64],
  out_pvd: &mut [u8], pos: usize, f: usize,
  out_frame_bytes: &mut [u32], out_mv_dump: &mut [i32]
) -> i64
  requires w >= 16usize && h >= 16usize && crc_tbl.len() >= 256usize && zz.len() >= 64usize
  requires q_intra.len() >= 64usize && q_intra_mul.len() >= 64usize && q_intra_dz.len() >= 64usize
  requires q_inter.len() >= 64usize && q_inter_mul.len() >= 64usize && q_inter_dz.len() >= 64usize
  requires rgb_frame.len() >= w * h * 3usize
  requires cur_y.len() >= w * h && cur_cb.len() >= (w / 2usize) * (h / 2usize) && cur_cr.len() >= (w / 2usize) * (h / 2usize)
  requires pmv.len() >= 2usize && ds_res.len() >= 3usize
  requires blk_in.len() >= 64usize && blk_dct.len() >= 64usize && blk_tmp.len() >= 64usize
  requires blk_dq.len() >= 64usize && blk_idct.len() >= 64usize
  requires qzz_all.len() >= 384usize && last_nz_all.len() >= 6usize && bw_st.len() >= 3usize
  requires mvs_x.len() >= mb_cnt && mvs_y.len() >= mb_cnt && mb_cnt >= mb_w * mb_h
{
  rgb24_to_ycbcr420(rgb_frame, w, h, matrix_id, cur_y, cur_cb, cur_cr)

  if pos + FRAME_HDR_SIZE >= out_pvd.len() { return ERR_CAPACITY }
  let fhdr_pos: usize = pos
  let fdata_start: usize = pos + FRAME_HDR_SIZE
  bw_st[0usize] = fdata_start as u64
  bw_st[1usize] = 0u64
  bw_st[2usize] = 0u64

  for mby in 0usize..mb_h {
    let by: usize = mby * 16usize
    let cby: usize = mby * 8usize
    for mbx in 0usize..mb_w {
      let bx: usize = mbx * 16usize
      let cbx: usize = mbx * 8usize
      let mi: usize = mby * mb_w + mbx

      let mut mb_intra: bool = is_i_frame
      let mut mvx: i32 = 0i32
      let mut mvy: i32 = 0i32
      let mut pmvx: i32 = 0i32
      let mut pmvy: i32 = 0i32

      let mut inter_cost: i32 = 1000000i32
      if !is_i_frame {
        predict_mv(mvs_x, mvs_y, mb_w, mbx, mby, pmv)
        pmvx = pmv[0usize]
        pmvy = pmv[1usize]
        diamond_search_mb(cur_y, ref_y, w, h, bx, by, pmvx, pmvy, ds_res)
        mvx = ds_res[0usize]
        mvy = ds_res[1usize]
        inter_cost = ds_res[2usize]
        if inter_cost > 512i32 {
          let intra_cost: i32 = intra_cost_16x16(cur_y, w, bx, by)
          if intra_cost + 512i32 < inter_cost {
            mb_intra = true
            mvx = 0i32
            mvy = 0i32
          }
        }
      }
      mvs_x[mi] = mvx
      mvs_y[mi] = mvy

      let rbx: usize = ((bx as i32) + mvx) as usize
      let rby: usize = ((by as i32) + mvy) as usize
      let cmvx: i32 = mvx >> 1i32
      let cmvy: i32 = mvy >> 1i32
      let rcbx: usize = clamp_i32((cbx as i32) + cmvx, 0i32, (cw - 8usize) as i32) as usize
      let rcby: usize = clamp_i32((cby as i32) + cmvy, 0i32, (ch - 8usize) as i32) as usize

      let mut cbp: u32 = 0u32
      // 6 blocks: 0..3 Y, 4 Cb, 5 Cr
      for b in 0usize..6usize {
        if !mb_intra && inter_cost == 0i32 && b < 4usize {
          last_nz_all[b] = -1i32
          let sx: usize = (b & 1usize) * 8usize
          let sy: usize = (b >> 1usize) * 8usize
          recon_8x8_block(ref_y, w, bx + sx, by + sy, rbx + sx, rby + sy, false, blk_idct, false, rec_y)
          continue
        }
        if b < 4usize {
          let sx: usize = (b & 1usize) * 8usize
          let sy: usize = (b >> 1usize) * 8usize
          extract_8x8_residual(cur_y, ref_y, w, bx + sx, by + sy, rbx + sx, rby + sy, mb_intra, blk_in)
        } else if b == 4usize {
          extract_8x8_residual(cur_cb, ref_cb, cw, cbx, cby, rcbx, rcby, mb_intra, blk_in)
        } else {
          extract_8x8_residual(cur_cr, ref_cr, cw, cbx, cby, rcbx, rcby, mb_intra, blk_in)
        }
        dct8x8_fwd(blk_in, blk_dct, blk_tmp)
        let qzz_s: &mut [i32] = &mut qzz_all[b * 64usize..(b + 1usize) * 64usize]
        if qzz_s.len() < 64usize { return ERR_CAPACITY }
        let lnz: i32 = if mb_intra {
          quant_block_zz(blk_dct, q_intra, q_intra_mul, q_intra_dz, zz, qzz_s, blk_dq)
        } else {
          quant_block_zz(blk_dct, q_inter, q_inter_mul, q_inter_dz, zz, qzz_s, blk_dq)
        }
        last_nz_all[b] = lnz
        if lnz >= 0i32 {
          cbp = cbp | (1u32 << (b as u32))
          if lnz > 0i32 { idct8x8_inv(blk_dq, blk_idct, blk_tmp) }
        }
        if lnz == 0i32 {
          if b < 4usize {
            let sx: usize = (b & 1usize) * 8usize
            let sy: usize = (b >> 1usize) * 8usize
            recon_8x8_dc_only(ref_y, w, bx + sx, by + sy, rbx + sx, rby + sy, mb_intra, blk_dq[0usize], rec_y)
          } else if b == 4usize {
            recon_8x8_dc_only(ref_cb, cw, cbx, cby, rcbx, rcby, mb_intra, blk_dq[0usize], rec_cb)
          } else {
            recon_8x8_dc_only(ref_cr, cw, cbx, cby, rcbx, rcby, mb_intra, blk_dq[0usize], rec_cr)
          }
        } else if b < 4usize {
          let sx: usize = (b & 1usize) * 8usize
          let sy: usize = (b >> 1usize) * 8usize
          recon_8x8_block(ref_y, w, bx + sx, by + sy, rbx + sx, rby + sy, mb_intra, blk_idct, lnz > 0i32, rec_y)
        } else if b == 4usize {
          recon_8x8_block(ref_cb, cw, cbx, cby, rcbx, rcby, mb_intra, blk_idct, lnz > 0i32, rec_cb)
        } else {
          recon_8x8_block(ref_cr, cw, cbx, cby, rcbx, rcby, mb_intra, blk_idct, lnz > 0i32, rec_cr)
        }
      }

      // Emit MB header & coded blocks
      if is_i_frame {
        if !bw_put(out_pvd, bw_st, cbp as u64, 6u32) { return ERR_CAPACITY }
      } else {
        let can_skip: bool = (!mb_intra) && (cbp == 0u32) && (mvx == pmvx) && (mvy == pmvy)
        if can_skip {
          if !bw_put(out_pvd, bw_st, 1u64, 1u32) { return ERR_CAPACITY }
        } else {
          if !bw_put(out_pvd, bw_st, 0u64, 1u32) { return ERR_CAPACITY }
          if mb_intra {
            if !bw_put(out_pvd, bw_st, 1u64, 1u32) { return ERR_CAPACITY }
            if !bw_put(out_pvd, bw_st, cbp as u64, 6u32) { return ERR_CAPACITY }
          } else {
            if !bw_put(out_pvd, bw_st, 0u64, 1u32) { return ERR_CAPACITY }
            if !bw_put_se(out_pvd, bw_st, mvx - pmvx) { return ERR_CAPACITY }
            if !bw_put_se(out_pvd, bw_st, mvy - pmvy) { return ERR_CAPACITY }
            if !bw_put(out_pvd, bw_st, cbp as u64, 6u32) { return ERR_CAPACITY }
          }
        }
      }
      for b in 0usize..6usize {
        if (cbp & (1u32 << (b as u32))) != 0u32 {
          let qzz_r: &[i32] = &qzz_all[b * 64usize..(b + 1usize) * 64usize]
          if qzz_r.len() < 64usize { return ERR_CAPACITY }
          if !encode_block_rle(out_pvd, bw_st, qzz_r, last_nz_all[b]) {
            return ERR_CAPACITY
          }
        }
      }
    }
  }

  if !bw_flush(out_pvd, bw_st) { return ERR_CAPACITY }
  let fend: usize = bw_st[0usize] as usize
  let fdata_len: usize = fend - fdata_start
  let fcrc: u32 = crc32_range(crc_tbl, out_pvd, fdata_start, fend)
  out_pvd[fhdr_pos] = ftype
  write_u32_le(out_pvd, fhdr_pos + 1usize, fdata_len as u32)
  write_u32_le(out_pvd, fhdr_pos + 5usize, fcrc)

  if f < out_frame_bytes.len() { out_frame_bytes[f] = (FRAME_HDR_SIZE + fdata_len) as u32 }
  if !is_i_frame && out_mv_dump.len() >= mb_cnt * 2usize {
    for mi in 0usize..mb_cnt {
      out_mv_dump[mi * 2usize] = mvs_x[mi]
      out_mv_dump[mi * 2usize + 1usize] = mvs_y[mi]
    }
  }
  fend as i64
}

fn pvd_encode_mem(
  rgb_seq: &[u8], w: usize, h: usize, nf: usize,
  matrix_id: u8, qscale: u8, gop: u8, fps: u32,
  crc_tbl: &[u32], out_pvd: &mut [u8],
  out_frame_bytes: &mut [u32], out_mv_dump: &mut [i32]
) -> i64
  requires crc_tbl.len() >= 256usize
{
  if w < 16usize || h < 16usize || w > MAX_DIM_W || h > MAX_DIM_H { return ERR_BAD_DIMS }
  if (w & 15usize) != 0usize || (h & 15usize) != 0usize { return ERR_BAD_DIMS }
  if nf == 0usize || nf > MAX_FRAMES { return ERR_BAD_HEADER }
  if matrix_id > 1u8 || qscale < 1u8 || qscale > 63u8 || gop < 1u8 || gop > 64u8 { return ERR_BAD_HEADER }
  if fps == 0u32 || fps > 120u32 { return ERR_BAD_HEADER }
  let fbytes: usize = w * h * 3usize
  if rgb_seq.len() < nf * fbytes { return ERR_CAPACITY }
  if out_pvd.len() < PVD_HDR_SIZE + nf * FRAME_HDR_SIZE + 1024usize { return ERR_CAPACITY }

  let cw: usize = w / 2usize
  let ch: usize = h / 2usize
  let y_sz: usize = w * h
  let c_sz: usize = cw * ch
  let mb_w: usize = w / 16usize
  let mb_h: usize = h / 16usize
  let mb_cnt: usize = mb_w * mb_h

  region er {
    let mut zz = alloc<usize>(64usize) in er
    init_zigzag(zz)
    let mut q_intra = alloc<i32>(64usize) in er
    let mut q_intra_mul = alloc<i32>(64usize) in er
    let mut q_intra_dz = alloc<i32>(64usize) in er
    let mut q_inter = alloc<i32>(64usize) in er
    let mut q_inter_mul = alloc<i32>(64usize) in er
    let mut q_inter_dz = alloc<i32>(64usize) in er
    init_qmat_fast(qscale, true, q_intra, q_intra_mul, q_intra_dz)
    init_qmat_fast(qscale, false, q_inter, q_inter_mul, q_inter_dz)

    let mut cur_y = alloc<u8>(y_sz) in er
    let mut cur_cb = alloc<u8>((w / 2usize) * (h / 2usize)) in er
    let mut cur_cr = alloc<u8>((w / 2usize) * (h / 2usize)) in er
    let mut buf_ya = alloc<u8>(y_sz) in er
    let mut buf_cba = alloc<u8>(c_sz) in er
    let mut buf_cra = alloc<u8>(c_sz) in er
    let mut buf_yb = alloc<u8>(y_sz) in er
    let mut buf_cbb = alloc<u8>(c_sz) in er
    let mut buf_crb = alloc<u8>(c_sz) in er

    let mut mvs_x = alloc<i32>(mb_cnt) in er
    let mut mvs_y = alloc<i32>(mb_cnt) in er
    let mut pmv = alloc<i32>(2usize) in er
    let mut ds_res = alloc<i32>(3usize) in er

    let mut blk_in = alloc<i32>(64usize) in er
    let mut blk_dct = alloc<i32>(64usize) in er
    let mut blk_tmp = alloc<i32>(64usize) in er
    let mut blk_dq = alloc<i32>(64usize) in er
    let mut blk_idct = alloc<i32>(64usize) in er
    let mut qzz_all = alloc<i32>(384usize) in er
    let mut last_nz_all = alloc<i32>(6usize) in er

    let mut bw_st = alloc<u64>(3usize) in er
    let mut pos: usize = PVD_HDR_SIZE

    for f in 0usize..nf {
      let is_i_frame: bool = (f % (gop as usize)) == 0usize
      let ftype: u8 = if is_i_frame { FRAME_I } else { FRAME_P }
      let rgb_f: &[u8] = &rgb_seq[f * fbytes..(f + 1usize) * fbytes]
      if rgb_f.len() < w * h * 3usize || cur_y.len() < w * h || cur_cb.len() < (w / 2usize) * (h / 2usize) || cur_cr.len() < (w / 2usize) * (h / 2usize) || mb_cnt < mb_w * mb_h {
        return ERR_CAPACITY
      }
      let next_pos: i64 = if (f & 1usize) == 0usize {
        pvd_encode_frame(
          rgb_f, w, h, cw, ch, mb_w, mb_h, mb_cnt,
          matrix_id, is_i_frame, ftype, crc_tbl, zz,
          q_intra, q_intra_mul, q_intra_dz, q_inter, q_inter_mul, q_inter_dz,
          cur_y, cur_cb, cur_cr,
          buf_ya, buf_cba, buf_cra,
          buf_yb, buf_cbb, buf_crb,
          mvs_x, mvs_y, pmv, ds_res,
          blk_in, blk_dct, blk_tmp, blk_dq, blk_idct,
          qzz_all, last_nz_all, bw_st,
          out_pvd, pos, f, out_frame_bytes, out_mv_dump
        )
      } else {
        pvd_encode_frame(
          rgb_f, w, h, cw, ch, mb_w, mb_h, mb_cnt,
          matrix_id, is_i_frame, ftype, crc_tbl, zz,
          q_intra, q_intra_mul, q_intra_dz, q_inter, q_inter_mul, q_inter_dz,
          cur_y, cur_cb, cur_cr,
          buf_yb, buf_cbb, buf_crb,
          buf_ya, buf_cba, buf_cra,
          mvs_x, mvs_y, pmv, ds_res,
          blk_in, blk_dct, blk_tmp, blk_dq, blk_idct,
          qzz_all, last_nz_all, bw_st,
          out_pvd, pos, f, out_frame_bytes, out_mv_dump
        )
      }
      if next_pos < 0i64 { return next_pos }
      pos = next_pos as usize
    }

    let payload_bytes: usize = pos - PVD_HDR_SIZE
    let payload_crc: u32 = crc32_range(crc_tbl, out_pvd, PVD_HDR_SIZE, pos)
    // Header: PVD1
    out_pvd[0usize] = 80u8; out_pvd[1usize] = 86u8; out_pvd[2usize] = 68u8; out_pvd[3usize] = 49u8
    out_pvd[4usize] = 1u8
    out_pvd[5usize] = matrix_id
    out_pvd[6usize] = qscale
    out_pvd[7usize] = gop
    write_u32_le(out_pvd, 8usize, w as u32)
    write_u32_le(out_pvd, 12usize, h as u32)
    write_u32_le(out_pvd, 16usize, nf as u32)
    write_u32_le(out_pvd, 20usize, fps)
    write_u32_le(out_pvd, 24usize, 0u32)
    write_u32_le(out_pvd, 28usize, payload_bytes as u32)
    write_u32_le(out_pvd, 32usize, payload_crc)
    let hdr_crc: u32 = crc32_range(crc_tbl, out_pvd, 0usize, 36usize)
    write_u32_le(out_pvd, 36usize, hdr_crc)
    pos as i64
  }
}

// Parses & validates PVD1 40-byte header + CRC-32.
// hdr[0]=matrix_id, [1]=qscale, [2]=gop, [3]=w, [4]=h, [5]=nf, [6]=fps, [7]=payload_bytes
fn pvd_parse_header(src: &[u8], src_len: usize, crc_tbl: &[u32], hdr: &mut [usize]) -> i64
  requires crc_tbl.len() >= 256usize && hdr.len() >= 8usize
{
  if src_len < PVD_HDR_SIZE || src_len > src.len() { return ERR_TRUNCATED }
  if src[0usize] != 80u8 || src[1usize] != 86u8 || src[2usize] != 68u8 || src[3usize] != 49u8 {
    return ERR_BAD_MAGIC
  }
  let stored_hcrc: u32 = read_u32_le(src, 36usize)
  let calc_hcrc: u32 = crc32_range(crc_tbl, src, 0usize, 36usize)
  if stored_hcrc != calc_hcrc { return ERR_BAD_CRC }
  if src[4usize] != 1u8 { return ERR_BAD_HEADER }
  let mat: u8 = src[5usize]
  let qs: u8 = src[6usize]
  let gop: u8 = src[7usize]
  if mat > 1u8 || qs < 1u8 || qs > 63u8 || gop < 1u8 || gop > 64u8 { return ERR_BAD_HEADER }
  let w: usize = read_u32_le(src, 8usize) as usize
  let h: usize = read_u32_le(src, 12usize) as usize
  let nf: usize = read_u32_le(src, 16usize) as usize
  let fps: usize = read_u32_le(src, 20usize) as usize
  let flags: u32 = read_u32_le(src, 24usize)
  let plen: usize = read_u32_le(src, 28usize) as usize
  let stored_pcrc: u32 = read_u32_le(src, 32usize)
  if flags != 0u32 { return ERR_BAD_HEADER }
  if w < 16usize || h < 16usize || w > MAX_DIM_W || h > MAX_DIM_H { return ERR_BAD_DIMS }
  if (w & 15usize) != 0usize || (h & 15usize) != 0usize { return ERR_BAD_DIMS }
  if nf == 0usize || nf > MAX_FRAMES || fps == 0usize || fps > 120usize { return ERR_BAD_HEADER }
  if PVD_HDR_SIZE + plen > src_len { return ERR_TRUNCATED }
  if PVD_HDR_SIZE + plen < src_len { return ERR_TRAILING }
  let calc_pcrc: u32 = crc32_range(crc_tbl, src, PVD_HDR_SIZE, PVD_HDR_SIZE + plen)
  if stored_pcrc != calc_pcrc { return ERR_BAD_CRC }

  hdr[0usize] = mat as usize
  hdr[1usize] = qs as usize
  hdr[2usize] = gop as usize
  hdr[3usize] = w
  hdr[4usize] = h
  hdr[5usize] = nf
  hdr[6usize] = fps
  hdr[7usize] = plen
  ERR_OK
}

// Decodes PVD1 container into RGB24 frames (if write_rgb=true) and collects stats in stats[0..5]:
// stats[0]=i_frames, stats[1]=p_frames, stats[2]=skip_mbs, stats[3]=intra_mbs, stats[4]=inter_mbs
fn pvd_decode_frame(
  fsrc: &[u8], w: usize, h: usize, cw: usize, ch: usize,
  mb_w: usize, mb_h: usize, mat: u8, is_i_frame: bool,
  zz: &[usize], q_intra: &[i32], q_inter: &[i32],
  ref_y: &[u8], ref_cb: &[u8], ref_cr: &[u8],
  rec_y: &mut [u8], rec_cb: &mut [u8], rec_cr: &mut [u8],
  mvs_x: &mut [i32], mvs_y: &mut [i32], pmv: &mut [i32],
  blk_dq: &mut [i32], blk_tmp: &mut [i32], blk_idct: &mut [i32],
  br_st: &mut [u64], stats: &mut [u64],
  write_rgb: bool, dst_frame: &mut [u8]
) -> i64
  requires w >= 16usize && h >= 16usize && zz.len() >= 64usize
  requires q_intra.len() >= 64usize && q_inter.len() >= 64usize
  requires rec_y.len() >= w * h && rec_cb.len() >= (w / 2usize) * (h / 2usize) && rec_cr.len() >= (w / 2usize) * (h / 2usize)
  requires pmv.len() >= 2usize && blk_dq.len() >= 64usize && blk_tmp.len() >= 64usize && blk_idct.len() >= 64usize
  requires br_st.len() >= 4usize && stats.len() >= 5usize
  requires mvs_x.len() >= mb_w * mb_h && mvs_y.len() >= mb_w * mb_h
{
  br_st[0usize] = 0u64
  br_st[1usize] = 0u64
  br_st[2usize] = 0u64
  br_st[3usize] = 0u64

  for mby in 0usize..mb_h {
    let by: usize = mby * 16usize
    let cby: usize = mby * 8usize
    for mbx in 0usize..mb_w {
      let bx: usize = mbx * 16usize
      let cbx: usize = mbx * 8usize
      let mi: usize = mby * mb_w + mbx

      let mut mb_intra: bool = is_i_frame
      let mut mvx: i32 = 0i32
      let mut mvy: i32 = 0i32
      let mut cbp: u32 = 0u32

      if is_i_frame {
        cbp = br_get(fsrc, br_st, 6u32) as u32
        if br_st[3usize] != 0u64 { return ERR_TRUNCATED }
        stats[3usize] = stats[3usize] + 1u64
      } else {
        predict_mv(mvs_x, mvs_y, mb_w, mbx, mby, pmv)
        let pmvx: i32 = pmv[0usize]
        let pmvy: i32 = pmv[1usize]
        let is_skip: u64 = br_get(fsrc, br_st, 1u32)
        if br_st[3usize] != 0u64 { return ERR_TRUNCATED }
        if is_skip != 0u64 {
          mb_intra = false
          mvx = pmvx; mvy = pmvy; cbp = 0u32
          stats[2usize] = stats[2usize] + 1u64
        } else {
          let flag_intra: u64 = br_get(fsrc, br_st, 1u32)
          if br_st[3usize] != 0u64 { return ERR_TRUNCATED }
          if flag_intra != 0u64 {
            mb_intra = true
            mvx = 0i32; mvy = 0i32
            cbp = br_get(fsrc, br_st, 6u32) as u32
            if br_st[3usize] != 0u64 { return ERR_TRUNCATED }
            stats[3usize] = stats[3usize] + 1u64
          } else {
            mb_intra = false
            let dmvx: i32 = br_get_se(fsrc, br_st)
            let dmvy: i32 = br_get_se(fsrc, br_st)
            if br_st[3usize] != 0u64 { return ERR_TRUNCATED }
            mvx = pmvx + dmvx
            mvy = pmvy + dmvy
            cbp = br_get(fsrc, br_st, 6u32) as u32
            if br_st[3usize] != 0u64 { return ERR_TRUNCATED }
            stats[4usize] = stats[4usize] + 1u64
          }
        }
      }

      // Strict fail-closed MV bounds validation
      if !mb_intra {
        let rx_i: i32 = (bx as i32) + mvx
        let ry_i: i32 = (by as i32) + mvy
        if mvx < -MV_RANGE || mvx > MV_RANGE || mvy < -MV_RANGE || mvy > MV_RANGE {
          return ERR_MV_OOB
        }
        if rx_i < 0i32 || ry_i < 0i32 || rx_i + 16i32 > (w as i32) || ry_i + 16i32 > (h as i32) {
          return ERR_MV_OOB
        }
      }
      mvs_x[mi] = mvx
      mvs_y[mi] = mvy

      let rbx: usize = ((bx as i32) + mvx) as usize
      let rby: usize = ((by as i32) + mvy) as usize
      let cmvx: i32 = mvx >> 1i32
      let cmvy: i32 = mvy >> 1i32
      let rcbx: usize = clamp_i32((cbx as i32) + cmvx, 0i32, (cw - 8usize) as i32) as usize
      let rcby: usize = clamp_i32((cby as i32) + cmvy, 0i32, (ch - 8usize) as i32) as usize

      for b in 0usize..6usize {
        let has_res: bool = (cbp & (1u32 << (b as u32))) != 0u32
        let mut dc_only: bool = false
        if has_res {
          let r_mode: i32 = if mb_intra {
            decode_block_rle_fast(fsrc, br_st, q_intra, zz, blk_dq)
          } else {
            decode_block_rle_fast(fsrc, br_st, q_inter, zz, blk_dq)
          }
          if r_mode < 0i32 { return ERR_BAD_STREAM }
          if r_mode == 1i32 {
            dc_only = true
          } else {
            idct8x8_inv(blk_dq, blk_idct, blk_tmp)
          }
        }
        if dc_only {
          if b < 4usize {
            let sx: usize = (b & 1usize) * 8usize
            let sy: usize = (b >> 1usize) * 8usize
            recon_8x8_dc_only(ref_y, w, bx + sx, by + sy, rbx + sx, rby + sy, mb_intra, blk_dq[0usize], rec_y)
          } else if b == 4usize {
            recon_8x8_dc_only(ref_cb, cw, cbx, cby, rcbx, rcby, mb_intra, blk_dq[0usize], rec_cb)
          } else {
            recon_8x8_dc_only(ref_cr, cw, cbx, cby, rcbx, rcby, mb_intra, blk_dq[0usize], rec_cr)
          }
        } else if b < 4usize {
          let sx: usize = (b & 1usize) * 8usize
          let sy: usize = (b >> 1usize) * 8usize
          recon_8x8_block(ref_y, w, bx + sx, by + sy, rbx + sx, rby + sy, mb_intra, blk_idct, has_res, rec_y)
        } else if b == 4usize {
          recon_8x8_block(ref_cb, cw, cbx, cby, rcbx, rcby, mb_intra, blk_idct, has_res, rec_cb)
        } else {
          recon_8x8_block(ref_cr, cw, cbx, cby, rcbx, rcby, mb_intra, blk_idct, has_res, rec_cr)
        }
      }
    }
  }

  if write_rgb && dst_frame.len() >= w * h * 3usize {
    ycbcr420_to_rgb24(rec_y, rec_cb, rec_cr, w, h, mat, dst_frame)
  }
  ERR_OK
}

fn pvd_decode_mem(
  src: &[u8], src_len: usize, crc_tbl: &[u32],
  dst_rgb: &mut [u8], write_rgb: bool, hdr: &mut [usize], stats: &mut [u64]
) -> i64
  requires crc_tbl.len() >= 256usize && hdr.len() >= 8usize && stats.len() >= 5usize
{
  let hrc: i64 = pvd_parse_header(src, src_len, crc_tbl, hdr)
  if hrc < 0i64 { return hrc }
  let mat: u8 = hdr[0usize] as u8
  let qs: u8 = hdr[1usize] as u8
  let w: usize = hdr[3usize]
  let h: usize = hdr[4usize]
  let nf: usize = hdr[5usize]
  if w < 16usize || h < 16usize { return ERR_BAD_DIMS }
  let fbytes: usize = w * h * 3usize
  if write_rgb && dst_rgb.len() < nf * fbytes { return ERR_CAPACITY }

  let cw: usize = w / 2usize
  let ch: usize = h / 2usize
  let y_sz: usize = w * h
  let c_sz: usize = cw * ch
  let mb_w: usize = w / 16usize
  let mb_h: usize = h / 16usize
  let mb_cnt: usize = mb_w * mb_h

  for i in 0usize..5usize { stats[i] = 0u64 }

  region dr {
    let mut zz = alloc<usize>(64usize) in dr
    init_zigzag(zz)
    let mut q_intra = alloc<i32>(64usize) in dr
    let mut q_inter = alloc<i32>(64usize) in dr
    init_qmat(qs, true, q_intra)
    init_qmat(qs, false, q_inter)

    let mut buf_ya = alloc<u8>(y_sz) in dr
    let mut buf_cba = alloc<u8>((w / 2usize) * (h / 2usize)) in dr
    let mut buf_cra = alloc<u8>((w / 2usize) * (h / 2usize)) in dr
    let mut buf_yb = alloc<u8>(y_sz) in dr
    let mut buf_cbb = alloc<u8>((w / 2usize) * (h / 2usize)) in dr
    let mut buf_crb = alloc<u8>((w / 2usize) * (h / 2usize)) in dr

    let mut mvs_x = alloc<i32>(mb_cnt) in dr
    let mut mvs_y = alloc<i32>(mb_cnt) in dr
    let mut pmv = alloc<i32>(2usize) in dr
    let mut blk_dq = alloc<i32>(64usize) in dr
    let mut blk_tmp = alloc<i32>(64usize) in dr
    let mut blk_idct = alloc<i32>(64usize) in dr
    let mut br_st = alloc<u64>(4usize) in dr

    let mut pos: usize = PVD_HDR_SIZE
    for f in 0usize..nf {
      if pos + FRAME_HDR_SIZE > src_len { return ERR_TRUNCATED }
      let ftype: u8 = src[pos]
      let flen: usize = read_u32_le(src, pos + 1usize) as usize
      let fcrc: u32 = read_u32_le(src, pos + 5usize)
      if ftype > 1u8 { return ERR_BAD_STREAM }
      if f == 0usize && ftype != FRAME_I { return ERR_BAD_STREAM }
      let fdata_start: usize = pos + FRAME_HDR_SIZE
      let fdata_end: usize = fdata_start + flen
      if fdata_end > src_len { return ERR_TRUNCATED }
      if crc32_range(crc_tbl, src, fdata_start, fdata_end) != fcrc { return ERR_BAD_CRC }
      pos = fdata_end

      let is_i_frame: bool = ftype == FRAME_I
      if is_i_frame { stats[0usize] = stats[0usize] + 1u64 } else { stats[1usize] = stats[1usize] + 1u64 }

      let fsrc = &src[fdata_start..fdata_end]
      if buf_ya.len() < w * h || buf_yb.len() < w * h || buf_cba.len() < (w / 2usize) * (h / 2usize) || buf_cbb.len() < (w / 2usize) * (h / 2usize) || buf_cra.len() < (w / 2usize) * (h / 2usize) || buf_crb.len() < (w / 2usize) * (h / 2usize) || mvs_x.len() < mb_w * mb_h || mvs_y.len() < mb_w * mb_h {
        return ERR_CAPACITY
      }
      let frc: i64 = if (f & 1usize) == 0usize {
        pvd_decode_frame(
          fsrc, w, h, cw, ch, mb_w, mb_h, mat, is_i_frame,
          zz, q_intra, q_inter,
          buf_ya, buf_cba, buf_cra,
          buf_yb, buf_cbb, buf_crb,
          mvs_x, mvs_y, pmv, blk_dq, blk_tmp, blk_idct,
          br_st, stats, write_rgb, &mut dst_rgb[f * fbytes..(f + 1usize) * fbytes]
        )
      } else {
        pvd_decode_frame(
          fsrc, w, h, cw, ch, mb_w, mb_h, mat, is_i_frame,
          zz, q_intra, q_inter,
          buf_yb, buf_cbb, buf_crb,
          buf_ya, buf_cba, buf_cra,
          mvs_x, mvs_y, pmv, blk_dq, blk_tmp, blk_idct,
          br_st, stats, write_rgb, &mut dst_rgb[f * fbytes..(f + 1usize) * fbytes]
        )
      }
      if frc != ERR_OK { return frc }
    }
    if pos != src_len { return ERR_TRAILING }
  }
  ERR_OK
}

// ============================================================================
// Section 9: PSNR (dB), SSIM Telemetry & Deterministic Synthetic Video Generator
// ============================================================================

fn compute_psnr_rgb24(a: &[u8], b: &[u8], nbytes: usize) -> f64 {
  if nbytes == 0usize || nbytes > a.len() || nbytes > b.len() { return 0.0 }
  let mut sse: u64 = 0u64
  for i in 0usize..nbytes {
    let d: i64 = (a[i] as i64) - (b[i] as i64)
    sse = sse + ((d * d) as u64)
  }
  if sse == 0u64 { return 99.99 }
  let mse: f64 = (sse as f64) / (nbytes as f64)
  10.0 * log10_f64((255.0 * 255.0) / mse)
}

fn compute_ssim_luma_rgb24(a: &[u8], b: &[u8], w: usize, h: usize) -> f64 {
  let c1: f64 = 6.5025
  let c2: f64 = 58.5225
  let bx_n: usize = w / 8usize
  let by_n: usize = h / 8usize
  if bx_n == 0usize || by_n == 0usize { return 1.0 }
  let mut ssim_sum: f64 = 0.0
  for by in 0usize..by_n {
    for bx in 0usize..bx_n {
      let mut mx: f64 = 0.0
      let mut my: f64 = 0.0
      let mut sx2: f64 = 0.0
      let mut sy2: f64 = 0.0
      let mut sxy: f64 = 0.0
      for dy in 0usize..8usize {
        let row_o: usize = (by * 8usize + dy) * w
        for dx in 0usize..8usize {
          let p: usize = (row_o + bx * 8usize + dx) * 3usize
          let lx: f64 = (77.0 * (a[p] as f64) + 150.0 * (a[p + 1usize] as f64) + 29.0 * (a[p + 2usize] as f64)) / 256.0
          let ly: f64 = (77.0 * (b[p] as f64) + 150.0 * (b[p + 1usize] as f64) + 29.0 * (b[p + 2usize] as f64)) / 256.0
          mx = mx + lx; my = my + ly
          sx2 = sx2 + lx * lx; sy2 = sy2 + ly * ly; sxy = sxy + lx * ly
        }
      }
      mx = mx / 64.0; my = my / 64.0
      let vx: f64 = sx2 / 64.0 - mx * mx
      let vy: f64 = sy2 / 64.0 - my * my
      let cov: f64 = sxy / 64.0 - mx * my
      let num: f64 = (2.0 * mx * my + c1) * (2.0 * cov + c2)
      let den: f64 = (mx * mx + my * my + c1) * (vx + vy + c2)
      ssim_sum = ssim_sum + num / den
    }
  }
  ssim_sum / ((bx_n * by_n) as f64)
}

fn gen_video_seg16(
  out48: &mut [u8], x_base: i32, sy: i32, gy: i32, fi: i32,
  pan_x: i32, ox1: i32, dy1_2: i32, ox2: i32, dy2_2: i32,
  in_bar_y: bool, bx0: i32
) -> ()
  requires out48.len() >= 48usize
{
  let bar_hit_y: bool = in_bar_y
  for dx_u in 0usize..16usize {
    let xi: i32 = x_base + (dx_u as i32)
    let sx: i32 = xi - fi * pan_x
    let mut r: i32 = 12i32 + ((sx + sy) & 31i32)
    let mut g: i32 = 18i32 + ((sx * 2i32 - sy) & 31i32)
    let mut b: i32 = 42i32 + ((sx + sy * 2i32) & 63i32)
    if (sx & 31i32) == 0i32 || gy == 0i32 {
      r = r + 18i32; g = g + 44i32; b = b + 88i32
    }
    if dy1_2 < 484i32 {
      let dx1: i32 = xi - ox1
      let d2_1: i32 = dx1 * dx1 + dy1_2
      if d2_1 < 484i32 {
        let att: i32 = (484i32 - d2_1) >> 2i32
        r = r + (att >> 2i32)
        g = g + att + 40i32
        b = b + att + 80i32
      }
    }
    if dy2_2 < 400i32 {
      let dx2: i32 = xi - ox2
      let d2_2: i32 = dx2 * dx2 + dy2_2
      if d2_2 < 400i32 {
        let att: i32 = (400i32 - d2_2) >> 1i32
        r = r + att + 30i32
        g = g + (att >> 2i32)
        b = b + att + 70i32
      }
    }
    if bar_hit_y && xi >= bx0 && xi < bx0 + 24i32 {
      r = 56i32; g = 189i32; b = 248i32
    }
    let po: usize = dx_u * 3usize
    out48[po] = clamp_u8(r)
    out48[po + 1usize] = clamp_u8(g)
    out48[po + 2usize] = clamp_u8(b)
  }
}

// Deterministic integer synthetic multi-GOP video clip with real panning + moving objects
fn gen_video_clip(clip_id: usize, w: usize, h: usize, nf: usize, dst_rgb: &mut [u8]) -> () {
  let fbytes: usize = w * h * 3usize
  if dst_rgb.len() < nf * fbytes { return }
  let mode: usize = clip_id & 3usize
  let pan_x: i32 = if mode == 0usize { 3i32 } else if mode == 1usize { -4i32 } else if mode == 2usize { 2i32 } else { -2i32 }
  let pan_y: i32 = if mode == 0usize { 1i32 } else if mode == 1usize { 2i32 } else if mode == 2usize { -3i32 } else { 0i32 }
  let segs: usize = w / 16usize
  if (w & 15usize) != 0usize { return }

  for f in 0usize..nf {
    let fi: i32 = f as i32
    let fbase: usize = f * fbytes
    // Moving quantum orb center
    let ox1: i32 = (((w / 4usize) as i32) + fi * 6i32 + ((clip_id * 11usize) as i32)) % (w as i32)
    let oy1: i32 = (((h / 3usize) as i32) + fi * 3i32) % (h as i32)
    // Counter-moving violet orb center
    let ox2: i32 = ((((w * 3usize) / 4usize) as i32) - fi * 5i32 + (w as i32) * 4i32) % (w as i32)
    let oy2: i32 = ((((h * 2usize) / 3usize) as i32) - fi * 2i32 + (h as i32) * 4i32) % (h as i32)
    // Sliding bar
    let bx0: i32 = (16i32 + fi * 4i32 + ((clip_id * 7usize) as i32)) % ((w as i32) - 24i32)

    for y in 0usize..h {
      let yi: i32 = y as i32
      let sy: i32 = yi - fi * pan_y
      let gy: i32 = sy & 31i32
      let dy1: i32 = yi - oy1
      let dy1_2: i32 = dy1 * dy1
      let dy2: i32 = yi - oy2
      let dy2_2: i32 = dy2 * dy2
      let in_bar_y: bool = yi >= 16i32 && yi < 32i32
      let row_o: usize = fbase + y * w * 3usize
      for s in 0usize..segs {
        let so: usize = row_o + s * 48usize
        let sd: &mut [u8] = &mut dst_rgb[so..so + 48usize]
        if sd.len() >= 48usize {
          gen_video_seg16(
            sd, (s * 16usize) as i32, sy, gy, fi,
            pan_x, ox1, dy1_2, ox2, dy2_2, in_bar_y, bx0
          )
        }
      }
    }
  }
}

// ============================================================================
// Section 10: Pure-Phase RGBA8 DEFLATE PNG Encoder & 2D Drawing Primitives
// ============================================================================

fn png_adler32(data: &[u8], len: usize) -> u32 {
  let mut s1: u32 = 1u32
  let mut s2: u32 = 0u32
  let lim: usize = if len <= data.len() { len } else { data.len() }
  for i in 0usize..lim {
    s1 = (s1 + (data[i] as u32)) % 65521u32
    s2 = (s2 + s1) % 65521u32
  }
  (s2 << 16u32) | s1
}

fn bitrev(v: u32, n: u32) -> u32 {
  let mut x: u32 = v
  let mut r: u32 = 0u32
  for _i in 0u32..n {
    r = (r << 1u32) | (x & 1u32)
    x = x >> 1u32
  }
  r
}

fn png_bw_put(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nb: &mut [u32], bits: u32, nbits: u32) -> ()
  requires pos.len() >= 1usize && acc.len() >= 1usize && nb.len() >= 1usize
{
  let mut a: u64 = acc[0usize] | ((bits as u64) << (nb[0usize] as u64))
  let mut b: u32 = nb[0usize] + nbits
  let mut p: usize = pos[0usize]
  let olen: usize = out.len()
  while b >= 8u32 {
    if p < olen { out[p] = (a & 255u64) as u8 }
    p = p + 1usize
    a = a >> 8u64
    b = b - 8u32
  }
  pos[0usize] = p
  acc[0usize] = a
  nb[0usize] = b
}

fn deflate_emit_lit(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nb: &mut [u32], sym: u32) -> ()
  requires pos.len() >= 1usize && acc.len() >= 1usize && nb.len() >= 1usize
{
  if sym <= 143u32 {
    png_bw_put(out, pos, acc, nb, bitrev(48u32 + sym, 8u32), 8u32)
  } else if sym <= 255u32 {
    png_bw_put(out, pos, acc, nb, bitrev(400u32 + (sym - 144u32), 9u32), 9u32)
  } else if sym <= 279u32 {
    png_bw_put(out, pos, acc, nb, bitrev(sym - 256u32, 7u32), 7u32)
  } else {
    png_bw_put(out, pos, acc, nb, bitrev(192u32 + (sym - 280u32), 8u32), 8u32)
  }
}

fn deflate_emit_match(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nb: &mut [u32], mlen: usize, dist: usize) -> ()
  requires pos.len() >= 1usize && acc.len() >= 1usize && nb.len() >= 1usize
{
  let mut lsym: u32 = 257u32
  let mut lextra: u32 = 0u32
  let mut lval: u32 = 0u32
  if mlen == 258usize {
    lsym = 285u32
  } else if mlen <= 10usize {
    lsym = (254usize + mlen) as u32
  } else {
    let mut base: usize = 11usize
    let mut span: usize = 2usize
    let mut eb: u32 = 1u32
    let mut sc: u32 = 265u32
    while mlen >= base + span * 4usize {
      base = base + span * 4usize
      span = span * 2usize
      eb = eb + 1u32
      sc = sc + 4u32
    }
    let off: usize = mlen - base
    lsym = sc + ((off / span) as u32)
    lextra = eb
    lval = (off % span) as u32
  }
  deflate_emit_lit(out, pos, acc, nb, lsym)
  if lextra > 0u32 { png_bw_put(out, pos, acc, nb, lval, lextra) }

  let mut dcode: u32 = 0u32
  let mut dextra: u32 = 0u32
  let mut dval: u32 = 0u32
  if dist <= 4usize {
    dcode = (dist - 1usize) as u32
  } else {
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
  png_bw_put(out, pos, acc, nb, bitrev(dcode, 5u32), 5u32)
  if dextra > 0u32 { png_bw_put(out, pos, acc, nb, dval, dextra) }
}

fn png_lz_hash3(a: u8, b: u8, c: u8) -> usize {
  let x: u64 = (((a as u64) << 10u64) ^ ((b as u64) << 5u64) ^ (c as u64))
  (wrapping_mul(x, 2654435761u64) & 32767u64) as usize
}

fn encode_png_rgba8(rgba: &[u8], w: usize, h: usize, crc_tbl: &[u32], out: &mut [u8]) -> i64
  requires crc_tbl.len() >= 256usize
{
  let row_bytes: usize = w * 4usize
  let row_raw: usize = 1usize + row_bytes
  let raw_len: usize = row_raw * h
  if w * h * 4usize > rgba.len() || out.len() < raw_len + 65536usize { return -1i64 }

  region cr {
    let mut fbuf = alloc<u8>(raw_len) in cr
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
    let mut nb = alloc<u32>(1usize) in cr
    let mut head = alloc<i32>(32768usize) in cr
    let mut prev = alloc<i32>(32768usize) in cr
    for hi in 0usize..32768usize { head[hi] = -1i32; prev[hi] = -1i32 }
    pos[0usize] = p; acc[0usize] = 0u64; nb[0usize] = 0u32

    png_bw_put(out, pos, acc, nb, 3u32, 3u32)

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
        deflate_emit_match(out, pos, acc, nb, best_len, best_dist)
        let lim_i: usize = i + best_len
        let mut k: usize = i + 1usize
        while k < lim_i && k + 2usize < raw_len {
          let hv2: usize = png_lz_hash3(fbuf[k], fbuf[k + 1usize], fbuf[k + 2usize])
          prev[k & 32767usize] = head[hv2]
          head[hv2] = k as i32
          k = k + 1usize
        }
        i = lim_i
      } else {
        deflate_emit_lit(out, pos, acc, nb, fbuf[i] as u32)
        i = i + 1usize
      }
    }

    deflate_emit_lit(out, pos, acc, nb, 256u32)
    if nb[0usize] > 0u32 { png_bw_put(out, pos, acc, nb, 0u32, 8u32 - nb[0usize]) }
    p = pos[0usize]
    write_u32_be(out, p, adler); p = p + 4usize
    write_u32_be(out, idat_len_pos, (p - zlib_start) as u32)
    write_u32_be(out, p, crc32_range(crc_tbl, out, idat_crc_start, p)); p = p + 4usize

    write_u32_be(out, p, 0u32); p = p + 4usize
    let iend_start: usize = p
    out[p] = 73u8; out[p + 1usize] = 69u8; out[p + 2usize] = 78u8; out[p + 3usize] = 68u8; p = p + 4usize
    write_u32_be(out, p, crc32_range(crc_tbl, out, iend_start, p)); p = p + 4usize
    p as i64
  }
}

fn glyph_row(ch: u8, row: usize) -> u8 {
  if ch == 65u8 { if row == 0usize { return 14u8 }; if row == 3usize { return 31u8 }; return 17u8 }
  if ch == 66u8 { if row == 0usize || row == 3usize || row == 6usize { return 30u8 }; return 17u8 }
  if ch == 67u8 { if row == 0usize || row == 6usize { return 14u8 }; if row == 1usize || row == 5usize { return 17u8 }; return 16u8 }
  if ch == 68u8 { if row == 0usize || row == 6usize { return 28u8 }; if row == 1usize || row == 5usize { return 18u8 }; return 17u8 }
  if ch == 69u8 { if row == 0usize || row == 6usize { return 31u8 }; if row == 3usize { return 28u8 }; return 16u8 }
  if ch == 70u8 { if row == 0usize { return 31u8 }; if row == 3usize { return 28u8 }; return 16u8 }
  if ch == 71u8 { if row == 0usize || row == 6usize { return 14u8 }; if row == 3usize { return 23u8 }; if row >= 4usize { return 17u8 }; return 16u8 }
  if ch == 72u8 { if row == 3usize { return 31u8 }; return 17u8 }
  if ch == 73u8 { if row == 0usize || row == 6usize { return 14u8 }; return 4u8 }
  if ch == 74u8 { if row == 0usize { return 15u8 }; if row == 5usize { return 18u8 }; if row == 6usize { return 12u8 }; return 2u8 }
  if ch == 75u8 { if row == 0usize || row == 6usize { return 17u8 }; if row == 1usize || row == 5usize { return 18u8 }; if row == 2usize || row == 4usize { return 20u8 }; return 24u8 }
  if ch == 76u8 { if row == 6usize { return 31u8 }; return 16u8 }
  if ch == 77u8 { if row == 1usize { return 27u8 }; if row == 2usize { return 21u8 }; return 17u8 }
  if ch == 78u8 { if row == 1usize { return 25u8 }; if row == 2usize { return 21u8 }; if row == 3usize { return 19u8 }; return 17u8 }
  if ch == 79u8 { if row == 0usize || row == 6usize { return 14u8 }; return 17u8 }
  if ch == 80u8 { if row == 0usize || row == 3usize { return 30u8 }; if row <= 2usize { return 17u8 }; return 16u8 }
  if ch == 81u8 { if row == 0usize { return 14u8 }; if row == 4usize { return 21u8 }; if row == 5usize { return 18u8 }; if row == 6usize { return 13u8 }; return 17u8 }
  if ch == 82u8 { if row == 0usize || row == 3usize { return 30u8 }; if row == 4usize { return 20u8 }; if row == 5usize { return 18u8 }; return 17u8 }
  if ch == 83u8 { if row == 0usize || row == 3usize || row == 6usize { return 14u8 }; if row <= 2usize { return 16u8 }; return 1u8 }
  if ch == 84u8 { if row == 0usize { return 31u8 }; return 4u8 }
  if ch == 85u8 { if row == 6usize { return 14u8 }; return 17u8 }
  if ch == 86u8 { if row == 5usize { return 10u8 }; if row == 6usize { return 4u8 }; return 17u8 }
  if ch == 87u8 { if row == 4usize { return 21u8 }; if row == 5usize { return 27u8 }; return 17u8 }
  if ch == 88u8 { if row == 0usize || row == 6usize { return 17u8 }; if row == 1usize || row == 5usize { return 10u8 }; return 4u8 }
  if ch == 89u8 { if row <= 1usize { return 17u8 }; if row == 2usize { return 10u8 }; return 4u8 }
  if ch == 90u8 { if row == 0usize || row == 6usize { return 31u8 }; if row == 1usize { return 2u8 }; if row == 2usize { return 4u8 }; if row == 3usize { return 8u8 }; return 16u8 }
  if ch == 48u8 { if row == 0usize || row == 6usize { return 14u8 }; if row == 2usize { return 19u8 }; if row == 3usize { return 21u8 }; if row == 4usize { return 25u8 }; return 17u8 }
  if ch == 49u8 { if row == 0usize { return 4u8 }; if row == 1usize { return 12u8 }; if row == 6usize { return 14u8 }; return 4u8 }
  if ch == 50u8 { if row == 0usize || row == 3usize { return 14u8 }; if row <= 2usize { return 1u8 }; if row <= 5usize { return 16u8 }; return 31u8 }
  if ch == 51u8 { if row == 0usize || row == 3usize || row == 6usize { return 30u8 }; return 1u8 }
  if ch == 52u8 { if row <= 2usize { return 17u8 }; if row == 3usize { return 31u8 }; return 1u8 }
  if ch == 53u8 { if row == 0usize { return 31u8 }; if row <= 2usize { return 16u8 }; if row == 3usize || row == 6usize { return 30u8 }; return 1u8 }
  if ch == 54u8 { if row == 0usize || row == 3usize || row == 6usize { return 14u8 }; if row <= 2usize { return 16u8 }; return 17u8 }
  if ch == 55u8 { if row == 0usize { return 31u8 }; if row == 1usize { return 2u8 }; if row == 2usize { return 4u8 }; return 8u8 }
  if ch == 56u8 { if row == 0usize || row == 3usize || row == 6usize { return 14u8 }; return 17u8 }
  if ch == 57u8 { if row == 0usize || row == 3usize || row == 6usize { return 14u8 }; if row <= 2usize { return 17u8 }; return 1u8 }
  if ch == 46u8 { if row == 6usize { return 4u8 }; return 0u8 }
  if ch == 58u8 { if row == 2usize || row == 5usize { return 4u8 }; return 0u8 }
  if ch == 45u8 { if row == 3usize { return 14u8 }; return 0u8 }
  if ch == 47u8 { if row == 1usize { return 1u8 }; if row == 2usize { return 2u8 }; if row == 3usize { return 4u8 }; if row == 4usize { return 8u8 }; if row == 5usize { return 16u8 }; return 0u8 }
  if ch == 37u8 { if row == 0usize { return 25u8 }; if row == 1usize { return 26u8 }; if row == 3usize { return 4u8 }; if row == 5usize { return 11u8 }; if row == 6usize { return 19u8 }; return 0u8 }
  if ch == 40u8 { if row == 0usize || row == 6usize { return 2u8 }; if row == 1usize || row == 5usize { return 4u8 }; return 8u8 }
  if ch == 41u8 { if row == 0usize || row == 6usize { return 8u8 }; if row == 1usize || row == 5usize { return 4u8 }; return 2u8 }
  if ch == 61u8 { if row == 2usize || row == 4usize { return 14u8 }; return 0u8 }
  if ch == 60u8 { if row == 1usize || row == 5usize { return 2u8 }; if row == 2usize || row == 4usize { return 4u8 }; if row == 3usize { return 8u8 }; return 0u8 }
  if ch == 62u8 { if row == 1usize || row == 5usize { return 8u8 }; if row == 2usize || row == 4usize { return 4u8 }; if row == 3usize { return 2u8 }; return 0u8 }
  if ch == 95u8 { if row == 6usize { return 31u8 }; return 0u8 }
  if ch == 124u8 { return 4u8 }
  if ch == 43u8 { if row == 3usize { return 14u8 }; if row == 2usize || row == 4usize { return 4u8 }; return 0u8 }
  0u8
}

fn put_px(rgba: &mut [u8], w: usize, h: usize, x: usize, y: usize, r: u8, g: u8, b: u8) -> () {
  if x >= w || y >= h { return }
  let o: usize = (y * w + x) * 4usize
  if o + 3usize >= rgba.len() { return }
  rgba[o] = r; rgba[o + 1usize] = g; rgba[o + 2usize] = b; rgba[o + 3usize] = 255u8
}

fn fill_rect(rgba: &mut [u8], w: usize, h: usize, x0: usize, y0: usize, rw: usize, rh: usize, r: u8, g: u8, b: u8) -> () {
  let y1: usize = if y0 + rh <= h { y0 + rh } else { h }
  let x1: usize = if x0 + rw <= w { x0 + rw } else { w }
  for y in y0..y1 {
    for x in x0..x1 { put_px(rgba, w, h, x, y, r, g, b) }
  }
}

fn draw_rect_border(rgba: &mut [u8], w: usize, h: usize, x0: usize, y0: usize, rw: usize, rh: usize, r: u8, g: u8, b: u8) -> () {
  if rw == 0usize || rh == 0usize { return }
  fill_rect(rgba, w, h, x0, y0, rw, 2usize, r, g, b)
  fill_rect(rgba, w, h, x0, y0 + rh - 2usize, rw, 2usize, r, g, b)
  fill_rect(rgba, w, h, x0, y0, 2usize, rh, r, g, b)
  fill_rect(rgba, w, h, x0 + rw - 2usize, y0, 2usize, rh, r, g, b)
}

fn draw_line(rgba: &mut [u8], w: usize, h: usize, x0: i32, y0: i32, x1: i32, y1: i32, r: u8, g: u8, b: u8, thick: i32) -> () {
  let dx: i32 = abs_i32(x1 - x0)
  let dy: i32 = abs_i32(y1 - y0)
  let sx: i32 = if x0 < x1 { 1i32 } else { -1i32 }
  let sy: i32 = if y0 < y1 { 1i32 } else { -1i32 }
  let mut err: i32 = dx - dy
  let mut cx: i32 = x0
  let mut cy: i32 = y0
  let mut steps: i32 = 0i32
  while steps < 4000i32 {
    let mut oy: i32 = -thick
    while oy <= thick {
      let mut ox: i32 = -thick
      while ox <= thick {
        let px: i32 = cx + ox
        let py: i32 = cy + oy
        if px >= 0i32 && py >= 0i32 { put_px(rgba, w, h, px as usize, py as usize, r, g, b) }
        ox = ox + 1i32
      }
      oy = oy + 1i32
    }
    if cx == x1 && cy == y1 { break }
    let e2: i32 = err * 2i32
    if e2 > -dy { err = err - dy; cx = cx + sx }
    if e2 < dx { err = err + dx; cy = cy + sy }
    steps = steps + 1i32
  }
}

fn draw_text(rgba: &mut [u8], w: usize, h: usize, x0: usize, y0: usize, s: str, scale: usize, r: u8, g: u8, b: u8) -> () {
  let n: usize = s.len()
  for ci in 0usize..n {
    let ch: u8 = str_byte(s, ci)
    let gx: usize = x0 + ci * 6usize * scale
    for row in 0usize..7usize {
      let bits: u8 = glyph_row(ch, row)
      for col in 0usize..5usize {
        if ((bits >> ((4usize - col) as u8)) & 1u8) != 0u8 {
          fill_rect(rgba, w, h, gx + col * scale, y0 + row * scale, scale, scale, r, g, b)
        }
      }
    }
  }
}

fn draw_text_buf(rgba: &mut [u8], w: usize, h: usize, x0: usize, y0: usize, buf: &[u8], len: usize, scale: usize, r: u8, g: u8, b: u8) -> () {
  let lim: usize = if len <= buf.len() { len } else { buf.len() }
  for ci in 0usize..lim {
    let ch: u8 = buf[ci]
    let gx: usize = x0 + ci * 6usize * scale
    for row in 0usize..7usize {
      let bits: u8 = glyph_row(ch, row)
      for col in 0usize..5usize {
        if ((bits >> ((4usize - col) as u8)) & 1u8) != 0u8 {
          fill_rect(rgba, w, h, gx + col * scale, y0 + row * scale, scale, scale, r, g, b)
        }
      }
    }
  }
}

fn quantum_color_map(t_in: f64, out_rgb: &mut [u8]) -> ()
  requires out_rgb.len() >= 3usize
{
  let mut t: f64 = t_in
  if t < 0.0 { t = 0.0 }
  if t > 1.0 { t = 1.0 }
  // palette: #070913 -> #2563eb -> #7c3aed -> #a855f7 -> #38bdf8 -> #22d3ee
  let mut r: f64 = 7.0; let mut g: f64 = 9.0; let mut b: f64 = 19.0
  if t < 0.25 {
    let u: f64 = t / 0.25
    r = 7.0 + u * 30.0; g = 9.0 + u * 90.0; b = 19.0 + u * 216.0
  } else if t < 0.55 {
    let u: f64 = (t - 0.25) / 0.30
    r = 37.0 + u * 87.0; g = 99.0 - u * 41.0; b = 235.0 + u * 2.0
  } else if t < 0.80 {
    let u: f64 = (t - 0.55) / 0.25
    r = 124.0 + u * 44.0; g = 58.0 + u * 27.0; b = 237.0 + u * 10.0
  } else {
    let u: f64 = (t - 0.80) / 0.20
    r = 168.0 - u * 134.0; g = 85.0 + u * 126.0; b = 247.0 - u * 9.0
  }
  out_rgb[0usize] = clamp_u8(r as i32)
  out_rgb[1usize] = clamp_u8(g as i32)
  out_rgb[2usize] = clamp_u8(b as i32)
}

// ============================================================================
// Section 11: 1600x900 Phase Quantum Motion-Vector & Frame-Delta PNG Visualizer
// ============================================================================

fn blit_rgb_scaled(
  rgba: &mut [u8], cw: usize, ch: usize,
  src_rgb: &[u8], sw: usize, sh: usize,
  dx0: usize, dy0: usize, dw: usize, dh: usize
) -> () {
  for py in 0usize..dh {
    let sy: usize = (py * sh) / dh
    for px in 0usize..dw {
      let sx: usize = (px * sw) / dw
      let o: usize = (sy * sw + sx) * 3usize
      if o + 2usize < src_rgb.len() {
        put_px(rgba, cw, ch, dx0 + px, dy0 + py, src_rgb[o], src_rgb[o + 1usize], src_rgb[o + 2usize])
      }
    }
  }
}

fn render_quantum_png(path_z: &[u8], crc_tbl: &[u32]) -> i64
  requires crc_tbl.len() >= 256usize
{
  let W: usize = 1600usize
  let H: usize = 900usize
  let vw: usize = 192usize
  let vh: usize = 128usize
  let nf: usize = 16usize
  let fbytes: usize = vw * vh * 3usize
  let mb_w: usize = vw / 16usize
  let mb_h: usize = vh / 16usize
  let mb_cnt: usize = mb_w * mb_h

  region vr {
    let mut rgba = alloc<u8>(W * H * 4usize) in vr
    fill_rect(rgba, W, H, 0usize, 0usize, W, H, 7u8, 9u8, 19u8)

    // Generate live 16-frame 2-GOP sequence, encode & decode it
    let mut orig_seq = alloc<u8>(nf * fbytes) in vr
    let mut dec_seq = alloc<u8>(nf * fbytes) in vr
    gen_video_clip(0usize, vw, vh, nf, orig_seq)

    let mut pvd_buf = alloc<u8>(nf * fbytes + 65536usize) in vr
    let mut f_sizes = alloc<u32>(nf) in vr
    let mut mv_dump = alloc<i32>(mb_cnt * 2usize) in vr
    let pvd_len: i64 = pvd_encode_mem(orig_seq, vw, vh, nf, MAT_BT709, 8u8, 8u8, 30u32, crc_tbl, pvd_buf, f_sizes, mv_dump)
    if pvd_len <= 0i64 { return -1i64 }

    let mut hdr = alloc<usize>(8usize) in vr
    let mut stats = alloc<u64>(5usize) in vr
    let drc: i64 = pvd_decode_mem(pvd_buf, pvd_len as usize, crc_tbl, dec_seq, true, hdr, stats)
    if drc != ERR_OK { return -1i64 }

    // Per-frame PSNR & SSIM
    let mut f_psnr = alloc<f64>(nf) in vr
    let mut avg_psnr: f64 = 0.0
    let mut avg_ssim: f64 = 0.0
    for f in 0usize..nf {
      let ps: f64 = compute_psnr_rgb24(&orig_seq[f * fbytes..(f + 1usize) * fbytes], &dec_seq[f * fbytes..(f + 1usize) * fbytes], fbytes)
      let ss: f64 = compute_ssim_luma_rgb24(&orig_seq[f * fbytes..(f + 1usize) * fbytes], &dec_seq[f * fbytes..(f + 1usize) * fbytes], vw, vh)
      f_psnr[f] = ps
      avg_psnr = avg_psnr + ps
      avg_ssim = avg_ssim + ss
    }
    avg_psnr = avg_psnr / (nf as f64)
    avg_ssim = avg_ssim / (nf as f64)

    // Header Bar
    fill_rect(rgba, W, H, 0usize, 0usize, W, 74usize, 13u8, 18u8, 36u8)
    fill_rect(rgba, W, H, 0usize, 74usize, W, 2usize, 34u8, 211u8, 238u8)
    draw_text(rgba, W, H, 28usize, 14usize, "PHASE VID -- INTRA+INTER MOTION-COMPENSATED CODEC", 3usize, 56u8, 189u8, 248u8)
    draw_text(rgba, W, H, 28usize, 48usize, "YCBCR 4:2:0 + 8X8 DCT-II + DIAMOND SEARCH ME + CBP/RLE + PVD1 CRC-32", 2usize, 168u8, 85u8, 247u8)
    draw_text(rgba, W, H, 1340usize, 26usize, "PURE SAFE PHASE", 2usize, 34u8, 211u8, 238u8)

    // Panel 1 (Top-Left): Decoded Frame Strip (4 frames in 2x2 grid) x=24..528, y=92..540
    fill_rect(rgba, W, H, 24usize, 92usize, 504usize, 448usize, 11u8, 15u8, 30u8)
    draw_rect_border(rgba, W, H, 24usize, 92usize, 504usize, 448usize, 37u8, 99u8, 235u8)
    draw_text(rgba, W, H, 40usize, 106usize, "DECODED MULTI-GOP FRAME STRIP", 2usize, 34u8, 211u8, 238u8)

    let mut pick = alloc<usize>(4usize) in vr
    pick[0usize] = 0usize; pick[1usize] = 4usize; pick[2usize] = 8usize; pick[3usize] = 15usize
    let fw_s: usize = 222usize
    let fh_s: usize = 148usize
    for pi in 0usize..4usize {
      let fx: usize = 42usize + (pi & 1usize) * 244usize
      let fy: usize = 156usize + (pi >> 1usize) * 190usize
      let fi: usize = pick[pi]
      blit_rgb_scaled(rgba, W, H, &dec_seq[fi * fbytes..(fi + 1usize) * fbytes], vw, vh, fx, fy, fw_s, fh_s)
      let is_i: bool = (fi % 8usize) == 0usize
      if is_i {
        draw_rect_border(rgba, W, H, fx, fy, fw_s, fh_s, 34u8, 211u8, 238u8)
      } else {
        draw_rect_border(rgba, W, H, fx, fy, fw_s, fh_s, 168u8, 85u8, 247u8)
      }
      if pi == 0usize { draw_text(rgba, W, H, fx, fy - 20usize, "F0 (I-FRAME)", 2usize, 34u8, 211u8, 238u8) }
      else if pi == 1usize { draw_text(rgba, W, H, fx, fy - 20usize, "F4 (P-FRAME)", 2usize, 168u8, 85u8, 247u8) }
      else if pi == 2usize { draw_text(rgba, W, H, fx, fy - 20usize, "F8 (I-FRAME)", 2usize, 34u8, 211u8, 238u8) }
      else { draw_text(rgba, W, H, fx, fy - 20usize, "F15 (P-FRAME)", 2usize, 168u8, 85u8, 247u8) }
    }

    // Panel 2 (Top-Center): Motion-Vector Quiver Overlay (F15 P-frame) x=548..1052, y=92..540
    fill_rect(rgba, W, H, 548usize, 92usize, 504usize, 448usize, 11u8, 15u8, 30u8)
    draw_rect_border(rgba, W, H, 548usize, 92usize, 504usize, 448usize, 124u8, 58u8, 237u8)
    draw_text(rgba, W, H, 564usize, 106usize, "DIAMOND-SEARCH MV QUIVER (F15)", 2usize, 168u8, 85u8, 247u8)

    let qx0: usize = 576usize
    let qy0: usize = 152usize
    let qw: usize = 448usize
    let qh: usize = 298usize
    blit_rgb_scaled(rgba, W, H, &dec_seq[15usize * fbytes..16usize * fbytes], vw, vh, qx0, qy0, qw, qh)
    draw_rect_border(rgba, W, H, qx0, qy0, qw, qh, 56u8, 189u8, 248u8)

    // Macroblock grid & MV quiver arrows
    for mby in 0usize..mb_h {
      let gy: usize = qy0 + (mby * qh) / mb_h
      if mby > 0usize {
        draw_line(rgba, W, H, qx0 as i32, gy as i32, (qx0 + qw - 1usize) as i32, gy as i32, 30u8, 41u8, 72u8, 0i32)
      }
    }
    for mbx in 0usize..mb_w {
      let gx: usize = qx0 + (mbx * qw) / mb_w
      if mbx > 0usize {
        draw_line(rgba, W, H, gx as i32, qy0 as i32, gx as i32, (qy0 + qh - 1usize) as i32, 30u8, 41u8, 72u8, 0i32)
      }
    }
    let mut nz_mvs: u64 = 0u64
    for mby in 0usize..mb_h {
      for mbx in 0usize..mb_w {
        let mi: usize = mby * mb_w + mbx
        let mvx: i32 = mv_dump[mi * 2usize]
        let mvy: i32 = mv_dump[mi * 2usize + 1usize]
        let cx: i32 = (qx0 + ((mbx * 2usize + 1usize) * qw) / (mb_w * 2usize)) as i32
        let cy: i32 = (qy0 + ((mby * 2usize + 1usize) * qh) / (mb_h * 2usize)) as i32
        if mvx == 0i32 && mvy == 0i32 {
          fill_rect(rgba, W, H, (cx - 1i32) as usize, (cy - 1i32) as usize, 3usize, 3usize, 37u8, 99u8, 235u8)
        } else {
          nz_mvs = nz_mvs + 1u64
          let ex: i32 = clamp_i32(cx + mvx * 3i32, (qx0 + 3usize) as i32, (qx0 + qw - 4usize) as i32)
          let ey: i32 = clamp_i32(cy + mvy * 3i32, (qy0 + 3usize) as i32, (qy0 + qh - 4usize) as i32)
          let ar: u8 = if mvx >= 0i32 { 34u8 } else { 168u8 }
          let ag: u8 = if mvx >= 0i32 { 211u8 } else { 85u8 }
          let ab: u8 = if mvx >= 0i32 { 238u8 } else { 247u8 }
          draw_line(rgba, W, H, cx, cy, ex, ey, ar, ag, ab, 0i32)
          fill_rect(rgba, W, H, (ex - 2i32) as usize, (ey - 2i32) as usize, 5usize, 5usize, ar, ag, ab)
        }
      }
    }
    draw_text(rgba, W, H, 576usize, 468usize, "CYAN: MVX>=0   VIOLET: MVX<0", 2usize, 56u8, 189u8, 248u8)
    draw_text(rgba, W, H, 576usize, 498usize, "16X16 MACROBLOCKS | SEARCH +-16PX", 2usize, 148u8, 163u8, 184u8)

    // Panel 3 (Top-Right): 8x Residual Heatmap (F15 orig vs recon) x=1072..1576, y=92..540
    fill_rect(rgba, W, H, 1072usize, 92usize, 504usize, 448usize, 11u8, 15u8, 30u8)
    draw_rect_border(rgba, W, H, 1072usize, 92usize, 504usize, 448usize, 34u8, 211u8, 238u8)
    draw_text(rgba, W, H, 1088usize, 106usize, "8X RESIDUAL ERROR HEATMAP (F15)", 2usize, 34u8, 211u8, 238u8)

    let hx0: usize = 1100usize
    let hy0: usize = 152usize
    let hw: usize = 448usize
    let hh: usize = 298usize
    let mut rgb3 = alloc<u8>(3usize) in vr
    let f15_o: usize = 15usize * fbytes
    for py in 0usize..hh {
      let sy: usize = (py * vh) / hh
      for px in 0usize..hw {
        let sx: usize = (px * vw) / hw
        let o: usize = f15_o + (sy * vw + sx) * 3usize
        let er: i32 = abs_i32((orig_seq[o] as i32) - (dec_seq[o] as i32))
        let eg: i32 = abs_i32((orig_seq[o + 1usize] as i32) - (dec_seq[o + 1usize] as i32))
        let eb: i32 = abs_i32((orig_seq[o + 2usize] as i32) - (dec_seq[o + 2usize] as i32))
        let avg_e: f64 = ((er + eg + eb) as f64) / 3.0
        quantum_color_map((avg_e * 8.0) / 255.0, rgb3)
        put_px(rgba, W, H, hx0 + px, hy0 + py, rgb3[0usize], rgb3[1usize], rgb3[2usize])
      }
    }
    draw_rect_border(rgba, W, H, hx0, hy0, hw, hh, 168u8, 85u8, 247u8)
    for lx in 0usize..hw {
      quantum_color_map((lx as f64) / (hw as f64), rgb3)
      fill_rect(rgba, W, H, hx0 + lx, 464usize, 1usize, 14usize, rgb3[0usize], rgb3[1usize], rgb3[2usize])
    }
    draw_text(rgba, W, H, hx0, 488usize, "0 ERR", 2usize, 148u8, 163u8, 184u8)
    draw_text(rgba, W, H, hx0 + hw - 96usize, 488usize, "32+ ERR", 2usize, 34u8, 211u8, 238u8)

    // Panel 4 (Bottom-Left): Per-Frame PSNR (dB) & Bitrate Curve (F0..F15) x=24..950, y=560..876
    fill_rect(rgba, W, H, 24usize, 560usize, 926usize, 316usize, 11u8, 15u8, 30u8)
    draw_rect_border(rgba, W, H, 24usize, 560usize, 926usize, 316usize, 37u8, 99u8, 235u8)
    draw_text(rgba, W, H, 44usize, 576usize, "PER-FRAME BITRATE (BARS) + PSNR DB (CURVE) ACROSS 2 GOPS", 2usize, 34u8, 211u8, 238u8)

    let gx0: usize = 104usize
    let gy0: usize = 616usize
    let gw: usize = 768usize
    let gh: usize = 196usize
    fill_rect(rgba, W, H, gx0, gy0, gw, gh, 7u8, 10u8, 22u8)
    for gi in 0usize..5usize {
      let gy: usize = gy0 + (gi * gh) / 4usize
      draw_line(rgba, W, H, gx0 as i32, gy as i32, (gx0 + gw) as i32, gy as i32, 30u8, 41u8, 72u8, 0i32)
    }
    draw_rect_border(rgba, W, H, gx0, gy0, gw, gh, 56u8, 189u8, 248u8)

    let mut max_fb: u32 = 1u32
    for f in 0usize..nf { if f_sizes[f] > max_fb { max_fb = f_sizes[f] } }

    // Draw bitrate bars (blue for I, purple for P) and PSNR curve (cyan)
    let mut prev_cx: i32 = 0i32
    let mut prev_cy: i32 = 0i32
    for f in 0usize..nf {
      let slot_w: usize = gw / nf
      let bx: usize = gx0 + f * slot_w + 8usize
      let bw: usize = slot_w - 16usize
      let bh: usize = ((f_sizes[f] as usize) * (gh - 12usize)) / (max_fb as usize)
      let is_i: bool = (f % 8usize) == 0usize
      if is_i {
        fill_rect(rgba, W, H, bx, gy0 + gh - bh, bw, bh, 37u8, 99u8, 235u8)
      } else {
        fill_rect(rgba, W, H, bx, gy0 + gh - bh, bw, bh, 124u8, 58u8, 237u8)
      }
      let mut pn: f64 = (f_psnr[f] - 20.0) / 20.0
      if pn < 0.0 { pn = 0.0 }
      if pn > 1.0 { pn = 1.0 }
      let cx: i32 = (bx + bw / 2usize) as i32
      let cy: i32 = ((gy0 + gh) as i32) - ((pn * (gh as f64)) as i32)
      if f > 0usize {
        draw_line(rgba, W, H, prev_cx, prev_cy, cx, cy, 34u8, 211u8, 238u8, 1i32)
      }
      fill_rect(rgba, W, H, (cx - 4i32) as usize, (cy - 4i32) as usize, 9usize, 9usize, 34u8, 211u8, 238u8)
      prev_cx = cx; prev_cy = cy
    }
    draw_text(rgba, W, H, 36usize, gy0, "40DB", 2usize, 34u8, 211u8, 238u8)
    draw_text(rgba, W, H, 36usize, gy0 + gh / 2usize - 7usize, "30DB", 2usize, 34u8, 211u8, 238u8)
    draw_text(rgba, W, H, 36usize, gy0 + gh - 14usize, "20DB", 2usize, 34u8, 211u8, 238u8)
    draw_text(rgba, W, H, gx0, gy0 + gh + 12usize, "F0(I)", 2usize, 56u8, 189u8, 248u8)
    draw_text(rgba, W, H, gx0 + gw / 2usize - 18usize, gy0 + gh + 12usize, "F8(I)", 2usize, 56u8, 189u8, 248u8)
    draw_text(rgba, W, H, gx0 + gw - 72usize, gy0 + gh + 12usize, "F15(P)", 2usize, 168u8, 85u8, 247u8)
    draw_text(rgba, W, H, 44usize, 846usize, "BLUE=I-FRAME BYTES  VIOLET=P-FRAME BYTES  CYAN=PSNR (DB)", 2usize, 148u8, 163u8, 184u8)

    // Panel 5 (Bottom-Right): Codec Telemetry Card x=970..1576, y=560..876
    fill_rect(rgba, W, H, 970usize, 560usize, 606usize, 316usize, 11u8, 15u8, 30u8)
    draw_rect_border(rgba, W, H, 970usize, 560usize, 606usize, 316usize, 168u8, 85u8, 247u8)
    draw_text(rgba, W, H, 992usize, 576usize, "PVD1 CODEC TELEMETRY + SAFETY", 2usize, 168u8, 85u8, 247u8)

    let mut tb = alloc<u8>(96usize) in vr
    let raw_tot: u64 = (nf * fbytes) as u64
    let mut tp: usize = append_str_buf(tb, 0usize, "CLIP: 192X128 X 16F  GOP=8  Q=8")
    draw_text_buf(rgba, W, H, 992usize, 618usize, tb, tp, 2usize, 226u8, 232u8, 240u8)

    tp = append_str_buf(tb, 0usize, "AVG PSNR: ")
    tp = append_fixed2_buf(tb, tp, (avg_psnr * 100.0 + 0.5) as u64)
    tp = append_str_buf(tb, tp, " DB  SSIM: 0.")
    let ss4: u64 = (avg_ssim * 10000.0 + 0.5) as u64
    if ss4 < 1000u64 { tp = append_str_buf(tb, tp, "0") }
    tp = append_u64_buf(tb, tp, if ss4 >= 10000u64 { 9999u64 } else { ss4 })
    draw_text_buf(rgba, W, H, 992usize, 656usize, tb, tp, 2usize, 34u8, 211u8, 238u8)

    tp = append_str_buf(tb, 0usize, "SIZE: ")
    tp = append_u64_buf(tb, tp, pvd_len as u64)
    tp = append_str_buf(tb, tp, " B / ")
    tp = append_u64_buf(tb, tp, raw_tot)
    tp = append_str_buf(tb, tp, " B (")
    tp = append_fixed2_buf(tb, tp, ((pvd_len as u64) * 10000u64) / raw_tot)
    tp = append_str_buf(tb, tp, "%)")
    draw_text_buf(rgba, W, H, 992usize, 694usize, tb, tp, 2usize, 56u8, 189u8, 248u8)

    tp = append_str_buf(tb, 0usize, "F0(I): ")
    tp = append_u64_buf(tb, tp, f_sizes[0usize] as u64)
    tp = append_str_buf(tb, tp, " B   F15(P): ")
    tp = append_u64_buf(tb, tp, f_sizes[15usize] as u64)
    tp = append_str_buf(tb, tp, " B")
    draw_text_buf(rgba, W, H, 992usize, 732usize, tb, tp, 2usize, 226u8, 232u8, 240u8)

    tp = append_str_buf(tb, 0usize, "MBS: SKIP=")
    tp = append_u64_buf(tb, tp, stats[2usize])
    tp = append_str_buf(tb, tp, " INTER=")
    tp = append_u64_buf(tb, tp, stats[4usize])
    tp = append_str_buf(tb, tp, " NZ_MV=")
    tp = append_u64_buf(tb, tp, nz_mvs)
    draw_text_buf(rgba, W, H, 992usize, 770usize, tb, tp, 2usize, 168u8, 85u8, 247u8)

    draw_text(rgba, W, H, 992usize, 808usize, "CONTAINER: PVD1 + IEEE CRC-32 FAIL-CLOSED", 2usize, 148u8, 163u8, 184u8)
    draw_text(rgba, W, H, 992usize, 842usize, "0 UNSAFE | 0 UNPROVEN | LIBSYSTEM ONLY", 2usize, 34u8, 211u8, 238u8)

    let mut png_out = alloc<u8>(W * H * 4usize + H + 65536usize) in vr
    let plen: i64 = encode_png_rgba8(rgba, W, H, crc_tbl, png_out)
    if plen <= 0i64 { return -1i64 }
    if !write_file_bytes(path_z, png_out, plen as usize) { return -1i64 }
    plen
  }
}

// ============================================================================
// Section 12: Selftest, Parallel Multi-GOP Benchmark & CLI Entrypoint
// ============================================================================

fn run_selftest(crc_tbl: &[u32], color: bool) -> i32
  requires crc_tbl.len() >= 256usize
{
  let total_cases: usize = 14usize
  let mut passed: usize = 0usize
  let mut dig: u64 = 14695981039346656037u64

  region sr {
    let mut hdr = alloc<usize>(8usize) in sr
    let mut stats = alloc<u64>(5usize) in sr
    let mut fsizes = alloc<u32>(32usize) in sr
    let mut mvd = alloc<i32>(1usize) in sr

    // Case 1: 8x8 DCT-II + IDCT roundtrip accuracy (max err <= 2)
    let mut b_in = alloc<i32>(64usize) in sr
    let mut b_dct = alloc<i32>(64usize) in sr
    let mut b_tmp = alloc<i32>(64usize) in sr
    let mut b_rec = alloc<i32>(64usize) in sr
    for i in 0usize..64usize { b_in[i] = (((i * 37usize) & 255usize) as i32) - 128i32 }
    dct8x8_fwd(b_in, b_dct, b_tmp)
    idct8x8_inv(b_dct, b_rec, b_tmp)
    let mut max_d: i32 = 0i32
    for i in 0usize..64usize {
      let d: i32 = abs_i32(b_in[i] - b_rec[i])
      if d > max_d { max_d = d }
      dig = wrapping_mul(dig ^ ((b_rec[i] & 255i32) as u64), 1099511628211u64)
    }
    if max_d <= 2i32 { passed = passed + 1usize }

    // Cases 2..5: BT.601 & BT.709 multi-GOP encode+decode at Q=4, Q=12, Q=24, GOP=1 & GOP=4
    let vw: usize = 64usize
    let vh: usize = 48usize
    let nf: usize = 8usize
    let fbytes: usize = vw * vh * 3usize
    let mut orig = alloc<u8>(nf * fbytes) in sr
    let mut dec = alloc<u8>(nf * fbytes) in sr
    let mut pvd = alloc<u8>(nf * fbytes + 32768usize) in sr
    gen_video_clip(1usize, vw, vh, nf, orig)

    let mut prev_psnr: f64 = 100.0
    for ci in 0usize..4usize {
      let mat: u8 = if (ci & 1usize) == 0usize { MAT_BT601 } else { MAT_BT709 }
      let qs: u8 = if ci == 0usize { 4u8 } else if ci == 1usize { 6u8 } else if ci == 2usize { 10u8 } else { 14u8 }
      let gop: u8 = if ci == 0usize { 1u8 } else { 4u8 }
      let el: i64 = pvd_encode_mem(orig, vw, vh, nf, mat, qs, gop, 30u32, crc_tbl, pvd, fsizes, mvd)
      if el > PVD_HDR_SIZE as i64 {
        let rc: i64 = pvd_decode_mem(pvd, el as usize, crc_tbl, dec, true, hdr, stats)
        let ps: f64 = compute_psnr_rgb24(orig, dec, nf * fbytes)
        if rc == ERR_OK && ps >= 22.0 && (ci == 0usize || ps <= prev_psnr + 2.0) {
          passed = passed + 1usize
          dig = wrapping_mul(dig ^ fnv1a_bytes(pvd, 0usize, el as usize), 1099511628211u64)
          dig = wrapping_mul(dig ^ fnv1a_bytes(dec, 0usize, nf * fbytes), 1099511628211u64)
        }
        prev_psnr = ps
      }
    }

    // Case 6: Inter P-frame saves bits vs all-Intra GOP=1 on 128x96 clip_id=0
    let w6: usize = 128usize
    let h6: usize = 96usize
    let fb6: usize = w6 * h6 * 3usize
    let mut orig6 = alloc<u8>(nf * fb6) in sr
    let mut pvd6 = alloc<u8>(nf * fb6 + 32768usize) in sr
    gen_video_clip(0usize, w6, h6, nf, orig6)
    let el_i: i64 = pvd_encode_mem(orig6, w6, h6, nf, MAT_BT709, 10u8, 1u8, 30u32, crc_tbl, pvd6, fsizes, mvd)
    let el_p: i64 = pvd_encode_mem(orig6, w6, h6, nf, MAT_BT709, 10u8, 8u8, 30u32, crc_tbl, pvd6, fsizes, mvd)
    if el_i > 0i64 && el_p > 0i64 && el_p < el_i { passed = passed + 1usize }
    let valid_len: usize = pvd_encode_mem(orig, vw, vh, nf, MAT_BT709, 12u8, 8u8, 30u32, crc_tbl, pvd, fsizes, mvd) as usize
    let mut bad = alloc<u8>(valid_len + 16usize) in sr

    // 7: Bad magic
    for k in 0usize..valid_len { bad[k] = pvd[k] }
    bad[0usize] = 88u8
    if pvd_decode_mem(bad, valid_len, crc_tbl, dec, false, hdr, stats) == ERR_BAD_MAGIC { passed = passed + 1usize }

    // 8: Bad header CRC
    for k in 0usize..valid_len { bad[k] = pvd[k] }
    bad[36usize] = bad[36usize] ^ 1u8
    if pvd_decode_mem(bad, valid_len, crc_tbl, dec, false, hdr, stats) == ERR_BAD_CRC { passed = passed + 1usize }

    // 9: Bad payload CRC
    for k in 0usize..valid_len { bad[k] = pvd[k] }
    bad[PVD_HDR_SIZE + 10usize] = bad[PVD_HDR_SIZE + 10usize] ^ 255u8
    if pvd_decode_mem(bad, valid_len, crc_tbl, dec, false, hdr, stats) == ERR_BAD_CRC { passed = passed + 1usize }

    // 10: Truncated stream
    if pvd_decode_mem(pvd, valid_len - 5usize, crc_tbl, dec, false, hdr, stats) == ERR_TRUNCATED { passed = passed + 1usize }

    // 11: Trailing garbage
    for k in 0usize..valid_len { bad[k] = pvd[k] }
    bad[valid_len] = 99u8
    if pvd_decode_mem(bad, valid_len + 1usize, crc_tbl, dec, false, hdr, stats) == ERR_TRAILING { passed = passed + 1usize }

    // 12: Bad dims (non-multiple of 16) with recomputed header CRC
    for k in 0usize..valid_len { bad[k] = pvd[k] }
    write_u32_le(bad, 8usize, 30u32)
    write_u32_le(bad, 36usize, crc32_range(crc_tbl, bad, 0usize, 36usize))
    if pvd_decode_mem(bad, valid_len, crc_tbl, dec, false, hdr, stats) == ERR_BAD_DIMS { passed = passed + 1usize }

    // 13: Frame 0 marked as P-frame with recomputed payload & header CRC
    for k in 0usize..valid_len { bad[k] = pvd[k] }
    bad[PVD_HDR_SIZE] = FRAME_P
    write_u32_le(bad, 32usize, crc32_range(crc_tbl, bad, PVD_HDR_SIZE, valid_len))
    write_u32_le(bad, 36usize, crc32_range(crc_tbl, bad, 0usize, 36usize))
    if pvd_decode_mem(bad, valid_len, crc_tbl, dec, false, hdr, stats) == ERR_BAD_STREAM { passed = passed + 1usize }

    // 14: Out-of-bounds motion vector (MV = -20 on MB (0,0)) with valid CRCs -> ERR_MV_OOB
    let mut mv_bad = alloc<u8>(256usize) in sr
    let mut bw = alloc<u64>(3usize) in sr
    // Frame 0 (I-frame, 16x16, 1 MB, cbp=0 -> 6 zero bits -> 1 byte 0x00)
    let f0_start: usize = PVD_HDR_SIZE
    mv_bad[f0_start] = FRAME_I
    write_u32_le(mv_bad, f0_start + 1usize, 1u32)
    mv_bad[f0_start + FRAME_HDR_SIZE] = 0u8
    write_u32_le(mv_bad, f0_start + 5usize, crc32_range(crc_tbl, mv_bad, f0_start + FRAME_HDR_SIZE, f0_start + FRAME_HDR_SIZE + 1usize))
    // Frame 1 (P-frame, 16x16, 1 MB: skip=0, intra=0, dmvx=-20, dmvy=0, cbp=0)
    let f1_start: usize = f0_start + FRAME_HDR_SIZE + 1usize
    bw[0usize] = (f1_start + FRAME_HDR_SIZE) as u64; bw[1usize] = 0u64; bw[2usize] = 0u64
    let _b1: bool = bw_put(mv_bad, bw, 0u64, 2u32)
    let _b2: bool = bw_put_se(mv_bad, bw, -20i32)
    let _b3: bool = bw_put_se(mv_bad, bw, 0i32)
    let _b4: bool = bw_put(mv_bad, bw, 0u64, 6u32)
    let _b5: bool = bw_flush(mv_bad, bw)
    let f1_end: usize = bw[0usize] as usize
    let f1_dlen: usize = f1_end - (f1_start + FRAME_HDR_SIZE)
    mv_bad[f1_start] = FRAME_P
    write_u32_le(mv_bad, f1_start + 1usize, f1_dlen as u32)
    write_u32_le(mv_bad, f1_start + 5usize, crc32_range(crc_tbl, mv_bad, f1_start + FRAME_HDR_SIZE, f1_end))
    // Header
    mv_bad[0usize] = 80u8; mv_bad[1usize] = 86u8; mv_bad[2usize] = 68u8; mv_bad[3usize] = 49u8
    mv_bad[4usize] = 1u8; mv_bad[5usize] = MAT_BT709; mv_bad[6usize] = 12u8; mv_bad[7usize] = 8u8
    write_u32_le(mv_bad, 8usize, 16u32); write_u32_le(mv_bad, 12usize, 16u32)
    write_u32_le(mv_bad, 16usize, 2u32); write_u32_le(mv_bad, 20usize, 30u32); write_u32_le(mv_bad, 24usize, 0u32)
    write_u32_le(mv_bad, 28usize, (f1_end - PVD_HDR_SIZE) as u32)
    write_u32_le(mv_bad, 32usize, crc32_range(crc_tbl, mv_bad, PVD_HDR_SIZE, f1_end))
    write_u32_le(mv_bad, 36usize, crc32_range(crc_tbl, mv_bad, 0usize, 36usize))
    if pvd_decode_mem(mv_bad, f1_end, crc_tbl, dec, false, hdr, stats) == ERR_MV_OOB { passed = passed + 1usize }

    stdout_esc(color, "\x1b[38;2;34;211;238m")
    stdout_str("SELFTEST")
    stdout_esc(color, "\x1b[0m")
    stdout_str(" passed="); stdout_u64(passed as u64)
    stdout_str("/"); stdout_u64(total_cases as u64)
    stdout_str(" digest="); stdout_hex64(dig)
    stdout_str("\n")
    if passed == total_cases { 0i32 } else { 1i32 }
  }
}

#tile(64)
fn bench_gen_par(n_clips: usize, w: usize, h: usize, nf: usize, clip_bytes: usize, corpus: &mut [u8]) -> () {
  let total_slots: usize = if n_clips >= 64usize { n_clips } else { 64usize }
  par for i in 0usize..total_slots {
    if i < n_clips {
      gen_video_clip(i, w, h, nf, &mut corpus[i * clip_bytes..(i + 1usize) * clip_bytes])
    }
  }
}

#tile(64)
fn bench_enc_par(
  n_clips: usize, w: usize, h: usize, nf: usize, clip_bytes: usize, enc_stride: usize,
  corpus: &[u8], crc_tbl: &[u32], enc_pool: &mut [u8], enc_lens: &mut [i64]
) -> ()
  requires crc_tbl.len() >= 256usize
{
  let total_slots: usize = if n_clips >= 64usize { n_clips } else { 64usize }
  par for i in 0usize..total_slots {
    if i < n_clips {
      region er {
        let mut fs = alloc<u32>(1usize) in er
        let mut mv = alloc<i32>(1usize) in er
        let mat: u8 = if (i & 1usize) == 0usize { MAT_BT601 } else { MAT_BT709 }
        enc_lens[i] = pvd_encode_mem(
          &corpus[i * clip_bytes..(i + 1usize) * clip_bytes], w, h, nf,
          mat, 12u8, 8u8, 30u32, crc_tbl,
          &mut enc_pool[i * enc_stride..(i + 1usize) * enc_stride], fs, mv
        )
      }
    }
  }
}

#tile(64)
fn bench_dec_par(
  n_clips: usize, clip_bytes: usize, enc_stride: usize,
  enc_pool: &[u8], enc_lens: &[i64], crc_tbl: &[u32],
  dec_pool: &mut [u8], dec_rc: &mut [i64]
) -> ()
  requires crc_tbl.len() >= 256usize
{
  let total_slots: usize = if n_clips >= 64usize { n_clips } else { 64usize }
  par for i in 0usize..total_slots {
    if i < n_clips {
      region dr {
        let mut hdr = alloc<usize>(8usize) in dr
        let mut st = alloc<u64>(5usize) in dr
        dec_rc[i] = pvd_decode_mem(
          &enc_pool[i * enc_stride..(i + 1usize) * enc_stride], enc_lens[i] as usize, crc_tbl,
          &mut dec_pool[i * clip_bytes..(i + 1usize) * clip_bytes], true, hdr, st
        )
      }
    }
  }
}

fn run_bench(n_clips: usize, jobs: usize, crc_tbl: &[u32], color: bool) -> i32
  requires crc_tbl.len() >= 256usize
{
  let w: usize = 192usize
  let h: usize = 128usize
  let nf: usize = 16usize
  let clip_bytes: usize = w * h * 3usize * nf
  let enc_stride: usize = clip_bytes / 2usize + 65536usize

  region br {
    let mut corpus = alloc<u8>(n_clips * clip_bytes) in br
    if jobs > 1usize {
      bench_gen_par(n_clips, w, h, nf, clip_bytes, corpus)
    } else {
      for i in 0usize..n_clips {
        gen_video_clip(i, w, h, nf, &mut corpus[i * clip_bytes..(i + 1usize) * clip_bytes])
      }
    }

    let mut enc_pool = alloc<u8>(n_clips * enc_stride) in br
    let mut enc_lens = alloc<i64>(n_clips) in br
    let mut dec_pool = alloc<u8>(n_clips * clip_bytes) in br
    let mut dec_rc = alloc<i64>(n_clips) in br

    let t0: u64 = now_ns()
    if jobs > 1usize {
      bench_enc_par(n_clips, w, h, nf, clip_bytes, enc_stride, corpus, crc_tbl, enc_pool, enc_lens)
    } else {
      region er {
        let mut fs = alloc<u32>(1usize) in er
        let mut mv = alloc<i32>(1usize) in er
        for i in 0usize..n_clips {
          let mat: u8 = if (i & 1usize) == 0usize { MAT_BT601 } else { MAT_BT709 }
          enc_lens[i] = pvd_encode_mem(
            &corpus[i * clip_bytes..(i + 1usize) * clip_bytes], w, h, nf,
            mat, 12u8, 8u8, 30u32, crc_tbl,
            &mut enc_pool[i * enc_stride..(i + 1usize) * enc_stride], fs, mv
          )
        }
      }
    }
    let t1: u64 = now_ns()

    let mut total_pvd: u64 = 0u64
    for i in 0usize..n_clips {
      if enc_lens[i] <= PVD_HDR_SIZE as i64 {
        stderr_str("phase_vid: encode failed during bench\n")
        return 1i32
      }
      total_pvd = total_pvd + (enc_lens[i] as u64)
    }

    let t2: u64 = now_ns()
    if jobs > 1usize {
      bench_dec_par(n_clips, clip_bytes, enc_stride, enc_pool, enc_lens, crc_tbl, dec_pool, dec_rc)
    } else {
      region dr {
        let mut hdr = alloc<usize>(8usize) in dr
        let mut st = alloc<u64>(5usize) in dr
        for i in 0usize..n_clips {
          dec_rc[i] = pvd_decode_mem(
            &enc_pool[i * enc_stride..(i + 1usize) * enc_stride], enc_lens[i] as usize, crc_tbl,
            &mut dec_pool[i * clip_bytes..(i + 1usize) * clip_bytes], true, hdr, st
          )
        }
      }
    }
    let t3: u64 = now_ns()

    let mut pvd_dig: u64 = 14695981039346656037u64
    let mut px_dig: u64 = 14695981039346656037u64
    for i in 0usize..n_clips {
      if dec_rc[i] != ERR_OK {
        stderr_str("phase_vid: decode failed during bench\n")
        return 1i32
      }
      pvd_dig = wrapping_mul(pvd_dig ^ fnv1a_bytes(&enc_pool[i * enc_stride..(i + 1usize) * enc_stride], 0usize, enc_lens[i] as usize), 1099511628211u64)
      px_dig = wrapping_mul(px_dig ^ fnv1a_bytes(&dec_pool[i * clip_bytes..(i + 1usize) * clip_bytes], 0usize, clip_bytes), 1099511628211u64)
    }
    let comb_dig: u64 = wrapping_mul(pvd_dig ^ px_dig, 1099511628211u64)
    let raw_bytes: u64 = (n_clips * clip_bytes) as u64
    let enc_us: u64 = (t1 - t0) / 1000u64
    let dec_us: u64 = (t3 - t2) / 1000u64
    let tot_us: u64 = enc_us + dec_us

    stdout_esc(color, "\x1b[38;2;34;211;238m")
    stdout_str("BENCH")
    stdout_esc(color, "\x1b[0m")
    stdout_str(" clips="); stdout_u64(n_clips as u64)
    stdout_str(" frames="); stdout_u64((n_clips * nf) as u64)
    stdout_str(" jobs="); stdout_u64(jobs as u64)
    stdout_str(" raw_bytes="); stdout_u64(raw_bytes)
    stdout_str(" pvd_bytes="); stdout_u64(total_pvd)
    stdout_str(" ratio="); stdout_fixed2((total_pvd * 10000u64) / raw_bytes)
    stdout_str("% enc_ms="); stdout_fixed2(enc_us / 10u64)
    stdout_str(" dec_ms="); stdout_fixed2(dec_us / 10u64)
    stdout_str(" total_ms="); stdout_fixed2(tot_us / 10u64)
    stdout_str(" pvd_digest="); stdout_hex64(pvd_dig)
    stdout_str(" px_digest="); stdout_hex64(px_dig)
    stdout_str(" digest="); stdout_hex64(comb_dig)
    stdout_str("\n")
    0i32
  }
}

fn print_help(color: bool) -> () {
  stdout_esc(color, "\x1b[38;2;56;189;248m")
  stdout_str("phase_vid")
  stdout_esc(color, "\x1b[0m")
  stdout_str(" - Pure-Phase Intra+Inter Motion-Compensated Block Video Codec (PVD1)\n")
  stdout_str("Usage:\n")
  stdout_str("  phase_vid selftest [--no-color]\n")
  stdout_str("  phase_vid encode <in.ppm> <out.pvd> [--matrix bt601|bt709] [--qscale 1..63] [--gop 1..64] [--fps 1..120] [--no-color]\n")
  stdout_str("  phase_vid decode <in.pvd> <out.ppm> [--no-color]\n")
  stdout_str("  phase_vid inspect <in.pvd> [--no-color]\n")
  stdout_str("  phase_vid render-png <out.png> [--no-color]\n")
  stdout_str("  phase_vid bench [--clips N] [--jobs J] [--no-color]\n")
}

fn main() -> i32 {
  let argc: usize = cli_arg_count()
  let mut color: bool = !has_no_color_env()

  region mr {
    let mut crc_tbl = alloc<u32>(256usize) in mr
    init_crc32_table(crc_tbl)

    if argc < 2usize {
      stderr_str("phase_vid: missing command (try --help)\n")
      return 2i32
    }

    let mut cmd = alloc<u8>(64usize) in mr
    let mut pos1 = alloc<u8>(4096usize) in mr
    let mut pos2 = alloc<u8>(4096usize) in mr
    let mut tmp = alloc<u8>(4096usize) in mr
    let mut cmd_len: usize = 0usize
    let mut pos1_len: usize = 0usize
    let mut pos2_len: usize = 0usize
    let mut matrix_id: u8 = MAT_BT709
    let mut qscale: u8 = 12u8
    let mut gop: u8 = 8u8
    let mut fps: u32 = 30u32
    let mut n_clips: usize = 30usize
    let mut jobs: usize = 1usize
    let mut saw_help: bool = false

    let mut ai: usize = 1usize
    while ai < argc {
      let rn: i64 = cli_arg_bytes(ai, tmp)
      if rn < 0i64 || (rn as usize) >= 4095usize {
        stderr_str("phase_vid: argument too long\n")
        return 1i32
      }
      let alen: usize = rn as usize
      if has_nul_byte(tmp, alen) {
        stderr_str("phase_vid: NUL byte in argument\n")
        return 1i32
      }
      if arg_eq(tmp, alen, "--no-color") {
        color = false
      } else if arg_eq(tmp, alen, "--help") || arg_eq(tmp, alen, "-h") {
        saw_help = true
      } else if arg_eq(tmp, alen, "--matrix") {
        ai = ai + 1usize
        if ai >= argc { stderr_str("phase_vid: --matrix requires value\n"); return 2i32 }
        let vn: i64 = cli_arg_bytes(ai, tmp)
        if vn <= 0i64 || has_nul_byte(tmp, vn as usize) { stderr_str("phase_vid: invalid --matrix\n"); return 1i32 }
        if arg_eq(tmp, vn as usize, "bt601") { matrix_id = MAT_BT601 }
        else if arg_eq(tmp, vn as usize, "bt709") { matrix_id = MAT_BT709 }
        else { stderr_str("phase_vid: unknown --matrix (use bt601 or bt709)\n"); return 2i32 }
      } else if arg_eq(tmp, alen, "--qscale") {
        ai = ai + 1usize
        if ai >= argc { stderr_str("phase_vid: --qscale requires value\n"); return 2i32 }
        let vn: i64 = cli_arg_bytes(ai, tmp)
        if vn <= 0i64 || has_nul_byte(tmp, vn as usize) { stderr_str("phase_vid: invalid --qscale\n"); return 1i32 }
        let qv: i64 = parse_u64_strict(tmp, vn as usize)
        if qv < 1i64 || qv > 63i64 { stderr_str("phase_vid: --qscale must be 1..63\n"); return 1i32 }
        qscale = qv as u8
      } else if arg_eq(tmp, alen, "--gop") {
        ai = ai + 1usize
        if ai >= argc { stderr_str("phase_vid: --gop requires value\n"); return 2i32 }
        let vn: i64 = cli_arg_bytes(ai, tmp)
        if vn <= 0i64 || has_nul_byte(tmp, vn as usize) { stderr_str("phase_vid: invalid --gop\n"); return 1i32 }
        let gv: i64 = parse_u64_strict(tmp, vn as usize)
        if gv < 1i64 || gv > 64i64 { stderr_str("phase_vid: --gop must be 1..64\n"); return 1i32 }
        gop = gv as u8
      } else if arg_eq(tmp, alen, "--fps") {
        ai = ai + 1usize
        if ai >= argc { stderr_str("phase_vid: --fps requires value\n"); return 2i32 }
        let vn: i64 = cli_arg_bytes(ai, tmp)
        if vn <= 0i64 || has_nul_byte(tmp, vn as usize) { stderr_str("phase_vid: invalid --fps\n"); return 1i32 }
        let fv: i64 = parse_u64_strict(tmp, vn as usize)
        if fv < 1i64 || fv > 120i64 { stderr_str("phase_vid: --fps must be 1..120\n"); return 1i32 }
        fps = fv as u32
      } else if arg_eq(tmp, alen, "--clips") {
        ai = ai + 1usize
        if ai >= argc { stderr_str("phase_vid: --clips requires value\n"); return 2i32 }
        let vn: i64 = cli_arg_bytes(ai, tmp)
        if vn <= 0i64 || has_nul_byte(tmp, vn as usize) { stderr_str("phase_vid: invalid --clips\n"); return 1i32 }
        let cv: i64 = parse_u64_strict(tmp, vn as usize)
        if cv < 1i64 || cv > 256i64 { stderr_str("phase_vid: --clips must be 1..256\n"); return 1i32 }
        n_clips = cv as usize
      } else if arg_eq(tmp, alen, "--jobs") {
        ai = ai + 1usize
        if ai >= argc { stderr_str("phase_vid: --jobs requires value\n"); return 2i32 }
        let vn: i64 = cli_arg_bytes(ai, tmp)
        if vn <= 0i64 || has_nul_byte(tmp, vn as usize) { stderr_str("phase_vid: invalid --jobs\n"); return 1i32 }
        let jv: i64 = parse_u64_strict(tmp, vn as usize)
        if jv < 1i64 || jv > 64i64 { stderr_str("phase_vid: --jobs must be 1..64\n"); return 1i32 }
        jobs = jv as usize
      } else if alen > 0usize && tmp[0usize] == 45u8 {
        stderr_str("phase_vid: unknown flag\n")
        return 2i32
      } else if cmd_len == 0usize {
        if alen >= 63usize { stderr_str("phase_vid: unknown command\n"); return 2i32 }
        for k in 0usize..alen { cmd[k] = tmp[k] }
        cmd[alen] = 0u8
        cmd_len = alen
      } else if pos1_len == 0usize {
        for k in 0usize..alen { pos1[k] = tmp[k] }
        pos1[alen] = 0u8
        pos1_len = alen
      } else if pos2_len == 0usize {
        for k in 0usize..alen { pos2[k] = tmp[k] }
        pos2[alen] = 0u8
        pos2_len = alen
      } else {
        stderr_str("phase_vid: unexpected positional argument\n")
        return 2i32
      }
      ai = ai + 1usize
    }

    if saw_help { print_help(color); return 0i32 }
    if cmd_len == 0usize { stderr_str("phase_vid: missing command\n"); return 2i32 }

    if arg_eq(cmd, cmd_len, "selftest") {
      if pos1_len > 0usize { stderr_str("phase_vid: selftest takes no positional args\n"); return 2i32 }
      return run_selftest(crc_tbl, color)
    }

    if arg_eq(cmd, cmd_len, "bench") {
      if pos1_len > 0usize { stderr_str("phase_vid: bench takes no positional args\n"); return 2i32 }
      return run_bench(n_clips, jobs, crc_tbl, color)
    }

    if arg_eq(cmd, cmd_len, "render-png") {
      if pos1_len == 0usize || pos2_len > 0usize {
        stderr_str("phase_vid: render-png requires <out.png>\n")
        return 2i32
      }
      let plen: i64 = render_quantum_png(pos1, crc_tbl)
      if plen <= 0i64 { stderr_str("phase_vid: failed to write PNG\n"); return 1i32 }
      stdout_esc(color, "\x1b[38;2;34;211;238m")
      stdout_str("RENDER_PNG")
      stdout_esc(color, "\x1b[0m")
      stdout_str(" width=1600 height=900 png_bytes="); stdout_u64(plen as u64)
      stdout_str("\n")
      return 0i32
    }

    if arg_eq(cmd, cmd_len, "encode") {
      if pos1_len == 0usize || pos2_len == 0usize {
        stderr_str("phase_vid: encode requires <in.ppm> <out.pvd>\n")
        return 2i32
      }
      let fsz_i: i64 = read_file_size(pos1)
      if fsz_i <= 0i64 { stderr_str("phase_vid: cannot read input file\n"); return 1i32 }
      let fsz: usize = fsz_i as usize
      region er {
        let mut fbuf = alloc<u8>(fsz) in er
        if !read_file_into(pos1, fbuf, fsz) { stderr_str("phase_vid: file read error\n"); return 1i32 }
        let mut rgb = alloc<u8>(fsz) in er
        let mut info = alloc<usize>(3usize) in er
        if !read_ppm_seq_mem(fbuf, fsz, rgb, info) {
          stderr_str("phase_vid: invalid P6 PPM sequence (dims must be multiples of 16)\n")
          return 1i32
        }
        let w: usize = info[0usize]
        let h: usize = info[1usize]
        let nf: usize = info[2usize]
        let raw_b: usize = w * h * 3usize * nf
        let mut out = alloc<u8>(raw_b + 65536usize) in er
        let mut fs = alloc<u32>(1usize) in er
        let mut mv = alloc<i32>(1usize) in er
        let elen: i64 = pvd_encode_mem(rgb, w, h, nf, matrix_id, qscale, gop, fps, crc_tbl, out, fs, mv)
        if elen <= 0i64 {
          stderr_str("phase_vid: encode error: "); stderr_str(err_name(elen)); stderr_str("\n")
          return 1i32
        }
        if !write_file_bytes(pos2, out, elen as usize) {
          stderr_str("phase_vid: failed to write .pvd file\n")
          return 1i32
        }
        let mut dec = alloc<u8>(raw_b) in er
        let mut hdr = alloc<usize>(8usize) in er
        let mut st = alloc<u64>(5usize) in er
        let _drc: i64 = pvd_decode_mem(out, elen as usize, crc_tbl, dec, true, hdr, st)
        let psnr: f64 = compute_psnr_rgb24(rgb, dec, raw_b)
        let ssim: f64 = compute_ssim_luma_rgb24(rgb, dec, w, h)
        let kbps: u64 = (((elen as u64) * 8u64 * (fps as u64)) / ((nf as u64) * 1000u64))
        stdout_esc(color, "\x1b[38;2;34;211;238m")
        stdout_str("ENCODE")
        stdout_esc(color, "\x1b[0m")
        stdout_str(" width="); stdout_u64(w as u64)
        stdout_str(" height="); stdout_u64(h as u64)
        stdout_str(" frames="); stdout_u64(nf as u64)
        stdout_str(" matrix="); stdout_str(if matrix_id == MAT_BT709 { "bt709" } else { "bt601" })
        stdout_str(" qscale="); stdout_u64(qscale as u64)
        stdout_str(" gop="); stdout_u64(gop as u64)
        stdout_str(" raw_bytes="); stdout_u64(raw_b as u64)
        stdout_str(" pvd_bytes="); stdout_u64(elen as u64)
        stdout_str(" ratio="); stdout_fixed2(((elen as u64) * 10000u64) / (raw_b as u64))
        stdout_str("% kbps="); stdout_u64(kbps)
        stdout_str(" psnr_db="); stdout_fixed2((psnr * 100.0 + 0.5) as u64)
        stdout_str(" ssim="); stdout_fixed4((ssim * 10000.0 + 0.5) as u64)
        stdout_str(" digest="); stdout_hex64(fnv1a_bytes(out, 0usize, elen as usize))
        stdout_str("\n")
      }
      return 0i32
    }

    if arg_eq(cmd, cmd_len, "decode") {
      if pos1_len == 0usize || pos2_len == 0usize {
        stderr_str("phase_vid: decode requires <in.pvd> <out.ppm>\n")
        return 2i32
      }
      let fsz_i: i64 = read_file_size(pos1)
      if fsz_i <= 0i64 { stderr_str("phase_vid: cannot read input .pvd file\n"); return 1i32 }
      let fsz: usize = fsz_i as usize
      region dr {
        let mut fbuf = alloc<u8>(fsz) in dr
        if !read_file_into(pos1, fbuf, fsz) { stderr_str("phase_vid: file read error\n"); return 1i32 }
        let mut hdr = alloc<usize>(8usize) in dr
        let hrc: i64 = pvd_parse_header(fbuf, fsz, crc_tbl, hdr)
        if hrc < 0i64 { stderr_str("phase_vid: "); stderr_str(err_name(hrc)); stderr_str("\n"); return 1i32 }
        let w: usize = hdr[3usize]; let h: usize = hdr[4usize]; let nf: usize = hdr[5usize]
        let raw_b: usize = w * h * 3usize * nf
        let mut rgb = alloc<u8>(raw_b) in dr
        let mut st = alloc<u64>(5usize) in dr
        let rc: i64 = pvd_decode_mem(fbuf, fsz, crc_tbl, rgb, true, hdr, st)
        if rc < 0i64 { stderr_str("phase_vid: "); stderr_str(err_name(rc)); stderr_str("\n"); return 1i32 }
        if !write_ppm_seq_file(pos2, rgb, w, h, nf) {
          stderr_str("phase_vid: failed to write decoded PPM\n")
          return 1i32
        }
        stdout_esc(color, "\x1b[38;2;34;211;238m")
        stdout_str("DECODE")
        stdout_esc(color, "\x1b[0m")
        stdout_str(" width="); stdout_u64(w as u64)
        stdout_str(" height="); stdout_u64(h as u64)
        stdout_str(" frames="); stdout_u64(nf as u64)
        stdout_str(" pvd_bytes="); stdout_u64(fsz as u64)
        stdout_str(" digest="); stdout_hex64(fnv1a_bytes(rgb, 0usize, raw_b))
        stdout_str("\n")
      }
      return 0i32
    }

    if arg_eq(cmd, cmd_len, "inspect") {
      if pos1_len == 0usize || pos2_len > 0usize {
        stderr_str("phase_vid: inspect requires <in.pvd>\n")
        return 2i32
      }
      let fsz_i: i64 = read_file_size(pos1)
      if fsz_i <= 0i64 { stderr_str("phase_vid: cannot read input .pvd file\n"); return 1i32 }
      let fsz: usize = fsz_i as usize
      region ir {
        let mut fbuf = alloc<u8>(fsz) in ir
        if !read_file_into(pos1, fbuf, fsz) { stderr_str("phase_vid: file read error\n"); return 1i32 }
        let mut hdr = alloc<usize>(8usize) in ir
        let mut st = alloc<u64>(5usize) in ir
        let mut dummy = alloc<u8>(1usize) in ir
        let rc: i64 = pvd_decode_mem(fbuf, fsz, crc_tbl, dummy, false, hdr, st)
        if rc < 0i64 { stderr_str("phase_vid: "); stderr_str(err_name(rc)); stderr_str("\n"); return 1i32 }
        let kbps: u64 = (((fsz as u64) * 8u64 * (hdr[6usize] as u64)) / ((hdr[5usize] as u64) * 1000u64))
        stdout_esc(color, "\x1b[38;2;34;211;238m")
        stdout_str("INSPECT")
        stdout_esc(color, "\x1b[0m")
        stdout_str(" format=PVD1 width="); stdout_u64(hdr[3usize] as u64)
        stdout_str(" height="); stdout_u64(hdr[4usize] as u64)
        stdout_str(" frames="); stdout_u64(hdr[5usize] as u64)
        stdout_str(" fps="); stdout_u64(hdr[6usize] as u64)
        stdout_str(" matrix="); stdout_str(if hdr[0usize] == 1usize { "bt709" } else { "bt601" })
        stdout_str(" qscale="); stdout_u64(hdr[1usize] as u64)
        stdout_str(" gop="); stdout_u64(hdr[2usize] as u64)
        stdout_str(" pvd_bytes="); stdout_u64(fsz as u64)
        stdout_str(" kbps="); stdout_u64(kbps)
        stdout_str(" i_frames="); stdout_u64(st[0usize])
        stdout_str(" p_frames="); stdout_u64(st[1usize])
        stdout_str(" skip_mbs="); stdout_u64(st[2usize])
        stdout_str(" intra_mbs="); stdout_u64(st[3usize])
        stdout_str(" inter_mbs="); stdout_u64(st[4usize])
        stdout_str("\n")
      }
      return 0i32
    }

    stderr_str("phase_vid: unknown command\n")
    return 2i32
  }
}
