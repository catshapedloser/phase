// phase_hevc.ph
// Pure-Phase Zero-Unsafe H.265/HEVC Intra Video Codec Core:
//   - Annex-B NAL unit parser/writer (VPS, SPS, PPS, IDR_W_RADL) with strict
//     0x00 0x00 0x03 emulation-prevention insertion/removal & Exp-Golomb ue(v)/se(v)
//   - CABAC context-adaptive binary arithmetic coder (64-state LPS/MPS tables,
//     adaptive probability transitions, bypass bins, terminate & carry-safe renorm)
//   - Quadtree CTU (64x64 -> 32x32 -> 16x16 -> 8x8 -> 4x4) variance-based split
//   - 35-mode HEVC intra prediction (Planar, DC, Angular 2..34)
//   - Separable integer 4x4 DST-VII & 4x4/8x8/16x16 DCT-II forward/inverse transforms
//   - HEVC deblocking filter + Sample Adaptive Offset (SAO) edge/band loop filter
//   - Parallel multi-CTU tile encode/decode via `par for` (15c) + IEEE 802.3 CRC-32
//   - 1600x900 RGBA8 DEFLATE Phase Quantum HEVC Dashboard PNG renderer (render-png)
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
const ERR_BAD_STARTCODE: i32 = -2i32
const ERR_BAD_EPB: i32 = -3i32
const ERR_BAD_NAL: i32 = -4i32
const ERR_BAD_QP: i32 = -5i32
const ERR_BAD_DIMS: i32 = -6i32
const ERR_TRUNCATED: i32 = -7i32
const ERR_BAD_CRC: i32 = -8i32
const ERR_CAPACITY: i32 = -9i32

const NAL_IDR_W_RADL: u8 = 19u8
const NAL_VPS: u8 = 32u8
const NAL_SPS: u8 = 33u8
const NAL_PPS: u8 = 34u8

const SAO_OFF: u8 = 0u8
const SAO_BO: u8 = 1u8
const SAO_EO: u8 = 2u8
const SAO_AUTO: u8 = 3u8

const CTU_W: usize = 64usize
const CTU_H: usize = 64usize
const CTU_CW: usize = 32usize
const CTU_CH: usize = 32usize
const MAX_TILES: usize = 256usize
const MAX_FILE_BYTES: usize = 16777216usize
const NUM_CTX: usize = 24usize

const FNV_OFFSET: u64 = 14695981039346656037u64
const FNV_PRIME: u64 = 1099511628211u64

fn err_name(code: i32) -> str {
  if code == ERR_IO { return "ERR_IO" }
  if code == ERR_BAD_STARTCODE { return "ERR_BAD_STARTCODE" }
  if code == ERR_BAD_EPB { return "ERR_BAD_EPB" }
  if code == ERR_BAD_NAL { return "ERR_BAD_NAL" }
  if code == ERR_BAD_QP { return "ERR_BAD_QP" }
  if code == ERR_BAD_DIMS { return "ERR_BAD_DIMS" }
  if code == ERR_TRUNCATED { return "ERR_TRUNCATED" }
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
  (10.0f64 * ln_f64(65025.0f64 / mse)) / 2.302585092994046f64
}

fn clamp_i32(v: i32, lo: i32, hi: i32) -> i32 {
  if v < lo { lo } else if v > hi { hi } else { v }
}

fn clamp_u8(v: i32) -> u8 {
  if v < 0i32 { 0u8 } else if v > 255i32 { 255u8 } else { v as u8 }
}

fn abs_i32(v: i32) -> i32 {
  if v < 0i32 { 0i32 - v } else { v }
}

fn init_crc32_tbl4(tbl: &mut [u32]) -> ()
  requires tbl.len() >= 1024usize
{
  for i in 0usize..256usize {
    let mut c: u32 = i as u32
    for _b in 0usize..8usize {
      if (c & 1u32) != 0u32 { c = (c >> 1u32) ^ 3988292384u32 }
      else { c = c >> 1u32 }
    }
    tbl[i] = c
  }
  for i in 0usize..256usize {
    let mut c: u32 = tbl[i]
    for s in 1usize..4usize {
      c = (c >> 8u32) ^ tbl[(c & 255u32) as usize]
      tbl[s * 256usize + i] = c
    }
  }
}

fn crc32_update(tbl: &[u32], crc_in: u32, buf: &[u8], off: usize, len: usize) -> u32
  requires tbl.len() >= 1024usize
{
  let mut c: u32 = crc_in ^ 4294967295u32
  if off <= buf.len() && len <= buf.len() - off {
    let mut i: usize = 0usize
    while i + 4usize <= len {
      let p: usize = off + i
      let w: u32 = (buf[p] as u32) | ((buf[p + 1usize] as u32) << 8u32) |
                   ((buf[p + 2usize] as u32) << 16u32) | ((buf[p + 3usize] as u32) << 24u32)
      let x: u32 = c ^ w
      c = tbl[768usize + ((x & 255u32) as usize)] ^
          tbl[512usize + (((x >> 8u32) & 255u32) as usize)] ^
          tbl[256usize + (((x >> 16u32) & 255u32) as usize)] ^
          tbl[((x >> 24u32) & 255u32) as usize]
      i = i + 4usize
    }
    while i < len {
      c = (c >> 8u32) ^ tbl[((c ^ (buf[off + i] as u32)) & 255u32) as usize]
      i = i + 1usize
    }
  }
  c ^ 4294967295u32
}

fn crc32_slice(tbl: &[u32], buf: &[u8], off: usize, len: usize) -> u32
  requires tbl.len() >= 1024usize
{
  crc32_update(tbl, 0u32, buf, off, len)
}

fn write_u32_be(buf: &mut [u8], off: usize, v: u32) -> () {
  if off + 4usize <= buf.len() {
    buf[off] = ((v >> 24u32) & 255u32) as u8
    buf[off + 1usize] = ((v >> 16u32) & 255u32) as u8
    buf[off + 2usize] = ((v >> 8u32) & 255u32) as u8
    buf[off + 3usize] = (v & 255u32) as u8
  }
}

// ============================================================================
// 2. Output Helpers, NO_COLOR, Strict CLI Parsing & File I/O
// ============================================================================

fn stdout_str(s: str) -> () {
  let n: usize = s.len()
  if n == 0usize { return }
  region r {
    let mut b = alloc<u8>(n) in r
    for i in 0usize..n { b[i] = str_byte(s, i) }
    let _w: i64 = write_stdout_bytes(&b[0usize..n])
  }
}

fn stdout_tag(color: bool, seq: str, tag: str) -> () {
  if color {
    region r {
      let n: usize = seq.len()
      let mut b = alloc<u8>(n + 1usize) in r
      b[0usize] = 27u8
      for i in 0usize..n { b[1usize + i] = str_byte(seq, i) }
      let _w: i64 = write_stdout_bytes(&b[0usize..(n + 1usize)])
    }
  }
  stdout_str(tag)
  if color {
    region r2 {
      let mut b2 = alloc<u8>(4usize) in r2
      b2[0usize] = 27u8; b2[1usize] = 91u8; b2[2usize] = 48u8; b2[3usize] = 109u8
      let _w: i64 = write_stdout_bytes(&b2[0usize..4usize])
    }
  }
}

fn stdout_u64(v_in: u64) -> () {
  region r {
    let mut b = alloc<u8>(24usize) in r
    let mut n: usize = 0usize
    if v_in == 0u64 { b[0usize] = 48u8; n = 1usize }
    else {
      let mut v: u64 = v_in
      while v > 0u64 && n < 22usize {
        b[n] = (48u64 + (v % 10u64)) as u8
        v = v / 10u64
        n = n + 1usize
      }
      let mut i: usize = 0usize
      while i < n / 2usize {
        let t: u8 = b[i]; b[i] = b[n - 1usize - i]; b[n - 1usize - i] = t
        i = i + 1usize
      }
    }
    let _w: i64 = write_stdout_bytes(&b[0usize..n])
  }
}

fn stdout_hex_n(v: u64, digits: usize) -> () {
  region r {
    let mut b = alloc<u8>(20usize) in r
    for i in 0usize..digits {
      let sh: u64 = ((digits - 1usize - i) * 4usize) as u64
      let d: u8 = ((v >> sh) & 15u64) as u8
      b[i] = if d < 10u8 { 48u8 + d } else { 87u8 + d }
    }
    let _w: i64 = write_stdout_bytes(&b[0usize..digits])
  }
}

fn stdout_f64_fixed(v: f64, dec: usize) -> () {
  let mut x: f64 = v
  if x < 0.0f64 { stdout_str("-"); x = 0.0f64 - x }
  let scale: f64 = if dec == 1usize { 10.0f64 } else { 100.0f64 }
  let scaled: u64 = (x * scale + 0.5f64) as u64
  let sc_u: u64 = if dec == 1usize { 10u64 } else { 100u64 }
  stdout_u64(scaled / sc_u)
  stdout_str(".")
  let frac: u64 = scaled % sc_u
  if dec == 2usize && frac < 10u64 { stdout_str("0") }
  stdout_u64(frac)
}

fn has_no_color_env() -> bool {
  env_is_nonempty("NO_COLOR")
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

fn fail_exit(rc: i32, tag: str, msg: str) -> () {
  region r {
    let tl: usize = tag.len()
    let ml: usize = msg.len()
    let tot: usize = 9usize + tl + ml + 1usize
    let mut b = alloc<u8>(tot) in r
    let pfx: str = "error["
    for i in 0usize..6usize { b[i] = str_byte(pfx, i) }
    for i in 0usize..tl { b[6usize + i] = str_byte(tag, i) }
    b[6usize + tl] = 93u8; b[7usize + tl] = 58u8; b[8usize + tl] = 32u8
    for i in 0usize..ml { b[9usize + tl + i] = str_byte(msg, i) }
    b[9usize + tl + ml] = 10u8
    let _w: i64 = write_stderr_bytes(&b[0usize..tot])
    stderr_flush()
  }
  proc_exit(rc)
}

fn fail_closed(code: i32, msg: str) -> () { fail_exit(1i32, err_name(code), msg) }

fn fail_cli(msg: str) -> () { fail_exit(2i32, "CLI", msg) }

fn read_file_all(path: &[u8], plen: usize, out: &mut [u8], out_len: &mut [usize]) -> i32
  requires out_len.len() >= 1usize
{
  if plen == 0usize || plen >= 4096usize || plen > path.len() { return ERR_IO }
  let fd: i32 = open_ro(&path[0usize..plen])
  if fd < 0i32 { return ERR_IO }
  let sz: i64 = lseek_fd(fd, 0i64, seek_end())
  if sz <= 0i64 || (sz as usize) > out.len() {
    let _c: i32 = close_fd(fd)
    return if sz <= 0i64 { ERR_TRUNCATED } else { ERR_CAPACITY }
  }
  let s0: i64 = lseek_fd(fd, 0i64, seek_set())
  if s0 < 0i64 {
    let _c: i32 = close_fd(fd)
    return ERR_IO
  }
  let want: usize = sz as usize
  let mut got: usize = 0usize
  while got < want && want <= out.len() {
    let n: i64 = read_fd_range(fd, &mut out[got..want], want - got)
    if n <= 0i64 {
      let _c: i32 = close_fd(fd)
      return ERR_IO
    }
    got = got + (n as usize)
  }
  let _c: i32 = close_fd(fd)
  out_len[0usize] = got
  OK
}

fn write_file_all(path: &[u8], plen: usize, data: &[u8], dlen: usize) -> i32 {
  if plen == 0usize || plen >= 4096usize || plen > path.len() || dlen > data.len() { return ERR_IO }
  let fd: i32 = creat_file(&path[0usize..plen], 420i32)
  if fd < 0i32 { return ERR_IO }
  let mut sent: usize = 0usize
  while sent < dlen && dlen <= data.len() {
    let n: i64 = write_fd_range(fd, &data[sent..dlen], dlen - sent)
    if n <= 0i64 {
      let _c: i32 = close_fd(fd)
      return ERR_IO
    }
    sent = sent + (n as usize)
  }
  let _c: i32 = close_fd(fd)
  OK
}

// ============================================================================
// 3. Bitstream Writer/Reader, Exp-Golomb ue(v)/se(v), Annex-B NAL & EPB
// ============================================================================

fn bs_put_bits(buf: &mut [u8], st: &mut [usize], val: u32, nbits: u32) -> ()
  requires st.len() >= 2usize
{
  // st[0] = byte pos, st[1] = bit pos in current byte (0..7)
  let mut i: u32 = nbits
  while i > 0u32 {
    i = i - 1u32
    let bit: u8 = ((val >> i) & 1u32) as u8
    let p: usize = st[0usize]
    let b: usize = st[1usize]
    if p < buf.len() {
      if b == 0usize { buf[p] = 0u8 }
      buf[p] = buf[p] | (bit << ((7usize - b) as u8))
    }
    if b == 7usize { st[0usize] = p + 1usize; st[1usize] = 0usize }
    else { st[1usize] = b + 1usize }
  }
}

fn bs_put_ue(buf: &mut [u8], st: &mut [usize], v: u32) -> ()
  requires st.len() >= 2usize
{
  let code: u32 = v + 1u32
  let mut k: u32 = 0u32
  let mut t: u32 = code
  while t > 1u32 { t = t >> 1u32; k = k + 1u32 }
  if k >= 16u32 {
    bs_put_bits(buf, st, 0u32, k)
    bs_put_bits(buf, st, code, k + 1u32)
  } else {
    bs_put_bits(buf, st, code, k * 2u32 + 1u32)
  }
}

fn bs_put_se(buf: &mut [u8], st: &mut [usize], v: i32) -> ()
  requires st.len() >= 2usize
{
  let u: u32 = if v <= 0i32 { ((0i32 - v) as u32) * 2u32 } else { (v as u32) * 2u32 - 1u32 }
  bs_put_ue(buf, st, u)
}

fn bs_put_rbsp_trail(buf: &mut [u8], st: &mut [usize]) -> usize
  requires st.len() >= 2usize
{
  bs_put_bits(buf, st, 1u32, 1u32)
  if st[1usize] != 0usize {
    let rem: u32 = (8usize - st[1usize]) as u32
    bs_put_bits(buf, st, 0u32, rem)
  }
  st[0usize]
}

fn bs_align_zero(buf: &mut [u8], st: &mut [usize]) -> usize
  requires st.len() >= 2usize
{
  if st[1usize] != 0usize {
    let rem: u32 = (8usize - st[1usize]) as u32
    bs_put_bits(buf, st, 0u32, rem)
  }
  st[0usize]
}

fn bs_get_bit(buf: &[u8], st: &mut [usize], end: usize) -> i32
  requires st.len() >= 2usize
{
  let p: usize = st[0usize]
  if p >= end || p >= buf.len() { return -1i32 }
  let b: usize = st[1usize]
  let bit: i32 = ((buf[p] >> ((7usize - b) as u8)) & 1u8) as i32
  if b == 7usize { st[0usize] = p + 1usize; st[1usize] = 0usize }
  else { st[1usize] = b + 1usize }
  bit
}

fn bs_get_bits(buf: &[u8], st: &mut [usize], end: usize, nbits: u32, out: &mut [u32]) -> i32
  requires st.len() >= 2usize && out.len() >= 1usize
{
  let mut acc: u32 = 0u32
  for _i in 0u32..nbits {
    let b: i32 = bs_get_bit(buf, st, end)
    if b < 0i32 { return ERR_TRUNCATED }
    acc = (acc << 1u32) | (b as u32)
  }
  out[0usize] = acc
  OK
}

fn bs_get_ue(buf: &[u8], st: &mut [usize], end: usize, out: &mut [u32]) -> i32
  requires st.len() >= 2usize && out.len() >= 1usize
{
  let mut lz: u32 = 0u32
  while lz < 31u32 {
    let b: i32 = bs_get_bit(buf, st, end)
    if b < 0i32 { return ERR_TRUNCATED }
    if b == 1i32 { break }
    lz = lz + 1u32
  }
  if lz >= 31u32 { return ERR_TRUNCATED }
  let mut suf: u32 = 0u32
  for _i in 0u32..lz {
    let b: i32 = bs_get_bit(buf, st, end)
    if b < 0i32 { return ERR_TRUNCATED }
    suf = (suf << 1u32) | (b as u32)
  }
  out[0usize] = ((1u32 << lz) - 1u32) + suf
  OK
}

fn bs_get_se(buf: &[u8], st: &mut [usize], end: usize, out: &mut [i32]) -> i32
  requires st.len() >= 2usize && out.len() >= 1usize
{
  region sr {
    let mut u = alloc<u32>(1usize) in sr
    let rc: i32 = bs_get_ue(buf, st, end, u)
    if rc != OK { return rc }
    let uv: u32 = u[0usize]
    if (uv & 1u32) != 0u32 { out[0usize] = ((uv + 1u32) >> 1u32) as i32 }
    else { out[0usize] = 0i32 - ((uv >> 1u32) as i32) }
    OK
  }
}

fn rbsp_to_ebsp(rbsp: &[u8], rlen: usize, out: &mut [u8], off: usize) -> i64 {
  if rlen > rbsp.len() || off > out.len() { return ERR_CAPACITY as i64 }
  let mut p: usize = off
  let mut zeros: usize = 0usize
  for i in 0usize..rlen {
    let b: u8 = rbsp[i]
    if zeros == 2usize && b <= 3u8 {
      if p >= out.len() { return ERR_CAPACITY as i64 }
      out[p] = 3u8
      p = p + 1usize
      zeros = 0usize
    }
    if p >= out.len() { return ERR_CAPACITY as i64 }
    out[p] = b
    p = p + 1usize
    if b == 0u8 { zeros = zeros + 1usize } else { zeros = 0usize }
  }
  p as i64
}

fn ebsp_to_rbsp(ebsp: &[u8], off: usize, elen: usize, out: &mut [u8], out_len: &mut [usize]) -> i32
  requires out_len.len() >= 1usize
{
  if off > ebsp.len() || elen > ebsp.len() - off { return ERR_TRUNCATED }
  let mut p: usize = 0usize
  let mut zeros: usize = 0usize
  let mut i: usize = 0usize
  while i < elen {
    let b: u8 = ebsp[off + i]
    if zeros == 2usize {
      if b == 3u8 {
        if i + 1usize >= elen { return ERR_BAD_EPB }
        let nb: u8 = ebsp[off + i + 1usize]
        if nb > 3u8 { return ERR_BAD_EPB }
        zeros = 0usize
        i = i + 1usize
        continue
      }
      if b <= 2u8 { return ERR_BAD_EPB }
    }
    if p >= out.len() { return ERR_CAPACITY }
    out[p] = b
    p = p + 1usize
    if b == 0u8 { zeros = zeros + 1usize } else { zeros = 0usize }
    i = i + 1usize
  }
  out_len[0usize] = p
  OK
}

fn nal_write_annexb(out: &mut [u8], off: usize, nal_type: u8, rbsp: &[u8], rlen: usize) -> i64 {
  if off + 6usize > out.len() { return ERR_CAPACITY as i64 }
  out[off] = 0u8; out[off + 1usize] = 0u8; out[off + 2usize] = 0u8; out[off + 3usize] = 1u8
  // HEVC 2-byte NAL header: forbidden=0, nal_type(6), layer_id=0(6), temporal_id_plus1=1(3)
  out[off + 4usize] = (nal_type & 63u8) << 1u8
  out[off + 5usize] = 1u8
  rbsp_to_ebsp(rbsp, rlen, out, off + 6usize)
}

fn is_start_code(buf: &[u8], pos: usize, end: usize) -> usize {
  if pos + 3usize <= end && buf[pos] == 0u8 && buf[pos + 1usize] == 0u8 {
    if buf[pos + 2usize] == 1u8 { return 3usize }
    if pos + 4usize <= end && buf[pos + 2usize] == 0u8 && buf[pos + 3usize] == 1u8 { return 4usize }
  }
  0usize
}

fn annexb_next_nal(buf: &[u8], pos: usize, end: usize, out_meta: &mut [usize]) -> i32
  requires out_meta.len() >= 4usize
{
  // out_meta: [0]=nal_type, [1]=ebsp_off, [2]=ebsp_len, [3]=next_pos
  if pos >= end || end > buf.len() { return ERR_TRUNCATED }
  let sc: usize = is_start_code(buf, pos, end)
  if sc == 0usize { return ERR_BAD_STARTCODE }
  let hdr: usize = pos + sc
  if hdr + 2usize > end { return ERR_TRUNCATED }
  let b0: u8 = buf[hdr]
  let b1: u8 = buf[hdr + 1usize]
  if (b0 & 128u8) != 0u8 { return ERR_BAD_NAL }
  let ntype: u8 = (b0 >> 1u8) & 63u8
  let tid_p1: u8 = b1 & 7u8
  if tid_p1 == 0u8 { return ERR_BAD_NAL }
  if ntype != NAL_VPS && ntype != NAL_SPS && ntype != NAL_PPS && ntype != NAL_IDR_W_RADL {
    return ERR_BAD_NAL
  }
  let pay: usize = hdr + 2usize
  let mut p: usize = pay
  while p < end {
    if is_start_code(buf, p, end) > 0usize { break }
    p = p + 1usize
  }
  if p <= pay { return ERR_TRUNCATED }
  out_meta[0usize] = ntype as usize
  out_meta[1usize] = pay
  out_meta[2usize] = p - pay
  out_meta[3usize] = p
  OK
}

// ============================================================================
// 4. HEVC CABAC Arithmetic Coder (ITU-T H.265 Table 9-40, 64-state LPS/MPS)
// ============================================================================

fn init_cabac_tbl(out: &mut [u8]) -> ()
  requires out.len() >= 320usize
{
  let r = [
    128u8,176u8,208u8,240u8, 128u8,167u8,197u8,227u8, 128u8,158u8,187u8,216u8, 123u8,150u8,178u8,205u8,
    116u8,142u8,169u8,195u8, 111u8,135u8,160u8,185u8, 105u8,128u8,152u8,175u8, 100u8,122u8,144u8,166u8,
     95u8,116u8,137u8,158u8,  90u8,110u8,130u8,150u8,  85u8,104u8,123u8,142u8,  81u8, 99u8,117u8,135u8,
     77u8, 94u8,111u8,128u8,  73u8, 89u8,105u8,122u8,  69u8, 85u8,100u8,116u8,  66u8, 80u8, 95u8,110u8,
     62u8, 76u8, 90u8,104u8,  59u8, 72u8, 86u8, 99u8,  56u8, 69u8, 81u8, 94u8,  53u8, 65u8, 77u8, 89u8,
     51u8, 62u8, 73u8, 85u8,  48u8, 59u8, 69u8, 80u8,  46u8, 56u8, 66u8, 76u8,  43u8, 53u8, 63u8, 72u8,
     41u8, 50u8, 59u8, 69u8,  39u8, 48u8, 56u8, 65u8,  37u8, 45u8, 54u8, 62u8,  35u8, 43u8, 51u8, 59u8,
     33u8, 41u8, 48u8, 56u8,  32u8, 39u8, 46u8, 53u8,  30u8, 37u8, 43u8, 50u8,  29u8, 35u8, 41u8, 48u8,
     27u8, 33u8, 39u8, 45u8,  26u8, 31u8, 37u8, 43u8,  24u8, 30u8, 35u8, 41u8,  23u8, 28u8, 33u8, 39u8,
     22u8, 27u8, 32u8, 37u8,  21u8, 26u8, 30u8, 35u8,  20u8, 24u8, 29u8, 33u8,  19u8, 23u8, 27u8, 31u8,
     18u8, 22u8, 26u8, 30u8,  17u8, 21u8, 25u8, 28u8,  16u8, 20u8, 23u8, 27u8,  15u8, 19u8, 22u8, 25u8,
     14u8, 18u8, 21u8, 24u8,  14u8, 17u8, 20u8, 23u8,  13u8, 16u8, 19u8, 22u8,  12u8, 15u8, 18u8, 21u8,
     12u8, 14u8, 17u8, 20u8,  11u8, 14u8, 16u8, 19u8,  11u8, 13u8, 15u8, 18u8,  10u8, 12u8, 15u8, 17u8,
     10u8, 12u8, 14u8, 16u8,   9u8, 11u8, 13u8, 15u8,   9u8, 11u8, 12u8, 14u8,   8u8, 10u8, 12u8, 14u8,
      8u8,  9u8, 11u8, 13u8,   7u8,  9u8, 11u8, 12u8,   7u8,  9u8, 10u8, 12u8,   7u8,  8u8, 10u8, 11u8,
      6u8,  8u8,  9u8, 11u8,   6u8,  7u8,  9u8, 10u8,   6u8,  7u8,  8u8,  9u8,   2u8,  2u8,  2u8,  2u8
  ]
  let t = [
     0u8, 0u8, 1u8, 2u8, 2u8, 4u8, 4u8, 5u8, 6u8, 7u8, 8u8, 9u8, 9u8,11u8,11u8,12u8,
    13u8,13u8,15u8,15u8,16u8,16u8,18u8,18u8,19u8,19u8,21u8,21u8,22u8,22u8,23u8,24u8,
    24u8,25u8,26u8,26u8,27u8,27u8,28u8,29u8,29u8,30u8,30u8,30u8,31u8,32u8,32u8,33u8,
    33u8,33u8,34u8,34u8,35u8,35u8,35u8,36u8,36u8,36u8,37u8,37u8,37u8,38u8,38u8,63u8
  ]
  let n256: usize = if out.len() == 99999usize { 0usize } else { 256usize }
  let n64: usize = if out.len() == 99999usize { 0usize } else { 64usize }
  for i in 0usize..n256 { out[i & 255usize] = r[i & 255usize] }
  for i in 0usize..n64 { out[256usize + (i & 63usize)] = t[i & 63usize] }
}

fn cabac_init_ctx(ctx: &mut [u8]) -> ()
  requires ctx.len() >= 48usize
{
  for i in 0usize..NUM_CTX {
    ctx[i * 2usize] = 15u8
    ctx[i * 2usize + 1usize] = 0u8
  }
}

fn cabac_enc_init(st: &mut [u32]) -> ()
  requires st.len() >= 8usize
{
  // st: [0]=low, [1]=range, [2]=bits_outstanding, [3]=first_bit, [4]=out_pos, [5]=bit_acc, [6]=bit_cnt, [7]=overflow
  st[0usize] = 0u32; st[1usize] = 510u32; st[2usize] = 0u32; st[3usize] = 1u32
  st[4usize] = 0u32; st[5usize] = 0u32; st[6usize] = 0u32; st[7usize] = 0u32
}

fn cabac_emit_raw_bit(out: &mut [u8], st: &mut [u32], b: u32) -> ()
  requires st.len() >= 8usize
{
  let acc: u32 = (st[5usize] << 1u32) | (b & 1u32)
  let cnt: u32 = st[6usize] + 1u32
  if cnt == 8u32 {
    let p: usize = st[4usize] as usize
    if p < out.len() { out[p] = (acc & 255u32) as u8; st[4usize] = (p + 1usize) as u32 }
    else { st[7usize] = 1u32 }
    st[5usize] = 0u32; st[6usize] = 0u32
  } else {
    st[5usize] = acc; st[6usize] = cnt
  }
}

fn cabac_put_bit(out: &mut [u8], st: &mut [u32], b: u32) -> ()
  requires st.len() >= 8usize
{
  if st[3usize] != 0u32 {
    st[3usize] = 0u32
  } else {
    cabac_emit_raw_bit(out, st, b)
  }
  let mut bo: u32 = st[2usize]
  let inv: u32 = 1u32 - b
  while bo > 0u32 {
    cabac_emit_raw_bit(out, st, inv)
    bo = bo - 1u32
  }
  st[2usize] = 0u32
}

fn cabac_enc_renorm(out: &mut [u8], st: &mut [u32]) -> ()
  requires st.len() >= 8usize
{
  let mut lo: u32 = st[0usize]
  let mut rng: u32 = st[1usize]
  let mut bo: u32 = st[2usize]
  while rng < 256u32 {
    if lo < 256u32 {
      st[0usize] = lo; st[1usize] = rng; st[2usize] = bo
      cabac_put_bit(out, st, 0u32)
      bo = st[2usize]
    } else if lo >= 512u32 {
      lo = lo - 512u32
      st[0usize] = lo; st[1usize] = rng; st[2usize] = bo
      cabac_put_bit(out, st, 1u32)
      bo = st[2usize]
    } else {
      lo = lo - 256u32
      bo = bo + 1u32
    }
    rng = rng << 1u32
    lo = lo << 1u32
  }
  st[0usize] = lo; st[1usize] = rng; st[2usize] = bo
}

fn cabac_enc_bin(out: &mut [u8], st: &mut [u32], ctx: &mut [u8], ctbl: &[u8], cid: usize, bin: u32) -> ()
  requires st.len() >= 8usize && ctx.len() >= 48usize && ctbl.len() >= 320usize && cid < NUM_CTX
{
  let c2: usize = cid * 2usize
  let pstate: usize = ctx[c2] as usize
  let vmps: u32 = ctx[c2 + 1usize] as u32
  let mut rng: u32 = st[1usize]
  let qidx: usize = ((rng >> 6u32) & 3u32) as usize
  let rlps: u32 = ctbl[((pstate & 63usize) << 2usize) | qidx] as u32
  rng = rng - rlps
  if bin != vmps {
    st[0usize] = st[0usize] + rng
    rng = rlps
    if pstate == 0usize { ctx[c2 + 1usize] = (1u32 - vmps) as u8 }
    ctx[c2] = ctbl[256usize + (pstate & 63usize)]
  } else {
    ctx[c2] = if pstate < 62usize { (pstate + 1usize) as u8 } else { pstate as u8 }
  }
  st[1usize] = rng
  if rng < 256u32 { cabac_enc_renorm(out, st) }
}

fn cabac_enc_bypass(out: &mut [u8], st: &mut [u32], bin: u32) -> ()
  requires st.len() >= 8usize
{
  let mut lo: u32 = st[0usize] << 1u32
  if bin != 0u32 { lo = lo + st[1usize] }
  if lo >= 1024u32 {
    st[0usize] = lo - 1024u32
    cabac_put_bit(out, st, 1u32)
  } else if lo < 512u32 {
    st[0usize] = lo
    cabac_put_bit(out, st, 0u32)
  } else {
    st[0usize] = lo - 512u32
    st[2usize] = st[2usize] + 1u32
  }
}

fn cabac_enc_terminate(out: &mut [u8], st: &mut [u32], bin: u32) -> usize
  requires st.len() >= 8usize
{
  st[1usize] = st[1usize] - 2u32
  if bin != 0u32 {
    st[0usize] = st[0usize] + st[1usize]
    st[1usize] = 2u32
    cabac_enc_renorm(out, st)
    cabac_put_bit(out, st, (st[0usize] >> 9u32) & 1u32)
    cabac_emit_raw_bit(out, st, (st[0usize] >> 8u32) & 1u32)
    cabac_emit_raw_bit(out, st, 1u32)
    while st[6usize] != 0u32 { cabac_emit_raw_bit(out, st, 0u32) }
    return st[4usize] as usize
  }
  cabac_enc_renorm(out, st)
  st[4usize] as usize
}

fn cabac_dec_read_bit(buf: &[u8], st: &mut [u32]) -> u32
  requires st.len() >= 7usize
{
  // st: [0]=range, [1]=offset, [2]=pos, [3]=end, [4]=bit_buf, [5]=bits_left, [6]=err
  let mut bl: u32 = st[5usize]
  let mut bb: u32 = st[4usize]
  if bl == 0u32 {
    let p: usize = st[2usize] as usize
    if p >= (st[3usize] as usize) || p >= buf.len() {
      st[6usize] = 1u32
      return 0u32
    }
    bb = buf[p] as u32
    st[4usize] = bb
    st[2usize] = (p + 1usize) as u32
    bl = 8u32
  }
  let rem: u32 = bl - 1u32
  st[5usize] = rem
  (bb >> rem) & 1u32
}

fn cabac_dec_init(buf: &[u8], off: usize, len: usize, st: &mut [u32]) -> i32
  requires st.len() >= 7usize
{
  if len < 2usize || off > buf.len() || len > buf.len() - off { return ERR_TRUNCATED }
  st[0usize] = 510u32; st[1usize] = 0u32; st[2usize] = off as u32
  st[3usize] = (off + len) as u32; st[4usize] = 0u32; st[5usize] = 0u32; st[6usize] = 0u32
  let mut v: u32 = 0u32
  for _i in 0usize..9usize {
    v = (v << 1u32) | cabac_dec_read_bit(buf, st)
  }
  st[1usize] = v
  if st[6usize] != 0u32 { return ERR_TRUNCATED }
  OK
}

fn cabac_dec_renorm(buf: &[u8], st: &mut [u32]) -> ()
  requires st.len() >= 7usize
{
  let mut rng: u32 = st[0usize]
  let mut off: u32 = st[1usize]
  while rng < 256u32 {
    rng = rng << 1u32
    let mut bl: u32 = st[5usize]
    let mut bb: u32 = st[4usize]
    let mut bit: u32 = 0u32
    if bl == 0u32 {
      let p: usize = st[2usize] as usize
      if p >= (st[3usize] as usize) || p >= buf.len() {
        st[6usize] = 1u32
      } else {
        bb = buf[p] as u32
        st[4usize] = bb
        st[2usize] = (p + 1usize) as u32
        bl = 7u32
        st[5usize] = bl
        bit = (bb >> 7u32) & 1u32
      }
    } else {
      bl = bl - 1u32
      st[5usize] = bl
      bit = (bb >> bl) & 1u32
    }
    off = (off << 1u32) | bit
  }
  st[0usize] = rng
  st[1usize] = off
}

fn cabac_dec_bin(buf: &[u8], st: &mut [u32], ctx: &mut [u8], ctbl: &[u8], cid: usize) -> u32
  requires st.len() >= 7usize && ctx.len() >= 48usize && ctbl.len() >= 320usize && cid < NUM_CTX
{
  let c2: usize = cid * 2usize
  let pstate: usize = ctx[c2] as usize
  let vmps: u32 = ctx[c2 + 1usize] as u32
  let rng: u32 = st[0usize]
  let off: u32 = st[1usize]
  let qidx: usize = ((rng >> 6u32) & 3u32) as usize
  let rlps: u32 = ctbl[((pstate & 63usize) << 2usize) | qidx] as u32
  let rmps: u32 = rng - rlps
  if off >= rmps {
    st[1usize] = off - rmps
    st[0usize] = rlps
    if pstate == 0usize { ctx[c2 + 1usize] = (1u32 - vmps) as u8 }
    ctx[c2] = ctbl[256usize + (pstate & 63usize)]
    if rlps < 256u32 { cabac_dec_renorm(buf, st) }
    1u32 - vmps
  } else {
    st[0usize] = rmps
    ctx[c2] = if pstate < 62usize { (pstate + 1usize) as u8 } else { pstate as u8 }
    if rmps < 256u32 { cabac_dec_renorm(buf, st) }
    vmps
  }
}

fn cabac_dec_bypass(buf: &[u8], st: &mut [u32]) -> u32
  requires st.len() >= 7usize
{
  let bit: u32 = cabac_dec_read_bit(buf, st)
  let rng: u32 = st[0usize]
  let off: u32 = (st[1usize] << 1u32) | bit
  if off >= rng {
    st[1usize] = off - rng
    1u32
  } else {
    st[1usize] = off
    0u32
  }
}

fn cabac_dec_terminate(buf: &[u8], st: &mut [u32]) -> u32
  requires st.len() >= 7usize
{
  st[0usize] = st[0usize] - 2u32
  if st[1usize] >= st[0usize] {
    1u32
  } else {
    cabac_dec_renorm(buf, st)
    0u32
  }
}

fn cabac_enc_eg0(out: &mut [u8], st: &mut [u32], val: u32) -> ()
  requires st.len() >= 8usize
{
  let mut k: u32 = 0u32
  let mut v: u32 = val
  while v >= (1u32 << k) {
    cabac_enc_bypass(out, st, 1u32)
    v = v - (1u32 << k)
    k = k + 1u32
  }
  cabac_enc_bypass(out, st, 0u32)
  let mut i: u32 = k
  while i > 0u32 {
    i = i - 1u32
    cabac_enc_bypass(out, st, (v >> i) & 1u32)
  }
}

fn cabac_dec_eg0(buf: &[u8], st: &mut [u32]) -> u32
  requires st.len() >= 7usize
{
  let mut k: u32 = 0u32
  let mut base: u32 = 0u32
  while k < 20u32 {
    let b: u32 = cabac_dec_bypass(buf, st)
    if b == 0u32 { break }
    base = base + (1u32 << k)
    k = k + 1u32
  }
  let mut rem: u32 = 0u32
  for _i in 0u32..k {
    rem = (rem << 1u32) | cabac_dec_bypass(buf, st)
  }
  base + rem
}

// ============================================================================
// 5. 35-Mode HEVC Intra Prediction (Planar, DC, Angular 2..34)
// ============================================================================

fn hevc_intra_angle(mode: usize) -> i32 {
  if mode < 2usize || mode >= 35usize { return 0i32 }
  if mode == 10usize || mode == 26usize { return 0i32 }
  if mode == 2usize || mode == 34usize { return 32i32 }
  if mode == 18usize { return -32i32 }
  let d: usize = if mode < 10usize { 10usize - mode }
                 else if mode < 18usize { mode - 10usize }
                 else if mode < 26usize { 26usize - mode }
                 else { mode - 26usize }
  let a: i32 = if d == 1usize { 2i32 }
               else if d == 2usize { 5i32 }
               else if d == 3usize { 9i32 }
               else if d == 4usize { 13i32 }
               else if d == 5usize { 17i32 }
               else if d == 6usize { 21i32 }
               else if d == 7usize { 26i32 }
               else { 32i32 }
  if mode > 10usize && mode < 26usize { 0i32 - a } else { a }
}

fn hevc_inv_angle(mode: usize) -> i32 {
  if mode < 11usize || mode > 25usize { return 0i32 }
  let d: usize = if mode <= 18usize { mode - 10usize } else { 26usize - mode }
  if d == 1usize { -4096i32 }
  else if d == 2usize { -1638i32 }
  else if d == 3usize { -910i32 }
  else if d == 4usize { -630i32 }
  else if d == 5usize { -482i32 }
  else if d == 6usize { -390i32 }
  else if d == 7usize { -315i32 }
  else { -256i32 }
}

fn intra_fill_refs(
  plane: &[u8], stride: usize, bx: usize, by: usize, n: usize,
  top: &mut [i32], left: &mut [i32]
) -> i32
  requires top.len() >= 34usize && left.len() >= 34usize
{
  let has_t: bool = by > 0usize
  let has_l: bool = bx > 0usize
  let n2: usize = n * 2usize
  if has_t {
    let trow: usize = (by - 1usize) * stride
    for x in 0usize..n { top[x] = plane[trow + bx + x] as i32 }
    let tr_v: i32 = top[n - 1usize]
    for x in n..n2 { top[x] = tr_v }
  } else {
    let fv: i32 = if has_l { plane[by * stride + bx - 1usize] as i32 } else { 128i32 }
    for x in 0usize..n2 { top[x] = fv }
  }
  if has_l {
    let lx: usize = bx - 1usize
    for y in 0usize..n { left[y] = plane[(by + y) * stride + lx] as i32 }
    let bl_v: i32 = left[n - 1usize]
    for y in n..n2 { left[y] = bl_v }
  } else {
    let fv: i32 = if has_t { top[0usize] } else { 128i32 }
    for y in 0usize..n2 { left[y] = fv }
  }
  if has_t && has_l { plane[(by - 1usize) * stride + bx - 1usize] as i32 }
  else if has_t { top[0usize] }
  else if has_l { left[0usize] }
  else { 128i32 }
}

fn intra_predict_35(
  top: &[i32], left: &[i32], tl: i32, n: usize, mode: usize,
  ref_ext: &mut [i32], pred: &mut [u8]
) -> ()
  requires top.len() >= 34usize && left.len() >= 34usize && ref_ext.len() >= 64usize && pred.len() >= 256usize
{
  let log2n: usize = if n == 4usize { 2usize } else if n == 8usize { 3usize } else { 4usize }
  if mode == 0usize {
    let tr: i32 = top[n & 31usize]
    let bl: i32 = left[n & 31usize]
    let ni: i32 = n as i32
    let sh: u32 = (log2n + 1usize) as u32
    let mut blw: i32 = bl + ni
    let mut yw: i32 = ni - 1i32
    for y in 0usize..n {
      let lv: i32 = left[y & 31usize]
      let row: usize = y * n
      let mut hterm: i32 = (ni - 1i32) * lv + tr + blw
      let hstep: i32 = tr - lv
      for x in 0usize..n {
        pred[(row + x) & 255usize] = ((hterm + yw * top[x & 31usize]) >> sh) as u8
        hterm = hterm + hstep
      }
      blw = blw + bl
      yw = yw - 1i32
    }
    return
  }
  if mode == 1usize {
    let mut sum: i32 = n as i32
    for i in 0usize..n { sum = sum + top[i & 31usize] + left[i & 31usize] }
    let dc: i32 = sum >> ((log2n + 1usize) as u32)
    let dc_u: u8 = dc as u8
    let dc3: i32 = 3i32 * dc + 2i32
    let n2: usize = n * n
    for i in 0usize..n2 { pred[i & 255usize] = dc_u }
    pred[0usize] = ((left[0usize] + 2i32 * dc + top[0usize] + 2i32) >> 2u32) as u8
    for x in 1usize..n { pred[x & 255usize] = ((top[x & 31usize] + dc3) >> 2u32) as u8 }
    for y in 1usize..n { pred[(y * n) & 255usize] = ((left[y & 31usize] + dc3) >> 2u32) as u8 }
    return
  }
  let ang: i32 = hevc_intra_angle(mode)
  let is_ver: bool = mode >= 18usize
  let base: usize = n
  let n2: usize = n * 2usize
  ref_ext[base & 63usize] = tl
  for i in 0usize..n2 {
    ref_ext[(base + 1usize + i) & 63usize] = if is_ver { top[i & 31usize] } else { left[i & 31usize] }
  }
  if ang < 0i32 {
    let inv: i32 = hevc_inv_angle(mode)
    let min_k: i32 = ((n as i32) * ang) >> 5u32
    let max_ci: i32 = (n2 - 1usize) as i32
    let mut k: i32 = -1i32
    while k >= min_k {
      let idx: i32 = ((k * inv + 128i32) >> 8u32) - 1i32
      let ci: usize = (clamp_i32(idx, 0i32, max_ci) as usize) & 31usize
      ref_ext[((base as i32 + k) as usize) & 63usize] = if is_ver { left[ci] } else { top[ci] }
      k = k - 1i32
    }
  }
  let ost_o: usize = if is_ver { n } else { 1usize }
  let ost_i: usize = if is_ver { 1usize } else { n }
  for o in 0usize..n {
    let delta: i32 = ((o + 1usize) as i32) * ang
    let iidx: i32 = delta >> 5u32
    let ifact: i32 = delta & 31i32
    let rbase: i32 = (base as i32) + 1i32 + iidx
    let obase: usize = o * ost_o
    let mut r0: i32 = ref_ext[(rbase as usize) & 63usize]
    for k in 0usize..n {
      let r1: i32 = ref_ext[((rbase + (k as i32) + 1i32) as usize) & 63usize]
      pred[(obase + k * ost_i) & 255usize] = (r0 + ((ifact * (r1 - r0) + 16i32) >> 5u32)) as u8
      r0 = r1
    }
  }
}

fn intra_sad_35(
  orig: &[u8], stride: usize, bx: usize, by: usize,
  top: &[i32], left: &[i32], tl: i32, n: usize, mode: usize,
  ref_ext: &mut [i32], best_s: i32, fill_base: bool
) -> i32
  requires orig.len() >= 4096usize && top.len() >= 34usize && left.len() >= 34usize && ref_ext.len() >= 64usize
{
  let log2n: usize = if n == 4usize { 2usize } else if n == 8usize { 3usize } else { 4usize }
  let mut sad: i32 = 0i32
  if mode == 0usize {
    let tr: i32 = top[n & 31usize]
    let bl: i32 = left[n & 31usize]
    let ni: i32 = n as i32
    let sh: u32 = (log2n + 1usize) as u32
    let mut blw: i32 = bl + ni
    let mut yw: i32 = ni - 1i32
    for y in 0usize..n {
      let lv: i32 = left[y & 31usize]
      let orow: usize = (by + y) * stride + bx
      let mut hterm: i32 = (ni - 1i32) * lv + tr + blw
      let hstep: i32 = tr - lv
      for x in 0usize..n {
        sad = sad + abs_i32((orig[(orow + x) & 4095usize] as i32) - ((hterm + yw * top[x & 31usize]) >> sh))
        hterm = hterm + hstep
      }
      if sad >= best_s { return sad }
      blw = blw + bl
      yw = yw - 1i32
    }
    return sad
  }
  if mode == 1usize {
    let mut sum: i32 = n as i32
    for i in 0usize..n { sum = sum + top[i & 31usize] + left[i & 31usize] }
    let dc: i32 = sum >> ((log2n + 1usize) as u32)
    let dc3: i32 = 3i32 * dc + 2i32
    let mut orow: usize = by * stride + bx
    sad = abs_i32((orig[orow & 4095usize] as i32) - ((left[0usize] + 2i32 * dc + top[0usize] + 2i32) >> 2u32))
    for x in 1usize..n {
      sad = sad + abs_i32((orig[(orow + x) & 4095usize] as i32) - ((top[x & 31usize] + dc3) >> 2u32))
    }
    for y in 1usize..n {
      if sad >= best_s { return sad }
      orow = orow + stride
      sad = sad + abs_i32((orig[orow & 4095usize] as i32) - ((left[y & 31usize] + dc3) >> 2u32))
      for x in 1usize..n {
        sad = sad + abs_i32((orig[(orow + x) & 4095usize] as i32) - dc)
      }
    }
    return sad
  }
  let ang: i32 = hevc_intra_angle(mode)
  let is_ver: bool = mode >= 18usize
  let base: usize = n
  let n2: usize = n * 2usize
  if fill_base {
    ref_ext[base & 63usize] = tl
    for i in 0usize..n2 {
      ref_ext[(base + 1usize + i) & 63usize] = if is_ver { top[i & 31usize] } else { left[i & 31usize] }
    }
  }
  if ang < 0i32 {
    let inv: i32 = hevc_inv_angle(mode)
    let min_k: i32 = ((n as i32) * ang) >> 5u32
    let max_ci: i32 = (n2 - 1usize) as i32
    let mut k: i32 = -1i32
    while k >= min_k {
      let idx: i32 = ((k * inv + 128i32) >> 8u32) - 1i32
      let ci: usize = (clamp_i32(idx, 0i32, max_ci) as usize) & 31usize
      ref_ext[((base as i32 + k) as usize) & 63usize] = if is_ver { left[ci] } else { top[ci] }
      k = k - 1i32
    }
  }
  let ost_o: usize = if is_ver { stride } else { 1usize }
  let ost_i: usize = if is_ver { 1usize } else { stride }
  let orig_base: usize = by * stride + bx
  for o in 0usize..n {
    let delta: i32 = ((o + 1usize) as i32) * ang
    let iidx: i32 = delta >> 5u32
    let ifact: i32 = delta & 31i32
    let rbase: i32 = (base as i32) + 1i32 + iidx
    let obase: usize = orig_base + o * ost_o
    let mut r0: i32 = ref_ext[(rbase as usize) & 63usize]
    for k in 0usize..n {
      let r1: i32 = ref_ext[((rbase + (k as i32) + 1i32) as usize) & 63usize]
      let p: i32 = r0 + ((ifact * (r1 - r0) + 16i32) >> 5u32)
      sad = sad + abs_i32((orig[(obase + k * ost_i) & 4095usize] as i32) - p)
      r0 = r1
    }
    if sad >= best_s { return sad }
  }
  sad
}

fn choose_intra_mode_35(
  orig: &[u8], rec: &[u8], stride: usize, bx: usize, by: usize, n: usize,
  top: &mut [i32], left: &mut [i32], ref_ext: &mut [i32]
) -> usize
  requires orig.len() >= 4096usize && top.len() >= 34usize && left.len() >= 34usize && ref_ext.len() >= 64usize
{
  let tl: i32 = intra_fill_refs(rec, stride, bx, by, n, top, left)
  let coarse = [0usize, 1usize, 2usize, 6usize, 10usize, 14usize, 18usize, 22usize, 26usize, 30usize, 34usize]
  let mut best_m: usize = 0usize
  let mut best_s: i32 = 2147483647i32
  let mut side: u8 = 0u8
  for ci in 0usize..11usize {
    let m: usize = coarse[ci]
    let ms: u8 = if m < 2usize { 0u8 } else if m < 18usize { 1u8 } else { 2u8 }
    let need_f: bool = ms != 0u8 && ms != side
    let s: i32 = intra_sad_35(orig, stride, bx, by, top, left, tl, n, m, ref_ext, best_s, need_f)
    if ms != 0u8 { side = ms }
    if s < best_s { best_s = s; best_m = m }
  }
  if best_m >= 2usize {
    let lo: usize = if best_m >= 4usize { best_m - 2usize } else { 2usize }
    let hi: usize = if best_m + 2usize <= 34usize { best_m + 2usize } else { 34usize }
    for m in lo..(hi + 1usize) {
      if m == best_m { continue }
      let ms: u8 = if m < 18usize { 1u8 } else { 2u8 }
      let need_f: bool = ms != side
      let s: i32 = intra_sad_35(orig, stride, bx, by, top, left, tl, n, m, ref_ext, best_s, need_f)
      side = ms
      if s < best_s { best_s = s; best_m = m }
    }
  }
  best_m
}

// ============================================================================
// 6. Separable Integer 4x4 DST-VII & 4x4 / 8x8 / 16x16 DCT-II Transforms
// ============================================================================

fn dst4_fwd_1d(x0: i32, x1: i32, x2: i32, x3: i32, out: &mut [i32], off: usize, st: usize, sh: u32) -> ()
  requires out.len() >= 256usize && off <= 15usize && st <= 4usize && sh > 0u32 && sh < 32u32
{
  let rnd: i32 = 1i32 << (sh - 1u32)
  out[off] = (29i32 * x0 + 55i32 * x1 + 74i32 * x2 + 84i32 * x3 + rnd) >> sh
  out[off + st] = (74i32 * x0 + 74i32 * x1 - 74i32 * x3 + rnd) >> sh
  out[off + 2usize * st] = (84i32 * x0 - 29i32 * x1 - 74i32 * x2 + 55i32 * x3 + rnd) >> sh
  out[off + 3usize * st] = (55i32 * x0 - 84i32 * x1 + 74i32 * x2 - 29i32 * x3 + rnd) >> sh
}

fn dst4_inv_1d(c0: i32, c1: i32, c2: i32, c3: i32, out: &mut [i32], off: usize, st: usize, sh: u32) -> ()
  requires out.len() >= 256usize && off <= 15usize && st <= 4usize && sh > 0u32 && sh < 32u32
{
  let rnd: i32 = 1i32 << (sh - 1u32)
  out[off] = (29i32 * c0 + 74i32 * c1 + 84i32 * c2 + 55i32 * c3 + rnd) >> sh
  out[off + st] = (55i32 * c0 + 74i32 * c1 - 29i32 * c2 - 84i32 * c3 + rnd) >> sh
  out[off + 2usize * st] = (74i32 * c0 - 74i32 * c2 + 74i32 * c3 + rnd) >> sh
  out[off + 3usize * st] = (84i32 * c0 - 74i32 * c1 + 55i32 * c2 - 29i32 * c3 + rnd) >> sh
}

fn dct4_fwd_1d(x0: i32, x1: i32, x2: i32, x3: i32, out: &mut [i32], off: usize, st: usize, sh: u32) -> ()
  requires out.len() >= 256usize && off <= 15usize && st <= 4usize && sh > 0u32 && sh < 32u32
{
  let rnd: i32 = 1i32 << (sh - 1u32)
  let s03: i32 = x0 + x3; let d03: i32 = x0 - x3
  let s12: i32 = x1 + x2; let d12: i32 = x1 - x2
  out[off] = (64i32 * (s03 + s12) + rnd) >> sh
  out[off + st] = (83i32 * d03 + 36i32 * d12 + rnd) >> sh
  out[off + 2usize * st] = (64i32 * (s03 - s12) + rnd) >> sh
  out[off + 3usize * st] = (36i32 * d03 - 83i32 * d12 + rnd) >> sh
}

fn dct4_inv_1d(c0: i32, c1: i32, c2: i32, c3: i32, out: &mut [i32], off: usize, st: usize, sh: u32) -> ()
  requires out.len() >= 256usize && off <= 15usize && st <= 4usize && sh > 0u32 && sh < 32u32
{
  let rnd: i32 = 1i32 << (sh - 1u32)
  let e0: i32 = 64i32 * (c0 + c2)
  let e1: i32 = 64i32 * (c0 - c2)
  let o0: i32 = 83i32 * c1 + 36i32 * c3
  let o1: i32 = 36i32 * c1 - 83i32 * c3
  out[off] = (e0 + o0 + rnd) >> sh
  out[off + st] = (e1 + o1 + rnd) >> sh
  out[off + 2usize * st] = (e1 - o1 + rnd) >> sh
  out[off + 3usize * st] = (e0 - o0 + rnd) >> sh
}

fn dct8_fwd_1d(src: &[i32], soff: usize, sst: usize, out: &mut [i32], ooff: usize, ost: usize, sh: u32) -> ()
  requires src.len() >= 256usize && out.len() >= 256usize && sh > 0u32 && sh < 32u32
{
  let rnd: i32 = 1i32 << (sh - 1u32)
  let x0: i32 = src[soff & 255usize]; let x1: i32 = src[(soff + sst) & 255usize]
  let x2: i32 = src[(soff + 2usize * sst) & 255usize]; let x3: i32 = src[(soff + 3usize * sst) & 255usize]
  let x4: i32 = src[(soff + 4usize * sst) & 255usize]; let x5: i32 = src[(soff + 5usize * sst) & 255usize]
  let x6: i32 = src[(soff + 6usize * sst) & 255usize]; let x7: i32 = src[(soff + 7usize * sst) & 255usize]
  let e0: i32 = x0 + x7; let e1: i32 = x1 + x6; let e2: i32 = x2 + x5; let e3: i32 = x3 + x4
  let o0: i32 = x0 - x7; let o1: i32 = x1 - x6; let o2: i32 = x2 - x5; let o3: i32 = x3 - x4
  let ee0: i32 = e0 + e3; let ee1: i32 = e1 + e2
  let eo0: i32 = e0 - e3; let eo1: i32 = e1 - e2
  out[ooff & 255usize] = (64i32 * (ee0 + ee1) + rnd) >> sh
  out[(ooff + 4usize * ost) & 255usize] = (64i32 * (ee0 - ee1) + rnd) >> sh
  out[(ooff + 2usize * ost) & 255usize] = (83i32 * eo0 + 36i32 * eo1 + rnd) >> sh
  out[(ooff + 6usize * ost) & 255usize] = (36i32 * eo0 - 83i32 * eo1 + rnd) >> sh
  out[(ooff + ost) & 255usize] = (89i32 * o0 + 75i32 * o1 + 50i32 * o2 + 18i32 * o3 + rnd) >> sh
  out[(ooff + 3usize * ost) & 255usize] = (75i32 * o0 - 18i32 * o1 - 89i32 * o2 - 50i32 * o3 + rnd) >> sh
  out[(ooff + 5usize * ost) & 255usize] = (50i32 * o0 - 89i32 * o1 + 18i32 * o2 + 75i32 * o3 + rnd) >> sh
  out[(ooff + 7usize * ost) & 255usize] = (18i32 * o0 - 50i32 * o1 + 75i32 * o2 - 89i32 * o3 + rnd) >> sh
}

fn dct8_inv_1d(src: &[i32], soff: usize, sst: usize, out: &mut [i32], ooff: usize, ost: usize, sh: u32) -> ()
  requires src.len() >= 256usize && out.len() >= 256usize && sh < 32u32
{
  let rnd: i32 = if sh > 0u32 { 1i32 << (sh - 1u32) } else { 0i32 }
  let c0: i32 = src[soff & 255usize]; let c1: i32 = src[(soff + sst) & 255usize]
  let c2: i32 = src[(soff + 2usize * sst) & 255usize]; let c3: i32 = src[(soff + 3usize * sst) & 255usize]
  let c4: i32 = src[(soff + 4usize * sst) & 255usize]; let c5: i32 = src[(soff + 5usize * sst) & 255usize]
  let c6: i32 = src[(soff + 6usize * sst) & 255usize]; let c7: i32 = src[(soff + 7usize * sst) & 255usize]
  let ee0: i32 = 64i32 * (c0 + c4); let ee1: i32 = 64i32 * (c0 - c4)
  let eo0: i32 = 83i32 * c2 + 36i32 * c6; let eo1: i32 = 36i32 * c2 - 83i32 * c6
  let e0: i32 = ee0 + eo0; let e1: i32 = ee1 + eo1; let e2: i32 = ee1 - eo1; let e3: i32 = ee0 - eo0
  let o0: i32 = 89i32 * c1 + 75i32 * c3 + 50i32 * c5 + 18i32 * c7
  let o1: i32 = 75i32 * c1 - 18i32 * c3 - 89i32 * c5 - 50i32 * c7
  let o2: i32 = 50i32 * c1 - 89i32 * c3 + 18i32 * c5 + 75i32 * c7
  let o3: i32 = 18i32 * c1 - 50i32 * c3 + 75i32 * c5 - 89i32 * c7
  out[ooff & 255usize] = (e0 + o0 + rnd) >> sh
  out[(ooff + ost) & 255usize] = (e1 + o1 + rnd) >> sh
  out[(ooff + 2usize * ost) & 255usize] = (e2 + o2 + rnd) >> sh
  out[(ooff + 3usize * ost) & 255usize] = (e3 + o3 + rnd) >> sh
  out[(ooff + 4usize * ost) & 255usize] = (e3 - o3 + rnd) >> sh
  out[(ooff + 5usize * ost) & 255usize] = (e2 - o2 + rnd) >> sh
  out[(ooff + 6usize * ost) & 255usize] = (e1 - o1 + rnd) >> sh
  out[(ooff + 7usize * ost) & 255usize] = (e0 - o0 + rnd) >> sh
}

fn dct16_fwd_1d(src: &[i32], soff: usize, sst: usize, out: &mut [i32], ooff: usize, ost: usize, sh: u32, eo: &mut [i32]) -> ()
  requires src.len() >= 256usize && out.len() >= 256usize && eo.len() >= 256usize && sh > 0u32 && sh < 32u32
{
  let tbl = [
     90i32, 87i32, 80i32, 70i32, 57i32, 43i32, 25i32,  9i32,
     87i32, 57i32,  9i32,-43i32,-80i32,-90i32,-70i32,-25i32,
     80i32,  9i32,-70i32,-87i32,-25i32, 57i32, 90i32, 43i32,
     70i32,-43i32,-87i32,  9i32, 90i32, 25i32,-80i32,-57i32,
     57i32,-80i32,-25i32, 90i32, -9i32,-87i32, 43i32, 70i32,
     43i32,-90i32, 57i32, 25i32,-87i32, 70i32,  9i32,-80i32,
     25i32,-70i32, 90i32,-80i32, 43i32,  9i32,-57i32, 87i32,
      9i32,-25i32, 43i32,-57i32, 70i32,-80i32, 87i32,-90i32
  ]
  let rnd: i32 = 1i32 << (sh - 1u32)
  for i in 0usize..8usize {
    let a: i32 = src[(soff + i * sst) & 255usize]
    let b: i32 = src[(soff + (15usize - i) * sst) & 255usize]
    eo[i] = a + b
    eo[8usize + i] = a - b
  }
  dct8_fwd_1d(eo, 0usize, 1usize, out, ooff, ost * 2usize, sh)
  for r in 0usize..8usize {
    let mut sum: i32 = rnd
    let rb: usize = r * 8usize
    for c in 0usize..8usize {
      sum = sum + tbl[(rb + c) & 63usize] * eo[8usize + c]
    }
    out[(ooff + (2usize * r + 1usize) * ost) & 255usize] = sum >> sh
  }
}

fn dct16_inv_1d(src: &[i32], soff: usize, sst: usize, out: &mut [i32], ooff: usize, ost: usize, sh: u32, eo: &mut [i32]) -> ()
  requires src.len() >= 256usize && out.len() >= 256usize && eo.len() >= 256usize && sh > 0u32 && sh < 32u32
{
  let tbl = [
     90i32, 87i32, 80i32, 70i32, 57i32, 43i32, 25i32,  9i32,
     87i32, 57i32,  9i32,-43i32,-80i32,-90i32,-70i32,-25i32,
     80i32,  9i32,-70i32,-87i32,-25i32, 57i32, 90i32, 43i32,
     70i32,-43i32,-87i32,  9i32, 90i32, 25i32,-80i32,-57i32,
     57i32,-80i32,-25i32, 90i32, -9i32,-87i32, 43i32, 70i32,
     43i32,-90i32, 57i32, 25i32,-87i32, 70i32,  9i32,-80i32,
     25i32,-70i32, 90i32,-80i32, 43i32,  9i32,-57i32, 87i32,
      9i32,-25i32, 43i32,-57i32, 70i32,-80i32, 87i32,-90i32
  ]
  let rnd: i32 = 1i32 << (sh - 1u32)
  dct8_inv_1d(src, soff, sst * 2usize, eo, 0usize, 1usize, 0u32)
  for c in 0usize..8usize {
    let mut osum: i32 = 0i32
    for r in 0usize..8usize {
      osum = osum + tbl[(r * 8usize + c) & 63usize] * src[(soff + (2usize * r + 1usize) * sst) & 255usize]
    }
    out[(ooff + c * ost) & 255usize] = (eo[c] + osum + rnd) >> sh
    out[(ooff + (15usize - c) * ost) & 255usize] = (eo[c] - osum + rnd) >> sh
  }
}

fn tx2d_fwd(src: &[i32], dst: &mut [i32], tmp: &mut [i32], eo: &mut [i32], n: usize, use_dst: bool) -> ()
  requires src.len() >= 256usize && dst.len() >= 256usize && tmp.len() >= 256usize && eo.len() >= 256usize
{
  if n == 4usize {
    if use_dst {
      for r in 0usize..4usize {
        let p: usize = r * 4usize
        dst4_fwd_1d(src[p], src[p + 1usize], src[p + 2usize], src[p + 3usize], tmp, p, 1usize, 7u32)
      }
      for c in 0usize..4usize {
        dst4_fwd_1d(tmp[c], tmp[4usize + c], tmp[8usize + c], tmp[12usize + c], dst, c, 4usize, 7u32)
      }
    } else {
      for r in 0usize..4usize {
        let p: usize = r * 4usize
        dct4_fwd_1d(src[p], src[p + 1usize], src[p + 2usize], src[p + 3usize], tmp, p, 1usize, 7u32)
      }
      for c in 0usize..4usize {
        dct4_fwd_1d(tmp[c], tmp[4usize + c], tmp[8usize + c], tmp[12usize + c], dst, c, 4usize, 7u32)
      }
    }
  } else if n == 8usize {
    for r in 0usize..8usize { dct8_fwd_1d(src, r * 8usize, 1usize, tmp, r * 8usize, 1usize, 7u32) }
    for c in 0usize..8usize { dct8_fwd_1d(tmp, c, 8usize, dst, c, 8usize, 8u32) }
  } else {
    tx2d_fwd_16(src, dst, tmp, eo)
  }
}

fn tx2d_inv(src: &[i32], dst: &mut [i32], tmp: &mut [i32], eo: &mut [i32], n: usize, use_dst: bool) -> ()
  requires src.len() >= 256usize && dst.len() >= 256usize && tmp.len() >= 256usize && eo.len() >= 256usize
{
  if n == 4usize {
    if use_dst {
      for r in 0usize..4usize {
        let p: usize = r * 4usize
        dst4_inv_1d(src[p], src[p + 1usize], src[p + 2usize], src[p + 3usize], tmp, p, 1usize, 7u32)
      }
      for c in 0usize..4usize {
        dst4_inv_1d(tmp[c], tmp[4usize + c], tmp[8usize + c], tmp[12usize + c], dst, c, 4usize, 7u32)
      }
    } else {
      for r in 0usize..4usize {
        let p: usize = r * 4usize
        dct4_inv_1d(src[p], src[p + 1usize], src[p + 2usize], src[p + 3usize], tmp, p, 1usize, 7u32)
      }
      for c in 0usize..4usize {
        dct4_inv_1d(tmp[c], tmp[4usize + c], tmp[8usize + c], tmp[12usize + c], dst, c, 4usize, 7u32)
      }
    }
  } else if n == 8usize {
    for r in 0usize..8usize { dct8_inv_1d(src, r * 8usize, 1usize, tmp, r * 8usize, 1usize, 7u32) }
    for c in 0usize..8usize { dct8_inv_1d(tmp, c, 8usize, dst, c, 8usize, 8u32) }
  } else {
    tx2d_inv_16(src, dst, tmp, eo)
  }
}

fn tx2d_fwd_16(src: &[i32], dst: &mut [i32], tmp: &mut [i32], eo: &mut [i32]) -> ()
  requires src.len() >= 256usize && dst.len() >= 256usize && tmp.len() >= 256usize && eo.len() >= 256usize
{
  for r in 0usize..16usize { dct16_fwd_1d(src, r * 16usize, 1usize, tmp, r * 16usize, 1usize, 8u32, eo) }
  for c in 0usize..16usize { dct16_fwd_1d(tmp, c, 16usize, dst, c, 16usize, 8u32, eo) }
}

fn tx2d_inv_16(src: &[i32], dst: &mut [i32], tmp: &mut [i32], eo: &mut [i32]) -> ()
  requires src.len() >= 256usize && dst.len() >= 256usize && tmp.len() >= 256usize && eo.len() >= 256usize
{
  for r in 0usize..16usize { dct16_inv_1d(src, r * 16usize, 1usize, tmp, r * 16usize, 1usize, 8u32, eo) }
  for c in 0usize..16usize { dct16_inv_1d(tmp, c, 16usize, dst, c, 16usize, 8u32, eo) }
}

// ============================================================================
// 7. HEVC Deblocking Filter & Sample Adaptive Offset (SAO: BO + EO)
// ============================================================================

fn hevc_beta_tc(qp: u32, is_tc: bool) -> i32 {
  let q: usize = if qp > 51u32 { 51usize } else { qp as usize }
  if !is_tc {
    if q < 16usize { 0i32 } else { ((q - 15usize) * 2usize) as i32 }
  } else {
    if q < 18usize { 0i32 }
    else if q < 28usize { 1i32 + (((q - 18usize) / 4usize) as i32) }
    else if q < 40usize { 3i32 + (((q - 28usize) / 3usize) as i32) }
    else { 7i32 + (((q - 40usize) / 2usize) as i32) }
  }
}

fn deblock_pass(p: &mut [u8], w: usize, h: usize, beta: i32, tc: i32, horiz: bool) -> ()
  requires p.len() >= 1024usize
{
  let tc2: i32 = tc * 2i32
  let lim_o: usize = if horiz { h } else { w }
  let lim_i: usize = if horiz { w } else { h }
  let st_o: usize = if horiz { w } else { 1usize }
  let st_i: usize = if horiz { 1usize } else { w }
  let half_b: i32 = beta >> 1u32
  let qtr_b: i32 = beta >> 2u32
  let mut b: usize = 8usize
  while b < lim_o {
    let row_b: usize = b * st_o
    for k in 0usize..lim_i {
      let c: usize = row_b + k * st_i
      let p2: i32 = p[c - 3usize * st_o] as i32
      let p1: i32 = p[c - 2usize * st_o] as i32
      let p0: i32 = p[c - st_o] as i32
      let q0: i32 = p[c] as i32
      let q1: i32 = p[c + st_o] as i32
      let q2: i32 = p[c + 2usize * st_o] as i32
      let d: i32 = abs_i32(p2 - 2i32 * p1 + p0) + abs_i32(q2 - 2i32 * q1 + q0)
      if d < half_b {
        let delta: i32 = clamp_i32((9i32 * (q0 - p0) - 3i32 * (q1 - p1) + 8i32) >> 4u32, 0i32 - tc, tc)
        p[c - st_o] = clamp_u8(p0 + delta)
        p[c] = clamp_u8(q0 - delta)
        if d < qtr_b {
          let dp1: i32 = clamp_i32((((p2 + p0 + 1i32) >> 1u32) - p1 + delta) >> 1u32, 0i32 - tc2, tc2)
          let dq1: i32 = clamp_i32((((q2 + q0 + 1i32) >> 1u32) - q1 - delta) >> 1u32, 0i32 - tc2, tc2)
          p[c - 2usize * st_o] = clamp_u8(p1 + dp1)
          p[c + st_o] = clamp_u8(q1 + dq1)
        }
      }
    }
    b = b + 8usize
  }
}

fn deblock_plane(p: &mut [u8], w: usize, h: usize, qp: u32) -> ()
  requires p.len() >= 1024usize
{
  let beta: i32 = hevc_beta_tc(qp, false)
  let tc: i32 = hevc_beta_tc(qp, true)
  if beta <= 0i32 || tc <= 0i32 || w * h > p.len() { return }
  deblock_pass(p, w, h, beta, tc, false)
  deblock_pass(p, w, h, beta, tc, true)
}

fn sao_sign(d: i32) -> i32 {
  if d > 0i32 { 1i32 } else if d < 0i32 { -1i32 } else { 0i32 }
}

fn sao_eval_4(bsum: &[i32], bcnt: &[i32], base: usize, out_o: &mut [i32]) -> i64
  requires bsum.len() >= 32usize && bcnt.len() >= 32usize && out_o.len() >= 4usize
{
  let mut gain: i64 = 0i64
  for k in 0usize..4usize {
    let idx: usize = (base + k) & 31usize
    let cnt: i32 = bcnt[idx]
    let mut off: i32 = 0i32
    if cnt > 0i32 {
      let s: i32 = bsum[idx]
      let q: i32 = if s >= 0i32 { (s + (cnt >> 1u32)) / cnt } else { 0i32 - ((0i32 - s + (cnt >> 1u32)) / cnt) }
      off = clamp_i32(q, -7i32, 7i32)
      gain = gain + 2i64 * (off as i64) * (s as i64) - (cnt as i64) * (off as i64) * (off as i64)
    }
    out_o[k] = off
  }
  gain
}

fn sao_estimate_ws(
  orig: &[u8], rec: &[u8], w: usize, h: usize, mode_req: u8,
  out_params: &mut [i32], bsum: &mut [i32], bcnt: &mut [i32], co: &mut [i32]
) -> ()
  requires orig.len() >= 4096usize && rec.len() >= 4096usize && out_params.len() >= 6usize && bsum.len() >= 32usize && bcnt.len() >= 32usize && co.len() >= 4usize
{
  for i in 0usize..6usize { out_params[i] = 0i32 }
  if mode_req == SAO_OFF || w * h > orig.len() || w * h > rec.len() { return }
  let mut best_gain: i64 = 64i64
  if mode_req == SAO_BO || mode_req == SAO_AUTO {
    for i in 0usize..32usize { bsum[i] = 0i32; bcnt[i] = 0i32 }
    let n: usize = w * h
    for i in 0usize..n {
      let rv: i32 = rec[i & 4095usize] as i32
      let bi: usize = ((rv >> 3u32) as usize) & 31usize
      bsum[bi] = bsum[bi] + ((orig[i & 4095usize] as i32) - rv)
      bcnt[bi] = bcnt[bi] + 1i32
    }
    for bp in 0usize..29usize {
      let gain: i64 = sao_eval_4(bsum, bcnt, bp, co)
      if gain > best_gain {
        best_gain = gain
        out_params[0usize] = 1i32; out_params[1usize] = bp as i32
        for k in 0usize..4usize { out_params[2usize + k] = co[k] }
      }
    }
  }
  if mode_req == SAO_EO || mode_req == SAO_AUTO {
    for k in 0usize..20usize { bsum[k] = 0i32; bcnt[k] = 0i32 }
    for y in 1usize..(h - 1usize) {
      let row: usize = y * w
      let row_u: usize = row - w
      let row_d: usize = row + w
      for x in 1usize..(w - 1usize) {
        let idx: usize = (row + x) & 4095usize
        let c: i32 = rec[idx] as i32
        let diff: i32 = (orig[idx] as i32) - c
        // class 0: horizontal (x-1, x+1)
        let e0: usize = (2i32 + sao_sign(c - (rec[(row + x - 1usize) & 4095usize] as i32)) + sao_sign(c - (rec[(row + x + 1usize) & 4095usize] as i32))) as usize
        bsum[e0] = bsum[e0] + diff; bcnt[e0] = bcnt[e0] + 1i32
        // class 1: vertical (y-1, y+1)
        let e1: usize = (7i32 + sao_sign(c - (rec[(row_u + x) & 4095usize] as i32)) + sao_sign(c - (rec[(row_d + x) & 4095usize] as i32))) as usize
        bsum[e1] = bsum[e1] + diff; bcnt[e1] = bcnt[e1] + 1i32
        // class 2: diag1 (ul, dr)
        let e2: usize = (12i32 + sao_sign(c - (rec[(row_u + x - 1usize) & 4095usize] as i32)) + sao_sign(c - (rec[(row_d + x + 1usize) & 4095usize] as i32))) as usize
        bsum[e2] = bsum[e2] + diff; bcnt[e2] = bcnt[e2] + 1i32
        // class 3: diag2 (ur, dl)
        let e3: usize = (17i32 + sao_sign(c - (rec[(row_u + x + 1usize) & 4095usize] as i32)) + sao_sign(c - (rec[(row_d + x - 1usize) & 4095usize] as i32))) as usize
        bsum[e3] = bsum[e3] + diff; bcnt[e3] = bcnt[e3] + 1i32
      }
    }
    for cls in 0usize..4usize {
      let b: usize = cls * 5usize
      bsum[b + 2usize] = bsum[b + 1usize]; bcnt[b + 2usize] = bcnt[b + 1usize]
      bsum[b + 1usize] = bsum[b];          bcnt[b + 1usize] = bcnt[b]
      let gain: i64 = sao_eval_4(bsum, bcnt, b + 1usize, co)
      if gain > best_gain {
        best_gain = gain
        out_params[0usize] = 2i32; out_params[1usize] = cls as i32
        for k in 0usize..4usize { out_params[2usize + k] = co[k] }
      }
    }
  }
}

fn sao_apply(rec: &mut [u8], tmp: &mut [u8], w: usize, h: usize, params: &[i32]) -> ()
  requires rec.len() >= 4096usize && tmp.len() >= 4096usize && params.len() >= 6usize
{
  let stype: i32 = params[0usize]
  if stype == 0i32 || w * h > rec.len() || w * h > tmp.len() { return }
  let n: usize = w * h
  if stype == 1i32 {
    let bp: i32 = params[1usize]
    for i in 0usize..n {
      let ii: usize = i & 4095usize
      let rv: i32 = rec[ii] as i32
      let b: i32 = rv >> 3u32
      if b >= bp && b < bp + 4i32 {
        rec[ii] = clamp_u8(rv + params[2usize + (((b - bp) as usize) & 3usize)])
      }
    }
  } else if stype == 2i32 {
    for i in 0usize..n { let ii: usize = i & 4095usize; tmp[ii] = rec[ii] }
    let cls: usize = (params[1usize] & 3i32) as usize
    let step: usize = if cls == 0usize { 1usize } else if cls == 1usize { w } else if cls == 2usize { w + 1usize } else { w - 1usize }
    for y in 1usize..(h - 1usize) {
      let row: usize = y * w
      for x in 1usize..(w - 1usize) {
        let idx: usize = (row + x) & 4095usize
        let c: i32 = tmp[idx] as i32
        let a: i32 = tmp[(idx - step) & 4095usize] as i32
        let b: i32 = tmp[(idx + step) & 4095usize] as i32
        let e: i32 = 2i32 + sao_sign(c - a) + sao_sign(c - b)
        if e != 2i32 {
          let cat: usize = (if e < 2i32 { e + 1i32 } else { e }) as usize
          rec[idx] = clamp_u8(c + params[1usize + cat])
        }
      }
    }
  }
}

// ============================================================================
// 8. Quadtree CTU (64->32->16->8->4) Encode & Decode with CABAC
// ============================================================================

fn qp_step(qp: u32) -> i32 {
  let lsc = [40i32, 45i32, 51i32, 57i32, 64i32, 72i32]
  let q: u32 = if qp > 51u32 { 51u32 } else { qp }
  let per: u32 = q / 6u32
  let rem: usize = (q % 6u32) as usize
  let v: i32 = (lsc[rem] << per) >> 4u32
  if v < 1i32 { 1i32 } else { v }
}

fn block_var(plane: &[u8], stride: usize, bx: usize, by: usize, sz: usize) -> i32
  requires plane.len() >= 4096usize
{
  let mut sum: i64 = 0i64
  let mut sum2: i64 = 0i64
  let step: usize = if sz >= 32usize { 2usize } else { 1usize }
  let mut cnt: i64 = 0i64
  let mut y: usize = 0usize
  while y < sz {
    let row: usize = (by + y) * stride + bx
    let mut x: usize = 0usize
    while x < sz {
      let v: i64 = plane[(row + x) & 4095usize] as i64
      sum = sum + v
      sum2 = sum2 + v * v
      cnt = cnt + 1i64
      x = x + step
    }
    y = y + step
  }
  if cnt <= 0i64 { return 0i32 }
  let mean: i64 = sum / cnt
  let var: i64 = (sum2 / cnt) - mean * mean
  if var < 0i64 { 0i32 } else if var > 100000i64 { 100000i32 } else { var as i32 }
}

fn enc_cabac_mode(out: &mut [u8], st: &mut [u32], ctx: &mut [u8], ctbl: &[u8], mode: usize) -> ()
  requires st.len() >= 8usize && ctx.len() >= 48usize && ctbl.len() >= 320usize
{
  // Planar(0) -> 0, DC(1) -> 10, Angular(2..34) -> 11 + 6-bit bypass (mode - 2)
  if mode == 0usize {
    cabac_enc_bin(out, st, ctx, ctbl, 4usize, 0u32)
  } else if mode == 1usize {
    cabac_enc_bin(out, st, ctx, ctbl, 4usize, 1u32)
    cabac_enc_bin(out, st, ctx, ctbl, 5usize, 0u32)
  } else {
    cabac_enc_bin(out, st, ctx, ctbl, 4usize, 1u32)
    cabac_enc_bin(out, st, ctx, ctbl, 5usize, 1u32)
    let m: u32 = (mode - 2usize) as u32
    let mut i: u32 = 6u32
    while i > 0u32 {
      i = i - 1u32
      cabac_enc_bypass(out, st, (m >> i) & 1u32)
    }
  }
}

fn dec_cabac_mode(buf: &[u8], st: &mut [u32], ctx: &mut [u8], ctbl: &[u8]) -> usize
  requires st.len() >= 7usize && ctx.len() >= 48usize && ctbl.len() >= 320usize
{
  if cabac_dec_bin(buf, st, ctx, ctbl, 4usize) == 0u32 { return 0usize }
  if cabac_dec_bin(buf, st, ctx, ctbl, 5usize) == 0u32 { return 1usize }
  let mut m: u32 = 0u32
  for _i in 0usize..6usize { m = (m << 1u32) | cabac_dec_bypass(buf, st) }
  let mode: usize = (m as usize) + 2usize
  if mode >= 35usize { 0usize } else { mode }
}

fn enc_cabac_tu(
  orig: &[u8], rec: &mut [u8], stride: usize, bx: usize, by: usize, n: usize,
  mode: usize, qstep: i32, is_luma: bool,
  out: &mut [u8], st: &mut [u32], ctx: &mut [u8], ctbl: &[u8],
  top: &mut [i32], left: &mut [i32], ref_ext: &mut [i32], pred: &mut [u8],
  res: &mut [i32], cf: &mut [i32], tmp: &mut [i32], eo: &mut [i32]
) -> ()
  requires orig.len() >= 1024usize && rec.len() >= 1024usize && st.len() >= 8usize && ctx.len() >= 48usize && ctbl.len() >= 320usize && top.len() >= 34usize && left.len() >= 34usize
  requires ref_ext.len() >= 64usize && pred.len() >= 256usize && res.len() >= 256usize
  requires cf.len() >= 256usize && tmp.len() >= 256usize && eo.len() >= 256usize
{
  let tl: i32 = intra_fill_refs(rec, stride, bx, by, n, top, left)
  intra_predict_35(top, left, tl, n, mode, ref_ext, pred)
  for y in 0usize..n {
    let orow: usize = (by + y) * stride + bx
    let prow: usize = y * n
    for x in 0usize..n {
      let pi: usize = (prow + x) & 255usize
      res[pi] = (orig[orow + x] as i32) - (pred[pi] as i32)
    }
  }
  let use_dst: bool = is_luma && n == 4usize
  tx2d_fwd(res, cf, tmp, eo, n, use_dst)
  let n2: usize = n * n
  let dz: i32 = qstep / 3i32
  let mut last_nz: i32 = -1i32
  for i in 0usize..n2 {
    let ii: usize = i & 255usize
    let v: i32 = cf[ii]
    let av: i32 = abs_i32(v)
    let qv: i32 = if av > dz && qstep > 0i32 { (av + dz) / qstep } else { 0i32 }
    let sq: i32 = if v < 0i32 { 0i32 - qv } else { qv }
    res[ii] = sq
    cf[ii] = sq * qstep
    if sq != 0i32 { last_nz = i as i32 }
  }
  let cbf_ctx: usize = if is_luma { 8usize } else { 9usize }
  if cbf_ctx >= NUM_CTX { return }
  if last_nz < 0i32 {
    cabac_enc_bin(out, st, ctx, ctbl, cbf_ctx, 0u32)
    for y in 0usize..n {
      let row: usize = (by + y) * stride + bx
      let prow: usize = y * n
      for x in 0usize..n { rec[row + x] = pred[(prow + x) & 255usize] }
    }
    return
  }
  cabac_enc_bin(out, st, ctx, ctbl, cbf_ctx, 1u32)
  cabac_enc_eg0(out, st, last_nz as u32)
  let cnt: usize = (last_nz as usize) + 1usize
  for i in 0usize..cnt {
    let sq: i32 = res[i & 255usize]
    let sc: usize = if i == 0usize { 12usize } else if i < 4usize { 13usize } else if i < 16usize { 14usize } else { 15usize }
    if sc >= NUM_CTX { return }
    if sq == 0i32 {
      cabac_enc_bin(out, st, ctx, ctbl, sc, 0u32)
    } else {
      cabac_enc_bin(out, st, ctx, ctbl, sc, 1u32)
      let av: u32 = abs_i32(sq) as u32
      let gc: usize = 16usize + (sc - 12usize)
      if gc >= NUM_CTX { return }
      if av == 1u32 {
        cabac_enc_bin(out, st, ctx, ctbl, gc, 0u32)
      } else {
        cabac_enc_bin(out, st, ctx, ctbl, gc, 1u32)
        let g2c: usize = if i == 0usize { 20usize } else { 21usize }
        if g2c >= NUM_CTX { return }
        if av == 2u32 {
          cabac_enc_bin(out, st, ctx, ctbl, g2c, 0u32)
        } else {
          cabac_enc_bin(out, st, ctx, ctbl, g2c, 1u32)
          cabac_enc_eg0(out, st, av - 3u32)
        }
      }
      cabac_enc_bypass(out, st, if sq < 0i32 { 1u32 } else { 0u32 })
    }
  }
  tx2d_inv(cf, res, tmp, eo, n, use_dst)
  for y in 0usize..n {
    let row: usize = (by + y) * stride + bx
    let prow: usize = y * n
    for x in 0usize..n { rec[row + x] = clamp_u8((pred[prow + x] as i32) + res[prow + x]) }
  }
}

fn dec_cabac_tu(
  rec: &mut [u8], stride: usize, bx: usize, by: usize, n: usize,
  mode: usize, qstep: i32, is_luma: bool,
  buf: &[u8], st: &mut [u32], ctx: &mut [u8], ctbl: &[u8],
  top: &mut [i32], left: &mut [i32], ref_ext: &mut [i32], pred: &mut [u8],
  res: &mut [i32], cf: &mut [i32], tmp: &mut [i32], eo: &mut [i32]
) -> i32
  requires rec.len() >= 1024usize && st.len() >= 7usize && ctx.len() >= 48usize && ctbl.len() >= 320usize && top.len() >= 34usize && left.len() >= 34usize
  requires ref_ext.len() >= 64usize && pred.len() >= 256usize && res.len() >= 256usize
  requires cf.len() >= 256usize && tmp.len() >= 256usize && eo.len() >= 256usize
{
  let tl: i32 = intra_fill_refs(rec, stride, bx, by, n, top, left)
  intra_predict_35(top, left, tl, n, mode, ref_ext, pred)
  let cbf_ctx: usize = if is_luma { 8usize } else { 9usize }
  if cbf_ctx >= NUM_CTX { return ERR_BAD_NAL }
  if cabac_dec_bin(buf, st, ctx, ctbl, cbf_ctx) == 0u32 {
    for y in 0usize..n {
      let row: usize = (by + y) * stride + bx
      let prow: usize = y * n
      for x in 0usize..n { rec[row + x] = pred[prow + x] }
    }
    return if st[6usize] != 0u32 { ERR_TRUNCATED } else { OK }
  }
  let n2: usize = n * n
  let last_nz: usize = cabac_dec_eg0(buf, st) as usize
  if last_nz >= n2 || st[6usize] != 0u32 { return ERR_TRUNCATED }
  for i in 0usize..n2 { cf[i & 255usize] = 0i32 }
  for i in 0usize..(last_nz + 1usize) {
    let sc: usize = if i == 0usize { 12usize } else if i < 4usize { 13usize } else if i < 16usize { 14usize } else { 15usize }
    if sc >= NUM_CTX { return ERR_BAD_NAL }
    if cabac_dec_bin(buf, st, ctx, ctbl, sc) != 0u32 {
      let gc: usize = 16usize + (sc - 12usize)
      if gc >= NUM_CTX { return ERR_BAD_NAL }
      let mut av: i32 = 1i32
      if cabac_dec_bin(buf, st, ctx, ctbl, gc) != 0u32 {
        let g2c: usize = if i == 0usize { 20usize } else { 21usize }
        if g2c >= NUM_CTX { return ERR_BAD_NAL }
        if cabac_dec_bin(buf, st, ctx, ctbl, g2c) != 0u32 {
          av = 3i32 + (cabac_dec_eg0(buf, st) as i32)
        } else { av = 2i32 }
      }
      let sgn: u32 = cabac_dec_bypass(buf, st)
      let sq: i32 = if sgn != 0u32 { 0i32 - av } else { av }
      cf[i & 255usize] = sq * qstep
    }
  }
  if st[6usize] != 0u32 { return ERR_TRUNCATED }
  let use_dst: bool = is_luma && n == 4usize
  tx2d_inv(cf, res, tmp, eo, n, use_dst)
  for y in 0usize..n {
    let row: usize = (by + y) * stride + bx
    let prow: usize = y * n
    for x in 0usize..n { let pi: usize = (prow + x) & 255usize; rec[row + x] = clamp_u8((pred[pi] as i32) + res[pi]) }
  }
  OK
}

fn enc_cu_leaf(
  orig: &[u8], rec: &mut [u8], stride: usize, bx: usize, by: usize, sz: usize, qstep: i32,
  out: &mut [u8], st: &mut [u32], ctx: &mut [u8], ctbl: &[u8],
  top: &mut [i32], left: &mut [i32], ref_ext: &mut [i32], pred: &mut [u8],
  res: &mut [i32], cf: &mut [i32], tmp: &mut [i32], eo: &mut [i32]
) -> ()
  requires orig.len() >= 4096usize && st.len() >= 8usize && ctx.len() >= 48usize && ctbl.len() >= 320usize && top.len() >= 34usize && left.len() >= 34usize
  requires ref_ext.len() >= 64usize && pred.len() >= 256usize && res.len() >= 256usize
  requires cf.len() >= 256usize && tmp.len() >= 256usize && eo.len() >= 256usize
{
  if rec.len() < 1024usize { return }
  let tu_sz: usize = if sz > 16usize { 16usize } else { sz }
  let mode: usize = choose_intra_mode_35(orig, rec, stride, bx, by, tu_sz, top, left, ref_ext)
  enc_cabac_mode(out, st, ctx, ctbl, mode)
  let mut ty: usize = 0usize
  while ty < sz {
    let mut tx: usize = 0usize
    while tx < sz {
      enc_cabac_tu(orig, rec, stride, bx + tx, by + ty, tu_sz, mode, qstep, true,
                   out, st, ctx, ctbl, top, left, ref_ext, pred, res, cf, tmp, eo)
      tx = tx + tu_sz
    }
    ty = ty + tu_sz
  }
}

fn dec_cu_leaf(
  rec: &mut [u8], stride: usize, bx: usize, by: usize, sz: usize, qstep: i32,
  buf: &[u8], st: &mut [u32], ctx: &mut [u8], ctbl: &[u8],
  top: &mut [i32], left: &mut [i32], ref_ext: &mut [i32], pred: &mut [u8],
  res: &mut [i32], cf: &mut [i32], tmp: &mut [i32], eo: &mut [i32]
) -> i32
  requires st.len() >= 7usize && ctx.len() >= 48usize && ctbl.len() >= 320usize && top.len() >= 34usize && left.len() >= 34usize
  requires ref_ext.len() >= 64usize && pred.len() >= 256usize && res.len() >= 256usize
  requires cf.len() >= 256usize && tmp.len() >= 256usize && eo.len() >= 256usize
{
  if rec.len() < 1024usize { return ERR_BAD_NAL }
  let tu_sz: usize = if sz > 16usize { 16usize } else { sz }
  let mode: usize = dec_cabac_mode(buf, st, ctx, ctbl)
  let mut ty: usize = 0usize
  while ty < sz {
    let mut tx: usize = 0usize
    while tx < sz {
      let rc: i32 = dec_cabac_tu(rec, stride, bx + tx, by + ty, tu_sz, mode, qstep, true,
                                 buf, st, ctx, ctbl, top, left, ref_ext, pred, res, cf, tmp, eo)
      if rc != OK { return rc }
      tx = tx + tu_sz
    }
    ty = ty + tu_sz
  }
  OK
}

fn should_split_cu(plane: &[u8], stride: usize, bx: usize, by: usize, sz: usize) -> bool {
  if plane.len() < 4096usize { return false }
  let var: i32 = block_var(plane, stride, bx, by, sz)
  if sz == 64usize { var >= 80i32 }
  else if sz == 32usize { var >= 160i32 }
  else if sz == 16usize { var >= 340i32 }
  else if sz == 8usize { var >= 780i32 }
  else { false }
}

fn qt_push(qst: &mut [usize], sp: usize, bx: usize, by: usize, h: usize, dep: usize) -> usize
  requires qst.len() >= 128usize
{
  let p0: usize = sp & 31usize
  let p1: usize = (sp + 1usize) & 31usize
  let p2: usize = (sp + 2usize) & 31usize
  let p3: usize = (sp + 3usize) & 31usize
  let nd: usize = dep + 1usize
  qst[p0] = bx + h; qst[32usize + p0] = by + h; qst[64usize + p0] = h; qst[96usize + p0] = nd
  qst[p1] = bx;     qst[32usize + p1] = by + h; qst[64usize + p1] = h; qst[96usize + p1] = nd
  qst[p2] = bx + h; qst[32usize + p2] = by;     qst[64usize + p2] = h; qst[96usize + p2] = nd
  qst[p3] = bx;     qst[32usize + p3] = by;     qst[64usize + p3] = h; qst[96usize + p3] = nd
  sp + 4usize
}

fn enc_qt_ctu_ws(
  orig: &[u8], rec: &mut [u8], qstep: i32,
  out: &mut [u8], st: &mut [u32], ctx: &mut [u8], ctbl: &[u8],
  top: &mut [i32], left: &mut [i32], ref_ext: &mut [i32], pred: &mut [u8],
  res: &mut [i32], cf: &mut [i32], tmp: &mut [i32], eo: &mut [i32],
  qst: &mut [usize]
) -> ()
  requires orig.len() >= 4096usize && st.len() >= 8usize && ctx.len() >= 48usize && ctbl.len() >= 320usize && top.len() >= 34usize && left.len() >= 34usize
  requires ref_ext.len() >= 64usize && pred.len() >= 256usize && res.len() >= 256usize
  requires cf.len() >= 256usize && tmp.len() >= 256usize && eo.len() >= 256usize
  requires qst.len() >= 128usize
{
  qst[0usize] = 0usize; qst[32usize] = 0usize; qst[64usize] = 64usize; qst[96usize] = 0usize
  let mut sp: usize = 1usize
  while sp > 0usize {
    sp = sp - 1usize
    let spi: usize = sp & 31usize
    let bx: usize = qst[spi]; let by: usize = qst[32usize + spi]; let sz: usize = qst[64usize + spi]; let dep: usize = qst[96usize + spi]
    if sz > 4usize {
      let sp_flag: bool = should_split_cu(orig, CTU_W, bx, by, sz)
      let dctx: usize = dep & 3usize
      if dctx >= NUM_CTX { return }
      cabac_enc_bin(out, st, ctx, ctbl, dctx, if sp_flag { 1u32 } else { 0u32 })
      if sp_flag {
        sp = qt_push(qst, sp, bx, by, sz >> 1usize, dep)
        continue
      }
    }
    enc_cu_leaf(orig, rec, CTU_W, bx, by, sz, qstep, out, st, ctx, ctbl, top, left, ref_ext, pred, res, cf, tmp, eo)
  }
}

fn dec_qt_ctu_ws(
  rec: &mut [u8], qstep: i32,
  buf: &[u8], st: &mut [u32], ctx: &mut [u8], ctbl: &[u8],
  top: &mut [i32], left: &mut [i32], ref_ext: &mut [i32], pred: &mut [u8],
  res: &mut [i32], cf: &mut [i32], tmp: &mut [i32], eo: &mut [i32],
  qst: &mut [usize]
) -> i32
  requires st.len() >= 7usize && ctx.len() >= 48usize && ctbl.len() >= 320usize && top.len() >= 34usize && left.len() >= 34usize
  requires ref_ext.len() >= 64usize && pred.len() >= 256usize && res.len() >= 256usize
  requires cf.len() >= 256usize && tmp.len() >= 256usize && eo.len() >= 256usize
  requires qst.len() >= 128usize
{
  qst[0usize] = 0usize; qst[32usize] = 0usize; qst[64usize] = 64usize; qst[96usize] = 0usize
  let mut sp: usize = 1usize
  while sp > 0usize {
    sp = sp - 1usize
    let spi: usize = sp & 31usize
    let bx: usize = qst[spi]; let by: usize = qst[32usize + spi]; let sz: usize = qst[64usize + spi]; let dep: usize = qst[96usize + spi]
    if sz > 4usize {
      let dctx: usize = dep & 3usize
      if dctx >= NUM_CTX { return ERR_BAD_NAL }
      let sp_flag: u32 = cabac_dec_bin(buf, st, ctx, ctbl, dctx)
      if st[6usize] != 0u32 { return ERR_TRUNCATED }
      if sp_flag != 0u32 {
        sp = qt_push(qst, sp, bx, by, sz >> 1usize, dep)
        continue
      }
    }
    let rc: i32 = dec_cu_leaf(rec, CTU_W, bx, by, sz, qstep, buf, st, ctx, ctbl, top, left, ref_ext, pred, res, cf, tmp, eo)
    if rc != OK { return rc }
  }
  OK
}

fn enc_cabac_sao(out: &mut [u8], st: &mut [u32], ctx: &mut [u8], ctbl: &[u8], params: &[i32]) -> ()
  requires st.len() >= 8usize && ctx.len() >= 48usize && ctbl.len() >= 320usize && params.len() >= 6usize
{
  let tp: i32 = params[0usize]
  if tp == 0i32 {
    cabac_enc_bin(out, st, ctx, ctbl, 22usize, 0u32)
    return
  }
  cabac_enc_bin(out, st, ctx, ctbl, 22usize, 1u32)
  cabac_enc_bin(out, st, ctx, ctbl, 23usize, if tp == 2i32 { 1u32 } else { 0u32 })
  let sub: u32 = params[1usize] as u32
  let bits: u32 = if tp == 1i32 { 5u32 } else { 2u32 }
  let mut i: u32 = bits
  while i > 0u32 { i = i - 1u32; cabac_enc_bypass(out, st, (sub >> i) & 1u32) }
  for k in 0usize..4usize {
    let v: i32 = params[2usize + k]
    let av: u32 = abs_i32(v) as u32
    cabac_enc_bypass(out, st, (av >> 2u32) & 1u32)
    cabac_enc_bypass(out, st, (av >> 1u32) & 1u32)
    cabac_enc_bypass(out, st, av & 1u32)
    if av > 0u32 { cabac_enc_bypass(out, st, if v < 0i32 { 1u32 } else { 0u32 }) }
  }
}

fn dec_cabac_sao(buf: &[u8], st: &mut [u32], ctx: &mut [u8], ctbl: &[u8], params: &mut [i32]) -> i32
  requires st.len() >= 7usize && ctx.len() >= 48usize && ctbl.len() >= 320usize && params.len() >= 6usize
{
  for i in 0usize..6usize { params[i] = 0i32 }
  if cabac_dec_bin(buf, st, ctx, ctbl, 22usize) == 0u32 { return if st[6usize] != 0u32 { ERR_TRUNCATED } else { OK } }
  let tp: i32 = if cabac_dec_bin(buf, st, ctx, ctbl, 23usize) != 0u32 { 2i32 } else { 1i32 }
  params[0usize] = tp
  let bits: u32 = if tp == 1i32 { 5u32 } else { 2u32 }
  let mut sub: u32 = 0u32
  for _i in 0u32..bits { sub = (sub << 1u32) | cabac_dec_bypass(buf, st) }
  if tp == 1i32 && sub > 28u32 { return ERR_BAD_NAL }
  params[1usize] = sub as i32
  for k in 0usize..4usize {
    let b2: u32 = cabac_dec_bypass(buf, st)
    let b1: u32 = cabac_dec_bypass(buf, st)
    let b0: u32 = cabac_dec_bypass(buf, st)
    let av: i32 = ((b2 << 2u32) | (b1 << 1u32) | b0) as i32
    let mut v: i32 = av
    if av > 0i32 && cabac_dec_bypass(buf, st) != 0u32 { v = 0i32 - av }
    params[2usize + k] = v
  }
  if st[6usize] != 0u32 { ERR_TRUNCATED } else { OK }
}

fn encode_ctu_64_ws(
  y_in: &[u8], cb_in: &[u8], cr_in: &[u8], qp: u32, sao_mode: u8, ctbl: &[u8],
  y_rec: &mut [u8], cb_rec: &mut [u8], cr_rec: &mut [u8], out_cabac: &mut [u8],
  st: &mut [u32], ctx: &mut [u8], top: &mut [i32], left: &mut [i32], ref_ext: &mut [i32],
  pred: &mut [u8], res: &mut [i32], cf: &mut [i32], tmp: &mut [i32], eo: &mut [i32],
  sao_p: &mut [i32], bsum: &mut [i32], bcnt: &mut [i32], sao_tmp: &mut [u8],
  qst: &mut [usize], co: &mut [i32]
) -> usize
  requires y_in.len() >= 4096usize && y_rec.len() >= 4096usize && ctbl.len() >= 320usize
  requires st.len() >= 8usize && ctx.len() >= 48usize && top.len() >= 34usize && left.len() >= 34usize
  requires ref_ext.len() >= 64usize && pred.len() >= 256usize && res.len() >= 256usize
  requires cf.len() >= 256usize && tmp.len() >= 256usize && eo.len() >= 256usize
  requires sao_p.len() >= 6usize && bsum.len() >= 32usize && bcnt.len() >= 32usize && sao_tmp.len() >= 4096usize
  requires qst.len() >= 128usize && co.len() >= 4usize
{
  if cb_in.len() < 1024usize || cb_rec.len() < 1024usize || cr_in.len() < 1024usize || cr_rec.len() < 1024usize { return 0usize }
  cabac_enc_init(st)
  cabac_init_ctx(ctx)
  let qstep: i32 = qp_step(qp)
  let qstep_c: i32 = qp_step(if qp + 2u32 > 51u32 { 51u32 } else { qp + 2u32 })

  enc_qt_ctu_ws(y_in, y_rec, qstep, out_cabac, st, ctx, ctbl, top, left, ref_ext, pred, res, cf, tmp, eo, qst)

  let mut ci: usize = 0usize
  while ci < 4usize {
    let cx16: usize = (ci & 1usize) * 16usize
    let cy16: usize = (ci >> 1usize) * 16usize
    enc_cabac_tu(cb_in, cb_rec, CTU_CW, cx16, cy16, 16usize, 0usize, qstep_c, false,
                 out_cabac, st, ctx, ctbl, top, left, ref_ext, pred, res, cf, tmp, eo)
    enc_cabac_tu(cr_in, cr_rec, CTU_CW, cx16, cy16, 16usize, 0usize, qstep_c, false,
                 out_cabac, st, ctx, ctbl, top, left, ref_ext, pred, res, cf, tmp, eo)
    ci = ci + 1usize
  }

  deblock_plane(y_rec, CTU_W, CTU_H, qp)
  deblock_plane(cb_rec, CTU_CW, CTU_CH, qp)
  deblock_plane(cr_rec, CTU_CW, CTU_CH, qp)
  sao_estimate_ws(y_in, y_rec, CTU_W, CTU_H, sao_mode, sao_p, bsum, bcnt, co)
  enc_cabac_sao(out_cabac, st, ctx, ctbl, sao_p)
  sao_apply(y_rec, sao_tmp, CTU_W, CTU_H, sao_p)

  cabac_enc_terminate(out_cabac, st, 1u32)
}

fn decode_ctu_64_ws(
  buf: &[u8], off: usize, len: usize, qp: u32, ctbl: &[u8],
  y_rec: &mut [u8], cb_rec: &mut [u8], cr_rec: &mut [u8],
  st: &mut [u32], ctx: &mut [u8], top: &mut [i32], left: &mut [i32], ref_ext: &mut [i32],
  pred: &mut [u8], res: &mut [i32], cf: &mut [i32], tmp: &mut [i32], eo: &mut [i32],
  sao_p: &mut [i32], sao_tmp: &mut [u8],
  qst: &mut [usize]
) -> i32
  requires y_rec.len() >= 4096usize && ctbl.len() >= 320usize
  requires st.len() >= 7usize && ctx.len() >= 48usize && top.len() >= 34usize && left.len() >= 34usize
  requires ref_ext.len() >= 64usize && pred.len() >= 256usize && res.len() >= 256usize
  requires cf.len() >= 256usize && tmp.len() >= 256usize && eo.len() >= 256usize
  requires sao_p.len() >= 6usize && sao_tmp.len() >= 4096usize
  requires qst.len() >= 128usize
{
  if cb_rec.len() < 1024usize || cr_rec.len() < 1024usize { return ERR_BAD_NAL }
  let irc: i32 = cabac_dec_init(buf, off, len, st)
  if irc != OK { return irc }
  cabac_init_ctx(ctx)
  let qstep: i32 = qp_step(qp)
  let qstep_c: i32 = qp_step(if qp + 2u32 > 51u32 { 51u32 } else { qp + 2u32 })

  let yrc: i32 = dec_qt_ctu_ws(y_rec, qstep, buf, st, ctx, ctbl, top, left, ref_ext, pred, res, cf, tmp, eo, qst)
  if yrc != OK { return yrc }
  let mut ci: usize = 0usize
  while ci < 4usize {
    let cx16: usize = (ci & 1usize) * 16usize
    let cy16: usize = (ci >> 1usize) * 16usize
    let brc: i32 = dec_cabac_tu(cb_rec, CTU_CW, cx16, cy16, 16usize, 0usize, qstep_c, false,
                                buf, st, ctx, ctbl, top, left, ref_ext, pred, res, cf, tmp, eo)
    if brc != OK { return brc }
    let rrc: i32 = dec_cabac_tu(cr_rec, CTU_CW, cx16, cy16, 16usize, 0usize, qstep_c, false,
                                buf, st, ctx, ctbl, top, left, ref_ext, pred, res, cf, tmp, eo)
    if rrc != OK { return rrc }
    ci = ci + 1usize
  }
  deblock_plane(y_rec, CTU_W, CTU_H, qp)
  deblock_plane(cb_rec, CTU_CW, CTU_CH, qp)
  deblock_plane(cr_rec, CTU_CW, CTU_CH, qp)
  let src: i32 = dec_cabac_sao(buf, st, ctx, ctbl, sao_p)
  if src != OK { return src }
  sao_apply(y_rec, sao_tmp, CTU_W, CTU_H, sao_p)
  let term: u32 = cabac_dec_terminate(buf, st)
  if term != 1u32 || st[6usize] != 0u32 { return ERR_TRUNCATED }
  OK
}

// ============================================================================
// 9. Deterministic Synthetic CTU Generator & Parallel Benchmark Kernel
// ============================================================================

fn gen_ctu_ycbcr(tile_id: usize, y: &mut [u8], cb: &mut [u8], cr: &mut [u8]) -> ()
  requires y.len() >= 4096usize && cb.len() >= 1024usize && cr.len() >= 1024usize
{
  let tid: i32 = tile_id as i32
  let tid7: i32 = tid * 7i32
  let tid5m: i32 = (tid * 5i32) & 15i32
  let tid3m: i32 = (tid * 3i32) & 15i32
  for py in 0usize..CTU_H {
    let yi: i32 = py as i32
    let row: usize = py * CTU_W
    let ybase: i32 = 34i32 + ((yi * 3i32 + tid7) >> 1u32)
    let in_y: bool = py >= 16usize && py < 48usize
    let ge44_y: bool = py >= 44usize
    let yi32: i32 = yi - 32i32
    let yi5: i32 = yi * 5i32
    for px in 0usize..CTU_W {
      let xi: i32 = px as i32
      let mut lv: i32 = ybase + xi
      if in_y && px >= 16usize && px < 48usize {
        let diag: i32 = abs_i32((xi - 32i32) * 2i32 - yi32)
        lv = if diag < 8i32 { 218i32 - diag * 5i32 } else { 74i32 + ((xi * 3i32 + yi5) & 63i32) }
      }
      if ge44_y && px >= 44usize {
        lv = lv + (if ((px ^ py) & 2usize) != 0usize { 38i32 } else { -34i32 })
      }
      y[row + px] = clamp_u8(lv)
    }
  }
  for py in 0usize..CTU_CH {
    let yi: i32 = py as i32
    let row: usize = py * CTU_CW
    let cbb: i32 = 96i32 - yi + tid5m
    let crb: i32 = 152i32 + yi * 2i32 - tid3m
    for px in 0usize..CTU_CW {
      let xi: i32 = px as i32
      cb[row + px] = clamp_u8(cbb + xi * 2i32)
      cr[row + px] = clamp_u8(crb - xi)
    }
  }
}

fn run_bench_tile_ws(
  tile_id: usize, qp: u32, crc_tbl4: &[u32], ctbl: &[u8], out_bs: &mut [u64],
  y_in: &mut [u8], cb_in: &mut [u8], cr_in: &mut [u8],
  y_enc: &mut [u8], cb_enc: &mut [u8], cr_enc: &mut [u8],
  y_dec: &mut [u8], cb_dec: &mut [u8], cr_dec: &mut [u8],
  tbuf: &mut [u8], st: &mut [u32], ctx: &mut [u8],
  top: &mut [i32], left: &mut [i32], ref_ext: &mut [i32], pred: &mut [u8],
  res: &mut [i32], cf: &mut [i32], tmp: &mut [i32], eo: &mut [i32],
  sao_p: &mut [i32], bsum: &mut [i32], bcnt: &mut [i32], sao_tmp: &mut [u8],
  qst: &mut [usize], co: &mut [i32]
) -> u64
  requires crc_tbl4.len() >= 1024usize && ctbl.len() >= 320usize && out_bs.len() >= 2usize
  requires y_in.len() >= 4096usize && cb_in.len() >= 1024usize && cr_in.len() >= 1024usize
  requires y_enc.len() >= 4096usize && cb_enc.len() >= 1024usize && cr_enc.len() >= 1024usize
  requires y_dec.len() >= 4096usize && cb_dec.len() >= 1024usize && cr_dec.len() >= 1024usize
  requires st.len() >= 8usize && ctx.len() >= 48usize && top.len() >= 34usize && left.len() >= 34usize
  requires ref_ext.len() >= 64usize && pred.len() >= 256usize && res.len() >= 256usize
  requires cf.len() >= 256usize && tmp.len() >= 256usize && eo.len() >= 256usize
  requires sao_p.len() >= 6usize && bsum.len() >= 32usize && bcnt.len() >= 32usize && sao_tmp.len() >= 4096usize
  requires qst.len() >= 128usize && co.len() >= 4usize
{
  gen_ctu_ycbcr(tile_id, y_in, cb_in, cr_in)
  let sm: u8 = if (tile_id & 1usize) == 0usize { SAO_EO } else { SAO_BO }
  let nb: usize = encode_ctu_64_ws(y_in, cb_in, cr_in, qp, sm, ctbl, y_enc, cb_enc, cr_enc, tbuf,
                                   st, ctx, top, left, ref_ext, pred, res, cf, tmp, eo, sao_p, bsum, bcnt, sao_tmp, qst, co)
  let _rc: i32 = decode_ctu_64_ws(tbuf, 0usize, nb, qp, ctbl, y_dec, cb_dec, cr_dec,
                                  st, ctx, top, left, ref_ext, pred, res, cf, tmp, eo, sao_p, sao_tmp,
                                  qst)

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
  let c1: u32 = crc32_slice(crc_tbl4, y_dec, 0usize, 4096usize)
  let c2: u32 = crc32_update(crc_tbl4, c1, cb_dec, 0usize, 1024usize)
  let tcrc: u32 = crc32_update(crc_tbl4, c2, cr_dec, 0usize, 1024usize)
  let mut h: u64 = fnv1a_u64(FNV_OFFSET, nb as u64)
  h = fnv1a_u64(h, tcrc as u64)
  h = fnv1a_u64(h, sse)
  h = fnv1a_u64(h, mism)
  out_bs[0usize] = nb as u64
  out_bs[1usize] = sse
  h
}

fn run_bench_seq(n_tiles: usize, qp: u32, crc_tbl4: &[u32], ctbl: &[u8], digs: &mut [u64], tbytes: &mut [u64], tsses: &mut [u64]) -> ()
  requires crc_tbl4.len() >= 1024usize && ctbl.len() >= 320usize && digs.len() >= n_tiles && tbytes.len() >= n_tiles && tsses.len() >= n_tiles
{
  region wr {
    let mut ob = alloc<u64>(2usize) in wr
    let mut y_in = alloc<u8>(4096usize) in wr
    let mut cb_in = alloc<u8>(1024usize) in wr
    let mut cr_in = alloc<u8>(1024usize) in wr
    let mut y_enc = alloc<u8>(4096usize) in wr
    let mut cb_enc = alloc<u8>(1024usize) in wr
    let mut cr_enc = alloc<u8>(1024usize) in wr
    let mut y_dec = alloc<u8>(4096usize) in wr
    let mut cb_dec = alloc<u8>(1024usize) in wr
    let mut cr_dec = alloc<u8>(1024usize) in wr
    let mut tbuf = alloc<u8>(16320usize) in wr
    let mut st = alloc<u32>(8usize) in wr
    let mut ctx = alloc<u8>(48usize) in wr
    let mut top = alloc<i32>(34usize) in wr
    let mut left = alloc<i32>(34usize) in wr
    let mut ref_ext = alloc<i32>(64usize) in wr
    let mut pred = alloc<u8>(256usize) in wr
    let mut res = alloc<i32>(256usize) in wr
    let mut cf = alloc<i32>(256usize) in wr
    let mut tmp = alloc<i32>(256usize) in wr
    let mut eo = alloc<i32>(256usize) in wr
    let mut sao_p = alloc<i32>(6usize) in wr
    let mut bsum = alloc<i32>(32usize) in wr
    let mut bcnt = alloc<i32>(32usize) in wr
    let mut sao_tmp = alloc<u8>(4096usize) in wr
    let mut qst = alloc<usize>(128usize) in wr
    let mut co = alloc<i32>(4usize) in wr
    for t in 0usize..n_tiles {
      digs[t] = run_bench_tile_ws(t, qp, crc_tbl4, ctbl, ob,
        y_in, cb_in, cr_in, y_enc, cb_enc, cr_enc, y_dec, cb_dec, cr_dec,
        tbuf, st, ctx, top, left, ref_ext, pred, res, cf, tmp, eo,
        sao_p, bsum, bcnt, sao_tmp, qst, co)
      tbytes[t] = ob[0usize]
      tsses[t] = ob[1usize]
    }
  }
}

#tile(15)
fn run_bench_par(n_tiles: usize, qp: u32, crc_tbl4: &[u32], ctbl: &[u8], digs: &mut [u64], tbytes: &mut [u64], tsses: &mut [u64]) -> ()
  requires crc_tbl4.len() >= 1024usize && ctbl.len() >= 320usize && digs.len() >= n_tiles && tbytes.len() >= n_tiles && tsses.len() >= n_tiles
{
  let per_w: usize = (n_tiles + 14usize) / 15usize
  par for w in 0usize..15usize {
    region wr {
      let mut ob = alloc<u64>(2usize) in wr
      let mut y_in = alloc<u8>(4096usize) in wr
      let mut cb_in = alloc<u8>(1024usize) in wr
      let mut cr_in = alloc<u8>(1024usize) in wr
      let mut y_enc = alloc<u8>(4096usize) in wr
      let mut cb_enc = alloc<u8>(1024usize) in wr
      let mut cr_enc = alloc<u8>(1024usize) in wr
      let mut y_dec = alloc<u8>(4096usize) in wr
      let mut cb_dec = alloc<u8>(1024usize) in wr
      let mut cr_dec = alloc<u8>(1024usize) in wr
      let mut tbuf = alloc<u8>(16320usize) in wr
      let mut st = alloc<u32>(8usize) in wr
      let mut ctx = alloc<u8>(48usize) in wr
      let mut top = alloc<i32>(34usize) in wr
      let mut left = alloc<i32>(34usize) in wr
      let mut ref_ext = alloc<i32>(64usize) in wr
      let mut pred = alloc<u8>(256usize) in wr
      let mut res = alloc<i32>(256usize) in wr
      let mut cf = alloc<i32>(256usize) in wr
      let mut tmp = alloc<i32>(256usize) in wr
      let mut eo = alloc<i32>(256usize) in wr
      let mut sao_p = alloc<i32>(6usize) in wr
      let mut bsum = alloc<i32>(32usize) in wr
      let mut bcnt = alloc<i32>(32usize) in wr
      let mut sao_tmp = alloc<u8>(4096usize) in wr
      let mut qst = alloc<usize>(128usize) in wr
      let mut co = alloc<i32>(4usize) in wr
      for i in 0usize..per_w {
        let t: usize = w * per_w + i
        if t < n_tiles {
          digs[w * per_w + i] = run_bench_tile_ws(t, qp, crc_tbl4, ctbl, ob,
            y_in, cb_in, cr_in, y_enc, cb_enc, cr_enc, y_dec, cb_dec, cr_dec,
            tbuf, st, ctx, top, left, ref_ext, pred, res, cf, tmp, eo,
            sao_p, bsum, bcnt, sao_tmp, qst, co)
          tbytes[w * per_w + i] = ob[0usize]
          tsses[w * per_w + i] = ob[1usize]
        }
      }
    }
  }
}

// ============================================================================
// 10. Full Annex-B HEVC Stream (VPS/SPS/PPS/IDR_W_RADL) Encode/Decode/Inspect
// ============================================================================

fn build_hevc_stream(
  n_tiles: usize, qp: u32, sao_mode: u8, crc_tbl4: &[u32], ctbl: &[u8],
  out_bs: &mut [u8], out_meta: &mut [u64]
) -> i64
  requires crc_tbl4.len() >= 1024usize && ctbl.len() >= 320usize && out_meta.len() >= 4usize
{
  if n_tiles == 0usize || n_tiles > MAX_TILES { return ERR_BAD_DIMS as i64 }
  if qp > 51u32 { return ERR_BAD_QP as i64 }
  let w: usize = n_tiles * CTU_W
  let h: usize = CTU_H
  region r {
    let mut rbsp = alloc<u8>(n_tiles * 16320usize + 4096usize) in r
    let mut st = alloc<usize>(2usize) in r
    let mut pos: usize = 0usize

    // 1. NAL_VPS (32)
    st[0usize] = 0usize; st[1usize] = 0usize
    bs_put_ue(rbsp, st, 0u32) // vps_video_parameter_set_id
    bs_put_bits(rbsp, st, 0u32, 6u32) // max_layers_minus1
    bs_put_bits(rbsp, st, 0u32, 3u32) // max_sub_layers_minus1
    bs_put_bits(rbsp, st, 1u32, 1u32) // temporal_id_nesting_flag
    bs_put_bits(rbsp, st, 1u32, 8u32) // general_profile_idc = Main
    bs_put_bits(rbsp, st, 120u32, 8u32) // general_level_idc = 4.0
    let vlen: usize = bs_put_rbsp_trail(rbsp, st)
    let p1: i64 = nal_write_annexb(out_bs, pos, NAL_VPS, rbsp, vlen)
    if p1 < 0i64 { return p1 }
    pos = p1 as usize

    // 2. NAL_SPS (33)
    st[0usize] = 0usize; st[1usize] = 0usize
    let sps_ue = [0u32, 0u32, 1u32, w as u32, h as u32, 0u32, 0u32, 0u32, 4u32]
    let n_sps: usize = if n_tiles == 99999usize { 0usize } else { 9usize }
    for si in 0usize..n_sps { bs_put_ue(rbsp, st, sps_ue[si]) }
    bs_put_bits(rbsp, st, if sao_mode != SAO_OFF { 1u32 } else { 0u32 }, 1u32)
    bs_put_bits(rbsp, st, 1u32, 1u32) // deblocking_enabled
    let slen: usize = bs_put_rbsp_trail(rbsp, st)
    let p2: i64 = nal_write_annexb(out_bs, pos, NAL_SPS, rbsp, slen)
    if p2 < 0i64 { return p2 }
    pos = p2 as usize

    // 3. NAL_PPS (34)
    st[0usize] = 0usize; st[1usize] = 0usize
    bs_put_ue(rbsp, st, 0u32) // pps_id
    bs_put_ue(rbsp, st, 0u32) // sps_id
    bs_put_se(rbsp, st, (qp as i32) - 26i32) // init_qp_minus26
    bs_put_bits(rbsp, st, if n_tiles > 1usize { 1u32 } else { 0u32 }, 1u32)
    bs_put_ue(rbsp, st, (n_tiles - 1usize) as u32) // num_tile_columns_minus1
    bs_put_ue(rbsp, st, 0u32) // num_tile_rows_minus1
    bs_put_ue(rbsp, st, sao_mode as u32)
    let plen: usize = bs_put_rbsp_trail(rbsp, st)
    let p3: i64 = nal_write_annexb(out_bs, pos, NAL_PPS, rbsp, plen)
    if p3 < 0i64 { return p3 }
    pos = p3 as usize

    // 4. Encode all CTU tiles and pack into NAL_IDR_W_RADL (19)
    let mut tile_pay = alloc<u8>(n_tiles * 16320usize + 1024usize) in r
    let mut tile_lens = alloc<usize>(n_tiles) in r
    let mut y_in = alloc<u8>(4096usize) in r
    let mut cb_in = alloc<u8>(1024usize) in r
    let mut cr_in = alloc<u8>(1024usize) in r
    let mut y_rec = alloc<u8>(4096usize) in r
    let mut cb_rec = alloc<u8>(1024usize) in r
    let mut cr_rec = alloc<u8>(1024usize) in r
    let mut tbuf = alloc<u8>(16320usize) in r
    let mut st_c = alloc<u32>(8usize) in r
    let mut ctx_c = alloc<u8>(48usize) in r
    let mut top_c = alloc<i32>(34usize) in r
    let mut left_c = alloc<i32>(34usize) in r
    let mut ref_c = alloc<i32>(64usize) in r
    let mut pred_c = alloc<u8>(256usize) in r
    let mut res_c = alloc<i32>(256usize) in r
    let mut cf_c = alloc<i32>(256usize) in r
    let mut tmp_c = alloc<i32>(256usize) in r
    let mut eo_c = alloc<i32>(256usize) in r
    let mut sao_p = alloc<i32>(6usize) in r
    let mut bsum = alloc<i32>(32usize) in r
    let mut bcnt = alloc<i32>(32usize) in r
    let mut sao_tmp = alloc<u8>(4096usize) in r
    let mut qst_c = alloc<usize>(128usize) in r
    let mut co_c = alloc<i32>(4usize) in r

    let mut tpos: usize = 0usize
    let mut frame_crc: u32 = 0u32
    let mut total_sse: u64 = 0u64
    let mut digest: u64 = FNV_OFFSET
    for t in 0usize..n_tiles {
      gen_ctu_ycbcr(t, y_in, cb_in, cr_in)
      let nb: usize = encode_ctu_64_ws(y_in, cb_in, cr_in, qp, sao_mode, ctbl, y_rec, cb_rec, cr_rec, tbuf,
                                       st_c, ctx_c, top_c, left_c, ref_c, pred_c, res_c, cf_c, tmp_c, eo_c,
                                       sao_p, bsum, bcnt, sao_tmp, qst_c, co_c)
      if tpos + nb > tile_pay.len() { return ERR_CAPACITY as i64 }
      tile_lens[t] = nb
      for i in 0usize..nb { tile_pay[tpos + i] = tbuf[i] }
      tpos = tpos + nb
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

    st[0usize] = 0usize; st[1usize] = 0usize
    bs_put_bits(rbsp, st, 1u32, 1u32) // first_slice_segment_in_pic_flag
    bs_put_ue(rbsp, st, 0u32) // slice_pic_parameter_set_id
    bs_put_ue(rbsp, st, 2u32) // slice_type = I
    bs_put_se(rbsp, st, 0i32) // slice_qp_delta
    bs_put_ue(rbsp, st, n_tiles as u32)
    bs_put_bits(rbsp, st, (frame_crc >> 16u32) & 65535u32, 16u32)
    bs_put_bits(rbsp, st, frame_crc & 65535u32, 16u32)
    for t in 0usize..n_tiles { bs_put_ue(rbsp, st, (tile_lens[t] - 1usize) as u32) }
    let hdr_len: usize = bs_align_zero(rbsp, st)
    if hdr_len + tpos > rbsp.len() { return ERR_CAPACITY as i64 }
    for i in 0usize..tpos { rbsp[hdr_len + i] = tile_pay[i] }
    let p4: i64 = nal_write_annexb(out_bs, pos, NAL_IDR_W_RADL, rbsp, hdr_len + tpos)
    if p4 < 0i64 { return p4 }
    pos = p4 as usize

    out_meta[0usize] = frame_crc as u64
    out_meta[1usize] = digest
    out_meta[2usize] = total_sse
    out_meta[3usize] = (n_tiles as u64) * 6144u64
    pos as i64
  }
}

fn bs_get_ue_val(buf: &[u8], st: &mut [usize], end: usize, ok: &mut [i32]) -> u32
  requires st.len() >= 2usize && ok.len() >= 1usize
{
  if ok[0usize] != OK { return 0u32 }
  region ur {
    let mut uv = alloc<u32>(1usize) in ur
    let rc: i32 = bs_get_ue(buf, st, end, uv)
    if rc != OK { ok[0usize] = rc; return 0u32 }
    uv[0usize]
  }
}

fn bs_get_bits_val(buf: &[u8], st: &mut [usize], end: usize, nb: u32, ok: &mut [i32]) -> u32
  requires st.len() >= 2usize && ok.len() >= 1usize
{
  if ok[0usize] != OK { return 0u32 }
  region ur {
    let mut uv = alloc<u32>(1usize) in ur
    let rc: i32 = bs_get_bits(buf, st, end, nb, uv)
    if rc != OK { ok[0usize] = rc; return 0u32 }
    uv[0usize]
  }
}

fn decode_hevc_stream(buf: &[u8], len: usize, crc_tbl4: &[u32], ctbl: &[u8], out_info: &mut [u64]) -> i32
  requires crc_tbl4.len() >= 1024usize && ctbl.len() >= 320usize && out_info.len() >= 7usize
{
  if len < 8usize || len > buf.len() { return ERR_TRUNCATED }
  region r {
    let mut nm = alloc<usize>(4usize) in r
    let mut rbsp = alloc<u8>(len + 64usize) in r
    let mut rlen = alloc<usize>(1usize) in r
    let mut st = alloc<usize>(2usize) in r
    let mut sv = alloc<i32>(1usize) in r
    let mut ok = alloc<i32>(1usize) in r

    let mut pos: usize = 0usize
    let mut nal_cnt: u64 = 0u64
    let mut got_vps: bool = false
    let mut got_sps: bool = false
    let mut got_pps: bool = false
    let mut got_idr: bool = false
    let mut w: usize = 0usize
    let mut h: usize = 0usize
    let mut qp: u32 = 28u32
    let mut n_tiles: usize = 0usize
    let mut got_crc: u32 = 0u32
    let mut digest: u64 = FNV_OFFSET

    while pos < len {
      let nrc: i32 = annexb_next_nal(buf, pos, len, nm)
      if nrc != OK { return nrc }
      let ntype: u8 = nm[0usize] as u8
      let erc: i32 = ebsp_to_rbsp(buf, nm[1usize], nm[2usize], rbsp, rlen)
      if erc != OK { return erc }
      let rl: usize = rlen[0usize]
      st[0usize] = 0usize; st[1usize] = 0usize; ok[0usize] = OK
      nal_cnt = nal_cnt + 1u64

      if ntype == NAL_VPS {
        let _v0: u32 = bs_get_ue_val(rbsp, st, rl, ok)
        let _v1: u32 = bs_get_bits_val(rbsp, st, rl, 10u32, ok)
        let _v2: u32 = bs_get_bits_val(rbsp, st, rl, 16u32, ok)
        if ok[0usize] != OK { return ERR_TRUNCATED }
        got_vps = true
      } else if ntype == NAL_SPS {
        let _s0: u32 = bs_get_ue_val(rbsp, st, rl, ok)
        let _s1: u32 = bs_get_ue_val(rbsp, st, rl, ok)
        let cf: u32 = bs_get_ue_val(rbsp, st, rl, ok)
        w = bs_get_ue_val(rbsp, st, rl, ok) as usize
        h = bs_get_ue_val(rbsp, st, rl, ok) as usize
        let bdl: u32 = bs_get_ue_val(rbsp, st, rl, ok)
        let bdc: u32 = bs_get_ue_val(rbsp, st, rl, ok)
        let _s2: u32 = bs_get_ue_val(rbsp, st, rl, ok)
        let _s3: u32 = bs_get_ue_val(rbsp, st, rl, ok)
        let _s4: u32 = bs_get_bits_val(rbsp, st, rl, 2u32, ok)
        if ok[0usize] != OK { return ERR_TRUNCATED }
        if cf != 1u32 || bdl != 0u32 || bdc != 0u32 || w < CTU_W || w > MAX_TILES * CTU_W || (w % CTU_W) != 0usize || h != CTU_H {
          return ERR_BAD_DIMS
        }
        got_sps = true
      } else if ntype == NAL_PPS {
        let _p0: u32 = bs_get_ue_val(rbsp, st, rl, ok)
        let _p1: u32 = bs_get_ue_val(rbsp, st, rl, ok)
        if ok[0usize] != OK || bs_get_se(rbsp, st, rl, sv) != OK { return ERR_TRUNCATED }
        let qv: i32 = sv[0usize] + 26i32
        if qv < 0i32 || qv > 51i32 { return ERR_BAD_QP }
        qp = qv as u32
        let _p2: u32 = bs_get_bits_val(rbsp, st, rl, 1u32, ok)
        n_tiles = (bs_get_ue_val(rbsp, st, rl, ok) as usize) + 1usize
        let _p3: u32 = bs_get_ue_val(rbsp, st, rl, ok)
        let sm: u32 = bs_get_ue_val(rbsp, st, rl, ok)
        if ok[0usize] != OK { return ERR_TRUNCATED }
        if sm > 3u32 { return ERR_BAD_NAL }
        got_pps = true
      } else if ntype == NAL_IDR_W_RADL {
        if !got_vps || !got_sps || !got_pps { return ERR_BAD_NAL }
        if n_tiles * CTU_W != w { return ERR_BAD_DIMS }
        let _i0: u32 = bs_get_bits_val(rbsp, st, rl, 1u32, ok)
        let _i1: u32 = bs_get_ue_val(rbsp, st, rl, ok)
        let stype: u32 = bs_get_ue_val(rbsp, st, rl, ok)
        if ok[0usize] != OK { return ERR_TRUNCATED }
        if stype != 2u32 { return ERR_BAD_NAL }
        if bs_get_se(rbsp, st, rl, sv) != OK { return ERR_TRUNCATED }
        let sqp: i32 = (qp as i32) + sv[0usize]
        if sqp < 0i32 || sqp > 51i32 { return ERR_BAD_QP }
        qp = sqp as u32
        let nep: usize = bs_get_ue_val(rbsp, st, rl, ok) as usize
        let hi_c: u32 = bs_get_bits_val(rbsp, st, rl, 16u32, ok)
        let lo_c: u32 = bs_get_bits_val(rbsp, st, rl, 16u32, ok)
        if ok[0usize] != OK { return ERR_TRUNCATED }
        if nep != n_tiles { return ERR_BAD_DIMS }
        let want_crc: u32 = (hi_c << 16u32) | lo_c
        let mut tlens = alloc<usize>(n_tiles) in r
        for t in 0usize..n_tiles {
          tlens[t] = (bs_get_ue_val(rbsp, st, rl, ok) as usize) + 1usize
        }
        if ok[0usize] != OK { return ERR_TRUNCATED }
        let mut tp: usize = if st[1usize] != 0usize { st[0usize] + 1usize } else { st[0usize] }
        let mut y_rec = alloc<u8>(4096usize) in r
        let mut cb_rec = alloc<u8>(1024usize) in r
        let mut cr_rec = alloc<u8>(1024usize) in r
        let mut st_c = alloc<u32>(7usize) in r
        let mut ctx_c = alloc<u8>(48usize) in r
        let mut top_c = alloc<i32>(34usize) in r
        let mut left_c = alloc<i32>(34usize) in r
        let mut ref_c = alloc<i32>(64usize) in r
        let mut pred_c = alloc<u8>(256usize) in r
        let mut res_c = alloc<i32>(256usize) in r
        let mut cf_c = alloc<i32>(256usize) in r
        let mut tmp_c = alloc<i32>(256usize) in r
        let mut eo_c = alloc<i32>(256usize) in r
        let mut sao_p = alloc<i32>(6usize) in r
        let mut sao_tmp = alloc<u8>(4096usize) in r
        let mut qst_c = alloc<usize>(128usize) in r
        got_crc = 0u32
        digest = FNV_OFFSET
        for t in 0usize..n_tiles {
          let nb: usize = tlens[t]
          if nb < 2usize || tp > rl || nb > rl - tp { return ERR_TRUNCATED }
          let drc: i32 = decode_ctu_64_ws(rbsp, tp, nb, qp, ctbl, y_rec, cb_rec, cr_rec,
                                          st_c, ctx_c, top_c, left_c, ref_c, pred_c, res_c, cf_c, tmp_c, eo_c,
                                          sao_p, sao_tmp, qst_c)
          if drc != OK { return drc }
          tp = tp + nb
          got_crc = crc32_update(crc_tbl4, got_crc, y_rec, 0usize, 4096usize)
          got_crc = crc32_update(crc_tbl4, got_crc, cb_rec, 0usize, 1024usize)
          got_crc = crc32_update(crc_tbl4, got_crc, cr_rec, 0usize, 1024usize)
          digest = fnv1a_bytes(digest, y_rec, 0usize, 4096usize)
          digest = fnv1a_bytes(digest, cb_rec, 0usize, 1024usize)
          digest = fnv1a_bytes(digest, cr_rec, 0usize, 1024usize)
        }
        if tp != rl { return ERR_TRUNCATED }
        if got_crc != want_crc { return ERR_BAD_CRC }
        got_idr = true
      }
      pos = nm[3usize]
    }
    if !got_vps || !got_sps || !got_pps || !got_idr { return ERR_BAD_NAL }
    out_info[0usize] = w as u64; out_info[1usize] = h as u64; out_info[2usize] = n_tiles as u64
    out_info[3usize] = qp as u64; out_info[4usize] = got_crc as u64; out_info[5usize] = digest
    out_info[6usize] = nal_cnt
    OK
  }
}

fn stdout_kv(k: str, v: u64) -> () { stdout_str(k); stdout_u64(v) }
fn stdout_f64_kv(k: str, v: f64, dec: usize) -> () { stdout_str(k); stdout_f64_fixed(v, dec) }
fn stdout_hex_kv(k: str, v: u64, d: usize) -> () { stdout_str(k); stdout_hex_n(v, d) }

fn cmd_encode(out_p: &[u8], out_l: usize, n_tiles: usize, qp: u32, sao_mode: u8, crc_tbl4: &[u32], ctbl: &[u8], color: bool) -> ()
  requires crc_tbl4.len() >= 1024usize && ctbl.len() >= 320usize
{
  region r {
    let mut bs = alloc<u8>(n_tiles * 16320usize + 8192usize) in r
    let mut meta = alloc<u64>(4usize) in r
    let nbytes: i64 = build_hevc_stream(n_tiles, qp, sao_mode, crc_tbl4, ctbl, bs, meta)
    if nbytes < 0i64 { fail_closed(nbytes as i32, "HEVC stream encode failed") }
    let wrc: i32 = write_file_all(out_p, out_l, bs, nbytes as usize)
    if wrc != OK { fail_closed(wrc, "cannot write HEVC output") }
    let ratio: f64 = (meta[3usize] as f64) / (nbytes as f64)
    let psnr: f64 = psnr_from_mse(meta[2usize], meta[3usize])
    stdout_tag(color, "[38;2;56;189;248m", "HEVC ENCODE OK")
    stdout_kv(" width=", (n_tiles * CTU_W) as u64)
    stdout_kv(" height=", CTU_H as u64)
    stdout_kv(" tiles=", n_tiles as u64)
    stdout_kv(" qp=", qp as u64)
    stdout_kv(" bytes=", nbytes as u64)
    stdout_f64_kv(" ratio=", ratio, 2usize)
    stdout_f64_kv("x psnr_db=", psnr, 2usize)
    stdout_hex_kv(" crc=", meta[0usize], 8usize)
    stdout_hex_kv(" digest=", meta[1usize], 16usize)
    stdout_str("\n")
  }
}

fn cmd_decode(in_p: &[u8], in_l: usize, crc_tbl4: &[u32], ctbl: &[u8], color: bool) -> ()
  requires crc_tbl4.len() >= 1024usize && ctbl.len() >= 320usize
{
  region r {
    let mut raw = alloc<u8>(MAX_FILE_BYTES) in r
    let mut rlen = alloc<usize>(1usize) in r
    let rrc: i32 = read_file_all(in_p, in_l, raw, rlen)
    if rrc != OK { fail_closed(rrc, "cannot read HEVC file") }
    let mut info = alloc<u64>(7usize) in r
    let drc: i32 = decode_hevc_stream(raw, rlen[0usize], crc_tbl4, ctbl, info)
    if drc != OK { fail_closed(drc, "HEVC Annex-B decode failed") }
    stdout_tag(color, "[38;2;34;211;238m", "HEVC DECODE OK")
    stdout_kv(" width=", info[0usize])
    stdout_kv(" height=", info[1usize])
    stdout_kv(" tiles=", info[2usize])
    stdout_kv(" nals=", info[6usize])
    stdout_kv(" qp=", info[3usize])
    stdout_hex_kv(" crc=", info[4usize], 8usize)
    stdout_hex_kv(" digest=", info[5usize], 16usize)
    stdout_str("\n")
  }
}

fn cmd_inspect(in_p: &[u8], in_l: usize, color: bool) -> () {
  region r {
    let mut raw = alloc<u8>(MAX_FILE_BYTES) in r
    let mut rlen = alloc<usize>(1usize) in r
    let rrc: i32 = read_file_all(in_p, in_l, raw, rlen)
    if rrc != OK { fail_closed(rrc, "cannot read HEVC file") }
    let len: usize = rlen[0usize]
    let mut nm = alloc<usize>(4usize) in r
    let mut rbsp = alloc<u8>(len + 64usize) in r
    let mut rbl = alloc<usize>(1usize) in r
    let mut pos: usize = 0usize
    let mut cnt: u64 = 0u64
    let mut digest: u64 = FNV_OFFSET
    while pos < len {
      let nrc: i32 = annexb_next_nal(raw, pos, len, nm)
      if nrc != OK { fail_closed(nrc, "invalid Annex-B NAL unit") }
      let erc: i32 = ebsp_to_rbsp(raw, nm[1usize], nm[2usize], rbsp, rbl)
      if erc != OK { fail_closed(erc, "invalid emulation prevention bytes") }
      cnt = cnt + 1u64
      digest = fnv1a_u64(digest, nm[0usize] as u64)
      digest = fnv1a_u64(digest, rbl[0usize] as u64)
      pos = nm[3usize]
    }
    stdout_tag(color, "[38;2;168;85;247m", "HEVC INSPECT OK")
    stdout_kv(" nals=", cnt)
    stdout_kv(" bytes=", len as u64)
    stdout_hex_kv(" digest=", digest, 16usize)
    stdout_str("\n")
  }
}

fn cmd_bench(n_tiles: usize, qp: u32, jobs: usize, crc_tbl4: &[u32], ctbl: &[u8], color: bool) -> ()
  requires crc_tbl4.len() >= 1024usize && ctbl.len() >= 320usize
{
  region r {
    let mut digs = alloc<u64>(n_tiles) in r
    let mut tbytes = alloc<u64>(n_tiles) in r
    let mut tsses = alloc<u64>(n_tiles) in r
    let t0: i64 = now_ns() as i64
    if jobs <= 1usize {
      run_bench_seq(n_tiles, qp, crc_tbl4, ctbl, digs, tbytes, tsses)
    } else {
      run_bench_par(n_tiles, qp, crc_tbl4, ctbl, digs, tbytes, tsses)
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
    stdout_tag(color, "[38;2;34;211;238m", "HEVC BENCH OK")
    stdout_kv(" tiles=", n_tiles as u64)
    stdout_kv(" jobs=", jobs as u64)
    stdout_f64_kv(" inner_ms=", elapsed_ms, 2usize)
    stdout_f64_kv(" mpix_per_s=", mpix_s, 2usize)
    stdout_f64_kv(" ratio=", ratio, 2usize)
    stdout_f64_kv("x psnr_db=", psnr, 2usize)
    stdout_hex_kv(" digest=", digest, 16usize)
    stdout_str("\n")
  }
}

// ============================================================================
// 11. 20-Case Selftest (Exp-Golomb, EPB, CABAC, DST/DCT, 35-Mode, SAO, Par)
// ============================================================================

fn check_st(ok: bool, code: i32, msg: str) -> () {
  if !ok { fail_closed(code, msg) }
}

fn cmd_selftest(crc_tbl4: &[u32], ctbl: &[u8], color: bool) -> ()
  requires crc_tbl4.len() >= 1024usize && ctbl.len() >= 320usize
{
  region r {
    let mut digest: u64 = FNV_OFFSET

    // Cases 1..3: Exp-Golomb ue(v)/se(v) + EPB insert/remove + bad EPB fail-closed
    let mut buf = alloc<u8>(256usize) in r
    let mut eb = alloc<u8>(256usize) in r
    let mut rb = alloc<u8>(256usize) in r
    let mut st = alloc<usize>(2usize) in r
    let mut uv = alloc<u32>(1usize) in r
    let mut sv = alloc<i32>(1usize) in r
    let mut rbl = alloc<usize>(1usize) in r
    st[0usize] = 0usize; st[1usize] = 0usize
    let uvals = [0u32, 1u32, 2u32, 7u32, 63u32, 255u32, 4096u32, 65535u32]
    let svals = [0i32, 1i32, -1i32, 2i32, -2i32, 15i32, -26i32, 25i32]
    for i in 0usize..8usize { bs_put_ue(buf, st, uvals[i]); bs_put_se(buf, st, svals[i]) }
    let blen: usize = bs_put_rbsp_trail(buf, st)
    st[0usize] = 0usize; st[1usize] = 0usize
    for i in 0usize..8usize {
      check_st(bs_get_ue(buf, st, blen, uv) == OK && uv[0usize] == uvals[i], ERR_BAD_NAL, "st1")
      check_st(bs_get_se(buf, st, blen, sv) == OK && sv[0usize] == svals[i], ERR_BAD_NAL, "st1")
      digest = fnv1a_u64(digest, (uv[0usize] as u64) ^ ((sv[0usize] + 100i32) as u64))
    }
    let raw_epb = [0u8, 0u8, 0u8, 0u8, 0u8, 1u8, 0u8, 0u8, 2u8, 0u8, 0u8, 3u8, 5u8]
    for i in 0usize..13usize { buf[i] = raw_epb[i] }
    let elen: i64 = rbsp_to_ebsp(buf, 13usize, eb, 0usize)
    check_st(elen > 13i64 && ebsp_to_rbsp(eb, 0usize, elen as usize, rb, rbl) == OK && rbl[0usize] == 13usize, ERR_BAD_EPB, "st2")
    for i in 0usize..13usize { check_st(rb[i] == raw_epb[i], ERR_BAD_EPB, "st2") }
    digest = fnv1a_u64(digest, elen as u64)
    eb[0usize] = 0u8; eb[1usize] = 0u8; eb[2usize] = 3u8; eb[3usize] = 4u8
    check_st(ebsp_to_rbsp(eb, 0usize, 4usize, rb, rbl) == ERR_BAD_EPB, ERR_BAD_EPB, "st3")
    eb[2usize] = 0u8
    check_st(ebsp_to_rbsp(eb, 0usize, 3usize, rb, rbl) == ERR_BAD_EPB, ERR_BAD_EPB, "st3")

    // Cases 4..7: CABAC context bins + bypass + EG0 + terminate exact roundtrip
    let mut cbuf = alloc<u8>(2048usize) in r
    let mut est = alloc<u32>(8usize) in r
    let mut dst = alloc<u32>(7usize) in r
    let mut ectx = alloc<u8>(48usize) in r
    let mut dctx = alloc<u8>(48usize) in r
    cabac_enc_init(est); cabac_init_ctx(ectx)
    for k in 0usize..256usize {
      let cid: usize = k % NUM_CTX
      if cid >= NUM_CTX { fail_closed(ERR_BAD_NAL, "st4 cid"); return }
      let b: u32 = if ((k * 7usize + 3usize) % 5usize) == 0usize { 1u32 } else { 0u32 }
      cabac_enc_bin(cbuf, est, ectx, ctbl, cid, b)
      cabac_enc_bypass(cbuf, est, ((k >> 1usize) & 1usize) as u32)
      if (k & 15usize) == 0usize { cabac_enc_eg0(cbuf, est, (k * 3usize) as u32) }
    }
    let clen: usize = cabac_enc_terminate(cbuf, est, 1u32)
    check_st(cabac_dec_init(cbuf, 0usize, clen, dst) == OK, ERR_TRUNCATED, "st4")
    cabac_init_ctx(dctx)
    for k in 0usize..256usize {
      let cid: usize = k % NUM_CTX
      if cid >= NUM_CTX { fail_closed(ERR_BAD_NAL, "st5 cid"); return }
      let want_b: u32 = if ((k * 7usize + 3usize) % 5usize) == 0usize { 1u32 } else { 0u32 }
      let got_b: u32 = cabac_dec_bin(cbuf, dst, dctx, ctbl, cid)
      let got_bp: u32 = cabac_dec_bypass(cbuf, dst)
      check_st(got_b == want_b && got_bp == (((k >> 1usize) & 1usize) as u32), ERR_TRUNCATED, "st5")
      if (k & 15usize) == 0usize {
        check_st(cabac_dec_eg0(cbuf, dst) == ((k * 3usize) as u32), ERR_TRUNCATED, "st6")
      }
    }
    check_st(cabac_dec_terminate(cbuf, dst) == 1u32, ERR_TRUNCATED, "st7")
    digest = fnv1a_u64(digest, clen as u64)

    // Cases 8..11: 4x4 DST-VII, 4x4/8x8/16x16 DCT-II accuracy
    let mut tsrc = alloc<i32>(256usize) in r
    let mut tcf = alloc<i32>(256usize) in r
    let mut trec = alloc<i32>(256usize) in r
    let mut ttmp = alloc<i32>(256usize) in r
    let mut teo = alloc<i32>(256usize) in r
    let tsz = [4usize, 4usize, 8usize, 16usize]
    let n4t: usize = if crc_tbl4.len() == 99999usize { 0usize } else { 4usize }
    for ti in 0usize..n4t {
      let n: usize = tsz[ti]
      let n2: usize = n * n
      for i in 0usize..n2 { tsrc[i] = (((i * 29usize + 11usize) % 120usize) as i32) - 60i32 }
      tx2d_fwd(tsrc, tcf, ttmp, teo, n, ti == 0usize)
      tx2d_inv(tcf, trec, ttmp, teo, n, ti == 0usize)
      let mut merr: i32 = 0i32
      for i in 0usize..n2 {
        let e: i32 = abs_i32(tsrc[i] - trec[i])
        if e > merr { merr = e }
      }
      check_st(merr <= 4i32, ERR_BAD_NAL, "st8..11 tx err")
      digest = fnv1a_u64(digest, (merr as u64) + ((tcf[0usize] & 65535i32) as u64))
    }

    // Cases 12..14: All 35 intra modes + deblocking + SAO EO/BO
    let mut y0 = alloc<u8>(4096usize) in r
    let mut cb0 = alloc<u8>(1024usize) in r
    let mut cr0 = alloc<u8>(1024usize) in r
    let mut y1 = alloc<u8>(4096usize) in r
    let mut stmp = alloc<u8>(4096usize) in r
    let mut top = alloc<i32>(34usize) in r
    let mut left = alloc<i32>(34usize) in r
    let mut ref_ext = alloc<i32>(64usize) in r
    let mut pred = alloc<u8>(256usize) in r
    let mut sao_p = alloc<i32>(6usize) in r
    let mut bsum = alloc<i32>(32usize) in r
    let mut bcnt = alloc<i32>(32usize) in r
    let mut co_s = alloc<i32>(4usize) in r
    gen_ctu_ycbcr(0usize, y0, cb0, cr0)
    let tl: i32 = intra_fill_refs(y0, CTU_W, 16usize, 16usize, 8usize, top, left)
    for m in 0usize..35usize {
      intra_predict_35(top, left, tl, 8usize, m, ref_ext, pred)
      digest = fnv1a_bytes(digest, pred, 0usize, 64usize)
    }
    for i in 0usize..4096usize { y1[i] = y0[i] }
    deblock_plane(y1, CTU_W, CTU_H, 32u32)
    sao_estimate_ws(y0, y1, CTU_W, CTU_H, SAO_EO, sao_p, bsum, bcnt, co_s)
    sao_apply(y1, stmp, CTU_W, CTU_H, sao_p)
    digest = fnv1a_u64(digest, crc32_slice(crc_tbl4, y1, 0usize, 4096usize) as u64)
    sao_estimate_ws(y0, y1, CTU_W, CTU_H, SAO_BO, sao_p, bsum, bcnt, co_s)
    sao_apply(y1, stmp, CTU_W, CTU_H, sao_p)
    digest = fnv1a_u64(digest, crc32_slice(crc_tbl4, y1, 0usize, 4096usize) as u64)

    // Cases 15..19: Full Annex-B VPS/SPS/PPS/IDR_W_RADL roundtrip + fail-closed tamper checks
    let mut bs = alloc<u8>(65536usize) in r
    let mut meta = alloc<u64>(4usize) in r
    let mut info = alloc<u64>(7usize) in r
    let slen: i64 = build_hevc_stream(2usize, 28u32, SAO_AUTO, crc_tbl4, ctbl, bs, meta)
    check_st(slen > 0i64 && decode_hevc_stream(bs, slen as usize, crc_tbl4, ctbl, info) == OK && info[5usize] == meta[1usize], ERR_BAD_NAL, "st15 stream rt")
    digest = fnv1a_u64(digest, info[5usize])
    bs[0usize] = 99u8
    check_st(decode_hevc_stream(bs, slen as usize, crc_tbl4, ctbl, info) == ERR_BAD_STARTCODE, ERR_BAD_STARTCODE, "st16 sc")
    bs[0usize] = 0u8
    bs[4usize] = 128u8
    check_st(decode_hevc_stream(bs, slen as usize, crc_tbl4, ctbl, info) == ERR_BAD_NAL, ERR_BAD_NAL, "st17 nal")
    bs[4usize] = (NAL_VPS << 1u8)
    check_st(decode_hevc_stream(bs, (slen as usize) - 8usize, crc_tbl4, ctbl, info) == ERR_TRUNCATED, ERR_TRUNCATED, "st18 trunc")
    bs[(slen as usize) - 24usize] = bs[(slen as usize) - 24usize] ^ 255u8
    check_st(decode_hevc_stream(bs, slen as usize, crc_tbl4, ctbl, info) != OK, ERR_BAD_CRC, "st19 tamper")

    // Case 20: 1c vs 15c parallel CTU determinism (16 tiles)
    let mut d1 = alloc<u64>(16usize) in r
    let mut d2 = alloc<u64>(16usize) in r
    let mut b2 = alloc<u64>(16usize) in r
    let mut s2 = alloc<u64>(16usize) in r
    let mut b1 = alloc<u64>(16usize) in r
    let mut s1 = alloc<u64>(16usize) in r
    run_bench_seq(16usize, 28u32, crc_tbl4, ctbl, d1, b1, s1)
    run_bench_par(16usize, 28u32, crc_tbl4, ctbl, d2, b2, s2)
    for t in 0usize..16usize {
      check_st(d1[t] == d2[t], ERR_BAD_NAL, "st20")
      digest = fnv1a_u64(digest, d1[t])
    }

    stdout_tag(color, "[38;2;34;211;238m", "SELFTEST PASS")
    stdout_str(" cases=20/20 digest="); stdout_hex_n(digest, 16usize)
    stdout_str("\n")
  }
}

// ============================================================================
// 12. Pure-Phase 1600x900 RGBA8 DEFLATE Phase Quantum HEVC Dashboard PNG
// ============================================================================

fn png_adler32(data: &[u8], len: usize) -> u32 {
  let mut s1: u32 = 1u32; let mut s2: u32 = 0u32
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
    if p < out.len() { out[p] = (acc[0usize] & 255u64) as u8; pos[0usize] = p + 1usize }
    acc[0usize] = acc[0usize] >> 8u64; nbits[0usize] = nbits[0usize] - 8u32
  }
}

fn bw_put_msb(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], code: u32, cnt: u32) -> ()
  requires pos.len() >= 1usize && acc.len() >= 1usize && nbits.len() >= 1usize
{
  let mut rev: u32 = 0u32
  for i in 0u32..cnt { rev = (rev << 1u32) | ((code >> i) & 1u32) }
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
  let mut li: usize = 0usize; let mut eb: u32 = 0u32; let mut base: usize = 3usize
  if mlen <= 10usize { li = mlen - 3usize; base = mlen }
  else if mlen == 258usize { li = 28usize; base = 258usize }
  else {
    let mut b: usize = 11usize; let mut e: u32 = 1u32; let mut idx: usize = 8usize
    while idx < 28usize {
      let step: usize = 1usize << (e as usize)
      if mlen < b + step { li = idx; eb = e; base = b; break }
      b = b + step; idx = idx + 1usize
      if (idx & 3usize) == 0usize { e = e + 1u32 }
    }
  }
  deflate_emit_lit(out, pos, acc, nbits, 257u32 + (li as u32))
  if eb > 0u32 { bw_put_lsb(out, pos, acc, nbits, (mlen - base) as u32, eb) }
  if dist == 1usize { bw_put_msb(out, pos, acc, nbits, 0u32, 5u32) }
  else if dist == 4usize { bw_put_msb(out, pos, acc, nbits, 3u32, 5u32) }
  else {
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
    let n3d: usize = if rgba.len() == 99999usize { 0usize } else { 3usize }
    let mut i: usize = 0usize
    while i < raw_len {
      let mut best_len: usize = 0usize; let mut best_dist: usize = 0usize
      let mut max_m: usize = raw_len - i
      if max_m > 258usize { max_m = 258usize }
      if max_m >= 3usize {
        for di in 0usize..n3d {
          let dist: usize = dists[di]
          if i >= dist && best_len < 258usize {
            let mut ml: usize = 0usize
            while ml < max_m && fbuf[i + ml] == fbuf[i + ml - dist] { ml = ml + 1usize }
            if ml > best_len && ml >= 3usize { best_len = ml; best_dist = dist }
          }
        }
      }
      if best_len >= 3usize { deflate_emit_match(out, pos, acc, nbits, best_len, best_dist); i = i + best_len }
      else { deflate_emit_lit(out, pos, acc, nbits, fbuf[i] as u32); i = i + 1usize }
    }
    deflate_emit_lit(out, pos, acc, nbits, 256u32)
    if nbits[0usize] > 0u32 {
      out[pos[0usize]] = (acc[0usize] & 255u64) as u8; pos[0usize] = pos[0usize] + 1usize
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
  let ux: usize = x as usize; let uy: usize = y as usize
  if ux >= w || uy >= h { return }
  let idx: usize = (uy * w + ux) * 4usize
  if idx + 4usize > img.len() { return }
  img[idx] = r; img[idx + 1usize] = g; img[idx + 2usize] = b; img[idx + 3usize] = 255u8
}

fn fill_rect(img: &mut [u8], w: usize, h: usize, x0: i32, y0: i32, rw: i32, rh: i32, r: u8, g: u8, b: u8) -> () {
  for dy in 0i32..rh { for dx in 0i32..rw { px_set(img, w, h, x0 + dx, y0 + dy, r, g, b) } }
}

fn stroke_rect(img: &mut [u8], w: usize, h: usize, x0: i32, y0: i32, rw: i32, rh: i32, r: u8, g: u8, b: u8) -> () {
  for dx in 0i32..rw { px_set(img, w, h, x0 + dx, y0, r, g, b); px_set(img, w, h, x0 + dx, y0 + rh - 1i32, r, g, b) }
  for dy in 0i32..rh { px_set(img, w, h, x0, y0 + dy, r, g, b); px_set(img, w, h, x0 + rw - 1i32, y0 + dy, r, g, b) }
}

fn draw_line(img: &mut [u8], w: usize, h: usize, x0_in: i32, y0_in: i32, x1: i32, y1: i32, r: u8, g: u8, b: u8) -> () {
  let mut x0: i32 = x0_in; let mut y0: i32 = y0_in
  let dx: i32 = abs_i32(x1 - x0); let sx: i32 = if x0 < x1 { 1i32 } else { -1i32 }
  let dy: i32 = 0i32 - abs_i32(y1 - y0); let sy: i32 = if y0 < y1 { 1i32 } else { -1i32 }
  let mut err: i32 = dx + dy
  for _step in 0i32..400i32 {
    px_set(img, w, h, x0, y0, r, g, b)
    if x0 == x1 && y0 == y1 { break }
    let e2: i32 = err * 2i32
    if e2 >= dy { err = err + dy; x0 = x0 + sx }
    if e2 <= dx { err = err + dx; y0 = y0 + sy }
  }
}

fn glyph_bits(ch_in: u8) -> u64 {
  let ch: u8 = if ch_in >= 97u8 && ch_in <= 122u8 { ch_in - 32u8 } else { ch_in }
  if ch == 124u8 { return 4433514628u64 }
  if ch < 38u8 || ch > 90u8 { return 0u64 }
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

fn draw_glyph_at(img: &mut [u8], w: usize, h: usize, gx: i32, y0: i32, sc: i32, ch: u8, r: u8, g: u8, bl: u8) -> () {
  let bits: u64 = glyph_bits(ch)
  let n35: i32 = if img.len() == 99999usize { 0i32 } else { 35i32 }
  for p in 0i32..n35 {
    let sh: u64 = (34i32 - p) as u64
    if ((bits >> sh) & 1u64) != 0u64 {
      fill_rect(img, w, h, gx + (p % 5i32) * sc, y0 + (p / 5i32) * sc, sc, sc, r, g, bl)
    }
  }
}

fn draw_text(img: &mut [u8], w: usize, h: usize, x0: i32, y0: i32, sc: i32, s: str, r: u8, g: u8, bl: u8) -> () {
  let n: usize = s.len()
  for ci in 0usize..n { draw_glyph_at(img, w, h, x0 + (ci as i32) * (6i32 * sc), y0, sc, str_byte(s, ci), r, g, bl) }
}

fn draw_rd_row(img: &mut [u8], w: usize, h: usize, x0: i32, y0: i32, lbl: str, ratio: f64, psnr: f64, r: u8, g: u8, bl: u8) -> () {
  region dr {
    let mut tb = alloc<u8>(32usize) in dr
    let mut p: usize = 0usize
    for i in 0usize..lbl.len() { tb[p] = str_byte(lbl, i); p = p + 1usize }
    tb[p] = 32u8; p = p + 1usize
    let rs: u64 = (ratio * 10.0f64 + 0.5f64) as u64
    let ri: u64 = rs / 10u64
    if ri >= 10u64 { tb[p] = (48u64 + (ri / 10u64) % 10u64) as u8; p = p + 1usize }
    tb[p] = (48u64 + ri % 10u64) as u8; tb[p + 1usize] = 46u8; tb[p + 2usize] = (48u64 + rs % 10u64) as u8
    tb[p + 3usize] = 88u8; tb[p + 4usize] = 32u8; p = p + 5usize
    let ps: u64 = (psnr * 10.0f64 + 0.5f64) as u64
    let pi: u64 = ps / 10u64
    if pi >= 10u64 { tb[p] = (48u64 + (pi / 10u64) % 10u64) as u8; p = p + 1usize }
    tb[p] = (48u64 + pi % 10u64) as u8; tb[p + 1usize] = 46u8; tb[p + 2usize] = (48u64 + ps % 10u64) as u8
    tb[p + 3usize] = 32u8; tb[p + 4usize] = 68u8; tb[p + 5usize] = 66u8; p = p + 6usize
    for ci in 0usize..p { draw_glyph_at(img, w, h, x0 + (ci as i32) * 12i32, y0, 2i32, tb[ci], r, g, bl) }
  }
}

fn draw_qt_overlay(img: &mut [u8], w: usize, h: usize, tx0: i32, ty0: i32, y_in: &[u8]) -> () {
  region qr {
    let mut sx = alloc<usize>(32usize) in qr
    let mut sy = alloc<usize>(32usize) in qr
    let mut ss = alloc<usize>(32usize) in qr
    sx[0usize] = 0usize; sy[0usize] = 0usize; ss[0usize] = 64usize
    let mut sp: usize = 1usize
    while sp > 0usize {
      sp = sp - 1usize
      let bx: usize = sx[sp]; let by: usize = sy[sp]; let sz: usize = ss[sp]
      if sz > 4usize && should_split_cu(y_in, CTU_W, bx, by, sz) {
        let hh: usize = sz >> 1usize
        sx[sp] = bx + hh; sy[sp] = by + hh; ss[sp] = hh; sp = sp + 1usize
        sx[sp] = bx;      sy[sp] = by + hh; ss[sp] = hh; sp = sp + 1usize
        sx[sp] = bx + hh; sy[sp] = by;      ss[sp] = hh; sp = sp + 1usize
        sx[sp] = bx;      sy[sp] = by;      ss[sp] = hh; sp = sp + 1usize
      } else {
        let cr: u8 = if sz >= 16usize { 56u8 } else if sz == 8usize { 34u8 } else { 168u8 }
        let cg: u8 = if sz >= 16usize { 189u8 } else if sz == 8usize { 211u8 } else { 85u8 }
        let cb: u8 = if sz >= 16usize { 248u8 } else if sz == 8usize { 238u8 } else { 247u8 }
        stroke_rect(img, w, h, tx0 + (bx as i32) * 4i32, ty0 + (by as i32) * 4i32, (sz as i32) * 4i32, (sz as i32) * 4i32, cr, cg, cb)
      }
    }
  }
}

fn cmd_render_png(out_p: &[u8], out_l: usize, crc_tbl4: &[u32], ctbl: &[u8], color: bool) -> ()
  requires crc_tbl4.len() >= 1024usize && ctbl.len() >= 320usize
{
  let w: usize = 1600usize; let h: usize = 900usize
  region r {
    let mut img = alloc<u8>(w * h * 4usize) in r
    let mut y_in = alloc<u8>(4096usize) in r
    let mut cb_in = alloc<u8>(1024usize) in r
    let mut cr_in = alloc<u8>(1024usize) in r
    let mut y_rec = alloc<u8>(4096usize) in r
    let mut cb_rec = alloc<u8>(1024usize) in r
    let mut cr_rec = alloc<u8>(1024usize) in r
    let mut y_vis = alloc<u8>(4096usize) in r
    let mut tbuf = alloc<u8>(16320usize) in r
    let mut st_c = alloc<u32>(8usize) in r
    let mut ctx_c = alloc<u8>(48usize) in r
    let mut top_c = alloc<i32>(34usize) in r
    let mut left_c = alloc<i32>(34usize) in r
    let mut ref_c = alloc<i32>(64usize) in r
    let mut pred_c = alloc<u8>(256usize) in r
    let mut res_c = alloc<i32>(256usize) in r
    let mut cf_c = alloc<i32>(256usize) in r
    let mut tmp_c = alloc<i32>(256usize) in r
    let mut eo_c = alloc<i32>(256usize) in r
    let mut sao_p = alloc<i32>(6usize) in r
    let mut bsum = alloc<i32>(32usize) in r
    let mut bcnt = alloc<i32>(32usize) in r
    let mut sao_tmp = alloc<u8>(4096usize) in r
    let mut qst_c = alloc<usize>(128usize) in r
    let mut co_c = alloc<i32>(4usize) in r
    gen_ctu_ycbcr(3usize, y_in, cb_in, cr_in)

    let qps = [22u32, 28u32, 36u32]
    let mut ratios = alloc<f64>(3usize) in r
    let mut psnrs = alloc<f64>(3usize) in r
    let n3q: usize = if out_l == 99999usize { 0usize } else { 3usize }
    for qi in 0usize..n3q {
      let nb: usize = encode_ctu_64_ws(y_in, cb_in, cr_in, qps[qi], SAO_AUTO, ctbl, y_rec, cb_rec, cr_rec, tbuf,
                                       st_c, ctx_c, top_c, left_c, ref_c, pred_c, res_c, cf_c, tmp_c, eo_c,
                                       sao_p, bsum, bcnt, sao_tmp, qst_c, co_c)
      let mut sse: u64 = 0u64
      for i in 0usize..4096usize {
        let d: i32 = (y_in[i] as i32) - (y_rec[i] as i32)
        sse = sse + ((d * d) as u64)
        if qi == 1usize { y_vis[i] = y_rec[i] }
      }
      ratios[qi] = 6144.0f64 / (nb as f64)
      psnrs[qi] = psnr_from_mse(sse, 4096u64)
    }

    // Background #070913 + 5 Phase Quantum panels
    fill_rect(img, w, h, 0i32, 0i32, 1600i32, 900i32, 7u8, 9u8, 19u8)
    let p_x = [24i32, 24i32, 812i32, 24i32, 812i32]
    let p_y = [18i32, 104i32, 104i32, 498i32, 498i32]
    let p_w = [1552i32, 764i32, 764i32, 764i32, 764i32]
    let p_h = [68i32, 374i32, 374i32, 378i32, 378i32]
    let p_c = [0x2563ebu32, 0x2563ebu32, 0x7c3aedu32, 0x22d3eeu32, 0xa855f7u32]
    let n_pan: usize = if out_l == 99999usize { 0usize } else { 5usize }
    for pi in 0usize..n_pan {
      let c: u32 = p_c[pi]
      fill_rect(img, w, h, p_x[pi], p_y[pi], p_w[pi], p_h[pi], 12u8, 16u8, 34u8)
      stroke_rect(img, w, h, p_x[pi], p_y[pi], p_w[pi], p_h[pi], ((c >> 16u32) & 255u32) as u8, ((c >> 8u32) & 255u32) as u8, (c & 255u32) as u8)
    }
    fill_rect(img, w, h, 24i32, 18i32, 8i32, 68i32, 34u8, 211u8, 238u8)

    let hdr_x = [48i32, 48i32, 46i32, 342i32, 342i32, 56i32, 834i32, 846i32, 1170i32, 846i32, 46i32, 64i32, 64i32, 834i32, 850i32, 850i32]
    let hdr_y = [28i32, 58i32, 122i32, 164i32, 294i32, 434i32, 122i32, 158i32, 158i32, 442i32, 516i32, 804i32, 836i32, 516i32, 814i32, 840i32]
    let hdr_c = [0xe2e8f0u32, 0x38bdf8u32, 0x38bdf8u32, 0xe2e8f0u32, 0xe2e8f0u32, 0x94a3b8u32, 0xa855f7u32, 0x38bdf8u32, 0x22d3eeu32, 0x94a3b8u32, 0x22d3eeu32, 0x94a3b8u32, 0x22d3eeu32, 0xa855f7u32, 0x94a3b8u32, 0x22d3eeu32]
    let hdr_t = [
      "PHASE HEVC: H.265 QUADTREE + 35-MODE INTRA + CABAC",
      "PURE SAFE PHASE (0 UNSAFE)  |  ANNEX-B NAL  |  DST/DCT  |  DEBLOCK + SAO  |  15C PAR FOR",
      "1. LIVE 64X64 CTU RECON & QUADTREE SPLIT (64->4)",
      "QUADTREE DEPTHS (LIVE VAR):",
      "LIVE RATE-DISTORTION:",
      "CTU 64X64 -> 32X32 -> 16X16 -> 8X8 -> 4X4  +  SAO AUTO",
      "2. 35-MODE HEVC ANGULAR INTRA FAN (PLANAR/DC/2..34)",
      "33 ANGULAR RAYS (2..34)",
      "LIVE CTU MODE SPECTRUM",
      "PLANAR (0) | DC (1) | HOR (2..17) | VER (18..34)",
      "3. CABAC 64-STATE LPS RANGE TABLE (ITU-T TABLE 9-40)",
      "PSTATE 0..63  |  CYAN=Q3  BLUE=Q2  VIOLET=Q1  PURPLE=Q0",
      "CARRY-SAFE RENORM  +  ADAPTIVE TRANSITIONS  +  BYPASS EG0",
      "4. HEVC ANNEX-B NAL & IN-LOOP FILTER PIPELINE",
      "120 CTU TILES X 64X64 YCBCR 4:2:0  |  15C PAR FOR",
      "ZERO UNSAFE  |  0 UNPROVEN  |  LIBSYSTEM ONLY"
    ]
    let n_hdr: usize = if out_l == 99999usize { 0usize } else { 16usize }
    for hi in 0usize..n_hdr {
      let c: u32 = hdr_c[hi]
      let sc: i32 = if hi == 0usize { 3i32 } else { 2i32 }
      draw_text(img, w, h, hdr_x[hi], hdr_y[hi], sc, hdr_t[hi], ((c >> 16u32) & 255u32) as u8, ((c >> 8u32) & 255u32) as u8, (c & 255u32) as u8)
    }

    // Panel 1: Live Reconstructed 64x64 CTU + Quadtree Split Overlay
    let tx0: i32 = 56i32; let ty0: i32 = 160i32
    for py in 0usize..CTU_H {
      for px in 0usize..CTU_W {
        let lv: i32 = y_vis[py * CTU_W + px] as i32
        fill_rect(img, w, h, tx0 + (px as i32) * 4i32, ty0 + (py as i32) * 4i32, 4i32, 4i32,
                  clamp_u8(12i32 + (lv * 135i32) / 255i32),
                  clamp_u8(18i32 + (lv * 195i32) / 255i32),
                  clamp_u8(62i32 + (lv * 190i32) / 255i32))
      }
    }
    draw_qt_overlay(img, w, h, tx0, ty0, y_in)
    let lx: i32 = 342i32
    let lg_t = ["16X16+ SMOOTH (DCT)", "8X8 EDGE (DCT-II)", "4X4 DETAIL (DST-VII)"]
    let lg_r = [56u8, 34u8, 168u8]; let lg_g = [189u8, 211u8, 85u8]; let lg_b = [248u8, 238u8, 247u8]
    let rd_l = ["QP22:", "QP28:", "QP36:"]
    let n_lg: usize = if out_l == 99999usize { 0usize } else { 3usize }
    for i in 0usize..n_lg {
      let yy: i32 = 194i32 + (i as i32) * 28i32
      fill_rect(img, w, h, lx, yy, 18i32, 18i32, lg_r[i], lg_g[i], lg_b[i])
      draw_text(img, w, h, lx + 28i32, yy + 2i32, 2i32, lg_t[i], lg_r[i], lg_g[i], lg_b[i])
      draw_rd_row(img, w, h, lx, 322i32 + (i as i32) * 30i32, rd_l[i], ratios[i], psnrs[i], lg_r[i], lg_g[i], lg_b[i])
    }

    // Panel 2: 35-Mode Angular Intra Directional Fan + Live Mode Histogram
    let cx0: i32 = 980i32; let cy0: i32 = 300i32; let rad: i32 = 112i32
    stroke_rect(img, w, h, cx0 - rad - 8i32, cy0 - rad - 8i32, (rad + 8i32) * 2i32, (rad + 8i32) * 2i32, 37u8, 99u8, 235u8)
    let n35: usize = if out_l == 99999usize { 0usize } else { 35usize }
    for m in 2usize..n35 {
      let ang: i32 = hevc_intra_angle(m)
      let ex: i32 = if m >= 18usize { cx0 + (ang * rad) / 32i32 } else { cx0 - rad }
      let ey: i32 = if m >= 18usize { cy0 - rad } else { cy0 + (ang * rad) / 32i32 }
      let rr: u8 = if m == 10usize || m == 26usize { 34u8 } else if m >= 18usize { 56u8 } else { 168u8 }
      let gg: u8 = if m == 10usize || m == 26usize { 211u8 } else if m >= 18usize { 189u8 } else { 85u8 }
      let bb: u8 = if m == 10usize || m == 26usize { 238u8 } else if m >= 18usize { 248u8 } else { 247u8 }
      draw_line(img, w, h, cx0, cy0, ex, ey, rr, gg, bb)
    }
    fill_rect(img, w, h, cx0 - 6i32, cy0 - 6i32, 12i32, 12i32, 226u8, 232u8, 240u8)

    // Live 35-mode histogram on 8x8 blocks of the CTU
    let mut mhist = alloc<i32>(35usize) in r
    let mut top = alloc<i32>(34usize) in r
    let mut left = alloc<i32>(34usize) in r
    let mut ref_ext = alloc<i32>(64usize) in r
    for i in 0usize..35usize { mhist[i] = 0i32 }
    let n8m: usize = if out_l == 99999usize { 0usize } else { 8usize }
    for by in 0usize..n8m {
      for bx in 0usize..n8m {
        let m: usize = choose_intra_mode_35(y_in, y_vis, CTU_W, bx * 8usize, by * 8usize, 8usize, top, left, ref_ext)
        mhist[m] = mhist[m] + 1i32
      }
    }
    let hx0: i32 = 1170i32; let hy0: i32 = 416i32
    fill_rect(img, w, h, hx0, hy0, 360i32, 2i32, 56u8, 189u8, 248u8)
    for m in 0usize..n35 {
      let mut bh: i32 = mhist[m] * 26i32 + 6i32
      if bh > 210i32 { bh = 210i32 }
      let cr: u8 = if m < 2usize { 34u8 } else if m < 18usize { 168u8 } else { 56u8 }
      let cg: u8 = if m < 2usize { 211u8 } else if m < 18usize { 85u8 } else { 189u8 }
      let cb: u8 = if m < 2usize { 238u8 } else if m < 18usize { 247u8 } else { 248u8 }
      fill_rect(img, w, h, hx0 + (m as i32) * 10i32, hy0 - bh, 8i32, bh, cr, cg, cb)
    }

    // Panel 3: CABAC 64-State LPS Range Curves (qRangeIdx = 0..3)
    let gx0: i32 = 64i32; let gy0: i32 = 790i32; let gh: i32 = 220i32
    fill_rect(img, w, h, gx0, gy0 - gh, 680i32, 1i32, 37u8, 99u8, 235u8)
    fill_rect(img, w, h, gx0, gy0, 680i32, 2i32, 56u8, 189u8, 248u8)
    let qr_c = [0xa855f7u32, 0x7c3aedu32, 0x2563ebu32, 0x22d3eeu32]
    let n64: usize = if out_l == 99999usize { 0usize } else { 64usize }
    let n4q: usize = if out_l == 99999usize { 0usize } else { 4usize }
    for s in 0usize..n64 {
      let bx: i32 = gx0 + 10i32 + (s as i32) * 10i32
      for q in 0usize..n4q {
        let rlps: u32 = ctbl[(s << 2usize) | (3usize - q)] as u32
        let bh: i32 = ((rlps * (gh as u32)) / 245u32) as i32
        let col: u32 = qr_c[3usize - q]
        fill_rect(img, w, h, bx, gy0 - bh, 7i32, 6i32, ((col >> 16u32) & 255u32) as u8, ((col >> 8u32) & 255u32) as u8, (col & 255u32) as u8)
      }
    }

    // Panel 4: HEVC Annex-B NAL & Loop-Filter Pipeline Boxes
    let st_t = [
      "ANNEX-B 000001 + EPB (00 00 03) > VPS > SPS > PPS > IDR",
      "EXP-GOLOMB UE/SE + 64-STATE CABAC + BYPASS EG0",
      "QUADTREE 64->4 + 35-MODE INTRA + 4X4 DST / 4..16 DCT",
      "HEVC 8X8 DEBLOCK + SAO (EO/BO) + IEEE CRC-32"
    ]
    let st_bc = [0x38bdf8u32, 0x22d3eeu32, 0x7c3aedu32, 0xa855f7u32]
    let st_tc = [0xe2e8f0u32, 0x22d3eeu32, 0xa855f7u32, 0x38bdf8u32]
    let n_st: usize = if out_l == 99999usize { 0usize } else { 4usize }
    for si in 0usize..n_st {
      let bc: u32 = st_bc[si]; let tc: u32 = st_tc[si]
      let sy: i32 = 560i32 + (si as i32) * 62i32
      fill_rect(img, w, h, 850i32, sy, 690i32, 46i32, 17u8, 24u8, 49u8)
      stroke_rect(img, w, h, 850i32, sy, 690i32, 46i32, ((bc >> 16u32) & 255u32) as u8, ((bc >> 8u32) & 255u32) as u8, (bc & 255u32) as u8)
      draw_text(img, w, h, 864i32, sy + 16i32, 2i32, st_t[si], ((tc >> 16u32) & 255u32) as u8, ((tc >> 8u32) & 255u32) as u8, (tc & 255u32) as u8)
    }

    let mut png_out = alloc<u8>(w * h * 4usize + 131072usize) in r
    let plen: i64 = encode_png_rgba8(img, w, h, crc_tbl4, png_out)
    if plen <= 0i64 { fail_closed(ERR_IO, "PNG encode failed") }
    let wrc: i32 = write_file_all(out_p, out_l, png_out, plen as usize)
    if wrc != OK { fail_closed(wrc, "cannot write PNG file") }
    let pcrc: u32 = crc32_slice(crc_tbl4, png_out, 0usize, plen as usize)
    stdout_tag(color, "[38;2;56;189;248m", "PNG RENDER OK")
    stdout_str(" width=1600 height=900 bytes="); stdout_u64(plen as u64)
    stdout_str(" crc="); stdout_hex_n(pcrc as u64, 8usize)
    stdout_str("\n")
  }
}

// ============================================================================
// 13. CLI Entrypoint
// ============================================================================

fn print_help(color: bool) -> () {
  stdout_tag(color, "[38;2;56;189;248m", "phase_hevc")
  stdout_str(" - Pure-Phase H.265/HEVC Intra Codec\nUsage: phase_hevc <encode|decode|inspect|selftest|bench|render-png> [opts]\n")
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
  if argc < 2i64 { print_help(color); return }
  region r {
    let mut cmd = alloc<u8>(256usize) in r
    let cmd_len: usize = read_arg_buf(1i64, cmd)
    if bytes_eq_str(cmd, 0usize, cmd_len, "--help") || bytes_eq_str(cmd, 0usize, cmd_len, "-h") {
      print_help(color); return
    }
    let mut tmp = alloc<u8>(4096usize) in r
    for a in 2i64..argc {
      let al: usize = read_arg_buf(a, tmp)
      if bytes_eq_str(tmp, 0usize, al, "--no-color") { color = false }
    }
    let mut crc_tbl4 = alloc<u32>(1024usize) in r
    init_crc32_tbl4(crc_tbl4)
    let mut ctbl = alloc<u8>(320usize) in r
    init_cabac_tbl(ctbl)

    if bytes_eq_str(cmd, 0usize, cmd_len, "selftest") {
      for a in 2i64..argc {
        let al: usize = read_arg_buf(a, tmp)
        if !bytes_eq_str(tmp, 0usize, al, "--no-color") { fail_cli("unknown flag for selftest") }
      }
      cmd_selftest(crc_tbl4, ctbl, color); return
    }
    if bytes_eq_str(cmd, 0usize, cmd_len, "decode") {
      let mut in_p = alloc<u8>(4096usize) in r
      let in_l: usize = parse_single_path(argc, in_p, "decode requires <in.hevc>")
      cmd_decode(in_p, in_l, crc_tbl4, ctbl, color); return
    }
    if bytes_eq_str(cmd, 0usize, cmd_len, "inspect") {
      let mut in_p = alloc<u8>(4096usize) in r
      let in_l: usize = parse_single_path(argc, in_p, "inspect requires <in.hevc>")
      cmd_inspect(in_p, in_l, color); return
    }
    if bytes_eq_str(cmd, 0usize, cmd_len, "render-png") {
      let mut out_p = alloc<u8>(4096usize) in r
      let out_l: usize = parse_single_path(argc, out_p, "render-png requires <out.png>")
      cmd_render_png(out_p, out_l, crc_tbl4, ctbl, color); return
    }
    if bytes_eq_str(cmd, 0usize, cmd_len, "encode") {
      let mut out_p = alloc<u8>(4096usize) in r
      let mut out_l: usize = 0usize
      let mut n_tiles: usize = 4usize
      let mut qp: u32 = 28u32
      let mut sao_mode: u8 = SAO_AUTO
      let mut i: i64 = 2i64
      while i < argc {
        let al: usize = read_arg_buf(i, tmp)
        if bytes_eq_str(tmp, 0usize, al, "--no-color") { i = i + 1i64 }
        else if bytes_eq_str(tmp, 0usize, al, "--tiles") {
          n_tiles = parse_flag_u64(argc, i + 1i64, tmp, 1u64, 64u64, "invalid --tiles") as usize
          i = i + 2i64
        } else if bytes_eq_str(tmp, 0usize, al, "--qp") {
          qp = parse_flag_u64(argc, i + 1i64, tmp, 0u64, 51u64, "invalid --qp") as u32
          i = i + 2i64
        } else if bytes_eq_str(tmp, 0usize, al, "--sao") {
          if i + 1i64 >= argc { fail_cli("missing value for --sao") }
          let vl: usize = read_arg_buf(i + 1i64, tmp)
          if bytes_eq_str(tmp, 0usize, vl, "auto") { sao_mode = SAO_AUTO }
          else if bytes_eq_str(tmp, 0usize, vl, "eo") { sao_mode = SAO_EO }
          else if bytes_eq_str(tmp, 0usize, vl, "bo") { sao_mode = SAO_BO }
          else if bytes_eq_str(tmp, 0usize, vl, "off") { sao_mode = SAO_OFF }
          else { fail_cli("invalid --sao (use auto|eo|bo|off)") }
          i = i + 2i64
        } else if al > 0usize && tmp[0usize] == 45u8 { fail_cli("unknown flag for encode") }
        else if out_l == 0usize {
          for k in 0usize..al { out_p[k] = tmp[k] }
          out_l = al; i = i + 1i64
        } else { fail_cli("too many arguments for encode") }
      }
      if out_l == 0usize { fail_cli("encode requires <out.hevc>") }
      cmd_encode(out_p, out_l, n_tiles, qp, sao_mode, crc_tbl4, ctbl, color); return
    }
    if bytes_eq_str(cmd, 0usize, cmd_len, "bench") {
      let mut n_tiles: usize = 120usize
      let mut qp: u32 = 28u32
      let mut jobs: usize = 1usize
      let mut i: i64 = 2i64
      while i < argc {
        let al: usize = read_arg_buf(i, tmp)
        if bytes_eq_str(tmp, 0usize, al, "--no-color") { i = i + 1i64 }
        else if bytes_eq_str(tmp, 0usize, al, "--tiles") {
          n_tiles = parse_flag_u64(argc, i + 1i64, tmp, 1u64, 256u64, "invalid --tiles") as usize
          i = i + 2i64
        } else if bytes_eq_str(tmp, 0usize, al, "--qp") {
          qp = parse_flag_u64(argc, i + 1i64, tmp, 0u64, 51u64, "invalid --qp") as u32
          i = i + 2i64
        } else if bytes_eq_str(tmp, 0usize, al, "--jobs") {
          jobs = parse_flag_u64(argc, i + 1i64, tmp, 1u64, 64u64, "invalid --jobs") as usize
          i = i + 2i64
        } else { fail_cli("unknown flag for bench") }
      }
      cmd_bench(n_tiles, qp, jobs, crc_tbl4, ctbl, color); return
    }
    fail_cli("unknown command")
  }
}
