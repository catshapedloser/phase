// phase_flac.ph - Pure-Phase Zero-Unsafe RFC 9639 FLAC Lossless Audio Codec
//
// Features:
//   - Full RFC 9639 FLAC container: fLaC magic, STREAMINFO (with RFC 1321 MD5),
//     SEEKTABLE, VORBIS_COMMENT, PADDING
//   - Frame encoder & decoder: CRC-8 header, CRC-16 footer, CONSTANT, VERBATIM,
//     FIXED (orders 0..4), LPC (pure-i64 autocorrelation + Q24 Levinson-Durbin,
//     orders 1..12), stereo decorrelation (INDEPENDENT, LEFT_SIDE, RIGHT_SIDE,
//     MID_SIDE), Partitioned Rice / Rice2 entropy coding with escape codes
//   - Real RIFF/PCM WAV (16-bit & 24-bit) reader & writer
//   - Deterministic multi-signal generator & 20-case selftest (incl. fail-closed)
//   - 15-core parallel multi-track & multi-frame codec benchmark
//   - Crisp 1600x900 Phase Quantum RGBA PNG renderer (real CRC-32 + DEFLATE)
//
// Zero external dependencies. Zero unsafe. Pure ASCII source.
//
// Still leans on:
//   - phasec compiler + clang native ARM64 linker + minimal phase_rt runtime
//   - macOS libSystem POSIX syscalls (open, creat, lseek, read, write, close, getenv, strlen)

use std::env::env_get_bytes;

use std::fs::{open_ro, creat_file, lseek_fd, seek_end, read_fd_range, write_fd_range, close_fd};

// Fail-closed limits
const MAX_FILE_BYTES: usize = 536870912usize  // 512 MiB
const MAX_BLOCK_SIZE: usize = 65535usize
const MIN_BLOCK_SIZE: usize = 16usize
const MAX_CHANNELS: usize = 2usize
const MAX_LPC_ORDER: usize = 12usize
const MAX_DEC_LPC_ORDER: usize = 32usize
const DEFAULT_BLOCK_SIZE: usize = 4096usize

// Error codes (negative -> fail-closed rc=3 on stderr)
const FLAC_OK: i32 = 0i32
const ERR_TRUNC: i32 = -1i32
const ERR_BAD_MAGIC: i32 = -2i32
const ERR_BAD_META: i32 = -3i32
const ERR_BAD_STREAMINFO: i32 = -4i32
const ERR_BAD_SYNC: i32 = -5i32
const ERR_BAD_FRAME_HDR: i32 = -6i32
const ERR_BAD_CRC8: i32 = -7i32
const ERR_BAD_CRC16: i32 = -8i32
const ERR_BAD_SUBFRAME: i32 = -9i32
const ERR_BAD_RESIDUAL: i32 = -10i32
const ERR_BAD_PADDING: i32 = -11i32
const ERR_BAD_MD5: i32 = -12i32
const ERR_BAD_SAMPLES: i32 = -13i32
const ERR_CAP_EXCEEDED: i32 = -14i32
const ERR_BAD_WAV: i32 = -15i32

// Channel assignment codes (RFC 9639)
const CH_INDEP_1: u32 = 0u32
const CH_INDEP_2: u32 = 1u32
const CH_LEFT_SIDE: u32 = 8u32
const CH_RIGHT_SIDE: u32 = 9u32
const CH_MID_SIDE: u32 = 10u32

// Subframe predictor kinds (for stats)
const PRED_CONSTANT: usize = 0usize
const PRED_VERBATIM: usize = 1usize
const PRED_FIXED: usize = 2usize
const PRED_LPC: usize = 3usize

// ============================================================================
// 1. Low-Level I/O, ANSI/NO_COLOR, Endian & String Helpers
// ============================================================================

fn err_name(code: i32) -> str {
  if code == FLAC_OK { return "ok" }
  if code == ERR_TRUNC { return "truncated input" }
  if code == ERR_BAD_MAGIC { return "invalid fLaC magic" }
  if code == ERR_BAD_META { return "corrupt metadata block" }
  if code == ERR_BAD_STREAMINFO { return "invalid STREAMINFO" }
  if code == ERR_BAD_SYNC { return "invalid frame sync code" }
  if code == ERR_BAD_FRAME_HDR { return "invalid frame header" }
  if code == ERR_BAD_CRC8 { return "frame header CRC-8 mismatch" }
  if code == ERR_BAD_CRC16 { return "frame footer CRC-16 mismatch" }
  if code == ERR_BAD_SUBFRAME { return "corrupt subframe header or predictor" }
  if code == ERR_BAD_RESIDUAL { return "corrupt Rice residual partition" }
  if code == ERR_BAD_PADDING { return "non-zero frame alignment padding" }
  if code == ERR_BAD_MD5 { return "decoded PCM MD5 mismatch" }
  if code == ERR_BAD_SAMPLES { return "decoded sample count mismatch" }
  if code == ERR_CAP_EXCEEDED { return "buffer capacity exceeded" }
  if code == ERR_BAD_WAV { return "invalid or unsupported WAV file" }
  "unknown codec error"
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

fn stdout_hdr(color: bool, title: str) -> () {
  stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;56;189;248m")
  stdout_str(title); stdout_esc(color, "[0m")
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

fn stdout_hex_u64(v: u64) -> () {
  region r {
    let mut b = alloc<u8>(16usize) in r
    for i in 0usize..16usize {
      let sh: u64 = ((15usize - i) * 4usize) as u64
      let nib: u32 = ((v >> sh) & 15u64) as u32
      b[i] = if nib < 10u32 { (48u32 + nib) as u8 } else { (87u32 + nib) as u8 }
    }
    let _w: i64 = write_stdout_bytes(&b[0usize..16usize])
  }
}

fn stdout_md5_hex(md5: &[u8]) -> () {
  region r {
    let mut b = alloc<u8>(32usize) in r
    for i in 0usize..16usize {
      let v: u32 = md5[i] as u32
      let hi: u32 = (v >> 4u32) & 15u32
      let lo: u32 = v & 15u32
      b[i * 2usize] = if hi < 10u32 { (48u32 + hi) as u8 } else { (87u32 + hi) as u8 }
      b[i * 2usize + 1usize] = if lo < 10u32 { (48u32 + lo) as u8 } else { (87u32 + lo) as u8 }
    }
    let _w: i64 = write_stdout_bytes(&b[0usize..32usize])
  }
}

fn has_no_color_env() -> bool {
  region er {
    let mut k = alloc<u8>(16usize) in er
    let s: str = "NO_COLOR"
    for i in 0usize..8usize { k[i] = str_byte(s, i) }
    k[8usize] = 0u8
    return env_get_bytes("NO_COLOR", k) > 0i64
  }
}

fn cstr_len(path_z: &[u8]) -> usize {
  let mut i: usize = 0usize
  while i < path_z.len() && path_z[i] != 0u8 { i = i + 1usize }
  i
}

fn get_file_size(path_z: &[u8]) -> i64 {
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
  while got < need && need <= out.len() {
    let n: i64 = read_fd_range(fd, &mut out[got..need], need - got)
    if n <= 0i64 { break }
    got = got + (n as usize)
  }
  let _c: i32 = close_fd(fd)
  if got != need { return -2i64 }
  got as i64
}

fn write_file_all(path_z: &[u8], data: &[u8], len: usize) -> i64 {
  let plen: usize = cstr_len(path_z)
  if plen == 0usize || plen == path_z.len() || len > data.len() { return -1i64 }
  let fd: i32 = creat_file(&path_z[0usize..plen], 420i32)
  if fd < 0i32 { return -1i64 }
  let mut sent: usize = 0usize
  while sent < len && len <= data.len() {
    let n: i64 = write_fd_range(fd, &data[sent..len], len - sent)
    if n <= 0i64 { let _c: i32 = close_fd(fd); return -2i64 }
    sent = sent + (n as usize)
  }
  let _c: i32 = close_fd(fd)
  sent as i64
}

fn arg_eq(buf: &[u8], len: usize, lit: str) -> bool {
  if len != lit.len() { return false }
  for i in 0usize..len {
    if buf[i] != str_byte(lit, i) { return false }
  }
  true
}

fn parse_u64_ascii(buf: &[u8], off: usize, len: usize) -> i64 {
  if len == 0usize || off + len > buf.len() { return -1i64 }
  let mut v: u64 = 0u64
  for i in 0usize..len {
    let c: u8 = buf[off + i]
    if c < 48u8 || c > 57u8 { return -1i64 }
    let d: u64 = (c - 48u8) as u64
    if v > 1844674407370955161u64 { return -1i64 }
    v = v * 10u64 + d
  }
  v as i64
}

fn rd_u16_le(b: &[u8], off: usize) -> u16 {
  (b[off] as u16) | ((b[off + 1usize] as u16) << 8u16)
}

fn rd_u32_le(b: &[u8], off: usize) -> u32 {
  (b[off] as u32) | ((b[off + 1usize] as u32) << 8u32) | ((b[off + 2usize] as u32) << 16u32) | ((b[off + 3usize] as u32) << 24u32)
}

fn wr_u16_le(b: &mut [u8], off: usize, v: u16) -> () {
  b[off] = (v & 255u16) as u8
  b[off + 1usize] = ((v >> 8u16) & 255u16) as u8
}

fn wr_u32_le(b: &mut [u8], off: usize, v: u32) -> () {
  b[off] = (v & 255u32) as u8
  b[off + 1usize] = ((v >> 8u32) & 255u32) as u8
  b[off + 2usize] = ((v >> 16u32) & 255u32) as u8
  b[off + 3usize] = ((v >> 24u32) & 255u32) as u8
}

fn wr_u16_be(b: &mut [u8], off: usize, v: u16) -> () {
  b[off] = ((v >> 8u16) & 255u16) as u8
  b[off + 1usize] = (v & 255u16) as u8
}

fn wr_u24_be(b: &mut [u8], off: usize, v: u32) -> () {
  b[off] = ((v >> 16u32) & 255u32) as u8
  b[off + 1usize] = ((v >> 8u32) & 255u32) as u8
  b[off + 2usize] = (v & 255u32) as u8
}

fn wr_u32_be(b: &mut [u8], off: usize, v: u32) -> () {
  b[off] = ((v >> 24u32) & 255u32) as u8
  b[off + 1usize] = ((v >> 16u32) & 255u32) as u8
  b[off + 2usize] = ((v >> 8u32) & 255u32) as u8
  b[off + 3usize] = (v & 255u32) as u8
}

fn wr_u64_be(b: &mut [u8], off: usize, v: u64) -> () {
  wr_u32_be(b, off, ((v >> 32u64) & 4294967295u64) as u32)
  wr_u32_be(b, off + 4usize, (v & 4294967295u64) as u32)
}

fn rd_u16_be(b: &[u8], off: usize) -> u16 {
  ((b[off] as u16) << 8u16) | (b[off + 1usize] as u16)
}

fn rd_u24_be(b: &[u8], off: usize) -> u32 {
  ((b[off] as u32) << 16u32) | ((b[off + 1usize] as u32) << 8u32) | (b[off + 2usize] as u32)
}

fn rd_u32_be(b: &[u8], off: usize) -> u32 {
  ((b[off] as u32) << 24u32) | ((b[off + 1usize] as u32) << 16u32) | ((b[off + 2usize] as u32) << 8u32) | (b[off + 3usize] as u32)
}

fn fnv1a_bytes(b: &[u8], off: usize, len: usize) -> u64 {
  let mut h: u64 = 14695981039346656037u64
  for i in 0usize..len {
    h = h ^ (b[off + i] as u64)
    h = wrapping_mul(h, 1099511628211u64)
  }
  h
}

// ============================================================================
// 2. CRC-8 (poly 0x07), CRC-16 (poly 0x8005), and RFC 1321 MD5
// ============================================================================

fn crc8_init(tbl: &mut [u8]) -> () {
  for i in 0usize..256usize {
    let mut c: u32 = i as u32
    for _b in 0usize..8usize {
      if (c & 128u32) != 0u32 {
        c = ((c << 1u32) ^ 7u32) & 255u32
      } else {
        c = (c << 1u32) & 255u32
      }
    }
    tbl[i] = c as u8
  }
}

fn crc8_calc(tbl: &[u8], buf: &[u8], start: usize, end: usize) -> u8 {
  let mut crc: u8 = 0u8
  for i in start..end {
    let idx: usize = (crc ^ buf[i]) as usize
    crc = tbl[idx]
  }
  crc
}

fn crc16_init(tbl: &mut [u16]) -> () {
  for i in 0usize..256usize {
    let mut c: u32 = (i as u32) << 8u32
    for _b in 0usize..8usize {
      if (c & 32768u32) != 0u32 {
        c = ((c << 1u32) ^ 32773u32) & 65535u32
      } else {
        c = (c << 1u32) & 65535u32
      }
    }
    tbl[i] = c as u16
  }
}

fn crc16_calc(tbl: &[u16], buf: &[u8], start: usize, end: usize) -> u16 {
  let mut crc: u16 = 0u16
  for i in start..end {
    let idx: usize = (((crc >> 8u16) ^ (buf[i] as u16)) & 255u16) as usize
    crc = (crc << 8u16) ^ tbl[idx]
  }
  crc
}

fn rotl32(x: u32, s: u32) -> u32 {
  (x << s) | (x >> (32u32 - s))
}

fn md5_init_k(k: &mut [u32], s: &mut [u32]) -> ()
  requires k.len() >= 64usize
  requires s.len() >= 64usize
{
  k[0]=3614090360u32; k[1]=3905402710u32; k[2]=606105819u32; k[3]=3250441966u32
  k[4]=4118548399u32; k[5]=1200080426u32; k[6]=2821735955u32; k[7]=4249261313u32
  k[8]=1770035416u32; k[9]=2336552879u32; k[10]=4294925233u32; k[11]=2304563134u32
  k[12]=1804603682u32; k[13]=4254626195u32; k[14]=2792965006u32; k[15]=1236535329u32
  k[16]=4129170786u32; k[17]=3225465664u32; k[18]=643717713u32; k[19]=3921069994u32
  k[20]=3593408605u32; k[21]=38016083u32; k[22]=3634488961u32; k[23]=3889429448u32
  k[24]=568446438u32; k[25]=3275163606u32; k[26]=4107603335u32; k[27]=1163531501u32
  k[28]=2850285829u32; k[29]=4243563512u32; k[30]=1735328473u32; k[31]=2368359562u32
  k[32]=4294588738u32; k[33]=2272392833u32; k[34]=1839030562u32; k[35]=4259657740u32
  k[36]=2763975236u32; k[37]=1272893353u32; k[38]=4139469664u32; k[39]=3200236656u32
  k[40]=681279174u32; k[41]=3936430074u32; k[42]=3572445317u32; k[43]=76029189u32
  k[44]=3654602809u32; k[45]=3873151461u32; k[46]=530742520u32; k[47]=3299628645u32
  k[48]=4096336452u32; k[49]=1126891415u32; k[50]=2878612391u32; k[51]=4237533241u32
  k[52]=1700485571u32; k[53]=2399980690u32; k[54]=4293915773u32; k[55]=2240044497u32
  k[56]=1873313359u32; k[57]=4264355552u32; k[58]=2734768916u32; k[59]=1309151649u32
  k[60]=4149444226u32; k[61]=3174756917u32; k[62]=718787259u32; k[63]=3951481745u32

  for r in 0usize..4usize {
    let base: usize = r * 4usize
    s[base]=7u32; s[base+1usize]=12u32; s[base+2usize]=17u32; s[base+3usize]=22u32
    s[16usize+base]=5u32; s[17usize+base]=9u32; s[18usize+base]=14u32; s[19usize+base]=20u32
    s[32usize+base]=4u32; s[33usize+base]=11u32; s[34usize+base]=16u32; s[35usize+base]=23u32
    s[48usize+base]=6u32; s[49usize+base]=10u32; s[50usize+base]=15u32; s[51usize+base]=21u32
  }
}

fn md5_block(st: &mut [u32], m: &mut [u32], blk: &[u8], off: usize, kt: &[u32], sh: &[u32]) -> ()
  requires st.len() >= 4usize
  requires m.len() >= 16usize
  requires off + 64usize <= blk.len()
  requires kt.len() >= 64usize
  requires sh.len() >= 64usize
{
  for i in 0usize..16usize {
    m[i] = rd_u32_le(blk, off + i * 4usize)
  }
  let mut a: u32 = st[0]
  let mut b: u32 = st[1]
  let mut c: u32 = st[2]
  let mut d: u32 = st[3]

  for i in 0usize..64usize {
    let mut f: u32 = 0u32
    let mut g: usize = 0usize
    if i < 16usize {
      f = (b & c) | ((!b) & d)
      g = i
    } else if i < 32usize {
      f = (d & b) | ((!d) & c)
      g = (5usize * i + 1usize) & 15usize
    } else if i < 48usize {
      f = b ^ c ^ d
      g = (3usize * i + 5usize) & 15usize
    } else {
      f = c ^ (b | (!d))
      g = (7usize * i) & 15usize
    }
    let tmp: u32 = wrapping_add(wrapping_add(a, f), wrapping_add(kt[i], m[g]))
    let nb: u32 = wrapping_add(b, rotl32(tmp, sh[i]))
    a = d
    d = c
    c = b
    b = nb
  }

  st[0] = wrapping_add(st[0], a)
  st[1] = wrapping_add(st[1], b)
  st[2] = wrapping_add(st[2], c)
  st[3] = wrapping_add(st[3], d)
}

fn md5_bytes(data: &[u8], len: usize, out16: &mut [u8]) -> ()
  requires len <= data.len()
  requires out16.len() >= 16usize
{
  region mr {
    let mut kt = alloc<u32>(64usize) in mr
    let mut sh = alloc<u32>(64usize) in mr
    let mut m = alloc<u32>(16usize) in mr
    md5_init_k(kt, sh)
    let mut st = alloc<u32>(4usize) in mr
    st[0] = 1732584193u32
    st[1] = 4023233417u32
    st[2] = 2562383102u32
    st[3] = 271733878u32

    let mut off: usize = 0usize
    while off + 64usize <= len {
      if off <= data.len() && off + 64usize <= data.len() {
        md5_block(st, m, data, off, kt, sh)
      } else {
        stop("phase_flac: md5_bytes short block")
      }
      off = off + 64usize
    }

    let mut tail = alloc<u8>(128usize) in mr
    for i in 0usize..128usize { tail[i] = 0u8 }
    let rem: usize = len - off
    for i in 0usize..rem { tail[i] = data[off + i] }
    tail[rem] = 128u8
    let pad_len: usize = if rem < 56usize { 64usize } else { 128usize }
    let bit_len: u64 = (len as u64) * 8u64
    wr_u32_le(tail, pad_len - 8usize, (bit_len & 4294967295u64) as u32)
    wr_u32_le(tail, pad_len - 4usize, ((bit_len >> 32u64) & 4294967295u64) as u32)

    md5_block(st, m, tail, 0usize, kt, sh)
    if pad_len == 128usize {
      md5_block(st, m, tail, 64usize, kt, sh)
    }

    wr_u32_le(out16, 0usize, st[0])
    wr_u32_le(out16, 4usize, st[1])
    wr_u32_le(out16, 8usize, st[2])
    wr_u32_le(out16, 12usize, st[3])
  }
}

// Compute RFC 1321 MD5 directly over interleaved signed PCM samples (i32 array)
// in little-endian byte order (2 bytes/sample for 16-bit, 3 bytes/sample for 24-bit).
fn md5_pcm_samples(samples: &[i32], total_samples: usize, channels: usize, bps: usize, out16: &mut [u8]) -> ()
  requires out16.len() >= 16usize
{
  let bytes_per_samp: usize = bps / 8usize
  let n_vals: usize = total_samples * channels
  let total_bytes: usize = n_vals * bytes_per_samp

  region mr {
    let mut kt = alloc<u32>(64usize) in mr
    let mut sh = alloc<u32>(64usize) in mr
    let mut m = alloc<u32>(16usize) in mr
    md5_init_k(kt, sh)
    let mut st = alloc<u32>(4usize) in mr
    st[0] = 1732584193u32
    st[1] = 4023233417u32
    st[2] = 2562383102u32
    st[3] = 271733878u32

    let mut blk = alloc<u8>(128usize) in mr
    let mut bpos: usize = 0usize

    if bytes_per_samp == 2usize {
      let mut i: usize = 0usize
      while i + 32usize <= n_vals && bpos == 0usize {
        for j in 0usize..32usize {
          let v: u32 = samples[i + j] as u32
          blk[j * 2usize] = (v & 255u32) as u8
          blk[j * 2usize + 1usize] = ((v >> 8u32) & 255u32) as u8
        }
        md5_block(st, m, blk, 0usize, kt, sh)
        i = i + 32usize
      }
      while i < n_vals {
        let v: u32 = samples[i] as u32
        blk[bpos] = (v & 255u32) as u8; bpos = bpos + 1usize
        if bpos == 64usize { md5_block(st, m, blk, 0usize, kt, sh); bpos = 0usize }
        blk[bpos] = ((v >> 8u32) & 255u32) as u8; bpos = bpos + 1usize
        if bpos == 64usize { md5_block(st, m, blk, 0usize, kt, sh); bpos = 0usize }
        i = i + 1usize
      }
    } else {
      for i in 0usize..n_vals {
        let v: u32 = samples[i] as u32
        blk[bpos] = (v & 255u32) as u8; bpos = bpos + 1usize
        if bpos == 64usize { md5_block(st, m, blk, 0usize, kt, sh); bpos = 0usize }
        blk[bpos] = ((v >> 8u32) & 255u32) as u8; bpos = bpos + 1usize
        if bpos == 64usize { md5_block(st, m, blk, 0usize, kt, sh); bpos = 0usize }
        blk[bpos] = ((v >> 16u32) & 255u32) as u8; bpos = bpos + 1usize
        if bpos == 64usize { md5_block(st, m, blk, 0usize, kt, sh); bpos = 0usize }
      }
    }

    for i in bpos..128usize { blk[i] = 0u8 }
    blk[bpos] = 128u8
    let pad_len: usize = if bpos < 56usize { 64usize } else { 128usize }
    let bit_len: u64 = (total_bytes as u64) * 8u64
    wr_u32_le(blk, pad_len - 8usize, (bit_len & 4294967295u64) as u32)
    wr_u32_le(blk, pad_len - 4usize, ((bit_len >> 32u64) & 4294967295u64) as u32)
    md5_block(st, m, blk, 0usize, kt, sh)
    if pad_len == 128usize {
      md5_block(st, m, blk, 64usize, kt, sh)
    }
    wr_u32_le(out16, 0usize, st[0])
    wr_u32_le(out16, 4usize, st[1])
    wr_u32_le(out16, 8usize, st[2])
    wr_u32_le(out16, 12usize, st[3])
  }
}

// ============================================================================
// 3. MSB-First Bitstream Writer & Fail-Closed Bitstream Reader
// ============================================================================
// Writer state: st[0]=byte_pos, st[1]=bit_acc, st[2]=bit_count, st[3]=overflow(0/1)

fn bw_msb_init(st: &mut [u64], start_pos: usize) -> ()
  requires st.len() >= 4usize
{
  st[0] = start_pos as u64
  st[1] = 0u64
  st[2] = 0u64
  st[3] = 0u64
}

fn bw_msb_flush_bytes(out: &mut [u8], st: &mut [u64]) -> () {
  let mut p: usize = st[0] as usize
  let mut acc: u64 = st[1]
  let mut nb: u64 = st[2]
  while nb >= 8u64 {
    nb = nb - 8u64
    let byte_v: u8 = ((acc >> nb) & 255u64) as u8
    if p < out.len() {
      out[p] = byte_v
    } else {
      st[3] = 1u64
    }
    p = p + 1usize
  }
  let mask: u64 = if nb == 0u64 { 0u64 } else { (1u64 << nb) - 1u64 }
  st[0] = p as u64
  st[1] = acc & mask
  st[2] = nb
}

fn bw_msb_put(out: &mut [u8], st: &mut [u64], val: u64, bits: u32) -> () {
  if bits == 0u32 { return }
  let b64: u64 = bits as u64
  if st[2] + b64 > 56u64 {
    bw_msb_flush_bytes(out, st)
  }
  let mask: u64 = if bits >= 64u32 { 18446744073709551615u64 } else { (1u64 << b64) - 1u64 }
  st[1] = (st[1] << b64) | (val & mask)
  st[2] = st[2] + b64
  if st[2] >= 32u64 {
    bw_msb_flush_bytes(out, st)
  }
}

fn bw_msb_put_signed(out: &mut [u8], st: &mut [u64], val: i64, bits: u32) -> () {
  bw_msb_put(out, st, val as u64, bits)
}

fn bw_msb_put_unary(out: &mut [u8], st: &mut [u64], q: u64) -> () {
  let mut rem: u64 = q
  while rem >= 24u64 {
    bw_msb_put(out, st, 0u64, 24u32)
    rem = rem - 24u64
  }
  if rem > 0u64 {
    bw_msb_put(out, st, 0u64, rem as u32)
  }
  bw_msb_put(out, st, 1u64, 1u32)
}

fn bw_msb_align_zero(out: &mut [u8], st: &mut [u64]) -> ()
  requires st.len() >= 4usize
{
  bw_msb_flush_bytes(out, st)
  let nb: u64 = st[2]
  if nb > 0u64 {
    let pad: u64 = 8u64 - nb
    bw_msb_put(out, st, 0u64, pad as u32)
    bw_msb_flush_bytes(out, st)
  }
}

fn bw_msb_put_utf8_u64(out: &mut [u8], st: &mut [u64], val: u64) -> () {
  if val < 128u64 {
    bw_msb_put(out, st, val, 8u32)
    return
  }
  let mut n_cont: u64 = 1u64
  let mut lead: u64 = 192u64
  if val < 2048u64 { n_cont = 1u64; lead = 192u64 }
  else if val < 65536u64 { n_cont = 2u64; lead = 224u64 }
  else if val < 2097152u64 { n_cont = 3u64; lead = 240u64 }
  else if val < 67108864u64 { n_cont = 4u64; lead = 248u64 }
  else if val < 2147483648u64 { n_cont = 5u64; lead = 252u64 }
  else { n_cont = 6u64; lead = 254u64 }
  let top: u64 = if n_cont == 6u64 { 0u64 } else { val >> (n_cont * 6u64) }
  bw_msb_put(out, st, lead | top, 8u32)
  let mut i: u64 = n_cont
  while i > 0u64 {
    i = i - 1u64
    bw_msb_put(out, st, 128u64 | ((val >> (i * 6u64)) & 63u64), 8u32)
  }
}

// Reader state: rst[0]=byte_pos, rst[1]=bit_acc, rst[2]=bits_avail, rst[3]=end_byte, rst[4]=err(0/1)

fn br_init(rst: &mut [u64], start_pos: usize, end_pos: usize) -> ()
  requires rst.len() >= 5usize
{
  rst[0] = start_pos as u64
  rst[1] = 0u64
  rst[2] = 0u64
  rst[3] = end_pos as u64
  rst[4] = 0u64
}

fn br_refill(buf: &[u8], rst: &mut [u64]) -> () {
  let mut p: usize = rst[0] as usize
  let end_p: usize = rst[3] as usize
  let mut acc: u64 = rst[1]
  let mut nb: u64 = rst[2]
  while nb <= 56u64 && p < end_p {
    acc = (acc << 8u64) | (buf[p] as u64)
    p = p + 1usize
    nb = nb + 8u64
  }
  rst[0] = p as u64
  rst[1] = acc
  rst[2] = nb
}

fn br_get(buf: &[u8], rst: &mut [u64], bits: u32) -> u64 {
  if bits == 0u32 { return 0u64 }
  let b64: u64 = bits as u64
  if rst[2] < b64 {
    br_refill(buf, rst)
    if rst[2] < b64 {
      rst[4] = 1u64
      return 0u64
    }
  }
  let rem: u64 = rst[2] - b64
  let mask: u64 = if bits >= 64u32 { 18446744073709551615u64 } else { (1u64 << b64) - 1u64 }
  let v: u64 = (rst[1] >> rem) & mask
  rst[2] = rem
  v
}

fn br_get_signed(buf: &[u8], rst: &mut [u64], bits: u32) -> i64 {
  if bits == 0u32 { return 0i64 }
  let u: u64 = br_get(buf, rst, bits)
  if bits >= 64u32 { return u as i64 }
  let sh: u64 = (64u32 - bits) as u64
  ((u << sh) as i64) >> (sh as i64)
}

fn br_get_unary(buf: &[u8], rst: &mut [u64]) -> u64
  requires rst.len() >= 5usize
{
  let mut q: u64 = 0u64
  while true {
    if rst[2] == 0u64 {
      br_refill(buf, rst)
      if rst[2] == 0u64 {
        rst[4] = 1u64
        return 0u64
      }
    }
    let nb: u64 = rst[2]
    let bit: u64 = (rst[1] >> (nb - 1u64)) & 1u64
    rst[2] = nb - 1u64
    if bit != 0u64 { return q }
    q = q + 1u64
    if q > 1048576u64 {
      rst[4] = 1u64
      return 0u64
    }
  }
  q
}

fn br_byte_pos(rst: &[u64]) -> usize
  requires rst.len() >= 5usize
{
  (rst[0] - (rst[2] / 8u64)) as usize
}

fn br_align_check_zero(rst: &mut [u64]) -> bool
  requires rst.len() >= 5usize
{
  let rem_bits: u64 = rst[2] & 7u64
  if rem_bits == 0u64 { return true }
  let mask: u64 = (1u64 << rem_bits) - 1u64
  let shift: u64 = rst[2] - rem_bits
  let pad: u64 = (rst[1] >> shift) & mask
  rst[2] = shift
  pad == 0u64
}

fn br_get_utf8_u64(buf: &[u8], rst: &mut [u64]) -> i64
  requires rst.len() >= 5usize
{
  let b0: u64 = br_get(buf, rst, 8u32)
  if rst[4] != 0u64 { return -1i64 }
  if (b0 & 128u64) == 0u64 { return b0 as i64 }
  let mut n_extra: usize = 0usize
  let mut v: u64 = 0u64
  if (b0 & 224u64) == 192u64 { n_extra = 1usize; v = b0 & 31u64 }
  else if (b0 & 240u64) == 224u64 { n_extra = 2usize; v = b0 & 15u64 }
  else if (b0 & 248u64) == 240u64 { n_extra = 3usize; v = b0 & 7u64 }
  else if (b0 & 252u64) == 248u64 { n_extra = 4usize; v = b0 & 3u64 }
  else if (b0 & 254u64) == 252u64 { n_extra = 5usize; v = b0 & 1u64 }
  else if b0 == 254u64 { n_extra = 6usize; v = 0u64 }
  else { rst[4] = 1u64; return -1i64 }

  for _i in 0usize..n_extra {
    let bx: u64 = br_get(buf, rst, 8u32)
    if rst[4] != 0u64 || (bx & 192u64) != 128u64 {
      rst[4] = 1u64
      return -1i64
    }
    v = (v << 6u64) | (bx & 63u64)
  }
  v as i64
}

// ============================================================================
// 4. Pure-i64 Autocorrelation + Q24 Levinson-Durbin + Rice Partitioning
// ============================================================================

fn fold_signed(r: i64) -> u64 {
  if r >= 0i64 {
    (r as u64) << 1u64
  } else {
    (((-r) as u64) << 1u64) - 1u64
  }
}

fn unfold_signed(u: u64) -> i64 {
  if (u & 1u64) == 0u64 {
    (u >> 1u64) as i64
  } else {
    -(((u >> 1u64) + 1u64) as i64)
  }
}

// Floor log2 of positive u64
fn ilog2_u64(v: u64) -> u32 {
  let mut x: u64 = v
  let mut r: u32 = 0u32
  while x > 1u64 {
    x = x >> 1u64
    r = r + 1u32
  }
  r
}

// Compute optimal Rice parameter k and bit cost for a slice of residuals res[start..end].
// Returns bit cost (including 4-bit or 5-bit param header), writes chosen k into out_k[0].
// If escape is better or needed, sets out_k[0] = escape_code (15 or 31) and out_raw[0] = raw_bits.
fn rice_partition_cost(res: &[i64], start: usize, end: usize, use_rice2: bool, out_k: &mut [u32], out_raw: &mut [u32]) -> u64
  requires out_k.len() >= 1usize
  requires out_raw.len() >= 1usize
{
  let n: usize = end - start
  let hdr_bits: u64 = if use_rice2 { 5u64 } else { 4u64 }
  let max_k: u32 = if use_rice2 { 30u32 } else { 14u32 }
  let esc_k: u32 = if use_rice2 { 31u32 } else { 15u32 }

  if n == 0usize {
    out_k[0] = 0u32
    out_raw[0] = 0u32
    return hdr_bits
  }

  let mut sum_abs: u64 = 0u64
  let mut max_abs: u64 = 0u64
  for i in start..end {
    let rv: i64 = res[i]
    let av: u64 = if rv < 0i64 { (-rv) as u64 } else { rv as u64 }
    sum_abs = sum_abs + av
    if av > max_abs { max_abs = av }
  }

  // Raw escape bit width
  let mut raw_bits: u32 = 0u32
  if max_abs > 0u64 {
    raw_bits = ilog2_u64(max_abs) + 2u32
    if raw_bits > 31u32 { raw_bits = 31u32 }
  }
  let esc_cost: u64 = hdr_bits + 5u64 + (n as u64) * (raw_bits as u64)

  if sum_abs == 0u64 {
    // k=0 costs hdr + n bits; raw_bits=0 escape costs hdr + 5 bits
    if esc_cost < hdr_bits + (n as u64) {
      out_k[0] = esc_k
      out_raw[0] = 0u32
      return esc_cost
    }
    out_k[0] = 0u32
    out_raw[0] = 0u32
    return hdr_bits + (n as u64)
  }

  // Estimate k from mean(|r|) = sum_abs / n
  let mean: u64 = sum_abs / (n as u64)
  let mut est_k: u32 = if mean == 0u64 { 0u32 } else { ilog2_u64(mean) }
  if est_k > max_k { est_k = max_k }

  // Evaluate est_k - 1, est_k, est_k + 1 in a single pass
  let k_lo: u32 = if est_k > 0u32 { est_k - 1u32 } else { 0u32 }
  let k_hi: u32 = if est_k < max_k { est_k + 1u32 } else { max_k }
  let k0: u64 = k_lo as u64
  let k1: u64 = k0 + 1u64
  let k2: u64 = k0 + 2u64
  let n_cand: u32 = (k_hi - k_lo) + 1u32
  let mut qsum0: u64 = 0u64
  let mut qsum1: u64 = 0u64
  let mut qsum2: u64 = 0u64
  let mut ov0: bool = false
  let mut ov1: bool = false
  let mut ov2: bool = false
  for i in start..end {
    let u: u64 = fold_signed(res[i])
    let q0: u64 = u >> k0
    if q0 > 16384u64 { ov0 = true }
    qsum0 = qsum0 + q0
    let q1: u64 = q0 >> 1u64
    if q1 > 16384u64 { ov1 = true }
    qsum1 = qsum1 + q1
    let q2: u64 = q1 >> 1u64
    if q2 > 16384u64 { ov2 = true }
    qsum2 = qsum2 + q2
  }
  let mut best_k: u32 = esc_k
  let mut best_cost: u64 = esc_cost
  let nu: u64 = n as u64
  let c0: u64 = hdr_bits + nu * (k0 + 1u64) + qsum0
  if !ov0 && c0 < best_cost { best_cost = c0; best_k = k_lo }
  if n_cand >= 2u32 {
    let c1: u64 = hdr_bits + nu * (k1 + 1u64) + qsum1
    if !ov1 && c1 < best_cost { best_cost = c1; best_k = k_lo + 1u32 }
  }
  if n_cand >= 3u32 {
    let c2: u64 = hdr_bits + nu * (k2 + 1u64) + qsum2
    if !ov2 && c2 < best_cost { best_cost = c2; best_k = k_lo + 2u32 }
  }

  out_k[0] = best_k
  out_raw[0] = raw_bits
  best_cost
}

// Compute best partition order (0..4) for residuals[0..(block_size - order)].
// Writes best_porder[0], use_rice2[0], and per-partition params into p_k[0..16], p_raw[0..16].
fn choose_rice_partitions(
  res: &[i64],
  block_size: usize,
  pred_order: usize,
  sbps: u32,
  out_porder: &mut [u32],
  out_rice2: &mut [u32],
  p_k: &mut [u32],
  p_raw: &mut [u32]
) -> u64
  requires out_porder.len() >= 1usize
  requires out_rice2.len() >= 1usize
  requires p_k.len() >= 16usize
  requires p_raw.len() >= 16usize
  requires block_size <= res.len()
{
  let use_rice2: bool = sbps > 16u32
  let mut max_po: u32 = 4u32
  // Check divisibility and minimum partition size >= pred_order
  while max_po > 0u32 {
    let np: usize = 1usize << (max_po as usize)
    if (block_size % np) == 0usize && (block_size / np) >= pred_order {
      break
    }
    max_po = max_po - 1u32
  }

  let mut best_po: u32 = 0u32
  let mut best_bits: u64 = 18446744073709551615u64

  region rr {
    let mut tk = alloc<u32>(16usize) in rr
    let mut tr = alloc<u32>(16usize) in rr
    let mut ok = alloc<u32>(1usize) in rr
    let mut oraw = alloc<u32>(1usize) in rr

    let mut po: u32 = 0u32
    while po <= max_po {
      let np: usize = 1usize << (po as usize)
      if (block_size % np) == 0usize && (block_size / np) >= pred_order {
        let part_sz: usize = block_size / np
        let mut bits: u64 = 6u64 // 2-bit method + 4-bit porder
        let mut idx: usize = 0usize
        for p in 0usize..np {
          let cnt: usize = if p == 0usize { part_sz - pred_order } else { part_sz }
          let c: u64 = rice_partition_cost(res, idx, idx + cnt, use_rice2, ok, oraw)
          tk[p] = ok[0]
          tr[p] = oraw[0]
          bits = bits + c
          idx = idx + cnt
        }
        if bits < best_bits {
          best_bits = bits
          best_po = po
          for p in 0usize..np {
            p_k[p] = tk[p]
            p_raw[p] = tr[p]
          }
        }
      }
      po = po + 1u32
    }
  }

  out_porder[0] = best_po
  out_rice2[0] = if use_rice2 { 1u32 } else { 0u32 }
  best_bits
}

fn write_rice_partitions(
  out: &mut [u8],
  st: &mut [u64],
  res: &[i64],
  block_size: usize,
  pred_order: usize,
  porder: u32,
  use_rice2: bool,
  p_k: &[u32],
  p_raw: &[u32]
) -> ()
  requires st.len() >= 4usize
  requires p_k.len() >= 16usize
  requires p_raw.len() >= 16usize
  requires block_size <= res.len()
{
  let method: u64 = if use_rice2 { 1u64 } else { 0u64 }
  let param_bits: u32 = if use_rice2 { 5u32 } else { 4u32 }
  let esc_k: u32 = if use_rice2 { 31u32 } else { 15u32 }

  bw_msb_put(out, st, method, 2u32)
  bw_msb_put(out, st, porder as u64, 4u32)

  let out_len: usize = out.len()
  let mut wp: usize = st[0] as usize
  let mut acc: u64 = st[1]
  let mut nb: u64 = st[2]
  let mut ovf: u64 = st[3]
  let np: usize = 1usize << (porder as usize)
  let part_sz: usize = block_size / np
  let mut idx: usize = 0usize
  for p in 0usize..np {
    let cnt: usize = if p == 0usize { part_sz - pred_order } else { part_sz }
    let k: u32 = p_k[p]
    let p64: u64 = param_bits as u64
    if nb + p64 > 56u64 {
      while nb >= 8u64 {
        nb = nb - 8u64
        if wp < out_len { out[wp] = ((acc >> nb) & 255u64) as u8 } else { ovf = 1u64 }
        wp = wp + 1usize
      }
      acc = if nb == 0u64 { 0u64 } else { acc & ((1u64 << nb) - 1u64) }
    }
    acc = (acc << p64) | ((k as u64) & ((1u64 << p64) - 1u64))
    nb = nb + p64
    if k == esc_k {
      let rb: u32 = p_raw[p]
      st[0] = wp as u64; st[1] = acc; st[2] = nb; st[3] = ovf
      bw_msb_put(out, st, rb as u64, 5u32)
      if rb > 0u32 {
        for i in idx..(idx + cnt) {
          bw_msb_put_signed(out, st, res[i], rb)
        }
      }
      wp = st[0] as usize; acc = st[1]; nb = st[2]; ovf = st[3]
    } else {
      let k64: u64 = k as u64
      let k_mask: u64 = if k == 0u32 { 0u64 } else { (1u64 << k64) - 1u64 }
      let stop_bit: u64 = 1u64 << k64
      let base_bits: u64 = k64 + 1u64
      for i in idx..(idx + cnt) {
        let u: u64 = fold_signed(res[i])
        let q: u64 = u >> k64
        let tot: u64 = q + base_bits
        if tot <= 56u64 {
          if nb + tot > 56u64 {
            while nb >= 8u64 {
              nb = nb - 8u64
              if wp < out_len { out[wp] = ((acc >> nb) & 255u64) as u8 } else { ovf = 1u64 }
              wp = wp + 1usize
            }
            acc = if nb == 0u64 { 0u64 } else { acc & ((1u64 << nb) - 1u64) }
          }
          acc = (acc << tot) | stop_bit | (u & k_mask)
          nb = nb + tot
        } else {
          st[0] = wp as u64; st[1] = acc; st[2] = nb; st[3] = ovf
          bw_msb_put_unary(out, st, q)
          if k > 0u32 {
            bw_msb_put(out, st, u & k_mask, k)
          }
          wp = st[0] as usize; acc = st[1]; nb = st[2]; ovf = st[3]
        }
      }
    }
    idx = idx + cnt
  }
  while nb >= 8u64 {
    nb = nb - 8u64
    if wp < out_len { out[wp] = ((acc >> nb) & 255u64) as u8 } else { ovf = 1u64 }
    wp = wp + 1usize
  }
  acc = if nb == 0u64 { 0u64 } else { acc & ((1u64 << nb) - 1u64) }
  st[0] = wp as u64; st[1] = acc; st[2] = nb; st[3] = ovf
}

// Compute FIXED predictor residuals for order 0..4
fn compute_fixed_residuals(s: &[i64], n: usize, order: usize, res: &mut [i64]) -> ()
  requires n <= s.len()
  requires n <= res.len()
{
  if n <= order { return }
  if order == 0usize {
    for i in 0usize..n { res[i] = s[i] }
  } else if order == 1usize {
    for i in 1usize..n { res[i - 1usize] = s[i] - s[i - 1usize] }
  } else if order == 2usize {
    for i in 2usize..n { res[i - 2usize] = s[i] - 2i64 * s[i - 1usize] + s[i - 2usize] }
  } else if order == 3usize {
    for i in 3usize..n { res[i - 3usize] = s[i] - 3i64 * s[i - 1usize] + 3i64 * s[i - 2usize] - s[i - 3usize] }
  } else {
    for i in 4usize..n {
      res[i - 4usize] = s[i] - 4i64 * s[i - 1usize] + 6i64 * s[i - 2usize] - 4i64 * s[i - 3usize] + s[i - 4usize]
    }
  }
}

// Pure-i64 Autocorrelation + Q24 Fixed-Point Levinson-Durbin (orders 1..max_order).
// Bit-exact across Phase, C++20 (-O3 -mcpu=native), and Python 3!
// Returns chosen order (0 if signal energy is zero or unstable).
// Writes quantized 12-bit coefficients into qlp_c[0..order] and shift into qlp_shift[0].
fn compute_lpc_q24(
  s: &[i64],
  n: usize,
  sbps: u32,
  max_order: usize,
  qlp_c: &mut [i64],
  qlp_shift: &mut [i32]
) -> usize
  requires n <= s.len()
  requires max_order <= 12usize
  requires qlp_c.len() >= max_order
  requires qlp_shift.len() >= 1usize
{
  if n <= max_order + 4usize { return 0usize }
  // Right-shift samples if sbps > 16 so autocorrelation never overflows i64
  let rshift: i64 = if sbps > 16u32 { (sbps - 16u32) as i64 } else { 0i64 }

  region lr {
    let mut r = alloc<i64>(16usize) in lr
    if rshift == 0i64 && max_order == 12usize {
      let mut r0: i64 = 0i64; let mut r1: i64 = 0i64; let mut r2: i64 = 0i64
      let mut r3: i64 = 0i64; let mut r4: i64 = 0i64; let mut r5: i64 = 0i64
      let mut r6: i64 = 0i64; let mut r7: i64 = 0i64; let mut r8: i64 = 0i64
      let mut r9: i64 = 0i64; let mut r10: i64 = 0i64; let mut r11: i64 = 0i64; let mut r12: i64 = 0i64
      for i in 12usize..n {
        let a: i64 = s[i]
        r0 = r0 + a * a
        r1 = r1 + a * s[i - 1usize]
        r2 = r2 + a * s[i - 2usize]
        r3 = r3 + a * s[i - 3usize]
        r4 = r4 + a * s[i - 4usize]
        r5 = r5 + a * s[i - 5usize]
        r6 = r6 + a * s[i - 6usize]
        r7 = r7 + a * s[i - 7usize]
        r8 = r8 + a * s[i - 8usize]
        r9 = r9 + a * s[i - 9usize]
        r10 = r10 + a * s[i - 10usize]
        r11 = r11 + a * s[i - 11usize]
        r12 = r12 + a * s[i - 12usize]
      }
      r[0] = r0; r[1] = r1; r[2] = r2; r[3] = r3; r[4] = r4; r[5] = r5; r[6] = r6
      r[7] = r7; r[8] = r8; r[9] = r9; r[10] = r10; r[11] = r11; r[12] = r12
      for lag in 0usize..12usize {
        let mut acc: i64 = r[lag]
        for i in lag..12usize {
          acc = acc + s[i] * s[i - lag]
        }
        r[lag] = acc
      }
    } else {
      for lag in 0usize..(max_order + 1usize) {
        let mut acc: i64 = 0i64
        for i in lag..n {
          let a: i64 = s[i] >> rshift
          let b: i64 = s[i - lag] >> rshift
          acc = acc + a * b
        }
        r[lag] = acc
      }
    }

    if r[0] <= 0i64 { return 0usize }

    // Normalize r[lag] to Q24: rn[lag] = (r[lag] * 2^24) / r[0]
    // Scale down r[0] first if needed so r[lag] << 24 fits in i64
    let mut r0_shift: i64 = 0i64
    let mut tmp0: i64 = r[0]
    while tmp0 > 549755813887i64 { // > 2^39 - 1
      tmp0 = tmp0 >> 1i64
      r0_shift = r0_shift + 1i64
    }
    let denom: i64 = r[0] >> r0_shift
    if denom <= 0i64 { return 0usize }

    let q24: i64 = 16777216i64
    let mut rn = alloc<i64>(16usize) in lr
    rn[0] = q24
    for lag in 1usize..(max_order + 1usize) {
      let num: i64 = (r[lag] >> r0_shift) * q24
      rn[lag] = num / denom
    }

    let mut a = alloc<i64>(16usize) in lr
    let mut a_new = alloc<i64>(16usize) in lr
    let mut best_a = alloc<i64>(16usize) in lr
    for i in 0usize..16usize { a[i] = 0i64; a_new[i] = 0i64; best_a[i] = 0i64 }

    let mut err: i64 = q24
    let mut best_order: usize = 0usize
    let mut best_score: i64 = q24

    for m in 1usize..(max_order + 1usize) {
      if err <= 256i64 { break }
      let mut acc: i64 = rn[m] * q24
      for j in 1usize..m {
        acc = acc - a[j] * rn[m - j]
      }
      let mut k: i64 = acc / err
      if k >= q24 - 16i64 { k = q24 - 16i64 }
      if k <= -(q24 - 16i64) { k = -(q24 - 16i64) }

      a_new[m] = k
      for j in 1usize..m {
        a_new[j] = a[j] - ((k * a[m - j]) >> 24i64)
      }
      for j in 1usize..(m + 1usize) {
        a[j] = a_new[j]
      }
      let k2: i64 = (k * k) >> 24i64
      err = err - ((k2 * err) >> 24i64)
      if err <= 0i64 { break }

      // Model-order selection: penalize each extra order slightly (BIC-like)
      // Prefer higher order only if prediction error drops meaningfully (> 1.5% per order)
      let pen_err: i64 = err + ((err * (m as i64)) >> 6i64)
      if pen_err < best_score {
        best_score = pen_err
        best_order = m
        for j in 1usize..(m + 1usize) { best_a[j] = a[j] }
      }
    }

    if best_order == 0usize { return 0usize }

    // Quantize best_a[1..=best_order] to 12-bit signed [-2047, 2047]
    let mut max_abs: i64 = 0i64
    for j in 1usize..(best_order + 1usize) {
      let v: i64 = if best_a[j] < 0i64 { -best_a[j] } else { best_a[j] }
      if v > max_abs { max_abs = v }
    }
    if max_abs == 0i64 { return 0usize }

    // Find largest shift in 0..15 such that round(max_abs * 2^shift / 2^24) <= 2047
    let mut shift: i32 = 15i32
    while shift > 0i32 {
      let sh_down: i64 = (24i32 - shift) as i64
      let half: i64 = 1i64 << (sh_down - 1i64)
      let qv: i64 = (max_abs + half) >> sh_down
      if qv <= 2047i64 { break }
      shift = shift - 1i32
    }

    let sh_down: i64 = (24i32 - shift) as i64
    let half: i64 = 1i64 << (sh_down - 1i64)
    for j in 0usize..best_order {
      let av: i64 = best_a[j + 1usize]
      let mut qv: i64 = if av >= 0i64 {
        (av + half) >> sh_down
      } else {
        -((-av + half) >> sh_down)
      }
      if qv > 2047i64 { qv = 2047i64 }
      if qv < -2047i64 { qv = -2047i64 }
      qlp_c[j] = qv
    }
    qlp_shift[0] = shift
    best_order
  }
}

fn compute_lpc_residuals(s: &[i64], n: usize, order: usize, qlp_c: &[i64], qlp_shift: i32, res: &mut [i64]) -> ()
  requires n <= s.len()
  requires n <= res.len()
{
  if n <= order { return }
  let sh: i64 = qlp_shift as i64
  for i in order..n {
    let mut sum: i64 = 0i64
    for j in 0usize..order {
      sum = sum + qlp_c[j] * s[i - 1usize - j]
    }
    let pred: i64 = sum >> sh
    res[i - order] = s[i] - pred
  }
}

// ============================================================================
// 5. Subframe & Frame Encoder
// ============================================================================
// Plan layout for a subframe:
//   plan[0] = pred_kind (0=CONST, 1=VERB, 2=FIXED, 3=LPC)
//   plan[1] = order (0..4 for FIXED, 1..12 for LPC)
//   plan[2] = qlp_shift (for LPC)
//   plan[3] = porder (0..4)
//   plan[4] = use_rice2 (0/1)
//   plan[5] = total_bits

fn plan_subframe(
  s: &[i64],
  n: usize,
  sbps: u32,
  plan: &mut [u64],
  best_c: &mut [i64],
  best_pk: &mut [u32],
  best_pr: &mut [u32]
) -> u64
  requires n >= 1usize
  requires n <= s.len()
  requires plan.len() >= 6usize
  requires best_c.len() >= 12usize
  requires best_pk.len() >= 16usize
  requires best_pr.len() >= 16usize
{
  // Check CONSTANT
  let mut is_const: bool = true
  let s0: i64 = s[0]
  for i in 1usize..n {
    if s[i] != s0 { is_const = false; break }
  }
  if is_const {
    plan[0] = PRED_CONSTANT as u64
    plan[1] = 0u64
    plan[2] = 0u64
    plan[3] = 0u64
    plan[4] = 0u64
    plan[5] = 8u64 + (sbps as u64)
    return plan[5]
  }

  // Baseline: VERBATIM
  let verb_bits: u64 = 8u64 + (n as u64) * (sbps as u64)
  let mut best_bits: u64 = verb_bits
  plan[0] = PRED_VERBATIM as u64
  plan[1] = 0u64
  plan[2] = 0u64
  plan[3] = 0u64
  plan[4] = 0u64
  plan[5] = verb_bits

  region pr {
    let mut res = alloc<i64>(n) in pr
    let mut po = alloc<u32>(1usize) in pr
    let mut r2 = alloc<u32>(1usize) in pr
    let mut tk = alloc<u32>(16usize) in pr
    let mut tr = alloc<u32>(16usize) in pr

    // Try FIXED orders 0..4
    let mut max_fix: usize = 4usize
    if n <= max_fix { max_fix = n - 1usize }
    for ord in 0usize..(max_fix + 1usize) {
      compute_fixed_residuals(s, n, ord, res)
      let rbits: u64 = choose_rice_partitions(res, n, ord, sbps, po, r2, tk, tr)
      let total: u64 = 8u64 + (ord as u64) * (sbps as u64) + rbits
      if total < best_bits {
        best_bits = total
        plan[0] = PRED_FIXED as u64
        plan[1] = ord as u64
        plan[2] = 0u64
        plan[3] = po[0] as u64
        plan[4] = r2[0] as u64
        plan[5] = total
        let np: usize = 1usize << (po[0] as usize)
        for p in 0usize..np { best_pk[p] = tk[p]; best_pr[p] = tr[p] }
      }
    }

    // Try LPC (Q24 Levinson-Durbin, up to order 12)
    let mut lpc_c = alloc<i64>(16usize) in pr
    let mut lpc_sh = alloc<i32>(1usize) in pr
    let lpc_ord: usize = compute_lpc_q24(s, n, sbps, MAX_LPC_ORDER, lpc_c, lpc_sh)
    if lpc_ord > 0usize && lpc_ord < n {
      compute_lpc_residuals(s, n, lpc_ord, lpc_c, lpc_sh[0], res)
      let rbits: u64 = choose_rice_partitions(res, n, lpc_ord, sbps, po, r2, tk, tr)
      // Header(8) + warmup(ord*sbps) + qlp_prec(4) + qlp_shift(5) + coeffs(ord*12) + rbits
      let total: u64 = 8u64 + (lpc_ord as u64) * (sbps as u64) + 9u64 + (lpc_ord as u64) * 12u64 + rbits
      if total < best_bits {
        best_bits = total
        plan[0] = PRED_LPC as u64
        plan[1] = lpc_ord as u64
        plan[2] = lpc_sh[0] as u64
        plan[3] = po[0] as u64
        plan[4] = r2[0] as u64
        plan[5] = total
        for j in 0usize..lpc_ord { best_c[j] = lpc_c[j] }
        let np: usize = 1usize << (po[0] as usize)
        for p in 0usize..np { best_pk[p] = tk[p]; best_pr[p] = tr[p] }
      }
    }
  }

  best_bits
}

fn emit_subframe(
  out: &mut [u8],
  st: &mut [u64],
  s: &[i64],
  n: usize,
  sbps: u32,
  plan: &[u64],
  qlp_c: &[i64],
  p_k: &[u32],
  p_raw: &[u32]
) -> ()
  requires st.len() >= 4usize
  requires n >= 1usize
  requires n <= s.len()
  requires plan.len() >= 6usize
  requires qlp_c.len() >= 12usize
  requires p_k.len() >= 16usize
  requires p_raw.len() >= 16usize
{
  let kind: usize = plan[0] as usize
  let ord: usize = plan[1] as usize

  if kind == PRED_CONSTANT {
    // 0 (pad) + 000000 (CONST) + 0 (no wasted)
    bw_msb_put(out, st, 0u64, 8u32)
    bw_msb_put_signed(out, st, s[0], sbps)
    return
  }

  if kind == PRED_VERBATIM {
    // 0 (pad) + 000001 (VERBATIM) + 0 (no wasted) -> 0x02
    bw_msb_put(out, st, 2u64, 8u32)
    for i in 0usize..n {
      bw_msb_put_signed(out, st, s[i], sbps)
    }
    return
  }

  region er {
    let mut res = alloc<i64>(n) in er
    let porder: u32 = plan[3] as u32
    let use_rice2: bool = plan[4] != 0u64

    if kind == PRED_FIXED {
      // 0 + (8 + ord) << 1 + 0
      let hdr: u64 = ((8u64 + (ord as u64)) << 1u64)
      bw_msb_put(out, st, hdr, 8u32)
      for i in 0usize..ord {
        bw_msb_put_signed(out, st, s[i], sbps)
      }
      compute_fixed_residuals(s, n, ord, res)
      write_rice_partitions(out, st, res, n, ord, porder, use_rice2, p_k, p_raw)
    } else {
      // LPC: 0 + (32 + ord - 1) << 1 + 0
      let hdr: u64 = ((32u64 + ((ord - 1usize) as u64)) << 1u64)
      bw_msb_put(out, st, hdr, 8u32)
      for i in 0usize..ord {
        bw_msb_put_signed(out, st, s[i], sbps)
      }
      // qlp_precision = 12 -> encode 11 (4 bits)
      bw_msb_put(out, st, 11u64, 4u32)
      let qlp_sh: i32 = plan[2] as i32
      bw_msb_put_signed(out, st, qlp_sh as i64, 5u32)
      for j in 0usize..ord {
        bw_msb_put_signed(out, st, qlp_c[j], 12u32)
      }
      compute_lpc_residuals(s, n, ord, qlp_c, qlp_sh, res)
      write_rice_partitions(out, st, res, n, ord, porder, use_rice2, p_k, p_raw)
    }
  }
}

fn blocksize_code(bs: usize) -> u32 {
  if bs == 192usize { return 1u32 }
  if bs == 576usize { return 2u32 }
  if bs == 1152usize { return 3u32 }
  if bs == 2304usize { return 4u32 }
  if bs == 4608usize { return 5u32 }
  if bs == 256usize { return 8u32 }
  if bs == 512usize { return 9u32 }
  if bs == 1024usize { return 10u32 }
  if bs == 2048usize { return 11u32 }
  if bs == 4096usize { return 12u32 }
  if bs == 8192usize { return 13u32 }
  if bs == 16384usize { return 14u32 }
  if bs == 32768usize { return 15u32 }
  if bs <= 256usize { return 6u32 }
  7u32
}

fn samplerate_code(sr: u32) -> u32 {
  if sr == 88200u32 { return 1u32 }
  if sr == 176400u32 { return 2u32 }
  if sr == 192000u32 { return 3u32 }
  if sr == 8000u32 { return 4u32 }
  if sr == 16000u32 { return 5u32 }
  if sr == 22050u32 { return 6u32 }
  if sr == 24000u32 { return 7u32 }
  if sr == 32000u32 { return 8u32 }
  if sr == 44100u32 { return 9u32 }
  if sr == 48000u32 { return 10u32 }
  if sr == 96000u32 { return 11u32 }
  0u32 // get from STREAMINFO
}

fn bps_code(bps: u32) -> u32 {
  if bps == 8u32 { return 1u32 }
  if bps == 12u32 { return 2u32 }
  if bps == 16u32 { return 4u32 }
  if bps == 20u32 { return 5u32 }
  if bps == 24u32 { return 6u32 }
  0u32
}

fn write_frame_header(
  out: &mut [u8],
  bw: &mut [u64],
  out_off: usize,
  n_samples: usize,
  sample_rate: u32,
  ch_asgn: u32,
  bps: u32,
  frame_num: u64,
  crc8_tbl: &[u8]
) -> ()
  requires bw.len() >= 4usize
{
  let bs_c: u32 = blocksize_code(n_samples)
  let sr_c: u32 = samplerate_code(sample_rate)
  let bp_c: u32 = bps_code(bps)
  bw_msb_put(out, bw, 16382u64, 14u32) // 0x3FFE sync
  bw_msb_put(out, bw, 0u64, 2u32)      // reserved 0 + fixed blocksize 0
  bw_msb_put(out, bw, bs_c as u64, 4u32)
  bw_msb_put(out, bw, sr_c as u64, 4u32)
  bw_msb_put(out, bw, ch_asgn as u64, 4u32)
  bw_msb_put(out, bw, bp_c as u64, 3u32)
  bw_msb_put(out, bw, 0u64, 1u32)
  bw_msb_put_utf8_u64(out, bw, frame_num)
  if bs_c == 6u32 {
    bw_msb_put(out, bw, (n_samples - 1usize) as u64, 8u32)
  } else if bs_c == 7u32 {
    bw_msb_put(out, bw, (n_samples - 1usize) as u64, 16u32)
  }
  bw_msb_flush_bytes(out, bw)
  let hdr_end: usize = bw[0] as usize
  let c8: u8 = crc8_calc(crc8_tbl, out, out_off, hdr_end)
  bw_msb_put(out, bw, c8 as u64, 8u32)
}

// Encode a single FLAC frame into out[out_off..].
// Writes stats into fstats[0..8]:
//   [0]=const, [1]=verb, [2]=fixed, [3]=lpc, [4]=indep, [5]=left_side, [6]=right_side, [7]=mid_side
// Returns encoded byte length (>= 0) or negative error code.
fn encode_frame(
  samples: &[i32],
  sample_start: usize,
  n_samples: usize,
  channels: usize,
  bps: u32,
  sample_rate: u32,
  frame_num: u64,
  crc8_tbl: &[u8],
  crc16_tbl: &[u16],
  out: &mut [u8],
  out_off: usize,
  fstats: &mut [u64]
) -> i64
  requires fstats.len() >= 8usize
  requires n_samples >= 1usize
{
  for i in 0usize..8usize { fstats[i] = 0u64 }

  region fr {
    let mut bw = alloc<u64>(4usize) in fr
    bw_msb_init(bw, out_off)

    if channels == 1usize {
      let mut ch0 = alloc<i64>(n_samples) in fr
      for i in 0usize..n_samples { ch0[i] = samples[sample_start + i] as i64 }

      let mut p0 = alloc<u64>(6usize) in fr
      let mut c0 = alloc<i64>(16usize) in fr
      let mut pk0 = alloc<u32>(16usize) in fr
      let mut pr0 = alloc<u32>(16usize) in fr
      let _b0: u64 = plan_subframe(ch0, n_samples, bps, p0, c0, pk0, pr0)

      write_frame_header(out, bw, out_off, n_samples, sample_rate, CH_INDEP_1, bps, frame_num, crc8_tbl)

      emit_subframe(out, bw, ch0, n_samples, bps, p0, c0, pk0, pr0)
      let k0: usize = p0[0] as usize
      if k0 >= 4usize { return ERR_BAD_SUBFRAME as i64 }
      fstats[k0] = fstats[k0] + 1u64
      fstats[4usize] = 1u64
    } else {
      // Stereo: prepare L, R, Mid, Side
      let mut left = alloc<i64>(n_samples) in fr
      let mut right = alloc<i64>(n_samples) in fr
      let mut mid = alloc<i64>(n_samples) in fr
      let mut side = alloc<i64>(n_samples) in fr
      for i in 0usize..n_samples {
        let idx: usize = (sample_start + i) * 2usize
        let l: i64 = samples[idx] as i64
        let r: i64 = samples[idx + 1usize] as i64
        left[i] = l
        right[i] = r
        side[i] = l - r
        mid[i] = (l + r) >> 1i64
      }

      let mut p_l = alloc<u64>(6usize) in fr
      let mut c_l = alloc<i64>(16usize) in fr
      let mut pk_l = alloc<u32>(16usize) in fr
      let mut pr_l = alloc<u32>(16usize) in fr
      let b_l: u64 = plan_subframe(left, n_samples, bps, p_l, c_l, pk_l, pr_l)

      let mut p_r = alloc<u64>(6usize) in fr
      let mut c_r = alloc<i64>(16usize) in fr
      let mut pk_r = alloc<u32>(16usize) in fr
      let mut pr_r = alloc<u32>(16usize) in fr
      let b_r: u64 = plan_subframe(right, n_samples, bps, p_r, c_r, pk_r, pr_r)

      let mut p_m = alloc<u64>(6usize) in fr
      let mut c_m = alloc<i64>(16usize) in fr
      let mut pk_m = alloc<u32>(16usize) in fr
      let mut pr_m = alloc<u32>(16usize) in fr
      let b_m: u64 = plan_subframe(mid, n_samples, bps, p_m, c_m, pk_m, pr_m)

      let mut p_s = alloc<u64>(6usize) in fr
      let mut c_s = alloc<i64>(16usize) in fr
      let mut pk_s = alloc<u32>(16usize) in fr
      let mut pr_s = alloc<u32>(16usize) in fr
      let b_s: u64 = plan_subframe(side, n_samples, bps + 1u32, p_s, c_s, pk_s, pr_s)

      let cost_indep: u64 = b_l + b_r
      let cost_ls: u64 = b_l + b_s
      let cost_rs: u64 = b_s + b_r
      let cost_ms: u64 = b_m + b_s

      let mut ch_asgn: u32 = CH_INDEP_2
      let mut best_cost: u64 = cost_indep
      if cost_ls < best_cost { best_cost = cost_ls; ch_asgn = CH_LEFT_SIDE }
      if cost_rs < best_cost { best_cost = cost_rs; ch_asgn = CH_RIGHT_SIDE }
      if cost_ms < best_cost { best_cost = cost_ms; ch_asgn = CH_MID_SIDE }

      write_frame_header(out, bw, out_off, n_samples, sample_rate, ch_asgn, bps, frame_num, crc8_tbl)

      if ch_asgn == CH_INDEP_2 {
        emit_subframe(out, bw, left, n_samples, bps, p_l, c_l, pk_l, pr_l)
        emit_subframe(out, bw, right, n_samples, bps, p_r, c_r, pk_r, pr_r)
        let kl: usize = p_l[0] as usize
        let kr: usize = p_r[0] as usize
        if kl >= 4usize || kr >= 4usize { return ERR_BAD_SUBFRAME as i64 }
        fstats[kl] = fstats[kl] + 1u64
        fstats[kr] = fstats[kr] + 1u64
        fstats[4usize] = 1u64
      } else if ch_asgn == CH_LEFT_SIDE {
        emit_subframe(out, bw, left, n_samples, bps, p_l, c_l, pk_l, pr_l)
        emit_subframe(out, bw, side, n_samples, bps + 1u32, p_s, c_s, pk_s, pr_s)
        let kl: usize = p_l[0] as usize
        let ks: usize = p_s[0] as usize
        if kl >= 4usize || ks >= 4usize { return ERR_BAD_SUBFRAME as i64 }
        fstats[kl] = fstats[kl] + 1u64
        fstats[ks] = fstats[ks] + 1u64
        fstats[5usize] = 1u64
      } else if ch_asgn == CH_RIGHT_SIDE {
        emit_subframe(out, bw, side, n_samples, bps + 1u32, p_s, c_s, pk_s, pr_s)
        emit_subframe(out, bw, right, n_samples, bps, p_r, c_r, pk_r, pr_r)
        let ks: usize = p_s[0] as usize
        let kr: usize = p_r[0] as usize
        if ks >= 4usize || kr >= 4usize { return ERR_BAD_SUBFRAME as i64 }
        fstats[ks] = fstats[ks] + 1u64
        fstats[kr] = fstats[kr] + 1u64
        fstats[6usize] = 1u64
      } else {
        emit_subframe(out, bw, mid, n_samples, bps, p_m, c_m, pk_m, pr_m)
        emit_subframe(out, bw, side, n_samples, bps + 1u32, p_s, c_s, pk_s, pr_s)
        let km: usize = p_m[0] as usize
        let ks: usize = p_s[0] as usize
        if km >= 4usize || ks >= 4usize { return ERR_BAD_SUBFRAME as i64 }
        fstats[km] = fstats[km] + 1u64
        fstats[ks] = fstats[ks] + 1u64
        fstats[7usize] = 1u64
      }
    }

    bw_msb_align_zero(out, bw)
    if bw[3] != 0u64 { return ERR_CAP_EXCEEDED as i64 }
    let body_end: usize = bw[0] as usize
    let c16: u16 = crc16_calc(crc16_tbl, out, out_off, body_end)
    if body_end + 2usize > out.len() { return ERR_CAP_EXCEEDED as i64 }
    wr_u16_be(out, body_end, c16)
    ((body_end + 2usize) - out_off) as i64
  }
}

// ============================================================================
// 6. Full RFC 9639 FLAC Container Encoder (1c or 15c parallel frames)
// ============================================================================

fn write_flac_headers(
  out: &mut [u8],
  min_bs: usize,
  max_bs: usize,
  min_fs: usize,
  max_fs: usize,
  sample_rate: u32,
  channels: usize,
  bps: u32,
  total_samples: usize,
  out_md5: &[u8],
  n_frames: usize,
  n_seek: usize,
  block_size: usize,
  foffs: &[usize]
) -> ()
  requires out_md5.len() >= 16usize
{
  let seek_len: usize = n_seek * 18usize
  let vc_len: usize = 4usize + 14usize + 4usize + 4usize + 18usize
  let pad_len: usize = 64usize
  wr_u32_le(out, 0usize, 0x43614c66u32)
  let mut p: usize = 4usize
  out[p] = 0u8; p = p + 1usize
  wr_u24_be(out, p, 34u32); p = p + 3usize
  wr_u16_be(out, p, min_bs as u16); p = p + 2usize
  wr_u16_be(out, p, max_bs as u16); p = p + 2usize
  wr_u24_be(out, p, min_fs as u32); p = p + 3usize
  wr_u24_be(out, p, max_fs as u32); p = p + 3usize
  let sr20: u64 = (sample_rate as u64) & 1048575u64
  let ch3: u64 = ((channels - 1usize) as u64) & 7u64
  let bp5: u64 = ((bps - 1u32) as u64) & 31u64
  let ts36: u64 = (total_samples as u64) & 68719476735u64
  let packed: u64 = (sr20 << 44u64) | (ch3 << 41u64) | (bp5 << 36u64) | ts36
  wr_u64_be(out, p, packed); p = p + 8usize
  for i in 0usize..16usize { out[p + i] = out_md5[i] }
  p = p + 16usize
  if n_seek > 0usize {
    out[p] = 3u8; p = p + 1usize
    wr_u24_be(out, p, seek_len as u32); p = p + 3usize
    for si in 0usize..n_seek {
      let fi: usize = (si * n_frames) / n_seek
      let samp_num: u64 = (fi * block_size) as u64
      let mut n_s: usize = total_samples - (fi * block_size)
      if n_s > block_size { n_s = block_size }
      wr_u64_be(out, p, samp_num); p = p + 8usize
      wr_u64_be(out, p, foffs[fi] as u64); p = p + 8usize
      wr_u16_be(out, p, n_s as u16); p = p + 2usize
    }
  }
  out[p] = 4u8; p = p + 1usize
  wr_u24_be(out, p, vc_len as u32); p = p + 3usize
  wr_u32_le(out, p, 14u32); p = p + 4usize
  wr_u32_le(out, p, 0x73616870u32)
  wr_u32_le(out, p + 4usize, 0x6c665f65u32)
  wr_u32_le(out, p + 8usize, 0x31206361u32)
  out[p + 12usize] = 46u8; out[p + 13usize] = 48u8
  p = p + 14usize
  wr_u32_le(out, p, 1u32); p = p + 4usize
  wr_u32_le(out, p, 18u32); p = p + 4usize
  wr_u32_le(out, p, 0x4f434e45u32)
  wr_u32_le(out, p + 4usize, 0x3d524544u32)
  wr_u32_le(out, p + 8usize, 0x73616870u32)
  wr_u32_le(out, p + 12usize, 0x6c665f65u32)
  out[p + 16usize] = 97u8; out[p + 17usize] = 99u8
  p = p + 18usize
  out[p] = 129u8; p = p + 1usize
  wr_u24_be(out, p, pad_len as u32); p = p + 3usize
  for i in 0usize..pad_len { out[p + i] = 0u8 }
}

fn encode_flac_stream_1c(
  samples: &[i32],
  total_samples: usize,
  channels: usize,
  bps: u32,
  sample_rate: u32,
  block_size: usize,
  crc8_tbl: &[u8],
  crc16_tbl: &[u16],
  out: &mut [u8],
  out_md5: &mut [u8],
  stats: &mut [u64]
) -> i64
  requires out_md5.len() >= 16usize
  requires stats.len() >= 12usize
{
  if channels < 1usize || channels > MAX_CHANNELS { return ERR_BAD_STREAMINFO as i64 }
  if bps != 16u32 && bps != 24u32 { return ERR_BAD_STREAMINFO as i64 }
  if block_size < MIN_BLOCK_SIZE || block_size > MAX_BLOCK_SIZE { return ERR_BAD_STREAMINFO as i64 }

  for i in 0usize..12usize { stats[i] = 0u64 }
  md5_pcm_samples(samples, total_samples, channels, bps as usize, out_md5)

  let n_frames: usize = if total_samples == 0usize {
    0usize
  } else {
    (total_samples + block_size - 1usize) / block_size
  }

  let n_seek: usize = if n_frames > 64usize { 64usize } else { n_frames }
  let seek_len: usize = n_seek * 18usize
  let vc_len: usize = 4usize + 14usize + 4usize + 4usize + 18usize
  let pad_len: usize = 64usize
  let seek_hdr: usize = if n_seek > 0usize { 4usize + seek_len } else { 0usize }
  let meta_total: usize = 4usize + (4usize + 34usize) + seek_hdr + (4usize + vc_len) + (4usize + pad_len)
  if meta_total > out.len() { return ERR_CAP_EXCEEDED as i64 }

  region er {
    let mut foffs = alloc<usize>(if n_frames > 0usize { n_frames } else { 1usize }) in er
    let mut fs_tmp = alloc<u64>(8usize) in er

    let mut min_bs: usize = block_size
    let mut max_bs: usize = block_size
    let mut min_fs: usize = 16777215usize
    let mut max_fs: usize = 0usize
    let mut total_frame_bytes: usize = 0usize

    if n_frames > 0usize {
      let mut cur_off: usize = meta_total
      for fi in 0usize..n_frames {
        let s_start: usize = fi * block_size
        let mut n_s: usize = total_samples - s_start
        if n_s > block_size { n_s = block_size }
        if n_s < min_bs { min_bs = n_s }
        if n_s < 1usize { return ERR_BAD_SAMPLES as i64 }
        let fl: i64 = encode_frame(
          samples, s_start, n_s, channels, bps, sample_rate, fi as u64,
          crc8_tbl, crc16_tbl, out, cur_off, fs_tmp
        )
        if fl < 0i64 { return fl }
        let fl_u: usize = fl as usize
        foffs[fi] = cur_off - meta_total
        if fl_u < min_fs { min_fs = fl_u }
        if fl_u > max_fs { max_fs = fl_u }
        for k in 0usize..8usize { stats[k] = stats[k] + fs_tmp[k] }
        cur_off = cur_off + fl_u
      }
      total_frame_bytes = cur_off - meta_total
      if n_frames == 1usize { max_bs = total_samples; min_bs = total_samples }
    } else {
      min_fs = 0usize; max_fs = 0usize
    }

    let total_len: usize = meta_total + total_frame_bytes
    stats[8usize] = n_frames as u64
    stats[9usize] = min_fs as u64
    stats[10usize] = max_fs as u64

    write_flac_headers(
      out, min_bs, max_bs, min_fs, max_fs, sample_rate, channels, bps,
      total_samples, out_md5, n_frames, n_seek, block_size, foffs
    )
    stats[11usize] = fnv1a_bytes(out, 0usize, total_len)
    total_len as i64
  }
}

#tile(15, 15)
fn encode_flac_stream(
  samples: &[i32],
  total_samples: usize,
  channels: usize,
  bps: u32,
  sample_rate: u32,
  block_size: usize,
  jobs: usize,
  crc8_tbl: &[u8],
  crc16_tbl: &[u16],
  out: &mut [u8],
  out_md5: &mut [u8],
  stats: &mut [u64]
) -> i64
  requires out_md5.len() >= 16usize
  requires stats.len() >= 12usize
{
  if channels < 1usize || channels > MAX_CHANNELS { return ERR_BAD_STREAMINFO as i64 }
  if bps != 16u32 && bps != 24u32 { return ERR_BAD_STREAMINFO as i64 }
  if block_size < MIN_BLOCK_SIZE || block_size > MAX_BLOCK_SIZE { return ERR_BAD_STREAMINFO as i64 }

  for i in 0usize..12usize { stats[i] = 0u64 }
  md5_pcm_samples(samples, total_samples, channels, bps as usize, out_md5)

  let n_frames: usize = if total_samples == 0usize {
    0usize
  } else {
    (total_samples + block_size - 1usize) / block_size
  }

  // Max per-frame encoded size (worst-case verbatim + headers)
  let max_frame_cap: usize = 64usize + block_size * channels * 4usize
  let n_seek: usize = if n_frames > 64usize { 64usize } else { n_frames }
  let seek_len: usize = n_seek * 18usize
  // VORBIS_COMMENT: vendor="phase_flac 1.0" (14B) + 1 comment "ENCODER=phase_flac" (18B)
  let vc_len: usize = 4usize + 14usize + 4usize + 4usize + 18usize
  let pad_len: usize = 64usize

  let seek_hdr: usize = if n_seek > 0usize { 4usize + seek_len } else { 0usize }
  let meta_total: usize = 4usize + (4usize + 34usize) + seek_hdr + (4usize + vc_len) + (4usize + pad_len)

  if meta_total > out.len() { return ERR_CAP_EXCEEDED as i64 }

  region er {
    let mut flens = alloc<i64>(if n_frames > 0usize { n_frames } else { 1usize }) in er
    let mut foffs = alloc<usize>(if n_frames > 0usize { n_frames } else { 1usize }) in er
    let mut per_fstats = alloc<u64>(if n_frames > 0usize { n_frames * 8usize } else { 8usize }) in er

    let mut min_bs: usize = block_size
    let mut max_bs: usize = block_size
    let mut min_fs: usize = 16777215usize
    let mut max_fs: usize = 0usize
    let mut total_frame_bytes: usize = 0usize

    if n_frames > 0usize {
      if jobs <= 1usize || n_frames <= 1usize {
        let mut cur_off: usize = meta_total
        let mut fs_tmp = alloc<u64>(8usize) in er
        for fi in 0usize..n_frames {
          let s_start: usize = fi * block_size
          let mut n_s: usize = total_samples - s_start
          if n_s > block_size { n_s = block_size }
          if n_s < min_bs { min_bs = n_s }
          if n_s < 1usize { return ERR_BAD_SAMPLES as i64 }
          let fl: i64 = encode_frame(
            samples, s_start, n_s, channels, bps, sample_rate, fi as u64,
            crc8_tbl, crc16_tbl, out, cur_off, fs_tmp
          )
          if fl < 0i64 { return fl }
          flens[fi] = fl
          foffs[fi] = cur_off - meta_total
          for k in 0usize..8usize { per_fstats[fi * 8usize + k] = fs_tmp[k] }
          cur_off = cur_off + (fl as usize)
        }
        total_frame_bytes = cur_off - meta_total
      } else {
        // Parallel frame encoding into per-frame slots
        let par_buf_sz: usize = n_frames * max_frame_cap
        let mut pbuf = alloc<u8>(par_buf_sz) in er
        par for fi in 0usize..n_frames {
          let s_start: usize = fi * block_size
          let mut n_s: usize = total_samples - s_start
          if n_s > block_size { n_s = block_size }
          let slot_off: usize = fi * max_frame_cap
          region lr {
            let mut fs_loc = alloc<u64>(8usize) in lr
            if n_s < 1usize {
              flens[fi] = ERR_BAD_SAMPLES as i64
            } else {
              let fl: i64 = encode_frame(
                samples, s_start, n_s, channels, bps, sample_rate, fi as u64,
                crc8_tbl, crc16_tbl, &mut pbuf[slot_off..(slot_off + max_frame_cap)], 0usize, fs_loc
              )
              flens[fi] = fl
            }
            for k in 0usize..8usize { per_fstats[fi * 8usize + k] = fs_loc[k] }
          }
        }
        let mut cur_off: usize = meta_total
        for fi in 0usize..n_frames {
          let fl: i64 = flens[fi]
          if fl < 0i64 { return fl }
          let fl_u: usize = fl as usize
          if cur_off + fl_u > out.len() { return ERR_CAP_EXCEEDED as i64 }
          foffs[fi] = cur_off - meta_total
          let slot_off: usize = fi * max_frame_cap
          for b in 0usize..fl_u { out[cur_off + b] = pbuf[slot_off + b] }
          cur_off = cur_off + fl_u
          let s_start: usize = fi * block_size
          let mut n_s: usize = total_samples - s_start
          if n_s > block_size { n_s = block_size }
          if n_s < min_bs { min_bs = n_s }
        }
        total_frame_bytes = cur_off - meta_total
      }

      for fi in 0usize..n_frames {
        let fl_u: usize = flens[fi] as usize
        if fl_u < min_fs { min_fs = fl_u }
        if fl_u > max_fs { max_fs = fl_u }
        for k in 0usize..8usize {
          stats[k] = stats[k] + per_fstats[fi * 8usize + k]
        }
      }
      if n_frames == 1usize {
        max_bs = total_samples
        min_bs = total_samples
      }
    } else {
      min_bs = block_size
      max_bs = block_size
      min_fs = 0usize
      max_fs = 0usize
    }

    stats[8usize] = n_frames as u64
    stats[9usize] = min_fs as u64
    stats[10usize] = max_fs as u64
    stats[11usize] = (meta_total + total_frame_bytes) as u64

    write_flac_headers(
      out, min_bs, max_bs, min_fs, max_fs, sample_rate, channels, bps,
      total_samples, out_md5, n_frames, n_seek, block_size, foffs
    )
    (meta_total + total_frame_bytes) as i64
  }
}

// ============================================================================
// 7. Fail-Closed RFC 9639 FLAC Decoder & Verifier
// ============================================================================

fn decode_rice_residual(
  buf: &[u8],
  rst: &mut [u64],
  block_size: usize,
  pred_order: usize,
  res: &mut [i64]
) -> i32
  requires rst.len() >= 5usize
  requires block_size <= res.len()
{
  let method: u64 = br_get(buf, rst, 2u32)
  if rst[4] != 0u64 || method > 1u64 { return ERR_BAD_RESIDUAL }
  let porder: u32 = br_get(buf, rst, 4u32) as u32
  if rst[4] != 0u64 || porder > 15u32 { return ERR_BAD_RESIDUAL }

  let np: usize = 1usize << (porder as usize)
  if (block_size % np) != 0usize { return ERR_BAD_RESIDUAL }
  let part_sz: usize = block_size / np
  if part_sz < pred_order { return ERR_BAD_RESIDUAL }

  let param_bits: u32 = if method == 1u64 { 5u32 } else { 4u32 }
  let esc_k: u64 = if method == 1u64 { 31u64 } else { 15u64 }

  let mut p_pos: usize = rst[0] as usize
  let mut acc: u64 = rst[1]
  let mut nb: u64 = rst[2]
  let end_p: usize = rst[3] as usize
  let mut err: u64 = rst[4]
  let mut idx: usize = 0usize
  for p in 0usize..np {
    let cnt: usize = if p == 0usize { part_sz - pred_order } else { part_sz }
    while nb < 5u64 && p_pos < end_p {
      acc = (acc << 8u64) | (buf[p_pos] as u64)
      p_pos = p_pos + 1usize
      nb = nb + 8u64
    }
    if nb < (param_bits as u64) { return ERR_TRUNC }
    let pb64: u64 = param_bits as u64
    nb = nb - pb64
    let k: u64 = (acc >> nb) & ((1u64 << pb64) - 1u64)
    if k == esc_k {
      rst[0] = p_pos as u64; rst[1] = acc; rst[2] = nb; rst[4] = err
      let rb: u32 = br_get(buf, rst, 5u32) as u32
      if rst[4] != 0u64 || rb > 32u32 { return ERR_BAD_RESIDUAL }
      if rb == 0u32 {
        for i in idx..(idx + cnt) { res[i] = 0i64 }
      } else {
        for i in idx..(idx + cnt) {
          res[i] = br_get_signed(buf, rst, rb)
          if rst[4] != 0u64 { return ERR_TRUNC }
        }
      }
      p_pos = rst[0] as usize; acc = rst[1]; nb = rst[2]; err = rst[4]
    } else {
      let k_mask: u64 = if k == 0u64 { 0u64 } else { (1u64 << k) - 1u64 }
      for i in idx..(idx + cnt) {
        let mut q: u64 = 0u64
        while true {
          if nb == 0u64 {
            while nb <= 56u64 && p_pos < end_p {
              acc = (acc << 8u64) | (buf[p_pos] as u64)
              p_pos = p_pos + 1usize
              nb = nb + 8u64
            }
            if nb == 0u64 { return ERR_TRUNC }
          }
          nb = nb - 1u64
          if ((acc >> nb) & 1u64) != 0u64 { break }
          q = q + 1u64
          if q > 1048576u64 { return ERR_TRUNC }
        }
        let mut rem: u64 = 0u64
        if k > 0u64 {
          if nb < k {
            while nb <= 56u64 && p_pos < end_p {
              acc = (acc << 8u64) | (buf[p_pos] as u64)
              p_pos = p_pos + 1usize
              nb = nb + 8u64
            }
            if nb < k { return ERR_TRUNC }
          }
          nb = nb - k
          rem = (acc >> nb) & k_mask
        }
        let u: u64 = (q << k) | rem
        res[i] = unfold_signed(u)
      }
    }
    idx = idx + cnt
  }
  rst[0] = p_pos as u64; rst[1] = acc; rst[2] = nb; rst[4] = err
  FLAC_OK
}

fn decode_subframe(
  buf: &[u8],
  rst: &mut [u64],
  block_size: usize,
  sbps_in: u32,
  out_s: &mut [i64],
  res: &mut [i64],
  coeffs: &mut [i64],
  pred_counts: &mut [u64]
) -> i32
  requires rst.len() >= 5usize
  requires block_size <= out_s.len()
  requires block_size <= res.len()
  requires coeffs.len() >= 32usize
  requires pred_counts.len() >= 4usize
{
  let pad: u64 = br_get(buf, rst, 1u32)
  let stype: u64 = br_get(buf, rst, 6u32)
  let wasted_flag: u64 = br_get(buf, rst, 1u32)
  if rst[4] != 0u64 || pad != 0u64 { return ERR_BAD_SUBFRAME }

  let mut wasted: u32 = 0u32
  if wasted_flag != 0u64 {
    let wq: u64 = br_get_unary(buf, rst)
    if rst[4] != 0u64 { return ERR_BAD_SUBFRAME }
    wasted = (wq + 1u64) as u32
    if wasted >= sbps_in { return ERR_BAD_SUBFRAME }
  }
  let sbps: u32 = sbps_in - wasted

  if stype == 0u64 {
    // CONSTANT
    let v: i64 = br_get_signed(buf, rst, sbps)
    if rst[4] != 0u64 { return ERR_TRUNC }
    for i in 0usize..block_size { out_s[i] = v }
    pred_counts[0usize] = pred_counts[0usize] + 1u64
  } else if stype == 1u64 {
    // VERBATIM
    for i in 0usize..block_size {
      out_s[i] = br_get_signed(buf, rst, sbps)
      if rst[4] != 0u64 { return ERR_TRUNC }
    }
    pred_counts[1usize] = pred_counts[1usize] + 1u64
  } else if stype >= 8u64 && stype <= 12u64 {
    // FIXED order 0..4
    let ord: usize = (stype - 8u64) as usize
    if ord > block_size { return ERR_BAD_SUBFRAME }
    for i in 0usize..ord {
      out_s[i] = br_get_signed(buf, rst, sbps)
      if rst[4] != 0u64 { return ERR_TRUNC }
    }
    let rc: i32 = decode_rice_residual(buf, rst, block_size, ord, res)
    if rc != FLAC_OK { return rc }
    if ord == 0usize {
      for i in 0usize..block_size { out_s[i] = res[i] }
    } else if ord == 1usize {
      for i in 1usize..block_size { out_s[i] = out_s[i - 1usize] + res[i - 1usize] }
    } else if ord == 2usize {
      for i in 2usize..block_size { out_s[i] = 2i64 * out_s[i - 1usize] - out_s[i - 2usize] + res[i - 2usize] }
    } else if ord == 3usize {
      for i in 3usize..block_size {
        out_s[i] = 3i64 * out_s[i - 1usize] - 3i64 * out_s[i - 2usize] + out_s[i - 3usize] + res[i - 3usize]
      }
    } else {
      for i in 4usize..block_size {
        out_s[i] = 4i64 * out_s[i - 1usize] - 6i64 * out_s[i - 2usize] + 4i64 * out_s[i - 3usize] - out_s[i - 4usize] + res[i - 4usize]
      }
    }
    pred_counts[2usize] = pred_counts[2usize] + 1u64
  } else if stype >= 32u64 && stype <= 63u64 {
    // LPC order 1..32
    let ord: usize = ((stype - 32u64) + 1u64) as usize
    if ord > block_size || ord > MAX_DEC_LPC_ORDER { return ERR_BAD_SUBFRAME }
    for i in 0usize..ord {
      out_s[i] = br_get_signed(buf, rst, sbps)
      if rst[4] != 0u64 { return ERR_TRUNC }
    }
    let prec_m1: u32 = br_get(buf, rst, 4u32) as u32
    if rst[4] != 0u64 || prec_m1 == 15u32 { return ERR_BAD_SUBFRAME }
    let prec: u32 = prec_m1 + 1u32
    let qlp_shift: i64 = br_get_signed(buf, rst, 5u32)
    if rst[4] != 0u64 || qlp_shift < 0i64 { return ERR_BAD_SUBFRAME }

    for j in 0usize..ord {
      coeffs[j] = br_get_signed(buf, rst, prec)
      if rst[4] != 0u64 { return ERR_TRUNC }
    }
    let rc: i32 = decode_rice_residual(buf, rst, block_size, ord, res)
    if rc != FLAC_OK { return rc }
    for i in ord..block_size {
      let mut sum: i64 = 0i64
      for j in 0usize..ord {
        sum = sum + coeffs[j] * out_s[i - 1usize - j]
      }
      out_s[i] = (sum >> qlp_shift) + res[i - ord]
    }
    pred_counts[3usize] = pred_counts[3usize] + 1u64
  } else {
    return ERR_BAD_SUBFRAME
  }

  if wasted > 0u32 {
    let ws: i64 = wasted as i64
    for i in 0usize..block_size {
      out_s[i] = out_s[i] << ws
    }
  }
  FLAC_OK
}

// Parse FLAC header + STREAMINFO + metadata blocks.
// Writes info[0..8]:
//   [0]=min_bs, [1]=max_bs, [2]=sample_rate, [3]=channels, [4]=bps,
//   [5]=total_samples, [6]=frames_start_offset, [7]=meta_block_count
// Writes expected 16-byte MD5 into exp_md5[0..16].
fn parse_flac_metadata(
  buf: &[u8],
  flen: usize,
  info: &mut [u64],
  exp_md5: &mut [u8]
) -> i32
  requires flen <= buf.len()
  requires info.len() >= 8usize
  requires exp_md5.len() >= 16usize
{
  if flen < 42usize { return ERR_TRUNC }
  if buf[0] != 102u8 || buf[1] != 76u8 || buf[2] != 97u8 || buf[3] != 67u8 {
    return ERR_BAD_MAGIC
  }

  let mut p: usize = 4usize
  let mut is_last: bool = false
  let mut first: bool = true
  let mut n_meta: u64 = 0u64

  while !is_last {
    if p + 4usize > flen { return ERR_TRUNC }
    let hdr: u8 = buf[p]
    is_last = (hdr & 128u8) != 0u8
    let btype: u8 = hdr & 127u8
    let blen: usize = rd_u24_be(buf, p + 1usize) as usize
    p = p + 4usize
    if btype == 127u8 { return ERR_BAD_META }
    if p + blen > flen { return ERR_TRUNC }

    if first {
      if btype != 0u8 || blen != 34usize { return ERR_BAD_STREAMINFO }
      let min_bs: u64 = rd_u16_be(buf, p) as u64
      let max_bs: u64 = rd_u16_be(buf, p + 2usize) as u64
      if min_bs < 16u64 || max_bs < min_bs { return ERR_BAD_STREAMINFO }
      let packed: u64 = ((rd_u32_be(buf, p + 10usize) as u64) << 32u64) | (rd_u32_be(buf, p + 14usize) as u64)
      let sr: u64 = (packed >> 44u64) & 1048575u64
      let ch: u64 = ((packed >> 41u64) & 7u64) + 1u64
      let bps: u64 = ((packed >> 36u64) & 31u64) + 1u64
      let ts: u64 = packed & 68719476735u64
      if sr == 0u64 || ch < 1u64 || ch > 2u64 || (bps != 16u64 && bps != 24u64) {
        return ERR_BAD_STREAMINFO
      }
      info[0] = min_bs
      info[1] = max_bs
      info[2] = sr
      info[3] = ch
      info[4] = bps
      info[5] = ts
      for i in 0usize..16usize { exp_md5[i] = buf[p + 18usize + i] }
      first = false
    } else if btype == 3u8 {
      // SEEKTABLE: length must be multiple of 18
      if (blen % 18usize) != 0usize { return ERR_BAD_META }
    } else if btype == 4u8 {
      // VORBIS_COMMENT: validate lengths stay in block
      if blen < 8usize { return ERR_BAD_META }
      let vlen: usize = rd_u32_le(buf, p) as usize
      if 4usize + vlen + 4usize > blen { return ERR_BAD_META }
      let mut vp: usize = p + 4usize + vlen
      let n_comm: usize = rd_u32_le(buf, vp) as usize
      vp = vp + 4usize
      for _ci in 0usize..n_comm {
        if vp + 4usize > p + blen { return ERR_BAD_META }
        let cl: usize = rd_u32_le(buf, vp) as usize
        vp = vp + 4usize
        if vp + cl > p + blen { return ERR_BAD_META }
        vp = vp + cl
      }
    }
    p = p + blen
    n_meta = n_meta + 1u64
  }

  info[6] = p as u64
  info[7] = n_meta
  FLAC_OK
}

// Decode full FLAC stream into out_samples[0..(total_samples * channels)].
// Verifies CRC-8, CRC-16, alignment padding, sample count, and STREAMINFO MD5.
// Writes decode stats into dstats[0..10]:
//   [0..4]=const/verb/fixed/lpc, [4..8]=indep/ls/rs/ms, [8]=n_frames, [9]=decoded_samples
fn decode_flac_stream(
  buf: &[u8],
  flen: usize,
  crc8_tbl: &[u8],
  crc16_tbl: &[u16],
  out_samples: &mut [i32],
  info: &mut [u64],
  got_md5: &mut [u8],
  dstats: &mut [u64]
) -> i32
  requires flen <= buf.len()
  requires info.len() >= 8usize
  requires got_md5.len() >= 16usize
  requires dstats.len() >= 10usize
{
  for i in 0usize..10usize { dstats[i] = 0u64 }

  region dr {
    let mut exp_md5 = alloc<u8>(16usize) in dr
    let mrc: i32 = parse_flac_metadata(buf, flen, info, exp_md5)
    if mrc != FLAC_OK { return mrc }

    let si_sr: u64 = info[2]
    let si_ch: usize = info[3] as usize
    let si_bps: u32 = info[4] as u32
    let si_ts: usize = info[5] as usize
    let mut p: usize = info[6] as usize

    let mut rst = alloc<u64>(5usize) in dr
    let max_bs_alloc: usize = if info[1] > 0u64 && (info[1] as usize) <= MAX_BLOCK_SIZE { info[1] as usize } else { MAX_BLOCK_SIZE }
    let mut ch0 = alloc<i64>(max_bs_alloc) in dr
    let mut ch1 = alloc<i64>(max_bs_alloc) in dr
    let mut dec_res = alloc<i64>(max_bs_alloc) in dr
    let mut dec_coeffs = alloc<i64>(MAX_DEC_LPC_ORDER) in dr

    let mut decoded_samples: usize = 0usize
    let mut n_frames: u64 = 0u64

    while p < flen {
      let frame_start: usize = p
      br_init(rst, p, flen)

      let sync: u64 = br_get(buf, rst, 14u32)
      let res0: u64 = br_get(buf, rst, 1u32)
      let _var_bs: u64 = br_get(buf, rst, 1u32)
      if rst[4] != 0u64 || sync != 16382u64 || res0 != 0u64 { return ERR_BAD_SYNC }

      let bs_c: u32 = br_get(buf, rst, 4u32) as u32
      let sr_c: u32 = br_get(buf, rst, 4u32) as u32
      let ch_c: u32 = br_get(buf, rst, 4u32) as u32
      let bp_c: u32 = br_get(buf, rst, 3u32) as u32
      let res1: u64 = br_get(buf, rst, 1u32)
      if rst[4] != 0u64 || res1 != 0u64 || bs_c == 0u32 || sr_c == 15u32 || bp_c == 3u32 || ch_c > 10u32 {
        return ERR_BAD_FRAME_HDR
      }

      let _fnum: i64 = br_get_utf8_u64(buf, rst)
      if _fnum < 0i64 || rst[4] != 0u64 { return ERR_BAD_FRAME_HDR }

      let mut bs: usize = 0usize
      if bs_c == 1u32 { bs = 192usize }
      else if bs_c >= 2u32 && bs_c <= 5u32 { bs = 576usize << ((bs_c - 2u32) as usize) }
      else if bs_c == 6u32 { bs = (br_get(buf, rst, 8u32) as usize) + 1usize }
      else if bs_c == 7u32 { bs = (br_get(buf, rst, 16u32) as usize) + 1usize }
      else { bs = 256usize << ((bs_c - 8u32) as usize) }
      if rst[4] != 0u64 || bs == 0usize || bs > MAX_BLOCK_SIZE { return ERR_BAD_FRAME_HDR }

      // Optional sample rate
      if sr_c == 12u32 {
        let _sr8: u64 = br_get(buf, rst, 8u32)
      } else if sr_c == 13u32 || sr_c == 14u32 {
        let _sr16: u64 = br_get(buf, rst, 16u32)
      }
      if rst[4] != 0u64 { return ERR_BAD_FRAME_HDR }
      let _unused_sr: u64 = si_sr

      let f_ch: usize = if ch_c <= 7u32 { (ch_c + 1u32) as usize } else { 2usize }
      if f_ch != si_ch { return ERR_BAD_FRAME_HDR }

      let mut f_bps: u32 = si_bps
      if bp_c == 1u32 { f_bps = 8u32 }
      else if bp_c == 2u32 { f_bps = 12u32 }
      else if bp_c == 4u32 { f_bps = 16u32 }
      else if bp_c == 5u32 { f_bps = 20u32 }
      else if bp_c == 6u32 { f_bps = 24u32 }
      else if bp_c == 7u32 { f_bps = 32u32 }
      if f_bps != si_bps { return ERR_BAD_FRAME_HDR }

      let hdr_end: usize = br_byte_pos(rst)
      let got_c8: u8 = br_get(buf, rst, 8u32) as u8
      if rst[4] != 0u64 { return ERR_TRUNC }
      let exp_c8: u8 = crc8_calc(crc8_tbl, buf, frame_start, hdr_end)
      if got_c8 != exp_c8 { return ERR_BAD_CRC8 }

      if (decoded_samples + bs) * si_ch > out_samples.len() {
        return ERR_CAP_EXCEEDED
      }

      if bs > max_bs_alloc || bs > ch0.len() || bs > ch1.len() || bs > dec_res.len() { return ERR_BAD_FRAME_HDR }

      if si_ch == 1usize {
        let rc0: i32 = decode_subframe(buf, rst, bs, f_bps, ch0, dec_res, dec_coeffs, dstats)
        if rc0 != FLAC_OK { return rc0 }
        for i in 0usize..bs {
          out_samples[decoded_samples + i] = ch0[i] as i32
        }
        dstats[4usize] = dstats[4usize] + 1u64
      } else {
        let b0: u32 = if ch_c == CH_RIGHT_SIDE { f_bps + 1u32 } else { f_bps }
        let b1: u32 = if ch_c == CH_LEFT_SIDE || ch_c == CH_MID_SIDE { f_bps + 1u32 } else { f_bps }
        let rc0: i32 = decode_subframe(buf, rst, bs, b0, ch0, dec_res, dec_coeffs, dstats)
        if rc0 != FLAC_OK { return rc0 }
        let rc1: i32 = decode_subframe(buf, rst, bs, b1, ch1, dec_res, dec_coeffs, dstats)
        if rc1 != FLAC_OK { return rc1 }

        if ch_c == CH_INDEP_2 {
          for i in 0usize..bs {
            let idx: usize = (decoded_samples + i) * 2usize
            out_samples[idx] = ch0[i] as i32
            out_samples[idx + 1usize] = ch1[i] as i32
          }
          dstats[4usize] = dstats[4usize] + 1u64
        } else if ch_c == CH_LEFT_SIDE {
          for i in 0usize..bs {
            let idx: usize = (decoded_samples + i) * 2usize
            let l: i64 = ch0[i]
            let sd: i64 = ch1[i]
            out_samples[idx] = l as i32
            out_samples[idx + 1usize] = (l - sd) as i32
          }
          dstats[5usize] = dstats[5usize] + 1u64
        } else if ch_c == CH_RIGHT_SIDE {
          for i in 0usize..bs {
            let idx: usize = (decoded_samples + i) * 2usize
            let sd: i64 = ch0[i]
            let r: i64 = ch1[i]
            out_samples[idx] = (r + sd) as i32
            out_samples[idx + 1usize] = r as i32
          }
          dstats[6usize] = dstats[6usize] + 1u64
        } else {
          // MID_SIDE exact integer reconstruction (RFC 9639 9.1.2)
          for i in 0usize..bs {
            let idx: usize = (decoded_samples + i) * 2usize
            let sd: i64 = ch1[i]
            let m2: i64 = (ch0[i] << 1i64) | (sd & 1i64)
            out_samples[idx] = ((m2 + sd) >> 1i64) as i32
            out_samples[idx + 1usize] = ((m2 - sd) >> 1i64) as i32
          }
          dstats[7usize] = dstats[7usize] + 1u64
        }
      }

      if !br_align_check_zero(rst) { return ERR_BAD_PADDING }
      let body_end: usize = br_byte_pos(rst)
      if body_end + 2usize > flen { return ERR_TRUNC }
      let got_c16: u16 = rd_u16_be(buf, body_end)
      let exp_c16: u16 = crc16_calc(crc16_tbl, buf, frame_start, body_end)
      if got_c16 != exp_c16 { return ERR_BAD_CRC16 }

      p = body_end + 2usize
      decoded_samples = decoded_samples + bs
      n_frames = n_frames + 1u64
    }

    if si_ts > 0usize && decoded_samples != si_ts {
      return ERR_BAD_SAMPLES
    }
    info[5] = decoded_samples as u64
    dstats[8usize] = n_frames
    dstats[9usize] = decoded_samples as u64

    md5_pcm_samples(out_samples, decoded_samples, si_ch, si_bps as usize, got_md5)

    // Verify MD5 if STREAMINFO MD5 is non-zero
    let mut md5_nonzero: bool = false
    for i in 0usize..16usize {
      if exp_md5[i] != 0u8 { md5_nonzero = true; break }
    }
    if md5_nonzero {
      for i in 0usize..16usize {
        if got_md5[i] != exp_md5[i] { return ERR_BAD_MD5 }
      }
    }
    FLAC_OK
  }
}

// ============================================================================
// 8. RIFF/PCM WAV (16-bit & 24-bit) Reader & Writer
// ============================================================================

// Parse RIFF/WAVE header. Writes wav_info[0..5]:
//   [0]=channels, [1]=sample_rate, [2]=bps, [3]=total_samples, [4]=data_offset
fn parse_wav_header(buf: &[u8], flen: usize, wav_info: &mut [u64]) -> i32
  requires flen <= buf.len()
  requires wav_info.len() >= 5usize
{
  if flen < 44usize { return ERR_BAD_WAV }
  // "RIFF" and "WAVE"
  if buf[0] != 82u8 || buf[1] != 73u8 || buf[2] != 70u8 || buf[3] != 70u8 { return ERR_BAD_WAV }
  if buf[8] != 87u8 || buf[9] != 65u8 || buf[10] != 86u8 || buf[11] != 69u8 { return ERR_BAD_WAV }

  let mut p: usize = 12usize
  let mut got_fmt: bool = false
  let mut got_data: bool = false
  let mut ch: u64 = 0u64
  let mut sr: u64 = 0u64
  let mut bps: u64 = 0u64
  let mut data_off: usize = 0usize
  let mut data_len: usize = 0usize

  while p + 8usize <= flen {
    let tag: u32 = rd_u32_le(buf, p)
    let csz: usize = rd_u32_le(buf, p + 4usize) as usize
    p = p + 8usize
    if p + csz > flen { return ERR_BAD_WAV }

    // "fmt "
    if tag == 0x20746d66u32 {
      if csz < 16usize { return ERR_BAD_WAV }
      let afmt: u16 = rd_u16_le(buf, p)
      ch = rd_u16_le(buf, p + 2usize) as u64
      sr = rd_u32_le(buf, p + 4usize) as u64
      bps = rd_u16_le(buf, p + 14usize) as u64
      if afmt != 1u16 { return ERR_BAD_WAV }
      if ch < 1u64 || ch > 2u64 { return ERR_BAD_WAV }
      if sr == 0u64 || sr > 655350u64 { return ERR_BAD_WAV }
      if bps != 16u64 && bps != 24u64 { return ERR_BAD_WAV }
      got_fmt = true
    } else if tag == 0x61746164u32 {
      // "data"
      data_off = p
      data_len = csz
      got_data = true
      break
    }

    p = p + csz
    if (csz & 1usize) != 0usize && p < flen { p = p + 1usize }
  }

  if !got_fmt || !got_data { return ERR_BAD_WAV }
  let bytes_per_frame: usize = (ch as usize) * ((bps as usize) / 8usize)
  if bytes_per_frame == 0usize || (data_len % bytes_per_frame) != 0usize { return ERR_BAD_WAV }

  wav_info[0] = ch
  wav_info[1] = sr
  wav_info[2] = bps
  wav_info[3] = (data_len / bytes_per_frame) as u64
  wav_info[4] = data_off as u64
  FLAC_OK
}

fn read_wav_samples(buf: &[u8], data_off: usize, total_samples: usize, channels: usize, bps: u32, out_s: &mut [i32]) -> () {
  let n_vals: usize = total_samples * channels
  if bps == 16u32 {
    for i in 0usize..n_vals {
      let off: usize = data_off + i * 2usize
      let u: u32 = (buf[off] as u32) | ((buf[off + 1usize] as u32) << 8u32)
      let s: i32 = ((u << 16u32) as i32) >> 16i32
      out_s[i] = s
    }
  } else {
    for i in 0usize..n_vals {
      let off: usize = data_off + i * 3usize
      let u: u32 = (buf[off] as u32) | ((buf[off + 1usize] as u32) << 8u32) | ((buf[off + 2usize] as u32) << 16u32)
      let s: i32 = ((u << 8u32) as i32) >> 8i32
      out_s[i] = s
    }
  }
}

fn write_wav_bytes(samples: &[i32], total_samples: usize, channels: usize, sample_rate: u32, bps: u32, out: &mut [u8]) -> i64 {
  let bytes_per_samp: usize = (bps as usize) / 8usize
  let n_vals: usize = total_samples * channels
  let data_bytes: usize = n_vals * bytes_per_samp
  let total_bytes: usize = 44usize + data_bytes
  if total_bytes > out.len() { return ERR_CAP_EXCEEDED as i64 }

  // RIFF header
  wr_u32_le(out, 0usize, 0x46464952u32)
  wr_u32_le(out, 4usize, (36usize + data_bytes) as u32)
  wr_u32_le(out, 8usize, 0x45564157u32)
  // fmt chunk
  wr_u32_le(out, 12usize, 0x20746d66u32)
  wr_u32_le(out, 16usize, 16u32)
  wr_u16_le(out, 20usize, 1u16)
  wr_u16_le(out, 22usize, channels as u16)
  wr_u32_le(out, 24usize, sample_rate)
  wr_u32_le(out, 28usize, sample_rate * (channels as u32) * (bytes_per_samp as u32))
  wr_u16_le(out, 32usize, (channels * bytes_per_samp) as u16)
  wr_u16_le(out, 34usize, bps as u16)
  // data chunk
  wr_u32_le(out, 36usize, 0x61746164u32)
  wr_u32_le(out, 40usize, data_bytes as u32)

  let mut p: usize = 44usize
  if bps == 16u32 {
    for i in 0usize..n_vals {
      let v: u32 = samples[i] as u32
      out[p] = (v & 255u32) as u8
      out[p + 1usize] = ((v >> 8u32) & 255u32) as u8
      p = p + 2usize
    }
  } else {
    for i in 0usize..n_vals {
      let v: u32 = samples[i] as u32
      out[p] = (v & 255u32) as u8
      out[p + 1usize] = ((v >> 8u32) & 255u32) as u8
      out[p + 2usize] = ((v >> 16u32) & 255u32) as u8
      p = p + 3usize
    }
  }
  total_bytes as i64
}

// ============================================================================
// 9. Deterministic Integer Signal Generator (Bit-Exact Across Phase/C++/Py)
// ============================================================================
// Pure-integer parabolic sine approximation in [-32767, +32767] for phase in [0..65535].
// Exact same formula in phase_flac.ph, flac_ref.cpp, and flac_ref.py.

fn isin16(phase_u16: u64) -> i64 {
  let ph: u64 = phase_u16 & 65535u64
  let neg: bool = ph >= 32768u64
  let h: i64 = (ph & 32767u64) as i64 // 0..32767
  // Parabolic sine: 4 * h * (32768 - h) / 32768 * 32767 / 32768
  // Simplified exact integer: (h * (32768 - h)) >> 13 gives peak 32768
  let p1: i64 = (h * (32768i64 - h)) >> 13i64
  // Refine toward true sine: 0.775 * p1 + 0.225 * (p1*p1)/32768
  let p2: i64 = (p1 * p1) >> 15i64
  let mut y: i64 = (p1 * 794i64 + p2 * 230i64) >> 10i64
  if y > 32767i64 { y = 32767i64 }
  if neg { -y } else { y }
}

fn xorshift64(x: u64) -> u64 {
  let mut v: u64 = x
  v = v ^ (v << 13u64)
  v = v ^ (v >> 7u64)
  v = v ^ (v << 17u64)
  v
}

// Signal IDs:
//   0=multitone, 1=chirp, 2=transient, 3=noise, 4=silence, 5=impulse,
//   6=dc, 7=clip, 8=antiphase, 9=mixed, 10=24bit, 11=odd
fn generate_signal(
  sig_id: u32,
  total_samples: usize,
  channels: usize,
  bps: u32,
  seed: u64,
  out_s: &mut [i32]
) -> () {
  let max_val: i64 = if bps == 24u32 { 8388607i64 } else { 32767i64 }
  let min_val: i64 = -max_val - 1i64
  let scale: i64 = if bps == 24u32 { 256i64 } else { 1i64 }
  let mut rng: u64 = if seed == 0u64 { 2463534242u64 } else { seed ^ 11400714819323198485u64 }

  for i in 0usize..total_samples {
    let iu: u64 = i as u64
    let mut l: i64 = 0i64
    let mut r: i64 = 0i64

    if sig_id == 0u32 {
      // Multi-tone harmonic chord (L and R correlated with subtle stereo spread)
      let t1: i64 = isin16(iu * 654u64)   // ~440 Hz
      let t2: i64 = isin16(iu * 981u64)   // ~660 Hz
      let t3: i64 = isin16(iu * 1308u64)  // ~880 Hz
      let t4: i64 = isin16(iu * 1962u64)  // ~1320 Hz
      l = ((t1 * 45i64 + t2 * 25i64 + t3 * 20i64 + t4 * 10i64) / 100i64) * scale
      r = ((t1 * 42i64 + t2 * 28i64 + t3 * 18i64 + t4 * 12i64) / 100i64) * scale
    } else if sig_id == 1u32 {
      // Linear frequency chirp
      let ph: u64 = (iu * 180u64) + ((iu * iu) >> 7u64)
      let s1: i64 = isin16(ph)
      let s2: i64 = isin16(ph + 16384u64)
      l = ((s1 * 80i64) / 100i64) * scale
      r = ((s1 * 65i64 + s2 * 25i64) / 100i64) * scale
    } else if sig_id == 2u32 {
      // Sharp percussion transients every 2048 samples with exponential decay
      let pos: usize = i & 2047usize
      let mut env: i64 = 0i64
      if pos < 512usize {
        env = ((512usize - pos) * (512usize - pos)) as i64
        env = env >> 8i64 // 0..1024
      }
      rng = xorshift64(rng)
      let n_val: i64 = ((rng & 65535u64) as i64) - 32768i64
      let tone: i64 = isin16(iu * 1200u64)
      l = (((tone * 7i64 + n_val * 3i64) / 10i64) * env / 1024i64) * scale
      r = (((tone * 6i64 + n_val * 4i64) / 10i64) * env / 1024i64) * scale
    } else if sig_id == 3u32 {
      // Uncorrelated pseudo-random white noise
      rng = xorshift64(rng)
      l = (((rng & 65535u64) as i64) - 32768i64) * scale
      rng = xorshift64(rng)
      r = (((rng & 65535u64) as i64) - 32768i64) * scale
    } else if sig_id == 4u32 {
      // Pure silence
      l = 0i64; r = 0i64
    } else if sig_id == 5u32 {
      // Single-sample Dirac impulse
      if i == total_samples / 2usize {
        l = max_val; r = -max_val
      }
    } else if sig_id == 6u32 {
      // Constant DC offset
      l = 12345i64 * scale
      r = -6789i64 * scale
    } else if sig_id == 7u32 {
      // Full-scale square/clipping wave
      let sq: i64 = if (i & 64usize) == 0usize { max_val } else { min_val }
      l = sq
      r = if (i & 128usize) == 0usize { max_val } else { min_val }
    } else if sig_id == 8u32 {
      // Stereo anti-phase (R = -L)
      let s1: i64 = (isin16(iu * 733u64) * 75i64 / 100i64) * scale
      l = s1
      r = -s1
    } else if sig_id == 9u32 || sig_id == 10u32 || sig_id == 11u32 {
      // Rich mixed multi-segment showcase signal:
      // 0..16%: multitone, 16..32%: chirp, 32..48%: transient, 48..60%: silence,
      // 60..76%: noise, 76..100%: stereo harmonic + modulation
      let seg: usize = if total_samples > 0usize { (i * 6usize) / total_samples } else { 0usize }
      if seg == 0usize {
        let t1: i64 = isin16(iu * 654u64)
        let t2: i64 = isin16(iu * 981u64)
        let t3: i64 = isin16(iu * 1962u64)
        l = ((t1 * 50i64 + t2 * 30i64 + t3 * 15i64) / 100i64) * scale
        r = ((t1 * 48i64 + t2 * 32i64 + t3 * 12i64) / 100i64) * scale
      } else if seg == 1usize {
        let ph: u64 = (iu * 220u64) + ((iu * iu) >> 8u64)
        l = (isin16(ph) * 85i64 / 100i64) * scale
        r = (isin16(ph + 4096u64) * 80i64 / 100i64) * scale
      } else if seg == 2usize {
        let pos: usize = i & 1023usize
        let env: i64 = if pos < 384usize { ((384usize - pos) as i64) * 2i64 } else { 0i64 }
        rng = xorshift64(rng)
        let nv: i64 = ((rng & 32767u64) as i64) - 16384i64
        let tn: i64 = isin16(iu * 1500u64)
        l = (((tn + nv) * env) >> 10i64) * scale
        r = (((tn - (nv >> 1i64)) * env) >> 10i64) * scale
      } else if seg == 3usize {
        l = 0i64; r = 0i64
      } else if seg == 4usize {
        rng = xorshift64(rng)
        l = ((((rng & 65535u64) as i64) - 32768i64) >> 1i64) * scale
        rng = xorshift64(rng)
        r = ((((rng & 65535u64) as i64) - 32768i64) >> 1i64) * scale
      } else {
        let mod_env: i64 = (isin16(iu * 29u64) + 32768i64) >> 7i64 // 0..512
        let car: i64 = isin16(iu * 880u64)
        let sub: i64 = isin16(iu * 440u64)
        l = (((car * mod_env) >> 9i64) * 65i64 / 100i64 + sub * 25i64 / 100i64) * scale
        r = (((car * (512i64 - mod_env)) >> 9i64) * 65i64 / 100i64 + sub * 25i64 / 100i64) * scale
      }
      if bps == 24u32 {
        // Add fine 24-bit low-order detail
        l = l + (((i as i64) * 13i64) & 255i64) - 128i64
        r = r - (((i as i64) * 17i64) & 255i64) + 128i64
      }
    }

    if l > max_val { l = max_val }
    if l < min_val { l = min_val }
    if r > max_val { r = max_val }
    if r < min_val { r = min_val }

    if channels == 1usize {
      out_s[i] = l as i32
    } else {
      out_s[i * 2usize] = l as i32
      out_s[i * 2usize + 1usize] = r as i32
    }
  }
}

// ============================================================================
// 10. Comprehensive 20-Case Selftest (MD5 Vectors, Round-Trips, Fail-Closed)
// ============================================================================

fn md5_eq_hex(md5: &[u8], hex32: str) -> bool {
  if hex32.len() != 32usize { return false }
  for i in 0usize..16usize {
    let v: u32 = md5[i] as u32
    let hi: u32 = (v >> 4u32) & 15u32
    let lo: u32 = v & 15u32
    let c0: u8 = if hi < 10u32 { (48u32 + hi) as u8 } else { (87u32 + hi) as u8 }
    let c1: u8 = if lo < 10u32 { (48u32 + lo) as u8 } else { (87u32 + lo) as u8 }
    if c0 != str_byte(hex32, i * 2usize) { return false }
    if c1 != str_byte(hex32, i * 2usize + 1usize) { return false }
  }
  true
}

fn check_roundtrip_case(
  sig_id: u32,
  n_samples: usize,
  channels: usize,
  bps: u32,
  sample_rate: u32,
  block_size: usize,
  seed: u64,
  crc8_tbl: &[u8],
  crc16_tbl: &[u16]
) -> bool {
  region tr {
    let n_vals: usize = n_samples * channels
    let mut pcm = alloc<i32>(if n_vals > 0usize { n_vals } else { 1usize }) in tr
    let mut dec = alloc<i32>(if n_vals > 0usize { n_vals } else { 1usize }) in tr
    generate_signal(sig_id, n_samples, channels, bps, seed, pcm)

    let flac_cap: usize = 65536usize + n_vals * 5usize
    let mut flac_buf = alloc<u8>(flac_cap) in tr
    let mut enc_md5 = alloc<u8>(16usize) in tr
    let mut dec_md5 = alloc<u8>(16usize) in tr
    let mut stats = alloc<u64>(12usize) in tr
    let mut info = alloc<u64>(8usize) in tr
    let mut dstats = alloc<u64>(10usize) in tr

    let flen: i64 = encode_flac_stream(
      pcm, n_samples, channels, bps, sample_rate, block_size, 1usize,
      crc8_tbl, crc16_tbl, flac_buf, enc_md5, stats
    )
    if flen <= 0i64 || (flen as usize) > flac_buf.len() { return false }

    let drc: i32 = decode_flac_stream(
      flac_buf, flen as usize, crc8_tbl, crc16_tbl, dec, info, dec_md5, dstats
    )
    if drc != FLAC_OK { return false }
    if info[5] != (n_samples as u64) { return false }
    for i in 0usize..16usize {
      if enc_md5[i] != dec_md5[i] { return false }
    }
    for i in 0usize..n_vals {
      if pcm[i] != dec[i] { return false }
    }
    true
  }
}

fn run_selftest(color: bool) -> i32 {
  region sr {
    let mut crc8_tbl = alloc<u8>(256usize) in sr
    let mut crc16_tbl = alloc<u16>(256usize) in sr
    crc8_init(crc8_tbl)
    crc16_init(crc16_tbl)

    let mut passed: u64 = 0u64
    let mut total: u64 = 0u64

    // Case 1: RFC 1321 MD5 test vectors ("", "abc", "message digest")
    total = total + 1u64
    let mut m_ok: bool = true
    let mut md5_out = alloc<u8>(16usize) in sr
    let mut empty_b = alloc<u8>(1usize) in sr
    md5_bytes(empty_b, 0usize, md5_out)
    if !md5_eq_hex(md5_out, "d41d8cd98f00b204e9800998ecf8427e") { m_ok = false }
    let mut abc_b = alloc<u8>(16usize) in sr
    abc_b[0]=97u8; abc_b[1]=98u8; abc_b[2]=99u8
    md5_bytes(abc_b, 3usize, md5_out)
    if !md5_eq_hex(md5_out, "900150983cd24fb0d6963f7d28e17f72") { m_ok = false }
    let msg_s: str = "message digest"
    for i in 0usize..14usize { abc_b[i] = str_byte(msg_s, i) }
    md5_bytes(abc_b, 14usize, md5_out)
    if !md5_eq_hex(md5_out, "f96b697d7cb7938d525a2f31aaf161d0") { m_ok = false }
    if m_ok { passed = passed + 1u64 }

    // Cases 2..13: 12 diverse signal round-trips (bit-exact PCM + MD5 verified)
    for ci in 0usize..12usize {
      let mut sig_id: u32 = 4u32
      let mut ns: usize = 8192usize
      let mut ch: usize = 2usize
      let mut bp: u32 = 16u32
      let mut sr_v: u32 = 44100u32
      let mut bs: usize = 4096usize
      if ci == 1usize { sig_id = 6u32; ns = 4096usize; sr_v = 48000u32 }
      else if ci == 2usize { sig_id = 5u32; ns = 4096usize; bs = 1024usize }
      else if ci == 3usize { sig_id = 7u32; ns = 4096usize; sr_v = 48000u32; bs = 2048usize }
      else if ci == 4usize { sig_id = 0u32; ns = 12288usize }
      else if ci == 5usize { sig_id = 1u32; sr_v = 48000u32 }
      else if ci == 6usize { sig_id = 2u32; bs = 2048usize }
      else if ci == 7usize { sig_id = 3u32; ns = 4096usize; bs = 1024usize }
      else if ci == 8usize { sig_id = 8u32 }
      else if ci == 9usize { sig_id = 9u32; ns = 577usize * 3usize + 37usize; ch = 1usize; sr_v = 22050u32; bs = 577usize }
      else if ci == 10usize { sig_id = 10u32; bp = 24u32; sr_v = 96000u32 }
      else if ci == 11usize { sig_id = 7u32; ns = 4133usize; bp = 24u32; sr_v = 48000u32; bs = 1152usize }
      total = total + 1u64
      if check_roundtrip_case(sig_id, ns, ch, bp, sr_v, bs, (ci + 1usize) as u64, crc8_tbl, crc16_tbl) {
        passed = passed + 1u64
      }
    }

    // Case 14: 1c vs 15c parallel frame encode bit-exact parity
    total = total + 1u64
    let mut par_ok: bool = true
    region pr {
      let ns: usize = 16384usize
      let mut pcm = alloc<i32>(ns * 2usize) in pr
      generate_signal(9u32, ns, 2usize, 16u32, 42u64, pcm)
      let cap: usize = 262144usize
      let mut f1 = alloc<u8>(cap) in pr
      let mut f15 = alloc<u8>(cap) in pr
      let mut m1 = alloc<u8>(16usize) in pr
      let mut m15 = alloc<u8>(16usize) in pr
      let mut s1 = alloc<u64>(12usize) in pr
      let mut s15 = alloc<u64>(12usize) in pr
      let l1: i64 = encode_flac_stream(pcm, ns, 2usize, 16u32, 44100u32, 1024usize, 1usize, crc8_tbl, crc16_tbl, f1, m1, s1)
      let l15: i64 = encode_flac_stream(pcm, ns, 2usize, 16u32, 44100u32, 1024usize, 15usize, crc8_tbl, crc16_tbl, f15, m15, s15)
      if l1 <= 0i64 || l1 != l15 {
        par_ok = false
      } else {
        for i in 0usize..(l1 as usize) {
          if f1[i] != f15[i] { par_ok = false; break }
        }
      }
    }
    if par_ok { passed = passed + 1u64 }

    // Cases 15..20: Fail-closed corruption detection tests
    region cr {
      let ns: usize = 2048usize
      let mut pcm = alloc<i32>(ns * 2usize) in cr
      let mut dec = alloc<i32>(ns * 2usize) in cr
      generate_signal(0u32, ns, 2usize, 16u32, 99u64, pcm)
      let mut good = alloc<u8>(32768usize) in cr
      let mut bad = alloc<u8>(32768usize) in cr
      let mut emd5 = alloc<u8>(16usize) in cr
      let mut dmd5 = alloc<u8>(16usize) in cr
      let mut st = alloc<u64>(12usize) in cr
      let mut info = alloc<u64>(8usize) in cr
      let mut dst = alloc<u64>(10usize) in cr

      let glen: i64 = encode_flac_stream(pcm, ns, 2usize, 16u32, 44100u32, 1024usize, 1usize, crc8_tbl, crc16_tbl, good, emd5, st)
      if glen <= 0i64 || (glen as usize) > good.len() {
        stderr_str("phase_flac selftest: internal encode cap failure\n")
        return 1i32
      }
      let gl: usize = glen as usize
      let _p0: i32 = parse_flac_metadata(good, gl, info, dmd5)
      let fstart: usize = info[6] as usize

      // 15..19: Bad magic, CRC-8, CRC-16, MD5, and truncated stream
      for ct in 0usize..5usize {
        total = total + 1u64
        for i in 0usize..gl { bad[i] = good[i] }
        let mut tlen: usize = gl
        if ct == 0usize { bad[3] = 88u8 }
        else if ct == 1usize { bad[fstart + 4usize] = bad[fstart + 4usize] ^ 1u8 }
        else if ct == 2usize { bad[gl - 1usize] = bad[gl - 1usize] ^ 1u8 }
        else if ct == 3usize { bad[4usize + 4usize + 18usize] = bad[4usize + 4usize + 18usize] ^ 1u8 }
        else { tlen = gl - 10usize }
        if tlen > bad.len() { return 1i32 }
        let rc: i32 = decode_flac_stream(bad, tlen, crc8_tbl, crc16_tbl, dec, info, dmd5, dst)
        let ok_ct: bool = (ct == 0usize && rc == ERR_BAD_MAGIC) || (ct == 1usize && (rc == ERR_BAD_CRC8 || rc == ERR_BAD_FRAME_HDR)) || (ct == 2usize && rc == ERR_BAD_CRC16) || (ct == 3usize && rc == ERR_BAD_MD5) || (ct == 4usize && rc < 0i32)
        if ok_ct { passed = passed + 1u64 }
      }

      // 20: WAV roundtrip + bad WAV fail-closed
      total = total + 1u64
      let mut wbuf = alloc<u8>(16384usize) in cr
      let wlen: i64 = write_wav_bytes(pcm, ns, 2usize, 44100u32, 16u32, wbuf)
      let mut wi = alloc<u64>(5usize) in cr
      let mut wpcm = alloc<i32>(ns * 2usize) in cr
      let mut wok: bool = wlen > 0i64
      if wok {
        let wu: usize = wlen as usize
        if wu > wbuf.len() {
          wok = false
        } else {
          wok = parse_wav_header(wbuf, wu, wi) == FLAC_OK
        }
      }
      if wok {
        read_wav_samples(wbuf, wi[4] as usize, wi[3] as usize, wi[0] as usize, wi[2] as u32, wpcm)
        for i in 0usize..(ns * 2usize) {
          if wpcm[i] != pcm[i] { wok = false; break }
        }
        wbuf[0] = 88u8
        let wu: usize = wlen as usize
        if wu > wbuf.len() {
          wok = false
        } else if parse_wav_header(wbuf, wu, wi) != ERR_BAD_WAV {
          wok = false
        }
      }
      if wok { passed = passed + 1u64 }
    }

    stdout_hdr(color, "PHASE_FLAC SELFTEST")
    stdout_str(" passed="); stdout_u64(passed)
    stdout_str("/"); stdout_u64(total)
    if passed == total {
      stdout_str(" status=PASS\n")
      return 0i32
    }
    stdout_str(" status=FAIL\n")
    return 1i32
  }
}

// ============================================================================
// 11. Multi-Track 15-Core Parallel Codec Benchmark (Encode + Decode + Verify)
// ============================================================================

#tile(15, 15)
fn bench_decode_par(
  n_tracks: usize,
  vals_per_track: usize,
  flac_slot_cap: usize,
  flac_all: &[u8],
  flac_lens: &[i64],
  crc8_tbl: &[u8],
  crc16_tbl: &[u16],
  dec_all: &mut [i32],
  dec_rcs: &mut [i32],
  pcm_hashes: &mut [u64]
) -> () {
  par for t in 0usize..n_tracks {
    let fl: i64 = flac_lens[t]
    let fl_u: usize = if fl > 0i64 { fl as usize } else { 1usize }
    let p_off: usize = t * vals_per_track
    let f_off: usize = t * flac_slot_cap
    region lr {
      let mut info = alloc<u64>(8usize) in lr
      let mut dmd5 = alloc<u8>(16usize) in lr
      let mut dst = alloc<u64>(10usize) in lr
      let fslice: &[u8] = &flac_all[f_off..(f_off + fl_u)]
      if fl_u > fslice.len() {
        dec_rcs[t] = ERR_CAP_EXCEEDED
      } else {
        let rc: i32 = decode_flac_stream(
          fslice,
          fl_u, crc8_tbl, crc16_tbl,
          &mut dec_all[p_off..(p_off + vals_per_track)],
          info, dmd5, dst
        )
        dec_rcs[t] = rc
      }
      pcm_hashes[t] = fnv1a_bytes(dmd5, 0usize, 16usize)
    }
  }
}

#tile(15, 15)
fn run_bench_batch(
  n_tracks: usize,
  samples_per_track: usize,
  block_size: usize,
  jobs: usize,
  color: bool
) -> i32 {
  region br {
    let mut crc8_tbl = alloc<u8>(256usize) in br
    let mut crc16_tbl = alloc<u16>(256usize) in br
    crc8_init(crc8_tbl)
    crc16_init(crc16_tbl)

    let vals_per_track: usize = samples_per_track * 2usize
    let total_vals: usize = n_tracks * vals_per_track
    let flac_slot_cap: usize = 65536usize + vals_per_track * 3usize

    let mut pcm_all = alloc<i32>(total_vals) in br
    let mut dec_all = alloc<i32>(total_vals) in br
    let mut flac_all = alloc<u8>(n_tracks * flac_slot_cap) in br
    let mut flac_lens = alloc<i64>(n_tracks) in br
    let mut dec_rcs = alloc<i32>(n_tracks) in br
    let mut flac_hashes = alloc<u64>(n_tracks) in br
    let mut pcm_hashes = alloc<u64>(n_tracks) in br
    let mut pred_all = alloc<u64>(n_tracks * 8usize) in br

    // Pre-generate deterministic stereo tracks outside timed inner codec race
    par for t in 0usize..n_tracks {
      let sig: u32 = ((t % 4usize) as u32) // 0=multitone, 1=chirp, 2=transient, 3=noise (mix!)
      // Use rich musical signals (0, 1, 2, 9) so LPC + FIXED + MID_SIDE all fire
      let sig_sel: u32 = if sig == 3u32 { 9u32 } else { sig }
      let off: usize = t * vals_per_track
      region gr {
        let mut tmp = alloc<i32>(vals_per_track) in gr
        generate_signal(sig_sel, samples_per_track, 2usize, 16u32, 1000u64 + (t as u64) * 97u64, tmp)
        for i in 0usize..vals_per_track { pcm_all[off + i] = tmp[i] }
      }
    }

    // Timed inner Stage 1: Encode all tracks
    let t0: u64 = now_ns()
    if jobs <= 1usize {
      for t in 0usize..n_tracks {
        let p_off: usize = t * vals_per_track
        let f_off: usize = t * flac_slot_cap
        region lr {
          let mut md5 = alloc<u8>(16usize) in lr
          let mut st = alloc<u64>(12usize) in lr
          let fl: i64 = encode_flac_stream_1c(
            &pcm_all[p_off..(p_off + vals_per_track)],
            samples_per_track, 2usize, 16u32, 44100u32, block_size,
            crc8_tbl, crc16_tbl,
            &mut flac_all[f_off..(f_off + flac_slot_cap)],
            md5, st
          )
          flac_lens[t] = fl
          flac_hashes[t] = if fl > 0i64 { st[11usize] } else { 0u64 }
          for k in 0usize..8usize { pred_all[t * 8usize + k] = st[k] }
        }
      }
    } else {
      par for t in 0usize..n_tracks {
        let p_off: usize = t * vals_per_track
        let f_off: usize = t * flac_slot_cap
        region lr {
          let mut md5 = alloc<u8>(16usize) in lr
          let mut st = alloc<u64>(12usize) in lr
          let fl: i64 = encode_flac_stream_1c(
            &pcm_all[p_off..(p_off + vals_per_track)],
            samples_per_track, 2usize, 16u32, 44100u32, block_size,
            crc8_tbl, crc16_tbl,
            &mut flac_all[f_off..(f_off + flac_slot_cap)],
            md5, st
          )
          flac_lens[t] = fl
          flac_hashes[t] = if fl > 0i64 { st[11usize] } else { 0u64 }
          for k in 0usize..8usize { pred_all[t * 8usize + k] = st[k] }
        }
      }
    }
    let t1: u64 = now_ns()

    // Timed inner Stage 2: Decode + CRC-8/16 + MD5 verify all tracks
    if jobs <= 1usize {
      for t in 0usize..n_tracks {
        let fl: i64 = flac_lens[t]
        if fl <= 0i64 { dec_rcs[t] = ERR_CAP_EXCEEDED; continue }
        let p_off: usize = t * vals_per_track
        let f_off: usize = t * flac_slot_cap
        region lr {
          let mut info = alloc<u64>(8usize) in lr
          let mut dmd5 = alloc<u8>(16usize) in lr
          let mut dst = alloc<u64>(10usize) in lr
          let fslice: &[u8] = &flac_all[f_off..(f_off + (fl as usize))]
          let fl_u: usize = fl as usize
          if fl_u > fslice.len() {
            dec_rcs[t] = ERR_CAP_EXCEEDED
          } else {
            let rc: i32 = decode_flac_stream(
              fslice,
              fl_u, crc8_tbl, crc16_tbl,
              &mut dec_all[p_off..(p_off + vals_per_track)],
              info, dmd5, dst
            )
            dec_rcs[t] = rc
          }
          pcm_hashes[t] = fnv1a_bytes(dmd5, 0usize, 16usize)
        }
      }
    } else {
      bench_decode_par(
        n_tracks, vals_per_track, flac_slot_cap, flac_all, flac_lens,
        crc8_tbl, crc16_tbl, dec_all, dec_rcs, pcm_hashes
      )
    }
    let t2: u64 = now_ns()

    // Aggregate results & verify every track passed
    let mut total_flac_bytes: u64 = 0u64
    let mut agg_flac: u64 = 14695981039346656037u64
    let mut agg_pcm: u64 = 14695981039346656037u64
    let mut p_const: u64 = 0u64
    let mut p_verb: u64 = 0u64
    let mut p_fixed: u64 = 0u64
    let mut p_lpc: u64 = 0u64

    for t in 0usize..n_tracks {
      if flac_lens[t] <= 0i64 || dec_rcs[t] != FLAC_OK {
        stderr_str("phase_flac bench: codec failure on track\n")
        return 3i32
      }
      total_flac_bytes = total_flac_bytes + (flac_lens[t] as u64)
      agg_flac = wrapping_mul(agg_flac ^ flac_hashes[t], 1099511628211u64)
      agg_pcm = wrapping_mul(agg_pcm ^ pcm_hashes[t], 1099511628211u64)
      p_const = p_const + pred_all[t * 8usize]
      p_verb = p_verb + pred_all[t * 8usize + 1usize]
      p_fixed = p_fixed + pred_all[t * 8usize + 2usize]
      p_lpc = p_lpc + pred_all[t * 8usize + 3usize]
    }

    let enc_ns: u64 = t1 - t0
    let dec_ns: u64 = t2 - t1
    let tot_ns: u64 = t2 - t0
    let total_stereo_samples: u64 = (n_tracks as u64) * (samples_per_track as u64)
    let raw_pcm_bytes: u64 = total_stereo_samples * 4u64
    let ratio_100: u64 = (total_flac_bytes * 10000u64) / raw_pcm_bytes

    stdout_hdr(color, "PHASE_FLAC BENCH")
    stdout_str(" jobs="); stdout_u64(jobs as u64)
    stdout_str(" tracks="); stdout_u64(n_tracks as u64)
    stdout_str(" stereo_samples="); stdout_u64(total_stereo_samples)
    stdout_str(" raw_bytes="); stdout_u64(raw_pcm_bytes)
    stdout_str(" flac_bytes="); stdout_u64(total_flac_bytes)
    stdout_str(" ratio_pct="); stdout_fixed2(ratio_100)
    stdout_str("\n")

    stdout_str("  timing: inner_ms="); stdout_fixed2((tot_ns + 5000u64) / 10000u64)
    stdout_str(" enc_ms="); stdout_fixed2((enc_ns + 5000u64) / 10000u64)
    stdout_str(" dec_ms="); stdout_fixed2((dec_ns + 5000u64) / 10000u64)
    stdout_str("\n")

    stdout_str("  predictors: lpc="); stdout_u64(p_lpc)
    stdout_str(" fixed="); stdout_u64(p_fixed)
    stdout_str(" const="); stdout_u64(p_const)
    stdout_str(" verb="); stdout_u64(p_verb)
    stdout_str("\n")

    stdout_str("  digests: flac="); stdout_hex_u64(agg_flac)
    stdout_str(" pcm_md5="); stdout_hex_u64(agg_pcm)
    stdout_str("\n")
    0i32
  }
}

// ============================================================================
// 12. 1600x900 Phase Quantum RGBA PNG Renderer (Real IEEE CRC-32 + DEFLATE)
// ============================================================================

fn png_crc32_init(tbl: &mut [u32]) -> () {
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

fn png_crc32_range(tbl: &[u32], buf: &[u8], start: usize, end: usize) -> u32 {
  let mut c: u32 = 4294967295u32
  for i in start..end {
    let idx: usize = ((c ^ (buf[i] as u32)) & 255u32) as usize
    c = (c >> 8u32) ^ tbl[idx]
  }
  c ^ 4294967295u32
}

fn png_adler32(buf: &[u8], len: usize) -> u32 {
  let mut s1: u32 = 1u32
  let mut s2: u32 = 0u32
  let mut i: usize = 0usize
  while i < len {
    let mut end: usize = i + 5552usize
    if end > len { end = len }
    for j in i..end {
      s1 = s1 + (buf[j] as u32)
      s2 = s2 + s1
    }
    s1 = s1 % 65521u32
    s2 = s2 % 65521u32
    i = end
  }
  (s2 << 16u32) | s1
}

fn pbw_flush(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32]) -> () {
  let mut p: usize = pos[0]
  let mut a: u64 = acc[0]
  let mut nb: u32 = nbits[0]
  while nb >= 8u32 {
    if p < out.len() { out[p] = (a & 255u64) as u8 }
    p = p + 1usize
    a = a >> 8u32
    nb = nb - 8u32
  }
  pos[0] = p; acc[0] = a; nbits[0] = nb
}

fn pbw_put_lsb(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], val: u32, bits: u32) -> () {
  acc[0] = acc[0] | ((val as u64) << nbits[0])
  nbits[0] = nbits[0] + bits
  if nbits[0] >= 32u32 { pbw_flush(out, pos, acc, nbits) }
}

fn rev_bits_u32(code: u32, bits: u32) -> u32 {
  let mut r: u32 = 0u32
  let mut c: u32 = code
  for _i in 0u32..bits {
    r = (r << 1u32) | (c & 1u32)
    c = c >> 1u32
  }
  r
}

fn pbw_put_huff(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], code: u32, bits: u32) -> () {
  pbw_put_lsb(out, pos, acc, nbits, rev_bits_u32(code, bits), bits)
}

fn deflate_lit(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], sym: u32) -> () {
  if sym <= 143u32 { pbw_put_huff(out, pos, acc, nbits, 48u32 + sym, 8u32) }
  else if sym <= 255u32 { pbw_put_huff(out, pos, acc, nbits, 400u32 + (sym - 144u32), 9u32) }
  else if sym <= 279u32 { pbw_put_huff(out, pos, acc, nbits, sym - 256u32, 7u32) }
  else { pbw_put_huff(out, pos, acc, nbits, 192u32 + (sym - 280u32), 8u32) }
}

fn deflate_dist(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], dist: usize) -> () {
  let d: usize = dist - 1usize
  let mut code: u32 = 0u32
  let mut extra: u32 = 0u32
  let mut ebits: u32 = 0u32
  if d < 4usize { code = d as u32 }
  else if d < 8usize { code = (4usize + ((d - 4usize) >> 1usize)) as u32; extra = ((d - 4usize) & 1usize) as u32; ebits = 1u32 }
  else if d < 16usize { code = (6usize + ((d - 8usize) >> 2usize)) as u32; extra = ((d - 8usize) & 3usize) as u32; ebits = 2u32 }
  else if d < 32usize { code = (8usize + ((d - 16usize) >> 3usize)) as u32; extra = ((d - 16usize) & 7usize) as u32; ebits = 3u32 }
  else if d < 64usize { code = (10usize + ((d - 32usize) >> 4usize)) as u32; extra = ((d - 32usize) & 15usize) as u32; ebits = 4u32 }
  else if d < 128usize { code = (12usize + ((d - 64usize) >> 5usize)) as u32; extra = ((d - 64usize) & 31usize) as u32; ebits = 5u32 }
  else if d < 256usize { code = (14usize + ((d - 128usize) >> 6usize)) as u32; extra = ((d - 128usize) & 63usize) as u32; ebits = 6u32 }
  else if d < 512usize { code = (16usize + ((d - 256usize) >> 7usize)) as u32; extra = ((d - 256usize) & 127usize) as u32; ebits = 7u32 }
  else if d < 1024usize { code = (18usize + ((d - 512usize) >> 8usize)) as u32; extra = ((d - 512usize) & 255usize) as u32; ebits = 8u32 }
  else if d < 2048usize { code = (20usize + ((d - 1024usize) >> 9usize)) as u32; extra = ((d - 1024usize) & 511usize) as u32; ebits = 9u32 }
  else if d < 4096usize { code = (22usize + ((d - 2048usize) >> 10usize)) as u32; extra = ((d - 2048usize) & 1023usize) as u32; ebits = 10u32 }
  else if d < 8192usize { code = (24usize + ((d - 4096usize) >> 11usize)) as u32; extra = ((d - 4096usize) & 2047usize) as u32; ebits = 11u32 }
  else if d < 16384usize { code = (26usize + ((d - 8192usize) >> 12usize)) as u32; extra = ((d - 8192usize) & 4095usize) as u32; ebits = 12u32 }
  else { code = (28usize + ((d - 16384usize) >> 13usize)) as u32; extra = ((d - 16384usize) & 8191usize) as u32; ebits = 13u32 }
  pbw_put_huff(out, pos, acc, nbits, code, 5u32)
  if ebits > 0u32 { pbw_put_lsb(out, pos, acc, nbits, extra, ebits) }
}

fn deflate_match(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], mlen: usize, dist: usize) -> () {
  let mut sym: u32 = 257u32
  let mut extra: u32 = 0u32
  let mut ebits: u32 = 0u32
  if mlen <= 10usize { sym = (257usize + (mlen - 3usize)) as u32 }
  else if mlen <= 18usize { let d: usize = mlen - 11usize; sym = (265usize + (d >> 1usize)) as u32; extra = (d & 1usize) as u32; ebits = 1u32 }
  else if mlen <= 34usize { let d: usize = mlen - 19usize; sym = (269usize + (d >> 2usize)) as u32; extra = (d & 3usize) as u32; ebits = 2u32 }
  else if mlen <= 66usize { let d: usize = mlen - 35usize; sym = (273usize + (d >> 3usize)) as u32; extra = (d & 7usize) as u32; ebits = 3u32 }
  else if mlen <= 130usize { let d: usize = mlen - 67usize; sym = (277usize + (d >> 4usize)) as u32; extra = (d & 15usize) as u32; ebits = 4u32 }
  else if mlen <= 257usize { let d: usize = mlen - 131usize; sym = (281usize + (d >> 5usize)) as u32; extra = (d & 31usize) as u32; ebits = 5u32 }
  else { sym = 285u32 }
  deflate_lit(out, pos, acc, nbits, sym)
  if ebits > 0u32 { pbw_put_lsb(out, pos, acc, nbits, extra, ebits) }
  deflate_dist(out, pos, acc, nbits, dist)
}

fn png_lz_hash3(b0: u8, b1: u8, b2: u8) -> usize {
  let h: u32 = ((b0 as u32) * 131u32) ^ ((b1 as u32) * 31u32) ^ (b2 as u32)
  (((wrapping_mul(h, 2654435761u32)) >> 17u32) & 32767u32) as usize
}

fn encode_png_rgba8(rgba: &[u8], w: usize, h: usize, out: &mut [u8]) -> i64 {
  let row_bytes: usize = w * 4usize
  let row_raw: usize = 1usize + row_bytes
  let raw_len: usize = row_raw * h
  if w * h * 4usize > rgba.len() || out.len() < raw_len + 65536usize { return -1i64 }

  region cr {
    let mut crc_tbl = alloc<u32>(256usize) in cr
    png_crc32_init(crc_tbl)
    let mut fbuf = alloc<u8>(raw_len) in cr
    for y in 0usize..h {
      let src_row: usize = y * row_bytes
      let dst_row: usize = y * row_raw
      fbuf[dst_row] = 1u8 // Sub filter
      for bx in 0usize..row_bytes {
        let cur: i32 = rgba[src_row + bx] as i32
        let lf: i32 = if bx >= 4usize { rgba[src_row + bx - 4usize] as i32 } else { 0i32 }
        fbuf[dst_row + 1usize + bx] = ((cur - lf) & 255i32) as u8
      }
    }
    let adler: u32 = png_adler32(fbuf, raw_len)

    // PNG signature
    if out.len() < 8usize { return -1i64 }
    out[0]=137u8; out[1]=80u8; out[2]=78u8; out[3]=71u8
    out[4]=13u8; out[5]=10u8; out[6]=26u8; out[7]=10u8
    let mut p: usize = 8usize

    // IHDR (color type 6 = RGBA)
    if p + 64usize > out.len() { return -1i64 }
    wr_u32_be(out, p, 13u32); p = p + 4usize
    let ihdr_start: usize = p
    out[p]=73u8; out[p+1usize]=72u8; out[p+2usize]=68u8; out[p+3usize]=82u8; p = p + 4usize
    wr_u32_be(out, p, w as u32); p = p + 4usize
    wr_u32_be(out, p, h as u32); p = p + 4usize
    if p + 64usize > out.len() { return -1i64 }
    out[p]=8u8; out[p+1usize]=6u8; out[p+2usize]=0u8; out[p+3usize]=0u8; out[p+4usize]=0u8; p = p + 5usize
    let ihdr_crc: u32 = png_crc32_range(crc_tbl, out, ihdr_start, p)
    wr_u32_be(out, p, ihdr_crc); p = p + 4usize

    // IDAT
    let idat_len_pos: usize = p; p = p + 4usize
    let idat_crc_start: usize = p
    if p + 64usize > out.len() { return -1i64 }
    out[p]=73u8; out[p+1usize]=68u8; out[p+2usize]=65u8; out[p+3usize]=84u8; p = p + 4usize
    let zlib_start: usize = p
    out[p]=120u8; out[p+1usize]=1u8; p = p + 2usize

    let mut pos = alloc<usize>(1usize) in cr
    let mut acc = alloc<u64>(1usize) in cr
    let mut nbits = alloc<u32>(1usize) in cr
    let mut head = alloc<i32>(32768usize) in cr
    let mut prev = alloc<i32>(32768usize) in cr
    for hi in 0usize..32768usize { head[hi] = -1i32; prev[hi] = -1i32 }
    pos[0] = p; acc[0] = 0u64; nbits[0] = 0u32

    pbw_put_lsb(out, pos, acc, nbits, 3u32, 3u32) // final fixed-Huffman block

    let mut i: usize = 0usize
    while i < raw_len {
      let mut best_len: usize = 0usize
      let mut best_dist: usize = 0usize
      let mut max_m: usize = raw_len - i
      if max_m > 258usize { max_m = 258usize }
      if max_m >= 3usize && i + 2usize < raw_len {
        let hv: usize = png_lz_hash3(fbuf[i], fbuf[i + 1usize], fbuf[i + 2usize]) & 32767usize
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
        deflate_match(out, pos, acc, nbits, best_len, best_dist)
        let mut skip_end: usize = i + best_len
        if best_len > 12usize { skip_end = i + 12usize }
        let mut k: usize = i + 1usize
        while k < skip_end && k + 2usize < raw_len {
          let kh: usize = png_lz_hash3(fbuf[k], fbuf[k + 1usize], fbuf[k + 2usize]) & 32767usize
          prev[k & 32767usize] = head[kh]
          head[kh] = k as i32
          k = k + 1usize
        }
        i = i + best_len
      } else {
        deflate_lit(out, pos, acc, nbits, fbuf[i] as u32)
        i = i + 1usize
      }
    }
    deflate_lit(out, pos, acc, nbits, 256u32)
    pbw_flush(out, pos, acc, nbits)
    if nbits[0] > 0u32 {
      if pos[0] < out.len() { out[pos[0]] = (acc[0] & 255u64) as u8 }
      pos[0] = pos[0] + 1usize
    }
    p = pos[0]
    wr_u32_be(out, p, adler); p = p + 4usize
    wr_u32_be(out, idat_len_pos, (p - zlib_start) as u32)
    let idat_crc: u32 = png_crc32_range(crc_tbl, out, idat_crc_start, p)
    wr_u32_be(out, p, idat_crc); p = p + 4usize

    // IEND
    if p + 16usize > out.len() { return -1i64 }
    wr_u32_be(out, p, 0u32); p = p + 4usize
    let iend_start: usize = p
    out[p]=73u8; out[p+1usize]=69u8; out[p+2usize]=78u8; out[p+3usize]=68u8; p = p + 4usize
    let iend_crc: u32 = png_crc32_range(crc_tbl, out, iend_start, p)
    wr_u32_be(out, p, iend_crc); p = p + 4usize
    p as i64
  }
}

// Drawing primitives on 1600x900 RGBA canvas
fn put_px(img: &mut [u8], w: usize, h: usize, x: i64, y: i64, r: u8, g: u8, b: u8) -> () {
  if x < 0i64 || y < 0i64 || (x as usize) >= w || (y as usize) >= h { return }
  let off: usize = ((y as usize) * w + (x as usize)) * 4usize
  img[off] = r; img[off + 1usize] = g; img[off + 2usize] = b; img[off + 3usize] = 255u8
}

fn blend_px(img: &mut [u8], w: usize, h: usize, x: i64, y: i64, r: u8, g: u8, b: u8, alpha: u32) -> () {
  if x < 0i64 || y < 0i64 || (x as usize) >= w || (y as usize) >= h { return }
  let off: usize = ((y as usize) * w + (x as usize)) * 4usize
  let inv: u32 = 255u32 - alpha
  img[off] = (((img[off] as u32) * inv + (r as u32) * alpha) / 255u32) as u8
  img[off + 1usize] = (((img[off + 1usize] as u32) * inv + (g as u32) * alpha) / 255u32) as u8
  img[off + 2usize] = (((img[off + 2usize] as u32) * inv + (b as u32) * alpha) / 255u32) as u8
  img[off + 3usize] = 255u8
}

fn fill_rect(img: &mut [u8], w: usize, h: usize, x0: i64, y0: i64, rw: i64, rh: i64, r: u8, g: u8, b: u8) -> () {
  for dy in 0i64..rh {
    for dx in 0i64..rw {
      put_px(img, w, h, x0 + dx, y0 + dy, r, g, b)
    }
  }
}

fn draw_rect_border(img: &mut [u8], w: usize, h: usize, x0: i64, y0: i64, rw: i64, rh: i64, r: u8, g: u8, b: u8) -> () {
  fill_rect(img, w, h, x0, y0, rw, 1i64, r, g, b)
  fill_rect(img, w, h, x0, y0 + rh - 1i64, rw, 1i64, r, g, b)
  fill_rect(img, w, h, x0, y0, 1i64, rh, r, g, b)
  fill_rect(img, w, h, x0 + rw - 1i64, y0, 1i64, rh, r, g, b)
}

fn draw_vline(img: &mut [u8], w: usize, h: usize, x: i64, y0: i64, y1: i64, r: u8, g: u8, b: u8, alpha: u32) -> () {
  let lo: i64 = if y0 < y1 { y0 } else { y1 }
  let hi: i64 = if y0 < y1 { y1 } else { y0 }
  let mut y: i64 = lo
  while y <= hi {
    blend_px(img, w, h, x, y, r, g, b, alpha)
    y = y + 1i64
  }
}

// 5x7 crisp bitmap font (35 bits packed into u64, row-major MSB=top-left)
fn glyph5x7(ch: u8) -> u64 {
  let c: u8 = if ch >= 97u8 && ch <= 122u8 { ch - 32u8 } else { ch }
  if c == 65u8 { return 15621670449u64 } // A
  if c == 66u8 { return 32801506878u64 } // B
  if c == 67u8 { return 15620129326u64 } // C
  if c == 68u8 { return 32801080894u64 } // D
  if c == 69u8 { return 33840644639u64 } // E
  if c == 70u8 { return 33840644624u64 } // F
  if c == 71u8 { return 15620359726u64 } // G
  if c == 72u8 { return 18842895921u64 } // H
  if c == 73u8 { return 15170932878u64 } // I
  if c == 74u8 { return 7585466956u64 } // J
  if c == 75u8 { return 18879369809u64 } // K
  if c == 76u8 { return 17734058527u64 } // L
  if c == 77u8 { return 19182306865u64 } // M
  if c == 78u8 { return 19115132465u64 } // N
  if c == 79u8 { return 15621211694u64 } // O
  if c == 80u8 { return 32801505808u64 } // P
  if c == 81u8 { return 15621215821u64 } // Q
  if c == 82u8 { return 32801509969u64 } // R
  if c == 83u8 { return 16660235326u64 } // S
  if c == 84u8 { return 33424543876u64 } // T
  if c == 85u8 { return 18842437166u64 } // U
  if c == 86u8 { return 18842436932u64 } // V
  if c == 87u8 { return 18842572657u64 } // W
  if c == 88u8 { return 18834663985u64 } // X
  if c == 89u8 { return 18834657412u64 } // Y
  if c == 90u8 { return 33321787935u64 } // Z
  if c == 48u8 { return 15623448110u64 } // 0
  if c == 49u8 { return 4701950094u64 } // 1
  if c == 50u8 { return 15604064799u64 } // 2
  if c == 51u8 { return 32247317566u64 } // 3
  if c == 52u8 { return 2359917634u64 } // 4
  if c == 53u8 { return 33854359086u64 } // 5
  if c == 54u8 { return 15587034670u64 } // 6
  if c == 55u8 { return 33321787656u64 } // 7
  if c == 56u8 { return 15621113390u64 } // 8
  if c == 57u8 { return 15621129262u64 } // 9
  if c == 45u8 { return 1015808u64 } // -
  if c == 46u8 { return 396u64 } // .
  if c == 44u8 { return 4232u64 } // ,
  if c == 58u8 { return 138416256u64 } // :
  if c == 47u8 { return 1143087376u64 } // /
  if c == 37u8 { return 27718197619u64 } // %
  if c == 95u8 { return 31u64 } // _
  if c == 40u8 { return 2290360450u64 } // (
  if c == 41u8 { return 8726317192u64 } // )
  if c == 43u8 { return 139432064u64 } // +
  if c == 124u8 { return 4433514628u64 } // |
  if c == 61u8 { return 32537600u64 } // =
  if c == 38u8 { return 13510137421u64 } // &
  0u64
}

fn draw_char(img: &mut [u8], w: usize, h: usize, x0: i64, y0: i64, ch: u8, scale: i64, r: u8, g: u8, b: u8) -> () {
  let bits: u64 = glyph5x7(ch)
  if bits == 0u64 { return }
  for row in 0i64..7i64 {
    for col in 0i64..5i64 {
      let bit_idx: u64 = (34i64 - (row * 5i64 + col)) as u64
      if ((bits >> bit_idx) & 1u64) != 0u64 {
        fill_rect(img, w, h, x0 + col * scale, y0 + row * scale, scale, scale, r, g, b)
      }
    }
  }
}

fn draw_text(img: &mut [u8], w: usize, h: usize, x0: i64, y0: i64, s: str, scale: i64, r: u8, g: u8, b: u8) -> () {
  let n: usize = s.len()
  for i in 0usize..n {
    draw_char(img, w, h, x0 + (i as i64) * 6i64 * scale, y0, str_byte(s, i), scale, r, g, b)
  }
}

fn draw_u64_text(img: &mut [u8], w: usize, h: usize, x0: i64, y0: i64, val: u64, scale: i64, r: u8, g: u8, b: u8) -> i64 {
  region tr {
    let mut buf = alloc<u8>(24usize) in tr
    let n: usize = write_u64_dec(buf, 0usize, val)
    for i in 0usize..n {
      draw_char(img, w, h, x0 + (i as i64) * 6i64 * scale, y0, buf[i], scale, r, g, b)
    }
    x0 + (n as i64) * 6i64 * scale
  }
}

fn draw_fixed1_text(img: &mut [u8], w: usize, h: usize, x0: i64, y0: i64, tenths: u64, scale: i64, r: u8, g: u8, b: u8) -> i64 {
  let mut cx: i64 = draw_u64_text(img, w, h, x0, y0, tenths / 10u64, scale, r, g, b)
  draw_char(img, w, h, cx, y0, 46u8, scale, r, g, b)
  cx = cx + 6i64 * scale
  draw_char(img, w, h, cx, y0, (48u64 + (tenths % 10u64)) as u8, scale, r, g, b)
  cx + 6i64 * scale
}

fn render_quantum_png(path_z: &[u8], color: bool) -> i32 {
  let w: usize = 1600usize
  let h: usize = 900usize

  region pr {
    let mut crc8_tbl = alloc<u8>(256usize) in pr
    let mut crc16_tbl = alloc<u16>(256usize) in pr
    crc8_init(crc8_tbl)
    crc16_init(crc16_tbl)

    // Generate rich 48-frame stereo signal (48 * 1024 = 49,152 stereo samples)
    let n_frames: usize = 48usize
    let bs: usize = 1024usize
    let total_s: usize = n_frames * bs
    let mut pcm = alloc<i32>(total_s * 2usize) in pr
    generate_signal(9u32, total_s, 2usize, 16u32, 2026u64, pcm)

    // Encode each frame individually to gather real per-frame ratio, predictor, and LPC residuals
    let mut frame_ratios = alloc<u64>(n_frames) in pr // 0..1100 (tenths of percent)
    let mut frame_preds = alloc<usize>(n_frames) in pr
    let mut lpc_res_env = alloc<i64>(total_s) in pr
    let mut fbuf = alloc<u8>(16384usize) in pr
    let mut fstats = alloc<u64>(8usize) in pr
    let mut ch0_i64 = alloc<i64>(bs) in pr
    let mut qlp_c = alloc<i64>(16usize) in pr
    let mut qlp_sh = alloc<i32>(1usize) in pr
    let mut lpc_res = alloc<i64>(bs) in pr

    let mut tot_flac_bytes: u64 = 0u64
    let mut sum_orig_abs: u64 = 0u64
    let mut sum_res_abs: u64 = 0u64
    let mut psums = alloc<u64>(8usize) in pr
    for k in 0usize..8usize { psums[k] = 0u64 }

    for fi in 0usize..n_frames {
      let s0: usize = fi * bs
      let fl: i64 = encode_frame(pcm, s0, bs, 2usize, 16u32, 44100u32, fi as u64, crc8_tbl, crc16_tbl, fbuf, 0usize, fstats)
      let raw_fb: u64 = (bs as u64) * 4u64
      let fl_u: u64 = if fl > 0i64 { fl as u64 } else { raw_fb }
      tot_flac_bytes = tot_flac_bytes + fl_u
      frame_ratios[fi] = (fl_u * 1000u64) / raw_fb

      for k in 0usize..8usize { psums[k] = psums[k] + fstats[k] }

      // Dominant predictor for bar color
      let mut dom: usize = 3usize
      if fstats[0usize] > 0u64 { dom = 0usize }
      else if fstats[1usize] > 0u64 { dom = 1usize }
      else if fstats[2usize] > fstats[3usize] { dom = 2usize }
      frame_preds[fi] = dom

      // Compute LPC-12 residual on Left channel for Panel 2 visualization
      for i in 0usize..bs {
        let v: i64 = pcm[(s0 + i) * 2usize] as i64
        ch0_i64[i] = v
        sum_orig_abs = sum_orig_abs + (if v < 0i64 { -v } else { v }) as u64
      }
      let ord: usize = compute_lpc_q24(ch0_i64, bs, 16u32, MAX_LPC_ORDER, qlp_c, qlp_sh)
      if ord > 0usize {
        compute_lpc_residuals(ch0_i64, bs, ord, qlp_c, qlp_sh[0], lpc_res)
        for i in 0usize..ord { lpc_res_env[s0 + i] = 0i64 }
        for i in ord..bs {
          let rv: i64 = lpc_res[i - ord]
          lpc_res_env[s0 + i] = rv
          sum_res_abs = sum_res_abs + (if rv < 0i64 { -rv } else { rv }) as u64
        }
      } else {
        for i in 0usize..bs { lpc_res_env[s0 + i] = 0i64 }
      }
    }

    // Allocate 1600x900 RGBA canvas, background #070913 (7, 9, 19)
    let mut img = alloc<u8>(w * h * 4usize) in pr
    fill_rect(img, w, h, 0i64, 0i64, 1600i64, 900i64, 7u8, 9u8, 19u8)

    // Header bar
    fill_rect(img, w, h, 0i64, 0i64, 1600i64, 78i64, 12u8, 17u8, 34u8)
    fill_rect(img, w, h, 0i64, 76i64, 1600i64, 2i64, 37u8, 99u8, 235u8)

    // Panel layout (2x2 grid)
    for pi in 0usize..4usize {
      let px0: i64 = if (pi & 1usize) == 0usize { 36i64 } else { 818i64 }
      let py0: i64 = if pi < 2usize { 104i64 } else { 496i64 }
      let ph0: i64 = if pi < 2usize { 364i64 } else { 368i64 }
      fill_rect(img, w, h, px0, py0, 746i64, ph0, 13u8, 19u8, 36u8)
      draw_rect_border(img, w, h, px0, py0, 746i64, ph0, 30u8, 41u8, 59u8)
    }

    // All static labels rendered via one loop to keep code size tiny
    for ti in 0usize..28usize {
      let mut tx: i64 = 56i64
      let mut ty: i64 = 120i64
      let mut ts: i64 = 1i64
      let mut trgb: u32 = 0x94a3b8u32
      let mut tstr: str = ""
      if ti == 0usize { tx = 36i64; ty = 18i64; ts = 3i64; trgb = 0xe2e8f0u32; tstr = "PHASE_FLAC // RFC 9639 LOSSLESS AUDIO CODEC" }
      else if ti == 1usize { tx = 36i64; ty = 50i64; ts = 2i64; trgb = 0x38bdf8u32; tstr = "PURE PHASE ZERO-UNSAFE | LPC-12 + FIXED + RICE/RICE2 | CRC-8/16 + MD5 BIT-EXACT" }
      else if ti == 2usize { tx = 56i64; ty = 120i64; ts = 2i64; trgb = 0xe2e8f0u32; tstr = "1. STEREO PCM WAVEFORM (49152 SAMPLES, 6 SEGMENTS)" }
      else if ti == 3usize { tx = 56i64; ty = 144i64; ts = 1i64; trgb = 0x38bdf8u32; tstr = "LEFT CH" }
      else if ti == 4usize { tx = 118i64; ty = 144i64; ts = 1i64; trgb = 0xa855f7u32; tstr = "RIGHT CH" }
      else if ti == 5usize { tx = 192i64; ty = 144i64; ts = 1i64; trgb = 0x94a3b8u32; tstr = "TONE | CHIRP | TRANSIENT | SILENCE | NOISE | FM" }
      else if ti == 6usize { tx = 838i64; ty = 120i64; ts = 2i64; trgb = 0xe2e8f0u32; tstr = "2. LPC-12 PREDICTION RESIDUAL COMPARISON" }
      else if ti == 7usize { tx = 838i64; ty = 144i64; ts = 1i64; trgb = 0x2563ebu32; tstr = "ORIGINAL ENV" }
      else if ti == 8usize { tx = 932i64; ty = 144i64; ts = 1i64; trgb = 0x22d3eeu32; tstr = "LPC-12 RESIDUAL" }
      else if ti == 9usize { tx = 1054i64; ty = 144i64; ts = 1i64; trgb = 0x94a3b8u32; tstr = "ENERGY REDUCTION:" }
      else if ti == 10usize { tx = 56i64; ty = 512i64; ts = 2i64; trgb = 0xe2e8f0u32; tstr = "3. PER-FRAME COMPRESSION RATIO (% OF RAW PCM)" }
      else if ti == 11usize { tx = 56i64; ty = 536i64; ts = 1i64; trgb = 0x38bdf8u32; tstr = "LPC" }
      else if ti == 12usize { tx = 92i64; ty = 536i64; ts = 1i64; trgb = 0xa855f7u32; tstr = "FIXED" }
      else if ti == 13usize { tx = 140i64; ty = 536i64; ts = 1i64; trgb = 0x22d3eeu32; tstr = "CONST" }
      else if ti == 14usize { tx = 188i64; ty = 536i64; ts = 1i64; trgb = 0x7c3aedu32; tstr = "VERB" }
      else if ti == 15usize { tx = 248i64; ty = 536i64; ts = 1i64; trgb = 0x94a3b8u32; tstr = "STREAM RATIO:" }
      else if ti == 16usize { tx = 48i64; ty = 573i64; ts = 1i64; trgb = 0x94a3b8u32; tstr = "100%" }
      else if ti == 17usize { tx = 54i64; ty = 701i64; ts = 1i64; trgb = 0x94a3b8u32; tstr = "50%" }
      else if ti == 18usize { tx = 60i64; ty = 827i64; ts = 1i64; trgb = 0x94a3b8u32; tstr = "0%" }
      else if ti == 19usize { tx = 838i64; ty = 512i64; ts = 2i64; trgb = 0xe2e8f0u32; tstr = "4. PREDICTOR BREAKDOWN & CODEC TELEMETRY" }
      else if ti == 20usize { tx = 838i64; ty = 724i64; ts = 2i64; trgb = 0x94a3b8u32; tstr = "STEREO FRAMES:" }
      else if ti == 21usize { tx = 838i64; ty = 750i64; ts = 2i64; trgb = 0x22d3eeu32; tstr = "MID_SIDE:" }
      else if ti == 22usize { tx = 1020i64; ty = 750i64; ts = 2i64; trgb = 0x38bdf8u32; tstr = "L_SIDE:" }
      else if ti == 23usize { tx = 1180i64; ty = 750i64; ts = 2i64; trgb = 0xa855f7u32; tstr = "R_SIDE:" }
      else if ti == 24usize { tx = 1340i64; ty = 750i64; ts = 2i64; trgb = 0x7c3aedu32; tstr = "INDEP:" }
      else if ti == 25usize { tx = 838i64; ty = 790i64; ts = 2i64; trgb = 0x38bdf8u32; tstr = "SPEC: RFC 9639 FLAC + RFC 1321 MD5 + CRC-8/16" }
      else if ti == 26usize { tx = 838i64; ty = 818i64; ts = 2i64; trgb = 0xa855f7u32; tstr = "SAFETY: ZERO UNSAFE | 0 UNPROVEN | FAIL-CLOSED" }
      else { tx = 838i64; ty = 842i64; ts = 1i64; trgb = 0x94a3b8u32; tstr = "ENGINE: PARALLEL PHASE ON EVERY CORE" }
      draw_text(img, w, h, tx, ty, tstr, ts, ((trgb >> 16u32) & 255u32) as u8, ((trgb >> 8u32) & 255u32) as u8, (trgb & 255u32) as u8)
    }

    // ---- PANEL 1: Original Stereo Waveform ----
    let p1x: i64 = 56i64
    let p1w: i64 = 706i64
    let p1cy: i64 = 308i64
    let p1amp: i64 = 132i64
    for gi in 0i64..5i64 {
      let gy: i64 = p1cy - p1amp + (gi * p1amp) / 2i64
      fill_rect(img, w, h, p1x, gy, p1w, 1i64, 26u8, 37u8, 58u8)
      fill_rect(img, w, h, 838i64, gy, p1w, 1i64, 26u8, 37u8, 58u8)
    }
    for col in 0i64..p1w {
      let s_lo: usize = ((col as usize) * total_s) / (p1w as usize)
      let s_hi: usize = (((col + 1i64) as usize) * total_s) / (p1w as usize)
      let mut lmin: i64 = 32767i64
      let mut lmax: i64 = -32768i64
      let mut rmin: i64 = 32767i64
      let mut rmax: i64 = -32768i64
      let mut opeak: i64 = 0i64
      let mut rpeak: i64 = 0i64
      for si in s_lo..s_hi {
        let lv: i64 = pcm[si * 2usize] as i64
        let rv: i64 = pcm[si * 2usize + 1usize] as i64
        if lv < lmin { lmin = lv }
        if lv > lmax { lmax = lv }
        if rv < rmin { rmin = rv }
        if rv > rmax { rmax = rv }
        let oa: i64 = if lv < 0i64 { -lv } else { lv }
        if oa > opeak { opeak = oa }
        let resv: i64 = lpc_res_env[si]
        let ra: i64 = if resv < 0i64 { -resv } else { resv }
        if ra > rpeak { rpeak = ra }
      }
      draw_vline(img, w, h, p1x + col, p1cy - (rmax * p1amp) / 32768i64, p1cy - (rmin * p1amp) / 32768i64, 168u8, 85u8, 247u8, 170u32)
      draw_vline(img, w, h, p1x + col, p1cy - (lmax * p1amp) / 32768i64, p1cy - (lmin * p1amp) / 32768i64, 56u8, 189u8, 248u8, 220u32)
      if rpeak > 32768i64 { rpeak = 32768i64 }
      let oh: i64 = (opeak * p1amp) / 32768i64
      let rh: i64 = (rpeak * p1amp) / 32768i64
      draw_vline(img, w, h, 838i64 + col, p1cy - oh, p1cy + oh, 37u8, 99u8, 235u8, 165u32)
      draw_vline(img, w, h, 838i64 + col, p1cy - rh, p1cy + rh, 34u8, 211u8, 238u8, 235u32)
    }

    let red_pct: u64 = if sum_orig_abs > 0u64 && sum_orig_abs > sum_res_abs {
      ((sum_orig_abs - sum_res_abs) * 1000u64) / sum_orig_abs
    } else { 0u64 }
    let end_rx: i64 = draw_fixed1_text(img, w, h, 1164i64, 144i64, red_pct, 1i64, 34u8, 211u8, 238u8)
    draw_char(img, w, h, end_rx, 144i64, 37u8, 1i64, 34u8, 211u8, 238u8)

    let avg_ratio_10: u64 = (tot_flac_bytes * 1000u64) / ((total_s as u64) * 4u64)
    let end_ar: i64 = draw_fixed1_text(img, w, h, 338i64, 536i64, avg_ratio_10, 1i64, 56u8, 189u8, 248u8)
    draw_char(img, w, h, end_ar, 536i64, 37u8, 1i64, 56u8, 189u8, 248u8)

    let p3x: i64 = 84i64
    let p3y_bot: i64 = 832i64
    let p3h: i64 = 256i64
    for gi in 1i64..5i64 {
      let gy: i64 = p3y_bot - (gi * p3h) / 4i64
      fill_rect(img, w, h, p3x, gy, 676i64, 1i64, 30u8, 41u8, 59u8)
    }

    for fi in 0usize..n_frames {
      let mut rt: u64 = frame_ratios[fi]
      if rt > 1050u64 { rt = 1050u64 }
      let mut bh: i64 = ((rt * (p3h as u64)) / 1000u64) as i64
      if bh < 3i64 { bh = 3i64 }
      if bh > p3h { bh = p3h }
      let dom: usize = frame_preds[fi]
      let mut crgb: u32 = 0x38bdf8u32
      if dom == PRED_FIXED { crgb = 0xa855f7u32 }
      else if dom == PRED_CONSTANT { crgb = 0x22d3eeu32 }
      else if dom == PRED_VERBATIM { crgb = 0x7c3aedu32 }
      fill_rect(img, w, h, p3x + 4i64 + (fi as i64) * 14i64, p3y_bot - bh, 10i64, bh, ((crgb >> 16u32) & 255u32) as u8, ((crgb >> 8u32) & 255u32) as u8, (crgb & 255u32) as u8)
    }

    // ---- PANEL 4: Predictor Mode Breakdown & Codec Stats ----
    let tot_sub: u64 = psums[0] + psums[1] + psums[2] + psums[3]
    let denom_sub: u64 = if tot_sub > 0u64 { tot_sub } else { 1u64 }
    for bi in 0usize..4usize {
      let by: i64 = 558i64 + (bi as i64) * 36i64
      let mut bval: u64 = psums[3]
      let mut blbl: str = "LPC-12"
      let mut brgb: u32 = 0x38bdf8u32
      if bi == 1usize { bval = psums[2]; blbl = "FIXED 0-4"; brgb = 0xa855f7u32 }
      else if bi == 2usize { bval = psums[0]; blbl = "CONSTANT"; brgb = 0x22d3eeu32 }
      else if bi == 3usize { bval = psums[1]; blbl = "VERBATIM"; brgb = 0x7c3aedu32 }
      let rc: u8 = ((brgb >> 16u32) & 255u32) as u8
      let gc: u8 = ((brgb >> 8u32) & 255u32) as u8
      let bc: u8 = (brgb & 255u32) as u8
      draw_text(img, w, h, 838i64, by + 4i64, blbl, 2i64, rc, gc, bc)
      fill_rect(img, w, h, 980i64, by, 450i64, 22i64, 22u8, 32u8, 54u8)
      fill_rect(img, w, h, 980i64, by, ((bval * 450u64) / denom_sub) as i64, 22i64, rc, gc, bc)
      let _u: i64 = draw_u64_text(img, w, h, 1444i64, by + 4i64, bval, 2i64, 226u8, 232u8, 240u8)
    }

    fill_rect(img, w, h, 838i64, 708i64, 706i64, 2i64, 30u8, 41u8, 59u8)
    for ki in 0usize..4usize {
      let mut vx: i64 = 954i64
      let mut kv: u64 = psums[7]
      if ki == 1usize { vx = 1112i64; kv = psums[5] }
      else if ki == 2usize { vx = 1272i64; kv = psums[6] }
      else if ki == 3usize { vx = 1420i64; kv = psums[4] }
      let _s: i64 = draw_u64_text(img, w, h, vx, 750i64, kv, 2i64, 226u8, 232u8, 240u8)
    }

    // Encode RGBA PNG
    let png_cap: usize = w * h * 4usize + 262144usize
    let mut png_buf = alloc<u8>(png_cap) in pr
    let plen: i64 = encode_png_rgba8(img, w, h, png_buf)
    if plen <= 0i64 {
      stderr_str("phase_flac: PNG encoding failed\n")
      return 1i32
    }
    let wr: i64 = write_file_all(path_z, png_buf, plen as usize)
    if wr < 0i64 {
      stderr_str("phase_flac: failed writing PNG file\n")
      return 1i32
    }

    stdout_hdr(color, "PHASE_FLAC PNG")
    stdout_str(" dims=1600x900 rgba_bytes="); stdout_u64((w * h * 4usize) as u64)
    stdout_str(" png_bytes="); stdout_u64(plen as u64)
    stdout_str(" ratio_pct="); stdout_fixed2(avg_ratio_10 * 10u64)
    stdout_str("\n")
    0i32
  }
}

// ============================================================================
// 13. CLI Entrypoint
// ============================================================================

fn print_usage_err(msg: str) -> i32 {
  stderr_str("phase_flac: "); stderr_str(msg); stderr_str("\n")
  stderr_str("usage: phase_flac <selftest|gen|encode|decode|verify|bench|render-png|--render-png> [options]\n")
  2i32
}

fn main() -> i32 {
  let argc: usize = cli_arg_count() as usize
  if argc < 2usize {
    return print_usage_err("missing command")
  }

  let mut color: bool = !has_no_color_env()

  region mr {
    let mut cmd_b = alloc<u8>(64usize) in mr
    let clen: usize = cli_arg_bytes(1usize, cmd_b) as u64
    let mut abuf = alloc<u8>(256usize) in mr
    let mut in_path = alloc<u8>(512usize) in mr
    let mut in_len: usize = 0usize
    let mut out_path = alloc<u8>(512usize) in mr
    let mut out_len: usize = 0usize

    let mut jobs: usize = 1usize
    let mut block_size: usize = DEFAULT_BLOCK_SIZE
    let mut n_tracks: usize = 64usize
    let mut n_samples: usize = 163840usize
    let mut sample_rate: u32 = 44100u32
    let mut channels: usize = 2usize
    let mut bps: u32 = 16u32
    let mut sig_id: u32 = 9u32
    let mut seed: u64 = 42u64

    let is_selftest: bool = arg_eq(cmd_b, clen, "selftest")
    let is_gen: bool = arg_eq(cmd_b, clen, "gen")
    let is_encode: bool = arg_eq(cmd_b, clen, "encode")
    let is_decode: bool = arg_eq(cmd_b, clen, "decode")
    let is_verify: bool = arg_eq(cmd_b, clen, "verify")
    let is_bench: bool = arg_eq(cmd_b, clen, "bench")
    let is_png: bool = arg_eq(cmd_b, clen, "render-png") || arg_eq(cmd_b, clen, "--render-png")

    if !is_selftest && !is_gen && !is_encode && !is_decode && !is_verify && !is_bench && !is_png {
      return print_usage_err("unknown command")
    }

    if is_gen { n_samples = 16384usize }

    let mut ai: usize = 2usize
    while ai < argc {
      let alen: usize = cli_arg_bytes(ai, abuf) as u64
      if arg_eq(abuf, alen, "--no-color") {
        color = false
        ai = ai + 1usize
      } else if arg_eq(abuf, alen, "--jobs") {
        if ai + 1usize >= argc { return print_usage_err("missing value for --jobs") }
        let vlen: usize = cli_arg_bytes(ai + 1usize, abuf) as u64
        let v: i64 = parse_u64_ascii(abuf, 0usize, vlen)
        if v < 1i64 || v > 64i64 { return print_usage_err("--jobs must be 1..64") }
        jobs = v as usize
        ai = ai + 2usize
      } else if arg_eq(abuf, alen, "--blocksize") {
        if ai + 1usize >= argc { return print_usage_err("missing value for --blocksize") }
        let vlen: usize = cli_arg_bytes(ai + 1usize, abuf) as u64
        let v: i64 = parse_u64_ascii(abuf, 0usize, vlen)
        if v < 16i64 || v > 65535i64 { return print_usage_err("--blocksize must be 16..65535") }
        block_size = v as usize
        ai = ai + 2usize
      } else if arg_eq(abuf, alen, "--tracks") {
        if ai + 1usize >= argc { return print_usage_err("missing value for --tracks") }
        let vlen: usize = cli_arg_bytes(ai + 1usize, abuf) as u64
        let v: i64 = parse_u64_ascii(abuf, 0usize, vlen)
        if v < 1i64 || v > 128i64 { return print_usage_err("--tracks must be 1..128") }
        n_tracks = v as usize
        ai = ai + 2usize
      } else if arg_eq(abuf, alen, "--samples") {
        if ai + 1usize >= argc { return print_usage_err("missing value for --samples") }
        let vlen: usize = cli_arg_bytes(ai + 1usize, abuf) as u64
        let v: i64 = parse_u64_ascii(abuf, 0usize, vlen)
        if v < 16i64 || v > 32000000i64 { return print_usage_err("--samples out of range") }
        n_samples = v as usize
        ai = ai + 2usize
      } else if arg_eq(abuf, alen, "--rate") {
        if ai + 1usize >= argc { return print_usage_err("missing value for --rate") }
        let vlen: usize = cli_arg_bytes(ai + 1usize, abuf) as u64
        let v: i64 = parse_u64_ascii(abuf, 0usize, vlen)
        if v < 8000i64 || v > 192000i64 { return print_usage_err("--rate out of range") }
        sample_rate = v as u32
        ai = ai + 2usize
      } else if arg_eq(abuf, alen, "--channels") {
        if ai + 1usize >= argc { return print_usage_err("missing value for --channels") }
        let vlen: usize = cli_arg_bytes(ai + 1usize, abuf) as u64
        let v: i64 = parse_u64_ascii(abuf, 0usize, vlen)
        if v < 1i64 || v > 2i64 { return print_usage_err("--channels must be 1 or 2") }
        channels = v as usize
        ai = ai + 2usize
      } else if arg_eq(abuf, alen, "--bps") {
        if ai + 1usize >= argc { return print_usage_err("missing value for --bps") }
        let vlen: usize = cli_arg_bytes(ai + 1usize, abuf) as u64
        let v: i64 = parse_u64_ascii(abuf, 0usize, vlen)
        if v != 16i64 && v != 24i64 { return print_usage_err("--bps must be 16 or 24") }
        bps = v as u32
        ai = ai + 2usize
      } else if arg_eq(abuf, alen, "--seed") {
        if ai + 1usize >= argc { return print_usage_err("missing value for --seed") }
        let vlen: usize = cli_arg_bytes(ai + 1usize, abuf) as u64
        let v: i64 = parse_u64_ascii(abuf, 0usize, vlen)
        if v < 0i64 { return print_usage_err("invalid --seed") }
        seed = v as u64
        ai = ai + 2usize
      } else if arg_eq(abuf, alen, "--signal") {
        if ai + 1usize >= argc { return print_usage_err("missing value for --signal") }
        let vlen: usize = cli_arg_bytes(ai + 1usize, abuf) as u64
        if arg_eq(abuf, vlen, "multitone") { sig_id = 0u32 }
        else if arg_eq(abuf, vlen, "chirp") { sig_id = 1u32 }
        else if arg_eq(abuf, vlen, "transient") { sig_id = 2u32 }
        else if arg_eq(abuf, vlen, "noise") { sig_id = 3u32 }
        else if arg_eq(abuf, vlen, "silence") { sig_id = 4u32 }
        else if arg_eq(abuf, vlen, "impulse") { sig_id = 5u32 }
        else if arg_eq(abuf, vlen, "dc") { sig_id = 6u32 }
        else if arg_eq(abuf, vlen, "clip") { sig_id = 7u32 }
        else if arg_eq(abuf, vlen, "antiphase") { sig_id = 8u32 }
        else if arg_eq(abuf, vlen, "mixed") { sig_id = 9u32 }
        else if arg_eq(abuf, vlen, "24bit") { sig_id = 10u32; bps = 24u32 }
        else if arg_eq(abuf, vlen, "odd") { sig_id = 11u32 }
        else { return print_usage_err("unknown --signal") }
        ai = ai + 2usize
      } else if arg_eq(abuf, alen, "--out") {
        if ai + 1usize >= argc { return print_usage_err("missing value for --out") }
        out_len = cli_arg_bytes(ai + 1usize, out_path) as u64
        if out_len == 0usize || out_len >= 511usize { return print_usage_err("invalid --out path") }
        out_path[out_len] = 0u8
        ai = ai + 2usize
      } else if alen > 0usize && abuf[0usize] == 45u8 {
        return print_usage_err("unknown flag")
      } else {
        if is_gen || is_png {
          if out_len != 0usize { return print_usage_err("unexpected extra positional argument") }
          out_len = cli_arg_bytes(ai, out_path) as u64
          if out_len == 0usize || out_len >= 511usize { return print_usage_err("invalid output path") }
          out_path[out_len] = 0u8
        } else if in_len == 0usize {
          in_len = cli_arg_bytes(ai, in_path) as u64
          if in_len == 0usize || in_len >= 511usize { return print_usage_err("invalid input path") }
          in_path[in_len] = 0u8
        } else if out_len == 0usize && (is_encode || is_decode) {
          out_len = cli_arg_bytes(ai, out_path) as u64
          if out_len == 0usize || out_len >= 511usize { return print_usage_err("invalid output path") }
          out_path[out_len] = 0u8
        } else {
          return print_usage_err("unexpected extra positional argument")
        }
        ai = ai + 1usize
      }
    }

    if is_selftest { return run_selftest(color) }
    if is_bench { return run_bench_batch(n_tracks, n_samples, block_size, jobs, color) }

    if is_png {
      if out_len == 0usize { return print_usage_err("render-png requires <out.png>") }
      return render_quantum_png(out_path, color)
    }

    if is_gen {
      if out_len == 0usize { return print_usage_err("gen requires <out.wav>") }
      region gr {
        let n_vals: usize = n_samples * channels
        let mut pcm = alloc<i32>(n_vals) in gr
        generate_signal(sig_id, n_samples, channels, bps, seed, pcm)
        let wcap: usize = 64usize + n_vals * ((bps as usize) / 8usize)
        let mut wbuf = alloc<u8>(wcap) in gr
        let wlen: i64 = write_wav_bytes(pcm, n_samples, channels, sample_rate, bps, wbuf)
        if wlen < 0i64 { stderr_str("phase_flac gen: WAV buffer overflow\n"); return 1i32 }
        let wr: i64 = write_file_all(out_path, wbuf, wlen as usize)
        if wr < 0i64 { stderr_str("phase_flac gen: cannot write WAV file\n"); return 1i32 }
        stdout_hdr(color, "PHASE_FLAC GEN")
        stdout_str(" samples="); stdout_u64(n_samples as u64)
        stdout_str(" ch="); stdout_u64(channels as u64)
        stdout_str(" bps="); stdout_u64(bps as u64)
        stdout_str(" bytes="); stdout_u64(wlen as u64)
        stdout_str("\n")
      }
      return 0i32
    }

    if is_encode {
      if in_len == 0usize || out_len == 0usize { return print_usage_err("encode requires <in.wav> <out.flac>") }
      let fsz: i64 = get_file_size(in_path)
      if fsz < 0i64 { stderr_str("phase_flac: cannot open input WAV\n"); return 1i32 }
      let flen: usize = fsz as usize
      if flen > MAX_FILE_BYTES { stderr_str("phase_flac: input exceeds 512 MiB cap\n"); return 1i32 }
      region er {
        let mut crc8_tbl = alloc<u8>(256usize) in er
        let mut crc16_tbl = alloc<u16>(256usize) in er
        crc8_init(crc8_tbl); crc16_init(crc16_tbl)
        let mut wbuf = alloc<u8>(if flen > 0usize { flen } else { 1usize }) in er
        if flen > 0usize && read_file_exact(in_path, wbuf, flen) < 0i64 {
          stderr_str("phase_flac: failed reading input WAV\n"); return 1i32
        }
        let mut wi = alloc<u64>(5usize) in er
        if flen > wbuf.len() { stderr_str("phase_flac: input buffer size mismatch\n"); return 1i32 }
        let wrc: i32 = parse_wav_header(wbuf, flen, wi)
        if wrc != FLAC_OK {
          stderr_str("phase_flac: "); stderr_str(err_name(wrc)); stderr_str("\n"); return 3i32
        }
        let w_ch: usize = wi[0] as usize
        let w_sr: u32 = wi[1] as u32
        let w_bps: u32 = wi[2] as u32
        let w_ts: usize = wi[3] as usize
        let w_off: usize = wi[4] as usize
        let n_vals: usize = w_ts * w_ch
        let mut pcm = alloc<i32>(if n_vals > 0usize { n_vals } else { 1usize }) in er
        read_wav_samples(wbuf, w_off, w_ts, w_ch, w_bps, pcm)

        let out_cap: usize = 65536usize + n_vals * 5usize
        let mut flac_buf = alloc<u8>(out_cap) in er
        let mut md5 = alloc<u8>(16usize) in er
        let mut st = alloc<u64>(12usize) in er
        let t0: u64 = now_ns()
        let olen: i64 = encode_flac_stream(
          pcm, w_ts, w_ch, w_bps, w_sr, block_size, jobs, crc8_tbl, crc16_tbl, flac_buf, md5, st
        )
        let t1: u64 = now_ns()
        if olen < 0i64 || (olen as usize) > flac_buf.len() {
          stderr_str("phase_flac encode: "); stderr_str(err_name(olen as i32)); stderr_str("\n"); return 3i32
        }
        if write_file_all(out_path, flac_buf, olen as usize) < 0i64 {
          stderr_str("phase_flac encode: cannot write output FLAC\n"); return 1i32
        }
        let mut f_md5 = alloc<u8>(16usize) in er
        md5_bytes(flac_buf, olen as usize, f_md5)
        let raw_b: u64 = (n_vals as u64) * ((w_bps as u64) / 8u64)
        let rat: u64 = if raw_b > 0u64 { ((olen as u64) * 10000u64) / raw_b } else { 0u64 }

        stdout_hdr(color, "PHASE_FLAC ENCODE")
        stdout_str(" samples="); stdout_u64(w_ts as u64)
        stdout_str(" ch="); stdout_u64(w_ch as u64)
        stdout_str(" bps="); stdout_u64(w_bps as u64)
        stdout_str(" frames="); stdout_u64(st[8])
        stdout_str(" flac_bytes="); stdout_u64(olen as u64)
        stdout_str(" ratio_pct="); stdout_fixed2(rat)
        stdout_str(" ms="); stdout_fixed2(((t1 - t0) + 5000u64) / 10000u64)
        stdout_str("\n  pcm_md5="); stdout_md5_hex(md5)
        stdout_str(" flac_md5="); stdout_md5_hex(f_md5)
        stdout_str(" digest="); stdout_hex_u64(fnv1a_bytes(flac_buf, 0usize, olen as usize))
        stdout_str("\n")
      }
      return 0i32
    }

    if is_decode || is_verify {
      if in_len == 0usize { return print_usage_err("missing input .flac file") }
      if is_decode && out_len == 0usize { return print_usage_err("decode requires <in.flac> <out.wav>") }
      let fsz: i64 = get_file_size(in_path)
      if fsz < 0i64 { stderr_str("phase_flac: cannot open input FLAC\n"); return 1i32 }
      let flen: usize = fsz as usize
      if flen > MAX_FILE_BYTES { stderr_str("phase_flac: input exceeds 512 MiB cap\n"); return 1i32 }
      region dr {
        let mut crc8_tbl = alloc<u8>(256usize) in dr
        let mut crc16_tbl = alloc<u16>(256usize) in dr
        crc8_init(crc8_tbl); crc16_init(crc16_tbl)
        let mut fbuf = alloc<u8>(if flen > 0usize { flen } else { 1usize }) in dr
        if flen > 0usize && read_file_exact(in_path, fbuf, flen) < 0i64 {
          stderr_str("phase_flac: failed reading input FLAC\n"); return 1i32
        }
        let mut info = alloc<u64>(8usize) in dr
        let mut exp_md5 = alloc<u8>(16usize) in dr
        if flen > fbuf.len() { stderr_str("phase_flac: input buffer size mismatch\n"); return 1i32 }
        let mrc: i32 = parse_flac_metadata(fbuf, flen, info, exp_md5)
        if mrc != FLAC_OK {
          stderr_str("phase_flac: "); stderr_str(err_name(mrc)); stderr_str("\n"); return 3i32
        }
        let si_ch: usize = info[3] as usize
        let si_bps: u32 = info[4] as u32
        let si_sr: u32 = info[2] as u32
        let est_ts: usize = if info[5] > 0u64 { info[5] as usize } else { flen * 2usize }
        let cap_vals: usize = est_ts * si_ch
        if cap_vals * 4usize > MAX_FILE_BYTES {
          stderr_str("phase_flac: decoded PCM exceeds 512 MiB cap\n"); return 1i32
        }
        let mut pcm = alloc<i32>(if cap_vals > 0usize { cap_vals } else { 1usize }) in dr
        let mut got_md5 = alloc<u8>(16usize) in dr
        let mut dstats = alloc<u64>(10usize) in dr
        let t0: u64 = now_ns()
        let drc: i32 = decode_flac_stream(fbuf, flen, crc8_tbl, crc16_tbl, pcm, info, got_md5, dstats)
        let t1: u64 = now_ns()
        if drc != FLAC_OK {
          stderr_str("phase_flac: "); stderr_str(err_name(drc)); stderr_str("\n"); return 3i32
        }
        let dec_ts: usize = info[5] as usize
        if is_decode {
          let wcap: usize = 64usize + dec_ts * si_ch * ((si_bps as usize) / 8usize)
          let mut wbuf = alloc<u8>(wcap) in dr
          let wlen: i64 = write_wav_bytes(pcm, dec_ts, si_ch, si_sr, si_bps, wbuf)
          if wlen < 0i64 || write_file_all(out_path, wbuf, wlen as usize) < 0i64 {
            stderr_str("phase_flac decode: failed writing output WAV\n"); return 1i32
          }
        }
        stdout_hdr(color, if is_decode { "PHASE_FLAC DECODE" } else { "PHASE_FLAC VERIFY" })
        stdout_str(" samples="); stdout_u64(dec_ts as u64)
        stdout_str(" ch="); stdout_u64(si_ch as u64)
        stdout_str(" bps="); stdout_u64(si_bps as u64)
        stdout_str(" rate="); stdout_u64(si_sr as u64)
        stdout_str(" frames="); stdout_u64(dstats[8])
        stdout_str(" ms="); stdout_fixed2(((t1 - t0) + 5000u64) / 10000u64)
        stdout_str("\n  pcm_md5="); stdout_md5_hex(got_md5)
        stdout_str(" lpc="); stdout_u64(dstats[3])
        stdout_str(" fixed="); stdout_u64(dstats[2])
        stdout_str(" const="); stdout_u64(dstats[0])
        stdout_str(" verb="); stdout_u64(dstats[1])
        stdout_str("\n")
      }
      return 0i32
    }

    0i32
  }
}
