// phase_shape.ph
// Pure-Phase Zero-Unsafe Unicode Bidi (UAX #9) + Line Breaking (UAX #14) +
// OpenType GSUB/GPOS Text Shaper + Knuth-Plass Optimal Paragraph Line Breaker
// + 1600x900 RGBA8 DEFLATE Phase Quantum Typography PNG Renderer.
//
// Zero unsafe, zero external libraries, pure ASCII source.
// Links only /usr/lib/libSystem.B.dylib.

use std::env::env_is_nonempty;
use std::fs::{open_ro, creat_file, lseek_fd, seek_set, seek_end, read_fd_range, write_fd_range, close_fd};

// ============================================================================
// 1. Constants, Error Codes, Unicode Bidi / UAX #14 / OpenType Enums
// ============================================================================

const OK: i32 = 0i32
const ERR_UTF8: i32 = -1i32
const ERR_NUL_BYTE: i32 = -2i32
const ERR_BIDI_DEPTH: i32 = -3i32
const ERR_BAD_WIDTH: i32 = -4i32
const ERR_BAD_FONT_TABLE: i32 = -5i32
const ERR_CAPACITY: i32 = -6i32
const ERR_IO: i32 = -7i32
const ERR_PARSE: i32 = -8i32

const MAX_BIDI_DEPTH: usize = 125usize
const MAX_GLYPHS: usize = 2048usize
const MAX_BREAKS: usize = 512usize
const MAX_LINES: usize = 512usize
const MAX_GSUB_RULES: usize = 32usize
const MAX_FILE_BYTES: usize = 4194304usize
const NUM_GLYPHS: usize = 256usize
const NUM_KERN_CLASSES: usize = 16usize
const PAR_BLOCKS: usize = 15usize
const COL_FONT_UNITS: i64 = 560i64

const FNV_OFFSET: u64 = 14695981039346656037u64
const FNV_PRIME: u64 = 1099511628211u64

// UAX #9 Bidi_Class enum
const BC_L: u8 = 0u8
const BC_R: u8 = 1u8
const BC_AL: u8 = 2u8
const BC_EN: u8 = 3u8
const BC_ES: u8 = 4u8
const BC_ET: u8 = 5u8
const BC_AN: u8 = 6u8
const BC_CS: u8 = 7u8
const BC_NSM: u8 = 8u8
const BC_BN: u8 = 9u8
const BC_B: u8 = 10u8
const BC_S: u8 = 11u8
const BC_WS: u8 = 12u8
const BC_ON: u8 = 13u8
const BC_LRE: u8 = 14u8
const BC_LRO: u8 = 15u8
const BC_RLE: u8 = 16u8
const BC_RLO: u8 = 17u8
const BC_PDF: u8 = 18u8
const BC_LRI: u8 = 19u8
const BC_RLI: u8 = 20u8
const BC_FSI: u8 = 21u8
const BC_PDI: u8 = 22u8

// UAX #14 Line_Break class enum
const LB_AL: u8 = 0u8
const LB_NU: u8 = 1u8
const LB_SP: u8 = 2u8
const LB_BK: u8 = 3u8
const LB_CR: u8 = 4u8
const LB_LF: u8 = 5u8
const LB_GL: u8 = 6u8
const LB_ZW: u8 = 7u8
const LB_BA: u8 = 8u8
const LB_HY: u8 = 9u8
const LB_OP: u8 = 10u8
const LB_CL: u8 = 11u8
const LB_EX: u8 = 12u8
const LB_IS: u8 = 13u8
const LB_NS: u8 = 14u8
const LB_ID: u8 = 15u8
const LB_CM: u8 = 16u8

// Break opportunity actions after codepoint/glyph i
const BRK_NO: u8 = 0u8
const BRK_ALLOW: u8 = 1u8
const BRK_HYPHEN: u8 = 2u8
const BRK_MUST: u8 = 3u8

// Special Glyph IDs (ASCII 32..126 map directly to GID 32..126)
const GID_NOTDEF: u16 = 0u16
const GID_SPACE: u16 = 32u16
const GID_NBSP: u16 = 128u16
const GID_FI: u16 = 129u16
const GID_FL: u16 = 130u16
const GID_FF: u16 = 131u16
const GID_FFI: u16 = 132u16
const GID_FFL: u16 = 133u16
const GID_ST: u16 = 134u16
const GID_TH: u16 = 135u16
const GID_ARROW: u16 = 136u16
const GID_LAM_ALEF: u16 = 137u16
const GID_ENDASH: u16 = 138u16
const GID_EMDASH: u16 = 139u16
const GID_SHY: u16 = 140u16
const GID_ZWSP: u16 = 141u16
const GID_CTRL: u16 = 142u16
const GID_NEWLINE: u16 = 143u16
const GID_MK_GRAVE: u16 = 226u16
const GID_MK_ACUTE: u16 = 227u16
const GID_MK_CIRC: u16 = 228u16
const GID_MK_TILDE: u16 = 229u16
const GID_MK_DIAER: u16 = 230u16
const GID_MK_DOTBELOW: u16 = 231u16
const GID_MK_HEB: u16 = 232u16
const GID_MK_ARB: u16 = 233u16

// Shaped glyph flags
const GFLAG_LIGATURE: u8 = 1u8
const GFLAG_KERNED: u8 = 2u8
const GFLAG_MARK: u8 = 4u8
const GFLAG_MKMK: u8 = 8u8

// Knuth-Plass constants
const KP_INF: i64 = 1000000000000000i64
const KP_BAD_MAX: i64 = 100000i64
const KP_HYPHEN_PEN: i64 = 50i64
const KP_DOUBLE_HYPHEN_DEM: i64 = 3000i64
const KP_FITNESS_DEM: i64 = 3000i64
const KP_SPACE_W: i64 = 280i64
const KP_SPACE_STRETCH: i64 = 280i64
const KP_SPACE_SHRINK: i64 = 95i64
const KP_EMERGENCY_STRETCH: i64 = 840i64
const KP_HYPHEN_W: i64 = 340i64

// ============================================================================
// 2. Utility Helpers: Hashing, Formatting, Strict Parsing, NO_COLOR & File I/O
// ============================================================================

fn err_name(rc: i32) -> str {
  if rc == OK { return "OK" }
  if rc == ERR_UTF8 { return "ERR_UTF8" }
  if rc == ERR_NUL_BYTE { return "ERR_NUL_BYTE" }
  if rc == ERR_BIDI_DEPTH { return "ERR_BIDI_DEPTH" }
  if rc == ERR_BAD_WIDTH { return "ERR_BAD_WIDTH" }
  if rc == ERR_BAD_FONT_TABLE { return "ERR_BAD_FONT_TABLE" }
  if rc == ERR_CAPACITY { return "ERR_CAPACITY" }
  if rc == ERR_IO { return "ERR_IO" }
  if rc == ERR_PARSE { return "ERR_PARSE" }
  "ERR_UNKNOWN"
}

fn abs_i64(x: i64) -> i64 {
  if x < 0i64 { return 0i64 - x }
  x
}

fn min_usize(a: usize, b: usize) -> usize {
  if a < b { return a }
  b
}

fn max_usize(a: usize, b: usize) -> usize {
  if a > b { return a }
  b
}

fn fnv1a_u64(h: u64, v: u64) -> u64 {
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

fn copy_str_to_buf(s: str, buf: &mut [u8], off: usize) -> usize {
  let n: usize = s.len()
  let bl: usize = buf.len()
  if off >= bl { return 0usize }
  let lim: usize = min_usize(n, bl - off)
  for i in 0usize..lim {
    buf[off + i] = str_byte(s, i)
  }
  lim
}

fn append_u8(buf: &mut [u8], off: usize, b: u8) -> usize {
  if off < buf.len() {
    buf[off] = b
    return off + 1usize
  }
  off
}

fn append_utf8_cp(buf: &mut [u8], off: usize, cp: u32) -> usize {
  let bl: usize = buf.len()
  if cp < 128u32 {
    if off < bl { buf[off] = cp as u8; return off + 1usize }
    return off
  }
  if cp < 2048u32 {
    if off + 1usize < bl {
      buf[off] = (192u32 | (cp >> 6u32)) as u8
      buf[off + 1usize] = (128u32 | (cp & 63u32)) as u8
      return off + 2usize
    }
    return off
  }
  if cp < 65536u32 {
    if off + 2usize < bl {
      buf[off] = (224u32 | (cp >> 12u32)) as u8
      buf[off + 1usize] = (128u32 | ((cp >> 6u32) & 63u32)) as u8
      buf[off + 2usize] = (128u32 | (cp & 63u32)) as u8
      return off + 3usize
    }
    return off
  }
  if off + 3usize < bl {
    buf[off] = (240u32 | (cp >> 18u32)) as u8
    buf[off + 1usize] = (128u32 | ((cp >> 12u32) & 63u32)) as u8
    buf[off + 2usize] = (128u32 | ((cp >> 6u32) & 63u32)) as u8
    buf[off + 3usize] = (128u32 | (cp & 63u32)) as u8
    return off + 4usize
  }
  off
}

fn write_u64_dec(buf: &mut [u8], off: usize, val: u64) -> usize {
  let bl: usize = buf.len()
  if val == 0u64 {
    if off < bl { buf[off] = 48u8 }
    return 1usize
  }
  region r {
    let mut tmp = alloc<u8>(24usize) in r
    let mut n: usize = 0usize
    let mut v: u64 = val
    while v > 0u64 && n < 24usize {
      tmp[n] = (48u64 + (v % 10u64)) as u8
      v = v / 10u64
      n = n + 1usize
    }
    for i in 0usize..n {
      if off + i < bl {
        buf[off + i] = tmp[n - 1usize - i]
      }
    }
    n
  }
}

fn write_i64_dec(buf: &mut [u8], off: usize, val: i64) -> usize {
  if val < 0i64 {
    if off < buf.len() { buf[off] = 45u8 }
    let mag: u64 = 0u64 - (val as u64)
    return 1usize + write_u64_dec(buf, off + 1usize, mag)
  }
  write_u64_dec(buf, off, val as u64)
}

fn write_u64_hex16(buf: &mut [u8], off: usize, val: u64) -> usize {
  let hex: str = "0123456789abcdef"
  let bl: usize = buf.len()
  for i in 0usize..16usize {
    let sh: u64 = (60usize - i * 4usize) as u64
    let nib: usize = ((val >> sh) & 15u64) as usize
    if off + i < bl {
      buf[off + i] = str_byte(hex, nib)
    }
  }
  16usize
}

fn write_f64_fixed2(buf: &mut [u8], off: usize, v_in: f64) -> usize {
  let mut p: usize = off
  let bl: usize = buf.len()
  let mut v: f64 = v_in
  if v < 0.0f64 {
    if p < bl { buf[p] = 45u8 }
    p = p + 1usize
    v = 0.0f64 - v
  }
  let scaled: u64 = (v * 100.0f64 + 0.5f64) as u64
  let ip: u64 = scaled / 100u64
  let fp: u64 = scaled % 100u64
  p = p + write_u64_dec(buf, p, ip)
  if p < bl { buf[p] = 46u8 }
  p = p + 1usize
  if p < bl { buf[p] = (48u64 + (fp / 10u64)) as u8 }
  p = p + 1usize
  if p < bl { buf[p] = (48u64 + (fp % 10u64)) as u8 }
  p = p + 1usize
  p - off
}

fn write_be_u32(buf: &mut [u8], off: usize, v: u32) -> () {
  if off + 3usize < buf.len() {
    buf[off] = ((v >> 24u32) & 255u32) as u8
    buf[off + 1usize] = ((v >> 16u32) & 255u32) as u8
    buf[off + 2usize] = ((v >> 8u32) & 255u32) as u8
    buf[off + 3usize] = (v & 255u32) as u8
  }
}

fn arg_eq(buf: &[u8], len: usize, lit: str) -> bool {
  if len != lit.len() || len > buf.len() { return false }
  for i in 0usize..len {
    if buf[i] != str_byte(lit, i) { return false }
  }
  true
}

fn copy_u8(dst: &mut [u8], doff: usize, src: &[u8], soff: usize, n: usize) -> () {
  if doff + n <= dst.len() && soff + n <= src.len() {
    for i in 0usize..n {
      dst[doff + i] = src[soff + i]
    }
  }
}

fn has_nul_byte(buf: &[u8], len: usize) -> bool {
  if len <= buf.len() {
    for i in 0usize..len {
      if buf[i] == 0u8 { return true }
    }
  }
  false
}

fn parse_i64_strict(buf: &[u8], len: usize, out: &mut [i64]) -> bool {
  if len == 0usize || len > buf.len() || out.len() == 0usize { return false }
  let mut i: usize = 0usize
  let mut neg: bool = false
  if buf[0usize] == 45u8 { neg = true; i = 1usize }
  else if buf[0usize] == 43u8 { i = 1usize }
  if i >= len { return false }
  let mut acc: i64 = 0i64
  while i < len {
    let b: u8 = buf[i]
    if b < 48u8 || b > 57u8 { return false }
    if acc > 922337203685477580i64 { return false }
    acc = acc * 10i64 + ((b - 48u8) as i64)
    i = i + 1usize
  }
  out[0usize] = if neg { 0i64 - acc } else { acc }
  true
}

fn cstr_len(path_z: &[u8]) -> usize {
  let mut i: usize = 0usize
  while i < path_z.len() && path_z[i] != 0u8 { i = i + 1usize }
  i
}

fn read_file_strict(path_z: &[u8], out: &mut [u8], out_len: &mut [usize]) -> i32 {
  let plen: usize = cstr_len(path_z)
  if plen == 0usize || plen == path_z.len() || out_len.len() == 0usize { return ERR_IO }
  let fd: i32 = open_ro(&path_z[0usize..plen])
  if fd < 0i32 { return ERR_IO }
  let sz: i64 = lseek_fd(fd, 0i64, seek_end())
  if sz < 0i64 || (sz as usize) > out.len() || (sz as usize) > MAX_FILE_BYTES {
    let _c: i32 = close_fd(fd)
    return ERR_CAPACITY
  }
  let r0: i64 = lseek_fd(fd, 0i64, seek_set())
  if r0 < 0i64 {
    let _c: i32 = close_fd(fd)
    return ERR_IO
  }
  let mut got: usize = 0usize
  let target: usize = sz as usize
  while got < target && target <= out.len() {
    let n: i64 = read_fd_range(fd, &mut out[got..target], target - got)
    if n <= 0i64 {
      let _c: i32 = close_fd(fd)
      return ERR_IO
    }
    got = got + (n as usize)
  }
  let _c: i32 = close_fd(fd)
  if has_nul_byte(out, got) { return ERR_NUL_BYTE }
  out_len[0usize] = got
  OK
}

fn write_file_all(path_z: &[u8], data: &[u8], len: usize) -> i32 {
  let plen: usize = cstr_len(path_z)
  if plen == 0usize || plen == path_z.len() || len > data.len() { return ERR_IO }
  let fd: i32 = creat_file(&path_z[0usize..plen], 420i32)
  if fd < 0i32 { return ERR_IO }
  let mut sent: usize = 0usize
  while sent < len && len <= data.len() {
    let n: i64 = write_fd_range(fd, &data[sent..len], len - sent)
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
// 3. Strict Fail-Closed UTF-8 Decoder (RFC 3629, Hot-Loop BCE-Elided)
// ============================================================================

fn decode_utf8_strict(
  src: &[u8], start: usize, end: usize,
  cps: &mut [u32], byte_offs: &mut [u32], cap: usize
) -> i64 {
  if start <= end && end <= src.len() {
    if cap <= cps.len() && cap <= byte_offs.len() {
      let mut i: usize = start
      let mut n: usize = 0usize
      while i < end {
        let b0: u8 = src[i]
        if b0 == 0u8 { return ERR_NUL_BYTE as i64 }
        if n < cap {
          if b0 < 128u8 {
            cps[n] = b0 as u32
            byte_offs[n] = (i - start) as u32
            n = n + 1usize
            i = i + 1usize
          } else if b0 >= 194u8 && b0 <= 223u8 {
            if i + 1usize < end {
              let b1: u8 = src[i + 1usize]
              if (b1 & 192u8) != 128u8 { return ERR_UTF8 as i64 }
              let cp: u32 = (((b0 & 31u8) as u32) << 6u32) | ((b1 & 63u8) as u32)
              if cp < 128u32 { return ERR_UTF8 as i64 }
              cps[n] = cp
              byte_offs[n] = (i - start) as u32
              n = n + 1usize
              i = i + 2usize
            } else { return ERR_UTF8 as i64 }
          } else if b0 >= 224u8 && b0 <= 239u8 {
            if i + 2usize < end {
              let b1: u8 = src[i + 1usize]
              let b2: u8 = src[i + 2usize]
              if (b1 & 192u8) != 128u8 || (b2 & 192u8) != 128u8 { return ERR_UTF8 as i64 }
              let cp: u32 = (((b0 & 15u8) as u32) << 12u32) | (((b1 & 63u8) as u32) << 6u32) | ((b2 & 63u8) as u32)
              if cp < 2048u32 || (cp >= 55296u32 && cp <= 57343u32) { return ERR_UTF8 as i64 }
              cps[n] = cp
              byte_offs[n] = (i - start) as u32
              n = n + 1usize
              i = i + 3usize
            } else { return ERR_UTF8 as i64 }
          } else if b0 >= 240u8 && b0 <= 244u8 {
            if i + 3usize < end {
              let b1: u8 = src[i + 1usize]
              let b2: u8 = src[i + 2usize]
              let b3: u8 = src[i + 3usize]
              if (b1 & 192u8) != 128u8 || (b2 & 192u8) != 128u8 || (b3 & 192u8) != 128u8 { return ERR_UTF8 as i64 }
              let cp: u32 = (((b0 & 7u8) as u32) << 18u32) | (((b1 & 63u8) as u32) << 12u32) |
                            (((b2 & 63u8) as u32) << 6u32) | ((b3 & 63u8) as u32)
              if cp < 65536u32 || cp > 1114111u32 { return ERR_UTF8 as i64 }
              cps[n] = cp
              byte_offs[n] = (i - start) as u32
              n = n + 1usize
              i = i + 4usize
            } else { return ERR_UTF8 as i64 }
          } else {
            return ERR_UTF8 as i64
          }
        } else {
          return ERR_CAPACITY as i64
        }
      }
      return n as i64
    }
    return ERR_CAPACITY as i64
  }
  ERR_UTF8 as i64
}

// ============================================================================
// 4. Unicode Bidirectional Algorithm (UAX #9) + Flat Lookup Tables
// ============================================================================

fn init_ascii_tables(ascii_bidi: &mut [u8], ascii_lb: &mut [u8]) -> () {
  if ascii_bidi.len() >= 128usize && ascii_lb.len() >= 128usize {
    for i in 0usize..128usize {
      ascii_bidi[i] = BC_ON
      ascii_lb[i] = LB_AL
    }
    for c in 65usize..91usize { ascii_bidi[c] = BC_L; ascii_lb[c] = LB_AL }
    for c in 97usize..123usize { ascii_bidi[c] = BC_L; ascii_lb[c] = LB_AL }
    for c in 48usize..58usize { ascii_bidi[c] = BC_EN; ascii_lb[c] = LB_NU }
    ascii_bidi[9usize] = BC_S; ascii_lb[9usize] = LB_BA
    ascii_bidi[10usize] = BC_B; ascii_lb[10usize] = LB_LF
    ascii_bidi[11usize] = BC_S; ascii_lb[11usize] = LB_BK
    ascii_bidi[12usize] = BC_WS; ascii_lb[12usize] = LB_BK
    ascii_bidi[13usize] = BC_B; ascii_lb[13usize] = LB_CR
    ascii_bidi[32usize] = BC_WS; ascii_lb[32usize] = LB_SP
    ascii_bidi[43usize] = BC_ES
    ascii_bidi[45usize] = BC_ES
    ascii_bidi[35usize] = BC_ET
    ascii_bidi[36usize] = BC_ET
    ascii_bidi[37usize] = BC_ET
    ascii_bidi[44usize] = BC_CS
    ascii_bidi[46usize] = BC_CS
    ascii_bidi[47usize] = BC_CS
    ascii_bidi[58usize] = BC_CS
    ascii_lb[45usize] = LB_HY
    ascii_lb[47usize] = LB_BA
    ascii_lb[40usize] = LB_OP
    ascii_lb[91usize] = LB_OP
    ascii_lb[123usize] = LB_OP
    ascii_lb[41usize] = LB_CL
    ascii_lb[93usize] = LB_CL
    ascii_lb[125usize] = LB_CL
    ascii_lb[33usize] = LB_EX
    ascii_lb[63usize] = LB_EX
    ascii_lb[44usize] = LB_IS
    ascii_lb[46usize] = LB_IS
    ascii_lb[58usize] = LB_IS
    ascii_lb[59usize] = LB_IS
  }
}

fn classify_bidi_non_ascii(cp: u32) -> u8 {
  // Explicit bidi formatting controls
  if cp == 8234u32 { return BC_LRE }  // U+202A
  if cp == 8235u32 { return BC_RLE }  // U+202B
  if cp == 8236u32 { return BC_PDF }  // U+202C
  if cp == 8237u32 { return BC_LRO }  // U+202D
  if cp == 8238u32 { return BC_RLO }  // U+202E
  if cp == 8294u32 { return BC_LRI }  // U+2066
  if cp == 8295u32 { return BC_RLI }  // U+2067
  if cp == 8296u32 { return BC_FSI }  // U+2068
  if cp == 8297u32 { return BC_PDI }  // U+2069
  if cp == 8206u32 { return BC_L }    // U+200E LRM
  if cp == 8207u32 { return BC_R }    // U+200F RLM
  if cp == 1564u32 { return BC_AL }   // U+061C ALM
  if cp == 160u32 { return BC_CS }    // U+00A0 NBSP
  if cp == 8203u32 { return BC_BN }   // U+200B ZWSP
  if cp == 173u32 { return BC_BN }    // U+00AD SHY
  if cp == 8232u32 { return BC_WS }   // U+2028
  if cp == 8233u32 { return BC_B }    // U+2029
  if cp >= 8192u32 && cp <= 8202u32 { return BC_WS }
  if cp == 12288u32 { return BC_WS }  // U+3000
  // Combining Diacritical Marks -> NSM
  if cp >= 768u32 && cp <= 879u32 { return BC_NSM }     // U+0300..U+036F
  // Hebrew: points are NSM, letters are R
  if cp >= 1425u32 && cp <= 1469u32 { return BC_NSM }   // U+0591..U+05BD
  if cp >= 1424u32 && cp <= 1535u32 { return BC_R }     // U+0590..U+05FF
  if cp >= 64285u32 && cp <= 64335u32 { return BC_R }   // U+FB1D..U+FB4F
  // Arabic: harakat NSM, Arabic-Indic digits AN, Extended digits EN, letters AL
  if cp >= 1611u32 && cp <= 1631u32 { return BC_NSM }   // U+064B..U+065F
  if cp == 1648u32 { return BC_NSM }                    // U+0670
  if cp >= 1632u32 && cp <= 1641u32 { return BC_AN }    // U+0660..U+0669
  if cp >= 1776u32 && cp <= 1785u32 { return BC_EN }    // U+06F0..U+06F9
  if cp >= 1536u32 && cp <= 1791u32 { return BC_AL }    // U+0600..U+06FF
  if cp >= 64336u32 && cp <= 65023u32 { return BC_AL }  // U+FB50..U+FDFF
  if cp >= 65136u32 && cp <= 65279u32 { return BC_AL }  // U+FE70..U+FEFF
  // Punctuation / dashes
  if cp >= 8208u32 && cp <= 8231u32 { return BC_ON }
  if cp >= 12289u32 && cp <= 12351u32 { return BC_ON }  // CJK punctuation
  // Strong LTR scripts (Latin Ext, Greek, Cyrillic, CJK, Hangul)
  if cp >= 192u32 && cp <= 1423u32 { return BC_L }
  if cp >= 12352u32 && cp <= 40959u32 { return BC_L }
  if cp >= 44032u32 && cp <= 55215u32 { return BC_L }
  BC_ON
}

fn is_isolate_init(bc: u8) -> bool {
  bc == BC_LRI || bc == BC_RLI || bc == BC_FSI
}

fn is_explicit_fmt(bc: u8) -> bool {
  bc == BC_LRE || bc == BC_LRO || bc == BC_RLE || bc == BC_RLO || bc == BC_PDF
}

fn dir_from_level(lvl: u8) -> u8 {
  if (lvl & 1u8) != 0u8 { return BC_R }
  BC_L
}

fn bracket_match(open_cp: u32, close_cp: u32) -> bool {
  if open_cp == 40u32 && close_cp == 41u32 { return true }
  if open_cp == 91u32 && close_cp == 93u32 { return true }
  if open_cp == 123u32 && close_cp == 125u32 { return true }
  false
}

fn is_open_bracket(cp: u32) -> bool {
  cp == 40u32 || cp == 91u32 || cp == 123u32
}

fn is_close_bracket(cp: u32) -> bool {
  cp == 41u32 || cp == 93u32 || cp == 125u32
}

// Compute first strong direction in [start..end) skipping nested isolates (P2/P3 & FSI)
fn first_strong_dir(orig_bc: &[u8], start: usize, end: usize) -> u8 {
  if end <= orig_bc.len() {
    let mut iso: usize = 0usize
    let mut i: usize = start
    while i < end {
      let bc: u8 = orig_bc[i]
      if is_isolate_init(bc) {
        iso = iso + 1usize
      } else if bc == BC_PDI {
        if iso > 0usize { iso = iso - 1usize }
        else { return 0u8 }
      } else if iso == 0usize {
        if bc == BC_L { return 0u8 }
        if bc == BC_R || bc == BC_AL { return 1u8 }
      }
      i = i + 1usize
    }
  }
  0u8
}

// L2 visual reordering on levels[0..n], outputting visual->logical map vis_order[0..n]
fn bidi_reorder_l2(levels: &[u8], n: usize, vis_order: &mut [u32]) -> () {
  if n > 0usize && n <= levels.len() && n <= vis_order.len() {
    let mut max_lvl: u8 = 0u8
    let mut min_odd: u8 = 255u8
    for i in 0usize..n {
      vis_order[i] = i as u32
      let lv: u8 = levels[i]
      if lv > max_lvl { max_lvl = lv }
      if (lv & 1u8) != 0u8 && lv < min_odd { min_odd = lv }
    }
    if min_odd == 255u8 || max_lvl == 0u8 { return }
    let mut cur: u8 = max_lvl
    while cur >= min_odd {
      let mut i: usize = 0usize
      while i < n {
        if levels[i] >= cur {
          let s: usize = i
          while i < n && levels[i] >= cur { i = i + 1usize }
          let mut lo: usize = s
          let mut hi: usize = i - 1usize
          while lo < hi {
            let t: u32 = vis_order[lo]
            vis_order[lo] = vis_order[hi]
            vis_order[hi] = t
            lo = lo + 1usize
            hi = hi - 1usize
          }
        } else {
          i = i + 1usize
        }
      }
      if cur == 0u8 { break }
      cur = cur - 1u8
    }
  }
}

fn bidi_apply_explicit(
  orig_bc: &[u8], work_bc: &mut [u8], levels: &mut [u8],
  n: usize, para_lvl: u8,
  stk_lvl: &mut [u8], stk_ovr: &mut [u8], stk_iso: &mut [u8]
) -> i32 {
  if n <= orig_bc.len() && n <= work_bc.len() && n <= levels.len() &&
     stk_lvl.len() >= 128usize && stk_ovr.len() >= 128usize && stk_iso.len() >= 128usize {
    let mut sp: usize = 0usize
    stk_lvl[0usize] = para_lvl
    stk_ovr[0usize] = 0u8
    stk_iso[0usize] = 0u8
    let mut iso_depth: usize = 0usize
    for i in 0usize..n {
      let bc: u8 = orig_bc[i]
      let spm: usize = sp & 127usize
      let cur_lvl: u8 = stk_lvl[spm]
      let cur_ovr: u8 = stk_ovr[spm]
      if bc == BC_RLE || bc == BC_RLO || bc == BC_LRE || bc == BC_LRO {
        let next_l: u8 = if bc == BC_RLE || bc == BC_RLO {
          (cur_lvl + 1u8) | 1u8
        } else {
          (cur_lvl + 2u8) & 254u8
        }
        if (next_l as usize) > MAX_BIDI_DEPTH || sp + 1usize >= 127usize {
          return ERR_BIDI_DEPTH
        }
        levels[i] = cur_lvl
        work_bc[i] = BC_BN
        sp = sp + 1usize
        let sp1: usize = sp & 127usize
        stk_lvl[sp1] = next_l
        stk_ovr[sp1] = if bc == BC_LRO { 1u8 } else if bc == BC_RLO { 2u8 } else { 0u8 }
        stk_iso[sp1] = 0u8
      } else if bc == BC_LRI || bc == BC_RLI || bc == BC_FSI {
        levels[i] = cur_lvl
        if cur_ovr == 1u8 { work_bc[i] = BC_L }
        else if cur_ovr == 2u8 { work_bc[i] = BC_R }
        let eff_rli: bool = if bc == BC_RLI {
          true
        } else if bc == BC_LRI {
          false
        } else {
          first_strong_dir(orig_bc, i + 1usize, n) == 1u8
        }
        let next_l: u8 = if eff_rli {
          (cur_lvl + 1u8) | 1u8
        } else {
          (cur_lvl + 2u8) & 254u8
        }
        if (next_l as usize) > MAX_BIDI_DEPTH || sp + 1usize >= 127usize {
          return ERR_BIDI_DEPTH
        }
        sp = sp + 1usize
        let sp1: usize = sp & 127usize
        stk_lvl[sp1] = next_l
        stk_ovr[sp1] = 0u8
        stk_iso[sp1] = 1u8
        iso_depth = iso_depth + 1usize
      } else if bc == BC_PDF {
        levels[i] = cur_lvl
        work_bc[i] = BC_BN
        if sp > 0usize && stk_iso[spm] == 0u8 {
          sp = sp - 1usize
        }
      } else if bc == BC_PDI {
        if iso_depth > 0usize {
          while sp > 0usize && stk_iso[sp & 127usize] == 0u8 { sp = sp - 1usize }
          if sp > 0usize { sp = sp - 1usize }
          iso_depth = iso_depth - 1usize
        }
        let sp2: usize = sp & 127usize
        levels[i] = stk_lvl[sp2]
        let po: u8 = stk_ovr[sp2]
        if po == 1u8 { work_bc[i] = BC_L }
        else if po == 2u8 { work_bc[i] = BC_R }
      } else if bc == BC_B {
        levels[i] = para_lvl
        work_bc[i] = BC_B
      } else {
        levels[i] = cur_lvl
        if cur_ovr == 1u8 { work_bc[i] = BC_L }
        else if cur_ovr == 2u8 { work_bc[i] = BC_R }
      }
    }
    return OK
  }
  ERR_CAPACITY
}

// Full UAX #9 resolution for one paragraph cps[0..n]
// Outputs resolved levels[0..n], vis_order[0..n], and returns para_lvl (0 or 1) or negative error.
fn resolve_bidi_uax9(
  cps: &[u32], n: usize,
  ascii_bidi: &[u8],
  orig_bc: &mut [u8], work_bc: &mut [u8],
  levels: &mut [u8], vis_order: &mut [u32],
  stk_lvl: &mut [u8], stk_ovr: &mut [u8], stk_iso: &mut [u8],
  brk_stk_idx: &mut [u32], brk_stk_cp: &mut [u32]
) -> i32 {
  if n == 0usize { return 0i32 }
  if n <= cps.len() && n <= orig_bc.len() && n <= work_bc.len() && n <= levels.len() && n <= vis_order.len() &&
     ascii_bidi.len() >= 128usize && stk_lvl.len() >= 128usize && stk_ovr.len() >= 128usize && stk_iso.len() >= 128usize &&
     brk_stk_idx.len() >= 64usize && brk_stk_cp.len() >= 64usize {
  // Step 1: Classify Bidi_Class (fast ASCII path: ASCII 0..127 never has R/AL/explicit controls)
  let mut has_non_ltr: bool = false
  let mut has_explicit: bool = false
  let mut first_plvl: u8 = 0u8
  let mut got_strong: bool = false
  for i in 0usize..n {
    let cp: u32 = cps[i]
    let mut bc: u8 = BC_L
    if cp < 128u32 {
      bc = ascii_bidi[(cp as usize) & 127usize]
    } else {
      bc = classify_bidi_non_ascii(cp)
      if bc == BC_R || bc == BC_AL {
        has_non_ltr = true
      } else if bc >= BC_LRE {
        has_non_ltr = true
        has_explicit = true
      }
    }
    orig_bc[i] = bc
    work_bc[i] = bc
    if !got_strong {
      if bc == BC_L { first_plvl = 0u8; got_strong = true }
      else if bc == BC_R || bc == BC_AL { first_plvl = 1u8; got_strong = true }
    }
  }

  // Ultra-fast path: pure LTR paragraph with zero RTL/explicit formatting
  if !has_non_ltr {
    for i in 0usize..n {
      levels[i] = 0u8
      vis_order[i] = i as u32
    }
    return 0i32
  }

  // P2/P3: Paragraph embedding level
  let mut para_lvl: u8 = first_plvl
  if has_explicit {
    para_lvl = first_strong_dir(orig_bc, 0usize, n)
  }

  // X1-X8: Explicit embedding and isolate stack (skip completely when no explicit controls)
  if !has_explicit {
    for i in 0usize..n {
      levels[i] = para_lvl
    }
  } else {
    let xrc: i32 = bidi_apply_explicit(orig_bc, work_bc, levels, n, para_lvl, stk_lvl, stk_ovr, stk_iso)
    if xrc != OK { return xrc }
  }

  // Process level runs for W1-W7, N0-N2, I1-I2
  let mut run_s: usize = 0usize
  while run_s < n {
    let run_lvl: u8 = levels[run_s]
    let mut run_e: usize = run_s + 1usize
    while run_e < n && levels[run_e] == run_lvl { run_e = run_e + 1usize }
    if run_e <= n {
    let rs: usize = run_s
    let re: usize = run_e

    let prev_lvl: u8 = if rs > 0usize { levels[rs - 1usize] } else { para_lvl }
    let next_lvl: u8 = if re < n { levels[re] } else { para_lvl }
    let sos: u8 = dir_from_level(if run_lvl > prev_lvl { run_lvl } else { prev_lvl })
    let eos: u8 = dir_from_level(if run_lvl > next_lvl { run_lvl } else { next_lvl })
    let emb_dir: u8 = dir_from_level(run_lvl)

    // W1+W2+W3 fused single pass + collect skip flags for W4..N2
    let mut prev_t: u8 = sos
    let mut last_strong: u8 = sos
    let mut has_es_cs: bool = false
    let mut has_et: bool = false
    let mut has_en: bool = false
    let mut has_neut: bool = false
    let mut has_on: bool = false
    if re <= work_bc.len() {
    for i in rs..re {
      let mut t: u8 = work_bc[i]
      if t != BC_BN {
        if t == BC_NSM {
          if is_isolate_init(prev_t) || prev_t == BC_PDI {
            t = BC_ON
          } else {
            t = prev_t
          }
          work_bc[i] = t
        } else {
          prev_t = t
        }
        if t == BC_L || t == BC_R || t == BC_AL {
          last_strong = t
          if t == BC_AL {
            work_bc[i] = BC_R
          }
        } else if t == BC_EN {
          if last_strong == BC_AL {
            work_bc[i] = BC_AN
          } else {
            has_en = true
          }
        } else if t == BC_ES || t == BC_CS {
          has_es_cs = true
          has_neut = true
        } else if t == BC_ET {
          has_et = true
          has_neut = true
        } else if t == BC_ON {
          has_on = true
          has_neut = true
        } else if t == BC_WS || t == BC_S || t == BC_B || is_isolate_init(t) || t == BC_PDI {
          has_neut = true
        }
      }
    }

    // W4: Single ES between EN/EN -> EN; single CS between EN/EN -> EN or AN/AN -> AN
    if has_es_cs {
      for i in rs..re {
        let t: u8 = work_bc[i]
        if (t == BC_ES || t == BC_CS) && i > rs && i + 1usize < re {
          let mut lp: usize = i - 1usize
          while lp > rs && lp < re && work_bc[lp] == BC_BN { lp = lp - 1usize }
          let mut rp: usize = i + 1usize
          while rp + 1usize < re && work_bc[rp] == BC_BN { rp = rp + 1usize }
          if lp < re && rp < re {
            let lt: u8 = work_bc[lp]
            let rt: u8 = work_bc[rp]
            if lt == BC_EN && rt == BC_EN { work_bc[i] = BC_EN; has_en = true }
            else if t == BC_CS && lt == BC_AN && rt == BC_AN { work_bc[i] = BC_AN }
          }
        }
      }
    }

    // W5: Sequence of ET adjacent to EN -> EN
    if has_et {
      let mut wi: usize = rs
      while wi < re {
        if work_bc[wi] == BC_ET {
          let es: usize = wi
          while wi < re && (work_bc[wi] == BC_ET || work_bc[wi] == BC_BN) { wi = wi + 1usize }
          let mut adj_en: bool = false
          if es > rs && es <= re {
            let mut lp: usize = es - 1usize
            while lp > rs && lp < re && work_bc[lp] == BC_BN { lp = lp - 1usize }
            if lp < re && work_bc[lp] == BC_EN { adj_en = true }
          }
          if wi < re && work_bc[wi] == BC_EN { adj_en = true }
          if adj_en && wi <= re {
            has_en = true
            for k in es..wi {
              if work_bc[k] == BC_ET { work_bc[k] = BC_EN }
            }
          }
        } else {
          wi = wi + 1usize
        }
      }
    }

    // W6: Remaining ES, ET, CS -> ON
    if has_es_cs || has_et {
      for i in rs..re {
        let t: u8 = work_bc[i]
        if t == BC_ES || t == BC_ET || t == BC_CS { work_bc[i] = BC_ON }
      }
    }

    // W7: EN -> L if last strong was L
    if has_en {
      last_strong = sos
      for i in rs..re {
        let t: u8 = work_bc[i]
        if t == BC_L || t == BC_R { last_strong = t }
        else if t == BC_EN && last_strong == BC_L { work_bc[i] = BC_L }
      }
    }

    // N0: Paired bracket resolution inside run
    if has_on && re <= cps.len() {
      let mut bsp: usize = 0usize
      for i in rs..re {
        let cp: u32 = cps[i]
        if work_bc[i] == BC_ON && is_open_bracket(cp) {
          if bsp < 63usize {
            brk_stk_idx[bsp] = i as u32
            brk_stk_cp[bsp] = cp
            bsp = bsp + 1usize
          }
        } else if work_bc[i] == BC_ON && is_close_bracket(cp) && bsp > 0usize {
          let mut found: usize = 64usize
          let mut s_k: usize = bsp
          while s_k > 0usize {
            s_k = s_k - 1usize
            if s_k < 64usize && bracket_match(brk_stk_cp[s_k], cp) { found = s_k; break }
          }
          if found < 64usize {
            let oi: usize = brk_stk_idx[found] as usize
            bsp = found
            if oi < i {
              let mut has_e: bool = false
              let mut has_o: bool = false
              let mut opp_dir: u8 = BC_L
              if emb_dir == BC_L { opp_dir = BC_R }
              for k in (oi + 1usize)..i {
                let kt: u8 = work_bc[k]
                let mut st: u8 = kt
                if kt == BC_EN || kt == BC_AN { st = BC_R }
                if st == emb_dir { has_e = true }
                else if st == opp_dir { has_o = true }
              }
              if has_e {
                work_bc[oi] = emb_dir
                work_bc[i] = emb_dir
              } else if has_o {
                let mut ctx_dir: u8 = sos
                let mut pk: usize = oi
                while pk > rs && pk < re {
                  pk = pk - 1usize
                  let pt: u8 = work_bc[pk]
                  if pt == BC_L { ctx_dir = BC_L; break }
                  if pt == BC_R || pt == BC_EN || pt == BC_AN { ctx_dir = BC_R; break }
                }
                work_bc[oi] = ctx_dir
                work_bc[i] = ctx_dir
              }
            }
          }
        }
      }
    }

    // N1 & N2: Neutrals & isolates between matching strong types, else embedding dir
    if has_neut {
      let mut ni: usize = rs
      while ni < re {
        let t: u8 = work_bc[ni]
        let is_neut: bool = t == BC_ON || t == BC_WS || t == BC_S || t == BC_B || is_isolate_init(t) || t == BC_PDI
        if is_neut {
          let ns: usize = ni
          while ni < re {
            let nt: u8 = work_bc[ni]
            if nt == BC_ON || nt == BC_WS || nt == BC_S || nt == BC_B || nt == BC_BN || is_isolate_init(nt) || nt == BC_PDI {
              ni = ni + 1usize
            } else { break }
          }
          let mut ld: u8 = sos
          if ns > rs && ns <= re {
            let mut pk: usize = ns
            while pk > rs && pk <= re {
              pk = pk - 1usize
              let pt: u8 = work_bc[pk]
              if pt == BC_L { ld = BC_L; break }
              if pt == BC_R || pt == BC_EN || pt == BC_AN { ld = BC_R; break }
            }
          }
          let mut rd: u8 = eos
          if ni < re {
            let rt: u8 = work_bc[ni]
            if rt == BC_L { rd = BC_L }
            else if rt == BC_R || rt == BC_EN || rt == BC_AN { rd = BC_R }
          }
          let mut res_d: u8 = emb_dir
          if ld == rd { res_d = ld }
          if ni <= re {
            for k in ns..ni {
              if work_bc[k] != BC_BN { work_bc[k] = res_d }
            }
          }
        } else {
          ni = ni + 1usize
        }
      }
    }

    // I1 & I2: Implicit levels
    if re <= levels.len() {
      for i in rs..re {
        let t: u8 = work_bc[i]
        if t != BC_BN {
          if (run_lvl & 1u8) == 0u8 {
            if t == BC_R { levels[i] = run_lvl + 1u8 }
            else if t == BC_AN || t == BC_EN { levels[i] = run_lvl + 2u8 }
          } else {
            if t == BC_L || t == BC_AN || t == BC_EN { levels[i] = run_lvl + 1u8 }
          }
        }
      }
    }
    }

    run_s = re
    } else {
      break
    }
  }

  // L1: Reset trailing whitespace / isolate / explicit formatting to paragraph level
  let mut li: usize = n
  while li > 0usize {
    li = li - 1usize
    if li < n {
      let ob: u8 = orig_bc[li]
      if ob == BC_WS || ob == BC_B || ob == BC_S || is_isolate_init(ob) || ob == BC_PDI || is_explicit_fmt(ob) {
        levels[li] = para_lvl
      } else {
        break
      }
    }
  }

  // L2: Visual reordering
  bidi_reorder_l2(levels, n, vis_order)
  return para_lvl as i32
  }
  ERR_CAPACITY
}

// ============================================================================
// 5. Unicode Line Breaking Algorithm (UAX #14)
// ============================================================================

fn classify_lb_non_ascii(cp: u32) -> u8 {
  if cp == 160u32 || cp == 8239u32 || cp == 8288u32 { return LB_GL } // NBSP, NNBSP, WJ
  if cp == 173u32 { return LB_HY }    // Soft hyphen
  if cp == 8203u32 { return LB_ZW }   // ZWSP
  if cp == 8211u32 || cp == 8212u32 { return LB_BA } // en/em dash
  if cp == 133u32 || cp == 8232u32 || cp == 8233u32 { return LB_BK }
  // Combining marks
  if cp >= 768u32 && cp <= 879u32 { return LB_CM }
  if cp >= 1425u32 && cp <= 1469u32 { return LB_CM }
  if cp >= 1611u32 && cp <= 1631u32 { return LB_CM }
  if cp == 1648u32 { return LB_CM }
  // CJK open/close/nonstarter punctuation
  if cp == 12300u32 || cp == 12302u32 || cp == 12304u32 || cp == 65288u32 { return LB_OP }
  if cp == 12301u32 || cp == 12303u32 || cp == 12305u32 || cp == 65289u32 { return LB_CL }
  if cp == 12289u32 || cp == 12290u32 || cp == 65292u32 || cp == 65294u32 { return LB_NS }
  if cp == 65281u32 || cp == 65311u32 { return LB_EX }
  // Arabic-Indic digits
  if cp >= 1632u32 && cp <= 1641u32 { return LB_NU }
  if cp >= 1776u32 && cp <= 1785u32 { return LB_NU }
  // CJK Ideographs / Hiragana / Katakana / Hangul
  if cp >= 12352u32 && cp <= 40959u32 { return LB_ID }
  if cp >= 44032u32 && cp <= 55215u32 { return LB_ID }
  if cp >= 127744u32 { return LB_ID } // Emoji
  LB_AL
}

// Compute UAX #14 break opportunities brk_after[0..n]
fn compute_line_breaks_uax14(
  cps: &[u32], n: usize,
  ascii_lb: &[u8],
  lb_cls: &mut [u8], brk_after: &mut [u8]
) -> () {
  if n > 0usize && n <= cps.len() && n <= lb_cls.len() && n <= brk_after.len() && ascii_lb.len() >= 128usize {
    let nm1: usize = n - 1usize
    let cp_first: u32 = cps[0usize]
    let mut c0: u8 = LB_AL
    if cp_first < 128u32 {
      c0 = ascii_lb[(cp_first as usize) & 127usize]
    } else {
      c0 = classify_lb_non_ascii(cp_first)
    }
    let mut prev_op: bool = false
    for i in 0usize..n {
      if i < nm1 && i + 1usize < n {
        let cp_next: u32 = cps[i + 1usize]
        let mut c1: u8 = LB_AL
        if cp_next < 128u32 {
          c1 = ascii_lb[(cp_next as usize) & 127usize]
        } else {
          c1 = classify_lb_non_ascii(cp_next)
        }
        if c0 == LB_AL && c1 == LB_AL {
          brk_after[i] = BRK_NO
        } else if c0 == LB_BK || c0 == LB_LF {
          brk_after[i] = BRK_MUST
        } else if c0 == LB_CR {
          if c1 == LB_LF { brk_after[i] = BRK_NO } else { brk_after[i] = BRK_MUST }
        } else if c1 == LB_BK || c1 == LB_CR || c1 == LB_LF {
          brk_after[i] = BRK_NO
        } else if c1 == LB_SP || c1 == LB_ZW || c1 == LB_CM {
          brk_after[i] = BRK_NO
        } else if c0 == LB_ZW {
          brk_after[i] = BRK_ALLOW
        } else if c0 == LB_GL || c1 == LB_GL {
          brk_after[i] = BRK_NO
        } else if c1 == LB_CL || c1 == LB_EX || c1 == LB_IS || c1 == LB_NS {
          brk_after[i] = BRK_NO
        } else if c0 == LB_OP {
          brk_after[i] = BRK_NO
        } else if c0 == LB_SP {
          if prev_op { brk_after[i] = BRK_NO } else { brk_after[i] = BRK_ALLOW }
        } else if c0 == LB_HY {
          if c1 == LB_NU { brk_after[i] = BRK_NO } else { brk_after[i] = BRK_HYPHEN }
        } else if c0 == LB_BA {
          brk_after[i] = BRK_ALLOW
        } else if c0 == LB_ID || c1 == LB_ID {
          brk_after[i] = BRK_ALLOW
        } else {
          brk_after[i] = BRK_NO
        }
        prev_op = (c0 == LB_OP)
        c0 = c1
      } else {
        brk_after[i] = BRK_MUST
      }
    }
  }
}

// ============================================================================
// 6. OpenType Font Tables (CMAP, GSUB Ligatures, GPOS PairPos + mark/mkmk)
// ============================================================================

fn cmap_cp_to_gid(cp: u32) -> u16 {
  if cp >= 32u32 && cp <= 126u32 { return cp as u16 }
  if cp == 10u32 || cp == 13u32 || cp == 8232u32 || cp == 8233u32 { return GID_NEWLINE }
  if cp == 9u32 { return GID_SPACE }
  if cp == 160u32 || cp == 8239u32 { return GID_NBSP }
  if cp == 173u32 { return GID_SHY }
  if cp == 8203u32 { return GID_ZWSP }
  if cp == 8211u32 { return GID_ENDASH }
  if cp == 8212u32 { return GID_EMDASH }
  if (cp >= 8234u32 && cp <= 8238u32) || (cp >= 8294u32 && cp <= 8297u32) || cp == 8206u32 || cp == 8207u32 || cp == 1564u32 {
    return GID_CTRL
  }
  // Combining marks
  if cp == 768u32 { return GID_MK_GRAVE }
  if cp == 769u32 { return GID_MK_ACUTE }
  if cp == 770u32 { return GID_MK_CIRC }
  if cp == 771u32 { return GID_MK_TILDE }
  if cp == 776u32 { return GID_MK_DIAER }
  if cp == 803u32 { return GID_MK_DOTBELOW }
  if cp >= 768u32 && cp <= 879u32 { return GID_MK_ACUTE }
  if cp >= 1425u32 && cp <= 1469u32 { return GID_MK_HEB }
  if cp >= 1611u32 && cp <= 1631u32 || cp == 1648u32 { return GID_MK_ARB }
  // Hebrew letters U+05D0..U+05EA -> 144..170
  if cp >= 1488u32 && cp <= 1514u32 { return (144u32 + (cp - 1488u32)) as u16 }
  if cp >= 1424u32 && cp <= 1535u32 { return 171u16 }
  // Arabic letters: preserve Lam (U+0644=1604 -> 211) & Alef (U+0627=1575 -> 182)
  if cp >= 1569u32 && cp <= 1610u32 {
    if cp == 1604u32 { return 211u16 }
    if cp == 1575u32 { return 182u16 }
    return (176u32 + ((cp - 1569u32) % 35u32)) as u16
  }
  if cp >= 1632u32 && cp <= 1641u32 { return (216u32 + (cp - 1632u32)) as u16 }
  if cp >= 1536u32 && cp <= 1791u32 { return 215u16 }
  // Latin Extended / Greek / Cyrillic
  if cp >= 192u32 && cp <= 1423u32 { return (234u32 + (cp % 12u32)) as u16 }
  // CJK Ideographs & Punctuation
  if cp >= 12288u32 && cp <= 40959u32 { return (246u32 + (cp % 8u32)) as u16 }
  if cp >= 44032u32 && cp <= 55215u32 { return (246u32 + (cp % 8u32)) as u16 }
  if cp >= 65280u32 && cp <= 65519u32 { return 253u16 }
  if cp >= 65536u32 { return 254u16 }
  255u16
}

fn init_font_tables(
  adv: &mut [i32],
  base_ax: &mut [i32], base_ay: &mut [i32],
  base_bx: &mut [i32], base_by: &mut [i32],
  mark_cls: &mut [u8], mark_ax: &mut [i32], mark_ay: &mut [i32],
  kern_lcls: &mut [u8], kern_rcls: &mut [u8], kern_mat: &mut [i32],
  gsub_rules: &mut [u16], gsub_cnt: &mut [usize]
) -> () {
  if adv.len() >= 256usize && base_ax.len() >= 256usize && base_ay.len() >= 256usize &&
     base_bx.len() >= 256usize && base_by.len() >= 256usize && mark_cls.len() >= 256usize &&
     mark_ax.len() >= 256usize && mark_ay.len() >= 256usize &&
     kern_lcls.len() >= 256usize && kern_rcls.len() >= 256usize && kern_mat.len() >= 256usize &&
     gsub_rules.len() >= MAX_GSUB_RULES * 6usize && gsub_cnt.len() >= 1usize {
  for g in 0usize..256usize {
    adv[g] = 560i32
    base_ax[g] = 280i32
    base_ay[g] = 540i32
    base_bx[g] = 280i32
    base_by[g] = -40i32
    mark_cls[g] = 0u8
    mark_ax[g] = 0i32
    mark_ay[g] = 0i32
    kern_lcls[g] = 0u8
    kern_rcls[g] = 0u8
    kern_mat[g] = 0i32
  }

  // Authentic proportional Latin widths (UPEM = 1000)
  adv[0usize] = 500i32
  adv[32usize] = 280i32 // space
  adv[33usize] = 300i32 // !
  adv[34usize] = 400i32 // "
  adv[35usize] = 600i32 // #
  adv[39usize] = 220i32 // '
  adv[40usize] = 340i32; adv[41usize] = 340i32 // ( )
  adv[44usize] = 280i32 // ,
  adv[45usize] = 340i32 // -
  adv[46usize] = 280i32 // .
  adv[47usize] = 380i32 // /
  adv[58usize] = 280i32; adv[59usize] = 280i32 // : ;
  adv[63usize] = 500i32 // ?
  // Uppercase (65..90)
  for c in 65usize..91usize {
    adv[c] = 680i32
    base_ay[c] = 740i32
  }
  adv[65usize] = 700i32 // A
  adv[70usize] = 600i32 // F
  adv[73usize] = 320i32 // I
  adv[74usize] = 500i32 // J
  adv[75usize] = 680i32 // K
  adv[76usize] = 580i32 // L
  adv[77usize] = 880i32 // M
  adv[80usize] = 640i32 // P
  adv[84usize] = 640i32 // T
  adv[86usize] = 700i32 // V
  adv[87usize] = 940i32 // W
  adv[89usize] = 660i32 // Y
  // Lowercase (97..122)
  adv[102usize] = 360i32 // f
  adv[105usize] = 280i32 // i
  adv[106usize] = 280i32 // j
  adv[108usize] = 280i32 // l
  adv[109usize] = 840i32 // m
  adv[114usize] = 380i32 // r
  adv[115usize] = 480i32 // s
  adv[116usize] = 360i32 // t
  adv[119usize] = 780i32 // w
  // Base top anchor centered horizontally
  for g in 32usize..127usize { base_ax[g] = adv[g] / 2i32; base_bx[g] = adv[g] / 2i32 }

  // Special & Ligature glyphs
  adv[GID_NBSP as usize] = 280i32
  adv[GID_FI as usize] = 580i32       // f(360)+i(280)=640 -> 580 (-60)
  adv[GID_FL as usize] = 580i32       // f(360)+l(280)=640 -> 580 (-60)
  adv[GID_FF as usize] = 660i32       // f(360)+f(360)=720 -> 660 (-60)
  adv[GID_FFI as usize] = 860i32      // 1000 -> 860 (-140)
  adv[GID_FFL as usize] = 860i32      // 1000 -> 860 (-140)
  adv[GID_ST as usize] = 780i32       // s(480)+t(360)=840 -> 780 (-60)
  adv[GID_TH as usize] = 1120i32      // T(640)+h(560)=1200 -> 1120 (-80)
  adv[GID_ARROW as usize] = 760i32    // -(340)+>(560)=900 -> 760
  adv[GID_LAM_ALEF as usize] = 720i32 // Arabic Lam+Alef
  adv[GID_ENDASH as usize] = 500i32
  adv[GID_EMDASH as usize] = 900i32
  adv[GID_SHY as usize] = 0i32
  adv[GID_ZWSP as usize] = 0i32
  adv[GID_CTRL as usize] = 0i32
  adv[GID_NEWLINE as usize] = 0i32

  // Hebrew (144..175), Arabic (176..215), CJK (246..254)
  for g in 144usize..176usize { adv[g] = 580i32; base_ax[g] = 290i32; base_ay[g] = 620i32; base_bx[g] = 290i32; base_by[g] = -60i32 }
  for g in 176usize..216usize { adv[g] = 560i32; base_ax[g] = 280i32; base_ay[g] = 640i32; base_bx[g] = 280i32; base_by[g] = -60i32 }
  for g in 246usize..255usize { adv[g] = 1000i32; base_ax[g] = 500i32; base_ay[g] = 820i32 }

  // Combining marks (mark_cls: 1=top, 2=bottom)
  for g in 226usize..234usize {
    adv[g] = 0i32
    mark_cls[g] = 1u8
    mark_ax[g] = 0i32
    mark_ay[g] = 540i32
  }
  mark_cls[GID_MK_DOTBELOW as usize] = 2u8
  mark_ay[GID_MK_DOTBELOW as usize] = -40i32
  mark_cls[GID_MK_HEB as usize] = 2u8
  mark_ay[GID_MK_HEB as usize] = -60i32
  mark_ay[GID_MK_ARB as usize] = 640i32

  // GPOS ClassDef1 (left glyph classes 1..10) & ClassDef2 (right glyph classes 1..8)
  // Left classes: 1=A, 2=V, 3=W, 4=T, 5=Y, 6=P, 7=F, 8=L, 9=f, 10=r, 11=K
  kern_lcls[65usize] = 1u8  // A
  kern_lcls[86usize] = 2u8  // V
  kern_lcls[87usize] = 3u8  // W
  kern_lcls[84usize] = 4u8  // T
  kern_lcls[89usize] = 5u8  // Y
  kern_lcls[80usize] = 6u8  // P
  kern_lcls[70usize] = 7u8  // F
  kern_lcls[76usize] = 8u8  // L
  kern_lcls[102usize] = 9u8 // f
  kern_lcls[114usize] = 10u8 // r
  kern_lcls[75usize] = 11u8 // K

  // Right classes: 1=A, 2=V, 3=W, 4=T, 5=Y, 6=round(o,e,a,c,d,g,q), 7=punct(.,), 8=rparen )
  kern_rcls[65usize] = 1u8  // A
  kern_rcls[86usize] = 2u8  // V
  kern_rcls[87usize] = 3u8  // W
  kern_rcls[84usize] = 4u8  // T
  kern_rcls[89usize] = 5u8  // Y
  kern_rcls[111usize] = 6u8 // o
  kern_rcls[101usize] = 6u8 // e
  kern_rcls[97usize] = 6u8  // a
  kern_rcls[99usize] = 6u8  // c
  kern_rcls[46usize] = 7u8  // .
  kern_rcls[44usize] = 7u8  // ,
  kern_rcls[41usize] = 8u8  // )

  // GPOS PairPos 16x16 ClassDef delta_x matrix (font units)
  kern_mat[1usize * 16usize + 2usize] = -85i32 // A V
  kern_mat[1usize * 16usize + 3usize] = -65i32 // A W
  kern_mat[1usize * 16usize + 4usize] = -75i32 // A T
  kern_mat[1usize * 16usize + 5usize] = -80i32 // A Y
  kern_mat[2usize * 16usize + 1usize] = -85i32 // V A
  kern_mat[2usize * 16usize + 6usize] = -60i32 // V o/e/a
  kern_mat[2usize * 16usize + 7usize] = -80i32 // V ./,
  kern_mat[3usize * 16usize + 1usize] = -65i32 // W A
  kern_mat[3usize * 16usize + 6usize] = -45i32 // W o/e/a
  kern_mat[4usize * 16usize + 1usize] = -75i32 // T A
  kern_mat[4usize * 16usize + 6usize] = -68i32 // T o/e/a
  kern_mat[4usize * 16usize + 7usize] = -70i32 // T ./,
  kern_mat[5usize * 16usize + 1usize] = -80i32 // Y A
  kern_mat[5usize * 16usize + 6usize] = -72i32 // Y o/e/a
  kern_mat[6usize * 16usize + 1usize] = -60i32 // P A
  kern_mat[6usize * 16usize + 7usize] = -95i32 // P ./,
  kern_mat[7usize * 16usize + 1usize] = -65i32 // F A
  kern_mat[7usize * 16usize + 7usize] = -90i32 // F ./,
  kern_mat[8usize * 16usize + 2usize] = -80i32 // L V
  kern_mat[8usize * 16usize + 3usize] = -65i32 // L W
  kern_mat[8usize * 16usize + 4usize] = -70i32 // L T
  kern_mat[8usize * 16usize + 5usize] = -85i32 // L Y
  kern_mat[9usize * 16usize + 8usize] = 30i32  // f ) positive kern
  kern_mat[10usize * 16usize + 7usize] = -45i32 // r ./,
  kern_mat[11usize * 16usize + 6usize] = -40i32 // K o/e/a

  // GSUB Lookup Type 4 Ligatures (stride 6: [len, c0, c1, c2, target, flags])
  // Ordered longest-match first (3-glyph ligatures before 2-glyph ligatures!)
  let mut r: usize = 0usize
  // 0: f+f+i -> ffi
  gsub_rules[0usize] = 3u16; gsub_rules[1usize] = 102u16; gsub_rules[2usize] = 102u16; gsub_rules[3usize] = 105u16; gsub_rules[4usize] = GID_FFI; gsub_rules[5usize] = 1u16
  // 1: f+f+l -> ffl
  gsub_rules[6usize] = 3u16; gsub_rules[7usize] = 102u16; gsub_rules[8usize] = 102u16; gsub_rules[9usize] = 108u16; gsub_rules[10usize] = GID_FFL; gsub_rules[11usize] = 1u16
  // 2: f+i -> fi
  gsub_rules[12usize] = 2u16; gsub_rules[13usize] = 102u16; gsub_rules[14usize] = 105u16; gsub_rules[15usize] = 0u16; gsub_rules[16usize] = GID_FI; gsub_rules[17usize] = 1u16
  // 3: f+l -> fl
  gsub_rules[18usize] = 2u16; gsub_rules[19usize] = 102u16; gsub_rules[20usize] = 108u16; gsub_rules[21usize] = 0u16; gsub_rules[22usize] = GID_FL; gsub_rules[23usize] = 1u16
  // 4: f+f -> ff
  gsub_rules[24usize] = 2u16; gsub_rules[25usize] = 102u16; gsub_rules[26usize] = 102u16; gsub_rules[27usize] = 0u16; gsub_rules[28usize] = GID_FF; gsub_rules[29usize] = 1u16
  // 5: s+t -> st
  gsub_rules[30usize] = 2u16; gsub_rules[31usize] = 115u16; gsub_rules[32usize] = 116u16; gsub_rules[33usize] = 0u16; gsub_rules[34usize] = GID_ST; gsub_rules[35usize] = 1u16
  // 6: T+h -> Th
  gsub_rules[36usize] = 2u16; gsub_rules[37usize] = 84u16; gsub_rules[38usize] = 104u16; gsub_rules[39usize] = 0u16; gsub_rules[40usize] = GID_TH; gsub_rules[41usize] = 1u16
  // 7: - + > -> ARROW
  gsub_rules[42usize] = 2u16; gsub_rules[43usize] = 45u16; gsub_rules[44usize] = 62u16; gsub_rules[45usize] = 0u16; gsub_rules[46usize] = GID_ARROW; gsub_rules[47usize] = 1u16
  // 8: Arabic Lam (211) + Alef (182) -> LAM_ALEF
  gsub_rules[48usize] = 2u16; gsub_rules[49usize] = 211u16; gsub_rules[50usize] = 182u16; gsub_rules[51usize] = 0u16; gsub_rules[52usize] = GID_LAM_ALEF; gsub_rules[53usize] = 1u16
  gsub_cnt[0usize] = 9usize
  }
}

fn validate_font_tables(
  adv: &[i32],
  kern_lcls: &[u8], kern_rcls: &[u8], kern_mat: &[i32],
  gsub_rules: &[u16], gsub_cnt: usize
) -> i32 {
  if adv.len() >= 256usize && kern_lcls.len() >= 256usize && kern_rcls.len() >= 256usize && kern_mat.len() >= 256usize &&
     gsub_cnt <= MAX_GSUB_RULES && gsub_cnt * 6usize <= gsub_rules.len() {
    for g in 0usize..256usize {
      if adv[g] < 0i32 || adv[g] > 4000i32 { return ERR_BAD_FONT_TABLE }
      if (kern_lcls[g] as usize) >= NUM_KERN_CLASSES { return ERR_BAD_FONT_TABLE }
      if (kern_rcls[g] as usize) >= NUM_KERN_CLASSES { return ERR_BAD_FONT_TABLE }
      if kern_mat[g] < -2000i32 || kern_mat[g] > 2000i32 { return ERR_BAD_FONT_TABLE }
    }
    for r in 0usize..gsub_cnt {
      let ro: usize = r * 6usize
      if ro + 5usize < gsub_rules.len() {
        let rlen: u16 = gsub_rules[ro + 0usize]
        if rlen != 2u16 && rlen != 3u16 { return ERR_BAD_FONT_TABLE }
        let c0: u16 = gsub_rules[ro + 1usize]
        let c1: u16 = gsub_rules[ro + 2usize]
        let c2: u16 = gsub_rules[ro + 3usize]
        let tgt: u16 = gsub_rules[ro + 4usize]
        if (c0 as usize) >= 256usize || (c1 as usize) >= 256usize || (c2 as usize) >= 256usize {
          return ERR_BAD_FONT_TABLE
        }
        if tgt == 0u16 || (tgt as usize) >= 256usize { return ERR_BAD_FONT_TABLE }
      }
    }
    return OK
  }
  ERR_BAD_FONT_TABLE
}

// Strict parser for external GSUB/GPOS override tables (--table <file>)
// Syntax per non-empty non-comment line:
//   GSUB2 <c0> <c1> <target>
//   GSUB3 <c0> <c1> <c2> <target>
//   GPOS <lcls> <rcls> <delta_x>
fn load_font_table_overrides(
  buf: &[u8], len: usize,
  kern_mat: &mut [i32],
  gsub_rules: &mut [u16], gsub_cnt: &mut [usize]
) -> i32 {
  if len > buf.len() || kern_mat.len() < 256usize || gsub_cnt.len() < 1usize { return ERR_BAD_FONT_TABLE }
  region pr {
    let mut iv = alloc<i64>(4usize) in pr
    let mut i: usize = 0usize
    let mut seen_rule: bool = false
    while i < len {
      while i < len && (buf[i] == 32u8 || buf[i] == 9u8 || buf[i] == 13u8 || buf[i] == 10u8) { i = i + 1usize }
      if i >= len { break }
      if buf[i] == 35u8 {
        while i < len && buf[i] != 10u8 { i = i + 1usize }
      } else {
        let ks: usize = i
        while i < len && buf[i] != 32u8 && buf[i] != 9u8 && buf[i] != 10u8 && buf[i] != 13u8 { i = i + 1usize }
        let kl: usize = i - ks
        let need: usize = if arg_eq(&buf[ks..i], kl, "GSUB2") || arg_eq(&buf[ks..i], kl, "GPOS") {
          3usize
        } else if arg_eq(&buf[ks..i], kl, "GSUB3") {
          4usize
        } else {
          return ERR_BAD_FONT_TABLE
        }
        for a in 0usize..need {
          while i < len && (buf[i] == 32u8 || buf[i] == 9u8) { i = i + 1usize }
          let ts: usize = i
          while i < len && buf[i] != 32u8 && buf[i] != 9u8 && buf[i] != 10u8 && buf[i] != 13u8 { i = i + 1usize }
          if ts == i { return ERR_BAD_FONT_TABLE }
          if !parse_i64_strict(&buf[ts..i], i - ts, &mut iv[a..(a + 1usize)]) {
            return ERR_BAD_FONT_TABLE
          }
        }
        // Reject trailing garbage on the same line
        while i < len && (buf[i] == 32u8 || buf[i] == 9u8 || buf[i] == 13u8) { i = i + 1usize }
        if i < len && buf[i] != 10u8 && buf[i] != 35u8 { return ERR_BAD_FONT_TABLE }
        if i < len && buf[i] == 35u8 {
          while i < len && buf[i] != 10u8 { i = i + 1usize }
        }
        if arg_eq(&buf[ks..ks + kl], kl, "GPOS") {
          if iv[0usize] < 0i64 || iv[0usize] >= 16i64 || iv[1usize] < 0i64 || iv[1usize] >= 16i64 {
            return ERR_BAD_FONT_TABLE
          }
          if iv[2usize] < -2000i64 || iv[2usize] > 2000i64 { return ERR_BAD_FONT_TABLE }
          kern_mat[(iv[0usize] as usize) * 16usize + (iv[1usize] as usize)] = iv[2usize] as i32
          seen_rule = true
        } else if arg_eq(&buf[ks..ks + kl], kl, "GSUB2") {
          let rc: usize = gsub_cnt[0usize]
          if rc >= MAX_GSUB_RULES { return ERR_BAD_FONT_TABLE }
          if iv[0usize] < 0i64 || iv[0usize] >= 256i64 || iv[1usize] < 0i64 || iv[1usize] >= 256i64 || iv[2usize] <= 0i64 || iv[2usize] >= 256i64 {
            return ERR_BAD_FONT_TABLE
          }
          let ro: usize = rc * 6usize
          gsub_rules[ro + 0usize] = 2u16
          gsub_rules[ro + 1usize] = iv[0usize] as u16
          gsub_rules[ro + 2usize] = iv[1usize] as u16
          gsub_rules[ro + 3usize] = 0u16
          gsub_rules[ro + 4usize] = iv[2usize] as u16
          gsub_rules[ro + 5usize] = 1u16
          gsub_cnt[0usize] = rc + 1usize
          seen_rule = true
        } else {
          let rc: usize = gsub_cnt[0usize]
          if rc >= MAX_GSUB_RULES { return ERR_BAD_FONT_TABLE }
          if iv[0usize] < 0i64 || iv[0usize] >= 256i64 || iv[1usize] < 0i64 || iv[1usize] >= 256i64 || iv[2usize] < 0i64 || iv[2usize] >= 256i64 || iv[3usize] <= 0i64 || iv[3usize] >= 256i64 {
            return ERR_BAD_FONT_TABLE
          }
          let ro: usize = rc * 6usize
          gsub_rules[ro + 0usize] = 3u16
          gsub_rules[ro + 1usize] = iv[0usize] as u16
          gsub_rules[ro + 2usize] = iv[1usize] as u16
          gsub_rules[ro + 3usize] = iv[2usize] as u16
          gsub_rules[ro + 4usize] = iv[3usize] as u16
          gsub_rules[ro + 5usize] = 1u16
          gsub_cnt[0usize] = rc + 1usize
          seen_rule = true
        }
      }
    }
    if !seen_rule { return ERR_BAD_FONT_TABLE }
    OK
  }
}

// OpenType GSUB (Ligatures) + GPOS (ClassDef PairPos Kerning + mark/mkmk Anchor Positioning)
// Outputs shaped glyph arrays of length out_n, plus stats[0..4] = [ligs, kerns, marks, mkmks]
fn is_default_gsub_table(gsub_rules: &[u16], gsub_cnt: usize) -> bool {
  if gsub_cnt == 9usize && gsub_rules.len() >= 54usize {
    if gsub_rules[0usize] == 3u16 && gsub_rules[1usize] == 102u16 && gsub_rules[2usize] == 102u16 && gsub_rules[3usize] == 105u16 && gsub_rules[4usize] == GID_FFI &&
       gsub_rules[6usize] == 3u16 && gsub_rules[7usize] == 102u16 && gsub_rules[8usize] == 102u16 && gsub_rules[9usize] == 108u16 && gsub_rules[10usize] == GID_FFL &&
       gsub_rules[12usize] == 2u16 && gsub_rules[13usize] == 102u16 && gsub_rules[14usize] == 105u16 && gsub_rules[16usize] == GID_FI &&
       gsub_rules[18usize] == 2u16 && gsub_rules[19usize] == 102u16 && gsub_rules[20usize] == 108u16 && gsub_rules[22usize] == GID_FL &&
       gsub_rules[24usize] == 2u16 && gsub_rules[25usize] == 102u16 && gsub_rules[26usize] == 102u16 && gsub_rules[28usize] == GID_FF &&
       gsub_rules[30usize] == 2u16 && gsub_rules[31usize] == 115u16 && gsub_rules[32usize] == 116u16 && gsub_rules[34usize] == GID_ST &&
       gsub_rules[36usize] == 2u16 && gsub_rules[37usize] == 84u16 && gsub_rules[38usize] == 104u16 && gsub_rules[40usize] == GID_TH &&
       gsub_rules[42usize] == 2u16 && gsub_rules[43usize] == 45u16 && gsub_rules[44usize] == 62u16 && gsub_rules[46usize] == GID_ARROW &&
       gsub_rules[48usize] == 2u16 && gsub_rules[49usize] == 211u16 && gsub_rules[50usize] == 182u16 && gsub_rules[52usize] == GID_LAM_ALEF {
      return true
    }
  }
  false
}

fn shape_run_opentype_core(
  cps: &[u32], byte_offs: &[u32], levels: &[u8], brk_in: &[u8], n: usize,
  adv: &[i32],
  base_ax: &[i32], base_ay: &[i32], base_bx: &[i32], base_by: &[i32],
  mark_cls: &[u8], mark_ax: &[i32], mark_ay: &[i32],
  kern_lcls: &[u8], kern_rcls: &[u8], kern_mat: &[i32],
  gsub_rules: &[u16], gsub_cnt: usize, def_gsub: bool,
  tmp_gids: &mut [u16],
  out_gid: &mut [u16], out_cluster: &mut [u32], out_adv: &mut [i32],
  out_xoff: &mut [i32], out_yoff: &mut [i32], out_lvl: &mut [u8],
  out_brk: &mut [u8], out_flags: &mut [u8],
  stats: &mut [u64]
) -> i64 {
  if n == 0usize { return 0i64 }
  if n <= cps.len() && n <= byte_offs.len() && n <= levels.len() && n <= brk_in.len() && n <= tmp_gids.len() &&
     n <= out_gid.len() && n <= out_cluster.len() && n <= out_adv.len() && n <= out_xoff.len() && n <= out_yoff.len() &&
     n <= out_lvl.len() && n <= out_brk.len() && n <= out_flags.len() &&
     adv.len() >= 256usize && base_ax.len() >= 256usize && base_ay.len() >= 256usize && base_bx.len() >= 256usize && base_by.len() >= 256usize &&
     mark_cls.len() >= 256usize && mark_ax.len() >= 256usize && mark_ay.len() >= 256usize &&
     kern_lcls.len() >= 256usize && kern_rcls.len() >= 256usize && kern_mat.len() >= 256usize &&
     gsub_cnt * 6usize <= gsub_rules.len() && stats.len() >= 4usize {
  // Step 1+2+3 Fused: Inline CMAP + GSUB Type 4 (Ligatures) + GPOS Type 2/4/6 (Kerning & mark/mkmk)
  if !def_gsub {
    for ii in 0usize..n {
      tmp_gids[ii] = cmap_cp_to_gid(cps[ii])
    }
  }
  let mut ligs: u64 = 0u64
  let mut kerns: u64 = 0u64
  let mut marks: u64 = 0u64
  let mut mkmks: u64 = 0u64
  let mut has_base: bool = false
  let mut prev_base_idx: usize = 0usize
  let mut prev_base_gid: usize = 0usize
  let mut prev_base_lvl: u8 = 0u8
  let mut prev_base_lcls: usize = 0usize
  let mut prev_base_adv: i32 = 0i32
  let mut top_stack: i32 = 0i32
  let mut bot_stack: i32 = 0i32
  let mut out_n: usize = 0usize
  let mut i: usize = 0usize
  while i < n {
    let lv0: u8 = levels[i]
    let mut emit_gid: u16 = 0u16
    let mut emit_brk: u8 = brk_in[i]
    let mut emit_flg: u8 = 0u8
    let mut step: usize = 1usize
    if def_gsub {
      let cp0: u32 = cps[i]
      let g0: u16 = if cp0 >= 32u32 && cp0 <= 126u32 { cp0 as u16 } else { cmap_cp_to_gid(cp0) }
      emit_gid = g0
      if (g0 == 102u16 || g0 == 115u16 || g0 == 84u16 || g0 == 45u16 || g0 == 211u16) && i + 1usize < n && levels[i + 1usize] == lv0 {
        let cp1: u32 = cps[i + 1usize]
        let g1: u16 = if cp1 >= 32u32 && cp1 <= 126u32 { cp1 as u16 } else { cmap_cp_to_gid(cp1) }
        if g0 == 102u16 {
          if g1 == 102u16 {
            if i + 2usize < n && levels[i + 2usize] == lv0 {
              let cp2: u32 = cps[i + 2usize]
              if cp2 == 105u32 { emit_gid = GID_FFI; step = 3usize }
              else if cp2 == 108u32 { emit_gid = GID_FFL; step = 3usize }
            }
            if step == 1usize { emit_gid = GID_FF; step = 2usize }
          } else if g1 == 105u16 { emit_gid = GID_FI; step = 2usize }
          else if g1 == 108u16 { emit_gid = GID_FL; step = 2usize }
        } else if g0 == 115u16 {
          if g1 == 116u16 { emit_gid = GID_ST; step = 2usize }
        } else if g0 == 84u16 {
          if g1 == 104u16 { emit_gid = GID_TH; step = 2usize }
        } else if g0 == 45u16 {
          if g1 == 62u16 { emit_gid = GID_ARROW; step = 2usize }
        } else if g1 == 182u16 {
          emit_gid = GID_LAM_ALEF; step = 2usize
        }
        if step > 1usize {
          emit_brk = if step == 3usize { brk_in[i + 2usize] } else { brk_in[i + 1usize] }
          emit_flg = GFLAG_LIGATURE
          ligs = ligs + 1u64
        }
      }
    } else {
      let g0: u16 = tmp_gids[i]
      emit_gid = g0
      let can_lig: bool = gsub_cnt > 9usize || g0 == 102u16 || g0 == 115u16 || g0 == 84u16 || g0 == 45u16 || g0 == 211u16
      if can_lig && gsub_cnt > 0usize && i + 1usize < n && levels[i + 1usize] == lv0 {
        let g1: u16 = tmp_gids[i + 1usize]
        for r in 0usize..gsub_cnt {
          let ro: usize = r * 6usize
          if ro + 5usize < gsub_rules.len() && gsub_rules[ro + 1usize] == g0 && gsub_rules[ro + 2usize] == g1 {
            let rlen: u16 = gsub_rules[ro + 0usize]
            if rlen == 3u16 {
              if i + 2usize < n && levels[i + 2usize] == lv0 && gsub_rules[ro + 3usize] == tmp_gids[i + 2usize] {
                emit_gid = gsub_rules[ro + 4usize]
                emit_brk = brk_in[i + 2usize]
                emit_flg = GFLAG_LIGATURE
                ligs = ligs + 1u64
                step = 3usize
                break
              }
            } else {
              emit_gid = gsub_rules[ro + 4usize]
              emit_brk = brk_in[i + 1usize]
              emit_flg = GFLAG_LIGATURE
              ligs = ligs + 1u64
              step = 2usize
              break
            }
          }
        }
      }
    }

    if out_n < n {
      let gk: usize = (emit_gid as usize) & 255usize
      let gadv: i32 = adv[gk]
      let mut xoff: i32 = 0i32
      let mut yoff: i32 = 0i32
      let mc: u8 = if gk >= 32usize && gk <= 126usize { 0u8 } else { mark_cls[gk] }
      if mc == 0u8 {
        if has_base && prev_base_lvl == lv0 && prev_base_idx < n {
          if !def_gsub || prev_base_lcls != 0usize {
            let rc: usize = (kern_rcls[gk] as usize) & 15usize
            if !def_gsub || rc != 0usize {
              let dx: i32 = kern_mat[((prev_base_lcls << 4usize) | rc) & 255usize]
              if dx != 0i32 {
                out_adv[prev_base_idx] = prev_base_adv + dx
                out_flags[prev_base_idx] = out_flags[prev_base_idx] | GFLAG_KERNED
                kerns = kerns + 1u64
              }
            }
          }
        }
        has_base = true
        prev_base_idx = out_n
        prev_base_gid = gk
        prev_base_lvl = lv0
        prev_base_lcls = (kern_lcls[gk] as usize) & 15usize
        prev_base_adv = gadv
        top_stack = 0i32
        bot_stack = 0i32
      } else if has_base {
        let pbg: usize = prev_base_gid & 255usize
        if mc == 1u8 {
          xoff = base_ax[pbg] - mark_ax[gk] - prev_base_adv
          yoff = (base_ay[pbg] - mark_ay[gk]) + top_stack * 180i32
          if top_stack > 0i32 {
            emit_flg = emit_flg | GFLAG_MARK | GFLAG_MKMK
            mkmks = mkmks + 1u64
          } else {
            emit_flg = emit_flg | GFLAG_MARK
          }
          marks = marks + 1u64
          top_stack = top_stack + 1i32
        } else {
          xoff = base_bx[pbg] - mark_ax[gk] - prev_base_adv
          yoff = (base_by[pbg] - mark_ay[gk]) - bot_stack * 160i32
          if bot_stack > 0i32 {
            emit_flg = emit_flg | GFLAG_MARK | GFLAG_MKMK
            mkmks = mkmks + 1u64
          } else {
            emit_flg = emit_flg | GFLAG_MARK
          }
          marks = marks + 1u64
          bot_stack = bot_stack + 1i32
        }
      }
      out_gid[out_n] = emit_gid
      out_cluster[out_n] = byte_offs[i]
      out_adv[out_n] = gadv
      out_xoff[out_n] = xoff
      out_yoff[out_n] = yoff
      out_lvl[out_n] = lv0
      out_brk[out_n] = emit_brk
      out_flags[out_n] = emit_flg
      out_n = out_n + 1usize
    }
    i = i + step
  }

  stats[0usize] = ligs
  stats[1usize] = kerns
  stats[2usize] = marks
  stats[3usize] = mkmks
  return out_n as i64
  }
  ERR_CAPACITY as i64
}

fn shape_run_opentype(
  cps: &[u32], byte_offs: &[u32], levels: &[u8], brk_in: &[u8], n: usize,
  adv: &[i32],
  base_ax: &[i32], base_ay: &[i32], base_bx: &[i32], base_by: &[i32],
  mark_cls: &[u8], mark_ax: &[i32], mark_ay: &[i32],
  kern_lcls: &[u8], kern_rcls: &[u8], kern_mat: &[i32],
  gsub_rules: &[u16], gsub_cnt: usize,
  tmp_gids: &mut [u16],
  out_gid: &mut [u16], out_cluster: &mut [u32], out_adv: &mut [i32],
  out_xoff: &mut [i32], out_yoff: &mut [i32], out_lvl: &mut [u8],
  out_brk: &mut [u8], out_flags: &mut [u8],
  stats: &mut [u64]
) -> i64 {
  let def_gsub: bool = is_default_gsub_table(gsub_rules, gsub_cnt)
  shape_run_opentype_core(
    cps, byte_offs, levels, brk_in, n,
    adv, base_ax, base_ay, base_bx, base_by, mark_cls, mark_ax, mark_ay,
    kern_lcls, kern_rcls, kern_mat, gsub_rules, gsub_cnt, def_gsub,
    tmp_gids, out_gid, out_cluster, out_adv, out_xoff, out_yoff, out_lvl, out_brk, out_flags, stats
  )
}

// ============================================================================
// 7. Knuth-Plass Optimal Paragraph Line Breaker (4-Fitness DP) vs Greedy
// ============================================================================

// Exact floor-division reciprocals for Knuth-Plass stretch (d=7*(k+3), k in 0..15) and shrink (d=19*k, k in 1..15)
fn kp_recip_y(k: i64) -> u64 {
  if k == 0i64 { return 204522253u64 }
  if k == 1i64 { return 153391690u64 }
  if k == 2i64 { return 122713352u64 }
  if k == 3i64 { return 102261127u64 }
  if k == 4i64 { return 87652394u64 }
  if k == 5i64 { return 76695845u64 }
  if k == 6i64 { return 68174085u64 }
  if k == 7i64 { return 61356676u64 }
  if k == 8i64 { return 55778797u64 }
  if k == 9i64 { return 51130564u64 }
  if k == 10i64 { return 47197443u64 }
  if k == 11i64 { return 43826197u64 }
  if k == 12i64 { return 40904451u64 }
  if k == 13i64 { return 38347923u64 }
  if k == 14i64 { return 36092163u64 }
  if k == 15i64 { return 34087043u64 }
  0u64
}

fn kp_recip_z(k: i64) -> u64 {
  if k == 1i64 { return 226050911u64 }
  if k == 2i64 { return 113025456u64 }
  if k == 3i64 { return 75350304u64 }
  if k == 4i64 { return 56512728u64 }
  if k == 5i64 { return 45210183u64 }
  if k == 6i64 { return 37675152u64 }
  if k == 7i64 { return 32292988u64 }
  if k == 8i64 { return 28256364u64 }
  if k == 9i64 { return 25116768u64 }
  if k == 10i64 { return 22605092u64 }
  if k == 11i64 { return 20550083u64 }
  if k == 12i64 { return 18837576u64 }
  if k == 13i64 { return 17388532u64 }
  if k == 14i64 { return 16146494u64 }
  if k == 15i64 { return 15070061u64 }
  0u64
}

// Compute exact integer badness (0..10000) and fitness class (0..3)
// Returns (badness << 2) | fitness, or -1 if infeasible overfull
fn kp_eval_line(line_w: i64, sp_cnt: i64, shrink: i64, target_w: i64, is_final: bool, allow_emergency: bool) -> i64 {
  if is_final && line_w <= target_w {
    // Finishing glue absorbs remaining width on final line (fitness 1 = normal)
    return 1i64
  }
  let diff: i64 = target_w - line_w
  if diff == 0i64 {
    return 1i64 // badness=0, fitness=1 (normal)
  }
  if diff > 0i64 {
    // Stretch line (strictly convex cubic r^3 with TeX 3.0 \emergencystretch)
    let eff_y: i64 = (sp_cnt + 3i64) * KP_SPACE_STRETCH
    if diff >= eff_y * 10i64 {
      return (KP_BAD_MAX << 2i64) | 3i64
    }
    let rm: i64 = if diff < 100000i64 && sp_cnt >= 0i64 && sp_cnt < 16i64 {
      ((((diff as u64) * 25u64) * kp_recip_y(sp_cnt)) >> 32u64) as i64
    } else {
      (diff * 1000i64) / eff_y
    }
    let mut bad: i64 = 0i64
    if rm <= 4642i64 {
      let rm_u: u64 = rm as u64
      bad = (((rm_u * rm_u * rm_u) * 56294996u64) >> 49u64) as i64
    } else if rm >= 10000i64 {
      bad = KP_BAD_MAX
    } else {
      bad = (rm * rm * rm) / 10000000i64
    }
    if bad > KP_BAD_MAX { bad = KP_BAD_MAX }
    let fit: i64 = if rm <= 500i64 { 1i64 } else if rm <= 1000i64 { 2i64 } else { 3i64 }
    return (bad << 2i64) | fit
  }
  // diff < 0: Shrink line
  let over: i64 = 0i64 - diff
  if over > shrink {
    if !allow_emergency { return -1i64 }
    return (KP_BAD_MAX << 2i64) | 0i64
  }
  let eff_z: i64 = if shrink > 0i64 { shrink } else { 1i64 }
  let mut rm: i64 = if sp_cnt >= 1i64 && sp_cnt < 16i64 {
    ((((over as u64) * 200u64) * kp_recip_z(sp_cnt)) >> 32u64) as i64
  } else {
    (over * 1000i64) / eff_z
  }
  if rm > 1000i64 { rm = 1000i64 }
  let rm_u: u64 = rm as u64
  let bad: i64 = (((rm_u * rm_u * rm_u) * 56294996u64) >> 49u64) as i64
  let fit: i64 = if rm > 500i64 { 0i64 } else { 1i64 }
  (bad << 2i64) | fit
}

// Build break-point prefix tables from shaped glyph stream, run Knuth-Plass DP AND Greedy First-Fit.
// res_stats[0..8]:
//   [0]=kp_lines, [1]=kp_demerits, [2]=kp_badness, [3]=kp_hyphens,
//   [4]=gr_lines, [5]=gr_demerits, [6]=gr_badness, [7]=gr_hyphens
fn break_paragraph_kp_vs_greedy(
  g_gid: &[u16], g_adv: &[i32], g_brk: &[u8], n: usize,
  width_cols: i64,
  bp_gidx: &mut [usize], bp_w: &mut [i64], bp_y: &mut [i64], bp_z: &mut [i64],
  bp_end_w: &mut [i64], bp_end_y: &mut [i64], bp_end_z: &mut [i64],
  bp_pen: &mut [i64], bp_flag: &mut [u8], bp_forced: &mut [u8],
  dp_cost: &mut [i64], dp_prev: &mut [i32], dp_pfit: &mut [u8], dp_bad: &mut [i64],
  kp_line_end: &mut [usize], gr_line_end: &mut [usize],
  res_stats: &mut [i64]
) -> i32 {
  if width_cols <= 0i64 || width_cols > 10000i64 { return ERR_BAD_WIDTH }
  if n == 0usize {
    for k in 0usize..8usize { if k < res_stats.len() { res_stats[k] = 0i64 } }
    return OK
  }
  if n <= g_gid.len() && n <= g_adv.len() && n <= g_brk.len() &&
     bp_gidx.len() >= 512usize && bp_w.len() >= 512usize && bp_y.len() >= 512usize && bp_z.len() >= 512usize &&
     bp_end_w.len() >= 512usize && bp_end_y.len() >= 512usize && bp_end_z.len() >= 512usize &&
     bp_pen.len() >= 512usize && bp_flag.len() >= 512usize && bp_forced.len() >= 512usize &&
     dp_cost.len() >= 2048usize && dp_prev.len() >= 2048usize && dp_pfit.len() >= 2048usize && dp_bad.len() >= 2048usize &&
     kp_line_end.len() >= 512usize && gr_line_end.len() >= 512usize && res_stats.len() >= 8usize {
  let target_w: i64 = width_cols * COL_FONT_UNITS

  // Build break-point nodes: node 0 is paragraph start (before glyph 0)
  bp_gidx[0usize] = 0usize
  bp_w[0usize] = 0i64; bp_y[0usize] = 0i64; bp_z[0usize] = 0i64
  bp_end_w[0usize] = 0i64; bp_end_y[0usize] = 0i64; bp_end_z[0usize] = 0i64
  bp_pen[0usize] = 0i64; bp_flag[0usize] = 0u8; bp_forced[0usize] = 0u8
  let mut nb: usize = 1usize

  let mut cur_w: i64 = 0i64
  let mut cur_y: i64 = 0i64
  let mut cur_z: i64 = 0i64
  for i in 0usize..n {
    let g: u16 = g_gid[i]
    let a: i64 = g_adv[i] as i64
    let is_sp: bool = g == GID_SPACE
    let prev_w: i64 = cur_w
    let prev_y: i64 = cur_y
    let prev_z: i64 = cur_z
    cur_w = cur_w + a
    if is_sp {
      cur_y = cur_y + 1i64
      cur_z = cur_z + KP_SPACE_SHRINK
    }
    let brk: u8 = g_brk[i]
    if brk != BRK_NO {
      if nb < 512usize {
        bp_gidx[nb] = i + 1usize
        if is_sp {
          bp_end_w[nb] = prev_w
          bp_end_y[nb] = prev_y
          bp_end_z[nb] = prev_z
        } else if g == GID_SHY && brk == BRK_HYPHEN {
          bp_end_w[nb] = cur_w + KP_HYPHEN_W
          bp_end_y[nb] = cur_y
          bp_end_z[nb] = cur_z
        } else {
          bp_end_w[nb] = cur_w
          bp_end_y[nb] = cur_y
          bp_end_z[nb] = cur_z
        }
        bp_w[nb] = cur_w
        bp_y[nb] = cur_y
        bp_z[nb] = cur_z
        if brk == BRK_HYPHEN {
          bp_pen[nb] = KP_HYPHEN_PEN
          bp_flag[nb] = 1u8
        } else {
          bp_pen[nb] = 0i64
          bp_flag[nb] = 0u8
        }
        if brk == BRK_MUST {
          bp_forced[nb] = 1u8
        } else {
          bp_forced[nb] = 0u8
        }
        nb = nb + 1usize
      } else {
        return ERR_CAPACITY
      }
    }
  }

  // Ensure terminal break exists (nb in 1..=MAX_BREAKS)
  if nb > 0usize && nb <= MAX_BREAKS {
  let last_b: usize = nb - 1usize
  bp_forced[last_b & 511usize] = 1u8

  // ---- 1. Knuth-Plass Optimal 4-Fitness-Class Dynamic Programming (0-BCE Masked) ----
  let tot_states: usize = nb << 2usize
  if tot_states <= dp_cost.len() {
    for s in 0usize..tot_states {
      dp_cost[s] = KP_INF
    }
  }
  dp_cost[1usize] = 0i64 // node 0, fitness 1 (normal)
  dp_prev[1usize] = -1i32
  dp_pfit[1usize] = 1u8
  dp_bad[1usize] = 0i64

  for j in 1usize..nb {
    let jm: usize = j & 511usize
    let ew_j: i64 = bp_end_w[jm]
    let ey_j: i64 = bp_end_y[jm]
    let ez_j: i64 = bp_end_z[jm]
    let pen_j: i64 = bp_pen[jm]
    let pen_j2: i64 = pen_j * pen_j
    let flg_j: u8 = bp_flag[jm]
    let is_fin: bool = bp_forced[jm] != 0u8
    let jo: usize = jm << 2usize

    let mut i: usize = j
    while i > 0usize {
      i = i - 1usize
      let im: usize = i & 511usize
      let lw: i64 = ew_j - bp_w[im]
      let lz: i64 = ez_j - bp_z[im]
      let allow_em: bool = (i + 1usize == j)
      if !allow_em && lw > target_w + lz { break }
      let mut bad: i64 = 0i64
      let mut fit: usize = 1usize
      if !(is_fin && lw <= target_w) && lw != target_w {
        let diff: i64 = target_w - lw
        let ly: i64 = ey_j - bp_y[im]
        if diff > 0i64 && diff < 100000i64 && ly >= 0i64 && ly < 16i64 {
          let eff_y: i64 = (ly + 3i64) * KP_SPACE_STRETCH
          if diff >= eff_y * 10i64 {
            bad = KP_BAD_MAX
            fit = 3usize
          } else {
            let rm: i64 = ((((diff as u64) * 25u64) * kp_recip_y(ly)) >> 32u64) as i64
            if rm <= 4642i64 {
              let rm_u: u64 = rm as u64
              bad = (((rm_u * rm_u * rm_u) * 56294996u64) >> 49u64) as i64
              if rm <= 500i64 { fit = 1usize }
              else if rm <= 1000i64 { fit = 2usize }
              else { fit = 3usize }
            } else {
              let ev: i64 = kp_eval_line(lw, ly, lz, target_w, is_fin, allow_em)
              if ev < 0i64 { break }
              bad = ev >> 2i64
              fit = (ev & 3i64) as usize
            }
          }
        } else if diff < 0i64 {
          let over: i64 = 0i64 - diff
          if over > lz {
            if !allow_em { break }
            bad = KP_BAD_MAX
            fit = 0usize
          } else {
            let rm: i64 = if ly >= 1i64 && ly < 16i64 {
              ((((over as u64) * 200u64) * kp_recip_z(ly)) >> 32u64) as i64
            } else {
              let eff_z: i64 = if lz > 0i64 { lz } else { 1i64 }
              (over * 1000i64) / eff_z
            }
            let rmc: i64 = if rm > 1000i64 { 1000i64 } else { rm }
            let rm_u: u64 = rmc as u64
            bad = (((rm_u * rm_u * rm_u) * 56294996u64) >> 49u64) as i64
            fit = if rmc > 500i64 { 0usize } else { 1usize }
          }
        } else {
          let ev: i64 = kp_eval_line(lw, ly, lz, target_w, is_fin, allow_em)
          if ev < 0i64 { break }
          bad = ev >> 2i64
          fit = (ev & 3i64) as usize
        }
      }
      let b1: i64 = 1i64 + bad
      let base_d: i64 = b1 * b1 + pen_j2
      let hy_dem: i64 = if flg_j != 0u8 && bp_flag[im] != 0u8 { KP_DOUBLE_HYPHEN_DEM } else { 0i64 }
      let bd_hy: i64 = base_d + hy_dem
      let io: usize = im << 2usize
      let jdst: usize = (jo | fit) & 2047usize

      let mut best_c: i64 = dp_cost[jdst]
      let mut best_p: i32 = -1i32
      let mut best_pf: u8 = 0u8
      let mut best_b: i64 = 0i64
      let thresh: i64 = best_c - bd_hy
      for pf in 0usize..4usize {
        let isrc: usize = (io | (pf & 3usize)) & 2047usize
        let pc: i64 = dp_cost[isrc]
        if pc < thresh {
          let mut fdiff: i64 = (fit as i64) - (pf as i64)
          if fdiff < 0i64 { fdiff = 0i64 - fdiff }
          let mut cand: i64 = pc + bd_hy
          if i > 0usize && fdiff > 1i64 { cand = cand + KP_FITNESS_DEM }
          if cand < best_c {
            best_c = cand
            best_p = i as i32
            best_pf = pf as u8
            best_b = dp_bad[isrc] + bad
          }
        }
      }
      if best_p >= 0i32 {
        dp_cost[jdst] = best_c
        dp_prev[jdst] = best_p
        dp_pfit[jdst] = best_pf
        dp_bad[jdst] = best_b
      }
      if i > 0usize && bp_forced[im] != 0u8 { break }
    }
  }

  let lo_last: usize = (last_b & 511usize) << 2usize
  let mut best_fit: usize = 0usize
  let mut best_cost: i64 = KP_INF
  for f in 0usize..4usize {
    let idx_f: usize = (lo_last | (f & 3usize)) & 2047usize
    if dp_cost[idx_f] < best_cost {
      best_cost = dp_cost[idx_f]
      best_fit = f
    }
  }
  let kp_dem: i64 = best_cost
  let kp_bad: i64 = dp_bad[(lo_last | (best_fit & 3usize)) & 2047usize]

  let mut kp_n: usize = 0usize
  let mut kp_hy: i64 = 0i64
  let mut cur_node: usize = last_b
  let mut cur_f: usize = best_fit
  while cur_node > 0usize && kp_n < 512usize {
    let cm: usize = cur_node & 511usize
    kp_line_end[kp_n] = bp_gidx[cm]
    if bp_flag[cm] != 0u8 { kp_hy = kp_hy + 1i64 }
    kp_n = kp_n + 1usize
    let so: usize = ((cm << 2usize) | (cur_f & 3usize)) & 2047usize
    let pv: i32 = dp_prev[so]
    let pf: u8 = dp_pfit[so]
    if pv < 0i32 { break }
    cur_node = pv as usize
    cur_f = pf as usize
  }
  let mut rl: usize = 0usize
  let mut rr: usize = if kp_n > 0usize { kp_n - 1usize } else { 0usize }
  while rl < rr && rr < 512usize {
    let t: usize = kp_line_end[rl]
    kp_line_end[rl] = kp_line_end[rr]
    kp_line_end[rr] = t
    rl = rl + 1usize
    rr = rr - 1usize
  }

  // ---- 2. Greedy First-Fit Line Breaker (Evaluated with Exact Same Demerits!) ----
  let mut gr_n: usize = 0usize
  let mut gr_dem: i64 = 0i64
  let mut gr_bad: i64 = 0i64
  let mut gr_hy: i64 = 0i64
  let mut g_start: usize = 0usize
  let mut prev_fit_g: i64 = 1i64
  let mut prev_flg_g: u8 = 0u8

  while g_start < last_b && gr_n < 512usize {
    let gsm: usize = g_start & 511usize
    let mut best_j: usize = g_start + 1usize
    let mut j: usize = g_start + 1usize
    while j <= last_b {
      let jm: usize = j & 511usize
      let lw: i64 = bp_end_w[jm] - bp_w[gsm]
      let lz: i64 = bp_end_z[jm] - bp_z[gsm]
      if lw <= target_w + lz {
        best_j = j
        if bp_forced[jm] != 0u8 { break }
        j = j + 1usize
      } else {
        break
      }
    }
    let bjm: usize = best_j & 511usize
    let lw: i64 = bp_end_w[bjm] - bp_w[gsm]
    let ly: i64 = bp_end_y[bjm] - bp_y[gsm]
    let lz: i64 = bp_end_z[bjm] - bp_z[gsm]
    let is_fin: bool = bp_forced[bjm] != 0u8
    let ev: i64 = kp_eval_line(lw, ly, lz, target_w, is_fin, true)
    let bad: i64 = ev >> 2i64
    let fit: i64 = ev & 3i64
    let pen: i64 = bp_pen[bjm]
    let flg: u8 = bp_flag[bjm]
    let mut dem: i64 = (1i64 + bad) * (1i64 + bad) + pen * pen
    if prev_flg_g != 0u8 && flg != 0u8 { dem = dem + KP_DOUBLE_HYPHEN_DEM }
    if g_start > 0usize && abs_i64(fit - prev_fit_g) > 1i64 { dem = dem + KP_FITNESS_DEM }
    gr_dem = gr_dem + dem
    gr_bad = gr_bad + bad
    if flg != 0u8 { gr_hy = gr_hy + 1i64 }
    gr_line_end[gr_n] = bp_gidx[bjm]
    gr_n = gr_n + 1usize
    prev_fit_g = fit
    prev_flg_g = flg
    g_start = best_j
  }

  res_stats[0usize] = kp_n as i64
  res_stats[1usize] = kp_dem
  res_stats[2usize] = kp_bad
  res_stats[3usize] = kp_hy
  res_stats[4usize] = gr_n as i64
  res_stats[5usize] = gr_dem
  res_stats[6usize] = gr_bad
  res_stats[7usize] = gr_hy
  return OK
  }
  }
  ERR_CAPACITY
}

// ============================================================================
// 8. Pure-Phase 1600x900 RGBA8 DEFLATE PNG Encoder & Phase Quantum Visualizer
// ============================================================================

fn init_crc32_tbl(tbl: &mut [u32]) -> () {
  if tbl.len() < 256usize { return }
  for i in 0usize..256usize {
    let mut c: u32 = i as u32
    for _b in 0usize..8usize {
      if (c & 1u32) != 0u32 { c = 3988292384u32 ^ (c >> 1u32) }
      else { c = c >> 1u32 }
    }
    tbl[i] = c
  }
}

fn crc32_range(tbl: &[u32], buf: &[u8], start: usize, end: usize) -> u32 {
  if tbl.len() < 256usize || end > buf.len() { return 0u32 }
  let mut c: u32 = 4294967295u32
  for i in start..end {
    let idx: usize = ((c ^ (buf[i] as u32)) & 255u32) as usize
    c = tbl[idx] ^ (c >> 8u32)
  }
  c ^ 4294967295u32
}

fn png_adler32(buf: &[u8], len: usize) -> u32 {
  if len > buf.len() { return 0u32 }
  let mut s1: u32 = 1u32
  let mut s2: u32 = 0u32
  for i in 0usize..len {
    s1 = (s1 + (buf[i] as u32)) % 65521u32
    s2 = (s2 + s1) % 65521u32
  }
  (s2 << 16u32) | s1
}

fn bw_put_lsb(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], val: u32, cnt: u32) -> () {
  if pos.len() < 1usize || acc.len() < 1usize || nbits.len() < 1usize { return }
  let a0: u64 = acc[0usize]
  acc[0usize] = a0 | ((val as u64) << (nbits[0usize] as u64))
  nbits[0usize] = nbits[0usize] + cnt
  let olen: usize = out.len()
  while nbits[0usize] >= 8u32 {
    let av: u64 = acc[0usize]
    let p: usize = pos[0usize]
    if p < olen { out[p] = (av & 255u64) as u8 }
    pos[0usize] = p + 1usize
    acc[0usize] = av >> 8u64
    nbits[0usize] = nbits[0usize] - 8u32
  }
}

fn bw_put_msb(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], code: u32, cnt: u32) -> () {
  let mut rev: u32 = 0u32
  let mut i: u32 = 0u32
  while i < cnt {
    rev = (rev << 1u32) | ((code >> i) & 1u32)
    i = i + 1u32
  }
  bw_put_lsb(out, pos, acc, nbits, rev, cnt)
}

fn deflate_emit_lit(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], sym: u32) -> () {
  if sym <= 143u32 { bw_put_msb(out, pos, acc, nbits, 48u32 + sym, 8u32) }
  else if sym <= 255u32 { bw_put_msb(out, pos, acc, nbits, 400u32 + (sym - 144u32), 9u32) }
  else if sym <= 279u32 { bw_put_msb(out, pos, acc, nbits, sym - 256u32, 7u32) }
  else { bw_put_msb(out, pos, acc, nbits, 192u32 + (sym - 280u32), 8u32) }
}

fn deflate_emit_match(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], mlen: usize, dist: usize) -> () {
  let len_base = [3usize,4usize,5usize,6usize,7usize,8usize,9usize,10usize,11usize,13usize,15usize,17usize,19usize,23usize,27usize,31usize,35usize,43usize,51usize,59usize,67usize,83usize,99usize,115usize,131usize,163usize,195usize,227usize,258usize]
  let len_eb   = [0u32,0u32,0u32,0u32,0u32,0u32,0u32,0u32,1u32,1u32,1u32,1u32,2u32,2u32,2u32,2u32,3u32,3u32,3u32,3u32,4u32,4u32,4u32,4u32,5u32,5u32,5u32,5u32,0u32]
  let mut li: usize = 28usize
  for k in 0usize..28usize {
    if mlen < len_base[k + 1usize] { li = k; break }
  }
  deflate_emit_lit(out, pos, acc, nbits, 257u32 + (li as u32))
  if len_eb[li] > 0u32 {
    bw_put_lsb(out, pos, acc, nbits, (mlen - len_base[li]) as u32, len_eb[li])
  }
  let dst_base = [1usize,2usize,3usize,4usize,5usize,7usize,9usize,13usize,17usize,25usize,33usize,49usize,65usize,97usize,129usize,193usize,257usize,385usize,513usize,769usize,1025usize,1537usize,2049usize,3073usize,4097usize,6145usize,8193usize,12289usize,16385usize,24577usize]
  let dst_eb   = [0u32,0u32,0u32,0u32,1u32,1u32,2u32,2u32,3u32,3u32,4u32,4u32,5u32,5u32,6u32,6u32,7u32,7u32,8u32,8u32,9u32,9u32,10u32,10u32,11u32,11u32,12u32,12u32,13u32,13u32]
  let mut di: usize = 29usize
  for k in 0usize..29usize {
    if dist < dst_base[k + 1usize] { di = k; break }
  }
  bw_put_msb(out, pos, acc, nbits, di as u32, 5u32)
  if dst_eb[di] > 0u32 {
    bw_put_lsb(out, pos, acc, nbits, (dist - dst_base[di]) as u32, dst_eb[di])
  }
}

fn lz_hash3(b0: u8, b1: u8, b2: u8) -> usize {
  let h: u32 = ((b0 as u32) * 131u32) ^ ((b1 as u32) * 31u32) ^ (b2 as u32)
  ((wrapping_mul(h, 2654435761u32) >> 17u32) & 32767u32) as usize
}

fn encode_png_rgba8(rgba: &[u8], w: usize, h: usize, crc_tbl: &[u32], out: &mut [u8]) -> i64 {
  let row_bytes: usize = w * 4usize
  let row_raw: usize = 1usize + row_bytes
  let raw_len: usize = row_raw * h
  if w * h * 4usize > rgba.len() || out.len() < raw_len + 65536usize { return -1i64 }

  region pr {
    let mut fbuf = alloc<u8>(raw_len) in pr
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

    write_be_u32(out, p, 13u32); p = p + 4usize
    let ihdr_start: usize = p
    out[p] = 73u8; out[p + 1usize] = 72u8; out[p + 2usize] = 68u8; out[p + 3usize] = 82u8; p = p + 4usize
    write_be_u32(out, p, w as u32); p = p + 4usize
    write_be_u32(out, p, h as u32); p = p + 4usize
    out[p] = 8u8; out[p + 1usize] = 6u8; out[p + 2usize] = 0u8; out[p + 3usize] = 0u8; out[p + 4usize] = 0u8; p = p + 5usize
    let ihdr_crc: u32 = crc32_range(crc_tbl, out, ihdr_start, p)
    write_be_u32(out, p, ihdr_crc); p = p + 4usize

    let idat_len_pos: usize = p; p = p + 4usize
    let idat_crc_start: usize = p
    out[p] = 73u8; out[p + 1usize] = 68u8; out[p + 2usize] = 65u8; out[p + 3usize] = 84u8; p = p + 4usize
    let zlib_start: usize = p
    out[p] = 120u8; out[p + 1usize] = 1u8; p = p + 2usize

    let mut pos = alloc<usize>(1usize) in pr
    let mut acc = alloc<u64>(1usize) in pr
    let mut nbits = alloc<u32>(1usize) in pr
    let mut head = alloc<i32>(32768usize) in pr
    let mut prev = alloc<i32>(32768usize) in pr
    for hi in 0usize..32768usize { head[hi] = -1i32; prev[hi] = -1i32 }
    pos[0usize] = p; acc[0usize] = 0u64; nbits[0usize] = 0u32

    bw_put_lsb(out, pos, acc, nbits, 3u32, 3u32)

    let mut i: usize = 0usize
    while i < raw_len {
      let mut best_len: usize = 0usize
      let mut best_dist: usize = 0usize
      let mut max_m: usize = raw_len - i
      if max_m > 258usize { max_m = 258usize }
      if max_m >= 3usize {
        let hv: usize = lz_hash3(fbuf[i], fbuf[i + 1usize], fbuf[i + 2usize])
        let mut cand: i32 = head[hv]
        prev[i & 32767usize] = cand
        head[hv] = i as i32
        if i >= 1usize {
          let mut m1: usize = 0usize
          while m1 < max_m && fbuf[i + m1] == fbuf[i + m1 - 1usize] { m1 = m1 + 1usize }
          if m1 >= 3usize { best_len = m1; best_dist = 1usize }
        }
        if best_len < 64usize && i >= 4usize {
          let mut m4: usize = 0usize
          while m4 < max_m && fbuf[i + m4] == fbuf[i + m4 - 4usize] { m4 = m4 + 1usize }
          if m4 > best_len && m4 >= 3usize { best_len = m4; best_dist = 4usize }
        }
        let mut chain: usize = 0usize
        while cand >= 0i32 && chain < 8usize && best_len < 128usize {
          let cu: usize = cand as usize
          let dist: usize = i - cu
          if dist == 0usize || dist > 32768usize { break }
          if fbuf[cu] == fbuf[i] && fbuf[cu + 1usize] == fbuf[i + 1usize] && fbuf[cu + 2usize] == fbuf[i + 2usize] {
            let mut ml: usize = 3usize
            while ml < max_m && fbuf[cu + ml] == fbuf[i + ml] { ml = ml + 1usize }
            if ml > best_len { best_len = ml; best_dist = dist }
          }
          cand = prev[cu & 32767usize]
          chain = chain + 1usize
        }
      }
      if best_len >= 3usize {
        deflate_emit_match(out, pos, acc, nbits, best_len, best_dist)
        let mut k: usize = 1usize
        while k < best_len && i + k + 2usize < raw_len {
          let hv2: usize = lz_hash3(fbuf[i + k], fbuf[i + k + 1usize], fbuf[i + k + 2usize])
          prev[(i + k) & 32767usize] = head[hv2]
          head[hv2] = (i + k) as i32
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
      bw_put_lsb(out, pos, acc, nbits, 0u32, 8u32 - nbits[0usize])
    }
    p = pos[0usize]
    write_be_u32(out, p, adler); p = p + 4usize

    let idat_len: u32 = (p - zlib_start) as u32
    write_be_u32(out, idat_len_pos, idat_len)
    let idat_crc: u32 = crc32_range(crc_tbl, out, idat_crc_start, p)
    write_be_u32(out, p, idat_crc); p = p + 4usize

    write_be_u32(out, p, 0u32); p = p + 4usize
    let iend_start: usize = p
    out[p] = 73u8; out[p + 1usize] = 69u8; out[p + 2usize] = 78u8; out[p + 3usize] = 68u8; p = p + 4usize
    let iend_crc: u32 = crc32_range(crc_tbl, out, iend_start, p)
    write_be_u32(out, p, iend_crc); p = p + 4usize
    p as i64
  }
}

// 2D RGBA primitives
fn blend_px(img: &mut [u8], w: usize, h: usize, x: i64, y: i64, r: u32, g: u32, b: u32, a: u32) -> () {
  if x < 0i64 || y < 0i64 { return }
  let xu: usize = x as usize
  let yu: usize = y as usize
  if xu >= w || yu >= h { return }
  let off: usize = (yu * w + xu) * 4usize
  if off + 4usize > img.len() { return }
  if a >= 255u32 {
    img[off] = r as u8; img[off + 1usize] = g as u8; img[off + 2usize] = b as u8; img[off + 3usize] = 255u8
    return
  }
  let inv: u32 = 255u32 - a
  img[off] = (((img[off] as u32) * inv + r * a) / 255u32) as u8
  img[off + 1usize] = (((img[off + 1usize] as u32) * inv + g * a) / 255u32) as u8
  img[off + 2usize] = (((img[off + 2usize] as u32) * inv + b * a) / 255u32) as u8
  img[off + 3usize] = 255u8
}

fn fill_rect(img: &mut [u8], w: usize, h: usize, x0: i64, y0: i64, rw: i64, rh: i64, r: u32, g: u32, b: u32, a: u32) -> () {
  let mut y: i64 = y0
  while y < y0 + rh {
    let mut x: i64 = x0
    while x < x0 + rw {
      blend_px(img, w, h, x, y, r, g, b, a)
      x = x + 1i64
    }
    y = y + 1i64
  }
}

fn stroke_rect(img: &mut [u8], w: usize, h: usize, x0: i64, y0: i64, rw: i64, rh: i64, th: i64, r: u32, g: u32, b: u32, a: u32) -> () {
  fill_rect(img, w, h, x0, y0, rw, th, r, g, b, a)
  fill_rect(img, w, h, x0, y0 + rh - th, rw, th, r, g, b, a)
  fill_rect(img, w, h, x0, y0, th, rh, r, g, b, a)
  fill_rect(img, w, h, x0 + rw - th, y0, th, rh, r, g, b, a)
}

fn fill_circle(img: &mut [u8], w: usize, h: usize, cx: i64, cy: i64, rad: i64, r: u32, g: u32, b: u32, a: u32) -> () {
  let mut oy: i64 = 0i64 - rad
  while oy <= rad {
    let mut ox: i64 = 0i64 - rad
    while ox <= rad {
      if ox * ox + oy * oy <= rad * rad {
        blend_px(img, w, h, cx + ox, cy + oy, r, g, b, a)
      }
      ox = ox + 1i64
    }
    oy = oy + 1i64
  }
}

fn draw_line(img: &mut [u8], w: usize, h: usize, x0: f64, y0: f64, x1: f64, y1: f64, rad: i64, r: u32, g: u32, b: u32, a: u32) -> () {
  let dx: f64 = x1 - x0
  let dy: f64 = y1 - y0
  let dist: f64 = sqrt(dx * dx + dy * dy)
  let steps: i64 = (dist * 1.4f64) as i64 + 1i64
  let mut s: i64 = 0i64
  while s <= steps {
    let t: f64 = (s as f64) / (steps as f64)
    let cx: i64 = (x0 + dx * t + 0.5f64) as i64
    let cy: i64 = (y0 + dy * t + 0.5f64) as i64
    fill_circle(img, w, h, cx, cy, rad, r, g, b, a)
    s = s + 1i64
  }
}

// Quadratic Bezier arc for glowing kerning arcs & L2 bidi connectors
fn draw_quad_arc(img: &mut [u8], w: usize, h: usize, x0: f64, y0: f64, cx: f64, cy: f64, x1: f64, y1: f64, rad: i64, r: u32, g: u32, b: u32, a: u32) -> () {
  let steps: i64 = 64i64
  let mut s: i64 = 0i64
  while s <= steps {
    let t: f64 = (s as f64) / (steps as f64)
    let it: f64 = 1.0f64 - t
    let px: f64 = it * it * x0 + 2.0f64 * it * t * cx + t * t * x1
    let py: f64 = it * it * y0 + 2.0f64 * it * t * cy + t * t * y1
    fill_circle(img, w, h, (px + 0.5f64) as i64, (py + 0.5f64) as i64, rad, r, g, b, a)
    s = s + 1i64
  }
}

// 5x7 crisp bitmap font (35-bit packed u64 per glyph, zero stack allocs, zero BCE)
fn glyph_row_bits(ch: u8, row: usize) -> u8 {
  if row >= 7usize { return 0u8 }
  let c: u8 = if ch >= 97u8 && ch <= 122u8 { ch - 32u8 } else { ch }
  let mut bits: u64 = 0u64
  if c == 48u8 { bits = 15629733422u64 } // 0
  if c == 49u8 { bits = 15170933124u64 } // 1
  if c == 50u8 { bits = 33558693422u64 } // 2
  if c == 51u8 { bits = 15603929183u64 } // 3
  if c == 52u8 { bits = 2247698626u64 } // 4
  if c == 53u8 { bits = 15603923487u64 } // 5
  if c == 54u8 { bits = 15621636358u64 } // 6
  if c == 55u8 { bits = 8866891839u64 } // 7
  if c == 56u8 { bits = 15621113390u64 } // 8
  if c == 57u8 { bits = 12953568814u64 } // 9
  if c == 65u8 { bits = 18842895918u64 } // A
  if c == 66u8 { bits = 32801506878u64 } // B
  if c == 67u8 { bits = 15620129326u64 } // C
  if c == 68u8 { bits = 30687151708u64 } // D
  if c == 69u8 { bits = 33840644639u64 } // E
  if c == 70u8 { bits = 17734517279u64 } // F
  if c == 71u8 { bits = 16695149102u64 } // G
  if c == 72u8 { bits = 18842895921u64 } // H
  if c == 73u8 { bits = 15170932878u64 } // I
  if c == 74u8 { bits = 13491046471u64 } // J
  if c == 75u8 { bits = 18879369809u64 } // K
  if c == 76u8 { bits = 33840185872u64 } // L
  if c == 77u8 { bits = 18842572657u64 } // M
  if c == 78u8 { bits = 18844673585u64 } // N
  if c == 79u8 { bits = 15621211694u64 } // O
  if c == 80u8 { bits = 17734518334u64 } // P
  if c == 81u8 { bits = 14585218606u64 } // Q
  if c == 82u8 { bits = 18879563326u64 } // R
  if c == 83u8 { bits = 32247333391u64 } // S
  if c == 84u8 { bits = 4433514655u64 } // T
  if c == 85u8 { bits = 15621211697u64 } // U
  if c == 86u8 { bits = 4648912433u64 } // V
  if c == 87u8 { bits = 19182306865u64 } // W
  if c == 88u8 { bits = 18834663985u64 } // X
  if c == 89u8 { bits = 4433521201u64 } // Y
  if c == 90u8 { bits = 33831389247u64 } // Z
  if c == 45u8 { bits = 1015808u64 } // -
  if c == 46u8 { bits = 13287555072u64 } // .
  if c == 58u8 { bits = 415248768u64 } // :
  if c == 47u8 { bits = 17456826433u64 } // /
  if c == 37u8 { bits = 21047151417u64 } // %
  if c == 40u8 { bits = 2290360450u64 } // (
  if c == 41u8 { bits = 8726317192u64 } // )
  if c == 61u8 { bits = 32537600u64 } // =
  if c == 43u8 { bits = 139432064u64 } // +
  if c == 44u8 { bits = 8724152320u64 } // ,
  if c == 60u8 { bits = 2290622594u64 } // <
  if c == 62u8 { bits = 17452568848u64 } // >
  if c == 124u8 { bits = 4433514628u64 } // |
  if c == 35u8 { bits = 368389098u64 } // #
  if c == 95u8 { bits = 33285996544u64 } // _
  if c == 38u8 { bits = 14584926796u64 } // &
  if c == 94u8 { bits = 17732u64 } // ^
  ((bits >> ((row as u64) * 5u64)) & 31u64) as u8
}

fn draw_text_buf(img: &mut [u8], w: usize, h: usize, x0: i64, y0: i64, scale: i64, txt: &[u8], len: usize, r: u32, g: u32, b: u32) -> () {
  let step: i64 = 6i64 * scale
  for i in 0usize..len {
    if i < txt.len() {
      let ch: u8 = txt[i]
      let cx: i64 = x0 + (i as i64) * step
      for row in 0usize..7usize {
        let bits: u8 = glyph_row_bits(ch, row)
        for col in 0usize..5usize {
          if ((bits >> ((4usize - col) as u8)) & 1u8) != 0u8 {
            fill_rect(img, w, h, cx + (col as i64) * scale, y0 + (row as i64) * scale, scale, scale, r, g, b, 255u32)
          }
        }
      }
    }
  }
}

fn draw_text(img: &mut [u8], w: usize, h: usize, x0: i64, y0: i64, scale: i64, s: str, r: u32, g: u32, b: u32) -> () {
  let n: usize = s.len()
  region tr {
    let mut buf = alloc<u8>(n + 1usize) in tr
    for i in 0usize..n { buf[i] = str_byte(s, i) }
    draw_text_buf(img, w, h, x0, y0, scale, buf, n, r, g, b)
  }
}

fn glyph_label_buf(gid: u16, dst: &mut [u8]) -> usize {
  if gid >= 33u16 && gid <= 126u16 {
    if dst.len() >= 1usize { dst[0usize] = gid as u8; return 1usize }
    return 0usize
  }
  if gid == GID_SPACE { return copy_str_to_buf("SP", dst, 0usize) }
  if gid == GID_NBSP { return copy_str_to_buf("NB", dst, 0usize) }
  if gid == GID_FI { return copy_str_to_buf("fi", dst, 0usize) }
  if gid == GID_FL { return copy_str_to_buf("fl", dst, 0usize) }
  if gid == GID_FF { return copy_str_to_buf("ff", dst, 0usize) }
  if gid == GID_FFI { return copy_str_to_buf("ffi", dst, 0usize) }
  if gid == GID_FFL { return copy_str_to_buf("ffl", dst, 0usize) }
  if gid == GID_ST { return copy_str_to_buf("st", dst, 0usize) }
  if gid == GID_TH { return copy_str_to_buf("Th", dst, 0usize) }
  if gid == GID_ARROW { return copy_str_to_buf("->", dst, 0usize) }
  if gid == GID_LAM_ALEF { return copy_str_to_buf("LA", dst, 0usize) }
  if gid == GID_MK_CIRC { return copy_str_to_buf("^", dst, 0usize) }
  if gid == GID_MK_ACUTE { return copy_str_to_buf("/", dst, 0usize) }
  copy_str_to_buf("?", dst, 0usize)
}

fn draw_panel_frame(
  img: &mut [u8], w: usize, h: usize,
  x: i64, y: i64, pw: i64, ph: i64,
  sr: u32, sg: u32, sb: u32,
  title: str, tr: u32, tg: u32, tb: u32
) -> () {
  fill_rect(img, w, h, x, y, pw, ph, 11u32, 16u32, 34u32, 232u32)
  stroke_rect(img, w, h, x, y, pw, ph, 2i64, sr, sg, sb, 220u32)
  draw_text(img, w, h, x + 18i64, y + 14i64, 2i64, title, tr, tg, tb)
}

fn draw_line_bars(
  img: &mut [u8], w: usize, h: usize, numbuf: &mut [u8],
  ogid: &[u16], oadv: &[i32], ends: &[usize], n_lines: usize,
  x0: i64, bar_max_w: i64, target_fu: i64,
  bgr: u32, bgg: u32, bgb: u32,
  fr: u32, fg: u32, fb: u32, fa: u32,
  sr: u32, sg: u32, sb: u32,
  tr: u32, tg: u32, tb: u32
) -> i64 {
  let mut s: usize = 0usize
  let mut max_slack: i64 = 0i64
  let show_n: usize = min_usize(n_lines, 9usize)
  for li in 0usize..show_n {
    if li < ends.len() {
      let e: usize = ends[li]
      let mut lw: i64 = 0i64
      if e <= ogid.len() && e <= oadv.len() {
        for k in s..e {
          if !(k + 1usize == e && ogid[k] == GID_SPACE) { lw = lw + (oadv[k] as i64) }
        }
      }
      let slack: i64 = if li + 1usize < n_lines && lw < target_fu { target_fu - lw } else { 0i64 }
      if slack > max_slack { max_slack = slack }
      let mut fw: i64 = (lw * bar_max_w) / target_fu
      if fw > bar_max_w { fw = bar_max_w }
      if fw < 12i64 { fw = 12i64 }
      let ry: i64 = 568i64 + (li as i64) * 28i64
      fill_rect(img, w, h, x0, ry, bar_max_w, 20i64, bgr, bgg, bgb, 120u32)
      fill_rect(img, w, h, x0, ry, fw, 20i64, fr, fg, fb, fa)
      stroke_rect(img, w, h, x0, ry, fw, 20i64, 1i64, sr, sg, sb, 255u32)
      let pct: i64 = (lw * 100i64) / target_fu
      let mut np: usize = write_i64_dec(numbuf, 0usize, pct)
      np = np + copy_str_to_buf("%", numbuf, np)
      draw_text_buf(img, w, h, x0 + bar_max_w + 8i64, ry + 6i64, 1i64, numbuf, np, tr, tg, tb)
      s = e
    }
  }
  max_slack
}

fn draw_bidi_cell(img: &mut [u8], w: usize, h: usize, lx: i64, y: i64, cell_w: i64, cp: u32, lv: u8, fa: u32, sa: u32) -> () {
  let fr: u32 = if lv == 0u8 { 37u32 } else if lv == 1u8 { 124u32 } else { 14u32 }
  let fg: u32 = if lv == 0u8 { 99u32 } else if lv == 1u8 { 58u32 } else { 116u32 }
  let fb: u32 = if lv == 0u8 { 235u32 } else if lv == 1u8 { 237u32 } else { 144u32 }
  let sr: u32 = if lv == 0u8 { 56u32 } else if lv == 1u8 { 168u32 } else { 34u32 }
  let sg: u32 = if lv == 0u8 { 189u32 } else if lv == 1u8 { 85u32 } else { 211u32 }
  let sb: u32 = if lv == 0u8 { 248u32 } else if lv == 1u8 { 247u32 } else { 238u32 }
  fill_rect(img, w, h, lx, y, cell_w, 60i64, fr, fg, fb, fa)
  stroke_rect(img, w, h, lx, y, cell_w, 60i64, 2i64, sr, sg, sb, sa)
  let tstr: str = if cp == 1513u32 { "SH" } else if cp == 1500u32 { "LM" } else if cp == 1502u32 { "MM" } else if cp == 80u32 { "P" } else if cp == 72u32 { "H" } else if cp == 52u32 { "4" } else if cp == 50u32 { "2" } else if cp == 85u32 { "U" } else { "I" }
  draw_text(img, w, h, lx + 12i64, y + 12i64, 2i64, tstr, 248u32, 250u32, 252u32)
  let ltag: str = if lv == 0u8 { "L0 >" } else if lv == 1u8 { "L1 <" } else { "L2 >" }
  draw_text(img, w, h, lx + 10i64, y + 40i64, 1i64, ltag, sr, sg, sb)
}

fn draw_metric_bar(
  img: &mut [u8], w: usize, h: usize, numbuf: &mut [u8],
  cb_x: i64, y: i64, cb_w: i64,
  gr_v: i64, kp_v: i64, gr_w: i64, kp_w: i64,
  gr_r: u32, gr_g: u32, gr_b: u32, kp_r: u32, kp_g: u32, kp_b: u32
) -> () {
  let gw: i64 = if gr_w < cb_w { gr_w } else { cb_w }
  fill_rect(img, w, h, cb_x, y, gw, 18i64, gr_r, gr_g, gr_b, 215u32)
  fill_rect(img, w, h, cb_x, y + 22i64, kp_w, 18i64, kp_r, kp_g, kp_b, 235u32)
  let mut mp: usize = copy_str_to_buf("GR ", numbuf, 0usize)
  mp = mp + write_i64_dec(numbuf, mp, gr_v)
  draw_text_buf(img, w, h, cb_x + cb_w + 10i64, y + 5i64, 1i64, numbuf, mp, 216u32, 180u32, 254u32)
  mp = copy_str_to_buf("KP ", numbuf, 0usize)
  mp = mp + write_i64_dec(numbuf, mp, kp_v)
  draw_text_buf(img, w, h, cb_x + cb_w + 10i64, y + 27i64, 1i64, numbuf, mp, kp_r, kp_g, kp_b)
}

fn render_quantum_png(
  path_z: &[u8],
  ascii_bidi: &[u8], ascii_lb: &[u8],
  adv: &[i32],
  base_ax: &[i32], base_ay: &[i32], base_bx: &[i32], base_by: &[i32],
  mark_cls: &[u8], mark_ax: &[i32], mark_ay: &[i32],
  kern_lcls: &[u8], kern_rcls: &[u8], kern_mat: &[i32],
  gsub_rules: &[u16], gsub_cnt: usize,
  color: bool
) -> i32 {
  let w: usize = 1600usize
  let h: usize = 900usize
  region gr {
    let mut img = alloc<u8>(w * h * 4usize) in gr
    // Deep Phase Quantum background (#070913) with subtle radial glow + grid
    par for y in 0usize..h {
      let fy: f64 = y as f64
      for x in 0usize..w {
        let fx: f64 = x as f64
        let d1: f64 = sqrt((fx - 380.0f64) * (fx - 380.0f64) + (fy - 260.0f64) * (fy - 260.0f64))
        let d2: f64 = sqrt((fx - 1250.0f64) * (fx - 1250.0f64) + (fy - 680.0f64) * (fy - 680.0f64))
        let g1: f64 = if d1 < 560.0f64 { (1.0f64 - d1 / 560.0f64) * 0.24f64 } else { 0.0f64 }
        let g2: f64 = if d2 < 520.0f64 { (1.0f64 - d2 / 520.0f64) * 0.22f64 } else { 0.0f64 }
        let grid: f64 = if (x % 40usize) == 0usize || (y % 40usize) == 0usize { 5.0f64 } else { 0.0f64 }
        let rr: i32 = (7.0f64 + g1 * 37.0f64 + g2 * 124.0f64 + grid) as i32
        let gg: i32 = (9.0f64 + g1 * 99.0f64 + g2 * 58.0f64 + grid) as i32
        let bb: i32 = (19.0f64 + g1 * 216.0f64 + g2 * 218.0f64 + grid * 1.4f64) as i32
        let off: usize = (y * w + x) * 4usize
        img[off] = (if rr > 255i32 { 255i32 } else { rr }) as u8
        img[off + 1usize] = (if gg > 255i32 { 255i32 } else { gg }) as u8
        img[off + 2usize] = (if bb > 255i32 { 255i32 } else { bb }) as u8
        img[off + 3usize] = 255u8
      }
    }

    // Header Banner
    fill_rect(img, w, h, 36i64, 18i64, 1528i64, 72i64, 14u32, 20u32, 42u32, 225u32)
    stroke_rect(img, w, h, 36i64, 18i64, 1528i64, 72i64, 2i64, 56u32, 189u32, 248u32, 210u32)
    draw_text(img, w, h, 56i64, 30i64, 3i64, "PHASE_SHAPE // OPENTYPE GSUB/GPOS + BIDI + KNUTH-PLASS", 240u32, 248u32, 255u32)
    draw_text(img, w, h, 56i64, 62i64, 2i64, "PURE SAFE PHASE (0 UNSAFE)  |  UAX #9 + UAX #14 + LIGATURES + KERNING + MARKS + OPTIMAL DP", 56u32, 189u32, 248u32)

    // Reusable shaping/breaking scratch
    let mut txt = alloc<u8>(1024usize) in gr
    let mut cps = alloc<u32>(MAX_GLYPHS) in gr
    let mut boffs = alloc<u32>(MAX_GLYPHS) in gr
    let mut orig_bc = alloc<u8>(MAX_GLYPHS) in gr
    let mut work_bc = alloc<u8>(MAX_GLYPHS) in gr
    let mut lvls = alloc<u8>(MAX_GLYPHS) in gr
    let mut vis_ord = alloc<u32>(MAX_GLYPHS) in gr
    let mut stk_l = alloc<u8>(128usize) in gr
    let mut stk_o = alloc<u8>(128usize) in gr
    let mut stk_i = alloc<u8>(128usize) in gr
    let mut brk_si = alloc<u32>(64usize) in gr
    let mut brk_sc = alloc<u32>(64usize) in gr
    let mut lb_cls = alloc<u8>(MAX_GLYPHS) in gr
    let mut brk_in = alloc<u8>(MAX_GLYPHS) in gr
    let mut tmp_g = alloc<u16>(MAX_GLYPHS) in gr
    let mut ogid = alloc<u16>(MAX_GLYPHS) in gr
    let mut oclu = alloc<u32>(MAX_GLYPHS) in gr
    let mut oadv = alloc<i32>(MAX_GLYPHS) in gr
    let mut oxoff = alloc<i32>(MAX_GLYPHS) in gr
    let mut oyoff = alloc<i32>(MAX_GLYPHS) in gr
    let mut olvl = alloc<u8>(MAX_GLYPHS) in gr
    let mut obrk = alloc<u8>(MAX_GLYPHS) in gr
    let mut oflg = alloc<u8>(MAX_GLYPHS) in gr
    let mut sstats = alloc<u64>(4usize) in gr
    let mut numbuf = alloc<u8>(64usize) in gr

    // =========================================================================
    // PANEL 1 (Top-Left: x=36..1016, y=106..468): Shaped Glyph Boxes & Kern Arcs
    // =========================================================================
    draw_panel_frame(img, w, h, 36i64, 106i64, 980i64, 362i64, 37u32, 99u32, 235u32, "1. OPENTYPE GSUB/GPOS: ADVANCE BOXES, LIGATURES, KERNING ARCS & MKMK", 56u32, 189u32, 248u32)

    // Shape live string: "AVATAR ffi->Th P.To e^/" (with real combining U+0302 + U+0301 on e!)
    let mut tp: usize = copy_str_to_buf("AVATAR ffi->Th P.To e", txt, 0usize)
    tp = append_utf8_cp(txt, tp, 770u32) // U+0302 circumflex
    tp = append_utf8_cp(txt, tp, 769u32) // U+0301 acute
    let n1: usize = decode_utf8_strict(txt, 0usize, tp, cps, boffs, MAX_GLYPHS) as usize
    let _p1: i32 = resolve_bidi_uax9(cps, n1, ascii_bidi, orig_bc, work_bc, lvls, vis_ord, stk_l, stk_o, stk_i, brk_si, brk_sc)
    compute_line_breaks_uax14(cps, n1, ascii_lb, lb_cls, brk_in)
    let gn1: usize = shape_run_opentype(
      cps, boffs, lvls, brk_in, n1,
      adv, base_ax, base_ay, base_bx, base_by, mark_cls, mark_ax, mark_ay,
      kern_lcls, kern_rcls, kern_mat, gsub_rules, gsub_cnt,
      tmp_g, ogid, oclu, oadv, oxoff, oyoff, olvl, obrk, oflg, sstats
    ) as usize

    let p1_ligs: u64 = sstats[0usize]
    let p1_kerns: u64 = sstats[1usize]
    let p1_marks: u64 = sstats[2usize]
    let p1_mkmks: u64 = sstats[3usize]

    // Compute total width to scale neatly inside x=64..988 (924 px)
    let mut tot_adv1: i64 = 0i64
    for i in 0usize..gn1 { tot_adv1 = tot_adv1 + (oadv[i] as i64) }
    let scale_x: f64 = 900.0f64 / (tot_adv1 as f64)
    let base_y: i64 = 356i64
    let box_top: i64 = 248i64
    let box_h: i64 = base_y - box_top

    // Baseline & ascent guides
    fill_rect(img, w, h, 56i64, base_y, 940i64, 2i64, 34u32, 211u32, 238u32, 160u32)
    fill_rect(img, w, h, 56i64, box_top, 940i64, 1i64, 56u32, 189u32, 248u32, 70u32)
    draw_text(img, w, h, 56i64, 368i64, 1i64, "BASELINE (Y=0)  |  WIDTHS IN FONT UNITS (UPEM=1000)", 148u32, 163u32, 184u32)

    let mut gx_pos = alloc<f64>(64usize) in gr
    let mut pen_x: f64 = 66.0f64
    let mut lbl = alloc<u8>(16usize) in gr
    for i in 0usize..gn1 {
      gx_pos[i] = pen_x
      let g: u16 = ogid[i]
      let flg: u8 = oflg[i]
      let aw_px: i64 = ((oadv[i] as f64) * scale_x + 0.5f64) as i64
      if (flg & GFLAG_MARK) != 0u8 {
        // Draw mark anchor pin & stacked mark badge above previous base!
        let mx: i64 = (pen_x + (oxoff[i] as f64) * scale_x + 0.5f64) as i64
        let my: i64 = box_top - 16i64 - (if (flg & GFLAG_MKMK) != 0u8 { 32i64 } else { 0i64 })
        draw_line(img, w, h, mx as f64, (box_top + 4i64) as f64, mx as f64, (my + 8i64) as f64, 1i64, 34u32, 211u32, 238u32, 210u32)
        fill_rect(img, w, h, mx - 14i64, my - 10i64, 28i64, 20i64, 34u32, 211u32, 238u32, 190u32)
        stroke_rect(img, w, h, mx - 14i64, my - 10i64, 28i64, 20i64, 1i64, 240u32, 248u32, 255u32, 240u32)
        let ll: usize = glyph_label_buf(g, lbl)
        draw_text_buf(img, w, h, mx - 5i64, my - 6i64, 2i64, lbl, ll, 7u32, 9u32, 19u32)
        if (flg & GFLAG_MKMK) != 0u8 {
          draw_text(img, w, h, mx - 24i64, my - 24i64, 1i64, "MKMK +180", 34u32, 211u32, 238u32)
        }
      } else {
        let is_lig: bool = (flg & GFLAG_LIGATURE) != 0u8
        let is_sp: bool = g == GID_SPACE
        let bw: i64 = if aw_px > 4i64 { aw_px - 3i64 } else { 4i64 }
        let x0: i64 = (pen_x + 0.5f64) as i64
        if is_lig {
          fill_rect(img, w, h, x0, box_top, bw, box_h, 124u32, 58u32, 237u32, 130u32)
          stroke_rect(img, w, h, x0, box_top, bw, box_h, 2i64, 168u32, 85u32, 247u32, 255u32)
        } else if is_sp {
          fill_rect(img, w, h, x0, box_top + 48i64, bw, box_h - 48i64, 37u32, 99u32, 235u32, 45u32)
          stroke_rect(img, w, h, x0, box_top + 48i64, bw, box_h - 48i64, 1i64, 56u32, 189u32, 248u32, 120u32)
        } else {
          fill_rect(img, w, h, x0, box_top, bw, box_h, 37u32, 99u32, 235u32, 75u32)
          stroke_rect(img, w, h, x0, box_top, bw, box_h, 2i64, 56u32, 189u32, 248u32, 220u32)
        }
        let ll: usize = glyph_label_buf(g, lbl)
        if !is_sp {
          let sc: i64 = if ll >= 3usize { 2i64 } else { 3i64 }
          let tw: i64 = (ll as i64) * 6i64 * sc
          let tx: i64 = x0 + (bw - tw) / 2i64
          let ty: i64 = box_top + (box_h - 7i64 * sc) / 2i64
          if is_lig {
            draw_text_buf(img, w, h, tx, ty, sc, lbl, ll, 248u32, 240u32, 255u32)
            draw_text(img, w, h, x0 + 4i64, box_top + 6i64, 1i64, "LIG", 216u32, 180u32, 254u32)
          } else {
            draw_text_buf(img, w, h, tx, ty, sc, lbl, ll, 240u32, 248u32, 255u32)
          }
        }
        // Advance width label below box (staggered every other box vertically so zero overlap!)
        let nl: usize = write_i64_dec(numbuf, 0usize, oadv[i] as i64)
        let ay: i64 = if (i & 1usize) == 0usize { 386i64 } else { 400i64 }
        draw_text_buf(img, w, h, x0 + 2i64, ay, 1i64, numbuf, nl, 148u32, 197u32, 255u32)
        pen_x = pen_x + (oadv[i] as f64) * scale_x
      }
    }

    // Draw glowing GPOS kerning delta arcs above kerned pairs
    let mut kern_slot: usize = 0usize
    for i in 0usize..gn1 {
      if (oflg[i] & GFLAG_KERNED) != 0u8 && i + 1usize < gn1 {
        let gp: usize = (ogid[i] as usize) & 255usize
        let gn_nxt: usize = (ogid[i + 1usize] as usize) & 255usize
        let dx: i32 = kern_mat[((kern_lcls[gp] as usize) << 4usize) | (kern_rcls[gn_nxt] as usize)]
        let ax0: f64 = gx_pos[i] + ((oadv[i] as f64) * scale_x) * 0.55f64
        let ax1: f64 = gx_pos[i + 1usize] + ((oadv[i + 1usize] as f64) * scale_x) * 0.45f64
        let arch_h: f64 = if (kern_slot & 1usize) == 0usize { 50.0f64 } else { 96.0f64 }
        let cy: f64 = (box_top as f64) - arch_h
        draw_quad_arc(img, w, h, ax0, (box_top - 2i64) as f64, (ax0 + ax1) * 0.5f64, cy, ax1, (box_top - 2i64) as f64, 2i64, 34u32, 211u32, 238u32, 235u32)
        let nl: usize = write_i64_dec(numbuf, 0usize, dx as i64)
        let peak_y: i64 = ((box_top as f64) - arch_h * 0.5f64) as i64
        let lx: i64 = ((ax0 + ax1) * 0.5f64) as i64 - 11i64
        let ly: i64 = peak_y - 13i64
        fill_rect(img, w, h, lx - 3i64, ly - 2i64, (nl as i64) * 6i64 + 6i64, 11i64, 7u32, 9u32, 19u32, 225u32)
        draw_text_buf(img, w, h, lx, ly, 1i64, numbuf, nl, 34u32, 211u32, 238u32)
        kern_slot = kern_slot + 1usize
      }
    }

    // Panel 1 Legend
    fill_rect(img, w, h, 56i64, 434i64, 16i64, 12i64, 37u32, 99u32, 235u32, 200u32)
    draw_text(img, w, h, 78i64, 436i64, 1i64, "GLYPH ADVANCE", 226u32, 232u32, 240u32)
    fill_rect(img, w, h, 200i64, 434i64, 16i64, 12i64, 168u32, 85u32, 247u32, 230u32)
    draw_text(img, w, h, 222i64, 436i64, 1i64, "GSUB LIGATURE (ffi/->/Th)", 226u32, 232u32, 240u32)
    fill_rect(img, w, h, 420i64, 434i64, 16i64, 12i64, 34u32, 211u32, 238u32, 230u32)
    draw_text(img, w, h, 442i64, 436i64, 1i64, "GPOS KERN ARC & MARK/MKMK ANCHOR", 226u32, 232u32, 240u32)

    // =========================================================================
    // PANEL 2 (Top-Right: x=1036..1564, y=106..468): UAX #9 Bidi Levels & L2
    // =========================================================================
    draw_panel_frame(img, w, h, 1036i64, 106i64, 528i64, 362i64, 124u32, 58u32, 237u32, "2. UAX #9 BIDI RUNS & L2 REORDER", 168u32, 85u32, 247u32)

    // Build real mixed LTR + Hebrew RTL + embedded LTR digits + LTR tail
    // Logical tokens: P H [HEB1] [HEB2] 4 2 [HEB3] U I  (9 tokens -> clear L0/L1/L2 visualization!)
    let mut b_pos: usize = copy_str_to_buf("PH", txt, 0usize)
    b_pos = append_utf8_cp(txt, b_pos, 1513u32) // Shin
    b_pos = append_utf8_cp(txt, b_pos, 1500u32) // Lamed
    b_pos = b_pos + copy_str_to_buf("42", txt, b_pos)
    b_pos = append_utf8_cp(txt, b_pos, 1502u32) // Mem
    b_pos = b_pos + copy_str_to_buf("UI", txt, b_pos)
    let n2: usize = decode_utf8_strict(txt, 0usize, b_pos, cps, boffs, MAX_GLYPHS) as usize
    let _p2: i32 = resolve_bidi_uax9(cps, n2, ascii_bidi, orig_bc, work_bc, lvls, vis_ord, stk_l, stk_o, stk_i, brk_si, brk_sc)
    let mut max_bidi_l: u8 = 0u8
    for i in 0usize..n2 { if lvls[i] > max_bidi_l { max_bidi_l = lvls[i] } }

    draw_text(img, w, h, 1056i64, 152i64, 1i64, "LOGICAL MEMORY ORDER (INPUT CODEPOINTS + RESOLVED LEVEL):", 148u32, 163u32, 184u32)

    let cell_w: i64 = 50i64
    let cell_gap: i64 = 4i64
    let bx_start: i64 = 1058i64
    let log_y: i64 = 170i64
    let vis_y: i64 = 332i64

    // Compute inverse map log_to_vis
    let mut log_to_vis = alloc<usize>(32usize) in gr
    for vi in 0usize..n2 {
      let li: usize = vis_ord[vi] as usize
      if li < 32usize { log_to_vis[li] = vi }
    }

    // Draw L2 connector curves between logical and visual rows
    for li in 0usize..n2 {
      let vi: usize = log_to_vis[li]
      let x0: f64 = (bx_start + (li as i64) * (cell_w + cell_gap) + cell_w / 2i64) as f64
      let x1: f64 = (bx_start + (vi as i64) * (cell_w + cell_gap) + cell_w / 2i64) as f64
      let lv: u8 = lvls[li]
      let cr: u32 = if lv == 0u8 { 37u32 } else if lv == 1u8 { 168u32 } else { 34u32 }
      let cg: u32 = if lv == 0u8 { 99u32 } else if lv == 1u8 { 85u32 } else { 211u32 }
      let cb: u32 = if lv == 0u8 { 235u32 } else if lv == 1u8 { 247u32 } else { 238u32 }
      draw_quad_arc(img, w, h, x0, (log_y + 62i64) as f64, (x0 + x1) * 0.5f64, 278.0f64, x1, (vis_y - 4i64) as f64, 1i64, cr, cg, cb, 200u32)
    }

    // Draw Logical row & Visual row boxes
    for slot in 0usize..n2 {
      let lx: i64 = bx_start + (slot as i64) * (cell_w + cell_gap)
      draw_bidi_cell(img, w, h, lx, log_y, cell_w, cps[slot], lvls[slot], 125u32, 240u32)
      let orig_i: usize = vis_ord[slot] as usize
      draw_bidi_cell(img, w, h, lx, vis_y, cell_w, cps[orig_i], lvls[orig_i], 145u32, 255u32)
    }

    // Panel 2 Visual Row Caption (cleanly below visual boxes, zero line overlap!) + Legend
    draw_text(img, w, h, 1056i64, 404i64, 1i64, "VISUAL DISPLAY ORDER (AFTER UAX #9 L2 REVERSAL - RTL REVERSED, 42 PRESERVED)", 56u32, 189u32, 248u32)
    fill_rect(img, w, h, 1056i64, 434i64, 14i64, 12i64, 37u32, 99u32, 235u32, 220u32)
    draw_text(img, w, h, 1076i64, 436i64, 1i64, "L0 LTR", 226u32, 232u32, 240u32)
    fill_rect(img, w, h, 1146i64, 434i64, 14i64, 12i64, 168u32, 85u32, 247u32, 230u32)
    draw_text(img, w, h, 1166i64, 436i64, 1i64, "L1 RTL HEBREW", 226u32, 232u32, 240u32)
    fill_rect(img, w, h, 1296i64, 434i64, 14i64, 12i64, 34u32, 211u32, 238u32, 230u32)
    draw_text(img, w, h, 1316i64, 436i64, 1i64, "L2 LTR DIGITS IN RTL", 226u32, 232u32, 240u32)

    // =========================================================================
    // PANEL 3 & 4 (Bottom): Live Knuth-Plass DP vs Greedy First-Fit Comparison
    // =========================================================================
    let para_s: str = "Optimal typography balances line spacing across extraordinarily complex internationalization engines, avoiding sudden raggedness and awkward hyphen-driven rivers throughout editorial paragraphs."
    let p_len: usize = copy_str_to_buf(para_s, txt, 0usize)
    let n3: usize = decode_utf8_strict(txt, 0usize, p_len, cps, boffs, MAX_GLYPHS) as usize
    let _p3: i32 = resolve_bidi_uax9(cps, n3, ascii_bidi, orig_bc, work_bc, lvls, vis_ord, stk_l, stk_o, stk_i, brk_si, brk_sc)
    compute_line_breaks_uax14(cps, n3, ascii_lb, lb_cls, brk_in)
    let gn3: usize = shape_run_opentype(
      cps, boffs, lvls, brk_in, n3,
      adv, base_ax, base_ay, base_bx, base_by, mark_cls, mark_ax, mark_ay,
      kern_lcls, kern_rcls, kern_mat, gsub_rules, gsub_cnt,
      tmp_g, ogid, oclu, oadv, oxoff, oyoff, olvl, obrk, oflg, sstats
    ) as usize

    let mut bp_gidx = alloc<usize>(MAX_BREAKS) in gr
    let mut bp_w = alloc<i64>(MAX_BREAKS) in gr
    let mut bp_y = alloc<i64>(MAX_BREAKS) in gr
    let mut bp_z = alloc<i64>(MAX_BREAKS) in gr
    let mut bp_ew = alloc<i64>(MAX_BREAKS) in gr
    let mut bp_ey = alloc<i64>(MAX_BREAKS) in gr
    let mut bp_ez = alloc<i64>(MAX_BREAKS) in gr
    let mut bp_pen = alloc<i64>(MAX_BREAKS) in gr
    let mut bp_flg = alloc<u8>(MAX_BREAKS) in gr
    let mut bp_frc = alloc<u8>(MAX_BREAKS) in gr
    let mut dp_cost = alloc<i64>(MAX_BREAKS * 4usize) in gr
    let mut dp_prev = alloc<i32>(MAX_BREAKS * 4usize) in gr
    let mut dp_pfit = alloc<u8>(MAX_BREAKS * 4usize) in gr
    let mut dp_bad = alloc<i64>(MAX_BREAKS * 4usize) in gr
    let mut kp_ends = alloc<usize>(MAX_LINES) in gr
    let mut gr_ends = alloc<usize>(MAX_LINES) in gr
    let mut bstats = alloc<i64>(8usize) in gr

    let demo_w: i64 = 34i64
    let _brc: i32 = break_paragraph_kp_vs_greedy(
      ogid, oadv, obrk, gn3, demo_w,
      bp_gidx, bp_w, bp_y, bp_z, bp_ew, bp_ey, bp_ez, bp_pen, bp_flg, bp_frc,
      dp_cost, dp_prev, dp_pfit, dp_bad, kp_ends, gr_ends, bstats
    )

    let kp_lines: usize = bstats[0usize] as usize
    let kp_dem: i64 = bstats[1usize]
    let kp_bad: i64 = bstats[2usize]
    let kp_hy: i64 = bstats[3usize]
    let gr_lines: usize = bstats[4usize] as usize
    let gr_dem: i64 = bstats[5usize]
    let gr_bad: i64 = bstats[6usize]
    let gr_hy: i64 = bstats[7usize]
    let target_fu: i64 = demo_w * COL_FONT_UNITS

    // Panel 3 (Bottom-Left: x=36..876, y=488..868): Line Fill Silhouette Bars
    draw_panel_frame(img, w, h, 36i64, 488i64, 840i64, 380i64, 56u32, 189u32, 248u32, "3. LINE-FILL SILHOUETTES: GREEDY FIRST-FIT VS KNUTH-PLASS DP", 56u32, 189u32, 248u32)

    draw_text(img, w, h, 56i64, 536i64, 2i64, "GREEDY FIRST-FIT (RAGGED)", 168u32, 85u32, 247u32)
    draw_text(img, w, h, 476i64, 536i64, 2i64, "KNUTH-PLASS OPTIMAL DP", 34u32, 211u32, 238u32)

    let bar_max_w: i64 = 330i64
    // Right-margin target guides
    fill_rect(img, w, h, 56i64 + bar_max_w, 562i64, 2i64, 266i64, 168u32, 85u32, 247u32, 170u32)
    fill_rect(img, w, h, 476i64 + bar_max_w, 562i64, 2i64, 266i64, 34u32, 211u32, 238u32, 190u32)

    let gr_max_slack: i64 = draw_line_bars(
      img, w, h, numbuf, ogid, oadv, gr_ends, gr_lines,
      56i64, bar_max_w, target_fu,
      30u32, 27u32, 75u32, 124u32, 58u32, 237u32, 220u32,
      168u32, 85u32, 247u32, 216u32, 180u32, 254u32
    )
    let kp_max_slack: i64 = draw_line_bars(
      img, w, h, numbuf, ogid, oadv, kp_ends, kp_lines,
      476i64, bar_max_w, target_fu,
      15u32, 35u32, 66u32, 37u32, 99u32, 235u32, 230u32,
      34u32, 211u32, 238u32, 34u32, 211u32, 238u32
    )
    draw_text(img, w, h, 56i64, 842i64, 1i64, "MEASURE W=34 COLS (19040 FU)  |  VERTICAL GUIDE = 100% TARGET MARGIN", 148u32, 163u32, 184u32)

    // Panel 4 (Bottom-Right: x=896..1564, y=488..868): Raggedness & Telemetry Bars
    draw_panel_frame(img, w, h, 896i64, 488i64, 668i64, 380i64, 34u32, 211u32, 238u32, "4. RAGGEDNESS REDUCTION & LIVE ENGINE METRICS", 34u32, 211u32, 238u32)

    let cb_w: i64 = 470i64
    let cb_x: i64 = 918i64

    // Metric A: Total Demerits
    let dem_red: i64 = if gr_dem > 0i64 { ((gr_dem - kp_dem) * 100i64) / gr_dem } else { 0i64 }
    let mut mp: usize = copy_str_to_buf("TOTAL DEMERITS  (-", numbuf, 0usize)
    mp = mp + write_i64_dec(numbuf, mp, dem_red)
    mp = mp + copy_str_to_buf("% OPTIMAL REDUCTION)", numbuf, mp)
    draw_text_buf(img, w, h, cb_x, 540i64, 1i64, numbuf, mp, 226u32, 232u32, 240u32)
    let max_d: i64 = if gr_dem > 0i64 { gr_dem } else { 1i64 }
    let kp_dw: i64 = max_usize(8usize, ((kp_dem * cb_w) / max_d) as usize) as i64
    draw_metric_bar(img, w, h, numbuf, cb_x, 554i64, cb_w, gr_dem, kp_dem, cb_w, kp_dw, 124u32, 58u32, 237u32, 34u32, 211u32, 238u32)

    // Metric B: Total Badness
    let bad_red: i64 = if gr_bad > 0i64 { ((gr_bad - kp_bad) * 100i64) / gr_bad } else { 0i64 }
    mp = copy_str_to_buf("TOTAL BADNESS   (-", numbuf, 0usize)
    mp = mp + write_i64_dec(numbuf, mp, bad_red)
    mp = mp + copy_str_to_buf("% RAGGEDNESS DROP)", numbuf, mp)
    draw_text_buf(img, w, h, cb_x, 612i64, 1i64, numbuf, mp, 226u32, 232u32, 240u32)
    let max_b: i64 = if gr_bad > 0i64 { gr_bad } else { 1i64 }
    let kp_bw: i64 = max_usize(8usize, ((kp_bad * cb_w) / max_b) as usize) as i64
    draw_metric_bar(img, w, h, numbuf, cb_x, 626i64, cb_w, gr_bad, kp_bad, cb_w, kp_bw, 124u32, 58u32, 237u32, 56u32, 189u32, 248u32)

    // Metric C: Max Line Slack (Raggedness in Font Units)
    let max_sl: i64 = if gr_max_slack > kp_max_slack { gr_max_slack } else { kp_max_slack }
    let sl_den: i64 = if max_sl > 0i64 { max_sl } else { 1i64 }
    let gr_sw: i64 = max_usize(8usize, ((gr_max_slack * cb_w) / sl_den) as usize) as i64
    let kp_sw: i64 = max_usize(8usize, ((kp_max_slack * cb_w) / sl_den) as usize) as i64
    draw_text(img, w, h, cb_x, 684i64, 1i64, "PEAK LINE SLACK (FONT UNITS - LOWER = TIGHTER RIGHT EDGE)", 226u32, 232u32, 240u32)
    draw_metric_bar(img, w, h, numbuf, cb_x, 698i64, cb_w, gr_max_slack, kp_max_slack, gr_sw, kp_sw, 168u32, 85u32, 247u32, 56u32, 189u32, 248u32)

    // Bottom 4 Live Telemetry Cards
    let cy_card: i64 = 762i64
    for ci in 0usize..4usize {
      let cx_card: i64 = 918i64 + (ci as i64) * 158i64
      fill_rect(img, w, h, cx_card, cy_card, 148i64, 86i64, 17u32, 24u32, 52u32, 235u32)
      stroke_rect(img, w, h, cx_card, cy_card, 148i64, 86i64, 1i64, 56u32, 189u32, 248u32, 180u32)
      if ci == 0usize {
        draw_text(img, w, h, cx_card + 10i64, cy_card + 12i64, 1i64, "GSUB LIGATURES", 148u32, 163u32, 184u32)
        let nl: usize = write_u64_dec(numbuf, 0usize, p1_ligs)
        draw_text_buf(img, w, h, cx_card + 10i64, cy_card + 34i64, 3i64, numbuf, nl, 168u32, 85u32, 247u32)
        draw_text(img, w, h, cx_card + 10i64, cy_card + 68i64, 1i64, "ffi / -> / Th", 216u32, 180u32, 254u32)
      } else if ci == 1usize {
        draw_text(img, w, h, cx_card + 10i64, cy_card + 12i64, 1i64, "GPOS KERN PAIRS", 148u32, 163u32, 184u32)
        let nl: usize = write_u64_dec(numbuf, 0usize, p1_kerns)
        draw_text_buf(img, w, h, cx_card + 10i64, cy_card + 34i64, 3i64, numbuf, nl, 34u32, 211u32, 238u32)
        draw_text(img, w, h, cx_card + 10i64, cy_card + 68i64, 1i64, "AV / TA / P. / To", 125u32, 211u32, 252u32)
      } else if ci == 2usize {
        draw_text(img, w, h, cx_card + 10i64, cy_card + 12i64, 1i64, "MARKS / MKMK", 148u32, 163u32, 184u32)
        let mut nl: usize = write_u64_dec(numbuf, 0usize, p1_marks)
        nl = nl + copy_str_to_buf("/", numbuf, nl)
        nl = nl + write_u64_dec(numbuf, nl, p1_mkmks)
        draw_text_buf(img, w, h, cx_card + 10i64, cy_card + 34i64, 3i64, numbuf, nl, 56u32, 189u32, 248u32)
        draw_text(img, w, h, cx_card + 10i64, cy_card + 68i64, 1i64, "STACKED ANCHORS", 125u32, 211u32, 252u32)
      } else {
        draw_text(img, w, h, cx_card + 10i64, cy_card + 12i64, 1i64, "HYPHENS GR/KP", 148u32, 163u32, 184u32)
        let mut nl: usize = write_i64_dec(numbuf, 0usize, gr_hy)
        nl = nl + copy_str_to_buf("/", numbuf, nl)
        nl = nl + write_i64_dec(numbuf, nl, kp_hy)
        draw_text_buf(img, w, h, cx_card + 10i64, cy_card + 34i64, 3i64, numbuf, nl, 34u32, 211u32, 238u32)
        mp = copy_str_to_buf("BIDI MAX L", numbuf, 0usize)
        mp = mp + write_u64_dec(numbuf, mp, max_bidi_l as u64)
        draw_text_buf(img, w, h, cx_card + 10i64, cy_card + 68i64, 1i64, numbuf, mp, 216u32, 180u32, 254u32)
      }
    }

    // Encode RGBA8 DEFLATE PNG and write out
    let mut crc_tbl = alloc<u32>(256usize) in gr
    init_crc32_tbl(crc_tbl)
    let mut png_out = alloc<u8>(w * h * 4usize + 131072usize) in gr
    let plen: i64 = encode_png_rgba8(img, w, h, crc_tbl, png_out)
    if plen <= 0i64 {
      stderr_str("phase_shape: PNG encode failed\n")
      return 1i32
    }
    if write_file_all(path_z, png_out, plen as usize) != OK {
      stderr_str("phase_shape: failed to write PNG output\n")
      return 1i32
    }

    stdout_esc(color, "[36m")
    stdout_str("phase_shape render-png: OK")
    stdout_esc(color, "[0m")
    let mut ob = alloc<u8>(192usize) in gr
    let mut op: usize = 0usize
    op = op + copy_str_to_buf(" (1600x900 RGBA8, ", ob, op)
    op = op + write_i64_dec(ob, op, plen)
    op = op + copy_str_to_buf(" bytes, demerits=", ob, op)
    op = op + write_i64_dec(ob, op, gr_dem)
    op = op + copy_str_to_buf("->", ob, op)
    op = op + write_i64_dec(ob, op, kp_dem)
    op = op + copy_str_to_buf(")\n", ob, op)
    let _w: i64 = write_stdout_bytes(&ob[0usize..op])
    0i32
  }
}

// ============================================================================
// 9. Deterministic Multilingual Corpus Generator, 6-Mode Selftest & Bench
// ============================================================================

// Pure-ASCII deterministic UTF-8 paragraph generator (8 multilingual templates)
fn gen_bench_para(idx: usize, dst: &mut [u8]) -> usize {
  let tpl: usize = idx & 7usize
  let mut p: usize = 0usize
  if tpl == 0usize {
    p = p + copy_str_to_buf("AVATAR office workflow: efficient ffl->Th typography with P.A.V. kerning, first-class self-healing layout, and re", dst, p)
    p = append_utf8_cp(dst, p, 770u32)
    p = append_utf8_cp(dst, p, 769u32)
    p = p + copy_str_to_buf("sume", dst, p)
    p = append_utf8_cp(dst, p, 769u32)
    p = p + copy_str_to_buf(" metrics", dst, p)
  } else if tpl == 1usize {
    p = p + copy_str_to_buf("Phase UI ", dst, p)
    p = append_utf8_cp(dst, p, 8295u32) // RLI
    p = append_utf8_cp(dst, p, 1513u32); p = append_utf8_cp(dst, p, 1500u32); p = append_utf8_cp(dst, p, 1493u32); p = append_utf8_cp(dst, p, 1501u32) // Shalom
    p = p + copy_str_to_buf(" 2026 ", dst, p)
    p = append_utf8_cp(dst, p, 1506u32); p = append_utf8_cp(dst, p, 1493u32); p = append_utf8_cp(dst, p, 1500u32); p = append_utf8_cp(dst, p, 1501u32) // Olam
    p = append_utf8_cp(dst, p, 8297u32) // PDI
    p = p + copy_str_to_buf(" renders To-day's office-floor waffle->grid cleanly across AV displays", dst, p)
  } else if tpl == 2usize {
    p = p + copy_str_to_buf("Wave ", dst, p)
    p = append_utf8_cp(dst, p, 8295u32) // RLI
    p = append_utf8_cp(dst, p, 1587u32); p = append_utf8_cp(dst, p, 1604u32); p = append_utf8_cp(dst, p, 1575u32); p = append_utf8_cp(dst, p, 1605u32); p = append_utf8_cp(dst, p, 1614u32) // Salam + Fatha (Lam+Alef lig!)
    p = p + copy_str_to_buf(" ", dst, p)
    p = append_utf8_cp(dst, p, 1636u32); p = append_utf8_cp(dst, p, 1634u32) // Arabic-Indic 42
    p = append_utf8_cp(dst, p, 8297u32) // PDI
    p = p + copy_str_to_buf(" delivers AV-grade ffl shaping, P.V. kerning, and stable Th-roughput", dst, p)
  } else if tpl == 3usize {
    p = p + copy_str_to_buf("CJK", dst, p)
    p = append_utf8_cp(dst, p, 160u32) // NBSP
    p = append_utf8_cp(dst, p, 25991u32); p = append_utf8_cp(dst, p, 23383u32); p = append_utf8_cp(dst, p, 32068u32); p = append_utf8_cp(dst, p, 29256u32)
    p = append_utf8_cp(dst, p, 12300u32) // CJK open quote
    p = p + copy_str_to_buf("Phase", dst, p)
    p = append_utf8_cp(dst, p, 12301u32); p = append_utf8_cp(dst, p, 12290u32) // close quote + period
    p = p + copy_str_to_buf(" Efficient offline->buffer fl-ow with K.o. kerning and f) spacing", dst, p)
  } else if tpl == 4usize {
    p = p + copy_str_to_buf("Optimal typography balances line spacing across extraordinarily complex internationalization engines, avoiding sudden raggedness and awkward hyphen-driven rivers throughout editorial paragraphs", dst, p)
  } else if tpl == 5usize {
    p = p + copy_str_to_buf("Check (AV ", dst, p)
    p = append_utf8_cp(dst, p, 8296u32) // FSI
    p = append_utf8_cp(dst, p, 1488u32); p = append_utf8_cp(dst, p, 1489u32)
    p = p + copy_str_to_buf(" (123) ", dst, p)
    p = append_utf8_cp(dst, p, 1490u32); p = append_utf8_cp(dst, p, 1491u32)
    p = append_utf8_cp(dst, p, 8297u32) // PDI
    p = p + copy_str_to_buf(") and ", dst, p)
    p = append_utf8_cp(dst, p, 8238u32) // RLO
    p = p + copy_str_to_buf("abc", dst, p)
    p = append_utf8_cp(dst, p, 8236u32) // PDF
    p = p + copy_str_to_buf(" -> Th-roughput check", dst, p)
  } else if tpl == 6usize {
    p = p + copy_str_to_buf("Cafe", dst, p); p = append_utf8_cp(dst, p, 769u32)
    p = p + copy_str_to_buf(" nai", dst, p); p = append_utf8_cp(dst, p, 776u32)
    p = p + copy_str_to_buf("ve re", dst, p); p = append_utf8_cp(dst, p, 770u32); p = append_utf8_cp(dst, p, 769u32)
    p = p + copy_str_to_buf("sume", dst, p); p = append_utf8_cp(dst, p, 803u32); p = append_utf8_cp(dst, p, 769u32)
    p = p + copy_str_to_buf(": WAVE TOP-VALUE P.A.Y. F.L.T. official ffi/ffl kerning pairs", dst, p)
  } else {
    p = p + copy_str_to_buf("Figure", dst, p); p = append_utf8_cp(dst, p, 160u32)
    p = p + copy_str_to_buf("1", dst, p); p = append_utf8_cp(dst, p, 8211u32)
    p = p + copy_str_to_buf("8: Knuth", dst, p); p = append_utf8_cp(dst, p, 8211u32)
    p = p + copy_str_to_buf("Plass optimal dynamic programming minimizes total squared badness across wide", dst, p)
    p = append_utf8_cp(dst, p, 8203u32) // ZWSP
    p = p + copy_str_to_buf("running UI paragraphs", dst, p)
  }
  p = p + copy_str_to_buf(" #", dst, p)
  p = p + write_u64_dec(dst, p, idx as u64)
  p
}

// Pre-bake the 8 multilingual base templates (without " #<idx>" suffix) into flat 8x256 buffer
fn init_bench_templates(tpl_buf: &mut [u8], tpl_len: &mut [usize]) -> () {
  if tpl_buf.len() < 2048usize || tpl_len.len() < 8usize { return }
  region tr {
    let mut tmp = alloc<u8>(512usize) in tr
    for t in 0usize..8usize {
      let full: usize = gen_bench_para(t, tmp)
      // Strip trailing " #t" (3 bytes since t in 0..7)
      let base_n: usize = if full >= 3usize { full - 3usize } else { full }
      let off: usize = t * 256usize
      if base_n <= 256usize {
        for i in 0usize..base_n { tpl_buf[off + i] = tmp[i] }
        tpl_len[t] = base_n
      }
    }
  }
}

// Pure zero-allocation paragraph builder from pre-baked templates (safe inside `par for`!)
fn gen_bench_para_fast(idx: usize, tpl_buf: &[u8], tpl_len: &[usize], dst: &mut [u8], dtmp: &mut [u8]) -> usize {
  if tpl_buf.len() >= 2048usize && tpl_len.len() >= 8usize && dst.len() >= 512usize && dtmp.len() >= 24usize {
    let t: usize = idx & 7usize
    let off: usize = t * 256usize
    let bl: usize = tpl_len[t]
    let mut p: usize = 0usize
    if bl <= 256usize {
      for i in 0usize..bl { dst[i] = tpl_buf[off + i] }
      p = bl
    }
    dst[p] = 32u8; dst[p + 1usize] = 35u8
    p = p + 2usize
    let mut v: u64 = idx as u64
    if v == 0u64 {
      dst[p] = 48u8
      return p + 1usize
    }
    let mut dn: usize = 0usize
    while v > 0u64 && dn < 20usize {
      dtmp[dn] = (48u64 + (v % 10u64)) as u8
      v = v / 10u64
      dn = dn + 1usize
    }
    for i in 0usize..dn {
      dst[p + i] = dtmp[dn - 1usize - i]
    }
    return p + dn
  }
  0usize
}

// Run full pipeline on one paragraph and hash outputs into h
fn process_para_digest(
  txt: &[u8], len: usize, width_cols: i64,
  ascii_bidi: &[u8], ascii_lb: &[u8],
  adv: &[i32],
  base_ax: &[i32], base_ay: &[i32], base_bx: &[i32], base_by: &[i32],
  mark_cls: &[u8], mark_ax: &[i32], mark_ay: &[i32],
  kern_lcls: &[u8], kern_rcls: &[u8], kern_mat: &[i32],
  gsub_rules: &[u16], gsub_cnt: usize, def_gsub: bool,
  cps: &mut [u32], boffs: &mut [u32],
  orig_bc: &mut [u8], work_bc: &mut [u8], lvls: &mut [u8], vis_ord: &mut [u32],
  stk_l: &mut [u8], stk_o: &mut [u8], stk_i: &mut [u8],
  brk_si: &mut [u32], brk_sc: &mut [u32],
  lb_cls: &mut [u8], brk_in: &mut [u8],
  tmp_g: &mut [u16], ogid: &mut [u16], oclu: &mut [u32], oadv: &mut [i32],
  oxoff: &mut [i32], oyoff: &mut [i32], olvl: &mut [u8], obrk: &mut [u8], oflg: &mut [u8],
  sstats: &mut [u64],
  bp_gidx: &mut [usize], bp_w: &mut [i64], bp_y: &mut [i64], bp_z: &mut [i64],
  bp_ew: &mut [i64], bp_ey: &mut [i64], bp_ez: &mut [i64],
  bp_pen: &mut [i64], bp_flg: &mut [u8], bp_frc: &mut [u8],
  dp_cost: &mut [i64], dp_prev: &mut [i32], dp_pfit: &mut [u8], dp_bad: &mut [i64],
  kp_ends: &mut [usize], gr_ends: &mut [usize], bstats: &mut [i64],
  h_in: u64
) -> u64 {
  let cap_eff: usize = min_usize(MAX_GLYPHS, min_usize(cps.len(), boffs.len()))
  let n_cp: i64 = decode_utf8_strict(txt, 0usize, len, cps, boffs, cap_eff)
  if n_cp <= 0i64 { return h_in }
  let n: usize = n_cp as usize
  let plvl: i32 = resolve_bidi_uax9(cps, n, ascii_bidi, orig_bc, work_bc, lvls, vis_ord, stk_l, stk_o, stk_i, brk_si, brk_sc)
  if plvl < 0i32 { return h_in }
  compute_line_breaks_uax14(cps, n, ascii_lb, lb_cls, brk_in)
  let gn_i: i64 = shape_run_opentype_core(
    cps, boffs, lvls, brk_in, n,
    adv, base_ax, base_ay, base_bx, base_by, mark_cls, mark_ax, mark_ay,
    kern_lcls, kern_rcls, kern_mat, gsub_rules, gsub_cnt, def_gsub,
    tmp_g, ogid, oclu, oadv, oxoff, oyoff, olvl, obrk, oflg, sstats
  )
  if gn_i <= 0i64 { return h_in }
  let gn: usize = gn_i as usize
  let brc: i32 = break_paragraph_kp_vs_greedy(
    ogid, oadv, obrk, gn, width_cols,
    bp_gidx, bp_w, bp_y, bp_z, bp_ew, bp_ey, bp_ez, bp_pen, bp_flg, bp_frc,
    dp_cost, dp_prev, dp_pfit, dp_bad, kp_ends, gr_ends, bstats
  )
  if brc != OK { return h_in }

  let mut h: u64 = h_in
  let mut tot_adv: u64 = 0u64
  let mut glyph_mix: u64 = 0u64
  if gn <= ogid.len() && gn <= oadv.len() && gn <= oxoff.len() && gn <= oyoff.len() && gn <= olvl.len() {
    for k in 0usize..gn {
      tot_adv = tot_adv + (oadv[k] as u64)
      glyph_mix = wrapping_mul(glyph_mix ^ (wrapping_add(wrapping_add(wrapping_add(ogid[k] as u64, (oxoff[k] as u64) << 16u64), (oyoff[k] as u64) << 32u64), (olvl[k] as u64) << 48u64)), FNV_PRIME)
    }
  }
  let v0: u64 = if n > 0usize && n <= vis_ord.len() { (vis_ord[0usize] as u64) ^ ((vis_ord[n - 1usize] as u64) << 16u64) } else { 0u64 }
  h = fnv1a_u64(h, (gn as u64) ^ (tot_adv << 16u64) ^ ((plvl as u64) << 48u64))
  h = fnv1a_u64(h, glyph_mix ^ v0)
  if sstats.len() >= 4usize && bstats.len() >= 8usize {
    h = fnv1a_u64(h, sstats[0usize] ^ (sstats[1usize] << 16u64) ^ (sstats[2usize] << 32u64) ^ (sstats[3usize] << 48u64))
    h = fnv1a_u64(h, (bstats[0usize] as u64) ^ ((bstats[1usize] as u64) << 8u64) ^ ((bstats[5usize] as u64) << 36u64))
  }
  h
}

#tile(15)
fn bench_worker_par(
  n_paras: usize,
  tpl_buf: &[u8], tpl_len: &[usize],
  ascii_bidi: &[u8], ascii_lb: &[u8],
  adv: &[i32],
  base_ax: &[i32], base_ay: &[i32], base_bx: &[i32], base_by: &[i32],
  mark_cls: &[u8], mark_ax: &[i32], mark_ay: &[i32],
  kern_lcls: &[u8], kern_rcls: &[u8], kern_mat: &[i32],
  gsub_rules: &[u16], gsub_cnt: usize,
  blk_hash: &mut [u64], blk_kp_dem: &mut [u64], blk_gr_dem: &mut [u64], blk_glyphs: &mut [u64]
) -> () {
  let block: usize = (n_paras + PAR_BLOCKS - 1usize) / PAR_BLOCKS
  if PAR_BLOCKS <= blk_hash.len() && PAR_BLOCKS <= blk_kp_dem.len() && PAR_BLOCKS <= blk_gr_dem.len() && PAR_BLOCKS <= blk_glyphs.len() {
    par for bl in 0usize..PAR_BLOCKS {
      let s: usize = bl * block
      let e0: usize = s + block
      let e: usize = if e0 < n_paras { e0 } else { n_paras }
      let mut h: u64 = FNV_OFFSET
      let mut sum_kp: u64 = 0u64
      let mut sum_gr: u64 = 0u64
      let mut sum_gl: u64 = 0u64
      region wr {
        let mut txt = alloc<u8>(512usize) in wr
        let mut dtmp = alloc<u8>(24usize) in wr
        let mut cps = alloc<u32>(512usize) in wr
        let mut boffs = alloc<u32>(512usize) in wr
        let mut orig_bc = alloc<u8>(512usize) in wr
        let mut work_bc = alloc<u8>(512usize) in wr
        let mut lvls = alloc<u8>(512usize) in wr
        let mut vis_ord = alloc<u32>(512usize) in wr
        let mut stk_l = alloc<u8>(128usize) in wr
        let mut stk_o = alloc<u8>(128usize) in wr
        let mut stk_i = alloc<u8>(128usize) in wr
        let mut brk_si = alloc<u32>(64usize) in wr
        let mut brk_sc = alloc<u32>(64usize) in wr
        let mut lb_cls = alloc<u8>(512usize) in wr
        let mut brk_in = alloc<u8>(512usize) in wr
        let mut tmp_g = alloc<u16>(512usize) in wr
        let mut ogid = alloc<u16>(512usize) in wr
        let mut oclu = alloc<u32>(512usize) in wr
        let mut oadv = alloc<i32>(512usize) in wr
        let mut oxoff = alloc<i32>(512usize) in wr
        let mut oyoff = alloc<i32>(512usize) in wr
        let mut olvl = alloc<u8>(512usize) in wr
        let mut obrk = alloc<u8>(512usize) in wr
        let mut oflg = alloc<u8>(512usize) in wr
        let mut sstats = alloc<u64>(4usize) in wr
        let mut bp_gidx = alloc<usize>(MAX_BREAKS) in wr
        let mut bp_w = alloc<i64>(MAX_BREAKS) in wr
        let mut bp_y = alloc<i64>(MAX_BREAKS) in wr
        let mut bp_z = alloc<i64>(MAX_BREAKS) in wr
        let mut bp_ew = alloc<i64>(MAX_BREAKS) in wr
        let mut bp_ey = alloc<i64>(MAX_BREAKS) in wr
        let mut bp_ez = alloc<i64>(MAX_BREAKS) in wr
        let mut bp_pen = alloc<i64>(MAX_BREAKS) in wr
        let mut bp_flg = alloc<u8>(MAX_BREAKS) in wr
        let mut bp_frc = alloc<u8>(MAX_BREAKS) in wr
        let mut dp_cost = alloc<i64>(MAX_BREAKS * 4usize) in wr
        let mut dp_prev = alloc<i32>(MAX_BREAKS * 4usize) in wr
        let mut dp_pfit = alloc<u8>(MAX_BREAKS * 4usize) in wr
        let mut dp_bad = alloc<i64>(MAX_BREAKS * 4usize) in wr
        let mut kp_ends = alloc<usize>(MAX_LINES) in wr
        let mut gr_ends = alloc<usize>(MAX_LINES) in wr
        let mut bstats = alloc<i64>(8usize) in wr

        let def_gsub: bool = is_default_gsub_table(gsub_rules, gsub_cnt)
        for idx in s..e {
          let plen: usize = gen_bench_para_fast(idx, tpl_buf, tpl_len, txt, dtmp)
          let w_cols: i64 = 32i64 + (((idx % 5usize) as i64) * 4i64)
          h = process_para_digest(
            txt, plen, w_cols,
            ascii_bidi, ascii_lb,
            adv, base_ax, base_ay, base_bx, base_by, mark_cls, mark_ax, mark_ay,
            kern_lcls, kern_rcls, kern_mat, gsub_rules, gsub_cnt, def_gsub,
            cps, boffs, orig_bc, work_bc, lvls, vis_ord, stk_l, stk_o, stk_i, brk_si, brk_sc,
            lb_cls, brk_in, tmp_g, ogid, oclu, oadv, oxoff, oyoff, olvl, obrk, oflg, sstats,
            bp_gidx, bp_w, bp_y, bp_z, bp_ew, bp_ey, bp_ez, bp_pen, bp_flg, bp_frc,
            dp_cost, dp_prev, dp_pfit, dp_bad, kp_ends, gr_ends, bstats, h
          )
          sum_kp = sum_kp + (bstats[1usize] as u64)
          sum_gr = sum_gr + (bstats[5usize] as u64)
          let kn: usize = bstats[0usize] as usize
          if kn > 0usize && kn <= MAX_LINES {
            sum_gl = sum_gl + (kp_ends[kn - 1usize] as u64)
          }
        }
      }
      blk_hash[bl] = h
      blk_kp_dem[bl] = sum_kp
      blk_gr_dem[bl] = sum_gr
      blk_glyphs[bl] = sum_gl
    }
  }
}

fn run_bench(
  n_paras: usize, jobs: usize,
  ascii_bidi: &[u8], ascii_lb: &[u8],
  adv: &[i32],
  base_ax: &[i32], base_ay: &[i32], base_bx: &[i32], base_by: &[i32],
  mark_cls: &[u8], mark_ax: &[i32], mark_ay: &[i32],
  kern_lcls: &[u8], kern_rcls: &[u8], kern_mat: &[i32],
  gsub_rules: &[u16], gsub_cnt: usize,
  color: bool
) -> i32 {
  if n_paras == 0usize || n_paras > 2000000usize {
    stderr_str("phase_shape: --paras must be in 1..2000000\n")
    return 2i32
  }
  if jobs == 0usize || jobs > 64usize {
    stderr_str("phase_shape: --jobs must be in 1..64\n")
    return 2i32
  }
  region br {
    let mut tpl_buf = alloc<u8>(2048usize) in br
    let mut tpl_len = alloc<usize>(8usize) in br
    init_bench_templates(tpl_buf, tpl_len)
    let mut blk_hash = alloc<u64>(PAR_BLOCKS) in br
    let mut blk_kp_dem = alloc<u64>(PAR_BLOCKS) in br
    let mut blk_gr_dem = alloc<u64>(PAR_BLOCKS) in br
    let mut blk_glyphs = alloc<u64>(PAR_BLOCKS) in br

    let t0: u64 = now_ns()
    if jobs <= 1usize {
      let block: usize = (n_paras + PAR_BLOCKS - 1usize) / PAR_BLOCKS
      region wr {
        let mut txt = alloc<u8>(512usize) in wr
        let mut dtmp = alloc<u8>(24usize) in wr
        let mut cps = alloc<u32>(512usize) in wr
        let mut boffs = alloc<u32>(512usize) in wr
        let mut orig_bc = alloc<u8>(512usize) in wr
        let mut work_bc = alloc<u8>(512usize) in wr
        let mut lvls = alloc<u8>(512usize) in wr
        let mut vis_ord = alloc<u32>(512usize) in wr
        let mut stk_l = alloc<u8>(128usize) in wr
        let mut stk_o = alloc<u8>(128usize) in wr
        let mut stk_i = alloc<u8>(128usize) in wr
        let mut brk_si = alloc<u32>(64usize) in wr
        let mut brk_sc = alloc<u32>(64usize) in wr
        let mut lb_cls = alloc<u8>(512usize) in wr
        let mut brk_in = alloc<u8>(512usize) in wr
        let mut tmp_g = alloc<u16>(512usize) in wr
        let mut ogid = alloc<u16>(512usize) in wr
        let mut oclu = alloc<u32>(512usize) in wr
        let mut oadv = alloc<i32>(512usize) in wr
        let mut oxoff = alloc<i32>(512usize) in wr
        let mut oyoff = alloc<i32>(512usize) in wr
        let mut olvl = alloc<u8>(512usize) in wr
        let mut obrk = alloc<u8>(512usize) in wr
        let mut oflg = alloc<u8>(512usize) in wr
        let mut sstats = alloc<u64>(4usize) in wr
        let mut bp_gidx = alloc<usize>(MAX_BREAKS) in wr
        let mut bp_w = alloc<i64>(MAX_BREAKS) in wr
        let mut bp_y = alloc<i64>(MAX_BREAKS) in wr
        let mut bp_z = alloc<i64>(MAX_BREAKS) in wr
        let mut bp_ew = alloc<i64>(MAX_BREAKS) in wr
        let mut bp_ey = alloc<i64>(MAX_BREAKS) in wr
        let mut bp_ez = alloc<i64>(MAX_BREAKS) in wr
        let mut bp_pen = alloc<i64>(MAX_BREAKS) in wr
        let mut bp_flg = alloc<u8>(MAX_BREAKS) in wr
        let mut bp_frc = alloc<u8>(MAX_BREAKS) in wr
        let mut dp_cost = alloc<i64>(MAX_BREAKS * 4usize) in wr
        let mut dp_prev = alloc<i32>(MAX_BREAKS * 4usize) in wr
        let mut dp_pfit = alloc<u8>(MAX_BREAKS * 4usize) in wr
        let mut dp_bad = alloc<i64>(MAX_BREAKS * 4usize) in wr
        let mut kp_ends = alloc<usize>(MAX_LINES) in wr
        let mut gr_ends = alloc<usize>(MAX_LINES) in wr
        let mut bstats = alloc<i64>(8usize) in wr
        let def_gsub: bool = is_default_gsub_table(gsub_rules, gsub_cnt)
        for bl in 0usize..PAR_BLOCKS {
          let s: usize = bl * block
          let e0: usize = s + block
          let e: usize = if e0 < n_paras { e0 } else { n_paras }
          let mut h: u64 = FNV_OFFSET
          let mut sum_kp: u64 = 0u64
          let mut sum_gr: u64 = 0u64
          let mut sum_gl: u64 = 0u64
          for idx in s..e {
            let plen: usize = gen_bench_para_fast(idx, tpl_buf, tpl_len, txt, dtmp)
            let w_cols: i64 = 32i64 + (((idx % 5usize) as i64) * 4i64)
            h = process_para_digest(
              txt, plen, w_cols,
              ascii_bidi, ascii_lb,
              adv, base_ax, base_ay, base_bx, base_by, mark_cls, mark_ax, mark_ay,
              kern_lcls, kern_rcls, kern_mat, gsub_rules, gsub_cnt, def_gsub,
              cps, boffs, orig_bc, work_bc, lvls, vis_ord, stk_l, stk_o, stk_i, brk_si, brk_sc,
              lb_cls, brk_in, tmp_g, ogid, oclu, oadv, oxoff, oyoff, olvl, obrk, oflg, sstats,
              bp_gidx, bp_w, bp_y, bp_z, bp_ew, bp_ey, bp_ez, bp_pen, bp_flg, bp_frc,
              dp_cost, dp_prev, dp_pfit, dp_bad, kp_ends, gr_ends, bstats, h
            )
            sum_kp = sum_kp + (bstats[1usize] as u64)
            sum_gr = sum_gr + (bstats[5usize] as u64)
            let kn: usize = bstats[0usize] as usize
            if kn > 0usize && kn <= 512usize {
              sum_gl = sum_gl + (kp_ends[kn - 1usize] as u64)
            }
          }
          blk_hash[bl] = h
          blk_kp_dem[bl] = sum_kp
          blk_gr_dem[bl] = sum_gr
          blk_glyphs[bl] = sum_gl
        }
      }
    } else {
      bench_worker_par(
        n_paras, tpl_buf, tpl_len, ascii_bidi, ascii_lb,
        adv, base_ax, base_ay, base_bx, base_by, mark_cls, mark_ax, mark_ay,
        kern_lcls, kern_rcls, kern_mat, gsub_rules, gsub_cnt,
        blk_hash, blk_kp_dem, blk_gr_dem, blk_glyphs
      )
    }
    let t1: u64 = now_ns()

    let mut digest: u64 = FNV_OFFSET
    let mut tot_kp: u64 = 0u64
    let mut tot_gr: u64 = 0u64
    let mut tot_gl: u64 = 0u64
    for bl in 0usize..PAR_BLOCKS {
      digest = fnv1a_u64(digest, blk_hash[bl])
      tot_kp = tot_kp + blk_kp_dem[bl]
      tot_gr = tot_gr + blk_gr_dem[bl]
      tot_gl = tot_gl + blk_glyphs[bl]
    }
    let inner_ms: f64 = ((t1 - t0) as f64) * 1.0e-6f64
    let red_pct: f64 = if tot_gr > 0u64 { (((tot_gr - tot_kp) as f64) * 100.0f64) / (tot_gr as f64) } else { 0.0f64 }

    stdout_esc(color, "[36m")
    stdout_str("phase_shape bench: ")
    stdout_esc(color, "[0m")
    let mut ob = alloc<u8>(320usize) in br
    let mut op: usize = 0usize
    op = op + copy_str_to_buf("paras=", ob, op)
    op = op + write_u64_dec(ob, op, n_paras as u64)
    op = op + copy_str_to_buf(" jobs=", ob, op)
    op = op + write_u64_dec(ob, op, jobs as u64)
    op = op + copy_str_to_buf(" glyphs=", ob, op)
    op = op + write_u64_dec(ob, op, tot_gl)
    op = op + copy_str_to_buf(" inner_ms=", ob, op)
    op = op + write_f64_fixed2(ob, op, inner_ms)
    op = op + copy_str_to_buf(" kp_dem_red=", ob, op)
    op = op + write_f64_fixed2(ob, op, red_pct)
    op = op + copy_str_to_buf("% digest=", ob, op)
    op = op + write_u64_hex16(ob, op, digest)
    op = op + copy_str_to_buf("\n", ob, op)
    let _w: i64 = write_stdout_bytes(&ob[0usize..op])
    0i32
  }
}

fn run_selftest(
  ascii_bidi: &[u8], ascii_lb: &[u8],
  adv: &[i32],
  base_ax: &[i32], base_ay: &[i32], base_bx: &[i32], base_by: &[i32],
  mark_cls: &[u8], mark_ax: &[i32], mark_ay: &[i32],
  kern_lcls: &[u8], kern_rcls: &[u8], kern_mat: &[i32],
  gsub_rules: &[u16], gsub_cnt: usize,
  color: bool
) -> i32 {
  region sr {
    let mut digest: u64 = FNV_OFFSET
    let mut buf = alloc<u8>(1024usize) in sr
    let mut cps = alloc<u32>(MAX_GLYPHS) in sr
    let mut boffs = alloc<u32>(MAX_GLYPHS) in sr
    let mut orig_bc = alloc<u8>(MAX_GLYPHS) in sr
    let mut work_bc = alloc<u8>(MAX_GLYPHS) in sr
    let mut lvls = alloc<u8>(MAX_GLYPHS) in sr
    let mut vis_ord = alloc<u32>(MAX_GLYPHS) in sr
    let mut stk_l = alloc<u8>(128usize) in sr
    let mut stk_o = alloc<u8>(128usize) in sr
    let mut stk_i = alloc<u8>(128usize) in sr
    let mut brk_si = alloc<u32>(64usize) in sr
    let mut brk_sc = alloc<u32>(64usize) in sr
    let mut lb_cls = alloc<u8>(MAX_GLYPHS) in sr
    let mut brk_in = alloc<u8>(MAX_GLYPHS) in sr
    let mut tmp_g = alloc<u16>(MAX_GLYPHS) in sr
    let mut ogid = alloc<u16>(MAX_GLYPHS) in sr
    let mut oclu = alloc<u32>(MAX_GLYPHS) in sr
    let mut oadv = alloc<i32>(MAX_GLYPHS) in sr
    let mut oxoff = alloc<i32>(MAX_GLYPHS) in sr
    let mut oyoff = alloc<i32>(MAX_GLYPHS) in sr
    let mut olvl = alloc<u8>(MAX_GLYPHS) in sr
    let mut obrk = alloc<u8>(MAX_GLYPHS) in sr
    let mut oflg = alloc<u8>(MAX_GLYPHS) in sr
    let mut sstats = alloc<u64>(4usize) in sr
    let mut bp_gidx = alloc<usize>(MAX_BREAKS) in sr
    let mut bp_w = alloc<i64>(MAX_BREAKS) in sr
    let mut bp_y = alloc<i64>(MAX_BREAKS) in sr
    let mut bp_z = alloc<i64>(MAX_BREAKS) in sr
    let mut bp_ew = alloc<i64>(MAX_BREAKS) in sr
    let mut bp_ey = alloc<i64>(MAX_BREAKS) in sr
    let mut bp_ez = alloc<i64>(MAX_BREAKS) in sr
    let mut bp_pen = alloc<i64>(MAX_BREAKS) in sr
    let mut bp_flg = alloc<u8>(MAX_BREAKS) in sr
    let mut bp_frc = alloc<u8>(MAX_BREAKS) in sr
    let mut dp_cost = alloc<i64>(MAX_BREAKS * 4usize) in sr
    let mut dp_prev = alloc<i32>(MAX_BREAKS * 4usize) in sr
    let mut dp_pfit = alloc<u8>(MAX_BREAKS * 4usize) in sr
    let mut dp_bad = alloc<i64>(MAX_BREAKS * 4usize) in sr
    let mut kp_ends = alloc<usize>(MAX_LINES) in sr
    let mut gr_ends = alloc<usize>(MAX_LINES) in sr
    let mut bstats = alloc<i64>(8usize) in sr

    // ---- Mode 1: Strict UTF-8 Decoder (valid 1/2/3/4-byte + fail-closed negatives) ----
    let mut p: usize = 0usize
    p = append_utf8_cp(buf, p, 65u32)      // 1-byte 'A'
    p = append_utf8_cp(buf, p, 233u32)     // 2-byte e-acute
    p = append_utf8_cp(buf, p, 1513u32)    // 2-byte Hebrew Shin
    p = append_utf8_cp(buf, p, 25991u32)   // 3-byte CJK
    p = append_utf8_cp(buf, p, 128640u32)  // 4-byte Rocket U+1F680
    let dn1: i64 = decode_utf8_strict(buf, 0usize, p, cps, boffs, MAX_GLYPHS)
    if dn1 != 5i64 || cps[0usize] != 65u32 || cps[1usize] != 233u32 || cps[2usize] != 1513u32 || cps[3usize] != 25991u32 || cps[4usize] != 128640u32 {
      stderr_str("selftest fail: Mode 1 valid UTF-8 decode\n"); return 1i32
    }
    for i in 0usize..5usize { digest = fnv1a_u64(digest, cps[i] as u64) }
    // Negative 1: Overlong 2-byte (0xC0 0xAF)
    buf[0usize] = 192u8; buf[1usize] = 175u8
    if decode_utf8_strict(buf, 0usize, 2usize, cps, boffs, MAX_GLYPHS) != (ERR_UTF8 as i64) { stderr_str("selftest fail: overlong2 accepted\n"); return 1i32 }
    // Negative 2: Overlong 3-byte (0xE0 0x80 0xAF)
    buf[0usize] = 224u8; buf[1usize] = 128u8; buf[2usize] = 175u8
    if decode_utf8_strict(buf, 0usize, 3usize, cps, boffs, MAX_GLYPHS) != (ERR_UTF8 as i64) { stderr_str("selftest fail: overlong3 accepted\n"); return 1i32 }
    // Negative 3: UTF-16 Surrogate U+D800 (0xED 0xA0 0x80)
    buf[0usize] = 237u8; buf[1usize] = 160u8; buf[2usize] = 128u8
    if decode_utf8_strict(buf, 0usize, 3usize, cps, boffs, MAX_GLYPHS) != (ERR_UTF8 as i64) { stderr_str("selftest fail: surrogate accepted\n"); return 1i32 }
    // Negative 4: > U+10FFFF (0xF4 0x90 0x80 0x80)
    buf[0usize] = 244u8; buf[1usize] = 144u8; buf[2usize] = 128u8; buf[3usize] = 128u8
    if decode_utf8_strict(buf, 0usize, 4usize, cps, boffs, MAX_GLYPHS) != (ERR_UTF8 as i64) { stderr_str("selftest fail: >10FFFF accepted\n"); return 1i32 }
    // Negative 5: Truncated 3-byte sequence (0xE2 0x82)
    buf[0usize] = 226u8; buf[1usize] = 130u8
    if decode_utf8_strict(buf, 0usize, 2usize, cps, boffs, MAX_GLYPHS) != (ERR_UTF8 as i64) { stderr_str("selftest fail: truncated UTF-8 accepted\n"); return 1i32 }
    // Negative 6: Embedded NUL byte
    buf[0usize] = 65u8; buf[1usize] = 0u8; buf[2usize] = 66u8
    if decode_utf8_strict(buf, 0usize, 3usize, cps, boffs, MAX_GLYPHS) != (ERR_NUL_BYTE as i64) { stderr_str("selftest fail: NUL accepted\n"); return 1i32 }

    // ---- Mode 2: UAX #9 Bidi (Explicit RLO/PDF, RLI/FSI/PDI, Weak/Neutral, L2 + Depth Bomb) ----
    // Mixed LTR + Hebrew RTL + digits "ab" + Alef Bet "12" Gimel + "cd" -> visual order reverses RTL run while keeping "12" LTR!
    cps[0usize] = 97u32; cps[1usize] = 98u32
    cps[2usize] = 1488u32; cps[3usize] = 1489u32
    cps[4usize] = 49u32; cps[5usize] = 50u32
    cps[6usize] = 1490u32
    cps[7usize] = 99u32; cps[8usize] = 100u32
    let pl2: i32 = resolve_bidi_uax9(cps, 9usize, ascii_bidi, orig_bc, work_bc, lvls, vis_ord, stk_l, stk_o, stk_i, brk_si, brk_sc)
    if pl2 != 0i32 { stderr_str("selftest fail: Mode 2 para level != 0\n"); return 1i32 }
    // Expected levels: [0,0, 1,1, 2,2, 1, 0,0]
    // Expected visual order: [0,1, 6, 4,5, 3,2, 7,8]
    if lvls[2usize] != 1u8 || lvls[4usize] != 2u8 || lvls[6usize] != 1u8 { stderr_str("selftest fail: Mode 2 levels mismatch\n"); return 1i32 }
    if vis_ord[2usize] != 6u32 || vis_ord[3usize] != 4u32 || vis_ord[4usize] != 5u32 || vis_ord[5usize] != 3u32 || vis_ord[6usize] != 2u32 {
      stderr_str("selftest fail: Mode 2 L2 reorder mismatch\n"); return 1i32
    }
    for i in 0usize..9usize { digest = fnv1a_u64(digest, (vis_ord[i] as u64) ^ ((lvls[i] as u64) << 16u64)) }
    // Explicit RLO "abc" PDF reverses abc -> cba
    cps[0usize] = 8238u32; cps[1usize] = 97u32; cps[2usize] = 98u32; cps[3usize] = 99u32; cps[4usize] = 8236u32
    let pl2b: i32 = resolve_bidi_uax9(cps, 5usize, ascii_bidi, orig_bc, work_bc, lvls, vis_ord, stk_l, stk_o, stk_i, brk_si, brk_sc)
    if pl2b != 0i32 || lvls[1usize] != 1u8 || vis_ord[1usize] != 3u32 || vis_ord[3usize] != 1u32 {
      stderr_str("selftest fail: Mode 2 RLO override failed\n"); return 1i32
    }
    // Depth bomb (> 125 nested RLE) MUST fail closed with ERR_BIDI_DEPTH!
    for i in 0usize..130usize { cps[i] = 8235u32 }
    if resolve_bidi_uax9(cps, 130usize, ascii_bidi, orig_bc, work_bc, lvls, vis_ord, stk_l, stk_o, stk_i, brk_si, brk_sc) != ERR_BIDI_DEPTH {
      stderr_str("selftest fail: Mode 2 bidi depth bomb not rejected\n"); return 1i32
    }

    // ---- Mode 3: UAX #14 Line Breaking (Mandatory, SP, Hyphen, CJK ID, NBSP GL, Punctuation) ----
    // "a-b" + NBSP + "c! " + CJK1 + CJK2 + "\n"
    p = copy_str_to_buf("a-b", buf, 0usize)
    p = append_utf8_cp(buf, p, 160u32)   // NBSP (idx 3)
    p = p + copy_str_to_buf("c! ", buf, p) // c(4) !(5) SP(6)
    p = append_utf8_cp(buf, p, 25991u32) // ID(7)
    p = append_utf8_cp(buf, p, 23383u32) // ID(8)
    p = append_utf8_cp(buf, p, 10u32)    // LF(9)
    let dn3: usize = decode_utf8_strict(buf, 0usize, p, cps, boffs, MAX_GLYPHS) as usize
    compute_line_breaks_uax14(cps, dn3, ascii_lb, lb_cls, brk_in)
    // Check: after '-' (idx 1) = BRK_HYPHEN; before/after NBSP (idx 2, 3) = BRK_NO; before '!' (idx 4) = BRK_NO; after SP (idx 6) = BRK_ALLOW; between ID/ID (idx 7) = BRK_ALLOW; LF (idx 9) = BRK_MUST
    if brk_in[1usize] != BRK_HYPHEN || brk_in[2usize] != BRK_NO || brk_in[3usize] != BRK_NO || brk_in[4usize] != BRK_NO || brk_in[6usize] != BRK_ALLOW || brk_in[7usize] != BRK_ALLOW || brk_in[9usize] != BRK_MUST {
      stderr_str("selftest fail: Mode 3 UAX #14 rules mismatch\n"); return 1i32
    }
    for i in 0usize..dn3 { digest = fnv1a_u64(digest, brk_in[i] as u64) }

    // ---- Mode 4: OpenType GSUB/GPOS (Ligatures, ClassDef Kerning, mark/mkmk + Bad Table Guard) ----
    p = copy_str_to_buf("AV ffi ffl fi->Th P.e", buf, 0usize)
    p = append_utf8_cp(buf, p, 770u32) // circumflex (mark)
    p = append_utf8_cp(buf, p, 769u32) // acute (mkmk!)
    p = p + copy_str_to_buf(" ", buf, p)
    p = append_utf8_cp(buf, p, 1604u32) // Arabic Lam
    p = append_utf8_cp(buf, p, 1575u32) // Arabic Alef -> LAM_ALEF ligature!
    let dn4: usize = decode_utf8_strict(buf, 0usize, p, cps, boffs, MAX_GLYPHS) as usize
    let _pl4: i32 = resolve_bidi_uax9(cps, dn4, ascii_bidi, orig_bc, work_bc, lvls, vis_ord, stk_l, stk_o, stk_i, brk_si, brk_sc)
    compute_line_breaks_uax14(cps, dn4, ascii_lb, lb_cls, brk_in)
    let gn4: i64 = shape_run_opentype(
      cps, boffs, lvls, brk_in, dn4,
      adv, base_ax, base_ay, base_bx, base_by, mark_cls, mark_ax, mark_ay,
      kern_lcls, kern_rcls, kern_mat, gsub_rules, gsub_cnt,
      tmp_g, ogid, oclu, oadv, oxoff, oyoff, olvl, obrk, oflg, sstats
    )
    // Expect 6 ligatures (ffi, ffl, fi, ->, Th, Lam+Alef), >=2 kerns (AV, P.), 2 marks, 1 mkmk!
    if gn4 <= 0i64 || sstats[0usize] != 6u64 || sstats[1usize] < 2u64 || sstats[2usize] != 2u64 || sstats[3usize] != 1u64 {
      stderr_str("selftest fail: Mode 4 GSUB/GPOS counts mismatch\n"); return 1i32
    }
    // Verify AV kern applied: adv('A') = 700 - 85 = 615
    if oadv[0usize] != 615i32 { stderr_str("selftest fail: Mode 4 AV kerning != 615\n"); return 1i32 }
    // Verify mkmk stacked higher than mark
    let mut found_mkmk: bool = false
    for i in 1usize..(gn4 as usize) {
      if (oflg[i] & GFLAG_MKMK) != 0u8 && oyoff[i] > oyoff[i - 1usize] { found_mkmk = true }
      digest = fnv1a_u64(digest, (ogid[i] as u64) ^ ((oadv[i] as u64) << 16u64) ^ ((oyoff[i] as u64) << 32u64))
    }
    if !found_mkmk { stderr_str("selftest fail: Mode 4 mkmk stack offset failed\n"); return 1i32 }
    // Malformed GSUB/GPOS table negative control
    let mut bad_mat = alloc<i32>(256usize) in sr
    for k in 0usize..256usize { bad_mat[k] = kern_mat[k] }
    bad_mat[18usize] = 9999i32 // exceeds |dx| <= 2000
    if validate_font_tables(adv, kern_lcls, kern_rcls, bad_mat, gsub_rules, gsub_cnt) != ERR_BAD_FONT_TABLE {
      stderr_str("selftest fail: Mode 4 bad GPOS table accepted\n"); return 1i32
    }

    // ---- Mode 5: Knuth-Plass Optimal DP vs Greedy First-Fit + Bad Width Guard ----
    let kp_s: str = "Optimal typography balances line spacing across extraordinarily complex internationalization engines, avoiding sudden raggedness and awkward hyphen-driven rivers throughout editorial paragraphs."
    let kp_len: usize = copy_str_to_buf(kp_s, buf, 0usize)
    let dn5: usize = decode_utf8_strict(buf, 0usize, kp_len, cps, boffs, MAX_GLYPHS) as usize
    let _pl5: i32 = resolve_bidi_uax9(cps, dn5, ascii_bidi, orig_bc, work_bc, lvls, vis_ord, stk_l, stk_o, stk_i, brk_si, brk_sc)
    compute_line_breaks_uax14(cps, dn5, ascii_lb, lb_cls, brk_in)
    let gn5: usize = shape_run_opentype(
      cps, boffs, lvls, brk_in, dn5,
      adv, base_ax, base_ay, base_bx, base_by, mark_cls, mark_ax, mark_ay,
      kern_lcls, kern_rcls, kern_mat, gsub_rules, gsub_cnt,
      tmp_g, ogid, oclu, oadv, oxoff, oyoff, olvl, obrk, oflg, sstats
    ) as usize
    if break_paragraph_kp_vs_greedy(
      ogid, oadv, obrk, gn5, 34i64,
      bp_gidx, bp_w, bp_y, bp_z, bp_ew, bp_ey, bp_ez, bp_pen, bp_flg, bp_frc,
      dp_cost, dp_prev, dp_pfit, dp_bad, kp_ends, gr_ends, bstats
    ) != OK {
      stderr_str("selftest fail: Mode 5 Knuth-Plass failed\n"); return 1i32
    }
    // Knuth-Plass MUST strictly beat Greedy demerits and badness on this showcase paragraph!
    if bstats[1usize] >= bstats[5usize] || bstats[2usize] >= bstats[6usize] {
      stderr_str("selftest fail: Mode 5 KP did not beat Greedy\n"); return 1i32
    }
    let kp_demo_dem: i64 = bstats[1usize]
    let gr_demo_dem: i64 = bstats[5usize]
    digest = fnv1a_u64(digest, (bstats[0usize] as u64) ^ ((bstats[1usize] as u64) << 8u64) ^ ((bstats[5usize] as u64) << 36u64))
    // Bad measure width <= 0 MUST fail closed
    if break_paragraph_kp_vs_greedy(
      ogid, oadv, obrk, gn5, 0i64,
      bp_gidx, bp_w, bp_y, bp_z, bp_ew, bp_ey, bp_ez, bp_pen, bp_flg, bp_frc,
      dp_cost, dp_prev, dp_pfit, dp_bad, kp_ends, gr_ends, bstats
    ) != ERR_BAD_WIDTH {
      stderr_str("selftest fail: Mode 5 width=0 accepted\n"); return 1i32
    }

    // ---- Mode 6: End-to-End 8-Template Multilingual Pipeline + KP <= Greedy Invariant ----
    for idx in 0usize..16usize {
      let plen: usize = gen_bench_para(idx, buf)
      let w_cols: i64 = 32i64 + (((idx % 5usize) as i64) * 4i64)
      digest = process_para_digest(
        buf, plen, w_cols,
        ascii_bidi, ascii_lb,
        adv, base_ax, base_ay, base_bx, base_by, mark_cls, mark_ax, mark_ay,
        kern_lcls, kern_rcls, kern_mat, gsub_rules, gsub_cnt, is_default_gsub_table(gsub_rules, gsub_cnt),
        cps, boffs, orig_bc, work_bc, lvls, vis_ord, stk_l, stk_o, stk_i, brk_si, brk_sc,
        lb_cls, brk_in, tmp_g, ogid, oclu, oadv, oxoff, oyoff, olvl, obrk, oflg, sstats,
        bp_gidx, bp_w, bp_y, bp_z, bp_ew, bp_ey, bp_ez, bp_pen, bp_flg, bp_frc,
        dp_cost, dp_prev, dp_pfit, dp_bad, kp_ends, gr_ends, bstats, digest
      )
      if bstats[1usize] > bstats[5usize] {
        stderr_str("selftest fail: Mode 6 KP demerits > Greedy demerits\n"); return 1i32
      }
    }

    stdout_esc(color, "[32m")
    stdout_str("phase_shape selftest: 6/6 PASS")
    stdout_esc(color, "[0m")
    let mut ob = alloc<u8>(192usize) in sr
    let mut op: usize = 0usize
    op = op + copy_str_to_buf(" (kp_dem=", ob, op)
    op = op + write_i64_dec(ob, op, kp_demo_dem)
    op = op + copy_str_to_buf(" vs greedy=", ob, op)
    op = op + write_i64_dec(ob, op, gr_demo_dem)
    op = op + copy_str_to_buf(", digest=", ob, op)
    op = op + write_u64_hex16(ob, op, digest)
    op = op + copy_str_to_buf(")\n", ob, op)
    let _w: i64 = write_stdout_bytes(&ob[0usize..op])
    0i32
  }
}

// ============================================================================
// 10. CLI Subcommands (`shape`, `wrap`) & Fail-Closed Main Entrypoint
// ============================================================================

fn run_file_mode(
  path_z: &[u8], do_wrap: bool, width_cols: i64,
  ascii_bidi: &[u8], ascii_lb: &[u8],
  adv: &[i32],
  base_ax: &[i32], base_ay: &[i32], base_bx: &[i32], base_by: &[i32],
  mark_cls: &[u8], mark_ax: &[i32], mark_ay: &[i32],
  kern_lcls: &[u8], kern_rcls: &[u8], kern_mat: &[i32],
  gsub_rules: &[u16], gsub_cnt: usize,
  color: bool
) -> i32 {
  if do_wrap && (width_cols <= 0i64 || width_cols > 10000i64) {
    stderr_str("phase_shape: --width must be in 1..10000\n")
    return 1i32
  }
  region fr {
    let mut fbuf = alloc<u8>(MAX_FILE_BYTES) in fr
    let mut flen = alloc<usize>(1usize) in fr
    let frc: i32 = read_file_strict(path_z, fbuf, flen)
    if frc != OK {
      stderr_str("phase_shape: failed to read input file (")
      stderr_str(err_name(frc))
      stderr_str(")\n")
      return 1i32
    }
    let fl: usize = flen[0usize]
    if fl == 0usize {
      stderr_str("phase_shape: empty input file\n")
      return 1i32
    }

    let mut cps = alloc<u32>(MAX_GLYPHS) in fr
    let mut boffs = alloc<u32>(MAX_GLYPHS) in fr
    let mut orig_bc = alloc<u8>(MAX_GLYPHS) in fr
    let mut work_bc = alloc<u8>(MAX_GLYPHS) in fr
    let mut lvls = alloc<u8>(MAX_GLYPHS) in fr
    let mut vis_ord = alloc<u32>(MAX_GLYPHS) in fr
    let mut stk_l = alloc<u8>(128usize) in fr
    let mut stk_o = alloc<u8>(128usize) in fr
    let mut stk_i = alloc<u8>(128usize) in fr
    let mut brk_si = alloc<u32>(64usize) in fr
    let mut brk_sc = alloc<u32>(64usize) in fr
    let mut lb_cls = alloc<u8>(MAX_GLYPHS) in fr
    let mut brk_in = alloc<u8>(MAX_GLYPHS) in fr
    let mut tmp_g = alloc<u16>(MAX_GLYPHS) in fr
    let mut ogid = alloc<u16>(MAX_GLYPHS) in fr
    let mut oclu = alloc<u32>(MAX_GLYPHS) in fr
    let mut oadv = alloc<i32>(MAX_GLYPHS) in fr
    let mut oxoff = alloc<i32>(MAX_GLYPHS) in fr
    let mut oyoff = alloc<i32>(MAX_GLYPHS) in fr
    let mut olvl = alloc<u8>(MAX_GLYPHS) in fr
    let mut obrk = alloc<u8>(MAX_GLYPHS) in fr
    let mut oflg = alloc<u8>(MAX_GLYPHS) in fr
    let mut sstats = alloc<u64>(4usize) in fr
    let mut bp_gidx = alloc<usize>(MAX_BREAKS) in fr
    let mut bp_w = alloc<i64>(MAX_BREAKS) in fr
    let mut bp_y = alloc<i64>(MAX_BREAKS) in fr
    let mut bp_z = alloc<i64>(MAX_BREAKS) in fr
    let mut bp_ew = alloc<i64>(MAX_BREAKS) in fr
    let mut bp_ey = alloc<i64>(MAX_BREAKS) in fr
    let mut bp_ez = alloc<i64>(MAX_BREAKS) in fr
    let mut bp_pen = alloc<i64>(MAX_BREAKS) in fr
    let mut bp_flg = alloc<u8>(MAX_BREAKS) in fr
    let mut bp_frc = alloc<u8>(MAX_BREAKS) in fr
    let mut dp_cost = alloc<i64>(MAX_BREAKS * 4usize) in fr
    let mut dp_prev = alloc<i32>(MAX_BREAKS * 4usize) in fr
    let mut dp_pfit = alloc<u8>(MAX_BREAKS * 4usize) in fr
    let mut dp_bad = alloc<i64>(MAX_BREAKS * 4usize) in fr
    let mut kp_ends = alloc<usize>(MAX_LINES) in fr
    let mut gr_ends = alloc<usize>(MAX_LINES) in fr
    let mut bstats = alloc<i64>(8usize) in fr

    let mut tot_paras: u64 = 0u64
    let mut tot_glyphs: u64 = 0u64
    let mut tot_ligs: u64 = 0u64
    let mut tot_kerns: u64 = 0u64
    let mut tot_marks: u64 = 0u64
    let mut tot_adv: i64 = 0i64
    let mut max_lvl: u8 = 0u8
    let mut tot_kp_lines: i64 = 0i64
    let mut tot_kp_dem: i64 = 0i64
    let mut tot_kp_bad: i64 = 0i64
    let mut tot_gr_dem: i64 = 0i64
    let mut tot_gr_bad: i64 = 0i64
    let mut digest: u64 = FNV_OFFSET

    let mut pos: usize = 0usize
    while pos < fl {
      let ps: usize = pos
      while pos < fl && fbuf[pos] != 10u8 { pos = pos + 1usize }
      let pe: usize = if pos > ps && fbuf[pos - 1usize] == 13u8 { pos - 1usize } else { pos }
      if pos < fl && fbuf[pos] == 10u8 { pos = pos + 1usize }
      if pe > ps {
        let n_cp: i64 = decode_utf8_strict(fbuf, ps, pe, cps, boffs, MAX_GLYPHS)
        if n_cp < 0i64 {
          stderr_str("phase_shape: invalid UTF-8 input (")
          stderr_str(err_name(n_cp as i32))
          stderr_str(")\n")
          return 1i32
        }
        let n: usize = n_cp as usize
        let plvl: i32 = resolve_bidi_uax9(cps, n, ascii_bidi, orig_bc, work_bc, lvls, vis_ord, stk_l, stk_o, stk_i, brk_si, brk_sc)
        if plvl < 0i32 {
          stderr_str("phase_shape: bidi error (")
          stderr_str(err_name(plvl))
          stderr_str(")\n")
          return 1i32
        }
        compute_line_breaks_uax14(cps, n, ascii_lb, lb_cls, brk_in)
        let gn_i: i64 = shape_run_opentype(
          cps, boffs, lvls, brk_in, n,
          adv, base_ax, base_ay, base_bx, base_by, mark_cls, mark_ax, mark_ay,
          kern_lcls, kern_rcls, kern_mat, gsub_rules, gsub_cnt,
          tmp_g, ogid, oclu, oadv, oxoff, oyoff, olvl, obrk, oflg, sstats
        )
        if gn_i < 0i64 { stderr_str("phase_shape: shaping error\n"); return 1i32 }
        let gn: usize = gn_i as usize
        tot_paras = tot_paras + 1u64
        if !do_wrap {
          bidi_reorder_l2(olvl, gn, vis_ord)
          tot_glyphs = tot_glyphs + (gn as u64)
          tot_ligs = tot_ligs + sstats[0usize]
          tot_kerns = tot_kerns + sstats[1usize]
          tot_marks = tot_marks + sstats[2usize]
          for k in 0usize..gn {
            let vi: usize = vis_ord[k] as usize
            if vi < MAX_GLYPHS {
              tot_adv = tot_adv + (oadv[vi] as i64)
              if olvl[vi] > max_lvl { max_lvl = olvl[vi] }
              digest = fnv1a_u64(digest, (ogid[vi] as u64) ^ ((oadv[vi] as u64) << 16u64) ^ ((oxoff[vi] as u64) << 32u64) ^ ((oyoff[vi] as u64) << 48u64))
            }
          }
        } else {
          let brc: i32 = break_paragraph_kp_vs_greedy(
            ogid, oadv, obrk, gn, width_cols,
            bp_gidx, bp_w, bp_y, bp_z, bp_ew, bp_ey, bp_ez, bp_pen, bp_flg, bp_frc,
            dp_cost, dp_prev, dp_pfit, dp_bad, kp_ends, gr_ends, bstats
          )
          if brc != OK {
            stderr_str("phase_shape: wrap error (")
            stderr_str(err_name(brc))
            stderr_str(")\n")
            return 1i32
          }
          tot_kp_lines = tot_kp_lines + bstats[0usize]
          tot_kp_dem = tot_kp_dem + bstats[1usize]
          tot_kp_bad = tot_kp_bad + bstats[2usize]
          tot_gr_dem = tot_gr_dem + bstats[5usize]
          tot_gr_bad = tot_gr_bad + bstats[6usize]
          let kn: usize = bstats[0usize] as usize
          for li in 0usize..kn { if li < MAX_LINES { digest = fnv1a_u64(digest, kp_ends[li] as u64) } }
          digest = fnv1a_u64(digest, (bstats[1usize] as u64) ^ ((bstats[5usize] as u64) << 32u64))
        }
      }
    }

    let mut ob = alloc<u8>(320usize) in fr
    let mut op: usize = 0usize
    if !do_wrap {
      stdout_esc(color, "[36m")
      stdout_str("phase_shape shape: ")
      stdout_esc(color, "[0m")
      op = op + copy_str_to_buf("paras=", ob, op)
      op = op + write_u64_dec(ob, op, tot_paras)
      op = op + copy_str_to_buf(" glyphs=", ob, op)
      op = op + write_u64_dec(ob, op, tot_glyphs)
      op = op + copy_str_to_buf(" ligs=", ob, op)
      op = op + write_u64_dec(ob, op, tot_ligs)
      op = op + copy_str_to_buf(" kerns=", ob, op)
      op = op + write_u64_dec(ob, op, tot_kerns)
      op = op + copy_str_to_buf(" marks=", ob, op)
      op = op + write_u64_dec(ob, op, tot_marks)
      op = op + copy_str_to_buf(" max_bidi=", ob, op)
      op = op + write_u64_dec(ob, op, max_lvl as u64)
      op = op + copy_str_to_buf(" total_adv=", ob, op)
      op = op + write_i64_dec(ob, op, tot_adv)
      op = op + copy_str_to_buf(" digest=", ob, op)
      op = op + write_u64_hex16(ob, op, digest)
      op = op + copy_str_to_buf("\n", ob, op)
    } else {
      let red_pct: f64 = if tot_gr_dem > 0i64 { (((tot_gr_dem - tot_kp_dem) as f64) * 100.0f64) / (tot_gr_dem as f64) } else { 0.0f64 }
      stdout_esc(color, "[36m")
      stdout_str("phase_shape wrap: ")
      stdout_esc(color, "[0m")
      op = op + copy_str_to_buf("width=", ob, op)
      op = op + write_i64_dec(ob, op, width_cols)
      op = op + copy_str_to_buf(" paras=", ob, op)
      op = op + write_u64_dec(ob, op, tot_paras)
      op = op + copy_str_to_buf(" kp_lines=", ob, op)
      op = op + write_i64_dec(ob, op, tot_kp_lines)
      op = op + copy_str_to_buf(" kp_dem=", ob, op)
      op = op + write_i64_dec(ob, op, tot_kp_dem)
      op = op + copy_str_to_buf(" greedy_dem=", ob, op)
      op = op + write_i64_dec(ob, op, tot_gr_dem)
      op = op + copy_str_to_buf(" kp_bad=", ob, op)
      op = op + write_i64_dec(ob, op, tot_kp_bad)
      op = op + copy_str_to_buf(" greedy_bad=", ob, op)
      op = op + write_i64_dec(ob, op, tot_gr_bad)
      op = op + copy_str_to_buf(" dem_red=", ob, op)
      op = op + write_f64_fixed2(ob, op, red_pct)
      op = op + copy_str_to_buf("% digest=", ob, op)
      op = op + write_u64_hex16(ob, op, digest)
      op = op + copy_str_to_buf("\n", ob, op)
    }
    let _w: i64 = write_stdout_bytes(&ob[0usize..op])
    0i32
  }
}

fn print_usage() -> () {
  stdout_str("phase_shape - Pure-Phase Unicode Bidi (UAX #9) + UAX #14 + OpenType GSUB/GPOS + Knuth-Plass Engine\n")
  stdout_str("Usage:\n")
  stdout_str("  phase_shape selftest [--no-color]\n")
  stdout_str("  phase_shape shape <in.txt> [--table <ot.tbl>] [--no-color]\n")
  stdout_str("  phase_shape wrap <in.txt> --width <W> [--table <ot.tbl>] [--no-color]\n")
  stdout_str("  phase_shape render-png <out.png> [--no-color]\n")
  stdout_str("  phase_shape bench [--paras N] [--jobs J] [--no-color]\n")
}

fn main() -> i32 {
  region mr {
    let argc: usize = cli_arg_count() as usize
    let mut color: bool = !has_no_color_env()
    let mut want_help: bool = false
    let mut bench_paras: usize = 50000usize
    let mut bench_jobs: usize = 1usize
    let mut wrap_width: i64 = 40i64
    let mut has_width: bool = false
    let mut table_len: usize = 0usize

    let mut tmp = alloc<u8>(4096usize) in mr
    let mut cmd = alloc<u8>(128usize) in mr
    let mut cmd_len: usize = 0usize
    let mut table_path = alloc<u8>(4096usize) in mr
    let mut pos_buf = alloc<u8>(4096usize) in mr
    let mut pos_off = alloc<usize>(16usize) in mr
    let mut pos_len = alloc<usize>(16usize) in mr
    let mut pos_cnt: usize = 0usize
    let mut pos_used: usize = 0usize
    let mut iv = alloc<i64>(1usize) in mr

    let mut ai: usize = 1usize
    while ai < argc {
      let n: usize = cli_arg_bytes(ai, tmp) as usize
      if has_nul_byte(tmp, n) {
        stderr_str("phase_shape: NUL byte in argument\n")
        return 1i32
      }
      if arg_eq(tmp, n, "--help") || arg_eq(tmp, n, "-h") {
        want_help = true
      } else if arg_eq(tmp, n, "--no-color") {
        color = false
      } else if arg_eq(tmp, n, "--width") {
        if ai + 1usize >= argc { stderr_str("phase_shape: --width requires an integer\n"); return 2i32 }
        ai = ai + 1usize
        let vn: usize = cli_arg_bytes(ai, tmp) as usize
        if !parse_i64_strict(tmp, vn, iv) {
          stderr_str("phase_shape: invalid --width integer\n"); return 2i32
        }
        wrap_width = iv[0usize]
        has_width = true
      } else if arg_eq(tmp, n, "--table") {
        if ai + 1usize >= argc { stderr_str("phase_shape: --table requires a path\n"); return 2i32 }
        ai = ai + 1usize
        let vn: usize = cli_arg_bytes(ai, tmp) as usize
        if vn == 0usize || vn >= 4095usize { stderr_str("phase_shape: invalid --table path\n"); return 2i32 }
        copy_u8(table_path, 0usize, tmp, 0usize, vn)
        table_path[vn] = 0u8
        table_len = vn
      } else if arg_eq(tmp, n, "--paras") {
        if ai + 1usize >= argc { stderr_str("phase_shape: --paras requires an integer\n"); return 2i32 }
        ai = ai + 1usize
        let vn: usize = cli_arg_bytes(ai, tmp) as usize
        if !parse_i64_strict(tmp, vn, iv) || iv[0usize] <= 0i64 {
          stderr_str("phase_shape: invalid --paras value\n"); return 2i32
        }
        bench_paras = iv[0usize] as usize
      } else if arg_eq(tmp, n, "--jobs") {
        if ai + 1usize >= argc { stderr_str("phase_shape: --jobs requires an integer\n"); return 2i32 }
        ai = ai + 1usize
        let vn: usize = cli_arg_bytes(ai, tmp) as usize
        if !parse_i64_strict(tmp, vn, iv) || iv[0usize] <= 0i64 {
          stderr_str("phase_shape: invalid --jobs value\n"); return 2i32
        }
        bench_jobs = iv[0usize] as usize
      } else if n >= 1usize && tmp[0usize] == 45u8 {
        stderr_str("phase_shape: unknown flag\n")
        return 2i32
      } else if cmd_len == 0usize {
        if n == 0usize || n >= 127usize { stderr_str("phase_shape: invalid command\n"); return 2i32 }
        copy_u8(cmd, 0usize, tmp, 0usize, n)
        cmd_len = n
      } else {
        if pos_cnt >= 16usize || pos_used + n + 1usize > 4096usize {
          stderr_str("phase_shape: too many positional arguments\n")
          return 2i32
        }
        pos_off[pos_cnt] = pos_used
        pos_len[pos_cnt] = n
        copy_u8(pos_buf, pos_used, tmp, 0usize, n)
        pos_buf[pos_used + n] = 0u8
        pos_used = pos_used + n + 1usize
        pos_cnt = pos_cnt + 1usize
      }
      ai = ai + 1usize
    }

    if want_help || cmd_len == 0usize {
      print_usage()
      return 0i32
    }

    // Initialize Unicode ASCII lookup tables & OpenType GSUB/GPOS font tables
    let mut ascii_bidi = alloc<u8>(128usize) in mr
    let mut ascii_lb = alloc<u8>(128usize) in mr
    init_ascii_tables(ascii_bidi, ascii_lb)

    let mut adv = alloc<i32>(256usize) in mr
    let mut base_ax = alloc<i32>(256usize) in mr
    let mut base_ay = alloc<i32>(256usize) in mr
    let mut base_bx = alloc<i32>(256usize) in mr
    let mut base_by = alloc<i32>(256usize) in mr
    let mut mark_cls = alloc<u8>(256usize) in mr
    let mut mark_ax = alloc<i32>(256usize) in mr
    let mut mark_ay = alloc<i32>(256usize) in mr
    let mut kern_lcls = alloc<u8>(256usize) in mr
    let mut kern_rcls = alloc<u8>(256usize) in mr
    let mut kern_mat = alloc<i32>(256usize) in mr
    let mut gsub_rules = alloc<u16>(MAX_GSUB_RULES * 6usize) in mr
    let mut gsub_cnt = alloc<usize>(1usize) in mr
    init_font_tables(adv, base_ax, base_ay, base_bx, base_by, mark_cls, mark_ax, mark_ay, kern_lcls, kern_rcls, kern_mat, gsub_rules, gsub_cnt)

    if table_len > 0usize {
      let mut tbuf = alloc<u8>(65536usize) in mr
      let mut tlen = alloc<usize>(1usize) in mr
      let trc: i32 = read_file_strict(table_path, tbuf, tlen)
      if trc != OK {
        stderr_str("phase_shape: failed to read --table file\n")
        return 1i32
      }
      let lrc: i32 = load_font_table_overrides(tbuf, tlen[0usize], kern_mat, gsub_rules, gsub_cnt)
      if lrc != OK {
        stderr_str("phase_shape: malformed GSUB/GPOS table\n")
        return 1i32
      }
    }

    if validate_font_tables(adv, kern_lcls, kern_rcls, kern_mat, gsub_rules, gsub_cnt[0usize]) != OK {
      stderr_str("phase_shape: font table validation failed\n")
      return 1i32
    }

    if arg_eq(cmd, cmd_len, "selftest") {
      if pos_cnt != 0usize { stderr_str("phase_shape: selftest takes no positional arguments\n"); return 2i32 }
      return run_selftest(ascii_bidi, ascii_lb, adv, base_ax, base_ay, base_bx, base_by, mark_cls, mark_ax, mark_ay, kern_lcls, kern_rcls, kern_mat, gsub_rules, gsub_cnt[0usize], color)
    }

    if arg_eq(cmd, cmd_len, "bench") {
      if pos_cnt != 0usize { stderr_str("phase_shape: bench takes no positional arguments\n"); return 2i32 }
      return run_bench(bench_paras, bench_jobs, ascii_bidi, ascii_lb, adv, base_ax, base_ay, base_bx, base_by, mark_cls, mark_ax, mark_ay, kern_lcls, kern_rcls, kern_mat, gsub_rules, gsub_cnt[0usize], color)
    }

    if arg_eq(cmd, cmd_len, "shape") {
      if pos_cnt != 1usize { stderr_str("phase_shape: shape requires <in.txt>\n"); return 2i32 }
      let po: usize = pos_off[0usize]; let pl: usize = pos_len[0usize]
      return run_file_mode(&pos_buf[po..(po + pl + 1usize)], false, 40i64, ascii_bidi, ascii_lb, adv, base_ax, base_ay, base_bx, base_by, mark_cls, mark_ax, mark_ay, kern_lcls, kern_rcls, kern_mat, gsub_rules, gsub_cnt[0usize], color)
    }

    if arg_eq(cmd, cmd_len, "wrap") {
      if pos_cnt != 1usize || !has_width { stderr_str("phase_shape: wrap requires <in.txt> --width <W>\n"); return 2i32 }
      let po: usize = pos_off[0usize]; let pl: usize = pos_len[0usize]
      return run_file_mode(&pos_buf[po..(po + pl + 1usize)], true, wrap_width, ascii_bidi, ascii_lb, adv, base_ax, base_ay, base_bx, base_by, mark_cls, mark_ax, mark_ay, kern_lcls, kern_rcls, kern_mat, gsub_rules, gsub_cnt[0usize], color)
    }

    if arg_eq(cmd, cmd_len, "render-png") {
      if pos_cnt != 1usize { stderr_str("phase_shape: render-png requires <out.png>\n"); return 2i32 }
      let po: usize = pos_off[0usize]; let pl: usize = pos_len[0usize]
      return render_quantum_png(&pos_buf[po..(po + pl + 1usize)], ascii_bidi, ascii_lb, adv, base_ax, base_ay, base_bx, base_by, mark_cls, mark_ax, mark_ay, kern_lcls, kern_rcls, kern_mat, gsub_rules, gsub_cnt[0usize], color)
    }

    stderr_str("phase_shape: unknown command\n")
    2i32
  }
}
