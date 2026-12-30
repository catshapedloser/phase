// phase_url.ph - Pure-Phase Zero-Unsafe WHATWG URL Standard Parser/Resolver
// and Strict RFC 9110/9112 HTTP/1.1 Parser with Request Smuggling Defenses.
//
// Zero external dependencies. Zero unsafe. Pure ASCII source.
// Still leans on: phasec compiler + clang ARM64 link + phase_rt runtime +
// macOS libSystem POSIX syscalls (open, lseek, read, close, getenv, strlen)
// and GCD dispatch_apply_f for `par for`.

use std::env::{env_is_nonempty}
use std::fs::{open_ro, lseek_fd, read_fd_range, close_fd, seek_set, seek_end}

// ============================================================================
// 1. Constants, Error Codes & Lookup Tables
// ============================================================================

const FNV_OFFSET: u64 = 14695981039346656037u64
const FNV_PRIME: u64 = 1099511628211u64

const OK: i32 = 0i32
const ERR_INVALID_URL: i32 = -1i32
const ERR_CAPACITY: i32 = -2i32
const ERR_TRUNCATED: i32 = -10i32
const ERR_BARE_CR: i32 = -11i32
const ERR_BARE_LF: i32 = -12i32
const ERR_BAD_START_LINE: i32 = -13i32
const ERR_BAD_METHOD: i32 = -14i32
const ERR_BAD_TARGET: i32 = -15i32
const ERR_BAD_VERSION: i32 = -16i32
const ERR_BAD_STATUS: i32 = -17i32
const ERR_OBS_FOLD: i32 = -18i32
const ERR_WS_BEFORE_COLON: i32 = -19i32
const ERR_BAD_HEADER_NAME: i32 = -20i32
const ERR_BAD_HEADER_VAL: i32 = -21i32
const ERR_DUP_HOST: i32 = -22i32
const ERR_MISSING_HOST: i32 = -23i32
const ERR_BAD_CL: i32 = -24i32
const ERR_DUP_CL: i32 = -25i32
const ERR_BAD_TE: i32 = -26i32
const ERR_TE_CL_CONFLICT: i32 = -27i32
const ERR_BAD_CHUNK_SIZE: i32 = -28i32
const ERR_CHUNK_OVERFLOW: i32 = -29i32
const ERR_BAD_CHUNK_EXT: i32 = -30i32
const ERR_BAD_CHUNK_CRLF: i32 = -31i32
const ERR_FORBIDDEN_TRAILER: i32 = -32i32
const ERR_TRAILING_GARBAGE: i32 = -33i32

// URL meta layout (26 usize slots)
const UM_HREF_S: usize = 0usize
const UM_HREF_L: usize = 1usize
const UM_ORIG_S: usize = 2usize
const UM_ORIG_L: usize = 3usize
const UM_PROTO_S: usize = 4usize
const UM_PROTO_L: usize = 5usize
const UM_USER_S: usize = 6usize
const UM_USER_L: usize = 7usize
const UM_PASS_S: usize = 8usize
const UM_PASS_L: usize = 9usize
const UM_HOST_S: usize = 10usize
const UM_HOST_L: usize = 11usize
const UM_HNAME_S: usize = 12usize
const UM_HNAME_L: usize = 13usize
const UM_PORT_S: usize = 14usize
const UM_PORT_L: usize = 15usize
const UM_PATH_S: usize = 16usize
const UM_PATH_L: usize = 17usize
const UM_SEARCH_S: usize = 18usize
const UM_SEARCH_L: usize = 19usize
const UM_HASH_S: usize = 20usize
const UM_HASH_L: usize = 21usize
const UM_HAS_Q: usize = 22usize
const UM_HAS_H: usize = 23usize
const UM_IS_SPECIAL: usize = 24usize
const UM_OPAQUE_PATH: usize = 25usize
const UM_LEN: usize = 26usize

// Percent-encode & char class bitflags in url_lut[256]
const F_C0: u8 = 1u8
const F_FRAG: u8 = 2u8
const F_QUERY: u8 = 4u8
const F_SQUERY: u8 = 8u8
const F_PATH: u8 = 16u8
const F_USERINFO: u8 = 32u8
const F_FORBID_HOST: u8 = 64u8
const F_FORBID_DOM: u8 = 128u8

// HTTP meta layout (10 u64 slots)
const HM_IS_RES: usize = 0usize
const HM_STATUS: usize = 1usize
const HM_HDR_CNT: usize = 2usize
const HM_TRL_CNT: usize = 3usize
const HM_BODY_LEN: usize = 4usize
const HM_BODY_DIG: usize = 5usize
const HM_MSG_DIG: usize = 6usize
const HM_VER_11: usize = 7usize
const HM_METH_S: usize = 8usize
const HM_METH_L: usize = 9usize
const HM_TARG_S: usize = 10usize
const HM_TARG_L: usize = 11usize
const HM_LEN: usize = 12usize

fn err_name(rc: i32) -> str {
  if rc == OK { return "OK" }
  if rc == ERR_INVALID_URL { return "ERR_INVALID_URL" }
  if rc == ERR_CAPACITY { return "ERR_CAPACITY" }
  if rc == ERR_TRUNCATED { return "ERR_TRUNCATED" }
  if rc == ERR_BARE_CR { return "ERR_BARE_CR" }
  if rc == ERR_BARE_LF { return "ERR_BARE_LF" }
  if rc == ERR_BAD_START_LINE { return "ERR_BAD_START_LINE" }
  if rc == ERR_BAD_METHOD { return "ERR_BAD_METHOD" }
  if rc == ERR_BAD_TARGET { return "ERR_BAD_TARGET" }
  if rc == ERR_BAD_VERSION { return "ERR_BAD_VERSION" }
  if rc == ERR_BAD_STATUS { return "ERR_BAD_STATUS" }
  if rc == ERR_OBS_FOLD { return "ERR_OBS_FOLD" }
  if rc == ERR_WS_BEFORE_COLON { return "ERR_WS_BEFORE_COLON" }
  if rc == ERR_BAD_HEADER_NAME { return "ERR_BAD_HEADER_NAME" }
  if rc == ERR_BAD_HEADER_VAL { return "ERR_BAD_HEADER_VAL" }
  if rc == ERR_DUP_HOST { return "ERR_DUP_HOST" }
  if rc == ERR_MISSING_HOST { return "ERR_MISSING_HOST" }
  if rc == ERR_BAD_CL { return "ERR_BAD_CL" }
  if rc == ERR_DUP_CL { return "ERR_DUP_CL" }
  if rc == ERR_BAD_TE { return "ERR_BAD_TE" }
  if rc == ERR_TE_CL_CONFLICT { return "ERR_TE_CL_CONFLICT" }
  if rc == ERR_BAD_CHUNK_SIZE { return "ERR_BAD_CHUNK_SIZE" }
  if rc == ERR_CHUNK_OVERFLOW { return "ERR_CHUNK_OVERFLOW" }
  if rc == ERR_BAD_CHUNK_EXT { return "ERR_BAD_CHUNK_EXT" }
  if rc == ERR_BAD_CHUNK_CRLF { return "ERR_BAD_CHUNK_CRLF" }
  if rc == ERR_FORBIDDEN_TRAILER { return "ERR_FORBIDDEN_TRAILER" }
  if rc == ERR_TRAILING_GARBAGE { return "ERR_TRAILING_GARBAGE" }
  "ERR_UNKNOWN"
}

fn init_luts(url_lut: &mut [u8], tchar_lut: &mut [u8]) -> ()
  requires url_lut.len() >= 256usize
  requires tchar_lut.len() >= 256usize
{
  for i in 0usize..256usize {
    let b: u8 = i as u8
    let mut f: u8 = 0u8
    let is_c0: bool = b <= 31u8 || b > 126u8
    if is_c0 {
      f = f | F_C0 | F_FRAG | F_QUERY | F_SQUERY | F_PATH | F_USERINFO
    }
    // Fragment: C0 + space, ", <, >, `
    if b == 32u8 || b == 34u8 || b == 60u8 || b == 62u8 || b == 96u8 {
      f = f | F_FRAG
    }
    // Query: C0 + space, ", #, <, >
    if b == 32u8 || b == 34u8 || b == 35u8 || b == 60u8 || b == 62u8 {
      f = f | F_QUERY | F_SQUERY | F_PATH | F_USERINFO
    }
    // Special query adds ' (39)
    if b == 39u8 {
      f = f | F_SQUERY
    }
    // Path: Query + ?, `, {, }
    if b == 63u8 || b == 96u8 || b == 123u8 || b == 125u8 {
      f = f | F_PATH | F_USERINFO
    }
    // Userinfo: Path + /, :, ;, =, @, [, \, ], ^, |
    if b == 47u8 || b == 58u8 || b == 59u8 || b == 61u8 || b == 64u8 ||
       b == 91u8 || b == 92u8 || b == 93u8 || b == 94u8 || b == 124u8 {
      f = f | F_USERINFO
    }
    // Forbidden host: NUL, TAB, LF, CR, space, #, /, :, <, >, ?, @, [, \, ], ^, |
    if b == 0u8 || b == 9u8 || b == 10u8 || b == 13u8 || b == 32u8 ||
       b == 35u8 || b == 47u8 || b == 58u8 || b == 60u8 || b == 62u8 ||
       b == 63u8 || b == 64u8 || b == 91u8 || b == 92u8 || b == 93u8 ||
       b == 94u8 || b == 124u8 {
      f = f | F_FORBID_HOST | F_FORBID_DOM
    }
    // Forbidden domain adds C0 controls (<= 31), %, DEL (127)
    if b <= 31u8 || b == 37u8 || b == 127u8 {
      f = f | F_FORBID_DOM
    }
    url_lut[i] = f
    tchar_lut[i] = 0u8
  }
  let tc: str = "!#$%&'*+-.^_`|~0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
  for i in 0usize..tc.len() {
    tchar_lut[str_byte(tc, i) as usize] = 1u8
  }
}

// ============================================================================
// 2. Low-Level I/O, Hashing, Formatting, and CLI Helpers
// ============================================================================

fn fnv1a_slice(src: &[u8], off: usize, len: usize, seed: u64) -> u64
  requires off <= src.len()
  requires len <= src.len() - off
{
  let mut h: u64 = seed
  let end: usize = off + len
  let mut i: usize = off
  while i < end {
    h = wrapping_mul(h ^ (src[i] as u64), FNV_PRIME)
    i = i + 1usize
  }
  h
}

fn fnv1a_str(s: str, seed: u64) -> u64 {
  let mut h: u64 = seed
  let n: usize = s.len()
  let mut i: usize = 0usize
  while i < n {
    h = wrapping_mul(h ^ (str_byte(s, i) as u64), FNV_PRIME)
    i = i + 1usize
  }
  h
}

fn fnv1a_byte(b: u8, seed: u64) -> u64 {
  wrapping_mul(seed ^ (b as u64), FNV_PRIME)
}

fn splitmix64(x: u64) -> u64 {
  let mut z: u64 = x + 11400714819323198485u64
  z = wrapping_mul(z ^ (z >> 30u64), 13787848793156543929u64)
  z = wrapping_mul(z ^ (z >> 27u64), 10723151780598845931u64)
  z ^ (z >> 31u64)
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

fn stdout_slice(src: &[u8], off: usize, len: usize) -> () {
  if len == 0usize || off + len > src.len() { return }
  let _w: i64 = write_stdout_bytes(&src[off..(off + len)])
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

fn read_file_all(path_z: &[u8], out: &mut [u8], cap: usize) -> i64 {
  let plen: usize = cstr_len(path_z)
  if plen == 0usize || plen == path_z.len() || cap > out.len() { return -1i64 }
  let fd: i32 = open_ro(&path_z[0usize..plen])
  if fd < 0i32 { return -1i64 }
  let sz: i64 = lseek_fd(fd, 0i64, seek_end())
  if sz < 0i64 { let _c: i32 = close_fd(fd); return -2i64 }
  let _s0: i64 = lseek_fd(fd, 0i64, seek_set())
  let need: usize = sz as usize
  if need > cap { let _c: i32 = close_fd(fd); return -3i64 }
  let mut got: usize = 0usize
  while got < need {
    let n: i64 = read_fd_range(fd, &mut out[got..need], need - got)
    if n <= 0i64 { break }
    got = got + (n as usize)
  }
  let _c: i32 = close_fd(fd)
  if got != need { return -4i64 }
  got as i64
}

fn arg_eq(buf: &[u8], len: usize, lit: str) -> bool {
  if len != lit.len() { return false }
  for i in 0usize..len {
    if buf[i] != str_byte(lit, i) { return false }
  }
  true
}

fn slice_eq_str(buf: &[u8], off: usize, len: usize, lit: str) -> bool {
  if len != lit.len() { return false }
  if off > buf.len() { return false }
  if buf.len() - off < len { return false }
  for i in 0usize..len {
    if buf[off + i] != str_byte(lit, i) { return false }
  }
  true
}

fn slice_eq_lower(buf: &[u8], off: usize, len: usize, lit: str) -> bool {
  if len != lit.len() { return false }
  if off > buf.len() { return false }
  if buf.len() - off < len { return false }
  for i in 0usize..len {
    let mut b: u8 = buf[off + i]
    if b >= 65u8 && b <= 90u8 { b = b + 32u8 }
    if b != str_byte(lit, i) { return false }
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

fn hex_val(b: u8) -> i32 {
  if b >= 48u8 && b <= 57u8 { return (b - 48u8) as i32 }
  if b >= 65u8 && b <= 70u8 { return (b - 55u8) as i32 }
  if b >= 97u8 && b <= 102u8 { return (b - 87u8) as i32 }
  -1i32
}

fn decode_hex_bytes(src: &[u8], slen: usize, dst: &mut [u8], cap: usize) -> i64
  requires slen <= src.len()
  requires cap <= dst.len()
{
  if (slen & 1usize) != 0usize { return -1i64 }
  let out_len: usize = slen / 2usize
  if out_len > cap { return -2i64 }
  for i in 0usize..out_len {
    let hi: i32 = hex_val(src[i * 2usize])
    let lo: i32 = hex_val(src[i * 2usize + 1usize])
    if hi < 0i32 || lo < 0i32 { return -1i64 }
    dst[i] = ((hi << 4i32) | lo) as u8
  }
  out_len as i64
}

fn copy_str_to(dst: &mut [u8], off: usize, s: str) -> usize {
  let n: usize = s.len()
  for i in 0usize..n {
    if off + i < dst.len() { dst[off + i] = str_byte(s, i) }
  }
  n
}

fn copy_bytes(dst: &mut [u8], doff: usize, src: &[u8], soff: usize, len: usize) -> usize
  requires soff <= src.len()
  requires len <= src.len() - soff
  requires doff <= dst.len()
  requires len <= dst.len() - doff
{
  let mut i: usize = 0usize
  while i < len {
    dst[doff + i] = src[soff + i]
    i = i + 1usize
  }
  len
}

fn copy_bytes_ok(dst: &mut [u8], doff: usize, src: &[u8], soff: usize, len: usize) -> i64 {
  if soff <= src.len() && len <= src.len() - soff && doff <= dst.len() && len <= dst.len() - doff {
    return copy_bytes(dst, doff, src, soff, len) as i64
  }
  return -1i64
}

fn fnv1a_slice_ok(src: &[u8], off: usize, len: usize, seed: u64) -> u64 {
  if off <= src.len() && len <= src.len() - off {
    return fnv1a_slice(src, off, len, seed)
  }
  return seed
}

fn upper_hex_char(nib: u8) -> u8 {
  if nib < 10u8 { 48u8 + nib } else { 55u8 + nib }
}

fn lower_hex_char(nib: u8) -> u8 {
  if nib < 10u8 { 48u8 + nib } else { 87u8 + nib }
}

fn lower_ascii(b: u8) -> u8 {
  if b >= 65u8 && b <= 90u8 { b + 32u8 } else { b }
}

fn is_ascii_alpha(b: u8) -> bool {
  (b >= 65u8 && b <= 90u8) || (b >= 97u8 && b <= 122u8)
}

fn is_ascii_digit(b: u8) -> bool {
  b >= 48u8 && b <= 57u8
}

fn is_scheme_char(b: u8) -> bool {
  is_ascii_alpha(b) || is_ascii_digit(b) || b == 43u8 || b == 45u8 || b == 46u8
}

// ============================================================================
// 3. RFC 3492 Punycode + IDNA Domain-to-ASCII
// ============================================================================

fn punycode_adapt(delta_in: u32, numpoints: u32, firsttime: bool) -> u32 {
  let mut delta: u32 = if firsttime { delta_in / 700u32 } else { delta_in >> 1u32 }
  delta = delta + (delta / numpoints)
  let mut k: u32 = 0u32
  while delta > 455u32 {
    delta = delta / 35u32
    k = k + 36u32
  }
  k + ((36u32 * delta) / (delta + 38u32))
}

fn punycode_digit(d: u32) -> u8 {
  if d < 26u32 { (97u32 + d) as u8 } else { (48u32 + (d - 26u32)) as u8 }
}

// Encode a single UTF-8 label (known to contain >=1 non-ASCII code point) to "xn--..."
fn punycode_encode_label(
  src: &[u8], s: usize, e: usize,
  out: &mut [u8], ooff: usize, ocap: usize,
  cps: &mut [u32]
) -> i64 {
  // Decode UTF-8 code points (lowercasing ASCII)
  let mut ncp: usize = 0usize
  let mut p: usize = s
  while p < e {
    if ncp >= cps.len() { return -1i64 }
    let b0: u8 = src[p]
    if b0 < 128u8 {
      let lb: u8 = lower_ascii(b0)
      cps[ncp] = lb as u32
      ncp = ncp + 1usize
      p = p + 1usize
    } else if (b0 & 224u8) == 192u8 {
      if p + 1usize >= e { return -1i64 }
      let b1: u8 = src[p + 1usize]
      if (b1 & 192u8) != 128u8 { return -1i64 }
      let cp: u32 = (((b0 & 31u8) as u32) << 6u32) | ((b1 & 63u8) as u32)
      if cp < 128u32 { return -1i64 }
      cps[ncp] = cp
      ncp = ncp + 1usize
      p = p + 2usize
    } else if (b0 & 240u8) == 224u8 {
      if p + 2usize >= e { return -1i64 }
      let b1: u8 = src[p + 1usize]
      let b2: u8 = src[p + 2usize]
      if (b1 & 192u8) != 128u8 || (b2 & 192u8) != 128u8 { return -1i64 }
      let cp: u32 = (((b0 & 15u8) as u32) << 12u32) | (((b1 & 63u8) as u32) << 6u32) | ((b2 & 63u8) as u32)
      if cp < 2048u32 || (cp >= 55296u32 && cp <= 57343u32) { return -1i64 }
      cps[ncp] = cp
      ncp = ncp + 1usize
      p = p + 3usize
    } else if (b0 & 248u8) == 240u8 {
      if p + 3usize >= e { return -1i64 }
      let b1: u8 = src[p + 1usize]
      let b2: u8 = src[p + 2usize]
      let b3: u8 = src[p + 3usize]
      if (b1 & 192u8) != 128u8 || (b2 & 192u8) != 128u8 || (b3 & 192u8) != 128u8 { return -1i64 }
      let cp: u32 = (((b0 & 7u8) as u32) << 18u32) | (((b1 & 63u8) as u32) << 12u32) | (((b2 & 63u8) as u32) << 6u32) | ((b3 & 63u8) as u32)
      if cp < 65536u32 || cp > 1114111u32 { return -1i64 }
      cps[ncp] = cp
      ncp = ncp + 1usize
      p = p + 4usize
    } else {
      return -1i64
    }
  }

  let mut op: usize = ooff
  if op + 4usize > ocap { return -1i64 }
  out[op] = 120u8; out[op + 1usize] = 110u8; out[op + 2usize] = 45u8; out[op + 3usize] = 45u8
  op = op + 4usize

  let mut basic: u32 = 0u32
  for i in 0usize..ncp {
    if cps[i] < 128u32 {
      if op >= ocap { return -1i64 }
      out[op] = cps[i] as u8
      op = op + 1usize
      basic = basic + 1u32
    }
  }
  let mut h: u32 = basic
  if basic > 0u32 {
    if op >= ocap { return -1i64 }
    out[op] = 45u8
    op = op + 1usize
  }

  let mut n: u32 = 128u32
  let mut delta: u32 = 0u32
  let mut bias: u32 = 72u32
  let ncp32: u32 = ncp as u32

  while h < ncp32 {
    let mut m: u32 = 4294967295u32
    for i in 0usize..ncp {
      if cps[i] >= n && cps[i] < m { m = cps[i] }
    }
    if m - n > (4294967295u32 - delta) / (h + 1u32) { return -1i64 }
    delta = delta + (m - n) * (h + 1u32)
    n = m
    for i in 0usize..ncp {
      let c: u32 = cps[i]
      if c < n {
        delta = delta + 1u32
      } else if c == n {
        let mut q: u32 = delta
        let mut k: u32 = 36u32
        while true {
          let t: u32 = if k <= bias { 1u32 } else if k >= bias + 26u32 { 26u32 } else { k - bias }
          if q < t { break }
          if op >= ocap { return -1i64 }
          out[op] = punycode_digit(t + ((q - t) % (36u32 - t)))
          op = op + 1usize
          q = (q - t) / (36u32 - t)
          k = k + 36u32
        }
        if op >= ocap { return -1i64 }
        out[op] = punycode_digit(q)
        op = op + 1usize
        bias = punycode_adapt(delta, h + 1u32, h == basic)
        delta = 0u32
        h = h + 1u32
      }
    }
    delta = delta + 1u32
    n = n + 1u32
  }
  (op - ooff) as i64
}

// ============================================================================
// 4. WHATWG Host Parsers: IPv4, IPv6, Domain/IDNA, Opaque Host
// ============================================================================

fn parse_ipv4_number(src: &[u8], s: usize, e: usize, out_val: &mut [u64], oi: usize) -> bool
  requires oi < out_val.len()
{
  if e <= s { return false }
  let mut p: usize = s
  let mut radix: u64 = 10u64
  if e - p >= 2usize && src[p] == 48u8 && (src[p + 1usize] == 120u8 || src[p + 1usize] == 88u8) {
    radix = 16u64
    p = p + 2usize
    if p == e { out_val[oi] = 0u64; return true }
  } else if e - p >= 2usize && src[p] == 48u8 {
    radix = 8u64
    p = p + 1usize
  }
  let mut val: u64 = 0u64
  while p < e {
    let b: u8 = src[p]
    let d: i32 = if radix == 16u64 {
      hex_val(b)
    } else if radix == 8u64 {
      if b >= 48u8 && b <= 55u8 { (b - 48u8) as i32 } else { -1i32 }
    } else {
      if b >= 48u8 && b <= 57u8 { (b - 48u8) as i32 } else { -1i32 }
    }
    if d < 0i32 { return false }
    if val > 4294967295u64 { return false }
    val = val * radix + (d as u64)
    p = p + 1usize
  }
  out_val[oi] = val
  true
}

fn ends_in_ipv4_number(src: &[u8], s: usize, e: usize) -> bool {
  if e <= s { return false }
  // Find last non-empty dot-separated label (allowing 1 trailing dot)
  let mut end: usize = e
  if end > s && src[end - 1usize] == 46u8 { end = end - 1usize }
  if end <= s { return false }
  let mut ls: usize = end
  while ls > s && src[ls - 1usize] != 46u8 { ls = ls - 1usize }
  let llen: usize = end - ls
  if llen == 0usize { return false }
  // Check if all ASCII digits
  let mut all_dig: bool = true
  for i in ls..end {
    if !is_ascii_digit(src[i]) { all_dig = false; break }
  }
  if all_dig { return true }
  // Or starts with 0x / 0X followed by 0+ hex digits
  if llen >= 2usize && src[ls] == 48u8 && (src[ls + 1usize] == 120u8 || src[ls + 1usize] == 88u8) {
    for i in (ls + 2usize)..end {
      if hex_val(src[i]) < 0i32 { return false }
    }
    return true
  }
  false
}

fn parse_ipv4(
  src: &[u8], s: usize, e: usize,
  out: &mut [u8], ooff: usize, ocap: usize,
  parts: &mut [u64]
) -> i64
  requires parts.len() >= 6usize
{
  let mut end: usize = e
  if end > s && src[end - 1usize] == 46u8 { end = end - 1usize }
  if end <= s { return -1i64 }

  let mut np: usize = 0usize
  let mut p: usize = s
  while p <= end {
    let mut dot: usize = p
    while dot < end && src[dot] != 46u8 { dot = dot + 1usize }
    if np >= 4usize { return -1i64 }
    if !parse_ipv4_number(src, p, dot, parts, np) { return -1i64 }
    np = np + 1usize
    if dot >= end { break }
    p = dot + 1usize
  }
  if np == 0usize || np > 4usize { return -1i64 }
  let last_idx: usize = np - 1usize
  for i in 0usize..last_idx {
    if parts[i] > 255u64 { return -1i64 }
  }
  let max_last: u64 = if np == 1usize { 4294967295u64 }
    else if np == 2usize { 16777215u64 }
    else if np == 3usize { 65535u64 }
    else { 255u64 }
  if parts[last_idx] > max_last { return -1i64 }

  let mut ipv4: u64 = parts[last_idx]
  for i in 0usize..last_idx {
    let shift: u64 = ((3usize - i) * 8usize) as u64
    ipv4 = ipv4 + (parts[i] << shift)
  }

  let mut op: usize = ooff
  if op + 16usize > ocap { return -1i64 }
  for oc in 0usize..4usize {
    if oc > 0usize { out[op] = 46u8; op = op + 1usize }
    let byte_v: u64 = (ipv4 >> (((3usize - oc) * 8usize) as u64)) & 255u64
    op = op + write_u64_dec(out, op, byte_v)
  }
  (op - ooff) as i64
}

fn parse_ipv6(
  src: &[u8], s: usize, e: usize,
  out: &mut [u8], ooff: usize, ocap: usize,
  addr: &mut [u16]
) -> i64
  requires addr.len() >= 8usize
  requires e <= src.len()
{
  // src[s..e] is inside '[' and ']'
  if e <= s { return -1i64 }
  for i in 0usize..8usize { addr[i] = 0u16 }
  let mut piece_idx: usize = 0usize
  let mut compress: i32 = -1i32
  let mut p: usize = s

  if src[p] == 58u8 {
    if p + 1usize >= e || src[p + 1usize] != 58u8 { return -1i64 }
    p = p + 2usize
    piece_idx = 1usize
    compress = 1i32
  }

  while p < e {
    if piece_idx == 8usize { return -1i64 }
    if src[p] == 58u8 {
      if compress >= 0i32 { return -1i64 }
      p = p + 1usize
      piece_idx = piece_idx + 1usize
      compress = piece_idx as i32
      continue
    }
    let mut val: u32 = 0u32
    let mut len: usize = 0usize
    let ps: usize = p
    while p < e && len < 4usize {
      let hv: i32 = hex_val(src[p])
      if hv < 0i32 { break }
      val = (val << 4u32) | (hv as u32)
      p = p + 1usize
      len = len + 1usize
    }
    if p < e && src[p] == 46u8 {
      // Embedded IPv4
      if len == 0usize { return -1i64 }
      p = ps
      if piece_idx > 6usize { return -1i64 }
      let mut nums_seen: usize = 0usize
      while p < e {
        if nums_seen > 0usize {
          if src[p] == 46u8 && nums_seen < 4usize { p = p + 1usize }
          else { return -1i64 }
        }
        if p >= e || !is_ascii_digit(src[p]) { return -1i64 }
        let mut ipv4_piece: u32 = 0u32
        let mut dcnt: usize = 0usize
        while p < e && is_ascii_digit(src[p]) {
          let dig: u32 = (src[p] - 48u8) as u32
          if dcnt == 1usize && ipv4_piece == 0u32 { return -1i64 } // leading zero forbidden
          ipv4_piece = ipv4_piece * 10u32 + dig
          if ipv4_piece > 255u32 { return -1i64 }
          p = p + 1usize
          dcnt = dcnt + 1usize
        }
        addr[piece_idx] = ((addr[piece_idx] as u32) * 256u32 + ipv4_piece) as u16
        nums_seen = nums_seen + 1usize
        if nums_seen == 2usize || nums_seen == 4usize {
          piece_idx = piece_idx + 1usize
        }
      }
      if nums_seen != 4usize { return -1i64 }
      break
    } else if p < e && src[p] == 58u8 {
      p = p + 1usize
      if p == e { return -1i64 }
    } else if p < e {
      return -1i64
    }
    addr[piece_idx] = val as u16
    piece_idx = piece_idx + 1usize
  }

  if compress >= 0i32 {
    let mut swaps: usize = piece_idx - (compress as usize)
    piece_idx = 7usize
    while piece_idx != 0usize && swaps > 0usize {
      let src_i: usize = (compress as usize) + swaps - 1usize
      let tmp: u16 = addr[piece_idx]
      addr[piece_idx] = addr[src_i]
      addr[src_i] = tmp
      piece_idx = piece_idx - 1usize
      swaps = swaps - 1usize
    }
  } else if piece_idx != 8usize {
    return -1i64
  }

  // Find longest run of >= 2 zeros (leftmost on tie)
  let mut best_s: i32 = -1i32
  let mut best_l: usize = 1usize
  let mut cur_s: i32 = -1i32
  let mut cur_l: usize = 0usize
  for i in 0usize..8usize {
    if addr[i] == 0u16 {
      if cur_s < 0i32 { cur_s = i as i32; cur_l = 1usize }
      else { cur_l = cur_l + 1usize }
      if cur_l > best_l { best_s = cur_s; best_l = cur_l }
    } else {
      cur_s = -1i32; cur_l = 0usize
    }
  }

  let mut op: usize = ooff
  if op + 48usize > ocap { return -1i64 }
  out[op] = 91u8; op = op + 1usize // '['
  let mut ignore0: bool = false
  for i in 0usize..8usize {
    if ignore0 && addr[i] == 0u16 { continue }
    if ignore0 { ignore0 = false }
    if best_s == (i as i32) {
      if i == 0usize { out[op] = 58u8; out[op + 1usize] = 58u8; op = op + 2usize }
      else { out[op] = 58u8; op = op + 1usize }
      ignore0 = true
      continue
    }
    // Write lowercase hex of addr[i] without leading zeros
    let v: u16 = addr[i]
    if v == 0u16 {
      out[op] = 48u8; op = op + 1usize
    } else {
      let mut started: bool = false
      for sh in 0usize..4usize {
        let nib: u8 = ((v >> (((3usize - sh) * 4usize) as u16)) & 15u16) as u8
        if nib != 0u8 || started {
          out[op] = lower_hex_char(nib)
          op = op + 1usize
          started = true
        }
      }
    }
    if i != 7usize { out[op] = 58u8; op = op + 1usize }
  }
  out[op] = 93u8; op = op + 1usize // ']'
  (op - ooff) as i64
}

fn percent_decode(src: &[u8], s: usize, e: usize, dst: &mut [u8], cap: usize) -> i64
  requires s <= e
  requires e <= src.len()
  requires cap <= dst.len()
{
  let mut op: usize = 0usize
  let mut p: usize = s
  while p < e {
    if op >= cap { return -1i64 }
    if src[p] == 37u8 && p + 2usize < e {
      let hi: i32 = hex_val(src[p + 1usize])
      let lo: i32 = hex_val(src[p + 2usize])
      if hi >= 0i32 && lo >= 0i32 {
        dst[op] = ((hi << 4i32) | lo) as u8
        op = op + 1usize
        p = p + 3usize
        continue
      }
    }
    dst[op] = src[p]
    op = op + 1usize
    p = p + 1usize
  }
  op as i64
}

fn percent_encode_append(
  src: &[u8], s: usize, e: usize,
  mask: u8, url_lut: &[u8],
  dst: &mut [u8], doff: usize, cap: usize
) -> i64
  requires s <= e
  requires e <= src.len()
  requires url_lut.len() >= 256usize
  requires cap <= dst.len()
{
  let mut op: usize = doff
  let mut p: usize = s
  while p < e {
    let b: u8 = src[p]
    if (url_lut[b as usize] & mask) != 0u8 {
      if op + 3usize > cap { return -1i64 }
      dst[op] = 37u8
      dst[op + 1usize] = upper_hex_char((b >> 4u8) & 15u8)
      dst[op + 2usize] = upper_hex_char(b & 15u8)
      op = op + 3usize
    } else {
      if op + 1usize > cap { return -1i64 }
      dst[op] = b
      op = op + 1usize
    }
    p = p + 1usize
  }
  (op - doff) as i64
}

fn parse_host(
  src: &[u8], s: usize, e: usize,
  is_opaque: bool, url_lut: &[u8],
  out: &mut [u8], ooff: usize, ocap: usize,
  tmp1: &mut [u8], tmp2: &mut [u8], cps: &mut [u32],
  v4_parts: &mut [u64], v6_addr: &mut [u16]
) -> i64
  requires v4_parts.len() >= 6usize
  requires v6_addr.len() >= 8usize
  requires url_lut.len() >= 256usize
  requires e <= src.len()
  requires ocap <= out.len()
{
  if e <= s { return 0i64 }
  if src[s] == 91u8 {
    if e - s < 2usize || src[e - 1usize] != 93u8 { return -1i64 }
    let em1: usize = e - 1usize
    if em1 > src.len() { return -1i64 }
    return parse_ipv6(src, s + 1usize, em1, out, ooff, ocap, v6_addr)
  }
  if is_opaque {
    for i in s..e {
      if (url_lut[src[i] as usize] & F_FORBID_HOST) != 0u8 { return -1i64 }
    }
    return percent_encode_append(src, s, e, F_C0, url_lut, out, ooff, ocap)
  }
  // Special domain: percent-decode, IDNA to ASCII, check forbidden domain chars, check IPv4
  let dlen_i: i64 = percent_decode(src, s, e, tmp1, tmp1.len())
  if dlen_i <= 0i64 { return -1i64 }
  let dlen: usize = dlen_i as usize

  // Fast check for non-ASCII or uppercase
  let mut has_non_ascii: bool = false
  for i in 0usize..dlen {
    if tmp1[i] >= 128u8 { has_non_ascii = true; break }
  }

  let mut alen: usize = 0usize
  if !has_non_ascii {
    if dlen > tmp2.len() { return -1i64 }
    for i in 0usize..dlen {
      let lb: u8 = lower_ascii(tmp1[i])
      if (url_lut[lb as usize] & F_FORBID_DOM) != 0u8 { return -1i64 }
      tmp2[i] = lb
    }
    alen = dlen
  } else {
    // Label-by-label IDNA ASCII conversion
    let mut p: usize = 0usize
    let mut op: usize = 0usize
    while p <= dlen {
      let ls: usize = p
      let mut label_non_ascii: bool = false
      while p < dlen && tmp1[p] != 46u8 {
        if tmp1[p] >= 128u8 { label_non_ascii = true }
        p = p + 1usize
      }
      let le: usize = p
      if op > 0usize {
        if op >= tmp2.len() { return -1i64 }
        tmp2[op] = 46u8
        op = op + 1usize
      }
      if !label_non_ascii {
        for k in ls..le {
          let lb: u8 = lower_ascii(tmp1[k])
          if (url_lut[lb as usize] & F_FORBID_DOM) != 0u8 { return -1i64 }
          if op >= tmp2.len() { return -1i64 }
          tmp2[op] = lb
          op = op + 1usize
        }
      } else {
        let pl: i64 = punycode_encode_label(tmp1, ls, le, tmp2, op, tmp2.len(), cps)
        if pl < 0i64 { return -1i64 }
        op = op + (pl as usize)
      }
      if p >= dlen { break }
      p = p + 1usize
    }
    alen = op
    // Check forbidden domain code points on resulting ASCII
    for i in 0usize..alen {
      if (url_lut[tmp2[i] as usize] & F_FORBID_DOM) != 0u8 { return -1i64 }
    }
  }

  if alen == 0usize { return -1i64 }
  if ends_in_ipv4_number(tmp2, 0usize, alen) {
    return parse_ipv4(tmp2, 0usize, alen, out, ooff, ocap, v4_parts)
  }
  if ooff + alen > ocap { return -1i64 }
  if alen > tmp2.len() - 0usize || ooff > out.len() || alen > out.len() - ooff { return -1i64 }
  copy_bytes(out, ooff, tmp2, 0usize, alen) as i64
}

// ============================================================================
// 5. Full WHATWG URL Parser & Relative Resolver
// ============================================================================

// Pure byte-comparison helpers (zero str_byte so par for workers are 100% pure & fast)
fn slice_eq_pat(b: &[u8], s: usize, l: usize, pat: &[u8], plen: usize) -> bool {
  if l != plen { return false }
  if s > b.len() || plen > pat.len() { return false }
  if b.len() - s < l { return false }
  for i in 0usize..l {
    if b[s + i] != pat[i] { return false }
  }
  true
}

fn slice_eq_pat_ci(b: &[u8], s: usize, l: usize, pat: &[u8], plen: usize) -> bool {
  if l != plen { return false }
  if s > b.len() || plen > pat.len() { return false }
  if b.len() - s < l { return false }
  for i in 0usize..l {
    if lower_ascii(b[s + i]) != pat[i] { return false }
  }
  true
}

fn is_lit_http(b: &[u8], s: usize, l: usize) -> bool {
  let pat = [104u8, 116u8, 116u8, 112u8]
  slice_eq_pat(b, s, l, &pat[0usize..4usize], 4usize)
}
fn is_lit_https(b: &[u8], s: usize, l: usize) -> bool {
  let pat = [104u8, 116u8, 116u8, 112u8, 115u8]
  slice_eq_pat(b, s, l, &pat[0usize..5usize], 5usize)
}
fn is_lit_ws(b: &[u8], s: usize, l: usize) -> bool {
  let pat = [119u8, 115u8]
  slice_eq_pat(b, s, l, &pat[0usize..2usize], 2usize)
}
fn is_lit_wss(b: &[u8], s: usize, l: usize) -> bool {
  let pat = [119u8, 115u8, 115u8]
  slice_eq_pat(b, s, l, &pat[0usize..3usize], 3usize)
}
fn is_lit_ftp(b: &[u8], s: usize, l: usize) -> bool {
  let pat = [102u8, 116u8, 112u8]
  slice_eq_pat(b, s, l, &pat[0usize..3usize], 3usize)
}
fn is_lit_file(b: &[u8], s: usize, l: usize) -> bool {
  let pat = [102u8, 105u8, 108u8, 101u8]
  slice_eq_pat(b, s, l, &pat[0usize..4usize], 4usize)
}
fn is_lit_localhost_ci(b: &[u8], s: usize, l: usize) -> bool {
  let pat = [108u8, 111u8, 99u8, 97u8, 108u8, 104u8, 111u8, 115u8, 116u8]
  slice_eq_pat_ci(b, s, l, &pat[0usize..9usize], 9usize)
}
fn is_lit_http11(b: &[u8], s: usize) -> bool {
  let pat = [72u8, 84u8, 84u8, 80u8, 47u8, 49u8, 46u8, 49u8]
  slice_eq_pat(b, s, 8usize, &pat[0usize..8usize], 8usize)
}
fn is_lit_http10(b: &[u8], s: usize) -> bool {
  let pat = [72u8, 84u8, 84u8, 80u8, 47u8, 49u8, 46u8, 48u8]
  slice_eq_pat(b, s, 8usize, &pat[0usize..8usize], 8usize)
}
fn is_lit_host_ci(b: &[u8], s: usize, l: usize) -> bool {
  let pat = [104u8, 111u8, 115u8, 116u8]
  slice_eq_pat_ci(b, s, l, &pat[0usize..4usize], 4usize)
}
fn is_lit_cl_ci(b: &[u8], s: usize, l: usize) -> bool {
  let pat = [99u8, 111u8, 110u8, 116u8, 101u8, 110u8, 116u8, 45u8, 108u8, 101u8, 110u8, 103u8, 116u8, 104u8]
  slice_eq_pat_ci(b, s, l, &pat[0usize..14usize], 14usize)
}
fn is_lit_te_ci(b: &[u8], s: usize, l: usize) -> bool {
  let pat = [116u8, 114u8, 97u8, 110u8, 115u8, 102u8, 101u8, 114u8, 45u8, 101u8, 110u8, 99u8, 111u8, 100u8, 105u8, 110u8, 103u8]
  slice_eq_pat_ci(b, s, l, &pat[0usize..17usize], 17usize)
}
fn is_lit_chunked_ci(b: &[u8], s: usize, l: usize) -> bool {
  let pat = [99u8, 104u8, 117u8, 110u8, 107u8, 101u8, 100u8]
  slice_eq_pat_ci(b, s, l, &pat[0usize..7usize], 7usize)
}
fn is_lit_te_other_ci(b: &[u8], s: usize, l: usize) -> bool {
  let p_gzip = [103u8, 122u8, 105u8, 112u8]
  let p_def = [100u8, 101u8, 102u8, 108u8, 97u8, 116u8, 101u8]
  let p_cmp = [99u8, 111u8, 109u8, 112u8, 114u8, 101u8, 115u8, 115u8]
  let p_xgz = [120u8, 45u8, 103u8, 122u8, 105u8, 112u8]
  slice_eq_pat_ci(b, s, l, &p_gzip[0usize..4usize], 4usize) ||
  slice_eq_pat_ci(b, s, l, &p_def[0usize..7usize], 7usize) ||
  slice_eq_pat_ci(b, s, l, &p_cmp[0usize..8usize], 8usize) ||
  slice_eq_pat_ci(b, s, l, &p_xgz[0usize..6usize], 6usize)
}
fn slices_eq(a: &[u8], as0: usize, al: usize, b: &[u8], bs0: usize, bl: usize) -> bool
  requires as0 <= a.len()
  requires al <= a.len() - as0
  requires bs0 <= b.len()
  requires bl <= b.len() - bs0
{
  if al != bl { return false }
  for i in 0usize..al {
    if a[as0 + i] != b[bs0 + i] { return false }
  }
  true
}

fn scheme_default_port(buf: &[u8], s: usize, l: usize) -> i32 {
  if is_lit_http(buf, s, l) || is_lit_ws(buf, s, l) { return 80i32 }
  if is_lit_https(buf, s, l) || is_lit_wss(buf, s, l) { return 443i32 }
  if is_lit_ftp(buf, s, l) { return 21i32 }
  -1i32
}

fn is_special_scheme(buf: &[u8], s: usize, l: usize) -> bool {
  is_lit_http(buf, s, l) || is_lit_https(buf, s, l) ||
  is_lit_ws(buf, s, l) || is_lit_wss(buf, s, l) ||
  is_lit_ftp(buf, s, l) || is_lit_file(buf, s, l)
}

fn is_single_dot_seg(src: &[u8], s: usize, e: usize) -> bool
  requires s <= e
  requires e <= src.len()
{
  let l: usize = e - s
  let p1 = [46u8]
  let p3 = [37u8, 50u8, 101u8]
  let p3u = [37u8, 50u8, 69u8]
  if l == 1usize { return slice_eq_pat(src, s, 1usize, &p1[0usize..1usize], 1usize) }
  if l == 3usize {
    return slice_eq_pat(src, s, 3usize, &p3[0usize..3usize], 3usize) ||
           slice_eq_pat(src, s, 3usize, &p3u[0usize..3usize], 3usize)
  }
  false
}

fn is_double_dot_seg(src: &[u8], s: usize, e: usize) -> bool
  requires s <= e
  requires e <= src.len()
{
  let l: usize = e - s
  if l == 2usize {
    let p2 = [46u8, 46u8]
    return slice_eq_pat(src, s, 2usize, &p2[0usize..2usize], 2usize)
  }
  if l == 4usize {
    let p4a = [46u8, 37u8, 50u8, 101u8]
    let p4b = [46u8, 37u8, 50u8, 69u8]
    let p4c = [37u8, 50u8, 101u8, 46u8]
    let p4d = [37u8, 50u8, 69u8, 46u8]
    return slice_eq_pat(src, s, 4usize, &p4a[0usize..4usize], 4usize) ||
           slice_eq_pat(src, s, 4usize, &p4b[0usize..4usize], 4usize) ||
           slice_eq_pat(src, s, 4usize, &p4c[0usize..4usize], 4usize) ||
           slice_eq_pat(src, s, 4usize, &p4d[0usize..4usize], 4usize)
  }
  if l == 6usize {
    let p6a = [37u8, 50u8, 101u8, 37u8, 50u8, 101u8]
    let p6b = [37u8, 50u8, 101u8, 37u8, 50u8, 69u8]
    let p6c = [37u8, 50u8, 69u8, 37u8, 50u8, 101u8]
    let p6d = [37u8, 50u8, 69u8, 37u8, 50u8, 69u8]
    return slice_eq_pat(src, s, 6usize, &p6a[0usize..6usize], 6usize) ||
           slice_eq_pat(src, s, 6usize, &p6b[0usize..6usize], 6usize) ||
           slice_eq_pat(src, s, 6usize, &p6c[0usize..6usize], 6usize) ||
           slice_eq_pat(src, s, 6usize, &p6d[0usize..6usize], 6usize)
  }
  false
}

fn parse_port_str(src: &[u8], s: usize, e: usize, def_port: i32, out: &mut [u8], ooff: usize, ocap: usize) -> i64 {
  if e <= s { return 0i64 }
  let mut val: u64 = 0u64
  for i in s..e {
    let b: u8 = src[i]
    if !is_ascii_digit(b) { return -1i64 }
    val = val * 10u64 + ((b - 48u8) as u64)
    if val > 65535u64 { return -1i64 }
  }
  if def_port >= 0i32 && (val as i32) == def_port { return 0i64 }
  if ooff + 8usize > ocap { return -1i64 }
  write_u64_dec(out, ooff, val) as i64
}

// Parse & normalize hierarchical path into dst[doff..], returning length
fn build_hier_path(
  base_path: &[u8], bp_s: usize, bp_l: usize, use_base_dir: bool,
  rel_src: &[u8], rs: usize, re: usize,
  is_special: bool, url_lut: &[u8],
  dst: &mut [u8], doff: usize, cap: usize,
  seg_buf: &mut [u8], seg_off: &mut [usize], seg_len: &mut [usize]
) -> i64
  requires url_lut.len() >= 256usize
  requires re <= rel_src.len()
  requires bp_s + bp_l <= base_path.len()
  requires cap <= dst.len()
{
  let mut nseg: usize = 0usize
  let mut sbuf_used: usize = 0usize
  let max_segs: usize = seg_off.len()
  let sbuf_cap: usize = seg_buf.len()

  // Seed segments from base_path (already percent-encoded, starts with '/')
  if use_base_dir && bp_l > 0usize {
    let mut p: usize = bp_s
    let bend: usize = bp_s + bp_l
    if p < bend && base_path[p] == 47u8 { p = p + 1usize }
    while p < bend {
      let ss: usize = p
      while p < bend && base_path[p] != 47u8 { p = p + 1usize }
      let sl: usize = p - ss
      if nseg >= max_segs || sbuf_used + sl > sbuf_cap { return -1i64 }
      if ss > base_path.len() || sl > base_path.len() - ss || sbuf_used > seg_buf.len() || sl > seg_buf.len() - sbuf_used {
        return -1i64
      }
      let _cb: usize = copy_bytes(seg_buf, sbuf_used, base_path, ss, sl)
      seg_off[nseg] = sbuf_used
      seg_len[nseg] = sl
      sbuf_used = sbuf_used + sl
      nseg = nseg + 1usize
      if p < bend && base_path[p] == 47u8 { p = p + 1usize }
    }
    // Pop last segment (filename) unless base ended with '/' (in which case last was empty or already dir)
    if bp_l > 1usize && base_path[bend - 1usize] != 47u8 && nseg > 0usize {
      nseg = nseg - 1usize
    }
  }

  // Process rel_src segments
  let mut p: usize = rs
  let mut trailing_slash: bool = false
  if p < re && (rel_src[p] == 47u8 || (is_special && rel_src[p] == 92u8)) {
    p = p + 1usize
    if p == re { trailing_slash = true }
  }
  while p <= re {
    if p == re && rs == re { break }
    let ss: usize = p
    while p < re && rel_src[p] != 47u8 && !(is_special && rel_src[p] == 92u8) {
      p = p + 1usize
    }
    let at_end: bool = p >= re
    if ss > p || p > rel_src.len() { return -1i64 }
    if is_double_dot_seg(rel_src, ss, p) {
      if nseg > 0usize { nseg = nseg - 1usize }
      if at_end { trailing_slash = true }
    } else if is_single_dot_seg(rel_src, ss, p) {
      if at_end { trailing_slash = true }
    } else {
      if at_end && p == ss {
        // Trailing slash after previous segment
        trailing_slash = true
      } else {
        if sbuf_cap > seg_buf.len() { return -1i64 }
        let el: i64 = percent_encode_append(rel_src, ss, p, F_PATH, url_lut, seg_buf, sbuf_used, sbuf_cap)
        if el < 0i64 || nseg >= max_segs { return -1i64 }
        seg_off[nseg] = sbuf_used
        seg_len[nseg] = el as usize
        sbuf_used = sbuf_used + (el as usize)
        nseg = nseg + 1usize
        trailing_slash = false
      }
    }
    if at_end { break }
    p = p + 1usize
  }

  let mut op: usize = doff
  if nseg == 0usize {
    if op + 1usize > cap { return -1i64 }
    dst[op] = 47u8
    return 1i64
  }
  for i in 0usize..nseg {
    if op + 1usize + seg_len[i] > cap { return -1i64 }
    dst[op] = 47u8
    op = op + 1usize
    let so: usize = seg_off[i]
    let sl: usize = seg_len[i]
    if copy_bytes_ok(dst, op, seg_buf, so, sl) < 0i64 {
      return -1i64
    }
    op = op + sl
  }
  if trailing_slash {
    if op + 1usize > cap { return -1i64 }
    dst[op] = 47u8
    op = op + 1usize
  }
  (op - doff) as i64
}

// Core WHATWG URL parser (if has_base is true, base_buf + base_meta holds already-parsed base URL)
// Uses caller-owned reusable stage buffers (zero per-URL region allocations!)
fn url_parse_core(
  raw_in: &[u8], raw_len: usize,
  has_base: bool, base_buf: &[u8], base_meta: &[usize],
  url_lut: &[u8],
  out_buf: &mut [u8], out_meta: &mut [usize],
  clean: &mut [u8], tmp1: &mut [u8], tmp2: &mut [u8],
  seg_buf: &mut [u8], seg_off: &mut [usize], seg_len: &mut [usize],
  cps: &mut [u32],
  sch_b: &mut [u8], usr_b: &mut [u8], pwd_b: &mut [u8], hst_b: &mut [u8],
  prt_b: &mut [u8], pth_b: &mut [u8], qry_b: &mut [u8], hsh_b: &mut [u8],
  v4_parts: &mut [u64], v6_addr: &mut [u16]
) -> i32
  requires v4_parts.len() >= 6usize
  requires v6_addr.len() >= 8usize
  requires base_meta.len() >= 26usize
  requires out_meta.len() >= 26usize
  requires url_lut.len() >= 256usize
{
  if pth_b.len() < 2048usize || usr_b.len() < 512usize || pwd_b.len() < 512usize || hst_b.len() < 1024usize || prt_b.len() < 16usize || qry_b.len() < 2048usize || hsh_b.len() < 1024usize {
    return ERR_CAPACITY
  }
  // Step 1: Trim leading/trailing C0 & space (<= 0x20), then strip TAB(9), LF(10), CR(13)
  let mut ts: usize = 0usize
  let mut te: usize = raw_len
  while ts < te && raw_in[ts] <= 32u8 { ts = ts + 1usize }
  while te > ts && raw_in[te - 1usize] <= 32u8 { te = te - 1usize }
  let mut clen: usize = 0usize
  for i in ts..te {
    let b: u8 = raw_in[i]
    if b != 9u8 && b != 10u8 && b != 13u8 {
      if clen >= clean.len() { return ERR_CAPACITY }
      clean[clen] = b
      clen = clen + 1usize
    }
  }

  // Step 2: Check for scheme prefix
  let mut has_scheme: bool = false
  let mut scheme_end: usize = 0usize
  if clen > 0usize && is_ascii_alpha(clean[0usize]) {
    let mut k: usize = 1usize
    while k < clen && is_scheme_char(clean[k]) { k = k + 1usize }
    if k < clen && clean[k] == 58u8 {
      has_scheme = true
      scheme_end = k
    }
  }

  let mut sch_l: usize = 0usize
  let mut usr_l: usize = 0usize
  let mut pwd_l: usize = 0usize
  let mut hst_l: usize = 0usize
  let mut prt_l: usize = 0usize
  let mut pth_l: usize = 0usize
  let mut qry_l: usize = 0usize
  let mut hsh_l: usize = 0usize

    let mut has_auth: bool = false
    let mut has_q: bool = false
    let mut has_h: bool = false
    let mut is_spec: bool = false
    let mut is_file: bool = false
    let mut opaque_path: bool = false

    let mut p: usize = 0usize
    let mut parse_auth: bool = false
    let mut parse_path_from_p: bool = false
    let mut use_base_dir: bool = false
    let mut parse_qf_only: bool = false

    if has_scheme {
      if scheme_end > 63usize { return ERR_INVALID_URL }
      for i in 0usize..scheme_end { sch_b[i] = lower_ascii(clean[i]) }
      sch_l = scheme_end
      is_spec = is_special_scheme(sch_b, 0usize, sch_l)
      is_file = is_lit_file(sch_b, 0usize, sch_l)
      p = scheme_end + 1usize

      if is_file {
        has_auth = true
        if p + 1usize < clen {
          let c0: u8 = clean[p]
          let c1: u8 = clean[p + 1usize]
          if (c0 == 47u8 || c0 == 92u8) && (c1 == 47u8 || c1 == 92u8) {
            p = p + 2usize
            // Parse optional file host up to /, \, ?, #
            let hs: usize = p
            while p < clen {
              let ch: u8 = clean[p]
              if ch == 47u8 || ch == 92u8 || ch == 63u8 || ch == 35u8 { break }
              p = p + 1usize
            }
            if p > hs {
              if !is_lit_localhost_ci(clean, hs, p - hs) {
                if p > clean.len() { return ERR_INVALID_URL }
                let hl: i64 = parse_host(clean, hs, p, false, url_lut, hst_b, 0usize, 1024usize, tmp1, tmp2, cps, v4_parts, v6_addr)
                if hl < 0i64 { return ERR_INVALID_URL }
                hst_l = hl as usize
              }
            }
          }
        }
        parse_path_from_p = true
      } else if is_spec {
        // Check if same-scheme relative against special base (no // or \\)
        let starts_slash: bool = if p < clen { let c0: u8 = clean[p]; c0 == 47u8 || c0 == 92u8 } else { false }
        let starts_two_slash: bool = if p + 1usize < clen {
          let c0: u8 = clean[p]
          let c1: u8 = clean[p + 1usize]
          (c0 == 47u8 || c0 == 92u8) && (c1 == 47u8 || c1 == 92u8)
        } else { false }
        let bm_ps: usize = base_meta[4usize]
        let same_as_base: bool = has_base && base_meta[24usize] != 0usize &&
          (base_meta[5usize] == sch_l + 1usize) &&
          (if bm_ps <= base_buf.len() && sch_l <= base_buf.len() - bm_ps && sch_l <= sch_b.len() - 0usize {
            slices_eq(base_buf, bm_ps, sch_l, sch_b, 0usize, sch_l)
          } else {
            false
          })

        if !starts_two_slash && same_as_base {
          // Copy base authority & resolve relative path
          has_auth = true
          let _cb_68090: i64 = copy_bytes_ok(usr_b, 0usize, base_buf, base_meta[6usize], base_meta[7usize]); if _cb_68090 < 0i64 { return ERR_CAPACITY }; usr_l = _cb_68090 as usize
          let _cb_25521: i64 = copy_bytes_ok(pwd_b, 0usize, base_buf, base_meta[8usize], base_meta[9usize]); if _cb_25521 < 0i64 { return ERR_CAPACITY }; pwd_l = _cb_25521 as usize
          let _cb_80128: i64 = copy_bytes_ok(hst_b, 0usize, base_buf, base_meta[12usize], base_meta[13usize]); if _cb_80128 < 0i64 { return ERR_CAPACITY }; hst_l = _cb_80128 as usize
          let _cb_69390: i64 = copy_bytes_ok(prt_b, 0usize, base_buf, base_meta[14usize], base_meta[15usize]); if _cb_69390 < 0i64 { return ERR_CAPACITY }; prt_l = _cb_69390 as usize
          if !starts_slash { use_base_dir = true }
          parse_path_from_p = true
        } else {
          // Special authority slashes state: skip any / or \
          while p < clen {
            let ch: u8 = clean[p]
            if ch != 47u8 && ch != 92u8 { break }
            p = p + 1usize
          }
          has_auth = true
          parse_auth = true
        }
      } else {
        // Non-special scheme
        if p + 1usize < clen && clean[p] == 47u8 && clean[p + 1usize] == 47u8 {
          p = p + 2usize
          has_auth = true
          parse_auth = true
        } else {
          // Opaque path
          opaque_path = true
          let ps: usize = p
          while p < clen && clean[p] != 63u8 && clean[p] != 35u8 { p = p + 1usize }
          if ps > p || p > clean.len() { return ERR_CAPACITY }
          let pl: i64 = percent_encode_append(clean, ps, p, F_C0, url_lut, pth_b, 0usize, 2048usize)
          if pl < 0i64 { return ERR_CAPACITY }
          pth_l = pl as usize
          parse_qf_only = true
        }
      }
    } else {
      // No scheme -> MUST have base URL
      if !has_base { return ERR_INVALID_URL }
      // Copy scheme from base (without trailing ':')
      sch_l = base_meta[5usize] - 1usize
      if copy_bytes_ok(sch_b, 0usize, base_buf, base_meta[4usize], sch_l) < 0i64 { return ERR_CAPACITY }
      is_spec = base_meta[24usize] != 0usize
      is_file = is_lit_file(sch_b, 0usize, sch_l)
      has_auth = base_meta[25usize] == 0usize

      if clen == 0usize {
        // Empty input: keep base up to query, drop hash
        let _cb_68090: i64 = copy_bytes_ok(usr_b, 0usize, base_buf, base_meta[6usize], base_meta[7usize]); if _cb_68090 < 0i64 { return ERR_CAPACITY }; usr_l = _cb_68090 as usize
        let _cb_25521: i64 = copy_bytes_ok(pwd_b, 0usize, base_buf, base_meta[8usize], base_meta[9usize]); if _cb_25521 < 0i64 { return ERR_CAPACITY }; pwd_l = _cb_25521 as usize
        let _cb_80128: i64 = copy_bytes_ok(hst_b, 0usize, base_buf, base_meta[12usize], base_meta[13usize]); if _cb_80128 < 0i64 { return ERR_CAPACITY }; hst_l = _cb_80128 as usize
        let _cb_69390: i64 = copy_bytes_ok(prt_b, 0usize, base_buf, base_meta[14usize], base_meta[15usize]); if _cb_69390 < 0i64 { return ERR_CAPACITY }; prt_l = _cb_69390 as usize
        let _cb_49669: i64 = copy_bytes_ok(pth_b, 0usize, base_buf, base_meta[16usize], base_meta[17usize]); if _cb_49669 < 0i64 { return ERR_CAPACITY }; pth_l = _cb_49669 as usize
        if base_meta[22usize] != 0usize {
          has_q = true
          if base_meta[19usize] > 1usize {
            let _cb_43135: i64 = copy_bytes_ok(qry_b, 0usize, base_buf, base_meta[18usize] + 1usize, base_meta[19usize] - 1usize); if _cb_43135 < 0i64 { return ERR_CAPACITY }; qry_l = _cb_43135 as usize
          }
        }
        opaque_path = base_meta[25usize] != 0usize
      } else if clean[0usize] == 35u8 {
        // Fragment only
        let _cb_68090: i64 = copy_bytes_ok(usr_b, 0usize, base_buf, base_meta[6usize], base_meta[7usize]); if _cb_68090 < 0i64 { return ERR_CAPACITY }; usr_l = _cb_68090 as usize
        let _cb_25521: i64 = copy_bytes_ok(pwd_b, 0usize, base_buf, base_meta[8usize], base_meta[9usize]); if _cb_25521 < 0i64 { return ERR_CAPACITY }; pwd_l = _cb_25521 as usize
        let _cb_80128: i64 = copy_bytes_ok(hst_b, 0usize, base_buf, base_meta[12usize], base_meta[13usize]); if _cb_80128 < 0i64 { return ERR_CAPACITY }; hst_l = _cb_80128 as usize
        let _cb_69390: i64 = copy_bytes_ok(prt_b, 0usize, base_buf, base_meta[14usize], base_meta[15usize]); if _cb_69390 < 0i64 { return ERR_CAPACITY }; prt_l = _cb_69390 as usize
        let _cb_49669: i64 = copy_bytes_ok(pth_b, 0usize, base_buf, base_meta[16usize], base_meta[17usize]); if _cb_49669 < 0i64 { return ERR_CAPACITY }; pth_l = _cb_49669 as usize
        if base_meta[22usize] != 0usize {
          has_q = true
          if base_meta[19usize] > 1usize {
            let _cb_43135: i64 = copy_bytes_ok(qry_b, 0usize, base_buf, base_meta[18usize] + 1usize, base_meta[19usize] - 1usize); if _cb_43135 < 0i64 { return ERR_CAPACITY }; qry_l = _cb_43135 as usize
          }
        }
        opaque_path = base_meta[25usize] != 0usize
        p = 0usize
        parse_qf_only = true
      } else if clean[0usize] == 63u8 {
        // Query only
        let _cb_68090: i64 = copy_bytes_ok(usr_b, 0usize, base_buf, base_meta[6usize], base_meta[7usize]); if _cb_68090 < 0i64 { return ERR_CAPACITY }; usr_l = _cb_68090 as usize
        let _cb_25521: i64 = copy_bytes_ok(pwd_b, 0usize, base_buf, base_meta[8usize], base_meta[9usize]); if _cb_25521 < 0i64 { return ERR_CAPACITY }; pwd_l = _cb_25521 as usize
        let _cb_80128: i64 = copy_bytes_ok(hst_b, 0usize, base_buf, base_meta[12usize], base_meta[13usize]); if _cb_80128 < 0i64 { return ERR_CAPACITY }; hst_l = _cb_80128 as usize
        let _cb_69390: i64 = copy_bytes_ok(prt_b, 0usize, base_buf, base_meta[14usize], base_meta[15usize]); if _cb_69390 < 0i64 { return ERR_CAPACITY }; prt_l = _cb_69390 as usize
        let _cb_49669: i64 = copy_bytes_ok(pth_b, 0usize, base_buf, base_meta[16usize], base_meta[17usize]); if _cb_49669 < 0i64 { return ERR_CAPACITY }; pth_l = _cb_49669 as usize
        opaque_path = base_meta[25usize] != 0usize
        p = 0usize
        parse_qf_only = true
      } else if clen >= 2usize && (clean[0usize] == 47u8 || (is_spec && clean[0usize] == 92u8)) &&
                (clean[1usize] == 47u8 || (is_spec && clean[1usize] == 92u8)) {
        // Scheme-relative //host/path
        p = 2usize
        has_auth = true
        parse_auth = true
      } else if clean[0usize] == 47u8 || (is_spec && clean[0usize] == 92u8) {
        // Root-relative /path or \path
        let _cb_68090: i64 = copy_bytes_ok(usr_b, 0usize, base_buf, base_meta[6usize], base_meta[7usize]); if _cb_68090 < 0i64 { return ERR_CAPACITY }; usr_l = _cb_68090 as usize
        let _cb_25521: i64 = copy_bytes_ok(pwd_b, 0usize, base_buf, base_meta[8usize], base_meta[9usize]); if _cb_25521 < 0i64 { return ERR_CAPACITY }; pwd_l = _cb_25521 as usize
        let _cb_80128: i64 = copy_bytes_ok(hst_b, 0usize, base_buf, base_meta[12usize], base_meta[13usize]); if _cb_80128 < 0i64 { return ERR_CAPACITY }; hst_l = _cb_80128 as usize
        let _cb_69390: i64 = copy_bytes_ok(prt_b, 0usize, base_buf, base_meta[14usize], base_meta[15usize]); if _cb_69390 < 0i64 { return ERR_CAPACITY }; prt_l = _cb_69390 as usize
        p = 0usize
        parse_path_from_p = true
      } else {
        // Path-relative
        if base_meta[25usize] != 0usize { return ERR_INVALID_URL }
        let _cb_68090: i64 = copy_bytes_ok(usr_b, 0usize, base_buf, base_meta[6usize], base_meta[7usize]); if _cb_68090 < 0i64 { return ERR_CAPACITY }; usr_l = _cb_68090 as usize
        let _cb_25521: i64 = copy_bytes_ok(pwd_b, 0usize, base_buf, base_meta[8usize], base_meta[9usize]); if _cb_25521 < 0i64 { return ERR_CAPACITY }; pwd_l = _cb_25521 as usize
        let _cb_80128: i64 = copy_bytes_ok(hst_b, 0usize, base_buf, base_meta[12usize], base_meta[13usize]); if _cb_80128 < 0i64 { return ERR_CAPACITY }; hst_l = _cb_80128 as usize
        let _cb_69390: i64 = copy_bytes_ok(prt_b, 0usize, base_buf, base_meta[14usize], base_meta[15usize]); if _cb_69390 < 0i64 { return ERR_CAPACITY }; prt_l = _cb_69390 as usize
        p = 0usize
        use_base_dir = true
        parse_path_from_p = true
      }
    }

    // Parse authority if requested
    if parse_auth {
      let auth_s: usize = p
      while p < clen && clean[p] != 47u8 && clean[p] != 63u8 && clean[p] != 35u8 &&
            !(is_spec && clean[p] == 92u8) {
        p = p + 1usize
      }
      let auth_e: usize = p
      // Find last '@' for userinfo
      let mut at_pos: i64 = -1i64
      for i in auth_s..auth_e {
        if clean[i] == 64u8 { at_pos = i as i64 }
      }
      let mut host_s: usize = auth_s
      if at_pos >= 0i64 {
        let atu: usize = at_pos as usize
        let mut col: usize = atu
        for i in auth_s..atu {
          if clean[i] == 58u8 { col = i; break }
        }
        if auth_s > col || col > clean.len() { return ERR_CAPACITY }
        let ul: i64 = percent_encode_append(clean, auth_s, col, F_USERINFO, url_lut, usr_b, 0usize, 512usize)
        if ul < 0i64 { return ERR_CAPACITY }
        usr_l = ul as usize
        if col < atu {
          if col + 1usize > atu || atu > clean.len() { return ERR_CAPACITY }
          let pl: i64 = percent_encode_append(clean, col + 1usize, atu, F_USERINFO, url_lut, pwd_b, 0usize, 512usize)
          if pl < 0i64 { return ERR_CAPACITY }
          pwd_l = pl as usize
        }
        host_s = atu + 1usize
      }

      // Split host and port (respecting [ipv6])
      let mut host_e: usize = auth_e
      let mut port_s: usize = auth_e
      let mut has_port_colon: bool = false
      if host_s < auth_e && clean[host_s] == 91u8 {
        let mut rb: usize = host_s
        while rb < auth_e && clean[rb] != 93u8 { rb = rb + 1usize }
        if rb >= auth_e { return ERR_INVALID_URL }
        host_e = rb + 1usize
        if host_e < auth_e {
          if clean[host_e] != 58u8 { return ERR_INVALID_URL }
          has_port_colon = true
          port_s = host_e + 1usize
        }
      } else {
        for i in host_s..auth_e {
          if clean[i] == 58u8 {
            host_e = i
            has_port_colon = true
            port_s = i + 1usize
            break
          }
        }
      }

      if host_e == host_s {
        if is_spec && !is_file { return ERR_INVALID_URL }
        if usr_l > 0usize || pwd_l > 0usize || has_port_colon { return ERR_INVALID_URL }
      } else {
        if host_e > clean.len() { return ERR_INVALID_URL }
        let hl: i64 = parse_host(clean, host_s, host_e, !is_spec, url_lut, hst_b, 0usize, 1024usize, tmp1, tmp2, cps, v4_parts, v6_addr)
        if hl < 0i64 { return ERR_INVALID_URL }
        hst_l = hl as usize
      }

      if has_port_colon {
        let def_p: i32 = scheme_default_port(sch_b, 0usize, sch_l)
        let prl: i64 = parse_port_str(clean, port_s, auth_e, def_p, prt_b, 0usize, 16usize)
        if prl < 0i64 { return ERR_INVALID_URL }
        prt_l = prl as usize
      }
      parse_path_from_p = true
    }

    // Parse hierarchical path
    if parse_path_from_p {
      let ps: usize = p
      while p < clen {
        let ch: u8 = clean[p]
        if ch == 63u8 || ch == 35u8 { break }
        p = p + 1usize
      }
      let pe: usize = p
      if !is_spec && !use_base_dir && pe == ps {
        pth_l = 0usize
      } else {
        let bm_pths: usize = base_meta[16usize]
        let bm_pthl: usize = base_meta[17usize]
        if pe > clean.len() || bm_pths + bm_pthl > base_buf.len() { return ERR_INVALID_URL }
        let pl: i64 = build_hier_path(
          base_buf, bm_pths, bm_pthl, use_base_dir,
          clean, ps, pe, is_spec, url_lut, pth_b, 0usize, 2048usize,
          seg_buf, seg_off, seg_len
        )
        if pl < 0i64 { return ERR_INVALID_URL }
        pth_l = pl as usize
      }
      parse_qf_only = true
    }

    // Parse ?query and #fragment
    if parse_qf_only {
      if p < clen && clean[p] == 63u8 {
        has_q = true
        p = p + 1usize
        let qs: usize = p
        while p < clen && clean[p] != 35u8 { p = p + 1usize }
        let qmask: u8 = if is_spec { F_SQUERY } else { F_QUERY }
        if qs > p || p > clean.len() { return ERR_CAPACITY }
        let ql: i64 = percent_encode_append(clean, qs, p, qmask, url_lut, qry_b, 0usize, 2048usize)
        if ql < 0i64 { return ERR_CAPACITY }
        qry_l = ql as usize
      }
      if p < clen && clean[p] == 35u8 {
        has_h = true
        p = p + 1usize
        if p > clen || clen > clean.len() { return ERR_CAPACITY }
        let hl: i64 = percent_encode_append(clean, p, clen, F_FRAG, url_lut, hsh_b, 0usize, 1024usize)
        if hl < 0i64 { return ERR_CAPACITY }
        hsh_l = hl as usize
      }
    }

    // Serialize all canonical fields into out_buf + out_meta
    let mut op: usize = 0usize
    let cap: usize = out_buf.len()

    // 1. href
    let href_s: usize = op
    if op + sch_l + 1usize > cap { return ERR_CAPACITY }
    let _co_85483: i64 = copy_bytes_ok(out_buf, op, sch_b, 0usize, sch_l); if _co_85483 < 0i64 { return ERR_CAPACITY }; op = op + (_co_85483 as usize)
    out_buf[op] = 58u8; op = op + 1usize
    if has_auth {
      if op + 2usize > cap { return ERR_CAPACITY }
      out_buf[op] = 47u8; out_buf[op + 1usize] = 47u8; op = op + 2usize
      if usr_l > 0usize || pwd_l > 0usize {
        if op + usr_l + pwd_l + 2usize > cap { return ERR_CAPACITY }
        let _co_98839: i64 = copy_bytes_ok(out_buf, op, usr_b, 0usize, usr_l); if _co_98839 < 0i64 { return ERR_CAPACITY }; op = op + (_co_98839 as usize)
        if pwd_l > 0usize {
          out_buf[op] = 58u8; op = op + 1usize
          let _co_58797: i64 = copy_bytes_ok(out_buf, op, pwd_b, 0usize, pwd_l); if _co_58797 < 0i64 { return ERR_CAPACITY }; op = op + (_co_58797 as usize)
        }
        out_buf[op] = 64u8; op = op + 1usize
      }
      if op + hst_l + prt_l + 1usize > cap { return ERR_CAPACITY }
      let _co_63900: i64 = copy_bytes_ok(out_buf, op, hst_b, 0usize, hst_l); if _co_63900 < 0i64 { return ERR_CAPACITY }; op = op + (_co_63900 as usize)
      if prt_l > 0usize {
        out_buf[op] = 58u8; op = op + 1usize
        let _co_60347: i64 = copy_bytes_ok(out_buf, op, prt_b, 0usize, prt_l); if _co_60347 < 0i64 { return ERR_CAPACITY }; op = op + (_co_60347 as usize)
      }
    }
    if op + pth_l + qry_l + hsh_l + 2usize > cap { return ERR_CAPACITY }
    let _co_94286: i64 = copy_bytes_ok(out_buf, op, pth_b, 0usize, pth_l); if _co_94286 < 0i64 { return ERR_CAPACITY }; op = op + (_co_94286 as usize)
    if has_q {
      out_buf[op] = 63u8; op = op + 1usize
      let _co_93530: i64 = copy_bytes_ok(out_buf, op, qry_b, 0usize, qry_l); if _co_93530 < 0i64 { return ERR_CAPACITY }; op = op + (_co_93530 as usize)
    }
    if has_h {
      out_buf[op] = 35u8; op = op + 1usize
      let _co_81289: i64 = copy_bytes_ok(out_buf, op, hsh_b, 0usize, hsh_l); if _co_81289 < 0i64 { return ERR_CAPACITY }; op = op + (_co_81289 as usize)
    }
    let href_l: usize = op - href_s

    // 2. origin
    let orig_s: usize = op
    if is_spec && !is_file {
      if op + sch_l + 3usize + hst_l + prt_l + 1usize > cap { return ERR_CAPACITY }
      let _co_85483: i64 = copy_bytes_ok(out_buf, op, sch_b, 0usize, sch_l); if _co_85483 < 0i64 { return ERR_CAPACITY }; op = op + (_co_85483 as usize)
      out_buf[op] = 58u8; out_buf[op + 1usize] = 47u8; out_buf[op + 2usize] = 47u8; op = op + 3usize
      let _co_63900: i64 = copy_bytes_ok(out_buf, op, hst_b, 0usize, hst_l); if _co_63900 < 0i64 { return ERR_CAPACITY }; op = op + (_co_63900 as usize)
      if prt_l > 0usize {
        out_buf[op] = 58u8; op = op + 1usize
        let _co_60347: i64 = copy_bytes_ok(out_buf, op, prt_b, 0usize, prt_l); if _co_60347 < 0i64 { return ERR_CAPACITY }; op = op + (_co_60347 as usize)
      }
    } else {
      if op + 4usize > cap { return ERR_CAPACITY }
      out_buf[op] = 110u8; out_buf[op + 1usize] = 117u8; out_buf[op + 2usize] = 108u8; out_buf[op + 3usize] = 108u8
      op = op + 4usize
    }
    let orig_l: usize = op - orig_s

    // 3. protocol ("scheme:")
    let proto_s: usize = op
    if op + sch_l + 1usize > cap { return ERR_CAPACITY }
    let _co_85483: i64 = copy_bytes_ok(out_buf, op, sch_b, 0usize, sch_l); if _co_85483 < 0i64 { return ERR_CAPACITY }; op = op + (_co_85483 as usize)
    out_buf[op] = 58u8; op = op + 1usize
    let proto_l: usize = op - proto_s

    // 4. username & password
    let user_s: usize = op
    if op + usr_l > cap { return ERR_CAPACITY }
    let _co_98839: i64 = copy_bytes_ok(out_buf, op, usr_b, 0usize, usr_l); if _co_98839 < 0i64 { return ERR_CAPACITY }; op = op + (_co_98839 as usize)
    let pass_s: usize = op
    if op + pwd_l > cap { return ERR_CAPACITY }
    let _co_58797: i64 = copy_bytes_ok(out_buf, op, pwd_b, 0usize, pwd_l); if _co_58797 < 0i64 { return ERR_CAPACITY }; op = op + (_co_58797 as usize)

    // 5. host ("hostname[:port]") & hostname & port
    let host_s: usize = op
    if op + hst_l + prt_l + 1usize > cap { return ERR_CAPACITY }
    let _co_63900: i64 = copy_bytes_ok(out_buf, op, hst_b, 0usize, hst_l); if _co_63900 < 0i64 { return ERR_CAPACITY }; op = op + (_co_63900 as usize)
    if prt_l > 0usize {
      out_buf[op] = 58u8; op = op + 1usize
      let _co_60347: i64 = copy_bytes_ok(out_buf, op, prt_b, 0usize, prt_l); if _co_60347 < 0i64 { return ERR_CAPACITY }; op = op + (_co_60347 as usize)
    }
    let host_l: usize = op - host_s
    let hname_s: usize = host_s
    let hname_l: usize = hst_l
    let port_s: usize = if prt_l > 0usize { host_s + hst_l + 1usize } else { op }
    let port_l: usize = prt_l

    // 6. pathname
    let path_s: usize = op
    if op + pth_l > cap { return ERR_CAPACITY }
    let _co_94286: i64 = copy_bytes_ok(out_buf, op, pth_b, 0usize, pth_l); if _co_94286 < 0i64 { return ERR_CAPACITY }; op = op + (_co_94286 as usize)

    // 7. search (empty if qry_l == 0, else "?" + qry)
    let search_s: usize = op
    let mut search_l: usize = 0usize
    if has_q && qry_l > 0usize {
      if op + 1usize + qry_l > cap { return ERR_CAPACITY }
      out_buf[op] = 63u8; op = op + 1usize
      let _co_93530: i64 = copy_bytes_ok(out_buf, op, qry_b, 0usize, qry_l); if _co_93530 < 0i64 { return ERR_CAPACITY }; op = op + (_co_93530 as usize)
      search_l = 1usize + qry_l
    }

    // 8. hash (empty if hsh_l == 0, else "#" + hsh)
    let hash_s: usize = op
    let mut hash_l: usize = 0usize
    if has_h && hsh_l > 0usize {
      if op + 1usize + hsh_l > cap { return ERR_CAPACITY }
      out_buf[op] = 35u8; op = op + 1usize
      let _co_81289: i64 = copy_bytes_ok(out_buf, op, hsh_b, 0usize, hsh_l); if _co_81289 < 0i64 { return ERR_CAPACITY }; op = op + (_co_81289 as usize)
      hash_l = 1usize + hsh_l
    }

    out_meta[0usize] = href_s; out_meta[1usize] = href_l
    out_meta[2usize] = orig_s; out_meta[3usize] = orig_l
    out_meta[4usize] = proto_s; out_meta[5usize] = proto_l
    out_meta[6usize] = user_s; out_meta[7usize] = usr_l
    out_meta[8usize] = pass_s; out_meta[9usize] = pwd_l
    out_meta[10usize] = host_s; out_meta[11usize] = host_l
    out_meta[12usize] = hname_s; out_meta[13usize] = hname_l
    out_meta[14usize] = port_s; out_meta[15usize] = port_l
    out_meta[16usize] = path_s; out_meta[17usize] = pth_l
    out_meta[18usize] = search_s; out_meta[19usize] = search_l
    out_meta[20usize] = hash_s; out_meta[21usize] = hash_l
    out_meta[22usize] = if has_q { 1usize } else { 0usize }
    out_meta[23usize] = if has_h { 1usize } else { 0usize }
    out_meta[24usize] = if is_spec { 1usize } else { 0usize }
    out_meta[25usize] = if opaque_path { 1usize } else { 0usize }
    OK
}

fn url_parse(
  inp: &[u8], ilen: usize,
  base: &[u8], blen: usize,
  url_lut: &[u8],
  out_buf: &mut [u8], out_meta: &mut [usize],
  base_buf: &mut [u8], base_meta: &mut [usize],
  clean: &mut [u8], tmp1: &mut [u8], tmp2: &mut [u8],
  seg_buf: &mut [u8], seg_off: &mut [usize], seg_len: &mut [usize],
  cps: &mut [u32],
  sch_b: &mut [u8], usr_b: &mut [u8], pwd_b: &mut [u8], hst_b: &mut [u8],
  prt_b: &mut [u8], pth_b: &mut [u8], qry_b: &mut [u8], hsh_b: &mut [u8],
  v4_parts: &mut [u64], v6_addr: &mut [u16]
) -> i32
  requires v4_parts.len() >= 6usize
  requires v6_addr.len() >= 8usize
  requires out_meta.len() >= 26usize
  requires base_meta.len() >= 26usize
  requires url_lut.len() >= 256usize
{
  if blen > 0usize {
    let rc_b: i32 = url_parse_core(
      base, blen, false, out_buf, out_meta, url_lut,
      base_buf, base_meta, clean, tmp1, tmp2, seg_buf, seg_off, seg_len, cps,
      sch_b, usr_b, pwd_b, hst_b, prt_b, pth_b, qry_b, hsh_b, v4_parts, v6_addr
    )
    if rc_b != OK { return rc_b }
    return url_parse_core(
      inp, ilen, true, base_buf, base_meta, url_lut,
      out_buf, out_meta, clean, tmp1, tmp2, seg_buf, seg_off, seg_len, cps,
      sch_b, usr_b, pwd_b, hst_b, prt_b, pth_b, qry_b, hsh_b, v4_parts, v6_addr
    )
  }
  url_parse_core(
    inp, ilen, false, base_buf, base_meta, url_lut,
    out_buf, out_meta, clean, tmp1, tmp2, seg_buf, seg_off, seg_len, cps,
    sch_b, usr_b, pwd_b, hst_b, prt_b, pth_b, qry_b, hsh_b, v4_parts, v6_addr
  )
}

fn url_canonical_digest(buf: &[u8], meta: &[usize]) -> u64
  requires meta.len() >= 26usize
{
  let mut h: u64 = FNV_OFFSET
  h = fnv1a_slice_ok(buf, meta[0usize], meta[1usize], h); h = fnv1a_byte(31u8, h)
  h = fnv1a_slice_ok(buf, meta[2usize], meta[3usize], h); h = fnv1a_byte(31u8, h)
  h = fnv1a_slice_ok(buf, meta[4usize], meta[5usize], h); h = fnv1a_byte(31u8, h)
  h = fnv1a_slice_ok(buf, meta[6usize], meta[7usize], h); h = fnv1a_byte(31u8, h)
  h = fnv1a_slice_ok(buf, meta[8usize], meta[9usize], h); h = fnv1a_byte(31u8, h)
  h = fnv1a_slice_ok(buf, meta[10usize], meta[11usize], h); h = fnv1a_byte(31u8, h)
  h = fnv1a_slice_ok(buf, meta[12usize], meta[13usize], h); h = fnv1a_byte(31u8, h)
  h = fnv1a_slice_ok(buf, meta[14usize], meta[15usize], h); h = fnv1a_byte(31u8, h)
  h = fnv1a_slice_ok(buf, meta[16usize], meta[17usize], h); h = fnv1a_byte(31u8, h)
  h = fnv1a_slice_ok(buf, meta[18usize], meta[19usize], h); h = fnv1a_byte(31u8, h)
  h = fnv1a_slice_ok(buf, meta[20usize], meta[21usize], h); h = fnv1a_byte(31u8, h)
  h
}

// ============================================================================
// 6. Strict RFC 9110/9112 HTTP/1.1 Parser + Request Smuggling Defenses
// ============================================================================

fn find_line_strict(buf: &[u8], pos: usize, len: usize, out_end: &mut [usize]) -> i32
  requires pos <= len
  requires len <= buf.len()
  requires out_end.len() >= 2usize
{
  let mut i: usize = pos
  while i < len {
    let b: u8 = buf[i]
    if b == 13u8 {
      if i + 1usize < len && buf[i + 1usize] == 10u8 {
        out_end[0usize] = i
        out_end[1usize] = i + 2usize
        return OK
      }
      return ERR_BARE_CR
    }
    if b == 10u8 { return ERR_BARE_LF }
    i = i + 1usize
  }
  ERR_TRUNCATED
}

fn validate_hdr_val(buf: &[u8], s: usize, e: usize) -> bool
  requires s <= e
  requires e <= buf.len()
{
  let mut i: usize = s
  while i < e {
    let b: u8 = buf[i]
    if b == 0u8 || b == 13u8 || b == 10u8 || b == 127u8 || (b < 32u8 && b != 9u8) {
      return false
    }
    i = i + 1usize
  }
  true
}

fn parse_u64_dec_strict(buf: &[u8], s: usize, e: usize) -> i64
  requires s <= e
  requires e <= buf.len()
{
  if e <= s { return -1i64 }
  let mut val: u64 = 0u64
  for i in s..e {
    let b: u8 = buf[i]
    if b < 48u8 || b > 57u8 { return -1i64 }
    if val > 107374182u64 { return -2i64 }
    val = val * 10u64 + ((b - 48u8) as u64)
    if val > 67108864u64 { return -2i64 }
  }
  val as i64
}

fn parse_chunk_hex_strict(buf: &[u8], s: usize, e: usize) -> i64
  requires s <= e
  requires e <= buf.len()
{
  if e <= s { return -1i64 }
  let mut val: u64 = 0u64
  for i in s..e {
    let hv: i32 = hex_val(buf[i])
    if hv < 0i32 { return -1i64 }
    if val > 4194303u64 { return -2i64 }
    val = (val << 4u64) | (hv as u64)
    if val > 67108864u64 { return -2i64 }
  }
  val as i64
}

fn validate_chunk_ext(buf: &[u8], s: usize, e: usize, tchar_lut: &[u8]) -> bool
  requires s <= e
  requires e <= buf.len()
  requires tchar_lut.len() >= 256usize
{
  let mut p: usize = s
  while p < e {
    if buf[p] != 59u8 { return false }
    p = p + 1usize
    while p < e {
      let bt: u8 = buf[p]
      if bt != 32u8 && bt != 9u8 { break }
      p = p + 1usize
    }
    let ns: usize = p
    while p < e && tchar_lut[buf[p] as usize] != 0u8 { p = p + 1usize }
    if p == ns { return false }
    while p < e {
      let bt: u8 = buf[p]
      if bt != 32u8 && bt != 9u8 { break }
      p = p + 1usize
    }
    if p < e && buf[p] == 61u8 {
      p = p + 1usize
      while p < e {
        let bt: u8 = buf[p]
        if bt != 32u8 && bt != 9u8 { break }
        p = p + 1usize
      }
      if p >= e { return false }
      if buf[p] == 34u8 {
        p = p + 1usize
        let mut closed: bool = false
        while p < e {
          let b: u8 = buf[p]
          if b == 92u8 {
            p = p + 2usize
            if p > e { return false }
            continue
          }
          if b == 34u8 { p = p + 1usize; closed = true; break }
          if (b < 32u8 && b != 9u8) || b == 127u8 { return false }
          p = p + 1usize
        }
        if !closed { return false }
      } else {
        let vs: usize = p
        while p < e && tchar_lut[buf[p] as usize] != 0u8 { p = p + 1usize }
        if p == vs { return false }
      }
      while p < e {
        let bt: u8 = buf[p]
        if bt != 32u8 && bt != 9u8 { break }
        p = p + 1usize
      }
    }
  }
  true
}

fn fnv1a_lower_slice(buf: &[u8], s: usize, e: usize, seed: u64) -> u64
  requires s <= e
  requires e <= buf.len()
{
  let mut h: u64 = seed
  let mut i: usize = s
  while i < e {
    h = wrapping_mul(h ^ (lower_ascii(buf[i]) as u64), FNV_PRIME)
    i = i + 1usize
  }
  h
}

fn fnv1a_u64_dec(val: u64, seed: u64) -> u64 {
  if val == 0u64 { return fnv1a_byte(48u8, seed) }
  let mut pow10: u64 = 1u64
  while pow10 <= val / 10u64 { pow10 = pow10 * 10u64 }
  let mut h: u64 = seed
  let mut rem: u64 = val
  while pow10 > 0u64 {
    let d: u8 = (48u64 + (rem / pow10)) as u8
    h = wrapping_mul(h ^ (d as u64), FNV_PRIME)
    rem = rem % pow10
    pow10 = pow10 / 10u64
  }
  h
}

// mode: 0=auto, 1=req, 2=res
fn http1_parse(
  buf: &[u8], len: usize, mode: i32,
  tchar_lut: &[u8],
  meta: &mut [u64],
  line_tmp: &mut [usize]
) -> i32
  requires tchar_lut.len() >= 256usize
  requires meta.len() >= 12usize
  requires line_tmp.len() >= 2usize
{
  if len == 0usize { return ERR_TRUNCATED }
  if len > buf.len() { return ERR_CAPACITY }
  let r0: i32 = find_line_strict(buf, 0usize, len, line_tmp)
  if r0 != OK { return r0 }
  let line_end: usize = line_tmp[0usize]
  if line_end > buf.len() { return ERR_BAD_START_LINE }
  let mut pos: usize = line_tmp[1usize]

  let mut is_res: bool = false
  if mode == 2i32 { is_res = true }
  else if mode == 1i32 { is_res = false }
  else {
    is_res = line_end >= 5usize &&
      buf[0usize] == 72u8 && buf[1usize] == 84u8 && buf[2usize] == 84u8 &&
      buf[3usize] == 80u8 && buf[4usize] == 47u8
  }

  let mut is_http11: bool = false
  let mut status_code: u64 = 0u64
  let mut meth_s: usize = 0usize
  let mut meth_l: usize = 0usize
  let mut targ_s: usize = 0usize
  let mut targ_l: usize = 0usize
  let mut msg_dig: u64 = FNV_OFFSET

  if is_res {
    if line_end < 13usize { return ERR_BAD_START_LINE }
    let v11: bool = is_lit_http11(buf, 0usize)
    let v10: bool = is_lit_http10(buf, 0usize)
    if !v11 && !v10 { return ERR_BAD_VERSION }
    is_http11 = v11
    if buf[8usize] != 32u8 || buf[12usize] != 32u8 { return ERR_BAD_START_LINE }
    let b9: u8 = buf[9usize]
    let b10: u8 = buf[10usize]
    let b11: u8 = buf[11usize]
    if !is_ascii_digit(b9) || !is_ascii_digit(b10) || !is_ascii_digit(b11) {
      return ERR_BAD_STATUS
    }
    status_code = (((b9 - 48u8) as u64) * 100u64) +
                  (((b10 - 48u8) as u64) * 10u64) +
                  ((b11 - 48u8) as u64)
    if 13usize > line_end || line_end > buf.len() { return ERR_BAD_START_LINE }
    if !validate_hdr_val(buf, 13usize, line_end) { return ERR_BAD_START_LINE }
    msg_dig = fnv1a_byte(82u8, msg_dig)
    msg_dig = fnv1a_byte(69u8, msg_dig)
    msg_dig = fnv1a_byte(83u8, msg_dig)
    if 8usize <= buf.len() - 0usize { msg_dig = fnv1a_slice(buf, 0usize, 8usize, msg_dig) }
    msg_dig = fnv1a_u64_dec(status_code, msg_dig)
    if 13usize <= buf.len() && line_end - 13usize <= buf.len() - 13usize { msg_dig = fnv1a_slice(buf, 13usize, line_end - 13usize, msg_dig) }
  } else {
    let mut sp1: usize = line_end
    for i in 0usize..line_end {
      if buf[i] == 32u8 { sp1 = i; break }
    }
    if sp1 == 0usize || sp1 >= line_end { return ERR_BAD_START_LINE }
    for i in 0usize..sp1 {
      if tchar_lut[buf[i] as usize] == 0u8 { return ERR_BAD_METHOD }
    }
    let mut sp2: usize = line_end
    for i in (sp1 + 1usize)..line_end {
      if buf[i] == 32u8 { sp2 = i; break }
    }
    if sp2 <= sp1 + 1usize || sp2 >= line_end { return ERR_BAD_START_LINE }
    for i in (sp1 + 1usize)..sp2 {
      let b: u8 = buf[i]
      if b <= 32u8 || b >= 127u8 { return ERR_BAD_TARGET }
    }
    if line_end - (sp2 + 1usize) != 8usize { return ERR_BAD_VERSION }
    let v11: bool = is_lit_http11(buf, sp2 + 1usize)
    let v10: bool = is_lit_http10(buf, sp2 + 1usize)
    if !v11 && !v10 { return ERR_BAD_VERSION }
    is_http11 = v11
    meth_s = 0usize; meth_l = sp1
    targ_s = sp1 + 1usize; targ_l = sp2 - (sp1 + 1usize)
    msg_dig = fnv1a_byte(82u8, msg_dig)
    msg_dig = fnv1a_byte(69u8, msg_dig)
    msg_dig = fnv1a_byte(81u8, msg_dig)
    if sp2 + 1usize <= buf.len() && 8usize <= buf.len() - (sp2 + 1usize) { msg_dig = fnv1a_slice(buf, sp2 + 1usize, 8usize, msg_dig) }
    if meth_l <= buf.len() - meth_s { msg_dig = fnv1a_slice(buf, meth_s, meth_l, msg_dig) }
    if targ_s <= buf.len() && targ_l <= buf.len() - targ_s { msg_dig = fnv1a_slice(buf, targ_s, targ_l, msg_dig) }
  }

  // Parse headers
  let mut hdr_cnt: u64 = 0u64
  let mut has_cl: bool = false
  let mut cl_val: u64 = 0u64
  let mut has_te: bool = false
  let mut is_chunked: bool = false
  let mut host_cnt: usize = 0usize

  while true {
    if pos > len { return ERR_TRUNCATED }
    let rh: i32 = find_line_strict(buf, pos, len, line_tmp)
    if rh != OK { return rh }
    let hs: usize = pos
    let he: usize = line_tmp[0usize]
    pos = line_tmp[1usize]
    if he == hs { break }
    if he > buf.len() { return ERR_BAD_START_LINE }

    if hdr_cnt >= 128u64 { return ERR_CAPACITY }
    if buf[hs] == 32u8 || buf[hs] == 9u8 { return ERR_OBS_FOLD }

    let mut colon: usize = he
    for i in hs..he {
      if buf[i] == 58u8 { colon = i; break }
    }
    if colon <= hs || colon >= he { return ERR_BAD_HEADER_NAME }
    let bc: u8 = buf[colon - 1usize]
    if bc == 32u8 || bc == 9u8 { return ERR_WS_BEFORE_COLON }
    for i in hs..colon {
      if tchar_lut[buf[i] as usize] == 0u8 { return ERR_BAD_HEADER_NAME }
    }

    let mut vs: usize = colon + 1usize
    let mut ve: usize = he
    while vs < ve {
      let bv: u8 = buf[vs]
      if bv != 32u8 && bv != 9u8 { break }
      vs = vs + 1usize
    }
    while ve > vs {
      let bv: u8 = buf[ve - 1usize]
      if bv != 32u8 && bv != 9u8 { break }
      ve = ve - 1usize
    }
    if vs > ve || ve > buf.len() { return ERR_BAD_HEADER_VAL }
    if !validate_hdr_val(buf, vs, ve) { return ERR_BAD_HEADER_VAL }

    let nlen: usize = colon - hs
    if colon <= buf.len() { msg_dig = fnv1a_lower_slice(buf, hs, colon, msg_dig) }
    msg_dig = fnv1a_byte(58u8, msg_dig)
    if vs <= buf.len() && ve - vs <= buf.len() - vs { msg_dig = fnv1a_slice(buf, vs, ve - vs, msg_dig) }
    msg_dig = fnv1a_byte(10u8, msg_dig)
    hdr_cnt = hdr_cnt + 1u64

    if is_lit_host_ci(buf, hs, nlen) {
      host_cnt = host_cnt + 1usize
      if host_cnt > 1usize { return ERR_DUP_HOST }
    } else if is_lit_cl_ci(buf, hs, nlen) {
      let mut p: usize = vs
      let mut any: bool = false
      while p <= ve {
        let mut c: usize = p
        while c < ve && buf[c] != 44u8 { c = c + 1usize }
        let mut ts: usize = p
        let mut te: usize = c
        while ts < te {
          let bt: u8 = buf[ts]
          if bt != 32u8 && bt != 9u8 { break }
          ts = ts + 1usize
        }
        while te > ts {
          let bt: u8 = buf[te - 1usize]
          if bt != 32u8 && bt != 9u8 { break }
          te = te - 1usize
        }
        if ts > te || te > buf.len() { return ERR_BAD_CL }
        let pv: i64 = parse_u64_dec_strict(buf, ts, te)
        if pv < 0i64 { return ERR_BAD_CL }
        let pvu: u64 = pv as u64
        if has_cl && pvu != cl_val { return ERR_DUP_CL }
        has_cl = true
        cl_val = pvu
        any = true
        if c >= ve { break }
        p = c + 1usize
      }
      if !any { return ERR_BAD_CL }
    } else if is_lit_te_ci(buf, hs, nlen) {
      if has_te { return ERR_BAD_TE }
      has_te = true
      let mut p: usize = vs
      let mut tcnt: usize = 0usize
      let mut seen_chunked: bool = false
      while p <= ve {
        let mut c: usize = p
        while c < ve && buf[c] != 44u8 { c = c + 1usize }
        let mut ts: usize = p
        let mut te: usize = c
        while ts < te {
          let bt: u8 = buf[ts]
          if bt != 32u8 && bt != 9u8 { break }
          ts = ts + 1usize
        }
        while te > ts {
          let bt: u8 = buf[te - 1usize]
          if bt != 32u8 && bt != 9u8 { break }
          te = te - 1usize
        }
        if te <= ts { return ERR_BAD_TE }
        for k in ts..te {
          if tchar_lut[buf[k] as usize] == 0u8 { return ERR_BAD_TE }
        }
        if seen_chunked { return ERR_BAD_TE }
        let tl: usize = te - ts
        if is_lit_chunked_ci(buf, ts, tl) {
          seen_chunked = true
        } else if !is_lit_te_other_ci(buf, ts, tl) {
          return ERR_BAD_TE
        }
        tcnt = tcnt + 1usize
        if c >= ve { break }
        p = c + 1usize
      }
      if tcnt == 0usize || !seen_chunked { return ERR_BAD_TE }
      is_chunked = true
    }
  }

  // Request smuggling defenses
  if has_te && has_cl { return ERR_TE_CL_CONFLICT }
  if !is_res && is_http11 && host_cnt == 0usize { return ERR_MISSING_HOST }

  let mut body_len: u64 = 0u64
  let mut body_dig: u64 = FNV_OFFSET
  let mut trl_cnt: u64 = 0u64

  if is_chunked {
    while true {
      if pos > len { return ERR_TRUNCATED }
      let rc: i32 = find_line_strict(buf, pos, len, line_tmp)
      if rc != OK { return rc }
      let cs: usize = pos
      let ce: usize = line_tmp[0usize]
      pos = line_tmp[1usize]

      let mut semi: usize = ce
      for i in cs..ce {
        if buf[i] == 59u8 { semi = i; break }
      }
      let mut hex_end: usize = semi
      if semi < ce {
        while hex_end > cs && (buf[hex_end - 1usize] == 32u8 || buf[hex_end - 1usize] == 9u8) {
          hex_end = hex_end - 1usize
        }
        if ce > buf.len() { return ERR_BAD_CHUNK_EXT }
        if !validate_chunk_ext(buf, semi, ce, tchar_lut) { return ERR_BAD_CHUNK_EXT }
      }
      if cs > hex_end || hex_end > buf.len() { return ERR_BAD_CHUNK_SIZE }
      let csz_i: i64 = parse_chunk_hex_strict(buf, cs, hex_end)
      if csz_i == -2i64 { return ERR_CHUNK_OVERFLOW }
      if csz_i < 0i64 { return ERR_BAD_CHUNK_SIZE }
      let csz: usize = csz_i as usize
      if csz == 0usize { break }
      if body_len + (csz as u64) > 67108864u64 { return ERR_CAPACITY }
      if pos + csz + 2usize > len { return ERR_TRUNCATED }
      body_dig = fnv1a_slice_ok(buf, pos, csz, body_dig)
      body_len = body_len + (csz as u64)
      pos = pos + csz
      if buf[pos] != 13u8 || buf[pos + 1usize] != 10u8 { return ERR_BAD_CHUNK_CRLF }
      pos = pos + 2usize
    }
    // Trailers
    while true {
      if pos > len { return ERR_TRUNCATED }
      let rt: i32 = find_line_strict(buf, pos, len, line_tmp)
      if rt != OK { return rt }
      let ts: usize = pos
      let te: usize = line_tmp[0usize]
      pos = line_tmp[1usize]
      if te == ts { break }
      if trl_cnt >= 64u64 { return ERR_CAPACITY }
      if buf[ts] == 32u8 || buf[ts] == 9u8 { return ERR_OBS_FOLD }
      let mut colon: usize = te
      for i in ts..te {
        if buf[i] == 58u8 { colon = i; break }
      }
      if colon <= ts || colon >= te { return ERR_BAD_HEADER_NAME }
      if buf[colon - 1usize] == 32u8 || buf[colon - 1usize] == 9u8 { return ERR_WS_BEFORE_COLON }
      for i in ts..colon {
        if tchar_lut[buf[i] as usize] == 0u8 { return ERR_BAD_HEADER_NAME }
      }
      let mut vs: usize = colon + 1usize
      let mut ve: usize = te
      while vs < ve && (buf[vs] == 32u8 || buf[vs] == 9u8) { vs = vs + 1usize }
      while ve > vs && (buf[ve - 1usize] == 32u8 || buf[ve - 1usize] == 9u8) { ve = ve - 1usize }
      if vs > ve || ve > buf.len() { return ERR_BAD_HEADER_VAL }
      if !validate_hdr_val(buf, vs, ve) { return ERR_BAD_HEADER_VAL }
      let tlen: usize = colon - ts
      if is_lit_te_ci(buf, ts, tlen) || is_lit_cl_ci(buf, ts, tlen) || is_lit_host_ci(buf, ts, tlen) {
        return ERR_FORBIDDEN_TRAILER
      }
      if colon <= buf.len() { msg_dig = fnv1a_lower_slice(buf, ts, colon, msg_dig) }
      msg_dig = fnv1a_byte(58u8, msg_dig)
      msg_dig = fnv1a_slice_ok(buf, vs, ve - vs, msg_dig)
      msg_dig = fnv1a_byte(10u8, msg_dig)
      trl_cnt = trl_cnt + 1u64
    }
    if pos != len { return ERR_TRAILING_GARBAGE }
  } else if has_cl {
    let clu: usize = cl_val as usize
    if pos + clu > len { return ERR_TRUNCATED }
    if pos + clu < len { return ERR_TRAILING_GARBAGE }
    if clu > 0usize {
      body_dig = fnv1a_slice_ok(buf, pos, clu, body_dig)
    }
    body_len = cl_val
  } else {
    if pos != len { return ERR_TRAILING_GARBAGE }
  }

  msg_dig = fnv1a_u64_dec(body_len, msg_dig)
  msg_dig = wrapping_mul(msg_dig ^ body_dig, FNV_PRIME)

  meta[0usize] = if is_res { 1u64 } else { 0u64 }
  meta[1usize] = status_code
  meta[2usize] = hdr_cnt
  meta[3usize] = trl_cnt
  meta[4usize] = body_len
  meta[5usize] = body_dig
  meta[6usize] = msg_dig
  meta[7usize] = if is_http11 { 1u64 } else { 0u64 }
  meta[8usize] = meth_s as u64
  meta[9usize] = meth_l as u64
  meta[10usize] = targ_s as u64
  meta[11usize] = targ_l as u64
  OK
}

// ============================================================================
// 7. Shared 92-Case Parity Corpus (60 URL + 32 HTTP/1.1 & Smuggling)
// ============================================================================

fn add_pool_str(pool: &mut [u8], pos: usize, s: str, offs: &mut [usize], lens: &mut [usize], idx: usize) -> usize {
  let n: usize = copy_str_to(pool, pos, s)
  offs[idx] = pos
  lens[idx] = n
  pos + n
}

// Helper to append raw UTF-8 bytes for IDNA cases while keeping source 100% pure ASCII
fn add_idna_muenchen(pool: &mut [u8], pos: usize, suffix: str, offs: &mut [usize], lens: &mut [usize], idx: usize) -> usize {
  let mut p: usize = pos
  p = p + copy_str_to(pool, p, "http://m")
  pool[p] = 195u8; pool[p + 1usize] = 188u8; p = p + 2usize // UTF-8 U+00FC
  p = p + copy_str_to(pool, p, "nchen.de")
  p = p + copy_str_to(pool, p, suffix)
  offs[idx] = pos
  lens[idx] = p - pos
  p
}

fn add_idna_tatoe(pool: &mut [u8], pos: usize, offs: &mut [usize], lens: &mut [usize], idx: usize) -> usize {
  let mut p: usize = pos
  p = p + copy_str_to(pool, p, "http://")
  // U+4F8B = E4 BE 8B, U+3048 = E3 81 88
  pool[p] = 228u8; pool[p + 1usize] = 190u8; pool[p + 2usize] = 139u8; p = p + 3usize
  pool[p] = 227u8; pool[p + 1usize] = 129u8; pool[p + 2usize] = 136u8; p = p + 3usize
  p = p + copy_str_to(pool, p, ".jp/test")
  offs[idx] = pos
  lens[idx] = p - pos
  p
}

fn load_delim_strs(pool: &mut [u8], pos: usize, s: str, offs: &mut [usize], lens: &mut [usize], base_idx: usize) -> usize {
  let n: usize = s.len()
  let mut p: usize = pos
  let mut start: usize = pos
  let mut idx: usize = base_idx
  let mut i: usize = 0usize
  let plen: usize = pool.len()
  let olen: usize = offs.len()
  let llen: usize = lens.len()
  while i < n {
    let b: u8 = str_byte(s, i)
    if b == 124u8 {
      if idx < olen && idx < llen {
        offs[idx] = start
        lens[idx] = p - start
      }
      idx = idx + 1usize
      start = p
    } else {
      if p < plen { pool[p] = b }
      p = p + 1usize
    }
    i = i + 1usize
  }
  if idx < olen && idx < llen {
    offs[idx] = start
    lens[idx] = p - start
  }
  p
}

fn init_url_parity_cases(
  pool: &mut [u8], in_off: &mut [usize], in_len: &mut [usize],
  bs_off: &mut [usize], bs_len: &mut [usize]
) -> usize {
  for i in 0usize..60usize { bs_off[i] = 0usize; bs_len[i] = 0usize }
  let mut p: usize = load_delim_strs(pool, 0usize, "http://example.com/path/to/page?a=1&b=2#sec|https://Example.COM:443/a/b|http://example.com:80|http://example.com:008080/x|http://example.com:0/x|ws://echo.example.com:80/s|wss://echo.example.com:443/s|ftp://files.example.com:21/pub/file.txt|https://u ser:p@ss@example.com/a|http://user:@example.com/|http://:pass@example.com/|http://example.com\\a\\b\\c?x\\y#z\\w|  \tht\ntp://ex\rample.com/pa\tth?q=1\n |http://example.com/a/b/c/./../../g|http://example.com/a/b/%2e%2e/c/%2e/d|http://example.com/../../../a/b/..|../d/e|/x/y|//other.example.org:8443/z|?k=v|#new||http:foo/bar|\\foo\\bar|http://0x7f.1/a|http://0177.0.0.01/|http://2130706433/loop|http://192.168.258/|http://127.0.0.1./|http://0xC0.0250.258/|http://[2001:0db8:0000:0000:0000:ff00:0042:8329]/|http://[0:0:0:0:0:0:0:1]:8080/p|http://[::]/|http://[2001:db8:0:1:1:1:1:1]/|http://[1:0:0:2:0:0:0:3]/|http://[1:0:0:2:0:0:3:4]/|http://[::ffff:192.0.2.128]/|http://example.com/a b\"c<d>e`f{g}h|http://example.com/?a='b\"c<d>e f|custom://host/p?a='b\"c<d>e f|http://example.com/#a b\"c<d>e`f|http://example.com/?#|http://example.com/p?|http://example.com/p#|file://localhost/etc/hosts|file:///tmp/a/../b|mailto:user@example.com|data:text/plain;base64,SGVsbG8=|git+ssh://git@github.com:22/org/repo.git|||http://m%c3%bcnchen.de/|https://XN--BCHER-KVA.example/a|not-a-url|http://example.com:65536/|http://example.com:abc/|http://256.0.0.1/|http://08.0.0.1/|http://[1::2::3]/|http://user@/path", in_off, in_len, 0usize)
  p = load_delim_strs(pool, p, "https://example.com/a/b/c?old=1#h|https://example.com/a/b/c|https://example.com/a/b|https://example.com/a/b?old=1#h|https://example.com/a/b?old=1#h|https://example.com/a/b?old=1#h|http://example.com/a/b/c|https://example.com/a/b", bs_off, bs_len, 16usize)
  p = add_idna_muenchen(pool, p, "/path", in_off, in_len, 49usize)
  add_idna_tatoe(pool, p, in_off, in_len, 50usize)
}

fn init_http_parity_cases(pool: &mut [u8], offs: &mut [usize], lens: &mut [usize]) -> usize {
  load_delim_strs(pool, 0usize, "GET /index.html HTTP/1.1\r\nHost: example.com\r\nUser-Agent: phase/1.0\r\nAccept: */*\r\n\r\n|POST /api/v1/items HTTP/1.1\r\nHost: api.example.com\r\nContent-Type: application/json\r\nContent-Length: 13\r\n\r\n{\"ok\":true}\r\n|GET /legacy HTTP/1.0\r\nUser-Agent: old\r\n\r\n|HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 5\r\n\r\nhello|HTTP/1.1 204 No Content\r\nX-Req-Id: 99\r\n\r\n|HTTP/1.1 304 \r\nETag: \"abc\"\r\n\r\n|POST /upload HTTP/1.1\r\nHost: up.example.com\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nWiki\r\n5\r\npedia\r\n0\r\n\r\n|POST /ext HTTP/1.1\r\nHost: up.example.com\r\nTransfer-Encoding: chunked\r\n\r\n4;ext=val;flag\r\nWiki\r\n5;q=\"a\\\"b\"\r\npedia\r\n0;last=1\r\n\r\n|POST /trail HTTP/1.1\r\nHost: up.example.com\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\nX-Checksum: abc123\r\nX-Trace: 42\r\n\r\n|HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n000A\r\n0123456789\r\n0\r\n\r\n|POST /dup-same HTTP/1.1\r\nHost: a.com\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\n12345|GET /ows HTTP/1.1\r\nHost:  example.com \t\r\nX-Multi:  one  \r\nX-Multi: two\r\n\r\n|POST / HTTP/1.1\r\nHost: a.com\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n|POST / HTTP/1.1\r\nHost: a.com\r\nTransfer-Encoding: chunked\r\nContent-Length: 0\r\n\r\n0\r\n\r\n|POST / HTTP/1.1\r\nHost: a.com\r\nContent-Length: 5\r\nContent-Length: 10\r\n\r\n12345|POST / HTTP/1.1\r\nHost: a.com\r\nContent-Length: 5, 10\r\n\r\n12345|POST / HTTP/1.1\r\nHost: a.com\r\nContent-Length: -1\r\n\r\n|POST / HTTP/1.1\r\nHost: a.com\r\nContent-Length: 99999999999999999999\r\n\r\n|POST / HTTP/1.1\r\nHost: a.com\r\nTransfer-Encoding : chunked\r\n\r\n0\r\n\r\n|POST / HTTP/1.1\r\nHost: a.com\r\nContent-Length\t: 5\r\n\r\n12345|GET / HTTP/1.1\r\nHost: a.com\r\nX-Fold: a\r\n b\r\n\r\n|GET / HTTP/1.1\r\nHost: a.com\r\nX-Fold: a\r\n\tb\r\n\r\n|GET / HTTP/1.1\nHost: a.com\r\n\r\n|GET / HTTP/1.1\r\nHost: a.com\n\r\n|GET / HTTP/1.1\r\nHost: a.com\r\nX-A: foo\rbar\r\n\r\n|GET / HTTP/1.1\r\nHost: a.com\r\nBad Name: val\r\n\r\n|GET / HTTP/1.1\r\nUser-Agent: no-host\r\n\r\n|GET / HTTP/1.1\r\nHost: a.com\r\nHost: b.com\r\n\r\n|POST / HTTP/1.1\r\nHost: a.com\r\nTransfer-Encoding: chunked\r\n\r\n-1\r\n\r\n|POST / HTTP/1.1\r\nHost: a.com\r\nTransfer-Encoding: chunked\r\n\r\nFFFFFFFFFFFFFFFF\r\n\r\n|POST / HTTP/1.1\r\nHost: a.com\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nabc\r\n0\r\n\r\n|POST / HTTP/1.1\r\nHost: a.com\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nContent-Length: 5\r\n\r\n", offs, lens, 0usize)
}

fn run_parity(color: bool, dump: bool, url_lut: &[u8], tchar_lut: &[u8]) -> i32
  requires url_lut.len() >= 256usize
  requires tchar_lut.len() >= 256usize
{
  region pr {
    let mut upool = alloc<u8>(8192usize) in pr
    let mut uin_off = alloc<usize>(60usize) in pr
    let mut uin_len = alloc<usize>(60usize) in pr
    let mut ubs_off = alloc<usize>(60usize) in pr
    let mut ubs_len = alloc<usize>(60usize) in pr
    let _uu: usize = init_url_parity_cases(upool, uin_off, uin_len, ubs_off, ubs_len)

    let mut out_buf = alloc<u8>(8192usize) in pr
    let mut out_meta = alloc<usize>(26usize) in pr
    let mut base_buf = alloc<u8>(8192usize) in pr
    let mut base_meta = alloc<usize>(26usize) in pr
    let mut clean = alloc<u8>(2048usize) in pr
    let mut tmp1 = alloc<u8>(1024usize) in pr
    let mut tmp2 = alloc<u8>(1024usize) in pr
    let mut seg_buf = alloc<u8>(2048usize) in pr
    let mut seg_off = alloc<usize>(128usize) in pr
    let mut seg_len = alloc<usize>(128usize) in pr
    let mut cps = alloc<u32>(256usize) in pr
    let mut sch_b = alloc<u8>(64usize) in pr
    let mut usr_b = alloc<u8>(512usize) in pr
    let mut pwd_b = alloc<u8>(512usize) in pr
    let mut hst_b = alloc<u8>(1024usize) in pr
    let mut prt_b = alloc<u8>(16usize) in pr
    let mut pth_b = alloc<u8>(2048usize) in pr
    let mut qry_b = alloc<u8>(2048usize) in pr
    let mut hsh_b = alloc<u8>(1024usize) in pr
    let mut v4_parts = alloc<u64>(6usize) in pr
    let mut v6_addr = alloc<u16>(8usize) in pr

    let mut u_pass: usize = 0usize
    let mut u_fail: usize = 0usize
    let mut u_dig: u64 = FNV_OFFSET

    for i in 0usize..60usize {
      let expect_ok: bool = i < 53usize
      let is: usize = uin_off[i]
      let il: usize = uin_len[i]
      let bs: usize = ubs_off[i]
      let bl: usize = ubs_len[i]
      let rc: i32 = url_parse(
        &upool[is..(is + il)], il,
        &upool[bs..(bs + bl)], bl,
        url_lut, out_buf, out_meta, base_buf, base_meta,
        clean, tmp1, tmp2, seg_buf, seg_off, seg_len, cps,
        sch_b, usr_b, pwd_b, hst_b, prt_b, pth_b, qry_b, hsh_b,
        v4_parts, v6_addr
      )
      let ok: bool = rc == OK
      if ok == expect_ok { u_pass = u_pass + 1usize } else {
        u_fail = u_fail + 1usize
        stderr_str("URL case mismatch\n")
      }
      if ok {
        let cd: u64 = url_canonical_digest(out_buf, out_meta)
        u_dig = wrapping_mul(u_dig ^ cd, FNV_PRIME)
        if dump {
          stdout_str("U"); stdout_u64(i as u64); stdout_str("|")
          stdout_slice(out_buf, out_meta[0usize], out_meta[1usize]); stdout_str("|")
          stdout_slice(out_buf, out_meta[2usize], out_meta[3usize]); stdout_str("|")
          stdout_slice(out_buf, out_meta[16usize], out_meta[17usize]); stdout_str("|")
          stdout_slice(out_buf, out_meta[18usize], out_meta[19usize]); stdout_str("|")
          stdout_slice(out_buf, out_meta[20usize], out_meta[21usize]); stdout_str("|")
          stdout_hex_u64(cd); stdout_str("\n")
        }
      } else {
        u_dig = wrapping_mul(u_dig ^ (3735879680u64 + (i as u64)), FNV_PRIME)
        if dump {
          stdout_str("U"); stdout_u64(i as u64); stdout_str("|INVALID\n")
        }
      }
    }

    let mut hpool = alloc<u8>(8192usize) in pr
    let mut hoff = alloc<usize>(32usize) in pr
    let mut hlen = alloc<usize>(32usize) in pr
    let _hu: usize = init_http_parity_cases(hpool, hoff, hlen)

    let mut hmeta = alloc<u64>(12usize) in pr
    let mut line_tmp = alloc<usize>(2usize) in pr
    let mut h_pass: usize = 0usize
    let mut h_fail: usize = 0usize
    let mut h_dig: u64 = FNV_OFFSET

    for i in 0usize..32usize {
      let expect_ok: bool = i < 12usize
      let hs: usize = hoff[i]
      let hl: usize = hlen[i]
      let rc: i32 = http1_parse(&hpool[hs..(hs + hl)], hl, 0i32, tchar_lut, hmeta, line_tmp)
      let ok: bool = rc == OK
      if ok == expect_ok { h_pass = h_pass + 1usize } else {
        h_fail = h_fail + 1usize
        stderr_str("HTTP case mismatch\n")
      }
      if ok {
        h_dig = wrapping_mul(h_dig ^ hmeta[6usize], FNV_PRIME)
      } else {
        h_dig = wrapping_mul(h_dig ^ (3203334144u64 + (i as u64)), FNV_PRIME)
      }
    }

    let all_ok: bool = u_fail == 0usize && h_fail == 0usize
    stdout_esc(color, "[1m")
    if all_ok { stdout_esc(color, "[38;2;34;211;238m"); stdout_str("PARITY PASS") }
    else { stdout_esc(color, "[38;2;245;158;11m"); stdout_str("PARITY FAIL") }
    stdout_esc(color, "[0m")
    stdout_str(" url="); stdout_u64(u_pass as u64); stdout_str("/60 url_digest="); stdout_hex_u64(u_dig)
    stdout_str(" http="); stdout_u64(h_pass as u64); stdout_str("/32 http_digest="); stdout_hex_u64(h_dig)
    stdout_str("\n")
    if all_ok { 0i32 } else { 1i32 }
  }
}

// ============================================================================
// 8. Matched-Core Benchmark (1,000,000 URLs + 500,000 HTTP/1.1 Requests)
// ============================================================================

fn init_bench_banks(
  upool: &mut [u8], uin_off: &mut [usize], uin_len: &mut [usize],
  ubs_off: &mut [usize], ubs_len: &mut [usize],
  hpool: &mut [u8], hoff: &mut [usize], hlen: &mut [usize]
) -> () {
  for i in 0usize..16usize { ubs_off[i] = 0usize; ubs_len[i] = 0usize }
  let mut p: usize = load_delim_strs(upool, 0usize, "https://api.example.com:443/v2/users/42/profile?expand=roles&fmt=json#top|../orders/2026/summary?sort=desc&limit=50|http://0x7f.1:8080/health/live?probe=1|http://[2001:0db8:0000:0000:0000:ff00:0042:8329]/metrics|http://example.com\\a\\b\\..\\c\\.\\d?q=1|https://user:p@ss@cdn.example.net:443/assets/a b\"c<d>?v=9#s|http://0177.0.0.01:80/a/b/%2e%2e/c||//static.example.io:8443/img/logo.png|?page=7&filter=active|#section-4|http://[::ffff:192.0.2.128]/api/ping|ws://stream.example.com:80/v1/feed?token=abc|file://localhost/var/log/app/../sys.log|mailto:ops+alerts@example.com|http://192.168.258:00080/status/check", uin_off, uin_len, 0usize)
  p = add_idna_muenchen(upool, p, "/rathaus?lang=de", uin_off, uin_len, 7usize)
  p = add_pool_str(upool, p, "https://shop.example.org/app/v1/cart/checkout", ubs_off, ubs_len, 1usize)
  p = add_pool_str(upool, p, "https://www.example.io/home/index.html", ubs_off, ubs_len, 8usize)
  p = add_pool_str(upool, p, "https://search.example.com/results?page=1#old", ubs_off, ubs_len, 9usize)
  let _up: usize = add_pool_str(upool, p, "https://docs.example.com/spec/url?v=2#section-1", ubs_off, ubs_len, 10usize)
  let _hp: usize = load_delim_strs(hpool, 0usize, "GET /v2/users/42/profile?expand=roles HTTP/1.1\r\nHost: api.example.com\r\nUser-Agent: phase-client/1.0\r\nAccept: application/json\r\nAccept-Encoding: gzip, br\r\nConnection: keep-alive\r\nX-Request-Id: req-994812\r\n\r\n|POST /api/v1/events HTTP/1.1\r\nHost: ingest.example.com\r\nContent-Type: application/json\r\nContent-Length: 43\r\nX-Auth-Token: tok_1234567890\r\n\r\n{\"event\":\"click\",\"user\":42,\"ts\":1700000000}|POST /upload/chunked HTTP/1.1\r\nHost: media.example.com\r\nTransfer-Encoding: chunked\r\nContent-Type: application/octet-stream\r\n\r\n8;seq=1\r\n01234567\r\n6;seq=2\r\nABCDEF\r\n0;final=1\r\nX-Sha: deadbeef\r\n\r\n|HTTP/1.1 200 OK\r\nDate: Fri, 25 Dec 2026 09:00:00 GMT\r\nContent-Type: application/json\r\nContent-Length: 27\r\nCache-Control: max-age=60\r\n\r\n{\"status\":\"ok\",\"items\":[1]}|HTTP/1.1 200 OK\r\nServer: phase-edge\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\nX-Timing: 120us\r\n\r\n|HTTP/1.1 204 No Content\r\nX-RateLimit-Remaining: 999\r\nETag: \"v42\"\r\n\r\n|PUT /kv/session/abc HTTP/1.1\r\nHost: kv.internal\r\nContent-Length: 16\r\nIf-Match: \"etag1\"\r\n\r\n0123456789abcdef|DELETE /cache/keys/99 HTTP/1.1\r\nHost: cache.internal\r\nAuthorization: Bearer xyz789\r\nX-Trace-Id: tr-00112233\r\n\r\n", hoff, hlen, 0usize)
}

fn bench_worker(
  u_start: usize, u_end: usize,
  h_start: usize, h_end: usize,
  upool: &[u8], uin_off: &[usize], uin_len: &[usize], ubs_off: &[usize], ubs_len: &[usize],
  hpool: &[u8], hoff: &[usize], hlen: &[usize],
  url_lut: &[u8], tchar_lut: &[u8],
  out_res: &mut [u64]
) -> i32
  requires url_lut.len() >= 256usize
  requires tchar_lut.len() >= 256usize
  requires out_res.len() >= 4usize
{
  region wr {
    let mut out_buf = alloc<u8>(4096usize) in wr
    let mut out_meta = alloc<usize>(26usize) in wr
    let mut base_buf = alloc<u8>(4096usize) in wr
    let mut base_meta = alloc<usize>(26usize) in wr
    let mut clean = alloc<u8>(1024usize) in wr
    let mut tmp1 = alloc<u8>(512usize) in wr
    let mut tmp2 = alloc<u8>(512usize) in wr
    let mut seg_buf = alloc<u8>(1024usize) in wr
    let mut seg_off = alloc<usize>(64usize) in wr
    let mut seg_len = alloc<usize>(64usize) in wr
    let mut cps = alloc<u32>(128usize) in wr
    let mut sch_b = alloc<u8>(64usize) in wr
    let mut usr_b = alloc<u8>(512usize) in wr
    let mut pwd_b = alloc<u8>(512usize) in wr
    let mut hst_b = alloc<u8>(1024usize) in wr
    let mut prt_b = alloc<u8>(16usize) in wr
    let mut pth_b = alloc<u8>(2048usize) in wr
    let mut qry_b = alloc<u8>(2048usize) in wr
    let mut hsh_b = alloc<u8>(1024usize) in wr
    let mut v4_parts = alloc<u64>(6usize) in wr
    let mut v6_addr = alloc<u16>(8usize) in wr

    let mut u_sum: u64 = 0u64
    let mut u_xor: u64 = 0u64
    let mut i: usize = u_start
    while i < u_end {
      let idx: usize = i & 15usize
      let is: usize = uin_off[idx]
      let il: usize = uin_len[idx]
      let bs: usize = ubs_off[idx]
      let bl: usize = ubs_len[idx]
      let rc: i32 = url_parse(
        &upool[is..(is + il)], il,
        &upool[bs..(bs + bl)], bl,
        url_lut, out_buf, out_meta, base_buf, base_meta,
        clean, tmp1, tmp2, seg_buf, seg_off, seg_len, cps,
        sch_b, usr_b, pwd_b, hst_b, prt_b, pth_b, qry_b, hsh_b,
        v4_parts, v6_addr
      )
      if rc != OK { return rc }
      let h: u64 = fnv1a_slice_ok(out_buf, out_meta[0usize], out_meta[1usize], FNV_OFFSET ^ (i as u64))
      u_sum = u_sum + h
      u_xor = u_xor ^ h
      i = i + 1usize
    }

    let mut hmeta = alloc<u64>(12usize) in wr
    let mut line_tmp = alloc<usize>(2usize) in wr
    let mut h_sum: u64 = 0u64
    let mut h_xor: u64 = 0u64
    let mut j: usize = h_start
    while j < h_end {
      let idx: usize = j & 7usize
      let hs: usize = hoff[idx]
      let hl: usize = hlen[idx]
      let rc: i32 = http1_parse(&hpool[hs..(hs + hl)], hl, 0i32, tchar_lut, hmeta, line_tmp)
      if rc != OK { return rc }
      let h: u64 = wrapping_mul(hmeta[6usize] ^ (j as u64), FNV_PRIME)
      h_sum = h_sum + h
      h_xor = h_xor ^ h
      j = j + 1usize
    }

    out_res[0usize] = u_sum
    out_res[1usize] = u_xor
    out_res[2usize] = h_sum
    out_res[3usize] = h_xor
    OK
  }
}

fn run_bench(urls_cnt: usize, http_cnt: usize, jobs: usize, color: bool, url_lut: &[u8], tchar_lut: &[u8]) -> i32
  requires url_lut.len() >= 256usize
  requires tchar_lut.len() >= 256usize
{
  region br {
    let mut upool = alloc<u8>(4096usize) in br
    let mut uin_off = alloc<usize>(16usize) in br
    let mut uin_len = alloc<usize>(16usize) in br
    let mut ubs_off = alloc<usize>(16usize) in br
    let mut ubs_len = alloc<usize>(16usize) in br
    let mut hpool = alloc<u8>(4096usize) in br
    let mut hoff = alloc<usize>(8usize) in br
    let mut hlen = alloc<usize>(8usize) in br
    init_bench_banks(upool, uin_off, uin_len, ubs_off, ubs_len, hpool, hoff, hlen)

    let n_chunks: usize = if jobs <= 1usize { 1usize } else { 120usize }
    let mut c_usum = alloc<u64>(n_chunks) in br
    let mut c_uxor = alloc<u64>(n_chunks) in br
    let mut c_hsum = alloc<u64>(n_chunks) in br
    let mut c_hxor = alloc<u64>(n_chunks) in br
    let mut c_err = alloc<i32>(n_chunks) in br

    let t0: u64 = now_ns()
    if jobs <= 1usize {
      let mut res = alloc<u64>(4usize) in br
      let er: i32 = bench_worker(
        0usize, urls_cnt, 0usize, http_cnt,
        upool, uin_off, uin_len, ubs_off, ubs_len,
        hpool, hoff, hlen, url_lut, tchar_lut, res
      )
      c_usum[0usize] = res[0usize]
      c_uxor[0usize] = res[1usize]
      c_hsum[0usize] = res[2usize]
      c_hxor[0usize] = res[3usize]
      c_err[0usize] = er
    } else {
      #tile(120)
      par for c in 0usize..n_chunks {
        let us: usize = (c * urls_cnt) / n_chunks
        let ue: usize = ((c + 1usize) * urls_cnt) / n_chunks
        let hs: usize = (c * http_cnt) / n_chunks
        let he: usize = ((c + 1usize) * http_cnt) / n_chunks
        region cr {
          let mut res = alloc<u64>(4usize) in cr
          let er: i32 = bench_worker(
            us, ue, hs, he,
            upool, uin_off, uin_len, ubs_off, ubs_len,
            hpool, hoff, hlen, url_lut, tchar_lut, res
          )
          c_usum[c] = res[0usize]
          c_uxor[c] = res[1usize]
          c_hsum[c] = res[2usize]
          c_hxor[c] = res[3usize]
          c_err[c] = er
        }
      }
    }
    let t1: u64 = now_ns()

    let mut u_sum: u64 = 0u64
    let mut u_xor: u64 = 0u64
    let mut h_sum: u64 = 0u64
    let mut h_xor: u64 = 0u64
    for c in 0usize..n_chunks {
      if c_err[c] != OK {
        stderr_str("phase_url bench: internal error ")
        stderr_str(err_name(c_err[c]))
        stderr_str("\n")
        return 1i32
      }
      u_sum = u_sum + c_usum[c]
      u_xor = u_xor ^ c_uxor[c]
      h_sum = h_sum + c_hsum[c]
      h_xor = h_xor ^ c_hxor[c]
    }

    let combined: u64 = u_sum ^
      (wrapping_mul(u_xor, 13787848793156543929u64)) ^
      (wrapping_mul(h_sum, 10723151780598845931u64)) ^
      (wrapping_mul(h_xor, 11400714819323198485u64))
    let digest: u64 = splitmix64(combined)
    let dt_ns: u64 = if t1 > t0 { t1 - t0 } else { 1u64 }
    let ms_100: u64 = (dt_ns + 5000u64) / 10000u64
    let total_ops: u64 = (urls_cnt + http_cnt) as u64
    let ops_s: u64 = (total_ops * 1000000000u64) / dt_ns

    stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;56;189;248m")
    stdout_str("BENCH OK"); stdout_esc(color, "[0m")
    stdout_str(" urls="); stdout_u64(urls_cnt as u64)
    stdout_str(" http="); stdout_u64(http_cnt as u64)
    stdout_str(" jobs="); stdout_u64(jobs as u64)
    stdout_str(" ms="); stdout_fixed2(ms_100)
    stdout_str(" ops_s="); stdout_u64(ops_s)
    stdout_str(" digest="); stdout_hex_u64(digest)
    stdout_str("\n")
    0i32
  }
}

// ============================================================================
// 9. CLI Entrypoint (0=ok, 1=rejected URL/HTTP smuggling, 2=CLI usage error)
// ============================================================================

fn print_help(color: bool) -> () {
  stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;168;85;247m")
  stdout_str("phase_url"); stdout_esc(color, "[0m")
  stdout_str(" - Pure-Phase WHATWG URL Standard & Strict RFC 9110/9112 HTTP/1.1 Parser\n\n")
  stdout_str("Usage:\n")
  stdout_str("  phase_url url <input> [--base <base>] [--no-color]\n")
  stdout_str("  phase_url http (<file> | --hex <hex>) [--mode req|res|auto] [--no-color]\n")
  stdout_str("  phase_url parity [--dump] [--no-color]\n")
  stdout_str("  phase_url selftest [--no-color]\n")
  stdout_str("  phase_url bench [--urls 1000000] [--http 500000] [--jobs 1|15] [--no-color]\n")
}

fn main() -> i32 {
  region mr {
    let argc_i: i64 = cli_arg_count()
    let argc: usize = if argc_i < 0i64 { 0usize } else { argc_i as usize }
    let mut color: bool = !has_no_color_env()

    let mut tmp = alloc<u8>(16384usize) in mr
    let mut cmd = alloc<u8>(64usize) in mr
    let mut cmd_len: usize = 0usize
    let mut pos_arg = alloc<u8>(8192usize) in mr
    let mut pos_len: usize = 0usize
    let mut has_pos: bool = false
    let mut base_arg = alloc<u8>(4096usize) in mr
    let mut base_len: usize = 0usize
    let mut hex_arg = alloc<u8>(131072usize) in mr
    let mut hex_len: usize = 0usize
    let mut has_hex: bool = false
    let mut mode: i32 = 0i32
    let mut urls_cnt: usize = 1000000usize
    let mut http_cnt: usize = 500000usize
    let mut jobs: usize = 1usize
    let mut want_help: bool = false
    let mut dump: bool = false

    let mut ai: usize = 1usize
    while ai < argc {
      let ni: i64 = cli_arg_bytes(ai, tmp)
      let n: usize = if ni < 0i64 { 0usize } else { ni as usize }
      if arg_eq(tmp, n, "--help") || arg_eq(tmp, n, "-h") {
        want_help = true
      } else if arg_eq(tmp, n, "--no-color") {
        color = false
      } else if arg_eq(tmp, n, "--dump") {
        dump = true
      } else if arg_eq(tmp, n, "--base") {
        if ai + 1usize >= argc { stderr_str("phase_url: --base requires a value\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, tmp)
        let vnu: usize = if vn < 0i64 { 0usize } else { vn as usize }
        if vnu >= 4095usize { stderr_str("phase_url: --base too long\n"); return 2i32 }
        base_len = copy_bytes(base_arg, 0usize, tmp, 0usize, vnu)
      } else if arg_eq(tmp, n, "--hex") {
        if ai + 1usize >= argc { stderr_str("phase_url: --hex requires a value\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, tmp)
        let vnu: usize = if vn < 0i64 { 0usize } else { vn as usize }
        if vnu >= 131071usize || vnu > tmp.len() - 0usize { stderr_str("phase_url: --hex too long\n"); return 2i32 }
        hex_len = copy_bytes(hex_arg, 0usize, tmp, 0usize, vnu)
        has_hex = true
      } else if arg_eq(tmp, n, "--mode") {
        if ai + 1usize >= argc { stderr_str("phase_url: --mode requires req|res|auto\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, tmp)
        let vnu: usize = if vn < 0i64 { 0usize } else { vn as usize }
        if arg_eq(tmp, vnu, "auto") { mode = 0i32 }
        else if arg_eq(tmp, vnu, "req") { mode = 1i32 }
        else if arg_eq(tmp, vnu, "res") { mode = 2i32 }
        else { stderr_str("phase_url: invalid --mode\n"); return 2i32 }
      } else if arg_eq(tmp, n, "--urls") {
        if ai + 1usize >= argc { stderr_str("phase_url: --urls requires a number\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, tmp)
        let vnu: usize = if vn < 0i64 { 0usize } else { vn as usize }
        let pv: i64 = parse_u64_arg(tmp, vnu)
        if pv < 0i64 { stderr_str("phase_url: invalid --urls\n"); return 2i32 }
        urls_cnt = pv as usize
      } else if arg_eq(tmp, n, "--http") {
        if ai + 1usize >= argc { stderr_str("phase_url: --http requires a number\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, tmp)
        let vnu: usize = if vn < 0i64 { 0usize } else { vn as usize }
        let pv: i64 = parse_u64_arg(tmp, vnu)
        if pv < 0i64 { stderr_str("phase_url: invalid --http\n"); return 2i32 }
        http_cnt = pv as usize
      } else if arg_eq(tmp, n, "--jobs") {
        if ai + 1usize >= argc { stderr_str("phase_url: --jobs requires a number\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, tmp)
        let vnu: usize = if vn < 0i64 { 0usize } else { vn as usize }
        let pv: i64 = parse_u64_arg(tmp, vnu)
        if pv < 1i64 { stderr_str("phase_url: invalid --jobs\n"); return 2i32 }
        jobs = pv as usize
      } else if n > 0usize && tmp[0usize] == 45u8 && !(cmd_len > 0usize && arg_eq(cmd, cmd_len, "url") && !has_pos) {
        stderr_str("phase_url: unknown flag\n")
        return 2i32
      } else if cmd_len == 0usize {
        if n > 63usize { stderr_str("phase_url: unknown command\n"); return 2i32 }
        cmd_len = copy_bytes(cmd, 0usize, tmp, 0usize, n)
      } else if !has_pos {
        if n >= 8191usize { stderr_str("phase_url: argument too long\n"); return 2i32 }
        pos_len = copy_bytes(pos_arg, 0usize, tmp, 0usize, n)
        pos_arg[pos_len] = 0u8
        has_pos = true
      } else {
        stderr_str("phase_url: unexpected positional argument\n")
        return 2i32
      }
      ai = ai + 1usize
    }

    if want_help || cmd_len == 0usize {
      print_help(color)
      return 0i32
    }

    let mut url_lut = alloc<u8>(256usize) in mr
    let mut tchar_lut = alloc<u8>(256usize) in mr
    init_luts(url_lut, tchar_lut)

    if arg_eq(cmd, cmd_len, "parity") || arg_eq(cmd, cmd_len, "selftest") {
      return run_parity(color, dump, url_lut, tchar_lut)
    }

    if arg_eq(cmd, cmd_len, "bench") {
      return run_bench(urls_cnt, http_cnt, jobs, color, url_lut, tchar_lut)
    }

    if arg_eq(cmd, cmd_len, "url") {
      let mut out_buf = alloc<u8>(8192usize) in mr
      let mut out_meta = alloc<usize>(26usize) in mr
      let mut base_buf = alloc<u8>(8192usize) in mr
      let mut base_meta = alloc<usize>(26usize) in mr
      let mut clean = alloc<u8>(4096usize) in mr
      let mut tmp1 = alloc<u8>(1024usize) in mr
      let mut tmp2 = alloc<u8>(1024usize) in mr
      let mut seg_buf = alloc<u8>(4096usize) in mr
      let mut seg_off = alloc<usize>(128usize) in mr
      let mut seg_len = alloc<usize>(128usize) in mr
      let mut cps = alloc<u32>(256usize) in mr
      let mut sch_b = alloc<u8>(64usize) in mr
      let mut usr_b = alloc<u8>(512usize) in mr
      let mut pwd_b = alloc<u8>(512usize) in mr
      let mut hst_b = alloc<u8>(1024usize) in mr
      let mut prt_b = alloc<u8>(16usize) in mr
      let mut pth_b = alloc<u8>(2048usize) in mr
      let mut qry_b = alloc<u8>(2048usize) in mr
      let mut hsh_b = alloc<u8>(1024usize) in mr
      let mut v4_parts = alloc<u64>(6usize) in mr
      let mut v6_addr = alloc<u16>(8usize) in mr

      let rc: i32 = url_parse(
        pos_arg, pos_len, base_arg, base_len, url_lut,
        out_buf, out_meta, base_buf, base_meta,
        clean, tmp1, tmp2, seg_buf, seg_off, seg_len, cps,
        sch_b, usr_b, pwd_b, hst_b, prt_b, pth_b, qry_b, hsh_b,
        v4_parts, v6_addr
      )
      if rc != OK {
        stderr_str("phase_url: REJECTED ")
        stderr_str(err_name(rc))
        stderr_str("\n")
        return 1i32
      }
      let dig: u64 = url_canonical_digest(out_buf, out_meta)
      stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;34;211;238m")
      stdout_str("URL OK"); stdout_esc(color, "[0m")
      stdout_str(" href="); stdout_slice(out_buf, out_meta[0usize], out_meta[1usize])
      stdout_str(" origin="); stdout_slice(out_buf, out_meta[2usize], out_meta[3usize])
      stdout_str(" protocol="); stdout_slice(out_buf, out_meta[4usize], out_meta[5usize])
      stdout_str(" host="); stdout_slice(out_buf, out_meta[10usize], out_meta[11usize])
      stdout_str(" pathname="); stdout_slice(out_buf, out_meta[16usize], out_meta[17usize])
      stdout_str(" search="); stdout_slice(out_buf, out_meta[18usize], out_meta[19usize])
      stdout_str(" hash="); stdout_slice(out_buf, out_meta[20usize], out_meta[21usize])
      stdout_str(" digest="); stdout_hex_u64(dig)
      stdout_str("\n")
      return 0i32
    }

    if arg_eq(cmd, cmd_len, "http") {
      let in_cap: usize = 524288usize
      let mut in_buf = alloc<u8>(in_cap) in mr
      let mut in_sz: usize = 0usize
      if has_hex {
        if hex_len > hex_arg.len() { stderr_str("phase_url: invalid --hex\n"); return 1i32 }
        let dl: i64 = decode_hex_bytes(hex_arg, hex_len, in_buf, in_cap)
        if dl < 0i64 { stderr_str("phase_url: invalid --hex\n"); return 1i32 }
        in_sz = dl as usize
      } else if has_pos {
        let rl: i64 = read_file_all(pos_arg, in_buf, in_cap)
        if rl < 0i64 { stderr_str("phase_url: failed to read file\n"); return 1i32 }
        in_sz = rl as usize
      } else {
        stderr_str("phase_url: http requires <file> or --hex <hex>\n")
        return 2i32
      }
      let mut hmeta = alloc<u64>(12usize) in mr
      let mut line_tmp = alloc<usize>(2usize) in mr
      let rc: i32 = http1_parse(in_buf, in_sz, mode, tchar_lut, hmeta, line_tmp)
      if rc != OK {
        stderr_str("phase_url: REJECTED ")
        stderr_str(err_name(rc))
        stderr_str("\n")
        return 1i32
      }
      stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;34;211;238m")
      stdout_str("HTTP OK"); stdout_esc(color, "[0m")
      stdout_str(" kind="); stdout_str(if hmeta[0usize] != 0u64 { "RES" } else { "REQ" })
      stdout_str(" version="); stdout_str(if hmeta[7usize] != 0u64 { "HTTP/1.1" } else { "HTTP/1.0" })
      if hmeta[0usize] != 0u64 {
        stdout_str(" status="); stdout_u64(hmeta[1usize])
      } else {
        stdout_str(" method="); stdout_slice(in_buf, hmeta[8usize] as usize, hmeta[9usize] as usize)
        stdout_str(" target="); stdout_slice(in_buf, hmeta[10usize] as usize, hmeta[11usize] as usize)
      }
      stdout_str(" headers="); stdout_u64(hmeta[2usize])
      stdout_str(" trailers="); stdout_u64(hmeta[3usize])
      stdout_str(" body_len="); stdout_u64(hmeta[4usize])
      stdout_str(" digest="); stdout_hex_u64(hmeta[6usize])
      stdout_str("\n")
      return 0i32
    }

    stderr_str("phase_url: unknown command (try --help)\n")
    2i32
  }
}
