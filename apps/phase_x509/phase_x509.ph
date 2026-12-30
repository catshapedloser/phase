// phase_x509.ph - Pure-Phase Zero-Unsafe ASN.1 DER + PEM + RFC 5280 X.509 Parser,
// Chain/Validity Inspector, and RFC 6125 Hostname/IP SAN Matcher.
//
// Zero external crypto/ASN.1 libraries. Zero unsafe. Pure ASCII source.
// Still leans on: phasec compiler + clang ARM64 link + phase_rt runtime +
// macOS libSystem POSIX syscalls (open, lseek, read, close, getenv, strlen, time)
// and GCD dispatch_apply_f for `par for`.

use std::env::env_is_nonempty;
use std::fs::{open_ro, lseek_fd, read_fd_range, close_fd, seek_set, seek_end};
use std::time::wall_time_sec;

fn cstr_prefix_len(buf: &[u8]) -> usize {
  let mut n: usize = 0usize
  while n < buf.len() && buf[n] != 0u8 {
    n = n + 1usize
  }
  n
}

// ============================================================================
// Constants & Error Codes
// ============================================================================

const MAX_DER_DEPTH: usize = 32usize
const MAX_CERT_DER: usize = 65536usize
const MAX_BUNDLE_BYTES: usize = 16777216usize
const MAX_BUNDLE_CERTS: usize = 4096usize
const MAX_EXTS_PER_CERT: usize = 64usize
const MAX_EKU_PER_CERT: usize = 32usize
const MAX_SAN_PER_CERT: usize = 128usize
const SAN_STRIDE: usize = 3usize
const CERT_META_LEN: usize = 32usize

const X509_OK: i32 = 0i32
const ERR_EOF: i32 = -1i32
const ERR_INDEFINITE_LEN: i32 = -2i32
const ERR_NON_CANONICAL_LEN: i32 = -3i32
const ERR_BAD_LEN: i32 = -4i32
const ERR_TRUNCATED: i32 = -5i32
const ERR_DEPTH_LIMIT: i32 = -6i32
const ERR_TRAILING_GARBAGE: i32 = -7i32
const ERR_NON_MINIMAL_INT: i32 = -8i32
const ERR_NON_CANONICAL_BOOL: i32 = -9i32
const ERR_BAD_NULL: i32 = -10i32
const ERR_BAD_BITSTRING: i32 = -11i32
const ERR_BAD_OID: i32 = -12i32
const ERR_BAD_UTF8: i32 = -13i32
const ERR_BAD_TAG_CLASS: i32 = -14i32
const ERR_BAD_HIGH_TAG: i32 = -15i32
const ERR_PEM_ORPHAN_END: i32 = -20i32
const ERR_PEM_MALFORMED_HDR: i32 = -21i32
const ERR_PEM_UNEXPECTED_LABEL: i32 = -22i32
const ERR_PEM_NESTED_BEGIN: i32 = -23i32
const ERR_PEM_LABEL_MISMATCH: i32 = -24i32
const ERR_PEM_UNCLOSED: i32 = -25i32
const ERR_PEM_BAD_BASE64: i32 = -26i32
const ERR_PEM_EMPTY_BLOCK: i32 = -27i32
const ERR_PEM_NO_CERTS: i32 = -28i32
const ERR_CAPACITY: i32 = -29i32
const ERR_X509_STRUCTURE: i32 = -30i32
const ERR_X509_VERSION: i32 = -31i32
const ERR_X509_SIGALG_MISMATCH: i32 = -32i32
const ERR_X509_BAD_TIME: i32 = -33i32
const ERR_X509_BAD_SPKI: i32 = -34i32
const ERR_X509_BAD_EXT: i32 = -35i32
const ERR_X509_DUP_EXT: i32 = -36i32
const ERR_X509_BAD_DN: i32 = -37i32
const ERR_X509_BAD_SAN: i32 = -38i32
const ERR_BAD_WILDCARD: i32 = -40i32

// Key type IDs
const KT_OTHER: i64 = 0i64
const KT_RSA: i64 = 1i64
const KT_EC_P256: i64 = 2i64
const KT_EC_P384: i64 = 3i64
const KT_EC_P521: i64 = 4i64
const KT_ED25519: i64 = 5i64
const KT_ED448: i64 = 6i64

// SAN kinds
const SAN_EMAIL: usize = 1usize
const SAN_DNS: usize = 2usize
const SAN_DIRNAME: usize = 4usize
const SAN_URI: usize = 6usize
const SAN_IP: usize = 7usize

// Meta indices in cert_meta: [i64; 32]
const M_VERSION: usize = 0usize
const M_SER_S: usize = 1usize
const M_SER_E: usize = 2usize
const M_SIG_S: usize = 3usize
const M_SIG_E: usize = 4usize
const M_ISS_S: usize = 5usize
const M_ISS_E: usize = 6usize
const M_SUB_S: usize = 7usize
const M_SUB_E: usize = 8usize
const M_NB_EPOCH: usize = 9usize
const M_NA_EPOCH: usize = 10usize
const M_NB_YMD: usize = 11usize
const M_NB_HMS: usize = 12usize
const M_NA_YMD: usize = 13usize
const M_NA_HMS: usize = 14usize
const M_KEY_TYPE: usize = 15usize
const M_KEY_BITS: usize = 16usize
const M_IS_CA: usize = 17usize
const M_PATH_LEN: usize = 18usize
const M_KEY_USAGE: usize = 19usize
const M_EKU_CNT: usize = 20usize
const M_SAN_CNT: usize = 21usize
const M_SKI_S: usize = 22usize
const M_SKI_E: usize = 23usize
const M_AKI_S: usize = 24usize
const M_AKI_E: usize = 25usize
const M_DIGEST: usize = 26usize
const M_HAS_BC: usize = 27usize
const M_TLV_CNT: usize = 28usize
const M_MAX_DEPTH: usize = 29usize

fn err_name(rc: i32) -> str {
  if rc == X509_OK { return "OK" }
  if rc == ERR_EOF { return "ERR_EOF" }
  if rc == ERR_INDEFINITE_LEN { return "ERR_INDEFINITE_LEN" }
  if rc == ERR_NON_CANONICAL_LEN { return "ERR_NON_CANONICAL_LEN" }
  if rc == ERR_BAD_LEN { return "ERR_BAD_LEN" }
  if rc == ERR_TRUNCATED { return "ERR_TRUNCATED" }
  if rc == ERR_DEPTH_LIMIT { return "ERR_DEPTH_LIMIT" }
  if rc == ERR_TRAILING_GARBAGE { return "ERR_TRAILING_GARBAGE" }
  if rc == ERR_NON_MINIMAL_INT { return "ERR_NON_MINIMAL_INT" }
  if rc == ERR_NON_CANONICAL_BOOL { return "ERR_NON_CANONICAL_BOOL" }
  if rc == ERR_BAD_NULL { return "ERR_BAD_NULL" }
  if rc == ERR_BAD_BITSTRING { return "ERR_BAD_BITSTRING" }
  if rc == ERR_BAD_OID { return "ERR_BAD_OID" }
  if rc == ERR_BAD_UTF8 { return "ERR_BAD_UTF8" }
  if rc == ERR_BAD_TAG_CLASS { return "ERR_BAD_TAG_CLASS" }
  if rc == ERR_BAD_HIGH_TAG { return "ERR_BAD_HIGH_TAG" }
  if rc == ERR_PEM_ORPHAN_END { return "ERR_PEM_ORPHAN_END" }
  if rc == ERR_PEM_MALFORMED_HDR { return "ERR_PEM_MALFORMED_HDR" }
  if rc == ERR_PEM_UNEXPECTED_LABEL { return "ERR_PEM_UNEXPECTED_LABEL" }
  if rc == ERR_PEM_NESTED_BEGIN { return "ERR_PEM_NESTED_BEGIN" }
  if rc == ERR_PEM_LABEL_MISMATCH { return "ERR_PEM_LABEL_MISMATCH" }
  if rc == ERR_PEM_UNCLOSED { return "ERR_PEM_UNCLOSED" }
  if rc == ERR_PEM_BAD_BASE64 { return "ERR_PEM_BAD_BASE64" }
  if rc == ERR_PEM_EMPTY_BLOCK { return "ERR_PEM_EMPTY_BLOCK" }
  if rc == ERR_PEM_NO_CERTS { return "ERR_PEM_NO_CERTS" }
  if rc == ERR_CAPACITY { return "ERR_CAPACITY" }
  if rc == ERR_X509_STRUCTURE { return "ERR_X509_STRUCTURE" }
  if rc == ERR_X509_VERSION { return "ERR_X509_VERSION" }
  if rc == ERR_X509_SIGALG_MISMATCH { return "ERR_X509_SIGALG_MISMATCH" }
  if rc == ERR_X509_BAD_TIME { return "ERR_X509_BAD_TIME" }
  if rc == ERR_X509_BAD_SPKI { return "ERR_X509_BAD_SPKI" }
  if rc == ERR_X509_BAD_EXT { return "ERR_X509_BAD_EXT" }
  if rc == ERR_X509_DUP_EXT { return "ERR_X509_DUP_EXT" }
  if rc == ERR_X509_BAD_DN { return "ERR_X509_BAD_DN" }
  if rc == ERR_X509_BAD_SAN { return "ERR_X509_BAD_SAN" }
  if rc == ERR_BAD_WILDCARD { return "ERR_BAD_WILDCARD" }
  "ERR_UNKNOWN"
}

// ============================================================================
// 1. Low-Level I/O, ANSI Color (NO_COLOR), POSIX File Read, Hex, FNV-1a
// ============================================================================

fn has_no_color_env() -> bool {
  env_is_nonempty("NO_COLOR")
}

fn current_utc_epoch() -> i64 {
  wall_time_sec()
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

fn stdout_bytes_range(buf: &[u8], s: usize, e: usize) -> () {
  if s < e && e <= buf.len() {
    let _w: i64 = write_stdout_bytes(&buf[s..e])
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
    let mut b = alloc<u8>(24usize) in r
    let n: usize = write_u64_dec(b, 0usize, val)
    let _w: i64 = write_stdout_bytes(&b[0usize..n])
  }
}

fn stdout_i64(val: i64) -> () {
  if val < 0i64 {
    stdout_str("-")
    stdout_u64((0i64 - val) as u64)
  } else {
    stdout_u64(val as u64)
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
      let shift: u64 = ((15usize - i) * 4usize) as u64
      let nib: u32 = ((v >> shift) & 15u64) as u32
      b[i] = if nib < 10u32 { (48u32 + nib) as u8 } else { (87u32 + nib) as u8 }
    }
    let _w: i64 = write_stdout_bytes(&b[0usize..16usize])
  }
}

fn stdout_hex_lower(src: &[u8], s: usize, e: usize) -> () {
  if s >= e || e > src.len() { return }
  let len: usize = e - s
  region r {
    let mut b = alloc<u8>(len * 2usize) in r
    for i in 0usize..len {
      let v: u8 = src[s + i]
      let hi: u8 = (v >> 4u8) & 15u8
      let lo: u8 = v & 15u8
      b[i * 2usize] = if hi < 10u8 { 48u8 + hi } else { 87u8 + hi }
      b[i * 2usize + 1usize] = if lo < 10u8 { 48u8 + lo } else { 87u8 + lo }
    }
    let _w: i64 = write_stdout_bytes(&b[0usize..(len * 2usize)])
  }
}

fn stdout_hex_upper(src: &[u8], s: usize, e: usize) -> () {
  if s >= e || e > src.len() { return }
  let len: usize = e - s
  region r {
    let mut b = alloc<u8>(len * 2usize) in r
    for i in 0usize..len {
      let v: u8 = src[s + i]
      let hi: u8 = (v >> 4u8) & 15u8
      let lo: u8 = v & 15u8
      b[i * 2usize] = if hi < 10u8 { 48u8 + hi } else { 55u8 + hi }
      b[i * 2usize + 1usize] = if lo < 10u8 { 48u8 + lo } else { 55u8 + lo }
    }
    let _w: i64 = write_stdout_bytes(&b[0usize..(len * 2usize)])
  }
}

fn arg_eq(buf: &[u8], len: usize, lit: str) -> bool {
  if len != lit.len() || len > buf.len() { return false }
  for i in 0usize..len {
    if buf[i] != str_byte(lit, i) { return false }
  }
  true
}

fn bytes_eq_slice(a: &[u8], as0: usize, ae0: usize, b: &[u8], bs0: usize, be0: usize) -> bool {
  if ae0 < as0 || be0 < bs0 { return false }
  let la: usize = ae0 - as0
  let lb: usize = be0 - bs0
  if la != lb { return false }
  if ae0 > a.len() || be0 > b.len() { return false }
  for i in 0usize..la {
    if a[as0 + i] != b[bs0 + i] { return false }
  }
  true
}

fn bytes_eq_same(a: &[u8], as0: usize, ae0: usize, bs0: usize, be0: usize) -> bool {
  if ae0 < as0 || be0 < bs0 { return false }
  let la: usize = ae0 - as0
  let lb: usize = be0 - bs0
  if la != lb { return false }
  if ae0 > a.len() || be0 > a.len() { return false }
  for i in 0usize..la {
    if a[as0 + i] != a[bs0 + i] { return false }
  }
  true
}

fn parse_u64_ascii(buf: &[u8], len: usize) -> i64 {
  if len == 0usize || len > buf.len() { return -1i64 }
  let mut v: u64 = 0u64
  for i in 0usize..len {
    let c: u8 = buf[i]
    if c < 48u8 || c > 57u8 { return -1i64 }
    let d: u64 = (c - 48u8) as u64
    if v > 184467440737095516u64 { return -1i64 }
    v = v * 10u64 + d
  }
  v as i64
}

fn hex_nibble(c: u8) -> i32 {
  if c >= 48u8 && c <= 57u8 { return (c - 48u8) as i32 }
  if c >= 65u8 && c <= 70u8 { return (c - 55u8) as i32 }
  if c >= 97u8 && c <= 102u8 { return (c - 87u8) as i32 }
  -1i32
}

fn decode_hex_strict(src: &[u8], slen: usize, out: &mut [u8], cap: usize) -> i64 {
  if slen > src.len() { return -1i64 }
  if (slen & 1usize) != 0usize { return -1i64 }
  let n: usize = slen / 2usize
  if n > cap || n > out.len() { return -1i64 }
  for i in 0usize..n {
    let hi: i32 = hex_nibble(src[i * 2usize])
    let lo: i32 = hex_nibble(src[i * 2usize + 1usize])
    if hi < 0i32 || lo < 0i32 { return -1i64 }
    out[i] = ((hi << 4i32) | lo) as u8
  }
  n as i64
}

fn decode_hex_lit(lit: str, out: &mut [u8], cap: usize) -> i64 {
  let n: usize = lit.len()
  region r {
    let mut tmp = alloc<u8>(n + 1usize) in r
    for i in 0usize..n { tmp[i] = str_byte(lit, i) }
    return decode_hex_strict(tmp, n, out, cap)
  }
}

fn read_file_all(path_z: &[u8], dst: &mut [u8], dcap: usize) -> i64 {
  let plen: usize = cstr_prefix_len(path_z)
  let fd: i32 = open_ro(&path_z[0usize..plen])
  if fd < 0i32 { return -1i64 }
  let sz: i64 = lseek_fd(fd, 0i64, seek_end())
  if sz < 0i64 || (sz as usize) > dcap || (sz as usize) > dst.len() {
    let _c: i32 = close_fd(fd)
    return -2i64
  }
  let _s: i64 = lseek_fd(fd, 0i64, seek_set())
  let want: usize = sz as usize
  let mut got: usize = 0usize
  while got < want {
    let r: i64 = read_fd_range(fd, &mut dst[got..want], want - got)
    if r <= 0i64 {
      let _c: i32 = close_fd(fd)
      return -1i64
    }
    got = got + (r as usize)
  }
  let _c: i32 = close_fd(fd)
  got as i64
}

fn fnv_init() -> u64 { 14695981039346656037u64 }

fn fnv_u8(h: u64, b: u8) -> u64 {
  wrapping_mul(h ^ (b as u64), 1099511628211u64)
}

fn fnv_bytes(h0: u64, src: &[u8], s: usize, e: usize) -> u64 {
  let mut h: u64 = h0
  if s < e && e <= src.len() {
    let mut i: usize = s
    while i < e {
      h = wrapping_mul(h ^ (src[i] as u64), 1099511628211u64)
      i = i + 1usize
    }
  }
  h
}

fn fnv_u32(h0: u64, v: u32) -> u64 {
  let mut h: u64 = h0
  h = fnv_u8(h, (v & 255u32) as u8)
  h = fnv_u8(h, ((v >> 8u32) & 255u32) as u8)
  h = fnv_u8(h, ((v >> 16u32) & 255u32) as u8)
  h = fnv_u8(h, ((v >> 24u32) & 255u32) as u8)
  h
}

fn fnv_u64(h0: u64, v: u64) -> u64 {
  let mut h: u64 = h0
  h = fnv_u8(h, (v & 255u64) as u8)
  h = fnv_u8(h, ((v >> 8u64) & 255u64) as u8)
  h = fnv_u8(h, ((v >> 16u64) & 255u64) as u8)
  h = fnv_u8(h, ((v >> 24u64) & 255u64) as u8)
  h = fnv_u8(h, ((v >> 32u64) & 255u64) as u8)
  h = fnv_u8(h, ((v >> 40u64) & 255u64) as u8)
  h = fnv_u8(h, ((v >> 48u64) & 255u64) as u8)
  h = fnv_u8(h, ((v >> 56u64) & 255u64) as u8)
  h
}

// ============================================================================
// 2. Strict Base64 & PEM Armor Parser (RFC 7468, zero silent drops)
// ============================================================================

fn b64_init_lut(lut: &mut [u8]) -> () {
  if lut.len() < 256usize { return }
  for i in 0usize..256usize { lut[i] = 255u8 }
  // 'A'..'Z' -> 0..25
  for i in 0usize..26usize { lut[65usize + i] = i as u8 }
  // 'a'..'z' -> 26..51
  for i in 0usize..26usize { lut[97usize + i] = (26usize + i) as u8 }
  // '0'..'9' -> 52..61
  for i in 0usize..10usize { lut[48usize + i] = (52usize + i) as u8 }
  lut[43usize] = 62u8  // '+'
  lut[47usize] = 63u8  // '/'
  lut[61usize] = 253u8 // '='
  lut[9usize] = 254u8  // '\t'
  lut[10usize] = 254u8 // '\n'
  lut[13usize] = 254u8 // '\r'
  lut[32usize] = 254u8 // ' '
}

fn b64_init_lut32(lut32: &mut [u32]) -> () {
  if lut32.len() < 1024usize { return }
  let bad: u32 = 2147483648u32
  for i in 0usize..1024usize { lut32[i] = bad }
  for i in 0usize..26usize {
    let v: u32 = i as u32
    let c: usize = 65usize + i
    lut32[c] = v << 2u32
    lut32[256usize + c] = (v >> 4u32) | ((v & 15u32) << 12u32)
    lut32[512usize + c] = ((v >> 2u32) << 8u32) | ((v & 3u32) << 22u32)
    lut32[768usize + c] = v << 16u32
  }
  for i in 0usize..26usize {
    let v: u32 = (26usize + i) as u32
    let c: usize = 97usize + i
    lut32[c] = v << 2u32
    lut32[256usize + c] = (v >> 4u32) | ((v & 15u32) << 12u32)
    lut32[512usize + c] = ((v >> 2u32) << 8u32) | ((v & 3u32) << 22u32)
    lut32[768usize + c] = v << 16u32
  }
  for i in 0usize..10usize {
    let v: u32 = (52usize + i) as u32
    let c: usize = 48usize + i
    lut32[c] = v << 2u32
    lut32[256usize + c] = (v >> 4u32) | ((v & 15u32) << 12u32)
    lut32[512usize + c] = ((v >> 2u32) << 8u32) | ((v & 3u32) << 22u32)
    lut32[768usize + c] = v << 16u32
  }
  let vp: u32 = 62u32
  lut32[43usize] = vp << 2u32
  lut32[256usize + 43usize] = (vp >> 4u32) | ((vp & 15u32) << 12u32)
  lut32[512usize + 43usize] = ((vp >> 2u32) << 8u32) | ((vp & 3u32) << 22u32)
  lut32[768usize + 43usize] = vp << 16u32
  let vs: u32 = 63u32
  lut32[47usize] = vs << 2u32
  lut32[256usize + 47usize] = (vs >> 4u32) | ((vs & 15u32) << 12u32)
  lut32[512usize + 47usize] = ((vs >> 2u32) << 8u32) | ((vs & 3u32) << 22u32)
  lut32[768usize + 47usize] = vs << 16u32
}

fn b64_decode_strict_fast(src: &[u8], start: usize, end: usize, lut: &[u8], lut32: &[u32], dst: &mut [u8], dcap: usize) -> i32 {
  if end > src.len() || start > end || lut.len() < 256usize || lut32.len() < 1024usize || dcap > dst.len() {
    return ERR_PEM_BAD_BASE64
  }
  let mut p: usize = start
  let mut out_n: usize = 0usize
  let mut pad_seen: bool = false
  let mut q0: u8 = 0u8
  let mut q1: u8 = 0u8
  let mut q2: u8 = 0u8
  let mut qcnt: usize = 0usize

  while p < end {
    if qcnt == 0usize && !pad_seen {
      while p + 8usize <= end && out_n + 7usize <= dcap {
        let w0: u32 = load_le32(src, p)
        let w1: u32 = load_le32(src, p + 4usize)
        let v0: u32 = lut32[(w0 & 255u32) as usize] |
          lut32[256usize + (((w0 >> 8u32) & 255u32) as usize)] |
          lut32[512usize + (((w0 >> 16u32) & 255u32) as usize)] |
          lut32[768usize + ((w0 >> 24u32) as usize)]
        let v1: u32 = lut32[(w1 & 255u32) as usize] |
          lut32[256usize + (((w1 >> 8u32) & 255u32) as usize)] |
          lut32[512usize + (((w1 >> 16u32) & 255u32) as usize)] |
          lut32[768usize + ((w1 >> 24u32) as usize)]
        if ((v0 | v1) & 2147483648u32) == 0u32 {
          store_le32(dst, out_n, v0)
          store_le32(dst, out_n + 3usize, v1)
          out_n = out_n + 6usize
          p = p + 8usize
        } else if (v0 & 2147483648u32) == 0u32 {
          store_le32(dst, out_n, v0)
          out_n = out_n + 3usize
          p = p + 4usize
          if src[p] == 10u8 {
            p = p + 1usize
          } else if src[p] == 13u8 && p + 1usize < end && src[p + 1usize] == 10u8 {
            p = p + 2usize
          } else {
            break
          }
        } else if src[p] == 10u8 {
          p = p + 1usize
        } else if src[p] == 13u8 && p + 1usize < end && src[p + 1usize] == 10u8 {
          p = p + 2usize
        } else {
          break
        }
      }
      if p >= end { break }
      if p + 4usize <= end && out_n + 4usize <= dcap {
        let w0: u32 = load_le32(src, p)
        let v0: u32 = lut32[(w0 & 255u32) as usize] |
          lut32[256usize + (((w0 >> 8u32) & 255u32) as usize)] |
          lut32[512usize + (((w0 >> 16u32) & 255u32) as usize)] |
          lut32[768usize + ((w0 >> 24u32) as usize)]
        if (v0 & 2147483648u32) == 0u32 {
          store_le32(dst, out_n, v0)
          out_n = out_n + 3usize
          p = p + 4usize
          continue
        }
      }
    }
    let v: u8 = lut[src[p] as usize]
    p = p + 1usize
    if v == 254u8 { continue }
    if v == 255u8 { return ERR_PEM_BAD_BASE64 }
    if v == 253u8 {
      if qcnt < 2usize { return ERR_PEM_BAD_BASE64 }
      if qcnt == 2usize {
        let mut found_eq: bool = false
        while p < end {
          let v2: u8 = lut[src[p] as usize]
          p = p + 1usize
          if v2 == 254u8 { continue }
          if v2 == 253u8 { found_eq = true; break }
          return ERR_PEM_BAD_BASE64
        }
        if !found_eq { return ERR_PEM_BAD_BASE64 }
        if (q1 & 15u8) != 0u8 { return ERR_PEM_BAD_BASE64 }
        if out_n + 1usize > dcap { return ERR_CAPACITY }
        dst[out_n] = (q0 << 2u8) | (q1 >> 4u8)
        out_n = out_n + 1usize
        qcnt = 0usize
        pad_seen = true
      } else {
        if (q2 & 3u8) != 0u8 { return ERR_PEM_BAD_BASE64 }
        if out_n + 2usize > dcap { return ERR_CAPACITY }
        dst[out_n] = (q0 << 2u8) | (q1 >> 4u8)
        dst[out_n + 1usize] = ((q1 & 15u8) << 4u8) | (q2 >> 2u8)
        out_n = out_n + 2usize
        qcnt = 0usize
        pad_seen = true
      }
      continue
    }
    if pad_seen { return ERR_PEM_BAD_BASE64 }
    if qcnt == 0usize {
      q0 = v; qcnt = 1usize
    } else if qcnt == 1usize {
      q1 = v; qcnt = 2usize
    } else if qcnt == 2usize {
      q2 = v; qcnt = 3usize
    } else {
      if out_n + 3usize > dcap { return ERR_CAPACITY }
      dst[out_n] = (q0 << 2u8) | (q1 >> 4u8)
      dst[out_n + 1usize] = ((q1 & 15u8) << 4u8) | (q2 >> 2u8)
      dst[out_n + 2usize] = ((q2 & 3u8) << 6u8) | v
      out_n = out_n + 3usize
      qcnt = 0usize
    }
  }
  if qcnt != 0usize { return ERR_PEM_BAD_BASE64 }
  if out_n == 0usize { return ERR_PEM_EMPTY_BLOCK }
  out_n as i32
}

fn b64_decode_strict(src: &[u8], start: usize, end: usize, lut: &[u8], dst: &mut [u8], dcap: usize) -> i32 {
  if end > src.len() || start > end || lut.len() < 256usize || dcap > dst.len() {
    return ERR_PEM_BAD_BASE64
  }
  let mut p: usize = start
  let mut out_n: usize = 0usize
  let mut pad_seen: bool = false
  let mut q0: u8 = 0u8
  let mut q1: u8 = 0u8
  let mut q2: u8 = 0u8
  let mut qcnt: usize = 0usize

  while p < end {
    // Fast 8-char and 4-char unrolled paths when aligned and no padding seen yet
    if qcnt == 0usize && !pad_seen {
      while p + 8usize <= end && out_n + 6usize <= dcap {
        let c0: u8 = lut[src[p] as usize]
        let c1: u8 = lut[src[p + 1usize] as usize]
        let c2: u8 = lut[src[p + 2usize] as usize]
        let c3: u8 = lut[src[p + 3usize] as usize]
        let c4: u8 = lut[src[p + 4usize] as usize]
        let c5: u8 = lut[src[p + 5usize] as usize]
        let c6: u8 = lut[src[p + 6usize] as usize]
        let c7: u8 = lut[src[p + 7usize] as usize]
        if (c0 | c1 | c2 | c3 | c4 | c5 | c6 | c7) < 64u8 {
          dst[out_n] = (c0 << 2u8) | (c1 >> 4u8)
          dst[out_n + 1usize] = ((c1 & 15u8) << 4u8) | (c2 >> 2u8)
          dst[out_n + 2usize] = ((c2 & 3u8) << 6u8) | c3
          dst[out_n + 3usize] = (c4 << 2u8) | (c5 >> 4u8)
          dst[out_n + 4usize] = ((c5 & 15u8) << 4u8) | (c6 >> 2u8)
          dst[out_n + 5usize] = ((c6 & 3u8) << 6u8) | c7
          out_n = out_n + 6usize
          p = p + 8usize
        } else {
          break
        }
      }
      if p >= end { break }
      if p + 4usize <= end {
        let c0: u8 = lut[src[p] as usize]
        let c1: u8 = lut[src[p + 1usize] as usize]
        let c2: u8 = lut[src[p + 2usize] as usize]
        let c3: u8 = lut[src[p + 3usize] as usize]
        if (c0 | c1 | c2 | c3) < 64u8 {
          if out_n + 3usize > dcap { return ERR_CAPACITY }
          dst[out_n] = (c0 << 2u8) | (c1 >> 4u8)
          dst[out_n + 1usize] = ((c1 & 15u8) << 4u8) | (c2 >> 2u8)
          dst[out_n + 2usize] = ((c2 & 3u8) << 6u8) | c3
          out_n = out_n + 3usize
          p = p + 4usize
          continue
        }
      }
    }
    let v: u8 = lut[src[p] as usize]
    p = p + 1usize
    if v == 254u8 { continue }
    if v == 255u8 { return ERR_PEM_BAD_BASE64 }
    if v == 253u8 {
      // Padding '=': only valid at position 2 or 3 of a quantum
      if qcnt < 2usize { return ERR_PEM_BAD_BASE64 }
      if qcnt == 2usize {
        // Expect a second '=' (possibly separated by whitespace)
        let mut found_eq: bool = false
        while p < end {
          let v2: u8 = lut[src[p] as usize]
          p = p + 1usize
          if v2 == 254u8 { continue }
          if v2 == 253u8 { found_eq = true; break }
          return ERR_PEM_BAD_BASE64
        }
        if !found_eq { return ERR_PEM_BAD_BASE64 }
        // Strict canonical Base64: unused lower 4 bits of q1 must be 0
        if (q1 & 15u8) != 0u8 { return ERR_PEM_BAD_BASE64 }
        if out_n + 1usize > dcap { return ERR_CAPACITY }
        dst[out_n] = (q0 << 2u8) | (q1 >> 4u8)
        out_n = out_n + 1usize
        qcnt = 0usize
        pad_seen = true
      } else {
        // qcnt == 3: single '=' at position 3
        // Strict canonical Base64: unused lower 2 bits of q2 must be 0
        if (q2 & 3u8) != 0u8 { return ERR_PEM_BAD_BASE64 }
        if out_n + 2usize > dcap { return ERR_CAPACITY }
        dst[out_n] = (q0 << 2u8) | (q1 >> 4u8)
        dst[out_n + 1usize] = ((q1 & 15u8) << 4u8) | (q2 >> 2u8)
        out_n = out_n + 2usize
        qcnt = 0usize
        pad_seen = true
      }
      continue
    }
    // Regular base64 digit after padding is illegal
    if pad_seen { return ERR_PEM_BAD_BASE64 }
    if qcnt == 0usize {
      q0 = v; qcnt = 1usize
    } else if qcnt == 1usize {
      q1 = v; qcnt = 2usize
    } else if qcnt == 2usize {
      q2 = v; qcnt = 3usize
    } else {
      if out_n + 3usize > dcap { return ERR_CAPACITY }
      dst[out_n] = (q0 << 2u8) | (q1 >> 4u8)
      dst[out_n + 1usize] = ((q1 & 15u8) << 4u8) | (q2 >> 2u8)
      dst[out_n + 2usize] = ((q2 & 3u8) << 6u8) | v
      out_n = out_n + 3usize
      qcnt = 0usize
    }
  }
  if qcnt != 0usize { return ERR_PEM_BAD_BASE64 }
  if out_n == 0usize { return ERR_PEM_EMPTY_BLOCK }
  out_n as i32
}

// Pure inline checks for "-----BEGIN CERTIFICATE-----" and "-----END CERTIFICATE-----"
// Zero heap/region allocation per call (scales linearly under 15-core `par for`)
fn is_begin_pfx(buf: &[u8], ls: usize, le: usize) -> bool {
  le >= ls && le - ls >= 11usize && le <= buf.len() &&
  load_le32(buf, ls) == 757935405u32 &&
  load_le32(buf, ls + 4usize) == 1195721261u32 &&
  buf[ls + 8usize] == 73u8 && buf[ls + 9usize] == 78u8 && buf[ls + 10usize] == 32u8
}

fn is_end_pfx(buf: &[u8], ls: usize, le: usize) -> bool {
  le >= ls && le - ls >= 9usize && le <= buf.len() &&
  load_le32(buf, ls) == 757935405u32 &&
  load_le32(buf, ls + 4usize) == 1145980205u32 &&
  buf[ls + 8usize] == 32u8
}

fn is_cert_word(buf: &[u8], s: usize) -> bool {
  s + 11usize <= buf.len() &&
  load_le32(buf, s) == 1414677827u32 &&
  load_le32(buf, s + 4usize) == 1128875593u32 &&
  buf[s + 8usize] == 65u8 && buf[s + 9usize] == 84u8 && buf[s + 10usize] == 69u8
}

fn line_ends_with_5dashes(buf: &[u8], ls: usize, le: usize) -> bool {
  le >= ls && le - ls >= 5usize && le <= buf.len() &&
  load_le32(buf, le - 5usize) == 757935405u32 && buf[le - 1usize] == 45u8
}

// Strict RFC 7468 PEM certificate scanner (zero allocation, pure for par for):
// - Allows explanatory text outside BEGIN/END blocks (as in /etc/ssl/cert.pem)
// - Rejects orphan END, malformed BEGIN, unexpected PEM labels (zero silent drop!),
//   nested BEGIN, mismatched END, unclosed BEGIN, empty block, 0 certs, or capacity overflow.
fn pem_scan_certs(
  src: &[u8],
  slen: usize,
  blk_start: &mut [usize],
  blk_end: &mut [usize],
  max_blocks: usize
) -> i32 {
  if slen > src.len() || max_blocks > blk_start.len() || max_blocks > blk_end.len() {
    return ERR_CAPACITY
  }
  let mut pos: usize = 0usize
  let mut in_block: bool = false
  let mut cur_start: usize = 0usize
  let mut count: usize = 0usize

  while pos < slen {
    let ls: usize = pos
    let mut nl: usize = pos
    while nl + 8usize <= slen {
      let w0: u32 = load_le32(src, nl)
      let x0: u32 = w0 ^ 168430090u32
      let m0: u32 = (wrapping_sub(x0, 16843009u32)) & (x0 ^ 4294967295u32) & 2155905152u32
      if m0 != 0u32 {
        nl = nl + ((ctz32(m0) >> 3u32) as usize)
        break
      }
      let w1: u32 = load_le32(src, nl + 4usize)
      let x1: u32 = w1 ^ 168430090u32
      let m1: u32 = wrapping_sub(x1, 16843009u32) & (x1 ^ 4294967295u32) & 2155905152u32
      if m1 != 0u32 {
        nl = nl + 4usize + ((ctz32(m1) >> 3u32) as usize)
        break
      }
      nl = nl + 8usize
    }
    while nl < slen && src[nl] != 10u8 {
      nl = nl + 1usize
    }
    let next_pos: usize = if nl < slen { nl + 1usize } else { slen }
    let mut le: usize = nl
    while le > ls && (src[le - 1usize] == 13u8 || src[le - 1usize] == 32u8 || src[le - 1usize] == 9u8) {
      le = le - 1usize
    }

    if le > ls && src[ls] == 45u8 {
      if is_begin_pfx(src, ls, le) {
        if in_block { return ERR_PEM_NESTED_BEGIN }
        if !line_ends_with_5dashes(src, ls, le) { return ERR_PEM_MALFORMED_HDR }
        if le - ls != 27usize || !is_cert_word(src, ls + 11usize) {
          return ERR_PEM_UNEXPECTED_LABEL
        }
        in_block = true
        cur_start = next_pos
      } else if is_end_pfx(src, ls, le) {
        if !in_block { return ERR_PEM_ORPHAN_END }
        if !line_ends_with_5dashes(src, ls, le) { return ERR_PEM_MALFORMED_HDR }
        if le - ls != 25usize || !is_cert_word(src, ls + 9usize) {
          return ERR_PEM_LABEL_MISMATCH
        }
        if ls <= cur_start { return ERR_PEM_EMPTY_BLOCK }
        if count >= max_blocks { return ERR_CAPACITY }
        blk_start[count] = cur_start
        blk_end[count] = ls
        count = count + 1usize
        in_block = false
      }
    }
    pos = next_pos
  }

  if in_block { return ERR_PEM_UNCLOSED }
  if count == 0usize { return ERR_PEM_NO_CERTS }
  count as i32
}

// ============================================================================
// 3. Strict ITU-T X.690 ASN.1 DER Decoder & Full-Tree Validator
// ============================================================================

// out_tlv: [0]=tag_byte, [1]=val_start, [2]=val_end, [3]=is_constructed (0 or 1), [4]=full_tag_num
fn der_read_tlv(buf: &[u8], pos0: usize, end: usize, out_tlv: &mut [usize]) -> i32 {
  if pos0 >= end || end > buf.len() || out_tlv.len() < 5usize { return ERR_EOF }
  let mut p: usize = pos0
  let t0: u8 = buf[p]
  p = p + 1usize
  let is_con: usize = if (t0 & 32u8) != 0u8 { 1usize } else { 0usize }
  let mut tag_num: usize = (t0 & 31u8) as usize

  if tag_num == 31usize {
    // High-tag-number form (ITU-T X.690 8.1.2.4): must be minimal and >= 31
    if p >= end { return ERR_TRUNCATED }
    let first: u8 = buf[p]
    if first == 128u8 { return ERR_BAD_HIGH_TAG }
    let mut acc: u64 = 0u64
    let mut nbytes: usize = 0usize
    let mut done: bool = false
    while p < end {
      let b: u8 = buf[p]
      p = p + 1usize
      nbytes = nbytes + 1usize
      if nbytes > 4usize { return ERR_BAD_HIGH_TAG }
      acc = (acc << 7u64) | ((b & 127u8) as u64)
      if (b & 128u8) == 0u8 { done = true; break }
    }
    if !done || acc < 31u64 { return ERR_BAD_HIGH_TAG }
    tag_num = acc as usize
  }

  if p >= end { return ERR_TRUNCATED }
  let lb: u8 = buf[p]
  p = p + 1usize
  let mut vlen: usize = 0usize

  if lb == 128u8 {
    // Indefinite BER length is forbidden in DER
    return ERR_INDEFINITE_LEN
  } else if lb < 128u8 {
    vlen = lb as usize
  } else {
    let nlen: usize = (lb & 127u8) as usize
    if nlen == 0usize || nlen > 4usize { return ERR_BAD_LEN }
    if p + nlen > end { return ERR_TRUNCATED }
    // Leading 0x00 in long-form length is non-canonical
    if buf[p] == 0u8 { return ERR_NON_CANONICAL_LEN }
    let mut lacc: usize = 0usize
    for i in 0usize..nlen {
      lacc = (lacc << 8usize) | (buf[p + i] as usize)
    }
    p = p + nlen
    // Long-form encoding for length < 128 is non-canonical
    if lacc < 128usize { return ERR_NON_CANONICAL_LEN }
    vlen = lacc
  }

  if vlen > end - p { return ERR_TRUNCATED }
  out_tlv[0usize] = t0 as usize
  out_tlv[1usize] = p
  out_tlv[2usize] = p + vlen
  out_tlv[3usize] = is_con
  out_tlv[4usize] = tag_num
  X509_OK
}

fn validate_utf8_strict(buf: &[u8], s: usize, e: usize) -> bool {
  if e > buf.len() || s > e { return false }
  let mut i: usize = s
  while i + 4usize <= e && (load_le32(buf, i) & 2155905152u32) == 0u32 {
    i = i + 4usize
  }
  while i < e {
    let b0: u8 = buf[i]
    if b0 < 128u8 {
      i = i + 1usize
    } else if b0 >= 194u8 && b0 <= 223u8 {
      if i + 1usize >= e { return false }
      let b1: u8 = buf[i + 1usize]
      if (b1 & 192u8) != 128u8 { return false }
      i = i + 2usize
    } else if b0 >= 224u8 && b0 <= 239u8 {
      if i + 2usize >= e { return false }
      let b1: u8 = buf[i + 1usize]
      let b2: u8 = buf[i + 2usize]
      if (b1 & 192u8) != 128u8 || (b2 & 192u8) != 128u8 { return false }
      if b0 == 224u8 && b1 < 160u8 { return false } // overlong
      if b0 == 237u8 && b1 >= 160u8 { return false } // UTF-16 surrogate
      i = i + 3usize
    } else if b0 >= 240u8 && b0 <= 244u8 {
      if i + 3usize >= e { return false }
      let b1: u8 = buf[i + 1usize]
      let b2: u8 = buf[i + 2usize]
      let b3: u8 = buf[i + 3usize]
      if (b1 & 192u8) != 128u8 || (b2 & 192u8) != 128u8 || (b3 & 192u8) != 128u8 { return false }
      if b0 == 240u8 && b1 < 144u8 { return false } // overlong
      if b0 == 244u8 && b1 > 143u8 { return false } // > U+10FFFF
      i = i + 4usize
    } else {
      return false
    }
  }
  true
}

fn validate_der_oid(buf: &[u8], s: usize, e: usize) -> i32 {
  if s >= e || e > buf.len() { return ERR_BAD_OID }
  let mut p: usize = s + 1usize
  while p < e {
    if buf[p] == 128u8 { return ERR_BAD_OID } // non-minimal base-128 leading 0x80
    let mut nbytes: usize = 0usize
    let mut done: bool = false
    while p < e {
      let b: u8 = buf[p]
      p = p + 1usize
      nbytes = nbytes + 1usize
      if nbytes > 9usize { return ERR_BAD_OID }
      if (b & 128u8) == 0u8 { done = true; break }
    }
    if !done { return ERR_BAD_OID }
  }
  X509_OK
}

// Zero-allocation iterative strict ITU-T X.690 DER tree validator
// ws_u: [0..5]=tlv, [5..45]=sp_pos, [45..85]=sp_end (len >= 88)
// stats: [0]=tlv_count, [1]=max_depth
fn der_validate_tree_ws(
  buf: &[u8],
  pos0: usize,
  end: usize,
  depth0: usize,
  stats: &mut [usize],
  ws_u: &mut [usize]
) -> i32 {
  if depth0 > MAX_DER_DEPTH { return ERR_DEPTH_LIMIT }
  if stats.len() < 2usize || end > buf.len() || ws_u.len() < 88usize { return ERR_CAPACITY }
  let rc0: i32 = der_read_tlv(buf, pos0, end, ws_u)
  if rc0 != X509_OK { return rc0 }
  let root_end: usize = ws_u[2usize]

  ws_u[5usize] = pos0
  ws_u[45usize] = root_end
  let mut top: usize = 1usize

  while top > 0usize {
    let cur_d: usize = depth0 + (top - 1usize)
    let p: usize = ws_u[5usize + top - 1usize]
    let e: usize = ws_u[45usize + top - 1usize]
    if p >= e {
      top = top - 1usize
      continue
    }
    if cur_d > MAX_DER_DEPTH { return ERR_DEPTH_LIMIT }
    if cur_d > stats[1usize] { stats[1usize] = cur_d }

    let mut tag: usize = 0usize
    let mut vs: usize = 0usize
    let mut ve: usize = 0usize
    let mut is_con: usize = 0usize
    if p + 2usize <= e && (buf[p] & 31u8) != 31u8 && buf[p + 1usize] < 128u8 {
      let t0: u8 = buf[p]
      let lb: usize = buf[p + 1usize] as usize
      if lb <= e - (p + 2usize) {
        tag = t0 as usize
        is_con = if (t0 & 32u8) != 0u8 { 1usize } else { 0usize }
        vs = p + 2usize
        ve = vs + lb
      } else {
        return ERR_TRUNCATED
      }
    } else {
      let rc: i32 = der_read_tlv(buf, p, e, ws_u)
      if rc != X509_OK { return rc }
      tag = ws_u[0usize]
      vs = ws_u[1usize]
      ve = ws_u[2usize]
      is_con = ws_u[3usize]
    }
    stats[0usize] = stats[0usize] + 1usize
    let cls: usize = tag & 192usize
    let low_tag: usize = tag & 31usize
    let vlen: usize = ve - vs
    ws_u[5usize + top - 1usize] = ve

    if cls == 0usize {
      if low_tag == 16usize || low_tag == 17usize {
        if is_con == 0usize { return ERR_BAD_TAG_CLASS }
      } else {
        if is_con != 0usize { return ERR_BAD_TAG_CLASS }
      }
      if tag == 1usize {
        if vlen != 1usize { return ERR_NON_CANONICAL_BOOL }
        let bv: u8 = buf[vs]
        if bv != 0u8 && bv != 255u8 { return ERR_NON_CANONICAL_BOOL }
      } else if tag == 2usize {
        if vlen == 0usize { return ERR_NON_MINIMAL_INT }
        if vlen > 1usize {
          let b0: u8 = buf[vs]
          let b1: u8 = buf[vs + 1usize]
          if b0 == 0u8 && (b1 & 128u8) == 0u8 { return ERR_NON_MINIMAL_INT }
          if b0 == 255u8 && (b1 & 128u8) != 0u8 { return ERR_NON_MINIMAL_INT }
        }
      } else if tag == 3usize {
        if vlen == 0usize { return ERR_BAD_BITSTRING }
        let unused: u8 = buf[vs]
        if unused > 7u8 { return ERR_BAD_BITSTRING }
        if vlen == 1usize && unused != 0u8 { return ERR_BAD_BITSTRING }
        if unused > 0u8 {
          let mask: u8 = ((1u32 << (unused as u32)) - 1u32) as u8
          if (buf[ve - 1usize] & mask) != 0u8 { return ERR_BAD_BITSTRING }
        }
      } else if tag == 5usize {
        if vlen != 0usize { return ERR_BAD_NULL }
      } else if tag == 6usize {
        let orc: i32 = validate_der_oid(buf, vs, ve)
        if orc != X509_OK { return orc }
      } else if tag == 12usize {
        if !validate_utf8_strict(buf, vs, ve) { return ERR_BAD_UTF8 }
      }
    }

    if is_con != 0usize && vs < ve {
      if cur_d + 1usize > MAX_DER_DEPTH { return ERR_DEPTH_LIMIT }
      if top >= 38usize { return ERR_DEPTH_LIMIT }
      ws_u[5usize + top] = vs
      ws_u[45usize + top] = ve
      top = top + 1usize
    }
  }
  root_end as i32
}

fn der_validate_exact_ws(buf: &[u8], slen: usize, stats: &mut [usize], ws_u: &mut [usize]) -> i32 {
  if slen == 0usize || slen > buf.len() { return ERR_EOF }
  stats[0usize] = 0usize
  stats[1usize] = 0usize
  let rc: i32 = der_validate_tree_ws(buf, 0usize, slen, 0usize, stats, ws_u)
  if rc < 0i32 { return rc }
  if (rc as usize) != slen { return ERR_TRAILING_GARBAGE }
  X509_OK
}

fn der_validate_exact(buf: &[u8], slen: usize, stats: &mut [usize]) -> i32 {
  region vr {
    let mut ws_u = alloc<usize>(96usize) in vr
    return der_validate_exact_ws(buf, slen, stats, ws_u)
  }
}

// ============================================================================
// 4. OIDs, RFC 2253 DN Formatter, RFC 5280 Time Parser & Civil Epoch
// ============================================================================

fn oid_eq_bytes(buf: &[u8], s: usize, e: usize, a: u8, b: u8, c: u8) -> bool {
  e >= s && e - s == 3usize && e <= buf.len() && buf[s] == a && buf[s + 1usize] == b && buf[s + 2usize] == c
}

fn oid_eq_7(buf: &[u8], s: usize, e: usize, b0: u8, b1: u8, b2: u8, b3: u8, b4: u8, b5: u8, b6: u8) -> bool {
  e >= s && e - s == 7usize && e <= buf.len() &&
  buf[s] == b0 && buf[s + 1usize] == b1 && buf[s + 2usize] == b2 &&
  buf[s + 3usize] == b3 && buf[s + 4usize] == b4 && buf[s + 5usize] == b5 && buf[s + 6usize] == b6
}

fn oid_eq_8(buf: &[u8], s: usize, e: usize, b0: u8, b1: u8, b2: u8, b3: u8, b4: u8, b5: u8, b6: u8, b7: u8) -> bool {
  e >= s && e - s == 8usize && e <= buf.len() &&
  buf[s] == b0 && buf[s + 1usize] == b1 && buf[s + 2usize] == b2 && buf[s + 3usize] == b3 &&
  buf[s + 4usize] == b4 && buf[s + 5usize] == b5 && buf[s + 6usize] == b6 && buf[s + 7usize] == b7
}

fn oid_eq_9(buf: &[u8], s: usize, e: usize, b0: u8, b1: u8, b2: u8, b3: u8, b4: u8, b5: u8, b6: u8, b7: u8, b8: u8) -> bool {
  e >= s && e - s == 9usize && e <= buf.len() &&
  buf[s] == b0 && buf[s + 1usize] == b1 && buf[s + 2usize] == b2 && buf[s + 3usize] == b3 &&
  buf[s + 4usize] == b4 && buf[s + 5usize] == b5 && buf[s + 6usize] == b6 && buf[s + 7usize] == b7 && buf[s + 8usize] == b8
}

fn oid_is_rsa_enc(buf: &[u8], s: usize, e: usize) -> bool {
  // 1.2.840.113549.1.1.1 = 2a 86 48 86 f7 0d 01 01 01
  oid_eq_9(buf, s, e, 42u8, 134u8, 72u8, 134u8, 247u8, 13u8, 1u8, 1u8, 1u8)
}

fn oid_is_ec_pubkey(buf: &[u8], s: usize, e: usize) -> bool {
  // 1.2.840.10045.2.1 = 2a 86 48 ce 3d 02 01
  oid_eq_7(buf, s, e, 42u8, 134u8, 72u8, 206u8, 61u8, 2u8, 1u8)
}

fn oid_is_p256(buf: &[u8], s: usize, e: usize) -> bool {
  // 1.2.840.10045.3.1.7 = 2a 86 48 ce 3d 03 01 07
  oid_eq_8(buf, s, e, 42u8, 134u8, 72u8, 206u8, 61u8, 3u8, 1u8, 7u8)
}

fn oid_is_p384(buf: &[u8], s: usize, e: usize) -> bool {
  // 1.3.132.0.34 = 2b 81 04 00 22
  e >= s && e - s == 5usize && e <= buf.len() &&
  buf[s] == 43u8 && buf[s + 1usize] == 129u8 && buf[s + 2usize] == 4u8 && buf[s + 3usize] == 0u8 && buf[s + 4usize] == 34u8
}

fn oid_is_p521(buf: &[u8], s: usize, e: usize) -> bool {
  // 1.3.132.0.35 = 2b 81 04 00 23
  e >= s && e - s == 5usize && e <= buf.len() &&
  buf[s] == 43u8 && buf[s + 1usize] == 129u8 && buf[s + 2usize] == 4u8 && buf[s + 3usize] == 0u8 && buf[s + 4usize] == 35u8
}

fn oid_is_ed25519(buf: &[u8], s: usize, e: usize) -> bool {
  // 1.3.101.112 = 2b 65 70
  oid_eq_bytes(buf, s, e, 43u8, 101u8, 112u8)
}

fn oid_is_ed448(buf: &[u8], s: usize, e: usize) -> bool {
  // 1.3.101.113 = 2b 65 71
  oid_eq_bytes(buf, s, e, 43u8, 101u8, 113u8)
}

fn sig_alg_name(buf: &[u8], s: usize, e: usize) -> str {
  if oid_eq_9(buf, s, e, 42u8, 134u8, 72u8, 134u8, 247u8, 13u8, 1u8, 1u8, 4u8) { return "md5WithRSAEncryption" }
  if oid_eq_9(buf, s, e, 42u8, 134u8, 72u8, 134u8, 247u8, 13u8, 1u8, 1u8, 5u8) { return "sha1WithRSAEncryption" }
  if oid_eq_9(buf, s, e, 42u8, 134u8, 72u8, 134u8, 247u8, 13u8, 1u8, 1u8, 10u8) { return "rsassaPss" }
  if oid_eq_9(buf, s, e, 42u8, 134u8, 72u8, 134u8, 247u8, 13u8, 1u8, 1u8, 11u8) { return "sha256WithRSAEncryption" }
  if oid_eq_9(buf, s, e, 42u8, 134u8, 72u8, 134u8, 247u8, 13u8, 1u8, 1u8, 12u8) { return "sha384WithRSAEncryption" }
  if oid_eq_9(buf, s, e, 42u8, 134u8, 72u8, 134u8, 247u8, 13u8, 1u8, 1u8, 13u8) { return "sha512WithRSAEncryption" }
  if oid_eq_7(buf, s, e, 42u8, 134u8, 72u8, 206u8, 61u8, 4u8, 1u8) { return "ecdsa-with-SHA1" }
  if oid_eq_8(buf, s, e, 42u8, 134u8, 72u8, 206u8, 61u8, 4u8, 3u8, 2u8) { return "ecdsa-with-SHA256" }
  if oid_eq_8(buf, s, e, 42u8, 134u8, 72u8, 206u8, 61u8, 4u8, 3u8, 3u8) { return "ecdsa-with-SHA384" }
  if oid_eq_8(buf, s, e, 42u8, 134u8, 72u8, 206u8, 61u8, 4u8, 3u8, 4u8) { return "ecdsa-with-SHA512" }
  if oid_is_ed25519(buf, s, e) { return "Ed25519" }
  if oid_is_ed448(buf, s, e) { return "Ed448" }
  ""
}

fn rdn_attr_name(buf: &[u8], s: usize, e: usize) -> str {
  if oid_eq_bytes(buf, s, e, 85u8, 4u8, 3u8) { return "CN" }
  if oid_eq_bytes(buf, s, e, 85u8, 4u8, 6u8) { return "C" }
  if oid_eq_bytes(buf, s, e, 85u8, 4u8, 7u8) { return "L" }
  if oid_eq_bytes(buf, s, e, 85u8, 4u8, 8u8) { return "ST" }
  if oid_eq_bytes(buf, s, e, 85u8, 4u8, 9u8) { return "STREET" }
  if oid_eq_bytes(buf, s, e, 85u8, 4u8, 10u8) { return "O" }
  if oid_eq_bytes(buf, s, e, 85u8, 4u8, 11u8) { return "OU" }
  if oid_eq_bytes(buf, s, e, 85u8, 4u8, 5u8) { return "serialNumber" }
  if oid_eq_9(buf, s, e, 42u8, 134u8, 72u8, 134u8, 247u8, 13u8, 1u8, 9u8, 1u8) { return "emailAddress" }
  // 0.9.2342.19200300.100.1.25 (DC) = 09 92 26 89 93 f2 2c 64 01 19
  if e >= s && e - s == 10usize && e <= buf.len() &&
     buf[s] == 9u8 && buf[s + 1usize] == 146u8 && buf[s + 2usize] == 38u8 && buf[s + 3usize] == 137u8 &&
     buf[s + 4usize] == 147u8 && buf[s + 5usize] == 242u8 && buf[s + 6usize] == 44u8 && buf[s + 7usize] == 100u8 &&
     buf[s + 8usize] == 1u8 && buf[s + 9usize] == 25u8 { return "DC" }
  ""
}

fn eku_oid_to_id(buf: &[u8], s: usize, e: usize) -> u8 {
  // 1.3.6.1.5.5.7.3.x = 2b 06 01 05 05 07 03 x
  if e >= s && e - s == 8usize && e <= buf.len() &&
     buf[s] == 43u8 && buf[s + 1usize] == 6u8 && buf[s + 2usize] == 1u8 && buf[s + 3usize] == 5u8 &&
     buf[s + 4usize] == 5u8 && buf[s + 5usize] == 7u8 && buf[s + 6usize] == 3u8 {
    let x: u8 = buf[s + 7usize]
    if x >= 1u8 && x <= 9u8 { return x }
  }
  0u8
}

fn eku_id_name(id: u8) -> str {
  if id == 1u8 { return "serverAuth" }
  if id == 2u8 { return "clientAuth" }
  if id == 3u8 { return "codeSigning" }
  if id == 4u8 { return "emailProtection" }
  if id == 8u8 { return "timeStamping" }
  if id == 9u8 { return "OCSPSigning" }
  "otherEKU"
}

fn format_oid_dotted(buf: &[u8], s: usize, e: usize, dst: &mut [u8], off0: usize) -> usize {
  if s >= e || e > buf.len() || off0 >= dst.len() { return off0 }
  let mut off: usize = off0
  let b0: u64 = buf[s] as u64
  let first: u64 = if b0 < 40u64 { 0u64 } else if b0 < 80u64 { 1u64 } else { 2u64 }
  let second: u64 = if b0 < 40u64 { b0 } else if b0 < 80u64 { b0 - 40u64 } else { b0 - 80u64 }
  off = off + write_u64_dec(dst, off, first)
  if off < dst.len() { dst[off] = 46u8; off = off + 1usize }
  off = off + write_u64_dec(dst, off, second)
  let mut p: usize = s + 1usize
  while p < e {
    let mut acc: u64 = 0u64
    while p < e {
      let b: u8 = buf[p]
      p = p + 1usize
      acc = (acc << 7u64) | ((b & 127u8) as u64)
      if (b & 128u8) == 0u8 { break }
    }
    if off < dst.len() { dst[off] = 46u8; off = off + 1usize }
    off = off + write_u64_dec(dst, off, acc)
  }
  off
}

fn append_str(dst: &mut [u8], off0: usize, s: str) -> usize {
  let n: usize = s.len()
  let mut off: usize = off0
  for i in 0usize..n {
    if off < dst.len() {
      dst[off] = str_byte(s, i)
      off = off + 1usize
    }
  }
  off
}

fn append_rfc2253_val(src: &[u8], s: usize, e: usize, tag: usize, dst: &mut [u8], off0: usize) -> usize {
  if s >= e || e > src.len() { return off0 }
  let mut off: usize = off0
  // Handle BMPString (0x1E, big-endian UCS-2) by converting to UTF-8 first
  if tag == 30usize && ((e - s) & 1usize) == 0usize {
    region br {
      let nchars: usize = (e - s) / 2usize
      let mut u8b = alloc<u8>(nchars * 3usize + 4usize) in br
      let mut ulen: usize = 0usize
      for i in 0usize..nchars {
        let cp: u32 = ((src[s + i * 2usize] as u32) << 8u32) | (src[s + i * 2usize + 1usize] as u32)
        if cp < 128u32 {
          u8b[ulen] = cp as u8; ulen = ulen + 1usize
        } else if cp < 2048u32 {
          u8b[ulen] = (192u32 | (cp >> 6u32)) as u8
          u8b[ulen + 1usize] = (128u32 | (cp & 63u32)) as u8
          ulen = ulen + 2usize
        } else {
          u8b[ulen] = (224u32 | (cp >> 12u32)) as u8
          u8b[ulen + 1usize] = (128u32 | ((cp >> 6u32) & 63u32)) as u8
          u8b[ulen + 2usize] = (128u32 | (cp & 63u32)) as u8
          ulen = ulen + 3usize
        }
      }
      return append_rfc2253_val(u8b, 0usize, ulen, 12usize, dst, off0)
    }
  }

  let len: usize = e - s
  for i in 0usize..len {
    let c: u8 = src[s + i]
    let need_hex: bool = c < 32u8 || c >= 127u8
    let is_special: bool = c == 44u8 || c == 43u8 || c == 34u8 || c == 92u8 || c == 60u8 || c == 62u8 || c == 59u8
    let is_edge: bool = (i == 0usize && (c == 32u8 || c == 35u8)) || (i + 1usize == len && c == 32u8)
    if need_hex {
      if off + 3usize <= dst.len() {
        let hi: u8 = (c >> 4u8) & 15u8
        let lo: u8 = c & 15u8
        dst[off] = 92u8
        dst[off + 1usize] = if hi < 10u8 { 48u8 + hi } else { 55u8 + hi }
        dst[off + 2usize] = if lo < 10u8 { 48u8 + lo } else { 55u8 + lo }
        off = off + 3usize
      }
    } else if is_special || is_edge {
      if off + 2usize <= dst.len() {
        dst[off] = 92u8
        dst[off + 1usize] = c
        off = off + 2usize
      }
    } else {
      if off < dst.len() {
        dst[off] = c
        off = off + 1usize
      }
    }
  }
  off
}

// Formats an X.509 Name (SEQUENCE OF RDN) in RFC 2253 reverse order matching OpenSSL -nameopt RFC2253
fn format_dn_rfc2253(der: &[u8], dn_s: usize, dn_e: usize, dst: &mut [u8]) -> usize {
  region dr {
    let mut rdn_s = alloc<usize>(64usize) in dr
    let mut rdn_e = alloc<usize>(64usize) in dr
    let mut tlv = alloc<usize>(5usize) in dr
    let mut nrdn: usize = 0usize
    let mut p: usize = dn_s
    while p < dn_e && nrdn < 64usize {
      if der_read_tlv(der, p, dn_e, tlv) != X509_OK { break }
      rdn_s[nrdn] = tlv[1usize]
      rdn_e[nrdn] = tlv[2usize]
      nrdn = nrdn + 1usize
      p = tlv[2usize]
    }
    let mut off: usize = 0usize
    let mut ri: usize = nrdn
    while ri > 0usize {
      ri = ri - 1usize
      if off > 0usize && off < dst.len() { dst[off] = 44u8; off = off + 1usize }
      let mut ap: usize = rdn_s[ri]
      let ae: usize = rdn_e[ri]
      let mut first_ava: bool = true
      while ap < ae {
        if der_read_tlv(der, ap, ae, tlv) != X509_OK { break }
        let ava_s: usize = tlv[1usize]
        let ava_e: usize = tlv[2usize]
        ap = ava_e
        if !first_ava && off < dst.len() { dst[off] = 43u8; off = off + 1usize }
        first_ava = false
        if der_read_tlv(der, ava_s, ava_e, tlv) != X509_OK { break }
        let oid_s: usize = tlv[1usize]
        let oid_e: usize = tlv[2usize]
        if der_read_tlv(der, oid_e, ava_e, tlv) != X509_OK { break }
        let vtag: usize = tlv[0usize]
        let vs: usize = tlv[1usize]
        let ve: usize = tlv[2usize]
        let nm: str = rdn_attr_name(der, oid_s, oid_e)
        if nm.len() > 0usize {
          off = append_str(dst, off, nm)
          if off < dst.len() { dst[off] = 61u8; off = off + 1usize }
          off = append_rfc2253_val(der, vs, ve, vtag, dst, off)
        } else {
          // RFC 2253 2.4: unknown dotted-OID attribute values encoded as #<DER_TLV_HEX>
          off = format_oid_dotted(der, oid_s, oid_e, dst, off)
          if off + 2usize <= dst.len() {
            dst[off] = 61u8
            dst[off + 1usize] = 35u8 // '#'
            off = off + 2usize
          }
          let tlv_s: usize = oid_e
          for k in tlv_s..ve {
            if off + 2usize <= dst.len() {
              let b: u8 = der[k]
              let hi: u8 = (b >> 4u8) & 15u8
              let lo: u8 = b & 15u8
              dst[off] = if hi < 10u8 { 48u8 + hi } else { 55u8 + hi }
              dst[off + 1usize] = if lo < 10u8 { 48u8 + lo } else { 55u8 + lo }
              off = off + 2usize
            }
          }
        }
      }
    }
    return off
  }
}

fn is_leap_year(y: i64) -> bool {
  ((y % 4i64) == 0i64 && (y % 100i64) != 0i64) || ((y % 400i64) == 0i64)
}

fn days_in_month(y: i64, m: i64) -> i64 {
  if m == 1i64 || m == 3i64 || m == 5i64 || m == 7i64 || m == 8i64 || m == 10i64 || m == 12i64 { return 31i64 }
  if m == 4i64 || m == 6i64 || m == 9i64 || m == 11i64 { return 30i64 }
  if m == 2i64 { return if is_leap_year(y) { 29i64 } else { 28i64 } }
  0i64
}

// Howard Hinnant civil-to-days algorithm (exact days since 1970-01-01)
fn days_from_civil(y0: i64, m: i64, d: i64) -> i64 {
  let y: i64 = if m <= 2i64 { y0 - 1i64 } else { y0 }
  let era: i64 = if y >= 0i64 { y / 400i64 } else { (y - 399i64) / 400i64 }
  let yoe: i64 = y - era * 400i64
  let mp: i64 = if m > 2i64 { m - 3i64 } else { m + 9i64 }
  let doy: i64 = (153i64 * mp + 2i64) / 5i64 + d - 1i64
  let doe: i64 = yoe * 365i64 + yoe / 4i64 - yoe / 100i64 + doy
  era * 146097i64 + doe - 719468i64
}

fn parse_2digits(buf: &[u8], p: usize) -> i64 {
  if p + 2usize > buf.len() { return -1i64 }
  let c0: u8 = buf[p]
  let c1: u8 = buf[p + 1usize]
  if c0 < 48u8 || c0 > 57u8 || c1 < 48u8 || c1 > 57u8 { return -1i64 }
  ((c0 - 48u8) as i64) * 10i64 + ((c1 - 48u8) as i64)
}

// Strict RFC 5280 Time parser (UTCTime 0x17 & GeneralizedTime 0x18)
// out3: [0]=epoch_sec, [1]=YYYYMMDD, [2]=HHMMSS
fn parse_x509_time(buf: &[u8], tag: usize, s: usize, e: usize, out3: &mut [i64]) -> i32 {
  if e > buf.len() || e <= s || out3.len() < 3usize { return ERR_X509_BAD_TIME }
  let len: usize = e - s
  let mut yr: i64 = 0i64
  let mut p: usize = s

  if tag == 23usize {
    // UTCTime: strictly YYMMDDHHMMSSZ (13 bytes)
    if len != 13usize || buf[e - 1usize] != 90u8 { return ERR_X509_BAD_TIME }
    let yy: i64 = parse_2digits(buf, p)
    if yy < 0i64 { return ERR_X509_BAD_TIME }
    // Exact RFC 5280 4.1.2.5.1 pivot: >= 50 -> 1900+YY, < 50 -> 2000+YY
    yr = if yy >= 50i64 { 1900i64 + yy } else { 2000i64 + yy }
    p = p + 2usize
  } else if tag == 24usize {
    // GeneralizedTime: strictly YYYYMMDDHHMMSSZ (15 bytes)
    if len != 15usize || buf[e - 1usize] != 90u8 { return ERR_X509_BAD_TIME }
    let cc: i64 = parse_2digits(buf, p)
    let yy: i64 = parse_2digits(buf, p + 2usize)
    if cc < 0i64 || yy < 0i64 { return ERR_X509_BAD_TIME }
    yr = cc * 100i64 + yy
    p = p + 4usize
  } else {
    return ERR_X509_BAD_TIME
  }

  let mo: i64 = parse_2digits(buf, p)
  let dy: i64 = parse_2digits(buf, p + 2usize)
  let hh: i64 = parse_2digits(buf, p + 4usize)
  let mm: i64 = parse_2digits(buf, p + 6usize)
  let ss: i64 = parse_2digits(buf, p + 8usize)
  if mo < 1i64 || mo > 12i64 { return ERR_X509_BAD_TIME }
  let max_d: i64 = days_in_month(yr, mo)
  if dy < 1i64 || dy > max_d { return ERR_X509_BAD_TIME }
  if hh < 0i64 || hh > 23i64 || mm < 0i64 || mm > 59i64 || ss < 0i64 || ss > 59i64 {
    return ERR_X509_BAD_TIME
  }
  let days: i64 = days_from_civil(yr, mo, dy)
  out3[0usize] = days * 86400i64 + hh * 3600i64 + mm * 60i64 + ss
  out3[1usize] = yr * 10000i64 + mo * 100i64 + dy
  out3[2usize] = hh * 10000i64 + mm * 100i64 + ss
  X509_OK
}

// Parse YYYY-MM-DDTHH:MM:SSZ CLI timestamp
fn parse_iso_utc(buf: &[u8], len: usize, out_epoch: &mut [i64]) -> bool {
  if len != 20usize || len > buf.len() || out_epoch.len() < 1usize { return false }
  if buf[4usize] != 45u8 || buf[7usize] != 45u8 || buf[10usize] != 84u8 ||
     buf[13usize] != 58u8 || buf[16usize] != 58u8 || buf[19usize] != 90u8 { return false }
  let cc: i64 = parse_2digits(buf, 0usize)
  let yy: i64 = parse_2digits(buf, 2usize)
  let mo: i64 = parse_2digits(buf, 5usize)
  let dy: i64 = parse_2digits(buf, 8usize)
  let hh: i64 = parse_2digits(buf, 11usize)
  let mm: i64 = parse_2digits(buf, 14usize)
  let ss: i64 = parse_2digits(buf, 17usize)
  if cc < 0i64 || yy < 0i64 || mo < 1i64 || mo > 12i64 { return false }
  let yr: i64 = cc * 100i64 + yy
  if dy < 1i64 || dy > days_in_month(yr, mo) { return false }
  if hh < 0i64 || hh > 23i64 || mm < 0i64 || mm > 59i64 || ss < 0i64 || ss > 59i64 { return false }
  out_epoch[0usize] = days_from_civil(yr, mo, dy) * 86400i64 + hh * 3600i64 + mm * 60i64 + ss
  true
}

fn stdout_iso_from_ymd_hms(ymd: i64, hms: i64) -> () {
  let yr: i64 = ymd / 10000i64
  let mo: i64 = (ymd / 100i64) % 100i64
  let dy: i64 = ymd % 100i64
  let hh: i64 = hms / 10000i64
  let mm: i64 = (hms / 100i64) % 100i64
  let ss: i64 = hms % 100i64
  region r {
    let mut b = alloc<u8>(20usize) in r
    b[0usize] = (48i64 + (yr / 1000i64) % 10i64) as u8
    b[1usize] = (48i64 + (yr / 100i64) % 10i64) as u8
    b[2usize] = (48i64 + (yr / 10i64) % 10i64) as u8
    b[3usize] = (48i64 + yr % 10i64) as u8
    b[4usize] = 45u8
    b[5usize] = (48i64 + mo / 10i64) as u8
    b[6usize] = (48i64 + mo % 10i64) as u8
    b[7usize] = 45u8
    b[8usize] = (48i64 + dy / 10i64) as u8
    b[9usize] = (48i64 + dy % 10i64) as u8
    b[10usize] = 84u8
    b[11usize] = (48i64 + hh / 10i64) as u8
    b[12usize] = (48i64 + hh % 10i64) as u8
    b[13usize] = 58u8
    b[14usize] = (48i64 + mm / 10i64) as u8
    b[15usize] = (48i64 + mm % 10i64) as u8
    b[16usize] = 58u8
    b[17usize] = (48i64 + ss / 10i64) as u8
    b[18usize] = (48i64 + ss % 10i64) as u8
    b[19usize] = 90u8
    let _w: i64 = write_stdout_bytes(&b[0usize..20usize])
  }
}

// Format DER INTEGER serial matching OpenSSL `openssl x509 -serial`
fn stdout_serial_openssl(der: &[u8], s: usize, e: usize) -> () {
  if s >= e || e > der.len() { return }
  let len: usize = e - s
  if (der[s] & 128u8) == 0u8 {
    let st: usize = if len > 1usize && der[s] == 0u8 { s + 1usize } else { s }
    stdout_hex_upper(der, st, e)
  } else {
    // Negative two's-complement serial (legacy root CA): emit '-' and magnitude
    stdout_str("-")
    region sr {
      let mut mag = alloc<u8>(len) in sr
      let mut carry: u32 = 1u32
      let mut i: usize = len
      while i > 0usize {
        i = i - 1usize
        let inv: u32 = ((255u8 - der[s + i]) as u32) + carry
        mag[i] = (inv & 255u32) as u8
        carry = inv >> 8u32
      }
      let mut st: usize = 0usize
      while st + 1usize < len && mag[st] == 0u8 {
        st = st + 1usize
      }
      stdout_hex_upper(mag, st, len)
    }
  }
}

fn bit_width_u8(v: u8) -> i64 {
  let mut x: u8 = v
  let mut b: i64 = 0i64
  while x > 0u8 {
    b = b + 1i64
    x = x >> 1u8
  }
  b
}

// ============================================================================
// 5. Full RFC 5280 X.509 v3 Certificate Parser
// ============================================================================

fn validate_dn_structure_ws(der: &[u8], dn_s: usize, dn_e: usize, tlv: &mut [usize]) -> i32 {
  let mut p: usize = dn_s
  while p < dn_e {
    let rc: i32 = der_read_tlv(der, p, dn_e, tlv)
    if rc != X509_OK { return rc }
    if tlv[0usize] != 49usize { return ERR_X509_BAD_DN }
    let set_s: usize = tlv[1usize]
    let set_e: usize = tlv[2usize]
    if set_s >= set_e { return ERR_X509_BAD_DN }
    p = set_e
    let mut ap: usize = set_s
    while ap < set_e {
      let rc2: i32 = der_read_tlv(der, ap, set_e, tlv)
      if rc2 != X509_OK { return rc2 }
      if tlv[0usize] != 48usize { return ERR_X509_BAD_DN }
      let as0: usize = tlv[1usize]
      let ae0: usize = tlv[2usize]
      ap = ae0
      let rc3: i32 = der_read_tlv(der, as0, ae0, tlv)
      if rc3 != X509_OK || tlv[0usize] != 6usize { return ERR_X509_BAD_DN }
      let rc4: i32 = der_read_tlv(der, tlv[2usize], ae0, tlv)
      if rc4 != X509_OK { return ERR_X509_BAD_DN }
      if tlv[2usize] != ae0 { return ERR_X509_BAD_DN }
    }
  }
  X509_OK
}

fn parse_spki_ws(der: &[u8], s: usize, e: usize, meta: &mut [i64], st: &mut [usize], ws_u: &mut [usize]) -> i32 {
  // AlgorithmIdentifier SEQUENCE
  let rc1: i32 = der_read_tlv(der, s, e, ws_u)
  if rc1 != X509_OK || ws_u[0usize] != 48usize { return ERR_X509_BAD_SPKI }
  let alg_s: usize = ws_u[1usize]
  let alg_e: usize = ws_u[2usize]
  // subjectPublicKey BIT STRING
  let rc2: i32 = der_read_tlv(der, alg_e, e, ws_u)
  if rc2 != X509_OK || ws_u[0usize] != 3usize || ws_u[2usize] != e { return ERR_X509_BAD_SPKI }
  let pk_s: usize = ws_u[1usize]
  let pk_e: usize = ws_u[2usize]
  if pk_e <= pk_s { return ERR_X509_BAD_SPKI }
  let unused: u8 = der[pk_s]
  if unused != 0u8 { return ERR_X509_BAD_SPKI }
  let pkb_s: usize = pk_s + 1usize
  let pkb_len: usize = pk_e - pkb_s

  // Algorithm OID + optional parameters
  let rc3: i32 = der_read_tlv(der, alg_s, alg_e, ws_u)
  if rc3 != X509_OK || ws_u[0usize] != 6usize { return ERR_X509_BAD_SPKI }
  let oid_s: usize = ws_u[1usize]
  let oid_e: usize = ws_u[2usize]
  let has_param: bool = oid_e < alg_e

  if oid_is_rsa_enc(der, oid_s, oid_e) {
    let drc: i32 = der_validate_tree_ws(der, pkb_s, pk_e, 0usize, st, ws_u)
    if drc < 0i32 || (drc as usize) != pk_e { return ERR_X509_BAD_SPKI }
    let rc4: i32 = der_read_tlv(der, pkb_s, pk_e, ws_u)
    if rc4 != X509_OK || ws_u[0usize] != 48usize || ws_u[2usize] != pk_e { return ERR_X509_BAD_SPKI }
    let rs_s: usize = ws_u[1usize]
    let rs_e: usize = ws_u[2usize]
    let rc5: i32 = der_read_tlv(der, rs_s, rs_e, ws_u)
    if rc5 != X509_OK || ws_u[0usize] != 2usize { return ERR_X509_BAD_SPKI }
    let n_s: usize = ws_u[1usize]
    let n_e: usize = ws_u[2usize]
    if n_e <= n_s || (der[n_s] & 128u8) != 0u8 { return ERR_X509_BAD_SPKI }
    let n_trim: usize = if n_e - n_s > 1usize && der[n_s] == 0u8 { n_s + 1usize } else { n_s }
    if n_trim >= n_e || der[n_trim] == 0u8 { return ERR_X509_BAD_SPKI }
    let bits: i64 = (((n_e - n_trim) - 1usize) as i64) * 8i64 + bit_width_u8(der[n_trim])
    let rc6: i32 = der_read_tlv(der, n_e, rs_e, ws_u)
    if rc6 != X509_OK || ws_u[0usize] != 2usize || ws_u[2usize] != rs_e { return ERR_X509_BAD_SPKI }
    let e_s: usize = ws_u[1usize]
    let e_e: usize = ws_u[2usize]
    if e_e <= e_s || (der[e_s] & 128u8) != 0u8 { return ERR_X509_BAD_SPKI }
    meta[M_KEY_TYPE] = KT_RSA
    meta[M_KEY_BITS] = bits
    return X509_OK
  } else if oid_is_ec_pubkey(der, oid_s, oid_e) {
    if !has_param { return ERR_X509_BAD_SPKI }
    let rc4: i32 = der_read_tlv(der, oid_e, alg_e, ws_u)
    if rc4 != X509_OK || ws_u[0usize] != 6usize || ws_u[2usize] != alg_e { return ERR_X509_BAD_SPKI }
    let c_s: usize = ws_u[1usize]
    let c_e: usize = ws_u[2usize]
    if oid_is_p256(der, c_s, c_e) {
      if pkb_len != 65usize && pkb_len != 33usize { return ERR_X509_BAD_SPKI }
      meta[M_KEY_TYPE] = KT_EC_P256
      meta[M_KEY_BITS] = 256i64
      return X509_OK
    } else if oid_is_p384(der, c_s, c_e) {
      if pkb_len != 97usize && pkb_len != 49usize { return ERR_X509_BAD_SPKI }
      meta[M_KEY_TYPE] = KT_EC_P384
      meta[M_KEY_BITS] = 384i64
      return X509_OK
    } else if oid_is_p521(der, c_s, c_e) {
      if pkb_len != 133usize && pkb_len != 67usize { return ERR_X509_BAD_SPKI }
      meta[M_KEY_TYPE] = KT_EC_P521
      meta[M_KEY_BITS] = 521i64
      return X509_OK
    }
    meta[M_KEY_TYPE] = KT_OTHER
    meta[M_KEY_BITS] = (pkb_len * 8usize) as i64
    return X509_OK
  } else if oid_is_ed25519(der, oid_s, oid_e) {
    if has_param || pkb_len != 32usize { return ERR_X509_BAD_SPKI }
    meta[M_KEY_TYPE] = KT_ED25519
    meta[M_KEY_BITS] = 256i64
    return X509_OK
  } else if oid_is_ed448(der, oid_s, oid_e) {
    if has_param || pkb_len != 57usize { return ERR_X509_BAD_SPKI }
    meta[M_KEY_TYPE] = KT_ED448
    meta[M_KEY_BITS] = 448i64
    return X509_OK
  }
  meta[M_KEY_TYPE] = KT_OTHER
  meta[M_KEY_BITS] = (pkb_len * 8usize) as i64
  X509_OK
}

// ws_u layout (len >= 224): [0..88]=der_ws, [88..152]=seen_s, [152..216]=seen_e
fn parse_extensions_ws(
  der: &[u8],
  exts_s: usize,
  exts_e: usize,
  meta: &mut [i64],
  eku_ids: &mut [u8],
  san_meta: &mut [usize],
  st: &mut [usize],
  ws_u: &mut [usize]
) -> i32 {
  if ws_u.len() < 224usize { return ERR_CAPACITY }
  if exts_s >= exts_e { return ERR_X509_BAD_EXT }
  let mut seen_n: usize = 0usize
  let mut p: usize = exts_s
  while p < exts_e {
    let rc1: i32 = der_read_tlv(der, p, exts_e, ws_u)
    if rc1 != X509_OK || ws_u[0usize] != 48usize { return ERR_X509_BAD_EXT }
    let xs: usize = ws_u[1usize]
    let xe: usize = ws_u[2usize]
    p = xe

    let rc2: i32 = der_read_tlv(der, xs, xe, ws_u)
    if rc2 != X509_OK || ws_u[0usize] != 6usize { return ERR_X509_BAD_EXT }
    let oid_s: usize = ws_u[1usize]
    let oid_e: usize = ws_u[2usize]
    let mut xp: usize = oid_e

    let oid_len: usize = oid_e - oid_s
    for si in 0usize..seen_n {
      let ss: usize = ws_u[88usize + si]
      let se0: usize = ws_u[152usize + si]
      if se0 - ss == oid_len && bytes_eq_same(der, ss, se0, oid_s, oid_e) {
        return ERR_X509_DUP_EXT
      }
    }
    if seen_n >= MAX_EXTS_PER_CERT { return ERR_CAPACITY }
    ws_u[88usize + seen_n] = oid_s
    ws_u[152usize + seen_n] = oid_e
    seen_n = seen_n + 1usize

    let rc3: i32 = der_read_tlv(der, xp, xe, ws_u)
    if rc3 != X509_OK { return ERR_X509_BAD_EXT }
    if ws_u[0usize] == 1usize {
      if der[ws_u[1usize]] != 255u8 { return ERR_X509_BAD_EXT }
      xp = ws_u[2usize]
      let rc4: i32 = der_read_tlv(der, xp, xe, ws_u)
      if rc4 != X509_OK { return ERR_X509_BAD_EXT }
    }
    if ws_u[0usize] != 4usize || ws_u[2usize] != xe { return ERR_X509_BAD_EXT }
    let vs: usize = ws_u[1usize]
    let ve: usize = ws_u[2usize]

    if oid_len == 3usize && der[oid_s] == 85u8 && der[oid_s + 1usize] == 29u8 {
      let ext_id: u8 = der[oid_s + 2usize]
      if ext_id == 19u8 {
      let drc: i32 = der_validate_tree_ws(der, vs, ve, 0usize, st, ws_u)
      if drc < 0i32 || (drc as usize) != ve { return ERR_X509_BAD_EXT }
      let rcb: i32 = der_read_tlv(der, vs, ve, ws_u)
      if rcb != X509_OK || ws_u[0usize] != 48usize || ws_u[2usize] != ve { return ERR_X509_BAD_EXT }
      let mut bp: usize = ws_u[1usize]
      let be: usize = ws_u[2usize]
      meta[M_HAS_BC] = 1i64
      meta[M_IS_CA] = 0i64
      meta[M_PATH_LEN] = -1i64
      if bp < be {
        let rcf: i32 = der_read_tlv(der, bp, be, ws_u)
        if rcf != X509_OK { return ERR_X509_BAD_EXT }
        if ws_u[0usize] == 1usize {
          if der[ws_u[1usize]] != 255u8 { return ERR_X509_BAD_EXT }
          meta[M_IS_CA] = 1i64
          bp = ws_u[2usize]
        }
        if bp < be {
          let rcp: i32 = der_read_tlv(der, bp, be, ws_u)
          if rcp != X509_OK || ws_u[0usize] != 2usize || ws_u[2usize] != be { return ERR_X509_BAD_EXT }
          let ps0: usize = ws_u[1usize]
          let pe0: usize = ws_u[2usize]
          if pe0 <= ps0 || (der[ps0] & 128u8) != 0u8 || pe0 - ps0 > 4usize { return ERR_X509_BAD_EXT }
          let mut pl: i64 = 0i64
          for k in ps0..pe0 { pl = (pl << 8i64) | (der[k] as i64) }
          meta[M_PATH_LEN] = pl
        }
      }
    } else if ext_id == 15u8 {
      let drc: i32 = der_validate_tree_ws(der, vs, ve, 0usize, st, ws_u)
      if drc < 0i32 || (drc as usize) != ve { return ERR_X509_BAD_EXT }
      let rck: i32 = der_read_tlv(der, vs, ve, ws_u)
      if rck != X509_OK || ws_u[0usize] != 3usize || ws_u[2usize] != ve { return ERR_X509_BAD_EXT }
      let ks: usize = ws_u[1usize]
      let ke: usize = ws_u[2usize]
      if ke <= ks + 1usize { return ERR_X509_BAD_EXT }
      let mut bits: i64 = 65536i64
      let nbytes: usize = ke - (ks + 1usize)
      if nbytes >= 1usize {
        let b0: u8 = der[ks + 1usize]
        for bi in 0usize..8usize {
          if (b0 & ((128u32 >> (bi as u32)) as u8)) != 0u8 {
            bits = bits | (1i64 << (bi as i64))
          }
        }
      }
      if nbytes >= 2usize {
        let b1: u8 = der[ks + 2usize]
        if (b1 & 128u8) != 0u8 { bits = bits | 256i64 }
      }
      meta[M_KEY_USAGE] = bits
    } else if ext_id == 37u8 {
      let drc: i32 = der_validate_tree_ws(der, vs, ve, 0usize, st, ws_u)
      if drc < 0i32 || (drc as usize) != ve { return ERR_X509_BAD_EXT }
      let rce: i32 = der_read_tlv(der, vs, ve, ws_u)
      if rce != X509_OK || ws_u[0usize] != 48usize || ws_u[2usize] != ve { return ERR_X509_BAD_EXT }
      let mut ep: usize = ws_u[1usize]
      let ee: usize = ws_u[2usize]
      let mut ecnt: usize = 0usize
      while ep < ee {
        let rco: i32 = der_read_tlv(der, ep, ee, ws_u)
        if rco != X509_OK || ws_u[0usize] != 6usize { return ERR_X509_BAD_EXT }
        if ecnt < MAX_EKU_PER_CERT && ecnt < eku_ids.len() {
          eku_ids[ecnt] = eku_oid_to_id(der, ws_u[1usize], ws_u[2usize])
        }
        ecnt = ecnt + 1usize
        ep = ws_u[2usize]
      }
      meta[M_EKU_CNT] = ecnt as i64
    } else if ext_id == 17u8 {
      let drc: i32 = der_validate_tree_ws(der, vs, ve, 0usize, st, ws_u)
      if drc < 0i32 || (drc as usize) != ve { return ERR_X509_BAD_SAN }
      let rcs: i32 = der_read_tlv(der, vs, ve, ws_u)
      if rcs != X509_OK || ws_u[0usize] != 48usize || ws_u[2usize] != ve { return ERR_X509_BAD_SAN }
      let mut sp: usize = ws_u[1usize]
      let se: usize = ws_u[2usize]
      let mut scnt: usize = 0usize
      while sp < se {
        let rcg: i32 = der_read_tlv(der, sp, se, ws_u)
        if rcg != X509_OK { return ERR_X509_BAD_SAN }
        let gtag: usize = ws_u[0usize]
        let gs: usize = ws_u[1usize]
        let ge: usize = ws_u[2usize]
        sp = ge
        let mut kind: usize = 0usize
        if gtag == 129usize { kind = SAN_EMAIL }
        else if gtag == 130usize { kind = SAN_DNS }
        else if gtag == 164usize { kind = SAN_DIRNAME }
        else if gtag == 134usize { kind = SAN_URI }
        else if gtag == 135usize {
          if ge - gs != 4usize && ge - gs != 16usize { return ERR_X509_BAD_SAN }
          kind = SAN_IP
        }
        if kind != 0usize && scnt < MAX_SAN_PER_CERT && (scnt + 1usize) * SAN_STRIDE <= san_meta.len() {
          san_meta[scnt * SAN_STRIDE] = kind
          san_meta[scnt * SAN_STRIDE + 1usize] = gs
          san_meta[scnt * SAN_STRIDE + 2usize] = ge
        }
        scnt = scnt + 1usize
      }
      meta[M_SAN_CNT] = scnt as i64
    } else if ext_id == 14u8 {
      let drc: i32 = der_validate_tree_ws(der, vs, ve, 0usize, st, ws_u)
      if drc < 0i32 || (drc as usize) != ve { return ERR_X509_BAD_EXT }
      let rci: i32 = der_read_tlv(der, vs, ve, ws_u)
      if rci != X509_OK || ws_u[0usize] != 4usize || ws_u[2usize] != ve { return ERR_X509_BAD_EXT }
      meta[M_SKI_S] = ws_u[1usize] as i64
      meta[M_SKI_E] = ws_u[2usize] as i64
    } else if ext_id == 35u8 {
      let drc: i32 = der_validate_tree_ws(der, vs, ve, 0usize, st, ws_u)
      if drc < 0i32 || (drc as usize) != ve { return ERR_X509_BAD_EXT }
      let rca: i32 = der_read_tlv(der, vs, ve, ws_u)
      if rca != X509_OK || ws_u[0usize] != 48usize || ws_u[2usize] != ve { return ERR_X509_BAD_EXT }
      let mut ap: usize = ws_u[1usize]
      let ae: usize = ws_u[2usize]
      while ap < ae {
        let rcf: i32 = der_read_tlv(der, ap, ae, ws_u)
        if rcf != X509_OK { return ERR_X509_BAD_EXT }
        if ws_u[0usize] == 128usize {
          meta[M_AKI_S] = ws_u[1usize] as i64
          meta[M_AKI_E] = ws_u[2usize] as i64
        }
        ap = ws_u[2usize]
      }
    }
    }
  }
  X509_OK
}

// Zero-allocation hot-path X.509 certificate parser (scales cleanly across 15 cores!)
fn parse_x509_cert_ws(
  der: &[u8],
  dlen: usize,
  meta: &mut [i64],
  eku_ids: &mut [u8],
  san_meta: &mut [usize],
  stats: &mut [usize],
  ws_u: &mut [usize],
  t3: &mut [i64]
) -> i32 {
  if meta.len() < CERT_META_LEN || stats.len() < 2usize || ws_u.len() < 224usize || t3.len() < 3usize {
    return ERR_CAPACITY
  }
  for i in 0usize..CERT_META_LEN { meta[i] = 0i64 }
  meta[M_PATH_LEN] = -1i64

  let vrc: i32 = der_validate_exact_ws(der, dlen, stats, ws_u)
  if vrc != X509_OK { return vrc }
  meta[M_TLV_CNT] = stats[0usize] as i64
  meta[M_MAX_DEPTH] = stats[1usize] as i64

  let rc0: i32 = der_read_tlv(der, 0usize, dlen, ws_u)
  if rc0 != X509_OK || ws_u[0usize] != 48usize || ws_u[2usize] != dlen { return ERR_X509_STRUCTURE }
  let cert_s: usize = ws_u[1usize]
  let cert_e: usize = ws_u[2usize]

  let rc1: i32 = der_read_tlv(der, cert_s, cert_e, ws_u)
  if rc1 != X509_OK || ws_u[0usize] != 48usize { return ERR_X509_STRUCTURE }
  let tbs_s: usize = ws_u[1usize]
  let tbs_e: usize = ws_u[2usize]

  let rc2: i32 = der_read_tlv(der, tbs_e, cert_e, ws_u)
  if rc2 != X509_OK || ws_u[0usize] != 48usize { return ERR_X509_STRUCTURE }
  let osa_s: usize = ws_u[1usize]
  let osa_e: usize = ws_u[2usize]

  let rc3: i32 = der_read_tlv(der, osa_e, cert_e, ws_u)
  if rc3 != X509_OK || ws_u[0usize] != 3usize || ws_u[2usize] != cert_e { return ERR_X509_STRUCTURE }

  let rc_osa: i32 = der_read_tlv(der, osa_s, osa_e, ws_u)
  if rc_osa != X509_OK || ws_u[0usize] != 6usize { return ERR_X509_STRUCTURE }
  let outer_oid_s: usize = ws_u[1usize]
  let outer_oid_e: usize = ws_u[2usize]

  let mut p: usize = tbs_s
  let mut ver: i64 = 1i64
  let rcv: i32 = der_read_tlv(der, p, tbs_e, ws_u)
  if rcv != X509_OK { return ERR_X509_STRUCTURE }
  if ws_u[0usize] == 160usize {
    let vs0: usize = ws_u[1usize]
    let ve0: usize = ws_u[2usize]
    p = ve0
    let rcv2: i32 = der_read_tlv(der, vs0, ve0, ws_u)
    if rcv2 != X509_OK || ws_u[0usize] != 2usize || ws_u[2usize] != ve0 { return ERR_X509_VERSION }
    if ws_u[2usize] - ws_u[1usize] != 1usize { return ERR_X509_VERSION }
    let vb: u8 = der[ws_u[1usize]]
    if vb != 1u8 && vb != 2u8 { return ERR_X509_VERSION }
    ver = (vb as i64) + 1i64
    let rcs: i32 = der_read_tlv(der, p, tbs_e, ws_u)
    if rcs != X509_OK { return ERR_X509_STRUCTURE }
  }
  meta[M_VERSION] = ver

  if ws_u[0usize] != 2usize { return ERR_X509_STRUCTURE }
  let ser_s: usize = ws_u[1usize]
  let ser_e: usize = ws_u[2usize]
  meta[M_SER_S] = ser_s as i64
  meta[M_SER_E] = ser_e as i64
  p = ser_e

  let rc_tsa: i32 = der_read_tlv(der, p, tbs_e, ws_u)
  if rc_tsa != X509_OK || ws_u[0usize] != 48usize { return ERR_X509_STRUCTURE }
  let tsa_s: usize = ws_u[1usize]
  let tsa_e: usize = ws_u[2usize]
  p = tsa_e
  let rc_toid: i32 = der_read_tlv(der, tsa_s, tsa_e, ws_u)
  if rc_toid != X509_OK || ws_u[0usize] != 6usize { return ERR_X509_STRUCTURE }
  let sig_s: usize = ws_u[1usize]
  let sig_e: usize = ws_u[2usize]
  if !bytes_eq_same(der, sig_s, sig_e, outer_oid_s, outer_oid_e) {
    return ERR_X509_SIGALG_MISMATCH
  }
  meta[M_SIG_S] = sig_s as i64
  meta[M_SIG_E] = sig_e as i64

  let rc_iss: i32 = der_read_tlv(der, p, tbs_e, ws_u)
  if rc_iss != X509_OK || ws_u[0usize] != 48usize { return ERR_X509_BAD_DN }
  let iss_s: usize = ws_u[1usize]
  let iss_e: usize = ws_u[2usize]
  let dirc: i32 = validate_dn_structure_ws(der, iss_s, iss_e, ws_u)
  if dirc != X509_OK { return dirc }
  meta[M_ISS_S] = iss_s as i64
  meta[M_ISS_E] = iss_e as i64
  p = iss_e

  let rc_val: i32 = der_read_tlv(der, p, tbs_e, ws_u)
  if rc_val != X509_OK || ws_u[0usize] != 48usize { return ERR_X509_BAD_TIME }
  let val_s: usize = ws_u[1usize]
  let val_e: usize = ws_u[2usize]
  p = val_e
  let rc_nb: i32 = der_read_tlv(der, val_s, val_e, ws_u)
  if rc_nb != X509_OK { return ERR_X509_BAD_TIME }
  let nb_end: usize = ws_u[2usize]
  let pnb: i32 = parse_x509_time(der, ws_u[0usize], ws_u[1usize], nb_end, t3)
  if pnb != X509_OK { return pnb }
  meta[M_NB_EPOCH] = t3[0usize]
  meta[M_NB_YMD] = t3[1usize]
  meta[M_NB_HMS] = t3[2usize]
  let rc_na: i32 = der_read_tlv(der, nb_end, val_e, ws_u)
  if rc_na != X509_OK || ws_u[2usize] != val_e { return ERR_X509_BAD_TIME }
  let pna: i32 = parse_x509_time(der, ws_u[0usize], ws_u[1usize], ws_u[2usize], t3)
  if pna != X509_OK { return pna }
  meta[M_NA_EPOCH] = t3[0usize]
  meta[M_NA_YMD] = t3[1usize]
  meta[M_NA_HMS] = t3[2usize]

  let rc_sub: i32 = der_read_tlv(der, p, tbs_e, ws_u)
  if rc_sub != X509_OK || ws_u[0usize] != 48usize { return ERR_X509_BAD_DN }
  let sub_s: usize = ws_u[1usize]
  let sub_e: usize = ws_u[2usize]
  let dsrc: i32 = validate_dn_structure_ws(der, sub_s, sub_e, ws_u)
  if dsrc != X509_OK { return dsrc }
  meta[M_SUB_S] = sub_s as i64
  meta[M_SUB_E] = sub_e as i64
  p = sub_e

  let rc_spki: i32 = der_read_tlv(der, p, tbs_e, ws_u)
  if rc_spki != X509_OK || ws_u[0usize] != 48usize { return ERR_X509_BAD_SPKI }
  let spki_s: usize = ws_u[1usize]
  let spki_e: usize = ws_u[2usize]
  let spkrc: i32 = parse_spki_ws(der, spki_s, spki_e, meta, stats, ws_u)
  if spkrc != X509_OK { return spkrc }
  p = spki_e

  let mut stage: i32 = 0i32
  while p < tbs_e {
    let rco: i32 = der_read_tlv(der, p, tbs_e, ws_u)
    if rco != X509_OK { return ERR_X509_STRUCTURE }
    let ot: usize = ws_u[0usize]
    let os: usize = ws_u[1usize]
    let oe: usize = ws_u[2usize]
    p = oe
    if ot == 129usize {
      if ver < 2i64 || stage >= 1i32 { return ERR_X509_STRUCTURE }
      stage = 1i32
    } else if ot == 130usize {
      if ver < 2i64 || stage >= 2i32 { return ERR_X509_STRUCTURE }
      stage = 2i32
    } else if ot == 163usize {
      if ver < 3i64 || stage >= 3i32 { return ERR_X509_BAD_EXT }
      stage = 3i32
      let rce: i32 = der_read_tlv(der, os, oe, ws_u)
      if rce != X509_OK || ws_u[0usize] != 48usize || ws_u[2usize] != oe { return ERR_X509_BAD_EXT }
      let erc: i32 = parse_extensions_ws(der, ws_u[1usize], ws_u[2usize], meta, eku_ids, san_meta, stats, ws_u)
      if erc != X509_OK { return erc }
    } else {
      return ERR_X509_STRUCTURE
    }
  }

  let mut h: u64 = fnv_init()
  h = fnv_u8(h, meta[M_VERSION] as u8)
  h = fnv_bytes(h, der, ser_s, ser_e)
  h = fnv_u8(h, 255u8)
  h = fnv_bytes(h, der, sig_s, sig_e)
  h = fnv_u8(h, 255u8)
  h = fnv_bytes(h, der, iss_s, iss_e)
  h = fnv_u8(h, 255u8)
  h = fnv_bytes(h, der, sub_s, sub_e)
  h = fnv_u8(h, 255u8)
  h = fnv_u64(h, meta[M_NB_EPOCH] as u64)
  h = fnv_u64(h, meta[M_NA_EPOCH] as u64)
  h = fnv_u8(h, meta[M_KEY_TYPE] as u8)
  h = fnv_u32(h, meta[M_KEY_BITS] as u32)
  h = fnv_u8(h, meta[M_IS_CA] as u8)
  h = fnv_u64(h, meta[M_PATH_LEN] as u64)
  h = fnv_u32(h, meta[M_KEY_USAGE] as u32)
  h = fnv_u32(h, meta[M_EKU_CNT] as u32)
  h = fnv_u32(h, meta[M_SAN_CNT] as u32)
  h = fnv_bytes(h, der, meta[M_SKI_S] as usize, meta[M_SKI_E] as usize)
  h = fnv_u8(h, 255u8)
  h = fnv_bytes(h, der, meta[M_AKI_S] as usize, meta[M_AKI_E] as usize)
  h = fnv_u8(h, 255u8)
  meta[M_DIGEST] = h as i64
  X509_OK
}

fn parse_x509_cert(
  der: &[u8],
  dlen: usize,
  meta: &mut [i64],
  eku_ids: &mut [u8],
  san_meta: &mut [usize]
) -> i32 {
  region pr {
    let mut stats = alloc<usize>(2usize) in pr
    let mut ws_u = alloc<usize>(224usize) in pr
    let mut t3 = alloc<i64>(3usize) in pr
    return parse_x509_cert_ws(der, dlen, meta, eku_ids, san_meta, stats, ws_u, t3)
  }
}

// ============================================================================
// 6. RFC 6125 Strict Hostname & IPv4/IPv6 SAN Matcher
// ============================================================================

fn ascii_lower(c: u8) -> u8 {
  if c >= 65u8 && c <= 90u8 { return c + 32u8 }
  c
}

fn is_dns_char(c: u8) -> bool {
  (c >= 97u8 && c <= 122u8) || (c >= 65u8 && c <= 90u8) || (c >= 48u8 && c <= 57u8) || c == 45u8
}

fn parse_ipv4(buf: &[u8], s: usize, e: usize, out4: &mut [u8]) -> bool {
  if e <= s || e > buf.len() || out4.len() < 4usize { return false }
  let mut p: usize = s
  for part in 0usize..4usize {
    if p >= e { return false }
    let start_p: usize = p
    let mut val: u32 = 0u32
    let mut digits: usize = 0usize
    while p < e && buf[p] != 46u8 {
      let c: u8 = buf[p]
      if c < 48u8 || c > 57u8 { return false }
      digits = digits + 1usize
      if digits > 3usize { return false }
      val = val * 10u32 + ((c - 48u8) as u32)
      p = p + 1usize
    }
    if digits == 0usize || val > 255u32 { return false }
    if digits > 1usize && buf[start_p] == 48u8 { return false } // reject leading 0
    out4[part] = val as u8
    if part < 3usize {
      if p >= e || buf[p] != 46u8 { return false }
      p = p + 1usize
    }
  }
  p == e
}

fn parse_ipv6(buf: &[u8], s: usize, e: usize, out16: &mut [u8]) -> bool {
  if e <= s || e > buf.len() || out16.len() < 16usize { return false }
  // Strip optional surrounding '[' ']'
  let mut st: usize = s
  let mut en: usize = e
  if en - st >= 2usize && buf[st] == 91u8 && buf[en - 1usize] == 93u8 {
    st = st + 1usize
    en = en - 1usize
  }
  region ir {
    let mut head = alloc<u16>(8usize) in ir
    let mut tail = alloc<u16>(8usize) in ir
    let mut nh: usize = 0usize
    let mut nt: usize = 0usize
    let mut has_cc: bool = false
    let mut p: usize = st

    if p + 1usize < en && buf[p] == 58u8 && buf[p + 1usize] == 58u8 {
      has_cc = true
      p = p + 2usize
      if p == en {
        for i in 0usize..16usize { out16[i] = 0u8 }
        return true
      }
    } else if p < en && buf[p] == 58u8 {
      return false
    }

    while p < en {
      // Check for embedded IPv4 in remaining tail
      let mut has_dot: bool = false
      let mut q: usize = p
      while q < en && buf[q] != 58u8 {
        if buf[q] == 46u8 { has_dot = true; break }
        q = q + 1usize
      }
      if has_dot {
        let mut v4 = alloc<u8>(4usize) in ir
        if !parse_ipv4(buf, p, en, v4) { return false }
        let g1: u16 = ((v4[0usize] as u16) << 8u16) | (v4[1usize] as u16)
        let g2: u16 = ((v4[2usize] as u16) << 8u16) | (v4[3usize] as u16)
        if !has_cc {
          if nh + 2usize > 8usize { return false }
          head[nh] = g1; head[nh + 1usize] = g2; nh = nh + 2usize
        } else {
          if nt + 2usize > 8usize { return false }
          tail[nt] = g1; tail[nt + 1usize] = g2; nt = nt + 2usize
        }
        p = en
        break
      }

      let mut val: u32 = 0u32
      let mut digs: usize = 0usize
      while p < en && buf[p] != 58u8 {
        let nib: i32 = hex_nibble(buf[p])
        if nib < 0i32 || digs >= 4usize { return false }
        val = (val << 4u32) | (nib as u32)
        digs = digs + 1usize
        p = p + 1usize
      }
      if digs == 0usize { return false }
      if !has_cc {
        if nh >= 8usize { return false }
        head[nh] = val as u16; nh = nh + 1usize
      } else {
        if nt >= 8usize { return false }
        tail[nt] = val as u16; nt = nt + 1usize
      }

      if p < en {
        if buf[p] != 58u8 { return false }
        p = p + 1usize
        if p == en { return false } // trailing single ':'
        if buf[p] == 58u8 {
          if has_cc { return false } // multiple '::'
          has_cc = true
          p = p + 1usize
          if p == en { break }
        }
      }
    }

    if !has_cc {
      if nh != 8usize { return false }
      for i in 0usize..8usize {
        out16[i * 2usize] = (head[i] >> 8u16) as u8
        out16[i * 2usize + 1usize] = (head[i] & 255u16) as u8
      }
      return true
    } else {
      if nh + nt >= 8usize { return false }
      let zeros: usize = 8usize - nh - nt
      for i in 0usize..nh {
        out16[i * 2usize] = (head[i] >> 8u16) as u8
        out16[i * 2usize + 1usize] = (head[i] & 255u16) as u8
      }
      for i in 0usize..zeros {
        out16[(nh + i) * 2usize] = 0u8
        out16[(nh + i) * 2usize + 1usize] = 0u8
      }
      for i in 0usize..nt {
        let idx: usize = nh + zeros + i
        out16[idx * 2usize] = (tail[i] >> 8u16) as u8
        out16[idx * 2usize + 1usize] = (tail[i] & 255u16) as u8
      }
      return true
    }
  }
}

fn validate_dns_hostname(buf: &[u8], s: usize, e: usize) -> bool {
  if e <= s || e > buf.len() { return false }
  let len: usize = e - s
  if len > 253usize { return false }
  let mut p: usize = s
  let mut lab_len: usize = 0usize
  while p < e {
    let c: u8 = buf[p]
    if c == 46u8 {
      if lab_len == 0usize || lab_len > 63usize { return false }
      if buf[p - 1usize] == 45u8 { return false }
      lab_len = 0usize
    } else {
      if !is_dns_char(c) { return false }
      if lab_len == 0usize && c == 45u8 { return false }
      lab_len = lab_len + 1usize
    }
    p = p + 1usize
  }
  if lab_len == 0usize || lab_len > 63usize { return false }
  if buf[e - 1usize] == 45u8 { return false }
  true
}

// Strict RFC 6125 6.4.3 DNS & Wildcard Matcher:
// Returns: 1 = MATCH, 0 = NO MATCH, -1 = ILLEGAL WILDCARD PATTERN
fn match_san_dns(pat: &[u8], ps: usize, pe: usize, host: &[u8], hs: usize, he: usize) -> i32 {
  if pe <= ps || he <= hs || pe > pat.len() || he > host.len() { return 0i32 }
  // Reject IPv4/IPv6 queries against DNS patterns
  region mr {
    let mut v4 = alloc<u8>(4usize) in mr
    let mut v16 = alloc<u8>(16usize) in mr
    if parse_ipv4(host, hs, he, v4) || parse_ipv6(host, hs, he, v16) { return 0i32 }
  }
  if !validate_dns_hostname(host, hs, he) { return 0i32 }

  // Scan pattern for any '*' (42u8)
  let mut star_cnt: usize = 0usize
  let mut first_star: usize = 0usize
  for i in ps..pe {
    if pat[i] == 42u8 {
      if star_cnt == 0usize { first_star = i }
      star_cnt = star_cnt + 1usize
    }
  }

  if star_cnt == 0usize {
    if !validate_dns_hostname(pat, ps, pe) { return 0i32 }
    if (pe - ps) != (he - hs) { return 0i32 }
    let n: usize = pe - ps
    for i in 0usize..n {
      if ascii_lower(pat[ps + i]) != ascii_lower(host[hs + i]) { return 0i32 }
    }
    return 1i32
  }

  // Wildcard rules (RFC 6125 6.4.3 + strict CABF):
  // 1. Exactly one '*' allowed, and it MUST be the entire leftmost label ("*.suffix")
  if star_cnt > 1usize { return -1i32 }
  if first_star != ps { return -1i32 } // rejects a.*.example.com, f*.example.com
  if pe - ps < 4usize || pat[ps + 1usize] != 46u8 { return -1i32 } // rejects "*", "*a.example.com"

  // 2. Suffix after "*." MUST be a valid DNS name with at least 2 labels (rejects "*.com")
  let suf_s: usize = ps + 2usize
  if !validate_dns_hostname(pat, suf_s, pe) { return -1i32 }
  let mut dots_in_suf: usize = 0usize
  for i in suf_s..pe {
    if pat[i] == 46u8 { dots_in_suf = dots_in_suf + 1usize }
  }
  if dots_in_suf < 1usize { return -1i32 } // rejects "*.com"

  // 3. Host must have a single leftmost non-empty label followed by "." + exact suffix
  let mut hdot: usize = hs
  while hdot < he && host[hdot] != 46u8 { hdot = hdot + 1usize }
  if hdot == hs || hdot >= he { return 0i32 } // no dot in host
  // Reject IDNA punycode leftmost label matching wildcard
  if hdot - hs >= 4usize &&
     ascii_lower(host[hs]) == 120u8 && ascii_lower(host[hs + 1usize]) == 110u8 &&
     host[hs + 2usize] == 45u8 && host[hs + 3usize] == 45u8 { return 0i32 }

  let hsuf_s: usize = hdot + 1usize
  if (he - hsuf_s) != (pe - suf_s) { return 0i32 }
  let slen: usize = pe - suf_s
  for i in 0usize..slen {
    if ascii_lower(pat[suf_s + i]) != ascii_lower(host[hsuf_s + i]) { return 0i32 }
  }
  1i32
}

// Match host against all SANs in a certificate.
// Returns: >= 0 matched SAN index, -1 no match, -2 illegal wildcard encountered (and no valid match)
fn match_cert_sans(
  der: &[u8],
  san_meta: &[usize],
  san_cnt: usize,
  host: &[u8],
  hlen: usize
) -> i32 {
  region mr {
    let mut ip4 = alloc<u8>(4usize) in mr
    let mut ip16 = alloc<u8>(16usize) in mr
    let is_v4: bool = parse_ipv4(host, 0usize, hlen, ip4)
    let is_v6: bool = if !is_v4 { parse_ipv6(host, 0usize, hlen, ip16) } else { false }
    let limit: usize = if san_cnt < MAX_SAN_PER_CERT { san_cnt } else { MAX_SAN_PER_CERT }
    let mut saw_illegal_wc: bool = false

    for i in 0usize..limit {
      let kind: usize = san_meta[i * SAN_STRIDE]
      let gs: usize = san_meta[i * SAN_STRIDE + 1usize]
      let ge: usize = san_meta[i * SAN_STRIDE + 2usize]
      if is_v4 {
        if kind == SAN_IP && ge - gs == 4usize && bytes_eq_slice(der, gs, ge, ip4, 0usize, 4usize) {
          return i as i32
        }
      } else if is_v6 {
        if kind == SAN_IP && ge - gs == 16usize && bytes_eq_slice(der, gs, ge, ip16, 0usize, 16usize) {
          return i as i32
        }
      } else {
        if kind == SAN_DNS {
          let r: i32 = match_san_dns(der, gs, ge, host, 0usize, hlen)
          if r == 1i32 { return i as i32 }
          if r < 0i32 { saw_illegal_wc = true }
        }
      }
    }
    if saw_illegal_wc { return -2i32 }
    return -1i32
  }
}

// ============================================================================
// 7. Printing Helpers (Inspect & TSV Parity Mode)
// ============================================================================

fn stdout_key_type(kt: i64, bits: i64) -> () {
  if kt == KT_RSA {
    stdout_str("RSA-")
    stdout_i64(bits)
  } else if kt == KT_EC_P256 {
    stdout_str("ECDSA-P256")
  } else if kt == KT_EC_P384 {
    stdout_str("ECDSA-P384")
  } else if kt == KT_EC_P521 {
    stdout_str("ECDSA-P521")
  } else if kt == KT_ED25519 {
    stdout_str("Ed25519")
  } else if kt == KT_ED448 {
    stdout_str("Ed448")
  } else {
    stdout_str("OTHER-")
    stdout_i64(bits)
  }
}

fn stdout_key_usage(ku: i64) -> () {
  if ku == 0i64 { stdout_str("none"); return }
  let mut first: bool = true
  if (ku & 1i64) != 0i64 { if !first { stdout_str(",") }; stdout_str("digitalSignature"); first = false }
  if (ku & 2i64) != 0i64 { if !first { stdout_str(",") }; stdout_str("nonRepudiation"); first = false }
  if (ku & 4i64) != 0i64 { if !first { stdout_str(",") }; stdout_str("keyEncipherment"); first = false }
  if (ku & 8i64) != 0i64 { if !first { stdout_str(",") }; stdout_str("dataEncipherment"); first = false }
  if (ku & 16i64) != 0i64 { if !first { stdout_str(",") }; stdout_str("keyAgreement"); first = false }
  if (ku & 32i64) != 0i64 { if !first { stdout_str(",") }; stdout_str("keyCertSign"); first = false }
  if (ku & 64i64) != 0i64 { if !first { stdout_str(",") }; stdout_str("cRLSign"); first = false }
  if (ku & 128i64) != 0i64 { if !first { stdout_str(",") }; stdout_str("encipherOnly"); first = false }
  if (ku & 256i64) != 0i64 { if !first { stdout_str(",") }; stdout_str("decipherOnly"); first = false }
  if first { stdout_str("empty") }
}

fn stdout_ipv4(der: &[u8], s: usize) -> () {
  stdout_u64(der[s] as u64); stdout_str(".")
  stdout_u64(der[s + 1usize] as u64); stdout_str(".")
  stdout_u64(der[s + 2usize] as u64); stdout_str(".")
  stdout_u64(der[s + 3usize] as u64)
}

fn stdout_ipv6(der: &[u8], s: usize) -> () {
  for i in 0usize..8usize {
    if i > 0usize { stdout_str(":") }
    stdout_hex_lower(der, s + i * 2usize, s + i * 2usize + 2usize)
  }
}

fn print_cert_details(
  idx: usize,
  der: &[u8],
  meta: &[i64],
  eku_ids: &[u8],
  san_meta: &[usize],
  tsv: bool,
  has_at: bool,
  at_epoch: i64,
  color: bool
) -> () {
  region pr {
    let mut iss_buf = alloc<u8>(4096usize) in pr
    let mut sub_buf = alloc<u8>(4096usize) in pr
    let mut oid_buf = alloc<u8>(128usize) in pr
    let iss_len: usize = format_dn_rfc2253(der, meta[M_ISS_S] as usize, meta[M_ISS_E] as usize, iss_buf)
    let sub_len: usize = format_dn_rfc2253(der, meta[M_SUB_S] as usize, meta[M_SUB_E] as usize, sub_buf)
    let sa_nm: str = sig_alg_name(der, meta[M_SIG_S] as usize, meta[M_SIG_E] as usize)
    let oid_len: usize = if sa_nm.len() == 0usize {
      format_oid_dotted(der, meta[M_SIG_S] as usize, meta[M_SIG_E] as usize, oid_buf, 0usize)
    } else { 0usize }

    if tsv {
      // Machine-parseable TSV for 100% parity checks:
      // idx \t version \t serial \t sig_alg \t not_before \t not_after \t key_type \t is_ca \t path_len \t subject \t issuer
      stdout_u64(idx as u64); stdout_str("\t")
      stdout_i64(meta[M_VERSION]); stdout_str("\t")
      stdout_serial_openssl(der, meta[M_SER_S] as usize, meta[M_SER_E] as usize); stdout_str("\t")
      if sa_nm.len() > 0usize { stdout_str(sa_nm) } else { stdout_bytes_range(oid_buf, 0usize, oid_len) }
      stdout_str("\t")
      stdout_iso_from_ymd_hms(meta[M_NB_YMD], meta[M_NB_HMS]); stdout_str("\t")
      stdout_iso_from_ymd_hms(meta[M_NA_YMD], meta[M_NA_HMS]); stdout_str("\t")
      stdout_key_type(meta[M_KEY_TYPE], meta[M_KEY_BITS]); stdout_str("\t")
      stdout_str(if meta[M_IS_CA] != 0i64 { "true" } else { "false" }); stdout_str("\t")
      if meta[M_PATH_LEN] >= 0i64 { stdout_i64(meta[M_PATH_LEN]) } else { stdout_str("none") }
      stdout_str("\t")
      stdout_bytes_range(sub_buf, 0usize, sub_len); stdout_str("\t")
      stdout_bytes_range(iss_buf, 0usize, iss_len); stdout_str("\n")
      return
    }

    stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;56;189;248m")
    stdout_str("Certificate #"); stdout_u64(idx as u64)
    stdout_esc(color, "[0m")
    stdout_str(" (v"); stdout_i64(meta[M_VERSION]); stdout_str(")\n")

    stdout_str("  serial:      "); stdout_serial_openssl(der, meta[M_SER_S] as usize, meta[M_SER_E] as usize); stdout_str("\n")
    stdout_str("  sig_alg:     ")
    if sa_nm.len() > 0usize { stdout_str(sa_nm) } else { stdout_bytes_range(oid_buf, 0usize, oid_len) }
    stdout_str("\n")
    stdout_str("  issuer:      "); stdout_bytes_range(iss_buf, 0usize, iss_len); stdout_str("\n")
    stdout_str("  subject:     "); stdout_bytes_range(sub_buf, 0usize, sub_len); stdout_str("\n")
    stdout_str("  not_before:  "); stdout_iso_from_ymd_hms(meta[M_NB_YMD], meta[M_NB_HMS]); stdout_str("\n")
    stdout_str("  not_after:   "); stdout_iso_from_ymd_hms(meta[M_NA_YMD], meta[M_NA_HMS])
    if has_at {
      if at_epoch < meta[M_NB_EPOCH] {
        stdout_esc(color, "[38;2;248;113;113m"); stdout_str(" [NOT_YET_VALID]"); stdout_esc(color, "[0m")
      } else if at_epoch > meta[M_NA_EPOCH] {
        stdout_esc(color, "[38;2;248;113;113m"); stdout_str(" [EXPIRED]"); stdout_esc(color, "[0m")
      } else {
        stdout_esc(color, "[38;2;34;211;238m"); stdout_str(" [VALID]"); stdout_esc(color, "[0m")
      }
    }
    stdout_str("\n")
    stdout_str("  key:         "); stdout_key_type(meta[M_KEY_TYPE], meta[M_KEY_BITS]); stdout_str("\n")
    stdout_str("  basic_const: isCA=")
    stdout_str(if meta[M_IS_CA] != 0i64 { "true" } else { "false" })
    if meta[M_PATH_LEN] >= 0i64 { stdout_str(" pathLen="); stdout_i64(meta[M_PATH_LEN]) }
    stdout_str("\n")
    stdout_str("  key_usage:   "); stdout_key_usage(meta[M_KEY_USAGE]); stdout_str("\n")

    stdout_str("  ext_key_use: ")
    let ecnt: usize = meta[M_EKU_CNT] as usize
    if ecnt == 0usize {
      stdout_str("none\n")
    } else {
      let lim: usize = if ecnt < MAX_EKU_PER_CERT { ecnt } else { MAX_EKU_PER_CERT }
      for i in 0usize..lim {
        if i > 0usize { stdout_str(",") }
        stdout_str(eku_id_name(eku_ids[i]))
      }
      stdout_str("\n")
    }

    stdout_str("  san:         ")
    let scnt: usize = meta[M_SAN_CNT] as usize
    if scnt == 0usize {
      stdout_str("none\n")
    } else {
      let slim: usize = if scnt < MAX_SAN_PER_CERT { scnt } else { MAX_SAN_PER_CERT }
      let mut first_san: bool = true
      for i in 0usize..slim {
        let kind: usize = san_meta[i * SAN_STRIDE]
        let gs: usize = san_meta[i * SAN_STRIDE + 1usize]
        let ge: usize = san_meta[i * SAN_STRIDE + 2usize]
        if kind == 0usize { continue }
        if !first_san { stdout_str(", ") }
        first_san = false
        if kind == SAN_DNS { stdout_str("DNS:"); stdout_bytes_range(der, gs, ge) }
        else if kind == SAN_EMAIL { stdout_str("email:"); stdout_bytes_range(der, gs, ge) }
        else if kind == SAN_URI { stdout_str("URI:"); stdout_bytes_range(der, gs, ge) }
        else if kind == SAN_DIRNAME { stdout_str("DirName") }
        else if kind == SAN_IP {
          stdout_str("IP:")
          if ge - gs == 4usize { stdout_ipv4(der, gs) } else { stdout_ipv6(der, gs) }
        }
      }
      stdout_str("\n")
    }

    if meta[M_SKI_E] > meta[M_SKI_S] {
      stdout_str("  ski:         "); stdout_hex_lower(der, meta[M_SKI_S] as usize, meta[M_SKI_E] as usize); stdout_str("\n")
    }
    if meta[M_AKI_E] > meta[M_AKI_S] {
      stdout_str("  aki:         "); stdout_hex_lower(der, meta[M_AKI_S] as usize, meta[M_AKI_E] as usize); stdout_str("\n")
    }
  }
}

// ============================================================================
// 8. Chain & Validity Inspector (`chain`)
// ============================================================================

// Pure chain validation core (shared by `chain` CLI and `selftest`):
// Returns: 0 = OK, -1 = invalid window, -2 = not yet valid, -3 = expired,
// -4 = DN mismatch, -5 = issuer not CA, -6 = issuer lacks keyCertSign,
// -7 = pathLenConstraint exceeded, -8 = AKI/SKI mismatch, -9 = host mismatch.
fn validate_chain_core(
  all_der: &[u8],
  der_lens: &[usize],
  all_meta: &[i64],
  leaf_san: &[usize],
  nc: usize,
  at_epoch: i64,
  has_host: bool,
  host: &[u8],
  hlen: usize
) -> i32 {
  for i in 0usize..nc {
    let mb: usize = i * CERT_META_LEN
    let nb: i64 = all_meta[mb + M_NB_EPOCH]
    let na: i64 = all_meta[mb + M_NA_EPOCH]
    if nb > na { return -1i32 }
    if at_epoch < nb { return -2i32 }
    if at_epoch > na { return -3i32 }
  }

  // RFC 5280 4.2.1.9 / 6.1.4(m): count non-self-issued intermediate CAs strictly
  // BEFORE checking parent's pathLenConstraint!
  let mut inter_cas: i64 = 0i64
  for i in 0usize..(nc - 1usize) {
    let child_der_off: usize = i * MAX_CERT_DER
    let par_der_off: usize = (i + 1usize) * MAX_CERT_DER
    let cm: usize = i * CERT_META_LEN
    let pm: usize = (i + 1usize) * CERT_META_LEN

    let c_iss_s: usize = child_der_off + (all_meta[cm + M_ISS_S] as usize)
    let c_iss_e: usize = child_der_off + (all_meta[cm + M_ISS_E] as usize)
    let p_sub_s: usize = par_der_off + (all_meta[pm + M_SUB_S] as usize)
    let p_sub_e: usize = par_der_off + (all_meta[pm + M_SUB_E] as usize)
    if !bytes_eq_same(all_der, c_iss_s, c_iss_e, p_sub_s, p_sub_e) { return -4i32 }
    if all_meta[pm + M_IS_CA] == 0i64 { return -5i32 }
    let pku: i64 = all_meta[pm + M_KEY_USAGE]
    if pku != 0i64 && (pku & 32i64) == 0i64 { return -6i32 }

    // Count cert[i] as a non-self-issued intermediate CA when i > 0 BEFORE testing cert[i+1].pathLen
    if i > 0usize {
      let c_sub_s: usize = child_der_off + (all_meta[cm + M_SUB_S] as usize)
      let c_sub_e: usize = child_der_off + (all_meta[cm + M_SUB_E] as usize)
      if !bytes_eq_same(all_der, c_iss_s, c_iss_e, c_sub_s, c_sub_e) {
        inter_cas = inter_cas + 1i64
      }
    }

    let pl: i64 = all_meta[pm + M_PATH_LEN]
    if pl >= 0i64 && inter_cas > pl { return -7i32 }

    let c_aki_s: usize = all_meta[cm + M_AKI_S] as usize
    let c_aki_e: usize = all_meta[cm + M_AKI_E] as usize
    let p_ski_s: usize = all_meta[pm + M_SKI_S] as usize
    let p_ski_e: usize = all_meta[pm + M_SKI_E] as usize
    if c_aki_e > c_aki_s && p_ski_e > p_ski_s {
      if !bytes_eq_same(all_der, child_der_off + c_aki_s, child_der_off + c_aki_e,
                        par_der_off + p_ski_s, par_der_off + p_ski_e) {
        return -8i32
      }
    }
  }

  if has_host {
    region hr {
      let ll: usize = der_lens[0usize]
      let mut leaf_der = alloc<u8>(ll) in hr
      for k in 0usize..ll { leaf_der[k] = all_der[k] }
      let mrc: i32 = match_cert_sans(leaf_der, leaf_san, all_meta[M_SAN_CNT] as usize, host, hlen)
      if mrc < 0i32 { return -9i32 }
    }
  }
  0i32
}

fn run_chain(
  raw: &[u8],
  rlen: usize,
  at_epoch: i64,
  has_host: bool,
  host: &[u8],
  hlen: usize,
  color: bool
) -> i32 {
  region cr {
    let mut lut = alloc<u8>(256usize) in cr
    b64_init_lut(lut)
    let mut bs = alloc<usize>(MAX_BUNDLE_CERTS) in cr
    let mut be = alloc<usize>(MAX_BUNDLE_CERTS) in cr
    let nc_i: i32 = pem_scan_certs(raw, rlen, bs, be, MAX_BUNDLE_CERTS)
    if nc_i < 0i32 {
      stderr_str("phase_x509 chain: PEM error "); stderr_str(err_name(nc_i)); stderr_str("\n")
      return 1i32
    }
    let nc: usize = nc_i as usize

    if nc > 64usize {
      stderr_str("phase_x509 chain: chain exceeds 64 certificates\n")
      return 1i32
    }
    let mut all_der = alloc<u8>(nc * MAX_CERT_DER) in cr
    let mut der_lens = alloc<usize>(nc) in cr
    let mut all_meta = alloc<i64>(nc * CERT_META_LEN) in cr
    let mut leaf_san = alloc<usize>(MAX_SAN_PER_CERT * SAN_STRIDE) in cr
    let mut eku_tmp = alloc<u8>(MAX_EKU_PER_CERT) in cr
    let mut san_tmp = alloc<usize>(MAX_SAN_PER_CERT * SAN_STRIDE) in cr

    for i in 0usize..nc {
      let mut der_i = alloc<u8>(MAX_CERT_DER) in cr
      let dl: i32 = b64_decode_strict(raw, bs[i], be[i], lut, der_i, MAX_CERT_DER)
      if dl < 0i32 {
        stderr_str("phase_x509 chain: cert #"); stderr_str(err_name(dl)); stderr_str("\n")
        return 1i32
      }
      let dlu: usize = dl as usize
      let mut meta_i = alloc<i64>(CERT_META_LEN) in cr
      let prc: i32 = parse_x509_cert(der_i, dlu, meta_i, eku_tmp, san_tmp)
      if prc != X509_OK {
        stderr_str("phase_x509 chain: parse error "); stderr_str(err_name(prc)); stderr_str("\n")
        return 1i32
      }
      let base: usize = i * MAX_CERT_DER
      for k in 0usize..dlu { all_der[base + k] = der_i[k] }
      der_lens[i] = dlu
      for k in 0usize..CERT_META_LEN { all_meta[i * CERT_META_LEN + k] = meta_i[k] }
      if i == 0usize {
        for k in 0usize..(MAX_SAN_PER_CERT * SAN_STRIDE) { leaf_san[k] = san_tmp[k] }
      }
    }

    let crc: i32 = validate_chain_core(all_der, der_lens, all_meta, leaf_san, nc, at_epoch, has_host, host, hlen)
    if crc != 0i32 {
      if crc == -1i32 { stderr_str("phase_x509 chain: FAIL invalid validity window (notBefore > notAfter)\n") }
      else if crc == -2i32 { stderr_str("phase_x509 chain: FAIL certificate not yet valid\n") }
      else if crc == -3i32 { stderr_str("phase_x509 chain: FAIL certificate expired\n") }
      else if crc == -4i32 { stderr_str("phase_x509 chain: FAIL issuer/subject DN mismatch in chain\n") }
      else if crc == -5i32 { stderr_str("phase_x509 chain: FAIL issuer certificate does not have BasicConstraints isCA=true\n") }
      else if crc == -6i32 { stderr_str("phase_x509 chain: FAIL issuer KeyUsage lacks keyCertSign\n") }
      else if crc == -7i32 { stderr_str("phase_x509 chain: FAIL BasicConstraints pathLenConstraint exceeded\n") }
      else if crc == -8i32 { stderr_str("phase_x509 chain: FAIL AKI does not match issuer SKI\n") }
      else { stderr_str("phase_x509 chain: FAIL leaf SAN does not match --host\n") }
      return 1i32
    }

    // Check whether top cert is self-issued
    let top_off: usize = (nc - 1usize) * MAX_CERT_DER
    let tm: usize = (nc - 1usize) * CERT_META_LEN
    let self_issued: bool = bytes_eq_same(
      all_der, top_off + (all_meta[tm + M_ISS_S] as usize), top_off + (all_meta[tm + M_ISS_E] as usize),
      top_off + (all_meta[tm + M_SUB_S] as usize), top_off + (all_meta[tm + M_SUB_E] as usize)
    )

    stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;34;211;238m")
    stdout_str("CHAIN_OK"); stdout_esc(color, "[0m")
    stdout_str(" depth="); stdout_u64(nc as u64)
    stdout_str(" self_issued_top="); stdout_str(if self_issued { "true" } else { "false" })
    if has_host { stdout_str(" host_match=true") }
    stdout_str(" (structural+validity+constraints only; no cryptographic signature verification)\n")
    return 0i32
  }
}

// ============================================================================
// 9. Synthetic DER Builder & Comprehensive Adversarial Self-Test Suite
// ============================================================================

fn der_wrap(tag: u8, body: &[u8], blen: usize, dst: &mut [u8]) -> usize {
  let mut off: usize = 0usize
  dst[off] = tag; off = off + 1usize
  if blen < 128usize {
    dst[off] = blen as u8; off = off + 1usize
  } else if blen < 256usize {
    dst[off] = 129u8; dst[off + 1usize] = blen as u8; off = off + 2usize
  } else {
    dst[off] = 130u8; dst[off + 1usize] = (blen >> 8usize) as u8; dst[off + 2usize] = (blen & 255usize) as u8
    off = off + 3usize
  }
  for i in 0usize..blen { dst[off + i] = body[i] }
  off + blen
}

fn copy_into(dst: &mut [u8], off: usize, src: &[u8], slen: usize) -> usize {
  for i in 0usize..slen { dst[off + i] = src[i] }
  off + slen
}

fn str_into(dst: &mut [u8], off: usize, s: str) -> usize {
  let n: usize = s.len()
  for i in 0usize..n { dst[off + i] = str_byte(s, i) }
  off + n
}

fn build_synthetic_ed25519_cert(
  cn: str,
  issuer_cn: str,
  is_ca: bool,
  path_len: i64,
  nb_utc: str,
  na_gen: str,
  add_san: bool,
  out_der: &mut [u8]
) -> usize {
  region br {
    let mut b0 = alloc<u8>(4096usize) in br
    let mut b1 = alloc<u8>(4096usize) in br
    let mut b2 = alloc<u8>(4096usize) in br
    let mut tbs = alloc<u8>(4096usize) in br
    let mut tp: usize = 0usize

    // version [0] EXPLICIT INTEGER 2 (v3)
    let mut v_int = alloc<u8>(3usize) in br
    v_int[0usize] = 2u8; v_int[1usize] = 1u8; v_int[2usize] = 2u8
    let vl: usize = der_wrap(160u8, v_int, 3usize, b0)
    tp = copy_into(tbs, tp, b0, vl)

    // serialNumber INTEGER 0x010203
    let mut ser = alloc<u8>(5usize) in br
    ser[0usize] = 2u8; ser[1usize] = 3u8; ser[2usize] = 1u8; ser[3usize] = 2u8; ser[4usize] = 3u8
    tp = copy_into(tbs, tp, ser, 5usize)

    // Ed25519 AlgorithmIdentifier: 30 05 06 03 2b 65 70
    let mut ed_alg = alloc<u8>(7usize) in br
    ed_alg[0usize] = 48u8; ed_alg[1usize] = 5u8; ed_alg[2usize] = 6u8; ed_alg[3usize] = 3u8
    ed_alg[4usize] = 43u8; ed_alg[5usize] = 101u8; ed_alg[6usize] = 112u8
    tp = copy_into(tbs, tp, ed_alg, 7usize)

    // issuer Name: SEQUENCE { SET { SEQUENCE { OID(CN), UTF8String(issuer_cn) } } }
    let mut oid_cn = alloc<u8>(5usize) in br
    oid_cn[0usize] = 6u8; oid_cn[1usize] = 3u8; oid_cn[2usize] = 85u8; oid_cn[3usize] = 4u8; oid_cn[4usize] = 3u8
    let icn_len: usize = str_into(b0, 0usize, issuer_cn)
    let mut p0: usize = copy_into(b1, 0usize, oid_cn, 5usize)
    let vlen_i: usize = der_wrap(12u8, b0, icn_len, b2)
    p0 = copy_into(b1, p0, b2, vlen_i)
    let ava_i: usize = der_wrap(48u8, b1, p0, b0)
    let set_i: usize = der_wrap(49u8, b0, ava_i, b1)
    let iss_l: usize = der_wrap(48u8, b1, set_i, b0)
    tp = copy_into(tbs, tp, b0, iss_l)

    // validity SEQUENCE { UTCTime(nb_utc), GeneralizedTime(na_gen) }
    let nbl: usize = str_into(b0, 0usize, nb_utc)
    let nb_t: usize = der_wrap(23u8, b0, nbl, b1)
    let nal: usize = str_into(b0, 0usize, na_gen)
    let na_t: usize = der_wrap(24u8, b0, nal, b2)
    let mut vp: usize = copy_into(b0, 0usize, b1, nb_t)
    vp = copy_into(b0, vp, b2, na_t)
    let val_l: usize = der_wrap(48u8, b0, vp, b1)
    tp = copy_into(tbs, tp, b1, val_l)

    // subject Name
    let scn_len: usize = str_into(b0, 0usize, cn)
    let mut ps0: usize = copy_into(b1, 0usize, oid_cn, 5usize)
    let vlen_s: usize = der_wrap(12u8, b0, scn_len, b2)
    ps0 = copy_into(b1, ps0, b2, vlen_s)
    let ava_s: usize = der_wrap(48u8, b1, ps0, b0)
    let set_s: usize = der_wrap(49u8, b0, ava_s, b1)
    let sub_l: usize = der_wrap(48u8, b1, set_s, b0)
    tp = copy_into(tbs, tp, b0, sub_l)

    // SPKI: SEQUENCE { Ed25519 AlgId, BIT STRING (00 + 32 bytes) }
    let mut pk = alloc<u8>(33usize) in br
    pk[0usize] = 0u8
    for i in 0usize..32usize { pk[1usize + i] = (17usize + i) as u8 }
    let pkb_l: usize = der_wrap(3u8, pk, 33usize, b0)
    let mut sp: usize = copy_into(b1, 0usize, ed_alg, 7usize)
    sp = copy_into(b1, sp, b0, pkb_l)
    let spki_l: usize = der_wrap(48u8, b1, sp, b0)
    tp = copy_into(tbs, tp, b0, spki_l)

    // Extensions [3] EXPLICIT SEQUENCE OF Extension
    let mut exts = alloc<u8>(2048usize) in br
    let mut ep: usize = 0usize

    // 1. BasicConstraints (2.5.29.19)
    let mut bc_body = alloc<u8>(16usize) in br
    let mut bcp: usize = 0usize
    if is_ca {
      bc_body[bcp] = 1u8; bc_body[bcp + 1usize] = 1u8; bc_body[bcp + 2usize] = 255u8
      bcp = bcp + 3usize
      if path_len >= 0i64 {
        bc_body[bcp] = 2u8; bc_body[bcp + 1usize] = 1u8; bc_body[bcp + 2usize] = path_len as u8
        bcp = bcp + 3usize
      }
    }
    let bc_seq: usize = der_wrap(48u8, bc_body, bcp, b0)
    let bc_oct: usize = der_wrap(4u8, b0, bc_seq, b1)
    let mut ex_p: usize = 0usize
    b2[0usize] = 6u8; b2[1usize] = 3u8; b2[2usize] = 85u8; b2[3usize] = 29u8; b2[4usize] = 19u8
    ex_p = 5usize
    b2[ex_p] = 1u8; b2[ex_p + 1usize] = 1u8; b2[ex_p + 2usize] = 255u8; ex_p = ex_p + 3usize // critical=TRUE
    ex_p = copy_into(b2, ex_p, b1, bc_oct)
    let bc_ext: usize = der_wrap(48u8, b2, ex_p, b0)
    ep = copy_into(exts, ep, b0, bc_ext)

    // 2. KeyUsage (2.5.29.15)
    let mut ku_bs = alloc<u8>(2usize) in br
    if is_ca { ku_bs[0usize] = 1u8; ku_bs[1usize] = 6u8 } else { ku_bs[0usize] = 7u8; ku_bs[1usize] = 128u8 }
    let ku_t: usize = der_wrap(3u8, ku_bs, 2usize, b0)
    let ku_oct: usize = der_wrap(4u8, b0, ku_t, b1)
    b2[0usize] = 6u8; b2[1usize] = 3u8; b2[2usize] = 85u8; b2[3usize] = 29u8; b2[4usize] = 15u8
    let ku_el: usize = copy_into(b2, 5usize, b1, ku_oct)
    let ku_ext: usize = der_wrap(48u8, b2, ku_el, b0)
    ep = copy_into(exts, ep, b0, ku_ext)

    // 3. SAN (2.5.29.17): DNS:*.example.com, DNS:example.com, IP:192.0.2.1, IP:2001:db8::1
    if add_san {
      let mut san_b = alloc<u8>(256usize) in br
      let mut sp0: usize = 0usize
      let l1: usize = str_into(b0, 0usize, "*.example.com")
      let w1: usize = der_wrap(130u8, b0, l1, b1)
      sp0 = copy_into(san_b, sp0, b1, w1)
      let l2: usize = str_into(b0, 0usize, "example.com")
      let w2: usize = der_wrap(130u8, b0, l2, b1)
      sp0 = copy_into(san_b, sp0, b1, w2)
      b0[0usize] = 192u8; b0[1usize] = 0u8; b0[2usize] = 2u8; b0[3usize] = 1u8
      let w3: usize = der_wrap(135u8, b0, 4usize, b1)
      sp0 = copy_into(san_b, sp0, b1, w3)
      for k in 0usize..16usize { b0[k] = 0u8 }
      b0[0usize] = 32u8; b0[1usize] = 1u8; b0[2usize] = 13u8; b0[3usize] = 184u8; b0[15usize] = 1u8
      let w4: usize = der_wrap(135u8, b0, 16usize, b1)
      sp0 = copy_into(san_b, sp0, b1, w4)
      let san_seq: usize = der_wrap(48u8, san_b, sp0, b0)
      let san_oct: usize = der_wrap(4u8, b0, san_seq, b1)
      b2[0usize] = 6u8; b2[1usize] = 3u8; b2[2usize] = 85u8; b2[3usize] = 29u8; b2[4usize] = 17u8
      let san_el: usize = copy_into(b2, 5usize, b1, san_oct)
      let san_ext: usize = der_wrap(48u8, b2, san_el, b0)
      ep = copy_into(exts, ep, b0, san_ext)
    }

    let exts_seq: usize = der_wrap(48u8, exts, ep, b0)
    let exts_tag: usize = der_wrap(163u8, b0, exts_seq, b1)
    tp = copy_into(tbs, tp, b1, exts_tag)

    // Wrap TBSCertificate
    let tbs_der_l: usize = der_wrap(48u8, tbs, tp, b0)
    // Signature BIT STRING (00 + 64 bytes)
    let mut sig = alloc<u8>(65usize) in br
    sig[0usize] = 0u8
    for i in 0usize..64usize { sig[1usize + i] = (90usize + i) as u8 }
    let sig_l: usize = der_wrap(3u8, sig, 65usize, b1)

    let mut cp: usize = copy_into(b2, 0usize, b0, tbs_der_l)
    cp = copy_into(b2, cp, ed_alg, 7usize)
    cp = copy_into(b2, cp, b1, sig_l)
    return der_wrap(48u8, b2, cp, out_der)
  }
}

fn check_match_lit(pat_s: str, host_s: str) -> i32 {
  region mr {
    let pl: usize = pat_s.len()
    let hl: usize = host_s.len()
    let mut pb = alloc<u8>(pl + 1usize) in mr
    let mut hb = alloc<u8>(hl + 1usize) in mr
    for i in 0usize..pl { pb[i] = str_byte(pat_s, i) }
    for i in 0usize..hl { hb[i] = str_byte(host_s, i) }
    return match_san_dns(pb, 0usize, pl, hb, 0usize, hl)
  }
}

fn check_der_hex(hex_s: str) -> i32 {
  region dr {
    let mut buf = alloc<u8>(1024usize) in dr
    let mut stats = alloc<usize>(2usize) in dr
    let n: i64 = decode_hex_lit(hex_s, buf, 1024usize)
    if n < 0i64 { return ERR_EOF }
    return der_validate_exact(buf, n as usize, stats)
  }
}

fn check_time_lit(tag: usize, ts: str, out3: &mut [i64]) -> i32 {
  region tr {
    let n: usize = ts.len()
    let mut b = alloc<u8>(n + 1usize) in tr
    for i in 0usize..n { b[i] = str_byte(ts, i) }
    return parse_x509_time(b, tag, 0usize, n, out3)
  }
}

fn run_selftest(color: bool) -> i32 {
  region sr {
    let mut pass: u64 = 0u64
    let mut fail: u64 = 0u64

    // --- A. Strict ASN.1 DER Torture Suite ---
    // 1. Valid minimal DER SEQUENCE { INTEGER 1, BOOLEAN TRUE }
    if check_der_hex("30060201010101ff") == X509_OK { pass = pass + 1u64 } else { fail = fail + 1u64; stderr_str("FAIL: valid DER seq\n") }
    // 2. Non-canonical long-form length (0x81 0x05)
    if check_der_hex("0481050102030405") == ERR_NON_CANONICAL_LEN { pass = pass + 1u64 } else { fail = fail + 1u64; stderr_str("FAIL: non-canonical 81 05\n") }
    // 3. Leading zero in long-form length (0x82 0x00 0x80 ...)
    let mut lz = alloc<u8>(135usize) in sr
    lz[0usize] = 4u8; lz[1usize] = 130u8; lz[2usize] = 0u8; lz[3usize] = 128u8
    let mut st = alloc<usize>(2usize) in sr
    if der_validate_exact(lz, 132usize, st) == ERR_NON_CANONICAL_LEN { pass = pass + 1u64 } else { fail = fail + 1u64; stderr_str("FAIL: leading-zero long len\n") }
    // 4. Indefinite BER length (0x80 ... 0x00 0x00)
    if check_der_hex("30800201010000") == ERR_INDEFINITE_LEN { pass = pass + 1u64 } else { fail = fail + 1u64; stderr_str("FAIL: indefinite BER len\n") }
    // 5. Non-minimal padded positive INTEGER (0x00 0x01)
    if check_der_hex("02020001") == ERR_NON_MINIMAL_INT { pass = pass + 1u64 } else { fail = fail + 1u64; stderr_str("FAIL: padded int 00 01\n") }
    // 6. Non-minimal padded negative INTEGER (0xFF 0x80)
    if check_der_hex("0202ff80") == ERR_NON_MINIMAL_INT { pass = pass + 1u64 } else { fail = fail + 1u64; stderr_str("FAIL: padded neg int ff 80\n") }
    // 7. Empty INTEGER (0x02 0x00)
    if check_der_hex("0200") == ERR_NON_MINIMAL_INT { pass = pass + 1u64 } else { fail = fail + 1u64; stderr_str("FAIL: empty int\n") }
    // 8. Valid minimal high-bit positive INTEGER (0x00 0x80) & negative (0xFF 0x7F)
    if check_der_hex("02020080") == X509_OK && check_der_hex("0202ff7f") == X509_OK { pass = pass + 1u64 } else { fail = fail + 1u64; stderr_str("FAIL: valid minimal ints\n") }
    // 9. Non-canonical BOOLEAN (0x01)
    if check_der_hex("010101") == ERR_NON_CANONICAL_BOOL { pass = pass + 1u64 } else { fail = fail + 1u64; stderr_str("FAIL: non-canonical bool 01\n") }
    // 10. Truncated TLV
    if check_der_hex("30050201") == ERR_TRUNCATED { pass = pass + 1u64 } else { fail = fail + 1u64; stderr_str("FAIL: truncated TLV\n") }
    // 11. Trailing garbage
    if check_der_hex("02010100") == ERR_TRAILING_GARBAGE { pass = pass + 1u64 } else { fail = fail + 1u64; stderr_str("FAIL: trailing garbage\n") }
    // 12. Depth > 32 nesting bomb (34 nested SEQUENCEs)
    let mut bomb = alloc<u8>(128usize) in sr
    let d_bomb: usize = 34usize
    for i in 0usize..d_bomb {
      bomb[i * 2usize] = 48u8
      bomb[i * 2usize + 1usize] = ((d_bomb - 1usize - i) * 2usize) as u8
    }
    if der_validate_exact(bomb, d_bomb * 2usize, st) == ERR_DEPTH_LIMIT { pass = pass + 1u64 } else { fail = fail + 1u64; stderr_str("FAIL: depth bomb >32\n") }
    // 13. Depth 32 exact boundary accepted
    let d_ok: usize = 32usize
    for i in 0usize..d_ok {
      bomb[i * 2usize] = 48u8
      bomb[i * 2usize + 1usize] = ((d_ok - 1usize - i) * 2usize) as u8
    }
    if der_validate_exact(bomb, d_ok * 2usize, st) == X509_OK { pass = pass + 1u64 } else { fail = fail + 1u64; stderr_str("FAIL: depth 32 boundary\n") }
    // 14. BIT STRING non-zero unused trailing bits rejected
    if check_der_hex("030203ff") == ERR_BAD_BITSTRING { pass = pass + 1u64 } else { fail = fail + 1u64; stderr_str("FAIL: bad bitstring unused\n") }
    // 15. Non-minimal OID subidentifier (0x80) rejected
    if check_der_hex("06032a8001") == ERR_BAD_OID { pass = pass + 1u64 } else { fail = fail + 1u64; stderr_str("FAIL: non-minimal OID\n") }

    // --- B. Strict PEM Armor Torture Suite (zero silent drops) ---
    let mut lut = alloc<u8>(256usize) in sr
    b64_init_lut(lut)
    let mut bs = alloc<usize>(8usize) in sr
    let mut be = alloc<usize>(8usize) in sr
    let mut pbuf = alloc<u8>(256usize) in sr

    // 16. Unclosed BEGIN CERTIFICATE
    let pl1: usize = str_into(pbuf, 0usize, "-----BEGIN CERTIFICATE-----\nAAAA\n")
    if pem_scan_certs(pbuf, pl1, bs, be, 8usize) == ERR_PEM_UNCLOSED { pass = pass + 1u64 } else { fail = fail + 1u64; stderr_str("FAIL: PEM unclosed\n") }
    // 17. Unexpected label (BEGIN PRIVATE KEY) must fail closed, never silently skip
    let pl2: usize = str_into(pbuf, 0usize, "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n")
    if pem_scan_certs(pbuf, pl2, bs, be, 8usize) == ERR_PEM_UNEXPECTED_LABEL { pass = pass + 1u64 } else { fail = fail + 1u64; stderr_str("FAIL: PEM unexpected label\n") }
    // 18. Mismatched END label
    let pl3: usize = str_into(pbuf, 0usize, "-----BEGIN CERTIFICATE-----\nAAAA\n-----END PRIVATE KEY-----\n")
    if pem_scan_certs(pbuf, pl3, bs, be, 8usize) == ERR_PEM_LABEL_MISMATCH { pass = pass + 1u64 } else { fail = fail + 1u64; stderr_str("FAIL: PEM mismatch end\n") }
    // 19. Orphan END marker
    let pl4: usize = str_into(pbuf, 0usize, "-----END CERTIFICATE-----\n")
    if pem_scan_certs(pbuf, pl4, bs, be, 8usize) == ERR_PEM_ORPHAN_END { pass = pass + 1u64 } else { fail = fail + 1u64; stderr_str("FAIL: PEM orphan end\n") }
    // 20. Invalid Base64 non-zero trailing pad bits ("AB==" has low 4 bits of B=1 != 0)
    let pl5: usize = str_into(pbuf, 0usize, "AB==")
    let mut b64o = alloc<u8>(16usize) in sr
    if b64_decode_strict(pbuf, 0usize, pl5, lut, b64o, 16usize) == ERR_PEM_BAD_BASE64 { pass = pass + 1u64 } else { fail = fail + 1u64; stderr_str("FAIL: non-canonical b64 pad\n") }

    // --- C. RFC 5280 Time & Pivot Suite ---
    let mut t3 = alloc<i64>(3usize) in sr
    // 21. UTCTime pivot 49 -> 2049, 50 -> 1950
    let r_49: i32 = check_time_lit(23usize, "491231235959Z", t3)
    let ymd_49: i64 = t3[1usize]
    let r_50: i32 = check_time_lit(23usize, "500101000000Z", t3)
    let ymd_50: i64 = t3[1usize]
    if r_49 == X509_OK && ymd_49 == 20491231i64 && r_50 == X509_OK && ymd_50 == 19500101i64 {
      pass = pass + 1u64
    } else { fail = fail + 1u64; stderr_str("FAIL: UTCTime RFC 5280 pivot\n") }
    // 22. GeneralizedTime 2050 + leap year Feb 29 accepted, non-leap Feb 29 rejected
    let r_gt: i32 = check_time_lit(24usize, "20500101000000Z", t3)
    let r_lp: i32 = check_time_lit(23usize, "240229120000Z", t3)
    let r_nl: i32 = check_time_lit(23usize, "230229120000Z", t3)
    if r_gt == X509_OK && r_lp == X509_OK && r_nl == ERR_X509_BAD_TIME {
      pass = pass + 1u64
    } else { fail = fail + 1u64; stderr_str("FAIL: GeneralizedTime / leap year\n") }
    // 23. Invalid UTCTime month 13, month 00, day 32, Apr 31, missing Z
    let bm1: i32 = check_time_lit(23usize, "251301000000Z", t3)
    let bm2: i32 = check_time_lit(23usize, "250001000000Z", t3)
    let bd1: i32 = check_time_lit(23usize, "250132000000Z", t3)
    let bd2: i32 = check_time_lit(23usize, "250431000000Z", t3)
    let bz1: i32 = check_time_lit(23usize, "250101000000X", t3)
    if bm1 == ERR_X509_BAD_TIME && bm2 == ERR_X509_BAD_TIME && bd1 == ERR_X509_BAD_TIME &&
       bd2 == ERR_X509_BAD_TIME && bz1 == ERR_X509_BAD_TIME {
      pass = pass + 1u64
    } else { fail = fail + 1u64; stderr_str("FAIL: invalid UTCTime dates\n") }

    // --- D. RFC 6125 Wildcard & Hostname SAN Suite ---
    // 24. *.example.com matches api.example.com (case-insensitive)
    if check_match_lit("*.example.com", "API.example.com") == 1i32 { pass = pass + 1u64 } else { fail = fail + 1u64; stderr_str("FAIL: wildcard valid match\n") }
    // 25. *.example.com does NOT match apex example.com or multi-label a.b.example.com
    if check_match_lit("*.example.com", "example.com") == 0i32 &&
       check_match_lit("*.example.com", "a.b.example.com") == 0i32 { pass = pass + 1u64 } else { fail = fail + 1u64; stderr_str("FAIL: wildcard label depth\n") }
    // 26. *.com rejected as illegal wildcard (-1)
    if check_match_lit("*.com", "foo.com") == -1i32 { pass = pass + 1u64 } else { fail = fail + 1u64; stderr_str("FAIL: *.com reject\n") }
    // 27. a.*.example.com rejected as illegal wildcard (-1)
    if check_match_lit("a.*.example.com", "a.b.example.com") == -1i32 { pass = pass + 1u64 } else { fail = fail + 1u64; stderr_str("FAIL: a.*.example.com reject\n") }
    // 28. Partial wildcard f*.example.com & double wildcard *.*.example.com rejected (-1)
    if check_match_lit("f*.example.com", "foo.example.com") == -1i32 &&
       check_match_lit("*.*.example.com", "a.b.example.com") == -1i32 { pass = pass + 1u64 } else { fail = fail + 1u64; stderr_str("FAIL: partial/double wildcard reject\n") }

    // --- E. Synthetic Full X.509 v3 Ed25519 Cert + SAN IPv4/IPv6 + Truncation ---
    let mut cert_der = alloc<u8>(4096usize) in sr
    let clen: usize = build_synthetic_ed25519_cert(
      "leaf.example.com", "Test Root CA", false, -1i64,
      "250101000000Z", "20500101000000Z", true, cert_der
    )
    let mut meta = alloc<i64>(CERT_META_LEN) in sr
    let mut eku = alloc<u8>(MAX_EKU_PER_CERT) in sr
    let mut san = alloc<usize>(MAX_SAN_PER_CERT * SAN_STRIDE) in sr
    // 29. Full Ed25519 X.509 v3 parse succeeds with exact fields
    let prc: i32 = parse_x509_cert(cert_der, clen, meta, eku, san)
    if prc == X509_OK && meta[M_VERSION] == 3i64 && meta[M_KEY_TYPE] == KT_ED25519 &&
       meta[M_IS_CA] == 0i64 && meta[M_SAN_CNT] == 4i64 &&
       meta[M_NB_YMD] == 20250101i64 && meta[M_NA_YMD] == 20500101i64 {
      pass = pass + 1u64
    } else { fail = fail + 1u64; stderr_str("FAIL: synthetic Ed25519 cert parse\n") }
    // 30. IPv4 & canonicalized IPv6 SAN matching on parsed cert
    let mut hbuf = alloc<u8>(128usize) in sr
    let hl1: usize = str_into(hbuf, 0usize, "192.0.2.1")
    let m_v4: i32 = match_cert_sans(cert_der, san, 4usize, hbuf, hl1)
    let hl2: usize = str_into(hbuf, 0usize, "2001:0db8:0000:0000:0000:0000:0000:0001")
    let m_v6: i32 = match_cert_sans(cert_der, san, 4usize, hbuf, hl2)
    let hl3: usize = str_into(hbuf, 0usize, "192.0.2.2")
    let m_no: i32 = match_cert_sans(cert_der, san, 4usize, hbuf, hl3)
    if m_v4 >= 0i32 && m_v6 >= 0i32 && m_no < 0i32 { pass = pass + 1u64 } else { fail = fail + 1u64; stderr_str("FAIL: IPv4/IPv6 SAN match\n") }
    // 31. Truncated X.509 certificate rejected
    let trc: i32 = parse_x509_cert(cert_der, clen - 10usize, meta, eku, san)
    if trc == ERR_TRUNCATED { pass = pass + 1u64 } else { fail = fail + 1u64; stderr_str("FAIL: truncated cert reject\n") }
    // 32. Trailing garbage appended to valid cert rejected
    cert_der[clen] = 0u8
    let grc: i32 = parse_x509_cert(cert_der, clen + 1usize, meta, eku, san)
    if grc == ERR_TRAILING_GARBAGE { pass = pass + 1u64 } else { fail = fail + 1u64; stderr_str("FAIL: cert trailing garbage\n") }
    // 33. Explicit v1 version [0] INTEGER 0 rejected per DER DEFAULT rule
    let mut bad_v1 = alloc<u8>(4096usize) in sr
    for k in 0usize..clen { bad_v1[k] = cert_der[k] }
    // Locate [0] 03 02 01 02 near start of cert and flip 02 -> 00
    let mut flipped_v: bool = false
    for k in 0usize..24usize {
      if bad_v1[k] == 160u8 && bad_v1[k + 1usize] == 3u8 && bad_v1[k + 2usize] == 2u8 &&
         bad_v1[k + 3usize] == 1u8 && bad_v1[k + 4usize] == 2u8 {
        bad_v1[k + 4usize] = 0u8
        flipped_v = true
        break
      }
    }
    if flipped_v && parse_x509_cert(bad_v1, clen, meta, eku, san) == ERR_X509_VERSION {
      pass = pass + 1u64
    } else { fail = fail + 1u64; stderr_str("FAIL: explicit v1 reject\n") }
    // 34. Inner vs outer signatureAlgorithm OID mismatch rejected
    let mut bad_sa = alloc<u8>(4096usize) in sr
    for k in 0usize..clen { bad_sa[k] = cert_der[k] }
    // Flip last occurrence of Ed25519 OID 2b 65 70 -> 2b 65 71 (Ed448) in outer signatureAlgorithm
    let mut flipped_sa: bool = false
    let mut k_sa: usize = clen - 4usize
    while k_sa > 10usize {
      if bad_sa[k_sa] == 43u8 && bad_sa[k_sa + 1usize] == 101u8 && bad_sa[k_sa + 2usize] == 112u8 {
        bad_sa[k_sa + 2usize] = 113u8
        flipped_sa = true
        break
      }
      k_sa = k_sa - 1usize
    }
    if flipped_sa && parse_x509_cert(bad_sa, clen, meta, eku, san) == ERR_X509_SIGALG_MISMATCH {
      pass = pass + 1u64
    } else { fail = fail + 1u64; stderr_str("FAIL: sigAlg mismatch reject\n") }
    // 35. Explicit critical=FALSE (0x00) in extension rejected per DER DEFAULT rule
    let mut bad_crit = alloc<u8>(4096usize) in sr
    for k in 0usize..clen { bad_crit[k] = cert_der[k] }
    // Find BasicConstraints OID 55 1d 13 followed by 01 01 ff and flip ff -> 00
    let mut flipped_cr: bool = false
    for k in 0usize..(clen - 6usize) {
      if bad_crit[k] == 85u8 && bad_crit[k + 1usize] == 29u8 && bad_crit[k + 2usize] == 19u8 &&
         bad_crit[k + 3usize] == 1u8 && bad_crit[k + 4usize] == 1u8 && bad_crit[k + 5usize] == 255u8 {
        bad_crit[k + 5usize] = 0u8
        flipped_cr = true
        break
      }
    }
    if flipped_cr && parse_x509_cert(bad_crit, clen, meta, eku, san) == ERR_X509_BAD_EXT {
      pass = pass + 1u64
    } else { fail = fail + 1u64; stderr_str("FAIL: explicit critical=FALSE reject\n") }
    // 36. CA cert with BasicConstraints isCA=true & pathLen=2 parsed accurately
    let ca_len: usize = build_synthetic_ed25519_cert(
      "Test Root CA", "Test Root CA", true, 2i64,
      "240101000000Z", "20550101000000Z", false, cert_der
    )
    let ca_rc: i32 = parse_x509_cert(cert_der, ca_len, meta, eku, san)
    if ca_rc == X509_OK && meta[M_IS_CA] == 1i64 && meta[M_PATH_LEN] == 2i64 && (meta[M_KEY_USAGE] & 32i64) != 0i64 {
      pass = pass + 1u64
    } else { fail = fail + 1u64; stderr_str("FAIL: synthetic CA pathLen=2\n") }

    // 37 & 38. RFC 5280 4.2.1.9 / 6.1.4(m) 3-cert pathLenConstraint check:
    // Leaf -> Int CA (pathLen=0) -> Root CA (pathLen=0) MUST FAIL (-7);
    // Leaf -> Int CA (pathLen=0) -> Root CA (pathLen=1) MUST PASS (0).
    let mut ch_der = alloc<u8>(3usize * MAX_CERT_DER) in sr
    let mut ch_lens = alloc<usize>(3usize) in sr
    let mut ch_meta = alloc<i64>(3usize * CERT_META_LEN) in sr
    let mut ch_lsan = alloc<usize>(MAX_SAN_PER_CERT * SAN_STRIDE) in sr
    let mut d_tmp = alloc<u8>(4096usize) in sr
    let mut m_tmp = alloc<i64>(CERT_META_LEN) in sr
    let mut s_tmp = alloc<usize>(MAX_SAN_PER_CERT * SAN_STRIDE) in sr
    let check_t: i64 = days_from_civil(2027i64, 1i64, 15i64) * 86400i64

    // cert[0] = Leaf issued by Test Int CA
    let l0: usize = build_synthetic_ed25519_cert("leaf.example.com", "Test Int CA", false, -1i64, "250101000000Z", "20400101000000Z", true, d_tmp)
    let _r0: i32 = parse_x509_cert(d_tmp, l0, m_tmp, eku, ch_lsan)
    for k in 0usize..l0 { ch_der[k] = d_tmp[k] }
    ch_lens[0usize] = l0
    for k in 0usize..CERT_META_LEN { ch_meta[k] = m_tmp[k] }

    // cert[1] = Int CA (pathLen=0) issued by Test Root CA
    let l1: usize = build_synthetic_ed25519_cert("Test Int CA", "Test Root CA", true, 0i64, "250101000000Z", "20400101000000Z", false, d_tmp)
    let _r1: i32 = parse_x509_cert(d_tmp, l1, m_tmp, eku, s_tmp)
    for k in 0usize..l1 { ch_der[MAX_CERT_DER + k] = d_tmp[k] }
    ch_lens[1usize] = l1
    for k in 0usize..CERT_META_LEN { ch_meta[CERT_META_LEN + k] = m_tmp[k] }

    // cert[2] = Root CA (pathLen=0) -> violates RFC 5280 when issuing Int CA!
    let l2_bad: usize = build_synthetic_ed25519_cert("Test Root CA", "Test Root CA", true, 0i64, "250101000000Z", "20400101000000Z", false, d_tmp)
    let _r2b: i32 = parse_x509_cert(d_tmp, l2_bad, m_tmp, eku, s_tmp)
    for k in 0usize..l2_bad { ch_der[2usize * MAX_CERT_DER + k] = d_tmp[k] }
    ch_lens[2usize] = l2_bad
    for k in 0usize..CERT_META_LEN { ch_meta[2usize * CERT_META_LEN + k] = m_tmp[k] }

    let mut empty_h = alloc<u8>(4usize) in sr
    let pl0_rc: i32 = validate_chain_core(ch_der, ch_lens, ch_meta, ch_lsan, 3usize, check_t, false, empty_h, 0usize)
    if pl0_rc == -7i32 { pass = pass + 1u64 } else { fail = fail + 1u64; stderr_str("FAIL: 3-cert pathLen=0 reject\n") }

    // cert[2] = Root CA (pathLen=1) -> valid 3-cert chain!
    let l2_ok: usize = build_synthetic_ed25519_cert("Test Root CA", "Test Root CA", true, 1i64, "250101000000Z", "20400101000000Z", false, d_tmp)
    let _r2o: i32 = parse_x509_cert(d_tmp, l2_ok, m_tmp, eku, s_tmp)
    for k in 0usize..l2_ok { ch_der[2usize * MAX_CERT_DER + k] = d_tmp[k] }
    ch_lens[2usize] = l2_ok
    for k in 0usize..CERT_META_LEN { ch_meta[2usize * CERT_META_LEN + k] = m_tmp[k] }

    let pl1_rc: i32 = validate_chain_core(ch_der, ch_lens, ch_meta, ch_lsan, 3usize, check_t, false, empty_h, 0usize)
    if pl1_rc == 0i32 { pass = pass + 1u64 } else { fail = fail + 1u64; stderr_str("FAIL: 3-cert pathLen=1 accept\n") }

    stdout_esc(color, "[1m")
    if fail == 0u64 { stdout_esc(color, "[38;2;34;211;238m") } else { stdout_esc(color, "[38;2;248;113;113m") }
    stdout_str("SELFTEST ")
    stdout_u64(pass); stdout_str("/"); stdout_u64(pass + fail)
    stdout_str(if fail == 0u64 { " PASS" } else { " FAIL" })
    stdout_esc(color, "[0m"); stdout_str("\n")
    return if fail == 0u64 { 0i32 } else { 1i32 }
  }
}

// ============================================================================
// 10. Matched-Core Deterministic Benchmark Suite (1c & 15c `par for`)
// ============================================================================

fn find_nl_swar(src: &[u8], pos: usize, slen: usize) -> usize {
  let mut nl: usize = pos
  while nl + 8usize <= slen {
    let w0: u32 = load_le32(src, nl)
    let x0: u32 = w0 ^ 168430090u32
    let m0: u32 = wrapping_sub(x0, 16843009u32) & (x0 ^ 4294967295u32) & 2155905152u32
    if m0 != 0u32 {
      return nl + ((ctz32(m0) >> 3u32) as usize)
    }
    let w1: u32 = load_le32(src, nl + 4usize)
    let x1: u32 = w1 ^ 168430090u32
    let m1: u32 = wrapping_sub(x1, 16843009u32) & (x1 ^ 4294967295u32) & 2155905152u32
    if m1 != 0u32 {
      return nl + 4usize + ((ctz32(m1) >> 3u32) as usize)
    }
    nl = nl + 8usize
  }
  while nl < slen && src[nl] != 10u8 {
    nl = nl + 1usize
  }
  nl
}

fn bench_parse_bundle_once(
  raw: &[u8],
  rlen: usize,
  lut: &[u8],
  lut32: &[u32],
  der: &mut [u8],
  meta: &mut [i64],
  eku: &mut [u8],
  san: &mut [usize],
  stats: &mut [usize],
  ws_u: &mut [usize],
  t3: &mut [i64],
  out_res: &mut [u64]
) -> i32 {
  if rlen > raw.len() || lut.len() < 256usize || lut32.len() < 1024usize || der.len() < MAX_CERT_DER {
    return ERR_CAPACITY
  }
  let mut pos: usize = 0usize
  let mut count: usize = 0usize
  let mut ph: u64 = fnv_init()

  while pos < rlen {
    let ls: usize = pos
    let nl: usize = find_nl_swar(raw, pos, rlen)
    let next_pos: usize = if nl < rlen { nl + 1usize } else { rlen }
    let mut le: usize = nl
    while le > ls && (raw[le - 1usize] == 13u8 || raw[le - 1usize] == 32u8 || raw[le - 1usize] == 9u8) {
      le = le - 1usize
    }
    if le > ls && raw[ls] == 45u8 {
      if is_begin_pfx(raw, ls, le) {
        if !line_ends_with_5dashes(raw, ls, le) { return ERR_PEM_MALFORMED_HDR }
        if le - ls != 27usize || !is_cert_word(raw, ls + 11usize) {
          return ERR_PEM_UNEXPECTED_LABEL
        }
        let blk_start: usize = next_pos
        let mut p: usize = blk_start
        let mut out_n: usize = 0usize
        let mut pad_seen: bool = false
        let mut q0: u8 = 0u8
        let mut q1: u8 = 0u8
        let mut q2: u8 = 0u8
        let mut qcnt: usize = 0usize
        let mut at_bol: bool = true
        let mut closed: bool = false

        while p < rlen {
          if at_bol && raw[p] == 45u8 {
            let enl: usize = find_nl_swar(raw, p, rlen)
            let enext: usize = if enl < rlen { enl + 1usize } else { rlen }
            let mut ele: usize = enl
            while ele > p && (raw[ele - 1usize] == 13u8 || raw[ele - 1usize] == 32u8 || raw[ele - 1usize] == 9u8) {
              ele = ele - 1usize
            }
            if is_begin_pfx(raw, p, ele) { return ERR_PEM_NESTED_BEGIN }
            if is_end_pfx(raw, p, ele) {
              if !line_ends_with_5dashes(raw, p, ele) { return ERR_PEM_MALFORMED_HDR }
              if ele - p != 25usize || !is_cert_word(raw, p + 9usize) {
                return ERR_PEM_LABEL_MISMATCH
              }
              if p <= blk_start { return ERR_PEM_EMPTY_BLOCK }
              if qcnt != 0usize { return ERR_PEM_BAD_BASE64 }
              if out_n == 0usize { return ERR_PEM_EMPTY_BLOCK }
              if count >= MAX_BUNDLE_CERTS { return ERR_CAPACITY }
              let prc: i32 = parse_x509_cert_ws(der, out_n, meta, eku, san, stats, ws_u, t3)
              if prc != X509_OK { return prc }
              ph = fnv_u64(ph, meta[M_DIGEST] as u64)
              count = count + 1usize
              pos = enext
              closed = true
              break
            }
            return ERR_PEM_BAD_BASE64
          }

          if qcnt == 0usize && !pad_seen {
            while p + 8usize <= rlen && out_n + 7usize <= MAX_CERT_DER {
              let w0: u32 = load_le32(raw, p)
              let w1: u32 = load_le32(raw, p + 4usize)
              let v0: u32 = lut32[(w0 & 255u32) as usize] |
                lut32[256usize + (((w0 >> 8u32) & 255u32) as usize)] |
                lut32[512usize + (((w0 >> 16u32) & 255u32) as usize)] |
                lut32[768usize + ((w0 >> 24u32) as usize)]
              let v1: u32 = lut32[(w1 & 255u32) as usize] |
                lut32[256usize + (((w1 >> 8u32) & 255u32) as usize)] |
                lut32[512usize + (((w1 >> 16u32) & 255u32) as usize)] |
                lut32[768usize + ((w1 >> 24u32) as usize)]
              if ((v0 | v1) & 2147483648u32) == 0u32 {
                store_le32(der, out_n, v0)
                store_le32(der, out_n + 3usize, v1)
                out_n = out_n + 6usize
                p = p + 8usize
                at_bol = false
              } else if (v0 & 2147483648u32) == 0u32 {
                store_le32(der, out_n, v0)
                out_n = out_n + 3usize
                p = p + 4usize
                if raw[p] == 10u8 {
                  p = p + 1usize
                  at_bol = true
                  if p < rlen && raw[p] == 45u8 { break }
                } else if raw[p] == 13u8 && p + 1usize < rlen && raw[p + 1usize] == 10u8 {
                  p = p + 2usize
                  at_bol = true
                  if p < rlen && raw[p] == 45u8 { break }
                } else {
                  at_bol = false
                  break
                }
              } else if raw[p] == 10u8 {
                p = p + 1usize
                at_bol = true
                if p < rlen && raw[p] == 45u8 { break }
              } else if raw[p] == 13u8 && p + 1usize < rlen && raw[p + 1usize] == 10u8 {
                p = p + 2usize
                at_bol = true
                if p < rlen && raw[p] == 45u8 { break }
              } else {
                at_bol = false
                break
              }
            }
            if p >= rlen { break }
            if at_bol && raw[p] == 45u8 { continue }
            if p + 4usize <= rlen && out_n + 4usize <= MAX_CERT_DER {
              let w0: u32 = load_le32(raw, p)
              let v0: u32 = lut32[(w0 & 255u32) as usize] |
                lut32[256usize + (((w0 >> 8u32) & 255u32) as usize)] |
                lut32[512usize + (((w0 >> 16u32) & 255u32) as usize)] |
                lut32[768usize + ((w0 >> 24u32) as usize)]
              if (v0 & 2147483648u32) == 0u32 {
                store_le32(der, out_n, v0)
                out_n = out_n + 3usize
                p = p + 4usize
                at_bol = false
                continue
              }
            }
          }

          let ch: u8 = raw[p]
          let v: u8 = lut[ch as usize]
          p = p + 1usize
          at_bol = ch == 10u8
          if v == 254u8 { continue }
          if v == 255u8 { return ERR_PEM_BAD_BASE64 }
          if v == 253u8 {
            if qcnt < 2usize { return ERR_PEM_BAD_BASE64 }
            if qcnt == 2usize {
              let mut found_eq: bool = false
              while p < rlen {
                let c2: u8 = raw[p]
                let v2: u8 = lut[c2 as usize]
                p = p + 1usize
                at_bol = c2 == 10u8
                if v2 == 254u8 { continue }
                if v2 == 253u8 { found_eq = true; break }
                return ERR_PEM_BAD_BASE64
              }
              if !found_eq || (q1 & 15u8) != 0u8 { return ERR_PEM_BAD_BASE64 }
              if out_n + 1usize > MAX_CERT_DER { return ERR_CAPACITY }
              der[out_n] = (q0 << 2u8) | (q1 >> 4u8)
              out_n = out_n + 1usize
              qcnt = 0usize
              pad_seen = true
            } else {
              if (q2 & 3u8) != 0u8 { return ERR_PEM_BAD_BASE64 }
              if out_n + 2usize > MAX_CERT_DER { return ERR_CAPACITY }
              der[out_n] = (q0 << 2u8) | (q1 >> 4u8)
              der[out_n + 1usize] = ((q1 & 15u8) << 4u8) | (q2 >> 2u8)
              out_n = out_n + 2usize
              qcnt = 0usize
              pad_seen = true
            }
            continue
          }
          if pad_seen { return ERR_PEM_BAD_BASE64 }
          if qcnt == 0usize {
            q0 = v; qcnt = 1usize
          } else if qcnt == 1usize {
            q1 = v; qcnt = 2usize
          } else if qcnt == 2usize {
            q2 = v; qcnt = 3usize
          } else {
            if out_n + 3usize > MAX_CERT_DER { return ERR_CAPACITY }
            der[out_n] = (q0 << 2u8) | (q1 >> 4u8)
            der[out_n + 1usize] = ((q1 & 15u8) << 4u8) | (q2 >> 2u8)
            der[out_n + 2usize] = ((q2 & 3u8) << 6u8) | v
            out_n = out_n + 3usize
            qcnt = 0usize
          }
        }
        if !closed { return ERR_PEM_UNCLOSED }
        continue
      } else if is_end_pfx(raw, ls, le) {
        return ERR_PEM_ORPHAN_END
      }
    }
    pos = next_pos
  }

  if count == 0usize { return ERR_PEM_NO_CERTS }
  out_res[0usize] = count as u64
  out_res[1usize] = ph
  X509_OK
}

fn bench_worker_range(
  s: usize,
  e: usize,
  raw: &[u8],
  rlen: usize,
  lut: &[u8],
  lut32: &[u32],
  out_res: &mut [u64]
) -> i32 {
  region wr {
    let mut der = alloc<u8>(MAX_CERT_DER) in wr
    let mut meta = alloc<i64>(CERT_META_LEN) in wr
    let mut eku = alloc<u8>(MAX_EKU_PER_CERT) in wr
    let mut san = alloc<usize>(MAX_SAN_PER_CERT * SAN_STRIDE) in wr
    let mut stats = alloc<usize>(2usize) in wr
    let mut ws_u = alloc<usize>(224usize) in wr
    let mut t3 = alloc<i64>(3usize) in wr
    let mut one = alloc<u64>(2usize) in wr

    let mut acc_cnt: u64 = 0u64
    let mut acc_sum: u64 = 0u64
    let mut acc_xor: u64 = 0u64
    let mut per_pass_cnt: u64 = 0u64

    for it in s..e {
      let rc: i32 = bench_parse_bundle_once(raw, rlen, lut, lut32, der, meta, eku, san, stats, ws_u, t3, one)
      if rc != X509_OK { return rc }
      per_pass_cnt = one[0usize]
      acc_cnt = acc_cnt + per_pass_cnt
      let ih: u64 = fnv_u64(one[1usize], it as u64)
      acc_sum = acc_sum + ih
      acc_xor = acc_xor ^ ih
    }
    out_res[0usize] = acc_cnt
    out_res[1usize] = acc_sum
    out_res[2usize] = acc_xor
    out_res[3usize] = per_pass_cnt
    return X509_OK
  }
}

fn run_bench(raw: &[u8], rlen: usize, iters: usize, jobs: usize, color: bool) -> i32 {
  if iters == 0usize {
    stderr_str("phase_x509 bench: --iters must be >= 1\n")
    return 2i32
  }
  region br {
    let mut lut = alloc<u8>(256usize) in br
    b64_init_lut(lut)
    let mut lut32 = alloc<u32>(1024usize) in br
    b64_init_lut32(lut32)
    let raw_tasks: usize = if jobs <= 1usize { 1usize } else { jobs * 8usize }
    let n_tasks: usize = if raw_tasks < iters { raw_tasks } else { iters }
    let mut chunk_cnt = alloc<u64>(n_tasks) in br
    let mut chunk_sum = alloc<u64>(n_tasks) in br
    let mut chunk_xor = alloc<u64>(n_tasks) in br
    let mut chunk_one = alloc<u64>(n_tasks) in br
    let mut chunk_err = alloc<i32>(n_tasks) in br

    let t0: u64 = now_ns()
    if jobs <= 1usize {
      let mut res = alloc<u64>(4usize) in br
      let er: i32 = bench_worker_range(0usize, iters, raw, rlen, lut, lut32, res)
      chunk_cnt[0usize] = res[0usize]
      chunk_sum[0usize] = res[1usize]
      chunk_xor[0usize] = res[2usize]
      chunk_one[0usize] = res[3usize]
      chunk_err[0usize] = er
    } else {
      #tile(120, 120)
      par for c in 0usize..n_tasks {
        let s: usize = (c * iters) / n_tasks
        let e: usize = ((c + 1usize) * iters) / n_tasks
        region cr {
          let mut res = alloc<u64>(4usize) in cr
          let er: i32 = bench_worker_range(s, e, raw, rlen, lut, lut32, res)
          chunk_cnt[c] = res[0usize]
          chunk_sum[c] = res[1usize]
          chunk_xor[c] = res[2usize]
          chunk_one[c] = res[3usize]
          chunk_err[c] = er
        }
      }
    }
    let t1: u64 = now_ns()

    let mut total_certs: u64 = 0u64
    let mut tot_sum: u64 = 0u64
    let mut tot_xor: u64 = 0u64
    let mut per_pass: u64 = 0u64
    for t in 0usize..n_tasks {
      if chunk_err[t] != X509_OK {
        stderr_str("phase_x509 bench: error "); stderr_str(err_name(chunk_err[t])); stderr_str("\n")
        return 1i32
      }
      if t == 0usize { per_pass = chunk_one[t] }
      total_certs = total_certs + chunk_cnt[t]
      tot_sum = tot_sum + chunk_sum[t]
      tot_xor = tot_xor ^ chunk_xor[t]
    }
    let total_dig: u64 = fnv_u64(fnv_u64(fnv_init(), tot_sum), tot_xor)
    let dt_ns: u64 = if t1 > t0 { t1 - t0 } else { 1u64 }
    let ms_100: u64 = (dt_ns + 5000u64) / 10000u64
    let certs_per_sec: u64 = (total_certs * 1000000000u64) / dt_ns

    stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;34;211;238m")
    stdout_str("BENCH"); stdout_esc(color, "[0m")
    stdout_str(" certs="); stdout_u64(per_pass)
    stdout_str(" iters="); stdout_u64(iters as u64)
    stdout_str(" total_certs="); stdout_u64(total_certs)
    stdout_str(" jobs="); stdout_u64(jobs as u64)
    stdout_str(" inner_ms="); stdout_fixed2(ms_100)
    stdout_str(" certs_per_sec="); stdout_u64(certs_per_sec)
    stdout_str(" digest="); stdout_hex_u64(total_dig)
    stdout_str("\n")
    return 0i32
  }
}

// ============================================================================
// 11. CLI Entry Point
// ============================================================================

fn print_help(color: bool) -> () {
  stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;56;189;248m")
  stdout_str("phase_x509"); stdout_esc(color, "[0m")
  stdout_str(" - Pure-Phase Zero-Unsafe ASN.1 DER + PEM + RFC 5280 X.509 & RFC 6125 SAN Inspector\n\n")
  stdout_str("Usage:\n")
  stdout_str("  phase_x509 inspect <file> [--der] [--index N] [--tsv] [--at YYYY-MM-DDTHH:MM:SSZ] [--no-color]\n")
  stdout_str("  phase_x509 chain <file.pem> [--at YYYY-MM-DDTHH:MM:SSZ] [--host <host|ip>] [--no-color]\n")
  stdout_str("  phase_x509 match-host <file> --host <host|ip> [--der] [--index N] [--no-color]\n")
  stdout_str("  phase_x509 match-pattern --pattern <san> --host <host> [--no-color]\n")
  stdout_str("  phase_x509 der-check [<file.der> | --hex <hex>] [--no-color]\n")
  stdout_str("  phase_x509 selftest [--no-color]\n")
  stdout_str("  phase_x509 bench [--file /etc/ssl/cert.pem] [--iters 500] [--jobs 1|15|par] [--no-color]\n")
}

fn main() -> i32 {
  region mr {
    let argc_i: i64 = cli_arg_count()
    let argc: usize = if argc_i < 0i64 { 0usize } else { argc_i as usize }
    let mut color: bool = !has_no_color_env()

    let mut tmp = alloc<u8>(65536usize) in mr
    let mut cmd = alloc<u8>(64usize) in mr
    let mut cmd_len: usize = 0usize
    let mut file_path = alloc<u8>(4096usize) in mr
    let mut file_len: usize = 0usize
    let mut host_buf = alloc<u8>(512usize) in mr
    let mut host_len: usize = 0usize
    let mut has_host: bool = false
    let mut pat_buf = alloc<u8>(512usize) in mr
    let mut pat_len: usize = 0usize
    let mut has_pat: bool = false
    let mut hex_buf = alloc<u8>(65536usize) in mr
    let mut hex_len: usize = 0usize
    let mut has_hex: bool = false
    let mut at_buf = alloc<u8>(64usize) in mr
    let mut at_len: usize = 0usize
    let mut has_at: bool = false

    let mut force_der: bool = false
    let mut want_tsv: bool = false
    let mut want_help: bool = false
    let mut filter_idx: i64 = -1i64
    let mut iters: usize = 500usize
    let mut jobs: usize = 1usize

    let mut ai: usize = 1usize
    while ai < argc {
      let n_i: i64 = cli_arg_bytes(ai, tmp)
      let n: usize = if n_i < 0i64 { 0usize } else { n_i as usize }
      if arg_eq(tmp, n, "--no-color") {
        color = false
      } else if arg_eq(tmp, n, "-h") || arg_eq(tmp, n, "--help") {
        want_help = true
      } else if arg_eq(tmp, n, "--der") {
        force_der = true
      } else if arg_eq(tmp, n, "--tsv") {
        want_tsv = true
      } else if arg_eq(tmp, n, "--file") {
        if ai + 1usize >= argc { stderr_str("phase_x509: --file requires a path\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, file_path)
        if vn <= 0i64 || (vn as usize) >= 4095usize { stderr_str("phase_x509: invalid --file\n"); return 2i32 }
        file_len = vn as usize; file_path[file_len] = 0u8
      } else if arg_eq(tmp, n, "--host") {
        if ai + 1usize >= argc { stderr_str("phase_x509: --host requires a value\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, host_buf)
        if vn <= 0i64 || (vn as usize) >= 511usize { stderr_str("phase_x509: invalid --host\n"); return 2i32 }
        host_len = vn as usize; has_host = true
      } else if arg_eq(tmp, n, "--pattern") {
        if ai + 1usize >= argc { stderr_str("phase_x509: --pattern requires a value\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, pat_buf)
        if vn <= 0i64 || (vn as usize) >= 511usize { stderr_str("phase_x509: invalid --pattern\n"); return 2i32 }
        pat_len = vn as usize; has_pat = true
      } else if arg_eq(tmp, n, "--hex") {
        if ai + 1usize >= argc { stderr_str("phase_x509: --hex requires a value\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, hex_buf)
        if vn < 0i64 || (vn as usize) >= 65536usize { stderr_str("phase_x509: invalid --hex\n"); return 2i32 }
        hex_len = vn as usize; has_hex = true
      } else if arg_eq(tmp, n, "--at") {
        if ai + 1usize >= argc { stderr_str("phase_x509: --at requires YYYY-MM-DDTHH:MM:SSZ\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, at_buf)
        if vn <= 0i64 || (vn as usize) >= 63usize { stderr_str("phase_x509: invalid --at\n"); return 2i32 }
        at_len = vn as usize; has_at = true
      } else if arg_eq(tmp, n, "--index") {
        if ai + 1usize >= argc { stderr_str("phase_x509: --index requires an integer\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, tmp)
        let pv: i64 = parse_u64_ascii(tmp, if vn < 0i64 { 0usize } else { vn as usize })
        if pv < 0i64 { stderr_str("phase_x509: invalid --index\n"); return 2i32 }
        filter_idx = pv
      } else if arg_eq(tmp, n, "--iters") {
        if ai + 1usize >= argc { stderr_str("phase_x509: --iters requires an integer\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, tmp)
        let pv: i64 = parse_u64_ascii(tmp, if vn < 0i64 { 0usize } else { vn as usize })
        if pv <= 0i64 || pv > 1000000i64 { stderr_str("phase_x509: invalid --iters\n"); return 2i32 }
        iters = pv as usize
      } else if arg_eq(tmp, n, "--jobs") {
        if ai + 1usize >= argc { stderr_str("phase_x509: --jobs requires 1..64 or par\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, tmp)
        let vnu: usize = if vn < 0i64 { 0usize } else { vn as usize }
        if arg_eq(tmp, vnu, "par") {
          jobs = 15usize
        } else {
          let pv: i64 = parse_u64_ascii(tmp, vnu)
          if pv <= 0i64 || pv > 64i64 { stderr_str("phase_x509: --jobs must be 1..64\n"); return 2i32 }
          jobs = pv as usize
        }
      } else if n > 0usize && tmp[0usize] == 45u8 {
        stderr_str("phase_x509: unknown flag\n")
        return 2i32
      } else if cmd_len == 0usize {
        if n > 63usize { stderr_str("phase_x509: unknown command\n"); return 2i32 }
        for k in 0usize..n { cmd[k] = tmp[k] }
        cmd_len = n
      } else if file_len == 0usize {
        if n >= 4095usize { stderr_str("phase_x509: path too long\n"); return 2i32 }
        for k in 0usize..n { file_path[k] = tmp[k] }
        file_len = n; file_path[file_len] = 0u8
      } else {
        stderr_str("phase_x509: unexpected positional argument\n")
        return 2i32
      }
      ai = ai + 1usize
    }

    if want_help || cmd_len == 0usize {
      print_help(color)
      return 0i32
    }

    let mut at_epoch: i64 = 0i64
    if has_at {
      let mut ep1 = alloc<i64>(1usize) in mr
      if !parse_iso_utc(at_buf, at_len, ep1) {
        stderr_str("phase_x509: invalid --at timestamp (expected YYYY-MM-DDTHH:MM:SSZ)\n")
        return 2i32
      }
      at_epoch = ep1[0usize]
    } else {
      at_epoch = current_utc_epoch()
    }

    if arg_eq(cmd, cmd_len, "selftest") {
      return run_selftest(color)
    }

    if arg_eq(cmd, cmd_len, "match-pattern") {
      if !has_pat || !has_host {
        stderr_str("phase_x509 match-pattern: requires --pattern <san> --host <host>\n")
        return 2i32
      }
      let r: i32 = match_san_dns(pat_buf, 0usize, pat_len, host_buf, 0usize, host_len)
      if r == 1i32 {
        stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;34;211;238m")
        stdout_str("MATCH"); stdout_esc(color, "[0m"); stdout_str("\n")
        return 0i32
      } else if r < 0i32 {
        stderr_str("phase_x509 match-pattern: REJECTED illegal wildcard pattern\n")
        return 1i32
      } else {
        stderr_str("phase_x509 match-pattern: NO MATCH\n")
        return 1i32
      }
    }

    if arg_eq(cmd, cmd_len, "der-check") {
      let mut dbuf = alloc<u8>(MAX_CERT_DER) in mr
      let mut dlen: usize = 0usize
      if has_hex {
        let dn: i64 = decode_hex_strict(hex_buf, hex_len, dbuf, MAX_CERT_DER)
        if dn <= 0i64 { stderr_str("phase_x509 der-check: invalid --hex\n"); return 1i32 }
        dlen = dn as usize
      } else if file_len > 0usize {
        let rl: i64 = read_file_all(file_path, dbuf, MAX_CERT_DER)
        if rl <= 0i64 { stderr_str("phase_x509 der-check: failed to read file\n"); return 1i32 }
        dlen = rl as usize
      } else {
        stderr_str("phase_x509 der-check: requires <file.der> or --hex <hex>\n")
        return 2i32
      }
      let mut st = alloc<usize>(2usize) in mr
      let rc: i32 = der_validate_exact(dbuf, dlen, st)
      if rc != X509_OK {
        stderr_str("phase_x509 der-check: REJECTED "); stderr_str(err_name(rc)); stderr_str("\n")
        return 1i32
      }
      stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;34;211;238m")
      stdout_str("DER_OK"); stdout_esc(color, "[0m")
      stdout_str(" bytes="); stdout_u64(dlen as u64)
      stdout_str(" tlvs="); stdout_u64(st[0usize] as u64)
      stdout_str(" max_depth="); stdout_u64(st[1usize] as u64); stdout_str("\n")
      return 0i32
    }

    if arg_eq(cmd, cmd_len, "bench") {
      if file_len == 0usize {
        file_len = str_into(file_path, 0usize, "/etc/ssl/cert.pem")
        file_path[file_len] = 0u8
      }
      let mut raw = alloc<u8>(MAX_BUNDLE_BYTES) in mr
      let rl: i64 = read_file_all(file_path, raw, MAX_BUNDLE_BYTES)
      if rl <= 0i64 { stderr_str("phase_x509 bench: failed to read PEM file\n"); return 1i32 }
      return run_bench(raw, rl as usize, iters, jobs, color)
    }

    if arg_eq(cmd, cmd_len, "chain") {
      if file_len == 0usize { stderr_str("phase_x509 chain: requires <file.pem>\n"); return 2i32 }
      let mut raw = alloc<u8>(MAX_BUNDLE_BYTES) in mr
      let rl: i64 = read_file_all(file_path, raw, MAX_BUNDLE_BYTES)
      if rl <= 0i64 { stderr_str("phase_x509 chain: failed to read file\n"); return 1i32 }
      return run_chain(raw, rl as usize, at_epoch, has_host, host_buf, host_len, color)
    }

    if arg_eq(cmd, cmd_len, "inspect") || arg_eq(cmd, cmd_len, "match-host") {
      let is_match: bool = arg_eq(cmd, cmd_len, "match-host")
      if file_len == 0usize { stderr_str("phase_x509: requires input <file>\n"); return 2i32 }
      if is_match && !has_host { stderr_str("phase_x509 match-host: requires --host <host|ip>\n"); return 2i32 }
      let mut raw = alloc<u8>(MAX_BUNDLE_BYTES) in mr
      let rl: i64 = read_file_all(file_path, raw, MAX_BUNDLE_BYTES)
      if rl <= 0i64 { stderr_str("phase_x509: failed to read input file\n"); return 1i32 }
      let rlen: usize = rl as usize
      let looks_der: bool = rlen >= 4usize && raw[0usize] == 48u8 && (
        raw[1usize] == 129u8 || raw[1usize] == 130u8 || raw[1usize] == 131u8 || raw[1usize] == 132u8 ||
        (raw[1usize] < 128u8 && (raw[1usize] as usize) + 2usize == rlen)
      )
      let is_der: bool = force_der || looks_der

      let mut der = alloc<u8>(MAX_CERT_DER) in mr
      let mut meta = alloc<i64>(CERT_META_LEN) in mr
      let mut eku = alloc<u8>(MAX_EKU_PER_CERT) in mr
      let mut san = alloc<usize>(MAX_SAN_PER_CERT * SAN_STRIDE) in mr

      if is_der {
        if rlen > MAX_CERT_DER { stderr_str("phase_x509: DER exceeds 64 KiB\n"); return 1i32 }
        let prc: i32 = parse_x509_cert(raw, rlen, meta, eku, san)
        if prc != X509_OK {
          stderr_str("phase_x509: DER/X.509 error "); stderr_str(err_name(prc)); stderr_str("\n")
          return 1i32
        }
        if is_match {
          let mrc: i32 = match_cert_sans(raw, san, meta[M_SAN_CNT] as usize, host_buf, host_len)
          if mrc < 0i32 {
            stderr_str(if mrc == -2i32 { "phase_x509 match-host: REJECTED illegal wildcard SAN\n" } else { "phase_x509 match-host: NO MATCH\n" })
            return 1i32
          }
          stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;34;211;238m")
          stdout_str("MATCH"); stdout_esc(color, "[0m"); stdout_str(" san_index="); stdout_i64(mrc as i64); stdout_str("\n")
          return 0i32
        }
        print_cert_details(0usize, raw, meta, eku, san, want_tsv, has_at, at_epoch, color)
        return 0i32
      } else {
        let mut lut = alloc<u8>(256usize) in mr
        b64_init_lut(lut)
        let mut bs = alloc<usize>(MAX_BUNDLE_CERTS) in mr
        let mut be = alloc<usize>(MAX_BUNDLE_CERTS) in mr
        let nc_i: i32 = pem_scan_certs(raw, rlen, bs, be, MAX_BUNDLE_CERTS)
        if nc_i < 0i32 {
          stderr_str("phase_x509: PEM error "); stderr_str(err_name(nc_i)); stderr_str("\n")
          return 1i32
        }
        let nc: usize = nc_i as usize
        if filter_idx >= 0i64 && (filter_idx as usize) >= nc {
          stderr_str("phase_x509: --index out of range\n")
          return 2i32
        }
        // Fail-closed pass: validate ALL certificates in the bundle before printing anything!
        for i in 0usize..nc {
          let dl: i32 = b64_decode_strict(raw, bs[i], be[i], lut, der, MAX_CERT_DER)
          if dl < 0i32 {
            stderr_str("phase_x509: PEM base64 error "); stderr_str(err_name(dl)); stderr_str("\n")
            return 1i32
          }
          let prc: i32 = parse_x509_cert(der, dl as usize, meta, eku, san)
          if prc != X509_OK {
            stderr_str("phase_x509: X.509 error "); stderr_str(err_name(prc)); stderr_str("\n")
            return 1i32
          }
        }
        if is_match {
          let ti: usize = if filter_idx >= 0i64 { filter_idx as usize } else { 0usize }
          let dl: i32 = b64_decode_strict(raw, bs[ti], be[ti], lut, der, MAX_CERT_DER)
          let _prc: i32 = parse_x509_cert(der, dl as usize, meta, eku, san)
          let mrc: i32 = match_cert_sans(der, san, meta[M_SAN_CNT] as usize, host_buf, host_len)
          if mrc < 0i32 {
            stderr_str(if mrc == -2i32 { "phase_x509 match-host: REJECTED illegal wildcard SAN\n" } else { "phase_x509 match-host: NO MATCH\n" })
            return 1i32
          }
          stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;34;211;238m")
          stdout_str("MATCH"); stdout_esc(color, "[0m"); stdout_str(" san_index="); stdout_i64(mrc as i64); stdout_str("\n")
          return 0i32
        }
        for i in 0usize..nc {
          if filter_idx >= 0i64 && (filter_idx as usize) != i { continue }
          let dl: i32 = b64_decode_strict(raw, bs[i], be[i], lut, der, MAX_CERT_DER)
          let _prc: i32 = parse_x509_cert(der, dl as usize, meta, eku, san)
          print_cert_details(i, der, meta, eku, san, want_tsv, has_at, at_epoch, color)
        }
        return 0i32
      }
    }

    stderr_str("phase_x509: unknown command (try --help)\n")
    2i32
  }
}
