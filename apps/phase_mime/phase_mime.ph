// phase_mime.ph - Pure-Phase Zero-Unsafe RFC 5322/2045/2046/2047/6376/7208/7489
// Email & MIME Parser, Base64/QP/RFC2047 Codecs, DKIM relaxed/relaxed + SHA-256
// bh= Verifier, SPF/DMARC Policy Parsers & Fail-Closed Smuggling Defenses.
//
// Zero external dependencies. Zero unsafe. Pure ASCII source.
// Still leans on: phasec compiler + clang ARM64 link + phase_rt runtime +
// macOS libSystem POSIX syscalls (open, lseek, read, close, getenv, strlen)
// and GCD dispatch_apply_f for `par for`.

use std::env::env_is_nonempty
use std::fs::{open_ro, fstat_fields, read_fd_range, close_fd}

// ============================================================================
// 1. Constants & Fail-Closed Error Codes
// ============================================================================

const FNV_OFFSET: u64 = 14695981039346656037u64
const FNV_PRIME: u64 = 1099511628211u64

const OK: i32 = 0i32
const ERR_NUL_BYTE: i32 = -1i32
const ERR_HEADER_INJECTION: i32 = -2i32
const ERR_DUP_HEADER: i32 = -3i32
const ERR_BAD_ADDRESS: i32 = -4i32
const ERR_BAD_BOUNDARY: i32 = -5i32
const ERR_MISSING_BOUNDARY: i32 = -6i32
const ERR_NESTING_BOMB: i32 = -7i32
const ERR_BAD_BASE64: i32 = -8i32
const ERR_BAD_QP: i32 = -9i32
const ERR_BAD_RFC2047: i32 = -10i32
const ERR_PATH_TRAVERSAL: i32 = -11i32
const ERR_BAD_DKIM: i32 = -12i32
const ERR_DKIM_BH_MISMATCH: i32 = -13i32
const ERR_BAD_SPF: i32 = -14i32
const ERR_SPF_LOOKUP_LIMIT: i32 = -15i32
const ERR_BAD_DMARC: i32 = -16i32
const ERR_CAPACITY: i32 = -17i32
const ERR_IO: i32 = -18i32
const ERR_BAD_CTE: i32 = -19i32

// Transfer encoding kinds
const CTE_RAW: usize = 0usize
const CTE_BASE64: usize = 1usize
const CTE_QP: usize = 2usize

// DMARC policy kinds
const DMARC_NONE: usize = 1usize
const DMARC_QUARANTINE: usize = 2usize
const DMARC_REJECT: usize = 3usize

// Safety caps (fail-closed, zero silent drops)
const MAX_MIME_DEPTH: usize = 16usize
const MAX_HEADERS: usize = 64usize
const MAX_PARTS: usize = 32usize
const MAX_UNFOLD_BUF: usize = 32768usize
const MAX_DECODE_BUF: usize = 65536usize
const MAX_CANON_BUF: usize = 65536usize
const MAX_FILE_BUF: usize = 524288usize

// Summary metadata indices (res_meta: 16 usize slots)
const RM_HEADERS: usize = 0usize
const RM_PARTS: usize = 1usize
const RM_DECODED_BYTES: usize = 2usize
const RM_DKIM_STATUS: usize = 3usize    // 0=none, 1=pass
const RM_SPF_LOOKUPS: usize = 4usize
const RM_SPF_HAS: usize = 5usize
const RM_DMARC_POL: usize = 6usize      // 0=none, 1=none, 2=quarantine, 3=reject
const RM_DMARC_PCT: usize = 7usize
const RM_ADDR_COUNT: usize = 8usize
const RM_MAX_DEPTH: usize = 9usize
const RM_META_LEN: usize = 16usize

// ============================================================================
// 2. Low-level Helpers, I/O, NO_COLOR & FNV-1a
// ============================================================================

fn err_name(rc: i32) -> str {
  if rc == OK { return "OK" }
  if rc == ERR_NUL_BYTE { return "ERR_NUL_BYTE" }
  if rc == ERR_HEADER_INJECTION { return "ERR_HEADER_INJECTION" }
  if rc == ERR_DUP_HEADER { return "ERR_DUP_HEADER" }
  if rc == ERR_BAD_ADDRESS { return "ERR_BAD_ADDRESS" }
  if rc == ERR_BAD_BOUNDARY { return "ERR_BAD_BOUNDARY" }
  if rc == ERR_MISSING_BOUNDARY { return "ERR_MISSING_BOUNDARY" }
  if rc == ERR_NESTING_BOMB { return "ERR_NESTING_BOMB" }
  if rc == ERR_BAD_BASE64 { return "ERR_BAD_BASE64" }
  if rc == ERR_BAD_QP { return "ERR_BAD_QP" }
  if rc == ERR_BAD_RFC2047 { return "ERR_BAD_RFC2047" }
  if rc == ERR_PATH_TRAVERSAL { return "ERR_PATH_TRAVERSAL" }
  if rc == ERR_BAD_DKIM { return "ERR_BAD_DKIM" }
  if rc == ERR_DKIM_BH_MISMATCH { return "ERR_DKIM_BH_MISMATCH" }
  if rc == ERR_BAD_SPF { return "ERR_BAD_SPF" }
  if rc == ERR_SPF_LOOKUP_LIMIT { return "ERR_SPF_LOOKUP_LIMIT" }
  if rc == ERR_BAD_DMARC { return "ERR_BAD_DMARC" }
  if rc == ERR_CAPACITY { return "ERR_CAPACITY" }
  if rc == ERR_IO { return "ERR_IO" }
  if rc == ERR_BAD_CTE { return "ERR_BAD_CTE" }
  "ERR_UNKNOWN"
}

fn fnv_byte(h: u64, b: u8) -> u64 {
  wrapping_mul(h ^ (b as u64), FNV_PRIME)
}

fn fnv_u64(h: u64, v: u64) -> u64 {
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

fn fnv_slice(h: u64, buf: &[u8], off: usize, len: usize) -> u64 {
  if off + len > buf.len() { return h }
  let mut x: u64 = h
  let mut i: usize = 0usize
  while i + 4usize <= len {
    let w: u32 = load_le32(buf, off + i)
    x = wrapping_mul(x ^ ((w & 255u32) as u64), FNV_PRIME)
    x = wrapping_mul(x ^ (((w >> 8u32) & 255u32) as u64), FNV_PRIME)
    x = wrapping_mul(x ^ (((w >> 16u32) & 255u32) as u64), FNV_PRIME)
    x = wrapping_mul(x ^ (((w >> 24u32) & 255u32) as u64), FNV_PRIME)
    i = i + 4usize
  }
  while i < len {
    x = wrapping_mul(x ^ (buf[off + i] as u64), FNV_PRIME)
    i = i + 1usize
  }
  x
}

fn to_lower(c: u8) -> u8 {
  if c >= 65u8 && c <= 90u8 { return c + 32u8 }
  c
}

fn is_wsp(c: u8) -> bool {
  c == 32u8 || c == 9u8
}

fn copy_bytes(dst: &mut [u8], doff: usize, src: &[u8], soff: usize, n: usize) -> usize {
  if doff + n > dst.len() || soff + n > src.len() { return 0usize }
  let mut i: usize = 0usize
  while i + 4usize <= n {
    store_le32(dst, doff + i, load_le32(src, soff + i))
    i = i + 4usize
  }
  while i < n {
    dst[doff + i] = src[soff + i]
    i = i + 1usize
  }
  n
}

fn copy_str(dst: &mut [u8], doff: usize, s: str) -> usize {
  let n: usize = s.len()
  if doff + n > dst.len() { return 0usize }
  let mut i: usize = 0usize
  while i < n {
    dst[doff + i] = str_byte(s, i)
    i = i + 1usize
  }
  n
}

fn bytes_eq_str(buf: &[u8], off: usize, len: usize, s: str) -> bool {
  if len != s.len() || off + len > buf.len() { return false }
  let mut i: usize = 0usize
  while i < len {
    if buf[off + i] != str_byte(s, i) { return false }
    i = i + 1usize
  }
  true
}

fn bytes_eq_str_ci(buf: &[u8], off: usize, len: usize, lower_s: str) -> bool {
  if len != lower_s.len() || off + len > buf.len() { return false }
  let mut i: usize = 0usize
  while i < len {
    if to_lower(buf[off + i]) != str_byte(lower_s, i) { return false }
    i = i + 1usize
  }
  true
}

fn bytes_starts_ci(buf: &[u8], off: usize, len: usize, lower_pfx: str) -> bool {
  let pn: usize = lower_pfx.len()
  if len < pn || off + pn > buf.len() { return false }
  let mut i: usize = 0usize
  while i < pn {
    if to_lower(buf[off + i]) != str_byte(lower_pfx, i) { return false }
    i = i + 1usize
  }
  true
}

fn bytes_eq_ci(a: &[u8], aoff: usize, alen: usize, b: &[u8], boff: usize, blen: usize) -> bool {
  if alen != blen || aoff + alen > a.len() || boff + blen > b.len() { return false }
  let mut i: usize = 0usize
  while i < alen {
    if to_lower(a[aoff + i]) != to_lower(b[boff + i]) { return false }
    i = i + 1usize
  }
  true
}

fn bytes_eq_exact(a: &[u8], aoff: usize, alen: usize, b: &[u8], boff: usize, blen: usize) -> bool {
  if alen != blen || aoff + alen > a.len() || boff + blen > b.len() { return false }
  let mut i: usize = 0usize
  while i + 4usize <= alen {
    if load_le32(a, aoff + i) != load_le32(b, boff + i) { return false }
    i = i + 4usize
  }
  while i < alen {
    if a[aoff + i] != b[boff + i] { return false }
    i = i + 1usize
  }
  true
}

fn ct_eq_32(a: &[u8], aoff: usize, b: &[u8], boff: usize) -> bool {
  if aoff + 32usize > a.len() || boff + 32usize > b.len() { return false }
  let mut diff: u32 = 0u32
  let mut i: usize = 0usize
  while i < 32usize {
    diff = diff | ((a[aoff + i] ^ b[boff + i]) as u32)
    i = i + 1usize
  }
  diff == 0u32
}

fn arg_eq(buf: &[u8], len: usize, s: str) -> bool {
  bytes_eq_str(buf, 0usize, len, s)
}

fn hex_val(c: u8) -> i32 {
  if c >= 48u8 && c <= 57u8 { return (c - 48u8) as i32 }
  if c >= 65u8 && c <= 70u8 { return (c - 55u8) as i32 }
  if c >= 97u8 && c <= 102u8 { return (c - 87u8) as i32 }
  -1i32
}

fn parse_u64_strict(buf: &[u8], off: usize, len: usize, out: &mut [u64]) -> bool {
  if len == 0usize || off + len > buf.len() { return false }
  let mut acc: u64 = 0u64
  let mut i: usize = 0usize
  while i < len {
    let b: u8 = buf[off + i]
    if b < 48u8 || b > 57u8 { return false }
    let d: u64 = (b - 48u8) as u64
    if acc > (18446744073709551615u64 - d) / 10u64 { return false }
    acc = acc * 10u64 + d
    i = i + 1usize
  }
  out[0usize] = acc
  true
}

fn write_u64_dec(dst: &mut [u8], off: usize, val: u64) -> usize {
  if off + 24usize > dst.len() { return 0usize }
  if val == 0u64 {
    dst[off] = 48u8
    return 1usize
  }
  let mut v: u64 = val
  let mut n: usize = 0usize
  while v > 0u64 {
    n = n + 1usize
    v = v / 10u64
  }
  let mut idx: usize = n
  let mut tmp: u64 = val
  while idx > 0usize {
    idx = idx - 1usize
    dst[off + idx] = (48u64 + (tmp % 10u64)) as u8
    tmp = tmp / 10u64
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

fn stdout_slice(buf: &[u8], off: usize, len: usize) -> () {
  if len == 0usize || off + len > buf.len() { return }
  let _w: i64 = write_stdout_bytes(&buf[off..(off + len)])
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

fn stdout_hex_bytes(src: &[u8], off: usize, n: usize) -> () {
  if n == 0usize || off + n > src.len() { return }
  region r {
    let mut b = alloc<u8>(n * 2usize) in r
    for i in 0usize..n {
      let hi: u32 = ((src[off + i] >> 4u8) & 15u8) as u32
      let lo: u32 = (src[off + i] & 15u8) as u32
      b[i * 2usize] = if hi < 10u32 { (48u32 + hi) as u8 } else { (87u32 + hi) as u8 }
      b[i * 2usize + 1usize] = if lo < 10u32 { (48u32 + lo) as u8 } else { (87u32 + lo) as u8 }
    }
    let _w: i64 = write_stdout_bytes(&b[0usize..(n * 2usize)])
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

fn path_cstr_len(path_z: &[u8]) -> usize {
  let mut plen: usize = 0usize
  let lim: usize = path_z.len()
  while plen < lim && path_z[plen] != 0u8 { plen = plen + 1usize }
  plen
}

fn read_file_all(path_z: &[u8], out: &mut [u8], cap: usize) -> i64 {
  let plen: usize = path_cstr_len(path_z)
  if plen == 0usize || plen >= 4096usize { return -1i64 }
  let fd: i32 = open_ro(&path_z[0usize..plen])
  if fd < 0i32 { return -1i64 }
  let mut st_f: [u64; 8] = [0u64; 8]
  if fstat_fields(fd, &mut st_f) != 0i32 || (st_f[1usize] & 61440u64) == 16384u64 {
    let _c: i32 = close_fd(fd)
    return -2i64
  }
  let need: usize = st_f[4usize] as usize
  if need > cap || need > out.len() { let _c: i32 = close_fd(fd); return -3i64 }
  let mut got: usize = 0usize
  while got < need {
    let rem: usize = need - got
    let r: i64 = read_fd_range(fd, &mut out[got..need], rem)
    if r <= 0i64 { let _c: i32 = close_fd(fd); return -4i64 }
    got = got + (r as usize)
  }
  let _c: i32 = close_fd(fd)
  got as i64
}

// ============================================================================
// 3. FIPS 180-4 SHA-256 (4-Round Schedule + 8-Round Unrolled Compress)
//    Workspace: c32[0..64]=K, c32[64..128]=W, c32[128..136]=ST; cbu[0..128]=pad
// ============================================================================

// Native rotr32 builtin is used directly for single-instruction ARM64 ROR.

fn read_u32_be(buf: &[u8], off: usize) -> u32 {
  if off + 4usize > buf.len() { return 0u32 }
  load_be32(buf, off)
}

fn write_u32_be(buf: &mut [u8], off: usize, v: u32) -> () {
  if off + 4usize > buf.len() { return }
  store_be32(buf, off, v)
}

fn sha256_init_k(c32: &mut [u32]) -> () {
  if c32.len() < 136usize { return }
  c32[0usize] = 0x428a2f98u32;  c32[1usize] = 0x71374491u32;  c32[2usize] = 0xb5c0fbcfu32;  c32[3usize] = 0xe9b5dba5u32
  c32[4usize] = 0x3956c25bu32;  c32[5usize] = 0x59f111f1u32;  c32[6usize] = 0x923f82a4u32;  c32[7usize] = 0xab1c5ed5u32
  c32[8usize] = 0xd807aa98u32;  c32[9usize] = 0x12835b01u32;  c32[10usize] = 0x243185beu32; c32[11usize] = 0x550c7dc3u32
  c32[12usize] = 0x72be5d74u32; c32[13usize] = 0x80deb1feu32; c32[14usize] = 0x9bdc06a7u32; c32[15usize] = 0xc19bf174u32
  c32[16usize] = 0xe49b69c1u32; c32[17usize] = 0xefbe4786u32; c32[18usize] = 0x0fc19dc6u32; c32[19usize] = 0x240ca1ccu32
  c32[20usize] = 0x2de92c6fu32; c32[21usize] = 0x4a7484aau32; c32[22usize] = 0x5cb0a9dcu32; c32[23usize] = 0x76f988dau32
  c32[24usize] = 0x983e5152u32; c32[25usize] = 0xa831c66du32; c32[26usize] = 0xb00327c8u32; c32[27usize] = 0xbf597fc7u32
  c32[28usize] = 0xc6e00bf3u32; c32[29usize] = 0xd5a79147u32; c32[30usize] = 0x06ca6351u32; c32[31usize] = 0x14292967u32
  c32[32usize] = 0x27b70a85u32; c32[33usize] = 0x2e1b2138u32; c32[34usize] = 0x4d2c6dfcu32; c32[35usize] = 0x53380d13u32
  c32[36usize] = 0x650a7354u32; c32[37usize] = 0x766a0abbu32; c32[38usize] = 0x81c2c92eu32; c32[39usize] = 0x92722c85u32
  c32[40usize] = 0xa2bfe8a1u32; c32[41usize] = 0xa81a664bu32; c32[42usize] = 0xc24b8b70u32; c32[43usize] = 0xc76c51a3u32
  c32[44usize] = 0xd192e819u32; c32[45usize] = 0xd6990624u32; c32[46usize] = 0xf40e3585u32; c32[47usize] = 0x106aa070u32
  c32[48usize] = 0x19a4c116u32; c32[49usize] = 0x1e376c08u32; c32[50usize] = 0x2748774cu32; c32[51usize] = 0x34b0bcb5u32
  c32[52usize] = 0x391c0cb3u32; c32[53usize] = 0x4ed8aa4au32; c32[54usize] = 0x5b9cca4fu32; c32[55usize] = 0x682e6ff3u32
  c32[56usize] = 0x748f82eeu32; c32[57usize] = 0x78a5636fu32; c32[58usize] = 0x84c87814u32; c32[59usize] = 0x8cc70208u32
  c32[60usize] = 0x90befffau32; c32[61usize] = 0xa4506cebu32; c32[62usize] = 0xbef9a3f7u32; c32[63usize] = 0xc67178f2u32
}

fn sha256_init_iv(st: &mut [u32]) -> () {
  if st.len() < 8usize { return }
  st[0usize] = 0x6a09e667u32; st[1usize] = 0xbb67ae85u32
  st[2usize] = 0x3c6ef372u32; st[3usize] = 0xa54ff53au32
  st[4usize] = 0x510e527fu32; st[5usize] = 0x9b05688cu32
  st[6usize] = 0x1f83d9abu32; st[7usize] = 0x5be0cd19u32
}

fn sha256_compress(k: &[u32], _w: &mut [u32], st: &mut [u32], blk: &[u8], boff: usize) -> () {
  if k.len() < 64usize || st.len() < 8usize || boff + 64usize > blk.len() { return }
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

  // Round 0..15 (inline K, pure registers, zero BCE)
  let mut t1: u32 = 0u32
  let mut t2: u32 = 0u32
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
  st[0usize] = wrapping_add(st[0usize], a); st[1usize] = wrapping_add(st[1usize], b)
  st[2usize] = wrapping_add(st[2usize], c); st[3usize] = wrapping_add(st[3usize], d)
  st[4usize] = wrapping_add(st[4usize], e); st[5usize] = wrapping_add(st[5usize], f)
  st[6usize] = wrapping_add(st[6usize], g); st[7usize] = wrapping_add(st[7usize], h)
}

fn sha256_ctx(c32: &mut [u32], cbu: &mut [u8], msg: &[u8], msg_off: usize, msg_len: usize, out: &mut [u8], out_off: usize) -> () {
  if c32.len() < 136usize || cbu.len() < 128usize || msg_off + msg_len > msg.len() || out_off + 32usize > out.len() { return }
  sha256_init_iv(&mut c32[128usize..136usize])
  let mut off: usize = 0usize
  while off + 64usize <= msg_len {
    sha256_compress(&c32[0usize..64usize], &mut c32[64usize..128usize], &mut c32[128usize..136usize], msg, msg_off + off)
    off = off + 64usize
  }
  let rem: usize = msg_len - off
  let pad_blocks: usize = if rem + 9usize <= 64usize { 64usize } else { 128usize }
  let mut zi: usize = 0usize
  while zi < pad_blocks {
    store_le32(cbu, zi, 0u32)
    zi = zi + 4usize
  }
  let _cp: usize = copy_bytes(cbu, 0usize, msg, msg_off + off, rem)
  cbu[rem] = 0x80u8
  let total_bits: u64 = (msg_len as u64) * 8u64
  store_be32(cbu, pad_blocks - 8usize, ((total_bits >> 32u64) & 0xffffffffu64) as u32)
  store_be32(cbu, pad_blocks - 4usize, (total_bits & 0xffffffffu64) as u32)
  sha256_compress(&c32[0usize..64usize], &mut c32[64usize..128usize], &mut c32[128usize..136usize], cbu, 0usize)
  if pad_blocks == 128usize {
    sha256_compress(&c32[0usize..64usize], &mut c32[64usize..128usize], &mut c32[128usize..136usize], cbu, 64usize)
  }
  for i in 0usize..8usize { store_be32(out, out_off + i * 4usize, c32[128usize + i]) }
}

// ============================================================================
// 4. Strict RFC 4648/2045 Base64, Quoted-Printable & RFC 2047 Codecs
// ============================================================================

fn b64_enc_sextet(v: u32) -> u8 {
  if v < 26u32 { return (65u32 + v) as u8 }
  if v < 52u32 { return (97u32 + (v - 26u32)) as u8 }
  if v < 62u32 { return (48u32 + (v - 52u32)) as u8 }
  if v == 62u32 { return 43u8 } // '+'
  47u8 // '/'
}

fn b64_encode(src: &[u8], soff: usize, slen: usize, dst: &mut [u8], doff: usize, dcap: usize) -> i32 {
  let out_need: usize = ((slen + 2usize) / 3usize) * 4usize
  if soff + slen > src.len() || out_need > dcap || doff + out_need > dst.len() { return ERR_CAPACITY }
  let mut i: usize = 0usize
  let mut o: usize = doff
  while i + 3usize <= slen {
    let b0: u32 = src[soff + i] as u32
    let b1: u32 = src[soff + i + 1usize] as u32
    let b2: u32 = src[soff + i + 2usize] as u32
    let t: u32 = (b0 << 16u32) | (b1 << 8u32) | b2
    dst[o] = b64_enc_sextet((t >> 18u32) & 63u32)
    dst[o + 1usize] = b64_enc_sextet((t >> 12u32) & 63u32)
    dst[o + 2usize] = b64_enc_sextet((t >> 6u32) & 63u32)
    dst[o + 3usize] = b64_enc_sextet(t & 63u32)
    i = i + 3usize
    o = o + 4usize
  }
  let rem: usize = slen - i
  if rem == 1usize {
    let b0: u32 = src[soff + i] as u32
    dst[o] = b64_enc_sextet((b0 >> 2u32) & 63u32)
    dst[o + 1usize] = b64_enc_sextet((b0 << 4u32) & 63u32)
    dst[o + 2usize] = 61u8
    dst[o + 3usize] = 61u8
    o = o + 4usize
  } else if rem == 2usize {
    let b0: u32 = src[soff + i] as u32
    let b1: u32 = src[soff + i + 1usize] as u32
    dst[o] = b64_enc_sextet((b0 >> 2u32) & 63u32)
    dst[o + 1usize] = b64_enc_sextet(((b0 << 4u32) | (b1 >> 4u32)) & 63u32)
    dst[o + 2usize] = b64_enc_sextet((b1 << 2u32) & 63u32)
    dst[o + 3usize] = 61u8
    o = o + 4usize
  }
  (o - doff) as i32
}

// 256-byte Base64 decode LUT (0..63 valid, 64='=', 255=invalid)
fn b64_init_lut(lut: &mut [u8]) -> () {
  if lut.len() < 256usize { return }
  let mut i: usize = 0usize
  while i < 256usize { lut[i] = 255u8; i = i + 1usize }
  let mut k: usize = 0usize
  while k < 26usize {
    lut[65usize + k] = k as u8
    lut[97usize + k] = (26usize + k) as u8
    k = k + 1usize
  }
  let mut d: usize = 0usize
  while d < 10usize { lut[48usize + d] = (52usize + d) as u8; d = d + 1usize }
  lut[43usize] = 62u8
  lut[47usize] = 63u8
  lut[61usize] = 64u8
}

fn b64_decode_lut(src: &[u8], soff: usize, slen: usize, allow_ws: usize, dst: &mut [u8], doff: usize, dcap: usize, lut: &[u8]) -> i32 {
  if soff + slen > src.len() || doff + dcap > dst.len() || lut.len() < 256usize { return ERR_CAPACITY }
  let mut q0: u32 = 0u32
  let mut q1: u32 = 0u32
  let mut q2: u32 = 0u32
  let mut q3: u32 = 0u32
  let mut qn: usize = 0usize
  let mut pad_seen: bool = false
  let mut o: usize = 0usize
  let mut i: usize = 0usize
  while i < slen {
    if qn == 0usize && !pad_seen {
      while i + 4usize <= slen && o + 3usize <= dcap {
        let v0: u32 = lut[src[soff + i] as usize] as u32
        let v1: u32 = lut[src[soff + i + 1usize] as usize] as u32
        let v2: u32 = lut[src[soff + i + 2usize] as usize] as u32
        let v3: u32 = lut[src[soff + i + 3usize] as usize] as u32
        if (v0 | v1 | v2 | v3) >= 64u32 { break }
        let t: u32 = (v0 << 18u32) | (v1 << 12u32) | (v2 << 6u32) | v3
        dst[doff + o] = ((t >> 16u32) & 255u32) as u8
        dst[doff + o + 1usize] = ((t >> 8u32) & 255u32) as u8
        dst[doff + o + 2usize] = (t & 255u32) as u8
        o = o + 3usize
        i = i + 4usize
      }
      if i >= slen { break }
    }
    let c: u8 = src[soff + i]
    i = i + 1usize
    if allow_ws >= 1usize && (c == 13u8 || c == 10u8) {
      // skip MIME line break
    } else if allow_ws == 2usize && (c == 32u8 || c == 9u8) {
      // skip FWS in DKIM bh=
    } else {
      if pad_seen { return ERR_BAD_BASE64 }
      let v: u32 = lut[c as usize] as u32
      if v > 64u32 { return ERR_BAD_BASE64 }
      if qn == 0usize { q0 = v }
      else if qn == 1usize { q1 = v }
      else if qn == 2usize { q2 = v }
      else { q3 = v }
      qn = qn + 1usize
      if qn == 4usize {
        if q0 == 64u32 || q1 == 64u32 { return ERR_BAD_BASE64 }
        if q2 == 64u32 {
          if q3 != 64u32 { return ERR_BAD_BASE64 }
          if (q1 & 15u32) != 0u32 { return ERR_BAD_BASE64 }
          if o + 1usize > dcap { return ERR_CAPACITY }
          dst[doff + o] = (((q0 << 2u32) | (q1 >> 4u32)) & 255u32) as u8
          o = o + 1usize
          pad_seen = true
        } else if q3 == 64u32 {
          if (q2 & 3u32) != 0u32 { return ERR_BAD_BASE64 }
          if o + 2usize > dcap { return ERR_CAPACITY }
          dst[doff + o] = (((q0 << 2u32) | (q1 >> 4u32)) & 255u32) as u8
          dst[doff + o + 1usize] = (((q1 << 4u32) | (q2 >> 2u32)) & 255u32) as u8
          o = o + 2usize
          pad_seen = true
        } else {
          if o + 3usize > dcap { return ERR_CAPACITY }
          let t: u32 = (q0 << 18u32) | (q1 << 12u32) | (q2 << 6u32) | q3
          dst[doff + o] = ((t >> 16u32) & 255u32) as u8
          dst[doff + o + 1usize] = ((t >> 8u32) & 255u32) as u8
          dst[doff + o + 2usize] = (t & 255u32) as u8
          o = o + 3usize
        }
        qn = 0usize
      }
    }
  }
  if qn != 0usize { return ERR_BAD_BASE64 }
  o as i32
}

fn b64_dec_val(c: u8) -> i32 {
  if c >= 65u8 && c <= 90u8 { return (c - 65u8) as i32 }
  if c >= 97u8 && c <= 122u8 { return (c - 71u8) as i32 }
  if c >= 48u8 && c <= 57u8 { return (c + 4u8) as i32 }
  if c == 43u8 { return 62i32 }
  if c == 47u8 { return 63i32 }
  -1i32
}

// Strict RFC 4648/2045 Base64 decoder:
// allow_ws=0: no whitespace allowed (RFC 2047 B-word)
// allow_ws=1: CRLF/LF allowed (MIME body)
// allow_ws=2: CRLF/LF/SP/HTAB allowed (DKIM bh= folded tag)
fn b64_decode_strict(src: &[u8], soff: usize, slen: usize, allow_ws: usize, dst: &mut [u8], doff: usize, dcap: usize) -> i32 {
  if soff + slen > src.len() || doff + dcap > dst.len() { return ERR_CAPACITY }
  let mut q0: i32 = 0i32
  let mut q1: i32 = 0i32
  let mut q2: i32 = 0i32
  let mut q3: i32 = 0i32
  let mut qn: usize = 0usize
  let mut pad_seen: bool = false
  let mut o: usize = 0usize
  let mut i: usize = 0usize
  while i < slen {
    // Fast 4-char quad path when aligned, no padding seen, and >= 4 bytes left
    if qn == 0usize && !pad_seen {
      while i + 4usize <= slen && o + 3usize <= dcap {
        let v0: i32 = b64_dec_val(src[soff + i])
        let v1: i32 = b64_dec_val(src[soff + i + 1usize])
        let v2: i32 = b64_dec_val(src[soff + i + 2usize])
        let v3: i32 = b64_dec_val(src[soff + i + 3usize])
        if (v0 | v1 | v2 | v3) < 0i32 { break }
        dst[doff + o] = (((v0 << 2i32) | (v1 >> 4i32)) & 255i32) as u8
        dst[doff + o + 1usize] = (((v1 << 4i32) | (v2 >> 2i32)) & 255i32) as u8
        dst[doff + o + 2usize] = (((v2 << 6i32) | v3) & 255i32) as u8
        o = o + 3usize
        i = i + 4usize
      }
      if i >= slen { break }
    }
    let c: u8 = src[soff + i]
    i = i + 1usize
    if allow_ws >= 1usize && (c == 13u8 || c == 10u8) {
      // skip MIME line break
    } else if allow_ws == 2usize && (c == 32u8 || c == 9u8) {
      // skip FWS in DKIM bh=
    } else {
      if pad_seen { return ERR_BAD_BASE64 }
      let v: i32 = if c == 61u8 { 64i32 } else { b64_dec_val(c) }
      if v < 0i32 { return ERR_BAD_BASE64 }
      if qn == 0usize { q0 = v }
      else if qn == 1usize { q1 = v }
      else if qn == 2usize { q2 = v }
      else { q3 = v }
      qn = qn + 1usize
      if qn == 4usize {
        if q0 == 64i32 || q1 == 64i32 { return ERR_BAD_BASE64 }
        if q2 == 64i32 {
          if q3 != 64i32 { return ERR_BAD_BASE64 }
          if (q1 & 15i32) != 0i32 { return ERR_BAD_BASE64 }
          if o + 1usize > dcap { return ERR_CAPACITY }
          dst[doff + o] = (((q0 << 2i32) | (q1 >> 4i32)) & 255i32) as u8
          o = o + 1usize
          pad_seen = true
        } else if q3 == 64i32 {
          if (q2 & 3i32) != 0i32 { return ERR_BAD_BASE64 }
          if o + 2usize > dcap { return ERR_CAPACITY }
          dst[doff + o] = (((q0 << 2i32) | (q1 >> 4i32)) & 255i32) as u8
          dst[doff + o + 1usize] = (((q1 << 4i32) | (q2 >> 2i32)) & 255i32) as u8
          o = o + 2usize
          pad_seen = true
        } else {
          if o + 3usize > dcap { return ERR_CAPACITY }
          dst[doff + o] = (((q0 << 2i32) | (q1 >> 4i32)) & 255i32) as u8
          dst[doff + o + 1usize] = (((q1 << 4i32) | (q2 >> 2i32)) & 255i32) as u8
          dst[doff + o + 2usize] = (((q2 << 6i32) | q3) & 255i32) as u8
          o = o + 3usize
        }
        qn = 0usize
      }
    }
  }
  if qn != 0usize { return ERR_BAD_BASE64 }
  o as i32
}

// Strict RFC 2045 Section 6.7 Quoted-Printable decoder
fn qp_decode_strict(src: &[u8], soff: usize, slen: usize, dst: &mut [u8], doff: usize, dcap: usize) -> i32 {
  if soff + slen > src.len() || doff + dcap > dst.len() { return ERR_CAPACITY }
  let mut i: usize = 0usize
  let mut o: usize = 0usize
  while i < slen {
    let c: u8 = src[soff + i]
    if c == 0u8 { return ERR_NUL_BYTE }
    if c == 61u8 {
      // Soft line break =\r\n or =\n (optional WSP before line break)
      let mut j: usize = i + 1usize
      while j < slen && (src[soff + j] == 32u8 || src[soff + j] == 9u8) {
        j = j + 1usize
      }
      if j < slen && src[soff + j] == 13u8 && j + 1usize < slen && src[soff + j + 1usize] == 10u8 {
        i = j + 2usize
      } else if j < slen && src[soff + j] == 10u8 {
        i = j + 1usize
      } else if i + 2usize < slen {
        let hi: i32 = hex_val(src[soff + i + 1usize])
        let lo: i32 = hex_val(src[soff + i + 2usize])
        if hi < 0i32 || lo < 0i32 { return ERR_BAD_QP }
        if o >= dcap { return ERR_CAPACITY }
        dst[doff + o] = (((hi << 4i32) | lo) & 255i32) as u8
        o = o + 1usize
        i = i + 3usize
      } else {
        return ERR_BAD_QP
      }
    } else {
      if o >= dcap { return ERR_CAPACITY }
      dst[doff + o] = c
      o = o + 1usize
      i = i + 1usize
      while i < slen && o < dcap {
        let c2: u8 = src[soff + i]
        if c2 == 61u8 || c2 == 0u8 { break }
        dst[doff + o] = c2
        o = o + 1usize
        i = i + 1usize
      }
    }
  }
  o as i32
}

// Strict RFC 2047 Encoded-Word decoder (=?charset?B/Q?...?=)
fn rfc2047_decode(src: &[u8], soff: usize, slen: usize, dst: &mut [u8], doff: usize, dcap: usize) -> i32 {
  if soff + slen > src.len() || doff + dcap > dst.len() { return ERR_CAPACITY }
  let mut i: usize = 0usize
  let mut o: usize = 0usize
  let mut prev_was_ew: bool = false
  while i < slen {
    // Check if there is WSP between two encoded-words (RFC 2047 Sec 6.2)
    if prev_was_ew && is_wsp(src[soff + i]) {
      let mut ws_end: usize = i
      while ws_end < slen && is_wsp(src[soff + ws_end]) { ws_end = ws_end + 1usize }
      if ws_end + 1usize < slen && src[soff + ws_end] == 61u8 && src[soff + ws_end + 1usize] == 63u8 {
        i = ws_end
      } else {
        while i < ws_end {
          if o >= dcap { return ERR_CAPACITY }
          dst[doff + o] = src[soff + i]
          o = o + 1usize
          i = i + 1usize
        }
        prev_was_ew = false
      }
    } else if i + 1usize < slen && src[soff + i] == 61u8 && src[soff + i + 1usize] == 63u8 {
      // Parse =?charset?enc?text?=
      let cs_start: usize = i + 2usize
      let mut q1: usize = cs_start
      while q1 < slen && src[soff + q1] != 63u8 {
        if is_wsp(src[soff + q1]) || src[soff + q1] < 33u8 { return ERR_BAD_RFC2047 }
        q1 = q1 + 1usize
      }
      if q1 == cs_start || q1 + 3usize >= slen { return ERR_BAD_RFC2047 }
      let enc: u8 = to_lower(src[soff + q1 + 1usize])
      if (enc != 98u8 && enc != 113u8) || src[soff + q1 + 2usize] != 63u8 { return ERR_BAD_RFC2047 }
      let txt_start: usize = q1 + 3usize
      let mut end_pos: usize = txt_start
      let mut found_end: bool = false
      while end_pos + 1usize < slen {
        if src[soff + end_pos] == 63u8 && src[soff + end_pos + 1usize] == 61u8 {
          found_end = true
          break
        }
        if is_wsp(src[soff + end_pos]) || src[soff + end_pos] == 13u8 || src[soff + end_pos] == 10u8 {
          return ERR_BAD_RFC2047
        }
        end_pos = end_pos + 1usize
      }
      if !found_end { return ERR_BAD_RFC2047 }
      let txt_len: usize = end_pos - txt_start
      if enc == 98u8 {
        let dr: i32 = b64_decode_strict(src, soff + txt_start, txt_len, 0usize, dst, doff + o, dcap - o)
        if dr < 0i32 { return ERR_BAD_RFC2047 }
        o = o + (dr as usize)
      } else {
        // Q-encoding: '_' -> ' ', '=XX' -> byte
        let mut qi: usize = 0usize
        while qi < txt_len {
          let qc: u8 = src[soff + txt_start + qi]
          if qc == 95u8 {
            if o >= dcap { return ERR_CAPACITY }
            dst[doff + o] = 32u8
            o = o + 1usize
            qi = qi + 1usize
          } else if qc == 61u8 {
            if qi + 2usize >= txt_len { return ERR_BAD_RFC2047 }
            let hi: i32 = hex_val(src[soff + txt_start + qi + 1usize])
            let lo: i32 = hex_val(src[soff + txt_start + qi + 2usize])
            if hi < 0i32 || lo < 0i32 { return ERR_BAD_RFC2047 }
            if o >= dcap { return ERR_CAPACITY }
            dst[doff + o] = (((hi << 4i32) | lo) & 255i32) as u8
            o = o + 1usize
            qi = qi + 3usize
          } else {
            if o >= dcap { return ERR_CAPACITY }
            dst[doff + o] = qc
            o = o + 1usize
            qi = qi + 1usize
          }
        }
      }
      i = end_pos + 2usize
      prev_was_ew = true
    } else {
      if o >= dcap { return ERR_CAPACITY }
      dst[doff + o] = src[soff + i]
      o = o + 1usize
      i = i + 1usize
      prev_was_ew = false
    }
  }
  o as i32
}

// ============================================================================
// 5. RFC 5322 Headers, Unfolding, Smuggling Defense, Addresses & Filenames
// ============================================================================

fn singleton_header_bit(buf: &[u8], off: usize, len: usize) -> u32 {
  if bytes_eq_str_ci(buf, off, len, "from") { return 1u32 }
  if bytes_eq_str_ci(buf, off, len, "subject") { return 2u32 }
  if bytes_eq_str_ci(buf, off, len, "date") { return 4u32 }
  if bytes_eq_str_ci(buf, off, len, "message-id") { return 8u32 }
  if bytes_eq_str_ci(buf, off, len, "content-length") { return 16u32 }
  if bytes_eq_str_ci(buf, off, len, "content-type") { return 32u32 }
  if bytes_eq_str_ci(buf, off, len, "content-transfer-encoding") { return 64u32 }
  if bytes_eq_str_ci(buf, off, len, "content-disposition") { return 128u32 }
  0u32
}

// Parse header block starting at `soff` within `soff..soff+slen`.
// Outputs:
// - h_noff/h_nlen: header name slices in `src`
// - h_voff/h_vlen: unfolded header value slices in `unfold_buf`
// - out_info[0]=header_count, out_info[1]=body_off, out_info[2]=body_len, out_info[3]=unfold_used
fn parse_header_block(
  src: &[u8], soff: usize, slen: usize,
  unfold_buf: &mut [u8], unfold_start: usize, unfold_cap: usize,
  h_noff: &mut [usize], h_nlen: &mut [usize],
  h_voff: &mut [usize], h_vlen: &mut [usize],
  out_info: &mut [usize]
) -> i32 {
  if soff + slen > src.len() || unfold_start > unfold_cap || unfold_cap > unfold_buf.len() { return ERR_CAPACITY }
  let end: usize = soff + slen
  let mut pos: usize = soff
  let mut hcnt: usize = 0usize
  let mut upos: usize = unfold_start
  let mut seen_mask: u32 = 0u32

  while pos < end {
    // Check for empty line (end of header block)
    if src[pos] == 13u8 {
      if pos + 1usize < end && src[pos + 1usize] == 10u8 {
        pos = pos + 2usize
        break
      }
      return ERR_HEADER_INJECTION
    }
    if src[pos] == 10u8 {
      pos = pos + 1usize
      break
    }

    // Continuation line without a preceding header is invalid
    if is_wsp(src[pos]) { return ERR_HEADER_INJECTION }

    // Find end of this line (0, 10, 13 are all <= 13)
    let line_start: usize = pos
    let mut line_end: usize = pos
    let mut next_pos: usize = end
    while line_end < end {
      let c: u8 = src[line_end]
      if c <= 13u8 {
        if c == 0u8 { return ERR_NUL_BYTE }
        if c == 13u8 {
          if line_end + 1usize < end && src[line_end + 1usize] == 10u8 {
            next_pos = line_end + 2usize
            break
          }
          return ERR_HEADER_INJECTION
        }
        if c == 10u8 {
          next_pos = line_end + 1usize
          break
        }
      }
      line_end = line_end + 1usize
    }

    // Find ':' separator in line
    let mut colon: usize = line_start
    while colon < line_end && src[colon] != 58u8 {
      let nc: u8 = src[colon]
      if nc < 33u8 || nc > 126u8 { return ERR_HEADER_INJECTION }
      colon = colon + 1usize
    }
    if colon == line_start || colon >= line_end { return ERR_HEADER_INJECTION }
    if hcnt >= MAX_HEADERS { return ERR_CAPACITY }

    let n_off: usize = line_start
    let n_len: usize = colon - line_start

    // Duplicate singleton smuggling check
    let sbit: u32 = singleton_header_bit(src, n_off, n_len)
    if sbit != 0u32 {
      if (seen_mask & sbit) != 0u32 { return ERR_DUP_HEADER }
      seen_mask = seen_mask | sbit
    }

    // Skip optional leading WSP after ':'
    let mut v_start: usize = colon + 1usize
    while v_start < line_end && is_wsp(src[v_start]) { v_start = v_start + 1usize }
    let v_out_start: usize = upos
    let v1_len: usize = line_end - v_start
    if upos + v1_len > unfold_cap { return ERR_CAPACITY }
    let _c1: usize = copy_bytes(unfold_buf, upos, src, v_start, v1_len)
    upos = upos + v1_len
    pos = next_pos

    // Unfold any continuation lines (RFC 5322 Sec 2.2.3: remove CRLF/LF, keep WSP)
    while pos < end && is_wsp(src[pos]) {
      let cl_start: usize = pos
      let mut cl_end: usize = pos
      let mut cl_next: usize = end
      while cl_end < end {
        let cc: u8 = src[cl_end]
        if cc <= 13u8 {
          if cc == 0u8 { return ERR_NUL_BYTE }
          if cc == 13u8 {
            if cl_end + 1usize < end && src[cl_end + 1usize] == 10u8 {
              cl_next = cl_end + 2usize
              break
            }
            return ERR_HEADER_INJECTION
          }
          if cc == 10u8 {
            cl_next = cl_end + 1usize
            break
          }
        }
        cl_end = cl_end + 1usize
      }
      let cl_len: usize = cl_end - cl_start
      if upos + cl_len > unfold_cap { return ERR_CAPACITY }
      let _c2: usize = copy_bytes(unfold_buf, upos, src, cl_start, cl_len)
      upos = upos + cl_len
      pos = cl_next
    }

    // Trim trailing WSP from unfolded value (CR/LF already excluded by line scanners above)
    let mut v_out_end: usize = upos
    while v_out_end > v_out_start && is_wsp(unfold_buf[v_out_end - 1usize]) {
      v_out_end = v_out_end - 1usize
    }

    h_noff[hcnt] = n_off
    h_nlen[hcnt] = n_len
    h_voff[hcnt] = v_out_start
    h_vlen[hcnt] = v_out_end - v_out_start
    hcnt = hcnt + 1usize
  }

  out_info[0usize] = hcnt
  out_info[1usize] = pos
  out_info[2usize] = end - pos
  out_info[3usize] = upos
  OK
}

fn find_header_ci(
  src: &[u8], hcnt: usize, h_noff: &[usize], h_nlen: &[usize], lower_name: str
) -> i32 {
  let mut i: usize = 0usize
  while i < hcnt {
    if bytes_eq_str_ci(src, h_noff[i], h_nlen[i], lower_name) { return i as i32 }
    i = i + 1usize
  }
  -1i32
}

// Validate single addr-spec local@domain
fn validate_addr_spec(buf: &[u8], off: usize, len: usize) -> bool {
  if len < 3usize || off + len > buf.len() { return false }
  let mut at_pos: usize = len
  let mut i: usize = 0usize
  while i < len {
    let c: u8 = buf[off + i]
    if c <= 32u8 || c >= 127u8 || c == 60u8 || c == 62u8 || c == 44u8 { return false }
    if c == 64u8 {
      if at_pos < len { return false } // duplicate '@'
      at_pos = i
    }
    i = i + 1usize
  }
  if at_pos == 0usize || at_pos + 1usize >= len { return false }
  true
}

// Parse RFC 5322 comma-separated address list; returns address count or < 0 on error
// Folds normalized lowercased emails into digest_out[0]
fn parse_address_list(buf: &[u8], off: usize, len: usize, tmp: &mut [u8], digest_out: &mut [u64]) -> i32 {
  if off + len > buf.len() { return ERR_CAPACITY }
  let mut pos: usize = 0usize
  let mut count: usize = 0usize
  let mut dig: u64 = digest_out[0usize]

  while pos < len {
    while pos < len && is_wsp(buf[off + pos]) { pos = pos + 1usize }
    if pos >= len { break }
    // Scan one mailbox up to unquoted ','
    let seg_start: usize = pos
    let mut in_q: bool = false
    let mut in_ang: bool = false
    let mut lt_pos: usize = len + 1usize
    let mut gt_pos: usize = len + 1usize
    while pos < len {
      let c: u8 = buf[off + pos]
      if c == 13u8 || c == 10u8 || c == 0u8 { return ERR_BAD_ADDRESS }
      if in_q {
        if c == 92u8 {
          if pos + 1usize >= len { return ERR_BAD_ADDRESS }
          pos = pos + 2usize
        } else {
          if c == 34u8 { in_q = false }
          pos = pos + 1usize
        }
      } else {
        if c == 34u8 { in_q = true; pos = pos + 1usize }
        else if c == 60u8 {
          if in_ang || lt_pos <= len { return ERR_BAD_ADDRESS }
          in_ang = true
          lt_pos = pos
          pos = pos + 1usize
        } else if c == 62u8 {
          if !in_ang { return ERR_BAD_ADDRESS }
          in_ang = false
          gt_pos = pos
          pos = pos + 1usize
        } else if c == 44u8 && !in_ang {
          break
        } else {
          pos = pos + 1usize
        }
      }
    }
    if in_q || in_ang { return ERR_BAD_ADDRESS }
    let mut seg_end: usize = pos
    while seg_end > seg_start && is_wsp(buf[off + seg_end - 1usize]) { seg_end = seg_end - 1usize }
    if seg_end == seg_start { return ERR_BAD_ADDRESS }

    if lt_pos <= len {
      if gt_pos > len || gt_pos <= lt_pos + 1usize { return ERR_BAD_ADDRESS }
      // Ensure nothing non-WSP after '>'
      let mut tail: usize = gt_pos + 1usize
      while tail < seg_end {
        if !is_wsp(buf[off + tail]) { return ERR_BAD_ADDRESS }
        tail = tail + 1usize
      }
      // Decode display name if present (supports RFC 2047)
      let mut dn_end: usize = lt_pos
      while dn_end > seg_start && is_wsp(buf[off + dn_end - 1usize]) { dn_end = dn_end - 1usize }
      if dn_end > seg_start {
        let dr: i32 = rfc2047_decode(buf, off + seg_start, dn_end - seg_start, tmp, 0usize, tmp.len())
        if dr < 0i32 { return dr }
        dig = fnv_slice(dig, tmp, 0usize, dr as usize)
      }
      let a_off: usize = off + lt_pos + 1usize
      let a_len: usize = gt_pos - (lt_pos + 1usize)
      if !validate_addr_spec(buf, a_off, a_len) { return ERR_BAD_ADDRESS }
      for k in 0usize..a_len { dig = fnv_byte(dig, to_lower(buf[a_off + k])) }
    } else {
      let a_off: usize = off + seg_start
      let a_len: usize = seg_end - seg_start
      if !validate_addr_spec(buf, a_off, a_len) { return ERR_BAD_ADDRESS }
      for k in 0usize..a_len { dig = fnv_byte(dig, to_lower(buf[a_off + k])) }
    }
    dig = fnv_byte(dig, 44u8)
    count = count + 1usize
    if pos < len && buf[off + pos] == 44u8 {
      pos = pos + 1usize
      // Trailing comma without next address is invalid
      let mut peek: usize = pos
      while peek < len && is_wsp(buf[off + peek]) { peek = peek + 1usize }
      if peek >= len { return ERR_BAD_ADDRESS }
    }
  }
  if count == 0usize { return ERR_BAD_ADDRESS }
  digest_out[0usize] = dig
  count as i32
}

// Fail-closed attachment filename sanitizer: blocks ../, /, \, NUL, control chars
fn sanitize_filename(buf: &[u8], off: usize, len: usize) -> i32 {
  if len == 0usize || off + len > buf.len() { return ERR_PATH_TRAVERSAL }
  let mut i: usize = 0usize
  while i < len {
    let c: u8 = buf[off + i]
    if c < 32u8 || c >= 127u8 || c == 47u8 || c == 92u8 { return ERR_PATH_TRAVERSAL }
    if c == 46u8 && i + 1usize < len && buf[off + i + 1usize] == 46u8 { return ERR_PATH_TRAVERSAL }
    i = i + 1usize
  }
  if len == 1usize && buf[off] == 46u8 { return ERR_PATH_TRAVERSAL }
  OK
}

// Extract parameter value from header value like `multipart/mixed; boundary="abc"`
// Writes unquoted parameter value into `out[0..]` and returns length (>=0) or -1 if absent, < -1 on error
fn extract_header_param(
  val: &[u8], voff: usize, vlen: usize, param_lower: str,
  out: &mut [u8], ocap: usize
) -> i32 {
  if voff + vlen > val.len() || ocap > out.len() { return ERR_CAPACITY }
  let mut pos: usize = 0usize
  // Skip main value before first ';'
  while pos < vlen && val[voff + pos] != 59u8 { pos = pos + 1usize }
  while pos < vlen {
    if val[voff + pos] == 59u8 { pos = pos + 1usize }
    while pos < vlen && is_wsp(val[voff + pos]) { pos = pos + 1usize }
    if pos >= vlen { break }
    let k_start: usize = pos
    while pos < vlen && val[voff + pos] != 61u8 && val[voff + pos] != 59u8 { pos = pos + 1usize }
    let mut k_end: usize = pos
    while k_end > k_start && is_wsp(val[voff + k_end - 1usize]) { k_end = k_end - 1usize }
    if pos >= vlen || val[voff + pos] != 61u8 {
      continue
    }
    pos = pos + 1usize // skip '='
    while pos < vlen && is_wsp(val[voff + pos]) { pos = pos + 1usize }
    let matched: bool = bytes_eq_str_ci(val, voff + k_start, k_end - k_start, param_lower)
    let mut olen: usize = 0usize
    if pos < vlen && val[voff + pos] == 34u8 {
      pos = pos + 1usize
      let mut closed: bool = false
      while pos < vlen {
        let c: u8 = val[voff + pos]
        if c == 92u8 && pos + 1usize < vlen {
          if matched {
            if olen >= ocap { return ERR_CAPACITY }
            out[olen] = val[voff + pos + 1usize]
            olen = olen + 1usize
          }
          pos = pos + 2usize
        } else if c == 34u8 {
          closed = true
          pos = pos + 1usize
          break
        } else {
          if matched {
            if olen >= ocap { return ERR_CAPACITY }
            out[olen] = c
            olen = olen + 1usize
          }
          pos = pos + 1usize
        }
      }
      if !closed { return ERR_HEADER_INJECTION }
      while pos < vlen && val[voff + pos] != 59u8 { pos = pos + 1usize }
    } else {
      let vs: usize = pos
      while pos < vlen && val[voff + pos] != 59u8 { pos = pos + 1usize }
      let mut ve: usize = pos
      while ve > vs && is_wsp(val[voff + ve - 1usize]) { ve = ve - 1usize }
      if matched {
        olen = ve - vs
        if olen > ocap { return ERR_CAPACITY }
        let _c: usize = copy_bytes(out, 0usize, val, voff + vs, olen)
      }
    }
    if matched { return olen as i32 }
  }
  -1i32
}

// ============================================================================
// 6. RFC 6376 DKIM relaxed/relaxed Canonicalization & SHA-256 bh= Verifier
// ============================================================================

// RFC 6376 Section 3.4.4 relaxed body canonicalization
fn dkim_canon_body_relaxed(
  body: &[u8], boff: usize, blen: usize,
  out: &mut [u8], ocap: usize
) -> i32 {
  if boff + blen > body.len() || ocap > out.len() { return ERR_CAPACITY }
  let mut pos: usize = 0usize
  let mut opos: usize = 0usize
  let mut last_nonempty_end: usize = 0usize

  while pos < blen {
    let line_start_out: usize = opos
    let mut in_wsp: bool = false
    let mut has_non_wsp: bool = false
    while pos < blen {
      let c: u8 = body[boff + pos]
      if c > 32u8 {
        if in_wsp {
          if opos >= ocap { return ERR_CAPACITY }
          out[opos] = 32u8
          opos = opos + 1usize
          in_wsp = false
        }
        if opos >= ocap { return ERR_CAPACITY }
        out[opos] = c
        opos = opos + 1usize
        pos = pos + 1usize
        // Tight inner copy of printable non-space bytes (4-byte SWAR fast path, all bytes in [33..127])
        while pos + 4usize <= blen && opos + 4usize <= ocap {
          let w: u32 = load_le32(body, boff + pos)
          if ((w & 0x80808080u32) != 0u32) || (((wrapping_sub(w, 0x21212121u32)) & 0x80808080u32) != 0u32) { break }
          store_le32(out, opos, w)
          opos = opos + 4usize
          pos = pos + 4usize
        }
        while pos < blen {
          let c2: u8 = body[boff + pos]
          if c2 <= 32u8 { break }
          if opos >= ocap { return ERR_CAPACITY }
          out[opos] = c2
          opos = opos + 1usize
          pos = pos + 1usize
        }
        has_non_wsp = true
      } else if c == 32u8 || c == 9u8 {
        in_wsp = true
        pos = pos + 1usize
      } else if c == 13u8 {
        if pos + 1usize < blen && body[boff + pos + 1usize] == 10u8 {
          pos = pos + 2usize
        } else {
          pos = pos + 1usize
        }
        break
      } else if c == 10u8 {
        pos = pos + 1usize
        break
      } else {
        if in_wsp {
          if opos >= ocap { return ERR_CAPACITY }
          out[opos] = 32u8
          opos = opos + 1usize
          in_wsp = false
        }
        if opos >= ocap { return ERR_CAPACITY }
        out[opos] = c
        opos = opos + 1usize
        has_non_wsp = true
        pos = pos + 1usize
      }
    }
    // Trailing WSP on line is ignored (in_wsp discarded)
    if opos + 2usize > ocap { return ERR_CAPACITY }
    out[opos] = 13u8
    out[opos + 1usize] = 10u8
    opos = opos + 2usize
    if has_non_wsp {
      last_nonempty_end = opos
    }
    let _unused: usize = line_start_out
  }
  last_nonempty_end as i32
}

// RFC 6376 Section 3.4.2 relaxed header canonicalization (appends to out[opos..])
fn dkim_canon_header_relaxed(
  name: &[u8], noff: usize, nlen: usize,
  val: &[u8], voff: usize, vlen: usize,
  append_crlf: bool,
  out: &mut [u8], opos: usize, ocap: usize
) -> i32 {
  if noff + nlen > name.len() || voff + vlen > val.len() || ocap > out.len() { return ERR_CAPACITY }
  let mut p: usize = opos
  let mut ne: usize = nlen
  while ne > 0usize && is_wsp(name[noff + ne - 1usize]) { ne = ne - 1usize }
  if p + ne + 1usize > ocap { return ERR_CAPACITY }
  let mut i: usize = 0usize
  while i < ne {
    out[p] = to_lower(name[noff + i])
    p = p + 1usize
    i = i + 1usize
  }
  out[p] = 58u8 // ':'
  p = p + 1usize

  let mut vs: usize = 0usize
  while vs < vlen && is_wsp(val[voff + vs]) { vs = vs + 1usize }
  let mut ve: usize = vlen
  while ve > vs && is_wsp(val[voff + ve - 1usize]) { ve = ve - 1usize }
  let mut in_wsp: bool = false
  let mut vi: usize = vs
  while vi < ve {
    let c: u8 = val[voff + vi]
    if is_wsp(c) {
      in_wsp = true
    } else {
      if in_wsp {
        if p >= ocap { return ERR_CAPACITY }
        out[p] = 32u8
        p = p + 1usize
        in_wsp = false
      }
      if p >= ocap { return ERR_CAPACITY }
      out[p] = c
      p = p + 1usize
    }
    vi = vi + 1usize
  }
  if append_crlf {
    if p + 2usize > ocap { return ERR_CAPACITY }
    out[p] = 13u8
    out[p + 1usize] = 10u8
    p = p + 2usize
  }
  p as i32
}

// Parse DKIM-Signature tag=value list and verify bh= against SHA-256(relaxed_body).
// Also computes canonicalized signed header hash into hdr_hash_out[0..32].
fn dkim_verify_message(
  src: &[u8], body_off: usize, body_len: usize,
  unfold_buf: &[u8], hcnt: usize,
  h_noff: &[usize], h_nlen: &[usize], h_voff: &[usize], h_vlen: &[usize],
  dkim_idx: usize,
  c32: &mut [u32], cbu: &mut [u8], canon_buf: &mut [u8],
  bh_dig_out: &mut [u8], hdr_dig_out: &mut [u8]
) -> i32 {
  let dv_off: usize = h_voff[dkim_idx]
  let dv_len: usize = h_vlen[dkim_idx]
  if dv_off + dv_len > unfold_buf.len() { return ERR_CAPACITY }

  let mut has_v: bool = false
  let mut has_a: bool = false
  let mut has_d: bool = false
  let mut has_s: bool = false
  let mut has_h: bool = false
  let mut has_bh: bool = false
  let mut has_b: bool = false
  let mut h_tag_off: usize = 0usize
  let mut h_tag_len: usize = 0usize
  let mut bh_tag_off: usize = 0usize
  let mut bh_tag_len: usize = 0usize
  let mut b_val_start: usize = 0usize
  let mut b_val_end: usize = 0usize

  let mut pos: usize = 0usize
  while pos < dv_len {
    while pos < dv_len && is_wsp(unfold_buf[dv_off + pos]) { pos = pos + 1usize }
    if pos >= dv_len { break }
    let ks: usize = pos
    while pos < dv_len && unfold_buf[dv_off + pos] != 61u8 && unfold_buf[dv_off + pos] != 59u8 { pos = pos + 1usize }
    let mut ke: usize = pos
    while ke > ks && is_wsp(unfold_buf[dv_off + ke - 1usize]) { ke = ke - 1usize }
    if pos >= dv_len || unfold_buf[dv_off + pos] != 61u8 || ke == ks { return ERR_BAD_DKIM }
    pos = pos + 1usize
    while pos < dv_len && is_wsp(unfold_buf[dv_off + pos]) { pos = pos + 1usize }
    let vs: usize = pos
    while pos < dv_len && unfold_buf[dv_off + pos] != 59u8 { pos = pos + 1usize }
    let mut ve: usize = pos
    while ve > vs && is_wsp(unfold_buf[dv_off + ve - 1usize]) { ve = ve - 1usize }
    if pos < dv_len && unfold_buf[dv_off + pos] == 59u8 { pos = pos + 1usize }

    let kl: usize = ke - ks
    let vl: usize = ve - vs
    if bytes_eq_str(unfold_buf, dv_off + ks, kl, "v") {
      if !bytes_eq_str(unfold_buf, dv_off + vs, vl, "1") { return ERR_BAD_DKIM }
      has_v = true
    } else if bytes_eq_str(unfold_buf, dv_off + ks, kl, "a") {
      if !bytes_eq_str_ci(unfold_buf, dv_off + vs, vl, "rsa-sha256") &&
         !bytes_eq_str_ci(unfold_buf, dv_off + vs, vl, "ed25519-sha256") {
        return ERR_BAD_DKIM
      }
      has_a = true
    } else if bytes_eq_str(unfold_buf, dv_off + ks, kl, "c") {
      if !bytes_eq_str_ci(unfold_buf, dv_off + vs, vl, "relaxed/relaxed") &&
         !bytes_eq_str_ci(unfold_buf, dv_off + vs, vl, "relaxed") {
        return ERR_BAD_DKIM
      }
    } else if bytes_eq_str(unfold_buf, dv_off + ks, kl, "d") {
      if vl == 0usize { return ERR_BAD_DKIM }
      has_d = true
    } else if bytes_eq_str(unfold_buf, dv_off + ks, kl, "s") {
      if vl == 0usize { return ERR_BAD_DKIM }
      has_s = true
    } else if bytes_eq_str(unfold_buf, dv_off + ks, kl, "h") {
      if vl == 0usize { return ERR_BAD_DKIM }
      h_tag_off = dv_off + vs
      h_tag_len = vl
      has_h = true
    } else if bytes_eq_str(unfold_buf, dv_off + ks, kl, "bh") {
      if vl == 0usize { return ERR_BAD_DKIM }
      bh_tag_off = dv_off + vs
      bh_tag_len = vl
      has_bh = true
    } else if bytes_eq_str(unfold_buf, dv_off + ks, kl, "b") {
      b_val_start = vs
      b_val_end = ve
      has_b = true
    }
  }

  if !has_v || !has_a || !has_d || !has_s || !has_h || !has_bh || !has_b { return ERR_BAD_DKIM }

  // 1. Canonicalize body (relaxed) and compute SHA-256
  let clen: i32 = dkim_canon_body_relaxed(src, body_off, body_len, canon_buf, MAX_CANON_BUF)
  if clen < 0i32 { return clen }
  sha256_ctx(c32, cbu, canon_buf, 0usize, clen as usize, bh_dig_out, 0usize)

  // Decode bh= (strict base64 with optional FWS) -> must be 32 bytes and match bh_dig_out
  let bh_dec: i32 = b64_decode_strict(unfold_buf, bh_tag_off, bh_tag_len, 2usize, cbu, 128usize, 40usize)
  if bh_dec != 32i32 { return ERR_BAD_DKIM }
  if !ct_eq_32(bh_dig_out, 0usize, cbu, 128usize) { return ERR_DKIM_BH_MISMATCH }

  // 2. Canonicalize signed headers listed in h= (colon-separated) + stripped DKIM-Signature
  let mut hpos: usize = 0usize
  let mut hp: usize = 0usize
  while hp < h_tag_len {
    let mut hs: usize = hp
    while hs < h_tag_len && is_wsp(unfold_buf[h_tag_off + hs]) { hs = hs + 1usize }
    let mut he: usize = hs
    while he < h_tag_len && unfold_buf[h_tag_off + he] != 58u8 { he = he + 1usize }
    let next_hp: usize = if he < h_tag_len { he + 1usize } else { h_tag_len }
    while he > hs && is_wsp(unfold_buf[h_tag_off + he - 1usize]) { he = he - 1usize }
    if he > hs {
      // Find matching header in h_noff/h_nlen (bottom-up per RFC 6376)
      let mut hi: usize = hcnt
      while hi > 0usize {
        hi = hi - 1usize
        if bytes_eq_ci(src, h_noff[hi], h_nlen[hi], unfold_buf, h_tag_off + hs, he - hs) {
          let np: i32 = dkim_canon_header_relaxed(
            src, h_noff[hi], h_nlen[hi],
            unfold_buf, h_voff[hi], h_vlen[hi],
            true, canon_buf, hpos, MAX_CANON_BUF
          )
          if np < 0i32 { return np }
          hpos = np as usize
          break
        }
      }
    }
    hp = next_hp
  }

  // Append canonicalized DKIM-Signature with b= value stripped and NO trailing CRLF
  let s_len: usize = dv_len - (b_val_end - b_val_start)
  if s_len > 1024usize || cbu.len() < 1200usize { return ERR_CAPACITY }
  let _c1: usize = copy_bytes(cbu, 168usize, unfold_buf, dv_off, b_val_start)
  let _c2: usize = copy_bytes(cbu, 168usize + b_val_start, unfold_buf, dv_off + b_val_end, dv_len - b_val_end)
  let np_sig: i32 = dkim_canon_header_relaxed(
    src, h_noff[dkim_idx], h_nlen[dkim_idx],
    cbu, 168usize, s_len,
    false, canon_buf, hpos, MAX_CANON_BUF
  )
  if np_sig < 0i32 { return np_sig }
  sha256_ctx(c32, cbu, canon_buf, 0usize, np_sig as usize, hdr_dig_out, 0usize)
  OK
}

// ============================================================================
// 7. RFC 7208 SPF & RFC 7489 DMARC Policy Parsers
// ============================================================================

fn validate_ipv4_cidr(buf: &[u8], off: usize, len: usize) -> bool {
  if len == 0usize || off + len > buf.len() { return false }
  let mut pos: usize = 0usize
  let mut octets: usize = 0usize
  while octets < 4usize {
    if pos >= len { return false }
    let mut val: u32 = 0u32
    let mut digits: usize = 0usize
    while pos < len && buf[off + pos] >= 48u8 && buf[off + pos] <= 57u8 {
      val = val * 10u32 + ((buf[off + pos] - 48u8) as u32)
      digits = digits + 1usize
      if digits > 3usize || val > 255u32 { return false }
      pos = pos + 1usize
    }
    if digits == 0usize { return false }
    octets = octets + 1usize
    if octets < 4usize {
      if pos >= len || buf[off + pos] != 46u8 { return false }
      pos = pos + 1usize
    }
  }
  if pos == len { return true }
  if buf[off + pos] != 47u8 { return false }
  pos = pos + 1usize
  if pos >= len { return false }
  let mut pfx: u32 = 0u32
  let mut pd: usize = 0usize
  while pos < len {
    let c: u8 = buf[off + pos]
    if c < 48u8 || c > 57u8 { return false }
    pfx = pfx * 10u32 + ((c - 48u8) as u32)
    pd = pd + 1usize
    if pd > 2usize || pfx > 32u32 { return false }
    pos = pos + 1usize
  }
  true
}

fn validate_ipv6_cidr(buf: &[u8], off: usize, len: usize) -> bool {
  if len < 2usize || off + len > buf.len() { return false }
  let mut pos: usize = 0usize
  let mut colons: usize = 0usize
  while pos < len && buf[off + pos] != 47u8 {
    let c: u8 = buf[off + pos]
    if c == 58u8 { colons = colons + 1usize }
    else if hex_val(c) < 0i32 && c != 46u8 { return false }
    pos = pos + 1usize
  }
  if colons < 2usize { return false }
  if pos == len { return true }
  pos = pos + 1usize
  if pos >= len { return false }
  let mut pfx: u32 = 0u32
  let mut pd: usize = 0usize
  while pos < len {
    let c: u8 = buf[off + pos]
    if c < 48u8 || c > 57u8 { return false }
    pfx = pfx * 10u32 + ((c - 48u8) as u32)
    pd = pd + 1usize
    if pd > 3usize || pfx > 128u32 { return false }
    pos = pos + 1usize
  }
  true
}

// RFC 7208 SPF parser: enforces v=spf1, valid mechanisms/qualifiers, and <= 10 DNS lookups
// out_meta[0]=term_count, out_meta[1]=dns_lookups, out_meta[2]=all_qual (0=none,1='+',2='-',3='~',4='?')
fn parse_spf_policy(buf: &[u8], off: usize, len: usize, out_meta: &mut [usize]) -> i32 {
  if off + len > buf.len() || out_meta.len() < 3usize { return ERR_CAPACITY }
  let mut pos: usize = 0usize
  while pos < len && is_wsp(buf[off + pos]) { pos = pos + 1usize }
  if !bytes_starts_ci(buf, off + pos, len - pos, "v=spf1") { return ERR_BAD_SPF }
  pos = pos + 6usize
  if pos < len && !is_wsp(buf[off + pos]) { return ERR_BAD_SPF }

  let mut terms: usize = 0usize
  let mut lookups: usize = 0usize
  let mut all_q: usize = 0usize
  let mut has_redir: bool = false
  let mut has_exp: bool = false

  while pos < len {
    while pos < len && is_wsp(buf[off + pos]) { pos = pos + 1usize }
    if pos >= len { break }
    let ts: usize = pos
    while pos < len && !is_wsp(buf[off + pos]) { pos = pos + 1usize }
    let te: usize = pos
    let tl: usize = te - ts
    terms = terms + 1usize

    // Check modifier (contains '=' before any ':')
    let mut eq_pos: usize = tl
    let mut k: usize = 0usize
    while k < tl {
      if buf[off + ts + k] == 61u8 { eq_pos = k; break }
      if buf[off + ts + k] == 58u8 || buf[off + ts + k] == 47u8 { break }
      k = k + 1usize
    }
    if eq_pos < tl {
      if bytes_eq_str_ci(buf, off + ts, eq_pos, "redirect") {
        if has_redir || eq_pos + 1usize >= tl { return ERR_BAD_SPF }
        has_redir = true
        lookups = lookups + 1usize
      } else if bytes_eq_str_ci(buf, off + ts, eq_pos, "exp") {
        if has_exp || eq_pos + 1usize >= tl { return ERR_BAD_SPF }
        has_exp = true
      } else {
        return ERR_BAD_SPF
      }
    } else {
      let mut ms: usize = ts
      let mut qual: usize = 1usize // '+'
      let c0: u8 = buf[off + ms]
      if c0 == 43u8 { qual = 1usize; ms = ms + 1usize }
      else if c0 == 45u8 { qual = 2usize; ms = ms + 1usize }
      else if c0 == 126u8 { qual = 3usize; ms = ms + 1usize }
      else if c0 == 63u8 { qual = 4usize; ms = ms + 1usize }
      if ms >= te { return ERR_BAD_SPF }
      let mut mn_end: usize = ms
      while mn_end < te && buf[off + mn_end] != 58u8 && buf[off + mn_end] != 47u8 {
        mn_end = mn_end + 1usize
      }
      let mn_len: usize = mn_end - ms
      let has_colon: bool = mn_end < te && buf[off + mn_end] == 58u8
      let arg_off: usize = off + mn_end + 1usize
      let arg_len: usize = if mn_end < te { te - mn_end - 1usize } else { 0usize }

      if bytes_eq_str_ci(buf, off + ms, mn_len, "all") {
        if mn_end != te { return ERR_BAD_SPF }
        all_q = qual
      } else if bytes_eq_str_ci(buf, off + ms, mn_len, "ip4") {
        if !has_colon || !validate_ipv4_cidr(buf, arg_off, arg_len) { return ERR_BAD_SPF }
      } else if bytes_eq_str_ci(buf, off + ms, mn_len, "ip6") {
        if !has_colon || !validate_ipv6_cidr(buf, arg_off, arg_len) { return ERR_BAD_SPF }
      } else if bytes_eq_str_ci(buf, off + ms, mn_len, "include") {
        if !has_colon || arg_len == 0usize { return ERR_BAD_SPF }
        lookups = lookups + 1usize
      } else if bytes_eq_str_ci(buf, off + ms, mn_len, "exists") {
        if !has_colon || arg_len == 0usize { return ERR_BAD_SPF }
        lookups = lookups + 1usize
      } else if bytes_eq_str_ci(buf, off + ms, mn_len, "a") ||
                bytes_eq_str_ci(buf, off + ms, mn_len, "mx") ||
                bytes_eq_str_ci(buf, off + ms, mn_len, "ptr") {
        if has_colon && arg_len == 0usize { return ERR_BAD_SPF }
        lookups = lookups + 1usize
      } else {
        return ERR_BAD_SPF
      }
    }
    if lookups > 10usize { return ERR_SPF_LOOKUP_LIMIT }
  }

  out_meta[0usize] = terms
  out_meta[1usize] = lookups
  out_meta[2usize] = all_q
  OK
}

// RFC 7489 DMARC policy parser
// out_meta[0]=p (1=none,2=quarantine,3=reject), out_meta[1]=sp, out_meta[2]=pct, out_meta[3]=has_rua
fn parse_dmarc_policy(buf: &[u8], off: usize, len: usize, out_meta: &mut [usize]) -> i32 {
  if off + len > buf.len() || out_meta.len() < 4usize { return ERR_CAPACITY }
  let mut pos: usize = 0usize
  let mut tag_idx: usize = 0usize
  let mut seen_mask: u32 = 0u32
  let mut pol: usize = 0usize
  let mut sp: usize = 0usize
  let mut pct: usize = 100usize
  let mut has_rua: usize = 0usize
  let mut u_out: [u64; 1] = [0u64]

  while pos < len {
    while pos < len && is_wsp(buf[off + pos]) { pos = pos + 1usize }
    if pos >= len { break }
    let ks: usize = pos
    while pos < len && buf[off + pos] != 61u8 && buf[off + pos] != 59u8 { pos = pos + 1usize }
    let mut ke: usize = pos
    while ke > ks && is_wsp(buf[off + ke - 1usize]) { ke = ke - 1usize }
    if pos >= len || buf[off + pos] != 61u8 || ke == ks { return ERR_BAD_DMARC }
    pos = pos + 1usize
    while pos < len && is_wsp(buf[off + pos]) { pos = pos + 1usize }
    let vs: usize = pos
    while pos < len && buf[off + pos] != 59u8 { pos = pos + 1usize }
    let mut ve: usize = pos
    while ve > vs && is_wsp(buf[off + ve - 1usize]) { ve = ve - 1usize }
    if pos < len && buf[off + pos] == 59u8 { pos = pos + 1usize }

    let kl: usize = ke - ks
    let vl: usize = ve - vs
    if tag_idx == 0usize {
      if !bytes_eq_str(buf, off + ks, kl, "v") || !bytes_eq_str(buf, off + vs, vl, "DMARC1") {
        return ERR_BAD_DMARC
      }
      seen_mask = seen_mask | 1u32
    } else if bytes_eq_str(buf, off + ks, kl, "p") {
      if (seen_mask & 2u32) != 0u32 { return ERR_BAD_DMARC }
      seen_mask = seen_mask | 2u32
      if bytes_eq_str_ci(buf, off + vs, vl, "none") { pol = DMARC_NONE }
      else if bytes_eq_str_ci(buf, off + vs, vl, "quarantine") { pol = DMARC_QUARANTINE }
      else if bytes_eq_str_ci(buf, off + vs, vl, "reject") { pol = DMARC_REJECT }
      else { return ERR_BAD_DMARC }
    } else if bytes_eq_str(buf, off + ks, kl, "sp") {
      if (seen_mask & 4u32) != 0u32 { return ERR_BAD_DMARC }
      seen_mask = seen_mask | 4u32
      if bytes_eq_str_ci(buf, off + vs, vl, "none") { sp = DMARC_NONE }
      else if bytes_eq_str_ci(buf, off + vs, vl, "quarantine") { sp = DMARC_QUARANTINE }
      else if bytes_eq_str_ci(buf, off + vs, vl, "reject") { sp = DMARC_REJECT }
      else { return ERR_BAD_DMARC }
    } else if bytes_eq_str(buf, off + ks, kl, "pct") {
      if (seen_mask & 8u32) != 0u32 { return ERR_BAD_DMARC }
      seen_mask = seen_mask | 8u32
      if !parse_u64_strict(buf, off + vs, vl, &mut u_out) || u_out[0usize] > 100u64 {
        return ERR_BAD_DMARC
      }
      pct = u_out[0usize] as usize
    } else if bytes_eq_str(buf, off + ks, kl, "adkim") || bytes_eq_str(buf, off + ks, kl, "aspf") {
      if !bytes_eq_str_ci(buf, off + vs, vl, "r") && !bytes_eq_str_ci(buf, off + vs, vl, "s") {
        return ERR_BAD_DMARC
      }
    } else if bytes_eq_str(buf, off + ks, kl, "rua") || bytes_eq_str(buf, off + ks, kl, "ruf") {
      if !bytes_starts_ci(buf, off + vs, vl, "mailto:") || vl <= 7usize { return ERR_BAD_DMARC }
      if bytes_eq_str(buf, off + ks, kl, "rua") { has_rua = 1usize }
    } else if bytes_eq_str(buf, off + ks, kl, "ri") {
      if !parse_u64_strict(buf, off + vs, vl, &mut u_out) || u_out[0usize] == 0u64 {
        return ERR_BAD_DMARC
      }
    } else if bytes_eq_str(buf, off + ks, kl, "fo") {
      if vl == 0usize { return ERR_BAD_DMARC }
    } else {
      return ERR_BAD_DMARC
    }
    tag_idx = tag_idx + 1usize
  }

  if (seen_mask & 1u32) == 0u32 || (seen_mask & 2u32) == 0u32 { return ERR_BAD_DMARC }
  if sp == 0usize { sp = pol }
  out_meta[0usize] = pol
  out_meta[1usize] = sp
  out_meta[2usize] = pct
  out_meta[3usize] = has_rua
  OK
}

// ============================================================================
// 8. RFC 2045/2046 Nested Multipart MIME Parser + Full Message Pipeline
// ============================================================================

fn validate_boundary(b: &[u8], len: usize) -> bool {
  if len == 0usize || len > 70usize || len > b.len() { return false }
  if b[len - 1usize] == 32u8 { return false }
  let mut i: usize = 0usize
  while i < len {
    let c: u8 = b[i]
    if c < 32u8 || c >= 127u8 { return false }
    i = i + 1usize
  }
  true
}

// Check if line starting at `pos` inside `src[0..end]` is `--<bnd>` or `--<bnd>--`.
// Returns: 0 = not boundary, 1 = opening/next boundary, 2 = closing boundary (`--bnd--`).
// Sets next_line_out[0] to start of next line after boundary line.
fn match_boundary_line(
  src: &[u8], pos: usize, end: usize,
  bnd: &[u8], boff: usize, blen: usize,
  next_line_out: &mut [usize]
) -> i32 {
  if pos + 2usize + blen > end { return 0i32 }
  if src[pos] != 45u8 || src[pos + 1usize] != 45u8 { return 0i32 }
  if !bytes_eq_exact(src, pos + 2usize, blen, bnd, boff, blen) { return 0i32 }
  let mut p: usize = pos + 2usize + blen
  let mut kind: i32 = 1i32
  if p + 1usize < end && src[p] == 45u8 && src[p + 1usize] == 45u8 {
    kind = 2i32
    p = p + 2usize
  }
  while p < end && is_wsp(src[p]) { p = p + 1usize }
  if p == end {
    next_line_out[0usize] = end
    return kind
  }
  if src[p] == 13u8 && p + 1usize < end && src[p + 1usize] == 10u8 {
    next_line_out[0usize] = p + 2usize
    return kind
  }
  if src[p] == 10u8 {
    next_line_out[0usize] = p + 1usize
    return kind
  }
  0i32
}

// Find next boundary line starting at or after `search_pos` inside `src[0..end]`.
// Returns kind (1 or 2), or 0 if not found.
// out_pos[0] = end of preceding part (excluding the CRLF/LF before `--bnd`),
// out_pos[1] = start of line after the boundary delimiter.
fn find_next_boundary(
  src: &[u8], start_pos: usize, end: usize, allow_at_start: bool,
  bnd: &[u8], boff: usize, blen: usize,
  out_pos: &mut [usize]
) -> i32 {
  let mut nl: [usize; 1] = [0usize]
  if allow_at_start {
    let k0: i32 = match_boundary_line(src, start_pos, end, bnd, boff, blen, &mut nl)
    if k0 != 0i32 {
      out_pos[0usize] = start_pos
      out_pos[1usize] = nl[0usize]
      return k0
    }
  }
  let mut p: usize = start_pos
  while p + 4usize <= end {
    let w: u32 = load_le32(src, p)
    let x: u32 = w ^ 0x0a0a0a0au32
    if ((wrapping_sub(x, 0x01010101u32)) & (x ^ 0xffffffffu32) & 0x80808080u32) != 0u32 {
      let mut j: usize = 0usize
      while j < 4usize {
        if src[p + j] == 10u8 {
          let np: usize = p + j
          let line_start: usize = np + 1usize
          let k: i32 = match_boundary_line(src, line_start, end, bnd, boff, blen, &mut nl)
          if k != 0i32 {
            let part_end: usize = if np > start_pos && src[np - 1usize] == 13u8 { np - 1usize } else { np }
            out_pos[0usize] = part_end
            out_pos[1usize] = nl[0usize]
            return k
          }
        }
        j = j + 1usize
      }
    }
    p = p + 4usize
  }
  while p < end {
    if src[p] == 10u8 {
      let line_start: usize = p + 1usize
      let k: i32 = match_boundary_line(src, line_start, end, bnd, boff, blen, &mut nl)
      if k != 0i32 {
        let part_end: usize = if p > start_pos && src[p - 1usize] == 13u8 { p - 1usize } else { p }
        out_pos[0usize] = part_end
        out_pos[1usize] = nl[0usize]
        return k
      }
    }
    p = p + 1usize
  }
  0i32
}

// Full MIME + RFC 5322 + DKIM + SPF + DMARC message parser (flat arena, iterative stack)
// Returns OK or fail-closed error code (< 0).
fn parse_full_email(
  src: &[u8], slen: usize,
  c32: &mut [u32], cbu: &mut [u8],
  unfold_buf: &mut [u8], decode_buf: &mut [u8], canon_buf: &mut [u8],
  h_noff: &mut [usize], h_nlen: &mut [usize], h_voff: &mut [usize], h_vlen: &mut [usize],
  part_doff: &mut [usize], part_dlen: &mut [usize], part_cte: &mut [usize],
  part_depth: &mut [usize],
  res_meta: &mut [usize], dig_out: &mut [u64],
  bh_out: &mut [u8], hdr_dig_out: &mut [u8],
  work_u8: &mut [u8], work_us: &mut [usize]
) -> i32 {
  if slen == 0usize || slen > src.len() { return ERR_HEADER_INJECTION }
  // Global NUL-byte fail-closed scan (4-byte SWAR via load_le32)
  let mut ni: usize = 0usize
  while ni + 4usize <= slen {
    let w: u32 = load_le32(src, ni)
    if ((wrapping_sub(w, 0x01010101u32)) & (w ^ 0xffffffffu32) & 0x80808080u32) != 0u32 {
      return ERR_NUL_BYTE
    }
    ni = ni + 4usize
  }
  while ni < slen {
    if src[ni] == 0u8 { return ERR_NUL_BYTE }
    ni = ni + 1usize
  }

  for k in 0usize..RM_META_LEN { res_meta[k] = 0usize }
  let mut dig: u64 = FNV_OFFSET

  // Parse top-level RFC 5322 headers
  let mut hinfo: [usize; 4] = [0usize, 0usize, 0usize, 0usize]
  let hrc: i32 = parse_header_block(
    src, 0usize, slen, unfold_buf, 0usize, MAX_UNFOLD_BUF,
    h_noff, h_nlen, h_voff, h_vlen, &mut hinfo
  )
  if hrc != OK { return hrc }
  let root_hcnt: usize = hinfo[0usize]
  let root_body_off: usize = hinfo[1usize]
  let root_body_len: usize = hinfo[2usize]
  let root_unfold_end: usize = hinfo[3usize]
  res_meta[RM_HEADERS] = root_hcnt

  // Validate From / To addresses & RFC 2047 Subject & Message-ID
  // work_u8 layout (2048 B): [0..1024]=tmp_work, [1024..1044]=stk_is_root, [1044..1124]=bnd_buf, [1124..1380]=fname_buf
  // work_us layout (512 usize): [0..20]=stk_off, [20..40]=stk_len, [40..60]=stk_depth,
  //   [64..128]=p_noff, [128..192]=p_nlen, [192..256]=p_voff, [256..320]=p_vlen,
  //   [320..352]=child_off, [352..384]=child_len
  if work_u8.len() < 1664usize || work_us.len() < 384usize { return ERR_CAPACITY }
  // Lazily initialize 256-byte Base64 LUT at work_u8[1408..1664] once per arena
  if work_u8[1408usize + 65usize] != 0u8 || work_u8[1408usize + 61usize] != 64u8 ||
     work_u8[1408usize + 43usize] != 62u8 || work_u8[1408usize] != 255u8 {
    b64_init_lut(&mut work_u8[1408usize..1664usize])
  }
  // Single-pass index of well-known root headers (avoids 11 linear find_header_ci scans)
  let mut from_idx: i32 = -1i32
  let mut to_idx: i32 = -1i32
  let mut subj_idx: i32 = -1i32
  let mut msgid_idx: i32 = -1i32
  let mut date_idx: i32 = -1i32
  let mut dkim_idx: i32 = -1i32
  let mut spf_idx: i32 = -1i32
  let mut dmarc_idx: i32 = -1i32
  let mut root_ct_idx: i32 = -1i32
  let mut root_cte_idx: i32 = -1i32
  let mut root_cd_idx: i32 = -1i32
  let mut hi0: usize = 0usize
  while hi0 < root_hcnt {
    let no: usize = h_noff[hi0]
    let nl: usize = h_nlen[hi0]
    if nl > 0usize && no < src.len() {
      let c0: u8 = to_lower(src[no])
      if c0 == 102u8 && from_idx < 0i32 && bytes_eq_str_ci(src, no, nl, "from") { from_idx = hi0 as i32 }
      else if c0 == 116u8 && to_idx < 0i32 && bytes_eq_str_ci(src, no, nl, "to") { to_idx = hi0 as i32 }
      else if c0 == 115u8 && subj_idx < 0i32 && bytes_eq_str_ci(src, no, nl, "subject") { subj_idx = hi0 as i32 }
      else if c0 == 109u8 && msgid_idx < 0i32 && bytes_eq_str_ci(src, no, nl, "message-id") { msgid_idx = hi0 as i32 }
      else if c0 == 100u8 {
        if date_idx < 0i32 && bytes_eq_str_ci(src, no, nl, "date") { date_idx = hi0 as i32 }
        else if dkim_idx < 0i32 && bytes_eq_str_ci(src, no, nl, "dkim-signature") { dkim_idx = hi0 as i32 }
      } else if c0 == 120u8 {
        if spf_idx < 0i32 && bytes_eq_str_ci(src, no, nl, "x-spf-policy") { spf_idx = hi0 as i32 }
        else if dmarc_idx < 0i32 && bytes_eq_str_ci(src, no, nl, "x-dmarc-policy") { dmarc_idx = hi0 as i32 }
      } else if c0 == 99u8 {
        if root_ct_idx < 0i32 && bytes_eq_str_ci(src, no, nl, "content-type") { root_ct_idx = hi0 as i32 }
        else if root_cte_idx < 0i32 && bytes_eq_str_ci(src, no, nl, "content-transfer-encoding") { root_cte_idx = hi0 as i32 }
        else if root_cd_idx < 0i32 && bytes_eq_str_ci(src, no, nl, "content-disposition") { root_cd_idx = hi0 as i32 }
      }
    }
    hi0 = hi0 + 1usize
  }

  let mut addr_dig: [u64; 1] = [dig]
  if from_idx >= 0i32 {
    let fi: usize = from_idx as usize
    let ac: i32 = parse_address_list(unfold_buf, h_voff[fi], h_vlen[fi], &mut work_u8[0usize..1024usize], &mut addr_dig)
    if ac < 0i32 { return ac }
    res_meta[RM_ADDR_COUNT] = res_meta[RM_ADDR_COUNT] + (ac as usize)
  }
  if to_idx >= 0i32 {
    let ti: usize = to_idx as usize
    let ac: i32 = parse_address_list(unfold_buf, h_voff[ti], h_vlen[ti], &mut work_u8[0usize..1024usize], &mut addr_dig)
    if ac < 0i32 { return ac }
    res_meta[RM_ADDR_COUNT] = res_meta[RM_ADDR_COUNT] + (ac as usize)
  }
  dig = addr_dig[0usize]

  if subj_idx >= 0i32 {
    let si: usize = subj_idx as usize
    let sr: i32 = rfc2047_decode(unfold_buf, h_voff[si], h_vlen[si], &mut work_u8[0usize..1024usize], 0usize, 1024usize)
    if sr < 0i32 { return sr }
    dig = fnv_slice(dig, &work_u8[0usize..1024usize], 0usize, sr as usize)
  }

  if msgid_idx >= 0i32 {
    let mi: usize = msgid_idx as usize
    let ml: usize = h_vlen[mi]
    if ml < 5usize || unfold_buf[h_voff[mi]] != 60u8 || unfold_buf[h_voff[mi] + ml - 1usize] != 62u8 {
      return ERR_BAD_ADDRESS
    }
    dig = fnv_slice(dig, unfold_buf, h_voff[mi], ml)
  }

  if date_idx >= 0i32 {
    let di: usize = date_idx as usize
    dig = fnv_slice(dig, unfold_buf, h_voff[di], h_vlen[di])
  }

  // Optional DKIM-Signature verification (fail-closed on bad DKIM or bh= mismatch!)
  if dkim_idx >= 0i32 {
    let drc: i32 = dkim_verify_message(
      src, root_body_off, root_body_len,
      unfold_buf, root_hcnt, h_noff, h_nlen, h_voff, h_vlen,
      dkim_idx as usize, c32, cbu, canon_buf, bh_out, hdr_dig_out
    )
    if drc != OK { return drc }
    res_meta[RM_DKIM_STATUS] = 1usize
    dig = fnv_slice(dig, bh_out, 0usize, 32usize)
    dig = fnv_slice(dig, hdr_dig_out, 0usize, 32usize)
  }

  // Optional embedded SPF / DMARC policy headers (X-SPF-Policy / X-DMARC-Policy)
  if spf_idx >= 0i32 {
    let mut sm: [usize; 3] = [0usize, 0usize, 0usize]
    let spfi: usize = spf_idx as usize
    let src_rc: i32 = parse_spf_policy(unfold_buf, h_voff[spfi], h_vlen[spfi], &mut sm)
    if src_rc != OK { return src_rc }
    res_meta[RM_SPF_HAS] = 1usize
    res_meta[RM_SPF_LOOKUPS] = sm[1usize]
    dig = fnv_u64(dig, (sm[0usize] as u64) * 17u64 + (sm[1usize] as u64) * 3u64 + (sm[2usize] as u64))
  }
  if dmarc_idx >= 0i32 {
    let mut dm: [usize; 4] = [0usize, 0usize, 0usize, 0usize]
    let dmi: usize = dmarc_idx as usize
    let drc: i32 = parse_dmarc_policy(unfold_buf, h_voff[dmi], h_vlen[dmi], &mut dm)
    if drc != OK { return drc }
    res_meta[RM_DMARC_POL] = dm[0usize]
    res_meta[RM_DMARC_PCT] = dm[2usize]
    dig = fnv_u64(dig, (dm[0usize] as u64) * 101u64 + (dm[2usize] as u64))
  }

  // Iterative MIME entity traversal stack (max depth = 16; depth > 16 -> ERR_NESTING_BOMB)
  let mut sp: usize = 0usize
  work_us[0usize] = 0usize
  work_us[20usize] = slen
  work_us[40usize] = 0usize
  work_u8[1024usize] = 1u8
  sp = 1usize

  let mut part_cnt: usize = 0usize
  let mut dec_used: usize = 0usize

  while sp > 0usize {
    sp = sp - 1usize
    let ent_off: usize = work_us[sp]
    let ent_len: usize = work_us[20usize + sp]
    let ent_depth: usize = work_us[40usize + sp]
    let is_root: bool = work_u8[1024usize + sp] != 0u8
    if ent_depth > res_meta[RM_MAX_DEPTH] { res_meta[RM_MAX_DEPTH] = ent_depth }

    let mut cur_hcnt: usize = root_hcnt
    let mut cur_boff: usize = root_body_off
    let mut cur_blen: usize = root_body_len
    let mut ct_idx: i32 = -1i32
    let mut cte_idx: i32 = -1i32
    let mut cd_idx: i32 = -1i32

    if is_root {
      ct_idx = root_ct_idx
      cte_idx = root_cte_idx
      cd_idx = root_cd_idx
    } else {
      let mut pinfo: [usize; 4] = [0usize, 0usize, 0usize, 0usize]
      let prc: i32 = parse_header_block(
        src, ent_off, ent_len, unfold_buf, root_unfold_end, MAX_UNFOLD_BUF,
        &mut work_us[64usize..128usize], &mut work_us[128usize..192usize],
        &mut work_us[192usize..256usize], &mut work_us[256usize..320usize], &mut pinfo
      )
      if prc != OK { return prc }
      cur_hcnt = pinfo[0usize]
      cur_boff = pinfo[1usize]
      cur_blen = pinfo[2usize]
      let mut phi: usize = 0usize
      while phi < cur_hcnt {
        let pno: usize = work_us[64usize + phi]
        let pnl: usize = work_us[128usize + phi]
        if pnl > 0usize && pno < src.len() && to_lower(src[pno]) == 99u8 {
          if ct_idx < 0i32 && bytes_eq_str_ci(src, pno, pnl, "content-type") { ct_idx = phi as i32 }
          else if cte_idx < 0i32 && bytes_eq_str_ci(src, pno, pnl, "content-transfer-encoding") { cte_idx = phi as i32 }
          else if cd_idx < 0i32 && bytes_eq_str_ci(src, pno, pnl, "content-disposition") { cd_idx = phi as i32 }
        }
        phi = phi + 1usize
      }
    }

    // Check Content-Disposition filename sanitization (and Content-Type name=)
    if cd_idx >= 0i32 {
      let ci: usize = cd_idx as usize
      let cdoff: usize = if is_root { h_voff[ci] } else { work_us[192usize + ci] }
      let cdlen: usize = if is_root { h_vlen[ci] } else { work_us[256usize + ci] }
      let fnr: i32 = extract_header_param(unfold_buf, cdoff, cdlen, "filename", &mut work_u8[1124usize..1380usize], 256usize)
      if fnr < -1i32 { return fnr }
      if fnr >= 0i32 {
        let sfn: i32 = sanitize_filename(&work_u8[1124usize..1380usize], 0usize, fnr as usize)
        if sfn != OK { return sfn }
        dig = fnv_slice(dig, &work_u8[1124usize..1380usize], 0usize, fnr as usize)
      }
    }

    let mut is_multipart: bool = false
    let mut bnd_len: usize = 0usize
    if ct_idx >= 0i32 {
      let ti: usize = ct_idx as usize
      let ctoff: usize = if is_root { h_voff[ti] } else { work_us[192usize + ti] }
      let ctlen: usize = if is_root { h_vlen[ti] } else { work_us[256usize + ti] }
      let npr: i32 = extract_header_param(unfold_buf, ctoff, ctlen, "name", &mut work_u8[1124usize..1380usize], 256usize)
      if npr < -1i32 { return npr }
      if npr >= 0i32 {
        let sfn: i32 = sanitize_filename(&work_u8[1124usize..1380usize], 0usize, npr as usize)
        if sfn != OK { return sfn }
      }
      if bytes_starts_ci(unfold_buf, ctoff, ctlen, "multipart/") {
        is_multipart = true
        let br: i32 = extract_header_param(unfold_buf, ctoff, ctlen, "boundary", &mut work_u8[1044usize..1124usize], 80usize)
        if br <= 0i32 { return ERR_BAD_BOUNDARY }
        bnd_len = br as usize
        if !validate_boundary(&work_u8[1044usize..1124usize], bnd_len) { return ERR_BAD_BOUNDARY }
      }
    }

    if is_multipart {
      if ent_depth >= MAX_MIME_DEPTH { return ERR_NESTING_BOMB }
      let body_end: usize = cur_boff + cur_blen
      let mut bp: [usize; 2] = [0usize, 0usize]
      // Locate first opening boundary (ignoring preamble)
      let k1: i32 = find_next_boundary(src, cur_boff, body_end, true, &work_u8[1044usize..1124usize], 0usize, bnd_len, &mut bp)
      if k1 != 1i32 { return ERR_MISSING_BOUNDARY }
      let mut scan_pos: usize = bp[1usize]
      let mut n_children: usize = 0usize
      let mut closed: bool = false
      while scan_pos <= body_end {
        let kn: i32 = find_next_boundary(src, scan_pos, body_end, true, &work_u8[1044usize..1124usize], 0usize, bnd_len, &mut bp)
        if kn == 0i32 { return ERR_MISSING_BOUNDARY }
        if n_children >= 32usize { return ERR_CAPACITY }
        work_us[320usize + n_children] = scan_pos
        work_us[352usize + n_children] = bp[0usize] - scan_pos
        n_children = n_children + 1usize
        if kn == 2i32 {
          closed = true
          break
        }
        scan_pos = bp[1usize]
      }
      if !closed { return ERR_MISSING_BOUNDARY }
      // Push children in reverse order so LIFO stack visits them in original document order
      let mut ci: usize = n_children
      while ci > 0usize {
        ci = ci - 1usize
        if sp >= 20usize { return ERR_NESTING_BOMB }
        work_us[sp] = work_us[320usize + ci]
        work_us[20usize + sp] = work_us[352usize + ci]
        work_us[40usize + sp] = ent_depth + 1usize
        work_u8[1024usize + sp] = 0u8
        sp = sp + 1usize
      }
    } else {
      // Leaf MIME part: determine transfer encoding and decode strictly
      let mut cte_kind: usize = CTE_RAW
      if cte_idx >= 0i32 {
        let ei: usize = cte_idx as usize
        let eoff: usize = if is_root { h_voff[ei] } else { work_us[192usize + ei] }
        let elen: usize = if is_root { h_vlen[ei] } else { work_us[256usize + ei] }
        if bytes_eq_str_ci(unfold_buf, eoff, elen, "base64") { cte_kind = CTE_BASE64 }
        else if bytes_eq_str_ci(unfold_buf, eoff, elen, "quoted-printable") { cte_kind = CTE_QP }
        else if bytes_eq_str_ci(unfold_buf, eoff, elen, "7bit") ||
                bytes_eq_str_ci(unfold_buf, eoff, elen, "8bit") ||
                bytes_eq_str_ci(unfold_buf, eoff, elen, "binary") ||
                elen == 0usize {
          cte_kind = CTE_RAW
        } else {
          return ERR_BAD_CTE
        }
      }
      if part_cnt >= MAX_PARTS { return ERR_CAPACITY }
      let d_start: usize = dec_used
      let mut d_len: usize = 0usize
      if cte_kind == CTE_BASE64 {
        let dr: i32 = b64_decode_lut(src, cur_boff, cur_blen, 1usize, decode_buf, dec_used, MAX_DECODE_BUF - dec_used, &work_u8[1408usize..1664usize])
        if dr < 0i32 { return dr }
        d_len = dr as usize
      } else if cte_kind == CTE_QP {
        let dr: i32 = qp_decode_strict(src, cur_boff, cur_blen, decode_buf, dec_used, MAX_DECODE_BUF - dec_used)
        if dr < 0i32 { return dr }
        d_len = dr as usize
      } else {
        if dec_used + cur_blen > MAX_DECODE_BUF { return ERR_CAPACITY }
        let _c: usize = copy_bytes(decode_buf, dec_used, src, cur_boff, cur_blen)
        d_len = cur_blen
      }
      part_doff[part_cnt] = d_start
      part_dlen[part_cnt] = d_len
      part_cte[part_cnt] = cte_kind
      part_depth[part_cnt] = ent_depth
      part_cnt = part_cnt + 1usize
      dec_used = dec_used + d_len
      dig = fnv_u64(dig, (cte_kind as u64) * 31u64 + (d_len as u64))
      dig = fnv_slice(dig, decode_buf, d_start, d_len)
    }
  }

  res_meta[RM_PARTS] = part_cnt
  res_meta[RM_DECODED_BYTES] = dec_used
  dig_out[0usize] = dig
  OK
}

// ============================================================================
// 9. Deterministic Corpus Builder (64 Distinct Multi-Part Signed Emails)
//    Used identically by Phase, C++20, and Python for 3-way 50,000+ email race
// ============================================================================

fn append_str(dst: &mut [u8], pos: usize, s: str) -> usize {
  pos + copy_str(dst, pos, s)
}

fn append_u64(dst: &mut [u8], pos: usize, v: u64) -> usize {
  pos + write_u64_dec(dst, pos, v)
}

// Build 1 deterministic realistic nested multipart MIME email (~1,150 B) with:
// - Folded From/To/Subject (with RFC 2047 B & Q encoded-words)
// - Valid DKIM-Signature with precomputed SHA-256 bh=
// - X-SPF-Policy & X-DMARC-Policy
// - multipart/mixed -> multipart/alternative (QP text/plain + text/html) + Base64 attachment
fn build_corpus_email(
  idx: usize, c32: &mut [u32], cbu: &mut [u8],
  canon_buf: &mut [u8], out: &mut [u8], ooff: usize
) -> usize {
  region cr {
  // Build body first into a temp buffer so we can compute exact DKIM bh=
  let mut body = alloc<u8>(2048usize) in cr
  let mut bp: usize = 0usize
  bp = append_str(body, bp, "Preamble ignored by MIME parser.\r\n--mix_")
  bp = append_u64(body, bp, idx as u64)
  bp = append_str(body, bp, "\r\nContent-Type: multipart/alternative; boundary=\"alt_")
  bp = append_u64(body, bp, idx as u64)
  bp = append_str(body, bp, "\"\r\n\r\n--alt_")
  bp = append_u64(body, bp, idx as u64)
  bp = append_str(body, bp, "\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n")
  bp = append_str(body, bp, "Hello Alice=2C report #")
  bp = append_u64(body, bp, idx as u64)
  bp = append_str(body, bp, " is ready=\r\nfor review! Caf=C3=A9 score=3D99%   \r\n--alt_")
  bp = append_u64(body, bp, idx as u64)
  bp = append_str(body, bp, "\r\nContent-Type: text/html; charset=utf-8\r\nContent-Transfer-Encoding: 7bit\r\n\r\n")
  bp = append_str(body, bp, "<html><body><h1>Report #")
  bp = append_u64(body, bp, idx as u64)
  bp = append_str(body, bp, "</h1><p>Verified MIME pipeline.</p></body></html>\r\n--alt_")
  bp = append_u64(body, bp, idx as u64)
  bp = append_str(body, bp, "--\r\n--mix_")
  bp = append_u64(body, bp, idx as u64)
  bp = append_str(body, bp, "\r\nContent-Type: application/octet-stream; name=\"data_")
  bp = append_u64(body, bp, idx as u64)
  bp = append_str(body, bp, ".bin\"\r\nContent-Transfer-Encoding: base64\r\nContent-Disposition: attachment; filename=\"data_")
  bp = append_u64(body, bp, idx as u64)
  bp = append_str(body, bp, ".bin\"\r\n\r\n")

  // Deterministic 192-byte binary attachment payload -> 256-byte Base64
  let mut raw_att = alloc<u8>(192usize) in cr
  for k in 0usize..192usize {
    raw_att[k] = (((idx * 37usize + k * 13usize + 7usize) & 255usize) as u8)
  }
  let mut b64_att = alloc<u8>(264usize) in cr
  let b64_len: i32 = b64_encode(raw_att, 0usize, 192usize, b64_att, 0usize, 264usize)
  // Emit Base64 wrapped at 64 chars per line
  let mut bi: usize = 0usize
  let bl: usize = b64_len as usize
  while bi < bl {
    let chunk: usize = if bl - bi > 64usize { 64usize } else { bl - bi }
    let _cc: usize = copy_bytes(body, bp, b64_att, bi, chunk)
    bp = bp + chunk
    bp = append_str(body, bp, "\r\n")
    bi = bi + chunk
  }
  bp = append_str(body, bp, "--mix_")
  bp = append_u64(body, bp, idx as u64)
  bp = append_str(body, bp, "--\r\nEpilogue ignored.\r\n")

  // Compute exact DKIM relaxed body SHA-256 & Base64 bh=
  let clen: i32 = dkim_canon_body_relaxed(body, 0usize, bp, canon_buf, MAX_CANON_BUF)
  let mut sha = alloc<u8>(32usize) in cr
  sha256_ctx(c32, cbu, canon_buf, 0usize, clen as usize, sha, 0usize)
  let mut bh_b64 = alloc<u8>(48usize) in cr
  let bh_len: i32 = b64_encode(sha, 0usize, 32usize, bh_b64, 0usize, 48usize)

  // Assemble full email headers + body into out[ooff..]
  let mut p: usize = ooff
  p = append_str(out, p, "From: =?UTF-8?Q?Alice_Dev?= <alice")
  p = append_u64(out, p, idx as u64)
  p = append_str(out, p, "@example.com>\r\nTo: \"Bob, Ops\" <bob@example.org>,\r\n carol@example.net\r\n")
  p = append_str(out, p, "Subject: =?UTF-8?B?UXVhcnRlcmx5?= =?UTF-8?Q?_Report_=23")
  p = append_u64(out, p, idx as u64)
  p = append_str(out, p, "?=\r\nDate: Fri, 25 Dec 2026 12:00:00 +0000\r\nMessage-ID: <msg-")
  p = append_u64(out, p, idx as u64)
  p = append_str(out, p, "@mail.example.com>\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed;\r\n boundary=\"mix_")
  p = append_u64(out, p, idx as u64)
  p = append_str(out, p, "\"\r\nX-SPF-Policy: v=spf1 ip4:192.0.2.0/24 include:_spf.example.com mx -all\r\n")
  p = append_str(out, p, "X-DMARC-Policy: v=DMARC1; p=reject; pct=100; adkim=r; aspf=r; rua=mailto:dmarc@example.com\r\n")
  p = append_str(out, p, "DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=example.com; s=sel1;\r\n h=from:to:subject:date:message-id; bh=")
  let _cb: usize = copy_bytes(out, p, bh_b64, 0usize, bh_len as usize)
  p = p + (bh_len as usize)
  p = append_str(out, p, "; b=c2lnbmF0dXJl\r\n\r\n")
  let _cm: usize = copy_bytes(out, p, body, 0usize, bp)
  p = p + bp
  p - ooff
  }
}

#pure
fn run_bench_shard(
  shard: usize, emails_per_shard: usize,
  corpus: &[u8], c_off: &[usize], c_len: &[usize]
) -> u64 {
  region sr {
    let mut c32 = alloc<u32>(136usize) in sr
    sha256_init_k(c32)
    let mut cbu = alloc<u8>(1280usize) in sr
    let mut unfold_buf = alloc<u8>(MAX_UNFOLD_BUF) in sr
    let mut decode_buf = alloc<u8>(MAX_DECODE_BUF) in sr
    let mut canon_buf = alloc<u8>(MAX_CANON_BUF) in sr
    let mut h_noff = alloc<usize>(MAX_HEADERS) in sr
    let mut h_nlen = alloc<usize>(MAX_HEADERS) in sr
    let mut h_voff = alloc<usize>(MAX_HEADERS) in sr
    let mut h_vlen = alloc<usize>(MAX_HEADERS) in sr
    let mut part_doff = alloc<usize>(MAX_PARTS) in sr
    let mut part_dlen = alloc<usize>(MAX_PARTS) in sr
    let mut part_cte = alloc<usize>(MAX_PARTS) in sr
    let mut part_depth = alloc<usize>(MAX_PARTS) in sr
    let mut res_meta = alloc<usize>(RM_META_LEN) in sr
    let mut dig_out: [u64; 1] = [0u64]
    let mut bh_out = alloc<u8>(32usize) in sr
    let mut hdr_dig = alloc<u8>(32usize) in sr
    let mut work_u8 = alloc<u8>(2048usize) in sr
    let mut work_us = alloc<usize>(512usize) in sr

    let mut acc: u64 = FNV_OFFSET ^ (wrapping_mul(shard as u64, 0x9e3779b97f4a7c15u64))
    let mut i: usize = 0usize
    while i < emails_per_shard {
      let cid: usize = (shard + i * 7usize) & 63usize
      let off: usize = c_off[cid]
      let len: usize = c_len[cid]
      let rc: i32 = parse_full_email(
        &corpus[off..(off + len)], len,
        c32, cbu, unfold_buf, decode_buf, canon_buf,
        h_noff, h_nlen, h_voff, h_vlen,
        part_doff, part_dlen, part_cte, part_depth,
        res_meta, &mut dig_out, bh_out, hdr_dig, work_u8, work_us
      )
      if rc != OK { return 0u64 }
      acc = fnv_u64(acc, dig_out[0usize])
      i = i + 1usize
    }
    if acc == 0u64 { return 1u64 }
    acc
  }
}

fn run_bench(emails: usize, jobs: usize, color: bool) -> i32 {
  let shards: usize = 64usize
  let per_shard: usize = emails / shards
  if per_shard == 0usize {
    stderr_str("phase_mime: --emails must be >= 64\n")
    return 2i32
  }
  let actual_emails: u64 = (shards as u64) * (per_shard as u64)

  region br {
    let mut c32 = alloc<u32>(136usize) in br
    sha256_init_k(c32)
    let mut cbu = alloc<u8>(1280usize) in br
    let mut canon_buf = alloc<u8>(MAX_CANON_BUF) in br
    let mut corpus = alloc<u8>(163840usize) in br
    let mut c_off = alloc<usize>(64usize) in br
    let mut c_len = alloc<usize>(64usize) in br
    let mut cpos: usize = 0usize
    let mut avg_bytes: u64 = 0u64
    for idx in 0usize..64usize {
      c_off[idx] = cpos
      let elen: usize = build_corpus_email(idx, c32, cbu, canon_buf, corpus, cpos)
      c_len[idx] = elen
      cpos = cpos + elen
      avg_bytes = avg_bytes + (elen as u64)
    }
    let total_bytes: u64 = (avg_bytes * actual_emails) / 64u64

    let mut s_dig = alloc<u64>(shards) in br
    for s in 0usize..shards { s_dig[s] = 0u64 }

    let t0: u64 = now_ns()
    if jobs <= 1usize {
      for s in 0usize..shards {
        s_dig[s] = run_bench_shard(s, per_shard, corpus, c_off, c_len)
      }
    } else {
      #tile(64)
      par for s in 0usize..shards {
        s_dig[s] = run_bench_shard(s, per_shard, corpus, c_off, c_len)
      }
    }
    let t1: u64 = now_ns()

    let mut digest: u64 = 0u64
    for s in 0usize..shards {
      if s_dig[s] == 0u64 {
        stderr_str("phase_mime bench: shard parse failure\n")
        return 1i32
      }
      digest = digest ^ s_dig[s]
    }
    let dt_ns: u64 = if t1 > t0 { t1 - t0 } else { 1u64 }
    let ms_100: u64 = (dt_ns + 5000u64) / 10000u64
    let em_s: u64 = (actual_emails * 1000000000u64) / dt_ns
    let mb_s_100: u64 = (total_bytes * 100000u64) / dt_ns

    stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;34;211;238m")
    stdout_str("BENCH OK"); stdout_esc(color, "[0m")
    stdout_str(" emails="); stdout_u64(actual_emails)
    stdout_str(" bytes="); stdout_u64(total_bytes)
    stdout_str(" jobs="); stdout_u64(jobs as u64)
    stdout_str(" ms="); stdout_fixed2(ms_100)
    stdout_str(" emails_s="); stdout_u64(em_s)
    stdout_str(" MB_s="); stdout_fixed2(mb_s_100)
    stdout_str(" digest="); stdout_hex_u64(digest)
    stdout_str("\n")
    0i32
  }
}

// ============================================================================
// 10. Comprehensive 26-Case Selftest
// ============================================================================

fn run_selftest(color: bool, dump: bool) -> i32 {
  region sr {
    let mut c32 = alloc<u32>(136usize) in sr
    sha256_init_k(c32)
    let mut cbu = alloc<u8>(1280usize) in sr
    let mut unfold_buf = alloc<u8>(MAX_UNFOLD_BUF) in sr
    let mut decode_buf = alloc<u8>(MAX_DECODE_BUF) in sr
    let mut canon_buf = alloc<u8>(MAX_CANON_BUF) in sr
    let mut msg = alloc<u8>(65536usize) in sr
    let mut tmp = alloc<u8>(4096usize) in sr
    let mut tmp2 = alloc<u8>(4096usize) in sr
    let mut h_noff = alloc<usize>(MAX_HEADERS) in sr
    let mut h_nlen = alloc<usize>(MAX_HEADERS) in sr
    let mut h_voff = alloc<usize>(MAX_HEADERS) in sr
    let mut h_vlen = alloc<usize>(MAX_HEADERS) in sr
    let mut part_doff = alloc<usize>(MAX_PARTS) in sr
    let mut part_dlen = alloc<usize>(MAX_PARTS) in sr
    let mut part_cte = alloc<usize>(MAX_PARTS) in sr
    let mut part_depth = alloc<usize>(MAX_PARTS) in sr
    let mut res_meta = alloc<usize>(RM_META_LEN) in sr
    let mut dig_out: [u64; 1] = [0u64]
    let mut bh_out = alloc<u8>(32usize) in sr
    let mut hdr_dig = alloc<u8>(32usize) in sr
    let mut work_u8 = alloc<u8>(2048usize) in sr
    let mut work_us = alloc<usize>(512usize) in sr
    let mut hinfo: [usize; 4] = [0usize, 0usize, 0usize, 0usize]
    let mut sm: [usize; 3] = [0usize, 0usize, 0usize]
    let mut dm: [usize; 4] = [0usize, 0usize, 0usize, 0usize]

    let mut overall: u64 = FNV_OFFSET
    let mut pass: usize = 0usize
    let mut tc: usize = 0usize
    while tc < 26usize {
      let mut cdig: u64 = 0u64

      if tc == 0usize {
        // Case 0: RFC 5322 header unfolding (CRLF+SP, LF+HTAB) + CI lookup + Date/Message-ID
        let mlen: usize = copy_str(msg, 0usize, "From: a@b.com\r\nSubject: Hello\r\n World\n\tAgain\r\nDate: Fri, 25 Dec 2026 00:00:00 +0000\r\nMessage-ID: <id1@host.test>\r\n\r\nBody")
        let rc: i32 = parse_header_block(msg, 0usize, mlen, unfold_buf, 0usize, MAX_UNFOLD_BUF, h_noff, h_nlen, h_voff, h_vlen, &mut hinfo)
        let si: i32 = find_header_ci(msg, hinfo[0usize], h_noff, h_nlen, "subject")
        if rc == OK && hinfo[0usize] == 4usize && si == 1i32 &&
           bytes_eq_str(unfold_buf, h_voff[1usize], h_vlen[1usize], "Hello World\tAgain") {
          cdig = fnv_slice(FNV_OFFSET, unfold_buf, h_voff[1usize], h_vlen[1usize])
        }
      } else if tc == 1usize {
        // Case 1: RFC 5322 address list parsing (display name, quoted comma, bare addr)
        let n: usize = copy_str(msg, 0usize, "Alice <a@ex.com>, \"Ops, Team\" <ops@ex.org>, bare@ex.net")
        dig_out[0usize] = FNV_OFFSET
        let ac: i32 = parse_address_list(msg, 0usize, n, tmp, &mut dig_out)
        if ac == 3i32 { cdig = dig_out[0usize] }
      } else if tc == 2usize {
        // Case 2: Strict Base64 encode/decode roundtrip (lengths 0,1,2,3,17,64 + CRLF)
        let mut ok_all: bool = true
        let mut d: u64 = FNV_OFFSET
        let lens: [usize; 6] = [0usize, 1usize, 2usize, 3usize, 17usize, 64usize]
        for li in 0usize..6usize {
          let ln: usize = lens[li]
          for k in 0usize..ln { msg[k] = ((k * 29usize + li * 7usize + 3usize) & 255usize) as u8 }
          let el: i32 = b64_encode(msg, 0usize, ln, tmp, 0usize, 4096usize)
          let dl: i32 = b64_decode_strict(tmp, 0usize, el as usize, 1usize, tmp2, 0usize, 4096usize)
          if el < 0i32 || dl != (ln as i32) || !bytes_eq_exact(msg, 0usize, ln, tmp2, 0usize, ln) {
            ok_all = false
          }
          d = fnv_slice(d, tmp, 0usize, el as usize)
        }
        if ok_all { cdig = d }
      } else if tc == 3usize {
        // Case 3: Quoted-Printable strict decode (soft breaks =\r\n & =\n + =XX hex)
        let n: usize = copy_str(msg, 0usize, "Caf=C3=A9=\r\n is =3d=\n great=21")
        let dl: i32 = qp_decode_strict(msg, 0usize, n, tmp, 0usize, 4096usize)
        if dl == 17i32 && tmp[0usize] == 67u8 && tmp[3usize] == 0xC3u8 && tmp[4usize] == 0xA9u8 && tmp[16usize] == 33u8 {
          cdig = fnv_slice(FNV_OFFSET, tmp, 0usize, dl as usize)
        }
      } else if tc == 4usize {
        // Case 4: RFC 2047 B & Q encoded-words + adjacent word WSP elision
        let n: usize = copy_str(msg, 0usize, "=?UTF-8?B?SGVsbG8=?=   =?utf-8?q?_World=21?= ok")
        let dl: i32 = rfc2047_decode(msg, 0usize, n, tmp, 0usize, 4096usize)
        if dl == 15i32 && bytes_eq_str(tmp, 0usize, 15usize, "Hello World! ok") {
          cdig = fnv_slice(FNV_OFFSET, tmp, 0usize, 15usize)
        }
      } else if tc == 5usize {
        // Case 5: Nested multipart/mixed -> multipart/alternative (QP + HTML) + Base64 attachment + DKIM
        let mlen: usize = build_corpus_email(0usize, c32, cbu, canon_buf, msg, 0usize)
        let rc: i32 = parse_full_email(
          msg, mlen, c32, cbu, unfold_buf, decode_buf, canon_buf,
          h_noff, h_nlen, h_voff, h_vlen, part_doff, part_dlen, part_cte, part_depth,
          res_meta, &mut dig_out, bh_out, hdr_dig, work_u8, work_us
        )
        if rc == OK && res_meta[RM_PARTS] == 3usize && res_meta[RM_DKIM_STATUS] == 1usize && res_meta[RM_MAX_DEPTH] == 2usize {
          cdig = dig_out[0usize]
        }
      } else if tc == 6usize {
        // Case 6: Safe Content-Disposition filename
        let n: usize = copy_str(msg, 0usize, "report_2026-Q4.pdf")
        if sanitize_filename(msg, 0usize, n) == OK {
          cdig = fnv_slice(FNV_OFFSET, msg, 0usize, n)
        }
      } else if tc == 7usize {
        // Case 7: DKIM relaxed/relaxed body & header canonicalization
        let bn: usize = copy_str(msg, 0usize, "A   \t B  \r\nC \t\n\r\n\r\n")
        let cl: i32 = dkim_canon_body_relaxed(msg, 0usize, bn, canon_buf, MAX_CANON_BUF)
        let hn: usize = copy_str(tmp, 0usize, "X-Test-Header")
        let hv: usize = copy_str(tmp2, 0usize, "  foo   \t bar  ")
        let hl: i32 = dkim_canon_header_relaxed(tmp, 0usize, hn, tmp2, 0usize, hv, true, decode_buf, 0usize, MAX_DECODE_BUF)
        if cl == 8i32 && bytes_eq_str(canon_buf, 0usize, 8usize, "A B\r\nC\r\n") &&
           hl == 23i32 && bytes_eq_str(decode_buf, 0usize, 23usize, "x-test-header:foo bar\r\n") {
          cdig = fnv_slice(fnv_slice(FNV_OFFSET, canon_buf, 0usize, 8usize), decode_buf, 0usize, 23usize)
        }
      } else if tc == 8usize {
        // Case 8: DKIM SHA-256 bh= match on signed email
        let mlen: usize = build_corpus_email(7usize, c32, cbu, canon_buf, msg, 0usize)
        let rc: i32 = parse_full_email(
          msg, mlen, c32, cbu, unfold_buf, decode_buf, canon_buf,
          h_noff, h_nlen, h_voff, h_vlen, part_doff, part_dlen, part_cte, part_depth,
          res_meta, &mut dig_out, bh_out, hdr_dig, work_u8, work_us
        )
        if rc == OK && res_meta[RM_DKIM_STATUS] == 1usize {
          cdig = fnv_slice(FNV_OFFSET, bh_out, 0usize, 32usize)
        }
      } else if tc == 9usize {
        // Case 9: DKIM 1-bit body tamper -> ERR_DKIM_BH_MISMATCH
        let mlen: usize = build_corpus_email(7usize, c32, cbu, canon_buf, msg, 0usize)
        msg[mlen - 25usize] = msg[mlen - 25usize] ^ 1u8
        let rc: i32 = parse_full_email(
          msg, mlen, c32, cbu, unfold_buf, decode_buf, canon_buf,
          h_noff, h_nlen, h_voff, h_vlen, part_doff, part_dlen, part_cte, part_depth,
          res_meta, &mut dig_out, bh_out, hdr_dig, work_u8, work_us
        )
        if rc == ERR_DKIM_BH_MISMATCH { cdig = fnv_u64(FNV_OFFSET, 913u64) }
      } else if tc == 10usize {
        // Case 10: DKIM empty body canonicalization SHA-256 == 47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=
        let bn: usize = copy_str(msg, 0usize, "\r\n\r\n")
        let cl: i32 = dkim_canon_body_relaxed(msg, 0usize, bn, canon_buf, MAX_CANON_BUF)
        sha256_ctx(c32, cbu, canon_buf, 0usize, cl as usize, bh_out, 0usize)
        let bl: i32 = b64_encode(bh_out, 0usize, 32usize, tmp, 0usize, 64usize)
        if cl == 0i32 && bl == 44i32 && bytes_eq_str(tmp, 0usize, 44usize, "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=") {
          cdig = fnv_slice(FNV_OFFSET, tmp, 0usize, 44usize)
        }
      } else if tc == 11usize {
        // Case 11: SPF valid policy (ip4, ip6, include, mx, a, ~all -> 3 lookups)
        let n: usize = copy_str(msg, 0usize, "v=spf1 ip4:192.0.2.0/24 ip6:2001:db8::/32 include:_spf.example.com mx a ~all")
        let rc: i32 = parse_spf_policy(msg, 0usize, n, &mut sm)
        if rc == OK && sm[1usize] == 3usize && sm[2usize] == 3usize {
          cdig = fnv_u64(FNV_OFFSET, (sm[0usize] as u64) * 100u64 + (sm[1usize] as u64))
        }
      } else if tc == 12usize {
        // Case 12: SPF exact boundary 10 DNS lookups PASS
        let n: usize = copy_str(msg, 0usize, "v=spf1 include:a.com include:b.com include:c.com include:d.com include:e.com include:f.com include:g.com include:h.com mx a -all")
        let rc: i32 = parse_spf_policy(msg, 0usize, n, &mut sm)
        if rc == OK && sm[1usize] == 10usize { cdig = fnv_u64(FNV_OFFSET, 1010u64) }
      } else if tc == 13usize {
        // Case 13: SPF 11 DNS lookups REJECT (ERR_SPF_LOOKUP_LIMIT)
        let n: usize = copy_str(msg, 0usize, "v=spf1 include:a.com include:b.com include:c.com include:d.com include:e.com include:f.com include:g.com include:h.com include:i.com mx a -all")
        let rc: i32 = parse_spf_policy(msg, 0usize, n, &mut sm)
        if rc == ERR_SPF_LOOKUP_LIMIT { cdig = fnv_u64(FNV_OFFSET, 1011u64) }
      } else if tc == 14usize {
        // Case 14: DMARC valid p=reject, pct=100, adkim=s, aspf=r, rua=mailto:
        let n: usize = copy_str(msg, 0usize, "v=DMARC1; p=reject; sp=quarantine; pct=100; adkim=s; aspf=r; rua=mailto:d@ex.com")
        let rc: i32 = parse_dmarc_policy(msg, 0usize, n, &mut dm)
        if rc == OK && dm[0usize] == DMARC_REJECT && dm[1usize] == DMARC_QUARANTINE && dm[2usize] == 100usize && dm[3usize] == 1usize {
          cdig = fnv_u64(FNV_OFFSET, 1403u64)
        }
      } else if tc == 15usize {
        // Case 15: DMARC p=none pct=50 PASS + reject pct=101, missing p=, bad v=DMARC2
        let n1: usize = copy_str(msg, 0usize, "v=DMARC1; p=none; pct=50")
        let r1: i32 = parse_dmarc_policy(msg, 0usize, n1, &mut dm)
        let n2: usize = copy_str(msg, 0usize, "v=DMARC1; p=reject; pct=101")
        let r2: i32 = parse_dmarc_policy(msg, 0usize, n2, &mut dm)
        let n3: usize = copy_str(msg, 0usize, "v=DMARC1; pct=50")
        let r3: i32 = parse_dmarc_policy(msg, 0usize, n3, &mut dm)
        let n4: usize = copy_str(msg, 0usize, "v=DMARC2; p=reject")
        let r4: i32 = parse_dmarc_policy(msg, 0usize, n4, &mut dm)
        if r1 == OK && r2 == ERR_BAD_DMARC && r3 == ERR_BAD_DMARC && r4 == ERR_BAD_DMARC {
          cdig = fnv_u64(FNV_OFFSET, 1550u64)
        }
      } else if tc == 16usize {
        // Case 16: Fail-closed CRLF header injection (bare \r in header)
        let n: usize = copy_str(msg, 0usize, "From: a@b.com\r\nSubject: ok\rBcc: evil@attacker.com\r\n\r\nHi")
        let rc: i32 = parse_full_email(msg, n, c32, cbu, unfold_buf, decode_buf, canon_buf, h_noff, h_nlen, h_voff, h_vlen, part_doff, part_dlen, part_cte, part_depth, res_meta, &mut dig_out, bh_out, hdr_dig, work_u8, work_us)
        if rc == ERR_HEADER_INJECTION { cdig = fnv_u64(FNV_OFFSET, 1602u64) }
      } else if tc == 17usize {
        // Case 17: Fail-closed duplicate From: smuggling
        let n: usize = copy_str(msg, 0usize, "From: boss@corp.com\r\nFrom: evil@attacker.com\r\n\r\nWire money")
        let rc: i32 = parse_full_email(msg, n, c32, cbu, unfold_buf, decode_buf, canon_buf, h_noff, h_nlen, h_voff, h_vlen, part_doff, part_dlen, part_cte, part_depth, res_meta, &mut dig_out, bh_out, hdr_dig, work_u8, work_us)
        if rc == ERR_DUP_HEADER { cdig = fnv_u64(FNV_OFFSET, 1703u64) }
      } else if tc == 18usize {
        // Case 18: Fail-closed duplicate Content-Length: smuggling
        let n: usize = copy_str(msg, 0usize, "From: a@b.com\r\nContent-Length: 4\r\nContent-Length: 99\r\n\r\ntest")
        let rc: i32 = parse_full_email(msg, n, c32, cbu, unfold_buf, decode_buf, canon_buf, h_noff, h_nlen, h_voff, h_vlen, part_doff, part_dlen, part_cte, part_depth, res_meta, &mut dig_out, bh_out, hdr_dig, work_u8, work_us)
        if rc == ERR_DUP_HEADER { cdig = fnv_u64(FNV_OFFSET, 1803u64) }
      } else if tc == 19usize {
        // Case 19: Fail-closed missing closing boundary --b--
        let n: usize = copy_str(msg, 0usize, "From: a@b.com\r\nContent-Type: multipart/mixed; boundary=b1\r\n\r\n--b1\r\nContent-Type: text/plain\r\n\r\nHi\r\n")
        let rc: i32 = parse_full_email(msg, n, c32, cbu, unfold_buf, decode_buf, canon_buf, h_noff, h_nlen, h_voff, h_vlen, part_doff, part_dlen, part_cte, part_depth, res_meta, &mut dig_out, bh_out, hdr_dig, work_u8, work_us)
        if rc == ERR_MISSING_BOUNDARY { cdig = fnv_u64(FNV_OFFSET, 1906u64) }
      } else if tc == 20usize {
        // Case 20: Fail-closed nested boundary bomb (depth 17 > 16)
        let mut p: usize = 0usize
        p = append_str(msg, p, "From: a@b.com\r\nContent-Type: multipart/mixed; boundary=b0\r\n\r\n")
        for d in 0usize..17usize {
          p = append_str(msg, p, "--b"); p = append_u64(msg, p, d as u64)
          p = append_str(msg, p, "\r\nContent-Type: multipart/mixed; boundary=b")
          p = append_u64(msg, p, (d + 1usize) as u64)
          p = append_str(msg, p, "\r\n\r\n")
        }
        p = append_str(msg, p, "--b17\r\n\r\nboom\r\n--b17--\r\n")
        let mut d2: usize = 17usize
        while d2 > 0usize {
          d2 = d2 - 1usize
          p = append_str(msg, p, "--b"); p = append_u64(msg, p, d2 as u64); p = append_str(msg, p, "--\r\n")
        }
        let rc: i32 = parse_full_email(msg, p, c32, cbu, unfold_buf, decode_buf, canon_buf, h_noff, h_nlen, h_voff, h_vlen, part_doff, part_dlen, part_cte, part_depth, res_meta, &mut dig_out, bh_out, hdr_dig, work_u8, work_us)
        if rc == ERR_NESTING_BOMB { cdig = fnv_u64(FNV_OFFSET, 2007u64) }
      } else if tc == 21usize {
        // Case 21: Fail-closed malformed Base64 (bad char, bad len, bad pad, non-zero pad bits)
        let n1: usize = copy_str(msg, 0usize, "SGVs!G8=")
        let r1: i32 = b64_decode_strict(msg, 0usize, n1, 1usize, tmp, 0usize, 64usize)
        let n2: usize = copy_str(msg, 0usize, "ABC")
        let r2: i32 = b64_decode_strict(msg, 0usize, n2, 1usize, tmp, 0usize, 64usize)
        let n3: usize = copy_str(msg, 0usize, "A===")
        let r3: i32 = b64_decode_strict(msg, 0usize, n3, 1usize, tmp, 0usize, 64usize)
        let n4: usize = copy_str(msg, 0usize, "AB==") // non-zero low 4 bits in 'B' (1)
        let r4: i32 = b64_decode_strict(msg, 0usize, n4, 1usize, tmp, 0usize, 64usize)
        if r1 == ERR_BAD_BASE64 && r2 == ERR_BAD_BASE64 && r3 == ERR_BAD_BASE64 && r4 == ERR_BAD_BASE64 {
          cdig = fnv_u64(FNV_OFFSET, 2108u64)
        }
      } else if tc == 22usize {
        // Case 22: Fail-closed malformed Quoted-Printable (=ZZ and truncated =)
        let n1: usize = copy_str(msg, 0usize, "bad=ZZhex")
        let r1: i32 = qp_decode_strict(msg, 0usize, n1, tmp, 0usize, 64usize)
        let n2: usize = copy_str(msg, 0usize, "trunc=")
        let r2: i32 = qp_decode_strict(msg, 0usize, n2, tmp, 0usize, 64usize)
        if r1 == ERR_BAD_QP && r2 == ERR_BAD_QP { cdig = fnv_u64(FNV_OFFSET, 2209u64) }
      } else if tc == 23usize {
        // Case 23: Fail-closed path-traversal attachment name ../../etc/passwd
        let n: usize = copy_str(msg, 0usize, "From: a@b.com\r\nContent-Disposition: attachment; filename=\"../../etc/passwd\"\r\n\r\nroot:x:0:0")
        let rc: i32 = parse_full_email(msg, n, c32, cbu, unfold_buf, decode_buf, canon_buf, h_noff, h_nlen, h_voff, h_vlen, part_doff, part_dlen, part_cte, part_depth, res_meta, &mut dig_out, bh_out, hdr_dig, work_u8, work_us)
        if rc == ERR_PATH_TRAVERSAL { cdig = fnv_u64(FNV_OFFSET, 2311u64) }
      } else if tc == 24usize {
        // Case 24: Fail-closed NUL byte injection anywhere in email
        let n: usize = copy_str(msg, 0usize, "From: a@b.com\r\nSubject: ok\r\n\r\nHelloXWorld")
        msg[n - 6usize] = 0u8
        let rc: i32 = parse_full_email(msg, n, c32, cbu, unfold_buf, decode_buf, canon_buf, h_noff, h_nlen, h_voff, h_vlen, part_doff, part_dlen, part_cte, part_depth, res_meta, &mut dig_out, bh_out, hdr_dig, work_u8, work_us)
        if rc == ERR_NUL_BYTE { cdig = fnv_u64(FNV_OFFSET, 2401u64) }
      } else {
        // Case 25: Fail-closed malformed RFC 2047 & malformed address list
        let n1: usize = copy_str(msg, 0usize, "=?UTF-8?X?abc?=")
        let r1: i32 = rfc2047_decode(msg, 0usize, n1, tmp, 0usize, 64usize)
        let n2: usize = copy_str(msg, 0usize, "Broken <no-at-sign>")
        dig_out[0usize] = FNV_OFFSET
        let r2: i32 = parse_address_list(msg, 0usize, n2, tmp, &mut dig_out)
        if r1 == ERR_BAD_RFC2047 && r2 == ERR_BAD_ADDRESS { cdig = fnv_u64(FNV_OFFSET, 2510u64) }
      }

      if cdig == 0u64 {
        stderr_str("phase_mime selftest FAIL case=")
        region er {
          let mut eb = alloc<u8>(32usize) in er
          let en: usize = write_u64_dec(eb, 0usize, tc as u64)
          let _w: i64 = write_stderr_bytes(&eb[0usize..en])
        }
        stderr_str("\n")
        return 1i32
      }
      overall = fnv_u64(overall, cdig)
      pass = pass + 1usize
      if dump {
        stdout_str("case="); stdout_u64(tc as u64)
        stdout_str(" dig="); stdout_hex_u64(cdig)
        stdout_str("\n")
      }
      tc = tc + 1usize
    }

    stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;34;211;238m")
    stdout_str("SELFTEST OK"); stdout_esc(color, "[0m")
    stdout_str(" cases=26 pass="); stdout_u64(pass as u64)
    stdout_str(" digest="); stdout_hex_u64(overall)
    stdout_str("\n")
    0i32
  }
}

// ============================================================================
// 11. CLI Entry Point
// ============================================================================

fn print_help(color: bool) -> () {
  stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;34;211;238m")
  stdout_str("phase_mime"); stdout_esc(color, "[0m")
  stdout_str(" - Pure-Phase Zero-Unsafe RFC 5322/MIME/DKIM/SPF/DMARC Parser\n")
  stdout_str("Usage:\n")
  stdout_str("  phase_mime selftest [--dump] [--no-color]\n")
  stdout_str("  phase_mime parse    [--dump] [--no-color] <file.eml>\n")
  stdout_str("  phase_mime dkim     [--no-color] <file.eml>\n")
  stdout_str("  phase_mime spf      [--no-color] <spf_record>\n")
  stdout_str("  phase_mime dmarc    [--no-color] <dmarc_record>\n")
  stdout_str("  phase_mime bench    [--emails N] [--jobs J] [--no-color]\n")
}

fn main() -> i32 {
  region mr {
    let mut color: bool = !has_no_color_env()
    let mut dump: bool = false
    let mut help: bool = false
    let mut bench_emails: usize = 51200usize
    let mut bench_jobs: usize = 1usize

    let mut cmd = alloc<u8>(64usize) in mr
    let mut cmd_len: usize = 0usize
    let mut pos1 = alloc<u8>(2048usize) in mr
    let mut pos1_len: usize = 0usize
    let mut has_pos1: bool = false
    let mut tmp = alloc<u8>(2048usize) in mr
    let mut u64_out: [u64; 1] = [0u64]

    let argc_i: i64 = cli_arg_count()
    let argc: usize = if argc_i > 0i64 { argc_i as usize } else { 0usize }
    let mut ai: usize = 1usize
    while ai < argc {
      let nr: i64 = cli_arg_bytes(ai, tmp)
      if nr < 0i64 { stderr_str("phase_mime: arg too long\n"); return 2i32 }
      let n: usize = nr as usize
      if arg_eq(tmp, n, "--no-color") {
        color = false
      } else if arg_eq(tmp, n, "--dump") {
        dump = true
      } else if arg_eq(tmp, n, "--help") || arg_eq(tmp, n, "-h") {
        help = true
      } else if arg_eq(tmp, n, "--emails") {
        ai = ai + 1usize
        if ai >= argc { stderr_str("phase_mime: --emails requires a number\n"); return 2i32 }
        let vn: i64 = cli_arg_bytes(ai, tmp)
        if vn <= 0i64 || !parse_u64_strict(tmp, 0usize, vn as usize, &mut u64_out) {
          stderr_str("phase_mime: invalid --emails value\n"); return 2i32
        }
        bench_emails = u64_out[0usize] as usize
      } else if arg_eq(tmp, n, "--jobs") {
        ai = ai + 1usize
        if ai >= argc { stderr_str("phase_mime: --jobs requires a number\n"); return 2i32 }
        let vn: i64 = cli_arg_bytes(ai, tmp)
        if vn <= 0i64 || !parse_u64_strict(tmp, 0usize, vn as usize, &mut u64_out) || u64_out[0usize] == 0u64 {
          stderr_str("phase_mime: invalid --jobs value\n"); return 2i32
        }
        bench_jobs = u64_out[0usize] as usize
      } else if n > 0usize && tmp[0usize] == 45u8 {
        stderr_str("phase_mime: unknown flag\n")
        return 2i32
      } else if cmd_len == 0usize {
        if n >= 64usize { stderr_str("phase_mime: command too long\n"); return 2i32 }
        let _c: usize = copy_bytes(cmd, 0usize, tmp, 0usize, n)
        cmd_len = n
      } else if !has_pos1 {
        if n >= 2047usize { stderr_str("phase_mime: arg too long\n"); return 2i32 }
        let _c: usize = copy_bytes(pos1, 0usize, tmp, 0usize, n)
        pos1[n] = 0u8
        pos1_len = n
        has_pos1 = true
      } else {
        stderr_str("phase_mime: too many arguments\n")
        return 2i32
      }
      ai = ai + 1usize
    }

    if help || cmd_len == 0usize {
      print_help(color)
      return 0i32
    }

    if arg_eq(cmd, cmd_len, "selftest") {
      return run_selftest(color, dump)
    }

    if arg_eq(cmd, cmd_len, "bench") {
      return run_bench(bench_emails, bench_jobs, color)
    }

    if arg_eq(cmd, cmd_len, "spf") {
      if !has_pos1 { stderr_str("phase_mime: spf requires <record>\n"); return 2i32 }
      let mut sm: [usize; 3] = [0usize, 0usize, 0usize]
      let rc: i32 = parse_spf_policy(pos1, 0usize, pos1_len, &mut sm)
      if rc != OK {
        stderr_str("phase_mime: REJECTED "); stderr_str(err_name(rc)); stderr_str("\n")
        return 1i32
      }
      stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;34;211;238m")
      stdout_str("SPF OK"); stdout_esc(color, "[0m")
      stdout_str(" terms="); stdout_u64(sm[0usize] as u64)
      stdout_str(" lookups="); stdout_u64(sm[1usize] as u64)
      stdout_str(" all_qual="); stdout_u64(sm[2usize] as u64)
      stdout_str("\n")
      return 0i32
    }

    if arg_eq(cmd, cmd_len, "dmarc") {
      if !has_pos1 { stderr_str("phase_mime: dmarc requires <record>\n"); return 2i32 }
      let mut dm: [usize; 4] = [0usize, 0usize, 0usize, 0usize]
      let rc: i32 = parse_dmarc_policy(pos1, 0usize, pos1_len, &mut dm)
      if rc != OK {
        stderr_str("phase_mime: REJECTED "); stderr_str(err_name(rc)); stderr_str("\n")
        return 1i32
      }
      stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;34;211;238m")
      stdout_str("DMARC OK"); stdout_esc(color, "[0m")
      stdout_str(" p=");
      if dm[0usize] == DMARC_REJECT { stdout_str("reject") }
      else if dm[0usize] == DMARC_QUARANTINE { stdout_str("quarantine") }
      else { stdout_str("none") }
      stdout_str(" pct="); stdout_u64(dm[2usize] as u64)
      stdout_str(" rua="); stdout_u64(dm[3usize] as u64)
      stdout_str("\n")
      return 0i32
    }

    if arg_eq(cmd, cmd_len, "parse") || arg_eq(cmd, cmd_len, "dkim") {
      if !has_pos1 { stderr_str("phase_mime: file path required\n"); return 2i32 }
      let mut in_buf = alloc<u8>(MAX_FILE_BUF) in mr
      let rl: i64 = read_file_all(pos1, in_buf, MAX_FILE_BUF)
      if rl < 0i64 {
        stderr_str("phase_mime: REJECTED ERR_IO\n")
        return 1i32
      }
      let rlu: usize = rl as usize
      let mut c32 = alloc<u32>(136usize) in mr
      sha256_init_k(c32)
      let mut cbu = alloc<u8>(1280usize) in mr
      let mut unfold_buf = alloc<u8>(MAX_UNFOLD_BUF) in mr
      let mut decode_buf = alloc<u8>(MAX_DECODE_BUF) in mr
      let mut canon_buf = alloc<u8>(MAX_CANON_BUF) in mr
      let mut h_noff = alloc<usize>(MAX_HEADERS) in mr
      let mut h_nlen = alloc<usize>(MAX_HEADERS) in mr
      let mut h_voff = alloc<usize>(MAX_HEADERS) in mr
      let mut h_vlen = alloc<usize>(MAX_HEADERS) in mr
      let mut part_doff = alloc<usize>(MAX_PARTS) in mr
      let mut part_dlen = alloc<usize>(MAX_PARTS) in mr
      let mut part_cte = alloc<usize>(MAX_PARTS) in mr
      let mut part_depth = alloc<usize>(MAX_PARTS) in mr
      let mut res_meta = alloc<usize>(RM_META_LEN) in mr
      let mut dig_out: [u64; 1] = [0u64]
      let mut bh_out = alloc<u8>(32usize) in mr
      let mut hdr_dig = alloc<u8>(32usize) in mr
      let mut work_u8 = alloc<u8>(2048usize) in mr
      let mut work_us = alloc<usize>(512usize) in mr

      let rc: i32 = parse_full_email(
        in_buf, rlu, c32, cbu, unfold_buf, decode_buf, canon_buf,
        h_noff, h_nlen, h_voff, h_vlen, part_doff, part_dlen, part_cte, part_depth,
        res_meta, &mut dig_out, bh_out, hdr_dig, work_u8, work_us
      )
      if rc != OK {
        stderr_str("phase_mime: REJECTED "); stderr_str(err_name(rc)); stderr_str("\n")
        return 1i32
      }
      if arg_eq(cmd, cmd_len, "dkim") {
        if res_meta[RM_DKIM_STATUS] == 0usize {
          stderr_str("phase_mime: REJECTED ERR_BAD_DKIM\n")
          return 1i32
        }
        stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;34;211;238m")
        stdout_str("DKIM OK"); stdout_esc(color, "[0m")
        stdout_str(" bh_sha256="); stdout_hex_bytes(bh_out, 0usize, 32usize)
        stdout_str(" hdr_sha256="); stdout_hex_bytes(hdr_dig, 0usize, 32usize)
        stdout_str("\n")
        return 0i32
      }

      if dump {
        let mut psha = alloc<u8>(32usize) in mr
        for pi in 0usize..res_meta[RM_PARTS] {
          sha256_ctx(c32, cbu, decode_buf, part_doff[pi], part_dlen[pi], psha, 0usize)
          stdout_str("part="); stdout_u64(pi as u64)
          stdout_str(" cte="); stdout_u64(part_cte[pi] as u64)
          stdout_str(" depth="); stdout_u64(part_depth[pi] as u64)
          stdout_str(" len="); stdout_u64(part_dlen[pi] as u64)
          stdout_str(" sha256="); stdout_hex_bytes(psha, 0usize, 32usize)
          stdout_str("\n")
        }
      }
      stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;34;211;238m")
      stdout_str("PARSE OK"); stdout_esc(color, "[0m")
      stdout_str(" headers="); stdout_u64(res_meta[RM_HEADERS] as u64)
      stdout_str(" parts="); stdout_u64(res_meta[RM_PARTS] as u64)
      stdout_str(" decoded_bytes="); stdout_u64(res_meta[RM_DECODED_BYTES] as u64)
      stdout_str(" dkim="); stdout_u64(res_meta[RM_DKIM_STATUS] as u64)
      stdout_str(" digest="); stdout_hex_u64(dig_out[0usize])
      stdout_str("\n")
      return 0i32
    }

    stderr_str("phase_mime: unknown command (try --help)\n")
    2i32
  }
}
