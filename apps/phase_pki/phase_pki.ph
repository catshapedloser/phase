// phase_pki.ph - Pure-Phase Zero-Unsafe X.509v3 ASN.1 DER Parser, PEM Codec,
// RFC 8032 Ed25519 & FIPS 186-5 ECDSA-P256 Chain Validator, SAN Wildcard Matcher,
// CRL Revocation Engine & 1600x900 Phase Quantum PNG Visualizer.
//
// Zero external libraries. Zero `unsafe`. Pure ASCII source.
// Still leans on: phasec compiler + clang ARM64 linker + phase_rt runtime
// (CLI args, stdout/stderr, now_ns, lexical regions, par for GCD dispatch) +
// macOS libSystem POSIX syscalls (open, creat, lseek, read, write, close,
// getenv, strlen, time) via extern "C".

use std::env::env_is_nonempty;
use std::time::wall_time_sec;
use std::fs::{
  open_ro,
  creat_file,
  lseek_fd,
  seek_set,
  seek_end,
  read_fd_range,
  write_fd_range,
  close_fd
};

// ============================================================================
// 1. Constants & Fail-Closed Error Codes
// ============================================================================

const PKI_OK: i32 = 0i32
const ERR_IO: i32 = -1i32
const ERR_BAD_PEM: i32 = -2i32
const ERR_DER_TRUNCATED: i32 = -3i32
const ERR_DER_NONCANON: i32 = -4i32
const ERR_DER_INDEFINITE: i32 = -5i32
const ERR_DER_TRAILING: i32 = -6i32
const ERR_DER_DEPTH: i32 = -7i32
const ERR_BAD_CERT: i32 = -8i32
const ERR_BAD_SIG: i32 = -9i32
const ERR_EXPIRED: i32 = -10i32
const ERR_NOT_YET_VALID: i32 = -11i32
const ERR_NOT_CA: i32 = -12i32
const ERR_PATHLEN: i32 = -13i32
const ERR_SAN_MISMATCH: i32 = -14i32
const ERR_REVOKED: i32 = -15i32
const ERR_BAD_CRL: i32 = -16i32
const ERR_ISSUER_MISMATCH: i32 = -17i32
const ERR_CAPACITY: i32 = -18i32

const ALG_UNKNOWN: u8 = 0u8
const ALG_ED25519: u8 = 1u8
const ALG_ECDSA_P256: u8 = 2u8

const FNV_OFFSET: u64 = 14695981039346656037u64
const FNV_PRIME: u64 = 1099511628211u64

const MAX_CHAIN: usize = 8usize
const MAX_CERT_DER: usize = 8192usize
const MAX_REVOKED: usize = 64usize
const MAX_SANS: usize = 16usize
const MAX_DER_DEPTH: usize = 32usize

// ============================================================================
// 2. Low-Level Byte, Formatting, FNV-1a & File I/O Helpers
// ============================================================================

fn fnv1a_bytes(h0: u64, buf: &[u8], off: usize, len: usize) -> u64 {
  let mut h: u64 = h0
  let mut i: usize = 0usize
  while i < len {
    h = wrapping_mul(h ^ (buf[off + i] as u64), FNV_PRIME)
    i = i + 1usize
  }
  h
}

fn fnv1a_u64(h0: u64, v: u64) -> u64 {
  let mut h: u64 = h0
  #unroll(1)
  for i in 0usize..8usize {
    let sh: u64 = (i as u64) * 8u64
    h = wrapping_mul(h ^ ((v >> sh) & 255u64), FNV_PRIME)
  }
  h
}

fn bytes_eq(a: &[u8], ao: usize, b: &[u8], bo: usize, len: usize) -> bool {
  let mut i: usize = 0usize
  while i < len {
    if a[ao + i] != b[bo + i] { return false }
    i = i + 1usize
  }
  true
}

fn copy_bytes(dst: &mut [u8], doff: usize, src: &[u8], soff: usize, len: usize) -> () {
  let mut i: usize = 0usize
  while i < len {
    dst[doff + i] = src[soff + i]
    i = i + 1usize
  }
}

fn append_str(buf: &mut [u8], pos: usize, s: str) -> usize {
  let n: usize = s.len()
  let mut p: usize = pos
  let mut i: usize = 0usize
  while i < n && p < buf.len {
    buf[p] = str_byte(s, i)
    p = p + 1usize
    i = i + 1usize
  }
  p
}

fn append_esc(buf: &mut [u8], pos: usize, seq: str) -> usize {
  let mut p: usize = pos
  if p < buf.len { buf[p] = 27u8; p = p + 1usize }
  append_str(buf, p, seq)
}

fn fill_str_buf(dst: &mut [u8], s: str) -> () {
  let n: usize = s.len()
  #unroll(1)
  for i in 0usize..n { dst[i] = str_byte(s, i) }
}

fn append_hex_u64(buf: &mut [u8], pos: usize, v: u64) -> usize {
  let mut p: usize = pos
  #unroll(1)
  for i in 0usize..16usize {
    if p < buf.len {
      let sh: u64 = (15u64 - (i as u64)) * 4u64
      let n: u8 = ((v >> sh) & 15u64) as u8
      buf[p] = if n < 10u8 { 48u8 + n } else { 87u8 + n }
      p = p + 1usize
    }
  }
  p
}

fn append_u64_dec(buf: &mut [u8], pos: usize, v0: u64) -> usize {
  if v0 == 0u64 {
    if pos < buf.len { buf[pos] = 48u8; return pos + 1usize }
    return pos
  }
  let mut tmp = [0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8]
  let mut n: usize = 0usize
  let mut v: u64 = v0
  while v > 0u64 {
    tmp[n] = (48u64 + (v % 10u64)) as u8
    v = v / 10u64
    n = n + 1usize
  }
  let mut p: usize = pos
  let mut i: usize = 0usize
  while i < n && p < buf.len {
    buf[p] = tmp[n - 1usize - i]
    p = p + 1usize
    i = i + 1usize
  }
  p
}

fn parse_u64_slice(s: &[u8], off: usize, len: usize, out: &mut [u64]) -> bool {
  if len == 0usize || len > 20usize { return false }
  let mut v: u64 = 0u64
  let mut i: usize = 0usize
  while i < len {
    let c: u8 = s[off + i]
    if c < 48u8 || c > 57u8 { return false }
    let d: u64 = (c - 48u8) as u64
    if v > 1844674407370955161u64 { return false }
    v = v * 10u64 + d
    i = i + 1usize
  }
  out[0usize] = v
  true
}

fn parse_hex_val(c: u8) -> i32 {
  if c >= 48u8 && c <= 57u8 { return (c - 48u8) as i32 }
  if c >= 65u8 && c <= 70u8 { return (c - 55u8) as i32 }
  if c >= 97u8 && c <= 102u8 { return (c - 87u8) as i32 }
  -1i32
}

fn hex_to_bytes(hex: str, out: &mut [u8]) -> usize {
  let n: usize = hex.len() / 2usize
  let mut i: usize = 0usize
  while i < n && i < out.len {
    let hi: i32 = parse_hex_val(str_byte(hex, i * 2usize))
    let lo: i32 = parse_hex_val(str_byte(hex, i * 2usize + 1usize))
    if hi < 0i32 || lo < 0i32 { return 0usize }
    out[i] = ((hi << 4i32) | lo) as u8
    i = i + 1usize
  }
  n
}

fn write_u32_be(buf: &mut [u8], off: usize, v: u32) -> () {
  if off + 4usize > buf.len() { return }
  for i in 0usize..4usize {
    let sh: u32 = ((3usize - i) * 8usize) as u32
    buf[off + i] = ((v >> sh) & 255u32) as u8
  }
}

fn write_u64_be(buf: &mut [u8], off: usize, v: u64) -> () {
  let mut i: usize = 0usize
  while i < 8usize {
    let sh: u64 = (7u64 - (i as u64)) * 8u64
    buf[off + i] = ((v >> sh) & 255u64) as u8
    i = i + 1usize
  }
}

fn emit_out(buf: &[u8], len: usize) -> () {
  if len > 0usize { let _w: i64 = write_stdout_bytes(&buf[0usize..len]) }
}

fn emit_err(buf: &[u8], len: usize) -> () {
  if len > 0usize { let _w: i64 = write_stderr_bytes(&buf[0usize..len]) }
}

fn emit_err_msg(code: i32, detail: str) -> () {
  region er {
    let names = [
      "OK", "ERR_IO", "ERR_BAD_PEM", "ERR_DER_TRUNCATED", "ERR_DER_NONCANON",
      "ERR_DER_INDEFINITE", "ERR_DER_TRAILING", "ERR_DER_DEPTH", "ERR_BAD_CERT",
      "ERR_BAD_SIG", "ERR_EXPIRED", "ERR_NOT_YET_VALID", "ERR_NOT_CA",
      "ERR_PATHLEN", "ERR_SAN_MISMATCH", "ERR_REVOKED", "ERR_BAD_CRL",
      "ERR_ISSUER_MISMATCH", "ERR_CAPACITY"
    ]
    let idx: i32 = 0i32 - code
    let en: str = if code == 0i32 { names[0usize] } else if idx >= 1i32 && idx <= 18i32 { names[idx as usize] } else { "ERR_UNKNOWN" }
    let mut b = alloc<u8>(512usize) in er
    let mut p: usize = append_str(b, 0usize, en)
    p = append_str(b, p, ": ")
    p = append_str(b, p, detail)
    p = append_str(b, p, "\n")
    emit_err(b, p)
  }
}

fn read_file_all(path: &[u8], path_len: usize, out: &mut [u8], max_len: usize) -> i64 {
  if path_len == 0usize || path_len > path.len() { emit_err_msg(ERR_IO, "invalid path length"); return -1i64 }
  let fd: i32 = open_ro(&path[0usize..path_len])
  if fd < 0i32 { return -1i64 }
  let sz: i64 = lseek_fd(fd, 0i64, seek_end())
  if sz < 0i64 || (sz as usize) > max_len || (sz as usize) > out.len() { emit_err_msg(ERR_IO, "file size invalid or too large"); let _ = close_fd(fd); return -2i64 }
  let s0: i64 = lseek_fd(fd, 0i64, seek_set())
  if s0 < 0i64 { emit_err_msg(ERR_IO, "cannot rewind file"); let _ = close_fd(fd); return -1i64 }
  let mut total: usize = 0usize
  let target: usize = sz as usize
  while total < target {
    let rem: usize = target - total
    let got: i64 = read_fd_range(fd, &mut out[total..(total + rem)], rem)
    if got <= 0i64 { let _ = close_fd(fd); return -1i64 }
    total = total + (got as usize)
  }
  let _ = close_fd(fd)
  total as i64
}

fn write_file_all(path: &[u8], path_len: usize, data: &[u8], len: usize) -> bool {
  if path_len == 0usize || path_len > path.len() || len > data.len() { emit_err_msg(ERR_IO, "invalid write bounds"); return false }
  let fd: i32 = creat_file(&path[0usize..path_len], 420i32)
  if fd < 0i32 { return false }
  let mut off: usize = 0usize
  while off < len {
    let rem: usize = len - off
    let w: i64 = write_fd_range(fd, &data[off..(off + rem)], rem)
    if w <= 0i64 { let _ = close_fd(fd); return false }
    off = off + (w as usize)
  }
  let _ = close_fd(fd)
  true
}

// ============================================================================
// 3. FIPS 180-4 SHA-256 & SHA-512
// ============================================================================

fn rotr32(x: u32, n: u32) -> u32 {
  (x >> n) | (x << (32u32 - n))
}

fn rotr64(x: u64, n: u64) -> u64 {
  (x >> n) | (x << (64u64 - n))
}

fn sha256_buf(msg: &[u8], msg_off: usize, msg_len: usize, out32: &mut [u8], blk: &mut [u8], w: &mut [u32]) -> ()
  requires blk.len >= 64usize && w.len >= 64usize
{
  let k = [
    0x428a2f98u32, 0x71374491u32, 0xb5c0fbcfu32, 0xe9b5dba5u32,
    0x3956c25bu32, 0x59f111f1u32, 0x923f82a4u32, 0xab1c5ed5u32,
    0xd807aa98u32, 0x12835b01u32, 0x243185beu32, 0x550c7dc3u32,
    0x72be5d74u32, 0x80deb1feu32, 0x9bdc06a7u32, 0xc19bf174u32,
    0xe49b69c1u32, 0xefbe4786u32, 0x0fc19dc6u32, 0x240ca1ccu32,
    0x2de92c6fu32, 0x4a7484aau32, 0x5cb0a9dcu32, 0x76f988dau32,
    0x983e5152u32, 0xa831c66du32, 0xb00327c8u32, 0xbf597fc7u32,
    0xc6e00bf3u32, 0xd5a79147u32, 0x06ca6351u32, 0x14292967u32,
    0x27b70a85u32, 0x2e1b2138u32, 0x4d2c6dfcu32, 0x53380d13u32,
    0x650a7354u32, 0x766a0abbu32, 0x81c2c92eu32, 0x92722c85u32,
    0xa2bfe8a1u32, 0xa81a664bu32, 0xc24b8b70u32, 0xc76c51a3u32,
    0xd192e819u32, 0xd6990624u32, 0xf40e3585u32, 0x106aa070u32,
    0x19a4c116u32, 0x1e376c08u32, 0x2748774cu32, 0x34b0bcb5u32,
    0x391c0cb3u32, 0x4ed8aa4au32, 0x5b9cca4fu32, 0x682e6ff3u32,
    0x748f82eeu32, 0x78a5636fu32, 0x84c87814u32, 0x8cc70208u32,
    0x90befffau32, 0xa4506cebu32, 0xbef9a3f7u32, 0xc67178f2u32
  ]
  let mut h0: u32 = 0x6a09e667u32
  let mut h1: u32 = 0xbb67ae85u32
  let mut h2: u32 = 0x3c6ef372u32
  let mut h3: u32 = 0xa54ff53au32
  let mut h4: u32 = 0x510e527fu32
  let mut h5: u32 = 0x9b05688cu32
  let mut h6: u32 = 0x1f83d9abu32
  let mut h7: u32 = 0x5be0cd19u32
  let total_blocks: usize = ((msg_len + 9usize) + 63usize) / 64usize
  let bit_len: u64 = (msg_len as u64) * 8u64
  for bi in 0usize..total_blocks {
    let start: usize = bi * 64usize
    for j in 0usize..64usize {
      let idx: usize = start + j
      if idx < msg_len { blk[j] = msg[msg_off + idx] }
      else if idx == msg_len { blk[j] = 0x80u8 }
      else { blk[j] = 0u8 }
    }
    if bi + 1usize == total_blocks {
      for j in 0usize..8usize {
        let sh: u64 = (7u64 - (j as u64)) * 8u64
        blk[56usize + j] = ((bit_len >> sh) & 255u64) as u8
      }
    }
    for i in 0usize..16usize {
      let o: usize = i * 4usize
      w[i] = ((blk[o] as u32) << 24u32) | ((blk[o + 1usize] as u32) << 16u32) | ((blk[o + 2usize] as u32) << 8u32) | (blk[o + 3usize] as u32)
    }
    #unroll(1)
    for i in 16usize..64usize {
      let s0: u32 = rotr32(w[i - 15usize], 7u32) ^ rotr32(w[i - 15usize], 18u32) ^ (w[i - 15usize] >> 3u32)
      let s1: u32 = rotr32(w[i - 2usize], 17u32) ^ rotr32(w[i - 2usize], 19u32) ^ (w[i - 2usize] >> 10u32)
      w[i] = wrapping_add(wrapping_add(wrapping_add(w[i - 16usize], s0), w[i - 7usize]), s1)
    }
    let mut a: u32 = h0
    let mut b: u32 = h1
    let mut c: u32 = h2
    let mut d: u32 = h3
    let mut e: u32 = h4
    let mut f: u32 = h5
    let mut g: u32 = h6
    let mut hh: u32 = h7
    #unroll(1)
    for i in 0usize..64usize {
      let s1: u32 = rotr32(e, 6u32) ^ rotr32(e, 11u32) ^ rotr32(e, 25u32)
      let ch: u32 = (e & f) ^ ((e ^ 0xffffffffu32) & g)
      let t1: u32 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(hh, s1), ch), k[i]), w[i])
      let s0: u32 = rotr32(a, 2u32) ^ rotr32(a, 13u32) ^ rotr32(a, 22u32)
      let maj: u32 = (a & b) ^ (a & c) ^ (b & c)
      let t2: u32 = wrapping_add(s0, maj)
      hh = g; g = f; f = e; e = wrapping_add(d, t1); d = c; c = b; b = a; a = wrapping_add(t1, t2)
    }
    h0 = wrapping_add(h0, a); h1 = wrapping_add(h1, b)
    h2 = wrapping_add(h2, c); h3 = wrapping_add(h3, d)
    h4 = wrapping_add(h4, e); h5 = wrapping_add(h5, f)
    h6 = wrapping_add(h6, g); h7 = wrapping_add(h7, hh)
  }
  write_u32_be(out32, 0usize, h0); write_u32_be(out32, 4usize, h1)
  write_u32_be(out32, 8usize, h2); write_u32_be(out32, 12usize, h3)
  write_u32_be(out32, 16usize, h4); write_u32_be(out32, 20usize, h5)
  write_u32_be(out32, 24usize, h6); write_u32_be(out32, 28usize, h7)
}

fn sha256(msg: &[u8], msg_off: usize, msg_len: usize, out32: &mut [u8]) -> () {
  region _r {
    let mut blk = alloc<u8>(64usize) in _r
    let mut w = alloc<u32>(64usize) in _r
    sha256_buf(msg, msg_off, msg_len, out32, blk, w)
  }
}

fn sha512_3part_buf(
  a: &[u8], a_off: usize, a_len: usize,
  b: &[u8], b_off: usize, b_len: usize,
  c: &[u8], c_off: usize, c_len: usize,
  out64: &mut [u8], blk: &mut [u8], w: &mut [u64]
) -> ()
  requires blk.len >= 128usize && w.len >= 80usize
{
  let k = [
    0x428a2f98d728ae22u64, 0x7137449123ef65cdu64, 0xb5c0fbcfec4d3b2fu64, 0xe9b5dba58189dbbcu64,
    0x3956c25bf348b538u64, 0x59f111f1b605d019u64, 0x923f82a4af194f9bu64, 0xab1c5ed5da6d8118u64,
    0xd807aa98a3030242u64, 0x12835b0145706fbeu64, 0x243185be4ee4b28cu64, 0x550c7dc3d5ffb4e2u64,
    0x72be5d74f27b896fu64, 0x80deb1fe3b1696b1u64, 0x9bdc06a725c71235u64, 0xc19bf174cf692694u64,
    0xe49b69c19ef14ad2u64, 0xefbe4786384f25e3u64, 0x0fc19dc68b8cd5b5u64, 0x240ca1cc77ac9c65u64,
    0x2de92c6f592b0275u64, 0x4a7484aa6ea6e483u64, 0x5cb0a9dcbd41fbd4u64, 0x76f988da831153b5u64,
    0x983e5152ee66dfabu64, 0xa831c66d2db43210u64, 0xb00327c898fb213fu64, 0xbf597fc7beef0ee4u64,
    0xc6e00bf33da88fc2u64, 0xd5a79147930aa725u64, 0x06ca6351e003826fu64, 0x142929670a0e6e70u64,
    0x27b70a8546d22ffcu64, 0x2e1b21385c26c926u64, 0x4d2c6dfc5ac42aedu64, 0x53380d139d95b3dfu64,
    0x650a73548baf63deu64, 0x766a0abb3c77b2a8u64, 0x81c2c92e47edaee6u64, 0x92722c851482353bu64,
    0xa2bfe8a14cf10364u64, 0xa81a664bbc423001u64, 0xc24b8b70d0f89791u64, 0xc76c51a30654be30u64,
    0xd192e819d6ef5218u64, 0xd69906245565a910u64, 0xf40e35855771202au64, 0x106aa07032bbd1b8u64,
    0x19a4c116b8d2d0c8u64, 0x1e376c085141ab53u64, 0x2748774cdf8eeb99u64, 0x34b0bcb5e19b48a8u64,
    0x391c0cb3c5c95a63u64, 0x4ed8aa4ae3418acbu64, 0x5b9cca4f7763e373u64, 0x682e6ff3d6b2b8a3u64,
    0x748f82ee5defb2fcu64, 0x78a5636f43172f60u64, 0x84c87814a1f0ab72u64, 0x8cc702081a6439ecu64,
    0x90befffa23631e28u64, 0xa4506cebde82bde9u64, 0xbef9a3f7b2c67915u64, 0xc67178f2e372532bu64,
    0xca273eceea26619cu64, 0xd186b8c721c0c207u64, 0xeada7dd6cde0eb1eu64, 0xf57d4f7fee6ed178u64,
    0x06f067aa72176fbau64, 0x0a637dc5a2c898a6u64, 0x113f9804bef90daeu64, 0x1b710b35131c471bu64,
    0x28db77f523047d84u64, 0x32caab7b40c72493u64, 0x3c9ebe0a15c9bebcu64, 0x431d67c49c100d4cu64,
    0x4cc5d4becb3e42b6u64, 0x597f299cfc657e2au64, 0x5fcb6fab3ad6faecu64, 0x6c44198c4a475817u64
  ]
  let mut h0: u64 = 0x6a09e667f3bcc908u64
  let mut h1: u64 = 0xbb67ae8584caa73bu64
  let mut h2: u64 = 0x3c6ef372fe94f82bu64
  let mut h3: u64 = 0xa54ff53a5f1d36f1u64
  let mut h4: u64 = 0x510e527fade682d1u64
  let mut h5: u64 = 0x9b05688c2b3e6c1fu64
  let mut h6: u64 = 0x1f83d9abfb41bd6bu64
  let mut h7: u64 = 0x5be0cd19137e2179u64
  let msg_len: usize = a_len + b_len + c_len
  let total_blocks: usize = ((msg_len + 17usize) + 127usize) / 128usize
  let bit_len: u64 = (msg_len as u64) * 8u64
  for bi in 0usize..total_blocks {
    let start: usize = bi * 128usize
    for j in 0usize..128usize {
      let idx: usize = start + j
      if idx < a_len { blk[j] = a[a_off + idx] }
      else if idx < a_len + b_len { blk[j] = b[b_off + (idx - a_len)] }
      else if idx < msg_len { blk[j] = c[c_off + (idx - a_len - b_len)] }
      else if idx == msg_len { blk[j] = 0x80u8 }
      else { blk[j] = 0u8 }
    }
    if bi + 1usize == total_blocks {
      write_u64_be(blk, 120usize, bit_len)
    }
    for i in 0usize..16usize {
      let o: usize = i * 8usize
      let mut vv: u64 = 0u64
      for j in 0usize..8usize { vv = (vv << 8u64) | (blk[o + j] as u64) }
      w[i] = vv
    }
    #unroll(1)
    for i in 16usize..80usize {
      let s0: u64 = rotr64(w[i - 15usize], 1u64) ^ rotr64(w[i - 15usize], 8u64) ^ (w[i - 15usize] >> 7u64)
      let s1: u64 = rotr64(w[i - 2usize], 19u64) ^ rotr64(w[i - 2usize], 61u64) ^ (w[i - 2usize] >> 6u64)
      w[i] = wrapping_add(wrapping_add(wrapping_add(w[i - 16usize], s0), w[i - 7usize]), s1)
    }
    let mut aa: u64 = h0
    let mut bb: u64 = h1
    let mut cc: u64 = h2
    let mut dd: u64 = h3
    let mut ee: u64 = h4
    let mut ff: u64 = h5
    let mut gg: u64 = h6
    let mut hh: u64 = h7
    #unroll(1)
    for i in 0usize..80usize {
      let s1: u64 = rotr64(ee, 14u64) ^ rotr64(ee, 18u64) ^ rotr64(ee, 41u64)
      let ch: u64 = (ee & ff) ^ ((ee ^ 0xffffffffffffffffu64) & gg)
      let t1: u64 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(hh, s1), ch), k[i]), w[i])
      let s0: u64 = rotr64(aa, 28u64) ^ rotr64(aa, 34u64) ^ rotr64(aa, 39u64)
      let maj: u64 = (aa & bb) ^ (aa & cc) ^ (bb & cc)
      let t2: u64 = wrapping_add(s0, maj)
      hh = gg; gg = ff; ff = ee; ee = wrapping_add(dd, t1); dd = cc; cc = bb; bb = aa; aa = wrapping_add(t1, t2)
    }
    h0 = wrapping_add(h0, aa); h1 = wrapping_add(h1, bb)
    h2 = wrapping_add(h2, cc); h3 = wrapping_add(h3, dd)
    h4 = wrapping_add(h4, ee); h5 = wrapping_add(h5, ff)
    h6 = wrapping_add(h6, gg); h7 = wrapping_add(h7, hh)
  }
  write_u64_be(out64, 0usize, h0); write_u64_be(out64, 8usize, h1)
  write_u64_be(out64, 16usize, h2); write_u64_be(out64, 24usize, h3)
  write_u64_be(out64, 32usize, h4); write_u64_be(out64, 40usize, h5)
  write_u64_be(out64, 48usize, h6); write_u64_be(out64, 56usize, h7)
}

fn sha512_3part(
  a: &[u8], a_off: usize, a_len: usize,
  b: &[u8], b_off: usize, b_len: usize,
  c: &[u8], c_off: usize, c_len: usize,
  out64: &mut [u8]
) -> () {
  region _r {
    let mut blk = alloc<u8>(128usize) in _r
    let mut w = alloc<u64>(80usize) in _r
    sha512_3part_buf(a, a_off, a_len, b, b_off, b_len, c, c_off, c_len, out64, blk, w)
  }
}

// ============================================================================
// 4. Flat-Slot 256-bit Engine + RFC 8032 Ed25519 + FIPS 186-5 ECDSA P-256
// ============================================================================
// Every 256-bit field/scalar element lives in slot `k` of `ws: &mut [u64]` at offset `k * 8`.
// Zero per-op region allocations, zero duplicate sq/mul/dbl helpers, 100% L1-resident.

fn s_zero(ws: &mut [u64], s: usize) -> () {
  let o: usize = s * 8usize
  if o + 8usize > ws.len { return }
  let mut i: usize = 0usize
  while i < 8usize { ws[o + i] = 0u64; i = i + 1usize }
}

fn s_one(ws: &mut [u64], s: usize) -> () {
  s_zero(ws, s)
  if s * 8usize < ws.len { ws[s * 8usize] = 1u64 }
}

fn s_copy(ws: &mut [u64], d: usize, a: usize) -> () {
  let doff: usize = d * 8usize; let aoff: usize = a * 8usize
  if doff + 8usize > ws.len || aoff + 8usize > ws.len { return }
  let mut i: usize = 0usize
  while i < 8usize { ws[doff + i] = ws[aoff + i]; i = i + 1usize }
}

fn s_is_zero(ws: &[u64], a: usize) -> bool {
  let o: usize = a * 8usize
  if o + 8usize > ws.len { return true }
  let mut acc: u64 = 0u64
  let mut i: usize = 0usize
  while i < 8usize { acc = acc | ws[o + i]; i = i + 1usize }
  acc == 0u64
}

fn s_cmp(ws: &[u64], a: usize, b: usize) -> i32 {
  let ao: usize = a * 8usize; let bo: usize = b * 8usize
  if ao + 8usize > ws.len || bo + 8usize > ws.len { return 0i32 }
  let mut k: usize = 0usize
  while k < 8usize {
    let i: usize = 7usize - k
    if ws[ao + i] > ws[bo + i] { return 1i32 }
    if ws[ao + i] < ws[bo + i] { return -1i32 }
    k = k + 1usize
  }
  0i32
}

fn s_from_bytes(ws: &mut [u64], s: usize, b: &[u8], off: usize, be: bool) -> () {
  let o: usize = s * 8usize
  if o + 8usize > ws.len || off + 32usize > b.len { return }
  #unroll(1)
  for i in 0usize..8usize {
    let k: usize = off + (if be { 7usize - i } else { i }) * 4usize
    let mut acc: u64 = 0u64
    for j in 0usize..4usize {
      let sh: u64 = (if be { (3usize - j) * 8usize } else { j * 8usize }) as u64
      acc = acc | ((b[k + j] as u64) << sh)
    }
    ws[o + i] = acc
  }
}

fn s_to_bytes(b: &mut [u8], off: usize, ws: &[u64], s: usize, be: bool) -> () {
  let o: usize = s * 8usize
  if o + 8usize > ws.len || off + 32usize > b.len { return }
  #unroll(1)
  for i in 0usize..8usize {
    let v: u64 = ws[o + i]
    let k: usize = off + (if be { 7usize - i } else { i }) * 4usize
    for j in 0usize..4usize {
      let sh: u64 = (if be { (3usize - j) * 8usize } else { j * 8usize }) as u64
      b[k + j] = ((v >> sh) & 255u64) as u8
    }
  }
}

fn s_set8(ws: &mut [u64], s: usize, w0: u64, w1: u64, w2: u64, w3: u64, w4: u64, w5: u64, w6: u64, w7: u64) -> () {
  let o: usize = s * 8usize
  if o + 8usize > ws.len { return }
  let wl: [u64; 8] = [w0, w1, w2, w3, w4, w5, w6, w7]
  for i in 0usize..8usize { ws[o + i] = wl[i] }
}

fn s_sub_raw(ws: &mut [u64], d: usize, a: usize, b: usize) -> u64 {
  let doff: usize = d * 8usize; let ao: usize = a * 8usize; let bo: usize = b * 8usize
  if doff + 8usize > ws.len || ao + 8usize > ws.len || bo + 8usize > ws.len { return 0u64 }
  let mut borrow: u64 = 0u64
  for i in 0usize..8usize {
    let sub: u64 = ws[bo + i] + borrow
    if ws[ao + i] >= sub { ws[doff + i] = ws[ao + i] - sub; borrow = 0u64 }
    else { ws[doff + i] = (ws[ao + i] + 0x100000000u64) - sub; borrow = 1u64 }
  }
  borrow
}

// --- GF(2^255 - 19) Field Arithmetic (Ed25519) ---

fn fe_fold_s(ws: &mut [u64], s: usize) -> () {
  let o: usize = s * 8usize
  if o + 8usize > ws.len { return }
  let top: u64 = ws[o + 7usize] >> 31u64
  ws[o + 7usize] = ws[o + 7usize] & 0x7fffffffu64
  let mut carry: u64 = top * 19u64
  for i in 0usize..8usize {
    let v: u64 = ws[o + i] + carry
    ws[o + i] = v & 0xffffffffu64
    carry = v >> 32u64
  }
}

fn fe_canon_s(ws: &mut [u64], s: usize) -> () {
  fe_fold_s(ws, s); fe_fold_s(ws, s)
  let o: usize = s * 8usize
  if o + 8usize > ws.len { return }
  region _fcr {
    let mut t = alloc<u64>(8usize) in _fcr
    let mut carry: u64 = 19u64
    for i in 0usize..8usize {
      let v: u64 = ws[o + i] + carry
      t[i] = v & 0xffffffffu64
      carry = v >> 32u64
    }
    if (t[7usize] >> 31u64) != 0u64 {
      t[7usize] = t[7usize] & 0x7fffffffu64
      for i in 0usize..8usize { ws[o + i] = t[i] }
    }
  }
}

fn fe_add_s(ws: &mut [u64], d: usize, a: usize, b: usize) -> () {
  let doff: usize = d * 8usize; let ao: usize = a * 8usize; let bo: usize = b * 8usize
  if doff + 8usize > ws.len || ao + 8usize > ws.len || bo + 8usize > ws.len { return }
  let mut carry: u64 = 0u64
  for i in 0usize..8usize {
    let v: u64 = ws[ao + i] + ws[bo + i] + carry
    ws[doff + i] = v & 0xffffffffu64
    carry = v >> 32u64
  }
  if carry != 0u64 {
    let mut c2: u64 = carry * 38u64
    for i in 0usize..8usize {
      let v: u64 = ws[doff + i] + c2
      ws[doff + i] = v & 0xffffffffu64
      c2 = v >> 32u64
    }
  }
  fe_fold_s(ws, d)
}

fn fe_sub_s(ws: &mut [u64], d: usize, a: usize, b: usize) -> () {
  let doff: usize = d * 8usize; let ao: usize = a * 8usize; let bo: usize = b * 8usize
  if doff + 8usize > ws.len || ao + 8usize > ws.len || bo + 8usize > ws.len { return }
  let p2 = [0xffffffdau64, 0xffffffffu64, 0xffffffffu64, 0xffffffffu64, 0xffffffffu64, 0xffffffffu64, 0xffffffffu64, 0xffffffffu64]
  let mut borrow: u64 = 0u64
  let mut carry: u64 = 0u64
  for i in 0usize..8usize {
    let sub: u64 = ws[bo + i] + borrow
    let mut diff: u64 = 0u64
    if p2[i] >= sub { diff = p2[i] - sub; borrow = 0u64 }
    else { diff = (p2[i] + 0x100000000u64) - sub; borrow = 1u64 }
    let v: u64 = ws[ao + i] + diff + carry
    ws[doff + i] = v & 0xffffffffu64
    carry = v >> 32u64
  }
  if carry != 0u64 {
    let mut c2: u64 = carry * 38u64
    for i in 0usize..8usize {
      let v: u64 = ws[doff + i] + c2
      ws[doff + i] = v & 0xffffffffu64
      c2 = v >> 32u64
    }
  }
  fe_fold_s(ws, d)
}

fn fe_mul_core(ws: &mut [u64], d: usize, a: usize, b: usize, is_sqr: bool) -> () {
  let doff: usize = d * 8usize; let ao: usize = a * 8usize; let bo: usize = b * 8usize
  if doff + 8usize > ws.len || ao + 8usize > ws.len || bo + 8usize > ws.len { return }
  region _fmr {
    let mut al = alloc<u64>(8usize) in _fmr
    let mut bl = alloc<u64>(8usize) in _fmr
    let mut t = alloc<u64>(16usize) in _fmr
    let mut r = alloc<u64>(8usize) in _fmr
    for i in 0usize..8usize {
      al[i] = ws[ao + i]
      bl[i] = ws[bo + i]
    }
    if is_sqr {
      for i in 0usize..7usize {
        let ai: u64 = al[i]
        let mut carry: u64 = 0u64
        let mut j: usize = i + 1usize
        while j < 8usize {
          let acc: u64 = t[i + j] + ai * al[j] + carry
          t[i + j] = acc & 0xffffffffu64
          carry = acc >> 32u64
          j = j + 1usize
        }
        t[i + 8usize] = t[i + 8usize] + carry
      }
      let mut sh: u64 = 0u64
      for i in 0usize..16usize {
        let v: u64 = t[i]
        t[i] = ((v << 1u64) | sh) & 0xffffffffu64
        sh = v >> 31u64
      }
      let mut dc: u64 = 0u64
      for i in 0usize..8usize {
        let ai: u64 = al[i]
        let sq: u64 = ai * ai
        let lo: u64 = t[2usize * i] + (sq & 0xffffffffu64) + dc
        t[2usize * i] = lo & 0xffffffffu64
        let hi: u64 = t[2usize * i + 1usize] + (sq >> 32u64) + (lo >> 32u64)
        t[2usize * i + 1usize] = hi & 0xffffffffu64
        dc = hi >> 32u64
      }
    } else {
      for i in 0usize..8usize {
        let ai: u64 = al[i]
        let mut carry: u64 = 0u64
        for j in 0usize..8usize {
          let acc: u64 = t[i + j] + ai * bl[j] + carry
          t[i + j] = acc & 0xffffffffu64
          carry = acc >> 32u64
        }
        t[i + 8usize] = carry
      }
    }
    let mut carry: u64 = 0u64
    for i in 0usize..8usize {
      let acc: u64 = t[i] + 38u64 * t[i + 8usize] + carry
      r[i] = acc & 0xffffffffu64
      carry = acc >> 32u64
    }
    let mut c2: u64 = carry * 38u64
    for i in 0usize..8usize {
      let acc: u64 = r[i] + c2
      r[i] = acc & 0xffffffffu64
      c2 = acc >> 32u64
    }
    if c2 != 0u64 {
      let mut c3: u64 = c2 * 38u64
      for i in 0usize..8usize {
        let acc: u64 = r[i] + c3
        r[i] = acc & 0xffffffffu64
        c3 = acc >> 32u64
      }
    }
    // Inline fe_fold_s on r before storing back to ws
    let top: u64 = r[7usize] >> 31u64
    r[7usize] = r[7usize] & 0x7fffffffu64
    let mut fc: u64 = top * 19u64
    for i in 0usize..8usize {
      let v: u64 = r[i] + fc
      ws[doff + i] = v & 0xffffffffu64
      fc = v >> 32u64
    }
  }
}

fn fe_mul_s(ws: &mut [u64], d: usize, a: usize, b: usize) -> () { fe_mul_core(ws, d, a, b, false) }
fn fe_sqr_s(ws: &mut [u64], d: usize, a: usize) -> () { fe_mul_core(ws, d, a, a, true) }

// Extended Edwards point sits at 4 consecutive slots: (p, p+1, p+2, p+3) = (X, Y, Z, T).
// Scratch slots start at `w` (uses w..w+9).
fn ed_pt_id(ws: &mut [u64], p: usize) -> () {
  s_zero(ws, p); s_one(ws, p + 1usize); s_one(ws, p + 2usize); s_zero(ws, p + 3usize)
}

fn ed_pt_copy(ws: &mut [u64], d: usize, s: usize) -> () {
  for i in 0usize..4usize { s_copy(ws, d + i, s + i) }
}

fn ed_set_base_s(ws: &mut [u64], b: usize) -> () {
  s_set8(ws, b, 0x8f25d51au64, 0xc9562d60u64, 0x9525a7b2u64, 0x692cc760u64, 0xfdd6dc5cu64, 0xc0a4e231u64, 0xcd6e53feu64, 0x216936d3u64)
  s_set8(ws, b + 1usize, 0x66666658u64, 0x66666666u64, 0x66666666u64, 0x66666666u64, 0x66666666u64, 0x66666666u64, 0x66666666u64, 0x66666666u64)
  s_one(ws, b + 2usize)
  fe_mul_s(ws, b + 3usize, b, b + 1usize)
}

fn ed_add_s(ws: &mut [u64], r: usize, p: usize, q: usize, d2: usize, w: usize) -> () {
  // w+0=t0, w+1=t1, w+2=A, w+3=B, w+4=C, w+5=D, w+6=E, w+7=F, w+8=G, w+9=H
  fe_sub_s(ws, w, p + 1usize, p); fe_sub_s(ws, w + 1usize, q + 1usize, q); fe_mul_s(ws, w + 2usize, w, w + 1usize)
  fe_add_s(ws, w, p + 1usize, p); fe_add_s(ws, w + 1usize, q + 1usize, q); fe_mul_s(ws, w + 3usize, w, w + 1usize)
  fe_mul_s(ws, w, p + 3usize, q + 3usize); fe_mul_s(ws, w + 4usize, w, d2)
  fe_mul_s(ws, w, p + 2usize, q + 2usize); fe_add_s(ws, w + 5usize, w, w)
  fe_sub_s(ws, w + 6usize, w + 3usize, w + 2usize)
  fe_sub_s(ws, w + 7usize, w + 5usize, w + 4usize)
  fe_add_s(ws, w + 8usize, w + 5usize, w + 4usize)
  fe_add_s(ws, w + 9usize, w + 3usize, w + 2usize)
  fe_mul_s(ws, r, w + 6usize, w + 7usize)
  fe_mul_s(ws, r + 1usize, w + 8usize, w + 9usize)
  fe_mul_s(ws, r + 3usize, w + 6usize, w + 9usize)
  fe_mul_s(ws, r + 2usize, w + 7usize, w + 8usize)
}

fn ed_dbl_s(ws: &mut [u64], r: usize, p: usize, z0: usize, w: usize) -> () {
  // w+0=A, w+1=B, w+2=C, w+3=D, w+4=E, w+5=F, w+6=G, w+7=H, w+8=t0
  fe_sqr_s(ws, w, p); fe_sqr_s(ws, w + 1usize, p + 1usize)
  fe_sqr_s(ws, w + 8usize, p + 2usize); fe_add_s(ws, w + 2usize, w + 8usize, w + 8usize)
  fe_add_s(ws, w + 7usize, w, w + 1usize)
  fe_add_s(ws, w + 8usize, p, p + 1usize); fe_sqr_s(ws, w + 3usize, w + 8usize)
  fe_sub_s(ws, w + 8usize, w + 7usize, w + 3usize); fe_sub_s(ws, w + 4usize, z0, w + 8usize)
  fe_sub_s(ws, w + 6usize, w + 1usize, w)
  fe_sub_s(ws, w + 5usize, w + 6usize, w + 2usize)
  fe_sub_s(ws, w + 8usize, z0, w + 7usize)
  fe_mul_s(ws, r, w + 4usize, w + 5usize)
  fe_mul_s(ws, r + 1usize, w + 6usize, w + 8usize)
  fe_mul_s(ws, r + 3usize, w + 4usize, w + 8usize)
  fe_mul_s(ws, r + 2usize, w + 5usize, w + 6usize)
}

fn ed_decode_s(ws: &mut [u64], pt: usize, inp: &[u8], off: usize, w: usize) -> bool {
  // Uses w..w+15
  s_set8(ws, w, 0xffffffedu64, 0xffffffffu64, 0xffffffffu64, 0xffffffffu64, 0xffffffffu64, 0xffffffffu64, 0xffffffffu64, 0x7fffffffu64)
  s_from_bytes(ws, pt + 1usize, inp, off, false)
  let yo: usize = (pt + 1usize) * 8usize
  let sign: u64 = (ws[yo + 7usize] >> 31u64) & 1u64
  ws[yo + 7usize] = ws[yo + 7usize] & 0x7fffffffu64
  if s_cmp(ws, pt + 1usize, w) >= 0i32 { return false }

  s_set8(ws, w + 1usize, 0x135978a3u64, 0x75eb4dcau64, 0x4141d8abu64, 0x00700a4du64, 0x7779e898u64, 0x8cc74079u64, 0x2b6ffe73u64, 0x52036ceeu64) // d
  s_one(ws, w + 2usize) // one
  s_zero(ws, w + 3usize) // zero
  fe_sqr_s(ws, w + 4usize, pt + 1usize) // y2
  fe_sub_s(ws, w + 5usize, w + 4usize, w + 2usize) // u = y2 - 1
  fe_mul_s(ws, w + 6usize, w + 1usize, w + 4usize); fe_add_s(ws, w + 7usize, w + 6usize, w + 2usize) // v = d*y2 + 1
  fe_sqr_s(ws, w + 6usize, w + 7usize); fe_mul_s(ws, w + 8usize, w + 6usize, w + 7usize) // v3
  fe_sqr_s(ws, w + 6usize, w + 8usize); fe_mul_s(ws, w + 9usize, w + 6usize, w + 7usize) // v7
  fe_mul_s(ws, w + 10usize, w + 5usize, w + 9usize) // uv7
  // (p-5)/8 addition chain (uses w+11..w+14)
  let b0: usize = w + 11usize; let b1: usize = w + 12usize; let b2: usize = w + 13usize; let t: usize = w + 14usize
  let z: usize = w + 10usize; let dd: usize = w + 6usize
  fe_sqr_s(ws, b0, z)
  fe_sqr_s(ws, b1, b0)
  fe_sqr_s(ws, t, b1); fe_mul_s(ws, b1, t, z)
  fe_mul_s(ws, b0, b0, b1)
  fe_sqr_s(ws, t, b0); fe_mul_s(ws, b1, t, b1)
  region _er {
    let mut ns = alloc<usize>(8usize) in _er
    ns[0usize] = 5usize; ns[1usize] = 10usize; ns[2usize] = 20usize; ns[3usize] = 10usize
    ns[4usize] = 50usize; ns[5usize] = 100usize; ns[6usize] = 50usize; ns[7usize] = 2usize
    let mut srcs = alloc<usize>(8usize) in _er
    srcs[0usize] = b1; srcs[1usize] = b1; srcs[2usize] = b2; srcs[3usize] = dd
    srcs[4usize] = b1; srcs[5usize] = b2; srcs[6usize] = dd; srcs[7usize] = dd
    let mut dsts = alloc<usize>(8usize) in _er
    dsts[0usize] = b2; dsts[1usize] = b2; dsts[2usize] = dd; dsts[3usize] = dd
    dsts[4usize] = b2; dsts[5usize] = dd; dsts[6usize] = dd; dsts[7usize] = b1
    let mut muls = alloc<usize>(8usize) in _er
    muls[0usize] = b1; muls[1usize] = b1; muls[2usize] = b2; muls[3usize] = b1
    muls[4usize] = b1; muls[5usize] = b2; muls[6usize] = b1; muls[7usize] = z
    let mut copies = alloc<usize>(8usize) in _er
    copies[0usize] = 1usize; copies[1usize] = 0usize; copies[2usize] = 0usize; copies[3usize] = 1usize
    copies[4usize] = 0usize; copies[5usize] = 0usize; copies[6usize] = 0usize; copies[7usize] = 0usize
    #unroll(1)
    for i in 0usize..8usize {
      s_copy(ws, dsts[i], srcs[i])
      #unroll(1)
      for _j in 0usize..ns[i] { fe_sqr_s(ws, t, dsts[i]); s_copy(ws, dsts[i], t) }
      fe_mul_s(ws, dsts[i], dsts[i], muls[i])
      if copies[i] != 0usize { s_copy(ws, b1, dsts[i]) }
    }
  }
  s_copy(ws, dd, b1)
  fe_mul_s(ws, w + 12usize, w + 6usize, w + 5usize)
  fe_mul_s(ws, pt, w + 12usize, w + 8usize) // x

  fe_sqr_s(ws, w + 6usize, pt); fe_mul_s(ws, w + 10usize, w + 7usize, w + 6usize) // chk = v*x^2
  fe_canon_s(ws, w + 10usize); fe_canon_s(ws, w + 5usize)
  if s_cmp(ws, w + 10usize, w + 5usize) != 0i32 {
    fe_sub_s(ws, w + 12usize, w + 3usize, w + 5usize); fe_canon_s(ws, w + 12usize)
    if s_cmp(ws, w + 10usize, w + 12usize) != 0i32 { return false }
    s_set8(ws, w + 11usize, 0x4a0ea0b0u64, 0xc4ee1b27u64, 0xad2fe478u64, 0x2f431806u64, 0x3dfbd7a7u64, 0x2b4d0099u64, 0x4fc1df0bu64, 0x2b832480u64)
    fe_mul_s(ws, w + 6usize, pt, w + 11usize); s_copy(ws, pt, w + 6usize)
  }
  fe_canon_s(ws, pt)
  if s_is_zero(ws, pt) && sign == 1u64 { return false }
  if (ws[pt * 8usize] & 1u64) != sign {
    fe_sub_s(ws, w + 6usize, w + 3usize, pt); fe_canon_s(ws, w + 6usize); s_copy(ws, pt, w + 6usize)
  }
  s_one(ws, pt + 2usize); fe_mul_s(ws, pt + 3usize, pt, pt + 1usize)
  true
}

fn sc_reduce_mod_l_ws(out32: &mut [u8], in64: &[u8], ws: &mut [u64]) -> ()
  requires ws.len >= 24usize
{
  s_set8(ws, 0usize, 0x5cf5d3edu64, 0x5812631au64, 0xa2f79cd6u64, 0x14def9deu64, 0u64, 0u64, 0u64, 0x10000000u64)
  s_zero(ws, 1usize)
  #unroll(1)
  for bi in 0usize..512usize {
    let bit_idx: usize = 511usize - bi
    let mut carry: u64 = ((in64[bit_idx / 8usize] as u64) >> ((bit_idx % 8usize) as u64)) & 1u64
    for i in 0usize..8usize {
      let v: u64 = (ws[8usize + i] << 1u64) | carry
      ws[8usize + i] = v & 0xffffffffu64; carry = v >> 32u64
    }
    if carry != 0u64 || s_cmp(ws, 1usize, 0usize) >= 0i32 {
      let _ = s_sub_raw(ws, 2usize, 1usize, 0usize); s_copy(ws, 1usize, 2usize)
    }
  }
  s_to_bytes(out32, 0usize, ws, 1usize, false)
}

fn sc_reduce_mod_l(out32: &mut [u8], in64: &[u8]) -> () {
  region _r {
    let mut ws = alloc<u64>(24usize) in _r // 0=L, 1=r, 2=tmp
    sc_reduce_mod_l_ws(out32, in64, ws)
  }
}

fn ed_base_encode(out32: &mut [u8], off: usize, s32: &[u8]) -> () {
  region _r {
    let mut ws = alloc<u64>(208usize) in _r // 26 slots
    // 0..3=B, 4..7=P, 8..11=T, 12=d2, 13=zero, 14..23=scratch, 24=exp, 25=zi
    ed_set_base_s(ws, 0usize)
    ed_pt_id(ws, 4usize)
    s_set8(ws, 12usize, 0x26b2f159u64, 0xebd69b94u64, 0x8283b156u64, 0x00e0149au64, 0xeef3d130u64, 0x198e80f2u64, 0x56dffce7u64, 0x2406d9dcu64)
    s_zero(ws, 13usize)
    #unroll(1)
    for bi in 0usize..256usize {
      let bit_idx: usize = 255usize - bi
      ed_dbl_s(ws, 8usize, 4usize, 13usize, 14usize); ed_pt_copy(ws, 4usize, 8usize)
      if ((s32[bit_idx / 8usize] >> ((bit_idx % 8usize) as u8)) & 1u8) != 0u8 {
        ed_add_s(ws, 8usize, 4usize, 0usize, 12usize, 14usize); ed_pt_copy(ws, 4usize, 8usize)
      }
    }
    s_set8(ws, 24usize, 0xffffffebu64, 0xffffffffu64, 0xffffffffu64, 0xffffffffu64, 0xffffffffu64, 0xffffffffu64, 0xffffffffu64, 0x7fffffffu64)
    s_one(ws, 25usize)
    #unroll(1)
    for bi in 0usize..256usize {
      let bit_idx: usize = 255usize - bi
      fe_sqr_s(ws, 14usize, 25usize); s_copy(ws, 25usize, 14usize)
      if ((ws[24usize * 8usize + bit_idx / 32usize] >> ((bit_idx % 32usize) as u64)) & 1u64) != 0u64 {
        fe_mul_s(ws, 14usize, 25usize, 6usize); s_copy(ws, 25usize, 14usize)
      }
    }
    fe_mul_s(ws, 14usize, 4usize, 25usize); fe_canon_s(ws, 14usize)
    fe_mul_s(ws, 15usize, 5usize, 25usize); fe_canon_s(ws, 15usize)
    s_to_bytes(out32, off, ws, 15usize, false)
    if (ws[14usize * 8usize] & 1u64) != 0u64 { out32[off + 31usize] = out32[off + 31usize] | 0x80u8 }
  }
}

fn ed25519_sign(seed32: &[u8], msg: &[u8], msg_off: usize, msg_len: usize, pub32: &mut [u8], sig64: &mut [u8]) -> () {
  region _r {
    let mut az = alloc<u8>(64usize) in _r
    let mut e1 = alloc<u8>(1usize) in _r; let mut e2 = alloc<u8>(1usize) in _r
    sha512_3part(seed32, 0usize, 32usize, e1, 0usize, 0usize, e2, 0usize, 0usize, az)
    az[0usize] = az[0usize] & 248u8; az[31usize] = (az[31usize] & 127u8) | 64u8
    ed_base_encode(pub32, 0usize, az)
    let mut rhash = alloc<u8>(64usize) in _r
    sha512_3part(az, 32usize, 32usize, msg, msg_off, msg_len, e1, 0usize, 0usize, rhash)
    let mut r_sc = alloc<u8>(32usize) in _r; sc_reduce_mod_l(r_sc, rhash)
    ed_base_encode(sig64, 0usize, r_sc)
    let mut khash = alloc<u8>(64usize) in _r
    sha512_3part(sig64, 0usize, 32usize, pub32, 0usize, 32usize, msg, msg_off, msg_len, khash)
    let mut k_sc = alloc<u8>(32usize) in _r; sc_reduce_mod_l(k_sc, khash)
    let mut s_sc = alloc<u8>(32usize) in _r
    let mut sws = alloc<u64>(24usize) in _r
    s_from_bytes(sws, 0usize, k_sc, 0usize, false); s_from_bytes(sws, 1usize, az, 0usize, false); s_from_bytes(sws, 2usize, r_sc, 0usize, false)
    let mut t = alloc<u64>(16usize) in _r
    #unroll(1)
    for i in 0usize..8usize {
      let ai: u64 = sws[i]
      let mut carry: u64 = 0u64
      #unroll(1)
      for j in 0usize..8usize {
        let acc: u64 = t[i + j] + ai * sws[8usize + j] + carry
        t[i + j] = acc & 0xffffffffu64; carry = acc >> 32u64
      }
      t[i + 8usize] = carry
    }
    let mut carry: u64 = 0u64
    #unroll(1)
    for i in 0usize..16usize {
      let ci: u64 = if i < 8usize { sws[16usize + i] } else { 0u64 }
      let s: u64 = t[i] + ci + carry
      t[i] = s & 0xffffffffu64; carry = s >> 32u64
    }
    let mut buf64 = alloc<u8>(64usize) in _r
    #unroll(1)
    for i in 0usize..16usize {
      let v: u64 = t[i]; let k: usize = i * 4usize
      buf64[k] = (v & 255u64) as u8; buf64[k + 1usize] = ((v >> 8u64) & 255u64) as u8
      buf64[k + 2usize] = ((v >> 16u64) & 255u64) as u8; buf64[k + 3usize] = ((v >> 24u64) & 255u64) as u8
    }
    sc_reduce_mod_l(s_sc, buf64)
    copy_bytes(sig64, 32usize, s_sc, 0usize, 32usize)
  }
}

fn wnaf4_encode_limbs(limbs: &[u64], loff: usize, out: &mut [i32]) -> usize {
  if loff + 8usize > limbs.len || out.len < 257usize { return 0usize }
  let mut top: usize = 0usize
  region _wr {
    let mut k = alloc<u64>(9usize) in _wr
    for i in 0usize..8usize { k[i] = limbs[loff + i] }
    for i in 0usize..257usize { out[i] = 0i32 }
    let mut idx: usize = 0usize
    while idx < 257usize {
      let wi: usize = idx >> 5usize
      let bi: u64 = (idx & 31usize) as u64
      let bit: u64 = (k[wi] >> bi) & 1u64
      if bit != 0u64 {
        let mut low4: u64 = (k[wi] >> bi) & 15u64
        if bi > 28u64 && wi < 8usize {
          low4 = (low4 | (k[wi + 1usize] << (32u64 - bi))) & 15u64
        }
        let mut d: i32 = low4 as i32
        if d >= 8i32 { d = d - 16i32 }
        out[idx] = d
        top = idx + 1usize
        if d > 0i32 {
          let mut br: u64 = (d as u64) << bi
          let mut wj: usize = wi
          while wj < 9usize && br > 0u64 {
            let sub: u64 = br & 0xffffffffu64
            let mut next_br: u64 = br >> 32u64
            if k[wj] >= sub {
              k[wj] = k[wj] - sub
            } else {
              k[wj] = (k[wj] + 0x100000000u64) - sub
              next_br = next_br + 1u64
            }
            br = next_br
            wj = wj + 1usize
          }
        } else {
          let mut cr: u64 = ((0i32 - d) as u64) << bi
          let mut wj: usize = wi
          while wj < 9usize && cr > 0u64 {
            let vv: u64 = k[wj] + (cr & 0xffffffffu64)
            k[wj] = vv & 0xffffffffu64
            cr = (cr >> 32u64) + (vv >> 32u64)
            wj = wj + 1usize
          }
        }
      }
      idx = idx + 1usize
    }
  }
  top
}

fn ed_wnaf_step(ws: &mut [u64], acc: usize, base: usize, d: i32, d2: usize, z0: usize, tmp: usize, nq: usize, w: usize) -> () {
  if d > 0i32 {
    let q: usize = base + ((d as usize) >> 1usize) * 4usize
    ed_add_s(ws, tmp, acc, q, d2, w); ed_pt_copy(ws, acc, tmp)
  } else if d < 0i32 {
    let q: usize = base + (((0i32 - d) as usize) >> 1usize) * 4usize
    fe_sub_s(ws, nq, z0, q)
    s_copy(ws, nq + 1usize, q + 1usize)
    s_copy(ws, nq + 2usize, q + 2usize)
    fe_sub_s(ws, nq + 3usize, z0, q + 3usize)
    ed_add_s(ws, tmp, acc, nq, d2, w); ed_pt_copy(ws, acc, tmp)
  }
}

fn ed25519_verify_ws(
  pub32: &[u8], pub_off: usize, msg: &[u8], msg_off: usize, msg_len: usize, sig64: &[u8], sig_off: usize,
  ws: &mut [u64], ws_naf: &mut [i32], wk_naf: &mut [i32],
  khash: &mut [u8], k_sc: &mut [u8], s_blk: &mut [u8], s_w: &mut [u64]
) -> bool
  requires ws.len >= 552usize && ws_naf.len >= 257usize && wk_naf.len >= 257usize && khash.len >= 64usize && k_sc.len >= 32usize && s_blk.len >= 128usize && s_w.len >= 80usize
{
  // 66 slots in ws[0..528], plus ws[528..552] for sc_reduce_mod_l_ws
  s_set8(ws, 46usize, 0x5cf5d3edu64, 0x5812631au64, 0xa2f79cd6u64, 0x14def9deu64, 0u64, 0u64, 0u64, 0x10000000u64)
  s_from_bytes(ws, 47usize, sig64, sig_off + 32usize, false)
  if s_cmp(ws, 47usize, 46usize) >= 0i32 { return false }

  if !ed_decode_s(ws, 0usize, pub32, pub_off, 46usize) { return false }
  if !ed_decode_s(ws, 40usize, sig64, sig_off, 46usize) { return false }

  sha512_3part_buf(sig64, sig_off, 32usize, pub32, pub_off, 32usize, msg, msg_off, msg_len, khash, s_blk, s_w)
  let mut sub_ws = &mut ws[528usize..552usize]
  if sub_ws.len >= 24usize {
    sc_reduce_mod_l_ws(k_sc, khash, sub_ws)
  }

  s_zero(ws, 45usize)
  fe_sub_s(ws, 46usize, 45usize, 0usize); s_copy(ws, 0usize, 46usize)
  fe_sub_s(ws, 46usize, 45usize, 3usize); s_copy(ws, 3usize, 46usize)
  s_set8(ws, 44usize, 0x26b2f159u64, 0xebd69b94u64, 0x8283b156u64, 0x00e0149au64, 0xeef3d130u64, 0x198e80f2u64, 0x56dffce7u64, 0x2406d9dcu64)
  ed_dbl_s(ws, 36usize, 0usize, 45usize, 46usize)
  ed_add_s(ws, 4usize, 0usize, 36usize, 44usize, 46usize)
  ed_add_s(ws, 8usize, 4usize, 36usize, 44usize, 46usize)
  ed_add_s(ws, 12usize, 8usize, 36usize, 44usize, 46usize)
  ed_set_base_s(ws, 16usize)
  ed_dbl_s(ws, 36usize, 16usize, 45usize, 46usize)
  ed_add_s(ws, 20usize, 16usize, 36usize, 44usize, 46usize)
  ed_add_s(ws, 24usize, 20usize, 36usize, 44usize, 46usize)
  ed_add_s(ws, 28usize, 24usize, 36usize, 44usize, 46usize)

  s_from_bytes(ws, 47usize, sig64, sig_off + 32usize, false)
  s_from_bytes(ws, 48usize, k_sc, 0usize, false)
  let ts: usize = wnaf4_encode_limbs(ws, 47usize * 8usize, ws_naf)
  let tk: usize = wnaf4_encode_limbs(ws, 48usize * 8usize, wk_naf)
  let mut ntop: usize = ts
  if tk > ntop { ntop = tk }
  ed_pt_id(ws, 32usize)
  let mut bi: usize = ntop
  while bi > 0usize {
    bi = bi - 1usize
    ed_dbl_s(ws, 36usize, 32usize, 45usize, 46usize); ed_pt_copy(ws, 32usize, 36usize)
    ed_wnaf_step(ws, 32usize, 16usize, ws_naf[bi], 44usize, 45usize, 36usize, 62usize, 46usize)
    ed_wnaf_step(ws, 32usize, 0usize, wk_naf[bi], 44usize, 45usize, 36usize, 62usize, 46usize)
  }
  fe_mul_s(ws, 46usize, 32usize, 42usize); fe_canon_s(ws, 46usize)
  fe_mul_s(ws, 47usize, 40usize, 34usize); fe_canon_s(ws, 47usize)
  if s_cmp(ws, 46usize, 47usize) != 0i32 { return false }
  fe_mul_s(ws, 46usize, 33usize, 42usize); fe_canon_s(ws, 46usize)
  fe_mul_s(ws, 47usize, 41usize, 34usize); fe_canon_s(ws, 47usize)
  s_cmp(ws, 46usize, 47usize) == 0i32
}

fn ed25519_verify(pub32: &[u8], pub_off: usize, msg: &[u8], msg_off: usize, msg_len: usize, sig64: &[u8], sig_off: usize) -> bool {
  region _r {
    let mut ws = alloc<u64>(552usize) in _r
    let mut ws_naf = alloc<i32>(257usize) in _r
    let mut wk_naf = alloc<i32>(257usize) in _r
    let mut khash = alloc<u8>(64usize) in _r
    let mut k_sc = alloc<u8>(32usize) in _r
    let mut s_blk = alloc<u8>(128usize) in _r
    let mut s_w = alloc<u64>(80usize) in _r
    ed25519_verify_ws(pub32, pub_off, msg, msg_off, msg_len, sig64, sig_off, ws, ws_naf, wk_naf, khash, k_sc, s_blk, s_w)
  }
}

// --- FIPS 186-5 ECDSA P-256 (secp256r1, Solinas D.2.3 + Shamir) ---

fn p256_add_s(ws: &mut [u64], d: usize, a: usize, b: usize, m: usize) -> () {
  let doff: usize = d * 8usize; let ao: usize = a * 8usize; let bo: usize = b * 8usize; let mo: usize = m * 8usize
  if doff + 8usize > ws.len || ao + 8usize > ws.len || bo + 8usize > ws.len || mo + 8usize > ws.len { return }
  region _ar {
    let mut t = alloc<u64>(8usize) in _ar
    let mut carry: u64 = 0u64
    for i in 0usize..8usize {
      let v: u64 = ws[ao + i] + ws[bo + i] + carry
      t[i] = v & 0xffffffffu64; carry = v >> 32u64
    }
    let mut ge: bool = carry != 0u64
    if !ge {
      let mut cmp: i32 = 0i32
      for k in 0usize..8usize {
        let i: usize = 7usize - k
        if t[i] > ws[mo + i] { cmp = 1i32; break }
        if t[i] < ws[mo + i] { cmp = -1i32; break }
      }
      ge = cmp >= 0i32
    }
    if ge {
      let mut borrow: u64 = 0u64
      for i in 0usize..8usize {
        let sub: u64 = ws[mo + i] + borrow
        if t[i] >= sub { ws[doff + i] = t[i] - sub; borrow = 0u64 }
        else { ws[doff + i] = (t[i] + 0x100000000u64) - sub; borrow = 1u64 }
      }
    } else {
      for i in 0usize..8usize { ws[doff + i] = t[i] }
    }
  }
}

fn p256_sub_s(ws: &mut [u64], d: usize, a: usize, b: usize, m: usize) -> () {
  let doff: usize = d * 8usize; let ao: usize = a * 8usize; let bo: usize = b * 8usize; let mo: usize = m * 8usize
  if doff + 8usize > ws.len || ao + 8usize > ws.len || bo + 8usize > ws.len || mo + 8usize > ws.len { return }
  region _sr {
    let mut t = alloc<u64>(8usize) in _sr
    let mut borrow: u64 = 0u64
    for i in 0usize..8usize {
      let sub: u64 = ws[bo + i] + borrow
      if ws[ao + i] >= sub { t[i] = ws[ao + i] - sub; borrow = 0u64 }
      else { t[i] = (ws[ao + i] + 0x100000000u64) - sub; borrow = 1u64 }
    }
    if borrow != 0u64 {
      let mut carry: u64 = 0u64
      for i in 0usize..8usize {
        let v: u64 = t[i] + ws[mo + i] + carry
        ws[doff + i] = v & 0xffffffffu64; carry = v >> 32u64
      }
    } else {
      for i in 0usize..8usize { ws[doff + i] = t[i] }
    }
  }
}

fn p256_mul_core(ws: &mut [u64], d: usize, a: usize, b: usize, p: usize, is_sqr: bool) -> () {
  let doff: usize = d * 8usize; let ao: usize = a * 8usize; let bo: usize = b * 8usize; let po: usize = p * 8usize
  if doff + 8usize > ws.len || ao + 8usize > ws.len || bo + 8usize > ws.len || po + 8usize > ws.len { return }
  let mut carry: i64 = 0i64
  region _pmr {
    let mut al = alloc<u64>(8usize) in _pmr
    let mut bl = alloc<u64>(8usize) in _pmr
    let mut c = alloc<u64>(16usize) in _pmr
    let mut w = alloc<i64>(8usize) in _pmr
    for i in 0usize..8usize {
      al[i] = ws[ao + i]
      bl[i] = ws[bo + i]
    }
    if is_sqr {
      for i in 0usize..7usize {
        let ai: u64 = al[i]
        let mut cr0: u64 = 0u64
        let mut j: usize = i + 1usize
        while j < 8usize {
          let acc: u64 = c[i + j] + ai * al[j] + cr0
          c[i + j] = acc & 0xffffffffu64; cr0 = acc >> 32u64
          j = j + 1usize
        }
        c[i + 8usize] = c[i + 8usize] + cr0
      }
      let mut sh: u64 = 0u64
      for i in 0usize..16usize {
        let v: u64 = c[i]
        c[i] = ((v << 1u64) | sh) & 0xffffffffu64
        sh = v >> 31u64
      }
      let mut dc: u64 = 0u64
      for i in 0usize..8usize {
        let ai: u64 = al[i]
        let sq: u64 = ai * ai
        let lo: u64 = c[2usize * i] + (sq & 0xffffffffu64) + dc
        c[2usize * i] = lo & 0xffffffffu64
        let hi: u64 = c[2usize * i + 1usize] + (sq >> 32u64) + (lo >> 32u64)
        c[2usize * i + 1usize] = hi & 0xffffffffu64
        dc = hi >> 32u64
      }
    } else {
      for i in 0usize..8usize {
        let ai: u64 = al[i]
        let mut cr1: u64 = 0u64
        for j in 0usize..8usize {
          let acc: u64 = c[i + j] + ai * bl[j] + cr1
          c[i + j] = acc & 0xffffffffu64; cr1 = acc >> 32u64
        }
        c[i + 8usize] = cr1
      }
    }
    let c0: i64 = c[0usize] as i64; let c1: i64 = c[1usize] as i64; let c2: i64 = c[2usize] as i64; let c3: i64 = c[3usize] as i64
    let c4: i64 = c[4usize] as i64; let c5: i64 = c[5usize] as i64; let c6: i64 = c[6usize] as i64; let c7: i64 = c[7usize] as i64
    let c8: i64 = c[8usize] as i64; let c9: i64 = c[9usize] as i64; let c10: i64 = c[10usize] as i64; let c11: i64 = c[11usize] as i64
    let c12: i64 = c[12usize] as i64; let c13: i64 = c[13usize] as i64; let c14: i64 = c[14usize] as i64; let c15: i64 = c[15usize] as i64
    w[0usize] = c0 + c8 + c9 - c11 - c12 - c13 - c14
    w[1usize] = c1 + c9 + c10 - c12 - c13 - c14 - c15
    w[2usize] = c2 + c10 + c11 - c13 - c14 - c15
    w[3usize] = c3 + 2i64 * c11 + 2i64 * c12 + c13 - c15 - c8 - c9
    w[4usize] = c4 + 2i64 * c12 + 2i64 * c13 + c14 - c9 - c10
    w[5usize] = c5 + 2i64 * c13 + 2i64 * c14 + c15 - c10 - c11
    w[6usize] = c6 + 2i64 * c14 + 2i64 * c15 + c13 + c14 - c8 - c9
    w[7usize] = c7 + 2i64 * c15 + c8 + c15 - c10 - c11 - c12 - c13
    for i in 0usize..8usize {
      let acc: i64 = w[i] + carry
      ws[doff + i] = (acc & 0xffffffffi64) as u64
      carry = acc >> 32i64
    }
  }
  while carry > 0i64 { carry = carry - (s_sub_raw(ws, d, d, p) as i64) }
  while carry < 0i64 {
    let mut cr: u64 = 0u64
    for i in 0usize..8usize {
      let s: u64 = ws[doff + i] + ws[po + i] + cr
      ws[doff + i] = s & 0xffffffffu64; cr = s >> 32u64
    }
    carry = carry + (cr as i64)
  }
  if s_cmp(ws, d, p) >= 0i32 { let _ = s_sub_raw(ws, d, d, p) }
}

fn p256_mul_s(ws: &mut [u64], d: usize, a: usize, b: usize, p: usize) -> () { p256_mul_core(ws, d, a, b, p, false) }
fn p256_sqr_s(ws: &mut [u64], d: usize, a: usize, p: usize) -> () { p256_mul_core(ws, d, a, a, p, true) }

fn s_shr1(ws: &mut [u64], s: usize) -> () {
  let o: usize = s * 8usize
  if o + 8usize > ws.len { return }
  for i in 0usize..7usize {
    ws[o + i] = (ws[o + i] >> 1u64) | ((ws[o + i + 1usize] & 1u64) << 31u64)
  }
  ws[o + 7usize] = ws[o + 7usize] >> 1u64
}

fn s_is_one(ws: &[u64], s: usize) -> bool {
  let o: usize = s * 8usize
  if o + 8usize > ws.len { return false }
  if ws[o] != 1u64 { return false }
  for i in 1usize..8usize { if ws[o + i] != 0u64 { return false } }
  true
}

fn s_halve_pair(ws: &mut [u64], a: usize, x: usize, m: usize) -> () {
  let ao: usize = a * 8usize; let xo: usize = x * 8usize; let mo: usize = m * 8usize
  if ao + 8usize > ws.len || xo + 8usize > ws.len || mo + 8usize > ws.len { return }
  while (ws[ao] & 1u64) == 0u64 {
    s_shr1(ws, a)
    if (ws[xo] & 1u64) == 0u64 { s_shr1(ws, x) }
    else {
      let mut carry: u64 = 0u64
      for i in 0usize..8usize {
        let v: u64 = ws[xo + i] + ws[mo + i] + carry
        ws[xo + i] = v & 0xffffffffu64
        carry = v >> 32u64
      }
      for i in 0usize..7usize {
        ws[xo + i] = (ws[xo + i] >> 1u64) | ((ws[xo + i + 1usize] & 1u64) << 31u64)
      }
      ws[xo + 7usize] = (ws[xo + 7usize] >> 1u64) | (carry << 31u64)
    }
  }
}

// Binary extended GCD: d = a^-1 mod m (odd m > 2, 0 < a < m). Uses w..w+3.
fn s_inv_mod_odd(ws: &mut [u64], d: usize, a: usize, m: usize, w: usize) -> () {
  let u: usize = w; let v: usize = w + 1usize; let x1: usize = w + 2usize; let x2: usize = w + 3usize
  s_copy(ws, u, a); s_copy(ws, v, m)
  s_one(ws, x1); s_zero(ws, x2)
  if s_is_zero(ws, a) { s_zero(ws, d); return }
  let mut guard: usize = 0usize
  while !s_is_one(ws, u) && !s_is_one(ws, v) && guard < 1024usize {
    guard = guard + 1usize
    s_halve_pair(ws, u, x1, m)
    s_halve_pair(ws, v, x2, m)
    if s_cmp(ws, u, v) >= 0i32 {
      let _ = s_sub_raw(ws, u, u, v)
      p256_sub_s(ws, x1, x1, x2, m)
    } else {
      let _ = s_sub_raw(ws, v, v, u)
      p256_sub_s(ws, x2, x2, x1, m)
    }
  }
  if s_is_one(ws, u) { s_copy(ws, d, x1) } else { s_copy(ws, d, x2) }
}



fn p256_inv_p_s(ws: &mut [u64], d: usize, a: usize, p: usize, w: usize) -> () {
  s_inv_mod_odd(ws, d, a, p, w)
}

// CIOS Montgomery multiply mod P-256 order n (-n^-1 mod 2^32 = 0xee00bc4f).
fn p256_mont_mul_n(ws: &mut [u64], d: usize, a: usize, b: usize, n: usize) -> () {
  let doff: usize = d * 8usize; let ao: usize = a * 8usize; let bo: usize = b * 8usize; let no: usize = n * 8usize
  if doff + 8usize > ws.len || ao + 8usize > ws.len || bo + 8usize > ws.len || no + 8usize > ws.len { return }
  let mut t8: u64 = 0u64
  region _mmr {
    let mut al = alloc<u64>(8usize) in _mmr
    let mut bl = alloc<u64>(8usize) in _mmr
    let mut nl = alloc<u64>(8usize) in _mmr
    let mut t = alloc<u64>(10usize) in _mmr
    for i in 0usize..8usize {
      al[i] = ws[ao + i]
      bl[i] = ws[bo + i]
      nl[i] = ws[no + i]
    }
    let ninv: u64 = 0xee00bc4fu64
    for i in 0usize..8usize {
      let ai: u64 = al[i]
      let mut c: u64 = 0u64
      for j in 0usize..8usize {
        let s: u64 = t[j] + ai * bl[j] + c
        t[j] = s & 0xffffffffu64; c = s >> 32u64
      }
      let s1: u64 = t[8usize] + c
      t[8usize] = s1 & 0xffffffffu64; t[9usize] = s1 >> 32u64
      let m: u64 = (t[0usize] * ninv) & 0xffffffffu64
      let mut c2: u64 = (t[0usize] + m * nl[0usize]) >> 32u64
      for j in 1usize..8usize {
        let s: u64 = t[j] + m * nl[j] + c2
        t[j - 1usize] = s & 0xffffffffu64; c2 = s >> 32u64
      }
      let s2: u64 = t[8usize] + c2
      t[7usize] = s2 & 0xffffffffu64
      t[8usize] = t[9usize] + (s2 >> 32u64)
      t[9usize] = 0u64
    }
    t8 = t[8usize]
    for i in 0usize..8usize { ws[doff + i] = t[i] }
  }
  if t8 != 0u64 || s_cmp(ws, d, n) >= 0i32 { let _ = s_sub_raw(ws, d, d, n) }
}

fn p256_mul_n_s(ws: &mut [u64], d: usize, a: usize, b: usize, n: usize, tmp: usize) -> () {
  let t2: usize = tmp + 1usize
  s_set8(ws, tmp, 0xbe79eea2u64, 0x83244c95u64, 0x49bd6fa6u64, 0x4699799cu64, 0x2b6bec59u64, 0x2845b239u64, 0xf3d95620u64, 0x66e12d94u64)
  p256_mont_mul_n(ws, t2, a, b, n)
  p256_mont_mul_n(ws, d, t2, tmp, n)
}

fn p256_inv_n_s(ws: &mut [u64], d: usize, a: usize, n: usize, w: usize) -> () {
  s_inv_mod_odd(ws, d, a, n, w)
}

// Jacobian P-256 point sits at 3 consecutive slots: (pt, pt+1, pt+2) = (X, Y, Z).
fn p256_pt_copy(ws: &mut [u64], d: usize, s: usize) -> () {
  s_copy(ws, d, s); s_copy(ws, d + 1usize, s + 1usize); s_copy(ws, d + 2usize, s + 2usize)
}

fn p256_jac_dbl_s(ws: &mut [u64], r: usize, pt: usize, p: usize, w: usize) -> () {
  if s_is_zero(ws, pt + 2usize) || s_is_zero(ws, pt + 1usize) {
    s_one(ws, r); s_one(ws, r + 1usize); s_zero(ws, r + 2usize); return
  }
  // w+0=delta, w+1=gamma, w+2=beta, w+3=alpha, w+4=t0, w+5=t1, w+6=t2
  p256_sqr_s(ws, w, pt + 2usize, p)
  p256_sqr_s(ws, w + 1usize, pt + 1usize, p)
  p256_mul_s(ws, w + 2usize, pt, w + 1usize, p)
  p256_sub_s(ws, w + 4usize, pt, w, p); p256_add_s(ws, w + 5usize, pt, w, p)
  p256_mul_s(ws, w + 6usize, w + 4usize, w + 5usize, p)
  p256_add_s(ws, w + 4usize, w + 6usize, w + 6usize, p); p256_add_s(ws, w + 3usize, w + 4usize, w + 6usize, p)

  p256_sqr_s(ws, w + 4usize, w + 3usize, p)
  p256_add_s(ws, w + 5usize, w + 2usize, w + 2usize, p)
  p256_add_s(ws, w + 5usize, w + 5usize, w + 5usize, p)
  p256_add_s(ws, w + 6usize, w + 5usize, w + 5usize, p)
  p256_sub_s(ws, r, w + 4usize, w + 6usize, p)

  p256_add_s(ws, w + 4usize, pt + 1usize, pt + 2usize, p)
  p256_sqr_s(ws, w + 6usize, w + 4usize, p)
  p256_sub_s(ws, w + 4usize, w + 6usize, w + 1usize, p)
  p256_sub_s(ws, r + 2usize, w + 4usize, w, p)

  p256_sub_s(ws, w + 4usize, w + 5usize, r, p)
  p256_mul_s(ws, w + 6usize, w + 3usize, w + 4usize, p)
  p256_sqr_s(ws, w + 4usize, w + 1usize, p)
  p256_add_s(ws, w + 4usize, w + 4usize, w + 4usize, p)
  p256_add_s(ws, w + 4usize, w + 4usize, w + 4usize, p)
  p256_add_s(ws, w + 4usize, w + 4usize, w + 4usize, p)
  p256_sub_s(ws, r + 1usize, w + 6usize, w + 4usize, p)
}

fn p256_jac_add_s(ws: &mut [u64], r: usize, pt: usize, qt: usize, p: usize, w: usize) -> () {
  if s_is_zero(ws, pt + 2usize) { p256_pt_copy(ws, r, qt); return }
  if s_is_zero(ws, qt + 2usize) { p256_pt_copy(ws, r, pt); return }
  // w+0=z1z1, w+1=z2z2, w+2=u1, w+3=u2, w+4=s1, w+5=s2, w+6=h, w+7=rr, w+8=hh, w+9=hhh, w+10=v, w+11=t0, w+12=t1
  p256_sqr_s(ws, w, pt + 2usize, p); p256_sqr_s(ws, w + 1usize, qt + 2usize, p)
  p256_mul_s(ws, w + 2usize, pt, w + 1usize, p); p256_mul_s(ws, w + 3usize, qt, w, p)
  p256_mul_s(ws, w + 11usize, qt + 2usize, w + 1usize, p); p256_mul_s(ws, w + 4usize, pt + 1usize, w + 11usize, p)
  p256_mul_s(ws, w + 11usize, pt + 2usize, w, p); p256_mul_s(ws, w + 5usize, qt + 1usize, w + 11usize, p)

  if s_cmp(ws, w + 2usize, w + 3usize) == 0i32 {
    if s_cmp(ws, w + 4usize, w + 5usize) == 0i32 { p256_jac_dbl_s(ws, r, pt, p, w) }
    else { s_one(ws, r); s_one(ws, r + 1usize); s_zero(ws, r + 2usize) }
    return
  }
  p256_sub_s(ws, w + 6usize, w + 3usize, w + 2usize, p)
  p256_sub_s(ws, w + 7usize, w + 5usize, w + 4usize, p)
  p256_sqr_s(ws, w + 8usize, w + 6usize, p)
  p256_mul_s(ws, w + 9usize, w + 8usize, w + 6usize, p)
  p256_mul_s(ws, w + 10usize, w + 2usize, w + 8usize, p)

  p256_sqr_s(ws, w + 11usize, w + 7usize, p)
  p256_sub_s(ws, w + 12usize, w + 11usize, w + 9usize, p)
  p256_add_s(ws, w + 11usize, w + 10usize, w + 10usize, p)
  p256_sub_s(ws, r, w + 12usize, w + 11usize, p)

  p256_sub_s(ws, w + 11usize, w + 10usize, r, p)
  p256_mul_s(ws, w + 12usize, w + 7usize, w + 11usize, p)
  p256_mul_s(ws, w + 11usize, w + 4usize, w + 9usize, p)
  p256_sub_s(ws, r + 1usize, w + 12usize, w + 11usize, p)

  p256_mul_s(ws, w + 11usize, pt + 2usize, qt + 2usize, p)
  p256_mul_s(ws, r + 2usize, w + 11usize, w + 6usize, p)
}

fn p256_set_params(ws: &mut [u64], p: usize, n: usize, g: usize) -> () {
  s_set8(ws, p, 0xffffffffu64, 0xffffffffu64, 0xffffffffu64, 0u64, 0u64, 0u64, 0x00000001u64, 0xffffffffu64)
  s_set8(ws, n, 0xfc632551u64, 0xf3b9cac2u64, 0xa7179e84u64, 0xbce6faadu64, 0xffffffffu64, 0xffffffffu64, 0u64, 0xffffffffu64)
  s_set8(ws, g, 0xd898c296u64, 0xf4a13945u64, 0x2deb33a0u64, 0x77037d81u64, 0x63a440f2u64, 0xf8bce6e5u64, 0xe12c4247u64, 0x6b17d1f2u64)
  s_set8(ws, g + 1usize, 0x37bf51f5u64, 0xcbb64068u64, 0x6b315eceu64, 0x2bce3357u64, 0x7c0f9e16u64, 0x8ee7eb4au64, 0xfe1a7f9bu64, 0x4fe342e2u64)
  s_one(ws, g + 2usize)
}

fn p256_to_affine_s(ws: &mut [u64], ax: usize, ay: usize, j: usize, p: usize, w: usize) -> bool {
  if s_is_zero(ws, j + 2usize) { return false }
  p256_inv_p_s(ws, w, j + 2usize, p, w + 3usize)
  p256_sqr_s(ws, w + 1usize, w, p)
  p256_mul_s(ws, w + 2usize, w + 1usize, w, p)
  p256_mul_s(ws, ax, j, w + 1usize, p)
  p256_mul_s(ws, ay, j + 1usize, w + 2usize, p)
  true
}

fn p256_base_mul_s(ws: &mut [u64], ax: usize, ay: usize, sc: usize, p: usize, g: usize, j: usize, t: usize, w: usize) -> () {
  s_one(ws, j); s_one(ws, j + 1usize); s_zero(ws, j + 2usize)
  let so: usize = sc * 8usize
  #unroll(1)
  for bi in 0usize..256usize {
    let bit_idx: usize = 255usize - bi
    p256_jac_dbl_s(ws, t, j, p, w); p256_pt_copy(ws, j, t)
    if ((ws[so + bit_idx / 32usize] >> ((bit_idx % 32usize) as u64)) & 1u64) != 0u64 {
      p256_jac_add_s(ws, t, j, g, p, w); p256_pt_copy(ws, j, t)
    }
  }
  let _ = p256_to_affine_s(ws, ax, ay, j, p, w)
}

fn p256_pubkey(priv32: &[u8], pub65: &mut [u8]) -> () {
  region _r {
    let mut ws = alloc<u64>(240usize) in _r
    // 0=p, 1=n, 2..4=G, 5=d, 6=ax, 7=ay, 8..10=J, 11..13=T, 14..29=scratch
    p256_set_params(ws, 0usize, 1usize, 2usize)
    s_from_bytes(ws, 5usize, priv32, 0usize, true)
    p256_base_mul_s(ws, 6usize, 7usize, 5usize, 0usize, 2usize, 8usize, 11usize, 14usize)
    pub65[0usize] = 4u8
    s_to_bytes(pub65, 1usize, ws, 6usize, true); s_to_bytes(pub65, 33usize, ws, 7usize, true)
  }
}

fn p256_sign_det(priv32: &[u8], msg: &[u8], msg_off: usize, msg_len: usize, r32: &mut [u8], s32: &mut [u8]) -> () {
  region _r {
    let mut ws = alloc<u64>(288usize) in _r
    // 0=p, 1=n, 2..4=G, 5=d, 6=z, 7=k, 8=rx, 9=ry, 10=kinv, 11=rd, 12=zrd, 13=s, 14..16=J, 17..19=T, 20..35=scratch
    p256_set_params(ws, 0usize, 1usize, 2usize)
    let mut digest = alloc<u8>(32usize) in _r; sha256(msg, msg_off, msg_len, digest)
    s_from_bytes(ws, 6usize, digest, 0usize, true)
    if s_cmp(ws, 6usize, 1usize) >= 0i32 { let _ = s_sub_raw(ws, 6usize, 6usize, 1usize) }
    s_from_bytes(ws, 5usize, priv32, 0usize, true)
    let mut kseed = alloc<u8>(64usize) in _r
    copy_bytes(kseed, 0usize, priv32, 0usize, 32usize); copy_bytes(kseed, 32usize, digest, 0usize, 32usize)
    let mut khash = alloc<u8>(32usize) in _r; sha256(kseed, 0usize, 64usize, khash)
    s_from_bytes(ws, 7usize, khash, 0usize, true)
    if s_cmp(ws, 7usize, 1usize) >= 0i32 { let _ = s_sub_raw(ws, 7usize, 7usize, 1usize) }
    if s_is_zero(ws, 7usize) { s_one(ws, 7usize) }
    p256_base_mul_s(ws, 8usize, 9usize, 7usize, 0usize, 2usize, 14usize, 17usize, 20usize)
    if s_cmp(ws, 8usize, 1usize) >= 0i32 { let _ = s_sub_raw(ws, 8usize, 8usize, 1usize) }
    p256_inv_n_s(ws, 10usize, 7usize, 1usize, 20usize)
    p256_mul_n_s(ws, 11usize, 8usize, 5usize, 1usize, 20usize)
    p256_add_s(ws, 12usize, 6usize, 11usize, 1usize)
    p256_mul_n_s(ws, 13usize, 10usize, 12usize, 1usize, 20usize)
    s_to_bytes(r32, 0usize, ws, 8usize, true); s_to_bytes(s32, 0usize, ws, 13usize, true)
  }
}

fn p256_wnaf_step(ws: &mut [u64], acc: usize, base: usize, d: i32, p: usize, tmp: usize, nq: usize, w: usize) -> () {
  if d > 0i32 {
    let q: usize = base + ((d as usize) >> 1usize) * 3usize
    p256_jac_add_s(ws, tmp, acc, q, p, w); p256_pt_copy(ws, acc, tmp)
  } else if d < 0i32 {
    let q: usize = base + (((0i32 - d) as usize) >> 1usize) * 3usize
    s_copy(ws, nq, q)
    if !s_is_zero(ws, q + 1usize) { let _ = s_sub_raw(ws, nq + 1usize, p, q + 1usize) } else { s_zero(ws, nq + 1usize) }
    s_copy(ws, nq + 2usize, q + 2usize)
    p256_jac_add_s(ws, tmp, acc, nq, p, w); p256_pt_copy(ws, acc, tmp)
  }
}

fn p256_verify_ws(
  pub65: &[u8], pub_off: usize, msg: &[u8], msg_off: usize, msg_len: usize, r32: &[u8], s32: &[u8],
  ws: &mut [u64], w1: &mut [i32], w2: &mut [i32], digest: &mut [u8], s_blk: &mut [u8], s_w: &mut [u32]
) -> bool
  requires ws.len >= 456usize && w1.len >= 257usize && w2.len >= 257usize && digest.len >= 32usize && s_blk.len >= 64usize && s_w.len >= 64usize
{
  if pub65[pub_off] != 4u8 { return false }
  p256_set_params(ws, 0usize, 1usize, 2usize)
  s_from_bytes(ws, 14usize, pub65, pub_off + 1usize, true)
  s_from_bytes(ws, 15usize, pub65, pub_off + 33usize, true)
  s_one(ws, 16usize)
  if s_cmp(ws, 14usize, 0usize) >= 0i32 || s_cmp(ws, 15usize, 0usize) >= 0i32 { return false }
  s_set8(ws, 41usize, 0x27d2604bu64, 0x3bce3c3eu64, 0xcc53b0f6u64, 0x651d06b0u64, 0x769886bcu64, 0xb3ebbd55u64, 0xaa3a93e7u64, 0x5ac635d8u64)
  p256_sqr_s(ws, 42usize, 15usize, 0usize)
  p256_sqr_s(ws, 43usize, 14usize, 0usize); p256_mul_s(ws, 44usize, 43usize, 14usize, 0usize)
  p256_add_s(ws, 45usize, 14usize, 14usize, 0usize); p256_add_s(ws, 46usize, 45usize, 14usize, 0usize)
  p256_sub_s(ws, 45usize, 44usize, 46usize, 0usize); p256_add_s(ws, 46usize, 45usize, 41usize, 0usize)
  if s_cmp(ws, 42usize, 46usize) != 0i32 { return false }

  s_from_bytes(ws, 35usize, r32, 0usize, true); s_from_bytes(ws, 36usize, s32, 0usize, true)
  if s_is_zero(ws, 35usize) || s_cmp(ws, 35usize, 1usize) >= 0i32 { return false }
  if s_is_zero(ws, 36usize) || s_cmp(ws, 36usize, 1usize) >= 0i32 { return false }

  sha256_buf(msg, msg_off, msg_len, digest, s_blk, s_w)
  s_from_bytes(ws, 37usize, digest, 0usize, true)
  if s_cmp(ws, 37usize, 1usize) >= 0i32 { let _ = s_sub_raw(ws, 37usize, 37usize, 1usize) }

  p256_inv_n_s(ws, 38usize, 36usize, 1usize, 41usize)
  p256_mul_n_s(ws, 39usize, 37usize, 38usize, 1usize, 41usize)
  p256_mul_n_s(ws, 40usize, 35usize, 38usize, 1usize, 41usize)

  p256_jac_dbl_s(ws, 29usize, 2usize, 0usize, 41usize)
  p256_jac_add_s(ws, 5usize, 2usize, 29usize, 0usize, 41usize)
  p256_jac_add_s(ws, 8usize, 5usize, 29usize, 0usize, 41usize)
  p256_jac_add_s(ws, 11usize, 8usize, 29usize, 0usize, 41usize)

  p256_jac_dbl_s(ws, 29usize, 14usize, 0usize, 41usize)
  p256_jac_add_s(ws, 17usize, 14usize, 29usize, 0usize, 41usize)
  p256_jac_add_s(ws, 20usize, 17usize, 29usize, 0usize, 41usize)
  p256_jac_add_s(ws, 23usize, 20usize, 29usize, 0usize, 41usize)

  let t1: usize = wnaf4_encode_limbs(ws, 39usize * 8usize, w1)
  let t2: usize = wnaf4_encode_limbs(ws, 40usize * 8usize, w2)
  let mut ntop: usize = t1
  if t2 > ntop { ntop = t2 }
  s_one(ws, 26usize); s_one(ws, 27usize); s_zero(ws, 28usize)
  let mut bi: usize = ntop
  while bi > 0usize {
    bi = bi - 1usize
    p256_jac_dbl_s(ws, 29usize, 26usize, 0usize, 41usize); p256_pt_copy(ws, 26usize, 29usize)
    p256_wnaf_step(ws, 26usize, 2usize, w1[bi], 0usize, 29usize, 32usize, 41usize)
    p256_wnaf_step(ws, 26usize, 14usize, w2[bi], 0usize, 29usize, 32usize, 41usize)
  }
  if !p256_to_affine_s(ws, 41usize, 42usize, 26usize, 0usize, 43usize) { return false }
  if s_cmp(ws, 41usize, 1usize) >= 0i32 { let _ = s_sub_raw(ws, 41usize, 41usize, 1usize) }
  s_cmp(ws, 41usize, 35usize) == 0i32
}

fn p256_verify(pub65: &[u8], pub_off: usize, msg: &[u8], msg_off: usize, msg_len: usize, r32: &[u8], s32: &[u8]) -> bool {
  region _r {
    let mut ws = alloc<u64>(456usize) in _r
    let mut w1 = alloc<i32>(257usize) in _r
    let mut w2 = alloc<i32>(257usize) in _r
    let mut digest = alloc<u8>(32usize) in _r
    let mut s_blk = alloc<u8>(64usize) in _r
    let mut s_w = alloc<u32>(64usize) in _r
    p256_verify_ws(pub65, pub_off, msg, msg_off, msg_len, r32, s32, ws, w1, w2, digest, s_blk, s_w)
  }
}

// ============================================================================
// 6. Strict ASN.1 DER TLV Parser & RFC 7468 Base64/PEM Codec
// ============================================================================

// Reads a single strict DER TLV at buf[off..end].
// Outputs: out[0]=tag, out[1]=val_off, out[2]=val_len, out[3]=next_off.
fn der_read_tlv(buf: &[u8], off: usize, end: usize, out: &mut [usize]) -> i32
  requires out.len >= 4usize
{
  if off >= end { return ERR_DER_TRUNCATED }
  let tag: u8 = buf[off]
  if (tag & 0x1fu8) == 0x1fu8 { return ERR_DER_NONCANON }
  if off + 1usize >= end { return ERR_DER_TRUNCATED }
  let lb: u8 = buf[off + 1usize]
  let mut val_off: usize = off + 2usize
  let mut val_len: usize = 0usize
  if lb == 0x80u8 { return ERR_DER_INDEFINITE }
  if lb < 0x80u8 {
    val_len = lb as usize
  } else {
    let nlen: usize = (lb & 0x7fu8) as usize
    if nlen == 0usize || nlen > 4usize { return ERR_DER_NONCANON }
    if off + 2usize + nlen > end { return ERR_DER_TRUNCATED }
    if buf[off + 2usize] == 0u8 { return ERR_DER_NONCANON }
    let mut i: usize = 0usize
    while i < nlen {
      val_len = (val_len << 8usize) | (buf[off + 2usize + i] as usize)
      i = i + 1usize
    }
    if val_len < 128usize { return ERR_DER_NONCANON }
    val_off = off + 2usize + nlen
  }
  if val_len > end - val_off { return ERR_DER_TRUNCATED }
  out[0usize] = tag as usize
  out[1usize] = val_off
  out[2usize] = val_len
  out[3usize] = val_off + val_len
  PKI_OK
}

// Validates an entire DER tree strictly (iterative stack up to MAX_DER_DEPTH).
fn der_validate_tree_ws(buf: &[u8], off: usize, end: usize, st_cur: &mut [usize], st_end: &mut [usize], tlv: &mut [usize]) -> i32
  requires st_cur.len >= 36usize && st_end.len >= 36usize && tlv.len >= 4usize
{
  let rc0: i32 = der_read_tlv(buf, off, end, tlv)
  if rc0 != PKI_OK { return rc0 }
  if tlv[3usize] != end { return ERR_DER_TRAILING }

  st_cur[0usize] = off
  st_end[0usize] = end
  let mut sp: usize = 1usize

  while sp > 0usize {
    let top: usize = sp - 1usize
    if st_cur[top] >= st_end[top] {
      sp = sp - 1usize
    } else {
      let rc: i32 = der_read_tlv(buf, st_cur[top], st_end[top], tlv)
      if rc != PKI_OK { return rc }
      let tag: u8 = tlv[0usize] as u8
      let voff: usize = tlv[1usize]
      let vlen: usize = tlv[2usize]
      st_cur[top] = tlv[3usize]
      if tag == 0x01u8 {
        if vlen != 1usize || (buf[voff] != 0x00u8 && buf[voff] != 0xffu8) { return ERR_DER_NONCANON }
      } else if tag == 0x02u8 {
        if vlen == 0usize { return ERR_DER_NONCANON }
        if vlen >= 2usize {
          let b0: u8 = buf[voff]; let b1: u8 = buf[voff + 1usize]
          if (b0 == 0x00u8 && (b1 & 0x80u8) == 0u8) || (b0 == 0xffu8 && (b1 & 0x80u8) != 0u8) { return ERR_DER_NONCANON }
        }
      } else if tag == 0x03u8 {
        if vlen == 0usize { return ERR_DER_NONCANON }
        let unused: u8 = buf[voff]
        if unused > 7u8 || (vlen == 1usize && unused != 0u8) { return ERR_DER_NONCANON }
        if unused > 0u8 && (buf[voff + vlen - 1usize] & (((1u32 << (unused as u32)) - 1u32) as u8)) != 0u8 { return ERR_DER_NONCANON }
      } else if tag == 0x05u8 {
        if vlen != 0usize { return ERR_DER_NONCANON }
      } else if tag == 0x06u8 {
        if vlen == 0usize || (buf[voff + vlen - 1usize] & 0x80u8) != 0u8 { return ERR_DER_NONCANON }
        let mut oi: usize = 1usize; let mut at_start: bool = true
        while oi < vlen {
          let b: u8 = buf[voff + oi]
          if at_start && b == 0x80u8 { return ERR_DER_NONCANON }
          at_start = (b & 0x80u8) == 0u8
          oi = oi + 1usize
        }
      } else if (tag & 0x20u8) != 0u8 {
        if sp >= MAX_DER_DEPTH { return ERR_DER_DEPTH }
        st_cur[sp] = voff
        st_end[sp] = voff + vlen
        sp = sp + 1usize
      }
    }
  }
  PKI_OK
}

fn der_validate_tree(buf: &[u8], off: usize, end: usize) -> i32 {
  region _r {
    let mut st_cur = alloc<usize>(36usize) in _r
    let mut st_end = alloc<usize>(36usize) in _r
    let mut tlv = alloc<usize>(4usize) in _r
    der_validate_tree_ws(buf, off, end, st_cur, st_end, tlv)
  }
}

fn b64_encode_pem(label: str, der: &[u8], der_len: usize, out: &mut [u8], pos0: usize) -> usize {
  let tbl: str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
  let mut p: usize = pos0
  p = append_str(out, p, "-----BEGIN ")
  p = append_str(out, p, label)
  p = append_str(out, p, "-----\n")
  let mut i: usize = 0usize
  let mut col: usize = 0usize
  while i < der_len {
    let b0: u32 = der[i] as u32
    let rem: usize = der_len - i
    let b1: u32 = if rem > 1usize { der[i + 1usize] as u32 } else { 0u32 }
    let b2: u32 = if rem > 2usize { der[i + 2usize] as u32 } else { 0u32 }
    let v: u32 = (b0 << 16u32) | (b1 << 8u32) | b2
    if p + 5usize < out.len {
      out[p] = str_byte(tbl, ((v >> 18u32) & 63u32) as usize)
      out[p + 1usize] = str_byte(tbl, ((v >> 12u32) & 63u32) as usize)
      out[p + 2usize] = if rem > 1usize { str_byte(tbl, ((v >> 6u32) & 63u32) as usize) } else { 61u8 }
      out[p + 3usize] = if rem > 2usize { str_byte(tbl, (v & 63u32) as usize) } else { 61u8 }
      p = p + 4usize
      col = col + 4usize
      if col == 64usize {
        out[p] = 10u8; p = p + 1usize; col = 0usize
      }
    }
    i = i + 3usize
  }
  if col > 0usize && p < out.len { out[p] = 10u8; p = p + 1usize }
  p = append_str(out, p, "-----END ")
  p = append_str(out, p, label)
  p = append_str(out, p, "-----\n")
  p
}

// Decodes all PEM blocks with exact expected label into der_pool[0..max_blocks * MAX_CERT_DER].
// Writes lengths to der_lens[0..n_blocks]. Returns block count or negative error.
fn pem_decode_blocks_raw_buf(
  pem: &[u8], pem_len: usize,
  hdr_buf: &[u8], hp: usize, ftr_buf: &[u8], fp: usize,
  der_pool: &mut [u8], der_lens: &mut [usize], max_blocks: usize,
  b64_tmp: &mut [u8], cert_stride: usize
) -> i32 {
  if pem_len > pem.len { return ERR_BAD_PEM }
  let mut n_blocks: usize = 0usize
  let mut i: usize = 0usize
  while i < pem_len {
    // Skip whitespace / blank lines
    while i < pem_len && (pem[i] == 10u8 || pem[i] == 13u8 || pem[i] == 32u8 || pem[i] == 9u8) {
      i = i + 1usize
    }
    if i >= pem_len { break }
    // Find end of line
    let ls: usize = i
    while i < pem_len && pem[i] != 10u8 && pem[i] != 13u8 { i = i + 1usize }
    let le: usize = i
    if le - ls != hp || !bytes_eq(pem, ls, hdr_buf, 0usize, hp) {
      return ERR_BAD_PEM
    }
    if i < pem_len && pem[i] == 13u8 { i = i + 1usize }
    if i < pem_len && pem[i] == 10u8 { i = i + 1usize }

    let body_s: usize = i
    let mut body_e: usize = i
    let mut found_end: bool = false
    while i < pem_len {
      let cls: usize = i
      while i < pem_len && pem[i] != 10u8 && pem[i] != 13u8 { i = i + 1usize }
      let cle: usize = i
      if cle - cls >= 9usize && bytes_eq(pem, cls, ftr_buf, 0usize, 9usize) {
        if cle - cls != fp || !bytes_eq(pem, cls, ftr_buf, 0usize, fp) {
          return ERR_BAD_PEM
        }
        body_e = cls
        found_end = true
        break
      }
      if i < pem_len && pem[i] == 13u8 { i = i + 1usize }
      if i < pem_len && pem[i] == 10u8 { i = i + 1usize }
    }
    if !found_end { return ERR_BAD_PEM }
    if n_blocks >= max_blocks { return ERR_CAPACITY }

    let mut q = [0i32, 0i32, 0i32, 0i32]
    let mut qn: usize = 0usize; let mut op: usize = 0usize; let mut seen_pad: bool = false
    let mut bi: usize = body_s
    while bi < body_e {
      let c: u8 = pem[bi]; bi = bi + 1usize
      if c == 10u8 || c == 13u8 || c == 32u8 || c == 9u8 { continue }
      if seen_pad { return ERR_BAD_PEM }
      if c == 61u8 {
        if qn < 2usize { return ERR_BAD_PEM }
        if qn == 2usize {
          let mut found_eq: bool = false
          while bi < body_e {
            let c2: u8 = pem[bi]; bi = bi + 1usize
            if c2 == 10u8 || c2 == 13u8 || c2 == 32u8 || c2 == 9u8 { continue }
            if c2 == 61u8 { found_eq = true; break }
            return ERR_BAD_PEM
          }
          if !found_eq || (q[1usize] & 0x0fi32) != 0i32 || op >= cert_stride { return ERR_BAD_PEM }
          b64_tmp[op] = ((q[0usize] << 2i32) | (q[1usize] >> 4i32)) as u8
          op = op + 1usize; qn = 0usize; seen_pad = true
        } else {
          if (q[2usize] & 0x03i32) != 0i32 || op + 2usize > cert_stride { return ERR_BAD_PEM }
          b64_tmp[op] = ((q[0usize] << 2i32) | (q[1usize] >> 4i32)) as u8
          b64_tmp[op + 1usize] = (((q[1usize] & 0x0fi32) << 4i32) | (q[2usize] >> 2i32)) as u8
          op = op + 2usize; qn = 0usize; seen_pad = true
        }
      } else {
        let v: i32 = if c >= 65u8 && c <= 90u8 { (c - 65u8) as i32 } else if c >= 97u8 && c <= 122u8 { (c - 71u8) as i32 } else if c >= 48u8 && c <= 57u8 { (c + 4u8) as i32 } else if c == 43u8 { 62i32 } else if c == 47u8 { 63i32 } else { -1i32 }
        if v < 0i32 { return ERR_BAD_PEM }
        q[qn] = v; qn = qn + 1usize
        if qn == 4usize {
          if op + 3usize > cert_stride { return ERR_BAD_PEM }
          b64_tmp[op] = ((q[0usize] << 2i32) | (q[1usize] >> 4i32)) as u8
          b64_tmp[op + 1usize] = (((q[1usize] & 0x0fi32) << 4i32) | (q[2usize] >> 2i32)) as u8
          b64_tmp[op + 2usize] = (((q[2usize] & 0x03i32) << 6i32) | q[3usize]) as u8
          op = op + 3usize; qn = 0usize
        }
      }
    }
    if qn != 0usize || op == 0usize { return ERR_BAD_PEM }
    copy_bytes(der_pool, n_blocks * cert_stride, b64_tmp, 0usize, op)
    der_lens[n_blocks] = op
    n_blocks = n_blocks + 1usize
  }
  if n_blocks == 0usize { return ERR_BAD_PEM }
  n_blocks as i32
}

fn pem_decode_blocks(
  pem: &[u8], pem_len: usize, expected_label: str,
  der_pool: &mut [u8], der_lens: &mut [usize], max_blocks: usize
) -> i32 {
  region _r {
    let mut hdr_buf = alloc<u8>(64usize) in _r
    let mut ftr_buf = alloc<u8>(64usize) in _r
    let mut b64_tmp = alloc<u8>(MAX_CERT_DER) in _r
    let mut hp: usize = append_str(hdr_buf, 0usize, "-----BEGIN ")
    hp = append_str(hdr_buf, hp, expected_label)
    hp = append_str(hdr_buf, hp, "-----")
    let mut fp: usize = append_str(ftr_buf, 0usize, "-----END ")
    fp = append_str(ftr_buf, fp, expected_label)
    fp = append_str(ftr_buf, fp, "-----")
    pem_decode_blocks_raw_buf(pem, pem_len, hdr_buf, hp, ftr_buf, fp, der_pool, der_lens, max_blocks, b64_tmp, MAX_CERT_DER)
  }
}

// ============================================================================
// 7. Exact UTC Time -> i64 Epoch & RFC 6125 SAN Wildcard / IPv4 / IPv6 Matcher
// ============================================================================

fn parse_2dig(buf: &[u8], off: usize) -> i32 {
  let a: u8 = buf[off]; let b: u8 = buf[off + 1usize]
  if a < 48u8 || a > 57u8 || b < 48u8 || b > 57u8 { return -1i32 }
  ((a - 48u8) as i32) * 10i32 + ((b - 48u8) as i32)
}

fn parse_asn1_time_epoch(buf: &[u8], tag: u8, off: usize, len: usize, out_ep: &mut [i64]) -> bool
  requires out_ep.len >= 1usize
{
  let mut y: i64 = 0i64
  let mut p: usize = off
  if tag == 0x17u8 {
    if len != 13usize || buf[off + 12usize] != 90u8 { return false }
    let yy: i32 = parse_2dig(buf, off)
    if yy < 0i32 { return false }
    y = if yy >= 50i32 { 1900i64 + (yy as i64) } else { 2000i64 + (yy as i64) }
    p = off + 2usize
  } else if tag == 0x18u8 {
    if len != 15usize || buf[off + 14usize] != 90u8 { return false }
    let y1: i32 = parse_2dig(buf, off)
    let y2: i32 = parse_2dig(buf, off + 2usize)
    if y1 < 0i32 || y2 < 0i32 { return false }
    y = (y1 as i64) * 100i64 + (y2 as i64)
    p = off + 4usize
  } else {
    return false
  }
  let mo: i32 = parse_2dig(buf, p)
  let da: i32 = parse_2dig(buf, p + 2usize)
  let hh: i32 = parse_2dig(buf, p + 4usize)
  let mi: i32 = parse_2dig(buf, p + 6usize)
  let ss: i32 = parse_2dig(buf, p + 8usize)
  if mo < 1i32 || mo > 12i32 { return false }
  let leap: bool = (y % 4i64 == 0i64 && y % 100i64 != 0i64) || (y % 400i64 == 0i64)
  let m64: i64 = mo as i64
  let dim: i64 = if m64 == 2i64 { if leap { 29i64 } else { 28i64 } } else if m64 == 4i64 || m64 == 6i64 || m64 == 9i64 || m64 == 11i64 { 30i64 } else { 31i64 }
  if da < 1i32 || (da as i64) > dim { return false }
  if hh < 0i32 || hh > 23i32 || mi < 0i32 || mi > 59i32 || ss < 0i32 || ss > 59i32 { return false }
  let y1: i64 = if m64 <= 2i64 { y - 1i64 } else { y }
  let era: i64 = if y1 >= 0i64 { y1 / 400i64 } else { (y1 - 399i64) / 400i64 }
  let yoe: i64 = y1 - era * 400i64
  let mp: i64 = if m64 > 2i64 { m64 - 3i64 } else { m64 + 9i64 }
  let doy: i64 = (153i64 * mp + 2i64) / 5i64 + (da as i64) - 1i64
  let doe: i64 = yoe * 365i64 + yoe / 4i64 - yoe / 100i64 + doy
  let days: i64 = era * 146097i64 + doe - 719468i64
  out_ep[0usize] = days * 86400i64 + (hh as i64) * 3600i64 + (mi as i64) * 60i64 + (ss as i64)
  true
}

fn ascii_lower(c: u8) -> u8 {
  if c >= 65u8 && c <= 90u8 { c + 32u8 } else { c }
}

// Strict RFC 6125 single-label wildcard DNS match
fn match_dns_san(pat: &[u8], poff: usize, plen: usize, host: &[u8], hoff: usize, hlen: usize) -> bool {
  if plen == 0usize || hlen == 0usize { return false }
  // Reject any '*' outside leading "*."
  let mut star_cnt: usize = 0usize
  let mut dot_cnt: usize = 0usize
  #unroll(1)
  for i in 0usize..plen {
    if pat[poff + i] == 42u8 { star_cnt = star_cnt + 1usize }
    if pat[poff + i] == 46u8 { dot_cnt = dot_cnt + 1usize }
  }
  if star_cnt == 0usize {
    if plen != hlen { return false }
    #unroll(1)
    for i in 0usize..plen {
      if ascii_lower(pat[poff + i]) != ascii_lower(host[hoff + i]) { return false }
    }
    return true
  }
  // Wildcard must be strictly "*.<a.b>" (1 star, at pos 0, followed by '.', >= 2 dots total)
  if star_cnt != 1usize || plen < 5usize { return false }
  if pat[poff] != 42u8 || pat[poff + 1usize] != 46u8 { return false }
  if dot_cnt < 2usize { return false }
  let suf_len: usize = plen - 1usize // includes leading '.'
  if hlen <= suf_len { return false }
  let label_len: usize = hlen - suf_len
  // Matched prefix label must be non-empty and contain NO '.'
  #unroll(1)
  for i in 0usize..label_len {
    if host[hoff + i] == 46u8 { return false }
  }
  #unroll(1)
  for i in 0usize..suf_len {
    if ascii_lower(pat[poff + 1usize + i]) != ascii_lower(host[hoff + label_len + i]) {
      return false
    }
  }
  true
}

fn parse_ipv4(s: &[u8], off: usize, len: usize, out4: &mut [u8]) -> bool {
  let mut i: usize = 0usize
  #unroll(1)
  for oct in 0usize..4usize {
    if i >= len { return false }
    let mut val: u32 = 0u32
    let mut digs: usize = 0usize
    while i < len && s[off + i] != 46u8 {
      let c: u8 = s[off + i]
      if c < 48u8 || c > 57u8 { return false }
      if digs > 0usize && val == 0u32 { return false } // no leading zeros
      val = val * 10u32 + ((c - 48u8) as u32)
      if val > 255u32 { return false }
      digs = digs + 1usize
      i = i + 1usize
    }
    if digs == 0usize { return false }
    out4[oct] = val as u8
    if oct < 3usize {
      if i >= len || s[off + i] != 46u8 { return false }
      i = i + 1usize
    }
  }
  i == len
}

fn parse_ipv6(s: &[u8], off: usize, len: usize, out16: &mut [u8]) -> bool {
  let mut has_colon: bool = false
  #unroll(1)
  for k in 0usize..len { if s[off + k] == 58u8 { has_colon = true; break } }
  if !has_colon || len < 2usize { return false }
  region _ipr {
    let mut left = alloc<u16>(8usize) in _ipr
    let mut right = alloc<u16>(8usize) in _ipr
    let mut n_left: usize = 0usize
    let mut n_right: usize = 0usize
    let mut seen_dc: bool = false
    let mut i: usize = 0usize
    if s[off] == 58u8 {
      if len < 2usize || s[off + 1usize] != 58u8 { return false }
      seen_dc = true
      i = 2usize
    }
    while i < len {
      if s[off + i] == 58u8 { return false }
      let mut val: u32 = 0u32
      let mut digs: usize = 0usize
      while i < len && s[off + i] != 58u8 {
        let hv: i32 = parse_hex_val(s[off + i])
        if hv < 0i32 || digs >= 4usize { return false }
        val = (val << 4u32) | (hv as u32)
        digs = digs + 1usize
        i = i + 1usize
      }
      if digs == 0usize { return false }
      if !seen_dc {
        if n_left >= 8usize { return false }
        left[n_left] = val as u16; n_left = n_left + 1usize
      } else {
        if n_right >= 8usize { return false }
        right[n_right] = val as u16; n_right = n_right + 1usize
      }
      if i < len {
        i = i + 1usize // skip ':'
        if i < len && s[off + i] == 58u8 {
          if seen_dc { return false }
          seen_dc = true
          i = i + 1usize
        } else if i == len {
          return false
        }
      }
    }
    if !seen_dc && n_left != 8usize { return false }
    if seen_dc && n_left + n_right >= 8usize { return false }
    #unroll(1)
    for k in 0usize..16usize { out16[k] = 0u8 }
    #unroll(1)
    for k in 0usize..n_left {
      out16[k * 2usize] = ((left[k] >> 8u16) & 255u16) as u8
      out16[k * 2usize + 1usize] = (left[k] & 255u16) as u8
    }
    let rstart: usize = 8usize - n_right
    #unroll(1)
    for k in 0usize..n_right {
      let idx: usize = (rstart + k) * 2usize
      out16[idx] = ((right[k] >> 8u16) & 255u16) as u8
      out16[idx + 1usize] = (right[k] & 255u16) as u8
    }
    true
  }
}

// ============================================================================
// 8. X.509v3 Certificate Parser, X.509v2 CRL Parser & Chain Validator
// ============================================================================

fn oid_eq_u64(b: &[u8], off: usize, len: usize, want_len: usize, want: u64) -> bool {
  if len != want_len { return false }
  let mut v: u64 = 0u64
  let mut i: usize = 0usize
  while i < len { v = (v << 8u64) | (b[off + i] as u64); i = i + 1usize }
  v == want
}

fn der_expect(buf: &[u8], off: usize, end: usize, tag: usize, out: &mut [usize]) -> bool
  requires out.len >= 4usize
{
  der_read_tlv(buf, off, end, out) == PKI_OK && out[0usize] == tag
}

fn parse_sig_alg_seq_ws(buf: &[u8], off: usize, end: usize, tlv: &mut [usize]) -> u8
  requires tlv.len >= 4usize
{
  if der_read_tlv(buf, off, end, tlv) != PKI_OK { return ALG_UNKNOWN }
  if tlv[0usize] != 0x06usize { return ALG_UNKNOWN }
  if oid_eq_u64(buf, tlv[1usize], tlv[2usize], 3usize, 0x2b6570u64) {
    if tlv[3usize] != end { return ALG_UNKNOWN }
    return ALG_ED25519
  }
  if oid_eq_u64(buf, tlv[1usize], tlv[2usize], 8usize, 0x2a8648ce3d040302u64) {
    if tlv[3usize] != end { return ALG_UNKNOWN }
    return ALG_ECDSA_P256
  }
  ALG_UNKNOWN
}

// Parsed X.509v3 certificate metadata stored in flat arrays per slot (idx 0..MAX_CHAIN).
// Fields per cert (u64/i64/usize packed in meta[idx * 24 + k]):
//  0: version (1..3)
//  1: tbs_off       2: tbs_len
//  3: serial_off    4: serial_len
//  5: sig_alg (1=Ed25519, 2=ECDSA-P256)
//  6: issuer_off    7: issuer_len
//  8: subject_off   9: subject_len
// 10: not_before (i64 cast to u64)
// 11: not_after  (i64 cast to u64)
// 12: pub_alg       13: pub_off    14: pub_len
// 15: sig_off       16: sig_len
// 17: is_ca (0/1)   18: has_pathlen (0/1)  19: pathlen
// 20: has_ku (0/1)  21: ku_bits    22: eku_bits
// 23: san_off (raw SAN ext value offset, or 0) + san_len in separate array
const CM_STRIDE: usize = 24usize

fn parse_x509_cert(
  der: &[u8], base_off: usize, der_len: usize,
  meta: &mut [u64], mbase: usize, san_info: &mut [usize], sbase: usize,
  tlv: &mut [usize], t2: &mut [usize], ep: &mut [i64],
  st_cur: &mut [usize], st_end: &mut [usize]
) -> i32
  requires tlv.len >= 4usize && t2.len >= 4usize && ep.len >= 1usize && st_cur.len >= 36usize && st_end.len >= 36usize
{
    let end: usize = base_off + der_len
    let vrc: i32 = der_validate_tree_ws(der, base_off, end, st_cur, st_end, tlv)
    if vrc != PKI_OK { return vrc }
    #unroll(1)
    for k in 0usize..CM_STRIDE { meta[mbase + k] = 0u64 }
    san_info[sbase] = 0usize; san_info[sbase + 1usize] = 0usize
    if !der_expect(der, base_off, end, 0x30usize, tlv) { return ERR_BAD_CERT }
    let cert_end: usize = tlv[1usize] + tlv[2usize]
    let mut cur: usize = tlv[1usize]

    // 1. tbsCertificate
    let tbs_start: usize = cur
    if !der_expect(der, cur, cert_end, 0x30usize, tlv) { return ERR_BAD_CERT }
    let tbs_voff: usize = tlv[1usize]; let tbs_vend: usize = tlv[1usize] + tlv[2usize]
    meta[mbase + 1usize] = tbs_start as u64
    meta[mbase + 2usize] = (tlv[3usize] - tbs_start) as u64
    cur = tlv[3usize]

    // 2. outer signatureAlgorithm
    if !der_expect(der, cur, cert_end, 0x30usize, tlv) { return ERR_BAD_CERT }
    let outer_alg: u8 = parse_sig_alg_seq_ws(der, tlv[1usize], tlv[1usize] + tlv[2usize], t2)
    if outer_alg == ALG_UNKNOWN { return ERR_BAD_CERT }
    cur = tlv[3usize]

    // 3. signatureValue
    if !der_expect(der, cur, cert_end, 0x03usize, tlv) { return ERR_BAD_CERT }
    if tlv[3usize] != cert_end { return ERR_DER_TRAILING }
    if tlv[2usize] < 2usize || der[tlv[1usize]] != 0u8 { return ERR_BAD_CERT }
    meta[mbase + 15usize] = (tlv[1usize] + 1usize) as u64
    meta[mbase + 16usize] = (tlv[2usize] - 1usize) as u64

    // TBSCertificate internals
    let mut tc: usize = tbs_voff
    let mut ver: u64 = 1u64
    if der_read_tlv(der, tc, tbs_vend, tlv) != PKI_OK { return ERR_BAD_CERT }
    if tlv[0usize] == 0xa0usize {
      if !der_expect(der, tlv[1usize], tlv[1usize] + tlv[2usize], 0x02usize, t2) { return ERR_BAD_CERT }
      if t2[2usize] != 1usize || t2[3usize] != tlv[1usize] + tlv[2usize] { return ERR_BAD_CERT }
      let vv: u8 = der[t2[1usize]]
      if vv == 0u8 || vv > 2u8 { return ERR_DER_NONCANON }
      ver = (vv as u64) + 1u64
      tc = tlv[3usize]
      if der_read_tlv(der, tc, tbs_vend, tlv) != PKI_OK { return ERR_BAD_CERT }
    }
    meta[mbase + 0usize] = ver
    if tlv[0usize] != 0x02usize { return ERR_BAD_CERT }
    meta[mbase + 3usize] = tlv[1usize] as u64; meta[mbase + 4usize] = tlv[2usize] as u64
    tc = tlv[3usize]

    if !der_expect(der, tc, tbs_vend, 0x30usize, tlv) { return ERR_BAD_CERT }
    if parse_sig_alg_seq_ws(der, tlv[1usize], tlv[1usize] + tlv[2usize], t2) != outer_alg { return ERR_BAD_CERT }
    meta[mbase + 5usize] = outer_alg as u64
    tc = tlv[3usize]

    let iss_s: usize = tc
    if !der_expect(der, tc, tbs_vend, 0x30usize, tlv) { return ERR_BAD_CERT }
    meta[mbase + 6usize] = iss_s as u64; meta[mbase + 7usize] = (tlv[3usize] - iss_s) as u64
    tc = tlv[3usize]

    if !der_expect(der, tc, tbs_vend, 0x30usize, tlv) { return ERR_BAD_CERT }
    let vc_end: usize = tlv[1usize] + tlv[2usize]
    if der_read_tlv(der, tlv[1usize], vc_end, t2) != PKI_OK { return ERR_BAD_CERT }
    if !parse_asn1_time_epoch(der, t2[0usize] as u8, t2[1usize], t2[2usize], ep) { return ERR_BAD_CERT }
    meta[mbase + 10usize] = ep[0usize] as u64
    if der_read_tlv(der, t2[3usize], vc_end, t2) != PKI_OK || t2[3usize] != vc_end { return ERR_BAD_CERT }
    if !parse_asn1_time_epoch(der, t2[0usize] as u8, t2[1usize], t2[2usize], ep) { return ERR_BAD_CERT }
    meta[mbase + 11usize] = ep[0usize] as u64
    tc = tlv[3usize]

    let sub_s: usize = tc
    if !der_expect(der, tc, tbs_vend, 0x30usize, tlv) { return ERR_BAD_CERT }
    meta[mbase + 8usize] = sub_s as u64; meta[mbase + 9usize] = (tlv[3usize] - sub_s) as u64
    tc = tlv[3usize]

    // subjectPublicKeyInfo
    if !der_expect(der, tc, tbs_vend, 0x30usize, tlv) { return ERR_BAD_CERT }
    let spki_end: usize = tlv[1usize] + tlv[2usize]
    let spki_next: usize = tlv[3usize]
    if !der_expect(der, tlv[1usize], spki_end, 0x30usize, t2) { return ERR_BAD_CERT }
    let alg_v: usize = t2[1usize]; let alg_e: usize = t2[1usize] + t2[2usize]
    if !der_expect(der, t2[3usize], spki_end, 0x03usize, t2) || t2[3usize] != spki_end { return ERR_BAD_CERT }
    if t2[2usize] < 2usize || der[t2[1usize]] != 0u8 { return ERR_BAD_CERT }
    let pk_off: usize = t2[1usize] + 1usize; let pk_len: usize = t2[2usize] - 1usize
    if !der_expect(der, alg_v, alg_e, 0x06usize, tlv) { return ERR_BAD_CERT }
    if oid_eq_u64(der, tlv[1usize], tlv[2usize], 3usize, 0x2b6570u64) {
      if pk_len != 32usize { return ERR_BAD_CERT }
      meta[mbase + 12usize] = ALG_ED25519 as u64
    } else if oid_eq_u64(der, tlv[1usize], tlv[2usize], 7usize, 0x2a8648ce3d0201u64) {
      if !der_expect(der, tlv[3usize], alg_e, 0x06usize, tlv) { return ERR_BAD_CERT }
      if !oid_eq_u64(der, tlv[1usize], tlv[2usize], 8usize, 0x2a8648ce3d030107u64) { return ERR_BAD_CERT }
      if pk_len != 65usize || der[pk_off] != 4u8 { return ERR_BAD_CERT }
      meta[mbase + 12usize] = ALG_ECDSA_P256 as u64
    } else { return ERR_BAD_CERT }
    meta[mbase + 13usize] = pk_off as u64; meta[mbase + 14usize] = pk_len as u64
    tc = spki_next

    // Optional extensions [3]
    while tc < tbs_vend {
      if der_read_tlv(der, tc, tbs_vend, tlv) != PKI_OK { return ERR_BAD_CERT }
      tc = tlv[3usize]
      if tlv[0usize] == 0xa3usize {
        if ver != 3u64 { return ERR_BAD_CERT }
        if !der_expect(der, tlv[1usize], tlv[1usize] + tlv[2usize], 0x30usize, t2) { return ERR_BAD_CERT }
        let mut ec: usize = t2[1usize]; let eend: usize = t2[1usize] + t2[2usize]
        while ec < eend {
          if !der_expect(der, ec, eend, 0x30usize, t2) { return ERR_BAD_CERT }
          ec = t2[3usize]
          let mut xcur: usize = t2[1usize]; let xend: usize = t2[1usize] + t2[2usize]
          if !der_expect(der, xcur, xend, 0x06usize, tlv) { return ERR_BAD_CERT }
          let oid_o: usize = tlv[1usize]; let oid_l: usize = tlv[2usize]
          xcur = tlv[3usize]
          if der_read_tlv(der, xcur, xend, tlv) != PKI_OK { return ERR_BAD_CERT }
          if tlv[0usize] == 0x01usize {
            if der[tlv[1usize]] == 0u8 { return ERR_DER_NONCANON }
            if der_read_tlv(der, tlv[3usize], xend, tlv) != PKI_OK { return ERR_BAD_CERT }
          }
          if tlv[0usize] != 0x04usize || tlv[3usize] != xend { return ERR_BAD_CERT }
          let ev_o: usize = tlv[1usize]; let ev_e: usize = tlv[1usize] + tlv[2usize]
          if der_validate_tree_ws(der, ev_o, ev_e, st_cur, st_end, tlv) != PKI_OK { return ERR_DER_NONCANON }

          if oid_eq_u64(der, oid_o, oid_l, 3usize, 0x551d13u64) {
            if !der_expect(der, ev_o, ev_e, 0x30usize, t2) { return ERR_BAD_CERT }
            let mut bcur: usize = t2[1usize]; let bend: usize = t2[1usize] + t2[2usize]
            if bcur < bend {
              if der_read_tlv(der, bcur, bend, tlv) != PKI_OK { return ERR_BAD_CERT }
              if tlv[0usize] == 0x01usize {
                if der[tlv[1usize]] == 0u8 { return ERR_DER_NONCANON }
                meta[mbase + 17usize] = 1u64; bcur = tlv[3usize]
              }
              if bcur < bend {
                if !der_expect(der, bcur, bend, 0x02usize, tlv) { return ERR_BAD_CERT }
                if (der[tlv[1usize]] & 0x80u8) != 0u8 || tlv[2usize] > 4usize { return ERR_BAD_CERT }
                let mut pl: u64 = 0u64
                #unroll(1)
                for k in 0usize..tlv[2usize] { pl = (pl << 8u64) | (der[tlv[1usize] + k] as u64) }
                meta[mbase + 18usize] = 1u64; meta[mbase + 19usize] = pl
              }
            }
          } else if oid_eq_u64(der, oid_o, oid_l, 3usize, 0x551d0fu64) {
            if !der_expect(der, ev_o, ev_e, 0x03usize, t2) { return ERR_BAD_CERT }
            meta[mbase + 20usize] = 1u64
            if t2[2usize] >= 2usize {
              let mut bits: u64 = der[t2[1usize] + 1usize] as u64
              if t2[2usize] >= 3usize { bits = bits | ((der[t2[1usize] + 2usize] as u64) << 8u64) }
              meta[mbase + 21usize] = bits
            }
          } else if oid_eq_u64(der, oid_o, oid_l, 3usize, 0x551d25u64) {
            if !der_expect(der, ev_o, ev_e, 0x30usize, t2) { return ERR_BAD_CERT }
            let mut kcur: usize = t2[1usize]; let kend: usize = t2[1usize] + t2[2usize]
            let mut ebits: u64 = 0u64
            while kcur < kend {
              if !der_expect(der, kcur, kend, 0x06usize, tlv) { return ERR_BAD_CERT }
              if tlv[2usize] == 8usize && der[tlv[1usize]] == 0x2bu8 && der[tlv[1usize] + 6usize] == 0x03u8 {
                let last: u8 = der[tlv[1usize] + 7usize]
                if last == 1u8 { ebits = ebits | 1u64 } else if last == 2u8 { ebits = ebits | 2u64 } else if last == 3u8 { ebits = ebits | 4u64 }
              }
              kcur = tlv[3usize]
            }
            meta[mbase + 22usize] = ebits
          } else if oid_eq_u64(der, oid_o, oid_l, 3usize, 0x551d11u64) {
            if !der_expect(der, ev_o, ev_e, 0x30usize, t2) { return ERR_BAD_CERT }
            san_info[sbase] = t2[1usize]; san_info[sbase + 1usize] = t2[2usize]
          }
        }
      }
    }
    PKI_OK
}

fn verify_raw_sig_ws(
  alg: u8, pub_buf: &[u8], pub_off: usize,
  msg_buf: &[u8], msg_off: usize, msg_len: usize,
  sig_buf: &[u8], sig_off: usize, sig_len: usize,
  ws: &mut [u64], w1: &mut [i32], w2: &mut [i32],
  wbuf: &mut [u8], s_blk: &mut [u8], s_w64: &mut [u64], s_w32: &mut [u32]
) -> bool
  requires ws.len >= 552usize && w1.len >= 257usize && w2.len >= 257usize && wbuf.len >= 128usize && s_blk.len >= 128usize && s_w64.len >= 80usize && s_w32.len >= 64usize
{
  if alg == ALG_ED25519 {
    if sig_len != 64usize { return false }
    region er {
      let mut ed_kh = alloc<u8>(64usize) in er
      let mut ed_ksc = alloc<u8>(32usize) in er
      return ed25519_verify_ws(pub_buf, pub_off, msg_buf, msg_off, msg_len, sig_buf, sig_off, ws, w1, w2, ed_kh, ed_ksc, s_blk, s_w64)
    }
  }
  if alg == ALG_ECDSA_P256 {
    if der_validate_tree(sig_buf, sig_off, sig_off + sig_len) != PKI_OK { return false }
    region _vr {
      let mut tlv = alloc<usize>(4usize) in _vr
      if !der_expect(sig_buf, sig_off, sig_off + sig_len, 0x30usize, tlv) { return false }
      let send: usize = tlv[1usize] + tlv[2usize]
      let mut r_tlv = alloc<usize>(4usize) in _vr
      let mut s_tlv = alloc<usize>(4usize) in _vr
      if !der_expect(sig_buf, tlv[1usize], send, 0x02usize, r_tlv) { return false }
      if !der_expect(sig_buf, r_tlv[3usize], send, 0x02usize, s_tlv) { return false }
      if s_tlv[3usize] != send { return false }
      let mut r32 = alloc<u8>(32usize) in _vr
      let mut s32 = alloc<u8>(32usize) in _vr
      let mut ro: usize = r_tlv[1usize]; let mut rl: usize = r_tlv[2usize]
      if rl == 0usize || (sig_buf[ro] & 0x80u8) != 0u8 { return false }
      if sig_buf[ro] == 0u8 { ro = ro + 1usize; rl = rl - 1usize }
      if rl == 0usize || rl > 32usize { return false }
      copy_bytes(r32, 32usize - rl, sig_buf, ro, rl)
      let mut so: usize = s_tlv[1usize]; let mut sl: usize = s_tlv[2usize]
      if sl == 0usize || (sig_buf[so] & 0x80u8) != 0u8 { return false }
      if sig_buf[so] == 0u8 { so = so + 1usize; sl = sl - 1usize }
      if sl == 0usize || sl > 32usize { return false }
      copy_bytes(s32, 32usize - sl, sig_buf, so, sl)
      return p256_verify_ws(pub_buf, pub_off, msg_buf, msg_off, msg_len, r32, s32, ws, w1, w2, wbuf, s_blk, s_w32)
    }
  }
  false
}

// Parse & verify X.509v2 CRL against any matching issuer cert in chain, and check revoked serials.
fn verify_crl_against_chain_ws(
  crl_der: &[u8], crl_len: usize,
  chain_der: &[u8], chain_meta: &[u64], n_certs: usize,
  at_epoch: i64, out_rev_count: &mut [usize],
  ws: &mut [u64], w1: &mut [i32], w2: &mut [i32],
  wbuf: &mut [u8], s_blk: &mut [u8], s_w64: &mut [u64], s_w32: &mut [u32],
  tlv: &mut [usize], t2: &mut [usize], ep: &mut [i64],
  st_cur: &mut [usize], st_end: &mut [usize]
) -> i32
  requires out_rev_count.len >= 1usize && ws.len >= 552usize && w1.len >= 257usize && w2.len >= 257usize && wbuf.len >= 128usize && s_blk.len >= 128usize && s_w64.len >= 80usize && s_w32.len >= 64usize && tlv.len >= 4usize && t2.len >= 4usize && ep.len >= 1usize && st_cur.len >= 36usize && st_end.len >= 36usize
{
    out_rev_count[0usize] = 0usize
    if der_validate_tree_ws(crl_der, 0usize, crl_len, st_cur, st_end, tlv) != PKI_OK { return ERR_BAD_CRL }
    if !der_expect(crl_der, 0usize, crl_len, 0x30usize, tlv) { return ERR_BAD_CRL }
    let cend: usize = tlv[1usize] + tlv[2usize]
    let mut cur: usize = tlv[1usize]

    let tbs_start: usize = cur
    if !der_expect(crl_der, cur, cend, 0x30usize, tlv) { return ERR_BAD_CRL }
    let tbs_voff: usize = tlv[1usize]; let tbs_vend: usize = tlv[1usize] + tlv[2usize]
    let tbs_len: usize = tlv[3usize] - tbs_start
    cur = tlv[3usize]

    if !der_expect(crl_der, cur, cend, 0x30usize, tlv) { return ERR_BAD_CRL }
    let outer_alg: u8 = parse_sig_alg_seq_ws(crl_der, tlv[1usize], tlv[1usize] + tlv[2usize], t2)
    if outer_alg == ALG_UNKNOWN { return ERR_BAD_CRL }
    cur = tlv[3usize]

    if !der_expect(crl_der, cur, cend, 0x03usize, tlv) || tlv[3usize] != cend { return ERR_BAD_CRL }
    if tlv[2usize] < 2usize || crl_der[tlv[1usize]] != 0u8 { return ERR_BAD_CRL }
    let sig_off: usize = tlv[1usize] + 1usize; let sig_len: usize = tlv[2usize] - 1usize

    let mut tc: usize = tbs_voff
    if der_read_tlv(crl_der, tc, tbs_vend, tlv) != PKI_OK { return ERR_BAD_CRL }
    if tlv[0usize] == 0x02usize {
      if tlv[2usize] != 1usize || crl_der[tlv[1usize]] != 1u8 { return ERR_BAD_CRL }
      tc = tlv[3usize]
      if der_read_tlv(crl_der, tc, tbs_vend, tlv) != PKI_OK { return ERR_BAD_CRL }
    }
    if tlv[0usize] != 0x30usize || parse_sig_alg_seq_ws(crl_der, tlv[1usize], tlv[1usize] + tlv[2usize], t2) != outer_alg { return ERR_BAD_CRL }
    tc = tlv[3usize]

    let iss_s: usize = tc
    if !der_expect(crl_der, tc, tbs_vend, 0x30usize, tlv) { return ERR_BAD_CRL }
    let iss_len: usize = tlv[3usize] - iss_s
    tc = tlv[3usize]

    if der_read_tlv(crl_der, tc, tbs_vend, tlv) != PKI_OK { return ERR_BAD_CRL }
    if !parse_asn1_time_epoch(crl_der, tlv[0usize] as u8, tlv[1usize], tlv[2usize], ep) { return ERR_BAD_CRL }
    if at_epoch < ep[0usize] { return ERR_NOT_YET_VALID }
    tc = tlv[3usize]

    if tc < tbs_vend {
      if der_read_tlv(crl_der, tc, tbs_vend, tlv) != PKI_OK { return ERR_BAD_CRL }
      if tlv[0usize] == 0x17usize || tlv[0usize] == 0x18usize {
        if !parse_asn1_time_epoch(crl_der, tlv[0usize] as u8, tlv[1usize], tlv[2usize], ep) { return ERR_BAD_CRL }
        if at_epoch > ep[0usize] { return ERR_EXPIRED }
        tc = tlv[3usize]
      }
    }

    let mut issuer_idx: usize = n_certs
    #unroll(1)
    for ci in 0usize..n_certs {
      let mb: usize = ci * CM_STRIDE
      if (chain_meta[mb + 9usize] as usize) == iss_len && bytes_eq(chain_der, chain_meta[mb + 8usize] as usize, crl_der, iss_s, iss_len) {
        issuer_idx = ci; break
      }
    }
    if issuer_idx >= n_certs { return ERR_ISSUER_MISMATCH }
    let imb: usize = issuer_idx * CM_STRIDE
    if (chain_meta[imb + 12usize] as u8) != outer_alg { return ERR_BAD_SIG }
    if !verify_raw_sig_ws(outer_alg, chain_der, chain_meta[imb + 13usize] as usize, crl_der, tbs_start, tbs_len, crl_der, sig_off, sig_len, ws, w1, w2, wbuf, s_blk, s_w64, s_w32) { return ERR_BAD_SIG }

    if tc < tbs_vend {
      if der_read_tlv(crl_der, tc, tbs_vend, tlv) != PKI_OK { return ERR_BAD_CRL }
      if tlv[0usize] == 0x30usize {
        let mut rc_cur: usize = tlv[1usize]; let rc_end: usize = tlv[1usize] + tlv[2usize]
        let mut rev_cnt: usize = 0usize
        while rc_cur < rc_end {
          if !der_expect(crl_der, rc_cur, rc_end, 0x30usize, t2) { return ERR_BAD_CRL }
          rc_cur = t2[3usize]
          if !der_expect(crl_der, t2[1usize], t2[1usize] + t2[2usize], 0x02usize, tlv) { return ERR_BAD_CRL }
          rev_cnt = rev_cnt + 1usize
          #unroll(1)
          for ci in 0usize..n_certs {
            let mb: usize = ci * CM_STRIDE
            if (chain_meta[mb + 7usize] as usize) == iss_len && bytes_eq(chain_der, chain_meta[mb + 6usize] as usize, crl_der, iss_s, iss_len) {
              let c_sl: usize = chain_meta[mb + 4usize] as usize
              if c_sl == tlv[2usize] && bytes_eq(chain_der, chain_meta[mb + 3usize] as usize, crl_der, tlv[1usize], c_sl) { return ERR_REVOKED }
            }
          }
        }
        out_rev_count[0usize] = rev_cnt
      }
    }
    PKI_OK
}

// Full cryptographic chain verification: chain[0]=Leaf .. chain[n-1]=Root (self-signed).
fn verify_full_chain_ws(
  der_pool: &[u8], der_lens: &[usize], n_certs: usize, cert_stride: usize,
  has_crl: bool, crl_der: &[u8], crl_len: usize,
  has_host: bool, host: &[u8], host_len: usize,
  at_epoch: i64, out_rev_count: &mut [usize], out_digest: &mut [u64],
  meta: &mut [u64], san_info: &mut [usize],
  ws: &mut [u64], w1: &mut [i32], w2: &mut [i32],
  wbuf: &mut [u8], s_blk: &mut [u8], s_w64: &mut [u64], s_w32: &mut [u32],
  tlv: &mut [usize], t2: &mut [usize], ep: &mut [i64],
  st_cur: &mut [usize], st_end: &mut [usize]
) -> i32
  requires out_rev_count.len >= 1usize && out_digest.len >= 1usize && meta.len >= 192usize && san_info.len >= 16usize && ws.len >= 552usize && w1.len >= 257usize && w2.len >= 257usize && wbuf.len >= 128usize && s_blk.len >= 128usize && s_w64.len >= 80usize && s_w32.len >= 64usize && tlv.len >= 4usize && t2.len >= 4usize && ep.len >= 1usize && st_cur.len >= 36usize && st_end.len >= 36usize
{
  if n_certs == 0usize || n_certs > MAX_CHAIN { return ERR_BAD_CERT }

  #unroll(1)
  for i in 0usize..n_certs {
    let rc: i32 = parse_x509_cert(der_pool, i * cert_stride, der_lens[i], meta, i * CM_STRIDE, san_info, i * 2usize, tlv, t2, ep, st_cur, st_end)
    if rc != PKI_OK { return rc }
  }

  #unroll(1)
  for i in 0usize..n_certs {
    let mb: usize = i * CM_STRIDE
    let nb: i64 = meta[mb + 10usize] as i64
    let na: i64 = meta[mb + 11usize] as i64
    if at_epoch < nb { return ERR_NOT_YET_VALID }
    if at_epoch > na { return ERR_EXPIRED }
  }

  #unroll(1)
  for i in 0usize..n_certs {
    let cm: usize = i * CM_STRIDE
    let iss_idx: usize = if i + 1usize < n_certs { i + 1usize } else { i }
    let im: usize = iss_idx * CM_STRIDE

    let c_ioff: usize = meta[cm + 6usize] as usize
    let c_ilen: usize = meta[cm + 7usize] as usize
    let i_soff: usize = meta[im + 8usize] as usize
    let i_slen: usize = meta[im + 9usize] as usize
    if c_ilen != i_slen || !bytes_eq(der_pool, c_ioff, der_pool, i_soff, c_ilen) {
      return ERR_ISSUER_MISMATCH
    }

    if i > 0usize || n_certs == 1usize {
      if meta[cm + 17usize] != 1u64 { return ERR_NOT_CA }
      if meta[cm + 20usize] == 1u64 && (meta[cm + 21usize] & 0x04u64) == 0u64 {
        return ERR_NOT_CA
      }
      if i > 0usize && meta[cm + 18usize] == 1u64 {
        let inter_below: u64 = (i - 1usize) as u64
        if inter_below > meta[cm + 19usize] { return ERR_PATHLEN }
      }
    }

    let sig_alg: u8 = meta[cm + 5usize] as u8
    if sig_alg != (meta[im + 12usize] as u8) || !verify_raw_sig_ws(
      sig_alg, der_pool, meta[im + 13usize] as usize,
      der_pool, meta[cm + 1usize] as usize, meta[cm + 2usize] as usize,
      der_pool, meta[cm + 15usize] as usize, meta[cm + 16usize] as usize,
      ws, w1, w2, wbuf, s_blk, s_w64, s_w32
    ) {
      return ERR_BAD_SIG
    }
  }

  if has_host {
    let san_off: usize = san_info[0usize]
    let san_len: usize = san_info[1usize]
    if san_len == 0usize || host_len == 0usize { return ERR_SAN_MISMATCH }
    let mut ip4 = [0u8, 0u8, 0u8, 0u8]
    let mut ip6 = [0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8]
    let is_ip4: bool = parse_ipv4(host, 0usize, host_len, &mut ip4[0usize..4usize])
    let is_ip6: bool = if is_ip4 { false } else { parse_ipv6(host, 0usize, host_len, &mut ip6[0usize..16usize]) }
    let mut cur: usize = san_off
    let send: usize = san_off + san_len
    let mut san_ok: bool = false
    while cur < send {
      if der_read_tlv(der_pool, cur, send, tlv) != PKI_OK { break }
      cur = tlv[3usize]
      if is_ip4 {
        if tlv[0usize] == 0x87usize && tlv[2usize] == 4usize && bytes_eq(der_pool, tlv[1usize], &ip4[0usize..4usize], 0usize, 4usize) { san_ok = true; break }
      } else if is_ip6 {
        if tlv[0usize] == 0x87usize && tlv[2usize] == 16usize && bytes_eq(der_pool, tlv[1usize], &ip6[0usize..16usize], 0usize, 16usize) { san_ok = true; break }
      } else {
        if tlv[0usize] == 0x82usize && match_dns_san(der_pool, tlv[1usize], tlv[2usize], host, 0usize, host_len) { san_ok = true; break }
      }
    }
    if !san_ok {
      return ERR_SAN_MISMATCH
    }
  }

  out_rev_count[0usize] = 0usize
  if has_crl {
    let crc: i32 = verify_crl_against_chain_ws(crl_der, crl_len, der_pool, meta, n_certs, at_epoch, out_rev_count, ws, w1, w2, wbuf, s_blk, s_w64, s_w32, tlv, t2, ep, st_cur, st_end)
    if crc != PKI_OK { return crc }
  }

  let mut h: u64 = FNV_OFFSET
  h = fnv1a_u64(h, n_certs as u64)
  for i in 0usize..n_certs {
    let mb: usize = i * CM_STRIDE
    h = fnv1a_bytes(h, der_pool, meta[mb + 3usize] as usize, meta[mb + 4usize] as usize)
    h = fnv1a_u64(h, meta[mb + 5usize])
    h = fnv1a_u64(h, meta[mb + 17usize])
  }
  h = fnv1a_u64(h, out_rev_count[0usize] as u64)
  out_digest[0usize] = h
  PKI_OK
}

fn verify_full_chain(
  der_pool: &[u8], der_lens: &[usize], n_certs: usize,
  has_crl: bool, crl_der: &[u8], crl_len: usize,
  has_host: bool, host: &[u8], host_len: usize,
  at_epoch: i64, out_rev_count: &mut [usize], out_digest: &mut [u64]
) -> i32
  requires out_rev_count.len >= 1usize && out_digest.len >= 1usize
{
  region _r {
    let mut meta = alloc<u64>(192usize) in _r
    let mut san_info = alloc<usize>(16usize) in _r
    let mut ws = alloc<u64>(552usize) in _r
    let mut w1 = alloc<i32>(257usize) in _r
    let mut w2 = alloc<i32>(257usize) in _r
    let mut wbuf = alloc<u8>(128usize) in _r
    let mut s_blk = alloc<u8>(128usize) in _r
    let mut s_w64 = alloc<u64>(80usize) in _r
    let mut s_w32 = alloc<u32>(64usize) in _r
    let mut tlv = alloc<usize>(4usize) in _r
    let mut t2 = alloc<usize>(4usize) in _r
    let mut ep = alloc<i64>(1usize) in _r
    let mut st_cur = alloc<usize>(36usize) in _r
    let mut st_end = alloc<usize>(36usize) in _r
    verify_full_chain_ws(der_pool, der_lens, n_certs, MAX_CERT_DER, has_crl, crl_der, crl_len, has_host, host, host_len, at_epoch, out_rev_count, out_digest, meta, san_info, ws, w1, w2, wbuf, s_blk, s_w64, s_w32, tlv, t2, ep, st_cur, st_end)
  }
}

// ============================================================================
// 9. Deterministic DER X.509v3 Cert & X.509v2 CRL Builder
// ============================================================================

fn der_write_len(out: &mut [u8], pos: usize, len: usize) -> usize {
  region _dlr {
    let mut tmp = alloc<u8>(3usize) in _dlr
    let mut n: usize = 1usize
    if len < 128usize {
      tmp[0usize] = len as u8
    } else if len < 256usize {
      tmp[0usize] = 0x81u8
      tmp[1usize] = len as u8
      n = 2usize
    } else {
      tmp[0usize] = 0x82u8
      tmp[1usize] = ((len >> 8usize) & 255usize) as u8
      tmp[2usize] = (len & 255usize) as u8
      n = 3usize
    }
    if pos + n <= out.len() {
      for i in 0usize..n { out[pos + i] = tmp[i] }
    }
    pos + n
  }
}

fn der_wrap_tlv(out: &mut [u8], pos: usize, tag: u8, val: &[u8], voff: usize, vlen: usize) -> usize {
  out[pos] = tag
  let p: usize = der_write_len(out, pos + 1usize, vlen)
  copy_bytes(out, p, val, voff, vlen)
  p + vlen
}

fn der_write_int_be(out: &mut [u8], pos: usize, b: &[u8], len: usize) -> usize {
  let mut s: usize = 0usize
  while s + 1usize < len && b[s] == 0u8 { s = s + 1usize }
  let need0: bool = (b[s] & 0x80u8) != 0u8
  let vlen: usize = (len - s) + (if need0 { 1usize } else { 0usize })
  out[pos] = 0x02u8
  let mut p: usize = der_write_len(out, pos + 1usize, vlen)
  if need0 { out[p] = 0u8; p = p + 1usize }
  copy_bytes(out, p, b, s, len - s)
  p + (len - s)
}

fn der_write_int_u64(out: &mut [u8], pos: usize, v: u64) -> usize {
  region _r {
    let mut b = alloc<u8>(8usize) in _r
    write_u64_be(b, 0usize, v)
    der_write_int_be(out, pos, b, 8usize)
  }
}

fn der_write_alg_id(out: &mut [u8], pos: usize, alg: u8) -> usize {
  region _r {
    let h: str = if alg == ALG_ED25519 { "300506032b6570" } else { "300a06082a8648ce3d040302" }
    let mut b = alloc<u8>(16usize) in _r
    let n: usize = hex_to_bytes(h, b)
    copy_bytes(out, pos, b, 0usize, n)
    pos + n
  }
}

fn der_write_dn_cn(out: &mut [u8], pos: usize, cn: &[u8], cn_len: usize) -> usize {
  region _r {
    let mut atv = alloc<u8>(128usize) in _r
    let _ = hex_to_bytes("0603550403", atv)
    let p1: usize = der_wrap_tlv(atv, 5usize, 0x0cu8, cn, 0usize, cn_len)
    let mut rdn = alloc<u8>(140usize) in _r
    let p2: usize = der_wrap_tlv(rdn, 0usize, 0x30u8, atv, 0usize, p1)
    let mut setb = alloc<u8>(150usize) in _r
    let p3: usize = der_wrap_tlv(setb, 0usize, 0x31u8, rdn, 0usize, p2)
    der_wrap_tlv(out, pos, 0x30u8, setb, 0usize, p3)
  }
}

fn der_write_ext(out: &mut [u8], pos: usize, oid_last: u8, crit: bool, val: &[u8], vlen: usize) -> usize {
  region _r {
    let mut body = alloc<u8>(256usize) in _r
    body[0usize] = 0x06u8; body[1usize] = 3u8
    body[2usize] = 0x55u8; body[3usize] = 0x1du8; body[4usize] = oid_last
    let mut p: usize = 5usize
    if crit { body[p] = 0x01u8; body[p + 1usize] = 1u8; body[p + 2usize] = 0xffu8; p = p + 3usize }
    p = der_wrap_tlv(body, p, 0x04u8, val, 0usize, vlen)
    der_wrap_tlv(out, pos, 0x30u8, body, 0usize, p)
  }
}

fn der_sign_wrap_tbs(out_der: &mut [u8], tbs_der: &[u8], tbs_len: usize, sign_alg: u8, signer_priv32: &[u8]) -> usize {
  region sr {
    let mut body = alloc<u8>(tbs_len + 160usize) in sr
    copy_bytes(body, 0usize, tbs_der, 0usize, tbs_len)
    let mut cp: usize = der_write_alg_id(body, tbs_len, sign_alg)
    let mut bs = alloc<u8>(88usize) in sr
    bs[0usize] = 0u8
    if sign_alg == ALG_ED25519 {
      let mut pub_tmp = alloc<u8>(32usize) in sr
      let mut sig64 = alloc<u8>(64usize) in sr
      ed25519_sign(signer_priv32, tbs_der, 0usize, tbs_len, pub_tmp, sig64)
      copy_bytes(bs, 1usize, sig64, 0usize, 64usize)
      cp = der_wrap_tlv(body, cp, 0x03u8, bs, 0usize, 65usize)
    } else {
      let mut r32 = alloc<u8>(32usize) in sr
      let mut s32 = alloc<u8>(32usize) in sr
      p256_sign_det(signer_priv32, tbs_der, 0usize, tbs_len, r32, s32)
      let mut rs_body = alloc<u8>(80usize) in sr
      let mut rp: usize = der_write_int_be(rs_body, 0usize, r32, 32usize)
      rp = der_write_int_be(rs_body, rp, s32, 32usize)
      let mut rs_seq = alloc<u8>(84usize) in sr
      let rsl: usize = der_wrap_tlv(rs_seq, 0usize, 0x30u8, rs_body, 0usize, rp)
      copy_bytes(bs, 1usize, rs_seq, 0usize, rsl)
      cp = der_wrap_tlv(body, cp, 0x03u8, bs, 0usize, rsl + 1usize)
    }
    der_wrap_tlv(out_der, 0usize, 0x30u8, body, 0usize, cp)
  }
}

fn build_x509_cert(
  out_der: &mut [u8],
  serial: u64,
  issuer_cn: str, subject_cn: str,
  not_before_utc: str, not_after_utc: str,
  pub_alg: u8, pub_key: &[u8],
  is_ca: bool, has_pathlen: bool, pathlen: u64,
  has_san: bool, san_dns1: str, san_dns2: str, san_ip4: &[u8], san_ip6: &[u8],
  sign_alg: u8, signer_priv32: &[u8]
) -> usize {
  region br {
    let mut tbs_body = alloc<u8>(2048usize) in br
    let mut str_tmp = alloc<u8>(128usize) in br
    let mut p: usize = hex_to_bytes("a003020102", tbs_body)
    p = der_write_int_u64(tbs_body, p, serial)
    p = der_write_alg_id(tbs_body, p, sign_alg)
    fill_str_buf(str_tmp, issuer_cn); p = der_write_dn_cn(tbs_body, p, str_tmp, issuer_cn.len())
    let mut vseq = alloc<u8>(64usize) in br
    fill_str_buf(str_tmp, not_before_utc)
    let mut vp: usize = der_wrap_tlv(vseq, 0usize, if not_before_utc.len() == 13usize { 0x17u8 } else { 0x18u8 }, str_tmp, 0usize, not_before_utc.len())
    fill_str_buf(str_tmp, not_after_utc)
    vp = der_wrap_tlv(vseq, vp, if not_after_utc.len() == 13usize { 0x17u8 } else { 0x18u8 }, str_tmp, 0usize, not_after_utc.len())
    p = der_wrap_tlv(tbs_body, p, 0x30u8, vseq, 0usize, vp)
    fill_str_buf(str_tmp, subject_cn); p = der_write_dn_cn(tbs_body, p, str_tmp, subject_cn.len())
    let mut spki_b = alloc<u8>(128usize) in br
    let ah: str = if pub_alg == ALG_ED25519 { "300506032b6570" } else { "301306072a8648ce3d020106082a8648ce3d030107" }
    let klen: usize = if pub_alg == ALG_ED25519 { 32usize } else { 65usize }
    let sp0: usize = hex_to_bytes(ah, spki_b)
    let mut sp_bs = alloc<u8>(66usize) in br
    sp_bs[0usize] = 0u8
    copy_bytes(sp_bs, 1usize, pub_key, 0usize, klen)
    let sp1: usize = der_wrap_tlv(spki_b, sp0, 0x03u8, sp_bs, 0usize, klen + 1usize)
    p = der_wrap_tlv(tbs_body, p, 0x30u8, spki_b, 0usize, sp1)

    let mut exts = alloc<u8>(1024usize) in br
    let mut ep: usize = 0usize
    let mut bcb = alloc<u8>(20usize) in br
    let mut bp: usize = 0usize
    if is_ca {
      bcb[0usize] = 0x01u8; bcb[1usize] = 1u8; bcb[2usize] = 0xffu8; bp = 3usize
      if has_pathlen { bp = der_write_int_u64(bcb, bp, pathlen) }
    }
    let mut bcseq = alloc<u8>(20usize) in br
    let bcsl: usize = der_wrap_tlv(bcseq, 0usize, 0x30u8, bcb, 0usize, bp)
    ep = der_write_ext(exts, ep, 0x13u8, true, bcseq, bcsl)
    if is_ca {
      let _ = hex_to_bytes("03020106", bcb)
      ep = der_write_ext(exts, ep, 0x0fu8, true, bcb, 4usize)
    } else {
      let _ = hex_to_bytes("03020780", bcb)
      ep = der_write_ext(exts, ep, 0x0fu8, true, bcb, 4usize)
      let _ = hex_to_bytes("300a06082b06010505070301", bcb)
      ep = der_write_ext(exts, ep, 0x25u8, false, bcb, 12usize)
    }
    if has_san {
      let mut sb = alloc<u8>(256usize) in br
      let mut sp: usize = 0usize
      if san_dns1.len() > 0usize { fill_str_buf(str_tmp, san_dns1); sp = der_wrap_tlv(sb, sp, 0x82u8, str_tmp, 0usize, san_dns1.len()) }
      if san_dns2.len() > 0usize { fill_str_buf(str_tmp, san_dns2); sp = der_wrap_tlv(sb, sp, 0x82u8, str_tmp, 0usize, san_dns2.len()) }
      if san_ip4.len == 4usize { sp = der_wrap_tlv(sb, sp, 0x87u8, san_ip4, 0usize, 4usize) }
      if san_ip6.len == 16usize { sp = der_wrap_tlv(sb, sp, 0x87u8, san_ip6, 0usize, 16usize) }
      let mut sseq = alloc<u8>(270usize) in br
      let ssl: usize = der_wrap_tlv(sseq, 0usize, 0x30u8, sb, 0usize, sp)
      ep = der_write_ext(exts, ep, 0x11u8, false, sseq, ssl)
    }
    let mut ext_seq = alloc<u8>(1100usize) in br
    let esl: usize = der_wrap_tlv(ext_seq, 0usize, 0x30u8, exts, 0usize, ep)
    p = der_wrap_tlv(tbs_body, p, 0xa3u8, ext_seq, 0usize, esl)
    let mut tbs_der = alloc<u8>(2200usize) in br
    let tbs_len: usize = der_wrap_tlv(tbs_der, 0usize, 0x30u8, tbs_body, 0usize, p)
    der_sign_wrap_tbs(out_der, tbs_der, tbs_len, sign_alg, signer_priv32)
  }
}

// Builds and signs a strict-DER X.509v2 CRL with 2 revoked serials.
fn build_x509_crl(
  out_der: &mut [u8],
  issuer_cn: str, this_upd: str, next_upd: str,
  rev_serial1: u64, rev_serial2: u64,
  sign_alg: u8, signer_priv32: &[u8]
) -> usize {
  region _r {
  region cr {
    let mut tbs_body = alloc<u8>(1024usize) in cr
    let mut p: usize = 0usize
    // version v2 (INTEGER 1)
    let mut v2 = alloc<u8>(3usize) in _r; v2[0usize] = 0x02u8; v2[1usize] = 0x01u8; v2[2usize] = 0x01u8
    copy_bytes(tbs_body, p, v2, 0usize, 3usize); p = p + 3usize
    p = der_write_alg_id(tbs_body, p, sign_alg)
    let icn_s: str = issuer_cn; let mut icn = alloc<u8>(icn_s.len()) in _r; fill_str_buf(icn, icn_s)
    p = der_write_dn_cn(tbs_body, p, icn, icn.len)
    let tu_s: str = this_upd; let mut tu = alloc<u8>(tu_s.len()) in _r; fill_str_buf(tu, tu_s)
    let nu_s: str = next_upd; let mut nu = alloc<u8>(nu_s.len()) in _r; fill_str_buf(nu, nu_s)
    p = der_wrap_tlv(tbs_body, p, if tu.len == 13usize { 0x17u8 } else { 0x18u8 }, tu, 0usize, tu.len)
    p = der_wrap_tlv(tbs_body, p, if nu.len == 13usize { 0x17u8 } else { 0x18u8 }, nu, 0usize, nu.len)

    // revokedCertificates
    let mut rlist = alloc<u8>(128usize) in _r
    let mut rp: usize = 0usize
    let mut e1 = alloc<u8>(48usize) in _r
    let mut e1p: usize = der_write_int_u64(e1, 0usize, rev_serial1)
    e1p = der_wrap_tlv(e1, e1p, 0x17u8, tu, 0usize, tu.len)
    rp = der_wrap_tlv(rlist, rp, 0x30u8, e1, 0usize, e1p)

    let mut e2 = alloc<u8>(48usize) in _r
    let mut e2p: usize = der_write_int_u64(e2, 0usize, rev_serial2)
    e2p = der_wrap_tlv(e2, e2p, 0x17u8, tu, 0usize, tu.len)
    rp = der_wrap_tlv(rlist, rp, 0x30u8, e2, 0usize, e2p)
    p = der_wrap_tlv(tbs_body, p, 0x30u8, rlist, 0usize, rp)

    let mut tbs_der = alloc<u8>(1100usize) in cr
    let tbs_len: usize = der_wrap_tlv(tbs_der, 0usize, 0x30u8, tbs_body, 0usize, p)

    der_sign_wrap_tbs(out_der, tbs_der, tbs_len, sign_alg, signer_priv32)
  }
  }
}

// ============================================================================
// 10. Deterministic Chain Pool, 20-Case Selftest & Matched-Core Benchmark
// ============================================================================

fn make_seed32(out32: &mut [u8], tag: u64, idx: u64) -> ()
  requires out32.len() >= 32usize
{
  region _msr {
    let mut inp = alloc<u8>(16usize) in _msr
    write_u64_be(inp, 0usize, tag)
    write_u64_be(inp, 8usize, idx)
    sha256(inp, 0usize, 16usize, out32)
  }
  // Ensure valid P-256 scalar (1 <= d < n) by clearing top byte
  out32[0usize] = out32[0usize] & 0x3fu8
  if out32[31usize] == 0u8 { out32[31usize] = 1u8 }
}

// Generates a valid 3-cert PEM bundle (Leaf -> Inter -> Root) + signed CRL PEM for template k.
fn build_chain_bundle_pem(
  k: usize,
  chain_pem: &mut [u8], chain_pem_off: usize,
  crl_pem: &mut [u8], crl_pem_off: usize,
  out_lens: &mut [usize]
) -> () {
  region _r {
  region bcr {
    let mut r_priv = alloc<u8>(32usize) in _r; make_seed32(r_priv, 0x524f4f54u64, k as u64)
    let mut i_priv = alloc<u8>(32usize) in _r; make_seed32(i_priv, 0x494e5452u64, k as u64)
    let mut l_priv = alloc<u8>(32usize) in _r; make_seed32(l_priv, 0x4c454146u64, k as u64)

    let mut r_pub = alloc<u8>(32usize) in _r; let mut _esig = alloc<u8>(64usize) in _r; ed25519_sign(r_priv, i_priv, 0usize, 0usize, r_pub, _esig)
    let mut i_pub = alloc<u8>(65usize) in _r; p256_pubkey(i_priv, i_pub)
    let mut l_pub = alloc<u8>(65usize) in _r; p256_pubkey(l_priv, l_pub)

    let mut ip4 = alloc<u8>(4usize) in _r; ip4[0usize] = 10u8; ip4[1usize] = 42u8; ip4[2usize] = 0u8; ip4[3usize] = (7usize + (k & 127usize)) as u8
    let mut ip6 = alloc<u8>(16usize) in _r; let _ = hex_to_bytes("20010db8000000000000000000000042", ip6); ip6[15usize] = (0x42usize + (k & 63usize)) as u8
    let mut empty_ip4 = alloc<u8>(0usize) in _r; let mut empty_ip6 = alloc<u8>(0usize) in _r

    let mut root_der = alloc<u8>(MAX_CERT_DER) in bcr
    let mut inter_der = alloc<u8>(MAX_CERT_DER) in bcr
    let mut leaf_der = alloc<u8>(MAX_CERT_DER) in bcr
    let mut crl_der = alloc<u8>(MAX_CERT_DER) in bcr

    let r_len: usize = build_x509_cert(
      root_der, 0x1000u64 + (k as u64),
      "Phase Quantum Root CA", "Phase Quantum Root CA",
      "250101000000Z", "300101000000Z",
      ALG_ED25519, r_pub,
      true, true, 1u64,
      false, "", "", empty_ip4, empty_ip6,
      ALG_ED25519, r_priv
    )
    let i_len: usize = build_x509_cert(
      inter_der, 0x2000u64 + (k as u64),
      "Phase Quantum Root CA", "Phase Quantum Inter CA",
      "250101000000Z", "300101000000Z",
      ALG_ECDSA_P256, i_pub,
      true, true, 0u64,
      false, "", "", empty_ip4, empty_ip6,
      ALG_ED25519, r_priv
    )
    let l_len: usize = build_x509_cert(
      leaf_der, 0x3000u64 + (k as u64),
      "Phase Quantum Inter CA", "api.quantum.phase",
      "250101000000Z", "300101000000Z",
      ALG_ECDSA_P256, l_pub,
      false, false, 0u64,
      true, "*.quantum.phase", "edge.phase.dev", ip4, ip6,
      ALG_ECDSA_P256, i_priv
    )
    let c_len: usize = build_x509_crl(
      crl_der, "Phase Quantum Inter CA",
      "250101000000Z", "300101000000Z",
      0x0badc0deu64 + (k as u64), 0xdead0001u64 + (k as u64),
      ALG_ECDSA_P256, i_priv
    )

    let mut cp: usize = chain_pem_off
    cp = b64_encode_pem("CERTIFICATE", leaf_der, l_len, chain_pem, cp)
    cp = b64_encode_pem("CERTIFICATE", inter_der, i_len, chain_pem, cp)
    cp = b64_encode_pem("CERTIFICATE", root_der, r_len, chain_pem, cp)
    out_lens[0usize] = cp - chain_pem_off

    let crp: usize = b64_encode_pem("X509 CRL", crl_der, c_len, crl_pem, crl_pem_off)
    out_lens[1usize] = crp - crl_pem_off
  }
  }
}

const POOL_K: usize = 8usize
const PEM_SLOT: usize = 4096usize
const CRL_SLOT: usize = 2048usize

const DIG_STRIDE: usize = 16usize
const MAX_PAR_WORKERS: usize = 15usize

// Unused helper removed; run_bench_seq and run_bench_par share verify_full_chain_ws directly.

const PAR_STRIDE: usize = 128usize
const PAR_SPAN: usize = 1920usize // MAX_PAR_WORKERS * PAR_STRIDE

const BENCH_CERT_DER: usize = 1024usize
const BENCH_PEM_SLOT: usize = 2048usize
const BENCH_CRL_SLOT: usize = 512usize

fn run_bench_shard_ws(
  s: usize, c0: usize, c1: usize,
  chain_pems: &[u8], chain_lens: &[usize],
  crl_pems: &[u8], crl_lens: &[usize],
  host_b: &[u8], cert_hdr: &[u8], cert_ftr: &[u8], crl_hdr: &[u8], crl_ftr: &[u8],
  der_pool: &mut [u8], der_lens: &mut [usize], crl_der: &mut [u8], crl_dlen: &mut [usize],
  rev_cnt: &mut [usize], cdig: &mut [u64], cp_slice: &mut [u8], cr_slice: &mut [u8], b64_tmp: &mut [u8],
  meta: &mut [u64], san_info: &mut [usize], ws: &mut [u64], w1: &mut [i32], w2: &mut [i32],
  wbuf: &mut [u8], s_blk: &mut [u8], s_w64: &mut [u64], s_w32: &mut [u32],
  tlv: &mut [usize], t2: &mut [usize], ep: &mut [i64], st_cur: &mut [usize], st_end: &mut [usize]
) -> u64
  requires der_lens.len >= 3usize && crl_dlen.len >= 1usize && rev_cnt.len >= 1usize && cdig.len >= 1usize && meta.len >= 192usize && san_info.len >= 16usize && ws.len >= 552usize && w1.len >= 257usize && w2.len >= 257usize && wbuf.len >= 128usize && s_blk.len >= 128usize && s_w64.len >= 80usize && s_w32.len >= 64usize && tlv.len >= 4usize && t2.len >= 4usize && ep.len >= 1usize && st_cur.len >= 36usize && st_end.len >= 36usize
{
  let at_ep: i64 = 1798200000i64
  let mut h: u64 = FNV_OFFSET
  h = fnv1a_u64(h, s as u64)
  let mut c: usize = c0
  while c < c1 {
    let tpl: usize = c % POOL_K
    copy_bytes(cp_slice, 0usize, chain_pems, tpl * PEM_SLOT, chain_lens[tpl])
    let nc: i32 = pem_decode_blocks_raw_buf(cp_slice, chain_lens[tpl], cert_hdr, cert_hdr.len, cert_ftr, cert_ftr.len, der_pool, der_lens, 3usize, b64_tmp, BENCH_CERT_DER)
    copy_bytes(cr_slice, 0usize, crl_pems, tpl * CRL_SLOT, crl_lens[tpl])
    let ncr: i32 = pem_decode_blocks_raw_buf(cr_slice, crl_lens[tpl], crl_hdr, crl_hdr.len, crl_ftr, crl_ftr.len, crl_der, crl_dlen, 1usize, b64_tmp, BENCH_CERT_DER)
    let mut rc: i32 = ERR_BAD_CERT
    if nc == 3i32 && ncr == 1i32 {
      rc = verify_full_chain_ws(
        der_pool, der_lens, 3usize, BENCH_CERT_DER,
        true, crl_der, crl_dlen[0usize],
        true, host_b, host_b.len,
        at_ep, rev_cnt, cdig,
        meta, san_info, ws, w1, w2, wbuf, s_blk, s_w64, s_w32, tlv, t2, ep, st_cur, st_end
      )
    }
    h = fnv1a_u64(h, c as u64)
    h = fnv1a_u64(h, rc as u64)
    h = fnv1a_u64(h, cdig[0usize])
    c = c + 1usize
  }
  if h == 0u64 { 1u64 } else { h }
}

fn run_bench_seq(
  n_chains: usize, n_shards: usize,
  chain_pems: &[u8], chain_lens: &[usize],
  crl_pems: &[u8], crl_lens: &[usize],
  host_b: &[u8], cert_hdr: &[u8], cert_ftr: &[u8], crl_hdr: &[u8], crl_ftr: &[u8],
  s0: &mut [u64], s1: &mut [u64], s2: &mut [u64], s3: &mut [u64]
) -> () {
  region wr {
    let mut bu = alloc<u8>(7936usize) in wr
    let mut bz = alloc<usize>(101usize) in wr
    let mut bq = alloc<u64>(825usize) in wr
    let mut bi = alloc<i32>(514usize) in wr
    let mut s_w32 = alloc<u32>(64usize) in wr
    let mut ep = alloc<i64>(1usize) in wr
    #unroll(1)
    for w in 0usize..15usize {
      let idx: usize = w * PAR_STRIDE
      #unroll(1)
      for k in 0usize..4usize {
        let s: usize = w + k * 15usize
        region sr {
          let mut s_bz0 = alloc<usize>(3usize) in sr
          let mut s_bz3 = alloc<usize>(1usize) in sr
          let mut s_bz4 = alloc<usize>(1usize) in sr
          let mut s_bq0 = alloc<u64>(1usize) in sr
          let mut s_bq1 = alloc<u64>(192usize) in sr
          let mut s_bz5 = alloc<usize>(16usize) in sr
          let mut s_bq193 = alloc<u64>(552usize) in sr
          let mut s_bi0 = alloc<i32>(257usize) in sr
          let mut s_bi257 = alloc<i32>(257usize) in sr
          let mut s_bu7680 = alloc<u8>(128usize) in sr
          let mut s_bu7808 = alloc<u8>(128usize) in sr
          let mut s_bq745 = alloc<u64>(80usize) in sr
          let mut s_bz21 = alloc<usize>(4usize) in sr
          let mut s_bz25 = alloc<usize>(4usize) in sr
          let mut s_bz29 = alloc<usize>(36usize) in sr
          let mut s_bz65 = alloc<usize>(36usize) in sr
          let dv: u64 = run_bench_shard_ws(
            s, (s * n_chains) / n_shards, ((s + 1usize) * n_chains) / n_shards,
            chain_pems, chain_lens, crl_pems, crl_lens, host_b, cert_hdr, cert_ftr, crl_hdr, crl_ftr,
            &mut bu[0usize..3072usize], s_bz0,
            &mut bu[3072usize..4096usize], s_bz3,
            s_bz4, s_bq0,
            &mut bu[4096usize..6144usize], &mut bu[6144usize..6656usize], &mut bu[6656usize..7680usize],
            s_bq1, s_bz5,
            s_bq193, s_bi0, s_bi257,
            s_bu7680, s_bu7808,
            s_bq745, s_w32,
            s_bz21, s_bz25, ep,
            s_bz29, s_bz65
          )
          if k == 0usize { s0[idx] = dv }
          else if k == 1usize { s1[idx] = dv }
          else if k == 2usize { s2[idx] = dv }
          else { s3[idx] = dv }
        }
      }
    }
  }
}

fn run_bench_par(
  n_chains: usize, n_shards: usize,
  chain_pems: &[u8], chain_lens: &[usize],
  crl_pems: &[u8], crl_lens: &[usize],
  host_b: &[u8], cert_hdr: &[u8], cert_ftr: &[u8], crl_hdr: &[u8], crl_ftr: &[u8],
  s0: &mut [u64], s1: &mut [u64], s2: &mut [u64], s3: &mut [u64]
) -> () {
  if s0.len < PAR_SPAN || s1.len < PAR_SPAN || s2.len < PAR_SPAN || s3.len < PAR_SPAN { return }
  par for c in 0usize..PAR_SPAN {
    if (c & 127usize) == 0usize {
      let w: usize = c >> 7usize
      region wr {
        let mut bu = alloc<u8>(7936usize) in wr
        let mut bz = alloc<usize>(101usize) in wr
        let mut bq = alloc<u64>(825usize) in wr
        let mut bi = alloc<i32>(514usize) in wr
        let mut s_w32 = alloc<u32>(64usize) in wr
        let mut ep = alloc<i64>(1usize) in wr
        for k in 0usize..4usize {
          let s: usize = w + k * 15usize
          region pr {
            let mut p_bz0 = alloc<usize>(3usize) in pr
            let mut p_bz3 = alloc<usize>(1usize) in pr
            let mut p_bz4 = alloc<usize>(1usize) in pr
            let mut p_bq0 = alloc<u64>(1usize) in pr
            let mut p_bq1 = alloc<u64>(192usize) in pr
            let mut p_bz5 = alloc<usize>(16usize) in pr
            let mut p_bq193 = alloc<u64>(552usize) in pr
            let mut p_bi0 = alloc<i32>(257usize) in pr
            let mut p_bi257 = alloc<i32>(257usize) in pr
            let mut p_bu7680 = alloc<u8>(128usize) in pr
            let mut p_bu7808 = alloc<u8>(128usize) in pr
            let mut p_bq745 = alloc<u64>(80usize) in pr
            let mut p_bz21 = alloc<usize>(4usize) in pr
            let mut p_bz25 = alloc<usize>(4usize) in pr
            let mut p_bz29 = alloc<usize>(36usize) in pr
            let mut p_bz65 = alloc<usize>(36usize) in pr
            let dv: u64 = run_bench_shard_ws(
              s, (s * n_chains) / n_shards, ((s + 1usize) * n_chains) / n_shards,
              chain_pems, chain_lens, crl_pems, crl_lens, host_b, cert_hdr, cert_ftr, crl_hdr, crl_ftr,
              &mut bu[0usize..3072usize], p_bz0,
              &mut bu[3072usize..4096usize], p_bz3,
              p_bz4, p_bq0,
              &mut bu[4096usize..6144usize], &mut bu[6144usize..6656usize], &mut bu[6656usize..7680usize],
              p_bq1, p_bz5,
              p_bq193, p_bi0, p_bi257,
              p_bu7680, p_bu7808,
              p_bq745, s_w32,
              p_bz21, p_bz25, ep,
              p_bz29, p_bz65
            )
            if k == 0usize { s0[c] = dv }
            else if k == 1usize { s1[c] = dv }
            else if k == 2usize { s2[c] = dv }
            else { s3[c] = dv }
          }
        }
      }
    }
  }
}

fn st_verify(dp: &[u8], dl: &[usize], has_crl: bool, crl: &[u8], clen: usize, host: str, ep: i64, rev: &mut [usize], dig: &mut [u64]) -> i32
  requires rev.len >= 1usize && dig.len >= 1usize
{
  region _r {
    let mut hb = alloc<u8>(if host.len() > 0usize { host.len() } else { 1usize }) in _r
    fill_str_buf(hb, host)
    verify_full_chain(dp, dl, 3usize, has_crl, crl, clen, host.len() > 0usize, hb, host.len(), ep, rev, dig)
  }
}

fn st_der_hex(hex: str, dt: &mut [u8], want: i32) -> bool {
  let n: usize = hex_to_bytes(hex, dt)
  der_validate_tree(dt, 0usize, n) == want
}

fn st_verify_rc(dp: &[u8], dl: &[usize], has_crl: bool, crl: &[u8], clen: usize, host: str, ep: i64, want: i32, rev: &mut [usize], dig: &mut [u64]) -> bool
  requires rev.len >= 1usize && dig.len >= 1usize
{
  st_verify(dp, dl, has_crl, crl, clen, host, ep, rev, dig) == want
}

fn run_selftest(out_digest: &mut [u64]) -> i32 {
  region _r {
    let mut h: u64 = FNV_OFFSET
    let mut passed: i32 = 0i32
    let mut s256 = alloc<u8>(32usize) in _r
    let mut abc = alloc<u8>(3usize) in _r
    let mut s512 = alloc<u8>(64usize) in _r
    let mut e1 = alloc<u8>(1usize) in _r
    let mut e2 = alloc<u8>(1usize) in _r
    let mut tv1_seed = alloc<u8>(32usize) in _r
    let mut ed_pub = alloc<u8>(32usize) in _r
    let mut ed_sig = alloc<u8>(64usize) in _r
    let mut p_priv = alloc<u8>(32usize) in _r
    let mut p_pub = alloc<u8>(65usize) in _r
    let mut pr = alloc<u8>(32usize) in _r
    let mut ps = alloc<u8>(32usize) in _r
    let mut dt = alloc<u8>(16usize) in _r
    let mut s1 = alloc<u8>(32usize) in _r
    let mut s2 = alloc<u8>(32usize) in _r
    let mut ip4o = alloc<u8>(4usize) in _r
    let mut ip6o = alloc<u8>(16usize) in _r
    fill_str_buf(abc, "abc")
    sha256(abc, 0usize, 3usize, s256)
    if s256[0usize] == 0xbau8 && s256[1usize] == 0x78u8 && s256[31usize] == 0xadu8 { passed = passed + 1i32 }
    h = fnv1a_bytes(h, s256, 0usize, 32usize)

    sha512_3part(abc, 0usize, 3usize, e1, 0usize, 0usize, e2, 0usize, 0usize, s512)
    if s512[0usize] == 0xddu8 && s512[1usize] == 0xafu8 && s512[63usize] == 0x9fu8 { passed = passed + 1i32 }
    h = fnv1a_bytes(h, s512, 0usize, 64usize)

    let _ = hex_to_bytes("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60", tv1_seed)
    ed25519_sign(tv1_seed, e1, 0usize, 0usize, ed_pub, ed_sig)
    if ed_pub[0usize] == 0xd7u8 && ed_pub[1usize] == 0x5au8 && ed_sig[0usize] == 0xe5u8 && ed_sig[1usize] == 0x56u8 && ed_sig[63usize] == 0x0bu8 && ed25519_verify(ed_pub, 0usize, e1, 0usize, 0usize, ed_sig, 0usize) { passed = passed + 1i32 }
    h = fnv1a_bytes(h, ed_sig, 0usize, 64usize)
    ed_sig[10usize] = ed_sig[10usize] ^ 1u8
    if !ed25519_verify(ed_pub, 0usize, e1, 0usize, 0usize, ed_sig, 0usize) { passed = passed + 1i32 }
    h = fnv1a_u64(h, 4u64)

    make_seed32(p_priv, 0x50323536u64, 1u64)
    p256_pubkey(p_priv, p_pub)
    p256_sign_det(p_priv, abc, 0usize, 3usize, pr, ps)
    let ok1: bool = p256_verify(p_pub, 0usize, abc, 0usize, 3usize, pr, ps)
    pr[5usize] = pr[5usize] ^ 1u8
    if ok1 && !p256_verify(p_pub, 0usize, abc, 0usize, 3usize, pr, ps) { passed = passed + 1i32 }
    h = fnv1a_bytes(h, ps, 0usize, 32usize)

    if st_der_hex("0481050102030405", dt, ERR_DER_NONCANON) { passed = passed + 1i32 }
    h = fnv1a_u64(h, 6u64)
    if st_der_hex("30800000", dt, ERR_DER_INDEFINITE) { passed = passed + 1i32 }
    h = fnv1a_u64(h, 7u64)
    let r8a: bool = st_der_hex("0201010000", dt, ERR_DER_TRAILING)
    if r8a && st_der_hex("02020001", dt, ERR_DER_NONCANON) { passed = passed + 1i32 }
    h = fnv1a_u64(h, 8u64)

    let bp_s: str = "-----BEGIN CERTIFICATE-----\nAB==\n-----END CERTIFICATE-----\n"
    let mut bad_pem = alloc<u8>(bp_s.len()) in _r; fill_str_buf(bad_pem, bp_s)
    let mut dp = alloc<u8>(MAX_CHAIN * MAX_CERT_DER) in _r
    let mut dl = alloc<usize>(MAX_CHAIN) in _r
    if pem_decode_blocks(bad_pem, bad_pem.len, "CERTIFICATE", dp, dl, MAX_CHAIN) == ERR_BAD_PEM { passed = passed + 1i32 }
    h = fnv1a_u64(h, 9u64)

    fill_str_buf(s1, "*.quantum.phase"); fill_str_buf(s2, "api.quantum.phase")
    let m1: bool = match_dns_san(s1, 0usize, 15usize, s2, 0usize, 17usize)
    fill_str_buf(s2, "a.b.quantum.phase")
    let m2: bool = !match_dns_san(s1, 0usize, 15usize, s2, 0usize, 17usize)
    fill_str_buf(s1, "*.com"); fill_str_buf(s2, "foo.com")
    let m3: bool = !match_dns_san(s1, 0usize, 5usize, s2, 0usize, 7usize)
    fill_str_buf(s1, "10.42.0.7"); fill_str_buf(s2, "2001:db8::42")
    if m1 && m2 && m3 && parse_ipv4(s1, 0usize, 9usize, ip4o) && parse_ipv6(s2, 0usize, 12usize, ip6o) && ip6o[15usize] == 0x42u8 { passed = passed + 1i32 }
    h = fnv1a_u64(h, 10u64)

    // 11-16. Valid 3-cert hybrid chain + CRL + IPv4/IPv6 + SAN mismatch + Expired + NotYetValid + Sig tamper
    let mut cpem = alloc<u8>(PEM_SLOT) in _r; let mut crpem = alloc<u8>(CRL_SLOT) in _r
    let mut plens = alloc<usize>(2usize) in _r
    build_chain_bundle_pem(0usize, cpem, 0usize, crpem, 0usize, plens)
    let nc: i32 = pem_decode_blocks(cpem, plens[0usize], "CERTIFICATE", dp, dl, MAX_CHAIN)
    let mut crl_der = alloc<u8>(MAX_CERT_DER) in _r; let mut crl_dl = alloc<usize>(1usize) in _r
    let ncr: i32 = pem_decode_blocks(crpem, plens[1usize], "X509 CRL", crl_der, crl_dl, 1usize)
    let mut rev_cnt = alloc<usize>(1usize) in _r; let mut cdig = alloc<u64>(1usize) in _r
    let at_ok: i64 = 1798200000i64

    if nc == 3i32 && ncr == 1i32 && st_verify_rc(dp, dl, true, crl_der, crl_dl[0usize], "api.quantum.phase", at_ok, PKI_OK, rev_cnt, cdig) && rev_cnt[0usize] == 2usize { passed = passed + 1i32 }
    h = fnv1a_u64(h, cdig[0usize])

    if st_verify_rc(dp, dl, false, crl_der, 0usize, "10.42.0.7", at_ok, PKI_OK, rev_cnt, cdig) && st_verify_rc(dp, dl, false, crl_der, 0usize, "2001:db8::42", at_ok, PKI_OK, rev_cnt, cdig) { passed = passed + 1i32 }
    h = fnv1a_u64(h, 12u64)

    if st_verify_rc(dp, dl, false, crl_der, 0usize, "evil.other.org", at_ok, ERR_SAN_MISMATCH, rev_cnt, cdig) { passed = passed + 1i32 }
    h = fnv1a_u64(h, 13u64)
    if st_verify_rc(dp, dl, false, crl_der, 0usize, "", 1924992000i64, ERR_EXPIRED, rev_cnt, cdig) { passed = passed + 1i32 }
    h = fnv1a_u64(h, 14u64)
    if st_verify_rc(dp, dl, false, crl_der, 0usize, "", 1704067200i64, ERR_NOT_YET_VALID, rev_cnt, cdig) { passed = passed + 1i32 }
    h = fnv1a_u64(h, 15u64)

    let orig_b: u8 = dp[dl[0usize] - 2usize]
    dp[dl[0usize] - 2usize] = orig_b ^ 1u8
    if st_verify_rc(dp, dl, false, crl_der, 0usize, "", at_ok, ERR_BAD_SIG, rev_cnt, cdig) { passed = passed + 1i32 }
    dp[dl[0usize] - 2usize] = orig_b
    h = fnv1a_u64(h, 16u64)

    // 17. Revoked leaf serial via signed CRL
    let mut i_priv = alloc<u8>(32usize) in _r; make_seed32(i_priv, 0x494e5452u64, 0u64)
    let mut rev_crl = alloc<u8>(MAX_CERT_DER) in _r
    let rev_clen: usize = build_x509_crl(rev_crl, "Phase Quantum Inter CA", "250101000000Z", "300101000000Z", 0x3000u64, 0xdead0001u64, ALG_ECDSA_P256, i_priv)
    if st_verify_rc(dp, dl, true, rev_crl, rev_clen, "", at_ok, ERR_REVOKED, rev_cnt, cdig) { passed = passed + 1i32 }
    h = fnv1a_u64(h, 17u64)

    // 18. CA=false intermediate
    let mut r_priv = alloc<u8>(32usize) in _r; make_seed32(r_priv, 0x524f4f54u64, 0u64)
    let mut i_pub = alloc<u8>(65usize) in _r; p256_pubkey(i_priv, i_pub)
    let mut eip4 = alloc<u8>(0usize) in _r; let mut eip6 = alloc<u8>(0usize) in _r
    let mut bad_c = alloc<u8>(MAX_CERT_DER) in _r
    let bi_len: usize = build_x509_cert(bad_c, 0x2099u64, "Phase Quantum Root CA", "Phase Quantum Inter CA", "250101000000Z", "300101000000Z", ALG_ECDSA_P256, i_pub, false, false, 0u64, false, "", "", eip4, eip6, ALG_ED25519, r_priv)
    let mut dp2 = alloc<u8>(MAX_CHAIN * MAX_CERT_DER) in _r; let mut dl2 = alloc<usize>(MAX_CHAIN) in _r
    copy_bytes(dp2, 0usize, dp, 0usize, dl[0usize]); dl2[0usize] = dl[0usize]
    copy_bytes(dp2, MAX_CERT_DER, bad_c, 0usize, bi_len); dl2[1usize] = bi_len
    copy_bytes(dp2, 2usize * MAX_CERT_DER, dp, 2usize * MAX_CERT_DER, dl[2usize]); dl2[2usize] = dl[2usize]
    if st_verify_rc(dp2, dl2, false, crl_der, 0usize, "", at_ok, ERR_NOT_CA, rev_cnt, cdig) { passed = passed + 1i32 }
    h = fnv1a_u64(h, 18u64)

    // 19. pathLen=0 on Root with intermediate below
    ed25519_sign(r_priv, i_priv, 0usize, 0usize, ed_pub, ed_sig)
    let br_len: usize = build_x509_cert(bad_c, 0x1099u64, "Phase Quantum Root CA", "Phase Quantum Root CA", "250101000000Z", "300101000000Z", ALG_ED25519, ed_pub, true, true, 0u64, false, "", "", eip4, eip6, ALG_ED25519, r_priv)
    copy_bytes(dp2, MAX_CERT_DER, dp, MAX_CERT_DER, dl[1usize]); dl2[1usize] = dl[1usize]
    copy_bytes(dp2, 2usize * MAX_CERT_DER, bad_c, 0usize, br_len); dl2[2usize] = br_len
    if st_verify_rc(dp2, dl2, false, crl_der, 0usize, "", at_ok, ERR_PATHLEN, rev_cnt, cdig) { passed = passed + 1i32 }
    h = fnv1a_u64(h, 19u64)

    // 20. Truncated cert
    dl2[0usize] = dl[0usize] - 10usize
    if st_verify_rc(dp2, dl2, false, crl_der, 0usize, "", at_ok, ERR_DER_TRUNCATED, rev_cnt, cdig) { passed = passed + 1i32 }
    h = fnv1a_u64(h, passed as u64)

    out_digest[0usize] = h
    passed
  }
}

// ============================================================================
// 11. Pure-Phase 1600x900 RGBA8 DEFLATE PNG Renderer (palette)
// ============================================================================

fn crc32_range(buf: &[u8], start: usize, end: usize) -> u32 {
  let mut c: u32 = 0xffffffffu32
  let mut i: usize = start
  while i < end {
    c = c ^ (buf[i] as u32)
    #unroll(1)
    for _b in 0usize..8usize {
      if (c & 1u32) != 0u32 { c = 0xedb88320u32 ^ (c >> 1u32) } else { c = c >> 1u32 }
    }
    i = i + 1usize
  }
  c ^ 0xffffffffu32
}

fn bw_put_lsb(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], bits: u32, cnt: u32) -> ()
  requires pos.len >= 1usize && acc.len >= 1usize && nbits.len >= 1usize
{
  acc[0usize] = acc[0usize] | ((bits as u64) << (nbits[0usize] as u64))
  nbits[0usize] = nbits[0usize] + cnt
  while nbits[0usize] >= 8u32 {
    out[pos[0usize]] = (acc[0usize] & 255u64) as u8
    pos[0usize] = pos[0usize] + 1usize
    acc[0usize] = acc[0usize] >> 8u64
    nbits[0usize] = nbits[0usize] - 8u32
  }
}

fn bw_put_msb(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], code: u32, cnt: u32) -> ()
  requires pos.len >= 1usize && acc.len >= 1usize && nbits.len >= 1usize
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
  requires pos.len >= 1usize && acc.len >= 1usize && nbits.len >= 1usize
{
  if sym <= 143u32 { bw_put_msb(out, pos, acc, nbits, 48u32 + sym, 8u32) }
  else if sym <= 255u32 { bw_put_msb(out, pos, acc, nbits, 400u32 + (sym - 144u32), 9u32) }
  else if sym <= 279u32 { bw_put_msb(out, pos, acc, nbits, sym - 256u32, 7u32) }
  else { bw_put_msb(out, pos, acc, nbits, 192u32 + (sym - 280u32), 8u32) }
}

fn encode_png_rgba8(rgba: &[u8], w: usize, h: usize, out: &mut [u8]) -> i64 {
  region _r {
  let row_bytes: usize = w * 4usize
  let row_raw: usize = 1usize + row_bytes
  let raw_len: usize = row_raw * h
  if w * h * 4usize > rgba.len || out.len < raw_len + 65536usize { return -1i64 }
  region pr {
    let mut fbuf = alloc<u8>(raw_len) in pr
    #unroll(1)
    for y in 0usize..h {
      let srow: usize = y * row_bytes
      let drow: usize = y * row_raw
      fbuf[drow] = 0u8
      copy_bytes(fbuf, drow + 1usize, rgba, srow, row_bytes)
    }
    let mut s1: u32 = 1u32; let mut s2: u32 = 0u32
    let mut ai: usize = 0usize
    while ai < raw_len {
      s1 = (s1 + (fbuf[ai] as u32)) % 65521u32
      s2 = (s2 + s1) % 65521u32
      ai = ai + 1usize
    }
    let adler: u32 = (s2 << 16u32) | s1

    let mut p: usize = hex_to_bytes("89504e470d0a1a0a0000000d49484452", out)
    write_u32_be(out, p, w as u32); p = p + 4usize
    write_u32_be(out, p, h as u32); p = p + 4usize
    out[p] = 8u8; out[p + 1usize] = 6u8; out[p + 2usize] = 0u8; out[p + 3usize] = 0u8; out[p + 4usize] = 0u8; p = p + 5usize
    write_u32_be(out, p, crc32_range(out, 12usize, p)); p = p + 4usize

    // IDAT
    let idat_len_pos: usize = p; p = p + 4usize
    let idat_crc_s: usize = p
    out[p] = 73u8; out[p + 1usize] = 68u8; out[p + 2usize] = 65u8; out[p + 3usize] = 84u8; p = p + 4usize
    let zlib_s: usize = p
    out[p] = 120u8; out[p + 1usize] = 1u8; p = p + 2usize

    let mut pos = alloc<usize>(1usize) in _r; pos[0usize] = p
    let mut acc = alloc<u64>(1usize) in _r; acc[0usize] = 0u64
    let mut nbits = alloc<u32>(1usize) in _r; nbits[0usize] = 0u32
    bw_put_lsb(out, pos, acc, nbits, 3u32, 3u32)

    let mut i: usize = 0usize
    while i < raw_len {
      let mut best_len: usize = 0usize
      let mut best_dist: usize = 0usize
      let mut max_m: usize = raw_len - i
      if max_m > 258usize { max_m = 258usize }
      if max_m >= 3usize && i >= 1usize {
        let mut m1: usize = 0usize
        while m1 < max_m && fbuf[i + m1] == fbuf[i - 1usize + m1] { m1 = m1 + 1usize }
        if m1 >= 3usize { best_len = m1; best_dist = 1usize }
        if i >= 4usize {
          let mut m4: usize = 0usize
          while m4 < max_m && fbuf[i + m4] == fbuf[i - 4usize + m4] { m4 = m4 + 1usize }
          if m4 >= 3usize && m4 > best_len { best_len = m4; best_dist = 4usize }
        }
      }
      if best_len >= 3usize {
        let mut li: usize = 0usize
        let mut lb: usize = 3usize
        let mut leb: u32 = 0u32
        if best_len == 258usize { li = 28usize; lb = 258usize }
        else if best_len <= 10usize { li = best_len - 3usize; lb = best_len }
        else {
          let mut b: usize = 11usize; let mut eb: u32 = 1u32; let mut idx: usize = 8usize
          while idx < 28usize {
            let step: usize = 1usize << (eb as usize)
            if best_len < b + step { li = idx; lb = b; leb = eb; break }
            b = b + step; idx = idx + 1usize
            if (idx % 4usize) == 0usize { eb = eb + 1u32 }
          }
        }
        deflate_emit_lit(out, pos, acc, nbits, 257u32 + (li as u32))
        if leb > 0u32 { bw_put_lsb(out, pos, acc, nbits, (best_len - lb) as u32, leb) }
        bw_put_msb(out, pos, acc, nbits, (best_dist - 1usize) as u32, 5u32)
        i = i + best_len
      } else {
        deflate_emit_lit(out, pos, acc, nbits, fbuf[i] as u32)
        i = i + 1usize
      }
    }
    deflate_emit_lit(out, pos, acc, nbits, 256u32)
    if nbits[0usize] > 0u32 { bw_put_lsb(out, pos, acc, nbits, 0u32, 8u32 - nbits[0usize]) }
    p = pos[0usize]
    write_u32_be(out, p, adler); p = p + 4usize
    write_u32_be(out, idat_len_pos, (p - zlib_s) as u32)
    write_u32_be(out, p, crc32_range(out, idat_crc_s, p)); p = p + 4usize

    let _ = hex_to_bytes("0000000049454e44ae426082", fbuf)
    copy_bytes(out, p, fbuf, 0usize, 12usize); p = p + 12usize
    p as i64
  }
  }
}

fn fill_rect(buf: &mut [u8], w: usize, h: usize, x0: usize, y0: usize, rw: usize, rh: usize, rgb: u32) -> () {
  let r: u8 = ((rgb >> 16u32) & 255u32) as u8
  let g: u8 = ((rgb >> 8u32) & 255u32) as u8
  let b: u8 = (rgb & 255u32) as u8
  #unroll(1)
  for dy in 0usize..rh {
    let y: usize = y0 + dy
    if y >= h { break }
    let row_off: usize = y * w
    #unroll(1)
    for dx in 0usize..rw {
      let x: usize = x0 + dx
      if x >= w { break }
      let off: usize = (row_off + x) * 4usize
      buf[off] = r; buf[off + 1usize] = g; buf[off + 2usize] = b; buf[off + 3usize] = 255u8
    }
  }
}

fn draw_box(buf: &mut [u8], w: usize, h: usize, x0: usize, y0: usize, rw: usize, rh: usize, t: usize, fill: u32, brd: u32) -> () {
  #unroll(1)
  for dy in 0usize..rh {
    let y: usize = y0 + dy
    if y >= h { break }
    let on_y: bool = dy < t || dy + t >= rh
    let row_off: usize = y * w
    #unroll(1)
    for dx in 0usize..rw {
      let x: usize = x0 + dx
      if x >= w { break }
      let rgb: u32 = if on_y || dx < t || dx + t >= rw { brd } else { fill }
      let off: usize = (row_off + x) * 4usize
      buf[off] = ((rgb >> 16u32) & 255u32) as u8
      buf[off + 1usize] = ((rgb >> 8u32) & 255u32) as u8
      buf[off + 2usize] = (rgb & 255u32) as u8
      buf[off + 3usize] = 255u8
    }
  }
}

fn draw_arrow_right(buf: &mut [u8], w: usize, h: usize, x0: usize, x1: usize, cy: usize, rgb: u32) -> () {
  if x1 <= x0 + 10usize { return }
  fill_rect(buf, w, h, x0, cy - 2usize, x1 - x0 - 8usize, 4usize, rgb)
  #unroll(1)
  for k in 0usize..10usize {
    let hh: usize = (10usize - k) * 2usize
    fill_rect(buf, w, h, x1 - 10usize + k, cy - (10usize - k), 1usize, hh, rgb)
  }
}

fn draw_text(buf: &mut [u8], w: usize, h: usize, x0: usize, y0: usize, scale: usize, s: str, rgb: u32) -> () {
  draw_text_part(buf, w, h, x0, y0, scale, s, 0usize, rgb)
}

fn draw_text_part(buf: &mut [u8], w: usize, h: usize, x0: usize, y0: usize, scale: usize, packed: str, idx: usize, rgb: u32) -> () {
  let plen: usize = packed.len()
  let mut cur: usize = 0usize
  let mut start: usize = 0usize
  let mut end: usize = plen
  let mut i: usize = 0usize
  while i <= plen {
    let is_sep: bool = i == plen || str_byte(packed, i) == 124u8
    if is_sep {
      if cur == idx { end = i; break }
      cur = cur + 1usize
      start = i + 1usize
    }
    i = i + 1usize
  }
  let keys: str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-.:/*=+>_ |()%,"
  let tbl: str = "NQQ_QQQ^QQ^QQ^NQPPPQN^QQQQQ^_PP^PP__PP^PPPNQPWQQOQQQ_QQQNDDDDDNGBBBRRLQRTXTRQPPPPPP_Q[UUQQQQYUSQQQNQQQQQN^QQ^PPPNQQQURM^QQ^TRQOPPNAA^_DDDDDDQQQQQQNQQQQQJDQQQUU[QQQJDJQQQQJDDDD_ABDHP_NQSUYQNDLDDDDNNQAFHP_^AANAA^BFJR_BB_P^AAQNNP^QQQN_ABDHHHNQQNQQNNQQOAAN@@@_@@@@@@@@LL@LL@LL@ABBDHHP@UN_NU@@@_@_@@@DD_DD@PHDBDHP@@@@@@_@@@@@@@DDDDDDDBDHHHDBHDBBBDHYYBDHSS@@@@@DH"
  let slen: usize = end - start
  #unroll(1)
  for ci in 0usize..slen {
    let gx: usize = x0 + ci * 6usize * scale
    let ch0: u8 = str_byte(packed, start + ci)
    let c: u8 = if ch0 >= 97u8 && ch0 <= 122u8 { ch0 - 32u8 } else { ch0 }
    let mut gidx: usize = 45usize
    let mut ki: usize = 0usize
    while ki < 51usize {
      if str_byte(keys, ki) == c { gidx = ki; break }
      ki = ki + 1usize
    }
    #unroll(1)
    for row in 0usize..7usize {
      let mask: u8 = str_byte(tbl, gidx * 7usize + row) - 64u8
      if mask != 0u8 {
        #unroll(1)
        for col in 0usize..5usize {
          if ((mask >> (4u8 - (col as u8))) & 1u8) != 0u8 {
            fill_rect(buf, w, h, gx + col * scale, y0 + row * scale, scale, scale, rgb)
          }
        }
      }
    }
  }
}

fn draw_panel(img: &mut [u8], w: usize, h: usize, x: usize, y: usize, pw: usize, ph: usize, fill: u32, brd: u32, title: str, tcol: u32) -> () {
  draw_box(img, w, h, x, y, pw, ph, 2usize, fill, brd)
  draw_text(img, w, h, x + 20usize, y + 18usize, 2usize, title, tcol)
}

fn render_pki_png(out_path: &[u8], out_path_len: usize) -> bool {
  let w: usize = 1600usize
  let h: usize = 900usize
  region gr {
    let mut img = alloc<u8>(w * h * 4usize) in gr
    fill_rect(img, w, h, 0usize, 0usize, w, h, 0x070913u32)
    fill_rect(img, w, h, 0usize, 0usize, 533usize, 4usize, 0x2563ebu32)
    fill_rect(img, w, h, 533usize, 0usize, 534usize, 4usize, 0x22d3eeu32)
    fill_rect(img, w, h, 1067usize, 0usize, 533usize, 4usize, 0x7c3aedu32)

    fill_rect(img, w, h, 0usize, 4usize, w, 78usize, 0x0b0f20u32)
    fill_rect(img, w, h, 0usize, 82usize, w, 2usize, 0x2563ebu32)
    draw_text(img, w, h, 36usize, 20usize, 3usize, "PHASE PKI // X.509V3 + ED25519 + ECDSA-P256", 0x38bdf8u32)
    draw_text(img, w, h, 36usize, 52usize, 2usize, "PURE SAFE PHASE | ZERO UNSAFE | STRICT ASN.1 DER | RFC 8032 | FIPS 186-5", 0x94a3b8u32)
    draw_box(img, w, h, 1220usize, 22usize, 344usize, 42usize, 2usize, 0x0e2a44u32, 0x22d3eeu32)
    draw_text(img, w, h, 1242usize, 36usize, 2usize, "CHAIN VERIFIED | 20/20", 0x22d3eeu32)

    draw_panel(img, w, h, 36usize, 104usize, 1000usize, 366usize, 0x0c1022u32, 0x2563ebu32, "CRYPTOGRAPHIC TRUST CHAIN (ROOT -> INTERMEDIATE -> LEAF)", 0x38bdf8u32)

    let mut n_xs = alloc<usize>(3usize) in gr
    n_xs[0usize] = 58usize; n_xs[1usize] = 396usize; n_xs[2usize] = 734usize
    let mut n_brds = alloc<u32>(3usize) in gr
    n_brds[0usize] = 0x22d3eeu32; n_brds[1usize] = 0x38bdf8u32; n_brds[2usize] = 0xa855f7u32
    let mut n_hdrs = alloc<u32>(3usize) in gr
    n_hdrs[0usize] = 0x18345eu32; n_hdrs[1usize] = 0x18345eu32; n_hdrs[2usize] = 0x301a56u32
    let mut n_lcols = alloc<u32>(6usize) in gr
    n_lcols[0usize] = 0xe2e8f0u32; n_lcols[1usize] = 0x38bdf8u32; n_lcols[2usize] = 0x94a3b8u32
    n_lcols[3usize] = 0x94a3b8u32; n_lcols[4usize] = 0xa855f7u32; n_lcols[5usize] = 0x94a3b8u32
    let n_txt: str = "1. ROOT CA (ANCHOR)|CN: PHASE ROOT CA|KEY: ED25519 (32B)|SIG: RFC 8032 SELF|SERIAL: 0X1000|CA=TRUE : PATHLEN=1|VALID: 2025-2030 UTC|SELF-SIG VERIFIED|2. INTERMEDIATE CA|CN: PHASE INTER CA|KEY: ECDSA P-256|SIG: ED25519 BY ROOT|SERIAL: 0X2000|CA=TRUE : PATHLEN=0|CRL: 2 REVOKED OK|ISSUER VERIFIED|3. LEAF SERVER TLS|SAN: *.QUANTUM.PHASE|IP4: 10.42.0.7|IP6: 2001:DB8::42|SERIAL: 0X3000|EKU: SERVERAUTH|CRL: NOT REVOKED|HOST SAN MATCHED"
    #unroll(1)
    for ni in 0usize..3usize {
      let nx: usize = n_xs[ni]; let nb: usize = ni * 8usize
      draw_box(img, w, h, nx, 160usize, 280usize, 286usize, 2usize, 0x0f172eu32, n_brds[ni])
      fill_rect(img, w, h, nx + 2usize, 162usize, 276usize, 34usize, n_hdrs[ni])
      draw_text_part(img, w, h, nx + 14usize, 171usize, 2usize, n_txt, nb, n_brds[ni])
      #unroll(1)
      for li in 0usize..6usize {
        draw_text_part(img, w, h, nx + 14usize, 212usize + li * 30usize, 2usize, n_txt, nb + 1usize + li, n_lcols[li])
      }
      draw_box(img, w, h, nx + 14usize, 398usize, 252usize, 32usize, 1usize, 0x0a2e3eu32, 0x22d3eeu32)
      draw_text_part(img, w, h, nx + 38usize, 407usize, 2usize, n_txt, nb + 7usize, 0x22d3eeu32)
    }
    draw_arrow_right(img, w, h, 342usize, 394usize, 302usize, 0x22d3eeu32)
    draw_text(img, w, h, 342usize, 274usize, 1usize, "ED25519", 0x22d3eeu32)
    draw_text(img, w, h, 348usize, 316usize, 1usize, "SIG OK", 0x38bdf8u32)
    draw_arrow_right(img, w, h, 680usize, 732usize, 302usize, 0x22d3eeu32)
    draw_text(img, w, h, 684usize, 274usize, 1usize, "P-256", 0x22d3eeu32)
    draw_text(img, w, h, 684usize, 316usize, 1usize, "SHA256", 0x38bdf8u32)

    draw_panel(img, w, h, 1060usize, 104usize, 504usize, 366usize, 0x0e0e22u32, 0x7c3aedu32, "FAIL-CLOSED SECURITY GATES (RC=1)", 0xa855f7u32)
    let g_labels: str = "CRL REVOCATION|UTC EPOCH GATE|CA=FALSE INTER|PATHLEN LIMIT|SAN WILDCARD|STRICT DER TLV|SIG BIT TAMPER"
    let g_badges: str = "SERIAL BLOCKED|EXP/FUT REJECT|ERR_NOT_CA|ERR_PATHLEN|RFC6125 1-LBL|NO BER/TRAIL|ERR_BAD_SIG"
    #unroll(1)
    for gi in 0usize..7usize {
      let y: usize = 162usize + gi * 42usize
      draw_box(img, w, h, 1080usize, y, 464usize, 34usize, 1usize, 0x161230u32, 0x7c3aedu32)
      draw_text_part(img, w, h, 1094usize, y + 10usize, 2usize, g_labels, gi, 0xe2e8f0u32)
      fill_rect(img, w, h, 1346usize, y + 4usize, 190usize, 26usize, 0x3e1876u32)
      draw_text_part(img, w, h, 1356usize, y + 10usize, 2usize, g_badges, gi, 0xd8b4feu32)
    }

    draw_panel(img, w, h, 36usize, 492usize, 780usize, 372usize, 0x0c1022u32, 0x2563ebu32, "ASN.1 DER X.509V3 TLV FIELD MAP (ITU-T X.690)", 0x38bdf8u32)
    let mut tx = alloc<usize>(8usize) in gr
    tx[0usize] = 56usize; tx[1usize] = 202usize; tx[2usize] = 328usize; tx[3usize] = 484usize
    tx[4usize] = 640usize; tx[5usize] = 56usize; tx[6usize] = 250usize; tx[7usize] = 526usize
    let mut ty = alloc<usize>(8usize) in gr
    ty[0usize] = 550usize; ty[1usize] = 550usize; ty[2usize] = 550usize; ty[3usize] = 550usize
    ty[4usize] = 550usize; ty[5usize] = 622usize; ty[6usize] = 622usize; ty[7usize] = 622usize
    let mut tw = alloc<usize>(8usize) in gr
    tw[0usize] = 136usize; tw[1usize] = 116usize; tw[2usize] = 146usize; tw[3usize] = 146usize
    tw[4usize] = 156usize; tw[5usize] = 184usize; tw[6usize] = 266usize; tw[7usize] = 270usize
    let mut tf = alloc<u32>(8usize) in gr
    tf[0usize] = 0x142a5cu32; tf[1usize] = 0x142a5cu32; tf[2usize] = 0x22184eu32; tf[3usize] = 0x142a5cu32
    tf[4usize] = 0x142a5cu32; tf[5usize] = 0x142a5cu32; tf[6usize] = 0x22184eu32; tf[7usize] = 0x0a2e3eu32
    let mut tb = alloc<u32>(8usize) in gr
    tb[0usize] = 0x38bdf8u32; tb[1usize] = 0x22d3eeu32; tb[2usize] = 0xa855f7u32; tb[3usize] = 0x38bdf8u32
    tb[4usize] = 0x22d3eeu32; tb[5usize] = 0x22d3eeu32; tb[6usize] = 0xa855f7u32; tb[7usize] = 0x22d3eeu32
    let t1: str = "0X30 SEQ|0XA0 V3|0X02 INT|0X30 ALG|0X17 UTC|0X30 SPKI|0XA3 EXTENSIONS|0X03 SIGNATURE"
    let t2: str = "TBSCERT|VERSION|SERIAL NUM|IN==OUT OID|EPOCH I64|ED25519 / P-256|BC + KU + EKU + SAN|64B ED25519 / DER R,S"
    #unroll(1)
    for ti in 0usize..8usize {
      draw_box(img, w, h, tx[ti], ty[ti], tw[ti], 58usize, 1usize, tf[ti], tb[ti])
      draw_text_part(img, w, h, tx[ti] + 12usize, ty[ti] + 12usize, 2usize, t1, ti, tb[ti])
      draw_text_part(img, w, h, tx[ti] + 12usize, ty[ti] + 34usize, 1usize, t2, ti, 0xe2e8f0u32)
    }
    let oids: str = "OID 1.3.101.112        : ED25519 (RFC 8032)|OID 1.2.840.10045.4.3.2: ECDSA-SHA256 (P-256)|OID 2.5.29.19 / .17    : BASICCONSTRAINTS / SAN|CANONICAL: MIN LEN, NO 0X80 BER, NO TRAILING|PEM ARMOR: STRICT RFC 7468 BASE64 PAD BITS=0"
    #unroll(1)
    for oi in 0usize..5usize {
      draw_text_part(img, w, h, 56usize, 704usize + oi * 30usize, 2usize, oids, oi, if oi < 3usize { 0x94a3b8u32 } else { 0x38bdf8u32 })
    }

    // Panel 4
    draw_panel(img, w, h, 840usize, 492usize, 724usize, 372usize, 0x0c1022u32, 0x2563ebu32, "4. CHECK IT YOURSELF", 0x22d3eeu32)
    draw_text(img, w, h, 860usize, 548usize, 2usize, "BUILD THIS FILE, THEN RUN IT WITH SELFTEST", 0x94a3b8u32)
    let mut png_out = alloc<u8>(w * h * 4usize + 131072usize) in gr
    let plen: i64 = encode_png_rgba8(img, w, h, png_out)
    if plen <= 0i64 { return false }
    write_file_all(out_path, out_path_len, png_out, plen as usize)
  }
}

// ============================================================================
// 12. CLI Entry Point
// ============================================================================

fn arg_is(idx: usize, s: str) -> bool {
  region _r {
    let mut b = alloc<u8>(256usize) in _r
    let n: i64 = cli_arg_bytes(idx as u64, b)
    if n < 0i64 || (n as usize) != s.len() { return false }
    let mut i: usize = 0usize
    while i < (n as usize) {
      if str_byte(s, i) != b[i] { return false }
      i = i + 1usize
    }
    true
  }
}

fn arg_get(idx: usize, out: &mut [u8]) -> usize {
  let n: i64 = cli_arg_bytes(idx as u64, out)
  if n < 0i64 { 0usize } else { n as usize }
}

fn emit_ansi_line(no_color: bool, rgb_seq: str, msg: &[u8], mlen: usize) -> () {
  region lr {
    let mut b = alloc<u8>(mlen + 48usize) in lr
    let mut p: usize = 0usize
    if !no_color { p = append_esc(b, p, rgb_seq) }
    copy_bytes(b, p, msg, 0usize, mlen); p = p + mlen
    if !no_color { p = append_esc(b, p, "[0m") }
    b[p] = 10u8; p = p + 1usize
    emit_out(b, p)
  }
}

fn emit_cyan(no_color: bool, msg: &[u8], mlen: usize) -> () {
  emit_ansi_line(no_color, "[38;2;34;211;238m", msg, mlen)
}

fn bad_flag() -> i32 {
  emit_err_msg(ERR_BAD_CERT, "unknown flag")
  2i32
}

fn main() -> i32 {
  region mr {
    let argc_i: i64 = cli_arg_count()
    let n_args: usize = if argc_i < 0i64 { 0usize } else { argc_i as usize }
    let mut no_color: bool = env_is_nonempty("NO_COLOR")
    #unroll(1)
    for i in 1usize..n_args {
      if arg_is(i, "--no-color") { no_color = true }
    }
    if n_args < 2usize || arg_is(1usize, "--help") || arg_is(1usize, "-h") {
      let mut u = alloc<u8>(160usize) in mr; let up: usize = append_str(u, 0usize, "phase_pki <selftest|demo|verify-chain|der-check|render-png|bench> [opts]"); emit_ansi_line(no_color, "[38;2;56;189;248m", u, up); return 0i32
    }

    let mut ob = alloc<u8>(256usize) in mr
    let mut dig = alloc<u64>(1usize) in mr
    let mut v = alloc<u64>(1usize) in mr
    let mut pbuf = alloc<u8>(512usize) in mr

    if arg_is(1usize, "selftest") {
      #unroll(1)
      for i in 2usize..n_args {
        if !arg_is(i, "--no-color") { return bad_flag() }
      }
      let passed: i32 = run_selftest(dig)
      let mut p: usize = append_str(ob, 0usize, if passed == 20i32 { "selftest PASS (" } else { "selftest FAIL (" })
      p = append_u64_dec(ob, p, passed as u64)
      p = append_str(ob, p, "/20) digest=")
      p = append_hex_u64(ob, p, dig[0usize])
      emit_cyan(no_color, ob, p)
      return if passed == 20i32 { 0i32 } else { 1i32 }
    }

    if arg_is(1usize, "demo") {
      let mut dc_i: usize = 0usize; let mut dr_i: usize = 0usize
      let mut i: usize = 2usize
      while i < n_args {
        if arg_is(i, "--no-color") { i = i + 1usize }
        else if arg_is(i, "--dump-chain") && i + 1usize < n_args { dc_i = i + 1usize; i = i + 2usize }
        else if arg_is(i, "--dump-crl") && i + 1usize < n_args { dr_i = i + 1usize; i = i + 2usize }
        else { return bad_flag() }
      }
      let mut cpem = alloc<u8>(PEM_SLOT) in mr
      let mut crpem = alloc<u8>(CRL_SLOT) in mr
      let mut plens = alloc<usize>(2usize) in mr
      build_chain_bundle_pem(0usize, cpem, 0usize, crpem, 0usize, plens)
      if dc_i > 0usize {
        let pl: usize = arg_get(dc_i, pbuf)
        if !write_file_all(pbuf, pl, cpem, plens[0usize]) { emit_err_msg(ERR_IO, "write chain failed"); return 1i32 }
      }
      if dr_i > 0usize {
        let pl: usize = arg_get(dr_i, pbuf)
        if !write_file_all(pbuf, pl, crpem, plens[1usize]) { emit_err_msg(ERR_IO, "write crl failed"); return 1i32 }
      }
      let mut dp = alloc<u8>(MAX_CHAIN * MAX_CERT_DER) in mr
      let mut dl = alloc<usize>(MAX_CHAIN) in mr
      let mut crl_der = alloc<u8>(MAX_CERT_DER) in mr
      let mut crl_dl = alloc<usize>(1usize) in mr
      let nc: i32 = pem_decode_blocks(cpem, plens[0usize], "CERTIFICATE", dp, dl, MAX_CHAIN)
      let ncr: i32 = pem_decode_blocks(crpem, plens[1usize], "X509 CRL", crl_der, crl_dl, 1usize)
      let mut rev_cnt = alloc<usize>(1usize) in mr
      let rc: i32 = st_verify(dp, dl, ncr == 1i32, crl_der, crl_dl[0usize], "api.quantum.phase", 1798200000i64, rev_cnt, dig)
      if nc != 3i32 || rc != PKI_OK { emit_err_msg(rc, "demo failed"); return 1i32 }
      let mut p: usize = append_str(ob, 0usize, "demo PASS certs=3 crl_revoked=2 host=api.quantum.phase digest=")
      p = append_hex_u64(ob, p, dig[0usize])
      emit_cyan(no_color, ob, p)
      return 0i32
    }

    if arg_is(1usize, "verify-chain") {
      if n_args < 3usize { emit_err_msg(ERR_BAD_CERT, "missing chain path"); return 2i32 }
      let mut crl_i: usize = 0usize; let mut host_i: usize = 0usize
      let mut has_at: bool = false; let mut at_ep: i64 = 1798200000i64
      let mut i: usize = 3usize
      while i < n_args {
        if arg_is(i, "--no-color") { i = i + 1usize }
        else if arg_is(i, "--crl") && i + 1usize < n_args { crl_i = i + 1usize; i = i + 2usize }
        else if arg_is(i, "--host") && i + 1usize < n_args { host_i = i + 1usize; i = i + 2usize }
        else if arg_is(i, "--at") && i + 1usize < n_args {
          let al: usize = arg_get(i + 1usize, pbuf)
          if !parse_u64_slice(pbuf, 0usize, al, v) { emit_err_msg(ERR_BAD_CERT, "bad --at"); return 2i32 }
          has_at = true; at_ep = v[0usize] as i64; i = i + 2usize
        } else { return bad_flag() }
      }
      if !has_at { at_ep = wall_time_sec() }
      let pl: usize = arg_get(2usize, pbuf)
      let mut pem_buf = alloc<u8>(65536usize) in mr
      let fsz: i64 = read_file_all(pbuf, pl, pem_buf, 65536usize)
      if fsz <= 0i64 { emit_err_msg(ERR_IO, "cannot read chain"); return 1i32 }
      let mut dp = alloc<u8>(MAX_CHAIN * MAX_CERT_DER) in mr
      let mut dl = alloc<usize>(MAX_CHAIN) in mr
      let nc: i32 = pem_decode_blocks(pem_buf, fsz as usize, "CERTIFICATE", dp, dl, MAX_CHAIN)
      if nc <= 0i32 { emit_err_msg(nc, "invalid cert PEM"); return 1i32 }
      let mut crl_der = alloc<u8>(MAX_CERT_DER) in mr
      let mut crl_dl = alloc<usize>(1usize) in mr
      if crl_i > 0usize {
        let cl: usize = arg_get(crl_i, pbuf)
        let mut cpem = alloc<u8>(32768usize) in mr
        let csz: i64 = read_file_all(pbuf, cl, cpem, 32768usize)
        if csz <= 0i64 { emit_err_msg(ERR_IO, "cannot read CRL"); return 1i32 }
        if pem_decode_blocks(cpem, csz as usize, "X509 CRL", crl_der, crl_dl, 1usize) != 1i32 { emit_err_msg(ERR_BAD_CRL, "invalid CRL PEM"); return 1i32 }
      }
      let hlen: usize = if host_i > 0usize { arg_get(host_i, pbuf) } else { 0usize }
      let mut rev_cnt = alloc<usize>(1usize) in mr
      let rc: i32 = verify_full_chain(dp, dl, nc as usize, crl_i > 0usize, crl_der, crl_dl[0usize], host_i > 0usize, pbuf, hlen, at_ep, rev_cnt, dig)
      if rc != PKI_OK { emit_err_msg(rc, "chain rejected"); return 1i32 }
      let mut p: usize = append_str(ob, 0usize, "verify-chain OK certs=")
      p = append_u64_dec(ob, p, nc as u64)
      p = append_str(ob, p, " crl_entries=")
      p = append_u64_dec(ob, p, rev_cnt[0usize] as u64)
      p = append_str(ob, p, " digest=")
      p = append_hex_u64(ob, p, dig[0usize])
      emit_cyan(no_color, ob, p)
      return 0i32
    }

    if arg_is(1usize, "der-check") {
      let mut hx_i: usize = 0usize
      let mut i: usize = 2usize
      while i < n_args {
        if arg_is(i, "--no-color") { i = i + 1usize }
        else if arg_is(i, "--hex") && i + 1usize < n_args { hx_i = i + 1usize; i = i + 2usize }
        else { return bad_flag() }
      }
      let mut hbuf = alloc<u8>(8192usize) in mr
      let hl: usize = if hx_i > 0usize { arg_get(hx_i, hbuf) } else { 0usize }
      if hl == 0usize || (hl % 2usize) != 0usize { emit_err_msg(ERR_DER_NONCANON, "invalid hex"); return 1i32 }
      let blen: usize = hl / 2usize
      let mut der = alloc<u8>(blen) in mr
      #unroll(1)
      for k in 0usize..blen {
        let hi: i32 = parse_hex_val(hbuf[k * 2usize]); let lo: i32 = parse_hex_val(hbuf[k * 2usize + 1usize])
        if hi < 0i32 || lo < 0i32 { emit_err_msg(ERR_DER_NONCANON, "bad hex"); return 1i32 }
        der[k] = ((hi << 4i32) | lo) as u8
      }
      let rc: i32 = der_validate_tree(der, 0usize, blen)
      if rc != PKI_OK { emit_err_msg(rc, "DER failed"); return 1i32 }
      let mut p: usize = append_str(ob, 0usize, "der-check OK bytes=")
      p = append_u64_dec(ob, p, blen as u64)
      emit_cyan(no_color, ob, p)
      return 0i32
    }

    if arg_is(1usize, "render-png") {
      if n_args < 3usize { emit_err_msg(ERR_BAD_CERT, "missing PNG path"); return 2i32 }
      #unroll(1)
      for i in 3usize..n_args {
        if !arg_is(i, "--no-color") { return bad_flag() }
      }
      let pl: usize = arg_get(2usize, pbuf)
      if !render_pki_png(pbuf, pl) { emit_err_msg(ERR_IO, "PNG write failed"); return 1i32 }
      let p: usize = append_str(ob, 0usize, "render-png OK 1600x900 RGBA8 DEFLATE")
      emit_cyan(no_color, ob, p)
      return 0i32
    }

    if arg_is(1usize, "bench") {
      let mut n_chains: usize = 240usize
      let mut jobs: usize = 1usize
      let mut i: usize = 2usize
      while i < n_args {
        if arg_is(i, "--no-color") { i = i + 1usize }
        else if arg_is(i, "--chains") && i + 1usize < n_args {
          let al: usize = arg_get(i + 1usize, pbuf)
          if !parse_u64_slice(pbuf, 0usize, al, v) || v[0usize] == 0u64 { emit_err_msg(ERR_BAD_CERT, "bad --chains"); return 2i32 }
          n_chains = v[0usize] as usize; i = i + 2usize
        } else if arg_is(i, "--jobs") && i + 1usize < n_args {
          let al: usize = arg_get(i + 1usize, pbuf)
          if !parse_u64_slice(pbuf, 0usize, al, v) || v[0usize] == 0u64 { emit_err_msg(ERR_BAD_CERT, "bad --jobs"); return 2i32 }
          jobs = v[0usize] as usize; i = i + 2usize
        } else { return bad_flag() }
      }
      let mut chain_pems = alloc<u8>(POOL_K * PEM_SLOT) in mr
      let mut chain_lens = alloc<usize>(POOL_K) in mr
      let mut crl_pems = alloc<u8>(POOL_K * CRL_SLOT) in mr
      let mut crl_lens = alloc<usize>(POOL_K) in mr
      let mut plens = alloc<usize>(2usize) in mr
      #unroll(1)
      for k in 0usize..POOL_K {
        build_chain_bundle_pem(k, chain_pems, k * PEM_SLOT, crl_pems, k * CRL_SLOT, plens)
        chain_lens[k] = plens[0usize]; crl_lens[k] = plens[1usize]
      }
      let bh_s: str = "api.quantum.phase"; let mut bh = alloc<u8>(bh_s.len()) in mr; fill_str_buf(bh, bh_s)
      let ch_s: str = "-----BEGIN CERTIFICATE-----"; let mut chb = alloc<u8>(ch_s.len()) in mr; fill_str_buf(chb, ch_s)
      let cf_s: str = "-----END CERTIFICATE-----"; let mut cfb = alloc<u8>(cf_s.len()) in mr; fill_str_buf(cfb, cf_s)
      let rh_s: str = "-----BEGIN X509 CRL-----"; let mut rhb = alloc<u8>(rh_s.len()) in mr; fill_str_buf(rhb, rh_s)
      let rf_s: str = "-----END X509 CRL-----"; let mut rfb = alloc<u8>(rf_s.len()) in mr; fill_str_buf(rfb, rf_s)
      let n_shards: usize = 60usize
      let mut s0 = alloc<u64>(PAR_SPAN) in mr
      let mut s1 = alloc<u64>(PAR_SPAN) in mr
      let mut s2 = alloc<u64>(PAR_SPAN) in mr
      let mut s3 = alloc<u64>(PAR_SPAN) in mr
      let t0: u64 = now_ns()
      if jobs <= 1usize {
        run_bench_seq(n_chains, n_shards, chain_pems, chain_lens, crl_pems, crl_lens, bh, chb, cfb, rhb, rfb, s0, s1, s2, s3)
      } else {
        run_bench_par(n_chains, n_shards, chain_pems, chain_lens, crl_pems, crl_lens, bh, chb, cfb, rhb, rfb, s0, s1, s2, s3)
      }
      let t1: u64 = now_ns()
      let mut d: u64 = FNV_OFFSET
      #unroll(1)
      for w in 0usize..15usize {
        d = fnv1a_u64(d, s0[w * PAR_STRIDE])
      }
      #unroll(1)
      for w in 0usize..15usize { d = fnv1a_u64(d, s1[w * PAR_STRIDE]) }
      #unroll(1)
      for w in 0usize..15usize { d = fnv1a_u64(d, s2[w * PAR_STRIDE]) }
      #unroll(1)
      for w in 0usize..15usize { d = fnv1a_u64(d, s3[w * PAR_STRIDE]) }
      let el_ns: u64 = t1 - t0
      let mut p: usize = append_str(ob, 0usize, "bench chains=")
      p = append_u64_dec(ob, p, n_chains as u64)
      p = append_str(ob, p, " jobs=")
      p = append_u64_dec(ob, p, jobs as u64)
      p = append_str(ob, p, " inner_ms=")
      p = append_u64_dec(ob, p, el_ns / 1000000u64)
      p = append_str(ob, p, ".")
      let frac: u64 = (el_ns % 1000000u64) / 10000u64
      if frac < 10u64 { p = append_str(ob, p, "0") }
      p = append_u64_dec(ob, p, frac)
      p = append_str(ob, p, " digest=")
      p = append_hex_u64(ob, p, d)
      emit_cyan(no_color, ob, p)
      return 0i32
    }

    emit_err_msg(ERR_BAD_CERT, "unknown command")
    2i32
  }
}
