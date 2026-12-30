// phase_ecdsa_secp.ph - Pure-Phase Zero-Unsafe BIP-340 Schnorr & secp256k1 ECDSA Engine
//
// Zero external crypto/image/compression libraries, 100% safe Phase, pure ASCII.
// Implements:
//   - Real secp256k1 prime field F_p (p = 2^256 - 2^32 - 977) in 10x26-bit limbs (zero u128)
//   - Scalar order F_n (8x32-bit limbs), addition-chain Fermat inverse & sqrt mod p
//   - Jacobian point doubling (a=0), mixed/Jacobian addition, 4-bit windowed Shamir's trick
//   - FIPS 180-4 SHA-256, HMAC-SHA256, BIP-340 tagged hashes (aux, nonce, challenge)
//   - Official BIP-340 Schnorr x-only sign & verify + secp256k1 ECDSA RFC 6979 low-S + SEC1 codec
//   - Parallel batch signature verification via par for (15c) with deterministic digest
//   - Pure-Phase 1600x900 RGBA8 DEFLATE Phase Quantum Curve & Batch-Verify PNG renderer
//   - fail-closed exit codes (rc=1 crypto/IO/range, rc=2 CLI) & NO_COLOR hygiene

use std::env::{env_is_nonempty}
use std::fs::{open_ro, creat_file, read_fd_range, write_fd_range, close_fd}

const MASK29: u64 = 536870911u64     // 0x1fffffff
const MASK24: u64 = 16777215u64      // 0xffffff
const MASK32: u64 = 4294967295u64    // 0xffffffff

const P0: u64 = 536869935u64         // 0x1ffffc2f
const P1: u64 = 536870903u64         // 0x1ffffff7

// ============================================================================
// Section 1: Low-Level I/O, NO_COLOR ANSI, Formatting & Hex Parsing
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
    stderr_flush()
  }
}

fn stdout_esc(color: bool, seq: str) -> () {
  if color { stdout_str(seq) }
}

fn stdout_u64(v_in: u64) -> () {
  region r {
    let mut buf = alloc<u8>(32usize) in r
    let mut v: u64 = v_in
    if v == 0u64 {
      buf[0usize] = 48u8
      let _w: i64 = write_stdout_bytes(&buf[0usize..1usize])
      return
    }
    let mut n: usize = 0usize
    while v > 0u64 && n < 24usize {
      buf[n] = (48u64 + (v % 10u64)) as u8
      v = v / 10u64
      n = n + 1usize
    }
    let mut out = alloc<u8>(32usize) in r
    for i in 0usize..n { out[i] = buf[n - 1usize - i] }
    let _w: i64 = write_stdout_bytes(&out[0usize..n])
  }
}

fn stdout_fixed2(v100: u64) -> () {
  stdout_u64(v100 / 100u64)
  stdout_str(".")
  let f: u64 = v100 % 100u64
  if f < 10u64 { stdout_str("0") }
  stdout_u64(f)
}

fn hex_nibble(v: u8) -> u8 {
  if v < 10u8 { 48u8 + v } else { 87u8 + v }
}

fn hex_val(c: u8) -> i32 {
  if c >= 48u8 && c <= 57u8 { return (c - 48u8) as i32 }
  if c >= 97u8 && c <= 102u8 { return (10u8 + (c - 97u8)) as i32 }
  if c >= 65u8 && c <= 70u8 { return (10u8 + (c - 65u8)) as i32 }
  -1i32
}

fn stdout_hex64(v: u64) -> () {
  region r {
    let mut buf = alloc<u8>(16usize) in r
    for i in 0usize..16usize {
      let sh: u64 = ((15usize - i) * 4usize) as u64
      buf[i] = hex_nibble(((v >> sh) & 15u64) as u8)
    }
    let _w: i64 = write_stdout_bytes(&buf[0usize..16usize])
  }
}

fn stdout_hex_bytes(b: &[u8], off: usize, n: usize) -> () {
  if off + n > b.len() || n == 0usize { return }
  region r {
    let mut buf = alloc<u8>(n * 2usize) in r
    for i in 0usize..n {
      let x: u8 = b[off + i]
      buf[i * 2usize] = hex_nibble((x >> 4u8) & 15u8)
      buf[i * 2usize + 1usize] = hex_nibble(x & 15u8)
    }
    let _w: i64 = write_stdout_bytes(&buf[0usize..(n * 2usize)])
  }
}

fn parse_hex_buf(src: &[u8], slen: usize, out: &mut [u8], max_bytes: usize) -> i64 {
  if (slen & 1usize) != 0usize || slen > max_bytes * 2usize || slen > src.len() { return -1i64 }
  let n: usize = slen >> 1usize
  if n > out.len() { return -1i64 }
  for i in 0usize..n {
    let hi: i32 = hex_val(src[i * 2usize])
    let lo: i32 = hex_val(src[i * 2usize + 1usize])
    if hi < 0i32 || lo < 0i32 { return -1i64 }
    out[i] = ((hi << 4i32) | lo) as u8
  }
  n as i64
}

fn parse_hex_str(s: str, out: &mut [u8], expected: usize) -> bool {
  if s.len() != expected * 2usize || expected > out.len() { return false }
  for i in 0usize..expected {
    let hi: i32 = hex_val(str_byte(s, i * 2usize))
    let lo: i32 = hex_val(str_byte(s, i * 2usize + 1usize))
    if hi < 0i32 || lo < 0i32 { return false }
    out[i] = ((hi << 4i32) | lo) as u8
  }
  true
}

fn has_nul_byte(b: &[u8], n: usize) -> bool {
  for i in 0usize..n {
    if b[i] == 0u8 { return true }
  }
  false
}

fn arg_eq(b: &[u8], n: usize, s: str) -> bool {
  if n != s.len() { return false }
  for i in 0usize..n {
    if b[i] != str_byte(s, i) { return false }
  }
  true
}

fn parse_u64_buf(b: &[u8], n: usize) -> i64 {
  if n == 0usize || n > 12usize { return -1i64 }
  let mut v: u64 = 0u64
  for i in 0usize..n {
    let c: u8 = b[i]
    if c < 48u8 || c > 57u8 { return -1i64 }
    v = v * 10u64 + ((c - 48u8) as u64)
    if v > 1000000000u64 { return -1i64 }
  }
  v as i64
}

fn fnv1a_bytes(data: &[u8], off: usize, len: usize, h_in: u64) -> u64 {
  let mut h: u64 = h_in
  for i in 0usize..len {
    h = wrapping_mul(h ^ (data[off + i] as u64), 1099511628211u64)
  }
  h
}

fn fnv1a_mix_u64(h_in: u64, v: u64) -> u64 {
  let mut h: u64 = h_in
  for i in 0usize..8usize {
    let b: u64 = (v >> ((i * 8usize) as u64)) & 255u64
    h = wrapping_mul(h ^ b, 1099511628211u64)
  }
  h
}

fn copy_bytes(dst: &mut [u8], doff: usize, src: &[u8], soff: usize, n: usize) -> () {
  for i in 0usize..n { dst[doff + i] = src[soff + i] }
}

fn bytes_eq(a: &[u8], aoff: usize, b: &[u8], boff: usize, n: usize) -> bool {
  for i in 0usize..n {
    if a[aoff + i] != b[boff + i] { return false }
  }
  true
}

fn read_exact_file(path: &[u8], plen: usize, out: &mut [u8], expected: usize) -> bool {
  if plen == 0usize || plen > 1023usize || plen > path.len() || expected > out.len() { stderr_str("phase_ecdsa_secp: invalid input path\n"); return false }
  region fr {
    let fd: i32 = open_ro(&path[0usize..plen])
    if fd < 0i32 { return false }
    let mut buf = alloc<u8>(expected + 1usize) in fr
    let mut got: usize = 0usize
    while got <= expected {
      let r: i64 = read_fd_range(fd, &mut buf[got..(expected + 1usize)], (expected + 1usize) - got)
      if r < 0i64 { let _c: i32 = close_fd(fd); return false }
      if r == 0i64 { break }
      got = got + (r as usize)
    }
    let _c: i32 = close_fd(fd)
    if got != expected { return false }
    for i in 0usize..expected { out[i] = buf[i] }
    true
  }
}

fn write_all_file(path: &[u8], plen: usize, data: &[u8], len: usize) -> bool {
  if plen == 0usize || plen > 1023usize || plen > path.len() || len > data.len() { stderr_str("phase_ecdsa_secp: invalid output path\n"); return false }
  let fd: i32 = creat_file(&path[0usize..plen], 420i32)
  if fd < 0i32 { return false }
  let mut off: usize = 0usize
  while off < len {
    let w: i64 = write_fd_range(fd, &data[off..len], len - off)
    if w <= 0i64 { let _c: i32 = close_fd(fd); return false }
    off = off + (w as usize)
  }
  let _c: i32 = close_fd(fd)
  true
}

// ============================================================================
// Section 2: FIPS 180-4 SHA-256, HMAC-SHA256 & BIP-340 Tagged Hash
// ============================================================================

fn read_u32_be(src: &[u8], off: usize) -> u32 {
  ((src[off] as u32) << 24u32) |
  ((src[off + 1usize] as u32) << 16u32) |
  ((src[off + 2usize] as u32) << 8u32) |
  (src[off + 3usize] as u32)
}

fn write_u32_be(dst: &mut [u8], off: usize, v: u32) -> () {
  dst[off] = ((v >> 24u32) & 255u32) as u8
  dst[off + 1usize] = ((v >> 16u32) & 255u32) as u8
  dst[off + 2usize] = ((v >> 8u32) & 255u32) as u8
  dst[off + 3usize] = (v & 255u32) as u8
}

fn rotr32(x: u32, n: u32) -> u32 {
  (x >> n) | (x << (32u32 - n))
}

fn sha256c(
  mid_b: &[u8], mid_off: usize, mode: i32,
  data: &[u8], len: usize, out: &mut [u8], out_off: usize
) -> ()
  requires out.len() >= out_off + 32usize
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
  region sr {
    let mut st = alloc<u32>(8usize) in sr
    if mode == 1i32 && mid_b.len() >= mid_off + 32usize {
      for i in 0usize..8usize { st[i] = read_u32_be(mid_b, mid_off + i * 4usize) }
    } else {
      st[0usize] = 0x6a09e667u32; st[1usize] = 0xbb67ae85u32
      st[2usize] = 0x3c6ef372u32; st[3usize] = 0xa54ff53au32
      st[4usize] = 0x510e527fu32; st[5usize] = 0x9b05688cu32
      st[6usize] = 0x1f83d9abu32; st[7usize] = 0x5be0cd19u32
    }
    let mut w = alloc<u32>(64usize) in sr
    let mut blk = alloc<u8>(64usize) in sr
    let prefix_bytes: usize = if mode == 1i32 { 64usize } else { 0usize }
    let total_blocks: usize = if mode == 2i32 { 1usize } else { (len + 9usize + 63usize) / 64usize }
    let bit_len: u64 = ((prefix_bytes + len) as u64) * 8u64
    for bi in 0usize..total_blocks {
      let start: usize = bi * 64usize
      if start + 64usize <= len {
        for i in 0usize..16usize { w[i] = read_u32_be(data, start + i * 4usize) }
      } else {
        for j in 0usize..64usize {
          let idx: usize = start + j
          if idx < len { blk[j] = data[idx] }
          else if idx == len { blk[j] = 0x80u8 }
          else { blk[j] = 0u8 }
        }
        if bi + 1usize == total_blocks {
          for j in 0usize..8usize {
            let sh: u64 = ((7usize - j) * 8usize) as u64
            blk[56usize + j] = ((bit_len >> sh) & 255u64) as u8
          }
        }
        for i in 0usize..16usize { w[i] = read_u32_be(blk, i * 4usize) }
      }
      for i in 16usize..64usize {
        let x0: u32 = w[i - 15usize]
        let s0: u32 = rotr32(x0, 7u32) ^ rotr32(x0, 18u32) ^ (x0 >> 3u32)
        let x1: u32 = w[i - 2usize]
        let s1: u32 = rotr32(x1, 17u32) ^ rotr32(x1, 19u32) ^ (x1 >> 10u32)
        w[i] = wrapping_add(wrapping_add(wrapping_add(w[i - 16usize], s0), w[i - 7usize]), s1)
      }
      let mut a: u32 = st[0usize]; let mut b: u32 = st[1usize]
      let mut c: u32 = st[2usize]; let mut d: u32 = st[3usize]
      let mut e: u32 = st[4usize]; let mut f: u32 = st[5usize]
      let mut g: u32 = st[6usize]; let mut h: u32 = st[7usize]
      for i in 0usize..64usize {
        let s1: u32 = rotr32(e, 6u32) ^ rotr32(e, 11u32) ^ rotr32(e, 25u32)
        let ch: u32 = (e & f) ^ ((e ^ 0xffffffffu32) & g)
        let t1: u32 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(h, s1), ch), k[i]), w[i])
        let s0: u32 = rotr32(a, 2u32) ^ rotr32(a, 13u32) ^ rotr32(a, 22u32)
        let maj: u32 = (a & b) ^ (a & c) ^ (b & c)
        let t2: u32 = wrapping_add(s0, maj)
        h = g; g = f; f = e; e = wrapping_add(d, t1)
        d = c; c = b; b = a; a = wrapping_add(t1, t2)
      }
      st[0usize] = wrapping_add(st[0usize], a); st[1usize] = wrapping_add(st[1usize], b)
      st[2usize] = wrapping_add(st[2usize], c); st[3usize] = wrapping_add(st[3usize], d)
      st[4usize] = wrapping_add(st[4usize], e); st[5usize] = wrapping_add(st[5usize], f)
      st[6usize] = wrapping_add(st[6usize], g); st[7usize] = wrapping_add(st[7usize], h)
    }
    for i in 0usize..8usize { write_u32_be(out, out_off + i * 4usize, st[i]) }
  }
}

fn sha256(data: &[u8], len: usize, out: &mut [u8], out_off: usize) -> ()
  requires out.len() >= out_off + 32usize
{
  sha256c(data, 0usize, 0i32, data, len, out, out_off)
}

fn hmac_sha256_key32(key: &[u8], data: &[u8], dlen: usize, out: &mut [u8]) -> () {
  region hr {
    let mut inner = alloc<u8>(64usize + dlen) in hr
    let mut outer = alloc<u8>(96usize) in hr
    for i in 0usize..32usize {
      inner[i] = key[i] ^ 0x36u8
      outer[i] = key[i] ^ 0x5cu8
    }
    for i in 32usize..64usize {
      inner[i] = 0x36u8
      outer[i] = 0x5cu8
    }
    for i in 0usize..dlen { inner[64usize + i] = data[i] }
    sha256(inner, 64usize + dlen, outer, 64usize)
    if out.len() >= 0usize + 32usize {
      sha256(outer, 96usize, out, 0usize)
    }
  }
}

fn init_tag_prefix(tag: str, out64: &mut [u8], off: usize) -> ()
  requires out64.len() >= off + 32usize
{
  region tr {
    let n: usize = tag.len()
    let mut b = alloc<u8>(n) in tr
    for i in 0usize..n { b[i] = str_byte(tag, i) }
    let mut h = alloc<u8>(64usize) in tr
    sha256(b, n, h, 0usize)
    for i in 0usize..32usize { h[32usize + i] = h[i] }
    sha256c(b, 0usize, 2i32, h, 64usize, out64, off)
  }
}

fn tagged_hash(prefixes: &[u8], p_off: usize, msg: &[u8], mlen: usize, out32: &mut [u8]) -> ()
  requires prefixes.len() >= p_off + 32usize && out32.len() >= 32usize
{
  sha256c(prefixes, p_off, 1i32, msg, mlen, out32, 0usize)
}

// ============================================================================
// Section 3: secp256k1 Prime Field F_p (9x29-bit limbs, zero u128, 81 muls / 45 sqrs)
// ============================================================================

fn fe_set_u64(a: &mut [u64], off: usize, v: u64) -> ()
  requires off + 9usize <= a.len()
{
  let o1: usize = off + 1usize
  let o2: usize = off + 2usize
  if off < a.len() && o1 < a.len() && o2 < a.len() {
    a[off] = v & MASK29
    a[o1] = (v >> 29u64) & MASK29
    a[o2] = v >> 58u64
  }
  for i in 3usize..9usize {
    let oi: usize = off + i
    if oi < a.len() { a[oi] = 0u64 }
  }
}

fn fe_copy(dst: &mut [u64], doff: usize, src: &[u64], soff: usize) -> ()
  requires doff + 9usize <= dst.len() && soff + 9usize <= src.len()
{
  for i in 0usize..9usize { dst[doff + i] = src[soff + i] }
}

fn fe_is_zero(a: &[u64], off: usize) -> bool
  requires off + 9usize <= a.len()
{
  let o1: usize = off + 1usize
  let o8: usize = off + 8usize
  if off < a.len() && o1 < a.len() && o8 < a.len() {
    let a0: u64 = a[off]
    let mut o: u64 = a0
    for i in 1usize..9usize {
      let oi: usize = off + i
      if oi < a.len() { o = o | a[oi] }
    }
    if o == 0u64 { return true }
    if a0 != P0 || a[o1] != P1 || a[o8] != MASK24 { return false }
    for i in 2usize..8usize {
      let oi: usize = off + i
      if oi < a.len() && a[oi] != MASK29 { return false }
    }
    return true
  }
  false
}

fn fe_eq(a: &[u64], aoff: usize, b: &[u64], boff: usize) -> bool
  requires aoff + 9usize <= a.len() && boff + 9usize <= b.len()
{
  let mut same: bool = true
  for i in 0usize..9usize {
    if a[aoff + i] != b[boff + i] { same = false; break }
  }
  if same { return true }
  region er {
    let mut ta = alloc<u64>(9usize) in er
    let mut tb = alloc<u64>(9usize) in er
    fe_copy(ta, 0usize, a, aoff)
    fe_copy(tb, 0usize, b, boff)
    fe_normalize_p(ta, 0usize)
    fe_normalize_p(tb, 0usize)
    for i in 0usize..9usize {
      if ta[i] != tb[i] { return false }
    }
    true
  }
}

fn fe_ge_p(a: &[u64], off: usize) -> bool
  requires off + 9usize <= a.len()
{
  let o1: usize = off + 1usize
  let o8: usize = off + 8usize
  if off < a.len() && o1 < a.len() && o8 < a.len() {
    if a[o8] < MASK24 { return false }
    if a[o8] > MASK24 { return true }
    for i in 2usize..8usize {
      let idx: usize = off + (9usize - i)
      if idx < a.len() {
        if a[idx] < MASK29 { return false }
        if a[idx] > MASK29 { return true }
      }
    }
    if a[o1] < P1 { return false }
    if a[o1] > P1 { return true }
    return a[off] >= P0
  }
  false
}

fn fe_fold_top(a: &mut [u64], off: usize, top_in: u64) -> ()
  requires off + 9usize <= a.len()
{
  let o1: usize = off + 1usize
  let o8: usize = off + 8usize
  if off < a.len() && o1 < a.len() && o8 < a.len() {
    let mut top: u64 = top_in
    while top != 0u64 {
      let mut c: u64 = a[off] + top * 977u64
      a[off] = c & MASK29
      c = (c >> 29u64) + a[o1] + (top << 3u64)
      a[o1] = c & MASK29
      c = c >> 29u64
      for k in 2usize..8usize {
        let ok: usize = off + k
        if ok < a.len() {
          c = c + a[ok]
          a[ok] = c & MASK29
          c = c >> 29u64
        }
      }
      let f8: u64 = c + a[o8]
      a[o8] = f8 & MASK24
      top = f8 >> 24u64
    }
  }
}

fn fe_normalize_p(a: &mut [u64], off: usize) -> ()
  requires off + 9usize <= a.len()
{
  let o1: usize = off + 1usize
  let o8: usize = off + 8usize
  if off < a.len() && o1 < a.len() && o8 < a.len() && fe_ge_p(a, off) {
    let mut c: u64 = a[off] + 977u64
    a[off] = c & MASK29
    c = (c >> 29u64) + a[o1] + 8u64
    a[o1] = c & MASK29
    c = c >> 29u64
    for k in 2usize..8usize {
      let ok: usize = off + k
      if ok < a.len() {
        c = c + a[ok]
        a[ok] = c & MASK29
        c = c >> 29u64
      }
    }
    a[o8] = (c + a[o8]) & MASK24
  }
}

fn fe_add_in(ps: &mut [u64], aoff: usize, boff: usize, ooff: usize) -> ()
  requires aoff + 9usize <= ps.len() && boff + 9usize <= ps.len() && ooff + 9usize <= ps.len()
{
  let a8i: usize = aoff + 8usize
  let b8i: usize = boff + 8usize
  let o8i: usize = ooff + 8usize
  if a8i < ps.len() && b8i < ps.len() && o8i < ps.len() {
    let mut c: u64 = 0u64
    for k in 0usize..8usize {
      let ak: usize = aoff + k
      let bk: usize = boff + k
      let ok: usize = ooff + k
      if ak < ps.len() && bk < ps.len() && ok < ps.len() {
        c = c + ps[ak] + ps[bk]
        ps[ok] = c & MASK29
        c = c >> 29u64
      }
    }
    c = c + ps[a8i] + ps[b8i]
    ps[o8i] = c & MASK24
    let top: u64 = c >> 24u64
    if top != 0u64 { fe_fold_top(ps, ooff, top) }
  }
}

fn fe_double_in(ps: &mut [u64], aoff: usize, ooff: usize) -> ()
  requires aoff + 9usize <= ps.len() && ooff + 9usize <= ps.len()
{
  let a8i: usize = aoff + 8usize
  let o8i: usize = ooff + 8usize
  if a8i < ps.len() && o8i < ps.len() {
    let mut c: u64 = 0u64
    for k in 0usize..8usize {
      let ak: usize = aoff + k
      let ok: usize = ooff + k
      if ak < ps.len() && ok < ps.len() {
        let ai: u64 = ps[ak]
        c = c + ai + ai
        ps[ok] = c & MASK29
        c = c >> 29u64
      }
    }
    let a8: u64 = ps[a8i]
    c = c + a8 + a8
    ps[o8i] = c & MASK24
    let top: u64 = c >> 24u64
    if top != 0u64 { fe_fold_top(ps, ooff, top) }
  }
}

fn fe_sub_in(ps: &mut [u64], aoff: usize, boff: usize, ooff: usize) -> ()
  requires aoff + 9usize <= ps.len() && boff + 9usize <= ps.len() && ooff + 9usize <= ps.len()
{
  let a1i: usize = aoff + 1usize; let b1i: usize = boff + 1usize; let o1i: usize = ooff + 1usize
  let a8i: usize = aoff + 8usize; let b8i: usize = boff + 8usize; let o8i: usize = ooff + 8usize
  if aoff < ps.len() && boff < ps.len() && ooff < ps.len() && a1i < ps.len() && b1i < ps.len() && o1i < ps.len() && a8i < ps.len() && b8i < ps.len() && o8i < ps.len() {
    let mut c: u64 = ps[aoff] + (P0 << 1u64)
    let mut borrow: u64 = 0u64
    let mut bi: u64 = ps[boff]
    if c >= bi { let d0: u64 = c - bi; ps[ooff] = d0 & MASK29; c = d0 >> 29u64 }
    else { ps[ooff] = (c + (1u64 << 29u64) - bi) & MASK29; borrow = 1u64; c = 0u64 }
    let s1: u64 = ps[a1i] + (P1 << 1u64) + c
    bi = ps[b1i] + borrow
    if s1 >= bi { let d1: u64 = s1 - bi; ps[o1i] = d1 & MASK29; c = d1 >> 29u64; borrow = 0u64 }
    else { ps[o1i] = (s1 + (1u64 << 29u64) - bi) & MASK29; c = 0u64; borrow = 1u64 }
    for k in 2usize..8usize {
      let ak: usize = aoff + k; let bk: usize = boff + k; let ok: usize = ooff + k
      if ak < ps.len() && bk < ps.len() && ok < ps.len() {
        let sk: u64 = ps[ak] + (MASK29 << 1u64) + c
        let bkv: u64 = ps[bk] + borrow
        if sk >= bkv { let dk: u64 = sk - bkv; ps[ok] = dk & MASK29; c = dk >> 29u64; borrow = 0u64 }
        else { ps[ok] = (sk + (1u64 << 29u64) - bkv) & MASK29; c = 0u64; borrow = 1u64 }
      }
    }
    let d8: u64 = (ps[a8i] + (MASK24 << 1u64) + c) - (ps[b8i] + borrow)
    ps[o8i] = d8 & MASK24
    let top: u64 = d8 >> 24u64
    if top != 0u64 { fe_fold_top(ps, ooff, top) }
  }
}

fn fe_neg(a: &[u64], aoff: usize, out: &mut [u64], ooff: usize) -> ()
  requires aoff + 9usize <= a.len() && ooff + 9usize <= out.len()
{
  if fe_is_zero(a, aoff) {
    fe_set_u64(out, ooff, 0u64)
    return
  }
  let a1i: usize = aoff + 1usize; let o1i: usize = ooff + 1usize
  let a8i: usize = aoff + 8usize; let o8i: usize = ooff + 8usize
  if aoff < a.len() && ooff < out.len() && a1i < a.len() && o1i < out.len() && a8i < a.len() && o8i < out.len() {
    let mut borrow: u64 = 0u64
    let mut bi: u64 = a[aoff]
    if P0 >= bi { out[ooff] = P0 - bi }
    else { out[ooff] = ((1u64 << 29u64) + P0) - bi; borrow = 1u64 }
    bi = a[a1i] + borrow
    if P1 >= bi { out[o1i] = P1 - bi; borrow = 0u64 }
    else { out[o1i] = ((1u64 << 29u64) + P1) - bi; borrow = 1u64 }
    for k in 2usize..8usize {
      let ak: usize = aoff + k; let ok: usize = ooff + k
      if ak < a.len() && ok < out.len() {
        bi = a[ak] + borrow
        if MASK29 >= bi { out[ok] = MASK29 - bi; borrow = 0u64 }
        else { out[ok] = ((1u64 << 29u64) + MASK29) - bi; borrow = 1u64 }
      }
    }
    out[o8i] = MASK24 - (a[a8i] + borrow)
  }
}

fn fe_mul_in(ps: &mut [u64], aoff: usize, boff: usize, ooff: usize) -> ()
  requires aoff + 9usize <= ps.len() && boff + 9usize <= ps.len() && ooff + 9usize <= ps.len()
{
  let a1i: usize = aoff + 1usize; let a2i: usize = aoff + 2usize; let a3i: usize = aoff + 3usize
  let a4i: usize = aoff + 4usize; let a5i: usize = aoff + 5usize; let a6i: usize = aoff + 6usize
  let a7i: usize = aoff + 7usize; let a8i: usize = aoff + 8usize
  let b1i: usize = boff + 1usize; let b2i: usize = boff + 2usize; let b3i: usize = boff + 3usize
  let b4i: usize = boff + 4usize; let b5i: usize = boff + 5usize; let b6i: usize = boff + 6usize
  let b7i: usize = boff + 7usize; let b8i: usize = boff + 8usize
  let o1i: usize = ooff + 1usize; let o2i: usize = ooff + 2usize; let o3i: usize = ooff + 3usize
  let o4i: usize = ooff + 4usize; let o5i: usize = ooff + 5usize; let o6i: usize = ooff + 6usize
  let o7i: usize = ooff + 7usize; let o8i: usize = ooff + 8usize
  let a0: u64 = ps[aoff]; let a1: u64 = ps[a1i]; let a2: u64 = ps[a2i]
  let a3: u64 = ps[a3i]; let a4: u64 = ps[a4i]; let a5: u64 = ps[a5i]
  let a6: u64 = ps[a6i]; let a7: u64 = ps[a7i]; let a8: u64 = ps[a8i]
  let b0: u64 = ps[boff]; let b1: u64 = ps[b1i]; let b2: u64 = ps[b2i]
  let b3: u64 = ps[b3i]; let b4: u64 = ps[b4i]; let b5: u64 = ps[b5i]
  let b6: u64 = ps[b6i]; let b7: u64 = ps[b7i]; let b8: u64 = ps[b8i]

  let mut t0: u64 = a0 * b0
  let mut t1: u64 = a0 * b1 + a1 * b0
  let mut t2: u64 = a0 * b2 + a1 * b1 + a2 * b0
  let mut t3: u64 = a0 * b3 + a1 * b2 + a2 * b1 + a3 * b0
  let mut t4: u64 = a0 * b4 + a1 * b3 + a2 * b2 + a3 * b1 + a4 * b0
  let mut t5: u64 = a0 * b5 + a1 * b4 + a2 * b3 + a3 * b2 + a4 * b1 + a5 * b0
  let mut t6: u64 = a0 * b6 + a1 * b5 + a2 * b4 + a3 * b3 + a4 * b2 + a5 * b1 + a6 * b0
  let mut t7: u64 = a0 * b7 + a1 * b6 + a2 * b5 + a3 * b4 + a4 * b3 + a5 * b2 + a6 * b1 + a7 * b0
  let mut t8: u64 = a0 * b8 + a1 * b7 + a2 * b6 + a3 * b5 + a4 * b4 + a5 * b3 + a6 * b2 + a7 * b1 + a8 * b0
  let mut t9: u64 = a1 * b8 + a2 * b7 + a3 * b6 + a4 * b5 + a5 * b4 + a6 * b3 + a7 * b2 + a8 * b1
  let mut t10: u64 = a2 * b8 + a3 * b7 + a4 * b6 + a5 * b5 + a6 * b4 + a7 * b3 + a8 * b2
  let mut t11: u64 = a3 * b8 + a4 * b7 + a5 * b6 + a6 * b5 + a7 * b4 + a8 * b3
  let mut t12: u64 = a4 * b8 + a5 * b7 + a6 * b6 + a7 * b5 + a8 * b4
  let mut t13: u64 = a5 * b8 + a6 * b7 + a7 * b6 + a8 * b5
  let mut t14: u64 = a6 * b8 + a7 * b7 + a8 * b6
  let mut t15: u64 = a7 * b8 + a8 * b7
  let mut t16: u64 = a8 * b8

  let mut c: u64 = t0; t0 = c & MASK29; c = (c >> 29u64) + t1; t1 = c & MASK29
  c = (c >> 29u64) + t2; t2 = c & MASK29; c = (c >> 29u64) + t3; t3 = c & MASK29
  c = (c >> 29u64) + t4; t4 = c & MASK29; c = (c >> 29u64) + t5; t5 = c & MASK29
  c = (c >> 29u64) + t6; t6 = c & MASK29; c = (c >> 29u64) + t7; t7 = c & MASK29
  c = (c >> 29u64) + t8; t8 = c & MASK29; c = (c >> 29u64) + t9; t9 = c & MASK29
  c = (c >> 29u64) + t10; t10 = c & MASK29; c = (c >> 29u64) + t11; t11 = c & MASK29
  c = (c >> 29u64) + t12; t12 = c & MASK29; c = (c >> 29u64) + t13; t13 = c & MASK29
  c = (c >> 29u64) + t14; t14 = c & MASK29; c = (c >> 29u64) + t15; t15 = c & MASK29
  c = (c >> 29u64) + t16; t16 = c & MASK29; let t17: u64 = c >> 29u64

  // Fold high limbs directly: 2^261 == 256 * 2^29 + 31264 (mod p)
  t0 = t0 + t9 * 31264u64
  t1 = t1 + (t9 << 8u64) + t10 * 31264u64
  t2 = t2 + (t10 << 8u64) + t11 * 31264u64
  t3 = t3 + (t11 << 8u64) + t12 * 31264u64
  t4 = t4 + (t12 << 8u64) + t13 * 31264u64
  t5 = t5 + (t13 << 8u64) + t14 * 31264u64
  t6 = t6 + (t14 << 8u64) + t15 * 31264u64
  t7 = t7 + (t15 << 8u64) + t16 * 31264u64
  t8 = t8 + (t16 << 8u64) + t17 * 31264u64

  c = t0; t0 = c & MASK29; c = (c >> 29u64) + t1; t1 = c & MASK29
  c = (c >> 29u64) + t2; t2 = c & MASK29; c = (c >> 29u64) + t3; t3 = c & MASK29
  c = (c >> 29u64) + t4; t4 = c & MASK29; c = (c >> 29u64) + t5; t5 = c & MASK29
  c = (c >> 29u64) + t6; t6 = c & MASK29; c = (c >> 29u64) + t7; t7 = c & MASK29
  c = (c >> 29u64) + t8; t8 = c & MASK24
  let top: u64 = (c >> 24u64) + (t17 << 13u64)

  c = t0 + top * 977u64; t0 = c & MASK29
  c = (c >> 29u64) + t1 + (top << 3u64); t1 = c & MASK29
  c = (c >> 29u64) + t2; t2 = c & MASK29; c = (c >> 29u64) + t3; t3 = c & MASK29
  c = (c >> 29u64) + t4; t4 = c & MASK29; c = (c >> 29u64) + t5; t5 = c & MASK29
  c = (c >> 29u64) + t6; t6 = c & MASK29; c = (c >> 29u64) + t7; t7 = c & MASK29
  c = (c >> 29u64) + t8; t8 = c & MASK24
  let top2: u64 = c >> 24u64
  ps[ooff] = t0; ps[o1i] = t1; ps[o2i] = t2; ps[o3i] = t3
  ps[o4i] = t4; ps[o5i] = t5; ps[o6i] = t6; ps[o7i] = t7
  ps[o8i] = t8
  if top2 != 0u64 { fe_fold_top(ps, ooff, top2) }
}

fn fe_sqr_in(ps: &mut [u64], aoff: usize, ooff: usize) -> ()
  requires aoff + 9usize <= ps.len() && ooff + 9usize <= ps.len()
{
  let a1i: usize = aoff + 1usize; let a2i: usize = aoff + 2usize; let a3i: usize = aoff + 3usize
  let a4i: usize = aoff + 4usize; let a5i: usize = aoff + 5usize; let a6i: usize = aoff + 6usize
  let a7i: usize = aoff + 7usize; let a8i: usize = aoff + 8usize
  let o1i: usize = ooff + 1usize; let o2i: usize = ooff + 2usize; let o3i: usize = ooff + 3usize
  let o4i: usize = ooff + 4usize; let o5i: usize = ooff + 5usize; let o6i: usize = ooff + 6usize
  let o7i: usize = ooff + 7usize; let o8i: usize = ooff + 8usize
  let a0: u64 = ps[aoff]; let a1: u64 = ps[a1i]; let a2: u64 = ps[a2i]
  let a3: u64 = ps[a3i]; let a4: u64 = ps[a4i]; let a5: u64 = ps[a5i]
  let a6: u64 = ps[a6i]; let a7: u64 = ps[a7i]; let a8: u64 = ps[a8i]
  let d0: u64 = a0 + a0; let d1: u64 = a1 + a1; let d2: u64 = a2 + a2; let d3: u64 = a3 + a3
  let d4: u64 = a4 + a4; let d5: u64 = a5 + a5; let d6: u64 = a6 + a6; let d7: u64 = a7 + a7

  let mut t0: u64 = a0 * a0
  let mut t1: u64 = d0 * a1
  let mut t2: u64 = d0 * a2 + a1 * a1
  let mut t3: u64 = d0 * a3 + d1 * a2
  let mut t4: u64 = d0 * a4 + d1 * a3 + a2 * a2
  let mut t5: u64 = d0 * a5 + d1 * a4 + d2 * a3
  let mut t6: u64 = d0 * a6 + d1 * a5 + d2 * a4 + a3 * a3
  let mut t7: u64 = d0 * a7 + d1 * a6 + d2 * a5 + d3 * a4
  let mut t8: u64 = d0 * a8 + d1 * a7 + d2 * a6 + d3 * a5 + a4 * a4
  let mut t9: u64 = d1 * a8 + d2 * a7 + d3 * a6 + d4 * a5
  let mut t10: u64 = d2 * a8 + d3 * a7 + d4 * a6 + a5 * a5
  let mut t11: u64 = d3 * a8 + d4 * a7 + d5 * a6
  let mut t12: u64 = d4 * a8 + d5 * a7 + a6 * a6
  let mut t13: u64 = d5 * a8 + d6 * a7
  let mut t14: u64 = d6 * a8 + a7 * a7
  let mut t15: u64 = d7 * a8
  let mut t16: u64 = a8 * a8

  let mut c: u64 = t0; t0 = c & MASK29; c = (c >> 29u64) + t1; t1 = c & MASK29
  c = (c >> 29u64) + t2; t2 = c & MASK29; c = (c >> 29u64) + t3; t3 = c & MASK29
  c = (c >> 29u64) + t4; t4 = c & MASK29; c = (c >> 29u64) + t5; t5 = c & MASK29
  c = (c >> 29u64) + t6; t6 = c & MASK29; c = (c >> 29u64) + t7; t7 = c & MASK29
  c = (c >> 29u64) + t8; t8 = c & MASK29; c = (c >> 29u64) + t9; t9 = c & MASK29
  c = (c >> 29u64) + t10; t10 = c & MASK29; c = (c >> 29u64) + t11; t11 = c & MASK29
  c = (c >> 29u64) + t12; t12 = c & MASK29; c = (c >> 29u64) + t13; t13 = c & MASK29
  c = (c >> 29u64) + t14; t14 = c & MASK29; c = (c >> 29u64) + t15; t15 = c & MASK29
  c = (c >> 29u64) + t16; t16 = c & MASK29; let t17: u64 = c >> 29u64

  t0 = t0 + t9 * 31264u64
  t1 = t1 + (t9 << 8u64) + t10 * 31264u64
  t2 = t2 + (t10 << 8u64) + t11 * 31264u64
  t3 = t3 + (t11 << 8u64) + t12 * 31264u64
  t4 = t4 + (t12 << 8u64) + t13 * 31264u64
  t5 = t5 + (t13 << 8u64) + t14 * 31264u64
  t6 = t6 + (t14 << 8u64) + t15 * 31264u64
  t7 = t7 + (t15 << 8u64) + t16 * 31264u64
  t8 = t8 + (t16 << 8u64) + t17 * 31264u64

  c = t0; t0 = c & MASK29; c = (c >> 29u64) + t1; t1 = c & MASK29
  c = (c >> 29u64) + t2; t2 = c & MASK29; c = (c >> 29u64) + t3; t3 = c & MASK29
  c = (c >> 29u64) + t4; t4 = c & MASK29; c = (c >> 29u64) + t5; t5 = c & MASK29
  c = (c >> 29u64) + t6; t6 = c & MASK29; c = (c >> 29u64) + t7; t7 = c & MASK29
  c = (c >> 29u64) + t8; t8 = c & MASK24
  let top: u64 = (c >> 24u64) + (t17 << 13u64)

  c = t0 + top * 977u64; t0 = c & MASK29
  c = (c >> 29u64) + t1 + (top << 3u64); t1 = c & MASK29
  c = (c >> 29u64) + t2; t2 = c & MASK29; c = (c >> 29u64) + t3; t3 = c & MASK29
  c = (c >> 29u64) + t4; t4 = c & MASK29; c = (c >> 29u64) + t5; t5 = c & MASK29
  c = (c >> 29u64) + t6; t6 = c & MASK29; c = (c >> 29u64) + t7; t7 = c & MASK29
  c = (c >> 29u64) + t8; t8 = c & MASK24
  let top2: u64 = c >> 24u64
  ps[ooff] = t0; ps[o1i] = t1; ps[o2i] = t2; ps[o3i] = t3
  ps[o4i] = t4; ps[o5i] = t5; ps[o6i] = t6; ps[o7i] = t7
  ps[o8i] = t8
  if top2 != 0u64 { fe_fold_top(ps, ooff, top2) }
}

fn fe_sqr_n_in(ps: &mut [u64], aoff: usize, n: usize, ooff: usize) -> ()
  requires ps.len() >= aoff + 9usize && ps.len() >= ooff + 9usize && ps.len() >= 135usize
{
  if n == 0usize {
    for i in 0usize..9usize { ps[ooff + i] = ps[aoff + i] }
    return
  }
  fe_sqr_in(ps, aoff, 117usize)
  let mut cur: usize = 117usize
  let mut nxt: usize = 126usize
  let mut rem: usize = n - 1usize
  while rem >= 2usize {
    fe_sqr_in(ps, cur, nxt)
    fe_sqr_in(ps, nxt, cur)
    rem = rem - 2usize
  }
  if rem == 1usize {
    fe_sqr_in(ps, cur, nxt)
    cur = nxt
  }
  for i in 0usize..9usize { ps[ooff + i] = ps[cur + i] }
}

fn fe_inv_or_sqrt(a: &[u64], aoff: usize, is_sqrt: bool, out: &mut [u64], ooff: usize) -> bool
  requires a.len() >= aoff + 9usize && out.len() >= ooff + 9usize
{
  if !is_sqrt && fe_is_zero(a, aoff) { fe_set_u64(out, ooff, 0u64); return true }
  region ir {
    // ps slots (9 u64s each): a=0, x2=9, x3=18, x6=27, x9=36, x11=45, x22=54, x44=63, x88=72, x176=81, x220=90, x223=99, t1=108, cur=117, nxt=126, t2=135
    let mut ps = alloc<u64>(144usize) in ir
    fe_copy(ps, 0usize, a, aoff)
    let srcs = [0usize, 9usize, 18usize, 27usize, 36usize, 45usize, 54usize, 63usize, 72usize, 81usize, 90usize, 99usize, 135usize, 135usize, 135usize]
    let cnts = [1usize, 1usize, 3usize, 3usize, 2usize, 11usize, 22usize, 44usize, 88usize, 44usize, 3usize, 23usize, 5usize, 3usize, 2usize]
    let muls = [0usize, 0usize, 18usize, 18usize, 9usize, 45usize, 54usize, 63usize, 72usize, 63usize, 18usize, 54usize, 0usize, 9usize, 0usize]
    let dsts = [9usize, 18usize, 27usize, 36usize, 45usize, 54usize, 63usize, 72usize, 81usize, 90usize, 99usize, 135usize, 135usize, 135usize, 135usize]
    let total: usize = if is_sqrt { 12usize } else { 15usize }
    for step in 0usize..total {
      let sr: usize = srcs[step]
      let ml: usize = muls[step]
      let ds: usize = dsts[step]
      if ps.len() >= sr + 9usize && ps.len() >= ml + 9usize && ps.len() >= ds + 9usize {
        fe_sqr_n_in(ps, sr, cnts[step], 108usize)
        fe_mul_in(ps, 108usize, ml, ds)
      }
    }
    if is_sqrt {
      fe_sqr_n_in(ps, 135usize, 6usize, 108usize)
      fe_mul_in(ps, 108usize, 9usize, 135usize)
      fe_sqr_n_in(ps, 135usize, 2usize, 135usize)
      fe_normalize_p(ps, 135usize)
      fe_copy(out, ooff, ps, 135usize)
      fe_sqr_in(ps, 135usize, 108usize)
      return fe_eq(ps, 108usize, a, aoff)
    }
    fe_normalize_p(ps, 135usize)
    fe_copy(out, ooff, ps, 135usize)
    true
  }
}

fn fe_from_be_checked(b: &[u8], boff: usize, out: &mut [u64], ooff: usize) -> bool
  requires boff + 32usize <= b.len() && ooff + 9usize <= out.len()
{
  region br {
    let mut w = alloc<u64>(8usize) in br
    for i in 0usize..8usize {
      let off: usize = boff + (7usize - i) * 4usize
      w[i] = read_u32_be(b, off) as u64
    }
    // Pack 8x32 little-endian into 9x29 little-endian
    let o1i: usize = ooff + 1usize; let o2i: usize = ooff + 2usize; let o3i: usize = ooff + 3usize
    let o4i: usize = ooff + 4usize; let o5i: usize = ooff + 5usize; let o6i: usize = ooff + 6usize
    let o7i: usize = ooff + 7usize; let o8i: usize = ooff + 8usize
    if ooff >= out.len() || o1i >= out.len() || o2i >= out.len() || o3i >= out.len() || o4i >= out.len() || o5i >= out.len() || o6i >= out.len() || o7i >= out.len() || o8i >= out.len() { return false }
    out[ooff] = w[0usize] & MASK29
    out[o1i] = ((w[0usize] >> 29u64) | (w[1usize] << 3u64)) & MASK29
    out[o2i] = ((w[1usize] >> 26u64) | (w[2usize] << 6u64)) & MASK29
    out[o3i] = ((w[2usize] >> 23u64) | (w[3usize] << 9u64)) & MASK29
    out[o4i] = ((w[3usize] >> 20u64) | (w[4usize] << 12u64)) & MASK29
    out[o5i] = ((w[4usize] >> 17u64) | (w[5usize] << 15u64)) & MASK29
    out[o6i] = ((w[5usize] >> 14u64) | (w[6usize] << 18u64)) & MASK29
    out[o7i] = ((w[6usize] >> 11u64) | (w[7usize] << 21u64)) & MASK29
    out[o8i] = (w[7usize] >> 8u64) & MASK24
    !fe_ge_p(out, ooff)
  }
}

fn fe_to_be(a: &[u64], aoff: usize, out: &mut [u8], ooff: usize) -> ()
  requires a.len() >= aoff + 9usize && out.len() >= ooff + 32usize
{
  region br {
    let mut t = alloc<u64>(9usize) in br
    fe_copy(t, 0usize, a, aoff)
    fe_normalize_p(t, 0usize)
    let mut w = alloc<u64>(8usize) in br
    w[0usize] = (t[0usize] | (t[1usize] << 29u64)) & MASK32
    w[1usize] = ((t[1usize] >> 3u64) | (t[2usize] << 26u64)) & MASK32
    w[2usize] = ((t[2usize] >> 6u64) | (t[3usize] << 23u64)) & MASK32
    w[3usize] = ((t[3usize] >> 9u64) | (t[4usize] << 20u64)) & MASK32
    w[4usize] = ((t[4usize] >> 12u64) | (t[5usize] << 17u64)) & MASK32
    w[5usize] = ((t[5usize] >> 15u64) | (t[6usize] << 14u64)) & MASK32
    w[6usize] = ((t[6usize] >> 18u64) | (t[7usize] << 11u64)) & MASK32
    w[7usize] = ((t[7usize] >> 21u64) | (t[8usize] << 8u64)) & MASK32
    for i in 0usize..8usize {
      let off: usize = ooff + (7usize - i) * 4usize
      write_u32_be(out, off, w[i] as u32)
    }
  }
}

// ============================================================================
// Section 4: Scalar Field F_n (8x32-bit limbs)
// ============================================================================

fn sc_n_limb(i: usize) -> u64 {
  if i == 0usize { return 0xd0364141u64 }
  if i == 1usize { return 0xbfd25e8cu64 }
  if i == 2usize { return 0xaf48a03bu64 }
  if i == 3usize { return 0xbaaedce6u64 }
  if i == 4usize { return 0xfffffffeu64 }
  0xffffffffu64
}

fn sc_is_high(a: &[u64]) -> bool
  requires a.len() >= 8usize
{
  for k in 0usize..8usize {
    let i: usize = 7usize - k
    let hi: u64 = if i == 0usize { 0x681b20a0u64 }
      else if i == 1usize { 0xdfe92f46u64 }
      else if i == 2usize { 0x57a4501du64 }
      else if i == 3usize { 0x5d576e73u64 }
      else if i == 7usize { 0x7fffffffu64 }
      else { 0xffffffffu64 }
    if a[i] < hi { return false }
    if a[i] > hi { return true }
  }
  false
}

fn sc_is_zero(a: &[u64]) -> bool
  requires a.len() >= 8usize
{
  let mut o: u64 = 0u64
  for i in 0usize..8usize { o = o | a[i] }
  o == 0u64
}

fn sc_eq(a: &[u64], b: &[u64]) -> bool
  requires a.len() >= 8usize && b.len() >= 8usize
{
  for i in 0usize..8usize {
    if a[i] != b[i] { return false }
  }
  true
}

fn sc_ge_n(a: &[u64]) -> bool
  requires a.len() >= 8usize
{
  for k in 0usize..8usize {
    let i: usize = 7usize - k
    let ni: u64 = sc_n_limb(i)
    if a[i] < ni { return false }
    if a[i] > ni { return true }
  }
  true
}


fn sc_sub_n_inplace(a: &mut [u64]) -> ()
  requires a.len() >= 8usize
{
  let mut borrow: u64 = 0u64
  for i in 0usize..8usize {
    let ai: u64 = a[i]
    let bi: u64 = sc_n_limb(i) + borrow
    if ai >= bi {
      a[i] = ai - bi
      borrow = 0u64
    } else {
      a[i] = ((1u64 << 32u64) + ai) - bi
      borrow = 1u64
    }
  }
}

fn sc_reduce_inplace(a: &mut [u64]) -> ()
  requires a.len() >= 8usize
{
  while sc_ge_n(a) { sc_sub_n_inplace(a) }
}

fn sc_from_be(b: &[u8], boff: usize, out: &mut [u64]) -> ()
  requires b.len() >= boff + 32usize && out.len() >= 8usize
{
  for i in 0usize..8usize {
    out[i] = read_u32_be(b, boff + (7usize - i) * 4usize) as u64
  }
}

fn sc_to_be(a: &[u64], out: &mut [u8], ooff: usize) -> ()
  requires a.len() >= 8usize && out.len() >= ooff + 32usize
{
  for i in 0usize..8usize {
    write_u32_be(out, ooff + (7usize - i) * 4usize, a[i] as u32)
  }
}

fn sc_add(a: &[u64], b: &[u64], out: &mut [u64]) -> ()
  requires a.len() >= 8usize && b.len() >= 8usize && out.len() >= 8usize
{
  let mut c: u64 = 0u64
  for i in 0usize..8usize {
    c = c + a[i] + b[i]
    out[i] = c & MASK32
    c = c >> 32u64
  }
  if c != 0u64 || sc_ge_n(out) { sc_sub_n_inplace(out) }
}

fn sc_neg(a: &[u64], out: &mut [u64]) -> ()
  requires a.len() >= 8usize && out.len() >= 8usize
{
  if sc_is_zero(a) {
    for i in 0usize..8usize { out[i] = 0u64 }
    return
  }
  let mut borrow: u64 = 0u64
  for i in 0usize..8usize {
    let ai: u64 = sc_n_limb(i)
    let bi: u64 = a[i] + borrow
    if ai >= bi {
      out[i] = ai - bi
      borrow = 0u64
    } else {
      out[i] = ((1u64 << 32u64) + ai) - bi
      borrow = 1u64
    }
  }
}

fn sc_red(t: &mut [u64], ps: &mut [u64], ooff: usize) -> ()
  requires t.len() >= 56usize && ooff + 8usize <= ps.len()
{
  // Single compact 3-pass fold by NC = 2^256 - n (fits in 5 32-bit limbs)
  let mut src_off: usize = 0usize
  let mut dst_off: usize = 16usize
  let mut dst_len: usize = 14usize
  let mut hi_cnt: usize = 8usize
  for _pass in 0usize..3usize {
    for k in 0usize..8usize {
      let dk: usize = dst_off + k
      let sk: usize = src_off + k
      if dk < t.len() && sk < t.len() { t[dk] = t[sk] }
    }
    for k in 8usize..dst_len {
      let dk: usize = dst_off + k
      if dk < t.len() { t[dk] = 0u64 }
    }
    for i in 0usize..hi_cnt {
      let si: usize = src_off + 8usize + i
      let d0: usize = dst_off + i
      let d1: usize = d0 + 1usize
      let d2: usize = d0 + 2usize
      let d3: usize = d0 + 3usize
      let d4: usize = d0 + 4usize
      if si < t.len() && d0 < t.len() && d1 < t.len() && d2 < t.len() && d3 < t.len() && d4 < t.len() {
        let hi: u64 = t[si]
        let mut c: u64 = 0u64
        let mut v: u64 = hi * 0x2fc9bebfu64 + t[d0]
        t[d0] = v & MASK32; c = v >> 32u64
        v = hi * 0x402da173u64 + t[d1] + c
        t[d1] = v & MASK32; c = v >> 32u64
        v = hi * 0x50b75fc4u64 + t[d2] + c
        t[d2] = v & MASK32; c = v >> 32u64
        v = hi * 0x45512319u64 + t[d3] + c
        t[d3] = v & MASK32; c = v >> 32u64
        v = hi + t[d4] + c
        t[d4] = v & MASK32; c = v >> 32u64
        let mut k: usize = i + 5usize
        while c != 0u64 && k < dst_len {
          let dk: usize = dst_off + k
          if dk < t.len() {
            let vk: u64 = t[dk] + c
            t[dk] = vk & MASK32
            c = vk >> 32u64
          }
          k = k + 1usize
        }
      }
    }
    src_off = dst_off
    dst_off = dst_off + dst_len
    dst_len = dst_len - 2usize
    hi_cnt = hi_cnt - 2usize
  }
  for k in 0usize..8usize { t[k] = t[42usize + k] }
  let mut ov: u64 = t[50usize]
  while ov > 0u64 {
    let mut c: u64 = 0u64
    let mut v: u64 = t[0usize] + 0x2fc9bebfu64
    t[0usize] = v & MASK32; c = v >> 32u64
    v = t[1usize] + 0x402da173u64 + c
    t[1usize] = v & MASK32; c = v >> 32u64
    v = t[2usize] + 0x50b75fc4u64 + c
    t[2usize] = v & MASK32; c = v >> 32u64
    v = t[3usize] + 0x45512319u64 + c
    t[3usize] = v & MASK32; c = v >> 32u64
    v = t[4usize] + 1u64 + c
    t[4usize] = v & MASK32; c = v >> 32u64
    for j in 5usize..8usize {
      v = t[j] + c
      t[j] = v & MASK32
      c = v >> 32u64
    }
    ov = ov - 1u64 + c
  }
  sc_reduce_inplace(t)
  for k in 0usize..8usize { ps[ooff + k] = t[k] }
}

fn sc_mul_in(ps: &mut [u64], aoff: usize, boff: usize, ooff: usize, t: &mut [u64]) -> ()
  requires ps.len() >= aoff + 8usize && ps.len() >= boff + 8usize && ps.len() >= ooff + 8usize && t.len() >= 56usize
{
  for k in 0usize..16usize { t[k] = 0u64 }
  for i in 0usize..8usize {
    let ai: u64 = ps[aoff + i]
    let mut c: u64 = 0u64
    for j in 0usize..8usize {
      let p: u64 = ai * ps[boff + j] + t[i + j] + c
      t[i + j] = p & MASK32
      c = p >> 32u64
    }
    t[i + 8usize] = c
  }
  sc_red(t, ps, ooff)
}

fn sc_sqr_in(ps: &mut [u64], aoff: usize, ooff: usize, t: &mut [u64]) -> ()
  requires ps.len() >= aoff + 8usize && ps.len() >= ooff + 8usize && t.len() >= 56usize
{
  // Upper-triangle cross products (28 muls) -> double -> add diagonal (8 muls) = 36 muls vs 64
  for k in 0usize..16usize { t[k] = 0u64 }
  for i in 0usize..7usize {
    let ai: u64 = ps[aoff + i]
    let mut c: u64 = 0u64
    for j in (i + 1usize)..8usize {
      let p: u64 = ai * ps[aoff + j] + t[i + j] + c
      t[i + j] = p & MASK32
      c = p >> 32u64
    }
    t[i + 8usize] = t[i + 8usize] + c
  }
  let mut dc: u64 = 0u64
  for k in 0usize..15usize {
    let v: u64 = (t[k] << 1u64) + dc
    t[k] = v & MASK32
    dc = v >> 32u64
  }
  t[15usize] = (t[15usize] << 1u64) + dc
  let mut c: u64 = 0u64
  for i in 0usize..8usize {
    let ai: u64 = ps[aoff + i]
    let sq: u64 = ai * ai
    let idx: usize = i * 2usize
    let lo: u64 = t[idx] + (sq & MASK32) + c
    t[idx] = lo & MASK32
    let hi: u64 = t[idx + 1usize] + (sq >> 32u64) + (lo >> 32u64)
    t[idx + 1usize] = hi & MASK32
    c = hi >> 32u64
  }
  sc_red(t, ps, ooff)
}

fn sc_mul(a: &[u64], b: &[u64], out: &mut [u64]) -> ()
  requires a.len() >= 8usize && b.len() >= 8usize && out.len() >= 8usize
{
  region sr {
    let mut ps = alloc<u64>(24usize) in sr
    let mut t = alloc<u64>(56usize) in sr
    for k in 0usize..8usize { ps[k] = a[k]; ps[8usize + k] = b[k] }
    sc_mul_in(ps, 0usize, 8usize, 16usize, t)
    for k in 0usize..8usize { out[k] = ps[16usize + k] }
  }
}

fn sc_inv(a: &[u64], out: &mut [u64]) -> ()
  requires a.len() >= 8usize && out.len() >= 8usize
{
  if sc_is_zero(a) {
    for i in 0usize..8usize { out[i] = 0u64 }
    return
  }
  region ir {
    // 4-bit fixed-window exponentiation for a^(n - 2) mod n
    // ps slots: tbl[0..16] = 0..128, acc = 128..136, tmp = 136..144
    let mut ps = alloc<u64>(144usize) in ir
    let mut ws = alloc<u64>(56usize) in ir
    for k in 0usize..128usize { ps[k] = 0u64 }
    ps[0usize] = 1u64
    for k in 0usize..8usize { ps[8usize + k] = a[k] }
    for i in 2usize..16usize {
      sc_mul_in(ps, (i - 1usize) * 8usize, 8usize, i * 8usize, ws)
    }
    let mut started: bool = false
    for step in 0usize..64usize {
      let w: usize = 63usize - step
      let limb: usize = w >> 3usize
      let mut word: u64 = sc_n_limb(limb)
      if limb == 0usize { word = word - 2u64 }
      let nib: usize = ((word >> (((w & 7usize) << 2usize) as u64)) & 15u64) as usize
      if started {
        sc_sqr_in(ps, 128usize, 136usize, ws)
        sc_sqr_in(ps, 136usize, 128usize, ws)
        sc_sqr_in(ps, 128usize, 136usize, ws)
        sc_sqr_in(ps, 136usize, 128usize, ws)
        if nib != 0usize {
          sc_mul_in(ps, 128usize, nib * 8usize, 136usize, ws)
          for k in 0usize..8usize { ps[128usize + k] = ps[136usize + k] }
        }
      } else if nib != 0usize {
        for k in 0usize..8usize { ps[128usize + k] = ps[nib * 8usize + k] }
        started = true
      }
    }
    for k in 0usize..8usize { out[k] = ps[128usize + k] }
  }
}

// ============================================================================
// Section 5: secp256k1 Jacobian Point Arithmetic & 4-bit Shamir's Trick
// Layout: Affine point = 20 u64s [X(10), Y(10)]; Jacobian = 30 u64s [X(10), Y(10), Z(10)]
// ============================================================================

fn jac_copy(dst: &mut [u64], doff: usize, src: &[u64], soff: usize) -> ()
  requires dst.len() >= doff + 27usize && src.len() >= soff + 27usize
{
  for i in 0usize..27usize { dst[doff + i] = src[soff + i] }
}

fn pt_double_ps(ps: &mut [u64]) -> ()
  requires ps.len() >= 180usize
{
  if fe_is_zero(ps, 135usize) || fe_is_zero(ps, 126usize) {
    for i in 117usize..144usize { ps[i] = 0u64 }
    return
  }
  fe_sqr_in(ps, 117usize, 0usize)
  fe_sqr_in(ps, 126usize, 9usize)
  fe_sqr_in(ps, 9usize, 18usize)
  fe_add_in(ps, 117usize, 9usize, 54usize)
  fe_sqr_in(ps, 54usize, 63usize)
  fe_sub_in(ps, 63usize, 0usize, 54usize)
  fe_sub_in(ps, 54usize, 18usize, 63usize)
  fe_double_in(ps, 63usize, 27usize)
  fe_double_in(ps, 0usize, 54usize)
  fe_add_in(ps, 54usize, 0usize, 36usize)
  fe_sqr_in(ps, 36usize, 45usize)
  fe_double_in(ps, 27usize, 54usize)
  fe_sub_in(ps, 45usize, 54usize, 72usize)
  fe_double_in(ps, 18usize, 54usize)
  fe_double_in(ps, 54usize, 63usize)
  fe_double_in(ps, 63usize, 18usize)
  fe_sub_in(ps, 27usize, 72usize, 54usize)
  fe_mul_in(ps, 36usize, 54usize, 63usize)
  fe_sub_in(ps, 63usize, 18usize, 81usize)
  fe_mul_in(ps, 126usize, 135usize, 54usize)
  fe_double_in(ps, 54usize, 135usize)
  for i in 0usize..9usize {
    ps[117usize + i] = ps[72usize + i]
    ps[126usize + i] = ps[81usize + i]
  }
}

fn pt_add_mixed_ps(p2_aff: &[u64], p2off: usize, ps: &mut [u64]) -> ()
  requires p2_aff.len() >= p2off + 18usize && ps.len() >= 180usize
{
  if p2_aff.len() < p2off + 9usize || p2_aff.len() < (p2off + 9usize) + 9usize { return }
  if fe_is_zero(ps, 135usize) {
    fe_copy(ps, 117usize, p2_aff, p2off)
    fe_copy(ps, 126usize, p2_aff, p2off + 9usize)
    fe_set_u64(ps, 135usize, 1u64)
    return
  }
  fe_copy(ps, 144usize, p2_aff, p2off)
  fe_copy(ps, 153usize, p2_aff, p2off + 9usize)
  fe_sqr_in(ps, 135usize, 0usize)
  fe_mul_in(ps, 144usize, 0usize, 9usize)
  fe_mul_in(ps, 135usize, 0usize, 72usize)
  fe_mul_in(ps, 153usize, 72usize, 18usize)
  fe_sub_in(ps, 9usize, 117usize, 27usize)
  fe_sub_in(ps, 18usize, 126usize, 36usize)
  if fe_is_zero(ps, 27usize) {
    if fe_is_zero(ps, 36usize) { pt_double_ps(ps); return }
    for i in 117usize..144usize { ps[i] = 0u64 }; return
  }
  fe_sqr_in(ps, 27usize, 45usize)
  fe_mul_in(ps, 27usize, 45usize, 54usize)
  fe_mul_in(ps, 117usize, 45usize, 63usize)
  fe_sqr_in(ps, 36usize, 72usize)
  fe_sub_in(ps, 72usize, 54usize, 81usize)
  fe_double_in(ps, 63usize, 72usize)
  fe_sub_in(ps, 81usize, 72usize, 90usize)
  fe_sub_in(ps, 63usize, 90usize, 72usize)
  fe_mul_in(ps, 36usize, 72usize, 81usize)
  fe_mul_in(ps, 126usize, 54usize, 72usize)
  fe_sub_in(ps, 81usize, 72usize, 126usize)
  fe_mul_in(ps, 135usize, 27usize, 108usize)
  for i in 0usize..9usize {
    ps[117usize + i] = ps[90usize + i]
    ps[135usize + i] = ps[108usize + i]
  }
}

fn pt_add_sgn_ps(tbl: &[u64], idx: usize, neg: bool, neg_pt: &mut [u64], ps: &mut [u64]) -> ()
  requires tbl.len() >= idx + 18usize && neg_pt.len() >= 18usize && ps.len() >= 180usize
{
  if tbl.len() < idx + 9usize || tbl.len() < (idx + 9usize) + 9usize { return }
  if !neg {
    pt_add_mixed_ps(tbl, idx, ps)
  } else {
    fe_copy(neg_pt, 0usize, tbl, idx)
    fe_neg(tbl, idx + 9usize, neg_pt, 9usize)
    pt_add_mixed_ps(neg_pt, 0usize, ps)
  }
}

fn pt_to_affine_ws(p: &[u64], poff: usize, out_aff: &mut [u64], ooff: usize, ps: &mut [u64]) -> bool
  requires p.len() >= poff + 27usize && out_aff.len() >= ooff + 18usize && ps.len() >= 180usize
{
  if p.len() < poff + 9usize || p.len() < (poff + 9usize) + 9usize || p.len() < (poff + 18usize) + 9usize { return false }
  if out_aff.len() < ooff + 9usize || out_aff.len() < (ooff + 9usize) + 9usize { return false }
  if fe_is_zero(p, poff + 18usize) { return false }
  region tr {
    let mut zinv = alloc<u64>(9usize) in tr
    let _o1: bool = fe_inv_or_sqrt(p, poff + 18usize, false, zinv, 0usize)
    fe_copy(ps, 0usize, zinv, 0usize)
    fe_sqr_in(ps, 0usize, 9usize)
    fe_mul_in(ps, 9usize, 0usize, 18usize)
    fe_copy(ps, 27usize, p, poff)
    fe_mul_in(ps, 27usize, 9usize, 36usize)
    fe_copy(ps, 27usize, p, poff + 9usize)
    fe_mul_in(ps, 27usize, 18usize, 45usize)
    fe_normalize_p(ps, 36usize)
    fe_normalize_p(ps, 45usize)
    fe_copy(out_aff, ooff, ps, 36usize)
    fe_copy(out_aff, ooff + 9usize, ps, 45usize)
    true
  }
}

fn init_g_table(g_tbl: &mut [u64]) -> ()
  requires g_tbl.len() >= 15048usize
{
  region gr {
    let mut g_aff = alloc<u64>(18usize) in gr
    let mut gb = alloc<u8>(32usize) in gr
    let _o1: bool = parse_hex_str("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798", gb, 32usize)
    let _o2: bool = fe_from_be_checked(gb, 0usize, g_aff, 0usize)
    let _o3: bool = parse_hex_str("483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8", gb, 32usize)
    let _o4: bool = fe_from_be_checked(gb, 0usize, g_aff, 9usize)
    let mut jpts = alloc<u64>(22464usize) in gr // 52 * 16 * 27
    let mut prods = alloc<u64>(7488usize) in gr // 52 * 16 * 9
    let mut base_j = alloc<u64>(27usize) in gr
    let mut base_aff = alloc<u64>(18usize) in gr
    let mut acc = alloc<u64>(27usize) in gr
    let mut nxt = alloc<u64>(27usize) in gr
    let mut ps = alloc<u64>(180usize) in gr
    fe_copy(base_j, 0usize, g_aff, 0usize)
    fe_copy(base_j, 9usize, g_aff, 9usize)
    fe_set_u64(base_j, 18usize, 1u64)
    fe_copy(base_aff, 0usize, g_aff, 0usize)
    fe_copy(base_aff, 9usize, g_aff, 9usize)
    for w in 0usize..52usize {
      if w > 0usize {
        let _okb: bool = pt_to_affine_ws(base_j, 0usize, base_aff, 0usize, ps)
      }
      fe_copy(acc, 0usize, base_aff, 0usize)
      fe_copy(acc, 9usize, base_aff, 9usize)
      fe_set_u64(acc, 18usize, 1u64)
      jac_copy(jpts, w * 432usize, acc, 0usize)
      for i in 1usize..16usize {
        jac_copy(ps, 117usize, acc, 0usize); pt_add_mixed_ps(base_aff, 0usize, ps); jac_copy(nxt, 0usize, ps, 117usize)
        jac_copy(acc, 0usize, nxt, 0usize)
        jac_copy(jpts, (w * 16usize + i) * 27usize, acc, 0usize)
      }
      if w < 51usize {
        jac_copy(ps, 117usize, acc, 0usize); pt_double_ps(ps); jac_copy(base_j, 0usize, ps, 117usize)
      }
    }
    // Montgomery batch inversion of all 832 Z coordinates
    fe_copy(prods, 0usize, jpts, 18usize)
    for idx in 1usize..832usize {
      fe_copy(ps, 0usize, prods, (idx - 1usize) * 9usize)
      fe_copy(ps, 9usize, jpts, idx * 27usize + 18usize)
      fe_mul_in(ps, 0usize, 9usize, 18usize)
      fe_copy(prods, idx * 9usize, ps, 18usize)
    }
    let mut inv = alloc<u64>(9usize) in gr
    fe_inv_or_sqrt(prods, 7479usize, false, inv, 0usize)
    fe_copy(ps, 144usize, inv, 0usize)
    for rev in 0usize..832usize {
      let idx: usize = 831usize - rev
      let joff: usize = idx * 27usize
      if idx > 0usize {
        fe_copy(ps, 9usize, prods, (idx - 1usize) * 9usize)
        fe_mul_in(ps, 144usize, 9usize, 153usize)
        fe_copy(ps, 18usize, jpts, joff + 18usize)
        fe_mul_in(ps, 144usize, 18usize, 144usize)
      } else {
        for k in 0usize..9usize { ps[153usize + k] = ps[144usize + k] }
      }
      fe_sqr_in(ps, 153usize, 162usize)
      fe_mul_in(ps, 162usize, 153usize, 171usize)
      fe_copy(ps, 0usize, jpts, joff)
      fe_mul_in(ps, 0usize, 162usize, 27usize)
      fe_copy(ps, 9usize, jpts, joff + 9usize)
      fe_mul_in(ps, 9usize, 171usize, 36usize)
      let w: usize = idx >> 4usize
      let i: usize = idx & 15usize
      let toff: usize = w * 288usize + i * 18usize
      fe_copy(g_tbl, toff, ps, 27usize)
      fe_copy(g_tbl, toff + 9usize, ps, 36usize)
    }
    // Precompute phi(1G, 3G, 5G, 7G) into g_tbl[14976..15048] for GLV verify
    for i in 0usize..4usize {
      let gi: usize = (2usize * i) * 18usize
      let po: usize = 14976usize + i * 18usize
      fe_mul_beta(g_tbl, gi, inv, 0usize, ps)
      fe_copy(g_tbl, po, inv, 0usize)
      for k in 0usize..9usize { g_tbl[po + 9usize + k] = g_tbl[gi + 9usize + k] }
    }
  }
}

fn scalar_mul_g(k: &[u64], g_tbl: &[u64], out_aff: &mut [u64], ooff: usize) -> bool
  requires k.len() >= 8usize && g_tbl.len() >= 15048usize && out_aff.len() >= ooff + 18usize
{
  region mr {
    let mut acc = alloc<u64>(27usize) in mr
    let mut ps = alloc<u64>(180usize) in mr
    let mut neg_pt = alloc<u64>(18usize) in mr
    for i in 117usize..144usize { ps[i] = 0u64 }
    let mut carry: u64 = 0u64
    for w in 0usize..52usize {
      let bit: usize = w * 5usize
      let limb: usize = bit >> 5usize
      let sh: u64 = (bit & 31usize) as u64
      let mut raw: u64 = (k[limb] >> sh) & 31u64
      if sh > 27u64 && limb < 7usize {
        raw = (raw | (k[limb + 1usize] << (32u64 - sh))) & 31u64
      }
      let val: u64 = raw + carry
      if val == 0u64 {
        carry = 0u64
      } else if val <= 16u64 {
        carry = 0u64
        let goff: usize = w * 288usize + ((val - 1u64) as usize) * 18usize
        if g_tbl.len() >= goff + 18usize {
          pt_add_mixed_ps(g_tbl, goff, ps)
        }
      } else if val < 32u64 {
        carry = 1u64
        pt_add_sgn_ps(g_tbl, w * 288usize + ((31u64 - val) as usize) * 18usize, true, neg_pt, ps)
      } else {
        carry = 1u64
      }
    }
    for i in 0usize..27usize { acc[i] = ps[117usize + i] }
    pt_to_affine_ws(acc, 0usize, out_aff, ooff, ps)
  }
}

fn fe_mul_beta(x: &[u64], xoff: usize, out: &mut [u64], ooff: usize, ps: &mut [u64]) -> ()
  requires x.len() >= xoff + 9usize && out.len() >= ooff + 9usize && ps.len() >= 180usize
{
  fe_copy(ps, 0usize, x, xoff)
  ps[9usize] = 0x119501eeu64; ps[10usize] = 0x9cb6143u64; ps[11usize] = 0x1d626570u64
  ps[12usize] = 0x92ea25u64; ps[13usize] = 0x34e99cfu64; ps[14usize] = 0x3cf561au64
  ps[15usize] = 0x1c41b991u64; ps[16usize] = 0x56caf80u64; ps[17usize] = 0x7ae96au64
  fe_mul_in(ps, 0usize, 9usize, 18usize)
  fe_copy(out, ooff, ps, 18usize)
}

fn sc_glv_sh384(s: &[u64], g: &[u64], out: &mut [u64], ooff: usize, prod: &mut [u64]) -> ()
  requires s.len() >= 8usize && g.len() >= 8usize && out.len() >= ooff + 8usize && prod.len() >= 16usize
{
  for k in 0usize..16usize { prod[k] = 0u64 }
  for i in 0usize..8usize {
    let si: u64 = s[i]
    let mut c: u64 = 0u64
    for j in 0usize..8usize {
      let p: u64 = si * g[j] + prod[i + j] + c
      prod[i + j] = p & MASK32
      c = p >> 32u64
    }
    prod[i + 8usize] = c
  }
  let mut c: u64 = prod[11usize] + 0x80000000u64
  c = c >> 32u64
  for i in 0usize..4usize {
    let v: u64 = prod[12usize + i] + c
    out[ooff + i] = v & MASK32
    c = v >> 32u64
  }
  for i in 4usize..8usize { out[ooff + i] = 0u64 }
  if c != 0u64 { out[ooff + 4usize] = c }
}

fn sc_mul_small_add(a: &[u64], aoff: usize, b: &[u64], acc: &mut [u64]) -> ()
  requires a.len() >= aoff + 8usize && b.len() >= 8usize && acc.len() >= 8usize
{
  for i in 0usize..5usize {
    let ai: u64 = a[aoff + i]
    if ai == 0u64 { continue }
    let mut c: u64 = 0u64
    for j in 0usize..5usize {
      if i + j < 8usize {
        let p: u64 = ai * b[j] + acc[i + j] + c
        acc[i + j] = p & MASK32
        c = p >> 32u64
      }
    }
    let mut k: usize = i + 5usize
    while c != 0u64 && k < 8usize {
      let v: u64 = acc[k] + c
      acc[k] = v & MASK32
      c = v >> 32u64
      k = k + 1usize
    }
  }
}

fn sc_u256_abs_diff(a: &[u64], b: &[u64], out: &mut [u64]) -> i32
  requires a.len() >= 8usize && b.len() >= 8usize && out.len() >= 8usize
{
  let mut ge: bool = true
  for k in 0usize..8usize {
    let i: usize = 7usize - k
    if a[i] < b[i] { ge = false; break }
    if a[i] > b[i] { break }
  }
  let mut br: u64 = 0u64
  for i in 0usize..8usize {
    let ai: u64 = if ge { a[i] } else { b[i] }
    let bi: u64 = (if ge { b[i] } else { a[i] }) + br
    if ai >= bi { out[i] = ai - bi; br = 0u64 }
    else { out[i] = ((1u64 << 32u64) + ai) - bi; br = 1u64 }
  }
  if ge { 0i32 } else { 1i32 }
}

fn sc_glv_split(s: &[u64], k1: &mut [u64], k2: &mut [u64], flags: &mut [i32], prod: &mut [u64], c12: &mut [u64], g: &mut [u64], a1: &mut [u64], sum: &mut [u64], t1: &mut [u64], t2: &mut [u64], tmp: &mut [u64]) -> ()
  requires s.len() >= 8usize && k1.len() >= 8usize && k2.len() >= 8usize && flags.len() >= 2usize && prod.len() >= 16usize && c12.len() >= 16usize && g.len() >= 8usize && a1.len() >= 8usize && sum.len() >= 8usize && t1.len() >= 8usize && t2.len() >= 8usize && tmp.len() >= 8usize
{
  g[0usize] = 0x45dbb031u64; g[1usize] = 0xe893209au64; g[2usize] = 0x71e8ca7fu64; g[3usize] = 0x3daa8a14u64
  g[4usize] = 0x9284eb15u64; g[5usize] = 0xe86c90e4u64; g[6usize] = 0xa7d46bcdu64; g[7usize] = 0x3086d221u64
  sc_glv_sh384(s, g, c12, 0usize, prod)
  g[0usize] = 0x8ac47f71u64; g[1usize] = 0x1571b4aeu64; g[2usize] = 0x9df506c6u64; g[3usize] = 0x221208acu64
  g[4usize] = 0x0abfe4c4u64; g[5usize] = 0x6f547fa9u64; g[6usize] = 0x010e8828u64; g[7usize] = 0xe4437ed6u64
  sc_glv_sh384(s, g, c12, 8usize, prod)
  a1[0usize] = 0x9284eb15u64; a1[1usize] = 0xe86c90e4u64; a1[2usize] = 0xa7d46bcdu64; a1[3usize] = 0x3086d221u64
  for i in 4usize..8usize { a1[i] = 0u64; tmp[i] = 0u64 }
  for i in 0usize..8usize { sum[i] = 0u64; t1[i] = 0u64; t2[i] = 0u64 }
  sc_mul_small_add(c12, 0usize, a1, sum)
  tmp[0usize] = 0x9d44cfd8u64; tmp[1usize] = 0x57c1108du64; tmp[2usize] = 0xa8e2f3f6u64; tmp[3usize] = 0x14ca50f7u64; tmp[4usize] = 1u64
  sc_mul_small_add(c12, 8usize, tmp, sum)
  flags[0usize] = sc_u256_abs_diff(s, sum, k1)
  tmp[0usize] = 0x0abfe4c3u64; tmp[1usize] = 0x6f547fa9u64; tmp[2usize] = 0x010e8828u64; tmp[3usize] = 0xe4437ed6u64; tmp[4usize] = 0u64
  sc_mul_small_add(c12, 0usize, tmp, t1)
  sc_mul_small_add(c12, 8usize, a1, t2)
  flags[1usize] = sc_u256_abs_diff(t1, t2, k2)
}

fn sc_wnaf4_128(s: &[u64], neg_flag: i32, out: &mut [i32], k: &mut [u64]) -> ()
  requires s.len() >= 8usize && out.len() >= 130usize && k.len() >= 6usize
{
  for i in 0usize..130usize { out[i] = 0i32 }
  for i in 0usize..5usize { k[i] = s[i] }
  k[5usize] = 0u64
  let mut i: usize = 0usize
  while i < 130usize {
    let li: usize = i >> 5usize
    let bi: u64 = (i & 31usize) as u64
    if ((k[li] >> bi) & 1u64) != 0u64 {
      let mut win: u64 = (k[li] >> bi) & 15u64
      if bi > 28u64 && li < 5usize {
        win = (win | (k[li + 1usize] << (32u64 - bi))) & 15u64
      }
      let mut d: i32 = win as i32
      if d >= 8i32 { d = d - 16i32 }
      out[i] = if neg_flag != 0i32 { -d } else { d }
      let ad: u64 = (if d < 0i32 { -d } else { d }) as u64
      let sh_v: u64 = ad << bi
      let lo: u64 = sh_v & MASK32
      let mut carry: u64 = sh_v >> 32u64
      if d > 0i32 {
        if k[li] >= lo { k[li] = k[li] - lo }
        else { k[li] = (k[li] + (1u64 << 32u64)) - lo; carry = carry + 1u64 }
        let mut pos: usize = li + 1usize
        while carry != 0u64 && pos < 6usize {
          if k[pos] >= carry { k[pos] = k[pos] - carry; carry = 0u64 }
          else { k[pos] = (k[pos] + (1u64 << 32u64)) - carry; carry = 1u64 }
          pos = pos + 1usize
        }
      } else {
        let mut c: u64 = k[li] + lo
        k[li] = c & MASK32
        c = (c >> 32u64) + carry
        let mut pos: usize = li + 1usize
        while c != 0u64 && pos < 6usize {
          let v: u64 = k[pos] + c
          k[pos] = v & MASK32
          c = v >> 32u64
          pos = pos + 1usize
        }
      }
      i = i + 4usize
    } else {
      i = i + 1usize
    }
  }
}

fn jac_from_g(s1: &[u64], g_tbl: &[u64], out_jac: &mut [u64], ooff: usize) -> bool
  requires s1.len() >= 8usize && g_tbl.len() >= 15048usize && out_jac.len() >= ooff + 27usize
{
  region jr {
    let mut ap = alloc<u64>(18usize) in jr
    if !scalar_mul_g(s1, g_tbl, ap, 0usize) { return false }
    if out_jac.len() < ooff + 9usize || out_jac.len() < (ooff + 9usize) + 9usize || out_jac.len() < (ooff + 18usize) + 9usize { return false }
    fe_copy(out_jac, ooff, ap, 0usize)
    fe_copy(out_jac, ooff + 9usize, ap, 9usize)
    fe_set_u64(out_jac, ooff + 18usize, 1u64)
    true
  }
}

fn shamir_jac(s1: &[u64], s2: &[u64], g_tbl: &[u64], p_aff: &[u64], out_jac: &mut [u64], ooff: usize) -> bool
  requires s1.len() >= 8usize && s2.len() >= 8usize && g_tbl.len() >= 15048usize && p_aff.len() >= 18usize && out_jac.len() >= ooff + 27usize
{
  region mr {
    let mut ps = alloc<u64>(180usize) in mr
    // Precompute 4 odd multiples of P (1P, 3P, 5P, 7P) using only double + mixed add
    let mut pj = alloc<u64>(108usize) in mr
    let mut paff = alloc<u64>(72usize) in mr
    let mut pphi = alloc<u64>(72usize) in mr
    let mut prods = alloc<u64>(27usize) in mr
    let mut p1j = alloc<u64>(27usize) in mr
    let mut p2j = alloc<u64>(27usize) in mr
    let mut nxt = alloc<u64>(27usize) in mr

    fe_copy(p1j, 0usize, p_aff, 0usize)
    fe_copy(p1j, 9usize, p_aff, 9usize)
    fe_set_u64(p1j, 18usize, 1u64)
    jac_copy(pj, 0usize, p1j, 0usize)
    // 2P -> 3P
    jac_copy(ps, 117usize, p1j, 0usize); pt_double_ps(ps); jac_copy(p2j, 0usize, ps, 117usize)
    if fe_is_zero(p2j, 18usize) { return jac_from_g(s1, g_tbl, out_jac, ooff) }
    jac_copy(ps, 117usize, p2j, 0usize); pt_add_mixed_ps(p_aff, 0usize, ps); jac_copy(nxt, 0usize, ps, 117usize)
    if fe_is_zero(nxt, 18usize) { return jac_from_g(s1, g_tbl, out_jac, ooff) }
    jac_copy(pj, 27usize, nxt, 0usize)
    // 4P -> 5P
    jac_copy(ps, 117usize, p2j, 0usize); pt_double_ps(ps); jac_copy(nxt, 0usize, ps, 117usize)
    jac_copy(ps, 117usize, nxt, 0usize); pt_add_mixed_ps(p_aff, 0usize, ps); jac_copy(p2j, 0usize, ps, 117usize)
    if fe_is_zero(p2j, 18usize) { return jac_from_g(s1, g_tbl, out_jac, ooff) }
    jac_copy(pj, 54usize, p2j, 0usize)
    // 6P -> 7P
    jac_copy(ps, 117usize, pj, 27usize); pt_double_ps(ps); jac_copy(nxt, 0usize, ps, 117usize)
    jac_copy(ps, 117usize, nxt, 0usize); pt_add_mixed_ps(p_aff, 0usize, ps); jac_copy(p2j, 0usize, ps, 117usize)
    if fe_is_zero(p2j, 18usize) { return jac_from_g(s1, g_tbl, out_jac, ooff) }
    jac_copy(pj, 81usize, p2j, 0usize)

    fe_copy(paff, 0usize, p_aff, 0usize)
    fe_copy(paff, 9usize, p_aff, 9usize)
    fe_copy(prods, 0usize, pj, 45usize)
    fe_copy(ps, 0usize, prods, 0usize); fe_copy(ps, 9usize, pj, 72usize)
    fe_mul_in(ps, 0usize, 9usize, 18usize); fe_copy(prods, 9usize, ps, 18usize)
    fe_copy(ps, 0usize, prods, 9usize); fe_copy(ps, 9usize, pj, 99usize)
    fe_mul_in(ps, 0usize, 9usize, 18usize); fe_copy(prods, 18usize, ps, 18usize)
    let mut inv = alloc<u64>(9usize) in mr
    fe_inv_or_sqrt(prods, 18usize, false, inv, 0usize)
    fe_copy(ps, 144usize, inv, 0usize)
    for rev in 0usize..3usize {
      let i: usize = 3usize - rev
      let joff: usize = i * 27usize
      if i > 1usize {
        fe_copy(ps, 9usize, prods, (i - 2usize) * 9usize)
        fe_mul_in(ps, 144usize, 9usize, 153usize)
        fe_copy(ps, 18usize, pj, joff + 18usize)
        fe_mul_in(ps, 144usize, 18usize, 144usize)
      } else {
        for k in 0usize..9usize { ps[153usize + k] = ps[144usize + k] }
      }
      fe_sqr_in(ps, 153usize, 162usize)
      fe_mul_in(ps, 162usize, 153usize, 171usize)
      fe_copy(ps, 0usize, pj, joff)
      fe_mul_in(ps, 0usize, 162usize, 27usize)
      fe_copy(ps, 9usize, pj, joff + 9usize)
      fe_mul_in(ps, 9usize, 171usize, 36usize)
      fe_copy(paff, i * 18usize, ps, 27usize)
      fe_copy(paff, i * 18usize + 9usize, ps, 36usize)
    }
    for i in 0usize..4usize {
      fe_mul_beta(paff, i * 18usize, pphi, i * 18usize, ps)
      fe_copy(pphi, i * 18usize + 9usize, paff, i * 18usize + 9usize)
    }

    let mut k1 = alloc<u64>(8usize) in mr
    let mut k2 = alloc<u64>(8usize) in mr
    let mut k3 = alloc<u64>(8usize) in mr
    let mut k4 = alloc<u64>(8usize) in mr
    let mut fl = alloc<i32>(2usize) in mr
    let mut w1 = alloc<i32>(130usize) in mr
    let mut w2 = alloc<i32>(130usize) in mr
    let mut w3 = alloc<i32>(130usize) in mr
    let mut w4 = alloc<i32>(130usize) in mr
    let mut gp = alloc<u64>(16usize) in mr
    let mut gc = alloc<u64>(16usize) in mr
    let mut gg = alloc<u64>(8usize) in mr
    let mut ga = alloc<u64>(8usize) in mr
    let mut gsum = alloc<u64>(8usize) in mr
    let mut gt1 = alloc<u64>(8usize) in mr
    let mut gt2 = alloc<u64>(8usize) in mr
    let mut gtmp = alloc<u64>(8usize) in mr
    sc_glv_split(s1, k1, k2, fl, gp, gc, gg, ga, gsum, gt1, gt2, gtmp)
    sc_wnaf4_128(k1, fl[0usize], w1, gg)
    sc_wnaf4_128(k2, fl[1usize], w2, gg)
    sc_glv_split(s2, k3, k4, fl, gp, gc, gg, ga, gsum, gt1, gt2, gtmp)
    sc_wnaf4_128(k3, fl[0usize], w3, gg)
    sc_wnaf4_128(k4, fl[1usize], w4, gg)

    let mut neg_pt = alloc<u64>(18usize) in mr
    for i in 117usize..144usize { ps[i] = 0u64 }
    for step in 0usize..130usize {
      let i: usize = 129usize - step
      if !fe_is_zero(ps, 135usize) {
        pt_double_ps(ps)
      }
      let d1: i32 = w1[i]
      if d1 != 0i32 {
        let a1: i32 = if d1 < 0i32 { -d1 } else { d1 }
        let g1_off: usize = ((a1 - 1i32) as usize) * 18usize
        if g_tbl.len() >= g1_off + 18usize {
          pt_add_sgn_ps(g_tbl, g1_off, d1 < 0i32, neg_pt, ps)
        }
      }
      let d2: i32 = w2[i]
      if d2 != 0i32 {
        let a2: i32 = if d2 < 0i32 { -d2 } else { d2 }
        let pidx: usize = ((a2 - 1i32) / 2i32) as usize
        let g2_off: usize = 14976usize + pidx * 18usize
        if g_tbl.len() >= g2_off + 18usize {
          pt_add_sgn_ps(g_tbl, g2_off, d2 < 0i32, neg_pt, ps)
        }
      }
      let d3: i32 = w3[i]
      if d3 != 0i32 {
        let a3: i32 = if d3 < 0i32 { -d3 } else { d3 }
        let pidx: usize = ((a3 - 1i32) / 2i32) as usize
        let p3_off: usize = pidx * 18usize
        if paff.len() >= p3_off + 18usize {
          pt_add_sgn_ps(paff, p3_off, d3 < 0i32, neg_pt, ps)
        }
      }
      let d4: i32 = w4[i]
      if d4 != 0i32 {
        let a4: i32 = if d4 < 0i32 { -d4 } else { d4 }
        let pidx: usize = ((a4 - 1i32) / 2i32) as usize
        let p4_off: usize = pidx * 18usize
        if pphi.len() >= p4_off + 18usize {
          pt_add_sgn_ps(pphi, p4_off, d4 < 0i32, neg_pt, ps)
        }
      }
    }
    if fe_is_zero(ps, 135usize) { return false }
    jac_copy(out_jac, ooff, ps, 117usize)
    true
  }
}

// ============================================================================
// Section 6: Point Lift, SEC1 Codec, BIP-340 Schnorr & RFC 6979 ECDSA
// ============================================================================

fn lift_x(x: &[u64], xoff: usize, out_aff: &mut [u64], ooff: usize) -> bool
  requires x.len() >= xoff + 9usize && out_aff.len() >= ooff + 18usize
{
  if fe_ge_p(x, xoff) { return false }
  region lr {
    let mut ps = alloc<u64>(45usize) in lr
    fe_copy(ps, 0usize, x, xoff)
    fe_sqr_in(ps, 0usize, 9usize)          // x^2
    fe_mul_in(ps, 9usize, 0usize, 18usize) // x^3
    fe_set_u64(ps, 27usize, 7u64)
    fe_add_in(ps, 18usize, 27usize, 36usize) // c = x^3 + 7
    let mut y = alloc<u64>(9usize) in lr
    if !fe_inv_or_sqrt(ps, 36usize, true, y, 0usize) { return false }
    if out_aff.len() < ooff + 9usize || out_aff.len() < (ooff + 9usize) + 9usize { return false }
    fe_copy(out_aff, ooff, x, xoff)
    if (y[0usize] & 1u64) != 0u64 {
      fe_neg(y, 0usize, out_aff, ooff + 9usize)
    } else {
      fe_copy(out_aff, ooff + 9usize, y, 0usize)
    }
    true
  }
}

fn sec1_encode_compressed(pt: &[u64], out33: &mut [u8]) -> ()
  requires pt.len() >= 18usize && out33.len() >= 33usize
{
  out33[0usize] = if (pt[9usize] & 1u64) == 0u64 { 2u8 } else { 3u8 }
  fe_to_be(pt, 0usize, out33, 1usize)
}

fn sec1_encode_uncompressed(pt: &[u64], out65: &mut [u8]) -> ()
  requires pt.len() >= 18usize && out65.len() >= 65usize
{
  out65[0usize] = 4u8
  fe_to_be(pt, 0usize, out65, 1usize)
  fe_to_be(pt, 9usize, out65, 33usize)
}

fn sec1_decode(data: &[u8], len: usize, out_aff: &mut [u64]) -> bool
  requires out_aff.len() >= 18usize
{
  if len == 33usize && data.len() >= 33usize {
    let pfx: u8 = data[0usize]
    if pfx != 2u8 && pfx != 3u8 { return false }
    region dr {
      let mut x = alloc<u64>(9usize) in dr
      if !fe_from_be_checked(data, 1usize, x, 0usize) { return false }
      if !lift_x(x, 0usize, out_aff, 0usize) { return false }
      if pfx == 3u8 {
        let mut ny = alloc<u64>(9usize) in dr
        fe_neg(out_aff, 9usize, ny, 0usize)
        fe_copy(out_aff, 9usize, ny, 0usize)
      }
      return true
    }
  }
  if len == 65usize && data.len() >= 65usize {
    if data[0usize] != 4u8 { return false }
    region dr {
      let mut x = alloc<u64>(9usize) in dr
      let mut y = alloc<u64>(9usize) in dr
      if !fe_from_be_checked(data, 1usize, x, 0usize) { return false }
      if !fe_from_be_checked(data, 33usize, y, 0usize) { return false }
      let mut ps = alloc<u64>(54usize) in dr
      fe_copy(ps, 0usize, x, 0usize)
      fe_copy(ps, 9usize, y, 0usize)
      fe_sqr_in(ps, 9usize, 18usize)          // lhs = y^2
      fe_sqr_in(ps, 0usize, 27usize)          // x^2
      fe_mul_in(ps, 27usize, 0usize, 36usize) // x^3
      fe_set_u64(ps, 45usize, 7u64)
      fe_add_in(ps, 36usize, 45usize, 27usize) // rhs = x^3 + 7
      let mut lhs = alloc<u64>(9usize) in dr
      fe_copy(lhs, 0usize, ps, 18usize)
      if !fe_eq(lhs, 0usize, ps, 27usize) { return false }
      fe_copy(out_aff, 0usize, x, 0usize)
      fe_copy(out_aff, 9usize, y, 0usize)
      return true
    }
  }
  false
}

fn schnorr_sign_pk(
  sk32: &[u8], pk_aff: &[u64], msg: &[u8], mlen: usize, aux32: &[u8],
  g_tbl: &[u64], tag_pfx: &[u8], sig64: &mut [u8]
) -> bool
  requires sk32.len() >= 32usize && pk_aff.len() >= 18usize && aux32.len() >= 32usize && g_tbl.len() >= 15048usize && tag_pfx.len() >= 192usize && sig64.len() >= 64usize
{
  region sr {
    let mut d0 = alloc<u64>(8usize) in sr
    sc_from_be(sk32, 0usize, d0)
    if sc_is_zero(d0) || sc_ge_n(d0) { return false }
    let mut d = alloc<u64>(8usize) in sr
    if (pk_aff[9usize] & 1u64) == 0u64 {
      for i in 0usize..8usize { d[i] = d0[i] }
    } else {
      sc_neg(d0, d)
    }
    let mut d_bytes = alloc<u8>(32usize) in sr
    let mut aux_h = alloc<u8>(32usize) in sr
    let mut px_bytes = alloc<u8>(32usize) in sr
    sc_to_be(d, d_bytes, 0usize)
    fe_to_be(pk_aff, 0usize, px_bytes, 0usize)
    tagged_hash(tag_pfx, 0usize, aux32, 32usize, aux_h)

    let mut nbuf = alloc<u8>(64usize + mlen) in sr
    for i in 0usize..32usize { nbuf[i] = d_bytes[i] ^ aux_h[i] }
    for i in 0usize..32usize { nbuf[32usize + i] = px_bytes[i] }
    for i in 0usize..mlen { nbuf[64usize + i] = msg[i] }
    let mut rand_h = alloc<u8>(32usize) in sr
    tagged_hash(tag_pfx, 64usize, nbuf, 64usize + mlen, rand_h)
    let mut k0 = alloc<u64>(8usize) in sr
    sc_from_be(rand_h, 0usize, k0)
    sc_reduce_inplace(k0)
    if sc_is_zero(k0) { return false }

    let mut rpt = alloc<u64>(18usize) in sr
    if !scalar_mul_g(k0, g_tbl, rpt, 0usize) { return false }
    let mut k = alloc<u64>(8usize) in sr
    if (rpt[9usize] & 1u64) == 0u64 {
      for i in 0usize..8usize { k[i] = k0[i] }
    } else {
      sc_neg(k0, k)
    }
    let mut rx_bytes = alloc<u8>(32usize) in sr
    fe_to_be(rpt, 0usize, rx_bytes, 0usize)
    for i in 0usize..32usize { nbuf[i] = rx_bytes[i] }
    let mut e_h = alloc<u8>(32usize) in sr
    tagged_hash(tag_pfx, 128usize, nbuf, 64usize + mlen, e_h)
    let mut e = alloc<u64>(8usize) in sr
    sc_from_be(e_h, 0usize, e)
    sc_reduce_inplace(e)
    let mut ed = alloc<u64>(8usize) in sr
    let mut s = alloc<u64>(8usize) in sr
    sc_mul(e, d, ed)
    sc_add(k, ed, s)
    for i in 0usize..32usize { sig64[i] = rx_bytes[i] }
    sc_to_be(s, sig64, 32usize)
    true
  }
}

fn schnorr_sign(
  sk32: &[u8], msg: &[u8], mlen: usize, aux32: &[u8],
  g_tbl: &[u64], tag_pfx: &[u8], sig64: &mut [u8]
) -> bool
  requires sk32.len() >= 32usize && aux32.len() >= 32usize && g_tbl.len() >= 15048usize && tag_pfx.len() >= 192usize && sig64.len() >= 64usize
{
  region sr {
    let mut d0 = alloc<u64>(8usize) in sr
    sc_from_be(sk32, 0usize, d0)
    if sc_is_zero(d0) || sc_ge_n(d0) { return false }
    let mut pt = alloc<u64>(18usize) in sr
    if !scalar_mul_g(d0, g_tbl, pt, 0usize) { return false }
    schnorr_sign_pk(sk32, pt, msg, mlen, aux32, g_tbl, tag_pfx, sig64)
  }
}

fn schnorr_verify(
  pk32: &[u8], msg: &[u8], mlen: usize, sig64: &[u8],
  g_tbl: &[u64], tag_pfx: &[u8]
) -> bool
  requires pk32.len() >= 32usize && sig64.len() >= 64usize && g_tbl.len() >= 15048usize && tag_pfx.len() >= 192usize
{
  region vr {
    let mut px = alloc<u64>(9usize) in vr
    if !fe_from_be_checked(pk32, 0usize, px, 0usize) { return false }
    let mut p_aff = alloc<u64>(18usize) in vr
    if !lift_x(px, 0usize, p_aff, 0usize) { return false }
    let mut r_fe = alloc<u64>(9usize) in vr
    if !fe_from_be_checked(sig64, 0usize, r_fe, 0usize) { return false }
    let mut s = alloc<u64>(8usize) in vr
    sc_from_be(sig64, 32usize, s)
    if sc_ge_n(s) { return false }

    let mut cbuf = alloc<u8>(64usize + mlen) in vr
    for i in 0usize..32usize { cbuf[i] = sig64[i] }
    for i in 0usize..32usize { cbuf[32usize + i] = pk32[i] }
    for i in 0usize..mlen { cbuf[64usize + i] = msg[i] }
    let mut e_h = alloc<u8>(32usize) in vr
    tagged_hash(tag_pfx, 128usize, cbuf, 64usize + mlen, e_h)
    let mut e = alloc<u64>(8usize) in vr
    let mut neg_e = alloc<u64>(8usize) in vr
    sc_from_be(e_h, 0usize, e)
    sc_reduce_inplace(e)
    sc_neg(e, neg_e)

    let mut jac = alloc<u64>(27usize) in vr
    if !shamir_jac(s, neg_e, g_tbl, p_aff, jac, 0usize) { return false }
    let mut rpt = alloc<u64>(18usize) in vr
    let mut ps = alloc<u64>(180usize) in vr
    if !pt_to_affine_ws(jac, 0usize, rpt, 0usize, ps) { return false }
    if (rpt[9usize] & 1u64) != 0u64 { return false }
    fe_eq(rpt, 0usize, r_fe, 0usize)
  }
}

fn ecdsa_sign(sk32: &[u8], msg: &[u8], mlen: usize, g_tbl: &[u64], sig64: &mut [u8]) -> bool
  requires sk32.len() >= 32usize && g_tbl.len() >= 15048usize && sig64.len() >= 64usize
{
  region er {
    let mut x = alloc<u64>(8usize) in er
    sc_from_be(sk32, 0usize, x)
    if sc_is_zero(x) || sc_ge_n(x) { return false }
    let mut h1 = alloc<u8>(32usize) in er
    sha256(msg, mlen, h1, 0usize)
    let mut z = alloc<u64>(8usize) in er
    sc_from_be(h1, 0usize, z)
    sc_reduce_inplace(z)
    let mut bx = alloc<u8>(32usize) in er
    let mut bh = alloc<u8>(32usize) in er
    sc_to_be(x, bx, 0usize)
    sc_to_be(z, bh, 0usize)

    let mut v = alloc<u8>(32usize) in er
    let mut k_mac = alloc<u8>(32usize) in er
    let mut next_k = alloc<u8>(32usize) in er
    let mut next_v = alloc<u8>(32usize) in er
    for i in 0usize..32usize { v[i] = 1u8; k_mac[i] = 0u8 }

    let mut drbg = alloc<u8>(97usize) in er
    for i in 0usize..32usize { drbg[i] = v[i] }
    drbg[32usize] = 0u8
    for i in 0usize..32usize { drbg[33usize + i] = bx[i] }
    for i in 0usize..32usize { drbg[65usize + i] = bh[i] }
    hmac_sha256_key32(k_mac, drbg, 97usize, next_k)
    copy_bytes(k_mac, 0usize, next_k, 0usize, 32usize)
    hmac_sha256_key32(k_mac, v, 32usize, next_v)
    copy_bytes(v, 0usize, next_v, 0usize, 32usize)

    copy_bytes(drbg, 0usize, v, 0usize, 32usize)
    drbg[32usize] = 1u8
    hmac_sha256_key32(k_mac, drbg, 97usize, next_k)
    copy_bytes(k_mac, 0usize, next_k, 0usize, 32usize)
    hmac_sha256_key32(k_mac, v, 32usize, next_v)
    copy_bytes(v, 0usize, next_v, 0usize, 32usize)

    let mut k = alloc<u64>(8usize) in er
    let mut rpt = alloc<u64>(18usize) in er
    let mut rx_b = alloc<u8>(32usize) in er
    let mut r = alloc<u64>(8usize) in er
    let mut k_inv = alloc<u64>(8usize) in er
    let mut rx_sc = alloc<u64>(8usize) in er
    let mut zrx = alloc<u64>(8usize) in er
    let mut s = alloc<u64>(8usize) in er
    let mut s_low = alloc<u64>(8usize) in er
    let mut upd = alloc<u8>(33usize) in er

    for _tries in 0usize..100usize {
      hmac_sha256_key32(k_mac, v, 32usize, next_v)
      copy_bytes(v, 0usize, next_v, 0usize, 32usize)
      sc_from_be(v, 0usize, k)
      if !sc_is_zero(k) && !sc_ge_n(k) {
        if scalar_mul_g(k, g_tbl, rpt, 0usize) {
          fe_to_be(rpt, 0usize, rx_b, 0usize)
          sc_from_be(rx_b, 0usize, r)
          sc_reduce_inplace(r)
          if !sc_is_zero(r) {
            sc_inv(k, k_inv)
            sc_mul(r, x, rx_sc)
            sc_add(z, rx_sc, zrx)
            sc_mul(k_inv, zrx, s)
            if !sc_is_zero(s) {
              if sc_is_high(s) {
                sc_neg(s, s_low)
                sc_to_be(r, sig64, 0usize)
                sc_to_be(s_low, sig64, 32usize)
              } else {
                sc_to_be(r, sig64, 0usize)
                sc_to_be(s, sig64, 32usize)
              }
              return true
            }
          }
        }
      }
      copy_bytes(upd, 0usize, v, 0usize, 32usize)
      upd[32usize] = 0u8
      hmac_sha256_key32(k_mac, upd, 33usize, next_k)
      copy_bytes(k_mac, 0usize, next_k, 0usize, 32usize)
      hmac_sha256_key32(k_mac, v, 32usize, next_v)
      copy_bytes(v, 0usize, next_v, 0usize, 32usize)
    }
    false
  }
}

fn ecdsa_verify(pk_sec1: &[u8], pk_len: usize, msg: &[u8], mlen: usize, sig64: &[u8], g_tbl: &[u64]) -> bool
  requires sig64.len() >= 64usize && g_tbl.len() >= 15048usize
{
  region vr {
    let mut q_aff = alloc<u64>(18usize) in vr
    if !sec1_decode(pk_sec1, pk_len, q_aff) { return false }
    let mut r = alloc<u64>(8usize) in vr
    let mut s = alloc<u64>(8usize) in vr
    sc_from_be(sig64, 0usize, r)
    sc_from_be(sig64, 32usize, s)
    if sc_is_zero(r) || sc_ge_n(r) { return false }
    if sc_is_zero(s) || sc_ge_n(s) { return false }
    if sc_is_high(s) { return false }

    let mut h1 = alloc<u8>(32usize) in vr
    sha256(msg, mlen, h1, 0usize)
    let mut z = alloc<u64>(8usize) in vr
    sc_from_be(h1, 0usize, z)
    sc_reduce_inplace(z)
    let mut w = alloc<u64>(8usize) in vr
    let mut u1 = alloc<u64>(8usize) in vr
    let mut u2 = alloc<u64>(8usize) in vr
    sc_inv(s, w)
    sc_mul(z, w, u1)
    sc_mul(r, w, u2)

    let mut rpt = alloc<u64>(27usize) in vr
    if !shamir_jac(u1, u2, g_tbl, q_aff, rpt, 0usize) { return false }
    // Verify R.x / Z^2 == r (mod n) in Jacobian coordinates (skip fe_inv_or_sqrt)
    let mut ps = alloc<u64>(36usize) in vr
    fe_copy(ps, 0usize, rpt, 18usize)
    fe_sqr_in(ps, 0usize, 9usize) // Z^2
    let mut r_fe = alloc<u64>(9usize) in vr
    let _rfok: bool = fe_from_be_checked(sig64, 0usize, r_fe, 0usize)
    fe_copy(ps, 18usize, r_fe, 0usize)
    fe_mul_in(ps, 18usize, 9usize, 27usize) // r * Z^2
    if fe_eq(rpt, 0usize, ps, 27usize) { return true }
    // Rare case: R.x == r + n (only possible when r < p - n)
    let mut rn_b = alloc<u8>(32usize) in vr
    let mut rn = alloc<u64>(8usize) in vr
    let mut n_sc = alloc<u64>(8usize) in vr
    for i in 0usize..8usize { n_sc[i] = sc_n_limb(i) }
    let mut c: u64 = 0u64
    for i in 0usize..8usize {
      c = c + r[i] + n_sc[i]
      rn[i] = c & MASK32
      c = c >> 32u64
    }
    if c != 0u64 { return false }
    sc_to_be(rn, rn_b, 0usize)
    if !fe_from_be_checked(rn_b, 0usize, r_fe, 0usize) { return false }
    fe_copy(ps, 18usize, r_fe, 0usize)
    fe_mul_in(ps, 18usize, 9usize, 27usize)
    fe_eq(rpt, 0usize, ps, 27usize)
  }
}

// ============================================================================
// Section 7: Deterministic Batch Verification (Serial & 15c par for)
// ============================================================================

fn write_dec_to_buf(v_in: usize, out: &mut [u8], off: usize) -> usize {
  if v_in == 0usize {
    out[off] = 48u8
    return 1usize
  }
  region dr {
    let mut tmp = alloc<u8>(24usize) in dr
    let mut v: usize = v_in
    let mut n: usize = 0usize
    while v > 0usize && n < 20usize {
      tmp[n] = (48usize + (v % 10usize)) as u8
      v = v / 10usize
      n = n + 1usize
    }
    for i in 0usize..n { out[off + i] = tmp[n - 1usize - i] }
    n
  }
}

fn derive_item(idx: usize, g_tbl: &[u64], tag_pfx: &[u8], seed_pfx: &[u8], ok_out: &mut [u64]) -> u64
  requires g_tbl.len() >= 15048usize && tag_pfx.len() >= 192usize && seed_pfx.len() >= 22usize && ok_out.len() >= 1usize
{
  region br {
    let plen: usize = 22usize
    let mut seed = alloc<u8>(64usize) in br
    for i in 0usize..plen { seed[i] = seed_pfx[i] }
    let dlen: usize = write_dec_to_buf(idx, seed, plen)
    let slen: usize = plen + dlen

    let mut sk_raw = alloc<u8>(32usize) in br
    sha256(seed, slen, sk_raw, 0usize)
    let mut sk_sc = alloc<u64>(8usize) in br
    sc_from_be(sk_raw, 0usize, sk_sc)
    // Reduce mod (N - 1), then + 1
    let mut nm1 = alloc<u64>(8usize) in br
    for i in 0usize..8usize { nm1[i] = sc_n_limb(i) }
    nm1[0usize] = nm1[0usize] - 1u64
    let mut ge: bool = true
    for k in 0usize..8usize {
      let i: usize = 7usize - k
      if sk_sc[i] < nm1[i] { ge = false; break }
      if sk_sc[i] > nm1[i] { ge = true; break }
    }
    if ge {
      let mut borrow: u64 = 0u64
      for i in 0usize..8usize {
        let ai: u64 = sk_sc[i]
        let bi: u64 = nm1[i] + borrow
        if ai >= bi { sk_sc[i] = ai - bi; borrow = 0u64 }
        else { sk_sc[i] = ((1u64 << 32u64) + ai) - bi; borrow = 1u64 }
      }
    }
    let mut c: u64 = 1u64
    for i in 0usize..8usize {
      c = c + sk_sc[i]
      sk_sc[i] = c & MASK32
      c = c >> 32u64
    }
    let mut sk32 = alloc<u8>(32usize) in br
    sc_to_be(sk_sc, sk32, 0usize)

    let mut mbuf = alloc<u8>(68usize) in br
    let mut abuf = alloc<u8>(68usize) in br
    mbuf[0usize] = 77u8; mbuf[1usize] = 83u8; mbuf[2usize] = 71u8; mbuf[3usize] = 45u8
    abuf[0usize] = 65u8; abuf[1usize] = 85u8; abuf[2usize] = 88u8; abuf[3usize] = 45u8
    for i in 0usize..slen { mbuf[4usize + i] = seed[i]; abuf[4usize + i] = seed[i] }
    let mut msg = alloc<u8>(32usize) in br
    let mut aux = alloc<u8>(32usize) in br
    sha256(mbuf, 4usize + slen, msg, 0usize)
    sha256(abuf, 4usize + slen, aux, 0usize)

    let mut pt = alloc<u64>(18usize) in br
    let _gok: bool = scalar_mul_g(sk_sc, g_tbl, pt, 0usize)
    let mut sig = alloc<u8>(64usize) in br
    let mut h: u64 = 14695981039346656037u64
    let mut ok: u64 = 0u64
    if (idx & 1usize) == 0usize {
      let mut pk = alloc<u8>(32usize) in br
      fe_to_be(pt, 0usize, pk, 0usize)
      let s_ok: bool = schnorr_sign_pk(sk32, pt, msg, 32usize, aux, g_tbl, tag_pfx, sig)
      if s_ok && schnorr_verify(pk, msg, 32usize, sig, g_tbl, tag_pfx) { ok = 1u64 }
      h = fnv1a_bytes(pk, 0usize, 32usize, h)
      if s_ok { h = fnv1a_bytes(sig, 0usize, 64usize, h) }
    } else {
      let mut pk = alloc<u8>(33usize) in br
      sec1_encode_compressed(pt, pk)
      let s_ok: bool = ecdsa_sign(sk32, msg, 32usize, g_tbl, sig)
      if s_ok && ecdsa_verify(pk, 33usize, msg, 32usize, sig, g_tbl) { ok = 1u64 }
      h = fnv1a_bytes(pk, 0usize, 33usize, h)
      if s_ok { h = fnv1a_bytes(sig, 0usize, 64usize, h) }
    }
    h = fnv1a_mix_u64(h, ok)
    ok_out[0usize] = ok
    h
  }
}

fn bench_items_par(
  count: usize, g_tbl: &[u64], tag_pfx: &[u8], seed_pfx: &[u8],
  hashes: &mut [u64], oks: &mut [u64]
) -> ()
  requires g_tbl.len() >= 15048usize && tag_pfx.len() >= 192usize && seed_pfx.len() >= 22usize && hashes.len() >= count * 8usize && oks.len() >= count * 8usize
{
#tile(150)
  par for idx in 0usize..count {
    let slot: usize = idx * 8usize
    region wr {
      let mut ok_c = alloc<u64>(1usize) in wr
      let h: u64 = derive_item(idx, g_tbl, tag_pfx, seed_pfx, ok_c)
      hashes[slot] = h
      oks[slot] = ok_c[0usize]
    }
  }
}

// ============================================================================
// Section 8: Pure-Phase 1600x900 RGBA8 DEFLATE Phase Quantum Dashboard PNG
// ============================================================================

fn init_crc32_table(tbl: &mut [u32]) -> () {
  for i in 0usize..256usize {
    let mut c: u32 = i as u32
    for _j in 0usize..8usize {
      let mut cs: u32 = c >> 1u32
      if (c & 1u32) != 0u32 { c = 0xedb88320u32 ^ cs }
      else { c = cs }
    }
    tbl[i] = c
  }
}

fn crc32_range(tbl: &[u32], buf: &[u8], start: usize, end: usize) -> u32 {
  let mut c: u32 = 0xffffffffu32
  for i in start..end {
    let idx: usize = ((c ^ (buf[i] as u32)) & 255u32) as usize
    let cs: u32 = c >> 8u32
    c = tbl[idx] ^ cs
  }
  c ^ 0xffffffffu32
}

fn png_adler32(buf: &[u8], len: usize) -> u32 {
  let mut s1: u32 = 1u32
  let mut s2: u32 = 0u32
  let mut i: usize = 0usize
  while i < len {
    let mut chunk: usize = len - i
    if chunk > 5552usize { chunk = 5552usize }
    for _k in 0usize..chunk {
      s1 = s1 + (buf[i] as u32)
      s2 = s2 + s1
      i = i + 1usize
    }
    s1 = s1 % 65521u32
    s2 = s2 % 65521u32
  }
  (s2 << 16u32) | s1
}

fn png_bitrev(v: u32, n: u32) -> u32 {
  let mut r: u32 = 0u32
  let mut x: u32 = v
  for _i in 0u32..n {
    r = (r << 1u32) | (x & 1u32)
    x = x >> 1u32
  }
  r
}

fn png_bw_put(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nb: &mut [u32], val: u32, n: u32) -> () {
  if pos.len() >= 1usize && acc.len() >= 1usize && nb.len() >= 1usize {
    acc[0usize] = acc[0usize] | ((val as u64) << (nb[0usize] as u64))
    nb[0usize] = nb[0usize] + n
    while nb[0usize] >= 8u32 {
      let p: usize = pos[0usize]
      if p < out.len() {
        out[p] = (acc[0usize] & 255u64) as u8
      }
      pos[0usize] = p + 1usize
      acc[0usize] = acc[0usize] >> 8u64
      nb[0usize] = nb[0usize] - 8u32
    }
  }
}

fn deflate_emit_lit(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nb: &mut [u32], sym: u32) -> () {
  if sym <= 143u32 {
    png_bw_put(out, pos, acc, nb, png_bitrev(48u32 + sym, 8u32), 8u32)
  } else if sym <= 255u32 {
    png_bw_put(out, pos, acc, nb, png_bitrev(400u32 + (sym - 144u32), 9u32), 9u32)
  } else if sym <= 279u32 {
    png_bw_put(out, pos, acc, nb, png_bitrev(sym - 256u32, 7u32), 7u32)
  } else {
    png_bw_put(out, pos, acc, nb, png_bitrev(192u32 + (sym - 280u32), 8u32), 8u32)
  }
}

fn deflate_emit_match(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nb: &mut [u32], mlen: usize, dist: usize) -> () {
  let l_base = [
    3usize, 4usize, 5usize, 6usize, 7usize, 8usize, 9usize, 10usize,
    11usize, 13usize, 15usize, 17usize, 19usize, 23usize, 27usize, 31usize,
    35usize, 43usize, 51usize, 59usize, 67usize, 83usize, 99usize, 115usize,
    131usize, 163usize, 195usize, 227usize, 258usize
  ]
  let l_ext = [
    0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32,
    1u32, 1u32, 1u32, 1u32, 2u32, 2u32, 2u32, 2u32,
    3u32, 3u32, 3u32, 3u32, 4u32, 4u32, 4u32, 4u32,
    5u32, 5u32, 5u32, 5u32, 0u32
  ]
  let d_base = [
    1usize, 2usize, 3usize, 4usize, 5usize, 7usize, 9usize, 13usize,
    17usize, 25usize, 33usize, 49usize, 65usize, 97usize, 129usize, 193usize,
    257usize, 385usize, 513usize, 769usize, 1025usize, 1537usize, 2049usize, 3073usize,
    4097usize, 6145usize, 8193usize, 12289usize, 16385usize, 24577usize
  ]
  let d_ext = [
    0u32, 0u32, 0u32, 0u32, 1u32, 1u32, 2u32, 2u32,
    3u32, 3u32, 4u32, 4u32, 5u32, 5u32, 6u32, 6u32,
    7u32, 7u32, 8u32, 8u32, 9u32, 9u32, 10u32, 10u32,
    11u32, 11u32, 12u32, 12u32, 13u32, 13u32
  ]
  let mut li: usize = 28usize
  for i in 0usize..28usize {
    if mlen >= l_base[i] && mlen < l_base[i + 1usize] { li = i; break }
  }
  deflate_emit_lit(out, pos, acc, nb, 257u32 + (li as u32))
  if l_ext[li] > 0u32 { png_bw_put(out, pos, acc, nb, (mlen - l_base[li]) as u32, l_ext[li]) }
  let mut di: usize = 29usize
  for i in 0usize..29usize {
    if dist >= d_base[i] && dist < d_base[i + 1usize] { di = i; break }
  }
  png_bw_put(out, pos, acc, nb, png_bitrev(di as u32, 5u32), 5u32)
  if d_ext[di] > 0u32 { png_bw_put(out, pos, acc, nb, (dist - d_base[di]) as u32, d_ext[di]) }
}

fn encode_png_rgba8(rgba: &[u8], w: usize, h: usize, crc_tbl: &[u32], out: &mut [u8]) -> i64 {
  let stride: usize = w * 4usize
  let raw_len: usize = h * (stride + 1usize)
  region pr {
    let mut raw = alloc<u8>(raw_len) in pr
    for y in 0usize..h {
      let row_off: usize = y * (stride + 1usize)
      if row_off < raw.len() { raw[row_off] = 0u8 }
      let src_off: usize = y * stride
      for x in 0usize..stride {
        let rx: usize = row_off + 1usize + x
        let sx: usize = src_off + x
        if rx < raw.len() && sx < rgba.len() { raw[rx] = rgba[sx] }
      }
    }
    let adler: u32 = png_adler32(raw, raw_len)
    let mut zbuf = alloc<u8>(raw_len + 65536usize) in pr
    let mut zpos = alloc<usize>(1usize) in pr
    let mut acc = alloc<u64>(1usize) in pr
    let mut nb = alloc<u32>(1usize) in pr
    zbuf[0usize] = 0x78u8; zbuf[1usize] = 0x01u8
    zpos[0usize] = 2usize; acc[0usize] = 0u64; nb[0usize] = 0u32
    png_bw_put(zbuf, zpos, acc, nb, 1u32, 1u32)
    png_bw_put(zbuf, zpos, acc, nb, 1u32, 2u32)

    let row_step: usize = stride + 1usize
    let mut i: usize = 0usize
    while i < raw_len {
      let mut best_len: usize = 0usize
      let mut best_dist: usize = 0usize
      if i >= 4usize {
        let mut l4: usize = 0usize
        while l4 < 258usize {
          let ia: usize = i + l4
          let ib: usize = i - 4usize + l4
          if ia < raw_len && ia < raw.len() && ib < raw.len() && raw[ia] == raw[ib] { l4 = l4 + 1usize } else { break }
        }
        if l4 >= 3usize { best_len = l4; best_dist = 4usize }
      }
      if best_len < 258usize && i >= row_step {
        let mut lr: usize = 0usize
        while lr < 258usize {
          let ia: usize = i + lr
          let ib: usize = i - row_step + lr
          if ia < raw_len && ia < raw.len() && ib < raw.len() && raw[ia] == raw[ib] { lr = lr + 1usize } else { break }
        }
        if lr > best_len && lr >= 3usize { best_len = lr; best_dist = row_step }
      }
      if best_len < 258usize && i >= 1usize {
        let mut l1: usize = 0usize
        while l1 < 258usize {
          let ia: usize = i + l1
          let ib: usize = i - 1usize + l1
          if ia < raw_len && ia < raw.len() && ib < raw.len() && raw[ia] == raw[ib] { l1 = l1 + 1usize } else { break }
        }
        if l1 > best_len && l1 >= 3usize { best_len = l1; best_dist = 1usize }
      }
      if best_len >= 3usize {
        deflate_emit_match(zbuf, zpos, acc, nb, best_len, best_dist)
        i = i + best_len
      } else {
        deflate_emit_lit(zbuf, zpos, acc, nb, if i < raw.len() { raw[i] as u32 } else { return -1i64 })
        i = i + 1usize
      }
    }
    deflate_emit_lit(zbuf, zpos, acc, nb, 256u32)
    if nb[0usize] > 0u32 {
      let zp: usize = zpos[0usize]
      if zp < zbuf.len() { zbuf[zp] = (acc[0usize] & 255u64) as u8 }
      else { return -1i64 }
      zpos[0usize] = zp + 1usize
    }
    write_u32_be(zbuf, zpos[0usize], adler)
    let zlen: usize = zpos[0usize] + 4usize

    let sig = [137u8, 80u8, 78u8, 71u8, 13u8, 10u8, 26u8, 10u8]
    for k in 0usize..8usize {
      if k < out.len() { out[k] = sig[k] } else { return -1i64 }
    }
    let mut p: usize = 8usize
    // IHDR
    if p + 25usize > out.len() { return -1i64 }
    write_u32_be(out, p, 13u32); p = p + 4usize
    let ihdr_s: usize = p
    let p1: usize = p + 1usize; let p2: usize = p + 2usize; let p3: usize = p + 3usize
    if p < out.len() && p1 < out.len() && p2 < out.len() && p3 < out.len() {
      out[p] = 73u8; out[p1] = 72u8; out[p2] = 68u8; out[p3] = 82u8
    } else { return -1i64 }
    p = p + 4usize
    write_u32_be(out, p, w as u32); p = p + 4usize
    write_u32_be(out, p, h as u32); p = p + 4usize
    let q1: usize = p + 1usize; let q2: usize = p + 2usize; let q3: usize = p + 3usize; let q4: usize = p + 4usize
    if p < out.len() && q1 < out.len() && q2 < out.len() && q3 < out.len() && q4 < out.len() {
      out[p] = 8u8; out[q1] = 6u8; out[q2] = 0u8; out[q3] = 0u8; out[q4] = 0u8
    } else { return -1i64 }
    p = p + 5usize
    write_u32_be(out, p, crc32_range(crc_tbl, out, ihdr_s, p)); p = p + 4usize
    // IDAT
    if p + 12usize + zlen > out.len() { return -1i64 }
    write_u32_be(out, p, zlen as u32); p = p + 4usize
    let idat_s: usize = p
    let r1: usize = p + 1usize; let r2: usize = p + 2usize; let r3: usize = p + 3usize
    if p < out.len() && r1 < out.len() && r2 < out.len() && r3 < out.len() {
      out[p] = 73u8; out[r1] = 68u8; out[r2] = 65u8; out[r3] = 84u8
    } else { return -1i64 }
    p = p + 4usize
    for k in 0usize..zlen {
      let pk: usize = p + k
      if pk < out.len() && k < zbuf.len() { out[pk] = zbuf[k] } else { return -1i64 }
    }
    p = p + zlen
    write_u32_be(out, p, crc32_range(crc_tbl, out, idat_s, p)); p = p + 4usize
    // IEND
    if p + 12usize > out.len() { return -1i64 }
    write_u32_be(out, p, 0u32); p = p + 4usize
    let iend_s: usize = p
    let s1: usize = p + 1usize; let s2: usize = p + 2usize; let s3: usize = p + 3usize
    if p < out.len() && s1 < out.len() && s2 < out.len() && s3 < out.len() {
      out[p] = 73u8; out[s1] = 69u8; out[s2] = 78u8; out[s3] = 68u8
    } else { return -1i64 }
    p = p + 4usize
    write_u32_be(out, p, crc32_range(crc_tbl, out, iend_s, p)); p = p + 4usize
    p as i64
  }
}

fn px_set(img: &mut [u8], w: usize, h: usize, x: i64, y: i64, r: u8, g: u8, b: u8) -> () {
  if x < 0i64 || y < 0i64 || (x as usize) >= w || (y as usize) >= h { return }
  let o: usize = ((y as usize) * w + (x as usize)) * 4usize
  let o1: usize = o + 1usize; let o2: usize = o + 2usize; let o3: usize = o + 3usize
  if o < img.len() && o1 < img.len() && o2 < img.len() && o3 < img.len() {
    img[o] = r; img[o1] = g; img[o2] = b; img[o3] = 255u8
  }
}

fn px_blend(img: &mut [u8], w: usize, h: usize, x: i64, y: i64, r: u8, g: u8, b: u8, a: u32) -> () {
  if x < 0i64 || y < 0i64 || (x as usize) >= w || (y as usize) >= h { return }
  let o: usize = ((y as usize) * w + (x as usize)) * 4usize
  let o1: usize = o + 1usize; let o2: usize = o + 2usize; let o3: usize = o + 3usize
  if o < img.len() && o1 < img.len() && o2 < img.len() && o3 < img.len() {
    let ia: u32 = 255u32 - a
    img[o] = (((img[o] as u32) * ia + (r as u32) * a) / 255u32) as u8
    img[o1] = (((img[o1] as u32) * ia + (g as u32) * a) / 255u32) as u8
    img[o2] = (((img[o2] as u32) * ia + (b as u32) * a) / 255u32) as u8
    img[o3] = 255u8
  }
}

fn fill_rect(img: &mut [u8], w: usize, h: usize, x0: i64, y0: i64, rw: i64, rh: i64, r: u8, g: u8, b: u8) -> () {
  for dy in 0i64..rh {
    for dx in 0i64..rw { px_set(img, w, h, x0 + dx, y0 + dy, r, g, b) }
  }
}

fn stroke_rect(img: &mut [u8], w: usize, h: usize, x0: i64, y0: i64, rw: i64, rh: i64, r: u8, g: u8, b: u8) -> () {
  for dx in 0i64..rw {
    px_set(img, w, h, x0 + dx, y0, r, g, b)
    px_set(img, w, h, x0 + dx, y0 + rh - 1i64, r, g, b)
  }
  for dy in 0i64..rh {
    px_set(img, w, h, x0, y0 + dy, r, g, b)
    px_set(img, w, h, x0 + rw - 1i64, y0 + dy, r, g, b)
  }
}

fn draw_line(img: &mut [u8], w: usize, h: usize, x0: i64, y0: i64, x1: i64, y1: i64, r: u8, g: u8, b: u8, thick: i64) -> () {
  let mut dx: i64 = x1 - x0
  if dx < 0i64 { dx = -dx }
  let mut dy: i64 = y1 - y0
  if dy < 0i64 { dy = -dy }
  let steps: i64 = if dx > dy { dx } else { dy }
  if steps == 0i64 {
    fill_rect(img, w, h, x0 - thick, y0 - thick, thick * 2i64 + 1i64, thick * 2i64 + 1i64, r, g, b)
    return
  }
  for s in 0i64..(steps + 1i64) {
    let px: i64 = x0 + ((x1 - x0) * s) / steps
    let py: i64 = y0 + ((y1 - y0) * s) / steps
    for oy in (-thick)..(thick + 1i64) {
      for ox in (-thick)..(thick + 1i64) { px_set(img, w, h, px + ox, py + oy, r, g, b) }
    }
  }
}

fn draw_circle(img: &mut [u8], w: usize, h: usize, cx: i64, cy: i64, rad: i64, r: u8, g: u8, b: u8) -> () {
  let rr: i64 = rad * rad
  for dy in (-rad)..(rad + 1i64) {
    for dx in (-rad)..(rad + 1i64) {
      if dx * dx + dy * dy <= rr { px_set(img, w, h, cx + dx, cy + dy, r, g, b) }
    }
  }
}

fn glyph_bits(ch: u8) -> u64 {
  if ch >= 65u8 && ch <= 90u8 {
    let az = [
      18842895918u64, 32801506878u64, 15620129326u64, 32801080894u64, 33840644639u64,
      17734517279u64, 15621407278u64, 18842895921u64, 15170932878u64, 13507823687u64,
      18879369809u64, 33840185872u64, 18842572657u64, 18842507057u64, 15621211694u64,
      17734518334u64, 14585218606u64, 18879563326u64, 32247333391u64, 4433514655u64,
      15621211697u64, 4648912433u64, 19182306865u64, 18834663985u64, 4433521201u64,
      33831389247u64
    ]
    return az[(ch - 65u8) as usize]
  }
  if ch >= 48u8 && ch <= 57u8 {
    let dg = [
      15629733422u64, 15170933124u64, 33831454254u64, 32247317566u64, 2247698626u64,
      15603923487u64, 15621224974u64, 8866891839u64, 15621113390u64, 15067498030u64
    ]
    return dg[(ch - 48u8) as usize]
  }
  if ch == 45u8 { return 1015808u64 }
  if ch == 43u8 { return 139432064u64 }
  if ch == 61u8 { return 32537600u64 }
  if ch == 47u8 { return 17456826433u64 }
  if ch == 58u8 { return 138416256u64 }
  if ch == 46u8 { return 13287555072u64 }
  if ch == 40u8 { return 2290360450u64 }
  if ch == 41u8 { return 8726317192u64 }
  if ch == 91u8 { return 15309480206u64 }
  if ch == 93u8 { return 15101659214u64 }
  if ch == 94u8 { return 17732u64 }
  if ch == 62u8 { return 8726284424u64 }
  if ch == 60u8 { return 2290622594u64 }
  if ch == 42u8 { return 720353952u64 }
  if ch == 124u8 { return 4433514628u64 }
  if ch == 95u8 { return 33285996544u64 }
  if ch == 44u8 { return 8724152320u64 }
  if ch == 38u8 { return 14584926796u64 }
  if ch == 33u8 { return 4299296900u64 }
  0u64
}

fn glyph_row(ch: u8, row: usize) -> u8 {
  ((glyph_bits(ch) >> ((row * 5usize) as u64)) & 31u64) as u8
}

fn draw_text(img: &mut [u8], w: usize, h: usize, x0: i64, y0: i64, s: str, scale: i64, r: u8, g: u8, b: u8) -> () {
  let n: usize = s.len()
  for i in 0usize..n {
    let mut ch: u8 = str_byte(s, i)
    if ch >= 97u8 && ch <= 122u8 { ch = ch - 32u8 }
    let cx: i64 = x0 + (i as i64) * 6i64 * scale
    for row in 0usize..7usize {
      let bits: u8 = glyph_row(ch, row)
      for col in 0usize..5usize {
        if ((bits >> ((4usize - col) as u8)) & 1u8) != 0u8 {
          fill_rect(img, w, h, cx + (col as i64) * scale, y0 + (row as i64) * scale, scale, scale, r, g, b)
        }
      }
    }
  }
}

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

fn draw_card(img: &mut [u8], w: usize, h: usize, x: i64, y: i64, rw: i64, rh: i64, r: u8, g: u8, b: u8) -> () {
  fill_rect(img, w, h, x, y, rw, rh, 12u8, 17u8, 33u8)
  stroke_rect(img, w, h, x, y, rw, rh, r, g, b)
}

fn draw_box(img: &mut [u8], w: usize, h: usize, x: i64, y: i64, rw: i64, rh: i64, r: u8, g: u8, b: u8) -> () {
  fill_rect(img, w, h, x, y, rw, rh, 18u8, 25u8, 48u8)
  stroke_rect(img, w, h, x, y, rw, rh, r, g, b)
}

fn render_dashboard_png(out_path: &[u8], plen: usize) -> bool {
  let w: usize = 1600usize
  let h: usize = 900usize
  region pr {
    let mut img = alloc<u8>(w * h * 4usize) in pr
    for y in 0usize..h {
      let r: u8 = (7usize + (y * 8usize) / h) as u8
      let g: u8 = (9usize + (y * 10usize) / h) as u8
      let b: u8 = (19usize + (y * 22usize) / h) as u8
      for x in 0usize..w {
        let o: usize = (y * w + x) * 4usize
        img[o] = r; img[o + 1usize] = g; img[o + 2usize] = b; img[o + 3usize] = 255u8
      }
    }
    for gx in 0usize..40usize {
      let x: i64 = (gx * 40usize) as i64
      for y in 0i64..900i64 { px_blend(img, w, h, x, y, 56u8, 189u8, 248u8, 14u32) }
    }
    for gy in 0usize..23usize {
      let y: i64 = (gy * 40usize) as i64
      for x in 0i64..1600i64 { px_blend(img, w, h, x, y, 124u8, 58u8, 237u8, 14u32) }
    }

    draw_card(img, w, h, 24i64, 18i64, 1552i64, 64i64, 37u8, 99u8, 235u8)
    fill_rect(img, w, h, 24i64, 18i64, 8i64, 64i64, 34u8, 211u8, 238u8)
    draw_text(img, w, h, 48i64, 30i64, "PHASE_ECDSA_SECP // BIP-340 SCHNORR + SECP256K1 ECDSA", 3i64, 56u8, 189u8, 248u8)
    draw_text(img, w, h, 48i64, 60i64, "PURE SAFE PHASE | 0 UNSAFE | 0 UNPROVEN | F_P = 2^256 - 2^32 - 977 | 12/12 OFFICIAL VECTORS", 2i64, 168u8, 85u8, 247u8)

    draw_card(img, w, h, 24i64, 100i64, 764i64, 380i64, 37u8, 99u8, 235u8)
    draw_card(img, w, h, 812i64, 100i64, 764i64, 380i64, 124u8, 58u8, 237u8)
    draw_card(img, w, h, 24i64, 500i64, 764i64, 376i64, 124u8, 58u8, 237u8)
    draw_card(img, w, h, 812i64, 500i64, 764i64, 376i64, 34u8, 211u8, 238u8)

    // Panel 1: secp256k1 Curve y^2 = x^3 + 7 & Point Addition
    draw_text(img, w, h, 44i64, 118i64, "1. SECP256K1 CURVE Y^2 = X^3 + 7 (JACOBIAN + MIXED ADD)", 2i64, 34u8, 211u8, 238u8)
    let ox: i64 = 340i64
    let oy: i64 = 305i64
    draw_line(img, w, h, 54i64, oy, 758i64, oy, 37u8, 99u8, 235u8, 0i64)
    draw_line(img, w, h, ox, 152i64, ox, 460i64, 37u8, 99u8, 235u8, 0i64)
    for fx in 0i64..97i64 {
      let rhs: i64 = (fx * fx * fx + 7i64) % 97i64
      for fy in 0i64..97i64 {
        if (fy * fy) % 97i64 == rhs {
          fill_rect(img, w, h, 63i64 + (fx * 680i64) / 97i64, 159i64 + (fy * 290i64) / 97i64, 3i64, 3i64, 124u8, 58u8, 237u8)
        }
      }
    }
    let mut prev_x: i64 = -1i64
    let mut prev_yp: i64 = 0i64
    let mut prev_yn: i64 = 0i64
    for px in (-172i64)..370i64 {
      let x3: i64 = px * px * px + 5103000i64
      if x3 >= 0i64 {
        let dy: i64 = ((isqrt_u64((x3 as u64) * 100u64) as i64) * 18i64) / 8538i64
        let sx: i64 = ox + px
        let yp: i64 = oy - dy
        let yn: i64 = oy + dy
        if yp >= 152i64 && yn <= 460i64 {
          if prev_x >= 0i64 {
            draw_line(img, w, h, prev_x, prev_yp, sx, yp, 34u8, 211u8, 238u8, 1i64)
            draw_line(img, w, h, prev_x, prev_yn, sx, yn, 56u8, 189u8, 248u8, 1i64)
          }
          prev_x = sx; prev_yp = yp; prev_yn = yn
        }
      }
    }
    draw_line(img, w, h, ox - 120i64, oy - 39i64, ox + 225i64, oy - 89i64, 168u8, 85u8, 247u8, 1i64)
    draw_line(img, w, h, ox + 225i64, oy - 89i64, ox + 225i64, oy + 89i64, 168u8, 85u8, 247u8, 0i64)
    draw_circle(img, w, h, ox - 120i64, oy - 39i64, 6i64, 34u8, 211u8, 238u8)
    draw_circle(img, w, h, ox + 40i64, oy - 48i64, 6i64, 56u8, 189u8, 248u8)
    draw_circle(img, w, h, ox + 225i64, oy - 89i64, 5i64, 168u8, 85u8, 247u8)
    draw_circle(img, w, h, ox + 225i64, oy + 89i64, 7i64, 34u8, 211u8, 238u8)
    draw_text(img, w, h, ox - 140i64, oy - 63i64, "P", 2i64, 34u8, 211u8, 238u8)
    draw_text(img, w, h, ox + 32i64, oy - 72i64, "Q", 2i64, 56u8, 189u8, 248u8)
    draw_text(img, w, h, ox + 237i64, oy - 97i64, "-R", 2i64, 168u8, 85u8, 247u8)
    draw_text(img, w, h, ox + 237i64, oy + 81i64, "P+Q", 2i64, 34u8, 211u8, 238u8)
    draw_text(img, w, h, 44i64, 446i64, "10X26 LIMBS (NO U128) | DBL 2M+5S | MADD 8M+3S | SHAMIR 4-BIT", 2i64, 168u8, 85u8, 247u8)

    // Panel 2: BIP-340 Schnorr Tagged-Hash Pipeline
    draw_text(img, w, h, 832i64, 118i64, "2. BIP-340 SCHNORR X-ONLY TAGGED-HASH PIPELINE", 2i64, 168u8, 85u8, 247u8)
    draw_box(img, w, h, 836i64, 158i64, 224i64, 72i64, 37u8, 99u8, 235u8)
    draw_text(img, w, h, 848i64, 170i64, "BIP0340/AUX", 2i64, 56u8, 189u8, 248u8)
    draw_text(img, w, h, 848i64, 198i64, "T = D XOR H(AUX)", 2i64, 34u8, 211u8, 238u8)
    draw_box(img, w, h, 1082i64, 158i64, 224i64, 72i64, 124u8, 58u8, 237u8)
    draw_text(img, w, h, 1094i64, 170i64, "BIP0340/NONCE", 2i64, 168u8, 85u8, 247u8)
    draw_text(img, w, h, 1094i64, 198i64, "K = H(T|PX|MSG)", 2i64, 56u8, 189u8, 248u8)
    draw_box(img, w, h, 1328i64, 158i64, 224i64, 72i64, 34u8, 211u8, 238u8)
    draw_text(img, w, h, 1340i64, 170i64, "BIP0340/CHAL", 2i64, 34u8, 211u8, 238u8)
    draw_text(img, w, h, 1340i64, 198i64, "E = H(RX|PX|M)", 2i64, 168u8, 85u8, 247u8)
    draw_line(img, w, h, 1060i64, 194i64, 1080i64, 194i64, 34u8, 211u8, 238u8, 1i64)
    draw_line(img, w, h, 1306i64, 194i64, 1326i64, 194i64, 34u8, 211u8, 238u8, 1i64)

    draw_box(img, w, h, 836i64, 256i64, 716i64, 86i64, 56u8, 189u8, 248u8)
    draw_text(img, w, h, 854i64, 270i64, "SIGN: R = K*G (EVEN Y)  ->  S = (K + E*D) MOD N", 2i64, 34u8, 211u8, 238u8)
    draw_text(img, w, h, 854i64, 304i64, "SIG = 32B RX || 32B S  (64B COMPACT X-ONLY)", 2i64, 56u8, 189u8, 248u8)
    draw_box(img, w, h, 836i64, 362i64, 716i64, 92i64, 168u8, 85u8, 247u8)
    draw_text(img, w, h, 854i64, 376i64, "VERIFY: P = LIFT_X(PK), R = S*G - E*P (SHAMIR)", 2i64, 168u8, 85u8, 247u8)
    draw_text(img, w, h, 854i64, 410i64, "CHECK: R != INF, EVEN_Y(R), RX == SIG[0..32]", 2i64, 34u8, 211u8, 238u8)

    // Panel 3: ECDSA RFC 6979 Low-S & SEC1 Codec
    draw_text(img, w, h, 44i64, 518i64, "3. ECDSA RFC 6979 LOW-S CANONICALIZATION & SEC1 CODEC", 2i64, 56u8, 189u8, 248u8)
    draw_text(img, w, h, 44i64, 558i64, "SCALAR S ORDER RANGE [1 .. N-1] (ANTI-MALLEABILITY GATE):", 2i64, 168u8, 85u8, 247u8)
    fill_rect(img, w, h, 44i64, 594i64, 360i64, 64i64, 24u8, 68u8, 148u8)
    stroke_rect(img, w, h, 44i64, 594i64, 360i64, 64i64, 34u8, 211u8, 238u8)
    draw_text(img, w, h, 64i64, 610i64, "LOW-S [1 .. N/2]", 2i64, 34u8, 211u8, 238u8)
    draw_text(img, w, h, 64i64, 634i64, "ACCEPTED (CANONICAL)", 2i64, 56u8, 189u8, 248u8)
    fill_rect(img, w, h, 408i64, 594i64, 356i64, 64i64, 64u8, 24u8, 118u8)
    stroke_rect(img, w, h, 408i64, 594i64, 356i64, 64i64, 168u8, 85u8, 247u8)
    draw_text(img, w, h, 428i64, 610i64, "HIGH-S (N/2 .. N-1]", 2i64, 168u8, 85u8, 247u8)
    draw_text(img, w, h, 428i64, 634i64, "REJECTED (RC=1 FAIL)", 2i64, 168u8, 85u8, 247u8)
    draw_box(img, w, h, 44i64, 684i64, 352i64, 80i64, 37u8, 99u8, 235u8)
    draw_text(img, w, h, 60i64, 698i64, "SEC1 COMPRESSED (33B)", 2i64, 34u8, 211u8, 238u8)
    draw_text(img, w, h, 60i64, 728i64, "02 EVEN-Y | 03 ODD-Y || X", 2i64, 56u8, 189u8, 248u8)
    draw_box(img, w, h, 412i64, 684i64, 352i64, 80i64, 124u8, 58u8, 237u8)
    draw_text(img, w, h, 428i64, 698i64, "SEC1 UNCOMPRESSED (65B)", 2i64, 168u8, 85u8, 247u8)
    draw_text(img, w, h, 428i64, 728i64, "04 || 32B X || 32B Y", 2i64, 56u8, 189u8, 248u8)
    draw_text(img, w, h, 44i64, 790i64, "RFC 6979 HMAC-SHA256 DRBG: DETERMINISTIC NONCE K", 2i64, 34u8, 211u8, 238u8)
    draw_text(img, w, h, 44i64, 822i64, "VERIFY: R = (Z*S^-1)*G + (R*S^-1)*Q, RX MOD N == R", 2i64, 56u8, 189u8, 248u8)

    // Panel 4
    draw_text(img, w, h, 832i64, 518i64, "4. CHECK IT YOURSELF", 2i64, 34u8, 211u8, 238u8)
    draw_text(img, w, h, 832i64, 566i64, "BUILD THIS FILE, THEN RUN IT WITH SELFTEST", 2i64, 148u8, 163u8, 184u8)
    let mut crc_tbl = alloc<u32>(256usize) in pr
    init_crc32_table(crc_tbl)
    let mut png_out = alloc<u8>(w * h * 4usize + 131072usize) in pr
    let png_len: i64 = encode_png_rgba8(img, w, h, crc_tbl, png_out)
    if png_len <= 0i64 { return false }
    write_all_file(out_path, plen, png_out, png_len as usize)
  }
}

// ============================================================================
// Section 9: Official BIP-340 & ECDSA Selftest (12 Cases, Bit-Exact)
// ============================================================================

fn check_bip340_vec(
  sk_h: str, pk_h: str, aux_h: str, msg_h: str, sig_h: str,
  g_tbl: &[u64], tag_pfx: &[u8], sig_out: &mut [u8]
) -> bool
  requires g_tbl.len() >= 15048usize && tag_pfx.len() >= 192usize && sig_out.len() >= 64usize
{
  region vr {
    let mut sk = alloc<u8>(32usize) in vr
    let mut pk_exp = alloc<u8>(32usize) in vr
    let mut pk_got = alloc<u8>(32usize) in vr
    let mut aux = alloc<u8>(32usize) in vr
    let mut msg = alloc<u8>(32usize) in vr
    let mut sig_exp = alloc<u8>(64usize) in vr
    let _a: bool = parse_hex_str(sk_h, sk, 32usize)
    let _b: bool = parse_hex_str(pk_h, pk_exp, 32usize)
    let _c: bool = parse_hex_str(aux_h, aux, 32usize)
    let _d: bool = parse_hex_str(msg_h, msg, 32usize)
    let _e: bool = parse_hex_str(sig_h, sig_exp, 64usize)
    let mut sk_sc = alloc<u64>(8usize) in vr
    sc_from_be(sk, 0usize, sk_sc)
    let mut pt = alloc<u64>(18usize) in vr
    if !scalar_mul_g(sk_sc, g_tbl, pt, 0usize) { return false }
    fe_to_be(pt, 0usize, pk_got, 0usize)
    if !bytes_eq(pk_got, 0usize, pk_exp, 0usize, 32usize) { return false }
    if !schnorr_sign(sk, msg, 32usize, aux, g_tbl, tag_pfx, sig_out) { return false }
    if !bytes_eq(sig_out, 0usize, sig_exp, 0usize, 64usize) { return false }
    schnorr_verify(pk_got, msg, 32usize, sig_out, g_tbl, tag_pfx)
  }
}

fn check_bip340_neg(pk_h: str, sig_h: str, m_neg: &[u8], g_tbl: &[u64], tag_pfx: &[u8]) -> bool
  requires g_tbl.len() >= 15048usize && tag_pfx.len() >= 192usize
{
  region nr {
    let mut pk = alloc<u8>(32usize) in nr
    let mut sig = alloc<u8>(64usize) in nr
    let _p: bool = parse_hex_str(pk_h, pk, 32usize)
    let _s: bool = parse_hex_str(sig_h, sig, 64usize)
    !schnorr_verify(pk, m_neg, 32usize, sig, g_tbl, tag_pfx)
  }
}

fn mix_case(d: u64, cid: u64, ok: bool) -> u64 {
  fnv1a_mix_u64(fnv1a_mix_u64(d, cid), if ok { 1u64 } else { 0u64 })
}

fn selftest_bad_ecdsa(pk: &[u8], msg: &[u8], mlen: usize, sig: &[u8], src: &[u8], off: usize, g_tbl: &[u64], buf: &mut [u8]) -> bool
  requires pk.len() >= 33usize && sig.len() >= 64usize && src.len() >= 32usize && g_tbl.len() >= 15048usize && buf.len() >= 64usize
{
  copy_bytes(buf, 0usize, sig, 0usize, 64usize)
  copy_bytes(buf, off, src, 0usize, 32usize)
  !ecdsa_verify(pk, 33usize, msg, mlen, buf, g_tbl)
}

fn run_selftest(g_tbl: &[u64], tag_pfx: &[u8], seed_pfx: &[u8], color: bool) -> i32
  requires g_tbl.len() >= 15048usize && tag_pfx.len() >= 192usize && seed_pfx.len() >= 22usize
{
  region sr {
    let mut digest: u64 = 14695981039346656037u64
    let mut passed: usize = 0usize
    let mut b0 = alloc<u8>(64usize) in sr
    let mut b1 = alloc<u8>(64usize) in sr
    let mut b2 = alloc<u8>(64usize) in sr
    let mut sig_v = alloc<u8>(64usize) in sr
    let mut bad_sig = alloc<u8>(64usize) in sr
    let mut aux0 = alloc<u8>(32usize) in sr
    for i in 0usize..32usize { aux0[i] = 0u8 }

    // Case 1: SHA-256 KAT ("abc") & BIP-340 tagged hash
    b0[0usize] = 97u8; b0[1usize] = 98u8; b0[2usize] = 99u8
    sha256(b0, 3usize, b1, 0usize)
    let _ea: bool = parse_hex_str("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", b2, 32usize)
    b0[0usize] = 112u8; b0[1usize] = 104u8; b0[2usize] = 97u8; b0[3usize] = 115u8; b0[4usize] = 101u8
    tagged_hash(tag_pfx, 128usize, b0, 5usize, sig_v)
    let ok1: bool = bytes_eq(b1, 0usize, b2, 0usize, 32usize)
    if ok1 { passed = passed + 1usize }
    digest = fnv1a_bytes(sig_v, 0usize, 32usize, fnv1a_bytes(b1, 0usize, 32usize, mix_case(digest, 1u64, ok1)))

    // Case 2: Field F_p & Scalar F_n boundaries, inverse, sqrt
    let mut pm1 = alloc<u64>(9usize) in sr
    let mut one = alloc<u64>(9usize) in sr
    let mut pm1_sq = alloc<u64>(9usize) in sr
    let mut inv_g = alloc<u64>(9usize) in sr
    let mut prod_g = alloc<u64>(9usize) in sr
    let mut pt = alloc<u64>(18usize) in sr
    let mut pt2 = alloc<u64>(18usize) in sr
    let mut sc_a = alloc<u64>(8usize) in sr
    let mut sc_b = alloc<u64>(8usize) in sr
    let mut sc_c = alloc<u64>(8usize) in sr
    let mut sc_d = alloc<u64>(8usize) in sr
    pm1[0usize] = P0 - 1u64; pm1[1usize] = P1
    for i in 2usize..8usize { pm1[i] = MASK29 }
    pm1[8usize] = MASK24
    fe_set_u64(one, 0usize, 1u64)
    let mut fps = alloc<u64>(36usize) in sr
    fe_copy(fps, 0usize, pm1, 0usize)
    fe_sqr_in(fps, 0usize, 9usize)
    fe_copy(pm1_sq, 0usize, fps, 9usize)
    let _ok_i: bool = fe_inv_or_sqrt(g_tbl, 0usize, false, inv_g, 0usize)
    fe_copy(fps, 0usize, g_tbl, 0usize)
    fe_copy(fps, 9usize, inv_g, 0usize)
    fe_mul_in(fps, 0usize, 9usize, 18usize)
    fe_copy(prod_g, 0usize, fps, 18usize)
    let lift_ok: bool = lift_x(g_tbl, 0usize, pt, 0usize)
    for i in 0usize..8usize { sc_a[i] = sc_n_limb(i); sc_d[i] = 0u64 }
    sc_a[0usize] = sc_a[0usize] - 2u64
    sc_d[0usize] = 1u64
    sc_inv(sc_a, sc_b)
    sc_mul(sc_a, sc_b, sc_c)
    let ok2: bool = fe_eq(pm1_sq, 0usize, one, 0usize) &&
                    fe_eq(prod_g, 0usize, one, 0usize) &&
                    lift_ok && fe_eq(pt, 9usize, g_tbl, 9usize) &&
                    sc_eq(sc_c, sc_d)
    if ok2 { passed = passed + 1usize }
    fe_to_be(inv_g, 0usize, b0, 0usize)
    sc_to_be(sc_b, b0, 32usize)
    digest = fnv1a_bytes(b0, 0usize, 64usize, mix_case(digest, 2u64, ok2))

    // Case 3: SEC1 codec + 3*G check
    for i in 0usize..8usize { sc_a[i] = 0u64 }
    sc_a[0usize] = 3u64
    let _p3ok: bool = scalar_mul_g(sc_a, g_tbl, pt, 0usize)
    let mut u3 = alloc<u8>(65usize) in sr
    let mut bad_u = alloc<u8>(65usize) in sr
    sec1_encode_compressed(pt, b0)
    sec1_encode_uncompressed(pt, u3)
    fe_to_be(pt, 0usize, b1, 0usize)
    let _ex3: bool = parse_hex_str("f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9", b2, 32usize)
    copy_bytes(sig_v, 0usize, b0, 0usize, 33usize); sig_v[0usize] = 5u8
    let _bq: bool = parse_hex_str("02fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f", bad_sig, 33usize)
    bad_u[0usize] = 4u8
    fe_to_be(g_tbl, 0usize, bad_u, 1usize)
    fe_copy(fps, 0usize, g_tbl, 9usize)
    fe_copy(fps, 9usize, one, 0usize)
    fe_add_in(fps, 0usize, 9usize, 18usize)
    fe_to_be(fps, 18usize, bad_u, 33usize)
    let ok3: bool = bytes_eq(b1, 0usize, b2, 0usize, 32usize) &&
                    sec1_decode(b0, 33usize, pt2) && fe_eq(pt2, 0usize, pt, 0usize) && fe_eq(pt2, 9usize, pt, 9usize) &&
                    sec1_decode(u3, 65usize, pt2) && fe_eq(pt2, 0usize, pt, 0usize) && fe_eq(pt2, 9usize, pt, 9usize) &&
                    !sec1_decode(sig_v, 33usize, pt2) &&
                    !sec1_decode(bad_sig, 33usize, pt2) &&
                    !sec1_decode(bad_u, 65usize, pt2)
    if ok3 { passed = passed + 1usize }
    digest = fnv1a_bytes(u3, 0usize, 65usize, fnv1a_bytes(b0, 0usize, 33usize, mix_case(digest, 3u64, ok3)))

    // Cases 4-7: Official BIP-340 vectors 0, 1, 2, 3
    let vsks = [
      "0000000000000000000000000000000000000000000000000000000000000003",
      "b7e151628aed2a6abf7158809cf4f3c762e7160f38b4da56a784d9045190cfef",
      "c90fdaa22168c234c4c6628b80dc1cd129024e088a67cc74020bbea63b14e5c9",
      "0b432b2677937381aef05bb02a66ecd012773062cf3fa2549e44f58ed2401710"
    ]
    let vpks = [
      "f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9",
      "dff1d77f2a671c5f36183726db2341be58feae1da2deced843240f7b502ba659",
      "dd308afec5777e13121fa72b9cc1b7cc0139715309b086c960e18fd969774eb8",
      "25d1dff95105f5253c4022f628a996ad3a0d95fbf21d468a1b33f8c160d8f517"
    ]
    let vaux = [
      "0000000000000000000000000000000000000000000000000000000000000000",
      "0000000000000000000000000000000000000000000000000000000000000001",
      "c87aa53824b4d7ae2eb035a2b5bbbccc080e76cdc6d1692c4b0b62d798e6d906",
      "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
    ]
    let vmsg = [
      "0000000000000000000000000000000000000000000000000000000000000000",
      "243f6a8885a308d313198a2e03707344a4093822299f31d0082efa98ec4e6c89",
      "7e2d58d8b3bcdf1abadec7829054f90dda9805aab56c77333024b9d0a508b75c",
      "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
    ]
    let vsig = [
      "e907831f80848d1069a5371b402410364bdf1c5f8307b0084c55f1ce2dca821525f66a4a85ea8b71e482a74f382d2ce5ebeee8fdb2172f477df4900d310536c0",
      "6896bd60eeae296db48a229ff71dfe071bde413e6d43f917dc8dcf8c78de33418906d11ac976abccb20b091292bff4ea897efcb639ea871cfa95f6de339e4b0a",
      "5831aaeed7b44bb74e5eab94ba9d4294c49bcf2a60728d8b4c200f50dd313c1bab745879a5ad954a72c45a91c3a51d3c7adea98d82f8481e0e1e03674a6f3fb7",
      "7eb0509757e246f19449885651611cb965ecc1a187dd51b64fda1edc9637d5ec97582b9cb13db3933705b32ba982af5af25fd78881ebb32771fc5922efc66ea3"
    ]
    for vi in 0usize..4usize {
      let okv: bool = check_bip340_vec(vsks[vi], vpks[vi], vaux[vi], vmsg[vi], vsig[vi], g_tbl, tag_pfx, sig_v)
      if okv { passed = passed + 1usize }
      digest = mix_case(digest, (4usize + vi) as u64, okv)
      if okv { digest = fnv1a_bytes(sig_v, 0usize, 64usize, digest) }
    }

    // Case 8: Official BIP-340 variable-length message vectors 15 (0 B) and 17 (17 B)
    let _k15: bool = parse_hex_str("0340034003400340034003400340034003400340034003400340034003400340", b0, 32usize)
    let _p15: bool = parse_hex_str("778caa53b4393ac467774d09497a87224bf9fab6f6e68b23086497324d6fd117", b1, 32usize)
    let _m17: bool = parse_hex_str("0102030405060708090a0b0c0d0e0f1011", b2, 17usize)
    let _x15: bool = parse_hex_str("71535db165ecd9fbbc046e5ffaea61186bb6ad436732fccc25291a55895464cf6069ce26bf03466228f19a3a62db8a649f2d560fac652827d1af0574e427ab63", u3, 64usize)
    let _x17: bool = parse_hex_str("5130f39a4059b43bc7cac09a19ece52b5d8699d1a71e3c52da9afdb6b50ac370c4a482b77bf960f8681540e25b6771ece1e5a37fd80e5a51897c5566a97ea5a5", bad_u, 64usize)
    let ok8: bool = schnorr_sign(b0, b2, 0usize, aux0, g_tbl, tag_pfx, sig_v) &&
                    schnorr_sign(b0, b2, 17usize, aux0, g_tbl, tag_pfx, bad_sig) &&
                    bytes_eq(sig_v, 0usize, u3, 0usize, 64usize) && schnorr_verify(b1, b2, 0usize, sig_v, g_tbl, tag_pfx) &&
                    bytes_eq(bad_sig, 0usize, bad_u, 0usize, 64usize) && schnorr_verify(b1, b2, 17usize, bad_sig, g_tbl, tag_pfx)
    if ok8 { passed = passed + 1usize }
    digest = fnv1a_bytes(bad_sig, 0usize, 64usize, fnv1a_bytes(sig_v, 0usize, 64usize, mix_case(digest, 8u64, ok8)))

    // Case 9: Official BIP-340 negative vectors 5, 6, 9, 12, 13, 14
    let _mn: bool = parse_hex_str("243f6a8885a308d313198a2e03707344a4093822299f31d0082efa98ec4e6c89", b0, 32usize)
    let pkg: str = "dff1d77f2a671c5f36183726db2341be58feae1da2deced843240f7b502ba659"
    let npks = ["eefdea4cdb677750a420fee807eacf21eb9898ae79b9768766e4faa04a2d4a34", pkg, pkg, pkg, pkg, "fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc30"]
    let nsigs = [
      "6cff5c3ba86c69ea4b7376f31a9bcb4f74c1976089b2d9963da2e5543e17776969e89b4c5564d00349106b8497785dd7d1d713a8ae82b32fa79d5f7fc407d39b",
      "fff97bd5755eeea420453a14355235d382f6472f8568a18b2f057a14602975563cc27944640ac607cd107ae10923d9ef7a73c643e166be5ebeafa34b1ac553e2",
      "0000000000000000000000000000000000000000000000000000000000000000123dda8328af9c23a94c1feecfd123ba4fb73476f0d594dcb65c6425bd186051",
      "fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f69e89b4c5564d00349106b8497785dd7d1d713a8ae82b32fa79d5f7fc407d39b",
      "6cff5c3ba86c69ea4b7376f31a9bcb4f74c1976089b2d9963da2e5543e177769fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141",
      "6cff5c3ba86c69ea4b7376f31a9bcb4f74c1976089b2d9963da2e5543e17776969e89b4c5564d00349106b8497785dd7d1d713a8ae82b32fa79d5f7fc407d39b"
    ]
    let mut ok9: bool = true
    for ni in 0usize..6usize {
      if !check_bip340_neg(npks[ni], nsigs[ni], b0, g_tbl, tag_pfx) { ok9 = false }
    }
    if ok9 { passed = passed + 1usize }; digest = mix_case(digest, 9u64, ok9)

    // Case 10: ECDSA RFC 6979 low-S sign & verify
    let _ske: bool = parse_hex_str("c90fdaa22168c234c4c6628b80dc1cd129024e088a67cc74020bbea63b14e5c9", b0, 32usize)
    sc_from_be(b0, 0usize, sc_a)
    let _pte: bool = scalar_mul_g(sc_a, g_tbl, pt, 0usize)
    sec1_encode_compressed(pt, b1)
    sec1_encode_uncompressed(pt, u3)
    let msg_es: str = "Phase secp256k1 ECDSA RFC6979 low-S test"
    let melen: usize = msg_es.len()
    for i in 0usize..melen { b2[i] = str_byte(msg_es, i) }
    b2[melen] = 33u8
    let ok_es: bool = ecdsa_sign(b0, b2, melen, g_tbl, sig_v)
    sc_from_be(sig_v, 32usize, sc_b)
    let ok10: bool = ok_es && !sc_is_high(sc_b) &&
                     ecdsa_verify(b1, 33usize, b2, melen, sig_v, g_tbl) &&
                     ecdsa_verify(u3, 65usize, b2, melen, sig_v, g_tbl)
    if ok10 { passed = passed + 1usize }; digest = mix_case(digest, 10u64, ok10)
    if ok_es { digest = fnv1a_bytes(sig_v, 0usize, 64usize, digest) }

    // Case 11: ECDSA fail-closed checks
    sc_neg(sc_b, sc_c)
    sc_to_be(sc_c, b0, 0usize)
    let mut ok11: bool = selftest_bad_ecdsa(b1, b2, melen, sig_v, b0, 32usize, g_tbl, bad_sig)
    copy_bytes(bad_sig, 0usize, sig_v, 0usize, 64usize); bad_sig[0usize] = bad_sig[0usize] ^ 1u8
    if ecdsa_verify(b1, 33usize, b2, melen, bad_sig, g_tbl) { ok11 = false }
    if ecdsa_verify(b1, 33usize, b2, melen + 1usize, sig_v, g_tbl) { ok11 = false }
    if !selftest_bad_ecdsa(b1, b2, melen, sig_v, aux0, 0usize, g_tbl, bad_sig) { ok11 = false }
    if !selftest_bad_ecdsa(b1, b2, melen, sig_v, aux0, 32usize, g_tbl, bad_sig) { ok11 = false }
    for i in 0usize..8usize { sc_d[i] = sc_n_limb(i) }
    sc_to_be(sc_d, b0, 0usize)
    if !selftest_bad_ecdsa(b1, b2, melen, sig_v, b0, 0usize, g_tbl, bad_sig) { ok11 = false }
    if !selftest_bad_ecdsa(b1, b2, melen, sig_v, b0, 32usize, g_tbl, bad_sig) { ok11 = false }
    if ok11 { passed = passed + 1usize }; digest = mix_case(digest, 11u64, ok11)

    // Case 12: Batch verification (16 mixed) + 1-bit tamper rejection
    let mut b_ok: bool = true
    let mut b_digest: u64 = 14695981039346656037u64
    let mut ok_i = alloc<u64>(1usize) in sr
    for idx in 0usize..16usize {
      let hi: u64 = derive_item(idx, g_tbl, tag_pfx, seed_pfx, ok_i)
      if ok_i[0usize] != 1u64 { b_ok = false }
      b_digest = fnv1a_mix_u64(b_digest, hi)
    }
    copy_bytes(b0, 0usize, aux0, 0usize, 32usize); b0[31usize] = 3u8
    copy_bytes(b2, 0usize, aux0, 0usize, 32usize)
    let _p0: bool = parse_hex_str("f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9", b1, 32usize)
    let _s0: bool = schnorr_sign(b0, b2, 32usize, aux0, g_tbl, tag_pfx, bad_sig)
    bad_sig[63usize] = bad_sig[63usize] ^ 1u8
    if schnorr_verify(b1, b2, 32usize, bad_sig, g_tbl, tag_pfx) { b_ok = false }
    if b_ok { passed = passed + 1usize }
    for i in 0usize..8usize { b0[i] = ((b_digest >> ((i * 8usize) as u64)) & 255u64) as u8 }
    digest = fnv1a_bytes(b0, 0usize, 8usize, mix_case(digest, 12u64, b_ok))

    if passed != 12usize {
      stderr_str("error: selftest failed\n")
      return 1i32
    }
    stdout_esc(color, "\x1b[38;2;56;189;248m")
    stdout_str("phase_ecdsa_secp")
    stdout_esc(color, "\x1b[0m")
    stdout_str(" selftest ")
    stdout_esc(color, "\x1b[38;2;34;211;238m")
    stdout_str("PASS 12/12")
    stdout_esc(color, "\x1b[0m")
    stdout_str(" digest=")
    stdout_hex64(digest)
    stdout_str("\n")
    0i32
  }
}

// ============================================================================
// Section 10: CLI Entry Point (Hygiene: rc=0 ok, rc=1 crypto/IO, rc=2 CLI)
// ============================================================================

fn print_help() -> () {
  stdout_str("phase_ecdsa_secp - BIP-340 Schnorr & secp256k1 ECDSA (RFC 6979 low-S)\n")
  stdout_str("Commands:\n")
  stdout_str("  selftest [--no-color]\n")
  stdout_str("  pubkey --sk <64-hex> [--format xonly|compressed|uncompressed] [--no-color]\n")
  stdout_str("  schnorr-sign --sk <64-hex> --msg <hex> [--aux <64-hex>] [--out <file>] [--no-color]\n")
  stdout_str("  schnorr-verify --pk <64-hex> --msg <hex> (--sig <128-hex> | --sig-file <file>) [--no-color]\n")
  stdout_str("  ecdsa-sign --sk <64-hex> --msg <hex> [--out <file>] [--no-color]\n")
  stdout_str("  ecdsa-verify --pk <66|130-hex> --msg <hex> (--sig <128-hex> | --sig-file <file>) [--no-color]\n")
  stdout_str("  bench [--count <N>] [--jobs <J>] [--no-color]\n")
  stdout_str("  render-png <out.png> [--no-color]\n")
}

fn main() -> i32 {
  let argc: usize = cli_arg_count() as usize
  if argc < 2usize {
    stderr_str("error: missing command (try --help)\n")
    return 2i32
  }
  region mr {
    let mut g_tbl = alloc<u64>(15048usize) in mr
    let mut tag_pfx = alloc<u8>(192usize) in mr
    let mut seed_pfx = alloc<u8>(22usize) in mr
    let sp_str: str = "PHASE-SECP256K1-BENCH-"
    for k in 0usize..22usize { seed_pfx[k] = str_byte(sp_str, k) }
    init_g_table(g_tbl)
    init_tag_prefix("BIP0340/aux", tag_pfx, 0usize)
    init_tag_prefix("BIP0340/nonce", tag_pfx, 64usize)
    init_tag_prefix("BIP0340/challenge", tag_pfx, 128usize)

    let mut abuf = alloc<u8>(8192usize) in mr
    let cmd_len: i64 = cli_arg_bytes(1usize, abuf)
    if cmd_len <= 0i64 || has_nul_byte(abuf, cmd_len as usize) {
      stderr_str("error: invalid command\n")
      return 1i32
    }
    let clen: usize = cmd_len as usize
    if arg_eq(abuf, clen, "--help") || arg_eq(abuf, clen, "-h") {
      print_help()
      return 0i32
    }
    let mut cmd_id: i32 = 0i32
    if arg_eq(abuf, clen, "selftest") { cmd_id = 1i32 }
    else if arg_eq(abuf, clen, "bench") { cmd_id = 2i32 }
    else if arg_eq(abuf, clen, "pubkey") { cmd_id = 3i32 }
    else if arg_eq(abuf, clen, "schnorr-sign") { cmd_id = 4i32 }
    else if arg_eq(abuf, clen, "schnorr-verify") { cmd_id = 5i32 }
    else if arg_eq(abuf, clen, "ecdsa-sign") { cmd_id = 6i32 }
    else if arg_eq(abuf, clen, "ecdsa-verify") { cmd_id = 7i32 }
    else if arg_eq(abuf, clen, "render-png") { cmd_id = 8i32 }
    else {
      stderr_str("error: unknown command\n")
      return 2i32
    }

    let mut color: bool = !has_no_color_env()
    if cmd_id == 8i32 {
      let mut png_path = alloc<u8>(1024usize) in mr
      let mut plen: usize = 0usize
      let mut i: usize = 2usize
      while i < argc {
        let al: i64 = cli_arg_bytes(i, abuf)
        if al < 0i64 || has_nul_byte(abuf, al as usize) { stderr_str("error: invalid arg\n"); return 1i32 }
        let ulen: usize = al as usize
        if arg_eq(abuf, ulen, "--no-color") { color = false }
        else if ulen > 0usize && abuf[0usize] == 45u8 { stderr_str("error: unknown flag for render-png\n"); return 2i32 }
        else if plen == 0usize && ulen <= 1023usize {
          for k in 0usize..ulen { png_path[k] = abuf[k] }
          plen = ulen
        } else { stderr_str("error: unexpected argument for render-png\n"); return 2i32 }
        i = i + 1usize
      }
      if plen == 0usize { stderr_str("error: render-png requires <out.png>\n"); return 2i32 }
      if !render_dashboard_png(png_path, plen) { stderr_str("error: failed to write PNG\n"); return 1i32 }
      stdout_esc(color, "\x1b[38;2;34;211;238m")
      stdout_str("OK render-png 1600x900 RGBA8\n")
      stdout_esc(color, "\x1b[0m")
      return 0i32
    }

    let mut sk_hex = alloc<u8>(256usize) in mr; let mut sk_len: usize = 0usize; let mut has_sk: bool = false
    let mut pk_hex = alloc<u8>(256usize) in mr; let mut pk_len: usize = 0usize; let mut has_pk: bool = false
    let mut msg_hex = alloc<u8>(8192usize) in mr; let mut msg_len: usize = 0usize; let mut has_msg: bool = false
    let mut aux_hex = alloc<u8>(256usize) in mr; let mut aux_len: usize = 0usize; let mut has_aux: bool = false
    let mut sig_hex = alloc<u8>(256usize) in mr; let mut sig_len: usize = 0usize; let mut has_sig: bool = false
    let mut sf_path = alloc<u8>(1024usize) in mr; let mut sf_len: usize = 0usize; let mut has_sf: bool = false
    let mut out_path = alloc<u8>(1024usize) in mr; let mut out_len: usize = 0usize; let mut has_out: bool = false
    let mut fmt_buf = alloc<u8>(32usize) in mr; let mut fmt_len: usize = 0usize; let mut has_fmt: bool = false
    let mut count_val: i64 = 300i64; let mut has_count: bool = false
    let mut jobs_val: i64 = 1i64; let mut has_jobs: bool = false

    let mut i: usize = 2usize
    while i < argc {
      let al: i64 = cli_arg_bytes(i, abuf)
      if al < 0i64 || has_nul_byte(abuf, al as usize) { stderr_str("error: invalid arg\n"); return 1i32 }
      let ulen: usize = al as usize
      if arg_eq(abuf, ulen, "--no-color") { color = false; i = i + 1usize; continue }
      let mut flag_id: i32 = 0i32
      if arg_eq(abuf, ulen, "--sk") { flag_id = 1i32 }
      else if arg_eq(abuf, ulen, "--pk") { flag_id = 2i32 }
      else if arg_eq(abuf, ulen, "--msg") { flag_id = 3i32 }
      else if arg_eq(abuf, ulen, "--aux") { flag_id = 4i32 }
      else if arg_eq(abuf, ulen, "--sig") { flag_id = 5i32 }
      else if arg_eq(abuf, ulen, "--sig-file") { flag_id = 6i32 }
      else if arg_eq(abuf, ulen, "--out") { flag_id = 7i32 }
      else if arg_eq(abuf, ulen, "--format") { flag_id = 8i32 }
      else if arg_eq(abuf, ulen, "--count") { flag_id = 9i32 }
      else if arg_eq(abuf, ulen, "--jobs") { flag_id = 10i32 }
      else { stderr_str("error: unknown argument\n"); return 2i32 }

      if i + 1usize >= argc { stderr_str("error: missing flag value\n"); return 2i32 }
      let vl: i64 = cli_arg_bytes(i + 1usize, abuf)
      if vl < 0i64 || has_nul_byte(abuf, vl as usize) { stderr_str("error: invalid flag value\n"); return 1i32 }
      let vlen: usize = vl as usize
      if flag_id == 1i32 {
        if vlen > 255usize { stderr_str("error: --sk too long\n"); return 1i32 }
        for k in 0usize..vlen { sk_hex[k] = abuf[k] }; sk_len = vlen; has_sk = true
      } else if flag_id == 2i32 {
        if vlen > 255usize { stderr_str("error: --pk too long\n"); return 1i32 }
        for k in 0usize..vlen { pk_hex[k] = abuf[k] }; pk_len = vlen; has_pk = true
      } else if flag_id == 3i32 {
        if vlen > 8192usize { stderr_str("error: --msg too long\n"); return 1i32 }
        for k in 0usize..vlen { msg_hex[k] = abuf[k] }; msg_len = vlen; has_msg = true
      } else if flag_id == 4i32 {
        if vlen > 255usize { stderr_str("error: --aux too long\n"); return 1i32 }
        for k in 0usize..vlen { aux_hex[k] = abuf[k] }; aux_len = vlen; has_aux = true
      } else if flag_id == 5i32 {
        if vlen > 255usize { stderr_str("error: --sig too long\n"); return 1i32 }
        for k in 0usize..vlen { sig_hex[k] = abuf[k] }; sig_len = vlen; has_sig = true
      } else if flag_id == 6i32 {
        if vlen > 1023usize { stderr_str("error: --sig-file too long\n"); return 1i32 }
        for k in 0usize..vlen { sf_path[k] = abuf[k] }; sf_len = vlen; has_sf = true
      } else if flag_id == 7i32 {
        if vlen > 1023usize { stderr_str("error: --out too long\n"); return 1i32 }
        for k in 0usize..vlen { out_path[k] = abuf[k] }; out_len = vlen; has_out = true
      } else if flag_id == 8i32 {
        if vlen > 31usize { stderr_str("error: --format too long\n"); return 2i32 }
        for k in 0usize..vlen { fmt_buf[k] = abuf[k] }; fmt_len = vlen; has_fmt = true
      } else if flag_id == 9i32 {
        count_val = parse_u64_buf(abuf, vlen); has_count = true
        if count_val < 0i64 { stderr_str("error: invalid --count\n"); return 1i32 }
      } else if flag_id == 10i32 {
        jobs_val = parse_u64_buf(abuf, vlen); has_jobs = true
        if jobs_val < 0i64 { stderr_str("error: invalid --jobs\n"); return 1i32 }
      }
      i = i + 2usize
    }

    if cmd_id == 1i32 {
      if has_sk || has_pk || has_msg || has_aux || has_sig || has_sf || has_out || has_fmt || has_count || has_jobs {
        stderr_str("error: unexpected flag for selftest\n"); return 2i32
      }
      return run_selftest(g_tbl, tag_pfx, seed_pfx, color)
    }

    if cmd_id == 2i32 {
      if has_sk || has_pk || has_msg || has_aux || has_sig || has_sf || has_out || has_fmt {
        stderr_str("error: unknown flag for bench\n"); return 2i32
      }
      if count_val < 1i64 || count_val > 100000i64 || jobs_val < 1i64 || jobs_val > 64i64 {
        stderr_str("error: invalid bench parameters\n"); return 1i32
      }
      let count: usize = count_val as usize
      let jobs: usize = jobs_val as usize
      let t0: i64 = now_ns() as i64
      let mut digest: u64 = 14695981039346656037u64
      let mut ok_cnt: usize = 0usize
      if jobs == 1usize {
        let mut ok_c = alloc<u64>(1usize) in mr
        for idx in 0usize..count {
          let h: u64 = derive_item(idx, g_tbl, tag_pfx, seed_pfx, ok_c)
          ok_cnt = ok_cnt + (ok_c[0usize] as usize)
          digest = fnv1a_mix_u64(digest, h)
        }
      } else {
        let span: usize = count * 8usize
        let mut hashes = alloc<u64>(span) in mr
        let mut oks = alloc<u64>(span) in mr
        bench_items_par(count, g_tbl, tag_pfx, seed_pfx, hashes, oks)
        for idx in 0usize..count {
          let slot: usize = idx * 8usize
          ok_cnt = ok_cnt + (oks[slot] as usize)
          digest = fnv1a_mix_u64(digest, hashes[slot])
        }
      }
      let t1: i64 = now_ns() as i64
      if ok_cnt != count { stderr_str("error: batch verification failed\n"); return 1i32 }
      let mut ns: u64 = if t1 > t0 { (t1 - t0) as u64 } else { 1u64 }
      if ns == 0u64 { ns = 1u64 }
      let ms100: u64 = (ns / 10000u64)
      let sigs100: u64 = ((count as u64) * 100000000000u64) / ns
      stdout_esc(color, "\x1b[38;2;56;189;248m")
      stdout_str("phase_ecdsa_secp")
      stdout_esc(color, "\x1b[0m")
      stdout_str(" bench count=")
      stdout_u64(count as u64)
      stdout_str(" jobs=")
      stdout_u64(jobs as u64)
      stdout_str(" ")
      stdout_esc(color, "\x1b[38;2;34;211;238m")
      stdout_str("ok=")
      stdout_u64(ok_cnt as u64)
      stdout_str("/")
      stdout_u64(count as u64)
      stdout_esc(color, "\x1b[0m")
      stdout_str(" inner_ms=")
      stdout_fixed2(ms100)
      stdout_str(" sigs_per_s=")
      stdout_fixed2(sigs100)
      stdout_str(" digest=")
      stdout_hex64(digest)
      stdout_str("\n")
      return 0i32
    }

    if cmd_id == 3i32 {
      if !has_sk || has_pk || has_msg || has_aux || has_sig || has_sf || has_out || has_count || has_jobs {
        stderr_str("error: invalid flags for pubkey\n"); return 2i32
      }
      let mut sk = alloc<u8>(32usize) in mr
      if sk_len != 64usize || parse_hex_buf(sk_hex, sk_len, sk, 32usize) != 32i64 {
        stderr_str("error: invalid 32-byte hex --sk\n"); return 1i32
      }
      let mut sk_sc = alloc<u64>(8usize) in mr
      sc_from_be(sk, 0usize, sk_sc)
      if sc_is_zero(sk_sc) || sc_ge_n(sk_sc) {
        stderr_str("error: sk out of range\n"); return 1i32
      }
      let mut pt = alloc<u64>(18usize) in mr
      if !scalar_mul_g(sk_sc, g_tbl, pt, 0usize) { stderr_str("error: invalid point\n"); return 1i32 }
      if !has_fmt || arg_eq(fmt_buf, fmt_len, "xonly") {
        let mut out = alloc<u8>(32usize) in mr
        fe_to_be(pt, 0usize, out, 0usize)
        stdout_hex_bytes(out, 0usize, 32usize); stdout_str("\n"); return 0i32
      }
      if arg_eq(fmt_buf, fmt_len, "compressed") {
        let mut out = alloc<u8>(33usize) in mr
        sec1_encode_compressed(pt, out)
        stdout_hex_bytes(out, 0usize, 33usize); stdout_str("\n"); return 0i32
      }
      if arg_eq(fmt_buf, fmt_len, "uncompressed") {
        let mut out = alloc<u8>(65usize) in mr
        sec1_encode_uncompressed(pt, out)
        stdout_hex_bytes(out, 0usize, 65usize); stdout_str("\n"); return 0i32
      }
      stderr_str("error: invalid --format\n"); return 2i32
    }

    if cmd_id == 4i32 {
      if !has_sk || !has_msg || has_pk || has_sig || has_sf || has_fmt || has_count || has_jobs {
        stderr_str("error: invalid flags for schnorr-sign\n"); return 2i32
      }
      let mut sk = alloc<u8>(32usize) in mr
      let mut aux = alloc<u8>(32usize) in mr
      for k in 0usize..32usize { aux[k] = 0u8 }
      let mut msg = alloc<u8>(4096usize) in mr
      if sk_len != 64usize || parse_hex_buf(sk_hex, sk_len, sk, 32usize) != 32i64 {
        stderr_str("error: invalid 32-byte hex --sk\n"); return 1i32
      }
      let mlen_i: i64 = parse_hex_buf(msg_hex, msg_len, msg, 4096usize)
      if mlen_i < 0i64 { stderr_str("error: invalid hex --msg\n"); return 1i32 }
      if has_aux && (aux_len != 64usize || parse_hex_buf(aux_hex, aux_len, aux, 32usize) != 32i64) {
        stderr_str("error: invalid 32-byte hex --aux\n"); return 1i32
      }
      let mut sig = alloc<u8>(64usize) in mr
      if !schnorr_sign(sk, msg, mlen_i as usize, aux, g_tbl, tag_pfx, sig) {
        stderr_str("error: schnorr sign failed\n"); return 1i32
      }
      if has_out && !write_all_file(out_path, out_len, sig, 64usize) {
        stderr_str("error: failed to write --out\n"); return 1i32
      }
      stdout_hex_bytes(sig, 0usize, 64usize); stdout_str("\n"); return 0i32
    }

    if cmd_id == 5i32 {
      if !has_pk || !has_msg || (has_sig == has_sf) || has_sk || has_aux || has_out || has_fmt || has_count || has_jobs {
        stderr_str("error: invalid flags for schnorr-verify\n"); return 2i32
      }
      let mut pk = alloc<u8>(32usize) in mr
      let mut msg = alloc<u8>(4096usize) in mr
      let mut sig = alloc<u8>(64usize) in mr
      if pk_len != 64usize || parse_hex_buf(pk_hex, pk_len, pk, 32usize) != 32i64 {
        stderr_str("error: invalid 32-byte hex --pk\n"); return 1i32
      }
      let mlen_i: i64 = parse_hex_buf(msg_hex, msg_len, msg, 4096usize)
      if mlen_i < 0i64 { stderr_str("error: invalid hex --msg\n"); return 1i32 }
      if has_sig {
        if sig_len != 128usize || parse_hex_buf(sig_hex, sig_len, sig, 64usize) != 64i64 {
          stderr_str("error: invalid 64-byte hex --sig\n"); return 1i32
        }
      } else {
        if !read_exact_file(sf_path, sf_len, sig, 64usize) {
          stderr_str("error: invalid or missing --sig-file\n"); return 1i32
        }
      }
      if !schnorr_verify(pk, msg, mlen_i as usize, sig, g_tbl, tag_pfx) {
        stderr_str("error: Schnorr verify failed\n"); return 1i32
      }
      stdout_str("VALID schnorr\n"); return 0i32
    }

    if cmd_id == 6i32 {
      if !has_sk || !has_msg || has_pk || has_aux || has_sig || has_sf || has_fmt || has_count || has_jobs {
        stderr_str("error: invalid flags for ecdsa-sign\n"); return 2i32
      }
      let mut sk = alloc<u8>(32usize) in mr
      let mut msg = alloc<u8>(4096usize) in mr
      if sk_len != 64usize || parse_hex_buf(sk_hex, sk_len, sk, 32usize) != 32i64 {
        stderr_str("error: invalid 32-byte hex --sk\n"); return 1i32
      }
      let mlen_i: i64 = parse_hex_buf(msg_hex, msg_len, msg, 4096usize)
      if mlen_i < 0i64 { stderr_str("error: invalid hex --msg\n"); return 1i32 }
      let mut sig = alloc<u8>(64usize) in mr
      if !ecdsa_sign(sk, msg, mlen_i as usize, g_tbl, sig) {
        stderr_str("error: ECDSA sign failed\n"); return 1i32
      }
      if has_out && !write_all_file(out_path, out_len, sig, 64usize) {
        stderr_str("error: failed to write --out\n"); return 1i32
      }
      stdout_hex_bytes(sig, 0usize, 64usize); stdout_str("\n"); return 0i32
    }

    if cmd_id == 7i32 {
      if !has_pk || !has_msg || (has_sig == has_sf) || has_sk || has_aux || has_out || has_fmt || has_count || has_jobs {
        stderr_str("error: invalid flags for ecdsa-verify\n"); return 2i32
      }
      let mut pk = alloc<u8>(65usize) in mr
      let mut pk_n: usize = 0usize
      if pk_len == 66usize {
        if parse_hex_buf(pk_hex, pk_len, pk, 33usize) != 33i64 { stderr_str("error: invalid hex --pk\n"); return 1i32 }
        pk_n = 33usize
      } else if pk_len == 130usize {
        if parse_hex_buf(pk_hex, pk_len, pk, 65usize) != 65i64 { stderr_str("error: invalid hex --pk\n"); return 1i32 }
        pk_n = 65usize
      } else {
        stderr_str("error: invalid SEC1 pubkey length\n"); return 1i32
      }
      let mut msg = alloc<u8>(4096usize) in mr
      let mlen_i: i64 = parse_hex_buf(msg_hex, msg_len, msg, 4096usize)
      if mlen_i < 0i64 { stderr_str("error: invalid hex --msg\n"); return 1i32 }
      let mut sig = alloc<u8>(64usize) in mr
      if has_sig {
        if sig_len != 128usize || parse_hex_buf(sig_hex, sig_len, sig, 64usize) != 64i64 {
          stderr_str("error: invalid 64-byte hex --sig\n"); return 1i32
        }
      } else {
        if !read_exact_file(sf_path, sf_len, sig, 64usize) {
          stderr_str("error: invalid or missing --sig-file\n"); return 1i32
        }
      }
      if !ecdsa_verify(pk, pk_n, msg, mlen_i as usize, sig, g_tbl) {
        stderr_str("error: ECDSA verify failed\n"); return 1i32
      }
      stdout_str("VALID ecdsa\n"); return 0i32
    }

    2i32
  }
}
