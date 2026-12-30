// phase_nacl.ph - Pure-Phase Zero-Unsafe Modern Cryptographic Suite
// RFC 7748 X25519, RFC 8032 Ed25519 (SHA-512), RFC 8439 ChaCha20-Poly1305 AEAD.
//
// WARNING: Educational/research implementation. NOT independently security-audited.
// Do NOT use to protect real secrets until audited by a cryptography specialist.
//
// Zero external crypto libraries. Zero unsafe. Pure ASCII source.
// Still leans on: phasec compiler + clang ARM64 link + phase_rt runtime +
// libc getenv/strlen for NO_COLOR support.

use std::env::{env_get_bytes};
// Zero extern "C", zero unsafe: pure safe Phase via std::env.

// ============================================================================
// 1. I/O, ANSI Color (NO_COLOR spec), Hex, and Deterministic Benchmark PRNG
// ============================================================================

fn has_no_color_env() -> bool {
  region er {
    let mut v = alloc<u8>(64usize) in er
    return env_get_bytes("NO_COLOR", v) > 0i64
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

fn stdout_hex_bytes(src: &[u8], len: usize) -> () {
  if len == 0usize { return }
  region r {
    let mut b = alloc<u8>(len * 2usize) in r
    for i in 0usize..len {
      let v: u8 = src[i]
      let hi: u8 = (v >> 4u8) & 15u8
      let lo: u8 = v & 15u8
      b[i * 2usize] = if hi < 10u8 { 48u8 + hi } else { 87u8 + hi }
      b[i * 2usize + 1usize] = if lo < 10u8 { 48u8 + lo } else { 87u8 + lo }
    }
    let _w: i64 = write_stdout_bytes(&b[0usize..(len * 2usize)])
  }
}

fn arg_eq(buf: &[u8], len: usize, lit: str) -> bool {
  if len != lit.len() { return false }
  for i in 0usize..len {
    if buf[i] != str_byte(lit, i) { return false }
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
  if (slen & 1usize) != 0usize { return -1i64 }
  let nbytes: usize = slen >> 1usize
  if nbytes > cap || nbytes > out.len() { return -2i64 }
  for i in 0usize..nbytes {
    let hi: i32 = hex_nibble(src[i * 2usize])
    let lo: i32 = hex_nibble(src[i * 2usize + 1usize])
    if hi < 0i32 || lo < 0i32 { return -1i64 }
    out[i] = ((hi << 4i32) | lo) as u8
  }
  nbytes as i64
}

fn decode_hex_str(s: str, out: &mut [u8], off: usize) -> usize {
  let slen: usize = s.len()
  let nbytes: usize = slen >> 1usize
  for i in 0usize..nbytes {
    let hi: i32 = hex_nibble(str_byte(s, i * 2usize))
    let lo: i32 = hex_nibble(str_byte(s, i * 2usize + 1usize))
    if off + i < out.len() {
      out[off + i] = (((hi & 15i32) << 4i32) | (lo & 15i32)) as u8
    }
  }
  nbytes
}

fn ct_eq(a: &[u8], b: &[u8], n: usize) -> bool {
  if a.len() < n || b.len() < n { return false }
  let mut diff: u8 = 0u8
  for i in 0usize..n {
    diff = diff | (a[i] ^ b[i])
  }
  diff == 0u8
}

fn ct_is_zero(a: &[u8], n: usize) -> bool {
  if a.len() < n { return false }
  let mut acc: u8 = 0u8
  for i in 0usize..n {
    acc = acc | a[i]
  }
  acc == 0u8
}

fn zero_bytes(buf: &mut [u8], n: usize) -> () {
  let m: usize = if n < buf.len() { n } else { buf.len() }
  for i in 0usize..m { buf[i] = 0u8 }
}

fn read_u32_le(buf: &[u8], off: usize) -> u32 {
  if off + 4usize > buf.len() { return 0u32 }
  let b0: u32 = buf[off] as u32
  let b1: u32 = buf[off + 1usize] as u32
  let b2: u32 = buf[off + 2usize] as u32
  let b3: u32 = buf[off + 3usize] as u32
  b0 | (b1 << 8u32) | (b2 << 16u32) | (b3 << 24u32)
}

fn read_u32_le_req(buf: &[u8], off: usize) -> u32
  requires off + 4usize <= buf.len()
{
  let b0: u32 = buf[off] as u32
  let b1: u32 = buf[off + 1usize] as u32
  let b2: u32 = buf[off + 2usize] as u32
  let b3: u32 = buf[off + 3usize] as u32
  b0 | (b1 << 8u32) | (b2 << 16u32) | (b3 << 24u32)
}

fn write_u32_le(buf: &mut [u8], off: usize, v: u32) -> () {
  if off + 4usize > buf.len() { return }
  buf[off] = (v & 255u32) as u8
  buf[off + 1usize] = ((v >> 8u32) & 255u32) as u8
  buf[off + 2usize] = ((v >> 16u32) & 255u32) as u8
  buf[off + 3usize] = ((v >> 24u32) & 255u32) as u8
}

fn write_u32_le_req(buf: &mut [u8], off: usize, v: u32) -> ()
  requires off + 4usize <= buf.len()
{
  buf[off] = (v & 255u32) as u8
  buf[off + 1usize] = ((v >> 8u32) & 255u32) as u8
  buf[off + 2usize] = ((v >> 16u32) & 255u32) as u8
  buf[off + 3usize] = ((v >> 24u32) & 255u32) as u8
}

fn read_u64_le(buf: &[u8], off: usize) -> u64 {
  let lo: u64 = read_u32_le(buf, off) as u64
  let hi: u64 = read_u32_le(buf, off + 4usize) as u64
  lo | (hi << 32u64)
}

fn write_u64_le(buf: &mut [u8], off: usize, v: u64) -> () {
  write_u32_le(buf, off, (v & 0xffffffffu64) as u32)
  write_u32_le(buf, off + 4usize, ((v >> 32u64) & 0xffffffffu64) as u32)
}

fn fmix32(x0: u32) -> u32 {
  let mut x: u32 = x0
  x = x ^ (x >> 16u32)
  x = wrapping_mul(x, 0x85ebca6bu32)
  x = x ^ (x >> 13u32)
  x = wrapping_mul(x, 0xc2b2ae35u32)
  x = x ^ (x >> 16u32)
  x
}

fn splitmix64(x0: u64) -> u64 {
  let mut z: u64 = x0 + 0x9e3779b97f4a7c15u64
  z = wrapping_mul(z ^ (z >> 30u64), 0xbf58476d1ce4e5b9u64)
  z = wrapping_mul(z ^ (z >> 27u64), 0x94d049bb133111ebu64)
  z ^ (z >> 31u64)
}

fn fill_det_bytes(out: &mut [u8], len: usize, tag: u32, idx: u32) -> () {
  let mut off: usize = 0usize
  let mut widx: u32 = 0u32
  while off < len {
    let w: u32 = fmix32(tag ^ (wrapping_mul(idx, 0x9e3779b1u32)) ^ (wrapping_mul(widx, 0x7f4a7c15u32)))
    let rem: usize = len - off
    if rem >= 4usize {
      write_u32_le(out, off, w)
      off = off + 4usize
    } else {
      for k in 0usize..rem {
        out[off + k] = ((w >> ((k * 8usize) as u32)) & 255u32) as u8
      }
      off = len
    }
    widx = widx + 1u32
  }
}

// ============================================================================
// 2. Shared GF(2^255 - 19) Field Arithmetic (Ref10 10x25.5-bit signed i64)
//    Used by both RFC 7748 X25519 and RFC 8032 Ed25519. Zero u128, zero unsafe.
// ============================================================================

fn fe_zero(o: &mut [i64]) -> ()
  requires o.len() >= 10usize
{
  o[0] = 0i64; o[1] = 0i64; o[2] = 0i64; o[3] = 0i64; o[4] = 0i64
  o[5] = 0i64; o[6] = 0i64; o[7] = 0i64; o[8] = 0i64; o[9] = 0i64
}

fn fe_one(o: &mut [i64]) -> ()
  requires o.len() >= 10usize
{
  o[0] = 1i64; o[1] = 0i64; o[2] = 0i64; o[3] = 0i64; o[4] = 0i64
  o[5] = 0i64; o[6] = 0i64; o[7] = 0i64; o[8] = 0i64; o[9] = 0i64
}

fn fe_copy(o: &mut [i64], a: &[i64]) -> ()
  requires o.len() >= 10usize && a.len() >= 10usize
{
  o[0] = a[0]; o[1] = a[1]; o[2] = a[2]; o[3] = a[3]; o[4] = a[4]
  o[5] = a[5]; o[6] = a[6]; o[7] = a[7]; o[8] = a[8]; o[9] = a[9]
}

fn fe_add(o: &mut [i64], a: &[i64], b: &[i64]) -> ()
  requires o.len() >= 10usize && a.len() >= 10usize && b.len() >= 10usize
{
  o[0] = a[0] + b[0]; o[1] = a[1] + b[1]; o[2] = a[2] + b[2]; o[3] = a[3] + b[3]; o[4] = a[4] + b[4]
  o[5] = a[5] + b[5]; o[6] = a[6] + b[6]; o[7] = a[7] + b[7]; o[8] = a[8] + b[8]; o[9] = a[9] + b[9]
}

fn fe_add_ip(o: &mut [i64], b: &[i64]) -> ()
  requires o.len() >= 10usize && b.len() >= 10usize
{
  o[0] = o[0] + b[0]; o[1] = o[1] + b[1]; o[2] = o[2] + b[2]; o[3] = o[3] + b[3]; o[4] = o[4] + b[4]
  o[5] = o[5] + b[5]; o[6] = o[6] + b[6]; o[7] = o[7] + b[7]; o[8] = o[8] + b[8]; o[9] = o[9] + b[9]
}

fn fe_sub(o: &mut [i64], a: &[i64], b: &[i64]) -> ()
  requires o.len() >= 10usize && a.len() >= 10usize && b.len() >= 10usize
{
  o[0] = a[0] - b[0]; o[1] = a[1] - b[1]; o[2] = a[2] - b[2]; o[3] = a[3] - b[3]; o[4] = a[4] - b[4]
  o[5] = a[5] - b[5]; o[6] = a[6] - b[6]; o[7] = a[7] - b[7]; o[8] = a[8] - b[8]; o[9] = a[9] - b[9]
}

fn fe_sub_ip(o: &mut [i64], b: &[i64]) -> ()
  requires o.len() >= 10usize && b.len() >= 10usize
{
  o[0] = o[0] - b[0]; o[1] = o[1] - b[1]; o[2] = o[2] - b[2]; o[3] = o[3] - b[3]; o[4] = o[4] - b[4]
  o[5] = o[5] - b[5]; o[6] = o[6] - b[6]; o[7] = o[7] - b[7]; o[8] = o[8] - b[8]; o[9] = o[9] - b[9]
}

fn fe_neg(o: &mut [i64], a: &[i64]) -> ()
  requires o.len() >= 10usize && a.len() >= 10usize
{
  o[0] = 0i64 - a[0]; o[1] = 0i64 - a[1]; o[2] = 0i64 - a[2]; o[3] = 0i64 - a[3]; o[4] = 0i64 - a[4]
  o[5] = 0i64 - a[5]; o[6] = 0i64 - a[6]; o[7] = 0i64 - a[7]; o[8] = 0i64 - a[8]; o[9] = 0i64 - a[9]
}

fn fe_neg_ip(o: &mut [i64]) -> ()
  requires o.len() >= 10usize
{
  o[0] = 0i64 - o[0]; o[1] = 0i64 - o[1]; o[2] = 0i64 - o[2]; o[3] = 0i64 - o[3]; o[4] = 0i64 - o[4]
  o[5] = 0i64 - o[5]; o[6] = 0i64 - o[6]; o[7] = 0i64 - o[7]; o[8] = 0i64 - o[8]; o[9] = 0i64 - o[9]
}

fn fe_cswap(p: &mut [i64], q: &mut [i64], b: i64) -> ()
  requires p.len() >= 10usize && q.len() >= 10usize
{
  let m: i64 = 0i64 - b
  let t0: i64 = m & (p[0] ^ q[0]); p[0] = p[0] ^ t0; q[0] = q[0] ^ t0
  let t1: i64 = m & (p[1] ^ q[1]); p[1] = p[1] ^ t1; q[1] = q[1] ^ t1
  let t2: i64 = m & (p[2] ^ q[2]); p[2] = p[2] ^ t2; q[2] = q[2] ^ t2
  let t3: i64 = m & (p[3] ^ q[3]); p[3] = p[3] ^ t3; q[3] = q[3] ^ t3
  let t4: i64 = m & (p[4] ^ q[4]); p[4] = p[4] ^ t4; q[4] = q[4] ^ t4
  let t5: i64 = m & (p[5] ^ q[5]); p[5] = p[5] ^ t5; q[5] = q[5] ^ t5
  let t6: i64 = m & (p[6] ^ q[6]); p[6] = p[6] ^ t6; q[6] = q[6] ^ t6
  let t7: i64 = m & (p[7] ^ q[7]); p[7] = p[7] ^ t7; q[7] = q[7] ^ t7
  let t8: i64 = m & (p[8] ^ q[8]); p[8] = p[8] ^ t8; q[8] = q[8] ^ t8
  let t9: i64 = m & (p[9] ^ q[9]); p[9] = p[9] ^ t9; q[9] = q[9] ^ t9
}

fn fe_cmov(f: &mut [i64], g: &[i64], b: i64) -> ()
  requires f.len() >= 10usize && g.len() >= 10usize
{
  let m: i64 = 0i64 - b
  f[0] = f[0] ^ (m & (f[0] ^ g[0])); f[1] = f[1] ^ (m & (f[1] ^ g[1]))
  f[2] = f[2] ^ (m & (f[2] ^ g[2])); f[3] = f[3] ^ (m & (f[3] ^ g[3]))
  f[4] = f[4] ^ (m & (f[4] ^ g[4])); f[5] = f[5] ^ (m & (f[5] ^ g[5]))
  f[6] = f[6] ^ (m & (f[6] ^ g[6])); f[7] = f[7] ^ (m & (f[7] ^ g[7]))
  f[8] = f[8] ^ (m & (f[8] ^ g[8])); f[9] = f[9] ^ (m & (f[9] ^ g[9]))
}

fn fe_unpack(o: &mut [i64], s: &[u8]) -> ()
  requires o.len() >= 10usize && s.len() >= 32usize
{
  let u0: u64 = read_u32_le_req(s, 0usize) as u64
  let u3: u64 = read_u32_le_req(s, 3usize) as u64
  let u6: u64 = read_u32_le_req(s, 6usize) as u64
  let u9: u64 = read_u32_le_req(s, 9usize) as u64
  let u12: u64 = read_u32_le_req(s, 12usize) as u64
  let u16: u64 = read_u32_le_req(s, 16usize) as u64
  let u19: u64 = read_u32_le_req(s, 19usize) as u64
  let u22: u64 = read_u32_le_req(s, 22usize) as u64
  let u25: u64 = read_u32_le_req(s, 25usize) as u64
  let u28: u64 = read_u32_le_req(s, 28usize) as u64
  o[0] = (u0 & 0x03ffffffu64) as i64
  o[1] = ((u3 >> 2u64) & 0x01ffffffu64) as i64
  o[2] = ((u6 >> 3u64) & 0x03ffffffu64) as i64
  o[3] = ((u9 >> 5u64) & 0x01ffffffu64) as i64
  o[4] = ((u12 >> 6u64) & 0x03ffffffu64) as i64
  o[5] = (u16 & 0x01ffffffu64) as i64
  o[6] = ((u19 >> 1u64) & 0x03ffffffu64) as i64
  o[7] = ((u22 >> 3u64) & 0x01ffffffu64) as i64
  o[8] = ((u25 >> 4u64) & 0x03ffffffu64) as i64
  o[9] = ((u28 >> 6u64) & 0x01ffffffu64) as i64
}

fn fe_pack(s: &mut [u8], h: &[i64]) -> ()
  requires s.len() >= 32usize && h.len() >= 10usize
{
  let mut h0: i64 = h[0]; let mut h1: i64 = h[1]; let mut h2: i64 = h[2]
  let mut h3: i64 = h[3]; let mut h4: i64 = h[4]; let mut h5: i64 = h[5]
  let mut h6: i64 = h[6]; let mut h7: i64 = h[7]; let mut h8: i64 = h[8]
  let mut h9: i64 = h[9]
  let mut c: i64 = 0i64

  c = h0 >> 26i64; h1 = h1 + c; h0 = h0 - (c << 26i64)
  c = h1 >> 25i64; h2 = h2 + c; h1 = h1 - (c << 25i64)
  c = h2 >> 26i64; h3 = h3 + c; h2 = h2 - (c << 26i64)
  c = h3 >> 25i64; h4 = h4 + c; h3 = h3 - (c << 25i64)
  c = h4 >> 26i64; h5 = h5 + c; h4 = h4 - (c << 26i64)
  c = h5 >> 25i64; h6 = h6 + c; h5 = h5 - (c << 25i64)
  c = h6 >> 26i64; h7 = h7 + c; h6 = h6 - (c << 26i64)
  c = h7 >> 25i64; h8 = h8 + c; h7 = h7 - (c << 25i64)
  c = h8 >> 26i64; h9 = h9 + c; h8 = h8 - (c << 26i64)
  c = h9 >> 25i64; h0 = h0 + c * 19i64; h9 = h9 - (c << 25i64)

  c = h0 >> 26i64; h1 = h1 + c; h0 = h0 - (c << 26i64)
  c = h1 >> 25i64; h2 = h2 + c; h1 = h1 - (c << 25i64)
  c = h2 >> 26i64; h3 = h3 + c; h2 = h2 - (c << 26i64)
  c = h3 >> 25i64; h4 = h4 + c; h3 = h3 - (c << 25i64)
  c = h4 >> 26i64; h5 = h5 + c; h4 = h4 - (c << 26i64)
  c = h5 >> 25i64; h6 = h6 + c; h5 = h5 - (c << 25i64)
  c = h6 >> 26i64; h7 = h7 + c; h6 = h6 - (c << 26i64)
  c = h7 >> 25i64; h8 = h8 + c; h7 = h7 - (c << 25i64)
  c = h8 >> 26i64; h9 = h9 + c; h8 = h8 - (c << 26i64)
  c = h9 >> 25i64; h0 = h0 + c * 19i64; h9 = h9 - (c << 25i64)
  c = h0 >> 26i64; h1 = h1 + c; h0 = h0 - (c << 26i64)

  let mut q: i64 = (h0 + 19i64) >> 26i64
  q = (h1 + q) >> 25i64
  q = (h2 + q) >> 26i64
  q = (h3 + q) >> 25i64
  q = (h4 + q) >> 26i64
  q = (h5 + q) >> 25i64
  q = (h6 + q) >> 26i64
  q = (h7 + q) >> 25i64
  q = (h8 + q) >> 26i64
  q = (h9 + q) >> 25i64

  h0 = h0 + 19i64 * q
  c = h0 >> 26i64; h1 = h1 + c; h0 = h0 - (c << 26i64)
  c = h1 >> 25i64; h2 = h2 + c; h1 = h1 - (c << 25i64)
  c = h2 >> 26i64; h3 = h3 + c; h2 = h2 - (c << 26i64)
  c = h3 >> 25i64; h4 = h4 + c; h3 = h3 - (c << 25i64)
  c = h4 >> 26i64; h5 = h5 + c; h4 = h4 - (c << 26i64)
  c = h5 >> 25i64; h6 = h6 + c; h5 = h5 - (c << 25i64)
  c = h6 >> 26i64; h7 = h7 + c; h6 = h6 - (c << 26i64)
  c = h7 >> 25i64; h8 = h8 + c; h7 = h7 - (c << 25i64)
  c = h8 >> 26i64; h9 = h9 + c; h8 = h8 - (c << 26i64)
  c = h9 >> 25i64; h9 = h9 - (c << 25i64)

  let u0: u64 = (h0 & 0x03ffffffi64) as u64
  let u1: u64 = (h1 & 0x01ffffffi64) as u64
  let u2: u64 = (h2 & 0x03ffffffi64) as u64
  let u3: u64 = (h3 & 0x01ffffffi64) as u64
  let u4: u64 = (h4 & 0x03ffffffi64) as u64
  let u5: u64 = (h5 & 0x01ffffffi64) as u64
  let u6: u64 = (h6 & 0x03ffffffi64) as u64
  let u7: u64 = (h7 & 0x01ffffffi64) as u64
  let u8v: u64 = (h8 & 0x03ffffffi64) as u64
  let u9: u64 = (h9 & 0x01ffffffi64) as u64
  write_u32_le_req(s, 0usize, (u0 | (u1 << 26u64)) as u32)
  write_u32_le_req(s, 4usize, ((u1 >> 6u64) | (u2 << 19u64)) as u32)
  write_u32_le_req(s, 8usize, ((u2 >> 13u64) | (u3 << 13u64)) as u32)
  write_u32_le_req(s, 12usize, ((u3 >> 19u64) | (u4 << 6u64)) as u32)
  write_u32_le_req(s, 16usize, (u5 | (u6 << 25u64)) as u32)
  write_u32_le_req(s, 20usize, ((u6 >> 7u64) | (u7 << 19u64)) as u32)
  write_u32_le_req(s, 24usize, ((u7 >> 13u64) | (u8v << 12u64)) as u32)
  write_u32_le_req(s, 28usize, ((u8v >> 20u64) | (u9 << 6u64)) as u32)
}

fn fe_mul(o: &mut [i64], f: &[i64], g: &[i64]) -> ()
  requires o.len() >= 10usize && f.len() >= 10usize && g.len() >= 10usize
{
  let f0: i64 = f[0]; let f1: i64 = f[1]; let f2: i64 = f[2]
  let f3: i64 = f[3]; let f4: i64 = f[4]; let f5: i64 = f[5]
  let f6: i64 = f[6]; let f7: i64 = f[7]; let f8: i64 = f[8]; let f9: i64 = f[9]
  let g0: i64 = g[0]; let g1: i64 = g[1]; let g2: i64 = g[2]
  let g3: i64 = g[3]; let g4: i64 = g[4]; let g5: i64 = g[5]
  let g6: i64 = g[6]; let g7: i64 = g[7]; let g8: i64 = g[8]; let g9: i64 = g[9]
  let g19_1: i64 = g1 * 19i64; let g19_2: i64 = g2 * 19i64; let g19_3: i64 = g3 * 19i64
  let g19_4: i64 = g4 * 19i64; let g19_5: i64 = g5 * 19i64; let g19_6: i64 = g6 * 19i64
  let g19_7: i64 = g7 * 19i64; let g19_8: i64 = g8 * 19i64; let g19_9: i64 = g9 * 19i64
  let f2_1: i64 = f1 + f1; let f2_3: i64 = f3 + f3; let f2_5: i64 = f5 + f5
  let f2_7: i64 = f7 + f7; let f2_9: i64 = f9 + f9

  let mut h0: i64 = f0 * g0 + f2_1 * g19_9 + f2 * g19_8 + f2_3 * g19_7 + f4 * g19_6 + f2_5 * g19_5 + f6 * g19_4 + f2_7 * g19_3 + f8 * g19_2 + f2_9 * g19_1
  let mut h1: i64 = f0 * g1 + f1 * g0 + f2 * g19_9 + f3 * g19_8 + f4 * g19_7 + f5 * g19_6 + f6 * g19_5 + f7 * g19_4 + f8 * g19_3 + f9 * g19_2
  let mut h2: i64 = f0 * g2 + f2_1 * g1 + f2 * g0 + f2_3 * g19_9 + f4 * g19_8 + f2_5 * g19_7 + f6 * g19_6 + f2_7 * g19_5 + f8 * g19_4 + f2_9 * g19_3
  let mut h3: i64 = f0 * g3 + f1 * g2 + f2 * g1 + f3 * g0 + f4 * g19_9 + f5 * g19_8 + f6 * g19_7 + f7 * g19_6 + f8 * g19_5 + f9 * g19_4
  let mut h4: i64 = f0 * g4 + f2_1 * g3 + f2 * g2 + f2_3 * g1 + f4 * g0 + f2_5 * g19_9 + f6 * g19_8 + f2_7 * g19_7 + f8 * g19_6 + f2_9 * g19_5
  let mut h5: i64 = f0 * g5 + f1 * g4 + f2 * g3 + f3 * g2 + f4 * g1 + f5 * g0 + f6 * g19_9 + f7 * g19_8 + f8 * g19_7 + f9 * g19_6
  let mut h6: i64 = f0 * g6 + f2_1 * g5 + f2 * g4 + f2_3 * g3 + f4 * g2 + f2_5 * g1 + f6 * g0 + f2_7 * g19_9 + f8 * g19_8 + f2_9 * g19_7
  let mut h7: i64 = f0 * g7 + f1 * g6 + f2 * g5 + f3 * g4 + f4 * g3 + f5 * g2 + f6 * g1 + f7 * g0 + f8 * g19_9 + f9 * g19_8
  let mut h8: i64 = f0 * g8 + f2_1 * g7 + f2 * g6 + f2_3 * g5 + f4 * g4 + f2_5 * g3 + f6 * g2 + f2_7 * g1 + f8 * g0 + f2_9 * g19_9
  let mut h9: i64 = f0 * g9 + f1 * g8 + f2 * g7 + f3 * g6 + f4 * g5 + f5 * g4 + f6 * g3 + f7 * g2 + f8 * g1 + f9 * g0

  let mut c: i64 = 0i64
  c = (h0 + 33554432i64) >> 26i64; h1 = h1 + c; h0 = h0 - (c << 26i64)
  c = (h1 + 16777216i64) >> 25i64; h2 = h2 + c; h1 = h1 - (c << 25i64)
  c = (h2 + 33554432i64) >> 26i64; h3 = h3 + c; h2 = h2 - (c << 26i64)
  c = (h3 + 16777216i64) >> 25i64; h4 = h4 + c; h3 = h3 - (c << 25i64)
  c = (h4 + 33554432i64) >> 26i64; h5 = h5 + c; h4 = h4 - (c << 26i64)
  c = (h5 + 16777216i64) >> 25i64; h6 = h6 + c; h5 = h5 - (c << 25i64)
  c = (h6 + 33554432i64) >> 26i64; h7 = h7 + c; h6 = h6 - (c << 26i64)
  c = (h7 + 16777216i64) >> 25i64; h8 = h8 + c; h7 = h7 - (c << 25i64)
  c = (h8 + 33554432i64) >> 26i64; h9 = h9 + c; h8 = h8 - (c << 26i64)
  c = (h9 + 16777216i64) >> 25i64; h0 = h0 + c * 19i64; h9 = h9 - (c << 25i64)
  c = (h0 + 33554432i64) >> 26i64; h1 = h1 + c; h0 = h0 - (c << 26i64)

  o[0] = h0; o[1] = h1; o[2] = h2; o[3] = h3; o[4] = h4
  o[5] = h5; o[6] = h6; o[7] = h7; o[8] = h8; o[9] = h9
}

fn fe_mul_ip(f: &mut [i64], g: &[i64]) -> ()
  requires f.len() >= 10usize && g.len() >= 10usize
{
  let f0: i64 = f[0]; let f1: i64 = f[1]; let f2: i64 = f[2]
  let f3: i64 = f[3]; let f4: i64 = f[4]; let f5: i64 = f[5]
  let f6: i64 = f[6]; let f7: i64 = f[7]; let f8: i64 = f[8]; let f9: i64 = f[9]
  let g0: i64 = g[0]; let g1: i64 = g[1]; let g2: i64 = g[2]
  let g3: i64 = g[3]; let g4: i64 = g[4]; let g5: i64 = g[5]
  let g6: i64 = g[6]; let g7: i64 = g[7]; let g8: i64 = g[8]; let g9: i64 = g[9]
  let g19_1: i64 = g1 * 19i64; let g19_2: i64 = g2 * 19i64; let g19_3: i64 = g3 * 19i64
  let g19_4: i64 = g4 * 19i64; let g19_5: i64 = g5 * 19i64; let g19_6: i64 = g6 * 19i64
  let g19_7: i64 = g7 * 19i64; let g19_8: i64 = g8 * 19i64; let g19_9: i64 = g9 * 19i64
  let f2_1: i64 = f1 + f1; let f2_3: i64 = f3 + f3; let f2_5: i64 = f5 + f5
  let f2_7: i64 = f7 + f7; let f2_9: i64 = f9 + f9

  let mut h0: i64 = f0 * g0 + f2_1 * g19_9 + f2 * g19_8 + f2_3 * g19_7 + f4 * g19_6 + f2_5 * g19_5 + f6 * g19_4 + f2_7 * g19_3 + f8 * g19_2 + f2_9 * g19_1
  let mut h1: i64 = f0 * g1 + f1 * g0 + f2 * g19_9 + f3 * g19_8 + f4 * g19_7 + f5 * g19_6 + f6 * g19_5 + f7 * g19_4 + f8 * g19_3 + f9 * g19_2
  let mut h2: i64 = f0 * g2 + f2_1 * g1 + f2 * g0 + f2_3 * g19_9 + f4 * g19_8 + f2_5 * g19_7 + f6 * g19_6 + f2_7 * g19_5 + f8 * g19_4 + f2_9 * g19_3
  let mut h3: i64 = f0 * g3 + f1 * g2 + f2 * g1 + f3 * g0 + f4 * g19_9 + f5 * g19_8 + f6 * g19_7 + f7 * g19_6 + f8 * g19_5 + f9 * g19_4
  let mut h4: i64 = f0 * g4 + f2_1 * g3 + f2 * g2 + f2_3 * g1 + f4 * g0 + f2_5 * g19_9 + f6 * g19_8 + f2_7 * g19_7 + f8 * g19_6 + f2_9 * g19_5
  let mut h5: i64 = f0 * g5 + f1 * g4 + f2 * g3 + f3 * g2 + f4 * g1 + f5 * g0 + f6 * g19_9 + f7 * g19_8 + f8 * g19_7 + f9 * g19_6
  let mut h6: i64 = f0 * g6 + f2_1 * g5 + f2 * g4 + f2_3 * g3 + f4 * g2 + f2_5 * g1 + f6 * g0 + f2_7 * g19_9 + f8 * g19_8 + f2_9 * g19_7
  let mut h7: i64 = f0 * g7 + f1 * g6 + f2 * g5 + f3 * g4 + f4 * g3 + f5 * g2 + f6 * g1 + f7 * g0 + f8 * g19_9 + f9 * g19_8
  let mut h8: i64 = f0 * g8 + f2_1 * g7 + f2 * g6 + f2_3 * g5 + f4 * g4 + f2_5 * g3 + f6 * g2 + f2_7 * g1 + f8 * g0 + f2_9 * g19_9
  let mut h9: i64 = f0 * g9 + f1 * g8 + f2 * g7 + f3 * g6 + f4 * g5 + f5 * g4 + f6 * g3 + f7 * g2 + f8 * g1 + f9 * g0

  let mut c: i64 = 0i64
  c = (h0 + 33554432i64) >> 26i64; h1 = h1 + c; h0 = h0 - (c << 26i64)
  c = (h1 + 16777216i64) >> 25i64; h2 = h2 + c; h1 = h1 - (c << 25i64)
  c = (h2 + 33554432i64) >> 26i64; h3 = h3 + c; h2 = h2 - (c << 26i64)
  c = (h3 + 16777216i64) >> 25i64; h4 = h4 + c; h3 = h3 - (c << 25i64)
  c = (h4 + 33554432i64) >> 26i64; h5 = h5 + c; h4 = h4 - (c << 26i64)
  c = (h5 + 16777216i64) >> 25i64; h6 = h6 + c; h5 = h5 - (c << 25i64)
  c = (h6 + 33554432i64) >> 26i64; h7 = h7 + c; h6 = h6 - (c << 26i64)
  c = (h7 + 16777216i64) >> 25i64; h8 = h8 + c; h7 = h7 - (c << 25i64)
  c = (h8 + 33554432i64) >> 26i64; h9 = h9 + c; h8 = h8 - (c << 26i64)
  c = (h9 + 16777216i64) >> 25i64; h0 = h0 + c * 19i64; h9 = h9 - (c << 25i64)
  c = (h0 + 33554432i64) >> 26i64; h1 = h1 + c; h0 = h0 - (c << 26i64)

  f[0] = h0; f[1] = h1; f[2] = h2; f[3] = h3; f[4] = h4
  f[5] = h5; f[6] = h6; f[7] = h7; f[8] = h8; f[9] = h9
}

fn fe_sq(o: &mut [i64], f: &[i64]) -> ()
  requires o.len() >= 10usize && f.len() >= 10usize
{
  let f0: i64 = f[0]; let f1: i64 = f[1]; let f2: i64 = f[2]
  let f3: i64 = f[3]; let f4: i64 = f[4]; let f5: i64 = f[5]
  let f6: i64 = f[6]; let f7: i64 = f[7]; let f8: i64 = f[8]; let f9: i64 = f[9]
  let f2_0: i64 = f0 + f0; let f2_1: i64 = f1 + f1; let f2_2: i64 = f2 + f2
  let f2_3: i64 = f3 + f3; let f2_4: i64 = f4 + f4; let f2_5: i64 = f5 + f5
  let f2_6: i64 = f6 + f6; let f2_7: i64 = f7 + f7; let f2_8: i64 = f8 + f8

  let mut h0: i64 = f0 * f0 + 38i64 * (f2_1 * f9 + f2_3 * f7 + f5 * f5) + 19i64 * (f2_2 * f8 + f2_4 * f6)
  let mut h1: i64 = f2_0 * f1 + 19i64 * (f2_2 * f9 + f2_3 * f8 + f2_4 * f7 + f2_5 * f6)
  let mut h2: i64 = f2_0 * f2 + f2_1 * f1 + 38i64 * (f2_3 * f9 + f2_5 * f7) + 19i64 * (f2_4 * f8 + f6 * f6)
  let mut h3: i64 = f2_0 * f3 + f2_1 * f2 + 19i64 * (f2_4 * f9 + f2_5 * f8 + f2_6 * f7)
  let mut h4: i64 = f2_0 * f4 + f2_1 * f2_3 + f2 * f2 + 38i64 * (f2_5 * f9 + f7 * f7) + 19i64 * (f2_6 * f8)
  let mut h5: i64 = f2_0 * f5 + f2_1 * f4 + f2_2 * f3 + 19i64 * (f2_6 * f9 + f2_7 * f8)
  let mut h6: i64 = f2_0 * f6 + f2_1 * f2_5 + f2_2 * f4 + f2_3 * f3 + 38i64 * (f2_7 * f9) + 19i64 * (f8 * f8)
  let mut h7: i64 = f2_0 * f7 + f2_1 * f6 + f2_2 * f5 + f2_3 * f4 + 19i64 * (f2_8 * f9)
  let mut h8: i64 = f2_0 * f8 + f2_1 * f2_7 + f2_2 * f6 + f2_3 * f2_5 + f4 * f4 + 38i64 * (f9 * f9)
  let mut h9: i64 = f2_0 * f9 + f2_1 * f8 + f2_2 * f7 + f2_3 * f6 + f2_4 * f5

  let mut c: i64 = 0i64
  c = (h0 + 33554432i64) >> 26i64; h1 = h1 + c; h0 = h0 - (c << 26i64)
  c = (h1 + 16777216i64) >> 25i64; h2 = h2 + c; h1 = h1 - (c << 25i64)
  c = (h2 + 33554432i64) >> 26i64; h3 = h3 + c; h2 = h2 - (c << 26i64)
  c = (h3 + 16777216i64) >> 25i64; h4 = h4 + c; h3 = h3 - (c << 25i64)
  c = (h4 + 33554432i64) >> 26i64; h5 = h5 + c; h4 = h4 - (c << 26i64)
  c = (h5 + 16777216i64) >> 25i64; h6 = h6 + c; h5 = h5 - (c << 25i64)
  c = (h6 + 33554432i64) >> 26i64; h7 = h7 + c; h6 = h6 - (c << 26i64)
  c = (h7 + 16777216i64) >> 25i64; h8 = h8 + c; h7 = h7 - (c << 25i64)
  c = (h8 + 33554432i64) >> 26i64; h9 = h9 + c; h8 = h8 - (c << 26i64)
  c = (h9 + 16777216i64) >> 25i64; h0 = h0 + c * 19i64; h9 = h9 - (c << 25i64)
  c = (h0 + 33554432i64) >> 26i64; h1 = h1 + c; h0 = h0 - (c << 26i64)

  o[0] = h0; o[1] = h1; o[2] = h2; o[3] = h3; o[4] = h4
  o[5] = h5; o[6] = h6; o[7] = h7; o[8] = h8; o[9] = h9
}

fn fe_sq_ip(f: &mut [i64]) -> ()
  requires f.len() >= 10usize
{
  let f0: i64 = f[0]; let f1: i64 = f[1]; let f2: i64 = f[2]
  let f3: i64 = f[3]; let f4: i64 = f[4]; let f5: i64 = f[5]
  let f6: i64 = f[6]; let f7: i64 = f[7]; let f8: i64 = f[8]; let f9: i64 = f[9]
  let f2_0: i64 = f0 + f0; let f2_1: i64 = f1 + f1; let f2_2: i64 = f2 + f2
  let f2_3: i64 = f3 + f3; let f2_4: i64 = f4 + f4; let f2_5: i64 = f5 + f5
  let f2_6: i64 = f6 + f6; let f2_7: i64 = f7 + f7; let f2_8: i64 = f8 + f8

  let mut h0: i64 = f0 * f0 + 38i64 * (f2_1 * f9 + f2_3 * f7 + f5 * f5) + 19i64 * (f2_2 * f8 + f2_4 * f6)
  let mut h1: i64 = f2_0 * f1 + 19i64 * (f2_2 * f9 + f2_3 * f8 + f2_4 * f7 + f2_5 * f6)
  let mut h2: i64 = f2_0 * f2 + f2_1 * f1 + 38i64 * (f2_3 * f9 + f2_5 * f7) + 19i64 * (f2_4 * f8 + f6 * f6)
  let mut h3: i64 = f2_0 * f3 + f2_1 * f2 + 19i64 * (f2_4 * f9 + f2_5 * f8 + f2_6 * f7)
  let mut h4: i64 = f2_0 * f4 + f2_1 * f2_3 + f2 * f2 + 38i64 * (f2_5 * f9 + f7 * f7) + 19i64 * (f2_6 * f8)
  let mut h5: i64 = f2_0 * f5 + f2_1 * f4 + f2_2 * f3 + 19i64 * (f2_6 * f9 + f2_7 * f8)
  let mut h6: i64 = f2_0 * f6 + f2_1 * f2_5 + f2_2 * f4 + f2_3 * f3 + 38i64 * (f2_7 * f9) + 19i64 * (f8 * f8)
  let mut h7: i64 = f2_0 * f7 + f2_1 * f6 + f2_2 * f5 + f2_3 * f4 + 19i64 * (f2_8 * f9)
  let mut h8: i64 = f2_0 * f8 + f2_1 * f2_7 + f2_2 * f6 + f2_3 * f2_5 + f4 * f4 + 38i64 * (f9 * f9)
  let mut h9: i64 = f2_0 * f9 + f2_1 * f8 + f2_2 * f7 + f2_3 * f6 + f2_4 * f5

  let mut c: i64 = 0i64
  c = (h0 + 33554432i64) >> 26i64; h1 = h1 + c; h0 = h0 - (c << 26i64)
  c = (h1 + 16777216i64) >> 25i64; h2 = h2 + c; h1 = h1 - (c << 25i64)
  c = (h2 + 33554432i64) >> 26i64; h3 = h3 + c; h2 = h2 - (c << 26i64)
  c = (h3 + 16777216i64) >> 25i64; h4 = h4 + c; h3 = h3 - (c << 25i64)
  c = (h4 + 33554432i64) >> 26i64; h5 = h5 + c; h4 = h4 - (c << 26i64)
  c = (h5 + 16777216i64) >> 25i64; h6 = h6 + c; h5 = h5 - (c << 25i64)
  c = (h6 + 33554432i64) >> 26i64; h7 = h7 + c; h6 = h6 - (c << 26i64)
  c = (h7 + 16777216i64) >> 25i64; h8 = h8 + c; h7 = h7 - (c << 25i64)
  c = (h8 + 33554432i64) >> 26i64; h9 = h9 + c; h8 = h8 - (c << 26i64)
  c = (h9 + 16777216i64) >> 25i64; h0 = h0 + c * 19i64; h9 = h9 - (c << 25i64)
  c = (h0 + 33554432i64) >> 26i64; h1 = h1 + c; h0 = h0 - (c << 26i64)

  f[0] = h0; f[1] = h1; f[2] = h2; f[3] = h3; f[4] = h4
  f[5] = h5; f[6] = h6; f[7] = h7; f[8] = h8; f[9] = h9
}

fn fe_mul121665(o: &mut [i64], f: &[i64]) -> ()
  requires o.len() >= 10usize && f.len() >= 10usize
{
  let mut h0: i64 = f[0] * 121665i64; let mut h1: i64 = f[1] * 121665i64
  let mut h2: i64 = f[2] * 121665i64; let mut h3: i64 = f[3] * 121665i64
  let mut h4: i64 = f[4] * 121665i64; let mut h5: i64 = f[5] * 121665i64
  let mut h6: i64 = f[6] * 121665i64; let mut h7: i64 = f[7] * 121665i64
  let mut h8: i64 = f[8] * 121665i64; let mut h9: i64 = f[9] * 121665i64
  let mut c: i64 = 0i64
  c = (h0 + 33554432i64) >> 26i64; h1 = h1 + c; h0 = h0 - (c << 26i64)
  c = (h1 + 16777216i64) >> 25i64; h2 = h2 + c; h1 = h1 - (c << 25i64)
  c = (h2 + 33554432i64) >> 26i64; h3 = h3 + c; h2 = h2 - (c << 26i64)
  c = (h3 + 16777216i64) >> 25i64; h4 = h4 + c; h3 = h3 - (c << 25i64)
  c = (h4 + 33554432i64) >> 26i64; h5 = h5 + c; h4 = h4 - (c << 26i64)
  c = (h5 + 16777216i64) >> 25i64; h6 = h6 + c; h5 = h5 - (c << 25i64)
  c = (h6 + 33554432i64) >> 26i64; h7 = h7 + c; h6 = h6 - (c << 26i64)
  c = (h7 + 16777216i64) >> 25i64; h8 = h8 + c; h7 = h7 - (c << 25i64)
  c = (h8 + 33554432i64) >> 26i64; h9 = h9 + c; h8 = h8 - (c << 26i64)
  c = (h9 + 16777216i64) >> 25i64; h0 = h0 + c * 19i64; h9 = h9 - (c << 25i64)
  c = (h0 + 33554432i64) >> 26i64; h1 = h1 + c; h0 = h0 - (c << 26i64)
  o[0] = h0; o[1] = h1; o[2] = h2; o[3] = h3; o[4] = h4
  o[5] = h5; o[6] = h6; o[7] = h7; o[8] = h8; o[9] = h9
}


// Offset-based GF(2^255 - 19) helpers for zero-slice, statically verified calls.
fn fe_zero_at(o: &mut [i64], oo: usize) -> ()
  requires oo + 10usize <= o.len()
{
  for i in 0usize..10usize { o[oo + i] = 0i64 }
}

fn fe_one_at(o: &mut [i64], oo: usize) -> ()
  requires oo + 10usize <= o.len()
{
  for i in 0usize..10usize { o[oo + i] = if i == 0usize { 1i64 } else { 0i64 } }
}

fn fe_copy_at(o: &mut [i64], oo: usize, a: &[i64], ao: usize) -> ()
  requires oo + 10usize <= o.len() && ao + 10usize <= a.len()
{
  for i in 0usize..10usize { o[oo + i] = a[ao + i] }
}

fn fe_copy_sc(sc: &mut [i64], oo: usize, ao: usize) -> ()
  requires oo + 10usize <= sc.len() && ao + 10usize <= sc.len()
{
  for i in 0usize..10usize { sc[oo + i] = sc[ao + i] }
}

fn fe_add_at(o: &mut [i64], oo: usize, a: &[i64], ao: usize, b: &[i64], bo: usize) -> ()
  requires oo + 10usize <= o.len() && ao + 10usize <= a.len() && bo + 10usize <= b.len()
{
  for i in 0usize..10usize { o[oo + i] = a[ao + i] + b[bo + i] }
}

fn fe_add_sc(sc: &mut [i64], oo: usize, ao: usize, bo: usize) -> ()
  requires oo + 10usize <= sc.len() && ao + 10usize <= sc.len() && bo + 10usize <= sc.len()
{
  for i in 0usize..10usize { sc[oo + i] = sc[ao + i] + sc[bo + i] }
}

fn fe_add_ip_sc(sc: &mut [i64], oo: usize, bo: usize) -> ()
  requires oo + 10usize <= sc.len() && bo + 10usize <= sc.len()
{
  for i in 0usize..10usize { sc[oo + i] = sc[oo + i] + sc[bo + i] }
}

fn fe_sub_at(o: &mut [i64], oo: usize, a: &[i64], ao: usize, b: &[i64], bo: usize) -> ()
  requires oo + 10usize <= o.len() && ao + 10usize <= a.len() && bo + 10usize <= b.len()
{
  for i in 0usize..10usize { o[oo + i] = a[ao + i] - b[bo + i] }
}

fn fe_sub_sc(sc: &mut [i64], oo: usize, ao: usize, bo: usize) -> ()
  requires oo + 10usize <= sc.len() && ao + 10usize <= sc.len() && bo + 10usize <= sc.len()
{
  for i in 0usize..10usize { sc[oo + i] = sc[ao + i] - sc[bo + i] }
}

fn fe_sub_ip_sc(sc: &mut [i64], oo: usize, bo: usize) -> ()
  requires oo + 10usize <= sc.len() && bo + 10usize <= sc.len()
{
  for i in 0usize..10usize { sc[oo + i] = sc[oo + i] - sc[bo + i] }
}

fn fe_neg_sc(sc: &mut [i64], oo: usize, ao: usize) -> ()
  requires oo + 10usize <= sc.len() && ao + 10usize <= sc.len()
{
  for i in 0usize..10usize { sc[oo + i] = 0i64 - sc[ao + i] }
}

fn fe_cswap_sc(sc: &mut [i64], po: usize, qo: usize, b: i64) -> ()
  requires po + 10usize <= sc.len() && qo + 10usize <= sc.len()
{
  let m: i64 = 0i64 - b
  for i in 0usize..10usize {
    let t: i64 = m & (sc[po + i] ^ sc[qo + i])
    sc[po + i] = sc[po + i] ^ t
    sc[qo + i] = sc[qo + i] ^ t
  }
}

fn fe_cmov_at(f: &mut [i64], fo: usize, g: &[i64], go: usize, b: i64) -> ()
  requires fo + 10usize <= f.len() && go + 10usize <= g.len()
{
  let m: i64 = 0i64 - b
  for i in 0usize..10usize {
    f[fo + i] = f[fo + i] ^ (m & (f[fo + i] ^ g[go + i]))
  }
}

fn fe_cmov_sc(sc: &mut [i64], fo: usize, go: usize, b: i64) -> ()
  requires fo + 10usize <= sc.len() && go + 10usize <= sc.len()
{
  let m: i64 = 0i64 - b
  for i in 0usize..10usize {
    sc[fo + i] = sc[fo + i] ^ (m & (sc[fo + i] ^ sc[go + i]))
  }
}

fn fe_unpack_at(o: &mut [i64], oo: usize, s: &[u8]) -> ()
  requires oo + 10usize <= o.len() && s.len() >= 32usize
{
  let u0: u64 = read_u32_le_req(s, 0usize) as u64
  let u3: u64 = read_u32_le_req(s, 3usize) as u64
  let u6: u64 = read_u32_le_req(s, 6usize) as u64
  let u9: u64 = read_u32_le_req(s, 9usize) as u64
  let u12: u64 = read_u32_le_req(s, 12usize) as u64
  let u16: u64 = read_u32_le_req(s, 16usize) as u64
  let u19: u64 = read_u32_le_req(s, 19usize) as u64
  let u22: u64 = read_u32_le_req(s, 22usize) as u64
  let u25: u64 = read_u32_le_req(s, 25usize) as u64
  let u28: u64 = read_u32_le_req(s, 28usize) as u64
  let vals: [u64; 10] = [
    u0, u3 >> 2u64, u6 >> 3u64, u9 >> 5u64, u12 >> 6u64,
    u16, u19 >> 1u64, u22 >> 3u64, u25 >> 4u64, u28 >> 6u64
  ]
  for i in 0usize..10usize {
    let mask: u64 = if (i & 1usize) == 0usize { 0x03ffffffu64 } else { 0x01ffffffu64 }
    o[oo + i] = (vals[i] & mask) as i64
  }
}

fn fe_pack_at(s: &mut [u8], h: &[i64], ho: usize) -> ()
  requires s.len() >= 32usize && ho + 10usize <= h.len()
{
  let mut h0: i64 = h[ho]; let mut h1: i64 = h[ho + 1usize]; let mut h2: i64 = h[ho + 2usize]
  let mut h3: i64 = h[ho + 3usize]; let mut h4: i64 = h[ho + 4usize]; let mut h5: i64 = h[ho + 5usize]
  let mut h6: i64 = h[ho + 6usize]; let mut h7: i64 = h[ho + 7usize]; let mut h8: i64 = h[ho + 8usize]
  let mut h9: i64 = h[ho + 9usize]
  let mut c: i64 = 0i64
  c = h0 >> 26i64; h1 = h1 + c; h0 = h0 - (c << 26i64)
  c = h1 >> 25i64; h2 = h2 + c; h1 = h1 - (c << 25i64)
  c = h2 >> 26i64; h3 = h3 + c; h2 = h2 - (c << 26i64)
  c = h3 >> 25i64; h4 = h4 + c; h3 = h3 - (c << 25i64)
  c = h4 >> 26i64; h5 = h5 + c; h4 = h4 - (c << 26i64)
  c = h5 >> 25i64; h6 = h6 + c; h5 = h5 - (c << 25i64)
  c = h6 >> 26i64; h7 = h7 + c; h6 = h6 - (c << 26i64)
  c = h7 >> 25i64; h8 = h8 + c; h7 = h7 - (c << 25i64)
  c = h8 >> 26i64; h9 = h9 + c; h8 = h8 - (c << 26i64)
  c = h9 >> 25i64; h0 = h0 + c * 19i64; h9 = h9 - (c << 25i64)
  c = h0 >> 26i64; h1 = h1 + c; h0 = h0 - (c << 26i64)
  c = h1 >> 25i64; h2 = h2 + c; h1 = h1 - (c << 25i64)
  c = h2 >> 26i64; h3 = h3 + c; h2 = h2 - (c << 26i64)
  c = h3 >> 25i64; h4 = h4 + c; h3 = h3 - (c << 25i64)
  c = h4 >> 26i64; h5 = h5 + c; h4 = h4 - (c << 26i64)
  c = h5 >> 25i64; h6 = h6 + c; h5 = h5 - (c << 25i64)
  c = h6 >> 26i64; h7 = h7 + c; h6 = h6 - (c << 26i64)
  c = h7 >> 25i64; h8 = h8 + c; h7 = h7 - (c << 25i64)
  c = h8 >> 26i64; h9 = h9 + c; h8 = h8 - (c << 26i64)
  c = h9 >> 25i64; h0 = h0 + c * 19i64; h9 = h9 - (c << 25i64)
  c = h0 >> 26i64; h1 = h1 + c; h0 = h0 - (c << 26i64)
  let mut q: i64 = (h0 + 19i64) >> 26i64
  q = (h1 + q) >> 25i64; q = (h2 + q) >> 26i64; q = (h3 + q) >> 25i64; q = (h4 + q) >> 26i64
  q = (h5 + q) >> 25i64; q = (h6 + q) >> 26i64; q = (h7 + q) >> 25i64; q = (h8 + q) >> 26i64; q = (h9 + q) >> 25i64
  h0 = h0 + 19i64 * q
  c = h0 >> 26i64; h1 = h1 + c; h0 = h0 - (c << 26i64)
  c = h1 >> 25i64; h2 = h2 + c; h1 = h1 - (c << 25i64)
  c = h2 >> 26i64; h3 = h3 + c; h2 = h2 - (c << 26i64)
  c = h3 >> 25i64; h4 = h4 + c; h3 = h3 - (c << 25i64)
  c = h4 >> 26i64; h5 = h5 + c; h4 = h4 - (c << 26i64)
  c = h5 >> 25i64; h6 = h6 + c; h5 = h5 - (c << 25i64)
  c = h6 >> 26i64; h7 = h7 + c; h6 = h6 - (c << 26i64)
  c = h7 >> 25i64; h8 = h8 + c; h7 = h7 - (c << 25i64)
  c = h8 >> 26i64; h9 = h9 + c; h8 = h8 - (c << 26i64)
  c = h9 >> 25i64; h9 = h9 - (c << 25i64)
  let u0: u64 = (h0 & 0x03ffffffi64) as u64; let u1: u64 = (h1 & 0x01ffffffi64) as u64
  let u2: u64 = (h2 & 0x03ffffffi64) as u64; let u3: u64 = (h3 & 0x01ffffffi64) as u64
  let u4: u64 = (h4 & 0x03ffffffi64) as u64; let u5: u64 = (h5 & 0x01ffffffi64) as u64
  let u6: u64 = (h6 & 0x03ffffffi64) as u64; let u7: u64 = (h7 & 0x01ffffffi64) as u64
  let u8v: u64 = (h8 & 0x03ffffffi64) as u64; let u9: u64 = (h9 & 0x01ffffffi64) as u64
  write_u32_le_req(s, 0usize, (u0 | (u1 << 26u64)) as u32)
  write_u32_le_req(s, 4usize, ((u1 >> 6u64) | (u2 << 19u64)) as u32)
  write_u32_le_req(s, 8usize, ((u2 >> 13u64) | (u3 << 13u64)) as u32)
  write_u32_le_req(s, 12usize, ((u3 >> 19u64) | (u4 << 6u64)) as u32)
  write_u32_le_req(s, 16usize, (u5 | (u6 << 25u64)) as u32)
  write_u32_le_req(s, 20usize, ((u6 >> 7u64) | (u7 << 19u64)) as u32)
  write_u32_le_req(s, 24usize, ((u7 >> 13u64) | (u8v << 12u64)) as u32)
  write_u32_le_req(s, 28usize, ((u8v >> 20u64) | (u9 << 6u64)) as u32)
}

fn fe_mul_at(o: &mut [i64], oo: usize, f: &[i64], fo: usize, g: &[i64], go: usize) -> ()
  requires oo + 10usize <= o.len() && fo + 10usize <= f.len() && go + 10usize <= g.len()
{
  let f0: i64 = f[fo]; let f1: i64 = f[fo + 1usize]; let f2: i64 = f[fo + 2usize]
  let f3: i64 = f[fo + 3usize]; let f4: i64 = f[fo + 4usize]; let f5: i64 = f[fo + 5usize]
  let f6: i64 = f[fo + 6usize]; let f7: i64 = f[fo + 7usize]; let f8: i64 = f[fo + 8usize]; let f9: i64 = f[fo + 9usize]
  let g0: i64 = g[go]; let g1: i64 = g[go + 1usize]; let g2: i64 = g[go + 2usize]
  let g3: i64 = g[go + 3usize]; let g4: i64 = g[go + 4usize]; let g5: i64 = g[go + 5usize]
  let g6: i64 = g[go + 6usize]; let g7: i64 = g[go + 7usize]; let g8: i64 = g[go + 8usize]; let g9: i64 = g[go + 9usize]
  let g19_1: i64 = g1 * 19i64; let g19_2: i64 = g2 * 19i64; let g19_3: i64 = g3 * 19i64
  let g19_4: i64 = g4 * 19i64; let g19_5: i64 = g5 * 19i64; let g19_6: i64 = g6 * 19i64
  let g19_7: i64 = g7 * 19i64; let g19_8: i64 = g8 * 19i64; let g19_9: i64 = g9 * 19i64
  let f2_1: i64 = f1 + f1; let f2_3: i64 = f3 + f3; let f2_5: i64 = f5 + f5
  let f2_7: i64 = f7 + f7; let f2_9: i64 = f9 + f9
  let mut h0: i64 = f0 * g0 + f2_1 * g19_9 + f2 * g19_8 + f2_3 * g19_7 + f4 * g19_6 + f2_5 * g19_5 + f6 * g19_4 + f2_7 * g19_3 + f8 * g19_2 + f2_9 * g19_1
  let mut h1: i64 = f0 * g1 + f1 * g0 + f2 * g19_9 + f3 * g19_8 + f4 * g19_7 + f5 * g19_6 + f6 * g19_5 + f7 * g19_4 + f8 * g19_3 + f9 * g19_2
  let mut h2: i64 = f0 * g2 + f2_1 * g1 + f2 * g0 + f2_3 * g19_9 + f4 * g19_8 + f2_5 * g19_7 + f6 * g19_6 + f2_7 * g19_5 + f8 * g19_4 + f2_9 * g19_3
  let mut h3: i64 = f0 * g3 + f1 * g2 + f2 * g1 + f3 * g0 + f4 * g19_9 + f5 * g19_8 + f6 * g19_7 + f7 * g19_6 + f8 * g19_5 + f9 * g19_4
  let mut h4: i64 = f0 * g4 + f2_1 * g3 + f2 * g2 + f2_3 * g1 + f4 * g0 + f2_5 * g19_9 + f6 * g19_8 + f2_7 * g19_7 + f8 * g19_6 + f2_9 * g19_5
  let mut h5: i64 = f0 * g5 + f1 * g4 + f2 * g3 + f3 * g2 + f4 * g1 + f5 * g0 + f6 * g19_9 + f7 * g19_8 + f8 * g19_7 + f9 * g19_6
  let mut h6: i64 = f0 * g6 + f2_1 * g5 + f2 * g4 + f2_3 * g3 + f4 * g2 + f2_5 * g1 + f6 * g0 + f2_7 * g19_9 + f8 * g19_8 + f2_9 * g19_7
  let mut h7: i64 = f0 * g7 + f1 * g6 + f2 * g5 + f3 * g4 + f4 * g3 + f5 * g2 + f6 * g1 + f7 * g0 + f8 * g19_9 + f9 * g19_8
  let mut h8: i64 = f0 * g8 + f2_1 * g7 + f2 * g6 + f2_3 * g5 + f4 * g4 + f2_5 * g3 + f6 * g2 + f2_7 * g1 + f8 * g0 + f2_9 * g19_9
  let mut h9: i64 = f0 * g9 + f1 * g8 + f2 * g7 + f3 * g6 + f4 * g5 + f5 * g4 + f6 * g3 + f7 * g2 + f8 * g1 + f9 * g0
  let mut c: i64 = 0i64
  c = (h0 + 33554432i64) >> 26i64; h1 = h1 + c; h0 = h0 - (c << 26i64)
  c = (h1 + 16777216i64) >> 25i64; h2 = h2 + c; h1 = h1 - (c << 25i64)
  c = (h2 + 33554432i64) >> 26i64; h3 = h3 + c; h2 = h2 - (c << 26i64)
  c = (h3 + 16777216i64) >> 25i64; h4 = h4 + c; h3 = h3 - (c << 25i64)
  c = (h4 + 33554432i64) >> 26i64; h5 = h5 + c; h4 = h4 - (c << 26i64)
  c = (h5 + 16777216i64) >> 25i64; h6 = h6 + c; h5 = h5 - (c << 25i64)
  c = (h6 + 33554432i64) >> 26i64; h7 = h7 + c; h6 = h6 - (c << 26i64)
  c = (h7 + 16777216i64) >> 25i64; h8 = h8 + c; h7 = h7 - (c << 25i64)
  c = (h8 + 33554432i64) >> 26i64; h9 = h9 + c; h8 = h8 - (c << 26i64)
  c = (h9 + 16777216i64) >> 25i64; h0 = h0 + c * 19i64; h9 = h9 - (c << 25i64)
  c = (h0 + 33554432i64) >> 26i64; h1 = h1 + c; h0 = h0 - (c << 26i64)
  let out_l: [i64; 10] = [h0, h1, h2, h3, h4, h5, h6, h7, h8, h9]
  for i in 0usize..10usize { o[oo + i] = out_l[i] }
}

fn fe_mul_sc(sc: &mut [i64], oo: usize, fo: usize, go: usize) -> ()
  requires oo + 10usize <= sc.len() && fo + 10usize <= sc.len() && go + 10usize <= sc.len()
{
  let f0: i64 = sc[fo]; let f1: i64 = sc[fo + 1usize]; let f2: i64 = sc[fo + 2usize]
  let f3: i64 = sc[fo + 3usize]; let f4: i64 = sc[fo + 4usize]; let f5: i64 = sc[fo + 5usize]
  let f6: i64 = sc[fo + 6usize]; let f7: i64 = sc[fo + 7usize]; let f8: i64 = sc[fo + 8usize]; let f9: i64 = sc[fo + 9usize]
  let g0: i64 = sc[go]; let g1: i64 = sc[go + 1usize]; let g2: i64 = sc[go + 2usize]
  let g3: i64 = sc[go + 3usize]; let g4: i64 = sc[go + 4usize]; let g5: i64 = sc[go + 5usize]
  let g6: i64 = sc[go + 6usize]; let g7: i64 = sc[go + 7usize]; let g8: i64 = sc[go + 8usize]; let g9: i64 = sc[go + 9usize]
  let g19_1: i64 = g1 * 19i64; let g19_2: i64 = g2 * 19i64; let g19_3: i64 = g3 * 19i64
  let g19_4: i64 = g4 * 19i64; let g19_5: i64 = g5 * 19i64; let g19_6: i64 = g6 * 19i64
  let g19_7: i64 = g7 * 19i64; let g19_8: i64 = g8 * 19i64; let g19_9: i64 = g9 * 19i64
  let f2_1: i64 = f1 + f1; let f2_3: i64 = f3 + f3; let f2_5: i64 = f5 + f5
  let f2_7: i64 = f7 + f7; let f2_9: i64 = f9 + f9
  let mut h0: i64 = f0 * g0 + f2_1 * g19_9 + f2 * g19_8 + f2_3 * g19_7 + f4 * g19_6 + f2_5 * g19_5 + f6 * g19_4 + f2_7 * g19_3 + f8 * g19_2 + f2_9 * g19_1
  let mut h1: i64 = f0 * g1 + f1 * g0 + f2 * g19_9 + f3 * g19_8 + f4 * g19_7 + f5 * g19_6 + f6 * g19_5 + f7 * g19_4 + f8 * g19_3 + f9 * g19_2
  let mut h2: i64 = f0 * g2 + f2_1 * g1 + f2 * g0 + f2_3 * g19_9 + f4 * g19_8 + f2_5 * g19_7 + f6 * g19_6 + f2_7 * g19_5 + f8 * g19_4 + f2_9 * g19_3
  let mut h3: i64 = f0 * g3 + f1 * g2 + f2 * g1 + f3 * g0 + f4 * g19_9 + f5 * g19_8 + f6 * g19_7 + f7 * g19_6 + f8 * g19_5 + f9 * g19_4
  let mut h4: i64 = f0 * g4 + f2_1 * g3 + f2 * g2 + f2_3 * g1 + f4 * g0 + f2_5 * g19_9 + f6 * g19_8 + f2_7 * g19_7 + f8 * g19_6 + f2_9 * g19_5
  let mut h5: i64 = f0 * g5 + f1 * g4 + f2 * g3 + f3 * g2 + f4 * g1 + f5 * g0 + f6 * g19_9 + f7 * g19_8 + f8 * g19_7 + f9 * g19_6
  let mut h6: i64 = f0 * g6 + f2_1 * g5 + f2 * g4 + f2_3 * g3 + f4 * g2 + f2_5 * g1 + f6 * g0 + f2_7 * g19_9 + f8 * g19_8 + f2_9 * g19_7
  let mut h7: i64 = f0 * g7 + f1 * g6 + f2 * g5 + f3 * g4 + f4 * g3 + f5 * g2 + f6 * g1 + f7 * g0 + f8 * g19_9 + f9 * g19_8
  let mut h8: i64 = f0 * g8 + f2_1 * g7 + f2 * g6 + f2_3 * g5 + f4 * g4 + f2_5 * g3 + f6 * g2 + f2_7 * g1 + f8 * g0 + f2_9 * g19_9
  let mut h9: i64 = f0 * g9 + f1 * g8 + f2 * g7 + f3 * g6 + f4 * g5 + f5 * g4 + f6 * g3 + f7 * g2 + f8 * g1 + f9 * g0
  let mut c: i64 = 0i64
  c = (h0 + 33554432i64) >> 26i64; h1 = h1 + c; h0 = h0 - (c << 26i64)
  c = (h1 + 16777216i64) >> 25i64; h2 = h2 + c; h1 = h1 - (c << 25i64)
  c = (h2 + 33554432i64) >> 26i64; h3 = h3 + c; h2 = h2 - (c << 26i64)
  c = (h3 + 16777216i64) >> 25i64; h4 = h4 + c; h3 = h3 - (c << 25i64)
  c = (h4 + 33554432i64) >> 26i64; h5 = h5 + c; h4 = h4 - (c << 26i64)
  c = (h5 + 16777216i64) >> 25i64; h6 = h6 + c; h5 = h5 - (c << 25i64)
  c = (h6 + 33554432i64) >> 26i64; h7 = h7 + c; h6 = h6 - (c << 26i64)
  c = (h7 + 16777216i64) >> 25i64; h8 = h8 + c; h7 = h7 - (c << 25i64)
  c = (h8 + 33554432i64) >> 26i64; h9 = h9 + c; h8 = h8 - (c << 26i64)
  c = (h9 + 16777216i64) >> 25i64; h0 = h0 + c * 19i64; h9 = h9 - (c << 25i64)
  c = (h0 + 33554432i64) >> 26i64; h1 = h1 + c; h0 = h0 - (c << 26i64)
  let out_l: [i64; 10] = [h0, h1, h2, h3, h4, h5, h6, h7, h8, h9]
  for i in 0usize..10usize { sc[oo + i] = out_l[i] }
}

fn fe_mul_s1(sc: &mut [i64], oo: usize, fo: usize, g: &[i64], go: usize) -> ()
  requires oo + 10usize <= sc.len() && fo + 10usize <= sc.len() && go + 10usize <= g.len()
{
  let f0: i64 = sc[fo]; let f1: i64 = sc[fo + 1usize]; let f2: i64 = sc[fo + 2usize]
  let f3: i64 = sc[fo + 3usize]; let f4: i64 = sc[fo + 4usize]; let f5: i64 = sc[fo + 5usize]
  let f6: i64 = sc[fo + 6usize]; let f7: i64 = sc[fo + 7usize]; let f8: i64 = sc[fo + 8usize]; let f9: i64 = sc[fo + 9usize]
  let g0: i64 = g[go]; let g1: i64 = g[go + 1usize]; let g2: i64 = g[go + 2usize]
  let g3: i64 = g[go + 3usize]; let g4: i64 = g[go + 4usize]; let g5: i64 = g[go + 5usize]
  let g6: i64 = g[go + 6usize]; let g7: i64 = g[go + 7usize]; let g8: i64 = g[go + 8usize]; let g9: i64 = g[go + 9usize]
  let g19_1: i64 = g1 * 19i64; let g19_2: i64 = g2 * 19i64; let g19_3: i64 = g3 * 19i64
  let g19_4: i64 = g4 * 19i64; let g19_5: i64 = g5 * 19i64; let g19_6: i64 = g6 * 19i64
  let g19_7: i64 = g7 * 19i64; let g19_8: i64 = g8 * 19i64; let g19_9: i64 = g9 * 19i64
  let f2_1: i64 = f1 + f1; let f2_3: i64 = f3 + f3; let f2_5: i64 = f5 + f5
  let f2_7: i64 = f7 + f7; let f2_9: i64 = f9 + f9
  let mut h0: i64 = f0 * g0 + f2_1 * g19_9 + f2 * g19_8 + f2_3 * g19_7 + f4 * g19_6 + f2_5 * g19_5 + f6 * g19_4 + f2_7 * g19_3 + f8 * g19_2 + f2_9 * g19_1
  let mut h1: i64 = f0 * g1 + f1 * g0 + f2 * g19_9 + f3 * g19_8 + f4 * g19_7 + f5 * g19_6 + f6 * g19_5 + f7 * g19_4 + f8 * g19_3 + f9 * g19_2
  let mut h2: i64 = f0 * g2 + f2_1 * g1 + f2 * g0 + f2_3 * g19_9 + f4 * g19_8 + f2_5 * g19_7 + f6 * g19_6 + f2_7 * g19_5 + f8 * g19_4 + f2_9 * g19_3
  let mut h3: i64 = f0 * g3 + f1 * g2 + f2 * g1 + f3 * g0 + f4 * g19_9 + f5 * g19_8 + f6 * g19_7 + f7 * g19_6 + f8 * g19_5 + f9 * g19_4
  let mut h4: i64 = f0 * g4 + f2_1 * g3 + f2 * g2 + f2_3 * g1 + f4 * g0 + f2_5 * g19_9 + f6 * g19_8 + f2_7 * g19_7 + f8 * g19_6 + f2_9 * g19_5
  let mut h5: i64 = f0 * g5 + f1 * g4 + f2 * g3 + f3 * g2 + f4 * g1 + f5 * g0 + f6 * g19_9 + f7 * g19_8 + f8 * g19_7 + f9 * g19_6
  let mut h6: i64 = f0 * g6 + f2_1 * g5 + f2 * g4 + f2_3 * g3 + f4 * g2 + f2_5 * g1 + f6 * g0 + f2_7 * g19_9 + f8 * g19_8 + f2_9 * g19_7
  let mut h7: i64 = f0 * g7 + f1 * g6 + f2 * g5 + f3 * g4 + f4 * g3 + f5 * g2 + f6 * g1 + f7 * g0 + f8 * g19_9 + f9 * g19_8
  let mut h8: i64 = f0 * g8 + f2_1 * g7 + f2 * g6 + f2_3 * g5 + f4 * g4 + f2_5 * g3 + f6 * g2 + f2_7 * g1 + f8 * g0 + f2_9 * g19_9
  let mut h9: i64 = f0 * g9 + f1 * g8 + f2 * g7 + f3 * g6 + f4 * g5 + f5 * g4 + f6 * g3 + f7 * g2 + f8 * g1 + f9 * g0
  let mut c: i64 = 0i64
  c = (h0 + 33554432i64) >> 26i64; h1 = h1 + c; h0 = h0 - (c << 26i64)
  c = (h1 + 16777216i64) >> 25i64; h2 = h2 + c; h1 = h1 - (c << 25i64)
  c = (h2 + 33554432i64) >> 26i64; h3 = h3 + c; h2 = h2 - (c << 26i64)
  c = (h3 + 16777216i64) >> 25i64; h4 = h4 + c; h3 = h3 - (c << 25i64)
  c = (h4 + 33554432i64) >> 26i64; h5 = h5 + c; h4 = h4 - (c << 26i64)
  c = (h5 + 16777216i64) >> 25i64; h6 = h6 + c; h5 = h5 - (c << 25i64)
  c = (h6 + 33554432i64) >> 26i64; h7 = h7 + c; h6 = h6 - (c << 26i64)
  c = (h7 + 16777216i64) >> 25i64; h8 = h8 + c; h7 = h7 - (c << 25i64)
  c = (h8 + 33554432i64) >> 26i64; h9 = h9 + c; h8 = h8 - (c << 26i64)
  c = (h9 + 16777216i64) >> 25i64; h0 = h0 + c * 19i64; h9 = h9 - (c << 25i64)
  c = (h0 + 33554432i64) >> 26i64; h1 = h1 + c; h0 = h0 - (c << 26i64)
  let out_l: [i64; 10] = [h0, h1, h2, h3, h4, h5, h6, h7, h8, h9]
  for i in 0usize..10usize { sc[oo + i] = out_l[i] }
}

fn fe_sq_at(o: &mut [i64], oo: usize, f: &[i64], fo: usize) -> ()
  requires oo + 10usize <= o.len() && fo + 10usize <= f.len()
{
  let f0: i64 = f[fo]; let f1: i64 = f[fo + 1usize]; let f2: i64 = f[fo + 2usize]
  let f3: i64 = f[fo + 3usize]; let f4: i64 = f[fo + 4usize]; let f5: i64 = f[fo + 5usize]
  let f6: i64 = f[fo + 6usize]; let f7: i64 = f[fo + 7usize]; let f8: i64 = f[fo + 8usize]; let f9: i64 = f[fo + 9usize]
  let f2_0: i64 = f0 + f0; let f2_1: i64 = f1 + f1; let f2_2: i64 = f2 + f2
  let f2_3: i64 = f3 + f3; let f2_4: i64 = f4 + f4; let f2_5: i64 = f5 + f5
  let f2_6: i64 = f6 + f6; let f2_7: i64 = f7 + f7; let f2_8: i64 = f8 + f8
  let mut h0: i64 = f0 * f0 + 38i64 * (f2_1 * f9 + f2_3 * f7 + f5 * f5) + 19i64 * (f2_2 * f8 + f2_4 * f6)
  let mut h1: i64 = f2_0 * f1 + 19i64 * (f2_2 * f9 + f2_3 * f8 + f2_4 * f7 + f2_5 * f6)
  let mut h2: i64 = f2_0 * f2 + f2_1 * f1 + 38i64 * (f2_3 * f9 + f2_5 * f7) + 19i64 * (f2_4 * f8 + f6 * f6)
  let mut h3: i64 = f2_0 * f3 + f2_1 * f2 + 19i64 * (f2_4 * f9 + f2_5 * f8 + f2_6 * f7)
  let mut h4: i64 = f2_0 * f4 + f2_1 * f2_3 + f2 * f2 + 38i64 * (f2_5 * f9 + f7 * f7) + 19i64 * (f2_6 * f8)
  let mut h5: i64 = f2_0 * f5 + f2_1 * f4 + f2_2 * f3 + 19i64 * (f2_6 * f9 + f2_7 * f8)
  let mut h6: i64 = f2_0 * f6 + f2_1 * f2_5 + f2_2 * f4 + f2_3 * f3 + 38i64 * (f2_7 * f9) + 19i64 * (f8 * f8)
  let mut h7: i64 = f2_0 * f7 + f2_1 * f6 + f2_2 * f5 + f2_3 * f4 + 19i64 * (f2_8 * f9)
  let mut h8: i64 = f2_0 * f8 + f2_1 * f2_7 + f2_2 * f6 + f2_3 * f2_5 + f4 * f4 + 38i64 * (f9 * f9)
  let mut h9: i64 = f2_0 * f9 + f2_1 * f8 + f2_2 * f7 + f2_3 * f6 + f2_4 * f5
  let mut c: i64 = 0i64
  c = (h0 + 33554432i64) >> 26i64; h1 = h1 + c; h0 = h0 - (c << 26i64)
  c = (h1 + 16777216i64) >> 25i64; h2 = h2 + c; h1 = h1 - (c << 25i64)
  c = (h2 + 33554432i64) >> 26i64; h3 = h3 + c; h2 = h2 - (c << 26i64)
  c = (h3 + 16777216i64) >> 25i64; h4 = h4 + c; h3 = h3 - (c << 25i64)
  c = (h4 + 33554432i64) >> 26i64; h5 = h5 + c; h4 = h4 - (c << 26i64)
  c = (h5 + 16777216i64) >> 25i64; h6 = h6 + c; h5 = h5 - (c << 25i64)
  c = (h6 + 33554432i64) >> 26i64; h7 = h7 + c; h6 = h6 - (c << 26i64)
  c = (h7 + 16777216i64) >> 25i64; h8 = h8 + c; h7 = h7 - (c << 25i64)
  c = (h8 + 33554432i64) >> 26i64; h9 = h9 + c; h8 = h8 - (c << 26i64)
  c = (h9 + 16777216i64) >> 25i64; h0 = h0 + c * 19i64; h9 = h9 - (c << 25i64)
  c = (h0 + 33554432i64) >> 26i64; h1 = h1 + c; h0 = h0 - (c << 26i64)
  let out_l: [i64; 10] = [h0, h1, h2, h3, h4, h5, h6, h7, h8, h9]
  for i in 0usize..10usize { o[oo + i] = out_l[i] }
}

fn fe_sq_sc(sc: &mut [i64], oo: usize, fo: usize) -> ()
  requires oo + 10usize <= sc.len() && fo + 10usize <= sc.len()
{
  let f0: i64 = sc[fo]; let f1: i64 = sc[fo + 1usize]; let f2: i64 = sc[fo + 2usize]
  let f3: i64 = sc[fo + 3usize]; let f4: i64 = sc[fo + 4usize]; let f5: i64 = sc[fo + 5usize]
  let f6: i64 = sc[fo + 6usize]; let f7: i64 = sc[fo + 7usize]; let f8: i64 = sc[fo + 8usize]; let f9: i64 = sc[fo + 9usize]
  let f2_0: i64 = f0 + f0; let f2_1: i64 = f1 + f1; let f2_2: i64 = f2 + f2
  let f2_3: i64 = f3 + f3; let f2_4: i64 = f4 + f4; let f2_5: i64 = f5 + f5
  let f2_6: i64 = f6 + f6; let f2_7: i64 = f7 + f7; let f2_8: i64 = f8 + f8
  let mut h0: i64 = f0 * f0 + 38i64 * (f2_1 * f9 + f2_3 * f7 + f5 * f5) + 19i64 * (f2_2 * f8 + f2_4 * f6)
  let mut h1: i64 = f2_0 * f1 + 19i64 * (f2_2 * f9 + f2_3 * f8 + f2_4 * f7 + f2_5 * f6)
  let mut h2: i64 = f2_0 * f2 + f2_1 * f1 + 38i64 * (f2_3 * f9 + f2_5 * f7) + 19i64 * (f2_4 * f8 + f6 * f6)
  let mut h3: i64 = f2_0 * f3 + f2_1 * f2 + 19i64 * (f2_4 * f9 + f2_5 * f8 + f2_6 * f7)
  let mut h4: i64 = f2_0 * f4 + f2_1 * f2_3 + f2 * f2 + 38i64 * (f2_5 * f9 + f7 * f7) + 19i64 * (f2_6 * f8)
  let mut h5: i64 = f2_0 * f5 + f2_1 * f4 + f2_2 * f3 + 19i64 * (f2_6 * f9 + f2_7 * f8)
  let mut h6: i64 = f2_0 * f6 + f2_1 * f2_5 + f2_2 * f4 + f2_3 * f3 + 38i64 * (f2_7 * f9) + 19i64 * (f8 * f8)
  let mut h7: i64 = f2_0 * f7 + f2_1 * f6 + f2_2 * f5 + f2_3 * f4 + 19i64 * (f2_8 * f9)
  let mut h8: i64 = f2_0 * f8 + f2_1 * f2_7 + f2_2 * f6 + f2_3 * f2_5 + f4 * f4 + 38i64 * (f9 * f9)
  let mut h9: i64 = f2_0 * f9 + f2_1 * f8 + f2_2 * f7 + f2_3 * f6 + f2_4 * f5
  let mut c: i64 = 0i64
  c = (h0 + 33554432i64) >> 26i64; h1 = h1 + c; h0 = h0 - (c << 26i64)
  c = (h1 + 16777216i64) >> 25i64; h2 = h2 + c; h1 = h1 - (c << 25i64)
  c = (h2 + 33554432i64) >> 26i64; h3 = h3 + c; h2 = h2 - (c << 26i64)
  c = (h3 + 16777216i64) >> 25i64; h4 = h4 + c; h3 = h3 - (c << 25i64)
  c = (h4 + 33554432i64) >> 26i64; h5 = h5 + c; h4 = h4 - (c << 26i64)
  c = (h5 + 16777216i64) >> 25i64; h6 = h6 + c; h5 = h5 - (c << 25i64)
  c = (h6 + 33554432i64) >> 26i64; h7 = h7 + c; h6 = h6 - (c << 26i64)
  c = (h7 + 16777216i64) >> 25i64; h8 = h8 + c; h7 = h7 - (c << 25i64)
  c = (h8 + 33554432i64) >> 26i64; h9 = h9 + c; h8 = h8 - (c << 26i64)
  c = (h9 + 16777216i64) >> 25i64; h0 = h0 + c * 19i64; h9 = h9 - (c << 25i64)
  c = (h0 + 33554432i64) >> 26i64; h1 = h1 + c; h0 = h0 - (c << 26i64)
  let out_l: [i64; 10] = [h0, h1, h2, h3, h4, h5, h6, h7, h8, h9]
  for i in 0usize..10usize { sc[oo + i] = out_l[i] }
}

fn fe_mul121665_sc(sc: &mut [i64], oo: usize, fo: usize) -> ()
  requires oo + 10usize <= sc.len() && fo + 10usize <= sc.len()
{
  let mut h0: i64 = sc[fo] * 121665i64; let mut h1: i64 = sc[fo + 1usize] * 121665i64
  let mut h2: i64 = sc[fo + 2usize] * 121665i64; let mut h3: i64 = sc[fo + 3usize] * 121665i64
  let mut h4: i64 = sc[fo + 4usize] * 121665i64; let mut h5: i64 = sc[fo + 5usize] * 121665i64
  let mut h6: i64 = sc[fo + 6usize] * 121665i64; let mut h7: i64 = sc[fo + 7usize] * 121665i64
  let mut h8: i64 = sc[fo + 8usize] * 121665i64; let mut h9: i64 = sc[fo + 9usize] * 121665i64
  let mut c: i64 = 0i64
  c = (h0 + 33554432i64) >> 26i64; h1 = h1 + c; h0 = h0 - (c << 26i64)
  c = (h1 + 16777216i64) >> 25i64; h2 = h2 + c; h1 = h1 - (c << 25i64)
  c = (h2 + 33554432i64) >> 26i64; h3 = h3 + c; h2 = h2 - (c << 26i64)
  c = (h3 + 16777216i64) >> 25i64; h4 = h4 + c; h3 = h3 - (c << 25i64)
  c = (h4 + 33554432i64) >> 26i64; h5 = h5 + c; h4 = h4 - (c << 26i64)
  c = (h5 + 16777216i64) >> 25i64; h6 = h6 + c; h5 = h5 - (c << 25i64)
  c = (h6 + 33554432i64) >> 26i64; h7 = h7 + c; h6 = h6 - (c << 26i64)
  c = (h7 + 16777216i64) >> 25i64; h8 = h8 + c; h7 = h7 - (c << 25i64)
  c = (h8 + 33554432i64) >> 26i64; h9 = h9 + c; h8 = h8 - (c << 26i64)
  c = (h9 + 16777216i64) >> 25i64; h0 = h0 + c * 19i64; h9 = h9 - (c << 25i64)
  c = (h0 + 33554432i64) >> 26i64; h1 = h1 + c; h0 = h0 - (c << 26i64)
  let out_l: [i64; 10] = [h0, h1, h2, h3, h4, h5, h6, h7, h8, h9]
  for i in 0usize..10usize { sc[oo + i] = out_l[i] }
}

fn fe_pow250_1_self(sc: &mut [i64], t3o: usize, z11o: usize, zo: usize, so: usize) -> ()
  requires t3o + 10usize <= sc.len() && z11o + 10usize <= sc.len() && zo + 10usize <= sc.len() && so + 80usize <= sc.len()
{
  if so + 10usize > sc.len() || (so + 10usize) + 10usize > sc.len() || (so + 20usize) + 10usize > sc.len() || (so + 30usize) + 10usize > sc.len() || (so + 40usize) + 10usize > sc.len() || (so + 50usize) + 10usize > sc.len() || (so + 60usize) + 10usize > sc.len() || (so + 70usize) + 10usize > sc.len() { return }
  fe_sq_sc(sc, so, zo)
  fe_sq_sc(sc, so + 70usize, so)
  fe_sq_sc(sc, so + 20usize, so + 70usize)
  fe_mul_sc(sc, so + 10usize, so + 20usize, zo)
  fe_mul_sc(sc, z11o, so + 10usize, so)
  fe_sq_sc(sc, so + 70usize, z11o)
  fe_mul_sc(sc, so + 20usize, so + 70usize, so + 10usize)
  fe_sq_sc(sc, so + 30usize, so + 20usize)
  for _i in 0usize..4usize { fe_sq_sc(sc, so + 30usize, so + 30usize) }
  fe_mul_sc(sc, so + 70usize, so + 30usize, so + 20usize); fe_copy_sc(sc, so + 30usize, so + 70usize)
  fe_sq_sc(sc, so + 40usize, so + 30usize)
  for _i in 0usize..9usize { fe_sq_sc(sc, so + 40usize, so + 40usize) }
  fe_mul_sc(sc, so + 70usize, so + 40usize, so + 30usize); fe_copy_sc(sc, so + 40usize, so + 70usize)
  fe_sq_sc(sc, t3o, so + 40usize)
  for _i in 0usize..19usize { fe_sq_sc(sc, t3o, t3o) }
  fe_mul_sc(sc, so + 70usize, t3o, so + 40usize); fe_copy_sc(sc, t3o, so + 70usize)
  fe_sq_sc(sc, so + 50usize, t3o)
  for _i in 0usize..9usize { fe_sq_sc(sc, so + 50usize, so + 50usize) }
  fe_mul_sc(sc, so + 70usize, so + 50usize, so + 30usize); fe_copy_sc(sc, so + 50usize, so + 70usize)
  fe_sq_sc(sc, so + 60usize, so + 50usize)
  for _i in 0usize..49usize { fe_sq_sc(sc, so + 60usize, so + 60usize) }
  fe_mul_sc(sc, so + 70usize, so + 60usize, so + 50usize); fe_copy_sc(sc, so + 60usize, so + 70usize)
  fe_sq_sc(sc, so + 40usize, so + 60usize)
  for _i in 0usize..99usize { fe_sq_sc(sc, so + 40usize, so + 40usize) }
  fe_mul_sc(sc, so + 70usize, so + 40usize, so + 60usize); fe_copy_sc(sc, so + 40usize, so + 70usize)
  fe_sq_sc(sc, t3o, so + 40usize)
  for _i in 0usize..49usize { fe_sq_sc(sc, t3o, t3o) }
  fe_mul_sc(sc, so + 70usize, t3o, so + 50usize); fe_copy_sc(sc, t3o, so + 70usize)
}

fn fe_inv_self(sc: &mut [i64], oo: usize, zo: usize, so: usize) -> ()
  requires oo + 10usize <= sc.len() && zo + 10usize <= sc.len() && so + 120usize <= sc.len()
{
  if so + 80usize > sc.len() || (so + 80usize) + 10usize > sc.len() || (so + 90usize) + 10usize > sc.len() || (so + 100usize) + 10usize > sc.len() { return }
  fe_pow250_1_self(sc, so + 80usize, so + 90usize, zo, so)
  fe_sq_sc(sc, so + 100usize, so + 80usize)
  for _i in 0usize..4usize { fe_sq_sc(sc, so + 100usize, so + 100usize) }
  fe_mul_sc(sc, oo, so + 100usize, so + 90usize)
}

fn fe_pow22523_self(sc: &mut [i64], oo: usize, zo: usize, so: usize) -> ()
  requires oo + 10usize <= sc.len() && zo + 10usize <= sc.len() && so + 120usize <= sc.len()
{
  if so + 80usize > sc.len() || (so + 80usize) + 10usize > sc.len() || (so + 90usize) + 10usize > sc.len() || (so + 100usize) + 10usize > sc.len() { return }
  fe_pow250_1_self(sc, so + 80usize, so + 90usize, zo, so)
  fe_sq_sc(sc, so + 100usize, so + 80usize)
  fe_sq_sc(sc, so + 100usize, so + 100usize)
  fe_mul_sc(sc, oo, so + 100usize, zo)
}

fn fe_is_zero_at(f: &[i64], fo: usize, buf32: &mut [u8]) -> bool
  requires fo + 10usize <= f.len() && buf32.len() >= 32usize
{
  fe_pack_at(buf32, f, fo)
  ct_is_zero(buf32, 32usize)
}

fn fe_is_neg_at(f: &[i64], fo: usize, buf32: &mut [u8]) -> u8
  requires fo + 10usize <= f.len() && buf32.len() >= 32usize
{
  fe_pack_at(buf32, f, fo)
  buf32[0usize] & 1u8
}

// Scratch-based pow(2^250 - 1) needing 80 i64s -> ZERO region allocs!
fn fe_pow250_1_sc(t3: &mut [i64], z11: &mut [i64], z: &[i64], sc: &mut [i64]) -> ()
  requires t3.len() >= 10usize && z11.len() >= 10usize && z.len() >= 10usize && sc.len() >= 80usize
{
  // sc slots: 0=z2, 10=z9, 20=t0, 30=t1, 40=t2, 50=t4, 60=t5, 70=tmp
  fe_sq_at(sc, 0usize, z, 0usize)
  fe_sq_sc(sc, 70usize, 0usize)
  fe_sq_sc(sc, 20usize, 70usize)
  fe_mul_s1(sc, 10usize, 20usize, z, 0usize)
  fe_mul_at(z11, 0usize, sc, 10usize, sc, 0usize)
  fe_sq_at(sc, 70usize, z11, 0usize)
  fe_mul_sc(sc, 20usize, 70usize, 10usize)

  fe_sq_sc(sc, 30usize, 20usize)
  for _i in 0usize..4usize { fe_sq_sc(sc, 30usize, 30usize) }
  fe_mul_sc(sc, 70usize, 30usize, 20usize); fe_copy_sc(sc, 30usize, 70usize)

  fe_sq_sc(sc, 40usize, 30usize)
  for _i in 0usize..9usize { fe_sq_sc(sc, 40usize, 40usize) }
  fe_mul_sc(sc, 70usize, 40usize, 30usize); fe_copy_sc(sc, 40usize, 70usize)

  fe_sq_at(t3, 0usize, sc, 40usize)
  for _i in 0usize..19usize { fe_sq_ip(t3) }
  fe_mul_s1(sc, 70usize, 40usize, t3, 0usize); fe_copy_at(t3, 0usize, sc, 70usize)

  fe_sq_at(sc, 50usize, t3, 0usize)
  for _i in 0usize..9usize { fe_sq_sc(sc, 50usize, 50usize) }
  fe_mul_sc(sc, 70usize, 50usize, 30usize); fe_copy_sc(sc, 50usize, 70usize)

  fe_sq_sc(sc, 60usize, 50usize)
  for _i in 0usize..49usize { fe_sq_sc(sc, 60usize, 60usize) }
  fe_mul_sc(sc, 70usize, 60usize, 50usize); fe_copy_sc(sc, 60usize, 70usize)

  fe_sq_sc(sc, 40usize, 60usize)
  for _i in 0usize..99usize { fe_sq_sc(sc, 40usize, 40usize) }
  fe_mul_sc(sc, 70usize, 40usize, 60usize); fe_copy_sc(sc, 40usize, 70usize)

  fe_sq_at(t3, 0usize, sc, 40usize)
  for _i in 0usize..49usize { fe_sq_ip(t3) }
  fe_mul_s1(sc, 70usize, 50usize, t3, 0usize); fe_copy_at(t3, 0usize, sc, 70usize)
}

// Needs 120 i64s in sc (0..80 for pow250_1, 80..90 t3, 90..100 z11, 100..110 t0, 110..120 tmp)
fn fe_inv_sc(o: &mut [i64], z: &[i64], sc: &mut [i64]) -> ()
  requires o.len() >= 10usize && z.len() >= 10usize && sc.len() >= 120usize
{
  fe_copy_at(sc, 110usize, z, 0usize)
  fe_pow250_1_self(sc, 80usize, 90usize, 110usize, 0usize)
  fe_sq_sc(sc, 100usize, 80usize)
  for _i in 0usize..4usize { fe_sq_sc(sc, 100usize, 100usize) }
  fe_mul_at(o, 0usize, sc, 100usize, sc, 90usize)
}

fn fe_pow22523_sc(o: &mut [i64], z: &[i64], sc: &mut [i64]) -> ()
  requires o.len() >= 10usize && z.len() >= 10usize && sc.len() >= 120usize
{
  fe_copy_at(sc, 110usize, z, 0usize)
  fe_pow250_1_self(sc, 80usize, 90usize, 110usize, 0usize)
  fe_sq_sc(sc, 100usize, 80usize)
  fe_sq_sc(sc, 100usize, 100usize)
  fe_mul_at(o, 0usize, sc, 100usize, z, 0usize)
}

fn fe_is_zero_sc(f: &[i64], buf32: &mut [u8]) -> bool
  requires f.len() >= 10usize && buf32.len() >= 32usize
{
  fe_pack(buf32, f)
  ct_is_zero(buf32, 32usize)
}

fn fe_is_neg_sc(f: &[i64], buf32: &mut [u8]) -> u8
  requires f.len() >= 10usize && buf32.len() >= 32usize
{
  fe_pack(buf32, f)
  buf32[0usize] & 1u8
}

// ============================================================================
// 3. RFC 7748 X25519 Diffie-Hellman Key Agreement (Zero Per-Call Allocation)
//    Exact clamping, constant-time Montgomery ladder, all-zero rejection.
// ============================================================================

// sc_i64: >= 200 i64s; sc_u8: >= 32 u8s
fn x25519_scalarmult_sc(out32: &mut [u8], scalar32: &[u8], u32_in: &[u8], sc_i64: &mut [i64], z: &mut [u8]) -> ()
  requires out32.len() >= 32usize && scalar32.len() >= 32usize && u32_in.len() >= 32usize && sc_i64.len() >= 200usize && z.len() >= 32usize
{
  for i in 0usize..32usize { z[i] = scalar32[i] }
  z[0usize] = z[0usize] & 248u8
  z[31usize] = (z[31usize] & 127u8) | 64u8

  // slots in sc_i64: 0=x, 10=a, 20=b, 30=c, 40=d, 50=e, 60=f, 70=t0, 80..200=inv_sc
  fe_unpack_at(sc_i64, 0usize, u32_in)
  fe_one_at(sc_i64, 10usize)
  fe_copy_sc(sc_i64, 20usize, 0usize)
  fe_zero_at(sc_i64, 30usize)
  fe_one_at(sc_i64, 40usize)

  let mut swap: i64 = 0i64
  for step in 0usize..255usize {
    let i: usize = 254usize - step
    let r: i64 = ((z[i >> 3usize] >> ((i & 7usize) as u8)) & 1u8) as i64
    let sw: i64 = r ^ swap
    fe_cswap_sc(sc_i64, 10usize, 20usize, sw)
    fe_cswap_sc(sc_i64, 30usize, 40usize, sw)
    swap = r

    fe_add_sc(sc_i64, 50usize, 10usize, 30usize)
    fe_sub_ip_sc(sc_i64, 10usize, 30usize)
    fe_add_sc(sc_i64, 30usize, 20usize, 40usize)
    fe_sub_ip_sc(sc_i64, 20usize, 40usize)

    fe_sq_sc(sc_i64, 40usize, 50usize)
    fe_sq_sc(sc_i64, 60usize, 10usize)

    fe_mul_sc(sc_i64, 10usize, 10usize, 30usize)
    fe_mul_sc(sc_i64, 30usize, 20usize, 50usize)

    fe_add_sc(sc_i64, 50usize, 10usize, 30usize)
    fe_sub_ip_sc(sc_i64, 10usize, 30usize)
    fe_sq_sc(sc_i64, 20usize, 10usize)

    fe_sub_sc(sc_i64, 30usize, 40usize, 60usize)
    fe_mul121665_sc(sc_i64, 10usize, 30usize)
    fe_add_ip_sc(sc_i64, 10usize, 40usize)
    fe_mul_sc(sc_i64, 30usize, 30usize, 10usize)
    fe_mul_sc(sc_i64, 10usize, 40usize, 60usize)
    fe_mul_sc(sc_i64, 40usize, 20usize, 0usize)
    fe_sq_sc(sc_i64, 20usize, 50usize)
  }
  fe_cswap_sc(sc_i64, 10usize, 20usize, swap)
  fe_cswap_sc(sc_i64, 30usize, 40usize, swap)

  fe_inv_self(sc_i64, 70usize, 30usize, 80usize)
  fe_mul_sc(sc_i64, 50usize, 10usize, 70usize)
  fe_pack_at(out32, sc_i64, 50usize)
}

fn x25519_scalarmult(out32: &mut [u8], scalar32: &[u8], u32_in: &[u8]) -> ()
  requires out32.len() >= 32usize && scalar32.len() >= 32usize && u32_in.len() >= 32usize
{
  region xr {
    let mut sc_i64 = alloc<i64>(200usize) in xr
    let mut z = alloc<u8>(32usize) in xr
    x25519_scalarmult_sc(out32, scalar32, u32_in, sc_i64, z)
  }
}

fn x25519_public_key(pk32: &mut [u8], sk32: &[u8]) -> ()
  requires pk32.len() >= 32usize && sk32.len() >= 32usize
{
  region br {
    let mut base = alloc<u8>(32usize) in br
    for i in 0usize..32usize { base[i] = 0u8 }
    base[0usize] = 9u8
    x25519_scalarmult(pk32, sk32, base)
  }
}

fn x25519_dh_sc(shared32: &mut [u8], sk32: &[u8], peer_pk32: &[u8], sc_i64: &mut [i64], z: &mut [u8]) -> bool
  requires shared32.len() >= 32usize && sk32.len() >= 32usize && peer_pk32.len() >= 32usize && sc_i64.len() >= 200usize && z.len() >= 32usize
{
  x25519_scalarmult_sc(shared32, sk32, peer_pk32, sc_i64, z)
  if ct_is_zero(shared32, 32usize) {
    zero_bytes(shared32, 32usize)
    return false
  }
  true
}

fn x25519_dh(shared32: &mut [u8], sk32: &[u8], peer_pk32: &[u8]) -> bool
  requires shared32.len() >= 32usize && sk32.len() >= 32usize && peer_pk32.len() >= 32usize
{
  region dr {
    let mut sc_i64 = alloc<i64>(200usize) in dr
    let mut z = alloc<u8>(32usize) in dr
    return x25519_dh_sc(shared32, sk32, peer_pk32, sc_i64, z)
  }
}

// ============================================================================
// 4. SHA-512 (FIPS 180-4) Streaming Block Compressor (Zero Per-Call Allocation)
// ============================================================================

fn rotr64(x: u64, n: u64) -> u64 {
  (x >> n) | (x << (64u64 - n))
}

fn read_u64_be(buf: &[u8], off: usize) -> u64 {
  if off + 8usize > buf.len() { return 0u64 }
  let mut acc: u64 = 0u64
  for i in 0usize..8usize {
    acc = (acc << 8u64) | (buf[off + i] as u64)
  }
  acc
}

fn write_u64_be(buf: &mut [u8], off: usize, v: u64) -> () {
  if off + 8usize > buf.len() { return }
  for i in 0usize..8usize {
    let shift: u64 = (7usize - i) as u64 * 8u64
    buf[off + i] = ((v >> shift) & 255u64) as u8
  }
}

fn sha512_init_k(k: &mut [u64]) -> ()
  requires k.len() >= 80usize
{
  k[0] = 0x428a2f98d728ae22u64; k[1] = 0x7137449123ef65cdu64
  k[2] = 0xb5c0fbcfec4d3b2fu64; k[3] = 0xe9b5dba58189dbbcu64
  k[4] = 0x3956c25bf348b538u64; k[5] = 0x59f111f1b605d019u64
  k[6] = 0x923f82a4af194f9bu64; k[7] = 0xab1c5ed5da6d8118u64
  k[8] = 0xd807aa98a3030242u64; k[9] = 0x12835b0145706fbeu64
  k[10] = 0x243185be4ee4b28cu64; k[11] = 0x550c7dc3d5ffb4e2u64
  k[12] = 0x72be5d74f27b896fu64; k[13] = 0x80deb1fe3b1696b1u64
  k[14] = 0x9bdc06a725c71235u64; k[15] = 0xc19bf174cf692694u64
  k[16] = 0xe49b69c19ef14ad2u64; k[17] = 0xefbe4786384f25e3u64
  k[18] = 0x0fc19dc68b8cd5b5u64; k[19] = 0x240ca1cc77ac9c65u64
  k[20] = 0x2de92c6f592b0275u64; k[21] = 0x4a7484aa6ea6e483u64
  k[22] = 0x5cb0a9dcbd41fbd4u64; k[23] = 0x76f988da831153b5u64
  k[24] = 0x983e5152ee66dfabu64; k[25] = 0xa831c66d2db43210u64
  k[26] = 0xb00327c898fb213fu64; k[27] = 0xbf597fc7beef0ee4u64
  k[28] = 0xc6e00bf33da88fc2u64; k[29] = 0xd5a79147930aa725u64
  k[30] = 0x06ca6351e003826fu64; k[31] = 0x142929670a0e6e70u64
  k[32] = 0x27b70a8546d22ffcu64; k[33] = 0x2e1b21385c26c926u64
  k[34] = 0x4d2c6dfc5ac42aedu64; k[35] = 0x53380d139d95b3dfu64
  k[36] = 0x650a73548baf63deu64; k[37] = 0x766a0abb3c77b2a8u64
  k[38] = 0x81c2c92e47edaee6u64; k[39] = 0x92722c851482353bu64
  k[40] = 0xa2bfe8a14cf10364u64; k[41] = 0xa81a664bbc423001u64
  k[42] = 0xc24b8b70d0f89791u64; k[43] = 0xc76c51a30654be30u64
  k[44] = 0xd192e819d6ef5218u64; k[45] = 0xd69906245565a910u64
  k[46] = 0xf40e35855771202au64; k[47] = 0x106aa07032bbd1b8u64
  k[48] = 0x19a4c116b8d2d0c8u64; k[49] = 0x1e376c085141ab53u64
  k[50] = 0x2748774cdf8eeb99u64; k[51] = 0x34b0bcb5e19b48a8u64
  k[52] = 0x391c0cb3c5c95a63u64; k[53] = 0x4ed8aa4ae3418acbu64
  k[54] = 0x5b9cca4f7763e373u64; k[55] = 0x682e6ff3d6b2b8a3u64
  k[56] = 0x748f82ee5defb2fcu64; k[57] = 0x78a5636f43172f60u64
  k[58] = 0x84c87814a1f0ab72u64; k[59] = 0x8cc702081a6439ecu64
  k[60] = 0x90befffa23631e28u64; k[61] = 0xa4506cebde82bde9u64
  k[62] = 0xbef9a3f7b2c67915u64; k[63] = 0xc67178f2e372532bu64
  k[64] = 0xca273eceea26619cu64; k[65] = 0xd186b8c721c0c207u64
  k[66] = 0xeada7dd6cde0eb1eu64; k[67] = 0xf57d4f7fee6ed178u64
  k[68] = 0x06f067aa72176fbau64; k[69] = 0x0a637dc5a2c898a6u64
  k[70] = 0x113f9804bef90daeu64; k[71] = 0x1b710b35131c471bu64
  k[72] = 0x28db77f523047d84u64; k[73] = 0x32caab7b40c72493u64
  k[74] = 0x3c9ebe0a15c9bebcu64; k[75] = 0x431d67c49c100d4cu64
  k[76] = 0x4cc5d4becb3e42b6u64; k[77] = 0x597f299cfc657e2au64
  k[78] = 0x5fcb6fab3ad6faecu64; k[79] = 0x6c44198c4a475817u64
}

fn sha512_compress(h: &mut [u64], blk: &[u8], off: usize, k: &[u64], w: &mut [u64]) -> ()
  requires h.len() >= 8usize && k.len() >= 80usize && w.len() >= 80usize && off + 128usize <= blk.len()
{
  for i in 0usize..16usize {
    let o: usize = off + i * 8usize
    let mut acc: u64 = 0u64
    for j in 0usize..8usize {
      acc = (acc << 8u64) | (blk[o + j] as u64)
    }
    w[i] = acc
  }
  for i in 16usize..80usize {
    let x0: u64 = w[i - 15usize]
    let s0: u64 = rotr64(x0, 1u64) ^ rotr64(x0, 8u64) ^ (x0 >> 7u64)
    let x1: u64 = w[i - 2usize]
    let s1: u64 = rotr64(x1, 19u64) ^ rotr64(x1, 61u64) ^ (x1 >> 6u64)
    w[i] = w[i - 16usize] + s0 + w[i - 7usize] + s1
  }
  let mut a: u64 = h[0]; let mut b: u64 = h[1]; let mut c: u64 = h[2]; let mut d: u64 = h[3]
  let mut e: u64 = h[4]; let mut f: u64 = h[5]; let mut g: u64 = h[6]; let mut hh: u64 = h[7]
  for i in 0usize..80usize {
    let big_s1: u64 = rotr64(e, 14u64) ^ rotr64(e, 18u64) ^ rotr64(e, 41u64)
    let ch: u64 = (e & f) ^ ((e ^ 0xffffffffffffffffu64) & g)
    let t1: u64 = hh + big_s1 + ch + k[i] + w[i]
    let big_s0: u64 = rotr64(a, 28u64) ^ rotr64(a, 34u64) ^ rotr64(a, 39u64)
    let maj: u64 = (a & b) ^ (a & c) ^ (b & c)
    let t2: u64 = big_s0 + maj
    hh = g; g = f; f = e; e = d + t1
    d = c; c = b; b = a; a = t1 + t2
  }
  h[0] = h[0] + a; h[1] = h[1] + b; h[2] = h[2] + c; h[3] = h[3] + d
  h[4] = h[4] + e; h[5] = h[5] + f; h[6] = h[6] + g; h[7] = h[7] + hh
}

fn sha512_compress_sc(sc_u64: &mut [u64], blk: &[u8], off: usize, k: &[u64]) -> ()
  requires sc_u64.len() >= 88usize && k.len() >= 80usize && off + 128usize <= blk.len()
{
  for i in 0usize..16usize {
    let o: usize = off + i * 8usize
    let mut acc: u64 = 0u64
    for j in 0usize..8usize {
      acc = (acc << 8u64) | (blk[o + j] as u64)
    }
    sc_u64[8usize + i] = acc
  }
  for i in 16usize..80usize {
    let w15: u64 = sc_u64[8usize + i - 15usize]
    let w2: u64 = sc_u64[8usize + i - 2usize]
    let s0: u64 = rotr64(w15, 1u64) ^ rotr64(w15, 8u64) ^ (w15 >> 7u64)
    let s1: u64 = rotr64(w2, 19u64) ^ rotr64(w2, 61u64) ^ (w2 >> 6u64)
    sc_u64[8usize + i] = wrapping_add(wrapping_add(wrapping_add(sc_u64[8usize + i - 16usize], s0), sc_u64[8usize + i - 7usize]), s1)
  }
  let mut a: u64 = sc_u64[0]; let mut b: u64 = sc_u64[1]; let mut c: u64 = sc_u64[2]; let mut d: u64 = sc_u64[3]
  let mut e: u64 = sc_u64[4]; let mut f: u64 = sc_u64[5]; let mut g: u64 = sc_u64[6]; let mut hh: u64 = sc_u64[7]
  for i in 0usize..80usize {
    let s1: u64 = rotr64(e, 14u64) ^ rotr64(e, 18u64) ^ rotr64(e, 41u64)
    let ch: u64 = (e & f) ^ ((e ^ 0xffffffffffffffffu64) & g)
    let t1: u64 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(hh, s1), ch), k[i]), sc_u64[8usize + i])
    let s0: u64 = rotr64(a, 28u64) ^ rotr64(a, 34u64) ^ rotr64(a, 39u64)
    let maj: u64 = (a & b) ^ (a & c) ^ (b & c)
    let t2: u64 = wrapping_add(s0, maj)
    hh = g; g = f; f = e; e = wrapping_add(d, t1); d = c; c = b; b = a; a = wrapping_add(t1, t2)
  }
  sc_u64[0] = wrapping_add(sc_u64[0], a); sc_u64[1] = wrapping_add(sc_u64[1], b); sc_u64[2] = wrapping_add(sc_u64[2], c); sc_u64[3] = wrapping_add(sc_u64[3], d)
  sc_u64[4] = wrapping_add(sc_u64[4], e); sc_u64[5] = wrapping_add(sc_u64[5], f); sc_u64[6] = wrapping_add(sc_u64[6], g); sc_u64[7] = wrapping_add(sc_u64[7], hh)
}

// sc_u64: >= 88 u64s (0..8=h, 8..88=w); sc_blk: >= 128 u8s
fn sha512_chunks_sc(
  p1: &[u8], l1: usize,
  p2: &[u8], l2: usize,
  p3: &[u8], l3: usize,
  k: &[u64],
  out64: &mut [u8],
  sc_u64: &mut [u64],
  blk: &mut [u8]
) -> ()
  requires k.len() >= 80usize && sc_u64.len() >= 88usize && blk.len() >= 128usize && l3 <= p3.len()
{
  sc_u64[0] = 0x6a09e667f3bcc908u64; sc_u64[1] = 0xbb67ae8584caa73bu64
  sc_u64[2] = 0x3c6ef372fe94f82bu64; sc_u64[3] = 0xa54ff53a5f1d36f1u64
  sc_u64[4] = 0x510e527fade682d1u64; sc_u64[5] = 0x9b05688c2b3e6c1fu64
  sc_u64[6] = 0x1f83d9abfb41bd6bu64; sc_u64[7] = 0x5be0cd19137e2179u64
  let mut bpos: usize = 0usize

  let mut off: usize = 0usize
  while off < l1 {
    let take: usize = if l1 - off < 128usize - bpos { l1 - off } else { 128usize - bpos }
    for i in 0usize..take { blk[bpos + i] = p1[off + i] }
    bpos = bpos + take; off = off + take
    if bpos == 128usize {
      sha512_compress_sc(sc_u64, blk, 0usize, k)
      bpos = 0usize
    }
  }
  off = 0usize
  while off < l2 {
    let take: usize = if l2 - off < 128usize - bpos { l2 - off } else { 128usize - bpos }
    for i in 0usize..take { blk[bpos + i] = p2[off + i] }
    bpos = bpos + take; off = off + take
    if bpos == 128usize {
      sha512_compress_sc(sc_u64, blk, 0usize, k)
      bpos = 0usize
    }
  }
  off = 0usize
  if bpos == 0usize {
    while off + 128usize <= l3 && off + 128usize <= p3.len() {
      if off + 128usize <= p3.len() {
        sha512_compress_sc(sc_u64, p3, off, k)
      }
      off = off + 128usize
    }
  }
  while off < l3 {
    let take: usize = if l3 - off < 128usize - bpos { l3 - off } else { 128usize - bpos }
    for i in 0usize..take { blk[bpos + i] = p3[off + i] }
    bpos = bpos + take; off = off + take
    if bpos == 128usize {
      sha512_compress_sc(sc_u64, blk, 0usize, k)
      bpos = 0usize
    }
  }

  blk[bpos] = 0x80u8
  bpos = bpos + 1usize
  if bpos > 112usize {
    for i in bpos..128usize { blk[i] = 0u8 }
    sha512_compress_sc(sc_u64, blk, 0usize, k)
    bpos = 0usize
  }
  for i in bpos..120usize { blk[i] = 0u8 }
  let total_bytes: u64 = (l1 as u64) + (l2 as u64) + (l3 as u64)
  write_u64_be(blk, 120usize, total_bytes * 8u64)
  sha512_compress_sc(sc_u64, blk, 0usize, k)

  for i in 0usize..8usize {
    write_u64_be(out64, i * 8usize, sc_u64[i])
  }
}

fn sha512(msg: &[u8], len: usize, k: &[u64], out64: &mut [u8]) -> ()
  requires k.len() >= 80usize && len <= msg.len()
{
  region sr {
    let mut sc_u64 = alloc<u64>(88usize) in sr
    let mut blk = alloc<u8>(128usize) in sr
    sha512_chunks_sc(msg, 0usize, msg, 0usize, msg, len, k, out64, sc_u64, blk)
  }
}

// ============================================================================
// 5. RFC 8032 Ed25519 (Ref10 10-Limb Extended Edwards + Precomputed Base Table
//    + Shamir Signed-wNAF Double Scalarmult + Zero Per-Call Allocation)
// ============================================================================

fn ed_set_d(o: &mut [i64]) -> ()
  requires o.len() >= 10usize
{
  o[0] = 56195235i64; o[1] = 13857412i64; o[2] = 51736253i64; o[3] = 6949390i64; o[4] = 114729i64
  o[5] = 24766616i64; o[6] = 60832955i64; o[7] = 30306712i64; o[8] = 48412415i64; o[9] = 21499315i64
}

fn ed_set_d2(o: &mut [i64]) -> ()
  requires o.len() >= 10usize
{
  o[0] = 45281625i64; o[1] = 27714825i64; o[2] = 36363642i64; o[3] = 13898781i64; o[4] = 229458i64
  o[5] = 15978800i64; o[6] = 54557047i64; o[7] = 27058993i64; o[8] = 29715967i64; o[9] = 9444199i64
}

fn ed_set_sqrtm1(o: &mut [i64]) -> ()
  requires o.len() >= 10usize
{
  o[0] = 34513072i64; o[1] = 25610706i64; o[2] = 9377949i64; o[3] = 3500415i64; o[4] = 12389472i64
  o[5] = 33281959i64; o[6] = 41962654i64; o[7] = 31548777i64; o[8] = 326685i64; o[9] = 11406482i64
}

fn ed_set_base(p: &mut [i64]) -> ()
  requires p.len() >= 40usize
{
  p[0] = 52811034i64; p[1] = 25909283i64; p[2] = 16144682i64; p[3] = 17082669i64; p[4] = 27570973i64
  p[5] = 30858332i64; p[6] = 40966398i64; p[7] = 8378388i64;  p[8] = 20764389i64; p[9] = 8758491i64
  p[10] = 40265304i64; p[11] = 26843545i64; p[12] = 13421772i64; p[13] = 20132659i64; p[14] = 26843545i64
  p[15] = 6710886i64;  p[16] = 53687091i64; p[17] = 13421772i64; p[18] = 40265318i64; p[19] = 26843545i64
  p[20] = 1i64
  for i in 21usize..30usize { p[i] = 0i64 }
  p[30] = 28827043i64; p[31] = 27438313i64; p[32] = 39759291i64; p[33] = 244362i64;   p[34] = 8635006i64
  p[35] = 11264893i64; p[36] = 19351346i64; p[37] = 13413597i64; p[38] = 16611511i64; p[39] = 27139452i64
}

fn ge_id(p: &mut [i64]) -> ()
  requires p.len() >= 40usize
{
  for i in 0usize..40usize { p[i] = 0i64 }
  p[10] = 1i64
  p[20] = 1i64
}

fn ge_copy(dst: &mut [i64], src: &[i64]) -> ()
  requires dst.len() >= 40usize && src.len() >= 40usize
{
  for i in 0usize..40usize { dst[i] = src[i] }
}

fn ge_dbl(out: &mut [i64], p: &[i64], sc: &mut [i64]) -> ()
  requires out.len() >= 40usize && p.len() >= 40usize && sc.len() >= 90usize
{
  fe_sq_at(sc, 0usize, p, 0usize)
  fe_sq_at(sc, 10usize, p, 10usize)
  fe_sq_at(sc, 20usize, p, 20usize)
  for i in 0usize..10usize { sc[20usize + i] = sc[20usize + i] + sc[20usize + i] }
  fe_add_sc(sc, 30usize, 0usize, 10usize)
  fe_add_at(sc, 70usize, p, 0usize, p, 10usize)
  fe_sq_sc(sc, 80usize, 70usize)
  fe_sub_sc(sc, 40usize, 30usize, 80usize)
  fe_sub_sc(sc, 50usize, 0usize, 10usize)
  fe_add_sc(sc, 60usize, 20usize, 50usize)

  fe_mul_at(out, 0usize, sc, 40usize, sc, 60usize)
  fe_mul_at(out, 10usize, sc, 50usize, sc, 30usize)
  fe_mul_at(out, 20usize, sc, 60usize, sc, 50usize)
  fe_mul_at(out, 30usize, sc, 40usize, sc, 30usize)
}

fn ge_dbl_sc(ws: &mut [i64], oo: usize, po: usize, so: usize) -> ()
  requires oo + 40usize <= ws.len() && po + 40usize <= ws.len() && so + 90usize <= ws.len()
{
  if po + 10usize > ws.len() || (po + 10usize) + 10usize > ws.len() || (po + 20usize) + 10usize > ws.len() { return }
  if oo + 10usize > ws.len() || (oo + 10usize) + 10usize > ws.len() || (oo + 20usize) + 10usize > ws.len() || (oo + 30usize) + 10usize > ws.len() { return }
  if so + 10usize > ws.len() || (so + 10usize) + 10usize > ws.len() || (so + 20usize) + 10usize > ws.len() || (so + 30usize) + 10usize > ws.len() || (so + 40usize) + 10usize > ws.len() || (so + 50usize) + 10usize > ws.len() || (so + 60usize) + 10usize > ws.len() || (so + 70usize) + 10usize > ws.len() || (so + 80usize) + 10usize > ws.len() { return }
  fe_sq_sc(ws, so, po)
  fe_sq_sc(ws, so + 10usize, po + 10usize)
  fe_sq_sc(ws, so + 20usize, po + 20usize)
  for i in 0usize..10usize { ws[so + 20usize + i] = ws[so + 20usize + i] + ws[so + 20usize + i] }
  fe_add_sc(ws, so + 30usize, so, so + 10usize)
  fe_add_sc(ws, so + 70usize, po, po + 10usize)
  fe_sq_sc(ws, so + 80usize, so + 70usize)
  fe_sub_sc(ws, so + 40usize, so + 30usize, so + 80usize)
  fe_sub_sc(ws, so + 50usize, so, so + 10usize)
  fe_add_sc(ws, so + 60usize, so + 20usize, so + 50usize)

  fe_mul_sc(ws, oo, so + 40usize, so + 60usize)
  fe_mul_sc(ws, oo + 10usize, so + 50usize, so + 30usize)
  fe_mul_sc(ws, oo + 20usize, so + 60usize, so + 50usize)
  fe_mul_sc(ws, oo + 30usize, so + 40usize, so + 30usize)
}

fn ge_add(out: &mut [i64], p: &[i64], q: &[i64], d2: &[i64], sc: &mut [i64]) -> ()
  requires out.len() >= 40usize && p.len() >= 40usize && q.len() >= 40usize && d2.len() >= 10usize && sc.len() >= 100usize
{
  fe_sub_at(sc, 0usize, p, 10usize, p, 0usize)
  fe_sub_at(sc, 10usize, q, 10usize, q, 0usize)
  fe_mul_sc(sc, 20usize, 0usize, 10usize)

  fe_add_at(sc, 0usize, p, 10usize, p, 0usize)
  fe_add_at(sc, 10usize, q, 10usize, q, 0usize)
  fe_mul_sc(sc, 30usize, 0usize, 10usize)

  fe_mul_at(sc, 0usize, p, 30usize, q, 30usize)
  fe_mul_s1(sc, 40usize, 0usize, d2, 0usize)

  fe_mul_at(sc, 0usize, p, 20usize, q, 20usize)
  for i in 0usize..10usize { sc[50usize + i] = sc[i] + sc[i] }

  fe_sub_sc(sc, 60usize, 30usize, 20usize)
  fe_sub_sc(sc, 70usize, 50usize, 40usize)
  fe_add_sc(sc, 80usize, 50usize, 40usize)
  fe_add_sc(sc, 90usize, 30usize, 20usize)

  fe_mul_at(out, 0usize, sc, 60usize, sc, 70usize)
  fe_mul_at(out, 10usize, sc, 80usize, sc, 90usize)
  fe_mul_at(out, 20usize, sc, 70usize, sc, 80usize)
  fe_mul_at(out, 30usize, sc, 60usize, sc, 90usize)
}

fn ge_add_sc(ws: &mut [i64], oo: usize, po: usize, qo: usize, d2o: usize, so: usize) -> ()
  requires oo + 40usize <= ws.len() && po + 40usize <= ws.len() && qo + 40usize <= ws.len() && d2o + 10usize <= ws.len() && so + 100usize <= ws.len()
{
  if po + 10usize > ws.len() || (po + 10usize) + 10usize > ws.len() || (po + 20usize) + 10usize > ws.len() || (po + 30usize) + 10usize > ws.len() { return }
  if qo + 10usize > ws.len() || (qo + 10usize) + 10usize > ws.len() || (qo + 20usize) + 10usize > ws.len() || (qo + 30usize) + 10usize > ws.len() { return }
  if oo + 10usize > ws.len() || (oo + 10usize) + 10usize > ws.len() || (oo + 20usize) + 10usize > ws.len() || (oo + 30usize) + 10usize > ws.len() { return }
  if so + 10usize > ws.len() || (so + 10usize) + 10usize > ws.len() || (so + 20usize) + 10usize > ws.len() || (so + 30usize) + 10usize > ws.len() || (so + 40usize) + 10usize > ws.len() || (so + 50usize) + 10usize > ws.len() || (so + 60usize) + 10usize > ws.len() || (so + 70usize) + 10usize > ws.len() || (so + 80usize) + 10usize > ws.len() || (so + 90usize) + 10usize > ws.len() { return }
  fe_sub_sc(ws, so, po + 10usize, po)
  fe_sub_sc(ws, so + 10usize, qo + 10usize, qo)
  fe_mul_sc(ws, so + 20usize, so, so + 10usize)

  fe_add_sc(ws, so, po + 10usize, po)
  fe_add_sc(ws, so + 10usize, qo + 10usize, qo)
  fe_mul_sc(ws, so + 30usize, so, so + 10usize)

  fe_mul_sc(ws, so, po + 30usize, qo + 30usize)
  fe_mul_sc(ws, so + 40usize, so, d2o)

  fe_mul_sc(ws, so, po + 20usize, qo + 20usize)
  for i in 0usize..10usize { ws[so + 50usize + i] = ws[so + i] + ws[so + i] }

  fe_sub_sc(ws, so + 60usize, so + 30usize, so + 20usize)
  fe_sub_sc(ws, so + 70usize, so + 50usize, so + 40usize)
  fe_add_sc(ws, so + 80usize, so + 50usize, so + 40usize)
  fe_add_sc(ws, so + 90usize, so + 30usize, so + 20usize)

  fe_mul_sc(ws, oo, so + 60usize, so + 70usize)
  fe_mul_sc(ws, oo + 10usize, so + 80usize, so + 90usize)
  fe_mul_sc(ws, oo + 20usize, so + 70usize, so + 80usize)
  fe_mul_sc(ws, oo + 30usize, so + 60usize, so + 90usize)
}

fn ge_madd(out: &mut [i64], p: &[i64], q_ypx: &[i64], q_ymx: &[i64], q_xy2d: &[i64], sc: &mut [i64]) -> ()
  requires out.len() >= 40usize && p.len() >= 40usize && q_ypx.len() >= 10usize && q_ymx.len() >= 10usize && q_xy2d.len() >= 10usize && sc.len() >= 100usize
{
  fe_add_at(sc, 0usize, p, 10usize, p, 0usize)
  fe_sub_at(sc, 10usize, p, 10usize, p, 0usize)
  fe_mul_s1(sc, 20usize, 0usize, q_ypx, 0usize)
  fe_mul_s1(sc, 30usize, 10usize, q_ymx, 0usize)
  fe_mul_at(sc, 40usize, p, 30usize, q_xy2d, 0usize)
  for i in 0usize..10usize { sc[50usize + i] = p[20usize + i] + p[20usize + i] }

  fe_sub_sc(sc, 60usize, 20usize, 30usize)
  fe_sub_sc(sc, 70usize, 50usize, 40usize)
  fe_add_sc(sc, 80usize, 50usize, 40usize)
  fe_add_sc(sc, 90usize, 20usize, 30usize)

  fe_mul_at(out, 0usize, sc, 60usize, sc, 70usize)
  fe_mul_at(out, 10usize, sc, 80usize, sc, 90usize)
  fe_mul_at(out, 20usize, sc, 70usize, sc, 80usize)
  fe_mul_at(out, 30usize, sc, 60usize, sc, 90usize)
}

fn ge_madd_sc(ws: &mut [i64], oo: usize, po: usize, ypxo: usize, ymxo: usize, xy2do: usize, so: usize) -> ()
  requires oo + 40usize <= ws.len() && po + 40usize <= ws.len() && ypxo + 10usize <= ws.len() && ymxo + 10usize <= ws.len() && xy2do + 10usize <= ws.len() && so + 100usize <= ws.len()
{
  if po + 10usize > ws.len() || (po + 10usize) + 10usize > ws.len() || (po + 20usize) + 10usize > ws.len() || (po + 30usize) + 10usize > ws.len() { return }
  if oo + 10usize > ws.len() || (oo + 10usize) + 10usize > ws.len() || (oo + 20usize) + 10usize > ws.len() || (oo + 30usize) + 10usize > ws.len() { return }
  if so + 10usize > ws.len() || (so + 10usize) + 10usize > ws.len() || (so + 20usize) + 10usize > ws.len() || (so + 30usize) + 10usize > ws.len() || (so + 40usize) + 10usize > ws.len() || (so + 50usize) + 10usize > ws.len() || (so + 60usize) + 10usize > ws.len() || (so + 70usize) + 10usize > ws.len() || (so + 80usize) + 10usize > ws.len() || (so + 90usize) + 10usize > ws.len() { return }
  fe_add_sc(ws, so, po + 10usize, po)
  fe_sub_sc(ws, so + 10usize, po + 10usize, po)
  fe_mul_sc(ws, so + 20usize, so, ypxo)
  fe_mul_sc(ws, so + 30usize, so + 10usize, ymxo)
  fe_mul_sc(ws, so + 40usize, po + 30usize, xy2do)
  for i in 0usize..10usize { ws[so + 50usize + i] = ws[po + 20usize + i] + ws[po + 20usize + i] }

  fe_sub_sc(ws, so + 60usize, so + 20usize, so + 30usize)
  fe_sub_sc(ws, so + 70usize, so + 50usize, so + 40usize)
  fe_add_sc(ws, so + 80usize, so + 50usize, so + 40usize)
  fe_add_sc(ws, so + 90usize, so + 20usize, so + 30usize)

  fe_mul_sc(ws, oo, so + 60usize, so + 70usize)
  fe_mul_sc(ws, oo + 10usize, so + 80usize, so + 90usize)
  fe_mul_sc(ws, oo + 20usize, so + 70usize, so + 80usize)
  fe_mul_sc(ws, oo + 30usize, so + 60usize, so + 90usize)
}

fn ge_to_cached(c: &mut [i64], p: &[i64], d2: &[i64]) -> ()
  requires c.len() >= 40usize && p.len() >= 40usize && d2.len() >= 10usize
{
  fe_add_at(c, 0usize, p, 10usize, p, 0usize)
  fe_sub_at(c, 10usize, p, 10usize, p, 0usize)
  for i in 0usize..10usize { c[20usize + i] = p[20usize + i] + p[20usize + i] }
  fe_mul_at(c, 30usize, p, 30usize, d2, 0usize)
}

fn ge_to_cached_at(c: &mut [i64], co: usize, p: &[i64], po: usize, d2: &[i64], d2o: usize) -> ()
  requires co + 40usize <= c.len() && po + 40usize <= p.len() && d2o + 10usize <= d2.len()
{
  if co + 10usize > c.len() || (co + 10usize) + 10usize > c.len() || (co + 20usize) + 10usize > c.len() || (co + 30usize) + 10usize > c.len() { return }
  if po + 10usize > p.len() || (po + 10usize) + 10usize > p.len() || (po + 20usize) + 10usize > p.len() || (po + 30usize) + 10usize > p.len() { return }
  fe_add_at(c, co, p, po + 10usize, p, po)
  fe_sub_at(c, co + 10usize, p, po + 10usize, p, po)
  for i in 0usize..10usize { c[co + 20usize + i] = p[po + 20usize + i] + p[po + 20usize + i] }
  fe_mul_at(c, co + 30usize, p, po + 30usize, d2, d2o)
}

fn ge_to_cached_sc(ws: &mut [i64], co: usize, po: usize, d2o: usize) -> ()
  requires co + 40usize <= ws.len() && po + 40usize <= ws.len() && d2o + 10usize <= ws.len()
{
  if co + 10usize > ws.len() || (co + 10usize) + 10usize > ws.len() || (co + 20usize) + 10usize > ws.len() || (co + 30usize) + 10usize > ws.len() { return }
  if po + 10usize > ws.len() || (po + 10usize) + 10usize > ws.len() || (po + 20usize) + 10usize > ws.len() || (po + 30usize) + 10usize > ws.len() { return }
  fe_add_sc(ws, co, po + 10usize, po)
  fe_sub_sc(ws, co + 10usize, po + 10usize, po)
  for i in 0usize..10usize { ws[co + 20usize + i] = ws[po + 20usize + i] + ws[po + 20usize + i] }
  fe_mul_sc(ws, co + 30usize, po + 30usize, d2o)
}

fn ge_add_cached(out: &mut [i64], p: &[i64], q: &[i64], sc: &mut [i64]) -> ()
  requires out.len() >= 40usize && p.len() >= 40usize && q.len() >= 40usize && sc.len() >= 100usize
{
  fe_add_at(sc, 0usize, p, 10usize, p, 0usize)
  fe_sub_at(sc, 10usize, p, 10usize, p, 0usize)
  fe_mul_s1(sc, 20usize, 0usize, q, 0usize)
  fe_mul_s1(sc, 30usize, 10usize, q, 10usize)
  fe_mul_at(sc, 40usize, p, 30usize, q, 30usize)
  fe_mul_at(sc, 50usize, p, 20usize, q, 20usize)

  fe_sub_sc(sc, 60usize, 20usize, 30usize)
  fe_sub_sc(sc, 70usize, 50usize, 40usize)
  fe_add_sc(sc, 80usize, 50usize, 40usize)
  fe_add_sc(sc, 90usize, 20usize, 30usize)

  fe_mul_at(out, 0usize, sc, 60usize, sc, 70usize)
  fe_mul_at(out, 10usize, sc, 80usize, sc, 90usize)
  fe_mul_at(out, 20usize, sc, 70usize, sc, 80usize)
  fe_mul_at(out, 30usize, sc, 60usize, sc, 90usize)
}

fn ge_add_cached_sc(ws: &mut [i64], oo: usize, po: usize, qo: usize, so: usize) -> ()
  requires oo + 40usize <= ws.len() && po + 40usize <= ws.len() && qo + 40usize <= ws.len() && so + 100usize <= ws.len()
{
  if po + 10usize > ws.len() || (po + 10usize) + 10usize > ws.len() || (po + 20usize) + 10usize > ws.len() || (po + 30usize) + 10usize > ws.len() { return }
  if qo + 10usize > ws.len() || (qo + 10usize) + 10usize > ws.len() || (qo + 20usize) + 10usize > ws.len() || (qo + 30usize) + 10usize > ws.len() { return }
  if oo + 10usize > ws.len() || (oo + 10usize) + 10usize > ws.len() || (oo + 20usize) + 10usize > ws.len() || (oo + 30usize) + 10usize > ws.len() { return }
  if so + 10usize > ws.len() || (so + 10usize) + 10usize > ws.len() || (so + 20usize) + 10usize > ws.len() || (so + 30usize) + 10usize > ws.len() || (so + 40usize) + 10usize > ws.len() || (so + 50usize) + 10usize > ws.len() || (so + 60usize) + 10usize > ws.len() || (so + 70usize) + 10usize > ws.len() || (so + 80usize) + 10usize > ws.len() || (so + 90usize) + 10usize > ws.len() { return }
  fe_add_sc(ws, so, po + 10usize, po)
  fe_sub_sc(ws, so + 10usize, po + 10usize, po)
  fe_mul_sc(ws, so + 20usize, so, qo)
  fe_mul_sc(ws, so + 30usize, so + 10usize, qo + 10usize)
  fe_mul_sc(ws, so + 40usize, po + 30usize, qo + 30usize)
  fe_mul_sc(ws, so + 50usize, po + 20usize, qo + 20usize)

  fe_sub_sc(ws, so + 60usize, so + 20usize, so + 30usize)
  fe_sub_sc(ws, so + 70usize, so + 50usize, so + 40usize)
  fe_add_sc(ws, so + 80usize, so + 50usize, so + 40usize)
  fe_add_sc(ws, so + 90usize, so + 20usize, so + 30usize)

  fe_mul_sc(ws, oo, so + 60usize, so + 70usize)
  fe_mul_sc(ws, oo + 10usize, so + 80usize, so + 90usize)
  fe_mul_sc(ws, oo + 20usize, so + 70usize, so + 80usize)
  fe_mul_sc(ws, oo + 30usize, so + 60usize, so + 90usize)
}

fn ge_add_cached_ext(ws: &mut [i64], oo: usize, po: usize, q: &[i64], qo: usize, so: usize) -> ()
  requires oo + 40usize <= ws.len() && po + 40usize <= ws.len() && qo + 40usize <= q.len() && so + 100usize <= ws.len()
{
  if po + 10usize > ws.len() || (po + 10usize) + 10usize > ws.len() || (po + 20usize) + 10usize > ws.len() || (po + 30usize) + 10usize > ws.len() { return }
  if qo + 10usize > q.len() || (qo + 10usize) + 10usize > q.len() || (qo + 20usize) + 10usize > q.len() || (qo + 30usize) + 10usize > q.len() { return }
  if oo + 10usize > ws.len() || (oo + 10usize) + 10usize > ws.len() || (oo + 20usize) + 10usize > ws.len() || (oo + 30usize) + 10usize > ws.len() { return }
  if so + 10usize > ws.len() || (so + 10usize) + 10usize > ws.len() || (so + 20usize) + 10usize > ws.len() || (so + 30usize) + 10usize > ws.len() || (so + 40usize) + 10usize > ws.len() || (so + 50usize) + 10usize > ws.len() || (so + 60usize) + 10usize > ws.len() || (so + 70usize) + 10usize > ws.len() || (so + 80usize) + 10usize > ws.len() || (so + 90usize) + 10usize > ws.len() { return }
  fe_add_sc(ws, so, po + 10usize, po)
  fe_sub_sc(ws, so + 10usize, po + 10usize, po)
  fe_mul_s1(ws, so + 20usize, so, q, qo)
  fe_mul_s1(ws, so + 30usize, so + 10usize, q, qo + 10usize)
  fe_mul_s1(ws, so + 40usize, po + 30usize, q, qo + 30usize)
  fe_mul_s1(ws, so + 50usize, po + 20usize, q, qo + 20usize)

  fe_sub_sc(ws, so + 60usize, so + 20usize, so + 30usize)
  fe_sub_sc(ws, so + 70usize, so + 50usize, so + 40usize)
  fe_add_sc(ws, so + 80usize, so + 50usize, so + 40usize)
  fe_add_sc(ws, so + 90usize, so + 20usize, so + 30usize)

  fe_mul_sc(ws, oo, so + 60usize, so + 70usize)
  fe_mul_sc(ws, oo + 10usize, so + 80usize, so + 90usize)
  fe_mul_sc(ws, oo + 20usize, so + 70usize, so + 80usize)
  fe_mul_sc(ws, oo + 30usize, so + 60usize, so + 90usize)
}

fn ge_sub_cached(out: &mut [i64], p: &[i64], q: &[i64], sc: &mut [i64]) -> ()
  requires out.len() >= 40usize && p.len() >= 40usize && q.len() >= 40usize && sc.len() >= 100usize
{
  fe_add_at(sc, 0usize, p, 10usize, p, 0usize)
  fe_sub_at(sc, 10usize, p, 10usize, p, 0usize)
  fe_mul_s1(sc, 20usize, 0usize, q, 10usize)
  fe_mul_s1(sc, 30usize, 10usize, q, 0usize)
  fe_mul_at(sc, 40usize, p, 30usize, q, 30usize)
  fe_mul_at(sc, 50usize, p, 20usize, q, 20usize)

  fe_sub_sc(sc, 60usize, 20usize, 30usize)
  fe_add_sc(sc, 70usize, 50usize, 40usize)
  fe_sub_sc(sc, 80usize, 50usize, 40usize)
  fe_add_sc(sc, 90usize, 20usize, 30usize)

  fe_mul_at(out, 0usize, sc, 60usize, sc, 70usize)
  fe_mul_at(out, 10usize, sc, 80usize, sc, 90usize)
  fe_mul_at(out, 20usize, sc, 70usize, sc, 80usize)
  fe_mul_at(out, 30usize, sc, 60usize, sc, 90usize)
}

fn ge_sub_cached_sc(ws: &mut [i64], oo: usize, po: usize, qo: usize, so: usize) -> ()
  requires oo + 40usize <= ws.len() && po + 40usize <= ws.len() && qo + 40usize <= ws.len() && so + 100usize <= ws.len()
{
  if po + 10usize > ws.len() || (po + 10usize) + 10usize > ws.len() || (po + 20usize) + 10usize > ws.len() || (po + 30usize) + 10usize > ws.len() { return }
  if qo + 10usize > ws.len() || (qo + 10usize) + 10usize > ws.len() || (qo + 20usize) + 10usize > ws.len() || (qo + 30usize) + 10usize > ws.len() { return }
  if oo + 10usize > ws.len() || (oo + 10usize) + 10usize > ws.len() || (oo + 20usize) + 10usize > ws.len() || (oo + 30usize) + 10usize > ws.len() { return }
  if so + 10usize > ws.len() || (so + 10usize) + 10usize > ws.len() || (so + 20usize) + 10usize > ws.len() || (so + 30usize) + 10usize > ws.len() || (so + 40usize) + 10usize > ws.len() || (so + 50usize) + 10usize > ws.len() || (so + 60usize) + 10usize > ws.len() || (so + 70usize) + 10usize > ws.len() || (so + 80usize) + 10usize > ws.len() || (so + 90usize) + 10usize > ws.len() { return }
  fe_add_sc(ws, so, po + 10usize, po)
  fe_sub_sc(ws, so + 10usize, po + 10usize, po)
  fe_mul_sc(ws, so + 20usize, so, qo + 10usize)
  fe_mul_sc(ws, so + 30usize, so + 10usize, qo)
  fe_mul_sc(ws, so + 40usize, po + 30usize, qo + 30usize)
  fe_mul_sc(ws, so + 50usize, po + 20usize, qo + 20usize)

  fe_sub_sc(ws, so + 60usize, so + 20usize, so + 30usize)
  fe_add_sc(ws, so + 70usize, so + 50usize, so + 40usize)
  fe_sub_sc(ws, so + 80usize, so + 50usize, so + 40usize)
  fe_add_sc(ws, so + 90usize, so + 20usize, so + 30usize)

  fe_mul_sc(ws, oo, so + 60usize, so + 70usize)
  fe_mul_sc(ws, oo + 10usize, so + 80usize, so + 90usize)
  fe_mul_sc(ws, oo + 20usize, so + 70usize, so + 80usize)
  fe_mul_sc(ws, oo + 30usize, so + 60usize, so + 90usize)
}

fn ge_sub_cached_ext(ws: &mut [i64], oo: usize, po: usize, q: &[i64], qo: usize, so: usize) -> ()
  requires oo + 40usize <= ws.len() && po + 40usize <= ws.len() && qo + 40usize <= q.len() && so + 100usize <= ws.len()
{
  if po + 10usize > ws.len() || (po + 10usize) + 10usize > ws.len() || (po + 20usize) + 10usize > ws.len() || (po + 30usize) + 10usize > ws.len() { return }
  if qo + 10usize > q.len() || (qo + 10usize) + 10usize > q.len() || (qo + 20usize) + 10usize > q.len() || (qo + 30usize) + 10usize > q.len() { return }
  if oo + 10usize > ws.len() || (oo + 10usize) + 10usize > ws.len() || (oo + 20usize) + 10usize > ws.len() || (oo + 30usize) + 10usize > ws.len() { return }
  if so + 10usize > ws.len() || (so + 10usize) + 10usize > ws.len() || (so + 20usize) + 10usize > ws.len() || (so + 30usize) + 10usize > ws.len() || (so + 40usize) + 10usize > ws.len() || (so + 50usize) + 10usize > ws.len() || (so + 60usize) + 10usize > ws.len() || (so + 70usize) + 10usize > ws.len() || (so + 80usize) + 10usize > ws.len() || (so + 90usize) + 10usize > ws.len() { return }
  fe_add_sc(ws, so, po + 10usize, po)
  fe_sub_sc(ws, so + 10usize, po + 10usize, po)
  fe_mul_s1(ws, so + 20usize, so, q, qo + 10usize)
  fe_mul_s1(ws, so + 30usize, so + 10usize, q, qo)
  fe_mul_s1(ws, so + 40usize, po + 30usize, q, qo + 30usize)
  fe_mul_s1(ws, so + 50usize, po + 20usize, q, qo + 20usize)

  fe_sub_sc(ws, so + 60usize, so + 20usize, so + 30usize)
  fe_add_sc(ws, so + 70usize, so + 50usize, so + 40usize)
  fe_sub_sc(ws, so + 80usize, so + 50usize, so + 40usize)
  fe_add_sc(ws, so + 90usize, so + 20usize, so + 30usize)

  fe_mul_sc(ws, oo, so + 60usize, so + 70usize)
  fe_mul_sc(ws, oo + 10usize, so + 80usize, so + 90usize)
  fe_mul_sc(ws, oo + 20usize, so + 70usize, so + 80usize)
  fe_mul_sc(ws, oo + 30usize, so + 60usize, so + 90usize)
}

fn ed_build_tables(base_tbl: &mut [i64], bi_tbl: &mut [i64]) -> ()
  requires base_tbl.len() >= 256usize * 30usize && bi_tbl.len() >= 8usize * 40usize
{
  region br {
    let mut d2 = alloc<i64>(10usize) in br
    ed_set_d2(d2)
    let mut sc = alloc<i64>(120usize) in br
    let mut pts = alloc<i64>(256usize * 40usize) in br
    let mut cur = alloc<i64>(40usize) in br
    let mut acc = alloc<i64>(40usize) in br
    let mut tmp = alloc<i64>(40usize) in br

    ed_set_base(cur)

    for i in 0usize..32usize {
      ge_copy(acc, cur)
      for j in 0usize..8usize {
        let idx: usize = (i * 8usize + j) * 40usize
        for k in 0usize..40usize { pts[idx + k] = acc[k] }
        if j < 7usize {
          ge_add(tmp, acc, cur, d2, sc)
          ge_copy(acc, tmp)
        }
      }
      if i < 31usize {
        for _d in 0usize..8usize {
          ge_dbl(tmp, cur, sc)
          ge_copy(cur, tmp)
        }
      }
    }

    let mut prods = alloc<i64>(256usize * 10usize) in br
    let mut inv_all = alloc<i64>(10usize) in br
    let mut zinv = alloc<i64>(10usize) in br
    let mut x = alloc<i64>(10usize) in br
    let mut y = alloc<i64>(10usize) in br
    let mut xy = alloc<i64>(10usize) in br

    fe_copy_at(prods, 0usize, pts, 20usize)
    for n in 1usize..256usize {
      let po: usize = (n - 1usize) * 10usize
      let co: usize = n * 10usize
      let zo: usize = n * 40usize + 20usize
      fe_mul_s1(prods, co, po, pts, zo)
    }
    fe_copy_at(x, 0usize, prods, 255usize * 10usize)
    fe_inv_sc(inv_all, x, sc)

    for rev in 0usize..256usize {
      let n: usize = 255usize - rev
      let po: usize = n * 40usize
      if n > 0usize {
        let prev: usize = (n - 1usize) * 10usize
        fe_mul_at(zinv, 0usize, inv_all, 0usize, prods, prev)
        fe_mul_at(x, 0usize, inv_all, 0usize, pts, po + 20usize)
        fe_copy(inv_all, x)
      } else {
        fe_copy(zinv, inv_all)
      }
      fe_mul_at(x, 0usize, pts, po, zinv, 0usize)
      fe_mul_at(y, 0usize, pts, po + 10usize, zinv, 0usize)
      let bo: usize = n * 30usize
      fe_add_at(base_tbl, bo, y, 0usize, x, 0usize)
      fe_sub_at(base_tbl, bo + 10usize, y, 0usize, x, 0usize)
      fe_mul(xy, x, y)
      fe_mul_at(base_tbl, bo + 20usize, xy, 0usize, d2, 0usize)
    }

    let mut b1 = alloc<i64>(40usize) in br
    let mut b2 = alloc<i64>(40usize) in br
    ed_set_base(b1)
    ge_dbl(b2, b1, sc)
    ge_copy(acc, b1)
    for j in 0usize..8usize {
      let bo: usize = j * 40usize
      ge_to_cached_at(bi_tbl, bo, acc, 0usize, d2, 0usize)
      if j < 7usize {
        ge_add(tmp, acc, b2, d2, sc)
        ge_copy(acc, tmp)
      }
    }
  }
}

fn ct_eq_i64(a: i64, b: i64) -> i64 {
  let x: u64 = (a ^ b) as u64
  let nz: u64 = (x | wrapping_sub(0u64, x)) >> 63u64
  (1u64 - nz) as i64
}

// Constant-time fixed-base scalar multiplication [a]B (ZERO region allocs!)
// ws: >= 300 i64s: 0..64=e, 64..104=h, 104..144=tmp, 144..244=sc, 244..284=t_ypx/t_ymx/t_xy2d/m_xy2d
fn ge_scalarmult_base_sc(out: &mut [i64], a32: &[u8], base_tbl: &[i64], ws: &mut [i64]) -> ()
  requires out.len() >= 40usize && a32.len() >= 32usize && base_tbl.len() >= 256usize * 30usize && ws.len() >= 300usize
{
  for i in 0usize..32usize {
    ws[2usize * i] = (a32[i] & 15u8) as i64
    ws[2usize * i + 1usize] = ((a32[i] >> 4u8) & 15u8) as i64
  }
  let mut carry: i64 = 0i64
  for i in 0usize..63usize {
    ws[i] = ws[i] + carry
    carry = (ws[i] + 8i64) >> 4i64
    ws[i] = ws[i] - (carry << 4i64)
  }
  ws[63usize] = ws[63usize] + carry

  for i in 0usize..40usize { ws[64usize + i] = 0i64 }
  ws[74usize] = 1i64
  ws[84usize] = 1i64

  // Pass 1: odd digits
  for k in 0usize..32usize {
    let b: i64 = ws[2usize * k + 1usize]
    let bneg: i64 = (b >> 63i64) & 1i64
    let babs: i64 = b - ((0i64 - bneg) & (b + b))

    fe_one_at(ws, 244usize)
    fe_one_at(ws, 254usize)
    fe_zero_at(ws, 264usize)
    for j in 0usize..8usize {
      let eq: i64 = ct_eq_i64(babs, (j + 1usize) as i64)
      let bo: usize = (k * 8usize + j) * 30usize
      fe_cmov_at(ws, 244usize, base_tbl, bo, eq)
      fe_cmov_at(ws, 254usize, base_tbl, bo + 10usize, eq)
      fe_cmov_at(ws, 264usize, base_tbl, bo + 20usize, eq)
    }
    fe_cswap_sc(ws, 244usize, 254usize, bneg)
    fe_neg_sc(ws, 274usize, 264usize)
    fe_cmov_sc(ws, 264usize, 274usize, bneg)

    if (k & 1usize) == 0usize {
      ge_madd_sc(ws, 104usize, 64usize, 244usize, 254usize, 264usize, 144usize)
    } else {
      ge_madd_sc(ws, 64usize, 104usize, 244usize, 254usize, 264usize, 144usize)
    }
  }

  ge_dbl_sc(ws, 104usize, 64usize, 144usize)
  ge_dbl_sc(ws, 64usize, 104usize, 144usize)
  ge_dbl_sc(ws, 104usize, 64usize, 144usize)
  ge_dbl_sc(ws, 64usize, 104usize, 144usize)

  // Pass 2: even digits
  for k in 0usize..32usize {
    let b: i64 = ws[2usize * k]
    let bneg: i64 = (b >> 63i64) & 1i64
    let babs: i64 = b - ((0i64 - bneg) & (b + b))

    fe_one_at(ws, 244usize)
    fe_one_at(ws, 254usize)
    fe_zero_at(ws, 264usize)
    for j in 0usize..8usize {
      let eq: i64 = ct_eq_i64(babs, (j + 1usize) as i64)
      let bo: usize = (k * 8usize + j) * 30usize
      fe_cmov_at(ws, 244usize, base_tbl, bo, eq)
      fe_cmov_at(ws, 254usize, base_tbl, bo + 10usize, eq)
      fe_cmov_at(ws, 264usize, base_tbl, bo + 20usize, eq)
    }
    fe_cswap_sc(ws, 244usize, 254usize, bneg)
    fe_neg_sc(ws, 274usize, 264usize)
    fe_cmov_sc(ws, 264usize, 274usize, bneg)

    if (k & 1usize) == 0usize {
      ge_madd_sc(ws, 104usize, 64usize, 244usize, 254usize, 264usize, 144usize)
    } else {
      ge_madd_sc(ws, 64usize, 104usize, 244usize, 254usize, 264usize, 144usize)
    }
  }

  for i in 0usize..40usize { out[i] = ws[64usize + i] }
}

// sc_i64: >= 150 i64s; buf32: >= 32 u8s
fn ge_pack_sc(out32: &mut [u8], p: &[i64], sc_i64: &mut [i64], buf32: &mut [u8]) -> ()
  requires out32.len() >= 32usize && p.len() >= 40usize && sc_i64.len() >= 150usize && buf32.len() >= 32usize
{
  fe_copy_at(sc_i64, 140usize, p, 20usize)
  fe_inv_self(sc_i64, 0usize, 140usize, 30usize)
  fe_mul_s1(sc_i64, 10usize, 0usize, p, 0usize)
  fe_mul_s1(sc_i64, 20usize, 0usize, p, 10usize)
  fe_pack_at(out32, sc_i64, 20usize)
  out32[31usize] = out32[31usize] ^ (fe_is_neg_at(sc_i64, 10usize, buf32) << 7u8)
}

fn ed_y_is_canonical(s32: &[u8]) -> bool
  requires s32.len() >= 32usize
{
  let top: u8 = s32[31usize] & 127u8
  if top < 0x7fu8 { return true }
  for i in 1usize..31usize {
    if s32[i] < 0xffu8 { return true }
  }
  s32[0usize] < 0xedu8
}

// Strict RFC 8032 Section 5.1.3 decoding returning -P (ZERO region allocs!)
// sc_i64: >= 240 i64s; buf32: >= 32 u8s
fn ge_unpack_neg_sc(out: &mut [i64], s32: &[u8], sc: &mut [i64], buf32: &mut [u8]) -> bool
  requires out.len() >= 40usize && s32.len() >= 32usize && sc.len() >= 240usize && buf32.len() >= 32usize
{
  if !ed_y_is_canonical(s32) { return false }
  // 0=px, 10=py, 20=pz, 30=pt, 40=u, 50=v, 60=v3, 70=vxx, 80=chk, 90=tmp, 100=d, 110=sm1, 120..240=pow_sc
  sc[100usize] = 56195235i64; sc[101usize] = 13857412i64; sc[102usize] = 51736253i64; sc[103usize] = 6949390i64; sc[104usize] = 114729i64
  sc[105usize] = 24766616i64; sc[106usize] = 60832955i64; sc[107usize] = 30306712i64; sc[108usize] = 48412415i64; sc[109usize] = 21499315i64
  sc[110usize] = 34513072i64; sc[111usize] = 25610706i64; sc[112usize] = 9377949i64; sc[113usize] = 3500415i64; sc[114usize] = 12389472i64
  sc[115usize] = 33281959i64; sc[116usize] = 41962654i64; sc[117usize] = 31548777i64; sc[118usize] = 326685i64; sc[119usize] = 11406482i64
  fe_unpack_at(sc, 10usize, s32)
  fe_one_at(sc, 20usize)

  fe_sq_sc(sc, 40usize, 10usize)
  fe_mul_sc(sc, 50usize, 40usize, 100usize)
  fe_sub_sc(sc, 90usize, 40usize, 20usize)
  fe_copy_sc(sc, 40usize, 90usize)
  fe_add_sc(sc, 90usize, 50usize, 20usize)
  fe_copy_sc(sc, 50usize, 90usize)

  fe_sq_sc(sc, 90usize, 50usize)
  fe_mul_sc(sc, 60usize, 90usize, 50usize)
  fe_sq_sc(sc, 0usize, 60usize)
  fe_mul_sc(sc, 90usize, 0usize, 50usize)
  fe_mul_sc(sc, 0usize, 90usize, 40usize)

  fe_pow22523_self(sc, 90usize, 0usize, 120usize)
  fe_mul_sc(sc, 0usize, 90usize, 40usize)
  fe_mul_sc(sc, 90usize, 0usize, 60usize)
  fe_copy_sc(sc, 0usize, 90usize)

  fe_sq_sc(sc, 90usize, 0usize)
  fe_mul_sc(sc, 70usize, 90usize, 50usize)
  fe_sub_sc(sc, 80usize, 70usize, 40usize)
  if !fe_is_zero_at(sc, 80usize, buf32) {
    fe_add_sc(sc, 80usize, 70usize, 40usize)
    if !fe_is_zero_at(sc, 80usize, buf32) {
      return false
    }
    fe_mul_sc(sc, 90usize, 0usize, 110usize)
    fe_copy_sc(sc, 0usize, 90usize)
  }

  let sign_bit: u8 = s32[31usize] >> 7u8
  if fe_is_zero_at(sc, 0usize, buf32) && sign_bit == 1u8 {
    return false
  }
  if fe_is_neg_at(sc, 0usize, buf32) == sign_bit {
    fe_neg_sc(sc, 90usize, 0usize)
    fe_copy_sc(sc, 0usize, 90usize)
  }

  fe_mul_sc(sc, 30usize, 0usize, 10usize)
  for i in 0usize..40usize { out[i] = sc[i] }
  true
}

fn slide_wnaf_at(r: &mut [i64], ro: usize, a32: &[u8]) -> ()
  requires ro + 256usize <= r.len() && a32.len() >= 32usize
{
  for i in 0usize..256usize {
    r[ro + i] = ((a32[i >> 3usize] >> ((i & 7usize) as u8)) & 1u8) as i64
  }
  for i in 0usize..256usize {
    if r[ro + i] != 0i64 {
      let mut b: usize = 1usize
      while b <= 6usize && i + b < 256usize {
        if r[ro + i + b] != 0i64 {
          let sh: i64 = r[ro + i + b] << (b as i64)
          if r[ro + i] + sh <= 15i64 {
            r[ro + i] = r[ro + i] + sh
            r[ro + i + b] = 0i64
          } else if r[ro + i] - sh >= -15i64 {
            r[ro + i] = r[ro + i] - sh
            let mut k: usize = i + b
            while k < 256usize {
              if r[ro + k] == 0i64 {
                r[ro + k] = 1i64
                break
              }
              r[ro + k] = 0i64
              k = k + 1usize
            }
          } else {
            break
          }
        }
        b = b + 1usize
      }
    }
  }
}

fn slide_wnaf(r: &mut [i64], a32: &[u8]) -> ()
  requires r.len() >= 256usize && a32.len() >= 32usize
{
  for i in 0usize..256usize {
    r[i] = ((a32[i >> 3usize] >> ((i & 7usize) as u8)) & 1u8) as i64
  }
  for i in 0usize..256usize {
    if r[i] != 0i64 {
      let mut b: usize = 1usize
      while b <= 6usize && i + b < 256usize {
        if r[i + b] != 0i64 {
          let sh: i64 = r[i + b] << (b as i64)
          if r[i] + sh <= 15i64 {
            r[i] = r[i] + sh
            r[i + b] = 0i64
          } else if r[i] - sh >= -15i64 {
            r[i] = r[i] - sh
            let mut k: usize = i + b
            while k < 256usize {
              if r[k] == 0i64 {
                r[k] = 1i64
                break
              }
              r[k] = 0i64
              k = k + 1usize
            }
          } else {
            break
          }
        }
        b = b + 1usize
      }
    }
  }
}

// Shamir's signed-wNAF double scalar multiplication (ZERO region allocs!)
// ws: >= 1100 i64s: 0..256=aslide, 256..512=bslide, 512..522=d2, 522..622=sc,
//                   622..942=ai(8*40), 942..982=a2, 982..1022=acc, 1022..1062=tmp
fn ge_double_scalarmult_vartime_sc(
  out: &mut [i64],
  a32: &[u8],
  a_pt: &[i64],
  b32: &[u8],
  bi_tbl: &[i64],
  ws: &mut [i64]
) -> ()
  requires out.len() >= 40usize && a32.len() >= 32usize && a_pt.len() >= 40usize && b32.len() >= 32usize && bi_tbl.len() >= 8usize * 40usize && ws.len() >= 1100usize
{
  slide_wnaf_at(ws, 0usize, a32)
  slide_wnaf_at(ws, 256usize, b32)
  ws[512usize] = 45281625i64; ws[513usize] = 27714825i64; ws[514usize] = 36363642i64; ws[515usize] = 13898781i64; ws[516usize] = 229458i64
  ws[517usize] = 15978800i64; ws[518usize] = 54557047i64; ws[519usize] = 27058993i64; ws[520usize] = 29715967i64; ws[521usize] = 9444199i64

  for i in 0usize..40usize { ws[982usize + i] = a_pt[i] }
  ge_dbl_sc(ws, 942usize, 982usize, 522usize)
  for j in 0usize..8usize {
    let off: usize = 622usize + j * 40usize
    ge_to_cached_sc(ws, off, 982usize, 512usize)
    if j < 7usize {
      ge_add_sc(ws, 1022usize, 982usize, 942usize, 512usize, 522usize)
      for i in 0usize..40usize { ws[982usize + i] = ws[1022usize + i] }
    }
  }

  for i in 0usize..40usize { ws[982usize + i] = 0i64 }
  ws[992usize] = 1i64
  ws[1002usize] = 1i64
  let mut started: bool = false
  let mut cur_tmp: bool = false
  for rev in 0usize..256usize {
    let i: usize = 255usize - rev
    let av: i64 = ws[i]
    let bv: i64 = ws[256usize + i]
    if !started && av == 0i64 && bv == 0i64 {
      continue
    }
    if started {
      if !cur_tmp {
        ge_dbl_sc(ws, 1022usize, 982usize, 522usize)
        cur_tmp = true
      } else {
        ge_dbl_sc(ws, 982usize, 1022usize, 522usize)
        cur_tmp = false
      }
    }
    started = true
    if av > 0i64 {
      let idx: usize = 622usize + ((av >> 1i64) as usize) * 40usize
      if idx + 40usize <= ws.len() {
        if !cur_tmp {
          ge_add_cached_sc(ws, 1022usize, 982usize, idx, 522usize)
          cur_tmp = true
        } else {
          ge_add_cached_sc(ws, 982usize, 1022usize, idx, 522usize)
          cur_tmp = false
        }
      }
    } else if av < 0i64 {
      let idx: usize = 622usize + (((0i64 - av) >> 1i64) as usize) * 40usize
      if idx + 40usize <= ws.len() {
        if !cur_tmp {
          ge_sub_cached_sc(ws, 1022usize, 982usize, idx, 522usize)
          cur_tmp = true
        } else {
          ge_sub_cached_sc(ws, 982usize, 1022usize, idx, 522usize)
          cur_tmp = false
        }
      }
    }
    if bv > 0i64 {
      let idx: usize = ((bv >> 1i64) as usize) * 40usize
      if idx + 40usize <= bi_tbl.len() {
        if !cur_tmp {
          ge_add_cached_ext(ws, 1022usize, 982usize, bi_tbl, idx, 522usize)
          cur_tmp = true
        } else {
          ge_add_cached_ext(ws, 982usize, 1022usize, bi_tbl, idx, 522usize)
          cur_tmp = false
        }
      }
    } else if bv < 0i64 {
      let idx: usize = (((0i64 - bv) >> 1i64) as usize) * 40usize
      if idx + 40usize <= bi_tbl.len() {
        if !cur_tmp {
          ge_sub_cached_ext(ws, 1022usize, 982usize, bi_tbl, idx, 522usize)
          cur_tmp = true
        } else {
          ge_sub_cached_ext(ws, 982usize, 1022usize, bi_tbl, idx, 522usize)
          cur_tmp = false
        }
      }
    }
  }
  if cur_tmp {
    for i in 0usize..40usize { out[i] = ws[1022usize + i] }
  } else {
    for i in 0usize..40usize { out[i] = ws[982usize + i] }
  }
}

fn mod_l_sc(r_out: &mut [u8], x64: &mut [i64], lv: &mut [i64]) -> ()
  requires r_out.len() >= 32usize && x64.len() >= 64usize && lv.len() >= 32usize
{
  lv[0] = 0xedi64; lv[1] = 0xd3i64; lv[2] = 0xf5i64; lv[3] = 0x5ci64
  lv[4] = 0x1ai64; lv[5] = 0x63i64; lv[6] = 0x12i64; lv[7] = 0x58i64
  lv[8] = 0xd6i64; lv[9] = 0x9ci64; lv[10] = 0xf7i64; lv[11] = 0xa2i64
  lv[12] = 0xdei64; lv[13] = 0xf9i64; lv[14] = 0xdei64; lv[15] = 0x14i64
  for i in 16usize..31usize { lv[i] = 0i64 }
  lv[31] = 0x10i64

  for k in 0usize..32usize {
    let i: usize = 63usize - k
    let mut carry: i64 = 0i64
    for j in (i - 32usize)..(i - 12usize) {
      x64[j] = x64[j] + carry - 16i64 * x64[i] * lv[j - (i - 32usize)]
      carry = (x64[j] + 128i64) >> 8i64
      x64[j] = x64[j] - (carry << 8i64)
    }
    x64[i - 12usize] = x64[i - 12usize] + carry
    x64[i] = 0i64
  }
  let mut carry2: i64 = 0i64
  for j in 0usize..32usize {
    x64[j] = x64[j] + carry2 - (x64[31usize] >> 4i64) * lv[j]
    carry2 = x64[j] >> 8i64
    x64[j] = x64[j] & 255i64
  }
  for j in 0usize..32usize {
    x64[j] = x64[j] - carry2 * lv[j]
  }
  for i in 0usize..32usize {
    x64[i + 1usize] = x64[i + 1usize] + (x64[i] >> 8i64)
    r_out[i] = (x64[i] & 255i64) as u8
  }
}

fn sc_reduce64_sc(h64: &mut [u8], x64: &mut [i64], lv: &mut [i64], out32: &mut [u8]) -> ()
  requires h64.len() >= 64usize && x64.len() >= 64usize && lv.len() >= 32usize && out32.len() >= 32usize
{
  for i in 0usize..64usize { x64[i] = h64[i] as i64 }
  for i in 0usize..64usize { h64[i] = 0u8 }
  mod_l_sc(out32, x64, lv)
  for i in 0usize..32usize { h64[i] = out32[i] }
}

fn mod_l_ws(ws_u8: &mut [u8], ro: usize, ws_i64: &mut [i64], xo: usize, lo: usize) -> ()
  requires ro + 32usize <= ws_u8.len() && xo + 64usize <= ws_i64.len() && lo + 32usize <= ws_i64.len()
{
  region mr {
    let mut r_tmp = alloc<u8>(32usize) in mr
    let mut x_tmp = alloc<i64>(64usize) in mr
    let mut l_tmp = alloc<i64>(32usize) in mr
    for i in 0usize..64usize { x_tmp[i] = ws_i64[xo + i] }
    mod_l_sc(r_tmp, x_tmp, l_tmp)
    for i in 0usize..32usize { ws_u8[ro + i] = r_tmp[i] }
    for i in 0usize..64usize { ws_i64[xo + i] = x_tmp[i] }
  }
}

fn sc_reduce64_ws(ws_u8: &mut [u8], ho: usize, ws_i64: &mut [i64], xo: usize, lo: usize, oo: usize) -> ()
  requires ho + 64usize <= ws_u8.len() && xo + 64usize <= ws_i64.len() && lo + 32usize <= ws_i64.len() && oo + 32usize <= ws_u8.len()
{
  for i in 0usize..64usize { ws_i64[xo + i] = ws_u8[ho + i] as i64 }
  for i in 0usize..64usize { ws_u8[ho + i] = 0u8 }
  mod_l_ws(ws_u8, oo, ws_i64, xo, lo)
  for i in 0usize..32usize { ws_u8[ho + i] = ws_u8[oo + i] }
}

// Strict canonical S < L check (ZERO region allocs!)
fn sc_is_canonical(s32: &[u8]) -> bool {
  if s32.len() < 32usize { return false }
  if s32[31usize] < 0x10u8 { return true }
  if s32[31usize] > 0x10u8 { return false }
  for rev in 0usize..15usize {
    let i: usize = 30usize - rev
    if s32[i] != 0u8 { return false }
  }
  if s32[15usize] != 0x14u8 { return s32[15usize] < 0x14u8 }
  if s32[14usize] != 0xdeu8 { return s32[14usize] < 0xdeu8 }
  if s32[13usize] != 0xf9u8 { return s32[13usize] < 0xf9u8 }
  if s32[12usize] != 0xdeu8 { return s32[12usize] < 0xdeu8 }
  if s32[11usize] != 0xa2u8 { return s32[11usize] < 0xa2u8 }
  if s32[10usize] != 0xf7u8 { return s32[10usize] < 0xf7u8 }
  if s32[9usize] != 0x9cu8 { return s32[9usize] < 0x9cu8 }
  if s32[8usize] != 0xd6u8 { return s32[8usize] < 0xd6u8 }
  if s32[7usize] != 0x58u8 { return s32[7usize] < 0x58u8 }
  if s32[6usize] != 0x12u8 { return s32[6usize] < 0x12u8 }
  if s32[5usize] != 0x63u8 { return s32[5usize] < 0x63u8 }
  if s32[4usize] != 0x1au8 { return s32[4usize] < 0x1au8 }
  if s32[3usize] != 0x5cu8 { return s32[3usize] < 0x5cu8 }
  if s32[2usize] != 0xf5u8 { return s32[2usize] < 0xf5u8 }
  if s32[1usize] != 0xd3u8 { return s32[1usize] < 0xd3u8 }
  s32[0usize] < 0xedu8
}

// Per-worker Ed25519 scratch workspace (ZERO per-call region allocations!):
//   ws_i64: >= 1200 i64s (0..40=pt1, 40..80=pt2, 80..1180=sub_ws, 1180..1200 unused; x64/lv share sub_ws)
//   ws_u64: >= 88 u64s (SHA-512 state+w)
//   ws_u8:  >= 448 u8s (0..128=sha_blk, 128..192=d, 192..256=r64, 256..320=h64, 320..352=tmp32, 352..384=sig_r, 384..416=sig_s, 416..448=check_r)

fn sha512_chunks_ws(
  p1: &[u8], l1: usize,
  p2: &[u8], l2: usize,
  p3: &[u8], l3: usize,
  k: &[u64],
  ws_u8: &mut [u8],
  out_off: usize,
  sc_u64: &mut [u64],
  blk_off: usize
) -> ()
  requires k.len() >= 80usize && sc_u64.len() >= 88usize && blk_off + 128usize <= ws_u8.len() && out_off + 64usize <= ws_u8.len() && l3 <= p3.len()
{
  sc_u64[0] = 0x6a09e667f3bcc908u64; sc_u64[1] = 0xbb67ae8584caa73bu64
  sc_u64[2] = 0x3c6ef372fe94f82bu64; sc_u64[3] = 0xa54ff53a5f1d36f1u64
  sc_u64[4] = 0x510e527fade682d1u64; sc_u64[5] = 0x9b05688c2b3e6c1fu64
  sc_u64[6] = 0x1f83d9abfb41bd6bu64; sc_u64[7] = 0x5be0cd19137e2179u64
  let mut bpos: usize = 0usize
  let mut off: usize = 0usize
  while off < l1 {
    let take: usize = if l1 - off < 128usize - bpos { l1 - off } else { 128usize - bpos }
    for i in 0usize..take { ws_u8[blk_off + bpos + i] = p1[off + i] }
    bpos = bpos + take; off = off + take
    if bpos == 128usize {
      if blk_off + 128usize <= ws_u8.len() { sha512_compress_sc(sc_u64, ws_u8, blk_off, k) }
      bpos = 0usize
    }
  }
  off = 0usize
  while off < l2 {
    let take: usize = if l2 - off < 128usize - bpos { l2 - off } else { 128usize - bpos }
    for i in 0usize..take { ws_u8[blk_off + bpos + i] = p2[off + i] }
    bpos = bpos + take; off = off + take
    if bpos == 128usize {
      if blk_off + 128usize <= ws_u8.len() { sha512_compress_sc(sc_u64, ws_u8, blk_off, k) }
      bpos = 0usize
    }
  }
  off = 0usize
  if bpos == 0usize {
    while off + 128usize <= l3 && off + 128usize <= p3.len() {
      if off + 128usize <= p3.len() { sha512_compress_sc(sc_u64, p3, off, k) }
      off = off + 128usize
    }
  }
  while off < l3 {
    let take: usize = if l3 - off < 128usize - bpos { l3 - off } else { 128usize - bpos }
    for i in 0usize..take { ws_u8[blk_off + bpos + i] = p3[off + i] }
    bpos = bpos + take; off = off + take
    if bpos == 128usize {
      if blk_off + 128usize <= ws_u8.len() { sha512_compress_sc(sc_u64, ws_u8, blk_off, k) }
      bpos = 0usize
    }
  }
  ws_u8[blk_off + bpos] = 0x80u8
  bpos = bpos + 1usize
  if bpos > 112usize {
    for i in bpos..128usize { ws_u8[blk_off + i] = 0u8 }
    if blk_off + 128usize <= ws_u8.len() { sha512_compress_sc(sc_u64, ws_u8, blk_off, k) }
    bpos = 0usize
  }
  for i in bpos..120usize { ws_u8[blk_off + i] = 0u8 }
  let total_bytes: u64 = (l1 as u64) + (l2 as u64) + (l3 as u64)
  write_u64_be(ws_u8, blk_off + 120usize, total_bytes * 8u64)
  if blk_off + 128usize <= ws_u8.len() { sha512_compress_sc(sc_u64, ws_u8, blk_off, k) }
  for i in 0usize..8usize {
    write_u64_be(ws_u8, out_off + i * 8usize, sc_u64[i])
  }
}

fn sha512_chunks_ws_p1(
  p1_off: usize, l1: usize,
  p2: &[u8], l2: usize,
  p3: &[u8], l3: usize,
  k: &[u64],
  ws_u8: &mut [u8],
  out_off: usize,
  sc_u64: &mut [u64],
  blk_off: usize
) -> ()
  requires k.len() >= 80usize && sc_u64.len() >= 88usize && p1_off + l1 <= ws_u8.len() && blk_off + 128usize <= ws_u8.len() && out_off + 64usize <= ws_u8.len() && l3 <= p3.len()
{
  sc_u64[0] = 0x6a09e667f3bcc908u64; sc_u64[1] = 0xbb67ae8584caa73bu64
  sc_u64[2] = 0x3c6ef372fe94f82bu64; sc_u64[3] = 0xa54ff53a5f1d36f1u64
  sc_u64[4] = 0x510e527fade682d1u64; sc_u64[5] = 0x9b05688c2b3e6c1fu64
  sc_u64[6] = 0x1f83d9abfb41bd6bu64; sc_u64[7] = 0x5be0cd19137e2179u64
  let mut bpos: usize = 0usize
  let mut off: usize = 0usize
  while off < l1 {
    let take: usize = if l1 - off < 128usize - bpos { l1 - off } else { 128usize - bpos }
    for i in 0usize..take { ws_u8[blk_off + bpos + i] = ws_u8[p1_off + off + i] }
    bpos = bpos + take; off = off + take
    if bpos == 128usize {
      if blk_off + 128usize <= ws_u8.len() { sha512_compress_sc(sc_u64, ws_u8, blk_off, k) }
      bpos = 0usize
    }
  }
  off = 0usize
  while off < l2 {
    let take: usize = if l2 - off < 128usize - bpos { l2 - off } else { 128usize - bpos }
    for i in 0usize..take { ws_u8[blk_off + bpos + i] = p2[off + i] }
    bpos = bpos + take; off = off + take
    if bpos == 128usize {
      if blk_off + 128usize <= ws_u8.len() { sha512_compress_sc(sc_u64, ws_u8, blk_off, k) }
      bpos = 0usize
    }
  }
  off = 0usize
  if bpos == 0usize {
    while off + 128usize <= l3 && off + 128usize <= p3.len() {
      if off + 128usize <= p3.len() { sha512_compress_sc(sc_u64, p3, off, k) }
      off = off + 128usize
    }
  }
  while off < l3 {
    let take: usize = if l3 - off < 128usize - bpos { l3 - off } else { 128usize - bpos }
    for i in 0usize..take { ws_u8[blk_off + bpos + i] = p3[off + i] }
    bpos = bpos + take; off = off + take
    if bpos == 128usize {
      if blk_off + 128usize <= ws_u8.len() { sha512_compress_sc(sc_u64, ws_u8, blk_off, k) }
      bpos = 0usize
    }
  }
  ws_u8[blk_off + bpos] = 0x80u8
  bpos = bpos + 1usize
  if bpos > 112usize {
    for i in bpos..128usize { ws_u8[blk_off + i] = 0u8 }
    if blk_off + 128usize <= ws_u8.len() { sha512_compress_sc(sc_u64, ws_u8, blk_off, k) }
    bpos = 0usize
  }
  for i in bpos..120usize { ws_u8[blk_off + i] = 0u8 }
  let total_bytes: u64 = (l1 as u64) + (l2 as u64) + (l3 as u64)
  write_u64_be(ws_u8, blk_off + 120usize, total_bytes * 8u64)
  if blk_off + 128usize <= ws_u8.len() { sha512_compress_sc(sc_u64, ws_u8, blk_off, k) }
  for i in 0usize..8usize {
    write_u64_be(ws_u8, out_off + i * 8usize, sc_u64[i])
  }
}

fn ge_scalarmult_base_at(ws: &mut [i64], oo: usize, a_buf: &[u8], ao: usize, base_tbl: &[i64], so: usize) -> ()
  requires oo + 40usize <= ws.len() && ao + 32usize <= a_buf.len() && base_tbl.len() >= 256usize * 30usize && so + 300usize <= ws.len()
{
  if so + 284usize > ws.len() || (so + 64usize) + 40usize > ws.len() || (so + 104usize) + 40usize > ws.len() || (so + 144usize) + 100usize > ws.len() || (so + 144usize) + 90usize > ws.len() || (so + 244usize) + 10usize > ws.len() || (so + 254usize) + 10usize > ws.len() || (so + 264usize) + 10usize > ws.len() || (so + 274usize) + 10usize > ws.len() { return }
  for i in 0usize..32usize {
    ws[so + 2usize * i] = (a_buf[ao + i] & 15u8) as i64
    ws[so + 2usize * i + 1usize] = ((a_buf[ao + i] >> 4u8) & 15u8) as i64
  }
  let mut carry: i64 = 0i64
  for i in 0usize..63usize {
    ws[so + i] = ws[so + i] + carry
    carry = (ws[so + i] + 8i64) >> 4i64
    ws[so + i] = ws[so + i] - (carry << 4i64)
  }
  ws[so + 63usize] = ws[so + 63usize] + carry
  for i in 0usize..40usize { ws[so + 64usize + i] = 0i64 }
  ws[so + 74usize] = 1i64
  ws[so + 84usize] = 1i64
  for k in 0usize..32usize {
    let b: i64 = ws[so + 2usize * k + 1usize]
    let bneg: i64 = (b >> 63i64) & 1i64
    let babs: i64 = b - ((0i64 - bneg) & (b + b))
    fe_one_at(ws, so + 244usize)
    fe_one_at(ws, so + 254usize)
    fe_zero_at(ws, so + 264usize)
    for j in 0usize..8usize {
      let eq: i64 = ct_eq_i64(babs, (j + 1usize) as i64)
      let bo: usize = (k * 8usize + j) * 30usize
      if bo + 10usize <= base_tbl.len() && (bo + 10usize) + 10usize <= base_tbl.len() && (bo + 20usize) + 10usize <= base_tbl.len() {
        fe_cmov_at(ws, so + 244usize, base_tbl, bo, eq)
        fe_cmov_at(ws, so + 254usize, base_tbl, bo + 10usize, eq)
        fe_cmov_at(ws, so + 264usize, base_tbl, bo + 20usize, eq)
      }
    }
    fe_cswap_sc(ws, so + 244usize, so + 254usize, bneg)
    fe_neg_sc(ws, so + 274usize, so + 264usize)
    fe_cmov_sc(ws, so + 264usize, so + 274usize, bneg)
    if (k & 1usize) == 0usize {
      ge_madd_sc(ws, so + 104usize, so + 64usize, so + 244usize, so + 254usize, so + 264usize, so + 144usize)
    } else {
      ge_madd_sc(ws, so + 64usize, so + 104usize, so + 244usize, so + 254usize, so + 264usize, so + 144usize)
    }
  }
  ge_dbl_sc(ws, so + 104usize, so + 64usize, so + 144usize)
  ge_dbl_sc(ws, so + 64usize, so + 104usize, so + 144usize)
  ge_dbl_sc(ws, so + 104usize, so + 64usize, so + 144usize)
  ge_dbl_sc(ws, so + 64usize, so + 104usize, so + 144usize)
  for k in 0usize..32usize {
    let b: i64 = ws[so + 2usize * k]
    let bneg: i64 = (b >> 63i64) & 1i64
    let babs: i64 = b - ((0i64 - bneg) & (b + b))
    fe_one_at(ws, so + 244usize)
    fe_one_at(ws, so + 254usize)
    fe_zero_at(ws, so + 264usize)
    for j in 0usize..8usize {
      let eq: i64 = ct_eq_i64(babs, (j + 1usize) as i64)
      let bo: usize = (k * 8usize + j) * 30usize
      if bo + 10usize <= base_tbl.len() && (bo + 10usize) + 10usize <= base_tbl.len() && (bo + 20usize) + 10usize <= base_tbl.len() {
        fe_cmov_at(ws, so + 244usize, base_tbl, bo, eq)
        fe_cmov_at(ws, so + 254usize, base_tbl, bo + 10usize, eq)
        fe_cmov_at(ws, so + 264usize, base_tbl, bo + 20usize, eq)
      }
    }
    fe_cswap_sc(ws, so + 244usize, so + 254usize, bneg)
    fe_neg_sc(ws, so + 274usize, so + 264usize)
    fe_cmov_sc(ws, so + 264usize, so + 274usize, bneg)
    if (k & 1usize) == 0usize {
      ge_madd_sc(ws, so + 104usize, so + 64usize, so + 244usize, so + 254usize, so + 264usize, so + 144usize)
    } else {
      ge_madd_sc(ws, so + 64usize, so + 104usize, so + 244usize, so + 254usize, so + 264usize, so + 144usize)
    }
  }
  for i in 0usize..40usize { ws[oo + i] = ws[so + 64usize + i] }
}

fn ge_pack_at(out: &mut [u8], oo: usize, ws_i64: &mut [i64], po: usize, so: usize, buf32: &mut [u8]) -> ()
  requires oo + 32usize <= out.len() && po + 40usize <= ws_i64.len() && so + 150usize <= ws_i64.len() && buf32.len() >= 32usize
{
  if (so + 140usize) + 10usize > ws_i64.len() || po + 10usize > ws_i64.len() || (po + 20usize) + 10usize > ws_i64.len() || so + 10usize > ws_i64.len() || (so + 30usize) + 120usize > ws_i64.len() || (so + 10usize) + 10usize > ws_i64.len() || (so + 20usize) + 10usize > ws_i64.len() || (po + 10usize) + 10usize > ws_i64.len() { return }
  fe_copy_sc(ws_i64, so + 140usize, po + 20usize)
  fe_inv_self(ws_i64, so, so + 140usize, so + 30usize)
  fe_mul_sc(ws_i64, so + 10usize, so, po)
  fe_mul_sc(ws_i64, so + 20usize, so, po + 10usize)
  fe_pack_at(buf32, ws_i64, so + 20usize)
  buf32[31usize] = buf32[31usize] ^ (fe_is_neg_at(ws_i64, so + 10usize, buf32) << 7u8)
  for i in 0usize..32usize { out[oo + i] = buf32[i] }
}

fn ge_pack_buf_at(out_buf: &mut [u8], oo: usize, ws_i64: &mut [i64], po: usize, so: usize, bo: usize) -> ()
  requires oo + 32usize <= out_buf.len() && po + 40usize <= ws_i64.len() && so + 150usize <= ws_i64.len() && bo + 32usize <= out_buf.len()
{
  if (so + 140usize) + 10usize > ws_i64.len() || po + 10usize > ws_i64.len() || (po + 20usize) + 10usize > ws_i64.len() || so + 10usize > ws_i64.len() || (so + 30usize) + 120usize > ws_i64.len() || (so + 10usize) + 10usize > ws_i64.len() || (so + 20usize) + 10usize > ws_i64.len() || (po + 10usize) + 10usize > ws_i64.len() { return }
  fe_copy_sc(ws_i64, so + 140usize, po + 20usize)
  fe_inv_self(ws_i64, so, so + 140usize, so + 30usize)
  fe_mul_sc(ws_i64, so + 10usize, so, po)
  fe_mul_sc(ws_i64, so + 20usize, so, po + 10usize)
  region pr {
    let mut t32 = alloc<u8>(32usize) in pr
    let mut y32 = alloc<u8>(32usize) in pr
    fe_pack_at(y32, ws_i64, so + 20usize)
    let neg: u8 = fe_is_neg_at(ws_i64, so + 10usize, t32)
    for i in 0usize..32usize { out_buf[oo + i] = y32[i] }
    out_buf[oo + 31usize] = out_buf[oo + 31usize] ^ (neg << 7u8)
  }
}

fn ge_unpack_neg_at(ws_i64: &mut [i64], oo: usize, s32: &[u8], so: usize, buf32: &mut [u8]) -> bool
  requires oo + 40usize <= ws_i64.len() && s32.len() >= 32usize && so + 240usize <= ws_i64.len() && buf32.len() >= 32usize
{
  if !ed_y_is_canonical(s32) { return false }
  if so + 10usize > ws_i64.len() || (so + 10usize) + 10usize > ws_i64.len() || (so + 20usize) + 10usize > ws_i64.len() || (so + 30usize) + 10usize > ws_i64.len() || (so + 40usize) + 10usize > ws_i64.len() || (so + 50usize) + 10usize > ws_i64.len() || (so + 60usize) + 10usize > ws_i64.len() || (so + 70usize) + 10usize > ws_i64.len() || (so + 80usize) + 10usize > ws_i64.len() || (so + 90usize) + 10usize > ws_i64.len() || (so + 100usize) + 10usize > ws_i64.len() || (so + 110usize) + 10usize > ws_i64.len() || (so + 120usize) + 120usize > ws_i64.len() { return false }
  let d_sm1: [i64; 20] = [
    56195235i64, 13857412i64, 51736253i64, 6949390i64, 114729i64,
    24766616i64, 60832955i64, 30306712i64, 48412415i64, 21499315i64,
    34513072i64, 25610706i64, 9377949i64, 3500415i64, 12389472i64,
    33281959i64, 41962654i64, 31548777i64, 326685i64, 11406482i64
  ]
  for i in 0usize..20usize { ws_i64[so + 100usize + i] = d_sm1[i] }
  fe_unpack_at(ws_i64, so + 10usize, s32)
  fe_one_at(ws_i64, so + 20usize)
  fe_sq_sc(ws_i64, so + 40usize, so + 10usize)
  fe_mul_sc(ws_i64, so + 50usize, so + 40usize, so + 100usize)
  fe_sub_sc(ws_i64, so + 90usize, so + 40usize, so + 20usize)
  fe_copy_sc(ws_i64, so + 40usize, so + 90usize)
  fe_add_sc(ws_i64, so + 90usize, so + 50usize, so + 20usize)
  fe_copy_sc(ws_i64, so + 50usize, so + 90usize)
  fe_sq_sc(ws_i64, so + 90usize, so + 50usize)
  fe_mul_sc(ws_i64, so + 60usize, so + 90usize, so + 50usize)
  fe_sq_sc(ws_i64, so, so + 60usize)
  fe_mul_sc(ws_i64, so + 90usize, so, so + 50usize)
  fe_mul_sc(ws_i64, so, so + 90usize, so + 40usize)
  fe_pow22523_self(ws_i64, so + 90usize, so, so + 120usize)
  fe_mul_sc(ws_i64, so, so + 90usize, so + 40usize)
  fe_mul_sc(ws_i64, so + 90usize, so, so + 60usize)
  fe_copy_sc(ws_i64, so, so + 90usize)
  fe_sq_sc(ws_i64, so + 90usize, so)
  fe_mul_sc(ws_i64, so + 70usize, so + 90usize, so + 50usize)
  fe_sub_sc(ws_i64, so + 80usize, so + 70usize, so + 40usize)
  if !fe_is_zero_at(ws_i64, so + 80usize, buf32) {
    fe_add_sc(ws_i64, so + 80usize, so + 70usize, so + 40usize)
    if !fe_is_zero_at(ws_i64, so + 80usize, buf32) {
      return false
    }
    fe_mul_sc(ws_i64, so + 90usize, so, so + 110usize)
    fe_copy_sc(ws_i64, so, so + 90usize)
  }
  let sign_bit: u8 = s32[31usize] >> 7u8
  if fe_is_zero_at(ws_i64, so, buf32) && sign_bit == 1u8 {
    return false
  }
  if fe_is_neg_at(ws_i64, so, buf32) == sign_bit {
    fe_neg_sc(ws_i64, so + 90usize, so)
    fe_copy_sc(ws_i64, so, so + 90usize)
  }
  fe_mul_sc(ws_i64, so + 30usize, so, so + 10usize)
  for i in 0usize..40usize { ws_i64[oo + i] = ws_i64[so + i] }
  true
}

fn ed25519_public_key_sc(
  pk32: &mut [u8],
  sk32: &[u8],
  sha_k: &[u64],
  base_tbl: &[i64],
  ws_i64: &mut [i64],
  ws_u64: &mut [u64],
  ws_u8: &mut [u8]
) -> ()
  requires pk32.len() >= 32usize && sk32.len() >= 32usize && sha_k.len() >= 80usize && base_tbl.len() >= 256usize * 30usize && ws_i64.len() >= 1200usize && ws_u64.len() >= 88usize && ws_u8.len() >= 448usize
{
  sha512_chunks_ws(sk32, 0usize, sk32, 0usize, sk32, 32usize, sha_k, ws_u8, 128usize, ws_u64, 0usize)
  ws_u8[128usize] = ws_u8[128usize] & 248u8
  ws_u8[159usize] = (ws_u8[159usize] & 127u8) | 64u8
  ge_scalarmult_base_at(ws_i64, 0usize, ws_u8, 128usize, base_tbl, 80usize)
  ge_pack_buf_at(ws_u8, 320usize, ws_i64, 0usize, 80usize, 320usize)
  for i in 0usize..32usize { pk32[i] = ws_u8[320usize + i] }
}

fn ed25519_sign_sc(
  sig64: &mut [u8],
  sk32: &[u8],
  pk32: &[u8],
  msg: &[u8],
  msg_len: usize,
  sha_k: &[u64],
  base_tbl: &[i64],
  ws_i64: &mut [i64],
  ws_u64: &mut [u64],
  ws_u8: &mut [u8]
) -> ()
  requires sig64.len() >= 64usize && sk32.len() >= 32usize && pk32.len() >= 32usize && msg_len <= msg.len() && sha_k.len() >= 80usize && base_tbl.len() >= 256usize * 30usize && ws_i64.len() >= 1200usize && ws_u64.len() >= 88usize && ws_u8.len() >= 448usize
{
  sha512_chunks_ws(sk32, 0usize, sk32, 0usize, sk32, 32usize, sha_k, ws_u8, 128usize, ws_u64, 0usize)
  ws_u8[128usize] = ws_u8[128usize] & 248u8
  ws_u8[159usize] = (ws_u8[159usize] & 127u8) | 64u8

  sha512_chunks_ws_p1(160usize, 32usize, msg, 0usize, msg, msg_len, sha_k, ws_u8, 192usize, ws_u64, 0usize)
  sc_reduce64_ws(ws_u8, 192usize, ws_i64, 80usize, 144usize, 320usize)

  ge_scalarmult_base_at(ws_i64, 0usize, ws_u8, 192usize, base_tbl, 80usize)
  ge_pack_buf_at(ws_u8, 320usize, ws_i64, 0usize, 80usize, 320usize)
  for i in 0usize..32usize { sig64[i] = ws_u8[320usize + i] }

  sha512_chunks_ws(sig64, 32usize, pk32, 32usize, msg, msg_len, sha_k, ws_u8, 256usize, ws_u64, 0usize)
  sc_reduce64_ws(ws_u8, 256usize, ws_i64, 80usize, 144usize, 320usize)

  for i in 0usize..64usize { ws_i64[80usize + i] = 0i64 }
  for i in 0usize..32usize { ws_i64[80usize + i] = ws_u8[192usize + i] as i64 }
  for i in 0usize..32usize {
    let hi: i64 = ws_u8[256usize + i] as i64
    for j in 0usize..32usize {
      ws_i64[80usize + i + j] = ws_i64[80usize + i + j] + hi * (ws_u8[128usize + j] as i64)
    }
  }
  mod_l_ws(ws_u8, 320usize, ws_i64, 80usize, 144usize)
  for i in 0usize..32usize { sig64[32usize + i] = ws_u8[320usize + i] }
}

fn ed25519_pk_is_small_order(pk32: &[u8]) -> bool
  requires pk32.len() >= 32usize
{
  // Reject all 8 Ed25519 small-order torsion points (order 1, 2, 4, 8).
  // Compare y-coordinate (bytes 0..30 and byte 31 & 0x7f) in constant time.
  let b31: u8 = pk32[31usize] & 127u8

  // 1) Order 1: (0, 1) -> y = 1 (01 00 ... 00)
  let mut d1: u8 = pk32[0usize] ^ 1u8
  for i in 1usize..31usize { d1 = d1 | pk32[i] }
  d1 = d1 | b31

  // 2) Order 2: (0, -1) -> y = p - 1 (ec ff ... ff 7f)
  let mut d2: u8 = pk32[0usize] ^ 0xecu8
  for i in 1usize..31usize { d2 = d2 | (pk32[i] ^ 0xffu8) }
  d2 = d2 | (b31 ^ 0x7fu8)

  // 3) Order 4 (2 points): (+/-x4, 0) -> y = 0 (00 00 ... 00)
  let mut d4: u8 = 0u8
  for i in 0usize..31usize { d4 = d4 | pk32[i] }
  d4 = d4 | b31

  // 4) Order 8 (2 points): y = c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a
  let o8a: [u8; 32] = [
    0xc7u8, 0x17u8, 0x6au8, 0x70u8, 0x3du8, 0x4du8, 0xd8u8, 0x4fu8,
    0xbau8, 0x3cu8, 0x0bu8, 0x76u8, 0x0du8, 0x10u8, 0x67u8, 0x0fu8,
    0x2au8, 0x20u8, 0x53u8, 0xfau8, 0x2cu8, 0x39u8, 0xccu8, 0xc6u8,
    0x4eu8, 0xc7u8, 0xfdu8, 0x77u8, 0x92u8, 0xacu8, 0x03u8, 0x7au8
  ]
  let mut d8a: u8 = 0u8
  for i in 0usize..31usize { d8a = d8a | (pk32[i] ^ o8a[i]) }
  d8a = d8a | (b31 ^ o8a[31usize])

  // 5) Order 8 (2 points): y = 26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05
  let o8b: [u8; 32] = [
    0x26u8, 0xe8u8, 0x95u8, 0x8fu8, 0xc2u8, 0xb2u8, 0x27u8, 0xb0u8,
    0x45u8, 0xc3u8, 0xf4u8, 0x89u8, 0xf2u8, 0xefu8, 0x98u8, 0xf0u8,
    0xd5u8, 0xdfu8, 0xacu8, 0x05u8, 0xd3u8, 0xc6u8, 0x33u8, 0x39u8,
    0xb1u8, 0x38u8, 0x02u8, 0x88u8, 0x6du8, 0x53u8, 0xfcu8, 0x05u8
  ]
  let mut d8b: u8 = 0u8
  for i in 0usize..31usize { d8b = d8b | (pk32[i] ^ o8b[i]) }
  d8b = d8b | (b31 ^ o8b[31usize])

  d1 == 0u8 || d2 == 0u8 || d4 == 0u8 || d8a == 0u8 || d8b == 0u8
}

fn ed25519_verify_sc(
  pk32: &[u8],
  msg: &[u8],
  msg_len: usize,
  sig64: &[u8],
  sha_k: &[u64],
  bi_tbl: &[i64],
  ws_i64: &mut [i64],
  ws_u64: &mut [u64],
  ws_u8: &mut [u8]
) -> bool
  requires pk32.len() >= 32usize && msg_len <= msg.len() && sig64.len() >= 64usize && sha_k.len() >= 80usize && bi_tbl.len() >= 8usize * 40usize && ws_i64.len() >= 1200usize && ws_u64.len() >= 88usize && ws_u8.len() >= 448usize
{
  for i in 0usize..32usize {
    ws_u8[352usize + i] = sig64[i]
    ws_u8[384usize + i] = sig64[32usize + i]
  }
  if !sc_is_canonical(&ws_u8[384usize..416usize]) { return false }
  if ed25519_pk_is_small_order(pk32) { return false }
  region ur {
    let mut t32 = alloc<u8>(32usize) in ur
    if !ge_unpack_neg_at(ws_i64, 0usize, pk32, 80usize, t32) {
      return false
    }
  }
  sha512_chunks_ws_p1(352usize, 32usize, pk32, 32usize, msg, msg_len, sha_k, ws_u8, 256usize, ws_u64, 0usize)
  sc_reduce64_ws(ws_u8, 256usize, ws_i64, 80usize, 144usize, 320usize)

  region vr {
    let mut a32 = alloc<u8>(32usize) in vr
    let mut b32 = alloc<u8>(32usize) in vr
    let mut a_pt = alloc<i64>(40usize) in vr
    let mut r_pt = alloc<i64>(40usize) in vr
    for i in 0usize..32usize { a32[i] = ws_u8[256usize + i]; b32[i] = ws_u8[384usize + i] }
    for i in 0usize..40usize { a_pt[i] = ws_i64[i] }
    let mut dws = alloc<i64>(1100usize) in vr
    ge_double_scalarmult_vartime_sc(r_pt, a32, a_pt, b32, bi_tbl, dws)
    for i in 0usize..40usize { ws_i64[40usize + i] = r_pt[i] }
  }
  ge_pack_buf_at(ws_u8, 416usize, ws_i64, 40usize, 80usize, 320usize)
  ct_eq(&ws_u8[416usize..448usize], &ws_u8[352usize..384usize], 32usize)
}

fn ed25519_public_key_ctx(pk32: &mut [u8], sk32: &[u8], sha_k: &[u64], base_tbl: &[i64]) -> ()
  requires pk32.len() >= 32usize && sk32.len() >= 32usize && sha_k.len() >= 80usize && base_tbl.len() >= 256usize * 30usize
{
  region kr {
    let mut ws_i64 = alloc<i64>(1200usize) in kr
    let mut ws_u64 = alloc<u64>(88usize) in kr
    let mut ws_u8 = alloc<u8>(448usize) in kr
    ed25519_public_key_sc(pk32, sk32, sha_k, base_tbl, ws_i64, ws_u64, ws_u8)
  }
}

fn ed25519_sign_ctx(sig64: &mut [u8], sk32: &[u8], pk32: &[u8], msg: &[u8], msg_len: usize, sha_k: &[u64], base_tbl: &[i64]) -> ()
  requires sig64.len() >= 64usize && sk32.len() >= 32usize && pk32.len() >= 32usize && msg_len <= msg.len() && sha_k.len() >= 80usize && base_tbl.len() >= 256usize * 30usize
{
  region sr {
    let mut ws_i64 = alloc<i64>(1200usize) in sr
    let mut ws_u64 = alloc<u64>(88usize) in sr
    let mut ws_u8 = alloc<u8>(448usize) in sr
    ed25519_sign_sc(sig64, sk32, pk32, msg, msg_len, sha_k, base_tbl, ws_i64, ws_u64, ws_u8)
  }
}

fn ed25519_verify_ctx(pk32: &[u8], msg: &[u8], msg_len: usize, sig64: &[u8], sha_k: &[u64], bi_tbl: &[i64]) -> bool
  requires pk32.len() >= 32usize && msg_len <= msg.len() && sig64.len() >= 64usize && sha_k.len() >= 80usize && bi_tbl.len() >= 8usize * 40usize
{
  region vr {
    let mut ws_i64 = alloc<i64>(1200usize) in vr
    let mut ws_u64 = alloc<u64>(88usize) in vr
    let mut ws_u8 = alloc<u8>(448usize) in vr
    return ed25519_verify_sc(pk32, msg, msg_len, sig64, sha_k, bi_tbl, ws_i64, ws_u64, ws_u8)
  }
}

// ============================================================================
// 6. RFC 8439 ChaCha20-Poly1305 AEAD (Zero Per-Call Allocation)
//    Scalar-unrolled ChaCha20 + zero-copy streaming 5x26-bit Poly1305 +
//    constant-time tag compare + zero plaintext leak on bad tag.
// ============================================================================

fn rotl32(x: u32, n: u32) -> u32 {
  (x << n) | (x >> (32u32 - n))
}

fn chacha20_block(key32: &[u8], counter: u32, nonce12: &[u8], out64: &mut [u8]) -> () {
  let j0: u32 = 0x61707865u32
  let j1: u32 = 0x3320646eu32
  let j2: u32 = 0x79622d32u32
  let j3: u32 = 0x6b206574u32
  let j4: u32 = read_u32_le(key32, 0usize)
  let j5: u32 = read_u32_le(key32, 4usize)
  let j6: u32 = read_u32_le(key32, 8usize)
  let j7: u32 = read_u32_le(key32, 12usize)
  let j8: u32 = read_u32_le(key32, 16usize)
  let j9: u32 = read_u32_le(key32, 20usize)
  let j10: u32 = read_u32_le(key32, 24usize)
  let j11: u32 = read_u32_le(key32, 28usize)
  let j12: u32 = counter
  let j13: u32 = read_u32_le(nonce12, 0usize)
  let j14: u32 = read_u32_le(nonce12, 4usize)
  let j15: u32 = read_u32_le(nonce12, 8usize)

  let mut x0: u32 = j0; let mut x1: u32 = j1; let mut x2: u32 = j2; let mut x3: u32 = j3
  let mut x4: u32 = j4; let mut x5: u32 = j5; let mut x6: u32 = j6; let mut x7: u32 = j7
  let mut x8: u32 = j8; let mut x9: u32 = j9; let mut x10: u32 = j10; let mut x11: u32 = j11
  let mut x12: u32 = j12; let mut x13: u32 = j13; let mut x14: u32 = j14; let mut x15: u32 = j15

  for _r in 0usize..10usize {
    x0 = wrapping_add(x0, x4); x12 = rotl32(x12 ^ x0, 16u32); x8 = wrapping_add(x8, x12); x4 = rotl32(x4 ^ x8, 12u32)
    x0 = wrapping_add(x0, x4); x12 = rotl32(x12 ^ x0, 8u32);  x8 = wrapping_add(x8, x12); x4 = rotl32(x4 ^ x8, 7u32)
    x1 = wrapping_add(x1, x5); x13 = rotl32(x13 ^ x1, 16u32); x9 = wrapping_add(x9, x13); x5 = rotl32(x5 ^ x9, 12u32)
    x1 = wrapping_add(x1, x5); x13 = rotl32(x13 ^ x1, 8u32);  x9 = wrapping_add(x9, x13); x5 = rotl32(x5 ^ x9, 7u32)
    x2 = wrapping_add(x2, x6); x14 = rotl32(x14 ^ x2, 16u32); x10 = wrapping_add(x10, x14); x6 = rotl32(x6 ^ x10, 12u32)
    x2 = wrapping_add(x2, x6); x14 = rotl32(x14 ^ x2, 8u32);  x10 = wrapping_add(x10, x14); x6 = rotl32(x6 ^ x10, 7u32)
    x3 = wrapping_add(x3, x7); x15 = rotl32(x15 ^ x3, 16u32); x11 = wrapping_add(x11, x15); x7 = rotl32(x7 ^ x11, 12u32)
    x3 = wrapping_add(x3, x7); x15 = rotl32(x15 ^ x3, 8u32);  x11 = wrapping_add(x11, x15); x7 = rotl32(x7 ^ x11, 7u32)

    x0 = wrapping_add(x0, x5); x15 = rotl32(x15 ^ x0, 16u32); x10 = wrapping_add(x10, x15); x5 = rotl32(x5 ^ x10, 12u32)
    x0 = wrapping_add(x0, x5); x15 = rotl32(x15 ^ x0, 8u32);  x10 = wrapping_add(x10, x15); x5 = rotl32(x5 ^ x10, 7u32)
    x1 = wrapping_add(x1, x6); x12 = rotl32(x12 ^ x1, 16u32); x11 = wrapping_add(x11, x12); x6 = rotl32(x6 ^ x11, 12u32)
    x1 = wrapping_add(x1, x6); x12 = rotl32(x12 ^ x1, 8u32);  x11 = wrapping_add(x11, x12); x6 = rotl32(x6 ^ x11, 7u32)
    x2 = wrapping_add(x2, x7); x13 = rotl32(x13 ^ x2, 16u32); x8 = wrapping_add(x8, x13); x7 = rotl32(x7 ^ x8, 12u32)
    x2 = wrapping_add(x2, x7); x13 = rotl32(x13 ^ x2, 8u32);  x8 = wrapping_add(x8, x13); x7 = rotl32(x7 ^ x8, 7u32)
    x3 = wrapping_add(x3, x4); x14 = rotl32(x14 ^ x3, 16u32); x9 = wrapping_add(x9, x14); x4 = rotl32(x4 ^ x9, 12u32)
    x3 = wrapping_add(x3, x4); x14 = rotl32(x14 ^ x3, 8u32);  x9 = wrapping_add(x9, x14); x4 = rotl32(x4 ^ x9, 7u32)
  }

  write_u32_le(out64, 0usize, wrapping_add(x0, j0));   write_u32_le(out64, 4usize, wrapping_add(x1, j1))
  write_u32_le(out64, 8usize, wrapping_add(x2, j2));   write_u32_le(out64, 12usize, wrapping_add(x3, j3))
  write_u32_le(out64, 16usize, wrapping_add(x4, j4));  write_u32_le(out64, 20usize, wrapping_add(x5, j5))
  write_u32_le(out64, 24usize, wrapping_add(x6, j6));  write_u32_le(out64, 28usize, wrapping_add(x7, j7))
  write_u32_le(out64, 32usize, wrapping_add(x8, j8));  write_u32_le(out64, 36usize, wrapping_add(x9, j9))
  write_u32_le(out64, 40usize, wrapping_add(x10, j10)); write_u32_le(out64, 44usize, wrapping_add(x11, j11))
  write_u32_le(out64, 48usize, x12 + j12); write_u32_le(out64, 52usize, x13 + j13)
  write_u32_le(out64, 56usize, wrapping_add(x14, j14)); write_u32_le(out64, 60usize, wrapping_add(x15, j15))
}

fn chacha20_xor_word4(out: &mut [u8], inp: &[u8], off: usize, ks: u32) -> ()
  requires out.len() >= 64usize && inp.len() >= 64usize && off + 4usize <= 64usize
{
  let mut v: u32 = 0u32
  for i in 0usize..4usize {
    v = v | ((inp[off + i] as u32) << ((i * 8usize) as u32))
  }
  v = v ^ ks
  for i in 0usize..4usize {
    out[off + i] = ((v >> ((i * 8usize) as u32)) & 255u32) as u8
  }
}

fn chacha20_xor_sc(key32: &[u8], counter0: u32, nonce12: &[u8], input: &[u8], len: usize, out: &mut [u8], ks64: &mut [u8]) -> () {
  let j0: u32 = 0x61707865u32
  let j1: u32 = 0x3320646eu32
  let j2: u32 = 0x79622d32u32
  let j3: u32 = 0x6b206574u32
  let j4: u32 = read_u32_le(key32, 0usize)
  let j5: u32 = read_u32_le(key32, 4usize)
  let j6: u32 = read_u32_le(key32, 8usize)
  let j7: u32 = read_u32_le(key32, 12usize)
  let j8: u32 = read_u32_le(key32, 16usize)
  let j9: u32 = read_u32_le(key32, 20usize)
  let j10: u32 = read_u32_le(key32, 24usize)
  let j11: u32 = read_u32_le(key32, 28usize)
  let j13: u32 = read_u32_le(nonce12, 0usize)
  let j14: u32 = read_u32_le(nonce12, 4usize)
  let j15: u32 = read_u32_le(nonce12, 8usize)

  let mut off: usize = 0usize
  let mut ctr: u32 = counter0
  while off < len {
    let mut x0: u32 = j0; let mut x1: u32 = j1; let mut x2: u32 = j2; let mut x3: u32 = j3
    let mut x4: u32 = j4; let mut x5: u32 = j5; let mut x6: u32 = j6; let mut x7: u32 = j7
    let mut x8: u32 = j8; let mut x9: u32 = j9; let mut x10: u32 = j10; let mut x11: u32 = j11
    let mut x12: u32 = ctr; let mut x13: u32 = j13; let mut x14: u32 = j14; let mut x15: u32 = j15

    for _r in 0usize..10usize {
      x0 = wrapping_add(x0, x4); x12 = rotl32(x12 ^ x0, 16u32); x8 = wrapping_add(x8, x12); x4 = rotl32(x4 ^ x8, 12u32)
      x0 = wrapping_add(x0, x4); x12 = rotl32(x12 ^ x0, 8u32);  x8 = wrapping_add(x8, x12); x4 = rotl32(x4 ^ x8, 7u32)
      x1 = wrapping_add(x1, x5); x13 = rotl32(x13 ^ x1, 16u32); x9 = wrapping_add(x9, x13); x5 = rotl32(x5 ^ x9, 12u32)
      x1 = wrapping_add(x1, x5); x13 = rotl32(x13 ^ x1, 8u32);  x9 = wrapping_add(x9, x13); x5 = rotl32(x5 ^ x9, 7u32)
      x2 = wrapping_add(x2, x6); x14 = rotl32(x14 ^ x2, 16u32); x10 = wrapping_add(x10, x14); x6 = rotl32(x6 ^ x10, 12u32)
      x2 = wrapping_add(x2, x6); x14 = rotl32(x14 ^ x2, 8u32);  x10 = wrapping_add(x10, x14); x6 = rotl32(x6 ^ x10, 7u32)
      x3 = wrapping_add(x3, x7); x15 = rotl32(x15 ^ x3, 16u32); x11 = wrapping_add(x11, x15); x7 = rotl32(x7 ^ x11, 12u32)
      x3 = wrapping_add(x3, x7); x15 = rotl32(x15 ^ x3, 8u32);  x11 = wrapping_add(x11, x15); x7 = rotl32(x7 ^ x11, 7u32)

      x0 = wrapping_add(x0, x5); x15 = rotl32(x15 ^ x0, 16u32); x10 = wrapping_add(x10, x15); x5 = rotl32(x5 ^ x10, 12u32)
      x0 = wrapping_add(x0, x5); x15 = rotl32(x15 ^ x0, 8u32);  x10 = wrapping_add(x10, x15); x5 = rotl32(x5 ^ x10, 7u32)
      x1 = wrapping_add(x1, x6); x12 = rotl32(x12 ^ x1, 16u32); x11 = wrapping_add(x11, x12); x6 = rotl32(x6 ^ x11, 12u32)
      x1 = wrapping_add(x1, x6); x12 = rotl32(x12 ^ x1, 8u32);  x11 = wrapping_add(x11, x12); x6 = rotl32(x6 ^ x11, 7u32)
      x2 = wrapping_add(x2, x7); x13 = rotl32(x13 ^ x2, 16u32); x8 = wrapping_add(x8, x13); x7 = rotl32(x7 ^ x8, 12u32)
      x2 = wrapping_add(x2, x7); x13 = rotl32(x13 ^ x2, 8u32);  x8 = wrapping_add(x8, x13); x7 = rotl32(x7 ^ x8, 7u32)
      x3 = wrapping_add(x3, x4); x14 = rotl32(x14 ^ x3, 16u32); x9 = wrapping_add(x9, x14); x4 = rotl32(x4 ^ x9, 12u32)
      x3 = wrapping_add(x3, x4); x14 = rotl32(x14 ^ x3, 8u32);  x9 = wrapping_add(x9, x14); x4 = rotl32(x4 ^ x9, 7u32)
    }

    if off + 64usize <= len && off + 64usize <= input.len() && off + 64usize <= out.len() {
      let in64 = &input[off..(off + 64usize)]
      let out64 = &mut out[off..(off + 64usize)]
      if in64.len() >= 64usize && out64.len() >= 64usize {
      chacha20_xor_word4(out64, in64, 0usize, wrapping_add(x0, j0))
      chacha20_xor_word4(out64, in64, 4usize, wrapping_add(x1, j1))
      chacha20_xor_word4(out64, in64, 8usize, wrapping_add(x2, j2))
      chacha20_xor_word4(out64, in64, 12usize, wrapping_add(x3, j3))
      chacha20_xor_word4(out64, in64, 16usize, wrapping_add(x4, j4))
      chacha20_xor_word4(out64, in64, 20usize, wrapping_add(x5, j5))
      chacha20_xor_word4(out64, in64, 24usize, wrapping_add(x6, j6))
      chacha20_xor_word4(out64, in64, 28usize, wrapping_add(x7, j7))
      chacha20_xor_word4(out64, in64, 32usize, wrapping_add(x8, j8))
      chacha20_xor_word4(out64, in64, 36usize, wrapping_add(x9, j9))
      chacha20_xor_word4(out64, in64, 40usize, wrapping_add(x10, j10))
      chacha20_xor_word4(out64, in64, 44usize, wrapping_add(x11, j11))
      chacha20_xor_word4(out64, in64, 48usize, x12 + ctr)
      chacha20_xor_word4(out64, in64, 52usize, x13 + j13)
      chacha20_xor_word4(out64, in64, 56usize, x14 + j14)
      chacha20_xor_word4(out64, in64, 60usize, x15 + j15)
      }
      off = off + 64usize
    } else {
      write_u32_le(ks64, 0usize, wrapping_add(x0, j0)); write_u32_le(ks64, 4usize, wrapping_add(x1, j1))
      write_u32_le(ks64, 8usize, wrapping_add(x2, j2)); write_u32_le(ks64, 12usize, wrapping_add(x3, j3))
      write_u32_le(ks64, 16usize, wrapping_add(x4, j4)); write_u32_le(ks64, 20usize, wrapping_add(x5, j5))
      write_u32_le(ks64, 24usize, wrapping_add(x6, j6)); write_u32_le(ks64, 28usize, wrapping_add(x7, j7))
      write_u32_le(ks64, 32usize, wrapping_add(x8, j8)); write_u32_le(ks64, 36usize, wrapping_add(x9, j9))
      write_u32_le(ks64, 40usize, wrapping_add(x10, j10)); write_u32_le(ks64, 44usize, wrapping_add(x11, j11))
      write_u32_le(ks64, 48usize, x12 + ctr); write_u32_le(ks64, 52usize, x13 + j13)
      write_u32_le(ks64, 56usize, x14 + j14); write_u32_le(ks64, 60usize, x15 + j15)
      let rem: usize = len - off
      for i in 0usize..rem { out[off + i] = input[off + i] ^ ks64[i] }
      off = len
    }
    ctr = ctr + 1u32
  }
}

fn poly1305_init(st: &mut [u64], key32: &[u8]) -> () {
  if st.len() < 18usize || key32.len() < 32usize { return }
  let t0: u64 = read_u32_le(key32, 0usize) as u64
  let t1: u64 = read_u32_le(key32, 4usize) as u64
  let t2: u64 = read_u32_le(key32, 8usize) as u64
  let t3: u64 = read_u32_le(key32, 12usize) as u64
  let r0: u64 = t0 & 0x3ffffffu64
  let r1: u64 = ((t0 >> 26u64) | (t1 << 6u64)) & 0x3ffff03u64
  let r2: u64 = ((t1 >> 20u64) | (t2 << 12u64)) & 0x3ffc0ffu64
  let r3: u64 = ((t2 >> 14u64) | (t3 << 18u64)) & 0x3f03fffu64
  let r4: u64 = (t3 >> 8u64) & 0x00fffffu64
  st[0] = r0; st[1] = r1; st[2] = r2; st[3] = r3; st[4] = r4
  st[5] = r1 * 5u64; st[6] = r2 * 5u64; st[7] = r3 * 5u64; st[8] = r4 * 5u64
  st[9] = read_u32_le(key32, 16usize) as u64
  st[10] = read_u32_le(key32, 20usize) as u64
  st[11] = read_u32_le(key32, 24usize) as u64
  st[12] = read_u32_le(key32, 28usize) as u64
  st[13] = 0u64; st[14] = 0u64; st[15] = 0u64; st[16] = 0u64; st[17] = 0u64
}

fn poly1305_block(st: &mut [u64], blk: &[u8], off: usize, hibit: u64) -> () {
  if st.len() < 18usize || off + 16usize > blk.len() { return }
  let b0: u64 = read_u32_le(blk, off) as u64
  let b1: u64 = read_u32_le(blk, off + 4usize) as u64
  let b2: u64 = read_u32_le(blk, off + 8usize) as u64
  let b3: u64 = read_u32_le(blk, off + 12usize) as u64

  let h0: u64 = st[13] + (b0 & 0x3ffffffu64)
  let h1: u64 = st[14] + (((b0 >> 26u64) | (b1 << 6u64)) & 0x3ffffffu64)
  let h2: u64 = st[15] + (((b1 >> 20u64) | (b2 << 12u64)) & 0x3ffffffu64)
  let h3: u64 = st[16] + (((b2 >> 14u64) | (b3 << 18u64)) & 0x3ffffffu64)
  let h4: u64 = st[17] + (b3 >> 8u64) + hibit

  let r0: u64 = st[0]; let r1: u64 = st[1]; let r2: u64 = st[2]; let r3: u64 = st[3]; let r4: u64 = st[4]
  let s1: u64 = st[5]; let s2: u64 = st[6]; let s3: u64 = st[7]; let s4: u64 = st[8]

  let mut d0: u64 = h0 * r0 + h1 * s4 + h2 * s3 + h3 * s2 + h4 * s1
  let mut d1: u64 = h0 * r1 + h1 * r0 + h2 * s4 + h3 * s3 + h4 * s2
  let mut d2: u64 = h0 * r2 + h1 * r1 + h2 * r0 + h3 * s4 + h4 * s3
  let mut d3: u64 = h0 * r3 + h1 * r2 + h2 * r1 + h3 * r0 + h4 * s4
  let mut d4: u64 = h0 * r4 + h1 * r3 + h2 * r2 + h3 * r1 + h4 * r0

  let mut c: u64 = d0 >> 26u64; let nh0: u64 = d0 & 0x3ffffffu64; d1 = d1 + c
  c = d1 >> 26u64; st[14] = d1 & 0x3ffffffu64; d2 = d2 + c
  c = d2 >> 26u64; st[15] = d2 & 0x3ffffffu64; d3 = d3 + c
  c = d3 >> 26u64; st[16] = d3 & 0x3ffffffu64; d4 = d4 + c
  c = d4 >> 26u64; st[17] = d4 & 0x3ffffffu64
  let nh0b: u64 = nh0 + c * 5u64
  c = nh0b >> 26u64
  st[13] = nh0b & 0x3ffffffu64
  st[14] = st[14] + c
}

fn poly1305_update_pad16(st: &mut [u64], data: &[u8], len: usize, scratch16: &mut [u8]) -> ()
  requires st.len() >= 18usize && len <= data.len() && scratch16.len() >= 16usize
{
  let mut off: usize = 0usize
  let r0: u64 = st[0]; let r1: u64 = st[1]; let r2: u64 = st[2]; let r3: u64 = st[3]; let r4: u64 = st[4]
  let s1: u64 = st[5]; let s2: u64 = st[6]; let s3: u64 = st[7]; let s4: u64 = st[8]
  let mut h0: u64 = st[13]; let mut h1: u64 = st[14]; let mut h2: u64 = st[15]
  let mut h3: u64 = st[16]; let mut h4: u64 = st[17]

  while off + 16usize <= len {
    let mut b0: u64 = 0u64
    let mut b1: u64 = 0u64
    let mut b2: u64 = 0u64
    let mut b3: u64 = 0u64
    for j in 0usize..4usize {
      let sh: u64 = (j * 8usize) as u64
      b0 = b0 | ((data[off + j] as u64) << sh)
      b1 = b1 | ((data[off + 4usize + j] as u64) << sh)
      b2 = b2 | ((data[off + 8usize + j] as u64) << sh)
      b3 = b3 | ((data[off + 12usize + j] as u64) << sh)
    }

    h0 = h0 + (b0 & 0x3ffffffu64)
    h1 = h1 + (((b0 >> 26u64) | (b1 << 6u64)) & 0x3ffffffu64)
    h2 = h2 + (((b1 >> 20u64) | (b2 << 12u64)) & 0x3ffffffu64)
    h3 = h3 + (((b2 >> 14u64) | (b3 << 18u64)) & 0x3ffffffu64)
    h4 = h4 + (b3 >> 8u64) + (1u64 << 24u64)

    let mut d0: u64 = h0 * r0 + h1 * s4 + h2 * s3 + h3 * s2 + h4 * s1
    let mut d1: u64 = h0 * r1 + h1 * r0 + h2 * s4 + h3 * s3 + h4 * s2
    let mut d2: u64 = h0 * r2 + h1 * r1 + h2 * r0 + h3 * s4 + h4 * s3
    let mut d3: u64 = h0 * r3 + h1 * r2 + h2 * r1 + h3 * r0 + h4 * s4
    let mut d4: u64 = h0 * r4 + h1 * r3 + h2 * r2 + h3 * r1 + h4 * r0

    let mut c: u64 = d0 >> 26u64; h0 = d0 & 0x3ffffffu64; d1 = d1 + c
    c = d1 >> 26u64; h1 = d1 & 0x3ffffffu64; d2 = d2 + c
    c = d2 >> 26u64; h2 = d2 & 0x3ffffffu64; d3 = d3 + c
    c = d3 >> 26u64; h3 = d3 & 0x3ffffffu64; d4 = d4 + c
    c = d4 >> 26u64; h4 = d4 & 0x3ffffffu64; h0 = h0 + c * 5u64
    c = h0 >> 26u64; h0 = h0 & 0x3ffffffu64; h1 = h1 + c

    off = off + 16usize
  }
  st[13] = h0; st[14] = h1; st[15] = h2; st[16] = h3; st[17] = h4

  if off < len {
    for i in 0usize..16usize { scratch16[i] = 0u8 }
    let rem: usize = len - off
    for i in 0usize..rem { scratch16[i] = data[off + i] }
    poly1305_block(st, scratch16, 0usize, 1u64 << 24u64)
  }
}

fn poly1305_update_pad16_at(st: &mut [u64], data: &[u8], len: usize, scr: &mut [u8], so: usize) -> ()
  requires st.len() >= 18usize && len <= data.len() && so + 16usize <= scr.len()
{
  let mut off: usize = 0usize
  let r0: u64 = st[0]; let r1: u64 = st[1]; let r2: u64 = st[2]; let r3: u64 = st[3]; let r4: u64 = st[4]
  let s1: u64 = st[5]; let s2: u64 = st[6]; let s3: u64 = st[7]; let s4: u64 = st[8]
  let mut h0: u64 = st[13]; let mut h1: u64 = st[14]; let mut h2: u64 = st[15]
  let mut h3: u64 = st[16]; let mut h4: u64 = st[17]
  while off + 16usize <= len {
    let mut b0: u64 = 0u64
    let mut b1: u64 = 0u64
    let mut b2: u64 = 0u64
    let mut b3: u64 = 0u64
    for j in 0usize..4usize {
      let sh: u64 = (j * 8usize) as u64
      b0 = b0 | ((data[off + j] as u64) << sh)
      b1 = b1 | ((data[off + 4usize + j] as u64) << sh)
      b2 = b2 | ((data[off + 8usize + j] as u64) << sh)
      b3 = b3 | ((data[off + 12usize + j] as u64) << sh)
    }
    h0 = h0 + (b0 & 0x3ffffffu64)
    h1 = h1 + (((b0 >> 26u64) | (b1 << 6u64)) & 0x3ffffffu64)
    h2 = h2 + (((b1 >> 20u64) | (b2 << 12u64)) & 0x3ffffffu64)
    h3 = h3 + (((b2 >> 14u64) | (b3 << 18u64)) & 0x3ffffffu64)
    h4 = h4 + (b3 >> 8u64) + (1u64 << 24u64)
    let mut d0: u64 = h0 * r0 + h1 * s4 + h2 * s3 + h3 * s2 + h4 * s1
    let mut d1: u64 = h0 * r1 + h1 * r0 + h2 * s4 + h3 * s3 + h4 * s2
    let mut d2: u64 = h0 * r2 + h1 * r1 + h2 * r0 + h3 * s4 + h4 * s3
    let mut d3: u64 = h0 * r3 + h1 * r2 + h2 * r1 + h3 * r0 + h4 * s4
    let mut d4: u64 = h0 * r4 + h1 * r3 + h2 * r2 + h3 * r1 + h4 * r0
    let mut c: u64 = d0 >> 26u64; h0 = d0 & 0x3ffffffu64; d1 = d1 + c
    c = d1 >> 26u64; h1 = d1 & 0x3ffffffu64; d2 = d2 + c
    c = d2 >> 26u64; h2 = d2 & 0x3ffffffu64; d3 = d3 + c
    c = d3 >> 26u64; h3 = d3 & 0x3ffffffu64; d4 = d4 + c
    c = d4 >> 26u64; h4 = d4 & 0x3ffffffu64; h0 = h0 + c * 5u64
    c = h0 >> 26u64; h0 = h0 & 0x3ffffffu64; h1 = h1 + c
    off = off + 16usize
  }
  st[13] = h0; st[14] = h1; st[15] = h2; st[16] = h3; st[17] = h4
  if off < len {
    for i in 0usize..16usize { scr[so + i] = 0u8 }
    let rem: usize = len - off
    for i in 0usize..rem { scr[so + i] = data[off + i] }
    poly1305_block(st, scr, so, 1u64 << 24u64)
  }
}

fn poly1305_finish(st: &mut [u64], tag16: &mut [u8]) -> () {
  if st.len() < 18usize || tag16.len() < 16usize { return }
  let mut h0: u64 = st[13]; let mut h1: u64 = st[14]; let mut h2: u64 = st[15]
  let mut h3: u64 = st[16]; let mut h4: u64 = st[17]

  let mut c: u64 = h1 >> 26u64; h1 = h1 & 0x3ffffffu64; h2 = h2 + c
  c = h2 >> 26u64; h2 = h2 & 0x3ffffffu64; h3 = h3 + c
  c = h3 >> 26u64; h3 = h3 & 0x3ffffffu64; h4 = h4 + c
  c = h4 >> 26u64; h4 = h4 & 0x3ffffffu64; h0 = h0 + c * 5u64
  c = h0 >> 26u64; h0 = h0 & 0x3ffffffu64; h1 = h1 + c

  let mut g0: u64 = h0 + 5u64; c = g0 >> 26u64; g0 = g0 & 0x3ffffffu64
  let mut g1: u64 = h1 + c;    c = g1 >> 26u64; g1 = g1 & 0x3ffffffu64
  let mut g2: u64 = h2 + c;    c = g2 >> 26u64; g2 = g2 & 0x3ffffffu64
  let mut g3: u64 = h3 + c;    c = g3 >> 26u64; g3 = g3 & 0x3ffffffu64
  let g4_raw: u64 = h4 + c
  let sel: u64 = (g4_raw >> 26u64) & 1u64
  let mask: u64 = 0u64 - sel
  let nmask: u64 = mask ^ 0xffffffffffffffffu64
  let g4: u64 = g4_raw & 0x3ffffffu64

  h0 = (h0 & nmask) | (g0 & mask)
  h1 = (h1 & nmask) | (g1 & mask)
  h2 = (h2 & nmask) | (g2 & mask)
  h3 = (h3 & nmask) | (g3 & mask)
  h4 = (h4 & nmask) | (g4 & mask)

  let f0: u64 = (h0 | (h1 << 26u64)) & 0xffffffffu64
  let f1: u64 = ((h1 >> 6u64) | (h2 << 20u64)) & 0xffffffffu64
  let f2: u64 = ((h2 >> 12u64) | (h3 << 14u64)) & 0xffffffffu64
  let f3: u64 = ((h3 >> 18u64) | (h4 << 8u64)) & 0xffffffffu64

  let mut w: u64 = f0 + st[9]
  write_u32_le(tag16, 0usize, (w & 0xffffffffu64) as u32)
  w = f1 + st[10] + (w >> 32u64)
  write_u32_le(tag16, 4usize, (w & 0xffffffffu64) as u32)
  w = f2 + st[11] + (w >> 32u64)
  write_u32_le(tag16, 8usize, (w & 0xffffffffu64) as u32)
  w = f3 + st[12] + (w >> 32u64)
  write_u32_le(tag16, 12usize, (w & 0xffffffffu64) as u32)
}

fn poly1305_mac(key32: &[u8], msg: &[u8], len: usize, tag16: &mut [u8]) -> () {
  region pr {
    let mut st = alloc<u64>(18usize) in pr
    poly1305_init(st, key32)
    let mut off: usize = 0usize
    while off + 16usize <= len {
      poly1305_block(st, msg, off, 1u64 << 24u64)
      off = off + 16usize
    }
    if off < len {
      let mut tail = alloc<u8>(16usize) in pr
      for i in 0usize..16usize { tail[i] = 0u8 }
      let rem: usize = len - off
      for i in 0usize..rem { tail[i] = msg[off + i] }
      tail[rem] = 1u8
      poly1305_block(st, tail, 0usize, 0u64)
    }
    poly1305_finish(st, tag16)
  }
}

// AEAD scratch: st_u64 >= 18 u64s; scr_u8 >= 160 u8s (0..64=otk, 64..128=ks, 128..144=poly_scr, 144..160=exp_tag)
fn aead_encrypt_sc(
  key: &[u8], key_len: usize,
  nonce: &[u8], nonce_len: usize,
  aad: &[u8], aad_len: usize,
  pt: &[u8], pt_len: usize,
  ct_out: &mut [u8],
  tag_out: &mut [u8],
  st_u64: &mut [u64],
  scr_u8: &mut [u8]
) -> bool
  requires st_u64.len() >= 18usize && scr_u8.len() >= 160usize
{
  if key_len != 32usize || nonce_len != 12usize { return false }
  if key.len() < 32usize || nonce.len() < 12usize || tag_out.len() < 16usize { return false }
  if pt_len > pt.len() || pt_len > ct_out.len() || aad_len > aad.len() { return false }
  if (pt_len as u64) > 274877906880u64 { return false }
  chacha20_block(key, 0u32, nonce, &mut scr_u8[0usize..64usize])
  chacha20_xor_sc(key, 1u32, nonce, pt, pt_len, ct_out, &mut scr_u8[64usize..128usize])
  poly1305_init(st_u64, &scr_u8[0usize..64usize])
  poly1305_update_pad16_at(st_u64, aad, aad_len, scr_u8, 128usize)
  poly1305_update_pad16_at(st_u64, ct_out, pt_len, scr_u8, 128usize)
  write_u64_le(&mut scr_u8[128usize..144usize], 0usize, aad_len as u64)
  write_u64_le(&mut scr_u8[128usize..144usize], 8usize, pt_len as u64)
  poly1305_block(st_u64, &scr_u8[128usize..144usize], 0usize, 1u64 << 24u64)
  poly1305_finish(st_u64, tag_out)
  true
}

fn aead_decrypt_sc(
  key: &[u8], key_len: usize,
  nonce: &[u8], nonce_len: usize,
  aad: &[u8], aad_len: usize,
  ct: &[u8], ct_len: usize,
  tag: &[u8], tag_len: usize,
  pt_out: &mut [u8],
  st_u64: &mut [u64],
  scr_u8: &mut [u8]
) -> bool
  requires st_u64.len() >= 18usize && scr_u8.len() >= 160usize
{
  if key_len != 32usize || nonce_len != 12usize || tag_len != 16usize {
    zero_bytes(pt_out, ct_len)
    return false
  }
  if key.len() < 32usize || nonce.len() < 12usize || tag.len() < 16usize {
    zero_bytes(pt_out, ct_len)
    return false
  }
  if ct_len > ct.len() || ct_len > pt_out.len() || aad_len > aad.len() {
    zero_bytes(pt_out, ct_len)
    return false
  }
  if (ct_len as u64) > 274877906880u64 {
    zero_bytes(pt_out, ct_len)
    return false
  }
  chacha20_block(key, 0u32, nonce, &mut scr_u8[0usize..64usize])
  poly1305_init(st_u64, &scr_u8[0usize..64usize])
  poly1305_update_pad16_at(st_u64, aad, aad_len, scr_u8, 128usize)
  poly1305_update_pad16_at(st_u64, ct, ct_len, scr_u8, 128usize)
  write_u64_le(&mut scr_u8[128usize..144usize], 0usize, aad_len as u64)
  write_u64_le(&mut scr_u8[128usize..144usize], 8usize, ct_len as u64)
  poly1305_block(st_u64, &scr_u8[128usize..144usize], 0usize, 1u64 << 24u64)
  poly1305_finish(st_u64, &mut scr_u8[144usize..160usize])
  if !ct_eq(&scr_u8[144usize..160usize], tag, 16usize) {
    zero_bytes(pt_out, ct_len)
    return false
  }
  chacha20_xor_sc(key, 1u32, nonce, ct, ct_len, pt_out, &mut scr_u8[64usize..128usize])
  true
}

fn aead_encrypt(
  key: &[u8], key_len: usize,
  nonce: &[u8], nonce_len: usize,
  aad: &[u8], aad_len: usize,
  pt: &[u8], pt_len: usize,
  ct_out: &mut [u8],
  tag_out: &mut [u8]
) -> bool {
  region ar {
    let mut st_u64 = alloc<u64>(18usize) in ar
    let mut scr_u8 = alloc<u8>(160usize) in ar
    return aead_encrypt_sc(key, key_len, nonce, nonce_len, aad, aad_len, pt, pt_len, ct_out, tag_out, st_u64, scr_u8)
  }
}

fn aead_decrypt(
  key: &[u8], key_len: usize,
  nonce: &[u8], nonce_len: usize,
  aad: &[u8], aad_len: usize,
  ct: &[u8], ct_len: usize,
  tag: &[u8], tag_len: usize,
  pt_out: &mut [u8]
) -> bool {
  region dr {
    let mut st_u64 = alloc<u64>(18usize) in dr
    let mut scr_u8 = alloc<u8>(160usize) in dr
    return aead_decrypt_sc(key, key_len, nonce, nonce_len, aad, aad_len, ct, ct_len, tag, tag_len, pt_out, st_u64, scr_u8)
  }
}

// ============================================================================
// 7. Official RFC 7748, RFC 8032 (TV1-TV5 + Malleability), RFC 8439 +
//    Wycheproof-Style Edge Vector Selftest Suite (42 Checks)
// ============================================================================

fn check_test(ok: bool, name: str, pass: &mut [usize], fail: &mut [usize], color: bool) -> () {
  if ok {
    pass[0usize] = pass[0usize] + 1usize
  } else {
    fail[0usize] = fail[0usize] + 1usize
    stdout_esc(color, "[38;2;245;158;11m")
    stdout_str("FAIL ")
    stdout_esc(color, "[0m")
    stdout_str(name)
    stdout_str("\n")
  }
}

fn run_selftest(color: bool) -> i32 {
  region tr {
    let mut pass = alloc<usize>(1usize) in tr
    let mut fail = alloc<usize>(1usize) in tr
    pass[0usize] = 0usize
    fail[0usize] = 0usize

    let mut sha_k = alloc<u64>(80usize) in tr
    let mut base_tbl = alloc<i64>(256usize * 30usize) in tr
    let mut bi_tbl = alloc<i64>(8usize * 40usize) in tr
    sha512_init_k(sha_k)
    ed_build_tables(base_tbl, bi_tbl)

    let mut sk = alloc<u8>(32usize) in tr
    let mut pk = alloc<u8>(32usize) in tr
    let mut u = alloc<u8>(32usize) in tr
    let mut out = alloc<u8>(64usize) in tr
    let mut exp = alloc<u8>(64usize) in tr
    let mut sig = alloc<u8>(64usize) in tr
    let mut esig = alloc<u8>(64usize) in tr

    // ---- Suite A: RFC 7748 X25519 + 7 Wycheproof Low-Order Rejections (12 tests) ----

    let _l1: usize = decode_hex_str("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4", sk, 0usize)
    let _l2: usize = decode_hex_str("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c", u, 0usize)
    let _l3: usize = decode_hex_str("c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552", exp, 0usize)
    check_test(x25519_dh(out, sk, u) && ct_eq(out, exp, 32usize), "x25519_rfc7748_5_2_tv1", pass, fail, color)

    let _l4: usize = decode_hex_str("4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d", sk, 0usize)
    let _l5: usize = decode_hex_str("e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493", u, 0usize)
    let _l6: usize = decode_hex_str("95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957", exp, 0usize)
    check_test(x25519_dh(out, sk, u) && ct_eq(out, exp, 32usize), "x25519_rfc7748_5_2_tv2", pass, fail, color)

    u[31usize] = u[31usize] | 0x80u8
    check_test(x25519_dh(out, sk, u) && ct_eq(out, exp, 32usize), "x25519_bit255_mask", pass, fail, color)

    let mut k_it = alloc<u8>(32usize) in tr
    let mut u_it = alloc<u8>(32usize) in tr
    let mut r_it = alloc<u8>(32usize) in tr
    let mut sc_x = alloc<i64>(200usize) in tr
    let mut z_x = alloc<u8>(32usize) in tr
    zero_bytes(k_it, 32usize); zero_bytes(u_it, 32usize)
    k_it[0usize] = 9u8; u_it[0usize] = 9u8
    let mut exp1 = alloc<u8>(32usize) in tr
    let mut exp1000 = alloc<u8>(32usize) in tr
    let _l7: usize = decode_hex_str("422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079", exp1, 0usize)
    let _l8: usize = decode_hex_str("684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51", exp1000, 0usize)
    let mut it1_ok: bool = false
    for step in 1usize..1001usize {
      x25519_scalarmult_sc(r_it, k_it, u_it, sc_x, z_x)
      for j in 0usize..32usize { u_it[j] = k_it[j]; k_it[j] = r_it[j] }
      if step == 1usize { it1_ok = ct_eq(k_it, exp1, 32usize) }
    }
    check_test(it1_ok && ct_eq(k_it, exp1000, 32usize), "x25519_rfc7748_iter1000", pass, fail, color)

    let mut ask = alloc<u8>(32usize) in tr
    let mut bsk = alloc<u8>(32usize) in tr
    let mut apk = alloc<u8>(32usize) in tr
    let mut bpk = alloc<u8>(32usize) in tr
    let mut eapk = alloc<u8>(32usize) in tr
    let mut ebpk = alloc<u8>(32usize) in tr
    let mut ss1 = alloc<u8>(32usize) in tr
    let mut ss2 = alloc<u8>(32usize) in tr
    let _l9: usize = decode_hex_str("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a", ask, 0usize)
    let _l10: usize = decode_hex_str("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a", eapk, 0usize)
    let _l11: usize = decode_hex_str("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb", bsk, 0usize)
    let _l12: usize = decode_hex_str("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f", ebpk, 0usize)
    let _l13: usize = decode_hex_str("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742", exp, 0usize)
    x25519_public_key(apk, ask)
    x25519_public_key(bpk, bsk)
    let d1: bool = x25519_dh(ss1, ask, bpk)
    let d2: bool = x25519_dh(ss2, bsk, apk)
    check_test(
      d1 && d2 && ct_eq(apk, eapk, 32usize) && ct_eq(bpk, ebpk, 32usize) && ct_eq(ss1, exp, 32usize) && ct_eq(ss2, exp, 32usize),
      "x25519_rfc7748_6_1_dh", pass, fail, color
    )

    let _lo0: usize = decode_hex_str("0000000000000000000000000000000000000000000000000000000000000000", u, 0usize)
    check_test(!x25519_dh(out, ask, u) && ct_is_zero(out, 32usize), "x25519_reject_low_order_0", pass, fail, color)
    let _lo1: usize = decode_hex_str("0100000000000000000000000000000000000000000000000000000000000000", u, 0usize)
    check_test(!x25519_dh(out, ask, u) && ct_is_zero(out, 32usize), "x25519_reject_low_order_1", pass, fail, color)
    let _lo2: usize = decode_hex_str("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800", u, 0usize)
    check_test(!x25519_dh(out, ask, u) && ct_is_zero(out, 32usize), "x25519_reject_low_order_ord8a", pass, fail, color)
    let _lo3: usize = decode_hex_str("5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157", u, 0usize)
    check_test(!x25519_dh(out, ask, u) && ct_is_zero(out, 32usize), "x25519_reject_low_order_ord8b", pass, fail, color)
    let _lo4: usize = decode_hex_str("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", u, 0usize)
    check_test(!x25519_dh(out, ask, u) && ct_is_zero(out, 32usize), "x25519_reject_low_order_p_m1", pass, fail, color)
    let _lo5: usize = decode_hex_str("edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", u, 0usize)
    check_test(!x25519_dh(out, ask, u) && ct_is_zero(out, 32usize), "x25519_reject_low_order_p", pass, fail, color)
    let _lo6: usize = decode_hex_str("eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", u, 0usize)
    check_test(!x25519_dh(out, ask, u) && ct_is_zero(out, 32usize), "x25519_reject_low_order_p_p1", pass, fail, color)

    // ---- Suite B: SHA-512 + RFC 8032 Section 7.1 TV1..TV5 + Malleable & Wycheproof Edge Tests (16 tests) ----

    let mut abc = alloc<u8>(3usize) in tr
    abc[0] = 97u8; abc[1] = 98u8; abc[2] = 99u8
    sha512(abc, 3usize, sha_k, out)
    let _sh: usize = decode_hex_str("ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f", exp, 0usize)
    check_test(ct_eq(out, exp, 64usize), "sha512_abc", pass, fail, color)

    let mut msg = alloc<u8>(1024usize) in tr
    let _t1a: usize = decode_hex_str("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60", sk, 0usize)
    let _t1b: usize = decode_hex_str("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", exp, 0usize)
    let _t1c: usize = decode_hex_str("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b", esig, 0usize)
    ed25519_public_key_ctx(pk, sk, sha_k, base_tbl)
    ed25519_sign_ctx(sig, sk, pk, msg, 0usize, sha_k, base_tbl)
    check_test(ct_eq(pk, exp, 32usize) && ct_eq(sig, esig, 64usize) && ed25519_verify_ctx(pk, msg, 0usize, sig, sha_k, bi_tbl), "ed25519_rfc8032_tv1", pass, fail, color)

    let mut mal_sig = alloc<u8>(64usize) in tr
    let mut lv = alloc<u8>(32usize) in tr
    let _lv: usize = decode_hex_str("edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010", lv, 0usize)
    for i in 0usize..32usize { mal_sig[i] = sig[i] }
    let mut carry: u32 = 0u32
    for i in 0usize..32usize {
      let sum: u32 = (sig[32usize + i] as u32) + (lv[i] as u32) + carry
      mal_sig[32usize + i] = (sum & 255u32) as u8
      carry = sum >> 8u32
    }
    check_test(!ed25519_verify_ctx(pk, msg, 0usize, mal_sig, sha_k, bi_tbl), "ed25519_reject_malleable_s_plus_l", pass, fail, color)

    for i in 0usize..32usize { mal_sig[32usize + i] = lv[i] }
    check_test(!ed25519_verify_ctx(pk, msg, 0usize, mal_sig, sha_k, bi_tbl), "ed25519_reject_s_eq_l", pass, fail, color)

    for i in 0usize..32usize { mal_sig[32usize + i] = 0xffu8 }
    check_test(!ed25519_verify_ctx(pk, msg, 0usize, mal_sig, sha_k, bi_tbl), "ed25519_reject_s_max", pass, fail, color)

    let _t2a: usize = decode_hex_str("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb", sk, 0usize)
    let _t2b: usize = decode_hex_str("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", exp, 0usize)
    let _t2c: usize = decode_hex_str("92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00", esig, 0usize)
    msg[0] = 0x72u8
    ed25519_public_key_ctx(pk, sk, sha_k, base_tbl)
    ed25519_sign_ctx(sig, sk, pk, msg, 1usize, sha_k, base_tbl)
    check_test(ct_eq(pk, exp, 32usize) && ct_eq(sig, esig, 64usize) && ed25519_verify_ctx(pk, msg, 1usize, sig, sha_k, bi_tbl), "ed25519_rfc8032_tv2", pass, fail, color)

    let _t3a: usize = decode_hex_str("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7", sk, 0usize)
    let _t3b: usize = decode_hex_str("fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025", exp, 0usize)
    let _t3c: usize = decode_hex_str("6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a", esig, 0usize)
    msg[0] = 0xafu8; msg[1] = 0x82u8
    ed25519_public_key_ctx(pk, sk, sha_k, base_tbl)
    ed25519_sign_ctx(sig, sk, pk, msg, 2usize, sha_k, base_tbl)
    check_test(ct_eq(pk, exp, 32usize) && ct_eq(sig, esig, 64usize) && ed25519_verify_ctx(pk, msg, 2usize, sig, sha_k, bi_tbl), "ed25519_rfc8032_tv3", pass, fail, color)

    let _t4a: usize = decode_hex_str("f5e5767cf153319517630f226876b86c8160cc583bc013744c6bf255f5cc0ee5", sk, 0usize)
    let _t4b: usize = decode_hex_str("278117fc144c72340f67d0f2316e8386ceffbf2b2428c9c51fef7c597f1d426e", exp, 0usize)
    let _t4c: usize = decode_hex_str("0aab4c900501b3e24d7cdf4663326a3a87df5e4843b2cbdb67cbf6e460fec350aa5371b1508f9f4528ecea23c436d94b5e8fcd4f681e30a6ac00a9704a188a03", esig, 0usize)
    let mut mo: usize = 0usize
    mo = mo + decode_hex_str("08b8b2b733424243760fe426a4b54908632110a66c2f6591eabd3345e3e4eb98fa6e264bf09efe12ee50f8f54e9f77b1e355f6c50544e23fb1433ddf73be84d8", msg, mo)
    mo = mo + decode_hex_str("79de7c0046dc4996d9e773f4bc9efe5738829adb26c81b37c93a1b270b20329d658675fc6ea534e0810a4432826bf58c941efb65d57a338bbd2e26640f89ffbc", msg, mo)
    mo = mo + decode_hex_str("1a858efcb8550ee3a5e1998bd177e93a7363c344fe6b199ee5d02e82d522c4feba15452f80288a821a579116ec6dad2b3b310da903401aa62100ab5d1a36553e", msg, mo)
    mo = mo + decode_hex_str("06203b33890cc9b832f79ef80560ccb9a39ce767967ed628c6ad573cb116dbefefd75499da96bd68a8a97b928a8bbc103b6621fcde2beca1231d206be6cd9ec7", msg, mo)
    mo = mo + decode_hex_str("aff6f6c94fcd7204ed3455c68c83f4a41da4af2b74ef5c53f1d8ac70bdcb7ed185ce81bd84359d44254d95629e9855a94a7c1958d1f8ada5d0532ed8a5aa3fb2", msg, mo)
    mo = mo + decode_hex_str("d17ba70eb6248e594e1a2297acbbb39d502f1a8c6eb6f1ce22b3de1a1f40cc24554119a831a9aad6079cad88425de6bde1a9187ebb6092cf67bf2b13fd65f270", msg, mo)
    mo = mo + decode_hex_str("88d78b7e883c8759d2c4f5c65adb7553878ad575f9fad878e80a0c9ba63bcbcc2732e69485bbc9c90bfbd62481d9089beccf80cfe2df16a2cf65bd92dd597b07", msg, mo)
    mo = mo + decode_hex_str("07e0917af48bbb75fed413d238f5555a7a569d80c3414a8d0859dc65a46128bab27af87a71314f318c782b23ebfe808b82b0ce26401d2e22f04d83d1255dc51a", msg, mo)
    mo = mo + decode_hex_str("ddd3b75a2b1ae0784504df543af8969be3ea7082ff7fc9888c144da2af58429ec96031dbcad3dad9af0dcbaaaf268cb8fcffead94f3c7ca495e056a9b47acdb7", msg, mo)
    mo = mo + decode_hex_str("51fb73e666c6c655ade8297297d07ad1ba5e43f1bca32301651339e22904cc8c42f58c30c04aafdb038dda0847dd988dcda6f3bfd15c4b4c4525004aa06eeff8", msg, mo)
    mo = mo + decode_hex_str("ca61783aacec57fb3d1f92b0fe2fd1a85f6724517b65e614ad6808d6f6ee34dff7310fdc82aebfd904b01e1dc54b2927094b2db68d6f903b68401adebf5a7e08", msg, mo)
    mo = mo + decode_hex_str("d78ff4ef5d63653a65040cf9bfd4aca7984a74d37145986780fc0b16ac451649de6188a7dbdf191f64b5fc5e2ab47b57f7f7276cd419c17a3ca8e1b939ae49e4", msg, mo)
    mo = mo + decode_hex_str("88acba6b965610b5480109c8b17b80e1b7b750dfc7598d5d5011fd2dcc5600a32ef5b52a1ecc820e308aa342721aac0943bf6686b64b2579376504ccc493d97e", msg, mo)
    mo = mo + decode_hex_str("6aed3fb0f9cd71a43dd497f01f17c0e2cb3797aa2a2f256656168e6c496afc5fb93246f6b1116398a346f1a641f3b041e989f7914f90cc2c7fff357876e506b5", msg, mo)
    mo = mo + decode_hex_str("0d334ba77c225bc307ba537152f3f1610e4eafe595f6d9d90d11faa933a15ef1369546868a7f3a45a96768d40fd9d03412c091c6315cf4fde7cb68606937380d", msg, mo)
    mo = mo + decode_hex_str("b2eaaa707b4c4185c32eddcdd306705e4dc1ffc872eeee475a64dfac86aba41c0618983f8741c5ef68d3a101e8a3b8cac60c905c15fc910840b94c00a0b9d0", msg, mo)
    ed25519_public_key_ctx(pk, sk, sha_k, base_tbl)
    if mo <= msg.len() {
      ed25519_sign_ctx(sig, sk, pk, msg, mo, sha_k, base_tbl)
      check_test(mo == 1023usize && ct_eq(pk, exp, 32usize) && ct_eq(sig, esig, 64usize) && ed25519_verify_ctx(pk, msg, mo, sig, sha_k, bi_tbl), "ed25519_rfc8032_tv4_1023b", pass, fail, color)
    } else {
      check_test(false, "ed25519_rfc8032_tv4_1023b", pass, fail, color)
    }

    let _t5a: usize = decode_hex_str("833fe62409237b9d62ec77587520911e9a759cec1d19755b7da901b96dca3d42", sk, 0usize)
    let _t5b: usize = decode_hex_str("ec172b93ad5e563bf4932c70e1245034c35467ef2efd4d64ebf819683467e2bf", exp, 0usize)
    let _t5c: usize = decode_hex_str("dc2a4459e7369633a52b1bf277839a00201009a3efbf3ecb69bea2186c26b58909351fc9ac90b3ecfdfbc7c66431e0303dca179c138ac17ad9bef1177331a704", esig, 0usize)
    let m5len: usize = decode_hex_str("ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f", msg, 0usize)
    ed25519_public_key_ctx(pk, sk, sha_k, base_tbl)
    if m5len <= msg.len() {
    ed25519_sign_ctx(sig, sk, pk, msg, m5len, sha_k, base_tbl)
    check_test(ct_eq(pk, exp, 32usize) && ct_eq(sig, esig, 64usize) && ed25519_verify_ctx(pk, msg, m5len, sig, sha_k, bi_tbl), "ed25519_rfc8032_tv5_sha_abc", pass, fail, color)

    sig[0usize] = sig[0usize] ^ 0x01u8
    check_test(!ed25519_verify_ctx(pk, msg, m5len, sig, sha_k, bi_tbl), "ed25519_reject_flipped_r", pass, fail, color)
    sig[0usize] = sig[0usize] ^ 0x01u8

    sig[32usize] = sig[32usize] ^ 0x01u8
    check_test(!ed25519_verify_ctx(pk, msg, m5len, sig, sha_k, bi_tbl), "ed25519_reject_flipped_s", pass, fail, color)
    sig[32usize] = sig[32usize] ^ 0x01u8

    msg[0usize] = msg[0usize] ^ 0x01u8
    check_test(!ed25519_verify_ctx(pk, msg, m5len, sig, sha_k, bi_tbl), "ed25519_reject_flipped_msg", pass, fail, color)
    msg[0usize] = msg[0usize] ^ 0x01u8

    let mut bad_pk = alloc<u8>(32usize) in tr
    for i in 0usize..32usize { bad_pk[i] = pk[i] }
    bad_pk[0usize] = bad_pk[0usize] ^ 0x01u8
    check_test(!ed25519_verify_ctx(bad_pk, msg, m5len, sig, sha_k, bi_tbl), "ed25519_reject_wrong_pk", pass, fail, color)

    let _np1: usize = decode_hex_str("edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", bad_pk, 0usize)
    check_test(!ed25519_verify_ctx(bad_pk, msg, m5len, sig, sha_k, bi_tbl), "ed25519_reject_noncanon_y_p", pass, fail, color)
    let _np2: usize = decode_hex_str("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", bad_pk, 0usize)
    check_test(!ed25519_verify_ctx(bad_pk, msg, m5len, sig, sha_k, bi_tbl), "ed25519_reject_noncanon_y_max", pass, fail, color)
    let _np3: usize = decode_hex_str("0100000000000000000000000000000000000000000000000000000000000080", bad_pk, 0usize)
    check_test(!ed25519_verify_ctx(bad_pk, msg, m5len, sig, sha_k, bi_tbl), "ed25519_reject_neg_zero_x", pass, fail, color)
    } else {
      check_test(false, "ed25519_rfc8032_tv5_bounds", pass, fail, color)
    }

    // ---- Suite C: RFC 8439 ChaCha20-Poly1305 AEAD + Wycheproof & Zero-Leak Proofs (14 tests) ----

    let mut ckey = alloc<u8>(32usize) in tr
    let mut cnonce = alloc<u8>(12usize) in tr
    for i in 0usize..32usize { ckey[i] = i as u8 }
    let _cn: usize = decode_hex_str("000000090000004a00000000", cnonce, 0usize)
    chacha20_block(ckey, 1u32, cnonce, out)
    let _ce: usize = decode_hex_str("10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4ed2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e", exp, 0usize)
    check_test(ct_eq(out, exp, 64usize), "chacha20_rfc8439_2_3_2", pass, fail, color)

    let _pk2: usize = decode_hex_str("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b", ckey, 0usize)
    let ptxt: str = "Cryptographic Forum Research Group"
    let mut pmsg = alloc<u8>(64usize) in tr
    for i in 0usize..ptxt.len() { pmsg[i] = str_byte(ptxt, i) }
    let mut tag = alloc<u8>(16usize) in tr
    let mut etag = alloc<u8>(16usize) in tr
    poly1305_mac(ckey, pmsg, ptxt.len(), tag)
    let _ptg: usize = decode_hex_str("a8061dc1305136c6c22b8baf0c0127a9", etag, 0usize)
    check_test(ct_eq(tag, etag, 16usize), "poly1305_rfc8439_2_5_2", pass, fail, color)

    let _ak: usize = decode_hex_str("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f", ckey, 0usize)
    let _an: usize = decode_hex_str("070000004041424344454647", cnonce, 0usize)
    let mut aad = alloc<u8>(32usize) in tr
    let aad_len: usize = decode_hex_str("50515253c0c1c2c3c4c5c6c7", aad, 0usize)
    let sun: str = "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it."
    let sun_len: usize = sun.len()
    let mut pt = alloc<u8>(300usize) in tr
    let mut ct = alloc<u8>(300usize) in tr
    let mut ect = alloc<u8>(300usize) in tr
    let mut pt2 = alloc<u8>(300usize) in tr
    for i in 0usize..sun_len { pt[i] = str_byte(sun, i) }
    let _ec1: usize = decode_hex_str("d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d63dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b3692ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc3ff4def08e4b7a9de576d26586cec64b6116", ect, 0usize)
    let _et1: usize = decode_hex_str("1ae10b594f09e26a7e902ecbd0600691", etag, 0usize)
    let eok: bool = aead_encrypt(ckey, 32usize, cnonce, 12usize, aad, aad_len, pt, sun_len, ct, tag)
    let dok: bool = aead_decrypt(ckey, 32usize, cnonce, 12usize, aad, aad_len, ct, sun_len, tag, 16usize, pt2)
    check_test(eok && dok && ct_eq(ct, ect, sun_len) && ct_eq(tag, etag, 16usize) && ct_eq(pt2, pt, sun_len), "aead_rfc8439_2_8_2_sunscreen", pass, fail, color)

    let mut k5 = alloc<u8>(32usize) in tr
    let mut n5 = alloc<u8>(12usize) in tr
    let mut a5 = alloc<u8>(16usize) in tr
    let mut t5 = alloc<u8>(16usize) in tr
    let _k5: usize = decode_hex_str("1c9240a5eb55d38af333888604f6b5f0473917c1402b80099dca5cbc207075c0", k5, 0usize)
    let _n5: usize = decode_hex_str("000000000102030405060708", n5, 0usize)
    let a5len: usize = decode_hex_str("f33388860000000000004e91", a5, 0usize)
    let _t5: usize = decode_hex_str("eead9d67890cbb22392336fea1851f38", t5, 0usize)
    let mut c5len: usize = 0usize
    c5len = c5len + decode_hex_str("64a0861575861af460f062c79be643bd5e805cfd345cf389f108670ac76c8cb24c6cfc18755d43eea09ee94e382d26b0bdb7b73c321b0100d4f03b7f355894cf", ect, c5len)
    c5len = c5len + decode_hex_str("332f830e710b97ce98c8a84abd0b948114ad176e008d33bd60f982b1ff37c8559797a06ef4f0ef61c186324e2b3506383606907b6a7c02b0f9f6157b53c867e4", ect, c5len)
    c5len = c5len + decode_hex_str("b9166c767b804d46a59b5216cde7a4e99040c5a40433225ee282a1b0a06c523eaf4534d7f83fa1155b0047718cbc546a0d072b04b3564eea1b422273f548271a", ect, c5len)
    c5len = c5len + decode_hex_str("0bb2316053fa76991955ebd63159434ecebb4e466dae5a1073a6727627097a1049e617d91d361094fa68f0ff77987130305beaba2eda04df997b714d6c6f2c29a6ad5cb4022b02709b", ect, c5len)
    let mut p5len: usize = 0usize
    p5len = p5len + decode_hex_str("496e7465726e65742d4472616674732061726520647261667420646f63756d656e74732076616c696420666f722061206d6178696d756d206f662073697820", pt, p5len)
    p5len = p5len + decode_hex_str("6d6f6e74687320616e64206d617920626520757064617465642c207265706c616365642c206f72206f62736f6c65746564206279206f7468657220646f6375", pt, p5len)
    p5len = p5len + decode_hex_str("6d656e747320617420616e792074696d652e20497420697320696e617070726f70726961746520746f2075736520496e7465726e65742d4472616674732061", pt, p5len)
    p5len = p5len + decode_hex_str("73207265666572656e6365206d6174657269616c206f7220746f2063697465207468656d206f74686572207468616e206173202fe2809c776f726b20696e2070726f67726573732e2fe2809d", pt, p5len)
    let d5ok: bool = aead_decrypt(k5, 32usize, n5, 12usize, a5, a5len, ect, c5len, t5, 16usize, pt2)
    check_test(c5len == 265usize && p5len == 265usize && d5ok && ct_eq(pt2, pt, 265usize), "aead_rfc8439_a5_265b", pass, fail, color)

    let mut tag_e = alloc<u8>(16usize) in tr
    let e0: bool = aead_encrypt(ckey, 32usize, cnonce, 12usize, aad, 0usize, pt, 0usize, ct, tag_e)
    let d0: bool = aead_decrypt(ckey, 32usize, cnonce, 12usize, aad, 0usize, ct, 0usize, tag_e, 16usize, pt2)
    check_test(e0 && d0, "aead_empty_pt_empty_aad", pass, fail, color)

    let e0a: bool = aead_encrypt(ckey, 32usize, cnonce, 12usize, aad, aad_len, pt, 0usize, ct, tag_e)
    let d0a: bool = aead_decrypt(ckey, 32usize, cnonce, 12usize, aad, aad_len, ct, 0usize, tag_e, 16usize, pt2)
    check_test(e0a && d0a, "aead_empty_pt_with_aad", pass, fail, color)

    for i in 0usize..sun_len { pt[i] = str_byte(sun, i) }
    let _re: bool = aead_encrypt(ckey, 32usize, cnonce, 12usize, aad, aad_len, pt, sun_len, ct, tag)

    for i in 0usize..sun_len { pt2[i] = 0xa5u8 }
    tag[0usize] = tag[0usize] ^ 0x01u8
    let r_t0: bool = aead_decrypt(ckey, 32usize, cnonce, 12usize, aad, aad_len, ct, sun_len, tag, 16usize, pt2)
    tag[0usize] = tag[0usize] ^ 0x01u8
    check_test(!r_t0 && ct_is_zero(pt2, sun_len), "aead_reject_flipped_tag_lsb_zero_leak", pass, fail, color)

    for i in 0usize..sun_len { pt2[i] = 0xa5u8 }
    tag[15usize] = tag[15usize] ^ 0x80u8
    let r_t15: bool = aead_decrypt(ckey, 32usize, cnonce, 12usize, aad, aad_len, ct, sun_len, tag, 16usize, pt2)
    tag[15usize] = tag[15usize] ^ 0x80u8
    check_test(!r_t15 && ct_is_zero(pt2, sun_len), "aead_reject_flipped_tag_msb_zero_leak", pass, fail, color)

    for i in 0usize..sun_len { pt2[i] = 0xa5u8 }
    ct[17usize] = ct[17usize] ^ 0x04u8
    let r_ct: bool = aead_decrypt(ckey, 32usize, cnonce, 12usize, aad, aad_len, ct, sun_len, tag, 16usize, pt2)
    ct[17usize] = ct[17usize] ^ 0x04u8
    check_test(!r_ct && ct_is_zero(pt2, sun_len), "aead_reject_flipped_ct_zero_leak", pass, fail, color)

    for i in 0usize..sun_len { pt2[i] = 0xa5u8 }
    cnonce[11usize] = cnonce[11usize] ^ 0x01u8
    let r_nc: bool = aead_decrypt(ckey, 32usize, cnonce, 12usize, aad, aad_len, ct, sun_len, tag, 16usize, pt2)
    cnonce[11usize] = cnonce[11usize] ^ 0x01u8
    check_test(!r_nc && ct_is_zero(pt2, sun_len), "aead_reject_flipped_nonce_zero_leak", pass, fail, color)

    for i in 0usize..sun_len { pt2[i] = 0xa5u8 }
    aad[0usize] = aad[0usize] ^ 0x01u8
    let r_aa: bool = aead_decrypt(ckey, 32usize, cnonce, 12usize, aad, aad_len, ct, sun_len, tag, 16usize, pt2)
    aad[0usize] = aad[0usize] ^ 0x01u8
    check_test(!r_aa && ct_is_zero(pt2, sun_len), "aead_reject_flipped_aad_zero_leak", pass, fail, color)

    for i in 0usize..sun_len { pt2[i] = 0xa5u8 }
    let r_al: bool = aead_decrypt(ckey, 32usize, cnonce, 12usize, aad, aad_len - 1usize, ct, sun_len, tag, 16usize, pt2)
    check_test(!r_al && ct_is_zero(pt2, sun_len), "aead_reject_truncated_aad_zero_leak", pass, fail, color)

    for i in 0usize..sun_len { pt2[i] = 0xa5u8 }
    ckey[0usize] = ckey[0usize] ^ 0x01u8
    let r_wk: bool = aead_decrypt(ckey, 32usize, cnonce, 12usize, aad, aad_len, ct, sun_len, tag, 16usize, pt2)
    ckey[0usize] = ckey[0usize] ^ 0x01u8
    check_test(!r_wk && ct_is_zero(pt2, sun_len), "aead_reject_wrong_key_zero_leak", pass, fail, color)

    let b_kl: bool = !aead_encrypt(ckey, 31usize, cnonce, 12usize, aad, aad_len, pt, sun_len, ct, tag)
    let b_nl: bool = !aead_encrypt(ckey, 32usize, cnonce, 11usize, aad, aad_len, pt, sun_len, ct, tag)
    let b_tl: bool = !aead_decrypt(ckey, 32usize, cnonce, 12usize, aad, aad_len, ct, sun_len, tag, 15usize, pt2)
    check_test(b_kl && b_nl && b_tl, "aead_reject_bad_lengths", pass, fail, color)

    stdout_esc(color, "[1m")
    if fail[0usize] == 0usize {
      stdout_esc(color, "[38;2;34;211;238m"); stdout_str("SELFTEST PASS")
    } else {
      stdout_esc(color, "[38;2;245;158;11m"); stdout_str("SELFTEST FAIL")
    }
    stdout_esc(color, "[0m")
    stdout_str(" passed="); stdout_u64(pass[0usize] as u64)
    stdout_str("/"); stdout_u64((pass[0usize] + fail[0usize]) as u64)
    stdout_str(" (x25519=12 ed25519=16 aead=14)\n")
    return if fail[0usize] == 0usize { 0i32 } else { 1i32 }
  }
}

// ============================================================================
// 8. Matched-Core Deterministic Benchmark Suite (1c & 15c `par for`)
//    Zero per-op region allocations -> linear 15-core scaling!
// ============================================================================

fn bench_x25519_range(
  start: usize,
  end: usize,
  sks: &[u8],
  pks: &[u8],
  res_out: &mut [u64]
) -> i32 {
  region br {
    let mut shared = alloc<u8>(32usize) in br
    let mut sc_i64 = alloc<i64>(200usize) in br
    let mut z_u8 = alloc<u8>(32usize) in br
    let mut acc_sum: u64 = 0u64
    let mut acc_xor: u64 = 0u64
    for i in start..end {
      let si: usize = (i & 63usize) * 32usize
      let pi: usize = ((i >> 6usize) & 63usize) * 32usize
      let sk_sl = &sks[si..(si + 32usize)]
      let pk_sl = &pks[pi..(pi + 32usize)]
      if sk_sl.len() >= 32usize && pk_sl.len() >= 32usize {
        if !x25519_dh_sc(shared, sk_sl, pk_sl, sc_i64, z_u8) {
          return 1i32
        }
      } else {
        return 1i32
      }
      let h: u64 = splitmix64(read_u64_le(shared, 0usize) ^ read_u64_le(shared, 24usize) ^ (i as u64))
      acc_sum = acc_sum + h
      acc_xor = acc_xor ^ h
    }
    res_out[0usize] = acc_sum
    res_out[1usize] = acc_xor
    return 0i32
  }
}

fn bench_ed25519_range(
  start: usize,
  end: usize,
  sks: &[u8],
  pks: &[u8],
  sha_k: &[u64],
  base_tbl: &[i64],
  bi_tbl: &[i64],
  res_out: &mut [u64]
) -> i32
  requires sha_k.len() >= 80usize && base_tbl.len() >= 256usize * 30usize && bi_tbl.len() >= 8usize * 40usize
{
  region br {
    let mut msg = alloc<u8>(64usize) in br
    let mut sig = alloc<u8>(64usize) in br
    let mut ws_i64 = alloc<i64>(1200usize) in br
    let mut ws_u64 = alloc<u64>(88usize) in br
    let mut ws_u8 = alloc<u8>(448usize) in br
    fill_det_bytes(msg, 64usize, 0x45443235u32, 0u32)
    let mut acc_sum: u64 = 0u64
    let mut acc_xor: u64 = 0u64
    for i in start..end {
      let ki: usize = (i & 63usize) * 32usize
      write_u32_le(msg, 0usize, i as u32)
      write_u32_le(msg, 4usize, fmix32(i as u32))
      let esk = &sks[ki..(ki + 32usize)]
      let epk = &pks[ki..(ki + 32usize)]
      if esk.len() >= 32usize && epk.len() >= 32usize {
        ed25519_sign_sc(sig, esk, epk, msg, 64usize, sha_k, base_tbl, ws_i64, ws_u64, ws_u8)
        if !ed25519_verify_sc(epk, msg, 64usize, sig, sha_k, bi_tbl, ws_i64, ws_u64, ws_u8) {
          return 1i32
        }
      } else {
        return 1i32
      }
      let h: u64 = splitmix64(read_u64_le(sig, 0usize) ^ read_u64_le(sig, 56usize) ^ (i as u64))
      acc_sum = acc_sum + h
      acc_xor = acc_xor ^ h
    }
    res_out[0usize] = acc_sum
    res_out[1usize] = acc_xor
    return 0i32
  }
}

fn bench_aead_range(
  start: usize,
  end: usize,
  keys: &[u8],
  pt_tpl: &[u8],
  res_out: &mut [u64]
) -> i32 {
  region br {
    let mut pt = alloc<u8>(4096usize) in br
    let mut ct = alloc<u8>(4096usize) in br
    let mut pt2 = alloc<u8>(4096usize) in br
    let mut nonce = alloc<u8>(12usize) in br
    let mut aad = alloc<u8>(16usize) in br
    let mut tag = alloc<u8>(16usize) in br
    let mut st_u64 = alloc<u64>(18usize) in br
    let mut scr_u8 = alloc<u8>(160usize) in br
    for k in 0usize..4096usize { pt[k] = pt_tpl[k] }
    fill_det_bytes(nonce, 12usize, 0x41454144u32, 1u32)
    fill_det_bytes(aad, 16usize, 0x41454144u32, 2u32)

    let mut acc_sum: u64 = 0u64
    let mut acc_xor: u64 = 0u64
    for i in start..end {
      let ki: usize = (i & 63usize) * 32usize
      let iu: u32 = i as u32
      write_u32_le(nonce, 0usize, iu)
      write_u32_le(aad, 0usize, iu)
      write_u32_le(pt, 0usize, iu)
      if !aead_encrypt_sc(&keys[ki..(ki + 32usize)], 32usize, nonce, 12usize, aad, 16usize, pt, 4096usize, ct, tag, st_u64, scr_u8) {
        return 1i32
      }
      if !aead_decrypt_sc(&keys[ki..(ki + 32usize)], 32usize, nonce, 12usize, aad, 16usize, ct, 4096usize, tag, 16usize, pt2, st_u64, scr_u8) {
        return 2i32
      }
      if read_u32_le(pt2, 0usize) != iu || pt2[4095usize] != pt[4095usize] {
        return 3i32
      }
      let h: u64 = splitmix64(read_u64_le(tag, 0usize) ^ read_u64_le(tag, 8usize) ^ (i as u64))
      acc_sum = acc_sum + h
      acc_xor = acc_xor ^ h
    }
    res_out[0usize] = acc_sum
    res_out[1usize] = acc_xor
    return 0i32
  }
}

fn fold_digest(sum: u64, x: u64) -> u64 {
  splitmix64(sum ^ (wrapping_mul(x, 0xbf58476d1ce4e5b9u64)))
}

fn run_bench(n_x25519: usize, n_ed25519: usize, n_aead: usize, jobs: usize, color: bool) -> i32 {
  region br {
    let mut sha_k = alloc<u64>(80usize) in br
    let mut base_tbl = alloc<i64>(256usize * 30usize) in br
    let mut bi_tbl = alloc<i64>(8usize * 40usize) in br
    sha512_init_k(sha_k)
    ed_build_tables(base_tbl, bi_tbl)

    let mut x_sks = alloc<u8>(64usize * 32usize) in br
    let mut x_pks = alloc<u8>(64usize * 32usize) in br
    let mut ed_sks = alloc<u8>(64usize * 32usize) in br
    let mut ed_pks = alloc<u8>(64usize * 32usize) in br
    let mut aead_keys = alloc<u8>(64usize * 32usize) in br
    let mut pt_tpl = alloc<u8>(4096usize) in br
    let mut peer_sk = alloc<u8>(32usize) in br

    for m in 0usize..64usize {
      let off: usize = m * 32usize
      fill_det_bytes(&mut x_sks[off..(off + 32usize)], 32usize, 0x58323535u32, m as u32)
      fill_det_bytes(peer_sk, 32usize, 0x50454552u32, m as u32)
      let xp_sl = &mut x_pks[off..(off + 32usize)]
      if xp_sl.len() >= 32usize {
        x25519_public_key(xp_sl, peer_sk)
      }
      fill_det_bytes(&mut ed_sks[off..(off + 32usize)], 32usize, 0x4544534bu32, m as u32)
      let ep_sl = &mut ed_pks[off..(off + 32usize)]
      let es_sl = &ed_sks[off..(off + 32usize)]
      if ep_sl.len() >= 32usize && es_sl.len() >= 32usize {
        ed25519_public_key_ctx(ep_sl, es_sl, sha_k, base_tbl)
      }
      fill_det_bytes(&mut aead_keys[off..(off + 32usize)], 32usize, 0x41454b59u32, m as u32)
    }
    fill_det_bytes(pt_tpl, 4096usize, 0x5054504cu32, 0u32)

    let n_tasks: usize = if jobs <= 1usize { 1usize } else { 480usize }
    let par_span: usize = if jobs <= 1usize { 1usize } else { n_tasks * 16usize }
    let mut c_sum = alloc<u64>(par_span) in br
    let mut c_xor = alloc<u64>(par_span) in br
    let mut c_err = alloc<i32>(par_span) in br

    // 1. X25519 bench
    let tx0: u64 = now_ns()
    if n_x25519 > 0usize {
      if jobs <= 1usize {
        let mut r2 = alloc<u64>(2usize) in br
        c_err[0usize] = bench_x25519_range(0usize, n_x25519, x_sks, x_pks, r2)
        c_sum[0usize] = r2[0usize]; c_xor[0usize] = r2[1usize]
      } else {
        #tile(480)
        par for c in 0usize..par_span {
          if (c & 15usize) == 0usize {
            let tid: usize = c >> 4usize
            let s: usize = (tid * n_x25519) / n_tasks
            let e: usize = ((tid + 1usize) * n_x25519) / n_tasks
            region cr {
              let mut r2 = alloc<u64>(2usize) in cr
              c_err[c] = bench_x25519_range(s, e, x_sks, x_pks, r2)
              c_sum[c] = r2[0usize]; c_xor[c] = r2[1usize]
            }
          }
        }
      }
    } else {
      for t in 0usize..n_tasks {
        let idx: usize = if jobs <= 1usize { 0usize } else { t * 16usize }
        c_sum[idx] = 0u64; c_xor[idx] = 0u64; c_err[idx] = 0i32
      }
    }
    let tx1: u64 = now_ns()
    let mut x_sum: u64 = 0u64
    let mut x_xor: u64 = 0u64
    for t in 0usize..n_tasks {
      let idx: usize = if jobs <= 1usize { 0usize } else { t * 16usize }
      if c_err[idx] != 0i32 { stderr_str("phase_nacl bench: x25519 error\n"); return 1i32 }
      x_sum = x_sum + c_sum[idx]; x_xor = x_xor ^ c_xor[idx]
    }
    let x_dig: u64 = fold_digest(x_sum, x_xor)

    // 2. Ed25519 sign+verify bench
    let te0: u64 = now_ns()
    if n_ed25519 > 0usize {
      if jobs <= 1usize {
        let mut r2 = alloc<u64>(2usize) in br
        c_err[0usize] = bench_ed25519_range(0usize, n_ed25519, ed_sks, ed_pks, sha_k, base_tbl, bi_tbl, r2)
        c_sum[0usize] = r2[0usize]; c_xor[0usize] = r2[1usize]
      } else {
        #tile(480)
        par for c in 0usize..par_span {
          if (c & 15usize) == 0usize {
            let tid: usize = c >> 4usize
            let s: usize = (tid * n_ed25519) / n_tasks
            let e: usize = ((tid + 1usize) * n_ed25519) / n_tasks
            region cr {
              let mut r2 = alloc<u64>(2usize) in cr
              c_err[c] = bench_ed25519_range(s, e, ed_sks, ed_pks, sha_k, base_tbl, bi_tbl, r2)
              c_sum[c] = r2[0usize]; c_xor[c] = r2[1usize]
            }
          }
        }
      }
    } else {
      for t in 0usize..n_tasks {
        let idx: usize = if jobs <= 1usize { 0usize } else { t * 16usize }
        c_sum[idx] = 0u64; c_xor[idx] = 0u64; c_err[idx] = 0i32
      }
    }
    let te1: u64 = now_ns()
    let mut e_sum: u64 = 0u64
    let mut e_xor: u64 = 0u64
    for t in 0usize..n_tasks {
      let idx: usize = if jobs <= 1usize { 0usize } else { t * 16usize }
      if c_err[idx] != 0i32 { stderr_str("phase_nacl bench: ed25519 error\n"); return 1i32 }
      e_sum = e_sum + c_sum[idx]; e_xor = e_xor ^ c_xor[idx]
    }
    let e_dig: u64 = fold_digest(e_sum, e_xor)

    // 3. ChaCha20-Poly1305 AEAD 4KiB encrypt+decrypt bench
    let ta0: u64 = now_ns()
    if n_aead > 0usize {
      if jobs <= 1usize {
        let mut r2 = alloc<u64>(2usize) in br
        c_err[0usize] = bench_aead_range(0usize, n_aead, aead_keys, pt_tpl, r2)
        c_sum[0usize] = r2[0usize]; c_xor[0usize] = r2[1usize]
      } else {
        #tile(480)
        par for c in 0usize..par_span {
          if (c & 15usize) == 0usize {
            let tid: usize = c >> 4usize
            let s: usize = (tid * n_aead) / n_tasks
            let e: usize = ((tid + 1usize) * n_aead) / n_tasks
            region cr {
              let mut r2 = alloc<u64>(2usize) in cr
              c_err[c] = bench_aead_range(s, e, aead_keys, pt_tpl, r2)
              c_sum[c] = r2[0usize]; c_xor[c] = r2[1usize]
            }
          }
        }
      }
    } else {
      for t in 0usize..n_tasks {
        let idx: usize = if jobs <= 1usize { 0usize } else { t * 16usize }
        c_sum[idx] = 0u64; c_xor[idx] = 0u64; c_err[idx] = 0i32
      }
    }
    let ta1: u64 = now_ns()
    let mut a_sum: u64 = 0u64
    let mut a_xor: u64 = 0u64
    for t in 0usize..n_tasks {
      let idx: usize = if jobs <= 1usize { 0usize } else { t * 16usize }
      if c_err[idx] != 0i32 { stderr_str("phase_nacl bench: aead error\n"); return 1i32 }
      a_sum = a_sum + c_sum[idx]; a_xor = a_xor ^ c_xor[idx]
    }
    let a_dig: u64 = fold_digest(a_sum, a_xor)

    let tot_dig: u64 = splitmix64(x_dig ^ splitmix64(e_dig ^ splitmix64(a_dig)))
    let x_ns: u64 = if tx1 > tx0 { tx1 - tx0 } else { 1u64 }
    let e_ns: u64 = if te1 > te0 { te1 - te0 } else { 1u64 }
    let a_ns: u64 = if ta1 > ta0 { ta1 - ta0 } else { 1u64 }
    let t_ns: u64 = x_ns + e_ns + a_ns

    stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;56;189;248m")
    stdout_str("PHASE_NACL BENCH"); stdout_esc(color, "[0m")
    stdout_str(" jobs="); stdout_u64(if jobs <= 1usize { 1u64 } else { jobs as u64 })
    stdout_str(" x25519="); stdout_u64(n_x25519 as u64)
    stdout_str(" ed25519="); stdout_u64(n_ed25519 as u64)
    stdout_str(" aead="); stdout_u64(n_aead as u64)
    stdout_str(" x25519_ms="); stdout_fixed2((x_ns + 5000u64) / 10000u64)
    stdout_str(" ed25519_ms="); stdout_fixed2((e_ns + 5000u64) / 10000u64)
    stdout_str(" aead_ms="); stdout_fixed2((a_ns + 5000u64) / 10000u64)
    stdout_str(" total_ms="); stdout_fixed2((t_ns + 5000u64) / 10000u64)
    stdout_str(" xdig="); stdout_hex_u64(x_dig)
    stdout_str(" edig="); stdout_hex_u64(e_dig)
    stdout_str(" adig="); stdout_hex_u64(a_dig)
    stdout_str(" digest="); stdout_hex_u64(tot_dig)
    stdout_str("\n")
    0i32
  }
}

// ============================================================================
// 9. CLI Entrypoint (0=ok, 1=crypto/input reject, 2=usage error on stderr)
// ============================================================================

fn print_help(color: bool) -> () {
  stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;168;85;247m")
  stdout_str("phase_nacl"); stdout_esc(color, "[0m")
  stdout_str(" - Pure-Phase Zero-Unsafe Modern Cryptographic Suite\n")
  stdout_str("RFC 7748 X25519 | RFC 8032 Ed25519 (SHA-512) | RFC 8439 ChaCha20-Poly1305 AEAD\n")
  stdout_str("NOTICE: NOT independently security-audited. Do not use for real secrets.\n\n")
  stdout_str("Usage:\n")
  stdout_str("  phase_nacl x25519-pub --sk <64-hex> [--no-color]\n")
  stdout_str("  phase_nacl x25519-dh --sk <64-hex> --pk <64-hex> [--no-color]\n")
  stdout_str("  phase_nacl ed25519-pub --sk <64-hex> [--no-color]\n")
  stdout_str("  phase_nacl ed25519-sign --sk <64-hex> --msg-hex <hex> [--no-color]\n")
  stdout_str("  phase_nacl ed25519-verify --pk <64-hex> --msg-hex <hex> --sig <128-hex> [--no-color]\n")
  stdout_str("  phase_nacl aead-encrypt --key <64-hex> --nonce <24-hex> [--aad-hex <hex>] --pt-hex <hex> [--no-color]\n")
  stdout_str("  phase_nacl aead-decrypt --key <64-hex> --nonce <24-hex> [--aad-hex <hex>] --ct-hex <hex> --tag <32-hex> [--no-color]\n")
  stdout_str("  phase_nacl selftest [--no-color]\n")
  stdout_str("  phase_nacl bench [--x25519 4096] [--ed25519 2048] [--aead 4096] [--jobs 1|15|par] [--no-color]\n")
}

fn main() -> i32 {
  region mr {
    let argc_i: i64 = cli_arg_count()
    let argc: usize = if argc_i < 0i64 { 0usize } else { argc_i as usize }
    let mut color: bool = !has_no_color_env()

    let mut tmp = alloc<u8>(65536usize) in mr
    let mut cmd = alloc<u8>(64usize) in mr
    let mut cmd_len: usize = 0usize

    let mut sk_hex = alloc<u8>(256usize) in mr; let mut sk_hlen: usize = 0usize; let mut has_sk: bool = false
    let mut pk_hex = alloc<u8>(256usize) in mr; let mut pk_hlen: usize = 0usize; let mut has_pk: bool = false
    let mut sig_hex = alloc<u8>(256usize) in mr; let mut sig_hlen: usize = 0usize; let mut has_sig: bool = false
    let mut key_hex = alloc<u8>(256usize) in mr; let mut key_hlen: usize = 0usize; let mut has_key: bool = false
    let mut nonce_hex = alloc<u8>(256usize) in mr; let mut nonce_hlen: usize = 0usize; let mut has_nonce: bool = false
    let mut tag_hex = alloc<u8>(256usize) in mr; let mut tag_hlen: usize = 0usize; let mut has_tag: bool = false
    let mut msg_hex = alloc<u8>(65537usize) in mr; let mut msg_hlen: usize = 0usize; let mut has_msg: bool = false
    let mut aad_hex = alloc<u8>(65537usize) in mr; let mut aad_hlen: usize = 0usize
    let mut pt_hex = alloc<u8>(65537usize) in mr; let mut pt_hlen: usize = 0usize; let mut has_pt: bool = false
    let mut ct_hex = alloc<u8>(65537usize) in mr; let mut ct_hlen: usize = 0usize; let mut has_ct: bool = false

    let mut n_x25519: usize = 4096usize
    let mut n_ed25519: usize = 2048usize
    let mut n_aead: usize = 4096usize
    let mut jobs: usize = 15usize
    let mut want_help: bool = false

    let mut ai: usize = 1usize
    while ai < argc {
      let n_i: i64 = cli_arg_bytes(ai, tmp)
      let n: usize = if n_i < 0i64 { 0usize } else { n_i as usize }
      if arg_eq(tmp, n, "--no-color") {
        color = false
      } else if arg_eq(tmp, n, "-h") || arg_eq(tmp, n, "--help") {
        want_help = true
      } else if arg_eq(tmp, n, "--sk") {
        if ai + 1usize >= argc { stderr_str("phase_nacl: --sk requires an argument\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, sk_hex)
        if vn < 0i64 || (vn as usize) >= 256usize { stderr_str("phase_nacl: invalid --sk\n"); return 2i32 }
        sk_hlen = vn as usize; has_sk = true
      } else if arg_eq(tmp, n, "--pk") {
        if ai + 1usize >= argc { stderr_str("phase_nacl: --pk requires an argument\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, pk_hex)
        if vn < 0i64 || (vn as usize) >= 256usize { stderr_str("phase_nacl: invalid --pk\n"); return 2i32 }
        pk_hlen = vn as usize; has_pk = true
      } else if arg_eq(tmp, n, "--sig") {
        if ai + 1usize >= argc { stderr_str("phase_nacl: --sig requires an argument\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, sig_hex)
        if vn < 0i64 || (vn as usize) >= 256usize { stderr_str("phase_nacl: invalid --sig\n"); return 2i32 }
        sig_hlen = vn as usize; has_sig = true
      } else if arg_eq(tmp, n, "--key") {
        if ai + 1usize >= argc { stderr_str("phase_nacl: --key requires an argument\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, key_hex)
        if vn < 0i64 || (vn as usize) >= 256usize { stderr_str("phase_nacl: invalid --key\n"); return 2i32 }
        key_hlen = vn as usize; has_key = true
      } else if arg_eq(tmp, n, "--nonce") {
        if ai + 1usize >= argc { stderr_str("phase_nacl: --nonce requires an argument\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, nonce_hex)
        if vn < 0i64 || (vn as usize) >= 256usize { stderr_str("phase_nacl: invalid --nonce\n"); return 2i32 }
        nonce_hlen = vn as usize; has_nonce = true
      } else if arg_eq(tmp, n, "--tag") {
        if ai + 1usize >= argc { stderr_str("phase_nacl: --tag requires an argument\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, tag_hex)
        if vn < 0i64 || (vn as usize) >= 256usize { stderr_str("phase_nacl: invalid --tag\n"); return 2i32 }
        tag_hlen = vn as usize; has_tag = true
      } else if arg_eq(tmp, n, "--msg-hex") {
        if ai + 1usize >= argc { stderr_str("phase_nacl: --msg-hex requires an argument\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, msg_hex)
        if vn < 0i64 || (vn as usize) > 65536usize { stderr_str("phase_nacl: invalid --msg-hex\n"); return 2i32 }
        msg_hlen = vn as usize; has_msg = true
      } else if arg_eq(tmp, n, "--aad-hex") {
        if ai + 1usize >= argc { stderr_str("phase_nacl: --aad-hex requires an argument\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, aad_hex)
        if vn < 0i64 || (vn as usize) > 65536usize { stderr_str("phase_nacl: invalid --aad-hex\n"); return 2i32 }
        aad_hlen = vn as usize
      } else if arg_eq(tmp, n, "--pt-hex") {
        if ai + 1usize >= argc { stderr_str("phase_nacl: --pt-hex requires an argument\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, pt_hex)
        if vn < 0i64 || (vn as usize) > 65536usize { stderr_str("phase_nacl: invalid --pt-hex\n"); return 2i32 }
        pt_hlen = vn as usize; has_pt = true
      } else if arg_eq(tmp, n, "--ct-hex") {
        if ai + 1usize >= argc { stderr_str("phase_nacl: --ct-hex requires an argument\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, ct_hex)
        if vn < 0i64 || (vn as usize) > 65536usize { stderr_str("phase_nacl: invalid --ct-hex\n"); return 2i32 }
        ct_hlen = vn as usize; has_ct = true
      } else if arg_eq(tmp, n, "--x25519") {
        if ai + 1usize >= argc { stderr_str("phase_nacl: --x25519 requires an integer\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, tmp)
        let pv: i64 = parse_u64_ascii(tmp, if vn < 0i64 { 0usize } else { vn as usize })
        if pv < 0i64 { stderr_str("phase_nacl: invalid --x25519 value\n"); return 2i32 }
        n_x25519 = pv as usize
      } else if arg_eq(tmp, n, "--ed25519") {
        if ai + 1usize >= argc { stderr_str("phase_nacl: --ed25519 requires an integer\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, tmp)
        let pv: i64 = parse_u64_ascii(tmp, if vn < 0i64 { 0usize } else { vn as usize })
        if pv < 0i64 { stderr_str("phase_nacl: invalid --ed25519 value\n"); return 2i32 }
        n_ed25519 = pv as usize
      } else if arg_eq(tmp, n, "--aead") {
        if ai + 1usize >= argc { stderr_str("phase_nacl: --aead requires an integer\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, tmp)
        let pv: i64 = parse_u64_ascii(tmp, if vn < 0i64 { 0usize } else { vn as usize })
        if pv < 0i64 { stderr_str("phase_nacl: invalid --aead value\n"); return 2i32 }
        n_aead = pv as usize
      } else if arg_eq(tmp, n, "--jobs") {
        if ai + 1usize >= argc { stderr_str("phase_nacl: --jobs requires 1..64 or par\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, tmp)
        let vnu: usize = if vn < 0i64 { 0usize } else { vn as usize }
        if arg_eq(tmp, vnu, "par") {
          jobs = 15usize
        } else {
          let pv: i64 = parse_u64_ascii(tmp, vnu)
          if pv <= 0i64 || pv > 64i64 { stderr_str("phase_nacl: --jobs must be 1..64\n"); return 2i32 }
          jobs = pv as usize
        }
      } else if n > 0usize && tmp[0usize] == 45u8 {
        stderr_str("phase_nacl: unknown flag\n")
        return 2i32
      } else if cmd_len == 0usize {
        if n > 63usize { stderr_str("phase_nacl: unknown command\n"); return 2i32 }
        for k in 0usize..n { cmd[k] = tmp[k] }
        cmd_len = n
      } else {
        stderr_str("phase_nacl: unexpected positional argument\n")
        return 2i32
      }
      ai = ai + 1usize
    }

    if want_help || cmd_len == 0usize {
      print_help(color)
      return 0i32
    }

    if arg_eq(cmd, cmd_len, "selftest") {
      return run_selftest(color)
    }

    if arg_eq(cmd, cmd_len, "bench") {
      return run_bench(n_x25519, n_ed25519, n_aead, jobs, color)
    }

    if arg_eq(cmd, cmd_len, "x25519-pub") {
      if !has_sk { stderr_str("phase_nacl x25519-pub: requires --sk <64-hex>\n"); return 2i32 }
      let mut sk = alloc<u8>(64usize) in mr
      let mut pk = alloc<u8>(32usize) in mr
      let n: i64 = decode_hex_strict(sk_hex, sk_hlen, sk, 64usize)
      if n != 32i64 { stderr_str("phase_nacl x25519-pub: --sk must be exactly 32 bytes (64 hex)\n"); return 1i32 }
      x25519_public_key(pk, sk)
      stdout_esc(color, "[38;2;34;211;238m"); stdout_str("pk="); stdout_esc(color, "[0m")
      stdout_hex_bytes(pk, 32usize); stdout_str("\n")
      return 0i32
    }

    if arg_eq(cmd, cmd_len, "x25519-dh") {
      if !has_sk || !has_pk { stderr_str("phase_nacl x25519-dh: requires --sk <64-hex> --pk <64-hex>\n"); return 2i32 }
      let mut sk = alloc<u8>(64usize) in mr
      let mut pk = alloc<u8>(64usize) in mr
      let mut ss = alloc<u8>(32usize) in mr
      if decode_hex_strict(sk_hex, sk_hlen, sk, 64usize) != 32i64 {
        stderr_str("phase_nacl x25519-dh: --sk must be exactly 32 bytes\n"); return 1i32
      }
      if decode_hex_strict(pk_hex, pk_hlen, pk, 64usize) != 32i64 {
        stderr_str("phase_nacl x25519-dh: --pk must be exactly 32 bytes\n"); return 1i32
      }
      if !x25519_dh(ss, sk, pk) {
        stderr_str("phase_nacl x25519-dh: REJECTED low-order peer point (all-zero shared secret)\n")
        return 1i32
      }
      stdout_esc(color, "[38;2;34;211;238m"); stdout_str("shared="); stdout_esc(color, "[0m")
      stdout_hex_bytes(ss, 32usize); stdout_str("\n")
      return 0i32
    }

    if arg_eq(cmd, cmd_len, "ed25519-pub") {
      if !has_sk { stderr_str("phase_nacl ed25519-pub: requires --sk <64-hex>\n"); return 2i32 }
      let mut sk = alloc<u8>(64usize) in mr
      let mut pk = alloc<u8>(32usize) in mr
      if decode_hex_strict(sk_hex, sk_hlen, sk, 64usize) != 32i64 {
        stderr_str("phase_nacl ed25519-pub: --sk must be exactly 32 bytes\n"); return 1i32
      }
      let mut sha_k = alloc<u64>(80usize) in mr
      let mut base_tbl = alloc<i64>(256usize * 30usize) in mr
      let mut bi_tbl = alloc<i64>(8usize * 40usize) in mr
      sha512_init_k(sha_k)
      ed_build_tables(base_tbl, bi_tbl)
      ed25519_public_key_ctx(pk, sk, sha_k, base_tbl)
      stdout_esc(color, "[38;2;34;211;238m"); stdout_str("pk="); stdout_esc(color, "[0m")
      stdout_hex_bytes(pk, 32usize); stdout_str("\n")
      return 0i32
    }

    if arg_eq(cmd, cmd_len, "ed25519-sign") {
      if !has_sk || !has_msg { stderr_str("phase_nacl ed25519-sign: requires --sk <64-hex> --msg-hex <hex>\n"); return 2i32 }
      let mut sk = alloc<u8>(64usize) in mr
      let mut pk = alloc<u8>(32usize) in mr
      let mut sig = alloc<u8>(64usize) in mr
      let mut msg = alloc<u8>(32768usize) in mr
      if decode_hex_strict(sk_hex, sk_hlen, sk, 64usize) != 32i64 {
        stderr_str("phase_nacl ed25519-sign: --sk must be exactly 32 bytes\n"); return 1i32
      }
      let mlen: i64 = decode_hex_strict(msg_hex, msg_hlen, msg, 32768usize)
      if mlen < 0i64 { stderr_str("phase_nacl ed25519-sign: invalid --msg-hex\n"); return 1i32 }
      let mut sha_k = alloc<u64>(80usize) in mr
      let mut base_tbl = alloc<i64>(256usize * 30usize) in mr
      let mut bi_tbl = alloc<i64>(8usize * 40usize) in mr
      sha512_init_k(sha_k)
      ed_build_tables(base_tbl, bi_tbl)
      ed25519_public_key_ctx(pk, sk, sha_k, base_tbl)
      let mlen_u: usize = mlen as usize
      if mlen_u <= msg.len() {
        ed25519_sign_ctx(sig, sk, pk, msg, mlen_u, sha_k, base_tbl)
      } else {
        stderr_str("phase_nacl ed25519-sign: message length exceeds buffer\n")
        return 1i32
      }
      stdout_esc(color, "[38;2;56;189;248m"); stdout_str("pk="); stdout_esc(color, "[0m")
      stdout_hex_bytes(pk, 32usize)
      stdout_str(" ")
      stdout_esc(color, "[38;2;34;211;238m"); stdout_str("sig="); stdout_esc(color, "[0m")
      stdout_hex_bytes(sig, 64usize); stdout_str("\n")
      return 0i32
    }

    if arg_eq(cmd, cmd_len, "ed25519-verify") {
      if !has_pk || !has_msg || !has_sig {
        stderr_str("phase_nacl ed25519-verify: requires --pk <64-hex> --msg-hex <hex> --sig <128-hex>\n")
        return 2i32
      }
      let mut pk = alloc<u8>(64usize) in mr
      let mut sig = alloc<u8>(128usize) in mr
      let mut msg = alloc<u8>(32768usize) in mr
      if decode_hex_strict(pk_hex, pk_hlen, pk, 64usize) != 32i64 {
        stderr_str("phase_nacl ed25519-verify: --pk must be exactly 32 bytes\n"); return 1i32
      }
      if decode_hex_strict(sig_hex, sig_hlen, sig, 128usize) != 64i64 {
        stderr_str("phase_nacl ed25519-verify: --sig must be exactly 64 bytes\n"); return 1i32
      }
      let mlen: i64 = decode_hex_strict(msg_hex, msg_hlen, msg, 32768usize)
      if mlen < 0i64 { stderr_str("phase_nacl ed25519-verify: invalid --msg-hex\n"); return 1i32 }
      let mut sha_k = alloc<u64>(80usize) in mr
      let mut base_tbl = alloc<i64>(256usize * 30usize) in mr
      let mut bi_tbl = alloc<i64>(8usize * 40usize) in mr
      sha512_init_k(sha_k)
      ed_build_tables(base_tbl, bi_tbl)
      let mlen_u: usize = mlen as usize
      if mlen_u > msg.len() {
        stderr_str("phase_nacl ed25519-verify: message length exceeds buffer\n")
        return 1i32
      }
      if !ed25519_verify_ctx(pk, msg, mlen_u, sig, sha_k, bi_tbl) {
        stderr_str("phase_nacl ed25519-verify: INVALID signature\n")
        return 1i32
      }
      stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;34;211;238m")
      stdout_str("VALID"); stdout_esc(color, "[0m"); stdout_str("\n")
      return 0i32
    }

    if arg_eq(cmd, cmd_len, "aead-encrypt") {
      if !has_key || !has_nonce || !has_pt {
        stderr_str("phase_nacl aead-encrypt: requires --key <64-hex> --nonce <24-hex> --pt-hex <hex>\n")
        return 2i32
      }
      let mut key = alloc<u8>(64usize) in mr
      let mut nonce = alloc<u8>(64usize) in mr
      let mut aad = alloc<u8>(32768usize) in mr
      let mut pt = alloc<u8>(32768usize) in mr
      let mut ct = alloc<u8>(32768usize) in mr
      let mut tag = alloc<u8>(16usize) in mr
      if decode_hex_strict(key_hex, key_hlen, key, 64usize) != 32i64 {
        stderr_str("phase_nacl aead-encrypt: --key must be exactly 32 bytes\n"); return 1i32
      }
      if decode_hex_strict(nonce_hex, nonce_hlen, nonce, 64usize) != 12i64 {
        stderr_str("phase_nacl aead-encrypt: --nonce must be exactly 12 bytes\n"); return 1i32
      }
      let alen: i64 = decode_hex_strict(aad_hex, aad_hlen, aad, 32768usize)
      let plen: i64 = decode_hex_strict(pt_hex, pt_hlen, pt, 32768usize)
      if alen < 0i64 || plen < 0i64 { stderr_str("phase_nacl aead-encrypt: invalid hex payload\n"); return 1i32 }
      if !aead_encrypt(key, 32usize, nonce, 12usize, aad, alen as usize, pt, plen as usize, ct, tag) {
        stderr_str("phase_nacl aead-encrypt: encryption failed\n"); return 1i32
      }
      stdout_esc(color, "[38;2;56;189;248m"); stdout_str("ct="); stdout_esc(color, "[0m")
      stdout_hex_bytes(ct, plen as usize)
      stdout_str(" ")
      stdout_esc(color, "[38;2;34;211;238m"); stdout_str("tag="); stdout_esc(color, "[0m")
      stdout_hex_bytes(tag, 16usize); stdout_str("\n")
      return 0i32
    }

    if arg_eq(cmd, cmd_len, "aead-decrypt") {
      if !has_key || !has_nonce || !has_ct || !has_tag {
        stderr_str("phase_nacl aead-decrypt: requires --key <64-hex> --nonce <24-hex> --ct-hex <hex> --tag <32-hex>\n")
        return 2i32
      }
      let mut key = alloc<u8>(64usize) in mr
      let mut nonce = alloc<u8>(64usize) in mr
      let mut aad = alloc<u8>(32768usize) in mr
      let mut ct = alloc<u8>(32768usize) in mr
      let mut tag = alloc<u8>(64usize) in mr
      let mut pt = alloc<u8>(32768usize) in mr
      if decode_hex_strict(key_hex, key_hlen, key, 64usize) != 32i64 {
        stderr_str("phase_nacl aead-decrypt: --key must be exactly 32 bytes\n"); return 1i32
      }
      if decode_hex_strict(nonce_hex, nonce_hlen, nonce, 64usize) != 12i64 {
        stderr_str("phase_nacl aead-decrypt: --nonce must be exactly 12 bytes\n"); return 1i32
      }
      if decode_hex_strict(tag_hex, tag_hlen, tag, 64usize) != 16i64 {
        stderr_str("phase_nacl aead-decrypt: --tag must be exactly 16 bytes\n"); return 1i32
      }
      let alen: i64 = decode_hex_strict(aad_hex, aad_hlen, aad, 32768usize)
      let clen: i64 = decode_hex_strict(ct_hex, ct_hlen, ct, 32768usize)
      if alen < 0i64 || clen < 0i64 { stderr_str("phase_nacl aead-decrypt: invalid hex payload\n"); return 1i32 }
      if !aead_decrypt(key, 32usize, nonce, 12usize, aad, alen as usize, ct, clen as usize, tag, 16usize, pt) {
        stderr_str("phase_nacl aead-decrypt: AUTHENTICATION FAILED (bad tag, zero plaintext leaked)\n")
        return 1i32
      }
      stdout_esc(color, "[38;2;34;211;238m"); stdout_str("pt="); stdout_esc(color, "[0m")
      stdout_hex_bytes(pt, clen as usize); stdout_str("\n")
      return 0i32
    }

    stderr_str("phase_nacl: unknown command (try --help)\n")
    2i32
  }
}
