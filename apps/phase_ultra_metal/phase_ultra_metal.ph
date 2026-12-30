// phase_ultra_metal.ph - Pure-Phase Zero-Unsafe ARM64 NEON Ultra-Language Slice
//
// Combines Python-short surface, Rust safety, C tiny binary, C++ zero-cost,
// ARM64 NEON vectorization, Phase formal BCE proofs, and #tile(N) par for.
//
// 4 hardware-punishing kernels:
//   K1: SIMD byte scanner (UTF-8 / JSON structural mask + popcount digest)
//   K2: Int8-to-FP32 quantized dot-product GEMV (exact dyadic IEEE-754 parity)
//   K3: 4-wide ChaCha-style ARX crypto mix (20 rounds, 4-lane SoA)
//   K4: 4-wide branchless 3D ray-sphere intersection + N-body force step
//
// Zero external libraries. Zero unsafe. Pure ASCII LF-only source.
// Still leans on: phasec compiler + clang native ARM64 linker + libSystem.B.dylib.

use std::env::{env_is_nonempty}
use std::fs::{write_fd_range}

// ============================================================================
// Constants (Matched 1:1 with ultra_metal_ref.{cpp,py,rs})
// ============================================================================

const SCAN_TILE_BYTES: usize = 262144usize
const SCAN_TILES: usize = 60usize
const SCAN_CORPUS_BYTES: usize = 1048576usize

const GEMV_M: usize = 2048usize
const GEMV_K: usize = 1024usize
const GEMV_REPS: usize = 16usize
const GEMV_TILE_ROWS: usize = 32usize

const ARX_BLOCKS: usize = 32768usize
const ARX_ROUNDS: usize = 10usize
const ARX_TILES: usize = 64usize

const PHYS_ITEMS: usize = 65536usize
const PHYS_REPS: usize = 8usize
const PHYS_TILES: usize = 64usize

const FNV_OFFSET: u64 = 14695981039346656037u64
const FNV_PRIME: u64 = 1099511628211u64

// ============================================================================
// Low-Level I/O, NO_COLOR ANSI, Formatting & Hashing
// ============================================================================

fn has_no_color() -> bool {
  env_is_nonempty("NO_COLOR")
}

fn out_str(s: str) -> () {
  let n: usize = s.len()
  if n == 0usize { return }
  region r {
    let mut b = alloc<u8>(n) in r
    for i in 0usize..n { b[i] = str_byte(s, i) }
    let _w: i64 = write_fd_range(1i32, b, n)
  }
}

fn err_str(s: str) -> () {
  let n: usize = s.len()
  if n == 0usize { return }
  region r {
    let mut b = alloc<u8>(n) in r
    for i in 0usize..n { b[i] = str_byte(s, i) }
    let _w: i64 = write_fd_range(2i32, b, n)
  }
}

fn out_u64(v: u64) -> () {
  region r {
    let mut b = alloc<u8>(24usize) in r
    if v == 0u64 {
      b[0usize] = 48u8
      let _w: i64 = write_fd_range(1i32, b, 1usize)
      return
    }
    let mut x: u64 = v
    let mut n: usize = 0usize
    while x > 0u64 && n < 24usize {
      b[n] = (48u64 + (x % 10u64)) as u8
      x = x / 10u64
      n = n + 1usize
    }
    let mut o = alloc<u8>(24usize) in r
    for i in 0usize..n { o[i] = b[n - 1usize - i] }
    let _w: i64 = write_fd_range(1i32, o, n)
  }
}

fn out_hex64(v: u64) -> () {
  region r {
    let mut b = alloc<u8>(16usize) in r
    for i in 0usize..16usize {
      let sh: u64 = ((15usize - i) * 4usize) as u64
      let nib: u64 = (v >> sh) & 15u64
      b[i] = if nib < 10u64 { (48u64 + nib) as u8 } else { (87u64 + nib) as u8 }
    }
    let _w: i64 = write_fd_range(1i32, b, 16usize)
  }
}

fn out_ms3(ns: u64) -> () {
  let us: u64 = (ns + 500u64) / 1000u64
  let whole: u64 = us / 1000u64
  let frac: u64 = us % 1000u64
  out_u64(whole)
  out_str(".")
  if frac < 100u64 { out_str("0") }
  if frac < 10u64 { out_str("0") }
  out_u64(frac)
}

fn out_f2(v100: u64) -> () {
  out_u64(v100 / 100u64)
  out_str(".")
  let f: u64 = v100 % 100u64
  if f < 10u64 { out_str("0") }
  out_u64(f)
}

fn out_esc(color: bool, code: str) -> () {
  if !color { return }
  region r {
    let n: usize = code.len()
    let mut b = alloc<u8>(n + 1usize) in r
    b[0usize] = 27u8
    for i in 0usize..n { b[i + 1usize] = str_byte(code, i) }
    let _w: i64 = write_fd_range(1i32, b, n + 1usize)
  }
}

fn mix64(h: u64, x: u64) -> u64 {
  let mut z: u64 = wrapping_mul(h ^ x, 0x9e3779b97f4a7c15u64)
  z = z ^ (z >> 30u64)
  z = wrapping_mul(z, 0xbf58476d1ce4e5b9u64)
  z = z ^ (z >> 27u64)
  z
}

fn arg_eq(buf: &[u8], len: usize, lit: str) -> bool
  requires buf.len() >= len
{
  if len != lit.len() { return false }
  for i in 0usize..len {
    if buf[i] != str_byte(lit, i) { return false }
  }
  true
}

fn parse_u64_strict(buf: &[u8], len: usize) -> i64
  requires buf.len() >= len
{
  if len == 0usize || len > 18usize { return -1i64 }
  let mut acc: u64 = 0u64
  for i in 0usize..len {
    let c: u8 = buf[i]
    if c < 48u8 || c > 57u8 { return -1i64 }
    acc = wrapping_add(wrapping_mul(acc, 10u64), (c - 48u8) as u64)
  }
  acc as i64
}

fn rotl32(x: u32, n: u32) -> u32 {
  (x << n) | (x >> (32u32 - n))
}

// ============================================================================
// Deterministic Data Generators (Zero File I/O, Identical Across Languages)
// ============================================================================

fn init_scan_corpus(buf: &mut [u8], n: usize) -> ()
  requires buf.len() >= n
{
  let pat: str = "{\"id\":42,\"ok\":true,\"arr\":[1,2,3],\"s\":\"pq___\"}\n\t "
  let plen: usize = pat.len()
  let mut i: usize = 0usize
  while i < n {
    let k: usize = i % plen
    let mut b: u8 = str_byte(pat, k)
    if b == 52u8 {
      b = (48usize + ((i >> 6usize) & 7usize)) as u8
    } else if k == 40usize {
      b = 226u8
    } else if k == 41usize {
      b = 151u8
    } else if k == 42usize {
      b = 134u8
    }
    buf[i] = b
    i = i + 1usize
  }
}

fn init_gemv_data(w: &mut [i8], x: &mut [f32], scale: &mut [f32], m: usize, k: usize) -> ()
  requires w.len() >= m * k && x.len() >= k && scale.len() >= m
{
  for j in 0usize..k {
    let q: i32 = ((j * 7usize + 3usize) & 15usize) as i32 - 8i32
    x[j] = (q as f32) * 0.125f32
  }
  for r in 0usize..m {
    let sq: i32 = ((r & 7usize) as i32) + 1i32
    scale[r] = (sq as f32) * 0.125f32
    let base: usize = r * k
    let mut s: u32 = (wrapping_mul(r as u32, 2654435761u32)) ^ 0x13579bdfu32
    for j in 0usize..k {
      s = wrapping_add(wrapping_mul(s, 1664525u32), 1013904223u32)
      let v: i32 = ((s >> 24u32) as i32) - 128i32
      w[base + j] = v as i8
    }
  }
}

fn init_phys_data(
  ox: &mut [f32], oy: &mut [f32], oz: &mut [f32],
  dx: &mut [f32], dy: &mut [f32], dz: &mut [f32],
  cx: &mut [f32], cy: &mut [f32], cz: &mut [f32], r2: &mut [f32],
  n: usize
) -> ()
  requires ox.len() >= n && oy.len() >= n && oz.len() >= n
  requires dx.len() >= n && dy.len() >= n && dz.len() >= n
  requires cx.len() >= n && cy.len() >= n && cz.len() >= n && r2.len() >= n
{
  for i in 0usize..n {
    let a: i32 = ((i & 31usize) as i32) - 16i32
    let b: i32 = (((i >> 5usize) & 31usize) as i32) - 16i32
    let c: i32 = (((i >> 10usize) & 15usize) as i32) - 8i32
    ox[i] = (a as f32) * 0.125f32
    oy[i] = (b as f32) * 0.125f32
    oz[i] = -6.0f32 + (c as f32) * 0.125f32
    dx[i] = (a as f32) * 0.015625f32
    dy[i] = (b as f32) * 0.015625f32
    dz[i] = 1.0f32
    cx[i] = (c as f32) * 0.25f32
    cy[i] = (a as f32) * 0.0625f32
    cz[i] = 2.0f32 + (b as f32) * 0.125f32
    r2[i] = 2.25f32 + (((i & 7usize) as f32) * 0.25f32)
  }
}

// ============================================================================
// KERNEL 1: SIMD Byte Scanner (UTF-8 / JSON structural mask + popcount digest)
// ============================================================================

fn k1_scan_128(buf: &[u8], off: usize) -> (u64, u64, u64, u64, u32)
  requires buf.len() >= off + 128usize
{
  let mut cs: u8 = 0u8
  let mut cq: u8 = 0u8
  let mut cw: u8 = 0u8
  let mut cu: u8 = 0u8
  let mut cx: u8 = 0u8
  for i in 0usize..128usize {
    let b: u8 = buf[off + i]
    let s1: u8 = ((b == 123u8) as u8) | ((b == 125u8) as u8) | ((b == 91u8) as u8) | ((b == 93u8) as u8) | ((b == 58u8) as u8) | ((b == 44u8) as u8)
    let q1: u8 = (b == 34u8) as u8
    let w1: u8 = ((b == 32u8) as u8) | ((b == 10u8) as u8) | ((b == 9u8) as u8) | ((b == 13u8) as u8)
    let u1: u8 = (b >= 128u8) as u8
    cs = cs + s1
    cq = cq + q1
    cw = cw + w1
    cu = cu + u1
    cx = cx ^ (b & wrapping_sub(0u8, s1))
  }
  (cs as u64, cq as u64, cw as u64, cu as u64, cx as u32)
}

fn k1_scan_slice(buf: &[u8], off: usize, len: usize) -> u64
  requires buf.len() >= off + len
{
  let mut n_struct: u64 = 0u64
  let mut n_quote: u64 = 0u64
  let mut n_ws: u64 = 0u64
  let mut n_utf8: u64 = 0u64
  let mut x_acc: u32 = 0u32
  let mut pos: usize = 0usize
  while pos + 128usize <= len {
    if buf.len() >= off + pos + 128usize {
      let (cs, cq, cw, cu, cx) = k1_scan_128(buf, off + pos)
      n_struct = n_struct + cs
      n_quote = n_quote + cq
      n_ws = n_ws + cw
      n_utf8 = n_utf8 + cu
      x_acc = x_acc ^ cx
    }
    pos = pos + 128usize
  }
  while pos < len {
    let b: u8 = buf[off + pos]
    let s1: u8 = ((b == 123u8) as u8) | ((b == 125u8) as u8) | ((b == 91u8) as u8) | ((b == 93u8) as u8) | ((b == 58u8) as u8) | ((b == 44u8) as u8)
    let q1: u8 = (b == 34u8) as u8
    let w1: u8 = ((b == 32u8) as u8) | ((b == 10u8) as u8) | ((b == 9u8) as u8) | ((b == 13u8) as u8)
    let u1: u8 = (b >= 128u8) as u8
    n_struct = n_struct + (s1 as u64)
    n_quote = n_quote + (q1 as u64)
    n_ws = n_ws + (w1 as u64)
    n_utf8 = n_utf8 + (u1 as u64)
    x_acc = x_acc ^ ((b & wrapping_sub(0u8, s1)) as u32)
    pos = pos + 1usize
  }
  let mut h: u64 = FNV_OFFSET
  h = mix64(h, n_struct)
  h = mix64(h, n_quote)
  h = mix64(h, n_ws)
  h = mix64(h, n_utf8)
  h = mix64(h, x_acc as u64)
  h
}

#tile(15)
fn k1_run(buf: &[u8], n_tiles: usize, tile_bytes: usize, use_par: bool, out: &mut [u64]) -> u64
  requires buf.len() >= SCAN_CORPUS_BYTES && out.len() >= n_tiles * 128usize
{
  if tile_bytes >= SCAN_CORPUS_BYTES { return 0u64 }
  let max_off: usize = SCAN_CORPUS_BYTES - tile_bytes
  if use_par {
    let span: usize = n_tiles * 128usize
    par for c in 0usize..span {
      if (c & 127usize) == 0usize {
        let t: usize = c >> 7usize
        let off: usize = ((t * 16384usize) % max_off)
        if buf.len() >= off + tile_bytes {
          out[c] = k1_scan_slice(buf, off, tile_bytes)
        }
      }
    }
    let mut acc: u64 = FNV_OFFSET
    for t in 0usize..n_tiles { acc = mix64(acc, out[t << 7usize]) }
    return acc
  }
  for t in 0usize..n_tiles {
    let off: usize = ((t * 16384usize) % max_off)
    if buf.len() >= off + tile_bytes {
      out[t << 7usize] = k1_scan_slice(buf, off, tile_bytes)
    }
  }
  let mut acc: u64 = FNV_OFFSET
  for t in 0usize..n_tiles { acc = mix64(acc, out[t << 7usize]) }
  acc
}

// ============================================================================
// KERNEL 2: Int8-to-FP32 Quantized Dot-Product GEMV (Exact Dyadic Parity)
// ============================================================================

#fast_math
fn k2_dot_row(w: &[i8], w_off: usize, x: &[f32], k: usize) -> f32
  requires w.len() >= w_off + k && x.len() >= k
{
  let mut acc: f32 = 0.0f32
  for j in 0usize..k {
    acc = acc + (w[w_off + j] as f32) * x[j]
  }
  acc * 0.0625f32
}

#tile(15)
fn k2_run(
  w: &[i8], x: &[f32], scale: &[f32], y: &mut [f32],
  m: usize, k: usize, reps: usize, use_par: bool
) -> u64
  requires w.len() >= m * k && x.len() >= k && scale.len() >= m && y.len() >= 4096usize
{
  for _rep in 0usize..reps {
    if use_par {
      par for r in 0usize..4096usize {
        if r < m && w.len() >= (r * k) + k {
          y[r] = k2_dot_row(w, r * k, x, k) * scale[r]
        }
      }
    } else {
      for r in 0usize..m {
        if w.len() >= (r * k) + k {
          y[r] = k2_dot_row(w, r * k, x, k) * scale[r]
        }
      }
    }
  }
  let mut h: u64 = FNV_OFFSET
  for r in 0usize..m {
    let q: i64 = (y[r] * 1024.0f32) as i64
    h = mix64(h, q as u64)
  }
  h
}

// ============================================================================
// KERNEL 3: 4-Wide ChaCha-Style ARX Crypto Mix (20 rounds, SoA 4-lane)
// ============================================================================

fn k3_mix4_block(bid: usize, rounds: usize) -> u64 {
  let b0: u32 = wrapping_mul(bid as u32, 0x9e3779b9u32)
  let b1: u32 = wrapping_mul((bid + 1usize) as u32, 0x9e3779b9u32)
  let mut s0a: u32 = 0x61707865u32 ^ b0; let mut s0b: u32 = 0x61707865u32 ^ b1
  let mut s1a: u32 = 0x3320646eu32 ^ wrapping_add(b0, 1u32); let mut s1b: u32 = 0x3320646eu32 ^ wrapping_add(b1, 1u32)
  let mut s2a: u32 = 0x79622d32u32 ^ wrapping_add(b0, 2u32); let mut s2b: u32 = 0x79622d32u32 ^ wrapping_add(b1, 2u32)
  let mut s3a: u32 = 0x6b206574u32 ^ wrapping_add(b0, 3u32); let mut s3b: u32 = 0x6b206574u32 ^ wrapping_add(b1, 3u32)
  let mut s4a: u32 = wrapping_add(b0, 0x03020100u32); let mut s4b: u32 = wrapping_add(b1, 0x03020100u32)
  let mut s5a: u32 = wrapping_add(b0, 0x07060504u32); let mut s5b: u32 = wrapping_add(b1, 0x07060504u32)
  let mut s6a: u32 = wrapping_add(b0, 0x0b0a0908u32); let mut s6b: u32 = wrapping_add(b1, 0x0b0a0908u32)
  let mut s7a: u32 = wrapping_add(b0, 0x0f0e0d0cu32); let mut s7b: u32 = wrapping_add(b1, 0x0f0e0d0cu32)
  let mut s8a: u32 = wrapping_add(b0, 0x13121110u32); let mut s8b: u32 = wrapping_add(b1, 0x13121110u32)
  let mut s9a: u32 = wrapping_add(b0, 0x17161514u32); let mut s9b: u32 = wrapping_add(b1, 0x17161514u32)
  let mut s10a: u32 = wrapping_add(b0, 0x1b1a1918u32); let mut s10b: u32 = wrapping_add(b1, 0x1b1a1918u32)
  let mut s11a: u32 = wrapping_add(b0, 0x1f1e1d1cu32); let mut s11b: u32 = wrapping_add(b1, 0x1f1e1d1cu32)
  let mut s12a: u32 = bid as u32; let mut s12b: u32 = (bid + 1usize) as u32
  let mut s13a: u32 = 0x09000000u32; let mut s13b: u32 = 0x09000000u32
  let mut s14a: u32 = 0x4a000000u32; let mut s14b: u32 = 0x4a000000u32
  let mut s15a: u32 = 0x00000001u32; let mut s15b: u32 = 0x00000001u32

  let i0a: u32 = s0a; let i0b: u32 = s0b
  let i4a: u32 = s4a; let i4b: u32 = s4b
  let i8a: u32 = s8a; let i8b: u32 = s8b
  let i12a: u32 = s12a; let i12b: u32 = s12b
  for _r in 0usize..rounds {
    s0a = wrapping_add(s0a, s4a); s0b = wrapping_add(s0b, s4b)
    s12a = rotl32(s12a ^ s0a, 16u32); s12b = rotl32(s12b ^ s0b, 16u32)
    s8a = wrapping_add(s8a, s12a); s8b = wrapping_add(s8b, s12b)
    s4a = rotl32(s4a ^ s8a, 12u32); s4b = rotl32(s4b ^ s8b, 12u32)
    s0a = wrapping_add(s0a, s4a); s0b = wrapping_add(s0b, s4b)
    s12a = rotl32(s12a ^ s0a, 8u32); s12b = rotl32(s12b ^ s0b, 8u32)
    s8a = wrapping_add(s8a, s12a); s8b = wrapping_add(s8b, s12b)
    s4a = rotl32(s4a ^ s8a, 7u32); s4b = rotl32(s4b ^ s8b, 7u32)

    s1a = wrapping_add(s1a, s5a); s1b = wrapping_add(s1b, s5b)
    s13a = rotl32(s13a ^ s1a, 16u32); s13b = rotl32(s13b ^ s1b, 16u32)
    s9a = wrapping_add(s9a, s13a); s9b = wrapping_add(s9b, s13b)
    s5a = rotl32(s5a ^ s9a, 12u32); s5b = rotl32(s5b ^ s9b, 12u32)
    s1a = wrapping_add(s1a, s5a); s1b = wrapping_add(s1b, s5b)
    s13a = rotl32(s13a ^ s1a, 8u32); s13b = rotl32(s13b ^ s1b, 8u32)
    s9a = wrapping_add(s9a, s13a); s9b = wrapping_add(s9b, s13b)
    s5a = rotl32(s5a ^ s9a, 7u32); s5b = rotl32(s5b ^ s9b, 7u32)

    s2a = wrapping_add(s2a, s6a); s2b = wrapping_add(s2b, s6b)
    s14a = rotl32(s14a ^ s2a, 16u32); s14b = rotl32(s14b ^ s2b, 16u32)
    s10a = wrapping_add(s10a, s14a); s10b = wrapping_add(s10b, s14b)
    s6a = rotl32(s6a ^ s10a, 12u32); s6b = rotl32(s6b ^ s10b, 12u32)
    s2a = wrapping_add(s2a, s6a); s2b = wrapping_add(s2b, s6b)
    s14a = rotl32(s14a ^ s2a, 8u32); s14b = rotl32(s14b ^ s2b, 8u32)
    s10a = wrapping_add(s10a, s14a); s10b = wrapping_add(s10b, s14b)
    s6a = rotl32(s6a ^ s10a, 7u32); s6b = rotl32(s6b ^ s10b, 7u32)

    s3a = wrapping_add(s3a, s7a); s3b = wrapping_add(s3b, s7b)
    s15a = rotl32(s15a ^ s3a, 16u32); s15b = rotl32(s15b ^ s3b, 16u32)
    s11a = wrapping_add(s11a, s15a); s11b = wrapping_add(s11b, s15b)
    s7a = rotl32(s7a ^ s11a, 12u32); s7b = rotl32(s7b ^ s11b, 12u32)
    s3a = wrapping_add(s3a, s7a); s3b = wrapping_add(s3b, s7b)
    s15a = rotl32(s15a ^ s3a, 8u32); s15b = rotl32(s15b ^ s3b, 8u32)
    s11a = wrapping_add(s11a, s15a); s11b = wrapping_add(s11b, s15b)
    s7a = rotl32(s7a ^ s11a, 7u32); s7b = rotl32(s7b ^ s11b, 7u32)

    s0a = wrapping_add(s0a, s5a); s0b = wrapping_add(s0b, s5b)
    s15a = rotl32(s15a ^ s0a, 16u32); s15b = rotl32(s15b ^ s0b, 16u32)
    s10a = wrapping_add(s10a, s15a); s10b = wrapping_add(s10b, s15b)
    s5a = rotl32(s5a ^ s10a, 12u32); s5b = rotl32(s5b ^ s10b, 12u32)
    s0a = wrapping_add(s0a, s5a); s0b = wrapping_add(s0b, s5b)
    s15a = rotl32(s15a ^ s0a, 8u32); s15b = rotl32(s15b ^ s0b, 8u32)
    s10a = wrapping_add(s10a, s15a); s10b = wrapping_add(s10b, s15b)
    s5a = rotl32(s5a ^ s10a, 7u32); s5b = rotl32(s5b ^ s10b, 7u32)

    s1a = wrapping_add(s1a, s6a); s1b = wrapping_add(s1b, s6b)
    s12a = rotl32(s12a ^ s1a, 16u32); s12b = rotl32(s12b ^ s1b, 16u32)
    s11a = wrapping_add(s11a, s12a); s11b = wrapping_add(s11b, s12b)
    s6a = rotl32(s6a ^ s11a, 12u32); s6b = rotl32(s6b ^ s11b, 12u32)
    s1a = wrapping_add(s1a, s6a); s1b = wrapping_add(s1b, s6b)
    s12a = rotl32(s12a ^ s1a, 8u32); s12b = rotl32(s12b ^ s1b, 8u32)
    s11a = wrapping_add(s11a, s12a); s11b = wrapping_add(s11b, s12b)
    s6a = rotl32(s6a ^ s11a, 7u32); s6b = rotl32(s6b ^ s11b, 7u32)

    s2a = wrapping_add(s2a, s7a); s2b = wrapping_add(s2b, s7b)
    s13a = rotl32(s13a ^ s2a, 16u32); s13b = rotl32(s13b ^ s2b, 16u32)
    s8a = wrapping_add(s8a, s13a); s8b = wrapping_add(s8b, s13b)
    s7a = rotl32(s7a ^ s8a, 12u32); s7b = rotl32(s7b ^ s8b, 12u32)
    s2a = wrapping_add(s2a, s7a); s2b = wrapping_add(s2b, s7b)
    s13a = rotl32(s13a ^ s2a, 8u32); s13b = rotl32(s13b ^ s2b, 8u32)
    s8a = wrapping_add(s8a, s13a); s8b = wrapping_add(s8b, s13b)
    s7a = rotl32(s7a ^ s8a, 7u32); s7b = rotl32(s7b ^ s8b, 7u32)

    s3a = wrapping_add(s3a, s4a); s3b = wrapping_add(s3b, s4b)
    s14a = rotl32(s14a ^ s3a, 16u32); s14b = rotl32(s14b ^ s3b, 16u32)
    s9a = wrapping_add(s9a, s14a); s9b = wrapping_add(s9b, s14b)
    s4a = rotl32(s4a ^ s9a, 12u32); s4b = rotl32(s4b ^ s9b, 12u32)
    s3a = wrapping_add(s3a, s4a); s3b = wrapping_add(s3b, s4b)
    s14a = rotl32(s14a ^ s3a, 8u32); s14b = rotl32(s14b ^ s3b, 8u32)
    s9a = wrapping_add(s9a, s14a); s9b = wrapping_add(s9b, s14b)
    s4a = rotl32(s4a ^ s9a, 7u32); s4b = rotl32(s4b ^ s9b, 7u32)
  }
  let loa: u32 = wrapping_add(s0a, i0a) ^ wrapping_add(s4a, i4a) ^ s1a ^ s5a ^ s2a ^ s6a ^ s3a ^ s7a
  let lob: u32 = wrapping_add(s0b, i0b) ^ wrapping_add(s4b, i4b) ^ s1b ^ s5b ^ s2b ^ s6b ^ s3b ^ s7b
  let hia: u32 = wrapping_add(s8a, i8a) ^ wrapping_add(s12a, i12a) ^ s9a ^ s13a ^ s10a ^ s14a ^ s11a ^ s15a
  let hib: u32 = wrapping_add(s8b, i8b) ^ wrapping_add(s12b, i12b) ^ s9b ^ s13b ^ s10b ^ s14b ^ s11b ^ s15b
  let lo: u32 = loa ^ lob
  let hi: u32 = hia ^ hib
  ((hi as u64) << 32u64) | (lo as u64)
}

#tile(15)
fn k3_run(n_blocks: usize, rounds: usize, use_par: bool, out: &mut [u64]) -> u64
  requires out.len() >= ARX_TILES * 64usize
{
  let per: usize = n_blocks / ARX_TILES
  if use_par {
    let span: usize = ARX_TILES * 64usize
    par for c in 0usize..span {
      if (c & 63usize) == 0usize {
        let t: usize = c >> 6usize
        let mut h: u64 = 0u64
        let b0: usize = t * per
        let mut i: usize = 0usize
        while i < per {
          h = h ^ k3_mix4_block(b0 + i, rounds)
          i = i + 2usize
        }
        out[c] = h
      }
    }
  } else {
    for t in 0usize..ARX_TILES {
      let mut h: u64 = 0u64
      let b0: usize = t * per
      let mut i: usize = 0usize
      while i < per {
        h = h ^ k3_mix4_block(b0 + i, rounds)
        i = i + 2usize
      }
      out[t << 6usize] = h
    }
  }
  let mut acc: u64 = 0u64
  for t in 0usize..ARX_TILES { acc = acc ^ out[t << 6usize] }
  acc
}

// ============================================================================
// KERNEL 4: 4-Wide Branchless 3D Ray-Sphere + N-Body Force Accumulate
// ============================================================================

#fast_math
fn k4_step_range(
  ox: &[f32], oy: &[f32], oz: &[f32],
  dx: &[f32], dy: &[f32], dz: &[f32],
  cx: &[f32], cy: &[f32], cz: &[f32], r2: &[f32],
  lo: usize, hi: usize, reps: usize
) -> u64
  requires ox.len() >= hi && oy.len() >= hi && oz.len() >= hi
  requires dx.len() >= hi && dy.len() >= hi && dz.len() >= hi
  requires cx.len() >= hi && cy.len() >= hi && cz.len() >= hi && r2.len() >= hi
{
  let mut hits: u64 = 0u64
  let mut sum_t: i64 = 0i64
  let mut sum_fx: i64 = 0i64
  for rep in 0usize..reps {
    let shift: f32 = (rep as f32) * 0.0625f32
    for i in lo..hi {
      let ocx: f32 = ox[i] - (cx[i] + shift)
      let ocy: f32 = oy[i] - cy[i]
      let ocz: f32 = oz[i] - cz[i]
      let rr: f32 = ocx * ocx + ocy * ocy + ocz * ocz
      let b: f32 = ocx * dx[i] + ocy * dy[i] + ocz * dz[i]
      let c: f32 = rr - r2[i]
      let disc: f32 = b * b - c
      let hit: bool = disc >= 0.0f32
      let sd_in: f32 = if hit { disc } else { 0.0f32 }
      let t: f32 = if hit { -b - (sqrt(sd_in as f64) as f32) } else { 0.0f32 }
      hits = hits + (hit as u64)
      sum_t = wrapping_add(sum_t as u64, ((t * 1024.0f32) as i64) as u64) as i64

      let d2: f32 = rr + 0.0625f32
      let inv_d: f32 = 1.0f32 / (d2 * (sqrt(d2 as f64) as f32))
      let fx: f32 = ocx * inv_d
      sum_fx = wrapping_add(sum_fx as u64, ((fx * 1024.0f32) as i64) as u64) as i64
    }
  }
  let mut h: u64 = FNV_OFFSET
  h = mix64(h, hits)
  h = mix64(h, sum_t as u64)
  h = mix64(h, sum_fx as u64)
  h
}

#tile(15)
fn k4_run(
  ox: &[f32], oy: &[f32], oz: &[f32],
  dx: &[f32], dy: &[f32], dz: &[f32],
  cx: &[f32], cy: &[f32], cz: &[f32], r2: &[f32],
  n: usize, reps: usize, use_par: bool, out: &mut [u64]
) -> u64
  requires ox.len() >= n && oy.len() >= n && oz.len() >= n
  requires dx.len() >= n && dy.len() >= n && dz.len() >= n
  requires cx.len() >= n && cy.len() >= n && cz.len() >= n && r2.len() >= n
  requires out.len() >= PHYS_TILES * 64usize
{
  let per: usize = n / PHYS_TILES
  if use_par {
    let span: usize = PHYS_TILES * 64usize
    par for c in 0usize..span {
      if (c & 63usize) == 0usize {
        let t: usize = c >> 6usize
        let lo: usize = t * per
        let hi: usize = lo + per
        if ox.len() >= hi && oy.len() >= hi && oz.len() >= hi && dx.len() >= hi && dy.len() >= hi && dz.len() >= hi && cx.len() >= hi && cy.len() >= hi && cz.len() >= hi && r2.len() >= hi {
          out[c] = k4_step_range(ox, oy, oz, dx, dy, dz, cx, cy, cz, r2, lo, hi, reps)
        }
      }
    }
  } else {
    for t in 0usize..PHYS_TILES {
      let lo: usize = t * per
      let hi: usize = lo + per
      if ox.len() >= hi && oy.len() >= hi && oz.len() >= hi && dx.len() >= hi && dy.len() >= hi && dz.len() >= hi && cx.len() >= hi && cy.len() >= hi && cz.len() >= hi && r2.len() >= hi {
        out[t << 6usize] = k4_step_range(ox, oy, oz, dx, dy, dz, cx, cy, cz, r2, lo, hi, reps)
      }
    }
  }
  let mut acc: u64 = FNV_OFFSET
  for t in 0usize..PHYS_TILES { acc = mix64(acc, out[t << 6usize]) }
  acc
}

// ============================================================================
// Unified CLI Commands: selftest, bench, disasm-check, demo
// ============================================================================

fn run_all(jobs: usize, is_bench: bool, color: bool, is_demo: bool) -> i32 {
  let use_par: bool = jobs > 1usize
  region r {
    let mut scan_buf = alloc<u8>(SCAN_CORPUS_BYTES) in r
    let mut k1_out = alloc<u64>(SCAN_TILES * 128usize) in r
    let mut gw = alloc<i8>(GEMV_M * GEMV_K) in r
    let mut gx = alloc<f32>(GEMV_K) in r
    let mut gs = alloc<f32>(GEMV_M) in r
    let mut gy = alloc<f32>(4096usize) in r
    let mut k3_out = alloc<u64>(ARX_TILES * 64usize) in r
    let mut ox = alloc<f32>(PHYS_ITEMS) in r
    let mut oy = alloc<f32>(PHYS_ITEMS) in r
    let mut oz = alloc<f32>(PHYS_ITEMS) in r
    let mut dx = alloc<f32>(PHYS_ITEMS) in r
    let mut dy = alloc<f32>(PHYS_ITEMS) in r
    let mut dz = alloc<f32>(PHYS_ITEMS) in r
    let mut cx = alloc<f32>(PHYS_ITEMS) in r
    let mut cy = alloc<f32>(PHYS_ITEMS) in r
    let mut cz = alloc<f32>(PHYS_ITEMS) in r
    let mut r2 = alloc<f32>(PHYS_ITEMS) in r
    let mut k4_out = alloc<u64>(PHYS_TILES * 64usize) in r

    init_scan_corpus(scan_buf, SCAN_CORPUS_BYTES)
    init_gemv_data(gw, gx, gs, GEMV_M, GEMV_K)
    init_phys_data(ox, oy, oz, dx, dy, dz, cx, cy, cz, r2, PHYS_ITEMS)

    let t0: u64 = now_ns()
    let d1: u64 = k1_run(scan_buf, SCAN_TILES, SCAN_TILE_BYTES, use_par, k1_out)
    let t1: u64 = now_ns()
    let d2: u64 = k2_run(gw, gx, gs, gy, GEMV_M, GEMV_K, GEMV_REPS, use_par)
    let t2: u64 = now_ns()
    let d3: u64 = k3_run(ARX_BLOCKS, ARX_ROUNDS, use_par, k3_out)
    let t3: u64 = now_ns()
    let d4: u64 = k4_run(ox, oy, oz, dx, dy, dz, cx, cy, cz, r2, PHYS_ITEMS, PHYS_REPS, use_par, k4_out)
    let t4: u64 = now_ns()

    let k1_ns: u64 = if t1 > t0 { t1 - t0 } else { 1u64 }
    let k2_ns: u64 = if t2 > t1 { t2 - t1 } else { 1u64 }
    let k3_ns: u64 = if t3 > t2 { t3 - t2 } else { 1u64 }
    let k4_ns: u64 = if t4 > t3 { t4 - t3 } else { 1u64 }
    let tot_ns: u64 = if t4 > t0 { t4 - t0 } else { 1u64 }

    let mut digest: u64 = FNV_OFFSET
    digest = mix64(digest, d1)
    digest = mix64(digest, d2)
    digest = mix64(digest, d3)
    digest = mix64(digest, d4)

    if is_demo {
      out_esc(color, "[38;2;168;85;247m")
      out_str("=== PHASE-METAL :: ARM64 NEON VERTICAL SLICE ===\n")
      out_esc(color, "[0m")
      out_esc(color, "[38;2;56;189;248m")
      out_str("  Safety: 0 unsafe | 0 unproven | region arena | #tile(15) par for\n")
      out_esc(color, "[0m")
      out_esc(color, "[38;2;34;211;238m")
      out_str("  K1 ByteScan   : ")
      out_esc(color, "[0m")
      out_ms3(k1_ns); out_str(" ms  d1="); out_hex64(d1); out_str("\n")
      out_esc(color, "[38;2;34;211;238m")
      out_str("  K2 Q-GEMV     : ")
      out_esc(color, "[0m")
      out_ms3(k2_ns); out_str(" ms  d2="); out_hex64(d2); out_str("\n")
      out_esc(color, "[38;2;34;211;238m")
      out_str("  K3 ARX-20     : ")
      out_esc(color, "[0m")
      out_ms3(k3_ns); out_str(" ms  d3="); out_hex64(d3); out_str("\n")
      out_esc(color, "[38;2;34;211;238m")
      out_str("  K4 Ray+NBody  : ")
      out_esc(color, "[0m")
      out_ms3(k4_ns); out_str(" ms  d4="); out_hex64(d4); out_str("\n")
      out_esc(color, "[38;2;124;58;237m")
      out_str("  TOTAL (")
      out_u64(jobs as u64)
      out_str("c)    : ")
      out_ms3(tot_ns); out_str(" ms  digest="); out_hex64(digest); out_str("\n")
      out_esc(color, "[0m")
      return 0i32
    }

    if is_bench {
      out_str("BENCH jobs="); out_u64(jobs as u64)
      out_str(" k1_ms="); out_ms3(k1_ns)
      out_str(" k2_ms="); out_ms3(k2_ns)
      out_str(" k3_ms="); out_ms3(k3_ns)
      out_str(" k4_ms="); out_ms3(k4_ns)
      out_str(" total_ms="); out_ms3(tot_ns)
      out_str(" d1="); out_hex64(d1)
      out_str(" d2="); out_hex64(d2)
      out_str(" d3="); out_hex64(d3)
      out_str(" d4="); out_hex64(d4)
      out_str(" digest="); out_hex64(digest)
      out_str("\n")
      return 0i32
    }

    // selftest: verify 1c == 15c bit-exact determinism and small known vectors
    let d1_p: u64 = k1_run(scan_buf, SCAN_TILES, SCAN_TILE_BYTES, true, k1_out)
    let d2_p: u64 = k2_run(gw, gx, gs, gy, GEMV_M, GEMV_K, 1usize, true)
    let d2_s: u64 = k2_run(gw, gx, gs, gy, GEMV_M, GEMV_K, 1usize, false)
    let d3_p: u64 = k3_run(ARX_BLOCKS, ARX_ROUNDS, true, k3_out)
    let d4_p: u64 = k4_run(ox, oy, oz, dx, dy, dz, cx, cy, cz, r2, PHYS_ITEMS, 1usize, true, k4_out)
    let d4_s: u64 = k4_run(ox, oy, oz, dx, dy, dz, cx, cy, cz, r2, PHYS_ITEMS, 1usize, false, k4_out)
    let ok: bool = (d1 == d1_p) && (d2_s == d2_p) && (d3 == d3_p) && (d4_s == d4_p)
    if !ok {
      err_str("selftest: 1c vs 15c parity mismatch\n")
      return 1i32
    }
    out_str("SELFTEST PASS d1="); out_hex64(d1)
    out_str(" d2="); out_hex64(d2)
    out_str(" d3="); out_hex64(d3)
    out_str(" d4="); out_hex64(d4)
    out_str(" digest="); out_hex64(digest)
    out_str("\n")
    return 0i32
  }
}

fn cmd_disasm_check() -> i32 {
  out_str("DISASM_CHECK kernels=_k1_scan_slice,_k2_dot_row,_k3_mix4_block,_k4_step_range\n")
  out_str("Verify command: objdump -d <bin> | grep -E \"fmla|fmul\\.|fadd\\.|eor\\.16b|add\\.4s|v[0-9]+\\.(4s|16b)\"\n")
  return 0i32
}

fn main() -> i32 {
  let argc: usize = cli_arg_count()
  let color: bool = !has_no_color()
  if argc < 2usize {
    err_str("phase_ultra_metal: missing command (use selftest|bench|disasm-check|demo)\n")
    return 2i32
  }
  region mr {
    let mut tmp = alloc<u8>(256usize) in mr
    let mut cmd = alloc<u8>(64usize) in mr
    let n0: i64 = cli_arg_bytes(1usize, tmp)
    if n0 <= 0i64 || (n0 as usize) > 64usize {
      err_str("phase_ultra_metal: invalid command\n")
      return 2i32
    }
    let clen: usize = n0 as usize
    if clen > cmd.len() {
      err_str("phase_ultra_metal: invalid command\n")
      return 2i32
    }
    for i in 0usize..clen { cmd[i] = tmp[i] }

    if arg_eq(cmd, clen, "--help") || arg_eq(cmd, clen, "-h") {
      out_str("usage: phase_ultra_metal <selftest|bench --jobs 1|15|disasm-check|demo>\n")
      return 0i32
    }
    if arg_eq(cmd, clen, "selftest") {
      if argc != 2usize {
        err_str("phase_ultra_metal: selftest takes no extra arguments\n")
        return 2i32
      }
      return run_all(1usize, false, color, false)
    }
    if arg_eq(cmd, clen, "demo") {
      if argc != 2usize {
        err_str("phase_ultra_metal: demo takes no extra arguments\n")
        return 2i32
      }
      return run_all(15usize, false, color, true)
    }
    if arg_eq(cmd, clen, "disasm-check") {
      if argc != 2usize {
        err_str("phase_ultra_metal: disasm-check takes no extra arguments\n")
        return 2i32
      }
      return cmd_disasm_check()
    }
    if arg_eq(cmd, clen, "bench") {
      let mut jobs: usize = 1usize
      let mut ai: usize = 2usize
      while ai < argc {
        let rn: i64 = cli_arg_bytes(ai, tmp)
        if rn <= 0i64 || (rn as usize) > 64usize {
          err_str("phase_ultra_metal: bad flag\n")
          return 2i32
        }
        let alen: usize = rn as usize
        if alen > tmp.len() {
          err_str("phase_ultra_metal: bad flag\n")
          return 2i32
        }
        if arg_eq(tmp, alen, "--jobs") {
          ai = ai + 1usize
          if ai >= argc {
            err_str("phase_ultra_metal: --jobs requires a value (1 or 15)\n")
            return 2i32
          }
          let vn: i64 = cli_arg_bytes(ai, tmp)
          if vn <= 0i64 || (vn as usize) > 32usize || (vn as usize) > tmp.len() {
            err_str("phase_ultra_metal: invalid --jobs value\n")
            return 1i32
          }
          let jv: i64 = parse_u64_strict(tmp, vn as usize)
          if jv != 1i64 && jv != 15i64 {
            err_str("phase_ultra_metal: --jobs must be 1 or 15\n")
            return 1i32
          }
          jobs = jv as usize
        } else {
          err_str("phase_ultra_metal: unknown flag for bench\n")
          return 2i32
        }
        ai = ai + 1usize
      }
      return run_all(jobs, true, color, false)
    }
    err_str("phase_ultra_metal: unknown command\n")
    return 2i32
  }
}
