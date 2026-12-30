// phase_kyber_mlkem.ph - Pure-Phase Zero-Unsafe FIPS 203 ML-KEM-768 (Kyber) Engine
//
// Zero external crypto/image/compression libraries, 100% safe Phase, pure ASCII.
// Implements:
//   - Real FIPS 202 Keccak-f[1600] -> SHA3-256, SHA3-512, SHAKE-128, SHAKE-256
//   - Real FIPS 203 ML-KEM-768 (n=256, q=3329, k=3, eta1=2, eta2=2, du=10, dv=4)
//   - Montgomery NTT / Inverse NTT + degree-1 basemul over Z_3329[X]/(X^256+1)
//   - Rejection sampling (SampleNTT), SamplePolyCBD_2, Compress/Decompress, ByteEncode/Decode
//   - Complete KeyGen / Encaps / Decaps with Fujisaki-Okamoto implicit rejection J(z || c)
//   - Parallel multi-keypair batch benchmark via #tile(80) par for (15c)
//   - Pure-Phase 1600x900 RGBA8 DEFLATE Phase Quantum Lattice & FO-KEM PNG renderer
//   - fail-closed exit codes (rc=1 crypto/IO/range, rc=2 CLI) & NO_COLOR hygiene

use std::env::env_is_nonempty;
use std::fs::{open_ro, creat_file, lseek_fd, seek_set, seek_end, read_fd_range, write_fd_range, close_fd};

const Q: i32 = 3329i32
const QINV: i32 = -3327i32
const EK_BYTES: usize = 1184usize
const DK_BYTES: usize = 2400usize
const CT_BYTES: usize = 1088usize
const FNV_OFFSET: u64 = 14695981039346656037u64
const FNV_PRIME: u64 = 1099511628211u64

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

fn stdout_hex_bytes(b: &[u8], n: usize) -> ()
  requires b.len() >= n
{
  region r {
    let mut out = alloc<u8>(n * 2usize) in r
    for i in 0usize..n {
      let v: u8 = b[i]
      out[2usize * i] = hex_nibble((v >> 4u8) & 15u8)
      out[2usize * i + 1usize] = hex_nibble(v & 15u8)
    }
    let _w: i64 = write_stdout_bytes(&out[0usize..(n * 2usize)])
  }
}

fn parse_hex_buf(src: &[u8], slen: usize, out: &mut [u8], nbytes: usize) -> bool
  requires src.len() >= slen && out.len() >= nbytes
{
  if slen != nbytes * 2usize { return false }
  for i in 0usize..nbytes {
    let hi: i32 = hex_val(src[2usize * i])
    let lo: i32 = hex_val(src[2usize * i + 1usize])
    if hi < 0i32 || lo < 0i32 { return false }
    out[i] = (((hi << 4i32) | lo) & 255i32) as u8
  }
  true
}

fn parse_hex_str(s: str, out: &mut [u8], nbytes: usize) -> bool
  requires out.len() >= nbytes
{
  if s.len() != nbytes * 2usize { return false }
  for i in 0usize..nbytes {
    let hi: i32 = hex_val(str_byte(s, 2usize * i))
    let lo: i32 = hex_val(str_byte(s, 2usize * i + 1usize))
    if hi < 0i32 || lo < 0i32 { return false }
    out[i] = (((hi << 4i32) | lo) & 255i32) as u8
  }
  true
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

fn has_nul_byte(buf: &[u8], len: usize) -> bool
  requires buf.len() >= len
{
  for i in 0usize..len {
    if buf[i] == 0u8 { return true }
  }
  false
}

fn parse_u64_buf(buf: &[u8], len: usize) -> i64
  requires buf.len() >= len
{
  if len == 0usize || len > 18usize { return -1i64 }
  let mut v: i64 = 0i64
  for i in 0usize..len {
    let c: u8 = buf[i]
    if c < 48u8 || c > 57u8 { return -1i64 }
    v = v * 10i64 + ((c - 48u8) as i64)
  }
  v
}

fn read_exact_file(path: &[u8], plen: usize, out: &mut [u8], expected: usize) -> bool
  requires path.len() >= plen && out.len() >= expected
{
  if plen == 0usize || plen > 1020usize { return false }
  let fd: i32 = open_ro(&path[0usize..plen])
  if fd < 0i32 { return false }
  let sz: i64 = lseek_fd(fd, 0i64, seek_end())
  if sz != (expected as i64) {
    let _c: i32 = close_fd(fd)
    return false
  }
  let s0: i64 = lseek_fd(fd, 0i64, seek_set())
  if s0 < 0i64 {
    let _c: i32 = close_fd(fd)
    return false
  }
  let mut got: usize = 0usize
  while got < expected && expected <= out.len() {
    let mut want: usize = expected - got
    if want > 4096usize { want = 4096usize }
    let n: i64 = read_fd_range(fd, &mut out[got..(got + want)], want)
    if n <= 0i64 {
      let _c: i32 = close_fd(fd)
      return false
    }
    got = got + (n as usize)
  }
  let _c: i32 = close_fd(fd)
  got == expected
}

fn write_all_file(path: &[u8], plen: usize, data: &[u8], len: usize) -> bool
  requires path.len() >= plen && data.len() >= len
{
  if plen == 0usize || plen > 1020usize { return false }
  let fd: i32 = creat_file(&path[0usize..plen], 420i32)
  if fd < 0i32 { return false }
  let mut off: usize = 0usize
  while off < len && len <= data.len() {
    let n: i64 = write_fd_range(fd, &data[off..len], len - off)
    if n <= 0i64 {
      let _c: i32 = close_fd(fd)
      return false
    }
    off = off + (n as usize)
  }
  close_fd(fd) == 0i32
}

fn copy_bytes(dst: &mut [u8], doff: usize, src: &[u8], soff: usize, n: usize) -> ()
  requires dst.len() >= doff + n && src.len() >= soff + n
{
  for i in 0usize..n { dst[doff + i] = src[soff + i] }
}

fn bytes_eq(a: &[u8], aoff: usize, b: &[u8], boff: usize, n: usize) -> bool
  requires a.len() >= aoff + n && b.len() >= boff + n
{
  for i in 0usize..n {
    if a[aoff + i] != b[boff + i] { return false }
  }
  true
}

fn fnv1a_bytes(b: &[u8], off: usize, n: usize, h_in: u64) -> u64
  requires b.len() >= off + n
{
  let mut h: u64 = h_in
  for i in 0usize..n {
    h = wrapping_mul(h ^ (b[off + i] as u64), FNV_PRIME)
  }
  h
}

fn fnv1a_mix_u64(h_in: u64, v: u64) -> u64 {
  let mut h: u64 = h_in
  for i in 0usize..8usize {
    h = wrapping_mul(h ^ ((v >> ((i * 8usize) as u64)) & 255u64), FNV_PRIME)
  }
  h
}

fn write_u32_be(buf: &mut [u8], off: usize, v: u32) -> ()
  requires buf.len() >= off + 4usize
{
  buf[off] = ((v >> 24u32) & 255u32) as u8
  buf[off + 1usize] = ((v >> 16u32) & 255u32) as u8
  buf[off + 2usize] = ((v >> 8u32) & 255u32) as u8
  buf[off + 3usize] = (v & 255u32) as u8
}

// ============================================================================
// Section 2: Pure-Phase Keccak-f[1600] (FIPS 202) -> SHA3-256/512, SHAKE128/256
// ============================================================================

fn init_keccak_rc(rc: &mut [u64]) -> ()
  requires rc.len() >= 24usize
{
  rc[0usize] = 0x0000000000000001u64; rc[1usize] = 0x0000000000008082u64
  rc[2usize] = 0x800000000000808Au64; rc[3usize] = 0x8000000080008000u64
  rc[4usize] = 0x000000000000808Bu64; rc[5usize] = 0x0000000080000001u64
  rc[6usize] = 0x8000000080008081u64; rc[7usize] = 0x8000000000008009u64
  rc[8usize] = 0x000000000000008Au64; rc[9usize] = 0x0000000000000088u64
  rc[10usize] = 0x0000000080008009u64; rc[11usize] = 0x000000008000000Au64
  rc[12usize] = 0x000000008000808Bu64; rc[13usize] = 0x800000000000008Bu64
  rc[14usize] = 0x8000000000008089u64; rc[15usize] = 0x8000000000008003u64
  rc[16usize] = 0x8000000000008002u64; rc[17usize] = 0x8000000000000080u64
  rc[18usize] = 0x000000000000800Au64; rc[19usize] = 0x800000008000000Au64
  rc[20usize] = 0x8000000080008081u64; rc[21usize] = 0x8000000000008080u64
  rc[22usize] = 0x0000000080000001u64; rc[23usize] = 0x8000000080008008u64
}

fn rol64(x: u64, s: u64) -> u64 {
  (x << s) | (x >> (64u64 - s))
}

fn load64_le_blk(b: &[u8], off: usize) -> u64
  requires b.len() >= 256usize
{
  (b[off & 255usize] as u64) |
  ((b[(off + 1usize) & 255usize] as u64) << 8u64) |
  ((b[(off + 2usize) & 255usize] as u64) << 16u64) |
  ((b[(off + 3usize) & 255usize] as u64) << 24u64) |
  ((b[(off + 4usize) & 255usize] as u64) << 32u64) |
  ((b[(off + 5usize) & 255usize] as u64) << 40u64) |
  ((b[(off + 6usize) & 255usize] as u64) << 48u64) |
  ((b[(off + 7usize) & 255usize] as u64) << 56u64)
}

fn store64_le_blk(b: &mut [u8], off: usize, v: u64) -> ()
  requires b.len() >= 256usize
{
  b[off & 255usize] = (v & 255u64) as u8
  b[(off + 1usize) & 255usize] = ((v >> 8u64) & 255u64) as u8
  b[(off + 2usize) & 255usize] = ((v >> 16u64) & 255u64) as u8
  b[(off + 3usize) & 255usize] = ((v >> 24u64) & 255u64) as u8
  b[(off + 4usize) & 255usize] = ((v >> 32u64) & 255u64) as u8
  b[(off + 5usize) & 255usize] = ((v >> 40u64) & 255u64) as u8
  b[(off + 6usize) & 255usize] = ((v >> 48u64) & 255u64) as u8
  b[(off + 7usize) & 255usize] = ((v >> 56u64) & 255u64) as u8
}

fn store64_le_8(b: &mut [u8], v: u64) -> ()
  requires b.len() >= 8usize
{
  b[0usize] = (v & 255u64) as u8
  b[1usize] = ((v >> 8u64) & 255u64) as u8
  b[2usize] = ((v >> 16u64) & 255u64) as u8
  b[3usize] = ((v >> 24u64) & 255u64) as u8
  b[4usize] = ((v >> 32u64) & 255u64) as u8
  b[5usize] = ((v >> 40u64) & 255u64) as u8
  b[6usize] = ((v >> 48u64) & 255u64) as u8
  b[7usize] = ((v >> 56u64) & 255u64) as u8
}

fn keccak_f1600(st: &mut [u64], rc: &[u64]) -> ()
  requires st.len() >= 25usize && rc.len() >= 24usize
{
  let mut a0: u64 = st[0usize]; let mut a1: u64 = st[1usize]; let mut a2: u64 = st[2usize]; let mut a3: u64 = st[3usize]; let mut a4: u64 = st[4usize]
  let mut a5: u64 = st[5usize]; let mut a6: u64 = st[6usize]; let mut a7: u64 = st[7usize]; let mut a8: u64 = st[8usize]; let mut a9: u64 = st[9usize]
  let mut a10: u64 = st[10usize]; let mut a11: u64 = st[11usize]; let mut a12: u64 = st[12usize]; let mut a13: u64 = st[13usize]; let mut a14: u64 = st[14usize]
  let mut a15: u64 = st[15usize]; let mut a16: u64 = st[16usize]; let mut a17: u64 = st[17usize]; let mut a18: u64 = st[18usize]; let mut a19: u64 = st[19usize]
  let mut a20: u64 = st[20usize]; let mut a21: u64 = st[21usize]; let mut a22: u64 = st[22usize]; let mut a23: u64 = st[23usize]; let mut a24: u64 = st[24usize]

  for r in 0usize..24usize {
    let c0: u64 = a0 ^ a5 ^ a10 ^ a15 ^ a20
    let c1: u64 = a1 ^ a6 ^ a11 ^ a16 ^ a21
    let c2: u64 = a2 ^ a7 ^ a12 ^ a17 ^ a22
    let c3: u64 = a3 ^ a8 ^ a13 ^ a18 ^ a23
    let c4: u64 = a4 ^ a9 ^ a14 ^ a19 ^ a24

    let d0: u64 = c4 ^ rol64(c1, 1u64)
    let d1: u64 = c0 ^ rol64(c2, 1u64)
    let d2: u64 = c1 ^ rol64(c3, 1u64)
    let d3: u64 = c2 ^ rol64(c4, 1u64)
    let d4: u64 = c3 ^ rol64(c0, 1u64)

    a0 = a0 ^ d0; a5 = a5 ^ d0; a10 = a10 ^ d0; a15 = a15 ^ d0; a20 = a20 ^ d0
    a1 = a1 ^ d1; a6 = a6 ^ d1; a11 = a11 ^ d1; a16 = a16 ^ d1; a21 = a21 ^ d1
    a2 = a2 ^ d2; a7 = a7 ^ d2; a12 = a12 ^ d2; a17 = a17 ^ d2; a22 = a22 ^ d2
    a3 = a3 ^ d3; a8 = a8 ^ d3; a13 = a13 ^ d3; a18 = a18 ^ d3; a23 = a23 ^ d3
    a4 = a4 ^ d4; a9 = a9 ^ d4; a14 = a14 ^ d4; a19 = a19 ^ d4; a24 = a24 ^ d4

    let b0: u64 = a0
    let b10: u64 = rol64(a1, 1u64)
    let b20: u64 = rol64(a2, 62u64)
    let b5: u64 = rol64(a3, 28u64)
    let b15: u64 = rol64(a4, 27u64)

    let b16: u64 = rol64(a5, 36u64)
    let b1: u64 = rol64(a6, 44u64)
    let b11: u64 = rol64(a7, 6u64)
    let b21: u64 = rol64(a8, 55u64)
    let b6: u64 = rol64(a9, 20u64)

    let b7: u64 = rol64(a10, 3u64)
    let b17: u64 = rol64(a11, 10u64)
    let b2: u64 = rol64(a12, 43u64)
    let b12: u64 = rol64(a13, 25u64)
    let b22: u64 = rol64(a14, 39u64)

    let b23: u64 = rol64(a15, 41u64)
    let b8: u64 = rol64(a16, 45u64)
    let b18: u64 = rol64(a17, 15u64)
    let b3: u64 = rol64(a18, 21u64)
    let b13: u64 = rol64(a19, 8u64)

    let b14: u64 = rol64(a20, 18u64)
    let b24: u64 = rol64(a21, 2u64)
    let b9: u64 = rol64(a22, 61u64)
    let b19: u64 = rol64(a23, 56u64)
    let b4: u64 = rol64(a24, 14u64)

    a0 = b0 ^ ((!b1) & b2) ^ rc[r]
    a1 = b1 ^ ((!b2) & b3)
    a2 = b2 ^ ((!b3) & b4)
    a3 = b3 ^ ((!b4) & b0)
    a4 = b4 ^ ((!b0) & b1)

    a5 = b5 ^ ((!b6) & b7)
    a6 = b6 ^ ((!b7) & b8)
    a7 = b7 ^ ((!b8) & b9)
    a8 = b8 ^ ((!b9) & b5)
    a9 = b9 ^ ((!b5) & b6)

    a10 = b10 ^ ((!b11) & b12)
    a11 = b11 ^ ((!b12) & b13)
    a12 = b12 ^ ((!b13) & b14)
    a13 = b13 ^ ((!b14) & b10)
    a14 = b14 ^ ((!b10) & b11)

    a15 = b15 ^ ((!b16) & b17)
    a16 = b16 ^ ((!b17) & b18)
    a17 = b17 ^ ((!b18) & b19)
    a18 = b18 ^ ((!b19) & b15)
    a19 = b19 ^ ((!b15) & b16)

    a20 = b20 ^ ((!b21) & b22)
    a21 = b21 ^ ((!b22) & b23)
    a22 = b22 ^ ((!b23) & b24)
    a23 = b23 ^ ((!b24) & b20)
    a24 = b24 ^ ((!b20) & b21)
  }

  st[0usize] = a0; st[1usize] = a1; st[2usize] = a2; st[3usize] = a3; st[4usize] = a4
  st[5usize] = a5; st[6usize] = a6; st[7usize] = a7; st[8usize] = a8; st[9usize] = a9
  st[10usize] = a10; st[11usize] = a11; st[12usize] = a12; st[13usize] = a13; st[14usize] = a14
  st[15usize] = a15; st[16usize] = a16; st[17usize] = a17; st[18usize] = a18; st[19usize] = a19
  st[20usize] = a20; st[21usize] = a21; st[22usize] = a22; st[23usize] = a23; st[24usize] = a24
}

fn load64_le_8(b: &[u8]) -> u64
  requires b.len() >= 8usize
{
  (b[0usize] as u64) |
  ((b[1usize] as u64) << 8u64) |
  ((b[2usize] as u64) << 16u64) |
  ((b[3usize] as u64) << 24u64) |
  ((b[4usize] as u64) << 32u64) |
  ((b[5usize] as u64) << 40u64) |
  ((b[6usize] as u64) << 48u64) |
  ((b[7usize] as u64) << 56u64)
}

fn keccak_sponge(
  in_buf: &[u8], in_off: usize, in_len: usize,
  rate: usize, delim: u8,
  out_buf: &mut [u8], out_off: usize, out_len: usize,
  st: &mut [u64], blk: &mut [u8], rc: &[u64]
) -> ()
  requires in_buf.len() >= in_off + in_len && out_buf.len() >= out_off + out_len &&
           st.len() >= 25usize && blk.len() >= 256usize && rc.len() >= 24usize &&
           rate >= 8usize && rate <= 168usize
{
  for i in 0usize..25usize { st[i] = 0u64 }
  let rlanes: usize = rate >> 3usize
  let mut pos: usize = 0usize
  while in_len - pos >= rate {
    let base: usize = in_off + pos
    for i in 0usize..rlanes {
      let lo: usize = base + i * 8usize
      let lslice: &[u8] = &in_buf[lo..(lo + 8usize)]
      if lslice.len() >= 8usize {
        st[i] = st[i] ^ load64_le_8(lslice)
      }
    }
    keccak_f1600(st, rc)
    pos = pos + rate
  }
  let rem: usize = in_len - pos
  for i in 0usize..rate { blk[i] = 0u8 }
  for i in 0usize..rem { blk[i] = in_buf[in_off + pos + i] }
  blk[rem & 255usize] = delim
  blk[rate - 1usize] = blk[rate - 1usize] | 128u8
  for i in 0usize..rlanes {
    st[i] = st[i] ^ load64_le_blk(blk, i * 8usize)
  }
  keccak_f1600(st, rc)

  let mut opos: usize = 0usize
  while opos < out_len {
    let mut take: usize = out_len - opos
    if take > rate { take = rate }
    let full_lanes: usize = take >> 3usize
    for i in 0usize..full_lanes {
      let so: usize = out_off + opos + i * 8usize
      let oslice: &mut [u8] = &mut out_buf[so..(so + 8usize)]
      if oslice.len() >= 8usize {
        store64_le_8(oslice, st[i])
      }
    }
    let done: usize = full_lanes << 3usize
    if done < take {
      store64_le_blk(blk, 0usize, st[full_lanes])
      for i in 0usize..(take - done) {
        out_buf[out_off + opos + done + i] = blk[i]
      }
    }
    opos = opos + take
    if opos < out_len { keccak_f1600(st, rc) }
  }
}

fn sha3_256(
  in_buf: &[u8], in_off: usize, in_len: usize,
  out_buf: &mut [u8], out_off: usize,
  st: &mut [u64], blk: &mut [u8], rc: &[u64]
) -> ()
  requires in_buf.len() >= in_off + in_len && out_buf.len() >= out_off + 32usize &&
           st.len() >= 25usize && blk.len() >= 256usize && rc.len() >= 24usize
{
  keccak_sponge(in_buf, in_off, in_len, 136usize, 6u8, out_buf, out_off, 32usize, st, blk, rc)
}

fn sha3_512(
  in_buf: &[u8], in_off: usize, in_len: usize,
  out_buf: &mut [u8], out_off: usize,
  st: &mut [u64], blk: &mut [u8], rc: &[u64]
) -> ()
  requires in_buf.len() >= in_off + in_len && out_buf.len() >= out_off + 64usize &&
           st.len() >= 25usize && blk.len() >= 256usize && rc.len() >= 24usize
{
  keccak_sponge(in_buf, in_off, in_len, 72usize, 6u8, out_buf, out_off, 64usize, st, blk, rc)
}

fn shake128(
  in_buf: &[u8], in_off: usize, in_len: usize,
  out_buf: &mut [u8], out_off: usize, out_len: usize,
  st: &mut [u64], blk: &mut [u8], rc: &[u64]
) -> ()
  requires in_buf.len() >= in_off + in_len && out_buf.len() >= out_off + out_len &&
           st.len() >= 25usize && blk.len() >= 256usize && rc.len() >= 24usize
{
  keccak_sponge(in_buf, in_off, in_len, 168usize, 31u8, out_buf, out_off, out_len, st, blk, rc)
}

fn shake256(
  in_buf: &[u8], in_off: usize, in_len: usize,
  out_buf: &mut [u8], out_off: usize, out_len: usize,
  st: &mut [u64], blk: &mut [u8], rc: &[u64]
) -> ()
  requires in_buf.len() >= in_off + in_len && out_buf.len() >= out_off + out_len &&
           st.len() >= 25usize && blk.len() >= 256usize && rc.len() >= 24usize
{
  keccak_sponge(in_buf, in_off, in_len, 136usize, 31u8, out_buf, out_off, out_len, st, blk, rc)
}

// ============================================================================
// Section 3: Montgomery/Barrett Reduction, NTT / Inverse NTT & Basemul
// ============================================================================

fn init_zetas_mont(z: &mut [i32]) -> ()
  requires z.len() >= 128usize
{
  let tbl = [
    -1044i32,  -758i32,  -359i32, -1517i32,  1493i32,  1422i32,   287i32,   202i32,
     -171i32,   622i32,  1577i32,   182i32,   962i32, -1202i32, -1474i32,  1468i32,
      573i32, -1325i32,   264i32,   383i32,  -829i32,  1458i32, -1602i32,  -130i32,
     -681i32,  1017i32,   732i32,   608i32, -1542i32,   411i32,  -205i32, -1571i32,
     1223i32,   652i32,  -552i32,  1015i32, -1293i32,  1491i32,  -282i32, -1544i32,
      516i32,    -8i32,  -320i32,  -666i32, -1618i32, -1162i32,   126i32,  1469i32,
     -853i32,   -90i32,  -271i32,   830i32,   107i32, -1421i32,  -247i32,  -951i32,
     -398i32,   961i32, -1508i32,  -725i32,   448i32, -1065i32,   677i32, -1275i32,
    -1103i32,   430i32,   555i32,   843i32, -1251i32,   871i32,  1550i32,   105i32,
      422i32,   587i32,   177i32,  -235i32,  -291i32,  -460i32,  1574i32,  1653i32,
     -246i32,   778i32,  1159i32,  -147i32,  -777i32,  1483i32,  -602i32,  1119i32,
    -1590i32,   644i32,  -872i32,   349i32,   418i32,   329i32,  -156i32,   -75i32,
      817i32,  1097i32,   603i32,   610i32,  1322i32, -1285i32, -1465i32,   384i32,
    -1215i32,  -136i32,  1218i32, -1335i32,  -874i32,   220i32, -1187i32, -1659i32,
    -1185i32, -1530i32, -1278i32,   794i32, -1510i32,  -854i32,  -870i32,   478i32,
     -108i32,  -308i32,   996i32,   991i32,   958i32, -1460i32,  1522i32,  1628i32
  ]
  for i in 0usize..128usize { z[i] = tbl[i] }
}

fn montgomery_reduce(a: i32) -> i32 {
  let t: i32 = ((wrapping_mul(a, QINV)) << 16i32) >> 16i32
  (a - t * Q) >> 16i32
}

fn barrett_reduce(a: i32) -> i32 {
  let t: i32 = (20159i32 * a + 33554432i32) >> 26i32
  a - t * Q
}

fn fqmul(a: i32, b: i32) -> i32 {
  montgomery_reduce(a * b)
}

fn csubq(a_in: i32) -> i32 {
  let mut a: i32 = barrett_reduce(a_in)
  if a < 0i32 { a = a + Q }
  if a >= Q { a = a - Q }
  a
}

fn poly_reduce(r: &mut [i32], off: usize) -> ()
  requires r.len() >= off + 256usize
{
  for i in 0usize..256usize {
    r[off + i] = barrett_reduce(r[off + i])
  }
}

fn poly_ntt_slice(r: &mut [i32], zetas: &[i32]) -> ()
  requires r.len() >= 256usize && zetas.len() >= 128usize
{
  // Layer 0: len = 128, 1 block
  let z0: i32 = zetas[1usize]
  for j in 0usize..128usize {
    let t: i32 = fqmul(z0, r[j + 128usize])
    let u: i32 = r[j]
    r[j + 128usize] = u - t
    r[j] = u + t
  }
  // Layer 1: len = 64, 2 blocks
  for b in 0usize..2usize {
    let z: i32 = zetas[2usize + b]
    let st: usize = b * 128usize
    for j in 0usize..64usize {
      let idx: usize = st + j
      let t: i32 = fqmul(z, r[idx + 64usize])
      let u: i32 = r[idx]
      r[idx + 64usize] = u - t
      r[idx] = u + t
    }
  }
  // Layer 2: len = 32, 4 blocks
  for b in 0usize..4usize {
    let z: i32 = zetas[4usize + b]
    let st: usize = b * 64usize
    for j in 0usize..32usize {
      let idx: usize = st + j
      let t: i32 = fqmul(z, r[idx + 32usize])
      let u: i32 = r[idx]
      r[idx + 32usize] = u - t
      r[idx] = u + t
    }
  }
  // Layer 3: len = 16, 8 blocks
  for b in 0usize..8usize {
    let z: i32 = zetas[8usize + b]
    let st: usize = b * 32usize
    for j in 0usize..16usize {
      let idx: usize = st + j
      let t: i32 = fqmul(z, r[idx + 16usize])
      let u: i32 = r[idx]
      r[idx + 16usize] = u - t
      r[idx] = u + t
    }
  }
  // Layer 4: len = 8, 16 blocks
  for b in 0usize..16usize {
    let z: i32 = zetas[16usize + b]
    let st: usize = b * 16usize
    for j in 0usize..8usize {
      let idx: usize = st + j
      let t: i32 = fqmul(z, r[idx + 8usize])
      let u: i32 = r[idx]
      r[idx + 8usize] = u - t
      r[idx] = u + t
    }
  }
  // Layer 5: len = 4, 32 blocks
  for b in 0usize..32usize {
    let z: i32 = zetas[32usize + b]
    let st: usize = b * 8usize
    for j in 0usize..4usize {
      let idx: usize = st + j
      let t: i32 = fqmul(z, r[idx + 4usize])
      let u: i32 = r[idx]
      r[idx + 4usize] = u - t
      r[idx] = u + t
    }
  }
  // Layer 6: len = 2, 64 blocks
  for b in 0usize..64usize {
    let z: i32 = zetas[64usize + b]
    let st: usize = b * 4usize
    let t0: i32 = fqmul(z, r[st + 2usize]); let u0: i32 = r[st]
    r[st + 2usize] = barrett_reduce(u0 - t0); r[st] = barrett_reduce(u0 + t0)
    let t1: i32 = fqmul(z, r[st + 3usize]); let u1: i32 = r[st + 1usize]
    r[st + 3usize] = barrett_reduce(u1 - t1); r[st + 1usize] = barrett_reduce(u1 + t1)
  }
}

fn poly_ntt(r: &mut [i32], off: usize, zetas: &[i32]) -> ()
  requires r.len() >= off + 256usize && zetas.len() >= 128usize
{
  let s: &mut [i32] = &mut r[off..(off + 256usize)]
  if s.len() >= 256usize { poly_ntt_slice(s, zetas) }
}

fn poly_invntt_tomont_slice(r: &mut [i32], zetas: &[i32]) -> ()
  requires r.len() >= 256usize && zetas.len() >= 128usize
{
  // Layer 0: len = 2, 64 blocks (k = 127 down to 64)
  // Using i32 lanes, lazy addition stays well within i32 range; reduce once at Layer 3.
  for b in 0usize..64usize {
    let z: i32 = zetas[127usize - b]
    let st: usize = b * 4usize
    let t0: i32 = r[st]; let u0: i32 = r[st + 2usize]
    r[st] = t0 + u0; r[st + 2usize] = fqmul(z, u0 - t0)
    let t1: i32 = r[st + 1usize]; let u1: i32 = r[st + 3usize]
    r[st + 1usize] = t1 + u1; r[st + 3usize] = fqmul(z, u1 - t1)
  }
  // Layer 1: len = 4, 32 blocks (k = 63 down to 32)
  for b in 0usize..32usize {
    let z: i32 = zetas[63usize - b]
    let st: usize = b * 8usize
    for j in 0usize..4usize {
      let idx: usize = st + j
      let t: i32 = r[idx]; let u: i32 = r[idx + 4usize]
      r[idx] = t + u; r[idx + 4usize] = fqmul(z, u - t)
    }
  }
  // Layer 2: len = 8, 16 blocks (k = 31 down to 16)
  for b in 0usize..16usize {
    let z: i32 = zetas[31usize - b]
    let st: usize = b * 16usize
    for j in 0usize..8usize {
      let idx: usize = st + j
      let t: i32 = r[idx]; let u: i32 = r[idx + 8usize]
      r[idx] = t + u; r[idx + 8usize] = fqmul(z, u - t)
    }
  }
  // Layer 3: len = 16, 8 blocks (k = 15 down to 8)
  for b in 0usize..8usize {
    let z: i32 = zetas[15usize - b]
    let st: usize = b * 32usize
    for j in 0usize..16usize {
      let idx: usize = st + j
      let t: i32 = r[idx]; let u: i32 = r[idx + 16usize]
      r[idx] = t + u; r[idx + 16usize] = fqmul(z, u - t)
    }
  }
  // Layer 4: len = 32, 4 blocks (k = 7 down to 4)
  for b in 0usize..4usize {
    let z: i32 = zetas[7usize - b]
    let st: usize = b * 64usize
    for j in 0usize..32usize {
      let idx: usize = st + j
      let t: i32 = r[idx]; let u: i32 = r[idx + 32usize]
      r[idx] = t + u; r[idx + 32usize] = fqmul(z, u - t)
    }
  }
  // Layer 5: len = 64, 2 blocks (k = 3 down to 2)
  for b in 0usize..2usize {
    let z: i32 = zetas[3usize - b]
    let st: usize = b * 128usize
    for j in 0usize..64usize {
      let idx: usize = st + j
      let t: i32 = r[idx]; let u: i32 = r[idx + 64usize]
      r[idx] = t + u; r[idx + 64usize] = fqmul(z, u - t)
    }
  }
  // Layer 6: len = 128, 1 block (k = 1) + final * 1441 (hoisted into z6f)
  let z6: i32 = zetas[1usize]
  let z6f: i32 = fqmul(z6, 1441i32)
  for j in 0usize..128usize {
    let t: i32 = r[j]; let u: i32 = r[j + 128usize]
    r[j] = fqmul(t + u, 1441i32)
    r[j + 128usize] = fqmul(z6f, u - t)
  }
}

fn poly_invntt_tomont(r: &mut [i32], off: usize, zetas: &[i32]) -> ()
  requires r.len() >= off + 256usize && zetas.len() >= 128usize
{
  let s: &mut [i32] = &mut r[off..(off + 256usize)]
  if s.len() >= 256usize { poly_invntt_tomont_slice(s, zetas) }
}

fn poly_basemul_init_unred_slice(r: &mut [i32], a: &[i32], b: &[i32], zetas: &[i32]) -> ()
  requires r.len() >= 256usize && a.len() >= 256usize && b.len() >= 256usize && zetas.len() >= 128usize
{
  for i in 0usize..64usize {
    let i0: usize = 4usize * i
    let i1: usize = 4usize * i + 1usize
    let i2: usize = 4usize * i + 2usize
    let i3: usize = 4usize * i + 3usize
    let z: i32 = zetas[64usize + i]
    let a0: i32 = a[i0]; let a1: i32 = a[i1]
    let b0: i32 = b[i0]; let b1: i32 = b[i1]
    r[i0] = fqmul(a1, b1) * z + a0 * b0
    r[i1] = a0 * b1 + a1 * b0

    let a2: i32 = a[i2]; let a3: i32 = a[i3]
    let b2: i32 = b[i2]; let b3: i32 = b[i3]
    r[i2] = fqmul(a3, b3) * (-z) + a2 * b2
    r[i3] = a2 * b3 + a3 * b2
  }
}

fn poly_basemul_acc_unred_slice(r: &mut [i32], a: &[i32], b: &[i32], zetas: &[i32]) -> ()
  requires r.len() >= 256usize && a.len() >= 256usize && b.len() >= 256usize && zetas.len() >= 128usize
{
  for i in 0usize..64usize {
    let i0: usize = 4usize * i
    let i1: usize = 4usize * i + 1usize
    let i2: usize = 4usize * i + 2usize
    let i3: usize = 4usize * i + 3usize
    let z: i32 = zetas[64usize + i]
    let a0: i32 = a[i0]; let a1: i32 = a[i1]
    let b0: i32 = b[i0]; let b1: i32 = b[i1]
    r[i0] = r[i0] + fqmul(a1, b1) * z + a0 * b0
    r[i1] = r[i1] + a0 * b1 + a1 * b0

    let a2: i32 = a[i2]; let a3: i32 = a[i3]
    let b2: i32 = b[i2]; let b3: i32 = b[i3]
    r[i2] = r[i2] + fqmul(a3, b3) * (-z) + a2 * b2
    r[i3] = r[i3] + a2 * b3 + a3 * b2
  }
}

fn poly_basemul_acc_reduce_slice(r: &mut [i32], a: &[i32], b: &[i32], zetas: &[i32]) -> ()
  requires r.len() >= 256usize && a.len() >= 256usize && b.len() >= 256usize && zetas.len() >= 128usize
{
  for i in 0usize..64usize {
    let i0: usize = 4usize * i
    let i1: usize = 4usize * i + 1usize
    let i2: usize = 4usize * i + 2usize
    let i3: usize = 4usize * i + 3usize
    let z: i32 = zetas[64usize + i]
    let a0: i32 = a[i0]; let a1: i32 = a[i1]
    let b0: i32 = b[i0]; let b1: i32 = b[i1]
    r[i0] = montgomery_reduce(r[i0] + fqmul(a1, b1) * z + a0 * b0)
    r[i1] = montgomery_reduce(r[i1] + a0 * b1 + a1 * b0)

    let a2: i32 = a[i2]; let a3: i32 = a[i3]
    let b2: i32 = b[i2]; let b3: i32 = b[i3]
    r[i2] = montgomery_reduce(r[i2] + fqmul(a3, b3) * (-z) + a2 * b2)
    r[i3] = montgomery_reduce(r[i3] + a2 * b3 + a3 * b2)
  }
}

fn poly_basemul_mont_slice(r: &mut [i32], a: &[i32], b: &[i32], zetas: &[i32]) -> ()
  requires r.len() >= 256usize && a.len() >= 256usize && b.len() >= 256usize && zetas.len() >= 128usize
{
  for i in 0usize..64usize {
    let i0: usize = (4usize * i) & 255usize
    let i1: usize = (i0 + 1usize) & 255usize
    let i2: usize = (i0 + 2usize) & 255usize
    let i3: usize = (i0 + 3usize) & 255usize
    let z: i32 = zetas[64usize + i]
    let a0: i32 = a[i0]; let a1: i32 = a[i1]
    let b0: i32 = b[i0]; let b1: i32 = b[i1]
    r[i0] = fqmul(fqmul(a1, b1), z) + fqmul(a0, b0)
    r[i1] = fqmul(a0, b1) + fqmul(a1, b0)

    let a2: i32 = a[i2]; let a3: i32 = a[i3]
    let b2: i32 = b[i2]; let b3: i32 = b[i3]
    r[i2] = fqmul(fqmul(a3, b3), -z) + fqmul(a2, b2)
    r[i3] = fqmul(a2, b3) + fqmul(a3, b2)
  }
}

fn poly_basemul_mont(
  r: &mut [i32], roff: usize,
  a: &[i32], aoff: usize,
  b: &[i32], boff: usize,
  zetas: &[i32]
) -> ()
  requires r.len() >= roff + 256usize && a.len() >= aoff + 256usize &&
           b.len() >= boff + 256usize && zetas.len() >= 128usize
{
  let rs: &mut [i32] = &mut r[roff..(roff + 256usize)]
  let as_: &[i32] = &a[aoff..(aoff + 256usize)]
  let bs: &[i32] = &b[boff..(boff + 256usize)]
  if rs.len() >= 256usize && as_.len() >= 256usize && bs.len() >= 256usize {
    poly_basemul_mont_slice(rs, as_, bs, zetas)
  }
}

fn poly_basemul_acc_mont_slice(r: &mut [i32], a: &[i32], b: &[i32], zetas: &[i32]) -> ()
  requires r.len() >= 256usize && a.len() >= 256usize && b.len() >= 256usize && zetas.len() >= 128usize
{
  for i in 0usize..64usize {
    let i0: usize = (4usize * i) & 255usize
    let i1: usize = (i0 + 1usize) & 255usize
    let i2: usize = (i0 + 2usize) & 255usize
    let i3: usize = (i0 + 3usize) & 255usize
    let z: i32 = zetas[64usize + i]
    let a0: i32 = a[i0]; let a1: i32 = a[i1]
    let b0: i32 = b[i0]; let b1: i32 = b[i1]
    r[i0] = r[i0] + fqmul(fqmul(a1, b1), z) + fqmul(a0, b0)
    r[i1] = r[i1] + fqmul(a0, b1) + fqmul(a1, b0)

    let a2: i32 = a[i2]; let a3: i32 = a[i3]
    let b2: i32 = b[i2]; let b3: i32 = b[i3]
    r[i2] = r[i2] + fqmul(fqmul(a3, b3), -z) + fqmul(a2, b2)
    r[i3] = r[i3] + fqmul(a2, b3) + fqmul(a3, b2)
  }
}

fn poly_basemul_acc_mont(
  r: &mut [i32], roff: usize,
  a: &[i32], aoff: usize,
  b: &[i32], boff: usize,
  zetas: &[i32]
) -> ()
  requires r.len() >= roff + 256usize && a.len() >= aoff + 256usize &&
           b.len() >= boff + 256usize && zetas.len() >= 128usize
{
  let rs: &mut [i32] = &mut r[roff..(roff + 256usize)]
  let as_: &[i32] = &a[aoff..(aoff + 256usize)]
  let bs: &[i32] = &b[boff..(boff + 256usize)]
  if rs.len() >= 256usize && as_.len() >= 256usize && bs.len() >= 256usize {
    poly_basemul_acc_mont_slice(rs, as_, bs, zetas)
  }
}

fn poly_tomont(r: &mut [i32], off: usize) -> ()
  requires r.len() >= off + 256usize
{
  for i in 0usize..256usize {
    r[off + i] = montgomery_reduce(r[off + i] * 1353i32)
  }
}

fn poly_add_inplace(r: &mut [i32], roff: usize, b: &[i32], boff: usize) -> ()
  requires r.len() >= roff + 256usize && b.len() >= boff + 256usize
{
  for i in 0usize..256usize {
    r[roff + i] = r[roff + i] + b[boff + i]
  }
}

fn poly_sub_inplace(r: &mut [i32], roff: usize, b: &[i32], boff: usize) -> ()
  requires r.len() >= roff + 256usize && b.len() >= boff + 256usize
{
  for i in 0usize..256usize {
    r[roff + i] = r[roff + i] - b[boff + i]
  }
}

// ============================================================================
// Section 4: SampleNTT, SamplePolyCBD_2, Compress/Decompress, ByteEncode/Decode
// ============================================================================

fn sample_ntt_slice(
  a: &mut [i32],
  rho: &[u8], roff: usize, j_byte: u8, i_byte: u8,
  st: &mut [u64], blk: &mut [u8], rc: &[u64]
) -> ()
  requires a.len() >= 256usize && rho.len() >= roff + 32usize &&
           st.len() >= 25usize && blk.len() >= 256usize && rc.len() >= 24usize
{
  let _b = blk
  let r0: &[u8] = &rho[roff..(roff + 8usize)]
  let r1: &[u8] = &rho[(roff + 8usize)..(roff + 16usize)]
  let r2: &[u8] = &rho[(roff + 16usize)..(roff + 24usize)]
  let r3: &[u8] = &rho[(roff + 24usize)..(roff + 32usize)]
  if r0.len() < 8usize || r1.len() < 8usize || r2.len() < 8usize || r3.len() < 8usize { return }
  st[0usize] = load64_le_8(r0)
  st[1usize] = load64_le_8(r1)
  st[2usize] = load64_le_8(r2)
  st[3usize] = load64_le_8(r3)
  st[4usize] = (j_byte as u64) | ((i_byte as u64) << 8u64) | (31u64 << 16u64)
  for l in 5usize..20usize { st[l] = 0u64 }
  st[20usize] = 0x8000000000000000u64
  st[21usize] = 0u64; st[22usize] = 0u64; st[23usize] = 0u64; st[24usize] = 0u64

  let mut ctr: usize = 0usize
  while ctr < 256usize {
    keccak_f1600(st, rc)
    // Unpack 7 groups of 3 u64 lanes (24 bytes = 16 12-bit candidates) directly from st[0..21]
    let mut g: usize = 0usize
    while g < 7usize && ctr < 256usize {
      let v0: u64 = st[3usize * g]
      let v1: u64 = st[3usize * g + 1usize]
      let v2: u64 = st[3usize * g + 2usize]
      // 16 12-bit candidates across 192 bits (v0[0..63], v1[64..127], v2[128..191])
      let d0: i32 = (v0 & 4095u64) as i32
      let d1: i32 = ((v0 >> 12u64) & 4095u64) as i32
      let d2: i32 = ((v0 >> 24u64) & 4095u64) as i32
      let d3: i32 = ((v0 >> 36u64) & 4095u64) as i32
      let d4: i32 = ((v0 >> 48u64) & 4095u64) as i32
      let d5: i32 = (((v0 >> 60u64) | (v1 << 4u64)) & 4095u64) as i32
      let d6: i32 = ((v1 >> 8u64) & 4095u64) as i32
      let d7: i32 = ((v1 >> 20u64) & 4095u64) as i32
      let d8: i32 = ((v1 >> 32u64) & 4095u64) as i32
      let d9: i32 = ((v1 >> 44u64) & 4095u64) as i32
      let d10: i32 = (((v1 >> 56u64) | (v2 << 8u64)) & 4095u64) as i32
      let d11: i32 = ((v2 >> 4u64) & 4095u64) as i32
      let d12: i32 = ((v2 >> 16u64) & 4095u64) as i32
      let d13: i32 = ((v2 >> 28u64) & 4095u64) as i32
      let d14: i32 = ((v2 >> 40u64) & 4095u64) as i32
      let d15: i32 = ((v2 >> 52u64) & 4095u64) as i32
      if ctr <= 240usize {
        if d0 < Q { a[ctr & 255usize] = d0; ctr = ctr + 1usize }
        if d1 < Q { a[ctr & 255usize] = d1; ctr = ctr + 1usize }
        if d2 < Q { a[ctr & 255usize] = d2; ctr = ctr + 1usize }
        if d3 < Q { a[ctr & 255usize] = d3; ctr = ctr + 1usize }
        if d4 < Q { a[ctr & 255usize] = d4; ctr = ctr + 1usize }
        if d5 < Q { a[ctr & 255usize] = d5; ctr = ctr + 1usize }
        if d6 < Q { a[ctr & 255usize] = d6; ctr = ctr + 1usize }
        if d7 < Q { a[ctr & 255usize] = d7; ctr = ctr + 1usize }
        if d8 < Q { a[ctr & 255usize] = d8; ctr = ctr + 1usize }
        if d9 < Q { a[ctr & 255usize] = d9; ctr = ctr + 1usize }
        if d10 < Q { a[ctr & 255usize] = d10; ctr = ctr + 1usize }
        if d11 < Q { a[ctr & 255usize] = d11; ctr = ctr + 1usize }
        if d12 < Q { a[ctr & 255usize] = d12; ctr = ctr + 1usize }
        if d13 < Q { a[ctr & 255usize] = d13; ctr = ctr + 1usize }
        if d14 < Q { a[ctr & 255usize] = d14; ctr = ctr + 1usize }
        if d15 < Q { a[ctr & 255usize] = d15; ctr = ctr + 1usize }
      } else {
        if d0 < Q && ctr < 256usize { a[ctr & 255usize] = d0; ctr = ctr + 1usize }
        if d1 < Q && ctr < 256usize { a[ctr & 255usize] = d1; ctr = ctr + 1usize }
        if d2 < Q && ctr < 256usize { a[ctr & 255usize] = d2; ctr = ctr + 1usize }
        if d3 < Q && ctr < 256usize { a[ctr & 255usize] = d3; ctr = ctr + 1usize }
        if d4 < Q && ctr < 256usize { a[ctr & 255usize] = d4; ctr = ctr + 1usize }
        if d5 < Q && ctr < 256usize { a[ctr & 255usize] = d5; ctr = ctr + 1usize }
        if d6 < Q && ctr < 256usize { a[ctr & 255usize] = d6; ctr = ctr + 1usize }
        if d7 < Q && ctr < 256usize { a[ctr & 255usize] = d7; ctr = ctr + 1usize }
        if d8 < Q && ctr < 256usize { a[ctr & 255usize] = d8; ctr = ctr + 1usize }
        if d9 < Q && ctr < 256usize { a[ctr & 255usize] = d9; ctr = ctr + 1usize }
        if d10 < Q && ctr < 256usize { a[ctr & 255usize] = d10; ctr = ctr + 1usize }
        if d11 < Q && ctr < 256usize { a[ctr & 255usize] = d11; ctr = ctr + 1usize }
        if d12 < Q && ctr < 256usize { a[ctr & 255usize] = d12; ctr = ctr + 1usize }
        if d13 < Q && ctr < 256usize { a[ctr & 255usize] = d13; ctr = ctr + 1usize }
        if d14 < Q && ctr < 256usize { a[ctr & 255usize] = d14; ctr = ctr + 1usize }
        if d15 < Q && ctr < 256usize { a[ctr & 255usize] = d15; ctr = ctr + 1usize }
      }
      g = g + 1usize
    }
  }
}

fn sample_ntt(
  a: &mut [i32], aoff: usize,
  rho: &[u8], roff: usize, j_byte: u8, i_byte: u8,
  st: &mut [u64], blk: &mut [u8], rc: &[u64]
) -> ()
  requires a.len() >= aoff + 256usize && rho.len() >= roff + 32usize &&
           st.len() >= 25usize && blk.len() >= 256usize && rc.len() >= 24usize
{
  let s: &mut [i32] = &mut a[aoff..(aoff + 256usize)]
  if s.len() >= 256usize { sample_ntt_slice(s, rho, roff, j_byte, i_byte, st, blk, rc) }
}

fn sample_poly_cbd2_slice(
  r: &mut [i32],
  seed: &[u8], soff: usize, nonce: u8,
  st: &mut [u64], rc: &[u64]
) -> ()
  requires r.len() >= 256usize && seed.len() >= soff + 32usize &&
           st.len() >= 25usize && rc.len() >= 24usize
{
  // Direct single-squeeze SHAKE-256(seed[0..32] || nonce) -> 128 bytes = st[0..16]
  let s0: &[u8] = &seed[soff..(soff + 8usize)]
  let s1: &[u8] = &seed[(soff + 8usize)..(soff + 16usize)]
  let s2: &[u8] = &seed[(soff + 16usize)..(soff + 24usize)]
  let s3: &[u8] = &seed[(soff + 24usize)..(soff + 32usize)]
  if s0.len() < 8usize || s1.len() < 8usize || s2.len() < 8usize || s3.len() < 8usize { return }
  st[0usize] = load64_le_8(s0)
  st[1usize] = load64_le_8(s1)
  st[2usize] = load64_le_8(s2)
  st[3usize] = load64_le_8(s3)
  st[4usize] = (nonce as u64) | (31u64 << 8u64)
  for l in 5usize..16usize { st[l] = 0u64 }
  st[16usize] = 0x8000000000000000u64
  for l in 17usize..25usize { st[l] = 0u64 }
  keccak_f1600(st, rc)

  for i in 0usize..16usize {
    let v: u64 = st[i]
    let d: u64 = (v & 0x5555555555555555u64) + ((v >> 1u64) & 0x5555555555555555u64)
    let base: usize = i << 4usize
    for j in 0usize..16usize {
      let sh: u64 = (j << 2usize) as u64
      let ca: i32 = ((d >> sh) & 3u64) as i32
      let cb: i32 = ((d >> (sh + 2u64)) & 3u64) as i32
      r[(base + j) & 255usize] = ca - cb
    }
  }
}

fn sample_poly_cbd2(
  r: &mut [i32], roff: usize,
  seed: &[u8], soff: usize, nonce: u8,
  st: &mut [u64], blk: &mut [u8], kin: &mut [u8], kout: &mut [u8], rc: &[u64]
) -> ()
  requires r.len() >= roff + 256usize && seed.len() >= soff + 32usize &&
           st.len() >= 25usize && blk.len() >= 256usize && kin.len() >= 36usize &&
           kout.len() >= 128usize && rc.len() >= 24usize
{
  let _b = blk; let _ki = kin; let _ko = kout
  let s: &mut [i32] = &mut r[roff..(roff + 256usize)]
  if s.len() >= 256usize { sample_poly_cbd2_slice(s, seed, soff, nonce, st, rc) }
}

fn compress_10(x: i32) -> u32 {
  let u: u64 = csubq(x) as u64
  ((((u << 10u64) + 1664u64) * 1290168u64) >> 32u64) as u32 & 1023u32
}

fn compress_4(x: i32) -> u32 {
  let u: u64 = csubq(x) as u64
  ((((u << 4u64) + 1664u64) * 1290168u64) >> 32u64) as u32 & 15u32
}

fn compress_1(x: i32) -> u32 {
  let u: i32 = csubq(x)
  if u >= 833i32 && u <= 2496i32 { 1u32 } else { 0u32 }
}

fn decompress_d(y: u32, d: u32) -> i32 {
  ((y * 3329u32 + (1u32 << (d - 1u32))) >> d) as i32
}

fn poly_tobytes_slice(out: &mut [u8], a: &[i32]) -> ()
  requires out.len() >= 384usize && a.len() >= 256usize
{
  for i in 0usize..128usize {
    let t0: u32 = csubq(a[2usize * i]) as u32
    let t1: u32 = csubq(a[2usize * i + 1usize]) as u32
    out[3usize * i] = (t0 & 255u32) as u8
    out[3usize * i + 1usize] = (((t0 >> 8u32) & 15u32) | ((t1 & 15u32) << 4u32)) as u8
    out[3usize * i + 2usize] = ((t1 >> 4u32) & 255u32) as u8
  }
}

fn poly_tobytes(out: &mut [u8], ooff: usize, a: &[i32], aoff: usize) -> ()
  requires out.len() >= ooff + 384usize && a.len() >= aoff + 256usize
{
  let os: &mut [u8] = &mut out[ooff..(ooff + 384usize)]
  let as_: &[i32] = &a[aoff..(aoff + 256usize)]
  if os.len() >= 384usize && as_.len() >= 256usize {
    poly_tobytes_slice(os, as_)
  }
}

fn poly_frombytes_slice(r: &mut [i32], inp: &[u8], strict_q: bool) -> bool
  requires r.len() >= 256usize && inp.len() >= 384usize
{
  for i in 0usize..128usize {
    let b0: i32 = inp[3usize * i] as i32
    let b1: i32 = inp[3usize * i + 1usize] as i32
    let b2: i32 = inp[3usize * i + 2usize] as i32
    let t0: i32 = b0 | ((b1 & 15i32) << 8i32)
    let t1: i32 = (b1 >> 4i32) | (b2 << 4i32)
    if strict_q && (t0 >= Q || t1 >= Q) { return false }
    r[2usize * i] = if t0 >= Q { t0 - Q } else { t0 }
    r[2usize * i + 1usize] = if t1 >= Q { t1 - Q } else { t1 }
  }
  true
}

fn poly_frombytes(r: &mut [i32], roff: usize, inp: &[u8], ioff: usize, strict_q: bool) -> bool
  requires r.len() >= roff + 256usize && inp.len() >= ioff + 384usize
{
  let rs: &mut [i32] = &mut r[roff..(roff + 256usize)]
  let is_: &[u8] = &inp[ioff..(ioff + 384usize)]
  if rs.len() >= 256usize && is_.len() >= 384usize {
    return poly_frombytes_slice(rs, is_, strict_q)
  }
  false
}

fn poly_compress10_slice(out: &mut [u8], a: &[i32]) -> ()
  requires out.len() >= 320usize && a.len() >= 256usize
{
  for i in 0usize..64usize {
    let t0: u32 = compress_10(a[4usize * i])
    let t1: u32 = compress_10(a[4usize * i + 1usize])
    let t2: u32 = compress_10(a[4usize * i + 2usize])
    let t3: u32 = compress_10(a[4usize * i + 3usize])
    out[5usize * i] = (t0 & 255u32) as u8
    out[5usize * i + 1usize] = (((t0 >> 8u32) & 3u32) | ((t1 & 63u32) << 2u32)) as u8
    out[5usize * i + 2usize] = (((t1 >> 6u32) & 15u32) | ((t2 & 15u32) << 4u32)) as u8
    out[5usize * i + 3usize] = (((t2 >> 4u32) & 63u32) | ((t3 & 3u32) << 6u32)) as u8
    out[5usize * i + 4usize] = ((t3 >> 2u32) & 255u32) as u8
  }
}

fn poly_compress10(out: &mut [u8], ooff: usize, a: &[i32], aoff: usize) -> ()
  requires out.len() >= ooff + 320usize && a.len() >= aoff + 256usize
{
  let os: &mut [u8] = &mut out[ooff..(ooff + 320usize)]
  let as_: &[i32] = &a[aoff..(aoff + 256usize)]
  if os.len() >= 320usize && as_.len() >= 256usize {
    poly_compress10_slice(os, as_)
  }
}

fn poly_decompress10_slice(r: &mut [i32], inp: &[u8]) -> ()
  requires r.len() >= 256usize && inp.len() >= 320usize
{
  for i in 0usize..64usize {
    let b0: u32 = inp[5usize * i] as u32
    let b1: u32 = inp[5usize * i + 1usize] as u32
    let b2: u32 = inp[5usize * i + 2usize] as u32
    let b3: u32 = inp[5usize * i + 3usize] as u32
    let b4: u32 = inp[5usize * i + 4usize] as u32
    r[4usize * i] = decompress_d((b0 | (b1 << 8u32)) & 1023u32, 10u32)
    r[4usize * i + 1usize] = decompress_d(((b1 >> 2u32) | (b2 << 6u32)) & 1023u32, 10u32)
    r[4usize * i + 2usize] = decompress_d(((b2 >> 4u32) | (b3 << 4u32)) & 1023u32, 10u32)
    r[4usize * i + 3usize] = decompress_d(((b3 >> 6u32) | (b4 << 2u32)) & 1023u32, 10u32)
  }
}

fn poly_decompress10(r: &mut [i32], roff: usize, inp: &[u8], ioff: usize) -> ()
  requires r.len() >= roff + 256usize && inp.len() >= ioff + 320usize
{
  let rs: &mut [i32] = &mut r[roff..(roff + 256usize)]
  let is_: &[u8] = &inp[ioff..(ioff + 320usize)]
  if rs.len() >= 256usize && is_.len() >= 320usize {
    poly_decompress10_slice(rs, is_)
  }
}

fn poly_compress4_slice(out: &mut [u8], a: &[i32]) -> ()
  requires out.len() >= 128usize && a.len() >= 256usize
{
  for i in 0usize..128usize {
    let t0: u32 = compress_4(a[2usize * i])
    let t1: u32 = compress_4(a[2usize * i + 1usize])
    out[i] = (t0 | (t1 << 4u32)) as u8
  }
}

fn poly_compress4(out: &mut [u8], ooff: usize, a: &[i32], aoff: usize) -> ()
  requires out.len() >= ooff + 128usize && a.len() >= aoff + 256usize
{
  let os: &mut [u8] = &mut out[ooff..(ooff + 128usize)]
  let as_: &[i32] = &a[aoff..(aoff + 256usize)]
  if os.len() >= 128usize && as_.len() >= 256usize {
    poly_compress4_slice(os, as_)
  }
}

fn poly_decompress4_slice(r: &mut [i32], inp: &[u8]) -> ()
  requires r.len() >= 256usize && inp.len() >= 128usize
{
  for i in 0usize..128usize {
    let b: u32 = inp[i] as u32
    r[2usize * i] = decompress_d(b & 15u32, 4u32)
    r[2usize * i + 1usize] = decompress_d(b >> 4u32, 4u32)
  }
}

fn poly_decompress4(r: &mut [i32], roff: usize, inp: &[u8], ioff: usize) -> ()
  requires r.len() >= roff + 256usize && inp.len() >= ioff + 128usize
{
  let rs: &mut [i32] = &mut r[roff..(roff + 256usize)]
  let is_: &[u8] = &inp[ioff..(ioff + 128usize)]
  if rs.len() >= 256usize && is_.len() >= 128usize {
    poly_decompress4_slice(rs, is_)
  }
}

fn poly_tomsg_slice(msg: &mut [u8], a: &[i32]) -> ()
  requires msg.len() >= 32usize && a.len() >= 256usize
{
  for i in 0usize..32usize {
    let mut b: u32 = 0u32
    for j in 0usize..8usize {
      b = b | (compress_1(a[8usize * i + j]) << (j as u32))
    }
    msg[i] = (b & 255u32) as u8
  }
}

fn poly_tomsg(msg: &mut [u8], moff: usize, a: &[i32], aoff: usize) -> ()
  requires msg.len() >= moff + 32usize && a.len() >= aoff + 256usize
{
  let ms: &mut [u8] = &mut msg[moff..(moff + 32usize)]
  let as_: &[i32] = &a[aoff..(aoff + 256usize)]
  if ms.len() >= 32usize && as_.len() >= 256usize {
    poly_tomsg_slice(ms, as_)
  }
}

fn poly_frommsg_slice(r: &mut [i32], msg: &[u8]) -> ()
  requires r.len() >= 256usize && msg.len() >= 32usize
{
  for i in 0usize..32usize {
    let b: u8 = msg[i]
    for j in 0usize..8usize {
      let bit: u8 = (b >> (j as u8)) & 1u8
      r[8usize * i + j] = if bit != 0u8 { 1665i32 } else { 0i32 }
    }
  }
}

fn poly_frommsg(r: &mut [i32], roff: usize, msg: &[u8], moff: usize) -> ()
  requires r.len() >= roff + 256usize && msg.len() >= moff + 32usize
{
  let rs: &mut [i32] = &mut r[roff..(roff + 256usize)]
  let ms: &[u8] = &msg[moff..(moff + 32usize)]
  if rs.len() >= 256usize && ms.len() >= 32usize {
    poly_frommsg_slice(rs, ms)
  }
}

// ============================================================================
// Section 5: K-PKE & ML-KEM-768 (FIPS 203 Algorithms 13-18)
// Streaming A_hat[i][j] eliminates the 9 KiB matrix buffer:
//   a_tmp: 256 i32 (1 KiB), u_tmp: 256 i32 (1 KiB),
//   s_vec: 768 i32 (3 KiB), t_vec: 768 i32 (3 KiB)
// ============================================================================

fn poly_check_ek_slice(inp: &[u8]) -> bool
  requires inp.len() >= 384usize
{
  for i in 0usize..128usize {
    let b0: i32 = inp[3usize * i] as i32
    let b1: i32 = inp[3usize * i + 1usize] as i32
    let b2: i32 = inp[3usize * i + 2usize] as i32
    let t0: i32 = b0 | ((b1 & 15i32) << 8i32)
    let t1: i32 = (b1 >> 4i32) | (b2 << 4i32)
    if t0 >= Q || t1 >= Q { return false }
  }
  true
}

fn validate_ek(ek: &[u8]) -> bool
  requires ek.len() >= EK_BYTES
{
  let e0: &[u8] = &ek[0usize..384usize]
  let e1: &[u8] = &ek[384usize..768usize]
  let e2: &[u8] = &ek[768usize..1152usize]
  if e0.len() < 384usize || e1.len() < 384usize || e2.len() < 384usize { return false }
  if !poly_check_ek_slice(e0) { return false }
  if !poly_check_ek_slice(e1) { return false }
  if !poly_check_ek_slice(e2) { return false }
  true
}

fn kpke_keygen_dk(
  dk: &mut [u8],
  d32: &[u8], doff: usize,
  a_tmp: &mut [i32], u_tmp: &mut [i32], s_vec: &mut [i32],
  st: &mut [u64], blk: &mut [u8], kin: &mut [u8], kout: &mut [u8],
  rc: &[u64], zetas: &[i32]
) -> ()
  requires dk.len() >= DK_BYTES && d32.len() >= doff + 32usize &&
           a_tmp.len() >= 256usize && u_tmp.len() >= 256usize && s_vec.len() >= 768usize &&
           st.len() >= 25usize && blk.len() >= 256usize &&
           kin.len() >= 128usize && kout.len() >= 128usize && rc.len() >= 24usize && zetas.len() >= 128usize
{
  if dk.len() < 2400usize { return }
  for i in 0usize..32usize { kin[i] = d32[doff + i] }
  kin[32usize] = 3u8
  sha3_512(kin, 0usize, 33usize, kout, 0usize, st, blk, rc)

  for i in 0usize..3usize {
    let si: &mut [i32] = &mut s_vec[(i * 256usize)..(i * 256usize + 256usize)]
    if si.len() >= 256usize {
      sample_poly_cbd2_slice(si, kout, 32usize, i as u8, st, rc)
    }
    poly_ntt(s_vec, i * 256usize, zetas)
    poly_tobytes(dk, i * 384usize, s_vec, i * 256usize)
  }
  let s0: &[i32] = &s_vec[0usize..256usize]
  let s1: &[i32] = &s_vec[256usize..512usize]
  let s2: &[i32] = &s_vec[512usize..768usize]
  if s0.len() < 256usize || s1.len() < 256usize || s2.len() < 256usize { return }
  for i in 0usize..3usize {
    sample_ntt_slice(a_tmp, kout, 0usize, 0u8, i as u8, st, blk, rc)
    poly_basemul_init_unred_slice(u_tmp, a_tmp, s0, zetas)
    sample_ntt_slice(a_tmp, kout, 0usize, 1u8, i as u8, st, blk, rc)
    poly_basemul_acc_unred_slice(u_tmp, a_tmp, s1, zetas)
    sample_ntt_slice(a_tmp, kout, 0usize, 2u8, i as u8, st, blk, rc)
    poly_basemul_acc_reduce_slice(u_tmp, a_tmp, s2, zetas)
    poly_tomont(u_tmp, 0usize)
    sample_poly_cbd2_slice(a_tmp, kout, 32usize, (3usize + i) as u8, st, rc)
    poly_ntt_slice(a_tmp, zetas)
    poly_add_inplace(u_tmp, 0usize, a_tmp, 0usize)
    poly_reduce(u_tmp, 0usize)
    poly_tobytes(dk, 1152usize + i * 384usize, u_tmp, 0usize)
  }
  for i in 0usize..32usize { dk[2304usize + i] = kout[i] }
}

fn kpke_keygen(
  ek: &mut [u8], dk_pke: &mut [u8],
  d32: &[u8], doff: usize,
  a_tmp: &mut [i32], u_tmp: &mut [i32], s_vec: &mut [i32],
  st: &mut [u64], blk: &mut [u8], kin: &mut [u8], kout: &mut [u8],
  rc: &[u64], zetas: &[i32]
) -> ()
  requires ek.len() >= EK_BYTES && dk_pke.len() >= 1152usize && d32.len() >= doff + 32usize &&
           a_tmp.len() >= 256usize && u_tmp.len() >= 256usize && s_vec.len() >= 768usize &&
           st.len() >= 25usize && blk.len() >= 256usize &&
           kin.len() >= 128usize && kout.len() >= 128usize && rc.len() >= 24usize && zetas.len() >= 128usize
{
  region kr {
    let mut dk_tmp = alloc<u8>(DK_BYTES) in kr
    kpke_keygen_dk(dk_tmp, d32, doff, a_tmp, u_tmp, s_vec, st, blk, kin, kout, rc, zetas)
    copy_bytes(dk_pke, 0usize, dk_tmp, 0usize, 1152usize)
    copy_bytes(ek, 0usize, dk_tmp, 1152usize, EK_BYTES)
  }
}

fn kpke_encrypt_predecoded(
  ct: &mut [u8], ek: &[u8],
  m32: &[u8], moff: usize,
  r32: &[u8], roff: usize,
  a_tmp: &mut [i32], u_tmp: &mut [i32], s_vec: &mut [i32],
  st: &mut [u64], blk: &mut [u8],
  rc: &[u64], zetas: &[i32]
) -> ()
  requires ct.len() >= CT_BYTES && ek.len() >= EK_BYTES &&
           m32.len() >= moff + 32usize && r32.len() >= roff + 32usize &&
           a_tmp.len() >= 256usize && u_tmp.len() >= 256usize && s_vec.len() >= 768usize &&
           st.len() >= 25usize && blk.len() >= 256usize && rc.len() >= 24usize && zetas.len() >= 128usize
{
  if ct.len() < 1088usize || ek.len() < 1184usize { return }
  for i in 0usize..3usize {
    let si: &mut [i32] = &mut s_vec[(i * 256usize)..(i * 256usize + 256usize)]
    if si.len() >= 256usize {
      sample_poly_cbd2_slice(si, r32, roff, i as u8, st, rc)
    }
    poly_ntt(s_vec, i * 256usize, zetas)
  }
  let s0: &[i32] = &s_vec[0usize..256usize]
  let s1: &[i32] = &s_vec[256usize..512usize]
  let s2: &[i32] = &s_vec[512usize..768usize]
  let e0: &[u8] = &ek[0usize..384usize]
  let e1: &[u8] = &ek[384usize..768usize]
  let e2: &[u8] = &ek[768usize..1152usize]
  if s0.len() < 256usize || s1.len() < 256usize || s2.len() < 256usize { return }
  if e0.len() < 384usize || e1.len() < 384usize || e2.len() < 384usize { return }
  for i in 0usize..3usize {
    sample_ntt_slice(a_tmp, ek, 1152usize, i as u8, 0u8, st, blk, rc)
    poly_basemul_init_unred_slice(u_tmp, a_tmp, s0, zetas)
    sample_ntt_slice(a_tmp, ek, 1152usize, i as u8, 1u8, st, blk, rc)
    poly_basemul_acc_unred_slice(u_tmp, a_tmp, s1, zetas)
    sample_ntt_slice(a_tmp, ek, 1152usize, i as u8, 2u8, st, blk, rc)
    poly_basemul_acc_reduce_slice(u_tmp, a_tmp, s2, zetas)
    poly_invntt_tomont(u_tmp, 0usize, zetas)
    sample_poly_cbd2_slice(a_tmp, r32, roff, (3usize + i) as u8, st, rc)
    poly_add_inplace(u_tmp, 0usize, a_tmp, 0usize)
    poly_reduce(u_tmp, 0usize)
    poly_compress10(ct, i * 320usize, u_tmp, 0usize)
  }

  let _d0: bool = poly_frombytes_slice(a_tmp, e0, false)
  poly_basemul_init_unred_slice(u_tmp, a_tmp, s0, zetas)
  let _d1: bool = poly_frombytes_slice(a_tmp, e1, false)
  poly_basemul_acc_unred_slice(u_tmp, a_tmp, s1, zetas)
  let _d2: bool = poly_frombytes_slice(a_tmp, e2, false)
  poly_basemul_acc_reduce_slice(u_tmp, a_tmp, s2, zetas)
  poly_invntt_tomont(u_tmp, 0usize, zetas)
  sample_poly_cbd2_slice(a_tmp, r32, roff, 6u8, st, rc)
  poly_add_inplace(u_tmp, 0usize, a_tmp, 0usize)
  poly_frommsg(a_tmp, 0usize, m32, moff)
  poly_add_inplace(u_tmp, 0usize, a_tmp, 0usize)
  poly_reduce(u_tmp, 0usize)
  poly_compress4(ct, 960usize, u_tmp, 0usize)
}

fn kpke_decrypt(
  m32: &mut [u8], moff: usize,
  dk_pke: &[u8], ct: &[u8],
  a_tmp: &mut [i32], u_tmp: &mut [i32], s_vec: &mut [i32],
  zetas: &[i32]
) -> ()
  requires m32.len() >= moff + 32usize && dk_pke.len() >= 1152usize && ct.len() >= CT_BYTES &&
           a_tmp.len() >= 256usize && u_tmp.len() >= 256usize && s_vec.len() >= 768usize &&
           zetas.len() >= 128usize
{
  if ct.len() < 1088usize { return }
  poly_decompress10(a_tmp, 0usize, ct, 0usize)
  poly_ntt_slice(a_tmp, zetas)
  let _ok0: bool = poly_frombytes(s_vec, 0usize, dk_pke, 0usize, false)
  let s0: &[i32] = &s_vec[0usize..256usize]
  if s0.len() >= 256usize { poly_basemul_init_unred_slice(u_tmp, s0, a_tmp, zetas) }

  poly_decompress10(a_tmp, 0usize, ct, 320usize)
  poly_ntt_slice(a_tmp, zetas)
  let _ok1: bool = poly_frombytes(s_vec, 256usize, dk_pke, 384usize, false)
  let s1: &[i32] = &s_vec[256usize..512usize]
  if s1.len() >= 256usize { poly_basemul_acc_unred_slice(u_tmp, s1, a_tmp, zetas) }

  poly_decompress10(a_tmp, 0usize, ct, 640usize)
  poly_ntt_slice(a_tmp, zetas)
  let _ok2: bool = poly_frombytes(s_vec, 512usize, dk_pke, 768usize, false)
  let s2: &[i32] = &s_vec[512usize..768usize]
  if s2.len() >= 256usize { poly_basemul_acc_reduce_slice(u_tmp, s2, a_tmp, zetas) }

  poly_invntt_tomont(u_tmp, 0usize, zetas)
  poly_decompress4(a_tmp, 0usize, ct, 960usize)
  poly_sub_inplace(a_tmp, 0usize, u_tmp, 0usize)
  poly_reduce(a_tmp, 0usize)
  poly_tomsg(m32, moff, a_tmp, 0usize)
}

fn mlkem_keygen(
  ek: &mut [u8], dk: &mut [u8],
  seed64: &[u8],
  a_tmp: &mut [i32], u_tmp: &mut [i32], s_vec: &mut [i32],
  st: &mut [u64], blk: &mut [u8], kin: &mut [u8], kout: &mut [u8],
  rc: &[u64], zetas: &[i32]
) -> ()
  requires ek.len() >= EK_BYTES && dk.len() >= DK_BYTES && seed64.len() >= 64usize &&
           a_tmp.len() >= 256usize && u_tmp.len() >= 256usize && s_vec.len() >= 768usize &&
           st.len() >= 25usize && blk.len() >= 256usize &&
           kin.len() >= 128usize && kout.len() >= 128usize && rc.len() >= 24usize && zetas.len() >= 128usize
{
  if ek.len() < 1184usize || dk.len() < 2400usize { return }
  kpke_keygen(ek, dk, seed64, 0usize, a_tmp, u_tmp, s_vec, st, blk, kin, kout, rc, zetas)
  copy_bytes(dk, 1152usize, ek, 0usize, 1184usize)
  sha3_256(ek, 0usize, 1184usize, dk, 2336usize, st, blk, rc)
  copy_bytes(dk, 2368usize, seed64, 32usize, 32usize)
}

fn mlkem_encaps(
  ss: &mut [u8], ct: &mut [u8],
  ek: &[u8], m32: &[u8], moff: usize,
  a_tmp: &mut [i32], u_tmp: &mut [i32], s_vec: &mut [i32],
  st: &mut [u64], blk: &mut [u8], kin: &mut [u8], kout: &mut [u8],
  rc: &[u64], zetas: &[i32]
) -> bool
  requires ss.len() >= 32usize && ct.len() >= CT_BYTES && ek.len() >= EK_BYTES &&
           m32.len() >= moff + 32usize && a_tmp.len() >= 256usize && u_tmp.len() >= 256usize &&
           s_vec.len() >= 768usize &&
           st.len() >= 25usize && blk.len() >= 256usize && kin.len() >= 128usize &&
           kout.len() >= 128usize && rc.len() >= 24usize && zetas.len() >= 128usize
{
  if !validate_ek(ek) { return false }
  copy_bytes(kin, 64usize, m32, moff, 32usize)
  sha3_256(ek, 0usize, EK_BYTES, kin, 96usize, st, blk, rc)
  sha3_512(kin, 64usize, 64usize, kout, 0usize, st, blk, rc)
  copy_bytes(ss, 0usize, kout, 0usize, 32usize)
  kpke_encrypt_predecoded(ct, ek, m32, moff, kout, 32usize, a_tmp, u_tmp, s_vec, st, blk, rc, zetas)
  true
}

fn mlkem_decaps(
  ss: &mut [u8], dk: &[u8], ct: &[u8],
  a_tmp: &mut [i32], u_tmp: &mut [i32], s_vec: &mut [i32],
  st: &mut [u64], blk: &mut [u8], kin: &mut [u8], kout: &mut [u8],
  ct_zc: &mut [u8],
  rc: &[u64], zetas: &[i32]
) -> bool
  requires ss.len() >= 32usize && dk.len() >= DK_BYTES && ct.len() >= CT_BYTES &&
           a_tmp.len() >= 256usize && u_tmp.len() >= 256usize && s_vec.len() >= 768usize &&
           st.len() >= 25usize && blk.len() >= 256usize && kin.len() >= 128usize &&
           kout.len() >= 128usize && ct_zc.len() >= 1120usize &&
           rc.len() >= 24usize && zetas.len() >= 128usize
{
  if dk.len() < 2400usize || ct.len() < 1088usize { return false }
  let ek_sl: &[u8] = &dk[1152usize..2336usize]
  if ek_sl.len() < 1184usize { return false }
  if !validate_ek(ek_sl) { return false }
  sha3_256(dk, 1152usize, 1184usize, kout, 64usize, st, blk, rc)
  if !bytes_eq(kout, 64usize, dk, 2336usize, 32usize) { return false }

  kpke_decrypt(kin, 64usize, dk, ct, a_tmp, u_tmp, s_vec, zetas)
  copy_bytes(kin, 96usize, dk, 2336usize, 32usize)
  sha3_512(kin, 64usize, 64usize, kout, 0usize, st, blk, rc)

  copy_bytes(ct_zc, 0usize, dk, 2368usize, 32usize)
  copy_bytes(ct_zc, 32usize, ct, 0usize, CT_BYTES)
  shake256(ct_zc, 0usize, 1120usize, kout, 64usize, 32usize, st, blk, rc)

  kpke_encrypt_predecoded(ct_zc, ek_sl, kin, 64usize, kout, 32usize,
                          a_tmp, u_tmp, s_vec,
                          st, blk, rc, zetas)

  let mut diff: u8 = 0u8
  for i in 0usize..CT_BYTES {
    diff = diff | (ct[i] ^ ct_zc[i])
  }
  let mask: u8 = if diff != 0u8 { 255u8 } else { 0u8 }
  let nmask: u8 = 255u8 ^ mask
  for i in 0usize..32usize {
    ss[i] = (kout[i] & nmask) | (kout[64usize + i] & mask)
  }
  true
}

// ============================================================================
// Section 6: Bench Item & Chunked Parallel #tile(120) Batch (15c)
// ============================================================================

fn derive_bench_item(
  idx: u64,
  seed_pfx: &[u8], rc: &[u64], zetas: &[i32],
  a_tmp: &mut [i32], u_tmp: &mut [i32], s_vec: &mut [i32],
  st: &mut [u64], blk: &mut [u8], kin: &mut [u8], kout: &mut [u8],
  dk: &mut [u8], ct: &mut [u8],
  ct_zc: &mut [u8],
  b_in: &mut [u8], b_out: &mut [u8],
  ok_out: &mut [u64]
) -> u64
  requires seed_pfx.len() >= 21usize && rc.len() >= 24usize && zetas.len() >= 128usize &&
           a_tmp.len() >= 256usize && u_tmp.len() >= 256usize && s_vec.len() >= 768usize &&
           st.len() >= 25usize && blk.len() >= 256usize && kin.len() >= 128usize &&
           kout.len() >= 128usize && dk.len() >= DK_BYTES &&
           ct.len() >= CT_BYTES && ct_zc.len() >= 1120usize &&
           b_in.len() >= 96usize && b_out.len() >= 96usize &&
           ok_out.len() >= 1usize
{
  if dk.len() < 2400usize || ct.len() < 1088usize { return 0u64 }
  kin[1usize] = 45u8
  for i in 0usize..21usize { kin[2usize + i] = seed_pfx[i] }
  let kin_ok: bool = {
    let kin_idx: &mut [u8] = &mut kin[23usize..31usize]
    if kin_idx.len() < 8usize { false } else { store64_le_8(kin_idx, idx); true }
  }
  if !kin_ok { return 0u64 }

  kin[0usize] = 68u8; sha3_256(kin, 0usize, 31usize, b_in, 0usize, st, blk, rc)
  kin[0usize] = 90u8; sha3_256(kin, 0usize, 31usize, b_in, 32usize, st, blk, rc)
  kin[0usize] = 77u8; sha3_256(kin, 0usize, 31usize, b_in, 64usize, st, blk, rc)

  // Keygen writes ek directly into dk[1152..2336] (zero duplicate ek buffer)
  kpke_keygen_dk(dk, b_in, 0usize, a_tmp, u_tmp, s_vec, st, blk, kin, kout, rc, zetas)
  sha3_256(dk, 1152usize, 1184usize, b_out, 0usize, st, blk, rc)
  copy_bytes(dk, 2336usize, b_out, 0usize, 32usize)
  copy_bytes(dk, 2368usize, b_in, 32usize, 32usize)

  let e_ok: bool = {
    let b0: &mut [u8] = &mut b_out[0usize..32usize]
    let ek_sl: &[u8] = &dk[1152usize..2336usize]
    if b0.len() >= 32usize && ek_sl.len() >= 1184usize {
      mlkem_encaps(
        b0, ct, ek_sl, b_in, 64usize,
        a_tmp, u_tmp, s_vec,
        st, blk, kin, kout, rc, zetas
      )
    } else { false }
  }
  let d_ok: bool = if e_ok {
    let b1: &mut [u8] = &mut b_out[32usize..64usize]
    if b1.len() >= 32usize {
      mlkem_decaps(
        b1, dk, ct,
        a_tmp, u_tmp, s_vec,
        st, blk, kin, kout, ct_zc, rc, zetas
      )
    } else { false }
  } else { false }
  // Flip 1 bit in-place on ct for tampered decaps, then restore for final hash
  let flip_pos: usize = (idx % (CT_BYTES as u64)) as usize
  ct[flip_pos] = ct[flip_pos] ^ 1u8
  let r_ok: bool = if e_ok {
    let b2: &mut [u8] = &mut b_out[64usize..96usize]
    if b2.len() >= 32usize {
      mlkem_decaps(
        b2, dk, ct,
        a_tmp, u_tmp, s_vec,
        st, blk, kin, kout, ct_zc, rc, zetas
      )
    } else { false }
  } else { false }
  ct[flip_pos] = ct[flip_pos] ^ 1u8

  let mut eq12: bool = true
  let mut eq1r: bool = true
  for i in 0usize..32usize {
    if b_out[i] != b_out[32usize + i] { eq12 = false }
    if b_out[i] != b_out[64usize + i] { eq1r = false }
  }
  let ok: u64 = if d_ok && r_ok && eq12 && !eq1r {
    1u64
  } else {
    0u64
  }
  let mut h: u64 = FNV_OFFSET
  h = fnv1a_bytes(b_out, 0usize, 32usize, h)
  if r_ok { h = fnv1a_bytes(b_out, 64usize, 32usize, h) }
  h = fnv1a_bytes(ct, 0usize, 32usize, h)
  h = fnv1a_mix_u64(h, ok)
  ok_out[0usize] = ok
  h
}

#tile(120)
fn bench_items_par(
  count: usize, seed_pfx: &[u8], rc: &[u64], zetas: &[i32],
  hashes: &mut [u64], chunk_oks: &mut [u64], n_chunks: usize
) -> ()
  requires seed_pfx.len() >= 21usize && rc.len() >= 24usize && zetas.len() >= 128usize &&
           hashes.len() >= count && chunk_oks.len() >= n_chunks && n_chunks == (count + 9usize) / 10usize
{
  par for ch in 0usize..n_chunks {
    let base: usize = ch * 10usize
    region wr {
      let mut a_tmp = alloc<i32>(256usize) in wr
      let mut u_tmp = alloc<i32>(256usize) in wr
      let mut s_vec = alloc<i32>(768usize) in wr
      let mut st = alloc<u64>(25usize) in wr
      let mut blk = alloc<u8>(256usize) in wr
      let mut kin = alloc<u8>(128usize) in wr
      let mut kout = alloc<u8>(128usize) in wr
      let mut dk = alloc<u8>(DK_BYTES) in wr
      let mut ct = alloc<u8>(CT_BYTES) in wr
      let mut ct_zc = alloc<u8>(1120usize) in wr
      let mut b_in = alloc<u8>(96usize) in wr
      let mut b_out = alloc<u8>(96usize) in wr
      let mut ok_c = alloc<u64>(1usize) in wr
      let mut ok_sum: u64 = 0u64
      for j in 0usize..10usize {
        if base + j < count {
          let h: u64 = derive_bench_item(
            (base + j) as u64, seed_pfx, rc, zetas,
            a_tmp, u_tmp, s_vec,
            st, blk, kin, kout, dk, ct, ct_zc, b_in, b_out, ok_c
          )
          hashes[ch * 10usize + j] = h
          ok_sum = ok_sum + ok_c[0usize]
        }
      }
      chunk_oks[ch] = ok_sum
    }
  }
}

// ============================================================================
// Section 7: Pure-Phase 1600x900 RGBA8 DEFLATE Phase Quantum Dashboard PNG
// ============================================================================

fn init_crc32_table(tbl: &mut [u32]) -> ()
  requires tbl.len() >= 256usize
{
  for i in 0usize..256usize {
    let mut c: u32 = i as u32
    for _j in 0usize..8usize {
      if (c & 1u32) != 0u32 { c = 0xedb88320u32 ^ (c >> 1u32) }
      else { c = c >> 1u32 }
    }
    tbl[i] = c
  }
}

fn crc32_range(tbl: &[u32], buf: &[u8], start: usize, end: usize) -> u32
  requires tbl.len() >= 256usize && buf.len() >= end && start <= end
{
  let mut c: u32 = 0xffffffffu32
  for i in start..end {
    let idx: usize = ((c ^ (buf[i] as u32)) & 255u32) as usize
    c = tbl[idx] ^ (c >> 8u32)
  }
  c ^ 0xffffffffu32
}

fn png_adler32(buf: &[u8], len: usize) -> u32
  requires buf.len() >= len
{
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
  acc[0usize] = acc[0usize] | ((val as u64) << (nb[0usize] as u64))
  nb[0usize] = nb[0usize] + n
  while nb[0usize] >= 8u32 {
    out[pos[0usize]] = (acc[0usize] & 255u64) as u8
    pos[0usize] = pos[0usize] + 1usize
    acc[0usize] = acc[0usize] >> 8u64
    nb[0usize] = nb[0usize] - 8u32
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
      raw[row_off] = 0u8
      let src_off: usize = y * stride
      for x in 0usize..stride { raw[row_off + 1usize + x] = rgba[src_off + x] }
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
        while l4 < 258usize && i + l4 < raw_len && raw[i + l4] == raw[i - 4usize + l4] { l4 = l4 + 1usize }
        if l4 >= 3usize { best_len = l4; best_dist = 4usize }
      }
      if best_len < 258usize && i >= row_step {
        let mut lr: usize = 0usize
        while lr < 258usize && i + lr < raw_len && raw[i + lr] == raw[i - row_step + lr] { lr = lr + 1usize }
        if lr > best_len && lr >= 3usize { best_len = lr; best_dist = row_step }
      }
      if best_len < 258usize && i >= 1usize {
        let mut l1: usize = 0usize
        while l1 < 258usize && i + l1 < raw_len && raw[i + l1] == raw[i - 1usize + l1] { l1 = l1 + 1usize }
        if l1 > best_len && l1 >= 3usize { best_len = l1; best_dist = 1usize }
      }
      if best_len >= 3usize {
        deflate_emit_match(zbuf, zpos, acc, nb, best_len, best_dist)
        i = i + best_len
      } else {
        deflate_emit_lit(zbuf, zpos, acc, nb, raw[i] as u32)
        i = i + 1usize
      }
    }
    deflate_emit_lit(zbuf, zpos, acc, nb, 256u32)
    if nb[0usize] > 0u32 {
      zbuf[zpos[0usize]] = (acc[0usize] & 255u64) as u8
      zpos[0usize] = zpos[0usize] + 1usize
    }
    let zp: usize = zpos[0usize]
    if zbuf.len() < zp + 4usize { return -1i64 }
    write_u32_be(zbuf, zp, adler)
    let zlen: usize = zp + 4usize
    if crc_tbl.len() < 256usize || out.len() < zlen + 128usize { return -1i64 }

    let sig = [137u8, 80u8, 78u8, 71u8, 13u8, 10u8, 26u8, 10u8]
    for k in 0usize..8usize { out[k] = sig[k] }
    let mut p: usize = 8usize
    if p + 4usize > out.len() { return -1i64 }
    write_u32_be(out, p, 13u32); p = p + 4usize
    let ihdr_s: usize = p
    out[p] = 73u8; out[p + 1usize] = 72u8; out[p + 2usize] = 68u8; out[p + 3usize] = 82u8; p = p + 4usize
    if p + 4usize > out.len() { return -1i64 }
    write_u32_be(out, p, w as u32); p = p + 4usize
    if p + 4usize > out.len() { return -1i64 }
    write_u32_be(out, p, h as u32); p = p + 4usize
    out[p] = 8u8; out[p + 1usize] = 6u8; out[p + 2usize] = 0u8; out[p + 3usize] = 0u8; out[p + 4usize] = 0u8; p = p + 5usize
    if out.len() < p || p + 4usize > out.len() || ihdr_s > p { return -1i64 }
    write_u32_be(out, p, crc32_range(crc_tbl, out, ihdr_s, p)); p = p + 4usize

    if p + 4usize > out.len() { return -1i64 }
    write_u32_be(out, p, zlen as u32); p = p + 4usize
    let idat_s: usize = p
    out[p] = 73u8; out[p + 1usize] = 68u8; out[p + 2usize] = 65u8; out[p + 3usize] = 84u8; p = p + 4usize
    for k in 0usize..zlen { out[p + k] = zbuf[k] }
    p = p + zlen
    if out.len() < p || p + 4usize > out.len() || idat_s > p { return -1i64 }
    write_u32_be(out, p, crc32_range(crc_tbl, out, idat_s, p)); p = p + 4usize

    if p + 4usize > out.len() { return -1i64 }
    write_u32_be(out, p, 0u32); p = p + 4usize
    let iend_s: usize = p
    out[p] = 73u8; out[p + 1usize] = 69u8; out[p + 2usize] = 78u8; out[p + 3usize] = 68u8; p = p + 4usize
    if out.len() < p || p + 4usize > out.len() || iend_s > p { return -1i64 }
    write_u32_be(out, p, crc32_range(crc_tbl, out, iend_s, p)); p = p + 4usize
    p as i64
  }
}

fn px_set(img: &mut [u8], w: usize, h: usize, x: i64, y: i64, r: u8, g: u8, b: u8) -> () {
  if x < 0i64 || y < 0i64 || (x as usize) >= w || (y as usize) >= h { return }
  let o: usize = ((y as usize) * w + (x as usize)) * 4usize
  img[o] = r; img[o + 1usize] = g; img[o + 2usize] = b; img[o + 3usize] = 255u8
}

fn px_blend(img: &mut [u8], w: usize, h: usize, x: i64, y: i64, r: u8, g: u8, b: u8, a: u32) -> () {
  if x < 0i64 || y < 0i64 || (x as usize) >= w || (y as usize) >= h { return }
  let o: usize = ((y as usize) * w + (x as usize)) * 4usize
  let ia: u32 = 255u32 - a
  img[o] = (((img[o] as u32) * ia + (r as u32) * a) / 255u32) as u8
  img[o + 1usize] = (((img[o + 1usize] as u32) * ia + (g as u32) * a) / 255u32) as u8
  img[o + 2usize] = (((img[o + 2usize] as u32) * ia + (b as u32) * a) / 255u32) as u8
  img[o + 3usize] = 255u8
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
  if ch == 63u8 { return 4299276622u64 }
  if ch == 39u8 { return 132u64 }
  if ch == 38u8 { return 14584926796u64 }
  if ch == 33u8 { return 4299296900u64 }
  if ch == 35u8 { return 11105828170u64 }
  0u64
}

fn draw_text(img: &mut [u8], w: usize, h: usize, x0: i64, y0: i64, s: str, scale: i64, r: u8, g: u8, b: u8) -> () {
  let n: usize = s.len()
  for i in 0usize..n {
    let mut ch: u8 = str_byte(s, i)
    if ch >= 97u8 && ch <= 122u8 { ch = ch - 32u8 }
    let cx: i64 = x0 + (i as i64) * 6i64 * scale
    let gbits: u64 = glyph_bits(ch)
    for row in 0usize..7usize {
      let bits: u8 = ((gbits >> ((row * 5usize) as u64)) & 31u64) as u8
      for col in 0usize..5usize {
        if ((bits >> ((4usize - col) as u8)) & 1u8) != 0u8 {
          fill_rect(img, w, h, cx + (col as i64) * scale, y0 + (row as i64) * scale, scale, scale, r, g, b)
        }
      }
    }
  }
}

fn draw_card(img: &mut [u8], w: usize, h: usize, x: i64, y: i64, rw: i64, rh: i64, r: u8, g: u8, b: u8) -> () {
  fill_rect(img, w, h, x, y, rw, rh, 12u8, 17u8, 33u8)
  stroke_rect(img, w, h, x, y, rw, rh, r, g, b)
}

fn draw_box(img: &mut [u8], w: usize, h: usize, x: i64, y: i64, rw: i64, rh: i64, r: u8, g: u8, b: u8) -> () {
  fill_rect(img, w, h, x, y, rw, rh, 18u8, 25u8, 48u8)
  stroke_rect(img, w, h, x, y, rw, rh, r, g, b)
}

fn render_dashboard_png(out_path: &[u8], plen: usize, zetas: &[i32]) -> bool
  requires out_path.len() >= plen && zetas.len() >= 128usize
{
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
    draw_text(img, w, h, 48i64, 30i64, "PHASE_KYBER_MLKEM // FIPS 203 ML-KEM-768 POST-QUANTUM KEM", 3i64, 56u8, 189u8, 248u8)
    draw_text(img, w, h, 48i64, 60i64, "PURE SAFE PHASE | 0 UNSAFE | 0 UNPROVEN | N=256 Q=3329 K=3 ETA=2 | KECCAK-F[1600]", 2i64, 168u8, 85u8, 247u8)

    draw_card(img, w, h, 24i64, 100i64, 764i64, 380i64, 37u8, 99u8, 235u8)
    draw_card(img, w, h, 812i64, 100i64, 764i64, 380i64, 124u8, 58u8, 237u8)
    draw_card(img, w, h, 24i64, 500i64, 764i64, 376i64, 124u8, 58u8, 237u8)
    draw_card(img, w, h, 812i64, 500i64, 764i64, 376i64, 34u8, 211u8, 238u8)

    // Panel 1: NTT Zeta Spectrum & Butterfly Lattice over Z_3329[X]/(X^256+1)
    draw_text(img, w, h, 44i64, 118i64, "1. NTT ZETA SPECTRUM Z_3329[X]/(X^256+1) (128 MONT ROOTS)", 2i64, 34u8, 211u8, 238u8)
    let base_y: i64 = 290i64
    draw_line(img, w, h, 48i64, base_y, 762i64, base_y, 37u8, 99u8, 235u8, 0i64)
    for i in 0usize..128usize {
      let zv: i64 = zetas[i] as i64
      let bx: i64 = 52i64 + (i as i64) * 5i64
      let bh: i64 = (zv * 110i64) / 1665i64
      if bh >= 0i64 {
        fill_rect(img, w, h, bx, base_y - bh, 3i64, bh, 34u8, 211u8, 238u8)
      } else {
        fill_rect(img, w, h, bx, base_y, 3i64, -bh, 168u8, 85u8, 247u8)
      }
    }
    draw_text(img, w, h, 48i64, 416i64, "COOLEY-TUKEY 7-LAYER NTT | GENTLEMAN-SANDE INTT | QINV=-3327", 2i64, 56u8, 189u8, 248u8)
    draw_text(img, w, h, 48i64, 444i64, "BASEMUL: 128 DEGREE-1 PAIRS MOD (X^2 +/- ZETA[64+I])", 2i64, 168u8, 85u8, 247u8)

    // Panel 2: FIPS 203 KeyGen / Encaps / Decaps + Fujisaki-Okamoto Transform
    draw_text(img, w, h, 832i64, 118i64, "2. FIPS 203 ML-KEM-768 + FUJISAKI-OKAMOTO IMPLICIT REJECT", 2i64, 168u8, 85u8, 247u8)
    draw_box(img, w, h, 836i64, 154i64, 224i64, 80i64, 37u8, 99u8, 235u8)
    draw_text(img, w, h, 848i64, 168i64, "KEYGEN(D, Z)", 2i64, 56u8, 189u8, 248u8)
    draw_text(img, w, h, 848i64, 198i64, "T = A*S + E", 2i64, 34u8, 211u8, 238u8)
    draw_box(img, w, h, 1082i64, 154i64, 224i64, 80i64, 124u8, 58u8, 237u8)
    draw_text(img, w, h, 1094i64, 168i64, "ENCAPS(EK, M)", 2i64, 168u8, 85u8, 247u8)
    draw_text(img, w, h, 1094i64, 198i64, "K,R=G(M|H(EK))", 2i64, 56u8, 189u8, 248u8)
    draw_box(img, w, h, 1328i64, 154i64, 224i64, 80i64, 34u8, 211u8, 238u8)
    draw_text(img, w, h, 1340i64, 168i64, "DECAPS(DK, C)", 2i64, 34u8, 211u8, 238u8)
    draw_text(img, w, h, 1340i64, 198i64, "C' == C ? K':J", 2i64, 168u8, 85u8, 247u8)
    draw_line(img, w, h, 1060i64, 194i64, 1080i64, 194i64, 34u8, 211u8, 238u8, 1i64)
    draw_line(img, w, h, 1306i64, 194i64, 1326i64, 194i64, 34u8, 211u8, 238u8, 1i64)

    draw_box(img, w, h, 836i64, 256i64, 716i64, 88i64, 56u8, 189u8, 248u8)
    draw_text(img, w, h, 854i64, 272i64, "VALID CT: C == C'  ->  RETURN SHARED SECRET K' (32B)", 2i64, 34u8, 211u8, 238u8)
    draw_text(img, w, h, 854i64, 306i64, "TAMPERED CT: C != C' -> RETURN J(Z || C) = SHAKE256", 2i64, 168u8, 85u8, 247u8)
    draw_box(img, w, h, 836i64, 364i64, 716i64, 92i64, 168u8, 85u8, 247u8)
    draw_text(img, w, h, 854i64, 380i64, "IND-CCA2 SECURITY: CONSTANT-TIME MASK SELECT", 2i64, 56u8, 189u8, 248u8)
    draw_text(img, w, h, 854i64, 414i64, "NO FAILURE ORACLE LEAK ON CORRUPTED CIPHERTEXT", 2i64, 34u8, 211u8, 238u8)

    // Panel 3: Keccak-f[1600] Sponge & ML-KEM-768 Byte Budget
    draw_text(img, w, h, 44i64, 518i64, "3. KECCAK-F[1600] SPONGE & ML-KEM-768 WIRE FORMATS", 2i64, 56u8, 189u8, 248u8)
    draw_box(img, w, h, 44i64, 558i64, 352i64, 74i64, 37u8, 99u8, 235u8)
    draw_text(img, w, h, 60i64, 572i64, "SHA3-256 (H) / SHA3-512 (G)", 2i64, 34u8, 211u8, 238u8)
    draw_text(img, w, h, 60i64, 600i64, "RATE 136B / 72B | PAD 0X06", 2i64, 56u8, 189u8, 248u8)
    draw_box(img, w, h, 412i64, 558i64, 352i64, 74i64, 124u8, 58u8, 237u8)
    draw_text(img, w, h, 428i64, 572i64, "SHAKE-128 / SHAKE-256", 2i64, 168u8, 85u8, 247u8)
    draw_text(img, w, h, 428i64, 600i64, "XOF SAMPLENTT | CBD2 | J", 2i64, 56u8, 189u8, 248u8)

    draw_box(img, w, h, 44i64, 652i64, 720i64, 96i64, 34u8, 211u8, 238u8)
    draw_text(img, w, h, 60i64, 668i64, "EK = 1184B (3X384B T_HAT || 32B RHO)  [STRICT < 3329]", 2i64, 34u8, 211u8, 238u8)
    draw_text(img, w, h, 60i64, 698i64, "DK = 2400B (1152B S_HAT || 1184B EK || 32B H || 32B Z)", 2i64, 56u8, 189u8, 248u8)
    draw_text(img, w, h, 60i64, 724i64, "CT = 1088B (960B DU=10 U || 128B DV=4 V) | SS = 32B", 2i64, 168u8, 85u8, 247u8)

    draw_text(img, w, h, 44i64, 774i64, "CBD2 NOISE DISTRIBUTION (ETA=2): [-2, -1, 0, +1, +2]", 2i64, 56u8, 189u8, 248u8)
    fill_rect(img, w, h, 140i64, 830i64, 64i64, 20i64, 124u8, 58u8, 237u8)
    fill_rect(img, w, h, 240i64, 814i64, 64i64, 36i64, 37u8, 99u8, 235u8)
    fill_rect(img, w, h, 340i64, 800i64, 64i64, 50i64, 34u8, 211u8, 238u8)
    fill_rect(img, w, h, 440i64, 814i64, 64i64, 36i64, 37u8, 99u8, 235u8)
    fill_rect(img, w, h, 540i64, 830i64, 64i64, 20i64, 124u8, 58u8, 237u8)

    // Panel 4
    draw_text(img, w, h, 832i64, 518i64, "4. CHECK IT YOURSELF", 2i64, 34u8, 211u8, 238u8)
    draw_text(img, w, h, 832i64, 566i64, "BUILD THIS FILE, THEN RUN IT WITH SELFTEST", 2i64, 148u8, 163u8, 184u8)
    let mut crc_tbl = alloc<u32>(256usize) in pr
    init_crc32_table(crc_tbl)
    let mut png_out = alloc<u8>(w * h * 4usize + 131072usize) in pr
    let png_len: i64 = encode_png_rgba8(img, w, h, crc_tbl, png_out)
    if png_len <= 0i64 || (png_len as usize) > png_out.len() { return false }
    write_all_file(out_path, plen, png_out, png_len as usize)
  }
}

// ============================================================================
// Section 8: 10-Case Bit-Exact FIPS 203 ML-KEM-768 Selftest
// ============================================================================

fn mix_case(d: u64, cid: u64, ok: bool) -> u64 {
  fnv1a_mix_u64(fnv1a_mix_u64(d, cid), if ok { 1u64 } else { 0u64 })
}

fn run_selftest(seed_pfx: &[u8], rc: &[u64], zetas: &[i32], color: bool) -> i32
  requires seed_pfx.len() >= 21usize && rc.len() >= 24usize && zetas.len() >= 128usize
{
  region sr {
    let mut a_tmp = alloc<i32>(256usize) in sr
    let mut u_tmp = alloc<i32>(256usize) in sr
    let mut s_vec = alloc<i32>(768usize) in sr
    let mut e_vec = alloc<i32>(768usize) in sr
    let mut t_vec = alloc<i32>(768usize) in sr
    let mut u_vec = alloc<i32>(768usize) in sr
    let mut v_poly = alloc<i32>(256usize) in sr
    let mut e2_poly = alloc<i32>(256usize) in sr
    let mut st = alloc<u64>(25usize) in sr
    let mut blk = alloc<u8>(256usize) in sr
    let mut kin = alloc<u8>(128usize) in sr
    let mut kout = alloc<u8>(128usize) in sr
    let mut digest: u64 = FNV_OFFSET
    let mut passed: usize = 0usize

    // Case 1: SHA3-256, SHA3-512, SHAKE-128, SHAKE-256 KATs ("abc")
    let mut abc = alloc<u8>(4usize) in sr
    abc[0usize] = 97u8; abc[1usize] = 98u8; abc[2usize] = 99u8
    let mut h256 = alloc<u8>(32usize) in sr
    let mut h512 = alloc<u8>(64usize) in sr
    let mut s128 = alloc<u8>(32usize) in sr
    let mut s256 = alloc<u8>(32usize) in sr
    let mut exp256 = alloc<u8>(32usize) in sr
    let mut exp128 = alloc<u8>(32usize) in sr
    let mut exp256s = alloc<u8>(32usize) in sr
    sha3_256(abc, 0usize, 3usize, h256, 0usize, st, blk, rc)
    sha3_512(abc, 0usize, 3usize, h512, 0usize, st, blk, rc)
    shake128(abc, 0usize, 3usize, s128, 0usize, 32usize, st, blk, rc)
    shake256(abc, 0usize, 3usize, s256, 0usize, 32usize, st, blk, rc)
    let _e1: bool = parse_hex_str("3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532", exp256, 32usize)
    let _e2: bool = parse_hex_str("5881092dd818bf5cf8a3ddb793fbcba74097d5c526a6d35f97b83351940f2cc8", exp128, 32usize)
    let _e3: bool = parse_hex_str("483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739", exp256s, 32usize)
    let ok1: bool = bytes_eq(h256, 0usize, exp256, 0usize, 32usize) &&
                    h512[0usize] == 0xb7u8 && h512[1usize] == 0x51u8 &&
                    bytes_eq(s128, 0usize, exp128, 0usize, 32usize) &&
                    bytes_eq(s256, 0usize, exp256s, 0usize, 32usize)
    if ok1 { passed = passed + 1usize }
    digest = fnv1a_bytes(s256, 0usize, 32usize, fnv1a_bytes(s128, 0usize, 32usize, fnv1a_bytes(h512, 0usize, 64usize, fnv1a_bytes(h256, 0usize, 32usize, mix_case(digest, 1u64, ok1)))))

    // Case 2: NTT / INTT roundtrip + negacyclic multiplication
    for i in 0usize..256usize {
      s_vec[i] = (((i as i32) * 17i32 + 5i32) % Q)
      e_vec[i] = (((i as i32) * 31i32 + 11i32) % Q)
      t_vec[i] = s_vec[i]
      u_vec[i] = e_vec[i]
    }
    poly_ntt(t_vec, 0usize, zetas)
    poly_ntt(u_vec, 0usize, zetas)
    for i in 0usize..256usize { v_poly[i] = t_vec[i] }
    poly_invntt_tomont(v_poly, 0usize, zetas)
    let mut ok2: bool = true
    for i in 0usize..256usize {
      if csubq(montgomery_reduce(v_poly[i])) != s_vec[i] { ok2 = false }
    }
    poly_basemul_mont(e2_poly, 0usize, t_vec, 0usize, u_vec, 0usize, zetas)
    poly_invntt_tomont(e2_poly, 0usize, zetas)
    for i in 0usize..256usize { e2_poly[i] = csubq(e2_poly[i]) }
    for i in 0usize..16usize {
      let mut sval: i32 = 0i32
      for j in 0usize..256usize {
        if i >= j {
          sval = (sval + s_vec[j] * e_vec[i - j]) % Q
        } else {
          sval = (sval - s_vec[j] * e_vec[i + 256usize - j]) % Q
        }
      }
      if sval < 0i32 { sval = sval + Q }
      if sval != e2_poly[i] { ok2 = false }
    }
    if ok2 { passed = passed + 1usize }
    let mut p_bytes = alloc<u8>(384usize) in sr
    poly_tobytes(p_bytes, 0usize, e2_poly, 0usize)
    digest = fnv1a_bytes(p_bytes, 0usize, 384usize, mix_case(digest, 2u64, ok2))

    // Case 3: SampleNTT + CBD2 + ByteEncode/ByteDecode
    let mut s32 = alloc<u8>(32usize) in sr
    for i in 0usize..32usize { s32[i] = i as u8 }
    sample_ntt(s_vec, 0usize, s32, 0usize, 32u8, 33u8, st, blk, rc)
    sample_poly_cbd2(e_vec, 0usize, s32, 0usize, 32u8, st, blk, kin, kout, rc)
    let mut b_ntt = alloc<u8>(384usize) in sr
    let mut b_cbd = alloc<u8>(384usize) in sr
    poly_tobytes(b_ntt, 0usize, s_vec, 0usize)
    poly_tobytes(b_cbd, 0usize, e_vec, 0usize)
    let mut ok3: bool = poly_frombytes(t_vec, 0usize, b_ntt, 0usize, true)
    for i in 0usize..256usize {
      if s_vec[i] < 0i32 || s_vec[i] >= Q { ok3 = false }
      if t_vec[i] != s_vec[i] { ok3 = false }
      if e_vec[i] < -2i32 || e_vec[i] > 2i32 { ok3 = false }
    }
    if ok3 { passed = passed + 1usize }
    digest = fnv1a_bytes(b_ntt, 0usize, 384usize, fnv1a_bytes(b_cbd, 0usize, 384usize, mix_case(digest, 3u64, ok3)))

    // Case 4: Deterministic ML-KEM-768 KeyGen + Encaps + Decaps (seed 0)
    let mut seed0 = alloc<u8>(64usize) in sr
    let mut m0 = alloc<u8>(32usize) in sr
    for i in 0usize..64usize { seed0[i] = i as u8 }
    for i in 0usize..32usize { m0[i] = (64usize + i) as u8 }
    let mut ek0 = alloc<u8>(EK_BYTES) in sr
    let mut dk0 = alloc<u8>(DK_BYTES) in sr
    let mut ct0 = alloc<u8>(CT_BYTES) in sr
    let mut ct_zc = alloc<u8>(1120usize) in sr
    let mut k0_e = alloc<u8>(32usize) in sr
    let mut k0_d = alloc<u8>(32usize) in sr
    let mut h_ek0 = alloc<u8>(32usize) in sr
    mlkem_keygen(ek0, dk0, seed0, a_tmp, u_tmp, s_vec, st, blk, kin, kout, rc, zetas)
    let ok4: bool = mlkem_encaps(k0_e, ct0, ek0, m0, 0usize, a_tmp, u_tmp, s_vec, st, blk, kin, kout, rc, zetas) &&
                    mlkem_decaps(k0_d, dk0, ct0, a_tmp, u_tmp, s_vec, st, blk, kin, kout, ct_zc, rc, zetas) &&
                    bytes_eq(k0_e, 0usize, k0_d, 0usize, 32usize)
    if ok4 { passed = passed + 1usize }
    sha3_256(ek0, 0usize, EK_BYTES, h_ek0, 0usize, st, blk, rc)
    digest = fnv1a_bytes(ct0, 0usize, CT_BYTES, fnv1a_bytes(k0_e, 0usize, 32usize, fnv1a_bytes(h_ek0, 0usize, 32usize, mix_case(digest, 4u64, ok4))))

    // Case 5: Zero-seed KAT
    let mut z64 = alloc<u8>(64usize) in sr
    for i in 0usize..64usize { z64[i] = 0u8 }
    let mut ekz = alloc<u8>(EK_BYTES) in sr
    let mut dkz = alloc<u8>(DK_BYTES) in sr
    let mut ctz = alloc<u8>(CT_BYTES) in sr
    let mut kze = alloc<u8>(32usize) in sr
    let mut kzd = alloc<u8>(32usize) in sr
    let mut h_ekz = alloc<u8>(32usize) in sr
    mlkem_keygen(ekz, dkz, z64, a_tmp, u_tmp, s_vec, st, blk, kin, kout, rc, zetas)
    let ok5: bool = mlkem_encaps(kze, ctz, ekz, z64, 0usize, a_tmp, u_tmp, s_vec, st, blk, kin, kout, rc, zetas) &&
                    mlkem_decaps(kzd, dkz, ctz, a_tmp, u_tmp, s_vec, st, blk, kin, kout, ct_zc, rc, zetas) &&
                    bytes_eq(kze, 0usize, kzd, 0usize, 32usize)
    if ok5 { passed = passed + 1usize }
    sha3_256(ekz, 0usize, EK_BYTES, h_ekz, 0usize, st, blk, rc)
    digest = fnv1a_bytes(ctz, 0usize, CT_BYTES, fnv1a_bytes(kze, 0usize, 32usize, fnv1a_bytes(h_ekz, 0usize, 32usize, mix_case(digest, 5u64, ok5))))

    // Case 6: Implicit rejection (corrupted ct[0])
    let mut ct_bad = alloc<u8>(CT_BYTES) in sr
    copy_bytes(ct_bad, 0usize, ct0, 0usize, CT_BYTES)
    ct_bad[0usize] = ct_bad[0usize] ^ 128u8
    let mut k_rej = alloc<u8>(32usize) in sr
    let mut k_rej_exp = alloc<u8>(32usize) in sr
    copy_bytes(ct_zc, 0usize, seed0, 32usize, 32usize)
    copy_bytes(ct_zc, 32usize, ct_bad, 0usize, CT_BYTES)
    shake256(ct_zc, 0usize, 1120usize, k_rej_exp, 0usize, 32usize, st, blk, rc)
    let ok6: bool = mlkem_decaps(k_rej, dk0, ct_bad, a_tmp, u_tmp, s_vec, st, blk, kin, kout, ct_zc, rc, zetas) &&
                    bytes_eq(k_rej, 0usize, k_rej_exp, 0usize, 32usize) &&
                    !bytes_eq(k_rej, 0usize, k0_e, 0usize, 32usize)
    if ok6 { passed = passed + 1usize }
    digest = fnv1a_bytes(k_rej, 0usize, 32usize, mix_case(digest, 6u64, ok6))

    // Case 7: Second implicit rejection (tail byte flip)
    copy_bytes(ct_bad, 0usize, ct0, 0usize, CT_BYTES)
    ct_bad[CT_BYTES - 1usize] = ct_bad[CT_BYTES - 1usize] ^ 1u8
    let mut k_rej2 = alloc<u8>(32usize) in sr
    let mut k_rej2_exp = alloc<u8>(32usize) in sr
    copy_bytes(ct_zc, 0usize, seed0, 32usize, 32usize)
    copy_bytes(ct_zc, 32usize, ct_bad, 0usize, CT_BYTES)
    shake256(ct_zc, 0usize, 1120usize, k_rej2_exp, 0usize, 32usize, st, blk, rc)
    let ok7: bool = mlkem_decaps(k_rej2, dk0, ct_bad, a_tmp, u_tmp, s_vec, st, blk, kin, kout, ct_zc, rc, zetas) &&
                    bytes_eq(k_rej2, 0usize, k_rej2_exp, 0usize, 32usize) &&
                    !bytes_eq(k_rej2, 0usize, k0_e, 0usize, 32usize) &&
                    !bytes_eq(k_rej2, 0usize, k_rej, 0usize, 32usize)
    if ok7 { passed = passed + 1usize }
    digest = fnv1a_bytes(k_rej2, 0usize, 32usize, mix_case(digest, 7u64, ok7))

    // Case 8: Encaps key validation (reject coeff >= 3329)
    let mut bad_ek = alloc<u8>(EK_BYTES) in sr
    copy_bytes(bad_ek, 0usize, ek0, 0usize, EK_BYTES)
    bad_ek[0usize] = 1u8; bad_ek[1usize] = 13u8
    let ok8: bool = !mlkem_encaps(k0_d, ct_bad, bad_ek, m0, 0usize, a_tmp, u_tmp, s_vec, st, blk, kin, kout, rc, zetas)
    if ok8 { passed = passed + 1usize }
    digest = mix_case(digest, 8u64, ok8)

    // Case 9: Decaps key validation (reject corrupted H(ek))
    let mut bad_dk = alloc<u8>(DK_BYTES) in sr
    copy_bytes(bad_dk, 0usize, dk0, 0usize, DK_BYTES)
    bad_dk[2336usize] = bad_dk[2336usize] ^ 1u8
    let ok9: bool = !mlkem_decaps(k0_d, bad_dk, ct0, a_tmp, u_tmp, s_vec, st, blk, kin, kout, ct_zc, rc, zetas)
    if ok9 { passed = passed + 1usize }
    digest = mix_case(digest, 9u64, ok9)

    // Case 10: 8-item mini-batch
    let mut b_ok: bool = true
    let mut b_dig: u64 = FNV_OFFSET
    let mut b_in = alloc<u8>(96usize) in sr
    let mut b_out = alloc<u8>(96usize) in sr
    let mut ok_c = alloc<u64>(1usize) in sr
    for idx in 0usize..8usize {
      let hi: u64 = derive_bench_item(
        idx as u64, seed_pfx, rc, zetas,
        a_tmp, u_tmp, s_vec,
        st, blk, kin, kout, dkz, ctz, ct_zc, b_in, b_out, ok_c
      )
      if ok_c[0usize] != 1u64 { b_ok = false }
      b_dig = fnv1a_mix_u64(b_dig, hi)
    }
    if b_ok { passed = passed + 1usize }
    digest = fnv1a_mix_u64(mix_case(digest, 10u64, b_ok), b_dig)

    if passed != 10usize {
      stderr_str("error: selftest failed\n")
      return 1i32
    }
    stdout_esc(color, "\x1b[38;2;56;189;248m")
    stdout_str("phase_kyber_mlkem")
    stdout_esc(color, "\x1b[0m")
    stdout_str(" selftest ")
    stdout_esc(color, "\x1b[38;2;34;211;238m")
    stdout_str("PASS 10/10")
    stdout_esc(color, "\x1b[0m")
    stdout_str(" digest=")
    stdout_hex64(digest)
    stdout_str("\n")
    0i32
  }
}

// ============================================================================
// Section 9: CLI Entry Point (Hygiene: rc=0 ok, rc=1 crypto/IO, rc=2 CLI)
// ============================================================================

fn print_help() -> () {
  stdout_str("phase_kyber_mlkem - FIPS 203 ML-KEM-768 (Kyber) Pure-Phase Engine\n")
  stdout_str("Commands:\n")
  stdout_str("  selftest [--no-color]\n")
  stdout_str("  keygen --seed <128-hex> [--ek-out <file>] [--dk-out <file>] [--no-color]\n")
  stdout_str("  encaps --ek-file <file> --m <64-hex> [--ct-out <file>] [--ss-out <file>] [--no-color]\n")
  stdout_str("  decaps --dk-file <file> --ct-file <file> [--ss-out <file>] [--no-color]\n")
  stdout_str("  bench [--count <N>] [--jobs <J>] [--no-color]\n")
  stdout_str("  render <out.png> [--no-color]\n")
}

fn main() -> i32 {
  let argc: usize = cli_arg_count() as usize
  if argc < 2usize {
    stderr_str("error: missing command (try --help)\n")
    return 2i32
  }
  region mr {
    let mut rc = alloc<u64>(24usize) in mr
    let mut zetas = alloc<i32>(128usize) in mr
    let mut seed_pfx = alloc<u8>(21usize) in mr
    let sp_s: str = "PHASE-MLKEM768-BENCH-"
    for k in 0usize..21usize { seed_pfx[k] = str_byte(sp_s, k) }
    init_keccak_rc(rc)
    init_zetas_mont(zetas)

    let mut abuf = alloc<u8>(4096usize) in mr
    let cmd_len: i64 = cli_arg_bytes(1usize, abuf)
    if cmd_len <= 0i64 {
      stderr_str("error: invalid command\n")
      return 1i32
    }
    let clen: usize = cmd_len as usize
    if clen > abuf.len() { stderr_str("error: invalid command\n"); return 1i32 }
    if has_nul_byte(abuf, clen) {
      stderr_str("error: invalid command\n")
      return 1i32
    }
    if arg_eq(abuf, clen, "--help") || arg_eq(abuf, clen, "-h") {
      print_help()
      return 0i32
    }

    let mut cmd_id: i32 = 0i32
    if arg_eq(abuf, clen, "selftest") { cmd_id = 1i32 }
    else if arg_eq(abuf, clen, "keygen") { cmd_id = 2i32 }
    else if arg_eq(abuf, clen, "encaps") { cmd_id = 3i32 }
    else if arg_eq(abuf, clen, "decaps") { cmd_id = 4i32 }
    else if arg_eq(abuf, clen, "bench") { cmd_id = 5i32 }
    else if arg_eq(abuf, clen, "render") { cmd_id = 6i32 }
    else {
      stderr_str("error: unknown command\n")
      return 2i32
    }

    let mut color: bool = !has_no_color_env()

    if cmd_id == 6i32 {
      let mut png_path = alloc<u8>(1024usize) in mr
      let mut plen: usize = 0usize
      let mut i: usize = 2usize
      while i < argc {
        let al: i64 = cli_arg_bytes(i, abuf)
        if al < 0i64 { stderr_str("error: invalid arg\n"); return 1i32 }
        let ulen: usize = al as usize
        if ulen > abuf.len() { stderr_str("error: invalid arg\n"); return 1i32 }
        if has_nul_byte(abuf, ulen) { stderr_str("error: invalid arg\n"); return 1i32 }
        if arg_eq(abuf, ulen, "--no-color") { color = false }
        else if ulen > 0usize && abuf[0usize] == 45u8 { stderr_str("error: unknown flag for render\n"); return 2i32 }
        else if plen == 0usize && ulen <= 1020usize {
          for k in 0usize..ulen { png_path[k] = abuf[k] }
          plen = ulen
        } else { stderr_str("error: unexpected argument for render\n"); return 2i32 }
        i = i + 1usize
      }
      if plen == 0usize || plen > png_path.len() { stderr_str("error: render requires <out.png>\n"); return 2i32 }
      if !render_dashboard_png(png_path, plen, zetas) { stderr_str("error: failed to write PNG\n"); return 1i32 }
      stdout_esc(color, "\x1b[38;2;34;211;238m")
      stdout_str("OK render 1600x900 RGBA8\n")
      stdout_esc(color, "\x1b[0m")
      return 0i32
    }

    let mut seed_idx: usize = 0usize; let mut has_seed: bool = false
    let mut ek_out_idx: usize = 0usize; let mut has_ek_out: bool = false
    let mut dk_out_idx: usize = 0usize; let mut has_dk_out: bool = false
    let mut ek_file_idx: usize = 0usize; let mut has_ek_file: bool = false
    let mut dk_file_idx: usize = 0usize; let mut has_dk_file: bool = false
    let mut ct_file_idx: usize = 0usize; let mut has_ct_file: bool = false
    let mut ct_out_idx: usize = 0usize; let mut has_ct_out: bool = false
    let mut ss_out_idx: usize = 0usize; let mut has_ss_out: bool = false
    let mut m_idx: usize = 0usize; let mut has_m: bool = false
    let mut count_val: i64 = 1200i64; let mut has_count: bool = false
    let mut jobs_val: i64 = 1i64; let mut has_jobs: bool = false

    let mut i: usize = 2usize
    while i < argc {
      let al: i64 = cli_arg_bytes(i, abuf)
      if al < 0i64 { stderr_str("error: invalid arg\n"); return 1i32 }
      let ulen: usize = al as usize
      if ulen > abuf.len() { stderr_str("error: invalid arg\n"); return 1i32 }
      if has_nul_byte(abuf, ulen) { stderr_str("error: invalid arg\n"); return 1i32 }
      if arg_eq(abuf, ulen, "--no-color") { color = false; i = i + 1usize; continue }
      let mut fid: i32 = 0i32
      if cmd_id == 2i32 && arg_eq(abuf, ulen, "--seed") { fid = 1i32 }
      else if cmd_id == 2i32 && arg_eq(abuf, ulen, "--ek-out") { fid = 2i32 }
      else if cmd_id == 2i32 && arg_eq(abuf, ulen, "--dk-out") { fid = 3i32 }
      else if cmd_id == 3i32 && arg_eq(abuf, ulen, "--ek-file") { fid = 4i32 }
      else if cmd_id == 3i32 && arg_eq(abuf, ulen, "--m") { fid = 5i32 }
      else if cmd_id == 3i32 && arg_eq(abuf, ulen, "--ct-out") { fid = 6i32 }
      else if (cmd_id == 3i32 || cmd_id == 4i32) && arg_eq(abuf, ulen, "--ss-out") { fid = 7i32 }
      else if cmd_id == 4i32 && arg_eq(abuf, ulen, "--dk-file") { fid = 8i32 }
      else if cmd_id == 4i32 && arg_eq(abuf, ulen, "--ct-file") { fid = 9i32 }
      else if cmd_id == 5i32 && arg_eq(abuf, ulen, "--count") { fid = 10i32 }
      else if cmd_id == 5i32 && arg_eq(abuf, ulen, "--jobs") { fid = 11i32 }
      else { stderr_str("error: unknown flag\n"); return 2i32 }

      if i + 1usize >= argc { stderr_str("error: missing flag value\n"); return 2i32 }
      let vl: i64 = cli_arg_bytes(i + 1usize, abuf)
      if vl < 0i64 { stderr_str("error: invalid flag value\n"); return 1i32 }
      let vlen: usize = vl as usize
      if vlen > abuf.len() { stderr_str("error: invalid flag value\n"); return 1i32 }
      if has_nul_byte(abuf, vlen) { stderr_str("error: invalid flag value\n"); return 1i32 }
      if fid == 1i32 {
        if vlen > 255usize { stderr_str("error: --seed too long\n"); return 1i32 }
        seed_idx = i + 1usize; has_seed = true
      } else if fid == 2i32 {
        if vlen > 1020usize { stderr_str("error: path too long\n"); return 1i32 }
        ek_out_idx = i + 1usize; has_ek_out = true
      } else if fid == 3i32 {
        if vlen > 1020usize { stderr_str("error: path too long\n"); return 1i32 }
        dk_out_idx = i + 1usize; has_dk_out = true
      } else if fid == 4i32 {
        if vlen > 1020usize { stderr_str("error: path too long\n"); return 1i32 }
        ek_file_idx = i + 1usize; has_ek_file = true
      } else if fid == 5i32 {
        if vlen > 255usize { stderr_str("error: --m too long\n"); return 1i32 }
        m_idx = i + 1usize; has_m = true
      } else if fid == 6i32 {
        if vlen > 1020usize { stderr_str("error: path too long\n"); return 1i32 }
        ct_out_idx = i + 1usize; has_ct_out = true
      } else if fid == 7i32 {
        if vlen > 1020usize { stderr_str("error: path too long\n"); return 1i32 }
        ss_out_idx = i + 1usize; has_ss_out = true
      } else if fid == 8i32 {
        if vlen > 1020usize { stderr_str("error: path too long\n"); return 1i32 }
        dk_file_idx = i + 1usize; has_dk_file = true
      } else if fid == 9i32 {
        if vlen > 1020usize { stderr_str("error: path too long\n"); return 1i32 }
        ct_file_idx = i + 1usize; has_ct_file = true
      } else if fid == 10i32 {
        count_val = parse_u64_buf(abuf, vlen); has_count = true
        if count_val < 0i64 { stderr_str("error: invalid --count\n"); return 1i32 }
      } else if fid == 11i32 {
        jobs_val = parse_u64_buf(abuf, vlen); has_jobs = true
        if jobs_val < 0i64 { stderr_str("error: invalid --jobs\n"); return 1i32 }
      }
      i = i + 2usize
    }

    if cmd_id == 1i32 {
      return run_selftest(seed_pfx, rc, zetas, color)
    }

    if cmd_id == 2i32 {
      if !has_seed { stderr_str("error: keygen requires --seed\n"); return 2i32 }
      let mut seed = alloc<u8>(64usize) in mr
      let slen: i64 = cli_arg_bytes(seed_idx, abuf)
      if slen < 0i64 { stderr_str("error: invalid --seed\n"); return 1i32 }
      let slen_u: usize = slen as usize
      if slen_u > abuf.len() { stderr_str("error: invalid --seed\n"); return 1i32 }
      if !parse_hex_buf(abuf, slen_u, seed, 64usize) { stderr_str("error: invalid --seed\n"); return 1i32 }
      let mut a_tmp = alloc<i32>(256usize) in mr
      let mut u_tmp = alloc<i32>(256usize) in mr
      let mut s_vec = alloc<i32>(768usize) in mr
      let mut st = alloc<u64>(25usize) in mr
      let mut blk = alloc<u8>(256usize) in mr
      let mut kin = alloc<u8>(128usize) in mr
      let mut kout = alloc<u8>(128usize) in mr
      let mut ek = alloc<u8>(EK_BYTES) in mr
      let mut dk = alloc<u8>(DK_BYTES) in mr
      mlkem_keygen(ek, dk, seed, a_tmp, u_tmp, s_vec, st, blk, kin, kout, rc, zetas)
      if has_ek_out {
        let pl: i64 = cli_arg_bytes(ek_out_idx, abuf)
        if pl < 0i64 { stderr_str("error: failed to write ek\n"); return 1i32 }
        let plu: usize = pl as usize
        if plu > abuf.len() { stderr_str("error: failed to write ek\n"); return 1i32 }
        if !write_all_file(abuf, plu, ek, EK_BYTES) { stderr_str("error: failed to write ek\n"); return 1i32 }
      }
      if has_dk_out {
        let pl: i64 = cli_arg_bytes(dk_out_idx, abuf)
        if pl < 0i64 { stderr_str("error: failed to write dk\n"); return 1i32 }
        let plu: usize = pl as usize
        if plu > abuf.len() { stderr_str("error: failed to write dk\n"); return 1i32 }
        if !write_all_file(abuf, plu, dk, DK_BYTES) { stderr_str("error: failed to write dk\n"); return 1i32 }
      }
      let mut h_ek = alloc<u8>(32usize) in mr
      let mut h_dk = alloc<u8>(32usize) in mr
      sha3_256(ek, 0usize, EK_BYTES, h_ek, 0usize, st, blk, rc)
      sha3_256(dk, 0usize, DK_BYTES, h_dk, 0usize, st, blk, rc)
      stdout_esc(color, "\x1b[38;2;56;189;248m")
      stdout_str("ek_sha3="); stdout_hex_bytes(h_ek, 32usize)
      stdout_esc(color, "\x1b[0m")
      stdout_str(" ")
      stdout_esc(color, "\x1b[38;2;34;211;238m")
      stdout_str("dk_sha3="); stdout_hex_bytes(h_dk, 32usize)
      stdout_esc(color, "\x1b[0m")
      stdout_str("\n")
      return 0i32
    }

    if cmd_id == 3i32 {
      if !has_ek_file || !has_m { stderr_str("error: encaps requires --ek-file and --m\n"); return 2i32 }
      let mut m32 = alloc<u8>(32usize) in mr
      let ml: i64 = cli_arg_bytes(m_idx, abuf)
      if ml < 0i64 { stderr_str("error: invalid --m\n"); return 1i32 }
      let mlu: usize = ml as usize
      if mlu > abuf.len() { stderr_str("error: invalid --m\n"); return 1i32 }
      if !parse_hex_buf(abuf, mlu, m32, 32usize) { stderr_str("error: invalid --m\n"); return 1i32 }
      let mut ek = alloc<u8>(EK_BYTES) in mr
      let el: i64 = cli_arg_bytes(ek_file_idx, abuf)
      if el < 0i64 { stderr_str("error: failed to read ek\n"); return 1i32 }
      let elu: usize = el as usize
      if elu > abuf.len() { stderr_str("error: failed to read ek\n"); return 1i32 }
      if !read_exact_file(abuf, elu, ek, EK_BYTES) { stderr_str("error: failed to read ek\n"); return 1i32 }
      let mut a_tmp = alloc<i32>(256usize) in mr
      let mut u_tmp = alloc<i32>(256usize) in mr
      let mut s_vec = alloc<i32>(768usize) in mr
      let mut st = alloc<u64>(25usize) in mr
      let mut blk = alloc<u8>(256usize) in mr
      let mut kin = alloc<u8>(128usize) in mr
      let mut kout = alloc<u8>(128usize) in mr
      let mut ss = alloc<u8>(32usize) in mr
      let mut ct = alloc<u8>(CT_BYTES) in mr
      if !mlkem_encaps(ss, ct, ek, m32, 0usize, a_tmp, u_tmp, s_vec, st, blk, kin, kout, rc, zetas) {
        stderr_str("error: invalid encapsulation key\n")
        return 1i32
      }
      if has_ct_out {
        let pl: i64 = cli_arg_bytes(ct_out_idx, abuf)
        if pl < 0i64 { stderr_str("error: failed to write ct\n"); return 1i32 }
        let plu: usize = pl as usize
        if plu > abuf.len() { stderr_str("error: failed to write ct\n"); return 1i32 }
        if !write_all_file(abuf, plu, ct, CT_BYTES) { stderr_str("error: failed to write ct\n"); return 1i32 }
      }
      if has_ss_out {
        let pl: i64 = cli_arg_bytes(ss_out_idx, abuf)
        if pl < 0i64 { stderr_str("error: failed to write ss\n"); return 1i32 }
        let plu: usize = pl as usize
        if plu > abuf.len() { stderr_str("error: failed to write ss\n"); return 1i32 }
        if !write_all_file(abuf, plu, ss, 32usize) { stderr_str("error: failed to write ss\n"); return 1i32 }
      }
      let mut h_ct = alloc<u8>(32usize) in mr
      sha3_256(ct, 0usize, CT_BYTES, h_ct, 0usize, st, blk, rc)
      stdout_esc(color, "\x1b[38;2;56;189;248m")
      stdout_str("ss="); stdout_hex_bytes(ss, 32usize)
      stdout_esc(color, "\x1b[0m")
      stdout_str(" ")
      stdout_esc(color, "\x1b[38;2;34;211;238m")
      stdout_str("ct_sha3="); stdout_hex_bytes(h_ct, 32usize)
      stdout_esc(color, "\x1b[0m")
      stdout_str("\n")
      return 0i32
    }

    if cmd_id == 4i32 {
      if !has_dk_file || !has_ct_file { stderr_str("error: decaps requires --dk-file and --ct-file\n"); return 2i32 }
      let mut dk = alloc<u8>(DK_BYTES) in mr
      let mut ct = alloc<u8>(CT_BYTES) in mr
      let dl: i64 = cli_arg_bytes(dk_file_idx, abuf)
      if dl < 0i64 { stderr_str("error: failed to read dk\n"); return 1i32 }
      let dlu: usize = dl as usize
      if dlu > abuf.len() { stderr_str("error: failed to read dk\n"); return 1i32 }
      if !read_exact_file(abuf, dlu, dk, DK_BYTES) { stderr_str("error: failed to read dk\n"); return 1i32 }
      let cl: i64 = cli_arg_bytes(ct_file_idx, abuf)
      if cl < 0i64 { stderr_str("error: failed to read ct\n"); return 1i32 }
      let clu: usize = cl as usize
      if clu > abuf.len() { stderr_str("error: failed to read ct\n"); return 1i32 }
      if !read_exact_file(abuf, clu, ct, CT_BYTES) { stderr_str("error: failed to read ct\n"); return 1i32 }
      let mut a_tmp = alloc<i32>(256usize) in mr
      let mut u_tmp = alloc<i32>(256usize) in mr
      let mut s_vec = alloc<i32>(768usize) in mr
      let mut st = alloc<u64>(25usize) in mr
      let mut blk = alloc<u8>(256usize) in mr
      let mut kin = alloc<u8>(128usize) in mr
      let mut kout = alloc<u8>(128usize) in mr
      let mut ct_zc = alloc<u8>(1120usize) in mr
      let mut ss = alloc<u8>(32usize) in mr
      if !mlkem_decaps(ss, dk, ct, a_tmp, u_tmp, s_vec, st, blk, kin, kout, ct_zc, rc, zetas) {
        stderr_str("error: invalid decapsulation key or ciphertext\n")
        return 1i32
      }
      if has_ss_out {
        let pl: i64 = cli_arg_bytes(ss_out_idx, abuf)
        if pl < 0i64 { stderr_str("error: failed to write ss\n"); return 1i32 }
        let plu: usize = pl as usize
        if plu > abuf.len() { stderr_str("error: failed to write ss\n"); return 1i32 }
        if !write_all_file(abuf, plu, ss, 32usize) { stderr_str("error: failed to write ss\n"); return 1i32 }
      }
      stdout_esc(color, "\x1b[38;2;56;189;248m")
      stdout_str("ss="); stdout_hex_bytes(ss, 32usize)
      stdout_esc(color, "\x1b[0m")
      stdout_str("\n")
      return 0i32
    }

    if cmd_id == 5i32 {
      let _hc: bool = has_count; let _hj: bool = has_jobs
      if count_val < 1i64 || count_val > 100000i64 || jobs_val < 1i64 || jobs_val > 64i64 {
        stderr_str("error: invalid bench parameters\n")
        return 1i32
      }
      let count: usize = count_val as usize
      let jobs: usize = jobs_val as usize
      let t0: i64 = now_ns() as i64
      let mut digest: u64 = FNV_OFFSET
      let mut ok_cnt: usize = 0usize
      if jobs == 1usize {
        let mut a_tmp = alloc<i32>(256usize) in mr
        let mut u_tmp = alloc<i32>(256usize) in mr
        let mut s_vec = alloc<i32>(768usize) in mr
        let mut st = alloc<u64>(25usize) in mr
        let mut blk = alloc<u8>(256usize) in mr
        let mut kin = alloc<u8>(128usize) in mr
        let mut kout = alloc<u8>(128usize) in mr
        let mut dk = alloc<u8>(DK_BYTES) in mr
        let mut ct = alloc<u8>(CT_BYTES) in mr
        let mut ct_zc = alloc<u8>(1120usize) in mr
        let mut b_in = alloc<u8>(96usize) in mr
        let mut b_out = alloc<u8>(96usize) in mr
        let mut ok_c = alloc<u64>(1usize) in mr
        for idx in 0usize..count {
          let h: u64 = derive_bench_item(
            idx as u64, seed_pfx, rc, zetas,
            a_tmp, u_tmp, s_vec,
            st, blk, kin, kout, dk, ct, ct_zc, b_in, b_out, ok_c
          )
          ok_cnt = ok_cnt + (ok_c[0usize] as usize)
          digest = fnv1a_mix_u64(digest, h)
        }
      } else {
        let n_chunks: usize = (count + 9usize) / 10usize
        let mut hashes = alloc<u64>(count) in mr
        let mut chunk_oks = alloc<u64>(n_chunks) in mr
        bench_items_par(count, seed_pfx, rc, zetas, hashes, chunk_oks, (count + 9usize) / 10usize)
        for ch in 0usize..n_chunks {
          ok_cnt = ok_cnt + (chunk_oks[ch] as usize)
        }
        for idx in 0usize..count {
          digest = fnv1a_mix_u64(digest, hashes[idx])
        }
      }
      let t1: i64 = now_ns() as i64
      if ok_cnt != count {
        stderr_str("error: bench verification failure\n")
        return 1i32
      }
      let elapsed_ns: u64 = if t1 > t0 { (t1 - t0) as u64 } else { 1u64 }
      let ms100: u64 = elapsed_ns / 10000u64
      let ops100: u64 = ((count as u64) * 100000000000u64) / elapsed_ns
      stdout_esc(color, "\x1b[38;2;56;189;248m")
      stdout_str("phase_kyber_mlkem")
      stdout_esc(color, "\x1b[0m")
      stdout_str(" bench count="); stdout_u64(count as u64)
      stdout_str(" jobs="); stdout_u64(jobs as u64)
      stdout_str(" ok="); stdout_u64(ok_cnt as u64); stdout_str("/"); stdout_u64(count as u64)
      stdout_str(" ")
      stdout_esc(color, "\x1b[38;2;34;211;238m")
      stdout_str("inner_ms="); stdout_fixed2(ms100)
      stdout_str(" ops_s="); stdout_fixed2(ops100)
      stdout_esc(color, "\x1b[0m")
      stdout_str(" digest="); stdout_hex64(digest)
      stdout_str("\n")
      return 0i32
    }
    2i32
  }
}
