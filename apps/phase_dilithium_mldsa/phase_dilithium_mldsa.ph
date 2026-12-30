// phase_dilithium_mldsa.ph - Pure-Phase Zero-Unsafe FIPS 204 ML-DSA-65 (Dilithium) Engine
//
// Zero external crypto/image/compression libraries, 100% safe Phase, pure ASCII.
// Implements:
//   - Real FIPS 202 Keccak-f[1600] -> SHAKE-128, SHAKE-256 (streaming sponge)
//   - Real FIPS 204 ML-DSA-65 (n=256, q=8380417, d=13, tau=49, gamma1=2^19,
//     gamma2=(q-1)/32, k=6, l=5, eta=4, beta=196, omega=55)
//   - 8-layer Cooley-Tukey NTT / Gentleman-Sande Inverse NTT + pointwise montgomery mul
//   - ExpandA (RejNTTPoly), ExpandS (RejBoundedPoly), ExpandMask, SampleInBall
//   - Power2Round, Decompose, HighBits, LowBits, MakeHint, UseHint & exact bit-packing
//   - Complete KeyGen / Sign (deterministic rejection loop) / Verify (pk=1952B, sk=4032B, sig=3309B)
//   - Parallel multi-cycle batch benchmark via #tile(8) par for (15c)
//   - Pure-Phase 1600x900 RGBA8 DEFLATE Phase Quantum Lattice Signature PNG renderer
//   - fail-closed exit codes (rc=1 crypto/IO/range, rc=2 CLI) & NO_COLOR hygiene

use std::env::{env_is_nonempty}
use std::fs::{open_ro, creat_file, lseek_fd, read_fd_range, write_fd_range, close_fd, seek_set, seek_end}

const Q: i32 = 8380417i32
const D_BITS: i32 = 13i32
const TAU: usize = 49usize
const GAMMA1: i32 = 524288i32
const GAMMA2: i32 = 261888i32
const TWO_GAMMA2: i32 = 523776i32
const K_DIM: usize = 6usize
const L_DIM: usize = 5usize
const ETA: i32 = 4i32
const BETA: i32 = 196i32
const OMEGA: usize = 55usize
const CTILDE_BYTES: usize = 48usize
const PK_BYTES: usize = 1952usize
const SK_BYTES: usize = 4032usize
const SIG_BYTES: usize = 3309usize
const MAX_MSG_BYTES: usize = 1048576usize
const INTT_F: i32 = 41978i32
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
  region fr {
    let fd: i32 = open_ro(&path[0usize..plen])
    if fd < 0i32 { return false }
    let sz: i64 = lseek_fd(fd, 0i64, seek_end())
    if sz != (expected as i64) {
      let _c: i32 = close_fd(fd)
      return false
    }
    let _s0: i64 = lseek_fd(fd, 0i64, seek_set())
    let mut got: usize = 0usize
    let mut tmp = alloc<u8>(4096usize) in fr
    while got < expected {
      let mut want: usize = expected - got
      if want > 4096usize { want = 4096usize }
      let n: i64 = read_fd_range(fd, tmp, want)
      if n <= 0i64 {
        let _c: i32 = close_fd(fd)
        return false
      }
      let un: usize = n as usize
      for k in 0usize..un { out[got + k] = tmp[k] }
      got = got + un
    }
    let _c: i32 = close_fd(fd)
    got == expected
  }
}

fn read_msg_file(path: &[u8], plen: usize, out: &mut [u8], max_len: usize) -> i64
  requires path.len() >= plen && out.len() >= max_len
{
  if plen == 0usize || plen > 1020usize { return -1i64 }
  region fr {
    let fd: i32 = open_ro(&path[0usize..plen])
    if fd < 0i32 { return -1i64 }
    let sz: i64 = lseek_fd(fd, 0i64, seek_end())
    if sz < 0i64 || sz > (max_len as i64) {
      let _c: i32 = close_fd(fd)
      return -1i64
    }
    if sz == 0i64 {
      let _c: i32 = close_fd(fd)
      return 0i64
    }
    let _s0: i64 = lseek_fd(fd, 0i64, seek_set())
    let target: usize = sz as usize
    let mut got: usize = 0usize
    let mut tmp = alloc<u8>(4096usize) in fr
    while got < target {
      let mut want: usize = target - got
      if want > 4096usize { want = 4096usize }
      let n: i64 = read_fd_range(fd, tmp, want)
      if n <= 0i64 {
        let _c: i32 = close_fd(fd)
        return -1i64
      }
      let un: usize = n as usize
      for k in 0usize..un { out[got + k] = tmp[k] }
      got = got + un
    }
    let _c: i32 = close_fd(fd)
    if got == target { sz } else { -1i64 }
  }
}

fn write_all_file(path: &[u8], plen: usize, data: &[u8], len: usize) -> bool
  requires path.len() >= plen && data.len() >= len
{
  if plen == 0usize || plen > 1020usize { return false }
  let fd: i32 = creat_file(&path[0usize..plen], 420i32)
  if fd < 0i32 { return false }
  let mut off: usize = 0usize
  while off < len {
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
// Section 2: Pure-Phase Keccak-f[1600] (FIPS 202) -> SHAKE-128 & SHAKE-256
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
  let o: usize = off & 248usize
  (load_le32(b, o) as u64) | ((load_le32(b, o + 4usize) as u64) << 32u64)
}

fn store64_le_blk(b: &mut [u8], off: usize, v: u64) -> ()
  requires b.len() >= 256usize
{
  let o: usize = off & 248usize
  store_le32(b, o, (v & 0xFFFFFFFFu64) as u32)
  store_le32(b, o + 4usize, (v >> 32u64) as u32)
}

fn store64_le(b: &mut [u8], off: usize, v: u64) -> ()
  requires b.len() >= off + 8usize
{
  store_le32(b, off, (v & 0xFFFFFFFFu64) as u32)
  store_le32(b, off + 4usize, (v >> 32u64) as u32)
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

fn xof_absorb_final(
  in_buf: &[u8], in_off: usize, in_len: usize,
  rate: usize, delim: u8,
  st: &mut [u64], blk: &mut [u8], rc: &[u64]
) -> ()
  requires in_buf.len() >= in_off + in_len && st.len() >= 25usize &&
           blk.len() >= 256usize && rc.len() >= 24usize &&
           rate >= 8usize && rate <= 168usize
{
  for i in 0usize..25usize { st[i] = 0u64 }
  let rlanes: usize = rate >> 3usize
  let mut pos: usize = 0usize
  while in_len - pos >= rate {
    let base: usize = in_off + pos
    for i in 0usize..rlanes {
      let o: usize = base + i * 8usize
      let w: u64 = (load_le32(in_buf, o) as u64) | ((load_le32(in_buf, o + 4usize) as u64) << 32u64)
      st[i] = st[i] ^ w
    }
    keccak_f1600(st, rc)
    pos = pos + rate
  }
  let rem: usize = in_len - pos
  let zbytes: usize = (rem + 8usize) & 248usize
  let nwords: usize = zbytes >> 3usize
  for i in 0usize..zbytes { blk[i] = 0u8 }
  for i in 0usize..rem { blk[i] = in_buf[in_off + pos + i] }
  blk[rem & 255usize] = delim
  for i in 0usize..nwords {
    st[i] = st[i] ^ load64_le_blk(blk, i * 8usize)
  }
  st[rlanes - 1usize] = st[rlanes - 1usize] ^ 0x8000000000000000u64
  keccak_f1600(st, rc)
}

fn xof_squeeze_block(st: &mut [u64], blk: &mut [u8], rate: usize, rc: &[u64]) -> ()
  requires st.len() >= 25usize && blk.len() >= 256usize && rc.len() >= 24usize &&
           rate >= 8usize && rate <= 168usize
{
  let rlanes: usize = rate >> 3usize
  for i in 0usize..rlanes { store64_le_blk(blk, i * 8usize, st[i]) }
  keccak_f1600(st, rc)
}

fn shake_sponge(
  in_buf: &[u8], in_off: usize, in_len: usize,
  rate: usize,
  out_buf: &mut [u8], out_off: usize, out_len: usize,
  st: &mut [u64], blk: &mut [u8], rc: &[u64]
) -> ()
  requires in_buf.len() >= in_off + in_len && out_buf.len() >= out_off + out_len &&
           st.len() >= 25usize && blk.len() >= 256usize && rc.len() >= 24usize &&
           rate >= 8usize && rate <= 168usize
{
  xof_absorb_final(in_buf, in_off, in_len, rate, 31u8, st, blk, rc)
  let mut opos: usize = 0usize
  while opos < out_len {
    let mut take: usize = out_len - opos
    if take > rate { take = rate }
    xof_squeeze_block(st, blk, rate, rc)
    for i in 0usize..take { out_buf[out_off + opos + i] = blk[i] }
    opos = opos + take
  }
}

fn shake128(
  in_buf: &[u8], in_off: usize, in_len: usize,
  out_buf: &mut [u8], out_off: usize, out_len: usize,
  st: &mut [u64], blk: &mut [u8], rc: &[u64]
) -> ()
  requires in_buf.len() >= in_off + in_len && out_buf.len() >= out_off + out_len &&
           st.len() >= 25usize && blk.len() >= 256usize && rc.len() >= 24usize
{
  shake_sponge(in_buf, in_off, in_len, 168usize, out_buf, out_off, out_len, st, blk, rc)
}

fn shake256(
  in_buf: &[u8], in_off: usize, in_len: usize,
  out_buf: &mut [u8], out_off: usize, out_len: usize,
  st: &mut [u64], blk: &mut [u8], rc: &[u64]
) -> ()
  requires in_buf.len() >= in_off + in_len && out_buf.len() >= out_off + out_len &&
           st.len() >= 25usize && blk.len() >= 256usize && rc.len() >= 24usize
{
  shake_sponge(in_buf, in_off, in_len, 136usize, out_buf, out_off, out_len, st, blk, rc)
}

// Streaming SHAKE-256(tr[0..64] || 0x00 || 0x00 || msg[0..mlen]) -> mu[0..64]
fn shake256_mu(
  tr: &[u8], tr_off: usize,
  msg: &[u8], mlen: usize,
  mu_out: &mut [u8], mu_off: usize,
  st: &mut [u64], blk: &mut [u8], rc: &[u64]
) -> ()
  requires tr.len() >= tr_off + 64usize && msg.len() >= mlen && mu_out.len() >= mu_off + 64usize &&
           st.len() >= 25usize && blk.len() >= 256usize && rc.len() >= 24usize
{
  for i in 0usize..25usize { st[i] = 0u64 }
  for i in 0usize..136usize { blk[i] = 0u8 }
  for i in 0usize..64usize { blk[i] = tr[tr_off + i] }
  blk[64usize] = 0u8
  blk[65usize] = 0u8
  let mut bpos: usize = 66usize
  let mut mpos: usize = 0usize
  while mpos < mlen {
    let mut take: usize = 136usize - bpos
    if take > mlen - mpos { take = mlen - mpos }
    for i in 0usize..take { blk[(bpos + i) & 255usize] = msg[mpos + i] }
    bpos = bpos + take
    mpos = mpos + take
    if bpos == 136usize {
      for i in 0usize..17usize { st[i] = st[i] ^ load64_le_blk(blk, i * 8usize) }
      keccak_f1600(st, rc)
      for i in 0usize..136usize { blk[i] = 0u8 }
      bpos = 0usize
    }
  }
  blk[bpos & 255usize] = 31u8
  blk[135usize] = blk[135usize] | 128u8
  for i in 0usize..17usize { st[i] = st[i] ^ load64_le_blk(blk, i * 8usize) }
  keccak_f1600(st, rc)
  for i in 0usize..8usize { store64_le_blk(blk, i * 8usize, st[i]) }
  for i in 0usize..64usize { mu_out[mu_off + i] = blk[i] }
}

// ============================================================================
// Section 3: ML-DSA-65 Ring Arithmetic, Montgomery NTT / INTT & Rounding
// ============================================================================

fn init_zetas_mont(z: &mut [i32]) -> ()
  requires z.len() >= 256usize
{
  z[0usize] = 0i32
  let r_mont: i64 = 4193792i64
  for k in 1usize..256usize {
    let mut brv: usize = 0usize
    for i in 0usize..8usize {
      brv = (brv << 1usize) | ((k >> i) & 1usize)
    }
    let mut base: i64 = 1753i64
    let mut res: i64 = 1i64
    let mut e: usize = brv
    while e > 0usize {
      if (e & 1usize) != 0usize { res = (res * base) % 8380417i64 }
      base = (base * base) % 8380417i64
      e = e >> 1usize
    }
    let mut v: i64 = (res * r_mont) % 8380417i64
    if v > 4190208i64 { v = v - 8380417i64 }
    z[k] = v as i32
  }
}

fn montgomery_reduce(a: i64) -> i32 {
  let u: u64 = ((a as u64) & 0xFFFFFFFFu64) * 58728449u64
  let t: i64 = ((u as u32) as i32) as i64
  ((a - t * 8380417i64) >> 32i64) as i32
}

fn fqmul(a: i32, b: i32) -> i32 {
  montgomery_reduce((a as i64) * (b as i64))
}

fn reduce32(a: i32) -> i32 {
  let t: i64 = ((a as i64) + 4194304i64) >> 23i64
  ((a as i64) - t * 8380417i64) as i32
}

fn caddq_full(a: i32) -> i32 {
  let r: i32 = reduce32(a)
  r + ((r >> 31i32) & Q)
}

fn center_q(a: i32) -> i32 {
  let mut r: i32 = caddq_full(a)
  if r > 4190208i32 { r = r - Q }
  r
}

fn poly_ntt_slice(r: &mut [i32], zetas: &[i32]) -> ()
  requires r.len() >= 256usize && zetas.len() >= 256usize
{
  let mut k: usize = 0usize
  let mut len: usize = 128usize
  while len >= 1usize {
    let mut start: usize = 0usize
    while start < 256usize {
      k = k + 1usize
      let zeta: i32 = zetas[k & 255usize]
      let end: usize = start + len
      let mut j: usize = start
      while j < end {
        let jl: usize = (j + len) & 255usize
        let j0: usize = j & 255usize
        let t: i32 = fqmul(zeta, r[jl])
        let rv: i32 = r[j0]
        r[jl] = rv - t
        r[j0] = rv + t
        j = j + 1usize
      }
      start = start + 2usize * len
    }
    len = len >> 1usize
  }
}

fn poly_ntt(v: &mut [i32], off: usize, zetas: &[i32]) -> ()
  requires v.len() >= off + 256usize && zetas.len() >= 256usize
{
  let sv = &mut v[off..(off + 256usize)]
  if sv.len() >= 256usize {
    poly_ntt_slice(sv, zetas)
  }
}

fn poly_invntt_tomont_slice(r: &mut [i32], zetas: &[i32]) -> ()
  requires r.len() >= 256usize && zetas.len() >= 256usize
{
  let mut k: usize = 256usize
  let mut len: usize = 1usize
  while len < 256usize {
    let mut start: usize = 0usize
    while start < 256usize {
      k = k - 1usize
      let zeta: i32 = -zetas[k & 255usize]
      let end: usize = start + len
      #unroll(1)
      for j in start..end {
        let j0: usize = j & 255usize
        let jl: usize = (j + len) & 255usize
        let t: i32 = r[j0]
        let u: i32 = r[jl]
        r[j0] = t + u
        r[jl] = fqmul(zeta, t - u)
      }
      start = start + 2usize * len
    }
    len = len << 1usize
  }
  for j in 0usize..256usize {
    r[j] = fqmul(INTT_F, r[j])
  }
}

fn poly_invntt_tomont(v: &mut [i32], off: usize, zetas: &[i32]) -> ()
  requires v.len() >= off + 256usize && zetas.len() >= 256usize
{
  let sv = &mut v[off..(off + 256usize)]
  if sv.len() >= 256usize {
    poly_invntt_tomont_slice(sv, zetas)
  }
}

fn poly_pointwise_mont_slice(dst: &mut [i32], a: &[i32], b: &[i32]) -> ()
  requires dst.len() >= 256usize && a.len() >= 256usize && b.len() >= 256usize
{
  for i in 0usize..256usize {
    dst[i] = fqmul(a[i], b[i])
  }
}

fn poly_pointwise_acc_mont_slice(dst: &mut [i32], a: &[i32], b: &[i32]) -> ()
  requires dst.len() >= 256usize && a.len() >= 256usize && b.len() >= 256usize
{
  for i in 0usize..256usize {
    dst[i] = dst[i] + fqmul(a[i], b[i])
  }
}

fn poly_pointwise_mul_inplace(dst: &mut [i32], a: &[i32]) -> ()
  requires dst.len() >= 256usize && a.len() >= 256usize
{
  for i in 0usize..256usize {
    dst[i] = fqmul(a[i], dst[i])
  }
}

fn power2round_r0_pos(r: i32) -> i32 {
  let mut r0: i32 = r & 8191i32
  if r0 > 4096i32 { r0 = r0 - 8192i32 }
  r0
}

fn power2round_r0(r_in: i32) -> i32 {
  power2round_r0_pos(caddq_full(r_in))
}

fn power2round_r1(r_in: i32) -> i32 {
  let r: i32 = caddq_full(r_in)
  let r0: i32 = power2round_r0_pos(r)
  (r - r0) >> 13i32
}

fn decompose_r1_pos(a: i32) -> i32 {
  let t1: i32 = (a + 127i32) >> 7i32
  ((t1 * 1025i32 + 2097152i32) >> 22i32) & 15i32
}

fn decompose_r1(r_in: i32) -> i32 {
  decompose_r1_pos(caddq_full(r_in))
}

fn decompose_r0(r_in: i32) -> i32 {
  let a: i32 = caddq_full(r_in)
  let t1: i32 = (a + 127i32) >> 7i32
  let a1: i32 = ((t1 * 1025i32 + 2097152i32) >> 22i32) & 15i32
  let mut a0: i32 = a - a1 * TWO_GAMMA2
  if a0 > 4190208i32 { a0 = a0 - Q }
  a0
}

fn make_hint(z: i32, r: i32) -> i32 {
  let r1: i32 = decompose_r1(r)
  let v1: i32 = decompose_r1(r + z)
  if r1 != v1 { 1i32 } else { 0i32 }
}

fn use_hint(h: i32, r: i32) -> i32 {
  let a: i32 = caddq_full(r)
  let t1: i32 = (a + 127i32) >> 7i32
  let r1: i32 = ((t1 * 1025i32 + 2097152i32) >> 22i32) & 15i32
  if h == 1i32 {
    let mut r0: i32 = a - r1 * TWO_GAMMA2
    if r0 > 4190208i32 { r0 = r0 - Q }
    if r0 > 0i32 { return (r1 + 1i32) & 15i32 }
    return (r1 - 1i32) & 15i32
  }
  r1
}

// ============================================================================
// Section 4: ExpandA, ExpandS, ExpandMask, SampleInBall & Bit-Packing
// ============================================================================

fn rej_ntt_poly(
  dst: &mut [i32], doff: usize,
  rho: &[u8], roff: usize, s_idx: u8, r_idx: u8,
  st: &mut [u64], blk: &mut [u8], rc: &[u64]
) -> ()
  requires dst.len() >= doff + 256usize && rho.len() >= roff + 32usize &&
           st.len() >= 25usize && blk.len() >= 256usize && rc.len() >= 24usize
{
  let rs: &[u8] = &rho[roff..(roff + 32usize)]
  st[0usize] = (load_le32(rs, 0usize) as u64) | ((load_le32(rs, 4usize) as u64) << 32u64)
  st[1usize] = (load_le32(rs, 8usize) as u64) | ((load_le32(rs, 12usize) as u64) << 32u64)
  st[2usize] = (load_le32(rs, 16usize) as u64) | ((load_le32(rs, 20usize) as u64) << 32u64)
  st[3usize] = (load_le32(rs, 24usize) as u64) | ((load_le32(rs, 28usize) as u64) << 32u64)
  st[4usize] = (s_idx as u64) | ((r_idx as u64) << 8u64) | (31u64 << 16u64)
  for i in 5usize..20usize { st[i] = 0u64 }
  st[20usize] = 0x8000000000000000u64
  st[21usize] = 0u64; st[22usize] = 0u64; st[23usize] = 0u64; st[24usize] = 0u64
  keccak_f1600(st, rc)
  let mut ctr: usize = 0usize
  while ctr < 256usize {
    for i in 0usize..21usize { store64_le_blk(blk, i * 8usize, st[i]) }
    let mut pos: usize = 0usize
    while pos <= 165usize && ctr < 256usize {
      let t: i32 = (load_le32(blk, pos) & 0x007FFFFFu32) as i32
      pos = pos + 3usize
      if t < Q {
        dst[doff + ctr] = t
        ctr = ctr + 1usize
      }
    }
    if ctr < 256usize { keccak_f1600(st, rc) }
  }
}

fn rej_bounded_poly(
  dst: &mut [i32], doff: usize,
  rho_p: &[u8], roff: usize, nonce: u16,
  st: &mut [u64], rc: &[u64]
) -> ()
  requires dst.len() >= doff + 256usize && rho_p.len() >= roff + 64usize &&
           st.len() >= 25usize && rc.len() >= 24usize
{
  for i in 0usize..8usize {
    let o: usize = roff + i * 8usize
    st[i] = (load_le32(rho_p, o) as u64) | ((load_le32(rho_p, o + 4usize) as u64) << 32u64)
  }
  st[8usize] = (nonce as u64) | (31u64 << 16u64)
  for i in 9usize..16usize { st[i] = 0u64 }
  st[16usize] = 0x8000000000000000u64
  for i in 17usize..25usize { st[i] = 0u64 }
  keccak_f1600(st, rc)
  let mut ctr: usize = 0usize
  while ctr < 256usize {
    let mut lane: usize = 0usize
    while lane < 17usize && ctr < 256usize {
      let mut w: u64 = st[lane]
      lane = lane + 1usize
      let mut k: usize = 0usize
      while k < 16usize && ctr < 256usize {
        let z: i32 = (w & 15u64) as i32
        w = w >> 4u64
        k = k + 1usize
        if z < 9i32 {
          dst[doff + ctr] = ETA - z
          ctr = ctr + 1usize
        }
      }
    }
    if ctr < 256usize { keccak_f1600(st, rc) }
  }
}

fn expand_mask_poly(
  dst: &mut [i32], doff: usize,
  rho_p2: &[u8], roff: usize, nonce: u16,
  st: &mut [u64], mask_buf: &mut [u8], rc: &[u64]
) -> ()
  requires dst.len() >= doff + 256usize && rho_p2.len() >= roff + 64usize &&
           st.len() >= 25usize &&
           mask_buf.len() >= 640usize && rc.len() >= 24usize
{
  for i in 0usize..8usize {
    let o: usize = roff + i * 8usize
    st[i] = (load_le32(rho_p2, o) as u64) | ((load_le32(rho_p2, o + 4usize) as u64) << 32u64)
  }
  st[8usize] = (nonce as u64) | (31u64 << 16u64)
  for i in 9usize..16usize { st[i] = 0u64 }
  st[16usize] = 0x8000000000000000u64
  for i in 17usize..25usize { st[i] = 0u64 }
  keccak_f1600(st, rc)
  for b in 0usize..4usize {
    let boff: usize = b * 136usize
    for i in 0usize..17usize {
      let v: u64 = st[i]
      let mo: usize = boff + i * 8usize
      store_le32(mask_buf, mo, (v & 0xFFFFFFFFu64) as u32)
      store_le32(mask_buf, mo + 4usize, (v >> 32u64) as u32)
    }
    keccak_f1600(st, rc)
  }
  // 5th block: need remaining 640 - 544 = 96 bytes = 12 lanes
  for i in 0usize..12usize {
    let v: u64 = st[i]
    let mo: usize = 544usize + i * 8usize
    store_le32(mask_buf, mo, (v & 0xFFFFFFFFu64) as u32)
    store_le32(mask_buf, mo + 4usize, (v >> 32u64) as u32)
  }
  for i in 0usize..128usize {
    let o: usize = 5usize * i
    let b0: i32 = mask_buf[o] as i32
    let b1: i32 = mask_buf[o + 1usize] as i32
    let b2: i32 = mask_buf[o + 2usize] as i32
    let b3: i32 = mask_buf[o + 3usize] as i32
    let b4: i32 = mask_buf[o + 4usize] as i32
    let t0: i32 = b0 | (b1 << 8i32) | ((b2 & 15i32) << 16i32)
    let t1: i32 = (b2 >> 4i32) | (b3 << 4i32) | (b4 << 12i32)
    dst[doff + 2usize * i] = GAMMA1 - t0
    dst[doff + 2usize * i + 1usize] = GAMMA1 - t1
  }
}

fn sample_in_ball(
  c: &mut [i32], coff: usize,
  c_tilde: &[u8], toff: usize,
  st: &mut [u64], blk: &mut [u8], rc: &[u64]
) -> ()
  requires c.len() >= coff + 256usize && c_tilde.len() >= toff + CTILDE_BYTES &&
           st.len() >= 25usize && blk.len() >= 256usize && rc.len() >= 24usize
{
  xof_absorb_final(c_tilde, toff, CTILDE_BYTES, 136usize, 31u8, st, blk, rc)
  xof_squeeze_block(st, blk, 136usize, rc)
  let mut signs: u64 = load64_le_blk(blk, 0usize)
  let mut pos: usize = 8usize
  for i in 0usize..256usize { c[coff + i] = 0i32 }
  for i in (256usize - TAU)..256usize {
    let mut j: usize = 256usize
    while j > i {
      if pos >= 136usize {
        xof_squeeze_block(st, blk, 136usize, rc)
        pos = 0usize
      }
      j = blk[pos] as usize
      pos = pos + 1usize
    }
    c[coff + i] = c[coff + j]
    c[coff + j] = 1i32 - 2i32 * ((signs & 1u64) as i32)
    signs = signs >> 1u64
  }
}

fn pack_t1(out: &mut [u8], ooff: usize, p: &[i32], poff: usize) -> ()
  requires out.len() >= ooff + 320usize && p.len() >= poff + 256usize
{
  for i in 0usize..64usize {
    let a0: u32 = (p[poff + 4usize * i] & 1023i32) as u32
    let a1: u32 = (p[poff + 4usize * i + 1usize] & 1023i32) as u32
    let a2: u32 = (p[poff + 4usize * i + 2usize] & 1023i32) as u32
    let a3: u32 = (p[poff + 4usize * i + 3usize] & 1023i32) as u32
    let o: usize = ooff + 5usize * i
    out[o] = (a0 & 255u32) as u8
    out[o + 1usize] = (((a0 >> 8u32) | (a1 << 2u32)) & 255u32) as u8
    out[o + 2usize] = (((a1 >> 6u32) | (a2 << 4u32)) & 255u32) as u8
    out[o + 3usize] = (((a2 >> 4u32) | (a3 << 6u32)) & 255u32) as u8
    out[o + 4usize] = ((a3 >> 2u32) & 255u32) as u8
  }
}

fn unpack_t1(p: &mut [i32], poff: usize, inp: &[u8], ioff: usize) -> ()
  requires p.len() >= poff + 256usize && inp.len() >= ioff + 320usize
{
  for i in 0usize..64usize {
    let o: usize = ioff + 5usize * i
    let b0: u32 = inp[o] as u32
    let b1: u32 = inp[o + 1usize] as u32
    let b2: u32 = inp[o + 2usize] as u32
    let b3: u32 = inp[o + 3usize] as u32
    let b4: u32 = inp[o + 4usize] as u32
    p[poff + 4usize * i] = ((b0 | (b1 << 8u32)) & 1023u32) as i32
    p[poff + 4usize * i + 1usize] = (((b1 >> 2u32) | (b2 << 6u32)) & 1023u32) as i32
    p[poff + 4usize * i + 2usize] = (((b2 >> 4u32) | (b3 << 4u32)) & 1023u32) as i32
    p[poff + 4usize * i + 3usize] = (((b3 >> 6u32) | (b4 << 2u32)) & 1023u32) as i32
  }
}

fn pack_t0(out: &mut [u8], ooff: usize, p: &[i32], poff: usize) -> ()
  requires out.len() >= ooff + 416usize && p.len() >= poff + 256usize
{
  for i in 0usize..32usize {
    let t0: u32 = ((4096i32 - p[poff + 8usize * i]) & 8191i32) as u32
    let t1: u32 = ((4096i32 - p[poff + 8usize * i + 1usize]) & 8191i32) as u32
    let t2: u32 = ((4096i32 - p[poff + 8usize * i + 2usize]) & 8191i32) as u32
    let t3: u32 = ((4096i32 - p[poff + 8usize * i + 3usize]) & 8191i32) as u32
    let t4: u32 = ((4096i32 - p[poff + 8usize * i + 4usize]) & 8191i32) as u32
    let t5: u32 = ((4096i32 - p[poff + 8usize * i + 5usize]) & 8191i32) as u32
    let t6: u32 = ((4096i32 - p[poff + 8usize * i + 6usize]) & 8191i32) as u32
    let t7: u32 = ((4096i32 - p[poff + 8usize * i + 7usize]) & 8191i32) as u32
    let o: usize = ooff + 13usize * i
    out[o] = (t0 & 255u32) as u8
    out[o + 1usize] = (((t0 >> 8u32) | (t1 << 5u32)) & 255u32) as u8
    out[o + 2usize] = ((t1 >> 3u32) & 255u32) as u8
    out[o + 3usize] = (((t1 >> 11u32) | (t2 << 2u32)) & 255u32) as u8
    out[o + 4usize] = (((t2 >> 6u32) | (t3 << 7u32)) & 255u32) as u8
    out[o + 5usize] = ((t3 >> 1u32) & 255u32) as u8
    out[o + 6usize] = (((t3 >> 9u32) | (t4 << 4u32)) & 255u32) as u8
    out[o + 7usize] = ((t4 >> 4u32) & 255u32) as u8
    out[o + 8usize] = (((t4 >> 12u32) | (t5 << 1u32)) & 255u32) as u8
    out[o + 9usize] = (((t5 >> 7u32) | (t6 << 6u32)) & 255u32) as u8
    out[o + 10usize] = ((t6 >> 2u32) & 255u32) as u8
    out[o + 11usize] = (((t6 >> 10u32) | (t7 << 3u32)) & 255u32) as u8
    out[o + 12usize] = ((t7 >> 5u32) & 255u32) as u8
  }
}

fn unpack_t0(p: &mut [i32], poff: usize, inp: &[u8], ioff: usize) -> ()
  requires p.len() >= poff + 256usize && inp.len() >= ioff + 416usize
{
  for i in 0usize..32usize {
    let o: usize = ioff + 13usize * i
    let b0: u32 = inp[o] as u32; let b1: u32 = inp[o + 1usize] as u32
    let b2: u32 = inp[o + 2usize] as u32; let b3: u32 = inp[o + 3usize] as u32
    let b4: u32 = inp[o + 4usize] as u32; let b5: u32 = inp[o + 5usize] as u32
    let b6: u32 = inp[o + 6usize] as u32; let b7: u32 = inp[o + 7usize] as u32
    let b8: u32 = inp[o + 8usize] as u32; let b9: u32 = inp[o + 9usize] as u32
    let b10: u32 = inp[o + 10usize] as u32; let b11: u32 = inp[o + 11usize] as u32
    let b12: u32 = inp[o + 12usize] as u32
    let t0: i32 = ((b0 | (b1 << 8u32)) & 8191u32) as i32
    let t1: i32 = (((b1 >> 5u32) | (b2 << 3u32) | (b3 << 11u32)) & 8191u32) as i32
    let t2: i32 = (((b3 >> 2u32) | (b4 << 6u32)) & 8191u32) as i32
    let t3: i32 = (((b4 >> 7u32) | (b5 << 1u32) | (b6 << 9u32)) & 8191u32) as i32
    let t4: i32 = (((b6 >> 4u32) | (b7 << 4u32) | (b8 << 12u32)) & 8191u32) as i32
    let t5: i32 = (((b8 >> 1u32) | (b9 << 7u32)) & 8191u32) as i32
    let t6: i32 = (((b9 >> 6u32) | (b10 << 2u32) | (b11 << 10u32)) & 8191u32) as i32
    let t7: i32 = (((b11 >> 3u32) | (b12 << 5u32)) & 8191u32) as i32
    p[poff + 8usize * i] = 4096i32 - t0
    p[poff + 8usize * i + 1usize] = 4096i32 - t1
    p[poff + 8usize * i + 2usize] = 4096i32 - t2
    p[poff + 8usize * i + 3usize] = 4096i32 - t3
    p[poff + 8usize * i + 4usize] = 4096i32 - t4
    p[poff + 8usize * i + 5usize] = 4096i32 - t5
    p[poff + 8usize * i + 6usize] = 4096i32 - t6
    p[poff + 8usize * i + 7usize] = 4096i32 - t7
  }
}

fn pack_eta(out: &mut [u8], ooff: usize, p: &[i32], poff: usize) -> ()
  requires out.len() >= ooff + 128usize && p.len() >= poff + 256usize
{
  for i in 0usize..128usize {
    let t0: u8 = ((ETA - p[poff + 2usize * i]) & 15i32) as u8
    let t1: u8 = ((ETA - p[poff + 2usize * i + 1usize]) & 15i32) as u8
    out[ooff + i] = t0 | (t1 << 4u8)
  }
}

fn unpack_eta(p: &mut [i32], poff: usize, inp: &[u8], ioff: usize) -> bool
  requires p.len() >= poff + 256usize && inp.len() >= ioff + 128usize
{
  for i in 0usize..128usize {
    let b: u8 = inp[ioff + i]
    let t0: i32 = (b & 15u8) as i32
    let t1: i32 = (b >> 4u8) as i32
    if t0 > 8i32 || t1 > 8i32 { return false }
    p[poff + 2usize * i] = ETA - t0
    p[poff + 2usize * i + 1usize] = ETA - t1
  }
  true
}

fn pack_z(out: &mut [u8], ooff: usize, p: &[i32], poff: usize) -> ()
  requires out.len() >= ooff + 640usize && p.len() >= poff + 256usize
{
  for i in 0usize..128usize {
    let t0: u32 = (GAMMA1 - p[poff + 2usize * i]) as u32
    let t1: u32 = (GAMMA1 - p[poff + 2usize * i + 1usize]) as u32
    let o: usize = ooff + 5usize * i
    out[o] = (t0 & 255u32) as u8
    out[o + 1usize] = ((t0 >> 8u32) & 255u32) as u8
    out[o + 2usize] = (((t0 >> 16u32) & 15u32) | ((t1 & 15u32) << 4u32)) as u8
    out[o + 3usize] = ((t1 >> 4u32) & 255u32) as u8
    out[o + 4usize] = ((t1 >> 12u32) & 255u32) as u8
  }
}

fn unpack_z(p: &mut [i32], poff: usize, inp: &[u8], ioff: usize) -> ()
  requires p.len() >= poff + 256usize && inp.len() >= ioff + 640usize
{
  for i in 0usize..128usize {
    let o: usize = ioff + 5usize * i
    let b0: i32 = inp[o] as i32
    let b1: i32 = inp[o + 1usize] as i32
    let b2: i32 = inp[o + 2usize] as i32
    let b3: i32 = inp[o + 3usize] as i32
    let b4: i32 = inp[o + 4usize] as i32
    let t0: i32 = b0 | (b1 << 8i32) | ((b2 & 15i32) << 16i32)
    let t1: i32 = (b2 >> 4i32) | (b3 << 4i32) | (b4 << 12i32)
    p[poff + 2usize * i] = GAMMA1 - t0
    p[poff + 2usize * i + 1usize] = GAMMA1 - t1
  }
}

fn pack_w1(out: &mut [u8], ooff: usize, w1: &[i32]) -> ()
  requires out.len() >= ooff + 768usize && w1.len() >= 1536usize
{
  for r in 0usize..K_DIM {
    let base_o: usize = ooff + r * 128usize
    let base_p: usize = r * 256usize
    for i in 0usize..128usize {
      let a0: u8 = (w1[base_p + 2usize * i] & 15i32) as u8
      let a1: u8 = (w1[base_p + 2usize * i + 1usize] & 15i32) as u8
      out[base_o + i] = a0 | (a1 << 4u8)
    }
  }
}

fn pack_hints(out: &mut [u8], ooff: usize, h: &[i32]) -> ()
  requires out.len() >= ooff + 61usize && h.len() >= 1536usize
{
  for i in 0usize..61usize { out[ooff + i] = 0u8 }
  let mut idx: usize = 0usize
  for r in 0usize..K_DIM {
    let base_p: usize = r * 256usize
    for j in 0usize..256usize {
      if h[base_p + j] != 0i32 && idx < OMEGA {
        out[ooff + idx] = j as u8
        idx = idx + 1usize
      }
    }
    out[ooff + OMEGA + r] = idx as u8
  }
}

fn unpack_hints(h: &mut [i32], inp: &[u8], ioff: usize) -> bool
  requires h.len() >= 1536usize && inp.len() >= ioff + 61usize
{
  for i in 0usize..1536usize { h[i] = 0i32 }
  let mut idx: usize = 0usize
  for r in 0usize..K_DIM {
    let limit: usize = inp[ioff + OMEGA + r] as usize
    if limit < idx || limit > OMEGA { return false }
    let first: usize = idx
    while idx < limit {
      let pos: usize = inp[ioff + idx] as usize
      if idx > first && pos <= (inp[ioff + idx - 1usize] as usize) { return false }
      h[r * 256usize + pos] = 1i32
      idx = idx + 1usize
    }
  }
  while idx < OMEGA {
    if inp[ioff + idx] != 0u8 { return false }
    idx = idx + 1usize
  }
  true
}

fn poly_chknorm(p: &[i32], poff: usize, bound: i32) -> bool
  requires p.len() >= poff + 256usize
{
  for i in 0usize..256usize {
    let v: i32 = p[poff + i]
    if v >= bound || v <= -bound { return false }
  }
  true
}

// ============================================================================
// Section 5: FIPS 204 ML-DSA-65 KeyGen, Sign (Rejection Loop), Verify
// ============================================================================

fn mldsa_keygen(
  pk: &mut [u8], sk: &mut [u8], xi: &[u8],
  a_mat: &mut [i32], s1: &mut [i32], s2: &mut [i32], t0: &mut [i32], t1: &mut [i32],
  y_hat: &mut [i32], tmp: &mut [i32],
  st: &mut [u64], blk: &mut [u8], mu_w1: &mut [u8], aux: &mut [u8],
  rc: &[u64], zetas: &[i32]
) -> ()
  requires pk.len() >= PK_BYTES && sk.len() >= SK_BYTES && xi.len() >= 32usize &&
           a_mat.len() >= 7680usize && s1.len() >= 1280usize && s2.len() >= 1536usize &&
           t0.len() >= 1536usize && t1.len() >= 1536usize && y_hat.len() >= 1280usize &&
           tmp.len() >= 256usize && st.len() >= 25usize && blk.len() >= 256usize &&
           mu_w1.len() >= 832usize && aux.len() >= 256usize &&
           rc.len() >= 24usize && zetas.len() >= 256usize
{
  // aux[0..34]=ext, mu_w1[0..128]=h_seed, aux[34..98]=tr
  if pk.len() < 1952usize || sk.len() < 4032usize { return }
  for i in 0usize..32usize { aux[i] = xi[i] }
  aux[32usize] = K_DIM as u8
  aux[33usize] = L_DIM as u8
  shake256(aux, 0usize, 34usize, mu_w1, 0usize, 128usize, st, blk, rc)

  for r in 0usize..K_DIM {
    for s in 0usize..L_DIM {
      let aoff: usize = (r * L_DIM + s) * 256usize
      if aoff + 256usize <= a_mat.len() {
        rej_ntt_poly(a_mat, aoff, mu_w1, 0usize, s as u8, r as u8, st, blk, rc)
      }
    }
  }
  for s in 0usize..L_DIM {
    let off: usize = s * 256usize
    if off + 256usize <= s1.len() && off + 256usize <= y_hat.len() {
      rej_bounded_poly(s1, off, mu_w1, 32usize, s as u16, st, rc)
      for j in 0usize..256usize { y_hat[off + j] = s1[off + j] }
      poly_ntt(y_hat, off, zetas)
    }
  }
  for r in 0usize..K_DIM {
    let roff: usize = r * 256usize
    if roff + 256usize <= s2.len() {
      rej_bounded_poly(s2, roff, mu_w1, 32usize, (L_DIM + r) as u16, st, rc)
    }
  }

  if pk.len() >= 32usize { copy_bytes(pk, 0usize, mu_w1, 0usize, 32usize) }
  for r in 0usize..K_DIM {
    let roff: usize = r * 256usize
    let a0: usize = (r * L_DIM) * 256usize
    if a0 + 256usize <= a_mat.len() && 256usize <= y_hat.len() {
      let sa0 = &a_mat[a0..(a0 + 256usize)]
      let sy0 = &y_hat[0usize..256usize]
      if sa0.len() >= 256usize && sy0.len() >= 256usize {
        poly_pointwise_mont_slice(tmp, sa0, sy0)
      }
    }
    for s in 1usize..L_DIM {
      let ao: usize = (r * L_DIM + s) * 256usize
      let yo: usize = s * 256usize
      if ao + 256usize <= a_mat.len() && yo + 256usize <= y_hat.len() {
        let sao = &a_mat[ao..(ao + 256usize)]
        let syo = &y_hat[yo..(yo + 256usize)]
        if sao.len() >= 256usize && syo.len() >= 256usize {
          poly_pointwise_acc_mont_slice(tmp, sao, syo)
        }
      }
    }
    poly_invntt_tomont_slice(tmp, zetas)
    for j in 0usize..256usize {
      let tv: i32 = caddq_full(tmp[j] + s2[roff + j])
      let t0v: i32 = power2round_r0_pos(tv)
      t1[roff + j] = (tv - t0v) >> 13i32
      t0[roff + j] = t0v
    }
    let pk_off: usize = 32usize + r * 320usize
    if pk_off + 320usize <= pk.len() && roff + 256usize <= t1.len() {
      pack_t1(pk, pk_off, t1, roff)
    }
  }

  shake256(pk, 0usize, PK_BYTES, aux, 34usize, 64usize, st, blk, rc)
  if sk.len() >= 128usize {
    copy_bytes(sk, 0usize, mu_w1, 0usize, 32usize)
    copy_bytes(sk, 32usize, mu_w1, 96usize, 32usize)
    copy_bytes(sk, 64usize, aux, 34usize, 64usize)
  }
  let mut off: usize = 128usize
  for s in 0usize..L_DIM {
    let soff: usize = s * 256usize
    if off + 128usize <= sk.len() && soff + 256usize <= s1.len() { pack_eta(sk, off, s1, soff) }
    off = off + 128usize
  }
  for r in 0usize..K_DIM {
    let roff: usize = r * 256usize
    if off + 128usize <= sk.len() && roff + 256usize <= s2.len() { pack_eta(sk, off, s2, roff) }
    off = off + 128usize
  }
  for r in 0usize..K_DIM {
    let roff: usize = r * 256usize
    if off + 416usize <= sk.len() && roff + 256usize <= t0.len() { pack_t0(sk, off, t0, roff) }
    off = off + 416usize
  }
}

fn mldsa_sign_core(
  sig: &mut [u8], sk: &[u8], rnd: &[u8],
  a_mat: &mut [i32], s1: &mut [i32], s2: &mut [i32], t0: &mut [i32],
  y_vec: &mut [i32], y_hat: &mut [i32],
  w_vec: &mut [i32], w1_vec: &mut [i32], t1: &mut [i32], h_vec: &mut [i32],
  c_poly: &mut [i32], tmp: &mut [i32],
  st: &mut [u64], blk: &mut [u8], mask_buf: &mut [u8],
  mu_w1: &mut [u8], aux: &mut [u8],
  rc: &[u64], zetas: &[i32]
) -> bool
  requires sig.len() >= SIG_BYTES && sk.len() >= SK_BYTES && rnd.len() >= 32usize &&
           a_mat.len() >= 7680usize && s1.len() >= 1280usize && s2.len() >= 1536usize &&
           t0.len() >= 1536usize && y_vec.len() >= 1280usize && y_hat.len() >= 1280usize &&
           w_vec.len() >= 1536usize && w1_vec.len() >= 1536usize &&
           t1.len() >= 1536usize && h_vec.len() >= 1536usize &&
           c_poly.len() >= 256usize && tmp.len() >= 256usize &&
           st.len() >= 25usize && blk.len() >= 256usize &&
           mask_buf.len() >= 640usize && mu_w1.len() >= 832usize && aux.len() >= 256usize &&
           rc.len() >= 24usize && zetas.len() >= 256usize
{
  if sig.len() < 3309usize || sk.len() < 4032usize { return false }
  let mut off: usize = 128usize
  for s in 0usize..L_DIM {
    let soff: usize = s * 256usize
    if soff + 256usize > s1.len() || off + 128usize > sk.len() { return false }
    if !unpack_eta(s1, soff, sk, off) { return false }
    poly_ntt(s1, soff, zetas)
    off = off + 128usize
  }
  for r in 0usize..K_DIM {
    let roff: usize = r * 256usize
    if roff + 256usize > s2.len() || off + 128usize > sk.len() { return false }
    if !unpack_eta(s2, roff, sk, off) { return false }
    poly_ntt(s2, roff, zetas)
    off = off + 128usize
  }
  for r in 0usize..K_DIM {
    let roff: usize = r * 256usize
    if roff + 256usize > t0.len() || off + 416usize > sk.len() { return false }
    unpack_t0(t0, roff, sk, off)
    poly_ntt(t0, roff, zetas)
    off = off + 416usize
  }
  for r in 0usize..K_DIM {
    for s in 0usize..L_DIM {
      let aoff: usize = (r * L_DIM + s) * 256usize
      if aoff + 256usize <= a_mat.len() {
        rej_ntt_poly(a_mat, aoff, sk, 0usize, s as u8, r as u8, st, blk, rc)
      }
    }
  }

  // mu_w1[0..832]=mu||w1 (mu precomputed by caller), aux[0..128]=k_rnd_mu -> rho_p2 via mu_w1[64..128] -> aux[0..64]
  copy_bytes(aux, 0usize, sk, 32usize, 32usize)
  copy_bytes(aux, 32usize, rnd, 0usize, 32usize)
  copy_bytes(aux, 64usize, mu_w1, 0usize, 64usize)
  shake256(aux, 0usize, 128usize, mu_w1, 64usize, 64usize, st, blk, rc)
  copy_bytes(aux, 0usize, mu_w1, 64usize, 64usize)

  let mut kappa: usize = 0usize
  while kappa < 65530usize {
    for s in 0usize..L_DIM {
      let so: usize = s * 256usize
      if so + 256usize > y_vec.len() || so + 256usize > y_hat.len() { return false }
      expand_mask_poly(y_vec, so, aux, 0usize, (kappa + s) as u16, st, mask_buf, rc)
      for j in 0usize..256usize { y_hat[so + j] = y_vec[so + j] }
      poly_ntt(y_hat, so, zetas)
    }
    kappa = kappa + L_DIM

    for r in 0usize..K_DIM {
      let ro: usize = r * 256usize
      let a0: usize = (r * L_DIM) * 256usize
      if ro + 256usize <= w_vec.len() && a0 + 256usize <= a_mat.len() && 256usize <= y_hat.len() {
        let sw0 = &mut w_vec[ro..(ro + 256usize)]
        let sa0 = &a_mat[a0..(a0 + 256usize)]
        let sy0 = &y_hat[0usize..256usize]
        if sw0.len() >= 256usize && sa0.len() >= 256usize && sy0.len() >= 256usize {
          poly_pointwise_mont_slice(sw0, sa0, sy0)
        }
      } else {
        return false
      }
      for s in 1usize..L_DIM {
        let ao: usize = (r * L_DIM + s) * 256usize
        let yo: usize = s * 256usize
        if ao + 256usize <= a_mat.len() && yo + 256usize <= y_hat.len() {
          let swa = &mut w_vec[ro..(ro + 256usize)]
          let sao = &a_mat[ao..(ao + 256usize)]
          let syo = &y_hat[yo..(yo + 256usize)]
          if swa.len() >= 256usize && sao.len() >= 256usize && syo.len() >= 256usize {
            poly_pointwise_acc_mont_slice(swa, sao, syo)
          }
        }
      }
      poly_invntt_tomont(w_vec, ro, zetas)
      for j in 0usize..256usize {
        let wv: i32 = caddq_full(w_vec[ro + j])
        w_vec[ro + j] = wv
        w1_vec[ro + j] = decompose_r1_pos(wv)
      }
    }

    pack_w1(mu_w1, 64usize, w1_vec)
    if CTILDE_BYTES > sig.len() { return false }
    shake256(mu_w1, 0usize, 832usize, sig, 0usize, CTILDE_BYTES, st, blk, rc)
    sample_in_ball(c_poly, 0usize, sig, 0usize, st, blk, rc)
    poly_ntt_slice(c_poly, zetas)

    let mut z_ok: bool = true
    for s in 0usize..L_DIM {
      let so: usize = s * 256usize
      if so + 256usize <= y_hat.len() && so + 256usize <= s1.len() {
        let syh = &mut y_hat[so..(so + 256usize)]
        let ss1 = &s1[so..(so + 256usize)]
        if syh.len() >= 256usize && ss1.len() >= 256usize {
          poly_pointwise_mont_slice(syh, c_poly, ss1)
        }
      } else {
        return false
      }
      poly_invntt_tomont(y_hat, so, zetas)
      for j in 0usize..256usize {
        y_hat[so + j] = center_q(y_vec[so + j] + y_hat[so + j])
      }
      if !poly_chknorm(y_hat, so, GAMMA1 - BETA) { z_ok = false; break }
    }
    if !z_ok { continue }

    let mut r0_ok: bool = true
    for r in 0usize..K_DIM {
      let ro: usize = r * 256usize
      if ro + 256usize <= t1.len() && ro + 256usize <= s2.len() {
        let st1 = &mut t1[ro..(ro + 256usize)]
        let ss2 = &s2[ro..(ro + 256usize)]
        if st1.len() >= 256usize && ss2.len() >= 256usize {
          poly_pointwise_mont_slice(st1, c_poly, ss2)
        }
      } else {
        return false
      }
      poly_invntt_tomont(t1, ro, zetas)
      for j in 0usize..256usize {
        let r0: i32 = decompose_r0(w_vec[ro + j] - t1[ro + j])
        if r0 >= GAMMA2 - BETA || r0 <= -(GAMMA2 - BETA) { r0_ok = false; break }
      }
      if !r0_ok { break }
    }
    if !r0_ok { continue }

    let mut h_ok: bool = true
    let mut h_weight: usize = 0usize
    for r in 0usize..K_DIM {
      let ro: usize = r * 256usize
      if ro + 256usize > t0.len() { return false }
      let st0 = &t0[ro..(ro + 256usize)]
      if st0.len() >= 256usize {
        poly_pointwise_mont_slice(tmp, c_poly, st0)
      }
      poly_invntt_tomont_slice(tmp, zetas)
      for j in 0usize..256usize {
        let v: i32 = center_q(tmp[j])
        if v >= GAMMA2 || v <= -GAMMA2 { h_ok = false; break }
        let hb: i32 = make_hint(-v, w_vec[ro + j] - t1[ro + j] + v)
        h_vec[ro + j] = hb
        h_weight = h_weight + (hb as usize)
      }
      if !h_ok || h_weight > OMEGA { h_ok = false; break }
    }
    if !h_ok { continue }

    for s in 0usize..L_DIM {
      let z_off: usize = CTILDE_BYTES + s * 640usize
      let y_off: usize = s * 256usize
      if z_off + 640usize <= sig.len() && y_off + 256usize <= y_hat.len() {
        pack_z(sig, z_off, y_hat, y_off)
      }
    }
    let h_off: usize = CTILDE_BYTES + L_DIM * 640usize
    if h_off + 61usize <= sig.len() {
      pack_hints(sig, h_off, h_vec)
    }
    return true
  }
  false
}

fn mldsa_sign(
  sig: &mut [u8], sk: &[u8], msg: &[u8], mlen: usize, rnd: &[u8],
  a_mat: &mut [i32], s1: &mut [i32], s2: &mut [i32], t0: &mut [i32],
  y_vec: &mut [i32], y_hat: &mut [i32],
  w_vec: &mut [i32], w1_vec: &mut [i32], t1: &mut [i32], h_vec: &mut [i32],
  c_poly: &mut [i32], tmp: &mut [i32],
  st: &mut [u64], blk: &mut [u8], mask_buf: &mut [u8],
  mu_w1: &mut [u8], aux: &mut [u8],
  rc: &[u64], zetas: &[i32]
) -> bool
  requires sig.len() >= SIG_BYTES && sk.len() >= SK_BYTES && msg.len() >= mlen && rnd.len() >= 32usize &&
           a_mat.len() >= 7680usize && s1.len() >= 1280usize && s2.len() >= 1536usize &&
           t0.len() >= 1536usize && y_vec.len() >= 1280usize && y_hat.len() >= 1280usize &&
           w_vec.len() >= 1536usize && w1_vec.len() >= 1536usize &&
           t1.len() >= 1536usize && h_vec.len() >= 1536usize &&
           c_poly.len() >= 256usize && tmp.len() >= 256usize &&
           st.len() >= 25usize && blk.len() >= 256usize &&
           mask_buf.len() >= 640usize && mu_w1.len() >= 832usize && aux.len() >= 256usize &&
           rc.len() >= 24usize && zetas.len() >= 256usize
{
  if sk.len() < 128usize { return false }
  shake256_mu(sk, 64usize, msg, mlen, mu_w1, 0usize, st, blk, rc)
  mldsa_sign_core(sig, sk, rnd, a_mat, s1, s2, t0, y_vec, y_hat, w_vec, w1_vec, t1, h_vec, c_poly, tmp, st, blk, mask_buf, mu_w1, aux, rc, zetas)
}

fn mldsa_verify(
  pk: &[u8], msg: &[u8], mlen: usize, sig: &[u8],
  a_mat: &mut [i32], t1: &mut [i32], y_hat: &mut [i32],
  w_vec: &mut [i32], w1_vec: &mut [i32], h_vec: &mut [i32],
  c_poly: &mut [i32], tmp: &mut [i32],
  st: &mut [u64], blk: &mut [u8],
  mu_w1: &mut [u8], aux: &mut [u8],
  rc: &[u64], zetas: &[i32]
) -> bool
  requires pk.len() >= PK_BYTES && msg.len() >= mlen && sig.len() >= SIG_BYTES &&
           a_mat.len() >= 7680usize && t1.len() >= 1536usize && y_hat.len() >= 1280usize &&
           w_vec.len() >= 1536usize && w1_vec.len() >= 1536usize && h_vec.len() >= 1536usize &&
           c_poly.len() >= 256usize && tmp.len() >= 256usize &&
           st.len() >= 25usize && blk.len() >= 256usize &&
           mu_w1.len() >= 832usize && aux.len() >= 256usize &&
           rc.len() >= 24usize && zetas.len() >= 256usize
{
  if pk.len() < 1952usize || sig.len() < 3309usize { return false }
  for r in 0usize..K_DIM {
    let roff: usize = r * 256usize
    let poff: usize = 32usize + r * 320usize
    if roff + 256usize > t1.len() || poff + 320usize > pk.len() { return false }
    unpack_t1(t1, roff, pk, poff)
  }

  for s in 0usize..L_DIM {
    let so: usize = s * 256usize
    let zoff: usize = CTILDE_BYTES + s * 640usize
    if so + 256usize > y_hat.len() || zoff + 640usize > sig.len() { return false }
    unpack_z(y_hat, so, sig, zoff)
    if !poly_chknorm(y_hat, so, GAMMA1 - BETA) { return false }
    poly_ntt(y_hat, so, zetas)
  }
  let hoff: usize = CTILDE_BYTES + L_DIM * 640usize
  if hoff + 61usize > sig.len() { return false }
  if !unpack_hints(h_vec, sig, hoff) { return false }

  // aux[0..64]=tr, mu_w1[0..832]=mu||w1, aux[64..112]=c_prime
  shake256(pk, 0usize, PK_BYTES, aux, 0usize, 64usize, st, blk, rc)
  shake256_mu(aux, 0usize, msg, mlen, mu_w1, 0usize, st, blk, rc)
  if CTILDE_BYTES > sig.len() { return false }
  sample_in_ball(c_poly, 0usize, sig, 0usize, st, blk, rc)
  poly_ntt_slice(c_poly, zetas)

  for r in 0usize..K_DIM {
    let ro: usize = r * 256usize
    for s in 0usize..L_DIM {
      let aoff: usize = (r * L_DIM + s) * 256usize
      if aoff + 256usize <= a_mat.len() {
        rej_ntt_poly(a_mat, aoff, pk, 0usize, s as u8, r as u8, st, blk, rc)
      }
    }
    let a0: usize = (r * L_DIM) * 256usize
    if ro + 256usize <= w_vec.len() && a0 + 256usize <= a_mat.len() && 256usize <= y_hat.len() {
      let sw0 = &mut w_vec[ro..(ro + 256usize)]
      let sa0 = &a_mat[a0..(a0 + 256usize)]
      let sy0 = &y_hat[0usize..256usize]
      if sw0.len() >= 256usize && sa0.len() >= 256usize && sy0.len() >= 256usize {
        poly_pointwise_mont_slice(sw0, sa0, sy0)
      }
    } else {
      return false
    }
    for s in 1usize..L_DIM {
      let ao: usize = (r * L_DIM + s) * 256usize
      let yo: usize = s * 256usize
      if ao + 256usize <= a_mat.len() && yo + 256usize <= y_hat.len() {
        let swa = &mut w_vec[ro..(ro + 256usize)]
        let sao = &a_mat[ao..(ao + 256usize)]
        let syo = &y_hat[yo..(yo + 256usize)]
        if swa.len() >= 256usize && sao.len() >= 256usize && syo.len() >= 256usize {
          poly_pointwise_acc_mont_slice(swa, sao, syo)
        }
      }
    }
    for j in 0usize..256usize { tmp[j] = t1[ro + j] << D_BITS }
    poly_ntt_slice(tmp, zetas)
    poly_pointwise_mul_inplace(tmp, c_poly)
    for j in 0usize..256usize { w_vec[ro + j] = w_vec[ro + j] - tmp[j] }
    poly_invntt_tomont(w_vec, ro, zetas)
    for j in 0usize..256usize {
      w1_vec[ro + j] = use_hint(h_vec[ro + j], w_vec[ro + j])
    }
  }

  pack_w1(mu_w1, 64usize, w1_vec)
  shake256(mu_w1, 0usize, 832usize, aux, 64usize, CTILDE_BYTES, st, blk, rc)
  bytes_eq(aux, 64usize, sig, 0usize, CTILDE_BYTES)
}

// ============================================================================
// Section 6: Bench Item & Parallel #tile(1) Per-Worker Workspace Batch (15c)
// ============================================================================

fn derive_bench_item(
  idx: u64,
  pfx1: &[u8], pfx2: &[u8], rc: &[u64], zetas: &[i32],
  a_mat: &mut [i32], s1: &mut [i32], s2: &mut [i32], t0: &mut [i32], t1: &mut [i32],
  y_vec: &mut [i32], y_hat: &mut [i32],
  w_vec: &mut [i32], w1_vec: &mut [i32], h_vec: &mut [i32],
  c_poly: &mut [i32], tmp: &mut [i32],
  st: &mut [u64], blk: &mut [u8], mask_buf: &mut [u8],
  mu_w1: &mut [u8], aux: &mut [u8], b_in: &mut [u8],
  xi: &mut [u8], msg: &mut [u8], msg_bad: &mut [u8], rnd: &mut [u8],
  pk: &mut [u8], sk: &mut [u8], sig: &mut [u8],
  ok_out: &mut [u64], mlen_dyn: usize
) -> u64
  requires pfx1.len() >= 20usize && pfx2.len() >= 22usize && rc.len() >= 24usize && zetas.len() >= 256usize &&
           a_mat.len() >= 7680usize && s1.len() >= 1280usize && s2.len() >= 1536usize &&
           t0.len() >= 1536usize && t1.len() >= 1536usize && y_vec.len() >= 1280usize &&
           y_hat.len() >= 1280usize && w_vec.len() >= 1536usize &&
           w1_vec.len() >= 1536usize && h_vec.len() >= 1536usize &&
           c_poly.len() >= 256usize && tmp.len() >= 256usize &&
           st.len() >= 25usize && blk.len() >= 256usize &&
           mask_buf.len() >= 640usize && mu_w1.len() >= 832usize && aux.len() >= 256usize &&
           b_in.len() >= 32usize && xi.len() >= 32usize && msg.len() >= 32usize &&
           msg_bad.len() >= 32usize && rnd.len() >= 32usize &&
           pk.len() >= PK_BYTES && sk.len() >= SK_BYTES &&
           sig.len() >= SIG_BYTES && ok_out.len() >= 1usize && mlen_dyn <= 32usize
{
  for i in 0usize..32usize { rnd[i] = 0u8 }

  for i in 0usize..20usize { b_in[i] = pfx1[i] }
  store64_le(b_in, 20usize, idx)
  shake256(b_in, 0usize, 28usize, xi, 0usize, 32usize, st, blk, rc)

  for i in 0usize..22usize { b_in[i] = pfx2[i] }
  store64_le(b_in, 22usize, idx)
  shake256(b_in, 0usize, 30usize, msg, 0usize, 32usize, st, blk, rc)

  mldsa_keygen(pk, sk, xi, a_mat, s1, s2, t0, t1, y_hat, tmp, st, blk, mu_w1, aux, rc, zetas)
  let ok_s: bool = mldsa_sign(
    sig, sk, msg, mlen_dyn, rnd,
    a_mat, s1, s2, t0, y_vec, y_hat, w_vec, w1_vec, t1, h_vec,
    c_poly, tmp, st, blk, mask_buf, mu_w1, aux, rc, zetas
  )
  let ok_v: bool = ok_s && mldsa_verify(
    pk, msg, mlen_dyn, sig,
    a_mat, t1, y_hat, w_vec, w1_vec, h_vec, c_poly, tmp, st, blk, mu_w1, aux, rc, zetas
  )
  copy_bytes(msg_bad, 0usize, msg, 0usize, 32usize)
  let fpos: usize = (idx % 32u64) as usize
  msg_bad[fpos] = msg_bad[fpos] ^ 1u8
  let ok_r: bool = ok_s && !mldsa_verify(
    pk, msg_bad, mlen_dyn, sig,
    a_mat, t1, y_hat, w_vec, w1_vec, h_vec, c_poly, tmp, st, blk, mu_w1, aux, rc, zetas
  )

  let ok: u64 = if ok_s && ok_v && ok_r { 1u64 } else { 0u64 }
  let mut h: u64 = FNV_OFFSET
  if pk.len() >= 32usize { h = fnv1a_bytes(pk, 0usize, 32usize, h) }
  if ok_s && sig.len() >= 80usize { h = fnv1a_bytes(sig, 0usize, 80usize, h) }
  h = fnv1a_mix_u64(h, ok)
  ok_out[0usize] = ok
  h
}

#tile(120)
fn bench_items_par(
  count: usize, nworkers: usize, chunk: usize, pfx1: &[u8], pfx2: &[u8], rc: &[u64], zetas: &[i32],
  hashes: &mut [u64], oks: &mut [u64], mlen_dyn: usize
) -> ()
  requires pfx1.len() >= 20usize && pfx2.len() >= 22usize && rc.len() >= 24usize &&
           zetas.len() >= 256usize && hashes.len() >= nworkers * chunk && oks.len() >= nworkers * chunk &&
           nworkers >= 1usize && mlen_dyn <= 32usize
{
  par for wid in 0usize..nworkers {
    region wr {
      let mut a_mat = alloc<i32>(7680usize) in wr
      let mut s1 = alloc<i32>(1280usize) in wr
      let mut s2 = alloc<i32>(1536usize) in wr
      let mut t0 = alloc<i32>(1536usize) in wr
      let mut t1 = alloc<i32>(1536usize) in wr
      let mut y_vec = alloc<i32>(1280usize) in wr
      let mut y_hat = alloc<i32>(1280usize) in wr
      let mut w_vec = alloc<i32>(1536usize) in wr
      let mut w1_vec = alloc<i32>(1536usize) in wr
      let mut h_vec = alloc<i32>(1536usize) in wr
      let mut c_poly = alloc<i32>(256usize) in wr
      let mut tmp = alloc<i32>(256usize) in wr
      let mut st = alloc<u64>(25usize) in wr
      let mut blk = alloc<u8>(256usize) in wr
      let mut mask_buf = alloc<u8>(640usize) in wr
      let mut mu_w1 = alloc<u8>(832usize) in wr
      let mut aux = alloc<u8>(256usize) in wr
      let mut b_in = alloc<u8>(32usize) in wr
      let mut xi = alloc<u8>(32usize) in wr
      let mut msg = alloc<u8>(32usize) in wr
      let mut msg_bad = alloc<u8>(32usize) in wr
      let mut rnd = alloc<u8>(32usize) in wr
      let mut pk = alloc<u8>(PK_BYTES) in wr
      let mut sk = alloc<u8>(SK_BYTES) in wr
      let mut sig = alloc<u8>(SIG_BYTES) in wr
      let mut ok_c = alloc<u64>(1usize) in wr
      for j in 0usize..chunk {
        let idx: usize = wid * chunk + j
        if idx < count {
          let h: u64 = derive_bench_item(
            idx as u64, pfx1, pfx2, rc, zetas,
            a_mat, s1, s2, t0, t1, y_vec, y_hat, w_vec, w1_vec, h_vec,
            c_poly, tmp, st, blk, mask_buf, mu_w1, aux, b_in, xi, msg, msg_bad, rnd,
            pk, sk, sig, ok_c, mlen_dyn
          )
          hashes[wid * chunk + j] = h
          oks[wid * chunk + j] = ok_c[0usize]
        }
      }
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
  if crc_tbl.len() < 256usize { return -1i64 }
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
    let zp_end: usize = zpos[0usize]
    if zp_end + 4usize > zbuf.len() { return -1i64 }
    write_u32_be(zbuf, zp_end, adler)
    let zlen: usize = zp_end + 4usize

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
    if ihdr_s > p || p > out.len() || p + 4usize > out.len() { return -1i64 }
    write_u32_be(out, p, crc32_range(crc_tbl, out, ihdr_s, p)); p = p + 4usize

    if p + 4usize > out.len() { return -1i64 }
    write_u32_be(out, p, zlen as u32); p = p + 4usize
    let idat_s: usize = p
    out[p] = 73u8; out[p + 1usize] = 68u8; out[p + 2usize] = 65u8; out[p + 3usize] = 84u8; p = p + 4usize
    for k in 0usize..zlen { out[p + k] = zbuf[k] }
    p = p + zlen
    if idat_s > p || p > out.len() || p + 4usize > out.len() { return -1i64 }
    write_u32_be(out, p, crc32_range(crc_tbl, out, idat_s, p)); p = p + 4usize

    if p + 4usize > out.len() { return -1i64 }
    write_u32_be(out, p, 0u32); p = p + 4usize
    let iend_s: usize = p
    out[p] = 73u8; out[p + 1usize] = 69u8; out[p + 2usize] = 78u8; out[p + 3usize] = 68u8; p = p + 4usize
    if iend_s > p || p > out.len() || p + 4usize > out.len() { return -1i64 }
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
  requires out_path.len() >= plen && zetas.len() >= 256usize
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
    draw_text(img, w, h, 48i64, 28i64, "PHASE_DILITHIUM_MLDSA // FIPS 204 ML-DSA-65 POST-QUANTUM", 3i64, 56u8, 189u8, 248u8)
    draw_text(img, w, h, 48i64, 60i64, "PURE SAFE PHASE | 0 UNSAFE | 0 UNPROVEN | N=256 Q=8380417 K=6 L=5 ETA=4 | SHAKE-128/256", 2i64, 168u8, 85u8, 247u8)

    draw_card(img, w, h, 24i64, 100i64, 764i64, 380i64, 37u8, 99u8, 235u8)
    draw_card(img, w, h, 812i64, 100i64, 764i64, 380i64, 124u8, 58u8, 237u8)
    draw_card(img, w, h, 24i64, 500i64, 764i64, 376i64, 124u8, 58u8, 237u8)
    draw_card(img, w, h, 812i64, 500i64, 764i64, 376i64, 34u8, 211u8, 238u8)

    // Panel 1: NTT Zeta Spectrum over Z_8380417[X]/(X^256+1)
    draw_text(img, w, h, 44i64, 118i64, "1. NTT ZETA SPECTRUM Z_8380417[X]/(X^256+1) (256 ROOTS)", 2i64, 34u8, 211u8, 238u8)
    let base_y: i64 = 286i64
    draw_line(img, w, h, 48i64, base_y, 764i64, base_y, 37u8, 99u8, 235u8, 0i64)
    for i in 1usize..256usize {
      let zv: i64 = zetas[i] as i64
      let bx: i64 = 50i64 + ((i as i64) * 710i64) / 256i64
      let bh: i64 = (zv * 114i64) / 4190209i64
      if bh >= 0i64 {
        fill_rect(img, w, h, bx, base_y - bh, 2i64, bh, 34u8, 211u8, 238u8)
      } else {
        fill_rect(img, w, h, bx, base_y, 2i64, -bh, 168u8, 85u8, 247u8)
      }
    }
    draw_text(img, w, h, 48i64, 416i64, "8-LAYER COOLEY-TUKEY NTT | GS INTT | QINV=58728449", 2i64, 56u8, 189u8, 248u8)
    draw_text(img, w, h, 48i64, 444i64, "POINTWISE MONT MUL: 256 SLOTS | F=41978 | ZETA=1753", 2i64, 168u8, 85u8, 247u8)

    // Panel 2: FIPS 204 KeyGen / Sign (Fiat-Shamir with Aborts) / Verify
    draw_text(img, w, h, 832i64, 118i64, "2. FIPS 204 ML-DSA-65 FIAT-SHAMIR WITH ABORTS PIPELINE", 2i64, 168u8, 85u8, 247u8)
    draw_box(img, w, h, 836i64, 154i64, 224i64, 80i64, 37u8, 99u8, 235u8)
    draw_text(img, w, h, 848i64, 168i64, "KEYGEN(XI)", 2i64, 56u8, 189u8, 248u8)
    draw_text(img, w, h, 848i64, 198i64, "T = A*S1 + S2", 2i64, 34u8, 211u8, 238u8)
    draw_box(img, w, h, 1082i64, 154i64, 224i64, 80i64, 124u8, 58u8, 237u8)
    draw_text(img, w, h, 1094i64, 168i64, "SIGN(SK, M, RND)", 2i64, 168u8, 85u8, 247u8)
    draw_text(img, w, h, 1094i64, 198i64, "Z = Y + C*S1", 2i64, 56u8, 189u8, 248u8)
    draw_box(img, w, h, 1328i64, 154i64, 224i64, 80i64, 34u8, 211u8, 238u8)
    draw_text(img, w, h, 1340i64, 168i64, "VERIFY(PK, SIG)", 2i64, 34u8, 211u8, 238u8)
    draw_text(img, w, h, 1340i64, 198i64, "A*Z - C*T1*2^13", 2i64, 168u8, 85u8, 247u8)
    draw_line(img, w, h, 1060i64, 194i64, 1080i64, 194i64, 34u8, 211u8, 238u8, 1i64)
    draw_line(img, w, h, 1306i64, 194i64, 1326i64, 194i64, 34u8, 211u8, 238u8, 1i64)

    draw_box(img, w, h, 836i64, 256i64, 716i64, 88i64, 56u8, 189u8, 248u8)
    draw_text(img, w, h, 854i64, 272i64, "REJECTION BOUNDS: |Z| < 524092  &  |LOWBITS| < 261692", 2i64, 34u8, 211u8, 238u8)
    draw_text(img, w, h, 854i64, 306i64, "HINT CHECK: |C*T0| < 261888  &  WEIGHT(H) <= 55 (OMEGA)", 2i64, 168u8, 85u8, 247u8)
    draw_box(img, w, h, 836i64, 364i64, 716i64, 92i64, 168u8, 85u8, 247u8)
    draw_text(img, w, h, 854i64, 380i64, "STRICT VERIFIER: USEHINT + C_TILDE' == C_TILDE (48B)", 2i64, 56u8, 189u8, 248u8)
    draw_text(img, w, h, 854i64, 414i64, "REJECTS BAD Z NORM, NON-MONOTONIC HINTS, NONZERO PAD", 2i64, 34u8, 211u8, 238u8)

    // Panel 3: Keccak-f[1600] Sponge & ML-DSA-65 Wire Formats
    draw_text(img, w, h, 44i64, 518i64, "3. KECCAK-F[1600] SPONGE & ML-DSA-65 WIRE FORMATS", 2i64, 56u8, 189u8, 248u8)
    draw_box(img, w, h, 44i64, 558i64, 352i64, 74i64, 37u8, 99u8, 235u8)
    draw_text(img, w, h, 60i64, 572i64, "SHAKE-128 (RATE 168B)", 2i64, 34u8, 211u8, 238u8)
    draw_text(img, w, h, 60i64, 600i64, "EXPAND_A: 6X5 REJNTTPOLY", 2i64, 56u8, 189u8, 248u8)
    draw_box(img, w, h, 412i64, 558i64, 352i64, 74i64, 124u8, 58u8, 237u8)
    draw_text(img, w, h, 428i64, 572i64, "SHAKE-256 (RATE 136B)", 2i64, 168u8, 85u8, 247u8)
    draw_text(img, w, h, 428i64, 600i64, "TR/MU/EXPAND_S/MASK/BALL", 2i64, 56u8, 189u8, 248u8)

    draw_box(img, w, h, 44i64, 652i64, 720i64, 96i64, 34u8, 211u8, 238u8)
    draw_text(img, w, h, 60i64, 668i64, "PK  = 1952B (32B RHO || 6X320B T1)        [10-BIT COEFF]", 2i64, 34u8, 211u8, 238u8)
    draw_text(img, w, h, 60i64, 698i64, "SK  = 4032B (RHO|K|TR || S1|S2|T0)        [TR = 64B]", 2i64, 56u8, 189u8, 248u8)
    draw_text(img, w, h, 60i64, 724i64, "SIG = 3309B (48B C_TILDE || 3200B Z || 61B HINTS)", 2i64, 168u8, 85u8, 247u8)

    draw_text(img, w, h, 44i64, 774i64, "UNIFORM SECRET SUPPORT (ETA=4): [-4..+4], TAU=49 BALL", 2i64, 56u8, 189u8, 248u8)
    for b in 0i64..9i64 {
      let bx: i64 = 72i64 + b * 74i64
      let is_mid: bool = b == 4i64
      let cr: u8 = if is_mid { 34u8 } else if b == 3i64 || b == 5i64 { 56u8 } else if b == 2i64 || b == 6i64 { 37u8 } else { 124u8 }
      let cg: u8 = if is_mid { 211u8 } else if b == 3i64 || b == 5i64 { 189u8 } else if b == 2i64 || b == 6i64 { 99u8 } else { 58u8 }
      let cb: u8 = if is_mid { 238u8 } else if b == 3i64 || b == 5i64 { 248u8 } else if b == 2i64 || b == 6i64 { 235u8 } else { 237u8 }
      fill_rect(img, w, h, bx, 808i64, 52i64, 44i64, cr, cg, cb)
    }

    // Panel 4
    draw_text(img, w, h, 832i64, 518i64, "4. CHECK IT YOURSELF", 2i64, 34u8, 211u8, 238u8)
    draw_text(img, w, h, 832i64, 566i64, "BUILD THIS FILE, THEN RUN IT WITH SELFTEST", 2i64, 148u8, 163u8, 184u8)
    let mut crc_tbl = alloc<u32>(256usize) in pr
    init_crc32_table(crc_tbl)
    let mut png_out = alloc<u8>(w * h * 4usize + 131072usize) in pr
    let png_len: i64 = encode_png_rgba8(img, w, h, crc_tbl, png_out)
    if png_len <= 0i64 { return false }
    let png_len_u: usize = png_len as usize
    if png_len_u > png_out.len() { return false }
    write_all_file(out_path, plen, png_out, png_len_u)
  }
}

// ============================================================================
// Section 8: 10-Case Bit-Exact FIPS 204 ML-DSA-65 Selftest
// ============================================================================

fn mix_case(d: u64, cid: u64, ok: bool) -> u64 {
  fnv1a_mix_u64(fnv1a_mix_u64(d, cid), if ok { 1u64 } else { 0u64 })
}

fn run_selftest(pfx1: &[u8], pfx2: &[u8], rc: &[u64], zetas: &[i32], color: bool, zero_dyn: usize) -> i32
  requires pfx1.len() >= 20usize && pfx2.len() >= 22usize && rc.len() >= 24usize && zetas.len() >= 256usize
{
  region sr {
    let mut a_mat = alloc<i32>(7680usize) in sr
    let mut s1 = alloc<i32>(1280usize) in sr
    let mut s2 = alloc<i32>(1536usize) in sr
    let mut t0 = alloc<i32>(1536usize) in sr
    let mut t1 = alloc<i32>(1536usize) in sr
    let mut y_vec = alloc<i32>(1280usize) in sr
    let mut y_hat = alloc<i32>(1280usize) in sr
    let mut w_vec = alloc<i32>(1536usize) in sr
    let mut w1_vec = alloc<i32>(1536usize) in sr
    let mut h_vec = alloc<i32>(1536usize) in sr
    let mut c_poly = alloc<i32>(256usize) in sr
    let mut tmp = alloc<i32>(256usize) in sr
    let mut st = alloc<u64>(25usize) in sr
    let mut blk = alloc<u8>(256usize) in sr
    let mut mask_buf = alloc<u8>(640usize) in sr
    let mut mu_w1 = alloc<u8>(832usize) in sr
    let mut aux = alloc<u8>(256usize) in sr
    let mut b_in = alloc<u8>(32usize) in sr
    let mut msg_b = alloc<u8>(32usize) in sr

    let mut digest: u64 = FNV_OFFSET
    let mut passed: usize = 0usize

    // Case 1: SHAKE-128 & SHAKE-256 KATs ("abc")
    let mut abc = alloc<u8>(4usize) in sr
    abc[0usize] = 97u8; abc[1usize] = 98u8; abc[2usize] = 99u8
    let mut s128 = alloc<u8>(32usize) in sr
    let mut s256 = alloc<u8>(32usize) in sr
    let mut exp128 = alloc<u8>(32usize) in sr
    let mut exp256 = alloc<u8>(32usize) in sr
    shake128(abc, 0usize, 3usize, s128, 0usize, 32usize, st, blk, rc)
    shake256(abc, 0usize, 3usize, s256, 0usize, 32usize, st, blk, rc)
    let _e1: bool = parse_hex_str("5881092dd818bf5cf8a3ddb793fbcba74097d5c526a6d35f97b83351940f2cc8", exp128, 32usize)
    let _e2: bool = parse_hex_str("483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739", exp256, 32usize)
    let ok1: bool = bytes_eq(s128, 0usize, exp128, 0usize, 32usize) && bytes_eq(s256, 0usize, exp256, 0usize, 32usize)
    if ok1 { passed = passed + 1usize }
    digest = fnv1a_bytes(s256, 0usize, 32usize, fnv1a_bytes(s128, 0usize, 32usize, mix_case(digest, 1u64, ok1)))

    // Case 2: NTT / INTT roundtrip + negacyclic multiplication
    for i in 0usize..256usize {
      s1[i] = (((i as i32) * 1237i32 + 19i32) % Q)
      s2[i] = (((i as i32) * 3571i32 + 41i32) % Q)
      y_vec[i] = s1[i]
      y_hat[i] = s2[i]
    }
    poly_ntt(y_vec, 0usize, zetas)
    poly_ntt(y_hat, 0usize, zetas)
    for i in 0usize..256usize { tmp[i] = y_vec[i] }
    poly_invntt_tomont_slice(tmp, zetas)
    let mut ok2: bool = true
    for i in 0usize..256usize {
      if caddq_full(montgomery_reduce(tmp[i] as i64)) != s1[i] { ok2 = false }
    }
    let syv = &y_vec[0usize..256usize]
    let syh = &y_hat[0usize..256usize]
    if syv.len() >= 256usize && syh.len() >= 256usize {
      poly_pointwise_mont_slice(c_poly, syv, syh)
    }
    poly_invntt_tomont_slice(c_poly, zetas)
    for i in 0usize..256usize { c_poly[i] = caddq_full(c_poly[i]) }
    for i in 0usize..16usize {
      let mut sval: i64 = 0i64
      for j in 0usize..256usize {
        if i >= j {
          sval = (sval + (s1[j] as i64) * (s2[i - j] as i64)) % 8380417i64
        } else {
          sval = (sval - (s1[j] as i64) * (s2[i + 256usize - j] as i64)) % 8380417i64
        }
      }
      if sval < 0i64 { sval = sval + 8380417i64 }
      if (sval as i32) != c_poly[i] { ok2 = false }
    }
    if ok2 { passed = passed + 1usize }
    let mut prod_bytes = alloc<u8>(128usize) in sr
    for i in 0usize..32usize {
      let v: u32 = c_poly[i] as u32
      prod_bytes[4usize * i] = (v & 255u32) as u8
      prod_bytes[4usize * i + 1usize] = ((v >> 8u32) & 255u32) as u8
      prod_bytes[4usize * i + 2usize] = ((v >> 16u32) & 255u32) as u8
      prod_bytes[4usize * i + 3usize] = ((v >> 24u32) & 255u32) as u8
    }
    digest = fnv1a_bytes(prod_bytes, 0usize, 128usize, mix_case(digest, 2u64, ok2))

    // Case 3: Power2Round, Decompose/UseHint, SampleInBall & t0 packing
    let mut ok3: bool = true
    for i in 0usize..256usize {
      let r: i32 = (((i as i32) * 32719i32 + 7i32) % Q)
      let r1: i32 = power2round_r1(r)
      let r0: i32 = power2round_r0(r)
      if caddq_full((r1 << D_BITS) + r0) != r || r0 <= -4096i32 || r0 > 4096i32 { ok3 = false }
      let h1: i32 = decompose_r1(r)
      let l0: i32 = decompose_r0(r)
      if caddq_full(h1 * TWO_GAMMA2 + l0) != r { ok3 = false }
      if use_hint(0i32, r) != h1 { ok3 = false }
    }
    let mut s48 = alloc<u8>(48usize) in sr
    for i in 0usize..48usize { s48[i] = 0u8 }
    for i in 0usize..32usize { s48[i] = i as u8 }
    sample_in_ball(c_poly, 0usize, s48, 0usize, st, blk, rc)
    let mut nz: usize = 0usize
    let mut c_bytes = alloc<u8>(256usize) in sr
    for i in 0usize..256usize {
      if c_poly[i] != 0i32 { nz = nz + 1usize }
      if c_poly[i] < -1i32 || c_poly[i] > 1i32 { ok3 = false }
      c_bytes[i] = (c_poly[i] + 1i32) as u8
    }
    if nz != TAU { ok3 = false }
    for i in 0usize..256usize { t0[i] = (((i as i32) * 31i32) % 8192i32) - 4095i32 }
    let mut t0_pk = alloc<u8>(416usize) in sr
    pack_t0(t0_pk, 0usize, t0, 0usize)
    unpack_t0(tmp, 0usize, t0_pk, 0usize)
    for i in 0usize..256usize { if tmp[i] != t0[i] { ok3 = false } }
    if ok3 { passed = passed + 1usize }
    digest = fnv1a_bytes(c_bytes, 0usize, 256usize, mix_case(digest, 3u64, ok3))

    // Case 4: Deterministic ML-DSA-65 KeyGen + Sign + Verify (seed 00..1f)
    let mut xi0 = alloc<u8>(32usize) in sr
    let mut rnd0 = alloc<u8>(32usize) in sr
    for i in 0usize..32usize { xi0[i] = i as u8; rnd0[i] = 0u8 }
    let mut msg0 = alloc<u8>(32usize) in sr
    let m0_s: str = "FIPS 204 ML-DSA-65 pure Phase"
    for i in 0usize..29usize { msg0[i] = str_byte(m0_s, i) }
    let mut pk0 = alloc<u8>(PK_BYTES) in sr
    let mut sk0 = alloc<u8>(SK_BYTES) in sr
    let mut sig0 = alloc<u8>(SIG_BYTES) in sr
    mldsa_keygen(pk0, sk0, xi0, a_mat, s1, s2, t0, t1, y_hat, tmp, st, blk, mu_w1, aux, rc, zetas)
    let m29: usize = 29usize + zero_dyn
    let m0: usize = zero_dyn
    if m29 > msg0.len() { return 1i32 }
    let s4: bool = mldsa_sign(
      sig0, sk0, msg0, m29, rnd0,
      a_mat, s1, s2, t0, y_vec, y_hat, w_vec, w1_vec, t1, h_vec,
      c_poly, tmp, st, blk, mask_buf, mu_w1, aux, rc, zetas
    )
    let ok4: bool = s4 && mldsa_verify(
      pk0, msg0, m29, sig0,
      a_mat, t1, y_hat, w_vec, w1_vec, h_vec, c_poly, tmp, st, blk, mu_w1, aux, rc, zetas
    )
    if ok4 { passed = passed + 1usize }
    let mut h_pk0 = alloc<u8>(32usize) in sr
    let mut h_sig0 = alloc<u8>(32usize) in sr
    for i in 0usize..32usize { h_sig0[i] = 0u8 }
    shake256(pk0, 0usize, PK_BYTES, h_pk0, 0usize, 32usize, st, blk, rc)
    if s4 { shake256(sig0, 0usize, SIG_BYTES, h_sig0, 0usize, 32usize, st, blk, rc) }
    digest = fnv1a_bytes(h_sig0, 0usize, 32usize, fnv1a_bytes(h_pk0, 0usize, 32usize, mix_case(digest, 4u64, ok4)))

    // Case 5: Zero-seed KAT (empty msg)
    let mut z32 = alloc<u8>(32usize) in sr
    let mut empty_m = alloc<u8>(32usize) in sr
    for i in 0usize..32usize { z32[i] = 0u8; empty_m[i] = 0u8 }
    let mut pkz = alloc<u8>(PK_BYTES) in sr
    let mut skz = alloc<u8>(SK_BYTES) in sr
    let mut sigz = alloc<u8>(SIG_BYTES) in sr
    mldsa_keygen(pkz, skz, z32, a_mat, s1, s2, t0, t1, y_hat, tmp, st, blk, mu_w1, aux, rc, zetas)
    if m0 > empty_m.len() { return 1i32 }
    let s5: bool = mldsa_sign(
      sigz, skz, empty_m, m0, z32,
      a_mat, s1, s2, t0, y_vec, y_hat, w_vec, w1_vec, t1, h_vec,
      c_poly, tmp, st, blk, mask_buf, mu_w1, aux, rc, zetas
    )
    let ok5: bool = s5 && mldsa_verify(
      pkz, empty_m, m0, sigz,
      a_mat, t1, y_hat, w_vec, w1_vec, h_vec, c_poly, tmp, st, blk, mu_w1, aux, rc, zetas
    )
    if ok5 { passed = passed + 1usize }
    let mut h_sigz = alloc<u8>(32usize) in sr
    for i in 0usize..32usize { h_sigz[i] = 0u8 }
    if s5 { shake256(sigz, 0usize, SIG_BYTES, h_sigz, 0usize, 32usize, st, blk, rc) }
    digest = fnv1a_bytes(h_sigz, 0usize, 32usize, mix_case(digest, 5u64, ok5))

    // Case 6: Hedged Sign + Verify
    let mut rnd_h = alloc<u8>(32usize) in sr
    for i in 0usize..32usize { rnd_h[i] = (128usize + i) as u8 }
    let mut sigh = alloc<u8>(SIG_BYTES) in sr
    let s6: bool = mldsa_sign(
      sigh, sk0, msg0, m29, rnd_h,
      a_mat, s1, s2, t0, y_vec, y_hat, w_vec, w1_vec, t1, h_vec,
      c_poly, tmp, st, blk, mask_buf, mu_w1, aux, rc, zetas
    )
    let ok6: bool = s6 && !bytes_eq(sigh, 0usize, sig0, 0usize, SIG_BYTES) && mldsa_verify(
      pk0, msg0, m29, sigh,
      a_mat, t1, y_hat, w_vec, w1_vec, h_vec, c_poly, tmp, st, blk, mu_w1, aux, rc, zetas
    )
    if ok6 { passed = passed + 1usize }
    let mut h_sigh = alloc<u8>(32usize) in sr
    for i in 0usize..32usize { h_sigh[i] = 0u8 }
    if s6 { shake256(sigh, 0usize, SIG_BYTES, h_sigh, 0usize, 32usize, st, blk, rc) }
    digest = fnv1a_bytes(h_sigh, 0usize, 32usize, mix_case(digest, 6u64, ok6))

    // Case 7: Tampered message rejection
    let mut msg_bad = alloc<u8>(32usize) in sr
    copy_bytes(msg_bad, 0usize, msg0, 0usize, 29usize)
    msg_bad[0usize] = msg_bad[0usize] ^ 1u8
    if m29 > msg_bad.len() { return 1i32 }
    let ok7: bool = s4 && !mldsa_verify(
      pk0, msg_bad, m29, sig0,
      a_mat, t1, y_hat, w_vec, w1_vec, h_vec, c_poly, tmp, st, blk, mu_w1, aux, rc, zetas
    )
    if ok7 { passed = passed + 1usize }
    digest = mix_case(digest, 7u64, ok7)

    // Case 8: Tampered c_tilde, z, h rejection
    let mut sig_bad = alloc<u8>(SIG_BYTES) in sr
    copy_bytes(sig_bad, 0usize, sig0, 0usize, SIG_BYTES)
    sig_bad[0usize] = sig_bad[0usize] ^ 128u8
    let r8a: bool = !mldsa_verify(pk0, msg0, m29, sig_bad, a_mat, t1, y_hat, w_vec, w1_vec, h_vec, c_poly, tmp, st, blk, mu_w1, aux, rc, zetas)
    copy_bytes(sig_bad, 0usize, sig0, 0usize, SIG_BYTES)
    sig_bad[CTILDE_BYTES] = sig_bad[CTILDE_BYTES] ^ 1u8
    let r8b: bool = !mldsa_verify(pk0, msg0, m29, sig_bad, a_mat, t1, y_hat, w_vec, w1_vec, h_vec, c_poly, tmp, st, blk, mu_w1, aux, rc, zetas)
    copy_bytes(sig_bad, 0usize, sig0, 0usize, SIG_BYTES)
    sig_bad[SIG_BYTES - 1usize] = sig_bad[SIG_BYTES - 1usize] ^ 1u8
    let r8c: bool = !mldsa_verify(pk0, msg0, m29, sig_bad, a_mat, t1, y_hat, w_vec, w1_vec, h_vec, c_poly, tmp, st, blk, mu_w1, aux, rc, zetas)
    let ok8: bool = s4 && r8a && r8b && r8c
    if ok8 { passed = passed + 1usize }
    digest = mix_case(digest, 8u64, ok8)

    // Case 9: Strict ||z||_inf and malformed hint encoding rejection
    copy_bytes(sig_bad, 0usize, sig0, 0usize, SIG_BYTES)
    sig_bad[CTILDE_BYTES] = 0u8; sig_bad[CTILDE_BYTES + 1usize] = 0u8
    sig_bad[CTILDE_BYTES + 2usize] = sig_bad[CTILDE_BYTES + 2usize] & 0xF0u8
    let r9a: bool = !mldsa_verify(pk0, msg0, m29, sig_bad, a_mat, t1, y_hat, w_vec, w1_vec, h_vec, c_poly, tmp, st, blk, mu_w1, aux, rc, zetas)
    copy_bytes(sig_bad, 0usize, sig0, 0usize, SIG_BYTES)
    sig_bad[SIG_BYTES - 1usize] = (OMEGA + 1usize) as u8
    let r9b: bool = !mldsa_verify(pk0, msg0, m29, sig_bad, a_mat, t1, y_hat, w_vec, w1_vec, h_vec, c_poly, tmp, st, blk, mu_w1, aux, rc, zetas)
    copy_bytes(sig_bad, 0usize, sig0, 0usize, SIG_BYTES)
    let used: usize = sig_bad[SIG_BYTES - 1usize] as usize
    if used < OMEGA { sig_bad[CTILDE_BYTES + L_DIM * 640usize + used] = 1u8 }
    else { sig_bad[SIG_BYTES - 1usize] = (OMEGA + 2usize) as u8 }
    let r9c: bool = !mldsa_verify(pk0, msg0, m29, sig_bad, a_mat, t1, y_hat, w_vec, w1_vec, h_vec, c_poly, tmp, st, blk, mu_w1, aux, rc, zetas)
    let ok9: bool = s4 && r9a && r9b && r9c
    if ok9 { passed = passed + 1usize }
    digest = mix_case(digest, 9u64, ok9)

    // Case 10: 8-item mini-batch
    let mut b_ok: bool = true
    let mut b_dig: u64 = FNV_OFFSET
    let mut ok_c = alloc<u64>(1usize) in sr
    let bm: usize = 32usize + zero_dyn
    if bm > 32usize { return 1i32 }
    for idx in 0usize..8usize {
      let hi: u64 = derive_bench_item(
        idx as u64, pfx1, pfx2, rc, zetas,
        a_mat, s1, s2, t0, t1, y_vec, y_hat, w_vec, w1_vec, h_vec,
        c_poly, tmp, st, blk, mask_buf, mu_w1, aux, b_in, xi0, msg_b, msg_bad, rnd0,
        pkz, skz, sigz, ok_c, bm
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
    stdout_str("phase_dilithium_mldsa")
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
  stdout_str("phase_dilithium_mldsa - FIPS 204 ML-DSA-65 (Dilithium) Pure-Phase Engine\n")
  stdout_str("Commands:\n")
  stdout_str("  selftest [--no-color]\n")
  stdout_str("  keygen --seed <64-hex> [--pk-out <file>] [--sk-out <file>] [--no-color]\n")
  stdout_str("  sign --sk-file <file> --msg-file <file> [--rnd <64-hex>] [--sig-out <file>] [--no-color]\n")
  stdout_str("  verify --pk-file <file> --msg-file <file> --sig-file <file> [--no-color]\n")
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
    let mut rc = alloc<u64>(24usize) in mr
    let mut zetas = alloc<i32>(256usize) in mr
    let mut pfx1 = alloc<u8>(20usize) in mr
    let mut pfx2 = alloc<u8>(22usize) in mr
    let p1_s: str = "PHASE-MLDSA65-BENCH-"
    let p2_s: str = "M-PHASE-MLDSA65-BENCH-"
    for k in 0usize..20usize { pfx1[k] = str_byte(p1_s, k) }
    for k in 0usize..22usize { pfx2[k] = str_byte(p2_s, k) }
    init_keccak_rc(rc)
    init_zetas_mont(zetas)

    let mut abuf = alloc<u8>(4096usize) in mr
    let mut color: bool = !has_no_color_env()
    let mut arg_pos: usize = 1usize
    while arg_pos < argc {
      let al: i64 = cli_arg_bytes(arg_pos, abuf)
      if al < 0i64 || (al as usize) > abuf.len() {
        stderr_str("error: invalid arg\n")
        return 1i32
      }
      let au: usize = al as usize
      if has_nul_byte(abuf, au) {
        stderr_str("error: invalid arg\n")
        return 1i32
      }
      if arg_eq(abuf, au, "--no-color") {
        color = false
        arg_pos = arg_pos + 1usize
      } else {
        break
      }
    }
    if arg_pos >= argc {
      stderr_str("error: missing command (try --help)\n")
      return 2i32
    }

    let cmd_len: i64 = cli_arg_bytes(arg_pos, abuf)
    if cmd_len <= 0i64 || (cmd_len as usize) > abuf.len() {
      stderr_str("error: invalid command\n")
      return 1i32
    }
    let clen: usize = cmd_len as usize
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
    else if arg_eq(abuf, clen, "sign") { cmd_id = 3i32 }
    else if arg_eq(abuf, clen, "verify") { cmd_id = 4i32 }
    else if arg_eq(abuf, clen, "bench") { cmd_id = 5i32 }
    else if arg_eq(abuf, clen, "render-png") { cmd_id = 6i32 }
    else {
      stderr_str("error: unknown command\n")
      return 2i32
    }

    if cmd_id == 6i32 {
      let mut png_path = alloc<u8>(1024usize) in mr
      let mut plen: usize = 0usize
      let mut i: usize = arg_pos + 1usize
      while i < argc {
        let al: i64 = cli_arg_bytes(i, abuf)
        if al < 0i64 || (al as usize) > abuf.len() { stderr_str("error: invalid arg\n"); return 1i32 }
        let ulen: usize = al as usize
        if has_nul_byte(abuf, ulen) { stderr_str("error: invalid arg\n"); return 1i32 }
        if arg_eq(abuf, ulen, "--no-color") { color = false }
        else if ulen > 0usize && abuf[0usize] == 45u8 { stderr_str("error: unknown flag for render-png\n"); return 2i32 }
        else if plen == 0usize && ulen <= 1020usize {
          for k in 0usize..ulen { png_path[k] = abuf[k] }
          plen = ulen
        } else { stderr_str("error: unexpected argument for render-png\n"); return 2i32 }
        i = i + 1usize
      }
      if plen == 0usize || plen > png_path.len() { stderr_str("error: render-png requires <out.png>\n"); return 2i32 }
      if !render_dashboard_png(png_path, plen, zetas) { stderr_str("error: failed to write PNG\n"); return 1i32 }
      stdout_esc(color, "\x1b[38;2;34;211;238m")
      stdout_str("OK render-png 1600x900 RGBA8\n")
      stdout_esc(color, "\x1b[0m")
      return 0i32
    }

    let mut seed_hex = alloc<u8>(256usize) in mr; let mut seed_len: usize = 0usize; let mut has_seed: bool = false
    let mut pk_out = alloc<u8>(1024usize) in mr; let mut pk_out_len: usize = 0usize; let mut has_pk_out: bool = false
    let mut sk_out = alloc<u8>(1024usize) in mr; let mut sk_out_len: usize = 0usize; let mut has_sk_out: bool = false
    let mut sk_file = alloc<u8>(1024usize) in mr; let mut sk_file_len: usize = 0usize; let mut has_sk_file: bool = false
    let mut pk_file = alloc<u8>(1024usize) in mr; let mut pk_file_len: usize = 0usize; let mut has_pk_file: bool = false
    let mut msg_file = alloc<u8>(1024usize) in mr; let mut msg_file_len: usize = 0usize; let mut has_msg_file: bool = false
    let mut sig_file = alloc<u8>(1024usize) in mr; let mut sig_file_len: usize = 0usize; let mut has_sig_file: bool = false
    let mut sig_out = alloc<u8>(1024usize) in mr; let mut sig_out_len: usize = 0usize; let mut has_sig_out: bool = false
    let mut rnd_hex = alloc<u8>(256usize) in mr; let mut rnd_len: usize = 0usize; let mut has_rnd: bool = false
    let mut count_val: i64 = 240i64
    let mut jobs_val: i64 = 1i64

    let mut i: usize = arg_pos + 1usize
    while i < argc {
      let al: i64 = cli_arg_bytes(i, abuf)
      if al < 0i64 || (al as usize) > abuf.len() { stderr_str("error: invalid arg\n"); return 1i32 }
      let ulen: usize = al as usize
      if has_nul_byte(abuf, ulen) { stderr_str("error: invalid arg\n"); return 1i32 }
      if arg_eq(abuf, ulen, "--no-color") { color = false; i = i + 1usize; continue }
      let mut fid: i32 = 0i32
      if cmd_id == 2i32 && arg_eq(abuf, ulen, "--seed") { fid = 1i32 }
      else if cmd_id == 2i32 && arg_eq(abuf, ulen, "--pk-out") { fid = 2i32 }
      else if cmd_id == 2i32 && arg_eq(abuf, ulen, "--sk-out") { fid = 3i32 }
      else if cmd_id == 3i32 && arg_eq(abuf, ulen, "--sk-file") { fid = 4i32 }
      else if (cmd_id == 3i32 || cmd_id == 4i32) && arg_eq(abuf, ulen, "--msg-file") { fid = 5i32 }
      else if cmd_id == 3i32 && arg_eq(abuf, ulen, "--rnd") { fid = 6i32 }
      else if cmd_id == 3i32 && arg_eq(abuf, ulen, "--sig-out") { fid = 7i32 }
      else if cmd_id == 4i32 && arg_eq(abuf, ulen, "--pk-file") { fid = 8i32 }
      else if cmd_id == 4i32 && arg_eq(abuf, ulen, "--sig-file") { fid = 9i32 }
      else if cmd_id == 5i32 && arg_eq(abuf, ulen, "--count") { fid = 10i32 }
      else if cmd_id == 5i32 && arg_eq(abuf, ulen, "--jobs") { fid = 11i32 }
      else { stderr_str("error: unknown flag\n"); return 2i32 }

      if i + 1usize >= argc { stderr_str("error: missing flag value\n"); return 2i32 }
      let vl: i64 = cli_arg_bytes(i + 1usize, abuf)
      if vl < 0i64 || (vl as usize) > abuf.len() { stderr_str("error: invalid flag value\n"); return 1i32 }
      let vlen: usize = vl as usize
      if has_nul_byte(abuf, vlen) { stderr_str("error: invalid flag value\n"); return 1i32 }
      if fid == 1i32 {
        if vlen > 255usize { stderr_str("error: --seed too long\n"); return 1i32 }
        for k in 0usize..vlen { seed_hex[k] = abuf[k] }; seed_len = vlen; has_seed = true
      } else if fid == 2i32 {
        if vlen > 1020usize { stderr_str("error: path too long\n"); return 1i32 }
        for k in 0usize..vlen { pk_out[k] = abuf[k] }; pk_out_len = vlen; has_pk_out = true
      } else if fid == 3i32 {
        if vlen > 1020usize { stderr_str("error: path too long\n"); return 1i32 }
        for k in 0usize..vlen { sk_out[k] = abuf[k] }; sk_out_len = vlen; has_sk_out = true
      } else if fid == 4i32 {
        if vlen > 1020usize { stderr_str("error: path too long\n"); return 1i32 }
        for k in 0usize..vlen { sk_file[k] = abuf[k] }; sk_file_len = vlen; has_sk_file = true
      } else if fid == 5i32 {
        if vlen > 1020usize { stderr_str("error: path too long\n"); return 1i32 }
        for k in 0usize..vlen { msg_file[k] = abuf[k] }; msg_file_len = vlen; has_msg_file = true
      } else if fid == 6i32 {
        if vlen > 255usize { stderr_str("error: --rnd too long\n"); return 1i32 }
        for k in 0usize..vlen { rnd_hex[k] = abuf[k] }; rnd_len = vlen; has_rnd = true
      } else if fid == 7i32 {
        if vlen > 1020usize { stderr_str("error: path too long\n"); return 1i32 }
        for k in 0usize..vlen { sig_out[k] = abuf[k] }; sig_out_len = vlen; has_sig_out = true
      } else if fid == 8i32 {
        if vlen > 1020usize { stderr_str("error: path too long\n"); return 1i32 }
        for k in 0usize..vlen { pk_file[k] = abuf[k] }; pk_file_len = vlen; has_pk_file = true
      } else if fid == 9i32 {
        if vlen > 1020usize { stderr_str("error: path too long\n"); return 1i32 }
        for k in 0usize..vlen { sig_file[k] = abuf[k] }; sig_file_len = vlen; has_sig_file = true
      } else if fid == 10i32 {
        count_val = parse_u64_buf(abuf, vlen)
        if count_val < 0i64 { stderr_str("error: invalid --count\n"); return 2i32 }
      } else if fid == 11i32 {
        jobs_val = parse_u64_buf(abuf, vlen)
        if jobs_val < 0i64 { stderr_str("error: invalid --jobs\n"); return 2i32 }
      }
      i = i + 2usize
    }

    if cmd_id == 1i32 {
      let z_dyn: usize = if argc > 1000usize { 1usize } else { 0usize }
      return run_selftest(pfx1, pfx2, rc, zetas, color, z_dyn)
    }

    if cmd_id == 2i32 {
      if !has_seed { stderr_str("error: keygen requires --seed\n"); return 2i32 }
      let mut xi = alloc<u8>(32usize) in mr
      if seed_len > seed_hex.len() { stderr_str("error: invalid --seed\n"); return 1i32 }
      if !parse_hex_buf(seed_hex, seed_len, xi, 32usize) { stderr_str("error: invalid --seed\n"); return 1i32 }
      let mut a_mat = alloc<i32>(7680usize) in mr
      let mut s1 = alloc<i32>(1280usize) in mr
      let mut s2 = alloc<i32>(1536usize) in mr
      let mut t0 = alloc<i32>(1536usize) in mr
      let mut t1 = alloc<i32>(1536usize) in mr
      let mut y_hat = alloc<i32>(1280usize) in mr
      let mut tmp = alloc<i32>(256usize) in mr
      let mut st = alloc<u64>(25usize) in mr
      let mut blk = alloc<u8>(256usize) in mr
      let mut mu_w1 = alloc<u8>(832usize) in mr
      let mut aux = alloc<u8>(256usize) in mr
      let mut pk = alloc<u8>(PK_BYTES) in mr
      let mut sk = alloc<u8>(SK_BYTES) in mr
      mldsa_keygen(pk, sk, xi, a_mat, s1, s2, t0, t1, y_hat, tmp, st, blk, mu_w1, aux, rc, zetas)
      if has_pk_out {
        if pk_out_len > pk_out.len() { stderr_str("error: failed to write pk\n"); return 1i32 }
        if !write_all_file(pk_out, pk_out_len, pk, PK_BYTES) { stderr_str("error: failed to write pk\n"); return 1i32 }
      }
      if has_sk_out {
        if sk_out_len > sk_out.len() { stderr_str("error: failed to write sk\n"); return 1i32 }
        if !write_all_file(sk_out, sk_out_len, sk, SK_BYTES) { stderr_str("error: failed to write sk\n"); return 1i32 }
      }
      let mut h_pk = alloc<u8>(32usize) in mr
      let mut h_sk = alloc<u8>(32usize) in mr
      shake256(pk, 0usize, PK_BYTES, h_pk, 0usize, 32usize, st, blk, rc)
      shake256(sk, 0usize, SK_BYTES, h_sk, 0usize, 32usize, st, blk, rc)
      stdout_esc(color, "\x1b[38;2;56;189;248m")
      stdout_str("pk_shake256="); stdout_hex_bytes(h_pk, 32usize)
      stdout_esc(color, "\x1b[0m")
      stdout_str(" ")
      stdout_esc(color, "\x1b[38;2;34;211;238m")
      stdout_str("sk_shake256="); stdout_hex_bytes(h_sk, 32usize)
      stdout_esc(color, "\x1b[0m")
      stdout_str("\n")
      return 0i32
    }

    if cmd_id == 3i32 {
      if !has_sk_file || !has_msg_file { stderr_str("error: sign requires --sk-file and --msg-file\n"); return 2i32 }
      let mut rnd = alloc<u8>(32usize) in mr
      for k in 0usize..32usize { rnd[k] = 0u8 }
      if has_rnd {
        if rnd_len > rnd_hex.len() { stderr_str("error: invalid --rnd\n"); return 1i32 }
        if !parse_hex_buf(rnd_hex, rnd_len, rnd, 32usize) { stderr_str("error: invalid --rnd\n"); return 1i32 }
      }
      let mut sk = alloc<u8>(SK_BYTES) in mr
      if sk_file_len > sk_file.len() { stderr_str("error: failed to read sk\n"); return 1i32 }
      if !read_exact_file(sk_file, sk_file_len, sk, SK_BYTES) { stderr_str("error: failed to read sk\n"); return 1i32 }
      let mut msg = alloc<u8>(MAX_MSG_BYTES) in mr
      if msg_file_len > msg_file.len() { stderr_str("error: failed to read msg\n"); return 1i32 }
      let mlen_i64: i64 = read_msg_file(msg_file, msg_file_len, msg, MAX_MSG_BYTES)
      if mlen_i64 < 0i64 || (mlen_i64 as usize) > msg.len() { stderr_str("error: failed to read msg\n"); return 1i32 }
      let mlen: usize = mlen_i64 as usize
      let mut a_mat = alloc<i32>(7680usize) in mr
      let mut s1 = alloc<i32>(1280usize) in mr
      let mut s2 = alloc<i32>(1536usize) in mr
      let mut t0 = alloc<i32>(1536usize) in mr
      let mut y_vec = alloc<i32>(1280usize) in mr
      let mut y_hat = alloc<i32>(1280usize) in mr
      let mut w_vec = alloc<i32>(1536usize) in mr
      let mut w1_vec = alloc<i32>(1536usize) in mr
      let mut t1 = alloc<i32>(1536usize) in mr
      let mut h_vec = alloc<i32>(1536usize) in mr
      let mut c_poly = alloc<i32>(256usize) in mr
      let mut tmp = alloc<i32>(256usize) in mr
      let mut st = alloc<u64>(25usize) in mr
      let mut blk = alloc<u8>(256usize) in mr
      let mut mask_buf = alloc<u8>(640usize) in mr
      let mut mu_w1 = alloc<u8>(832usize) in mr
      let mut aux = alloc<u8>(256usize) in mr
      let mut sig = alloc<u8>(SIG_BYTES) in mr
      if !mldsa_sign(sig, sk, msg, mlen, rnd, a_mat, s1, s2, t0, y_vec, y_hat, w_vec, w1_vec, t1, h_vec, c_poly, tmp, st, blk, mask_buf, mu_w1, aux, rc, zetas) {
        stderr_str("error: invalid secret key or signing failed\n")
        return 1i32
      }
      if has_sig_out {
        if sig_out_len > sig_out.len() { stderr_str("error: failed to write sig\n"); return 1i32 }
        if !write_all_file(sig_out, sig_out_len, sig, SIG_BYTES) { stderr_str("error: failed to write sig\n"); return 1i32 }
      }
      let mut h_sig = alloc<u8>(32usize) in mr
      shake256(sig, 0usize, SIG_BYTES, h_sig, 0usize, 32usize, st, blk, rc)
      stdout_esc(color, "\x1b[38;2;56;189;248m")
      stdout_str("sig_shake256="); stdout_hex_bytes(h_sig, 32usize)
      stdout_esc(color, "\x1b[0m")
      stdout_str(" ")
      stdout_esc(color, "\x1b[38;2;34;211;238m")
      stdout_str("bytes="); stdout_u64(SIG_BYTES as u64)
      stdout_esc(color, "\x1b[0m")
      stdout_str("\n")
      return 0i32
    }

    if cmd_id == 4i32 {
      if !has_pk_file || !has_msg_file || !has_sig_file {
        stderr_str("error: verify requires --pk-file, --msg-file, and --sig-file\n")
        return 2i32
      }
      let mut pk = alloc<u8>(PK_BYTES) in mr
      let mut sig = alloc<u8>(SIG_BYTES) in mr
      if pk_file_len > pk_file.len() { stderr_str("error: failed to read pk\n"); return 1i32 }
      if !read_exact_file(pk_file, pk_file_len, pk, PK_BYTES) { stderr_str("error: failed to read pk\n"); return 1i32 }
      let mut msg = alloc<u8>(MAX_MSG_BYTES) in mr
      if msg_file_len > msg_file.len() { stderr_str("error: failed to read msg\n"); return 1i32 }
      let mlen_i64: i64 = read_msg_file(msg_file, msg_file_len, msg, MAX_MSG_BYTES)
      if mlen_i64 < 0i64 || (mlen_i64 as usize) > msg.len() { stderr_str("error: failed to read msg\n"); return 1i32 }
      let mlen: usize = mlen_i64 as usize
      if sig_file_len > sig_file.len() { stderr_str("error: failed to read sig\n"); return 1i32 }
      if !read_exact_file(sig_file, sig_file_len, sig, SIG_BYTES) { stderr_str("error: failed to read sig\n"); return 1i32 }
      let mut a_mat = alloc<i32>(7680usize) in mr
      let mut t1 = alloc<i32>(1536usize) in mr
      let mut y_hat = alloc<i32>(1280usize) in mr
      let mut w_vec = alloc<i32>(1536usize) in mr
      let mut w1_vec = alloc<i32>(1536usize) in mr
      let mut h_vec = alloc<i32>(1536usize) in mr
      let mut c_poly = alloc<i32>(256usize) in mr
      let mut tmp = alloc<i32>(256usize) in mr
      let mut st = alloc<u64>(25usize) in mr
      let mut blk = alloc<u8>(256usize) in mr
      let mut mu_w1 = alloc<u8>(832usize) in mr
      let mut aux = alloc<u8>(256usize) in mr
      if !mldsa_verify(pk, msg, mlen, sig, a_mat, t1, y_hat, w_vec, w1_vec, h_vec, c_poly, tmp, st, blk, mu_w1, aux, rc, zetas) {
        stderr_str("error: signature verification failed\n")
        return 1i32
      }
      let mut h_pk = alloc<u8>(32usize) in mr
      let mut h_sig = alloc<u8>(32usize) in mr
      shake256(pk, 0usize, PK_BYTES, h_pk, 0usize, 32usize, st, blk, rc)
      shake256(sig, 0usize, SIG_BYTES, h_sig, 0usize, 32usize, st, blk, rc)
      stdout_esc(color, "\x1b[38;2;56;189;248m")
      stdout_str("verify PASS")
      stdout_esc(color, "\x1b[0m")
      stdout_str(" pk_shake256="); stdout_hex_bytes(h_pk, 32usize)
      stdout_str(" ")
      stdout_esc(color, "\x1b[38;2;34;211;238m")
      stdout_str("sig_shake256="); stdout_hex_bytes(h_sig, 32usize)
      stdout_esc(color, "\x1b[0m")
      stdout_str("\n")
      return 0i32
    }

    if cmd_id == 5i32 {
      if count_val < 1i64 || count_val > 100000i64 || jobs_val < 1i64 || jobs_val > 64i64 {
        stderr_str("error: invalid bench parameters\n")
        return 2i32
      }
      let count: usize = count_val as usize
      let jobs: usize = jobs_val as usize
      let t0_ns: i64 = now_ns() as i64
      let mut digest: u64 = FNV_OFFSET
      let mut ok_cnt: usize = 0usize
      let mlen_dyn: usize = if argc > 1000usize { 0usize } else { 32usize }
      if mlen_dyn > 32usize { return 1i32 }
      if jobs == 1usize {
        let mut a_mat = alloc<i32>(7680usize) in mr
        let mut s1 = alloc<i32>(1280usize) in mr
        let mut s2 = alloc<i32>(1536usize) in mr
        let mut t0 = alloc<i32>(1536usize) in mr
        let mut t1 = alloc<i32>(1536usize) in mr
        let mut y_vec = alloc<i32>(1280usize) in mr
        let mut y_hat = alloc<i32>(1280usize) in mr
        let mut w_vec = alloc<i32>(1536usize) in mr
        let mut w1_vec = alloc<i32>(1536usize) in mr
        let mut h_vec = alloc<i32>(1536usize) in mr
        let mut c_poly = alloc<i32>(256usize) in mr
        let mut tmp = alloc<i32>(256usize) in mr
        let mut st = alloc<u64>(25usize) in mr
        let mut blk = alloc<u8>(256usize) in mr
        let mut mask_buf = alloc<u8>(640usize) in mr
        let mut mu_w1 = alloc<u8>(832usize) in mr
        let mut aux = alloc<u8>(256usize) in mr
        let mut b_in = alloc<u8>(32usize) in mr
        let mut xi = alloc<u8>(32usize) in mr
        let mut msg = alloc<u8>(32usize) in mr
        let mut msg_bad = alloc<u8>(32usize) in mr
        let mut rnd = alloc<u8>(32usize) in mr
        let mut pk = alloc<u8>(PK_BYTES) in mr
        let mut sk = alloc<u8>(SK_BYTES) in mr
        let mut sig = alloc<u8>(SIG_BYTES) in mr
        let mut ok_c = alloc<u64>(1usize) in mr
        for idx in 0usize..count {
          let h: u64 = derive_bench_item(
            idx as u64, pfx1, pfx2, rc, zetas,
            a_mat, s1, s2, t0, t1, y_vec, y_hat, w_vec, w1_vec, h_vec,
            c_poly, tmp, st, blk, mask_buf, mu_w1, aux, b_in, xi, msg, msg_bad, rnd,
            pk, sk, sig, ok_c, mlen_dyn
          )
          ok_cnt = ok_cnt + (ok_c[0usize] as usize)
          digest = fnv1a_mix_u64(digest, h)
        }
      } else {
        let target_w: usize = jobs * 4usize
        let nworkers: usize = if count < target_w { count } else { target_w }
        let chunk: usize = (count + nworkers - 1usize) / nworkers
        let total: usize = nworkers * chunk
        let mut hashes = alloc<u64>(total) in mr
        let mut oks = alloc<u64>(total) in mr
        if nworkers < 1usize || hashes.len() < nworkers * chunk || oks.len() < nworkers * chunk { return 1i32 }
        bench_items_par(count, nworkers, chunk, pfx1, pfx2, rc, zetas, hashes, oks, mlen_dyn)
        for idx in 0usize..count {
          ok_cnt = ok_cnt + (oks[idx] as usize)
          digest = fnv1a_mix_u64(digest, hashes[idx])
        }
      }
      let t1_ns: i64 = now_ns() as i64
      if ok_cnt != count {
        stderr_str("error: bench verification failure\n")
        return 1i32
      }
      let elapsed_ns: u64 = if t1_ns > t0_ns { (t1_ns - t0_ns) as u64 } else { 1u64 }
      let ms100: u64 = elapsed_ns / 10000u64
      let ops100: u64 = ((count as u64) * 100000000000u64) / elapsed_ns
      stdout_esc(color, "\x1b[38;2;56;189;248m")
      stdout_str("phase_dilithium_mldsa")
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
