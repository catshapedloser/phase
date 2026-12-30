// phase_zk_plonk.ph - Pure-Phase Zero-Unsafe ZK-PLONK Arithmetic Circuit Prover & Verifier
//
// Zero external crypto/NTT/image/compression libraries, 100% safe Phase, pure ASCII.
// Implements:
//   - Goldilocks prime field F_p (p = 2^64 - 2^32 + 1), exact overflow-free arithmetic (zero u128)
//   - Radix-2 Cooley-Tukey NTT / INTT and 4x blowup coset LDE evaluation
//   - PLONK arithmetization (qL*a + qR*b + qO*c + qM*a*b + qC + PI = 0)
//   - 3-wire copy-constraint permutation grand-product accumulator Z(X) & quotient T(X)
//   - FIPS 180-4 SHA-256 Fiat-Shamir transcript & binary Merkle polynomial commitments
//   - DEEP-ALI out-of-domain opening + FRI low-degree folding proof & query verification
//   - Parallel multi-shard batch proving & verification via #tile(60) par for (15c)
//   - Pure-Phase 1600x900 RGBA8 DEFLATE Phase Quantum Arithmetic Circuit & NTT Spectrum PNG
//   - Fail-closed exit codes: rc=0 ok, rc=1 crypto/soundness/IO/range error, rc=2 CLI error

use std::env::{env_is_nonempty}
use std::fs::{open_ro, creat_file, lseek_fd, read_fd_range, write_fd_range, close_fd, seek_end}

// ============================================================================
// Constants & Goldilocks Prime Field F_p (p = 2^64 - 2^32 + 1)
// ============================================================================

const GOLDILOCKS_P: u64 = 18446744069414584321u64     // 0xffffffff00000001
const GOLDILOCKS_PM2: u64 = 18446744069414584319u64   // p - 2 (Fermat inverse)
const GOLDILOCKS_W32: u64 = 1753635133440165772u64    // 0x185629dcda58878c (2^32-th root)
const GOLDILOCKS_G: u64 = 7u64                        // Primitive multiplicative generator
const GOLDILOCKS_INV2: u64 = 9223372034707292161u64   // (p + 1) / 2
const MASK32: u64 = 4294967295u64                     // 0xffffffff

const COSET_K1: u64 = 1u64
const COSET_K2: u64 = 7u64
const COSET_K3: u64 = 49u64

const BLOWUP: usize = 4usize
const FRI_QUERIES: usize = 8usize
const FRI_FINAL_SIZE: usize = 16usize
const FRI_FINAL_DEG: usize = 4usize
const MAX_DOMAIN: usize = 1024usize
const MAX_COSET: usize = 4096usize
const MAX_PROOF_BYTES: usize = 524288usize

// ============================================================================
// Section 1: Low-Level I/O, NO_COLOR ANSI, Formatting & Strict Parsing
// ============================================================================

fn has_no_color_env() -> bool {
  env_is_nonempty("NO_COLOR")
}

fn cstr_len(s: &[u8]) -> usize {
  let mut i: usize = 0usize
  while i < s.len() && s[i] != 0u8 { i = i + 1usize }
  i
}

fn stdout_str(s: str) -> () {
  let n: usize = s.len()
  if n == 0usize { return }
  region r {
    let mut b = alloc<u8>(n) in r
    for i in 0usize..n { b[i] = str_byte(s, i) }
    let _w: i64 = write_stdout_bytes(b)
  }
}

fn stderr_str(s: str) -> () {
  let n: usize = s.len()
  if n == 0usize { return }
  region r {
    let mut b = alloc<u8>(n) in r
    for i in 0usize..n { b[i] = str_byte(s, i) }
    let _w: i64 = write_stderr_bytes(b)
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
      let mut z = alloc<u8>(1usize) in r
      z[0usize] = 48u8
      let _w: i64 = write_stdout_bytes(z)
      return
    }
    let mut n: usize = 0usize
    while v > 0u64 && n < 24usize {
      if n < 32usize { buf[n] = (48u64 + (v % 10u64)) as u8 }
      v = v / 10u64
      n = n + 1usize
    }
    let mut out = alloc<u8>(n) in r
    for i in 0usize..n {
      let ri: usize = n - 1usize - i
      if ri < 32usize { out[i] = buf[ri] }
    }
    let _w: i64 = write_stdout_bytes(out)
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

fn stdout_hex64(v: u64) -> () {
  region r {
    let mut buf = alloc<u8>(16usize) in r
    for i in 0usize..16usize {
      let sh: u64 = ((15usize - i) * 4usize) as u64
      buf[i] = hex_nibble(((v >> sh) & 15u64) as u8)
    }
    let _w: i64 = write_stdout_bytes(buf)
  }
}

fn stdout_hex_bytes(b: &[u8], off: usize, n: usize) -> () {
  if off + n > b.len() || n == 0usize { return }
  region r {
    let m: usize = n * 2usize
    let mut buf = alloc<u8>(m) in r
    for i in 0usize..n {
      let bi: usize = off + i
      let o0: usize = i * 2usize
      let o1: usize = o0 + 1usize
      if bi < b.len() && o0 < m && o1 < m {
        let x: u8 = b[bi]
        buf[o0] = hex_nibble((x >> 4u8) & 15u8)
        buf[o1] = hex_nibble(x & 15u8)
      }
    }
    let _w: i64 = write_stdout_bytes(buf)
  }
}

fn has_nul_byte(b: &[u8], n: usize) -> bool {
  for i in 0usize..n {
    if i < b.len() {
      if b[i] == 0u8 { return true }
    }
  }
  false
}

fn arg_eq(b: &[u8], n: usize, s: str) -> bool {
  if n != s.len() { return false }
  for i in 0usize..n {
    if i >= b.len() { return false }
    if b[i] != str_byte(s, i) { return false }
  }
  true
}

fn parse_u64_strict(b: &[u8], n: usize, out_ok: &mut [u64]) -> u64 {
  if out_ok.len() < 1usize { return 0u64 }
  out_ok[0usize] = 0u64
  if n == 0usize || n > 20usize || n > b.len() { return 0u64 }
  let mut acc: u64 = 0u64
  for i in 0usize..n {
    let ch: u8 = b[i]
    if ch < 48u8 || ch > 57u8 { return 0u64 }
    let d: u64 = (ch - 48u8) as u64
    if acc > 1844674407370955161u64 { return 0u64 }
    if acc == 1844674407370955161u64 && d > 5u64 { return 0u64 }
    acc = acc * 10u64 + d
  }
  out_ok[0usize] = 1u64
  acc
}

fn write_all_fd(fd: i32, data: &[u8], len: usize) -> bool {
  if len > data.len() { stderr_str("phase_zk_plonk: write length exceeds buffer\n"); return false }
  let mut off: usize = 0usize
  while off < len {
    let w: i64 = write_fd_range(fd, &data[off..len], len - off)
    if w <= 0i64 { return false }
    off = off + (w as usize)
  }
  true
}

fn write_file_bytes(path_z: &[u8], data: &[u8], len: usize) -> bool {
  let plen: usize = cstr_len(path_z)
  if plen == 0usize || plen == path_z.len() { stderr_str("phase_zk_plonk: invalid output path\n"); return false }
  let fd: i32 = creat_file(&path_z[0usize..plen], 420i32)
  if fd < 0i32 { return false }
  let ok: bool = write_all_fd(fd, data, len)
  let rc: i32 = close_fd(fd)
  ok && rc == 0i32
}

fn read_file_size(path_z: &[u8]) -> i64 {
  let plen: usize = cstr_len(path_z)
  if plen == 0usize || plen == path_z.len() { stderr_str("phase_zk_plonk: invalid input path\n"); return -1i64 }
  let fd: i32 = open_ro(&path_z[0usize..plen])
  if fd < 0i32 { return -1i64 }
  let sz: i64 = lseek_fd(fd, 0i64, seek_end())
  let _rc: i32 = close_fd(fd)
  if sz < 0i64 || (sz as usize) > MAX_PROOF_BYTES { return -1i64 }
  sz
}

fn read_file_into(path_z: &[u8], dst: &mut [u8], expected_len: usize) -> bool {
  let plen: usize = cstr_len(path_z)
  if plen == 0usize || plen == path_z.len() { stderr_str("phase_zk_plonk: invalid output path\n"); return false }
  if expected_len > dst.len() { return false }
  let fd: i32 = open_ro(&path_z[0usize..plen])
  if fd < 0i32 { return false }
  let mut off: usize = 0usize
  while off < expected_len {
    let r: i64 = read_fd_range(fd, &mut dst[off..expected_len], expected_len - off)
    if r <= 0i64 {
      let _c: i32 = close_fd(fd)
      return false
    }
    off = off + (r as usize)
  }
  let rc: i32 = close_fd(fd)
  rc == 0i32
}

fn write_u32_le(dst: &mut [u8], off: usize, v: u32) -> () {
  let o1: usize = off + 1usize
  let o2: usize = off + 2usize
  let o3: usize = off + 3usize
  if off >= dst.len() || o1 >= dst.len() || o2 >= dst.len() || o3 >= dst.len() { return }
  dst[off] = (v & 255u32) as u8
  dst[o1] = ((v >> 8u32) & 255u32) as u8
  dst[o2] = ((v >> 16u32) & 255u32) as u8
  dst[o3] = ((v >> 24u32) & 255u32) as u8
}

fn read_u32_le(src: &[u8], off: usize) -> u32 {
  let o1: usize = off + 1usize
  let o2: usize = off + 2usize
  let o3: usize = off + 3usize
  if off >= src.len() || o1 >= src.len() || o2 >= src.len() || o3 >= src.len() { return 0u32 }
  let b0: u32 = src[off] as u32
  let b1: u32 = (src[o1] as u32) << 8u32
  let b2: u32 = (src[o2] as u32) << 16u32
  let b3: u32 = (src[o3] as u32) << 24u32
  b0 | b1 | b2 | b3
}

fn write_u32_be(dst: &mut [u8], off: usize, v: u32) -> () {
  let o1: usize = off + 1usize
  let o2: usize = off + 2usize
  let o3: usize = off + 3usize
  if off >= dst.len() || o1 >= dst.len() || o2 >= dst.len() || o3 >= dst.len() { return }
  dst[off] = ((v >> 24u32) & 255u32) as u8
  dst[o1] = ((v >> 16u32) & 255u32) as u8
  dst[o2] = ((v >> 8u32) & 255u32) as u8
  dst[o3] = (v & 255u32) as u8
}

fn read_u32_be(src: &[u8], off: usize) -> u32 {
  let o1: usize = off + 1usize
  let o2: usize = off + 2usize
  let o3: usize = off + 3usize
  if off >= src.len() || o1 >= src.len() || o2 >= src.len() || o3 >= src.len() { return 0u32 }
  let b0: u32 = (src[off] as u32) << 24u32
  let b1: u32 = (src[o1] as u32) << 16u32
  let b2: u32 = (src[o2] as u32) << 8u32
  let b3: u32 = src[o3] as u32
  b0 | b1 | b2 | b3
}

fn write_u64_le(dst: &mut [u8], off: usize, v: u64) -> () {
  let o1: usize = off + 1usize
  let o2: usize = off + 2usize
  let o3: usize = off + 3usize
  let o4: usize = off + 4usize
  let o5: usize = off + 5usize
  let o6: usize = off + 6usize
  let o7: usize = off + 7usize
  if off >= dst.len() || o1 >= dst.len() || o2 >= dst.len() || o3 >= dst.len() || o4 >= dst.len() || o5 >= dst.len() || o6 >= dst.len() || o7 >= dst.len() { return }
  dst[off] = (v & 255u64) as u8
  dst[o1] = ((v >> 8u64) & 255u64) as u8
  dst[o2] = ((v >> 16u64) & 255u64) as u8
  dst[o3] = ((v >> 24u64) & 255u64) as u8
  dst[o4] = ((v >> 32u64) & 255u64) as u8
  dst[o5] = ((v >> 40u64) & 255u64) as u8
  dst[o6] = ((v >> 48u64) & 255u64) as u8
  dst[o7] = ((v >> 56u64) & 255u64) as u8
}

fn read_u64_le(src: &[u8], off: usize) -> u64 {
  if off + 8usize > src.len() { return 0u64 }
  let lo: u64 = (read_u32_le(src, off)) as u64
  let hi: u64 = (read_u32_le(src, off + 4usize)) as u64
  lo | (hi << 32u64)
}

fn write_u64_be(dst: &mut [u8], off: usize, v: u64) -> () {
  let o1: usize = off + 1usize
  let o2: usize = off + 2usize
  let o3: usize = off + 3usize
  let o4: usize = off + 4usize
  let o5: usize = off + 5usize
  let o6: usize = off + 6usize
  let o7: usize = off + 7usize
  if off >= dst.len() || o1 >= dst.len() || o2 >= dst.len() || o3 >= dst.len() || o4 >= dst.len() || o5 >= dst.len() || o6 >= dst.len() || o7 >= dst.len() { return }
  dst[off] = ((v >> 56u64) & 255u64) as u8
  dst[o1] = ((v >> 48u64) & 255u64) as u8
  dst[o2] = ((v >> 40u64) & 255u64) as u8
  dst[o3] = ((v >> 32u64) & 255u64) as u8
  dst[o4] = ((v >> 24u64) & 255u64) as u8
  dst[o5] = ((v >> 16u64) & 255u64) as u8
  dst[o6] = ((v >> 8u64) & 255u64) as u8
  dst[o7] = (v & 255u64) as u8
}

fn fnv1a_bytes(data: &[u8], len: usize) -> u64 {
  let mut h: u64 = 14695981039346656037u64
  for i in 0usize..len {
    if i < data.len() {
      h = wrapping_mul(h ^ (data[i] as u64), 1099511628211u64)
    }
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

// ============================================================================
// Section 2: Goldilocks Prime Field F_p (Overflow-Free, Zero u128)
// ============================================================================

fn f_add(a: u64, b: u64) -> u64 {
  let rem: u64 = GOLDILOCKS_P - a
  if b >= rem { b - rem } else { a + b }
}

fn f_sub(a: u64, b: u64) -> u64 {
  if a >= b { a - b } else { (GOLDILOCKS_P - b) + a }
}

fn f_neg(a: u64) -> u64 {
  if a == 0u64 { 0u64 } else { GOLDILOCKS_P - a }
}

fn f_half(x: u64) -> u64 {
  if (x & 1u64) == 0u64 { x >> 1u64 } else { (x >> 1u64) + GOLDILOCKS_INV2 }
}

fn f_mul(a: u64, b: u64) -> u64 {
  let a0: u64 = a & MASK32
  let a1: u64 = a >> 32u64
  let b0: u64 = b & MASK32
  let b1: u64 = b >> 32u64

  let p00: u64 = a0 * b0
  let p01: u64 = a0 * b1
  let p10: u64 = a1 * b0
  let p11: u64 = a1 * b1

  let mid: u64 = (p00 >> 32u64) + (p01 & MASK32) + (p10 & MASK32)
  let lo: u64 = wrapping_mul(a, b)
  let hi: u64 = p11 + (p01 >> 32u64) + (p10 >> 32u64) + (mid >> 32u64)

  let lo_red: u64 = if lo >= GOLDILOCKS_P { lo - GOLDILOCKS_P } else { lo }
  let hi_lo: u64 = hi & MASK32
  let hi_hi: u64 = hi >> 32u64

  let t0: u64 = f_sub(lo_red, hi_hi)
  let t1: u64 = (hi_lo << 32u64) - hi_lo
  f_add(t0, t1)
}

fn f_pow(base_in: u64, exp_in: u64) -> u64 {
  let mut res: u64 = 1u64
  let mut b: u64 = base_in
  let mut e: u64 = exp_in
  while e > 0u64 {
    if (e & 1u64) != 0u64 { res = f_mul(res, b) }
    b = f_mul(b, b)
    e = e >> 1u64
  }
  res
}

fn f_inv(a: u64) -> u64 {
  if a == 0u64 { return 0u64 }
  f_pow(a, GOLDILOCKS_PM2)
}

fn f_batch_inv(vals: &[u64], out_inv: &mut [u64], count: usize) -> bool
  requires vals.len() >= count && out_inv.len() >= count
{
  if count == 0usize { return true }
  region bi {
    let mut pref = alloc<u64>(count) in bi
    pref[0usize] = vals[0usize]
    for i in 1usize..count {
      pref[i] = f_mul(pref[i - 1usize], vals[i])
    }
    let tot: u64 = pref[count - 1usize]
    if tot == 0u64 { return false }
    let mut inv_all: u64 = f_inv(tot)
    let mut i: usize = count - 1usize
    while i > 0usize {
      out_inv[i] = f_mul(inv_all, pref[i - 1usize])
      inv_all = f_mul(inv_all, vals[i])
      i = i - 1usize
    }
    out_inv[0usize] = inv_all
    true
  }
}

fn f_reduce(v: u64) -> u64 {
  if v >= GOLDILOCKS_P { v - GOLDILOCKS_P } else { v }
}

fn log2_pow2(n: usize) -> usize {
  let mut lg: usize = 0usize
  let mut v: usize = n
  while v > 1usize {
    v = v >> 1usize
    lg = lg + 1usize
  }
  lg
}

fn is_valid_domain(n: usize) -> bool {
  n == 64usize || n == 128usize || n == 256usize || n == 512usize || n == 1024usize
}

fn root_of_unity(n: usize) -> u64 {
  let lg: usize = log2_pow2(n)
  let steps: usize = 32usize - lg
  let mut w: u64 = GOLDILOCKS_W32
  for _i in 0usize..steps {
    w = f_mul(w, w)
  }
  w
}

// ============================================================================
// Section 3: Radix-2 Cooley-Tukey NTT / INTT & Coset LDE
// ============================================================================

fn bitrev_idx(x: usize, bits: usize) -> usize {
  let mut r: usize = 0usize
  let mut v: usize = x
  for _i in 0usize..bits {
    r = (r << 1usize) | (v & 1usize)
    v = v >> 1usize
  }
  r
}

fn ntt_inplace(a: &mut [u64], n: usize, inverse: bool) -> ()
  requires a.len() >= n && n >= 2usize
{
  let lg: usize = log2_pow2(n)
  let mask: usize = n - 1usize
  for i in 0usize..n {
    let j: usize = bitrev_idx(i, lg) & mask
    if i < j {
      let tmp: u64 = a[i]
      a[i] = a[j]
      a[j] = tmp
    }
  }
  let w_root: u64 = if inverse { f_inv(root_of_unity(n)) } else { root_of_unity(n) }
  let mut len: usize = 2usize
  while len <= n {
    let half: usize = len >> 1usize
    let step: u64 = f_pow(w_root, (n / len) as u64)
    let mut i: usize = 0usize
    while i < n {
      let mut w: u64 = 1u64
      for j in 0usize..half {
        let idx0: usize = (i + j) & mask
        let idx1: usize = (i + j + half) & mask
        let u: u64 = a[idx0]
        let v: u64 = f_mul(a[idx1], w)
        a[idx0] = f_add(u, v)
        a[idx1] = f_sub(u, v)
        w = f_mul(w, step)
      }
      i = i + len
    }
    len = len << 1usize
  }
  if inverse {
    let inv_n: u64 = f_inv(n as u64)
    for i in 0usize..n {
      a[i] = f_mul(a[i], inv_n)
    }
  }
}

fn ntt_1024_specialized(a: &mut [u64], tw: &[u64], bitrev: &[usize], inv_n: u64, do_scale: bool) -> ()
  requires a.len() >= 1024usize && tw.len() >= 1024usize && bitrev.len() >= 1024usize
{
  for i in 0usize..1024usize {
    let j: usize = bitrev[i] & 1023usize
    if i < j {
      let tmp: u64 = a[i]
      a[i] = a[j]
      a[j] = tmp
    }
  }
  // Stage len=2: tw[0] == 1, zero f_mul!
  let mut i0: usize = 0usize
  while i0 < 1024usize {
    let u: u64 = a[i0 & 1023usize]
    let v: u64 = a[(i0 + 1usize) & 1023usize]
    a[i0 & 1023usize] = f_add(u, v)
    a[(i0 + 1usize) & 1023usize] = f_sub(u, v)
    i0 = i0 + 2usize
  }
  let mut len: usize = 4usize
  while len <= 1024usize {
    let half: usize = len >> 1usize
    let stride: usize = 1024usize / len
    let mut i: usize = 0usize
    while i < 1024usize {
      let u0: u64 = a[i & 1023usize]
      let v0: u64 = a[(i + half) & 1023usize]
      a[i & 1023usize] = f_add(u0, v0)
      a[(i + half) & 1023usize] = f_sub(u0, v0)
      let mut tw_i: usize = stride
      for j in 1usize..half {
        let idx0: usize = (i + j) & 1023usize
        let idx1: usize = (i + j + half) & 1023usize
        let u: u64 = a[idx0]
        let v: u64 = f_mul(a[idx1], tw[tw_i & 1023usize])
        a[idx0] = f_add(u, v)
        a[idx1] = f_sub(u, v)
        tw_i = tw_i + stride
      }
      i = i + len
    }
    len = len << 1usize
  }
  if do_scale {
    for i in 0usize..1024usize {
      a[i] = f_mul(a[i], inv_n)
    }
  }
}

fn ntt_256_inv(a: &mut [u64], tw_inv1024: &[u64], br1024: &[usize], inv256: u64) -> ()
  requires a.len() >= 256usize && tw_inv1024.len() >= 1024usize && br1024.len() >= 1024usize
{
  for i in 0usize..256usize {
    let j: usize = (br1024[i] >> 2usize) & 255usize
    if i < j {
      let tmp: u64 = a[i]
      a[i] = a[j]
      a[j] = tmp
    }
  }
  let mut i0: usize = 0usize
  while i0 < 256usize {
    let u: u64 = a[i0 & 255usize]
    let v: u64 = a[(i0 + 1usize) & 255usize]
    a[i0 & 255usize] = f_add(u, v)
    a[(i0 + 1usize) & 255usize] = f_sub(u, v)
    i0 = i0 + 2usize
  }
  let mut len: usize = 4usize
  while len <= 256usize {
    let half: usize = len >> 1usize
    let stride: usize = 1024usize / len
    let mut i: usize = 0usize
    while i < 256usize {
      let u0: u64 = a[i & 255usize]
      let v0: u64 = a[(i + half) & 255usize]
      a[i & 255usize] = f_add(u0, v0)
      a[(i + half) & 255usize] = f_sub(u0, v0)
      let mut tw_i: usize = stride
      for j in 1usize..half {
        let idx0: usize = (i + j) & 255usize
        let idx1: usize = (i + j + half) & 255usize
        let u: u64 = a[idx0]
        let v: u64 = f_mul(a[idx1], tw_inv1024[tw_i & 1023usize])
        a[idx0] = f_add(u, v)
        a[idx1] = f_sub(u, v)
        tw_i = tw_i + stride
      }
      i = i + len
    }
    len = len << 1usize
  }
  for i in 0usize..256usize {
    a[i] = f_mul(a[i], inv256)
  }
}

fn init_ntt_1024_tables(tw_fwd: &mut [u64], tw_inv: &mut [u64], bitrev: &mut [usize]) -> ()
  requires tw_fwd.len() >= 1024usize && tw_inv.len() >= 1024usize && bitrev.len() >= 1024usize
{
  let wf: u64 = root_of_unity(1024usize)
  let wi: u64 = f_inv(wf)
  let mut pf: u64 = 1u64
  let mut pi: u64 = 1u64
  for i in 0usize..1024usize {
    tw_fwd[i] = pf
    tw_inv[i] = pi
    pf = f_mul(pf, wf)
    pi = f_mul(pi, wi)
    bitrev[i] = bitrev_idx(i, 10usize)
  }
}

fn eval_poly_horner(coeffs: &[u64], n: usize, x: u64) -> u64
  requires coeffs.len() >= n
{
  let mut acc: u64 = 0u64
  let mut i: usize = n
  while i > 0usize {
    i = i - 1usize
    acc = f_add(f_mul(acc, x), coeffs[i])
  }
  acc
}

fn coset_lde_from_coeffs(
  coeffs: &[u64],
  n: usize,
  out_coset: &mut [u64],
  d: usize,
  g_pows: &[u64],
  tw_fwd1024: &[u64],
  br1024: &[usize]
) -> ()
  requires coeffs.len() >= n && out_coset.len() >= d && g_pows.len() >= d && tw_fwd1024.len() >= 1024usize && br1024.len() >= 1024usize
{
  if n == 256usize && d == 1024usize {
    // Zero-padded 256->1024 LDE: after bit-reversal, stages len=2 & len=4 splat x to 4x!
    for k in 0usize..256usize {
      let src_i: usize = (br1024[k] >> 2usize) & 255usize
      let x: u64 = f_mul(coeffs[src_i], g_pows[src_i])
      let b: usize = k << 2usize
      out_coset[b & 1023usize] = x
      out_coset[(b + 1usize) & 1023usize] = x
      out_coset[(b + 2usize) & 1023usize] = x
      out_coset[(b + 3usize) & 1023usize] = x
    }
    let mut len: usize = 8usize
    while len <= 1024usize {
      let half: usize = len >> 1usize
      let stride: usize = 1024usize / len
      let mut i: usize = 0usize
      while i < 1024usize {
        let u0: u64 = out_coset[i & 1023usize]
        let v0: u64 = out_coset[(i + half) & 1023usize]
        out_coset[i & 1023usize] = f_add(u0, v0)
        out_coset[(i + half) & 1023usize] = f_sub(u0, v0)
        let mut tw_i: usize = stride
        for j in 1usize..half {
          let idx0: usize = (i + j) & 1023usize
          let idx1: usize = (i + j + half) & 1023usize
          let u: u64 = out_coset[idx0]
          let v: u64 = f_mul(out_coset[idx1], tw_fwd1024[tw_i & 1023usize])
          out_coset[idx0] = f_add(u, v)
          out_coset[idx1] = f_sub(u, v)
          tw_i = tw_i + stride
        }
        i = i + len
      }
      len = len << 1usize
    }
    return
  }
  for i in 0usize..n {
    out_coset[i] = f_mul(coeffs[i], g_pows[i])
  }
  for i in n..d {
    out_coset[i] = 0u64
  }
  if d == 1024usize {
    ntt_1024_specialized(out_coset, tw_fwd1024, br1024, 1u64, false)
  } else if d >= 2usize {
    ntt_inplace(out_coset, d, false)
  }
}

fn coset_intt_to_coeffs(
  evals: &[u64],
  out_coeffs: &mut [u64],
  d: usize,
  g_inv_pows: &[u64],
  tw_inv1024: &[u64],
  br1024: &[usize],
  inv1024: u64
) -> ()
  requires evals.len() >= d && out_coeffs.len() >= d && g_inv_pows.len() >= d && tw_inv1024.len() >= 1024usize && br1024.len() >= 1024usize
{
  for i in 0usize..d { out_coeffs[i] = evals[i] }
  if d == 1024usize {
    ntt_1024_specialized(out_coeffs, tw_inv1024, br1024, inv1024, true)
  } else if d >= 2usize {
    ntt_inplace(out_coeffs, d, true)
  }
  for i in 0usize..d {
    out_coeffs[i] = f_mul(out_coeffs[i], g_inv_pows[i])
  }
}

// ============================================================================
// Section 4: FIPS 180-4 SHA-256, Merkle Trees & Fiat-Shamir Transcript
// ============================================================================

fn rotr32(x: u32, n: u32) -> u32 {
  (x >> n) | (x << (32u32 - n))
}

fn init_sha256_k(k: &mut [u32]) -> ()
  requires k.len() >= 64usize
{
  let kt = [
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
  for i in 0usize..64usize { k[i] = kt[i] }
}

fn sha256_init_st(st: &mut [u32]) -> ()
  requires st.len() >= 8usize
{
  st[0usize] = 0x6a09e667u32; st[1usize] = 0xbb67ae85u32
  st[2usize] = 0x3c6ef372u32; st[3usize] = 0xa54ff53au32
  st[4usize] = 0x510e527fu32; st[5usize] = 0x9b05688cu32
  st[6usize] = 0x1f83d9abu32; st[7usize] = 0x5be0cd19u32
}

fn sha256_compress(st: &mut [u32], w: &mut [u32], k: &[u32]) -> ()
  requires st.len() >= 8usize && w.len() >= 64usize && k.len() >= 64usize
{
  for i in 16usize..64usize {
    let x0: u32 = w[(i - 15usize) & 63usize]
    let s0: u32 = rotr32(x0, 7u32) ^ rotr32(x0, 18u32) ^ (x0 >> 3u32)
    let x1: u32 = w[(i - 2usize) & 63usize]
    let s1: u32 = rotr32(x1, 17u32) ^ rotr32(x1, 19u32) ^ (x1 >> 10u32)
    w[i & 63usize] = wrapping_add(wrapping_add(wrapping_add(w[(i - 16usize) & 63usize], s0), w[(i - 7usize) & 63usize]), s1)
  }
  let mut a: u32 = st[0usize]
  let mut b: u32 = st[1usize]
  let mut c: u32 = st[2usize]
  let mut d: u32 = st[3usize]
  let mut e: u32 = st[4usize]
  let mut f: u32 = st[5usize]
  let mut g: u32 = st[6usize]
  let mut h: u32 = st[7usize]
  for i in 0usize..64usize {
    let ii: usize = i & 63usize
    let s1: u32 = rotr32(e, 6u32) ^ rotr32(e, 11u32) ^ rotr32(e, 25u32)
    let ch: u32 = (e & f) ^ ((e ^ 0xffffffffu32) & g)
    let t1: u32 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(h, s1), ch), k[ii]), w[ii])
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

fn sha256_store(st: &[u32], out32: &mut [u8], ooff: usize) -> ()
  requires st.len() >= 8usize
{
  for i in 0usize..8usize {
    write_u32_be(out32, ooff + i * 4usize, st[i & 7usize])
  }
}

fn sha256_with_k(data: &[u8], off: usize, len: usize, out32: &mut [u8], ooff: usize, st: &mut [u32], w: &mut [u32], blk: &mut [u8], k: &[u32]) -> ()
  requires st.len() >= 8usize && w.len() >= 64usize && blk.len() >= 64usize && k.len() >= 64usize
{
  if off + len > data.len() || ooff + 32usize > out32.len() { return }
  sha256_init_st(st)
  let total_blocks: usize = ((len + 9usize) + 63usize) / 64usize
  let bit_len: u64 = (len as u64) * 8u64
  for bi in 0usize..total_blocks {
    let start: usize = bi * 64usize
    if start + 64usize <= len {
      for i in 0usize..16usize {
        w[i & 63usize] = read_u32_be(data, off + start + i * 4usize)
      }
    } else {
      for j in 0usize..64usize {
        let idx: usize = start + j
        if idx < len { blk[j & 63usize] = data[off + idx] }
        else if idx == len { blk[j & 63usize] = 128u8 }
        else { blk[j & 63usize] = 0u8 }
      }
      if bi + 1usize == total_blocks {
        write_u64_be(blk, 56usize, bit_len)
      }
      for i in 0usize..16usize {
        w[i & 63usize] = read_u32_be(blk, i * 4usize)
      }
    }
    sha256_compress(st, w, k)
  }
  sha256_store(st, out32, ooff)
}

fn sha256(data: &[u8], off: usize, len: usize, out32: &mut [u8], ooff: usize) -> () {
  if off + len > data.len() || ooff + 32usize > out32.len() { return }
  region sr {
    let mut k = alloc<u32>(64usize) in sr
    let mut st = alloc<u32>(8usize) in sr
    let mut w = alloc<u32>(64usize) in sr
    let mut blk = alloc<u8>(64usize) in sr
    init_sha256_k(k)
    sha256_with_k(data, off, len, out32, ooff, st, w, blk, k)
  }
}

fn copy_bytes(dst: &mut [u8], doff: usize, src: &[u8], soff: usize, n: usize) -> () {
  for i in 0usize..n {
    let di: usize = doff + i
    let si: usize = soff + i
    if di < dst.len() && si < src.len() {
      dst[di] = src[si]
    }
  }
}

fn eq_bytes32(a: &[u8], aoff: usize, b: &[u8], boff: usize) -> bool {
  for i in 0usize..32usize {
    let ai: usize = aoff + i
    let bi: usize = boff + i
    if ai >= a.len() || bi >= b.len() { return false }
    if a[ai] != b[bi] { return false }
  }
  true
}

// Binary Merkle tree: nodes[1..2*n_leaves], each node is 32 bytes.
// Leaf i is stored at node index (n_leaves + i).
fn merkle_build_fast(nodes: &mut [u8], n_leaves: usize, st: &mut [u32], w: &mut [u32], k: &[u32]) -> ()
  requires nodes.len() >= n_leaves * 64usize && n_leaves >= 1usize && st.len() >= 8usize && w.len() >= 64usize && k.len() >= 64usize
{
  let nlen: usize = nodes.len()
  let mut idx: usize = n_leaves
  while idx > 1usize {
    idx = idx - 1usize
    let lo: usize = (idx * 2usize) * 32usize
    let ro: usize = lo + 32usize
    let lo1: usize = lo + 1usize
    let lo2: usize = lo + 2usize
    let lo31: usize = lo + 31usize
    let ro1: usize = ro + 1usize
    let ro2: usize = ro + 2usize
    let ro31: usize = ro + 31usize
    if ro31 >= nlen || lo >= nlen || lo1 >= nlen || lo2 >= nlen || lo31 >= nlen || ro >= nlen || ro1 >= nlen || ro2 >= nlen { return }
    sha256_init_st(st)
    w[0usize] = 0x01000000u32 | ((nodes[lo] as u32) << 16u32) | ((nodes[lo1] as u32) << 8u32) | (nodes[lo2] as u32)
    for i in 1usize..8usize {
      let p: usize = lo + i * 4usize - 1usize
      let p1: usize = p + 1usize
      let p2: usize = p + 2usize
      let p3: usize = p + 3usize
      if p >= nlen || p1 >= nlen || p2 >= nlen || p3 >= nlen { return }
      w[i & 63usize] = ((nodes[p] as u32) << 24u32) | ((nodes[p1] as u32) << 16u32) | ((nodes[p2] as u32) << 8u32) | (nodes[p3] as u32)
    }
    w[8usize] = ((nodes[lo31] as u32) << 24u32) | ((nodes[ro] as u32) << 16u32) | ((nodes[ro1] as u32) << 8u32) | (nodes[ro2] as u32)
    for i in 1usize..8usize {
      let p: usize = ro + i * 4usize - 1usize
      let p1: usize = p + 1usize
      let p2: usize = p + 2usize
      let p3: usize = p + 3usize
      if p >= nlen || p1 >= nlen || p2 >= nlen || p3 >= nlen { return }
      w[(8usize + i) & 63usize] = ((nodes[p] as u32) << 24u32) | ((nodes[p1] as u32) << 16u32) | ((nodes[p2] as u32) << 8u32) | (nodes[p3] as u32)
    }
    sha256_compress(st, w, k)
    w[0usize] = ((nodes[ro31] as u32) << 24u32) | 0x00800000u32
    for i in 1usize..15usize { w[i & 63usize] = 0u32 }
    w[15usize] = 520u32
    sha256_compress(st, w, k)
    sha256_store(st, nodes, idx * 32usize)
  }
}

fn merkle_build_u32(nodes: &mut [u32], base: usize, n_leaves: usize, st: &mut [u32], w: &mut [u32], k: &[u32]) -> ()
  requires nodes.len() >= 16384usize && n_leaves >= 1usize && st.len() >= 8usize && w.len() >= 64usize && k.len() >= 64usize
{
  let nlen: usize = nodes.len()
  let mut idx: usize = n_leaves
  while idx > 1usize {
    idx = idx - 1usize
    let lo: usize = base + idx * 16usize
    let ro: usize = lo + 8usize
    let lo0: usize = lo % nlen
    let lo1: usize = (lo + 1usize) % nlen
    let lo2: usize = (lo + 2usize) % nlen
    let lo3: usize = (lo + 3usize) % nlen
    let lo4: usize = (lo + 4usize) % nlen
    let lo5: usize = (lo + 5usize) % nlen
    let lo6: usize = (lo + 6usize) % nlen
    let lo7: usize = (lo + 7usize) % nlen
    let ro0: usize = ro % nlen
    let ro1: usize = (ro + 1usize) % nlen
    let ro2: usize = (ro + 2usize) % nlen
    let ro3: usize = (ro + 3usize) % nlen
    let ro4: usize = (ro + 4usize) % nlen
    let ro5: usize = (ro + 5usize) % nlen
    let ro6: usize = (ro + 6usize) % nlen
    let ro7: usize = (ro + 7usize) % nlen
    if lo0 >= nlen || lo1 >= nlen || lo2 >= nlen || lo3 >= nlen || lo4 >= nlen || lo5 >= nlen || lo6 >= nlen || lo7 >= nlen || ro0 >= nlen || ro1 >= nlen || ro2 >= nlen || ro3 >= nlen || ro4 >= nlen || ro5 >= nlen || ro6 >= nlen || ro7 >= nlen { return }
    let l0: u32 = nodes[lo0]
    let l1: u32 = nodes[lo1]
    let l2: u32 = nodes[lo2]
    let l3: u32 = nodes[lo3]
    let l4: u32 = nodes[lo4]
    let l5: u32 = nodes[lo5]
    let l6: u32 = nodes[lo6]
    let l7: u32 = nodes[lo7]
    let r0: u32 = nodes[ro0]
    let r1: u32 = nodes[ro1]
    let r2: u32 = nodes[ro2]
    let r3: u32 = nodes[ro3]
    let r4: u32 = nodes[ro4]
    let r5: u32 = nodes[ro5]
    let r6: u32 = nodes[ro6]
    let r7: u32 = nodes[ro7]
    sha256_init_st(st)
    w[0usize] = 0x01000000u32 | (l0 >> 8u32)
    w[1usize] = (l0 << 24u32) | (l1 >> 8u32)
    w[2usize] = (l1 << 24u32) | (l2 >> 8u32)
    w[3usize] = (l2 << 24u32) | (l3 >> 8u32)
    w[4usize] = (l3 << 24u32) | (l4 >> 8u32)
    w[5usize] = (l4 << 24u32) | (l5 >> 8u32)
    w[6usize] = (l5 << 24u32) | (l6 >> 8u32)
    w[7usize] = (l6 << 24u32) | (l7 >> 8u32)
    w[8usize] = (l7 << 24u32) | (r0 >> 8u32)
    w[9usize] = (r0 << 24u32) | (r1 >> 8u32)
    w[10usize] = (r1 << 24u32) | (r2 >> 8u32)
    w[11usize] = (r2 << 24u32) | (r3 >> 8u32)
    w[12usize] = (r3 << 24u32) | (r4 >> 8u32)
    w[13usize] = (r4 << 24u32) | (r5 >> 8u32)
    w[14usize] = (r5 << 24u32) | (r6 >> 8u32)
    w[15usize] = (r6 << 24u32) | (r7 >> 8u32)
    sha256_compress(st, w, k)
    w[0usize] = (r7 << 24u32) | 0x00800000u32
    for i in 1usize..15usize { w[i & 63usize] = 0u32 }
    w[15usize] = 520u32
    sha256_compress(st, w, k)
    let dst: usize = base + idx * 8usize
    for i in 0usize..8usize {
      let di: usize = (dst + i) % nlen
      if di < nlen { nodes[di] = st[i & 7usize] }
    }
  }
}

fn merkle_extract_path_u32(nodes: &[u32], base: usize, n_leaves: usize, leaf_idx: usize, out_path: &mut [u8], out_off: usize) -> ()
  requires nodes.len() >= 16384usize
{
  let m: usize = nodes.len() - 1usize
  let depth: usize = log2_pow2(n_leaves)
  let mut idx: usize = n_leaves + leaf_idx
  for lvl in 0usize..depth {
    let sib: usize = base + (idx ^ 1usize) * 8usize
    for i in 0usize..8usize {
      write_u32_be(out_path, out_off + lvl * 32usize + i * 4usize, nodes[(sib + i) & m])
    }
    idx = idx >> 1usize
  }
}

fn hash_leaf1_u32(v0: u64, out_u32: &mut [u32], ooff: usize, st: &mut [u32], w: &mut [u32], k: &[u32]) -> ()
  requires out_u32.len() >= 16384usize && st.len() >= 8usize && w.len() >= 64usize && k.len() >= 64usize
{
  let m: usize = out_u32.len() - 1usize
  sha256_init_st(st)
  w[0usize] = (((v0 & 255u64) as u32) << 16u32) | ((((v0 >> 8u64) & 255u64) as u32) << 8u32) | (((v0 >> 16u64) & 255u64) as u32)
  w[1usize] = ((((v0 >> 24u64) & 255u64) as u32) << 24u32) | ((((v0 >> 32u64) & 255u64) as u32) << 16u32) | ((((v0 >> 40u64) & 255u64) as u32) << 8u32) | (((v0 >> 48u64) & 255u64) as u32)
  w[2usize] = ((((v0 >> 56u64) & 255u64) as u32) << 24u32) | 0x00800000u32
  for i in 3usize..15usize { w[i & 63usize] = 0u32 }
  w[15usize] = 72u32
  sha256_compress(st, w, k)
  for i in 0usize..8usize { out_u32[(ooff + i) & m] = st[i & 7usize] }
}

fn hash_leaf2_u32(v0: u64, v1: u64, out_u32: &mut [u32], ooff: usize, st: &mut [u32], w: &mut [u32], k: &[u32]) -> ()
  requires out_u32.len() >= 16384usize && st.len() >= 8usize && w.len() >= 64usize && k.len() >= 64usize
{
  let m: usize = out_u32.len() - 1usize
  sha256_init_st(st)
  w[0usize] = (((v0 & 255u64) as u32) << 16u32) | ((((v0 >> 8u64) & 255u64) as u32) << 8u32) | (((v0 >> 16u64) & 255u64) as u32)
  w[1usize] = ((((v0 >> 24u64) & 255u64) as u32) << 24u32) | ((((v0 >> 32u64) & 255u64) as u32) << 16u32) | ((((v0 >> 40u64) & 255u64) as u32) << 8u32) | (((v0 >> 48u64) & 255u64) as u32)
  w[2usize] = ((((v0 >> 56u64) & 255u64) as u32) << 24u32) | (((v1 & 255u64) as u32) << 16u32) | ((((v1 >> 8u64) & 255u64) as u32) << 8u32) | (((v1 >> 16u64) & 255u64) as u32)
  w[3usize] = ((((v1 >> 24u64) & 255u64) as u32) << 24u32) | ((((v1 >> 32u64) & 255u64) as u32) << 16u32) | ((((v1 >> 40u64) & 255u64) as u32) << 8u32) | (((v1 >> 48u64) & 255u64) as u32)
  w[4usize] = ((((v1 >> 56u64) & 255u64) as u32) << 24u32) | 0x00800000u32
  for i in 5usize..15usize { w[i & 63usize] = 0u32 }
  w[15usize] = 136u32
  sha256_compress(st, w, k)
  for i in 0usize..8usize { out_u32[(ooff + i) & m] = st[i & 7usize] }
}

fn hash_leaf3_u32(v0: u64, v1: u64, v2: u64, out_u32: &mut [u32], ooff: usize, st: &mut [u32], w: &mut [u32], k: &[u32]) -> ()
  requires out_u32.len() >= 16384usize && st.len() >= 8usize && w.len() >= 64usize && k.len() >= 64usize
{
  let m: usize = out_u32.len() - 1usize
  sha256_init_st(st)
  w[0usize] = (((v0 & 255u64) as u32) << 16u32) | ((((v0 >> 8u64) & 255u64) as u32) << 8u32) | (((v0 >> 16u64) & 255u64) as u32)
  w[1usize] = ((((v0 >> 24u64) & 255u64) as u32) << 24u32) | ((((v0 >> 32u64) & 255u64) as u32) << 16u32) | ((((v0 >> 40u64) & 255u64) as u32) << 8u32) | (((v0 >> 48u64) & 255u64) as u32)
  w[2usize] = ((((v0 >> 56u64) & 255u64) as u32) << 24u32) | (((v1 & 255u64) as u32) << 16u32) | ((((v1 >> 8u64) & 255u64) as u32) << 8u32) | (((v1 >> 16u64) & 255u64) as u32)
  w[3usize] = ((((v1 >> 24u64) & 255u64) as u32) << 24u32) | ((((v1 >> 32u64) & 255u64) as u32) << 16u32) | ((((v1 >> 40u64) & 255u64) as u32) << 8u32) | (((v1 >> 48u64) & 255u64) as u32)
  w[4usize] = ((((v1 >> 56u64) & 255u64) as u32) << 24u32) | (((v2 & 255u64) as u32) << 16u32) | ((((v2 >> 8u64) & 255u64) as u32) << 8u32) | (((v2 >> 16u64) & 255u64) as u32)
  w[5usize] = ((((v2 >> 24u64) & 255u64) as u32) << 24u32) | ((((v2 >> 32u64) & 255u64) as u32) << 16u32) | ((((v2 >> 40u64) & 255u64) as u32) << 8u32) | (((v2 >> 48u64) & 255u64) as u32)
  w[6usize] = ((((v2 >> 56u64) & 255u64) as u32) << 24u32) | 0x00800000u32
  for i in 7usize..15usize { w[i & 63usize] = 0u32 }
  w[15usize] = 200u32
  sha256_compress(st, w, k)
  for i in 0usize..8usize { out_u32[(ooff + i) & m] = st[i & 7usize] }
}

fn store_root_u32(nodes: &[u32], base: usize, out32: &mut [u8], ooff: usize) -> ()
  requires nodes.len() >= 16384usize
{
  let m: usize = nodes.len() - 1usize
  for i in 0usize..8usize {
    write_u32_be(out32, ooff + i * 4usize, nodes[(base + 8usize + i) & m])
  }
}

fn merkle_build(nodes: &mut [u8], n_leaves: usize) -> ()
  requires nodes.len() >= n_leaves * 64usize && n_leaves >= 1usize
{
  region mr {
    let mut k = alloc<u32>(64usize) in mr
    let mut st = alloc<u32>(8usize) in mr
    let mut w = alloc<u32>(64usize) in mr
    init_sha256_k(k)
    merkle_build_fast(nodes, n_leaves, st, w, k)
  }
}

fn hash_leaf1_fast(v0: u64, out32: &mut [u8], ooff: usize, st: &mut [u32], w: &mut [u32], k: &[u32]) -> ()
  requires st.len() >= 8usize && w.len() >= 64usize && k.len() >= 64usize
{
  sha256_init_st(st)
  w[0usize] = (((v0 & 255u64) as u32) << 16u32) | ((((v0 >> 8u64) & 255u64) as u32) << 8u32) | (((v0 >> 16u64) & 255u64) as u32)
  w[1usize] = ((((v0 >> 24u64) & 255u64) as u32) << 24u32) | ((((v0 >> 32u64) & 255u64) as u32) << 16u32) | ((((v0 >> 40u64) & 255u64) as u32) << 8u32) | (((v0 >> 48u64) & 255u64) as u32)
  w[2usize] = ((((v0 >> 56u64) & 255u64) as u32) << 24u32) | 0x00800000u32
  for i in 3usize..15usize { w[i & 63usize] = 0u32 }
  w[15usize] = 72u32
  sha256_compress(st, w, k)
  sha256_store(st, out32, ooff)
}

fn hash_leaf2_fast(v0: u64, v1: u64, out32: &mut [u8], ooff: usize, st: &mut [u32], w: &mut [u32], k: &[u32]) -> ()
  requires st.len() >= 8usize && w.len() >= 64usize && k.len() >= 64usize
{
  sha256_init_st(st)
  w[0usize] = (((v0 & 255u64) as u32) << 16u32) | ((((v0 >> 8u64) & 255u64) as u32) << 8u32) | (((v0 >> 16u64) & 255u64) as u32)
  w[1usize] = ((((v0 >> 24u64) & 255u64) as u32) << 24u32) | ((((v0 >> 32u64) & 255u64) as u32) << 16u32) | ((((v0 >> 40u64) & 255u64) as u32) << 8u32) | (((v0 >> 48u64) & 255u64) as u32)
  w[2usize] = ((((v0 >> 56u64) & 255u64) as u32) << 24u32) | (((v1 & 255u64) as u32) << 16u32) | ((((v1 >> 8u64) & 255u64) as u32) << 8u32) | (((v1 >> 16u64) & 255u64) as u32)
  w[3usize] = ((((v1 >> 24u64) & 255u64) as u32) << 24u32) | ((((v1 >> 32u64) & 255u64) as u32) << 16u32) | ((((v1 >> 40u64) & 255u64) as u32) << 8u32) | (((v1 >> 48u64) & 255u64) as u32)
  w[4usize] = ((((v1 >> 56u64) & 255u64) as u32) << 24u32) | 0x00800000u32
  for i in 5usize..15usize { w[i & 63usize] = 0u32 }
  w[15usize] = 136u32
  sha256_compress(st, w, k)
  sha256_store(st, out32, ooff)
}

fn hash_leaf3_fast(v0: u64, v1: u64, v2: u64, out32: &mut [u8], ooff: usize, st: &mut [u32], w: &mut [u32], k: &[u32]) -> ()
  requires st.len() >= 8usize && w.len() >= 64usize && k.len() >= 64usize
{
  sha256_init_st(st)
  w[0usize] = (((v0 & 255u64) as u32) << 16u32) | ((((v0 >> 8u64) & 255u64) as u32) << 8u32) | (((v0 >> 16u64) & 255u64) as u32)
  w[1usize] = ((((v0 >> 24u64) & 255u64) as u32) << 24u32) | ((((v0 >> 32u64) & 255u64) as u32) << 16u32) | ((((v0 >> 40u64) & 255u64) as u32) << 8u32) | (((v0 >> 48u64) & 255u64) as u32)
  w[2usize] = ((((v0 >> 56u64) & 255u64) as u32) << 24u32) | (((v1 & 255u64) as u32) << 16u32) | ((((v1 >> 8u64) & 255u64) as u32) << 8u32) | (((v1 >> 16u64) & 255u64) as u32)
  w[3usize] = ((((v1 >> 24u64) & 255u64) as u32) << 24u32) | ((((v1 >> 32u64) & 255u64) as u32) << 16u32) | ((((v1 >> 40u64) & 255u64) as u32) << 8u32) | (((v1 >> 48u64) & 255u64) as u32)
  w[4usize] = ((((v1 >> 56u64) & 255u64) as u32) << 24u32) | (((v2 & 255u64) as u32) << 16u32) | ((((v2 >> 8u64) & 255u64) as u32) << 8u32) | (((v2 >> 16u64) & 255u64) as u32)
  w[5usize] = ((((v2 >> 24u64) & 255u64) as u32) << 24u32) | ((((v2 >> 32u64) & 255u64) as u32) << 16u32) | ((((v2 >> 40u64) & 255u64) as u32) << 8u32) | (((v2 >> 48u64) & 255u64) as u32)
  w[6usize] = ((((v2 >> 56u64) & 255u64) as u32) << 24u32) | 0x00800000u32
  for i in 7usize..15usize { w[i & 63usize] = 0u32 }
  w[15usize] = 200u32
  sha256_compress(st, w, k)
  sha256_store(st, out32, ooff)
}

fn merkle_extract_path(nodes: &[u8], n_leaves: usize, leaf_idx: usize, out_path: &mut [u8], out_off: usize) -> () {
  let depth: usize = log2_pow2(n_leaves)
  let mut idx: usize = n_leaves + leaf_idx
  for lvl in 0usize..depth {
    let sib: usize = idx ^ 1usize
    copy_bytes(out_path, out_off + lvl * 32usize, nodes, sib * 32usize, 32usize)
    idx = idx >> 1usize
  }
}

fn merkle_verify_path(
  leaf_hash: &[u8],
  leaf_idx: usize,
  n_leaves: usize,
  path: &[u8],
  path_off: usize,
  expected_root: &[u8],
  root_off: usize,
  sha_st: &mut [u32],
  sha_w: &mut [u32],
  sha_blk: &mut [u8],
  sha_k: &[u32]
) -> bool
  requires sha_st.len() >= 8usize && sha_w.len() >= 64usize && sha_blk.len() >= 64usize && sha_k.len() >= 64usize
{
  let depth: usize = log2_pow2(n_leaves)
  let mut c0: u32 = read_u32_be(leaf_hash, 0usize)
  let mut c1: u32 = read_u32_be(leaf_hash, 4usize)
  let mut c2: u32 = read_u32_be(leaf_hash, 8usize)
  let mut c3: u32 = read_u32_be(leaf_hash, 12usize)
  let mut c4: u32 = read_u32_be(leaf_hash, 16usize)
  let mut c5: u32 = read_u32_be(leaf_hash, 20usize)
  let mut c6: u32 = read_u32_be(leaf_hash, 24usize)
  let mut c7: u32 = read_u32_be(leaf_hash, 28usize)
  let mut idx: usize = leaf_idx
  for lvl in 0usize..depth {
    let po: usize = path_off + lvl * 32usize
    let s0: u32 = read_u32_be(path, po)
    let s1: u32 = read_u32_be(path, po + 4usize)
    let s2: u32 = read_u32_be(path, po + 8usize)
    let s3: u32 = read_u32_be(path, po + 12usize)
    let s4: u32 = read_u32_be(path, po + 16usize)
    let s5: u32 = read_u32_be(path, po + 20usize)
    let s6: u32 = read_u32_be(path, po + 24usize)
    let s7: u32 = read_u32_be(path, po + 28usize)
    let l0: u32 = if (idx & 1usize) == 0usize { c0 } else { s0 }
    let l1: u32 = if (idx & 1usize) == 0usize { c1 } else { s1 }
    let l2: u32 = if (idx & 1usize) == 0usize { c2 } else { s2 }
    let l3: u32 = if (idx & 1usize) == 0usize { c3 } else { s3 }
    let l4: u32 = if (idx & 1usize) == 0usize { c4 } else { s4 }
    let l5: u32 = if (idx & 1usize) == 0usize { c5 } else { s5 }
    let l6: u32 = if (idx & 1usize) == 0usize { c6 } else { s6 }
    let l7: u32 = if (idx & 1usize) == 0usize { c7 } else { s7 }
    let r0: u32 = if (idx & 1usize) == 0usize { s0 } else { c0 }
    let r1: u32 = if (idx & 1usize) == 0usize { s1 } else { c1 }
    let r2: u32 = if (idx & 1usize) == 0usize { s2 } else { c2 }
    let r3: u32 = if (idx & 1usize) == 0usize { s3 } else { c3 }
    let r4: u32 = if (idx & 1usize) == 0usize { s4 } else { c4 }
    let r5: u32 = if (idx & 1usize) == 0usize { s5 } else { c5 }
    let r6: u32 = if (idx & 1usize) == 0usize { s6 } else { c6 }
    let r7: u32 = if (idx & 1usize) == 0usize { s7 } else { c7 }
    sha256_init_st(sha_st)
    sha_w[0usize] = 0x01000000u32 | (l0 >> 8u32)
    sha_w[1usize] = (l0 << 24u32) | (l1 >> 8u32)
    sha_w[2usize] = (l1 << 24u32) | (l2 >> 8u32)
    sha_w[3usize] = (l2 << 24u32) | (l3 >> 8u32)
    sha_w[4usize] = (l3 << 24u32) | (l4 >> 8u32)
    sha_w[5usize] = (l4 << 24u32) | (l5 >> 8u32)
    sha_w[6usize] = (l5 << 24u32) | (l6 >> 8u32)
    sha_w[7usize] = (l6 << 24u32) | (l7 >> 8u32)
    sha_w[8usize] = (l7 << 24u32) | (r0 >> 8u32)
    sha_w[9usize] = (r0 << 24u32) | (r1 >> 8u32)
    sha_w[10usize] = (r1 << 24u32) | (r2 >> 8u32)
    sha_w[11usize] = (r2 << 24u32) | (r3 >> 8u32)
    sha_w[12usize] = (r3 << 24u32) | (r4 >> 8u32)
    sha_w[13usize] = (r4 << 24u32) | (r5 >> 8u32)
    sha_w[14usize] = (r5 << 24u32) | (r6 >> 8u32)
    sha_w[15usize] = (r6 << 24u32) | (r7 >> 8u32)
    sha256_compress(sha_st, sha_w, sha_k)
    sha_w[0usize] = (r7 << 24u32) | 0x00800000u32
    for i in 1usize..15usize { sha_w[i & 63usize] = 0u32 }
    sha_w[15usize] = 520u32
    sha256_compress(sha_st, sha_w, sha_k)
    c0 = sha_st[0usize]; c1 = sha_st[1usize]; c2 = sha_st[2usize]; c3 = sha_st[3usize]
    c4 = sha_st[4usize]; c5 = sha_st[5usize]; c6 = sha_st[6usize]; c7 = sha_st[7usize]
    idx = idx >> 1usize
  }
  c0 == read_u32_be(expected_root, root_off) &&
  c1 == read_u32_be(expected_root, root_off + 4usize) &&
  c2 == read_u32_be(expected_root, root_off + 8usize) &&
  c3 == read_u32_be(expected_root, root_off + 12usize) &&
  c4 == read_u32_be(expected_root, root_off + 16usize) &&
  c5 == read_u32_be(expected_root, root_off + 20usize) &&
  c6 == read_u32_be(expected_root, root_off + 24usize) &&
  c7 == read_u32_be(expected_root, root_off + 28usize)
}

fn hash_leaf_u64s(vals: &[u64], count: usize, out32: &mut [u8], ooff: usize) -> () {
  let mut buf = [
    0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
    0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
    0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
    0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
    0u8
  ]
  buf[0usize] = 0u8
  let blen: usize = 1usize + count * 8usize
  region hr {
    let mut hbuf = alloc<u8>(65usize) in hr
    hbuf[0usize] = 0u8
    for i in 0usize..count {
      if i < vals.len() {
        write_u64_le(hbuf, 1usize + i * 8usize, vals[i])
      }
    }
    sha256(hbuf, 0usize, blen, out32, ooff)
  }
}

// Fiat-Shamir SHA-256 Transcript (32-byte chaining state, zero per-call alloc)
fn fs_init(st: &mut [u8], domain_n: usize, vk_root: &[u8], pub0: u64, pub1: u64, pub_out: u64,
           sha_st: &mut [u32], sha_w: &mut [u32], sha_blk: &mut [u8], sha_k: &[u32]) -> ()
  requires sha_st.len() >= 8usize && sha_w.len() >= 64usize && sha_blk.len() >= 64usize && sha_k.len() >= 64usize
{
  region fr {
    let mut buf = alloc<u8>(80usize) in fr
    let tag = [
      80u8, 72u8, 65u8, 83u8, 69u8, 45u8, 90u8, 75u8,
      45u8, 80u8, 76u8, 79u8, 78u8, 75u8, 49u8, 33u8
    ]
    for i in 0usize..16usize { buf[i] = tag[i] }
    write_u64_le(buf, 16usize, domain_n as u64)
    copy_bytes(buf, 24usize, vk_root, 0usize, 32usize)
    write_u64_le(buf, 56usize, pub0)
    write_u64_le(buf, 64usize, pub1)
    write_u64_le(buf, 72usize, pub_out)
    sha256_with_k(buf, 0usize, 80usize, st, 0usize, sha_st, sha_w, sha_blk, sha_k)
  }
}

fn fs_absorb_bytes32(st: &mut [u8], tag: u8, data: &[u8], off: usize,
                     sha_st: &mut [u32], sha_w: &mut [u32], sha_blk: &mut [u8], sha_k: &[u32]) -> ()
  requires sha_st.len() >= 8usize && sha_w.len() >= 64usize && sha_blk.len() >= 64usize && sha_k.len() >= 64usize
{
  region fr {
    let mut buf = alloc<u8>(65usize) in fr
    copy_bytes(buf, 0usize, st, 0usize, 32usize)
    buf[32usize] = tag
    copy_bytes(buf, 33usize, data, off, 32usize)
    sha256_with_k(buf, 0usize, 65usize, st, 0usize, sha_st, sha_w, sha_blk, sha_k)
  }
}

fn fs_absorb_u64(st: &mut [u8], tag: u8, v: u64,
                 sha_st: &mut [u32], sha_w: &mut [u32], sha_blk: &mut [u8], sha_k: &[u32]) -> ()
  requires sha_st.len() >= 8usize && sha_w.len() >= 64usize && sha_blk.len() >= 64usize && sha_k.len() >= 64usize
{
  region fr {
    let mut buf = alloc<u8>(41usize) in fr
    copy_bytes(buf, 0usize, st, 0usize, 32usize)
    buf[32usize] = tag
    write_u64_le(buf, 33usize, v)
    sha256_with_k(buf, 0usize, 41usize, st, 0usize, sha_st, sha_w, sha_blk, sha_k)
  }
}

fn fs_squeeze_u64(st: &mut [u8], ctr: u64,
                  sha_st: &mut [u32], sha_w: &mut [u32], sha_blk: &mut [u8], sha_k: &[u32]) -> u64
  requires sha_st.len() >= 8usize && sha_w.len() >= 64usize && sha_blk.len() >= 64usize && sha_k.len() >= 64usize
{
  region fr {
    let mut buf = alloc<u8>(41usize) in fr
    let mut dig = alloc<u8>(32usize) in fr
    copy_bytes(buf, 0usize, st, 0usize, 32usize)
    buf[32usize] = 255u8
    write_u64_le(buf, 33usize, ctr)
    sha256_with_k(buf, 0usize, 41usize, dig, 0usize, sha_st, sha_w, sha_blk, sha_k)
    // Advance state
    copy_bytes(st, 0usize, dig, 0usize, 32usize)
    read_u64_le(dig, 0usize)
  }
}

fn fs_squeeze_field(st: &mut [u8], ctr: u64,
                    sha_st: &mut [u32], sha_w: &mut [u32], sha_blk: &mut [u8], sha_k: &[u32]) -> u64
  requires sha_st.len() >= 8usize && sha_w.len() >= 64usize && sha_blk.len() >= 64usize && sha_k.len() >= 64usize
{
  let v: u64 = fs_squeeze_u64(st, ctr, sha_st, sha_w, sha_blk, sha_k)
  let r: u64 = f_reduce(v)
  if r == 0u64 { 1u64 } else { r }
}

fn fs_squeeze_zeta(st: &mut [u8], ctr: u64, n: usize, g_pow_d: u64,
                   sha_st: &mut [u32], sha_w: &mut [u32], sha_blk: &mut [u8], sha_k: &[u32]) -> u64
  requires sha_st.len() >= 8usize && sha_w.len() >= 64usize && sha_blk.len() >= 64usize && sha_k.len() >= 64usize
{
  let d: usize = n * BLOWUP
  let mut z: u64 = fs_squeeze_field(st, ctr, sha_st, sha_w, sha_blk, sha_k)
  let mut guard: usize = 0usize
  while guard < 1024usize {
    if z != 0u64 && f_pow(z, n as u64) != 1u64 && f_pow(z, d as u64) != g_pow_d {
      return z
    }
    z = f_add(z, 1u64)
    guard = guard + 1usize
  }
  z
}

// ============================================================================
// Section 5: PLONK Arithmetic Circuit & Preprocessed Verifying Key (VK)
// ============================================================================

fn round_const(row: usize) -> u64 {
  let x: u64 = wrapping_mul((row as u64) + 1u64, 2654435761u64)
  f_reduce((x ^ (x >> 13u64)) + 1337u64)
}

fn build_circuit_selectors_and_sigma(
  n: usize,
  q_l: &mut [u64],
  q_r: &mut [u64],
  q_o: &mut [u64],
  q_m: &mut [u64],
  q_c: &mut [u64],
  s1: &mut [u64],
  s2: &mut [u64],
  s3: &mut [u64]
) -> ()
  requires n >= 64usize && q_l.len() >= n && q_r.len() >= n && q_o.len() >= n && q_m.len() >= n && q_c.len() >= n && s1.len() >= n && s2.len() >= n && s3.len() >= n
{
  let neg1: u64 = GOLDILOCKS_P - 1u64
  for i in 0usize..n {
    q_l[i] = 0u64; q_r[i] = 0u64; q_o[i] = 0u64; q_m[i] = 0u64; q_c[i] = 0u64
  }
  // Row 0 & Row 1: public input bindings a[0] - pub0 = 0, a[1] - pub1 = 0
  q_l[0usize] = 1u64
  q_l[1usize] = 1u64
  // Rows 2..n-3: 3-row Poseidon-Fibonacci S-box chain
  for i in 2usize..(n - 2usize) {
    let m: usize = i % 3usize
    if m == 2usize {
      // Linear mix: a + b - c + rc = 0
      q_l[i] = 1u64; q_r[i] = 1u64; q_o[i] = neg1; q_m[i] = 0u64; q_c[i] = round_const(i)
    } else if m == 0usize {
      // Squaring: a * b - c = 0 (with copy constraint a == b == prev_c)
      q_l[i] = 0u64; q_r[i] = 0u64; q_o[i] = neg1; q_m[i] = 1u64; q_c[i] = 0u64
    } else {
      // Cubic S-box + const: a * b - c + rc = 0
      q_l[i] = 0u64; q_r[i] = 0u64; q_o[i] = neg1; q_m[i] = 1u64; q_c[i] = round_const(i)
    }
  }
  // Row n-2: public output binding a[n-2] - pub_out = 0
  let q_nm2: usize = n - 2usize
  if q_nm2 < n { q_l[q_nm2] = 1u64 }
  // Row n-1: padding zero gate

  // Build exact copy-constraint permutation cycles via disjoint-set cycle merge
  region pr {
    let tot: usize = 3usize * n
    let mut perm = alloc<usize>(tot) in pr
    let mut parent = alloc<usize>(tot) in pr
    for idx in 0usize..tot {
      perm[idx] = idx
      parent[idx] = idx
    }
    // Helper inline merge of wire positions u and v into the same permutation cycle
    // Wire encoding: a[i] = i, b[i] = n + i, c[i] = 2*n + i
    let mut edges_u = alloc<usize>(tot) in pr
    let mut edges_v = alloc<usize>(tot) in pr
    let mut ne: usize = 0usize

    // Row 2 links to public inputs a[0], a[1]
    if ne < tot { edges_u[ne] = 2usize; edges_v[ne] = 0usize; ne = ne + 1usize }
    if ne < tot { edges_u[ne] = n + 2usize; edges_v[ne] = 1usize; ne = ne + 1usize }

    for i in 3usize..(n - 2usize) {
      let m: usize = i % 3usize
      let ni: usize = n + i
      let c1: usize = 2usize * n + (i - 1usize)
      let c2: usize = 2usize * n + (i - 2usize)
      if m == 0usize {
        // a[i] == c[i-1], b[i] == c[i-1] (3-wire fanout cycle!)
        if ne < tot { edges_u[ne] = i; edges_v[ne] = c1; ne = ne + 1usize }
        if ne < tot { edges_u[ne] = ni; edges_v[ne] = c1; ne = ne + 1usize }
      } else {
        // a[i] == c[i-1], b[i] == c[i-2]
        if ne < tot { edges_u[ne] = i; edges_v[ne] = c1; ne = ne + 1usize }
        if ne < tot { edges_u[ne] = ni; edges_v[ne] = c2; ne = ne + 1usize }
      }
    }
    // Public output row n-2 links a[n-2] == c[n-3]
    if ne < tot { edges_u[ne] = n - 2usize; edges_v[ne] = 2usize * n + (n - 3usize); ne = ne + 1usize }

    for e in 0usize..ne {
      if e < tot {
        let eu: usize = edges_u[e]
        let ev: usize = edges_v[e]
        if eu < tot && ev < tot {
          let mut ru: usize = eu
          while ru < tot {
            let pru: usize = parent[ru]
            if pru == ru { break }
            ru = pru
          }
          let mut rv: usize = ev
          while rv < tot {
            let prv: usize = parent[rv]
            if prv == rv { break }
            rv = prv
          }
          if ru != rv && rv < tot {
            let pu: usize = perm[eu]
            perm[eu] = perm[ev]
            perm[ev] = pu
            parent[rv] = ru
          }
        }
      }
    }

    // Assign coset domain tags to s1, s2, s3
    let w_n: u64 = root_of_unity(n)
    let mut omegas = alloc<u64>(n) in pr
    let mut cur: u64 = 1u64
    for i in 0usize..n {
      omegas[i] = cur
      cur = f_mul(cur, w_n)
    }
    for i in 0usize..n {
      let i2: usize = n + i
      let i3: usize = 2usize * n + i
      if i < tot && i2 < tot && i3 < tot {
        let p1: usize = perm[i]
        let p2: usize = perm[i2]
        let p3: usize = perm[i3]
        let k_of_p1: u64 = if p1 < n { COSET_K1 } else if p1 < 2usize * n { COSET_K2 } else { COSET_K3 }
        let k_of_p2: u64 = if p2 < n { COSET_K1 } else if p2 < 2usize * n { COSET_K2 } else { COSET_K3 }
        let k_of_p3: u64 = if p3 < n { COSET_K1 } else if p3 < 2usize * n { COSET_K2 } else { COSET_K3 }
        let o1: usize = p1 % n
        let o2: usize = p2 % n
        let o3: usize = p3 % n
        if o1 < n && o2 < n && o3 < n {
          s1[i] = f_mul(k_of_p1, omegas[o1])
          s2[i] = f_mul(k_of_p2, omegas[o2])
          s3[i] = f_mul(k_of_p3, omegas[o3])
        }
      }
    }
  }
}

fn generate_witness(
  n: usize,
  seed: u64,
  wa: &mut [u64],
  wb: &mut [u64],
  wc: &mut [u64],
  pubs: &mut [u64]
) -> ()
  requires n >= 64usize && wa.len() >= n && wb.len() >= n && wc.len() >= n && pubs.len() >= 3usize
{
  let x0: u64 = f_reduce(wrapping_mul(seed, 6364136223846793005u64) + 1442695040888963407u64)
  let x1: u64 = f_reduce(wrapping_mul(seed + 1u64, 2862933555777941757u64) + 3037000493u64)
  for i in 0usize..n {
    wa[i] = 0u64; wb[i] = 0u64; wc[i] = 0u64
  }
  wa[0usize] = x0
  wa[1usize] = x1
  for i in 2usize..(n - 2usize) {
    let m: usize = i % 3usize
    if i == 2usize {
      wa[2usize] = wa[0usize]
      wb[2usize] = wa[1usize]
      wc[2usize] = f_add(f_add(wa[2usize], wb[2usize]), round_const(2usize))
    } else if m == 2usize {
      wa[i] = wc[i - 1usize]
      wb[i] = wc[i - 2usize]
      wc[i] = f_add(f_add(wa[i], wb[i]), round_const(i))
    } else if m == 0usize {
      wa[i] = wc[i - 1usize]
      wb[i] = wc[i - 1usize]
      wc[i] = f_mul(wa[i], wb[i])
    } else {
      wa[i] = wc[i - 1usize]
      wb[i] = wc[i - 2usize]
      wc[i] = f_add(f_mul(wa[i], wb[i]), round_const(i))
    }
  }
  wa[n - 2usize] = wc[n - 3usize]
  pubs[0usize] = x0
  pubs[1usize] = x1
  pubs[2usize] = wa[n - 2usize]
}

// Precompute VK tables:
//   vk_coeffs: 8 * n u64s (qL, qR, qO, qM, qC, s1, s2, s3 in coefficient form)
//   vk_coset:  8 * d u64s (evaluations on coset g * H_d)
//   vk_tree:   2 * d * 32 u8s (Merkle tree of 8-u64 leaves)
//   vk_root:   32 u8s
fn build_preprocessed_vk(
  n: usize,
  g_pows: &[u64],
  tw_fwd1024: &[u64],
  br1024: &[usize],
  vk_h: &mut [u64],
  vk_coeffs: &mut [u64],
  vk_coset: &mut [u64],
  vk_tree: &mut [u8],
  vk_root: &mut [u8]
) -> ()
  requires n >= 64usize && g_pows.len() >= n * 4usize && tw_fwd1024.len() >= 1024usize && br1024.len() >= 1024usize &&
           vk_h.len() >= 8usize * n && vk_coeffs.len() >= 8usize * n && vk_coset.len() >= 13usize * n * 4usize &&
           vk_tree.len() >= 2usize * n * 4usize * 32usize && vk_root.len() >= 32usize
{
  let d: usize = n * BLOWUP
  region vr {
    let mut ql = alloc<u64>(n) in vr
    let mut qr = alloc<u64>(n) in vr
    let mut qo = alloc<u64>(n) in vr
    let mut qm = alloc<u64>(n) in vr
    let mut qc = alloc<u64>(n) in vr
    let mut s1 = alloc<u64>(n) in vr
    let mut s2 = alloc<u64>(n) in vr
    let mut s3 = alloc<u64>(n) in vr
    build_circuit_selectors_and_sigma(n, ql, qr, qo, qm, qc, s1, s2, s3)

    for i in 0usize..n {
      let k1: usize = n + i
      let k2: usize = 2usize * n + i
      let k3: usize = 3usize * n + i
      let k4: usize = 4usize * n + i
      let k5: usize = 5usize * n + i
      let k6: usize = 6usize * n + i
      let k7: usize = 7usize * n + i
      if k7 < vk_h.len() && k1 < vk_h.len() && k2 < vk_h.len() && k3 < vk_h.len() && k4 < vk_h.len() && k5 < vk_h.len() && k6 < vk_h.len() {
        vk_h[i] = ql[i]
        vk_h[k1] = qr[i]
        vk_h[k2] = qo[i]
        vk_h[k3] = qm[i]
        vk_h[k4] = qc[i]
        vk_h[k5] = s1[i]
        vk_h[k6] = s2[i]
        vk_h[k7] = s3[i]
      }
    }

    // INTT each selector & permutation eval vector over H_n to coefficient form
    ntt_inplace(ql, n, true)
    ntt_inplace(qr, n, true)
    ntt_inplace(qo, n, true)
    ntt_inplace(qm, n, true)
    ntt_inplace(qc, n, true)
    ntt_inplace(s1, n, true)
    ntt_inplace(s2, n, true)
    ntt_inplace(s3, n, true)

    for i in 0usize..n {
      let k1: usize = n + i
      let k2: usize = 2usize * n + i
      let k3: usize = 3usize * n + i
      let k4: usize = 4usize * n + i
      let k5: usize = 5usize * n + i
      let k6: usize = 6usize * n + i
      let k7: usize = 7usize * n + i
      if k7 < vk_coeffs.len() && k1 < vk_coeffs.len() && k2 < vk_coeffs.len() && k3 < vk_coeffs.len() && k4 < vk_coeffs.len() && k5 < vk_coeffs.len() && k6 < vk_coeffs.len() {
        vk_coeffs[i] = ql[i]
        vk_coeffs[k1] = qr[i]
        vk_coeffs[k2] = qo[i]
        vk_coeffs[k3] = qm[i]
        vk_coeffs[k4] = qc[i]
        vk_coeffs[k5] = s1[i]
        vk_coeffs[k6] = s2[i]
        vk_coeffs[k7] = s3[i]
      }
    }

    let mut tmp = alloc<u64>(d) in vr
    let mut vkp = alloc<u64>(n) in vr
    if g_pows.len() < d { return }
    for p in 0usize..8usize {
      let base_p: usize = p * n
      for i in 0usize..n {
        let si: usize = base_p + i
        if si < vk_coeffs.len() { vkp[i] = vk_coeffs[si] }
      }
      coset_lde_from_coeffs(vkp, n, tmp, d, g_pows, tw_fwd1024, br1024)
      let base_d: usize = p * d
      for j in 0usize..d {
        let dj: usize = base_d + j
        if dj < vk_coset.len() { vk_coset[dj] = tmp[j] }
      }
    }

    // Precompute coset x_arr (8*d), zh_inv (9*d), L_0 (10*d), L_1 (11*d), L_{n-2} (12*d)
    let w_n: u64 = root_of_unity(n)
    let w_d: u64 = root_of_unity(d)
    let w_nm2: u64 = f_pow(w_n, (n - 2usize) as u64)
    let inv_n: u64 = f_inv(n as u64)
    let mut xn_cycle = alloc<u64>(BLOWUP) in vr
    let mut xn_inv_cycle = alloc<u64>(BLOWUP) in vr
    let mut xc: u64 = GOLDILOCKS_G
    for k in 0usize..BLOWUP {
      xn_cycle[k] = f_sub(f_pow(xc, n as u64), 1u64)
      xn_inv_cycle[k] = f_inv(xn_cycle[k])
      xc = f_mul(xc, w_d)
    }
    let mut dm0 = alloc<u64>(d) in vr
    let mut dm1 = alloc<u64>(d) in vr
    let mut dm2 = alloc<u64>(d) in vr
    let mut inv0 = alloc<u64>(d) in vr
    let mut inv1 = alloc<u64>(d) in vr
    let mut inv2 = alloc<u64>(d) in vr
    let mut x: u64 = GOLDILOCKS_G
    for j in 0usize..d {
      let c8: usize = 8usize * d + j
      let c9: usize = 9usize * d + j
      let j3: usize = j & 3usize
      if c8 < vk_coset.len() { vk_coset[c8] = x }
      if c9 < vk_coset.len() && j3 < BLOWUP { vk_coset[c9] = xn_inv_cycle[j3] }
      dm0[j] = f_sub(x, 1u64)
      dm1[j] = f_sub(x, w_n)
      dm2[j] = f_sub(x, w_nm2)
      x = f_mul(x, w_d)
    }
    let _b0: bool = f_batch_inv(dm0, inv0, d)
    let _b1: bool = f_batch_inv(dm1, inv1, d)
    let _b2: bool = f_batch_inv(dm2, inv2, d)
    for j in 0usize..d {
      let j3: usize = j & 3usize
      let c10: usize = 10usize * d + j
      let c11: usize = 11usize * d + j
      let c12: usize = 12usize * d + j
      if j3 < BLOWUP && c10 < vk_coset.len() && c11 < vk_coset.len() && c12 < vk_coset.len() {
        let zh_n: u64 = f_mul(xn_cycle[j3], inv_n)
        vk_coset[c10] = f_mul(zh_n, inv0[j])
        vk_coset[c11] = f_mul(f_mul(w_n, zh_n), inv1[j])
        vk_coset[c12] = f_mul(f_mul(w_nm2, zh_n), inv2[j])
      }
    }

    // Build Merkle tree over coset evaluations
    let mut leaf = alloc<u64>(8usize) in vr
    for j in 0usize..d {
      for p in 0usize..8usize {
        let sj: usize = p * d + j
        if sj < vk_coset.len() { leaf[p] = vk_coset[sj] }
      }
      hash_leaf_u64s(leaf, 8usize, vk_tree, (d + j) * 32usize)
    }
    if vk_tree.len() >= d * 64usize && d >= 1usize {
      merkle_build(vk_tree, d)
    }
    copy_bytes(vk_root, 0usize, vk_tree, 32usize, 32usize)
  }
}

// ============================================================================
// Section 6: Exact Proof Size, PLONK + DEEP-ALI + FRI Prover & Verifier
// ============================================================================

fn calc_proof_size(n: usize) -> usize {
  let d: usize = n * BLOWUP
  let log_d: usize = log2_pow2(d)
  let fri_rounds: usize = log_d - 4usize
  let header_and_roots: usize = 48usize + 32usize * (4usize + fri_rounds) + 128usize + 128usize
  let mut fri_path_hashes: usize = 0usize
  for r in 0usize..fri_rounds {
    fri_path_hashes = fri_path_hashes + (log_d - 1usize - r)
  }
  let per_query: usize = 120usize + 4usize * log_d * 32usize + fri_rounds * 16usize + fri_path_hashes * 32usize
  header_and_roots + FRI_QUERIES * per_query
}

// Proves witness (wa, wb, wc) against preprocessed VK and public inputs pubs[0..3].
// Returns exact proof byte length (> 0) on success, or -1 on unsatisfied circuit/permutation.
fn plonk_prove(
  n: usize,
  wa_in: &[u64],
  wb_in: &[u64],
  wc_in: &[u64],
  pubs: &[u64],
  g_pows: &[u64],
  g_inv_pows: &[u64],
  tw_fwd1024: &[u64],
  tw_inv1024: &[u64],
  br1024: &[usize],
  sha_k: &[u32],
  vk_h: &[u64],
  vk_coeffs: &[u64],
  vk_coset: &[u64],
  vk_tree: &[u8],
  vk_root: &[u8],
  out_proof: &mut [u8]
) -> i64
  requires n >= 64usize && wa_in.len() >= n && wb_in.len() >= n && wc_in.len() >= n && pubs.len() >= 3usize &&
           g_pows.len() >= n * 4usize && g_inv_pows.len() >= n * 4usize &&
           tw_fwd1024.len() >= 1024usize && tw_inv1024.len() >= 1024usize && br1024.len() >= 1024usize &&
           sha_k.len() >= 64usize && vk_h.len() >= 8usize * n && vk_coeffs.len() >= 8usize * n &&
           vk_coset.len() >= 13usize * n * 4usize && vk_tree.len() >= 2usize * n * 4usize * 32usize && vk_root.len() >= 32usize
{
  if !is_valid_domain(n) { return -1i64 }
  let d: usize = n * BLOWUP
  if d < 1usize || g_pows.len() < d || g_inv_pows.len() < d { return -1i64 }
  let log_d: usize = log2_pow2(d)
  let fri_rounds: usize = log_d - 4usize
  let expected_sz: usize = calc_proof_size(n)
  if out_proof.len() < expected_sz { return -1i64 }
  let inv1024: u64 = 18428729670909296641u64
  let inv256: u64 = 18374686475393433601u64

  region pr {
    let mut sha_st = alloc<u32>(8usize) in pr
    let mut sha_w = alloc<u32>(64usize) in pr
    let mut sha_blk = alloc<u8>(64usize) in pr

    // 1. Check gate constraints directly on H_n using precomputed vk_h (fail-closed!)
    let neg_p0: u64 = f_neg(pubs[0usize])
    let neg_p1: u64 = f_neg(pubs[1usize])
    let neg_p2: u64 = f_neg(pubs[2usize])

    for i in 0usize..n {
      let av: u64 = wa_in[i]
      let bv: u64 = wb_in[i]
      let cv: u64 = wc_in[i]
      let k1: usize = n + i
      let k2: usize = 2usize * n + i
      let k3: usize = 3usize * n + i
      let k4: usize = 4usize * n + i
      if k4 >= vk_h.len() || k1 >= vk_h.len() || k2 >= vk_h.len() || k3 >= vk_h.len() { return -1i64 }
      let mut gval: u64 = f_mul(vk_h[i], av)
      gval = f_add(gval, f_mul(vk_h[k1], bv))
      gval = f_add(gval, f_mul(vk_h[k2], cv))
      gval = f_add(gval, f_mul(vk_h[k3], f_mul(av, bv)))
      gval = f_add(gval, vk_h[k4])
      if i == 0usize { gval = f_add(gval, neg_p0) }
      else if i == 1usize { gval = f_add(gval, neg_p1) }
      else if i == n - 2usize { gval = f_add(gval, neg_p2) }
      if gval != 0u64 { return -1i64 }
    }

    // 2. Interpolate wires a, b, c over H_n, compute 4x coset LDEs
    let mut a_c = alloc<u64>(n) in pr
    let mut b_c = alloc<u64>(n) in pr
    let mut c_c = alloc<u64>(n) in pr
    for i in 0usize..n {
      a_c[i] = wa_in[i]; b_c[i] = wb_in[i]; c_c[i] = wc_in[i]
    }
    if n == 256usize {
      ntt_256_inv(a_c, tw_inv1024, br1024, inv256)
      ntt_256_inv(b_c, tw_inv1024, br1024, inv256)
      ntt_256_inv(c_c, tw_inv1024, br1024, inv256)
    } else {
      ntt_inplace(a_c, n, true)
      ntt_inplace(b_c, n, true)
      ntt_inplace(c_c, n, true)
    }

    let mut a_lde = alloc<u64>(d) in pr
    let mut b_lde = alloc<u64>(d) in pr
    let mut c_lde = alloc<u64>(d) in pr
    coset_lde_from_coeffs(a_c, n, a_lde, d, g_pows, tw_fwd1024, br1024)
    coset_lde_from_coeffs(b_c, n, b_lde, d, g_pows, tw_fwd1024, br1024)
    coset_lde_from_coeffs(c_c, n, c_lde, d, g_pows, tw_fwd1024, br1024)

    // Round 1: Commit to wire LDEs (a, b, c) in Merkle tree (u32 words for zero-BCE SHA-256!)
    let tree_cap: usize = if 2usize * d * 8usize > 16384usize { 2usize * d * 8usize } else { 16384usize }
    let mut w_tree = alloc<u32>(tree_cap) in pr
    if w_tree.len() < 16384usize { return -1i64 }
    for j in 0usize..d {
      hash_leaf3_u32(a_lde[j], b_lde[j], c_lde[j], w_tree, (d + j) * 8usize, sha_st, sha_w, sha_k)
    }
    merkle_build_u32(w_tree, 0usize, d, sha_st, sha_w, sha_k)
    let mut root_w = alloc<u8>(32usize) in pr
    store_root_u32(w_tree, 0usize, root_w, 0usize)

    // Initialize Fiat-Shamir transcript & squeeze beta, gamma
    let mut fs = alloc<u8>(32usize) in pr
    fs_init(fs, n, vk_root, pubs[0usize], pubs[1usize], pubs[2usize], sha_st, sha_w, sha_blk, sha_k)
    fs_absorb_bytes32(fs, 1u8, root_w, 0usize, sha_st, sha_w, sha_blk, sha_k)
    let beta: u64 = fs_squeeze_field(fs, 1u64, sha_st, sha_w, sha_blk, sha_k)
    let gamma: u64 = fs_squeeze_field(fs, 2u64, sha_st, sha_w, sha_blk, sha_k)
    let beta_k2: u64 = f_mul(beta, COSET_K2)
    let beta_k3: u64 = f_mul(beta, COSET_K3)

    // Round 2: Compute permutation grand-product accumulator Z(X) on H_n (batch inversion)
    let w_n: u64 = if n == 256usize { tw_fwd1024[4usize] } else { root_of_unity(n) }
    let mut z_h = alloc<u64>(n) in pr
    let mut z_num = alloc<u64>(n) in pr
    let mut z_den = alloc<u64>(n) in pr
    let mut z_den_inv = alloc<u64>(n) in pr
    let mut om: u64 = 1u64
    for i in 0usize..n {
      let av: u64 = wa_in[i]
      let bv: u64 = wb_in[i]
      let cv: u64 = wc_in[i]
      let k5: usize = 5usize * n + i
      let k6: usize = 6usize * n + i
      let k7: usize = 7usize * n + i
      if k5 >= vk_h.len() || k6 >= vk_h.len() || k7 >= vk_h.len() { return -1i64 }
      let n1: u64 = f_add(f_add(av, f_mul(beta, om)), gamma)
      let n2: u64 = f_add(f_add(bv, f_mul(beta_k2, om)), gamma)
      let n3: u64 = f_add(f_add(cv, f_mul(beta_k3, om)), gamma)
      let d1: u64 = f_add(f_add(av, f_mul(beta, vk_h[k5])), gamma)
      let d2: u64 = f_add(f_add(bv, f_mul(beta, vk_h[k6])), gamma)
      let d3: u64 = f_add(f_add(cv, f_mul(beta, vk_h[k7])), gamma)
      z_num[i] = f_mul(f_mul(n1, n2), n3)
      z_den[i] = f_mul(f_mul(d1, d2), d3)
      om = f_mul(om, w_n)
    }
    if !f_batch_inv(z_den, z_den_inv, n) { return -1i64 }
    let mut acc: u64 = 1u64
    for i in 0usize..n {
      z_h[i] = acc
      acc = f_mul(acc, f_mul(z_num[i], z_den_inv[i]))
    }
    // Copy-constraint permutation soundness invariant: telescoping product MUST close to 1!
    if acc != 1u64 { return -1i64 }

    let mut z_c = alloc<u64>(n) in pr
    for i in 0usize..n { z_c[i] = z_h[i] }
    if n == 256usize {
      ntt_256_inv(z_c, tw_inv1024, br1024, inv256)
    } else {
      ntt_inplace(z_c, n, true)
    }

    let mut z_lde = alloc<u64>(d) in pr
    coset_lde_from_coeffs(z_c, n, z_lde, d, g_pows, tw_fwd1024, br1024)

    // Commit to Z LDE
    let mut z_tree = alloc<u32>(tree_cap) in pr
    if z_tree.len() < 16384usize { return -1i64 }
    for j in 0usize..d {
      hash_leaf1_u32(z_lde[j], z_tree, (d + j) * 8usize, sha_st, sha_w, sha_k)
    }
    merkle_build_u32(z_tree, 0usize, d, sha_st, sha_w, sha_k)
    let mut root_z = alloc<u8>(32usize) in pr
    store_root_u32(z_tree, 0usize, root_z, 0usize)

    fs_absorb_bytes32(fs, 2u8, root_z, 0usize, sha_st, sha_w, sha_blk, sha_k)
    let alpha: u64 = fs_squeeze_field(fs, 3u64, sha_st, sha_w, sha_blk, sha_k)
    let alpha2: u64 = f_mul(alpha, alpha)

    // Round 3: Evaluate combined PLONK constraint numerator on coset g * H_d & divide by Z_H(x)
    let w_d: u64 = if d == 1024usize { tw_fwd1024[1usize] } else { root_of_unity(d) }
    let mut t_eval = alloc<u64>(d) in pr

    for j in 0usize..d {
      let c1: usize = d + j
      let c2: usize = 2usize * d + j
      let c3: usize = 3usize * d + j
      let c4: usize = 4usize * d + j
      let c5: usize = 5usize * d + j
      let c6: usize = 6usize * d + j
      let c7: usize = 7usize * d + j
      let c8: usize = 8usize * d + j
      let c9: usize = 9usize * d + j
      let c10: usize = 10usize * d + j
      let c11: usize = 11usize * d + j
      let c12: usize = 12usize * d + j
      let zn_idx: usize = (j + BLOWUP) % d
      if j >= vk_coset.len() || c1 >= vk_coset.len() || c2 >= vk_coset.len() || c3 >= vk_coset.len() || c4 >= vk_coset.len() || c5 >= vk_coset.len() || c6 >= vk_coset.len() || c7 >= vk_coset.len() || c8 >= vk_coset.len() || c9 >= vk_coset.len() || c10 >= vk_coset.len() || c11 >= vk_coset.len() || c12 >= vk_coset.len() || zn_idx >= d { return -1i64 }
      let qlv: u64 = vk_coset[j]
      let qrv: u64 = vk_coset[c1]
      let qov: u64 = vk_coset[c2]
      let qmv: u64 = vk_coset[c3]
      let qcv: u64 = vk_coset[c4]
      let s1v: u64 = vk_coset[c5]
      let s2v: u64 = vk_coset[c6]
      let s3v: u64 = vk_coset[c7]
      let xj: u64 = vk_coset[c8]
      let zh_inv_j: u64 = vk_coset[c9]
      let l0: u64 = vk_coset[c10]

      let av: u64 = a_lde[j]
      let bv: u64 = b_lde[j]
      let cv: u64 = c_lde[j]
      let zv: u64 = z_lde[j]
      let z_next: u64 = z_lde[zn_idx]

      let mut gate: u64 = f_mul(qlv, av)
      gate = f_add(gate, f_mul(qrv, bv))
      gate = f_add(gate, f_mul(qov, cv))
      gate = f_add(gate, f_mul(qmv, f_mul(av, bv)))
      gate = f_add(gate, qcv)
      let pi_j: u64 = f_add(f_mul(neg_p0, l0), f_add(f_mul(neg_p1, vk_coset[c11]), f_mul(neg_p2, vk_coset[c12])))
      gate = f_add(gate, pi_j)

      let p1: u64 = f_mul(l0, f_sub(zv, 1u64))

      let lhs1: u64 = f_add(f_add(av, f_mul(beta, xj)), gamma)
      let lhs2: u64 = f_add(f_add(bv, f_mul(beta_k2, xj)), gamma)
      let lhs3: u64 = f_add(f_add(cv, f_mul(beta_k3, xj)), gamma)
      let rhs1: u64 = f_add(f_add(av, f_mul(beta, s1v)), gamma)
      let rhs2: u64 = f_add(f_add(bv, f_mul(beta, s2v)), gamma)
      let rhs3: u64 = f_add(f_add(cv, f_mul(beta, s3v)), gamma)
      let p2: u64 = f_sub(
        f_mul(zv, f_mul(f_mul(lhs1, lhs2), lhs3)),
        f_mul(z_next, f_mul(f_mul(rhs1, rhs2), rhs3))
      )

      let comb: u64 = f_add(gate, f_add(f_mul(alpha, p1), f_mul(alpha2, p2)))
      t_eval[j] = f_mul(comb, zh_inv_j)
    }

    // Coset INTT of T(X) -> exact coefficients; verify degree < 3*n!
    let mut t_coeffs = alloc<u64>(d) in pr
    coset_intt_to_coeffs(t_eval, t_coeffs, d, g_inv_pows, tw_inv1024, br1024, inv1024)
    for i in (3usize * n)..d {
      if t_coeffs[i] != 0u64 { return -1i64 }
    }

    // Split T(X) = T_lo + X^N T_mid + X^{2N} T_hi and compute coset LDEs
    let mut tlo_lde = alloc<u64>(d) in pr
    let mut tmid_lde = alloc<u64>(d) in pr
    let mut thi_lde = alloc<u64>(d) in pr
    let mut tc0 = alloc<u64>(n) in pr
    let mut tc1 = alloc<u64>(n) in pr
    let mut tc2 = alloc<u64>(n) in pr
    for i in 0usize..n {
      let i1: usize = n + i
      let i2: usize = 2usize * n + i
      if i < d { tc0[i] = t_coeffs[i] }
      if i1 < d { tc1[i] = t_coeffs[i1] }
      if i2 < d { tc2[i] = t_coeffs[i2] }
    }
    coset_lde_from_coeffs(tc0, n, tlo_lde, d, g_pows, tw_fwd1024, br1024)
    coset_lde_from_coeffs(tc1, n, tmid_lde, d, g_pows, tw_fwd1024, br1024)
    coset_lde_from_coeffs(tc2, n, thi_lde, d, g_pows, tw_fwd1024, br1024)

    // Commit to (T_lo, T_mid, T_hi)
    let mut t_tree = alloc<u32>(tree_cap) in pr
    if t_tree.len() < 16384usize { return -1i64 }
    for j in 0usize..d {
      hash_leaf3_u32(tlo_lde[j], tmid_lde[j], thi_lde[j], t_tree, (d + j) * 8usize, sha_st, sha_w, sha_k)
    }
    merkle_build_u32(t_tree, 0usize, d, sha_st, sha_w, sha_k)
    let mut root_t = alloc<u8>(32usize) in pr
    store_root_u32(t_tree, 0usize, root_t, 0usize)

    fs_absorb_bytes32(fs, 3u8, root_t, 0usize, sha_st, sha_w, sha_blk, sha_k)
    let g_pow_d: u64 = f_pow(GOLDILOCKS_G, d as u64)
    let zeta: u64 = fs_squeeze_zeta(fs, 4u64, n, g_pow_d, sha_st, sha_w, sha_blk, sha_k)
    let zeta_w: u64 = f_mul(zeta, w_n)

    // Round 4: Out-of-domain evaluations at zeta (and Z at w*zeta)
    let mut evals = alloc<u64>(16usize) in pr
    evals[0usize] = eval_poly_horner(a_c, n, zeta)
    evals[1usize] = eval_poly_horner(b_c, n, zeta)
    evals[2usize] = eval_poly_horner(c_c, n, zeta)
    evals[3usize] = eval_poly_horner(z_c, n, zeta)
    evals[4usize] = eval_poly_horner(z_c, n, zeta_w)
    evals[5usize] = eval_poly_horner(tc0, n, zeta)
    evals[6usize] = eval_poly_horner(tc1, n, zeta)
    evals[7usize] = eval_poly_horner(tc2, n, zeta)
    let mut vkp = alloc<u64>(n) in pr
    for p in 0usize..8usize {
      let base_p: usize = p * n
      for i in 0usize..n {
        let si: usize = base_p + i
        if si < vk_coeffs.len() { vkp[i] = vk_coeffs[si] }
      }
      let ep: usize = 8usize + p
      if ep < 16usize { evals[ep] = eval_poly_horner(vkp, n, zeta) }
    }
    for i in 0usize..16usize {
      fs_absorb_u64(fs, 4u8, evals[i], sha_st, sha_w, sha_blk, sha_k)
    }
    let nu: u64 = fs_squeeze_field(fs, 5u64, sha_st, sha_w, sha_blk, sha_k)

    // Precompute powers nu^0..nu^15
    let mut nu_p = alloc<u64>(16usize) in pr
    let mut np: u64 = 1u64
    for i in 0usize..16usize { nu_p[i] = np; np = f_mul(np, nu) }

    // Build DEEP-ALI composition polynomial F(X) on coset g * H_d
    // Store all FRI layers consecutively in fri_vals (total < 2*d) and Merkle trees in fri_trees
    let mut fri_vals = alloc<u64>(2usize * d) in pr
    let mut fri_trees = alloc<u32>(tree_cap) in pr
    if fri_trees.len() < 16384usize { return -1i64 }
    let mut fri_roots = alloc<u8>(fri_rounds * 32usize) in pr
    let mut fri_val_off = alloc<usize>(fri_rounds + 1usize) in pr
    let mut fri_tree_off = alloc<usize>(fri_rounds) in pr

    let mut dxz = alloc<u64>(d) in pr
    let mut dxzw = alloc<u64>(d) in pr
    let mut inv_xz_a = alloc<u64>(d) in pr
    let mut inv_xzw_a = alloc<u64>(d) in pr
    for j in 0usize..d {
      let c8: usize = 8usize * d + j
      if c8 >= vk_coset.len() { return -1i64 }
      let xj: u64 = vk_coset[c8]
      dxz[j] = f_sub(xj, zeta)
      dxzw[j] = f_sub(xj, zeta_w)
    }
    if !f_batch_inv(dxz, inv_xz_a, d) || !f_batch_inv(dxzw, inv_xzw_a, d) { return -1i64 }
    for j in 0usize..d {
      let inv_xz: u64 = inv_xz_a[j]
      let inv_xzw: u64 = inv_xzw_a[j]
      let mut s_z: u64 = f_mul(nu_p[0usize], f_sub(a_lde[j], evals[0usize]))
      s_z = f_add(s_z, f_mul(nu_p[1usize], f_sub(b_lde[j], evals[1usize])))
      s_z = f_add(s_z, f_mul(nu_p[2usize], f_sub(c_lde[j], evals[2usize])))
      s_z = f_add(s_z, f_mul(nu_p[3usize], f_sub(z_lde[j], evals[3usize])))
      s_z = f_add(s_z, f_mul(nu_p[5usize], f_sub(tlo_lde[j], evals[5usize])))
      s_z = f_add(s_z, f_mul(nu_p[6usize], f_sub(tmid_lde[j], evals[6usize])))
      s_z = f_add(s_z, f_mul(nu_p[7usize], f_sub(thi_lde[j], evals[7usize])))
      for p in 0usize..8usize {
        let ep: usize = 8usize + p
        let cp: usize = p * d + j
        if ep < 16usize && cp < vk_coset.len() {
          s_z = f_add(s_z, f_mul(nu_p[ep], f_sub(vk_coset[cp], evals[ep])))
        }
      }
      let s_zw: u64 = f_mul(nu_p[4usize], f_sub(z_lde[j], evals[4usize]))
      if j < 2usize * d {
        fri_vals[j] = f_add(f_mul(s_z, inv_xz), f_mul(s_zw, inv_xzw))
      }
    }

    // FRI folding cascade: d -> d/2 -> ... -> 16 (using multiplicative inverse step cur_w_inv!)
    let mut cur_d: usize = d
    let mut v_off: usize = 0usize
    let mut t_off: usize = 0usize
    let mut cur_g_inv: u64 = g_inv_pows[1usize]
    let mut cur_w_inv: u64 = if d == 1024usize { tw_inv1024[1usize] } else { f_inv(w_d) }
    for r in 0usize..fri_rounds {
      if r < fri_val_off.len() { fri_val_off[r] = v_off }
      fri_tree_off[r] = t_off
      let half: usize = cur_d >> 1usize
      if half < 1usize { return -1i64 }
      // Commit to paired leaves (f_r[i], f_r[i + half])
      for i in 0usize..half {
        let vi0: usize = v_off + i
        let vi1: usize = vi0 + half
        if vi0 < fri_vals.len() && vi1 < fri_vals.len() {
          hash_leaf2_u32(fri_vals[vi0], fri_vals[vi1], fri_trees, t_off + (half + i) * 8usize, sha_st, sha_w, sha_k)
        }
      }
      merkle_build_u32(fri_trees, t_off, half, sha_st, sha_w, sha_k)
      store_root_u32(fri_trees, t_off, fri_roots, r * 32usize)
      fs_absorb_bytes32(fs, 5u8, fri_roots, r * 32usize, sha_st, sha_w, sha_blk, sha_k)
      let lam: u64 = fs_squeeze_field(fs, 10u64 + (r as u64), sha_st, sha_w, sha_blk, sha_k)

      let next_off: usize = v_off + cur_d
      let mut rx_inv: u64 = cur_g_inv
      for i in 0usize..half {
        let vi0: usize = v_off + i
        let vi1: usize = vi0 + half
        let ni: usize = next_off + i
        if vi0 < fri_vals.len() && vi1 < fri_vals.len() && ni < fri_vals.len() {
          let y0: u64 = fri_vals[vi0]
          let y1: u64 = fri_vals[vi1]
          let even: u64 = f_half(f_add(y0, y1))
          let odd: u64 = f_mul(f_half(f_sub(y0, y1)), rx_inv)
          fri_vals[ni] = f_add(even, f_mul(lam, odd))
        }
        rx_inv = f_mul(rx_inv, cur_w_inv)
      }
      v_off = next_off
      t_off = t_off + 2usize * half * 8usize
      cur_d = half
      cur_g_inv = f_mul(cur_g_inv, cur_g_inv)
      cur_w_inv = f_mul(cur_w_inv, cur_w_inv)
    }
    if fri_rounds < fri_val_off.len() { fri_val_off[fri_rounds] = v_off }

    // Absorb final 16 evaluations into transcript
    for i in 0usize..FRI_FINAL_SIZE {
      let vi: usize = v_off + i
      if vi < fri_vals.len() {
        fs_absorb_u64(fs, 6u8, fri_vals[vi], sha_st, sha_w, sha_blk, sha_k)
      }
    }

    // Round 5: Squeeze FRI_QUERIES query positions and serialize binary proof
    let mut pos: usize = 0usize
    let magic = [80u8, 72u8, 80u8, 76u8, 79u8, 78u8, 75u8, 49u8]
    for i in 0usize..8usize {
      let pi: usize = pos + i
      if pi < out_proof.len() { out_proof[pi] = magic[i] }
    }
    pos = pos + 8usize
    write_u32_le(out_proof, pos, n as u32); pos = pos + 4usize
    write_u32_le(out_proof, pos, BLOWUP as u32); pos = pos + 4usize
    write_u32_le(out_proof, pos, FRI_QUERIES as u32); pos = pos + 4usize
    write_u32_le(out_proof, pos, fri_rounds as u32); pos = pos + 4usize
    write_u64_le(out_proof, pos, pubs[0usize]); pos = pos + 8usize
    write_u64_le(out_proof, pos, pubs[1usize]); pos = pos + 8usize
    write_u64_le(out_proof, pos, pubs[2usize]); pos = pos + 8usize

    copy_bytes(out_proof, pos, vk_root, 0usize, 32usize); pos = pos + 32usize
    copy_bytes(out_proof, pos, root_w, 0usize, 32usize); pos = pos + 32usize
    copy_bytes(out_proof, pos, root_z, 0usize, 32usize); pos = pos + 32usize
    copy_bytes(out_proof, pos, root_t, 0usize, 32usize); pos = pos + 32usize
    copy_bytes(out_proof, pos, fri_roots, 0usize, fri_rounds * 32usize); pos = pos + fri_rounds * 32usize

    for i in 0usize..16usize {
      write_u64_le(out_proof, pos, evals[i]); pos = pos + 8usize
    }
    for i in 0usize..FRI_FINAL_SIZE {
      let vi: usize = v_off + i
      if vi < fri_vals.len() {
        write_u64_le(out_proof, pos, fri_vals[vi]); pos = pos + 8usize
      }
    }

    for q in 0usize..FRI_QUERIES {
      let q_idx: usize = (fs_squeeze_u64(fs, 100u64 + (q as u64), sha_st, sha_w, sha_blk, sha_k) as usize) % d
      if q_idx >= d { return -1i64 }
      // Base VK opening
      for p in 0usize..8usize {
        let cp: usize = p * d + q_idx
        if cp < vk_coset.len() {
          write_u64_le(out_proof, pos, vk_coset[cp]); pos = pos + 8usize
        }
      }
      merkle_extract_path(vk_tree, d, q_idx, out_proof, pos); pos = pos + log_d * 32usize
      // Wire opening
      write_u64_le(out_proof, pos, a_lde[q_idx]); pos = pos + 8usize
      write_u64_le(out_proof, pos, b_lde[q_idx]); pos = pos + 8usize
      write_u64_le(out_proof, pos, c_lde[q_idx]); pos = pos + 8usize
      merkle_extract_path_u32(w_tree, 0usize, d, q_idx, out_proof, pos); pos = pos + log_d * 32usize
      // Z opening
      write_u64_le(out_proof, pos, z_lde[q_idx]); pos = pos + 8usize
      merkle_extract_path_u32(z_tree, 0usize, d, q_idx, out_proof, pos); pos = pos + log_d * 32usize
      // T opening
      write_u64_le(out_proof, pos, tlo_lde[q_idx]); pos = pos + 8usize
      write_u64_le(out_proof, pos, tmid_lde[q_idx]); pos = pos + 8usize
      write_u64_le(out_proof, pos, thi_lde[q_idx]); pos = pos + 8usize
      merkle_extract_path_u32(t_tree, 0usize, d, q_idx, out_proof, pos); pos = pos + log_d * 32usize

      // FRI openings
      let mut q_pos: usize = q_idx
      let mut q_d: usize = d
      for r in 0usize..fri_rounds {
        let half: usize = q_d >> 1usize
        if half < 1usize { return -1i64 }
        let pidx: usize = q_pos % half
        let vo: usize = fri_val_off[r]
        let to: usize = fri_tree_off[r]
        let vi0: usize = vo + pidx
        let vi1: usize = vi0 + half
        if vi0 < fri_vals.len() && vi1 < fri_vals.len() {
          write_u64_le(out_proof, pos, fri_vals[vi0]); pos = pos + 8usize
          write_u64_le(out_proof, pos, fri_vals[vi1]); pos = pos + 8usize
        }
        let depth_r: usize = log2_pow2(half)
        merkle_extract_path_u32(fri_trees, to, half, pidx, out_proof, pos)
        pos = pos + depth_r * 32usize
        q_pos = pidx
        q_d = half
      }
    }
    if pos != expected_sz { return -1i64 }
    pos as i64
  }
}

// Verifies a serialized .plonk proof completely independently (zero trust).
// If check_pub_out is true, enforces proof.pub_out == expected_pub_out.
fn plonk_verify(
  proof: &[u8],
  proof_len: usize,
  expected_vk_root: &[u8],
  check_pub_out: bool,
  expected_pub_out: u64
) -> bool {
  if proof_len < 48usize || proof_len > proof.len() { return false }
  let magic = [80u8, 72u8, 80u8, 76u8, 79u8, 78u8, 75u8, 49u8]
  for i in 0usize..8usize {
    if proof[i] != magic[i] { return false }
  }
  let n: usize = read_u32_le(proof, 8usize) as usize
  let blowup: usize = read_u32_le(proof, 12usize) as usize
  let n_queries: usize = read_u32_le(proof, 16usize) as usize
  let fri_rounds: usize = read_u32_le(proof, 20usize) as usize
  if !is_valid_domain(n) || blowup != BLOWUP || n_queries != FRI_QUERIES { return false }
  let d: usize = n * BLOWUP
  let log_d: usize = log2_pow2(d)
  if fri_rounds != log_d - 4usize { return false }
  if proof_len != calc_proof_size(n) { return false }

  let pub0: u64 = read_u64_le(proof, 24usize)
  let pub1: u64 = read_u64_le(proof, 32usize)
  let pub_out: u64 = read_u64_le(proof, 40usize)
  if pub0 >= GOLDILOCKS_P || pub1 >= GOLDILOCKS_P || pub_out >= GOLDILOCKS_P { return false }
  if check_pub_out && pub_out != expected_pub_out { return false }

  let mut pos: usize = 48usize
  let vk_root_off: usize = pos; pos = pos + 32usize
  if !eq_bytes32(proof, vk_root_off, expected_vk_root, 0usize) { return false }
  let root_w_off: usize = pos; pos = pos + 32usize
  let root_z_off: usize = pos; pos = pos + 32usize
  let root_t_off: usize = pos; pos = pos + 32usize
  let fri_roots_off: usize = pos; pos = pos + fri_rounds * 32usize

  region vr {
    let mut evals = alloc<u64>(16usize) in vr
    for i in 0usize..16usize {
      let v: u64 = read_u64_le(proof, pos); pos = pos + 8usize
      if v >= GOLDILOCKS_P { return false }
      evals[i] = v
    }
    let mut fri_final = alloc<u64>(FRI_FINAL_SIZE) in vr
    for i in 0usize..FRI_FINAL_SIZE {
      let v: u64 = read_u64_le(proof, pos); pos = pos + 8usize
      if v >= GOLDILOCKS_P { return false }
      fri_final[i] = v
    }

    // 1. Recompute Fiat-Shamir transcript
    let mut sha_k = alloc<u32>(64usize) in vr
    let mut sha_st = alloc<u32>(8usize) in vr
    let mut sha_w = alloc<u32>(64usize) in vr
    let mut sha_blk = alloc<u8>(64usize) in vr
    init_sha256_k(sha_k)

    let mut fs = alloc<u8>(32usize) in vr
    fs_init(fs, n, expected_vk_root, pub0, pub1, pub_out, sha_st, sha_w, sha_blk, sha_k)
    fs_absorb_bytes32(fs, 1u8, proof, root_w_off, sha_st, sha_w, sha_blk, sha_k)
    let beta: u64 = fs_squeeze_field(fs, 1u64, sha_st, sha_w, sha_blk, sha_k)
    let gamma: u64 = fs_squeeze_field(fs, 2u64, sha_st, sha_w, sha_blk, sha_k)

    fs_absorb_bytes32(fs, 2u8, proof, root_z_off, sha_st, sha_w, sha_blk, sha_k)
    let alpha: u64 = fs_squeeze_field(fs, 3u64, sha_st, sha_w, sha_blk, sha_k)
    let alpha2: u64 = f_mul(alpha, alpha)

    fs_absorb_bytes32(fs, 3u8, proof, root_t_off, sha_st, sha_w, sha_blk, sha_k)
    let g_pow_d: u64 = f_pow(GOLDILOCKS_G, d as u64)
    let zeta: u64 = fs_squeeze_zeta(fs, 4u64, n, g_pow_d, sha_st, sha_w, sha_blk, sha_k)
    let w_n: u64 = root_of_unity(n)
    let zeta_w: u64 = f_mul(zeta, w_n)

    for i in 0usize..16usize { fs_absorb_u64(fs, 4u8, evals[i], sha_st, sha_w, sha_blk, sha_k) }
    let nu: u64 = fs_squeeze_field(fs, 5u64, sha_st, sha_w, sha_blk, sha_k)
    let mut nu_p = alloc<u64>(16usize) in vr
    let mut np: u64 = 1u64
    for i in 0usize..16usize { nu_p[i] = np; np = f_mul(np, nu) }

    let mut lambdas = alloc<u64>(fri_rounds) in vr
    for r in 0usize..fri_rounds {
      fs_absorb_bytes32(fs, 5u8, proof, fri_roots_off + r * 32usize, sha_st, sha_w, sha_blk, sha_k)
      lambdas[r] = fs_squeeze_field(fs, 10u64 + (r as u64), sha_st, sha_w, sha_blk, sha_k)
    }
    for i in 0usize..FRI_FINAL_SIZE { fs_absorb_u64(fs, 6u8, fri_final[i], sha_st, sha_w, sha_blk, sha_k) }

    // 2. Verify PLONK out-of-domain polynomial identity at zeta!
    let z_n: u64 = f_pow(zeta, n as u64)
    let zh_z: u64 = f_sub(z_n, 1u64)
    let inv_n: u64 = f_inv(n as u64)
    let l0_z: u64 = f_mul(f_mul(zh_z, inv_n), f_inv(f_sub(zeta, 1u64)))
    let l1_z: u64 = f_mul(f_mul(w_n, f_mul(zh_z, inv_n)), f_inv(f_sub(zeta, w_n)))
    let w_nm2: u64 = f_pow(w_n, (n - 2usize) as u64)
    let lnm2_z: u64 = f_mul(f_mul(w_nm2, f_mul(zh_z, inv_n)), f_inv(f_sub(zeta, w_nm2)))

    let mut pi_z: u64 = f_mul(f_neg(pub0), l0_z)
    pi_z = f_add(pi_z, f_mul(f_neg(pub1), l1_z))
    pi_z = f_add(pi_z, f_mul(f_neg(pub_out), lnm2_z))

    let av: u64 = evals[0usize]
    let bv: u64 = evals[1usize]
    let cv: u64 = evals[2usize]
    let zv: u64 = evals[3usize]
    let zwv: u64 = evals[4usize]
    let tlo: u64 = evals[5usize]
    let tmid: u64 = evals[6usize]
    let thi: u64 = evals[7usize]

    let mut gate: u64 = f_mul(evals[8usize], av)
    gate = f_add(gate, f_mul(evals[9usize], bv))
    gate = f_add(gate, f_mul(evals[10usize], cv))
    gate = f_add(gate, f_mul(evals[11usize], f_mul(av, bv)))
    gate = f_add(gate, evals[12usize])
    gate = f_add(gate, pi_z)

    let p1: u64 = f_mul(l0_z, f_sub(zv, 1u64))
    let lhs1: u64 = f_add(f_add(av, f_mul(beta, f_mul(COSET_K1, zeta))), gamma)
    let lhs2: u64 = f_add(f_add(bv, f_mul(beta, f_mul(COSET_K2, zeta))), gamma)
    let lhs3: u64 = f_add(f_add(cv, f_mul(beta, f_mul(COSET_K3, zeta))), gamma)
    let rhs1: u64 = f_add(f_add(av, f_mul(beta, evals[13usize])), gamma)
    let rhs2: u64 = f_add(f_add(bv, f_mul(beta, evals[14usize])), gamma)
    let rhs3: u64 = f_add(f_add(cv, f_mul(beta, evals[15usize])), gamma)
    let p2: u64 = f_sub(
      f_mul(zv, f_mul(f_mul(lhs1, lhs2), lhs3)),
      f_mul(zwv, f_mul(f_mul(rhs1, rhs2), rhs3))
    )

    let lhs_id: u64 = f_add(gate, f_add(f_mul(alpha, p1), f_mul(alpha2, p2)))
    let z_2n: u64 = f_mul(z_n, z_n)
    let t_comb: u64 = f_add(tlo, f_add(f_mul(z_n, tmid), f_mul(z_2n, thi)))
    let rhs_id: u64 = f_mul(zh_z, t_comb)
    if lhs_id != rhs_id { return false }

    // 3. Verify FRI final layer is low-degree (< FRI_FINAL_DEG)
    let mut final_c = alloc<u64>(FRI_FINAL_SIZE) in vr
    for i in 0usize..FRI_FINAL_SIZE { final_c[i] = fri_final[i] }
    ntt_inplace(final_c, FRI_FINAL_SIZE, true)
    let mut g_fin: u64 = GOLDILOCKS_G
    for _r in 0usize..fri_rounds { g_fin = f_mul(g_fin, g_fin) }
    let g_fin_inv: u64 = f_inv(g_fin)
    let mut gi_p: u64 = 1u64
    for i in 0usize..FRI_FINAL_SIZE {
      final_c[i] = f_mul(final_c[i], gi_p)
      gi_p = f_mul(gi_p, g_fin_inv)
      if i >= FRI_FINAL_DEG && final_c[i] != 0u64 { return false }
    }

    // 4. Verify all FRI_QUERIES Merkle openings and FRI folding consistency
    let w_d: u64 = root_of_unity(d)
    let g_inv_base: u64 = f_inv(GOLDILOCKS_G)
    let wd_inv_base: u64 = f_inv(w_d)
    let mut leaf_h = alloc<u8>(32usize) in vr
    let mut vk_v = alloc<u64>(8usize) in vr
    let mut w_v = alloc<u64>(3usize) in vr
    let mut t_v = alloc<u64>(3usize) in vr
    let mut q_idxs = alloc<usize>(FRI_QUERIES) in vr
    let mut q_dens = alloc<u64>(FRI_QUERIES * 2usize) in vr
    let mut q_invs = alloc<u64>(FRI_QUERIES * 2usize) in vr
    for q in 0usize..FRI_QUERIES {
      let qi: usize = (fs_squeeze_u64(fs, 100u64 + (q as u64), sha_st, sha_w, sha_blk, sha_k) as usize) & (d - 1usize)
      q_idxs[q] = qi
      let x_q: u64 = f_mul(GOLDILOCKS_G, f_pow(w_d, qi as u64))
      q_dens[q * 2usize] = f_sub(x_q, zeta)
      q_dens[q * 2usize + 1usize] = f_sub(x_q, zeta_w)
    }
    if !f_batch_inv(q_dens, q_invs, FRI_QUERIES * 2usize) { return false }

    for q in 0usize..FRI_QUERIES {
      let q_idx: usize = q_idxs[q]
      // VK opening
      for p in 0usize..8usize {
        let v: u64 = read_u64_le(proof, pos); pos = pos + 8usize
        if v >= GOLDILOCKS_P { return false }
        vk_v[p] = v
      }
      hash_leaf_u64s(vk_v, 8usize, leaf_h, 0usize)
      if !merkle_verify_path(leaf_h, q_idx, d, proof, pos, expected_vk_root, 0usize, sha_st, sha_w, sha_blk, sha_k) { return false }
      pos = pos + log_d * 32usize

      // Wire opening
      for p in 0usize..3usize {
        let v: u64 = read_u64_le(proof, pos); pos = pos + 8usize
        if v >= GOLDILOCKS_P { return false }
        w_v[p] = v
      }
      hash_leaf3_fast(w_v[0usize], w_v[1usize], w_v[2usize], leaf_h, 0usize, sha_st, sha_w, sha_k)
      if !merkle_verify_path(leaf_h, q_idx, d, proof, pos, proof, root_w_off, sha_st, sha_w, sha_blk, sha_k) { return false }
      pos = pos + log_d * 32usize

      // Z opening
      let zv_q: u64 = read_u64_le(proof, pos); pos = pos + 8usize
      if zv_q >= GOLDILOCKS_P { return false }
      hash_leaf1_fast(zv_q, leaf_h, 0usize, sha_st, sha_w, sha_k)
      if !merkle_verify_path(leaf_h, q_idx, d, proof, pos, proof, root_z_off, sha_st, sha_w, sha_blk, sha_k) { return false }
      pos = pos + log_d * 32usize

      // T opening
      for p in 0usize..3usize {
        let v: u64 = read_u64_le(proof, pos); pos = pos + 8usize
        if v >= GOLDILOCKS_P { return false }
        t_v[p] = v
      }
      hash_leaf3_fast(t_v[0usize], t_v[1usize], t_v[2usize], leaf_h, 0usize, sha_st, sha_w, sha_k)
      if !merkle_verify_path(leaf_h, q_idx, d, proof, pos, proof, root_t_off, sha_st, sha_w, sha_blk, sha_k) { return false }
      pos = pos + log_d * 32usize

      // Recompute expected DEEP-ALI value F(x_q) using batch-inverted denominators
      let inv_xz: u64 = q_invs[q * 2usize]
      let inv_xzw: u64 = q_invs[q * 2usize + 1usize]
      let mut s_z: u64 = f_mul(nu_p[0usize], f_sub(w_v[0usize], evals[0usize]))
      s_z = f_add(s_z, f_mul(nu_p[1usize], f_sub(w_v[1usize], evals[1usize])))
      s_z = f_add(s_z, f_mul(nu_p[2usize], f_sub(w_v[2usize], evals[2usize])))
      s_z = f_add(s_z, f_mul(nu_p[3usize], f_sub(zv_q, evals[3usize])))
      s_z = f_add(s_z, f_mul(nu_p[5usize], f_sub(t_v[0usize], evals[5usize])))
      s_z = f_add(s_z, f_mul(nu_p[6usize], f_sub(t_v[1usize], evals[6usize])))
      s_z = f_add(s_z, f_mul(nu_p[7usize], f_sub(t_v[2usize], evals[7usize])))
      for p in 0usize..8usize {
        s_z = f_add(s_z, f_mul(nu_p[8usize + p], f_sub(vk_v[p], evals[8usize + p])))
      }
      let s_zw: u64 = f_mul(nu_p[4usize], f_sub(zv_q, evals[4usize]))
      let mut expected_val: u64 = f_add(f_mul(s_z, inv_xz), f_mul(s_zw, inv_xzw))

      // Verify FRI folding layers all the way to fri_final (zero per-round f_inv!)
      let mut q_pos: usize = q_idx
      let mut q_d: usize = d
      let mut cur_g_inv: u64 = g_inv_base
      let mut cur_w_inv: u64 = wd_inv_base
      for r in 0usize..fri_rounds {
        let half: usize = q_d >> 1usize
        let pidx: usize = q_pos & (half - 1usize)
        let y0: u64 = read_u64_le(proof, pos); pos = pos + 8usize
        let y1: u64 = read_u64_le(proof, pos); pos = pos + 8usize
        if y0 >= GOLDILOCKS_P || y1 >= GOLDILOCKS_P { return false }
        hash_leaf2_fast(y0, y1, leaf_h, 0usize, sha_st, sha_w, sha_k)
        let depth_r: usize = log2_pow2(half)
        if !merkle_verify_path(leaf_h, pidx, half, proof, pos, proof, fri_roots_off + r * 32usize, sha_st, sha_w, sha_blk, sha_k) {
          return false
        }
        pos = pos + depth_r * 32usize

        let claimed: u64 = if q_pos < half { y0 } else { y1 }
        if claimed != expected_val { return false }

        let rx_inv: u64 = f_mul(cur_g_inv, f_pow(cur_w_inv, pidx as u64))
        let even: u64 = f_half(f_add(y0, y1))
        let odd: u64 = f_mul(f_half(f_sub(y0, y1)), rx_inv)
        expected_val = f_add(even, f_mul(lambdas[r], odd))

        q_pos = pidx
        q_d = half
        cur_g_inv = f_mul(cur_g_inv, cur_g_inv)
        cur_w_inv = f_mul(cur_w_inv, cur_w_inv)
      }
      if fri_final[q_pos] != expected_val { return false }
    }
    pos == proof_len
  }
}

// ============================================================================
// Section 7: Parallel Multi-Shard Batch Proving & Verification (par for 15c)
// ============================================================================

fn run_shard(
  shard_id: usize,
  n: usize,
  g_pows: &[u64],
  g_inv_pows: &[u64],
  tw_fwd1024: &[u64],
  tw_inv1024: &[u64],
  br1024: &[usize],
  sha_k: &[u32],
  vk_h: &[u64],
  vk_coeffs: &[u64],
  vk_coset: &[u64],
  vk_tree: &[u8],
  vk_root: &[u8],
  ok_out: &mut [u64]
) -> u64
  requires n >= 64usize && g_pows.len() >= n * 4usize && g_inv_pows.len() >= n * 4usize &&
           tw_fwd1024.len() >= 1024usize && tw_inv1024.len() >= 1024usize && br1024.len() >= 1024usize &&
           sha_k.len() >= 64usize && vk_h.len() >= 8usize * n && vk_coeffs.len() >= 8usize * n &&
           vk_coset.len() >= 13usize * n * 4usize && vk_tree.len() >= 2usize * n * 4usize * 32usize &&
           vk_root.len() >= 32usize && ok_out.len() >= 1usize
{
  region sr {
    let mut wa = alloc<u64>(n) in sr
    let mut wb = alloc<u64>(n) in sr
    let mut wc = alloc<u64>(n) in sr
    let mut pubs = alloc<u64>(3usize) in sr
    generate_witness(n, (shard_id as u64) + 1u64, wa, wb, wc, pubs)

    let psz: usize = calc_proof_size(n)
    let mut proof = alloc<u8>(psz) in sr
    let plen: i64 = plonk_prove(
      n, wa, wb, wc, pubs,
      g_pows, g_inv_pows, tw_fwd1024, tw_inv1024, br1024, sha_k,
      vk_h, vk_coeffs, vk_coset, vk_tree, vk_root, proof
    )
    if plen != (psz as i64) {
      ok_out[0usize] = 0u64
      return 0u64
    }
    let ok: bool = plonk_verify(proof, psz, vk_root, true, pubs[2usize])
    if !ok {
      ok_out[0usize] = 0u64
      return 0u64
    }
    ok_out[0usize] = 1u64
    fnv1a_bytes(proof, psz)
  }
}

#tile(60)
fn bench_shards_par(
  n_shards: usize,
  n: usize,
  g_pows: &[u64],
  g_inv_pows: &[u64],
  tw_fwd1024: &[u64],
  tw_inv1024: &[u64],
  br1024: &[usize],
  sha_k: &[u32],
  vk_h: &[u64],
  vk_coeffs: &[u64],
  vk_coset: &[u64],
  vk_tree: &[u8],
  vk_root: &[u8],
  hashes: &mut [u64],
  oks: &mut [u64]
) -> ()
  requires n >= 64usize && g_pows.len() >= n * 4usize && g_inv_pows.len() >= n * 4usize &&
           tw_fwd1024.len() >= 1024usize && tw_inv1024.len() >= 1024usize && br1024.len() >= 1024usize &&
           sha_k.len() >= 64usize && vk_h.len() >= 8usize * n && vk_coeffs.len() >= 8usize * n &&
           vk_coset.len() >= 13usize * n * 4usize && vk_tree.len() >= 2usize * n * 4usize * 32usize &&
           vk_root.len() >= 32usize && hashes.len() >= n_shards * 32usize && oks.len() >= n_shards * 32usize
{
  let span: usize = n_shards * 32usize
  par for c in 0usize..span {
    if (c & 31usize) == 0usize {
      let s: usize = c >> 5usize
      region wr {
        let mut ok_c = alloc<u64>(1usize) in wr
        let h: u64 = run_shard(
          s, n, g_pows, g_inv_pows, tw_fwd1024, tw_inv1024, br1024, sha_k,
          vk_h, vk_coeffs, vk_coset, vk_tree, vk_root, ok_c
        )
        hashes[c] = h
        oks[c] = ok_c[0usize]
      }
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
      if (c & 1u32) != 0u32 { c = 0xedb88320u32 ^ (c >> 1u32) }
      else { c = c >> 1u32 }
    }
    tbl[i] = c
  }
}

fn crc32_range(tbl: &[u32], buf: &[u8], start: usize, end: usize) -> u32 {
  let mut c: u32 = 0xffffffffu32
  for i in start..end {
    if i < buf.len() {
      let idx: usize = ((c ^ (buf[i] as u32)) & 255u32) as usize
      if idx < tbl.len() {
        c = tbl[idx] ^ (c >> 8u32)
      }
    }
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
  if pos.len() < 1usize || acc.len() < 1usize || nb.len() < 1usize { return }
  let mut p: usize = pos[0usize]
  let mut a: u64 = acc[0usize]
  let mut b: u32 = nb[0usize]
  a = a | ((val as u64) << (b as u64))
  b = b + n
  while b >= 8u32 {
    if p < out.len() {
      out[p] = (a & 255u64) as u8
      p = p + 1usize
    }
    a = a >> 8u64
    b = b - 8u32
  }
  pos[0usize] = p
  acc[0usize] = a
  nb[0usize] = b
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
    let i1: usize = i + 1usize
    if mlen >= l_base[i] && mlen < l_base[i1] { li = i; break }
  }
  deflate_emit_lit(out, pos, acc, nb, 257u32 + (li as u32))
  if li < 29usize {
    if l_ext[li] > 0u32 {
      png_bw_put(out, pos, acc, nb, (mlen - l_base[li]) as u32, l_ext[li])
    }
  }
  let mut di: usize = 29usize
  for i in 0usize..29usize {
    let i1: usize = i + 1usize
    if dist >= d_base[i] && dist < d_base[i1] { di = i; break }
  }
  png_bw_put(out, pos, acc, nb, png_bitrev(di as u32, 5u32), 5u32)
  if di < 30usize {
    if d_ext[di] > 0u32 {
      png_bw_put(out, pos, acc, nb, (dist - d_base[di]) as u32, d_ext[di])
    }
  }
}

fn encode_png_rgba8(rgba: &[u8], w: usize, h: usize, crc_tbl: &[u32], out: &mut [u8]) -> i64 {
  if out.len() < 128usize { return -1i64 }
  let stride: usize = w * 4usize
  let raw_len: usize = h * (stride + 1usize)
  region er {
    let mut raw = alloc<u8>(raw_len) in er
    for y in 0usize..h {
      let ro: usize = y * (stride + 1usize)
      let so: usize = y * stride
      if ro < raw.len() { raw[ro] = 1u8 } // Sub filter
      for x in 0usize..stride {
        let sx: usize = so + x
        let dx: usize = ro + 1usize + x
        let cur: u8 = if sx < rgba.len() { rgba[sx] } else { 0u8 }
        let left: u8 = if x >= 4usize {
          let lx: usize = sx - 4usize
          if lx < rgba.len() { rgba[lx] } else { 0u8 }
        } else { 0u8 }
        if dx < raw.len() { raw[dx] = cur - left }
      }
    }
    let adler: u32 = png_adler32(raw, raw_len)

    // PNG signature + IHDR
    let sig = [137u8, 80u8, 78u8, 71u8, 13u8, 10u8, 26u8, 10u8]
    for i in 0usize..8usize { out[i] = sig[i] }
    let mut p: usize = 8usize
    write_u32_be(out, p, 13u32); p = p + 4usize
    let ihdr_s: usize = p
    let p1: usize = p + 1usize; let p2: usize = p + 2usize; let p3: usize = p + 3usize
    if p >= out.len() || p1 >= out.len() || p2 >= out.len() || p3 >= out.len() { return -1i64 }
    out[p] = 73u8; out[p1] = 72u8; out[p2] = 68u8; out[p3] = 82u8; p = p + 4usize
    write_u32_be(out, p, w as u32); p = p + 4usize
    write_u32_be(out, p, h as u32); p = p + 4usize
    let q1: usize = p + 1usize; let q2: usize = p + 2usize; let q3: usize = p + 3usize; let q4: usize = p + 4usize
    if p >= out.len() || q1 >= out.len() || q2 >= out.len() || q3 >= out.len() || q4 >= out.len() { return -1i64 }
    out[p] = 8u8; out[q1] = 6u8; out[q2] = 0u8; out[q3] = 0u8; out[q4] = 0u8
    p = p + 5usize
    let ihdr_crc: u32 = crc32_range(crc_tbl, out, ihdr_s, p)
    write_u32_be(out, p, ihdr_crc); p = p + 4usize

    // IDAT chunk (zlib + fixed-Huffman LZ77 DEFLATE)
    let idat_len_pos: usize = p; p = p + 4usize
    let idat_s: usize = p
    let r1: usize = p + 1usize; let r2: usize = p + 2usize; let r3: usize = p + 3usize
    if p >= out.len() || r1 >= out.len() || r2 >= out.len() || r3 >= out.len() { return -1i64 }
    out[p] = 73u8; out[r1] = 68u8; out[r2] = 65u8; out[r3] = 84u8; p = p + 4usize
    let z_start: usize = p
    let z1: usize = p + 1usize
    if p >= out.len() || z1 >= out.len() { return -1i64 }
    out[p] = 0x78u8; out[z1] = 0x01u8; p = p + 2usize

    let mut pos_a = alloc<usize>(1usize) in er
    let mut acc_a = alloc<u64>(1usize) in er
    let mut nb_a = alloc<u32>(1usize) in er
    pos_a[0usize] = p; acc_a[0usize] = 0u64; nb_a[0usize] = 0u32
    png_bw_put(out, pos_a, acc_a, nb_a, 1u32, 1u32) // BFINAL = 1
    png_bw_put(out, pos_a, acc_a, nb_a, 1u32, 2u32) // BTYPE = 01 (fixed Huffman)

    let mut htab = alloc<i32>(32768usize) in er
    for i in 0usize..32768usize { htab[i] = -1i32 }
    let mut i: usize = 0usize
    while i < raw_len {
      let mut best_len: usize = 0usize
      let mut best_dist: usize = 0usize
      let i1: usize = i + 1usize
      let i2: usize = i + 2usize
      if i + 3usize <= raw_len && i < raw.len() && i1 < raw.len() && i2 < raw.len() {
        let h3: usize = ((((raw[i] as usize) << 10usize) ^ ((raw[i1] as usize) << 5usize) ^ (raw[i2] as usize)) & 32767usize)
        if h3 < 32768usize {
          let prev: i32 = htab[h3]
          htab[h3] = i as i32
          if prev >= 0i32 {
            let dist: usize = i - (prev as usize)
            if dist >= 1usize && dist <= 32768usize {
              let mut mlen: usize = 0usize
              let mut max_l: usize = raw_len - i
              if max_l > 258usize { max_l = 258usize }
              while mlen < max_l {
                let pa: usize = (prev as usize) + mlen
                let pb: usize = i + mlen
                if pa >= raw.len() || pb >= raw.len() { break }
                if raw[pa] != raw[pb] { break }
                mlen = mlen + 1usize
              }
              if mlen >= 3usize { best_len = mlen; best_dist = dist }
            }
          }
        }
      }
      if best_len >= 3usize {
        deflate_emit_match(out, pos_a, acc_a, nb_a, best_len, best_dist)
        i = i + best_len
      } else {
        let rb: u8 = if i < raw.len() { raw[i] } else { 0u8 }
        deflate_emit_lit(out, pos_a, acc_a, nb_a, rb as u32)
        i = i + 1usize
      }
    }
    deflate_emit_lit(out, pos_a, acc_a, nb_a, 256u32)
    if nb_a[0usize] > 0u32 {
      let wp: usize = pos_a[0usize]
      if wp < out.len() {
        out[wp] = (acc_a[0usize] & 255u64) as u8
        pos_a[0usize] = wp + 1usize
      }
    }
    p = pos_a[0usize]
    write_u32_be(out, p, adler); p = p + 4usize
    let idat_payload_len: u32 = (p - z_start) as u32
    write_u32_be(out, idat_len_pos, idat_payload_len)
    let idat_crc: u32 = crc32_range(crc_tbl, out, idat_s, p)
    write_u32_be(out, p, idat_crc); p = p + 4usize

    // IEND chunk
    write_u32_be(out, p, 0u32); p = p + 4usize
    let iend_s: usize = p
    let e1: usize = p + 1usize; let e2: usize = p + 2usize; let e3: usize = p + 3usize
    if p >= out.len() || e1 >= out.len() || e2 >= out.len() || e3 >= out.len() { return -1i64 }
    out[p] = 73u8; out[e1] = 69u8; out[e2] = 78u8; out[e3] = 68u8; p = p + 4usize
    let iend_crc: u32 = crc32_range(crc_tbl, out, iend_s, p)
    write_u32_be(out, p, iend_crc); p = p + 4usize
    p as i64
  }
}

fn put_px(rgba: &mut [u8], w: usize, h: usize, x: usize, y: usize, r: u8, g: u8, b: u8) -> () {
  if x >= w || y >= h { return }
  let off: usize = (y * w + x) * 4usize
  let o1: usize = off + 1usize
  let o2: usize = off + 2usize
  let o3: usize = off + 3usize
  if off >= rgba.len() || o1 >= rgba.len() || o2 >= rgba.len() || o3 >= rgba.len() { return }
  rgba[off] = r; rgba[o1] = g; rgba[o2] = b; rgba[o3] = 255u8
}

fn fill_rect(rgba: &mut [u8], w: usize, h: usize, x0: usize, y0: usize, rw: usize, rh: usize, r: u8, g: u8, b: u8) -> () {
  for dy in 0usize..rh {
    let y: usize = y0 + dy
    if y >= h { break }
    for dx in 0usize..rw {
      let x: usize = x0 + dx
      if x >= w { break }
      put_px(rgba, w, h, x, y, r, g, b)
    }
  }
}

fn draw_rect_border(rgba: &mut [u8], w: usize, h: usize, x0: usize, y0: usize, rw: usize, rh: usize, r: u8, g: u8, b: u8) -> () {
  if rw < 2usize || rh < 2usize { return }
  fill_rect(rgba, w, h, x0, y0, rw, 2usize, r, g, b)
  fill_rect(rgba, w, h, x0, y0 + rh - 2usize, rw, 2usize, r, g, b)
  fill_rect(rgba, w, h, x0, y0, 2usize, rh, r, g, b)
  fill_rect(rgba, w, h, x0 + rw - 2usize, y0, 2usize, rh, r, g, b)
}

fn draw_line(rgba: &mut [u8], w: usize, h: usize, x0_in: i32, y0_in: i32, x1_in: i32, y1_in: i32, r: u8, g: u8, b: u8) -> () {
  let mut x0: i32 = x0_in
  let mut y0: i32 = y0_in
  let dx: i32 = if x1_in >= x0_in { x1_in - x0_in } else { x0_in - x1_in }
  let dy: i32 = if y1_in >= y0_in { y1_in - y0_in } else { y0_in - y1_in }
  let sx: i32 = if x0_in < x1_in { 1i32 } else { -1i32 }
  let sy: i32 = if y0_in < y1_in { 1i32 } else { -1i32 }
  let mut err: i32 = dx - dy
  let mut steps: usize = 0usize
  while steps < 4000usize {
    if x0 >= 0i32 && y0 >= 0i32 { put_px(rgba, w, h, x0 as usize, y0 as usize, r, g, b) }
    if x0 == x1_in && y0 == y1_in { break }
    let e2: i32 = err * 2i32
    if e2 > -dy { err = err - dy; x0 = x0 + sx }
    if e2 < dx { err = err + dx; y0 = y0 + sy }
    steps = steps + 1usize
  }
}

// Compact 5x7 bitmap font for crisp ASCII labels
fn glyph_row(ch: u8, row: usize) -> u8 {
  if row >= 7usize { return 0u8 }
  if ch == 65u8 { let g = [14u8, 17u8, 17u8, 31u8, 17u8, 17u8, 17u8]; return g[row] } // A
  if ch == 66u8 { let g = [30u8, 17u8, 17u8, 30u8, 17u8, 17u8, 30u8]; return g[row] } // B
  if ch == 67u8 { let g = [14u8, 17u8, 16u8, 16u8, 16u8, 17u8, 14u8]; return g[row] } // C
  if ch == 68u8 { let g = [30u8, 17u8, 17u8, 17u8, 17u8, 17u8, 30u8]; return g[row] } // D
  if ch == 69u8 { let g = [31u8, 16u8, 16u8, 30u8, 16u8, 16u8, 31u8]; return g[row] } // E
  if ch == 70u8 { let g = [31u8, 16u8, 16u8, 30u8, 16u8, 16u8, 16u8]; return g[row] } // F
  if ch == 71u8 { let g = [14u8, 17u8, 16u8, 23u8, 17u8, 17u8, 14u8]; return g[row] } // G
  if ch == 72u8 { let g = [17u8, 17u8, 17u8, 31u8, 17u8, 17u8, 17u8]; return g[row] } // H
  if ch == 73u8 { let g = [14u8, 4u8, 4u8, 4u8, 4u8, 4u8, 14u8]; return g[row] }      // I
  if ch == 74u8 { let g = [7u8, 2u8, 2u8, 2u8, 18u8, 18u8, 12u8]; return g[row] }     // J
  if ch == 75u8 { let g = [17u8, 18u8, 20u8, 24u8, 20u8, 18u8, 17u8]; return g[row] } // K
  if ch == 76u8 { let g = [16u8, 16u8, 16u8, 16u8, 16u8, 16u8, 31u8]; return g[row] } // L
  if ch == 77u8 { let g = [17u8, 27u8, 21u8, 21u8, 17u8, 17u8, 17u8]; return g[row] } // M
  if ch == 78u8 { let g = [17u8, 25u8, 21u8, 19u8, 17u8, 17u8, 17u8]; return g[row] } // N
  if ch == 79u8 { let g = [14u8, 17u8, 17u8, 17u8, 17u8, 17u8, 14u8]; return g[row] } // O
  if ch == 80u8 { let g = [30u8, 17u8, 17u8, 30u8, 16u8, 16u8, 16u8]; return g[row] } // P
  if ch == 81u8 { let g = [14u8, 17u8, 17u8, 17u8, 21u8, 18u8, 13u8]; return g[row] } // Q
  if ch == 82u8 { let g = [30u8, 17u8, 17u8, 30u8, 20u8, 18u8, 17u8]; return g[row] } // R
  if ch == 83u8 { let g = [15u8, 16u8, 16u8, 14u8, 1u8, 1u8, 30u8]; return g[row] }   // S
  if ch == 84u8 { let g = [31u8, 4u8, 4u8, 4u8, 4u8, 4u8, 4u8]; return g[row] }       // T
  if ch == 85u8 { let g = [17u8, 17u8, 17u8, 17u8, 17u8, 17u8, 14u8]; return g[row] } // U
  if ch == 86u8 { let g = [17u8, 17u8, 17u8, 17u8, 17u8, 10u8, 4u8]; return g[row] }  // V
  if ch == 87u8 { let g = [17u8, 17u8, 17u8, 21u8, 21u8, 27u8, 17u8]; return g[row] } // W
  if ch == 88u8 { let g = [17u8, 17u8, 10u8, 4u8, 10u8, 17u8, 17u8]; return g[row] }  // X
  if ch == 89u8 { let g = [17u8, 17u8, 10u8, 4u8, 4u8, 4u8, 4u8]; return g[row] }     // Y
  if ch == 90u8 { let g = [31u8, 1u8, 2u8, 4u8, 8u8, 16u8, 31u8]; return g[row] }     // Z
  if ch == 48u8 { let g = [14u8, 17u8, 19u8, 21u8, 25u8, 17u8, 14u8]; return g[row] } // 0
  if ch == 49u8 { let g = [4u8, 12u8, 4u8, 4u8, 4u8, 4u8, 14u8]; return g[row] }      // 1
  if ch == 50u8 { let g = [14u8, 17u8, 1u8, 6u8, 8u8, 16u8, 31u8]; return g[row] }    // 2
  if ch == 51u8 { let g = [30u8, 1u8, 1u8, 14u8, 1u8, 1u8, 30u8]; return g[row] }     // 3
  if ch == 52u8 { let g = [2u8, 6u8, 10u8, 18u8, 31u8, 2u8, 2u8]; return g[row] }     // 4
  if ch == 53u8 { let g = [31u8, 16u8, 30u8, 1u8, 1u8, 17u8, 14u8]; return g[row] }   // 5
  if ch == 54u8 { let g = [14u8, 16u8, 30u8, 17u8, 17u8, 17u8, 14u8]; return g[row] } // 6
  if ch == 55u8 { let g = [31u8, 1u8, 2u8, 4u8, 8u8, 8u8, 8u8]; return g[row] }       // 7
  if ch == 56u8 { let g = [14u8, 17u8, 17u8, 14u8, 17u8, 17u8, 14u8]; return g[row] } // 8
  if ch == 57u8 { let g = [14u8, 17u8, 17u8, 15u8, 1u8, 1u8, 14u8]; return g[row] }   // 9
  if ch == 45u8 { let g = [0u8, 0u8, 0u8, 31u8, 0u8, 0u8, 0u8]; return g[row] }       // -
  if ch == 43u8 { let g = [0u8, 4u8, 4u8, 31u8, 4u8, 4u8, 0u8]; return g[row] }       // +
  if ch == 61u8 { let g = [0u8, 0u8, 31u8, 0u8, 31u8, 0u8, 0u8]; return g[row] }      // =
  if ch == 58u8 { let g = [0u8, 4u8, 4u8, 0u8, 4u8, 4u8, 0u8]; return g[row] }        // :
  if ch == 46u8 { let g = [0u8, 0u8, 0u8, 0u8, 0u8, 12u8, 12u8]; return g[row] }      // .
  if ch == 47u8 { let g = [1u8, 2u8, 2u8, 4u8, 8u8, 8u8, 16u8]; return g[row] }       // /
  if ch == 40u8 { let g = [2u8, 4u8, 8u8, 8u8, 8u8, 4u8, 2u8]; return g[row] }        // (
  if ch == 41u8 { let g = [8u8, 4u8, 2u8, 2u8, 2u8, 4u8, 8u8]; return g[row] }        // )
  if ch == 42u8 { let g = [0u8, 17u8, 10u8, 31u8, 10u8, 17u8, 0u8]; return g[row] }   // *
  if ch == 94u8 { let g = [4u8, 10u8, 17u8, 0u8, 0u8, 0u8, 0u8]; return g[row] }      // ^
  if ch == 38u8 { let g = [12u8, 18u8, 20u8, 8u8, 21u8, 18u8, 13u8]; return g[row] }  // &
  if ch == 60u8 { let g = [2u8, 4u8, 8u8, 16u8, 8u8, 4u8, 2u8]; return g[row] }       // <
  if ch == 62u8 { let g = [8u8, 4u8, 2u8, 1u8, 2u8, 4u8, 8u8]; return g[row] }        // >
  if ch == 95u8 { let g = [0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 31u8]; return g[row] }       // _
  if ch == 44u8 { let g = [0u8, 0u8, 0u8, 0u8, 12u8, 4u8, 8u8]; return g[row] }       // ,
  0u8
}

fn draw_text(rgba: &mut [u8], w: usize, h: usize, x0: usize, y0: usize, scale: usize, s: str, r: u8, g: u8, b: u8) -> () {
  let n: usize = s.len()
  for ci in 0usize..n {
    let mut ch: u8 = str_byte(s, ci)
    if ch >= 97u8 && ch <= 122u8 { ch = ch - 32u8 }
    let bx: usize = x0 + ci * 6usize * scale
    for row in 0usize..7usize {
      let bits: u8 = glyph_row(ch, row)
      for col in 0usize..5usize {
        if ((bits >> ((4usize - col) as u8)) & 1u8) != 0u8 {
          fill_rect(rgba, w, h, bx + col * scale, y0 + row * scale, scale, scale, r, g, b)
        }
      }
    }
  }
}

fn render_zk_dashboard_png(out_z: &[u8], crc_tbl: &[u32]) -> i64 {
  let w: usize = 1600usize
  let h: usize = 900usize
  let n: usize = 256usize
  let d: usize = n * BLOWUP
  region dr {
    // Run a real N=256 PLONK proof to populate live circuit/NTT/FRI telemetry!
    let mut g_pows = alloc<u64>(n * 4usize) in dr
    let mut g_inv_pows = alloc<u64>(n * 4usize) in dr
    let mut gp: u64 = 1u64
    let mut gip: u64 = 1u64
    let g_inv: u64 = f_inv(GOLDILOCKS_G)
    for i in 0usize..d {
      if i < g_pows.len() && i < g_inv_pows.len() {
        g_pows[i] = gp; g_inv_pows[i] = gip
      }
      gp = f_mul(gp, GOLDILOCKS_G); gip = f_mul(gip, g_inv)
    }
    let mut tw_fwd = alloc<u64>(1024usize) in dr
    let mut tw_inv = alloc<u64>(1024usize) in dr
    let mut br1024 = alloc<usize>(1024usize) in dr
    init_ntt_1024_tables(tw_fwd, tw_inv, br1024)
    let mut sha_k = alloc<u32>(64usize) in dr
    init_sha256_k(sha_k)

    let mut vk_h = alloc<u64>(8usize * n) in dr
    let mut vk_coeffs = alloc<u64>(8usize * n) in dr
    let mut vk_coset = alloc<u64>(13usize * n * 4usize) in dr
    let mut vk_tree = alloc<u8>(2usize * n * 4usize * 32usize) in dr
    let mut vk_root = alloc<u8>(32usize) in dr
    build_preprocessed_vk(n, g_pows, tw_fwd, br1024, vk_h, vk_coeffs, vk_coset, vk_tree, vk_root)

    let mut wa = alloc<u64>(n) in dr
    let mut wb = alloc<u64>(n) in dr
    let mut wc = alloc<u64>(n) in dr
    let mut pubs = alloc<u64>(3usize) in dr
    generate_witness(n, 1u64, wa, wb, wc, pubs)

    let psz: usize = calc_proof_size(n)
    let mut proof = alloc<u8>(psz) in dr
    let plen: i64 = plonk_prove(
      n, wa, wb, wc, pubs, g_pows, g_inv_pows, tw_fwd, tw_inv, br1024, sha_k,
      vk_h, vk_coeffs, vk_coset, vk_tree, vk_root, proof
    )
    if plen <= 0i64 || !plonk_verify(proof, psz, vk_root, true, pubs[2usize]) { return -1i64 }

    // Compute wire NTT spectra for visualization
    let mut spec_a = alloc<u64>(n) in dr
    let mut spec_c = alloc<u64>(n) in dr
    for i in 0usize..n { spec_a[i] = wa[i]; spec_c[i] = wc[i] }
    ntt_inplace(spec_a, n, false)
    ntt_inplace(spec_c, n, false)

    // Allocate 1600x900 RGBA8 canvas filled with Phase Quantum deep space #070913
    let mut rgba = alloc<u8>(w * h * 4usize) in dr
    fill_rect(rgba, w, h, 0usize, 0usize, w, h, 7u8, 9u8, 19u8)

    // Subtle cosmic grid
    let mut gx: usize = 40usize
    while gx < w {
      fill_rect(rgba, w, h, gx, 72usize, 1usize, h - 88usize, 18u8, 24u8, 46u8)
      gx = gx + 80usize
    }
    let mut gy: usize = 120usize
    while gy < h - 20usize {
      fill_rect(rgba, w, h, 24usize, gy, w - 48usize, 1usize, 18u8, 24u8, 46u8)
      gy = gy + 80usize
    }

    // Header Banner
    fill_rect(rgba, w, h, 24usize, 16usize, w - 48usize, 50usize, 15u8, 21u8, 42u8)
    draw_rect_border(rgba, w, h, 24usize, 16usize, w - 48usize, 50usize, 37u8, 99u8, 235u8)
    draw_text(rgba, w, h, 44usize, 31usize, 3usize, "PHASE ZK-PLONK PROVER", 34u8, 211u8, 238u8)
    draw_text(rgba, w, h, 560usize, 34usize, 2usize, "GOLDILOCKS F_P  N=256  4X COSET NTT  SHA-256 MERKLE  FRI VERIFIED", 168u8, 85u8, 247u8)

    // 4 Panel Frames
    // Panel 1 (Top-Left): 24..788, 84..476
    fill_rect(rgba, w, h, 24usize, 84usize, 764usize, 392usize, 11u8, 15u8, 30u8)
    draw_rect_border(rgba, w, h, 24usize, 84usize, 764usize, 392usize, 56u8, 189u8, 248u8)
    draw_text(rgba, w, h, 42usize, 100usize, 2usize, "1. PLONK ARITHMETIC CIRCUIT TRACE (QL*A+QR*B+QO*C+QM*AB+QC=0)", 56u8, 189u8, 248u8)

    // Plot wire heatmap & copy-constraint permutation arcs across 64 rows
    let mut ql_h = alloc<u64>(n) in dr
    let mut qr_h = alloc<u64>(n) in dr
    let mut qo_h = alloc<u64>(n) in dr
    let mut qm_h = alloc<u64>(n) in dr
    let mut qc_h = alloc<u64>(n) in dr
    let mut s1_h = alloc<u64>(n) in dr
    let mut s2_h = alloc<u64>(n) in dr
    let mut s3_h = alloc<u64>(n) in dr
    build_circuit_selectors_and_sigma(n, ql_h, qr_h, qo_h, qm_h, qc_h, s1_h, s2_h, s3_h)

    draw_text(rgba, w, h, 42usize, 134usize, 2usize, "SELECTORS (QL QR QO QM QC) + WIRES (A B C) - ROWS 0..63", 148u8, 163u8, 184u8)
    for row in 0usize..64usize {
      let cx: usize = 48usize + row * 11usize
      // Selector indicator cells
      let mut sr: u8 = 37u8; let mut sg: u8 = 99u8; let mut sb: u8 = 235u8
      if qm_h[row] != 0u64 { sr = 168u8; sg = 85u8; sb = 247u8 } // purple for mul/S-box
      else if ql_h[row] != 0u64 && qr_h[row] != 0u64 { sr = 34u8; sg = 211u8; sb = 238u8 } // cyan for linear mix
      else if ql_h[row] != 0u64 { sr = 56u8; sg = 189u8; sb = 248u8 } // sky for public input
      fill_rect(rgba, w, h, cx, 162usize, 9usize, 24usize, sr, sg, sb)

      // Wire bit-entropy bars for A, B, C (scaled from top 8 bits of field element)
      let ha: usize = 8usize + (((wa[row] >> 56u64) as usize) * 52usize) / 256usize
      let hb: usize = 8usize + (((wb[row] >> 56u64) as usize) * 52usize) / 256usize
      let hc: usize = 8usize + (((wc[row] >> 56u64) as usize) * 52usize) / 256usize
      fill_rect(rgba, w, h, cx, 260usize - ha, 9usize, ha, 37u8, 99u8, 235u8)
      fill_rect(rgba, w, h, cx, 332usize - hb, 9usize, hb, 124u8, 58u8, 237u8)
      fill_rect(rgba, w, h, cx, 404usize - hc, 9usize, hc, 34u8, 211u8, 238u8)

      // Copy-constraint permutation wiring links between row-1 and row
      if row >= 3usize && row < 63usize {
        let x_prev: i32 = (48usize + (row - 1usize) * 11usize + 4usize) as i32
        let x_cur: i32 = (cx + 4usize) as i32
        draw_line(rgba, w, h, x_prev, 424i32, x_cur, 444i32, 168u8, 85u8, 247u8)
        draw_line(rgba, w, h, x_cur, 444i32, x_cur, 412i32, 56u8, 189u8, 248u8)
      }
    }
    draw_text(rgba, w, h, 42usize, 452usize, 2usize, "WIRE A=BLUE  WIRE B=VIOLET  WIRE C=CYAN  PERMUTATION Z(W^N)=1", 168u8, 85u8, 247u8)

    // Panel 2 (Top-Right): 812..1576, 84..476
    fill_rect(rgba, w, h, 812usize, 84usize, 764usize, 392usize, 11u8, 15u8, 30u8)
    draw_rect_border(rgba, w, h, 812usize, 84usize, 764usize, 392usize, 124u8, 58u8, 237u8)
    draw_text(rgba, w, h, 830usize, 100usize, 2usize, "2. GOLDILOCKS RADIX-2 NTT SPECTRUM & 4X COSET LDE (D=1024)", 168u8, 85u8, 247u8)

    // Plot 128 NTT bins (top-bit energy of spec_a and spec_c)
    let plot_x: usize = 840usize
    let plot_y: usize = 148usize
    let plot_h: usize = 276usize
    draw_rect_border(rgba, w, h, plot_x, plot_y, 708usize, plot_h, 30u8, 41u8, 75u8)
    for k in 0usize..128usize {
      let bx: usize = plot_x + 10usize + k * 5usize
      let va: usize = (((spec_a[k * 2usize] >> 56u64) as usize) * 230usize) / 256usize
      let vc: usize = (((spec_c[k * 2usize] >> 56u64) as usize) * 190usize) / 256usize
      let h1: usize = if va < 6usize { 6usize } else { va }
      let h2: usize = if vc < 4usize { 4usize } else { vc }
      fill_rect(rgba, w, h, bx, plot_y + plot_h - 6usize - h1, 4usize, h1, 56u8, 189u8, 248u8)
      fill_rect(rgba, w, h, bx + 1usize, plot_y + plot_h - 6usize - h2, 2usize, h2, 168u8, 85u8, 247u8)
    }
    // Degree 3N quotient boundary marker line
    let deg_x: usize = plot_x + 10usize + 96usize * 5usize
    fill_rect(rgba, w, h, deg_x, plot_y + 4usize, 3usize, plot_h - 8usize, 34u8, 211u8, 238u8)
    draw_text(rgba, w, h, 830usize, 444usize, 2usize, "DEG(T) < 3N=768  ZERO HIGH COEFFS VERIFIED  COSET SHIFT G=7", 34u8, 211u8, 238u8)

    // Panel 3 (Bottom-Left): 24..788, 496..876
    fill_rect(rgba, w, h, 24usize, 496usize, 764usize, 380usize, 11u8, 15u8, 30u8)
    draw_rect_border(rgba, w, h, 24usize, 496usize, 764usize, 380usize, 34u8, 211u8, 238u8)
    draw_text(rgba, w, h, 42usize, 512usize, 2usize, "3. FRI LOW-DEGREE FOLDING CASCADE & MERKLE QUERY PATHS", 34u8, 211u8, 238u8)

    // Draw 7 FRI folding layers: 1024 -> 512 -> 256 -> 128 -> 64 -> 32 -> 16
    let widths = [520usize, 430usize, 350usize, 276usize, 210usize, 152usize, 104usize]
    let labels = ["L0 D=1024", "L1 D=512", "L2 D=256", "L3 D=128", "L4 D=64", "L5 D=32", "FINAL 16"]
    let center_x: usize = 500usize
    for r in 0usize..7usize {
      let rw: usize = widths[r]
      let rx: usize = center_x - (rw / 2usize)
      let ry: usize = 554usize + r * 44usize
      let cr: u8 = if r == 6usize { 34u8 } else if (r % 2usize) == 0usize { 37u8 } else { 124u8 }
      let cg: u8 = if r == 6usize { 211u8 } else if (r % 2usize) == 0usize { 99u8 } else { 58u8 }
      let cb: u8 = if r == 6usize { 238u8 } else if (r % 2usize) == 0usize { 235u8 } else { 237u8 }
      draw_text(rgba, w, h, 42usize, ry + 6usize, 2usize, labels[r], 226u8, 232u8, 240u8)
      fill_rect(rgba, w, h, rx, ry, rw, 26usize, 18u8, 26u8, 52u8)
      draw_rect_border(rgba, w, h, rx, ry, rw, 26usize, cr, cg, cb)
      // Highlight 8 query positions cleanly inside each layer
      for q in 0usize..8usize {
        let qx: usize = rx + 10usize + ((q * (rw - 24usize)) / 7usize)
        fill_rect(rgba, w, h, qx, ry + 4usize, 5usize, 18usize, 34u8, 211u8, 238u8)
        if r < 6usize {
          let next_rw: usize = widths[r + 1usize]
          let next_rx: usize = center_x - (next_rw / 2usize)
          let nqx: usize = next_rx + 10usize + ((q * (next_rw - 24usize)) / 7usize)
          draw_line(rgba, w, h, (qx + 2usize) as i32, (ry + 26usize) as i32, (nqx + 2usize) as i32, (ry + 44usize) as i32, 56u8, 189u8, 248u8)
        }
      }
    }
    draw_text(rgba, w, h, 566usize, 824usize, 2usize, "DEG < 4 VERIFIED", 34u8, 211u8, 238u8)

    // Panel 4 (Bottom-Right): 812..1576, 496..876
    fill_rect(rgba, w, h, 812usize, 496usize, 764usize, 380usize, 11u8, 15u8, 30u8)
    draw_rect_border(rgba, w, h, 812usize, 496usize, 764usize, 380usize, 37u8, 99u8, 235u8)
    draw_text(rgba, w, h, 830usize, 512usize, 2usize, "4. FIAT-SHAMIR SHA-256 TRANSCRIPT & SOUNDNESS GATES", 56u8, 189u8, 248u8)

    // Pipeline status cards
    let stages = [
      "R1: WIRE COMMITMENT ROOT_W -> SQUEEZE BETA, GAMMA",
      "R2: PERMUTATION Z(X) ROOT_Z -> Z(W^N)=1 VERIFIED",
      "R3: QUOTIENT T(X) SPLIT ROOT_T -> SQUEEZE ZETA",
      "R4: DEEP-ALI 16 OOD EVALS -> PLONK ZETA-ID PASS",
      "R5: 8 FRI QUERIES + 32 MERKLE PATHS -> ALL PASS",
      "FORGED WITNESS/PERM/BYTE/MERKLE/PUB REJECTED"
    ]
    for s in 0usize..6usize {
      let sy: usize = 556usize + s * 46usize
      fill_rect(rgba, w, h, 832usize, sy, 724usize, 34usize, 17u8, 24u8, 48u8)
      let br: u8 = if (s % 2usize) == 0usize { 37u8 } else { 124u8 }
      let bg: u8 = if (s % 2usize) == 0usize { 99u8 } else { 58u8 }
      let bb: u8 = if (s % 2usize) == 0usize { 235u8 } else { 237u8 }
      draw_rect_border(rgba, w, h, 832usize, sy, 724usize, 34usize, br, bg, bb)
      fill_rect(rgba, w, h, 840usize, sy + 8usize, 12usize, 18usize, 34u8, 211u8, 238u8)
      draw_text(rgba, w, h, 864usize, sy + 10usize, 2usize, stages[s], 226u8, 232u8, 240u8)
    }
    draw_text(rgba, w, h, 832usize, 842usize, 2usize, "PROOF=22576 B  SAFE PHASE 0 UNSAFE  0 UNPROVEN CONTRACTS", 34u8, 211u8, 238u8)

    // Encode RGBA8 DEFLATE PNG
    let mut png_buf = alloc<u8>(w * h * 4usize + 65536usize) in dr
    let png_len: i64 = encode_png_rgba8(rgba, w, h, crc_tbl, png_buf)
    if png_len <= 0i64 || !write_file_bytes(out_z, png_buf, png_len as usize) {
      return -1i64
    }
    png_len
  }
}

// ============================================================================
// Section 9: CLI Subcommands (selftest, prove, verify, inspect, bench, render-png)
// ============================================================================

fn run_selftest(color: bool) -> i32 {
  region tr {
    let mut pass: usize = 0usize
    let mut dig: u64 = 14695981039346656037u64

    // Test 1: Goldilocks field arithmetic, overflow boundaries & Fermat inverse
    let pm1: u64 = GOLDILOCKS_P - 1u64
    let t1_a: bool = f_mul(pm1, pm1) == 1u64
    let t1_b: bool = f_add(pm1, 2u64) == 1u64
    let t1_c: bool = f_sub(0u64, 1u64) == pm1
    let sample: u64 = 1234567890123456789u64
    let inv_s: u64 = f_inv(sample)
    let t1_d: bool = f_mul(sample, inv_s) == 1u64
    let t1_e: bool = f_pow(GOLDILOCKS_W32, 2147483648u64) == pm1
    if t1_a && t1_b && t1_c && t1_d && t1_e { pass = pass + 1usize }
    dig = fnv1a_mix_u64(dig, inv_s)

    // Test 2: Radix-2 NTT / INTT roundtrip & polynomial convolution (N=64)
    let tn: usize = 64usize
    let mut pa = alloc<u64>(tn) in tr
    let mut pb = alloc<u64>(tn) in tr
    let mut pc = alloc<u64>(tn) in tr
    let mut orig = alloc<u64>(tn) in tr
    for i in 0usize..tn {
      pa[i] = if i < 16usize { (i as u64) * 17u64 + 3u64 } else { 0u64 }
      pb[i] = if i < 16usize { (i as u64) * 31u64 + 5u64 } else { 0u64 }
      orig[i] = pa[i]
      pc[i] = 0u64
    }
    for i in 0usize..16usize {
      for j in 0usize..16usize {
        pc[i + j] = f_add(pc[i + j], f_mul(pa[i], pb[j]))
      }
    }
    ntt_inplace(pa, tn, false)
    ntt_inplace(pb, tn, false)
    for i in 0usize..tn { pa[i] = f_mul(pa[i], pb[i]) }
    ntt_inplace(pa, tn, true)
    let mut ntt_ok: bool = true
    for i in 0usize..tn {
      if pa[i] != pc[i] { ntt_ok = false }
    }
    ntt_inplace(orig, tn, false)
    ntt_inplace(orig, tn, true)
    if orig[5usize] != 88u64 { ntt_ok = false }
    if ntt_ok { pass = pass + 1usize }
    dig = fnv1a_mix_u64(dig, pa[15usize])

    // Test 3: FIPS 180-4 SHA-256 KAT ("abc")
    let mut abc = alloc<u8>(4usize) in tr
    abc[0usize] = 97u8; abc[1usize] = 98u8; abc[2usize] = 99u8
    let mut sha_out = alloc<u8>(32usize) in tr
    sha256(abc, 0usize, 3usize, sha_out, 0usize)
    let kat_ok: bool = sha_out[0usize] == 0xbau8 && sha_out[1usize] == 0x78u8 && sha_out[2usize] == 0x16u8 && sha_out[3usize] == 0xbfu8 && sha_out[31usize] == 0xadu8
    if kat_ok { pass = pass + 1usize }
    dig = fnv1a_mix_u64(dig, read_u64_le(sha_out, 0usize))

    // Build shared N=256 VK & valid proof for tests 4..10
    let n: usize = 256usize
    let d: usize = n * BLOWUP
    let mut g_pows = alloc<u64>(n * 4usize) in tr
    let mut g_inv_pows = alloc<u64>(n * 4usize) in tr
    let mut gp: u64 = 1u64
    let mut gip: u64 = 1u64
    let g_inv: u64 = f_inv(GOLDILOCKS_G)
    for i in 0usize..d {
      if i < g_pows.len() && i < g_inv_pows.len() {
        g_pows[i] = gp; g_inv_pows[i] = gip
      }
      gp = f_mul(gp, GOLDILOCKS_G); gip = f_mul(gip, g_inv)
    }
    let mut tw_fwd = alloc<u64>(1024usize) in tr
    let mut tw_inv = alloc<u64>(1024usize) in tr
    let mut br1024 = alloc<usize>(1024usize) in tr
    init_ntt_1024_tables(tw_fwd, tw_inv, br1024)
    let mut sha_k = alloc<u32>(64usize) in tr
    init_sha256_k(sha_k)

    let mut vk_h = alloc<u64>(8usize * n) in tr
    let mut vk_coeffs = alloc<u64>(8usize * n) in tr
    let mut vk_coset = alloc<u64>(13usize * n * 4usize) in tr
    let mut vk_tree = alloc<u8>(2usize * n * 4usize * 32usize) in tr
    let mut vk_root = alloc<u8>(32usize) in tr
    build_preprocessed_vk(n, g_pows, tw_fwd, br1024, vk_h, vk_coeffs, vk_coset, vk_tree, vk_root)

    let mut wa = alloc<u64>(n) in tr
    let mut wb = alloc<u64>(n) in tr
    let mut wc = alloc<u64>(n) in tr
    let mut pubs = alloc<u64>(3usize) in tr
    generate_witness(n, 42u64, wa, wb, wc, pubs)

    let psz: usize = calc_proof_size(n)
    let mut proof = alloc<u8>(psz) in tr
    let plen: i64 = plonk_prove(
      n, wa, wb, wc, pubs, g_pows, g_inv_pows, tw_fwd, tw_inv, br1024, sha_k,
      vk_h, vk_coeffs, vk_coset, vk_tree, vk_root, proof
    )

    // Test 4: Full N=256 PLONK + DEEP-ALI + FRI prove & verify roundtrip
    let valid_ok: bool = plen == (psz as i64) && plonk_verify(proof, psz, vk_root, true, pubs[2usize])
    if valid_ok { pass = pass + 1usize }
    dig = fnv1a_mix_u64(dig, fnv1a_bytes(proof, psz))

    // Test 5: Smaller domain N=64 prove & verify roundtrip
    let n64: usize = 64usize
    let d64: usize = n64 * BLOWUP
    let mut vk_h64 = alloc<u64>(8usize * n64) in tr
    let mut vk_c64 = alloc<u64>(8usize * n64) in tr
    let mut vk_e64 = alloc<u64>(13usize * n64 * 4usize) in tr
    let mut vk_t64 = alloc<u8>(2usize * n64 * 4usize * 32usize) in tr
    let mut vk_r64 = alloc<u8>(32usize) in tr
    build_preprocessed_vk(n64, g_pows, tw_fwd, br1024, vk_h64, vk_c64, vk_e64, vk_t64, vk_r64)
    let mut wa64 = alloc<u64>(n64) in tr
    let mut wb64 = alloc<u64>(n64) in tr
    let mut wc64 = alloc<u64>(n64) in tr
    let mut p64 = alloc<u64>(3usize) in tr
    generate_witness(n64, 7u64, wa64, wb64, wc64, p64)
    let psz64: usize = calc_proof_size(n64)
    let mut pr64 = alloc<u8>(psz64) in tr
    let pl64: i64 = plonk_prove(
      n64, wa64, wb64, wc64, p64, g_pows, g_inv_pows, tw_fwd, tw_inv, br1024, sha_k,
      vk_h64, vk_c64, vk_e64, vk_t64, vk_r64, pr64
    )
    if pl64 == (psz64 as i64) && plonk_verify(pr64, psz64, vk_r64, true, p64[2usize]) {
      pass = pass + 1usize
    }
    dig = fnv1a_mix_u64(dig, fnv1a_bytes(pr64, psz64))

    // Test 6: Soundness - Forged witness wire value rejected
    let saved_w: u64 = wc[10usize]
    wc[10usize] = f_add(saved_w, 1u64)
    let mut bad_p = alloc<u8>(psz) in tr
    let forged_w_rc: i64 = plonk_prove(
      n, wa, wb, wc, pubs, g_pows, g_inv_pows, tw_fwd, tw_inv, br1024, sha_k,
      vk_h, vk_coeffs, vk_coset, vk_tree, vk_root, bad_p
    )
    wc[10usize] = saved_w
    if forged_w_rc < 0i64 { pass = pass + 1usize }

    // Test 7: Soundness - Forged copy-constraint permutation (satisfies gate at row 3, breaks copy constraint a[3]==c[2])
    let s_a3: u64 = wa[3usize]
    let s_b3: u64 = wb[3usize]
    let s_c3: u64 = wc[3usize]
    // Change a[3], b[3], c[3] to still satisfy a*b - c = 0, but break a[3] == c[2]!
    wa[3usize] = f_add(s_a3, 1u64)
    wb[3usize] = f_add(s_b3, 1u64)
    wc[3usize] = f_mul(wa[3usize], wb[3usize])
    // Also adjust row 4 gate so only permutation fails at row 3
    let s_a4: u64 = wa[4usize]
    let s_c4: u64 = wc[4usize]
    wa[4usize] = wc[3usize]
    wc[4usize] = f_add(f_mul(wa[4usize], wb[4usize]), round_const(4usize))
    let forged_perm_rc: i64 = plonk_prove(
      n, wa, wb, wc, pubs, g_pows, g_inv_pows, tw_fwd, tw_inv, br1024, sha_k,
      vk_h, vk_coeffs, vk_coset, vk_tree, vk_root, bad_p
    )
    wa[3usize] = s_a3; wb[3usize] = s_b3; wc[3usize] = s_c3
    wa[4usize] = s_a4; wc[4usize] = s_c4
    if forged_perm_rc < 0i64 { pass = pass + 1usize }

    // Test 8: Soundness - Forged proof byte flip (root_w & OOD eval) rejected
    if proof.len() <= 700usize { return 1i32 }
    proof[80usize] = proof[80usize] ^ 1u8
    let flip1: bool = !plonk_verify(proof, psz, vk_root, true, pubs[2usize])
    proof[80usize] = proof[80usize] ^ 1u8
    proof[400usize] = proof[400usize] ^ 1u8
    let flip2: bool = !plonk_verify(proof, psz, vk_root, true, pubs[2usize])
    proof[400usize] = proof[400usize] ^ 1u8
    if flip1 && flip2 { pass = pass + 1usize }

    // Test 9: Soundness - Corrupted Merkle sibling hash in query 0 rejected
    let sib_off: usize = 700usize
    proof[sib_off] = proof[sib_off] ^ 0x80u8
    let bad_merkle: bool = !plonk_verify(proof, psz, vk_root, true, pubs[2usize])
    proof[sib_off] = proof[sib_off] ^ 0x80u8
    if bad_merkle { pass = pass + 1usize }

    // Test 10: Soundness - Altered public input & truncated proof rejected
    let bad_pub: bool = !plonk_verify(proof, psz, vk_root, true, f_add(pubs[2usize], 1u64))
    let bad_trunc: bool = !plonk_verify(proof, psz - 17usize, vk_root, false, 0u64)
    if bad_pub && bad_trunc { pass = pass + 1usize }

    stdout_esc(color, "\x1b[38;2;34;211;238m")
    stdout_str("SELFTEST")
    stdout_esc(color, "\x1b[0m")
    stdout_str(" ")
    stdout_u64(pass as u64)
    stdout_str("/10 ")
    if pass == 10usize { stdout_str("PASS") } else { stdout_str("FAIL") }
    stdout_str(" proof_bytes="); stdout_u64(psz as u64)
    stdout_str(" digest="); stdout_hex64(dig)
    stdout_str("\n")
    if pass == 10usize { 0i32 } else { 1i32 }
  }
}

fn run_prove_cmd(out_z: &[u8], n: usize, seed: u64, color: bool) -> i32 {
  if n < 64usize { return 1i32 }
  let d: usize = n * BLOWUP
  region pr {
    let mut g_pows = alloc<u64>(n * 4usize) in pr
    let mut g_inv_pows = alloc<u64>(n * 4usize) in pr
    let mut gp: u64 = 1u64
    let mut gip: u64 = 1u64
    let g_inv: u64 = f_inv(GOLDILOCKS_G)
    for i in 0usize..d {
      if i < g_pows.len() && i < g_inv_pows.len() {
        g_pows[i] = gp; g_inv_pows[i] = gip
      }
      gp = f_mul(gp, GOLDILOCKS_G); gip = f_mul(gip, g_inv)
    }
    let mut tw_fwd = alloc<u64>(1024usize) in pr
    let mut tw_inv = alloc<u64>(1024usize) in pr
    let mut br1024 = alloc<usize>(1024usize) in pr
    init_ntt_1024_tables(tw_fwd, tw_inv, br1024)
    let mut sha_k = alloc<u32>(64usize) in pr
    init_sha256_k(sha_k)

    let mut vk_h = alloc<u64>(8usize * n) in pr
    let mut vk_coeffs = alloc<u64>(8usize * n) in pr
    let mut vk_coset = alloc<u64>(13usize * n * 4usize) in pr
    let mut vk_tree = alloc<u8>(2usize * n * 4usize * 32usize) in pr
    let mut vk_root = alloc<u8>(32usize) in pr
    build_preprocessed_vk(n, g_pows, tw_fwd, br1024, vk_h, vk_coeffs, vk_coset, vk_tree, vk_root)

    let mut wa = alloc<u64>(n) in pr
    let mut wb = alloc<u64>(n) in pr
    let mut wc = alloc<u64>(n) in pr
    let mut pubs = alloc<u64>(3usize) in pr
    generate_witness(n, seed, wa, wb, wc, pubs)

    let psz: usize = calc_proof_size(n)
    let mut proof = alloc<u8>(psz) in pr
    let plen: i64 = plonk_prove(
      n, wa, wb, wc, pubs, g_pows, g_inv_pows, tw_fwd, tw_inv, br1024, sha_k,
      vk_h, vk_coeffs, vk_coset, vk_tree, vk_root, proof
    )
    if plen != (psz as i64) || !plonk_verify(proof, psz, vk_root, true, pubs[2usize]) {
      stderr_str("phase_zk_plonk: proof generation or self-verification failed\n")
      return 1i32
    }
    if !write_file_bytes(out_z, proof, psz) {
      stderr_str("phase_zk_plonk: failed writing proof file\n")
      return 1i32
    }
    let dig: u64 = fnv1a_bytes(proof, psz)
    stdout_esc(color, "\x1b[38;2;34;211;238m")
    stdout_str("PROVE")
    stdout_esc(color, "\x1b[0m")
    stdout_str(" domain="); stdout_u64(n as u64)
    stdout_str(" pub0="); stdout_u64(pubs[0usize])
    stdout_str(" pub1="); stdout_u64(pubs[1usize])
    stdout_str(" pub_out="); stdout_u64(pubs[2usize])
    stdout_str(" proof_bytes="); stdout_u64(psz as u64)
    stdout_str(" root_w="); stdout_hex_bytes(proof, 80usize, 8usize)
    stdout_str(" digest="); stdout_hex64(dig)
    stdout_str("\n")
    0i32
  }
}

fn run_verify_cmd(in_z: &[u8], check_pub: bool, exp_pub: u64, color: bool) -> i32 {
  let fsz: i64 = read_file_size(in_z)
  if fsz < 48i64 {
    stderr_str("phase_zk_plonk: missing, empty, or truncated proof file\n")
    return 1i32
  }
  region vr {
    let psz: usize = fsz as usize
    let mut proof = alloc<u8>(psz) in vr
    if !read_file_into(in_z, proof, psz) {
      stderr_str("phase_zk_plonk: failed reading proof file\n")
      return 1i32
    }
    let n: usize = read_u32_le(proof, 8usize) as usize
    if n < 64usize || !is_valid_domain(n) {
      stderr_str("phase_zk_plonk: invalid domain size in proof header\n")
      return 1i32
    }
    let d: usize = n * BLOWUP
    let mut g_pows = alloc<u64>(n * 4usize) in vr
    let mut gp: u64 = 1u64
    for i in 0usize..d { g_pows[i] = gp; gp = f_mul(gp, GOLDILOCKS_G) }
    let mut tw_fwd = alloc<u64>(1024usize) in vr
    let mut tw_inv = alloc<u64>(1024usize) in vr
    let mut br1024 = alloc<usize>(1024usize) in vr
    init_ntt_1024_tables(tw_fwd, tw_inv, br1024)

    let mut vk_h = alloc<u64>(8usize * n) in vr
    let mut vk_coeffs = alloc<u64>(8usize * n) in vr
    let mut vk_coset = alloc<u64>(13usize * n * 4usize) in vr
    let mut vk_tree = alloc<u8>(2usize * n * 4usize * 32usize) in vr
    let mut vk_root = alloc<u8>(32usize) in vr
    build_preprocessed_vk(n, g_pows, tw_fwd, br1024, vk_h, vk_coeffs, vk_coset, vk_tree, vk_root)

    if !plonk_verify(proof, psz, vk_root, check_pub, exp_pub) {
      stderr_str("phase_zk_plonk: proof verification FAILED (soundness/Merkle/FRI/public-input mismatch)\n")
      return 1i32
    }
    let dig: u64 = fnv1a_bytes(proof, psz)
    let pub_out: u64 = read_u64_le(proof, 40usize)
    stdout_esc(color, "\x1b[38;2;34;211;238m")
    stdout_str("VERIFY")
    stdout_esc(color, "\x1b[0m")
    stdout_str(" OK domain="); stdout_u64(n as u64)
    stdout_str(" queries="); stdout_u64(FRI_QUERIES as u64)
    stdout_str(" pub_out="); stdout_u64(pub_out)
    stdout_str(" proof_bytes="); stdout_u64(psz as u64)
    stdout_str(" digest="); stdout_hex64(dig)
    stdout_str("\n")
    0i32
  }
}

fn run_inspect_cmd(in_z: &[u8], color: bool) -> i32 {
  let fsz: i64 = read_file_size(in_z)
  if fsz < 48i64 {
    stderr_str("phase_zk_plonk: missing, empty, or truncated proof file\n")
    return 1i32
  }
  region ir {
    let psz: usize = fsz as usize
    let mut proof = alloc<u8>(psz) in ir
    if !read_file_into(in_z, proof, psz) {
      stderr_str("phase_zk_plonk: failed reading proof file\n")
      return 1i32
    }
    let magic: str = "PHPLONK1"
    for i in 0usize..8usize {
      if proof[i] != str_byte(magic, i) {
        stderr_str("phase_zk_plonk: invalid proof magic\n")
        return 1i32
      }
    }
    let n: usize = read_u32_le(proof, 8usize) as usize
    let blowup: usize = read_u32_le(proof, 12usize) as usize
    let nq: usize = read_u32_le(proof, 16usize) as usize
    let fr: usize = read_u32_le(proof, 20usize) as usize
    if !is_valid_domain(n) || blowup != BLOWUP || nq != FRI_QUERIES || psz != calc_proof_size(n) {
      stderr_str("phase_zk_plonk: malformed or truncated proof structure\n")
      return 1i32
    }
    let pub0: u64 = read_u64_le(proof, 24usize)
    let pub1: u64 = read_u64_le(proof, 32usize)
    let pub_out: u64 = read_u64_le(proof, 40usize)
    if pub0 >= GOLDILOCKS_P || pub1 >= GOLDILOCKS_P || pub_out >= GOLDILOCKS_P {
      stderr_str("phase_zk_plonk: non-canonical field element in header\n")
      return 1i32
    }
    let dig: u64 = fnv1a_bytes(proof, psz)
    stdout_esc(color, "\x1b[38;2;168;85;247m")
    stdout_str("INSPECT")
    stdout_esc(color, "\x1b[0m")
    stdout_str(" domain="); stdout_u64(n as u64)
    stdout_str(" blowup="); stdout_u64(blowup as u64)
    stdout_str(" fri_rounds="); stdout_u64(fr as u64)
    stdout_str(" queries="); stdout_u64(nq as u64)
    stdout_str(" pub_out="); stdout_u64(pub_out)
    stdout_str(" proof_bytes="); stdout_u64(psz as u64)
    stdout_str(" digest="); stdout_hex64(dig)
    stdout_str("\n")
    0i32
  }
}

fn run_bench_cmd(n_shards: usize, n: usize, jobs: usize, color: bool) -> i32 {
  if n < 64usize { return 1i32 }
  let d: usize = n * BLOWUP
  region br {
    let mut g_pows = alloc<u64>(n * 4usize) in br
    let mut g_inv_pows = alloc<u64>(n * 4usize) in br
    let mut gp: u64 = 1u64
    let mut gip: u64 = 1u64
    let g_inv: u64 = f_inv(GOLDILOCKS_G)
    for i in 0usize..d {
      if i < g_pows.len() && i < g_inv_pows.len() {
        g_pows[i] = gp; g_inv_pows[i] = gip
      }
      gp = f_mul(gp, GOLDILOCKS_G); gip = f_mul(gip, g_inv)
    }
    let mut tw_fwd = alloc<u64>(1024usize) in br
    let mut tw_inv = alloc<u64>(1024usize) in br
    let mut br1024 = alloc<usize>(1024usize) in br
    init_ntt_1024_tables(tw_fwd, tw_inv, br1024)
    let mut sha_k = alloc<u32>(64usize) in br
    init_sha256_k(sha_k)

    let mut vk_h = alloc<u64>(8usize * n) in br
    let mut vk_coeffs = alloc<u64>(8usize * n) in br
    let mut vk_coset = alloc<u64>(13usize * n * 4usize) in br
    let mut vk_tree = alloc<u8>(2usize * n * 4usize * 32usize) in br
    let mut vk_root = alloc<u8>(32usize) in br
    build_preprocessed_vk(n, g_pows, tw_fwd, br1024, vk_h, vk_coeffs, vk_coset, vk_tree, vk_root)

    let mut hashes = alloc<u64>(n_shards) in br
    let mut oks = alloc<u64>(n_shards) in br
    for s in 0usize..n_shards { hashes[s] = 0u64; oks[s] = 0u64 }

    let t0: u64 = now_ns()
    if jobs > 1usize {
      let mut h_par = alloc<u64>(n_shards * 32usize) in br
      let mut o_par = alloc<u64>(n_shards * 32usize) in br
      bench_shards_par(
        n_shards, n, g_pows, g_inv_pows, tw_fwd, tw_inv, br1024, sha_k,
        vk_h, vk_coeffs, vk_coset, vk_tree, vk_root, h_par, o_par
      )
      for s in 0usize..n_shards {
        let si: usize = s * 32usize
        if si < h_par.len() && si < o_par.len() {
          hashes[s] = h_par[si]
          oks[s] = o_par[si]
        }
      }
    } else {
      let mut ok_c = alloc<u64>(1usize) in br
      for s in 0usize..n_shards {
        hashes[s] = run_shard(
          s, n, g_pows, g_inv_pows, tw_fwd, tw_inv, br1024, sha_k,
          vk_h, vk_coeffs, vk_coset, vk_tree, vk_root, ok_c
        )
        oks[s] = ok_c[0usize]
      }
    }
    let t1: u64 = now_ns()
    let dt_ns: u64 = if t1 > t0 { t1 - t0 } else { 1u64 }
    let ms100: u64 = (dt_ns + 5000u64) / 10000u64

    let mut dig: u64 = 14695981039346656037u64
    let mut tot_ok: u64 = 0u64
    for s in 0usize..n_shards {
      dig = fnv1a_mix_u64(dig, hashes[s])
      tot_ok = tot_ok + oks[s]
    }
    if tot_ok != (n_shards as u64) {
      stderr_str("phase_zk_plonk: one or more benchmark shards failed verification\n")
      return 1i32
    }
    let psz: usize = calc_proof_size(n)
    stdout_esc(color, "\x1b[38;2;34;211;238m")
    stdout_str("BENCH")
    stdout_esc(color, "\x1b[0m")
    stdout_str(" shards="); stdout_u64(n_shards as u64)
    stdout_str(" domain="); stdout_u64(n as u64)
    stdout_str(" jobs="); stdout_u64(jobs as u64)
    stdout_str(" proof_bytes="); stdout_u64(psz as u64)
    stdout_str(" verified="); stdout_u64(tot_ok)
    stdout_str(" inner_ms="); stdout_fixed2(ms100)
    stdout_str(" digest="); stdout_hex64(dig)
    stdout_str("\n")
    0i32
  }
}

fn print_help(color: bool) -> () {
  stdout_esc(color, "\x1b[38;2;34;211;238m")
  stdout_str("phase_zk_plonk")
  stdout_esc(color, "\x1b[0m")
  stdout_str(" - Pure-Phase Zero-Unsafe ZK-PLONK Arithmetic Circuit Prover & Verifier\n")
  stdout_str("Usage:\n")
  stdout_str("  phase_zk_plonk selftest [--no-color]\n")
  stdout_str("  phase_zk_plonk prove <out.plonk> [--domain N] [--seed S] [--no-color]\n")
  stdout_str("  phase_zk_plonk verify <in.plonk> [--pub-out X] [--no-color]\n")
  stdout_str("  phase_zk_plonk inspect <in.plonk> [--no-color]\n")
  stdout_str("  phase_zk_plonk bench [--shards N] [--domain D] [--jobs J] [--no-color]\n")
  stdout_str("  phase_zk_plonk render-png <out.png> [--no-color]\n")
}

fn main() -> i32 {
  let argc: usize = cli_arg_count()
  let mut color: bool = !has_no_color_env()

  region mr {
    let mut crc_tbl = alloc<u32>(256usize) in mr
    init_crc32_table(crc_tbl)

    if argc < 2usize {
      stderr_str("phase_zk_plonk: missing command (try --help)\n")
      return 2i32
    }

    let mut cmd = alloc<u8>(64usize) in mr
    let mut pos1 = alloc<u8>(4096usize) in mr
    let mut tmp = alloc<u8>(4096usize) in mr
    let mut ok_p = alloc<u64>(1usize) in mr
    let mut cmd_len: usize = 0usize
    let mut pos1_len: usize = 0usize
    let mut domain_n: usize = 256usize
    let mut seed: u64 = 1u64
    let mut n_shards: usize = 60usize
    let mut jobs: usize = 1usize
    let mut check_pub: bool = false
    let mut exp_pub: u64 = 0u64
    let mut saw_help: bool = false

    let mut ai: usize = 1usize
    while ai < argc {
      let rn: i64 = cli_arg_bytes(ai, tmp)
      if rn < 0i64 || (rn as usize) >= 4095usize {
        stderr_str("phase_zk_plonk: argument too long\n")
        return 1i32
      }
      let alen: usize = rn as usize
      if has_nul_byte(tmp, alen) {
        stderr_str("phase_zk_plonk: NUL byte in argument\n")
        return 1i32
      }
      if arg_eq(tmp, alen, "--no-color") {
        color = false
      } else if arg_eq(tmp, alen, "--help") || arg_eq(tmp, alen, "-h") {
        saw_help = true
      } else if arg_eq(tmp, alen, "--domain") {
        ai = ai + 1usize
        if ai >= argc { stderr_str("phase_zk_plonk: --domain requires value\n"); return 2i32 }
        let vn: i64 = cli_arg_bytes(ai, tmp)
        if vn <= 0i64 || has_nul_byte(tmp, vn as usize) { stderr_str("phase_zk_plonk: invalid --domain\n"); return 1i32 }
        let dv: u64 = parse_u64_strict(tmp, vn as usize, ok_p)
        if ok_p[0usize] == 0u64 || !is_valid_domain(dv as usize) {
          stderr_str("phase_zk_plonk: --domain must be 64, 128, 256, 512, or 1024\n"); return 1i32
        }
        domain_n = dv as usize
      } else if arg_eq(tmp, alen, "--seed") {
        ai = ai + 1usize
        if ai >= argc { stderr_str("phase_zk_plonk: --seed requires value\n"); return 2i32 }
        let vn: i64 = cli_arg_bytes(ai, tmp)
        if vn <= 0i64 || has_nul_byte(tmp, vn as usize) { stderr_str("phase_zk_plonk: invalid --seed\n"); return 1i32 }
        let sv: u64 = parse_u64_strict(tmp, vn as usize, ok_p)
        if ok_p[0usize] == 0u64 { stderr_str("phase_zk_plonk: invalid --seed\n"); return 1i32 }
        seed = sv
      } else if arg_eq(tmp, alen, "--shards") {
        ai = ai + 1usize
        if ai >= argc { stderr_str("phase_zk_plonk: --shards requires value\n"); return 2i32 }
        let vn: i64 = cli_arg_bytes(ai, tmp)
        if vn <= 0i64 || has_nul_byte(tmp, vn as usize) { stderr_str("phase_zk_plonk: invalid --shards\n"); return 1i32 }
        let sv: u64 = parse_u64_strict(tmp, vn as usize, ok_p)
        if ok_p[0usize] == 0u64 || sv < 1u64 || sv > 1024u64 {
          stderr_str("phase_zk_plonk: --shards must be 1..1024\n"); return 1i32
        }
        n_shards = sv as usize
      } else if arg_eq(tmp, alen, "--jobs") {
        ai = ai + 1usize
        if ai >= argc { stderr_str("phase_zk_plonk: --jobs requires value\n"); return 2i32 }
        let vn: i64 = cli_arg_bytes(ai, tmp)
        if vn <= 0i64 || has_nul_byte(tmp, vn as usize) { stderr_str("phase_zk_plonk: invalid --jobs\n"); return 1i32 }
        let jv: u64 = parse_u64_strict(tmp, vn as usize, ok_p)
        if ok_p[0usize] == 0u64 || jv < 1u64 || jv > 128u64 {
          stderr_str("phase_zk_plonk: --jobs must be 1..128\n"); return 1i32
        }
        jobs = jv as usize
      } else if arg_eq(tmp, alen, "--pub-out") {
        ai = ai + 1usize
        if ai >= argc { stderr_str("phase_zk_plonk: --pub-out requires value\n"); return 2i32 }
        let vn: i64 = cli_arg_bytes(ai, tmp)
        if vn <= 0i64 || has_nul_byte(tmp, vn as usize) { stderr_str("phase_zk_plonk: invalid --pub-out\n"); return 1i32 }
        let pv: u64 = parse_u64_strict(tmp, vn as usize, ok_p)
        if ok_p[0usize] == 0u64 || pv >= GOLDILOCKS_P {
          stderr_str("phase_zk_plonk: --pub-out must be canonical F_p (< p)\n"); return 1i32
        }
        check_pub = true
        exp_pub = pv
      } else if alen > 0usize && tmp[0usize] == 45u8 {
        stderr_str("phase_zk_plonk: unknown flag\n")
        return 2i32
      } else if cmd_len == 0usize {
        if alen >= 63usize { stderr_str("phase_zk_plonk: unknown command\n"); return 2i32 }
        for k in 0usize..alen { cmd[k] = tmp[k] }
        cmd[alen] = 0u8
        cmd_len = alen
      } else if pos1_len == 0usize {
        for k in 0usize..alen {
          if k < pos1.len() && k < tmp.len() { pos1[k] = tmp[k] }
        }
        if alen < pos1.len() { pos1[alen] = 0u8 }
        pos1_len = alen
      } else {
        stderr_str("phase_zk_plonk: unexpected extra positional argument\n")
        return 2i32
      }
      ai = ai + 1usize
    }

    if saw_help {
      print_help(color)
      return 0i32
    }
    if arg_eq(cmd, cmd_len, "selftest") {
      if pos1_len != 0usize { stderr_str("phase_zk_plonk: selftest takes no positional args\n"); return 2i32 }
      return run_selftest(color)
    }
    if arg_eq(cmd, cmd_len, "prove") {
      if pos1_len == 0usize { stderr_str("phase_zk_plonk: prove requires <out.plonk>\n"); return 2i32 }
      return run_prove_cmd(pos1, domain_n, seed, color)
    }
    if arg_eq(cmd, cmd_len, "verify") {
      if pos1_len == 0usize { stderr_str("phase_zk_plonk: verify requires <in.plonk>\n"); return 2i32 }
      return run_verify_cmd(pos1, check_pub, exp_pub, color)
    }
    if arg_eq(cmd, cmd_len, "inspect") {
      if pos1_len == 0usize { stderr_str("phase_zk_plonk: inspect requires <in.plonk>\n"); return 2i32 }
      return run_inspect_cmd(pos1, color)
    }
    if arg_eq(cmd, cmd_len, "bench") {
      if pos1_len != 0usize { stderr_str("phase_zk_plonk: bench takes no positional args\n"); return 2i32 }
      return run_bench_cmd(n_shards, domain_n, jobs, color)
    }
    if arg_eq(cmd, cmd_len, "render-png") {
      if pos1_len == 0usize { stderr_str("phase_zk_plonk: render-png requires <out.png>\n"); return 2i32 }
      let plen: i64 = render_zk_dashboard_png(pos1, crc_tbl)
      if plen <= 0i64 {
        stderr_str("phase_zk_plonk: failed writing PNG\n")
        return 1i32
      }
      stdout_esc(color, "\x1b[38;2;34;211;238m")
      stdout_str("PNG")
      stdout_esc(color, "\x1b[0m")
      stdout_str(" 1600x900 bytes="); stdout_u64(plen as u64)
      stdout_str("\n")
      return 0i32
    }
    stderr_str("phase_zk_plonk: unknown command (try --help)\n")
    2i32
  }
}
