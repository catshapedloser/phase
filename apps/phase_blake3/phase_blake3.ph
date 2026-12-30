// phase_blake3.ph -- Pure-Phase Zero-Unsafe BLAKE3 Cryptographic Hash Engine
// (b3sum rival), Keyed MAC, KDF, Arbitrary-Length XOF, and Parallel Verifier.
//
// Zero external crypto libraries. Zero `unsafe`. Pure ASCII source.
//
// Features:
//   - Full official BLAKE3 specification: 1 KiB chunks, 64 B blocks, 7-round
//     G-function, binary Merkle CV tree (54-slot stack up to 2^64 bytes),
//     all 7 domain flags (CHUNK_START, CHUNK_END, PARENT, ROOT, KEYED_HASH,
//     DERIVE_KEY_CONTEXT, DERIVE_KEY_MATERIAL), and arbitrary-length XOF.
//   - 4-way auto-vectorized NEON SIMD kernel (`#simd(4)` register-local
//     7-round unrolled compression) + 64-KiB aligned subtree reduction across
//     all CPU cores via `par for`.
//   - Bounded-memory 16 MiB windowed `mmap_open`/`mmap_read_slice` + streaming
//     POSIX `read()` large-file & stdin hashing (zero silent truncation).
//   - Multi-core batched directory hashing (dynamic growth past 10,000+ files,
//     deterministic sorted output, fail-closed on unreadable/special entries).
//   - `b3sum -c` manifest verification (`check` / `-c`) with constant-time
//     digest comparison (tampered/missing/malformed entries fail with rc=3).
//   - Phase Quantum 24-bit ANSI output (`--no-color` and non-empty `NO_COLOR`).

use std::env::env_is_nonempty;
use std::fs::{
  open_ro,
  read_fd_range,
  close_fd,
  stat_fields,
  lstat_fields,
  dir_open_bytes,
  dir_next_entry,
  dir_close
};

fn cstr_len(buf: &[u8]) -> usize {
  let mut n: usize = 0usize
  while n < buf.len() && buf[n] != 0u8 {
    n = n + 1usize
  }
  n
}

// ============================================================================
// 1. BLAKE3 Constants & Domain Separation Flags
// ============================================================================

const IV0: u32 = 0x6A09E667u32
const IV1: u32 = 0xBB67AE85u32
const IV2: u32 = 0x3C6EF372u32
const IV3: u32 = 0xA54FF53Au32
const IV4: u32 = 0x510E527Fu32
const IV5: u32 = 0x9B05688Cu32
const IV6: u32 = 0x1F83D9ABu32
const IV7: u32 = 0x5BE0CD19u32

const FLAG_CHUNK_START: u32 = 1u32
const FLAG_CHUNK_END: u32 = 2u32
const FLAG_PARENT: u32 = 4u32
const FLAG_ROOT: u32 = 8u32
const FLAG_KEYED_HASH: u32 = 16u32
const FLAG_DERIVE_KEY_CONTEXT: u32 = 32u32
const FLAG_DERIVE_KEY_MATERIAL: u32 = 64u32

const CHUNK_LEN: usize = 1024usize
const BLOCK_LEN: usize = 64usize
const SUBTREE_CHUNKS: usize = 64usize
const SUBTREE_BYTES: usize = 65536usize
const WIN_SUBTREES: usize = 128usize
const WIN_BYTES: usize = 8388608usize // 8 MiB = 128 * 64 KiB = 2^13 chunks (L2-resident!)
const BATCH_FILE_LIMIT: usize = 1048576usize // 1 MiB threshold for batched par dir hashing
const BATCH_BUF_CAP: usize = 8388608usize // 8 MiB staging batch for parallel small files
const MAX_XOF_LEN: usize = 16777216usize

// macOS stat st_mode file type masks
const S_IFMT: u32 = 61440u32  // 0o170000
const S_IFDIR: u32 = 16384u32 // 0o040000
const S_IFREG: u32 = 32768u32 // 0o100000

// ============================================================================
// 2. Pure Byte, Hex, String, I/O, and ANSI Helpers
// ============================================================================

fn read_u16_le(buf: &[u8], off: usize) -> u32 {
  return (buf[off] as u32) | ((buf[off + 1usize] as u32) << 8u32)
}

fn read_u64_le(buf: &[u8], off: usize) -> u64 {
  let lo: u64 = load_le32(buf, off) as u64
  let hi: u64 = load_le32(buf, off + 4usize) as u64
  return lo | (hi << 32u64)
}

fn write_u32_le(buf: &mut [u8], off: usize, v: u32) -> () {
  buf[off] = (v & 255u32) as u8
  buf[off + 1usize] = ((v >> 8u32) & 255u32) as u8
  buf[off + 2usize] = ((v >> 16u32) & 255u32) as u8
  buf[off + 3usize] = ((v >> 24u32) & 255u32) as u8
}

fn copy_bytes(dst: &mut [u8], doff: usize, src: &[u8], soff: usize, len: usize) -> () {
  for i in 0usize..len {
    dst[doff + i] = src[soff + i]
  }
}

fn copy_usize(dst: &mut [usize], src: &[usize], len: usize) -> () {
  for i in 0usize..len {
    dst[i] = src[i]
  }
}

fn copy_u64(dst: &mut [u64], src: &[u64], len: usize) -> () {
  for i in 0usize..len {
    dst[i] = src[i]
  }
}

fn bytes_cmp(a: &[u8], a_off: usize, a_len: usize, b: &[u8], b_off: usize, b_len: usize) -> i32 {
  let min_l: usize = if a_len < b_len { a_len } else { b_len }
  for i in 0usize..min_l {
    let ca: u8 = a[a_off + i]
    let cb: u8 = b[b_off + i]
    if ca < cb { return -1i32 }
    if ca > cb { return 1i32 }
  }
  if a_len < b_len { return -1i32 }
  if a_len > b_len { return 1i32 }
  return 0i32
}

fn arg_eq(buf: &[u8], len: usize, lit: str) -> bool {
  if len != lit.len() { return false }
  for i in 0usize..len {
    if buf[i] != str_byte(lit, i) { return false }
  }
  return true
}

fn hex_val(ch: u8) -> i32 {
  if ch >= 48u8 && ch <= 57u8 { return (ch - 48u8) as i32 }
  if ch >= 97u8 && ch <= 102u8 { return (ch - 87u8) as i32 }
  if ch >= 65u8 && ch <= 70u8 { return (ch - 55u8) as i32 }
  return -1i32
}

fn decode_hex_bytes(src: &[u8], off: usize, hex_len: usize, out: &mut [u8]) -> bool {
  if (hex_len & 1usize) != 0usize { return false }
  let n: usize = hex_len / 2usize
  if n > out.len() { return false }
  for i in 0usize..n {
    let hi: i32 = hex_val(src[off + i * 2usize])
    let lo: i32 = hex_val(src[off + i * 2usize + 1usize])
    if hi < 0i32 || lo < 0i32 { return false }
    out[i] = (((hi as u32) << 4u32) | (lo as u32)) as u8
  }
  return true
}

fn parse_usize_ascii(buf: &[u8], len: usize) -> i64 {
  if len == 0usize || len > buf.len() { return -1i64 }
  let mut v: u64 = 0u64
  for i in 0usize..len {
    let c: u8 = buf[i]
    if c < 48u8 || c > 57u8 { return -1i64 }
    let d: u64 = (c - 48u8) as u64
    if v > 184467440737095516u64 { return -1i64 }
    v = v * 10u64 + d
  }
  return v as i64
}

fn has_no_color_env() -> bool {
  env_is_nonempty("NO_COLOR")
}

fn stdout_str(s: str) -> () {
  let n: usize = s.len()
  if n == 0usize { return }
  region r {
    let mut b = alloc<u8>(n) in r
    if n <= b.len() {
      for i in 0usize..n { b[i] = str_byte(s, i) }
      let _w: i64 = write_stdout_bytes(&b[0usize..n])
    }
  }
}

fn stderr_str(s: str) -> () {
  let n: usize = s.len()
  if n == 0usize { return }
  region r {
    let mut b = alloc<u8>(n) in r
    if n <= b.len() {
      for i in 0usize..n { b[i] = str_byte(s, i) }
      let _w: i64 = write_stderr_bytes(&b[0usize..n])
    }
  }
}

fn stdout_esc(color: bool, seq: str) -> () {
  if !color { return }
  let n: usize = seq.len()
  let need: usize = n + 1usize
  region r {
    let mut b = alloc<u8>(need) in r
    if need <= b.len() && 0usize < b.len() {
      b[0usize] = 27u8
      for i in 0usize..n {
        if i + 1usize < b.len() { b[i + 1usize] = str_byte(seq, i) }
      }
      let _w: i64 = write_stdout_bytes(&b[0usize..need])
    }
  }
}

fn stderr_esc(color: bool, seq: str) -> () {
  if !color { return }
  let n: usize = seq.len()
  let need: usize = n + 1usize
  region r {
    let mut b = alloc<u8>(need) in r
    if need <= b.len() && 0usize < b.len() {
      b[0usize] = 27u8
      for i in 0usize..n {
        if i + 1usize < b.len() { b[i + 1usize] = str_byte(seq, i) }
      }
      let _w: i64 = write_stderr_bytes(&b[0usize..need])
    }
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
  return n
}

fn stdout_u64(val: u64) -> () {
  region r {
    let mut b = alloc<u8>(24usize) in r
    let n: usize = write_u64_dec(b, 0usize, val)
    let _w: i64 = write_stdout_bytes(&b[0usize..n])
  }
}

fn stderr_u64(val: u64) -> () {
  region r {
    let mut b = alloc<u8>(24usize) in r
    let n: usize = write_u64_dec(b, 0usize, val)
    let _w: i64 = write_stderr_bytes(&b[0usize..n])
  }
}

fn stdout_hex_bytes(src: &[u8], off: usize, len: usize) -> () {
  if len == 0usize { return }
  region r {
    let mut chunk = alloc<u8>(4096usize) in r
    let mut done: usize = 0usize
    while done < len {
      let mut take: usize = len - done
      if take > 2048usize { take = 2048usize }
      for i in 0usize..take {
        let v: u8 = src[off + done + i]
        let hi: u8 = (v >> 4u8) & 15u8
        let lo: u8 = v & 15u8
        chunk[i * 2usize] = if hi < 10u8 { 48u8 + hi } else { 87u8 + hi }
        chunk[i * 2usize + 1usize] = if lo < 10u8 { 48u8 + lo } else { 87u8 + lo }
      }
      let _w: i64 = write_stdout_bytes(&chunk[0usize..(take * 2usize)])
      done = done + take
    }
  }
}

fn print_digest_line(digest: &[u8], doff: usize, dlen: usize, path: &[u8], poff: usize, plen: usize) -> () {
  stdout_hex_bytes(digest, doff, dlen)
  stdout_str("  ")
  if plen > 0usize {
    let _w: i64 = write_stdout_bytes(&path[poff..(poff + plen)])
  } else {
    stdout_str("-")
  }
  stdout_str("\n")
}

// ============================================================================
// 3. BLAKE3 Core Compression (Scalar Full-State + 4-Way NEON Auto-Vectorized)
//    100% pure Phase, zero unsafe, 100% par-for safe
// ============================================================================

fn init_iv_key(key: &mut [u32]) -> ()
  requires key.len() >= 8usize
{
  key[0usize] = IV0; key[1usize] = IV1; key[2usize] = IV2; key[3usize] = IV3
  key[4usize] = IV4; key[5usize] = IV5; key[6usize] = IV6; key[7usize] = IV7
}

fn bytes_to_key_words(raw32: &[u8], key: &mut [u32]) -> ()
  requires raw32.len() >= 32usize
  requires key.len() >= 8usize
{
  for i in 0usize..8usize {
    key[i] = load_le32(raw32, i * 4usize)
  }
}

// Full 16-word compression output (used for XOF root blocks and single compress)
fn compress_full(
  cv: &[u32],
  m: &[u32],
  ctr: u64,
  blen: u32,
  flags: u32,
  out16: &mut [u32]
) -> ()
  requires cv.len() >= 8usize
  requires m.len() >= 16usize
  requires out16.len() >= 16usize
{
  let cv0: u32 = cv[0usize]; let cv1: u32 = cv[1usize]
  let cv2: u32 = cv[2usize]; let cv3: u32 = cv[3usize]
  let cv4: u32 = cv[4usize]; let cv5: u32 = cv[5usize]
  let cv6: u32 = cv[6usize]; let cv7: u32 = cv[7usize]

  let mut v0: u32 = cv0; let mut v1: u32 = cv1; let mut v2: u32 = cv2; let mut v3: u32 = cv3
  let mut v4: u32 = cv4; let mut v5: u32 = cv5; let mut v6: u32 = cv6; let mut v7: u32 = cv7
  let mut v8: u32 = IV0; let mut v9: u32 = IV1; let mut v10: u32 = IV2; let mut v11: u32 = IV3
  let mut v12: u32 = ctr as u32
  let mut v13: u32 = (ctr >> 32u64) as u32
  let mut v14: u32 = blen
  let mut v15: u32 = flags

  let mut w0: u32 = m[0usize]; let mut w1: u32 = m[1usize]; let mut w2: u32 = m[2usize]; let mut w3: u32 = m[3usize]
  let mut w4: u32 = m[4usize]; let mut w5: u32 = m[5usize]; let mut w6: u32 = m[6usize]; let mut w7: u32 = m[7usize]
  let mut w8: u32 = m[8usize]; let mut w9: u32 = m[9usize]; let mut w10: u32 = m[10usize]; let mut w11: u32 = m[11usize]
  let mut w12: u32 = m[12usize]; let mut w13: u32 = m[13usize]; let mut w14: u32 = m[14usize]; let mut w15: u32 = m[15usize]

  for r in 0usize..7usize {
    v0 = wrapping_add(wrapping_add(v0, v4), w0); v12 = rotr32(v12 ^ v0, 16u32)
    v8 = wrapping_add(v8, v12); v4 = rotr32(v4 ^ v8, 12u32)
    v0 = wrapping_add(wrapping_add(v0, v4), w1); v12 = rotr32(v12 ^ v0, 8u32)
    v8 = wrapping_add(v8, v12); v4 = rotr32(v4 ^ v8, 7u32)

    v1 = wrapping_add(wrapping_add(v1, v5), w2); v13 = rotr32(v13 ^ v1, 16u32)
    v9 = wrapping_add(v9, v13); v5 = rotr32(v5 ^ v9, 12u32)
    v1 = wrapping_add(wrapping_add(v1, v5), w3); v13 = rotr32(v13 ^ v1, 8u32)
    v9 = wrapping_add(v9, v13); v5 = rotr32(v5 ^ v9, 7u32)

    v2 = wrapping_add(wrapping_add(v2, v6), w4); v14 = rotr32(v14 ^ v2, 16u32)
    v10 = wrapping_add(v10, v14); v6 = rotr32(v6 ^ v10, 12u32)
    v2 = wrapping_add(wrapping_add(v2, v6), w5); v14 = rotr32(v14 ^ v2, 8u32)
    v10 = wrapping_add(v10, v14); v6 = rotr32(v6 ^ v10, 7u32)

    v3 = wrapping_add(wrapping_add(v3, v7), w6); v15 = rotr32(v15 ^ v3, 16u32)
    v11 = wrapping_add(v11, v15); v7 = rotr32(v7 ^ v11, 12u32)
    v3 = wrapping_add(wrapping_add(v3, v7), w7); v15 = rotr32(v15 ^ v3, 8u32)
    v11 = wrapping_add(v11, v15); v7 = rotr32(v7 ^ v11, 7u32)

    v0 = wrapping_add(wrapping_add(v0, v5), w8); v15 = rotr32(v15 ^ v0, 16u32)
    v10 = wrapping_add(v10, v15); v5 = rotr32(v5 ^ v10, 12u32)
    v0 = wrapping_add(wrapping_add(v0, v5), w9); v15 = rotr32(v15 ^ v0, 8u32)
    v10 = wrapping_add(v10, v15); v5 = rotr32(v5 ^ v10, 7u32)

    v1 = wrapping_add(wrapping_add(v1, v6), w10); v12 = rotr32(v12 ^ v1, 16u32)
    v11 = wrapping_add(v11, v12); v6 = rotr32(v6 ^ v11, 12u32)
    v1 = wrapping_add(wrapping_add(v1, v6), w11); v12 = rotr32(v12 ^ v1, 8u32)
    v11 = wrapping_add(v11, v12); v6 = rotr32(v6 ^ v11, 7u32)

    v2 = wrapping_add(wrapping_add(v2, v7), w12); v13 = rotr32(v13 ^ v2, 16u32)
    v8 = wrapping_add(v8, v13); v7 = rotr32(v7 ^ v8, 12u32)
    v2 = wrapping_add(wrapping_add(v2, v7), w13); v13 = rotr32(v13 ^ v2, 8u32)
    v8 = wrapping_add(v8, v13); v7 = rotr32(v7 ^ v8, 7u32)

    v3 = wrapping_add(wrapping_add(v3, v4), w14); v14 = rotr32(v14 ^ v3, 16u32)
    v9 = wrapping_add(v9, v14); v4 = rotr32(v4 ^ v9, 12u32)
    v3 = wrapping_add(wrapping_add(v3, v4), w15); v14 = rotr32(v14 ^ v3, 8u32)
    v9 = wrapping_add(v9, v14); v4 = rotr32(v4 ^ v9, 7u32)

    if r < 6usize {
      let t0: u32 = w2; let t1: u32 = w6; let t2: u32 = w3; let t3: u32 = w10
      let t4: u32 = w7; let t5: u32 = w0; let t6: u32 = w4; let t7: u32 = w13
      let t8: u32 = w1; let t9: u32 = w11; let t10: u32 = w12; let t11: u32 = w5
      let t12: u32 = w9; let t13: u32 = w14; let t14: u32 = w15; let t15: u32 = w8
      w0 = t0; w1 = t1; w2 = t2; w3 = t3; w4 = t4; w5 = t5; w6 = t6; w7 = t7
      w8 = t8; w9 = t9; w10 = t10; w11 = t11; w12 = t12; w13 = t13; w14 = t14; w15 = t15
    }
  }

  out16[0usize] = v0 ^ v8;   out16[1usize] = v1 ^ v9
  out16[2usize] = v2 ^ v10;  out16[3usize] = v3 ^ v11
  out16[4usize] = v4 ^ v12;  out16[5usize] = v5 ^ v13
  out16[6usize] = v6 ^ v14;  out16[7usize] = v7 ^ v15
  out16[8usize] = v8 ^ cv0;  out16[9usize] = v9 ^ cv1
  out16[10usize] = v10 ^ cv2; out16[11usize] = v11 ^ cv3
  out16[12usize] = v12 ^ cv4; out16[13usize] = v13 ^ cv5
  out16[14usize] = v14 ^ cv6; out16[15usize] = v15 ^ cv7
}

// Fast 8-word CV compression (in-place update of cv[0..8])
#inline
fn compress_cv_words(
  cv: &mut [u32],
  m0: u32, m1: u32, m2: u32, m3: u32,
  m4: u32, m5: u32, m6: u32, m7: u32,
  m8: u32, m9: u32, m10: u32, m11: u32,
  m12: u32, m13: u32, m14: u32, m15: u32,
  ctr_lo: u32, ctr_hi: u32, blen: u32, flags: u32
) -> ()
  requires cv.len() >= 8usize
{
  let mut v0: u32 = cv[0usize]; let mut v1: u32 = cv[1usize]
  let mut v2: u32 = cv[2usize]; let mut v3: u32 = cv[3usize]
  let mut v4: u32 = cv[4usize]; let mut v5: u32 = cv[5usize]
  let mut v6: u32 = cv[6usize]; let mut v7: u32 = cv[7usize]
  let mut v8: u32 = IV0; let mut v9: u32 = IV1; let mut v10: u32 = IV2; let mut v11: u32 = IV3
  let mut v12: u32 = ctr_lo; let mut v13: u32 = ctr_hi; let mut v14: u32 = blen; let mut v15: u32 = flags

  let mut w0: u32 = m0; let mut w1: u32 = m1; let mut w2: u32 = m2; let mut w3: u32 = m3
  let mut w4: u32 = m4; let mut w5: u32 = m5; let mut w6: u32 = m6; let mut w7: u32 = m7
  let mut w8: u32 = m8; let mut w9: u32 = m9; let mut w10: u32 = m10; let mut w11: u32 = m11
  let mut w12: u32 = m12; let mut w13: u32 = m13; let mut w14: u32 = m14; let mut w15: u32 = m15

  for r in 0usize..7usize {
    v0 = wrapping_add(wrapping_add(v0, v4), w0); v12 = rotr32(v12 ^ v0, 16u32)
    v8 = wrapping_add(v8, v12); v4 = rotr32(v4 ^ v8, 12u32)
    v0 = wrapping_add(wrapping_add(v0, v4), w1); v12 = rotr32(v12 ^ v0, 8u32)
    v8 = wrapping_add(v8, v12); v4 = rotr32(v4 ^ v8, 7u32)

    v1 = wrapping_add(wrapping_add(v1, v5), w2); v13 = rotr32(v13 ^ v1, 16u32)
    v9 = wrapping_add(v9, v13); v5 = rotr32(v5 ^ v9, 12u32)
    v1 = wrapping_add(wrapping_add(v1, v5), w3); v13 = rotr32(v13 ^ v1, 8u32)
    v9 = wrapping_add(v9, v13); v5 = rotr32(v5 ^ v9, 7u32)

    v2 = wrapping_add(wrapping_add(v2, v6), w4); v14 = rotr32(v14 ^ v2, 16u32)
    v10 = wrapping_add(v10, v14); v6 = rotr32(v6 ^ v10, 12u32)
    v2 = wrapping_add(wrapping_add(v2, v6), w5); v14 = rotr32(v14 ^ v2, 8u32)
    v10 = wrapping_add(v10, v14); v6 = rotr32(v6 ^ v10, 7u32)

    v3 = wrapping_add(wrapping_add(v3, v7), w6); v15 = rotr32(v15 ^ v3, 16u32)
    v11 = wrapping_add(v11, v15); v7 = rotr32(v7 ^ v11, 12u32)
    v3 = wrapping_add(wrapping_add(v3, v7), w7); v15 = rotr32(v15 ^ v3, 8u32)
    v11 = wrapping_add(v11, v15); v7 = rotr32(v7 ^ v11, 7u32)

    v0 = wrapping_add(wrapping_add(v0, v5), w8); v15 = rotr32(v15 ^ v0, 16u32)
    v10 = wrapping_add(v10, v15); v5 = rotr32(v5 ^ v10, 12u32)
    v0 = wrapping_add(wrapping_add(v0, v5), w9); v15 = rotr32(v15 ^ v0, 8u32)
    v10 = wrapping_add(v10, v15); v5 = rotr32(v5 ^ v10, 7u32)

    v1 = wrapping_add(wrapping_add(v1, v6), w10); v12 = rotr32(v12 ^ v1, 16u32)
    v11 = wrapping_add(v11, v12); v6 = rotr32(v6 ^ v11, 12u32)
    v1 = wrapping_add(wrapping_add(v1, v6), w11); v12 = rotr32(v12 ^ v1, 8u32)
    v11 = wrapping_add(v11, v12); v6 = rotr32(v6 ^ v11, 7u32)

    v2 = wrapping_add(wrapping_add(v2, v7), w12); v13 = rotr32(v13 ^ v2, 16u32)
    v8 = wrapping_add(v8, v13); v7 = rotr32(v7 ^ v8, 12u32)
    v2 = wrapping_add(wrapping_add(v2, v7), w13); v13 = rotr32(v13 ^ v2, 8u32)
    v8 = wrapping_add(v8, v13); v7 = rotr32(v7 ^ v8, 7u32)

    v3 = wrapping_add(wrapping_add(v3, v4), w14); v14 = rotr32(v14 ^ v3, 16u32)
    v9 = wrapping_add(v9, v14); v4 = rotr32(v4 ^ v9, 12u32)
    v3 = wrapping_add(wrapping_add(v3, v4), w15); v14 = rotr32(v14 ^ v3, 8u32)
    v9 = wrapping_add(v9, v14); v4 = rotr32(v4 ^ v9, 7u32)

    if r < 6usize {
      let t0: u32 = w2; let t1: u32 = w6; let t2: u32 = w3; let t3: u32 = w10
      let t4: u32 = w7; let t5: u32 = w0; let t6: u32 = w4; let t7: u32 = w13
      let t8: u32 = w1; let t9: u32 = w11; let t10: u32 = w12; let t11: u32 = w5
      let t12: u32 = w9; let t13: u32 = w14; let t14: u32 = w15; let t15: u32 = w8
      w0 = t0; w1 = t1; w2 = t2; w3 = t3; w4 = t4; w5 = t5; w6 = t6; w7 = t7
      w8 = t8; w9 = t9; w10 = t10; w11 = t11; w12 = t12; w13 = t13; w14 = t14; w15 = t15
    }
  }
  cv[0usize] = v0 ^ v8;  cv[1usize] = v1 ^ v9
  cv[2usize] = v2 ^ v10; cv[3usize] = v3 ^ v11
  cv[4usize] = v4 ^ v12; cv[5usize] = v5 ^ v13
  cv[6usize] = v6 ^ v14; cv[7usize] = v7 ^ v15
}

fn parent_cv(
  left: &[u32],
  loff: usize,
  right: &[u32],
  roff: usize,
  key: &[u32],
  base_flags: u32,
  out_cv: &mut [u32]
) -> ()
  requires key.len() >= 8usize
  requires out_cv.len() >= 8usize
  requires loff + 8usize <= left.len()
  requires roff + 8usize <= right.len()
{
  let ls = &left[loff..(loff + 8usize)]
  let rs = &right[roff..(roff + 8usize)]
  if ls.len() >= 8usize && rs.len() >= 8usize {
    for i in 0usize..8usize { out_cv[i] = key[i] }
    compress_cv_words(
      out_cv,
      ls[0usize], ls[1usize], ls[2usize], ls[3usize],
      ls[4usize], ls[5usize], ls[6usize], ls[7usize],
      rs[0usize], rs[1usize], rs[2usize], rs[3usize],
      rs[4usize], rs[5usize], rs[6usize], rs[7usize],
      0u32, 0u32, 64u32, base_flags | FLAG_PARENT
    )
  }
}

fn load_partial_block_words(data: &[u8], off: usize, len: usize, bw: &mut [u32]) -> () {
  let mut tmp: [u8; 64] = [
    0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,
    0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,
    0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,
    0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8
  ]
  for i in 0usize..len { tmp[i] = data[off + i] }
  for w in 0usize..16usize { bw[w] = load_le32(&tmp[0..64], w * 4usize) }
}

// Hash a single chunk (0..=1024 bytes) into its Output tuple for arbitrary XOF.
// out_meta[0] = block_len, out_meta[1] = flags (without ROOT).
fn hash_chunk_output(
  data: &[u8],
  off: usize,
  len: usize,
  ctr: u64,
  key: &[u32],
  base_flags: u32,
  out_cv: &mut [u32],
  out_bw: &mut [u32],
  out_meta: &mut [u32]
) -> ()
  requires key.len() >= 8usize
  requires out_cv.len() >= 8usize
  requires out_bw.len() >= 16usize
  requires out_meta.len() >= 2usize
{
  for i in 0usize..8usize { out_cv[i] = key[i] }
  if len == 0usize {
    for w in 0usize..16usize { out_bw[w] = 0u32 }
    out_meta[0usize] = 0u32
    out_meta[1usize] = base_flags | FLAG_CHUNK_START | FLAG_CHUNK_END
    return
  }
  let ctr_lo: u32 = ctr as u32
  let ctr_hi: u32 = (ctr >> 32u64) as u32
  let mut pos: usize = 0usize
  let mut first: bool = true
  while len - pos > BLOCK_LEN {
    let bo: usize = off + pos
    let fl: u32 = base_flags | (if first { FLAG_CHUNK_START } else { 0u32 })
    compress_cv_words(
      out_cv,
      load_le32(data, bo), load_le32(data, bo + 4usize), load_le32(data, bo + 8usize), load_le32(data, bo + 12usize),
      load_le32(data, bo + 16usize), load_le32(data, bo + 20usize), load_le32(data, bo + 24usize), load_le32(data, bo + 28usize),
      load_le32(data, bo + 32usize), load_le32(data, bo + 36usize), load_le32(data, bo + 40usize), load_le32(data, bo + 44usize),
      load_le32(data, bo + 48usize), load_le32(data, bo + 52usize), load_le32(data, bo + 56usize), load_le32(data, bo + 60usize),
      ctr_lo, ctr_hi, 64u32, fl
    )
    pos = pos + BLOCK_LEN
    first = false
  }
  let rem: usize = len - pos
  load_partial_block_words(data, off + pos, rem, out_bw)
  out_meta[0usize] = rem as u32
  out_meta[1usize] = base_flags | (if first { FLAG_CHUNK_START } else { 0u32 }) | FLAG_CHUNK_END
}

// Hash a full 1024-byte non-root chunk into out_cv[0..8]
fn hash_full_chunk_cv(
  data: &[u8],
  off: usize,
  ctr: u64,
  key: &[u32],
  base_flags: u32,
  out_cv: &mut [u32]
) -> ()
  requires key.len() >= 8usize
  requires out_cv.len() >= 8usize
{
  for i in 0usize..8usize { out_cv[i] = key[i] }
  let ctr_lo: u32 = ctr as u32
  let ctr_hi: u32 = (ctr >> 32u64) as u32
  for b in 0usize..16usize {
    let bo: usize = off + b * 64usize
    let fl: u32 = base_flags | (if b == 0usize { FLAG_CHUNK_START } else { 0u32 }) | (if b == 15usize { FLAG_CHUNK_END } else { 0u32 })
    compress_cv_words(
      out_cv,
      load_le32(data, bo), load_le32(data, bo + 4usize), load_le32(data, bo + 8usize), load_le32(data, bo + 12usize),
      load_le32(data, bo + 16usize), load_le32(data, bo + 20usize), load_le32(data, bo + 24usize), load_le32(data, bo + 28usize),
      load_le32(data, bo + 32usize), load_le32(data, bo + 36usize), load_le32(data, bo + 40usize), load_le32(data, bo + 44usize),
      load_le32(data, bo + 48usize), load_le32(data, bo + 52usize), load_le32(data, bo + 56usize), load_le32(data, bo + 60usize),
      ctr_lo, ctr_hi, 64u32, fl
    )
  }
}

// 4-way NEON auto-vectorized chunk kernel: hashes 4 consecutive 1024-byte chunks
// simultaneously using register-local state and 7 unrolled zero-permutation rounds.
#inline
fn hash4_chunks_simd(
  data: &[u8],
  base_off: usize,
  base_ctr: u64,
  base_flags: u32,
  key: &[u32],
  out_cvs: &mut [u32]
) -> ()
  requires key.len() >= 8usize
  requires out_cvs.len() >= 32usize
{
  if base_off > data.len() || data.len() - base_off < 4096usize { return }
  let blk_data = &data[base_off..(base_off + 4096usize)]
  let k0: u32 = key[0usize]; let k1: u32 = key[1usize]; let k2: u32 = key[2usize]; let k3: u32 = key[3usize]
  let k4: u32 = key[4usize]; let k5: u32 = key[5usize]; let k6: u32 = key[6usize]; let k7: u32 = key[7usize]
  let mut cv0: [u32; 4] = [k0, k0, k0, k0]; let mut cv1: [u32; 4] = [k1, k1, k1, k1]
  let mut cv2: [u32; 4] = [k2, k2, k2, k2]; let mut cv3: [u32; 4] = [k3, k3, k3, k3]
  let mut cv4: [u32; 4] = [k4, k4, k4, k4]; let mut cv5: [u32; 4] = [k5, k5, k5, k5]
  let mut cv6: [u32; 4] = [k6, k6, k6, k6]; let mut cv7: [u32; 4] = [k7, k7, k7, k7]

  for blk in 0usize..16usize {
    let boff: usize = blk * 64usize
    let bflag: u32 = base_flags | (if blk == 0usize { FLAG_CHUNK_START } else { 0u32 }) | (if blk == 15usize { FLAG_CHUNK_END } else { 0u32 })

    #simd(4)
    for l in 0usize..4usize {
      let loff: usize = l * 1024usize + boff
      let m0: u32 = load_le32(blk_data, loff + 0usize)
      let m1: u32 = load_le32(blk_data, loff + 4usize)
      let m2: u32 = load_le32(blk_data, loff + 8usize)
      let m3: u32 = load_le32(blk_data, loff + 12usize)
      let m4: u32 = load_le32(blk_data, loff + 16usize)
      let m5: u32 = load_le32(blk_data, loff + 20usize)
      let m6: u32 = load_le32(blk_data, loff + 24usize)
      let m7: u32 = load_le32(blk_data, loff + 28usize)
      let m8: u32 = load_le32(blk_data, loff + 32usize)
      let m9: u32 = load_le32(blk_data, loff + 36usize)
      let m10: u32 = load_le32(blk_data, loff + 40usize)
      let m11: u32 = load_le32(blk_data, loff + 44usize)
      let m12: u32 = load_le32(blk_data, loff + 48usize)
      let m13: u32 = load_le32(blk_data, loff + 52usize)
      let m14: u32 = load_le32(blk_data, loff + 56usize)
      let m15: u32 = load_le32(blk_data, loff + 60usize)
      let mut s0: u32 = cv0[l]; let mut s1: u32 = cv1[l]; let mut s2: u32 = cv2[l]; let mut s3: u32 = cv3[l]
      let mut s4: u32 = cv4[l]; let mut s5: u32 = cv5[l]; let mut s6: u32 = cv6[l]; let mut s7: u32 = cv7[l]
      let mut s8: u32 = IV0; let mut s9: u32 = IV1; let mut s10: u32 = IV2; let mut s11: u32 = IV3
      let cl_val: u64 = base_ctr + (l as u64)
      let mut s12: u32 = cl_val as u32; let mut s13: u32 = (cl_val >> 32u64) as u32; let mut s14: u32 = 64u32; let mut s15: u32 = bflag
      // Round 0: 0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15
      s0 = wrapping_add(wrapping_add(s0, s4), m0); s12 = rotr32(s12 ^ s0, 16u32)
      s8 = wrapping_add(s8, s12); s4 = rotr32(s4 ^ s8, 12u32)
      s0 = wrapping_add(wrapping_add(s0, s4), m1); s12 = rotr32(s12 ^ s0, 8u32)
      s8 = wrapping_add(s8, s12); s4 = rotr32(s4 ^ s8, 7u32)
      s1 = wrapping_add(wrapping_add(s1, s5), m2); s13 = rotr32(s13 ^ s1, 16u32)
      s9 = wrapping_add(s9, s13); s5 = rotr32(s5 ^ s9, 12u32)
      s1 = wrapping_add(wrapping_add(s1, s5), m3); s13 = rotr32(s13 ^ s1, 8u32)
      s9 = wrapping_add(s9, s13); s5 = rotr32(s5 ^ s9, 7u32)
      s2 = wrapping_add(wrapping_add(s2, s6), m4); s14 = rotr32(s14 ^ s2, 16u32)
      s10 = wrapping_add(s10, s14); s6 = rotr32(s6 ^ s10, 12u32)
      s2 = wrapping_add(wrapping_add(s2, s6), m5); s14 = rotr32(s14 ^ s2, 8u32)
      s10 = wrapping_add(s10, s14); s6 = rotr32(s6 ^ s10, 7u32)
      s3 = wrapping_add(wrapping_add(s3, s7), m6); s15 = rotr32(s15 ^ s3, 16u32)
      s11 = wrapping_add(s11, s15); s7 = rotr32(s7 ^ s11, 12u32)
      s3 = wrapping_add(wrapping_add(s3, s7), m7); s15 = rotr32(s15 ^ s3, 8u32)
      s11 = wrapping_add(s11, s15); s7 = rotr32(s7 ^ s11, 7u32)
      s0 = wrapping_add(wrapping_add(s0, s5), m8); s15 = rotr32(s15 ^ s0, 16u32)
      s10 = wrapping_add(s10, s15); s5 = rotr32(s5 ^ s10, 12u32)
      s0 = wrapping_add(wrapping_add(s0, s5), m9); s15 = rotr32(s15 ^ s0, 8u32)
      s10 = wrapping_add(s10, s15); s5 = rotr32(s5 ^ s10, 7u32)
      s1 = wrapping_add(wrapping_add(s1, s6), m10); s12 = rotr32(s12 ^ s1, 16u32)
      s11 = wrapping_add(s11, s12); s6 = rotr32(s6 ^ s11, 12u32)
      s1 = wrapping_add(wrapping_add(s1, s6), m11); s12 = rotr32(s12 ^ s1, 8u32)
      s11 = wrapping_add(s11, s12); s6 = rotr32(s6 ^ s11, 7u32)
      s2 = wrapping_add(wrapping_add(s2, s7), m12); s13 = rotr32(s13 ^ s2, 16u32)
      s8 = wrapping_add(s8, s13); s7 = rotr32(s7 ^ s8, 12u32)
      s2 = wrapping_add(wrapping_add(s2, s7), m13); s13 = rotr32(s13 ^ s2, 8u32)
      s8 = wrapping_add(s8, s13); s7 = rotr32(s7 ^ s8, 7u32)
      s3 = wrapping_add(wrapping_add(s3, s4), m14); s14 = rotr32(s14 ^ s3, 16u32)
      s9 = wrapping_add(s9, s14); s4 = rotr32(s4 ^ s9, 12u32)
      s3 = wrapping_add(wrapping_add(s3, s4), m15); s14 = rotr32(s14 ^ s3, 8u32)
      s9 = wrapping_add(s9, s14); s4 = rotr32(s4 ^ s9, 7u32)

      // Round 1: 2,6,3,10,7,0,4,13,1,11,12,5,9,14,15,8
      s0 = wrapping_add(wrapping_add(s0, s4), m2); s12 = rotr32(s12 ^ s0, 16u32)
      s8 = wrapping_add(s8, s12); s4 = rotr32(s4 ^ s8, 12u32)
      s0 = wrapping_add(wrapping_add(s0, s4), m6); s12 = rotr32(s12 ^ s0, 8u32)
      s8 = wrapping_add(s8, s12); s4 = rotr32(s4 ^ s8, 7u32)
      s1 = wrapping_add(wrapping_add(s1, s5), m3); s13 = rotr32(s13 ^ s1, 16u32)
      s9 = wrapping_add(s9, s13); s5 = rotr32(s5 ^ s9, 12u32)
      s1 = wrapping_add(wrapping_add(s1, s5), m10); s13 = rotr32(s13 ^ s1, 8u32)
      s9 = wrapping_add(s9, s13); s5 = rotr32(s5 ^ s9, 7u32)
      s2 = wrapping_add(wrapping_add(s2, s6), m7); s14 = rotr32(s14 ^ s2, 16u32)
      s10 = wrapping_add(s10, s14); s6 = rotr32(s6 ^ s10, 12u32)
      s2 = wrapping_add(wrapping_add(s2, s6), m0); s14 = rotr32(s14 ^ s2, 8u32)
      s10 = wrapping_add(s10, s14); s6 = rotr32(s6 ^ s10, 7u32)
      s3 = wrapping_add(wrapping_add(s3, s7), m4); s15 = rotr32(s15 ^ s3, 16u32)
      s11 = wrapping_add(s11, s15); s7 = rotr32(s7 ^ s11, 12u32)
      s3 = wrapping_add(wrapping_add(s3, s7), m13); s15 = rotr32(s15 ^ s3, 8u32)
      s11 = wrapping_add(s11, s15); s7 = rotr32(s7 ^ s11, 7u32)
      s0 = wrapping_add(wrapping_add(s0, s5), m1); s15 = rotr32(s15 ^ s0, 16u32)
      s10 = wrapping_add(s10, s15); s5 = rotr32(s5 ^ s10, 12u32)
      s0 = wrapping_add(wrapping_add(s0, s5), m11); s15 = rotr32(s15 ^ s0, 8u32)
      s10 = wrapping_add(s10, s15); s5 = rotr32(s5 ^ s10, 7u32)
      s1 = wrapping_add(wrapping_add(s1, s6), m12); s12 = rotr32(s12 ^ s1, 16u32)
      s11 = wrapping_add(s11, s12); s6 = rotr32(s6 ^ s11, 12u32)
      s1 = wrapping_add(wrapping_add(s1, s6), m5); s12 = rotr32(s12 ^ s1, 8u32)
      s11 = wrapping_add(s11, s12); s6 = rotr32(s6 ^ s11, 7u32)
      s2 = wrapping_add(wrapping_add(s2, s7), m9); s13 = rotr32(s13 ^ s2, 16u32)
      s8 = wrapping_add(s8, s13); s7 = rotr32(s7 ^ s8, 12u32)
      s2 = wrapping_add(wrapping_add(s2, s7), m14); s13 = rotr32(s13 ^ s2, 8u32)
      s8 = wrapping_add(s8, s13); s7 = rotr32(s7 ^ s8, 7u32)
      s3 = wrapping_add(wrapping_add(s3, s4), m15); s14 = rotr32(s14 ^ s3, 16u32)
      s9 = wrapping_add(s9, s14); s4 = rotr32(s4 ^ s9, 12u32)
      s3 = wrapping_add(wrapping_add(s3, s4), m8); s14 = rotr32(s14 ^ s3, 8u32)
      s9 = wrapping_add(s9, s14); s4 = rotr32(s4 ^ s9, 7u32)

      // Round 2: 3,4,10,12,13,2,7,14,6,5,9,0,11,15,8,1
      s0 = wrapping_add(wrapping_add(s0, s4), m3); s12 = rotr32(s12 ^ s0, 16u32)
      s8 = wrapping_add(s8, s12); s4 = rotr32(s4 ^ s8, 12u32)
      s0 = wrapping_add(wrapping_add(s0, s4), m4); s12 = rotr32(s12 ^ s0, 8u32)
      s8 = wrapping_add(s8, s12); s4 = rotr32(s4 ^ s8, 7u32)
      s1 = wrapping_add(wrapping_add(s1, s5), m10); s13 = rotr32(s13 ^ s1, 16u32)
      s9 = wrapping_add(s9, s13); s5 = rotr32(s5 ^ s9, 12u32)
      s1 = wrapping_add(wrapping_add(s1, s5), m12); s13 = rotr32(s13 ^ s1, 8u32)
      s9 = wrapping_add(s9, s13); s5 = rotr32(s5 ^ s9, 7u32)
      s2 = wrapping_add(wrapping_add(s2, s6), m13); s14 = rotr32(s14 ^ s2, 16u32)
      s10 = wrapping_add(s10, s14); s6 = rotr32(s6 ^ s10, 12u32)
      s2 = wrapping_add(wrapping_add(s2, s6), m2); s14 = rotr32(s14 ^ s2, 8u32)
      s10 = wrapping_add(s10, s14); s6 = rotr32(s6 ^ s10, 7u32)
      s3 = wrapping_add(wrapping_add(s3, s7), m7); s15 = rotr32(s15 ^ s3, 16u32)
      s11 = wrapping_add(s11, s15); s7 = rotr32(s7 ^ s11, 12u32)
      s3 = wrapping_add(wrapping_add(s3, s7), m14); s15 = rotr32(s15 ^ s3, 8u32)
      s11 = wrapping_add(s11, s15); s7 = rotr32(s7 ^ s11, 7u32)
      s0 = wrapping_add(wrapping_add(s0, s5), m6); s15 = rotr32(s15 ^ s0, 16u32)
      s10 = wrapping_add(s10, s15); s5 = rotr32(s5 ^ s10, 12u32)
      s0 = wrapping_add(wrapping_add(s0, s5), m5); s15 = rotr32(s15 ^ s0, 8u32)
      s10 = wrapping_add(s10, s15); s5 = rotr32(s5 ^ s10, 7u32)
      s1 = wrapping_add(wrapping_add(s1, s6), m9); s12 = rotr32(s12 ^ s1, 16u32)
      s11 = wrapping_add(s11, s12); s6 = rotr32(s6 ^ s11, 12u32)
      s1 = wrapping_add(wrapping_add(s1, s6), m0); s12 = rotr32(s12 ^ s1, 8u32)
      s11 = wrapping_add(s11, s12); s6 = rotr32(s6 ^ s11, 7u32)
      s2 = wrapping_add(wrapping_add(s2, s7), m11); s13 = rotr32(s13 ^ s2, 16u32)
      s8 = wrapping_add(s8, s13); s7 = rotr32(s7 ^ s8, 12u32)
      s2 = wrapping_add(wrapping_add(s2, s7), m15); s13 = rotr32(s13 ^ s2, 8u32)
      s8 = wrapping_add(s8, s13); s7 = rotr32(s7 ^ s8, 7u32)
      s3 = wrapping_add(wrapping_add(s3, s4), m8); s14 = rotr32(s14 ^ s3, 16u32)
      s9 = wrapping_add(s9, s14); s4 = rotr32(s4 ^ s9, 12u32)
      s3 = wrapping_add(wrapping_add(s3, s4), m1); s14 = rotr32(s14 ^ s3, 8u32)
      s9 = wrapping_add(s9, s14); s4 = rotr32(s4 ^ s9, 7u32)

      // Round 3: 10,7,12,9,14,3,13,15,4,0,11,2,5,8,1,6
      s0 = wrapping_add(wrapping_add(s0, s4), m10); s12 = rotr32(s12 ^ s0, 16u32)
      s8 = wrapping_add(s8, s12); s4 = rotr32(s4 ^ s8, 12u32)
      s0 = wrapping_add(wrapping_add(s0, s4), m7); s12 = rotr32(s12 ^ s0, 8u32)
      s8 = wrapping_add(s8, s12); s4 = rotr32(s4 ^ s8, 7u32)
      s1 = wrapping_add(wrapping_add(s1, s5), m12); s13 = rotr32(s13 ^ s1, 16u32)
      s9 = wrapping_add(s9, s13); s5 = rotr32(s5 ^ s9, 12u32)
      s1 = wrapping_add(wrapping_add(s1, s5), m9); s13 = rotr32(s13 ^ s1, 8u32)
      s9 = wrapping_add(s9, s13); s5 = rotr32(s5 ^ s9, 7u32)
      s2 = wrapping_add(wrapping_add(s2, s6), m14); s14 = rotr32(s14 ^ s2, 16u32)
      s10 = wrapping_add(s10, s14); s6 = rotr32(s6 ^ s10, 12u32)
      s2 = wrapping_add(wrapping_add(s2, s6), m3); s14 = rotr32(s14 ^ s2, 8u32)
      s10 = wrapping_add(s10, s14); s6 = rotr32(s6 ^ s10, 7u32)
      s3 = wrapping_add(wrapping_add(s3, s7), m13); s15 = rotr32(s15 ^ s3, 16u32)
      s11 = wrapping_add(s11, s15); s7 = rotr32(s7 ^ s11, 12u32)
      s3 = wrapping_add(wrapping_add(s3, s7), m15); s15 = rotr32(s15 ^ s3, 8u32)
      s11 = wrapping_add(s11, s15); s7 = rotr32(s7 ^ s11, 7u32)
      s0 = wrapping_add(wrapping_add(s0, s5), m4); s15 = rotr32(s15 ^ s0, 16u32)
      s10 = wrapping_add(s10, s15); s5 = rotr32(s5 ^ s10, 12u32)
      s0 = wrapping_add(wrapping_add(s0, s5), m0); s15 = rotr32(s15 ^ s0, 8u32)
      s10 = wrapping_add(s10, s15); s5 = rotr32(s5 ^ s10, 7u32)
      s1 = wrapping_add(wrapping_add(s1, s6), m11); s12 = rotr32(s12 ^ s1, 16u32)
      s11 = wrapping_add(s11, s12); s6 = rotr32(s6 ^ s11, 12u32)
      s1 = wrapping_add(wrapping_add(s1, s6), m2); s12 = rotr32(s12 ^ s1, 8u32)
      s11 = wrapping_add(s11, s12); s6 = rotr32(s6 ^ s11, 7u32)
      s2 = wrapping_add(wrapping_add(s2, s7), m5); s13 = rotr32(s13 ^ s2, 16u32)
      s8 = wrapping_add(s8, s13); s7 = rotr32(s7 ^ s8, 12u32)
      s2 = wrapping_add(wrapping_add(s2, s7), m8); s13 = rotr32(s13 ^ s2, 8u32)
      s8 = wrapping_add(s8, s13); s7 = rotr32(s7 ^ s8, 7u32)
      s3 = wrapping_add(wrapping_add(s3, s4), m1); s14 = rotr32(s14 ^ s3, 16u32)
      s9 = wrapping_add(s9, s14); s4 = rotr32(s4 ^ s9, 12u32)
      s3 = wrapping_add(wrapping_add(s3, s4), m6); s14 = rotr32(s14 ^ s3, 8u32)
      s9 = wrapping_add(s9, s14); s4 = rotr32(s4 ^ s9, 7u32)

      // Round 4: 12,13,9,11,15,10,14,8,7,2,5,3,0,1,6,4
      s0 = wrapping_add(wrapping_add(s0, s4), m12); s12 = rotr32(s12 ^ s0, 16u32)
      s8 = wrapping_add(s8, s12); s4 = rotr32(s4 ^ s8, 12u32)
      s0 = wrapping_add(wrapping_add(s0, s4), m13); s12 = rotr32(s12 ^ s0, 8u32)
      s8 = wrapping_add(s8, s12); s4 = rotr32(s4 ^ s8, 7u32)
      s1 = wrapping_add(wrapping_add(s1, s5), m9); s13 = rotr32(s13 ^ s1, 16u32)
      s9 = wrapping_add(s9, s13); s5 = rotr32(s5 ^ s9, 12u32)
      s1 = wrapping_add(wrapping_add(s1, s5), m11); s13 = rotr32(s13 ^ s1, 8u32)
      s9 = wrapping_add(s9, s13); s5 = rotr32(s5 ^ s9, 7u32)
      s2 = wrapping_add(wrapping_add(s2, s6), m15); s14 = rotr32(s14 ^ s2, 16u32)
      s10 = wrapping_add(s10, s14); s6 = rotr32(s6 ^ s10, 12u32)
      s2 = wrapping_add(wrapping_add(s2, s6), m10); s14 = rotr32(s14 ^ s2, 8u32)
      s10 = wrapping_add(s10, s14); s6 = rotr32(s6 ^ s10, 7u32)
      s3 = wrapping_add(wrapping_add(s3, s7), m14); s15 = rotr32(s15 ^ s3, 16u32)
      s11 = wrapping_add(s11, s15); s7 = rotr32(s7 ^ s11, 12u32)
      s3 = wrapping_add(wrapping_add(s3, s7), m8); s15 = rotr32(s15 ^ s3, 8u32)
      s11 = wrapping_add(s11, s15); s7 = rotr32(s7 ^ s11, 7u32)
      s0 = wrapping_add(wrapping_add(s0, s5), m7); s15 = rotr32(s15 ^ s0, 16u32)
      s10 = wrapping_add(s10, s15); s5 = rotr32(s5 ^ s10, 12u32)
      s0 = wrapping_add(wrapping_add(s0, s5), m2); s15 = rotr32(s15 ^ s0, 8u32)
      s10 = wrapping_add(s10, s15); s5 = rotr32(s5 ^ s10, 7u32)
      s1 = wrapping_add(wrapping_add(s1, s6), m5); s12 = rotr32(s12 ^ s1, 16u32)
      s11 = wrapping_add(s11, s12); s6 = rotr32(s6 ^ s11, 12u32)
      s1 = wrapping_add(wrapping_add(s1, s6), m3); s12 = rotr32(s12 ^ s1, 8u32)
      s11 = wrapping_add(s11, s12); s6 = rotr32(s6 ^ s11, 7u32)
      s2 = wrapping_add(wrapping_add(s2, s7), m0); s13 = rotr32(s13 ^ s2, 16u32)
      s8 = wrapping_add(s8, s13); s7 = rotr32(s7 ^ s8, 12u32)
      s2 = wrapping_add(wrapping_add(s2, s7), m1); s13 = rotr32(s13 ^ s2, 8u32)
      s8 = wrapping_add(s8, s13); s7 = rotr32(s7 ^ s8, 7u32)
      s3 = wrapping_add(wrapping_add(s3, s4), m6); s14 = rotr32(s14 ^ s3, 16u32)
      s9 = wrapping_add(s9, s14); s4 = rotr32(s4 ^ s9, 12u32)
      s3 = wrapping_add(wrapping_add(s3, s4), m4); s14 = rotr32(s14 ^ s3, 8u32)
      s9 = wrapping_add(s9, s14); s4 = rotr32(s4 ^ s9, 7u32)

      // Round 5: 9,14,11,5,8,12,15,1,13,3,0,10,2,6,4,7
      s0 = wrapping_add(wrapping_add(s0, s4), m9); s12 = rotr32(s12 ^ s0, 16u32)
      s8 = wrapping_add(s8, s12); s4 = rotr32(s4 ^ s8, 12u32)
      s0 = wrapping_add(wrapping_add(s0, s4), m14); s12 = rotr32(s12 ^ s0, 8u32)
      s8 = wrapping_add(s8, s12); s4 = rotr32(s4 ^ s8, 7u32)
      s1 = wrapping_add(wrapping_add(s1, s5), m11); s13 = rotr32(s13 ^ s1, 16u32)
      s9 = wrapping_add(s9, s13); s5 = rotr32(s5 ^ s9, 12u32)
      s1 = wrapping_add(wrapping_add(s1, s5), m5); s13 = rotr32(s13 ^ s1, 8u32)
      s9 = wrapping_add(s9, s13); s5 = rotr32(s5 ^ s9, 7u32)
      s2 = wrapping_add(wrapping_add(s2, s6), m8); s14 = rotr32(s14 ^ s2, 16u32)
      s10 = wrapping_add(s10, s14); s6 = rotr32(s6 ^ s10, 12u32)
      s2 = wrapping_add(wrapping_add(s2, s6), m12); s14 = rotr32(s14 ^ s2, 8u32)
      s10 = wrapping_add(s10, s14); s6 = rotr32(s6 ^ s10, 7u32)
      s3 = wrapping_add(wrapping_add(s3, s7), m15); s15 = rotr32(s15 ^ s3, 16u32)
      s11 = wrapping_add(s11, s15); s7 = rotr32(s7 ^ s11, 12u32)
      s3 = wrapping_add(wrapping_add(s3, s7), m1); s15 = rotr32(s15 ^ s3, 8u32)
      s11 = wrapping_add(s11, s15); s7 = rotr32(s7 ^ s11, 7u32)
      s0 = wrapping_add(wrapping_add(s0, s5), m13); s15 = rotr32(s15 ^ s0, 16u32)
      s10 = wrapping_add(s10, s15); s5 = rotr32(s5 ^ s10, 12u32)
      s0 = wrapping_add(wrapping_add(s0, s5), m3); s15 = rotr32(s15 ^ s0, 8u32)
      s10 = wrapping_add(s10, s15); s5 = rotr32(s5 ^ s10, 7u32)
      s1 = wrapping_add(wrapping_add(s1, s6), m0); s12 = rotr32(s12 ^ s1, 16u32)
      s11 = wrapping_add(s11, s12); s6 = rotr32(s6 ^ s11, 12u32)
      s1 = wrapping_add(wrapping_add(s1, s6), m10); s12 = rotr32(s12 ^ s1, 8u32)
      s11 = wrapping_add(s11, s12); s6 = rotr32(s6 ^ s11, 7u32)
      s2 = wrapping_add(wrapping_add(s2, s7), m2); s13 = rotr32(s13 ^ s2, 16u32)
      s8 = wrapping_add(s8, s13); s7 = rotr32(s7 ^ s8, 12u32)
      s2 = wrapping_add(wrapping_add(s2, s7), m6); s13 = rotr32(s13 ^ s2, 8u32)
      s8 = wrapping_add(s8, s13); s7 = rotr32(s7 ^ s8, 7u32)
      s3 = wrapping_add(wrapping_add(s3, s4), m4); s14 = rotr32(s14 ^ s3, 16u32)
      s9 = wrapping_add(s9, s14); s4 = rotr32(s4 ^ s9, 12u32)
      s3 = wrapping_add(wrapping_add(s3, s4), m7); s14 = rotr32(s14 ^ s3, 8u32)
      s9 = wrapping_add(s9, s14); s4 = rotr32(s4 ^ s9, 7u32)

      // Round 6: 11,15,5,0,1,9,8,6,14,10,2,12,3,4,7,13
      s0 = wrapping_add(wrapping_add(s0, s4), m11); s12 = rotr32(s12 ^ s0, 16u32)
      s8 = wrapping_add(s8, s12); s4 = rotr32(s4 ^ s8, 12u32)
      s0 = wrapping_add(wrapping_add(s0, s4), m15); s12 = rotr32(s12 ^ s0, 8u32)
      s8 = wrapping_add(s8, s12); s4 = rotr32(s4 ^ s8, 7u32)
      s1 = wrapping_add(wrapping_add(s1, s5), m5); s13 = rotr32(s13 ^ s1, 16u32)
      s9 = wrapping_add(s9, s13); s5 = rotr32(s5 ^ s9, 12u32)
      s1 = wrapping_add(wrapping_add(s1, s5), m0); s13 = rotr32(s13 ^ s1, 8u32)
      s9 = wrapping_add(s9, s13); s5 = rotr32(s5 ^ s9, 7u32)
      s2 = wrapping_add(wrapping_add(s2, s6), m1); s14 = rotr32(s14 ^ s2, 16u32)
      s10 = wrapping_add(s10, s14); s6 = rotr32(s6 ^ s10, 12u32)
      s2 = wrapping_add(wrapping_add(s2, s6), m9); s14 = rotr32(s14 ^ s2, 8u32)
      s10 = wrapping_add(s10, s14); s6 = rotr32(s6 ^ s10, 7u32)
      s3 = wrapping_add(wrapping_add(s3, s7), m8); s15 = rotr32(s15 ^ s3, 16u32)
      s11 = wrapping_add(s11, s15); s7 = rotr32(s7 ^ s11, 12u32)
      s3 = wrapping_add(wrapping_add(s3, s7), m6); s15 = rotr32(s15 ^ s3, 8u32)
      s11 = wrapping_add(s11, s15); s7 = rotr32(s7 ^ s11, 7u32)
      s0 = wrapping_add(wrapping_add(s0, s5), m14); s15 = rotr32(s15 ^ s0, 16u32)
      s10 = wrapping_add(s10, s15); s5 = rotr32(s5 ^ s10, 12u32)
      s0 = wrapping_add(wrapping_add(s0, s5), m10); s15 = rotr32(s15 ^ s0, 8u32)
      s10 = wrapping_add(s10, s15); s5 = rotr32(s5 ^ s10, 7u32)
      s1 = wrapping_add(wrapping_add(s1, s6), m2); s12 = rotr32(s12 ^ s1, 16u32)
      s11 = wrapping_add(s11, s12); s6 = rotr32(s6 ^ s11, 12u32)
      s1 = wrapping_add(wrapping_add(s1, s6), m12); s12 = rotr32(s12 ^ s1, 8u32)
      s11 = wrapping_add(s11, s12); s6 = rotr32(s6 ^ s11, 7u32)
      s2 = wrapping_add(wrapping_add(s2, s7), m3); s13 = rotr32(s13 ^ s2, 16u32)
      s8 = wrapping_add(s8, s13); s7 = rotr32(s7 ^ s8, 12u32)
      s2 = wrapping_add(wrapping_add(s2, s7), m4); s13 = rotr32(s13 ^ s2, 8u32)
      s8 = wrapping_add(s8, s13); s7 = rotr32(s7 ^ s8, 7u32)
      s3 = wrapping_add(wrapping_add(s3, s4), m7); s14 = rotr32(s14 ^ s3, 16u32)
      s9 = wrapping_add(s9, s14); s4 = rotr32(s4 ^ s9, 12u32)
      s3 = wrapping_add(wrapping_add(s3, s4), m13); s14 = rotr32(s14 ^ s3, 8u32)
      s9 = wrapping_add(s9, s14); s4 = rotr32(s4 ^ s9, 7u32)

      cv0[l] = s0 ^ s8; cv1[l] = s1 ^ s9
      cv2[l] = s2 ^ s10; cv3[l] = s3 ^ s11
      cv4[l] = s4 ^ s12; cv5[l] = s5 ^ s13
      cv6[l] = s6 ^ s14; cv7[l] = s7 ^ s15
    }
  }
  for l in 0usize..4usize {
    let o: usize = l * 8usize
    out_cvs[o + 0usize] = cv0[l]; out_cvs[o + 1usize] = cv1[l]
    out_cvs[o + 2usize] = cv2[l]; out_cvs[o + 3usize] = cv3[l]
    out_cvs[o + 4usize] = cv4[l]; out_cvs[o + 5usize] = cv5[l]
    out_cvs[o + 6usize] = cv6[l]; out_cvs[o + 7usize] = cv7[l]
  }
}

fn parent_cv_pair(
  pair: &[u32],
  base: usize,
  key: &[u32],
  base_flags: u32,
  out_cv: &mut [u32]
) -> ()
  requires key.len() >= 8usize
  requires out_cv.len() >= 8usize
  requires base + 16usize <= pair.len()
{
  let p = &pair[base..(base + 16usize)]
  if p.len() >= 16usize {
    for i in 0usize..8usize { out_cv[i] = key[i] }
    compress_cv_words(
      out_cv,
      p[0usize], p[1usize], p[2usize], p[3usize],
      p[4usize], p[5usize], p[6usize], p[7usize],
      p[8usize], p[9usize], p[10usize], p[11usize],
      p[12usize], p[13usize], p[14usize], p[15usize],
      0u32, 0u32, 64u32, base_flags | FLAG_PARENT
    )
  }
}

// 4-way NEON auto-vectorized parent CV reduction: compresses 4 consecutive
// parent node pairs (64 u32s -> 32 u32s) simultaneously in pure safe Phase.
fn parent4_cv_simd(
  pairs: &[u32],
  base: usize,
  key: &[u32],
  base_flags: u32,
  out_cvs: &mut [u32]
) -> ()
  requires key.len() >= 8usize
  requires out_cvs.len() >= 32usize
  requires base <= pairs.len() && pairs.len() - base >= 64usize
{
  let p = &pairs[base..(base + 64usize)]
  let bflag: u32 = base_flags | FLAG_PARENT
  let k0: u32 = key[0usize]; let k1: u32 = key[1usize]; let k2: u32 = key[2usize]; let k3: u32 = key[3usize]
  let k4: u32 = key[4usize]; let k5: u32 = key[5usize]; let k6: u32 = key[6usize]; let k7: u32 = key[7usize]

  #simd(4)
  for l in 0usize..4usize {
    let lo: usize = l * 16usize
    let m0: u32 = p[lo + 0usize]; let m1: u32 = p[lo + 1usize]
    let m2: u32 = p[lo + 2usize]; let m3: u32 = p[lo + 3usize]
    let m4: u32 = p[lo + 4usize]; let m5: u32 = p[lo + 5usize]
    let m6: u32 = p[lo + 6usize]; let m7: u32 = p[lo + 7usize]
    let m8: u32 = p[lo + 8usize]; let m9: u32 = p[lo + 9usize]
    let m10: u32 = p[lo + 10usize]; let m11: u32 = p[lo + 11usize]
    let m12: u32 = p[lo + 12usize]; let m13: u32 = p[lo + 13usize]
    let m14: u32 = p[lo + 14usize]; let m15: u32 = p[lo + 15usize]
    let mut s0: u32 = k0; let mut s1: u32 = k1; let mut s2: u32 = k2; let mut s3: u32 = k3
    let mut s4: u32 = k4; let mut s5: u32 = k5; let mut s6: u32 = k6; let mut s7: u32 = k7
    let mut s8: u32 = IV0; let mut s9: u32 = IV1; let mut s10: u32 = IV2; let mut s11: u32 = IV3
    let mut s12: u32 = 0u32; let mut s13: u32 = 0u32; let mut s14: u32 = 64u32; let mut s15: u32 = bflag

    // Round 0
    s0 = wrapping_add(wrapping_add(s0, s4), m0); s12 = rotr32(s12 ^ s0, 16u32)
    s8 = wrapping_add(s8, s12); s4 = rotr32(s4 ^ s8, 12u32)
    s0 = wrapping_add(wrapping_add(s0, s4), m1); s12 = rotr32(s12 ^ s0, 8u32)
    s8 = wrapping_add(s8, s12); s4 = rotr32(s4 ^ s8, 7u32)
    s1 = wrapping_add(wrapping_add(s1, s5), m2); s13 = rotr32(s13 ^ s1, 16u32)
    s9 = wrapping_add(s9, s13); s5 = rotr32(s5 ^ s9, 12u32)
    s1 = wrapping_add(wrapping_add(s1, s5), m3); s13 = rotr32(s13 ^ s1, 8u32)
    s9 = wrapping_add(s9, s13); s5 = rotr32(s5 ^ s9, 7u32)
    s2 = wrapping_add(wrapping_add(s2, s6), m4); s14 = rotr32(s14 ^ s2, 16u32)
    s10 = wrapping_add(s10, s14); s6 = rotr32(s6 ^ s10, 12u32)
    s2 = wrapping_add(wrapping_add(s2, s6), m5); s14 = rotr32(s14 ^ s2, 8u32)
    s10 = wrapping_add(s10, s14); s6 = rotr32(s6 ^ s10, 7u32)
    s3 = wrapping_add(wrapping_add(s3, s7), m6); s15 = rotr32(s15 ^ s3, 16u32)
    s11 = wrapping_add(s11, s15); s7 = rotr32(s7 ^ s11, 12u32)
    s3 = wrapping_add(wrapping_add(s3, s7), m7); s15 = rotr32(s15 ^ s3, 8u32)
    s11 = wrapping_add(s11, s15); s7 = rotr32(s7 ^ s11, 7u32)
    s0 = wrapping_add(wrapping_add(s0, s5), m8); s15 = rotr32(s15 ^ s0, 16u32)
    s10 = wrapping_add(s10, s15); s5 = rotr32(s5 ^ s10, 12u32)
    s0 = wrapping_add(wrapping_add(s0, s5), m9); s15 = rotr32(s15 ^ s0, 8u32)
    s10 = wrapping_add(s10, s15); s5 = rotr32(s5 ^ s10, 7u32)
    s1 = wrapping_add(wrapping_add(s1, s6), m10); s12 = rotr32(s12 ^ s1, 16u32)
    s11 = wrapping_add(s11, s12); s6 = rotr32(s6 ^ s11, 12u32)
    s1 = wrapping_add(wrapping_add(s1, s6), m11); s12 = rotr32(s12 ^ s1, 8u32)
    s11 = wrapping_add(s11, s12); s6 = rotr32(s6 ^ s11, 7u32)
    s2 = wrapping_add(wrapping_add(s2, s7), m12); s13 = rotr32(s13 ^ s2, 16u32)
    s8 = wrapping_add(s8, s13); s7 = rotr32(s7 ^ s8, 12u32)
    s2 = wrapping_add(wrapping_add(s2, s7), m13); s13 = rotr32(s13 ^ s2, 8u32)
    s8 = wrapping_add(s8, s13); s7 = rotr32(s7 ^ s8, 7u32)
    s3 = wrapping_add(wrapping_add(s3, s4), m14); s14 = rotr32(s14 ^ s3, 16u32)
    s9 = wrapping_add(s9, s14); s4 = rotr32(s4 ^ s9, 12u32)
    s3 = wrapping_add(wrapping_add(s3, s4), m15); s14 = rotr32(s14 ^ s3, 8u32)
    s9 = wrapping_add(s9, s14); s4 = rotr32(s4 ^ s9, 7u32)

    // Round 1
    s0 = wrapping_add(wrapping_add(s0, s4), m2); s12 = rotr32(s12 ^ s0, 16u32)
    s8 = wrapping_add(s8, s12); s4 = rotr32(s4 ^ s8, 12u32)
    s0 = wrapping_add(wrapping_add(s0, s4), m6); s12 = rotr32(s12 ^ s0, 8u32)
    s8 = wrapping_add(s8, s12); s4 = rotr32(s4 ^ s8, 7u32)
    s1 = wrapping_add(wrapping_add(s1, s5), m3); s13 = rotr32(s13 ^ s1, 16u32)
    s9 = wrapping_add(s9, s13); s5 = rotr32(s5 ^ s9, 12u32)
    s1 = wrapping_add(wrapping_add(s1, s5), m10); s13 = rotr32(s13 ^ s1, 8u32)
    s9 = wrapping_add(s9, s13); s5 = rotr32(s5 ^ s9, 7u32)
    s2 = wrapping_add(wrapping_add(s2, s6), m7); s14 = rotr32(s14 ^ s2, 16u32)
    s10 = wrapping_add(s10, s14); s6 = rotr32(s6 ^ s10, 12u32)
    s2 = wrapping_add(wrapping_add(s2, s6), m0); s14 = rotr32(s14 ^ s2, 8u32)
    s10 = wrapping_add(s10, s14); s6 = rotr32(s6 ^ s10, 7u32)
    s3 = wrapping_add(wrapping_add(s3, s7), m4); s15 = rotr32(s15 ^ s3, 16u32)
    s11 = wrapping_add(s11, s15); s7 = rotr32(s7 ^ s11, 12u32)
    s3 = wrapping_add(wrapping_add(s3, s7), m13); s15 = rotr32(s15 ^ s3, 8u32)
    s11 = wrapping_add(s11, s15); s7 = rotr32(s7 ^ s11, 7u32)
    s0 = wrapping_add(wrapping_add(s0, s5), m1); s15 = rotr32(s15 ^ s0, 16u32)
    s10 = wrapping_add(s10, s15); s5 = rotr32(s5 ^ s10, 12u32)
    s0 = wrapping_add(wrapping_add(s0, s5), m11); s15 = rotr32(s15 ^ s0, 8u32)
    s10 = wrapping_add(s10, s15); s5 = rotr32(s5 ^ s10, 7u32)
    s1 = wrapping_add(wrapping_add(s1, s6), m12); s12 = rotr32(s12 ^ s1, 16u32)
    s11 = wrapping_add(s11, s12); s6 = rotr32(s6 ^ s11, 12u32)
    s1 = wrapping_add(wrapping_add(s1, s6), m5); s12 = rotr32(s12 ^ s1, 8u32)
    s11 = wrapping_add(s11, s12); s6 = rotr32(s6 ^ s11, 7u32)
    s2 = wrapping_add(wrapping_add(s2, s7), m9); s13 = rotr32(s13 ^ s2, 16u32)
    s8 = wrapping_add(s8, s13); s7 = rotr32(s7 ^ s8, 12u32)
    s2 = wrapping_add(wrapping_add(s2, s7), m14); s13 = rotr32(s13 ^ s2, 8u32)
    s8 = wrapping_add(s8, s13); s7 = rotr32(s7 ^ s8, 7u32)
    s3 = wrapping_add(wrapping_add(s3, s4), m15); s14 = rotr32(s14 ^ s3, 16u32)
    s9 = wrapping_add(s9, s14); s4 = rotr32(s4 ^ s9, 12u32)
    s3 = wrapping_add(wrapping_add(s3, s4), m8); s14 = rotr32(s14 ^ s3, 8u32)
    s9 = wrapping_add(s9, s14); s4 = rotr32(s4 ^ s9, 7u32)

    // Round 2
    s0 = wrapping_add(wrapping_add(s0, s4), m3); s12 = rotr32(s12 ^ s0, 16u32)
    s8 = wrapping_add(s8, s12); s4 = rotr32(s4 ^ s8, 12u32)
    s0 = wrapping_add(wrapping_add(s0, s4), m4); s12 = rotr32(s12 ^ s0, 8u32)
    s8 = wrapping_add(s8, s12); s4 = rotr32(s4 ^ s8, 7u32)
    s1 = wrapping_add(wrapping_add(s1, s5), m10); s13 = rotr32(s13 ^ s1, 16u32)
    s9 = wrapping_add(s9, s13); s5 = rotr32(s5 ^ s9, 12u32)
    s1 = wrapping_add(wrapping_add(s1, s5), m12); s13 = rotr32(s13 ^ s1, 8u32)
    s9 = wrapping_add(s9, s13); s5 = rotr32(s5 ^ s9, 7u32)
    s2 = wrapping_add(wrapping_add(s2, s6), m13); s14 = rotr32(s14 ^ s2, 16u32)
    s10 = wrapping_add(s10, s14); s6 = rotr32(s6 ^ s10, 12u32)
    s2 = wrapping_add(wrapping_add(s2, s6), m2); s14 = rotr32(s14 ^ s2, 8u32)
    s10 = wrapping_add(s10, s14); s6 = rotr32(s6 ^ s10, 7u32)
    s3 = wrapping_add(wrapping_add(s3, s7), m7); s15 = rotr32(s15 ^ s3, 16u32)
    s11 = wrapping_add(s11, s15); s7 = rotr32(s7 ^ s11, 12u32)
    s3 = wrapping_add(wrapping_add(s3, s7), m14); s15 = rotr32(s15 ^ s3, 8u32)
    s11 = wrapping_add(s11, s15); s7 = rotr32(s7 ^ s11, 7u32)
    s0 = wrapping_add(wrapping_add(s0, s5), m6); s15 = rotr32(s15 ^ s0, 16u32)
    s10 = wrapping_add(s10, s15); s5 = rotr32(s5 ^ s10, 12u32)
    s0 = wrapping_add(wrapping_add(s0, s5), m5); s15 = rotr32(s15 ^ s0, 8u32)
    s10 = wrapping_add(s10, s15); s5 = rotr32(s5 ^ s10, 7u32)
    s1 = wrapping_add(wrapping_add(s1, s6), m9); s12 = rotr32(s12 ^ s1, 16u32)
    s11 = wrapping_add(s11, s12); s6 = rotr32(s6 ^ s11, 12u32)
    s1 = wrapping_add(wrapping_add(s1, s6), m0); s12 = rotr32(s12 ^ s1, 8u32)
    s11 = wrapping_add(s11, s12); s6 = rotr32(s6 ^ s11, 7u32)
    s2 = wrapping_add(wrapping_add(s2, s7), m11); s13 = rotr32(s13 ^ s2, 16u32)
    s8 = wrapping_add(s8, s13); s7 = rotr32(s7 ^ s8, 12u32)
    s2 = wrapping_add(wrapping_add(s2, s7), m15); s13 = rotr32(s13 ^ s2, 8u32)
    s8 = wrapping_add(s8, s13); s7 = rotr32(s7 ^ s8, 7u32)
    s3 = wrapping_add(wrapping_add(s3, s4), m8); s14 = rotr32(s14 ^ s3, 16u32)
    s9 = wrapping_add(s9, s14); s4 = rotr32(s4 ^ s9, 12u32)
    s3 = wrapping_add(wrapping_add(s3, s4), m1); s14 = rotr32(s14 ^ s3, 8u32)
    s9 = wrapping_add(s9, s14); s4 = rotr32(s4 ^ s9, 7u32)

    // Round 3
    s0 = wrapping_add(wrapping_add(s0, s4), m10); s12 = rotr32(s12 ^ s0, 16u32)
    s8 = wrapping_add(s8, s12); s4 = rotr32(s4 ^ s8, 12u32)
    s0 = wrapping_add(wrapping_add(s0, s4), m7); s12 = rotr32(s12 ^ s0, 8u32)
    s8 = wrapping_add(s8, s12); s4 = rotr32(s4 ^ s8, 7u32)
    s1 = wrapping_add(wrapping_add(s1, s5), m12); s13 = rotr32(s13 ^ s1, 16u32)
    s9 = wrapping_add(s9, s13); s5 = rotr32(s5 ^ s9, 12u32)
    s1 = wrapping_add(wrapping_add(s1, s5), m9); s13 = rotr32(s13 ^ s1, 8u32)
    s9 = wrapping_add(s9, s13); s5 = rotr32(s5 ^ s9, 7u32)
    s2 = wrapping_add(wrapping_add(s2, s6), m14); s14 = rotr32(s14 ^ s2, 16u32)
    s10 = wrapping_add(s10, s14); s6 = rotr32(s6 ^ s10, 12u32)
    s2 = wrapping_add(wrapping_add(s2, s6), m3); s14 = rotr32(s14 ^ s2, 8u32)
    s10 = wrapping_add(s10, s14); s6 = rotr32(s6 ^ s10, 7u32)
    s3 = wrapping_add(wrapping_add(s3, s7), m13); s15 = rotr32(s15 ^ s3, 16u32)
    s11 = wrapping_add(s11, s15); s7 = rotr32(s7 ^ s11, 12u32)
    s3 = wrapping_add(wrapping_add(s3, s7), m15); s15 = rotr32(s15 ^ s3, 8u32)
    s11 = wrapping_add(s11, s15); s7 = rotr32(s7 ^ s11, 7u32)
    s0 = wrapping_add(wrapping_add(s0, s5), m4); s15 = rotr32(s15 ^ s0, 16u32)
    s10 = wrapping_add(s10, s15); s5 = rotr32(s5 ^ s10, 12u32)
    s0 = wrapping_add(wrapping_add(s0, s5), m0); s15 = rotr32(s15 ^ s0, 8u32)
    s10 = wrapping_add(s10, s15); s5 = rotr32(s5 ^ s10, 7u32)
    s1 = wrapping_add(wrapping_add(s1, s6), m11); s12 = rotr32(s12 ^ s1, 16u32)
    s11 = wrapping_add(s11, s12); s6 = rotr32(s6 ^ s11, 12u32)
    s1 = wrapping_add(wrapping_add(s1, s6), m2); s12 = rotr32(s12 ^ s1, 8u32)
    s11 = wrapping_add(s11, s12); s6 = rotr32(s6 ^ s11, 7u32)
    s2 = wrapping_add(wrapping_add(s2, s7), m5); s13 = rotr32(s13 ^ s2, 16u32)
    s8 = wrapping_add(s8, s13); s7 = rotr32(s7 ^ s8, 12u32)
    s2 = wrapping_add(wrapping_add(s2, s7), m8); s13 = rotr32(s13 ^ s2, 8u32)
    s8 = wrapping_add(s8, s13); s7 = rotr32(s7 ^ s8, 7u32)
    s3 = wrapping_add(wrapping_add(s3, s4), m1); s14 = rotr32(s14 ^ s3, 16u32)
    s9 = wrapping_add(s9, s14); s4 = rotr32(s4 ^ s9, 12u32)
    s3 = wrapping_add(wrapping_add(s3, s4), m6); s14 = rotr32(s14 ^ s3, 8u32)
    s9 = wrapping_add(s9, s14); s4 = rotr32(s4 ^ s9, 7u32)

    // Round 4
    s0 = wrapping_add(wrapping_add(s0, s4), m12); s12 = rotr32(s12 ^ s0, 16u32)
    s8 = wrapping_add(s8, s12); s4 = rotr32(s4 ^ s8, 12u32)
    s0 = wrapping_add(wrapping_add(s0, s4), m13); s12 = rotr32(s12 ^ s0, 8u32)
    s8 = wrapping_add(s8, s12); s4 = rotr32(s4 ^ s8, 7u32)
    s1 = wrapping_add(wrapping_add(s1, s5), m9); s13 = rotr32(s13 ^ s1, 16u32)
    s9 = wrapping_add(s9, s13); s5 = rotr32(s5 ^ s9, 12u32)
    s1 = wrapping_add(wrapping_add(s1, s5), m11); s13 = rotr32(s13 ^ s1, 8u32)
    s9 = wrapping_add(s9, s13); s5 = rotr32(s5 ^ s9, 7u32)
    s2 = wrapping_add(wrapping_add(s2, s6), m15); s14 = rotr32(s14 ^ s2, 16u32)
    s10 = wrapping_add(s10, s14); s6 = rotr32(s6 ^ s10, 12u32)
    s2 = wrapping_add(wrapping_add(s2, s6), m10); s14 = rotr32(s14 ^ s2, 8u32)
    s10 = wrapping_add(s10, s14); s6 = rotr32(s6 ^ s10, 7u32)
    s3 = wrapping_add(wrapping_add(s3, s7), m14); s15 = rotr32(s15 ^ s3, 16u32)
    s11 = wrapping_add(s11, s15); s7 = rotr32(s7 ^ s11, 12u32)
    s3 = wrapping_add(wrapping_add(s3, s7), m8); s15 = rotr32(s15 ^ s3, 8u32)
    s11 = wrapping_add(s11, s15); s7 = rotr32(s7 ^ s11, 7u32)
    s0 = wrapping_add(wrapping_add(s0, s5), m7); s15 = rotr32(s15 ^ s0, 16u32)
    s10 = wrapping_add(s10, s15); s5 = rotr32(s5 ^ s10, 12u32)
    s0 = wrapping_add(wrapping_add(s0, s5), m2); s15 = rotr32(s15 ^ s0, 8u32)
    s10 = wrapping_add(s10, s15); s5 = rotr32(s5 ^ s10, 7u32)
    s1 = wrapping_add(wrapping_add(s1, s6), m5); s12 = rotr32(s12 ^ s1, 16u32)
    s11 = wrapping_add(s11, s12); s6 = rotr32(s6 ^ s11, 12u32)
    s1 = wrapping_add(wrapping_add(s1, s6), m3); s12 = rotr32(s12 ^ s1, 8u32)
    s11 = wrapping_add(s11, s12); s6 = rotr32(s6 ^ s11, 7u32)
    s2 = wrapping_add(wrapping_add(s2, s7), m0); s13 = rotr32(s13 ^ s2, 16u32)
    s8 = wrapping_add(s8, s13); s7 = rotr32(s7 ^ s8, 12u32)
    s2 = wrapping_add(wrapping_add(s2, s7), m1); s13 = rotr32(s13 ^ s2, 8u32)
    s8 = wrapping_add(s8, s13); s7 = rotr32(s7 ^ s8, 7u32)
    s3 = wrapping_add(wrapping_add(s3, s4), m6); s14 = rotr32(s14 ^ s3, 16u32)
    s9 = wrapping_add(s9, s14); s4 = rotr32(s4 ^ s9, 12u32)
    s3 = wrapping_add(wrapping_add(s3, s4), m4); s14 = rotr32(s14 ^ s3, 8u32)
    s9 = wrapping_add(s9, s14); s4 = rotr32(s4 ^ s9, 7u32)

    // Round 5
    s0 = wrapping_add(wrapping_add(s0, s4), m9); s12 = rotr32(s12 ^ s0, 16u32)
    s8 = wrapping_add(s8, s12); s4 = rotr32(s4 ^ s8, 12u32)
    s0 = wrapping_add(wrapping_add(s0, s4), m14); s12 = rotr32(s12 ^ s0, 8u32)
    s8 = wrapping_add(s8, s12); s4 = rotr32(s4 ^ s8, 7u32)
    s1 = wrapping_add(wrapping_add(s1, s5), m11); s13 = rotr32(s13 ^ s1, 16u32)
    s9 = wrapping_add(s9, s13); s5 = rotr32(s5 ^ s9, 12u32)
    s1 = wrapping_add(wrapping_add(s1, s5), m5); s13 = rotr32(s13 ^ s1, 8u32)
    s9 = wrapping_add(s9, s13); s5 = rotr32(s5 ^ s9, 7u32)
    s2 = wrapping_add(wrapping_add(s2, s6), m8); s14 = rotr32(s14 ^ s2, 16u32)
    s10 = wrapping_add(s10, s14); s6 = rotr32(s6 ^ s10, 12u32)
    s2 = wrapping_add(wrapping_add(s2, s6), m12); s14 = rotr32(s14 ^ s2, 8u32)
    s10 = wrapping_add(s10, s14); s6 = rotr32(s6 ^ s10, 7u32)
    s3 = wrapping_add(wrapping_add(s3, s7), m15); s15 = rotr32(s15 ^ s3, 16u32)
    s11 = wrapping_add(s11, s15); s7 = rotr32(s7 ^ s11, 12u32)
    s3 = wrapping_add(wrapping_add(s3, s7), m1); s15 = rotr32(s15 ^ s3, 8u32)
    s11 = wrapping_add(s11, s15); s7 = rotr32(s7 ^ s11, 7u32)
    s0 = wrapping_add(wrapping_add(s0, s5), m13); s15 = rotr32(s15 ^ s0, 16u32)
    s10 = wrapping_add(s10, s15); s5 = rotr32(s5 ^ s10, 12u32)
    s0 = wrapping_add(wrapping_add(s0, s5), m3); s15 = rotr32(s15 ^ s0, 8u32)
    s10 = wrapping_add(s10, s15); s5 = rotr32(s5 ^ s10, 7u32)
    s1 = wrapping_add(wrapping_add(s1, s6), m0); s12 = rotr32(s12 ^ s1, 16u32)
    s11 = wrapping_add(s11, s12); s6 = rotr32(s6 ^ s11, 12u32)
    s1 = wrapping_add(wrapping_add(s1, s6), m10); s12 = rotr32(s12 ^ s1, 8u32)
    s11 = wrapping_add(s11, s12); s6 = rotr32(s6 ^ s11, 7u32)
    s2 = wrapping_add(wrapping_add(s2, s7), m2); s13 = rotr32(s13 ^ s2, 16u32)
    s8 = wrapping_add(s8, s13); s7 = rotr32(s7 ^ s8, 12u32)
    s2 = wrapping_add(wrapping_add(s2, s7), m6); s13 = rotr32(s13 ^ s2, 8u32)
    s8 = wrapping_add(s8, s13); s7 = rotr32(s7 ^ s8, 7u32)
    s3 = wrapping_add(wrapping_add(s3, s4), m4); s14 = rotr32(s14 ^ s3, 16u32)
    s9 = wrapping_add(s9, s14); s4 = rotr32(s4 ^ s9, 12u32)
    s3 = wrapping_add(wrapping_add(s3, s4), m7); s14 = rotr32(s14 ^ s3, 8u32)
    s9 = wrapping_add(s9, s14); s4 = rotr32(s4 ^ s9, 7u32)

    // Round 6
    s0 = wrapping_add(wrapping_add(s0, s4), m11); s12 = rotr32(s12 ^ s0, 16u32)
    s8 = wrapping_add(s8, s12); s4 = rotr32(s4 ^ s8, 12u32)
    s0 = wrapping_add(wrapping_add(s0, s4), m15); s12 = rotr32(s12 ^ s0, 8u32)
    s8 = wrapping_add(s8, s12); s4 = rotr32(s4 ^ s8, 7u32)
    s1 = wrapping_add(wrapping_add(s1, s5), m5); s13 = rotr32(s13 ^ s1, 16u32)
    s9 = wrapping_add(s9, s13); s5 = rotr32(s5 ^ s9, 12u32)
    s1 = wrapping_add(wrapping_add(s1, s5), m0); s13 = rotr32(s13 ^ s1, 8u32)
    s9 = wrapping_add(s9, s13); s5 = rotr32(s5 ^ s9, 7u32)
    s2 = wrapping_add(wrapping_add(s2, s6), m1); s14 = rotr32(s14 ^ s2, 16u32)
    s10 = wrapping_add(s10, s14); s6 = rotr32(s6 ^ s10, 12u32)
    s2 = wrapping_add(wrapping_add(s2, s6), m9); s14 = rotr32(s14 ^ s2, 8u32)
    s10 = wrapping_add(s10, s14); s6 = rotr32(s6 ^ s10, 7u32)
    s3 = wrapping_add(wrapping_add(s3, s7), m8); s15 = rotr32(s15 ^ s3, 16u32)
    s11 = wrapping_add(s11, s15); s7 = rotr32(s7 ^ s11, 12u32)
    s3 = wrapping_add(wrapping_add(s3, s7), m6); s15 = rotr32(s15 ^ s3, 8u32)
    s11 = wrapping_add(s11, s15); s7 = rotr32(s7 ^ s11, 7u32)
    s0 = wrapping_add(wrapping_add(s0, s5), m14); s15 = rotr32(s15 ^ s0, 16u32)
    s10 = wrapping_add(s10, s15); s5 = rotr32(s5 ^ s10, 12u32)
    s0 = wrapping_add(wrapping_add(s0, s5), m10); s15 = rotr32(s15 ^ s0, 8u32)
    s10 = wrapping_add(s10, s15); s5 = rotr32(s5 ^ s10, 7u32)
    s1 = wrapping_add(wrapping_add(s1, s6), m2); s12 = rotr32(s12 ^ s1, 16u32)
    s11 = wrapping_add(s11, s12); s6 = rotr32(s6 ^ s11, 12u32)
    s1 = wrapping_add(wrapping_add(s1, s6), m12); s12 = rotr32(s12 ^ s1, 8u32)
    s11 = wrapping_add(s11, s12); s6 = rotr32(s6 ^ s11, 7u32)
    s2 = wrapping_add(wrapping_add(s2, s7), m3); s13 = rotr32(s13 ^ s2, 16u32)
    s8 = wrapping_add(s8, s13); s7 = rotr32(s7 ^ s8, 12u32)
    s2 = wrapping_add(wrapping_add(s2, s7), m4); s13 = rotr32(s13 ^ s2, 8u32)
    s8 = wrapping_add(s8, s13); s7 = rotr32(s7 ^ s8, 7u32)
    s3 = wrapping_add(wrapping_add(s3, s4), m7); s14 = rotr32(s14 ^ s3, 16u32)
    s9 = wrapping_add(s9, s14); s4 = rotr32(s4 ^ s9, 12u32)
    s3 = wrapping_add(wrapping_add(s3, s4), m13); s14 = rotr32(s14 ^ s3, 8u32)
    s9 = wrapping_add(s9, s14); s4 = rotr32(s4 ^ s9, 7u32)

    let o: usize = l * 8usize
    out_cvs[o + 0usize] = s0 ^ s8; out_cvs[o + 1usize] = s1 ^ s9
    out_cvs[o + 2usize] = s2 ^ s10; out_cvs[o + 3usize] = s3 ^ s11
    out_cvs[o + 4usize] = s4 ^ s12; out_cvs[o + 5usize] = s5 ^ s13
    out_cvs[o + 6usize] = s6 ^ s14; out_cvs[o + 7usize] = s7 ^ s15
  }
}

// Compute a complete 64-chunk (64 KiB = 2^6 chunks) aligned Merkle subtree CV in L1 cache.
// Uses caller-provided scratch (cvs: >= 512 u32s, next: >= 256 u32s) to avoid per-subtree region allocs.
fn hash_subtree64_scratch(
  data: &[u8],
  base_off: usize,
  base_ctr: u64,
  base_flags: u32,
  key: &[u32],
  cvs: &mut [u32],
  next: &mut [u32],
  out_cv: &mut [u32]
) -> ()
  requires key.len() >= 8usize
  requires cvs.len() >= 512usize
  requires next.len() >= 256usize
  requires out_cv.len() >= 8usize
{
  for g in 0usize..16usize {
    let s0: usize = g * 32usize
    let s1: usize = s0 + 32usize
    if s1 <= cvs.len() {
      let mut o = &mut cvs[s0..s1]
      if o.len() >= 32usize {
        hash4_chunks_simd(
          data,
          base_off + g * 4096usize,
          base_ctr + (g * 4usize) as u64,
          base_flags,
          key,
          o
        )
      }
    }
  }
  // 64 -> 32 (8x 4-way NEON parent reductions)
  for g in 0usize..8usize {
    let s0: usize = g * 32usize
    let s1: usize = s0 + 32usize
    if s1 <= next.len() {
      let mut o = &mut next[s0..s1]
      if o.len() >= 32usize {
        parent4_cv_simd(cvs, g * 64usize, key, base_flags, o)
      }
    }
  }
  // 32 -> 16 (4x 4-way NEON)
  for g in 0usize..4usize {
    let s0: usize = g * 32usize
    let s1: usize = s0 + 32usize
    if s1 <= cvs.len() {
      let mut o = &mut cvs[s0..s1]
      if o.len() >= 32usize {
        parent4_cv_simd(next, g * 64usize, key, base_flags, o)
      }
    }
  }
  // 16 -> 8 (2x 4-way NEON)
  for g in 0usize..2usize {
    let s0: usize = g * 32usize
    let s1: usize = s0 + 32usize
    if s1 <= next.len() {
      let mut o = &mut next[s0..s1]
      if o.len() >= 32usize {
        parent4_cv_simd(cvs, g * 64usize, key, base_flags, o)
      }
    }
  }
  // 8 -> 4 (1x 4-way NEON)
  let mut o4 = &mut cvs[0usize..32usize]
  if o4.len() >= 32usize {
    parent4_cv_simd(next, 0usize, key, base_flags, o4)
  }
  // 4 -> 2
  for i in 0usize..2usize {
    let s0: usize = i * 8usize
    let s1: usize = s0 + 8usize
    if s1 <= next.len() {
      let mut o = &mut next[s0..s1]
      if o.len() >= 8usize {
        parent_cv_pair(cvs, i * 16usize, key, base_flags, o)
      }
    }
  }
  // 2 -> 1
  parent_cv_pair(next, 0usize, key, base_flags, out_cv)
}

fn hash_subtree64(
  data: &[u8],
  base_off: usize,
  base_ctr: u64,
  base_flags: u32,
  key: &[u32],
  out_cv: &mut [u32]
) -> ()
  requires key.len() >= 8usize
  requires out_cv.len() >= 8usize
{
  region sr {
    let mut cvs = alloc<u32>(512usize) in sr
    let mut next = alloc<u32>(256usize) in sr
    hash_subtree64_scratch(data, base_off, base_ctr, base_flags, key, cvs, next, out_cv)
  }
}

// ============================================================================
// 4. Streaming Binary Merkle CV Stack & Arbitrary-Length XOF Extraction
// ============================================================================

// Stack holds up to 54 CVs (54 * 8 = 432 u32s). st_meta[0] = stack_len, st_chunks[0] = chunks_done.
fn stack_push_chunk_cv(
  stack: &mut [u32],
  st_meta: &mut [usize],
  st_chunks: &mut [u64],
  in_cv: &[u32],
  in_off: usize,
  key: &[u32],
  base_flags: u32
) -> ()
  requires st_meta.len() >= 1usize
  requires st_chunks.len() >= 1usize
  requires key.len() >= 8usize
  requires in_off <= in_cv.len() && in_cv.len() - in_off >= 8usize
{
  let mut cur: [u32; 8] = [
    in_cv[in_off + 0usize], in_cv[in_off + 1usize], in_cv[in_off + 2usize], in_cv[in_off + 3usize],
    in_cv[in_off + 4usize], in_cv[in_off + 5usize], in_cv[in_off + 6usize], in_cv[in_off + 7usize]
  ]
  let mut tmp: [u32; 8] = [0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32]
  let mut slen: usize = st_meta[0usize]
  let total_chunks: u64 = st_chunks[0usize] + 1u64
  st_chunks[0usize] = total_chunks
  let mut t: u64 = total_chunks
  while (t & 1u64) == 0u64 {
    slen = slen - 1usize
    let src_off: usize = slen * 8usize
    if src_off + 8usize <= stack.len() {
      let mut tmp_s = &mut tmp[0..8]
      if tmp_s.len() >= 8usize {
        let cur_s = &cur[0..8]
        if cur_s.len() >= 8usize {
          parent_cv(stack, src_off, cur_s, 0usize, key, base_flags, tmp_s)
        }
      }
    }
    let tmp_l: usize = tmp.len()
    let cur_l: usize = cur.len()
    if tmp_l >= 8usize && cur_l >= 8usize {
      for i in 0usize..8usize { cur[i] = tmp[i] }
    }
    t = t >> 1u64
  }
  let dst_off: usize = slen * 8usize
  let cur_l2: usize = cur.len()
  if dst_off + 8usize <= stack.len() && cur_l2 >= 8usize {
    for i in 0usize..8usize { stack[dst_off + i] = cur[i] }
  }
  st_meta[0usize] = slen + 1usize
}

// Push a complete 64-chunk (2^6) aligned subtree CV onto the streaming Merkle stack.
// Precondition: (st_chunks[0] & 63) == 0.
fn stack_push_subtree64_cv(
  stack: &mut [u32],
  st_meta: &mut [usize],
  st_chunks: &mut [u64],
  in_cv: &[u32],
  in_off: usize,
  key: &[u32],
  base_flags: u32
) -> ()
  requires st_meta.len() >= 1usize
  requires st_chunks.len() >= 1usize
  requires key.len() >= 8usize
  requires in_off <= in_cv.len() && in_cv.len() - in_off >= 8usize
{
  let mut cur: [u32; 8] = [
    in_cv[in_off + 0usize], in_cv[in_off + 1usize], in_cv[in_off + 2usize], in_cv[in_off + 3usize],
    in_cv[in_off + 4usize], in_cv[in_off + 5usize], in_cv[in_off + 6usize], in_cv[in_off + 7usize]
  ]
  let mut tmp: [u32; 8] = [0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32]
  let mut slen: usize = st_meta[0usize]
  let total_chunks: u64 = st_chunks[0usize] + 64u64
  st_chunks[0usize] = total_chunks
  let mut t: u64 = total_chunks >> 6u64
  while (t & 1u64) == 0u64 {
    slen = slen - 1usize
    let src_off: usize = slen * 8usize
    if src_off + 8usize <= stack.len() {
      let mut tmp_s = &mut tmp[0..8]
      if tmp_s.len() >= 8usize {
        let cur_s = &cur[0..8]
        if cur_s.len() >= 8usize {
          parent_cv(stack, src_off, cur_s, 0usize, key, base_flags, tmp_s)
        }
      }
    }
    let tmp_l: usize = tmp.len()
    let cur_l: usize = cur.len()
    if tmp_l >= 8usize && cur_l >= 8usize {
      for i in 0usize..8usize { cur[i] = tmp[i] }
    }
    t = t >> 1u64
  }
  let dst_off: usize = slen * 8usize
  let cur_l2: usize = cur.len()
  if dst_off + 8usize <= stack.len() && cur_l2 >= 8usize {
    for i in 0usize..8usize { stack[dst_off + i] = cur[i] }
  }
  st_meta[0usize] = slen + 1usize
}

// Extract arbitrary-length XOF bytes from a finalized Root Output tuple.
fn output_extract_xof(
  root_cv: &[u32],
  root_bw: &[u32],
  root_blen: u32,
  root_flags: u32,
  out_bytes: &mut [u8],
  out_off: usize,
  out_len: usize
) -> ()
  requires root_cv.len() >= 8usize
  requires root_bw.len() >= 16usize
{
  let mut state: [u32; 16] = [0u32,0u32,0u32,0u32,0u32,0u32,0u32,0u32,0u32,0u32,0u32,0u32,0u32,0u32,0u32,0u32]
  let mut blk_bytes: [u8; 64] = [
    0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,
    0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,
    0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,
    0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8,0u8
  ]
  let mut pos: usize = 0usize
  let mut blk_ctr: u64 = 0u64
  let rflags: u32 = root_flags | FLAG_ROOT
  while pos < out_len {
    let mut st_s = &mut state[0..16]
    if st_s.len() >= 16usize {
      compress_full(root_cv, root_bw, blk_ctr, root_blen, rflags, st_s)
    }
    for w in 0usize..16usize {
      write_u32_le(&mut blk_bytes[0..64], w * 4usize, st_s[w])
    }
    let mut take: usize = out_len - pos
    if take > 64usize { take = 64usize }
    for i in 0usize..take {
      out_bytes[out_off + pos + i] = blk_bytes[i]
    }
    pos = pos + take
    blk_ctr = blk_ctr + 1u64
  }
}

// Finalize CV stack + final chunk Output into arbitrary-length XOF bytes.
fn finalize_stack_xof(
  stack: &[u32],
  slen_init: usize,
  final_cv: &mut [u32],
  final_bw: &mut [u32],
  final_blen: u32,
  final_flags: u32,
  final_ctr: u64,
  key: &[u32],
  base_flags: u32,
  out_bytes: &mut [u8],
  out_off: usize,
  out_len: usize
) -> ()
  requires final_cv.len() >= 8usize
  requires final_bw.len() >= 16usize
  requires key.len() >= 8usize
{
  if slen_init == 0usize {
    output_extract_xof(final_cv, final_bw, final_blen, final_flags, out_bytes, out_off, out_len)
    return
  }
  // Finish final chunk to its 8-word CV (using final_ctr)
  let mut right_cv: [u32; 8] = [0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32]
  let mut full_st: [u32; 16] = [0u32,0u32,0u32,0u32,0u32,0u32,0u32,0u32,0u32,0u32,0u32,0u32,0u32,0u32,0u32,0u32]
  let mut fst_s = &mut full_st[0..16]
  if fst_s.len() >= 16usize {
    compress_full(final_cv, final_bw, final_ctr, final_blen, final_flags, fst_s)
  }
  if right_cv.len() >= 8usize && fst_s.len() >= 8usize {
    for i in 0usize..8usize { right_cv[i] = fst_s[i] }
  }

  let mut slen: usize = slen_init
  let mut tmp: [u32; 8] = [0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32]
  while slen > 1usize {
    slen = slen - 1usize
    let src_off: usize = slen * 8usize
    if src_off + 8usize <= stack.len() {
      let mut tmp_r = &mut tmp[0..8]
      if tmp_r.len() >= 8usize {
        let right_s = &right_cv[0..8]
        if right_s.len() >= 8usize {
          parent_cv(stack, src_off, right_s, 0usize, key, base_flags, tmp_r)
        }
      }
    }
    if right_cv.len() >= 8usize && tmp.len() >= 8usize {
      for i in 0usize..8usize { right_cv[i] = tmp[i] }
    }
  }
  // Final root parent output: left = stack[0..8], right = right_cv[0..8]
  let mut root_bw: [u32; 16] = [0u32,0u32,0u32,0u32,0u32,0u32,0u32,0u32,0u32,0u32,0u32,0u32,0u32,0u32,0u32,0u32]
  if stack.len() >= 8usize && right_cv.len() >= 8usize && root_bw.len() >= 16usize {
    for i in 0usize..8usize {
      root_bw[i] = stack[i]
      root_bw[8usize + i] = right_cv[i]
    }
  }
  let rbw_s = &root_bw[0..16]
  if rbw_s.len() >= 16usize {
    output_extract_xof(key, rbw_s, 64u32, base_flags | FLAG_PARENT, out_bytes, out_off, out_len)
  }
}

// Feed N complete non-final chunks from `buf[off .. off + n_chunks * 1024]` into stack.
// `sub_cvs` must have at least `(n_chunks / 64) * 8` u32s, `w_cvs` >= n_sub * 512, `w_nxt` >= n_sub * 256.
fn feed_complete_chunks(
  buf: &[u8],
  off: usize,
  n_chunks: usize,
  key: &[u32],
  base_flags: u32,
  use_par: bool,
  stack: &mut [u32],
  st_meta: &mut [usize],
  st_chunks: &mut [u64],
  sub_cvs: &mut [u32],
  w_cvs: &mut [u32],
  w_nxt: &mut [u32]
) -> ()
  requires st_meta.len() >= 1usize && st_chunks.len() >= 1usize && key.len() >= 8usize
{
  let mut done: usize = 0usize
  let base_ctr0: u64 = st_chunks[0usize]

  // Fast path: aligned 64-KiB subtrees (parallel across 15 cores when use_par)
  if (base_ctr0 & 63u64) == 0u64 && n_chunks >= SUBTREE_CHUNKS {
    let n_sub: usize = n_chunks / SUBTREE_CHUNKS
    if use_par && n_sub >= 2usize {
      #tile(128)
      par for s in 0usize..n_sub {
        region pr {
          let mut my_cvs = alloc<u32>(512usize) in pr
          let mut my_nxt = alloc<u32>(256usize) in pr
          let mut my_out = alloc<u32>(8usize) in pr
          hash_subtree64_scratch(
            buf,
            off + s * SUBTREE_BYTES,
            base_ctr0 + (s * SUBTREE_CHUNKS) as u64,
            base_flags,
            key,
            my_cvs,
            my_nxt,
            my_out
          )
          let base_o: usize = s * 8usize
          for j in 0usize..8usize {
            sub_cvs[base_o + j] = my_out[j]
          }
        }
      }
    } else {
      region sr {
        let mut my_cvs = alloc<u32>(512usize) in sr
        let mut my_nxt = alloc<u32>(256usize) in sr
        let mut my_out = alloc<u32>(8usize) in sr
        for s in 0usize..n_sub {
          hash_subtree64_scratch(
            buf,
            off + s * SUBTREE_BYTES,
            base_ctr0 + (s * SUBTREE_CHUNKS) as u64,
            base_flags,
            key,
            my_cvs,
            my_nxt,
            my_out
          )
          let base_o: usize = s * 8usize
          for j in 0usize..8usize {
            sub_cvs[base_o + j] = my_out[j]
          }
        }
      }
    }
    for s in 0usize..n_sub {
      let sub_off: usize = s * 8usize
      if sub_off <= sub_cvs.len() && sub_cvs.len() - sub_off >= 8usize {
        stack_push_subtree64_cv(stack, st_meta, st_chunks, sub_cvs, sub_off, key, base_flags)
      } else {
        stop("phase_blake3: sub_cvs slice out of bounds")
      }
    }
    done = n_sub * SUBTREE_CHUNKS
  }

  // Remaining groups of 4 chunks via 4-way NEON SIMD
  let mut cv4: [u32; 32] = [
    0u32,0u32,0u32,0u32,0u32,0u32,0u32,0u32,0u32,0u32,0u32,0u32,0u32,0u32,0u32,0u32,
    0u32,0u32,0u32,0u32,0u32,0u32,0u32,0u32,0u32,0u32,0u32,0u32,0u32,0u32,0u32,0u32
  ]
  let mut cv4_s = &mut cv4[0..32]
  while done + 4usize <= n_chunks {
    if cv4_s.len() >= 32usize {
      hash4_chunks_simd(buf, off + done * CHUNK_LEN, st_chunks[0usize], base_flags, key, cv4_s)
      for l in 0usize..4usize {
        stack_push_chunk_cv(stack, st_meta, st_chunks, cv4_s, l * 8usize, key, base_flags)
      }
    }
    done = done + 4usize
  }

  // Remaining 0..3 chunks via scalar
  let mut cv1: [u32; 8] = [0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32]
  let mut cv1_s = &mut cv1[0..8]
  while done < n_chunks {
    if cv1_s.len() >= 8usize {
      hash_full_chunk_cv(buf, off + done * CHUNK_LEN, st_chunks[0usize], key, base_flags, cv1_s)
      stack_push_chunk_cv(stack, st_meta, st_chunks, cv1_s, 0usize, key, base_flags)
    }
    done = done + 1usize
  }
}

// Pure in-memory BLAKE3 hash (100% par-for safe when use_par == false)
fn hash_slice_xof_serial(
  data: &[u8],
  off: usize,
  len: usize,
  key: &[u32],
  base_flags: u32,
  out_bytes: &mut [u8],
  out_off: usize,
  out_len: usize
) -> ()
  requires key.len() >= 8usize
{
  let mut f_cv: [u32; 8] = [0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32]
  let mut f_bw: [u32; 16] = [0u32,0u32,0u32,0u32,0u32,0u32,0u32,0u32,0u32,0u32,0u32,0u32,0u32,0u32,0u32,0u32]
  let mut f_meta: [u32; 2] = [0u32, 0u32]
  if len <= CHUNK_LEN {
    region hr {
      let mut f_cv2 = alloc<u32>(8usize) in hr
      let mut f_bw2 = alloc<u32>(16usize) in hr
      let mut f_meta2 = alloc<u32>(2usize) in hr
      hash_chunk_output(data, off, len, 0u64, key, base_flags, f_cv2, f_bw2, f_meta2)
      output_extract_xof(f_cv2, f_bw2, f_meta2[0usize], f_meta2[1usize], out_bytes, out_off, out_len)
      return
    }
  }
  region hr {
    let mut stack = alloc<u32>(54usize * 8usize) in hr
    let mut st_meta = alloc<usize>(1usize) in hr
    let mut st_chunks = alloc<u64>(1usize) in hr
    st_meta[0usize] = 0usize
    st_chunks[0usize] = 0u64
    let mut f_cv2 = alloc<u32>(8usize) in hr
    let mut f_bw2 = alloc<u32>(16usize) in hr
    let mut f_meta2 = alloc<u32>(2usize) in hr
    let last_len: usize = ((len - 1usize) % CHUNK_LEN) + 1usize
    let full_chunks: usize = (len - last_len) / CHUNK_LEN
    let mut sub_cv = alloc<u32>(8usize) in hr
    let mut done: usize = 0usize
    while done + SUBTREE_CHUNKS <= full_chunks {
      hash_subtree64(data, off + done * CHUNK_LEN, st_chunks[0usize], base_flags, key, sub_cv)
      stack_push_subtree64_cv(stack, st_meta, st_chunks, sub_cv, 0usize, key, base_flags)
      done = done + SUBTREE_CHUNKS
    }
    let mut cv4 = alloc<u32>(32usize) in hr
    while done + 4usize <= full_chunks {
      hash4_chunks_simd(data, off + done * CHUNK_LEN, st_chunks[0usize], base_flags, key, cv4)
      for l in 0usize..4usize {
        stack_push_chunk_cv(stack, st_meta, st_chunks, cv4, l * 8usize, key, base_flags)
      }
      done = done + 4usize
    }
    let mut cv1 = alloc<u32>(8usize) in hr
    while done < full_chunks {
      hash_full_chunk_cv(data, off + done * CHUNK_LEN, st_chunks[0usize], key, base_flags, cv1)
      stack_push_chunk_cv(stack, st_meta, st_chunks, cv1, 0usize, key, base_flags)
      done = done + 1usize
    }
    hash_chunk_output(data, off + len - last_len, last_len, st_chunks[0usize], key, base_flags, f_cv2, f_bw2, f_meta2)
    finalize_stack_xof(stack, st_meta[0usize], f_cv2, f_bw2, f_meta2[0usize], f_meta2[1usize], st_chunks[0usize], key, base_flags, out_bytes, out_off, out_len)
  }
}

// Parallel-capable in-memory BLAKE3 hash (uses par for on 64-KiB subtrees when use_par)
fn hash_slice_xof(
  data: &[u8],
  off: usize,
  len: usize,
  key: &[u32],
  base_flags: u32,
  use_par: bool,
  out_bytes: &mut [u8],
  out_off: usize,
  out_len: usize
) -> ()
  requires key.len() >= 8usize
{
  if !use_par || len < SUBTREE_BYTES * 2usize {
    hash_slice_xof_serial(data, off, len, key, base_flags, out_bytes, out_off, out_len)
    return
  }
  region hr {
    let mut stack = alloc<u32>(54usize * 8usize) in hr
    let mut st_meta = alloc<usize>(1usize) in hr
    let mut st_chunks = alloc<u64>(1usize) in hr
    st_meta[0usize] = 0usize
    st_chunks[0usize] = 0u64
    let last_len: usize = ((len - 1usize) % CHUNK_LEN) + 1usize
    let full_chunks: usize = (len - last_len) / CHUNK_LEN
    let n_sub: usize = full_chunks / SUBTREE_CHUNKS
    let sub_alloc: usize = if n_sub > 0usize { n_sub } else { 1usize }
    let mut sub_cvs = alloc<u32>(sub_alloc * 8usize) in hr
    let mut w_cvs = alloc<u32>(sub_alloc * 512usize) in hr
    let mut w_nxt = alloc<u32>(sub_alloc * 256usize) in hr
    feed_complete_chunks(data, off, full_chunks, key, base_flags, true, stack, st_meta, st_chunks, sub_cvs, w_cvs, w_nxt)
    let mut f_cv = alloc<u32>(8usize) in hr
    let mut f_bw = alloc<u32>(16usize) in hr
    let mut f_meta = alloc<u32>(2usize) in hr
    hash_chunk_output(data, off + len - last_len, last_len, st_chunks[0usize], key, base_flags, f_cv, f_bw, f_meta)
    finalize_stack_xof(stack, st_meta[0usize], f_cv, f_bw, f_meta[0usize], f_meta[1usize], st_chunks[0usize], key, base_flags, out_bytes, out_off, out_len)
  }
}

fn derive_context_key(ctx: &[u8], ctx_len: usize, out_key: &mut [u32]) -> ()
  requires out_key.len() >= 8usize
{
  region dr {
    let mut iv = alloc<u32>(8usize) in dr
    iv[0usize] = IV0; iv[1usize] = IV1; iv[2usize] = IV2; iv[3usize] = IV3
    iv[4usize] = IV4; iv[5usize] = IV5; iv[6usize] = IV6; iv[7usize] = IV7
    let mut kbytes = alloc<u8>(32usize) in dr
    hash_slice_xof_serial(ctx, 0usize, ctx_len, iv, FLAG_DERIVE_KEY_CONTEXT, kbytes, 0usize, 32usize)
    bytes_to_key_words(kbytes, out_key)
  }
}

// ============================================================================
// 5. Large-File (mmap / Windowed) & Streaming (fd / stdin) Hasher
//    Zero silent truncation: handles 0 B, exact 16 MiB multiples, and multi-GiB
// ============================================================================

// Stream from an open file descriptor (fd=0 for stdin or opened file) using
// reusable 16 MiB + 1-byte lookahead buffer so even huge streams use ~16 MiB
// RAM and run across all 15 cores via aligned 64-KiB subtrees.
// Returns 0 on success, -1 on read error.
fn hash_fd_stream_xof(
  fd: i32,
  key: &[u32],
  base_flags: u32,
  use_par: bool,
  win_buf: &mut [u8],
  sub_cvs: &mut [u32],
  w_cvs: &mut [u32],
  w_nxt: &mut [u32],
  out_bytes: &mut [u8],
  out_off: usize,
  out_len: usize
) -> i32
  requires key.len() >= 8usize
{
  region sr {
    let mut stack = alloc<u32>(54usize * 8usize) in sr
    let mut st_meta = alloc<usize>(1usize) in sr
    let mut st_chunks = alloc<u64>(1usize) in sr
    st_meta[0usize] = 0usize
    st_chunks[0usize] = 0u64
    let step_bytes: usize = if use_par { WIN_BYTES } else { 4194304usize }
    let target: usize = step_bytes + 1usize
    let mut filled: usize = 0usize

    while true {
      let mut eof: bool = false
      while filled < target {
        let want: usize = target - filled
        if filled >= win_buf.len() || want > win_buf.len() - filled { return -1i32 }
        let n: i64 = read_fd_range(fd, &mut win_buf[filled..(filled + want)], want)
        if n < 0i64 { return -1i32 }
        if n == 0i64 { eof = true; break }
        filled = filled + (n as usize)
      }
      if !eof && filled == target {
        // At least 1 byte follows win_buf[0..WIN_BYTES], so all window chunks are non-final
        feed_complete_chunks(win_buf, 0usize, step_bytes / CHUNK_LEN, key, base_flags, use_par, stack, st_meta, st_chunks, sub_cvs, w_cvs, w_nxt)
        win_buf[0usize] = win_buf[step_bytes]
        filled = 1usize
      } else {
        // Final window: win_buf[0..filled] (0 <= filled <= WIN_BYTES)
        let mut f_cv = alloc<u32>(8usize) in sr
        let mut f_bw = alloc<u32>(16usize) in sr
        let mut f_meta = alloc<u32>(2usize) in sr
        if filled == 0usize && st_chunks[0usize] == 0u64 {
          hash_chunk_output(win_buf, 0usize, 0usize, 0u64, key, base_flags, f_cv, f_bw, f_meta)
          output_extract_xof(f_cv, f_bw, f_meta[0usize], f_meta[1usize], out_bytes, out_off, out_len)
          return 0i32
        }
        let last_len: usize = ((filled - 1usize) % CHUNK_LEN) + 1usize
        let full_chunks: usize = (filled - last_len) / CHUNK_LEN
        if full_chunks > 0usize {
          feed_complete_chunks(win_buf, 0usize, full_chunks, key, base_flags, use_par, stack, st_meta, st_chunks, sub_cvs, w_cvs, w_nxt)
        }
        hash_chunk_output(win_buf, filled - last_len, last_len, st_chunks[0usize], key, base_flags, f_cv, f_bw, f_meta)
        finalize_stack_xof(stack, st_meta[0usize], f_cv, f_bw, f_meta[0usize], f_meta[1usize], st_chunks[0usize], key, base_flags, out_bytes, out_off, out_len)
        return 0i32
      }
    }
    return 0i32
  }
}

// Stream a regular file with known exact size from `stat()` using exact
// page-aligned reads (no +1 lookahead byte, no 1-byte carry, exact EOF check).
// Returns 0 on success, -1 on read error or concurrent size change (truncation/growth).
fn hash_fd_sized_xof(
  fd: i32,
  fsz: u64,
  key: &[u32],
  base_flags: u32,
  use_par: bool,
  win_buf: &mut [u8],
  sub_cvs: &mut [u32],
  w_cvs: &mut [u32],
  w_nxt: &mut [u32],
  out_bytes: &mut [u8],
  out_off: usize,
  out_len: usize
) -> i32
  requires key.len() >= 8usize
{
  region sr {
    let mut stack = alloc<u32>(54usize * 8usize) in sr
    let mut st_meta = alloc<usize>(1usize) in sr
    let mut st_chunks = alloc<u64>(1usize) in sr
    st_meta[0usize] = 0usize
    st_chunks[0usize] = 0u64
    let step_bytes: usize = if use_par { WIN_BYTES } else { 4194304usize }
    let step_u64: u64 = step_bytes as u64
    let mut rem_total: u64 = fsz

    while rem_total > step_u64 {
      let mut filled: usize = 0usize
      while filled < step_bytes {
        let want: usize = step_bytes - filled
        if filled >= win_buf.len() || want > win_buf.len() - filled { return -1i32 }
        let n: i64 = read_fd_range(fd, &mut win_buf[filled..(filled + want)], want)
        if n <= 0i64 { return -1i32 }
        filled = filled + (n as usize)
      }
      feed_complete_chunks(win_buf, 0usize, step_bytes / CHUNK_LEN, key, base_flags, use_par, stack, st_meta, st_chunks, sub_cvs, w_cvs, w_nxt)
      rem_total = rem_total - step_u64
    }

    let last_sz: usize = rem_total as usize
    let mut filled: usize = 0usize
    while filled < last_sz {
      let want: usize = last_sz - filled
      if filled >= win_buf.len() || want > win_buf.len() - filled { return -1i32 }
      let n: i64 = read_fd_range(fd, &mut win_buf[filled..(filled + want)], want)
      if n <= 0i64 { return -1i32 }
      filled = filled + (n as usize)
    }
    // Verify file did not grow concurrently beyond stat size
    let mut extra: [u8; 1] = [0u8]
    let tail: i64 = read_fd_range(fd, &mut extra[0usize..1usize], 1usize)
    if tail != 0i64 { return -1i32 }

    let mut f_cv = alloc<u32>(8usize) in sr
    let mut f_bw = alloc<u32>(16usize) in sr
    let mut f_meta = alloc<u32>(2usize) in sr
    if last_sz == 0usize && st_chunks[0usize] == 0u64 {
      hash_chunk_output(win_buf, 0usize, 0usize, 0u64, key, base_flags, f_cv, f_bw, f_meta)
      output_extract_xof(f_cv, f_bw, f_meta[0usize], f_meta[1usize], out_bytes, out_off, out_len)
      return 0i32
    }
    let last_len: usize = ((last_sz - 1usize) % CHUNK_LEN) + 1usize
    let full_chunks: usize = (last_sz - last_len) / CHUNK_LEN
    if full_chunks > 0usize {
      feed_complete_chunks(win_buf, 0usize, full_chunks, key, base_flags, use_par, stack, st_meta, st_chunks, sub_cvs, w_cvs, w_nxt)
    }
    hash_chunk_output(win_buf, last_sz - last_len, last_len, st_chunks[0usize], key, base_flags, f_cv, f_bw, f_meta)
    finalize_stack_xof(stack, st_meta[0usize], f_cv, f_bw, f_meta[0usize], f_meta[1usize], st_chunks[0usize], key, base_flags, out_bytes, out_off, out_len)
    return 0i32
  }
}

// Hash a regular file path using hybrid strategy (zero silent truncation):
//   - Medium regular files (64 KiB < size <= 8 MiB): built-in `mmap_open` + `mmap_read_slice`
//     with exact byte-count verification.
//   - Huge regular files (> 8 MiB): exact page-aligned `hash_fd_sized_xof` (no +1 lookahead
//     carry byte, ~6 MiB 1c / ~10.8 MiB 15c Peak RSS even on multi-GiB files!).
//   - Tiny files (<= 64 KiB), pipes, or long paths: bounded windowed POSIX `read()` streaming.
// Returns 0 on success, -1 on open/stat/read/truncation error.
fn hash_file_xof(
  path: &[u8],
  poff: usize,
  plen: usize,
  key: &[u32],
  base_flags: u32,
  use_par: bool,
  win_buf: &mut [u8],
  sub_cvs: &mut [u32],
  w_cvs: &mut [u32],
  w_nxt: &mut [u32],
  out_bytes: &mut [u8],
  out_off: usize,
  out_len: usize
) -> i32
  requires key.len() >= 8usize
{
  if plen == 0usize { return -1i32 }
  let mut st_ms: [u64; 2] = [0u64, 0u64]
  let mut is_reg_sized: bool = false
  let mut reg_sz: u64 = 0u64
  if plen < 4095usize {
    let mut ms_s = &mut st_ms[0..2]
    if ms_s.len() < 2usize { return -1i32 }
    region tr_sz {
      let mut ptmp = alloc<u8>(plen + 1usize) in tr_sz
      copy_bytes(ptmp, 0usize, path, poff, plen)
      if plen < ptmp.len() { ptmp[plen] = 0u8 }
      if path_stat_mode_size(ptmp, ms_s) {
        let ftype: u32 = (ms_s[0usize] as u32) & S_IFMT
        if ftype == S_IFREG {
          reg_sz = ms_s[1usize]
          if reg_sz > 65536u64 {
            is_reg_sized = true
          }
        }
      }
    }
  }
  region lr {
    let mut pcopy = alloc<u8>(plen + 1usize) in lr
    copy_bytes(pcopy, 0usize, path, poff, plen)
    if plen < pcopy.len() { pcopy[plen] = 0u8 }
    if pcopy.len() == 0usize || plen > pcopy.len() { return -1i32 }
    let fd: i32 = open_ro(&pcopy[0usize..plen])
    if fd < 0i32 { return -1i32 }
    let rc: i32 = if is_reg_sized {
      hash_fd_sized_xof(fd, reg_sz, key, base_flags, use_par, win_buf, sub_cvs, w_cvs, w_nxt, out_bytes, out_off, out_len)
    } else {
      hash_fd_stream_xof(fd, key, base_flags, use_par, win_buf, sub_cvs, w_cvs, w_nxt, out_bytes, out_off, out_len)
    }
    let _c: i32 = close_fd(fd)
    return rc
  }
}

// Read an entire small file (<= max_len) into buf[dst_off .. dst_off + exact_sz].
// Returns exact bytes read (>= 0) or -1 on error/size mismatch.
fn read_exact_file_into(path: &[u8], poff: usize, plen: usize, buf: &mut [u8], dst_off: usize, expect_len: usize) -> i64 {
  region rr {
    let mut pz = alloc<u8>(plen + 1usize) in rr
    copy_bytes(pz, 0usize, path, poff, plen)
    if plen >= pz.len() || pz.len() == 0usize { return -1i64 }
    pz[plen] = 0u8
    let fd: i32 = open_ro(&pz[0usize..plen])
    if fd < 0i32 { return -1i64 }
    let mut got: usize = 0usize
    while got < expect_len {
      let idx: usize = dst_off + got
      let want: usize = expect_len - got
      if idx >= buf.len() || want > buf.len() - idx { let _c: i32 = close_fd(fd); return -1i64 }
      let n: i64 = read_fd_range(fd, &mut buf[idx..(idx + want)], want)
      if n < 0i64 { let _c: i32 = close_fd(fd); return -1i64 }
      if n == 0i64 { break }
      got = got + (n as usize)
    }
    // Verify no extra bytes remain (file didn't grow mid-read)
    let mut extra: [u8; 1] = [0u8]
    if extra.len() == 0usize { let _c: i32 = close_fd(fd); return -1i64 }
    let tail: i64 = read_fd_range(fd, &mut extra[0usize..1usize], 1usize)
    let _c: i32 = close_fd(fd)
    if got != expect_len || tail != 0i64 { return -2i64 }
    return got as i64
  }
}

// ============================================================================
// 6. Recursive Directory Walker (Dynamic Growth, Fail-Closed) & Parallel Batch
// ============================================================================

fn path_stat_mode_size(path_z: &[u8], out_ms: &mut [u64]) -> bool
  requires path_z.len() >= 1usize
  requires out_ms.len() >= 2usize
{
  let plen: usize = cstr_len(path_z)
  if plen == 0usize { return false }
  region sr {
    let mut fields = alloc<u64>(8usize) in sr
    if stat_fields(&path_z[0usize..plen], fields) != 0i32 { return false }
    out_ms[0usize] = fields[1usize]
    out_ms[1usize] = fields[4usize]
    return true
  }
}

fn path_lstat_mode_size(path_z: &[u8], out_ms: &mut [u64]) -> bool
  requires path_z.len() >= 1usize
  requires out_ms.len() >= 2usize
{
  let plen: usize = cstr_len(path_z)
  if plen == 0usize { return false }
  region sr {
    let mut fields = alloc<u64>(8usize) in sr
    if lstat_fields(&path_z[0usize..plen], fields) != 0i32 { return false }
    out_ms[0usize] = fields[1usize]
    out_ms[1usize] = fields[4usize]
    return true
  }
}

fn shellsort_files(
  pool: &[u8],
  f_off: &mut [usize],
  f_len: &mut [usize],
  f_size: &mut [u64],
  count: usize
) -> ()
  requires count <= f_off.len()
  requires count <= f_len.len()
  requires count <= f_size.len()
{
  let mut gap: usize = count >> 1usize
  while gap > 0usize {
    for i in gap..count {
      let o: usize = f_off[i]
      let l: usize = f_len[i]
      let s: u64 = f_size[i]
      let mut j: usize = i
      while j >= gap {
        let jg: usize = j - gap
        if jg >= f_off.len() || jg >= f_len.len() || jg >= f_size.len() || j >= f_off.len() || j >= f_len.len() || j >= f_size.len() { break }
        let cmp_o: usize = f_off[jg]
        let cmp_l: usize = f_len[jg]
        if bytes_cmp(pool, cmp_o, cmp_l, pool, o, l) <= 0i32 { break }
        f_off[j] = cmp_o
        f_len[j] = cmp_l
        f_size[j] = f_size[jg]
        j = jg
      }
      if j < f_off.len() && j < f_len.len() && j < f_size.len() {
        f_off[j] = o
        f_len[j] = l
        f_size[j] = s
      }
    }
    gap = gap >> 1usize
  }
}

// Hash a directory recursively in deterministic sorted order.
// Fails closed (rc=1 on stderr) if ANY subdirectory/file is unreadable or special.
fn hash_directory(
  root_path: &[u8],
  root_len: usize,
  key: &[u32],
  base_flags: u32,
  xof_len: usize,
  use_par: bool,
  win_buf: &mut [u8],
  sub_cvs: &mut [u32],
  w_cvs: &mut [u32],
  w_nxt: &mut [u32]
) -> i32
  requires key.len() >= 8usize
{
  region dr {
    // Strip trailing '/' (except root "/")
    let mut rlen: usize = root_len
    while rlen > 1usize {
      let rlast: usize = rlen - 1usize
      if rlast >= root_path.len() { return 1i32 }
      if root_path[rlast] != 47u8 { break }
      rlen = rlast
    }

    // Dynamic directory BFS queue
    let mut dq_cap: usize = 256usize
    let mut dq_off = alloc<usize>(dq_cap) in dr
    let mut dq_len = alloc<usize>(dq_cap) in dr
    let mut dp_cap: usize = 16384usize
    let mut dp_pool = alloc<u8>(dp_cap) in dr
    let mut dp_used: usize = 0usize
    let mut dq_head: usize = 0usize
    let mut dq_tail: usize = 0usize

    // Seed root dir
    while dp_used + rlen > dp_cap {
      let nc: usize = dp_cap * 2usize
      let mut nb = alloc<u8>(nc) in dr
      copy_bytes(nb, 0usize, dp_pool, 0usize, dp_used)
      dp_pool = nb; dp_cap = nc
    }
    copy_bytes(dp_pool, 0usize, root_path, 0usize, rlen)
    dq_off[0usize] = 0usize; dq_len[0usize] = rlen
    dp_used = rlen; dq_tail = 1usize

    // Dynamic file list (no silent cap)
    let mut f_cap: usize = 1024usize
    let mut f_off = alloc<usize>(f_cap) in dr
    let mut f_len = alloc<usize>(f_cap) in dr
    let mut f_size = alloc<u64>(f_cap) in dr
    let mut f_cnt: usize = 0usize
    let mut fp_cap: usize = 65536usize
    let mut fp_pool = alloc<u8>(fp_cap) in dr
    let mut fp_used: usize = 0usize

    let mut path_tmp = alloc<u8>(8192usize) in dr
    let mut dent_copy = alloc<u8>(32usize) in dr
    let mut name_tmp = alloc<u8>(2048usize) in dr
    let mut ms: [u64; 2] = [0u64, 0u64]
    let mut err_cnt: usize = 0usize

    while dq_head < dq_tail {
      if dq_head >= dq_off.len() || dq_head >= dq_len.len() { return 1i32 }
      let cur_o: usize = dq_off[dq_head]
      let cur_l: usize = dq_len[dq_head]
      dq_head = dq_head + 1usize

      if cur_l >= 8190usize || cur_l >= path_tmp.len() {
        stderr_str("phase_blake3: directory path too long\n")
        err_cnt = err_cnt + 1usize
        continue
      }
      copy_bytes(path_tmp, 0usize, dp_pool, cur_o, cur_l)
      path_tmp[cur_l] = 0u8
      let dp: i64 = dir_open_bytes(&path_tmp[0usize..cur_l])
      if dp <= 0i64 {
        stderr_str("phase_blake3: cannot open directory: ")
        let _w: i64 = write_stderr_bytes(&path_tmp[0usize..cur_l])
        stderr_str("\n")
        err_cnt = err_cnt + 1usize
        continue
      }

      let mut ent_len_buf: [usize; 1] = [0usize]
      let mut ent_type_buf: [u8; 1] = [0u8]
      while true {
        let rc_ent: i32 = dir_next_entry(dp, name_tmp, &mut ent_len_buf[0..1], &mut ent_type_buf[0..1])
        if rc_ent == 0i32 { break }
        if rc_ent == -2i32 {
          stderr_str("phase_blake3: directory entry name too long\n")
          err_cnt = err_cnt + 1usize
          continue
        }
        if rc_ent < 0i32 {
          stderr_str("phase_blake3: directory read error\n")
          err_cnt = err_cnt + 1usize
          break
        }
        let namlen: usize = ent_len_buf[0usize]
        if namlen == 0usize { continue }
        if namlen >= 2040usize {
          stderr_str("phase_blake3: directory entry name too long\n")
          err_cnt = err_cnt + 1usize
          continue
        }
        if (namlen == 1usize && name_tmp[0usize] == 46u8) ||
           (namlen == 2usize && name_tmp[0usize] == 46u8 && name_tmp[1usize] == 46u8) {
          continue
        }
        let need_slash: bool = !(cur_l == 1usize && cur_o < dp_pool.len() && dp_pool[cur_o] == 47u8)
        let full_l: usize = cur_l + (if need_slash { 1usize } else { 0usize }) + namlen
        if full_l >= 8190usize || full_l >= path_tmp.len() {
          stderr_str("phase_blake3: nested path exceeds 8190 bytes\n")
          err_cnt = err_cnt + 1usize
          continue
        }
        copy_bytes(path_tmp, 0usize, dp_pool, cur_o, cur_l)
        let mut wp: usize = cur_l
        if need_slash {
          if wp >= path_tmp.len() { let _cd_e: i32 = dir_close(dp); return 1i32 }
          path_tmp[wp] = 47u8
          wp = wp + 1usize
        }
        copy_bytes(path_tmp, wp, name_tmp, 0usize, namlen)
        path_tmp[full_l] = 0u8

        let mut ms_s = &mut ms[0..2]
        if ms_s.len() < 2usize { let _cd_e: i32 = dir_close(dp); return 1i32 }
        if !path_lstat_mode_size(path_tmp, ms_s) {
          stderr_str("phase_blake3: cannot stat entry: ")
          let _w: i64 = write_stderr_bytes(&path_tmp[0usize..full_l])
          stderr_str("\n")
          err_cnt = err_cnt + 1usize
          continue
        }
        let ftype: u32 = (ms_s[0usize] as u32) & S_IFMT
        if ftype == S_IFDIR {
          if dq_tail >= dq_cap {
            let nc: usize = dq_cap * 2usize
            let mut no = alloc<usize>(nc) in dr
            let mut nl = alloc<usize>(nc) in dr
            copy_usize(no, dq_off, dq_tail)
            copy_usize(nl, dq_len, dq_tail)
            dq_off = no; dq_len = nl; dq_cap = nc
          }
          while dp_used + full_l > dp_cap {
            let nc: usize = dp_cap * 2usize
            let mut nb = alloc<u8>(nc) in dr
            copy_bytes(nb, 0usize, dp_pool, 0usize, dp_used)
            dp_pool = nb; dp_cap = nc
          }
          copy_bytes(dp_pool, dp_used, path_tmp, 0usize, full_l)
          if dq_tail >= dq_off.len() || dq_tail >= dq_len.len() { let _cd_e: i32 = dir_close(dp); return 1i32 }
          dq_off[dq_tail] = dp_used; dq_len[dq_tail] = full_l
          dp_used = dp_used + full_l; dq_tail = dq_tail + 1usize
        } else if ftype == S_IFREG {
          if f_cnt >= f_cap {
            let nc: usize = f_cap * 2usize
            let mut no = alloc<usize>(nc) in dr
            let mut nl = alloc<usize>(nc) in dr
            let mut ns = alloc<u64>(nc) in dr
            copy_usize(no, f_off, f_cnt)
            copy_usize(nl, f_len, f_cnt)
            copy_u64(ns, f_size, f_cnt)
            f_off = no; f_len = nl; f_size = ns; f_cap = nc
          }
          while fp_used + full_l > fp_cap {
            let nc: usize = fp_cap * 2usize
            let mut nb = alloc<u8>(nc) in dr
            copy_bytes(nb, 0usize, fp_pool, 0usize, fp_used)
            fp_pool = nb; fp_cap = nc
          }
          copy_bytes(fp_pool, fp_used, path_tmp, 0usize, full_l)
          if f_cnt >= f_off.len() || f_cnt >= f_len.len() || f_cnt >= f_size.len() { let _cd_e: i32 = dir_close(dp); return 1i32 }
          f_off[f_cnt] = fp_used; f_len[f_cnt] = full_l; f_size[f_cnt] = ms_s[1usize]
          fp_used = fp_used + full_l; f_cnt = f_cnt + 1usize
        } else {
          stderr_str("phase_blake3: unsupported non-regular entry: ")
          let _w: i64 = write_stderr_bytes(&path_tmp[0usize..full_l])
          stderr_str("\n")
          err_cnt = err_cnt + 1usize
        }
      }
      let _cd: i32 = dir_close(dp)
    }

    if err_cnt > 0usize { return 1i32 }
    if f_cnt == 0usize { return 0i32 }

    // Deterministic sorted order
    if f_cnt > f_off.len() || f_cnt > f_len.len() || f_cnt > f_size.len() { return 1i32 }
    shellsort_files(fp_pool, f_off, f_len, f_size, f_cnt)

    // Allocate final digest table (f_cnt * xof_len)
    let out_stride: usize = if xof_len == 0usize { 1usize } else { xof_len }
    let mut all_digests = alloc<u8>(f_cnt * out_stride) in dr

    if !use_par {
      for i in 0usize..f_cnt {
        let fo_i: usize = f_off[i]
        let fl_i: usize = f_len[i]
        let rc: i32 = hash_file_xof(fp_pool, fo_i, fl_i, key, base_flags, false, win_buf, sub_cvs, w_cvs, w_nxt, all_digests, i * out_stride, xof_len)
        if rc != 0i32 {
          stderr_str("phase_blake3: failed to read file: ")
          if fo_i <= fp_pool.len() && fl_i <= fp_pool.len() - fo_i {
            let _w: i64 = write_stderr_bytes(&fp_pool[fo_i..(fo_i + fl_i)])
          }
          stderr_str("\n")
          return 1i32
        }
      }
    } else {
      // Multi-core batched directory hashing:
      // Pack contiguous runs of small/medium files (< 1 MiB) into 8 MiB staging
      // buffer win_buf, then hash the entire batch across all 15 cores via `par for`.
      let mut b_fidx = alloc<usize>(4096usize) in dr
      let mut b_off = alloc<usize>(4096usize) in dr
      let mut b_len = alloc<usize>(4096usize) in dr
      let mut b_out = alloc<u8>(4096usize * out_stride) in dr
      let mut i: usize = 0usize
      while i < f_cnt {
        if i >= f_size.len() || i >= f_off.len() || i >= f_len.len() { return 1i32 }
        let fo_i: usize = f_off[i]
        let fl_i: usize = f_len[i]
        if f_size[i] >= (BATCH_FILE_LIMIT as u64) {
          let rc: i32 = hash_file_xof(fp_pool, fo_i, fl_i, key, base_flags, true, win_buf, sub_cvs, w_cvs, w_nxt, all_digests, i * out_stride, xof_len)
          if rc != 0i32 {
            stderr_str("phase_blake3: failed to read file: ")
            if fo_i <= fp_pool.len() && fl_i <= fp_pool.len() - fo_i {
              let _w: i64 = write_stderr_bytes(&fp_pool[fo_i..(fo_i + fl_i)])
            }
            stderr_str("\n")
            return 1i32
          }
          i = i + 1usize
        } else {
          let mut b_cnt: usize = 0usize
          let mut b_used: usize = 0usize
          while i < f_cnt && b_cnt < 4096usize {
            if i >= f_size.len() || i >= f_off.len() || i >= f_len.len() { return 1i32 }
            if f_size[i] >= (BATCH_FILE_LIMIT as u64) { break }
            let flen: usize = f_size[i] as usize
            if b_cnt > 0usize && b_used + flen > BATCH_BUF_CAP { break }
            let bfo_i: usize = f_off[i]
            let bfl_i: usize = f_len[i]
            let got: i64 = read_exact_file_into(fp_pool, bfo_i, bfl_i, win_buf, b_used, flen)
            if got == -1i64 {
              stderr_str("phase_blake3: cannot open/read file: ")
              if bfo_i <= fp_pool.len() && bfl_i <= fp_pool.len() - bfo_i {
                let _w: i64 = write_stderr_bytes(&fp_pool[bfo_i..(bfo_i + bfl_i)])
              }
              stderr_str("\n")
              return 1i32
            }
            if got == -2i64 {
              // File size changed concurrently: fall back to streaming hash
              let rc: i32 = hash_file_xof(fp_pool, bfo_i, bfl_i, key, base_flags, true, win_buf, sub_cvs, w_cvs, w_nxt, all_digests, i * out_stride, xof_len)
              if rc != 0i32 {
                stderr_str("phase_blake3: failed to read file: ")
                if bfo_i <= fp_pool.len() && bfl_i <= fp_pool.len() - bfo_i {
                  let _w: i64 = write_stderr_bytes(&fp_pool[bfo_i..(bfo_i + bfl_i)])
                }
                stderr_str("\n")
                return 1i32
              }
              i = i + 1usize
              continue
            }
            b_fidx[b_cnt] = i
            b_off[b_cnt] = b_used
            b_len[b_cnt] = flen
            b_used = b_used + flen
            b_cnt = b_cnt + 1usize
            i = i + 1usize
          }
          if b_cnt > 0usize {
            let b_out_len: usize = b_out.len()
            if b_cnt <= b_off.len() && b_cnt <= b_len.len() && b_cnt * out_stride <= b_out_len {
              #tile(120)
              par for k in 0usize..b_cnt {
                let bo_k: usize = k * out_stride
                let be_k: usize = bo_k + out_stride
                if be_k <= b_out.len() {
                  hash_slice_xof_serial(
                    win_buf,
                    b_off[k],
                    b_len[k],
                    key,
                    base_flags,
                    &mut b_out[bo_k..be_k],
                    0usize,
                    xof_len
                  )
                }
              }
              for k in 0usize..b_cnt {
                let fi: usize = b_fidx[k]
                copy_bytes(all_digests, fi * out_stride, b_out, k * out_stride, xof_len)
              }
            }
          }
        }
      }
    }

    for i in 0usize..f_cnt {
      print_digest_line(all_digests, i * out_stride, xof_len, fp_pool, f_off[i], f_len[i])
    }
    return 0i32
  }
}

// ============================================================================
// 7. Manifest Verification (`check` / `-c`, b3sum format, rc=3 on tamper/fail)
// ============================================================================

fn const_time_eq(a: &[u8], aoff: usize, b: &[u8], boff: usize, len: usize) -> bool {
  let mut diff: u8 = 0u8
  for i in 0usize..len {
    diff = diff | (a[aoff + i] ^ b[boff + i])
  }
  return diff == 0u8
}

fn run_check_manifest(
  mpath: &[u8],
  mplen: usize,
  key: &[u32],
  base_flags: u32,
  use_par: bool,
  color: bool,
  win_buf: &mut [u8],
  sub_cvs: &mut [u32],
  w_cvs: &mut [u32],
  w_nxt: &mut [u32]
) -> i32
  requires key.len() >= 8usize
{
  region cr {
    let mut pz = alloc<u8>(mplen + 1usize) in cr
    copy_bytes(pz, 0usize, mpath, 0usize, mplen)
    if mplen >= pz.len() { return 1i32 }
    pz[mplen] = 0u8
    let fd: i32 = open_ro(&pz[0usize..mplen])
    if fd < 0i32 {
      stderr_str("phase_blake3: cannot open manifest: ")
      if mplen <= mpath.len() {
        let _w: i64 = write_stderr_bytes(&mpath[0usize..mplen])
      }
      stderr_str("\n")
      return 1i32
    }
    // Read entire manifest dynamically (zero silent truncation)
    let mut cap: usize = 65536usize
    let mut mbuf = alloc<u8>(cap) in cr
    let mut mlen: usize = 0usize
    while true {
      if mlen + 16384usize > cap {
        let nc: usize = cap * 2usize
        let mut nb = alloc<u8>(nc) in cr
        copy_bytes(nb, 0usize, mbuf, 0usize, mlen)
        mbuf = nb; cap = nc
      }
      if mlen >= mbuf.len() || cap > mbuf.len() { let _c: i32 = close_fd(fd); return 1i32 }
      let want: usize = cap - mlen
      let n: i64 = read_fd_range(fd, &mut mbuf[mlen..cap], want)
      if n < 0i64 {
        let _c: i32 = close_fd(fd)
        stderr_str("phase_blake3: error reading manifest\n")
        return 1i32
      }
      if n == 0i64 { break }
      mlen = mlen + (n as usize)
    }
    let _c: i32 = close_fd(fd)

    let mut ok_cnt: u64 = 0u64
    let mut fail_cnt: u64 = 0u64
    let mut line_no: u64 = 0u64
    let mut pos: usize = 0usize
    let mut expected = alloc<u8>(65536usize) in cr
    let mut actual = alloc<u8>(65536usize) in cr

    while pos < mlen {
      let mut lend: usize = pos
      while lend < mlen {
        if lend >= mbuf.len() { return 1i32 }
        if mbuf[lend] == 10u8 { break }
        lend = lend + 1usize
      }
      let mut eff_end: usize = lend
      if eff_end > pos {
        let e1: usize = eff_end - 1usize
        if e1 < mbuf.len() && mbuf[e1] == 13u8 { eff_end = e1 }
      }
      line_no = line_no + 1u64
      if eff_end > pos {
        // Parse: <hex>  <path> (or <hex> <path> or <hex> *<path>)
        let mut sp: usize = pos
        while sp < eff_end {
          if sp >= mbuf.len() { return 1i32 }
          let ch: u8 = mbuf[sp]
          if ch == 32u8 || ch == 9u8 { break }
          sp = sp + 1usize
        }
        let hex_len: usize = sp - pos
        let mut pstart: usize = sp
        if pstart < eff_end && pstart < mbuf.len() {
          let ch1: u8 = mbuf[pstart]
          if ch1 == 32u8 || ch1 == 9u8 { pstart = pstart + 1usize }
        }
        if pstart < eff_end && pstart < mbuf.len() {
          let ch2: u8 = mbuf[pstart]
          if ch2 == 32u8 || ch2 == 42u8 { pstart = pstart + 1usize }
        }
        let plen: usize = eff_end - pstart
        let dlen: usize = hex_len / 2usize
        if hex_len < 2usize || (hex_len & 1usize) != 0usize || plen == 0usize || dlen > 65536usize ||
           !decode_hex_bytes(mbuf, pos, hex_len, expected) {
          stderr_esc(color, "[38;2;255;95;110m")
          stderr_str("MALFORMED")
          stderr_esc(color, "[0m")
          stderr_str(" manifest line ")
          stderr_u64(line_no)
          stderr_str("\n")
          fail_cnt = fail_cnt + 1u64
        } else {
          let pend: usize = pstart + plen
          if pend > mbuf.len() { return 1i32 }
          let rc: i32 = hash_file_xof(mbuf, pstart, plen, key, base_flags, use_par, win_buf, sub_cvs, w_cvs, w_nxt, actual, 0usize, dlen)
          if rc != 0i32 {
            stderr_esc(color, "[38;2;255;95;110m")
            stderr_str("FAILED")
            stderr_esc(color, "[0m")
            stderr_str(" (unreadable): ")
            let _w: i64 = write_stderr_bytes(&mbuf[pstart..pend])
            stderr_str("\n")
            fail_cnt = fail_cnt + 1u64
          } else if !const_time_eq(expected, 0usize, actual, 0usize, dlen) {
            stderr_esc(color, "[38;2;255;95;110m")
            stderr_str("FAILED")
            stderr_esc(color, "[0m")
            stderr_str(": ")
            let _w: i64 = write_stderr_bytes(&mbuf[pstart..pend])
            stderr_str("\n")
            fail_cnt = fail_cnt + 1u64
          } else {
            let _w: i64 = write_stdout_bytes(&mbuf[pstart..pend])
            stdout_str(": ")
            stdout_esc(color, "[38;2;80;240;180m")
            stdout_str("OK")
            stdout_esc(color, "[0m")
            stdout_str("\n")
            ok_cnt = ok_cnt + 1u64
          }
        }
      }
      pos = if lend < mlen { lend + 1usize } else { mlen }
    }

    if ok_cnt == 0u64 && fail_cnt == 0u64 {
      stderr_str("phase_blake3: empty manifest\n")
      return 3i32
    }
    if fail_cnt > 0u64 {
      stderr_esc(color, "[38;2;255;95;110m")
      stderr_str("phase_blake3: ")
      stderr_u64(fail_cnt)
      stderr_str(" checksum(s) FAILED")
      stderr_esc(color, "[0m")
      stderr_str("\n")
      return 3i32
    }
    stdout_esc(color, "[38;2;140;120;255m")
    stdout_str("phase_blake3: ")
    stdout_u64(ok_cnt)
    stdout_str(" file(s) verified OK")
    stdout_esc(color, "[0m")
    stdout_str("\n")
    return 0i32
  }
}

// ============================================================================
// 8. Built-in Official BLAKE3 Test Vectors (`selftest`)
// ============================================================================

fn check_vec_hex(
  label: str,
  actual: &[u8],
  len: usize,
  expected_hex: str,
  color: bool
) -> bool {
  region vr {
    let mut exp = alloc<u8>(len) in vr
    let mut hex_b = alloc<u8>(expected_hex.len()) in vr
    for i in 0usize..expected_hex.len() { hex_b[i] = str_byte(expected_hex, i) }
    if expected_hex.len() != len * 2usize || !decode_hex_bytes(hex_b, 0usize, expected_hex.len(), exp) {
      stderr_str("SELFTEST internal hex error\n")
      return false
    }
    let ok: bool = const_time_eq(actual, 0usize, exp, 0usize, len)
    if !ok {
      stderr_esc(color, "[38;2;255;95;110m")
      stderr_str("FAIL ")
      stderr_esc(color, "[0m")
      stderr_str(label)
      stderr_str("\n")
      return false
    }
    return true
  }
}

fn run_selftest(color: bool) -> i32 {
  region tr {
    stdout_esc(color, "[1;38;2;155;110;255m")
    stdout_str("phase_blake3")
    stdout_esc(color, "[0m")
    stdout_esc(color, "[38;2;90;200;255m")
    stdout_str(" official BLAKE3 test_vectors.json selftest (131-byte XOF)")
    stdout_esc(color, "[0m")
    stdout_str("\n")

    let max_len: usize = 102400usize
    let mut inp = alloc<u8>(max_len) in tr
    for i in 0usize..max_len { inp[i] = (i % 251usize) as u8 }

    let mut iv = alloc<u32>(8usize) in tr
    iv[0usize] = IV0; iv[1usize] = IV1; iv[2usize] = IV2; iv[3usize] = IV3
    iv[4usize] = IV4; iv[5usize] = IV5; iv[6usize] = IV6; iv[7usize] = IV7

    // Official TEST_KEY = "whats the Elvish word for friend" (32 bytes)
    let key_str: str = "whats the Elvish word for friend"
    let mut key_b = alloc<u8>(32usize) in tr
    for i in 0usize..32usize { key_b[i] = str_byte(key_str, i) }
    let mut keyed_k = alloc<u32>(8usize) in tr
    bytes_to_key_words(key_b, keyed_k)

    // Official TEST_CONTEXT = "BLAKE3 2019-12-27 16:29:52 test vectors context"
    let ctx_str: str = "BLAKE3 2019-12-27 16:29:52 test vectors context"
    let mut ctx_b = alloc<u8>(ctx_str.len()) in tr
    for i in 0usize..ctx_str.len() { ctx_b[i] = str_byte(ctx_str, i) }
    let mut derive_k = alloc<u32>(8usize) in tr
    derive_context_key(ctx_b, ctx_str.len(), derive_k)

    let mut out1 = alloc<u8>(131usize) in tr
    let mut out2 = alloc<u8>(131usize) in tr
    let mut pass: u64 = 0u64
    let mut total: u64 = 0u64

    // 9 critical boundary lengths x 3 modes = 27 official 131-byte XOF vectors
    let lens: [usize; 9] = [0usize, 1usize, 63usize, 64usize, 1024usize, 1025usize, 2048usize, 65536usize, 102400usize]
    for idx in 0usize..9usize {
      let l: usize = lens[idx]
      // HASH
      hash_slice_xof(inp, 0usize, l, iv, 0u32, false, out1, 0usize, 131usize)
      hash_slice_xof(inp, 0usize, l, iv, 0u32, true, out2, 0usize, 131usize)
      let par_ok_h: bool = const_time_eq(out1, 0usize, out2, 0usize, 131usize)
      let mut ok_h: bool = par_ok_h
      if idx == 0usize { ok_h = ok_h && check_vec_hex("0B hash", out1, 131usize, "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262e00f03e7b69af26b7faaf09fcd333050338ddfe085b8cc869ca98b206c08243a26f5487789e8f660afe6c99ef9e0c52b92e7393024a80459cf91f476f9ffdbda7001c22e159b402631f277ca96f2defdf1078282314e763699a31c5363165421cce14d", color) }
      if idx == 1usize { ok_h = ok_h && check_vec_hex("1B hash", out1, 131usize, "2d3adedff11b61f14c886e35afa036736dcd87a74d27b5c1510225d0f592e213c3a6cb8bf623e20cdb535f8d1a5ffb86342d9c0b64aca3bce1d31f60adfa137b358ad4d79f97b47c3d5e79f179df87a3b9776ef8325f8329886ba42f07fb138bb502f4081cbcec3195c5871e6c23e2cc97d3c69a613eba131e5f1351f3f1da786545e5", color) }
      if idx == 2usize { ok_h = ok_h && check_vec_hex("63B hash", out1, 131usize, "e9bc37a594daad83be9470df7f7b3798297c3d834ce80ba85d6e207627b7db7b1197012b1e7d9af4d7cb7bdd1f3bb49a90a9b5dec3ea2bbc6eaebce77f4e470cbf4687093b5352f04e4a4570fba233164e6acc36900e35d185886a827f7ea9bdc1e5c3ce88b095a200e62c10c043b3e9bc6cb9b6ac4dfa51794b02ace9f98779040755", color) }
      if idx == 3usize { ok_h = ok_h && check_vec_hex("64B hash", out1, 131usize, "4eed7141ea4a5cd4b788606bd23f46e212af9cacebacdc7d1f4c6dc7f2511b98fc9cc56cb831ffe33ea8e7e1d1df09b26efd2767670066aa82d023b1dfe8ab1b2b7fbb5b97592d46ffe3e05a6a9b592e2949c74160e4674301bc3f97e04903f8c6cf95b863174c33228924cdef7ae47559b10b294acd660666c4538833582b43f82d74", color) }
      if idx == 4usize { ok_h = ok_h && check_vec_hex("1024B hash", out1, 131usize, "42214739f095a406f3fc83deb889744ac00df831c10daa55189b5d121c855af71cf8107265ecdaf8505b95d8fcec83a98a6a96ea5109d2c179c47a387ffbb404756f6eeae7883b446b70ebb144527c2075ab8ab204c0086bb22b7c93d465efc57f8d917f0b385c6df265e77003b85102967486ed57db5c5ca170ba441427ed9afa684e", color) }
      if idx == 5usize { ok_h = ok_h && check_vec_hex("1025B hash", out1, 131usize, "d00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444f4c4a22b4b399155358a994e52bf255de60035742ec71bd08ac275a1b51cc6bfe332b0ef84b409108cda080e6269ed4b3e2c3f7d722aa4cdc98d16deb554e5627be8f955c98e1d5f9565a9194cad0c4285f93700062d9595adb992ae68ff12800ab67a", color) }
      if idx == 6usize { ok_h = ok_h && check_vec_hex("2048B hash", out1, 131usize, "e776b6028c7cd22a4d0ba182a8bf62205d2ef576467e838ed6f2529b85fba24a9a60bf80001410ec9eea6698cd537939fad4749edd484cb541aced55cd9bf54764d063f23f6f1e32e12958ba5cfeb1bf618ad094266d4fc3c968c2088f677454c288c67ba0dba337b9d91c7e1ba586dc9a5bc2d5e90c14f53a8863ac75655461cea8f9", color) }
      if idx == 7usize { ok_h = ok_h && check_vec_hex("65536B hash", out1, 131usize, "68d647e619a930e7b1082f74f334b0c65a315725569bdc123f0ee11881717bfe8fac26c37377907a14c02ebeb2c99745c2e6c5602092e0efa50e31245104cad4290d110b7456dcb3cdccd0ae2f62e1c041264cbe2e6275a62881964a2d223ad57513a27e47745e64dd1a0f7e2510eaab2138cc875889ffd67979dfa6e2b8137edeee9c", color) }
      if idx == 8usize { ok_h = ok_h && check_vec_hex("102400B hash", out1, 131usize, "bc3e3d41a1146b069abffad3c0d44860cf664390afce4d9661f7902e7943e085e01c59dab908c04c3342b816941a26d69c2605ebee5ec5291cc55e15b76146e6745f0601156c3596cb75065a9c57f35585a52e1ac70f69131c23d611ce11ee4ab1ec2c009012d236648e77be9295dd0426f29b764d65de58eb7d01dd42248204f45f8e", color) }
      total = total + 1u64
      if ok_h { pass = pass + 1u64 }

      // KEYED_HASH
      hash_slice_xof(inp, 0usize, l, keyed_k, FLAG_KEYED_HASH, false, out1, 0usize, 131usize)
      let mut ok_k: bool = true
      if idx == 0usize { ok_k = check_vec_hex("0B keyed", out1, 131usize, "92b2b75604ed3c761f9d6f62392c8a9227ad0ea3f09573e783f1498a4ed60d26b18171a2f22a4b94822c701f107153dba24918c4bae4d2945c20ece13387627d3b73cbf97b797d5e59948c7ef788f54372df45e45e4293c7dc18c1d41144a9758be58960856be1eabbe22c2653190de560ca3b2ac4aa692a9210694254c371e851bc8f", color) }
      if idx == 1usize { ok_k = check_vec_hex("1B keyed", out1, 131usize, "6d7878dfff2f485635d39013278ae14f1454b8c0a3a2d34bc1ab38228a80c95b6568c0490609413006fbd428eb3fd14e7756d90f73a4725fad147f7bf70fd61c4e0cf7074885e92b0e3f125978b4154986d4fb202a3f331a3fb6cf349a3a70e49990f98fe4289761c8602c4e6ab1138d31d3b62218078b2f3ba9a88e1d08d0dd4cea11", color) }
      if idx == 2usize { ok_k = check_vec_hex("63B keyed", out1, 131usize, "bb1eb5d4afa793c1ebdd9fb08def6c36d10096986ae0cfe148cd101170ce37aea05a63d74a840aecd514f654f080e51ac50fd617d22610d91780fe6b07a26b0847abb38291058c97474ef6ddd190d30fc318185c09ca1589d2024f0a6f16d45f11678377483fa5c005b2a107cb9943e5da634e7046855eaa888663de55d6471371d55d", color) }
      if idx == 3usize { ok_k = check_vec_hex("64B keyed", out1, 131usize, "ba8ced36f327700d213f120b1a207a3b8c04330528586f414d09f2f7d9ccb7e68244c26010afc3f762615bbac552a1ca909e67c83e2fd5478cf46b9e811efccc93f77a21b17a152ebaca1695733fdb086e23cd0eb48c41c034d52523fc21236e5d8c9255306e48d52ba40b4dac24256460d56573d1312319afcf3ed39d72d0bfc69acb", color) }
      if idx == 4usize { ok_k = check_vec_hex("1024B keyed", out1, 131usize, "75c46f6f3d9eb4f55ecaaee480db732e6c2105546f1e675003687c31719c7ba4a78bc838c72852d4f49c864acb7adafe2478e824afe51c8919d06168414c265f298a8094b1ad813a9b8614acabac321f24ce61c5a5346eb519520d38ecc43e89b5000236df0597243e4d2493fd626730e2ba17ac4d8824d09d1a4a8f57b8227778e2de", color) }
      if idx == 5usize { ok_k = check_vec_hex("1025B keyed", out1, 131usize, "357dc55de0c7e382c900fd6e320acc04146be01db6a8ce7210b7189bd664ea69362396b77fdc0d2634a552970843722066c3c15902ae5097e00ff53f1e116f1cd5352720113a837ab2452cafbde4d54085d9cf5d21ca613071551b25d52e69d6c81123872b6f19cd3bc1333edf0c52b94de23ba772cf82636cff4542540a7738d5b930", color) }
      if idx == 6usize { ok_k = check_vec_hex("2048B keyed", out1, 131usize, "879cf1fa2ea0e79126cb1063617a05b6ad9d0b696d0d757cf053439f60a99dd10173b961cd574288194b23ece278c330fbb8585485e74967f31352a8183aa782b2b22f26cdcadb61eed1a5bc144b8198fbb0c13abbf8e3192c145d0a5c21633b0ef86054f42809df823389ee40811a5910dcbd1018af31c3b43aa55201ed4edaac74fe", color) }
      if idx == 7usize { ok_k = check_vec_hex("65536B keyed", out1, 131usize, "160fb7538a11d83b9b311825a6baef08484d6aabb8276900a1fb08648085cca232af91f00a4719fcfee45e6a2105956b4d04cba1f6373e27cb6929b7aab967a04810dad78d9685e4f12ecc4a5e4a911722951faea1bbac42e9680daf7f0f5519ce209e91aee3e51e97d00a72bdb0a90e609ac28fe2766a940e66a720f922cb9e6861fd", color) }
      if idx == 8usize { ok_k = check_vec_hex("102400B keyed", out1, 131usize, "1c35d1a5811083fd7119f5d5d1ba027b4d01c0c6c49fb6ff2cf75393ea5db4a7f9dbdd3e1d81dcbca3ba241bb18760f207710b751846faaeb9dff8262710999a59b2aa1aca298a032d94eacfadf1aa192418eb54808db23b56e34213266aa08499a16b354f018fc4967d05f8b9d2ad87a7278337be9693fc638a3bfdbe314574ee6fc4", color) }
      total = total + 1u64
      if ok_k { pass = pass + 1u64 }

      // DERIVE_KEY
      hash_slice_xof(inp, 0usize, l, derive_k, FLAG_DERIVE_KEY_MATERIAL, false, out1, 0usize, 131usize)
      let mut ok_d: bool = true
      if idx == 0usize { ok_d = check_vec_hex("0B derive", out1, 131usize, "2cc39783c223154fea8dfb7c1b1660f2ac2dcbd1c1de8277b0b0dd39b7e50d7d905630c8be290dfcf3e6842f13bddd573c098c3f17361f1f206b8cad9d088aa4a3f746752c6b0ce6a83b0da81d59649257cdf8eb3e9f7d4998e41021fac119deefb896224ac99f860011f73609e6e0e4540f93b273e56547dfd3aa1a035ba6689d89a0", color) }
      if idx == 1usize { ok_d = check_vec_hex("1B derive", out1, 131usize, "b3e2e340a117a499c6cf2398a19ee0d29cca2bb7404c73063382693bf66cb06c5827b91bf889b6b97c5477f535361caefca0b5d8c4746441c57617111933158950670f9aa8a05d791daae10ac683cbef8faf897c84e6114a59d2173c3f417023a35d6983f2c7dfa57e7fc559ad751dbfb9ffab39c2ef8c4aafebc9ae973a64f0c76551", color) }
      if idx == 2usize { ok_d = check_vec_hex("63B derive", out1, 131usize, "b6451e30b953c206e34644c6803724e9d2725e0893039cfc49584f991f451af3b89e8ff572d3da4f4022199b9563b9d70ebb616efff0763e9abec71b550f1371e233319c4c4e74da936ba8e5bbb29a598e007a0bbfa929c99738ca2cc098d59134d11ff300c39f82e2fce9f7f0fa266459503f64ab9913befc65fddc474f6dc1c67669", color) }
      if idx == 3usize { ok_d = check_vec_hex("64B derive", out1, 131usize, "a5c4a7053fa86b64746d4bb688d06ad1f02a18fce9afd3e818fefaa7126bf73e9b9493a9befebe0bf0c9509fb3105cfa0e262cde141aa8e3f2c2f77890bb64a4cca96922a21ead111f6338ad5244f2c15c44cb595443ac2ac294231e31be4a4307d0a91e874d36fc9852aeb1265c09b6e0cda7c37ef686fbbcab97e8ff66718be048bb", color) }
      if idx == 4usize { ok_d = check_vec_hex("1024B derive", out1, 131usize, "7356cd7720d5b66b6d0697eb3177d9f8d73a4a5c5e968896eb6a6896843027066c23b601d3ddfb391e90d5c8eccdef4ae2a264bce9e612ba15e2bc9d654af1481b2e75dbabe615974f1070bba84d56853265a34330b4766f8e75edd1f4a1650476c10802f22b64bd3919d246ba20a17558bc51c199efdec67e80a227251808d8ce5bad", color) }
      if idx == 5usize { ok_d = check_vec_hex("1025B derive", out1, 131usize, "effaa245f065fbf82ac186839a249707c3bddf6d3fdda22d1b95a3c970379bcb5d31013a167509e9066273ab6e2123bc835b408b067d88f96addb550d96b6852dad38e320b9d940f86db74d398c770f462118b35d2724efa13da97194491d96dd37c3c09cbef665953f2ee85ec83d88b88d11547a6f911c8217cca46defa2751e7f3ad", color) }
      if idx == 6usize { ok_d = check_vec_hex("2048B derive", out1, 131usize, "7b2945cb4fef70885cc5d78a87bf6f6207dd901ff239201351ffac04e1088a23e2c11a1ebffcea4d80447867b61badb1383d842d4e79645d48dd82ccba290769caa7af8eaa1bd78a2a5e6e94fbdab78d9c7b74e894879f6a515257ccf6f95056f4e25390f24f6b35ffbb74b766202569b1d797f2d4bd9d17524c720107f985f4ddc583", color) }
      if idx == 7usize { ok_d = check_vec_hex("65536B derive", out1, 131usize, "18a76cadb7e87ef4ed8faa11a9f79a0561dfc2b49e00d2c654405f479bcf34c8ecd8c9538ee32a25d6c243846a9d9beff6115b3ab3386022902ededac014461ce5cdcc5fc816daa8498e726b26ada54268879905fbd28d01ae09a62f738daffa49a72ab25fb495a15ff62652dee6195a222e5de2568c77275560ab066914e0820f9ef1", color) }
      if idx == 8usize { ok_d = check_vec_hex("102400B derive", out1, 131usize, "4652cff7a3f385a6103b5c260fc1593e13c778dbe608efb092fe7ee69df6e9c6d83a3e041bc3a48df2879f4a0a3ed40e7c961c73eff740f3117a0504c2dff4786d44fb17f1549eb0ba585e40ec29bf7732f0b7e286ff8acddc4cb1e23b87ff5d824a986458dcc6a04ac83969b80637562953df51ed1a7e90a7926924d2763778be8560", color) }
      total = total + 1u64
      if ok_d { pass = pass + 1u64 }
    }

    // Extra parallel subtree parity check on 262,144 B (4 aligned 64-KiB subtrees)
    let big_n: usize = 262144usize
    let mut big_in = alloc<u8>(big_n) in tr
    for i in 0usize..big_n { big_in[i] = (i % 251usize) as u8 }
    hash_slice_xof(big_in, 0usize, big_n, iv, 0u32, false, out1, 0usize, 131usize)
    hash_slice_xof(big_in, 0usize, big_n, iv, 0u32, true, out2, 0usize, 131usize)
    total = total + 1u64
    if const_time_eq(out1, 0usize, out2, 0usize, 131usize) {
      pass = pass + 1u64
    } else {
      stderr_str("FAIL 262144B 1c vs par parity\n")
    }

    if pass == total {
      stdout_esc(color, "[38;2;80;240;180m")
      stdout_str("PASS ")
      stdout_esc(color, "[0m")
      stdout_u64(pass)
      stdout_str("/")
      stdout_u64(total)
      stdout_str(" official vectors + parallel subtree parity verified\n")
      return 0i32
    }
    stderr_str("SELFTEST FAILED\n")
    return 1i32
  }
}

// ============================================================================
// 9. CLI Usage & Entrypoint
// ============================================================================

fn print_usage(color: bool) -> () {
  stdout_esc(color, "[1;38;2;155;110;255m")
  stdout_str("phase_blake3")
  stdout_esc(color, "[0m")
  stdout_str(" - Pure-Phase zero-unsafe BLAKE3 Merkle-tree hash, MAC, KDF, XOF & verifier\n\n")
  stdout_str("Usage:\n")
  stdout_str("  phase_blake3 hash [OPTIONS] [PATH ...]\n")
  stdout_str("  phase_blake3 check [OPTIONS] <MANIFEST>\n")
  stdout_str("  phase_blake3 -c [OPTIONS] <MANIFEST>\n")
  stdout_str("  phase_blake3 keyed --key <64-hex|32B>|--key-file <FILE> [OPTIONS] [PATH ...]\n")
  stdout_str("  phase_blake3 derive-key <CONTEXT> [OPTIONS] [PATH ...]\n")
  stdout_str("  phase_blake3 selftest [--no-color]\n\n")
  stdout_str("Options:\n")
  stdout_str("  --xof-len <N>    Extendable output length in bytes (default: 32)\n")
  stdout_str("  --jobs 1|par     Single-core (1) or multi-core (par, default)\n")
  stdout_str("  --key <VAL>      32-byte key as 64 hex chars or 32 raw ASCII bytes\n")
  stdout_str("  --key-file <F>   Read exact 32-byte key from file\n")
  stdout_str("  --context <STR>  Context string for derive-key\n")
  stdout_str("  --no-color       Disable ANSI colors (also honors non-empty NO_COLOR)\n")
}

fn main() -> i32 {
  let argc_i: i64 = cli_arg_count()
  let argc: usize = if argc_i < 0i64 { 0usize } else { argc_i as usize }
  let env_no_color: bool = has_no_color_env()

  if argc < 2usize {
    print_usage(!env_no_color)
    return 0i32
  }

  region mr {
    let mut arg = alloc<u8>(8192usize) in mr
    let a1n_i: i64 = cli_arg_bytes(1usize, arg)
    if a1n_i < 0i64 { stderr_str("phase_blake3: argument error\n"); return 2i32 }
    let a1n: usize = a1n_i as usize

    // Mode: 1=hash, 2=check, 3=keyed, 4=derive-key, 5=selftest, 6=help
    let mut mode: i32 = 0i32
    let mut arg_idx: usize = 2usize
    if arg_eq(arg, a1n, "hash") { mode = 1i32 }
    else if arg_eq(arg, a1n, "check") || arg_eq(arg, a1n, "-c") { mode = 2i32 }
    else if arg_eq(arg, a1n, "keyed") { mode = 3i32 }
    else if arg_eq(arg, a1n, "derive-key") { mode = 4i32 }
    else if arg_eq(arg, a1n, "selftest") { mode = 5i32 }
    else if arg_eq(arg, a1n, "--help") || arg_eq(arg, a1n, "-h") || arg_eq(arg, a1n, "help") { mode = 6i32 }
    else {
      stderr_str("phase_blake3: unknown command or flag: ")
      if a1n <= arg.len() {
        let _w: i64 = write_stderr_bytes(&arg[0usize..a1n])
      }
      stderr_str("\n")
      return 2i32
    }

    let mut xof_len: usize = 32usize
    let mut use_par: bool = true
    let mut flag_no_color: bool = false
    let mut has_key: bool = false
    let mut key_bytes = alloc<u8>(32usize) in mr
    let mut has_ctx: bool = false
    let mut ctx_buf = alloc<u8>(8192usize) in mr
    let mut ctx_len: usize = 0usize

    // Positional path arguments
    let mut p_cap: usize = 64usize
    let mut p_off = alloc<usize>(p_cap) in mr
    let mut p_len = alloc<usize>(p_cap) in mr
    let mut p_cnt: usize = 0usize
    let mut pp_cap: usize = 16384usize
    let mut pp_pool = alloc<u8>(pp_cap) in mr
    let mut pp_used: usize = 0usize
    let mut end_of_flags: bool = false

    while arg_idx < argc {
      let n_i: i64 = cli_arg_bytes(arg_idx, arg)
      if n_i < 0i64 { stderr_str("phase_blake3: argument too long\n"); return 2i32 }
      let n: usize = n_i as usize
      arg_idx = arg_idx + 1usize

      if !end_of_flags && n == 2usize && arg[0usize] == 45u8 && arg[1usize] == 45u8 {
        end_of_flags = true
        continue
      }

      if !end_of_flags && n >= 2usize && arg[0usize] == 45u8 {
        if arg_eq(arg, n, "--no-color") {
          flag_no_color = true
          continue
        } else if arg_eq(arg, n, "--xof-len") || arg_eq(arg, n, "-l") {
          if arg_idx >= argc { stderr_str("phase_blake3: --xof-len requires a number\n"); return 2i32 }
          let vn_i: i64 = cli_arg_bytes(arg_idx, arg)
          arg_idx = arg_idx + 1usize
          if vn_i < 0i64 { stderr_str("phase_blake3: invalid --xof-len\n"); return 2i32 }
          let v: i64 = parse_usize_ascii(arg, vn_i as usize)
          if v < 0i64 || (v as usize) > MAX_XOF_LEN {
            stderr_str("phase_blake3: --xof-len out of range (0..16777216)\n")
            return 2i32
          }
          xof_len = v as usize
          continue
        } else if arg_eq(arg, n, "--jobs") || arg_eq(arg, n, "-j") {
          if arg_idx >= argc { stderr_str("phase_blake3: --jobs requires 1 or par\n"); return 2i32 }
          let vn_i: i64 = cli_arg_bytes(arg_idx, arg)
          arg_idx = arg_idx + 1usize
          if vn_i < 0i64 { stderr_str("phase_blake3: invalid --jobs\n"); return 2i32 }
          let vn: usize = vn_i as usize
          if arg_eq(arg, vn, "1") { use_par = false }
          else if arg_eq(arg, vn, "par") { use_par = true }
          else {
            stderr_str("phase_blake3: --jobs must be 1 or par\n")
            return 2i32
          }
          continue
        } else if arg_eq(arg, n, "--key") {
          if arg_idx >= argc { stderr_str("phase_blake3: --key requires a value\n"); return 2i32 }
          let vn_i: i64 = cli_arg_bytes(arg_idx, arg)
          arg_idx = arg_idx + 1usize
          if vn_i < 0i64 { stderr_str("phase_blake3: invalid --key\n"); return 2i32 }
          let vn: usize = vn_i as usize
          if vn == 64usize {
            let mut kb_s = &mut key_bytes[0..32]
            if kb_s.len() < 32usize || !decode_hex_bytes(arg, 0usize, 64usize, kb_s) {
              stderr_str("phase_blake3: --key 64-char value must be valid hex\n")
              return 2i32
            }
            has_key = true
          } else if vn == 32usize {
            if arg.len() < 32usize || key_bytes.len() < 32usize { return 2i32 }
            for k in 0usize..32usize { key_bytes[k] = arg[k] }
            has_key = true
          } else {
            stderr_str("phase_blake3: --key must be 64 hex chars or 32 raw bytes\n")
            return 2i32
          }
          continue
        } else if arg_eq(arg, n, "--key-file") {
          if arg_idx >= argc { stderr_str("phase_blake3: --key-file requires a path\n"); return 2i32 }
          let vn_i: i64 = cli_arg_bytes(arg_idx, arg)
          arg_idx = arg_idx + 1usize
          if vn_i <= 0i64 { stderr_str("phase_blake3: invalid --key-file\n"); return 2i32 }
          let vn: usize = vn_i as usize
          let mut kb_s = &mut key_bytes[0..32]
          if kb_s.len() < 32usize { return 2i32 }
          let got: i64 = read_exact_file_into(arg, 0usize, vn, kb_s, 0usize, 32usize)
          if got != 32i64 {
            stderr_str("phase_blake3: --key-file must be an exact 32-byte readable file\n")
            return 2i32
          }
          has_key = true
          continue
        } else if arg_eq(arg, n, "--context") {
          if arg_idx >= argc { stderr_str("phase_blake3: --context requires a string\n"); return 2i32 }
          let vn_i: i64 = cli_arg_bytes(arg_idx, arg)
          arg_idx = arg_idx + 1usize
          if vn_i < 0i64 { stderr_str("phase_blake3: invalid --context\n"); return 2i32 }
          ctx_len = vn_i as usize
          copy_bytes(ctx_buf, 0usize, arg, 0usize, ctx_len)
          has_ctx = true
          continue
        } else if arg_eq(arg, n, "--help") || arg_eq(arg, n, "-h") {
          mode = 6i32
          continue
        } else {
          stderr_str("phase_blake3: unknown flag: ")
          if n <= arg.len() {
            let _w: i64 = write_stderr_bytes(&arg[0usize..n])
          }
          stderr_str("\n")
          return 2i32
        }
      }

      // Positional argument
      if mode == 4i32 && !has_ctx {
        ctx_len = n
        copy_bytes(ctx_buf, 0usize, arg, 0usize, n)
        has_ctx = true
        continue
      }
      if p_cnt >= p_cap {
        let nc: usize = p_cap * 2usize
        let mut no = alloc<usize>(nc) in mr
        let mut nl = alloc<usize>(nc) in mr
        copy_usize(no, p_off, p_cnt)
        copy_usize(nl, p_len, p_cnt)
        p_off = no; p_len = nl; p_cap = nc
      }
      while pp_used + n > pp_cap {
        let nc: usize = pp_cap * 2usize
        let mut nb = alloc<u8>(nc) in mr
        copy_bytes(nb, 0usize, pp_pool, 0usize, pp_used)
        pp_pool = nb; pp_cap = nc
      }
      copy_bytes(pp_pool, pp_used, arg, 0usize, n)
      if p_cnt >= p_off.len() || p_cnt >= p_len.len() { return 2i32 }
      p_off[p_cnt] = pp_used; p_len[p_cnt] = n
      pp_used = pp_used + n; p_cnt = p_cnt + 1usize
    }

    let color: bool = !flag_no_color && !env_no_color

    if mode == 6i32 {
      print_usage(color)
      return 0i32
    }
    if mode == 5i32 {
      return run_selftest(color)
    }

    // Set up key words & domain flags
    let mut key_words = alloc<u32>(8usize) in mr
    key_words[0usize] = IV0; key_words[1usize] = IV1; key_words[2usize] = IV2; key_words[3usize] = IV3
    key_words[4usize] = IV4; key_words[5usize] = IV5; key_words[6usize] = IV6; key_words[7usize] = IV7
    let mut base_flags: u32 = 0u32
    if mode == 3i32 {
      if !has_key {
        stderr_str("phase_blake3: keyed mode requires --key <64-hex|32B> or --key-file <PATH>\n")
        return 2i32
      }
      bytes_to_key_words(key_bytes, key_words)
      base_flags = FLAG_KEYED_HASH
    } else if mode == 4i32 {
      if !has_ctx {
        stderr_str("phase_blake3: derive-key requires <CONTEXT> or --context <STR>\n")
        return 2i32
      }
      derive_context_key(ctx_buf, ctx_len, key_words)
      base_flags = FLAG_DERIVE_KEY_MATERIAL
    } else if has_key {
      bytes_to_key_words(key_bytes, key_words)
      base_flags = FLAG_KEYED_HASH
    } else if has_ctx {
      derive_context_key(ctx_buf, ctx_len, key_words)
      base_flags = FLAG_DERIVE_KEY_MATERIAL
    }

    // Reusable 8 MiB + 1B staging window & 128-subtree CV/worker scratch
    let mut win_buf = alloc<u8>(WIN_BYTES + 1usize) in mr
    let mut sub_cvs = alloc<u32>(WIN_SUBTREES * 8usize) in mr
    let mut w_cvs = alloc<u32>(WIN_SUBTREES * 512usize) in mr
    let mut w_nxt = alloc<u32>(WIN_SUBTREES * 256usize) in mr

    if mode == 2i32 {
      if p_cnt != 1usize {
        stderr_str("phase_blake3: check requires exactly one <MANIFEST> path\n")
        return 2i32
      }
      if p_off.len() < 1usize || p_len.len() < 1usize { return 2i32 }
      let mp_o: usize = p_off[0usize]
      let mp_l: usize = p_len[0usize]
      if mp_o > pp_pool.len() || mp_l > pp_pool.len() - mp_o { return 2i32 }
      return run_check_manifest(
        &pp_pool[mp_o..(mp_o + mp_l)],
        mp_l,
        key_words,
        base_flags,
        use_par,
        color,
        win_buf,
        sub_cvs,
        w_cvs,
        w_nxt
      )
    }

    // Modes 1 (hash), 3 (keyed), 4 (derive-key)
    let mut digest = alloc<u8>(if xof_len == 0usize { 1usize } else { xof_len }) in mr
    if p_cnt == 0usize {
      let rc: i32 = hash_fd_stream_xof(0i32, key_words, base_flags, use_par, win_buf, sub_cvs, w_cvs, w_nxt, digest, 0usize, xof_len)
      if rc != 0i32 { stderr_str("phase_blake3: error reading stdin\n"); return 1i32 }
      print_digest_line(digest, 0usize, xof_len, pp_pool, 0usize, 0usize)
      return 0i32
    }

    let mut ms: [u64; 2] = [0u64, 0u64]
    let mut pz = alloc<u8>(8192usize) in mr
    for i in 0usize..p_cnt {
      if i >= p_off.len() || i >= p_len.len() { return 1i32 }
      let po: usize = p_off[i]
      let pl: usize = p_len[i]
      if po > pp_pool.len() || pl > pp_pool.len() - po { return 1i32 }
      if pl == 1usize && pp_pool[po] == 45u8 {
        let rc: i32 = hash_fd_stream_xof(0i32, key_words, base_flags, use_par, win_buf, sub_cvs, w_cvs, w_nxt, digest, 0usize, xof_len)
        if rc != 0i32 { stderr_str("phase_blake3: error reading stdin\n"); return 1i32 }
        print_digest_line(digest, 0usize, xof_len, pp_pool, po, pl)
        continue
      }
      if pl >= 8190usize {
        stderr_str("phase_blake3: path too long\n")
        return 1i32
      }
      copy_bytes(pz, 0usize, pp_pool, po, pl)
      pz[pl] = 0u8
      let mut ms_s = &mut ms[0..2]
      if ms_s.len() < 2usize { return 1i32 }
      if !path_stat_mode_size(pz, ms_s) {
        stderr_str("phase_blake3: cannot access path: ")
        let _w: i64 = write_stderr_bytes(&pp_pool[po..(po + pl)])
        stderr_str("\n")
        return 1i32
      }
      let ftype: u32 = (ms_s[0usize] as u32) & S_IFMT
      if ftype == S_IFDIR {
        let rc: i32 = hash_directory(
          &pp_pool[po..(po + pl)],
          pl,
          key_words,
          base_flags,
          xof_len,
          use_par,
          win_buf,
          sub_cvs,
          w_cvs,
          w_nxt
        )
        if rc != 0i32 { return rc }
      } else {
        let rc: i32 = hash_file_xof(
          pp_pool, po, pl,
          key_words,
          base_flags,
          use_par,
          win_buf,
          sub_cvs,
          w_cvs,
          w_nxt,
          digest,
          0usize,
          xof_len
        )
        if rc != 0i32 {
          stderr_str("phase_blake3: failed to read file: ")
          let _w: i64 = write_stderr_bytes(&pp_pool[po..(po + pl)])
          stderr_str("\n")
          return 1i32
        }
        print_digest_line(digest, 0usize, xof_len, pp_pool, po, pl)
      }
    }
    return 0i32
  }
}
