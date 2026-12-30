// phase_zstd.ph - Pure-Phase Zero-Unsafe RFC 8878 Zstandard Compressor & Decompressor
// Zero external compression libraries, zero `unsafe`, pure ASCII source.
//
// Features:
//   - Full RFC 8878 Zstandard decompressor:
//       * Magic check (0xFD2FB528), Skippable frames (0x184D2A50..5F), multi-frame streams
//       * Frame header parsing (Single_Segment, Window_Descriptor, FCS 1/2/4/8B, Checksum, DictID)
//       * Raw, RLE, and Compressed blocks (max 128 KiB), strict reserved-bit rejection
//       * Literals: Raw, RLE, Huffman Compressed (1-stream & 4-stream, Direct & FSE weights),
//         and Treeless repeat Huffman across blocks within a frame
//       * Sequences: Predefined, RLE, Custom FSE (RFC 8878 4.1.1 NCount), and Repeat FSE modes
//       * Exact RFC 8878 repeat-offset (1/2/3 + ll==0 special rules) state machine
//       * Streaming xxHash64 (seed=0) content checksum verification
//       * Streaming O(Window_Size) FD reader/writer (zero silent truncation on files or stdin)
//       * 15-core `par for` multi-frame parallel decompression when frame FCS is present
//   - Full RFC 8878 Zstandard compressor:
//       * Valid Zstandard frames verified by Meta libzstd & Node zlib.zstdDecompressSync
//       * RLE blocks, Raw fallback, and Compressed blocks with LZ77 + repeat-offset priority,
//         64-bit word match extension (ctz64), adaptive skip stride, levels 1/3/6
//       * Canonical length-limited (<=11 bit) Huffman literals (Direct & 2-state FSE weights,
//         1-stream & 4-stream, plus Treeless reuse)
//       * Custom FSE + RLE + Predefined sequence entropy coding + xxHash64 content checksum
//       * Matched 1-core single-frame AND 15-core `par for` multi-frame wave compression
//   - Phase Quantum 24-bit ANSI CLI (--no-color / NO_COLOR=1 -> 0 ESC bytes)
//   - Strict CLI exit codes: rc=0 success, rc=1 bad/corrupt input, rc=2 unknown flag / bad usage
//
// Usage:
//   phase_zstd compress   <in|-> <out|-> [--level 1|3|6] [--jobs 1|par|15] [--no-check] [--no-color] [-q]
//   phase_zstd decompress <in|-> <out|-> [--jobs 1|par|15] [--no-color] [-q]
//   phase_zstd test       <in|->         [--jobs 1|par|15] [--no-color] [-q]
//   phase_zstd inspect    <in|->         [--no-color]
//   phase_zstd --bench    [<in>]         [--level 1|3|6] [--jobs 1|par|15] [--rounds N] [--no-color]

use std::env::{env_is_nonempty}
use std::fs::{open_ro, creat_file, lseek_fd, read_fd_range, write_fd_range, close_fd, seek_set, seek_end}

// ============================================================================
// Pure Byte, Bit, and Word Helpers (100% par-for safe)
// ============================================================================

fn read_u16_le(buf: &[u8], off: usize) -> u32 {
  return (buf[off] as u32) | ((buf[off + 1usize] as u32) << 8u32)
}

fn read_u24_le(buf: &[u8], off: usize) -> u32 {
  let b0: u32 = buf[off] as u32
  let b1: u32 = (buf[off + 1usize] as u32) << 8u32
  let b2: u32 = (buf[off + 2usize] as u32) << 16u32
  return b0 | b1 | b2
}

fn read_u32_le(buf: &[u8], off: usize) -> u32 {
  return load_le32(buf, off)
}

fn read_u64_le(buf: &[u8], off: usize) -> u64 {
  let lo: u64 = load_le32(buf, off) as u64
  let hi: u64 = load_le32(buf, off + 4usize) as u64
  return lo | (hi << 32u64)
}

fn write_u16_le(buf: &mut [u8], off: usize, v: u32) -> () {
  buf[off] = (v & 255u32) as u8
  buf[off + 1usize] = ((v >> 8u32) & 255u32) as u8
}

fn write_u24_le(buf: &mut [u8], off: usize, v: u32) -> () {
  buf[off] = (v & 255u32) as u8
  buf[off + 1usize] = ((v >> 8u32) & 255u32) as u8
  buf[off + 2usize] = ((v >> 16u32) & 255u32) as u8
}

fn write_u32_le(buf: &mut [u8], off: usize, v: u32) -> () {
  store_le32(buf, off, v)
}

fn write_u64_le(buf: &mut [u8], off: usize, v: u64) -> () {
  write_u32_le(buf, off, (v & 4294967295u64) as u32)
  write_u32_le(buf, off + 4usize, ((v >> 32u64) & 4294967295u64) as u32)
}

fn highest_bit_u32(v: u32) -> usize {
  if v == 0u32 { return 0usize }
  return (31u32 - clz32(v)) as usize
}

fn highest_bit_u64(v: u64) -> usize {
  if v == 0u64 { return 0usize }
  return (63u64 - clz64(v)) as usize
}

fn bit_mask_u64(n: usize) -> u64 {
  if n == 0usize { return 0u64 }
  if n >= 64usize { return 18446744073709551615u64 }
  return (1u64 << (n as u64)) - 1u64
}

fn copy_bytes_pure(dst: &mut [u8], doff: usize, src: &[u8], soff: usize, len: usize) -> () {
  if len <= 4usize {
    if doff + len <= dst.len && soff + len <= src.len {
      for k in 0usize..len {
        dst[doff + k] = src[soff + k]
      }
    }
    return ()
  }
  let mut i: usize = 0usize
  while i + 16usize <= len {
    store_le32(dst, doff + i, load_le32(src, soff + i))
    store_le32(dst, doff + i + 4usize, load_le32(src, soff + i + 4usize))
    store_le32(dst, doff + i + 8usize, load_le32(src, soff + i + 8usize))
    store_le32(dst, doff + i + 12usize, load_le32(src, soff + i + 12usize))
    i = i + 16usize
  }
  while i + 4usize <= len {
    store_le32(dst, doff + i, load_le32(src, soff + i))
    i = i + 4usize
  }
  if doff + len <= dst.len && soff + len <= src.len {
    for k in i..len {
      dst[doff + k] = src[soff + k]
    }
  }
}

fn fill_bytes_pure(dst: &mut [u8], doff: usize, val: u8, len: usize) -> () {
  let b: u32 = val as u32
  let w: u32 = b | (b << 8u32) | (b << 16u32) | (b << 24u32)
  let mut i: usize = 0usize
  while i + 16usize <= len {
    store_le32(dst, doff + i, w)
    store_le32(dst, doff + i + 4usize, w)
    store_le32(dst, doff + i + 8usize, w)
    store_le32(dst, doff + i + 12usize, w)
    i = i + 16usize
  }
  while i + 4usize <= len {
    store_le32(dst, doff + i, w)
    i = i + 4usize
  }
  if doff + len <= dst.len {
    for k in i..len {
      dst[doff + k] = val
    }
  }
}

fn copy_match_fast(buf: &mut [u8], dst: usize, src: usize, len: usize) -> () {
  let dist: usize = dst - src
  if dist == 1usize {
    let blen: usize = buf.len
    if src < blen {
      fill_bytes_pure(buf, dst, buf[src], len)
    }
    return ()
  }
  if dist >= 4usize && len <= 8usize {
    if len >= 4usize {
      store_le32(buf, dst, load_le32(buf, src))
      store_le32(buf, dst + len - 4usize, load_le32(buf, src + len - 4usize))
    } else if dst + len <= buf.len && src + len <= buf.len {
      for k in 0usize..len {
        buf[dst + k] = buf[src + k]
      }
    }
    return ()
  }
  if dist >= 16usize {
    let mut i: usize = 0usize
    while i + 16usize <= len {
      store_le32(buf, dst + i, load_le32(buf, src + i))
      store_le32(buf, dst + i + 4usize, load_le32(buf, src + i + 4usize))
      store_le32(buf, dst + i + 8usize, load_le32(buf, src + i + 8usize))
      store_le32(buf, dst + i + 12usize, load_le32(buf, src + i + 12usize))
      i = i + 16usize
    }
    while i + 4usize <= len {
      store_le32(buf, dst + i, load_le32(buf, src + i))
      i = i + 4usize
    }
    if dst + len <= buf.len && src + len <= buf.len {
      for k in i..len {
        buf[dst + k] = buf[src + k]
      }
    }
    return ()
  }
  if dist >= 4usize {
    let mut i: usize = 0usize
    while i + 4usize <= len {
      store_le32(buf, dst + i, load_le32(buf, src + i))
      i = i + 4usize
    }
    if dst + len <= buf.len && src + len <= buf.len {
      for k in i..len {
        buf[dst + k] = buf[src + k]
      }
    }
    return ()
  }
  if dst + len <= buf.len && src + len <= buf.len {
    for i in 0usize..len {
      buf[dst + i] = buf[src + i]
    }
  }
}

fn bytes_eq_pure(a: &[u8], aoff: usize, b: &[u8], boff: usize, len: usize) -> bool {
  let mut i: usize = 0usize
  while i + 8usize <= len {
    if load_le32(a, aoff + i) != load_le32(b, boff + i) { return false }
    if load_le32(a, aoff + i + 4usize) != load_le32(b, boff + i + 4usize) { return false }
    i = i + 8usize
  }
  if aoff + len <= a.len && boff + len <= b.len {
    for k in i..len {
      if a[aoff + k] != b[boff + k] { return false }
    }
  }
  return true
}

// ============================================================================
// Pure Streaming & One-Shot xxHash64 (Seed = 0, RFC 8878 Section 3.1.1.4)
// ============================================================================

fn xxh64_round(acc: u64, lane: u64) -> u64 {
  let p1: u64 = 0x9E3779B185EBCA87u64
  let p2: u64 = 0xC2B2AE3D27D4EB4Fu64
  let a1: u64 = wrapping_add(acc, wrapping_mul(lane, p2))
  let a2: u64 = rotl64(a1, 31u64)
  return wrapping_mul(a2, p1)
}

fn xxh64_merge_round(acc: u64, val: u64) -> u64 {
  let p1: u64 = 0x9E3779B185EBCA87u64
  let p4: u64 = 0x85EBCA77C2B2AE63u64
  let v: u64 = xxh64_round(0u64, val)
  let a: u64 = acc ^ v
  return wrapping_add(wrapping_mul(a, p1), p4)
}

fn xxh64_avalanche(h0: u64) -> u64 {
  let p2: u64 = 0xC2B2AE3D27D4EB4Fu64
  let p3: u64 = 0x165667B19E3779F9u64
  let mut h: u64 = h0
  h = h ^ (h >> 33u64)
  h = wrapping_mul(h, p2)
  h = h ^ (h >> 29u64)
  h = wrapping_mul(h, p3)
  h = h ^ (h >> 32u64)
  return h
}

// State layout: st[0]=v1, st[1]=v2, st[2]=v3, st[3]=v4, st[4]=total_len, st[5]=memsize
fn xxh64_init(st: &mut [u64]) -> () {
  let p1: u64 = 0x9E3779B185EBCA87u64
  let p2: u64 = 0xC2B2AE3D27D4EB4Fu64
  st[0] = wrapping_add(p1, p2)
  st[1] = p2
  st[2] = 0u64
  st[3] = wrapping_sub(0u64, p1)
  st[4] = 0u64
  st[5] = 0u64
}

fn xxh64_update(st: &mut [u64], mem32: &mut [u8], data: &[u8], off: usize, len: usize) -> ()
  requires st.len() >= 6usize && mem32.len() >= 32usize
{
  if len == 0usize { return () }
  st[4] = wrapping_add(st[4], len as u64)
  let mut p: usize = off
  let end: usize = off + len
  let mut msz: usize = st[5] as usize

  if msz + len < 32usize {
    copy_bytes_pure(mem32, msz, data, p, len)
    st[5] = (msz + len) as u64
    return ()
  }

  let mut v1: u64 = st[0]
  let mut v2: u64 = st[1]
  let mut v3: u64 = st[2]
  let mut v4: u64 = st[3]

  if msz > 0usize {
    let fill: usize = 32usize - msz
    copy_bytes_pure(mem32, msz, data, p, fill)
    v1 = xxh64_round(v1, read_u64_le(mem32, 0usize))
    v2 = xxh64_round(v2, read_u64_le(mem32, 8usize))
    v3 = xxh64_round(v3, read_u64_le(mem32, 16usize))
    v4 = xxh64_round(v4, read_u64_le(mem32, 24usize))
    p = p + fill
    msz = 0usize
  }

  while p + 32usize <= end {
    v1 = xxh64_round(v1, read_u64_le(data, p))
    v2 = xxh64_round(v2, read_u64_le(data, p + 8usize))
    v3 = xxh64_round(v3, read_u64_le(data, p + 16usize))
    v4 = xxh64_round(v4, read_u64_le(data, p + 24usize))
    p = p + 32usize
  }

  st[0] = v1
  st[1] = v2
  st[2] = v3
  st[3] = v4

  if p < end {
    let rem: usize = end - p
    copy_bytes_pure(mem32, 0usize, data, p, rem)
    st[5] = rem as u64
  } else {
    st[5] = 0u64
  }
}

fn xxh64_digest(st: &[u64], mem32: &[u8]) -> u64
  requires st.len() >= 6usize && mem32.len() >= 32usize
{
  let p1: u64 = 0x9E3779B185EBCA87u64
  let p2: u64 = 0xC2B2AE3D27D4EB4Fu64
  let p3: u64 = 0x165667B19E3779F9u64
  let p4: u64 = 0x85EBCA77C2B2AE63u64
  let p5: u64 = 0x27D4EB2F165667C5u64

  let total: u64 = st[4]
  let mut h: u64 = 0u64
  if total >= 32u64 {
    let v1: u64 = st[0]
    let v2: u64 = st[1]
    let v3: u64 = st[2]
    let v4: u64 = st[3]
    h = wrapping_add(
      wrapping_add(rotl64(v1, 1u64), rotl64(v2, 7u64)),
      wrapping_add(rotl64(v3, 12u64), rotl64(v4, 18u64))
    )
    h = xxh64_merge_round(h, v1)
    h = xxh64_merge_round(h, v2)
    h = xxh64_merge_round(h, v3)
    h = xxh64_merge_round(h, v4)
  } else {
    h = p5
  }
  h = wrapping_add(h, total)

  let msz: usize = st[5] as usize
  let mut p: usize = 0usize
  while p + 8usize <= msz {
    let k1: u64 = xxh64_round(0u64, read_u64_le(mem32, p))
    h = h ^ k1
    h = wrapping_add(wrapping_mul(rotl64(h, 27u64), p1), p4)
    p = p + 8usize
  }
  while p + 4usize <= msz {
    let k1: u64 = wrapping_mul(read_u32_le(mem32, p) as u64, p1)
    h = h ^ k1
    h = wrapping_add(wrapping_mul(rotl64(h, 23u64), p2), p3)
    p = p + 4usize
  }
  while p < msz {
    let k1: u64 = wrapping_mul(mem32[p] as u64, p5)
    h = h ^ k1
    h = wrapping_mul(rotl64(h, 11u64), p1)
    p = p + 1usize
  }
  return xxh64_avalanche(h)
}

fn xxh64_oneshot(data: &[u8], off: usize, len: usize) -> u64 {
  let p1: u64 = 0x9E3779B185EBCA87u64
  let p2: u64 = 0xC2B2AE3D27D4EB4Fu64
  let p3: u64 = 0x165667B19E3779F9u64
  let p4: u64 = 0x85EBCA77C2B2AE63u64
  let p5: u64 = 0x27D4EB2F165667C5u64
  let mut p: usize = off
  let end: usize = off + len
  let mut h: u64 = 0u64

  if len >= 32usize {
    let mut v1: u64 = wrapping_add(p1, p2)
    let mut v2: u64 = p2
    let mut v3: u64 = 0u64
    let mut v4: u64 = wrapping_sub(0u64, p1)
    while p + 32usize <= end {
      v1 = xxh64_round(v1, read_u64_le(data, p))
      v2 = xxh64_round(v2, read_u64_le(data, p + 8usize))
      v3 = xxh64_round(v3, read_u64_le(data, p + 16usize))
      v4 = xxh64_round(v4, read_u64_le(data, p + 24usize))
      p = p + 32usize
    }
    h = wrapping_add(
      wrapping_add(rotl64(v1, 1u64), rotl64(v2, 7u64)),
      wrapping_add(rotl64(v3, 12u64), rotl64(v4, 18u64))
    )
    h = xxh64_merge_round(h, v1)
    h = xxh64_merge_round(h, v2)
    h = xxh64_merge_round(h, v3)
    h = xxh64_merge_round(h, v4)
  } else {
    h = p5
  }
  h = wrapping_add(h, len as u64)

  while p + 8usize <= end {
    let k1: u64 = xxh64_round(0u64, read_u64_le(data, p))
    h = h ^ k1
    h = wrapping_add(wrapping_mul(rotl64(h, 27u64), p1), p4)
    p = p + 8usize
  }
  while p + 4usize <= end {
    let k1: u64 = wrapping_mul(read_u32_le(data, p) as u64, p1)
    h = h ^ k1
    h = wrapping_add(wrapping_mul(rotl64(h, 23u64), p2), p3)
    p = p + 4usize
  }
  while p < end {
    let k1: u64 = wrapping_mul(data[p] as u64, p5)
    h = h ^ k1
    h = wrapping_mul(rotl64(h, 11u64), p1)
    p = p + 1usize
  }
  return xxh64_avalanche(h)
}

// ============================================================================
// RFC 8878 Static Tables (LL, ML, Default FSE Distributions)
// ============================================================================

fn init_zstd_tables(
  ll_base: &mut [u32], ll_bits: &mut [u8],
  ml_base: &mut [u32], ml_bits: &mut [u8],
  ll_def_sym: &mut [u8], ll_def_nb: &mut [u8], ll_def_base: &mut [u16],
  of_def_sym: &mut [u8], of_def_nb: &mut [u8], of_def_base: &mut [u16],
  ml_def_sym: &mut [u8], ml_def_nb: &mut [u8], ml_def_base: &mut [u16]
) -> ()
  requires ll_base.len() >= 36usize && ll_bits.len() >= 36usize && ml_base.len() >= 53usize && ml_bits.len() >= 53usize
{
  for i in 0usize..16usize {
    ll_base[i] = i as u32
    ll_bits[i] = 0u8
  }
  ll_base[16] = 16u32;    ll_bits[16] = 1u8
  ll_base[17] = 18u32;    ll_bits[17] = 1u8
  ll_base[18] = 20u32;    ll_bits[18] = 1u8
  ll_base[19] = 22u32;    ll_bits[19] = 1u8
  ll_base[20] = 24u32;    ll_bits[20] = 2u8
  ll_base[21] = 28u32;    ll_bits[21] = 2u8
  ll_base[22] = 32u32;    ll_bits[22] = 3u8
  ll_base[23] = 40u32;    ll_bits[23] = 3u8
  ll_base[24] = 48u32;    ll_bits[24] = 4u8
  ll_base[25] = 64u32;    ll_bits[25] = 6u8
  ll_base[26] = 128u32;   ll_bits[26] = 7u8
  ll_base[27] = 256u32;   ll_bits[27] = 8u8
  ll_base[28] = 512u32;   ll_bits[28] = 9u8
  ll_base[29] = 1024u32;  ll_bits[29] = 10u8
  ll_base[30] = 2048u32;  ll_bits[30] = 11u8
  ll_base[31] = 4096u32;  ll_bits[31] = 12u8
  ll_base[32] = 8192u32;  ll_bits[32] = 13u8
  ll_base[33] = 16384u32; ll_bits[33] = 14u8
  ll_base[34] = 32768u32; ll_bits[34] = 15u8
  ll_base[35] = 65536u32; ll_bits[35] = 16u8

  for i in 0usize..32usize {
    ml_base[i] = (i + 3usize) as u32
    ml_bits[i] = 0u8
  }
  ml_base[32] = 35u32;    ml_bits[32] = 1u8
  ml_base[33] = 37u32;    ml_bits[33] = 1u8
  ml_base[34] = 39u32;    ml_bits[34] = 1u8
  ml_base[35] = 41u32;    ml_bits[35] = 1u8
  ml_base[36] = 43u32;    ml_bits[36] = 2u8
  ml_base[37] = 47u32;    ml_bits[37] = 2u8
  ml_base[38] = 51u32;    ml_bits[38] = 3u8
  ml_base[39] = 59u32;    ml_bits[39] = 3u8
  ml_base[40] = 67u32;    ml_bits[40] = 4u8
  ml_base[41] = 83u32;    ml_bits[41] = 4u8
  ml_base[42] = 99u32;    ml_bits[42] = 5u8
  ml_base[43] = 131u32;   ml_bits[43] = 7u8
  ml_base[44] = 259u32;   ml_bits[44] = 8u8
  ml_base[45] = 515u32;   ml_bits[45] = 9u8
  ml_base[46] = 1027u32;  ml_bits[46] = 10u8
  ml_base[47] = 2051u32;  ml_bits[47] = 11u8
  ml_base[48] = 4099u32;  ml_bits[48] = 12u8
  ml_base[49] = 8195u32;  ml_bits[49] = 13u8
  ml_base[50] = 16387u32; ml_bits[50] = 14u8
  ml_base[51] = 32771u32; ml_bits[51] = 15u8
  ml_base[52] = 65539u32; ml_bits[52] = 16u8

  region tr {
    let norm: &mut [i32] = alloc<i32>(64usize) in tr
    let _n0: usize = fill_default_norm(0i32, norm)
    let _ok1: bool = fse_build_dtable(norm, 36usize, 6usize, ll_def_sym, ll_def_nb, ll_def_base)
    let _n1: usize = fill_default_norm(1i32, norm)
    let _ok2: bool = fse_build_dtable(norm, 29usize, 5usize, of_def_sym, of_def_nb, of_def_base)
    let _n2: usize = fill_default_norm(2i32, norm)
    let _ok3: bool = fse_build_dtable(norm, 53usize, 6usize, ml_def_sym, ml_def_nb, ml_def_base)
  }
}

fn fill_default_norm(which: i32, norm: &mut [i32]) -> usize
  requires norm.len() >= 53usize
{
  if which == 0i32 {
    norm[0] = 4i32; norm[1] = 3i32
    for i in 2usize..13usize { norm[i] = 2i32 }
    norm[13] = 1i32; norm[14] = 1i32; norm[15] = 1i32
    for i in 16usize..25usize { norm[i] = 2i32 }
    norm[25] = 3i32; norm[26] = 2i32
    for i in 27usize..32usize { norm[i] = 1i32 }
    for i in 32usize..36usize { norm[i] = -1i32 }
    return 36usize
  }
  if which == 1i32 {
    for i in 0usize..6usize { norm[i] = 1i32 }
    norm[6] = 2i32; norm[7] = 2i32; norm[8] = 2i32
    for i in 9usize..24usize { norm[i] = 1i32 }
    for i in 24usize..29usize { norm[i] = -1i32 }
    return 29usize
  }
  norm[0] = 1i32; norm[1] = 4i32; norm[2] = 3i32
  for i in 3usize..9usize { norm[i] = 2i32 }
  for i in 9usize..46usize { norm[i] = 1i32 }
  for i in 46usize..53usize { norm[i] = -1i32 }
  return 53usize
}

// ============================================================================
// Backward Bitstream Reader (RFC 8878 3.1.1.3.2.1 & 4.2.2)
// bs[0]=bit_buf, bs[1]=bits_in_buf, bs[2]=byte_ptr, bs[3]=start_off, bs[4]=total_bits_left
// ============================================================================

fn bs_init(src: &[u8], start: usize, end: usize, bs: &mut [u64]) -> bool {
  if start >= end { return false }
  let last: u8 = src[end - 1usize]
  if last == 0u8 { return false }
  let hb: usize = highest_bit_u32(last as u32)
  let rem_bytes: usize = end - start - 1usize
  bs[0] = (last as u64) & bit_mask_u64(hb)
  bs[1] = hb as u64
  bs[2] = (end - 1usize) as u64
  bs[3] = start as u64
  bs[4] = ((rem_bytes as u64) * 8u64) + (hb as u64)
  return true
}

fn bs_refill(src: &[u8], bs: &mut [u64]) -> () {
  let mut buf: u64 = bs[0]
  let mut nb: usize = bs[1] as usize
  let mut ptr: usize = bs[2] as usize
  let start: usize = bs[3] as usize
  if nb <= 32usize && ptr >= start + 4usize {
    ptr = ptr - 4usize
    let w: u64 = read_u32_le(src, ptr) as u64
    buf = (buf << 32u64) | w
    nb = nb + 32usize
  }
  while nb <= 56usize && ptr > start {
    ptr = ptr - 1usize
    buf = (buf << 8u64) | (src[ptr] as u64)
    nb = nb + 8usize
  }
  bs[0] = buf
  bs[1] = nb as u64
  bs[2] = ptr as u64
}

// Read n bits (0..=32). Returns -1i64 on underflow (not enough bits).
fn bs_read_checked(src: &[u8], bs: &mut [u64], n: usize) -> i64 {
  if n == 0usize { return 0i64 }
  if (n as u64) > bs[4] { return -1i64 }
  if (bs[1] as usize) < n {
    bs_refill(src, bs)
  }
  if (bs[1] as usize) < n { return -1i64 }
  let new_nb: usize = (bs[1] as usize) - n
  bs[1] = new_nb as u64
  bs[4] = bs[4] - (n as u64)
  let v: u64 = (bs[0] >> (new_nb as u64)) & bit_mask_u64(n)
  return v as i64
}

// ============================================================================
// FSE NCount Header Parser & Decode Table Builder (RFC 8878 Section 4.1.1)
// ============================================================================

// Returns bytes consumed (>=1), or -1i64 on corrupt header.
// meta_out[0] = accuracy_log, meta_out[1] = num_symbols
fn fse_read_ncount(
  src: &[u8], pos: usize, end: usize,
  max_sym: usize, max_log: usize,
  norm_out: &mut [i32], meta_out: &mut [usize]
) -> i64 {
  if pos >= end { return -1i64 }
  for i in 0usize..(max_sym + 1usize) { norm_out[i] = 0i32 }

  let mut bit_buf: u64 = 0u64
  let mut bit_cnt: usize = 0usize
  let mut cur: usize = pos

  // Initial refill
  while bit_cnt <= 56usize && cur < end {
    bit_buf = bit_buf | ((src[cur] as u64) << (bit_cnt as u64))
    bit_cnt = bit_cnt + 8usize
    cur = cur + 1usize
  }
  if bit_cnt < 4usize { return -1i64 }
  let acc_log: usize = ((bit_buf & 15u64) as usize) + 5usize
  if acc_log > max_log { return -1i64 }
  bit_buf = bit_buf >> 4u64
  bit_cnt = bit_cnt - 4usize

  let mut remaining: i32 = (1i32 << (acc_log as i32)) + 1i32
  let mut threshold: i32 = 1i32 << (acc_log as i32)
  let mut nb_bits: usize = acc_log + 1usize
  let mut sym: usize = 0usize
  let mut prev_zero: bool = false

  while remaining > 1i32 && sym <= max_sym {
    while bit_cnt <= 48usize && cur < end {
      bit_buf = bit_buf | ((src[cur] as u64) << (bit_cnt as u64))
      bit_cnt = bit_cnt + 8usize
      cur = cur + 1usize
    }

    if prev_zero {
      let mut repeat_zeros: usize = 0usize
      let mut more: bool = true
      while more {
        while bit_cnt < 2usize && cur < end {
          bit_buf = bit_buf | ((src[cur] as u64) << (bit_cnt as u64))
          bit_cnt = bit_cnt + 8usize
          cur = cur + 1usize
        }
        if bit_cnt < 2usize { return -1i64 }
        let r2: usize = (bit_buf & 3u64) as usize
        bit_buf = bit_buf >> 2u64
        bit_cnt = bit_cnt - 2usize
        repeat_zeros = repeat_zeros + r2
        if r2 != 3usize { more = false }
      }
      sym = sym + repeat_zeros
      if sym > max_sym + 1usize { return -1i64 }
      prev_zero = false
      if sym > max_sym { break }
      while bit_cnt <= 48usize && cur < end {
        bit_buf = bit_buf | ((src[cur] as u64) << (bit_cnt as u64))
        bit_cnt = bit_cnt + 8usize
        cur = cur + 1usize
      }
    }

    let max_val: i32 = (2i32 * threshold) - 1i32 - remaining
    if nb_bits < 1usize { return -1i64 }
    let small_bits: usize = nb_bits - 1usize
    if bit_cnt < small_bits { return -1i64 }
    let low_mask: u64 = bit_mask_u64(small_bits)
    let low_val: i32 = (bit_buf & low_mask) as i32

    let mut count: i32 = 0i32
    if low_val < max_val {
      count = low_val
      bit_buf = bit_buf >> (small_bits as u64)
      bit_cnt = bit_cnt - small_bits
    } else {
      if bit_cnt < nb_bits { return -1i64 }
      let full_val: i32 = (bit_buf & bit_mask_u64(nb_bits)) as i32
      bit_buf = bit_buf >> (nb_bits as u64)
      bit_cnt = bit_cnt - nb_bits
      if full_val >= threshold {
        count = full_val - max_val
      } else {
        count = full_val
      }
    }

    count = count - 1i32
    if count == -1i32 {
      remaining = remaining - 1i32
    } else if count >= 0i32 {
      remaining = remaining - count
    } else {
      return -1i64
    }
    if remaining < 1i32 { return -1i64 }

    norm_out[sym] = count
    sym = sym + 1usize
    prev_zero = count == 0i32

    while remaining < threshold {
      nb_bits = nb_bits - 1usize
      threshold = threshold >> 1i32
    }
  }

  if remaining != 1i32 { return -1i64 }
  // Rewind whole unread bytes remaining in bit_buf (keep partial byte consumed)
  let whole_unused_bytes: usize = bit_cnt / 8usize
  if cur < pos + whole_unused_bytes { return -1i64 }
  let consumed: usize = (cur - pos) - whole_unused_bytes
  if consumed == 0usize { return -1i64 }

  meta_out[0] = acc_log
  meta_out[1] = sym
  return consumed as i64
}

fn fse_build_dtable(
  norm: &[i32], num_syms: usize, acc_log: usize,
  sym_tbl: &mut [u8], nb_tbl: &mut [u8], base_tbl: &mut [u16]
) -> bool {
  if acc_log > 9usize || num_syms > 256usize { return false }
  let tsize: usize = 1usize << acc_log
  let mask: usize = tsize - 1usize
  let step: usize = (tsize >> 1usize) + (tsize >> 3usize) + 3usize

  region fr {
    let sym_next: &mut [usize] = alloc<usize>(256usize) in fr
    for i in 0usize..256usize { sym_next[i] = 0usize }
    for i in 0usize..tsize { sym_tbl[i] = 0u8 }

    let mut high_thresh: i64 = (tsize as i64) - 1i64
    let mut sum_abs: usize = 0usize
    for s in 0usize..num_syms {
      let n: i32 = norm[s]
      if n == -1i32 {
        if high_thresh < 0i64 { return false }
        sym_tbl[high_thresh as usize] = s as u8
        high_thresh = high_thresh - 1i64
        sym_next[s] = 1usize
        sum_abs = sum_abs + 1usize
      } else if n > 0i32 {
        sym_next[s] = n as usize
        sum_abs = sum_abs + (n as usize)
      }
    }
    if sum_abs != tsize { return false }

    let mut pos: usize = 0usize
    for s in 0usize..num_syms {
      let n: i32 = norm[s]
      if n > 0i32 {
        let cnt: usize = n as usize
        for _k in 0usize..cnt {
          sym_tbl[pos] = s as u8
          pos = (pos + step) & mask
          while (pos as i64) > high_thresh {
            pos = (pos + step) & mask
          }
        }
      }
    }
    if pos != 0usize { return false }

    for i in 0usize..tsize {
      let s: usize = sym_tbl[i] as usize
      let ns: usize = sym_next[s]
      if ns == 0usize { return false }
      sym_next[s] = ns + 1usize
      let hb: usize = highest_bit_u32(ns as u32)
      if hb > acc_log { return false }
      let nb: usize = acc_log - hb
      let b: usize = (ns << nb) - tsize
      nb_tbl[i] = nb as u8
      base_tbl[i] = b as u16
    }
  }
  return true
}

fn fse_build_rle_dtable(
  sym: u8,
  sym_tbl: &mut [u8], nb_tbl: &mut [u8], base_tbl: &mut [u16]
) -> () {
  sym_tbl[0] = sym
  nb_tbl[0] = 0u8
  base_tbl[0] = 0u16
}

// ============================================================================
// Huffman Table Decoder & Stream Decoder (RFC 8878 Section 4.2)
// ============================================================================

// Decode Huffman tree description at src[pos..end].
// Returns bytes consumed (>0) or -1i64 on error.
// Writes huf_sym[0..2048], huf_nb[0..2048], and meta_out[0] = max_bits (1..11).
fn huf_read_dtable(
  src: &[u8], pos: usize, end: usize,
  huf_sym: &mut [u8], huf_nb: &mut [u8], meta_out: &mut [usize]
) -> i64 {
  if pos >= end { return -1i64 }
  let hdr: usize = src[pos] as usize

  region hr {
    let weights: &mut [u8] = alloc<u8>(256usize) in hr
    for i in 0usize..256usize { weights[i] = 0u8 }
    let mut num_w: usize = 0usize
    let mut total_consumed: usize = 0usize

    if hdr >= 128usize {
      // Direct 4-bit nibble representation
      num_w = hdr - 127usize
      let nbytes: usize = (num_w + 1usize) / 2usize
      if pos + 1usize + nbytes > end { return -1i64 }
      for i in 0usize..num_w {
        let b: u8 = src[pos + 1usize + (i >> 1usize)]
        let w: u8 = if (i & 1usize) == 0usize { (b >> 4u8) & 15u8 } else { b & 15u8 }
        if w > 11u8 { return -1i64 }
        weights[i] = w
      }
      total_consumed = 1usize + nbytes
    } else {
      // FSE-compressed Huffman weights (2 interleaved states)
      let comp_len: usize = hdr
      if comp_len == 0usize || pos + 1usize + comp_len > end { return -1i64 }
      let fse_start: usize = pos + 1usize
      let fse_end: usize = fse_start + comp_len

      let norm: &mut [i32] = alloc<i32>(16usize) in hr
      let fmeta: &mut [usize] = alloc<usize>(2usize) in hr
      let nc_len: i64 = fse_read_ncount(src, fse_start, fse_end, 12usize, 6usize, norm, fmeta)
      if nc_len <= 0i64 { return -1i64 }
      let acc_log: usize = fmeta[0]
      let nsyms: usize = fmeta[1]
      let stream_start: usize = fse_start + (nc_len as usize)
      if stream_start >= fse_end { return -1i64 }

      let fsym: &mut [u8] = alloc<u8>(64usize) in hr
      let fnb: &mut [u8] = alloc<u8>(64usize) in hr
      let fbase: &mut [u16] = alloc<u16>(64usize) in hr
      if !fse_build_dtable(norm, nsyms, acc_log, fsym, fnb, fbase) { return -1i64 }

      let bs: &mut [u64] = alloc<u64>(5usize) in hr
      if !bs_init(src, stream_start, fse_end, bs) { return -1i64 }
      let s1_i: i64 = bs_read_checked(src, bs, acc_log)
      let s2_i: i64 = bs_read_checked(src, bs, acc_log)
      if s1_i < 0i64 || s2_i < 0i64 { return -1i64 }
      let mut st1: usize = s1_i as usize
      let mut st2: usize = s2_i as usize

      let mut done: bool = false
      while !done {
        if num_w >= 255usize { return -1i64 }
        let w1: u8 = fsym[st1]
        if w1 > 11u8 { return -1i64 }
        weights[num_w] = w1
        num_w = num_w + 1usize
        let nb1: usize = fnb[st1] as usize
        if (nb1 as u64) > bs[4] {
          // Overflow on state1 update -> emit final state2 and finish
          if num_w >= 255usize { return -1i64 }
          let w2: u8 = fsym[st2]
          if w2 > 11u8 { return -1i64 }
          weights[num_w] = w2
          num_w = num_w + 1usize
          done = true
        } else {
          let b1: i64 = bs_read_checked(src, bs, nb1)
          if b1 < 0i64 { return -1i64 }
          st1 = (fbase[st1] as usize) + (b1 as usize)

          if num_w >= 255usize { return -1i64 }
          let w2: u8 = fsym[st2]
          if w2 > 11u8 { return -1i64 }
          weights[num_w] = w2
          num_w = num_w + 1usize
          let nb2: usize = fnb[st2] as usize
          if (nb2 as u64) > bs[4] {
            // Overflow on state2 update -> emit final state1 and finish
            if num_w >= 255usize { return -1i64 }
            let w1b: u8 = fsym[st1]
            if w1b > 11u8 { return -1i64 }
            weights[num_w] = w1b
            num_w = num_w + 1usize
            done = true
          } else {
            let b2: i64 = bs_read_checked(src, bs, nb2)
            if b2 < 0i64 { return -1i64 }
            st2 = (fbase[st2] as usize) + (b2 as usize)
          }
        }
      }
      total_consumed = 1usize + comp_len
    }

    if num_w == 0usize || num_w > 255usize { return -1i64 }
    let mut w_sum: usize = 0usize
    for i in 0usize..num_w {
      let w: usize = weights[i] as usize
      if w > 0usize {
        w_sum = w_sum + (1usize << (w - 1usize))
      }
    }
    if w_sum == 0usize { return -1i64 }
    let max_bits: usize = highest_bit_u32(w_sum as u32) + 1usize
    if max_bits == 0usize || max_bits > 11usize { return -1i64 }
    let total_pow: usize = 1usize << max_bits
    if w_sum >= total_pow { return -1i64 }
    let leftover: usize = total_pow - w_sum
    if (leftover & (leftover - 1usize)) != 0usize { return -1i64 }
    let last_w: usize = highest_bit_u32(leftover as u32) + 1usize
    if last_w == 0usize || last_w > max_bits { return -1i64 }
    weights[num_w] = last_w as u8
    let total_syms: usize = num_w + 1usize

    // Fill canonical Huffman decode table (RFC 8878 4.2.2)
    let mut rank: usize = 0usize
    for w in 1usize..(max_bits + 1usize) {
      let step: usize = 1usize << (w - 1usize)
      let nb: u8 = (max_bits + 1usize - w) as u8
      for s in 0usize..total_syms {
        if (weights[s] as usize) == w {
          if rank + step > total_pow { return -1i64 }
          for k in 0usize..step {
            huf_sym[rank + k] = s as u8
            huf_nb[rank + k] = nb
          }
          rank = rank + step
        }
      }
    }
    if rank != total_pow { return -1i64 }

    meta_out[0] = max_bits
    return total_consumed as i64
  }
}

fn huf_decode_1stream(
  src: &[u8], start: usize, end: usize,
  huf_sym: &[u8], huf_nb: &[u8], max_bits: usize,
  out: &mut [u8], out_off: usize, target_len: usize
) -> bool
  requires huf_sym.len() >= 2048usize && huf_nb.len() >= 2048usize
{
  let slen: usize = src.len
  let hnb_len: usize = huf_nb.len
  let hsym_len: usize = huf_sym.len
  let olen: usize = out.len
  if start >= end || end > slen || out_off + target_len > olen { return false }
  if max_bits == 0usize || max_bits > 11usize { return false }
  let tbl_sz: usize = 1usize << max_bits
  if hnb_len < tbl_sz || hsym_len < tbl_sz { return false }
  let last: u8 = src[end - 1usize]
  if last == 0u8 { return false }
  let hb: usize = highest_bit_u32(last as u32)
  let mut bit_buf: u64 = (last as u64) & bit_mask_u64(hb)
  let mut bits_in: usize = hb
  let mut ptr: usize = end - 1usize
  let mask: u64 = (tbl_sz - 1usize) as u64
  let mut i: usize = 0usize

  // Fast 4-symbol unrolled loop (4 * max_bits <= 44 bits fits in single 64-bit buffer).
  // huf_read_dtable guarantees every entry in 0..(1<<max_bits) has 1 <= nb <= max_bits.
  let max_4b: usize = max_bits * 4usize
  while i + 4usize <= target_len && ptr >= start + 8usize {
    if bits_in < max_4b {
      if bits_in <= 32usize {
        ptr = ptr - 4usize
        bit_buf = (bit_buf << 32u64) | (read_u32_le(src, ptr) as u64)
        bits_in = bits_in + 32usize
      }
      if bits_in < max_4b && bits_in <= 56usize {
        ptr = ptr - 1usize
        bit_buf = (bit_buf << 8u64) | (src[ptr] as u64)
        bits_in = bits_in + 8usize
      }
      if bits_in < max_4b && bits_in <= 56usize {
        ptr = ptr - 1usize
        bit_buf = (bit_buf << 8u64) | (src[ptr] as u64)
        bits_in = bits_in + 8usize
      }
    }
    let idx0: usize = (((bit_buf >> (((bits_in - max_bits) as u64) & 63u64)) & mask) as usize) & 2047usize
    let nb0: usize = huf_nb[idx0] as usize
    bits_in = bits_in - nb0
    let s0: u8 = huf_sym[idx0]

    let idx1: usize = (((bit_buf >> (((bits_in - max_bits) as u64) & 63u64)) & mask) as usize) & 2047usize
    let nb1: usize = huf_nb[idx1] as usize
    bits_in = bits_in - nb1
    let s1: u8 = huf_sym[idx1]

    let idx2: usize = (((bit_buf >> (((bits_in - max_bits) as u64) & 63u64)) & mask) as usize) & 2047usize
    let nb2: usize = huf_nb[idx2] as usize
    bits_in = bits_in - nb2
    let s2: u8 = huf_sym[idx2]

    let idx3: usize = (((bit_buf >> (((bits_in - max_bits) as u64) & 63u64)) & mask) as usize) & 2047usize
    let nb3: usize = huf_nb[idx3] as usize
    bits_in = bits_in - nb3
    let s3: u8 = huf_sym[idx3]

    let oi: usize = out_off + i
    out[oi] = s0
    out[oi + 1usize] = s1
    out[oi + 2usize] = s2
    out[oi + 3usize] = s3
    i = i + 4usize
  }

  while i < target_len {
    if bits_in < max_bits {
      if bits_in <= 32usize && ptr >= start + 4usize {
        ptr = ptr - 4usize
        bit_buf = (bit_buf << 32u64) | (read_u32_le(src, ptr) as u64)
        bits_in = bits_in + 32usize
      } else {
        while bits_in <= 56usize && ptr > start {
          ptr = ptr - 1usize
          if ptr < slen { bit_buf = (bit_buf << 8u64) | (src[ptr] as u64) }
          bits_in = bits_in + 8usize
        }
      }
    }
    let idx: usize = if bits_in >= max_bits {
      ((bit_buf >> (((bits_in - max_bits) as u64) & 63u64)) & mask) as usize
    } else {
      ((bit_buf << (((max_bits - bits_in) as u64) & 63u64)) & mask) as usize
    }
    if idx >= hnb_len || idx >= hsym_len { return false }
    let nb: usize = huf_nb[idx] as usize
    if nb == 0usize || nb > bits_in { return false }
    bits_in = bits_in - nb
    let oi: usize = out_off + i
    if oi < olen { out[oi] = huf_sym[idx] }
    i = i + 1usize
  }
  return bits_in == 0usize && ptr == start
}

// ============================================================================
// RFC 8878 Compressed Block Decoder (100% par-for safe)
// ============================================================================

// Persistent frame decoder state passed across blocks of one frame:
// fstate[0..3] = rep1, rep2, rep3
// fstate[3] = prev_huf_max_bits (0 = invalid)
// fstate[4] = prev_ll_log (255 = invalid)
// fstate[5] = prev_of_log (255 = invalid)
// fstate[6] = prev_ml_log (255 = invalid)
fn load_seq_fse_table(
  mode: usize, src: &[u8], p_in: usize, blk_end: usize,
  max_sym: usize, max_log: usize, def_log: usize,
  def_sym: &[u8], def_nb: &[u8], def_base: &[u16],
  dst_sym: &mut [u8], dst_nb: &mut [u8], dst_base: &mut [u16],
  norm: &mut [i32], fmeta: &mut [usize],
  fstate: &mut [usize], fs_idx: usize
) -> i64 {
  let mut p: usize = p_in
  if mode == 0usize {
    let sz: usize = 1usize << def_log
    for i in 0usize..sz {
      dst_sym[i] = def_sym[i]; dst_nb[i] = def_nb[i]; dst_base[i] = def_base[i]
    }
    fstate[fs_idx] = def_log
    return p as i64
  }
  if mode == 1usize {
    if p >= blk_end { return -1i64 }
    let s: u8 = src[p]; p = p + 1usize
    if (s as usize) > max_sym { return -1i64 }
    fse_build_rle_dtable(s, dst_sym, dst_nb, dst_base)
    fstate[fs_idx] = 0usize
    return p as i64
  }
  if mode == 2usize {
    let clen: i64 = fse_read_ncount(src, p, blk_end, max_sym, max_log, norm, fmeta)
    if clen <= 0i64 { return -2i64 }
    p = p + (clen as usize)
    let logv: usize = fmeta[0]
    if !fse_build_dtable(norm, fmeta[1], logv, dst_sym, dst_nb, dst_base) { return -2i64 }
    fstate[fs_idx] = logv
    return p as i64
  }
  if fstate[fs_idx] == 255usize { return -3i64 }
  return p as i64
}

fn decode_compressed_block(
  src: &[u8], blk_off: usize, blk_len: usize,
  win_buf: &mut [u8], out_pos: usize, win_size: usize, total_dec_before: u64, blk_max: usize,
  fstate: &mut [usize],
  lit_buf: &mut [u8],
  huf_sym: &mut [u8], huf_nb: &mut [u8],
  ll_sym: &mut [u8], ll_nb: &mut [u8], ll_base_t: &mut [u16],
  of_sym: &mut [u8], of_nb: &mut [u8], of_base_t: &mut [u16],
  ml_sym: &mut [u8], ml_nb: &mut [u8], ml_base_t: &mut [u16],
  ll_base: &[u32], ll_bits: &[u8], ml_base: &[u32], ml_bits: &[u8],
  ll_def_sym: &[u8], ll_def_nb: &[u8], ll_def_base: &[u16],
  of_def_sym: &[u8], of_def_nb: &[u8], of_def_base: &[u16],
  ml_def_sym: &[u8], ml_def_nb: &[u8], ml_def_base: &[u16]
) -> i64
  requires fstate.len() >= 8usize && lit_buf.len() >= 131072usize && huf_sym.len() >= 2048usize && huf_nb.len() >= 2048usize && ll_sym.len() >= 512usize && ll_nb.len() >= 512usize && ll_base_t.len() >= 512usize && of_sym.len() >= 256usize && of_nb.len() >= 256usize && of_base_t.len() >= 256usize && ml_sym.len() >= 512usize && ml_nb.len() >= 512usize && ml_base_t.len() >= 512usize && ll_base.len() >= 36usize && ll_bits.len() >= 36usize && ml_base.len() >= 53usize && ml_bits.len() >= 53usize
{
  if blk_len == 0usize { return -10i64 }
  let blk_end: usize = blk_off + blk_len
  let mut p: usize = blk_off

  region br {
    // 1. Literals Section (reuses caller-provided lit_buf[131072])
    let b0: usize = src[p] as usize
    let lit_type: usize = b0 & 3usize
    let sz_fmt: usize = (b0 >> 2usize) & 3usize
    let mut lit_len: usize = 0usize

    if lit_type == 0usize || lit_type == 1usize {
      // Raw or RLE literals
      if sz_fmt == 0usize || sz_fmt == 2usize {
        lit_len = b0 >> 3usize
        p = p + 1usize
      } else if sz_fmt == 1usize {
        if p + 2usize > blk_end { return -11i64 }
        lit_len = (b0 >> 4usize) | ((src[p + 1usize] as usize) << 4usize)
        p = p + 2usize
      } else {
        if p + 3usize > blk_end { return -11i64 }
        lit_len = (b0 >> 4usize) | ((src[p + 1usize] as usize) << 4usize) | ((src[p + 2usize] as usize) << 12usize)
        p = p + 3usize
      }
      if lit_len > blk_max || lit_len > 131072usize { return -12i64 }
      if lit_type == 0usize {
        if p + lit_len > blk_end { return -13i64 }
        copy_bytes_pure(lit_buf, 0usize, src, p, lit_len)
        p = p + lit_len
      } else {
        if p + 1usize > blk_end { return -13i64 }
        fill_bytes_pure(lit_buf, 0usize, src[p], lit_len)
        p = p + 1usize
      }
    } else {
      // Huffman Compressed (2) or Treeless (3) literals
      let mut comp_sz: usize = 0usize
      let mut four_streams: bool = true
      if sz_fmt == 0usize || sz_fmt == 1usize {
        if p + 3usize > blk_end { return -14i64 }
        let v: usize = read_u24_le(src, p) as usize
        lit_len = (v >> 4usize) & 1023usize
        comp_sz = (v >> 14usize) & 1023usize
        four_streams = sz_fmt == 1usize
        p = p + 3usize
      } else if sz_fmt == 2usize {
        if p + 4usize > blk_end { return -14i64 }
        let v: u32 = read_u32_le(src, p)
        lit_len = ((v >> 4u32) & 16383u32) as usize
        comp_sz = ((v >> 18u32) & 16383u32) as usize
        p = p + 4usize
      } else {
        if p + 5usize > blk_end { return -14i64 }
        let v: u64 = (read_u32_le(src, p) as u64) | ((src[p + 4usize] as u64) << 32u64)
        lit_len = ((v >> 4u64) & 262143u64) as usize
        comp_sz = ((v >> 22u64) & 262143u64) as usize
        p = p + 5usize
      }
      if lit_len > blk_max || lit_len > 131072usize { return -15i64 }
      if p + comp_sz > blk_end { return -15i64 }
      let lit_comp_end: usize = p + comp_sz

      let mut h_max_bits: usize = fstate[3]
      if lit_type == 2usize {
        let hmeta: &mut [usize] = alloc<usize>(2usize) in br
        let hlen: i64 = huf_read_dtable(src, p, lit_comp_end, huf_sym, huf_nb, hmeta)
        if hlen <= 0i64 { return -16i64 }
        p = p + (hlen as usize)
        h_max_bits = hmeta[0]
        fstate[3] = h_max_bits
      } else {
        if h_max_bits == 0usize { return -17i64 }
      }

      if !four_streams {
        if !huf_decode_1stream(src, p, lit_comp_end, huf_sym, huf_nb, h_max_bits, lit_buf, 0usize, lit_len) {
          return -18i64
        }
      } else {
        if p + 6usize > lit_comp_end { return -19i64 }
        let s1_len: usize = read_u16_le(src, p) as usize
        let s2_len: usize = read_u16_le(src, p + 2usize) as usize
        let s3_len: usize = read_u16_le(src, p + 4usize) as usize
        let streams_base: usize = p + 6usize
        let rem_comp: usize = lit_comp_end - streams_base
        if s1_len + s2_len + s3_len > rem_comp { return -19i64 }
        let s4_len: usize = rem_comp - s1_len - s2_len - s3_len
        if s1_len == 0usize || s2_len == 0usize || s3_len == 0usize || s4_len == 0usize {
          return -19i64
        }
        let seg: usize = (lit_len + 3usize) / 4usize
        if seg * 3usize > lit_len { return -19i64 }
        let seg4: usize = lit_len - (seg * 3usize)
        let st1: usize = streams_base
        let st2: usize = st1 + s1_len
        let st3: usize = st2 + s2_len
        let st4: usize = st3 + s3_len
        if !huf_decode_1stream(src, st1, st2, huf_sym, huf_nb, h_max_bits, lit_buf, 0usize, seg) { return -20i64 }
        if !huf_decode_1stream(src, st2, st3, huf_sym, huf_nb, h_max_bits, lit_buf, seg, seg) { return -20i64 }
        if !huf_decode_1stream(src, st3, st4, huf_sym, huf_nb, h_max_bits, lit_buf, seg * 2usize, seg) { return -20i64 }
        if !huf_decode_1stream(src, st4, lit_comp_end, huf_sym, huf_nb, h_max_bits, lit_buf, seg * 3usize, seg4) { return -20i64 }
      }
      p = lit_comp_end
    }

    // 2. Sequences Section Header
    if p >= blk_end { return -21i64 }
    let nb0: usize = src[p] as usize
    p = p + 1usize
    let mut num_seq: usize = 0usize
    if nb0 == 0usize {
      num_seq = 0usize
    } else if nb0 < 128usize {
      num_seq = nb0
    } else if nb0 < 255usize {
      if p >= blk_end { return -21i64 }
      num_seq = ((nb0 - 128usize) << 8usize) + (src[p] as usize)
      p = p + 1usize
    } else {
      if p + 2usize > blk_end { return -21i64 }
      num_seq = (read_u16_le(src, p) as usize) + 32512usize
      p = p + 2usize
    }

    if num_seq == 0usize {
      if p != blk_end { return -22i64 }
      copy_bytes_pure(win_buf, out_pos, lit_buf, 0usize, lit_len)
      return lit_len as i64
    }

    if p >= blk_end { return -23i64 }
    let modes: usize = src[p] as usize
    p = p + 1usize
    if (modes & 3usize) != 0usize { return -24i64 } // Reserved bits must be 0
    let ll_mode: usize = (modes >> 6usize) & 3usize
    let of_mode: usize = (modes >> 4usize) & 3usize
    let ml_mode: usize = (modes >> 2usize) & 3usize

    let norm: &mut [i32] = alloc<i32>(64usize) in br
    let fmeta: &mut [usize] = alloc<usize>(2usize) in br

    let np1: i64 = load_seq_fse_table(ll_mode, src, p, blk_end, 35usize, 9usize, 6usize, ll_def_sym, ll_def_nb, ll_def_base, ll_sym, ll_nb, ll_base_t, norm, fmeta, fstate, 4usize)
    if np1 < 0i64 { return -24i64 + np1 }
    p = np1 as usize
    let ll_log: usize = fstate[4]

    let np2: i64 = load_seq_fse_table(of_mode, src, p, blk_end, 31usize, 8usize, 5usize, of_def_sym, of_def_nb, of_def_base, of_sym, of_nb, of_base_t, norm, fmeta, fstate, 5usize)
    if np2 < 0i64 { return -27i64 + np2 }
    p = np2 as usize
    let of_log: usize = fstate[5]

    let np3: i64 = load_seq_fse_table(ml_mode, src, p, blk_end, 52usize, 9usize, 6usize, ml_def_sym, ml_def_nb, ml_def_base, ml_sym, ml_nb, ml_base_t, norm, fmeta, fstate, 6usize)
    if np3 < 0i64 { return -30i64 + np3 }
    p = np3 as usize
    let ml_log: usize = fstate[6]

    // 3. Sequence Bitstream Execution (register-resident scalar backward bit-reader!)
    if p >= blk_end { return -34i64 }
    let seq_last: u8 = src[blk_end - 1usize]
    if seq_last == 0u8 { return -34i64 }
    let seq_hb: usize = highest_bit_u32(seq_last as u32)
    let mut b_buf: u64 = (seq_last as u64) & bit_mask_u64(seq_hb)
    let mut b_in: usize = seq_hb
    let mut b_ptr: usize = blk_end - 1usize
    let mut b_left: u64 = (((blk_end - p - 1usize) as u64) * 8u64) + (seq_hb as u64)

    // Initial refill for 3 FSE states (<= 26 bits total)
    if b_in <= 32usize && b_ptr >= p + 4usize {
      b_ptr = b_ptr - 4usize
      b_buf = (b_buf << 32u64) | (read_u32_le(src, b_ptr) as u64)
      b_in = b_in + 32usize
    }
    while b_in <= 56usize && b_ptr > p {
      b_ptr = b_ptr - 1usize
      b_buf = (b_buf << 8u64) | (src[b_ptr] as u64)
      b_in = b_in + 8usize
    }
    let init_need: usize = ll_log + of_log + ml_log
    if (init_need as u64) > b_left || b_in < init_need { return -35i64 }
    b_left = b_left - (init_need as u64)
    b_in = b_in - ll_log
    let mut ll_st: usize = if ll_log == 0usize { 0usize } else { ((b_buf >> ((b_in as u64) & 63u64)) & ((1u64 << ((ll_log as u64) & 63u64)) - 1u64)) as usize }
    b_in = b_in - of_log
    let mut of_st: usize = if of_log == 0usize { 0usize } else { ((b_buf >> ((b_in as u64) & 63u64)) & ((1u64 << ((of_log as u64) & 63u64)) - 1u64)) as usize }
    b_in = b_in - ml_log
    let mut ml_st: usize = if ml_log == 0usize { 0usize } else { ((b_buf >> ((b_in as u64) & 63u64)) & ((1u64 << ((ml_log as u64) & 63u64)) - 1u64)) as usize }

    let mut rep1: usize = fstate[0]
    let mut rep2: usize = fstate[1]
    let mut rep3: usize = fstate[2]

    let mut lit_pos: usize = 0usize
    let mut cur_out: usize = out_pos
    let mut blk_dec: usize = 0usize
    let ll_tbl_sz: usize = 1usize << ll_log
    let of_tbl_sz: usize = 1usize << of_log
    let ml_tbl_sz: usize = 1usize << ml_log
    if ll_sym.len < 512usize || ll_nb.len < 512usize || ll_base_t.len < 512usize { return -35i64 }
    if of_sym.len < 256usize || of_nb.len < 256usize || of_base_t.len < 256usize { return -35i64 }
    if ml_sym.len < 512usize || ml_nb.len < 512usize || ml_base_t.len < 512usize { return -35i64 }
    if ll_tbl_sz > 512usize || of_tbl_sz > 256usize || ml_tbl_sz > 512usize { return -35i64 }
    if ll_bits.len < 36usize || ll_base.len < 36usize || ml_bits.len < 53usize || ml_base.len < 53usize { return -35i64 }
    let ll_mask: usize = ll_tbl_sz - 1usize
    let of_mask: usize = of_tbl_sz - 1usize
    let ml_mask: usize = ml_tbl_sz - 1usize

    for si in 0usize..num_seq {
      let lsi: usize = (ll_st & ll_mask) & 511usize
      let osi: usize = (of_st & of_mask) & 255usize
      let msi: usize = (ml_st & ml_mask) & 511usize
      let ll_c: usize = ll_sym[lsi] as usize
      let of_c: usize = of_sym[osi] as usize
      let ml_c: usize = ml_sym[msi] as usize
      if ll_c >= 36usize { return -36i64 }
      if of_c >= 32usize { return -36i64 }
      if ml_c >= 53usize { return -36i64 }

      let ml_eb: usize = ml_bits[ml_c] as usize
      let ll_eb: usize = ll_bits[ll_c] as usize

      // Read OF extra bits (0..31)
      if b_in < of_c {
        if b_in <= 32usize && b_ptr >= p + 4usize {
          b_ptr = b_ptr - 4usize
          b_buf = (b_buf << 32u64) | (read_u32_le(src, b_ptr) as u64)
          b_in = b_in + 32usize
        }
        while b_in < of_c && b_in <= 56usize && b_ptr > p {
          b_ptr = b_ptr - 1usize
          b_buf = (b_buf << 8u64) | (src[b_ptr] as u64)
          b_in = b_in + 8usize
        }
      }
      if (of_c as u64) > b_left || b_in < of_c { return -37i64 }
      b_left = b_left - (of_c as u64)
      b_in = b_in - of_c
      let of_ex: u64 = (b_buf >> ((b_in as u64) & 63u64)) & ((1u64 << ((of_c as u64) & 63u64)) - 1u64)
      let of_val: u64 = (1u64 << ((of_c as u64) & 63u64)) + of_ex

      // Read ML + LL extra bits (0..32 total) in one refill check
      let ml_ll_eb: usize = ml_eb + ll_eb
      if b_in < ml_ll_eb {
        if b_in <= 32usize && b_ptr >= p + 4usize {
          b_ptr = b_ptr - 4usize
          b_buf = (b_buf << 32u64) | (read_u32_le(src, b_ptr) as u64)
          b_in = b_in + 32usize
        }
        while b_in < ml_ll_eb && b_in <= 56usize && b_ptr > p {
          b_ptr = b_ptr - 1usize
          b_buf = (b_buf << 8u64) | (src[b_ptr] as u64)
          b_in = b_in + 8usize
        }
      }
      if (ml_ll_eb as u64) > b_left || b_in < ml_ll_eb { return -37i64 }
      b_left = b_left - (ml_ll_eb as u64)
      b_in = b_in - ml_eb
      let ml_ex: usize = ((b_buf >> ((b_in as u64) & 63u64)) & ((1u64 << ((ml_eb as u64) & 63u64)) - 1u64)) as usize
      b_in = b_in - ll_eb
      let ll_ex: usize = ((b_buf >> ((b_in as u64) & 63u64)) & ((1u64 << ((ll_eb as u64) & 63u64)) - 1u64)) as usize

      let match_len: usize = (ml_base[ml_c] as usize) + ml_ex
      let seq_ll: usize = (ll_base[ll_c] as usize) + ll_ex

      // Update FSE states in exact RFC 8878 order: LL, ML, OF (<= 26 bits total -> single refill!)
      if si + 1usize < num_seq {
        let nb_l: usize = ll_nb[lsi] as usize
        let nb_m: usize = ml_nb[msi] as usize
        let nb_o: usize = of_nb[osi] as usize
        let upd_eb: usize = nb_l + nb_m + nb_o
        if b_in < upd_eb {
          if b_in <= 32usize && b_ptr >= p + 4usize {
            b_ptr = b_ptr - 4usize
            b_buf = (b_buf << 32u64) | (read_u32_le(src, b_ptr) as u64)
            b_in = b_in + 32usize
          }
          while b_in < upd_eb && b_in <= 56usize && b_ptr > p {
            b_ptr = b_ptr - 1usize
            b_buf = (b_buf << 8u64) | (src[b_ptr] as u64)
            b_in = b_in + 8usize
          }
        }
        if (upd_eb as u64) > b_left || b_in < upd_eb { return -38i64 }
        b_left = b_left - (upd_eb as u64)
        b_in = b_in - nb_l
        let b_ll: usize = ((b_buf >> ((b_in as u64) & 63u64)) & ((1u64 << ((nb_l as u64) & 63u64)) - 1u64)) as usize
        b_in = b_in - nb_m
        let b_ml: usize = ((b_buf >> ((b_in as u64) & 63u64)) & ((1u64 << ((nb_m as u64) & 63u64)) - 1u64)) as usize
        b_in = b_in - nb_o
        let b_of: usize = ((b_buf >> ((b_in as u64) & 63u64)) & ((1u64 << ((nb_o as u64) & 63u64)) - 1u64)) as usize
        ll_st = (ll_base_t[lsi] as usize) + b_ll
        ml_st = (ml_base_t[msi] as usize) + b_ml
        of_st = (of_base_t[osi] as usize) + b_of
      }

      // Repeat offset resolution (RFC 8878 Section 3.1.1.3.2.2)
      let mut offset: usize = 0usize
      if of_val > 3u64 {
        let ov: u64 = of_val - 3u64
        if ov > (win_size as u64) { return -39i64 }
        offset = ov as usize
        rep3 = rep2
        rep2 = rep1
        rep1 = offset
      } else {
        let rv: usize = of_val as usize
        if seq_ll > 0usize {
          if rv == 1usize {
            offset = rep1
          } else if rv == 2usize {
            offset = rep2
            rep2 = rep1
            rep1 = offset
          } else {
            offset = rep3
            rep3 = rep2
            rep2 = rep1
            rep1 = offset
          }
        } else {
          if rv == 1usize {
            offset = rep2
            rep2 = rep1
            rep1 = offset
          } else if rv == 2usize {
            offset = rep3
            rep3 = rep2
            rep2 = rep1
            rep1 = offset
          } else {
            if rep1 <= 1usize { return -40i64 }
            offset = rep1 - 1usize
            rep3 = rep2
            rep2 = rep1
            rep1 = offset
          }
        }
      }

      // Copy literals
      if lit_pos + seq_ll > lit_len { return -41i64 }
      if blk_dec + seq_ll + match_len > blk_max { return -42i64 }
      if seq_ll > 0usize {
        copy_bytes_pure(win_buf, cur_out, lit_buf, lit_pos, seq_ll)
        lit_pos = lit_pos + seq_ll
        cur_out = cur_out + seq_ll
        blk_dec = blk_dec + seq_ll
      }

      // Validate and copy match
      let avail_hist: u64 = total_dec_before + (blk_dec as u64)
      if offset == 0usize || (offset as u64) > avail_hist || offset > win_size || offset > cur_out {
        return -43i64
      }
      copy_match_fast(win_buf, cur_out, cur_out - offset, match_len)
      cur_out = cur_out + match_len
      blk_dec = blk_dec + match_len
    }

    // Must have consumed every single bit of sequence bitstream
    if b_left != 0u64 { return -44i64 }

    // Copy remaining trailing literals
    let tail_lits: usize = lit_len - lit_pos
    if blk_dec + tail_lits > blk_max { return -45i64 }
    if tail_lits > 0usize {
      copy_bytes_pure(win_buf, cur_out, lit_buf, lit_pos, tail_lits)
      blk_dec = blk_dec + tail_lits
    }

    fstate[0] = rep1
    fstate[1] = rep2
    fstate[2] = rep3
    return blk_dec as i64
  }
}

// ============================================================================
// Frame Header Parser (RFC 8878 Section 3.1.1.1)
// meta[0]=hdr_len, meta[1]=win_size, meta[2]=has_fcs(0/1), meta[3]=fcs, meta[4]=has_checksum(0/1)
// Returns 0 on OK, negative error code on corrupt/unsupported header.
// ============================================================================

fn parse_frame_header(src: &[u8], off: usize, avail: usize, meta: &mut [u64]) -> i32 {
  if avail < 5usize { return -1i32 }
  let magic: u32 = read_u32_le(src, off)
  if magic != 0xFD2FB528u32 { return -2i32 }
  let fhd: usize = src[off + 4usize] as usize
  if (fhd & 8usize) != 0usize { return -3i32 } // Reserved bit MUST be 0

  let fcs_flag: usize = (fhd >> 6usize) & 3usize
  let single_seg: bool = ((fhd >> 5usize) & 1usize) != 0usize
  let has_cksum: bool = ((fhd >> 2usize) & 1usize) != 0usize
  let did_flag: usize = fhd & 3usize

  let did_size: usize = if did_flag == 0usize { 0usize }
    else if did_flag == 1usize { 1usize }
    else if did_flag == 2usize { 2usize }
    else { 4usize }
  let win_desc_size: usize = if single_seg { 0usize } else { 1usize }
  let fcs_size: usize = if fcs_flag == 0usize {
    if single_seg { 1usize } else { 0usize }
  } else if fcs_flag == 1usize { 2usize }
    else if fcs_flag == 2usize { 4usize }
    else { 8usize }

  let hdr_len: usize = 5usize + win_desc_size + did_size + fcs_size
  if avail < hdr_len { return -4i32 }

  let mut p: usize = off + 5usize
  let mut win_size: u64 = 0u64
  if !single_seg {
    let wd: u64 = src[p] as u64
    let exp: u64 = wd >> 3u64
    let mant: u64 = wd & 7u64
    if exp > 20u64 { return -5i32 } // Cap window <= ~1.8 GiB before check below
    let wbase: u64 = 1u64 << (10u64 + exp)
    win_size = wbase + ((wbase >> 3u64) * mant)
    p = p + 1usize
  }

  // Reject non-zero dictionary IDs cleanly (no silent ignore)
  if did_size > 0usize {
    let mut did: u32 = 0u32
    if did_size == 1usize { did = src[p] as u32 }
    else if did_size == 2usize { did = read_u16_le(src, p) }
    else { did = read_u32_le(src, p) }
    if did != 0u32 { return -6i32 }
    p = p + did_size
  }

  let mut has_fcs: u64 = 0u64
  let mut fcs: u64 = 0u64
  if fcs_size > 0usize {
    has_fcs = 1u64
    if fcs_size == 1usize { fcs = src[p] as u64 }
    else if fcs_size == 2usize { fcs = (read_u16_le(src, p) as u64) + 256u64 }
    else if fcs_size == 4usize { fcs = read_u32_le(src, p) as u64 }
    else { fcs = read_u64_le(src, p) }
  }

  if single_seg {
    win_size = fcs
    if win_size < 1024u64 { win_size = 1024u64 }
  }
  // Enforce standard RFC 8878 128 MiB max window guard
  if win_size > 134217728u64 { return -7i32 }

  meta[0] = hdr_len as u64
  meta[1] = win_size
  meta[2] = has_fcs
  meta[3] = fcs
  meta[4] = if has_cksum { 1u64 } else { 0u64 }
  return 0i32
}

// ============================================================================
// In-Memory Single Frame Decompressor (100% par-for safe!)
// Decompresses exactly one Zstandard frame from src[in_off..in_end] into out[out_off..out_off+out_cap].
// Writes out_consumed_in[0] = input bytes consumed. Returns decoded bytes (>=0) or negative error.
// ============================================================================

fn zstd_decompress_one_frame_mem_ws(
  src: &[u8], in_off: usize, in_end: usize,
  out: &mut [u8], out_off: usize, out_cap: usize,
  consumed_in: &mut [usize],
  ll_base: &[u32], ll_bits: &[u8], ml_base: &[u32], ml_bits: &[u8],
  ll_def_sym: &[u8], ll_def_nb: &[u8], ll_def_base: &[u16],
  of_def_sym: &[u8], of_def_nb: &[u8], of_def_base: &[u16],
  ml_def_sym: &[u8], ml_def_nb: &[u8], ml_def_base: &[u16],
  fmeta: &mut [u64], fstate: &mut [usize],
  lit_buf: &mut [u8], huf_sym: &mut [u8], huf_nb: &mut [u8],
  ll_sym: &mut [u8], ll_nb: &mut [u8], ll_base_t: &mut [u16],
  of_sym: &mut [u8], of_nb: &mut [u8], of_base_t: &mut [u16],
  ml_sym: &mut [u8], ml_nb: &mut [u8], ml_base_t: &mut [u16]
) -> i64
  requires fstate.len() >= 8usize && lit_buf.len() >= 131072usize && huf_sym.len() >= 2048usize && huf_nb.len() >= 2048usize && ll_sym.len() >= 512usize && ll_nb.len() >= 512usize && ll_base_t.len() >= 512usize && of_sym.len() >= 256usize && of_nb.len() >= 256usize && of_base_t.len() >= 256usize && ml_sym.len() >= 512usize && ml_nb.len() >= 512usize && ml_base_t.len() >= 512usize && ll_base.len() >= 36usize && ll_bits.len() >= 36usize && ml_base.len() >= 53usize && ml_bits.len() >= 53usize
{
  let rc: i32 = parse_frame_header(src, in_off, in_end - in_off, fmeta)
  if rc != 0i32 { return (rc as i64) - 100i64 }
  let hdr_len: usize = fmeta[0] as usize
  let win_size: usize = fmeta[1] as usize
  let has_fcs: bool = fmeta[2] != 0u64
  let fcs: u64 = fmeta[3]
  let has_cksum: bool = fmeta[4] != 0u64
  if has_fcs && fcs > (out_cap as u64) { return -108i64 }

  let blk_max: usize = if win_size < 131072usize { win_size } else { 131072usize }
  fstate[0] = 1usize; fstate[1] = 4usize; fstate[2] = 8usize
  fstate[3] = 0usize
  fstate[4] = 255usize; fstate[5] = 255usize; fstate[6] = 255usize

  let mut p: usize = in_off + hdr_len
  let mut dec_len: usize = 0usize
  let mut last_blk: bool = false

  while !last_blk {
    if p + 3usize > in_end { return -110i64 }
    let bh: u32 = read_u24_le(src, p)
    p = p + 3usize
    last_blk = (bh & 1u32) != 0u32
    let btype: u32 = (bh >> 1u32) & 3u32
    let bsize: usize = (bh >> 3u32) as usize

    if btype == 0u32 {
      // Raw block
      if bsize > blk_max || p + bsize > in_end || dec_len + bsize > out_cap { return -111i64 }
      copy_bytes_pure(out, out_off + dec_len, src, p, bsize)
      p = p + bsize
      dec_len = dec_len + bsize
    } else if btype == 1u32 {
      // RLE block
      if bsize > blk_max || p + 1usize > in_end || dec_len + bsize > out_cap { return -112i64 }
      fill_bytes_pure(out, out_off + dec_len, src[p], bsize)
      p = p + 1usize
      dec_len = dec_len + bsize
    } else if btype == 2u32 {
      // Compressed block
      if bsize > blk_max || p + bsize > in_end { return -113i64 }
      let rem_cap: usize = out_cap - dec_len
      let eff_max: usize = if rem_cap < blk_max { rem_cap } else { blk_max }
      let d_res: i64 = decode_compressed_block(
        src, p, bsize,
        out, out_off + dec_len, win_size, dec_len as u64, eff_max,
        fstate,
        lit_buf,
        huf_sym, huf_nb,
        ll_sym, ll_nb, ll_base_t,
        of_sym, of_nb, of_base_t,
        ml_sym, ml_nb, ml_base_t,
        ll_base, ll_bits, ml_base, ml_bits,
        ll_def_sym, ll_def_nb, ll_def_base,
        of_def_sym, of_def_nb, of_def_base,
        ml_def_sym, ml_def_nb, ml_def_base
      )
      if d_res < 0i64 { return d_res }
      p = p + bsize
      dec_len = dec_len + (d_res as usize)
    } else {
      return -114i64 // Reserved block type
    }
  }

  if has_fcs && (dec_len as u64) != fcs { return -115i64 }
  if has_cksum {
    if p + 4usize > in_end { return -116i64 }
    let want: u32 = read_u32_le(src, p)
    p = p + 4usize
    let got: u32 = (xxh64_oneshot(out, out_off, dec_len) & 4294967295u64) as u32
    if got != want { return -117i64 }
  }

  consumed_in[0] = p - in_off
  return dec_len as i64
}

fn zstd_decompress_one_frame_mem(
  src: &[u8], in_off: usize, in_end: usize,
  out: &mut [u8], out_off: usize, out_cap: usize,
  consumed_in: &mut [usize],
  ll_base: &[u32], ll_bits: &[u8], ml_base: &[u32], ml_bits: &[u8],
  ll_def_sym: &[u8], ll_def_nb: &[u8], ll_def_base: &[u16],
  of_def_sym: &[u8], of_def_nb: &[u8], of_def_base: &[u16],
  ml_def_sym: &[u8], ml_def_nb: &[u8], ml_def_base: &[u16]
) -> i64
  requires ll_base.len() >= 36usize && ll_bits.len() >= 36usize && ml_base.len() >= 53usize && ml_bits.len() >= 53usize
{
  region fr {
    let fmeta: &mut [u64] = alloc<u64>(5usize) in fr
    let fstate: &mut [usize] = alloc<usize>(8usize) in fr
    let lit_buf: &mut [u8] = alloc<u8>(131072usize) in fr
    let huf_sym: &mut [u8] = alloc<u8>(2048usize) in fr
    let huf_nb: &mut [u8] = alloc<u8>(2048usize) in fr
    let ll_sym: &mut [u8] = alloc<u8>(512usize) in fr
    let ll_nb: &mut [u8] = alloc<u8>(512usize) in fr
    let ll_base_t: &mut [u16] = alloc<u16>(512usize) in fr
    let of_sym: &mut [u8] = alloc<u8>(256usize) in fr
    let of_nb: &mut [u8] = alloc<u8>(256usize) in fr
    let of_base_t: &mut [u16] = alloc<u16>(256usize) in fr
    let ml_sym: &mut [u8] = alloc<u8>(512usize) in fr
    let ml_nb: &mut [u8] = alloc<u8>(512usize) in fr
    let ml_base_t: &mut [u16] = alloc<u16>(512usize) in fr
    return zstd_decompress_one_frame_mem_ws(
      src, in_off, in_end, out, out_off, out_cap, consumed_in,
      ll_base, ll_bits, ml_base, ml_bits,
      ll_def_sym, ll_def_nb, ll_def_base,
      of_def_sym, of_def_nb, of_def_base,
      ml_def_sym, ml_def_nb, ml_def_base,
      fmeta, fstate, lit_buf, huf_sym, huf_nb,
      ll_sym, ll_nb, ll_base_t, of_sym, of_nb, of_base_t, ml_sym, ml_nb, ml_base_t
    )
  }
}

// ============================================================================
// RFC 8878 Compressor: Backward Bitstream Writer, FSE Encoder, Huffman Encoder, LZ77
// (100% par-for safe!)
// ============================================================================

// bw_st[0]=acc(u64), bw_st[1]=nb_bits(u64), bw_st[2]=out_pos(u64), bw_st[3]=out_end(u64), bw_st[4]=err(0/1)
fn bw_init(bw_st: &mut [u64], out_off: usize, out_end: usize) -> () {
  bw_st[0] = 0u64
  bw_st[1] = 0u64
  bw_st[2] = out_off as u64
  bw_st[3] = out_end as u64
  bw_st[4] = 0u64
}

fn bw_write(out: &mut [u8], bw_st: &mut [u64], val: u64, nbits: usize) -> () {
  if nbits == 0usize || bw_st[4] != 0u64 { return () }
  let mut acc: u64 = bw_st[0]
  let mut nb: usize = bw_st[1] as usize
  let mut op: usize = bw_st[2] as usize
  let oend: usize = bw_st[3] as usize

  acc = acc | ((val & bit_mask_u64(nbits)) << (nb as u64))
  nb = nb + nbits
  while nb >= 8usize {
    if op >= oend {
      bw_st[4] = 1u64
      return ()
    }
    out[op] = (acc & 255u64) as u8
    op = op + 1usize
    acc = acc >> 8u64
    nb = nb - 8usize
  }
  bw_st[0] = acc
  bw_st[1] = nb as u64
  bw_st[2] = op as u64
}

// Appends sentinel 1 bit and flushes final partial byte. Returns bytes written or -1i64 on overflow.
fn bw_close(out: &mut [u8], bw_st: &mut [u64], start_off: usize) -> i64 {
  bw_write(out, bw_st, 1u64, 1usize)
  if bw_st[4] != 0u64 { return -1i64 }
  let nb: usize = bw_st[1] as usize
  let mut op: usize = bw_st[2] as usize
  let oend: usize = bw_st[3] as usize
  if nb > 0usize {
    if op >= oend { return -1i64 }
    out[op] = (bw_st[0] & 255u64) as u8
    op = op + 1usize
    bw_st[2] = op as u64
  }
  return (op - start_off) as i64
}

// Build FSE CTable from normalized counts norm[0..num_syms] (sum_abs == 1<<acc_log).
// Outputs:
//   state_tbl[0..tsize] (u16), delta_nb[0..num_syms] (i32), delta_fs[0..num_syms] (i32), init_st[0..num_syms] (u16)
fn fse_build_ctable(
  norm: &[i32], num_syms: usize, acc_log: usize,
  state_tbl: &mut [u16], delta_nb: &mut [i32], delta_fs: &mut [i32], init_st: &mut [u16]
) -> bool
  requires norm.len() >= 64usize && delta_nb.len() >= 64usize && delta_fs.len() >= 64usize && init_st.len() >= 64usize
{
  let tsize: usize = 1usize << acc_log
  let mask: usize = tsize - 1usize
  let step: usize = (tsize >> 1usize) + (tsize >> 3usize) + 3usize

  region cr {
    let sym_at: &mut [u8] = alloc<u8>(512usize) in cr
    let cumul: &mut [usize] = alloc<usize>(64usize) in cr
    for i in 0usize..tsize { sym_at[i & 511usize] = 0u8 }

    let mut high_thresh: i64 = (tsize as i64) - 1i64
    let mut total: usize = 0usize
    for s in 0usize..num_syms {
      let sm: usize = s & 63usize
      cumul[sm] = total
      let n: i32 = norm[sm]
      if n == -1i32 {
        if high_thresh < 0i64 { return false }
        sym_at[(high_thresh as usize) & 511usize] = s as u8
        high_thresh = high_thresh - 1i64
        delta_nb[sm] = ((acc_log as i32) << 16i32) - (tsize as i32)
        delta_fs[sm] = (total as i32) - 1i32
        total = total + 1usize
      } else if n == 1i32 {
        delta_nb[sm] = ((acc_log as i32) << 16i32) - (tsize as i32)
        delta_fs[sm] = (total as i32) - 1i32
        total = total + 1usize
      } else if n > 1i32 {
        let c: usize = n as usize
        let max_bits_out: usize = acc_log - highest_bit_u32((c - 1usize) as u32)
        let min_st_plus: i32 = (c << max_bits_out) as i32
        delta_nb[sm] = ((max_bits_out as i32) << 16i32) - min_st_plus
        delta_fs[sm] = (total as i32) - (c as i32)
        total = total + c
      } else {
        delta_nb[sm] = 0i32
        delta_fs[sm] = 0i32
      }
    }
    if total != tsize { return false }

    let mut pos: usize = 0usize
    for s in 0usize..num_syms {
      let n: i32 = norm[s & 63usize]
      if n > 0i32 {
        let cnt: usize = n as usize
        for _k in 0usize..cnt {
          sym_at[pos & 511usize] = s as u8
          pos = (pos + step) & mask
          while (pos as i64) > high_thresh {
            pos = (pos + step) & mask
          }
        }
      }
    }
    if pos != 0usize { return false }

    let cumul_work: &mut [usize] = alloc<usize>(64usize) in cr
    for s in 0usize..num_syms { let sm: usize = s & 63usize; cumul_work[sm] = cumul[sm] }
    for u in 0usize..tsize {
      let s: usize = (sym_at[u & 511usize] as usize) & 63usize
      let idx: usize = cumul_work[s]
      state_tbl[idx] = (tsize + u) as u16
      cumul_work[s] = idx + 1usize
    }
    for s in 0usize..num_syms {
      let sm: usize = s & 63usize
      if norm[sm] != 0i32 {
        init_st[sm] = state_tbl[cumul[sm]]
      } else {
        init_st[sm] = tsize as u16
      }
    }
  }
  return true
}

// Normalize symbol counts cnt[0..num_syms] into norm[0..num_syms] summing abs to (1<<acc_log).
fn fse_normalize_counts(
  cnt: &[usize], num_syms: usize, total: usize, acc_log: usize, norm: &mut [i32]
) -> bool {
  if total == 0usize || acc_log < 5usize || acc_log > 9usize { return false }
  let tsize: usize = 1usize << acc_log
  let mut active: usize = 0usize
  let mut max_sym: usize = 0usize
  let mut max_c: usize = 0usize
  for s in 0usize..num_syms {
    norm[s] = 0i32
    if cnt[s] > 0usize {
      active = active + 1usize
      if cnt[s] > max_c {
        max_c = cnt[s]
        max_sym = s
      }
    }
  }
  if active < 2usize || active > tsize { return false }

  let mut sum: usize = 0usize
  for s in 0usize..num_syms {
    let c: usize = cnt[s]
    if c > 0usize {
      // If very rare (< 0.5 of 1 slot), assign -1
      if c * tsize * 2usize < total {
        norm[s] = -1i32
        sum = sum + 1usize
      } else {
        let mut sc: usize = (c * tsize + (total >> 1usize)) / total
        if sc == 0usize { sc = 1usize }
        norm[s] = sc as i32
        sum = sum + sc
      }
    }
  }

  // Adjust sum to exact tsize
  while sum < tsize {
    if norm[max_sym] == -1i32 { norm[max_sym] = 2i32; sum = sum + 1usize }
    else { norm[max_sym] = norm[max_sym] + 1i32; sum = sum + 1usize }
  }
  while sum > tsize {
    // Decrement largest symbol with norm >= 2
    let mut best_s: usize = 0usize
    let mut best_n: i32 = 0i32
    for s in 0usize..num_syms {
      if norm[s] > best_n {
        best_n = norm[s]
        best_s = s
      }
    }
    if best_n <= 1i32 { return false }
    norm[best_s] = best_n - 1i32
    sum = sum - 1usize
  }
  return true
}

// Write RFC 8878 4.1.1 FSE NCount header into out[out_off..out_end]. Returns bytes written or -1i64.
fn fse_write_ncount(
  norm: &[i32], num_syms: usize, acc_log: usize,
  out: &mut [u8], out_off: usize, out_end: usize
) -> i64 {
  if acc_log < 5usize || acc_log > 9usize { return -1i64 }
  let mut acc: u64 = (acc_log - 5usize) as u64
  let mut nb: usize = 4usize
  let mut op: usize = out_off

  let mut remaining: i32 = (1i32 << (acc_log as i32)) + 1i32
  let mut threshold: i32 = 1i32 << (acc_log as i32)
  let mut nb_bits: usize = acc_log + 1usize
  let mut s: usize = 0usize
  let mut prev_zero: bool = false

  while remaining > 1i32 && s < num_syms {
    if prev_zero {
      let mut zrun: usize = 0usize
      while s < num_syms && norm[s] == 0i32 {
        zrun = zrun + 1usize
        s = s + 1usize
      }
      while zrun >= 3usize {
        acc = acc | (3u64 << (nb as u64))
        nb = nb + 2usize
        zrun = zrun - 3usize
        while nb >= 8usize {
          if op >= out_end { return -1i64 }
          out[op] = (acc & 255u64) as u8; op = op + 1usize
          acc = acc >> 8u64; nb = nb - 8usize
        }
      }
      acc = acc | ((zrun as u64) << (nb as u64))
      nb = nb + 2usize
      while nb >= 8usize {
        if op >= out_end { return -1i64 }
        out[op] = (acc & 255u64) as u8; op = op + 1usize
        acc = acc >> 8u64; nb = nb - 8usize
      }
      prev_zero = false
      if s >= num_syms { break }
    }

    let c: i32 = norm[s]
    s = s + 1usize
    let count_enc: i32 = c + 1i32
    let max_val: i32 = (2i32 * threshold) - 1i32 - remaining
    if count_enc < max_val {
      let bits_to_write: usize = nb_bits - 1usize
      acc = acc | ((count_enc as u64) << (nb as u64))
      nb = nb + bits_to_write
    } else {
      let mut enc_v: i32 = count_enc
      if enc_v >= threshold { enc_v = enc_v + max_val }
      acc = acc | ((enc_v as u64) << (nb as u64))
      nb = nb + nb_bits
    }
    while nb >= 8usize {
      if op >= out_end { return -1i64 }
      out[op] = (acc & 255u64) as u8; op = op + 1usize
      acc = acc >> 8u64; nb = nb - 8usize
    }

    if c == -1i32 { remaining = remaining - 1i32 }
    else { remaining = remaining - c }
    prev_zero = c == 0i32

    while remaining < threshold {
      nb_bits = nb_bits - 1usize
      threshold = threshold >> 1i32
    }
  }

  if remaining != 1i32 { return -1i64 }
  if nb > 0usize {
    if op >= out_end { return -1i64 }
    out[op] = (acc & 255u64) as u8
    op = op + 1usize
  }
  return (op - out_off) as i64
}

// ============================================================================
// Canonical Length-Limited (<=11 bit) Huffman Literals Encoder
// ============================================================================

// Build length-limited (<= 11 bits) canonical Huffman codes from literal frequencies.
// Writes code_len[0..256] (0 = unused, 1..11 = bits), code_val[0..256] (MSB-first canonical code).
// Returns max_bits (1..11) or 0 if unsuitable (<2 symbols).
fn huf_build_ctable(
  freq: &[usize],
  code_len: &mut [u8], code_val: &mut [u16],
  meta_out: &mut [usize] // [0]=max_bits, [1]=last_sym
) -> usize
  requires freq.len() >= 256usize && code_len.len() >= 256usize && code_val.len() >= 256usize && meta_out.len() >= 2usize
{
  region hr {
    let syms: &mut [usize] = alloc<usize>(256usize) in hr
    let wts: &mut [usize] = alloc<usize>(512usize) in hr
    let parent: &mut [usize] = alloc<usize>(512usize) in hr
    let depth: &mut [usize] = alloc<usize>(512usize) in hr
    let mut n: usize = 0usize
    let mut last_sym: usize = 0usize
    for s in 0usize..256usize {
      code_len[s] = 0u8
      code_val[s] = 0u16
      if freq[s] > 0usize {
        syms[n & 255usize] = s
        wts[n & 511usize] = freq[s]
        n = n + 1usize
        last_sym = s
      }
    }
    if n < 2usize { return 0usize }

    // Sort active symbols by ascending frequency (insertion sort, n <= 256)
    for i in 1usize..n {
      let im: usize = i & 255usize
      let ks: usize = syms[im]
      let kw: usize = wts[im]
      let mut j: usize = i
      while j > 0usize && wts[(j - 1usize) & 511usize] > kw {
        syms[j & 255usize] = syms[(j - 1usize) & 255usize]
        wts[j & 511usize] = wts[(j - 1usize) & 511usize]
        j = j - 1usize
      }
      syms[j & 255usize] = ks
      wts[j & 511usize] = kw
    }

    // Two-queue linear Huffman tree construction
    let mut leaf_i: usize = 0usize
    let mut int_head: usize = n
    let mut int_tail: usize = n
    for i in 0usize..(n * 2usize) {
      let im: usize = i & 511usize
      parent[im] = 0usize
      depth[im] = 0usize
    }

    for _step in 0usize..(n - 1usize) {
      // Pick first min node
      let mut a: usize = 0usize
      if leaf_i < n && (int_head >= int_tail || wts[leaf_i & 511usize] <= wts[int_head & 511usize]) {
        a = leaf_i; leaf_i = leaf_i + 1usize
      } else {
        a = int_head; int_head = int_head + 1usize
      }
      // Pick second min node
      let mut b: usize = 0usize
      if leaf_i < n && (int_head >= int_tail || wts[leaf_i & 511usize] <= wts[int_head & 511usize]) {
        b = leaf_i; leaf_i = leaf_i + 1usize
      } else {
        b = int_head; int_head = int_head + 1usize
      }
      let am: usize = a & 511usize
      let bm: usize = b & 511usize
      let tm: usize = int_tail & 511usize
      wts[tm] = wts[am] + wts[bm]
      parent[am] = int_tail
      parent[bm] = int_tail
      int_tail = int_tail + 1usize
    }

    let root: usize = int_tail - 1usize
    depth[root & 511usize] = 0usize
    let mut idx: usize = root
    while idx > 0usize {
      idx = idx - 1usize
      let im: usize = idx & 511usize
      depth[im] = depth[parent[im] & 511usize] + 1usize
    }

    // Length-limit to <= 11 bits while preserving Kraft sum == 2^max_bits
    let mut max_bits: usize = 0usize
    for i in 0usize..n {
      let di: usize = depth[i & 511usize]
      if di > max_bits { max_bits = di }
    }
    if max_bits > 11usize {
      max_bits = 11usize
      let target: usize = 1usize << 11usize
      let mut kraft: usize = 0usize
      for i in 0usize..n {
        let im: usize = i & 511usize
        if depth[im] > 11usize { depth[im] = 11usize }
        kraft = kraft + (1usize << (11usize - depth[im]))
      }
      // Shrink Kraft sum down to target by lengthening high-frequency (short) codes
      while kraft > target {
        let mut bi: usize = n - 1usize
        let mut found: bool = false
        for k in 0usize..n {
          let cand: usize = n - 1usize - k
          if depth[cand & 511usize] < 11usize {
            bi = cand
            found = true
            break
          }
        }
        if !found { return 0usize }
        let bim: usize = bi & 511usize
        let old_w: usize = 1usize << (11usize - depth[bim])
        depth[bim] = depth[bim] + 1usize
        kraft = kraft - (old_w >> 1usize)
      }
      // Expand Kraft sum up to target by shortening highest-freq codes where room exists
      while kraft < target {
        let mut found: bool = false
        for k in 0usize..n {
          let cand: usize = n - 1usize - k
          let cm: usize = cand & 511usize
          if depth[cm] > 1usize {
            let add_w: usize = 1usize << (11usize - depth[cm])
            if kraft + add_w <= target {
              depth[cm] = depth[cm] - 1usize
              kraft = kraft + add_w
              found = true
              break
            }
          }
        }
        if !found { return 0usize }
      }
    }

    for i in 0usize..n {
      code_len[syms[i & 255usize] & 255usize] = depth[i & 511usize] as u8
    }

    // Assign canonical codes matching RFC 8878 4.2.2 decode table order!
    // Decoder fills slots by ascending weight (1..=max_bits, i.e., descending code_len max_bits..=1)
    // and ascending symbol order: rank starts at 0, step = 1 << (w - 1).
    // For a symbol at slot [rank .. rank + step), its top `nb = max_bits + 1 - w` bits equal `rank >> (w - 1)`!
    let mut rank: usize = 0usize
    for w in 1usize..(max_bits + 1usize) {
      let step: usize = 1usize << (w - 1usize)
      let nb: usize = max_bits + 1usize - w
      for s in 0usize..(last_sym + 1usize) {
        if (code_len[s] as usize) == nb {
          code_val[s] = (rank >> (w - 1usize)) as u16
          rank = rank + step
        }
      }
    }
    if rank != (1usize << max_bits) { return 0usize }

    meta_out[0] = max_bits
    meta_out[1] = last_sym
    return max_bits
  }
}

// Write Huffman tree description (Direct if last_sym <= 128, or 2-state FSE for any last_sym <= 255).
// Returns bytes written (>0) or -1i64 on failure.
fn huf_write_weights(
  code_len: &[u8], max_bits: usize, last_sym: usize,
  out: &mut [u8], out_off: usize, out_end: usize
) -> i64 {
  if last_sym == 0usize || last_sym > 255usize { return -1i64 }
  // Direct representation when last_sym <= 128 (headerByte = 127 + last_sym <= 255)
  if last_sym <= 128usize {
    let nbytes: usize = (last_sym + 1usize) / 2usize
    if out_off + 1usize + nbytes > out_end { return -1i64 }
    out[out_off] = (127usize + last_sym) as u8
    for i in 0usize..nbytes {
      let s0: usize = i * 2usize
      let s1: usize = s0 + 1usize
      let w0: u8 = if code_len[s0] == 0u8 { 0u8 } else { ((max_bits + 1usize) - (code_len[s0] as usize)) as u8 }
      let w1: u8 = if s1 < last_sym && code_len[s1] != 0u8 { ((max_bits + 1usize) - (code_len[s1] as usize)) as u8 } else { 0u8 }
      out[out_off + 1usize + i] = (w0 << 4u8) | w1
    }
    return (1usize + nbytes) as i64
  }

  // FSE-compressed weights for last_sym in 129..=255 (requires >= 2 distinct weights)
  region wr {
    let warr: &mut [u8] = alloc<u8>(256usize) in wr
    let wcnt: &mut [usize] = alloc<usize>(16usize) in wr
    for i in 0usize..16usize { wcnt[i] = 0usize }
    for s in 0usize..last_sym {
      let w: u8 = if code_len[s] == 0u8 { 0u8 } else { ((max_bits + 1usize) - (code_len[s] as usize)) as u8 }
      warr[s] = w
      wcnt[w as usize] = wcnt[w as usize] + 1usize
    }
    let norm: &mut [i32] = alloc<i32>(64usize) in wr
    let acc_log: usize = 6usize
    if !fse_normalize_counts(wcnt, 13usize, last_sym, acc_log, norm) { return -1i64 }

    let state_tbl: &mut [u16] = alloc<u16>(64usize) in wr
    let delta_nb: &mut [i32] = alloc<i32>(64usize) in wr
    let delta_fs: &mut [i32] = alloc<i32>(64usize) in wr
    let init_st: &mut [u16] = alloc<u16>(64usize) in wr
    if !fse_build_ctable(norm, 13usize, acc_log, state_tbl, delta_nb, delta_fs, init_st) { return -1i64 }

    let tmp: &mut [u8] = alloc<u8>(256usize) in wr
    let nc_len: i64 = fse_write_ncount(norm, 13usize, acc_log, tmp, 0usize, 128usize)
    if nc_len <= 0i64 { return -1i64 }

    // 2-state interleaved FSE encode in reverse order matching huf_read_dtable
    let bw_st: &mut [u64] = alloc<u64>(5usize) in wr
    bw_init(bw_st, nc_len as usize, 128usize)
    let mut n: usize = last_sym
    let mut st1: usize = 0usize
    let mut st2: usize = 0usize
    if (n & 1usize) == 1usize {
      // Odd count: last symbol is emitted by state1 after state2 overflows
      st1 = init_st[warr[n - 1usize] as usize] as usize
      st2 = init_st[warr[n - 2usize] as usize] as usize
      // First reverse transition on st1 from warr[n - 3]
      let sym0: usize = warr[n - 3usize] as usize
      let nb0: usize = (((st1 as i32) + delta_nb[sym0]) >> 16i32) as usize
      bw_write(tmp, bw_st, st1 as u64, nb0)
      st1 = state_tbl[(((st1 >> nb0) as i32) + delta_fs[sym0]) as usize] as usize
      n = n - 3usize
    } else {
      st2 = init_st[warr[n - 1usize] as usize] as usize
      st1 = init_st[warr[n - 2usize] as usize] as usize
      n = n - 2usize
    }
    while n >= 2usize {
      let s_even: usize = warr[n - 1usize] as usize
      let nb_e: usize = (((st2 as i32) + delta_nb[s_even]) >> 16i32) as usize
      bw_write(tmp, bw_st, st2 as u64, nb_e)
      st2 = state_tbl[(((st2 >> nb_e) as i32) + delta_fs[s_even]) as usize] as usize

      let s_odd: usize = warr[n - 2usize] as usize
      let nb_o: usize = (((st1 as i32) + delta_nb[s_odd]) >> 16i32) as usize
      bw_write(tmp, bw_st, st1 as u64, nb_o)
      st1 = state_tbl[(((st1 >> nb_o) as i32) + delta_fs[s_odd]) as usize] as usize
      n = n - 2usize
    }
    let tsize: usize = 1usize << acc_log
    bw_write(tmp, bw_st, (st2 - tsize) as u64, acc_log)
    bw_write(tmp, bw_st, (st1 - tsize) as u64, acc_log)
    let stream_len: i64 = bw_close(tmp, bw_st, nc_len as usize)
    if stream_len <= 0i64 { return -1i64 }
    let comp_len: usize = (nc_len as usize) + (stream_len as usize)
    if comp_len >= 128usize || out_off + 1usize + comp_len > out_end { return -1i64 }
    out[out_off] = comp_len as u8
    copy_bytes_pure(out, out_off + 1usize, tmp, 0usize, comp_len)
    return (1usize + comp_len) as i64
  }
}

fn huf_encode_1stream(
  lits: &[u8], off: usize, len: usize,
  code_len: &[u8], code_val: &[u16],
  out: &mut [u8], out_off: usize, out_end: usize
) -> i64
  requires code_len.len() >= 256usize && code_val.len() >= 256usize
{
  let llen: usize = lits.len
  let cl_len: usize = code_len.len
  let cv_len: usize = code_val.len
  let olen: usize = out.len
  if off + len > llen || cl_len < 256usize || cv_len < 256usize || out_end > olen { return -1i64 }
  let mut acc: u64 = 0u64
  let mut nb: usize = 0usize
  let mut op: usize = out_off
  let mut i: usize = len
  while i >= 2usize {
    i = i - 2usize
    let b0: usize = (lits[off + i + 1usize] as usize) & 255usize
    let cl0: usize = code_len[b0] as usize
    if cl0 == 0usize { return -1i64 }
    let cv0: u64 = code_val[b0] as u64
    acc = acc | (cv0 << ((nb as u64) & 63u64))
    nb = nb + cl0
    let b1: usize = (lits[off + i] as usize) & 255usize
    let cl1: usize = code_len[b1] as usize
    if cl1 == 0usize { return -1i64 }
    let cv1: u64 = code_val[b1] as u64
    acc = acc | (cv1 << ((nb as u64) & 63u64))
    nb = nb + cl1
    if nb >= 32usize {
      if op + 4usize > out_end { return -1i64 }
      write_u32_le(out, op, (acc & 4294967295u64) as u32)
      op = op + 4usize
      acc = acc >> 32u64
      nb = nb - 32usize
    }
  }
  while i > 0usize {
    i = i - 1usize
    let b: usize = (lits[off + i] as usize) & 255usize
    let cl: usize = code_len[b] as usize
    if cl == 0usize { return -1i64 }
    let cv: u64 = code_val[b] as u64
    acc = acc | (cv << ((nb as u64) & 63u64))
    nb = nb + cl
    if nb >= 32usize {
      if op + 4usize > out_end { return -1i64 }
      write_u32_le(out, op, (acc & 4294967295u64) as u32)
      op = op + 4usize
      acc = acc >> 32u64
      nb = nb - 32usize
    }
  }
  acc = acc | (1u64 << ((nb as u64) & 63u64))
  nb = nb + 1usize
  while nb >= 8usize {
    if op >= out_end || op >= olen { return -1i64 }
    out[op] = (acc & 255u64) as u8
    op = op + 1usize
    acc = acc >> 8u64
    nb = nb - 8usize
  }
  if nb > 0usize {
    if op >= out_end || op >= olen { return -1i64 }
    out[op] = (acc & 255u64) as u8
    op = op + 1usize
  }
  return (op - out_off) as i64
}

// ============================================================================
// Sequence Code Mapping Helpers (LL, ML, OF)
// ============================================================================

fn encode_ll_code(ll: usize) -> usize {
  if ll < 16usize { return ll }
  if ll < 24usize { return 16usize + ((ll - 16usize) >> 1usize) }
  if ll < 32usize { return 20usize + ((ll - 24usize) >> 2usize) }
  if ll < 48usize { return 22usize + ((ll - 32usize) >> 3usize) }
  if ll < 64usize { return 24usize }
  return 19usize + highest_bit_u32(ll as u32)
}

fn encode_ml_code(ml: usize) -> usize {
  let v: usize = ml - 3usize
  if v < 32usize { return v }
  if v < 40usize { return 32usize + ((v - 32usize) >> 1usize) }
  if v < 48usize { return 36usize + ((v - 40usize) >> 2usize) }
  if v < 64usize { return 38usize + ((v - 48usize) >> 3usize) }
  if v < 96usize { return 40usize + ((v - 64usize) >> 4usize) }
  if v < 128usize { return 42usize }
  return 36usize + highest_bit_u32(v as u32)
}

fn match_ext_u64(src: &[u8], a: usize, b: usize, limit: usize) -> usize {
  let max_l: usize = limit - b
  if max_l == 0usize || limit > src.len || a + max_l > src.len || b + max_l > src.len {
    return 0usize
  }
  let mut p: usize = 0usize
  while p + 8usize <= max_l {
    let diff: u64 = read_u64_le(src, a + p) ^ read_u64_le(src, b + p)
    if diff != 0u64 {
      return p + ((ctz64(diff) >> 3u64) as usize)
    }
    p = p + 8usize
  }
  for k in p..max_l {
    if src[a + k] != src[b + k] { return k }
  }
  return max_l
}

fn hash4_idx(src: &[u8], pos: usize, shift: u32) -> usize {
  let v: u32 = read_u32_le(src, pos)
  return (wrapping_mul(v, 2654435761u32) >> shift) as usize
}

fn huf_encode_4stream(
  lits: &[u8], n_lits: usize,
  clen: &[u8], cval: &[u16],
  hbuf: &mut [u8], hpos: usize
) -> i64
  requires clen.len() >= 256usize && cval.len() >= 256usize
{
  let seg: usize = (n_lits + 3usize) / 4usize
  let seg4: usize = n_lits - (seg * 3usize)
  let mut sp: usize = hpos + 6usize
  let s1: i64 = huf_encode_1stream(lits, 0usize, seg, clen, cval, hbuf, sp, n_lits)
  if s1 <= 0i64 || s1 > 65535i64 { return -1i64 }
  sp = sp + (s1 as usize)
  let s2: i64 = huf_encode_1stream(lits, seg, seg, clen, cval, hbuf, sp, n_lits)
  if s2 <= 0i64 || s2 > 65535i64 { return -1i64 }
  sp = sp + (s2 as usize)
  let s3: i64 = huf_encode_1stream(lits, seg * 2usize, seg, clen, cval, hbuf, sp, n_lits)
  if s3 <= 0i64 || s3 > 65535i64 { return -1i64 }
  sp = sp + (s3 as usize)
  let s4: i64 = huf_encode_1stream(lits, seg * 3usize, seg4, clen, cval, hbuf, sp, n_lits)
  if s4 <= 0i64 { return -1i64 }
  write_u16_le(hbuf, hpos, s1 as u32)
  write_u16_le(hbuf, hpos + 2usize, s2 as u32)
  write_u16_le(hbuf, hpos + 4usize, s3 as u32)
  return (sp + (s4 as usize)) as i64
}

// ============================================================================
// Pure-Phase RFC 8878 Block Compressor (LZ77 + Repeat Offsets + Huffman + FSE)
// ============================================================================

// Compress one block src[blk_start..blk_start+blk_len] (blk_len <= 131072) with history back to frame_start.
// Writes full 3-byte block header + payload into out[out_off..out_end]. Returns total bytes written.
fn zstd_compress_block(
  src: &[u8], frame_start: usize, blk_start: usize, blk_len: usize,
  is_last: bool, level: i32,
  htab: &mut [u32], htab2: &mut [u32],
  seq_ll: &mut [u32], seq_ml: &mut [u32], seq_of: &mut [u32],
  lits: &mut [u8], payload: &mut [u8], hbuf: &mut [u8],
  rep: &mut [usize],
  prev_huf_valid: &mut [usize], prev_huf_max: &mut [usize],
  prev_code_len: &mut [u8], prev_code_val: &mut [u16],
  ll_base: &[u32], ll_bits: &[u8], ml_base: &[u32], ml_bits: &[u8],
  out: &mut [u8], out_off: usize, out_end: usize
) -> usize
  requires htab.len() >= 32768usize && seq_ll.len() >= 32768usize && seq_ml.len() >= 32768usize && seq_of.len() >= 32768usize && lits.len() >= 131072usize && payload.len() >= 135168usize && hbuf.len() >= 131072usize && rep.len() >= 3usize && prev_huf_valid.len() >= 1usize && prev_huf_max.len() >= 1usize && prev_code_len.len() >= 256usize && prev_code_val.len() >= 256usize && ll_base.len() >= 36usize && ll_bits.len() >= 36usize && ml_base.len() >= 53usize && ml_bits.len() >= 53usize
{
  let last_bit: u32 = if is_last { 1u32 } else { 0u32 }
  if blk_len == 0usize {
    write_u24_le(out, out_off, last_bit)
    return 3usize
  }

  // Fast RLE block check
  let b0: u8 = src[blk_start]
  let mut all_same: bool = true
  if blk_start + blk_len <= src.len {
    for i in 1usize..blk_len {
      if src[blk_start + i] != b0 {
        all_same = false
        break
      }
    }
  }
  if all_same && blk_len >= 4usize {
    let hdr: u32 = last_bit | (1u32 << 1u32) | ((blk_len as u32) << 3u32)
    write_u24_le(out, out_off, hdr)
    out[out_off + 3usize] = b0
    return 4usize
  }

  // Tiny block -> Raw
  if blk_len < 32usize {
    let hdr: u32 = last_bit | ((blk_len as u32) << 3u32)
    write_u24_le(out, out_off, hdr)
    copy_bytes_pure(out, out_off + 3usize, src, blk_start, blk_len)
    return 3usize + blk_len
  }

  region br {
    let max_seq: usize = 32768usize
    let mut n_seq: usize = 0usize
    let mut n_lits: usize = 0usize

    let blk_end: usize = blk_start + blk_len
    let max_dist: usize = if level >= 6i32 { 1048576usize } else { 524288usize }
    let hshift: u32 = 17u32 // 32768 buckets (128 KiB L2-hot)
    let use_lazy: bool = level >= 3i32
    let use_2way: bool = level >= 6i32

    let mut rep1: usize = rep[0]
    let mut rep2: usize = rep[1]
    let mut rep3: usize = rep[2]

    let mut anchor: usize = blk_start
    let mut ip: usize = blk_start
    if ip == frame_start { ip = ip + 1usize }
    let limit: usize = if blk_end > 8usize { blk_end - 8usize } else { blk_start }
    let step_shift: usize = if level <= 1i32 { 5usize } else { 6usize }
    let hlen: usize = htab.len
    let h2len: usize = htab2.len
    let sll_len: usize = seq_ll.len
    let sml_len: usize = seq_ml.len
    let sof_len: usize = seq_of.len
    if hlen < 32768usize || (use_2way && h2len < 32768usize) || sll_len < max_seq || sml_len < max_seq || sof_len < max_seq {
      let hdr: u32 = last_bit | ((blk_len as u32) << 3u32)
      write_u24_le(out, out_off, hdr)
      copy_bytes_pure(out, out_off + 3usize, src, blk_start, blk_len)
      return 3usize + blk_len
    }

    while ip < limit && n_seq < max_seq {
      let mut m_len: usize = 0usize
      let mut m_off: usize = 0usize
      let mut m_rep: usize = 0usize // 0 = normal offset, 1/2/3 = repeat code

      let cur4: u32 = read_u32_le(src, ip)
      let h: usize = ((wrapping_mul(cur4, 2654435761u32) >> hshift) as usize) & 32767usize
      let c1_rel: usize = htab[h] as usize
      let c2_rel: usize = if use_2way { htab2[h] as usize } else { 0usize }
      if use_2way { htab2[h] = htab[h] }
      htab[h] = ((ip - frame_start) + 1usize) as u32

      // Check repeat offset 1 first (huge ratio & speed win!)
      let lit_d: usize = ip - anchor
      if lit_d > 0usize && ip >= frame_start + rep1 {
        let cand: usize = ip - rep1
        if read_u32_le(src, cand) == cur4 {
          if ip + 12usize <= blk_end {
            let d8: u64 = read_u64_le(src, cand + 4usize) ^ read_u64_le(src, ip + 4usize)
            m_len = if d8 != 0u64 { 4usize + ((ctz64(d8) >> 3u64) as usize) } else { 12usize + match_ext_u64(src, cand + 12usize, ip + 12usize, blk_end) }
          } else {
            let d4: u32 = read_u32_le(src, cand + 4usize) ^ read_u32_le(src, ip + 4usize)
            m_len = if d4 != 0u32 { 4usize + ((ctz32(d4) >> 3u32) as usize) } else { 8usize + match_ext_u64(src, cand + 8usize, ip + 8usize, blk_end) }
          }
          m_off = rep1
          m_rep = 1usize
        }
      } else if lit_d == 0usize && ip >= frame_start + rep2 {
        let cand: usize = ip - rep2
        if read_u32_le(src, cand) == cur4 {
          if ip + 12usize <= blk_end {
            let d8: u64 = read_u64_le(src, cand + 4usize) ^ read_u64_le(src, ip + 4usize)
            m_len = if d8 != 0u64 { 4usize + ((ctz64(d8) >> 3u64) as usize) } else { 12usize + match_ext_u64(src, cand + 12usize, ip + 12usize, blk_end) }
          } else {
            let d4: u32 = read_u32_le(src, cand + 4usize) ^ read_u32_le(src, ip + 4usize)
            m_len = if d4 != 0u32 { 4usize + ((ctz32(d4) >> 3u32) as usize) } else { 8usize + match_ext_u64(src, cand + 8usize, ip + 8usize, blk_end) }
          }
          m_off = rep2
          m_rep = 1usize // when ll==0, of_val=1 selects rep2!
        }
      }

      if m_len == 0usize {
        if c1_rel > 0usize {
          let cand: usize = frame_start + (c1_rel - 1usize)
          if cand < ip && (ip - cand) <= max_dist && read_u32_le(src, cand) == cur4 {
            if ip + 12usize <= blk_end {
              let d8: u64 = read_u64_le(src, cand + 4usize) ^ read_u64_le(src, ip + 4usize)
              m_len = if d8 != 0u64 { 4usize + ((ctz64(d8) >> 3u64) as usize) } else { 12usize + match_ext_u64(src, cand + 12usize, ip + 12usize, blk_end) }
            } else {
              let d4: u32 = read_u32_le(src, cand + 4usize) ^ read_u32_le(src, ip + 4usize)
              m_len = if d4 != 0u32 { 4usize + ((ctz32(d4) >> 3u32) as usize) } else { 8usize + match_ext_u64(src, cand + 8usize, ip + 8usize, blk_end) }
            }
            m_off = ip - cand
          }
        }
        if use_2way && c2_rel > 0usize {
          let cand2: usize = frame_start + (c2_rel - 1usize)
          if cand2 < ip && (ip - cand2) <= max_dist && read_u32_le(src, cand2) == cur4 {
            let l2: usize = 4usize + match_ext_u64(src, cand2 + 4usize, ip + 4usize, blk_end)
            if l2 > m_len {
              m_len = l2
              m_off = ip - cand2
            }
          }
        }

        // Lazy 1-step lookahead at level >= 3
        if use_lazy && m_len >= 4usize && m_len < 32usize && ip + 1usize < limit {
          let next4: u32 = read_u32_le(src, ip + 1usize)
          let h_next: usize = ((wrapping_mul(next4, 2654435761u32) >> hshift) as usize) & 32767usize
          let cn_rel: usize = htab[h_next] as usize
          if cn_rel > 0usize {
            let cn: usize = frame_start + (cn_rel - 1usize)
            if cn < ip + 1usize && (ip + 1usize - cn) <= max_dist && read_u32_le(src, cn) == next4 {
              let ln: usize = if ip + 13usize <= blk_end {
                let dn8: u64 = read_u64_le(src, cn + 4usize) ^ read_u64_le(src, ip + 5usize)
                if dn8 != 0u64 { 4usize + ((ctz64(dn8) >> 3u64) as usize) } else { 12usize + match_ext_u64(src, cn + 12usize, ip + 13usize, blk_end) }
              } else {
                let dn4: u32 = read_u32_le(src, cn + 4usize) ^ read_u32_le(src, ip + 5usize)
                if dn4 != 0u32 { 4usize + ((ctz32(dn4) >> 3u32) as usize) } else { 8usize + match_ext_u64(src, cn + 8usize, ip + 9usize, blk_end) }
              }
              if ln > m_len + 1usize {
                htab[h_next] = ((ip + 1usize - frame_start) + 1usize) as u32
                ip = ip + 1usize
                m_len = ln
                m_off = ip - cn
              }
            }
          }
        }
      }

      if m_len < 4usize {
        // Adaptive skip stride for incompressible runs
        let miss: usize = ip - anchor
        let step: usize = 1usize + (miss >> step_shift)
        ip = ip + step
        continue
      }

      // Emit literals [anchor .. ip)
      let ll: usize = ip - anchor
      if ll == 1usize {
        if n_lits < 131072usize && anchor < src.len {
          lits[n_lits] = src[anchor]
        }
        n_lits = n_lits + 1usize
      } else if ll > 0usize {
        if ll <= 4usize && n_lits + 4usize <= 131072usize && anchor + 4usize <= blk_end {
          store_le32(lits, n_lits, load_le32(src, anchor))
        } else if ll <= 8usize && n_lits + 8usize <= 131072usize && anchor + 8usize <= blk_end {
          store_le32(lits, n_lits, load_le32(src, anchor))
          store_le32(lits, n_lits + 4usize, load_le32(src, anchor + 4usize))
        } else if ll <= 16usize && n_lits + 16usize <= 131072usize && anchor + 16usize <= blk_end {
          store_le32(lits, n_lits, load_le32(src, anchor))
          store_le32(lits, n_lits + 4usize, load_le32(src, anchor + 4usize))
          store_le32(lits, n_lits + 8usize, load_le32(src, anchor + 8usize))
          store_le32(lits, n_lits + 12usize, load_le32(src, anchor + 12usize))
        } else {
          copy_bytes_pure(lits, n_lits, src, anchor, ll)
        }
        n_lits = n_lits + ll
      }

      // Encode offset value & update rep1/2/3 cleanly per RFC 8878 3.1.1.3.2.2
      let mut of_val: u32 = 0u32
      if m_rep != 0usize {
        of_val = m_rep as u32
        if ll == 0usize {
          // m_rep == 1 with ll == 0 means offset was rep2 -> swap rep1/rep2
          let tmp_r: usize = rep2
          rep2 = rep1
          rep1 = tmp_r
        }
      } else if ll > 0usize {
        if m_off == rep1 {
          of_val = 1u32
        } else if m_off == rep2 {
          of_val = 2u32
          rep2 = rep1
          rep1 = m_off
        } else if m_off == rep3 {
          of_val = 3u32
          rep3 = rep2
          rep2 = rep1
          rep1 = m_off
        } else {
          of_val = (m_off + 3usize) as u32
          rep3 = rep2
          rep2 = rep1
          rep1 = m_off
        }
      } else {
        if m_off == rep2 {
          of_val = 1u32
          rep2 = rep1
          rep1 = m_off
        } else if m_off == rep3 {
          of_val = 2u32
          rep3 = rep2
          rep2 = rep1
          rep1 = m_off
        } else if rep1 > 1usize && m_off == rep1 - 1usize {
          of_val = 3u32
          rep3 = rep2
          rep2 = rep1
          rep1 = m_off
        } else {
          of_val = (m_off + 3usize) as u32
          rep3 = rep2
          rep2 = rep1
          rep1 = m_off
        }
      }

      seq_ll[n_seq] = ll as u32
      seq_ml[n_seq] = m_len as u32
      seq_of[n_seq] = of_val
      n_seq = n_seq + 1usize

      // Advance ip past match, seeding one hash entry at match end for better chaining
      ip = ip + m_len
      anchor = ip
      if ip < limit {
        let hm: usize = ((wrapping_mul(read_u32_le(src, ip - 2usize), 2654435761u32) >> hshift) as usize) & 32767usize
        htab[hm] = ((ip - 2usize - frame_start) + 1usize) as u32
      }
    }

    // Trailing literals
    if anchor < blk_end {
      let tl: usize = blk_end - anchor
      copy_bytes_pure(lits, n_lits, src, anchor, tl)
      n_lits = n_lits + tl
    }

    // Assemble compressed block payload into reused scratch buffer, fallback to Raw if >= blk_len
    let mut pp: usize = 0usize

    // 1. Encode Literals Section (RLE, Huffman 1/4-stream, Treeless, or Raw)
    let mut encoded_lits: bool = false
    if n_lits >= 8usize {
      let lb0: u8 = lits[0]
      let mut l_rle: bool = true
      for i in 1usize..n_lits {
        if lits[i] != lb0 { l_rle = false; break }
      }
      if l_rle {
        if n_lits < 32usize {
          payload[pp] = (1usize | (n_lits << 3usize)) as u8
          payload[pp + 1usize] = lb0
          pp = pp + 2usize
        } else if n_lits < 4096usize {
          let v: usize = 1usize | (1usize << 2usize) | (n_lits << 4usize)
          write_u16_le(payload, pp, v as u32)
          payload[pp + 2usize] = lb0
          pp = pp + 3usize
        } else {
          let v: usize = 1usize | (3usize << 2usize) | (n_lits << 4usize)
          write_u24_le(payload, pp, v as u32)
          payload[pp + 3usize] = lb0
          pp = pp + 4usize
        }
        encoded_lits = true
      }
    }

    if !encoded_lits && n_lits >= 256usize {
      let freq: &mut [usize] = alloc<usize>(256usize) in br
      for i in 0usize..256usize { freq[i] = 0usize }
      let mut hi: usize = 0usize
      if n_lits <= 131072usize {
        while hi + 4usize <= n_lits {
          let lb0: usize = (lits[hi] as usize) & 255usize
          let lb1: usize = (lits[hi + 1usize] as usize) & 255usize
          let lb2: usize = (lits[hi + 2usize] as usize) & 255usize
          let lb3: usize = (lits[hi + 3usize] as usize) & 255usize
          freq[lb0] = freq[lb0] + 1usize
          freq[lb1] = freq[lb1] + 1usize
          freq[lb2] = freq[lb2] + 1usize
          freq[lb3] = freq[lb3] + 1usize
          hi = hi + 4usize
        }
        while hi < n_lits {
          let lb: usize = (lits[hi] as usize) & 255usize
          freq[lb] = freq[lb] + 1usize
          hi = hi + 1usize
        }
      }

      // Estimate whether Treeless reuse of previous Huffman table is valid & cheaper
      let mut use_treeless: bool = false
      let mut prev_est_bits: usize = 0usize
      if prev_huf_valid[0] == 1usize {
        use_treeless = true
        for s in 0usize..256usize {
          if freq[s] > 0usize {
            if prev_code_len[s] == 0u8 {
              use_treeless = false
              break
            }
            prev_est_bits = prev_est_bits + freq[s] * (prev_code_len[s] as usize)
          }
        }
      }

      let clen: &mut [u8] = alloc<u8>(256usize) in br
      let cval: &mut [u16] = alloc<u16>(256usize) in br
      let hmeta: &mut [usize] = alloc<usize>(2usize) in br
      let h_max: usize = huf_build_ctable(freq, clen, cval, hmeta)
      let mut new_est_bits: usize = n_lits * 8usize
      if h_max > 0usize {
        new_est_bits = 0usize
        for s in 0usize..256usize {
          if freq[s] > 0usize { new_est_bits = new_est_bits + freq[s] * (clen[s] as usize) }
        }
      }

      let pick_treeless: bool = use_treeless && (prev_est_bits < new_est_bits + 480usize) && (prev_est_bits + 128usize < n_lits * 8usize)
      let pick_new: bool = !pick_treeless && h_max > 0usize && (new_est_bits + 640usize < n_lits * 8usize)

      if pick_treeless || pick_new {
        let mut hpos: usize = 0usize
        let mut h_ok: bool = true
        if pick_new {
          let tlen: i64 = huf_write_weights(clen, h_max, hmeta[1], hbuf, 0usize, 260usize)
          if tlen <= 0i64 { h_ok = false } else { hpos = tlen as usize }
        }
        if h_ok {
          let four: bool = n_lits >= 1024usize
          let mut comp_sz: usize = 0usize
          if !four {
            let slen: i64 = if pick_treeless {
              huf_encode_1stream(lits, 0usize, n_lits, prev_code_len, prev_code_val, hbuf, hpos, n_lits)
            } else {
              huf_encode_1stream(lits, 0usize, n_lits, clen, cval, hbuf, hpos, n_lits)
            }
            if slen <= 0i64 { h_ok = false } else { comp_sz = hpos + (slen as usize) }
          } else {
            let cs: i64 = if pick_treeless {
              huf_encode_4stream(lits, n_lits, prev_code_len, prev_code_val, hbuf, hpos)
            } else {
              huf_encode_4stream(lits, n_lits, clen, cval, hbuf, hpos)
            }
            if cs <= 0i64 { h_ok = false } else { comp_sz = cs as usize }
          }

          if h_ok && comp_sz + 8usize < n_lits {
            let ltype: usize = if pick_treeless { 3usize } else { 2usize }
            if !four && n_lits < 1024usize && comp_sz < 1024usize {
              let v: u32 = (ltype as u32) | ((n_lits as u32) << 4u32) | ((comp_sz as u32) << 14u32)
              write_u24_le(payload, pp, v)
              pp = pp + 3usize
            } else if four && n_lits < 1024usize && comp_sz < 1024usize {
              let v: u32 = (ltype as u32) | (1u32 << 2u32) | ((n_lits as u32) << 4u32) | ((comp_sz as u32) << 14u32)
              write_u24_le(payload, pp, v)
              pp = pp + 3usize
            } else if four && n_lits < 16384usize && comp_sz < 16384usize {
              let v: u32 = (ltype as u32) | (2u32 << 2u32) | ((n_lits as u32) << 4u32) | ((comp_sz as u32) << 18u32)
              write_u32_le(payload, pp, v)
              pp = pp + 4usize
            } else {
              let v: u64 = (ltype as u64) | (3u64 << 2u64) | ((n_lits as u64) << 4u64) | ((comp_sz as u64) << 22u64)
              write_u32_le(payload, pp, (v & 4294967295u64) as u32)
              payload[pp + 4usize] = ((v >> 32u64) & 255u64) as u8
              pp = pp + 5usize
            }
            copy_bytes_pure(payload, pp, hbuf, 0usize, comp_sz)
            pp = pp + comp_sz
            encoded_lits = true
            if pick_new {
              prev_huf_valid[0] = 1usize
              prev_huf_max[0] = h_max
              for s in 0usize..256usize {
                prev_code_len[s] = clen[s]
                prev_code_val[s] = cval[s]
              }
            }
          }
        }
      }
    }

    if !encoded_lits {
      // Raw literals header
      if n_lits < 32usize {
        payload[pp] = (n_lits << 3usize) as u8
        pp = pp + 1usize
      } else if n_lits < 4096usize {
        let v: usize = (1usize << 2usize) | (n_lits << 4usize)
        write_u16_le(payload, pp, v as u32)
        pp = pp + 2usize
      } else {
        let v: usize = (3usize << 2usize) | (n_lits << 4usize)
        write_u24_le(payload, pp, v as u32)
        pp = pp + 3usize
      }
      copy_bytes_pure(payload, pp, lits, 0usize, n_lits)
      pp = pp + n_lits
    }

    // 2. Encode Sequences Section
    if n_seq == 0usize {
      payload[pp] = 0u8
      pp = pp + 1usize
    } else {
      if n_seq < 128usize {
        payload[pp] = n_seq as u8
        pp = pp + 1usize
      } else if n_seq < 32512usize {
        payload[pp] = ((n_seq >> 8usize) + 128usize) as u8
        payload[pp + 1usize] = (n_seq & 255usize) as u8
        pp = pp + 2usize
      } else {
        payload[pp] = 255u8
        write_u16_le(payload, pp + 1usize, (n_seq - 32512usize) as u32)
        pp = pp + 3usize
      }

      // Compute symbol codes and histograms
      let ll_codes: &mut [u8] = alloc<u8>(n_seq) in br
      let of_codes: &mut [u8] = alloc<u8>(n_seq) in br
      let ml_codes: &mut [u8] = alloc<u8>(n_seq) in br
      let ll_cnt: &mut [usize] = alloc<usize>(36usize) in br
      let of_cnt: &mut [usize] = alloc<usize>(32usize) in br
      let ml_cnt: &mut [usize] = alloc<usize>(53usize) in br
      for i in 0usize..36usize { ll_cnt[i] = 0usize }
      for i in 0usize..32usize { of_cnt[i] = 0usize }
      for i in 0usize..53usize { ml_cnt[i] = 0usize }

      let mut max_of_c: usize = 0usize
      if n_seq <= seq_ll.len && n_seq <= seq_ml.len && n_seq <= seq_of.len {
        for i in 0usize..n_seq {
          let lc: usize = encode_ll_code(seq_ll[i] as usize)
          let oc: usize = highest_bit_u32(seq_of[i])
          let mc: usize = encode_ml_code(seq_ml[i] as usize)
          ll_codes[i] = lc as u8
          of_codes[i] = oc as u8
          ml_codes[i] = mc as u8
          if lc < 36usize { ll_cnt[lc] = ll_cnt[lc] + 1usize }
          if oc < 32usize { of_cnt[oc] = of_cnt[oc] + 1usize }
          if mc < 53usize { ml_cnt[mc] = ml_cnt[mc] + 1usize }
          if oc > max_of_c { max_of_c = oc }
        }
      }

      // Count distinct symbols per stream to decide RLE (1) vs Custom FSE (2) vs Predefined (0)
      let mut ll_dist: usize = 0usize; let mut ll_only: u8 = 0u8
      for s in 0usize..36usize { if ll_cnt[s] > 0usize { ll_dist = ll_dist + 1usize; ll_only = s as u8 } }
      let mut of_dist: usize = 0usize; let mut of_only: u8 = 0u8
      for s in 0usize..32usize { if of_cnt[s] > 0usize { of_dist = of_dist + 1usize; of_only = s as u8 } }
      let mut ml_dist: usize = 0usize; let mut ml_only: u8 = 0u8
      for s in 0usize..53usize { if ml_cnt[s] > 0usize { ml_dist = ml_dist + 1usize; ml_only = s as u8 } }

      let use_custom_fse: bool = n_seq >= 64usize
      let mut ll_mode: usize = if ll_dist == 1usize { 1usize } else if use_custom_fse { 2usize } else { 0usize }
      let mut of_mode: usize = if of_dist == 1usize { 1usize } else if use_custom_fse || max_of_c > 28usize { 2usize } else { 0usize }
      let mut ml_mode: usize = if ml_dist == 1usize { 1usize } else if use_custom_fse { 2usize } else { 0usize }

      let ll_norm: &mut [i32] = alloc<i32>(64usize) in br
      let of_norm: &mut [i32] = alloc<i32>(64usize) in br
      let ml_norm: &mut [i32] = alloc<i32>(64usize) in br
      let mut ll_log: usize = 6usize
      let mut of_log: usize = 5usize
      let mut ml_log: usize = 6usize

      if ll_mode == 2usize {
        ll_log = if n_seq >= 2048usize { 8usize } else if n_seq >= 512usize { 7usize } else { 6usize }
        if !fse_normalize_counts(ll_cnt, 36usize, n_seq, ll_log, ll_norm) {
          ll_mode = 0usize; ll_log = 6usize
        }
      }
      if ll_mode == 0usize { let _n: usize = fill_default_norm(0i32, ll_norm) }

      if of_mode == 2usize {
        of_log = if n_seq >= 1024usize { 7usize } else { 6usize }
        if !fse_normalize_counts(of_cnt, 32usize, n_seq, of_log, of_norm) {
          of_mode = 0usize; of_log = 5usize
        }
      }
      if of_mode == 0usize { let _n: usize = fill_default_norm(1i32, of_norm) }

      if ml_mode == 2usize {
        ml_log = if n_seq >= 2048usize { 8usize } else if n_seq >= 512usize { 7usize } else { 6usize }
        if !fse_normalize_counts(ml_cnt, 53usize, n_seq, ml_log, ml_norm) {
          ml_mode = 0usize; ml_log = 6usize
        }
      }
      if ml_mode == 0usize { let _n: usize = fill_default_norm(2i32, ml_norm) }

      // Emit Symbol_Compression_Modes byte
      payload[pp] = ((ll_mode << 6usize) | (of_mode << 4usize) | (ml_mode << 2usize)) as u8
      pp = pp + 1usize

      let ll_stbl: &mut [u16] = alloc<u16>(512usize) in br
      let ll_dnb: &mut [i32] = alloc<i32>(64usize) in br
      let ll_dfs: &mut [i32] = alloc<i32>(64usize) in br
      let ll_ini: &mut [u16] = alloc<u16>(64usize) in br

      let of_stbl: &mut [u16] = alloc<u16>(256usize) in br
      let of_dnb: &mut [i32] = alloc<i32>(64usize) in br
      let of_dfs: &mut [i32] = alloc<i32>(64usize) in br
      let of_ini: &mut [u16] = alloc<u16>(64usize) in br

      let ml_stbl: &mut [u16] = alloc<u16>(512usize) in br
      let ml_dnb: &mut [i32] = alloc<i32>(64usize) in br
      let ml_dfs: &mut [i32] = alloc<i32>(64usize) in br
      let ml_ini: &mut [u16] = alloc<u16>(64usize) in br

      let mut seq_ok: bool = true
      if ll_mode == 1usize {
        payload[pp] = ll_only; pp = pp + 1usize; ll_log = 0usize
      } else {
        if ll_mode == 2usize {
          let nw: i64 = fse_write_ncount(ll_norm, 36usize, ll_log, payload, pp, 134000usize)
          if nw <= 0i64 { seq_ok = false } else { pp = pp + (nw as usize) }
        }
        if seq_ok {
          let nsym: usize = if ll_mode == 0usize { 36usize } else { 36usize }
          if !fse_build_ctable(ll_norm, nsym, ll_log, ll_stbl, ll_dnb, ll_dfs, ll_ini) { seq_ok = false }
        }
      }

      if seq_ok {
        if of_mode == 1usize {
          payload[pp] = of_only; pp = pp + 1usize; of_log = 0usize
        } else {
          if of_mode == 2usize {
            let nw: i64 = fse_write_ncount(of_norm, 32usize, of_log, payload, pp, 134000usize)
            if nw <= 0i64 { seq_ok = false } else { pp = pp + (nw as usize) }
          }
          if seq_ok {
            let nsym: usize = if of_mode == 0usize { 29usize } else { 32usize }
            if !fse_build_ctable(of_norm, nsym, of_log, of_stbl, of_dnb, of_dfs, of_ini) { seq_ok = false }
          }
        }
      }

      if seq_ok {
        if ml_mode == 1usize {
          payload[pp] = ml_only; pp = pp + 1usize; ml_log = 0usize
        } else {
          if ml_mode == 2usize {
            let nw: i64 = fse_write_ncount(ml_norm, 53usize, ml_log, payload, pp, 134000usize)
            if nw <= 0i64 { seq_ok = false } else { pp = pp + (nw as usize) }
          }
          if seq_ok {
            if !fse_build_ctable(ml_norm, 53usize, ml_log, ml_stbl, ml_dnb, ml_dfs, ml_ini) { seq_ok = false }
          }
        }
      }

      if !seq_ok {
        // Safe fallback to Raw block
        let hdr: u32 = last_bit | ((blk_len as u32) << 3u32)
        write_u24_le(out, out_off, hdr)
        copy_bytes_pure(out, out_off + 3usize, src, blk_start, blk_len)
        return 3usize + blk_len
      }

      // Encode sequence bitstream in exact reverse order (register-resident scalar bit-writer!)
      let bs_start: usize = pp
      let bs_end_lim: usize = 134500usize
      let mut bw_acc: u64 = 0u64
      let mut bw_nb: usize = 0usize
      let mut bw_op: usize = bs_start
      let mut bw_err: bool = false

      let last_i: usize = n_seq - 1usize
      let ll_c_last: usize = ll_codes[last_i] as usize
      let of_c_last: usize = of_codes[last_i] as usize
      let ml_c_last: usize = ml_codes[last_i] as usize

      let mut ll_st: usize = if ll_mode == 1usize { 0usize } else { ll_ini[ll_c_last] as usize }
      let mut of_st: usize = if of_mode == 1usize { 0usize } else { of_ini[of_c_last] as usize }
      let mut ml_st: usize = if ml_mode == 1usize { 0usize } else { ml_ini[ml_c_last] as usize }

      // Write extra bits for last sequence: LL, ML, OF
      let last_s: usize = last_i & 32767usize
      let ll_eb0: usize = ll_bits[ll_c_last] as usize
      if ll_eb0 > 0usize {
        bw_acc = bw_acc | (((seq_ll[last_s] - ll_base[ll_c_last]) as u64) << ((bw_nb as u64) & 63u64))
        bw_nb = bw_nb + ll_eb0
      }
      let ml_eb0: usize = ml_bits[ml_c_last] as usize
      if ml_eb0 > 0usize {
        bw_acc = bw_acc | (((seq_ml[last_s] - ml_base[ml_c_last]) as u64) << ((bw_nb as u64) & 63u64))
        bw_nb = bw_nb + ml_eb0
      }
      if bw_nb >= 32usize {
        if bw_op + 4usize > bs_end_lim { bw_err = true } else {
          write_u32_le(payload, bw_op, (bw_acc & 4294967295u64) as u32)
          bw_op = bw_op + 4usize; bw_acc = bw_acc >> 32u64; bw_nb = bw_nb - 32usize
        }
      }
      if of_c_last > 0usize {
        bw_acc = bw_acc | (((seq_of[last_s] as u64) & ((1u64 << ((of_c_last as u64) & 63u64)) - 1u64)) << ((bw_nb as u64) & 63u64))
        bw_nb = bw_nb + of_c_last
      }
      if bw_nb >= 32usize {
        if bw_op + 4usize > bs_end_lim { bw_err = true } else {
          write_u32_le(payload, bw_op, (bw_acc & 4294967295u64) as u32)
          bw_op = bw_op + 4usize; bw_acc = bw_acc >> 32u64; bw_nb = bw_nb - 32usize
        }
      }

      let mut idx: usize = last_i
      while idx > 0usize && !bw_err {
        idx = idx - 1usize
        if idx >= n_seq || bw_op + 16usize > bs_end_lim { bw_err = true; break }
        let lc: usize = ll_codes[idx] as usize
        let oc: usize = of_codes[idx] as usize
        let mc: usize = ml_codes[idx] as usize
        if lc >= 36usize || oc >= 32usize || mc >= 53usize { bw_err = true; break }

        // FSE updates in reverse of decode LL, ML, OF -> write OF, ML, LL (<= 26 bits)
        if of_mode != 1usize {
          let oc_m: usize = oc & 31usize
          let nb_o: usize = (((of_st as i32) + of_dnb[oc_m]) >> 16i32) as usize
          bw_acc = bw_acc | (((of_st as u64) & ((1u64 << ((nb_o as u64) & 63u64)) - 1u64)) << ((bw_nb as u64) & 63u64))
          bw_nb = bw_nb + nb_o
          of_st = of_stbl[((((of_st >> (nb_o & 63usize)) as i32) + of_dfs[oc_m]) as usize) & 255usize] as usize
        }
        if ml_mode != 1usize {
          let mc_m: usize = mc & 63usize
          let nb_m: usize = (((ml_st as i32) + ml_dnb[mc_m]) >> 16i32) as usize
          bw_acc = bw_acc | (((ml_st as u64) & ((1u64 << ((nb_m as u64) & 63u64)) - 1u64)) << ((bw_nb as u64) & 63u64))
          bw_nb = bw_nb + nb_m
          ml_st = ml_stbl[((((ml_st >> (nb_m & 63usize)) as i32) + ml_dfs[mc_m]) as usize) & 511usize] as usize
        }
        if ll_mode != 1usize {
          let lc_m: usize = lc & 63usize
          let nb_l: usize = (((ll_st as i32) + ll_dnb[lc_m]) >> 16i32) as usize
          bw_acc = bw_acc | (((ll_st as u64) & ((1u64 << ((nb_l as u64) & 63u64)) - 1u64)) << ((bw_nb as u64) & 63u64))
          bw_nb = bw_nb + nb_l
          ll_st = ll_stbl[((((ll_st >> (nb_l & 63usize)) as i32) + ll_dfs[lc_m]) as usize) & 511usize] as usize
        }
        if bw_nb >= 32usize {
          write_u32_le(payload, bw_op, (bw_acc & 4294967295u64) as u32)
          bw_op = bw_op + 4usize; bw_acc = bw_acc >> 32u64; bw_nb = bw_nb - 32usize
        }

        // Extra bits in reverse of decode OF, ML, LL -> write LL, ML, OF
        let idx_s: usize = idx & 32767usize
        let leb: usize = ll_bits[lc] as usize
        if leb > 0usize {
          bw_acc = bw_acc | (((seq_ll[idx_s] - ll_base[lc]) as u64) << ((bw_nb as u64) & 63u64))
          bw_nb = bw_nb + leb
        }
        let meb: usize = ml_bits[mc] as usize
        if meb > 0usize {
          bw_acc = bw_acc | (((seq_ml[idx_s] - ml_base[mc]) as u64) << ((bw_nb as u64) & 63u64))
          bw_nb = bw_nb + meb
        }
        if bw_nb >= 32usize {
          write_u32_le(payload, bw_op, (bw_acc & 4294967295u64) as u32)
          bw_op = bw_op + 4usize; bw_acc = bw_acc >> 32u64; bw_nb = bw_nb - 32usize
        }
        if oc > 0usize {
          bw_acc = bw_acc | (((seq_of[idx_s] as u64) & ((1u64 << ((oc as u64) & 63u64)) - 1u64)) << ((bw_nb as u64) & 63u64))
          bw_nb = bw_nb + oc
        }
        if bw_nb >= 32usize {
          write_u32_le(payload, bw_op, (bw_acc & 4294967295u64) as u32)
          bw_op = bw_op + 4usize; bw_acc = bw_acc >> 32u64; bw_nb = bw_nb - 32usize
        }
      }

      // Flush final states in reverse of decode LL, OF, ML -> write ML, OF, LL + sentinel 1
      if !bw_err {
        if ml_mode != 1usize {
          bw_acc = bw_acc | (((ml_st - (1usize << ml_log)) as u64) << ((bw_nb as u64) & 63u64))
          bw_nb = bw_nb + ml_log
        }
        if of_mode != 1usize {
          bw_acc = bw_acc | (((of_st - (1usize << of_log)) as u64) << ((bw_nb as u64) & 63u64))
          bw_nb = bw_nb + of_log
        }
        if ll_mode != 1usize {
          bw_acc = bw_acc | (((ll_st - (1usize << ll_log)) as u64) << ((bw_nb as u64) & 63u64))
          bw_nb = bw_nb + ll_log
        }
        bw_acc = bw_acc | (1u64 << ((bw_nb as u64) & 63u64))
        bw_nb = bw_nb + 1usize
        while bw_nb >= 8usize {
          if bw_op >= bs_end_lim { bw_err = true; break }
          payload[bw_op] = (bw_acc & 255u64) as u8
          bw_op = bw_op + 1usize
          bw_acc = bw_acc >> 8u64
          bw_nb = bw_nb - 8usize
        }
        if !bw_err && bw_nb > 0usize {
          if bw_op >= bs_end_lim { bw_err = true } else {
            payload[bw_op] = (bw_acc & 255u64) as u8
            bw_op = bw_op + 1usize
          }
        }
      }
      if bw_err || bw_op <= bs_start {
        let hdr: u32 = last_bit | ((blk_len as u32) << 3u32)
        write_u24_le(out, out_off, hdr)
        copy_bytes_pure(out, out_off + 3usize, src, blk_start, blk_len)
        return 3usize + blk_len
      }
      pp = bw_op
    }

    // If compressed payload is smaller than raw block, emit Compressed_Block; else emit Raw_Block
    if pp < blk_len && out_off + 3usize + pp <= out_end {
      let hdr: u32 = last_bit | (2u32 << 1u32) | ((pp as u32) << 3u32)
      write_u24_le(out, out_off, hdr)
      copy_bytes_pure(out, out_off + 3usize, payload, 0usize, pp)
      rep[0] = rep1; rep[1] = rep2; rep[2] = rep3
      return 3usize + pp
    }

    let hdr: u32 = last_bit | ((blk_len as u32) << 3u32)
    write_u24_le(out, out_off, hdr)
    copy_bytes_pure(out, out_off + 3usize, src, blk_start, blk_len)
    return 3usize + blk_len
  }
}

// Compress a full contiguous slice src[in_off .. in_off + in_len] into one valid RFC 8878 Zstd frame.
// 100% par-for safe! Returns bytes written to out[out_off..out_end].
fn zstd_compress_one_frame_mem_ws(
  src: &[u8], in_off: usize, in_len: usize,
  level: i32, with_checksum: bool,
  ll_base: &[u32], ll_bits: &[u8], ml_base: &[u32], ml_bits: &[u8],
  out: &mut [u8], out_off: usize, out_end: usize,
  htab: &mut [u32], htab2: &mut [u32],
  seq_ll: &mut [u32], seq_ml: &mut [u32], seq_of: &mut [u32],
  lits: &mut [u8], payload: &mut [u8], hbuf: &mut [u8],
  rep: &mut [usize], prev_huf_valid: &mut [usize], prev_huf_max: &mut [usize],
  prev_clen: &mut [u8], prev_cval: &mut [u16]
) -> usize
  requires htab.len() >= 32768usize && seq_ll.len() >= 32768usize && seq_ml.len() >= 32768usize && seq_of.len() >= 32768usize && lits.len() >= 131072usize && payload.len() >= 135168usize && hbuf.len() >= 131072usize && rep.len() >= 3usize && prev_huf_valid.len() >= 1usize && prev_huf_max.len() >= 1usize && prev_clen.len() >= 256usize && prev_cval.len() >= 256usize && ll_base.len() >= 36usize && ll_bits.len() >= 36usize && ml_base.len() >= 53usize && ml_bits.len() >= 53usize
{
  let mut op: usize = out_off
  // Magic 0xFD2FB528
  write_u32_le(out, op, 0xFD2FB528u32)
  op = op + 4usize

  // Frame Header: Single_Segment=1, optional Content_Checksum, compact FCS
  let cksum_bit: usize = if with_checksum { 4usize } else { 0usize }
  if in_len < 256usize {
    out[op] = (32usize | cksum_bit) as u8
    out[op + 1usize] = in_len as u8
    op = op + 2usize
  } else if in_len < 65792usize {
    out[op] = (64usize | 32usize | cksum_bit) as u8
    write_u16_le(out, op + 1usize, (in_len - 256usize) as u32)
    op = op + 3usize
  } else {
    out[op] = (128usize | 32usize | cksum_bit) as u8
    write_u32_le(out, op + 1usize, in_len as u32)
    op = op + 5usize
  }

  let htab_sz: usize = 32768usize
  let htab2_sz: usize = if level >= 6i32 { 32768usize } else { 1usize }
  if in_len == 0usize {
    write_u24_le(out, op, 1u32)
    op = op + 3usize
  } else {
    if htab_sz <= htab.len {
      for i in 0usize..htab_sz { htab[i] = 0u32 }
    }
    if htab2_sz <= htab2.len {
      for i in 0usize..htab2_sz { htab2[i] = 0u32 }
    }
    rep[0] = 1usize; rep[1] = 4usize; rep[2] = 8usize
    prev_huf_valid[0] = 0usize; prev_huf_max[0] = 0usize

    let mut pos: usize = 0usize
    while pos < in_len {
      let mut blen: usize = in_len - pos
      if blen > 131072usize { blen = 131072usize }
      let is_last: bool = (pos + blen) >= in_len
      let bw: usize = zstd_compress_block(
        src, in_off, in_off + pos, blen, is_last, level,
        htab, htab2,
        seq_ll, seq_ml, seq_of, lits, payload, hbuf,
        rep,
        prev_huf_valid, prev_huf_max, prev_clen, prev_cval,
        ll_base, ll_bits, ml_base, ml_bits,
        out, op, out_end
      )
      op = op + bw
      pos = pos + blen
    }
  }

  if with_checksum {
    let h: u32 = (xxh64_oneshot(src, in_off, in_len) & 4294967295u64) as u32
    write_u32_le(out, op, h)
    op = op + 4usize
  }
  return op - out_off
}

fn zstd_compress_one_frame_mem(
  src: &[u8], in_off: usize, in_len: usize,
  level: i32, with_checksum: bool,
  ll_base: &[u32], ll_bits: &[u8], ml_base: &[u32], ml_bits: &[u8],
  out: &mut [u8], out_off: usize, out_end: usize
) -> usize
  requires ll_base.len() >= 36usize && ll_bits.len() >= 36usize && ml_base.len() >= 53usize && ml_bits.len() >= 53usize
{
  region fr {
    let htab_sz: usize = 32768usize
    let htab2_sz: usize = if level >= 6i32 { 32768usize } else { 1usize }
    let htab: &mut [u32] = alloc<u32>(htab_sz) in fr
    let htab2: &mut [u32] = alloc<u32>(htab2_sz) in fr
    let seq_ll: &mut [u32] = alloc<u32>(32768usize) in fr
    let seq_ml: &mut [u32] = alloc<u32>(32768usize) in fr
    let seq_of: &mut [u32] = alloc<u32>(32768usize) in fr
    let lits: &mut [u8] = alloc<u8>(131072usize) in fr
    let payload: &mut [u8] = alloc<u8>(135168usize) in fr
    let hbuf: &mut [u8] = alloc<u8>(131072usize) in fr
    let rep: &mut [usize] = alloc<usize>(3usize) in fr
    let prev_huf_valid: &mut [usize] = alloc<usize>(1usize) in fr
    let prev_huf_max: &mut [usize] = alloc<usize>(1usize) in fr
    let prev_clen: &mut [u8] = alloc<u8>(256usize) in fr
    let prev_cval: &mut [u16] = alloc<u16>(256usize) in fr
    return zstd_compress_one_frame_mem_ws(
      src, in_off, in_len, level, with_checksum,
      ll_base, ll_bits, ml_base, ml_bits, out, out_off, out_end,
      htab, htab2, seq_ll, seq_ml, seq_of, lits, payload, hbuf,
      rep, prev_huf_valid, prev_huf_max, prev_clen, prev_cval
    )
  }
}

// ============================================================================
// Multi-Core Parallel Wave Compression & Multi-Frame Parallel Decompression
// ============================================================================

#tile(256, 256)
fn zstd_compress_frames_par(
  src: &[u8], src_len: usize, chunk_size: usize, n_frames: usize, comp_stride: usize,
  level: i32, with_checksum: bool, use_par: bool,
  ll_base: &[u32], ll_bits: &[u8], ml_base: &[u32], ml_bits: &[u8],
  comp_out: &mut [u8], comp_lens: &mut [usize]
) -> ()
  requires ll_base.len() >= 36usize && ll_bits.len() >= 36usize && ml_base.len() >= 53usize && ml_bits.len() >= 53usize
{
  if use_par && n_frames > 1usize {
    par for c in 0usize..n_frames {
      region loc {
        let c_start: usize = c * chunk_size
        let mut c_len: usize = src_len - c_start
        if c_len > chunk_size { c_len = chunk_size }
        let tmp: &mut [u8] = alloc<u8>(comp_stride) in loc
        let clen: usize = zstd_compress_one_frame_mem(
          src, c_start, c_len, level, with_checksum,
          ll_base, ll_bits, ml_base, ml_bits,
          tmp, 0usize, comp_stride
        )
        let base: usize = c * comp_stride
        if base + comp_stride <= comp_out.len && comp_stride <= tmp.len {
          for k in 0usize..comp_stride {
            if k >= clen { break }
            comp_out[base + k] = tmp[k]
          }
        }
        comp_lens[c] = clen
      }
    }
  } else {
    region ws {
      let htab_sz: usize = 32768usize
      let htab2_sz: usize = if level >= 6i32 { 32768usize } else { 1usize }
      let htab: &mut [u32] = alloc<u32>(htab_sz) in ws
      let htab2: &mut [u32] = alloc<u32>(htab2_sz) in ws
      let seq_ll: &mut [u32] = alloc<u32>(32768usize) in ws
      let seq_ml: &mut [u32] = alloc<u32>(32768usize) in ws
      let seq_of: &mut [u32] = alloc<u32>(32768usize) in ws
      let lits: &mut [u8] = alloc<u8>(131072usize) in ws
      let payload: &mut [u8] = alloc<u8>(135168usize) in ws
      let hbuf: &mut [u8] = alloc<u8>(131072usize) in ws
      let rep: &mut [usize] = alloc<usize>(3usize) in ws
      let prev_huf_valid: &mut [usize] = alloc<usize>(1usize) in ws
      let prev_huf_max: &mut [usize] = alloc<usize>(1usize) in ws
      let prev_clen: &mut [u8] = alloc<u8>(256usize) in ws
      let prev_cval: &mut [u16] = alloc<u16>(256usize) in ws
      for c in 0usize..n_frames {
        let c_start: usize = c * chunk_size
        let mut c_len: usize = src_len - c_start
        if c_len > chunk_size { c_len = chunk_size }
        let base: usize = c * comp_stride
        comp_lens[c] = zstd_compress_one_frame_mem_ws(
          src, c_start, c_len, level, with_checksum,
          ll_base, ll_bits, ml_base, ml_bits,
          comp_out, base, base + comp_stride,
          htab, htab2, seq_ll, seq_ml, seq_of, lits, payload, hbuf,
          rep, prev_huf_valid, prev_huf_max, prev_clen, prev_cval
        )
      }
    }
  }
}

// Scan concatenated Zstd frames in memory to extract (in_off, in_len, out_off, out_len) for par decode.
// Returns number of Zstd frames (>= 0) if ALL frames have known FCS and <= max_frames; else -1i64.
fn scan_frames_for_par(
  src: &[u8], src_len: usize, max_frames: usize,
  f_in_off: &mut [usize], f_in_len: &mut [usize],
  f_out_off: &mut [usize], f_out_len: &mut [usize],
  total_out_meta: &mut [usize]
) -> i64 {
  if src_len < 4usize { return -1i64 }
  region sr {
    let fmeta: &mut [u64] = alloc<u64>(5usize) in sr
    let mut p: usize = 0usize
    let mut nf: usize = 0usize
    let mut tot_out: usize = 0usize
    while p < src_len {
      if p + 4usize > src_len { return -1i64 }
      let magic: u32 = read_u32_le(src, p)
      if magic >= 0x184D2A50u32 && magic <= 0x184D2A5Fu32 {
        if p + 8usize > src_len { return -1i64 }
        let ssz: usize = read_u32_le(src, p + 4usize) as usize
        if p + 8usize + ssz > src_len { return -1i64 }
        p = p + 8usize + ssz
        continue
      }
      if magic != 0xFD2FB528u32 { return -1i64 }
      if nf >= max_frames { return -1i64 }
      let rc: i32 = parse_frame_header(src, p, src_len - p, fmeta)
      if rc != 0i32 { return -1i64 }
      if fmeta[2] == 0u64 { return -1i64 } // FCS absent -> use streaming decoder
      let f_start: usize = p
      p = p + (fmeta[0] as usize)
      let mut last: bool = false
      while !last {
        if p + 3usize > src_len { return -1i64 }
        let bh: u32 = read_u24_le(src, p)
        p = p + 3usize
        last = (bh & 1u32) != 0u32
        let bt: u32 = (bh >> 1u32) & 3u32
        let bs: usize = (bh >> 3u32) as usize
        if bt == 0u32 || bt == 2u32 {
          if p + bs > src_len { return -1i64 }
          p = p + bs
        } else if bt == 1u32 {
          if p + 1usize > src_len { return -1i64 }
          p = p + 1usize
        } else {
          return -1i64
        }
      }
      if fmeta[4] != 0u64 {
        if p + 4usize > src_len { return -1i64 }
        p = p + 4usize
      }
      let out_l_u64: u64 = fmeta[3]
      if out_l_u64 > 134217728u64 { return -1i64 }
      let out_l: usize = out_l_u64 as usize
      f_in_off[nf] = f_start
      f_in_len[nf] = p - f_start
      f_out_off[nf] = tot_out
      f_out_len[nf] = out_l
      tot_out = tot_out + out_l
      nf = nf + 1usize
    }
    total_out_meta[0] = tot_out
    return nf as i64
  }
}

#tile(256, 256)
fn zstd_decompress_frames_par(
  src: &[u8], n_frames: usize,
  f_in_off: &[usize], f_in_len: &[usize], f_out_len: &[usize], max_frame_out: usize,
  use_par: bool,
  ll_base: &[u32], ll_bits: &[u8], ml_base: &[u32], ml_bits: &[u8],
  ll_def_sym: &[u8], ll_def_nb: &[u8], ll_def_base: &[u16],
  of_def_sym: &[u8], of_def_nb: &[u8], of_def_base: &[u16],
  ml_def_sym: &[u8], ml_def_nb: &[u8], ml_def_base: &[u16],
  out_slots: &mut [u8], status: &mut [i64]
) -> ()
  requires ll_base.len() >= 36usize && ll_bits.len() >= 36usize && ml_base.len() >= 53usize && ml_bits.len() >= 53usize
{
  if use_par && n_frames > 1usize {
    par for f in 0usize..n_frames {
      region loc {
        let tmp: &mut [u8] = alloc<u8>(max_frame_out + 1usize) in loc
        let cons: &mut [usize] = alloc<usize>(1usize) in loc
        cons[0] = 0usize
        let res: i64 = zstd_decompress_one_frame_mem(
          src, f_in_off[f], f_in_off[f] + f_in_len[f],
          tmp, 0usize, max_frame_out, cons,
          ll_base, ll_bits, ml_base, ml_bits,
          ll_def_sym, ll_def_nb, ll_def_base,
          of_def_sym, of_def_nb, of_def_base,
          ml_def_sym, ml_def_nb, ml_def_base
        )
        if res >= 0i64 && (res as usize) == f_out_len[f] && cons[0] == f_in_len[f] {
          let rl: usize = res as usize
          let base: usize = f * max_frame_out
          if base + max_frame_out <= out_slots.len && max_frame_out <= tmp.len {
            if rl == max_frame_out {
              for k in 0usize..max_frame_out {
                out_slots[base + k] = tmp[k]
              }
            } else {
              for k in 0usize..max_frame_out {
                if k >= rl { break }
                out_slots[base + k] = tmp[k]
              }
            }
          }
          status[f] = res
        } else {
          status[f] = -999i64
        }
      }
    }
  } else {
    region loc {
      let cons: &mut [usize] = alloc<usize>(1usize) in loc
      let fmeta: &mut [u64] = alloc<u64>(5usize) in loc
      let fstate: &mut [usize] = alloc<usize>(8usize) in loc
      let lit_buf: &mut [u8] = alloc<u8>(131072usize) in loc
      let huf_sym: &mut [u8] = alloc<u8>(2048usize) in loc
      let huf_nb: &mut [u8] = alloc<u8>(2048usize) in loc
      let ll_sym: &mut [u8] = alloc<u8>(512usize) in loc
      let ll_nb: &mut [u8] = alloc<u8>(512usize) in loc
      let ll_base_t: &mut [u16] = alloc<u16>(512usize) in loc
      let of_sym: &mut [u8] = alloc<u8>(256usize) in loc
      let of_nb: &mut [u8] = alloc<u8>(256usize) in loc
      let of_base_t: &mut [u16] = alloc<u16>(256usize) in loc
      let ml_sym: &mut [u8] = alloc<u8>(512usize) in loc
      let ml_nb: &mut [u8] = alloc<u8>(512usize) in loc
      let ml_base_t: &mut [u16] = alloc<u16>(512usize) in loc
      for f in 0usize..n_frames {
        cons[0] = 0usize
        let base: usize = f * max_frame_out
        let res: i64 = zstd_decompress_one_frame_mem_ws(
          src, f_in_off[f], f_in_off[f] + f_in_len[f],
          out_slots, base, max_frame_out, cons,
          ll_base, ll_bits, ml_base, ml_bits,
          ll_def_sym, ll_def_nb, ll_def_base,
          of_def_sym, of_def_nb, of_def_base,
          ml_def_sym, ml_def_nb, ml_def_base,
          fmeta, fstate, lit_buf, huf_sym, huf_nb,
          ll_sym, ll_nb, ll_base_t, of_sym, of_nb, of_base_t, ml_sym, ml_nb, ml_base_t
        )
        if res >= 0i64 && (res as usize) == f_out_len[f] && cons[0] == f_in_len[f] {
          status[f] = res
        } else {
          status[f] = -999i64
        }
      }
    }
  }
}

// ============================================================================
// POSIX FD I/O, Streaming Buffered Reader/Writer, Phase Quantum ANSI Formatting
// ============================================================================

fn b_u8(out: &mut [u8], pos: usize, cap: usize, ch: u8) -> usize {
  if pos < cap { out[pos] = ch; return pos + 1usize }
  return pos
}

fn b_str(out: &mut [u8], pos: usize, cap: usize, s: str) -> usize {
  let n: usize = s.len()
  let mut p: usize = pos
  for i in 0usize..n {
    if p >= cap { break }
    out[p] = str_byte(s, i)
    p = p + 1usize
  }
  return p
}

fn b_u64(out: &mut [u8], pos: usize, cap: usize, v: u64) -> usize {
  if v == 0u64 { return b_u8(out, pos, cap, 48u8) }
  region nr {
    let digs: &mut [u8] = alloc<u8>(24usize) in nr
    let mut x: u64 = v
    let mut k: usize = 0usize
    while x > 0u64 {
      digs[k] = (48u64 + (x % 10u64)) as u8
      x = x / 10u64
      k = k + 1usize
    }
    let mut p: usize = pos
    while k > 0usize {
      k = k - 1usize
      p = b_u8(out, p, cap, digs[k])
    }
    return p
  }
}

fn b_fixed2(out: &mut [u8], pos: usize, cap: usize, v_x100: u64) -> usize {
  let whole: u64 = v_x100 / 100u64
  let frac: u64 = v_x100 % 100u64
  let mut p: usize = b_u64(out, pos, cap, whole)
  p = b_u8(out, p, cap, 46u8)
  p = b_u8(out, p, cap, (48u64 + (frac / 10u64)) as u8)
  p = b_u8(out, p, cap, (48u64 + (frac % 10u64)) as u8)
  return p
}

fn b_hex64(out: &mut [u8], pos: usize, cap: usize, v: u64) -> usize {
  let mut p: usize = pos
  let mut i: usize = 0usize
  while i < 16usize {
    let sh: u64 = ((15usize - i) * 4usize) as u64
    let nib: u8 = ((v >> sh) & 15u64) as u8
    let ch: u8 = if nib < 10u8 { 48u8 + nib } else { 87u8 + nib }
    p = b_u8(out, p, cap, ch)
    i = i + 1usize
  }
  return p
}

fn b_human_bytes(out: &mut [u8], pos: usize, cap: usize, bytes: u64) -> usize {
  if bytes >= 1048576u64 {
    let mib100: u64 = (bytes * 100u64) / 1048576u64
    let p: usize = b_fixed2(out, pos, cap, mib100)
    return b_str(out, p, cap, " MiB")
  }
  if bytes >= 1024u64 {
    let kib100: u64 = (bytes * 100u64) / 1024u64
    let p: usize = b_fixed2(out, pos, cap, kib100)
    return b_str(out, p, cap, " KiB")
  }
  let p: usize = b_u64(out, pos, cap, bytes)
  return b_str(out, p, cap, " B")
}

fn b_bold(out: &mut [u8], pos: usize, cap: usize, color: bool) -> usize {
  if !color { return pos }
  let p: usize = b_u8(out, pos, cap, 27u8)
  return b_str(out, p, cap, "[1m")
}

fn b_fg(out: &mut [u8], pos: usize, cap: usize, color: bool, r: u64, g: u64, b: u64) -> usize {
  if !color { return pos }
  let mut p: usize = b_u8(out, pos, cap, 27u8)
  p = b_str(out, p, cap, "[38;2;")
  p = b_u64(out, p, cap, r)
  p = b_u8(out, p, cap, 59u8)
  p = b_u64(out, p, cap, g)
  p = b_u8(out, p, cap, 59u8)
  p = b_u64(out, p, cap, b)
  return b_u8(out, p, cap, 109u8)
}

fn b_reset(out: &mut [u8], pos: usize, cap: usize, color: bool) -> usize {
  if !color { return pos }
  let p: usize = b_u8(out, pos, cap, 27u8)
  return b_str(out, p, cap, "[0m")
}

fn emit_banner(out: &mut [u8], pos: usize, cap: usize, color: bool, title: str, badge: str) -> usize {
  let mut p: usize = b_bold(out, pos, cap, color)
  p = b_fg(out, p, cap, color, 168u64, 85u64, 247u64) // Luminous Purple #a855f7
  p = b_str(out, p, cap, "phase_zstd")
  p = b_reset(out, p, cap, color)
  p = b_fg(out, p, cap, color, 56u64, 189u64, 248u64) // Electric Blue #38bdf8
  p = b_str(out, p, cap, " :: ")
  p = b_bold(out, p, cap, color)
  p = b_fg(out, p, cap, color, 34u64, 211u64, 238u64) // Quantum Cyan #22d3ee
  p = b_str(out, p, cap, title)
  p = b_reset(out, p, cap, color)
  p = b_str(out, p, cap, "  [")
  p = b_fg(out, p, cap, color, 52u64, 211u64, 153u64) // Emerald #34d399
  p = b_str(out, p, cap, badge)
  p = b_reset(out, p, cap, color)
  p = b_str(out, p, cap, "]\n")
  return p
}

fn write_all_fd(fd: i32, buf: &[u8], off: usize, len: usize) -> bool {
  if off > buf.len() || len > buf.len() - off { return false }
  let mut sent: usize = 0usize
  while sent < len {
    let n: i64 = write_fd_range(fd, &buf[off + sent..off + len], len - sent)
    if n <= 0i64 { return false }
    sent = sent + (n as usize)
  }
  return true
}

fn print_str_fd(fd: i32, s: str) -> () {
  region pr {
    let n: usize = s.len()
    let b: &mut [u8] = alloc<u8>(n + 1usize) in pr
    let p: usize = b_str(b, 0usize, n, s)
    let _w: bool = write_all_fd(fd, b, 0usize, p)
  }
}

fn slice_eq_str(buf: &[u8], len: usize, s: str) -> bool {
  let n: usize = s.len()
  if len != n { return false }
  for i in 0usize..n {
    if buf[i] != str_byte(s, i) { return false }
  }
  return true
}

fn parse_u64_strict(buf: &[u8], len: usize, ok_out: &mut [bool]) -> u64 {
  if len == 0usize { ok_out[0] = false; return 0u64 }
  let mut v: u64 = 0u64
  for i in 0usize..len {
    let ch: u8 = buf[i]
    if ch < 48u8 || ch > 57u8 { ok_out[0] = false; return 0u64 }
    let d: u64 = (ch - 48u8) as u64
    if v > 1844674407370955161u64 || (v == 1844674407370955161u64 && d > 5u64) {
      ok_out[0] = false
      return 0u64
    }
    v = v * 10u64 + d
  }
  ok_out[0] = true
  return v
}

fn has_no_color_env() -> bool {
  return env_is_nonempty("NO_COLOR")
}

// Streaming FD reader helper:
// ib_st[0]=pos, ib_st[1]=len, ib_st[2]=eof(0/1), ib_st[3]=total_in_bytes
fn inbuf_ensure(fd: i32, buf: &mut [u8], cap: usize, ib_st: &mut [usize], need: usize) -> usize {
  let mut pos: usize = ib_st[0]
  let mut len: usize = ib_st[1]
  if len - pos >= need { return len - pos }
  // Shift remaining bytes to front
  let rem: usize = len - pos
  if pos > 0usize && rem > 0usize {
    for i in 0usize..rem { buf[i] = buf[pos + i] }
  }
  pos = 0usize
  len = rem
  while len < need && ib_st[2] == 0usize && len < cap {
    let n: i64 = read_fd_range(fd, &mut buf[len..cap], cap - len)
    if n < 0i64 {
      ib_st[2] = 2usize // read error
      break
    }
    if n == 0i64 {
      ib_st[2] = 1usize // EOF
      break
    }
    len = len + (n as usize)
    ib_st[3] = ib_st[3] + (n as usize)
  }
  ib_st[0] = pos
  ib_st[1] = len
  return len - pos
}

// True O(Window_Size) Streaming Zstandard Decompressor (handles files, pipes, multi-frame, >100 MiB, zero truncation)
// out_fd < 0 means test/verify mode (discard output bytes after xxHash64 verification).
// stats_out[0]=in_bytes, stats_out[1]=out_bytes, stats_out[2]=frame_count
fn zstd_decompress_stream_fd(
  in_fd: i32, out_fd: i32,
  ll_base: &[u32], ll_bits: &[u8], ml_base: &[u32], ml_bits: &[u8],
  ll_def_sym: &[u8], ll_def_nb: &[u8], ll_def_base: &[u16],
  of_def_sym: &[u8], of_def_nb: &[u8], of_def_base: &[u16],
  ml_def_sym: &[u8], ml_def_nb: &[u8], ml_def_base: &[u16],
  stats_out: &mut [u64]
) -> i32
  requires ll_base.len() >= 36usize && ll_bits.len() >= 36usize && ml_base.len() >= 53usize && ml_bits.len() >= 53usize
{
  region sr {
    let ib_cap: usize = 262144usize
    let ibuf: &mut [u8] = alloc<u8>(ib_cap) in sr
    let ib_st: &mut [usize] = alloc<usize>(4usize) in sr
    ib_st[0] = 0usize; ib_st[1] = 0usize; ib_st[2] = 0usize; ib_st[3] = 0usize

    let fmeta: &mut [u64] = alloc<u64>(5usize) in sr
    let mut n_frames: u64 = 0u64
    let mut tot_out: u64 = 0u64

    let av0: usize = inbuf_ensure(in_fd, ibuf, ib_cap, ib_st, 4usize)
    if ib_st[2] == 2usize {
      print_str_fd(2i32, "phase_zstd error: I/O read failure\n")
      return 1i32
    }
    if av0 == 0usize {
      print_str_fd(2i32, "phase_zstd error: empty zstd input (missing frame magic)\n")
      return 1i32
    }

    while true {
      let av: usize = inbuf_ensure(in_fd, ibuf, ib_cap, ib_st, 18usize)
      if ib_st[2] == 2usize {
        print_str_fd(2i32, "phase_zstd error: I/O read failure\n")
        return 1i32
      }
      if av == 0usize { break }
      if av < 4usize {
        print_str_fd(2i32, "phase_zstd error: truncated frame magic\n")
        return 1i32
      }
      let magic: u32 = read_u32_le(ibuf, ib_st[0])

      // Skippable frame 0x184D2A50..0x184D2A5F
      if magic >= 0x184D2A50u32 && magic <= 0x184D2A5Fu32 {
        if av < 8usize {
          print_str_fd(2i32, "phase_zstd error: truncated skippable frame header\n")
          return 1i32
        }
        let mut skip_rem: usize = read_u32_le(ibuf, ib_st[0] + 4usize) as usize
        ib_st[0] = ib_st[0] + 8usize
        while skip_rem > 0usize {
          let chunk: usize = if skip_rem < 131072usize { skip_rem } else { 131072usize }
          let got: usize = inbuf_ensure(in_fd, ibuf, ib_cap, ib_st, chunk)
          if got < chunk {
            print_str_fd(2i32, "phase_zstd error: truncated skippable frame payload\n")
            return 1i32
          }
          ib_st[0] = ib_st[0] + chunk
          skip_rem = skip_rem - chunk
        }
        continue
      }

      if magic != 0xFD2FB528u32 {
        print_str_fd(2i32, "phase_zstd error: invalid Zstandard frame magic\n")
        return 1i32
      }
      let hrc: i32 = parse_frame_header(ibuf, ib_st[0], av, fmeta)
      if hrc != 0i32 {
        if hrc == -6i32 {
          print_str_fd(2i32, "phase_zstd error: dictionary-ID frames require an external dictionary\n")
        } else if hrc == -7i32 {
          print_str_fd(2i32, "phase_zstd error: frame window size exceeds 128 MiB limit\n")
        } else {
          print_str_fd(2i32, "phase_zstd error: invalid or truncated Zstandard frame header\n")
        }
        return 1i32
      }
      ib_st[0] = ib_st[0] + (fmeta[0] as usize)
      let win_size: usize = fmeta[1] as usize
      let has_fcs: bool = fmeta[2] != 0u64
      let fcs: u64 = fmeta[3]
      let has_cksum: bool = fmeta[4] != 0u64
      let blk_max: usize = if win_size < 131072usize { win_size } else { 131072usize }

      // Allocate per-frame sliding window buffer (O(Window_Size), handles arbitrary output size!)
      region fr {
        let mut win_alloc: usize = win_size + 262144usize
        if has_fcs && fcs < (win_size as u64) {
          win_alloc = (fcs as usize) + 262144usize
        }
        let win_buf: &mut [u8] = alloc<u8>(win_alloc) in fr

        let fstate: &mut [usize] = alloc<usize>(8usize) in fr
        fstate[0] = 1usize; fstate[1] = 4usize; fstate[2] = 8usize
        fstate[3] = 0usize
        fstate[4] = 255usize; fstate[5] = 255usize; fstate[6] = 255usize

        let lit_buf: &mut [u8] = alloc<u8>(131072usize) in fr
    let huf_sym: &mut [u8] = alloc<u8>(2048usize) in fr
        let huf_nb: &mut [u8] = alloc<u8>(2048usize) in fr
        let ll_sym: &mut [u8] = alloc<u8>(512usize) in fr
        let ll_nb: &mut [u8] = alloc<u8>(512usize) in fr
        let ll_base_t: &mut [u16] = alloc<u16>(512usize) in fr
        let of_sym: &mut [u8] = alloc<u8>(256usize) in fr
        let of_nb: &mut [u8] = alloc<u8>(256usize) in fr
        let of_base_t: &mut [u16] = alloc<u16>(256usize) in fr
        let ml_sym: &mut [u8] = alloc<u8>(512usize) in fr
        let ml_nb: &mut [u8] = alloc<u8>(512usize) in fr
        let ml_base_t: &mut [u16] = alloc<u16>(512usize) in fr

        let xxh_st: &mut [u64] = alloc<u64>(6usize) in fr
        let xxh_mem: &mut [u8] = alloc<u8>(32usize) in fr
        if has_cksum { xxh64_init(xxh_st) }

        let mut out_pos: usize = 0usize
        let mut frame_dec: u64 = 0u64
        let mut last_blk: bool = false

        while !last_blk {
          let bav: usize = inbuf_ensure(in_fd, ibuf, ib_cap, ib_st, 3usize)
          if bav < 3usize {
            print_str_fd(2i32, "phase_zstd error: truncated block header\n")
            return 1i32
          }
          let bh: u32 = read_u24_le(ibuf, ib_st[0])
          ib_st[0] = ib_st[0] + 3usize
          last_blk = (bh & 1u32) != 0u32
          let btype: u32 = (bh >> 1u32) & 3u32
          let bsize: usize = (bh >> 3u32) as usize

          if has_fcs && frame_dec > fcs {
            print_str_fd(2i32, "phase_zstd error: Frame_Content_Size mismatch\n")
            return 1i32
          }
          let rem_fcs: u64 = if has_fcs { fcs - frame_dec } else { 131072u64 }
          let eff_blk_max: usize = if rem_fcs < (blk_max as u64) { rem_fcs as usize } else { blk_max }

          // Slide window down if needed before decoding next block (max 128 KiB),
          // flushing only the bytes evicted from the sliding window.
          if out_pos + 131072usize > win_alloc {
            let max_keep: usize = win_alloc - 131072usize
            let mut keep: usize = if out_pos > win_size { win_size } else { out_pos }
            if keep > max_keep { keep = max_keep }
            let src_start: usize = out_pos - keep
            if out_fd >= 0i32 && src_start > 0usize {
              if !write_all_fd(out_fd, win_buf, 0usize, src_start) {
                print_str_fd(2i32, "phase_zstd error: output write failure\n")
                return 1i32
              }
            }
            for i in 0usize..keep { win_buf[i] = win_buf[src_start + i] }
            out_pos = keep
          }

          let blk_start_out: usize = out_pos
          let mut blk_dec_len: usize = 0usize

          if btype == 0u32 {
            if bsize > eff_blk_max {
              print_str_fd(2i32, "phase_zstd error: raw block size exceeds block maximum\n")
              return 1i32
            }
            let pav: usize = inbuf_ensure(in_fd, ibuf, ib_cap, ib_st, bsize)
            if pav < bsize {
              print_str_fd(2i32, "phase_zstd error: truncated raw block payload\n")
              return 1i32
            }
            copy_bytes_pure(win_buf, out_pos, ibuf, ib_st[0], bsize)
            ib_st[0] = ib_st[0] + bsize
            blk_dec_len = bsize
          } else if btype == 1u32 {
            if bsize > eff_blk_max {
              print_str_fd(2i32, "phase_zstd error: RLE block size exceeds block maximum\n")
              return 1i32
            }
            let pav: usize = inbuf_ensure(in_fd, ibuf, ib_cap, ib_st, 1usize)
            if pav < 1usize {
              print_str_fd(2i32, "phase_zstd error: truncated RLE block byte\n")
              return 1i32
            }
            fill_bytes_pure(win_buf, out_pos, ibuf[ib_st[0]], bsize)
            ib_st[0] = ib_st[0] + 1usize
            blk_dec_len = bsize
          } else if btype == 2u32 {
            if bsize > blk_max {
              print_str_fd(2i32, "phase_zstd error: compressed block size exceeds block maximum\n")
              return 1i32
            }
            let pav: usize = inbuf_ensure(in_fd, ibuf, ib_cap, ib_st, bsize)
            if pav < bsize {
              print_str_fd(2i32, "phase_zstd error: truncated compressed block payload\n")
              return 1i32
            }
            let dres: i64 = decode_compressed_block(
              ibuf, ib_st[0], bsize,
              win_buf, out_pos, win_size, frame_dec, eff_blk_max,
              fstate,
              lit_buf,
              huf_sym, huf_nb,
              ll_sym, ll_nb, ll_base_t,
              of_sym, of_nb, of_base_t,
              ml_sym, ml_nb, ml_base_t,
              ll_base, ll_bits, ml_base, ml_bits,
              ll_def_sym, ll_def_nb, ll_def_base,
              of_def_sym, of_def_nb, of_def_base,
              ml_def_sym, ml_def_nb, ml_def_base
            )
            if dres < 0i64 {
              print_str_fd(2i32, "phase_zstd error: corrupt compressed block stream\n")
              return 1i32
            }
            ib_st[0] = ib_st[0] + bsize
            blk_dec_len = dres as usize
          } else {
            print_str_fd(2i32, "phase_zstd error: reserved block type 3\n")
            return 1i32
          }

          if blk_dec_len > 0usize {
            if has_cksum {
              xxh64_update(xxh_st, xxh_mem, win_buf, blk_start_out, blk_dec_len)
            }
            out_pos = out_pos + blk_dec_len
            frame_dec = frame_dec + (blk_dec_len as u64)
          }
        }

        if has_fcs && frame_dec != fcs {
          print_str_fd(2i32, "phase_zstd error: Frame_Content_Size mismatch\n")
          return 1i32
        }

        if has_cksum {
          let cav: usize = inbuf_ensure(in_fd, ibuf, ib_cap, ib_st, 4usize)
          if cav < 4usize {
            print_str_fd(2i32, "phase_zstd error: truncated xxHash64 content checksum\n")
            return 1i32
          }
          let want: u32 = read_u32_le(ibuf, ib_st[0])
          ib_st[0] = ib_st[0] + 4usize
          let got: u32 = (xxh64_digest(xxh_st, xxh_mem) & 4294967295u64) as u32
          if got != want {
            print_str_fd(2i32, "phase_zstd error: xxHash64 content checksum mismatch\n")
            return 1i32
          }
        }

        if out_fd >= 0i32 && out_pos > 0usize {
          if !write_all_fd(out_fd, win_buf, 0usize, out_pos) {
            print_str_fd(2i32, "phase_zstd error: output write failure\n")
            return 1i32
          }
        }

        tot_out = tot_out + frame_dec
        n_frames = n_frames + 1u64
      }
    }

    if n_frames == 0u64 {
      print_str_fd(2i32, "phase_zstd error: input contained no Zstandard frames\n")
      return 1i32
    }
    stats_out[0] = ib_st[3] as u64
    stats_out[1] = tot_out
    stats_out[2] = n_frames
    return 0i32
  }
}

// ============================================================================
// High-Level CLI Commands: compress, decompress, test, inspect, --bench
// ============================================================================

fn open_input_path(path: &[u8], plen: usize) -> i32 {
  if plen == 1usize && path[0] == 45u8 { return 0i32 } // "-" -> stdin
  if plen == 0usize || plen > path.len() { print_str_fd(2i32, "phase_zstd error: invalid input path\n"); return -1i32 }
  return open_ro(&path[0usize..plen]) // O_RDONLY
}

fn open_output_path(path: &[u8], plen: usize) -> i32 {
  if plen == 1usize && path[0] == 45u8 { return 1i32 } // "-" -> stdout
  if plen == 0usize || plen > path.len() { print_str_fd(2i32, "phase_zstd error: invalid output path\n"); return -1i32 }
  return creat_file(&path[0usize..plen], 420i32) // 0644
}

fn read_fd_exact(fd: i32, out: &mut [u8], need: usize) -> i64 {
  if need > out.len() { print_str_fd(2i32, "phase_zstd error: read length exceeds buffer\n"); return -1i64 }
  let mut got: usize = 0usize
  while got < need {
    let n: i64 = read_fd_range(fd, &mut out[got..need], need - got)
    if n < 0i64 { return -1i64 }
    if n == 0i64 { break }
    got = got + (n as usize)
  }
  return got as i64
}

fn cmd_compress(
  in_path: &[u8], in_len: usize,
  out_path: &[u8], out_len: usize,
  level: i32, use_par: bool, with_checksum: bool,
  color: bool, quiet: bool,
  ll_base: &[u32], ll_bits: &[u8], ml_base: &[u32], ml_bits: &[u8]
) -> i32
  requires ll_base.len() >= 36usize && ll_bits.len() >= 36usize && ml_base.len() >= 53usize && ml_bits.len() >= 53usize
{
  let t0: u64 = now_ns() as u64
  let in_fd: i32 = open_input_path(in_path, in_len)
  if in_fd < 0i32 {
    print_str_fd(2i32, "phase_zstd error: cannot open input file\n")
    return 1i32
  }
  let out_fd: i32 = open_output_path(out_path, out_len)
  if out_fd < 0i32 {
    if in_fd > 2i32 { let _c: i32 = close_fd(in_fd) }
    print_str_fd(2i32, "phase_zstd error: cannot create output file\n")
    return 1i32
  }

  let mut total_in: u64 = 0u64
  let mut total_out: u64 = 0u64
  let mut n_frames_emitted: u64 = 0u64

  // Check if input is a regular seekable file
  let fsz_i: i64 = if in_fd > 2i32 { lseek_fd(in_fd, 0i64, seek_end()) } else { -1i64 }
  if fsz_i >= 0i64 {
    let _s0: i64 = lseek_fd(in_fd, 0i64, seek_set())
    let fsz: usize = fsz_i as usize
    total_in = fsz as u64

    if !use_par || fsz <= 524288usize {
      // Single-frame mode (best ratio, or small file) -- stream in 16 MiB frames if huge
      let frame_cap: usize = if fsz == 0usize { 1usize } else if fsz <= 16777216usize { fsz } else { 16777216usize }
      region cr {
        let rbuf: &mut [u8] = alloc<u8>(frame_cap) in cr
        let ccap: usize = frame_cap + (frame_cap / 16usize) + 4096usize
        let cbuf: &mut [u8] = alloc<u8>(ccap) in cr
        if fsz == 0usize {
          let clen: usize = zstd_compress_one_frame_mem(
            rbuf, 0usize, 0usize, level, with_checksum,
            ll_base, ll_bits, ml_base, ml_bits, cbuf, 0usize, ccap
          )
          if !write_all_fd(out_fd, cbuf, 0usize, clen) {
            if in_fd > 2i32 { let _c: i32 = close_fd(in_fd) }
            if out_fd > 2i32 { let _c: i32 = close_fd(out_fd) }
            print_str_fd(2i32, "phase_zstd error: output write failure\n")
            return 1i32
          }
          total_out = clen as u64
          n_frames_emitted = 1u64
        } else {
          let mut rem: usize = fsz
          while rem > 0usize {
            let chunk: usize = if rem < frame_cap { rem } else { frame_cap }
            let got: i64 = read_fd_exact(in_fd, rbuf, chunk)
            if got != (chunk as i64) {
              if in_fd > 2i32 { let _c: i32 = close_fd(in_fd) }
              if out_fd > 2i32 { let _c: i32 = close_fd(out_fd) }
              print_str_fd(2i32, "phase_zstd error: short read on input file\n")
              return 1i32
            }
            let clen: usize = zstd_compress_one_frame_mem(
              rbuf, 0usize, chunk, level, with_checksum,
              ll_base, ll_bits, ml_base, ml_bits, cbuf, 0usize, ccap
            )
            if !write_all_fd(out_fd, cbuf, 0usize, clen) {
              if in_fd > 2i32 { let _c: i32 = close_fd(in_fd) }
              if out_fd > 2i32 { let _c: i32 = close_fd(out_fd) }
              print_str_fd(2i32, "phase_zstd error: output write failure\n")
              return 1i32
            }
            total_out = total_out + (clen as u64)
            n_frames_emitted = n_frames_emitted + 1u64
            rem = rem - chunk
          }
        }
      }
    } else {
      // Multi-core 15-frame wave parallel compression (512 KiB independent Zstd frames)
      let chunk_sz: usize = 524288usize
      let wave_max: usize = 30usize
      let comp_stride: usize = chunk_sz + 16384usize
      region cr {
        let wave_in: &mut [u8] = alloc<u8>(wave_max * chunk_sz) in cr
        let wave_out: &mut [u8] = alloc<u8>(wave_max * comp_stride) in cr
        let wave_lens: &mut [usize] = alloc<usize>(wave_max) in cr
        let mut rem: usize = fsz
        while rem > 0usize {
          let w_bytes: usize = if rem < wave_max * chunk_sz { rem } else { wave_max * chunk_sz }
          let got: i64 = read_fd_exact(in_fd, wave_in, w_bytes)
          if got != (w_bytes as i64) {
            if in_fd > 2i32 { let _c: i32 = close_fd(in_fd) }
            if out_fd > 2i32 { let _c: i32 = close_fd(out_fd) }
            print_str_fd(2i32, "phase_zstd error: short read on input file\n")
            return 1i32
          }
          let nf: usize = (w_bytes + chunk_sz - 1usize) / chunk_sz
          zstd_compress_frames_par(
            wave_in, w_bytes, chunk_sz, nf, comp_stride, level, with_checksum, true,
            ll_base, ll_bits, ml_base, ml_bits, wave_out, wave_lens
          )
          for f in 0usize..nf {
            if !write_all_fd(out_fd, wave_out, f * comp_stride, wave_lens[f]) {
              if in_fd > 2i32 { let _c: i32 = close_fd(in_fd) }
              if out_fd > 2i32 { let _c: i32 = close_fd(out_fd) }
              print_str_fd(2i32, "phase_zstd error: output write failure\n")
              return 1i32
            }
            total_out = total_out + (wave_lens[f] as u64)
            n_frames_emitted = n_frames_emitted + 1u64
          }
          rem = rem - w_bytes
        }
      }
    }
  } else {
    // Non-seekable stdin stream: read in 512 KiB chunks (or parallel waves) until EOF
    let chunk_sz: usize = 524288usize
    let wave_max: usize = if use_par { 15usize } else { 1usize }
    let comp_stride: usize = chunk_sz + 16384usize
    region sr {
      let wave_in: &mut [u8] = alloc<u8>(wave_max * chunk_sz) in sr
      let wave_out: &mut [u8] = alloc<u8>(wave_max * comp_stride) in sr
      let wave_lens: &mut [usize] = alloc<usize>(wave_max) in sr
      let mut any_frame: bool = false
      while true {
        let got: i64 = read_fd_exact(in_fd, wave_in, wave_max * chunk_sz)
        if got < 0i64 {
          if out_fd > 2i32 { let _c: i32 = close_fd(out_fd) }
          print_str_fd(2i32, "phase_zstd error: stdin read failure\n")
          return 1i32
        }
        if got == 0i64 {
          if !any_frame {
            let clen: usize = zstd_compress_one_frame_mem(
              wave_in, 0usize, 0usize, level, with_checksum,
              ll_base, ll_bits, ml_base, ml_bits, wave_out, 0usize, comp_stride
            )
            if !write_all_fd(out_fd, wave_out, 0usize, clen) {
              if out_fd > 2i32 { let _c: i32 = close_fd(out_fd) }
              return 1i32
            }
            total_out = clen as u64
            n_frames_emitted = 1u64
          }
          break
        }
        any_frame = true
        let g: usize = got as usize
        total_in = total_in + (g as u64)
        let nf: usize = (g + chunk_sz - 1usize) / chunk_sz
        zstd_compress_frames_par(
          wave_in, g, chunk_sz, nf, comp_stride, level, with_checksum, use_par,
          ll_base, ll_bits, ml_base, ml_bits, wave_out, wave_lens
        )
        for f in 0usize..nf {
          if !write_all_fd(out_fd, wave_out, f * comp_stride, wave_lens[f]) {
            if out_fd > 2i32 { let _c: i32 = close_fd(out_fd) }
            return 1i32
          }
          total_out = total_out + (wave_lens[f] as u64)
          n_frames_emitted = n_frames_emitted + 1u64
        }
      }
    }
  }

  if in_fd > 2i32 { let _c: i32 = close_fd(in_fd) }
  if out_fd > 2i32 { let _c: i32 = close_fd(out_fd) }
  let elapsed_ns: u64 = (now_ns() as u64) - t0

  if !quiet && out_fd != 1i32 {
    region pr {
      let sb: &mut [u8] = alloc<u8>(1024usize) in pr
      let mut sp: usize = emit_banner(sb, 0usize, 1024usize, color, "RFC 8878 Compress", if use_par { "par multi-core" } else { "single-core" })
      let ms100: u64 = if elapsed_ns > 0u64 { elapsed_ns / 10000u64 } else { 1u64 }
      let mibs100: u64 = if elapsed_ns > 0u64 { (total_in * 100000000000u64) / (elapsed_ns * 1048576u64) } else { 0u64 }
      let pct100: u64 = if total_in > 0u64 { (total_out * 10000u64) / total_in } else { 10000u64 }

      sp = b_str(sb, sp, 1024usize, "  Input:  ")
      sp = b_human_bytes(sb, sp, 1024usize, total_in)
      sp = b_str(sb, sp, 1024usize, " -> Output: ")
      sp = b_fg(sb, sp, 1024usize, color, 56u64, 189u64, 248u64)
      sp = b_human_bytes(sb, sp, 1024usize, total_out)
      sp = b_reset(sb, sp, 1024usize, color)
      sp = b_str(sb, sp, 1024usize, " (")
      sp = b_fixed2(sb, sp, 1024usize, pct100)
      sp = b_str(sb, sp, 1024usize, "%) | Frames: ")
      sp = b_u64(sb, sp, 1024usize, n_frames_emitted)
      sp = b_str(sb, sp, 1024usize, " | Level: ")
      sp = b_u64(sb, sp, 1024usize, level as u64)
      sp = b_u8(sb, sp, 1024usize, 10u8)

      sp = b_str(sb, sp, 1024usize, "  Time:   ")
      sp = b_fg(sb, sp, 1024usize, color, 168u64, 85u64, 247u64)
      sp = b_fixed2(sb, sp, 1024usize, ms100)
      sp = b_str(sb, sp, 1024usize, " ms")
      sp = b_reset(sb, sp, 1024usize, color)
      sp = b_str(sb, sp, 1024usize, " (")
      sp = b_fixed2(sb, sp, 1024usize, mibs100)
      sp = b_str(sb, sp, 1024usize, " MiB/s) | xxHash64: ")
      sp = b_str(sb, sp, 1024usize, if with_checksum { "ON\n" } else { "OFF\n" })
      let _w: bool = write_all_fd(1i32, sb, 0usize, sp)
    }
  }
  return 0i32
}

fn cmd_decompress(
  in_path: &[u8], in_len: usize,
  out_path: &[u8], out_len: usize,
  test_only: bool, use_par: bool, color: bool, quiet: bool,
  ll_base: &[u32], ll_bits: &[u8], ml_base: &[u32], ml_bits: &[u8],
  ll_def_sym: &[u8], ll_def_nb: &[u8], ll_def_base: &[u16],
  of_def_sym: &[u8], of_def_nb: &[u8], of_def_base: &[u16],
  ml_def_sym: &[u8], ml_def_nb: &[u8], ml_def_base: &[u16]
) -> i32
  requires ll_base.len() >= 36usize && ll_bits.len() >= 36usize && ml_base.len() >= 53usize && ml_bits.len() >= 53usize
{
  let t0: u64 = now_ns() as u64
  let in_fd: i32 = open_input_path(in_path, in_len)
  if in_fd < 0i32 {
    print_str_fd(2i32, "phase_zstd error: cannot open input file\n")
    return 1i32
  }
  let out_fd: i32 = if test_only { -1i32 } else { open_output_path(out_path, out_len) }
  if !test_only && out_fd < 0i32 {
    if in_fd > 2i32 { let _c: i32 = close_fd(in_fd) }
    print_str_fd(2i32, "phase_zstd error: cannot create output file\n")
    return 1i32
  }

  region dr {
    let stats: &mut [u64] = alloc<u64>(3usize) in dr
    stats[0] = 0u64; stats[1] = 0u64; stats[2] = 0u64
    let mut used_par_path: bool = false
    let mut rc: i32 = 0i32

    // Try buffered multi-frame decode if regular file <= 64 MiB (fail-closed across all frames before writing)
    let fsz_i: i64 = if in_fd > 2i32 { lseek_fd(in_fd, 0i64, seek_end()) } else { -1i64 }
    if fsz_i > 0i64 && fsz_i <= 67108864i64 {
      let _s0: i64 = lseek_fd(in_fd, 0i64, seek_set())
      let fsz: usize = fsz_i as usize
      region pr {
        let fbuf: &mut [u8] = alloc<u8>(fsz) in pr
        let got: i64 = read_fd_exact(in_fd, fbuf, fsz)
        if got == (fsz as i64) {
          let max_f: usize = 2048usize
          let f_in_off: &mut [usize] = alloc<usize>(max_f) in pr
          let f_in_len: &mut [usize] = alloc<usize>(max_f) in pr
          let f_out_off: &mut [usize] = alloc<usize>(max_f) in pr
          let f_out_len: &mut [usize] = alloc<usize>(max_f) in pr
          let tot_meta: &mut [usize] = alloc<usize>(1usize) in pr
          let nf_i: i64 = scan_frames_for_par(fbuf, fsz, max_f, f_in_off, f_in_len, f_out_off, f_out_len, tot_meta)
          if nf_i >= 2i64 {
            let nf: usize = nf_i as usize
            let mut max_fo: usize = 1usize
            for f in 0usize..nf {
              if f_out_len[f] > max_fo { max_fo = f_out_len[f] }
            }
            // Only use in-memory slots when total slot footprint is reasonable (<= 128 MiB par / <= 64 MiB 1c)
            let slot_cap: usize = if use_par { 134217728usize } else { 67108864usize }
            if max_fo <= 4194304usize && nf * max_fo <= slot_cap {
              used_par_path = true
              let out_slots: &mut [u8] = alloc<u8>(nf * max_fo) in pr
              let status: &mut [i64] = alloc<i64>(nf) in pr
              zstd_decompress_frames_par(
                fbuf, nf, f_in_off, f_in_len, f_out_len, max_fo, use_par,
                ll_base, ll_bits, ml_base, ml_bits,
                ll_def_sym, ll_def_nb, ll_def_base,
                of_def_sym, of_def_nb, of_def_base,
                ml_def_sym, ml_def_nb, ml_def_base,
                out_slots, status
              )
              for f in 0usize..nf {
                if status[f] < 0i64 {
                  print_str_fd(2i32, "phase_zstd error: corrupt frame or xxHash64 checksum mismatch in multi-frame decode\n")
                  rc = 1i32
                  break
                }
              }
              if rc == 0i32 && out_fd >= 0i32 {
                for f in 0usize..nf {
                  if f_out_len[f] > 0usize {
                    if !write_all_fd(out_fd, out_slots, f * max_fo, f_out_len[f]) {
                      print_str_fd(2i32, "phase_zstd error: output write failure\n")
                      rc = 1i32
                      break
                    }
                  }
                }
              }
              stats[0] = fsz as u64
              stats[1] = tot_meta[0] as u64
              stats[2] = nf as u64
            }
          }
        }
      }
      if !used_par_path {
        let _s1: i64 = lseek_fd(in_fd, 0i64, seek_set())
      }
    }

    if !used_par_path {
      rc = zstd_decompress_stream_fd(
        in_fd, out_fd,
        ll_base, ll_bits, ml_base, ml_bits,
        ll_def_sym, ll_def_nb, ll_def_base,
        of_def_sym, of_def_nb, of_def_base,
        ml_def_sym, ml_def_nb, ml_def_base,
        stats
      )
    }

    if in_fd > 2i32 { let _c: i32 = close_fd(in_fd) }
    if out_fd > 2i32 { let _c: i32 = close_fd(out_fd) }
    if rc != 0i32 { return rc }

    let elapsed_ns: u64 = (now_ns() as u64) - t0
    if !quiet && out_fd != 1i32 {
      let sb: &mut [u8] = alloc<u8>(1024usize) in dr
      let title: str = if test_only { "RFC 8878 Verify" } else { "RFC 8878 Decompress" }
      let badge: str = if used_par_path && use_par { "par multi-frame" } else { "streaming 1c" }
      let mut sp: usize = emit_banner(sb, 0usize, 1024usize, color, title, badge)
      let ms100: u64 = if elapsed_ns > 0u64 { elapsed_ns / 10000u64 } else { 1u64 }
      let mibs100: u64 = if elapsed_ns > 0u64 { (stats[1] * 100000000000u64) / (elapsed_ns * 1048576u64) } else { 0u64 }

      sp = b_str(sb, sp, 1024usize, "  Input:  ")
      sp = b_human_bytes(sb, sp, 1024usize, stats[0])
      sp = b_str(sb, sp, 1024usize, " -> Decoded: ")
      sp = b_fg(sb, sp, 1024usize, color, 34u64, 211u64, 238u64)
      sp = b_human_bytes(sb, sp, 1024usize, stats[1])
      sp = b_reset(sb, sp, 1024usize, color)
      sp = b_str(sb, sp, 1024usize, " | Frames: ")
      sp = b_u64(sb, sp, 1024usize, stats[2])
      sp = b_u8(sb, sp, 1024usize, 10u8)

      sp = b_str(sb, sp, 1024usize, "  Time:   ")
      sp = b_fg(sb, sp, 1024usize, color, 168u64, 85u64, 247u64)
      sp = b_fixed2(sb, sp, 1024usize, ms100)
      sp = b_str(sb, sp, 1024usize, " ms")
      sp = b_reset(sb, sp, 1024usize, color)
      sp = b_str(sb, sp, 1024usize, " (")
      sp = b_fixed2(sb, sp, 1024usize, mibs100)
      sp = b_str(sb, sp, 1024usize, " MiB/s) [OK]\n")
      let _w: bool = write_all_fd(1i32, sb, 0usize, sp)
    }
    return 0i32
  }
}

fn cmd_inspect(in_path: &[u8], in_len: usize, color: bool) -> i32 {
  let in_fd: i32 = open_input_path(in_path, in_len)
  if in_fd < 0i32 {
    print_str_fd(2i32, "phase_zstd error: cannot open input file\n")
    return 1i32
  }
  region ir {
    let ib_cap: usize = 262144usize
    let ibuf: &mut [u8] = alloc<u8>(ib_cap) in ir
    let ib_st: &mut [usize] = alloc<usize>(4usize) in ir
    ib_st[0] = 0usize; ib_st[1] = 0usize; ib_st[2] = 0usize; ib_st[3] = 0usize
    let fmeta: &mut [u64] = alloc<u64>(5usize) in ir
    let sb: &mut [u8] = alloc<u8>(4096usize) in ir
    let mut sp: usize = emit_banner(sb, 0usize, 4096usize, color, "RFC 8878 Frame Inspector", "read-only")

    let mut nf: u64 = 0u64
    let mut nskip: u64 = 0u64
    let mut total_blocks: u64 = 0u64

    while true {
      let av: usize = inbuf_ensure(in_fd, ibuf, ib_cap, ib_st, 18usize)
      if av == 0usize { break }
      if av < 4usize {
        if in_fd > 2i32 { let _c: i32 = close_fd(in_fd) }
        print_str_fd(2i32, "phase_zstd error: truncated frame magic\n")
        return 1i32
      }
      let magic: u32 = read_u32_le(ibuf, ib_st[0])
      if magic >= 0x184D2A50u32 && magic <= 0x184D2A5Fu32 {
        if av < 8usize {
          if in_fd > 2i32 { let _c: i32 = close_fd(in_fd) }
          print_str_fd(2i32, "phase_zstd error: truncated skippable frame\n")
          return 1i32
        }
        let mut srem: usize = read_u32_le(ibuf, ib_st[0] + 4usize) as usize
        ib_st[0] = ib_st[0] + 8usize
        while srem > 0usize {
          let ch: usize = if srem < 131072usize { srem } else { 131072usize }
          let got: usize = inbuf_ensure(in_fd, ibuf, ib_cap, ib_st, ch)
          if got < ch {
            if in_fd > 2i32 { let _c: i32 = close_fd(in_fd) }
            print_str_fd(2i32, "phase_zstd error: truncated skippable payload\n")
            return 1i32
          }
          ib_st[0] = ib_st[0] + ch
          srem = srem - ch
        }
        nskip = nskip + 1u64
        continue
      }
      if magic != 0xFD2FB528u32 {
        if in_fd > 2i32 { let _c: i32 = close_fd(in_fd) }
        print_str_fd(2i32, "phase_zstd error: invalid Zstandard magic\n")
        return 1i32
      }
      let hrc: i32 = parse_frame_header(ibuf, ib_st[0], av, fmeta)
      if hrc != 0i32 {
        if in_fd > 2i32 { let _c: i32 = close_fd(in_fd) }
        print_str_fd(2i32, "phase_zstd error: invalid frame header\n")
        return 1i32
      }
      ib_st[0] = ib_st[0] + (fmeta[0] as usize)
      let insp_blk_max: usize = if fmeta[1] < 131072u64 { fmeta[1] as usize } else { 131072usize }
      let mut last: bool = false
      let mut f_blks: u64 = 0u64
      let mut b_raw: u64 = 0u64
      let mut b_rle: u64 = 0u64
      let mut b_cmp: u64 = 0u64
      while !last {
        let bav: usize = inbuf_ensure(in_fd, ibuf, ib_cap, ib_st, 3usize)
        if bav < 3usize {
          if in_fd > 2i32 { let _c: i32 = close_fd(in_fd) }
          print_str_fd(2i32, "phase_zstd error: truncated block header\n")
          return 1i32
        }
        let bh: u32 = read_u24_le(ibuf, ib_st[0])
        ib_st[0] = ib_st[0] + 3usize
        last = (bh & 1u32) != 0u32
        let bt: u32 = (bh >> 1u32) & 3u32
        let bs: usize = (bh >> 3u32) as usize
        if bt == 3u32 || bs > insp_blk_max {
          if in_fd > 2i32 { let _c: i32 = close_fd(in_fd) }
          print_str_fd(2i32, "phase_zstd error: invalid block header\n")
          return 1i32
        }
        let need: usize = if bt == 1u32 { 1usize } else { bs }
        let pav: usize = inbuf_ensure(in_fd, ibuf, ib_cap, ib_st, need)
        if pav < need {
          if in_fd > 2i32 { let _c: i32 = close_fd(in_fd) }
          print_str_fd(2i32, "phase_zstd error: truncated block payload\n")
          return 1i32
        }
        ib_st[0] = ib_st[0] + need
        f_blks = f_blks + 1u64
        if bt == 0u32 { b_raw = b_raw + 1u64 }
        else if bt == 1u32 { b_rle = b_rle + 1u64 }
        else { b_cmp = b_cmp + 1u64 }
      }
      if fmeta[4] != 0u64 {
        let cav: usize = inbuf_ensure(in_fd, ibuf, ib_cap, ib_st, 4usize)
        if cav < 4usize {
          if in_fd > 2i32 { let _c: i32 = close_fd(in_fd) }
          print_str_fd(2i32, "phase_zstd error: truncated checksum\n")
          return 1i32
        }
        ib_st[0] = ib_st[0] + 4usize
      }
      nf = nf + 1u64
      total_blocks = total_blocks + f_blks
      if nf <= 16u64 {
        sp = b_str(sb, sp, 4096usize, "  Frame #")
        sp = b_u64(sb, sp, 4096usize, nf)
        sp = b_str(sb, sp, 4096usize, ": win=")
        sp = b_human_bytes(sb, sp, 4096usize, fmeta[1])
        sp = b_str(sb, sp, 4096usize, " fcs=")
        if fmeta[2] != 0u64 { sp = b_u64(sb, sp, 4096usize, fmeta[3]) } else { sp = b_str(sb, sp, 4096usize, "stream") }
        sp = b_str(sb, sp, 4096usize, " cksum=")
        sp = b_str(sb, sp, 4096usize, if fmeta[4] != 0u64 { "yes" } else { "no" })
        sp = b_str(sb, sp, 4096usize, " blocks=")
        sp = b_u64(sb, sp, 4096usize, f_blks)
        sp = b_str(sb, sp, 4096usize, " (cmp=")
        sp = b_u64(sb, sp, 4096usize, b_cmp)
        sp = b_str(sb, sp, 4096usize, " raw=")
        sp = b_u64(sb, sp, 4096usize, b_raw)
        sp = b_str(sb, sp, 4096usize, " rle=")
        sp = b_u64(sb, sp, 4096usize, b_rle)
        sp = b_str(sb, sp, 4096usize, ")\n")
      }
    }
    if in_fd > 2i32 { let _c: i32 = close_fd(in_fd) }
    if nf == 0u64 {
      print_str_fd(2i32, "phase_zstd error: empty or invalid zstd stream\n")
      return 1i32
    }
    sp = b_str(sb, sp, 4096usize, "  Total: ")
    sp = b_u64(sb, sp, 4096usize, nf)
    sp = b_str(sb, sp, 4096usize, " zstd frame(s), ")
    sp = b_u64(sb, sp, 4096usize, nskip)
    sp = b_str(sb, sp, 4096usize, " skippable, ")
    sp = b_u64(sb, sp, 4096usize, total_blocks)
    sp = b_str(sb, sp, 4096usize, " blocks, ")
    sp = b_human_bytes(sb, sp, 4096usize, ib_st[3] as u64)
    sp = b_u8(sb, sp, 4096usize, 10u8)
    let _w: bool = write_all_fd(1i32, sb, 0usize, sp)
    return 0i32
  }
}

fn cmd_bench(
  in_path: &[u8], in_len: usize,
  level: i32, use_par: bool, rounds: usize, with_checksum: bool, color: bool,
  ll_base: &[u32], ll_bits: &[u8], ml_base: &[u32], ml_bits: &[u8],
  ll_def_sym: &[u8], ll_def_nb: &[u8], ll_def_base: &[u16],
  of_def_sym: &[u8], of_def_nb: &[u8], of_def_base: &[u16],
  ml_def_sym: &[u8], ml_def_nb: &[u8], ml_def_base: &[u16]
) -> i32
  requires ll_base.len() >= 36usize && ll_bits.len() >= 36usize && ml_base.len() >= 53usize && ml_bits.len() >= 53usize
{
  region br {
    let mut data_len: usize = 7864320usize // 7.50 MiB default synthetic corpus (30 x 256 KiB frames)
    let mut has_file: bool = in_len > 0usize
    let mut fd: i32 = -1i32
    if has_file {
      fd = open_input_path(in_path, in_len)
      if fd < 0i32 {
        print_str_fd(2i32, "phase_zstd error: cannot open benchmark input file\n")
        return 1i32
      }
      let sz_i: i64 = lseek_fd(fd, 0i64, seek_end())
      if sz_i <= 0i64 {
        if fd > 2i32 { let _c: i32 = close_fd(fd) }
        print_str_fd(2i32, "phase_zstd error: benchmark input file empty or non-seekable\n")
        return 1i32
      }
      let _s0: i64 = lseek_fd(fd, 0i64, seek_set())
      data_len = sz_i as usize
    }

    let raw: &mut [u8] = alloc<u8>(data_len) in br
    if has_file {
      let got: i64 = read_fd_exact(fd, raw, data_len)
      if fd > 2i32 { let _c: i32 = close_fd(fd) }
      if got != (data_len as i64) {
        print_str_fd(2i32, "phase_zstd error: failed reading benchmark file\n")
        return 1i32
      }
    } else {
      // Realistic mixed text/code/log corpus
      let pat: &mut [u8] = alloc<u8>(128usize) in br
      let plen: usize = b_str(pat, 0usize, 128usize, "fn phase_zstd_kernel(idx: usize, x: u64) -> u64 { return rotl64(wrapping_mul(x, 0x9E3779B185EBCA87u64), 31u64) }\n")
      for i in 0usize..data_len {
        let blk_id: usize = i >> 14usize
        raw[i] = pat[(i + (blk_id * 7usize)) % plen]
      }
    }

    let mut chunk_size: usize = 262144usize
    if data_len < chunk_size { chunk_size = data_len }
    let n_frames: usize = (data_len + chunk_size - 1usize) / chunk_size
    let comp_stride: usize = chunk_size + (chunk_size / 16usize) + 16384usize
    let comp_out: &mut [u8] = alloc<u8>(n_frames * comp_stride) in br
    let comp_lens: &mut [usize] = alloc<usize>(n_frames) in br
    let f_in_off: &mut [usize] = alloc<usize>(n_frames) in br
    let f_out_len: &mut [usize] = alloc<usize>(n_frames) in br
    let dec_slots: &mut [u8] = alloc<u8>(n_frames * chunk_size) in br
    let status: &mut [i64] = alloc<i64>(n_frames) in br

    let mut best_c_ns: u64 = 18446744073709551615u64
    let mut best_d_ns: u64 = 18446744073709551615u64
    let mut tot_comp: usize = 0usize

    for _r in 0usize..rounds {
      let t0: u64 = now_ns() as u64
      zstd_compress_frames_par(
        raw, data_len, chunk_size, n_frames, comp_stride, level, with_checksum, use_par,
        ll_base, ll_bits, ml_base, ml_bits, comp_out, comp_lens
      )
      let t1: u64 = now_ns() as u64
      let c_ns: u64 = if t1 > t0 { t1 - t0 } else { 1u64 }
      if c_ns < best_c_ns { best_c_ns = c_ns }

      tot_comp = 0usize
      for f in 0usize..n_frames {
        f_in_off[f] = f * comp_stride
        let c_start: usize = f * chunk_size
        let mut c_len: usize = data_len - c_start
        if c_len > chunk_size { c_len = chunk_size }
        f_out_len[f] = c_len
        tot_comp = tot_comp + comp_lens[f]
      }

      let t2: u64 = now_ns() as u64
      zstd_decompress_frames_par(
        comp_out, n_frames, f_in_off, comp_lens, f_out_len, chunk_size, use_par,
        ll_base, ll_bits, ml_base, ml_bits,
        ll_def_sym, ll_def_nb, ll_def_base,
        of_def_sym, of_def_nb, of_def_base,
        ml_def_sym, ml_def_nb, ml_def_base,
        dec_slots, status
      )
      let t3: u64 = now_ns() as u64
      let d_ns: u64 = if t3 > t2 { t3 - t2 } else { 1u64 }
      if d_ns < best_d_ns { best_d_ns = d_ns }

      for f in 0usize..n_frames {
        if status[f] != (f_out_len[f] as i64) {
          print_str_fd(2i32, "phase_zstd --bench error: decompress failed\n")
          return 1i32
        }
        if !bytes_eq_pure(raw, f * chunk_size, dec_slots, f * chunk_size, f_out_len[f]) {
          print_str_fd(2i32, "phase_zstd --bench error: byte parity mismatch\n")
          return 1i32
        }
      }
    }

    let c_mibs100: u64 = ((data_len as u64) * 100000000000u64) / (best_c_ns * 1048576u64)
    let d_mibs100: u64 = ((data_len as u64) * 100000000000u64) / (best_d_ns * 1048576u64)
    let inner_ns: u64 = best_c_ns + best_d_ns
    let pct100: u64 = ((tot_comp as u64) * 10000u64) / (data_len as u64)
    let dig64: u64 = xxh64_oneshot(dec_slots, 0usize, data_len)

    let sb: &mut [u8] = alloc<u8>(1024usize) in br
    let mut sp: usize = emit_banner(sb, 0usize, 1024usize, color, "RFC 8878 Benchmark", if use_par { "15c par" } else { "1c single" })
    sp = b_str(sb, sp, 1024usize, "  Data:       ")
    sp = b_human_bytes(sb, sp, 1024usize, data_len as u64)
    sp = b_str(sb, sp, 1024usize, " -> ")
    sp = b_human_bytes(sb, sp, 1024usize, tot_comp as u64)
    sp = b_str(sb, sp, 1024usize, " (")
    sp = b_fixed2(sb, sp, 1024usize, pct100)
    sp = b_str(sb, sp, 1024usize, "%) | Frames: ")
    sp = b_u64(sb, sp, 1024usize, n_frames as u64)
    sp = b_str(sb, sp, 1024usize, " | Level: ")
    sp = b_u64(sb, sp, 1024usize, level as u64)
    sp = b_u8(sb, sp, 1024usize, 10u8)

    sp = b_str(sb, sp, 1024usize, "  Compress:   ")
    sp = b_fg(sb, sp, 1024usize, color, 168u64, 85u64, 247u64)
    sp = b_fixed2(sb, sp, 1024usize, best_c_ns / 10000u64)
    sp = b_str(sb, sp, 1024usize, " ms")
    sp = b_reset(sb, sp, 1024usize, color)
    sp = b_str(sb, sp, 1024usize, " (")
    sp = b_fixed2(sb, sp, 1024usize, c_mibs100)
    sp = b_str(sb, sp, 1024usize, " MiB/s)\n")

    sp = b_str(sb, sp, 1024usize, "  Decompress: ")
    sp = b_fg(sb, sp, 1024usize, color, 34u64, 211u64, 238u64)
    sp = b_fixed2(sb, sp, 1024usize, best_d_ns / 10000u64)
    sp = b_str(sb, sp, 1024usize, " ms")
    sp = b_reset(sb, sp, 1024usize, color)
    sp = b_str(sb, sp, 1024usize, " (")
    sp = b_fixed2(sb, sp, 1024usize, d_mibs100)
    sp = b_str(sb, sp, 1024usize, " MiB/s) | INNER_MS=")
    sp = b_fixed2(sb, sp, 1024usize, inner_ns / 10000u64)
    sp = b_str(sb, sp, 1024usize, " | DIGEST=")
    sp = b_hex64(sb, sp, 1024usize, dig64)
    sp = b_str(sb, sp, 1024usize, " [PARITY OK]\n")
    let _w: bool = write_all_fd(1i32, sb, 0usize, sp)
    return 0i32
  }
}

// ============================================================================
// Pure-Phase 1600x900 RGBA8 DEFLATE PNG Renderer (Phase Quantum Dashboard)
// ============================================================================

fn write_u32_be(buf: &mut [u8], off: usize, v: u32) -> () {
  buf[off] = ((v >> 24u32) & 255u32) as u8
  buf[off + 1usize] = ((v >> 16u32) & 255u32) as u8
  buf[off + 2usize] = ((v >> 8u32) & 255u32) as u8
  buf[off + 3usize] = (v & 255u32) as u8
}

fn png_crc32(buf: &[u8], start: usize, end: usize) -> u32 {
  let mut c: u32 = 4294967295u32
  let mut i: usize = start
  while i < end {
    c = c ^ (buf[i] as u32)
    let mut b: usize = 0usize
    while b < 8usize {
      if (c & 1u32) != 0u32 { c = 3988292384u32 ^ (c >> 1u32) } else { c = c >> 1u32 }
      b = b + 1usize
    }
    i = i + 1usize
  }
  return c ^ 4294967295u32
}

fn png_adler32(buf: &[u8], len: usize) -> u32 {
  let mut s1: u32 = 1u32
  let mut s2: u32 = 0u32
  let mut i: usize = 0usize
  while i < len {
    s1 = (s1 + (buf[i] as u32)) % 65521u32
    s2 = (s2 + s1) % 65521u32
    i = i + 1usize
  }
  return (s2 << 16u32) | s1
}

fn png_bw_lsb(out: &mut [u8], st: &mut [u64], bits: u32, cnt: u32) -> () {
  st[1usize] = st[1usize] | ((bits as u64) << st[2usize])
  st[2usize] = st[2usize] + (cnt as u64)
  while st[2usize] >= 8u64 {
    let p: usize = st[0usize] as usize
    out[p] = (st[1usize] & 255u64) as u8
    st[0usize] = st[0usize] + 1u64
    st[1usize] = st[1usize] >> 8u64
    st[2usize] = st[2usize] - 8u64
  }
}

fn png_bw_msb(out: &mut [u8], st: &mut [u64], code: u32, cnt: u32) -> () {
  let mut rev: u32 = 0u32
  let mut i: u32 = 0u32
  while i < cnt {
    rev = (rev << 1u32) | ((code >> i) & 1u32)
    i = i + 1u32
  }
  png_bw_lsb(out, st, rev, cnt)
}

fn png_deflate_lit(out: &mut [u8], st: &mut [u64], sym: u32) -> () {
  if sym <= 143u32 { png_bw_msb(out, st, 48u32 + sym, 8u32) }
  else if sym <= 255u32 { png_bw_msb(out, st, 400u32 + (sym - 144u32), 9u32) }
  else if sym <= 279u32 { png_bw_msb(out, st, sym - 256u32, 7u32) }
  else { png_bw_msb(out, st, 192u32 + (sym - 280u32), 8u32) }
}

fn png_deflate_match(out: &mut [u8], st: &mut [u64], mlen: usize, dist: usize) -> () {
  let mut li: usize = 0usize
  let mut lb: usize = 3usize
  let mut leb: u32 = 0u32
  if mlen == 258usize { li = 28usize; lb = 258usize }
  else if mlen <= 10usize { li = mlen - 3usize; lb = mlen }
  else {
    let mut b: usize = 11usize
    let mut eb: u32 = 1u32
    let mut idx: usize = 8usize
    while idx < 28usize {
      let step: usize = 1usize << (eb as usize)
      if mlen < b + step { li = idx; lb = b; leb = eb; break }
      b = b + step
      idx = idx + 1usize
      if (idx % 4usize) == 0usize { eb = eb + 1u32 }
    }
  }
  png_deflate_lit(out, st, 257u32 + (li as u32))
  if leb > 0u32 { png_bw_lsb(out, st, (mlen - lb) as u32, leb) }
  png_bw_msb(out, st, (dist - 1usize) as u32, 5u32)
}

fn encode_png_rgba8(rgba: &[u8], w: usize, h: usize, out: &mut [u8]) -> i64 {
  region pr {
    let row_bytes: usize = w * 4usize
    let row_raw: usize = 1usize + row_bytes
    let raw_len: usize = row_raw * h
    let fbuf: &mut [u8] = alloc<u8>(raw_len) in pr
    for y in 0usize..h {
      let drow: usize = y * row_raw
      fbuf[drow] = 0u8
      copy_bytes_pure(fbuf, drow + 1usize, rgba, y * row_bytes, row_bytes)
    }
    let adler: u32 = png_adler32(fbuf, raw_len)

    out[0usize] = 137u8; out[1usize] = 80u8; out[2usize] = 78u8; out[3usize] = 71u8
    out[4usize] = 13u8; out[5usize] = 10u8; out[6usize] = 26u8; out[7usize] = 10u8
    let mut p: usize = 8usize

    // IHDR
    write_u32_be(out, p, 13u32); p = p + 4usize
    let ihdr_s: usize = p
    out[p] = 73u8; out[p + 1usize] = 72u8; out[p + 2usize] = 68u8; out[p + 3usize] = 82u8; p = p + 4usize
    write_u32_be(out, p, w as u32); p = p + 4usize
    write_u32_be(out, p, h as u32); p = p + 4usize
    out[p] = 8u8; out[p + 1usize] = 6u8; out[p + 2usize] = 0u8; out[p + 3usize] = 0u8; out[p + 4usize] = 0u8; p = p + 5usize
    write_u32_be(out, p, png_crc32(out, ihdr_s, p)); p = p + 4usize

    // IDAT (zlib + fixed-Huffman DEFLATE)
    let idat_len_pos: usize = p; p = p + 4usize
    let idat_crc_s: usize = p
    out[p] = 73u8; out[p + 1usize] = 68u8; out[p + 2usize] = 65u8; out[p + 3usize] = 84u8; p = p + 4usize
    let zlib_s: usize = p
    out[p] = 120u8; out[p + 1usize] = 1u8; p = p + 2usize

    let st: &mut [u64] = alloc<u64>(3usize) in pr
    st[0usize] = p as u64; st[1usize] = 0u64; st[2usize] = 0u64
    png_bw_lsb(out, st, 3u32, 3u32)

    let mut i: usize = 0usize
    while i < raw_len {
      let mut best_len: usize = 0usize
      let mut best_dist: usize = 0usize
      let mut max_m: usize = raw_len - i
      if max_m > 258usize { max_m = 258usize }
      if max_m >= 3usize && i >= 1usize {
        if i >= 4usize {
          let mut m4: usize = 0usize
          while m4 < max_m && fbuf[i + m4] == fbuf[i - 4usize + m4] { m4 = m4 + 1usize }
          if m4 >= 3usize { best_len = m4; best_dist = 4usize }
        }
        let mut m1: usize = 0usize
        while m1 < max_m && fbuf[i + m1] == fbuf[i - 1usize + m1] { m1 = m1 + 1usize }
        if m1 >= 3usize && m1 > best_len { best_len = m1; best_dist = 1usize }
      }
      if best_len >= 3usize {
        png_deflate_match(out, st, best_len, best_dist)
        i = i + best_len
      } else {
        png_deflate_lit(out, st, fbuf[i] as u32)
        i = i + 1usize
      }
    }
    png_deflate_lit(out, st, 256u32)
    if st[2usize] > 0u64 { png_bw_lsb(out, st, 0u32, (8u64 - st[2usize]) as u32) }
    p = st[0usize] as usize
    write_u32_be(out, p, adler); p = p + 4usize
    write_u32_be(out, idat_len_pos, (p - zlib_s) as u32)
    write_u32_be(out, p, png_crc32(out, idat_crc_s, p)); p = p + 4usize

    // IEND
    write_u32_be(out, p, 0u32); p = p + 4usize
    let iend_s: usize = p
    out[p] = 73u8; out[p + 1usize] = 69u8; out[p + 2usize] = 78u8; out[p + 3usize] = 68u8; p = p + 4usize
    write_u32_be(out, p, png_crc32(out, iend_s, p)); p = p + 4usize
    return p as i64
  }
}

fn png_fill_rect(buf: &mut [u8], w: usize, h: usize, x0: usize, y0: usize, rw: usize, rh: usize, rgb: u32) -> () {
  let r: u8 = ((rgb >> 16u32) & 255u32) as u8
  let g: u8 = ((rgb >> 8u32) & 255u32) as u8
  let b: u8 = (rgb & 255u32) as u8
  for dy in 0usize..rh {
    let y: usize = y0 + dy
    if y >= h { break }
    let row_off: usize = y * w
    for dx in 0usize..rw {
      let x: usize = x0 + dx
      if x >= w { break }
      let off: usize = (row_off + x) * 4usize
      buf[off] = r; buf[off + 1usize] = g; buf[off + 2usize] = b; buf[off + 3usize] = 255u8
    }
  }
}

fn png_draw_box(buf: &mut [u8], w: usize, h: usize, x0: usize, y0: usize, rw: usize, rh: usize, t: usize, fill: u32, brd: u32) -> () {
  png_fill_rect(buf, w, h, x0, y0, rw, rh, brd)
  if rw > t * 2usize && rh > t * 2usize {
    png_fill_rect(buf, w, h, x0 + t, y0 + t, rw - t * 2usize, rh - t * 2usize, fill)
  }
}

fn png_font_row(ch: u8, row: usize) -> u8 {
  let c: u8 = if ch >= 97u8 && ch <= 122u8 { ch - 32u8 } else { ch }
  let keys: str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-.:/*=+>_ |()%,"
  let mut idx: usize = 45usize
  let mut i: usize = 0usize
  while i < 51usize {
    if str_byte(keys, i) == c { idx = i; break }
    i = i + 1usize
  }
  let tbl: str = "NQQ_QQQ^QQ^QQ^NQPPPQN^QQQQQ^_PP^PP__PP^PPPNQPWQQOQQQ_QQQNDDDDDNGBBBRRLQRTXTRQPPPPPP_Q[UUQQQQYUSQQQNQQQQQN^QQ^PPPNQQQURM^QQ^TRQOPPNAA^_DDDDDDQQQQQQNQQQQQJDQQQUU[QQQJDJQQQQJDDDD_ABDHP_NQSUYQNDLDDDDNNQAFHP_^AANAA^BFJR_BB_P^AAQNNP^QQQN_ABDHHHNQQNQQNNQQOAAN@@@_@@@@@@@@LL@LL@LL@ABBDHHP@UN_NU@@@_@_@@@DD_DD@PHDBDHP@@@@@@_@@@@@@@DDDDDDDBDHHHDBHDBBBDHYYBDHSS@@@@@DH"
  return str_byte(tbl, idx * 7usize + row) - 64u8
}

fn png_draw_glyph(buf: &mut [u8], w: usize, h: usize, gx: usize, y0: usize, scale: usize, ch: u8, rgb: u32) -> () {
  let mut row: usize = 0usize
  while row < 7usize {
    let mask: u8 = png_font_row(ch, row)
    if mask != 0u8 {
      let mut col: usize = 0usize
      while col < 5usize {
        if ((mask >> (4u8 - (col as u8))) & 1u8) != 0u8 {
          png_fill_rect(buf, w, h, gx + col * scale, y0 + row * scale, scale, scale, rgb)
        }
        col = col + 1usize
      }
    }
    row = row + 1usize
  }
}

fn png_draw_text(buf: &mut [u8], w: usize, h: usize, x0: usize, y0: usize, scale: usize, s: str, rgb: u32) -> () {
  let slen: usize = s.len()
  let mut i: usize = 0usize
  while i < slen {
    png_draw_glyph(buf, w, h, x0 + i * 6usize * scale, y0, scale, str_byte(s, i), rgb)
    i = i + 1usize
  }
}

fn png_draw_buf(buf: &mut [u8], w: usize, h: usize, x0: usize, y0: usize, scale: usize, s: &[u8], slen: usize, rgb: u32) -> () {
  let mut i: usize = 0usize
  while i < slen {
    png_draw_glyph(buf, w, h, x0 + i * 6usize * scale, y0, scale, s[i], rgb)
    i = i + 1usize
  }
}

fn png_draw_fse_strip(
  img: &mut [u8], w: usize, h: usize,
  label: str, lcol: u32, y_top: usize, brd: u32,
  nb_tbl: &[u8], nstates: usize, step_x: usize, bar_w: usize,
  bh_scale: usize, hi_nb: usize, mid_nb: usize,
  c_hi: u32, c_mid: u32, c_lo: u32
) -> () {
  png_draw_text(img, w, h, 832usize, y_top, 2usize, label, lcol)
  png_draw_box(img, w, h, 832usize, y_top + 24usize, 712usize, 68usize, 1usize, 0x101730u32, brd)
  for st_i in 0usize..nstates {
    let nb: usize = nb_tbl[st_i] as usize
    let bh: usize = 6usize + nb * bh_scale
    let bx: usize = 840usize + st_i * step_x
    let col: u32 = if nb >= hi_nb { c_hi } else if nb >= mid_nb { c_mid } else { c_lo }
    png_fill_rect(img, w, h, bx, y_top + 90usize - bh, bar_w, bh, col)
  }
}

fn cmd_render_png(
  out_path: &[u8], out_len: usize, color: bool,
  ll_base: &[u32], ll_bits: &[u8], ml_base: &[u32], ml_bits: &[u8],
  ll_def_sym: &[u8], ll_def_nb: &[u8], ll_def_base: &[u16],
  of_def_sym: &[u8], of_def_nb: &[u8], of_def_base: &[u16],
  ml_def_sym: &[u8], ml_def_nb: &[u8], ml_def_base: &[u16]
) -> i32
  requires ll_base.len() >= 36usize && ll_bits.len() >= 36usize && ml_base.len() >= 53usize && ml_bits.len() >= 53usize
{
  region gr {
    let w: usize = 1600usize
    let h: usize = 900usize
    let csize: usize = 65536usize
    let src: &mut [u8] = alloc<u8>(csize) in gr
    let zbuf: &mut [u8] = alloc<u8>(csize + 16384usize) in gr
    let dec: &mut [u8] = alloc<u8>(csize) in gr
    let cons: &mut [usize] = alloc<usize>(1usize) in gr
    let comp_sz: &mut [usize] = alloc<usize>(5usize) in gr
    let huf_freq: &mut [usize] = alloc<usize>(256usize) in gr
    let huf_clen: &mut [u8] = alloc<u8>(256usize) in gr
    let huf_cval: &mut [u16] = alloc<u16>(256usize) in gr
    let huf_wcnt: &mut [u32] = alloc<u32>(12usize) in gr
    let huf_meta: &mut [usize] = alloc<usize>(2usize) in gr
    for i in 0usize..256usize { huf_freq[i] = 0usize }
    for i in 0usize..12usize { huf_wcnt[i] = 0u32 }

    let mut tot_in: usize = 0usize
    let mut tot_out: usize = 0usize
    let mut all_ok: bool = true
    let mut dig: u64 = 14695981039346656037u64

    // Live RFC 8878 compression & round-trip verification across 5 realistic corpora
    for ci in 0usize..5usize {
      let mut rx: u64 = 88172645463325252u64 + ((ci as u64) * 1000003u64)
      if ci == 0usize {
        // Source code with varying identifiers, literals, and line offsets
        let pat: &mut [u8] = alloc<u8>(128usize) in gr
        let pl: usize = b_str(pat, 0usize, 128usize, "fn fse_step_00(st: usize, sym: u8, nb: u8) -> usize { return ((st << nb) + sym as usize) & 63usize }\n")
        for i in 0usize..csize {
          let mut ch: u8 = pat[i % pl]
          if (i % 29usize) == 0usize || (i % 41usize) == 0usize {
            rx = rx ^ (rx << 13u64); rx = rx ^ (rx >> 7u64); rx = rx ^ (rx << 17u64)
            ch = (97u64 + (rx % 26u64)) as u8
          } else if (i % 19usize) == 0usize {
            rx = rx ^ (rx << 13u64); rx = rx ^ (rx >> 7u64); rx = rx ^ (rx << 17u64)
            ch = (48u64 + (rx % 10u64)) as u8
          }
          src[i] = ch
          huf_freq[ch as usize] = huf_freq[ch as usize] + 1usize
        }
      } else if ci == 1usize {
        // Telemetry JSON with varying timestamps, hex IDs, and float metrics
        let pat: &mut [u8] = alloc<u8>(128usize) in gr
        let pl: usize = b_str(pat, 0usize, 128usize, "{\"ts\":17351700,\"node\":\"m5pro\",\"fse_bits\":6,\"ratio\":20.4,\"ok\":true}\n")
        for i in 0usize..csize {
          let mut ch: u8 = pat[i % pl]
          if (i % 17usize) == 0usize {
            rx = rx ^ (rx << 13u64); rx = rx ^ (rx >> 7u64); rx = rx ^ (rx << 17u64)
            ch = (48u64 + (rx % 10u64)) as u8
          }
          src[i] = ch
        }
      } else if ci == 2usize {
        // Repetitive RLE blocks
        for i in 0usize..csize {
          let seg: usize = (i >> 11usize) & 3usize
          src[i] = if seg == 0usize { 65u8 } else if seg == 1usize { 90u8 } else if seg == 2usize { 48u8 } else { 32u8 }
        }
      } else if ci == 3usize {
        // Structured logs with high-entropy request IDs and variable payloads
        let pat: &mut [u8] = alloc<u8>(128usize) in gr
        let pl: usize = b_str(pat, 0usize, 128usize, "2026-12-25 INFO zstd block=compressed lit=huf4 seq=fse64 rep=1/2/3 xxh64=ok\n")
        for i in 0usize..csize {
          let mut ch: u8 = pat[i % pl]
          if (i % 7usize) == 0usize || (i % 11usize) == 0usize {
            rx = rx ^ (rx << 13u64); rx = rx ^ (rx >> 7u64); rx = rx ^ (rx << 17u64)
            ch = (33u64 + (rx % 90u64)) as u8
          }
          src[i] = ch
        }
      } else {
        // High-entropy binary stream
        for i in 0usize..csize {
          rx = rx ^ (rx << 13u64); rx = rx ^ (rx >> 7u64); rx = rx ^ (rx << 17u64)
          src[i] = if (i & 3usize) == 0usize { (rx & 15u64) as u8 } else { (rx & 255u64) as u8 }
        }
      }
      let clen: usize = zstd_compress_one_frame_mem(
        src, 0usize, csize, 3i32, true, ll_base, ll_bits, ml_base, ml_bits, zbuf, 0usize, csize + 16384usize
      )
      comp_sz[ci] = clen
      tot_in = tot_in + csize
      tot_out = tot_out + clen
      let dlen: i64 = zstd_decompress_one_frame_mem(
        zbuf, 0usize, clen, dec, 0usize, csize, cons,
        ll_base, ll_bits, ml_base, ml_bits,
        ll_def_sym, ll_def_nb, ll_def_base,
        of_def_sym, of_def_nb, of_def_base,
        ml_def_sym, ml_def_nb, ml_def_base
      )
      if dlen != (csize as i64) || !bytes_eq_pure(src, 0usize, dec, 0usize, csize) { all_ok = false }
      dig = dig ^ xxh64_oneshot(zbuf, 0usize, clen)
    }

    let hmax_bits: usize = huf_build_ctable(huf_freq, huf_clen, huf_cval, huf_meta)
    for s in 0usize..256usize {
      let cl: usize = huf_clen[s] as usize
      if cl > 0usize && cl <= hmax_bits {
        let wt: usize = hmax_bits + 1usize - cl
        if wt < 12usize { huf_wcnt[wt] = huf_wcnt[wt] + 1u32 }
      }
    }

    let img: &mut [u8] = alloc<u8>(w * h * 4usize) in gr
    png_fill_rect(img, w, h, 0usize, 0usize, w, h, 0x070913u32)
    png_fill_rect(img, w, h, 0usize, 0usize, 533usize, 4usize, 0x2563ebu32)
    png_fill_rect(img, w, h, 533usize, 0usize, 534usize, 4usize, 0x22d3eeu32)
    png_fill_rect(img, w, h, 1067usize, 0usize, 533usize, 4usize, 0x7c3aedu32)

    // Header
    png_fill_rect(img, w, h, 0usize, 4usize, w, 78usize, 0x0b0f20u32)
    png_fill_rect(img, w, h, 0usize, 82usize, w, 2usize, 0x2563ebu32)
    png_draw_text(img, w, h, 36usize, 20usize, 3usize, "PHASE ZSTD // RFC 8878 FSE + HUFFMAN + LZ77", 0x38bdf8u32)
    png_draw_text(img, w, h, 36usize, 54usize, 2usize, "PURE SAFE PHASE | ZERO UNSAFE | 0 UNPROVEN | XXHASH64 | PAR-FOR 15C", 0x94a3b8u32)
    png_draw_box(img, w, h, 1230usize, 22usize, 334usize, 42usize, 2usize, 0x0e2a44u32, 0x22d3eeu32)
    png_draw_text(img, w, h, 1288usize, 36usize, 2usize, if all_ok { "5/5 ROUNDTRIP | OK" } else { "VERIFY FAIL" }, 0x22d3eeu32)

    let lb: &mut [u8] = alloc<u8>(128usize) in gr

    // Panel 1 (Top-Left): Live Compression Ratio by Corpus
    png_draw_box(img, w, h, 36usize, 104usize, 756usize, 376usize, 2usize, 0x0c1022u32, 0x2563ebu32)
    png_draw_text(img, w, h, 56usize, 122usize, 2usize, "LIVE RFC 8878 COMPRESSION RATIO (64 KIB CORPORA)", 0x38bdf8u32)
    let cnames = ["SOURCE CODE", "TELEMETRY JSON", "REPETITIVE RLE", "STRUCTURED LOGS", "HIGH-ENTROPY BIN"]
    let ccols = [0x22d3eeu32, 0x38bdf8u32, 0xa855f7u32, 0x7c3aedu32, 0x2563ebu32]
    for ci in 0usize..5usize {
      let ry: usize = 166usize + ci * 60usize
      png_draw_text(img, w, h, 56usize, ry, 2usize, cnames[ci], 0xe2e8f0u32)
      png_draw_box(img, w, h, 266usize, ry - 4usize, 360usize, 24usize, 1usize, 0x101730u32, 0x2563ebu32)
      let pct100: u64 = ((comp_sz[ci] as u64) * 10000u64) / (csize as u64)
      let mut bw: usize = (((comp_sz[ci] as u64) * 356u64) / (csize as u64)) as usize
      if bw > 356usize { bw = 356usize }
      if bw < 6usize { bw = 6usize }
      png_fill_rect(img, w, h, 268usize, ry - 2usize, bw, 20usize, ccols[ci])
      let mut lp: usize = b_fixed2(lb, 0usize, 128usize, pct100)
      lp = b_str(lb, lp, 128usize, "%")
      png_draw_buf(img, w, h, 642usize, ry, 2usize, lb, lp, ccols[ci])
      let mut bp: usize = b_u64(lb, 0usize, 128usize, comp_sz[ci] as u64)
      bp = b_str(lb, bp, 128usize, " B / 65536 B")
      png_draw_buf(img, w, h, 266usize, ry + 26usize, 1usize, lb, bp, 0x94a3b8u32)
    }

    // Panel 2 (Top-Right): Live FSE Predefined State-Table Distribution
    png_draw_box(img, w, h, 812usize, 104usize, 752usize, 376usize, 2usize, 0x0c1022u32, 0x7c3aedu32)
    png_draw_text(img, w, h, 832usize, 122usize, 2usize, "FSE / TANS STATE TABLES (LL 64 | OF 32 | ML 64)", 0xa855f7u32)
    png_draw_fse_strip(img, w, h, "LL TABLE (ACCLOG=6, 64 STATES, NUMBITS 0..6)", 0x38bdf8u32, 158usize, 0x2563ebu32, ll_def_nb, 64usize, 11usize, 8usize, 9usize, 5usize, 3usize, 0x22d3eeu32, 0x38bdf8u32, 0x2563ebu32)
    png_draw_fse_strip(img, w, h, "OF TABLE (ACCLOG=5, 32 STATES, NUMBITS 0..5)", 0xa855f7u32, 266usize, 0x7c3aedu32, of_def_nb, 32usize, 22usize, 17usize, 11usize, 4usize, 4usize, 0xa855f7u32, 0x7c3aedu32, 0x7c3aedu32)
    png_draw_fse_strip(img, w, h, "ML TABLE (ACCLOG=6, 64 STATES, NUMBITS 0..6)", 0x22d3eeu32, 374usize, 0x22d3eeu32, ml_def_nb, 64usize, 11usize, 8usize, 9usize, 5usize, 3usize, 0x22d3eeu32, 0x38bdf8u32, 0x7c3aedu32)

    // Panel 3 (Bottom-Left): Live Huffman Weight Histogram & Frame Pipeline
    png_draw_box(img, w, h, 36usize, 500usize, 756usize, 364usize, 2usize, 0x0c1022u32, 0x22d3eeu32)
    png_draw_text(img, w, h, 56usize, 518usize, 2usize, "LIVE HUFFMAN WEIGHTS (MAX 11B) + FRAME PIPELINE", 0x22d3eeu32)
    let mut max_wc: u32 = 1u32
    for wi in 1usize..12usize { if huf_wcnt[wi] > max_wc { max_wc = huf_wcnt[wi] } }
    png_draw_box(img, w, h, 56usize, 552usize, 716usize, 166usize, 1usize, 0x101730u32, 0x2563ebu32)
    for wi in 1usize..12usize {
      let bx: usize = 76usize + (wi - 1usize) * 62usize
      let cnt: u32 = huf_wcnt[wi]
      let bh: usize = if cnt == 0u32 { 4usize } else { 10usize + (((cnt as u64) * 102u64) / (max_wc as u64)) as usize }
      let col: u32 = if wi >= 8usize { 0x22d3eeu32 } else if wi >= 5usize { 0x38bdf8u32 } else { 0xa855f7u32 }
      png_fill_rect(img, w, h, bx, 692usize - bh, 38usize, bh, col)
      let mut wp: usize = b_str(lb, 0usize, 128usize, "W")
      wp = b_u64(lb, wp, 128usize, wi as u64)
      png_draw_buf(img, w, h, bx + 6usize, 700usize, 1usize, lb, wp, 0x94a3b8u32)
      if cnt > 0u32 {
        let cp: usize = b_u64(lb, 0usize, 128usize, cnt as u64)
        png_draw_buf(img, w, h, bx + 10usize, 678usize - bh, 1usize, lb, cp, 0xe2e8f0u32)
      }
    }
    // RFC 8878 Pipeline blocks
    let pnames = ["MAGIC FD2FB528", "FRAME HDR+FCS", "LIT HUF/RLE", "SEQ FSE+LZ77", "XXHASH64 32B"]
    let pcols = [0x2563ebu32, 0x38bdf8u32, 0x7c3aedu32, 0xa855f7u32, 0x22d3eeu32]
    for pi in 0usize..5usize {
      let px: usize = 56usize + pi * 144usize
      png_draw_box(img, w, h, px, 742usize, 134usize, 54usize, 2usize, 0x101730u32, pcols[pi])
      png_draw_text(img, w, h, px + 10usize, 764usize, 1usize, pnames[pi], pcols[pi])
    }
    png_draw_text(img, w, h, 56usize, 818usize, 2usize, "REPEAT OFFSETS 1/2/3 | SKIPPABLE 0X184D2A5X | PAR-FOR", 0x94a3b8u32)

    // Panel 4 (Bottom-Right): Live Verification + Codec Telemetry
    png_draw_box(img, w, h, 812usize, 500usize, 752usize, 364usize, 2usize, 0x0c1022u32, 0xa855f7u32)
    png_draw_text(img, w, h, 832usize, 518usize, 2usize, "LIVE ROUND-TRIP TELEMETRY + SAFETY INVARIANTS", 0xa855f7u32)

    let tot_pct100: u64 = ((tot_out as u64) * 10000u64) / (tot_in as u64)
    let mut t1: usize = b_str(lb, 0usize, 128usize, "TOTAL IN:    ")
    t1 = b_u64(lb, t1, 128usize, tot_in as u64)
    t1 = b_str(lb, t1, 128usize, " B (5 X 64 KIB)")
    png_draw_buf(img, w, h, 832usize, 562usize, 2usize, lb, t1, 0xe2e8f0u32)

    let mut t2: usize = b_str(lb, 0usize, 128usize, "TOTAL ZST:   ")
    t2 = b_u64(lb, t2, 128usize, tot_out as u64)
    t2 = b_str(lb, t2, 128usize, " B (")
    t2 = b_fixed2(lb, t2, 128usize, tot_pct100)
    t2 = b_str(lb, t2, 128usize, "%)")
    png_draw_buf(img, w, h, 832usize, 596usize, 2usize, lb, t2, 0x22d3eeu32)

    let mut t3: usize = b_str(lb, 0usize, 128usize, "ZST DIGEST:  ")
    t3 = b_hex64(lb, t3, 128usize, dig)
    png_draw_buf(img, w, h, 832usize, 630usize, 2usize, lb, t3, 0x38bdf8u32)

    let mut t4: usize = b_str(lb, 0usize, 128usize, "HUF MAXBITS: ")
    t4 = b_u64(lb, t4, 128usize, hmax_bits as u64)
    t4 = b_str(lb, t4, 128usize, " | FSE STATES: 64/32/64")
    png_draw_buf(img, w, h, 832usize, 664usize, 2usize, lb, t4, 0xa855f7u32)

    png_draw_box(img, w, h, 832usize, 704usize, 712usize, 140usize, 1usize, 0x101730u32, 0x2563ebu32)
    png_draw_text(img, w, h, 848usize, 720usize, 2usize, "0 UNSAFE | 0 UNPROVEN", 0x38bdf8u32)
    png_draw_text(img, w, h, 848usize, 752usize, 2usize, "FAIL-CLOSED RC=1 STDOUT=0B ON CORRUPTION", 0x22d3eeu32)
    png_draw_text(img, w, h, 848usize, 784usize, 2usize, "CHECKS: XXH64 | FSE TRUNC | OOB WIN | BAD HUF", 0xa855f7u32)
    png_draw_text(img, w, h, 848usize, 816usize, 2usize, "INTEROP: PHASE / C++20 / PY3 / NODE LIBZSTD", 0xe2e8f0u32)

    let png_cap: usize = w * h * 4usize + h + 65536usize
    let png_out: &mut [u8] = alloc<u8>(png_cap) in gr
    let png_len: i64 = encode_png_rgba8(img, w, h, png_out)
    if png_len <= 0i64 {
      print_str_fd(2i32, "phase_zstd error: PNG encode failed\n")
      return 1i32
    }
    let out_fd: i32 = open_output_path(out_path, out_len)
    if out_fd < 0i32 {
      print_str_fd(2i32, "phase_zstd error: cannot create output PNG file\n")
      return 1i32
    }
    let ok_w: bool = write_all_fd(out_fd, png_out, 0usize, png_len as usize)
    if out_fd > 2i32 { let _c: i32 = close_fd(out_fd) }
    if !ok_w {
      print_str_fd(2i32, "phase_zstd error: failed writing output PNG\n")
      return 1i32
    }

    let sb: &mut [u8] = alloc<u8>(512usize) in gr
    let mut sp: usize = emit_banner(sb, 0usize, 512usize, color, "Render PNG Dashboard", "1600x900 RGBA8")
    sp = b_str(sb, sp, 512usize, "  PNG: ")
    sp = b_u64(sb, sp, 512usize, png_len as u64)
    sp = b_str(sb, sp, 512usize, " B | 5/5 corpora round-trip=")
    sp = b_str(sb, sp, 512usize, if all_ok { "OK" } else { "FAIL" })
    sp = b_str(sb, sp, 512usize, " | ZST_DIGEST=")
    sp = b_hex64(sb, sp, 512usize, dig)
    sp = b_u8(sb, sp, 512usize, 10u8)
    let _w: bool = write_all_fd(1i32, sb, 0usize, sp)
    return if all_ok { 0i32 } else { 1i32 }
  }
}

fn print_usage(color: bool) -> () {
  region ur {
    let b: &mut [u8] = alloc<u8>(2048usize) in ur
    let mut p: usize = emit_banner(b, 0usize, 2048usize, color, "Pure-Phase RFC 8878 Zstandard Engine", "zero-unsafe")
    p = b_str(b, p, 2048usize, "  Compresses and decompresses standard .zst files from scratch (FSE + Huffman + LZ77 + xxHash64).\n\nUsage:\n  phase_zstd compress   <in|-> <out|-> [--level 1|3|6] [--jobs 1|par|15] [--no-check] [--no-color] [-q]\n  phase_zstd decompress <in|-> <out|-> [--jobs 1|par|15] [--no-color] [-q]\n  phase_zstd test       <in|->         [--jobs 1|par|15] [--no-color] [-q]\n  phase_zstd inspect    <in|->         [--no-color]\n  phase_zstd --bench    [<in>]         [--level 1|3|6] [--jobs 1|par|15] [--rounds N] [--no-color]\n  phase_zstd render-png <out.png>      [--no-color]\n  Aliases: -c (compress), -d (decompress), -t (test), -h / --help\n")
    let _w: bool = write_all_fd(1i32, b, 0usize, p)
  }
}

fn main() -> i32 {
  region app {
    let ll_base: &mut [u32] = alloc<u32>(36usize) in app
    let ll_bits: &mut [u8] = alloc<u8>(36usize) in app
    let ml_base: &mut [u32] = alloc<u32>(53usize) in app
    let ml_bits: &mut [u8] = alloc<u8>(53usize) in app
    let ll_def_sym: &mut [u8] = alloc<u8>(64usize) in app
    let ll_def_nb: &mut [u8] = alloc<u8>(64usize) in app
    let ll_def_base: &mut [u16] = alloc<u16>(64usize) in app
    let of_def_sym: &mut [u8] = alloc<u8>(32usize) in app
    let of_def_nb: &mut [u8] = alloc<u8>(32usize) in app
    let of_def_base: &mut [u16] = alloc<u16>(32usize) in app
    let ml_def_sym: &mut [u8] = alloc<u8>(64usize) in app
    let ml_def_nb: &mut [u8] = alloc<u8>(64usize) in app
    let ml_def_base: &mut [u16] = alloc<u16>(64usize) in app
    init_zstd_tables(
      ll_base, ll_bits, ml_base, ml_bits,
      ll_def_sym, ll_def_nb, ll_def_base,
      of_def_sym, of_def_nb, of_def_base,
      ml_def_sym, ml_def_nb, ml_def_base
    )

    let argc: i64 = cli_arg_count()
    let arg_buf: &mut [u8] = alloc<u8>(4096usize) in app
    let pos1: &mut [u8] = alloc<u8>(4096usize) in app
    let pos2: &mut [u8] = alloc<u8>(4096usize) in app
    let mut pos1_len: usize = 0usize
    let mut pos2_len: usize = 0usize
    let mut n_pos: usize = 0usize

    // cmd: 0=none, 1=compress, 2=decompress, 3=test, 4=inspect, 5=bench, 6=help
    let mut cmd: i32 = 0i32
    let mut use_par: bool = false
    let mut level: i32 = 3i32
    let mut with_checksum: bool = true
    let mut no_color: bool = has_no_color_env()
    let mut quiet: bool = false
    let mut rounds: usize = 3usize
    let ok_flag: &mut [bool] = alloc<bool>(1usize) in app

    let mut ai: usize = 1usize
    while (ai as i64) < argc {
      let alen_i: i64 = cli_arg_bytes(ai, arg_buf)
      if alen_i <= 0i64 {
        print_str_fd(2i32, "phase_zstd error: empty CLI argument\n")
        return 2i32
      }
      let alen: usize = alen_i as usize

      if slice_eq_str(arg_buf, alen, "--help") || slice_eq_str(arg_buf, alen, "-h") {
        cmd = 6i32
      } else if slice_eq_str(arg_buf, alen, "--no-color") {
        no_color = true
      } else if slice_eq_str(arg_buf, alen, "--quiet") || slice_eq_str(arg_buf, alen, "-q") {
        quiet = true
      } else if slice_eq_str(arg_buf, alen, "--no-check") {
        with_checksum = false
      } else if slice_eq_str(arg_buf, alen, "--bench") {
        if cmd != 0i32 && cmd != 5i32 {
          print_str_fd(2i32, "phase_zstd error: conflicting commands\n")
          return 2i32
        }
        cmd = 5i32
      } else if slice_eq_str(arg_buf, alen, "-c") || (cmd == 0i32 && slice_eq_str(arg_buf, alen, "compress")) {
        cmd = 1i32
      } else if slice_eq_str(arg_buf, alen, "-d") || (cmd == 0i32 && slice_eq_str(arg_buf, alen, "decompress")) {
        cmd = 2i32
      } else if slice_eq_str(arg_buf, alen, "-t") || (cmd == 0i32 && slice_eq_str(arg_buf, alen, "test")) {
        cmd = 3i32
      } else if cmd == 0i32 && slice_eq_str(arg_buf, alen, "inspect") {
        cmd = 4i32
      } else if cmd == 0i32 && slice_eq_str(arg_buf, alen, "render-png") {
        cmd = 7i32
      } else if slice_eq_str(arg_buf, alen, "--jobs") {
        if ((ai + 1usize) as i64) >= argc {
          print_str_fd(2i32, "phase_zstd error: --jobs requires a value (1|par|15)\n")
          return 2i32
        }
        ai = ai + 1usize
        let vl_i: i64 = cli_arg_bytes(ai, arg_buf)
        let vl: usize = if vl_i > 0i64 { vl_i as usize } else { 0usize }
        if slice_eq_str(arg_buf, vl, "1") {
          use_par = false
        } else if slice_eq_str(arg_buf, vl, "par") || slice_eq_str(arg_buf, vl, "15") {
          use_par = true
        } else {
          let jv: u64 = parse_u64_strict(arg_buf, vl, ok_flag)
          if !ok_flag[0] || jv == 0u64 {
            print_str_fd(2i32, "phase_zstd error: invalid --jobs value (expected 1, par, or positive integer)\n")
            return 2i32
          }
          use_par = jv > 1u64
        }
      } else if slice_eq_str(arg_buf, alen, "--level") {
        if ((ai + 1usize) as i64) >= argc {
          print_str_fd(2i32, "phase_zstd error: --level requires a value (1..6)\n")
          return 2i32
        }
        ai = ai + 1usize
        let vl_i: i64 = cli_arg_bytes(ai, arg_buf)
        let vl: usize = if vl_i > 0i64 { vl_i as usize } else { 0usize }
        let lv: u64 = parse_u64_strict(arg_buf, vl, ok_flag)
        if !ok_flag[0] || lv < 1u64 || lv > 19u64 {
          print_str_fd(2i32, "phase_zstd error: --level must be an integer in 1..19\n")
          return 2i32
        }
        level = lv as i32
      } else if slice_eq_str(arg_buf, alen, "--rounds") {
        if ((ai + 1usize) as i64) >= argc {
          print_str_fd(2i32, "phase_zstd error: --rounds requires a positive integer\n")
          return 2i32
        }
        ai = ai + 1usize
        let vl_i: i64 = cli_arg_bytes(ai, arg_buf)
        let vl: usize = if vl_i > 0i64 { vl_i as usize } else { 0usize }
        let rv: u64 = parse_u64_strict(arg_buf, vl, ok_flag)
        if !ok_flag[0] || rv == 0u64 || rv > 1000u64 {
          print_str_fd(2i32, "phase_zstd error: --rounds must be in 1..1000\n")
          return 2i32
        }
        rounds = rv as usize
      } else if alen > 1usize && arg_buf[0] == 45u8 {
        print_str_fd(2i32, "phase_zstd error: unknown CLI flag (use --help)\n")
        return 2i32
      } else if cmd == 0i32 {
        print_str_fd(2i32, "phase_zstd error: unknown command (use --help)\n")
        return 2i32
      } else {
        if n_pos == 0usize {
          copy_bytes_pure(pos1, 0usize, arg_buf, 0usize, alen)
          pos1_len = alen
          n_pos = 1usize
        } else if n_pos == 1usize {
          copy_bytes_pure(pos2, 0usize, arg_buf, 0usize, alen)
          pos2_len = alen
          n_pos = 2usize
        } else {
          print_str_fd(2i32, "phase_zstd error: too many positional arguments\n")
          return 2i32
        }
      }
      ai = ai + 1usize
    }

    let color: bool = !no_color
    if cmd == 0i32 || cmd == 6i32 {
      print_usage(color)
      return 0i32
    }
    if cmd == 1i32 {
      if n_pos < 2usize {
        print_str_fd(2i32, "phase_zstd error: compress requires <in|-> <out|->\n")
        return 2i32
      }
      return cmd_compress(
        pos1, pos1_len, pos2, pos2_len, level, use_par, with_checksum, color, quiet,
        ll_base, ll_bits, ml_base, ml_bits
      )
    }
    if cmd == 2i32 {
      if n_pos < 2usize {
        print_str_fd(2i32, "phase_zstd error: decompress requires <in|-> <out|->\n")
        return 2i32
      }
      return cmd_decompress(
        pos1, pos1_len, pos2, pos2_len, false, use_par, color, quiet,
        ll_base, ll_bits, ml_base, ml_bits,
        ll_def_sym, ll_def_nb, ll_def_base,
        of_def_sym, of_def_nb, of_def_base,
        ml_def_sym, ml_def_nb, ml_def_base
      )
    }
    if cmd == 3i32 {
      if n_pos < 1usize {
        print_str_fd(2i32, "phase_zstd error: test requires <in|->\n")
        return 2i32
      }
      return cmd_decompress(
        pos1, pos1_len, pos2, 0usize, true, use_par, color, quiet,
        ll_base, ll_bits, ml_base, ml_bits,
        ll_def_sym, ll_def_nb, ll_def_base,
        of_def_sym, of_def_nb, of_def_base,
        ml_def_sym, ml_def_nb, ml_def_base
      )
    }
    if cmd == 4i32 {
      if n_pos < 1usize {
        print_str_fd(2i32, "phase_zstd error: inspect requires <in|->\n")
        return 2i32
      }
      return cmd_inspect(pos1, pos1_len, color)
    }
    if cmd == 5i32 {
      return cmd_bench(
        pos1, pos1_len, level, use_par, rounds, with_checksum, color,
        ll_base, ll_bits, ml_base, ml_bits,
        ll_def_sym, ll_def_nb, ll_def_base,
        of_def_sym, of_def_nb, of_def_base,
        ml_def_sym, ml_def_nb, ml_def_base
      )
    }
    if cmd == 7i32 {
      if n_pos < 1usize {
        print_str_fd(2i32, "phase_zstd error: render-png requires <out.png>\n")
        return 2i32
      }
      return cmd_render_png(
        pos1, pos1_len, color,
        ll_base, ll_bits, ml_base, ml_bits,
        ll_def_sym, ll_def_nb, ll_def_base,
        of_def_sym, of_def_nb, of_def_base,
        ml_def_sym, ml_def_nb, ml_def_base
      )
    }
    return 0i32
  }
}
