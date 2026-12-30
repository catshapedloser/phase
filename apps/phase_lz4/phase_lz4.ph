
#inline
fn lz4_rotl32(x: u32, n: u32) -> u32 {
  return (x << n) | (x >> (32u32 - n))
}

// phase_lz4.ph - Pure-Phase Zero-Unsafe LZ4 Block + Frame Format (v1.6.x)
// Zero external compression libraries, zero `unsafe`, pure ASCII source.
//
// Features:
//   - Full LZ4 Frame Format v1.6.x (magic 0x184D2204):
//       * Independent blocks (B.Indep=1) and Linked blocks (B.Indep=0, 64 KiB sliding window)
//       * Block MaxSize B4 (64 KiB), B5 (256 KiB), B6 (1 MiB), B7 (4 MiB)
//       * Header Checksum (HC = (XXH32(descriptor) >> 8) & 0xFF)
//       * Optional Block Checksum (B.Checksum, XXH32 per stored block payload)
//       * Optional Content Checksum (C.Checksum, streaming XXH32 over uncompressed frame)
//       * Optional Content Size (C.Size, 8-byte LE verified against decoded byte count)
//       * Skippable Frames (magic 0x184D2A50..0x184D2A5F) encode & decode
//       * Multi-frame concatenation (arbitrary sequence of LZ4 + skippable frames)
//   - Raw LZ4 Block Mode (--raw):
//       * Fast hash-table levels (-1..-3) with acceleration skip & 4-byte match extension
//       * HC hash-chain levels (-4..-12) with 64 KiB chain + lazy matching
//       * Dynamic output buffer growth on raw decode (zero silent truncation)
//   - Matched 1-core and 15-core `par for` parallel block compression & decompression
//     with streaming batch windows (zero silent truncation on arbitrarily large inputs)
//   - Strict fail-closed validation (rc=1 stderr, unlinks partial output):
//       * Rejects empty frame streams, corrupt magic, bad version/reserved bits, bad BD,
//         bad HC, unsupported DictID without dict, truncated headers/blocks/EndMark/checksums,
//         block size > BlockMaxSize, block/content checksum mismatch, content size mismatch,
//         offset == 0, offset > history, match/literal OOB, truncated final sequence,
//         block ending on match without trailing literals, trailing garbage bytes
//   - Phase Quantum 24-bit ANSI CLI (--no-color / non-empty NO_COLOR -> 0 ESC bytes)
//   - Strict CLI exit codes: rc=0 success, rc=1 corrupt/IO error, rc=2 unknown flag/bad usage

use std::env::{env_is_nonempty}
use std::fs::{open_ro, creat_file, lseek_fd, read_fd_range, write_fd_range, close_fd, unlink_path, seek_set, seek_end}

// ============================================================================
// Constants & Low-Level Helpers
// ============================================================================

fn xxh_p1() -> u32 { return 2654435761u32 } // 0x9E3779B1
fn xxh_p2() -> u32 { return 2246822519u32 } // 0x85EBCA77
fn xxh_p3() -> u32 { return 3266489917u32 } // 0xC2B2AE3D
fn xxh_p4() -> u32 { return 668265263u32 }  // 0x27D4EB2F
fn xxh_p5() -> u32 { return 374761393u32 }  // 0x165667B1

fn lz4_magic() -> u32 { return 407708164u32 }       // 0x184D2204
fn lz4_skip_mask() -> u32 { return 4294967280u32 }  // 0xFFFFFFF0
fn lz4_skip_base() -> u32 { return 407710288u32 }   // 0x184D2A50

fn read_u16_le(buf: &[u8], off: usize) -> usize {
  return (buf[off] as usize) | ((buf[off + 1usize] as usize) << 8usize)
}

fn write_u16_le(buf: &mut [u8], off: usize, v: usize) -> () {
  buf[off] = (v & 255usize) as u8
  buf[off + 1usize] = ((v >> 8usize) & 255usize) as u8
}

fn read_u64_le(buf: &[u8], off: usize) -> u64 {
  let lo: u64 = load_le32(buf, off) as u64
  let hi: u64 = load_le32(buf, off + 4usize) as u64
  return lo | (hi << 32u64)
}

fn write_u64_le(buf: &mut [u8], off: usize, v: u64) -> () {
  store_le32(buf, off, (v & 4294967295u64) as u32)
  store_le32(buf, off + 4usize, ((v >> 32u64) & 4294967295u64) as u32)
}

fn copy_fast(dst: &mut [u8], doff: usize, src: &[u8], soff: usize, len: usize) -> () {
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
  while i < len {
    dst[doff + i] = src[soff + i]
    i = i + 1usize
  }
}

fn copy_within_forward(buf: &mut [u8], doff: usize, soff: usize, len: usize) -> () {
  // Valid when doff <= soff (shifting left for compaction or 64 KiB sliding window).
  if doff == soff || len == 0usize { return }
  let gap: usize = soff - doff
  let mut i: usize = 0usize
  if gap >= 8usize {
    while i + 8usize <= len {
      let w0: u32 = load_le32(buf, soff + i)
      let w1: u32 = load_le32(buf, soff + i + 4usize)
      store_le32(buf, doff + i, w0)
      store_le32(buf, doff + i + 4usize, w1)
      i = i + 8usize
    }
  }
  if gap >= 4usize {
    while i + 4usize <= len {
      let w0: u32 = load_le32(buf, soff + i)
      store_le32(buf, doff + i, w0)
      i = i + 4usize
    }
  }
  while i < len {
    buf[doff + i] = buf[soff + i]
    i = i + 1usize
  }
}

fn zero_u32_slice(arr: &mut [u32], off: usize, count: usize) -> () {
  let mut i: usize = 0usize
  while i + 4usize <= count {
    arr[off + i] = 0u32
    arr[off + i + 1usize] = 0u32
    arr[off + i + 2usize] = 0u32
    arr[off + i + 3usize] = 0u32
    i = i + 4usize
  }
  while i < count {
    arr[off + i] = 0u32
    i = i + 1usize
  }
}

// ============================================================================
// XXH32 (Official xxHash32 Specification, 4-Lane Unrolled + Streaming)
// ============================================================================

fn xxh32_round(acc: u32, lane: u32) -> u32 {
  let a: u32 = wrapping_add(acc, wrapping_mul(lane, xxh_p2()))
  return wrapping_mul(lz4_rotl32(a, 13u32), xxh_p1())
}

fn xxh32_avalanche(h0: u32) -> u32 {
  let mut h: u32 = h0 ^ (h0 >> 15u32)
  h = wrapping_mul(h, xxh_p2())
  h = h ^ (h >> 13u32)
  h = wrapping_mul(h, xxh_p3())
  return h ^ (h >> 16u32)
}

fn xxh32_slice(buf: &[u8], start: usize, len: usize, seed: u32) -> u32 {
  let p1: u32 = xxh_p1()
  let p2: u32 = xxh_p2()
  let p3: u32 = xxh_p3()
  let p4: u32 = xxh_p4()
  let p5: u32 = xxh_p5()
  let end: usize = start + len
  let mut p: usize = start
  let mut h: u32 = 0u32

  if len >= 16usize {
    let mut v1: u32 = wrapping_add(wrapping_add(seed, p1), p2)
    let mut v2: u32 = wrapping_add(seed, p2)
    let mut v3: u32 = seed
    let mut v4: u32 = wrapping_sub(seed, p1)
    let limit: usize = end - 16usize
    while p <= limit {
      v1 = wrapping_mul(lz4_rotl32(wrapping_add(v1, wrapping_mul(load_le32(buf, p), p2)), 13u32), p1)
      v2 = wrapping_mul(lz4_rotl32(wrapping_add(v2, wrapping_mul(load_le32(buf, p + 4usize), p2)), 13u32), p1)
      v3 = wrapping_mul(lz4_rotl32(wrapping_add(v3, wrapping_mul(load_le32(buf, p + 8usize), p2)), 13u32), p1)
      v4 = wrapping_mul(lz4_rotl32(wrapping_add(v4, wrapping_mul(load_le32(buf, p + 12usize), p2)), 13u32), p1)
      p = p + 16usize
    }
    h = wrapping_add(
      wrapping_add(lz4_rotl32(v1, 1u32), lz4_rotl32(v2, 7u32)),
      wrapping_add(lz4_rotl32(v3, 12u32), lz4_rotl32(v4, 18u32))
    )
  } else {
    h = wrapping_add(seed, p5)
  }

  h = wrapping_add(h, (len & 4294967295usize) as u32)

  while p + 4usize <= end {
    let k1: u32 = wrapping_mul(load_le32(buf, p), p3)
    h = wrapping_mul(lz4_rotl32(wrapping_add(h, k1), 17u32), p4)
    p = p + 4usize
  }
  while p < end {
    let k2: u32 = wrapping_mul(buf[p] as u32, p5)
    h = wrapping_mul(lz4_rotl32(wrapping_add(h, k2), 11u32), p1)
    p = p + 1usize
  }
  return xxh32_avalanche(h)
}

// Streaming XXH32 state:
//   st_v[0..4] = v1..v4, st_v[4] = seed
//   st_meta[0] = total_len (u64), st_meta[1] = mem_size (0..15)
//   st_mem[0..16] = buffered tail bytes

fn xxh32_stream_init(st_v: &mut [u32], st_meta: &mut [u64], seed: u32) -> () {
  let p1: u32 = xxh_p1()
  let p2: u32 = xxh_p2()
  st_v[0] = wrapping_add(wrapping_add(seed, p1), p2)
  st_v[1] = wrapping_add(seed, p2)
  st_v[2] = seed
  st_v[3] = wrapping_sub(seed, p1)
  st_v[4] = seed
  st_meta[0] = 0u64
  st_meta[1] = 0u64
}

fn xxh32_stream_update(
  st_v: &mut [u32],
  st_meta: &mut [u64],
  st_mem: &mut [u8],
  buf: &[u8],
  start: usize,
  len: usize
) -> () {
  if len == 0usize { return }
  let p1: u32 = xxh_p1()
  let p2: u32 = xxh_p2()
  st_meta[0] = st_meta[0] + (len as u64)
  let mut msz: usize = st_meta[1] as usize
  let mut p: usize = start
  let end: usize = start + len

  if msz + len < 16usize {
    copy_fast(st_mem, msz, buf, p, len)
    st_meta[1] = (msz + len) as u64
    return
  }

  let mut v1: u32 = st_v[0]
  let mut v2: u32 = st_v[1]
  let mut v3: u32 = st_v[2]
  let mut v4: u32 = st_v[3]

  if msz > 0usize {
    let fill: usize = 16usize - msz
    copy_fast(st_mem, msz, buf, p, fill)
    v1 = wrapping_mul(lz4_rotl32(wrapping_add(v1, wrapping_mul(load_le32(st_mem, 0usize), p2)), 13u32), p1)
    v2 = wrapping_mul(lz4_rotl32(wrapping_add(v2, wrapping_mul(load_le32(st_mem, 4usize), p2)), 13u32), p1)
    v3 = wrapping_mul(lz4_rotl32(wrapping_add(v3, wrapping_mul(load_le32(st_mem, 8usize), p2)), 13u32), p1)
    v4 = wrapping_mul(lz4_rotl32(wrapping_add(v4, wrapping_mul(load_le32(st_mem, 12usize), p2)), 13u32), p1)
    p = p + fill
    msz = 0usize
  }

  if p + 16usize <= end {
    let limit: usize = end - 16usize
    while p <= limit {
      v1 = wrapping_mul(lz4_rotl32(wrapping_add(v1, wrapping_mul(load_le32(buf, p), p2)), 13u32), p1)
      v2 = wrapping_mul(lz4_rotl32(wrapping_add(v2, wrapping_mul(load_le32(buf, p + 4usize), p2)), 13u32), p1)
      v3 = wrapping_mul(lz4_rotl32(wrapping_add(v3, wrapping_mul(load_le32(buf, p + 8usize), p2)), 13u32), p1)
      v4 = wrapping_mul(lz4_rotl32(wrapping_add(v4, wrapping_mul(load_le32(buf, p + 12usize), p2)), 13u32), p1)
      p = p + 16usize
    }
  }

  st_v[0] = v1
  st_v[1] = v2
  st_v[2] = v3
  st_v[3] = v4

  if p < end {
    let rem: usize = end - p
    copy_fast(st_mem, 0usize, buf, p, rem)
    st_meta[1] = rem as u64
  } else {
    st_meta[1] = 0u64
  }
}

fn xxh32_stream_digest(st_v: &[u32], st_meta: &[u64], st_mem: &[u8]) -> u32 {
  let p1: u32 = xxh_p1()
  let p3: u32 = xxh_p3()
  let p4: u32 = xxh_p4()
  let p5: u32 = xxh_p5()
  let total: u64 = st_meta[0]
  let msz: usize = st_meta[1] as usize
  let mut h: u32 = 0u32

  if total >= 16u64 {
    h = wrapping_add(
      wrapping_add(lz4_rotl32(st_v[0], 1u32), lz4_rotl32(st_v[1], 7u32)),
      wrapping_add(lz4_rotl32(st_v[2], 12u32), lz4_rotl32(st_v[3], 18u32))
    )
  } else {
    h = wrapping_add(st_v[4], p5)
  }

  h = wrapping_add(h, (total & 4294967295u64) as u32)

  let mut p: usize = 0usize
  while p + 4usize <= msz {
    let k1: u32 = wrapping_mul(load_le32(st_mem, p), p3)
    h = wrapping_mul(lz4_rotl32(wrapping_add(h, k1), 17u32), p4)
    p = p + 4usize
  }
  while p < msz {
    let k2: u32 = wrapping_mul(st_mem[p] as u32, p5)
    h = wrapping_mul(lz4_rotl32(wrapping_add(h, k2), 11u32), p1)
    p = p + 1usize
  }
  return xxh32_avalanche(h)
}

// ============================================================================
// LZ4 Block Compression: Fast (Levels 1-3) + HC Hash-Chain (Levels 4-12)
// ============================================================================

fn lz4_hash4(seq: u32, shift: u32) -> usize {
  return (wrapping_mul(seq, 2654435761u32) >> shift) as usize
}

fn lz4_emit_last_literals(
  src: &[u8],
  anchor: usize,
  src_end: usize,
  dst: &mut [u8],
  op0: usize,
  dst_limit: usize
) -> i64 {
  let lit_len: usize = src_end - anchor
  let extra_bytes: usize = if lit_len >= 15usize { 1usize + ((lit_len - 15usize) / 255usize) } else { 0usize }
  if op0 + 1usize + extra_bytes + lit_len > dst_limit {
    return -1i64
  }
  let mut op: usize = op0
  if lit_len >= 15usize {
    dst[op] = 240u8
    op = op + 1usize
    let mut rem: usize = lit_len - 15usize
    while rem >= 255usize {
      dst[op] = 255u8
      op = op + 1usize
      rem = rem - 255usize
    }
    dst[op] = rem as u8
    op = op + 1usize
  } else {
    dst[op] = (lit_len << 4usize) as u8
    op = op + 1usize
  }
  copy_fast(dst, op, src, anchor, lit_len)
  return (op + lit_len) as i64
}

fn lz4_emit_sequence(
  src: &[u8],
  anchor: usize,
  lit_len: usize,
  offset: usize,
  match_len: usize,
  dst: &mut [u8],
  op0: usize,
  dst_limit: usize
) -> i64 {
  let mlen_code: usize = match_len - 4usize
  let lit_extra: usize = if lit_len >= 15usize { 1usize + ((lit_len - 15usize) / 255usize) } else { 0usize }
  let mat_extra: usize = if mlen_code >= 15usize { 1usize + ((mlen_code - 15usize) / 255usize) } else { 0usize }
  let need: usize = 1usize + lit_extra + lit_len + 2usize + mat_extra
  if op0 + need > dst_limit {
    return -1i64
  }

  let mut op: usize = op0
  let tok_lit: usize = if lit_len >= 15usize { 15usize } else { lit_len }
  let tok_mat: usize = if mlen_code >= 15usize { 15usize } else { mlen_code }
  dst[op] = ((tok_lit << 4usize) | tok_mat) as u8
  op = op + 1usize

  if lit_len >= 15usize {
    let mut rem: usize = lit_len - 15usize
    while rem >= 255usize {
      dst[op] = 255u8
      op = op + 1usize
      rem = rem - 255usize
    }
    dst[op] = rem as u8
    op = op + 1usize
  }

  if lit_len > 0usize {
    copy_fast(dst, op, src, anchor, lit_len)
    op = op + lit_len
  }

  write_u16_le(dst, op, offset)
  op = op + 2usize

  if mlen_code >= 15usize {
    let mut rem: usize = mlen_code - 15usize
    while rem >= 255usize {
      dst[op] = 255u8
      op = op + 1usize
      rem = rem - 255usize
    }
    dst[op] = rem as u8
    op = op + 1usize
  }

  return op as i64
}

fn lz4_match_extend(src: &[u8], p1_0: usize, p2_0: usize, match_limit: usize) -> usize {
  let slen: usize = src.len()
  let lim: usize = if match_limit <= slen { match_limit } else { slen }
  let mut p1: usize = p1_0
  let mut p2: usize = p2_0
  while p1 + 8usize <= lim && p2 + 8usize <= slen {
    let diff: u64 = read_u64_le(src, p1) ^ read_u64_le(src, p2)
    if diff != 0u64 {
      return (p1 - p1_0) + (((ctz64(diff) & 63u64) >> 3u64) as usize)
    }
    p1 = p1 + 8usize
    p2 = p2 + 8usize
  }
  while p1 < lim && p2 < slen && src[p1] == src[p2] {
    p1 = p1 + 1usize
    p2 = p2 + 1usize
  }
  return p1 - p1_0
}

// Specialized Level-1 Fast LZ4 block compressor (constant 4096-entry L1-hot table, shift=20, accel=6).
fn lz4_compress_block_l1(
  src: &[u8],
  block_start: usize,
  block_len: usize,
  dst: &mut [u8],
  dst_off: usize,
  dst_limit: usize,
  htable: &mut [u32]
) -> i64 {
  if block_len == 0usize { return 0i64 }
  if htable.len() < 4096usize { return -1i64 }
  if block_start > src.len() || block_len > src.len() - block_start { return -1i64 }
  if dst_off > dst.len() || dst_limit > dst.len() - dst_off { return -1i64 }
  let src_end: usize = block_start + block_len
  let out_lim: usize = dst_off + dst_limit

  if block_len < 13usize {
    let r: i64 = lz4_emit_last_literals(src, block_start, src_end, dst, dst_off, out_lim)
    if r < 0i64 { return -1i64 }
    return r - (dst_off as i64)
  }

  let ht: &mut [u32] = &mut htable[0usize..4096usize]
  zero_u32_slice(ht, 0usize, 4096usize)

  if block_start > 0usize {
    let mut hp: usize = if block_start > 65535usize { block_start - 65535usize } else { 0usize }
    let h_end: usize = if block_start >= 4usize { block_start - 3usize } else { 0usize }
    while hp < h_end {
      let h: usize = ((wrapping_mul(load_le32(src, hp), 2654435761u32) >> 20u32) & 4095u32) as usize
      ht[h] = (hp + 1usize) as u32
      hp = hp + 2usize
    }
  }

  let mflimit: usize = src_end - 12usize
  let matchlimit: usize = src_end - 5usize

  let mut ip: usize = block_start
  let mut anchor: usize = block_start
  let mut op: usize = dst_off

  let h0: usize = ((wrapping_mul(load_le32(src, ip), 2654435761u32) >> 20u32) & 4095u32) as usize
  ht[h0] = (ip + 1usize) as u32
  ip = ip + 1usize

  while ip <= mflimit {
    let mut search_nb: usize = 64usize
    let mut found: bool = false
    let mut ref_pos: usize = 0usize

    while ip <= mflimit {
      let cur_seq: u32 = load_le32(src, ip)
      let h: usize = ((wrapping_mul(cur_seq, 2654435761u32) >> 20u32) & 4095u32) as usize
      let cand_enc: u32 = ht[h]
      ht[h] = (ip + 1usize) as u32

      if cand_enc != 0u32 {
        let cand: usize = (cand_enc - 1u32) as usize
        if cand < ip && (ip - cand) <= 65535usize && load_le32(src, cand) == cur_seq {
          ref_pos = cand
          found = true
          break
        }
      }

      let step: usize = search_nb >> 6usize
      search_nb = search_nb + 1usize
      ip = ip + step
    }

    if !found { break }

    while ip > anchor && ref_pos > 0usize && (ip - ref_pos) <= 65535usize && src[ip - 1usize] == src[ref_pos - 1usize] {
      ip = ip - 1usize
      ref_pos = ref_pos - 1usize
    }

    let lit_len: usize = ip - anchor
    let offset: usize = ip - ref_pos

    // Inline 64-bit XOR + ctz64 match extension
    let mut p1: usize = ip + 4usize
    let mut p2: usize = ref_pos + 4usize
    let mut ext_done: bool = false
    while p1 + 8usize <= matchlimit {
      let diff: u64 = read_u64_le(src, p1) ^ read_u64_le(src, p2)
      if diff != 0u64 {
        p1 = p1 + (((ctz64(diff) & 63u64) >> 3u64) as usize)
        ext_done = true
        break
      }
      p1 = p1 + 8usize
      p2 = p2 + 8usize
    }
    if !ext_done {
      while p1 < matchlimit && src[p1] == src[p2] {
        p1 = p1 + 1usize
        p2 = p2 + 1usize
      }
    }
    let match_len: usize = p1 - ip
    let mlen_code: usize = match_len - 4usize

    if lit_len < 15usize && mlen_code < 15usize && op + 19usize <= out_lim && anchor + 16usize <= src_end {
      dst[op] = ((lit_len << 4usize) | mlen_code) as u8
      op = op + 1usize
      if lit_len > 0usize {
        store_le32(dst, op, load_le32(src, anchor))
        if lit_len > 4usize {
          store_le32(dst, op + 4usize, load_le32(src, anchor + 4usize))
          if lit_len > 8usize {
            store_le32(dst, op + 8usize, load_le32(src, anchor + 8usize))
            store_le32(dst, op + 12usize, load_le32(src, anchor + 12usize))
          }
        }
        op = op + lit_len
      }
      dst[op] = (offset & 255usize) as u8
      dst[op + 1usize] = ((offset >> 8usize) & 255usize) as u8
      op = op + 2usize
    } else {
      let next_op: i64 = lz4_emit_sequence(src, anchor, lit_len, offset, match_len, dst, op, out_lim)
      if next_op < 0i64 { return -1i64 }
      op = next_op as usize
    }

    ip = p1
    anchor = ip
    if ip > mflimit { break }

    if ip >= 2usize {
      let hb: usize = ((wrapping_mul(load_le32(src, ip - 2usize), 2654435761u32) >> 20u32) & 4095u32) as usize
      ht[hb] = (ip - 1usize) as u32
    }
  }

  let final_op: i64 = lz4_emit_last_literals(src, anchor, src_end, dst, op, out_lim)
  if final_op < 0i64 { return -1i64 }
  return final_op - (dst_off as i64)
}

// Fast LZ4 block compressor (Levels 1-3).
// Encodes src[block_start .. block_start + block_len] with optional linked prefix src[0 .. block_start].
// Writes into dst[dst_off .. dst_off + dst_limit]. Returns compressed length, or -1 if >= dst_limit.
fn lz4_compress_block_fast(
  src: &[u8],
  block_start: usize,
  block_len: usize,
  dst: &mut [u8],
  dst_off: usize,
  dst_limit: usize,
  htable: &mut [u32],
  level: i32
) -> i64 {
  if level <= 1i32 {
    return lz4_compress_block_l1(src, block_start, block_len, dst, dst_off, dst_limit, htable)
  }
  if block_len == 0usize { return 0i64 }
  let src_end: usize = block_start + block_len
  let out_lim: usize = dst_off + dst_limit

  if block_len < 13usize {
    let r: i64 = lz4_emit_last_literals(src, block_start, src_end, dst, dst_off, out_lim)
    if r < 0i64 { return -1i64 }
    return r - (dst_off as i64)
  }

  let hash_log: u32 = if level <= 1i32 { 12u32 } else if level == 2i32 { 13u32 } else { 14u32 }
  let hash_size: usize = 1usize << (hash_log as usize)
  let hash_shift: u32 = 32u32 - hash_log
  let accel_shift: usize = if level <= 1i32 { 6usize } else if level == 2i32 { 7usize } else { 8usize }
  let accel_base: usize = 1usize << accel_shift

  zero_u32_slice(htable, 0usize, hash_size)

  // Seed hash table with linked prefix history if present
  if block_start > 0usize {
    let mut hp: usize = if block_start > 65535usize { block_start - 65535usize } else { 0usize }
    let h_end: usize = if block_start >= 4usize { block_start - 3usize } else { 0usize }
    while hp < h_end {
      let h: usize = (wrapping_mul(load_le32(src, hp), 2654435761u32) >> hash_shift) as usize
      htable[h] = (hp + 1usize) as u32
      hp = hp + 2usize
    }
  }

  let mflimit: usize = src_end - 12usize
  let matchlimit: usize = src_end - 5usize

  let mut ip: usize = block_start
  let mut anchor: usize = block_start
  let mut op: usize = dst_off

  let h0: usize = (wrapping_mul(load_le32(src, ip), 2654435761u32) >> hash_shift) as usize
  htable[h0] = (ip + 1usize) as u32
  ip = ip + 1usize

  while ip <= mflimit {
    let mut search_nb: usize = accel_base
    let mut found: bool = false
    let mut ref_pos: usize = 0usize

    while ip <= mflimit {
      let cur_seq: u32 = load_le32(src, ip)
      let h: usize = (wrapping_mul(cur_seq, 2654435761u32) >> hash_shift) as usize
      let cand_enc: u32 = htable[h]
      htable[h] = (ip + 1usize) as u32

      if cand_enc != 0u32 {
        let cand: usize = (cand_enc - 1u32) as usize
        if cand < ip && (ip - cand) <= 65535usize && load_le32(src, cand) == cur_seq {
          ref_pos = cand
          found = true
          break
        }
      }

      let step: usize = search_nb >> accel_shift
      search_nb = search_nb + 1usize
      ip = ip + step
    }

    if !found {
      break
    }

    // Backtrack match start when possible for better compression ratio
    while ip > anchor && ref_pos > 0usize && (ip - ref_pos) <= 65535usize && src[ip - 1usize] == src[ref_pos - 1usize] {
      ip = ip - 1usize
      ref_pos = ref_pos - 1usize
    }

    let lit_len: usize = ip - anchor
    let offset: usize = ip - ref_pos

    // Inline 64-bit XOR + ctz64 match extension
    let mut p1: usize = ip + 4usize
    let mut p2: usize = ref_pos + 4usize
    let mut ext_done: bool = false
    while p1 + 8usize <= matchlimit {
      let diff: u64 = read_u64_le(src, p1) ^ read_u64_le(src, p2)
      if diff != 0u64 {
        p1 = p1 + (((ctz64(diff) & 63u64) >> 3u64) as usize)
        ext_done = true
        break
      }
      p1 = p1 + 8usize
      p2 = p2 + 8usize
    }
    if !ext_done {
      while p1 < matchlimit && src[p1] == src[p2] {
        p1 = p1 + 1usize
        p2 = p2 + 1usize
      }
    }
    let match_len: usize = p1 - ip
    let mlen_code: usize = match_len - 4usize

    // Fast inline sequence emission for the common case (lit_len < 15 && mlen_code < 15)
    if lit_len < 15usize && mlen_code < 15usize && op + 19usize <= out_lim && anchor + 16usize <= src_end {
      dst[op] = ((lit_len << 4usize) | mlen_code) as u8
      op = op + 1usize
      if lit_len > 0usize {
        store_le32(dst, op, load_le32(src, anchor))
        if lit_len > 4usize {
          store_le32(dst, op + 4usize, load_le32(src, anchor + 4usize))
          if lit_len > 8usize {
            store_le32(dst, op + 8usize, load_le32(src, anchor + 8usize))
            store_le32(dst, op + 12usize, load_le32(src, anchor + 12usize))
          }
        }
        op = op + lit_len
      }
      dst[op] = (offset & 255usize) as u8
      dst[op + 1usize] = ((offset >> 8usize) & 255usize) as u8
      op = op + 2usize
    } else {
      let next_op: i64 = lz4_emit_sequence(src, anchor, lit_len, offset, match_len, dst, op, out_lim)
      if next_op < 0i64 { return -1i64 }
      op = next_op as usize
    }

    ip = p1
    anchor = ip
    if ip > mflimit { break }

    if ip >= 2usize {
      let hb: usize = (wrapping_mul(load_le32(src, ip - 2usize), 2654435761u32) >> hash_shift) as usize
      htable[hb] = (ip - 1usize) as u32
    }
  }

  let final_op: i64 = lz4_emit_last_literals(src, anchor, src_end, dst, op, out_lim)
  if final_op < 0i64 { return -1i64 }
  return final_op - (dst_off as i64)
}

// HC Hash-Chain LZ4 block compressor (Levels 4-12) with 64 KiB chain + lazy matching.
fn hc_insert(
  src: &[u8],
  dict_start: usize,
  pos: usize,
  head: &mut [u32],
  chain: &mut [u16]
) -> () {
  let h: usize = lz4_hash4(load_le32(src, pos), 17u32) // 32768 entries (15-bit hash)
  let rel: usize = pos - dict_start
  let prev_enc: u32 = head[h]
  if prev_enc != 0u32 {
    let prev_rel: usize = (prev_enc - 1u32) as usize
    let delta: usize = if rel > prev_rel { rel - prev_rel } else { 65535usize }
    chain[rel & 65535usize] = if delta <= 65535usize { delta as u16 } else { 65535u16 }
  } else {
    chain[rel & 65535usize] = 65535u16
  }
  head[h] = (rel + 1usize) as u32
}

fn hc_find_longest(
  src: &[u8],
  dict_start: usize,
  ip: usize,
  matchlimit: usize,
  head: &[u32],
  chain: &[u16],
  max_attempts: usize,
  out_ref: &mut [usize]
) -> usize {
  let h: usize = lz4_hash4(load_le32(src, ip), 17u32)
  let cand_enc: u32 = head[h]
  if cand_enc == 0u32 { return 0usize }

  let rel_ip: usize = ip - dict_start
  let min_rel: usize = if rel_ip > 65535usize { rel_ip - 65535usize } else { 0usize }
  let cur4: u32 = load_le32(src, ip)

  let mut cand_rel: usize = (cand_enc - 1u32) as usize
  let mut best_len: usize = 3usize
  let mut best_ref: usize = 0usize
  let mut attempts: usize = 0usize

  while cand_rel < rel_ip && cand_rel >= min_rel && attempts < max_attempts {
    let cand: usize = dict_start + cand_rel
    if src[cand + best_len] == src[ip + best_len] && load_le32(src, cand) == cur4 {
      let mlen: usize = 4usize + lz4_match_extend(src, ip + 4usize, cand + 4usize, matchlimit)
      if mlen > best_len {
        best_len = mlen
        best_ref = cand
        if ip + best_len >= matchlimit { break }
      }
    }
    let delta: usize = chain[cand_rel & 65535usize] as usize
    if delta == 0usize || delta >= 65535usize || delta > cand_rel { break }
    cand_rel = cand_rel - delta
    attempts = attempts + 1usize
  }

  if best_len >= 4usize {
    out_ref[0] = best_ref
    return best_len
  }
  return 0usize
}

fn lz4_compress_block_hc(
  src: &[u8],
  dict_start: usize,
  block_start: usize,
  block_len: usize,
  dst: &mut [u8],
  dst_off: usize,
  dst_limit: usize,
  level: i32
) -> i64 {
  if block_len == 0usize { return 0i64 }
  let src_end: usize = block_start + block_len
  let out_lim: usize = dst_off + dst_limit

  if block_len < 13usize {
    let r: i64 = lz4_emit_last_literals(src, block_start, src_end, dst, dst_off, out_lim)
    if r < 0i64 { return -1i64 }
    return r - (dst_off as i64)
  }

  region hcr {
    let head: &mut [u32] = alloc<u32>(32768usize) in hcr
    let chain: &mut [u16] = alloc<u16>(65536usize) in hcr
    let ref_slot: &mut [usize] = alloc<usize>(1usize) in hcr
    let ref_slot2: &mut [usize] = alloc<usize>(1usize) in hcr

    zero_u32_slice(head, 0usize, 32768usize)
    for ci in 0usize..65536usize {
      chain[ci] = 65535u16
    }

    let lv: usize = if level < 4i32 { 4usize } else if level > 12i32 { 12usize } else { level as usize }
    let raw_att: usize = 8usize << (lv - 4usize)
    let max_attempts: usize = if raw_att > 1024usize { 1024usize } else { raw_att }

    let mflimit: usize = src_end - 12usize
    let matchlimit: usize = src_end - 5usize

    // Seed prefix dictionary into HC chains
    let mut next_ins: usize = if block_start > dict_start && (block_start - dict_start) > 65535usize {
      block_start - 65535usize
    } else {
      dict_start
    }
    while next_ins < block_start && next_ins + 4usize <= src_end {
      hc_insert(src, dict_start, next_ins, head, chain)
      next_ins = next_ins + 1usize
    }

    let mut ip: usize = block_start
    let mut anchor: usize = block_start
    let mut op: usize = dst_off

    while ip <= mflimit {
      while next_ins < ip {
        hc_insert(src, dict_start, next_ins, head, chain)
        next_ins = next_ins + 1usize
      }

      let mut mlen: usize = hc_find_longest(src, dict_start, ip, matchlimit, head, chain, max_attempts, ref_slot)
      if mlen < 4usize {
        hc_insert(src, dict_start, ip, head, chain)
        next_ins = ip + 1usize
        ip = ip + 1usize
        continue
      }

      let mut mref: usize = ref_slot[0]

      // Lazy matching: check ip + 1 (and ip + 2 for levels >= 9) for a strictly longer match
      while ip + 1usize <= mflimit {
        hc_insert(src, dict_start, ip, head, chain)
        next_ins = ip + 1usize
        let mlen2: usize = hc_find_longest(src, dict_start, ip + 1usize, matchlimit, head, chain, max_attempts, ref_slot2)
        if mlen2 > mlen + 1usize {
          ip = ip + 1usize
          mlen = mlen2
          mref = ref_slot2[0]
          continue
        }
        if lv >= 9usize && ip + 2usize <= mflimit {
          hc_insert(src, dict_start, ip + 1usize, head, chain)
          next_ins = ip + 2usize
          let mlen3: usize = hc_find_longest(src, dict_start, ip + 2usize, matchlimit, head, chain, max_attempts, ref_slot2)
          if mlen3 > mlen + 2usize {
            ip = ip + 2usize
            mlen = mlen3
            mref = ref_slot2[0]
            continue
          }
        }
        break
      }

      let lit_len: usize = ip - anchor
      let offset: usize = ip - mref
      let next_op: i64 = lz4_emit_sequence(src, anchor, lit_len, offset, mlen, dst, op, out_lim)
      if next_op < 0i64 { return -1i64 }
      op = next_op as usize

      ip = ip + mlen
      anchor = ip
    }

    let final_op: i64 = lz4_emit_last_literals(src, anchor, src_end, dst, op, out_lim)
    if final_op < 0i64 { return -1i64 }
    return final_op - (dst_off as i64)
  }
}

// ============================================================================
// LZ4 Block Decompression (Ultra-Fast Branchless Hot Path + Strict Fail-Closed)
// ============================================================================
// Return codes:
//   >= 0 : decoded byte count for this block (excluding prefix_len)
//   -1   : truncated input block / unexpected EOF
//   -2   : corrupt match offset 0
//   -3   : match offset exceeds available history
//   -4   : corrupt trailing match nibble or missing trailing literals
//   -5   : decoded output exceeds op_limit / block_max_size

fn copy_match_overlap(dst: &mut [u8], op0: usize, offset: usize, match_len: usize) -> () {
  let mut op: usize = op0
  let mut rp: usize = op0 - offset
  let end: usize = op0 + match_len

  if offset >= 8usize {
    while op + 8usize <= end {
      let w0: u32 = load_le32(dst, rp)
      let w1: u32 = load_le32(dst, rp + 4usize)
      store_le32(dst, op, w0)
      store_le32(dst, op + 4usize, w1)
      op = op + 8usize
      rp = rp + 8usize
    }
    while op + 4usize <= end {
      store_le32(dst, op, load_le32(dst, rp))
      op = op + 4usize
      rp = rp + 4usize
    }
    while op < end {
      dst[op] = dst[rp]
      op = op + 1usize
      rp = rp + 1usize
    }
    return
  }

  if offset >= 4usize {
    while op + 4usize <= end {
      store_le32(dst, op, load_le32(dst, rp))
      op = op + 4usize
      rp = rp + 4usize
    }
    while op < end {
      dst[op] = dst[rp]
      op = op + 1usize
      rp = rp + 1usize
    }
    return
  }

  if offset == 1usize {
    let b: u32 = dst[rp] as u32
    let w: u32 = b | (b << 8u32) | (b << 16u32) | (b << 24u32)
    while op + 8usize <= end {
      store_le32(dst, op, w)
      store_le32(dst, op + 4usize, w)
      op = op + 8usize
    }
    while op + 4usize <= end {
      store_le32(dst, op, w)
      op = op + 4usize
    }
    while op < end {
      dst[op] = dst[rp]
      op = op + 1usize
    }
    return
  }

  if offset == 2usize {
    let b0: u32 = dst[rp] as u32
    let b1: u32 = dst[rp + 1usize] as u32
    let w: u32 = b0 | (b1 << 8u32) | (b0 << 16u32) | (b1 << 24u32)
    while op + 4usize <= end {
      store_le32(dst, op, w)
      op = op + 4usize
      rp = rp + 4usize
    }
    while op < end {
      dst[op] = dst[rp]
      op = op + 1usize
      rp = rp + 1usize
    }
    return
  }

  // offset == 3
  while op < end {
    dst[op] = dst[rp]
    op = op + 1usize
    rp = rp + 1usize
  }
}

fn lz4_decompress_block(
  src: &[u8],
  src_off: usize,
  src_len: usize,
  dst: &mut [u8],
  op_start: usize,
  op_limit: usize
) -> i64 {
  if src_len == 0usize { return 0i64 }
  let src_end: usize = src_off + src_len
  let mut ip: usize = src_off
  let mut op: usize = op_start

  let safe_ip: usize = if src_end >= 18usize { src_end - 18usize } else { 0usize }
  let safe_op: usize = if op_limit >= 36usize { op_limit - 36usize } else { 0usize }

  while true {
    if ip >= src_end {
      // Block ended immediately after a match with no trailing literals sequence
      return -4i64
    }
    let token: u8 = src[ip]
    ip = ip + 1usize

    let lit_nib: usize = (token >> 4u8) as usize
    let mat_nib: usize = (token & 15u8) as usize

    // Ultra-fast branchless wild-copy path (handles ~90%+ of real LZ4 sequences)
    if lit_nib != 15usize && mat_nib != 15usize && ip <= safe_ip && op <= safe_op {
      // Wild copy 16 bytes of literals (safe because ip + 16 <= src_end and op + 16 <= op_limit)
      store_le32(dst, op, load_le32(src, ip))
      store_le32(dst, op + 4usize, load_le32(src, ip + 4usize))
      store_le32(dst, op + 8usize, load_le32(src, ip + 8usize))
      store_le32(dst, op + 12usize, load_le32(src, ip + 12usize))
      ip = ip + lit_nib
      op = op + lit_nib

      let offset: usize = read_u16_le(src, ip)
      ip = ip + 2usize
      if offset == 0usize { return -2i64 }
      if offset > op { return -3i64 }

      let match_len: usize = 4usize + mat_nib
      if offset >= 16usize {
        // Wild copy 20 bytes (match_len <= 18, op + 20 <= op_limit, ref + 16 <= op so zero overlap)
        let rp: usize = op - offset
        store_le32(dst, op, load_le32(dst, rp))
        store_le32(dst, op + 4usize, load_le32(dst, rp + 4usize))
        store_le32(dst, op + 8usize, load_le32(dst, rp + 8usize))
        store_le32(dst, op + 12usize, load_le32(dst, rp + 12usize))
        store_le32(dst, op + 16usize, load_le32(dst, rp + 16usize))
        op = op + match_len
        continue
      } else {
        copy_match_overlap(dst, op, offset, match_len)
        op = op + match_len
        continue
      }
    }

    // General / tail path with exact byte bounds checks
    let mut lit_len: usize = lit_nib
    if lit_nib == 15usize {
      while true {
        if ip >= src_end { return -1i64 }
        let eb: usize = src[ip] as usize
        ip = ip + 1usize
        if eb > (op_limit - op) || lit_len > (op_limit - op) - eb {
          return -5i64
        }
        lit_len = lit_len + eb
        if eb != 255usize { break }
      }
    }

    if lit_len > (src_end - ip) { return -1i64 }
    if lit_len > (op_limit - op) { return -5i64 }
    if lit_len > 0usize {
      copy_fast(dst, op, src, ip, lit_len)
      ip = ip + lit_len
      op = op + lit_len
    }

    // End of block: valid ONLY right after literals with match nibble == 0
    if ip == src_end {
      if mat_nib != 0usize { return -4i64 }
      break
    }

    if ip + 2usize > src_end { return -1i64 }
    let offset: usize = read_u16_le(src, ip)
    ip = ip + 2usize
    if offset == 0usize { return -2i64 }
    if offset > op { return -3i64 }

    let mut match_len: usize = 4usize + mat_nib
    if mat_nib == 15usize {
      while true {
        if ip >= src_end { return -1i64 }
        let eb: usize = src[ip] as usize
        ip = ip + 1usize
        if eb > (op_limit - op) || match_len > (op_limit - op) - eb {
          return -5i64
        }
        match_len = match_len + eb
        if eb != 255usize { break }
      }
    }

    if match_len > (op_limit - op) { return -5i64 }
    copy_match_overlap(dst, op, offset, match_len)
    op = op + match_len
  }

  return (op - op_start) as i64
}

// ============================================================================
// Formatting, ANSI Color & POSIX I/O Helpers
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
    while x > 0u64 && k < 24usize {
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

fn b_hex_u8(out: &mut [u8], pos: usize, cap: usize, v: u8) -> usize {
  let hi: u8 = (v >> 4u8) & 15u8
  let lo: u8 = v & 15u8
  let c0: u8 = if hi < 10u8 { 48u8 + hi } else { 87u8 + hi }
  let c1: u8 = if lo < 10u8 { 48u8 + lo } else { 87u8 + lo }
  let p: usize = b_u8(out, pos, cap, c0)
  return b_u8(out, p, cap, c1)
}

fn b_hex_u32(out: &mut [u8], pos: usize, cap: usize, v: u32) -> usize {
  let mut p: usize = pos
  p = b_hex_u8(out, p, cap, ((v >> 24u32) & 255u32) as u8)
  p = b_hex_u8(out, p, cap, ((v >> 16u32) & 255u32) as u8)
  p = b_hex_u8(out, p, cap, ((v >> 8u32) & 255u32) as u8)
  return b_hex_u8(out, p, cap, (v & 255u32) as u8)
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
  p = b_fg(out, p, cap, color, 168u64, 85u64, 247u64)
  p = b_str(out, p, cap, "phase_lz4")
  p = b_reset(out, p, cap, color)
  p = b_fg(out, p, cap, color, 56u64, 189u64, 248u64)
  p = b_str(out, p, cap, " :: ")
  p = b_bold(out, p, cap, color)
  p = b_fg(out, p, cap, color, 34u64, 211u64, 238u64)
  p = b_str(out, p, cap, title)
  p = b_reset(out, p, cap, color)
  p = b_str(out, p, cap, "  [")
  p = b_fg(out, p, cap, color, 52u64, 211u64, 153u64)
  p = b_str(out, p, cap, badge)
  p = b_reset(out, p, cap, color)
  p = b_str(out, p, cap, "]\n")
  return p
}

fn write_all_fd(fd: i32, buf: &[u8], off: usize, len: usize) -> bool {
  if off > buf.len() || len > buf.len() - off { print_str_fd(2i32, "phase_lz4 error: write slice out of bounds\n"); return false }
  let mut sent: usize = 0usize
  while sent < len {
    let n: i64 = write_fd_range(fd, &buf[off + sent..off + len], len - sent)
    if n <= 0i64 { return false }
    sent = sent + (n as usize)
  }
  return true
}

fn read_up_to_fd(fd: i32, buf: &mut [u8], off: usize, max_len: usize) -> i64 {
  if off > buf.len() || max_len > buf.len() - off { print_str_fd(2i32, "phase_lz4 error: read slice out of bounds\n"); return -1i64 }
  let mut got: usize = 0usize
  while got < max_len {
    let n: i64 = read_fd_range(fd, &mut buf[off + got..off + max_len], max_len - got)
    if n < 0i64 { return -1i64 }
    if n == 0i64 { break }
    got = got + (n as usize)
  }
  return got as i64
}

fn read_exact_fd(fd: i32, buf: &mut [u8], off: usize, len: usize) -> bool {
  let got: i64 = read_up_to_fd(fd, buf, off, len)
  return got == (len as i64)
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
    if v > 1844674407370955161u64 { ok_out[0] = false; return 0u64 }
    v = v * 10u64 + ((ch - 48u8) as u64)
  }
  ok_out[0] = true
  return v
}

fn has_no_color_env() -> bool {
  return env_is_nonempty("NO_COLOR")
}

fn is_dash_path(path: &[u8], len: usize) -> bool {
  return len == 1usize && path[0] == 45u8
}

fn is_stdout_path(path: &[u8], len: usize) -> bool {
  if is_dash_path(path, len) { return true }
  return slice_eq_str(path, len, "/dev/stdout") || slice_eq_str(path, len, "/dev/fd/1")
}

fn can_unlink_path(path: &[u8], len: usize) -> bool {
  if is_stdout_path(path, len) { return false }
  if slice_eq_str(path, len, "/dev/null") { return false }
  return true
}

fn paths_refer_same(a: &[u8], alen: usize, b: &[u8], blen: usize) -> bool {
  let mut ao: usize = 0usize
  let mut bo: usize = 0usize
  while ao + 2usize <= alen && a[ao] == 46u8 && a[ao + 1usize] == 47u8 {
    ao = ao + 2usize
  }
  while bo + 2usize <= blen && b[bo] == 46u8 && b[bo + 1usize] == 47u8 {
    bo = bo + 2usize
  }
  let ar: usize = alen - ao
  let br: usize = blen - bo
  if ar != br { return false }
  for i in 0usize..ar {
    if a[ao + i] != b[bo + i] { return false }
  }
  return true
}

fn cleanup_out_fd(ofd: i32, out_is_dash: bool, unlink_out: bool, out_path: &[u8], out_len: usize) -> () {
  if ofd >= 0i32 {
    if !out_is_dash { let _c: i32 = close_fd(ofd) }
    if unlink_out { unlink_slice(out_path, 0usize, out_len) }
  }
}

fn open_ro_slice(path: &[u8], off: usize, len: usize) -> i32 {
  if len == 0usize || off > path.len() || len > path.len() - off { print_str_fd(2i32, "phase_lz4 error: invalid input path\n"); return -1i32 }
  return open_ro(&path[off..off + len])
}

fn creat_slice(path: &[u8], off: usize, len: usize) -> i32 {
  if len == 0usize || off > path.len() || len > path.len() - off { print_str_fd(2i32, "phase_lz4 error: invalid output path\n"); return -1i32 }
  return creat_file(&path[off..off + len], 420i32) // 0644
}

fn unlink_slice(path: &[u8], off: usize, len: usize) -> () {
  if len == 0usize || off > path.len() || len > path.len() - off { return }
  let _u: i32 = unlink_path(&path[off..off + len])
}

fn block_max_from_bd_id(bd_id: u32) -> usize {
  if bd_id == 4u32 { return 65536usize }
  if bd_id == 5u32 { return 262144usize }
  if bd_id == 6u32 { return 1048576usize }
  if bd_id == 7u32 { return 4194304usize }
  return 0usize
}

fn decode_err_msg(rc: i64) -> str {
  if rc == -1i64 { return "truncated LZ4 block data" }
  if rc == -2i64 { return "corrupt LZ4 block: match offset is 0" }
  if rc == -3i64 { return "corrupt LZ4 block: match offset exceeds available history" }
  if rc == -4i64 { return "corrupt LZ4 block: missing trailing literals or nonzero final match nibble" }
  if rc == -5i64 { return "corrupt LZ4 block: decoded output exceeds block max size" }
  if rc == -6i64 { return "corrupt LZ4 frame: block XXH32 checksum mismatch" }
  return "corrupt LZ4 block"
}

// ============================================================================
// Parallel Block Workers (Disjoint Subslices, #tile(30) for 15-Core Scaling)
// ============================================================================

fn compress_indep_block_worker(
  in_buf: &[u8],
  src_off: usize,
  blen: usize,
  out_slot: &mut [u8],
  ht_slot: &mut [u32],
  level: i32,
  blk_checksum: bool
) -> usize {
  let csz: i64 = if level <= 3i32 {
    lz4_compress_block_fast(&in_buf[src_off..(src_off + blen)], 0usize, blen, out_slot, 4usize, blen, ht_slot, level)
  } else {
    lz4_compress_block_hc(in_buf, src_off, src_off, blen, out_slot, 4usize, blen, level)
  }

  let mut payload_len: usize = 0usize
  if csz >= 0i64 && (csz as usize) < blen {
    payload_len = csz as usize
    store_le32(out_slot, 0usize, payload_len as u32)
  } else {
    copy_fast(out_slot, 4usize, in_buf, src_off, blen)
    payload_len = blen
    store_le32(out_slot, 0usize, (2147483648u32) | (blen as u32))
  }

  let mut total: usize = 4usize + payload_len
  if blk_checksum {
    let chk: u32 = xxh32_slice(out_slot, 4usize, payload_len, 0u32)
    store_le32(out_slot, total, chk)
    total = total + 4usize
  }
  return total
}

#tile(30)
fn compress_blocks_par(
  n_blocks: usize,
  block_max: usize,
  got: usize,
  in_buf: &[u8],
  out_slots: &mut [u8],
  out_stride: usize,
  ht_pool: &mut [u32],
  ht_stride: usize,
  level: i32,
  blk_checksum: bool,
  out_lens: &mut [usize]
) -> () {
  par for b in 0usize..n_blocks {
    let mut res: usize = 0usize
    for _u in 0usize..1usize {
      let soff: usize = b * block_max
      let rem: usize = got - soff
      let blen: usize = if rem > block_max { block_max } else { rem }
      res = compress_indep_block_worker(
        in_buf,
        soff,
        blen,
        &mut out_slots[(b * out_stride)..((b + 1usize) * out_stride)],
        &mut ht_pool[(b * ht_stride)..((b + 1usize) * ht_stride)],
        level,
        blk_checksum
      )
    }
    out_lens[b] = res
  }
}

fn decompress_indep_block_worker(
  in_buf: &[u8],
  src_off: usize,
  blk_sz: usize,
  is_uncomp: bool,
  has_bchk: bool,
  exp_bchk: u32,
  block_max: usize,
  out_slot: &mut [u8]
) -> i64 {
  if has_bchk {
    let got_chk: u32 = xxh32_slice(in_buf, src_off, blk_sz, 0u32)
    if got_chk != exp_bchk {
      return -6i64
    }
  }
  if is_uncomp {
    if blk_sz > block_max {
      return -5i64
    }
    copy_fast(out_slot, 0usize, in_buf, src_off, blk_sz)
    return blk_sz as i64
  }
  return lz4_decompress_block(in_buf, src_off, blk_sz, out_slot, 0usize, block_max)
}

#tile(30)
fn decompress_blocks_par(
  n_blocks: usize,
  in_buf: &[u8],
  blk_off: &[usize],
  blk_sz: &[usize],
  blk_uncomp: &[u8],
  blk_chk: &[u32],
  has_bchk: bool,
  block_max: usize,
  dec_slots: &mut [u8],
  dec_rcs: &mut [i64]
) -> () {
  par for b in 0usize..n_blocks {
    let mut rc: i64 = 0i64
    for _u in 0usize..1usize {
      rc = decompress_indep_block_worker(
        in_buf,
        blk_off[b],
        blk_sz[b],
        blk_uncomp[b] != 0u8,
        has_bchk,
        blk_chk[b],
        block_max,
        &mut dec_slots[(b * block_max)..((b + 1usize) * block_max)]
      )
    }
    dec_rcs[b] = rc
  }
}

// ============================================================================
// LZ4 Frame Format v1.6.x Encoder (Streaming, 1c / 15c, Independent & Linked)
// ============================================================================

fn write_lz4_frame_header(
  ofd: i32,
  indep: bool,
  blk_checksum: bool,
  has_csize: bool,
  csize: u64,
  content_checksum: bool,
  bd_id: u32
) -> i64 {
  region hr {
    let hdr: &mut [u8] = alloc<u8>(20usize) in hr
    store_le32(hdr, 0usize, lz4_magic())
    let mut flg: u8 = 64u8 // Version 01
    if indep { flg = flg | 32u8 }
    if blk_checksum { flg = flg | 16u8 }
    if has_csize { flg = flg | 8u8 }
    if content_checksum { flg = flg | 4u8 }
    let bd: u8 = ((bd_id & 7u32) << 4u32) as u8

    hdr[4] = flg
    hdr[5] = bd
    let mut p: usize = 6usize
    if has_csize {
      write_u64_le(hdr, p, csize)
      p = p + 8usize
    }
    let desc_len: usize = p - 4usize
    let hc: u8 = ((xxh32_slice(hdr, 4usize, desc_len, 0u32) >> 8u32) & 255u32) as u8
    hdr[p] = hc
    p = p + 1usize

    if !write_all_fd(ofd, hdr, 0usize, p) { return -1i64 }
    return p as i64
  }
}

fn cmd_compress_frame(
  in_path: &[u8], in_len: usize,
  out_path: &[u8], out_len: usize,
  level: i32,
  bd_id: u32,
  indep: bool,
  blk_checksum: bool,
  content_checksum: bool,
  write_csize: bool,
  use_par: bool,
  color: bool,
  quiet: bool
) -> i32 {
  let block_max: usize = block_max_from_bd_id(bd_id)
  if block_max == 0usize {
    print_str_fd(2i32, "phase_lz4 error: invalid block max size\n")
    return 2i32
  }

  let in_is_stdin: bool = is_dash_path(in_path, in_len)
  let out_is_dash: bool = is_dash_path(out_path, out_len)
  let out_is_stdout: bool = is_stdout_path(out_path, out_len)
  let unlink_out: bool = can_unlink_path(out_path, out_len)

  let ifd: i32 = if in_is_stdin { 0i32 } else { open_ro_slice(in_path, 0usize, in_len) }
  if ifd < 0i32 {
    print_str_fd(2i32, "phase_lz4 error: cannot open input file\n")
    return 1i32
  }

  let sz_i: i64 = if in_is_stdin { -1i64 } else { lseek_fd(ifd, 0i64, seek_end()) }
  let has_csize: bool = write_csize && (sz_i >= 0i64)
  let expected_csize: u64 = if sz_i >= 0i64 { sz_i as u64 } else { 0u64 }
  if sz_i >= 0i64 {
    let _s0: i64 = lseek_fd(ifd, 0i64, seek_set())
  }

  let ofd: i32 = if out_is_dash { 1i32 } else { creat_slice(out_path, 0usize, out_len) }
  if ofd < 0i32 {
    if !in_is_stdin { let _ci: i32 = close_fd(ifd) }
    print_str_fd(2i32, "phase_lz4 error: cannot create output file\n")
    return 1i32
  }

  let t0: u64 = now_ns() as u64
  let hdr_n: i64 = write_lz4_frame_header(ofd, indep, blk_checksum, has_csize, expected_csize, content_checksum, bd_id)
  if hdr_n < 0i64 {
    if !in_is_stdin { let _ci: i32 = close_fd(ifd) }
    if !out_is_dash { let _co: i32 = close_fd(ofd) }
    if unlink_out { unlink_slice(out_path, 0usize, out_len) }
    print_str_fd(2i32, "phase_lz4 error: failed writing frame header\n")
    return 1i32
  }

  let mut total_in: u64 = 0u64
  let mut total_out: u64 = hdr_n as u64
  let mut total_blocks: u64 = 0u64

  region cr {
    let xxh_v: &mut [u32] = alloc<u32>(5usize) in cr
    let xxh_m: &mut [u64] = alloc<u64>(2usize) in cr
    let xxh_buf: &mut [u8] = alloc<u8>(16usize) in cr
    xxh32_stream_init(xxh_v, xxh_m, 0u32)

    if indep {
      // Independent blocks: stream in batches (up to 16 MiB per batch)
      let mut batch_blocks: usize = if block_max == 65536usize {
        256usize
      } else if block_max == 262144usize {
        64usize
      } else if block_max == 1048576usize {
        16usize
      } else {
        8usize
      }
      if !use_par && batch_blocks > 64usize && block_max == 65536usize {
        batch_blocks = 64usize // 4 MiB streaming window in 1c mode for low RSS
      }
      let batch_bytes: usize = batch_blocks * block_max
      let out_stride: usize = block_max + 16usize

      let in_buf: &mut [u8] = alloc<u8>(batch_bytes) in cr
      let ht_entries: usize = if level <= 1i32 { 4096usize } else if level == 2i32 { 8192usize } else if level == 3i32 { 16384usize } else { 1usize }

      if use_par {
        let out_slots: &mut [u8] = alloc<u8>(batch_blocks * out_stride) in cr
        let ht_pool: &mut [u32] = alloc<u32>(batch_blocks * ht_entries) in cr
        let out_lens: &mut [usize] = alloc<usize>(batch_blocks) in cr

        while true {
          let got_i: i64 = read_up_to_fd(ifd, in_buf, 0usize, batch_bytes)
          if got_i < 0i64 {
            if !in_is_stdin { let _ci: i32 = close_fd(ifd) }
            if !out_is_dash { let _co: i32 = close_fd(ofd) }
            if unlink_out { unlink_slice(out_path, 0usize, out_len) }
            print_str_fd(2i32, "phase_lz4 error: failed reading input\n")
            return 1i32
          }
          if got_i == 0i64 { break }
          let got: usize = got_i as usize
          total_in = total_in + (got as u64)

          if content_checksum {
            xxh32_stream_update(xxh_v, xxh_m, xxh_buf, in_buf, 0usize, got)
          }

          let n_blk: usize = (got + block_max - 1usize) / block_max
          total_blocks = total_blocks + (n_blk as u64)

          if n_blk >= 2usize {
            compress_blocks_par(
              n_blk, block_max, got, in_buf, out_slots, out_stride,
              ht_pool, ht_entries, level, blk_checksum, out_lens
            )
          } else {
            out_lens[0] = compress_indep_block_worker(
              in_buf, 0usize, got,
              &mut out_slots[0usize..out_stride],
              &mut ht_pool[0usize..ht_entries],
              level, blk_checksum
            )
          }

          // Compact compressed blocks in-place inside out_slots for a single write syscall
          let mut wpos: usize = out_lens[0]
          for b in 1usize..n_blk {
            let bl: usize = out_lens[b]
            copy_within_forward(out_slots, wpos, b * out_stride, bl)
            wpos = wpos + bl
          }

          if !write_all_fd(ofd, out_slots, 0usize, wpos) {
            if !in_is_stdin { let _ci: i32 = close_fd(ifd) }
            if !out_is_dash { let _co: i32 = close_fd(ofd) }
            if unlink_out { unlink_slice(out_path, 0usize, out_len) }
            print_str_fd(2i32, "phase_lz4 error: failed writing output\n")
            return 1i32
          }
          total_out = total_out + (wpos as u64)
        }
      } else {
        // Single-core fast streaming: reuse one L1-hot hash table, compact directly into out_buf
        let out_buf: &mut [u8] = alloc<u8>(batch_blocks * out_stride) in cr
        let htable: &mut [u32] = alloc<u32>(ht_entries) in cr

        while true {
          let got_i: i64 = read_up_to_fd(ifd, in_buf, 0usize, batch_bytes)
          if got_i < 0i64 {
            if !in_is_stdin { let _ci: i32 = close_fd(ifd) }
            if !out_is_dash { let _co: i32 = close_fd(ofd) }
            if unlink_out { unlink_slice(out_path, 0usize, out_len) }
            print_str_fd(2i32, "phase_lz4 error: failed reading input\n")
            return 1i32
          }
          if got_i == 0i64 { break }
          let got: usize = got_i as usize
          total_in = total_in + (got as u64)

          if content_checksum {
            xxh32_stream_update(xxh_v, xxh_m, xxh_buf, in_buf, 0usize, got)
          }

          let mut soff: usize = 0usize
          let mut wpos: usize = 0usize
          while soff < got {
            let rem: usize = got - soff
            let blen: usize = if rem > block_max { block_max } else { rem }
            total_blocks = total_blocks + 1u64

            let csz: i64 = if level <= 3i32 {
              lz4_compress_block_fast(&in_buf[soff..(soff + blen)], 0usize, blen, out_buf, wpos + 4usize, blen, htable, level)
            } else {
              lz4_compress_block_hc(in_buf, soff, soff, blen, out_buf, wpos + 4usize, blen, level)
            }

            let mut plen: usize = 0usize
            if csz >= 0i64 && (csz as usize) < blen {
              plen = csz as usize
              store_le32(out_buf, wpos, plen as u32)
            } else {
              copy_fast(out_buf, wpos + 4usize, in_buf, soff, blen)
              plen = blen
              store_le32(out_buf, wpos, 2147483648u32 | (blen as u32))
            }
            wpos = wpos + 4usize + plen
            if blk_checksum {
              let chk: u32 = xxh32_slice(out_buf, wpos - plen, plen, 0u32)
              store_le32(out_buf, wpos, chk)
              wpos = wpos + 4usize
            }
            soff = soff + blen
          }

          if !write_all_fd(ofd, out_buf, 0usize, wpos) {
            if !in_is_stdin { let _ci: i32 = close_fd(ifd) }
            if !out_is_dash { let _co: i32 = close_fd(ofd) }
            if unlink_out { unlink_slice(out_path, 0usize, out_len) }
            print_str_fd(2i32, "phase_lz4 error: failed writing output\n")
            return 1i32
          }
          total_out = total_out + (wpos as u64)
        }
      }
    } else {
      // Linked blocks (B.Indep = 0): streaming 64 KiB sliding window + block_max buffer
      let win_cap: usize = 65536usize + block_max
      let win_buf: &mut [u8] = alloc<u8>(win_cap) in cr
      let out_blk: &mut [u8] = alloc<u8>(block_max + 16usize) in cr
      let ht_entries: usize = if level <= 1i32 { 4096usize } else if level == 2i32 { 8192usize } else if level == 3i32 { 16384usize } else { 1usize }
      let htable: &mut [u32] = alloc<u32>(ht_entries) in cr
      let mut prefix_len: usize = 0usize

      while true {
        let got_i: i64 = read_up_to_fd(ifd, win_buf, prefix_len, block_max)
        if got_i < 0i64 {
          if !in_is_stdin { let _ci: i32 = close_fd(ifd) }
          if !out_is_dash { let _co: i32 = close_fd(ofd) }
          if unlink_out { unlink_slice(out_path, 0usize, out_len) }
          print_str_fd(2i32, "phase_lz4 error: failed reading input\n")
          return 1i32
        }
        if got_i == 0i64 { break }
        let blen: usize = got_i as usize
        total_in = total_in + (blen as u64)
        total_blocks = total_blocks + 1u64

        if content_checksum {
          xxh32_stream_update(xxh_v, xxh_m, xxh_buf, win_buf, prefix_len, blen)
        }

        let csz: i64 = if level <= 3i32 {
          lz4_compress_block_fast(win_buf, prefix_len, blen, out_blk, 4usize, blen, htable, level)
        } else {
          lz4_compress_block_hc(win_buf, 0usize, prefix_len, blen, out_blk, 4usize, blen, level)
        }

        let mut plen: usize = 0usize
        if csz >= 0i64 && (csz as usize) < blen {
          plen = csz as usize
          store_le32(out_blk, 0usize, plen as u32)
        } else {
          copy_fast(out_blk, 4usize, win_buf, prefix_len, blen)
          plen = blen
          store_le32(out_blk, 0usize, 2147483648u32 | (blen as u32))
        }

        let mut wlen: usize = 4usize + plen
        if blk_checksum {
          let chk: u32 = xxh32_slice(out_blk, 4usize, plen, 0u32)
          store_le32(out_blk, wlen, chk)
          wlen = wlen + 4usize
        }

        if !write_all_fd(ofd, out_blk, 0usize, wlen) {
          if !in_is_stdin { let _ci: i32 = close_fd(ifd) }
          if !out_is_dash { let _co: i32 = close_fd(ofd) }
          if unlink_out { unlink_slice(out_path, 0usize, out_len) }
          print_str_fd(2i32, "phase_lz4 error: failed writing output\n")
          return 1i32
        }
        total_out = total_out + (wlen as u64)

        // Slide last min(65536, prefix_len + blen) bytes to win_buf[0..]
        let end_pos: usize = prefix_len + blen
        let new_pref: usize = if end_pos > 65536usize { 65536usize } else { end_pos }
        copy_within_forward(win_buf, 0usize, end_pos - new_pref, new_pref)
        prefix_len = new_pref
      }
    }

    // Write EndMark (0x00000000) + optional Content Checksum
    let trail: &mut [u8] = alloc<u8>(8usize) in cr
    store_le32(trail, 0usize, 0u32)
    let mut tlen: usize = 4usize
    let mut cchk: u32 = 0u32
    if content_checksum {
      cchk = xxh32_stream_digest(xxh_v, xxh_m, xxh_buf)
      store_le32(trail, 4usize, cchk)
      tlen = 8usize
    }
    if !write_all_fd(ofd, trail, 0usize, tlen) {
      if !in_is_stdin { let _ci: i32 = close_fd(ifd) }
      if !out_is_dash { let _co: i32 = close_fd(ofd) }
      if unlink_out { unlink_slice(out_path, 0usize, out_len) }
      print_str_fd(2i32, "phase_lz4 error: failed writing EndMark/checksum\n")
      return 1i32
    }
    total_out = total_out + (tlen as u64)

    if !in_is_stdin { let _ci: i32 = close_fd(ifd) }
    if !out_is_dash { let _co: i32 = close_fd(ofd) }
    let t1: u64 = now_ns() as u64

    if !quiet && !out_is_stdout {
      let sb: &mut [u8] = alloc<u8>(1024usize) in cr
      let ms100: u64 = if t1 > t0 { (t1 - t0) / 10000u64 } else { 0u64 }
      let ratio100: u64 = if total_in > 0u64 { (total_out * 10000u64) / total_in } else { 0u64 }
      let mut p: usize = emit_banner(sb, 0usize, 1024usize, color, "Frame Compress", if use_par && indep { "15c par" } else { "1c single" })
      p = b_str(sb, p, 1024usize, "  In: ")
      p = b_human_bytes(sb, p, 1024usize, total_in)
      p = b_str(sb, p, 1024usize, " -> Out: ")
      p = b_human_bytes(sb, p, 1024usize, total_out)
      p = b_str(sb, p, 1024usize, " (")
      p = b_fixed2(sb, p, 1024usize, ratio100)
      p = b_str(sb, p, 1024usize, "%) | Blocks: ")
      p = b_u64(sb, p, 1024usize, total_blocks)
      p = b_str(sb, p, 1024usize, " | Level: ")
      p = b_u64(sb, p, 1024usize, level as u64)
      if content_checksum {
        p = b_str(sb, p, 1024usize, " | XXH32=")
        p = b_hex_u32(sb, p, 1024usize, cchk)
      }
      p = b_str(sb, p, 1024usize, " | ")
      p = b_fixed2(sb, p, 1024usize, ms100)
      p = b_str(sb, p, 1024usize, " ms\n")
      let _w: bool = write_all_fd(1i32, sb, 0usize, p)
    }
    return 0i32
  }
}

// ============================================================================
// Raw Block Mode (--raw) Compress & Dynamic-Buffer Decompress
// ============================================================================

fn cmd_compress_raw(
  in_path: &[u8], in_len: usize,
  out_path: &[u8], out_len: usize,
  level: i32,
  color: bool,
  quiet: bool
) -> i32 {
  let in_is_stdin: bool = is_dash_path(in_path, in_len)
  let out_is_dash: bool = is_dash_path(out_path, out_len)
  let out_is_stdout: bool = is_stdout_path(out_path, out_len)
  let unlink_out: bool = can_unlink_path(out_path, out_len)

  let ifd: i32 = if in_is_stdin { 0i32 } else { open_ro_slice(in_path, 0usize, in_len) }
  if ifd < 0i32 {
    print_str_fd(2i32, "phase_lz4 error: cannot open input file\n")
    return 1i32
  }
  let sz_i: i64 = if in_is_stdin { -1i64 } else { lseek_fd(ifd, 0i64, seek_end()) }
  if sz_i >= 0i64 {
    let _s0: i64 = lseek_fd(ifd, 0i64, seek_set())
  }

  region rr {
    let mut n: usize = 0usize
    let mut in_buf: &mut [u8] = alloc<u8>(if sz_i > 0i64 { sz_i as usize } else if sz_i == 0i64 { 1usize } else { 65536usize }) in rr
    if sz_i >= 0i64 {
      n = sz_i as usize
      if n > 0usize && !read_exact_fd(ifd, in_buf, 0usize, n) {
        if !in_is_stdin { let _c: i32 = close_fd(ifd) }
        print_str_fd(2i32, "phase_lz4 error: failed reading input\n")
        return 1i32
      }
    } else {
      let mut cap: usize = 65536usize
      let max_pipe: usize = 268435456usize
      while true {
        if n == cap {
          if cap >= max_pipe {
            if !in_is_stdin { let _c: i32 = close_fd(ifd) }
            print_str_fd(2i32, "phase_lz4 error: raw stdin stream exceeds 256 MiB limit\n")
            return 1i32
          }
          let ncap: usize = if cap * 2usize > max_pipe { max_pipe } else { cap * 2usize }
          let nbuf: &mut [u8] = alloc<u8>(ncap) in rr
          copy_fast(nbuf, 0usize, in_buf, 0usize, n)
          in_buf = nbuf
          cap = ncap
        }
        let got_i: i64 = read_up_to_fd(ifd, in_buf, n, cap - n)
        if got_i < 0i64 {
          if !in_is_stdin { let _c: i32 = close_fd(ifd) }
          print_str_fd(2i32, "phase_lz4 error: failed reading input\n")
          return 1i32
        }
        if got_i == 0i64 { break }
        n = n + (got_i as usize)
      }
    }
    if !in_is_stdin { let _ci: i32 = close_fd(ifd) }

    let max_out: usize = n + (n / 255usize) + 32usize
    let out_buf: &mut [u8] = alloc<u8>(max_out) in rr
    let t0: u64 = now_ns() as u64

    let csz: i64 = if n == 0usize {
      out_buf[0] = 0u8
      1i64
    } else if level <= 3i32 {
      let ht_entries: usize = if level <= 1i32 { 4096usize } else if level == 2i32 { 8192usize } else { 16384usize }
      let htable: &mut [u32] = alloc<u32>(ht_entries) in rr
      lz4_compress_block_fast(in_buf, 0usize, n, out_buf, 0usize, max_out, htable, level)
    } else {
      lz4_compress_block_hc(in_buf, 0usize, 0usize, n, out_buf, 0usize, max_out, level)
    }

    if csz < 0i64 {
      print_str_fd(2i32, "phase_lz4 error: raw block compression overflow\n")
      return 1i32
    }
    let out_n: usize = csz as usize

    let ofd: i32 = if out_is_dash { 1i32 } else { creat_slice(out_path, 0usize, out_len) }
    if ofd < 0i32 {
      print_str_fd(2i32, "phase_lz4 error: cannot create output file\n")
      return 1i32
    }
    if out_n > 0usize && !write_all_fd(ofd, out_buf, 0usize, out_n) {
      cleanup_out_fd(ofd, out_is_dash, unlink_out, out_path, out_len)
      print_str_fd(2i32, "phase_lz4 error: failed writing output\n")
      return 1i32
    }
    if !out_is_dash { let _co: i32 = close_fd(ofd) }
    let t1: u64 = now_ns() as u64

    if !quiet && !out_is_stdout {
      let sb: &mut [u8] = alloc<u8>(512usize) in rr
      let ms100: u64 = if t1 > t0 { (t1 - t0) / 10000u64 } else { 0u64 }
      let mut p: usize = emit_banner(sb, 0usize, 512usize, color, "Raw Block Compress", "raw")
      p = b_str(sb, p, 512usize, "  In: ")
      p = b_human_bytes(sb, p, 512usize, n as u64)
      p = b_str(sb, p, 512usize, " -> Out: ")
      p = b_human_bytes(sb, p, 512usize, out_n as u64)
      p = b_str(sb, p, 512usize, " | ")
      p = b_fixed2(sb, p, 512usize, ms100)
      p = b_str(sb, p, 512usize, " ms\n")
      let _w: bool = write_all_fd(1i32, sb, 0usize, p)
    }
    return 0i32
  }
}

fn cmd_decompress_raw(
  in_path: &[u8], in_len: usize,
  out_path: &[u8], out_len: usize,
  color: bool,
  quiet: bool
) -> i32 {
  let in_is_stdin: bool = is_dash_path(in_path, in_len)
  let out_is_dash: bool = is_dash_path(out_path, out_len)
  let out_is_stdout: bool = is_stdout_path(out_path, out_len)
  let unlink_out: bool = can_unlink_path(out_path, out_len)

  let ifd: i32 = if in_is_stdin { 0i32 } else { open_ro_slice(in_path, 0usize, in_len) }
  if ifd < 0i32 {
    print_str_fd(2i32, "phase_lz4 error: cannot open input file\n")
    return 1i32
  }
  let sz_i: i64 = if in_is_stdin { -1i64 } else { lseek_fd(ifd, 0i64, seek_end()) }
  if sz_i >= 0i64 {
    let _s0: i64 = lseek_fd(ifd, 0i64, seek_set())
  }

  region rr {
    let mut n: usize = 0usize
    let mut in_buf: &mut [u8] = alloc<u8>(if sz_i > 0i64 { sz_i as usize } else if sz_i == 0i64 { 1usize } else { 65536usize }) in rr
    if sz_i >= 0i64 {
      n = sz_i as usize
      if n > 0usize && !read_exact_fd(ifd, in_buf, 0usize, n) {
        if !in_is_stdin { let _c: i32 = close_fd(ifd) }
        print_str_fd(2i32, "phase_lz4 error: failed reading input\n")
        return 1i32
      }
    } else {
      let mut cap: usize = 65536usize
      let max_pipe: usize = 268435456usize
      while true {
        if n == cap {
          if cap >= max_pipe {
            if !in_is_stdin { let _c: i32 = close_fd(ifd) }
            print_str_fd(2i32, "phase_lz4 error: raw stdin stream exceeds 256 MiB limit\n")
            return 1i32
          }
          let ncap: usize = if cap * 2usize > max_pipe { max_pipe } else { cap * 2usize }
          let nbuf: &mut [u8] = alloc<u8>(ncap) in rr
          copy_fast(nbuf, 0usize, in_buf, 0usize, n)
          in_buf = nbuf
          cap = ncap
        }
        let got_i: i64 = read_up_to_fd(ifd, in_buf, n, cap - n)
        if got_i < 0i64 {
          if !in_is_stdin { let _c: i32 = close_fd(ifd) }
          print_str_fd(2i32, "phase_lz4 error: failed reading input\n")
          return 1i32
        }
        if got_i == 0i64 { break }
        n = n + (got_i as usize)
      }
    }
    if !in_is_stdin { let _ci: i32 = close_fd(ifd) }

    let t0: u64 = now_ns() as u64
    // Dynamic doubling buffer (zero silent truncation on high-ratio RLE raw blocks)
    let mut cap: usize = if n * 4usize > 65536usize { n * 4usize } else { 65536usize }
    let max_cap: usize = 536870912usize // 512 MiB safety guard

    while true {
      region dr {
        let out_buf: &mut [u8] = alloc<u8>(cap) in dr
        let dsz: i64 = lz4_decompress_block(in_buf, 0usize, n, out_buf, 0usize, cap)
        if dsz == -5i64 && cap < max_cap {
          // Output grew past current guess: double buffer capacity cleanly
        } else if dsz < 0i64 {
          print_str_fd(2i32, "phase_lz4 error: ")
          print_str_fd(2i32, decode_err_msg(dsz))
          print_str_fd(2i32, "\n")
          return 1i32
        } else {
          let out_n: usize = dsz as usize
          let ofd: i32 = if out_is_dash { 1i32 } else { creat_slice(out_path, 0usize, out_len) }
          if ofd < 0i32 {
            print_str_fd(2i32, "phase_lz4 error: cannot create output file\n")
            return 1i32
          }
          if out_n > 0usize && !write_all_fd(ofd, out_buf, 0usize, out_n) {
            cleanup_out_fd(ofd, out_is_dash, unlink_out, out_path, out_len)
            print_str_fd(2i32, "phase_lz4 error: failed writing output\n")
            return 1i32
          }
          if !out_is_dash { let _co: i32 = close_fd(ofd) }
          let t1: u64 = now_ns() as u64

          if !quiet && !out_is_stdout {
            let sb: &mut [u8] = alloc<u8>(512usize) in dr
            let ms100: u64 = if t1 > t0 { (t1 - t0) / 10000u64 } else { 0u64 }
            let mut p: usize = emit_banner(sb, 0usize, 512usize, color, "Raw Block Decompress", "raw")
            p = b_str(sb, p, 512usize, "  In: ")
            p = b_human_bytes(sb, p, 512usize, n as u64)
            p = b_str(sb, p, 512usize, " -> Out: ")
            p = b_human_bytes(sb, p, 512usize, out_n as u64)
            p = b_str(sb, p, 512usize, " | ")
            p = b_fixed2(sb, p, 512usize, ms100)
            p = b_str(sb, p, 512usize, " ms\n")
            let _w: bool = write_all_fd(1i32, sb, 0usize, p)
          }
          return 0i32
        }
      }
      cap = if cap * 2usize > max_cap { max_cap } else { cap * 2usize }
    }
    return 1i32
  }
}

// ============================================================================
// Skippable Frame Builder (`skip-frame <in> <out> [--tag 0..15]`)
// ============================================================================

fn cmd_skip_frame(
  in_path: &[u8], in_len: usize,
  out_path: &[u8], out_len: usize,
  tag: u32,
  color: bool,
  quiet: bool
) -> i32 {
  if tag > 15u32 {
    print_str_fd(2i32, "phase_lz4 error: --tag must be in 0..15\n")
    return 2i32
  }
  let ifd: i32 = open_ro_slice(in_path, 0usize, in_len)
  if ifd < 0i32 {
    print_str_fd(2i32, "phase_lz4 error: cannot open input file\n")
    return 1i32
  }
  let sz_i: i64 = lseek_fd(ifd, 0i64, seek_end())
  if sz_i < 0i64 || sz_i > 4294967295i64 {
    let _c: i32 = close_fd(ifd)
    print_str_fd(2i32, "phase_lz4 error: skippable frame payload size invalid or > 4 GiB\n")
    return 1i32
  }
  let _s0: i64 = lseek_fd(ifd, 0i64, seek_set())
  let n: usize = sz_i as usize

  let ofd: i32 = creat_slice(out_path, 0usize, out_len)
  if ofd < 0i32 {
    let _c: i32 = close_fd(ifd)
    print_str_fd(2i32, "phase_lz4 error: cannot create output file\n")
    return 1i32
  }

  region sr {
    let hdr: &mut [u8] = alloc<u8>(8usize) in sr
    store_le32(hdr, 0usize, lz4_skip_base() | tag)
    store_le32(hdr, 4usize, n as u32)
    if !write_all_fd(ofd, hdr, 0usize, 8usize) {
      let _ci: i32 = close_fd(ifd)
      let _co: i32 = close_fd(ofd)
      unlink_slice(out_path, 0usize, out_len)
      print_str_fd(2i32, "phase_lz4 error: failed writing skippable frame header\n")
      return 1i32
    }

    let chunk: &mut [u8] = alloc<u8>(65536usize) in sr
    let mut rem: usize = n
    while rem > 0usize {
      let want: usize = if rem > 65536usize { 65536usize } else { rem }
      if !read_exact_fd(ifd, chunk, 0usize, want) || !write_all_fd(ofd, chunk, 0usize, want) {
        let _ci: i32 = close_fd(ifd)
        let _co: i32 = close_fd(ofd)
        unlink_slice(out_path, 0usize, out_len)
        print_str_fd(2i32, "phase_lz4 error: failed streaming skippable payload\n")
        return 1i32
      }
      rem = rem - want
    }
    let _ci: i32 = close_fd(ifd)
    let _co: i32 = close_fd(ofd)

    if !quiet {
      let sb: &mut [u8] = alloc<u8>(256usize) in sr
      let mut p: usize = emit_banner(sb, 0usize, 256usize, color, "Skippable Frame", "v1.6.x")
      p = b_str(sb, p, 256usize, "  Magic: 0x")
      p = b_hex_u32(sb, p, 256usize, lz4_skip_base() | tag)
      p = b_str(sb, p, 256usize, " | Payload: ")
      p = b_human_bytes(sb, p, 256usize, n as u64)
      p = b_str(sb, p, 256usize, "\n")
      let _w: bool = write_all_fd(1i32, sb, 0usize, p)
    }
    return 0i32
  }
}

// ============================================================================
// LZ4 Frame Format v1.6.x Decoder, Verifier & Inspector
// ============================================================================
// mode: 0 = decompress to out_path, 1 = verify only, 2 = inspect frames

fn cmd_decode_or_inspect(
  in_path: &[u8], in_len: usize,
  out_path: &[u8], out_len: usize,
  mode: i32,
  use_par: bool,
  color: bool,
  quiet: bool
) -> i32 {
  let in_is_stdin: bool = is_dash_path(in_path, in_len)
  let out_is_dash: bool = mode == 0i32 && is_dash_path(out_path, out_len)
  let out_is_stdout: bool = mode == 0i32 && is_stdout_path(out_path, out_len)
  let unlink_out: bool = mode == 0i32 && can_unlink_path(out_path, out_len)

  let ifd: i32 = if in_is_stdin { 0i32 } else { open_ro_slice(in_path, 0usize, in_len) }
  if ifd < 0i32 {
    print_str_fd(2i32, "phase_lz4 error: cannot open input file\n")
    return 1i32
  }
  let sz_i: i64 = if in_is_stdin { -1i64 } else { lseek_fd(ifd, 0i64, seek_end()) }
  if sz_i == 0i64 {
    if !in_is_stdin { let _ci: i32 = close_fd(ifd) }
    print_str_fd(2i32, "phase_lz4 error: empty or unreadable LZ4 stream\n")
    return 1i32
  }
  if sz_i > 0i64 {
    let _s0: i64 = lseek_fd(ifd, 0i64, seek_set())
  }

  region dr {
    let mut fsize: usize = 0usize
    let mut in_buf: &mut [u8] = alloc<u8>(if sz_i > 0i64 { sz_i as usize } else { 65536usize }) in dr
    if sz_i > 0i64 {
      fsize = sz_i as usize
      if !read_exact_fd(ifd, in_buf, 0usize, fsize) {
        if !in_is_stdin { let _ci: i32 = close_fd(ifd) }
        print_str_fd(2i32, "phase_lz4 error: failed reading input file\n")
        return 1i32
      }
    } else {
      let mut cap: usize = 65536usize
      let max_pipe: usize = 268435456usize
      while true {
        if fsize == cap {
          if cap >= max_pipe {
            if !in_is_stdin { let _ci: i32 = close_fd(ifd) }
            print_str_fd(2i32, "phase_lz4 error: piped LZ4 stream exceeds 256 MiB limit\n")
            return 1i32
          }
          let ncap: usize = if cap * 2usize > max_pipe { max_pipe } else { cap * 2usize }
          let nbuf: &mut [u8] = alloc<u8>(ncap) in dr
          copy_fast(nbuf, 0usize, in_buf, 0usize, fsize)
          in_buf = nbuf
          cap = ncap
        }
        let got_i: i64 = read_up_to_fd(ifd, in_buf, fsize, cap - fsize)
        if got_i < 0i64 {
          if !in_is_stdin { let _ci: i32 = close_fd(ifd) }
          print_str_fd(2i32, "phase_lz4 error: failed reading input stream\n")
          return 1i32
        }
        if got_i == 0i64 { break }
        fsize = fsize + (got_i as usize)
      }
      if fsize == 0usize {
        if !in_is_stdin { let _ci: i32 = close_fd(ifd) }
        print_str_fd(2i32, "phase_lz4 error: empty or unreadable LZ4 stream\n")
        return 1i32
      }
    }
    if !in_is_stdin { let _ci: i32 = close_fd(ifd) }

    let mut ofd: i32 = -1i32
    if mode == 0i32 {
      ofd = if out_is_dash { 1i32 } else { creat_slice(out_path, 0usize, out_len) }
      if ofd < 0i32 {
        print_str_fd(2i32, "phase_lz4 error: cannot create output file\n")
        return 1i32
      }
    }

    let t0: u64 = now_ns() as u64
    let mut pos: usize = 0usize
    let mut n_frames: u64 = 0u64
    let mut n_skip_frames: u64 = 0u64
    let mut total_blocks: u64 = 0u64
    let mut total_decoded: u64 = 0u64
    let mut last_cchk: u32 = 0u32
    let mut had_any_cchk: bool = false

    let rep: &mut [u8] = alloc<u8>(if mode == 2i32 { 65536usize } else { 1024usize }) in dr
    let rep_cap: usize = if mode == 2i32 { 65536usize } else { 1024usize }
    let mut rp: usize = 0usize
    if mode == 2i32 {
      rp = emit_banner(rep, 0usize, rep_cap, color, "Frame Inspect", "v1.6.x")
    }

    let xxh_v: &mut [u32] = alloc<u32>(5usize) in dr
    let xxh_m: &mut [u64] = alloc<u64>(2usize) in dr
    let xxh_buf: &mut [u8] = alloc<u8>(16usize) in dr

    while pos < fsize {
      if pos + 4usize > fsize {
        cleanup_out_fd(ofd, out_is_dash, unlink_out, out_path, out_len)
        print_str_fd(2i32, "phase_lz4 error: truncated trailing bytes after frame\n")
        return 1i32
      }
      let magic: u32 = load_le32(in_buf, pos)
      pos = pos + 4usize

      // Skippable Frame: 0x184D2A50 .. 0x184D2A5F
      if (magic & lz4_skip_mask()) == lz4_skip_base() {
        if pos + 4usize > fsize {
          cleanup_out_fd(ofd, out_is_dash, unlink_out, out_path, out_len)
          print_str_fd(2i32, "phase_lz4 error: truncated skippable frame size\n")
          return 1i32
        }
        let sk_len: usize = load_le32(in_buf, pos) as usize
        pos = pos + 4usize
        if sk_len > fsize - pos {
          cleanup_out_fd(ofd, out_is_dash, unlink_out, out_path, out_len)
          print_str_fd(2i32, "phase_lz4 error: truncated skippable frame payload\n")
          return 1i32
        }
        pos = pos + sk_len
        n_skip_frames = n_skip_frames + 1u64
        if mode == 2i32 {
          rp = b_str(rep, rp, rep_cap, "  Skippable #")
          rp = b_u64(rep, rp, rep_cap, n_skip_frames)
          rp = b_str(rep, rp, rep_cap, "  magic=0x")
          rp = b_hex_u32(rep, rp, rep_cap, magic)
          rp = b_str(rep, rp, rep_cap, "  size=")
          rp = b_u64(rep, rp, rep_cap, sk_len as u64)
          rp = b_str(rep, rp, rep_cap, " B\n")
        }
        continue
      }

      if magic != lz4_magic() {
        cleanup_out_fd(ofd, out_is_dash, unlink_out, out_path, out_len)
        print_str_fd(2i32, "phase_lz4 error: invalid LZ4 frame magic number\n")
        return 1i32
      }

      // Standard LZ4 Frame Descriptor
      if pos + 3usize > fsize {
        cleanup_out_fd(ofd, out_is_dash, unlink_out, out_path, out_len)
        print_str_fd(2i32, "phase_lz4 error: truncated LZ4 frame descriptor\n")
        return 1i32
      }
      let desc_start: usize = pos
      let flg: u8 = in_buf[pos]
      let bd: u8 = in_buf[pos + 1usize]
      pos = pos + 2usize

      let ver: u8 = (flg >> 6u8) & 3u8
      if ver != 1u8 {
        cleanup_out_fd(ofd, out_is_dash, unlink_out, out_path, out_len)
        print_str_fd(2i32, "phase_lz4 error: unsupported LZ4 frame version (must be 01)\n")
        return 1i32
      }
      if (flg & 2u8) != 0u8 {
        cleanup_out_fd(ofd, out_is_dash, unlink_out, out_path, out_len)
        print_str_fd(2i32, "phase_lz4 error: non-zero FLG reserved bit\n")
        return 1i32
      }
      if (bd & 143u8) != 0u8 { // bit 7 or bits 3..0
        cleanup_out_fd(ofd, out_is_dash, unlink_out, out_path, out_len)
        print_str_fd(2i32, "phase_lz4 error: non-zero BD reserved bits\n")
        return 1i32
      }

      let b_indep: bool = (flg & 32u8) != 0u8
      let b_chk: bool = (flg & 16u8) != 0u8
      let has_csize: bool = (flg & 8u8) != 0u8
      let c_chk: bool = (flg & 4u8) != 0u8
      let has_dict: bool = (flg & 1u8) != 0u8
      let bd_id: u32 = ((bd >> 4u8) & 7u8) as u32
      let block_max: usize = block_max_from_bd_id(bd_id)
      if block_max == 0usize {
        cleanup_out_fd(ofd, out_is_dash, unlink_out, out_path, out_len)
        print_str_fd(2i32, "phase_lz4 error: invalid BD Block MaxSize id (must be 4..7)\n")
        return 1i32
      }

      let mut hdr_csize: u64 = 0u64
      if has_csize {
        if pos + 8usize > fsize {
          cleanup_out_fd(ofd, out_is_dash, unlink_out, out_path, out_len)
          print_str_fd(2i32, "phase_lz4 error: truncated Content Size field\n")
          return 1i32
        }
        hdr_csize = read_u64_le(in_buf, pos)
        pos = pos + 8usize
      }

      let mut dict_id: u32 = 0u32
      if has_dict {
        if pos + 4usize > fsize {
          cleanup_out_fd(ofd, out_is_dash, unlink_out, out_path, out_len)
          print_str_fd(2i32, "phase_lz4 error: truncated Dictionary ID field\n")
          return 1i32
        }
        dict_id = load_le32(in_buf, pos)
        pos = pos + 4usize
      }

      if pos >= fsize {
        cleanup_out_fd(ofd, out_is_dash, unlink_out, out_path, out_len)
        print_str_fd(2i32, "phase_lz4 error: truncated Header Checksum (HC)\n")
        return 1i32
      }
      let desc_len: usize = pos - desc_start
      let hc_got: u8 = in_buf[pos]
      pos = pos + 1usize
      let hc_exp: u8 = ((xxh32_slice(in_buf, desc_start, desc_len, 0u32) >> 8u32) & 255u32) as u8
      if hc_got != hc_exp {
        cleanup_out_fd(ofd, out_is_dash, unlink_out, out_path, out_len)
        print_str_fd(2i32, "phase_lz4 error: Header Checksum (HC) mismatch\n")
        return 1i32
      }

      if has_dict && mode != 2i32 {
        cleanup_out_fd(ofd, out_is_dash, unlink_out, out_path, out_len)
        print_str_fd(2i32, "phase_lz4 error: dictionary-dependent frame requires external dictionary\n")
        return 1i32
      }

      n_frames = n_frames + 1u64
      let mut frame_blocks: u64 = 0u64
      let mut frame_cbytes: u64 = 0u64
      let mut frame_uncomp_bytes: u64 = 0u64
      let mut saw_endmark: bool = false

      if mode == 2i32 {
        // Inspect mode: walk block headers cleanly (and verify block checksums if present)
        while pos + 4usize <= fsize {
          let bh: u32 = load_le32(in_buf, pos)
          pos = pos + 4usize
          if bh == 0u32 { saw_endmark = true; break }
          let bsz: usize = (bh & 2147483647u32) as usize
          if bsz > block_max {
            print_str_fd(2i32, "phase_lz4 error: block size exceeds Block MaxSize\n")
            return 1i32
          }
          if bsz > fsize - pos {
            print_str_fd(2i32, "phase_lz4 error: truncated data block\n")
            return 1i32
          }
          if b_chk {
            if bsz + 4usize > fsize - pos {
              print_str_fd(2i32, "phase_lz4 error: truncated block checksum\n")
              return 1i32
            }
            let got_c: u32 = xxh32_slice(in_buf, pos, bsz, 0u32)
            let exp_c: u32 = load_le32(in_buf, pos + bsz)
            if got_c != exp_c {
              print_str_fd(2i32, "phase_lz4 error: block XXH32 checksum mismatch\n")
              return 1i32
            }
            pos = pos + bsz + 4usize
          } else {
            pos = pos + bsz
          }
          frame_blocks = frame_blocks + 1u64
          frame_cbytes = frame_cbytes + (bsz as u64)
        }
        if !saw_endmark {
          print_str_fd(2i32, "phase_lz4 error: missing frame EndMark (0x00000000)\n")
          return 1i32
        }
        let mut fc_val: u32 = 0u32
        if c_chk {
          if pos + 4usize > fsize {
            print_str_fd(2i32, "phase_lz4 error: truncated content checksum\n")
            return 1i32
          }
          fc_val = load_le32(in_buf, pos)
          pos = pos + 4usize
        }
        total_blocks = total_blocks + frame_blocks
        rp = b_str(rep, rp, rep_cap, "  Frame #")
        rp = b_u64(rep, rp, rep_cap, n_frames)
        rp = b_str(rep, rp, rep_cap, "  mode=")
        rp = b_str(rep, rp, rep_cap, if b_indep { "independent" } else { "linked" })
        rp = b_str(rep, rp, rep_cap, "  B")
        rp = b_u64(rep, rp, rep_cap, bd_id as u64)
        rp = b_str(rep, rp, rep_cap, "(")
        rp = b_human_bytes(rep, rp, rep_cap, block_max as u64)
        rp = b_str(rep, rp, rep_cap, ")  blocks=")
        rp = b_u64(rep, rp, rep_cap, frame_blocks)
        rp = b_str(rep, rp, rep_cap, "  payload=")
        rp = b_human_bytes(rep, rp, rep_cap, frame_cbytes)
        if has_csize {
          rp = b_str(rep, rp, rep_cap, "  csize=")
          rp = b_u64(rep, rp, rep_cap, hdr_csize)
        }
        if has_dict {
          rp = b_str(rep, rp, rep_cap, "  dict=0x")
          rp = b_hex_u32(rep, rp, rep_cap, dict_id)
        }
        if b_chk { rp = b_str(rep, rp, rep_cap, "  B.Chk") }
        if c_chk {
          rp = b_str(rep, rp, rep_cap, "  C.Chk=0x")
          rp = b_hex_u32(rep, rp, rep_cap, fc_val)
        }
        rp = b_str(rep, rp, rep_cap, "\n")
        continue
      }

      // Decode / Verify Frame Body
      xxh32_stream_init(xxh_v, xxh_m, 0u32)

      if b_indep && use_par {
        // Parallel independent-block frame decoding in streaming batches (zero-copy contiguous slots!)
        region fr {
          let batch_cap: usize = if block_max == 65536usize {
            256usize
          } else if block_max == 262144usize {
            64usize
          } else if block_max == 1048576usize {
            16usize
          } else {
            8usize
          }
          let blk_off: &mut [usize] = alloc<usize>(batch_cap) in fr
          let blk_sz: &mut [usize] = alloc<usize>(batch_cap) in fr
          let blk_uncomp: &mut [u8] = alloc<u8>(batch_cap) in fr
          let blk_chk: &mut [u32] = alloc<u32>(batch_cap) in fr
          let dec_slots: &mut [u8] = alloc<u8>(batch_cap * block_max) in fr
          let dec_rcs: &mut [i64] = alloc<i64>(batch_cap) in fr

          while !saw_endmark {
            let mut n_blk: usize = 0usize
            while n_blk < batch_cap {
              if pos + 4usize > fsize {
                cleanup_out_fd(ofd, out_is_dash, unlink_out, out_path, out_len)
                print_str_fd(2i32, "phase_lz4 error: truncated block header (missing EndMark)\n")
                return 1i32
              }
              let bh: u32 = load_le32(in_buf, pos)
              pos = pos + 4usize
              if bh == 0u32 { saw_endmark = true; break }

              let is_u: bool = (bh & 2147483648u32) != 0u32
              let bsz: usize = (bh & 2147483647u32) as usize
              if bsz > block_max {
                cleanup_out_fd(ofd, out_is_dash, unlink_out, out_path, out_len)
                print_str_fd(2i32, "phase_lz4 error: block size exceeds Block MaxSize\n")
                return 1i32
              }
              let need: usize = if b_chk { bsz + 4usize } else { bsz }
              if need > fsize - pos {
                cleanup_out_fd(ofd, out_is_dash, unlink_out, out_path, out_len)
                print_str_fd(2i32, "phase_lz4 error: truncated block payload or block checksum\n")
                return 1i32
              }
              blk_off[n_blk] = pos
              blk_sz[n_blk] = bsz
              blk_uncomp[n_blk] = if is_u { 1u8 } else { 0u8 }
              blk_chk[n_blk] = if b_chk { load_le32(in_buf, pos + bsz) } else { 0u32 }
              pos = pos + need
              n_blk = n_blk + 1usize
            }

            if n_blk == 0usize { break }
            frame_blocks = frame_blocks + (n_blk as u64)

            if n_blk >= 2usize {
              decompress_blocks_par(
                n_blk, in_buf, blk_off, blk_sz, blk_uncomp, blk_chk,
                b_chk, block_max, dec_slots, dec_rcs
              )
            } else {
              dec_rcs[0] = decompress_indep_block_worker(
                in_buf, blk_off[0], blk_sz[0], blk_uncomp[0] != 0u8,
                b_chk, blk_chk[0], block_max,
                &mut dec_slots[0usize..block_max]
              )
            }

            // Check for any block error and verify whether slots are already contiguous
            let mut is_contig: bool = true
            let mut batch_out: usize = 0usize
            for b in 0usize..n_blk {
              if dec_rcs[b] < 0i64 {
                cleanup_out_fd(ofd, out_is_dash, unlink_out, out_path, out_len)
                print_str_fd(2i32, "phase_lz4 error: ")
                print_str_fd(2i32, decode_err_msg(dec_rcs[b]))
                print_str_fd(2i32, "\n")
                return 1i32
              }
              let dl: usize = dec_rcs[b] as usize
              if b + 1usize < n_blk && dl != block_max {
                is_contig = false
              }
              batch_out = batch_out + dl
            }

            if !is_contig {
              let mut wpos: usize = dec_rcs[0] as usize
              for b in 1usize..n_blk {
                let dl: usize = dec_rcs[b] as usize
                copy_within_forward(dec_slots, wpos, b * block_max, dl)
                wpos = wpos + dl
              }
            }

            if c_chk && batch_out > 0usize {
              xxh32_stream_update(xxh_v, xxh_m, xxh_buf, dec_slots, 0usize, batch_out)
            }
            if mode == 0i32 && batch_out > 0usize {
              if !write_all_fd(ofd, dec_slots, 0usize, batch_out) {
                cleanup_out_fd(ofd, out_is_dash, unlink_out, out_path, out_len)
                print_str_fd(2i32, "phase_lz4 error: failed writing decoded output\n")
                return 1i32
              }
            }
            frame_uncomp_bytes = frame_uncomp_bytes + (batch_out as u64)
          }
        }
      } else if b_indep {
        // 1-core independent block decode with 4 MiB output staging buffer for minimal syscalls
        region fr1 {
          let buf_cap: usize = if block_max > 4194304usize { block_max } else { 4194304usize }
          let out_buf: &mut [u8] = alloc<u8>(buf_cap) in fr1
          let mut wpos: usize = 0usize

          while true {
            if pos + 4usize > fsize {
              cleanup_out_fd(ofd, out_is_dash, unlink_out, out_path, out_len)
              print_str_fd(2i32, "phase_lz4 error: truncated block header (missing EndMark)\n")
              return 1i32
            }
            let bh: u32 = load_le32(in_buf, pos)
            pos = pos + 4usize
            if bh == 0u32 { saw_endmark = true; break }

            let is_u: bool = (bh & 2147483648u32) != 0u32
            let bsz: usize = (bh & 2147483647u32) as usize
            if bsz > block_max {
              cleanup_out_fd(ofd, out_is_dash, unlink_out, out_path, out_len)
              print_str_fd(2i32, "phase_lz4 error: block size exceeds Block MaxSize\n")
              return 1i32
            }
            let need: usize = if b_chk { bsz + 4usize } else { bsz }
            if need > fsize - pos {
              cleanup_out_fd(ofd, out_is_dash, unlink_out, out_path, out_len)
              print_str_fd(2i32, "phase_lz4 error: truncated block payload or block checksum\n")
              return 1i32
            }
            if b_chk {
              let got_c: u32 = xxh32_slice(in_buf, pos, bsz, 0u32)
              let exp_c: u32 = load_le32(in_buf, pos + bsz)
              if got_c != exp_c {
                cleanup_out_fd(ofd, out_is_dash, unlink_out, out_path, out_len)
                print_str_fd(2i32, "phase_lz4 error: block XXH32 checksum mismatch\n")
                return 1i32
              }
            }

            if wpos + block_max > buf_cap {
              if c_chk && wpos > 0usize {
                xxh32_stream_update(xxh_v, xxh_m, xxh_buf, out_buf, 0usize, wpos)
              }
              if mode == 0i32 && wpos > 0usize {
                if !write_all_fd(ofd, out_buf, 0usize, wpos) {
                  cleanup_out_fd(ofd, out_is_dash, unlink_out, out_path, out_len)
                  print_str_fd(2i32, "phase_lz4 error: failed writing decoded output\n")
                  return 1i32
                }
              }
              wpos = 0usize
            }

            let mut dlen: usize = 0usize
            if is_u {
              copy_fast(out_buf, wpos, in_buf, pos, bsz)
              dlen = bsz
            } else {
              let drc: i64 = lz4_decompress_block(
                in_buf, pos, bsz,
                &mut out_buf[wpos..(wpos + block_max)],
                0usize, block_max
              )
              if drc < 0i64 {
                cleanup_out_fd(ofd, out_is_dash, unlink_out, out_path, out_len)
                print_str_fd(2i32, "phase_lz4 error: ")
                print_str_fd(2i32, decode_err_msg(drc))
                print_str_fd(2i32, "\n")
                return 1i32
              }
              dlen = drc as usize
            }
            pos = pos + need
            wpos = wpos + dlen
            frame_blocks = frame_blocks + 1u64
            frame_uncomp_bytes = frame_uncomp_bytes + (dlen as u64)
          }

          if wpos > 0usize {
            if c_chk {
              xxh32_stream_update(xxh_v, xxh_m, xxh_buf, out_buf, 0usize, wpos)
            }
            if mode == 0i32 {
              if !write_all_fd(ofd, out_buf, 0usize, wpos) {
                cleanup_out_fd(ofd, out_is_dash, unlink_out, out_path, out_len)
                print_str_fd(2i32, "phase_lz4 error: failed writing decoded output\n")
                return 1i32
              }
            }
          }
        }
      } else {
        // Linked blocks (B.Indep = 0): streaming 64 KiB sliding history window
        region frl {
          let win_cap: usize = 65536usize + block_max
          let win_buf: &mut [u8] = alloc<u8>(win_cap) in frl
          let mut prefix_len: usize = 0usize

          while true {
            if pos + 4usize > fsize {
              cleanup_out_fd(ofd, out_is_dash, unlink_out, out_path, out_len)
              print_str_fd(2i32, "phase_lz4 error: truncated block header (missing EndMark)\n")
              return 1i32
            }
            let bh: u32 = load_le32(in_buf, pos)
            pos = pos + 4usize
            if bh == 0u32 { saw_endmark = true; break }

            let is_u: bool = (bh & 2147483648u32) != 0u32
            let bsz: usize = (bh & 2147483647u32) as usize
            if bsz > block_max {
              cleanup_out_fd(ofd, out_is_dash, unlink_out, out_path, out_len)
              print_str_fd(2i32, "phase_lz4 error: block size exceeds Block MaxSize\n")
              return 1i32
            }
            let need: usize = if b_chk { bsz + 4usize } else { bsz }
            if need > fsize - pos {
              cleanup_out_fd(ofd, out_is_dash, unlink_out, out_path, out_len)
              print_str_fd(2i32, "phase_lz4 error: truncated block payload or block checksum\n")
              return 1i32
            }
            if b_chk {
              let got_c: u32 = xxh32_slice(in_buf, pos, bsz, 0u32)
              let exp_c: u32 = load_le32(in_buf, pos + bsz)
              if got_c != exp_c {
                cleanup_out_fd(ofd, out_is_dash, unlink_out, out_path, out_len)
                print_str_fd(2i32, "phase_lz4 error: block XXH32 checksum mismatch\n")
                return 1i32
              }
            }

            let mut dlen: usize = 0usize
            if is_u {
              copy_fast(win_buf, prefix_len, in_buf, pos, bsz)
              dlen = bsz
            } else {
              let drc: i64 = lz4_decompress_block(
                in_buf, pos, bsz, win_buf, prefix_len, prefix_len + block_max
              )
              if drc < 0i64 {
                cleanup_out_fd(ofd, out_is_dash, unlink_out, out_path, out_len)
                print_str_fd(2i32, "phase_lz4 error: ")
                print_str_fd(2i32, decode_err_msg(drc))
                print_str_fd(2i32, "\n")
                return 1i32
              }
              dlen = drc as usize
            }
            pos = pos + need

            if dlen > 0usize {
              if c_chk {
                xxh32_stream_update(xxh_v, xxh_m, xxh_buf, win_buf, prefix_len, dlen)
              }
              if mode == 0i32 {
                if !write_all_fd(ofd, win_buf, prefix_len, dlen) {
                  cleanup_out_fd(ofd, out_is_dash, unlink_out, out_path, out_len)
                  print_str_fd(2i32, "phase_lz4 error: failed writing decoded output\n")
                  return 1i32
                }
              }
              let end_pos: usize = prefix_len + dlen
              let new_pref: usize = if end_pos > 65536usize { 65536usize } else { end_pos }
              copy_within_forward(win_buf, 0usize, end_pos - new_pref, new_pref)
              prefix_len = new_pref
            }

            frame_blocks = frame_blocks + 1u64
            frame_uncomp_bytes = frame_uncomp_bytes + (dlen as u64)
          }
        }
      }

      if !saw_endmark {
        cleanup_out_fd(ofd, out_is_dash, unlink_out, out_path, out_len)
        print_str_fd(2i32, "phase_lz4 error: missing frame EndMark\n")
        return 1i32
      }

      if c_chk {
        if pos + 4usize > fsize {
          cleanup_out_fd(ofd, out_is_dash, unlink_out, out_path, out_len)
          print_str_fd(2i32, "phase_lz4 error: truncated Content Checksum\n")
          return 1i32
        }
        let exp_cchk: u32 = load_le32(in_buf, pos)
        pos = pos + 4usize
        let got_cchk: u32 = xxh32_stream_digest(xxh_v, xxh_m, xxh_buf)
        if got_cchk != exp_cchk {
          cleanup_out_fd(ofd, out_is_dash, unlink_out, out_path, out_len)
          print_str_fd(2i32, "phase_lz4 error: Content Checksum (XXH32) mismatch\n")
          return 1i32
        }
        last_cchk = got_cchk
        had_any_cchk = true
      }

      if has_csize && frame_uncomp_bytes != hdr_csize {
        cleanup_out_fd(ofd, out_is_dash, unlink_out, out_path, out_len)
        print_str_fd(2i32, "phase_lz4 error: Content Size mismatch\n")
        return 1i32
      }

      total_blocks = total_blocks + frame_blocks
      total_decoded = total_decoded + frame_uncomp_bytes
    }

    if n_frames == 0u64 && n_skip_frames == 0u64 {
      cleanup_out_fd(ofd, out_is_dash, unlink_out, out_path, out_len)
      print_str_fd(2i32, "phase_lz4 error: no LZ4 frames found\n")
      return 1i32
    }

    if ofd >= 0i32 && !out_is_dash {
      let _co: i32 = close_fd(ofd)
    }
    let t1: u64 = now_ns() as u64

    if mode == 2i32 {
      rp = b_str(rep, rp, rep_cap, "  Total: ")
      rp = b_u64(rep, rp, rep_cap, n_frames)
      rp = b_str(rep, rp, rep_cap, " LZ4 frame(s), ")
      rp = b_u64(rep, rp, rep_cap, n_skip_frames)
      rp = b_str(rep, rp, rep_cap, " skippable, ")
      rp = b_u64(rep, rp, rep_cap, total_blocks)
      rp = b_str(rep, rp, rep_cap, " block(s), ")
      rp = b_human_bytes(rep, rp, rep_cap, fsize as u64)
      rp = b_str(rep, rp, rep_cap, "\n")
      let _w: bool = write_all_fd(1i32, rep, 0usize, rp)
      return 0i32
    }

    if !quiet && !out_is_stdout {
      let ms100: u64 = if t1 > t0 { (t1 - t0) / 10000u64 } else { 0u64 }
      let title: str = if mode == 0i32 { "Frame Decompress" } else { "Frame Verify OK" }
      let badge: str = if use_par { "15c par" } else { "1c single" }
      let mut p: usize = emit_banner(rep, 0usize, rep_cap, color, title, badge)
      p = b_str(rep, p, rep_cap, "  In: ")
      p = b_human_bytes(rep, p, rep_cap, fsize as u64)
      p = b_str(rep, p, rep_cap, " -> Out: ")
      p = b_human_bytes(rep, p, rep_cap, total_decoded)
      p = b_str(rep, p, rep_cap, " | Frames: ")
      p = b_u64(rep, p, rep_cap, n_frames)
      if n_skip_frames > 0u64 {
        p = b_str(rep, p, rep_cap, " (+")
        p = b_u64(rep, p, rep_cap, n_skip_frames)
        p = b_str(rep, p, rep_cap, " skip)")
      }
      p = b_str(rep, p, rep_cap, " | Blocks: ")
      p = b_u64(rep, p, rep_cap, total_blocks)
      if had_any_cchk {
        p = b_str(rep, p, rep_cap, " | XXH32=")
        p = b_hex_u32(rep, p, rep_cap, last_cchk)
      }
      p = b_str(rep, p, rep_cap, " | ")
      p = b_fixed2(rep, p, rep_cap, ms100)
      p = b_str(rep, p, rep_cap, " ms\n")
      let _w: bool = write_all_fd(1i32, rep, 0usize, p)
    }
    return 0i32
  }
}

// ============================================================================
// Usage & CLI Entrypoint
// ============================================================================

fn print_usage(color: bool) -> () {
  region ur {
    let b: &mut [u8] = alloc<u8>(2400usize) in ur
    let mut p: usize = emit_banner(b, 0usize, 2400usize, color, "LZ4 Block & Frame v1.6.x Engine", "zero-unsafe")
    p = b_str(b, p, 2400usize, "  Pure-Phase LZ4 Block + Frame Format (0x184D2204) encoder, decoder, verifier, and inspector.\n\n")
    p = b_str(b, p, 2400usize, "Usage:\n")
    p = b_str(b, p, 2400usize, "  phase_lz4 compress   <in|-> <out|-> [options]\n")
    p = b_str(b, p, 2400usize, "  phase_lz4 decompress <in|-> <out|-> [--raw] [--jobs 1|par|15] [--no-color] [-q]\n")
    p = b_str(b, p, 2400usize, "  phase_lz4 verify     <in.lz4|-> [--jobs 1|par|15] [--no-color] [-q]\n")
    p = b_str(b, p, 2400usize, "  phase_lz4 inspect    <in.lz4|-> [--no-color]\n")
    p = b_str(b, p, 2400usize, "  phase_lz4 skip-frame <in> <out> [--tag 0..15] [--no-color] [-q]\n")
    p = b_str(b, p, 2400usize, "  phase_lz4 --help | -h\n\n")
    p = b_str(b, p, 2400usize, "Compression options:\n")
    p = b_str(b, p, 2400usize, "  -1..-3 | --level 1..3        Fast hash-table levels (default: 1)\n")
    p = b_str(b, p, 2400usize, "  -4..-12 | --level 4..12      HC hash-chain + lazy match levels\n")
    p = b_str(b, p, 2400usize, "  -B4|-B5|-B6|-B7              Block MaxSize: 64K (default), 256K, 1M, 4M\n")
    p = b_str(b, p, 2400usize, "  --block-size 64k|256k|1m|4m  Same as -B4..-B7\n")
    p = b_str(b, p, 2400usize, "  --indep | --linked           Independent blocks (default) or linked 64K window\n")
    p = b_str(b, p, 2400usize, "  --block-checksum | -BX       Enable per-block XXH32 checksum\n")
    p = b_str(b, p, 2400usize, "  --no-content-checksum        Disable frame XXH32 content checksum\n")
    p = b_str(b, p, 2400usize, "  --no-content-size            Omit 8-byte content size field in header\n")
    p = b_str(b, p, 2400usize, "  --raw                        Raw LZ4 block mode (no frame header)\n")
    p = b_str(b, p, 2400usize, "  --jobs 1|par|15 | -j ...     Single-core (default) or 15-core parallel blocks\n")
    p = b_str(b, p, 2400usize, "  --no-color | -q | --quiet    Disable ANSI color (or set non-empty NO_COLOR) / quiet\n")
    let _w: bool = write_all_fd(1i32, b, 0usize, p)
  }
}

fn main() -> i32 {
  region app {
    let argc: i64 = cli_arg_count()
    let arg_buf: &mut [u8] = alloc<u8>(4096usize) in app
    let path_pool: &mut [u8] = alloc<u8>(65536usize) in app
    let path_off: &mut [usize] = alloc<usize>(16usize) in app
    let path_len: &mut [usize] = alloc<usize>(16usize) in app
    let mut pool_pos: usize = 0usize
    let mut n_pos: usize = 0usize

    // cmd: 0=none, 1=compress, 2=decompress, 3=verify, 4=inspect, 5=skip-frame, 6=help
    let mut cmd: i32 = 0i32
    let mut level: i32 = 1i32
    let mut bd_id: u32 = 4u32
    let mut indep: bool = true
    let mut blk_checksum: bool = false
    let mut content_checksum: bool = true
    let mut write_csize: bool = true
    let mut raw_mode: bool = false
    let mut skip_tag: u32 = 0u32
    let mut use_par: bool = false
    let mut no_color: bool = has_no_color_env()
    let mut quiet: bool = false
    let ok_flag: &mut [bool] = alloc<bool>(1usize) in app

    let mut ai: usize = 1usize
    while (ai as i64) < argc {
      let alen_i: i64 = cli_arg_bytes(ai, arg_buf)
      if alen_i <= 0i64 {
        print_str_fd(2i32, "phase_lz4 error: empty CLI argument\n")
        return 2i32
      }
      let alen: usize = alen_i as usize

      if slice_eq_str(arg_buf, alen, "--help") || slice_eq_str(arg_buf, alen, "-h") {
        cmd = 6i32
      } else if slice_eq_str(arg_buf, alen, "--no-color") {
        no_color = true
      } else if slice_eq_str(arg_buf, alen, "--quiet") || slice_eq_str(arg_buf, alen, "-q") {
        quiet = true
      } else if slice_eq_str(arg_buf, alen, "--indep") {
        indep = true
      } else if slice_eq_str(arg_buf, alen, "--linked") {
        indep = false
      } else if slice_eq_str(arg_buf, alen, "--block-checksum") || slice_eq_str(arg_buf, alen, "-BX") {
        blk_checksum = true
      } else if slice_eq_str(arg_buf, alen, "--no-content-checksum") {
        content_checksum = false
      } else if slice_eq_str(arg_buf, alen, "--no-content-size") {
        write_csize = false
      } else if slice_eq_str(arg_buf, alen, "--raw") {
        raw_mode = true
      } else if slice_eq_str(arg_buf, alen, "-B4") {
        bd_id = 4u32
      } else if slice_eq_str(arg_buf, alen, "-B5") {
        bd_id = 5u32
      } else if slice_eq_str(arg_buf, alen, "-B6") {
        bd_id = 6u32
      } else if slice_eq_str(arg_buf, alen, "-B7") {
        bd_id = 7u32
      } else if slice_eq_str(arg_buf, alen, "--block-size") {
        if ((ai + 1usize) as i64) >= argc {
          print_str_fd(2i32, "phase_lz4 error: --block-size requires 64k|256k|1m|4m\n")
          return 2i32
        }
        ai = ai + 1usize
        let vl_i: i64 = cli_arg_bytes(ai, arg_buf)
        let vl: usize = if vl_i > 0i64 { vl_i as usize } else { 0usize }
        if slice_eq_str(arg_buf, vl, "64k") || slice_eq_str(arg_buf, vl, "64K") || slice_eq_str(arg_buf, vl, "4") {
          bd_id = 4u32
        } else if slice_eq_str(arg_buf, vl, "256k") || slice_eq_str(arg_buf, vl, "256K") || slice_eq_str(arg_buf, vl, "5") {
          bd_id = 5u32
        } else if slice_eq_str(arg_buf, vl, "1m") || slice_eq_str(arg_buf, vl, "1M") || slice_eq_str(arg_buf, vl, "6") {
          bd_id = 6u32
        } else if slice_eq_str(arg_buf, vl, "4m") || slice_eq_str(arg_buf, vl, "4M") || slice_eq_str(arg_buf, vl, "7") {
          bd_id = 7u32
        } else {
          print_str_fd(2i32, "phase_lz4 error: invalid --block-size (expected 64k|256k|1m|4m)\n")
          return 2i32
        }
      } else if slice_eq_str(arg_buf, alen, "--level") {
        if ((ai + 1usize) as i64) >= argc {
          print_str_fd(2i32, "phase_lz4 error: --level requires 1..12\n")
          return 2i32
        }
        ai = ai + 1usize
        let vl_i: i64 = cli_arg_bytes(ai, arg_buf)
        let vl: usize = if vl_i > 0i64 { vl_i as usize } else { 0usize }
        let lv: u64 = parse_u64_strict(arg_buf, vl, ok_flag)
        if !ok_flag[0] || lv < 1u64 || lv > 12u64 {
          print_str_fd(2i32, "phase_lz4 error: --level must be 1..12\n")
          return 2i32
        }
        level = lv as i32
      } else if slice_eq_str(arg_buf, alen, "--tag") {
        if ((ai + 1usize) as i64) >= argc {
          print_str_fd(2i32, "phase_lz4 error: --tag requires 0..15\n")
          return 2i32
        }
        ai = ai + 1usize
        let vl_i: i64 = cli_arg_bytes(ai, arg_buf)
        let vl: usize = if vl_i > 0i64 { vl_i as usize } else { 0usize }
        let tv: u64 = parse_u64_strict(arg_buf, vl, ok_flag)
        if !ok_flag[0] || tv > 15u64 {
          print_str_fd(2i32, "phase_lz4 error: --tag must be 0..15\n")
          return 2i32
        }
        skip_tag = tv as u32
      } else if slice_eq_str(arg_buf, alen, "--jobs") || slice_eq_str(arg_buf, alen, "-j") {
        if ((ai + 1usize) as i64) >= argc {
          print_str_fd(2i32, "phase_lz4 error: --jobs requires 1|par|15\n")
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
            print_str_fd(2i32, "phase_lz4 error: invalid --jobs value\n")
            return 2i32
          }
          use_par = jv > 1u64
        }
      } else if slice_eq_str(arg_buf, alen, "-1") {
        level = 1i32
      } else if slice_eq_str(arg_buf, alen, "-2") {
        level = 2i32
      } else if slice_eq_str(arg_buf, alen, "-3") {
        level = 3i32
      } else if slice_eq_str(arg_buf, alen, "-4") {
        level = 4i32
      } else if slice_eq_str(arg_buf, alen, "-5") {
        level = 5i32
      } else if slice_eq_str(arg_buf, alen, "-6") {
        level = 6i32
      } else if slice_eq_str(arg_buf, alen, "-7") {
        level = 7i32
      } else if slice_eq_str(arg_buf, alen, "-8") {
        level = 8i32
      } else if slice_eq_str(arg_buf, alen, "-9") {
        level = 9i32
      } else if slice_eq_str(arg_buf, alen, "-10") {
        level = 10i32
      } else if slice_eq_str(arg_buf, alen, "-11") {
        level = 11i32
      } else if slice_eq_str(arg_buf, alen, "-12") {
        level = 12i32
      } else if alen > 1usize && arg_buf[0] == 45u8 {
        print_str_fd(2i32, "phase_lz4 error: unknown CLI flag (use --help)\n")
        return 2i32
      } else if cmd == 0i32 {
        if slice_eq_str(arg_buf, alen, "compress") || slice_eq_str(arg_buf, alen, "enc") || slice_eq_str(arg_buf, alen, "c") {
          cmd = 1i32
        } else if slice_eq_str(arg_buf, alen, "decompress") || slice_eq_str(arg_buf, alen, "dec") || slice_eq_str(arg_buf, alen, "d") {
          cmd = 2i32
        } else if slice_eq_str(arg_buf, alen, "verify") || slice_eq_str(arg_buf, alen, "test") || slice_eq_str(arg_buf, alen, "t") {
          cmd = 3i32
        } else if slice_eq_str(arg_buf, alen, "inspect") || slice_eq_str(arg_buf, alen, "info") || slice_eq_str(arg_buf, alen, "i") {
          cmd = 4i32
        } else if slice_eq_str(arg_buf, alen, "skip-frame") {
          cmd = 5i32
        } else {
          print_str_fd(2i32, "phase_lz4 error: unknown command (use --help)\n")
          return 2i32
        }
      } else {
        if n_pos >= 16usize || pool_pos + alen + 1usize > 65536usize {
          print_str_fd(2i32, "phase_lz4 error: too many positional arguments\n")
          return 2i32
        }
        path_off[n_pos] = pool_pos
        path_len[n_pos] = alen
        copy_fast(path_pool, pool_pos, arg_buf, 0usize, alen)
        pool_pos = pool_pos + alen
        n_pos = n_pos + 1usize
      }
      ai = ai + 1usize
    }

    let color: bool = !no_color
    if cmd == 0i32 || cmd == 6i32 {
      print_usage(color)
      return 0i32
    }

    if cmd == 1i32 {
      if n_pos != 2usize {
        print_str_fd(2i32, "phase_lz4 error: compress requires <in> <out>\n")
        return 2i32
      }
      let p1: &mut [u8] = alloc<u8>(path_len[0] + 1usize) in app
      let p2: &mut [u8] = alloc<u8>(path_len[1] + 1usize) in app
      copy_fast(p1, 0usize, path_pool, path_off[0], path_len[0])
      copy_fast(p2, 0usize, path_pool, path_off[1], path_len[1])
      if !is_dash_path(p1, path_len[0]) && !is_dash_path(p2, path_len[1]) && paths_refer_same(p1, path_len[0], p2, path_len[1]) {
        print_str_fd(2i32, "phase_lz4 error: input and output paths must differ\n")
        return 1i32
      }
      if raw_mode {
        return cmd_compress_raw(p1, path_len[0], p2, path_len[1], level, color, quiet)
      }
      return cmd_compress_frame(
        p1, path_len[0], p2, path_len[1],
        level, bd_id, indep, blk_checksum, content_checksum, write_csize, use_par, color, quiet
      )
    }

    if cmd == 2i32 {
      if n_pos != 2usize {
        print_str_fd(2i32, "phase_lz4 error: decompress requires <in> <out>\n")
        return 2i32
      }
      let p1: &mut [u8] = alloc<u8>(path_len[0] + 1usize) in app
      let p2: &mut [u8] = alloc<u8>(path_len[1] + 1usize) in app
      copy_fast(p1, 0usize, path_pool, path_off[0], path_len[0])
      copy_fast(p2, 0usize, path_pool, path_off[1], path_len[1])
      if !is_dash_path(p1, path_len[0]) && !is_dash_path(p2, path_len[1]) && paths_refer_same(p1, path_len[0], p2, path_len[1]) {
        print_str_fd(2i32, "phase_lz4 error: input and output paths must differ\n")
        return 1i32
      }
      if raw_mode {
        return cmd_decompress_raw(p1, path_len[0], p2, path_len[1], color, quiet)
      }
      return cmd_decode_or_inspect(p1, path_len[0], p2, path_len[1], 0i32, use_par, color, quiet)
    }

    if cmd == 3i32 {
      if n_pos != 1usize {
        print_str_fd(2i32, "phase_lz4 error: verify requires <in.lz4>\n")
        return 2i32
      }
      let p1: &mut [u8] = alloc<u8>(path_len[0] + 1usize) in app
      let dummy: &mut [u8] = alloc<u8>(1usize) in app
      copy_fast(p1, 0usize, path_pool, path_off[0], path_len[0])
      return cmd_decode_or_inspect(p1, path_len[0], dummy, 0usize, 1i32, use_par, color, quiet)
    }

    if cmd == 4i32 {
      if n_pos != 1usize {
        print_str_fd(2i32, "phase_lz4 error: inspect requires <in.lz4>\n")
        return 2i32
      }
      let p1: &mut [u8] = alloc<u8>(path_len[0] + 1usize) in app
      let dummy: &mut [u8] = alloc<u8>(1usize) in app
      copy_fast(p1, 0usize, path_pool, path_off[0], path_len[0])
      return cmd_decode_or_inspect(p1, path_len[0], dummy, 0usize, 2i32, false, color, quiet)
    }

    if cmd == 5i32 {
      if n_pos != 2usize {
        print_str_fd(2i32, "phase_lz4 error: skip-frame requires <in> <out>\n")
        return 2i32
      }
      let p1: &mut [u8] = alloc<u8>(path_len[0] + 1usize) in app
      let p2: &mut [u8] = alloc<u8>(path_len[1] + 1usize) in app
      copy_fast(p1, 0usize, path_pool, path_off[0], path_len[0])
      copy_fast(p2, 0usize, path_pool, path_off[1], path_len[1])
      if !is_dash_path(p1, path_len[0]) && !is_dash_path(p2, path_len[1]) && paths_refer_same(p1, path_len[0], p2, path_len[1]) {
        print_str_fd(2i32, "phase_lz4 error: input and output paths must differ\n")
        return 1i32
      }
      return cmd_skip_frame(p1, path_len[0], p2, path_len[1], skip_tag, color, quiet)
    }

    return 0i32
  }
}
