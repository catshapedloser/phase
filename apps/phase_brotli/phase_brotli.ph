// phase_brotli.ph - Pure-Phase Zero-Unsafe RFC 7932 Brotli Decoder & Encoder
// Zero external compression libraries, zero `unsafe`, pure ASCII source.
//
// Features:
//   - Full RFC 7932 Brotli Bitstream Decoder:
//       * WBITS header (10..24), ISLAST / ISLASTEMPTY, MNIBBLES (exuberant check),
//         metadata meta-blocks, uncompressed meta-blocks (strict zero-pad check)
//       * Compressed meta-blocks: NBLTYPESL/I/D, block-type & block-length trees,
//         NPOSTFIX/NDIRECT, all 4 literal context modes (LSB6, MSB6, UTF8, Signed),
//         literal & distance context maps (RLE zeros + Inverse Move-To-Front)
//       * Simple prefix codes (1..4 symbols, strict distinct & range validation) &
//         Complex prefix codes (HSKIP, code-length Huffman, 16/17 repeats, Kraft check)
//       * Two-level O(1) canonical Huffman lookup tables, 704-symbol Insert-and-Copy,
//         4-entry distance ring buffer [4, 11, 15, 16] with 16 distance shortcuts
//       * Complete 122,784-byte RFC 7932 static dictionary (self-bootstrapped via
//         dict-free RFC 7932 Brotli stream) + all 121 Appendix B word transforms
//       * Fail-closed guards: bomb cap (--max-out), truncated/corrupt/trailing reject
//   - Fast RFC 7932 Brotli Encoder:
//       * LZ77 hash-chain matcher (quality 0..6), 64-bit ctz64 match extension,
//         ring-buffer shortcut priority, adaptive skip stride
//       * Length-limited (<= 15-bit) canonical Huffman encoder (Simple & Complex RLE)
//       * Automatic uncompressed meta-block fallback for incompressible payloads
//       * Single-file 1c & 15c `par for` byte-aligned multi-meta-block compression,
//         plus 1c & 15c `par for` chunked/batch benchmark
//   - Phase Quantum 24-bit ANSI CLI (--no-color / NO_COLOR=1 -> 0 ESC bytes)
//   - Strict exit codes: rc=0 success, rc=1 codec/file/bomb error, rc=2 CLI usage error

use std::env::{env_is_nonempty}
use std::fs::{open_ro, creat_file, lseek_fd, read_fd_range, write_fd_range, close_fd, seek_set, seek_end}

const MAX_HUFF_BITS: usize = 15usize
const ROOT_BITS: usize = 8usize
const ROOT_SZ: usize = 256usize
const ROOT_MASK: u64 = 255u64
const MAX_HUFF_TABLE: usize = 2048usize
const STATIC_DICT_SIZE: usize = 122784usize
const DEFAULT_MAX_OUT: usize = 134217728usize
const CHUNK_SIZE: usize = 524288usize

const ERR_FAIL: i64 = -1i64
const ERR_NEED_CAP: i64 = -2i64
const ERR_BOMB: i64 = -3i64

// ============================================================================
// Pure Byte, Bit, Hash, and Copy Helpers (100% par-for safe)
// ============================================================================

fn read_u64_le(buf: &[u8], off: usize) -> u64 {
  let lo: u64 = load_le32(buf, off) as u64
  let hi: u64 = load_le32(buf, off + 4usize) as u64
  return lo | (hi << 32u64)
}

fn bit_width_u32(x: u32) -> u32 {
  if x == 0u32 { return 0u32 }
  return 32u32 - clz32(x)
}

fn bit_reverse(v0: u32, bits: u32) -> u32 {
  let mut v: u32 = v0
  let mut r: u32 = 0u32
  let mut i: u32 = 0u32
  while i < bits {
    r = (r << 1u32) | (v & 1u32)
    v = v >> 1u32
    i = i + 1u32
  }
  return r
}

fn fnv1a64(buf: &[u8], off: usize, len: usize) -> u64 {
  let mut h: u64 = 14695981039346656037u64
  for i in 0usize..len {
    h = h ^ (buf[off + i] as u64)
    h = wrapping_mul(h, 1099511628211u64)
  }
  return h
}

fn copy_bytes_fast(dst: &mut [u8], doff: usize, src: &[u8], soff: usize, len: usize) -> () {
  let mut i: usize = 0usize
  while i + 8usize <= len {
    store_le32(dst, doff + i, load_le32(src, soff + i))
    store_le32(dst, doff + i + 4usize, load_le32(src, soff + i + 4usize))
    i = i + 8usize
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

fn fill_bytes_fast(dst: &mut [u8], doff: usize, val: u8, len: usize) -> () {
  let b: u32 = val as u32
  let w: u32 = b | (b << 8u32) | (b << 16u32) | (b << 24u32)
  let mut i: usize = 0usize
  while i + 8usize <= len {
    store_le32(dst, doff + i, w)
    store_le32(dst, doff + i + 4usize, w)
    i = i + 8usize
  }
  while i + 4usize <= len {
    store_le32(dst, doff + i, w)
    i = i + 4usize
  }
  while i < len {
    dst[doff + i] = val
    i = i + 1usize
  }
}

fn copy_match_overlap(buf: &mut [u8], dst: usize, src: usize, len: usize) -> () {
  let dist: usize = dst - src
  if dist == 1usize {
    fill_bytes_fast(buf, dst, buf[src], len)
    return ()
  }
  if dist >= 4usize {
    let mut i: usize = 0usize
    while i + 4usize <= len {
      store_le32(buf, dst + i, load_le32(buf, src + i))
      i = i + 4usize
    }
    while i < len {
      buf[dst + i] = buf[src + i]
      i = i + 1usize
    }
    return ()
  }
  for i in 0usize..len {
    buf[dst + i] = buf[src + i]
  }
}

fn bytes_eq(a: &[u8], aoff: usize, b: &[u8], boff: usize, len: usize) -> bool {
  let mut i: usize = 0usize
  while i + 4usize <= len {
    if load_le32(a, aoff + i) != load_le32(b, boff + i) { return false }
    i = i + 4usize
  }
  while i < len {
    if a[aoff + i] != b[boff + i] { return false }
    i = i + 1usize
  }
  return true
}

fn match_len_fast(data: &[u8], a: usize, b: usize, limit: usize) -> usize {
  let dlen: usize = data.len()
  let lim: usize = if limit <= dlen { limit } else { dlen }
  let mut m: usize = 0usize
  while b + m + 8usize <= lim && a + m + 8usize <= dlen {
    let x: u64 = read_u64_le(data, a + m) ^ read_u64_le(data, b + m)
    if x != 0u64 {
      return m + (((ctz64(x) & 63u64) >> 3u64) as usize)
    }
    m = m + 8usize
  }
  while b + m < lim && a + m < dlen && data[a + m] == data[b + m] {
    m = m + 1usize
  }
  return m
}

// ============================================================================
// RFC 7932 Tables Container (Packed Flat Slices)
// ============================================================================
// tbl_u32 layout (size 128):
//   [0..26)   kBlenBase
//   [32..56)  kInsBase
//   [64..88)  kCopyBase
//   [96..121) kDictOffsets
//
// tbl_u8 layout (size 1536):
//   [0..18)     kCodeLenOrder
//   [32..48)    kCodeLenPrefixLen
//   [48..64)    kCodeLenPrefixVal
//   [64..90)    kBlenExtra
//   [96..120)   kInsExtra
//   [128..152)  kCopyExtra
//   [160..171)  kInsRange
//   [176..187)  kCopyRange
//   [192..217)  kDictSizeBits
//   [256..512)  kUtf8P1
//   [512..768)  kUtf8P2
//   [768..976)  kPrefixSuffix (208 B)
//   [1024..1387) kTransforms (121 * 3 B: pre, op, suf)

fn match_len_after4(data: &[u8], a: usize, b: usize, limit: usize) -> usize {
  let dlen: usize = data.len()
  let lim: usize = if limit <= dlen { limit } else { dlen }
  let mut m: usize = 4usize
  while b + m + 8usize <= lim && a + m + 8usize <= dlen {
    let x: u64 = read_u64_le(data, a + m) ^ read_u64_le(data, b + m)
    if x != 0u64 {
      return m + (((ctz64(x) & 63u64) >> 3u64) as usize)
    }
    m = m + 8usize
  }
  while b + m < lim && a + m < dlen && data[a + m] == data[b + m] {
    m = m + 1usize
  }
  return m
}

fn match_len_after12(data: &[u8], a: usize, b: usize, limit: usize) -> usize {
  let dlen: usize = data.len()
  let lim: usize = if limit <= dlen { limit } else { dlen }
  let mut m: usize = 12usize
  while b + m + 8usize <= lim && a + m + 8usize <= dlen {
    let x: u64 = read_u64_le(data, a + m) ^ read_u64_le(data, b + m)
    if x != 0u64 {
      return m + (((ctz64(x) & 63u64) >> 3u64) as usize)
    }
    m = m + 8usize
  }
  while b + m < lim && a + m < dlen && data[a + m] == data[b + m] {
    m = m + 1usize
  }
  return m
}

fn sign_ctx_nibble(b: u8) -> u8 {
  if b == 0u8 { return 0u8 }
  if b < 16u8 { return 1u8 }
  if b < 64u8 { return 2u8 }
  if b < 128u8 { return 3u8 }
  if b < 192u8 { return 4u8 }
  if b < 240u8 { return 5u8 }
  if b < 255u8 { return 6u8 }
  return 7u8
}

fn literal_context(tbl_u8: &[u8], mode: u8, p1: u8, p2: u8) -> usize
  requires(tbl_u8.len() >= 1536usize)
{
  if mode == 0u8 { return (p1 & 63u8) as usize }
  if mode == 1u8 { return (p1 >> 2u8) as usize }
  if mode == 2u8 {
    return (tbl_u8[256usize + (p1 as usize)] | tbl_u8[512usize + (p2 as usize)]) as usize
  }
  return (((sign_ctx_nibble(p1) << 3u8) | sign_ctx_nibble(p2)) as usize)
}

// ============================================================================
// LSB-First BitReader (br: &mut [u64], 4 slots: 0=byte_pos, 1=bit_buf, 2=bit_cnt, 3=err)
// ============================================================================

fn br_refill(br: &mut [u64], src: &[u8], src_end: usize) -> ()
  requires(br.len() >= 4usize)
  requires(src_end <= src.len())
{
  let mut cnt: u64 = br[2]
  let mut pos: usize = br[0] as usize
  let mut buf: u64 = br[1]
  if cnt <= 32u64 && pos + 4usize <= src_end {
    buf = buf | ((load_le32(src, pos) as u64) << cnt)
    pos = pos + 4usize
    cnt = cnt + 32u64
    br[0] = pos as u64
    br[1] = buf
    br[2] = cnt
    return ()
  }
  while cnt <= 56u64 && pos < src_end {
    buf = buf | ((src[pos] as u64) << cnt)
    pos = pos + 1usize
    cnt = cnt + 8u64
  }
  br[0] = pos as u64
  br[1] = buf
  br[2] = cnt
}

fn br_read_bits(br: &mut [u64], src: &[u8], src_end: usize, n: u64) -> u32
  requires(br.len() >= 4usize)
  requires(src_end <= src.len())
{
  if n == 0u64 { return 0u32 }
  if br[2] < n { br_refill(br, src, src_end) }
  if br[2] < n {
    br[3] = 1u64
    return 0u32
  }
  let mask: u64 = (1u64 << n) - 1u64
  let v: u32 = (br[1] & mask) as u32
  br[1] = br[1] >> n
  br[2] = br[2] - n
  return v
}

fn br_align_zero(br: &mut [u64], src: &[u8], src_end: usize) -> bool
  requires(br.len() >= 4usize)
  requires(src_end <= src.len())
{
  let rem: u64 = br[2] & 7u64
  if rem != 0u64 {
    let pad: u32 = br_read_bits(br, src, src_end, rem)
    if br[3] != 0u64 || pad != 0u32 {
      br[3] = 1u64
      return false
    }
  }
  return true
}

fn br_copy_aligned(br: &mut [u64], src: &[u8], src_end: usize, dst: &mut [u8], doff: usize, n: usize) -> bool
  requires(br.len() >= 4usize)
  requires(src_end <= src.len())
{
  if !br_align_zero(br, src, src_end) { return false }
  let mut p: usize = 0usize
  while p < n && br[2] >= 8u64 {
    dst[doff + p] = (br[1] & 255u64) as u8
    br[1] = br[1] >> 8u64
    br[2] = br[2] - 8u64
    p = p + 1usize
  }
  if p < n {
    let left: usize = n - p
    let bpos: usize = br[0] as usize
    if bpos + left > src_end {
      br[3] = 1u64
      return false
    }
    copy_bytes_fast(dst, doff + p, src, bpos, left)
    br[0] = (bpos + left) as u64
  }
  return true
}

fn br_skip_aligned(br: &mut [u64], src: &[u8], src_end: usize, n: usize) -> bool
  requires(br.len() >= 4usize)
  requires(src_end <= src.len())
{
  if !br_align_zero(br, src, src_end) { return false }
  let mut sk: usize = 0usize
  while sk < n && br[2] >= 8u64 {
    br[1] = br[1] >> 8u64
    br[2] = br[2] - 8u64
    sk = sk + 1usize
  }
  let left: usize = n - sk
  let bpos: usize = br[0] as usize
  if bpos + left > src_end {
    br[3] = 1u64
    return false
  }
  br[0] = (bpos + left) as u64
  return true
}

fn br_verify_eof_zero(br: &mut [u64], src: &[u8], src_end: usize) -> bool
  requires(br.len() >= 4usize)
  requires(src_end <= src.len())
{
  if !br_align_zero(br, src, src_end) { return false }
  let bpos: usize = br[0] as usize
  let unread: usize = (src_end - bpos) + ((br[2] >> 3u64) as usize)
  if unread != 0usize {
    br[3] = 1u64
    return false
  }
  return true
}

// ============================================================================
// Canonical Two-Level Huffman Table Build & O(1) Decode
// ============================================================================

fn huff_decode(br: &mut [u64], src: &[u8], src_end: usize, pool: &[u32], off: usize, root_bits: u64, root_mask: u64) -> u32
  requires(br.len() >= 4usize)
  requires(src_end <= src.len())
{
  if br[2] < 15u64 { br_refill(br, src, src_end) }
  let e: u32 = pool[off + ((br[1] & root_mask) as usize)]
  let tag: u32 = e >> 16u32
  if tag <= 15u32 {
    let t64: u64 = tag as u64
    if br[2] < t64 {
      br[3] = 1u64
      return 0u32
    }
    br[1] = br[1] >> t64
    br[2] = br[2] - t64
    return e & 65535u32
  }
  let sub_bits: u64 = (tag - 16u32) as u64
  let sub_off: usize = (e & 65535u32) as usize
  if br[2] < root_bits {
    br[3] = 1u64
    return 0u32
  }
  let sub_key: usize = ((br[1] >> root_bits) & ((1u64 << sub_bits) - 1u64)) as usize
  let se: u32 = pool[off + sub_off + sub_key]
  let slen: u64 = (se >> 16u32) as u64
  let tot: u64 = root_bits + slen
  if br[2] < tot {
    br[3] = 1u64
    return 0u32
  }
  br[1] = br[1] >> tot
  br[2] = br[2] - tot
  return se & 65535u32
}

// Returns number of u32 entries written into pool[pool_off..], or 0 on error.
fn build_huff_table(
  lens: &[u8], alpha: usize, max_bits: usize, root_bits: usize, allow_single: bool,
  pool: &mut [u32], pool_off: usize, pool_cap: usize
) -> usize {
  region hr {
    let count: &mut [u32] = alloc<u32>(16usize) in hr
    for i in 0usize..16usize { count[i] = 0u32 }
    let mut nsym: u32 = 0u32
    let mut single_sym: u32 = 0u32
    for s in 0usize..alpha {
      let l: usize = lens[s] as usize
      if l > max_bits { return 0usize }
      if l > 0usize {
        count[l] = count[l] + 1u32
        nsym = nsym + 1u32
        single_sym = s as u32
      }
    }
    let root_sz: usize = 1usize << root_bits
    let root_mask: u32 = (root_sz - 1usize) as u32
    if nsym == 0u32 { return 0usize }
    if nsym == 1u32 {
      if !allow_single { return 0usize }
      if pool_off + root_sz > pool_cap { return 0usize }
      for i in 0usize..root_sz { pool[pool_off + i] = single_sym }
      return root_sz
    }

    let mut kraft: u32 = 0u32
    for l in 1usize..(max_bits + 1usize) {
      kraft = kraft + (count[l] << ((max_bits - l) as u32))
    }
    if kraft != (1u32 << (max_bits as u32)) { return 0usize }

    let next_code: &mut [u32] = alloc<u32>(16usize) in hr
    for i in 0usize..16usize { next_code[i] = 0u32 }
    let mut code: u32 = 0u32
    for l in 1usize..(max_bits + 1usize) {
      code = (code + count[l - 1usize]) << 1u32
      next_code[l] = code
    }

    let bucket_max: &mut [u8] = alloc<u8>(root_sz) in hr
    for i in 0usize..root_sz { bucket_max[i] = 0u8 }
    let sym_rev: &mut [u32] = alloc<u32>(alpha) in hr
    for s in 0usize..alpha {
      let l: usize = lens[s] as usize
      if l == 0usize {
        sym_rev[s] = 0u32
      } else {
        let c: u32 = next_code[l]
        next_code[l] = c + 1u32
        let rev: u32 = bit_reverse(c, l as u32)
        sym_rev[s] = rev
        if l > root_bits {
          let rk: usize = (rev & root_mask) as usize
          if (l as u8) > bucket_max[rk] { bucket_max[rk] = l as u8 }
        }
      }
    }

    let mut total_sz: usize = root_sz
    for rk in 0usize..root_sz {
      let bm: usize = bucket_max[rk] as usize
      if bm > root_bits {
        total_sz = total_sz + (1usize << (bm - root_bits))
      }
    }
    if total_sz > MAX_HUFF_TABLE || pool_off + total_sz > pool_cap { return 0usize }
    for i in 0usize..total_sz { pool[pool_off + i] = 0u32 }

    let bucket_off: &mut [usize] = alloc<usize>(root_sz) in hr
    let mut cur_off: usize = root_sz
    for rk in 0usize..root_sz {
      let bm: usize = bucket_max[rk] as usize
      if bm > root_bits {
        let sb: usize = bm - root_bits
        bucket_off[rk] = cur_off
        pool[pool_off + rk] = (((sb + 16usize) as u32) << 16u32) | (cur_off as u32)
        cur_off = cur_off + (1usize << sb)
      } else {
        bucket_off[rk] = 0usize
      }
    }

    for s in 0usize..alpha {
      let l: usize = lens[s] as usize
      if l == 0usize { continue }
      let rev: u32 = sym_rev[s]
      if l <= root_bits {
        let step: usize = 1usize << l
        let val: u32 = ((l as u32) << 16u32) | (s as u32)
        let mut idx: usize = rev as usize
        while idx < root_sz {
          pool[pool_off + idx] = val
          idx = idx + step
        }
      } else {
        let rk: usize = (rev & root_mask) as usize
        let sk: usize = (rev >> (root_bits as u32)) as usize
        let sl: usize = l - root_bits
        let sb: usize = (bucket_max[rk] as usize) - root_bits
        let ssz: usize = 1usize << sb
        let step: usize = 1usize << sl
        let off: usize = bucket_off[rk]
        let val: u32 = ((sl as u32) << 16u32) | (s as u32)
        let mut idx: usize = sk
        while idx < ssz {
          pool[pool_off + off + idx] = val
          idx = idx + step
        }
      }
    }
    return total_sz
  }
}

fn read_prefix_code(
  br: &mut [u64], src: &[u8], src_end: usize, alpha: usize, tbl_u8: &[u8],
  pool: &mut [u32], pool_off: usize, pool_cap: usize
) -> usize
  requires(br.len() >= 4usize)
  requires(src_end <= src.len())
  requires(tbl_u8.len() >= 1536usize)
{
  if alpha == 0usize || alpha > 704usize { return 0usize }
  let hskip: u32 = br_read_bits(br, src, src_end, 2u64)
  if br[3] != 0u64 { return 0usize }

  region pr {
    if hskip == 1u32 {
      let nsym: usize = (br_read_bits(br, src, src_end, 2u64) as usize) + 1usize
      let abits: u64 = bit_width_u32((alpha - 1usize) as u32) as u64
      let syms: &mut [u32] = alloc<u32>(4usize) in pr
      for i in 0usize..4usize { syms[i] = 0u32 }
      for i in 0usize..nsym {
        let s: u32 = br_read_bits(br, src, src_end, abits)
        if br[3] != 0u64 || (s as usize) >= alpha { return 0usize }
        for j in 0usize..i {
          if syms[j] == s { return 0usize }
        }
        syms[i] = s
      }
      if nsym == 1usize {
        if pool_off + ROOT_SZ > pool_cap { return 0usize }
        for i in 0usize..ROOT_SZ { pool[pool_off + i] = syms[0] }
        return ROOT_SZ
      }
      let lens: &mut [u8] = alloc<u8>(alpha) in pr
      for i in 0usize..alpha { lens[i] = 0u8 }
      if nsym == 2usize {
        lens[syms[0] as usize] = 1u8
        lens[syms[1] as usize] = 1u8
      } else if nsym == 3usize {
        lens[syms[0] as usize] = 1u8
        lens[syms[1] as usize] = 2u8
        lens[syms[2] as usize] = 2u8
      } else {
        let tree_sel: u32 = br_read_bits(br, src, src_end, 1u64)
        if br[3] != 0u64 { return 0usize }
        if tree_sel == 0u32 {
          lens[syms[0] as usize] = 2u8
          lens[syms[1] as usize] = 2u8
          lens[syms[2] as usize] = 2u8
          lens[syms[3] as usize] = 2u8
        } else {
          lens[syms[0] as usize] = 1u8
          lens[syms[1] as usize] = 2u8
          lens[syms[2] as usize] = 3u8
          lens[syms[3] as usize] = 3u8
        }
      }
      return build_huff_table(lens, alpha, MAX_HUFF_BITS, ROOT_BITS, false, pool, pool_off, pool_cap)
    }

    // Complex prefix code
    let cl_lens: &mut [u8] = alloc<u8>(18usize) in pr
    for i in 0usize..18usize { cl_lens[i] = 0u8 }
    let mut space: u32 = 32u32
    let mut num_codes: u32 = 0u32
    let mut i: usize = hskip as usize
    while i < 18usize && space > 0u32 {
      if br[2] < 4u64 { br_refill(br, src, src_end) }
      if br[2] == 0u64 { br[3] = 1u64; return 0usize }
      let idx: usize = (br[1] & 15u64) as usize
      let cl_bits: u64 = tbl_u8[32usize + idx] as u64
      if br[2] < cl_bits { br[3] = 1u64; return 0usize }
      br[1] = br[1] >> cl_bits
      br[2] = br[2] - cl_bits
      let v: u8 = tbl_u8[48usize + idx]
      let ord: usize = tbl_u8[i] as usize
      cl_lens[ord] = v
      if v != 0u8 {
        let sub: u32 = 32u32 >> (v as u32)
        if sub > space { return 0usize }
        space = space - sub
        num_codes = num_codes + 1u32
      }
      i = i + 1usize
    }
    if !(num_codes == 1u32 || space == 0u32) { return 0usize }

    let cl_pool: &mut [u32] = alloc<u32>(64usize) in pr
    let cl_sz: usize = build_huff_table(cl_lens, 18usize, 5usize, 5usize, true, cl_pool, 0usize, 64usize)
    if cl_sz == 0usize { return 0usize }

    let sym_lens: &mut [u8] = alloc<u8>(alpha) in pr
    for k in 0usize..alpha { sym_lens[k] = 0u8 }
    let mut sym: usize = 0usize
    let mut prev_len: u32 = 8u32
    let mut repeat: u32 = 0u32
    let mut repeat_len: u32 = 0u32
    let mut sym_space: u32 = 32768u32
    let mut num_syms: u32 = 0u32

    while sym < alpha && sym_space > 0u32 {
      let cl: u32 = huff_decode(br, src, src_end, cl_pool, 0usize, 5u64, 31u64)
      if br[3] != 0u64 { return 0usize }
      if cl < 16u32 {
        repeat = 0u32
        sym_lens[sym] = cl as u8
        sym = sym + 1usize
        if cl != 0u32 {
          prev_len = cl
          let sub: u32 = 32768u32 >> cl
          if sub > sym_space { return 0usize }
          sym_space = sym_space - sub
          num_syms = num_syms + 1u32
        }
      } else {
        let extra_bits: u64 = if cl == 16u32 { 2u64 } else { 3u64 }
        let new_len: u32 = if cl == 16u32 { prev_len } else { 0u32 }
        let delta: u32 = br_read_bits(br, src, src_end, extra_bits)
        if br[3] != 0u64 { return 0usize }
        if repeat_len != new_len {
          repeat = 0u32
          repeat_len = new_len
        }
        let old_rep: u32 = repeat
        if repeat > 0u32 {
          repeat = (repeat - 2u32) << (extra_bits as u32)
        }
        repeat = repeat + delta + 3u32
        let actual: u32 = repeat - old_rep
        if sym + (actual as usize) > alpha { return 0usize }
        if new_len != 0u32 {
          let cost: u32 = actual * (32768u32 >> new_len)
          if cost > sym_space { return 0usize }
          sym_space = sym_space - cost
          num_syms = num_syms + actual
          for k in 0usize..(actual as usize) {
            sym_lens[sym + k] = new_len as u8
          }
        }
        sym = sym + (actual as usize)
      }
    }
    if sym_space != 0u32 || num_syms < 2u32 { return 0usize }
    return build_huff_table(sym_lens, alpha, MAX_HUFF_BITS, ROOT_BITS, false, pool, pool_off, pool_cap)
  }
}

fn decode_varlen_u8(br: &mut [u64], src: &[u8], src_end: usize) -> usize
  requires(br.len() >= 4usize)
  requires(src_end <= src.len())
{
  if br_read_bits(br, src, src_end, 1u64) == 0u32 { return 0usize }
  let nbits: u32 = br_read_bits(br, src, src_end, 3u64)
  if nbits == 0u32 { return 1usize }
  return ((1u32 << nbits) + br_read_bits(br, src, src_end, nbits as u64)) as usize
}

fn decode_context_map(
  br: &mut [u64], src: &[u8], src_end: usize, tbl_u8: &[u8],
  map_size: usize, num_trees: usize, cmap: &mut [u8]
) -> bool
  requires(br.len() >= 4usize)
  requires(src_end <= src.len())
  requires(tbl_u8.len() >= 1536usize)
{
  for i in 0usize..map_size { cmap[i] = 0u8 }
  if num_trees <= 1usize { return true }
  let use_rle: u32 = br_read_bits(br, src, src_end, 1u64)
  let mut rle_max: usize = 0usize
  if use_rle != 0u32 {
    rle_max = (br_read_bits(br, src, src_end, 4u64) as usize) + 1usize
  }
  if br[3] != 0u64 { return false }

  region cr {
    let ht_pool: &mut [u32] = alloc<u32>(MAX_HUFF_TABLE) in cr
    let sz: usize = read_prefix_code(br, src, src_end, num_trees + rle_max, tbl_u8, ht_pool, 0usize, MAX_HUFF_TABLE)
    if sz == 0usize { return false }

    let mut i: usize = 0usize
    while i < map_size {
      let code: usize = huff_decode(br, src, src_end, ht_pool, 0usize, ROOT_BITS as u64, ROOT_MASK) as usize
      if br[3] != 0u64 { return false }
      if code == 0usize {
        cmap[i] = 0u8
        i = i + 1usize
      } else if code <= rle_max {
        let reps: usize = (1usize << code) + (br_read_bits(br, src, src_end, code as u64) as usize)
        if br[3] != 0u64 || i + reps > map_size { return false }
        for k in 0usize..reps {
          cmap[i + k] = 0u8
        }
        i = i + reps
      } else {
        cmap[i] = (code - rle_max) as u8
        i = i + 1usize
      }
    }

    let imtf: u32 = br_read_bits(br, src, src_end, 1u64)
    if br[3] != 0u64 { return false }
    if imtf != 0u32 {
      let mtf: &mut [u8] = alloc<u8>(256usize) in cr
      for k in 0usize..256usize { mtf[k] = k as u8 }
      for k in 0usize..map_size {
        let idx: usize = cmap[k] as usize
        let val: u8 = mtf[idx]
        cmap[k] = val
        let mut j: usize = idx
        while j > 0usize {
          mtf[j] = mtf[j - 1usize]
          j = j - 1usize
        }
        mtf[0] = val
      }
    }
    return true
  }
}

fn decode_block_length(
  br: &mut [u64], src: &[u8], src_end: usize, tbl_u32: &[u32], tbl_u8: &[u8],
  pool: &[u32], off: usize
) -> u32
  requires(br.len() >= 4usize)
  requires(src_end <= src.len())
  requires(tbl_u32.len() >= 128usize)
  requires(tbl_u8.len() >= 1536usize)
{
  let code: usize = huff_decode(br, src, src_end, pool, off, ROOT_BITS as u64, ROOT_MASK) as usize
  if br[3] != 0u64 || code >= 26usize {
    br[3] = 1u64
    return 0u32
  }
  return tbl_u32[code] + br_read_bits(br, src, src_end, tbl_u8[64usize + code] as u64)
}

fn decode_block_type(
  br: &mut [u64], src: &[u8], src_end: usize,
  pool: &[u32], off: usize, ntypes: usize,
  bt_cur: &mut [usize], bt_prev: &mut [usize], slot: usize
) -> usize
  requires(br.len() >= 4usize)
  requires(src_end <= src.len())
  requires(bt_cur.len() >= 3usize)
  requires(bt_prev.len() >= 3usize)
  requires(slot < 3usize)
{
  let code: usize = huff_decode(br, src, src_end, pool, off, ROOT_BITS as u64, ROOT_MASK) as usize
  if br[3] != 0u64 || code >= ntypes + 2usize {
    br[3] = 1u64
    return 0usize
  }
  let cur: usize = bt_cur[slot]
  let mut next_t: usize = 0usize
  if code == 0usize {
    next_t = bt_prev[slot]
  } else if code == 1usize {
    next_t = cur + 1usize
    if next_t >= ntypes { next_t = 0usize }
  } else {
    next_t = code - 2usize
  }
  bt_prev[slot] = cur
  bt_cur[slot] = next_t
  return next_t
}

// ============================================================================
// RFC 7932 Static Dictionary Transform & Self-Bootstrap
// ============================================================================

fn ferment_utf8(buf: &mut [u8], off: usize, rem: usize) -> usize {
  if rem == 0usize || off >= buf.len() { return 0usize }
  let b0: u8 = buf[off]
  if b0 < 192u8 {
    if b0 >= 97u8 && b0 <= 122u8 {
      buf[off] = b0 ^ 32u8
    }
    return 1usize
  }
  if b0 < 224u8 {
    if rem >= 2usize && off + 1usize < buf.len() {
      buf[off + 1usize] = buf[off + 1usize] ^ 32u8
    }
    return 2usize
  }
  if rem >= 3usize && off + 2usize < buf.len() {
    buf[off + 2usize] = buf[off + 2usize] ^ 5u8
  }
  return 3usize
}

fn transform_dict_word(
  dst: &mut [u8], dict: &[u8], word_off: usize, word_len: usize, tid: usize, tbl_u8: &[u8]
) -> usize {
  let tbase: usize = 1024usize + tid * 3usize
  let pre_off: usize = tbl_u8[tbase] as usize
  let op: u8 = tbl_u8[tbase + 1usize]
  let suf_off: usize = tbl_u8[tbase + 2usize] as usize

  let mut idx: usize = 0usize
  let mut p: usize = pre_off
  while tbl_u8[768usize + p] != 0u8 {
    dst[idx] = tbl_u8[768usize + p]
    idx = idx + 1usize
    p = p + 1usize
  }

  let mut skip: usize = if op >= 12u8 { (op as usize) - 11usize } else { 0usize }
  if skip > word_len { skip = word_len }
  let mut rem_i: i64 = (word_len - skip) as i64
  if op <= 9u8 { rem_i = rem_i - (op as i64) }
  if rem_i > 0i64 {
    let urem: usize = rem_i as usize
    let start: usize = idx
    for k in 0usize..urem {
      dst[start + k] = dict[word_off + skip + k]
    }
    idx = idx + urem
    if op == 10u8 {
      let _s: usize = ferment_utf8(dst, start, urem)
    } else if op == 11u8 {
      let mut uoff: usize = 0usize
      while uoff < urem {
        let step: usize = ferment_utf8(dst, start + uoff, urem - uoff)
        if step == 0usize { break }
        uoff = uoff + step
      }
    }
  }

  let mut sp: usize = suf_off
  while tbl_u8[768usize + sp] != 0u8 {
    dst[idx] = tbl_u8[768usize + sp]
    idx = idx + 1usize
    sp = sp + 1usize
  }
  return idx
}

// ============================================================================
// Full RFC 7932 Brotli Decoder (Zero-Unsafe, Flat Arena, Strict Fail-Closed)
// ============================================================================
// meta_out (len >= 5): 0=wbits, 1=nmeta, 2=ncomp, 3=nuncomp, 4=nmetadata
// Returns decoded byte count (>= 0) on success, ERR_NEED_CAP (-2), ERR_BOMB (-3), or ERR_FAIL (-1).
fn brotli_decode_mem(
  src: &[u8], src_off: usize, src_len: usize,
  out: &mut [u8], out_off: usize, out_cap: usize, max_out: usize,
  allow_dict: bool, dict: &[u8], dict_ready: bool,
  tbl_u32: &[u32], tbl_u8: &[u8],
  meta_out: &mut [u32]
) -> i64
  requires(tbl_u32.len() >= 128usize)
  requires(tbl_u8.len() >= 1536usize)
  requires(meta_out.len() >= 5usize)
{
  if src_len == 0usize || src_off > src.len() { return ERR_FAIL }
  let src_end: usize = src_off + src_len
  if src_end < src_off || src_end > src.len() { return ERR_FAIL }

  region dr {
    let br: &mut [u64] = alloc<u64>(4usize) in dr
    br[0] = src_off as u64
    br[1] = 0u64
    br[2] = 0u64
    br[3] = 0u64

    // 1. Decode WBITS
    let mut wbits: u32 = 16u32
    if br_read_bits(br, src, src_end, 1u64) != 0u32 {
      let n: u32 = br_read_bits(br, src, src_end, 3u64)
      if n != 0u32 {
        wbits = 17u32 + n
      } else {
        let m: u32 = br_read_bits(br, src, src_end, 3u64)
        if m == 0u32 {
          wbits = 17u32
        } else if m == 1u32 {
          return ERR_FAIL
        } else {
          wbits = 8u32 + m
        }
      }
    }
    if br[3] != 0u64 { return ERR_FAIL }
    meta_out[0] = wbits

    let max_backward_dist: usize = (1usize << (wbits as usize)) - 16usize
    let dist_rb: &mut [i64] = alloc<i64>(4usize) in dr
    dist_rb[0] = 16i64; dist_rb[1] = 15i64; dist_rb[2] = 11i64; dist_rb[3] = 4i64
    let mut dist_rb_idx: usize = 0usize

    let rb_shift: &mut [usize] = alloc<usize>(16usize) in dr
    rb_shift[0] = 3usize; rb_shift[1] = 2usize; rb_shift[2] = 1usize; rb_shift[3] = 0usize
    for k in 4usize..10usize { rb_shift[k] = 3usize }
    for k in 10usize..16usize { rb_shift[k] = 2usize }

    let rb_delta: &mut [i64] = alloc<i64>(16usize) in dr
    rb_delta[0] = 0i64; rb_delta[1] = 0i64; rb_delta[2] = 0i64; rb_delta[3] = 0i64
    rb_delta[4] = -1i64; rb_delta[5] = 1i64; rb_delta[6] = -2i64; rb_delta[7] = 2i64
    rb_delta[8] = -3i64; rb_delta[9] = 3i64; rb_delta[10] = -1i64; rb_delta[11] = 1i64
    rb_delta[12] = -2i64; rb_delta[13] = 2i64; rb_delta[14] = -3i64; rb_delta[15] = 3i64

    let mut total_out: usize = 0usize
    let mut nmeta: u32 = 0u32
    let mut ncomp: u32 = 0u32
    let mut nuncomp: u32 = 0u32
    let mut nmetadata: u32 = 0u32
    let mut is_last: bool = false

    let nbltypes: &mut [usize] = alloc<usize>(3usize) in dr
    let bt_cur: &mut [usize] = alloc<usize>(3usize) in dr
    let bt_prev: &mut [usize] = alloc<usize>(3usize) in dr
    let blen: &mut [u32] = alloc<u32>(3usize) in dr
    let ht_btype_off: &mut [usize] = alloc<usize>(3usize) in dr
    let ht_blen_off: &mut [usize] = alloc<usize>(3usize) in dr
    let dict_tmp: &mut [u8] = alloc<u8>(64usize) in dr

    while !is_last {
      is_last = br_read_bits(br, src, src_end, 1u64) != 0u32
      if br[3] != 0u64 { return ERR_FAIL }
      if is_last {
        let is_empty: u32 = br_read_bits(br, src, src_end, 1u64)
        if br[3] != 0u64 { return ERR_FAIL }
        if is_empty != 0u32 { break }
      }

      let mnib_code: u32 = br_read_bits(br, src, src_end, 2u64)
      if br[3] != 0u64 { return ERR_FAIL }

      if mnib_code == 3u32 {
        let reserved: u32 = br_read_bits(br, src, src_end, 1u64)
        if br[3] != 0u64 || reserved != 0u32 { return ERR_FAIL }
        let mskipbytes: u32 = br_read_bits(br, src, src_end, 2u64)
        if br[3] != 0u64 { return ERR_FAIL }
        let mut mskiplen: usize = 0usize
        if mskipbytes > 0u32 {
          let raw_skip: u32 = br_read_bits(br, src, src_end, (mskipbytes * 8u32) as u64)
          if br[3] != 0u64 { return ERR_FAIL }
          if mskipbytes > 1u32 && (raw_skip >> ((mskipbytes - 1u32) * 8u32)) == 0u32 {
            return ERR_FAIL
          }
          mskiplen = (raw_skip as usize) + 1usize
        }
        if !br_skip_aligned(br, src, src_end, mskiplen) { return ERR_FAIL }
        nmeta = nmeta + 1u32
        nmetadata = nmetadata + 1u32
        continue
      }

      let mnibbles: u32 = mnib_code + 4u32
      let raw_mlen: u32 = br_read_bits(br, src, src_end, (mnibbles * 4u32) as u64)
      if br[3] != 0u64 { return ERR_FAIL }
      if mnibbles > 4u32 && (raw_mlen >> ((mnibbles - 1u32) * 4u32)) == 0u32 {
        return ERR_FAIL
      }
      let mlen: usize = (raw_mlen as usize) + 1usize

      if total_out + mlen > max_out { return ERR_BOMB }
      if total_out + mlen > out_cap { return ERR_NEED_CAP }

      let mut is_uncomp: bool = false
      if !is_last {
        is_uncomp = br_read_bits(br, src, src_end, 1u64) != 0u32
        if br[3] != 0u64 { return ERR_FAIL }
      }

      nmeta = nmeta + 1u32
      if is_uncomp {
        if !br_copy_aligned(br, src, src_end, out, out_off + total_out, mlen) {
          return ERR_FAIL
        }
        total_out = total_out + mlen
        nuncomp = nuncomp + 1u32
        continue
      }

      ncomp = ncomp + 1u32

      // Compressed meta-block arena (freed at end of each meta-block!)
      region mr {
        // Pool for btype/blen trees (6 trees max * 2048 = 12288)
        let ctrl_pool: &mut [u32] = alloc<u32>(12288usize) in mr
        let mut ctrl_pos: usize = 0usize
        for k in 0usize..3usize {
          nbltypes[k] = decode_varlen_u8(br, src, src_end) + 1usize
          if br[3] != 0u64 { return ERR_FAIL }
          bt_cur[k] = 0usize
          bt_prev[k] = 1usize
          blen[k] = 268435456u32
          ht_btype_off[k] = 0usize
          ht_blen_off[k] = 0usize
          if nbltypes[k] >= 2usize {
            ht_btype_off[k] = ctrl_pos
            let sz1: usize = read_prefix_code(br, src, src_end, nbltypes[k] + 2usize, tbl_u8, ctrl_pool, ctrl_pos, 12288usize)
            if sz1 == 0usize { return ERR_FAIL }
            ctrl_pos = ctrl_pos + sz1
            ht_blen_off[k] = ctrl_pos
            let sz2: usize = read_prefix_code(br, src, src_end, 26usize, tbl_u8, ctrl_pool, ctrl_pos, 12288usize)
            if sz2 == 0usize { return ERR_FAIL }
            ctrl_pos = ctrl_pos + sz2
            blen[k] = decode_block_length(br, src, src_end, tbl_u32, tbl_u8, ctrl_pool, ht_blen_off[k])
            if br[3] != 0u64 { return ERR_FAIL }
          }
        }

        let npostfix: u32 = br_read_bits(br, src, src_end, 2u64)
        let ndirect: u32 = br_read_bits(br, src, src_end, 4u64) << npostfix
        if br[3] != 0u64 { return ERR_FAIL }
        let postfix_mask: u32 = (1u32 << npostfix) - 1u32

        let ctx_modes: &mut [u8] = alloc<u8>(nbltypes[0]) in mr
        for i in 0usize..nbltypes[0] {
          ctx_modes[i] = br_read_bits(br, src, src_end, 2u64) as u8
        }
        if br[3] != 0u64 { return ERR_FAIL }

        let ntrees_l: usize = decode_varlen_u8(br, src, src_end) + 1usize
        if br[3] != 0u64 { return ERR_FAIL }
        let cmap_l_sz: usize = nbltypes[0] * 64usize
        let cmap_l: &mut [u8] = alloc<u8>(cmap_l_sz) in mr
        if !decode_context_map(br, src, src_end, tbl_u8, cmap_l_sz, ntrees_l, cmap_l) {
          return ERR_FAIL
        }

        let ntrees_d: usize = decode_varlen_u8(br, src, src_end) + 1usize
        if br[3] != 0u64 { return ERR_FAIL }
        let cmap_d_sz: usize = nbltypes[2] * 4usize
        let cmap_d: &mut [u8] = alloc<u8>(cmap_d_sz) in mr
        if !decode_context_map(br, src, src_end, tbl_u8, cmap_d_sz, ntrees_d, cmap_d) {
          return ERR_FAIL
        }

        // Allocate flat Huffman pool for all L, I, D trees in this meta-block
        let total_trees: usize = ntrees_l + nbltypes[1] + ntrees_d
        let hpool_cap: usize = total_trees * 1280usize + 2048usize
        let hpool: &mut [u32] = alloc<u32>(hpool_cap) in mr
        let ht_l_off: &mut [usize] = alloc<usize>(ntrees_l) in mr
        let ht_i_off: &mut [usize] = alloc<usize>(nbltypes[1]) in mr
        let ht_d_off: &mut [usize] = alloc<usize>(ntrees_d) in mr
        let mut hp: usize = 0usize

        for i in 0usize..ntrees_l {
          ht_l_off[i] = hp
          let sz: usize = read_prefix_code(br, src, src_end, 256usize, tbl_u8, hpool, hp, hpool_cap)
          if sz == 0usize { return ERR_FAIL }
          hp = hp + sz
        }
        for i in 0usize..nbltypes[1] {
          ht_i_off[i] = hp
          let sz: usize = read_prefix_code(br, src, src_end, 704usize, tbl_u8, hpool, hp, hpool_cap)
          if sz == 0usize { return ERR_FAIL }
          hp = hp + sz
        }
        let dist_alpha: usize = 16usize + (ndirect as usize) + (48usize << (npostfix as usize))
        for i in 0usize..ntrees_d {
          ht_d_off[i] = hp
          let sz: usize = read_prefix_code(br, src, src_end, dist_alpha, tbl_u8, hpool, hp, hpool_cap)
          if sz == 0usize { return ERR_FAIL }
          hp = hp + sz
        }

        let trivial_lit: bool = nbltypes[0] == 1usize && ntrees_l == 1usize
        let lit0_off: usize = ht_l_off[0]
        let mut meta_written: usize = 0usize

        while meta_written < mlen {
          if blen[1] == 0u32 {
            let _bt: usize = decode_block_type(br, src, src_end, ctrl_pool, ht_btype_off[1], nbltypes[1], bt_cur, bt_prev, 1usize)
            blen[1] = decode_block_length(br, src, src_end, tbl_u32, tbl_u8, ctrl_pool, ht_blen_off[1])
            if br[3] != 0u64 { return ERR_FAIL }
          }
          blen[1] = blen[1] - 1u32

          let cmd: usize = huff_decode(br, src, src_end, hpool, ht_i_off[bt_cur[1]], ROOT_BITS as u64, ROOT_MASK) as usize
          if br[3] != 0u64 || cmd >= 704usize { return ERR_FAIL }

          let r: usize = cmd >> 6usize
          let ins_code: usize = (tbl_u8[160usize + r] as usize) + ((cmd >> 3usize) & 7usize)
          let copy_code: usize = (tbl_u8[176usize + r] as usize) + (cmd & 7usize)
          let ins_len: usize = (tbl_u32[32usize + ins_code] + br_read_bits(br, src, src_end, tbl_u8[96usize + ins_code] as u64)) as usize
          let copy_len: usize = (tbl_u32[64usize + copy_code] + br_read_bits(br, src, src_end, tbl_u8[128usize + copy_code] as u64)) as usize
          if br[3] != 0u64 { return ERR_FAIL }

          if meta_written + ins_len > mlen { return ERR_FAIL }

          if trivial_lit {
            // Fast path: keep bit_buf, bit_cnt, byte_pos in registers across the literal run!
            let mut bpos: usize = br[0] as usize
            let mut bbuf: u64 = br[1]
            let mut bcnt: u64 = br[2]
            let dst_base: usize = out_off + total_out
            for k in 0usize..ins_len {
              if bcnt < 15u64 {
                if bcnt <= 32u64 && bpos + 4usize <= src_end {
                  bbuf = bbuf | ((load_le32(src, bpos) as u64) << bcnt)
                  bpos = bpos + 4usize
                  bcnt = bcnt + 32u64
                } else {
                  while bcnt <= 56u64 && bpos < src_end {
                    bbuf = bbuf | ((src[bpos] as u64) << bcnt)
                    bpos = bpos + 1usize
                    bcnt = bcnt + 8u64
                  }
                }
              }
              let e: u32 = hpool[lit0_off + ((bbuf & ROOT_MASK) as usize)]
              let tag: u32 = e >> 16u32
              if tag <= 15u32 {
                let t64: u64 = tag as u64
                if bcnt < t64 { return ERR_FAIL }
                bbuf = bbuf >> t64
                bcnt = bcnt - t64
                out[dst_base + k] = (e & 255u32) as u8
              } else {
                let sb: u64 = (tag - 16u32) as u64
                let soff: usize = (e & 65535u32) as usize
                if bcnt < 8u64 { return ERR_FAIL }
                let skey: usize = ((bbuf >> 8u64) & ((1u64 << sb) - 1u64)) as usize
                let se: u32 = hpool[lit0_off + soff + skey]
                let tot: u64 = 8u64 + ((se >> 16u32) as u64)
                if bcnt < tot { return ERR_FAIL }
                bbuf = bbuf >> tot
                bcnt = bcnt - tot
                out[dst_base + k] = (se & 255u32) as u8
              }
            }
            br[0] = bpos as u64
            br[1] = bbuf
            br[2] = bcnt
            total_out = total_out + ins_len
            meta_written = meta_written + ins_len
          } else {
            let mut p1: u8 = if total_out > 0usize { out[out_off + total_out - 1usize] } else { 0u8 }
            let mut p2: u8 = if total_out >= 2usize { out[out_off + total_out - 2usize] } else { 0u8 }
            for _k in 0usize..ins_len {
              if blen[0] == 0u32 {
                let _bt: usize = decode_block_type(br, src, src_end, ctrl_pool, ht_btype_off[0], nbltypes[0], bt_cur, bt_prev, 0usize)
                blen[0] = decode_block_length(br, src, src_end, tbl_u32, tbl_u8, ctrl_pool, ht_blen_off[0])
                if br[3] != 0u64 { return ERR_FAIL }
              }
              blen[0] = blen[0] - 1u32
              let ctx: usize = literal_context(tbl_u8, ctx_modes[bt_cur[0]], p1, p2)
              let tid: usize = cmap_l[bt_cur[0] * 64usize + ctx] as usize
              let b: u8 = huff_decode(br, src, src_end, hpool, ht_l_off[tid], ROOT_BITS as u64, ROOT_MASK) as u8
              if br[3] != 0u64 { return ERR_FAIL }
              out[out_off + total_out] = b
              total_out = total_out + 1usize
              p2 = p1
              p1 = b
            }
            meta_written = meta_written + ins_len
          }

          if meta_written == mlen { break }

          // Distance decoding
          let mut distance: i64 = 0i64
          let mut push_rb: bool = false
          if cmd < 128usize {
            distance = dist_rb[(dist_rb_idx + 3usize) & 3usize]
            push_rb = false
          } else {
            if blen[2] == 0u32 {
              let _bt: usize = decode_block_type(br, src, src_end, ctrl_pool, ht_btype_off[2], nbltypes[2], bt_cur, bt_prev, 2usize)
              blen[2] = decode_block_length(br, src, src_end, tbl_u32, tbl_u8, ctrl_pool, ht_blen_off[2])
              if br[3] != 0u64 { return ERR_FAIL }
            }
            blen[2] = blen[2] - 1u32
            let dctx: usize = if copy_len < 5usize { copy_len - 2usize } else { 3usize }
            let dtid: usize = cmap_d[bt_cur[2] * 4usize + dctx] as usize
            let dcode: u32 = huff_decode(br, src, src_end, hpool, ht_d_off[dtid], ROOT_BITS as u64, ROOT_MASK)
            if br[3] != 0u64 || (dcode as usize) >= dist_alpha { return ERR_FAIL }

            if dcode < 16u32 {
              let dc: usize = dcode as usize
              distance = dist_rb[(dist_rb_idx + rb_shift[dc]) & 3usize] + rb_delta[dc]
              push_rb = dcode != 0u32
            } else if dcode < 16u32 + ndirect {
              distance = (dcode - 15u32) as i64
              push_rb = true
            } else {
              let hcode: u32 = dcode - 16u32 - ndirect
              let postfix: u32 = hcode & postfix_mask
              let hs: u32 = hcode >> npostfix
              let nbits: u32 = 1u32 + (hs >> 1u32)
              let offset: u64 = (((2u32 + (hs & 1u32)) as u64) << (nbits as u64)) - 4u64
              let extra: u64 = br_read_bits(br, src, src_end, nbits as u64) as u64
              if br[3] != 0u64 { return ERR_FAIL }
              let dist64: u64 = ((offset + extra) << (npostfix as u64)) + (postfix as u64) + (ndirect as u64) + 1u64
              if dist64 > 2147483647u64 { return ERR_FAIL }
              distance = dist64 as i64
              push_rb = true
            }
          }

          if distance <= 0i64 { return ERR_FAIL }
          let udist: usize = distance as usize
          let max_dist: usize = if total_out < max_backward_dist { total_out } else { max_backward_dist }

          if udist <= max_dist {
            if push_rb {
              dist_rb[dist_rb_idx & 3usize] = distance
              dist_rb_idx = dist_rb_idx + 1usize
            }
            if meta_written + copy_len > mlen { return ERR_FAIL }
            let dst_p: usize = out_off + total_out
            let src_p: usize = dst_p - udist
            copy_match_overlap(out, dst_p, src_p, copy_len)
            total_out = total_out + copy_len
            meta_written = meta_written + copy_len
          } else {
            // RFC 7932 Static Dictionary reference
            if !allow_dict || !dict_ready || copy_len < 4usize || copy_len > 24usize {
              return ERR_FAIL
            }
            let word_id: usize = udist - max_dist - 1usize
            let nbits_d: usize = tbl_u8[192usize + copy_len] as usize
            let nwords: usize = 1usize << nbits_d
            let widx: usize = word_id & (nwords - 1usize)
            let tid: usize = word_id >> nbits_d
            if tid >= 121usize { return ERR_FAIL }
            let woff: usize = (tbl_u32[96usize + copy_len] as usize) + widx * copy_len
            let tlen: usize = transform_dict_word(dict_tmp, dict, woff, copy_len, tid, tbl_u8)
            if meta_written + tlen > mlen { return ERR_FAIL }
            copy_bytes_fast(out, out_off + total_out, dict_tmp, 0usize, tlen)
            total_out = total_out + tlen
            meta_written = meta_written + tlen
          }
        }
      }
    }

    if !br_verify_eof_zero(br, src, src_end) { return ERR_FAIL }
    meta_out[1] = nmeta
    meta_out[2] = ncomp
    meta_out[3] = nuncomp
    meta_out[4] = nmetadata
    return total_out as i64
  }
}

// ============================================================================
// LSB-First BitWriter (bw: &mut [u64], 3 slots: 0=pos, 1=bit_buf, 2=bit_cnt)
// ============================================================================

fn bw_write(bw: &mut [u64], dst: &mut [u8], dst_off: usize, cap: usize, v: u32, n: u64) -> ()
  requires(bw.len() >= 3usize)
{
  let mut buf: u64 = bw[1] | ((v as u64) << bw[2])
  let mut cnt: u64 = bw[2] + n
  if cnt >= 32u64 {
    let p: usize = bw[0] as usize
    if p + 4usize <= cap {
      store_le32(dst, dst_off + p, (buf & 4294967295u64) as u32)
    }
    bw[0] = (p + 4usize) as u64
    buf = buf >> 32u64
    cnt = cnt - 32u64
  }
  bw[1] = buf
  bw[2] = cnt
}

fn bw_flush_byte(bw: &mut [u64], dst: &mut [u8], dst_off: usize, cap: usize) -> ()
  requires(bw.len() >= 3usize)
{
  let mut p: usize = bw[0] as usize
  let mut buf: u64 = bw[1]
  let mut cnt: u64 = bw[2]
  while cnt >= 8u64 {
    if p < cap { dst[dst_off + p] = (buf & 255u64) as u8 }
    p = p + 1usize
    buf = buf >> 8u64
    cnt = cnt - 8u64
  }
  if cnt > 0u64 {
    if p < cap { dst[dst_off + p] = (buf & 255u64) as u8 }
    p = p + 1usize
    buf = 0u64
    cnt = 0u64
  }
  bw[0] = p as u64
  bw[1] = buf
  bw[2] = cnt
}

// ============================================================================
// Canonical Length-Limited (<= 15-bit) Huffman Encoder
// ============================================================================

fn build_code_lengths(freqs: &[u32], alpha: usize, max_bits: usize, lens: &mut [u8]) -> () {
  for s in 0usize..alpha { lens[s] = 0u8 }
  region bcr {
    let act_f: &mut [u32] = alloc<u32>(alpha) in bcr
    let act_s: &mut [u16] = alloc<u16>(alpha) in bcr
    let mut k: usize = 0usize
    for s in 0usize..alpha {
      if freqs[s] > 0u32 {
        act_f[k] = freqs[s]
        act_s[k] = s as u16
        k = k + 1usize
      }
    }
    if k == 0usize { return () }
    if k == 1usize {
      lens[act_s[0] as usize] = 1u8
      return ()
    }

    // Insertion/shell sort by (freq asc, sym asc) - k <= 704
    let mut gap: usize = k >> 1usize
    while gap > 0usize {
      for i in gap..k {
        let tf: u32 = act_f[i]
        let ts: u16 = act_s[i]
        let mut j: usize = i
        while j >= gap {
          let pf: u32 = act_f[j - gap]
          let ps: u16 = act_s[j - gap]
          if pf > tf || (pf == tf && ps > ts) {
            act_f[j] = pf
            act_s[j] = ps
            j = j - gap
          } else {
            break
          }
        }
        act_f[j] = tf
        act_s[j] = ts
      }
      gap = gap >> 1usize
    }

    let nmax: usize = k * 2usize
    let node_w: &mut [u64] = alloc<u64>(nmax) in bcr
    let parent: &mut [i32] = alloc<i32>(nmax) in bcr
    let depth: &mut [u8] = alloc<u8>(nmax) in bcr
    for i in 0usize..k {
      node_w[i] = act_f[i] as u64
      parent[i] = -1i32
    }
    let mut leaf_i: usize = 0usize
    let mut int_i: usize = k
    let mut next_n: usize = k
    for _step in 0usize..(k - 1usize) {
      let mut c0: usize = 0usize
      if leaf_i < k && (int_i >= next_n || node_w[leaf_i] <= node_w[int_i]) {
        c0 = leaf_i; leaf_i = leaf_i + 1usize
      } else {
        c0 = int_i; int_i = int_i + 1usize
      }
      let mut c1: usize = 0usize
      if leaf_i < k && (int_i >= next_n || node_w[leaf_i] <= node_w[int_i]) {
        c1 = leaf_i; leaf_i = leaf_i + 1usize
      } else {
        c1 = int_i; int_i = int_i + 1usize
      }
      node_w[next_n] = node_w[c0] + node_w[c1]
      parent[c0] = next_n as i32
      parent[c1] = next_n as i32
      parent[next_n] = -1i32
      next_n = next_n + 1usize
    }

    depth[next_n - 1usize] = 0u8
    let mut ri: usize = next_n - 1usize
    while ri > 0usize {
      ri = ri - 1usize
      depth[ri] = depth[parent[ri] as usize] + 1u8
    }

    let sym_d: &mut [u8] = alloc<u8>(k) in bcr
    let mut overflow: bool = false
    for i in 0usize..k {
      let mut d: u8 = depth[i]
      if (d as usize) > max_bits {
        d = max_bits as u8
        overflow = true
      }
      sym_d[i] = d
    }

    if overflow {
      let target: u32 = 1u32 << (max_bits as u32)
      let mut kraft: u32 = 0u32
      for i in 0usize..k {
        kraft = kraft + (1u32 << ((max_bits - (sym_d[i] as usize)) as u32))
      }
      while kraft > target {
        for i in 0usize..k {
          if kraft <= target { break }
          let d: usize = sym_d[i] as usize
          if d < max_bits {
            kraft = kraft - (1u32 << ((max_bits - d - 1usize) as u32))
            sym_d[i] = (d + 1usize) as u8
          }
        }
      }
      while kraft < target {
        let rem: u32 = target - kraft
        let mut bi: usize = k
        while bi > 0usize {
          bi = bi - 1usize
          let d: usize = sym_d[bi] as usize
          if d >= 2usize {
            let add: u32 = 1u32 << ((max_bits - d) as u32)
            if add <= rem {
              sym_d[bi] = (d - 1usize) as u8
              kraft = kraft + add
              break
            }
          }
        }
      }
    }

    for i in 0usize..k {
      lens[act_s[i] as usize] = sym_d[i]
    }
  }
}

fn assign_canonical_codes(lens: &[u8], alpha: usize, max_bits: usize, codes: &mut [u16]) -> ()
  requires(alpha <= lens.len())
  requires(alpha <= codes.len())
  requires(max_bits <= 15usize)
{
  region acr {
    let count: &mut [u32] = alloc<u32>(16usize) in acr
    let next_code: &mut [u32] = alloc<u32>(16usize) in acr
    for i in 0usize..16usize { count[i] = 0u32; next_code[i] = 0u32 }
    for s in 0usize..alpha {
      let l: usize = lens[s] as usize
      if l > 0usize { count[l] = count[l] + 1u32 }
    }
    let mut code: u32 = 0u32
    for l in 1usize..(max_bits + 1usize) {
      code = (code + count[l - 1usize]) << 1u32
      next_code[l] = code
    }
    for s in 0usize..alpha {
      let l: usize = lens[s] as usize
      if l > 0usize {
        let c: u32 = next_code[l]
        next_code[l] = c + 1u32
        codes[s] = bit_reverse(c, l as u32) as u16
      } else {
        codes[s] = 0u16
      }
    }
  }
}

fn write_prefix_code(
  bw: &mut [u64], dst: &mut [u8], dst_off: usize, cap: usize,
  freqs: &[u32], alpha: usize, tbl_u8: &[u8],
  out_lens: &mut [u8], out_codes: &mut [u16]
) -> ()
  requires(bw.len() >= 3usize)
  requires(alpha <= freqs.len())
  requires(alpha <= out_lens.len())
  requires(alpha <= out_codes.len())
  requires(tbl_u8.len() >= 1536usize)
{
  for s in 0usize..alpha { out_lens[s] = 0u8; out_codes[s] = 0u16 }
  region wpr {
    let syms: &mut [usize] = alloc<usize>(4usize) in wpr
    for i in 0usize..4usize { syms[i] = 0usize }
    let mut nsym: usize = 0usize
    for s in 0usize..alpha {
      if freqs[s] > 0u32 {
        if nsym < 4usize { syms[nsym] = s }
        nsym = nsym + 1usize
      }
    }

    let abits: u64 = bit_width_u32((alpha - 1usize) as u32) as u64
    if nsym == 0usize {
      bw_write(bw, dst, dst_off, cap, 1u32, 2u64)
      bw_write(bw, dst, dst_off, cap, 0u32, 2u64)
      bw_write(bw, dst, dst_off, cap, 0u32, abits)
      return ()
    }
    if nsym <= 4usize {
      bw_write(bw, dst, dst_off, cap, 1u32, 2u64)
      bw_write(bw, dst, dst_off, cap, (nsym - 1usize) as u32, 2u64)
      if nsym == 1usize {
        bw_write(bw, dst, dst_off, cap, syms[0] as u32, abits)
        return ()
      }
      if nsym == 2usize {
        bw_write(bw, dst, dst_off, cap, syms[0] as u32, abits)
        bw_write(bw, dst, dst_off, cap, syms[1] as u32, abits)
        out_lens[syms[0]] = 1u8; out_codes[syms[0]] = 0u16
        out_lens[syms[1]] = 1u8; out_codes[syms[1]] = 1u16
        return ()
      }
      if nsym == 3usize {
        let mut best: usize = 0usize
        if freqs[syms[1]] > freqs[syms[best]] { best = 1usize }
        if freqs[syms[2]] > freqs[syms[best]] { best = 2usize }
        let s0: usize = syms[best]
        let mut r0: usize = 0usize
        let mut r1: usize = 0usize
        let mut ri: usize = 0usize
        for i in 0usize..3usize {
          if i != best {
            if ri == 0usize { r0 = syms[i] } else { r1 = syms[i] }
            ri = ri + 1usize
          }
        }
        if r0 > r1 { let tmp: usize = r0; r0 = r1; r1 = tmp }
        bw_write(bw, dst, dst_off, cap, s0 as u32, abits)
        bw_write(bw, dst, dst_off, cap, r0 as u32, abits)
        bw_write(bw, dst, dst_off, cap, r1 as u32, abits)
        out_lens[s0] = 1u8; out_lens[r0] = 2u8; out_lens[r1] = 2u8
        assign_canonical_codes(out_lens, alpha, MAX_HUFF_BITS, out_codes)
        return ()
      }
      for i in 0usize..4usize {
        bw_write(bw, dst, dst_off, cap, syms[i] as u32, abits)
        out_lens[syms[i]] = 2u8
      }
      bw_write(bw, dst, dst_off, cap, 0u32, 1u64)
      assign_canonical_codes(out_lens, alpha, MAX_HUFF_BITS, out_codes)
      return ()
    }

    // Complex prefix code
    build_code_lengths(freqs, alpha, MAX_HUFF_BITS, out_lens)
    assign_canonical_codes(out_lens, alpha, MAX_HUFF_BITS, out_codes)

    let mut last_nz: usize = alpha
    while last_nz > 0usize && out_lens[last_nz - 1usize] == 0u8 {
      last_nz = last_nz - 1usize
    }

    let rle_sym: &mut [u8] = alloc<u8>(alpha) in wpr
    let rle_ext: &mut [u8] = alloc<u8>(alpha) in wpr
    let cl_freq: &mut [u32] = alloc<u32>(32usize) in wpr
    for k in 0usize..32usize { cl_freq[k] = 0u32 }
    let digits: &mut [u32] = alloc<u32>(16usize) in wpr
    let mut rle_cnt: usize = 0usize

    let mut i: usize = 0usize
    while i < last_nz {
      if out_lens[i] == 0u8 {
        let mut j: usize = i
        while j < last_nz && out_lens[j] == 0u8 { j = j + 1usize }
        let run: u32 = (j - i) as u32
        if run < 3u32 {
          for _k in 0usize..(run as usize) {
            if rle_cnt < alpha {
              rle_sym[rle_cnt] = 0u8
              rle_ext[rle_cnt] = 0u8
              rle_cnt = rle_cnt + 1usize
            }
            cl_freq[0] = cl_freq[0] + 1u32
          }
        } else {
          let mut nd: usize = 0usize
          let mut r: u32 = run
          while r > 0u32 {
            if r <= 10u32 {
              digits[nd & 15usize] = r - 3u32
              nd = nd + 1usize
              break
            }
            digits[nd & 15usize] = (r - 3u32) & 7u32
            nd = nd + 1usize
            r = ((r - 3u32) >> 3u32) + 2u32
          }
          let mut d: usize = nd
          while d > 0usize {
            d = d - 1usize
            if rle_cnt < alpha {
              rle_sym[rle_cnt] = 17u8
              rle_ext[rle_cnt] = digits[d & 15usize] as u8
              rle_cnt = rle_cnt + 1usize
            }
            cl_freq[17] = cl_freq[17] + 1u32
          }
        }
        i = j
      } else {
        let l: u8 = out_lens[i]
        i = i + 1usize
        if rle_cnt < alpha {
          rle_sym[rle_cnt] = l
          rle_ext[rle_cnt] = 0u8
          rle_cnt = rle_cnt + 1usize
        }
        cl_freq[(l as usize) & 31usize] = cl_freq[(l as usize) & 31usize] + 1u32
      }
    }

    let cl_lens: &mut [u8] = alloc<u8>(18usize) in wpr
    let cl_codes: &mut [u16] = alloc<u16>(18usize) in wpr
    let mut cl_nz: usize = 0usize
    for s in 0usize..18usize {
      cl_lens[s] = 0u8; cl_codes[s] = 0u16
      if cl_freq[s] > 0u32 { cl_nz = cl_nz + 1usize }
    }
    build_code_lengths(cl_freq, 18usize, 5usize, cl_lens)
    if cl_nz > 1usize {
      assign_canonical_codes(cl_lens, 18usize, 5usize, cl_codes)
    }

    // HSKIP = 0
    bw_write(bw, dst, dst_off, cap, 0u32, 2u64)

    let enc_bits: &mut [u32] = alloc<u32>(6usize) in wpr
    let enc_len: &mut [u64] = alloc<u64>(6usize) in wpr
    enc_bits[0] = 0u32; enc_len[0] = 2u64
    enc_bits[1] = 7u32; enc_len[1] = 4u64
    enc_bits[2] = 3u32; enc_len[2] = 3u64
    enc_bits[3] = 2u32; enc_len[3] = 2u64
    enc_bits[4] = 1u32; enc_len[4] = 2u64
    enc_bits[5] = 15u32; enc_len[5] = 4u64

    let mut space: u32 = 32u32
    let mut idx: usize = 0usize
    while idx < 18usize && space > 0u32 {
      let l: usize = cl_lens[tbl_u8[idx] as usize] as usize
      bw_write(bw, dst, dst_off, cap, enc_bits[l], enc_len[l])
      if l != 0usize {
        space = space - (32u32 >> (l as u32))
      }
      idx = idx + 1usize
    }

    for k in 0usize..rle_cnt {
      let s: usize = rle_sym[k] as usize
      if cl_nz > 1usize {
        bw_write(bw, dst, dst_off, cap, cl_codes[s] as u32, cl_lens[s] as u64)
      }
      if s == 17usize {
        bw_write(bw, dst, dst_off, cap, rle_ext[k] as u32, 3u64)
      }
    }
  }
}

// ============================================================================
// Fast LZ77 + Distance Ring Buffer + Canonical Huffman Brotli Encoder
// ============================================================================

fn find_ins_code(tbl_u32: &[u32], v: u32) -> usize {
  let _t: usize = tbl_u32.len()
  if v < 6u32 { return v as usize }
  if v < 10u32 { return (6u32 + ((v - 6u32) >> 1u32)) as usize }
  if v < 18u32 { return (8u32 + ((v - 10u32) >> 2u32)) as usize }
  if v < 34u32 { return (10u32 + ((v - 18u32) >> 3u32)) as usize }
  if v < 66u32 { return (12u32 + ((v - 34u32) >> 4u32)) as usize }
  if v < 130u32 { return (14u32 + ((v - 66u32) >> 5u32)) as usize }
  if v < 194u32 { return 16usize }
  if v < 322u32 { return 17usize }
  if v < 578u32 { return 18usize }
  if v < 1090u32 { return 19usize }
  if v < 2114u32 { return 20usize }
  if v < 6210u32 { return 21usize }
  if v < 22594u32 { return 22usize }
  return 23usize
}

fn find_copy_code(tbl_u32: &[u32], v: u32) -> usize {
  let _t: usize = tbl_u32.len()
  if v < 10u32 { return (v - 2u32) as usize }
  if v < 14u32 { return (8u32 + ((v - 10u32) >> 1u32)) as usize }
  if v < 22u32 { return (10u32 + ((v - 14u32) >> 2u32)) as usize }
  if v < 38u32 { return (12u32 + ((v - 22u32) >> 3u32)) as usize }
  if v < 70u32 { return (14u32 + ((v - 38u32) >> 4u32)) as usize }
  if v < 134u32 { return (16u32 + ((v - 70u32) >> 5u32)) as usize }
  if v < 198u32 { return 18usize }
  if v < 326u32 { return 19usize }
  if v < 582u32 { return 20usize }
  if v < 1094u32 { return 21usize }
  if v < 2118u32 { return 22usize }
  return 23usize
}

fn encode_cmd_sym(ins_c: usize, copy_c: usize, dist_zero: bool) -> usize {
  let ir: usize = ins_c >> 3usize
  let cr: usize = copy_c >> 3usize
  let mut blk: usize = 0usize
  if dist_zero && ir == 0usize && cr <= 1usize {
    blk = cr
  } else {
    if ir == 0usize {
      if cr == 0usize { blk = 2usize } else if cr == 1usize { blk = 3usize } else { blk = 6usize }
    } else if ir == 1usize {
      if cr == 0usize { blk = 4usize } else if cr == 1usize { blk = 5usize } else { blk = 8usize }
    } else {
      if cr == 0usize { blk = 7usize } else if cr == 1usize { blk = 9usize } else { blk = 10usize }
    }
  }
  return (blk << 6usize) | ((ins_c & 7usize) << 3usize) | (copy_c & 7usize)
}

// dist_out (4 slots): 0=used_zero(0/1), 1=dcode, 2=nbits, 3=extra
// rb_st (2 slots): 0=rb_idx, 1=rb_valid
fn encode_distance(
  dist: u32, rb: &mut [i64], rb_st: &mut [usize],
  ins_c: usize, copy_c: usize, dist_out: &mut [u32]
) -> ()
  requires(rb.len() >= 4usize)
  requires(rb_st.len() >= 2usize)
  requires(dist_out.len() >= 4usize)
{
  dist_out[0] = 0u32
  dist_out[2] = 0u32
  dist_out[3] = 0u32
  let d: i64 = dist as i64
  let rb_idx: usize = rb_st[0]
  let rb_valid: usize = rb_st[1]
  let last0: i64 = rb[(rb_idx + 3usize) & 3usize]

  if rb_valid >= 1usize && d == last0 {
    if ins_c < 8usize && copy_c < 16usize {
      dist_out[0] = 1u32
    }
    dist_out[1] = 0u32
    return ()
  }
  if rb_valid >= 2usize && d == rb[(rb_idx + 2usize) & 3usize] {
    dist_out[1] = 1u32
    rb[rb_idx & 3usize] = d
    rb_st[0] = rb_idx + 1usize; rb_st[1] = rb_valid + 1usize
    return ()
  }
  if rb_valid >= 3usize && d == rb[(rb_idx + 1usize) & 3usize] {
    dist_out[1] = 2u32
    rb[rb_idx & 3usize] = d
    rb_st[0] = rb_idx + 1usize; rb_st[1] = rb_valid + 1usize
    return ()
  }
  if rb_valid >= 4usize && d == rb[rb_idx & 3usize] {
    dist_out[1] = 3u32
    rb[rb_idx & 3usize] = d
    rb_st[0] = rb_idx + 1usize; rb_st[1] = rb_valid + 1usize
    return ()
  }
  if rb_valid >= 1usize {
    let diff: i64 = d - last0
    if diff >= -3i64 && diff <= 3i64 && diff != 0i64 {
      let mut dc: u32 = 4u32
      if diff == -3i64 { dc = 8u32 }
      else if diff == -2i64 { dc = 6u32 }
      else if diff == -1i64 { dc = 4u32 }
      else if diff == 1i64 { dc = 5u32 }
      else if diff == 2i64 { dc = 7u32 }
      else { dc = 9u32 }
      dist_out[1] = dc
      rb[rb_idx & 3usize] = d
      rb_st[0] = rb_idx + 1usize; rb_st[1] = rb_valid + 1usize
      return ()
    }
  }

  let x: u32 = dist + 3u32
  let msb: u32 = bit_width_u32(x) - 1u32
  let nb: u32 = msb - 1u32
  let bit: u32 = (x >> nb) & 1u32
  let base: u32 = ((2u32 + bit) << nb) - 3u32
  dist_out[1] = 16u32 + ((nb - 1u32) << 1u32) + bit
  dist_out[2] = nb
  dist_out[3] = dist - base
  rb[rb_idx & 3usize] = d
  rb_st[0] = rb_idx + 1usize
  rb_st[1] = rb_valid + 1usize
}

fn write_uncomp_metablock(
  bw: &mut [u64], dst: &mut [u8], dst_off: usize, cap: usize,
  src: &[u8], src_off: usize, len: usize, emit_last_empty: bool
) -> ()
  requires(bw.len() >= 3usize)
{
  bw_write(bw, dst, dst_off, cap, 0u32, 1u64) // ISLAST=0
  let mlen_m1: u32 = (len - 1usize) as u32
  let mnib: u32 = if mlen_m1 >= 1048576u32 { 6u32 } else if mlen_m1 >= 65536u32 { 5u32 } else { 4u32 }
  bw_write(bw, dst, dst_off, cap, mnib - 4u32, 2u64)
  bw_write(bw, dst, dst_off, cap, mlen_m1, (mnib * 4u32) as u64)
  bw_write(bw, dst, dst_off, cap, 1u32, 1u64) // ISUNCOMPRESSED=1
  bw_flush_byte(bw, dst, dst_off, cap)
  let p: usize = bw[0] as usize
  if p + len <= cap {
    copy_bytes_fast(dst, dst_off + p, src, src_off, len)
  }
  bw[0] = (p + len) as u64
  if emit_last_empty {
    bw_write(bw, dst, dst_off, cap, 3u32, 2u64) // ISLAST=1, ISLASTEMPTY=1
    bw_flush_byte(bw, dst, dst_off, cap)
  }
}

// Compress a single chunk (<= CHUNK_SIZE).
// standalone=true: full RFC 7932 stream (WBITS=20, ISLAST=1, rb_valid=4).
// standalone=false: byte-aligned meta-block (ISLAST=0 + 0-len metadata align, rb_valid=0).
fn brotli_compress_chunk_core(
  src: &[u8], src_off: usize, src_len: usize,
  dst: &mut [u8], dst_off: usize, dst_cap: usize,
  quality: i32, standalone: bool,
  tbl_u32: &[u32], tbl_u8: &[u8],
  head: &mut [i32], prev: &mut [i32],
  c_lit_off: &mut [u32], c_lit_len: &mut [u32], c_copy_len: &mut [u32],
  c_cmd_sym: &mut [u16], c_ic_cc_dc_nb: &mut [u32], c_dist_ex: &mut [u32],
  tmp_buf: &mut [u8], tmp_cap: usize
) -> usize
  requires(tbl_u32.len() >= 128usize)
  requires(tbl_u8.len() >= 1536usize)
  requires(head.len() >= 32768usize)
  requires(src_off + src_len <= src.len())
  requires(src_len <= prev.len())
  requires(tmp_cap <= tmp_buf.len())
{
  region cr {
    let bw: &mut [u64] = alloc<u64>(3usize) in cr
    bw[0] = 0u64; bw[1] = 0u64; bw[2] = 0u64

    if standalone {
      bw_write(bw, dst, dst_off, dst_cap, 7u32, 4u64) // WBITS=20
      if src_len == 0usize {
        bw_write(bw, dst, dst_off, dst_cap, 3u32, 2u64) // ISLAST=1, ISLASTEMPTY=1
        bw_flush_byte(bw, dst, dst_off, dst_cap)
        return bw[0] as usize
      }
    }

    if quality <= 0i32 || src_len < 16usize {
      write_uncomp_metablock(bw, dst, dst_off, dst_cap, src, src_off, src_len, standalone)
      return bw[0] as usize
    }

    for i in 0usize..32768usize { head[i] = -1i32 }
    let max_probes: usize = if quality <= 1i32 { 1usize }
      else if quality == 2i32 { 2usize }
      else if quality == 3i32 { 4usize }
      else if quality == 4i32 { 6usize }
      else if quality == 5i32 { 12usize }
      else { 24usize }
    let max_dist: usize = 1048560usize
    let src_end: usize = src_off + src_len

    let lit_freq: &mut [u32] = alloc<u32>(256usize) in cr
    let cmd_freq: &mut [u32] = alloc<u32>(1024usize) in cr
    let dist_freq: &mut [u32] = alloc<u32>(64usize) in cr
    for i in 0usize..256usize { lit_freq[i] = 0u32 }
    for i in 0usize..704usize { cmd_freq[i] = 0u32 }
    for i in 0usize..64usize { dist_freq[i] = 0u32 }

    // Shift-register distance ring buffer: r0 = most recent, r3 = oldest
    let mut r0: i64 = 4i64
    let mut r1: i64 = 11i64
    let mut r2: i64 = 15i64
    let mut r3: i64 = 16i64
    let mut rb_valid: usize = if standalone { 4usize } else { 0usize }

    let mut ncmds: usize = 0usize
    let mut pos: usize = 0usize
    let mut anchor: usize = 0usize
    let mut misses: usize = 0usize
    let do_lazy_ins: bool = quality >= 4i32

    // Hoist 0-based source chunk slice and command array bounds
    let s: &[u8] = &src[src_off..src_end]
    let pr: &mut [i32] = &mut prev[0usize..src_len]
    let mut c_cap: usize = c_lit_off.len()
    if c_lit_len.len() < c_cap { c_cap = c_lit_len.len() }
    if c_copy_len.len() < c_cap { c_cap = c_copy_len.len() }
    if c_cmd_sym.len() < c_cap { c_cap = c_cmd_sym.len() }
    if c_ic_cc_dc_nb.len() < c_cap { c_cap = c_ic_cc_dc_nb.len() }
    if c_dist_ex.len() < c_cap { c_cap = c_dist_ex.len() }

    while pos + 4usize <= src_len {
      let cur_w: u32 = load_le32(s, pos)
      let h: usize = ((wrapping_mul(cur_w, 0x1E35A7BDu32) >> 17u32) as usize) & 32767usize
      let mut cand: i32 = head[h]
      pr[pos] = cand
      head[h] = pos as i32

      let mut best_len: usize = 3usize
      let mut best_dist: usize = 0usize

      if rb_valid >= 1usize && r0 > 0i64 && (r0 as usize) <= pos {
        let ref0: usize = pos - (r0 as usize)
        if load_le32(s, ref0) == cur_w {
          let ml: usize = if pos + 12usize <= src_len {
            let x: u64 = read_u64_le(s, ref0 + 4usize) ^ read_u64_le(s, pos + 4usize)
            if x != 0u64 { 4usize + (((ctz64(x) & 63u64) >> 3u64) as usize) }
            else { match_len_after12(s, ref0, pos, src_len) }
          } else {
            match_len_after4(s, ref0, pos, src_len)
          }
          if ml >= 4usize {
            best_len = ml
            best_dist = r0 as usize
          }
        }
      }

      if best_len == 3usize {
        let mut probes: usize = 0usize
        let mut p_end_b: u8 = 0u8
        let mut have_match: bool = false
        while cand >= 0i32 && probes < max_probes {
          let cu: usize = cand as usize
          if cu >= pos { break }
          let dist: usize = pos - cu
          if dist > max_dist { break }
          if !have_match {
            if load_le32(s, cu) == cur_w {
              let ml: usize = if pos + 12usize <= src_len {
                let x: u64 = read_u64_le(s, cu + 4usize) ^ read_u64_le(s, pos + 4usize)
                if x != 0u64 { 4usize + (((ctz64(x) & 63u64) >> 3u64) as usize) }
                else { match_len_after12(s, cu, pos, src_len) }
              } else {
                match_len_after4(s, cu, pos, src_len)
              }
              best_len = ml
              best_dist = dist
              if ml >= 128usize || pos + ml >= src_len { break }
              p_end_b = s[pos + ml]
              have_match = true
            }
          } else {
            if s[cu + best_len] == p_end_b && load_le32(s, cu) == cur_w {
              let ml: usize = if pos + 12usize <= src_len {
                let x: u64 = read_u64_le(s, cu + 4usize) ^ read_u64_le(s, pos + 4usize)
                if x != 0u64 { 4usize + (((ctz64(x) & 63u64) >> 3u64) as usize) }
                else { match_len_after12(s, cu, pos, src_len) }
              } else {
                match_len_after4(s, cu, pos, src_len)
              }
              if ml > best_len {
                best_len = ml
                best_dist = dist
                if ml >= 128usize || pos + ml >= src_len { break }
                p_end_b = s[pos + ml]
              }
            }
          }
          cand = pr[cu]
          probes = probes + 1usize
        }
      } else if best_len < 64usize && pos + best_len < src_len {
        let mut probes: usize = 0usize
        let mut p_end_b: u8 = s[pos + best_len]
        while cand >= 0i32 && probes < max_probes {
          let cu: usize = cand as usize
          if cu >= pos { break }
          let dist: usize = pos - cu
          if dist > max_dist { break }
          if s[cu + best_len] == p_end_b && load_le32(s, cu) == cur_w {
            let ml: usize = if pos + 12usize <= src_len {
              let x: u64 = read_u64_le(s, cu + 4usize) ^ read_u64_le(s, pos + 4usize)
              if x != 0u64 { 4usize + (((ctz64(x) & 63u64) >> 3u64) as usize) }
              else { match_len_after12(s, cu, pos, src_len) }
            } else {
              match_len_after4(s, cu, pos, src_len)
            }
            if ml > best_len {
              best_len = ml
              best_dist = dist
              if ml >= 128usize || pos + ml >= src_len { break }
              p_end_b = s[pos + ml]
            }
          }
          cand = pr[cu]
          probes = probes + 1usize
        }
      }

      if best_len >= 4usize {
        let lit_len: usize = pos - anchor
        for k in anchor..pos {
          let b: usize = (s[k] as usize) & 255usize
          lit_freq[b] = lit_freq[b] + 1u32
        }
        let ic: usize = find_ins_code(tbl_u32, lit_len as u32)
        let cc: usize = find_copy_code(tbl_u32, best_len as u32)
        let d: i64 = best_dist as i64
        let mut used_zero: bool = false
        let mut dc: u32 = 0u32
        let mut nb: u32 = 0u32
        let mut ex: u32 = 0u32

        if rb_valid >= 1usize && d == r0 {
          if ic < 8usize && cc < 16usize { used_zero = true }
          dc = 0u32
        } else {
          if rb_valid >= 2usize && d == r1 {
            dc = 1u32
          } else if rb_valid >= 3usize && d == r2 {
            dc = 2u32
          } else if rb_valid >= 4usize && d == r3 {
            dc = 3u32
          } else {
            let diff: i64 = d - r0
            if rb_valid >= 1usize && diff >= -3i64 && diff <= 3i64 && diff != 0i64 {
              if diff == -3i64 { dc = 8u32 }
              else if diff == -2i64 { dc = 6u32 }
              else if diff == -1i64 { dc = 4u32 }
              else if diff == 1i64 { dc = 5u32 }
              else if diff == 2i64 { dc = 7u32 }
              else { dc = 9u32 }
            } else {
              let x: u32 = (best_dist as u32) + 3u32
              let msb: u32 = 31u32 - clz32(x)
              nb = msb - 1u32
              let bit: u32 = (x >> nb) & 1u32
              let base: u32 = ((2u32 + bit) << nb) - 3u32
              dc = 16u32 + ((nb - 1u32) << 1u32) + bit
              ex = (best_dist as u32) - base
            }
          }
          r3 = r2
          r2 = r1
          r1 = r0
          r0 = d
          rb_valid = rb_valid + 1usize
        }

        let csym: usize = encode_cmd_sym(ic, cc, used_zero) & 1023usize
        cmd_freq[csym] = cmd_freq[csym] + 1u32
        if !used_zero {
          let dci: usize = (dc as usize) & 63usize
          dist_freq[dci] = dist_freq[dci] + 1u32
        }

        if ncmds < c_cap {
          c_lit_off[ncmds] = anchor as u32
          c_lit_len[ncmds] = lit_len as u32
          c_copy_len[ncmds] = best_len as u32
          c_cmd_sym[ncmds] = csym as u16
          c_ic_cc_dc_nb[ncmds] = (ic as u32) | ((cc as u32) << 8u32) | (dc << 16u32) | (nb << 24u32)
          c_dist_ex[ncmds] = ex
          ncmds = ncmds + 1usize
        }

        let next_pos: usize = pos + best_len
        if do_lazy_ins && best_len <= 32usize && next_pos + 4usize <= src_len {
          let mut p: usize = pos + 1usize
          while p < next_pos {
            let hp: usize = ((wrapping_mul(load_le32(s, p), 0x1E35A7BDu32) >> 17u32) as usize) & 32767usize
            pr[p] = head[hp]
            head[hp] = p as i32
            p = p + 1usize
          }
        }
        pos = next_pos
        anchor = pos
        misses = 0usize
      } else {
        misses = misses + 1usize
        let mut step: usize = 1usize + (misses >> 5usize)
        if step > 8usize { step = 8usize }
        pos = pos + step
      }
    }

    if anchor < src_len {
      let lit_len: usize = src_len - anchor
      for k in anchor..src_len {
        let b: usize = (s[k] as usize) & 255usize
        lit_freq[b] = lit_freq[b] + 1u32
      }
      let ic: usize = find_ins_code(tbl_u32, lit_len as u32)
      let csym: usize = encode_cmd_sym(ic, 0usize, true) & 1023usize
      cmd_freq[csym] = cmd_freq[csym] + 1u32
      if ncmds < c_cap {
        c_lit_off[ncmds] = anchor as u32
        c_lit_len[ncmds] = lit_len as u32
        c_copy_len[ncmds] = 0u32
        c_cmd_sym[ncmds] = csym as u16
        c_ic_cc_dc_nb[ncmds] = ic as u32
        c_dist_ex[ncmds] = 0u32
        ncmds = ncmds + 1usize
      }
    }

    // Encode compressed meta-block into tmp_buf
    let cbw: &mut [u64] = alloc<u64>(3usize) in cr
    cbw[0] = 0u64; cbw[1] = 0u64; cbw[2] = 0u64

    let mlen_m1: u32 = (src_len - 1usize) as u32
    let mnib: u32 = if mlen_m1 >= 1048576u32 { 6u32 } else if mlen_m1 >= 65536u32 { 5u32 } else { 4u32 }
    if standalone {
      bw_write(cbw, tmp_buf, 0usize, tmp_cap, 7u32, 4u64)  // WBITS=20
      bw_write(cbw, tmp_buf, 0usize, tmp_cap, 1u32, 2u64)  // ISLAST=1, ISLASTEMPTY=0
      bw_write(cbw, tmp_buf, 0usize, tmp_cap, mnib - 4u32, 2u64)
      bw_write(cbw, tmp_buf, 0usize, tmp_cap, mlen_m1, (mnib * 4u32) as u64)
    } else {
      bw_write(cbw, tmp_buf, 0usize, tmp_cap, 0u32, 1u64)  // ISLAST=0
      bw_write(cbw, tmp_buf, 0usize, tmp_cap, mnib - 4u32, 2u64)
      bw_write(cbw, tmp_buf, 0usize, tmp_cap, mlen_m1, (mnib * 4u32) as u64)
      bw_write(cbw, tmp_buf, 0usize, tmp_cap, 0u32, 1u64)  // ISUNCOMPRESSED=0
    }
    // NBLTYPES=1,1,1 (3b) + NPOSTFIX=0,NDIRECT=0 (6b) + mode=0 (2b) + NTREES=1,1 (2b) = 13 zero bits
    bw_write(cbw, tmp_buf, 0usize, tmp_cap, 0u32, 13u64)

    let lit_lens: &mut [u8] = alloc<u8>(256usize) in cr
    let cmd_lens: &mut [u8] = alloc<u8>(1024usize) in cr
    let dist_lens: &mut [u8] = alloc<u8>(64usize) in cr
    let lit_codes: &mut [u16] = alloc<u16>(256usize) in cr
    let cmd_codes: &mut [u16] = alloc<u16>(1024usize) in cr
    let dist_codes: &mut [u16] = alloc<u16>(64usize) in cr

    write_prefix_code(cbw, tmp_buf, 0usize, tmp_cap, lit_freq, 256usize, tbl_u8, lit_lens, lit_codes)
    write_prefix_code(cbw, tmp_buf, 0usize, tmp_cap, cmd_freq, 704usize, tbl_u8, cmd_lens, cmd_codes)
    write_prefix_code(cbw, tmp_buf, 0usize, tmp_cap, dist_freq, 64usize, tbl_u8, dist_lens, dist_codes)

    // Pack literal code+len into single u32[256] table for 1 load per literal
    let lit_cl: &mut [u32] = alloc<u32>(256usize) in cr
    for i in 0usize..256usize {
      lit_cl[i] = (lit_codes[i] as u32) | ((lit_lens[i] as u32) << 16u32)
    }

    // Register-resident bit writer hot loop with 2x batched literal emit & packed lit_cl
    let mut bpos: usize = cbw[0] as usize
    let mut bbuf: u64 = cbw[1]
    let mut bcnt: u64 = cbw[2]

    for i in 0usize..ncmds {
      let csym: usize = (c_cmd_sym[i] as usize) & 1023usize
      let pack: u32 = c_ic_cc_dc_nb[i]
      let ic: usize = (pack & 31u32) as usize
      let cc: usize = ((pack >> 8u32) & 31u32) as usize
      let dc: usize = ((pack >> 16u32) & 63u32) as usize
      let nb: u64 = ((pack >> 24u32) & 255u32) as u64
      let ll: u32 = c_lit_len[i]
      let cl: u32 = c_copy_len[i]
      let loff: usize = c_lit_off[i] as usize
      let lln: usize = ll as usize

      if bpos + (lln * 2usize) + 32usize <= tmp_cap {
        bbuf = bbuf | ((cmd_codes[csym] as u64) << (bcnt & 63u64))
        bcnt = bcnt + (cmd_lens[csym] as u64)
        if bcnt >= 32u64 {
          store_le32(tmp_buf, bpos, (bbuf & 4294967295u64) as u32)
          bpos = bpos + 4usize; bbuf = bbuf >> 32u64; bcnt = bcnt - 32u64
        }

        let ie: u64 = tbl_u8[96usize + ic] as u64
        if ie > 0u64 {
          bbuf = bbuf | (((ll - tbl_u32[32usize + ic]) as u64) << (bcnt & 63u64))
          bcnt = bcnt + ie
          if bcnt >= 32u64 {
            store_le32(tmp_buf, bpos, (bbuf & 4294967295u64) as u32)
            bpos = bpos + 4usize; bbuf = bbuf >> 32u64; bcnt = bcnt - 32u64
          }
        }

        let ce: u64 = tbl_u8[128usize + cc] as u64
        if ce > 0u64 {
          bbuf = bbuf | (((cl - tbl_u32[64usize + cc]) as u64) << (bcnt & 63u64))
          bcnt = bcnt + ce
          if bcnt >= 32u64 {
            store_le32(tmp_buf, bpos, (bbuf & 4294967295u64) as u32)
            bpos = bpos + 4usize; bbuf = bbuf >> 32u64; bcnt = bcnt - 32u64
          }
        }

        let mut k: usize = 0usize
        while k + 2usize <= lln {
          let b0: usize = (s[loff + k] as usize) & 255usize
          let b1: usize = (s[loff + k + 1usize] as usize) & 255usize
          let cl0: u32 = lit_cl[b0]
          let cl1: u32 = lit_cl[b1]
          bbuf = bbuf | (((cl0 & 65535u32) as u64) << (bcnt & 63u64))
          bcnt = bcnt + ((cl0 >> 16u32) as u64)
          bbuf = bbuf | (((cl1 & 65535u32) as u64) << (bcnt & 63u64))
          bcnt = bcnt + ((cl1 >> 16u32) as u64)
          if bcnt >= 32u64 {
            store_le32(tmp_buf, bpos, (bbuf & 4294967295u64) as u32)
            bpos = bpos + 4usize; bbuf = bbuf >> 32u64; bcnt = bcnt - 32u64
          }
          k = k + 2usize
        }
        if k < lln {
          let b: usize = (s[loff + k] as usize) & 255usize
          let cl0: u32 = lit_cl[b]
          bbuf = bbuf | (((cl0 & 65535u32) as u64) << (bcnt & 63u64))
          bcnt = bcnt + ((cl0 >> 16u32) as u64)
          if bcnt >= 32u64 {
            store_le32(tmp_buf, bpos, (bbuf & 4294967295u64) as u32)
            bpos = bpos + 4usize; bbuf = bbuf >> 32u64; bcnt = bcnt - 32u64
          }
        }

        if cl > 0u32 && csym >= 128usize {
          bbuf = bbuf | ((dist_codes[dc] as u64) << (bcnt & 63u64))
          bcnt = bcnt + (dist_lens[dc] as u64)
          if bcnt >= 32u64 {
            store_le32(tmp_buf, bpos, (bbuf & 4294967295u64) as u32)
            bpos = bpos + 4usize; bbuf = bbuf >> 32u64; bcnt = bcnt - 32u64
          }
          if nb > 0u64 {
            bbuf = bbuf | ((c_dist_ex[i] as u64) << (bcnt & 63u64))
            bcnt = bcnt + nb
            if bcnt >= 32u64 {
              store_le32(tmp_buf, bpos, (bbuf & 4294967295u64) as u32)
              bpos = bpos + 4usize; bbuf = bbuf >> 32u64; bcnt = bcnt - 32u64
            }
          }
        }
      } else {
        bbuf = bbuf | ((cmd_codes[csym] as u64) << (bcnt & 63u64))
        bcnt = bcnt + (cmd_lens[csym] as u64)
        if bcnt >= 32u64 {
          if bpos + 4usize <= tmp_cap { store_le32(tmp_buf, bpos, (bbuf & 4294967295u64) as u32) }
          bpos = bpos + 4usize; bbuf = bbuf >> 32u64; bcnt = bcnt - 32u64
        }
        let ie: u64 = tbl_u8[96usize + ic] as u64
        if ie > 0u64 {
          bbuf = bbuf | (((ll - tbl_u32[32usize + ic]) as u64) << (bcnt & 63u64))
          bcnt = bcnt + ie
          if bcnt >= 32u64 {
            if bpos + 4usize <= tmp_cap { store_le32(tmp_buf, bpos, (bbuf & 4294967295u64) as u32) }
            bpos = bpos + 4usize; bbuf = bbuf >> 32u64; bcnt = bcnt - 32u64
          }
        }
        let ce: u64 = tbl_u8[128usize + cc] as u64
        if ce > 0u64 {
          bbuf = bbuf | (((cl - tbl_u32[64usize + cc]) as u64) << (bcnt & 63u64))
          bcnt = bcnt + ce
          if bcnt >= 32u64 {
            if bpos + 4usize <= tmp_cap { store_le32(tmp_buf, bpos, (bbuf & 4294967295u64) as u32) }
            bpos = bpos + 4usize; bbuf = bbuf >> 32u64; bcnt = bcnt - 32u64
          }
        }
        for k in 0usize..lln {
          let b: usize = (s[loff + k] as usize) & 255usize
          let cl0: u32 = lit_cl[b]
          bbuf = bbuf | (((cl0 & 65535u32) as u64) << (bcnt & 63u64))
          bcnt = bcnt + ((cl0 >> 16u32) as u64)
          if bcnt >= 32u64 {
            if bpos + 4usize <= tmp_cap { store_le32(tmp_buf, bpos, (bbuf & 4294967295u64) as u32) }
            bpos = bpos + 4usize; bbuf = bbuf >> 32u64; bcnt = bcnt - 32u64
          }
        }
        if cl > 0u32 && csym >= 128usize {
          bbuf = bbuf | ((dist_codes[dc] as u64) << (bcnt & 63u64))
          bcnt = bcnt + (dist_lens[dc] as u64)
          if bcnt >= 32u64 {
            if bpos + 4usize <= tmp_cap { store_le32(tmp_buf, bpos, (bbuf & 4294967295u64) as u32) }
            bpos = bpos + 4usize; bbuf = bbuf >> 32u64; bcnt = bcnt - 32u64
          }
          if nb > 0u64 {
            bbuf = bbuf | ((c_dist_ex[i] as u64) << (bcnt & 63u64))
            bcnt = bcnt + nb
            if bcnt >= 32u64 {
              if bpos + 4usize <= tmp_cap { store_le32(tmp_buf, bpos, (bbuf & 4294967295u64) as u32) }
              bpos = bpos + 4usize; bbuf = bbuf >> 32u64; bcnt = bcnt - 32u64
            }
          }
        }
      }
    }

    cbw[0] = bpos as u64
    cbw[1] = bbuf
    cbw[2] = bcnt
    if !standalone {
      // Zero-length metadata meta-block to byte-align
      bw_write(cbw, tmp_buf, 0usize, tmp_cap, 6u32, 6u64)
    }
    bw_flush_byte(cbw, tmp_buf, 0usize, tmp_cap)
    let cpos: usize = cbw[0] as usize

    if cpos < src_len + 6usize && cpos <= dst_cap {
      copy_bytes_fast(dst, dst_off, tmp_buf, 0usize, cpos)
      return cpos
    }

    write_uncomp_metablock(bw, dst, dst_off, dst_cap, src, src_off, src_len, standalone)
    return bw[0] as usize
  }
}

#tile(60, 60)
fn compress_chunks_par(
  src: &[u8], src_len: usize, n_chunks: usize, stride: usize,
  quality: i32, standalone: bool, use_par: bool,
  tbl_u32: &[u32], tbl_u8: &[u8],
  slots: &mut [u8], lens: &mut [usize]
) -> ()
  requires(tbl_u32.len() >= 128usize)
  requires(tbl_u8.len() >= 1536usize)
  requires(src_len <= src.len()) {
  if use_par && n_chunks > 1usize {
    par for c in 0usize..n_chunks {
      region loc {
        let off: usize = c * CHUNK_SIZE
        let mut len: usize = src_len - off
        if len > CHUNK_SIZE { len = CHUNK_SIZE }
        if off + len <= src.len() {
          let head: &mut [i32] = alloc<i32>(32768usize) in loc
          let prev: &mut [i32] = alloc<i32>(len + 1usize) in loc
          let mcmd: usize = (len / 4usize) + 16usize
          let c_lo: &mut [u32] = alloc<u32>(mcmd) in loc
          let c_ll: &mut [u32] = alloc<u32>(mcmd) in loc
          let c_cl: &mut [u32] = alloc<u32>(mcmd) in loc
          let c_cs: &mut [u16] = alloc<u16>(mcmd) in loc
          let c_pk: &mut [u32] = alloc<u32>(mcmd) in loc
          let c_ex: &mut [u32] = alloc<u32>(mcmd) in loc
          let tmp: &mut [u8] = alloc<u8>(stride) in loc
          let tmp_scratch: &mut [u8] = alloc<u8>(stride) in loc
          if len <= prev.len() && stride <= tmp_scratch.len() {
            let clen: usize = brotli_compress_chunk_core(
              src, off, len, tmp, 0usize, stride, quality, standalone,
              tbl_u32, tbl_u8, head, prev, c_lo, c_ll, c_cl, c_cs, c_pk, c_ex,
              tmp_scratch, stride
            )
            let base: usize = c * stride
            for k in 0usize..stride {
              if k >= clen { break }
              slots[base + k] = tmp[k]
            }
            lens[c] = clen
          }
        }
      }
    }
  } else {
    region loc {
      let head: &mut [i32] = alloc<i32>(32768usize) in loc
      let prev: &mut [i32] = alloc<i32>(CHUNK_SIZE + 1usize) in loc
      let mcmd: usize = (CHUNK_SIZE / 4usize) + 16usize
      let c_lo: &mut [u32] = alloc<u32>(mcmd) in loc
      let c_ll: &mut [u32] = alloc<u32>(mcmd) in loc
      let c_cl: &mut [u32] = alloc<u32>(mcmd) in loc
      let c_cs: &mut [u16] = alloc<u16>(mcmd) in loc
      let c_pk: &mut [u32] = alloc<u32>(mcmd) in loc
      let c_ex: &mut [u32] = alloc<u32>(mcmd) in loc
      let tmp2: &mut [u8] = alloc<u8>(stride) in loc
      for c in 0usize..n_chunks {
        let off: usize = c * CHUNK_SIZE
        let mut len: usize = src_len - off
        if len > CHUNK_SIZE { len = CHUNK_SIZE }
        let base: usize = c * stride
        if off + len <= src.len() && len <= prev.len() {
          lens[c] = brotli_compress_chunk_core(
            src, off, len, slots, base, stride, quality, standalone,
            tbl_u32, tbl_u8, head, prev, c_lo, c_ll, c_cl, c_cs, c_pk, c_ex,
            tmp2, stride
          )
        }
      }
    }
  }
}

#tile(60, 60)
fn decompress_chunks_par(
  slots: &[u8], lens: &[usize], n_chunks: usize, stride: usize, data_len: usize,
  use_par: bool, dict: &[u8], dict_ready: bool,
  tbl_u32: &[u32], tbl_u8: &[u8],
  dec_out: &mut [u8], status: &mut [i64]
) -> ()
  requires(tbl_u32.len() >= 128usize)
  requires(tbl_u8.len() >= 1536usize) {
  if use_par && n_chunks > 1usize {
    par for c in 0usize..n_chunks {
      region loc {
        let off: usize = c * CHUNK_SIZE
        let mut exp_len: usize = data_len - off
        if exp_len > CHUNK_SIZE { exp_len = CHUNK_SIZE }
        let tmp: &mut [u8] = alloc<u8>(exp_len + 1usize) in loc
        let meta: &mut [u32] = alloc<u32>(5usize) in loc
        let got: i64 = brotli_decode_mem(
          slots, c * stride, lens[c], tmp, 0usize, exp_len, exp_len,
          true, dict, dict_ready, tbl_u32, tbl_u8, meta
        )
        if got == (exp_len as i64) {
          for k in 0usize..CHUNK_SIZE {
            if k >= exp_len { break }
            dec_out[off + k] = tmp[k]
          }
          status[c] = got
        } else {
          status[c] = -1i64
        }
      }
    }
  } else {
    region loc {
      let meta: &mut [u32] = alloc<u32>(5usize) in loc
      for c in 0usize..n_chunks {
        let off: usize = c * CHUNK_SIZE
        let mut exp_len: usize = data_len - off
        if exp_len > CHUNK_SIZE { exp_len = CHUNK_SIZE }
        let got: i64 = brotli_decode_mem(
          slots, c * stride, lens[c], dec_out, off, exp_len, exp_len,
          true, dict, dict_ready, tbl_u32, tbl_u8, meta
        )
        status[c] = if got == (exp_len as i64) { got } else { -1i64 }
      }
    }
  }
}

fn brotli_compress_stream_mem(
  src: &[u8], src_len: usize, out: &mut [u8], out_cap: usize,
  quality: i32, use_par: bool, tbl_u32: &[u32], tbl_u8: &[u8]
) -> usize
  requires(tbl_u32.len() >= 128usize)
  requires(tbl_u8.len() >= 1536usize)
  requires(src_len <= src.len()) {
  if src_len <= CHUNK_SIZE {
    region sr {
      let head: &mut [i32] = alloc<i32>(32768usize) in sr
      let prev: &mut [i32] = alloc<i32>(src_len + 16usize) in sr
      let mcmd: usize = (src_len / 4usize) + 16usize
      let c_lo: &mut [u32] = alloc<u32>(mcmd) in sr
      let c_ll: &mut [u32] = alloc<u32>(mcmd) in sr
      let c_cl: &mut [u32] = alloc<u32>(mcmd) in sr
      let c_cs: &mut [u16] = alloc<u16>(mcmd) in sr
      let c_pk: &mut [u32] = alloc<u32>(mcmd) in sr
      let c_ex: &mut [u32] = alloc<u32>(mcmd) in sr
      let tmp_cap: usize = src_len + (src_len / 8usize) + 4096usize
      let tmp: &mut [u8] = alloc<u8>(tmp_cap) in sr
      if (0usize + src_len) > src.len() || src_len > prev.len() { return 0usize }
      return brotli_compress_chunk_core(
        src, 0usize, src_len, out, 0usize, out_cap, quality, true,
        tbl_u32, tbl_u8, head, prev, c_lo, c_ll, c_cl, c_cs, c_pk, c_ex, tmp, tmp_cap
      )
    }
  }

  region mr {
    let n_chunks: usize = (src_len + CHUNK_SIZE - 1usize) / CHUNK_SIZE
    let stride: usize = CHUNK_SIZE + (CHUNK_SIZE / 8usize) + 4096usize
    let slots: &mut [u8] = alloc<u8>(n_chunks * stride) in mr
    let lens: &mut [usize] = alloc<usize>(n_chunks) in mr
    compress_chunks_par(src, src_len, n_chunks, stride, quality, false, use_par, tbl_u32, tbl_u8, slots, lens)
    out[0] = 103u8 // 0x67
    out[1] = 0u8
    let mut p: usize = 2usize
    for c in 0usize..n_chunks {
      copy_bytes_fast(out, p, slots, c * stride, lens[c])
      p = p + lens[c]
    }
    out[p] = 3u8 // ISLAST=1, ISLASTEMPTY=1
    return p + 1usize
  }
}

// ============================================================================
// POSIX FD I/O, String / ANSI Formatting, Base64, Corpus Generator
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

fn b_hex64(out: &mut [u8], pos: usize, cap: usize, v: u64) -> usize {
  let mut p: usize = pos
  let mut sh: u64 = 60u64
  for _i in 0usize..16usize {
    let nib: u64 = (v >> sh) & 15u64
    let ch: u8 = if nib < 10u64 { (48u64 + nib) as u8 } else { (87u64 + nib) as u8 }
    p = b_u8(out, p, cap, ch)
    if sh >= 4u64 { sh = sh - 4u64 }
  }
  return p
}

fn b_fixed2(out: &mut [u8], pos: usize, cap: usize, v_x100: u64) -> usize {
  let mut p: usize = b_u64(out, pos, cap, v_x100 / 100u64)
  let frac: u64 = v_x100 % 100u64
  p = b_u8(out, p, cap, 46u8)
  p = b_u8(out, p, cap, (48u64 + (frac / 10u64)) as u8)
  return b_u8(out, p, cap, (48u64 + (frac % 10u64)) as u8)
}

fn b_fixed3(out: &mut [u8], pos: usize, cap: usize, v_x1000: u64) -> usize {
  let mut p: usize = b_u64(out, pos, cap, v_x1000 / 1000u64)
  let frac: u64 = v_x1000 % 1000u64
  p = b_u8(out, p, cap, 46u8)
  p = b_u8(out, p, cap, (48u64 + (frac / 100u64)) as u8)
  p = b_u8(out, p, cap, (48u64 + ((frac / 10u64) % 10u64)) as u8)
  return b_u8(out, p, cap, (48u64 + (frac % 10u64)) as u8)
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
  p = b_str(out, p, cap, "phase_brotli")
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
  return b_str(out, p, cap, "]\n")
}

fn write_all_fd(fd: i32, buf: &[u8], off: usize, len: usize) -> bool {
  if off > buf.len() || len > buf.len() - off { print_str_fd(2i32, "phase_brotli error: write slice out of bounds\n"); return false }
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
    v = v * 10u64 + ((ch - 48u8) as u64)
  }
  ok_out[0] = true
  return v
}

fn has_no_color_env() -> bool {
  return env_is_nonempty("NO_COLOR")
}

fn open_read_file(path: &[u8], plen: usize) -> i32 {
  if plen == 0usize || plen > path.len() { print_str_fd(2i32, "phase_brotli error: invalid input path\n"); return -1i32 }
  return open_ro(&path[0usize..plen])
}

fn open_write_file(path: &[u8], plen: usize) -> i32 {
  if plen == 0usize || plen > path.len() { print_str_fd(2i32, "phase_brotli error: invalid output path\n"); return -1i32 }
  return creat_file(&path[0usize..plen], 420i32) // 0644
}

fn read_fd_exact(fd: i32, buf: &mut [u8], len: usize) -> i64 {
  if len > buf.len() { print_str_fd(2i32, "phase_brotli error: read length exceeds buffer\n"); return -1i64 }
  let mut got: usize = 0usize
  while got < len {
    let n: i64 = read_fd_range(fd, &mut buf[got..len], len - got)
    if n < 0i64 { return -1i64 }
    if n == 0i64 { break }
    got = got + (n as usize)
  }
  return got as i64
}

fn base64_decode_buf(src: &[u8], slen: usize, out: &mut [u8], cap: usize) -> usize {
  region b64r {
    let lut: &mut [i32] = alloc<i32>(256usize) in b64r
    for i in 0usize..256usize { lut[i] = -1i32 }
    for i in 0usize..26usize {
      lut[65usize + i] = i as i32
      lut[97usize + i] = (26usize + i) as i32
    }
    for i in 0usize..10usize { lut[48usize + i] = (52usize + i) as i32 }
    lut[43usize] = 62i32
    lut[47usize] = 63i32

    let mut acc: u32 = 0u32
    let mut bits: u32 = 0u32
    let mut opos: usize = 0usize
    for i in 0usize..slen {
      let c: u8 = src[i]
      if c == 61u8 || c == 10u8 || c == 13u8 || c == 32u8 { continue }
      let v: i32 = lut[c as usize]
      if v < 0i32 { return 0usize }
      acc = (acc << 6u32) | (v as u32)
      bits = bits + 6u32
      if bits >= 8u32 {
        bits = bits - 8u32
        if opos < cap {
          out[opos] = ((acc >> bits) & 255u32) as u8
        }
        opos = opos + 1usize
      }
    }
    return opos
  }
}

fn generate_structured_corpus(buf: &mut [u8], len: usize) -> () {
  region gr {
    let t0: &mut [u8] = alloc<u8>(256usize) in gr
    let t1: &mut [u8] = alloc<u8>(256usize) in gr
    let t2: &mut [u8] = alloc<u8>(256usize) in gr
    let t3: &mut [u8] = alloc<u8>(256usize) in gr
    let l0: usize = b_str(t0, 0usize, 256usize, "{\"service\":\"phase-edge-gateway\",\"region\":\"us-west-2\",\"status\":200,\"latency_us\":142,\"cache\":\"HIT\",\"protocol\":\"h2\",\"encoding\":\"br\",\"route\":\"/api/v2/telemetry/ingest\",\"ok\":true}\n")
    let l1: usize = b_str(t1, 0usize, 256usize, "2026-12-25T12:00:00Z INFO worker=14 span=7f9a2c41 bytes_in=524288 bytes_out=118402 codec=rfc7932_brotli window_bits=20 ring_hits=41820 status=verified\n")
    let l2: usize = b_str(t2, 0usize, 256usize, "fn brotli_decode_block(src: &[u8], dst: &mut [u8], mlen: usize) -> i64 { let mut pos: usize = 0usize; while pos < mlen { pos = pos + 1usize } return pos as i64 }\n")
    let l3: usize = b_str(t3, 0usize, 256usize, "<article class=\"entry\" data-codec=\"brotli\"><h2>RFC 7932 Compressed Data Format</h2><p>Canonical prefix Huffman codes, context modeling, and LZ77 backward references with 4-entry distance ring buffer.</p></article>\n")
    let hex: &mut [u8] = alloc<u8>(16usize) in gr
    let _hl: usize = b_str(hex, 0usize, 16usize, "0123456789abcdef")

    let mut rng: u64 = 0x9E3779B97F4A7C15u64
    let mut pos: usize = 0usize
    let mut rec: u32 = 0u32
    while pos < len {
      let rem: usize = len - pos
      let kind: u32 = rec & 3u32
      let mut copy_n: usize = 0usize
      if kind == 0u32 {
        copy_n = if l0 < rem { l0 } else { rem }
        copy_bytes_fast(buf, pos, t0, 0usize, copy_n)
      } else if kind == 1u32 {
        copy_n = if l1 < rem { l1 } else { rem }
        copy_bytes_fast(buf, pos, t1, 0usize, copy_n)
      } else if kind == 2u32 {
        copy_n = if l2 < rem { l2 } else { rem }
        copy_bytes_fast(buf, pos, t2, 0usize, copy_n)
      } else {
        copy_n = if l3 < rem { l3 } else { rem }
        copy_bytes_fast(buf, pos, t3, 0usize, copy_n)
      }
      rng = rng ^ (rng << 13u64)
      rng = rng ^ (rng >> 7u64)
      rng = rng ^ (rng << 17u64)
      if copy_n > 40usize {
        buf[pos + 18usize] = hex[(rng & 15u64) as usize]
        buf[pos + 19usize] = hex[((rng >> 4u64) & 15u64) as usize]
        buf[pos + 24usize] = (48u32 + ((rec >> 3u32) % 10u32)) as u8
        buf[pos + 25usize] = (48u32 + (rec % 10u32)) as u8
        buf[pos + 33usize] = hex[((rng >> 8u64) & 15u64) as usize]
        buf[pos + 34usize] = hex[((rng >> 12u64) & 15u64) as usize]
      }
      pos = pos + copy_n
      rec = rec + 1u32
    }
  }
}

// ============================================================================
// RFC 7932 Specification Table Initializers & Self-Bootstrapping Static Dict
// ============================================================================

fn hex_nib(ch: u8) -> u8 {
  if ch >= 48u8 && ch <= 57u8 { return ch - 48u8 }
  if ch >= 97u8 && ch <= 102u8 { return ch - 87u8 }
  return ch - 55u8
}

fn decode_hex_into(dst: &mut [u8], pos0: usize, s: str) -> usize {
  let n: usize = s.len()
  let mut p: usize = pos0
  let mut i: usize = 0usize
  while i + 1usize < n {
    let hi: u8 = hex_nib(str_byte(s, i))
    let lo: u8 = hex_nib(str_byte(s, i + 1usize))
    dst[p] = (hi << 4u8) | lo
    p = p + 1usize
    i = i + 2usize
  }
  return p
}

fn init_tbl_u32_a(t: &mut [u32]) -> ()
  requires(t.len() >= 128usize)
{
  t[0usize] = 1u32
  t[1usize] = 5u32
  t[2usize] = 9u32
  t[3usize] = 13u32
  t[4usize] = 17u32
  t[5usize] = 25u32
  t[6usize] = 33u32
  t[7usize] = 41u32
  t[8usize] = 49u32
  t[9usize] = 65u32
  t[10usize] = 81u32
  t[11usize] = 97u32
  t[12usize] = 113u32
  t[13usize] = 145u32
  t[14usize] = 177u32
  t[15usize] = 209u32
  t[16usize] = 241u32
  t[17usize] = 305u32
  t[18usize] = 369u32
  t[19usize] = 497u32
  t[20usize] = 753u32
  t[21usize] = 1265u32
  t[22usize] = 2289u32
  t[23usize] = 4337u32
  t[24usize] = 8433u32
  t[25usize] = 16625u32
}

fn init_tbl_u32_b(t: &mut [u32]) -> ()
  requires(t.len() >= 128usize)
{
  t[32usize] = 0u32
  t[33usize] = 1u32
  t[34usize] = 2u32
  t[35usize] = 3u32
  t[36usize] = 4u32
  t[37usize] = 5u32
  t[38usize] = 6u32
  t[39usize] = 8u32
  t[40usize] = 10u32
  t[41usize] = 14u32
  t[42usize] = 18u32
  t[43usize] = 26u32
  t[44usize] = 34u32
  t[45usize] = 50u32
  t[46usize] = 66u32
  t[47usize] = 98u32
  t[48usize] = 130u32
  t[49usize] = 194u32
  t[50usize] = 322u32
  t[51usize] = 578u32
  t[52usize] = 1090u32
  t[53usize] = 2114u32
  t[54usize] = 6210u32
  t[55usize] = 22594u32
}

fn init_tbl_u32_c(t: &mut [u32]) -> ()
  requires(t.len() >= 128usize)
{
  t[64usize] = 2u32
  t[65usize] = 3u32
  t[66usize] = 4u32
  t[67usize] = 5u32
  t[68usize] = 6u32
  t[69usize] = 7u32
  t[70usize] = 8u32
  t[71usize] = 9u32
  t[72usize] = 10u32
  t[73usize] = 12u32
  t[74usize] = 14u32
  t[75usize] = 18u32
  t[76usize] = 22u32
  t[77usize] = 30u32
  t[78usize] = 38u32
  t[79usize] = 54u32
  t[80usize] = 70u32
  t[81usize] = 102u32
  t[82usize] = 134u32
  t[83usize] = 198u32
  t[84usize] = 326u32
  t[85usize] = 582u32
  t[86usize] = 1094u32
  t[87usize] = 2118u32
}

fn init_tbl_u32_d(t: &mut [u32]) -> ()
  requires(t.len() >= 128usize)
{
  t[96usize] = 0u32
  t[97usize] = 0u32
  t[98usize] = 0u32
  t[99usize] = 0u32
  t[100usize] = 0u32
  t[101usize] = 4096u32
  t[102usize] = 9216u32
  t[103usize] = 21504u32
  t[104usize] = 35840u32
  t[105usize] = 44032u32
  t[106usize] = 53248u32
  t[107usize] = 63488u32
  t[108usize] = 74752u32
  t[109usize] = 87040u32
  t[110usize] = 93696u32
  t[111usize] = 100864u32
  t[112usize] = 104704u32
  t[113usize] = 106752u32
  t[114usize] = 108928u32
  t[115usize] = 113536u32
  t[116usize] = 115968u32
  t[117usize] = 118528u32
  t[118usize] = 119872u32
  t[119usize] = 121280u32
  t[120usize] = 122016u32
}

fn init_tbl_u8_misc1(t: &mut [u8]) -> () {
  let mut p: usize = 0usize
  p = decode_hex_into(t, p, "0102030400051106100708090a0b0c0d0e0f")
}

fn init_tbl_u8_misc2(t: &mut [u8]) -> () {
  let mut p: usize = 32usize
  p = decode_hex_into(t, p, "02020203020202040202020302020204000403020004030100040302000403050202020203030303040404040505050506060708090a0b0c0d18")
}

fn init_tbl_u8_misc3(t: &mut [u8]) -> () {
  let mut p: usize = 96usize
  p = decode_hex_into(t, p, "00000000000001010202030304040505060708090a0c0e18")
}

fn init_tbl_u8_misc4(t: &mut [u8]) -> () {
  let mut p: usize = 128usize
  p = decode_hex_into(t, p, "000000000000000001010202030304040505060708090a18")
}

fn init_tbl_u8_misc5(t: &mut [u8]) -> () {
  let mut p: usize = 160usize
  p = decode_hex_into(t, p, "0000000008080010081010")
}

fn init_tbl_u8_misc6(t: &mut [u8]) -> () {
  let mut p: usize = 176usize
  p = decode_hex_into(t, p, "0008000800081000100810")
}

fn init_tbl_u8_misc7(t: &mut [u8]) -> () {
  let mut p: usize = 192usize
  p = decode_hex_into(t, p, "000000000a0a0b0b0a0a0a0a0a090908070708070706060505")
}

fn init_tbl_u8_utf8_p1(t: &mut [u8]) -> () {
  let mut p: usize = 256usize
  p = decode_hex_into(t, p, "0000000000000000000404000004000000000000000000000000000000000000080c100c0c140c10181c0c0c200c240c2c2c2c2c2c2c2c2c2c2c202018281c0c")
  p = decode_hex_into(t, p, "0c3034343430343434303434343434303434343434303434343434180c1c0c0c0c383c3c3c383c3c3c383c3c3c3c3c383c3c3c3c3c383c3c3c3c3c180c1c0c00")
  p = decode_hex_into(t, p, "00010001000100010001000100010001000100010001000100010001000100010001000100010001000100010001000100010001000100010001000100010001")
  p = decode_hex_into(t, p, "02030203020302030203020302030203020302030203020302030203020302030203020302030203020302030203020302030203020302030203020302030203")
}

fn init_tbl_u8_utf8_p2(t: &mut [u8]) -> () {
  let mut p: usize = 512usize
  p = decode_hex_into(t, p, "00000000000000000000000000000000000000000000000000000000000000000001010101010101010101010101010102020202020202020202010101010101")
  p = decode_hex_into(t, p, "01020202020202020202020202020202020202020202020202020201010101010103030303030303030303030303030303030303030303030303030101010100")
  p = decode_hex_into(t, p, "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000")
  p = decode_hex_into(t, p, "00000000000000000000000000000000000000000000000000000000000000000202020202020202020202020202020202020202020202020202020202020202")
}

fn init_tbl_u8_ps(t: &mut [u8]) -> () {
  let mut p: usize = 768usize
  p = decode_hex_into(t, p, "0020002c2000206f66207468652000206f6620007320002e0020616e64200020696e2000220020746f2000223e000a002e20005d0020666f7220002061200020")
  p = decode_hex_into(t, p, "7468617420002700207769746820002066726f6d2000206279200028002e205468652000206f6e200020617320002069732000696e6720000a09003a00656420")
  p = decode_hex_into(t, p, "003d220020617420006c7920002c003d27002e636f6d2f002e20546869732000206e6f74200065722000616c200066756c200069766520006c65737320006573")
  p = decode_hex_into(t, p, "742000697a652000c2a0006f75732000")
}

fn init_tbl_u8_tr(t: &mut [u8]) -> () {
  let mut p: usize = 1024usize
  p = decode_hex_into(t, p, "000000000001010001000c00000a0100000901000014000100000f000a00000019000d00000100030001000003010a0100001f0000260c000100002400001700")
  p = decode_hex_into(t, p, "002b00002e000300000033000035000e0000020000003b00003f010a00000030170000010003000f0000004800004600004f0000560010000011000900000004")
  p = decode_hex_into(t, p, "0000005d000b0000006400006900006e00070000017300007800007b01003000007d00140000120000060000005b000a0300080000008400008909000f000500")
  p = decode_hex_into(t, p, "000900010a03000a2417005b000b01000a2b000081010017920000090006000a4600009800008d170001000a5b000a170000a00100810000a6010b010000aa01")
  p = decode_hex_into(t, p, "0b0000008f000b24000a3001005b0000ae010a300000b30000b8000b460000be010a17000b2b01008f000a8d0000c3000b17c8000001008d000a81000b810000")
  p = decode_hex_into(t, p, "cb000b03000a8f010a8d010b81010b03000b8d000b5b000b30010b17000b8f010b30010a81010b8f010a8f")
}

fn init_rfc7932_tables(tbl_u32: &mut [u32], tbl_u8: &mut [u8]) -> ()
  requires(tbl_u32.len() >= 128usize)
  requires(tbl_u8.len() >= 1536usize)
{
  for i in 0usize..128usize { tbl_u32[i] = 0u32 }
  for i in 0usize..1536usize { tbl_u8[i] = 0u8 }
  init_tbl_u32_a(tbl_u32)
  init_tbl_u32_b(tbl_u32)
  init_tbl_u32_c(tbl_u32)
  init_tbl_u32_d(tbl_u32)
  init_tbl_u8_misc1(tbl_u8)
  init_tbl_u8_misc2(tbl_u8)
  init_tbl_u8_misc3(tbl_u8)
  init_tbl_u8_misc4(tbl_u8)
  init_tbl_u8_misc5(tbl_u8)
  init_tbl_u8_misc6(tbl_u8)
  init_tbl_u8_misc7(tbl_u8)
  init_tbl_u8_utf8_p1(tbl_u8)
  init_tbl_u8_utf8_p2(tbl_u8)
  init_tbl_u8_ps(tbl_u8)
  init_tbl_u8_tr(tbl_u8)
}

fn load_dict_b64_p0(out: &mut [u8], pos0: usize, cap: usize) -> usize {
  let mut p: usize = pos0
  p = b_str(out, p, cap, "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")
  return p
}

fn load_dict_b64_p1(out: &mut [u8], pos0: usize, cap: usize) -> usize {
  let mut p: usize = pos0
  p = b_str(out, p, cap, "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")
  return p
}

fn load_dict_b64_p2(out: &mut [u8], pos0: usize, cap: usize) -> usize {
  let mut p: usize = pos0
  p = b_str(out, p, cap, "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")
  return p
}

fn load_dict_b64_p3(out: &mut [u8], pos0: usize, cap: usize) -> usize {
  let mut p: usize = pos0
  p = b_str(out, p, cap, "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")
  return p
}

fn load_dict_b64_p4(out: &mut [u8], pos0: usize, cap: usize) -> usize {
  let mut p: usize = pos0
  p = b_str(out, p, cap, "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")
  return p
}

fn load_dict_b64_p5(out: &mut [u8], pos0: usize, cap: usize) -> usize {
  let mut p: usize = pos0
  p = b_str(out, p, cap, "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")
  return p
}

fn load_dict_b64_p6(out: &mut [u8], pos0: usize, cap: usize) -> usize {
  let mut p: usize = pos0
  p = b_str(out, p, cap, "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")
  return p
}

fn load_dict_b64_p7(out: &mut [u8], pos0: usize, cap: usize) -> usize {
  let mut p: usize = pos0
  p = b_str(out, p, cap, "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")
  return p
}

fn load_static_dict_b64(out: &mut [u8], cap: usize) -> usize {
  let mut p: usize = 0usize
  p = load_dict_b64_p0(out, p, cap)
  p = load_dict_b64_p1(out, p, cap)
  p = load_dict_b64_p2(out, p, cap)
  p = load_dict_b64_p3(out, p, cap)
  p = load_dict_b64_p4(out, p, cap)
  p = load_dict_b64_p5(out, p, cap)
  p = load_dict_b64_p6(out, p, cap)
  p = load_dict_b64_p7(out, p, cap)
  return p
}

fn init_static_dict(dict: &mut [u8], tbl_u32: &[u32], tbl_u8: &[u8]) -> bool
  requires(tbl_u32.len() >= 128usize)
  requires(tbl_u8.len() >= 1536usize) {
  region dsr {
    let b64: &mut [u8] = alloc<u8>(84000usize) in dsr
    let b64_len: usize = load_static_dict_b64(b64, 84000usize)
    let br_buf: &mut [u8] = alloc<u8>(64000usize) in dsr
    let br_len: usize = base64_decode_buf(b64, b64_len, br_buf, 64000usize)
    let meta: &mut [u32] = alloc<u32>(5usize) in dsr
    let dummy: &mut [u8] = alloc<u8>(1usize) in dsr
    let got: i64 = brotli_decode_mem(
      br_buf, 0usize, br_len, dict, 0usize, STATIC_DICT_SIZE, STATIC_DICT_SIZE,
      false, dummy, false, tbl_u32, tbl_u8, meta
    )
    return got == (STATIC_DICT_SIZE as i64)
  }
}

// ============================================================================
// 24-Case Built-In Selftest (Matches brotli_ref.cpp Exact Digest!)
// ============================================================================

fn st_check_rt(
  raw: &[u8], raw_len: usize, quality: i32, use_par: bool,
  dict: &[u8], dict_ready: bool, tbl_u32: &[u32], tbl_u8: &[u8],
  dig_st: &mut [u64]
) -> bool
  requires(tbl_u32.len() >= 128usize)
  requires(tbl_u8.len() >= 1536usize)
  requires(raw_len <= raw.len()) {
  region sr {
    let ccap: usize = raw_len + (raw_len / 4usize) + 16384usize
    let comp: &mut [u8] = alloc<u8>(ccap) in sr
    if raw_len > raw.len() { return false }
    let clen: usize = brotli_compress_stream_mem(raw, raw_len, comp, ccap, quality, use_par, tbl_u32, tbl_u8)
    let dec: &mut [u8] = alloc<u8>(raw_len + 16usize) in sr
    let meta: &mut [u32] = alloc<u32>(5usize) in sr
    let dlen: i64 = brotli_decode_mem(
      comp, 0usize, clen, dec, 0usize, raw_len + 16usize, DEFAULT_MAX_OUT,
      true, dict, dict_ready, tbl_u32, tbl_u8, meta
    )
    if dlen != (raw_len as i64) { return false }
    if !bytes_eq(raw, 0usize, dec, 0usize, raw_len) { return false }
    let h: u64 = fnv1a64(dec, 0usize, raw_len) ^ (raw_len as u64)
    dig_st[0] = wrapping_mul(dig_st[0] ^ h, 1099511628211u64)
    return true
  }
}

fn st_check_reject(
  bad: &[u8], bad_len: usize, cap: usize, case_num: u64,
  dict: &[u8], dict_ready: bool, tbl_u32: &[u32], tbl_u8: &[u8],
  dig_st: &mut [u64]
) -> bool
  requires(tbl_u32.len() >= 128usize)
  requires(tbl_u8.len() >= 1536usize) {
  region sr {
    let dcap: usize = if cap < 65536usize { cap + 16usize } else { 65536usize }
    let dec: &mut [u8] = alloc<u8>(dcap) in sr
    let meta: &mut [u32] = alloc<u32>(5usize) in sr
    let dlen: i64 = brotli_decode_mem(
      bad, 0usize, bad_len, dec, 0usize, dcap, cap,
      true, dict, dict_ready, tbl_u32, tbl_u8, meta
    )
    if dlen >= 0i64 { return false }
    let v: u64 = wrapping_mul(case_num, 0x9E3779B97F4A7C15u64)
    dig_st[0] = wrapping_mul(dig_st[0] ^ v, 1099511628211u64)
    return true
  }
}

fn cmd_selftest(color: bool, dict: &[u8], dict_ready: bool, tbl_u32: &[u32], tbl_u8: &[u8]) -> i32
  requires(tbl_u32.len() >= 128usize)
  requires(tbl_u8.len() >= 1536usize) {
  region str_r {
    let dig: &mut [u64] = alloc<u64>(1usize) in str_r
    dig[0] = 14695981039346656037u64
    let mut passed: u64 = 0u64
    let total: u64 = 24u64

    // 1. Empty
    let e0: &mut [u8] = alloc<u8>(1usize) in str_r
    if st_check_rt(e0, 0usize, 4i32, false, dict, dict_ready, tbl_u32, tbl_u8, dig) { passed = passed + 1u64 }

    // 2. 1-byte
    e0[0] = 65u8
    if st_check_rt(e0, 1usize, 4i32, false, dict, dict_ready, tbl_u32, tbl_u8, dig) { passed = passed + 1u64 }

    // 3. All-zero 64 KiB
    let z64: &mut [u8] = alloc<u8>(65536usize) in str_r
    fill_bytes_fast(z64, 0usize, 0u8, 65536usize)
    if st_check_rt(z64, 65536usize, 4i32, false, dict, dict_ready, tbl_u32, tbl_u8, dig) { passed = passed + 1u64 }

    // 4. Random 32 KiB
    let rnd: &mut [u8] = alloc<u8>(32768usize) in str_r
    let mut s: u64 = 0x123456789ABCDEF0u64
    for i in 0usize..32768usize {
      s = s ^ (s << 13u64); s = s ^ (s >> 7u64); s = s ^ (s << 17u64)
      rnd[i] = (s & 255u64) as u8
    }
    if st_check_rt(rnd, 32768usize, 4i32, false, dict, dict_ready, tbl_u32, tbl_u8, dig) { passed = passed + 1u64 }

    // 5. Repetitive LZ77
    let rep: &mut [u8] = alloc<u8>(20000usize) in str_r
    let mut rp: usize = 0usize
    for _i in 0usize..400usize {
      rp = b_str(rep, rp, 20000usize, "BROTLI_RFC7932_LZ77_MATCH_PATTERN_0123456789\n")
    }
    if rp <= rep.len() { if st_check_rt(rep, rp, 4i32, false, dict, dict_ready, tbl_u32, tbl_u8, dig) { passed = passed + 1u64 } }

    // 6. Prose
    let prb: &mut [u8] = alloc<u8>(16384usize) in str_r
    let mut pp: usize = 0usize
    for _i in 0usize..80usize {
      pp = b_str(prb, pp, 16384usize, "The quick brown fox jumps over the lazy dog in the afternoon. Brotli combines LZ77 backward references with canonical prefix Huffman codes.\n")
    }
    if pp <= prb.len() { if st_check_rt(prb, pp, 4i32, false, dict, dict_ready, tbl_u32, tbl_u8, dig) { passed = passed + 1u64 } }

    // 7. Structured JSON 64 KiB
    let js: &mut [u8] = alloc<u8>(65536usize) in str_r
    generate_structured_corpus(js, 65536usize)
    if st_check_rt(js, 65536usize, 4i32, false, dict, dict_ready, tbl_u32, tbl_u8, dig) { passed = passed + 1u64 }

    // 8. Source code q=6
    let cd: &mut [u8] = alloc<u8>(16384usize) in str_r
    let mut cp: usize = 0usize
    for _i in 0usize..120usize {
      cp = b_str(cd, cp, 16384usize, "fn decode_huffman(bits: u64, table: &[u32]) -> u32 { return table[(bits & 255u64) as usize] }\n")
    }
    if cp <= cd.len() { if st_check_rt(cd, cp, 6i32, false, dict, dict_ready, tbl_u32, tbl_u8, dig) { passed = passed + 1u64 } }

    // 9 & 10. Multi-meta-block 1.2 MiB (1c & 15c)
    let big: &mut [u8] = alloc<u8>(1200000usize) in str_r
    generate_structured_corpus(big, 1200000usize)
    if st_check_rt(big, 1200000usize, 4i32, false, dict, dict_ready, tbl_u32, tbl_u8, dig) { passed = passed + 1u64 }
    if st_check_rt(big, 1200000usize, 4i32, true, dict, dict_ready, tbl_u32, tbl_u8, dig) { passed = passed + 1u64 }

    // 11. Distance ring buffer
    let rbi: &mut [u8] = alloc<u8>(8192usize) in str_r
    let mut rbp: usize = 0usize
    for _r in 0usize..150usize {
      for k in 0usize..17usize { rbi[rbp] = (65usize + (k % 17usize)) as u8; rbp = rbp + 1usize }
      for k in 0usize..29usize { rbi[rbp] = (97usize + (k % 23usize)) as u8; rbp = rbp + 1usize }
    }
    if rbp <= rbi.len() { if st_check_rt(rbi, rbp, 4i32, false, dict, dict_ready, tbl_u32, tbl_u8, dig) { passed = passed + 1u64 } }

    // 12. Quality 0 uncompressed
    let q0: &mut [u8] = alloc<u8>(32usize) in str_r
    let q0l: usize = b_str(q0, 0usize, 32usize, "Hello Brotli!")
    if q0l <= q0.len() { if st_check_rt(q0, q0l, 0i32, false, dict, dict_ready, tbl_u32, tbl_u8, dig) { passed = passed + 1u64 } }

    // 13. Quality 1 fast LZ77
    let q1: &mut [u8] = alloc<u8>(32768usize) in str_r
    generate_structured_corpus(q1, 32768usize)
    if st_check_rt(q1, 32768usize, 1i32, false, dict, dict_ready, tbl_u32, tbl_u8, dig) { passed = passed + 1u64 }

    // 14. Static dictionary self-bootstrap check
    if dict_ready && fnv1a64(dict, 0usize, STATIC_DICT_SIZE) != 0u64 {
      dig[0] = wrapping_mul(dig[0] ^ (STATIC_DICT_SIZE as u64), 1099511628211u64)
      passed = passed + 1u64
    }

    // 15..24 Negative controls
    let bad: &mut [u8] = alloc<u8>(32usize) in str_r
    // 15. Empty stream
    if st_check_reject(bad, 0usize, DEFAULT_MAX_OUT, 15u64, dict, dict_ready, tbl_u32, tbl_u8, dig) { passed = passed + 1u64 }
    // 16. Invalid WBITS
    bad[0] = 17u8; bad[1] = 0u8; bad[2] = 0u8
    if st_check_reject(bad, 3usize, DEFAULT_MAX_OUT, 16u64, dict, dict_ready, tbl_u32, tbl_u8, dig) { passed = passed + 1u64 }
    // 17. Truncated header
    bad[0] = 7u8
    if st_check_reject(bad, 1usize, DEFAULT_MAX_OUT, 17u64, dict, dict_ready, tbl_u32, tbl_u8, dig) { passed = passed + 1u64 }
    // 18. Trailing garbage
    bad[0] = 6u8; bad[1] = 255u8
    if st_check_reject(bad, 2usize, DEFAULT_MAX_OUT, 18u64, dict, dict_ready, tbl_u32, tbl_u8, dig) { passed = passed + 1u64 }
    // 19. Non-zero padding bits
    bad[0] = 134u8
    if st_check_reject(bad, 1usize, DEFAULT_MAX_OUT, 19u64, dict, dict_ready, tbl_u32, tbl_u8, dig) { passed = passed + 1u64 }
    // 20. Exuberant MLEN nibble
    bad[0] = 10u8; bad[1] = 0u8; bad[2] = 0u8; bad[3] = 0u8
    if st_check_reject(bad, 4usize, DEFAULT_MAX_OUT, 20u64, dict, dict_ready, tbl_u32, tbl_u8, dig) { passed = passed + 1u64 }
    // 21. Oversubscribed / bad complex Huffman
    bad[0] = 11u8; bad[1] = 0u8; bad[2] = 128u8; bad[3] = 0u8; bad[4] = 0u8; bad[5] = 0u8
    if st_check_reject(bad, 6usize, DEFAULT_MAX_OUT, 21u64, dict, dict_ready, tbl_u32, tbl_u8, dig) { passed = passed + 1u64 }
    // 22. Duplicate symbol in simple prefix code
    let bw: &mut [u64] = alloc<u64>(3usize) in str_r
    bw[0] = 0u64; bw[1] = 0u64; bw[2] = 0u64
    bw_write(bw, bad, 0usize, 32usize, 0u32, 1u64)
    bw_write(bw, bad, 0usize, 32usize, 1u32, 1u64)
    bw_write(bw, bad, 0usize, 32usize, 0u32, 1u64)
    bw_write(bw, bad, 0usize, 32usize, 0u32, 2u64)
    bw_write(bw, bad, 0usize, 32usize, 0u32, 16u64)
    bw_write(bw, bad, 0usize, 32usize, 0u32, 13u64)
    bw_write(bw, bad, 0usize, 32usize, 1u32, 2u64)
    bw_write(bw, bad, 0usize, 32usize, 1u32, 2u64)
    bw_write(bw, bad, 0usize, 32usize, 42u32, 8u64)
    bw_write(bw, bad, 0usize, 32usize, 42u32, 8u64)
    bw_flush_byte(bw, bad, 0usize, 32usize)
    if st_check_reject(bad, bw[0] as usize, DEFAULT_MAX_OUT, 22u64, dict, dict_ready, tbl_u32, tbl_u8, dig) { passed = passed + 1u64 }
    // 23. Truncated uncompressed meta-block
    bw[0] = 0u64; bw[1] = 0u64; bw[2] = 0u64
    bw_write(bw, bad, 0usize, 32usize, 0u32, 1u64)
    bw_write(bw, bad, 0usize, 32usize, 0u32, 1u64)
    bw_write(bw, bad, 0usize, 32usize, 0u32, 2u64)
    bw_write(bw, bad, 0usize, 32usize, 100u32, 16u64)
    bw_write(bw, bad, 0usize, 32usize, 1u32, 1u64)
    bw_flush_byte(bw, bad, 0usize, 32usize)
    if st_check_reject(bad, bw[0] as usize, DEFAULT_MAX_OUT, 23u64, dict, dict_ready, tbl_u32, tbl_u8, dig) { passed = passed + 1u64 }
    // 24. Bomb cap guard (valid 64 KiB stream decoded with cap=4096)
    let bc: &mut [u8] = alloc<u8>(8192usize) in str_r
    let bcl: usize = brotli_compress_stream_mem(z64, 65536usize, bc, 8192usize, 4i32, false, tbl_u32, tbl_u8)
    if st_check_reject(bc, bcl, 4096usize, 24u64, dict, dict_ready, tbl_u32, tbl_u8, dig) { passed = passed + 1u64 }

    let sb: &mut [u8] = alloc<u8>(1024usize) in str_r
    let mut sp: usize = emit_banner(sb, 0usize, 1024usize, color, "RFC 7932 Brotli Selftest", if passed == total { "PASS" } else { "FAIL" })
    sp = b_str(sb, sp, 1024usize, "  Cases: ")
    sp = b_u64(sb, sp, 1024usize, passed)
    sp = b_str(sb, sp, 1024usize, "/")
    sp = b_u64(sb, sp, 1024usize, total)
    sp = b_str(sb, sp, 1024usize, " passed | Digest: ")
    sp = b_hex64(sb, sp, 1024usize, dig[0])
    sp = b_u8(sb, sp, 1024usize, 10u8)
    let _w: bool = write_all_fd(1i32, sb, 0usize, sp)
    return if passed == total { 0i32 } else { 1i32 }
  }
}

// ============================================================================
// Benchmark (1c & 15c Chunked RFC 7932 Brotli, Sub-ms Timing + Exact Digest)
// ============================================================================

fn cmd_bench(
  file_path: &[u8], file_len: usize, size_mb: usize, quality: i32,
  use_par: bool, rounds: usize, color: bool,
  dict: &[u8], dict_ready: bool, tbl_u32: &[u32], tbl_u8: &[u8]
) -> i32
  requires(tbl_u32.len() >= 128usize)
  requires(tbl_u8.len() >= 1536usize) {
  region br {
    let mut data_len: usize = size_mb * 1048576usize
    let mut fd: i32 = -1i32
    if file_len > 0usize {
      fd = open_read_file(file_path, file_len)
      if fd < 0i32 {
        print_str_fd(2i32, "phase_brotli error: cannot open benchmark file\n")
        return 1i32
      }
      let sz_i: i64 = lseek_fd(fd, 0i64, seek_end())
      if sz_i <= 0i64 {
        let _c: i32 = close_fd(fd)
        print_str_fd(2i32, "phase_brotli error: empty benchmark file\n")
        return 1i32
      }
      let _s0: i64 = lseek_fd(fd, 0i64, seek_set())
      data_len = sz_i as usize
    }

    let raw: &mut [u8] = alloc<u8>(data_len) in br
    if file_len > 0usize {
      let got: i64 = read_fd_exact(fd, raw, data_len)
      let _c: i32 = close_fd(fd)
      if got != (data_len as i64) {
        print_str_fd(2i32, "phase_brotli error: failed reading benchmark file\n")
        return 1i32
      }
    } else {
      generate_structured_corpus(raw, data_len)
    }

    let n_chunks: usize = (data_len + CHUNK_SIZE - 1usize) / CHUNK_SIZE
    let stride: usize = CHUNK_SIZE + (CHUNK_SIZE / 8usize) + 4096usize
    let slots: &mut [u8] = alloc<u8>(n_chunks * stride) in br
    let lens: &mut [usize] = alloc<usize>(n_chunks) in br
    let dec: &mut [u8] = alloc<u8>(data_len) in br
    let status: &mut [i64] = alloc<i64>(n_chunks) in br

    let mut best_c_ns: u64 = 18446744073709551615u64
    let mut best_d_ns: u64 = 18446744073709551615u64
    let mut tot_comp: usize = 0usize

    for _r in 0usize..rounds {
      let t0: u64 = now_ns() as u64
      compress_chunks_par(raw, data_len, n_chunks, stride, quality, true, use_par, tbl_u32, tbl_u8, slots, lens)
      let t1: u64 = now_ns() as u64
      let c_ns: u64 = if t1 > t0 { t1 - t0 } else { 1u64 }
      if c_ns < best_c_ns { best_c_ns = c_ns }

      tot_comp = 0usize
      for c in 0usize..n_chunks { tot_comp = tot_comp + lens[c] }

      let t2: u64 = now_ns() as u64
      decompress_chunks_par(slots, lens, n_chunks, stride, data_len, use_par, dict, dict_ready, tbl_u32, tbl_u8, dec, status)
      let t3: u64 = now_ns() as u64
      let d_ns: u64 = if t3 > t2 { t3 - t2 } else { 1u64 }
      if d_ns < best_d_ns { best_d_ns = d_ns }

      for c in 0usize..n_chunks {
        if status[c] < 0i64 {
          print_str_fd(2i32, "phase_brotli bench error: chunk decode failed\n")
          return 1i32
        }
      }
      if !bytes_eq(raw, 0usize, dec, 0usize, data_len) {
        print_str_fd(2i32, "phase_brotli bench error: roundtrip parity mismatch\n")
        return 1i32
      }
    }

    let c_ms_x1000: u64 = best_c_ns / 1000u64
    let d_ms_x1000: u64 = best_d_ns / 1000u64
    let mib_x100: u64 = ((data_len as u64) * 100u64) / 1048576u64
    let c_mibs_x100: u64 = ((data_len as u64) * 100000000000u64) / (best_c_ns * 1048576u64)
    let d_mibs_x100: u64 = ((data_len as u64) * 100000000000u64) / (best_d_ns * 1048576u64)
    let pct_x100: u64 = (((tot_comp as u64) * 10000u64) + ((data_len as u64) / 2u64)) / (data_len as u64)
    let dig: u64 = fnv1a64(dec, 0usize, data_len)

    let sb: &mut [u8] = alloc<u8>(1024usize) in br
    let mut sp: usize = emit_banner(sb, 0usize, 1024usize, color, "RFC 7932 Brotli Benchmark", if use_par { "15c par" } else { "1c single" })
    sp = b_str(sb, sp, 1024usize, "  Data:       ")
    sp = b_fixed2(sb, sp, 1024usize, mib_x100)
    sp = b_str(sb, sp, 1024usize, " MiB (")
    sp = b_u64(sb, sp, 1024usize, data_len as u64)
    sp = b_str(sb, sp, 1024usize, " B) -> ")
    sp = b_u64(sb, sp, 1024usize, tot_comp as u64)
    sp = b_str(sb, sp, 1024usize, " B (")
    sp = b_fixed2(sb, sp, 1024usize, pct_x100)
    sp = b_str(sb, sp, 1024usize, "%) | Chunks: ")
    sp = b_u64(sb, sp, 1024usize, n_chunks as u64)
    sp = b_str(sb, sp, 1024usize, " | Quality: ")
    sp = b_u64(sb, sp, 1024usize, quality as u64)
    sp = b_u8(sb, sp, 1024usize, 10u8)

    sp = b_str(sb, sp, 1024usize, "  Compress:   ")
    sp = b_fg(sb, sp, 1024usize, color, 168u64, 85u64, 247u64)
    sp = b_fixed3(sb, sp, 1024usize, c_ms_x1000)
    sp = b_str(sb, sp, 1024usize, " ms")
    sp = b_reset(sb, sp, 1024usize, color)
    sp = b_str(sb, sp, 1024usize, " (")
    sp = b_fixed2(sb, sp, 1024usize, c_mibs_x100)
    sp = b_str(sb, sp, 1024usize, " MiB/s)\n")

    sp = b_str(sb, sp, 1024usize, "  Decompress: ")
    sp = b_fg(sb, sp, 1024usize, color, 34u64, 211u64, 238u64)
    sp = b_fixed3(sb, sp, 1024usize, d_ms_x1000)
    sp = b_str(sb, sp, 1024usize, " ms")
    sp = b_reset(sb, sp, 1024usize, color)
    sp = b_str(sb, sp, 1024usize, " (")
    sp = b_fixed2(sb, sp, 1024usize, d_mibs_x100)
    sp = b_str(sb, sp, 1024usize, " MiB/s) | FNV64=")
    sp = b_hex64(sb, sp, 1024usize, dig)
    sp = b_str(sb, sp, 1024usize, " [PARITY OK]\n")
    let _w: bool = write_all_fd(1i32, sb, 0usize, sp)
    return 0i32
  }
}

// ============================================================================
// File Compress / Decompress / Test / Inspect Commands
// ============================================================================

fn cmd_compress_file(
  in_path: &[u8], in_len: usize, out_path: &[u8], out_len: usize,
  quality: i32, use_par: bool, color: bool, quiet: bool,
  tbl_u32: &[u32], tbl_u8: &[u8]
) -> i32
  requires(tbl_u32.len() >= 128usize)
  requires(tbl_u8.len() >= 1536usize) {
  let fd: i32 = open_read_file(in_path, in_len)
  if fd < 0i32 {
    print_str_fd(2i32, "phase_brotli error: cannot open input file\n")
    return 1i32
  }
  let sz_i: i64 = lseek_fd(fd, 0i64, seek_end())
  if sz_i < 0i64 {
    let _c: i32 = close_fd(fd)
    print_str_fd(2i32, "phase_brotli error: cannot seek input file\n")
    return 1i32
  }
  let _s0: i64 = lseek_fd(fd, 0i64, seek_set())
  let raw_len: usize = sz_i as usize

  region cr {
    let raw: &mut [u8] = alloc<u8>(raw_len + 1usize) in cr
    if raw_len > 0usize {
      let got: i64 = read_fd_exact(fd, raw, raw_len)
      let _c: i32 = close_fd(fd)
      if got != (raw_len as i64) {
        print_str_fd(2i32, "phase_brotli error: failed reading input file\n")
        return 1i32
      }
    } else {
      let _c: i32 = close_fd(fd)
    }

    let ccap: usize = raw_len + (raw_len / 4usize) + 16384usize
    let comp: &mut [u8] = alloc<u8>(ccap) in cr
    let t0: u64 = now_ns() as u64
    if raw_len > raw.len() { return 1i32 }
    let clen: usize = brotli_compress_stream_mem(raw, raw_len, comp, ccap, quality, use_par, tbl_u32, tbl_u8)
    let t1: u64 = now_ns() as u64

    let ofd: i32 = open_write_file(out_path, out_len)
    if ofd < 0i32 {
      print_str_fd(2i32, "phase_brotli error: cannot create output file\n")
      return 1i32
    }
    let wok: bool = write_all_fd(ofd, comp, 0usize, clen)
    let _oc: i32 = close_fd(ofd)
    if !wok {
      print_str_fd(2i32, "phase_brotli error: write failed\n")
      return 1i32
    }

    if !quiet {
      let sb: &mut [u8] = alloc<u8>(512usize) in cr
      let mut sp: usize = emit_banner(sb, 0usize, 512usize, color, "Compressed", if use_par { "15c par" } else { "1c" })
      sp = b_str(sb, sp, 512usize, "  ")
      sp = b_u64(sb, sp, 512usize, raw_len as u64)
      sp = b_str(sb, sp, 512usize, " B -> ")
      sp = b_u64(sb, sp, 512usize, clen as u64)
      sp = b_str(sb, sp, 512usize, " B (")
      let pct: u64 = if raw_len == 0usize { 0u64 } else { (((clen as u64) * 10000u64) + ((raw_len as u64) / 2u64)) / (raw_len as u64) }
      sp = b_fixed2(sb, sp, 512usize, pct)
      sp = b_str(sb, sp, 512usize, "%) in ")
      sp = b_fixed3(sb, sp, 512usize, (if t1 > t0 { t1 - t0 } else { 1u64 }) / 1000u64)
      sp = b_str(sb, sp, 512usize, " ms\n")
      let _w: bool = write_all_fd(1i32, sb, 0usize, sp)
    }
    return 0i32
  }
}

// mode: 0=decompress, 1=test, 2=inspect
fn cmd_decode_file(
  in_path: &[u8], in_len: usize, out_path: &[u8], out_len: usize,
  mode: i32, max_out: usize, color: bool, quiet: bool,
  dict: &[u8], dict_ready: bool, tbl_u32: &[u32], tbl_u8: &[u8]
) -> i32
  requires(tbl_u32.len() >= 128usize)
  requires(tbl_u8.len() >= 1536usize) {
  let fd: i32 = open_read_file(in_path, in_len)
  if fd < 0i32 {
    print_str_fd(2i32, "phase_brotli error: cannot open input file\n")
    return 1i32
  }
  let sz_i: i64 = lseek_fd(fd, 0i64, seek_end())
  if sz_i <= 0i64 {
    let _c: i32 = close_fd(fd)
    print_str_fd(2i32, "phase_brotli error: empty or unreadable brotli stream\n")
    return 1i32
  }
  let _s0: i64 = lseek_fd(fd, 0i64, seek_set())
  let comp_len: usize = sz_i as usize

  region dr {
    let comp: &mut [u8] = alloc<u8>(comp_len) in dr
    let got: i64 = read_fd_exact(fd, comp, comp_len)
    let _c: i32 = close_fd(fd)
    if got != (comp_len as i64) {
      print_str_fd(2i32, "phase_brotli error: failed reading input file\n")
      return 1i32
    }

    let meta: &mut [u32] = alloc<u32>(5usize) in dr
    let mut cap: usize = comp_len * 8usize + 65536usize
    if cap > max_out { cap = max_out }

    while true {
      region try_r {
        let out: &mut [u8] = alloc<u8>(cap + 1usize) in try_r
        let t0: u64 = now_ns() as u64
        let dlen: i64 = brotli_decode_mem(
          comp, 0usize, comp_len, out, 0usize, cap, max_out,
          true, dict, dict_ready, tbl_u32, tbl_u8, meta
        )
        let t1: u64 = now_ns() as u64

        if dlen == ERR_NEED_CAP {
          if cap >= max_out {
            print_str_fd(2i32, "phase_brotli error: decompression bomb cap exceeded\n")
            return 1i32
          }
          let mut next_cap: usize = cap * 4usize
          if next_cap > max_out || next_cap < cap { next_cap = max_out }
          cap = next_cap
          continue
        }
        if dlen == ERR_BOMB {
          print_str_fd(2i32, "phase_brotli error: decompression bomb cap exceeded\n")
          return 1i32
        }
        if dlen < 0i64 {
          print_str_fd(2i32, "phase_brotli error: invalid or corrupt RFC 7932 brotli stream\n")
          return 1i32
        }

        let ulen: usize = dlen as usize
        let dig: u64 = fnv1a64(out, 0usize, ulen)
        if mode == 0i32 {
          let ofd: i32 = open_write_file(out_path, out_len)
          if ofd < 0i32 {
            print_str_fd(2i32, "phase_brotli error: cannot create output file\n")
            return 1i32
          }
          let wok: bool = write_all_fd(ofd, out, 0usize, ulen)
          let _oc: i32 = close_fd(ofd)
          if !wok {
            print_str_fd(2i32, "phase_brotli error: write failed\n")
            return 1i32
          }
          if !quiet {
            let sb: &mut [u8] = alloc<u8>(512usize) in try_r
            let mut sp: usize = emit_banner(sb, 0usize, 512usize, color, "Decompressed", "RFC 7932")
            sp = b_str(sb, sp, 512usize, "  ")
            sp = b_u64(sb, sp, 512usize, comp_len as u64)
            sp = b_str(sb, sp, 512usize, " B -> ")
            sp = b_u64(sb, sp, 512usize, ulen as u64)
            sp = b_str(sb, sp, 512usize, " B in ")
            sp = b_fixed3(sb, sp, 512usize, (if t1 > t0 { t1 - t0 } else { 1u64 }) / 1000u64)
            sp = b_str(sb, sp, 512usize, " ms | FNV64=")
            sp = b_hex64(sb, sp, 512usize, dig)
            sp = b_u8(sb, sp, 512usize, 10u8)
            let _w: bool = write_all_fd(1i32, sb, 0usize, sp)
          }
        } else if mode == 1i32 {
          if !quiet {
            let sb: &mut [u8] = alloc<u8>(512usize) in try_r
            let mut sp: usize = emit_banner(sb, 0usize, 512usize, color, "Stream Verified", "OK")
            sp = b_str(sb, sp, 512usize, "  ")
            sp = b_u64(sb, sp, 512usize, comp_len as u64)
            sp = b_str(sb, sp, 512usize, " B -> ")
            sp = b_u64(sb, sp, 512usize, ulen as u64)
            sp = b_str(sb, sp, 512usize, " B | WBITS=")
            sp = b_u64(sb, sp, 512usize, meta[0] as u64)
            sp = b_str(sb, sp, 512usize, " | FNV64=")
            sp = b_hex64(sb, sp, 512usize, dig)
            sp = b_u8(sb, sp, 512usize, 10u8)
            let _w: bool = write_all_fd(1i32, sb, 0usize, sp)
          }
        } else {
          let sb: &mut [u8] = alloc<u8>(1024usize) in try_r
          let mut sp: usize = emit_banner(sb, 0usize, 1024usize, color, "RFC 7932 Stream Inspector", "read-only")
          sp = b_str(sb, sp, 1024usize, "  Compressed: ")
          sp = b_u64(sb, sp, 1024usize, comp_len as u64)
          sp = b_str(sb, sp, 1024usize, " B | Decoded: ")
          sp = b_u64(sb, sp, 1024usize, ulen as u64)
          sp = b_str(sb, sp, 1024usize, " B | WBITS=")
          sp = b_u64(sb, sp, 1024usize, meta[0] as u64)
          sp = b_str(sb, sp, 1024usize, " (max_dist=")
          sp = b_u64(sb, sp, 1024usize, ((1u64 << (meta[0] as u64)) - 16u64))
          sp = b_str(sb, sp, 1024usize, ")\n  Meta-blocks: ")
          sp = b_u64(sb, sp, 1024usize, meta[1] as u64)
          sp = b_str(sb, sp, 1024usize, " (compressed=")
          sp = b_u64(sb, sp, 1024usize, meta[2] as u64)
          sp = b_str(sb, sp, 1024usize, " uncompressed=")
          sp = b_u64(sb, sp, 1024usize, meta[3] as u64)
          sp = b_str(sb, sp, 1024usize, " metadata=")
          sp = b_u64(sb, sp, 1024usize, meta[4] as u64)
          sp = b_str(sb, sp, 1024usize, ")\n  FNV64: ")
          sp = b_hex64(sb, sp, 1024usize, dig)
          sp = b_u8(sb, sp, 1024usize, 10u8)
          let _w: bool = write_all_fd(1i32, sb, 0usize, sp)
        }
        return 0i32
      }
    }
    return 1i32
  }
}

fn print_usage(color: bool) -> () {
  region ur {
    let b: &mut [u8] = alloc<u8>(2048usize) in ur
    let mut p: usize = emit_banner(b, 0usize, 2048usize, color, "Pure-Phase RFC 7932 Brotli Engine", "zero-unsafe")
    p = b_str(b, p, 2048usize, "Usage:\n")
    p = b_str(b, p, 2048usize, "  phase_brotli compress   <in> <out> [--quality 0..6] [--jobs 1|15|par] [--no-color] [-q]\n")
    p = b_str(b, p, 2048usize, "  phase_brotli decompress <in> <out> [--max-out N] [--no-color] [-q]\n")
    p = b_str(b, p, 2048usize, "  phase_brotli test       <in>       [--max-out N] [--no-color]\n")
    p = b_str(b, p, 2048usize, "  phase_brotli inspect    <in>       [--no-color]\n")
    p = b_str(b, p, 2048usize, "  phase_brotli selftest              [--no-color]\n")
    p = b_str(b, p, 2048usize, "  phase_brotli bench      [--file <path>] [--size-mb N] [--quality 0..6] [--jobs 1|15|par] [--rounds N] [--no-color]\n")
    let _w: bool = write_all_fd(1i32, b, 0usize, p)
  }
}

fn main() -> i32 {
  region app {
    let tbl_u32: &mut [u32] = alloc<u32>(128usize) in app
    let tbl_u8: &mut [u8] = alloc<u8>(1536usize) in app
    init_rfc7932_tables(tbl_u32, tbl_u8)

    let argc: i64 = cli_arg_count()
    let arg_buf: &mut [u8] = alloc<u8>(4096usize) in app
    let pos1: &mut [u8] = alloc<u8>(4096usize) in app
    let pos2: &mut [u8] = alloc<u8>(4096usize) in app
    let file_opt: &mut [u8] = alloc<u8>(4096usize) in app
    let mut pos1_len: usize = 0usize
    let mut pos2_len: usize = 0usize
    let mut file_len: usize = 0usize
    let mut n_pos: usize = 0usize

    // cmd: 0=none, 1=compress, 2=decompress, 3=test, 4=inspect, 5=selftest, 6=bench, 7=help
    let mut cmd: i32 = 0i32
    let mut use_par: bool = false
    let mut quality: i32 = 4i32
    let mut rounds: usize = 1usize
    let mut size_mb: usize = 32usize
    let mut max_out: usize = DEFAULT_MAX_OUT
    let mut no_color: bool = has_no_color_env()
    let mut quiet: bool = false
    let ok_flag: &mut [bool] = alloc<bool>(1usize) in app

    let mut ai: usize = 1usize
    while (ai as i64) < argc {
      let alen_i: i64 = cli_arg_bytes(ai, arg_buf)
      if alen_i <= 0i64 {
        print_str_fd(2i32, "phase_brotli error: empty CLI argument\n")
        return 2i32
      }
      let alen: usize = alen_i as usize

      if slice_eq_str(arg_buf, alen, "--help") || slice_eq_str(arg_buf, alen, "-h") {
        cmd = 7i32
      } else if slice_eq_str(arg_buf, alen, "--no-color") {
        no_color = true
      } else if slice_eq_str(arg_buf, alen, "--quiet") || slice_eq_str(arg_buf, alen, "-q") {
        quiet = true
      } else if slice_eq_str(arg_buf, alen, "--quality") {
        if ((ai + 1usize) as i64) >= argc {
          print_str_fd(2i32, "phase_brotli error: --quality requires a value (0..6)\n")
          return 2i32
        }
        ai = ai + 1usize
        let vl_i: i64 = cli_arg_bytes(ai, arg_buf)
        let vl: usize = if vl_i > 0i64 { vl_i as usize } else { 0usize }
        let qv: u64 = parse_u64_strict(arg_buf, vl, ok_flag)
        if !ok_flag[0] || qv > 6u64 {
          print_str_fd(2i32, "phase_brotli error: --quality must be 0..6\n")
          return 2i32
        }
        quality = qv as i32
      } else if slice_eq_str(arg_buf, alen, "--jobs") {
        if ((ai + 1usize) as i64) >= argc {
          print_str_fd(2i32, "phase_brotli error: --jobs requires a value\n")
          return 2i32
        }
        ai = ai + 1usize
        let vl_i: i64 = cli_arg_bytes(ai, arg_buf)
        let vl: usize = if vl_i > 0i64 { vl_i as usize } else { 0usize }
        if slice_eq_str(arg_buf, vl, "1") {
          use_par = false
        } else if slice_eq_str(arg_buf, vl, "15") || slice_eq_str(arg_buf, vl, "par") {
          use_par = true
        } else {
          let jv: u64 = parse_u64_strict(arg_buf, vl, ok_flag)
          if !ok_flag[0] || jv == 0u64 {
            print_str_fd(2i32, "phase_brotli error: invalid --jobs value\n")
            return 2i32
          }
          use_par = jv > 1u64
        }
      } else if slice_eq_str(arg_buf, alen, "--rounds") {
        if ((ai + 1usize) as i64) >= argc {
          print_str_fd(2i32, "phase_brotli error: --rounds requires a value\n")
          return 2i32
        }
        ai = ai + 1usize
        let vl_i: i64 = cli_arg_bytes(ai, arg_buf)
        let vl: usize = if vl_i > 0i64 { vl_i as usize } else { 0usize }
        let rv: u64 = parse_u64_strict(arg_buf, vl, ok_flag)
        if !ok_flag[0] || rv == 0u64 || rv > 1000u64 {
          print_str_fd(2i32, "phase_brotli error: invalid --rounds value\n")
          return 2i32
        }
        rounds = rv as usize
      } else if slice_eq_str(arg_buf, alen, "--size-mb") {
        if ((ai + 1usize) as i64) >= argc {
          print_str_fd(2i32, "phase_brotli error: --size-mb requires a value\n")
          return 2i32
        }
        ai = ai + 1usize
        let vl_i: i64 = cli_arg_bytes(ai, arg_buf)
        let vl: usize = if vl_i > 0i64 { vl_i as usize } else { 0usize }
        let sv: u64 = parse_u64_strict(arg_buf, vl, ok_flag)
        if !ok_flag[0] || sv == 0u64 || sv > 256u64 {
          print_str_fd(2i32, "phase_brotli error: invalid --size-mb value\n")
          return 2i32
        }
        size_mb = sv as usize
      } else if slice_eq_str(arg_buf, alen, "--max-out") {
        if ((ai + 1usize) as i64) >= argc {
          print_str_fd(2i32, "phase_brotli error: --max-out requires a value\n")
          return 2i32
        }
        ai = ai + 1usize
        let vl_i: i64 = cli_arg_bytes(ai, arg_buf)
        let vl: usize = if vl_i > 0i64 { vl_i as usize } else { 0usize }
        let mv: u64 = parse_u64_strict(arg_buf, vl, ok_flag)
        if !ok_flag[0] {
          print_str_fd(2i32, "phase_brotli error: invalid --max-out value\n")
          return 2i32
        }
        max_out = mv as usize
      } else if slice_eq_str(arg_buf, alen, "--file") {
        if ((ai + 1usize) as i64) >= argc {
          print_str_fd(2i32, "phase_brotli error: --file requires a path\n")
          return 2i32
        }
        ai = ai + 1usize
        let vl_i: i64 = cli_arg_bytes(ai, arg_buf)
        if vl_i <= 0i64 {
          print_str_fd(2i32, "phase_brotli error: empty --file path\n")
          return 2i32
        }
        file_len = vl_i as usize
        copy_bytes_fast(file_opt, 0usize, arg_buf, 0usize, file_len)
      } else if arg_buf[0] == 45u8 {
        print_str_fd(2i32, "phase_brotli error: unknown CLI flag\n")
        return 2i32
      } else if cmd == 0i32 {
        if slice_eq_str(arg_buf, alen, "compress") { cmd = 1i32 }
        else if slice_eq_str(arg_buf, alen, "decompress") { cmd = 2i32 }
        else if slice_eq_str(arg_buf, alen, "test") { cmd = 3i32 }
        else if slice_eq_str(arg_buf, alen, "inspect") { cmd = 4i32 }
        else if slice_eq_str(arg_buf, alen, "selftest") { cmd = 5i32 }
        else if slice_eq_str(arg_buf, alen, "bench") { cmd = 6i32 }
        else {
          print_str_fd(2i32, "phase_brotli error: unknown command\n")
          return 2i32
        }
      } else {
        if n_pos == 0usize {
          copy_bytes_fast(pos1, 0usize, arg_buf, 0usize, alen)
          pos1_len = alen
          n_pos = 1usize
        } else if n_pos == 1usize {
          copy_bytes_fast(pos2, 0usize, arg_buf, 0usize, alen)
          pos2_len = alen
          n_pos = 2usize
        } else {
          print_str_fd(2i32, "phase_brotli error: too many positional arguments\n")
          return 2i32
        }
      }
      ai = ai + 1usize
    }

    let color: bool = !no_color
    if cmd == 0i32 || cmd == 7i32 {
      print_usage(color)
      return 0i32
    }

    if cmd == 1i32 {
      if n_pos != 2usize {
        print_str_fd(2i32, "phase_brotli error: compress requires <in> <out>\n")
        return 2i32
      }
      return cmd_compress_file(pos1, pos1_len, pos2, pos2_len, quality, use_par, color, quiet, tbl_u32, tbl_u8)
    }

    // Initialize static dictionary only for decode / test / inspect / selftest (0 ms overhead on compress & bench!)
    let dict: &mut [u8] = alloc<u8>(STATIC_DICT_SIZE) in app
    let mut dict_ready: bool = false
    if cmd == 2i32 || cmd == 3i32 || cmd == 4i32 || cmd == 5i32 {
      dict_ready = init_static_dict(dict, tbl_u32, tbl_u8)
    }

    if cmd == 2i32 {
      if n_pos != 2usize {
        print_str_fd(2i32, "phase_brotli error: decompress requires <in> <out>\n")
        return 2i32
      }
      return cmd_decode_file(pos1, pos1_len, pos2, pos2_len, 0i32, max_out, color, quiet, dict, dict_ready, tbl_u32, tbl_u8)
    }
    if cmd == 3i32 {
      if n_pos != 1usize {
        print_str_fd(2i32, "phase_brotli error: test requires <in>\n")
        return 2i32
      }
      return cmd_decode_file(pos1, pos1_len, pos2, 0usize, 1i32, max_out, color, quiet, dict, dict_ready, tbl_u32, tbl_u8)
    }
    if cmd == 4i32 {
      if n_pos != 1usize {
        print_str_fd(2i32, "phase_brotli error: inspect requires <in>\n")
        return 2i32
      }
      return cmd_decode_file(pos1, pos1_len, pos2, 0usize, 2i32, max_out, color, quiet, dict, dict_ready, tbl_u32, tbl_u8)
    }
    if cmd == 5i32 {
      return cmd_selftest(color, dict, dict_ready, tbl_u32, tbl_u8)
    }
    if cmd == 6i32 {
      return cmd_bench(file_opt, file_len, size_mb, quality, use_par, rounds, color, dict, dict_ready, tbl_u32, tbl_u8)
    }
    return 0i32
  }
}
