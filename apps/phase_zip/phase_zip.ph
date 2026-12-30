// phase_zip.ph - Pure-Phase Zero-Unsafe PKZIP / ZIP64 Archive Engine
// Zero external dependencies (macOS libSystem POSIX syscalls only), zero `unsafe`, pure ASCII source.
//
// Features:
//   - Full PKZIP / ZIP64 format (PKWARE APPNOTE 6.3.10):
//     Local File Headers (0x04034b50), Central Directory File Headers (0x02014b50),
//     End of Central Directory (0x06054b50), ZIP64 EOCD (0x06064b50) + Locator (0x07064b50) +
//     ZIP64 Extended Information extra field (0x0001) supporting >65,535 entries and >4 GiB offsets,
//     plus Extended Timestamp (0x5455 "UT") and Unix permissions/symlinks in external attributes.
//   - Compression methods: Store (0) and pure-Phase RFC 1951 Deflate (8) with multi-block 256 KiB
//     LZ77 + Dynamic Huffman encoding and 10-bit table-driven decoding, plus slicing-by-8 CRC-32.
//   - Fail-closed guarantees (zero silent drops, rc!=0 on stderr):
//     Pack refuses unreadable dirs/files, special files (FIFOs/sockets/devices), and control/backslash names (rc=1).
//     Unpack/verify/list refuse unsupported compression methods (!= 0, 8), encrypted entries, and multi-disk zips (rc=1).
//   - Security defenses (validated before touching disk, zero files written on reject):
//     Zip-Slip path traversal & escaping symlink rejection (rc=2 on stderr, 0 files written).
//     Zip-Bomb expansion-ratio / max-bytes limit & corrupt CRC-32 / truncated stream rejection (rc=3 on stderr, 0 leftovers).
//   - Parallel per-entry compression, verification, and decompression via Phase `par for` (--jobs 1|par),
//     producing bit-for-bit identical archives between 1c and 15c.
//   - Phase Quantum 24-bit ANSI output with `--no-color` and `NO_COLOR` env support.
//
// Usage:
//   phase_zip pack   <input_path> <archive.zip> [--jobs 1|par] [--level fast|default|high] [--method deflate|store] [--store] [--zip64] [--no-color] [--quiet]
//   phase_zip unpack <archive.zip> <out_dir>    [--jobs 1|par] [--max-ratio N] [--max-bytes N] [--no-color] [--quiet]
//   phase_zip list   <archive.zip>              [--no-color]
//   phase_zip verify <archive.zip>              [--jobs 1|par] [--max-ratio N] [--max-bytes N] [--no-color] [--quiet]

use std::fs::{open_ro, fstat_fields, creat_file, read_fd_range, write_fd_range, pwrite_fd_range, lseek_fd, ftruncate_fd, close_fd, unlink_path, seek_set};

use std::env::{env_is_nonempty};
use std::fs::{
  name_means_the_same_here,
  write_fd_range,
  mkdir_path,
  lstat_full_fields,
  readlink_path,
  symlink_path,
  unlink_path,
  fchmodat_nofollow,
  utimens_path_nofollow,
  dir_open_bytes,
  dir_next_entry,
  dir_close
};

fn pz_cstr_len(b: &[u8]) -> usize {
  let mut i: usize = 0usize
  while i < b.len() && b[i] != 0u8 { i = i + 1usize }
  i
}

fn pz_lstat_pack(path_z: &[u8], st: &mut [u8]) -> i32 {
  let n: usize = pz_cstr_len(path_z)
  if n == 0usize || st.len() < 144usize {
    let _e = write_fd_range(2i32, "phase_zip: invalid lstat arg\n".as_bytes(), 29usize)
    return -1i32
  }
  let mut stf = [0u64; 15]
  let rc: i32 = lstat_full_fields(&path_z[0usize..n], &mut stf)
  if rc != 0i32 { return rc }
  st[4usize] = (stf[1usize] & 255u64) as u8
  st[5usize] = ((stf[1usize] >> 8u64) & 255u64) as u8
  write_u64_le(st, 48usize, stf[8usize])
  write_u64_le(st, 96usize, stf[11usize])
  0i32
}

// ============================================================================
// Pure Byte, Integer, Hex & Comparison Helpers (100% par-for safe)
// ============================================================================

fn read_u16_le(buf: &[u8], off: usize) -> u32 {
  return (buf[off] as u32) | ((buf[off + 1usize] as u32) << 8u32)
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

fn write_u32_le(buf: &mut [u8], off: usize, v: u32) -> () {
  store_le32(buf, off, v)
}

fn write_u64_le(buf: &mut [u8], off: usize, v: u64) -> () {
  store_le32(buf, off, (v & 4294967295u64) as u32)
  store_le32(buf, off + 4usize, ((v >> 32u64) & 4294967295u64) as u32)
}

fn copy_bytes_pure(dst: &mut [u8], doff: usize, src: &[u8], soff: usize, len: usize) -> () {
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

fn bytes_cmp_pure(a: &[u8], a_off: usize, a_len: usize, b: &[u8], b_off: usize, b_len: usize) -> i32 {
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

fn hex_nibble(v: u8) -> u8 {
  if v < 10u8 { return 48u8 + v }
  return 87u8 + v
}

// ============================================================================
// Slicing-by-8 IEEE 802.3 CRC-32 (100% par-for safe)
// ============================================================================
fn crc32_init(tbl: &mut [u32]) -> ()
  requires tbl.len() >= 2048usize
{
  for i in 0usize..256usize {
    let mut c: u32 = i as u32
    for _j in 0usize..8usize {
      if (c & 1u32) != 0u32 {
        c = (c >> 1u32) ^ 3988292384u32
      } else {
        c = c >> 1u32
      }
    }
    tbl[i] = c
  }
  for i in 0usize..256usize {
    let c0: u32 = tbl[i]
    let c1: u32 = (c0 >> 8u32) ^ tbl[(c0 & 255u32) as usize]
    let c2: u32 = (c1 >> 8u32) ^ tbl[(c1 & 255u32) as usize]
    let c3: u32 = (c2 >> 8u32) ^ tbl[(c2 & 255u32) as usize]
    let c4: u32 = (c3 >> 8u32) ^ tbl[(c3 & 255u32) as usize]
    let c5: u32 = (c4 >> 8u32) ^ tbl[(c4 & 255u32) as usize]
    let c6: u32 = (c5 >> 8u32) ^ tbl[(c5 & 255u32) as usize]
    let c7: u32 = (c6 >> 8u32) ^ tbl[(c6 & 255u32) as usize]
    tbl[256usize + i] = c1
    tbl[512usize + i] = c2
    tbl[768usize + i] = c3
    tbl[1024usize + i] = c4
    tbl[1280usize + i] = c5
    tbl[1536usize + i] = c6
    tbl[1792usize + i] = c7
  }
}

fn crc32_update(tbl: &[u32], init_c: u32, buf: &[u8], start: usize, end: usize) -> u32
  requires tbl.len() >= 2048usize && end <= buf.len()
{
  let mut c: u32 = init_c
  let mut i: usize = start
  while i + 8usize <= end {
    let lo: u32 = read_u32_le(buf, i) ^ c
    let hi: u32 = read_u32_le(buf, i + 4usize)
    let t7: u32 = tbl[1792usize + ((lo & 255u32) as usize)]
    let t6: u32 = tbl[1536usize + (((lo >> 8u32) & 255u32) as usize)]
    let t5: u32 = tbl[1280usize + (((lo >> 16u32) & 255u32) as usize)]
    let t4: u32 = tbl[1024usize + (((lo >> 24u32) & 255u32) as usize)]
    let t3: u32 = tbl[768usize + ((hi & 255u32) as usize)]
    let t2: u32 = tbl[512usize + (((hi >> 8u32) & 255u32) as usize)]
    let t1: u32 = tbl[256usize + (((hi >> 16u32) & 255u32) as usize)]
    let t0: u32 = tbl[((hi >> 24u32) & 255u32) as usize]
    c = ((t7 ^ t6) ^ (t5 ^ t4)) ^ ((t3 ^ t2) ^ (t1 ^ t0))
    i = i + 8usize
  }
  while i + 4usize <= end {
    let d: u32 = read_u32_le(buf, i) ^ c
    let t3: u32 = tbl[768usize + ((d & 255u32) as usize)]
    let t2: u32 = tbl[512usize + (((d >> 8u32) & 255u32) as usize)]
    let t1: u32 = tbl[256usize + (((d >> 16u32) & 255u32) as usize)]
    let t0: u32 = tbl[((d >> 24u32) & 255u32) as usize]
    c = (t3 ^ t2) ^ (t1 ^ t0)
    i = i + 4usize
  }
  while i < end {
    let idx: usize = ((c ^ (buf[i] as u32)) & 255u32) as usize
    c = (c >> 8u32) ^ tbl[idx]
    i = i + 1usize
  }
  return c
}

fn crc32_range(tbl: &[u32], buf: &[u8], start: usize, end: usize) -> u32
  requires tbl.len() >= 2048usize && end <= buf.len()
{
  return crc32_update(tbl, 4294967295u32, buf, start, end) ^ 4294967295u32
}

// ============================================================================
// Pure-Phase RFC 1951 DEFLATE Encoder (LZ77 + Dynamic Huffman, 256 KiB blocks)
// ============================================================================

fn reverse_bits(code: usize, len: usize) -> usize {
  let mut v: usize = code
  let mut r: usize = 0usize
  for _i in 0usize..len {
    r = (r << 1usize) | (v & 1usize)
    v = v >> 1usize
  }
  return r
}

fn fill_deflate_tables(
  len_base: &mut [i32],
  len_ext: &mut [i32],
  dist_base: &mut [i32],
  dist_ext: &mut [i32],
  len_to_sym: &mut [u16],
  dist_code_tbl: &mut [u8],
  cl_order: &mut [usize]
) -> ()
  requires len_base.len() >= 29usize
  requires len_ext.len() >= 29usize
  requires dist_base.len() >= 30usize
  requires dist_ext.len() >= 30usize
  requires len_to_sym.len() >= 260usize
  requires dist_code_tbl.len() >= 512usize
  requires cl_order.len() >= 19usize
{
  len_base[0]=3; len_base[1]=4; len_base[2]=5; len_base[3]=6; len_base[4]=7; len_base[5]=8; len_base[6]=9; len_base[7]=10
  len_base[8]=11; len_base[9]=13; len_base[10]=15; len_base[11]=17; len_base[12]=19; len_base[13]=23; len_base[14]=27; len_base[15]=31
  len_base[16]=35; len_base[17]=43; len_base[18]=51; len_base[19]=59; len_base[20]=67; len_base[21]=83; len_base[22]=99; len_base[23]=115
  len_base[24]=131; len_base[25]=163; len_base[26]=195; len_base[27]=227; len_base[28]=258

  for i in 0usize..8usize { len_ext[i] = 0 }
  len_ext[8]=1; len_ext[9]=1; len_ext[10]=1; len_ext[11]=1
  len_ext[12]=2; len_ext[13]=2; len_ext[14]=2; len_ext[15]=2
  len_ext[16]=3; len_ext[17]=3; len_ext[18]=3; len_ext[19]=3
  len_ext[20]=4; len_ext[21]=4; len_ext[22]=4; len_ext[23]=4
  len_ext[24]=5; len_ext[25]=5; len_ext[26]=5; len_ext[27]=5
  len_ext[28]=0

  dist_base[0]=1; dist_base[1]=2; dist_base[2]=3; dist_base[3]=4; dist_base[4]=5; dist_base[5]=7
  dist_base[6]=9; dist_base[7]=13; dist_base[8]=17; dist_base[9]=25; dist_base[10]=33; dist_base[11]=49
  dist_base[12]=65; dist_base[13]=97; dist_base[14]=129; dist_base[15]=193; dist_base[16]=257; dist_base[17]=385
  dist_base[18]=513; dist_base[19]=769; dist_base[20]=1025; dist_base[21]=1537; dist_base[22]=2049; dist_base[23]=3073
  dist_base[24]=4097; dist_base[25]=6145; dist_base[26]=8193; dist_base[27]=12289; dist_base[28]=16385; dist_base[29]=24577

  dist_ext[0]=0; dist_ext[1]=0; dist_ext[2]=0; dist_ext[3]=0
  dist_ext[4]=1; dist_ext[5]=1; dist_ext[6]=2; dist_ext[7]=2; dist_ext[8]=3; dist_ext[9]=3
  dist_ext[10]=4; dist_ext[11]=4; dist_ext[12]=5; dist_ext[13]=5; dist_ext[14]=6; dist_ext[15]=6
  dist_ext[16]=7; dist_ext[17]=7; dist_ext[18]=8; dist_ext[19]=8; dist_ext[20]=9; dist_ext[21]=9
  dist_ext[22]=10; dist_ext[23]=10; dist_ext[24]=11; dist_ext[25]=11; dist_ext[26]=12; dist_ext[27]=12
  dist_ext[28]=13; dist_ext[29]=13

  for i in 0usize..260usize { len_to_sym[i] = 0u16 }
  for s in 0usize..28usize {
    let b: usize = len_base[s] as usize
    let span: usize = 1usize << (len_ext[s] as usize)
    for k in 0usize..span {
      if b + k < 258usize {
        len_to_sym[b + k] = s as u16
      }
    }
  }
  len_to_sym[258] = 28u16

  // 512-byte O(1) distance code lookup (exact zlib formula)
  for d in 1usize..257usize {
    let mut code: usize = 0usize
    for s in 0usize..16usize {
      if (d as i32) >= dist_base[s] { code = s }
    }
    dist_code_tbl[d - 1usize] = code as u8
  }
  for q in 0usize..256usize {
    let d: usize = (q << 7usize) + 1usize
    let mut code: usize = 16usize
    for s in 16usize..30usize {
      if (d as i32) >= dist_base[s] { code = s }
    }
    dist_code_tbl[256usize + q] = code as u8
  }

  cl_order[0]=16; cl_order[1]=17; cl_order[2]=18; cl_order[3]=0; cl_order[4]=8; cl_order[5]=7
  cl_order[6]=9; cl_order[7]=6; cl_order[8]=10; cl_order[9]=5; cl_order[10]=11; cl_order[11]=4
  cl_order[12]=12; cl_order[13]=3; cl_order[14]=13; cl_order[15]=2; cl_order[16]=14; cl_order[17]=1
  cl_order[18]=15
}

fn dist_to_code(dist_code_tbl: &[u8], dist: usize) -> usize {
  if dist <= 256usize {
    return dist_code_tbl[dist - 1usize] as usize
  }
  return dist_code_tbl[256usize + ((dist - 1usize) >> 7usize)] as usize
}

// Min-heap helpers for Huffman tree building (keyed by (weight, depth) packed in u64)
fn heap_push(heap: &mut [usize], hlen: &mut [usize], keys: &[u64], node: usize) -> ()
  requires hlen.len() >= 1usize
{
  let mut idx: usize = hlen[0]
  heap[idx] = node
  hlen[0] = idx + 1usize
  while idx > 0usize {
    let p: usize = (idx - 1usize) >> 1usize
    if keys[heap[idx]] < keys[heap[p]] {
      let tmp: usize = heap[idx]
      heap[idx] = heap[p]
      heap[p] = tmp
      idx = p
    } else {
      break
    }
  }
}

fn heap_pop(heap: &mut [usize], hlen: &mut [usize], keys: &[u64]) -> usize
  requires hlen.len() >= 1usize && heap.len() >= 1usize
{
  let top: usize = heap[0]
  let n: usize = hlen[0] - 1usize
  hlen[0] = n
  if n > 0usize {
    heap[0] = heap[n]
    let mut idx: usize = 0usize
    while true {
      let l: usize = idx * 2usize + 1usize
      if l >= n { break }
      let r: usize = l + 1usize
      let mut best: usize = l
      if r < n && keys[heap[r]] < keys[heap[l]] { best = r }
      if keys[heap[best]] < keys[heap[idx]] {
        let tmp: usize = heap[idx]
        heap[idx] = heap[best]
        heap[best] = tmp
        idx = best
      } else {
        break
      }
    }
  }
  return top
}

// Builds length-limited (<= max_bits) canonical Huffman bit lengths with exact Kraft sum.
fn build_huff_lengths(freqs: &[u32], n_syms: usize, max_bits: i32, lens: &mut [i32]) -> bool
  requires freqs.len() >= n_syms && lens.len() >= n_syms && n_syms >= 2usize
{
  for s in 0usize..n_syms { lens[s] = 0i32 }
  region hr {
    let active: &mut [usize] = alloc<usize>(n_syms) in hr
    if active.len() >= n_syms {
    let mut m: usize = 0usize
    for s in 0usize..n_syms {
      if freqs[s] > 0u32 {
        active[m] = s
        m = m + 1usize
      }
    }
    if m == 0usize {
      lens[0] = 1i32
      if n_syms > 1usize { lens[1] = 1i32 }
      return true
    }
    if m == 1usize {
      let s0: usize = active[0]
      let s1: usize = if s0 == 0usize { 1usize } else { 0usize }
      lens[s0] = 1i32
      if s1 < n_syms { lens[s1] = 1i32 }
      return true
    }

    let total_nodes: usize = m * 2usize
    if total_nodes > 0usize {
    let keys: &mut [u64] = alloc<u64>(total_nodes) in hr
    let parent: &mut [i32] = alloc<i32>(total_nodes) in hr
    let depth: &mut [i32] = alloc<i32>(total_nodes) in hr
    let heap: &mut [usize] = alloc<usize>(total_nodes) in hr
    let hlen: &mut [usize] = alloc<usize>(1usize) in hr
    if heap.len() >= 1usize && keys.len() >= total_nodes && parent.len() >= total_nodes && depth.len() >= total_nodes && heap.len() >= total_nodes && hlen.len() >= 1usize {
    hlen[0] = 0usize

    for i in 0usize..m {
      let s: usize = active[i]
      // Pack (freq << 16) | 0 depth so lower depth breaks ties cleanly
      keys[i] = ((freqs[s] as u64) << 16u64)
      parent[i] = -1i32
      depth[i] = 0i32
      heap_push(heap, hlen, keys, i)
    }

    let mut next_node: usize = m
    while hlen[0] > 1usize {
      let a: usize = heap_pop(heap, hlen, keys)
      let b: usize = heap_pop(heap, hlen, keys)
      let wa: u64 = keys[a] >> 16u64
      let wb: u64 = keys[b] >> 16u64
      let da: u64 = keys[a] & 65535u64
      let db: u64 = keys[b] & 65535u64
      let dm: u64 = if da > db { da } else { db }
      keys[next_node] = ((wa + wb) << 16u64) | (dm + 1u64)
      parent[a] = next_node as i32
      parent[b] = next_node as i32
      parent[next_node] = -1i32
      depth[next_node] = 0i32
      heap_push(heap, hlen, keys, next_node)
      next_node = next_node + 1usize
    }

    let root: usize = next_node - 1usize
    depth[root] = 0i32
    let mut ni: usize = root
    while ni > 0usize {
      ni = ni - 1usize
      let p: i32 = parent[ni]
      if p >= 0i32 {
        depth[ni] = depth[p as usize] + 1i32
      }
    }

    let mut overflow: bool = false
    for i in 0usize..m {
      let mut d: i32 = depth[i]
      if d < 1i32 { d = 1i32 }
      if d > max_bits {
        d = max_bits
        overflow = true
      }
      lens[active[i]] = d
    }

    if overflow {
      // Sort active[0..m] by frequency ascending (insertion sort on <= 286 items)
      for i in 1usize..m {
        let cur: usize = active[i]
        let cf: u32 = freqs[cur]
        let mut j: usize = i
        while j > 0usize && freqs[active[j - 1usize]] > cf {
          active[j] = active[j - 1usize]
          j = j - 1usize
        }
        active[j] = cur
      }

      let max_kraft: u64 = 1u64 << (max_bits as u64)
      let mut kraft: u64 = 0u64
      for i in 0usize..m {
        let l: i32 = lens[active[i]]
        kraft = kraft + (1u64 << ((max_bits - l) as u64))
      }

      // Pass 1: reduce Kraft sum by lengthening the deepest non-max_bits low-freq codes
      let mut guard: usize = 0usize
      while kraft > max_kraft && guard < 4096usize {
        let mut best_idx: i32 = -1i32
        let mut best_len: i32 = 0i32
        for i in 0usize..m {
          let l: i32 = lens[active[i]]
          if l < max_bits && l > best_len {
            best_len = l
            best_idx = i as i32
          }
        }
        if best_idx < 0i32 { break }
        let s: usize = active[best_idx as usize]
        lens[s] = lens[s] + 1i32
        kraft = kraft - (1u64 << ((max_bits - lens[s]) as u64))
        guard = guard + 1usize
      }

      // Pass 2: if undershot, shorten highest-freq codes greedily from largest step down
      guard = 0usize
      while kraft < max_kraft && guard < 4096usize {
        let mut moved: bool = false
        let mut i: usize = m
        while i > 0usize {
          i = i - 1usize
          let s: usize = active[i]
          let l: i32 = lens[s]
          if l > 1i32 {
            let add: u64 = 1u64 << ((max_bits - l) as u64)
            if kraft + add <= max_kraft {
              lens[s] = l - 1i32
              kraft = kraft + add
              moved = true
              break
            }
          }
        }
        if !moved { break }
        guard = guard + 1usize
      }

      if kraft != max_kraft {
        return false
      }
    }
    return true
    }
    }
    }
    return false
  }
}

fn build_huff_codes(lens: &[i32], n_syms: usize, max_bits: usize, codes: &mut [u16]) -> ()
  requires lens.len() >= n_syms && codes.len() >= n_syms && max_bits <= 15usize
{
  region cr {
    let bl_count: &mut [usize] = alloc<usize>(16usize) in cr
    let next_code: &mut [usize] = alloc<usize>(16usize) in cr
    for i in 0usize..16usize { bl_count[i] = 0usize; next_code[i] = 0usize }
    for s in 0usize..n_syms {
      codes[s] = 0u16
      let l: i32 = lens[s]
      if l > 0i32 && (l as usize) <= max_bits {
        bl_count[l as usize] = bl_count[l as usize] + 1usize
      }
    }
    let mut code: usize = 0usize
    for bits in 1usize..(max_bits + 1usize) {
      code = (code + bl_count[bits - 1usize]) << 1usize
      next_code[bits] = code
    }
    for s in 0usize..n_syms {
      let l: i32 = lens[s]
      if l > 0i32 {
        let lu: usize = l as usize
        let c: usize = next_code[lu]
        next_code[lu] = c + 1usize
        codes[s] = reverse_bits(c, lu) as u16
      }
    }
  }
}

fn bw_put(dst: &mut [u8], pos: &mut [usize], cap: usize, bbuf: &mut [u64], bcnt: &mut [u32], bits: u64, nbits: u32) -> ()
  requires pos.len() >= 1usize && bbuf.len() >= 1usize && bcnt.len() >= 1usize && cap <= dst.len()
{
  let mut bb: u64 = bbuf[0] | (bits << (bcnt[0] as u64))
  let mut bc: u32 = bcnt[0] + nbits
  let mut p: usize = pos[0]
  while bc >= 32u32 {
    if p + 4usize <= cap {
      write_u32_le(dst, p, (bb & 0xffffffffu64) as u32)
      p = p + 4usize
    }
    bb = bb >> 32u64
    bc = bc - 32u32
  }
  bbuf[0] = bb
  bcnt[0] = bc
  pos[0] = p
}

fn bw_flush(dst: &mut [u8], pos: &mut [usize], cap: usize, bbuf: &mut [u64], bcnt: &mut [u32]) -> ()
  requires pos.len() >= 1usize && bbuf.len() >= 1usize && bcnt.len() >= 1usize && cap <= dst.len()
{
  let mut bb: u64 = bbuf[0]
  let mut bc: u32 = bcnt[0]
  let mut p: usize = pos[0]
  while bc > 0u32 {
    if p < cap {
      dst[p] = (bb & 255u64) as u8
      p = p + 1usize
    }
    bb = bb >> 8u64
    if bc >= 8u32 { bc = bc - 8u32 } else { bc = 0u32 }
  }
  bbuf[0] = 0u64
  bcnt[0] = 0u32
  pos[0] = p
}

fn emit_stored_deflate(src: &[u8], src_off: usize, src_len: usize, dst: &mut [u8], dst_off: usize, dst_cap: usize) -> usize
  requires dst_cap <= dst.len()
{
  let mut p: usize = dst_off
  if src_len == 0usize {
    if p + 5usize <= dst_cap {
      dst[p] = 1u8 // BFINAL=1, BTYPE=0
      dst[p + 1usize] = 0u8; dst[p + 2usize] = 0u8
      dst[p + 3usize] = 255u8; dst[p + 4usize] = 255u8
      p = p + 5usize
    }
    return p - dst_off
  }
  let mut rem: usize = src_len
  let mut soff: usize = src_off
  while rem > 0usize {
    let blen: usize = if rem > 65535usize { 65535usize } else { rem }
    let is_final: u8 = if rem <= 65535usize { 1u8 } else { 0u8 }
    if p + 5usize + blen > dst_cap { return 0usize }
    dst[p] = is_final
    write_u16_le(dst, p + 1usize, blen as u32)
    write_u16_le(dst, p + 3usize, (blen ^ 65535usize) as u32)
    p = p + 5usize
    copy_bytes_pure(dst, p, src, soff, blen)
    p = p + blen
    soff = soff + blen
    rem = rem - blen
  }
  return p - dst_off
}

fn hash3(src: &[u8], p: usize) -> usize {
  let v: u32 = (src[p] as u32) | ((src[p + 1usize] as u32) << 8u32) | ((src[p + 2usize] as u32) << 16u32)
  return (((wrapping_mul(v, 2654435761u32)) >> 17u32) & 32767u32) as usize
}

// Compresses src[src_off..src_off+src_len] into a single raw RFC 1951 DEFLATE stream (BFINAL=1)
// inside dst[dst_off..dst_cap]. Returns compressed length in bytes.
// level: 0=fast, 1=default, 2=high.
fn emit_stored_into(
  src: &[u8],
  src_off: usize,
  src_len: usize,
  dst: &mut [u8],
  dst_cap: usize,
  out_pos: &mut [usize],
  bbuf: &mut [u64],
  bcnt: &mut [u32],
  is_final: bool
) -> bool
  requires dst_cap <= dst.len() && out_pos.len() >= 1usize && bbuf.len() >= 1usize && bcnt.len() >= 1usize
{
  if src_len == 0usize {
    let bf: u64 = if is_final { 1u64 } else { 0u64 }
    bw_put(dst, out_pos, dst_cap, bbuf, bcnt, bf, 3u32)
    bw_flush(dst, out_pos, dst_cap, bbuf, bcnt)
    let p: usize = out_pos[0]
    if p + 4usize > dst_cap { return false }
    write_u16_le(dst, p, 0u32)
    write_u16_le(dst, p + 2usize, 65535u32)
    out_pos[0] = p + 4usize
    return true
  }
  let mut rem: usize = src_len
  let mut soff: usize = src_off
  while rem > 0usize {
    let blen: usize = if rem > 65535usize { 65535usize } else { rem }
    let bf: u64 = if is_final && rem <= 65535usize { 1u64 } else { 0u64 }
    bw_put(dst, out_pos, dst_cap, bbuf, bcnt, bf, 3u32)
    bw_flush(dst, out_pos, dst_cap, bbuf, bcnt)
    let p: usize = out_pos[0]
    if p + 4usize + blen > dst_cap { return false }
    write_u16_le(dst, p, blen as u32)
    write_u16_le(dst, p + 2usize, (blen ^ 65535usize) as u32)
    copy_bytes_pure(dst, p + 4usize, src, soff, blen)
    out_pos[0] = p + 4usize + blen
    soff = soff + blen
    rem = rem - blen
  }
  return true
}

fn deflate_compress_block_into(
  src: &[u8],
  src_off: usize,
  src_len: usize,
  dst: &mut [u8],
  dst_cap: usize,
  out_pos: &mut [usize],
  bbuf: &mut [u64],
  bcnt: &mut [u32],
  is_final: bool,
  level: i32,
  len_base: &[i32],
  len_ext: &[i32],
  dist_base: &[i32],
  dist_ext: &[i32],
  len_to_sym: &[u16],
  dist_code_tbl: &[u8],
  cl_order: &[usize]
) -> bool
  requires src_off + src_len <= src.len()
  requires dst_cap <= dst.len()
  requires out_pos.len() >= 1usize
  requires bbuf.len() >= 1usize
  requires bcnt.len() >= 1usize
  requires len_base.len() >= 29usize
  requires len_ext.len() >= 29usize
  requires dist_base.len() >= 30usize
  requires dist_ext.len() >= 30usize
  requires len_to_sym.len() >= 260usize
  requires dist_code_tbl.len() >= 512usize
  requires cl_order.len() >= 19usize
{
  if src_len < 16usize {
    return emit_stored_into(src, src_off, src_len, dst, dst_cap, out_pos, bbuf, bcnt, is_final)
  }
  let save_pos: usize = out_pos[0]
  let save_bb: u64 = bbuf[0]
  let save_bc: u32 = bcnt[0]

  let max_chain: i32 = if level <= 0i32 { 4i32 } else if level == 1i32 { 16i32 } else { 48i32 }
  let nice_len: usize = if level <= 0i32 { 24usize } else if level == 1i32 { 64usize } else { 128usize }
  let lazy_thresh: usize = if level <= 0i32 { 0usize } else if level == 1i32 { 24usize } else { 64usize }
  let max_insert: usize = if level <= 0i32 { 12usize } else if level == 1i32 { 32usize } else { 96usize }

  region cr {
    let head: &mut [i32] = alloc<i32>(32768usize) in cr
    let prev: &mut [i32] = alloc<i32>(32768usize) in cr
    for i in 0usize..32768usize { head[i] = -1i32 }

    // LZ77 token arrays: tok_val holds literal (0..255) or match length (3..258) when tok_dist > 0
    let tok_val: &mut [u16] = alloc<u16>(src_len) in cr
    let tok_dist: &mut [u16] = alloc<u16>(src_len) in cr
    let lit_freq: &mut [u32] = alloc<u32>(286usize) in cr
    let dist_freq: &mut [u32] = alloc<u32>(30usize) in cr
    for i in 0usize..286usize { lit_freq[i] = 0u32 }
    for i in 0usize..30usize { dist_freq[i] = 0u32 }

    let mut n_tok: usize = 0usize
    let mut pos: usize = 0usize
    let end: usize = src_len
    let mut miss_streak: usize = 0usize

    while pos < end {
      let mut best_len: usize = 0usize
      let mut best_dist: usize = 0usize

      if pos + 3usize <= end {
        let h: usize = hash3(src, src_off + pos)
        let mut cand: i32 = head[h]
        prev[pos & 32767usize] = cand
        head[h] = pos as i32

        let mut limit: usize = end - pos
        if limit > 258usize { limit = 258usize }
        let mut steps: i32 = max_chain
        let p_abs: usize = src_off + pos

        while cand >= 0i32 && steps > 0i32 {
          let c_u: usize = cand as usize
          let dist: usize = pos - c_u
          if dist == 0usize || dist >= 32768usize { break }
          let m_abs: usize = src_off + c_u
          // Quick guard: check byte at best_len and first 3 bytes
          let check_idx: usize = if best_len >= 3usize { best_len } else { 2usize }
          if check_idx < limit && src[p_abs + check_idx] == src[m_abs + check_idx] &&
             src[p_abs] == src[m_abs] && src[p_abs + 1usize] == src[m_abs + 1usize] &&
             src[p_abs + 2usize] == src[m_abs + 2usize] {
            let mut mlen: usize = 3usize
            while mlen + 8usize <= limit && read_u64_le(src, p_abs + mlen) == read_u64_le(src, m_abs + mlen) {
              mlen = mlen + 8usize
            }
            while mlen + 4usize <= limit && read_u32_le(src, p_abs + mlen) == read_u32_le(src, m_abs + mlen) {
              mlen = mlen + 4usize
            }
            while mlen < limit && src[p_abs + mlen] == src[m_abs + mlen] {
              mlen = mlen + 1usize
            }
            if mlen > best_len {
              best_len = mlen
              best_dist = dist
              if best_len >= nice_len || best_len >= limit { break }
            }
          }
          cand = prev[c_u & 32767usize]
          steps = steps - 1i32
        }

        // Lazy match check at pos + 1 when best_len is short
        if best_len >= 3usize && best_len < lazy_thresh && pos + 4usize <= end {
          let np: usize = pos + 1usize
          let nh: usize = hash3(src, src_off + np)
          let mut ncand: i32 = head[nh]
          let mut nlimit: usize = end - np
          if nlimit > 258usize { nlimit = 258usize }
          let mut nsteps: i32 = max_chain >> 1i32
          if nsteps < 4i32 { nsteps = 4i32 }
          let np_abs: usize = src_off + np
          let mut lazy_better: bool = false
          while ncand >= 0i32 && nsteps > 0i32 {
            let nc_u: usize = ncand as usize
            let ndist: usize = np - nc_u
            if ndist == 0usize || ndist >= 32768usize { break }
            let nm_abs: usize = src_off + nc_u
            if best_len < nlimit && src[np_abs + best_len] == src[nm_abs + best_len] &&
               src[np_abs] == src[nm_abs] && src[np_abs + 1usize] == src[nm_abs + 1usize] &&
               src[np_abs + 2usize] == src[nm_abs + 2usize] {
              let mut nmlen: usize = 3usize
              while nmlen + 8usize <= nlimit && read_u64_le(src, np_abs + nmlen) == read_u64_le(src, nm_abs + nmlen) {
                nmlen = nmlen + 8usize
              }
              while nmlen + 4usize <= nlimit && read_u32_le(src, np_abs + nmlen) == read_u32_le(src, nm_abs + nmlen) {
                nmlen = nmlen + 4usize
              }
              while nmlen < nlimit && src[np_abs + nmlen] == src[nm_abs + nmlen] {
                nmlen = nmlen + 1usize
              }
              if nmlen > best_len + 1usize {
                lazy_better = true
                break
              }
            }
            ncand = prev[nc_u & 32767usize]
            nsteps = nsteps - 1i32
          }
          if lazy_better {
            best_len = 0usize
          }
        }
      }

      if best_len >= 3usize {
        miss_streak = 0usize
        tok_val[n_tok] = best_len as u16
        tok_dist[n_tok] = best_dist as u16
        n_tok = n_tok + 1usize
        let lsym: usize = 257usize + (len_to_sym[best_len] as usize)
        let dsym: usize = dist_to_code(dist_code_tbl, best_dist)
        lit_freq[lsym] = lit_freq[lsym] + 1u32
        dist_freq[dsym] = dist_freq[dsym] + 1u32

        if best_len <= max_insert {
          let mut k: usize = 1usize
          while k < best_len && pos + k + 3usize <= end {
            let hp: usize = pos + k
            let hh: usize = hash3(src, src_off + hp)
            prev[hp & 32767usize] = head[hh]
            head[hh] = hp as i32
            k = k + 1usize
          }
        }
        pos = pos + best_len
      } else {
        let mut step: usize = 1usize + (miss_streak >> 6usize)
        if step > 8usize { step = 8usize }
        if pos + step > end { step = end - pos }
        for si in 0usize..step {
          let b: u8 = src[src_off + pos + si]
          tok_val[n_tok] = b as u16
          tok_dist[n_tok] = 0u16
          n_tok = n_tok + 1usize
          lit_freq[b as usize] = lit_freq[b as usize] + 1u32
        }
        pos = pos + step
        miss_streak = miss_streak + step
      }
    }

    lit_freq[256] = 1u32 // EOB

    // Build Dynamic Huffman trees (15-bit lit/len and dist)
    let lit_lens: &mut [i32] = alloc<i32>(286usize) in cr
    let dist_lens: &mut [i32] = alloc<i32>(30usize) in cr
    let lit_codes: &mut [u16] = alloc<u16>(286usize) in cr
    let dist_codes: &mut [u16] = alloc<u16>(30usize) in cr

    let ok_lit: bool = build_huff_lengths(lit_freq, 286usize, 15i32, lit_lens)
    let ok_dist: bool = build_huff_lengths(dist_freq, 30usize, 15i32, dist_lens)
    if !ok_lit || !ok_dist {
      out_pos[0] = save_pos; bbuf[0] = save_bb; bcnt[0] = save_bc
      return emit_stored_into(src, src_off, src_len, dst, dst_cap, out_pos, bbuf, bcnt, is_final)
    }

    build_huff_codes(lit_lens, 286usize, 15usize, lit_codes)
    build_huff_codes(dist_lens, 30usize, 15usize, dist_codes)

    // Trim trailing zero lengths
    let mut n_lit: usize = 286usize
    while n_lit > 257usize && lit_lens[n_lit - 1usize] == 0i32 { n_lit = n_lit - 1usize }
    let mut n_dist: usize = 30usize
    while n_dist > 1usize && dist_lens[n_dist - 1usize] == 0i32 { n_dist = n_dist - 1usize }

    // Concatenate lit_lens + dist_lens and RLE-encode using code-length alphabet 0..18
    let comb_len: usize = n_lit + n_dist
    let comb: &mut [i32] = alloc<i32>(320usize) in cr
    for i in 0usize..n_lit { comb[i] = lit_lens[i] }
    for i in 0usize..n_dist { comb[n_lit + i] = dist_lens[i] }

    let rle_sym: &mut [u8] = alloc<u8>(640usize) in cr
    let rle_ext: &mut [u8] = alloc<u8>(640usize) in cr
    let cl_freq: &mut [u32] = alloc<u32>(19usize) in cr
    for i in 0usize..19usize { cl_freq[i] = 0u32 }

    let mut n_rle: usize = 0usize
    let mut ci: usize = 0usize
    while ci < comb_len {
      let cur_l: i32 = comb[ci]
      let mut run: usize = 1usize
      while ci + run < comb_len && comb[ci + run] == cur_l { run = run + 1usize }
      ci = ci + run

      if cur_l == 0i32 {
        while run > 0usize {
          if run >= 11usize {
            let take: usize = if run > 138usize { 138usize } else { run }
            rle_sym[n_rle] = 18u8
            rle_ext[n_rle] = (take - 11usize) as u8
            cl_freq[18] = cl_freq[18] + 1u32
            n_rle = n_rle + 1usize
            run = run - take
          } else if run >= 3usize {
            rle_sym[n_rle] = 17u8
            rle_ext[n_rle] = (run - 3usize) as u8
            cl_freq[17] = cl_freq[17] + 1u32
            n_rle = n_rle + 1usize
            run = 0usize
          } else {
            rle_sym[n_rle] = 0u8
            rle_ext[n_rle] = 0u8
            cl_freq[0] = cl_freq[0] + 1u32
            n_rle = n_rle + 1usize
            run = run - 1usize
          }
        }
      } else {
        rle_sym[n_rle] = cur_l as u8
        rle_ext[n_rle] = 0u8
        cl_freq[cur_l as usize] = cl_freq[cur_l as usize] + 1u32
        n_rle = n_rle + 1usize
        run = run - 1usize
        while run > 0usize {
          if run >= 3usize {
            let take: usize = if run > 6usize { 6usize } else { run }
            rle_sym[n_rle] = 16u8
            rle_ext[n_rle] = (take - 3usize) as u8
            cl_freq[16] = cl_freq[16] + 1u32
            n_rle = n_rle + 1usize
            run = run - take
          } else {
            rle_sym[n_rle] = cur_l as u8
            rle_ext[n_rle] = 0u8
            cl_freq[cur_l as usize] = cl_freq[cur_l as usize] + 1u32
            n_rle = n_rle + 1usize
            run = run - 1usize
          }
        }
      }
    }

    let cl_lens: &mut [i32] = alloc<i32>(19usize) in cr
    let cl_codes: &mut [u16] = alloc<u16>(19usize) in cr
    let ok_cl: bool = build_huff_lengths(cl_freq, 19usize, 7i32, cl_lens)
    if !ok_cl {
      out_pos[0] = save_pos; bbuf[0] = save_bb; bcnt[0] = save_bc
      return emit_stored_into(src, src_off, src_len, dst, dst_cap, out_pos, bbuf, bcnt, is_final)
    }
    build_huff_codes(cl_lens, 19usize, 7usize, cl_codes)

    let mut hclen_cnt: usize = 19usize
    while hclen_cnt > 4usize && cl_lens[cl_order[hclen_cnt - 1usize]] == 0i32 {
      hclen_cnt = hclen_cnt - 1usize
    }

    // Emit Dynamic Huffman block into shared bitstream
    let hdr_bits: u64 = if is_final { 5u64 } else { 4u64 }
    bw_put(dst, out_pos, dst_cap, bbuf, bcnt, hdr_bits, 3u32)
    bw_put(dst, out_pos, dst_cap, bbuf, bcnt, (n_lit - 257usize) as u64, 5u32)
    bw_put(dst, out_pos, dst_cap, bbuf, bcnt, (n_dist - 1usize) as u64, 5u32)
    bw_put(dst, out_pos, dst_cap, bbuf, bcnt, (hclen_cnt - 4usize) as u64, 4u32)

    for i in 0usize..hclen_cnt {
      bw_put(dst, out_pos, dst_cap, bbuf, bcnt, cl_lens[cl_order[i]] as u64, 3u32)
    }
    for i in 0usize..n_rle {
      let s: usize = rle_sym[i] as usize
      bw_put(dst, out_pos, dst_cap, bbuf, bcnt, cl_codes[s] as u64, cl_lens[s] as u32)
      if s == 16usize {
        bw_put(dst, out_pos, dst_cap, bbuf, bcnt, rle_ext[i] as u64, 2u32)
      } else if s == 17usize {
        bw_put(dst, out_pos, dst_cap, bbuf, bcnt, rle_ext[i] as u64, 3u32)
      } else if s == 18usize {
        bw_put(dst, out_pos, dst_cap, bbuf, bcnt, rle_ext[i] as u64, 7u32)
      }
    }

    // Hot token emit loop (inlined 64-bit bit buffer for maximum speed!)
    let mut bb: u64 = bbuf[0]
    let mut bc: u32 = bcnt[0]
    let mut op: usize = out_pos[0]
    let max_dyn_end: usize = save_pos + src_len

    for ti in 0usize..n_tok {
      let d: usize = tok_dist[ti] as usize
      if d == 0usize {
        let lit: usize = tok_val[ti] as usize
        bb = bb | ((lit_codes[lit] as u64) << (bc as u64))
        bc = bc + (lit_lens[lit] as u32)
      } else {
        let mlen: usize = tok_val[ti] as usize
        let lidx: usize = len_to_sym[mlen] as usize
        let lsym: usize = 257usize + lidx
        bb = bb | ((lit_codes[lsym] as u64) << (bc as u64))
        bc = bc + (lit_lens[lsym] as u32)
        let le: u32 = len_ext[lidx] as u32
        if le > 0u32 {
          let lval: u64 = (mlen - (len_base[lidx] as usize)) as u64
          bb = bb | (lval << (bc as u64))
          bc = bc + le
        }
        if bc >= 32u32 {
          if op + 4usize <= dst_cap {
            write_u32_le(dst, op, (bb & 0xffffffffu64) as u32)
            op = op + 4usize
          }
          bb = bb >> 32u64
          bc = bc - 32u32
        }
        let dsym: usize = dist_to_code(dist_code_tbl, d)
        bb = bb | ((dist_codes[dsym] as u64) << (bc as u64))
        bc = bc + (dist_lens[dsym] as u32)
        let de: u32 = dist_ext[dsym] as u32
        if de > 0u32 {
          let dval: u64 = (d - (dist_base[dsym] as usize)) as u64
          bb = bb | (dval << (bc as u64))
          bc = bc + de
        }
      }
      if bc >= 32u32 {
        if op + 4usize <= dst_cap {
          write_u32_le(dst, op, (bb & 0xffffffffu64) as u32)
          op = op + 4usize
        }
        bb = bb >> 32u64
        bc = bc - 32u32
      }
      // Early bail to stored block if incompressible data exceeds raw size
      if op > max_dyn_end {
        out_pos[0] = save_pos; bbuf[0] = save_bb; bcnt[0] = save_bc
        return emit_stored_into(src, src_off, src_len, dst, dst_cap, out_pos, bbuf, bcnt, is_final)
      }
    }

    // Emit EOB (256)
    bb = bb | ((lit_codes[256] as u64) << (bc as u64))
    bc = bc + (lit_lens[256] as u32)
    out_pos[0] = op
    bbuf[0] = bb
    bcnt[0] = bc
    if is_final {
      bw_flush(dst, out_pos, dst_cap, bbuf, bcnt)
    }
    let dyn_len: usize = out_pos[0] - save_pos
    let stored_est: usize = src_len + ((src_len / 65535usize) + 1usize) * 5usize
    if dyn_len >= stored_est {
      out_pos[0] = save_pos; bbuf[0] = save_bb; bcnt[0] = save_bc
      return emit_stored_into(src, src_off, src_len, dst, dst_cap, out_pos, bbuf, bcnt, is_final)
    }
    return true
  }
}

// Compresses arbitrary-length src[src_off..src_off+src_len] into a single raw RFC 1951 DEFLATE stream
// using 256 KiB blocks. Returns compressed length in bytes, or 0 on overflow.
fn deflate_compress_stream(
  src: &[u8],
  src_off: usize,
  src_len: usize,
  dst: &mut [u8],
  dst_off: usize,
  dst_cap: usize,
  level: i32,
  len_base: &[i32],
  len_ext: &[i32],
  dist_base: &[i32],
  dist_ext: &[i32],
  len_to_sym: &[u16],
  dist_code_tbl: &[u8],
  cl_order: &[usize]
) -> usize
  requires src_off + src_len <= src.len()
  requires dst_cap <= dst.len()
  requires len_base.len() >= 29usize
  requires len_ext.len() >= 29usize
  requires dist_base.len() >= 30usize
  requires dist_ext.len() >= 30usize
  requires len_to_sym.len() >= 260usize
  requires dist_code_tbl.len() >= 512usize
  requires cl_order.len() >= 19usize
{
  if src_len == 0usize {
    if dst_off + 2usize <= dst_cap {
      dst[dst_off] = 3u8
      dst[dst_off + 1usize] = 0u8
      return 2usize
    }
    return 0usize
  }
  region sr {
    let out_pos: &mut [usize] = alloc<usize>(1usize) in sr
    let bbuf: &mut [u64] = alloc<u64>(1usize) in sr
    let bcnt: &mut [u32] = alloc<u32>(1usize) in sr
    out_pos[0] = dst_off
    bbuf[0] = 0u64
    bcnt[0] = 0u32
    let block_sz: usize = 262144usize
    let mut off: usize = 0usize
    while off < src_len {
      let mut take: usize = src_len - off
      if take > block_sz { take = block_sz }
      let is_final: bool = (off + take) >= src_len
      let mut ok: bool = false
      if src_off + off + take <= src.len() {
        ok = deflate_compress_block_into(
          src, src_off + off, take, dst, dst_cap, out_pos, bbuf, bcnt, is_final, level,
          len_base, len_ext, dist_base, dist_ext, len_to_sym, dist_code_tbl, cl_order
        )
      }
      if !ok { return 0usize }
      off = off + take
    }
    if bcnt[0] > 0u32 {
      bw_flush(dst, out_pos, dst_cap, bbuf, bcnt)
    }
    return out_pos[0] - dst_off
  }
}

// ============================================================================
// Fast 10-bit Table-Driven RFC 1951 DEFLATE Decoder (100% par-for safe)
// ============================================================================
fn dec_huff_build(
  lengths: &[i32],
  n_syms: usize,
  count: &mut [i32],
  symbol: &mut [i32],
  offs: &mut [i32],
  fast_tbl: &mut [i32],
  fast_bits: usize,
  fast_size: usize
) -> i32
  requires lengths.len() >= n_syms && count.len() >= 16usize && offs.len() >= 16usize && fast_tbl.len() >= fast_size
{
  for i in 0usize..16usize { count[i] = 0i32 }
  for s in 0usize..n_syms {
    let l: i32 = lengths[s]
    if l < 0i32 || l > 15i32 { return -1i32 }
    if l > 0i32 {
      count[l as usize] = count[l as usize] + 1i32
    }
  }
  let mut left: i32 = 1i32
  for len in 1usize..16usize {
    left = (left << 1i32) - count[len]
    if left < 0i32 { return -2i32 }
  }
  offs[1] = 0i32
  for len in 1usize..15usize {
    offs[len + 1usize] = offs[len] + count[len]
  }
  for s in 0usize..n_syms {
    let l: i32 = lengths[s]
    if l > 0i32 {
      let lu: usize = l as usize
      let idx: usize = offs[lu] as usize
      symbol[idx] = s as i32
      offs[lu] = offs[lu] + 1i32
    }
  }
  for i in 0usize..fast_size { fast_tbl[i] = 0i32 }
  let mut code: usize = 0usize
  for len in 1usize..16usize {
    code = (code + (count[len - 1usize] as usize)) << 1usize
    offs[len] = code as i32
  }
  for s in 0usize..n_syms {
    let l: i32 = lengths[s]
    if l > 0i32 {
      let lu: usize = l as usize
      let c: usize = offs[lu] as usize
      offs[lu] = (c + 1usize) as i32
      if lu <= fast_bits {
        let rev: usize = reverse_bits(c, lu)
        let entry: i32 = ((s as i32) << 4i32) | l
        let step: usize = 1usize << lu
        let mut idx: usize = rev
        while idx < fast_size {
          fast_tbl[idx] = entry
          idx = idx + step
        }
      }
    }
  }
  return 0i32
}

fn dec_bits_read(src: &[u8], data_end: usize, bit_pos: &mut [usize], n: usize) -> i32 {
  if n == 0usize { return 0i32 }
  let bp: usize = bit_pos[0]
  if bp + n > (data_end << 3usize) { return -1i32 }
  let byte_idx: usize = bp >> 3usize
  let shift: usize = bp & 7usize
  let mut raw: u32 = src[byte_idx] as u32
  if byte_idx + 1usize < data_end {
    raw = raw | ((src[byte_idx + 1usize] as u32) << 8u32)
  }
  if byte_idx + 2usize < data_end {
    raw = raw | ((src[byte_idx + 2usize] as u32) << 16u32)
  }
  let mask: u32 = (1u32 << (n as u32)) - 1u32
  bit_pos[0] = bp + n
  return ((raw >> (shift as u32)) & mask) as i32
}

fn dec_huff_slow(src: &[u8], data_end: usize, bit_pos: &mut [usize], count: &[i32], symbol: &[i32]) -> i32 {
  let mut code: i32 = 0i32
  let mut first: i32 = 0i32
  let mut index: i32 = 0i32
  for len in 1usize..16usize {
    let bp: usize = bit_pos[0]
    let byte_idx: usize = bp >> 3usize
    if byte_idx >= data_end { return -1i32 }
    let shift: usize = bp & 7usize
    let bit: i32 = ((src[byte_idx] as i32) >> (shift as i32)) & 1i32
    bit_pos[0] = bp + 1usize
    code = code | bit
    let cnt: i32 = count[len]
    if code - cnt < first {
      return symbol[(index + (code - first)) as usize]
    }
    index = index + cnt
    first = (first + cnt) << 1i32
    code = code << 1i32
  }
  return -2i32
}

fn dec_huff_build_lit(
  lengths: &[i32],
  n_syms: usize,
  count: &mut [i32],
  symbol: &mut [i32],
  offs: &mut [i32],
  fast_tbl: &mut [u32],
  fast_bits: usize,
  fast_size: usize,
  len_base: &[i32],
  len_ext: &[i32]
) -> i32
  requires lengths.len() >= n_syms && count.len() >= 16usize && offs.len() >= 16usize && fast_tbl.len() >= 2048usize && len_base.len() >= 29usize && len_ext.len() >= 29usize
{
  for i in 0usize..16usize { count[i] = 0i32 }
  for s in 0usize..n_syms {
    let l: i32 = lengths[s]
    if l < 0i32 || l > 15i32 { return -1i32 }
    if l > 0i32 { count[l as usize] = count[l as usize] + 1i32 }
  }
  let mut left: i32 = 1i32
  for len in 1usize..16usize {
    left = (left << 1i32) - count[len]
    if left < 0i32 { return -2i32 }
  }
  offs[1] = 0i32
  for len in 1usize..15usize {
    offs[len + 1usize] = offs[len] + count[len]
  }
  for s in 0usize..n_syms {
    let l: i32 = lengths[s]
    if l > 0i32 {
      let lu: usize = l as usize
      let idx: usize = offs[lu] as usize
      symbol[idx] = s as i32
      offs[lu] = offs[lu] + 1i32
    }
  }
  for i in 0usize..fast_size { fast_tbl[i] = 0u32 }
  let mut code: usize = 0usize
  for len in 1usize..16usize {
    code = (code + (count[len - 1usize] as usize)) << 1usize
    offs[len] = code as i32
  }
  for s in 0usize..n_syms {
    let l: i32 = lengths[s]
    if l > 0i32 {
      let lu: usize = l as usize
      let c: usize = offs[lu] as usize
      offs[lu] = (c + 1usize) as i32
      if lu <= fast_bits {
        let mut entry: u32 = 0u32
        if s < 256usize {
          entry = ((s as u32) << 16u32) | (l as u32)
        } else if s == 256usize {
          entry = 1073741824u32 | (l as u32)
        } else if s <= 285usize {
          let lidx: usize = s - 257usize
          entry = 2147483648u32 | ((len_base[lidx] as u32) << 16u32) | ((len_ext[lidx] as u32) << 8u32) | (l as u32)
        }
        if entry != 0u32 {
          let rev: usize = reverse_bits(c, lu)
          let step: usize = 1usize << lu
          let mut idx: usize = rev
          while idx < fast_size {
            fast_tbl[idx] = entry
            idx = idx + step
          }
        }
      }
    }
  }
  return 0i32
}

fn dec_huff_build_dist(
  lengths: &[i32],
  n_syms: usize,
  count: &mut [i32],
  symbol: &mut [i32],
  offs: &mut [i32],
  fast_tbl: &mut [u32],
  fast_bits: usize,
  fast_size: usize,
  dist_base: &[i32],
  dist_ext: &[i32]
) -> i32
  requires lengths.len() >= n_syms && count.len() >= 16usize && offs.len() >= 16usize && fast_tbl.len() >= 512usize && dist_base.len() >= 30usize && dist_ext.len() >= 30usize
{
  for i in 0usize..16usize { count[i] = 0i32 }
  for s in 0usize..n_syms {
    let l: i32 = lengths[s]
    if l < 0i32 || l > 15i32 { return -1i32 }
    if l > 0i32 { count[l as usize] = count[l as usize] + 1i32 }
  }
  let mut left: i32 = 1i32
  for len in 1usize..16usize {
    left = (left << 1i32) - count[len]
    if left < 0i32 { return -2i32 }
  }
  offs[1] = 0i32
  for len in 1usize..15usize {
    offs[len + 1usize] = offs[len] + count[len]
  }
  for s in 0usize..n_syms {
    let l: i32 = lengths[s]
    if l > 0i32 {
      let lu: usize = l as usize
      let idx: usize = offs[lu] as usize
      symbol[idx] = s as i32
      offs[lu] = offs[lu] + 1i32
    }
  }
  for i in 0usize..fast_size { fast_tbl[i] = 0u32 }
  let mut code: usize = 0usize
  for len in 1usize..16usize {
    code = (code + (count[len - 1usize] as usize)) << 1usize
    offs[len] = code as i32
  }
  for s in 0usize..n_syms {
    let l: i32 = lengths[s]
    if l > 0i32 {
      let lu: usize = l as usize
      let c: usize = offs[lu] as usize
      offs[lu] = (c + 1usize) as i32
      if lu <= fast_bits && s < 30usize {
        let rev: usize = reverse_bits(c, lu)
        let entry: u32 = ((dist_base[s] as u32) << 16u32) | ((dist_ext[s] as u32) << 8u32) | (l as u32)
        let step: usize = 1usize << lu
        let mut idx: usize = rev
        while idx < fast_size {
          fast_tbl[idx] = entry
          idx = idx + step
        }
      }
    }
  }
  return 0i32
}

// Minimal zero-spill register-resident hot loop for Huffman-coded DEFLATE blocks.
// Returns >= 0 (new out_len) on end-of-block, -100 if rare >11-bit symbol or tail
// needs inflate_tail_block (state saved into st[0..4]), or <= -1 on corrupt stream.
fn inflate_fast_loop(
  src: &[u8],
  fast_end: usize,
  dst: &mut [u8],
  dst_off: usize,
  out_end: usize,
  lit_fast: &[u32],
  dist_fast: &[u32],
  st: &mut [u64]
) -> i64
  requires lit_fast.len() >= 2048usize && dist_fast.len() >= 512usize && st.len() >= 6usize && out_end <= dst.len() && dst_off <= out_end && fast_end + 8usize <= src.len()
{
  let mut byte_pos: usize = st[0] as usize
  let mut bb: u64 = st[1]
  let mut bc: u32 = st[2] as u32
  let mut out_p: usize = st[3] as usize

  while byte_pos <= fast_end {
    if bc < 38u32 {
      let lo: u64 = load_le32(src, byte_pos) as u64
      let hi: u64 = load_le32(src, byte_pos + 4usize) as u64
      bb = bb | ((lo | (hi << 32u64)) << ((bc as u64) & 63u64))
      let adv: u32 = (63u32 - bc) >> 3u32
      byte_pos = byte_pos + (adv as usize)
      bc = bc | 56u32
    }

    let entry: u32 = lit_fast[(bb & 2047u64) as usize]
    if entry == 0u32 {
      st[0] = byte_pos as u64
      st[1] = bb
      st[2] = bc as u64
      st[3] = out_p as u64
      return -100i64
    }
    let clen: u32 = entry & 15u32
    bb = bb >> ((clen as u64) & 63u64)
    bc = bc - clen

    if entry < 1073741824u32 {
      if out_p >= out_end { return -31i64 }
      dst[out_p] = (entry >> 16u32) as u8
      out_p = out_p + 1usize
      if bc >= 11u32 && out_p < out_end {
        let e2: u32 = lit_fast[(bb & 2047u64) as usize]
        if e2 != 0u32 && e2 < 1073741824u32 {
          let c2: u32 = e2 & 15u32
          bb = bb >> ((c2 as u64) & 63u64)
          bc = bc - c2
          dst[out_p] = (e2 >> 16u32) as u8
          out_p = out_p + 1usize
          if bc >= 11u32 && out_p < out_end {
            let e3: u32 = lit_fast[(bb & 2047u64) as usize]
            if e3 != 0u32 && e3 < 1073741824u32 {
              let c3: u32 = e3 & 15u32
              bb = bb >> ((c3 as u64) & 63u64)
              bc = bc - c3
              dst[out_p] = (e3 >> 16u32) as u8
              out_p = out_p + 1usize
              if bc >= 11u32 && out_p < out_end {
                let e4: u32 = lit_fast[(bb & 2047u64) as usize]
                if e4 != 0u32 && e4 < 1073741824u32 {
                  let c4: u32 = e4 & 15u32
                  bb = bb >> ((c4 as u64) & 63u64)
                  bc = bc - c4
                  dst[out_p] = (e4 >> 16u32) as u8
                  out_p = out_p + 1usize
                }
              }
            }
          }
        }
      }
      continue
    }
    if entry < 2147483648u32 {
      st[0] = byte_pos as u64
      st[1] = bb
      st[2] = bc as u64
      st[3] = out_p as u64
      return (out_p - dst_off) as i64
    }

    let le: u32 = (entry >> 8u32) & 15u32
    let lbase: usize = ((entry >> 16u32) & 511u32) as usize
    let lval: usize = if le > 0u32 { (bb & ((1u64 << ((le as u64) & 63u64)) - 1u64)) as usize } else { 0usize }
    let bb_after_l: u64 = bb >> ((le as u64) & 63u64)
    let bc_after_l: u32 = bc - le
    let dentry: u32 = dist_fast[(bb_after_l & 511u64) as usize]
    if dentry == 0u32 {
      st[0] = byte_pos as u64
      st[1] = bb_after_l
      st[2] = bc_after_l as u64
      st[3] = out_p as u64
      st[4] = (lbase + lval) as u64
      return -101i64
    }
    let mlen: usize = lbase + lval
    let dclen: u32 = dentry & 15u32
    let de: u32 = (dentry >> 8u32) & 15u32
    let dbase: usize = (dentry >> 16u32) as usize
    bb = bb_after_l >> ((dclen as u64) & 63u64)
    bc = bc_after_l - dclen
    let dval: usize = if de > 0u32 { (bb & ((1u64 << ((de as u64) & 63u64)) - 1u64)) as usize } else { 0usize }
    bb = bb >> ((de as u64) & 63u64)
    bc = bc - de
    let dist: usize = dbase + dval

    let out_cur: usize = out_p - dst_off
    if dist == 0usize || dist > out_cur { return -39i64 }
    if out_p + mlen > out_end { return -40i64 }
    let mut src_m: usize = out_p - dist
    let mut rem_m: usize = mlen
    if dist >= 8usize && rem_m >= 8usize {
      store_le32(dst, out_p, load_le32(dst, src_m))
      store_le32(dst, out_p + 4usize, load_le32(dst, src_m + 4usize))
      out_p = out_p + 8usize
      src_m = src_m + 8usize
      rem_m = rem_m - 8usize
      if rem_m >= 8usize {
        store_le32(dst, out_p, load_le32(dst, src_m))
        store_le32(dst, out_p + 4usize, load_le32(dst, src_m + 4usize))
        out_p = out_p + 8usize
        src_m = src_m + 8usize
        rem_m = rem_m - 8usize
      }
    }
    if dist >= 4usize && rem_m >= 4usize {
      store_le32(dst, out_p, load_le32(dst, src_m))
      out_p = out_p + 4usize
      src_m = src_m + 4usize
      rem_m = rem_m - 4usize
      while rem_m >= 4usize {
        store_le32(dst, out_p, load_le32(dst, src_m))
        out_p = out_p + 4usize
        src_m = src_m + 4usize
        rem_m = rem_m - 4usize
      }
    }
    while rem_m > 0usize {
      dst[out_p] = dst[src_m]
      out_p = out_p + 1usize
      src_m = src_m + 1usize
      rem_m = rem_m - 1usize
    }
  }

  st[0] = byte_pos as u64
  st[1] = bb
  st[2] = bc as u64
  st[3] = out_p as u64
  return -100i64
}

// Driver combining the zero-spill inflate_fast_loop with exact slow/tail fallback.
fn inflate_fast_block(
  src: &[u8],
  data_end: usize,
  dst: &mut [u8],
  dst_off: usize,
  dst_cap: usize,
  out_len_init: usize,
  bp_arr: &mut [usize],
  lit_fast: &[u32],
  lit_count: &[i32],
  lit_sym: &[i32],
  dist_fast: &[u32],
  dist_count: &[i32],
  dist_sym: &[i32],
  len_base: &[i32],
  len_ext: &[i32],
  dist_base: &[i32],
  dist_ext: &[i32]
) -> i64
  requires lit_fast.len() >= 2048usize
  requires dist_fast.len() >= 512usize
  requires bp_arr.len() >= 1usize
  requires len_base.len() >= 29usize
  requires len_ext.len() >= 29usize
  requires dist_base.len() >= 30usize
  requires dist_ext.len() >= 30usize
{
  region sr {
    let st: &mut [u64] = alloc<u64>(6usize) in sr
    let mut cur_bp: usize = bp_arr[0]
    let max_bits_total: usize = data_end << 3usize
    let mut byte_pos: usize = cur_bp >> 3usize
    let mut bb: u64 = 0u64
    let mut bc: u32 = 0u32
    let skip_bits: u32 = (cur_bp & 7usize) as u32
    if byte_pos < data_end {
      bb = (src[byte_pos] as u64) >> ((skip_bits as u64) & 63u64)
      bc = 8u32 - skip_bits
      byte_pos = byte_pos + 1usize
    }
    let fast_end: usize = if data_end >= 8usize { data_end - 8usize } else { 0usize }
    let has_fast_end: bool = data_end >= 8usize && data_end <= src.len()
    let mut out_p: usize = dst_off + out_len_init
    let out_end: usize = dst_off + dst_cap

    while true {
      if has_fast_end && byte_pos <= fast_end && fast_end + 8usize <= src.len() && out_end <= dst.len() && dst_off <= out_end {
        st[0] = byte_pos as u64
        st[1] = bb
        st[2] = bc as u64
        st[3] = out_p as u64
        st[4] = 0u64
        let rc: i64 = inflate_fast_loop(src, fast_end, dst, dst_off, out_end, lit_fast, dist_fast, st)
        byte_pos = st[0] as usize
        bb = st[1]
        bc = st[2] as u32
        out_p = st[3] as usize
        if rc >= 0i64 {
          bp_arr[0] = (byte_pos << 3usize) - (bc as usize)
          if bp_arr[0] > max_bits_total { return -32i64 }
          return rc
        }
        if rc == -101i64 {
          // Rare >9-bit distance after valid packed length
          let mlen: usize = st[4] as usize
          bp_arr[0] = (byte_pos << 3usize) - (bc as usize)
          let dsym_s: i32 = dec_huff_slow(src, data_end, bp_arr, dist_count, dist_sym)
          if dsym_s < 0i32 || dsym_s >= 30i32 { return -36i64 }
          cur_bp = bp_arr[0]
          byte_pos = cur_bp >> 3usize
          let sb_s: u32 = (cur_bp & 7usize) as u32
          bb = 0u64
          bc = 0u32
          if byte_pos < data_end {
            bb = (src[byte_pos] as u64) >> ((sb_s as u64) & 63u64)
            bc = 8u32 - sb_s
            byte_pos = byte_pos + 1usize
          }
          let de_s: u32 = dist_ext[dsym_s as usize] as u32
          if bc < de_s {
            while bc <= 56u32 && byte_pos < data_end {
              bb = bb | ((src[byte_pos] as u64) << ((bc as u64) & 63u64))
              bc = bc + 8u32
              byte_pos = byte_pos + 1usize
            }
            if bc < de_s { return -38i64 }
          }
          let dval_s: usize = if de_s > 0u32 { (bb & ((1u64 << ((de_s as u64) & 63u64)) - 1u64)) as usize } else { 0usize }
          bb = bb >> ((de_s as u64) & 63u64)
          bc = bc - de_s
          let dist_s: usize = (dist_base[dsym_s as usize] as usize) + dval_s
          let out_cur_s: usize = out_p - dst_off
          if dist_s == 0usize || dist_s > out_cur_s { return -39i64 }
          if out_p + mlen > out_end { return -40i64 }
          let mut sm_s: usize = out_p - dist_s
          let mut rm_s: usize = mlen
          while rm_s > 0usize {
            dst[out_p] = dst[sm_s]
            out_p = out_p + 1usize
            sm_s = sm_s + 1usize
            rm_s = rm_s - 1usize
          }
          continue
        }
        if rc != -100i64 { return rc }
      }

      // Single-symbol exact tail / >11-bit lit fallback (returns to inflate_fast_loop next iter!)
      if bc < 38u32 {
        if has_fast_end && byte_pos <= fast_end {
          let lo: u64 = load_le32(src, byte_pos) as u64
          let hi: u64 = load_le32(src, byte_pos + 4usize) as u64
          bb = bb | ((lo | (hi << 32u64)) << ((bc as u64) & 63u64))
          let adv: u32 = (63u32 - bc) >> 3u32
          byte_pos = byte_pos + (adv as usize)
          bc = bc | 56u32
        } else {
          while bc <= 56u32 && byte_pos < data_end {
            bb = bb | ((src[byte_pos] as u64) << ((bc as u64) & 63u64))
            bc = bc + 8u32
            byte_pos = byte_pos + 1usize
          }
        }
      }

      let entry: u32 = lit_fast[(bb & 2047u64) as usize]
      if entry != 0u32 {
        let clen: u32 = entry & 15u32
        if clen > bc { return -29i64 }
        bb = bb >> ((clen as u64) & 63u64)
        bc = bc - clen
        if entry < 1073741824u32 {
          if out_p >= out_end { return -31i64 }
          dst[out_p] = (entry >> 16u32) as u8
          out_p = out_p + 1usize
          continue
        }
        if entry < 2147483648u32 {
          bp_arr[0] = (byte_pos << 3usize) - (bc as usize)
          if bp_arr[0] > max_bits_total { return -32i64 }
          return (out_p - dst_off) as i64
        }
        let le: u32 = (entry >> 8u32) & 15u32
        let lbase: usize = ((entry >> 16u32) & 511u32) as usize
        if bc < le {
          while bc <= 56u32 && byte_pos < data_end {
            bb = bb | ((src[byte_pos] as u64) << ((bc as u64) & 63u64))
            bc = bc + 8u32
            byte_pos = byte_pos + 1usize
          }
          if bc < le { return -34i64 }
        }
        let lval: usize = if le > 0u32 { (bb & ((1u64 << ((le as u64) & 63u64)) - 1u64)) as usize } else { 0usize }
        bb = bb >> ((le as u64) & 63u64)
        bc = bc - le
        let mlen: usize = lbase + lval
        if bc < 28u32 {
          while bc <= 56u32 && byte_pos < data_end {
            bb = bb | ((src[byte_pos] as u64) << ((bc as u64) & 63u64))
            bc = bc + 8u32
            byte_pos = byte_pos + 1usize
          }
        }
        let dentry: u32 = dist_fast[(bb & 511u64) as usize]
        let mut de: u32 = 0u32
        let mut dbase: usize = 0usize
        if dentry != 0u32 {
          let dclen: u32 = dentry & 15u32
          if dclen > bc { return -35i64 }
          de = (dentry >> 8u32) & 15u32
          dbase = (dentry >> 16u32) as usize
          bb = bb >> ((dclen as u64) & 63u64)
          bc = bc - dclen
        } else {
          bp_arr[0] = (byte_pos << 3usize) - (bc as usize)
          let dsym: i32 = dec_huff_slow(src, data_end, bp_arr, dist_count, dist_sym)
          if dsym < 0i32 || dsym >= 30i32 { return -36i64 }
          cur_bp = bp_arr[0]
          byte_pos = cur_bp >> 3usize
          let sb3: u32 = (cur_bp & 7usize) as u32
          bb = 0u64
          bc = 0u32
          if byte_pos < data_end {
            bb = (src[byte_pos] as u64) >> ((sb3 as u64) & 63u64)
            bc = 8u32 - sb3
            byte_pos = byte_pos + 1usize
          }
          de = dist_ext[dsym as usize] as u32
          dbase = dist_base[dsym as usize] as usize
        }
        if bc < de {
          while bc <= 56u32 && byte_pos < data_end {
            bb = bb | ((src[byte_pos] as u64) << ((bc as u64) & 63u64))
            bc = bc + 8u32
            byte_pos = byte_pos + 1usize
          }
          if bc < de { return -38i64 }
        }
        let dval: usize = if de > 0u32 { (bb & ((1u64 << ((de as u64) & 63u64)) - 1u64)) as usize } else { 0usize }
        bb = bb >> ((de as u64) & 63u64)
        bc = bc - de
        let dist: usize = dbase + dval
        let out_cur: usize = out_p - dst_off
        if dist == 0usize || dist > out_cur { return -39i64 }
        if out_p + mlen > out_end { return -40i64 }
        let mut src_m: usize = out_p - dist
        let mut rem_m: usize = mlen
        while rem_m > 0usize {
          dst[out_p] = dst[src_m]
          out_p = out_p + 1usize
          src_m = src_m + 1usize
          rem_m = rem_m - 1usize
        }
        continue
      }

      bp_arr[0] = (byte_pos << 3usize) - (bc as usize)
      let sym: i32 = dec_huff_slow(src, data_end, bp_arr, lit_count, lit_sym)
      if sym < 0i32 { return -30i64 }
      cur_bp = bp_arr[0]
      byte_pos = cur_bp >> 3usize
      let sb2: u32 = (cur_bp & 7usize) as u32
      bb = 0u64
      bc = 0u32
      if byte_pos < data_end {
        bb = (src[byte_pos] as u64) >> ((sb2 as u64) & 63u64)
        bc = 8u32 - sb2
        byte_pos = byte_pos + 1usize
      }
      if sym < 256i32 {
        if out_p >= out_end { return -31i64 }
        dst[out_p] = sym as u8
        out_p = out_p + 1usize
      } else if sym == 256i32 {
        if bp_arr[0] > max_bits_total { return -32i64 }
        return (out_p - dst_off) as i64
      } else {
        let lidx: usize = (sym - 257i32) as usize
        if lidx >= 29usize { return -33i64 }
        let le: u32 = len_ext[lidx] as u32
        if bc < le {
          while bc <= 56u32 && byte_pos < data_end {
            bb = bb | ((src[byte_pos] as u64) << ((bc as u64) & 63u64))
            bc = bc + 8u32
            byte_pos = byte_pos + 1usize
          }
          if bc < le { return -34i64 }
        }
        let lval: usize = if le > 0u32 { (bb & ((1u64 << ((le as u64) & 63u64)) - 1u64)) as usize } else { 0usize }
        bb = bb >> ((le as u64) & 63u64)
        bc = bc - le
        let mlen: usize = (len_base[lidx] as usize) + lval
        if bc < 28u32 {
          while bc <= 56u32 && byte_pos < data_end {
            bb = bb | ((src[byte_pos] as u64) << ((bc as u64) & 63u64))
            bc = bc + 8u32
            byte_pos = byte_pos + 1usize
          }
        }
        let dentry: u32 = dist_fast[(bb & 511u64) as usize]
        let mut de: u32 = 0u32
        let mut dbase: usize = 0usize
        if dentry != 0u32 {
          let dclen: u32 = dentry & 15u32
          if dclen > bc { return -35i64 }
          de = (dentry >> 8u32) & 15u32
          dbase = (dentry >> 16u32) as usize
          bb = bb >> ((dclen as u64) & 63u64)
          bc = bc - dclen
        } else {
          bp_arr[0] = (byte_pos << 3usize) - (bc as usize)
          let dsym: i32 = dec_huff_slow(src, data_end, bp_arr, dist_count, dist_sym)
          if dsym < 0i32 || dsym >= 30i32 { return -36i64 }
          cur_bp = bp_arr[0]
          byte_pos = cur_bp >> 3usize
          let sb3: u32 = (cur_bp & 7usize) as u32
          bb = 0u64
          bc = 0u32
          if byte_pos < data_end {
            bb = (src[byte_pos] as u64) >> ((sb3 as u64) & 63u64)
            bc = 8u32 - sb3
            byte_pos = byte_pos + 1usize
          }
          de = dist_ext[dsym as usize] as u32
          dbase = dist_base[dsym as usize] as usize
        }
        if bc < de {
          while bc <= 56u32 && byte_pos < data_end {
            bb = bb | ((src[byte_pos] as u64) << ((bc as u64) & 63u64))
            bc = bc + 8u32
            byte_pos = byte_pos + 1usize
          }
          if bc < de { return -38i64 }
        }
        let dval: usize = if de > 0u32 { (bb & ((1u64 << ((de as u64) & 63u64)) - 1u64)) as usize } else { 0usize }
        bb = bb >> ((de as u64) & 63u64)
        bc = bc - de
        let dist: usize = dbase + dval
        let out_cur: usize = out_p - dst_off
        if dist == 0usize || dist > out_cur { return -39i64 }
        if out_p + mlen > out_end { return -40i64 }
        let mut src_m: usize = out_p - dist
        let mut rem_m: usize = mlen
        while rem_m > 0usize {
          dst[out_p] = dst[src_m]
          out_p = out_p + 1usize
          src_m = src_m + 1usize
          rem_m = rem_m - 1usize
        }
      }
    }
    return -30i64
  }
}

// Inflates raw RFC 1951 DEFLATE stream starting at src[start..data_end] into dst[dst_off..dst_off+dst_cap].
// Writes consumed byte count into consumed_out[0]. Returns decompressed byte count or negative error.
fn deflate_inflate_raw(
  src: &[u8],
  start: usize,
  data_end: usize,
  dst: &mut [u8],
  dst_off: usize,
  dst_cap: usize,
  consumed_out: &mut [usize],
  len_base: &[i32],
  len_ext: &[i32],
  dist_base: &[i32],
  dist_ext: &[i32],
  cl_order: &[usize]
) -> i64
  requires len_base.len() >= 29usize
  requires len_ext.len() >= 29usize
  requires dist_base.len() >= 30usize
  requires dist_ext.len() >= 30usize
{
  region ir {
    let bp_arr: &mut [usize] = alloc<usize>(1usize) in ir
    bp_arr[0] = start << 3usize

    let ll_lens: &mut [i32] = alloc<i32>(320usize) in ir
    let lit_count: &mut [i32] = alloc<i32>(16usize) in ir
    let lit_sym: &mut [i32] = alloc<i32>(288usize) in ir
    let lit_fast: &mut [u32] = alloc<u32>(2048usize) in ir
    let dist_count: &mut [i32] = alloc<i32>(16usize) in ir
    let dist_sym: &mut [i32] = alloc<i32>(32usize) in ir
    let dist_fast: &mut [u32] = alloc<u32>(512usize) in ir
    let cl_lens: &mut [i32] = alloc<i32>(19usize) in ir
    let cl_count: &mut [i32] = alloc<i32>(16usize) in ir
    let cl_sym: &mut [i32] = alloc<i32>(19usize) in ir
    let cl_fast: &mut [i32] = alloc<i32>(128usize) in ir
    let offs: &mut [i32] = alloc<i32>(16usize) in ir
    let d_tmp: &mut [i32] = alloc<i32>(32usize) in ir

    let mut out_len: usize = 0usize
    let mut bfinal: i32 = 0i32

    while bfinal == 0i32 {
      bfinal = dec_bits_read(src, data_end, bp_arr, 1usize)
      let btype: i32 = dec_bits_read(src, data_end, bp_arr, 2usize)
      if bfinal < 0i32 || btype < 0i32 { return -6i64 }
      if btype == 3i32 { return -7i64 }

      if btype == 0i32 {
        let rem: usize = bp_arr[0] & 7usize
        if rem != 0usize { bp_arr[0] = bp_arr[0] + (8usize - rem) }
        let off: usize = bp_arr[0] >> 3usize
        if off + 4usize > data_end { return -8i64 }
        let blen: usize = read_u16_le(src, off) as usize
        let nlen: usize = read_u16_le(src, off + 2usize) as usize
        if (blen ^ nlen) != 65535usize { return -9i64 }
        let dstart: usize = off + 4usize
        if dstart + blen > data_end { return -10i64 }
        if out_len + blen > dst_cap { return -11i64 }
        copy_bytes_pure(dst, dst_off + out_len, src, dstart, blen)
        out_len = out_len + blen
        bp_arr[0] = (dstart + blen) << 3usize
      } else {
        if btype == 1i32 {
          for s in 0usize..144usize { ll_lens[s] = 8i32 }
          for s in 144usize..256usize { ll_lens[s] = 9i32 }
          for s in 256usize..280usize { ll_lens[s] = 7i32 }
          for s in 280usize..288usize { ll_lens[s] = 8i32 }
          if dec_huff_build_lit(ll_lens, 288usize, lit_count, lit_sym, offs, lit_fast, 11usize, 2048usize, len_base, len_ext) != 0i32 {
            return -12i64
          }
          for s in 0usize..32usize { d_tmp[s] = 5i32 }
          if dec_huff_build_dist(d_tmp, 32usize, dist_count, dist_sym, offs, dist_fast, 9usize, 512usize, dist_base, dist_ext) != 0i32 {
            return -13i64
          }
        } else {
          let hlit_raw: i32 = dec_bits_read(src, data_end, bp_arr, 5usize)
          let hdist_raw: i32 = dec_bits_read(src, data_end, bp_arr, 5usize)
          let hclen_raw: i32 = dec_bits_read(src, data_end, bp_arr, 4usize)
          if hlit_raw < 0i32 || hdist_raw < 0i32 || hclen_raw < 0i32 { return -14i64 }
          let nlit: usize = (hlit_raw + 257i32) as usize
          let ndist: usize = (hdist_raw + 1i32) as usize
          let nclen: usize = (hclen_raw + 4i32) as usize
          if nlit > 286usize || ndist > 30usize { return -15i64 }
          for i in 0usize..19usize { cl_lens[i] = 0i32 }
          for i in 0usize..nclen {
            let v: i32 = dec_bits_read(src, data_end, bp_arr, 3usize)
            if v < 0i32 { return -16i64 }
            cl_lens[cl_order[i]] = v
          }
          if dec_huff_build(cl_lens, 19usize, cl_count, cl_sym, offs, cl_fast, 7usize, 128usize) != 0i32 {
            return -17i64
          }
          let total_ll: usize = nlit + ndist
          let mut idx: usize = 0usize
          while idx < total_ll {
            let sym: i32 = dec_huff_slow(src, data_end, bp_arr, cl_count, cl_sym)
            if sym < 0i32 { return -18i64 }
            if sym < 16i32 {
              ll_lens[idx] = sym
              idx = idx + 1usize
            } else if sym == 16i32 {
              if idx == 0usize { return -19i64 }
              let ex: i32 = dec_bits_read(src, data_end, bp_arr, 2usize)
              if ex < 0i32 { return -20i64 }
              let rep: usize = (ex + 3i32) as usize
              if idx + rep > total_ll { return -21i64 }
              let prev_l: i32 = ll_lens[idx - 1usize]
              for _r in 0usize..rep { ll_lens[idx] = prev_l; idx = idx + 1usize }
            } else if sym == 17i32 {
              let ex: i32 = dec_bits_read(src, data_end, bp_arr, 3usize)
              if ex < 0i32 { return -22i64 }
              let rep: usize = (ex + 3i32) as usize
              if idx + rep > total_ll { return -23i64 }
              for _r in 0usize..rep { ll_lens[idx] = 0i32; idx = idx + 1usize }
            } else if sym == 18i32 {
              let ex: i32 = dec_bits_read(src, data_end, bp_arr, 7usize)
              if ex < 0i32 { return -24i64 }
              let rep: usize = (ex + 11i32) as usize
              if idx + rep > total_ll { return -25i64 }
              for _r in 0usize..rep { ll_lens[idx] = 0i32; idx = idx + 1usize }
            } else {
              return -26i64
            }
          }
          if dec_huff_build_lit(ll_lens, nlit, lit_count, lit_sym, offs, lit_fast, 11usize, 2048usize, len_base, len_ext) != 0i32 {
            return -27i64
          }
          for i in 0usize..ndist { d_tmp[i] = ll_lens[nlit + i] }
          if dec_huff_build_dist(d_tmp, ndist, dist_count, dist_sym, offs, dist_fast, 9usize, 512usize, dist_base, dist_ext) != 0i32 {
            return -28i64
          }
        }

        let next_out: i64 = inflate_fast_block(
          src, data_end, dst, dst_off, dst_cap, out_len, bp_arr,
          lit_fast, lit_count, lit_sym, dist_fast, dist_count, dist_sym,
          len_base, len_ext, dist_base, dist_ext
        )
        if next_out < 0i64 { return next_out }
        out_len = next_out as usize
      }
    }

    let final_byte: usize = (bp_arr[0] + 7usize) >> 3usize
    consumed_out[0] = final_byte - start
    return out_len as i64
  }
}

// ============================================================================
// Pure-Phase DOS <-> Unix Timestamp Helpers (Howard Hinnant Civil Calendar)
// ============================================================================

fn unix_to_dos(sec: u64, out_time: &mut [u32], out_date: &mut [u32]) -> () {
  let days: i64 = (sec / 86400u64) as i64
  let rem: u64 = sec % 86400u64
  let hh: u64 = rem / 3600u64
  let mm: u64 = (rem % 3600u64) / 60u64
  let ss: u64 = rem % 60u64

  let z: i64 = days + 719468i64
  let era: i64 = (if z >= 0i64 { z } else { z - 146096i64 }) / 146097i64
  let doe: u64 = (z - era * 146097i64) as u64
  let yoe: u64 = (doe - doe / 1460u64 + doe / 36524u64 - doe / 146096u64) / 365u64
  let y: i64 = (yoe as i64) + era * 400i64
  let doy: u64 = doe - (365u64 * yoe + yoe / 4u64 - yoe / 100u64)
  let mp: u64 = (5u64 * doy + 2u64) / 153u64
  let d: u64 = doy - (153u64 * mp + 2u64) / 5u64 + 1u64
  let m: u64 = if mp < 10u64 { mp + 3u64 } else { mp - 9u64 }
  let mut year: i64 = if m <= 2u64 { y + 1i64 } else { y }

  if year < 1980i64 {
    out_time[0] = 0u32
    out_date[0] = 33u32 // 1980-01-01
    return
  }
  if year > 2107i64 { year = 2107i64 }
  let dt: u32 = (((hh & 31u64) << 11u64) | ((mm & 63u64) << 5u64) | ((ss >> 1u64) & 31u64)) as u32
  let dd: u32 = (((((year - 1980i64) as u64) & 127u64) << 9u64) | ((m & 15u64) << 5u64) | (d & 31u64)) as u32
  out_time[0] = dt
  out_date[0] = dd
}

fn dos_to_unix(dos_time: u32, dos_date: u32) -> u64 {
  let year: u64 = (((dos_date >> 9u32) & 127u32) as u64) + 1980u64
  let mut m: u64 = ((dos_date >> 5u32) & 15u32) as u64
  let mut d: u64 = (dos_date & 31u32) as u64
  if m < 1u64 || m > 12u64 { m = 1u64 }
  if d < 1u64 || d > 31u64 { d = 1u64 }
  let hh: u64 = ((dos_time >> 11u32) & 31u32) as u64
  let mm: u64 = ((dos_time >> 5u32) & 63u32) as u64
  let ss: u64 = ((dos_time & 31u32) as u64) * 2u64

  let y: u64 = if m <= 2u64 { year - 1u64 } else { year }
  let era: u64 = y / 400u64
  let yoe: u64 = y - era * 400u64
  let mp: u64 = if m > 2u64 { m - 3u64 } else { m + 9u64 }
  let doy: u64 = (153u64 * mp + 2u64) / 5u64 + d - 1u64
  let doe: u64 = yoe * 365u64 + yoe / 4u64 - yoe / 100u64 + doy
  let days_abs: u64 = era * 146097u64 + doe
  if days_abs < 719468u64 { return 0u64 }
  let days: u64 = days_abs - 719468u64
  return days * 86400u64 + hh * 3600u64 + mm * 60u64 + ss
}

// ============================================================================
// Security Guards: Zip-Slip Path & Escaping Symlink Validation
// ============================================================================

fn has_control_or_backslash(buf: &[u8], off: usize, len: usize) -> bool {
  for i in 0usize..len {
    let ch: u8 = buf[off + i]
    if ch < 32u8 || ch == 127u8 || ch == 92u8 { return true }
  }
  return false
}

fn is_safe_zip_path(buf: &[u8], off: usize, len: usize) -> bool {
  if len == 0usize || len > 4094usize { return false }
  if buf[off] == 47u8 || buf[off] == 92u8 { return false }
  if len >= 2usize && buf[off + 1usize] == 58u8 { return false } // drive prefix C:
  if has_control_or_backslash(buf, off, len) || !name_means_the_same_here(buf, off, len) { return false }
  let mut i: usize = 0usize
  while i < len {
    let mut j: usize = i
    while j < len && buf[off + j] != 47u8 { j = j + 1usize }
    let clen: usize = j - i
    if clen == 2usize && buf[off + i] == 46u8 && buf[off + i + 1usize] == 46u8 {
      return false
    }
    i = if j < len { j + 1usize } else { len }
  }
  return true
}

fn zip_path_parent_depth(buf: &[u8], off: usize, len: usize) -> usize {
  let mut eff_len: usize = len
  while eff_len > 0usize && buf[off + eff_len - 1usize] == 47u8 { eff_len = eff_len - 1usize }
  let mut last_sl: usize = 0usize
  let mut has_sl: bool = false
  for i in 0usize..eff_len {
    if buf[off + i] == 47u8 {
      last_sl = i
      has_sl = true
    }
  }
  if !has_sl { return 0usize }
  let mut depth: usize = 0usize
  let mut i: usize = 0usize
  while i < last_sl {
    let mut j: usize = i
    while j < last_sl && buf[off + j] != 47u8 { j = j + 1usize }
    let clen: usize = j - i
    if clen > 0usize && !(clen == 1usize && buf[off + i] == 46u8) {
      depth = depth + 1usize
    }
    i = if j < last_sl { j + 1usize } else { last_sl }
  }
  return depth
}

fn is_safe_symlink_target(
  path_buf: &[u8],
  path_off: usize,
  path_len: usize,
  tgt_buf: &[u8],
  tgt_off: usize,
  tgt_len: usize
) -> bool {
  if tgt_len == 0usize || tgt_len > 4093usize { return false }
  if tgt_buf[tgt_off] == 47u8 || tgt_buf[tgt_off] == 92u8 { return false }
  if has_control_or_backslash(tgt_buf, tgt_off, tgt_len) || !name_means_the_same_here(tgt_buf, tgt_off, tgt_len) { return false }
  let mut depth: usize = zip_path_parent_depth(path_buf, path_off, path_len)
  let mut seen_normal: bool = false
  let mut i: usize = 0usize
  while i < tgt_len {
    let mut j: usize = i
    while j < tgt_len && tgt_buf[tgt_off + j] != 47u8 { j = j + 1usize }
    let clen: usize = j - i
    if clen == 2usize && tgt_buf[tgt_off + i] == 46u8 && tgt_buf[tgt_off + i + 1usize] == 46u8 {
      if seen_normal || depth == 0usize { return false }
      depth = depth - 1usize
    } else if clen > 0usize && !(clen == 1usize && tgt_buf[tgt_off + i] == 46u8) {
      seen_normal = true
      depth = depth + 1usize
    }
    i = if j < tgt_len { j + 1usize } else { tgt_len }
  }
  return true
}

// ============================================================================
// Parallel Per-Entry Compression, Verification & Decompression (par for)
// ============================================================================

#tile(64, 64)
#tile(256, 256)
fn zip_compress_wave_par(
  raw_buf: &[u8],
  wave_raw_offs: &[usize],
  wave_raw_lens: &[usize],
  wave_n: usize,
  comp_stride: usize,
  force_store: bool,
  level: i32,
  crc_tbl: &[u32],
  len_base: &[i32],
  len_ext: &[i32],
  dist_base: &[i32],
  dist_ext: &[i32],
  len_to_sym: &[u16],
  dist_code_tbl: &[u8],
  cl_order: &[usize],
  comp_out: &mut [u8],
  comp_lens: &mut [usize],
  comp_methods: &mut [u16],
  comp_crcs: &mut [u32],
  use_par: bool
) -> ()
  requires crc_tbl.len() >= 2048usize
  requires len_base.len() >= 29usize
  requires len_ext.len() >= 29usize
  requires dist_base.len() >= 30usize
  requires dist_ext.len() >= 30usize
  requires len_to_sym.len() >= 260usize
  requires dist_code_tbl.len() >= 512usize
  requires cl_order.len() >= 19usize
  requires wave_raw_offs.len() >= wave_n
  requires wave_raw_lens.len() >= wave_n
  requires comp_lens.len() >= wave_n
  requires comp_methods.len() >= wave_n
  requires comp_crcs.len() >= wave_n
  requires comp_out.len() >= wave_n * comp_stride
{
  if use_par && wave_n > 1usize {
    par for c in 0usize..wave_n {
      region loc {
        let roff: usize = wave_raw_offs[c]
        let rlen: usize = wave_raw_lens[c]
        if roff + rlen > raw_buf.len() {
          comp_crcs[c] = 0u32
          comp_lens[c] = 0usize
          comp_methods[c] = 65535u16
        } else {
        let crc: u32 = crc32_range(crc_tbl, raw_buf, roff, roff + rlen)
        comp_crcs[c] = crc
        let base: usize = c * comp_stride
        if force_store || rlen == 0usize {
          for k in 0usize..comp_stride {
            if k >= rlen { break }
            comp_out[base + k] = raw_buf[roff + k]
          }
          comp_lens[c] = rlen
          comp_methods[c] = 0u16
        } else {
          let tmp: &mut [u8] = alloc<u8>(comp_stride) in loc
          let clen: usize = deflate_compress_stream(
            raw_buf, roff, rlen, tmp, 0usize, comp_stride, level,
            len_base, len_ext, dist_base, dist_ext, len_to_sym, dist_code_tbl, cl_order
          )
          if clen > 0usize && clen < rlen {
            for k in 0usize..comp_stride {
              if k >= clen { break }
              comp_out[base + k] = tmp[k]
            }
            comp_lens[c] = clen
            comp_methods[c] = 8u16
          } else {
            for k in 0usize..comp_stride {
              if k >= rlen { break }
              comp_out[base + k] = raw_buf[roff + k]
            }
            comp_lens[c] = rlen
            comp_methods[c] = 0u16
          }
        }
        }
      }
    }
  } else {
    region loc {
      let tmp: &mut [u8] = alloc<u8>(comp_stride) in loc
      for c in 0usize..wave_n {
        let roff: usize = wave_raw_offs[c]
        let rlen: usize = wave_raw_lens[c]
        if roff + rlen > raw_buf.len() {
          comp_crcs[c] = 0u32
          comp_lens[c] = 0usize
          comp_methods[c] = 65535u16
        } else {
        let crc: u32 = crc32_range(crc_tbl, raw_buf, roff, roff + rlen)
        comp_crcs[c] = crc
        let base: usize = c * comp_stride
        if force_store || rlen == 0usize {
          copy_bytes_pure(comp_out, base, raw_buf, roff, rlen)
          comp_lens[c] = rlen
          comp_methods[c] = 0u16
        } else {
          let clen: usize = deflate_compress_stream(
            raw_buf, roff, rlen, tmp, 0usize, comp_stride, level,
            len_base, len_ext, dist_base, dist_ext, len_to_sym, dist_code_tbl, cl_order
          )
          if clen > 0usize && clen < rlen {
            copy_bytes_pure(comp_out, base, tmp, 0usize, clen)
            comp_lens[c] = clen
            comp_methods[c] = 8u16
          } else {
            copy_bytes_pure(comp_out, base, raw_buf, roff, rlen)
            comp_lens[c] = rlen
            comp_methods[c] = 0u16
          }
        }
        }
      }
    }
  }
}

#tile(256, 256)
fn zip_verify_entries_par(
  arch: &[u8],
  data_offs: &[usize],
  comp_lens: &[usize],
  uncomp_lens: &[usize],
  methods: &[u16],
  exp_crcs: &[u32],
  n_ent: usize,
  crc_tbl: &[u32],
  len_base: &[i32],
  len_ext: &[i32],
  dist_base: &[i32],
  dist_ext: &[i32],
  cl_order: &[usize],
  status_out: &mut [i32],
  use_par: bool
) -> ()
  requires crc_tbl.len() >= 2048usize
  requires len_base.len() >= 29usize
  requires len_ext.len() >= 29usize
  requires dist_base.len() >= 30usize
  requires dist_ext.len() >= 30usize
  requires data_offs.len() >= n_ent
  requires comp_lens.len() >= n_ent
  requires uncomp_lens.len() >= n_ent
  requires methods.len() >= n_ent
  requires exp_crcs.len() >= n_ent
  requires status_out.len() >= n_ent
{
  if use_par && n_ent > 1usize {
    par for c in 0usize..n_ent {
      region loc {
        let doff: usize = data_offs[c]
        let clen: usize = comp_lens[c]
        let ulen: usize = uncomp_lens[c]
        let meth: u16 = methods[c]
        let ecrc: u32 = exp_crcs[c]
        if meth == 0u16 {
          if clen != ulen || doff + ulen > arch.len() {
            status_out[c] = 3i32
          } else {
            let calc: u32 = crc32_range(crc_tbl, arch, doff, doff + ulen)
            status_out[c] = if calc == ecrc { 0i32 } else { 3i32 }
          }
        } else {
          let alloc_sz: usize = if ulen > 0usize { ulen } else { 1usize }
          let tmp: &mut [u8] = alloc<u8>(alloc_sz) in loc
          let cons: &mut [usize] = alloc<usize>(1usize) in loc
          cons[0] = 0usize
          let res: i64 = deflate_inflate_raw(
            arch, doff, doff + clen, tmp, 0usize, ulen, cons,
            len_base, len_ext, dist_base, dist_ext, cl_order
          )
          if res < 0i64 || (res as usize) != ulen || ulen > tmp.len() {
            status_out[c] = 3i32
          } else {
            let calc: u32 = crc32_range(crc_tbl, tmp, 0usize, ulen)
            status_out[c] = if calc == ecrc { 0i32 } else { 3i32 }
          }
        }
      }
    }
  } else {
    region loc {
      let mut max_u: usize = 1usize
      for c in 0usize..n_ent {
        if uncomp_lens[c] > max_u { max_u = uncomp_lens[c] }
      }
      let tmp: &mut [u8] = alloc<u8>(max_u) in loc
      let cons: &mut [usize] = alloc<usize>(1usize) in loc
      for c in 0usize..n_ent {
        let doff: usize = data_offs[c]
        let clen: usize = comp_lens[c]
        let ulen: usize = uncomp_lens[c]
        let meth: u16 = methods[c]
        let ecrc: u32 = exp_crcs[c]
        if meth == 0u16 {
          if clen != ulen || doff + ulen > arch.len() {
            status_out[c] = 3i32
          } else {
            let calc: u32 = crc32_range(crc_tbl, arch, doff, doff + ulen)
            status_out[c] = if calc == ecrc { 0i32 } else { 3i32 }
          }
        } else {
          cons[0] = 0usize
          let res: i64 = deflate_inflate_raw(
            arch, doff, doff + clen, tmp, 0usize, ulen, cons,
            len_base, len_ext, dist_base, dist_ext, cl_order
          )
          if res < 0i64 || (res as usize) != ulen || ulen > tmp.len() {
            status_out[c] = 3i32
          } else {
            let calc: u32 = crc32_range(crc_tbl, tmp, 0usize, ulen)
            status_out[c] = if calc == ecrc { 0i32 } else { 3i32 }
          }
        }
      }
    }
  }
}

#tile(256, 256)
fn zip_inflate_wave_par(
  arch: &[u8],
  w_doffs: &[usize],
  w_clens: &[usize],
  w_ulens: &[usize],
  w_meths: &[u16],
  w_crcs: &[u32],
  wave_n: usize,
  out_stride: usize,
  crc_tbl: &[u32],
  len_base: &[i32],
  len_ext: &[i32],
  dist_base: &[i32],
  dist_ext: &[i32],
  cl_order: &[usize],
  wave_out: &mut [u8],
  status_out: &mut [i32],
  use_par: bool
) -> ()
  requires crc_tbl.len() >= 2048usize
  requires len_base.len() >= 29usize
  requires len_ext.len() >= 29usize
  requires dist_base.len() >= 30usize
  requires dist_ext.len() >= 30usize
  requires w_doffs.len() >= wave_n
  requires w_clens.len() >= wave_n
  requires w_ulens.len() >= wave_n
  requires w_meths.len() >= wave_n
  requires w_crcs.len() >= wave_n
  requires status_out.len() >= wave_n
  requires wave_out.len() >= wave_n * out_stride
{
  if use_par && wave_n > 1usize {
    par for c in 0usize..wave_n {
      region loc {
        let doff: usize = w_doffs[c]
        let clen: usize = w_clens[c]
        let ulen: usize = w_ulens[c]
        let meth: u16 = w_meths[c]
        let ecrc: u32 = w_crcs[c]
        let base: usize = c * out_stride
        if meth == 0u16 {
          if clen != ulen || doff + ulen > arch.len() {
            status_out[c] = 3i32
          } else {
            let calc: u32 = crc32_range(crc_tbl, arch, doff, doff + ulen)
            if calc != ecrc {
              status_out[c] = 3i32
            } else {
              for k in 0usize..out_stride {
                if k >= ulen { break }
                wave_out[base + k] = arch[doff + k]
              }
              status_out[c] = 0i32
            }
          }
        } else {
          let alloc_sz: usize = if ulen > 0usize { ulen } else { 1usize }
          let tmp: &mut [u8] = alloc<u8>(alloc_sz) in loc
          let cons: &mut [usize] = alloc<usize>(1usize) in loc
          cons[0] = 0usize
          let res: i64 = deflate_inflate_raw(
            arch, doff, doff + clen, tmp, 0usize, ulen, cons,
            len_base, len_ext, dist_base, dist_ext, cl_order
          )
          if res < 0i64 || (res as usize) != ulen || ulen > tmp.len() {
            status_out[c] = 3i32
          } else {
            let calc: u32 = crc32_range(crc_tbl, tmp, 0usize, ulen)
            if calc != ecrc {
              status_out[c] = 3i32
            } else {
              for k in 0usize..out_stride {
                if k >= ulen { break }
                wave_out[base + k] = tmp[k]
              }
              status_out[c] = 0i32
            }
          }
        }
      }
    }
  } else {
    region loc {
      let cons: &mut [usize] = alloc<usize>(1usize) in loc
      for c in 0usize..wave_n {
        let doff: usize = w_doffs[c]
        let clen: usize = w_clens[c]
        let ulen: usize = w_ulens[c]
        let meth: u16 = w_meths[c]
        let ecrc: u32 = w_crcs[c]
        let base: usize = c * out_stride
        if meth == 0u16 {
          if clen != ulen || doff + ulen > arch.len() {
            status_out[c] = 3i32
          } else {
            let calc: u32 = crc32_range(crc_tbl, arch, doff, doff + ulen)
            if calc != ecrc {
              status_out[c] = 3i32
            } else {
              copy_bytes_pure(wave_out, base, arch, doff, ulen)
              status_out[c] = 0i32
            }
          }
        } else {
          cons[0] = 0usize
          let res: i64 = deflate_inflate_raw(
            arch, doff, doff + clen, wave_out, base, ulen, cons,
            len_base, len_ext, dist_base, dist_ext, cl_order
          )
          if res < 0i64 || (res as usize) != ulen || base + ulen > wave_out.len() {
            status_out[c] = 3i32
          } else {
            let calc: u32 = crc32_range(crc_tbl, wave_out, base, base + ulen)
            status_out[c] = if calc == ecrc { 0i32 } else { 3i32 }
          }
        }
      }
    }
  }
}

// ============================================================================
// Formatting, ANSI Phase Quantum Colors & POSIX I/O Helpers
// ============================================================================

fn b_u8(out: &mut [u8], pos: usize, cap: usize, ch: u8) -> usize {
  if pos < cap { out[pos] = ch; return pos + 1usize }
  return pos
}

fn b_str(out: &mut [u8], pos: usize, cap: usize, s: str) -> usize {
  let slen: usize = s.len()
  let mut p: usize = pos
  for i in 0usize..slen {
    if p < cap {
      out[p] = str_byte(s, i)
      p = p + 1usize
    }
  }
  return p
}

fn b_bytes(out: &mut [u8], pos: usize, cap: usize, src: &[u8], off: usize, len: usize) -> usize {
  let mut p: usize = pos
  for i in 0usize..len {
    if p < cap {
      out[p] = src[off + i]
      p = p + 1usize
    }
  }
  return p
}

fn b_u64(out: &mut [u8], pos: usize, cap: usize, val: u64) -> usize {
  if val == 0u64 { return b_u8(out, pos, cap, 48u8) }
  region nr {
    let digs: &mut [u8] = alloc<u8>(24usize) in nr
    let mut v: u64 = val
    let mut n: usize = 0usize
    while v > 0u64 {
      digs[n] = (48u64 + (v % 10u64)) as u8
      v = v / 10u64
      n = n + 1usize
    }
    let mut p: usize = pos
    let mut i: usize = n
    while i > 0usize {
      i = i - 1usize
      p = b_u8(out, p, cap, digs[i])
    }
    return p
  }
}

fn b_hex32(out: &mut [u8], pos: usize, cap: usize, val: u32) -> usize {
  let mut p: usize = pos
  let mut shift: u32 = 28u32
  for _i in 0usize..8usize {
    let nib: u8 = ((val >> shift) & 15u32) as u8
    p = b_u8(out, p, cap, hex_nibble(nib))
    if shift >= 4u32 { shift = shift - 4u32 }
  }
  return p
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
  p = b_u8(out, p, cap, 109u8)
  return p
}

fn b_bold(out: &mut [u8], pos: usize, cap: usize, color: bool) -> usize {
  if !color { return pos }
  let p: usize = b_u8(out, pos, cap, 27u8)
  return b_str(out, p, cap, "[1m")
}

fn b_reset(out: &mut [u8], pos: usize, cap: usize, color: bool) -> usize {
  if !color { return pos }
  let p: usize = b_u8(out, pos, cap, 27u8)
  return b_str(out, p, cap, "[0m")
}

fn write_all_std(fd: i32, buf: &[u8], off: usize, len: usize) -> bool
  requires off <= buf.len() && len <= buf.len() - off
{
  let mut written: usize = 0usize
  while written < len {
    let start: usize = off + written
    let end: usize = off + len
    let w: i64 = write_fd_range(fd, &buf[start..end], end - start)
    if w <= 0i64 { return false }
    written = written + (w as usize)
  }
  return true
}

fn pwrite_all_std(fd: i32, buf: &[u8], len: usize, offset: u64) -> bool
  requires len <= buf.len()
{
  let mut written: usize = 0usize
  while written < len {
    let w: i64 = pwrite_fd_range(fd, &buf[written..len], len - written, (offset + (written as u64)) as i64)
    if w <= 0i64 { return false }
    written = written + (w as usize)
  }
  return true
}

fn read_exact_std(fd: i32, dst: &mut [u8], off: usize, need: usize) -> bool
  requires off <= dst.len() && need <= dst.len() - off
{
  let mut got: usize = 0usize
  while got < need {
    let s: usize = off + got
    let e: usize = off + need
    let nr: i64 = read_fd_range(fd, &mut dst[s..e], e - s)
    if nr <= 0i64 { return false }
    got = got + (nr as usize)
  }
  return true
}

fn write_lfh_hdr(
  hdr_buf: &mut [u8],
  rel_pool: &[u8],
  rel_off_i: usize,
  nlen: usize,
  method: u16,
  dos_t: u32,
  dos_d: u32,
  crc: u32,
  csz: u64,
  usz: u64,
  mtime: u64,
  need_z64: bool
) -> usize
  requires hdr_buf.len() >= 4608usize
{
  let extra_len: usize = 9usize + (if need_z64 { 20usize } else { 0usize })
  let ver_need: u32 = if need_z64 { 45u32 } else { 20u32 }
  write_u32_le(hdr_buf, 0usize, 0x04034b50u32)
  write_u16_le(hdr_buf, 4usize, ver_need)
  write_u16_le(hdr_buf, 6usize, 0x0800u32)
  write_u16_le(hdr_buf, 8usize, method as u32)
  write_u16_le(hdr_buf, 10usize, dos_t)
  write_u16_le(hdr_buf, 12usize, dos_d)
  write_u32_le(hdr_buf, 14usize, crc)
  write_u32_le(hdr_buf, 18usize, if need_z64 { 4294967295u32 } else { csz as u32 })
  write_u32_le(hdr_buf, 22usize, if need_z64 { 4294967295u32 } else { usz as u32 })
  write_u16_le(hdr_buf, 26usize, nlen as u32)
  write_u16_le(hdr_buf, 28usize, extra_len as u32)
  copy_bytes_pure(hdr_buf, 30usize, rel_pool, rel_off_i, nlen)
  let mut ex: usize = 30usize + nlen
  if need_z64 {
    write_u16_le(hdr_buf, ex, 1u32)
    write_u16_le(hdr_buf, ex + 2usize, 16u32)
    write_u64_le(hdr_buf, ex + 4usize, usz)
    write_u64_le(hdr_buf, ex + 12usize, csz)
    ex = ex + 20usize
  }
  write_u16_le(hdr_buf, ex, 0x5455u32)
  write_u16_le(hdr_buf, ex + 2usize, 5u32)
  hdr_buf[ex + 4usize] = 1u8
  write_u32_le(hdr_buf, ex + 5usize, (mtime & 4294967295u64) as u32)
  return ex + 9usize
}

fn stream_pack_entry_to_fd(
  ofd: i32,
  lfh_off: u64,
  full_pool: &[u8],
  full_off_i: usize,
  full_len_i: usize,
  rel_pool: &[u8],
  rel_off_i: usize,
  rel_len_i: usize,
  usz: u64,
  mtime: u64,
  dos_t: u32,
  dos_d: u32,
  force_store: bool,
  force_zip64: bool,
  level: i32,
  crc_tbl: &[u32],
  len_base: &[i32],
  len_ext: &[i32],
  dist_base: &[i32],
  dist_ext: &[i32],
  len_to_sym: &[u16],
  dist_code_tbl: &[u8],
  cl_order: &[usize],
  hdr_buf: &mut [u8],
  in_chunk: &mut [u8],
  out_chunk: &mut [u8],
  out_pos: &mut [usize],
  bbuf: &mut [u64],
  bcnt: &mut [u32],
  res_method: &mut [u16],
  res_clen: &mut [u64],
  res_crc: &mut [u32],
  res_hdr_len: &mut [usize]
) -> i32
  requires crc_tbl.len() >= 2048usize
  requires len_base.len() >= 29usize && len_ext.len() >= 29usize
  requires dist_base.len() >= 30usize && dist_ext.len() >= 30usize
  requires len_to_sym.len() >= 260usize && dist_code_tbl.len() >= 512usize
  requires cl_order.len() >= 19usize
  requires hdr_buf.len() >= 4608usize
  requires in_chunk.len() >= 262144usize
  requires out_chunk.len() >= 327680usize
  requires out_pos.len() >= 1usize && bbuf.len() >= 1usize && bcnt.len() >= 1usize
  requires res_method.len() >= 1usize && res_clen.len() >= 1usize
  requires res_crc.len() >= 1usize && res_hdr_len.len() >= 1usize
{
  let sz: u64 = usz
  let need_z64: bool = force_zip64 || sz >= 4294967295u64
  if full_off_i + full_len_i > full_pool.len() {
    print_str_fd(2i32, "phase_zip error: internal path bounds mismatch\n")
    return 1i32
  }
  let fd: i32 = open_ro(&full_pool[full_off_i..(full_off_i + full_len_i)])
  if fd < 0i32 {
    print_err_path("phase_zip cannot store: ", full_pool, full_off_i, full_len_i, " (file cannot be opened)\n")
    return 1i32
  }
  // Empty file fast path (0 B)
  if sz == 0u64 {
    let _cl0: i32 = close_fd(fd)
    let ex0: usize = write_lfh_hdr(hdr_buf, rel_pool, rel_off_i, rel_len_i, 0u16, dos_t, dos_d, 0u32, 0u64, 0u64, mtime, need_z64)
    let ok_w0: bool = if ex0 <= hdr_buf.len() { write_all_std(ofd, hdr_buf, 0usize, ex0) } else { false }
    if !ok_w0 {
      print_str_fd(2i32, "phase_zip error: write failed\n")
      return 1i32
    }
    res_method[0] = 0u16; res_clen[0] = 0u64; res_crc[0] = 0u32; res_hdr_len[0] = ex0
    return 0i32
  }
  let block_sz: usize = 262144usize
  let out_cap: usize = 327680usize
  // Small file fast path (<= 256 KiB): single read, compress in memory, single LFH write (zero seeks!)
  if sz <= (block_sz as u64) {
    let n: usize = sz as usize
    if n > in_chunk.len() {
      let _cl1a: i32 = close_fd(fd)
      print_str_fd(2i32, "phase_zip error: internal chunk bounds mismatch\n")
      return 1i32
    }
    if !read_exact_std(fd, in_chunk, 0usize, n) {
      let _cl1: i32 = close_fd(fd)
      print_err_path("phase_zip cannot store: ", full_pool, full_off_i, full_len_i, " (short read)\n")
      return 1i32
    }
    let _cl2: i32 = close_fd(fd)
    let crc: u32 = crc32_range(crc_tbl, in_chunk, 0usize, n)
    let mut use_def: bool = false
    let mut cl: usize = n
    if !force_store {
      out_pos[0] = 0usize; bbuf[0] = 0u64; bcnt[0] = 0u32
      let ok_b: bool = deflate_compress_block_into(
        in_chunk, 0usize, n, out_chunk, out_cap, out_pos, bbuf, bcnt, true, level,
        len_base, len_ext, dist_base, dist_ext, len_to_sym, dist_code_tbl, cl_order
      )
      if ok_b {
        if bcnt[0] > 0u32 { bw_flush(out_chunk, out_pos, out_cap, bbuf, bcnt) }
        if out_pos[0] > 0usize && out_pos[0] < n {
          use_def = true
          cl = out_pos[0]
        }
      }
    }
    let meth: u16 = if use_def { 8u16 } else { 0u16 }
    let ex_s: usize = write_lfh_hdr(hdr_buf, rel_pool, rel_off_i, rel_len_i, meth, dos_t, dos_d, crc, cl as u64, sz, mtime, need_z64)
    let ok_ws: bool = if ex_s <= hdr_buf.len() { write_all_std(ofd, hdr_buf, 0usize, ex_s) } else { false }
    if !ok_ws {
      print_str_fd(2i32, "phase_zip error: write failed\n")
      return 1i32
    }
    let ok_d: bool = if use_def {
      if cl <= out_chunk.len() { write_all_std(ofd, out_chunk, 0usize, cl) } else { false }
    } else {
      write_all_std(ofd, in_chunk, 0usize, n)
    }
    if !ok_d {
      print_str_fd(2i32, "phase_zip error: write failed\n")
      return 1i32
    }
    res_method[0] = meth; res_clen[0] = cl as u64; res_crc[0] = crc; res_hdr_len[0] = ex_s
    return 0i32
  }
  // Streaming large file path (> 256 KiB): fixed 256 KiB in + 320 KiB out buffers, constant RAM!
  let ex_p: usize = write_lfh_hdr(hdr_buf, rel_pool, rel_off_i, rel_len_i, 0u16, dos_t, dos_d, 0u32, 0u64, sz, mtime, need_z64)
  let ok_wp: bool = if ex_p <= hdr_buf.len() { write_all_std(ofd, hdr_buf, 0usize, ex_p) } else { false }
  if !ok_wp {
    let _cl3: i32 = close_fd(fd)
    print_str_fd(2i32, "phase_zip error: write failed\n")
    return 1i32
  }
  let data_off: u64 = lfh_off + (ex_p as u64)
  let mut crc_acc: u32 = 4294967295u32
  let mut total_comp: u64 = 0u64
  let mut fallback_store: bool = force_store
  if !force_store {
    out_pos[0] = 0usize; bbuf[0] = 0u64; bcnt[0] = 0u32
    let mut off: u64 = 0u64
    while off < sz {
      let mut take: usize = block_sz
      if sz - off < (take as u64) { take = (sz - off) as usize }
      if take > in_chunk.len() {
        let _cl4a: i32 = close_fd(fd)
        print_str_fd(2i32, "phase_zip error: internal chunk bounds mismatch\n")
        return 1i32
      }
      if !read_exact_std(fd, in_chunk, 0usize, take) {
        let _cl4: i32 = close_fd(fd)
        print_err_path("phase_zip cannot store: ", full_pool, full_off_i, full_len_i, " (short read)\n")
        return 1i32
      }
      crc_acc = crc32_update(crc_tbl, crc_acc, in_chunk, 0usize, take)
      let is_final: bool = (off + (take as u64)) >= sz
      out_pos[0] = 0usize
      let ok_blk: bool = deflate_compress_block_into(
        in_chunk, 0usize, take, out_chunk, out_cap, out_pos, bbuf, bcnt, is_final, level,
        len_base, len_ext, dist_base, dist_ext, len_to_sym, dist_code_tbl, cl_order
      )
      if !ok_blk {
        fallback_store = true
        break
      }
      if is_final && bcnt[0] > 0u32 {
        bw_flush(out_chunk, out_pos, out_cap, bbuf, bcnt)
      }
      let chunk_out: usize = out_pos[0]
      if total_comp + (chunk_out as u64) >= sz {
        fallback_store = true
        break
      }
      if chunk_out > 0usize {
        let ok_wc: bool = if chunk_out <= out_chunk.len() { write_all_std(ofd, out_chunk, 0usize, chunk_out) } else { false }
        if !ok_wc {
          let _cl5: i32 = close_fd(fd)
          print_str_fd(2i32, "phase_zip error: write failed\n")
          return 1i32
        }
        total_comp = total_comp + (chunk_out as u64)
      }
      off = off + (take as u64)
    }
  }
  let mut final_method: u16 = 8u16
  let mut final_clen: u64 = total_comp
  if fallback_store {
    final_method = 0u16
    final_clen = sz
    if lseek_fd(fd, 0i64, seek_set()) < 0i64 || lseek_fd(ofd, data_off as i64, seek_set()) < 0i64 {
      let _cl6: i32 = close_fd(fd)
      print_str_fd(2i32, "phase_zip error: seek failed during store fallback\n")
      return 1i32
    }
    crc_acc = 4294967295u32
    let mut off_s: u64 = 0u64
    while off_s < sz {
      let mut take_s: usize = block_sz
      if sz - off_s < (take_s as u64) { take_s = (sz - off_s) as usize }
      if take_s > in_chunk.len() {
        let _cl7a: i32 = close_fd(fd)
        print_str_fd(2i32, "phase_zip error: internal chunk bounds mismatch\n")
        return 1i32
      }
      if !read_exact_std(fd, in_chunk, 0usize, take_s) {
        let _cl7: i32 = close_fd(fd)
        print_err_path("phase_zip cannot store: ", full_pool, full_off_i, full_len_i, " (short read)\n")
        return 1i32
      }
      crc_acc = crc32_update(crc_tbl, crc_acc, in_chunk, 0usize, take_s)
      if !write_all_std(ofd, in_chunk, 0usize, take_s) {
        let _cl8: i32 = close_fd(fd)
        print_str_fd(2i32, "phase_zip error: write failed\n")
        return 1i32
      }
      off_s = off_s + (take_s as u64)
    }
    if ftruncate_fd(ofd, (data_off + sz) as i64) < 0i32 {
      let _cl_t: i32 = close_fd(fd)
      print_str_fd(2i32, "phase_zip error: truncate failed during store fallback\n")
      return 1i32
    }
  }
  let _cl9: i32 = close_fd(fd)
  let final_crc: u32 = crc_acc ^ 4294967295u32
  let ex_f: usize = write_lfh_hdr(hdr_buf, rel_pool, rel_off_i, rel_len_i, final_method, dos_t, dos_d, final_crc, final_clen, sz, mtime, need_z64)
  let ok_pf: bool = if ex_f == ex_p && ex_f <= hdr_buf.len() { pwrite_all_std(ofd, hdr_buf, ex_f, lfh_off) } else { false }
  if !ok_pf {
    print_str_fd(2i32, "phase_zip error: failed to finalize local header\n")
    return 1i32
  }
  if lseek_fd(ofd, (data_off + final_clen) as i64, seek_set()) < 0i64 {
    print_str_fd(2i32, "phase_zip error: seek failed after entry\n")
    return 1i32
  }
  res_method[0] = final_method; res_clen[0] = final_clen; res_crc[0] = final_crc; res_hdr_len[0] = ex_f
  return 0i32
}

fn write_all_fd(fd: i32, buf: &[u8], off: usize, len: usize) -> bool {
  if off > buf.len() || len > buf.len() - off {
    let _e = write_fd_range(2i32, "phase_zip: write range error\n".as_bytes(), 29usize)
    return false
  }
  let mut written: usize = 0usize
  while written < len {
    let w: i64 = write_fd_range(fd, &buf[(off + written)..(off + len)], len - written)
    if w <= 0i64 { return false }
    written = written + (w as usize)
  }
  return true
}

fn print_str_fd(fd: i32, s: str) -> () {
  region sr {
    let slen: usize = s.len()
    let buf: &mut [u8] = alloc<u8>(slen + 1usize) in sr
    let _p: usize = b_str(buf, 0usize, slen, s)
    let _w: bool = write_all_fd(fd, buf, 0usize, slen)
  }
}

fn print_err_path(prefix: str, path: &[u8], poff: usize, plen: usize, suffix: str) -> () {
  region er {
    let buf: &mut [u8] = alloc<u8>(4608usize) in er
    let mut p: usize = b_str(buf, 0usize, 4608usize, prefix)
    p = b_bytes(buf, p, 4608usize, path, poff, plen)
    p = b_str(buf, p, 4608usize, suffix)
    let _w: bool = write_all_fd(2i32, buf, 0usize, p)
  }
}

fn slice_eq_str(buf: &[u8], len: usize, s: str) -> bool {
  let slen: usize = s.len()
  if len != slen { return false }
  for i in 0usize..slen {
    if buf[i] != str_byte(s, i) { return false }
  }
  return true
}

fn parse_pos_u64(buf: &[u8], len: usize) -> u64 {
  if len == 0usize { return 0u64 }
  let mut v: u64 = 0u64
  for i in 0usize..len {
    let ch: u8 = buf[i]
    if ch < 48u8 || ch > 57u8 { return 0u64 }
    let d: u64 = (ch - 48u8) as u64
    if v > 1844674407370955161u64 { return 0u64 }
    v = v * 10u64 + d
  }
  return v
}

fn has_no_color_env() -> bool {
  return env_is_nonempty("NO_COLOR")
}

fn cstr_len_safe(b: &[u8]) -> usize {
  let mut i: usize = 0usize
  while i < b.len() && b[i] != 0u8 {
    i = i + 1usize
  }
  return i
}

fn file_size_open(path_z: &[u8]) -> i64 {
  let plen: usize = cstr_len_safe(path_z)
  if plen == 0usize { return -1i64 }
  let mh: i32 = open_ro(&path_z[0usize..plen])
  if mh < 0i32 { return -1i64 }
  let mut st_f: [u64; 8] = [0u64; 8]
  if fstat_fields(mh, &mut st_f) != 0i32 || (st_f[1usize] & 61440u64) == 16384u64 {
    let _ = close_fd(mh)
    return -1i64
  }
  let _ = close_fd(mh)
  return st_f[4usize] as i64
}

fn read_entire_file(path_z: &[u8], out: &mut [u8], cap: usize) -> i64 {
  let plen: usize = cstr_len_safe(path_z)
  if plen == 0usize { return -1i64 }
  let mh: i32 = open_ro(&path_z[0usize..plen])
  if mh < 0i32 { return -1i64 }
  let mut st_f: [u64; 8] = [0u64; 8]
  if fstat_fields(mh, &mut st_f) != 0i32 || (st_f[1usize] & 61440u64) == 16384u64 {
    let _ = close_fd(mh)
    return -2i64
  }
  let need: usize = st_f[4usize] as usize
  if need > cap || need > out.len() {
    let _ = close_fd(mh)
    return -3i64
  }
  let mut got: usize = 0usize
  while got < need {
    let n: i64 = read_fd_range(mh, &mut out[got..need], need - got)
    if n <= 0i64 { break }
    got = got + (n as usize)
  }
  let _ = close_fd(mh)
  if got != need { return -4i64 }
  return got as i64
}

fn ensure_dir_p(path: &[u8], plen: usize) -> bool {
  region mr {
    let tmp: &mut [u8] = alloc<u8>(4096usize) in mr
    let st: &mut [u8] = alloc<u8>(160usize) in mr
    if plen == 0usize || plen >= 4095usize { return false }
    let mut i: usize = 0usize
    while i < plen {
      tmp[i] = path[i]
      if path[i] == 47u8 && i > 0usize {
        tmp[i] = 0u8
        let r: i32 = mkdir_path(&tmp[0usize..i], 493i32)
        if r != 0i32 {
          if pz_lstat_pack(&tmp[0usize..i], st) != 0i32 { return false }
          let m: u32 = read_u16_le(st, 4usize) & 0xf000u32
          if m != 0x4000u32 { return false }
        }
        tmp[i] = 47u8
      }
      i = i + 1usize
    }
    tmp[plen] = 0u8
    let r2: i32 = mkdir_path(&tmp[0usize..plen], 493i32)
    if r2 != 0i32 {
      if pz_lstat_pack(&tmp[0usize..plen], st) != 0i32 { return false }
      let m2: u32 = read_u16_le(st, 4usize) & 0xf000u32
      if m2 != 0x4000u32 { return false }
    }
    return true
  }
}

fn set_path_mtime(path_z: &[u8], sec: u64) -> () {
  let n: usize = pz_cstr_len(path_z)
  if n == 0usize { return }
  let _u: i32 = utimens_path_nofollow(&path_z[0usize..n], sec as i64, 0i64, sec as i64, 0i64)
}

fn sort_entries(
  rel_pool: &[u8],
  rel_off: &mut [usize],
  rel_len: &mut [usize],
  full_off: &mut [usize],
  full_len: &mut [usize],
  link_off: &mut [usize],
  link_len: &mut [usize],
  ent_kind: &mut [u8],
  f_mode: &mut [u32],
  f_size: &mut [u64],
  f_mtime: &mut [u64],
  n: usize
) -> ()
  requires rel_off.len() >= n && rel_len.len() >= n
  requires full_off.len() >= n && full_len.len() >= n
  requires link_off.len() >= n && link_len.len() >= n
  requires ent_kind.len() >= n && f_mode.len() >= n
  requires f_size.len() >= n && f_mtime.len() >= n
{
  let mut gap: usize = n >> 1usize
  while gap > 0usize {
    for i in gap..n {
      let ro: usize = rel_off[i]; let rl: usize = rel_len[i]
      let fo: usize = full_off[i]; let fl: usize = full_len[i]
      let lo: usize = link_off[i]; let ll: usize = link_len[i]
      let kd: u8 = ent_kind[i]; let md: u32 = f_mode[i]
      let sz: u64 = f_size[i]; let mt: u64 = f_mtime[i]
      let mut j: usize = i
      while j >= gap && bytes_cmp_pure(rel_pool, rel_off[j - gap], rel_len[j - gap], rel_pool, ro, rl) > 0i32 {
        rel_off[j] = rel_off[j - gap]; rel_len[j] = rel_len[j - gap]
        full_off[j] = full_off[j - gap]; full_len[j] = full_len[j - gap]
        link_off[j] = link_off[j - gap]; link_len[j] = link_len[j - gap]
        ent_kind[j] = ent_kind[j - gap]; f_mode[j] = f_mode[j - gap]
        f_size[j] = f_size[j - gap]; f_mtime[j] = f_mtime[j - gap]
        j = j - gap
      }
      rel_off[j] = ro; rel_len[j] = rl
      full_off[j] = fo; full_len[j] = fl
      link_off[j] = lo; link_len[j] = ll
      ent_kind[j] = kd; f_mode[j] = md
      f_size[j] = sz; f_mtime[j] = mt
    }
    gap = gap >> 1usize
  }
}

fn emit_banner(out: &mut [u8], pos: usize, cap: usize, color: bool, title: str, badge: str) -> usize {
  let mut p: usize = b_bold(out, pos, cap, color)
  p = b_fg(out, p, cap, color, 168u64, 85u64, 247u64)
  p = b_str(out, p, cap, "phase_zip")
  p = b_reset(out, p, cap, color)
  p = b_fg(out, p, cap, color, 59u64, 130u64, 246u64)
  p = b_str(out, p, cap, " | ")
  p = b_fg(out, p, cap, color, 34u64, 211u64, 238u64)
  p = b_str(out, p, cap, title)
  p = b_str(out, p, cap, " [")
  p = b_str(out, p, cap, badge)
  p = b_str(out, p, cap, "]")
  p = b_reset(out, p, cap, color)
  p = b_u8(out, p, cap, 10u8)
  return p
}

// ============================================================================
// Command: pack (Tree Walk -> Parallel Deflate/Store -> PKZIP/ZIP64 Emit)
// ============================================================================

fn cmd_pack(
  in_path: &[u8],
  in_len: usize,
  out_path: &[u8],
  out_len: usize,
  use_par: bool,
  level: i32,
  force_store: bool,
  force_zip64: bool,
  color: bool,
  quiet: bool,
  crc_tbl: &[u32],
  len_base: &[i32],
  len_ext: &[i32],
  dist_base: &[i32],
  dist_ext: &[i32],
  len_to_sym: &[u16],
  dist_code_tbl: &[u8],
  cl_order: &[usize]
) -> i32
  requires crc_tbl.len() >= 2048usize
  requires len_base.len() >= 29usize
  requires len_ext.len() >= 29usize
  requires dist_base.len() >= 30usize
  requires dist_ext.len() >= 30usize
  requires len_to_sym.len() >= 260usize
  requires dist_code_tbl.len() >= 512usize
  requires cl_order.len() >= 19usize
{
  region pr {
    let mut rlen: usize = in_len
    while rlen > 1usize && in_path[rlen - 1usize] == 47u8 { rlen = rlen - 1usize }
    if rlen == 0usize || rlen >= 4094usize {
      print_str_fd(2i32, "phase_zip error: invalid input path\n")
      return 1i32
    }
    let root_z: &mut [u8] = alloc<u8>(4096usize) in pr
    copy_bytes_pure(root_z, 0usize, in_path, 0usize, rlen)
    root_z[rlen] = 0u8
    let st: &mut [u8] = alloc<u8>(160usize) in pr
    if pz_lstat_pack(root_z, st) != 0i32 {
      print_err_path("phase_zip error: cannot read input path: ", in_path, 0usize, rlen, "\n")
      return 1i32
    }

    let mut ent_cap: usize = 1024usize
    let mut rel_cap: usize = 65536usize
    let mut full_cap: usize = 65536usize
    let mut link_cap: usize = 4096usize
    let mut rel_pool: &mut [u8] = alloc<u8>(rel_cap) in pr
    let mut full_pool: &mut [u8] = alloc<u8>(full_cap) in pr
    let mut link_pool: &mut [u8] = alloc<u8>(link_cap) in pr
    let mut rel_off: &mut [usize] = alloc<usize>(ent_cap) in pr
    let mut rel_len: &mut [usize] = alloc<usize>(ent_cap) in pr
    let mut full_off: &mut [usize] = alloc<usize>(ent_cap) in pr
    let mut full_len: &mut [usize] = alloc<usize>(ent_cap) in pr
    let mut link_off: &mut [usize] = alloc<usize>(ent_cap) in pr
    let mut link_len: &mut [usize] = alloc<usize>(ent_cap) in pr
    let mut ent_kind: &mut [u8] = alloc<u8>(ent_cap) in pr
    let mut f_mode: &mut [u32] = alloc<u32>(ent_cap) in pr
    let mut f_size: &mut [u64] = alloc<u64>(ent_cap) in pr
    let mut f_mtime: &mut [u64] = alloc<u64>(ent_cap) in pr

    let mut n_ent: usize = 0usize
    let mut rel_top: usize = 0usize
    let mut full_top: usize = 0usize
    let mut link_top: usize = 0usize
    let mut left_out: usize = 0usize

    let root_mode: u32 = read_u16_le(st, 4usize)
    let root_fmt: u32 = root_mode & 0xf000u32

    if root_fmt == 0x8000u32 || root_fmt == 0xa000u32 {
      let mut base_s: usize = 0usize
      for k in 0usize..rlen {
        if in_path[k] == 47u8 { base_s = k + 1usize }
      }
      let blen: usize = rlen - base_s
      if blen == 0usize || blen > 4094usize || has_control_or_backslash(in_path, base_s, blen) {
        print_err_path("phase_zip cannot store: ", in_path, 0usize, rlen, " (invalid filename)\n")
        return 1i32
      }
      copy_bytes_pure(rel_pool, 0usize, in_path, base_s, blen)
      copy_bytes_pure(full_pool, 0usize, in_path, 0usize, rlen)
      full_pool[rlen] = 0u8
      rel_off[0] = 0usize; rel_len[0] = blen
      full_off[0] = 0usize; full_len[0] = rlen
      link_off[0] = 0usize; link_len[0] = 0usize
      f_mode[0] = root_mode & 4095u32
      f_mtime[0] = read_u64_le(st, 48usize)
      if root_fmt == 0x8000u32 {
        ent_kind[0] = 0u8
        f_size[0] = read_u64_le(st, 96usize)
      } else {
        let ltmp: &mut [u8] = alloc<u8>(4096usize) in pr
        let rl_i: i64 = readlink_path(&root_z[0usize..rlen], ltmp)
        if rl_i < 0i64 || rl_i >= 4094i64 || has_control_or_backslash(ltmp, 0usize, rl_i as usize) {
          print_err_path("phase_zip cannot store: ", in_path, 0usize, rlen, " (unreadable or invalid symlink)\n")
          return 1i32
        }
        let llen: usize = rl_i as usize
        copy_bytes_pure(link_pool, 0usize, ltmp, 0usize, llen)
        link_off[0] = 0usize; link_len[0] = llen
        ent_kind[0] = 2u8
        f_size[0] = llen as u64
      }
      n_ent = 1usize
    } else if root_fmt == 0x4000u32 {
      let mut d_cap: usize = 1024usize
      let mut d_pool_cap: usize = 65536usize
      let mut d_pool: &mut [u8] = alloc<u8>(d_pool_cap) in pr
      let mut d_off: &mut [usize] = alloc<usize>(d_cap) in pr
      let mut d_len: &mut [usize] = alloc<usize>(d_cap) in pr
      let open_path: &mut [u8] = alloc<u8>(4096usize) in pr
      let entry_path: &mut [u8] = alloc<u8>(4096usize) in pr
      let dent_copy: &mut [u8] = alloc<u8>(32usize) in pr
      let name_tmp: &mut [u8] = alloc<u8>(1024usize) in pr
      let link_tmp: &mut [u8] = alloc<u8>(4096usize) in pr

      let mut d_head: usize = 0usize
      let mut d_tail: usize = 1usize
      let mut d_top: usize = 0usize
      d_off[0] = 0usize; d_len[0] = 0usize

      while d_head < d_tail {
        let cur_ro: usize = d_off[d_head]
        let cur_rl: usize = d_len[d_head]
        d_head = d_head + 1usize

        if rlen + 1usize + cur_rl >= 4094usize {
          print_err_path("phase_zip cannot store: ", in_path, 0usize, rlen, " (path exceeds 4094 bytes)\n")
          left_out = left_out + 1usize
          continue
        }
        let mut op: usize = b_bytes(open_path, 0usize, 4094usize, in_path, 0usize, rlen)
        if cur_rl > 0usize {
          op = b_u8(open_path, op, 4094usize, 47u8)
          op = b_bytes(open_path, op, 4094usize, d_pool, cur_ro, cur_rl)
        }
        open_path[op] = 0u8

        let dp: i64 = dir_open_bytes(&open_path[0usize..op])
        if dp <= 0i64 {
          print_err_path("phase_zip cannot store: ", open_path, 0usize, op, " (folder cannot be opened)\n")
          left_out = left_out + 1usize
          continue
        }

        let mut ent_name = [0u8; 256]
        let mut ent_nlen = [0usize; 1]
        let mut ent_type = [0u8; 1]
        while true {
          let rc_ent: i32 = dir_next_entry(dp, &mut ent_name, &mut ent_nlen, &mut ent_type)
          if rc_ent <= 0i32 { break }
          let namlen: usize = ent_nlen[0usize]
          if namlen == 0usize { continue }
          if namlen >= 1000usize {
            print_err_path("phase_zip cannot store: ", open_path, 0usize, op, " (name too long)\n")
            left_out = left_out + 1usize
            continue
          }
          for ei in 0usize..namlen { name_tmp[ei] = ent_name[ei] }
          if (namlen == 1usize && name_tmp[0] == 46u8) ||
             (namlen == 2usize && name_tmp[0] == 46u8 && name_tmp[1] == 46u8) {
            continue
          }
          if op + 1usize + namlen >= 4094usize {
            print_err_path("phase_zip cannot store: ", open_path, 0usize, op, " (full path exceeds 4094 bytes)\n")
            left_out = left_out + 1usize
            continue
          }
          let mut ep: usize = b_bytes(entry_path, 0usize, 4094usize, open_path, 0usize, op)
          ep = b_u8(entry_path, ep, 4094usize, 47u8)
          ep = b_bytes(entry_path, ep, 4094usize, name_tmp, 0usize, namlen)
          entry_path[ep] = 0u8

          if has_control_or_backslash(name_tmp, 0usize, namlen) {
            print_err_path("phase_zip cannot store: ", entry_path, 0usize, ep, " (name has control chars or backslash)\n")
            left_out = left_out + 1usize
            continue
          }
          if pz_lstat_pack(&entry_path[0usize..ep], st) != 0i32 {
            print_err_path("phase_zip cannot store: ", entry_path, 0usize, ep, " (cannot lstat)\n")
            left_out = left_out + 1usize
            continue
          }
          let emode: u32 = read_u16_le(st, 4usize)
          let efmt: u32 = emode & 0xf000u32
          if efmt != 0x4000u32 && efmt != 0x8000u32 && efmt != 0xa000u32 {
            print_err_path("phase_zip cannot store: ", entry_path, 0usize, ep, " (special files like FIFOs/sockets/devices cannot be stored)\n")
            left_out = left_out + 1usize
            continue
          }

          let is_dir: bool = efmt == 0x4000u32
          let need_rel_base: usize = (if cur_rl > 0usize { cur_rl + 1usize } else { 0usize }) + namlen
          let need_rel: usize = need_rel_base + (if is_dir { 1usize } else { 0usize })
          if need_rel > 4094usize {
            print_err_path("phase_zip cannot store: ", entry_path, 0usize, ep, " (relative path exceeds 4094 bytes)\n")
            left_out = left_out + 1usize
            continue
          }

          let mut llen: usize = 0usize
          if efmt == 0xa000u32 {
            let rl_i: i64 = readlink_path(&entry_path[0usize..ep], link_tmp)
            if rl_i < 0i64 || rl_i >= 4094i64 || has_control_or_backslash(link_tmp, 0usize, rl_i as usize) {
              print_err_path("phase_zip cannot store: ", entry_path, 0usize, ep, " (unreadable or invalid symlink)\n")
              left_out = left_out + 1usize
              continue
            }
            llen = rl_i as usize
          }

          // Grow entry tables if needed
          if n_ent >= ent_cap {
            let ncap: usize = ent_cap * 2usize
            let n_ro: &mut [usize] = alloc<usize>(ncap) in pr
            let n_rl: &mut [usize] = alloc<usize>(ncap) in pr
            let n_fo: &mut [usize] = alloc<usize>(ncap) in pr
            let n_fl: &mut [usize] = alloc<usize>(ncap) in pr
            let n_lo: &mut [usize] = alloc<usize>(ncap) in pr
            let n_ll: &mut [usize] = alloc<usize>(ncap) in pr
            let n_kd: &mut [u8] = alloc<u8>(ncap) in pr
            let n_md: &mut [u32] = alloc<u32>(ncap) in pr
            let n_sz: &mut [u64] = alloc<u64>(ncap) in pr
            let n_mt: &mut [u64] = alloc<u64>(ncap) in pr
            for i in 0usize..n_ent {
              n_ro[i] = rel_off[i]; n_rl[i] = rel_len[i]
              n_fo[i] = full_off[i]; n_fl[i] = full_len[i]
              n_lo[i] = link_off[i]; n_ll[i] = link_len[i]
              n_kd[i] = ent_kind[i]; n_md[i] = f_mode[i]
              n_sz[i] = f_size[i]; n_mt[i] = f_mtime[i]
            }
            rel_off = n_ro; rel_len = n_rl; full_off = n_fo; full_len = n_fl
            link_off = n_lo; link_len = n_ll; ent_kind = n_kd; f_mode = n_md
            f_size = n_sz; f_mtime = n_mt; ent_cap = ncap
          }
          if rel_top + need_rel + 2usize > rel_cap {
            let mut ncap: usize = rel_cap * 2usize
            while ncap < rel_top + need_rel + 2usize { ncap = ncap * 2usize }
            let np: &mut [u8] = alloc<u8>(ncap) in pr
            copy_bytes_pure(np, 0usize, rel_pool, 0usize, rel_top)
            rel_pool = np; rel_cap = ncap
          }
          if full_top + ep + 2usize > full_cap {
            let mut ncap: usize = full_cap * 2usize
            while ncap < full_top + ep + 2usize { ncap = ncap * 2usize }
            let np: &mut [u8] = alloc<u8>(ncap) in pr
            copy_bytes_pure(np, 0usize, full_pool, 0usize, full_top)
            full_pool = np; full_cap = ncap
          }
          if llen > 0usize && link_top + llen + 2usize > link_cap {
            let mut ncap: usize = link_cap * 2usize
            while ncap < link_top + llen + 2usize { ncap = ncap * 2usize }
            let np: &mut [u8] = alloc<u8>(ncap) in pr
            copy_bytes_pure(np, 0usize, link_pool, 0usize, link_top)
            link_pool = np; link_cap = ncap
          }

          let r_start: usize = rel_top
          if cur_rl > 0usize {
            copy_bytes_pure(rel_pool, rel_top, d_pool, cur_ro, cur_rl)
            rel_top = rel_top + cur_rl
            rel_pool[rel_top] = 47u8
            rel_top = rel_top + 1usize
          }
          copy_bytes_pure(rel_pool, rel_top, name_tmp, 0usize, namlen)
          rel_top = rel_top + namlen
          if is_dir {
            rel_pool[rel_top] = 47u8
            rel_top = rel_top + 1usize
          }

          let f_start: usize = full_top
          copy_bytes_pure(full_pool, full_top, entry_path, 0usize, ep)
          full_pool[full_top + ep] = 0u8
          full_top = full_top + ep + 1usize

          rel_off[n_ent] = r_start; rel_len[n_ent] = need_rel
          full_off[n_ent] = f_start; full_len[n_ent] = ep
          f_mode[n_ent] = emode & 4095u32
          f_mtime[n_ent] = read_u64_le(st, 48usize)
          if is_dir {
            ent_kind[n_ent] = 1u8
            f_size[n_ent] = 0u64
            link_off[n_ent] = 0usize; link_len[n_ent] = 0usize
            // Enqueue subdir for BFS
            if d_tail >= d_cap {
              let ncap: usize = d_cap * 2usize
              let ndo: &mut [usize] = alloc<usize>(ncap) in pr
              let ndl: &mut [usize] = alloc<usize>(ncap) in pr
              for i in 0usize..d_tail { ndo[i] = d_off[i]; ndl[i] = d_len[i] }
              d_off = ndo; d_len = ndl; d_cap = ncap
            }
            if d_top + need_rel_base + 2usize > d_pool_cap {
              let mut ncap: usize = d_pool_cap * 2usize
              while ncap < d_top + need_rel_base + 2usize { ncap = ncap * 2usize }
              let ndp: &mut [u8] = alloc<u8>(ncap) in pr
              copy_bytes_pure(ndp, 0usize, d_pool, 0usize, d_top)
              d_pool = ndp; d_pool_cap = ncap
            }
            copy_bytes_pure(d_pool, d_top, rel_pool, r_start, need_rel_base)
            d_off[d_tail] = d_top; d_len[d_tail] = need_rel_base
            d_top = d_top + need_rel_base
            d_tail = d_tail + 1usize
          } else if efmt == 0xa000u32 {
            ent_kind[n_ent] = 2u8
            f_size[n_ent] = llen as u64
            let l_start: usize = link_top
            copy_bytes_pure(link_pool, link_top, link_tmp, 0usize, llen)
            link_top = link_top + llen
            link_off[n_ent] = l_start; link_len[n_ent] = llen
          } else {
            ent_kind[n_ent] = 0u8
            f_size[n_ent] = read_u64_le(st, 96usize)
            link_off[n_ent] = 0usize; link_len[n_ent] = 0usize
          }
          n_ent = n_ent + 1usize
        }
        let _cd: i32 = dir_close(dp)
      }
    } else {
      print_err_path("phase_zip cannot store: ", in_path, 0usize, rlen, " (unsupported special file)\n")
      return 1i32
    }

    if left_out > 0usize {
      print_str_fd(2i32, "phase_zip error: refusing to write incomplete archive\n")
      return 1i32
    }

    if rel_off.len() < n_ent || rel_len.len() < n_ent || full_off.len() < n_ent || full_len.len() < n_ent || link_off.len() < n_ent || link_len.len() < n_ent || ent_kind.len() < n_ent || f_mode.len() < n_ent || f_size.len() < n_ent || f_mtime.len() < n_ent {
      print_str_fd(2i32, "phase_zip error: internal entry buffer bounds mismatch\n")
      return 1i32
    }

    if n_ent > 1usize {
      sort_entries(rel_pool, rel_off, rel_len, full_off, full_len, link_off, link_len, ent_kind, f_mode, f_size, f_mtime, n_ent)
    }

    // Compute total raw file bytes (stats only - ZERO full-archive RAM buffer!)
    let mut total_raw: u64 = 0u64
    for i in 0usize..n_ent {
      if ent_kind[i] == 0u8 {
        total_raw = total_raw + f_size[i]
      }
    }

    // Per-entry metadata (only ~26 B per entry)
    let comp_len: &mut [u64] = alloc<u64>(if n_ent > 0usize { n_ent } else { 1usize }) in pr
    let comp_method: &mut [u16] = alloc<u16>(if n_ent > 0usize { n_ent } else { 1usize }) in pr
    let comp_crc: &mut [u32] = alloc<u32>(if n_ent > 0usize { n_ent } else { 1usize }) in pr
    let lfh_offs: &mut [u64] = alloc<u64>(if n_ent > 0usize { n_ent } else { 1usize }) in pr
    if comp_len.len() < n_ent || comp_method.len() < n_ent || comp_crc.len() < n_ent || lfh_offs.len() < n_ent {
      print_str_fd(2i32, "phase_zip error: internal metadata buffer bounds mismatch\n")
      return 1i32
    }

    // Open PKZIP / ZIP64 archive file BEFORE reading/compressing entries (pure-safe std::fs!)
    if out_len == 0usize || out_len >= 4095usize {
      print_str_fd(2i32, "phase_zip error: invalid output archive path\n")
      return 1i32
    }
    let ofd: i32 = creat_file(&out_path[0..out_len], 420i32) // 0644
    if ofd < 0i32 {
      print_err_path("phase_zip error: cannot create archive: ", out_path, 0usize, out_len, "\n")
      return 1i32
    }

    // Fixed-size streaming buffers (constant ~600 KiB regardless of archive/file size!)
    let hdr_buf: &mut [u8] = alloc<u8>(4608usize) in pr
    let in_chunk: &mut [u8] = alloc<u8>(262144usize) in pr
    let out_chunk: &mut [u8] = alloc<u8>(327680usize) in pr
    let out_pos_s: &mut [usize] = alloc<usize>(1usize) in pr
    let bbuf_s: &mut [u64] = alloc<u64>(1usize) in pr
    let bcnt_s: &mut [u32] = alloc<u32>(1usize) in pr
    let res_method: &mut [u16] = alloc<u16>(1usize) in pr
    let res_clen: &mut [u64] = alloc<u64>(1usize) in pr
    let res_crc: &mut [u32] = alloc<u32>(1usize) in pr
    let res_hdr_len: &mut [usize] = alloc<usize>(1usize) in pr
    let dt_arr: &mut [u32] = alloc<u32>(1usize) in pr
    let dd_arr: &mut [u32] = alloc<u32>(1usize) in pr

    // Bounded parallel wave scratch (only used when --jobs par on small files <= 256 KiB)
    let w_idx: &mut [usize] = alloc<usize>(16usize) in pr
    let w_roff: &mut [usize] = alloc<usize>(16usize) in pr
    let w_rlen: &mut [usize] = alloc<usize>(16usize) in pr
    let w_clen: &mut [usize] = alloc<usize>(16usize) in pr
    let w_meth: &mut [u16] = alloc<u16>(16usize) in pr
    let w_crc: &mut [u32] = alloc<u32>(16usize) in pr

    let mut cur_off: u64 = 0u64
    let mut ei_cur: usize = 0usize
    while ei_cur < n_ent {
      let kind_i: u8 = ent_kind[ei_cur]
      if kind_i == 1u8 {
        lfh_offs[ei_cur] = cur_off
        unix_to_dos(f_mtime[ei_cur], dt_arr, dd_arr)
        comp_len[ei_cur] = 0u64; comp_method[ei_cur] = 0u16; comp_crc[ei_cur] = 0u32
        let ex_d: usize = write_lfh_hdr(hdr_buf, rel_pool, rel_off[ei_cur], rel_len[ei_cur], 0u16, dt_arr[0], dd_arr[0], 0u32, 0u64, 0u64, f_mtime[ei_cur], force_zip64)
        let ok_wd: bool = if ex_d <= hdr_buf.len() { write_all_std(ofd, hdr_buf, 0usize, ex_d) } else { false }
        if !ok_wd {
          let _cl: i32 = close_fd(ofd)
          let _u: i32 = unlink_path(&out_path[0..out_len])
          print_str_fd(2i32, "phase_zip error: write failed\n")
          return 1i32
        }
        cur_off = cur_off + (ex_d as u64)
        ei_cur = ei_cur + 1usize
        continue
      }
      if kind_i == 2u8 {
        lfh_offs[ei_cur] = cur_off
        unix_to_dos(f_mtime[ei_cur], dt_arr, dd_arr)
        let ll: usize = link_len[ei_cur]
        let lo: usize = link_off[ei_cur]
        let lcrc: u32 = if lo + ll <= link_pool.len() { crc32_range(crc_tbl, link_pool, lo, lo + ll) } else { 0u32 }
        comp_len[ei_cur] = ll as u64; comp_method[ei_cur] = 0u16; comp_crc[ei_cur] = lcrc
        let ex_l: usize = write_lfh_hdr(hdr_buf, rel_pool, rel_off[ei_cur], rel_len[ei_cur], 0u16, dt_arr[0], dd_arr[0], lcrc, ll as u64, ll as u64, f_mtime[ei_cur], force_zip64)
        let ok_wl1: bool = if ex_l <= hdr_buf.len() { write_all_std(ofd, hdr_buf, 0usize, ex_l) } else { false }
        let ok_wl2: bool = if ll > 0usize {
          if lo <= link_pool.len() && ll <= link_pool.len() - lo { write_all_std(ofd, link_pool, lo, ll) } else { false }
        } else { true }
        if !ok_wl1 || !ok_wl2 {
          let _cl: i32 = close_fd(ofd)
          let _u: i32 = unlink_path(&out_path[0..out_len])
          print_str_fd(2i32, "phase_zip error: write failed\n")
          return 1i32
        }
        cur_off = cur_off + (ex_l as u64) + (ll as u64)
        ei_cur = ei_cur + 1usize
        continue
      }
      // Bounded parallel wave (<= 16 entries, <= 2 MiB raw) for --jobs par on small files
      if use_par && f_size[ei_cur] <= 262144u64 {
        let mut wn: usize = 0usize
        let mut w_raw_total: usize = 0usize
        let mut w_max_sz: usize = 0usize
        let mut scan: usize = ei_cur
        while scan < n_ent && wn < 16usize && ent_kind[scan] == 0u8 && f_size[scan] <= 262144u64 {
          let ssz: usize = f_size[scan] as usize
          if wn > 0usize && w_raw_total + ssz > 2097152usize { break }
          w_idx[wn] = scan
          w_roff[wn] = w_raw_total
          w_rlen[wn] = ssz
          w_raw_total = w_raw_total + ssz
          if ssz > w_max_sz { w_max_sz = ssz }
          wn = wn + 1usize
          scan = scan + 1usize
        }
        if wn > 1usize {
          let stride_w: usize = w_max_sz + 256usize
          region wr {
            let wave_raw: &mut [u8] = alloc<u8>(if w_raw_total > 0usize { w_raw_total } else { 1usize }) in wr
            let wave_out: &mut [u8] = alloc<u8>(wn * stride_w) in wr
            for k in 0usize..wn {
              let idx_k: usize = w_idx[k]
              let fsz_k: usize = w_rlen[k]
              if fsz_k == 0usize { continue }
              if full_off[idx_k] + full_len[idx_k] > full_pool.len() {
                let _cl: i32 = close_fd(ofd)
                let _u: i32 = unlink_path(&out_path[0..out_len])
                print_str_fd(2i32, "phase_zip error: internal path bounds mismatch\n")
                return 1i32
              }
              let fd_k: i32 = open_ro(&full_pool[full_off[idx_k]..(full_off[idx_k] + full_len[idx_k])])
              if fd_k < 0i32 {
                let _cl: i32 = close_fd(ofd)
                let _u: i32 = unlink_path(&out_path[0..out_len])
                print_err_path("phase_zip cannot store: ", full_pool, full_off[idx_k], full_len[idx_k], " (file cannot be opened)\n")
                return 1i32
              }
              let wr_k: usize = w_roff[k]
              let ok_rk: bool = if wr_k <= wave_raw.len() && fsz_k <= wave_raw.len() - wr_k {
                read_exact_std(fd_k, wave_raw, wr_k, fsz_k)
              } else { false }
              let _clk: i32 = close_fd(fd_k)
              if !ok_rk {
                let _cl: i32 = close_fd(ofd)
                let _u: i32 = unlink_path(&out_path[0..out_len])
                print_err_path("phase_zip cannot store: ", full_pool, full_off[idx_k], full_len[idx_k], " (short read)\n")
                return 1i32
              }
            }
            if w_roff.len() < wn || w_rlen.len() < wn || w_clen.len() < wn || w_meth.len() < wn || w_crc.len() < wn {
              let _cl: i32 = close_fd(ofd)
              let _u: i32 = unlink_path(&out_path[0..out_len])
              print_str_fd(2i32, "phase_zip error: internal pack wave buffer bounds mismatch\n")
              return 1i32
            }
            zip_compress_wave_par(
              wave_raw, w_roff, w_rlen, wn, stride_w, force_store, level,
              crc_tbl, len_base, len_ext, dist_base, dist_ext, len_to_sym, dist_code_tbl, cl_order,
              wave_out, w_clen, w_meth, w_crc, true
            )
            for k in 0usize..wn {
              let idx_k: usize = w_idx[k]
              let cl_k: usize = w_clen[k]
              if w_meth[k] == 65535u16 {
                let _cl: i32 = close_fd(ofd)
                let _u: i32 = unlink_path(&out_path[0..out_len])
                print_str_fd(2i32, "phase_zip error: internal compress wave bounds mismatch\n")
                return 1i32
              }
              lfh_offs[idx_k] = cur_off
              comp_len[idx_k] = cl_k as u64
              comp_method[idx_k] = w_meth[k]
              comp_crc[idx_k] = w_crc[k]
              unix_to_dos(f_mtime[idx_k], dt_arr, dd_arr)
              let ex_k: usize = write_lfh_hdr(hdr_buf, rel_pool, rel_off[idx_k], rel_len[idx_k], w_meth[k], dt_arr[0], dd_arr[0], w_crc[k], cl_k as u64, f_size[idx_k], f_mtime[idx_k], force_zip64)
              let w_off_k: usize = k * stride_w
              let ok_wk1: bool = if ex_k <= hdr_buf.len() { write_all_std(ofd, hdr_buf, 0usize, ex_k) } else { false }
              let ok_wk2: bool = if cl_k > 0usize {
                if w_off_k <= wave_out.len() && cl_k <= wave_out.len() - w_off_k { write_all_std(ofd, wave_out, w_off_k, cl_k) } else { false }
              } else { true }
              if !ok_wk1 || !ok_wk2 {
                let _cl: i32 = close_fd(ofd)
                let _u: i32 = unlink_path(&out_path[0..out_len])
                print_str_fd(2i32, "phase_zip error: write failed\n")
                return 1i32
              }
              cur_off = cur_off + (ex_k as u64) + (cl_k as u64)
            }
          }
          ei_cur = scan
          continue
        }
      }
      // Streaming path (--jobs 1 OR large file > 256 KiB): constant ~600 KiB RAM!
      lfh_offs[ei_cur] = cur_off
      unix_to_dos(f_mtime[ei_cur], dt_arr, dd_arr)
      let sr_rc: i32 = stream_pack_entry_to_fd(
        ofd, cur_off,
        full_pool, full_off[ei_cur], full_len[ei_cur],
        rel_pool, rel_off[ei_cur], rel_len[ei_cur],
        f_size[ei_cur], f_mtime[ei_cur], dt_arr[0], dd_arr[0],
        force_store, force_zip64, level,
        crc_tbl, len_base, len_ext, dist_base, dist_ext, len_to_sym, dist_code_tbl, cl_order,
        hdr_buf, in_chunk, out_chunk, out_pos_s, bbuf_s, bcnt_s,
        res_method, res_clen, res_crc, res_hdr_len
      )
      if sr_rc != 0i32 {
        let _cl: i32 = close_fd(ofd)
        let _u: i32 = unlink_path(&out_path[0..out_len])
        return 1i32
      }
      comp_method[ei_cur] = res_method[0]
      comp_len[ei_cur] = res_clen[0]
      comp_crc[ei_cur] = res_crc[0]
      cur_off = cur_off + (res_hdr_len[0] as u64) + res_clen[0]
      ei_cur = ei_cur + 1usize
    }

    // Emit Central Directory
    let cd_off: u64 = cur_off
    for i in 0usize..n_ent {
      unix_to_dos(f_mtime[i], dt_arr, dd_arr)
      let csz: u64 = comp_len[i] as u64
      let usz: u64 = f_size[i]
      let loff: u64 = lfh_offs[i]
      let z_usz: bool = force_zip64 || usz >= 4294967295u64
      let z_csz: bool = force_zip64 || csz >= 4294967295u64
      let z_off: bool = force_zip64 || loff >= 4294967295u64
      let z64_body: usize = (if z_usz { 8usize } else { 0usize }) +
                            (if z_csz { 8usize } else { 0usize }) +
                            (if z_off { 8usize } else { 0usize })
      let need_z64: bool = z64_body > 0usize
      let extra_len: usize = 9usize + (if need_z64 { 4usize + z64_body } else { 0usize })
      let ver: u32 = if need_z64 { 45u32 } else { 20u32 }
      let nlen: usize = rel_len[i]
      let unix_type: u32 = if ent_kind[i] == 1u8 { 0x4000u32 } else if ent_kind[i] == 2u8 { 0xa000u32 } else { 0x8000u32 }
      let ext_attr: u32 = ((unix_type | (f_mode[i] & 4095u32)) << 16u32) | (if ent_kind[i] == 1u8 { 16u32 } else { 0u32 })

      write_u32_le(hdr_buf, 0usize, 0x02014b50u32)
      write_u16_le(hdr_buf, 4usize, (3u32 << 8u32) | ver)
      write_u16_le(hdr_buf, 6usize, ver)
      write_u16_le(hdr_buf, 8usize, 0x0800u32)
      write_u16_le(hdr_buf, 10usize, comp_method[i] as u32)
      write_u16_le(hdr_buf, 12usize, dt_arr[0])
      write_u16_le(hdr_buf, 14usize, dd_arr[0])
      write_u32_le(hdr_buf, 16usize, comp_crc[i])
      write_u32_le(hdr_buf, 20usize, if z_csz { 4294967295u32 } else { csz as u32 })
      write_u32_le(hdr_buf, 24usize, if z_usz { 4294967295u32 } else { usz as u32 })
      write_u16_le(hdr_buf, 28usize, nlen as u32)
      write_u16_le(hdr_buf, 30usize, extra_len as u32)
      write_u16_le(hdr_buf, 32usize, 0u32)
      write_u16_le(hdr_buf, 34usize, 0u32)
      write_u16_le(hdr_buf, 36usize, 0u32)
      write_u32_le(hdr_buf, 38usize, ext_attr)
      write_u32_le(hdr_buf, 42usize, if z_off { 4294967295u32 } else { loff as u32 })
      copy_bytes_pure(hdr_buf, 46usize, rel_pool, rel_off[i], nlen)
      let mut ex: usize = 46usize + nlen
      if need_z64 {
        write_u16_le(hdr_buf, ex, 1u32)
        write_u16_le(hdr_buf, ex + 2usize, z64_body as u32)
        ex = ex + 4usize
        if z_usz { write_u64_le(hdr_buf, ex, usz); ex = ex + 8usize }
        if z_csz { write_u64_le(hdr_buf, ex, csz); ex = ex + 8usize }
        if z_off { write_u64_le(hdr_buf, ex, loff); ex = ex + 8usize }
      }
      write_u16_le(hdr_buf, ex, 0x5455u32)
      write_u16_le(hdr_buf, ex + 2usize, 5u32)
      hdr_buf[ex + 4usize] = 1u8
      write_u32_le(hdr_buf, ex + 5usize, (f_mtime[i] & 4294967295u64) as u32)
      ex = ex + 9usize

      let ok_wcd: bool = if ex <= hdr_buf.len() { write_all_std(ofd, hdr_buf, 0usize, ex) } else { false }
      if !ok_wcd {
        let _cl: i32 = close_fd(ofd)
        let _u: i32 = unlink_path(&out_path[0..out_len])
        print_str_fd(2i32, "phase_zip error: write failed\n")
        return 1i32
      }
      cur_off = cur_off + (ex as u64)
    }

    let cd_size: u64 = cur_off - cd_off
    let n64: u64 = n_ent as u64
    let need_z64_eocd: bool = force_zip64 || n64 >= 65535u64 || cd_size >= 4294967295u64 || cd_off >= 4294967295u64

    if need_z64_eocd {
      let z64_eocd_off: u64 = cur_off
      write_u32_le(hdr_buf, 0usize, 0x06064b50u32)
      write_u64_le(hdr_buf, 4usize, 44u64)
      write_u16_le(hdr_buf, 12usize, (3u32 << 8u32) | 45u32)
      write_u16_le(hdr_buf, 14usize, 45u32)
      write_u32_le(hdr_buf, 16usize, 0u32)
      write_u32_le(hdr_buf, 20usize, 0u32)
      write_u64_le(hdr_buf, 24usize, n64)
      write_u64_le(hdr_buf, 32usize, n64)
      write_u64_le(hdr_buf, 40usize, cd_size)
      write_u64_le(hdr_buf, 48usize, cd_off)
      // ZIP64 EOCD Locator (20 bytes)
      write_u32_le(hdr_buf, 56usize, 0x07064b50u32)
      write_u32_le(hdr_buf, 60usize, 0u32)
      write_u64_le(hdr_buf, 64usize, z64_eocd_off)
      write_u32_le(hdr_buf, 72usize, 1u32)
      if !write_all_std(ofd, hdr_buf, 0usize, 76usize) {
        let _cl: i32 = close_fd(ofd)
        let _u: i32 = unlink_path(&out_path[0..out_len])
        print_str_fd(2i32, "phase_zip error: write failed\n")
        return 1i32
      }
      cur_off = cur_off + 76u64
    }

    // Standard 22-byte EOCD
    write_u32_le(hdr_buf, 0usize, 0x06054b50u32)
    write_u16_le(hdr_buf, 4usize, 0u32)
    write_u16_le(hdr_buf, 6usize, 0u32)
    write_u16_le(hdr_buf, 8usize, if n64 >= 65535u64 { 65535u32 } else { n64 as u32 })
    write_u16_le(hdr_buf, 10usize, if n64 >= 65535u64 { 65535u32 } else { n64 as u32 })
    write_u32_le(hdr_buf, 12usize, if cd_size >= 4294967295u64 { 4294967295u32 } else { cd_size as u32 })
    write_u32_le(hdr_buf, 16usize, if cd_off >= 4294967295u64 { 4294967295u32 } else { cd_off as u32 })
    write_u16_le(hdr_buf, 20usize, 0u32)
    let ok_end: bool = write_all_std(ofd, hdr_buf, 0usize, 22usize)
    let _cl: i32 = close_fd(ofd)
    if !ok_end {
      let _u: i32 = unlink_path(&out_path[0..out_len])
      print_str_fd(2i32, "phase_zip error: write failed\n")
      return 1i32
    }
    cur_off = cur_off + 22u64

    if !quiet {
      let sb: &mut [u8] = alloc<u8>(1024usize) in pr
      let mut sp: usize = emit_banner(sb, 0usize, 1024usize, color, "PKZIP/ZIP64 Archive Engine", if need_z64_eocd { "ZIP64" } else { "PKZIP" })
      sp = b_str(sb, sp, 1024usize, "Packed ")
      sp = b_u64(sb, sp, 1024usize, n64)
      sp = b_str(sb, sp, 1024usize, " entries (")
      sp = b_u64(sb, sp, 1024usize, total_raw as u64)
      sp = b_str(sb, sp, 1024usize, " B -> ")
      sp = b_u64(sb, sp, 1024usize, cur_off)
      sp = b_str(sb, sp, 1024usize, " B)\n")
      let _w: bool = write_all_fd(1i32, sb, 0usize, sp)
    }
    return 0i32
  }
}

// ============================================================================
// Command: unpack / list / verify (Fail-Closed Pre-Check -> Parallel Inflate)
// ============================================================================

fn cmd_read_zip(
  arch_path: &[u8],
  arch_len: usize,
  out_dir: &[u8],
  out_dir_len: usize,
  mode_op: i32, // 2=unpack, 3=list, 4=verify
  use_par: bool,
  max_ratio: u64,
  max_bytes: u64,
  color: bool,
  quiet: bool,
  crc_tbl: &[u32],
  len_base: &[i32],
  len_ext: &[i32],
  dist_base: &[i32],
  dist_ext: &[i32],
  cl_order: &[usize]
) -> i32
  requires crc_tbl.len() >= 2048usize
  requires len_base.len() >= 29usize
  requires len_ext.len() >= 29usize
  requires dist_base.len() >= 30usize
  requires dist_ext.len() >= 30usize
{
  region rr {
    if arch_len == 0usize || arch_len >= 4095usize {
      print_str_fd(2i32, "phase_zip error: invalid archive path\n")
      return 1i32
    }
    let az: &mut [u8] = alloc<u8>(4096usize) in rr
    copy_bytes_pure(az, 0usize, arch_path, 0usize, arch_len)
    az[arch_len] = 0u8
    let fsz_i: i64 = file_size_open(az)
    if fsz_i < 0i64 {
      print_err_path("phase_zip error: cannot open archive: ", arch_path, 0usize, arch_len, "\n")
      return 1i32
    }
    if fsz_i < 22i64 {
      print_str_fd(2i32, "phase_zip error: truncated or invalid zip archive\n")
      return 3i32
    }
    let fsz: usize = fsz_i as usize
    if (fsz as u64) > 2147483648u64 {
      print_str_fd(2i32, "phase_zip error: archive exceeds 2 GiB in-memory safety cap\n")
      return 3i32
    }
    let arch: &mut [u8] = alloc<u8>(fsz) in rr
    let got: i64 = read_entire_file(az, arch, fsz)
    if got != fsz_i {
      print_str_fd(2i32, "phase_zip error: failed to read archive\n")
      return 1i32
    }

    // Locate End of Central Directory (EOCD)
    let min_off: usize = if fsz > 65557usize { fsz - 65557usize } else { 0usize }
    let mut eocd_off: usize = fsz
    let mut pos: usize = fsz - 22usize
    while true {
      if read_u32_le(arch, pos) == 0x06054b50u32 {
        let clen: usize = read_u16_le(arch, pos + 20usize) as usize
        if pos + 22usize + clen == fsz {
          eocd_off = pos
          break
        }
      }
      if pos == min_off { break }
      pos = pos - 1usize
    }
    if eocd_off == fsz {
      print_str_fd(2i32, "phase_zip error: EOCD signature not found\n")
      return 3i32
    }

    let mut disk_no: u32 = read_u16_le(arch, eocd_off + 4usize)
    let mut cd_disk: u32 = read_u16_le(arch, eocd_off + 6usize)
    let mut n_ent_u64: u64 = read_u16_le(arch, eocd_off + 10usize) as u64
    let mut cd_size: u64 = read_u32_le(arch, eocd_off + 12usize) as u64
    let mut cd_off: u64 = read_u32_le(arch, eocd_off + 16usize) as u64
    let mut is_zip64: bool = false

    if eocd_off >= 20usize && read_u32_le(arch, eocd_off - 20usize) == 0x07064b50u32 {
      is_zip64 = true
      let z_disk: u32 = read_u32_le(arch, eocd_off - 16usize)
      let z64_off: u64 = read_u64_le(arch, eocd_off - 12usize)
      let z_tot: u32 = read_u32_le(arch, eocd_off - 4usize)
      if z_disk != 0u32 || z_tot > 1u32 {
        print_str_fd(2i32, "phase_zip error: multi-disk ZIP64 archives are unsupported\n")
        return 1i32
      }
      if z64_off > (eocd_off as u64) || (eocd_off as u64) - z64_off < 56u64 || read_u32_le(arch, z64_off as usize) != 0x06064b50u32 {
        print_str_fd(2i32, "phase_zip error: corrupt ZIP64 EOCD record\n")
        return 3i32
      }
      let zo: usize = z64_off as usize
      disk_no = read_u32_le(arch, zo + 16usize)
      cd_disk = read_u32_le(arch, zo + 20usize)
      n_ent_u64 = read_u64_le(arch, zo + 32usize)
      cd_size = read_u64_le(arch, zo + 40usize)
      cd_off = read_u64_le(arch, zo + 48usize)
    } else if n_ent_u64 == 65535u64 || cd_size == 4294967295u64 || cd_off == 4294967295u64 {
      print_str_fd(2i32, "phase_zip error: ZIP64 sentinel without ZIP64 EOCD locator\n")
      return 3i32
    }

    if disk_no != 0u32 || cd_disk != 0u32 {
      print_str_fd(2i32, "phase_zip error: multi-disk zip archives are unsupported\n")
      return 1i32
    }
    if cd_off > (fsz as u64) || cd_size > (fsz as u64) - cd_off {
      print_str_fd(2i32, "phase_zip error: Central Directory out of bounds\n")
      return 3i32
    }
    if n_ent_u64 > 2000000u64 {
      print_str_fd(2i32, "phase_zip error: entry count exceeds 2,000,000 safety limit\n")
      return 3i32
    }

    let n_ent: usize = n_ent_u64 as usize
    let alloc_n: usize = n_ent + 1usize
    let e_name_off: &mut [usize] = alloc<usize>(alloc_n) in rr
    let e_name_len: &mut [usize] = alloc<usize>(alloc_n) in rr
    let e_data_off: &mut [usize] = alloc<usize>(alloc_n) in rr
    let e_comp_len: &mut [usize] = alloc<usize>(alloc_n) in rr
    let e_uncomp_len: &mut [usize] = alloc<usize>(alloc_n) in rr
    let e_method: &mut [u16] = alloc<u16>(alloc_n) in rr
    let e_crc: &mut [u32] = alloc<u32>(alloc_n) in rr
    let e_mode: &mut [u32] = alloc<u32>(alloc_n) in rr
    let e_kind: &mut [u8] = alloc<u8>(alloc_n) in rr
    let e_mtime: &mut [u64] = alloc<u64>(alloc_n) in rr
    let e_out_off: &mut [usize] = alloc<usize>(alloc_n) in rr
    if e_name_off.len() < n_ent || e_name_len.len() < n_ent || e_data_off.len() < n_ent || e_comp_len.len() < n_ent || e_uncomp_len.len() < n_ent || e_method.len() < n_ent || e_crc.len() < n_ent || e_mode.len() < n_ent || e_kind.len() < n_ent || e_mtime.len() < n_ent || e_out_off.len() < n_ent {
      print_str_fd(2i32, "phase_zip error: internal entry buffer bounds mismatch\n")
      return 1i32
    }

    let mut p: usize = cd_off as usize
    let cd_end: usize = (cd_off + cd_size) as usize
    let mut total_uncomp: u64 = 0u64

    // Phase 1: Parse Central Directory + Fail-Closed Pre-Validation (ZERO disk writes)
    for i in 0usize..n_ent {
      if p + 46usize > cd_end || read_u32_le(arch, p) != 0x02014b50u32 {
        print_str_fd(2i32, "phase_zip error: corrupt Central Directory header\n")
        return 3i32
      }
      let ver_made: u32 = read_u16_le(arch, p + 4usize)
      let flags: u32 = read_u16_le(arch, p + 8usize)
      let meth: u32 = read_u16_le(arch, p + 10usize)
      let dtime: u32 = read_u16_le(arch, p + 12usize)
      let ddate: u32 = read_u16_le(arch, p + 14usize)
      let crc: u32 = read_u32_le(arch, p + 16usize)
      let mut csz: u64 = read_u32_le(arch, p + 20usize) as u64
      let mut usz: u64 = read_u32_le(arch, p + 24usize) as u64
      let nlen: usize = read_u16_le(arch, p + 28usize) as usize
      let elen: usize = read_u16_le(arch, p + 30usize) as usize
      let clen: usize = read_u16_le(arch, p + 32usize) as usize
      let ext_attr: u32 = read_u32_le(arch, p + 38usize)
      let mut lfh_off: u64 = read_u32_le(arch, p + 42usize) as u64

      if p + 46usize + nlen + elen + clen > cd_end {
        print_str_fd(2i32, "phase_zip error: truncated Central Directory entry\n")
        return 3i32
      }

      let name_off: usize = p + 46usize
      let mut mtime: u64 = dos_to_unix(dtime, ddate)
      let mut has_aes: bool = false

      // Parse Extra Fields (ZIP64 0x0001, Extended Timestamp 0x5455, WinZip AES 0x9901)
      let ex_base: usize = name_off + nlen
      let mut ep: usize = 0usize
      while ep + 4usize <= elen {
        let eid: u32 = read_u16_le(arch, ex_base + ep)
        let esz: usize = read_u16_le(arch, ex_base + ep + 2usize) as usize
        if ep + 4usize + esz > elen { break }
        let ed: usize = ex_base + ep + 4usize
        if eid == 1u32 {
          let mut zp: usize = 0usize
          if usz == 4294967295u64 && zp + 8usize <= esz { usz = read_u64_le(arch, ed + zp); zp = zp + 8usize }
          if csz == 4294967295u64 && zp + 8usize <= esz { csz = read_u64_le(arch, ed + zp); zp = zp + 8usize }
          if lfh_off == 4294967295u64 && zp + 8usize <= esz { lfh_off = read_u64_le(arch, ed + zp); zp = zp + 8usize }
        } else if eid == 0x5455u32 && esz >= 5usize && (arch[ed] & 1u8) != 0u8 {
          mtime = read_u32_le(arch, ed + 1usize) as u64
        } else if eid == 0x9901u32 {
          has_aes = true
        }
        ep = ep + 4usize + esz
      }

      // Fail-closed on encrypted entries and unsupported compression methods
      if (flags & 1u32) != 0u32 || (flags & 64u32) != 0u32 || has_aes {
        print_err_path("phase_zip error: encrypted entry unsupported: ", arch, name_off, nlen, "\n")
        return 1i32
      }
      if meth != 0u32 && meth != 8u32 {
        print_err_path("phase_zip error: unsupported compression method for entry: ", arch, name_off, nlen, "\n")
        return 1i32
      }

      // Zip-Slip path check (rc=2, zero files written)
      if mode_op != 3i32 && !is_safe_zip_path(arch, name_off, nlen) {
        print_err_path("phase_zip security error: unsafe path rejected (Zip-Slip): ", arch, name_off, nlen, "\n")
        return 2i32
      }

      // Validate Local File Header
      if lfh_off > (fsz as u64) || (fsz as u64) - lfh_off < 30u64 || read_u32_le(arch, lfh_off as usize) != 0x04034b50u32 {
        print_err_path("phase_zip error: corrupt Local File Header for ", arch, name_off, nlen, "\n")
        return 3i32
      }
      let lo: usize = lfh_off as usize
      let l_flags: u32 = read_u16_le(arch, lo + 6usize)
      let l_method: u32 = read_u16_le(arch, lo + 8usize)
      let l_crc: u32 = read_u32_le(arch, lo + 14usize)
      if (l_flags & 1u32) != 0u32 || (l_flags & 64u32) != 0u32 {
        print_err_path("phase_zip error: encrypted Local File Header unsupported for ", arch, name_off, nlen, "\n")
        return 3i32
      }
      if l_method != meth {
        print_err_path("phase_zip error: Local File Header method mismatch for ", arch, name_off, nlen, "\n")
        return 3i32
      }
      if (flags & 8u32) == 0u32 && (l_flags & 8u32) == 0u32 && l_crc != crc {
        print_err_path("phase_zip error: Local File Header CRC-32 mismatch for ", arch, name_off, nlen, "\n")
        return 3i32
      }
      let l_nlen: usize = read_u16_le(arch, lo + 26usize) as usize
      let l_elen: usize = read_u16_le(arch, lo + 28usize) as usize
      let doff: u64 = lfh_off + 30u64 + (l_nlen as u64) + (l_elen as u64)
      if doff > (fsz as u64) || csz > (fsz as u64) - doff {
        print_err_path("phase_zip error: entry payload out of bounds for ", arch, name_off, nlen, "\n")
        return 3i32
      }

      // Zip-Bomb expansion-ratio & max-bytes defense (rc=3, zero leftovers)
      if mode_op != 3i32 {
        if usz > max_bytes || total_uncomp > max_bytes - usz {
          print_err_path("phase_zip security error: Zip-Bomb max-bytes limit exceeded on ", arch, name_off, nlen, "\n")
          return 3i32
        }
        if usz > 1048576u64 && (csz == 0u64 || (usz - 1u64) / max_ratio >= csz) {
          print_err_path("phase_zip security error: Zip-Bomb expansion ratio limit exceeded on ", arch, name_off, nlen, "\n")
          return 3i32
        }
      }

      let hi_attr: u32 = ext_attr >> 16u32
      let is_unix: bool = (ver_made >> 8u32) == 3u32
      if is_unix && (hi_attr & 0xf000u32) == 0xa000u32 {
        e_kind[i] = 2u8
        e_mode[i] = if (hi_attr & 4095u32) != 0u32 { hi_attr & 4095u32 } else { 511u32 }
      } else if (nlen > 0usize && arch[name_off + nlen - 1usize] == 47u8) || (is_unix && (hi_attr & 0xf000u32) == 0x4000u32) {
        e_kind[i] = 1u8
        e_mode[i] = if is_unix && (hi_attr & 4095u32) != 0u32 { hi_attr & 4095u32 } else { 493u32 }
      } else {
        e_kind[i] = 0u8
        e_mode[i] = if is_unix && (hi_attr & 4095u32) != 0u32 { hi_attr & 4095u32 } else { 420u32 }
      }

      e_name_off[i] = name_off
      e_name_len[i] = nlen
      e_data_off[i] = doff as usize
      e_comp_len[i] = csz as usize
      e_uncomp_len[i] = usz as usize
      e_method[i] = meth as u16
      e_crc[i] = crc
      e_mtime[i] = mtime
      e_out_off[i] = total_uncomp as usize
      total_uncomp = total_uncomp + usz
      p = p + 46usize + nlen + elen + clen
    }

    // List mode
    if mode_op == 3i32 {
      let lb: &mut [u8] = alloc<u8>(4608usize) in rr
      let mut hp: usize = emit_banner(lb, 0usize, 4608usize, color, "Archive Listing", if is_zip64 { "ZIP64" } else { "PKZIP" })
      let _w0: bool = write_all_fd(1i32, lb, 0usize, hp)
      for i in 0usize..n_ent {
        let mut lp: usize = b_u64(lb, 0usize, 4608usize, e_uncomp_len[i] as u64)
        lp = b_str(lb, lp, 4608usize, "\t")
        lp = b_u64(lb, lp, 4608usize, e_comp_len[i] as u64)
        lp = b_str(lb, lp, 4608usize, "\t")
        lp = b_hex32(lb, lp, 4608usize, e_crc[i])
        lp = b_str(lb, lp, 4608usize, "\t")
        lp = b_bytes(lb, lp, 4608usize, arch, e_name_off[i], e_name_len[i])
        lp = b_u8(lb, lp, 4608usize, 10u8)
        let _w: bool = write_all_fd(1i32, lb, 0usize, lp)
      }
      return 0i32
    }

    // Verify mode (zero disk writes, full parallel inflate + CRC-32 verify!)
    if mode_op == 4i32 {
      let status_arr: &mut [i32] = alloc<i32>(alloc_n) in rr
      if status_arr.len() < n_ent {
        print_str_fd(2i32, "phase_zip error: internal verify status bounds mismatch\n")
        return 1i32
      }
      for i in 0usize..n_ent { status_arr[i] = 0i32 }
      if n_ent > 0usize {
        if use_par && n_ent > 1usize && n_ent <= 4096usize {
          // Dispatch largest entries first so 15c workers never stall on a late tail file
          let v_doff: &mut [usize] = alloc<usize>(alloc_n) in rr
          let v_clen: &mut [usize] = alloc<usize>(alloc_n) in rr
          let v_ulen: &mut [usize] = alloc<usize>(alloc_n) in rr
          let v_meth: &mut [u16] = alloc<u16>(alloc_n) in rr
          let v_crc: &mut [u32] = alloc<u32>(alloc_n) in rr
          let v_orig: &mut [usize] = alloc<usize>(alloc_n) in rr
          if v_doff.len() < n_ent || v_clen.len() < n_ent || v_ulen.len() < n_ent || v_meth.len() < n_ent || v_crc.len() < n_ent || v_orig.len() < n_ent {
            print_str_fd(2i32, "phase_zip error: internal verify buffer bounds mismatch\n")
            return 1i32
          }
          let mut wp: usize = 0usize
          for pass in 0usize..3usize {
            for i in 0usize..n_ent {
              let u: usize = e_uncomp_len[i]
              let take: bool = if pass == 0usize { u > 262144usize }
                else if pass == 1usize { u > 32768usize && u <= 262144usize }
                else { u <= 32768usize }
              if take {
                if wp >= n_ent {
                  print_str_fd(2i32, "phase_zip error: internal verify index overflow\n")
                  return 1i32
                }
                v_doff[wp] = e_data_off[i]
                v_clen[wp] = e_comp_len[i]
                v_ulen[wp] = u
                v_meth[wp] = e_method[i]
                v_crc[wp] = e_crc[i]
                v_orig[wp] = i
                wp = wp + 1usize
              }
            }
          }
          // Sort descending by uncompressed size so largest files dispatch first across GCD workers
          let mut si: usize = 1usize
          while si < n_ent {
            let ku: usize = v_ulen[si]
            let kd: usize = v_doff[si]
            let kc: usize = v_clen[si]
            let km: u16 = v_meth[si]
            let kr: u32 = v_crc[si]
            let ko: usize = v_orig[si]
            let mut sj: usize = si
            while sj > 0usize && v_ulen[sj - 1usize] < ku {
              v_ulen[sj] = v_ulen[sj - 1usize]
              v_doff[sj] = v_doff[sj - 1usize]
              v_clen[sj] = v_clen[sj - 1usize]
              v_meth[sj] = v_meth[sj - 1usize]
              v_crc[sj] = v_crc[sj - 1usize]
              v_orig[sj] = v_orig[sj - 1usize]
              sj = sj - 1usize
            }
            v_ulen[sj] = ku
            v_doff[sj] = kd
            v_clen[sj] = kc
            v_meth[sj] = km
            v_crc[sj] = kr
            v_orig[sj] = ko
            si = si + 1usize
          }
          zip_verify_entries_par(
            arch, v_doff, v_clen, v_ulen, v_meth, v_crc, n_ent,
            crc_tbl, len_base, len_ext, dist_base, dist_ext, cl_order, status_arr, true
          )
          for i in 0usize..n_ent {
            if status_arr[i] != 0i32 {
              let oi: usize = v_orig[i]
              print_err_path("phase_zip error: corrupt deflate stream or CRC-32 mismatch on ", arch, e_name_off[oi], e_name_len[oi], "\n")
              return 3i32
            }
          }
        } else {
          zip_verify_entries_par(
            arch, e_data_off, e_comp_len, e_uncomp_len, e_method, e_crc, n_ent,
            crc_tbl, len_base, len_ext, dist_base, dist_ext, cl_order, status_arr, use_par
          )
          for i in 0usize..n_ent {
            if status_arr[i] != 0i32 {
              print_err_path("phase_zip error: corrupt deflate stream or CRC-32 mismatch on ", arch, e_name_off[i], e_name_len[i], "\n")
              return 3i32
            }
          }
        }
      }
      if !quiet {
        let sb: &mut [u8] = alloc<u8>(1024usize) in rr
        let mut sp: usize = emit_banner(sb, 0usize, 1024usize, color, "Archive Verified", if is_zip64 { "ZIP64" } else { "PKZIP" })
        sp = b_str(sb, sp, 1024usize, "OK: ")
        sp = b_u64(sb, sp, 1024usize, n_ent as u64)
        sp = b_str(sb, sp, 1024usize, " entries, ")
        sp = b_u64(sb, sp, 1024usize, total_uncomp)
        sp = b_str(sb, sp, 1024usize, " bytes CRC-32 verified\n")
        let _w: bool = write_all_fd(1i32, sb, 0usize, sp)
      }
      return 0i32
    }

    // Unpack Phase 2: Inflate + CRC-32 verify ALL entries in memory before writing anything to disk
    let out_buf: &mut [u8] = alloc<u8>(if total_uncomp > 0u64 { total_uncomp as usize } else { 1usize }) in rr
    let cons_one: &mut [usize] = alloc<usize>(1usize) in rr

    if !use_par {
      // 1-core fast path: inflate and CRC-32 directly into out_buf (zero wave_out alloc or copy!)
      for i in 0usize..n_ent {
        let ulen: usize = e_uncomp_len[i]
        let doff: usize = e_data_off[i]
        let clen: usize = e_comp_len[i]
        let ooff: usize = e_out_off[i]
        if e_method[i] == 0u16 {
          if clen != ulen {
            print_err_path("phase_zip error: stored size mismatch on ", arch, e_name_off[i], e_name_len[i], "\n")
            return 3i32
          }
          copy_bytes_pure(out_buf, ooff, arch, doff, ulen)
        } else {
          cons_one[0] = 0usize
          let res: i64 = deflate_inflate_raw(
            arch, doff, doff + clen, out_buf, ooff, ulen, cons_one,
            len_base, len_ext, dist_base, dist_ext, cl_order
          )
          if res < 0i64 || (res as usize) != ulen {
            print_err_path("phase_zip error: corrupt deflate stream on ", arch, e_name_off[i], e_name_len[i], "\n")
            return 3i32
          }
        }
        if ooff + ulen > out_buf.len() {
          print_err_path("phase_zip error: output bounds exceeded on ", arch, e_name_off[i], e_name_len[i], "\n")
          return 3i32
        }
        let calc: u32 = crc32_range(crc_tbl, out_buf, ooff, ooff + ulen)
        if calc != e_crc[i] {
          print_err_path("phase_zip error: CRC-32 mismatch on ", arch, e_name_off[i], e_name_len[i], "\n")
          return 3i32
        }
      }
    } else {
    let w_idx: &mut [usize] = alloc<usize>(512usize) in rr
    let w_doff: &mut [usize] = alloc<usize>(512usize) in rr
    let w_clen: &mut [usize] = alloc<usize>(512usize) in rr
    let w_ulen: &mut [usize] = alloc<usize>(512usize) in rr
    let w_meth: &mut [u16] = alloc<u16>(512usize) in rr
    let w_crc: &mut [u32] = alloc<u32>(512usize) in rr
    let w_stat: &mut [i32] = alloc<i32>(512usize) in rr
    if w_idx.len() < 512usize || w_doff.len() < 512usize || w_clen.len() < 512usize || w_ulen.len() < 512usize || w_meth.len() < 512usize || w_crc.len() < 512usize || w_stat.len() < 512usize {
      print_str_fd(2i32, "phase_zip error: internal wave buffer bounds mismatch\n")
      return 1i32
    }

    for bkt in 0usize..3usize {
      let min_sz: usize = if bkt == 0usize { 0usize } else if bkt == 1usize { 4097usize } else { 32769usize }
      let max_sz: usize = if bkt == 0usize { 4096usize } else if bkt == 1usize { 32768usize } else { 262144usize }
      let max_w: usize = if bkt == 0usize { 128usize } else if bkt == 1usize { 32usize } else { 8usize }
      let mut wn: usize = 0usize
      let mut w_max: usize = 0usize

      for i in 0usize..n_ent {
        let ulen: usize = e_uncomp_len[i]
        if ulen < min_sz || ulen > max_sz { continue }
        if wn >= 512usize {
          print_str_fd(2i32, "phase_zip error: internal wave index overflow\n")
          return 1i32
        }
        w_idx[wn] = i
        w_doff[wn] = e_data_off[i]
        w_clen[wn] = e_comp_len[i]
        w_ulen[wn] = ulen
        w_meth[wn] = e_method[i]
        w_crc[wn] = e_crc[i]
        w_stat[wn] = 0i32
        if ulen > w_max { w_max = ulen }
        wn = wn + 1usize
        if wn == max_w {
          let stride: usize = if w_max > 0usize { w_max } else { 1usize }
          region wr {
            let wave_out: &mut [u8] = alloc<u8>(wn * stride) in wr
            if w_doff.len() < wn || w_clen.len() < wn || w_ulen.len() < wn || w_meth.len() < wn || w_crc.len() < wn || w_stat.len() < wn {
              print_str_fd(2i32, "phase_zip error: internal wave buffer bounds mismatch\n")
              return 1i32
            }
            zip_inflate_wave_par(
              arch, w_doff, w_clen, w_ulen, w_meth, w_crc, wn, stride,
              crc_tbl, len_base, len_ext, dist_base, dist_ext, cl_order,
              wave_out, w_stat, use_par
            )
            for k in 0usize..wn {
              let ei: usize = w_idx[k]
              if w_stat[k] != 0i32 {
                print_err_path("phase_zip error: corrupt payload or CRC-32 mismatch on ", arch, e_name_off[ei], e_name_len[ei], "\n")
                return 3i32
              }
              copy_bytes_pure(out_buf, e_out_off[ei], wave_out, k * stride, w_ulen[k])
            }
          }
          wn = 0usize
          w_max = 0usize
        }
      }
      if wn > 0usize {
        let stride: usize = if w_max > 0usize { w_max } else { 1usize }
        region wr {
          let wave_out: &mut [u8] = alloc<u8>(wn * stride) in wr
          if w_doff.len() < wn || w_clen.len() < wn || w_ulen.len() < wn || w_meth.len() < wn || w_crc.len() < wn || w_stat.len() < wn {
            print_str_fd(2i32, "phase_zip error: internal wave buffer bounds mismatch\n")
            return 1i32
          }
          zip_inflate_wave_par(
            arch, w_doff, w_clen, w_ulen, w_meth, w_crc, wn, stride,
            crc_tbl, len_base, len_ext, dist_base, dist_ext, cl_order,
            wave_out, w_stat, use_par
          )
          for k in 0usize..wn {
            let ei: usize = w_idx[k]
            if w_stat[k] != 0i32 {
              print_err_path("phase_zip error: corrupt payload or CRC-32 mismatch on ", arch, e_name_off[ei], e_name_len[ei], "\n")
              return 3i32
            }
            copy_bytes_pure(out_buf, e_out_off[ei], wave_out, k * stride, w_ulen[k])
          }
        }
      }
    }

    // Medium-large entries (256 KiB .. 512 KiB): parallel wave with exact wave max stride
    let mut wn_ulg: usize = 0usize
    let mut ulg_max: usize = 0usize
    for i in 0usize..n_ent {
      let ulen: usize = e_uncomp_len[i]
      if ulen <= 262144usize || ulen > 524288usize { continue }
      if wn_ulg >= 512usize {
        print_str_fd(2i32, "phase_zip error: internal wave index overflow\n")
        return 1i32
      }
      w_idx[wn_ulg] = i
      w_doff[wn_ulg] = e_data_off[i]
      w_clen[wn_ulg] = e_comp_len[i]
      w_ulen[wn_ulg] = ulen
      w_meth[wn_ulg] = e_method[i]
      w_crc[wn_ulg] = e_crc[i]
      w_stat[wn_ulg] = 0i32
      if ulen > ulg_max { ulg_max = ulen }
      wn_ulg = wn_ulg + 1usize
      if wn_ulg == 8usize {
        region wr {
          let wave_out: &mut [u8] = alloc<u8>(wn_ulg * ulg_max) in wr
          if w_doff.len() < wn_ulg || w_clen.len() < wn_ulg || w_ulen.len() < wn_ulg || w_meth.len() < wn_ulg || w_crc.len() < wn_ulg || w_stat.len() < wn_ulg {
            print_str_fd(2i32, "phase_zip error: internal wave buffer bounds mismatch\n")
            return 1i32
          }
          zip_inflate_wave_par(
            arch, w_doff, w_clen, w_ulen, w_meth, w_crc, wn_ulg, ulg_max,
            crc_tbl, len_base, len_ext, dist_base, dist_ext, cl_order,
            wave_out, w_stat, use_par
          )
          for k in 0usize..wn_ulg {
            let ei: usize = w_idx[k]
            if w_stat[k] != 0i32 {
              print_err_path("phase_zip error: corrupt payload or CRC-32 mismatch on ", arch, e_name_off[ei], e_name_len[ei], "\n")
              return 3i32
            }
            copy_bytes_pure(out_buf, e_out_off[ei], wave_out, k * ulg_max, w_ulen[k])
          }
        }
        wn_ulg = 0usize
        ulg_max = 0usize
      }
    }
    if wn_ulg > 0usize {
      region wr {
        let wave_out: &mut [u8] = alloc<u8>(wn_ulg * ulg_max) in wr
        if w_doff.len() < wn_ulg || w_clen.len() < wn_ulg || w_ulen.len() < wn_ulg || w_meth.len() < wn_ulg || w_crc.len() < wn_ulg || w_stat.len() < wn_ulg {
          print_str_fd(2i32, "phase_zip error: internal wave buffer bounds mismatch\n")
          return 1i32
        }
        zip_inflate_wave_par(
          arch, w_doff, w_clen, w_ulen, w_meth, w_crc, wn_ulg, ulg_max,
          crc_tbl, len_base, len_ext, dist_base, dist_ext, cl_order,
          wave_out, w_stat, use_par
        )
        for k in 0usize..wn_ulg {
          let ei: usize = w_idx[k]
          if w_stat[k] != 0i32 {
            print_err_path("phase_zip error: corrupt payload or CRC-32 mismatch on ", arch, e_name_off[ei], e_name_len[ei], "\n")
            return 3i32
          }
          copy_bytes_pure(out_buf, e_out_off[ei], wave_out, k * ulg_max, w_ulen[k])
        }
      }
    }

    // Very large entries (> 512 KiB) inflated directly into out_buf (zero wave_out overhead)
    for i in 0usize..n_ent {
      let ulen: usize = e_uncomp_len[i]
      if ulen <= 524288usize { continue }
      let doff: usize = e_data_off[i]
      let clen: usize = e_comp_len[i]
      let ooff: usize = e_out_off[i]
      if e_method[i] == 0u16 {
        if clen != ulen {
          print_err_path("phase_zip error: stored size mismatch on ", arch, e_name_off[i], e_name_len[i], "\n")
          return 3i32
        }
        copy_bytes_pure(out_buf, ooff, arch, doff, ulen)
      } else {
        cons_one[0] = 0usize
        let res: i64 = deflate_inflate_raw(
          arch, doff, doff + clen, out_buf, ooff, ulen, cons_one,
          len_base, len_ext, dist_base, dist_ext, cl_order
        )
        if res < 0i64 || (res as usize) != ulen {
          print_err_path("phase_zip error: corrupt deflate stream on ", arch, e_name_off[i], e_name_len[i], "\n")
          return 3i32
        }
      }
      if ooff + ulen > out_buf.len() {
        print_err_path("phase_zip error: output bounds exceeded on ", arch, e_name_off[i], e_name_len[i], "\n")
        return 3i32
      }
      let calc: u32 = crc32_range(crc_tbl, out_buf, ooff, ooff + ulen)
      if calc != e_crc[i] {
        print_err_path("phase_zip error: CRC-32 mismatch on ", arch, e_name_off[i], e_name_len[i], "\n")
        return 3i32
      }
    }
    }

    // Validate ALL symlink targets BEFORE creating output dir or writing any file (rc=2, zero files written)
    for i in 0usize..n_ent {
      if e_kind[i] == 2u8 {
        if !is_safe_symlink_target(arch, e_name_off[i], e_name_len[i], out_buf, e_out_off[i], e_uncomp_len[i]) {
          print_err_path("phase_zip security error: escaping symlink rejected (Zip-Slip): ", arch, e_name_off[i], e_name_len[i], "\n")
          return 2i32
        }
      }
    }

    // Phase 3: Extract verified entries to disk
    let mut odlen: usize = out_dir_len
    while odlen > 1usize && out_dir[odlen - 1usize] == 47u8 { odlen = odlen - 1usize }
    if odlen == 0usize || odlen >= 4094usize {
      print_str_fd(2i32, "phase_zip error: invalid output directory\n")
      return 1i32
    }
    if !ensure_dir_p(out_dir, odlen) {
      print_err_path("phase_zip error: cannot create output directory: ", out_dir, 0usize, odlen, "\n")
      return 1i32
    }

    let full_p: &mut [u8] = alloc<u8>(4096usize) in rr
    let tgt_z: &mut [u8] = alloc<u8>(4096usize) in rr
    let last_dir: &mut [u8] = alloc<u8>(4096usize) in rr
    let mut last_dir_len: usize = 0usize
    let dir_idxs: &mut [usize] = alloc<usize>(alloc_n) in rr
    let mut n_dirs: usize = 0usize

    for i in 0usize..n_ent {
      let mut rlen: usize = e_name_len[i]
      while rlen > 0usize && arch[e_name_off[i] + rlen - 1usize] == 47u8 { rlen = rlen - 1usize }
      if rlen == 0usize { continue }
      if odlen + 1usize + rlen >= 4095usize {
        print_str_fd(2i32, "phase_zip error: output path exceeds 4094 bytes\n")
        return 1i32
      }
      let mut fp: usize = b_bytes(full_p, 0usize, 4094usize, out_dir, 0usize, odlen)
      fp = b_u8(full_p, fp, 4094usize, 47u8)
      fp = b_bytes(full_p, fp, 4094usize, arch, e_name_off[i], rlen)
      full_p[fp] = 0u8

      if e_kind[i] == 1u8 {
        if !ensure_dir_p(full_p, fp) {
          print_err_path("phase_zip error: cannot create directory: ", full_p, 0usize, fp, "\n")
          return 1i32
        }
        copy_bytes_pure(last_dir, 0usize, full_p, 0usize, fp)
        last_dir_len = fp
        dir_idxs[n_dirs] = i
        n_dirs = n_dirs + 1usize
      } else {
        // Ensure parent directory exists (cached to skip redundant mkdir/lstat syscalls)
        let mut last_sl: usize = 0usize
        for k in 0usize..fp {
          if full_p[k] == 47u8 { last_sl = k }
        }
        if last_sl > odlen {
          let same_dir: bool = last_sl == last_dir_len && bytes_cmp_pure(full_p, 0usize, last_sl, last_dir, 0usize, last_dir_len) == 0i32
          if !same_dir {
            if !ensure_dir_p(full_p, last_sl) {
              print_err_path("phase_zip error: cannot create parent dir for ", full_p, 0usize, fp, "\n")
              return 1i32
            }
            copy_bytes_pure(last_dir, 0usize, full_p, 0usize, last_sl)
            last_dir_len = last_sl
          }
        }
        if e_kind[i] == 2u8 {
          let _u: i32 = unlink_path(&full_p[0usize..fp])
          let tlen: usize = e_uncomp_len[i]
          copy_bytes_pure(tgt_z, 0usize, out_buf, e_out_off[i], tlen)
          tgt_z[tlen] = 0u8
          if symlink_path(&tgt_z[0usize..tlen], &full_p[0usize..fp]) != 0i32 {
            print_err_path("phase_zip error: symlink failed for ", full_p, 0usize, fp, "\n")
            return 1i32
          }
        } else {
          let w_off: usize = e_out_off[i]
          let w_len: usize = e_uncomp_len[i]
          let path_s = bytes_to_str(full_p, fp)
          let mut wrc: i64 = write_bytes(path_s, &out_buf[w_off..(w_off + w_len)])
          if wrc < 0i64 {
            let _u: i32 = unlink_path(&full_p[0usize..fp])
            wrc = write_bytes(path_s, &out_buf[w_off..(w_off + w_len)])
          }
          if wrc < 0i64 {
            print_err_path("phase_zip error: write failed for ", full_p, 0usize, fp, "\n")
            return 1i32
          }
          let _cm: i32 = fchmodat_nofollow(&full_p[0usize..fp], e_mode[i])
        }
        set_path_mtime(full_p, e_mtime[i])
      }
    }

    // Reverse-order pass over directories so deepest read-only dirs (e.g. 0555) & mtimes restore cleanly
    let mut di: usize = n_dirs
    while di > 0usize {
      di = di - 1usize
      let idx: usize = dir_idxs[di]
      let mut rlen: usize = e_name_len[idx]
      while rlen > 0usize && arch[e_name_off[idx] + rlen - 1usize] == 47u8 { rlen = rlen - 1usize }
      let mut fp: usize = b_bytes(full_p, 0usize, 4094usize, out_dir, 0usize, odlen)
      fp = b_u8(full_p, fp, 4094usize, 47u8)
      fp = b_bytes(full_p, fp, 4094usize, arch, e_name_off[idx], rlen)
      full_p[fp] = 0u8
      let _cm: i32 = fchmodat_nofollow(&full_p[0usize..fp], e_mode[idx])
      set_path_mtime(full_p, e_mtime[idx])
    }

    if !quiet {
      let sb: &mut [u8] = alloc<u8>(1024usize) in rr
      let mut sp: usize = emit_banner(sb, 0usize, 1024usize, color, "Archive Unpacked", if is_zip64 { "ZIP64" } else { "PKZIP" })
      sp = b_str(sb, sp, 1024usize, "Unpacked ")
      sp = b_u64(sb, sp, 1024usize, n_ent as u64)
      sp = b_str(sb, sp, 1024usize, " entries (")
      sp = b_u64(sb, sp, 1024usize, total_uncomp)
      sp = b_str(sb, sp, 1024usize, " B verified)\n")
      let _w: bool = write_all_fd(1i32, sb, 0usize, sp)
    }
    return 0i32
  }
}

fn print_usage(color: bool) -> () {
  region ur {
    let b: &mut [u8] = alloc<u8>(2048usize) in ur
    let mut p: usize = emit_banner(b, 0usize, 2048usize, color, "Pure-Phase PKZIP/ZIP64 Archive Engine", "Zero Unsafe")
    p = b_str(b, p, 2048usize, "Usage:\n")
    p = b_str(b, p, 2048usize, "  phase_zip pack   <input_path> <archive.zip> [--jobs 1|par] [--level fast|default|high] [--method deflate|store] [--store] [--zip64] [--no-color] [--quiet]\n")
    p = b_str(b, p, 2048usize, "  phase_zip unpack <archive.zip> <out_dir>    [--jobs 1|par] [--max-ratio N] [--max-bytes N] [--no-color] [--quiet]\n")
    p = b_str(b, p, 2048usize, "  phase_zip list   <archive.zip>              [--no-color]\n")
    p = b_str(b, p, 2048usize, "  phase_zip verify <archive.zip>              [--jobs 1|par] [--max-ratio N] [--max-bytes N] [--no-color] [--quiet]\n")
    let _w: bool = write_all_fd(1i32, b, 0usize, p)
  }
}

fn main() -> i32 {
  region app {
    let crc_tbl: &mut [u32] = alloc<u32>(2048usize) in app
    crc32_init(crc_tbl)

    let len_base: &mut [i32] = alloc<i32>(29usize) in app
    let len_ext: &mut [i32] = alloc<i32>(29usize) in app
    let dist_base: &mut [i32] = alloc<i32>(30usize) in app
    let dist_ext: &mut [i32] = alloc<i32>(30usize) in app
    let len_to_sym: &mut [u16] = alloc<u16>(260usize) in app
    let dist_code_tbl: &mut [u8] = alloc<u8>(512usize) in app
    let cl_order: &mut [usize] = alloc<usize>(19usize) in app
    fill_deflate_tables(len_base, len_ext, dist_base, dist_ext, len_to_sym, dist_code_tbl, cl_order)

    let argc: i64 = cli_arg_count()
    let arg_buf: &mut [u8] = alloc<u8>(4096usize) in app
    let pos1: &mut [u8] = alloc<u8>(4096usize) in app
    let pos2: &mut [u8] = alloc<u8>(4096usize) in app
    let mut pos1_len: usize = 0usize
    let mut pos2_len: usize = 0usize
    let mut n_pos: usize = 0usize

    let mut cmd: i32 = 0i32 // 1=pack, 2=unpack, 3=list, 4=verify, 6=help
    let mut use_par: bool = true
    let mut level: i32 = 1i32
    let mut force_store: bool = false
    let mut force_zip64: bool = false
    let mut no_color: bool = has_no_color_env()
    let mut quiet: bool = false
    let mut max_ratio: u64 = 100u64
    let mut max_bytes: u64 = 2147483648u64

    let mut ai: usize = 1usize
    while (ai as i64) < argc {
      let alen_i: i64 = cli_arg_bytes(ai, arg_buf)
      let alen: usize = if alen_i > 0i64 { alen_i as usize } else { 0usize }
      if slice_eq_str(arg_buf, alen, "--help") || slice_eq_str(arg_buf, alen, "-h") {
        cmd = 6i32
      } else if slice_eq_str(arg_buf, alen, "--no-color") {
        no_color = true
      } else if slice_eq_str(arg_buf, alen, "--quiet") || slice_eq_str(arg_buf, alen, "-q") {
        quiet = true
      } else if slice_eq_str(arg_buf, alen, "--store") {
        force_store = true
      } else if slice_eq_str(arg_buf, alen, "--zip64") {
        force_zip64 = true
      } else if slice_eq_str(arg_buf, alen, "--jobs") {
        if ((ai + 1usize) as i64) >= argc {
          print_str_fd(2i32, "phase_zip error: --jobs requires a value (1 or par)\n")
          return 2i32
        }
        ai = ai + 1usize
        let vl_i: i64 = cli_arg_bytes(ai, arg_buf)
        let vl: usize = if vl_i > 0i64 { vl_i as usize } else { 0usize }
        if slice_eq_str(arg_buf, vl, "1") { use_par = false }
        else if slice_eq_str(arg_buf, vl, "par") { use_par = true }
        else {
          print_str_fd(2i32, "phase_zip error: invalid --jobs value (expected 1 or par)\n")
          return 2i32
        }
      } else if slice_eq_str(arg_buf, alen, "--level") {
        if ((ai + 1usize) as i64) >= argc {
          print_str_fd(2i32, "phase_zip error: --level requires a value (fast, default, or high)\n")
          return 2i32
        }
        ai = ai + 1usize
        let vl_i: i64 = cli_arg_bytes(ai, arg_buf)
        let vl: usize = if vl_i > 0i64 { vl_i as usize } else { 0usize }
        if slice_eq_str(arg_buf, vl, "fast") { level = 0i32 }
        else if slice_eq_str(arg_buf, vl, "default") { level = 1i32 }
        else if slice_eq_str(arg_buf, vl, "high") { level = 2i32 }
        else {
          print_str_fd(2i32, "phase_zip error: invalid --level value (expected fast, default, or high)\n")
          return 2i32
        }
      } else if slice_eq_str(arg_buf, alen, "--method") {
        if ((ai + 1usize) as i64) >= argc {
          print_str_fd(2i32, "phase_zip error: --method requires a value (deflate or store)\n")
          return 2i32
        }
        ai = ai + 1usize
        let vl_i: i64 = cli_arg_bytes(ai, arg_buf)
        let vl: usize = if vl_i > 0i64 { vl_i as usize } else { 0usize }
        if slice_eq_str(arg_buf, vl, "store") { force_store = true }
        else if slice_eq_str(arg_buf, vl, "deflate") { force_store = false }
        else {
          print_str_fd(2i32, "phase_zip error: invalid --method value (expected deflate or store)\n")
          return 2i32
        }
      } else if slice_eq_str(arg_buf, alen, "--max-ratio") {
        if ((ai + 1usize) as i64) >= argc {
          print_str_fd(2i32, "phase_zip error: --max-ratio requires a positive integer\n")
          return 2i32
        }
        ai = ai + 1usize
        let vl_i: i64 = cli_arg_bytes(ai, arg_buf)
        let vl: usize = if vl_i > 0i64 { vl_i as usize } else { 0usize }
        let rv: u64 = parse_pos_u64(arg_buf, vl)
        if rv == 0u64 {
          print_str_fd(2i32, "phase_zip error: invalid --max-ratio value\n")
          return 2i32
        }
        max_ratio = rv
      } else if slice_eq_str(arg_buf, alen, "--max-bytes") {
        if ((ai + 1usize) as i64) >= argc {
          print_str_fd(2i32, "phase_zip error: --max-bytes requires a positive integer\n")
          return 2i32
        }
        ai = ai + 1usize
        let vl_i: i64 = cli_arg_bytes(ai, arg_buf)
        let vl: usize = if vl_i > 0i64 { vl_i as usize } else { 0usize }
        let bv: u64 = parse_pos_u64(arg_buf, vl)
        if bv == 0u64 {
          print_str_fd(2i32, "phase_zip error: invalid --max-bytes value\n")
          return 2i32
        }
        max_bytes = bv
      } else if alen > 0usize && arg_buf[0] == 45u8 {
        print_err_path("phase_zip error: unknown flag: ", arg_buf, 0usize, alen, "\n")
        return 2i32
      } else if cmd == 0i32 {
        if slice_eq_str(arg_buf, alen, "pack") { cmd = 1i32 }
        else if slice_eq_str(arg_buf, alen, "unpack") { cmd = 2i32 }
        else if slice_eq_str(arg_buf, alen, "list") { cmd = 3i32 }
        else if slice_eq_str(arg_buf, alen, "verify") { cmd = 4i32 }
        else {
          print_err_path("phase_zip error: unknown subcommand: ", arg_buf, 0usize, alen, "\n")
          return 2i32
        }
      } else {
        if n_pos == 0usize {
          copy_bytes_pure(pos1, 0usize, arg_buf, 0usize, alen)
          pos1_len = alen
        } else if n_pos == 1usize {
          copy_bytes_pure(pos2, 0usize, arg_buf, 0usize, alen)
          pos2_len = alen
        }
        n_pos = n_pos + 1usize
      }
      ai = ai + 1usize
    }

    let color: bool = !no_color
    if cmd == 6i32 {
      print_usage(color)
      return 0i32
    }
    if cmd == 1i32 {
      if n_pos != 2usize {
        print_str_fd(2i32, "phase_zip error: pack requires <input_path> <archive.zip>\n")
        return 2i32
      }
      return cmd_pack(
        pos1, pos1_len, pos2, pos2_len, use_par, level, force_store, force_zip64, color, quiet,
        crc_tbl, len_base, len_ext, dist_base, dist_ext, len_to_sym, dist_code_tbl, cl_order
      )
    }
    if cmd == 2i32 {
      if n_pos != 2usize {
        print_str_fd(2i32, "phase_zip error: unpack requires <archive.zip> <out_dir>\n")
        return 2i32
      }
      return cmd_read_zip(
        pos1, pos1_len, pos2, pos2_len, 2i32, use_par, max_ratio, max_bytes, color, quiet,
        crc_tbl, len_base, len_ext, dist_base, dist_ext, cl_order
      )
    }
    if cmd == 3i32 {
      if n_pos != 1usize {
        print_str_fd(2i32, "phase_zip error: list requires <archive.zip>\n")
        return 2i32
      }
      return cmd_read_zip(
        pos1, pos1_len, pos2, 0usize, 3i32, use_par, max_ratio, max_bytes, color, quiet,
        crc_tbl, len_base, len_ext, dist_base, dist_ext, cl_order
      )
    }
    if cmd == 4i32 {
      if n_pos != 1usize {
        print_str_fd(2i32, "phase_zip error: verify requires <archive.zip>\n")
        return 2i32
      }
      return cmd_read_zip(
        pos1, pos1_len, pos2, 0usize, 4i32, use_par, max_ratio, max_bytes, color, quiet,
        crc_tbl, len_base, len_ext, dist_base, dist_ext, cl_order
      )
    }
    print_usage(color)
    return 2i32
  }
}
