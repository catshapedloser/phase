use std::arch::{crc32_step_u64, crc32_step_u32, crc32_step_u8, reverse_bits_u32}

// phase_gzip: parallel gzip-compatible compressor/decompressor written in Phase.
// MIT license (clean-room RFC 1951 DEFLATE + RFC 1952 gzip implementation).
// Uses Phase `par for` across CPU cores for independent gzip members (100%
// readable by standard /usr/bin/gzip -d) and includes --rescue for damaged
// multi-member .gz files.
//
// Pure safe Phase: zero raw pointer arithmetic, zero raw assembly, zero unproven contracts.
// Minimal `extern "C"` POSIX I/O block for macOS libSystem syscalls.

use std::fs::{
  name_means_the_same_here,
  open_ro,
  creat_file,
  read_fd_range,
  write_fd_range,
  close_fd,
  unlink_path,
  stat_full_fields,
  utimens_path_nofollow,
  dir_open_bytes,
  dir_next_entry,
  dir_close
};

fn gz_cstr_len(path_z: &[u8]) -> usize {
  let mut n: usize = 0usize
  while n < path_z.len() && path_z[n] != 0u8 { n = n + 1usize }
  n
}

fn write_all_slice(fd: i32, buf: &[u8], start: usize, n: usize) -> bool {
  if start > buf.len() || n > buf.len() - start {
    let _e = write_fd_range(2i32, "phase_gzip: write range error\n".as_bytes(), 30usize)
    return false
  }
  let mut off: usize = 0usize
  while off < n {
    let w: i64 = write_fd_range(fd, &buf[(start + off)..(start + n)], n - off)
    if w <= 0 {
      return false
    }
    off += w as usize
  }
  true
}

fn unlink_buf(path_z: &[u8]) -> ()
  requires path_z.len() >= 1usize
{
  let n: usize = gz_cstr_len(path_z)
  if n == 0usize { return }
  let _rc: i32 = unlink_path(&path_z[0usize..n])
}

fn creat_buf(path_z: &[u8]) -> i32
  requires path_z.len() >= 1usize
{
  let n: usize = gz_cstr_len(path_z)
  if n == 0usize { return -1i32 }
  creat_file(&path_z[0usize..n], 420i32)
}

fn open_ro_buf(path_z: &[u8]) -> i32
  requires path_z.len() >= 1usize
{
  let n: usize = gz_cstr_len(path_z)
  if n == 0usize { return -1i32 }
  open_ro(&path_z[0usize..n])
}

fn read_fd_at(fd: i32, buf: &mut [u8], off: usize, want: usize) -> i64
  requires buf.len() >= 1usize
{
  if want == 0usize { return 0 }
  if off >= buf.len() || want > buf.len() - off { return -1 }
  read_fd_range(fd, &mut buf[off..(off + want)], want)
}

fn copy_slice(dst: &mut [u8], dst_off: usize, src: &[u8], src_off: usize, n: usize) -> () {
  if dst.len() < 1usize { return }
  if dst_off > dst.len() || n > dst.len() - dst_off { return }
  if src_off > src.len() || n > src.len() - src_off { return }
  let mut i: usize = 0usize
  while i + 8usize <= n {
    store_le64(dst, dst_off + i, load_le64(src, src_off + i))
    i += 8usize
  }
  while i < n {
    dst[dst_off + i] = src[src_off + i]
    i += 1usize
  }
}

fn shift_left_slice(buf: &mut [u8], src_off: usize, n: usize) -> () {
  if src_off == 0usize || n == 0usize { return }
  if src_off > buf.len() || n > buf.len() - src_off { return }
  if src_off >= 8usize {
    let mut i: usize = 0usize
    while i + 8usize <= n {
      store_le64(buf, i, load_le64(buf, src_off + i))
      i += 8usize
    }
    while i < n {
      buf[i] = buf[src_off + i]
      i += 1usize
    }
  } else {
    let mut i: usize = 0usize
    while i < n {
      buf[i] = buf[src_off + i]
      i += 1usize
    }
  }
}

fn write_stderr_lit(msg: &[u8], len: usize) -> () {
  let _ok: bool = write_all_slice(2, msg, 0usize, len)
}

fn read_le_u32(buf: &[u8], off: usize) -> u32
  requires off + 4usize <= buf.len()
{
  (buf[off] as u32) |
  ((buf[off + 1usize] as u32) << 8u32) |
  ((buf[off + 2usize] as u32) << 16u32) |
  ((buf[off + 3usize] as u32) << 24u32)
}

fn read_le_u16(buf: &[u8], off: usize) -> usize
  requires off + 2usize <= buf.len()
{
  (buf[off] as usize) | ((buf[off + 1usize] as usize) << 8usize)
}

fn write_le_u32(buf: &mut [u8], off: usize, v: u32) -> ()
  requires off + 4usize <= buf.len()
{
  buf[off] = (v & 255u32) as u8
  buf[off + 1usize] = ((v >> 8u32) & 255u32) as u8
  buf[off + 2usize] = ((v >> 16u32) & 255u32) as u8
  buf[off + 3usize] = ((v >> 24u32) & 255u32) as u8
}

// ---------- CRC32 (IEEE 802.3, poly 0xEDB88320, 3-way parallel Level 2 HW-accelerated) ----------
fn crc32_shift_4096(x: u32) -> u32 {
  let mut r: u32 = 0u32
  if (x & 1u32) != 0u32 { r = r ^ 0x5ad8a92cu32 }
  if (x & 2u32) != 0u32 { r = r ^ 0xb5b15258u32 }
  if (x & 4u32) != 0u32 { r = r ^ 0xb013a2f1u32 }
  if (x & 8u32) != 0u32 { r = r ^ 0xbb5643a3u32 }
  if (x & 16u32) != 0u32 { r = r ^ 0xaddd8107u32 }
  if (x & 32u32) != 0u32 { r = r ^ 0x80ca044fu32 }
  if (x & 64u32) != 0u32 { r = r ^ 0xdae50edfu32 }
  if (x & 128u32) != 0u32 { r = r ^ 0x6ebb1bffu32 }
  if (x & 256u32) != 0u32 { r = r ^ 0xdd7637feu32 }
  if (x & 512u32) != 0u32 { r = r ^ 0x619d69bdu32 }
  if (x & 1024u32) != 0u32 { r = r ^ 0xc33ad37au32 }
  if (x & 2048u32) != 0u32 { r = r ^ 0x5d04a0b5u32 }
  if (x & 4096u32) != 0u32 { r = r ^ 0xba09416au32 }
  if (x & 8192u32) != 0u32 { r = r ^ 0xaf638495u32 }
  if (x & 16384u32) != 0u32 { r = r ^ 0x85b60f6bu32 }
  if (x & 32768u32) != 0u32 { r = r ^ 0xd01d1897u32 }
  if (x & 65536u32) != 0u32 { r = r ^ 0x7b4b376fu32 }
  if (x & 131072u32) != 0u32 { r = r ^ 0xf6966edeu32 }
  if (x & 262144u32) != 0u32 { r = r ^ 0x365ddbfdu32 }
  if (x & 524288u32) != 0u32 { r = r ^ 0x6cbbb7fau32 }
  if (x & 1048576u32) != 0u32 { r = r ^ 0xd9776ff4u32 }
  if (x & 2097152u32) != 0u32 { r = r ^ 0x699fd9a9u32 }
  if (x & 4194304u32) != 0u32 { r = r ^ 0xd33fb352u32 }
  if (x & 8388608u32) != 0u32 { r = r ^ 0x7d0e60e5u32 }
  if (x & 16777216u32) != 0u32 { r = r ^ 0xfa1cc1cau32 }
  if (x & 33554432u32) != 0u32 { r = r ^ 0x2f4885d5u32 }
  if (x & 67108864u32) != 0u32 { r = r ^ 0x5e910baau32 }
  if (x & 134217728u32) != 0u32 { r = r ^ 0xbd221754u32 }
  if (x & 268435456u32) != 0u32 { r = r ^ 0xa13528e9u32 }
  if (x & 536870912u32) != 0u32 { r = r ^ 0x991b5793u32 }
  if (x & 1073741824u32) != 0u32 { r = r ^ 0xe947a967u32 }
  if (x & 2147483648u32) != 0u32 { r = r ^ 0x09fe548fu32 }
  r
}

fn crc32_update(state: u32, buf: &[u8], start: usize, end: usize) -> u32
  requires end <= buf.len()
{
  let mut c: u32 = state
  let mut i: usize = start
  if end >= 12288usize {
    let lim3: usize = end - 12288usize
    while i <= lim3 {
      let mut c0: u32 = c
      let mut c1: u32 = 0u32
      let mut c2: u32 = 0u32
      let mut j: usize = 0usize
      while j <= 4080usize {
        c0 = crc32_step_u64(c0, load_le64(buf, i + j))
        c1 = crc32_step_u64(c1, load_le64(buf, i + j + 4096usize))
        c2 = crc32_step_u64(c2, load_le64(buf, i + j + 8192usize))
        c0 = crc32_step_u64(c0, load_le64(buf, i + j + 8usize))
        c1 = crc32_step_u64(c1, load_le64(buf, i + j + 4104usize))
        c2 = crc32_step_u64(c2, load_le64(buf, i + j + 8200usize))
        j += 16usize
      }
      c = crc32_shift_4096(crc32_shift_4096(c0) ^ c1) ^ c2
      i += 12288usize
    }
  }
  if end >= 32usize {
    let lim32: usize = end - 32usize
    while i <= lim32 {
      c = crc32_step_u64(c, load_le64(buf, i))
      c = crc32_step_u64(c, load_le64(buf, i + 8usize))
      c = crc32_step_u64(c, load_le64(buf, i + 16usize))
      c = crc32_step_u64(c, load_le64(buf, i + 24usize))
      i += 32usize
    }
  }
  if end >= 8usize {
    let lim8: usize = end - 8usize
    while i <= lim8 {
      c = crc32_step_u64(c, load_le64(buf, i))
      i += 8usize
    }
  }
  if i + 4usize <= end {
    c = crc32_step_u32(c, read_le_u32(buf, i))
    i += 4usize
  }
  while i < end {
    c = crc32_step_u8(c, buf[i])
    i += 1usize
  }
  c
}

fn crc32_slice(buf: &[u8], start: usize, end: usize) -> u32
  requires end <= buf.len()
{
  crc32_update(0xFFFFFFFFu32, buf, start, end) ^ 0xFFFFFFFFu32
}

// ---------- Bit writer (LSB-first for DEFLATE) ----------
fn bw_put_bits(out: &mut [u8], state: &mut [usize], val: u32, nbits: usize) -> ()
  requires state.len() >= 3usize
{
  // state[0] = byte_pos, state[1] = bit_buf, state[2] = bit_cnt
  let mut byte_pos: usize = state[0]
  let mut bbuf: usize = state[1] | ((val as usize) << state[2])
  let mut bcnt: usize = state[2] + nbits
  while bcnt >= 8usize {
    out[byte_pos] = (bbuf & 255usize) as u8
    byte_pos += 1usize
    bbuf = bbuf >> 8usize
    bcnt -= 8usize
  }
  state[0] = byte_pos
  state[1] = bbuf
  state[2] = bcnt
}

fn bw_put_bits_msb(out: &mut [u8], state: &mut [usize], code: u32, nbits: usize) -> ()
  requires state.len() >= 3usize
{
  let mut rev: u32 = 0u32
  let mut c: u32 = code
  let mut i: usize = 0usize
  while i < nbits {
    rev = (rev << 1u32) | (c & 1u32)
    c = c >> 1u32
    i += 1usize
  }
  bw_put_bits(out, state, rev, nbits)
}

fn bw_flush(out: &mut [u8], state: &mut [usize]) -> usize
  requires state.len() >= 3usize
{
  let mut byte_pos: usize = state[0]
  let bcnt: usize = state[2]
  if bcnt > 0usize {
    out[byte_pos] = (state[1] & 255usize) as u8
    byte_pos += 1usize
    state[1] = 0usize
    state[2] = 0usize
  }
  state[0] = byte_pos
  byte_pos
}

// Fixed Huffman literal/length emitter (RFC 1951 section 3.2.6)
fn emit_fixed_lit(out: &mut [u8], state: &mut [usize], sym: u32) -> ()
  requires state.len() >= 3usize
{
  if sym <= 143u32 {
    bw_put_bits_msb(out, state, 48u32 + sym, 8usize)
  } else if sym <= 255u32 {
    bw_put_bits_msb(out, state, 400u32 + (sym - 144u32), 9usize)
  } else if sym <= 279u32 {
    bw_put_bits_msb(out, state, sym - 256u32, 7usize)
  } else {
    bw_put_bits_msb(out, state, 192u32 + (sym - 280u32), 8usize)
  }
}

fn emit_fixed_match(out: &mut [u8], state: &mut [usize], mlen: usize, mdist: usize) -> ()
  requires state.len() >= 3usize
{
  // Length symbol (3..=258)
  if mlen == 258usize {
    emit_fixed_lit(out, state, 285u32)
  } else if mlen <= 10usize {
    emit_fixed_lit(out, state, (254usize + mlen) as u32)
  } else {
    let mut base: usize = 11usize
    let mut step: usize = 2usize
    let mut ebits: usize = 1usize
    let mut sym: usize = 265usize
    let mut found: bool = false
    while ebits <= 5usize && !found {
      let mut k: usize = 0usize
      while k < 4usize && !found {
        if mlen < base + step {
          emit_fixed_lit(out, state, sym as u32)
          bw_put_bits(out, state, (mlen - base) as u32, ebits)
          found = true
        }
        base += step
        sym += 1usize
        k += 1usize
      }
      step = step << 1usize
      ebits += 1usize
    }
  }
  // Distance symbol (1..=32768), 5-bit MSB-first code
  let d0: usize = mdist - 1usize
  if d0 < 4usize {
    bw_put_bits_msb(out, state, d0 as u32, 5usize)
  } else {
    let mut base: usize = 4usize
    let mut step: usize = 2usize
    let mut ebits: usize = 1usize
    let mut sym: usize = 4usize
    let mut found: bool = false
    while ebits <= 13usize && !found {
      let mut k: usize = 0usize
      while k < 2usize && !found {
        if d0 < base + step {
          bw_put_bits_msb(out, state, sym as u32, 5usize)
          bw_put_bits(out, state, (d0 - base) as u32, ebits)
          found = true
        }
        base += step
        sym += 1usize
        k += 1usize
      }
      step = step << 1usize
      ebits += 1usize
    }
  }
}

fn lz_hash3(b0: u8, b1: u8, b2: u8) -> usize {
  let v: usize = ((b0 as usize) << 16usize) | ((b1 as usize) << 8usize) | (b2 as usize)
  (wrapping_mul(v, 2654435761usize) >> 17usize) & 32767usize
}

// ---------- Dynamic Huffman builder (RFC 1951 section 3.2.7) ----------
fn sym_len_code(mlen: usize, out_pair: &mut [usize]) -> ()
  requires out_pair.len() >= 3usize
{
  // out_pair[0] = sym (257..=285), out_pair[1] = extra_val, out_pair[2] = extra_bits
  if mlen == 258usize {
    out_pair[0] = 285usize; out_pair[1] = 0usize; out_pair[2] = 0usize; return
  }
  if mlen <= 10usize {
    out_pair[0] = 254usize + mlen; out_pair[1] = 0usize; out_pair[2] = 0usize; return
  }
  let mut base: usize = 11usize
  let mut step: usize = 2usize
  let mut ebits: usize = 1usize
  let mut sym: usize = 265usize
  while ebits <= 5usize {
    let mut k: usize = 0usize
    while k < 4usize {
      if mlen < base + step {
        out_pair[0] = sym
        out_pair[1] = mlen - base
        out_pair[2] = ebits
        return
      }
      base += step
      sym += 1usize
      k += 1usize
    }
    step = step << 1usize
    ebits += 1usize
  }
  out_pair[0] = 285usize; out_pair[1] = 0usize; out_pair[2] = 0usize
}

fn sym_dist_code(mdist: usize, out_pair: &mut [usize]) -> ()
  requires out_pair.len() >= 3usize
{
  let d0: usize = mdist - 1usize
  if d0 < 4usize {
    out_pair[0] = d0; out_pair[1] = 0usize; out_pair[2] = 0usize; return
  }
  let mut base: usize = 4usize
  let mut step: usize = 2usize
  let mut ebits: usize = 1usize
  let mut sym: usize = 4usize
  while ebits <= 13usize {
    let mut k: usize = 0usize
    while k < 2usize {
      if d0 < base + step {
        out_pair[0] = sym
        out_pair[1] = d0 - base
        out_pair[2] = ebits
        return
      }
      base += step
      sym += 1usize
      k += 1usize
    }
    step = step << 1usize
    ebits += 1usize
  }
  out_pair[0] = 29usize; out_pair[1] = 0usize; out_pair[2] = 0usize
}

fn fixed_lit_bits(sym: usize) -> usize {
  if sym <= 143usize { 8usize }
  else if sym <= 255usize { 9usize }
  else if sym <= 279usize { 7usize }
  else { 8usize }
}

fn build_huff_lengths(freqs: &[u32], num_syms: usize, max_bits: usize, lens: &mut [u32]) -> ()
  requires freqs.len() >= num_syms
  requires lens.len() >= num_syms
  requires max_bits >= 1usize && max_bits <= 31usize
{
  let mut i: usize = 0usize
  while i < num_syms { lens[i] = 0u32; i += 1usize }
  region bh {
    let syms: &mut [usize] = alloc<usize>(num_syms) in bh
    let mut n: usize = 0usize
    i = 0usize
    while i < num_syms {
      if freqs[i] > 0u32 && n < num_syms {
        syms[n] = i
        n += 1usize
      }
      i += 1usize
    }
    if n == 0usize {
      return
    }
    if n == 1usize {
      if syms[0] < num_syms { lens[syms[0]] = 1u32 }
      return
    }
    // Build Huffman tree over active symbols (<= 286, so O(n^2) min-two is tiny)
    let max_nodes: usize = 2usize * num_syms + 4usize
    let weight: &mut [u64] = alloc<u64>(max_nodes) in bh
    let parent: &mut [i32] = alloc<i32>(max_nodes) in bh
    let used: &mut [u8] = alloc<u8>(max_nodes) in bh
    let mut nn: usize = n
    i = 0usize
    while i < n && i < max_nodes {
      let si: usize = syms[i]
      if si < num_syms { weight[i] = freqs[si] as u64 } else { weight[i] = 0u64 }
      parent[i] = -1
      used[i] = 0u8
      i += 1usize
    }
    let mut active: usize = n
    while active > 1usize && nn < max_nodes {
      let mut m1: usize = max_nodes
      let mut m2: usize = max_nodes
      let mut j: usize = 0usize
      while j < nn && j < max_nodes {
        if used[j] == 0u8 {
          if m1 == max_nodes || (m1 < max_nodes && weight[j] < weight[m1]) {
            m2 = m1
            m1 = j
          } else if m2 == max_nodes || (m2 < max_nodes && weight[j] < weight[m2]) {
            m2 = j
          }
        }
        j += 1usize
      }
      if m1 >= max_nodes || m2 >= max_nodes { break }
      used[m1] = 1u8
      used[m2] = 1u8
      weight[nn] = weight[m1] + weight[m2]
      parent[m1] = nn as i32
      parent[m2] = nn as i32
      parent[nn] = -1
      used[nn] = 0u8
      nn += 1usize
      active -= 1usize
    }
    let bl_cnt: &mut [i32] = alloc<i32>(32usize) in bh
    i = 0usize
    while i < 32usize { bl_cnt[i] = 0; i += 1usize }
    let mut overflow: i32 = 0
    i = 0usize
    while i < n && i < max_nodes {
      let mut d: usize = 0usize
      let mut cur: i32 = parent[i]
      while cur >= 0 && (cur as usize) < max_nodes {
        d += 1usize
        cur = parent[cur as usize]
      }
      if d > max_bits {
        d = max_bits
        overflow += 1
      }
      if syms[i] < num_syms { lens[syms[i]] = d as u32 }
      if d < 32usize { bl_cnt[d] += 1 }
      i += 1usize
    }
    // Fix Kraft inequality overflow (RFC 1951 / zlib algorithm)
    while overflow > 0 {
      let mut bits: usize = max_bits - 1usize
      while bits > 0usize && bits < 32usize && bl_cnt[bits] == 0 {
        bits -= 1usize
      }
      if bits == 0usize || bits >= 31usize { break }
      bl_cnt[bits] -= 1
      bl_cnt[bits + 1usize] += 2
      bl_cnt[max_bits] -= 1
      overflow -= 2
    }
    // Reassign lengths sorted by descending frequency (shortest lengths to highest freqs)
    // Insertion sort syms[0..n] by descending freq
    i = 1usize
    while i < n && i < num_syms {
      let key_s: usize = syms[i]
      let key_f: u32 = if key_s < num_syms { freqs[key_s] } else { 0u32 }
      let mut j: usize = i
      while j > 0usize && j < num_syms && syms[j - 1usize] < num_syms && freqs[syms[j - 1usize]] < key_f {
        syms[j] = syms[j - 1usize]
        j -= 1usize
      }
      syms[j] = key_s
      i += 1usize
    }
    let mut si: usize = 0usize
    let mut b: usize = 1usize
    while b <= max_bits && b < 32usize {
      let mut c: i32 = bl_cnt[b]
      while c > 0 && si < n && si < num_syms {
        if syms[si] < num_syms { lens[syms[si]] = b as u32 }
        si += 1usize
        c -= 1
      }
      b += 1usize
    }
  }
}

fn assign_huff_codes(lens: &[u32], num_syms: usize, codes: &mut [u32]) -> () {
  region ac {
    let bl_cnt: &mut [u32] = alloc<u32>(16usize) in ac
    let next_code: &mut [u32] = alloc<u32>(16usize) in ac
    let mut i: usize = 0usize
    while i < 16usize { bl_cnt[i] = 0u32; next_code[i] = 0u32; i += 1usize }
    i = 0usize
    while i < num_syms {
      let l: usize = lens[i] as usize
      if l > 0usize && l <= 15usize {
        bl_cnt[l] += 1u32
      }
      codes[i] = 0u32
      i += 1usize
    }
    let mut code: u32 = 0u32
    i = 1usize
    while i <= 15usize {
      code = (code + bl_cnt[i - 1usize]) << 1u32
      next_code[i] = code
      i += 1usize
    }
    i = 0usize
    while i < num_syms {
      let l: usize = lens[i] as usize
      if l > 0usize && l <= 15usize {
        codes[i] = next_code[l]
        next_code[l] += 1u32
      }
      i += 1usize
    }
  }
}

fn rle_code_lengths(
  lens: &[u32],
  count: usize,
  out_sym: &mut [u32],
  out_extra: &mut [u32],
  cl_freqs: &mut [u32]
) -> usize
  requires lens.len() >= count
  requires out_sym.len() >= count
  requires out_extra.len() >= count
  requires cl_freqs.len() >= 19usize
{
  let mut n: usize = 0usize
  let mut i: usize = 0usize
  while i < count {
    let v: u32 = lens[i]
    let mut run: usize = 1usize
    while i + run < count && lens[i + run] == v {
      run += 1usize
    }
    if v == 0u32 {
      while run >= 11usize && n < count {
        let take: usize = if run > 138usize { 138usize } else { run }
        out_sym[n] = 18u32; out_extra[n] = (take - 11usize) as u32; cl_freqs[18] += 1u32
        n += 1usize; run -= take
      }
      while run >= 3usize && n < count {
        let take: usize = if run > 10usize { 10usize } else { run }
        out_sym[n] = 17u32; out_extra[n] = (take - 3usize) as u32; cl_freqs[17] += 1u32
        n += 1usize; run -= take
      }
      while run > 0usize && n < count {
        out_sym[n] = 0u32; out_extra[n] = 0u32; cl_freqs[0] += 1u32
        n += 1usize; run -= 1usize
      }
    } else {
      let vi: usize = (v & 15u32) as usize
      if n < count { out_sym[n] = v; out_extra[n] = 0u32; cl_freqs[vi] += 1u32; n += 1usize }
      run -= 1usize
      while run >= 3usize && n < count {
        let take: usize = if run > 6usize { 6usize } else { run }
        out_sym[n] = 16u32; out_extra[n] = (take - 3usize) as u32; cl_freqs[16] += 1u32
        n += 1usize; run -= take
      }
      while run > 0usize && n < count {
        out_sym[n] = v; out_extra[n] = 0u32; cl_freqs[vi] += 1u32
        n += 1usize; run -= 1usize
      }
    }
    i += 1usize
    // advance by full run
    i -= 1usize
    let mut adv: usize = 1usize
    while i + adv < count && lens[i + adv] == v { adv += 1usize }
    i += adv
  }
  n
}

// Compress src[start..end] into a complete standalone RFC 1952 gzip member at dst[dst_off..]
// Picks smallest of Stored (BTYPE=00), Fixed Huffman (BTYPE=01), or Dynamic Huffman (BTYPE=10).
// Returns number of bytes written.
fn compress_gzip_member(
  src: &[u8],
  start: usize,
  end: usize,
  dst: &mut [u8],
  dst_off: usize,
  max_chain: usize
) -> usize
  requires end <= src.len()
  requires dst_off + 10usize <= dst.len()
{
  let n: usize = end - start
  // 10-byte RFC 1952 gzip header
  dst[dst_off] = 0x1Fu8
  dst[dst_off + 1usize] = 0x8Bu8
  dst[dst_off + 2usize] = 8u8   // CM = deflate
  dst[dst_off + 3usize] = 0u8   // FLG = 0
  dst[dst_off + 4usize] = 0u8   // MTIME = 0
  dst[dst_off + 5usize] = 0u8
  dst[dst_off + 6usize] = 0u8
  dst[dst_off + 7usize] = 0u8
  dst[dst_off + 8usize] = 0u8   // XFL
  dst[dst_off + 9usize] = 3u8   // OS = Unix

  let crc: u32 = crc32_slice(src, start, end)

  region cr {
    let state: &mut [usize] = alloc<usize>(3usize) in cr
    state[0] = dst_off + 10usize
    state[1] = 0usize
    state[2] = 0usize

    if n == 0usize {
      // Empty stream: BFINAL=1, BTYPE=01, EOB (256)
      bw_put_bits(dst, state, 1u32, 1usize)
      bw_put_bits(dst, state, 1u32, 2usize)
      emit_fixed_lit(dst, state, 256u32)
      let end_off: usize = bw_flush(dst, state)
      if end_off + 4usize > dst.len() || (end_off + 4usize) + 4usize > dst.len() { return 0usize }
      write_le_u32(dst, end_off, crc)
      write_le_u32(dst, end_off + 4usize, 0u32)
      return (end_off + 8usize) - dst_off
    }

    let head: &mut [i32] = alloc<i32>(32768usize) in cr
    let prev: &mut [i32] = alloc<i32>(32768usize) in cr
    let mut hi: usize = 0usize
    while hi < 32768usize {
      head[hi] = -1
      prev[hi] = -1
      hi += 1usize
    }

    let tok_lit: &mut [u16] = alloc<u16>(n + 1usize) in cr
    let tok_dist: &mut [u16] = alloc<u16>(n + 1usize) in cr
    let lit_freqs: &mut [u32] = alloc<u32>(286usize) in cr
    let dist_freqs: &mut [u32] = alloc<u32>(30usize) in cr
    let mut fi: usize = 0usize
    while fi < 286usize { lit_freqs[fi] = 0u32; fi += 1usize }
    fi = 0usize
    while fi < 30usize { dist_freqs[fi] = 0u32; fi += 1usize }
    lit_freqs[256] = 1u32 // EOB

    let pair: &mut [usize] = alloc<usize>(3usize) in cr
    let mut ntok: usize = 0usize
    let mut pos: usize = 0usize
    let mut prev_match_len: usize = 0usize
    let mut prev_match_dist: usize = 0usize
    while pos < n {
      let mut best_len: usize = 0usize
      let mut best_dist: usize = 0usize
      if pos + 3usize <= n {
        let mut h: usize = lz_hash3(src[start + pos], src[start + pos + 1usize], src[start + pos + 2usize]) & 32767usize
        let mut cand: i32 = head[h]
        prev[pos & 32767usize] = cand
        head[h] = pos as i32
        let max_l: usize = if n - pos < 258usize { n - pos } else { 258usize }
        let mut steps: usize = 0usize
        let limit: usize = if prev_match_len >= 32usize { max_chain >> 2usize } else { max_chain }
        while cand >= 0 && steps < limit {
          let cpos: usize = cand as usize
          let dist: usize = pos - cpos
          if dist == 0usize || dist > 32768usize { break }
          if src[start + cpos + best_len] == src[start + pos + best_len] {
            let mut m: usize = 0usize
            while m < max_l && src[start + cpos + m] == src[start + pos + m] {
              m += 1usize
            }
            if m >= 3usize && m > best_len {
              best_len = m
              best_dist = dist
              if best_len == max_l { break }
            }
          }
          cand = prev[cpos & 32767usize]
          steps += 1usize
        }
      }
      // Lazy evaluation: if we have a pending match from pos-1 and current match is NOT strictly longer,
      // emit the pending match at pos-1 now.
      if prev_match_len >= 3usize && best_len <= prev_match_len {
        if ntok < tok_lit.len() && ntok < tok_dist.len() {
          tok_lit[ntok] = prev_match_len as u16
          tok_dist[ntok] = prev_match_dist as u16
          ntok += 1usize
        }
        sym_len_code(prev_match_len, pair)
        let pl0: usize = pair[0]
        if pl0 < 286usize { lit_freqs[pl0] += 1u32 }
        sym_dist_code(prev_match_dist, pair)
        let pd0: usize = pair[0]
        if pd0 < 30usize { dist_freqs[pd0] += 1u32 }
        let mut k: usize = 1usize
        let rem: usize = prev_match_len - 1usize
        while k < rem && pos + k + 3usize <= n {
          let hk: usize = lz_hash3(src[start + pos + k], src[start + pos + k + 1usize], src[start + pos + k + 2usize]) & 32767usize
          prev[(pos + k) & 32767usize] = head[hk]
          head[hk] = (pos + k) as i32
          k += 1usize
        }
        pos += rem
        prev_match_len = 0usize
        prev_match_dist = 0usize
      } else if prev_match_len >= 3usize {
        // Current match at pos is strictly longer: emit literal at pos-1 and keep current match pending
        let lit: u8 = src[start + pos - 1usize]
        if ntok < tok_lit.len() && ntok < tok_dist.len() {
          tok_lit[ntok] = lit as u16
          tok_dist[ntok] = 0u16
          ntok += 1usize
        }
        lit_freqs[lit as usize] += 1u32
        prev_match_len = best_len
        prev_match_dist = best_dist
        pos += 1usize
      } else if best_len >= 3usize && best_len < 64usize && pos + 1usize < n {
        // Defer match to check if pos+1 is strictly better
        prev_match_len = best_len
        prev_match_dist = best_dist
        pos += 1usize
      } else if best_len >= 3usize {
        // Long match (>= 64) or at end: emit immediately
        if ntok < tok_lit.len() && ntok < tok_dist.len() {
          tok_lit[ntok] = best_len as u16
          tok_dist[ntok] = best_dist as u16
          ntok += 1usize
        }
        sym_len_code(best_len, pair)
        let bl0: usize = pair[0]
        if bl0 < 286usize { lit_freqs[bl0] += 1u32 }
        sym_dist_code(best_dist, pair)
        let bd0: usize = pair[0]
        if bd0 < 30usize { dist_freqs[bd0] += 1u32 }
        let mut k: usize = 1usize
        while k < best_len && pos + k + 3usize <= n {
          let hk: usize = lz_hash3(src[start + pos + k], src[start + pos + k + 1usize], src[start + pos + k + 2usize]) & 32767usize
          prev[(pos + k) & 32767usize] = head[hk]
          head[hk] = (pos + k) as i32
          k += 1usize
        }
        pos += best_len
      } else {
        let lit: u8 = src[start + pos]
        if ntok < tok_lit.len() && ntok < tok_dist.len() {
          tok_lit[ntok] = lit as u16
          tok_dist[ntok] = 0u16
          ntok += 1usize
        }
        lit_freqs[lit as usize] += 1u32
        pos += 1usize
      }
    }
    if prev_match_len >= 3usize {
      if ntok < tok_lit.len() && ntok < tok_dist.len() {
        tok_lit[ntok] = prev_match_len as u16
        tok_dist[ntok] = prev_match_dist as u16
        ntok += 1usize
      }
      sym_len_code(prev_match_len, pair)
      let fl0: usize = pair[0]
      if fl0 < 286usize { lit_freqs[fl0] += 1u32 }
      sym_dist_code(prev_match_dist, pair)
      let fd0: usize = pair[0]
      if fd0 < 30usize { dist_freqs[fd0] += 1u32 }
    }

    // Ensure at least 1 distance symbol present for valid dynamic tree
    let mut any_dist: bool = false
    fi = 0usize
    while fi < 30usize { if dist_freqs[fi] > 0u32 { any_dist = true }; fi += 1usize }
    if !any_dist { dist_freqs[0] = 1u32 }

    let lit_lens: &mut [u32] = alloc<u32>(286usize) in cr
    let dist_lens: &mut [u32] = alloc<u32>(30usize) in cr
    let lit_codes: &mut [u32] = alloc<u32>(286usize) in cr
    let dist_codes: &mut [u32] = alloc<u32>(30usize) in cr
    build_huff_lengths(lit_freqs, 286usize, 15usize, lit_lens)
    build_huff_lengths(dist_freqs, 30usize, 15usize, dist_lens)
    assign_huff_codes(lit_lens, 286usize, lit_codes)
    assign_huff_codes(dist_lens, 30usize, dist_codes)

    // Trim trailing zero lengths
    let mut hlit: usize = 286usize
    while hlit > 257usize && lit_lens[hlit - 1usize] == 0u32 { hlit -= 1usize }
    let mut hdist: usize = 30usize
    while hdist > 1usize && dist_lens[hdist - 1usize] == 0u32 { hdist -= 1usize }

    let cl_order: &mut [usize] = alloc<usize>(19usize) in cr
    cl_order[0]=16usize; cl_order[1]=17usize; cl_order[2]=18usize; cl_order[3]=0usize; cl_order[4]=8usize
    cl_order[5]=7usize; cl_order[6]=9usize; cl_order[7]=6usize; cl_order[8]=10usize; cl_order[9]=5usize
    cl_order[10]=11usize; cl_order[11]=4usize; cl_order[12]=12usize; cl_order[13]=3usize; cl_order[14]=13usize
    cl_order[15]=2usize; cl_order[16]=14usize; cl_order[17]=1usize; cl_order[18]=15usize

    let rle_sym: &mut [u32] = alloc<u32>(400usize) in cr
    let rle_ext: &mut [u32] = alloc<u32>(400usize) in cr
    let cl_freqs: &mut [u32] = alloc<u32>(19usize) in cr
    fi = 0usize
    while fi < 19usize { cl_freqs[fi] = 0u32; fi += 1usize }
    if lit_lens.len() < hlit || rle_sym.len() < hlit || rle_ext.len() < hlit { return 0usize }
    let n_lit_rle: usize = rle_code_lengths(lit_lens, hlit, rle_sym, rle_ext, cl_freqs)
    let rle_sym2: &mut [u32] = alloc<u32>(64usize) in cr
    let rle_ext2: &mut [u32] = alloc<u32>(64usize) in cr
    if dist_lens.len() < hdist || rle_sym2.len() < hdist || rle_ext2.len() < hdist { return 0usize }
    let n_dist_rle: usize = rle_code_lengths(dist_lens, hdist, rle_sym2, rle_ext2, cl_freqs)

    let cl_lens: &mut [u32] = alloc<u32>(19usize) in cr
    let cl_codes: &mut [u32] = alloc<u32>(19usize) in cr
    build_huff_lengths(cl_freqs, 19usize, 7usize, cl_lens)
    assign_huff_codes(cl_lens, 19usize, cl_codes)
    let mut hclen: usize = 19usize
    while hclen > 4usize && cl_lens[cl_order[hclen - 1usize]] == 0u32 { hclen -= 1usize }

    // Compare estimated bit sizes of Stored, Fixed, Dynamic
    let mut fixed_bits: u64 = 3u64
    let mut dyn_bits: u64 = 3u64 + 14u64 + (hclen as u64) * 3u64
    fi = 0usize
    while fi < n_lit_rle && fi < 400usize {
      let s: usize = rle_sym[fi] as usize
      if s < 19usize { dyn_bits += cl_lens[s] as u64 }
      if s == 16usize { dyn_bits += 2u64 }
      else if s == 17usize { dyn_bits += 3u64 }
      else if s == 18usize { dyn_bits += 7u64 }
      fi += 1usize
    }
    fi = 0usize
    while fi < n_dist_rle && fi < 64usize {
      let s: usize = rle_sym2[fi] as usize
      if s < 19usize { dyn_bits += cl_lens[s] as u64 }
      if s == 16usize { dyn_bits += 2u64 }
      else if s == 17usize { dyn_bits += 3u64 }
      else if s == 18usize { dyn_bits += 7u64 }
      fi += 1usize
    }
    let mut extra_bits_total: u64 = 0u64
    let mut ti: usize = 0usize
    while ti < ntok && ti < tok_lit.len() && ti < tok_dist.len() {
      let t_d: u16 = tok_dist[ti]
      let t_l: u16 = tok_lit[ti]
      if t_d == 0u16 {
        let s: usize = t_l as usize
        fixed_bits += fixed_lit_bits(s) as u64
        if s < 286usize { dyn_bits += lit_lens[s] as u64 }
      } else {
        sym_len_code(t_l as usize, pair)
        fixed_bits += fixed_lit_bits(pair[0]) as u64
        if pair[0] < 286usize { dyn_bits += lit_lens[pair[0]] as u64 }
        extra_bits_total += pair[2] as u64
        sym_dist_code(t_d as usize, pair)
        fixed_bits += 5u64
        if pair[0] < 30usize { dyn_bits += dist_lens[pair[0]] as u64 }
        extra_bits_total += pair[2] as u64
      }
      ti += 1usize
    }
    fixed_bits += fixed_lit_bits(256usize) as u64 + extra_bits_total
    dyn_bits += lit_lens[256] as u64 + extra_bits_total
    let n_stored_chunks: u64 = ((n as u64) + 65534u64) / 65535u64
    let stored_bits: u64 = (n as u64) * 8u64 + n_stored_chunks * 40u64

    if stored_bits <= fixed_bits && stored_bits <= dyn_bits {
      // Emit stored blocks (<= 65535 bytes each)
      let mut sp: usize = 0usize
      while sp < n {
        let chunk: usize = if n - sp > 65535usize { 65535usize } else { n - sp }
        let is_last: u32 = if sp + chunk >= n { 1u32 } else { 0u32 }
        bw_put_bits(dst, state, is_last, 1usize)
        bw_put_bits(dst, state, 0u32, 2usize)
        let bp: usize = bw_flush(dst, state)
        dst[bp] = (chunk & 255usize) as u8
        dst[bp + 1usize] = ((chunk >> 8usize) & 255usize) as u8
        let nlen: usize = chunk ^ 65535usize
        dst[bp + 2usize] = (nlen & 255usize) as u8
        dst[bp + 3usize] = ((nlen >> 8usize) & 255usize) as u8
        let mut k: usize = 0usize
        while k < chunk {
          dst[bp + 4usize + k] = src[start + sp + k]
          k += 1usize
        }
        state[0] = bp + 4usize + chunk
        sp += chunk
      }
    } else if dyn_bits < fixed_bits {
      // Emit Dynamic Huffman block (BTYPE=10)
      bw_put_bits(dst, state, 1u32, 1usize)
      bw_put_bits(dst, state, 2u32, 2usize)
      bw_put_bits(dst, state, (hlit - 257usize) as u32, 5usize)
      bw_put_bits(dst, state, (hdist - 1usize) as u32, 5usize)
      bw_put_bits(dst, state, (hclen - 4usize) as u32, 4usize)
      fi = 0usize
      while fi < hclen {
        bw_put_bits(dst, state, cl_lens[cl_order[fi]], 3usize)
        fi += 1usize
      }
      fi = 0usize
      while fi < n_lit_rle && fi < 400usize {
        let s: usize = rle_sym[fi] as usize
        if s < 19usize { bw_put_bits_msb(dst, state, cl_codes[s], cl_lens[s] as usize) }
        if s == 16usize { bw_put_bits(dst, state, rle_ext[fi], 2usize) }
        else if s == 17usize { bw_put_bits(dst, state, rle_ext[fi], 3usize) }
        else if s == 18usize { bw_put_bits(dst, state, rle_ext[fi], 7usize) }
        fi += 1usize
      }
      fi = 0usize
      while fi < n_dist_rle && fi < 64usize {
        let s: usize = rle_sym2[fi] as usize
        if s < 19usize { bw_put_bits_msb(dst, state, cl_codes[s], cl_lens[s] as usize) }
        if s == 16usize { bw_put_bits(dst, state, rle_ext2[fi], 2usize) }
        else if s == 17usize { bw_put_bits(dst, state, rle_ext2[fi], 3usize) }
        else if s == 18usize { bw_put_bits(dst, state, rle_ext2[fi], 7usize) }
        fi += 1usize
      }
      ti = 0usize
      while ti < ntok && ti < tok_lit.len() && ti < tok_dist.len() {
        let t_d: u16 = tok_dist[ti]
        let t_l: u16 = tok_lit[ti]
        if t_d == 0u16 {
          let s: usize = t_l as usize
          if s < 286usize { bw_put_bits_msb(dst, state, lit_codes[s], lit_lens[s] as usize) }
        } else {
          sym_len_code(t_l as usize, pair)
          let ls: usize = pair[0]
          if ls < 286usize { bw_put_bits_msb(dst, state, lit_codes[ls], lit_lens[ls] as usize) }
          if pair[2] > 0usize { bw_put_bits(dst, state, pair[1] as u32, pair[2]) }
          sym_dist_code(t_d as usize, pair)
          let ds: usize = pair[0]
          if ds < 30usize { bw_put_bits_msb(dst, state, dist_codes[ds], dist_lens[ds] as usize) }
          if pair[2] > 0usize { bw_put_bits(dst, state, pair[1] as u32, pair[2]) }
        }
        ti += 1usize
      }
      bw_put_bits_msb(dst, state, lit_codes[256], lit_lens[256] as usize)
    } else {
      // Emit Fixed Huffman block (BTYPE=01)
      bw_put_bits(dst, state, 1u32, 1usize)
      bw_put_bits(dst, state, 1u32, 2usize)
      ti = 0usize
      while ti < ntok && ti < tok_lit.len() && ti < tok_dist.len() {
        let t_d: u16 = tok_dist[ti]
        let t_l: u16 = tok_lit[ti]
        if t_d == 0u16 {
          emit_fixed_lit(dst, state, t_l as u32)
        } else {
          emit_fixed_match(dst, state, t_l as usize, t_d as usize)
        }
        ti += 1usize
      }
      emit_fixed_lit(dst, state, 256u32)
    }

    let end_off: usize = bw_flush(dst, state)
    if end_off + 4usize > dst.len() || (end_off + 4usize) + 4usize > dst.len() { return 0usize }
    write_le_u32(dst, end_off, crc)
    write_le_u32(dst, end_off + 4usize, (n as u32))
    return (end_off + 8usize) - dst_off
  }
}

// ---------- DEFLATE inflate (RFC 1951: stored, fixed, dynamic) ----------
fn bits_read(src: &[u8], src_len: usize, bit_pos: &mut [usize], n: usize) -> i32
  requires bit_pos.len() >= 1usize
  requires src_len <= src.len()
{
  if n == 0usize {
    return 0
  }
  let mut val: usize = 0usize
  let mut i: usize = 0usize
  let bp: usize = bit_pos[0]
  if bp + n > src_len * 8usize {
    return -1
  }
  while i < n {
    let cur: usize = bp + i
    let byte_i: usize = cur >> 3usize
    let bit_i: usize = cur & 7usize
    let bit: usize = ((src[byte_i] as usize) >> bit_i) & 1usize
    val = val | (bit << i)
    i += 1usize
  }
  bit_pos[0] = bp + n
  val as i32
}

fn huff_build(
  lengths: &[i32],
  num_syms: usize,
  count: &mut [i32],
  symbol: &mut [i32]
) -> bool
  requires count.len() >= 16usize
  requires lengths.len() >= num_syms
{
  let mut i: usize = 0usize
  while i <= 15usize {
    count[i] = 0
    i += 1usize
  }
  i = 0usize
  while i < num_syms {
    let l: i32 = lengths[i]
    if l < 0 || l > 15 { return false }
    count[l as usize] += 1
    i += 1usize
  }
  if count[0] == num_syms as i32 {
    return true
  }
  let mut left: i32 = 1
  i = 1usize
  while i <= 15usize {
    left = left << 1
    left -= count[i]
    if left < 0 { return false }
    i += 1usize
  }
  region hr {
    let offs: &mut [i32] = alloc<i32>(16usize) in hr
    offs[1] = 0
    let mut k: usize = 1usize
    while k < 15usize {
      offs[k + 1usize] = offs[k] + count[k]
      k += 1usize
    }
    let mut s: usize = 0usize
    while s < num_syms {
      let l: i32 = lengths[s]
      if l != 0 {
        let li: usize = l as usize
        symbol[offs[li] as usize] = s as i32
        offs[li] += 1
      }
      s += 1usize
    }
  }
  true
}

fn huff_decode(
  src: &[u8],
  src_len: usize,
  bit_pos: &mut [usize],
  count: &[i32],
  symbol: &[i32]
) -> i32
  requires bit_pos.len() >= 1usize
  requires src_len <= src.len()
  requires count.len() >= 16usize
{
  let mut code: i32 = 0
  let mut first: i32 = 0
  let mut index: i32 = 0
  let mut len: usize = 1usize
  while len <= 15usize {
    let b: i32 = bits_read(src, src_len, bit_pos, 1usize)
    if b < 0 { return -1 }
    code = code | b
    let cnt: i32 = count[len]
    if code - cnt < first {
      return symbol[(index + (code - first)) as usize]
    }
    index += cnt
    first += cnt
    first = first << 1
    code = code << 1
    len += 1usize
  }
  -1
}

// Inflate one DEFLATE stream starting at src[src_off..src_len] into dst[dst_off..dst_cap].
// Writes ending byte offset into end_pos[0]. Returns bytes written, or -1 on error.
fn deflate_inflate(
  src: &[u8],
  src_off: usize,
  src_len: usize,
  dst: &mut [u8],
  dst_off: usize,
  dst_cap: usize,
  end_pos: &mut [usize]
) -> i64
  requires src_len <= src.len()
  requires dst_cap <= dst.len()
  requires end_pos.len() >= 1usize
{
  region ir {
    let bit_pos: &mut [usize] = alloc<usize>(1usize) in ir
    bit_pos[0] = src_off * 8usize
    let mut out_len: usize = dst_off

    let lbase: &mut [i32] = alloc<i32>(29usize) in ir
    let lextra: &mut [usize] = alloc<usize>(29usize) in ir
    lbase[0]=3; lbase[1]=4; lbase[2]=5; lbase[3]=6; lbase[4]=7; lbase[5]=8; lbase[6]=9; lbase[7]=10
    lbase[8]=11; lbase[9]=13; lbase[10]=15; lbase[11]=17; lbase[12]=19; lbase[13]=23; lbase[14]=27; lbase[15]=31
    lbase[16]=35; lbase[17]=43; lbase[18]=51; lbase[19]=59; lbase[20]=67; lbase[21]=83; lbase[22]=99; lbase[23]=115
    lbase[24]=131; lbase[25]=163; lbase[26]=195; lbase[27]=227; lbase[28]=258
    lextra[0]=0usize; lextra[1]=0usize; lextra[2]=0usize; lextra[3]=0usize; lextra[4]=0usize; lextra[5]=0usize; lextra[6]=0usize; lextra[7]=0usize
    lextra[8]=1usize; lextra[9]=1usize; lextra[10]=1usize; lextra[11]=1usize; lextra[12]=2usize; lextra[13]=2usize; lextra[14]=2usize; lextra[15]=2usize
    lextra[16]=3usize; lextra[17]=3usize; lextra[18]=3usize; lextra[19]=3usize; lextra[20]=4usize; lextra[21]=4usize; lextra[22]=4usize; lextra[23]=4usize
    lextra[24]=5usize; lextra[25]=5usize; lextra[26]=5usize; lextra[27]=5usize; lextra[28]=0usize

    let dbase: &mut [i32] = alloc<i32>(30usize) in ir
    let dextra: &mut [usize] = alloc<usize>(30usize) in ir
    dbase[0]=1; dbase[1]=2; dbase[2]=3; dbase[3]=4; dbase[4]=5; dbase[5]=7; dbase[6]=9; dbase[7]=13
    dbase[8]=17; dbase[9]=25; dbase[10]=33; dbase[11]=49; dbase[12]=65; dbase[13]=97; dbase[14]=129; dbase[15]=193
    dbase[16]=257; dbase[17]=385; dbase[18]=513; dbase[19]=769; dbase[20]=1025; dbase[21]=1537; dbase[22]=2049; dbase[23]=3073
    dbase[24]=4097; dbase[25]=6145; dbase[26]=8193; dbase[27]=12289; dbase[28]=16385; dbase[29]=24577
    dextra[0]=0usize; dextra[1]=0usize; dextra[2]=0usize; dextra[3]=0usize; dextra[4]=1usize; dextra[5]=1usize; dextra[6]=2usize; dextra[7]=2usize
    dextra[8]=3usize; dextra[9]=3usize; dextra[10]=4usize; dextra[11]=4usize; dextra[12]=5usize; dextra[13]=5usize; dextra[14]=6usize; dextra[15]=6usize
    dextra[16]=7usize; dextra[17]=7usize; dextra[18]=8usize; dextra[19]=8usize; dextra[20]=9usize; dextra[21]=9usize; dextra[22]=10usize; dextra[23]=10usize
    dextra[24]=11usize; dextra[25]=11usize; dextra[26]=12usize; dextra[27]=12usize; dextra[28]=13usize; dextra[29]=13usize

    let cl_order: &mut [usize] = alloc<usize>(19usize) in ir
    cl_order[0]=16usize; cl_order[1]=17usize; cl_order[2]=18usize; cl_order[3]=0usize; cl_order[4]=8usize
    cl_order[5]=7usize; cl_order[6]=9usize; cl_order[7]=6usize; cl_order[8]=10usize; cl_order[9]=5usize
    cl_order[10]=11usize; cl_order[11]=4usize; cl_order[12]=12usize; cl_order[13]=3usize; cl_order[14]=13usize
    cl_order[15]=2usize; cl_order[16]=14usize; cl_order[17]=1usize; cl_order[18]=15usize

    let lit_cnt: &mut [i32] = alloc<i32>(16usize) in ir
    let lit_sym: &mut [i32] = alloc<i32>(288usize) in ir
    let dst_cnt: &mut [i32] = alloc<i32>(16usize) in ir
    let dst_sym: &mut [i32] = alloc<i32>(32usize) in ir
    let lengths: &mut [i32] = alloc<i32>(320usize) in ir
    let cl_len: &mut [i32] = alloc<i32>(19usize) in ir
    let cl_cnt: &mut [i32] = alloc<i32>(16usize) in ir
    let cl_sym: &mut [i32] = alloc<i32>(19usize) in ir

    let mut bfinal: i32 = 0
    while bfinal == 0 {
      bfinal = bits_read(src, src_len, bit_pos, 1usize)
      let btype: i32 = bits_read(src, src_len, bit_pos, 2usize)
      if bfinal < 0 || btype < 0 { return -1 }
      if btype == 0 {
        let bp: usize = bit_pos[0]
        let align_off: usize = (bp + 7usize) >> 3usize
        if align_off + 4usize > src_len || align_off + 2usize > src.len() || (align_off + 2usize) + 2usize > src.len() { return -1 }
        let blen: usize = read_le_u16(src, align_off)
        let nlen: usize = read_le_u16(src, align_off + 2usize)
        if ((blen ^ nlen) & 65535usize) != 65535usize { return -1 }
        if align_off + 4usize + blen > src_len { return -1 }
        if out_len + blen > dst_cap { return -1 }
        let mut i: usize = 0usize
        while i < blen {
          dst[out_len + i] = src[align_off + 4usize + i]
          i += 1usize
        }
        out_len += blen
        bit_pos[0] = (align_off + 4usize + blen) * 8usize
      } else if btype == 1 || btype == 2 {
        if btype == 1 {
          let mut i: usize = 0usize
          while i <= 143usize { lengths[i] = 8; i += 1usize }
          while i <= 255usize { lengths[i] = 9; i += 1usize }
          while i <= 279usize { lengths[i] = 7; i += 1usize }
          while i <= 287usize { lengths[i] = 8; i += 1usize }
          if !huff_build(lengths, 288usize, lit_cnt, lit_sym) { return -1 }
          i = 0usize
          while i < 32usize { lengths[i] = 5; i += 1usize }
          if !huff_build(lengths, 32usize, dst_cnt, dst_sym) { return -1 }
        } else {
          let hlit_r: i32 = bits_read(src, src_len, bit_pos, 5usize)
          let hdist_r: i32 = bits_read(src, src_len, bit_pos, 5usize)
          let hclen_r: i32 = bits_read(src, src_len, bit_pos, 4usize)
          if hlit_r < 0 || hdist_r < 0 || hclen_r < 0 { return -1 }
          let nlen: usize = (hlit_r + 257) as usize
          let ndist: usize = (hdist_r + 1) as usize
          let ncode: usize = (hclen_r + 4) as usize
          if nlen > 286usize || ndist > 30usize { return -1 }
          let mut i: usize = 0usize
          while i < 19usize { cl_len[i] = 0; i += 1usize }
          i = 0usize
          while i < ncode {
            let v: i32 = bits_read(src, src_len, bit_pos, 3usize)
            if v < 0 { return -1 }
            cl_len[cl_order[i]] = v
            i += 1usize
          }
          if !huff_build(cl_len, 19usize, cl_cnt, cl_sym) { return -1 }
          let total: usize = nlen + ndist
          let mut idx: usize = 0usize
          while idx < total {
            let sym: i32 = huff_decode(src, src_len, bit_pos, cl_cnt, cl_sym)
            if sym < 0 { return -1 }
            if sym < 16 {
              lengths[idx] = sym
              idx += 1usize
            } else {
              let mut rep_val: i32 = 0
              let mut rep_cnt: usize = 0usize
              if sym == 16 {
                if idx == 0usize { return -1 }
                let ex: i32 = bits_read(src, src_len, bit_pos, 2usize)
                if ex < 0 { return -1 }
                rep_val = lengths[idx - 1usize]
                rep_cnt = (3 + ex) as usize
              } else if sym == 17 {
                let ex: i32 = bits_read(src, src_len, bit_pos, 3usize)
                if ex < 0 { return -1 }
                rep_val = 0
                rep_cnt = (3 + ex) as usize
              } else {
                let ex: i32 = bits_read(src, src_len, bit_pos, 7usize)
                if ex < 0 { return -1 }
                rep_val = 0
                rep_cnt = (11 + ex) as usize
              }
              if idx + rep_cnt > total { return -1 }
              let mut r: usize = 0usize
              while r < rep_cnt {
                lengths[idx + r] = rep_val
                r += 1usize
              }
              idx += rep_cnt
            }
          }
          if !huff_build(lengths, nlen, lit_cnt, lit_sym) { return -1 }
          let d_lengths: &mut [i32] = alloc<i32>(32usize) in ir
          i = 0usize
          while i < ndist { d_lengths[i] = lengths[nlen + i]; i += 1usize }
          if !huff_build(d_lengths, ndist, dst_cnt, dst_sym) { return -1 }
        }
        while true {
          let sym: i32 = huff_decode(src, src_len, bit_pos, lit_cnt, lit_sym)
          if sym < 0 { return -1 }
          if sym < 256 {
            if out_len >= dst_cap { return -1 }
            dst[out_len] = sym as u8
            out_len += 1usize
          } else if sym == 256 {
            break
          } else {
            let li: usize = (sym - 257) as usize
            if li >= 29usize { return -1 }
            let ex: i32 = bits_read(src, src_len, bit_pos, lextra[li])
            if ex < 0 { return -1 }
            let mlen: usize = (lbase[li] + ex) as usize
            let dsym: i32 = huff_decode(src, src_len, bit_pos, dst_cnt, dst_sym)
            if dsym < 0 || dsym >= 30 { return -1 }
            let dex: i32 = bits_read(src, src_len, bit_pos, dextra[dsym as usize])
            if dex < 0 { return -1 }
            let mdist: usize = (dbase[dsym as usize] + dex) as usize
            if mdist == 0usize || mdist > (out_len - dst_off) { return -1 }
            if out_len + mlen > dst_cap { return -1 }
            let mut k: usize = 0usize
            while k < mlen {
              dst[out_len + k] = dst[out_len + k - mdist]
              k += 1usize
            }
            out_len += mlen
          }
        }
      } else {
        return -1
      }
    }
    end_pos[0] = (bit_pos[0] + 7usize) >> 3usize
    return (out_len - dst_off) as i64
  }
}

fn store_le64(dst: &mut [u8], off: usize, v: u64) -> ()
  requires dst.len() >= 1usize
{
  if dst.len() >= 8usize && off <= dst.len() - 8usize {
    store_le32(dst, off, (v & 0xFFFFFFFFu64) as u32)
    store_le32(dst, off + 4usize, (v >> 32u64) as u32)
  }
}

fn rev_bits_len(code: usize, len: usize) -> usize {
  if len == 0usize || len > 32usize { return 0usize }
  (reverse_bits_u32(code as u32) >> ((32usize - len) as u32)) as usize
}

// Build a 10-bit LSB-first fused distance lookup table.
// Entry format: (dbase << 8) | (dextra << 4) | dlen. Entry 0 means code length > 10 or invalid sym.
fn huff_build_dst_fast10(
  lengths: &[i32],
  num_syms: usize,
  count: &[i32],
  dbase: &[i32],
  dextra: &[usize],
  fast_tbl: &mut [i32]
) -> ()
  requires fast_tbl.len() >= 1024usize
  requires dbase.len() >= 30usize
  requires dextra.len() >= 30usize
  requires lengths.len() >= num_syms
  requires count.len() >= 16usize
{
  let mut i: usize = 0usize
  while i < 1024usize {
    fast_tbl[i] = 0
    i += 1usize
  }
  region fr {
    let next_code: &mut [usize] = alloc<usize>(16usize) in fr
    let mut code: usize = 0usize
    next_code[0] = 0usize
    let mut bits: usize = 1usize
    while bits <= 15usize {
      code = (code + (count[bits - 1usize] as usize)) << 1usize
      next_code[bits] = code
      bits += 1usize
    }
    let mut s: usize = 0usize
    while s < num_syms {
      let l: i32 = lengths[s]
      if l >= 1 {
        let lu: usize = l as usize
        let c: usize = next_code[lu]
        next_code[lu] = c + 1usize
        if l <= 10 && s < 30usize {
          let rev: usize = rev_bits_len(c, lu)
          let step: usize = 1usize << lu
          let dtot: i32 = l + (dextra[s] as i32)
          let entry: i32 = (dtot << 23) | (dbase[s] << 8) | ((dextra[s] as i32) << 4) | l
          let mut idx: usize = rev
          while idx < 1024usize {
            fast_tbl[idx] = entry
            idx += step
          }
        }
      }
      s += 1usize
    }
  }
}

// Build an 11-bit LSB-first fused literal/length lookup table (2048 entries, 8 KiB L1d-hot).
// Signed encoding for single-branch literal test (`entry > 0`):
// Literal (sym 0..255):  > 0   -> (sym << 4) | len
// Overflow (>11 bits):   == 0  -> canonical fallback
// EOB (sym 256):         -1..-15 -> -len
// Length (sym 257..285): < -15 -> 0x80000000 | (ltot << 17) | (lbase << 8) | (lextra << 4) | len
fn huff_build_lit_fast12(
  lengths: &[i32],
  num_syms: usize,
  count: &[i32],
  lbase: &[i32],
  lextra: &[usize],
  fast_tbl: &mut [i32]
) -> ()
  requires fast_tbl.len() >= 2048usize
  requires lbase.len() >= 29usize
  requires lextra.len() >= 29usize
  requires lengths.len() >= num_syms
  requires count.len() >= 16usize
{
  let mut i: usize = 0usize
  while i < 2048usize {
    fast_tbl[i] = 0
    i += 1usize
  }
  region fr {
    let next_code: &mut [usize] = alloc<usize>(16usize) in fr
    let mut code: usize = 0usize
    next_code[0] = 0usize
    let mut bits: usize = 1usize
    while bits <= 15usize {
      code = (code + (count[bits - 1usize] as usize)) << 1usize
      next_code[bits] = code
      bits += 1usize
    }
    let mut s: usize = 0usize
    while s < num_syms {
      let l: i32 = lengths[s]
      if l >= 1 {
        let lu: usize = l as usize
        let c: usize = next_code[lu]
        next_code[lu] = c + 1usize
        if l <= 11 {
          let mut entry: i32 = 0
          if s < 256usize {
            entry = ((s as i32) << 4) | l
          } else if s == 256usize {
            entry = -l
          } else if s <= 285usize {
            let li: usize = s - 257usize
            let ltot: i32 = l + (lextra[li] as i32)
            entry = (-2147483647 - 1) | (ltot << 17) | (lbase[li] << 8) | ((lextra[li] as i32) << 4) | l
          }
          if entry != 0 {
            let rev: usize = rev_bits_len(c, lu)
            let step: usize = 1usize << lu
            let mut idx: usize = rev
            while idx < 2048usize {
              fast_tbl[idx] = entry
              idx += step
            }
          }
        }
      }
      s += 1usize
    }
  }
}

fn in_refill_stream(
  in_fd: i32,
  in_buf: &mut [u8],
  in_cap: usize,
  bit_pos: &mut [usize],
  in_state: &mut [usize]
) -> bool
  requires in_state.len() >= 3usize
  requires bit_pos.len() >= 1usize
  requires in_buf.len() >= in_cap
  requires in_cap >= 1usize
{
  // in_state: [0]=in_len, [1]=eof(0/1), [2]=total_in
  if in_state[1] != 0usize { return true }
  let cur_byte: usize = bit_pos[0] >> 3usize
  let rem_bits: usize = bit_pos[0] & 7usize
  let mut in_len: usize = in_state[0]
  if cur_byte > 0usize {
    let rem: usize = if cur_byte <= in_len { in_len - cur_byte } else { 0usize }
    if rem > 0usize {
      shift_left_slice(in_buf, cur_byte, rem)
    }
    in_len = rem
    bit_pos[0] = rem_bits
  }
  while in_len < in_cap {
    let want: usize = if in_cap - in_len < 262144usize { in_cap - in_len } else { 262144usize }
    let n: i64 = read_fd_at(in_fd, in_buf, in_len, want)
    if n < 0 { in_state[0] = in_len; return false }
    if n == 0 { in_state[1] = 1usize; break }
    in_len += n as usize
    in_state[2] += n as usize
  }
  in_state[0] = in_len
  true
}

fn out_flush_stream(
  out_buf: &mut [u8],
  flush_start: usize,
  out_len: usize,
  keep_hist: bool,
  mode_test: bool,
  will_write_file: bool,
  out_path_buf: &mut [u8],
  out_fd_box: &mut [i32],
  opened_box: &mut [i32],
  crc_box: &mut [u32]
) -> bool
  requires out_len <= out_buf.len()
  requires out_fd_box.len() >= 1usize
  requires opened_box.len() >= 1usize
  requires crc_box.len() >= 1usize
  requires out_buf.len() >= 1usize
{
  let n: usize = out_len - flush_start
  if n > 0usize {
    crc_box[0] = crc32_update(crc_box[0], out_buf, flush_start, out_len)
    if !mode_test {
      if will_write_file && opened_box[0] == 0 {
        if out_path_buf.len() < 1usize { return false }
        let fd: i32 = creat_buf(out_path_buf)
        if fd < 0 { return false }
        out_fd_box[0] = fd
        opened_box[0] = 1
      }
      if !write_all_slice(out_fd_box[0], out_buf, flush_start, n) {
        return false
      }
    }
  }
  if keep_hist {
    let win_keep: usize = 32768usize
    let src_start: usize = out_len - win_keep
    shift_left_slice(out_buf, src_start, win_keep)
  }
  true
}

// Tight register-clean fast-path inflate inner loop.
// Returns: 0 = refill/flush needed, 1 = EOB (block done), 2 = slow lit (entry==0),
//          3 = slow dist (dentry==0, st_u[3]=mlen), -1 = corrupt stream.
fn deflate_fast_loop(
  in_buf: &[u8],
  in_lim: usize,
  out_buf: &mut [u8],
  out_lim: usize,
  lit_fast: &[i32],
  dst_fast: &[i32],
  st_u: &mut [usize],
  st_bb: &mut [u64]
) -> i32
  requires in_lim + 16usize <= in_buf.len()
  requires lit_fast.len() >= 2048usize
  requires dst_fast.len() >= 1024usize
  requires st_u.len() >= 4usize
  requires st_bb.len() >= 1usize
  requires out_lim + 280usize <= out_buf.len()
{
  let mut bp_byte: usize = st_u[0]
  let mut out_len: usize = st_u[1]
  let mut bc: usize = st_u[2]
  let mut bb: u64 = st_bb[0]
  if bp_byte <= in_lim {
    let w0: u64 = load_le64(in_buf, bp_byte)
    bb = bb | (w0 << ((bc & 63usize) as u64))
    bp_byte += (63usize - bc) >> 3usize
    bc = bc | 56usize
  }
  let mut entry: i32 = lit_fast[(bb & 2047u64) as usize]
  while bp_byte <= in_lim && out_len < out_lim {
    // Software-pipelined invariant: bc >= 32 and `entry` is pre-loaded from lit_fast[bb & 4095].
    if entry > 0 {
      out_buf[out_len] = (entry >> 4) as u8
      let cl1: usize = (entry & 15) as usize
      bb = bb >> (cl1 as u64)
      bc -= cl1
      out_len += 1usize
      // bc >= 20 >= 12: overlap next lit_fast lookup with 64-bit refill!
      entry = lit_fast[(bb & 2047u64) as usize]
      let wl: u64 = load_le64(in_buf, bp_byte)
      bb = bb | (wl << ((bc & 63usize) as u64))
      bp_byte += (63usize - bc) >> 3usize
      bc = bc | 56usize
      if entry > 0 {
        out_buf[out_len] = (entry >> 4) as u8
        let cl2: usize = (entry & 15) as usize
        bb = bb >> (cl2 as u64)
        bc -= cl2
        out_len += 1usize
        entry = lit_fast[(bb & 2047u64) as usize]
        if entry > 0 {
          out_buf[out_len] = (entry >> 4) as u8
          let cl3: usize = (entry & 15) as usize
          bb = bb >> (cl3 as u64)
          bc -= cl3
          out_len += 1usize
          // bc >= 56 - 24 = 32: pre-load next entry and continue with invariant intact!
          entry = lit_fast[(bb & 2047u64) as usize]
          continue
        }
      }
      // 1 or 2 literals decoded (bc >= 44 >= 32); fall straight through to match/EOB/slow!
    }
      if entry < -15 {
      let v: i32 = entry
      let cl: usize = (v & 15) as usize
      let lex: usize = ((v >> 4) & 15) as usize
      let lb: usize = ((v >> 8) & 511) as usize
      let ltot: usize = ((v >> 17) & 31) as usize
      let ex: usize = ((bb >> (cl as u64)) & ((1u64 << (lex as u64)) - 1u64)) as usize
      bb = bb >> (ltot as u64)
      bc -= ltot
      let mlen: usize = lb + ex
      if mlen > 258usize { return -1 }

      // bc >= 32 - 17 = 15 >= 10: overlap dst_fast L1 load with 64-bit refill!
      let dentry: i32 = dst_fast[(bb & 1023u64) as usize]
      if bp_byte > in_lim + 8usize {
        st_u[0] = bp_byte
        st_u[1] = out_len
        st_u[2] = bc
        st_bb[0] = bb
        return 0
      }
      let wd: u64 = load_le64(in_buf, bp_byte)
      bb = bb | (wd << ((bc & 63usize) as u64))
      bp_byte += (63usize - bc) >> 3usize
      bc = bc | 56usize
      if dentry != 0 {
        let dl: usize = (dentry & 15) as usize
        let dex_n: usize = ((dentry >> 4) & 15) as usize
        let db: usize = ((dentry >> 8) & 32767) as usize
        let dtot: usize = ((dentry >> 23) & 31) as usize
        let dex: usize = ((bb >> (dl as u64)) & ((1u64 << (dex_n as u64)) - 1u64)) as usize
        bb = bb >> (dtot as u64)
        bc -= dtot
        // bc >= 56 - 23 = 33 >= 32: overlap next lit_fast L1 load with match copy!
        entry = lit_fast[(bb & 2047u64) as usize]
        let mdist: usize = db + dex
        if mdist == 0usize || mdist > out_len { return -1 }
        let src_i: usize = out_len - mdist
        if out_buf.len() < 276usize || out_len > out_buf.len() - 276usize || src_i > out_len { return -1 }
        if mdist >= 16usize {
          let w0: u64 = load_le64(out_buf, src_i)
          store_le32(out_buf, out_len, w0 as u32)
          store_le32(out_buf, out_len + 4usize, (w0 >> 32u64) as u32)
          let w1: u64 = load_le64(out_buf, src_i + 8usize)
          store_le32(out_buf, out_len + 8usize, w1 as u32)
          store_le32(out_buf, out_len + 12usize, (w1 >> 32u64) as u32)
          if mlen > 16usize {
            let mut k: usize = 16usize
            while k < mlen {
              let wk0: u64 = load_le64(out_buf, src_i + k)
              store_le32(out_buf, out_len + k, wk0 as u32)
              store_le32(out_buf, out_len + k + 4usize, (wk0 >> 32u64) as u32)
              let wk1: u64 = load_le64(out_buf, src_i + k + 8usize)
              store_le32(out_buf, out_len + k + 8usize, wk1 as u32)
              store_le32(out_buf, out_len + k + 12usize, (wk1 >> 32u64) as u32)
              k += 16usize
            }
          }
        } else if mdist >= 8usize {
          let w0: u64 = load_le64(out_buf, src_i)
          store_le32(out_buf, out_len, w0 as u32)
          store_le32(out_buf, out_len + 4usize, (w0 >> 32u64) as u32)
          if mlen > 8usize {
            let w1: u64 = load_le64(out_buf, src_i + 8usize)
            store_le32(out_buf, out_len + 8usize, w1 as u32)
            store_le32(out_buf, out_len + 12usize, (w1 >> 32u64) as u32)
            if mlen > 16usize {
              let mut k: usize = 16usize
              while k < mlen {
                let wk: u64 = load_le64(out_buf, src_i + k)
                store_le32(out_buf, out_len + k, wk as u32)
                store_le32(out_buf, out_len + k + 4usize, (wk >> 32u64) as u32)
                k += 8usize
              }
            }
          }
        } else if mdist == 1usize {
          let bv32: u32 = wrapping_mul(out_buf[src_i] as u32, 0x01010101u32)
          store_le32(out_buf, out_len, bv32)
          store_le32(out_buf, out_len + 4usize, bv32)
          store_le32(out_buf, out_len + 8usize, bv32)
          store_le32(out_buf, out_len + 12usize, bv32)
          if mlen > 16usize {
            let mut k: usize = 16usize
            while k < mlen {
              store_le32(out_buf, out_len + k, bv32)
              store_le32(out_buf, out_len + k + 4usize, bv32)
              store_le32(out_buf, out_len + k + 8usize, bv32)
              store_le32(out_buf, out_len + k + 12usize, bv32)
              k += 16usize
            }
          }
        } else if mdist == 2usize {
          let p2: u32 = (out_buf[src_i] as u32) | ((out_buf[src_i + 1usize] as u32) << 8u32)
          let bv32: u32 = p2 | (p2 << 16u32)
          store_le32(out_buf, out_len, bv32)
          store_le32(out_buf, out_len + 4usize, bv32)
          store_le32(out_buf, out_len + 8usize, bv32)
          store_le32(out_buf, out_len + 12usize, bv32)
          if mlen > 16usize {
            let mut k: usize = 16usize
            while k < mlen {
              store_le32(out_buf, out_len + k, bv32)
              store_le32(out_buf, out_len + k + 4usize, bv32)
              k += 8usize
            }
          }
        } else if mdist == 4usize {
          let p4: u32 = load_le32(out_buf, src_i)
          store_le32(out_buf, out_len, p4)
          store_le32(out_buf, out_len + 4usize, p4)
          store_le32(out_buf, out_len + 8usize, p4)
          store_le32(out_buf, out_len + 12usize, p4)
          if mlen > 16usize {
            let mut k: usize = 16usize
            while k < mlen {
              store_le32(out_buf, out_len + k, p4)
              store_le32(out_buf, out_len + k + 4usize, p4)
              k += 8usize
            }
          }
        } else {
          let mut k: usize = 0usize
          while k < mlen {
            out_buf[out_len + k] = out_buf[src_i + k]
            k += 1usize
          }
        }
        out_len += mlen
        continue
      }
      st_u[0] = bp_byte
      st_u[1] = out_len
      st_u[2] = bc
      st_u[3] = mlen
      st_bb[0] = bb
      return 3
    }
    if entry < 0 {
      let cl: usize = (-entry) as usize
      bb = bb >> (cl as u64)
      bc -= cl
      st_u[0] = bp_byte
      st_u[1] = out_len
      st_u[2] = bc
      st_bb[0] = bb
      return 1
    }
    st_u[0] = bp_byte
    st_u[1] = out_len
    st_u[2] = bc
    st_bb[0] = bb
    return 2
  }
  st_u[0] = bp_byte
  st_u[1] = out_len
  st_u[2] = bc
  st_bb[0] = bb
  return 0
}

// Streaming DEFLATE inflate: handles arbitrarily large single-member streams in bounded memory.
// Returns 0 on success, -1 on corrupt stream, -2 on I/O error.
// On success: end_pos[0] = byte offset after DEFLATE stream inside in_buf (with >= 8 bytes guaranteed if available),
// out_stats[0] = total decoded bytes, out_stats[1] = finalized CRC32.
fn deflate_inflate_stream(
  in_fd: i32,
  in_buf: &mut [u8],
  in_cap: usize,
  src_off: usize,
  in_state: &mut [usize],
  out_buf: &mut [u8],
  out_cap: usize,
  mode_test: bool,
  will_write_file: bool,
  out_path_buf: &mut [u8],
  out_fd_box: &mut [i32],
  opened_box: &mut [i32],
  end_pos: &mut [usize],
  out_stats: &mut [usize]
) -> i64
  requires in_buf.len() >= in_cap
  requires out_buf.len() >= out_cap
  requires in_cap >= 1usize
  requires out_cap >= 1usize
  requires in_state.len() >= 3usize
  requires out_fd_box.len() >= 1usize
  requires opened_box.len() >= 1usize
  requires end_pos.len() >= 1usize
  requires out_stats.len() >= 2usize
{
  region ir {
    let bit_pos: &mut [usize] = alloc<usize>(1usize) in ir
    bit_pos[0] = src_off * 8usize
    let crc_box: &mut [u32] = alloc<u32>(1usize) in ir
    crc_box[0] = 0xFFFFFFFFu32
    let mut out_len: usize = 0usize
    let mut flush_start: usize = 0usize
    let mut total_dec: usize = 0usize
    let flush_thresh: usize = if out_cap > 33280usize { out_cap - 512usize } else { out_cap / 2usize }

    let lbase: &mut [i32] = alloc<i32>(29usize) in ir
    let lextra: &mut [usize] = alloc<usize>(29usize) in ir
    lbase[0]=3; lbase[1]=4; lbase[2]=5; lbase[3]=6; lbase[4]=7; lbase[5]=8; lbase[6]=9; lbase[7]=10
    lbase[8]=11; lbase[9]=13; lbase[10]=15; lbase[11]=17; lbase[12]=19; lbase[13]=23; lbase[14]=27; lbase[15]=31
    lbase[16]=35; lbase[17]=43; lbase[18]=51; lbase[19]=59; lbase[20]=67; lbase[21]=83; lbase[22]=99; lbase[23]=115
    lbase[24]=131; lbase[25]=163; lbase[26]=195; lbase[27]=227; lbase[28]=258
    lextra[0]=0usize; lextra[1]=0usize; lextra[2]=0usize; lextra[3]=0usize; lextra[4]=0usize; lextra[5]=0usize; lextra[6]=0usize; lextra[7]=0usize
    lextra[8]=1usize; lextra[9]=1usize; lextra[10]=1usize; lextra[11]=1usize; lextra[12]=2usize; lextra[13]=2usize; lextra[14]=2usize; lextra[15]=2usize
    lextra[16]=3usize; lextra[17]=3usize; lextra[18]=3usize; lextra[19]=3usize; lextra[20]=4usize; lextra[21]=4usize; lextra[22]=4usize; lextra[23]=4usize
    lextra[24]=5usize; lextra[25]=5usize; lextra[26]=5usize; lextra[27]=5usize; lextra[28]=0usize

    let dbase: &mut [i32] = alloc<i32>(30usize) in ir
    let dextra: &mut [usize] = alloc<usize>(30usize) in ir
    dbase[0]=1; dbase[1]=2; dbase[2]=3; dbase[3]=4; dbase[4]=5; dbase[5]=7; dbase[6]=9; dbase[7]=13
    dbase[8]=17; dbase[9]=25; dbase[10]=33; dbase[11]=49; dbase[12]=65; dbase[13]=97; dbase[14]=129; dbase[15]=193
    dbase[16]=257; dbase[17]=385; dbase[18]=513; dbase[19]=769; dbase[20]=1025; dbase[21]=1537; dbase[22]=2049; dbase[23]=3073
    dbase[24]=4097; dbase[25]=6145; dbase[26]=8193; dbase[27]=12289; dbase[28]=16385; dbase[29]=24577
    dextra[0]=0usize; dextra[1]=0usize; dextra[2]=0usize; dextra[3]=0usize; dextra[4]=1usize; dextra[5]=1usize; dextra[6]=2usize; dextra[7]=2usize
    dextra[8]=3usize; dextra[9]=3usize; dextra[10]=4usize; dextra[11]=4usize; dextra[12]=5usize; dextra[13]=5usize; dextra[14]=6usize; dextra[15]=6usize
    dextra[16]=7usize; dextra[17]=7usize; dextra[18]=8usize; dextra[19]=8usize; dextra[20]=9usize; dextra[21]=9usize; dextra[22]=10usize; dextra[23]=10usize
    dextra[24]=11usize; dextra[25]=11usize; dextra[26]=12usize; dextra[27]=12usize; dextra[28]=13usize; dextra[29]=13usize

    let cl_order: &mut [usize] = alloc<usize>(19usize) in ir
    cl_order[0]=16usize; cl_order[1]=17usize; cl_order[2]=18usize; cl_order[3]=0usize; cl_order[4]=8usize
    cl_order[5]=7usize; cl_order[6]=9usize; cl_order[7]=6usize; cl_order[8]=10usize; cl_order[9]=5usize
    cl_order[10]=11usize; cl_order[11]=4usize; cl_order[12]=12usize; cl_order[13]=3usize; cl_order[14]=13usize
    cl_order[15]=2usize; cl_order[16]=14usize; cl_order[17]=1usize; cl_order[18]=15usize

    let lit_cnt: &mut [i32] = alloc<i32>(16usize) in ir
    let lit_sym: &mut [i32] = alloc<i32>(288usize) in ir
    let dst_cnt: &mut [i32] = alloc<i32>(16usize) in ir
    let dst_sym: &mut [i32] = alloc<i32>(32usize) in ir
    let lengths: &mut [i32] = alloc<i32>(320usize) in ir
    let cl_len: &mut [i32] = alloc<i32>(19usize) in ir
    let cl_cnt: &mut [i32] = alloc<i32>(16usize) in ir
    let cl_sym: &mut [i32] = alloc<i32>(19usize) in ir
    let d_lengths: &mut [i32] = alloc<i32>(32usize) in ir
    let lit_fast: &mut [i32] = alloc<i32>(2048usize) in ir
    let dst_fast: &mut [i32] = alloc<i32>(1024usize) in ir
    let fast_u: &mut [usize] = alloc<usize>(4usize) in ir
    let fast_bb: &mut [u64] = alloc<u64>(1usize) in ir

    let mut bfinal: i32 = 0
    while bfinal == 0 {
      if in_state[1] == 0usize && ((bit_pos[0] >> 3usize) + 32768usize > in_state[0]) {
        if !in_refill_stream(in_fd, in_buf, in_cap, bit_pos, in_state) { return -2 }
      }
      let cur_a: usize = in_state[0]
      if cur_a > in_buf.len() { return -1 }
      bfinal = bits_read(in_buf, cur_a, bit_pos, 1usize)
      let btype: i32 = bits_read(in_buf, cur_a, bit_pos, 2usize)
      if bfinal < 0 || btype < 0 { return -1 }
      if btype == 0 {
        if in_state[1] == 0usize && ((bit_pos[0] >> 3usize) + 65544usize > in_state[0]) {
          if !in_refill_stream(in_fd, in_buf, in_cap, bit_pos, in_state) { return -2 }
        }
        let bp: usize = bit_pos[0]
        let align_off: usize = (bp + 7usize) >> 3usize
        if align_off + 4usize > in_state[0] || align_off + 2usize > in_buf.len() || (align_off + 2usize) + 2usize > in_buf.len() { return -1 }
        let blen: usize = read_le_u16(in_buf, align_off)
        let nlen: usize = read_le_u16(in_buf, align_off + 2usize)
        if ((blen ^ nlen) & 65535usize) != 65535usize { return -1 }
        if align_off + 4usize + blen > in_state[0] { return -1 }
        if out_len + blen > out_cap {
          if out_len > out_buf.len() { return -1 }
          if !out_flush_stream(out_buf, flush_start, out_len, true, mode_test, will_write_file, out_path_buf, out_fd_box, opened_box, crc_box) {
            return -2
          }
          total_dec += out_len - flush_start
          out_len = 32768usize
          flush_start = 32768usize
        }
        let mut i: usize = 0usize
        while i < blen {
          out_buf[out_len + i] = in_buf[align_off + 4usize + i]
          i += 1usize
        }
        out_len += blen
        bit_pos[0] = (align_off + 4usize + blen) * 8usize
      } else if btype == 1 || btype == 2 {
        if btype == 1 {
          let mut i: usize = 0usize
          while i <= 143usize { lengths[i] = 8; i += 1usize }
          while i <= 255usize { lengths[i] = 9; i += 1usize }
          while i <= 279usize { lengths[i] = 7; i += 1usize }
          while i <= 287usize { lengths[i] = 8; i += 1usize }
          if !huff_build(lengths, 288usize, lit_cnt, lit_sym) { return -1 }
          huff_build_lit_fast12(lengths, 288usize, lit_cnt, lbase, lextra, lit_fast)
          i = 0usize
          while i < 32usize { lengths[i] = 5; i += 1usize }
          if !huff_build(lengths, 32usize, dst_cnt, dst_sym) { return -1 }
          huff_build_dst_fast10(lengths, 32usize, dst_cnt, dbase, dextra, dst_fast)
        } else {
          if in_state[1] == 0usize && ((bit_pos[0] >> 3usize) + 2048usize > in_state[0]) {
            if !in_refill_stream(in_fd, in_buf, in_cap, bit_pos, in_state) { return -2 }
          }
          let cur_d: usize = in_state[0]
          if cur_d > in_buf.len() { return -1 }
          let hlit_r: i32 = bits_read(in_buf, cur_d, bit_pos, 5usize)
          let hdist_r: i32 = bits_read(in_buf, cur_d, bit_pos, 5usize)
          let hclen_r: i32 = bits_read(in_buf, cur_d, bit_pos, 4usize)
          if hlit_r < 0 || hdist_r < 0 || hclen_r < 0 { return -1 }
          let nlen: usize = (hlit_r + 257) as usize
          let ndist: usize = (hdist_r + 1) as usize
          let ncode: usize = (hclen_r + 4) as usize
          if nlen > 286usize || ndist > 30usize { return -1 }
          let mut i: usize = 0usize
          while i < 19usize { cl_len[i] = 0; i += 1usize }
          i = 0usize
          while i < ncode && i < 19usize {
            let v: i32 = bits_read(in_buf, cur_d, bit_pos, 3usize)
            if v < 0 { return -1 }
            let co: usize = cl_order[i]
            if co < 19usize { cl_len[co] = v }
            i += 1usize
          }
          if !huff_build(cl_len, 19usize, cl_cnt, cl_sym) { return -1 }
          let total: usize = nlen + ndist
          let mut idx: usize = 0usize
          while idx < total {
            let sym: i32 = huff_decode(in_buf, cur_d, bit_pos, cl_cnt, cl_sym)
            if sym < 0 { return -1 }
            if sym < 16 {
              if idx < 320usize { lengths[idx] = sym }
              idx += 1usize
            } else {
              let mut rep_val: i32 = 0
              let mut rep_cnt: usize = 0usize
              if sym == 16 {
                if idx == 0usize || idx > 320usize { return -1 }
                let ex: i32 = bits_read(in_buf, cur_d, bit_pos, 2usize)
                if ex < 0 { return -1 }
                rep_val = lengths[idx - 1usize]
                rep_cnt = (3 + ex) as usize
              } else if sym == 17 {
                let ex: i32 = bits_read(in_buf, cur_d, bit_pos, 3usize)
                if ex < 0 { return -1 }
                rep_val = 0
                rep_cnt = (3 + ex) as usize
              } else {
                let ex: i32 = bits_read(in_buf, cur_d, bit_pos, 7usize)
                if ex < 0 { return -1 }
                rep_val = 0
                rep_cnt = (11 + ex) as usize
              }
              if idx + rep_cnt > total || idx + rep_cnt > 320usize { return -1 }
              let mut r: usize = 0usize
              while r < rep_cnt {
                lengths[idx + r] = rep_val
                r += 1usize
              }
              idx += rep_cnt
            }
          }
          if !huff_build(lengths, nlen, lit_cnt, lit_sym) { return -1 }
          huff_build_lit_fast12(lengths, nlen, lit_cnt, lbase, lextra, lit_fast)
          i = 0usize
          while i < ndist && i < 32usize && nlen + i < 320usize { d_lengths[i] = lengths[nlen + i]; i += 1usize }
          if !huff_build(d_lengths, ndist, dst_cnt, dst_sym) { return -1 }
          huff_build_dst_fast10(d_lengths, ndist, dst_cnt, dbase, dextra, dst_fast)
        }
        // Fast inner decode loop using a 64-bit LSB-first bit buffer + 10-bit lookup tables.
        let mut bb: u64 = 0u64
        let mut bc: usize = 0usize
        let mut bp_byte: usize = bit_pos[0] >> 3usize
        let bp_skip: usize = bit_pos[0] & 7usize
        let mut cur_in_len: usize = in_state[0]
        if bp_skip != 0usize {
          if bp_byte >= cur_in_len || bp_byte >= in_buf.len() { return -1 }
          bb = (in_buf[bp_byte] as u64) >> (bp_skip as u64)
          bc = 8usize - bp_skip
          bp_byte += 1usize
        }
        let mut block_done: bool = false
        let mut in_lim: usize = if cur_in_len >= 64usize { cur_in_len - 64usize } else { 0usize }
        let out_lim: usize = if flush_thresh >= 280usize && out_buf.len() >= 280usize {
          let lim_a: usize = flush_thresh - 280usize
          let lim_b: usize = out_buf.len() - 280usize
          if lim_a < lim_b { lim_a } else { lim_b }
        } else { 0usize }
        while !block_done {
          // Tight inner loop: extracted for zero register spills (dst_fast & out_buf stay in regs).
          fast_u[0] = bp_byte
          fast_u[1] = out_len
          fast_u[2] = bc
          fast_u[3] = 0usize
          fast_bb[0] = bb
          let pipe_lim: usize = flush_start + 49152usize
          let step_lim: usize = if pipe_lim < out_lim { pipe_lim } else { out_lim }
          let safe_in_lim: usize = if in_lim + 16usize <= in_buf.len() { in_lim } else { 0usize }
          if safe_in_lim + 16usize > in_buf.len() || step_lim + 280usize > out_buf.len() { return -1 }
          let f_rc: i32 = deflate_fast_loop(in_buf, safe_in_lim, out_buf, step_lim, lit_fast, dst_fast, fast_u, fast_bb)
          bp_byte = fast_u[0]
          out_len = fast_u[1]
          bc = fast_u[2]
          bb = fast_bb[0]
          if f_rc < 0 { return -1 }
          if f_rc == 1 {
            bit_pos[0] = (bp_byte * 8usize) - bc
            block_done = true
            break
          }
          if f_rc == 3 {
            // Slow distance code (>10 bits): fall back to canonical decoder
            let mlen: usize = fast_u[3]
            bit_pos[0] = (bp_byte * 8usize) - bc
            if cur_in_len > in_buf.len() { return -1 }
            let dsym_s: i32 = huff_decode(in_buf, cur_in_len, bit_pos, dst_cnt, dst_sym)
            if dsym_s < 0 || dsym_s >= 30 { return -1 }
            bp_byte = bit_pos[0] >> 3usize
            let sk_d: usize = bit_pos[0] & 7usize
            bb = 0u64
            bc = 0usize
            if sk_d != 0usize && bp_byte < cur_in_len && bp_byte < in_buf.len() {
              bb = (in_buf[bp_byte] as u64) >> (sk_d as u64)
              bc = 8usize - sk_d
              bp_byte += 1usize
            }
            if bp_byte + 8usize <= cur_in_len {
              let w2: u64 = load_le64(in_buf, bp_byte)
              bb = bb | (w2 << (bc as u64))
              bp_byte += (63usize - bc) >> 3usize
              bc = bc | 56usize
            } else {
              while bc <= 24usize && bp_byte < cur_in_len && bp_byte < in_buf.len() {
                bb = bb | ((in_buf[bp_byte] as u64) << (bc as u64))
                bc += 8usize
                bp_byte += 1usize
              }
            }
            let ds_s: usize = dsym_s as usize
            let dex_n2: usize = if ds_s < 30usize { dextra[ds_s] } else { return -1 }
            if dex_n2 > bc { return -1 }
            let dex2: i32 = (bb & ((1u64 << (dex_n2 as u64)) - 1u64)) as i32
            bb = bb >> (dex_n2 as u64)
            bc -= dex_n2
            let mdist2: usize = (dbase[ds_s] + dex2) as usize
            if mdist2 == 0usize || mdist2 > out_len { return -1 }
            let src_i2: usize = out_len - mdist2
            let mut k2: usize = 0usize
            while k2 < mlen {
              out_buf[out_len + k2] = out_buf[src_i2 + k2]
              k2 += 1usize
            }
            out_len += mlen
            continue
          }
          if f_rc == 0 {
            if in_state[1] == 0usize && bp_byte + 64usize > cur_in_len {
              bit_pos[0] = (bp_byte * 8usize) - bc
              if !in_refill_stream(in_fd, in_buf, in_cap, bit_pos, in_state) { return -2 }
              cur_in_len = in_state[0]
              in_lim = if cur_in_len >= 64usize { cur_in_len - 64usize } else { 0usize }
              bp_byte = bit_pos[0] >> 3usize
              let sk: usize = bit_pos[0] & 7usize
              bb = 0u64
              bc = 0usize
              if sk != 0usize {
                if bp_byte >= cur_in_len || bp_byte >= in_buf.len() { return -1 }
                bb = (in_buf[bp_byte] as u64) >> (sk as u64)
                bc = 8usize - sk
                bp_byte += 1usize
              }
            }
            if out_len >= out_lim {
              if out_len > out_buf.len() { return -1 }
              if !out_flush_stream(out_buf, flush_start, out_len, true, mode_test, will_write_file, out_path_buf, out_fd_box, opened_box, crc_box) {
                return -2
              }
              total_dec += out_len - flush_start
              out_len = 32768usize
              flush_start = 32768usize
              if bp_byte <= in_lim { continue }
            } else if out_len >= flush_start + 49152usize {
              if out_len > out_buf.len() { return -1 }
              if !out_flush_stream(out_buf, flush_start, out_len, false, mode_test, will_write_file, out_path_buf, out_fd_box, opened_box, crc_box) {
                return -2
              }
              total_dec += out_len - flush_start
              flush_start = out_len
              if bp_byte <= in_lim { continue }
            }
          }
          // Branchless packed 64-bit refill (libdeflate method) when 8+ bytes remain.
          if bc < 56usize {
            if bp_byte + 8usize <= cur_in_len {
              let w: u64 = load_le64(in_buf, bp_byte)
              bb = bb | (w << (bc as u64))
              bp_byte += (63usize - bc) >> 3usize
              bc = bc | 56usize
            } else {
              while bc < 56usize && bp_byte < cur_in_len && bp_byte < in_buf.len() {
                bb = bb | ((in_buf[bp_byte] as u64) << (bc as u64))
                bc += 8usize
                bp_byte += 1usize
              }
            }
          }
          let entry: i32 = lit_fast[(bb & 2047u64) as usize]
          let mut mlen_opt: usize = 0usize
          let mut is_match: bool = false
          let mut sym: i32 = -1
          if entry > 0 {
            let cl: usize = (entry & 15) as usize
            if cl > bc { return -1 }
            bb = bb >> (cl as u64)
            bc -= cl
            sym = entry >> 4
          } else if entry < -15 {
            let v: i32 = entry
            let cl: usize = (v & 15) as usize
            if cl > bc { return -1 }
            bb = bb >> (cl as u64)
            bc -= cl
            let lex: usize = ((v >> 4) & 15) as usize
            if lex > bc { return -1 }
            let lb: usize = ((v >> 8) & 511) as usize
            let ex: usize = (bb & ((1u64 << (lex as u64)) - 1u64)) as usize
            bb = bb >> (lex as u64)
            bc -= lex
            mlen_opt = lb + ex
            is_match = true
          } else if entry < 0 {
            let cl: usize = (-entry) as usize
            if cl > bc { return -1 }
            bb = bb >> (cl as u64)
            bc -= cl
            sym = 256
          } else {
            bit_pos[0] = (bp_byte * 8usize) - bc
            if cur_in_len > in_buf.len() { return -1 }
            sym = huff_decode(in_buf, cur_in_len, bit_pos, lit_cnt, lit_sym)
            if sym < 0 { return -1 }
            bp_byte = bit_pos[0] >> 3usize
            let sk: usize = bit_pos[0] & 7usize
            bb = 0u64
            bc = 0usize
            if sk != 0usize && bp_byte < cur_in_len && bp_byte < in_buf.len() {
              bb = (in_buf[bp_byte] as u64) >> (sk as u64)
              bc = 8usize - sk
              bp_byte += 1usize
            }
            while bc < 56usize && bp_byte < cur_in_len && bp_byte < in_buf.len() {
              bb = bb | ((in_buf[bp_byte] as u64) << (bc as u64))
              bc += 8usize
              bp_byte += 1usize
            }
          }
          if !is_match && sym < 256 {
            out_buf[out_len] = sym as u8
            out_len += 1usize
          } else if !is_match && sym == 256 {
            bit_pos[0] = (bp_byte * 8usize) - bc
            break
          } else {
            let mut mlen: usize = mlen_opt
            if !is_match {
              let li: usize = (sym - 257) as usize
              if li >= 29usize { return -1 }
              let lex: usize = lextra[li]
              if lex > bc { return -1 }
              let ex: i32 = (bb & ((1u64 << (lex as u64)) - 1u64)) as i32
              bb = bb >> (lex as u64)
              bc -= lex
              mlen = (lbase[li] + ex) as usize
            }
            let dentry: i32 = dst_fast[(bb & 1023u64) as usize]
            let mut mdist: usize = 0usize
            if dentry != 0 {
              let dl: usize = (dentry & 15) as usize
              if dl > bc { return -1 }
              let dex_n: usize = ((dentry >> 4) & 15) as usize
              let db: usize = ((dentry >> 8) & 32767) as usize
              bb = bb >> (dl as u64)
              bc -= dl
              if dex_n > bc { return -1 }
              let dex: usize = (bb & ((1u64 << (dex_n as u64)) - 1u64)) as usize
              bb = bb >> (dex_n as u64)
              bc -= dex_n
              mdist = db + dex
            } else {
              bit_pos[0] = (bp_byte * 8usize) - bc
              if cur_in_len > in_buf.len() { return -1 }
              let dsym: i32 = huff_decode(in_buf, cur_in_len, bit_pos, dst_cnt, dst_sym)
              if dsym < 0 || dsym >= 30 { return -1 }
              bp_byte = bit_pos[0] >> 3usize
              let sk: usize = bit_pos[0] & 7usize
              bb = 0u64
              bc = 0usize
              if sk != 0usize && bp_byte < cur_in_len && bp_byte < in_buf.len() {
                bb = (in_buf[bp_byte] as u64) >> (sk as u64)
                bc = 8usize - sk
                bp_byte += 1usize
              }
              while bc <= 24usize && bp_byte < cur_in_len && bp_byte < in_buf.len() {
                bb = bb | ((in_buf[bp_byte] as u64) << (bc as u64))
                bc += 8usize
                bp_byte += 1usize
              }
              let ds_u: usize = dsym as usize
              let dex_n: usize = if ds_u < 30usize { dextra[ds_u] } else { return -1 }
              if dex_n > bc { return -1 }
              let dex: i32 = (bb & ((1u64 << (dex_n as u64)) - 1u64)) as i32
              bb = bb >> (dex_n as u64)
              bc -= dex_n
              mdist = (dbase[ds_u] + dex) as usize
            }
            if mdist == 0usize || mdist > out_len { return -1 }
            let src_i: usize = out_len - mdist
            let mut k: usize = 0usize
            if mdist >= 8usize {
              while k + 8usize <= mlen {
                store_le64(out_buf, out_len + k, load_le64(out_buf, src_i + k))
                k += 8usize
              }
            }
            while k < mlen {
              out_buf[out_len + k] = out_buf[src_i + k]
              k += 1usize
            }
            out_len += mlen
          }
        }
      } else {
        return -1
      }
    }
    if out_len > flush_start {
      if out_len > out_buf.len() { return -1 }
      if !out_flush_stream(out_buf, flush_start, out_len, false, mode_test, will_write_file, out_path_buf, out_fd_box, opened_box, crc_box) {
        return -2
      }
      total_dec += out_len - flush_start
    }
    let align_end: usize = (bit_pos[0] + 7usize) >> 3usize
    bit_pos[0] = align_end * 8usize
    if in_state[1] == 0usize && align_end + 8usize > in_state[0] {
      if !in_refill_stream(in_fd, in_buf, in_cap, bit_pos, in_state) { return -2 }
    }
    end_pos[0] = bit_pos[0] >> 3usize
    out_stats[0] = total_dec
    out_stats[1] = (crc_box[0] ^ 0xFFFFFFFFu32) as usize
    return 0
  }
}

// Parse a single gzip member header starting at src[off..src_len].
// Returns payload offset or -1 on invalid header.
fn write_gzip_member_with_meta(
  out_fd: i32,
  data: &[u8],
  data_off: usize,
  sz: usize,
  hdr_name: &[u8],
  hdr_name_off: usize,
  hdr_name_len: usize,
  hdr_mtime: u32
) -> bool {
  if sz < 10usize || hdr_name_len > 255usize { return false }
  region hr {
    let hdr: &mut [u8] = alloc<u8>(268usize) in hr
    let flg: u8 = if hdr_name_len > 0usize { 8u8 } else { 0u8 }
    hdr[0] = 0x1Fu8
    hdr[1] = 0x8Bu8
    hdr[2] = 8u8
    hdr[3] = flg
    write_le_u32(hdr, 4usize, hdr_mtime)
    hdr[8] = 0u8
    hdr[9] = 3u8
    let mut hlen: usize = 10usize
    if hdr_name_len > 0usize {
      copy_slice(hdr, 10usize, hdr_name, hdr_name_off, hdr_name_len)
      hdr[10usize + hdr_name_len] = 0u8
      hlen = 11usize + hdr_name_len
    }
    if !write_all_slice(out_fd, hdr, 0usize, hlen) { return false }
  }
  write_all_slice(out_fd, data, data_off + 10usize, sz - 10usize)
}

fn read_file_mtime_u32(path_z: &[u8]) -> u32
  requires path_z.len() >= 1usize
{
  let mut mt: u32 = 0u32
  let n: usize = gz_cstr_len(path_z)
  if n == 0usize { return 0u32 }
  let mut stf = [0u64; 15]
  if stat_full_fields(&path_z[0usize..n], &mut stf) == 0i32 {
    let sec: i64 = stf[8usize] as i64
    if sec > 0 { mt = sec as u32 }
  }
  mt
}

fn apply_file_mtime(path_z: &[u8], mtime: u32) -> ()
  requires path_z.len() >= 1usize
{
  if mtime == 0u32 { return }
  let n: usize = gz_cstr_len(path_z)
  if n == 0usize { return }
  let _rc: i32 = utimens_path_nofollow(&path_z[0usize..n], mtime as i64, 0i64, mtime as i64, 0i64)
}

fn parse_gzip_header_meta(
  src: &[u8],
  off: usize,
  src_len: usize,
  out_mtime: &mut [u32],
  out_name: &mut [u8],
  out_name_len: &mut [usize]
) -> ()
  requires src_len <= src.len()
  requires out_mtime.len() >= 1usize
  requires out_name_len.len() >= 1usize
  requires out_name.len() >= 256usize
{
  out_mtime[0] = 0u32
  out_name_len[0] = 0usize
  if off + 10usize > src_len || (off + 4usize) + 4usize > src.len() { return }
  let flg: u8 = if off + 3usize < src.len() { src[off + 3usize] } else { return }
  out_mtime[0] = read_le_u32(src, off + 4usize)
  let mut p: usize = off + 10usize
  if (flg & 4u8) != 0u8 {
    if p + 2usize > src_len { return }
    let xlen: usize = read_le_u16(src, p)
    p += 2usize + xlen
    if p > src_len { return }
  }
  if (flg & 8u8) != 0u8 {
    let start: usize = p
    let mut has_slash: bool = false
    while p < src_len && src[p] != 0u8 {
      if src[p] == 47u8 { has_slash = true }
      p += 1usize
    }
    if p < src_len {
      let nlen: usize = p - start
      let is_dot: bool = (nlen == 1usize && start < src.len() && src[start] == 46u8)
      let is_dotdot: bool = (nlen == 2usize && start + 1usize < src.len() && src[start] == 46u8 && src[start + 1usize] == 46u8)
      if nlen > 0usize && nlen <= 255usize && !has_slash && !is_dot && !is_dotdot && name_means_the_same_here(src, start, nlen) {
        let mut k: usize = 0usize
        while k < nlen && start + k < src.len() {
          out_name[k] = src[start + k]
          k += 1usize
        }
        out_name[nlen] = 0u8
        out_name_len[0] = nlen
      }
    }
  }
}

fn parse_gzip_header(src: &[u8], off: usize, src_len: usize) -> i64
  requires src_len <= src.len()
{
  if off + 10usize > src_len || off + 10usize > src.len() { return -1 }
  if off >= src.len() || off + 1usize >= src.len() || off + 2usize >= src.len() || off + 3usize >= src.len() { return -1 }
  if src[off] != 0x1Fu8 || src[off + 1usize] != 0x8Bu8 || src[off + 2usize] != 8u8 {
    return -1
  }
  let flg: u8 = src[off + 3usize]
  let mut p: usize = off + 10usize
  if (flg & 4u8) != 0u8 {
    if p + 2usize > src_len { return -1 }
    let xlen: usize = read_le_u16(src, p)
    p += 2usize + xlen
    if p > src_len { return -1 }
  }
  if (flg & 8u8) != 0u8 {
    while p < src_len && src[p] != 0u8 { p += 1usize }
    if p >= src_len { return -1 }
    p += 1usize
  }
  if (flg & 16u8) != 0u8 {
    while p < src_len && src[p] != 0u8 { p += 1usize }
    if p >= src_len { return -1 }
    p += 1usize
  }
  if (flg & 2u8) != 0u8 {
    if p + 2usize > src_len || p > src.len() { return -1 }
    let stored_hcrc: usize = read_le_u16(src, p)
    let calc_hcrc: usize = (crc32_slice(src, off, p) & 0xFFFFu32) as usize
    if stored_hcrc != calc_hcrc { return -1 }
    p += 2usize
  }
  p as i64
}


fn bytes_match(p: &[u8], len: usize, s: &[u8], slen: usize) -> bool {
  if len != slen || len > p.len() || slen > s.len() { return false }
  let mut i: usize = 0usize
  while i < slen {
    if p[i] != s[i] { return false }
    i += 1usize
  }
  true
}

fn bytes_ends_with(p: &[u8], plen: usize, suf: &[u8], slen: usize) -> bool {
  if slen == 0usize || plen <= slen || plen > p.len() || slen > suf.len() { return false }
  let base: usize = plen - slen
  let mut i: usize = 0usize
  while i < slen {
    if p[base + i] != suf[i] { return false }
    i += 1usize
  }
  true
}

fn append_usize(buf: &mut [u8], pos: usize, val: usize) -> usize {
  let mut p: usize = pos
  if val == 0usize {
    buf[p] = 48u8
    return p + 1usize
  }
  region ar {
    let rev: &mut [u8] = alloc<u8>(24usize) in ar
    let mut n: usize = 0usize
    let mut v: usize = val
    while v > 0usize && n < 24usize {
      rev[n] = (48usize + (v % 10usize)) as u8
      v = v / 10usize
      n += 1usize
    }
    while n > 0usize {
      n -= 1usize
      buf[p] = rev[n]
      p += 1usize
    }
  }
  p
}

fn write_stderr_err(kind: i32) -> () {
  region er {
    let err: &mut [u8] = alloc<u8>(64usize) in er
    // "phase_gzip: "
    err[0]=112u8; err[1]=104u8; err[2]=97u8; err[3]=115u8; err[4]=101u8; err[5]=95u8; err[6]=103u8; err[7]=122u8; err[8]=105u8; err[9]=112u8; err[10]=58u8; err[11]=32u8
    if kind == 1 {
      // "cannot open input\n"
      err[12]=99u8; err[13]=97u8; err[14]=110u8; err[15]=110u8; err[16]=111u8; err[17]=116u8; err[18]=32u8; err[19]=111u8; err[20]=112u8; err[21]=101u8; err[22]=110u8; err[23]=32u8
      err[24]=105u8; err[25]=110u8; err[26]=112u8; err[27]=117u8; err[28]=116u8; err[29]=10u8
      write_stderr_lit(err, 30usize)
    } else if kind == 2 {
      // "corrupt gzip data\n"
      err[12]=99u8; err[13]=111u8; err[14]=114u8; err[15]=114u8; err[16]=117u8; err[17]=112u8; err[18]=116u8; err[19]=32u8; err[20]=103u8; err[21]=122u8; err[22]=105u8; err[23]=112u8
      err[24]=32u8; err[25]=100u8; err[26]=97u8; err[27]=116u8; err[28]=97u8; err[29]=10u8
      write_stderr_lit(err, 30usize)
    } else if kind == 3 {
      // "unrecognized option\n"
      err[12]=117u8; err[13]=110u8; err[14]=114u8; err[15]=101u8; err[16]=99u8; err[17]=111u8; err[18]=103u8; err[19]=110u8; err[20]=105u8; err[21]=122u8; err[22]=101u8; err[23]=100u8
      err[24]=32u8; err[25]=111u8; err[26]=112u8; err[27]=116u8; err[28]=105u8; err[29]=111u8; err[30]=110u8; err[31]=10u8
      write_stderr_lit(err, 32usize)
    } else {
      // "unknown suffix\n"
      err[12]=117u8; err[13]=110u8; err[14]=107u8; err[15]=110u8; err[16]=111u8; err[17]=119u8; err[18]=110u8; err[19]=32u8; err[20]=115u8; err[21]=117u8; err[22]=102u8; err[23]=102u8
      err[24]=105u8; err[25]=120u8; err[26]=10u8
      write_stderr_lit(err, 27usize)
    }
  }
}

fn write_verbose_line(in_path: &[u8], in_path_len: usize, raw_sz: usize, comp_sz: usize) -> () {
  region vr {
    let vbuf: &mut [u8] = alloc<u8>(512usize) in vr
    let mut vp: usize = 0usize
    if in_path_len > 0usize {
      let mut copy_n: usize = if in_path_len < 400usize { in_path_len } else { 400usize }
      copy_slice(vbuf, 0usize, in_path, 0usize, copy_n)
      vp = copy_n
      vbuf[vp] = 58u8; vp += 1usize
      vbuf[vp] = 9u8; vp += 1usize
    }
    let pct: usize = if raw_sz == 0usize { 0usize } else if comp_sz >= raw_sz { 0usize } else { ((raw_sz - comp_sz) * 100usize) / raw_sz }
    vp = append_usize(vbuf, vp, pct)
    vbuf[vp] = 37u8; vp += 1usize
    vbuf[vp] = 10u8; vp += 1usize
    let _w: bool = write_all_slice(2, vbuf, 0usize, vp)
  }
}

fn read_entire_fd(fd: i32, out: &mut [u8], cap: usize) -> i64 {
  if out.len() < 1usize { return -1 }
  let mut total: usize = 0usize
  while total < cap {
    let want: usize = if cap - total < 1048576usize { cap - total } else { 1048576usize }
    let n: i64 = read_fd_at(fd, out, total, want)
    if n < 0 { return -1 }
    if n == 0 { break }
    total += n as usize
  }
  total as i64
}

fn read_chunk_fd(fd: i32, out: &mut [u8], cap: usize) -> i64 {
  if out.len() < 1usize { return -1 }
  let mut total: usize = 0usize
  while total < cap {
    let want: usize = if cap - total < 1048576usize { cap - total } else { 1048576usize }
    let n: i64 = read_fd_at(fd, out, total, want)
    if n < 0 { return -1 }
    if n == 0 { break }
    total += n as usize
  }
  total as i64
}

fn compress_fd_streaming(
  in_fd: i32,
  out_fd: i32,
  max_chain: usize,
  totals: &mut [usize],
  hdr_name: &[u8],
  hdr_name_off: usize,
  hdr_name_len: usize,
  hdr_mtime: u32
) -> bool {
  // Streaming 32 MB chunks (64 x 512 KB blocks >= phasec par_for GCD threshold of 64).
  // Unbounded input file size, full 15-core parallelism, and bounded peak RSS.
  let chunk_cap: usize = 33554432usize
  let max_blocks: usize = 128usize
  let block_out_cap: usize = 655360usize // 512 KB + 128 KB headroom
  totals[0] = 0usize
  totals[1] = 0usize

  region sr {
    let in_buf: &mut [u8] = alloc<u8>(chunk_cap) in sr
    let out_buf: &mut [u8] = alloc<u8>(128usize * 393216usize) in sr
    let out_sizes: &mut [usize] = alloc<usize>(max_blocks) in sr
    let mut wrote_any: bool = false
    let use_meta_hdr: bool = (hdr_name_len > 0usize || hdr_mtime != 0u32)
    let mut wrote_meta_hdr: bool = false

    while true {
      let chunk_len_i64: i64 = read_chunk_fd(in_fd, in_buf, chunk_cap)
      if chunk_len_i64 < 0 { return false }
      let chunk_len: usize = chunk_len_i64 as usize
      if chunk_len == 0usize {
        if !wrote_any {
          let sz: usize = compress_gzip_member(in_buf, 0usize, 0usize, out_buf, 0usize, max_chain)
          if use_meta_hdr && !wrote_meta_hdr {
            if !write_gzip_member_with_meta(out_fd, out_buf, 0usize, sz, hdr_name, hdr_name_off, hdr_name_len, hdr_mtime) { return false }
            wrote_meta_hdr = true
            let extra: usize = if hdr_name_len > 0usize { hdr_name_len + 1usize } else { 0usize }
            totals[1] += sz + extra
          } else {
            if !write_all_slice(out_fd, out_buf, 0usize, sz) { return false }
            totals[1] += sz
          }
          wrote_any = true
        }
        break
      }
      wrote_any = true
      totals[0] += chunk_len

      // Guarantee >= 64 blocks on chunks >= 16 MB so phasec dispatches via GCD across all cores;
      // full 32 MB chunks use 512 KB blocks (64 blocks) for tighter compression ratio.
      let block_sz: usize = if chunk_len < 33554432usize { 262144usize } else { 524288usize }
      let n_blocks: usize = (chunk_len + block_sz - 1usize) / block_sz
      let b_cap: usize = block_sz + 131072usize

      par for b in 0usize..n_blocks {
        let bs: usize = b * block_sz
        let be: usize = if bs + block_sz < chunk_len { bs + block_sz } else { chunk_len }
        let dst_off: usize = b * b_cap
        region br {
          let local_out: &mut [u8] = alloc<u8>(b_cap) in br
          let sz: usize = if be <= in_buf.len() && 0usize + 10usize <= local_out.len() {
            compress_gzip_member(in_buf, bs, be, local_out, 0usize, max_chain)
          } else {
            0usize
          }
          out_sizes[b] = sz
          for k in 0usize..b_cap {
            if k < sz {
              out_buf[dst_off + k] = local_out[k]
            } else {
              break
            }
          }
        }
      }

      let mut b: usize = 0usize
      while b < n_blocks {
        let dst_off: usize = b * b_cap
        if use_meta_hdr && !wrote_meta_hdr {
          if !write_gzip_member_with_meta(out_fd, out_buf, dst_off, out_sizes[b], hdr_name, hdr_name_off, hdr_name_len, hdr_mtime) {
            return false
          }
          wrote_meta_hdr = true
          let extra: usize = if hdr_name_len > 0usize { hdr_name_len + 1usize } else { 0usize }
          totals[1] += out_sizes[b] + extra
        } else {
          if !write_all_slice(out_fd, out_buf, dst_off, out_sizes[b]) {
            return false
          }
          totals[1] += out_sizes[b]
        }
        b += 1usize
      }
    }
  }
  true
}

fn write_version() -> () {
  region wr {
    let buf: &mut [u8] = alloc<u8>(54usize) in wr
    buf[0usize]=112u8; buf[1usize]=104u8; buf[2usize]=97u8; buf[3usize]=115u8; buf[4usize]=101u8; buf[5usize]=95u8; buf[6usize]=103u8; buf[7usize]=122u8; buf[8usize]=105u8; buf[9usize]=112u8; buf[10usize]=32u8; buf[11usize]=48u8
    buf[12usize]=46u8; buf[13usize]=57u8; buf[14usize]=32u8; buf[15usize]=40u8; buf[16usize]=80u8; buf[17usize]=104u8; buf[18usize]=97u8; buf[19usize]=115u8; buf[20usize]=101u8; buf[21usize]=44u8; buf[22usize]=32u8; buf[23usize]=77u8
    buf[24usize]=73u8; buf[25usize]=84u8; buf[26usize]=44u8; buf[27usize]=32u8; buf[28usize]=99u8; buf[29usize]=108u8; buf[30usize]=101u8; buf[31usize]=97u8; buf[32usize]=110u8; buf[33usize]=45u8; buf[34usize]=114u8; buf[35usize]=111u8
    buf[36usize]=111u8; buf[37usize]=109u8; buf[38usize]=32u8; buf[39usize]=82u8; buf[40usize]=70u8; buf[41usize]=67u8; buf[42usize]=32u8; buf[43usize]=49u8; buf[44usize]=57u8; buf[45usize]=53u8; buf[46usize]=49u8; buf[47usize]=47u8
    buf[48usize]=49u8; buf[49usize]=57u8; buf[50usize]=53u8; buf[51usize]=50u8; buf[52usize]=41u8; buf[53usize]=10u8
    let _ok: bool = write_all_slice(1, buf, 0usize, 54usize)
  }
}

fn write_help() -> () {
  region wr {
    let buf: &mut [u8] = alloc<u8>(779usize) in wr
    buf[0usize]=85u8; buf[1usize]=115u8; buf[2usize]=97u8; buf[3usize]=103u8; buf[4usize]=101u8; buf[5usize]=58u8; buf[6usize]=32u8; buf[7usize]=112u8; buf[8usize]=104u8; buf[9usize]=97u8; buf[10usize]=115u8; buf[11usize]=101u8
    buf[12usize]=95u8; buf[13usize]=103u8; buf[14usize]=122u8; buf[15usize]=105u8; buf[16usize]=112u8; buf[17usize]=32u8; buf[18usize]=91u8; buf[19usize]=79u8; buf[20usize]=80u8; buf[21usize]=84u8; buf[22usize]=73u8; buf[23usize]=79u8
    buf[24usize]=78u8; buf[25usize]=93u8; buf[26usize]=46u8; buf[27usize]=46u8; buf[28usize]=46u8; buf[29usize]=32u8; buf[30usize]=91u8; buf[31usize]=70u8; buf[32usize]=73u8; buf[33usize]=76u8; buf[34usize]=69u8; buf[35usize]=93u8
    buf[36usize]=46u8; buf[37usize]=46u8; buf[38usize]=46u8; buf[39usize]=10u8; buf[40usize]=80u8; buf[41usize]=97u8; buf[42usize]=114u8; buf[43usize]=97u8; buf[44usize]=108u8; buf[45usize]=108u8; buf[46usize]=101u8; buf[47usize]=108u8
    buf[48usize]=32u8; buf[49usize]=103u8; buf[50usize]=122u8; buf[51usize]=105u8; buf[52usize]=112u8; buf[53usize]=32u8; buf[54usize]=99u8; buf[55usize]=111u8; buf[56usize]=109u8; buf[57usize]=112u8; buf[58usize]=114u8; buf[59usize]=101u8
    buf[60usize]=115u8; buf[61usize]=115u8; buf[62usize]=111u8; buf[63usize]=114u8; buf[64usize]=47u8; buf[65usize]=100u8; buf[66usize]=101u8; buf[67usize]=99u8; buf[68usize]=111u8; buf[69usize]=109u8; buf[70usize]=112u8; buf[71usize]=114u8
    buf[72usize]=101u8; buf[73usize]=115u8; buf[74usize]=115u8; buf[75usize]=111u8; buf[76usize]=114u8; buf[77usize]=32u8; buf[78usize]=105u8; buf[79usize]=110u8; buf[80usize]=32u8; buf[81usize]=80u8; buf[82usize]=104u8; buf[83usize]=97u8
    buf[84usize]=115u8; buf[85usize]=101u8; buf[86usize]=32u8; buf[87usize]=40u8; buf[88usize]=97u8; buf[89usize]=108u8; buf[90usize]=115u8; buf[91usize]=111u8; buf[92usize]=32u8; buf[93usize]=103u8; buf[94usize]=117u8; buf[95usize]=110u8
    buf[96usize]=122u8; buf[97usize]=105u8; buf[98usize]=112u8; buf[99usize]=44u8; buf[100usize]=32u8; buf[101usize]=122u8; buf[102usize]=99u8; buf[103usize]=97u8; buf[104usize]=116u8; buf[105usize]=41u8; buf[106usize]=46u8; buf[107usize]=10u8
    buf[108usize]=32u8; buf[109usize]=32u8; buf[110usize]=45u8; buf[111usize]=99u8; buf[112usize]=44u8; buf[113usize]=32u8; buf[114usize]=45u8; buf[115usize]=45u8; buf[116usize]=115u8; buf[117usize]=116u8; buf[118usize]=100u8; buf[119usize]=111u8
    buf[120usize]=117u8; buf[121usize]=116u8; buf[122usize]=32u8; buf[123usize]=32u8; buf[124usize]=32u8; buf[125usize]=32u8; buf[126usize]=32u8; buf[127usize]=32u8; buf[128usize]=119u8; buf[129usize]=114u8; buf[130usize]=105u8; buf[131usize]=116u8
    buf[132usize]=101u8; buf[133usize]=32u8; buf[134usize]=116u8; buf[135usize]=111u8; buf[136usize]=32u8; buf[137usize]=115u8; buf[138usize]=116u8; buf[139usize]=100u8; buf[140usize]=111u8; buf[141usize]=117u8; buf[142usize]=116u8; buf[143usize]=44u8
    buf[144usize]=32u8; buf[145usize]=107u8; buf[146usize]=101u8; buf[147usize]=101u8; buf[148usize]=112u8; buf[149usize]=32u8; buf[150usize]=111u8; buf[151usize]=114u8; buf[152usize]=105u8; buf[153usize]=103u8; buf[154usize]=105u8; buf[155usize]=110u8
    buf[156usize]=97u8; buf[157usize]=108u8; buf[158usize]=32u8; buf[159usize]=102u8; buf[160usize]=105u8; buf[161usize]=108u8; buf[162usize]=101u8; buf[163usize]=115u8; buf[164usize]=10u8; buf[165usize]=32u8; buf[166usize]=32u8; buf[167usize]=45u8
    buf[168usize]=100u8; buf[169usize]=44u8; buf[170usize]=32u8; buf[171usize]=45u8; buf[172usize]=45u8; buf[173usize]=100u8; buf[174usize]=101u8; buf[175usize]=99u8; buf[176usize]=111u8; buf[177usize]=109u8; buf[178usize]=112u8; buf[179usize]=114u8
    buf[180usize]=101u8; buf[181usize]=115u8; buf[182usize]=115u8; buf[183usize]=32u8; buf[184usize]=32u8; buf[185usize]=100u8; buf[186usize]=101u8; buf[187usize]=99u8; buf[188usize]=111u8; buf[189usize]=109u8; buf[190usize]=112u8; buf[191usize]=114u8
    buf[192usize]=101u8; buf[193usize]=115u8; buf[194usize]=115u8; buf[195usize]=10u8; buf[196usize]=32u8; buf[197usize]=32u8; buf[198usize]=45u8; buf[199usize]=102u8; buf[200usize]=44u8; buf[201usize]=32u8; buf[202usize]=45u8; buf[203usize]=45u8
    buf[204usize]=102u8; buf[205usize]=111u8; buf[206usize]=114u8; buf[207usize]=99u8; buf[208usize]=101u8; buf[209usize]=32u8; buf[210usize]=32u8; buf[211usize]=32u8; buf[212usize]=32u8; buf[213usize]=32u8; buf[214usize]=32u8; buf[215usize]=32u8
    buf[216usize]=102u8; buf[217usize]=111u8; buf[218usize]=114u8; buf[219usize]=99u8; buf[220usize]=101u8; buf[221usize]=32u8; buf[222usize]=111u8; buf[223usize]=118u8; buf[224usize]=101u8; buf[225usize]=114u8; buf[226usize]=119u8; buf[227usize]=114u8
    buf[228usize]=105u8; buf[229usize]=116u8; buf[230usize]=101u8; buf[231usize]=32u8; buf[232usize]=111u8; buf[233usize]=102u8; buf[234usize]=32u8; buf[235usize]=111u8; buf[236usize]=117u8; buf[237usize]=116u8; buf[238usize]=112u8; buf[239usize]=117u8
    buf[240usize]=116u8; buf[241usize]=32u8; buf[242usize]=102u8; buf[243usize]=105u8; buf[244usize]=108u8; buf[245usize]=101u8; buf[246usize]=10u8; buf[247usize]=32u8; buf[248usize]=32u8; buf[249usize]=45u8; buf[250usize]=107u8; buf[251usize]=44u8
    buf[252usize]=32u8; buf[253usize]=45u8; buf[254usize]=45u8; buf[255usize]=107u8; buf[256usize]=101u8; buf[257usize]=101u8; buf[258usize]=112u8; buf[259usize]=32u8; buf[260usize]=32u8; buf[261usize]=32u8; buf[262usize]=32u8; buf[263usize]=32u8
    buf[264usize]=32u8; buf[265usize]=32u8; buf[266usize]=32u8; buf[267usize]=107u8; buf[268usize]=101u8; buf[269usize]=101u8; buf[270usize]=112u8; buf[271usize]=32u8; buf[272usize]=105u8; buf[273usize]=110u8; buf[274usize]=112u8; buf[275usize]=117u8
    buf[276usize]=116u8; buf[277usize]=32u8; buf[278usize]=102u8; buf[279usize]=105u8; buf[280usize]=108u8; buf[281usize]=101u8; buf[282usize]=115u8; buf[283usize]=10u8; buf[284usize]=32u8; buf[285usize]=32u8; buf[286usize]=45u8; buf[287usize]=108u8
    buf[288usize]=44u8; buf[289usize]=32u8; buf[290usize]=45u8; buf[291usize]=45u8; buf[292usize]=108u8; buf[293usize]=105u8; buf[294usize]=115u8; buf[295usize]=116u8; buf[296usize]=32u8; buf[297usize]=32u8; buf[298usize]=32u8; buf[299usize]=32u8
    buf[300usize]=32u8; buf[301usize]=32u8; buf[302usize]=32u8; buf[303usize]=32u8; buf[304usize]=108u8; buf[305usize]=105u8; buf[306usize]=115u8; buf[307usize]=116u8; buf[308usize]=32u8; buf[309usize]=99u8; buf[310usize]=111u8; buf[311usize]=109u8
    buf[312usize]=112u8; buf[313usize]=114u8; buf[314usize]=101u8; buf[315usize]=115u8; buf[316usize]=115u8; buf[317usize]=101u8; buf[318usize]=100u8; buf[319usize]=32u8; buf[320usize]=102u8; buf[321usize]=105u8; buf[322usize]=108u8; buf[323usize]=101u8
    buf[324usize]=32u8; buf[325usize]=99u8; buf[326usize]=111u8; buf[327usize]=110u8; buf[328usize]=116u8; buf[329usize]=101u8; buf[330usize]=110u8; buf[331usize]=116u8; buf[332usize]=115u8; buf[333usize]=10u8; buf[334usize]=32u8; buf[335usize]=32u8
    buf[336usize]=45u8; buf[337usize]=113u8; buf[338usize]=44u8; buf[339usize]=32u8; buf[340usize]=45u8; buf[341usize]=45u8; buf[342usize]=113u8; buf[343usize]=117u8; buf[344usize]=105u8; buf[345usize]=101u8; buf[346usize]=116u8; buf[347usize]=32u8
    buf[348usize]=32u8; buf[349usize]=32u8; buf[350usize]=32u8; buf[351usize]=32u8; buf[352usize]=32u8; buf[353usize]=32u8; buf[354usize]=115u8; buf[355usize]=117u8; buf[356usize]=112u8; buf[357usize]=112u8; buf[358usize]=114u8; buf[359usize]=101u8
    buf[360usize]=115u8; buf[361usize]=115u8; buf[362usize]=32u8; buf[363usize]=119u8; buf[364usize]=97u8; buf[365usize]=114u8; buf[366usize]=110u8; buf[367usize]=105u8; buf[368usize]=110u8; buf[369usize]=103u8; buf[370usize]=115u8; buf[371usize]=10u8
    buf[372usize]=32u8; buf[373usize]=32u8; buf[374usize]=45u8; buf[375usize]=114u8; buf[376usize]=44u8; buf[377usize]=32u8; buf[378usize]=45u8; buf[379usize]=45u8; buf[380usize]=114u8; buf[381usize]=101u8; buf[382usize]=99u8; buf[383usize]=117u8
    buf[384usize]=114u8; buf[385usize]=115u8; buf[386usize]=105u8; buf[387usize]=118u8; buf[388usize]=101u8; buf[389usize]=32u8; buf[390usize]=32u8; buf[391usize]=32u8; buf[392usize]=111u8; buf[393usize]=112u8; buf[394usize]=101u8; buf[395usize]=114u8
    buf[396usize]=97u8; buf[397usize]=116u8; buf[398usize]=101u8; buf[399usize]=32u8; buf[400usize]=114u8; buf[401usize]=101u8; buf[402usize]=99u8; buf[403usize]=117u8; buf[404usize]=114u8; buf[405usize]=115u8; buf[406usize]=105u8; buf[407usize]=118u8
    buf[408usize]=101u8; buf[409usize]=108u8; buf[410usize]=121u8; buf[411usize]=32u8; buf[412usize]=111u8; buf[413usize]=110u8; buf[414usize]=32u8; buf[415usize]=100u8; buf[416usize]=105u8; buf[417usize]=114u8; buf[418usize]=101u8; buf[419usize]=99u8
    buf[420usize]=116u8; buf[421usize]=111u8; buf[422usize]=114u8; buf[423usize]=105u8; buf[424usize]=101u8; buf[425usize]=115u8; buf[426usize]=10u8; buf[427usize]=32u8; buf[428usize]=32u8; buf[429usize]=45u8; buf[430usize]=83u8; buf[431usize]=44u8
    buf[432usize]=32u8; buf[433usize]=45u8; buf[434usize]=45u8; buf[435usize]=115u8; buf[436usize]=117u8; buf[437usize]=102u8; buf[438usize]=102u8; buf[439usize]=105u8; buf[440usize]=120u8; buf[441usize]=32u8; buf[442usize]=83u8; buf[443usize]=85u8
    buf[444usize]=70u8; buf[445usize]=32u8; buf[446usize]=32u8; buf[447usize]=117u8; buf[448usize]=115u8; buf[449usize]=101u8; buf[450usize]=32u8; buf[451usize]=115u8; buf[452usize]=117u8; buf[453usize]=102u8; buf[454usize]=102u8; buf[455usize]=105u8
    buf[456usize]=120u8; buf[457usize]=32u8; buf[458usize]=83u8; buf[459usize]=85u8; buf[460usize]=70u8; buf[461usize]=32u8; buf[462usize]=40u8; buf[463usize]=100u8; buf[464usize]=101u8; buf[465usize]=102u8; buf[466usize]=97u8; buf[467usize]=117u8
    buf[468usize]=108u8; buf[469usize]=116u8; buf[470usize]=32u8; buf[471usize]=46u8; buf[472usize]=103u8; buf[473usize]=122u8; buf[474usize]=41u8; buf[475usize]=10u8; buf[476usize]=32u8; buf[477usize]=32u8; buf[478usize]=45u8; buf[479usize]=116u8
    buf[480usize]=44u8; buf[481usize]=32u8; buf[482usize]=45u8; buf[483usize]=45u8; buf[484usize]=116u8; buf[485usize]=101u8; buf[486usize]=115u8; buf[487usize]=116u8; buf[488usize]=32u8; buf[489usize]=32u8; buf[490usize]=32u8; buf[491usize]=32u8
    buf[492usize]=32u8; buf[493usize]=32u8; buf[494usize]=32u8; buf[495usize]=32u8; buf[496usize]=116u8; buf[497usize]=101u8; buf[498usize]=115u8; buf[499usize]=116u8; buf[500usize]=32u8; buf[501usize]=99u8; buf[502usize]=111u8; buf[503usize]=109u8
    buf[504usize]=112u8; buf[505usize]=114u8; buf[506usize]=101u8; buf[507usize]=115u8; buf[508usize]=115u8; buf[509usize]=101u8; buf[510usize]=100u8; buf[511usize]=32u8; buf[512usize]=102u8; buf[513usize]=105u8; buf[514usize]=108u8; buf[515usize]=101u8
    buf[516usize]=32u8; buf[517usize]=105u8; buf[518usize]=110u8; buf[519usize]=116u8; buf[520usize]=101u8; buf[521usize]=103u8; buf[522usize]=114u8; buf[523usize]=105u8; buf[524usize]=116u8; buf[525usize]=121u8; buf[526usize]=10u8; buf[527usize]=32u8
    buf[528usize]=32u8; buf[529usize]=45u8; buf[530usize]=118u8; buf[531usize]=44u8; buf[532usize]=32u8; buf[533usize]=45u8; buf[534usize]=45u8; buf[535usize]=118u8; buf[536usize]=101u8; buf[537usize]=114u8; buf[538usize]=98u8; buf[539usize]=111u8
    buf[540usize]=115u8; buf[541usize]=101u8; buf[542usize]=32u8; buf[543usize]=32u8; buf[544usize]=32u8; buf[545usize]=32u8; buf[546usize]=32u8; buf[547usize]=118u8; buf[548usize]=101u8; buf[549usize]=114u8; buf[550usize]=98u8; buf[551usize]=111u8
    buf[552usize]=115u8; buf[553usize]=101u8; buf[554usize]=32u8; buf[555usize]=109u8; buf[556usize]=111u8; buf[557usize]=100u8; buf[558usize]=101u8; buf[559usize]=10u8; buf[560usize]=32u8; buf[561usize]=32u8; buf[562usize]=45u8; buf[563usize]=49u8
    buf[564usize]=46u8; buf[565usize]=46u8; buf[566usize]=45u8; buf[567usize]=57u8; buf[568usize]=44u8; buf[569usize]=32u8; buf[570usize]=45u8; buf[571usize]=45u8; buf[572usize]=102u8; buf[573usize]=97u8; buf[574usize]=115u8; buf[575usize]=116u8
    buf[576usize]=44u8; buf[577usize]=32u8; buf[578usize]=45u8; buf[579usize]=45u8; buf[580usize]=98u8; buf[581usize]=101u8; buf[582usize]=115u8; buf[583usize]=116u8; buf[584usize]=32u8; buf[585usize]=32u8; buf[586usize]=99u8; buf[587usize]=111u8
    buf[588usize]=109u8; buf[589usize]=112u8; buf[590usize]=114u8; buf[591usize]=101u8; buf[592usize]=115u8; buf[593usize]=115u8; buf[594usize]=105u8; buf[595usize]=111u8; buf[596usize]=110u8; buf[597usize]=32u8; buf[598usize]=115u8; buf[599usize]=112u8
    buf[600usize]=101u8; buf[601usize]=101u8; buf[602usize]=100u8; buf[603usize]=47u8; buf[604usize]=114u8; buf[605usize]=97u8; buf[606usize]=116u8; buf[607usize]=105u8; buf[608usize]=111u8; buf[609usize]=10u8; buf[610usize]=32u8; buf[611usize]=32u8
    buf[612usize]=32u8; buf[613usize]=32u8; buf[614usize]=32u8; buf[615usize]=32u8; buf[616usize]=45u8; buf[617usize]=45u8; buf[618usize]=114u8; buf[619usize]=101u8; buf[620usize]=115u8; buf[621usize]=99u8; buf[622usize]=117u8; buf[623usize]=101u8
    buf[624usize]=32u8; buf[625usize]=32u8; buf[626usize]=32u8; buf[627usize]=32u8; buf[628usize]=32u8; buf[629usize]=32u8; buf[630usize]=115u8; buf[631usize]=97u8; buf[632usize]=108u8; buf[633usize]=118u8; buf[634usize]=97u8; buf[635usize]=103u8
    buf[636usize]=101u8; buf[637usize]=32u8; buf[638usize]=105u8; buf[639usize]=110u8; buf[640usize]=116u8; buf[641usize]=97u8; buf[642usize]=99u8; buf[643usize]=116u8; buf[644usize]=32u8; buf[645usize]=109u8; buf[646usize]=101u8; buf[647usize]=109u8
    buf[648usize]=98u8; buf[649usize]=101u8; buf[650usize]=114u8; buf[651usize]=115u8; buf[652usize]=32u8; buf[653usize]=102u8; buf[654usize]=114u8; buf[655usize]=111u8; buf[656usize]=109u8; buf[657usize]=32u8; buf[658usize]=100u8; buf[659usize]=97u8
    buf[660usize]=109u8; buf[661usize]=97u8; buf[662usize]=103u8; buf[663usize]=101u8; buf[664usize]=100u8; buf[665usize]=32u8; buf[666usize]=46u8; buf[667usize]=103u8; buf[668usize]=122u8; buf[669usize]=32u8; buf[670usize]=102u8; buf[671usize]=105u8
    buf[672usize]=108u8; buf[673usize]=101u8; buf[674usize]=115u8; buf[675usize]=10u8; buf[676usize]=32u8; buf[677usize]=32u8; buf[678usize]=45u8; buf[679usize]=104u8; buf[680usize]=44u8; buf[681usize]=32u8; buf[682usize]=45u8; buf[683usize]=45u8
    buf[684usize]=104u8; buf[685usize]=101u8; buf[686usize]=108u8; buf[687usize]=112u8; buf[688usize]=32u8; buf[689usize]=32u8; buf[690usize]=32u8; buf[691usize]=32u8; buf[692usize]=32u8; buf[693usize]=32u8; buf[694usize]=32u8; buf[695usize]=32u8
    buf[696usize]=100u8; buf[697usize]=105u8; buf[698usize]=115u8; buf[699usize]=112u8; buf[700usize]=108u8; buf[701usize]=97u8; buf[702usize]=121u8; buf[703usize]=32u8; buf[704usize]=116u8; buf[705usize]=104u8; buf[706usize]=105u8; buf[707usize]=115u8
    buf[708usize]=32u8; buf[709usize]=104u8; buf[710usize]=101u8; buf[711usize]=108u8; buf[712usize]=112u8; buf[713usize]=32u8; buf[714usize]=97u8; buf[715usize]=110u8; buf[716usize]=100u8; buf[717usize]=32u8; buf[718usize]=101u8; buf[719usize]=120u8
    buf[720usize]=105u8; buf[721usize]=116u8; buf[722usize]=10u8; buf[723usize]=32u8; buf[724usize]=32u8; buf[725usize]=45u8; buf[726usize]=86u8; buf[727usize]=44u8; buf[728usize]=32u8; buf[729usize]=45u8; buf[730usize]=45u8; buf[731usize]=118u8
    buf[732usize]=101u8; buf[733usize]=114u8; buf[734usize]=115u8; buf[735usize]=105u8; buf[736usize]=111u8; buf[737usize]=110u8; buf[738usize]=32u8; buf[739usize]=32u8; buf[740usize]=32u8; buf[741usize]=32u8; buf[742usize]=32u8; buf[743usize]=111u8
    buf[744usize]=117u8; buf[745usize]=116u8; buf[746usize]=112u8; buf[747usize]=117u8; buf[748usize]=116u8; buf[749usize]=32u8; buf[750usize]=118u8; buf[751usize]=101u8; buf[752usize]=114u8; buf[753usize]=115u8; buf[754usize]=105u8; buf[755usize]=111u8
    buf[756usize]=110u8; buf[757usize]=32u8; buf[758usize]=105u8; buf[759usize]=110u8; buf[760usize]=102u8; buf[761usize]=111u8; buf[762usize]=114u8; buf[763usize]=109u8; buf[764usize]=97u8; buf[765usize]=116u8; buf[766usize]=105u8; buf[767usize]=111u8
    buf[768usize]=110u8; buf[769usize]=32u8; buf[770usize]=97u8; buf[771usize]=110u8; buf[772usize]=100u8; buf[773usize]=32u8; buf[774usize]=101u8; buf[775usize]=120u8; buf[776usize]=105u8; buf[777usize]=116u8; buf[778usize]=10u8
    let _ok: bool = write_all_slice(1, buf, 0usize, 779usize)
  }
}

fn collect_files_recursive(
  path: &[u8],
  plen: usize,
  out_paths: &mut [u8],
  out_offs: &mut [usize],
  out_lens: &mut [usize],
  meta: &mut [usize],
  max_files: usize,
  buf_cap: usize,
  depth: usize
) -> ()
  requires path.len() >= 1usize
  requires meta.len() >= 2usize
  requires out_paths.len() >= buf_cap
  requires out_offs.len() >= max_files
  requires out_lens.len() >= max_files
  requires buf_cap >= 1usize
{
  // meta[0] = count, meta[1] = used bytes in out_paths
  if depth > 32usize || meta[0] >= max_files || plen >= path.len() { return }
  let dp: i64 = dir_open_bytes(&path[0usize..plen])
  if dp <= 0i64 {
    if meta[1] + plen + 1usize <= buf_cap {
      let off: usize = meta[1]
      copy_slice(out_paths, off, path, 0usize, plen)
      out_paths[off + plen] = 0u8
      let idx: usize = meta[0]
      out_offs[idx] = off
      out_lens[idx] = plen
      meta[0] = idx + 1usize
      meta[1] = off + plen + 1usize
    }
    return
  }
  region rr {
    let child_buf: &mut [u8] = alloc<u8>(4096usize) in rr
    let mut ent_name = [0u8; 256]
    let mut ent_nlen = [0usize; 1]
    let mut ent_type = [0u8; 1]
    while true {
      let rc_ent: i32 = dir_next_entry(dp, &mut ent_name, &mut ent_nlen, &mut ent_type)
      if rc_ent <= 0i32 { break }
      let nlen: usize = ent_nlen[0usize]
      let d_type: u8 = ent_type[0usize]
      if nlen == 0usize || nlen > 255usize { continue }
      if nlen == 1usize && ent_name[0usize] == 46u8 { continue }
      if nlen == 2usize && ent_name[0usize] == 46u8 && ent_name[1usize] == 46u8 { continue }
      let need_slash: usize = if plen > 0usize && path[plen - 1usize] == 47u8 { 0usize } else { 1usize }
      let clen: usize = plen + need_slash + nlen
      if clen >= 4095usize { continue }
      copy_slice(child_buf, 0usize, path, 0usize, plen)
      if need_slash == 1usize { child_buf[plen] = 47u8 }
      copy_slice(child_buf, plen + need_slash, &ent_name, 0usize, nlen)
      child_buf[clen] = 0u8
      if d_type == 4u8 {
        collect_files_recursive(child_buf, clen, out_paths, out_offs, out_lens, meta, max_files, buf_cap, depth + 1usize)
      } else if d_type == 8u8 {
        if meta[0] < max_files && meta[1] + clen + 1usize <= buf_cap {
          let off: usize = meta[1]
          copy_slice(out_paths, off, child_buf, 0usize, clen)
          out_paths[off + clen] = 0u8
          let idx: usize = meta[0]
          out_offs[idx] = off
          out_lens[idx] = clen
          meta[0] = idx + 1usize
          meta[1] = off + clen + 1usize
        }
      }
    }
  }
  let _cr: i32 = dir_close(dp)
}

fn main() -> i32 {
  let argc_i64: i64 = cli_arg_count()
  let argc: i32 = if argc_i64 > 0i64 { argc_i64 as i32 } else { 0 }

  let mut mode_decomp: bool = false
  let mut mode_stdout: bool = false
  let mut mode_test: bool = false
  let mut mode_rescue: bool = false
  let mut mode_keep: bool = false
  let mut mode_list: bool = false
  let mut mode_verbose: bool = false
  let mut mode_quiet: bool = false
  let mut mode_force: bool = false
  let mut mode_recursive: bool = false
  let mut mode_name: bool = false
  let mut max_chain: usize = 16usize
  let mut end_opts: bool = false

  region main_r {
    let arg_buf: &mut [u8] = alloc<u8>(4096usize) in main_r
    let suf_buf: &mut [u8] = alloc<u8>(256usize) in main_r
    suf_buf[0] = 46u8; suf_buf[1] = 103u8; suf_buf[2] = 122u8; suf_buf[3] = 0u8
    let mut suf_len: usize = 3usize

    if argc >= 1 {
      let a0_n: i64 = cli_arg_bytes(0usize, arg_buf)
      if a0_n > 0i64 {
        let a0_len: usize = a0_n as usize
        if a0_len >= 6usize &&
           arg_buf[a0_len - 6usize] == 103u8 && arg_buf[a0_len - 5usize] == 117u8 &&
           arg_buf[a0_len - 4usize] == 110u8 && arg_buf[a0_len - 3usize] == 122u8 &&
           arg_buf[a0_len - 2usize] == 105u8 && arg_buf[a0_len - 1usize] == 112u8 {
          mode_decomp = true
        } else if a0_len >= 4usize &&
           arg_buf[a0_len - 4usize] == 122u8 && arg_buf[a0_len - 3usize] == 99u8 &&
           arg_buf[a0_len - 2usize] == 97u8 && arg_buf[a0_len - 1usize] == 116u8 {
          mode_decomp = true
          mode_stdout = true
        }
      }
    }

    let file_indices: &mut [i32] = alloc<i32>(1024usize) in main_r
    let mut n_files: usize = 0usize

    let l_stdout: [u8; 8] = [45u8, 45u8, 115u8, 116u8, 100u8, 111u8, 117u8, 116u8]
    let l_tostdout: [u8; 11] = [45u8, 45u8, 116u8, 111u8, 45u8, 115u8, 116u8, 100u8, 111u8, 117u8, 116u8]
    let l_decomp: [u8; 12] = [45u8, 45u8, 100u8, 101u8, 99u8, 111u8, 109u8, 112u8, 114u8, 101u8, 115u8, 115u8]
    let l_uncomp: [u8; 12] = [45u8, 45u8, 117u8, 110u8, 99u8, 111u8, 109u8, 112u8, 114u8, 101u8, 115u8, 115u8]
    let l_keep: [u8; 6] = [45u8, 45u8, 107u8, 101u8, 101u8, 112u8]
    let l_force: [u8; 7] = [45u8, 45u8, 102u8, 111u8, 114u8, 99u8, 101u8]
    let l_quiet: [u8; 7] = [45u8, 45u8, 113u8, 117u8, 105u8, 101u8, 116u8]
    let l_verbose: [u8; 9] = [45u8, 45u8, 118u8, 101u8, 114u8, 98u8, 111u8, 115u8, 101u8]
    let l_test: [u8; 6] = [45u8, 45u8, 116u8, 101u8, 115u8, 116u8]
    let l_list: [u8; 6] = [45u8, 45u8, 108u8, 105u8, 115u8, 116u8]
    let l_fast: [u8; 6] = [45u8, 45u8, 102u8, 97u8, 115u8, 116u8]
    let l_best: [u8; 6] = [45u8, 45u8, 98u8, 101u8, 115u8, 116u8]
    let l_noname: [u8; 9] = [45u8, 45u8, 110u8, 111u8, 45u8, 110u8, 97u8, 109u8, 101u8]
    let l_name: [u8; 6] = [45u8, 45u8, 110u8, 97u8, 109u8, 101u8]
    let l_rescue: [u8; 8] = [45u8, 45u8, 114u8, 101u8, 115u8, 99u8, 117u8, 101u8]
    let l_suffix: [u8; 8] = [45u8, 45u8, 115u8, 117u8, 102u8, 102u8, 105u8, 120u8]
    let l_recursive: [u8; 11] = [45u8, 45u8, 114u8, 101u8, 99u8, 117u8, 114u8, 115u8, 105u8, 118u8, 101u8]
    let l_help: [u8; 6] = [45u8, 45u8, 104u8, 101u8, 108u8, 112u8]
    let l_version: [u8; 9] = [45u8, 45u8, 118u8, 101u8, 114u8, 115u8, 105u8, 111u8, 110u8]

    let mut i: i32 = 1
    while i < argc {
      let an: i64 = cli_arg_bytes(i as usize, arg_buf)
      let alen: usize = if an > 0i64 { an as usize } else { 0usize }
      if !end_opts && alen >= 2usize && arg_buf[0usize] == 45u8 {
        if arg_buf[1usize] == 45u8 {
          if alen == 2usize {
            end_opts = true
          } else if bytes_match(arg_buf, alen, &l_stdout, 8usize) || bytes_match(arg_buf, alen, &l_tostdout, 11usize) {
            mode_stdout = true
          } else if bytes_match(arg_buf, alen, &l_decomp, 12usize) || bytes_match(arg_buf, alen, &l_uncomp, 12usize) {
            mode_decomp = true
          } else if bytes_match(arg_buf, alen, &l_keep, 6usize) {
            mode_keep = true
          } else if bytes_match(arg_buf, alen, &l_force, 7usize) {
            mode_force = true
          } else if bytes_match(arg_buf, alen, &l_quiet, 7usize) {
            mode_quiet = true
            mode_verbose = false
          } else if bytes_match(arg_buf, alen, &l_verbose, 9usize) {
            mode_verbose = true
            mode_quiet = false
          } else if bytes_match(arg_buf, alen, &l_test, 6usize) {
            mode_test = true; mode_decomp = true; mode_stdout = true
          } else if bytes_match(arg_buf, alen, &l_list, 6usize) {
            mode_list = true; mode_decomp = true; mode_test = true; mode_stdout = true
          } else if bytes_match(arg_buf, alen, &l_fast, 6usize) {
            max_chain = 4usize
          } else if bytes_match(arg_buf, alen, &l_best, 6usize) {
            max_chain = 96usize
          } else if bytes_match(arg_buf, alen, &l_noname, 9usize) {
            mode_name = false
          } else if bytes_match(arg_buf, alen, &l_name, 6usize) {
            mode_name = true
          } else if bytes_match(arg_buf, alen, &l_help, 6usize) {
            write_help()
            return 0
          } else if bytes_match(arg_buf, alen, &l_version, 9usize) {
            write_version()
            return 0
          } else if bytes_match(arg_buf, alen, &l_recursive, 11usize) {
            mode_recursive = true
          } else if bytes_match(arg_buf, alen, &l_rescue, 8usize) {
            mode_rescue = true; mode_decomp = true
          } else if bytes_match(arg_buf, alen, &l_suffix, 8usize) {
            if i + 1 >= argc { write_stderr_err(3); return 1 }
            i += 1
            let sn: i64 = cli_arg_bytes(i as usize, suf_buf)
            if sn < 0i64 || (sn as usize) >= 255usize { write_stderr_err(3); return 1 }
            suf_len = sn as usize
            suf_buf[suf_len] = 0u8
          } else {
            write_stderr_err(3)
            return 1
          }
        } else {
          // Combined short flags, e.g. -dc, -kc, -9c, -tv, -S .tgz
          let mut j: usize = 1usize
          while j < alen {
            let ch: u8 = arg_buf[j]
            if ch == 100u8 { mode_decomp = true }
            else if ch == 99u8 { mode_stdout = true }
            else if ch == 116u8 { mode_test = true; mode_decomp = true; mode_stdout = true }
            else if ch == 107u8 { mode_keep = true }
            else if ch == 108u8 { mode_list = true; mode_decomp = true; mode_test = true; mode_stdout = true }
            else if ch == 102u8 { mode_force = true }
            else if ch == 113u8 { mode_quiet = true; mode_verbose = false }
            else if ch == 118u8 { mode_verbose = true; mode_quiet = false }
            else if ch == 114u8 { mode_recursive = true }
            else if ch == 104u8 { write_help(); return 0 }
            else if ch == 86u8 { write_version(); return 0 }
            else if ch == 110u8 { mode_name = false }
            else if ch == 78u8 { mode_name = true }
            else if ch == 49u8 { max_chain = 4usize }
            else if ch == 50u8 { max_chain = 8usize }
            else if ch == 51u8 { max_chain = 12usize }
            else if ch == 52u8 { max_chain = 16usize }
            else if ch == 53u8 { max_chain = 24usize }
            else if ch == 54u8 { max_chain = 32usize }
            else if ch == 55u8 { max_chain = 48usize }
            else if ch == 56u8 { max_chain = 64usize }
            else if ch == 57u8 { max_chain = 96usize }
            else if ch == 83u8 {
              if j + 1usize < alen {
                let sl: usize = alen - (j + 1usize)
                if sl >= 255usize { write_stderr_err(3); return 1 }
                copy_slice(suf_buf, 0usize, arg_buf, j + 1usize, sl)
                suf_len = sl
                suf_buf[suf_len] = 0u8
                break
              } else {
                if i + 1 >= argc { write_stderr_err(3); return 1 }
                i += 1
                let sn: i64 = cli_arg_bytes(i as usize, suf_buf)
                if sn < 0i64 || (sn as usize) >= 255usize { write_stderr_err(3); return 1 }
                suf_len = sn as usize
                suf_buf[suf_len] = 0u8
                break
              }
            } else {
              write_stderr_err(3)
              return 1
            }
            j += 1usize
          }
        }
      } else {
        if n_files < 1024usize {
          file_indices[n_files] = i
          n_files += 1usize
        }
      }
      i += 1
    }

    let rec_max_files: usize = if mode_recursive { 4096usize } else { 16usize }
    let rec_buf_cap: usize = if mode_recursive { 1048576usize } else { 16usize }
    let rec_paths: &mut [u8] = alloc<u8>(rec_buf_cap) in main_r
    let rec_offs: &mut [usize] = alloc<usize>(rec_max_files) in main_r
    let rec_lens: &mut [usize] = alloc<usize>(rec_max_files) in main_r
    let rec_meta: &mut [usize] = alloc<usize>(2usize) in main_r
    rec_meta[0] = 0usize
    rec_meta[1] = 0usize

    if mode_recursive && n_files > 0usize {
      let mut ri: usize = 0usize
      while ri < n_files {
        let idx: i32 = file_indices[ri]
        let rn: i64 = cli_arg_bytes(idx as usize, arg_buf)
        if rn > 0i64 && (rn as usize) < 4095usize {
          let rlen: usize = rn as usize
          arg_buf[rlen] = 0u8
          if rec_buf_cap >= 1usize {
            collect_files_recursive(arg_buf, rlen, rec_paths, rec_offs, rec_lens, rec_meta, rec_max_files, rec_buf_cap, 0usize)
          }
        }
        ri += 1usize
      }
      n_files = rec_meta[0]
    }

    let mut exit_code: i32 = 0
    let mut use_stdin_only: bool = false
    if n_files == 0usize {
      if mode_recursive { return 0 }
      use_stdin_only = true
      n_files = 1usize
    }

    let in_path_buf: &mut [u8] = alloc<u8>(4096usize) in main_r
    let mut fi: usize = 0usize
    while fi < n_files {
      let mut in_fd: i32 = 0
      let mut in_path_len: usize = 0usize
      let mut is_stdin: bool = use_stdin_only
      in_path_buf[0] = 0u8

      if !is_stdin {
        if mode_recursive {
          let rlen: usize = rec_lens[fi]
          if rlen >= 4095usize {
            write_stderr_err(1)
            exit_code = 1
            fi += 1usize
            continue
          }
          copy_slice(in_path_buf, 0usize, rec_paths, rec_offs[fi], rlen)
          in_path_buf[rlen] = 0u8
          in_path_len = rlen
        } else {
          let idx: i32 = file_indices[fi]
          let pn: i64 = cli_arg_bytes(idx as usize, in_path_buf)
          if pn < 0i64 || (pn as usize) >= 4095usize {
            write_stderr_err(1)
            exit_code = 1
            fi += 1usize
            continue
          }
          in_path_len = pn as usize
          in_path_buf[in_path_len] = 0u8
        }
        if in_path_len == 1usize && in_path_buf[0usize] == 45u8 {
          is_stdin = true
        } else {
          if mode_decomp && !mode_stdout && !mode_test && !mode_list && !mode_rescue {
            if !bytes_ends_with(in_path_buf, in_path_len, suf_buf, suf_len) {
              if mode_recursive {
                fi += 1usize
                continue
              }
              write_stderr_err(4)
              exit_code = 1
              fi += 1usize
              continue
            }
          }
          in_fd = open_ro_buf(in_path_buf)
          if in_fd < 0 {
            write_stderr_err(1)
            exit_code = 1
            fi += 1usize
            continue
          }
        }
      }

      if !mode_decomp {
        let mut out_fd: i32 = 1
        if !mode_stdout && !is_stdin {
          region op_r {
            let out_path: &mut [u8] = alloc<u8>(in_path_len + suf_len + 1usize) in op_r
            copy_slice(out_path, 0usize, in_path_buf, 0usize, in_path_len)
            copy_slice(out_path, in_path_len, suf_buf, 0usize, suf_len)
            out_path[in_path_len + suf_len] = 0u8
            if out_path.len() >= 1usize {
              out_fd = creat_buf(out_path)
            } else {
              out_fd = -1
            }
          }
          if out_fd < 0 {
            if !is_stdin { let _c: i32 = close_fd(in_fd) }
            write_stderr_err(1)
            exit_code = 1
            fi += 1usize
            continue
          }
        }

        let totals: &mut [usize] = alloc<usize>(2usize) in main_r
        let mut h_name_off: usize = 0usize
        let mut h_name_len: usize = 0usize
        let mut h_mtime: u32 = 0u32
        if mode_name && !is_stdin {
          let mut slash: usize = 0usize
          let mut has_sl: bool = false
          let mut si: usize = 0usize
          while si < in_path_len {
            if in_path_buf[si] == 47u8 { slash = si; has_sl = true }
            si += 1usize
          }
          let bstart: usize = if has_sl { slash + 1usize } else { 0usize }
          let blen: usize = in_path_len - bstart
          if blen > 0usize && blen <= 255usize {
            h_name_off = bstart
            h_name_len = blen
          }
          h_mtime = read_file_mtime_u32(in_path_buf)
        }
        let ok: bool = compress_fd_streaming(in_fd, out_fd, max_chain, totals, in_path_buf, h_name_off, h_name_len, h_mtime)
        if !is_stdin { let _c: i32 = close_fd(in_fd) }
        let mut close_rc: i32 = 0
        if out_fd != 1 { close_rc = close_fd(out_fd) }
        if !ok || close_rc != 0 {
          exit_code = 1
          fi += 1usize
          continue
        }
        if out_fd != 1 && !mode_keep && !is_stdin {
          unlink_buf(in_path_buf)
        }
        if mode_verbose && !mode_quiet {
          write_verbose_line(in_path_buf, in_path_len, totals[0], totals[1])
        }
      } else {
        // Streaming sliding-window decompress (single or multi-member gzip) with optional --rescue.
        // Flushes every verified member immediately so multi-member files of any size (> 128 MB)
        // decompress in bounded L2-friendly memory (128 KB input + 128 KB output).
        region dr {
          let in_cap: usize = if mode_rescue { 16777216usize } else { 262144usize } // 256 KB streaming input window
          let out_cap: usize = if mode_rescue { 67108864usize } else { 524288usize } // 512 KB streaming output window
          let in_buf: &mut [u8] = alloc<u8>(in_cap) in dr
          let out_buf: &mut [u8] = alloc<u8>(out_cap) in dr
          let end_pos: &mut [usize] = alloc<usize>(1usize) in dr
          let in_state: &mut [usize] = alloc<usize>(3usize) in dr
          let out_stats: &mut [usize] = alloc<usize>(2usize) in dr
          let out_fd_box: &mut [i32] = alloc<i32>(1usize) in dr
          let opened_box: &mut [i32] = alloc<i32>(1usize) in dr
          out_fd_box[0] = 1
          opened_box[0] = 0

          let mut out_fd: i32 = 1
          let mut opened_out: bool = false
          let mut out_path_buf: &mut [u8] = alloc<u8>(in_path_len + 260usize) in dr
          if in_cap < 1usize || out_cap < 1usize || in_buf.len() < 1usize || out_path_buf.len() < 1usize { return 1 }
          let hdr_mtime_box: &mut [u32] = alloc<u32>(1usize) in dr
          let hdr_name_buf: &mut [u8] = alloc<u8>(260usize) in dr
          let hdr_name_len_box: &mut [usize] = alloc<usize>(1usize) in dr
          let mut parsed_first_meta: bool = false
          let mut saved_mtime: u32 = 0u32
          let mut will_write_file: bool = (!mode_test && !mode_stdout && !is_stdin && bytes_ends_with(in_path_buf, in_path_len, suf_buf, suf_len))
          if will_write_file {
            let out_len: usize = in_path_len - suf_len
            copy_slice(out_path_buf, 0usize, in_path_buf, 0usize, out_len)
            out_path_buf[out_len] = 0u8
          }

          let mut off: usize = 0usize
          let mut in_len: usize = 0usize
          let mut total_in: usize = 0usize
          let mut total_out: usize = 0usize
          let mut rescued_skipped: usize = 0usize
          let mut eof: bool = false
          let mut bad: bool = false
          let mut io_err: bool = false

          while true {
            // Refill sliding window when low and not yet at EOF
            let low_thresh: usize = if mode_rescue { 2097152usize } else { 32768usize }
            if !eof && (in_len - off) < low_thresh {
              if off > 0usize {
                let rem: usize = in_len - off
                if rem > 0usize {
                  let mut m: usize = 0usize
                  while m < rem {
                    in_buf[m] = in_buf[off + m]
                    m += 1usize
                  }
                }
                in_len = rem
                off = 0usize
              }
              while !eof && in_len < in_cap {
                let want: usize = if in_cap - in_len < 131072usize { in_cap - in_len } else { 131072usize }
                let n: i64 = read_fd_at(in_fd, in_buf, in_len, want)
                if n < 0 { io_err = true; break }
                if n == 0 { eof = true; break }
                in_len += n as usize
                total_in += n as usize
              }
              if io_err { break }
            }

            if off >= in_len {
              if eof {
                if total_in == 0usize && !mode_rescue { bad = true }
                break
              }
              continue
            }

            if in_len > in_buf.len() { return 1 }
            let pay_i64: i64 = parse_gzip_header(in_buf, off, in_len)
            if pay_i64 < 0 {
              if !eof && off > 0usize && (in_len - off) < low_thresh {
                // Might be split across window boundary: refill on next loop pass
                let rem: usize = in_len - off
                let mut m: usize = 0usize
                while m < rem { in_buf[m] = in_buf[off + m]; m += 1usize }
                in_len = rem
                off = 0usize
                continue
              }
              if mode_rescue {
                off += 1usize
                rescued_skipped += 1usize
                continue
              }
              bad = true
              break
            }
            let pay: usize = pay_i64 as usize
            if !parsed_first_meta {
              parsed_first_meta = true
              if mode_name && will_write_file && in_len <= in_buf.len() {
                parse_gzip_header_meta(in_buf, off, in_len, hdr_mtime_box, hdr_name_buf, hdr_name_len_box)
                saved_mtime = hdr_mtime_box[0]
                let nlen: usize = hdr_name_len_box[0]
                if nlen > 0usize {
                  let mut dslash: usize = 0usize
                  let mut has_dsl: bool = false
                  let mut di: usize = 0usize
                  while di < in_path_len {
                    if in_path_buf[di] == 47u8 { dslash = di; has_dsl = true }
                    di += 1usize
                  }
                  let prefix_len: usize = if has_dsl { dslash + 1usize } else { 0usize }
                  if prefix_len > 0usize {
                    copy_slice(out_path_buf, 0usize, in_path_buf, 0usize, prefix_len)
                  }
                  let mut nk: usize = 0usize
                  while nk < nlen {
                    out_path_buf[prefix_len + nk] = hdr_name_buf[nk]
                    nk += 1usize
                  }
                  out_path_buf[prefix_len + nlen] = 0u8
                }
              }
            }
            if !mode_rescue {
              in_state[0] = in_len
              in_state[1] = if eof { 1usize } else { 0usize }
              in_state[2] = total_in
              let rc_s: i64 = deflate_inflate_stream(
                in_fd, in_buf, in_cap, pay, in_state,
                out_buf, out_cap, mode_test, will_write_file,
                out_path_buf, out_fd_box, opened_box, end_pos, out_stats
              )
              in_len = in_state[0]
              eof = in_state[1] != 0usize
              total_in = in_state[2]
              out_fd = out_fd_box[0]
              opened_out = opened_box[0] != 0
              if rc_s == -2 { io_err = true; break }
              let ep_s: usize = end_pos[0]
              if rc_s >= 0 && ep_s + 8usize <= in_len && ep_s + 4usize <= in_buf.len() && (ep_s + 4usize) + 4usize <= in_buf.len() {
                let dec_s: usize = out_stats[0]
                let got_crc_s: u32 = out_stats[1] as u32
                let exp_crc_s: u32 = read_le_u32(in_buf, ep_s)
                let exp_sz_s: u32 = read_le_u32(in_buf, ep_s + 4usize)
                if got_crc_s != exp_crc_s || (dec_s as u32) != exp_sz_s {
                  bad = true
                  break
                }
                total_out += dec_s
                off = ep_s + 8usize
                continue
              } else {
                bad = true
                break
              }
            }
            let dec_i64: i64 = if in_len <= in_buf.len() {
              deflate_inflate(in_buf, pay, in_len, out_buf, 0usize, out_cap, end_pos)
            } else { -1 }
            if dec_i64 < 0 || end_pos[0] + 8usize > in_len {
              if !eof && off > 0usize {
                // Member may straddle end of sliding window: shift to 0 and refill
                let rem: usize = in_len - off
                let mut m: usize = 0usize
                while m < rem { in_buf[m] = in_buf[off + m]; m += 1usize }
                in_len = rem
                off = 0usize
                while !eof && in_len < in_cap {
                  let want: usize = if in_cap - in_len < 1048576usize { in_cap - in_len } else { 1048576usize }
                  let n: i64 = read_fd_at(in_fd, in_buf, in_len, want)
                  if n < 0 { io_err = true; break }
                  if n == 0 { eof = true; break }
                  in_len += n as usize
                  total_in += n as usize
                }
                if io_err { break }
                if in_len > in_buf.len() { return 1 }
                // Re-try header/inflate after refill
                let pay2_i64: i64 = parse_gzip_header(in_buf, off, in_len)
                if pay2_i64 >= 0 {
                  let dec2_i64: i64 = deflate_inflate(in_buf, pay2_i64 as usize, in_len, out_buf, 0usize, out_cap, end_pos)
                  let ep2: usize = end_pos[0]
                  if dec2_i64 >= 0 && ep2 + 8usize <= in_len && ep2 + 4usize <= in_buf.len() && (ep2 + 4usize) + 4usize <= in_buf.len() {
                    let dec2: usize = dec2_i64 as usize
                    if dec2 <= out_buf.len() {
                      let exp_crc2: u32 = read_le_u32(in_buf, ep2)
                      let exp_sz2: u32 = read_le_u32(in_buf, ep2 + 4usize)
                      let got_crc2: u32 = crc32_slice(out_buf, 0usize, dec2)
                      if got_crc2 == exp_crc2 && (dec2 as u32) == exp_sz2 {
                        if !mode_test {
                          if will_write_file && !opened_out {
                            out_fd = creat_buf(out_path_buf)
                            if out_fd < 0 { io_err = true; break }
                            opened_out = true
                          }
                          if !write_all_slice(out_fd, out_buf, 0usize, dec2) { io_err = true; break }
                        }
                        total_out += dec2
                        off = ep2 + 8usize
                        continue
                      }
                    }
                  }
                }
              }
              if mode_rescue {
                off += 1usize
                rescued_skipped += 1usize
                continue
              }
              bad = true
              break
            }
            let dec: usize = dec_i64 as usize
            let ep1: usize = end_pos[0]
            let mut crc_ok: bool = false
            if ep1 + 4usize <= in_buf.len() && (ep1 + 4usize) + 4usize <= in_buf.len() && dec <= out_buf.len() {
              let exp_crc: u32 = read_le_u32(in_buf, ep1)
              let exp_sz: u32 = read_le_u32(in_buf, ep1 + 4usize)
              let got_crc: u32 = crc32_slice(out_buf, 0usize, dec)
              crc_ok = (got_crc == exp_crc && (dec as u32) == exp_sz)
            }
            if !crc_ok {
              if mode_rescue {
                off += 1usize
                rescued_skipped += 1usize
                continue
              }
              bad = true
              break
            }
            if !mode_test {
              if will_write_file && !opened_out {
                out_fd = creat_buf(out_path_buf)
                if out_fd < 0 { io_err = true; break }
                opened_out = true
              }
              if !write_all_slice(out_fd, out_buf, 0usize, dec) { io_err = true; break }
            }
            total_out += dec
            off = end_pos[0] + 8usize
          }

          let mut close_rc: i32 = 0
          if !is_stdin { let _c: i32 = close_fd(in_fd) }
          if opened_out { close_rc = close_fd(out_fd) }

          if io_err || close_rc != 0 {
            if opened_out { unlink_buf(out_path_buf) }
            write_stderr_err(1)
            exit_code = 1
            fi += 1usize
            continue
          }

          if bad && !mode_rescue {
            if opened_out { unlink_buf(out_path_buf) }
            write_stderr_err(2)
            exit_code = 1
            fi += 1usize
            continue
          }

          if mode_list && !bad {
            region lr {
              let lbuf: &mut [u8] = alloc<u8>(256usize) in lr
              let mut lp: usize = 0usize
              if fi == 0usize {
                let hdr: &mut [u8] = alloc<u8>(64usize) in lr
                hdr[0]=99u8; hdr[1]=111u8; hdr[2]=109u8; hdr[3]=112u8; hdr[4]=114u8; hdr[5]=101u8; hdr[6]=115u8; hdr[7]=115u8; hdr[8]=101u8; hdr[9]=100u8
                hdr[10]=32u8; hdr[11]=32u8
                hdr[12]=117u8; hdr[13]=110u8; hdr[14]=99u8; hdr[15]=111u8; hdr[16]=109u8; hdr[17]=112u8; hdr[18]=114u8; hdr[19]=101u8; hdr[20]=115u8; hdr[21]=115u8; hdr[22]=101u8; hdr[23]=100u8
                hdr[24]=32u8; hdr[25]=32u8; hdr[26]=114u8; hdr[27]=97u8; hdr[28]=116u8; hdr[29]=105u8; hdr[30]=111u8; hdr[31]=10u8
                let _h: bool = write_all_slice(1, hdr, 0usize, 32usize)
              }
              lp = append_usize(lbuf, lp, total_in)
              lbuf[lp] = 32u8; lp += 1usize; lbuf[lp] = 32u8; lp += 1usize
              lp = append_usize(lbuf, lp, total_out)
              lbuf[lp] = 32u8; lp += 1usize; lbuf[lp] = 32u8; lp += 1usize
              let pct: usize = if total_out == 0usize { 0usize } else if total_in >= total_out { 0usize } else { ((total_out - total_in) * 100usize) / total_out }
              lp = append_usize(lbuf, lp, pct)
              lbuf[lp] = 37u8; lp += 1usize; lbuf[lp] = 10u8; lp += 1usize
              let _l: bool = write_all_slice(1, lbuf, 0usize, lp)
            }
          }

          if opened_out && mode_name && saved_mtime != 0u32 {
            apply_file_mtime(out_path_buf, saved_mtime)
          }
          if opened_out && !mode_keep && !is_stdin && !mode_rescue {
            unlink_buf(in_path_buf)
          }
          if mode_verbose && !mode_quiet && !mode_list {
            write_verbose_line(in_path_buf, in_path_len, total_out, total_in)
          }
          if mode_rescue && rescued_skipped > 0usize {
            // partial rescue still succeeded
          }
        }
      }

      fi += 1usize
    }

    return exit_code
  }
}
