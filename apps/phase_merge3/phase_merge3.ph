// phase_merge3.ph - Pure-Phase Zero-Unsafe 3-Way Merge Engine & Unified Patch Applier
//
// Features:
//   - Myers O((N+M)D) linear-space divide-and-conquer + Patience unique-anchor LIS line diff
//   - Git merge-file / ort-style 3-way merge with conflict markers (<<<<<<< / ======= / >>>>>>>)
//   - --diff3 ancestor mode (|||||||), --ours, --theirs, --union, -L labels, -o atomic output
//   - Identical-both-sides auto-resolution, CRLF preservation, exact trailing-newline handling
//   - Binary / NUL fail-closed detection (rc=2 on stderr, 0 stdout bytes)
//   - Strict multi-hunk unified diff patch applier (apply) with zero-fuzz context check
//     and atomic temp+rename output (never corrupts target on failed hunk)
//   - 1c and 15c (par for) matched-core batch benchmark (bench) + built-in selftest
//
// Zero external dependencies. Zero unsafe. Pure ASCII source.

use std::env::env_is_nonempty;
use std::proc::proc_pid;
use std::fs::{
  open_ro,
  creat_file,
  lseek_fd,
  seek_end,
  read_fd_range,
  write_fd_range,
  close_fd,
  rename_path,
  unlink_path
};

// ============================================================================
// Constants
// ============================================================================

const NONE_U32: u32 = 4294967295u32

const RESOLVE_CONFLICT: u8 = 0u8
const RESOLVE_OURS: u8 = 1u8
const RESOLVE_THEIRS: u8 = 2u8
const RESOLVE_UNION: u8 = 3u8

const FNV_OFFSET: u64 = 14695981039346656037u64
const FNV_PRIME: u64 = 1099511628211u64

const MAX_FILE_BYTES: usize = 268435456usize // 256 MiB per file cap
const MAX_LINES_PER_SIDE: usize = 2000000usize
const MAX_MANIFEST_TRIPLES: usize = 4096usize

// ============================================================================
// 1. Low-Level Byte, SWAR, Formatting, ANSI & POSIX I/O Helpers
// ============================================================================

fn read_u64_le(buf: &[u8], off: usize) -> u64
  requires off + 8usize <= buf.len()
{
  let b0: u64 = buf[off] as u64
  let b1: u64 = (buf[off + 1usize] as u64) << 8u64
  let b2: u64 = (buf[off + 2usize] as u64) << 16u64
  let b3: u64 = (buf[off + 3usize] as u64) << 24u64
  let b4: u64 = (buf[off + 4usize] as u64) << 32u64
  let b5: u64 = (buf[off + 5usize] as u64) << 40u64
  let b6: u64 = (buf[off + 6usize] as u64) << 48u64
  let b7: u64 = (buf[off + 7usize] as u64) << 56u64
  return b0 | b1 | b2 | b3 | b4 | b5 | b6 | b7
}

fn ctz64(x0: u64) -> usize {
  if x0 == 0u64 { return 64usize }
  let mut x: u64 = x0
  let mut n: usize = 0usize
  if (x & 4294967295u64) == 0u64 { n = n + 32usize; x = x >> 32u64 }
  if (x & 65535u64) == 0u64 { n = n + 16usize; x = x >> 16u64 }
  if (x & 255u64) == 0u64 { n = n + 8usize; x = x >> 8u64 }
  if (x & 15u64) == 0u64 { n = n + 4usize; x = x >> 4u64 }
  if (x & 3u64) == 0u64 { n = n + 2usize; x = x >> 2u64 }
  if (x & 1u64) == 0u64 { n = n + 1usize }
  return n
}

const SWAR_LO: u64 = 72340172838076673u64       // 0x0101010101010101
const SWAR_HI: u64 = 9259542123273814144u64     // 0x8080808080808080
const SWAR_NL: u64 = 723401728380766730u64      // 0x0a0a0a0a0a0a0a0a
const HASH_K1: u64 = 11400714785074694791u64    // 0x9e3779b185ebca87
const HASH_K2: u64 = 14029467366897019727u64    // 0xc2b2ae3d27d4eb4f

// Fast 8-byte word hash for internal line interning (NOT used for output digest).
fn hash_line_fast(buf: &[u8], off: usize, len: usize) -> u64 {
  let blen: usize = buf.len()
  if off + len > blen { return HASH_K1 }
  let mut h: u64 = wrapping_mul(len as u64, HASH_K2) ^ HASH_K1
  let mut i: usize = 0usize
  while i + 8usize <= len {
    if (off + i) + 8usize <= buf.len() {
      let w: u64 = read_u64_le(buf, off + i)
      h = (h ^ w) * HASH_K1
      h = h ^ (h >> 31u64)
      i = i + 8usize
    } else {
      break
    }
  }
  while i < len {
    h = wrapping_mul(h ^ (buf[off + i] as u64), FNV_PRIME)
    i = i + 1usize
  }
  return h ^ (h >> 29u64)
}

fn fnv1a_bytes(buf: &[u8], off: usize, len: usize) -> u64 {
  return fnv1a_update(FNV_OFFSET, buf, off, len)
}

fn fnv1a_update(h_in: u64, buf: &[u8], off: usize, len: usize) -> u64 {
  let mut h: u64 = h_in
  let blen: usize = buf.len()
  if off + len > blen {
    let mut i: usize = 0usize
    while i < len && off + i < blen {
      h = wrapping_mul(h ^ (buf[off + i] as u64), FNV_PRIME)
      i = i + 1usize
    }
    return h
  }
  let mut i: usize = 0usize
  let end8: usize = if len >= 8usize { len - 8usize } else { 0usize }
  if len >= 8usize {
    while i <= end8 {
      if (off + i) + 8usize <= buf.len() {
        let w: u64 = read_u64_le(buf, off + i)
        h = wrapping_mul(h ^ (w & 255u64), FNV_PRIME)
        h = wrapping_mul(h ^ ((w >> 8u64) & 255u64), FNV_PRIME)
        h = wrapping_mul(h ^ ((w >> 16u64) & 255u64), FNV_PRIME)
        h = wrapping_mul(h ^ ((w >> 24u64) & 255u64), FNV_PRIME)
        h = wrapping_mul(h ^ ((w >> 32u64) & 255u64), FNV_PRIME)
        h = wrapping_mul(h ^ ((w >> 40u64) & 255u64), FNV_PRIME)
        h = wrapping_mul(h ^ ((w >> 48u64) & 255u64), FNV_PRIME)
        h = wrapping_mul(h ^ (w >> 56u64), FNV_PRIME)
        i = i + 8usize
      } else {
        break
      }
    }
  }
  while i < len {
    h = wrapping_mul(h ^ (buf[off + i] as u64), FNV_PRIME)
    i = i + 1usize
  }
  return h
}

fn fnv1a_update_byte(h: u64, b: u8) -> u64 {
  return wrapping_mul(h ^ (b as u64), FNV_PRIME)
}

fn fnv1a_update_lit(h_in: u64, lit: str) -> u64 {
  let mut h: u64 = h_in
  let n: usize = lit.len()
  let mut i: usize = 0usize
  while i < n {
    h = wrapping_mul(h ^ (str_byte(lit, i) as u64), FNV_PRIME)
    i = i + 1usize
  }
  return h
}

fn bytes_eq(a: &[u8], ao: usize, al: usize, b: &[u8], bo: usize, bl: usize) -> bool {
  if al != bl { return false }
  let alen: usize = a.len()
  let blen: usize = b.len()
  if ao + al > alen || bo + bl > blen { return false }
  let mut i: usize = 0usize
  if al >= 8usize {
    let end8: usize = al - 8usize
    while i <= end8 {
      if (ao + i) + 8usize <= a.len() && (bo + i) + 8usize <= b.len() {
        if read_u64_le(a, ao + i) != read_u64_le(b, bo + i) { return false }
        i = i + 8usize
      } else {
        break
      }
    }
  }
  while i < al {
    if a[ao + i] != b[bo + i] { return false }
    i = i + 1usize
  }
  return true
}

fn slice_eq_lit(buf: &[u8], off: usize, len: usize, lit: str) -> bool {
  if len != lit.len() { return false }
  let blen: usize = buf.len()
  if off + len > blen { return false }
  let mut i: usize = 0usize
  while i < len {
    if buf[off + i] != str_byte(lit, i) { return false }
    i = i + 1usize
  }
  return true
}

fn has_nul_byte(buf: &[u8], off: usize, len: usize) -> bool {
  let blen: usize = buf.len()
  if off + len > blen { return false }
  let mut i: usize = 0usize
  if len >= 8usize {
    let end8: usize = len - 8usize
    while i <= end8 {
      if (off + i) + 8usize <= buf.len() {
        let w: u64 = read_u64_le(buf, off + i)
        if (wrapping_sub(w, SWAR_LO) & (!w) & SWAR_HI) != 0u64 { return true }
        i = i + 8usize
      } else {
        break
      }
    }
  }
  while i < len {
    if buf[off + i] == 0u8 { return true }
    i = i + 1usize
  }
  return false
}

fn write_u64_dec(buf: &mut [u8], off: usize, val: u64) -> usize {
  let blen: usize = buf.len()
  if val == 0u64 {
    if off < blen { buf[off] = 48u8 }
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
    if off + i < blen { buf[off + i] = (48u64 + (v % 10u64)) as u8 }
    v = v / 10u64
  }
  return n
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

fn stdout_slice(src: &[u8], off: usize, len: usize) -> () {
  if len == 0usize || off + len > src.len() { return }
  let _w: i64 = write_stdout_bytes(&src[off..(off + len)])
}

fn stderr_str(s: str) -> () {
  let n: usize = s.len()
  if n == 0usize { return }
  region r {
    let mut b = alloc<u8>(n) in r
    for i in 0usize..n { b[i] = str_byte(s, i) }
    let _w: i64 = write_stderr_bytes(&b[0usize..n])
  }
}

fn stderr_slice(src: &[u8], off: usize, len: usize) -> () {
  if len == 0usize || off + len > src.len() { return }
  let _w: i64 = write_stderr_bytes(&src[off..(off + len)])
}

fn stderr_u64(val: u64) -> () {
  region r {
    let mut b = alloc<u8>(24usize) in r
    let n: usize = write_u64_dec(b, 0usize, val)
    let _w: i64 = write_stderr_bytes(&b[0usize..n])
  }
}

fn stdout_esc(color: bool, seq: str) -> () {
  if !color { return }
  let n: usize = seq.len()
  region r {
    let mut b = alloc<u8>(n + 1usize) in r
    b[0usize] = 27u8
    for i in 0usize..n { b[i + 1usize] = str_byte(seq, i) }
    let _w: i64 = write_stdout_bytes(&b[0usize..(n + 1usize)])
  }
}

fn stdout_u64(val: u64) -> () {
  region r {
    let mut b = alloc<u8>(24usize) in r
    let n: usize = write_u64_dec(b, 0usize, val)
    let _w: i64 = write_stdout_bytes(&b[0usize..n])
  }
}

fn stdout_hex_u64(v: u64) -> () {
  region r {
    let mut b = alloc<u8>(16usize) in r
    for i in 0usize..16usize {
      let shift: u64 = ((15usize - i) * 4usize) as u64
      let nib: u32 = ((v >> shift) & 15u64) as u32
      b[i] = if nib < 10u32 { (48u32 + nib) as u8 } else { (87u32 + nib) as u8 }
    }
    let _w: i64 = write_stdout_bytes(&b[0usize..16usize])
  }
}

fn stdout_fixed2(hundredths: u64) -> () {
  stdout_u64(hundredths / 100u64)
  let frac: u64 = hundredths % 100u64
  region r {
    let mut b = alloc<u8>(3usize) in r
    b[0usize] = 46u8
    b[1usize] = (48u64 + (frac / 10u64)) as u8
    b[2usize] = (48u64 + (frac % 10u64)) as u8
    let _w: i64 = write_stdout_bytes(&b[0usize..3usize])
  }
}

fn has_no_color_env() -> bool {
  env_is_nonempty("NO_COLOR")
}

// Probe file size via open+lseek. Returns -1 on open/seek failure, -2 if too large.
fn file_probe_size(path: &[u8], plen: usize) -> i64 {
  if plen == 0usize || plen > 4095usize || plen > path.len() { return -1i64 }
  let fd: i32 = open_ro(&path[0usize..plen])
  if fd < 0i32 { return -1i64 }
  let sz: i64 = lseek_fd(fd, 0i64, seek_end())
  let _c: i32 = close_fd(fd)
  if sz < 0i64 { return -1i64 }
  if (sz as usize) > MAX_FILE_BYTES { return -2i64 }
  return sz
}

// Read exact `expected` bytes from `path` into `dst[off .. off + expected]`.
// Returns 0 on success, -1 on open/read failure.
fn file_read_exact(path: &[u8], plen: usize, dst: &mut [u8], off: usize, expected: usize) -> i32 {
  if plen == 0usize || plen > 4095usize || plen > path.len() { return -1i32 }
  if off > dst.len() || expected > dst.len() - off { return -1i32 }
  let fd: i32 = open_ro(&path[0usize..plen])
  if fd < 0i32 { return -1i32 }
  let mut got: usize = 0usize
  while got < expected {
    let rem: usize = expected - got
    let idx: usize = off + got
    let n: i64 = read_fd_range(fd, &mut dst[idx..(idx + rem)], rem)
    if n <= 0i64 {
      let _c: i32 = close_fd(fd)
      return -1i32
    }
    got = got + (n as usize)
  }
  let _c: i32 = close_fd(fd)
  return 0i32
}

// Atomic write to `path`: writes to `<path>.tmp.<pid>` then renames over `path`.
// On failure, unlinks temp file and leaves `path` untouched. Returns 0 on success.
fn write_file_atomic(path: &[u8], plen: usize, data: &[u8], dlen: usize) -> i32 {
  if plen == 0usize || plen > 4060usize || plen > path.len() { return -1i32 }
  if dlen > data.len() { return -1i32 }
  region r {
    let mut dst_c = alloc<u8>(4096usize) in r
    let mut tmp_c = alloc<u8>(4096usize) in r
    for i in 0usize..plen {
      dst_c[i] = path[i]
      tmp_c[i] = path[i]
    }
    let mut tp: usize = plen
    let suf: str = ".tmp."
    for i in 0usize..5usize { tmp_c[tp + i] = str_byte(suf, i) }
    tp = tp + 5usize
    let pid_i: i32 = proc_pid()
    let pid_u: u64 = if pid_i < 0i32 { 0u64 } else { pid_i as u64 }
    let dn: usize = write_u64_dec(tmp_c, tp, pid_u)
    tp = tp + dn

    let fd: i32 = creat_file(&tmp_c[0usize..tp], 420i32) // 0644
    if fd < 0i32 { return -1i32 }
    let mut written: usize = 0usize
    while written < dlen {
      let rem: usize = dlen - written
      let w: i64 = write_fd_range(fd, &data[written..(written + rem)], rem)
      if w <= 0i64 {
        let _c: i32 = close_fd(fd)
        let _u: i32 = unlink_path(&tmp_c[0usize..tp])
        return -1i32
      }
      written = written + (w as usize)
    }
    let cr: i32 = close_fd(fd)
    if cr != 0i32 {
      let _u: i32 = unlink_path(&tmp_c[0usize..tp])
      return -1i32
    }
    let rr: i32 = rename_path(&tmp_c[0usize..tp], &dst_c[0usize..plen])
    if rr != 0i32 {
      let _u: i32 = unlink_path(&tmp_c[0usize..tp])
      return -1i32
    }
    return 0i32
  }
}

// ============================================================================
// 2. Line Indexing (SWAR) & Generation-Stamped Open-Addressing Line Interning
// ============================================================================

// Fused 8-byte SWAR pass: returns -1 if any NUL byte (0x00) is present,
// otherwise returns the exact line count in buf[off..off+len).
fn check_nul_and_count_lines(buf: &[u8], off: usize, len: usize) -> i64 {
  if len == 0usize { return 0i64 }
  let blen: usize = buf.len()
  if off + len > blen { return 0i64 }
  let mut n: usize = 0usize
  let mut i: usize = 0usize
  if len >= 8usize {
    let end8: usize = len - 8usize
    while i <= end8 {
      if (off + i) + 8usize <= buf.len() {
        let w: u64 = read_u64_le(buf, off + i)
        if (wrapping_sub(w, SWAR_LO) & (!w) & SWAR_HI) != 0u64 { return -1i64 }
        let x: u64 = w ^ SWAR_NL
        let mut m: u64 = wrapping_sub(x, SWAR_LO) & (!x) & SWAR_HI
        while m != 0u64 {
          n = n + 1usize
          m = m & (m - 1u64)
        }
        i = i + 8usize
      } else {
        break
      }
    }
  }
  while i < len {
    let c: u8 = buf[off + i]
    if c == 0u8 { return -1i64 }
    if c == 10u8 { n = n + 1usize }
    i = i + 1usize
  }
  if buf[off + len - 1usize] != 10u8 {
    n = n + 1usize
  }
  return n as i64
}

fn count_lines(buf: &[u8], off: usize, len: usize) -> usize {
  if len == 0usize { return 0usize }
  let blen: usize = buf.len()
  if off + len > blen { return 0usize }
  let mut n: usize = 0usize
  let mut i: usize = 0usize
  if len >= 8usize {
    let end8: usize = len - 8usize
    while i <= end8 {
      if (off + i) + 8usize <= buf.len() {
        let w: u64 = read_u64_le(buf, off + i)
        let x: u64 = w ^ SWAR_NL
        let mut m: u64 = (wrapping_sub(x, SWAR_LO)) & (!x) & SWAR_HI
        while m != 0u64 {
          n = n + 1usize
          m = m & (m - 1u64)
        }
        i = i + 8usize
      } else {
        break
      }
    }
  }
  while i < len {
    if buf[off + i] == 10u8 { n = n + 1usize }
    i = i + 1usize
  }
  if buf[off + len - 1usize] != 10u8 {
    n = n + 1usize
  }
  return n
}

fn index_lines(
  buf: &[u8], off: usize, len: usize,
  loffs: &mut [u32], llens: &mut [u32]
) -> usize {
  if len == 0usize { return 0usize }
  if off + len > buf.len() { return 0usize }
  let mut idx: usize = 0usize
  let mut start: usize = 0usize
  let mut i: usize = 0usize
  if len >= 8usize {
    let end8: usize = len - 8usize
    while i <= end8 {
      if (off + i) + 8usize <= buf.len() {
        let w: u64 = read_u64_le(buf, off + i)
        let x: u64 = w ^ SWAR_NL
        let mut m: u64 = (wrapping_sub(x, SWAR_LO)) & (!x) & SWAR_HI
        while m != 0u64 {
          let p: usize = i + (ctz64(m) >> 3usize)
          if idx < loffs.len() && idx < llens.len() {
            loffs[idx] = (off + start) as u32
            llens[idx] = ((p + 1usize) - start) as u32
          }
          idx = idx + 1usize
          start = p + 1usize
          m = m & (m - 1u64)
        }
        i = i + 8usize
      } else {
        break
      }
    }
  }
  while i < len {
    let bi: usize = off + i
    if bi < buf.len() && buf[bi] == 10u8 {
      if idx < loffs.len() && idx < llens.len() {
        loffs[idx] = (off + start) as u32
        llens[idx] = ((i + 1usize) - start) as u32
      }
      idx = idx + 1usize
      start = i + 1usize
    }
    i = i + 1usize
  }
  if start < len {
    if idx < loffs.len() && idx < llens.len() {
      loffs[idx] = (off + start) as u32
      llens[idx] = (len - start) as u32
    }
    idx = idx + 1usize
  }
  return idx
}

// Compute 3-way line-aligned common prefix byte length across base/ours/theirs.
fn common_prefix_lines_3way(
  slab: &[u8],
  b_off: usize, b_len: usize,
  o_off: usize, o_len: usize,
  t_off: usize, t_len: usize
) -> usize {
  let slen: usize = slab.len()
  let mut min_l: usize = b_len
  if o_len < min_l { min_l = o_len }
  if t_len < min_l { min_l = t_len }
  if min_l == 0usize { return 0usize }
  if b_off + min_l > slen || o_off + min_l > slen || t_off + min_l > slen { return 0usize }
  let mut p: usize = 0usize
  let mut last_nl_end: usize = 0usize
  if min_l >= 8usize {
    let end8: usize = min_l - 8usize
    while p <= end8 {
      if (b_off + p) + 8usize <= slab.len() && (o_off + p) + 8usize <= slab.len() && (t_off + p) + 8usize <= slab.len() {
        let wb: u64 = read_u64_le(slab, b_off + p)
        let wo: u64 = read_u64_le(slab, o_off + p)
        let wt: u64 = read_u64_le(slab, t_off + p)
        let diff: u64 = (wb ^ wo) | (wb ^ wt)
        if diff != 0u64 {
          let adv: usize = (ctz64(diff) & 63usize) >> 3usize
          p = p + adv
          break
        }
        let x: u64 = wb ^ SWAR_NL
        let m: u64 = wrapping_sub(x, SWAR_LO) & (!x) & SWAR_HI
        if m != 0u64 {
          // Track the end of the latest newline in this matching 8-byte word.
          let mut mm: u64 = m
          while mm != 0u64 {
            let np: usize = p + (ctz64(mm) >> 3usize) + 1usize
            last_nl_end = np
            mm = mm & (mm - 1u64)
          }
        }
        p = p + 8usize
      } else {
        break
      }
    }
  }
  while p < min_l {
    let c: u8 = slab[b_off + p]
    if c != slab[o_off + p] || c != slab[t_off + p] { break }
    p = p + 1usize
    if c == 10u8 { last_nl_end = p }
  }
  if p == b_len && p == o_len && p == t_len { return p }
  return last_nl_end
}

// Compute 3-way line-aligned common suffix byte length after `pref` is skipped.
fn common_suffix_lines_3way(
  slab: &[u8],
  b_off: usize, b_len: usize,
  o_off: usize, o_len: usize,
  t_off: usize, t_len: usize,
  pref: usize
) -> usize {
  let slen: usize = slab.len()
  if b_len <= pref || o_len <= pref || t_len <= pref { return 0usize }
  let br: usize = b_len - pref
  let or: usize = o_len - pref
  let tr: usize = t_len - pref
  let mut max_s: usize = br
  if or < max_s { max_s = or }
  if tr < max_s { max_s = tr }
  if max_s == 0usize { return 0usize }
  let be: usize = b_off + b_len
  let oe: usize = o_off + o_len
  let te: usize = t_off + t_len
  if be > slen || oe > slen || te > slen { return 0usize }
  let mut s: usize = 0usize
  while s + 8usize <= max_s {
    if (be - s - 8usize) + 8usize <= slab.len() && (oe - s - 8usize) + 8usize <= slab.len() && (te - s - 8usize) + 8usize <= slab.len() {
      let wb: u64 = read_u64_le(slab, be - s - 8usize)
      let wo: u64 = read_u64_le(slab, oe - s - 8usize)
      let wt: u64 = read_u64_le(slab, te - s - 8usize)
      if wb != wo || wb != wt { break }
      s = s + 8usize
    } else {
      break
    }
  }
  while s < max_s {
    let bi: usize = be - 1usize - s
    let oi: usize = oe - 1usize - s
    let ti: usize = te - 1usize - s
    if bi < slab.len() && oi < slab.len() && ti < slab.len() {
      let c: u8 = slab[bi]
      if c != slab[oi] || c != slab[ti] { break }
      s = s + 1usize
    } else {
      break
    }
  }
  if s == 0usize { return 0usize }
  // Advance inward past any partial first line of the suffix so it starts right after '\n'.
  // If the suffix already starts right after '\n' in all three files, keep it as-is.
  if pref > 0usize || s < br {
    let mut b_prev_ok: bool = (b_len - s) == 0usize
    if !b_prev_ok {
      if be > s {
        let bp: usize = be - s - 1usize
        if bp < slab.len() { if slab[bp] == 10u8 { b_prev_ok = true } }
      }
    }
    let mut o_prev_ok: bool = (o_len - s) == 0usize
    if !o_prev_ok {
      if oe > s {
        let op: usize = oe - s - 1usize
        if op < slab.len() { if slab[op] == 10u8 { o_prev_ok = true } }
      }
    }
    let mut t_prev_ok: bool = (t_len - s) == 0usize
    if !t_prev_ok {
      if te > s {
        let tp: usize = te - s - 1usize
        if tp < slab.len() { if slab[tp] == 10u8 { t_prev_ok = true } }
      }
    }
    if !(b_prev_ok && o_prev_ok && t_prev_ok) {
      let mut drop: usize = 0usize
      while drop < s {
        let di: usize = (be - s) + drop
        if di < slab.len() {
          if slab[di] == 10u8 { break }
          drop = drop + 1usize
        } else {
          break
        }
      }
      if drop < s {
        s = s - (drop + 1usize)
      } else {
        s = 0usize
      }
    }
  }
  return s
}

fn has_crlf_line(buf: &[u8], loffs: &[u32], llens: &[u32], nlines: usize) -> bool {
  let mut i: usize = 0usize
  while i < nlines && i < loffs.len() && i < llens.len() {
    let l: usize = llens[i] as usize
    if l >= 2usize {
      let o: usize = loffs[i] as usize
      let end: usize = o + l
      if end <= buf.len() {
        let p2: usize = end - 2usize
        let p1: usize = end - 1usize
        if p2 < buf.len() {
          if p1 < buf.len() {
            if buf[p2] == 13u8 && buf[p1] == 10u8 {
              return true
            }
          }
        }
      }
    }
    i = i + 1usize
  }
  return false
}

fn next_pow2(v: usize) -> usize {
  let mut p: usize = 16usize
  while p < v && p < 67108864usize {
    p = p * 2usize
  }
  return p
}

// Intern a single line slice from `slab` into a 16-byte packed, generation-stamped
// open-addressing table (4 x u32 per slot: [off, len, id, gen]) for 1-cache-line probes.
fn intern_line_packed(
  slab: &[u8], off: u32, len: u32, h: u64,
  ht: &mut [u32],
  cur_gen: u32, ht_mask: usize, next_id: &mut [u32]
) -> u32 {
  if next_id.len() < 1usize { return NONE_U32 }
  let mut slot: usize = (h as usize) & ht_mask
  let mut probes: usize = 0usize
  let cap: usize = ht_mask + 1usize
  while probes < cap {
    let sb: usize = slot * 4usize
    if sb + 3usize < ht.len() {
      if ht[sb + 3usize] != cur_gen {
        let nid: u32 = next_id[0usize]
        next_id[0usize] = nid + 1u32
        ht[sb] = off
        ht[sb + 1usize] = len
        ht[sb + 2usize] = nid
        ht[sb + 3usize] = cur_gen
        return nid
      }
      if ht[sb + 1usize] == len {
        if bytes_eq(slab, ht[sb] as usize, len as usize, slab, off as usize, len as usize) {
          return ht[sb + 2usize]
        }
      }
      slot = (slot + 1usize) & ht_mask
      probes = probes + 1usize
    } else {
      return NONE_U32
    }
  }
  return NONE_U32
}

fn intern_all_lines_packed(
  slab: &[u8],
  b_off: &[u32], b_len: &[u32], nb: usize, b_ids: &mut [u32],
  o_off: &[u32], o_len: &[u32], no: usize, o_ids: &mut [u32],
  t_off: &[u32], t_len: &[u32], nt: usize, t_ids: &mut [u32],
  ht: &mut [u32],
  cur_gen: u32, ht_cap: usize
) -> usize
  requires b_off.len() >= nb && b_len.len() >= nb && b_ids.len() >= nb && o_off.len() >= no && o_len.len() >= no && o_ids.len() >= no && t_off.len() >= nt && t_len.len() >= nt && t_ids.len() >= nt
{
  let ht_mask: usize = ht_cap - 1usize
  let mut next_id_arr = [0u32]
  for i in 0usize..nb {
    let bo: u32 = b_off[i]
    let bl: u32 = b_len[i]
    let h: u64 = hash_line_fast(slab, bo as usize, bl as usize)
    b_ids[i] = intern_line_packed(slab, bo, bl, h, ht, cur_gen, ht_mask, &mut next_id_arr)
  }
  // Aligned-line bypass: when ours[i] == base[i], reuse b_ids[i] without probing the hash table.
  let mut b_cur_o: usize = 0usize
  for i in 0usize..no {
    let oo: u32 = o_off[i]
    let ol: u32 = o_len[i]
    let mut hit_o: bool = false
    if b_cur_o < nb && b_cur_o < b_len.len() && b_cur_o < b_off.len() && b_cur_o < b_ids.len() {
      if b_len[b_cur_o] == ol && bytes_eq(slab, oo as usize, ol as usize, slab, b_off[b_cur_o] as usize, ol as usize) {
        o_ids[i] = b_ids[b_cur_o]
        b_cur_o = b_cur_o + 1usize
        hit_o = true
      }
    }
    if !hit_o {
      let b1: usize = b_cur_o + 1usize
      if b1 < nb && b1 < b_len.len() && b1 < b_off.len() && b1 < b_ids.len() {
        if b_len[b1] == ol && bytes_eq(slab, oo as usize, ol as usize, slab, b_off[b1] as usize, ol as usize) {
          o_ids[i] = b_ids[b1]
          b_cur_o = b_cur_o + 2usize
          hit_o = true
        }
      }
    }
    if !hit_o {
      let h: u64 = hash_line_fast(slab, oo as usize, ol as usize)
      o_ids[i] = intern_line_packed(slab, oo, ol, h, ht, cur_gen, ht_mask, &mut next_id_arr)
      if b_cur_o < nb { b_cur_o = b_cur_o + 1usize }
    }
  }
  let mut b_cur_t: usize = 0usize
  for i in 0usize..nt {
    let to: u32 = t_off[i]
    let tl: u32 = t_len[i]
    let mut hit_t: bool = false
    if b_cur_t < nb && b_cur_t < b_len.len() && b_cur_t < b_off.len() && b_cur_t < b_ids.len() {
      if b_len[b_cur_t] == tl && bytes_eq(slab, to as usize, tl as usize, slab, b_off[b_cur_t] as usize, tl as usize) {
        t_ids[i] = b_ids[b_cur_t]
        b_cur_t = b_cur_t + 1usize
        hit_t = true
      }
    }
    if !hit_t {
      let b1: usize = b_cur_t + 1usize
      if b1 < nb && b1 < b_len.len() && b1 < b_off.len() && b1 < b_ids.len() {
        if b_len[b1] == tl && bytes_eq(slab, to as usize, tl as usize, slab, b_off[b1] as usize, tl as usize) {
          t_ids[i] = b_ids[b1]
          b_cur_t = b_cur_t + 2usize
          hit_t = true
        }
      }
    }
    if !hit_t {
      let h: u64 = hash_line_fast(slab, to as usize, tl as usize)
      t_ids[i] = intern_line_packed(slab, to, tl, h, ht, cur_gen, ht_mask, &mut next_id_arr)
      if b_cur_t < nb { b_cur_t = b_cur_t + 1usize }
    }
  }
  return next_id_arr[0usize] as usize
}

// ============================================================================
// 3. Patience Unique-Anchor LIS + Myers O((N+M)D) Linear-Space Line Diff
// ============================================================================

// Myers 1986 Section 4b middle-snake finder on a[a0..a0+n) vs b[b0..b0+m).
// Writes (x_start, y_start, x_end, y_end) relative to (a0, b0) into out[0..4].
// Returns edit distance D (>= 0).
fn myers_middle_snake(
  a: &[u32], a0: usize, n: usize,
  b: &[u32], b0: usize, m: usize,
  vf: &mut [i32], vb: &mut [i32],
  out: &mut [usize]
) -> usize {
  if out.len() < 4usize { return n + m }
  let max_d: usize = (n + m + 1usize) / 2usize
  let v_off: usize = max_d + 1usize
  let delta: i64 = (n as i64) - (m as i64)
  let odd: bool = (delta & 1i64) != 0i64

  if v_off + 1usize < vf.len() && v_off + 1usize < vb.len() {
    vf[v_off + 1usize] = 0i32
    vb[v_off + 1usize] = 0i32
  }

  let mut d: usize = 0usize
  while d <= max_d {
    let di: i64 = d as i64
    // Forward search
    let mut k: i64 = -di
    while k <= di {
      let idx: usize = ((k + (v_off as i64)) as usize)
      let mut x: i64 = 0i64
      if idx > 0usize && idx + 1usize < vf.len() {
        let vp: i32 = vf[idx - 1usize]
        let vn: i32 = vf[idx + 1usize]
        if k == -di || (k != di && vp < vn) {
          x = vn as i64
        } else {
          x = (vp as i64) + 1i64
        }
      }
      let mut y: i64 = x - k
      let x0: i64 = x
      let y0: i64 = y
      while x < (n as i64) && y < (m as i64) && x >= 0i64 && y >= 0i64 {
        let ax: usize = a0 + (x as usize)
        let by: usize = b0 + (y as usize)
        if ax < a.len() && by < b.len() {
          if a[ax] == b[by] {
            x = x + 1i64
            y = y + 1i64
          } else {
            break
          }
        } else {
          break
        }
      }
      if idx < vf.len() { vf[idx] = x as i32 }
      if odd {
        let rk: i64 = delta - k
        if rk >= -(di - 1i64) && rk <= (di - 1i64) {
          let ridx: usize = ((rk + (v_off as i64)) as usize)
          if ridx < vb.len() {
            let bx: i64 = (n as i64) - (vb[ridx] as i64)
            if x >= bx {
              out[0usize] = x0 as usize
              out[1usize] = y0 as usize
              out[2usize] = x as usize
              out[3usize] = y as usize
              return 2usize * d - 1usize
            }
          }
        }
      }
      k = k + 2i64
    }

    // Backward search
    let mut rk: i64 = -di
    while rk <= di {
      let ridx: usize = ((rk + (v_off as i64)) as usize)
      let mut u: i64 = 0i64
      if ridx > 0usize && ridx + 1usize < vb.len() {
        let vp: i32 = vb[ridx - 1usize]
        let vn: i32 = vb[ridx + 1usize]
        if rk == -di || (rk != di && vp < vn) {
          u = vn as i64
        } else {
          u = (vp as i64) + 1i64
        }
      }
      let mut v: i64 = u - rk
      let u0: i64 = u
      let v0: i64 = v
      while u < (n as i64) && v < (m as i64) && u >= 0i64 && v >= 0i64 {
        let ax: usize = a0 + (n - 1usize - (u as usize))
        let by: usize = b0 + (m - 1usize - (v as usize))
        if ax < a.len() && by < b.len() {
          if a[ax] == b[by] {
            u = u + 1i64
            v = v + 1i64
          } else {
            break
          }
        } else {
          break
        }
      }
      if ridx < vb.len() { vb[ridx] = u as i32 }
      if !odd {
        let fk: i64 = delta - rk
        if fk >= -di && fk <= di {
          let fidx: usize = ((fk + (v_off as i64)) as usize)
          if fidx < vf.len() {
            let fx: i64 = vf[fidx] as i64
            let bx: i64 = (n as i64) - u
            if fx >= bx {
              out[0usize] = ((n as i64) - u) as usize
              out[1usize] = ((m as i64) - v) as usize
              out[2usize] = ((n as i64) - u0) as usize
              out[3usize] = ((m as i64) - v0) as usize
              return 2usize * d
            }
          }
        }
      }
      rk = rk + 2i64
    }

    d = d + 1usize
  }
  out[0usize] = 0usize
  out[1usize] = 0usize
  out[2usize] = 0usize
  out[3usize] = 0usize
  return n + m
}

// Iterative Myers divide-and-conquer filling match_a[i] = matched b-index (or NONE_U32).
fn myers_diff_range(
  a: &[u32], a_start: usize, a_end: usize,
  b: &[u32], b_start: usize, b_end: usize,
  match_a: &mut [u32],
  vf: &mut [i32], vb: &mut [i32],
  stk: &mut [u32]
) -> () {
  if stk.len() < 4usize { return }
  let stk_cap: usize = stk.len() / 4usize
  if stk_cap == 0usize { return }
  let mut sp: usize = 0usize
  stk[0usize] = a_start as u32
  stk[1usize] = a_end as u32
  stk[2usize] = b_start as u32
  stk[3usize] = b_end as u32
  sp = 1usize

  let mut snake = [0usize, 0usize, 0usize, 0usize]
  while sp > 0usize {
    sp = sp - 1usize
    let sp4: usize = sp * 4usize
    if sp4 + 3usize < stk.len() {
      let mut a0: usize = stk[sp4] as usize
      let mut a1: usize = stk[sp4 + 1usize] as usize
      let mut b0: usize = stk[sp4 + 2usize] as usize
      let mut b1: usize = stk[sp4 + 3usize] as usize

      // Trim common prefix
      while a0 < a1 && b0 < b1 {
        if a0 < a.len() && b0 < b.len() {
          if a[a0] != b[b0] { break }
          if a0 < match_a.len() { match_a[a0] = b0 as u32 }
          a0 = a0 + 1usize
          b0 = b0 + 1usize
        } else {
          break
        }
      }
      // Trim common suffix
      while a0 < a1 && b0 < b1 {
        let ax: usize = a1 - 1usize
        let bx: usize = b1 - 1usize
        if ax < a.len() && bx < b.len() {
          if a[ax] != b[bx] { break }
          a1 = ax
          b1 = bx
          if a1 < match_a.len() { match_a[a1] = b1 as u32 }
        } else {
          break
        }
      }

      let n: usize = a1 - a0
      let m: usize = b1 - b0
      if n == 0usize || m == 0usize { continue }

      let d: usize = myers_middle_snake(a, a0, n, b, b0, m, vf, vb, &mut snake)
      let sx: usize = snake[0usize]
      let sy: usize = snake[1usize]
      let ex: usize = snake[2usize]
      let ey: usize = snake[3usize]

      // Record diagonal matches on the middle snake
      let mut k: usize = 0usize
      let slen: usize = if ex >= sx { ex - sx } else { 0usize }
      while k < slen {
        let ai: usize = a0 + sx + k
        let bi: usize = b0 + sy + k
        if ai < match_a.len() { match_a[ai] = bi as u32 }
        k = k + 1usize
      }

      if d > 1usize {
        // Push right half then left half
        let ra0: usize = a0 + ex
        let rb0: usize = b0 + ey
        let spw: usize = sp * 4usize
        if ra0 < a1 && rb0 < b1 && spw + 3usize < stk.len() {
          stk[spw] = ra0 as u32
          stk[spw + 1usize] = a1 as u32
          stk[spw + 2usize] = rb0 as u32
          stk[spw + 3usize] = b1 as u32
          sp = sp + 1usize
        }
        let la1: usize = a0 + sx
        let lb1: usize = b0 + sy
        let spw2: usize = sp * 4usize
        if a0 < la1 && b0 < lb1 && spw2 + 3usize < stk.len() {
          stk[spw2] = a0 as u32
          stk[spw2 + 1usize] = la1 as u32
          stk[spw2 + 2usize] = b0 as u32
          stk[spw2 + 3usize] = lb1 as u32
          sp = sp + 1usize
        }
      }
    } else {
      return
    }
  }
}

// Patience unique-anchor LIS + Myers diff on a[0..n) vs b[0..m).
// Writes match_a[0..n) with matched b-index or NONE_U32.
fn patience_myers_diff(
  a: &[u32], n: usize,
  b: &[u32], m: usize,
  num_ids: usize,
  match_a: &mut [u32],
  cnt_a: &mut [u32], cnt_b: &mut [u32],
  pos_a: &mut [u32], pos_b: &mut [u32],
  cand_a: &mut [u32], cand_b: &mut [u32],
  lis_tails: &mut [u32], lis_idx: &mut [u32], lis_prev: &mut [u32],
  anc_a: &mut [u32], anc_b: &mut [u32],
  vf: &mut [i32], vb: &mut [i32], stk: &mut [u32]
) -> () {
  if a.len() < n || b.len() < m || match_a.len() < n { return }
  if cnt_a.len() < num_ids || cnt_b.len() < num_ids || pos_b.len() < num_ids { return }
  if cand_a.len() < n || cand_b.len() < n { return }
  if lis_tails.len() < n || lis_idx.len() < n || lis_prev.len() < n { return }
  if anc_a.len() < n || anc_b.len() < n { return }
  if stk.len() < 4usize { return }
  for i in 0usize..n {
    match_a[i] = NONE_U32
  }
  if n == 0usize || m == 0usize { return }

  // 1. Trim common prefix and suffix
  let mut a0: usize = 0usize
  let mut b0: usize = 0usize
  let mut a1: usize = n
  let mut b1: usize = m
  while a0 < a1 && b0 < b1 {
    if a0 < a.len() && b0 < b.len() && a0 < match_a.len() {
      if a[a0] != b[b0] { break }
      match_a[a0] = b0 as u32
      a0 = a0 + 1usize
      b0 = b0 + 1usize
    } else {
      break
    }
  }
  while a0 < a1 && b0 < b1 {
    let ax: usize = a1 - 1usize
    let bx: usize = b1 - 1usize
    if ax < a.len() && bx < b.len() && ax < match_a.len() {
      if a[ax] != b[bx] { break }
      a1 = ax
      b1 = bx
      match_a[a1] = b1 as u32
    } else {
      break
    }
  }
  if a0 >= a1 || b0 >= b1 { return }

  // 2. Patience unique-anchor pass on [a0..a1) vs [b0..b1)
  for i in 0usize..num_ids {
    cnt_a[i] = 0u32
    cnt_b[i] = 0u32
  }
  let mut i: usize = a0
  while i < a1 {
    if i < n {
      let id: usize = a[i] as usize
      if id < num_ids {
        let ca: u32 = cnt_a[id]
        if ca < 2u32 { cnt_a[id] = ca + 1u32 }
      }
    }
    i = i + 1usize
  }
  let _pa_len: usize = pos_a.len()
  let mut j: usize = b0
  while j < b1 {
    if j < m {
      let id: usize = b[j] as usize
      if id < num_ids {
        let cb: u32 = cnt_b[id]
        if cb < 2u32 { cnt_b[id] = cb + 1u32 }
        pos_b[id] = j as u32
      }
    }
    j = j + 1usize
  }

  // Collect unique-unique pairs in order of a-position
  let mut nc: usize = 0usize
  i = a0
  while i < a1 {
    if i < n && nc < n {
      let id: usize = a[i] as usize
      if id < num_ids && cnt_a[id] == 1u32 && cnt_b[id] == 1u32 {
        cand_a[nc] = i as u32
        cand_b[nc] = pos_b[id]
        nc = nc + 1usize
      }
    }
    i = i + 1usize
  }

  if nc == 0usize {
    myers_diff_range(a, a0, a1, b, b0, b1, match_a, vf, vb, stk)
    return
  }

  // 3. O(K) fast-path / O(K log K) Patience LIS on cand_b[0..nc)
  let mut lis_len: usize = 0usize
  for ci in 0usize..nc {
    let mut bv: u32 = 0u32
    if ci < cand_b.len() { bv = cand_b[ci] }
    let mut lo: usize = 0usize
    let mut append_tail: bool = lis_len == 0usize
    if lis_len > 0usize {
      let last_l: usize = lis_len - 1usize
      if last_l < lis_tails.len() {
        if bv > lis_tails[last_l] { append_tail = true }
      }
    }
    if append_tail {
      lo = lis_len
    } else {
      let mut hi: usize = lis_len
      while lo < hi {
        let mid: usize = lo + (hi - lo) / 2usize
        if mid < lis_tails.len() {
          if lis_tails[mid] < bv {
            lo = mid + 1usize
          } else {
            hi = mid
          }
        } else {
          break
        }
      }
    }
    if lo < lis_tails.len() && lo < lis_idx.len() && ci < lis_prev.len() {
      lis_tails[lo] = bv
      lis_idx[lo] = ci as u32
      if lo > 0usize {
        let pm: usize = lo - 1usize
        if pm < lis_idx.len() {
          lis_prev[ci] = lis_idx[pm]
        } else {
          lis_prev[ci] = NONE_U32
        }
      } else {
        lis_prev[ci] = NONE_U32
      }
    }
    if lo == lis_len { lis_len = lis_len + 1usize }
  }

  // Reconstruct anchors into anc_a[0..lis_len], anc_b[0..lis_len]
  let mut cur: u32 = NONE_U32
  if lis_len > 0usize {
    let last_i: usize = lis_len - 1usize
    if last_i < lis_idx.len() { cur = lis_idx[last_i] }
  }
  let mut ai_pos: usize = lis_len
  while cur != NONE_U32 && ai_pos > 0usize {
    ai_pos = ai_pos - 1usize
    let cidx: usize = cur as usize
    if ai_pos < n && cidx < n {
      anc_a[ai_pos] = cand_a[cidx]
      anc_b[ai_pos] = cand_b[cidx]
      cur = lis_prev[cidx]
    } else {
      cur = NONE_U32
    }
  }

  // 4. Fill gaps between consecutive anchors with Myers O((N+M)D)
  let mut prev_a: usize = a0
  let mut prev_b: usize = b0
  for k in 0usize..lis_len {
    if k < n {
      let pa: usize = anc_a[k] as usize
      let pb: usize = anc_b[k] as usize
      if prev_a < pa && prev_b < pb {
        myers_diff_range(a, prev_a, pa, b, prev_b, pb, match_a, vf, vb, stk)
      }
      if pa < n { match_a[pa] = pb as u32 }
      prev_a = pa + 1usize
      prev_b = pb + 1usize
    }
  }
  if prev_a < a1 && prev_b < b1 {
    myers_diff_range(a, prev_a, a1, b, prev_b, b1, match_a, vf, vb, stk)
  }
}

// ============================================================================
// 4. 3-Way Merge Engine (Git merge-file / ort-style Synchronization)
// ============================================================================

// Convert match_a[0..nb) into edit hunks (b0, b1, s0, s1) where base[b0..b1) -> side[s0..s1).
fn build_hunks(
  match_a: &[u32], nb: usize, ns: usize,
  hb0: &mut [u32], hb1: &mut [u32], hs0: &mut [u32], hs1: &mut [u32]
) -> usize
  requires match_a.len() >= nb
{
  let mut nh: usize = 0usize
  let mut bi: usize = 0usize
  let mut si: usize = 0usize
  while bi < nb {
    let m: u32 = match_a[bi]
    if m == NONE_U32 {
      let b_start: usize = bi
      let s_start: usize = si
      while bi < nb {
        if match_a[bi] != NONE_U32 { break }
        bi = bi + 1usize
      }
      let s_end: usize = if bi < nb { match_a[bi] as usize } else { ns }
      if nh < hb0.len() && nh < hb1.len() && nh < hs0.len() && nh < hs1.len() {
        hb0[nh] = b_start as u32
        hb1[nh] = bi as u32
        hs0[nh] = s_start as u32
        hs1[nh] = s_end as u32
        nh = nh + 1usize
      }
      si = s_end
    } else {
      let m_u: usize = m as usize
      if m_u > si {
        // Pure insertion before base[bi]
        if nh < hb0.len() && nh < hb1.len() && nh < hs0.len() && nh < hs1.len() {
          hb0[nh] = bi as u32
          hb1[nh] = bi as u32
          hs0[nh] = si as u32
          hs1[nh] = m_u as u32
          nh = nh + 1usize
        }
      }
      bi = bi + 1usize
      si = m_u + 1usize
    }
  }
  if si < ns {
    // Trailing pure insertion after base[nb - 1]
    if nh < hb0.len() && nh < hb1.len() && nh < hs0.len() && nh < hs1.len() {
      hb0[nh] = nb as u32
      hb1[nh] = nb as u32
      hs0[nh] = si as u32
      hs1[nh] = ns as u32
      nh = nh + 1usize
    }
  }
  return nh
}

// Sink state: st[0]=out_len, st[1]=hash, st[2]=conflicts, st[3]=mode (0=write_buf, 1=hash_only)
fn emit_bytes(
  src: &[u8], off: usize, len: usize,
  out_buf: &mut [u8], st: &mut [u64]
) -> () {
  if len == 0usize || st.len() < 4usize { return }
  if off + len > src.len() { return }
  st[1usize] = fnv1a_update(st[1usize], src, off, len)
  let pos: usize = st[0usize] as usize
  if st[3usize] == 0u64 {
    let mut i: usize = 0usize
    while i < len {
      let oi: usize = pos + i
      let si: usize = off + i
      if oi >= out_buf.len() || si >= src.len() { break }
      out_buf[oi] = src[si]
      i = i + 1usize
    }
  }
  st[0usize] = (pos + len) as u64
}

fn emit_byte(b: u8, out_buf: &mut [u8], st: &mut [u64]) -> () {
  if st.len() < 4usize { return }
  st[1usize] = fnv1a_update_byte(st[1usize], b)
  let pos: usize = st[0usize] as usize
  if st[3usize] == 0u64 {
    if pos < out_buf.len() { out_buf[pos] = b }
  }
  st[0usize] = (pos + 1usize) as u64
}

fn emit_repeat(b: u8, count: usize, out_buf: &mut [u8], st: &mut [u64]) -> () {
  let mut i: usize = 0usize
  while i < count {
    emit_byte(b, out_buf, st)
    i = i + 1usize
  }
}

fn emit_eol(use_crlf: bool, out_buf: &mut [u8], st: &mut [u64]) -> () {
  if use_crlf {
    emit_byte(13u8, out_buf, st)
    emit_byte(10u8, out_buf, st)
  } else {
    emit_byte(10u8, out_buf, st)
  }
}

fn emit_lines(
  slab: &[u8], loffs: &[u32], llens: &[u32], start: usize, end: usize,
  out_buf: &mut [u8], st: &mut [u64]
) -> () {
  if start >= end || start >= loffs.len() || start >= llens.len() { return }
  let last: usize = end - 1usize
  if last < loffs.len() && last < llens.len() {
    let s_off: usize = loffs[start] as usize
    let e_off: usize = (loffs[last] as usize) + (llens[last] as usize)
    if e_off >= s_off {
      emit_bytes(slab, s_off, e_off - s_off, out_buf, st)
      return
    }
  }
  let mut i: usize = start
  while i < end && i < loffs.len() && i < llens.len() {
    emit_bytes(slab, loffs[i] as usize, llens[i] as usize, out_buf, st)
    i = i + 1usize
  }
}

// Emit lines in a conflict body, ensuring a trailing newline before the next marker.
fn emit_conflict_lines(
  slab: &[u8], loffs: &[u32], llens: &[u32], start: usize, end: usize,
  use_crlf: bool, out_buf: &mut [u8], st: &mut [u64]
) -> () {
  if start >= end { return }
  emit_lines(slab, loffs, llens, start, end, out_buf, st)
  let last: usize = end - 1usize
  if last < loffs.len() && last < llens.len() {
    let lo: usize = loffs[last] as usize
    let ll: usize = llens[last] as usize
    if ll == 0usize || (lo + ll <= slab.len() && slab[lo + ll - 1usize] != 10u8) {
      emit_eol(use_crlf, out_buf, st)
    }
  }
}

fn emit_marker_line(
  mchar: u8, label: &[u8], loff: usize, llen: usize,
  use_crlf: bool, out_buf: &mut [u8], st: &mut [u64]
) -> () {
  emit_repeat(mchar, 7usize, out_buf, st)
  if llen > 0usize {
    emit_byte(32u8, out_buf, st)
    emit_bytes(label, loff, llen, out_buf, st)
  }
  emit_eol(use_crlf, out_buf, st)
}

fn map_base_to_side(
  b_pos: usize, h_idx: usize, nh: usize,
  hb0: &[u32], hb1: &[u32], hs0: &[u32], hs1: &[u32],
  nb: usize, ns: usize
) -> usize {
  if h_idx < nh && h_idx < hb0.len() && h_idx < hs0.len() {
    let b0: usize = hb0[h_idx] as usize
    let s0: usize = hs0[h_idx] as usize
    if b_pos <= b0 {
      let diff: usize = b0 - b_pos
      return if s0 >= diff { s0 - diff } else { 0usize }
    }
  }
  if h_idx > 0usize {
    let prev: usize = h_idx - 1usize
    if prev < hb1.len() && prev < hs1.len() {
      let b1: usize = hb1[prev] as usize
      let s1: usize = hs1[prev] as usize
      if b_pos >= b1 {
        return s1 + (b_pos - b1)
      }
    }
  }
  let tail: usize = nb - b_pos
  return if ns >= tail { ns - tail } else { 0usize }
}

// Pure 3-way merge kernel (zero alloc, safe inside par for).
// Results written to st[0]=out_len, st[1]=fnv64_digest, st[2]=conflict_count.
fn merge3_core(
  slab: &[u8],
  b_off: &[u32], b_len: &[u32], b_ids: &[u32], nb: usize,
  o_off: &[u32], o_len: &[u32], o_ids: &[u32], no: usize,
  t_off: &[u32], t_len: &[u32], t_ids: &[u32], nt: usize,
  match_o: &[u32], match_t: &[u32],
  ho_b0: &mut [u32], ho_b1: &mut [u32], ho_o0: &mut [u32], ho_o1: &mut [u32],
  ht_b0: &mut [u32], ht_b1: &mut [u32], ht_t0: &mut [u32], ht_t1: &mut [u32],
  lbl_o: &[u8], lbl_o_off: usize, lbl_o_len: usize,
  lbl_b: &[u8], lbl_b_off: usize, lbl_b_len: usize,
  lbl_t: &[u8], lbl_t_off: usize, lbl_t_len: usize,
  diff3_mode: bool, resolve_mode: u8, use_crlf: bool,
  out_buf: &mut [u8], st: &mut [u64]
) -> () {
  if st.len() < 4usize || match_o.len() < nb || match_t.len() < nb { return }
  let nho: usize = build_hunks(match_o, nb, no, ho_b0, ho_b1, ho_o0, ho_o1)
  let nht: usize = build_hunks(match_t, nb, nt, ht_b0, ht_b1, ht_t0, ht_t1)
  if nho > ho_b0.len() || nho > ho_b1.len() || nho > ho_o0.len() || nho > ho_o1.len() { return }
  if nht > ht_b0.len() || nht > ht_b1.len() || nht > ht_t0.len() || nht > ht_t1.len() { return }
  if o_ids.len() < no || t_ids.len() < nt { return }

  let mut io: usize = 0usize
  let mut it: usize = 0usize
  let mut cur_b: usize = 0usize

  while io < nho || it < nht {
    if io < nho && it < nht {
      let ob0: usize = ho_b0[io] as usize
      let ob1: usize = ho_b1[io] as usize
      let tb0: usize = ht_b0[it] as usize
      let tb1: usize = ht_b1[it] as usize

      if ob1 < tb0 {
        // Only ours
        if ob0 > cur_b {
          emit_lines(slab, b_off, b_len, cur_b, ob0, out_buf, st)
        }
        emit_lines(slab, o_off, o_len, ho_o0[io] as usize, ho_o1[io] as usize, out_buf, st)
        cur_b = ob1
        io = io + 1usize
      } else if tb1 < ob0 {
        // Only theirs
        if tb0 > cur_b {
          emit_lines(slab, b_off, b_len, cur_b, tb0, out_buf, st)
        }
        emit_lines(slab, t_off, t_len, ht_t0[it] as usize, ht_t1[it] as usize, out_buf, st)
        cur_b = tb1
        it = it + 1usize
      } else {
        // Overlapping or adjacent edits -> coalesce maximal conflict span
        let cb0: usize = if ob0 < tb0 { ob0 } else { tb0 }
        let mut cb1: usize = if ob1 > tb1 { ob1 } else { tb1 }
        let io_start: usize = io
        let it_start: usize = it
        io = io + 1usize
        it = it + 1usize
        let mut grew: bool = true
        while grew {
          grew = false
          if io < nho && io < ho_b0.len() && io < ho_b1.len() {
            if (ho_b0[io] as usize) <= cb1 {
              let e: usize = ho_b1[io] as usize
              if e > cb1 { cb1 = e }
              io = io + 1usize
              grew = true
            }
          }
          if it < nht && it < ht_b0.len() && it < ht_b1.len() {
            if (ht_b0[it] as usize) <= cb1 {
              let e: usize = ht_b1[it] as usize
              if e > cb1 { cb1 = e }
              it = it + 1usize
              grew = true
            }
          }
        }

        if cb0 > cur_b {
          emit_lines(slab, b_off, b_len, cur_b, cb0, out_buf, st)
        }

        // Compute exact [co0..co1) in ours and [ct0..ct1) in theirs covering base[cb0..cb1)
        let mut co0: usize = map_base_to_side(cb0, io_start, nho, ho_b0, ho_b1, ho_o0, ho_o1, nb, no)
        let mut co1: usize = map_base_to_side(cb1, io, nho, ho_b0, ho_b1, ho_o0, ho_o1, nb, no)
        let mut ct0: usize = map_base_to_side(cb0, it_start, nht, ht_b0, ht_b1, ht_t0, ht_t1, nb, nt)
        let mut ct1: usize = map_base_to_side(cb1, it, nht, ht_b0, ht_b1, ht_t0, ht_t1, nb, nt)
        if co1 > no { co1 = no }
        if ct1 > nt { ct1 = nt }

        // Check identical-both-sides auto-resolution
        let mut same: bool = (co1 - co0) == (ct1 - ct0)
        if same {
          let clen: usize = co1 - co0
          let mut k: usize = 0usize
          while k < clen {
            let oi: usize = co0 + k
            let ti: usize = ct0 + k
            if oi < o_ids.len() && ti < t_ids.len() {
              if o_ids[oi] != t_ids[ti] {
                same = false
                break
              }
              k = k + 1usize
            } else {
              same = false
              break
            }
          }
        }

        if same {
          emit_lines(slab, o_off, o_len, co0, co1, out_buf, st)
        } else if resolve_mode == RESOLVE_OURS {
          emit_lines(slab, o_off, o_len, co0, co1, out_buf, st)
        } else if resolve_mode == RESOLVE_THEIRS {
          emit_lines(slab, t_off, t_len, ct0, ct1, out_buf, st)
        } else if resolve_mode == RESOLVE_UNION {
          emit_lines(slab, o_off, o_len, co0, co1, out_buf, st)
          emit_lines(slab, t_off, t_len, ct0, ct1, out_buf, st)
        } else if diff3_mode {
          st[2usize] = st[2usize] + 1u64
          emit_marker_line(60u8, lbl_o, lbl_o_off, lbl_o_len, use_crlf, out_buf, st)
          emit_conflict_lines(slab, o_off, o_len, co0, co1, use_crlf, out_buf, st)
          emit_marker_line(124u8, lbl_b, lbl_b_off, lbl_b_len, use_crlf, out_buf, st)
          emit_conflict_lines(slab, b_off, b_len, cb0, cb1, use_crlf, out_buf, st)
          emit_repeat(61u8, 7usize, out_buf, st)
          emit_eol(use_crlf, out_buf, st)
          emit_conflict_lines(slab, t_off, t_len, ct0, ct1, use_crlf, out_buf, st)
          emit_marker_line(62u8, lbl_t, lbl_t_off, lbl_t_len, use_crlf, out_buf, st)
        } else {
          // Standard Git zealous conflict refinement: trim common prefix and suffix
          let orig_co0: usize = co0
          while co0 < co1 && ct0 < ct1 {
            if co0 < o_ids.len() && ct0 < t_ids.len() {
              if o_ids[co0] != t_ids[ct0] { break }
              co0 = co0 + 1usize
              ct0 = ct0 + 1usize
            } else {
              break
            }
          }
          if co0 > orig_co0 {
            emit_lines(slab, o_off, o_len, orig_co0, co0, out_buf, st)
          }
          let orig_co1: usize = co1
          while co0 < co1 && ct0 < ct1 {
            let ox: usize = co1 - 1usize
            let tx: usize = ct1 - 1usize
            if ox < o_ids.len() && tx < t_ids.len() {
              if o_ids[ox] != t_ids[tx] { break }
              co1 = ox
              ct1 = tx
            } else {
              break
            }
          }
          if co0 < co1 || ct0 < ct1 {
            st[2usize] = st[2usize] + 1u64
            emit_marker_line(60u8, lbl_o, lbl_o_off, lbl_o_len, use_crlf, out_buf, st)
            emit_conflict_lines(slab, o_off, o_len, co0, co1, use_crlf, out_buf, st)
            emit_repeat(61u8, 7usize, out_buf, st)
            emit_eol(use_crlf, out_buf, st)
            emit_conflict_lines(slab, t_off, t_len, ct0, ct1, use_crlf, out_buf, st)
            emit_marker_line(62u8, lbl_t, lbl_t_off, lbl_t_len, use_crlf, out_buf, st)
          }
          if orig_co1 > co1 {
            emit_lines(slab, o_off, o_len, co1, orig_co1, out_buf, st)
          }
        }
        cur_b = cb1
      }
    } else if io < nho {
      let ob0: usize = ho_b0[io] as usize
      let ob1: usize = ho_b1[io] as usize
      if ob0 > cur_b {
        emit_lines(slab, b_off, b_len, cur_b, ob0, out_buf, st)
      }
      emit_lines(slab, o_off, o_len, ho_o0[io] as usize, ho_o1[io] as usize, out_buf, st)
      cur_b = ob1
      io = io + 1usize
    } else {
      if it >= ht_b0.len() || it >= ht_b1.len() || it >= ht_t0.len() || it >= ht_t1.len() { return }
      let tb0: usize = ht_b0[it] as usize
      let tb1: usize = ht_b1[it] as usize
      if tb0 > cur_b {
        emit_lines(slab, b_off, b_len, cur_b, tb0, out_buf, st)
      }
      emit_lines(slab, t_off, t_len, ht_t0[it] as usize, ht_t1[it] as usize, out_buf, st)
      cur_b = tb1
      it = it + 1usize
    }
  }

  if cur_b < nb {
    emit_lines(slab, b_off, b_len, cur_b, nb, out_buf, st)
  }
}

// ============================================================================
// 5. Unified Diff Patch Applier (Strict Context, Zero Fuzz, Atomic Output)
// ============================================================================

fn parse_u64_slice(buf: &[u8], off: usize, end: usize, out_next: &mut [usize]) -> i64 {
  let blen: usize = buf.len()
  let mut i: usize = off
  if i >= end || i >= blen { return -1i64 }
  let mut v: i64 = 0i64
  let mut digits: usize = 0usize
  while i < end && i < blen {
    let c: u8 = buf[i]
    if c < 48u8 || c > 57u8 { break }
    v = v * 10i64 + ((c - 48u8) as i64)
    if v > 100000000i64 { return -1i64 }
    digits = digits + 1usize
    i = i + 1usize
  }
  if digits == 0usize { return -1i64 }
  out_next[0usize] = i
  return v
}

// Parse "@@ -old_start[,old_count] +new_start[,new_count] @@"
// Writes [old_start, old_count, new_start, new_count] into hdr[0..4].
// Returns true on valid header.
fn parse_hunk_header(buf: &[u8], off: usize, len: usize, hdr: &mut [usize]) -> bool {
  if len < 9usize || hdr.len() < 4usize { return false }
  let blen: usize = buf.len()
  let end: usize = off + len
  if end > blen { return false }
  if !slice_eq_lit(buf, off, 4usize, "@@ -") { return false }
  let mut next_p = [0usize]
  let os: i64 = parse_u64_slice(buf, off + 4usize, end, &mut next_p)
  if os < 0i64 { return false }
  let mut p: usize = next_p[0usize]
  let mut oc: i64 = 1i64
  if p < end && p < blen {
    if buf[p] == 44u8 { // ','
      oc = parse_u64_slice(buf, p + 1usize, end, &mut next_p)
      if oc < 0i64 { return false }
      p = next_p[0usize]
    }
  }
  if p + 2usize > end || p + 1usize >= buf.len() { return false }
  if p >= buf.len() { return false }
  if buf[p] != 32u8 || buf[p + 1usize] != 43u8 { return false } // " +"
  p = p + 2usize
  let ns: i64 = parse_u64_slice(buf, p, end, &mut next_p)
  if ns < 0i64 { return false }
  p = next_p[0usize]
  let mut nc: i64 = 1i64
  if p < end && p < buf.len() {
    if buf[p] == 44u8 {
      nc = parse_u64_slice(buf, p + 1usize, end, &mut next_p)
      if nc < 0i64 { return false }
      p = next_p[0usize]
    }
  }
  if p + 3usize > end || p + 2usize >= buf.len() || p + 1usize >= buf.len() || p >= buf.len() { return false }
  if buf[p] != 32u8 || buf[p + 1usize] != 64u8 || buf[p + 2usize] != 64u8 {
    return false
  }
  hdr[0usize] = os as usize
  hdr[1usize] = oc as usize
  hdr[2usize] = ns as usize
  hdr[3usize] = nc as usize
  return true
}

fn is_no_newline_marker(buf: &[u8], off: usize, len: usize) -> bool {
  return len >= 2usize && buf[off] == 92u8 && buf[off + 1usize] == 32u8 // "\ "
}

// Compare target line `tgt[to..to+tl)` with patch body line `pat[po..po+pl)` (after prefix char),
// accounting for `\ No newline at end of file` if `strip_eol` is true.
fn patch_line_matches(
  tgt: &[u8], to: usize, tl: usize,
  pat: &[u8], po: usize, pl: usize,
  strip_eol: bool
) -> bool {
  let mut eff_pl: usize = pl
  if strip_eol && eff_pl > 0usize && pat[po + eff_pl - 1usize] == 10u8 {
    eff_pl = eff_pl - 1usize
    if eff_pl > 0usize && pat[po + eff_pl - 1usize] == 13u8 {
      // Only strip \r if target doesn't end in \r
      if tl == 0usize || tgt[to + tl - 1usize] != 13u8 {
        eff_pl = eff_pl - 1usize
      }
    }
  }
  return bytes_eq(tgt, to, tl, pat, po, eff_pl)
}

// Apply unified diff `pat` to `tgt`, writing output into `out_buf` and final length into `out_len[0]`.
// Returns 0 on success, 1 on hunk/context mismatch or malformed patch (writes reason to stderr).
fn apply_unified_patch_mem(
  tgt: &[u8], tlen: usize,
  pat: &[u8], plen: usize,
  out_buf: &mut [u8], out_len: &mut [usize],
  quiet_err: bool
) -> i32 {
  if out_len.len() < 1usize { return 1i32 }
  region r {
    let tn: usize = count_lines(tgt, 0usize, tlen)
    let pn: usize = count_lines(pat, 0usize, plen)
    let mut toff = alloc<u32>(tn + 1usize) in r
    let mut tlns = alloc<u32>(tn + 1usize) in r
    let mut poff = alloc<u32>(pn + 1usize) in r
    let mut plns = alloc<u32>(pn + 1usize) in r
    let _tn2: usize = index_lines(tgt, 0usize, tlen, toff, tlns)
    let _pn2: usize = index_lines(pat, 0usize, plen, poff, plns)
    if toff.len() < tn || tlns.len() < tn || poff.len() < pn || plns.len() < pn { return 1i32 }
    if pat.len() < plen { return 1i32 }

    let mut st = [0u64, FNV_OFFSET, 0u64, 0u64]
    let mut pi: usize = 0usize
    let mut cur_t: usize = 0usize
    let mut hunk_num: usize = 0usize
    let mut hdr = [0usize, 0usize, 0usize, 0usize]

    // Skip optional preamble until first @@ header
    while pi < pn {
      let lo: usize = poff[pi] as usize
      let ll: usize = plns[pi] as usize
      if ll >= 4usize && slice_eq_lit(pat, lo, 4usize, "@@ -") {
        break
      }
      pi = pi + 1usize
    }

    if pi >= pn {
      if !quiet_err { stderr_str("phase_merge3: patch contains no valid @@ hunk headers\n") }
      return 1i32
    }

    while pi < pn {
      let lo: usize = poff[pi] as usize
      let ll: usize = plns[pi] as usize
      if !parse_hunk_header(pat, lo, ll, &mut hdr) {
        if !quiet_err {
          stderr_str("phase_merge3: malformed hunk header at patch line ")
          stderr_u64((pi + 1usize) as u64)
          stderr_str("\n")
        }
        return 1i32
      }
      hunk_num = hunk_num + 1usize
      pi = pi + 1usize

      let old_start: usize = hdr[0usize]
      let old_count: usize = hdr[1usize]
      let new_count: usize = hdr[3usize]

      // 0-based target index (strict: zero offset/fuzz allowed)
      let target_idx: usize = if old_count == 0usize {
        old_start
      } else {
        if old_start == 0usize {
          if !quiet_err { stderr_str("phase_merge3: invalid old_start=0 with old_count>0\n") }
          return 1i32
        }
        old_start - 1usize
      }

      if target_idx < cur_t || target_idx + old_count > tn {
        if !quiet_err {
          stderr_str("phase_merge3: hunk #")
          stderr_u64(hunk_num as u64)
          stderr_str(" out of range or overlapping (strict zero-fuzz)\n")
        }
        return 1i32
      }

      // Copy unchanged target lines before this hunk
      emit_lines(tgt, toff, tlns, cur_t, target_idx, out_buf, &mut st)
      cur_t = target_idx

      let mut seen_old: usize = 0usize
      let mut seen_new: usize = 0usize

      while seen_old < old_count || seen_new < new_count {
        if pi >= pn {
          if !quiet_err {
            stderr_str("phase_merge3: truncated hunk #")
            stderr_u64(hunk_num as u64)
            stderr_str("\n")
          }
          return 1i32
        }
        let plo: usize = poff[pi] as usize
        let pll: usize = plns[pi] as usize
        if pll == 0usize || plo >= pat.len() {
          if !quiet_err { stderr_str("phase_merge3: empty line inside hunk\n") }
          return 1i32
        }
        let tag: u8 = pat[plo]
        // Check if next patch line is "\ No newline at end of file"
        let pnext: usize = pi + 1usize
        let has_no_eol: bool = (pnext < pn) && is_no_newline_marker(pat, poff[pnext] as usize, plns[pnext] as usize)

        if tag == 32u8 { // ' ' context
          if seen_old >= old_count || seen_new >= new_count || cur_t >= tn {
            if !quiet_err {
              stderr_str("phase_merge3: hunk #")
              stderr_u64(hunk_num as u64)
              stderr_str(" context overflow\n")
            }
            return 1i32
          }
          if !patch_line_matches(tgt, toff[cur_t] as usize, tlns[cur_t] as usize, pat, plo + 1usize, pll - 1usize, has_no_eol) {
            if !quiet_err {
              stderr_str("phase_merge3: hunk #")
              stderr_u64(hunk_num as u64)
              stderr_str(" context mismatch at target line ")
              stderr_u64((cur_t + 1usize) as u64)
              stderr_str("\n")
            }
            return 1i32
          }
          emit_bytes(tgt, toff[cur_t] as usize, tlns[cur_t] as usize, out_buf, &mut st)
          cur_t = cur_t + 1usize
          seen_old = seen_old + 1usize
          seen_new = seen_new + 1usize
          pi = pi + (if has_no_eol { 2usize } else { 1usize })
        } else if tag == 45u8 { // '-' delete
          if seen_old >= old_count || cur_t >= tn {
            if !quiet_err {
              stderr_str("phase_merge3: hunk #")
              stderr_u64(hunk_num as u64)
              stderr_str(" delete overflow\n")
            }
            return 1i32
          }
          if !patch_line_matches(tgt, toff[cur_t] as usize, tlns[cur_t] as usize, pat, plo + 1usize, pll - 1usize, has_no_eol) {
            if !quiet_err {
              stderr_str("phase_merge3: hunk #")
              stderr_u64(hunk_num as u64)
              stderr_str(" delete mismatch at target line ")
              stderr_u64((cur_t + 1usize) as u64)
              stderr_str("\n")
            }
            return 1i32
          }
          cur_t = cur_t + 1usize
          seen_old = seen_old + 1usize
          pi = pi + (if has_no_eol { 2usize } else { 1usize })
        } else if tag == 43u8 { // '+' add
          if seen_new >= new_count {
            if !quiet_err {
              stderr_str("phase_merge3: hunk #")
              stderr_u64(hunk_num as u64)
              stderr_str(" add overflow\n")
            }
            return 1i32
          }
          let mut add_len: usize = pll - 1usize
          if has_no_eol && add_len > 0usize {
            let nl_idx: usize = plo + add_len
            if nl_idx < pat.len() && pat[nl_idx] == 10u8 {
              add_len = add_len - 1usize
            }
          }
          emit_bytes(pat, plo + 1usize, add_len, out_buf, &mut st)
          seen_new = seen_new + 1usize
          pi = pi + (if has_no_eol { 2usize } else { 1usize })
        } else {
          if !quiet_err {
            stderr_str("phase_merge3: invalid line prefix inside hunk #")
            stderr_u64(hunk_num as u64)
            stderr_str("\n")
          }
          return 1i32
        }
      }

      // Skip trailing blank/comment lines between hunks if not another @@
      while pi < pn {
        let nlo: usize = poff[pi] as usize
        let nll: usize = plns[pi] as usize
        if nll >= 4usize && slice_eq_lit(pat, nlo, 4usize, "@@ -") {
          break
        }
        if nll == 1usize && nlo < pat.len() && pat[nlo] == 10u8 {
          pi = pi + 1usize
          continue
        }
        // Unexpected non-hunk line after a hunk
        if !quiet_err {
          stderr_str("phase_merge3: unexpected trailing line after hunk #")
          stderr_u64(hunk_num as u64)
          stderr_str("\n")
        }
        return 1i32
      }
    }

    // Copy remaining target lines
    emit_lines(tgt, toff, tlns, cur_t, tn, out_buf, &mut st)
    out_len[0usize] = st[0usize] as usize
    return 0i32
  }
}

// ============================================================================
// 6. High-Level Single-Triple Merge Driver (Memory & File)
// ============================================================================

// Run full merge3 in memory. Returns conflict count (0 = clean).
// Writes out_len into res[0], digest into res[1], conflicts into res[2].
fn merge3_mem(
  slab: &[u8],
  b_start: usize, b_bytes: usize,
  o_start: usize, o_bytes: usize,
  t_start: usize, t_bytes: usize,
  lbl_o: &[u8], lbl_o_len: usize,
  lbl_b: &[u8], lbl_b_len: usize,
  lbl_t: &[u8], lbl_t_len: usize,
  diff3_mode: bool, resolve_mode: u8,
  out_buf: &mut [u8], hash_only: bool,
  res: &mut [u64]
) -> u64 {
  if res.len() < 3usize { return 18446744073709551615u64 }
  region r {
    let mut st = [0u64, FNV_OFFSET, 0u64, if hash_only { 1u64 } else { 0u64 }]

    let pref: usize = common_prefix_lines_3way(slab, b_start, b_bytes, o_start, o_bytes, t_start, t_bytes)
    if pref > 0usize {
      emit_bytes(slab, b_start, pref, out_buf, &mut st)
    }
    if pref == b_bytes && pref == o_bytes && pref == t_bytes {
      res[0usize] = st[0usize]
      res[1usize] = st[1usize]
      res[2usize] = 0u64
      return 0u64
    }
    let suff: usize = common_suffix_lines_3way(slab, b_start, b_bytes, o_start, o_bytes, t_start, t_bytes, pref)
    let mb_start: usize = b_start + pref
    let mb_bytes: usize = b_bytes - pref - suff
    let mo_start: usize = o_start + pref
    let mo_bytes: usize = o_bytes - pref - suff
    let mt_start: usize = t_start + pref
    let mt_bytes: usize = t_bytes - pref - suff

    let nb: usize = count_lines(slab, mb_start, mb_bytes)
    let no: usize = count_lines(slab, mo_start, mo_bytes)
    let nt: usize = count_lines(slab, mt_start, mt_bytes)
    let max_s: usize = if nb >= no && nb >= nt { nb } else if no >= nt { no } else { nt }
    let tot_l: usize = nb + no + nt
    let ht_cap: usize = next_pow2(tot_l * 2usize + 16usize)

    let mut b_off = alloc<u32>(nb + 1usize) in r
    let mut b_len = alloc<u32>(nb + 1usize) in r
    let mut b_ids = alloc<u32>(nb + 1usize) in r
    let mut o_off = alloc<u32>(no + 1usize) in r
    let mut o_len = alloc<u32>(no + 1usize) in r
    let mut o_ids = alloc<u32>(no + 1usize) in r
    let mut t_off = alloc<u32>(nt + 1usize) in r
    let mut t_len = alloc<u32>(nt + 1usize) in r
    let mut t_ids = alloc<u32>(nt + 1usize) in r

    let _nb2: usize = index_lines(slab, mb_start, mb_bytes, b_off, b_len)
    let _no2: usize = index_lines(slab, mo_start, mo_bytes, o_off, o_len)
    let _nt2: usize = index_lines(slab, mt_start, mt_bytes, t_off, t_len)

    let mut pref_crlf: bool = false
    if pref >= 2usize {
      let p2: usize = b_start + pref - 2usize
      let p1: usize = b_start + pref - 1usize
      if p2 < slab.len() && p1 < slab.len() {
        pref_crlf = slab[p2] == 13u8 && slab[p1] == 10u8
      }
    }
    let mut suff_crlf: bool = false
    if suff >= 2usize {
      let s2: usize = b_start + b_bytes - 2usize
      let s1: usize = b_start + b_bytes - 1usize
      if s2 < slab.len() && s1 < slab.len() {
        suff_crlf = slab[s2] == 13u8 && slab[s1] == 10u8
      }
    }
    let use_crlf: bool = pref_crlf || suff_crlf || has_crlf_line(slab, o_off, o_len, no) || (no == 0usize && (has_crlf_line(slab, b_off, b_len, nb) || has_crlf_line(slab, t_off, t_len, nt)))

    let mut ht_packed = alloc<u32>(ht_cap * 4usize) in r
    let ht_words: usize = ht_cap * 4usize
    for hi in 0usize..ht_words {
      if hi < ht_packed.len() { ht_packed[hi] = 0u32 }
    }
    if b_off.len() < nb || b_len.len() < nb || b_ids.len() < nb || o_off.len() < no || o_len.len() < no || o_ids.len() < no || t_off.len() < nt || t_len.len() < nt || t_ids.len() < nt { return 18446744073709551615u64 }
    let num_ids: usize = intern_all_lines_packed(
      slab, b_off, b_len, nb, b_ids, o_off, o_len, no, o_ids, t_off, t_len, nt, t_ids,
      ht_packed, 1u32, ht_cap
    )

    let mut match_o = alloc<u32>(nb + 1usize) in r
    let mut match_t = alloc<u32>(nb + 1usize) in r
    let id_sz: usize = num_ids + 2usize
    let mut cnt_a = alloc<u32>(id_sz) in r
    let mut cnt_b = alloc<u32>(id_sz) in r
    let mut pos_a = alloc<u32>(id_sz) in r
    let mut pos_b = alloc<u32>(id_sz) in r
    let mut cand_a = alloc<u32>(max_s + 2usize) in r
    let mut cand_b = alloc<u32>(max_s + 2usize) in r
    let mut lis_tails = alloc<u32>(max_s + 2usize) in r
    let mut lis_idx = alloc<u32>(max_s + 2usize) in r
    let mut lis_prev = alloc<u32>(max_s + 2usize) in r
    let mut anc_a = alloc<u32>(max_s + 2usize) in r
    let mut anc_b = alloc<u32>(max_s + 2usize) in r

    let v_len: usize = (nb + max_s) + 8usize
    let mut vf = alloc<i32>(v_len) in r
    let mut vb = alloc<i32>(v_len) in r
    let mut stk = alloc<u32>((max_s + 64usize) * 8usize) in r

    patience_myers_diff(
      b_ids, nb, o_ids, no, num_ids, match_o,
      cnt_a, cnt_b, pos_a, pos_b, cand_a, cand_b,
      lis_tails, lis_idx, lis_prev, anc_a, anc_b, vf, vb, stk
    )
    patience_myers_diff(
      b_ids, nb, t_ids, nt, num_ids, match_t,
      cnt_a, cnt_b, pos_a, pos_b, cand_a, cand_b,
      lis_tails, lis_idx, lis_prev, anc_a, anc_b, vf, vb, stk
    )

    let hcap: usize = nb + 4usize
    let mut ho_b0 = alloc<u32>(hcap) in r
    let mut ho_b1 = alloc<u32>(hcap) in r
    let mut ho_o0 = alloc<u32>(hcap) in r
    let mut ho_o1 = alloc<u32>(hcap) in r
    let mut ht_b0 = alloc<u32>(hcap) in r
    let mut ht_b1 = alloc<u32>(hcap) in r
    let mut ht_t0 = alloc<u32>(hcap) in r
    let mut ht_t1 = alloc<u32>(hcap) in r

    merge3_core(
      slab,
      b_off, b_len, b_ids, nb,
      o_off, o_len, o_ids, no,
      t_off, t_len, t_ids, nt,
      match_o, match_t,
      ho_b0, ho_b1, ho_o0, ho_o1,
      ht_b0, ht_b1, ht_t0, ht_t1,
      lbl_o, 0usize, lbl_o_len,
      lbl_b, 0usize, lbl_b_len,
      lbl_t, 0usize, lbl_t_len,
      diff3_mode, resolve_mode, use_crlf,
      out_buf, &mut st
    )
    if suff > 0usize {
      emit_bytes(slab, b_start + b_bytes - suff, suff, out_buf, &mut st)
    }
    res[0usize] = st[0usize]
    res[1usize] = st[1usize]
    res[2usize] = st[2usize]
    return st[2usize]
  }
}

fn cmd_merge3(
  base_p: &[u8], base_pl: usize,
  ours_p: &[u8], ours_pl: usize,
  theirs_p: &[u8], theirs_pl: usize,
  lbl_o: &[u8], lbl_o_len: usize,
  lbl_b: &[u8], lbl_b_len: usize,
  lbl_t: &[u8], lbl_t_len: usize,
  out_p: &[u8], out_pl: usize,
  diff3_mode: bool, resolve_mode: u8
) -> i32 {
  let sb: i64 = file_probe_size(base_p, base_pl)
  if sb < 0i64 {
    stderr_str("phase_merge3: cannot read base file: ")
    stderr_slice(base_p, 0usize, base_pl)
    stderr_str("\n")
    return 2i32
  }
  let so: i64 = file_probe_size(ours_p, ours_pl)
  if so < 0i64 {
    stderr_str("phase_merge3: cannot read ours file: ")
    stderr_slice(ours_p, 0usize, ours_pl)
    stderr_str("\n")
    return 2i32
  }
  let st_sz: i64 = file_probe_size(theirs_p, theirs_pl)
  if st_sz < 0i64 {
    stderr_str("phase_merge3: cannot read theirs file: ")
    stderr_slice(theirs_p, 0usize, theirs_pl)
    stderr_str("\n")
    return 2i32
  }

  let nb_b: usize = sb as usize
  let no_b: usize = so as usize
  let nt_b: usize = st_sz as usize
  let total_b: usize = nb_b + no_b + nt_b

  region r {
    let mut slab = alloc<u8>(total_b + 16usize) in r
    if nb_b > 0usize && file_read_exact(base_p, base_pl, slab, 0usize, nb_b) != 0i32 {
      stderr_str("phase_merge3: read error on base file\n")
      return 2i32
    }
    if no_b > 0usize && file_read_exact(ours_p, ours_pl, slab, nb_b, no_b) != 0i32 {
      stderr_str("phase_merge3: read error on ours file\n")
      return 2i32
    }
    if nt_b > 0usize && file_read_exact(theirs_p, theirs_pl, slab, nb_b + no_b, nt_b) != 0i32 {
      stderr_str("phase_merge3: read error on theirs file\n")
      return 2i32
    }

    let nb_i: i64 = check_nul_and_count_lines(slab, 0usize, nb_b)
    if nb_i < 0i64 {
      stderr_str("phase_merge3: binary file (NUL byte) rejected: ")
      stderr_slice(base_p, 0usize, base_pl)
      stderr_str("\n")
      return 2i32
    }
    let no_i: i64 = check_nul_and_count_lines(slab, nb_b, no_b)
    if no_i < 0i64 {
      stderr_str("phase_merge3: binary file (NUL byte) rejected: ")
      stderr_slice(ours_p, 0usize, ours_pl)
      stderr_str("\n")
      return 2i32
    }
    let nt_i: i64 = check_nul_and_count_lines(slab, nb_b + no_b, nt_b)
    if nt_i < 0i64 {
      stderr_str("phase_merge3: binary file (NUL byte) rejected: ")
      stderr_slice(theirs_p, 0usize, theirs_pl)
      stderr_str("\n")
      return 2i32
    }
    let nb_l: usize = nb_i as usize
    let no_l: usize = no_i as usize
    let nt_l: usize = nt_i as usize
    if nb_l > MAX_LINES_PER_SIDE || no_l > MAX_LINES_PER_SIDE || nt_l > MAX_LINES_PER_SIDE {
      stderr_str("phase_merge3: file exceeds max line cap\n")
      return 2i32
    }

    // Worst-case output buffer: all 3 inputs + generous conflict markers
    let marker_pad: usize = (nb_l + 4usize) * (lbl_o_len + lbl_b_len + lbl_t_len + 48usize)
    let out_cap: usize = total_b + marker_pad + 4096usize
    let mut out_buf = alloc<u8>(out_cap) in r
    let mut res = [0u64, 0u64, 0u64]

    let conflicts: u64 = merge3_mem(
      slab,
      0usize, nb_b,
      nb_b, no_b,
      nb_b + no_b, nt_b,
      lbl_o, lbl_o_len,
      lbl_b, lbl_b_len,
      lbl_t, lbl_t_len,
      diff3_mode, resolve_mode,
      out_buf, false, &mut res
    )
    let out_len: usize = res[0usize] as usize

    if out_pl > 0usize {
      if write_file_atomic(out_p, out_pl, out_buf, out_len) != 0i32 {
        stderr_str("phase_merge3: failed atomic write to output file\n")
        return 2i32
      }
    } else {
      stdout_slice(out_buf, 0usize, out_len)
    }
    return if conflicts > 0u64 { 1i32 } else { 0i32 }
  }
}

fn cmd_apply(
  tgt_p: &[u8], tgt_pl: usize,
  pat_p: &[u8], pat_pl: usize,
  out_p: &[u8], out_pl: usize,
  in_place: bool
) -> i32 {
  let st: i64 = file_probe_size(tgt_p, tgt_pl)
  if st < 0i64 {
    stderr_str("phase_merge3: cannot read target file: ")
    stderr_slice(tgt_p, 0usize, tgt_pl)
    stderr_str("\n")
    return 2i32
  }
  let sp: i64 = file_probe_size(pat_p, pat_pl)
  if sp < 0i64 {
    stderr_str("phase_merge3: cannot read patch file: ")
    stderr_slice(pat_p, 0usize, pat_pl)
    stderr_str("\n")
    return 2i32
  }
  let tlen: usize = st as usize
  let plen: usize = sp as usize

  region r {
    let mut tgt = alloc<u8>(tlen + 16usize) in r
    let mut pat = alloc<u8>(plen + 16usize) in r
    if tlen > 0usize && file_read_exact(tgt_p, tgt_pl, tgt, 0usize, tlen) != 0i32 {
      stderr_str("phase_merge3: read error on target file\n")
      return 2i32
    }
    if plen > 0usize && file_read_exact(pat_p, pat_pl, pat, 0usize, plen) != 0i32 {
      stderr_str("phase_merge3: read error on patch file\n")
      return 2i32
    }
    if has_nul_byte(tgt, 0usize, tlen) {
      stderr_str("phase_merge3: binary target file (NUL byte) rejected\n")
      return 2i32
    }
    if has_nul_byte(pat, 0usize, plen) {
      stderr_str("phase_merge3: binary patch file (NUL byte) rejected\n")
      return 2i32
    }

    let mut out_buf = alloc<u8>(tlen + plen + 4096usize) in r
    let mut out_len = [0usize]
    let rc: i32 = apply_unified_patch_mem(tgt, tlen, pat, plen, out_buf, &mut out_len, false)
    if rc != 0i32 {
      return rc
    }
    let olen: usize = out_len[0usize]
    if in_place {
      if write_file_atomic(tgt_p, tgt_pl, out_buf, olen) != 0i32 {
        stderr_str("phase_merge3: failed atomic in-place write\n")
        return 2i32
      }
    } else if out_pl > 0usize {
      if write_file_atomic(out_p, out_pl, out_buf, olen) != 0i32 {
        stderr_str("phase_merge3: failed atomic write to output file\n")
        return 2i32
      }
    } else {
      stdout_slice(out_buf, 0usize, olen)
    }
    return 0i32
  }
}

// ============================================================================
// 7. Parallel Batch Benchmark (1c & 15c par for, Pure Zero-Alloc Worker)
// ============================================================================

fn bench_worker_pure(
  w: usize, n_workers: usize, n_triples: usize,
  slab: &[u8],
  t_boff: &[usize], t_blen: &[usize],
  t_ooff: &[usize], t_olen: &[usize],
  t_toff: &[usize], t_tlen: &[usize],
  diff3_mode: bool,
  max_s: usize, ht_cap: usize, v_len: usize, stk_len: usize,
  b_off: &mut [u32], b_len: &mut [u32], b_ids: &mut [u32],
  o_off: &mut [u32], o_len: &mut [u32], o_ids: &mut [u32],
  t_off: &mut [u32], t_len: &mut [u32], t_ids: &mut [u32],
  ht_packed: &mut [u32],
  match_o: &mut [u32], match_t: &mut [u32],
  cnt_a: &mut [u32], cnt_b: &mut [u32], pos_a: &mut [u32], pos_b: &mut [u32],
  cand_a: &mut [u32], cand_b: &mut [u32],
  lis_tails: &mut [u32], lis_idx: &mut [u32], lis_prev: &mut [u32],
  anc_a: &mut [u32], anc_b: &mut [u32],
  vf: &mut [i32], vb: &mut [i32], stk: &mut [u32],
  ho_b0: &mut [u32], ho_b1: &mut [u32], ho_o0: &mut [u32], ho_o1: &mut [u32],
  ht_b0: &mut [u32], ht_b1: &mut [u32], ht_t0: &mut [u32], ht_t1: &mut [u32],
  lbl_buf: &[u8],
  dummy_out: &mut [u8],
  w_res: &mut [u64]
) -> () {
  let _ms: usize = max_s
  let _vl: usize = v_len
  let _sl: usize = stk_len
  let mut slot: usize = 0usize
  let mut cur_gen: u32 = 1u32
  let mut ti: usize = w
  while ti < n_triples {
    if ti >= t_boff.len() || ti >= t_blen.len() || ti >= t_ooff.len() || ti >= t_olen.len() || ti >= t_toff.len() || ti >= t_tlen.len() { return }
    let b_s: usize = t_boff[ti]
    let b_l: usize = t_blen[ti]
    let o_s: usize = t_ooff[ti]
    let o_l: usize = t_olen[ti]
    let t_s: usize = t_toff[ti]
    let t_l: usize = t_tlen[ti]
    let mut st = [0u64, FNV_OFFSET, 0u64, 1u64] // hash_only = 1

    let pref: usize = common_prefix_lines_3way(slab, b_s, b_l, o_s, o_l, t_s, t_l)
    if pref > 0usize {
      emit_bytes(slab, b_s, pref, dummy_out, &mut st)
    }
    if !(pref == b_l && pref == o_l && pref == t_l) {
      let suff: usize = common_suffix_lines_3way(slab, b_s, b_l, o_s, o_l, t_s, t_l, pref)
      let mb_s: usize = b_s + pref
      let mb_l: usize = b_l - pref - suff
      let mo_s: usize = o_s + pref
      let mo_l: usize = o_l - pref - suff
      let mt_s: usize = t_s + pref
      let mt_l: usize = t_l - pref - suff

      let nb: usize = index_lines(slab, mb_s, mb_l, b_off, b_len)
      let no: usize = index_lines(slab, mo_s, mo_l, o_off, o_len)
      let nt: usize = index_lines(slab, mt_s, mt_l, t_off, t_len)
      let mut pref_crlf: bool = false
      if pref >= 2usize {
        let p2: usize = b_s + pref - 2usize
        let p1: usize = b_s + pref - 1usize
        if p2 < slab.len() && p1 < slab.len() {
          pref_crlf = slab[p2] == 13u8 && slab[p1] == 10u8
        }
      }
      let mut suff_crlf: bool = false
      if suff >= 2usize {
        let s2: usize = b_s + b_l - 2usize
        let s1: usize = b_s + b_l - 1usize
        if s2 < slab.len() && s1 < slab.len() {
          suff_crlf = slab[s2] == 13u8 && slab[s1] == 10u8
        }
      }
      let use_crlf: bool = pref_crlf || suff_crlf || has_crlf_line(slab, o_off, o_len, no) || (no == 0usize && (has_crlf_line(slab, b_off, b_len, nb) || has_crlf_line(slab, t_off, t_len, nt)))
      if slot == 0usize || cur_gen == 0u32 {
        let ht_words: usize = ht_cap * 4usize
        for hi in 0usize..ht_words {
          if hi < ht_packed.len() { ht_packed[hi] = 0u32 }
        }
        cur_gen = 1u32
      }
      let mut num_ids: usize = 0usize
      if b_off.len() >= nb && b_len.len() >= nb && b_ids.len() >= nb && o_off.len() >= no && o_len.len() >= no && o_ids.len() >= no && t_off.len() >= nt && t_len.len() >= nt && t_ids.len() >= nt {
        num_ids = intern_all_lines_packed(
          slab, b_off, b_len, nb, b_ids, o_off, o_len, no, o_ids, t_off, t_len, nt, t_ids,
          ht_packed, cur_gen, ht_cap
        )
      } else {
        break
      }
      cur_gen = cur_gen + 1u32
      patience_myers_diff(
        b_ids, nb, o_ids, no, num_ids, match_o,
        cnt_a, cnt_b, pos_a, pos_b, cand_a, cand_b,
        lis_tails, lis_idx, lis_prev, anc_a, anc_b, vf, vb, stk
      )
      patience_myers_diff(
        b_ids, nb, t_ids, nt, num_ids, match_t,
        cnt_a, cnt_b, pos_a, pos_b, cand_a, cand_b,
        lis_tails, lis_idx, lis_prev, anc_a, anc_b, vf, vb, stk
      )
      // lbl_buf contains "oursbasetheirs" at [0..4], [4..8], [8..14]
      merge3_core(
        slab,
        b_off, b_len, b_ids, nb,
        o_off, o_len, o_ids, no,
        t_off, t_len, t_ids, nt,
        match_o, match_t,
        ho_b0, ho_b1, ho_o0, ho_o1,
        ht_b0, ht_b1, ht_t0, ht_t1,
        lbl_buf, 0usize, 4usize,
        lbl_buf, 4usize, 4usize,
        lbl_buf, 8usize, 6usize,
        diff3_mode, RESOLVE_CONFLICT, use_crlf,
        dummy_out, &mut st
      )
      if suff > 0usize {
        emit_bytes(slab, b_s + b_l - suff, suff, dummy_out, &mut st)
      }
    }
    let rbase: usize = slot * 3usize
    if rbase + 2usize < w_res.len() {
      w_res[rbase] = st[0usize]
      w_res[rbase + 1usize] = st[1usize]
      w_res[rbase + 2usize] = st[2usize]
    }
    slot = slot + 1usize
    ti = ti + n_workers
  }
}

fn cmd_bench(
  manifest_p: &[u8], manifest_pl: usize,
  jobs: usize, diff3_mode: bool, color: bool
) -> i32 {
  let ms_i: i64 = file_probe_size(manifest_p, manifest_pl)
  if ms_i < 0i64 {
    stderr_str("phase_merge3: cannot read manifest: ")
    stderr_slice(manifest_p, 0usize, manifest_pl)
    stderr_str("\n")
    return 2i32
  }
  let mlen: usize = ms_i as usize
  region r {
    let mut mbuf = alloc<u8>(mlen + 16usize) in r
    if mlen > 0usize && file_read_exact(manifest_p, manifest_pl, mbuf, 0usize, mlen) != 0i32 {
      stderr_str("phase_merge3: failed reading manifest\n")
      return 2i32
    }
    if has_nul_byte(mbuf, 0usize, mlen) {
      stderr_str("phase_merge3: binary manifest rejected\n")
      return 2i32
    }

    // Parse manifest lines: "<base>\t<ours>\t<theirs>"
    let mut pb_o = alloc<usize>(MAX_MANIFEST_TRIPLES) in r
    let mut pb_l = alloc<usize>(MAX_MANIFEST_TRIPLES) in r
    let mut po_o = alloc<usize>(MAX_MANIFEST_TRIPLES) in r
    let mut po_l = alloc<usize>(MAX_MANIFEST_TRIPLES) in r
    let mut pt_o = alloc<usize>(MAX_MANIFEST_TRIPLES) in r
    let mut pt_l = alloc<usize>(MAX_MANIFEST_TRIPLES) in r
    let mut n_triples: usize = 0usize
    if mbuf.len() < mlen { return 2i32 }

    let mut pos: usize = 0usize
    while pos < mlen {
      let mut lend: usize = pos
      while lend < mlen && lend < mbuf.len() {
        if mbuf[lend] == 10u8 { break }
        lend = lend + 1usize
      }
      let mut eff_end: usize = lend
      if eff_end > pos {
        let ec: usize = eff_end - 1usize
        if ec < mbuf.len() && mbuf[ec] == 13u8 { eff_end = ec }
      }
      if eff_end > pos && pos < mbuf.len() && mbuf[pos] != 35u8 { // skip empty and '#' comments
        if n_triples >= MAX_MANIFEST_TRIPLES {
          stderr_str("phase_merge3: manifest exceeds max triples\n")
          return 2i32
        }
        let mut t1: usize = pos
        while t1 < eff_end && t1 < mbuf.len() {
          if mbuf[t1] == 9u8 { break }
          t1 = t1 + 1usize
        }
        let mut t2: usize = if t1 < eff_end { t1 + 1usize } else { eff_end }
        while t2 < eff_end && t2 < mbuf.len() {
          if mbuf[t2] == 9u8 { break }
          t2 = t2 + 1usize
        }
        if t1 >= eff_end || t2 >= eff_end || t2 + 1usize >= eff_end {
          stderr_str("phase_merge3: malformed manifest line (expected base<TAB>ours<TAB>theirs)\n")
          return 2i32
        }
        pb_o[n_triples] = pos
        pb_l[n_triples] = t1 - pos
        po_o[n_triples] = t1 + 1usize
        po_l[n_triples] = t2 - (t1 + 1usize)
        pt_o[n_triples] = t2 + 1usize
        pt_l[n_triples] = eff_end - (t2 + 1usize)
        n_triples = n_triples + 1usize
      }
      pos = if lend < mlen { lend + 1usize } else { mlen }
    }

    if n_triples == 0usize {
      stderr_str("phase_merge3: empty manifest\n")
      return 2i32
    }

    // Probe all file sizes and compute total slab size
    let mut t_boff = alloc<usize>(n_triples) in r
    let mut t_blen = alloc<usize>(n_triples) in r
    let mut t_ooff = alloc<usize>(n_triples) in r
    let mut t_olen = alloc<usize>(n_triples) in r
    let mut t_toff = alloc<usize>(n_triples) in r
    let mut t_tlen = alloc<usize>(n_triples) in r
    let mut ptmp = alloc<u8>(4096usize) in r
    let mut total_bytes: usize = 0usize
    if pb_o.len() < n_triples || pb_l.len() < n_triples { return 2i32 }
    if po_o.len() < n_triples || po_l.len() < n_triples { return 2i32 }
    if pt_o.len() < n_triples || pt_l.len() < n_triples { return 2i32 }

    for ti in 0usize..n_triples {
      // Base
      let bo: usize = pb_o[ti]
      let bl: usize = pb_l[ti]
      if bl > ptmp.len() || bo + bl > mbuf.len() { stderr_str("phase_merge3: bench path overflow\n"); return 2i32 }
      for k in 0usize..bl { ptmp[k] = mbuf[bo + k] }
      let sb: i64 = file_probe_size(ptmp, bl)
      if sb < 0i64 { stderr_str("phase_merge3: bench cannot read base file\n"); return 2i32 }
      t_boff[ti] = total_bytes
      t_blen[ti] = sb as usize
      total_bytes = total_bytes + (sb as usize)

      // Ours
      let oo: usize = po_o[ti]
      let ol: usize = po_l[ti]
      if ol > ptmp.len() || oo + ol > mbuf.len() { stderr_str("phase_merge3: bench path overflow\n"); return 2i32 }
      for k in 0usize..ol { ptmp[k] = mbuf[oo + k] }
      let so: i64 = file_probe_size(ptmp, ol)
      if so < 0i64 { stderr_str("phase_merge3: bench cannot read ours file\n"); return 2i32 }
      t_ooff[ti] = total_bytes
      t_olen[ti] = so as usize
      total_bytes = total_bytes + (so as usize)

      // Theirs
      let to: usize = pt_o[ti]
      let tl: usize = pt_l[ti]
      if tl > ptmp.len() || to + tl > mbuf.len() { stderr_str("phase_merge3: bench path overflow\n"); return 2i32 }
      for k in 0usize..tl { ptmp[k] = mbuf[to + k] }
      let st_sz: i64 = file_probe_size(ptmp, tl)
      if st_sz < 0i64 { stderr_str("phase_merge3: bench cannot read theirs file\n"); return 2i32 }
      t_toff[ti] = total_bytes
      t_tlen[ti] = st_sz as usize
      total_bytes = total_bytes + (st_sz as usize)
    }

    // Load entire slab and check for NUL bytes + max line counts
    let mut slab = alloc<u8>(total_bytes + 16usize) in r
    let mut max_s: usize = 16usize
    let mut max_tot_l: usize = 16usize
    let mut total_base_lines: u64 = 0u64

    for ti in 0usize..n_triples {
      let bo: usize = pb_o[ti]
      let bl: usize = pb_l[ti]
      if bl > ptmp.len() || bo + bl > mbuf.len() { stderr_str("phase_merge3: bench path overflow\n"); return 2i32 }
      for k in 0usize..bl { ptmp[k] = mbuf[bo + k] }
      if t_blen[ti] > 0usize && file_read_exact(ptmp, bl, slab, t_boff[ti], t_blen[ti]) != 0i32 {
        stderr_str("phase_merge3: bench read error\n"); return 2i32
      }
      let oo: usize = po_o[ti]
      let ol: usize = po_l[ti]
      if ol > ptmp.len() || oo + ol > mbuf.len() { stderr_str("phase_merge3: bench path overflow\n"); return 2i32 }
      for k in 0usize..ol { ptmp[k] = mbuf[oo + k] }
      if t_olen[ti] > 0usize && file_read_exact(ptmp, ol, slab, t_ooff[ti], t_olen[ti]) != 0i32 {
        stderr_str("phase_merge3: bench read error\n"); return 2i32
      }
      let to: usize = pt_o[ti]
      let tl: usize = pt_l[ti]
      if tl > ptmp.len() || to + tl > mbuf.len() { stderr_str("phase_merge3: bench path overflow\n"); return 2i32 }
      for k in 0usize..tl { ptmp[k] = mbuf[to + k] }
      if t_tlen[ti] > 0usize && file_read_exact(ptmp, tl, slab, t_toff[ti], t_tlen[ti]) != 0i32 {
        stderr_str("phase_merge3: bench read error\n"); return 2i32
      }
      let nb_i: i64 = check_nul_and_count_lines(slab, t_boff[ti], t_blen[ti])
      let no_i: i64 = check_nul_and_count_lines(slab, t_ooff[ti], t_olen[ti])
      let nt_i: i64 = check_nul_and_count_lines(slab, t_toff[ti], t_tlen[ti])
      if nb_i < 0i64 || no_i < 0i64 || nt_i < 0i64 {
        stderr_str("phase_merge3: binary file (NUL byte) rejected in bench\n")
        return 2i32
      }
      let nb: usize = nb_i as usize
      let no: usize = no_i as usize
      let nt: usize = nt_i as usize
      total_base_lines = total_base_lines + (nb as u64)
      if nb > max_s { max_s = nb }
      if no > max_s { max_s = no }
      if nt > max_s { max_s = nt }
      if nb + no + nt > max_tot_l { max_tot_l = nb + no + nt }
    }

    let n_shards: usize = if jobs <= 1usize || n_triples <= 1usize { 1usize } else if jobs < n_triples { if jobs > 64usize { 64usize } else { jobs } } else { if n_triples > 64usize { 64usize } else { n_triples } }
    let s_stride: usize = max_s + 4usize
    let id_stride: usize = max_tot_l + 4usize
    let ht_cap: usize = next_pow2(max_tot_l + 1024usize)
    let ht_stride: usize = ht_cap * 4usize
    let v_len: usize = (max_s * 2usize) + 8usize
    let stk_len: usize = 16384usize

    // Pre-allocate disjoint per-shard scratch arrays
    let mut all_boff = alloc<u32>(n_shards * s_stride) in r
    let mut all_blen = alloc<u32>(n_shards * s_stride) in r
    let mut all_bids = alloc<u32>(n_shards * s_stride) in r
    let mut all_ooff = alloc<u32>(n_shards * s_stride) in r
    let mut all_olen = alloc<u32>(n_shards * s_stride) in r
    let mut all_oids = alloc<u32>(n_shards * s_stride) in r
    let mut all_toff = alloc<u32>(n_shards * s_stride) in r
    let mut all_tlen = alloc<u32>(n_shards * s_stride) in r
    let mut all_tids = alloc<u32>(n_shards * s_stride) in r

    let mut all_ht_packed = alloc<u32>(n_shards * ht_stride) in r

    let mut all_mo = alloc<u32>(n_shards * s_stride) in r
    let mut all_mt = alloc<u32>(n_shards * s_stride) in r
    let mut all_ca = alloc<u32>(n_shards * id_stride) in r
    let mut all_cb = alloc<u32>(n_shards * id_stride) in r
    let mut all_pa = alloc<u32>(n_shards * id_stride) in r
    let mut all_pb = alloc<u32>(n_shards * id_stride) in r
    let mut all_canda = alloc<u32>(n_shards * s_stride) in r
    let mut all_candb = alloc<u32>(n_shards * s_stride) in r
    let mut all_lt = alloc<u32>(n_shards * s_stride) in r
    let mut all_li = alloc<u32>(n_shards * s_stride) in r
    let mut all_lp = alloc<u32>(n_shards * s_stride) in r
    let mut all_aa = alloc<u32>(n_shards * s_stride) in r
    let mut all_ab = alloc<u32>(n_shards * s_stride) in r
    let mut all_vf = alloc<i32>(n_shards * v_len) in r
    let mut all_vb = alloc<i32>(n_shards * v_len) in r
    let mut all_stk = alloc<u32>(n_shards * stk_len) in r

    let mut all_hob0 = alloc<u32>(n_shards * s_stride) in r
    let mut all_hob1 = alloc<u32>(n_shards * s_stride) in r
    let mut all_hoo0 = alloc<u32>(n_shards * s_stride) in r
    let mut all_hoo1 = alloc<u32>(n_shards * s_stride) in r
    let mut all_htb0 = alloc<u32>(n_shards * s_stride) in r
    let mut all_htb1 = alloc<u32>(n_shards * s_stride) in r
    let mut all_htt0 = alloc<u32>(n_shards * s_stride) in r
    let mut all_htt1 = alloc<u32>(n_shards * s_stride) in r

    let mut lbl_buf = alloc<u8>(16usize) in r
    let lstr: str = "oursbasetheirs"
    for i in 0usize..14usize { lbl_buf[i] = str_byte(lstr, i) }
    let mut all_dummy = alloc<u8>(n_shards * 8usize) in r

    let per_w: usize = (n_triples + n_shards - 1usize) / n_shards
    let r_stride: usize = per_w * 3usize
    let mut all_res = alloc<u64>(n_shards * r_stride) in r

    let t0: u64 = now_ns()
    if n_shards == 1usize {
      if s_stride > all_boff.len() || s_stride > all_blen.len() || s_stride > all_bids.len()
        || s_stride > all_ooff.len() || s_stride > all_olen.len() || s_stride > all_oids.len()
        || s_stride > all_toff.len() || s_stride > all_tlen.len() || s_stride > all_tids.len()
        || ht_stride > all_ht_packed.len() || s_stride > all_mo.len() || s_stride > all_mt.len()
        || id_stride > all_ca.len() || id_stride > all_cb.len() || id_stride > all_pa.len() || id_stride > all_pb.len()
        || s_stride > all_canda.len() || s_stride > all_candb.len()
        || s_stride > all_lt.len() || s_stride > all_li.len() || s_stride > all_lp.len()
        || s_stride > all_aa.len() || s_stride > all_ab.len()
        || v_len > all_vf.len() || v_len > all_vb.len() || stk_len > all_stk.len()
        || s_stride > all_hob0.len() || s_stride > all_hob1.len() || s_stride > all_hoo0.len() || s_stride > all_hoo1.len()
        || s_stride > all_htb0.len() || s_stride > all_htb1.len() || s_stride > all_htt0.len() || s_stride > all_htt1.len()
        || 8usize > all_dummy.len() || r_stride > all_res.len() {
        stderr_str("phase_merge3: bench shard buffer overflow\n")
        return 2i32
      }
      bench_worker_pure(
        0usize, 1usize, n_triples, slab,
        t_boff, t_blen, t_ooff, t_olen, t_toff, t_tlen,
        diff3_mode, max_s, ht_cap, v_len, stk_len,
        &mut all_boff[0usize..s_stride], &mut all_blen[0usize..s_stride], &mut all_bids[0usize..s_stride],
        &mut all_ooff[0usize..s_stride], &mut all_olen[0usize..s_stride], &mut all_oids[0usize..s_stride],
        &mut all_toff[0usize..s_stride], &mut all_tlen[0usize..s_stride], &mut all_tids[0usize..s_stride],
        &mut all_ht_packed[0usize..ht_stride],
        &mut all_mo[0usize..s_stride], &mut all_mt[0usize..s_stride],
        &mut all_ca[0usize..id_stride], &mut all_cb[0usize..id_stride], &mut all_pa[0usize..id_stride], &mut all_pb[0usize..id_stride],
        &mut all_canda[0usize..s_stride], &mut all_candb[0usize..s_stride],
        &mut all_lt[0usize..s_stride], &mut all_li[0usize..s_stride], &mut all_lp[0usize..s_stride],
        &mut all_aa[0usize..s_stride], &mut all_ab[0usize..s_stride],
        &mut all_vf[0usize..v_len], &mut all_vb[0usize..v_len], &mut all_stk[0usize..stk_len],
        &mut all_hob0[0usize..s_stride], &mut all_hob1[0usize..s_stride], &mut all_hoo0[0usize..s_stride], &mut all_hoo1[0usize..s_stride],
        &mut all_htb0[0usize..s_stride], &mut all_htb1[0usize..s_stride], &mut all_htt0[0usize..s_stride], &mut all_htt1[0usize..s_stride],
        lbl_buf, &mut all_dummy[0usize..8usize],
        &mut all_res[0usize..r_stride]
      )
    } else {
      #tile(15)
      par for w in 0usize..n_shards {
        for _u in 0usize..1usize {
          bench_worker_pure(
            w, n_shards, n_triples, slab,
            t_boff, t_blen, t_ooff, t_olen, t_toff, t_tlen,
            diff3_mode, max_s, ht_cap, v_len, stk_len,
            &mut all_boff[(w * s_stride)..((w + 1usize) * s_stride)],
            &mut all_blen[(w * s_stride)..((w + 1usize) * s_stride)],
            &mut all_bids[(w * s_stride)..((w + 1usize) * s_stride)],
            &mut all_ooff[(w * s_stride)..((w + 1usize) * s_stride)],
            &mut all_olen[(w * s_stride)..((w + 1usize) * s_stride)],
            &mut all_oids[(w * s_stride)..((w + 1usize) * s_stride)],
            &mut all_toff[(w * s_stride)..((w + 1usize) * s_stride)],
            &mut all_tlen[(w * s_stride)..((w + 1usize) * s_stride)],
            &mut all_tids[(w * s_stride)..((w + 1usize) * s_stride)],
            &mut all_ht_packed[(w * ht_stride)..((w + 1usize) * ht_stride)],
            &mut all_mo[(w * s_stride)..((w + 1usize) * s_stride)],
            &mut all_mt[(w * s_stride)..((w + 1usize) * s_stride)],
            &mut all_ca[(w * id_stride)..((w + 1usize) * id_stride)],
            &mut all_cb[(w * id_stride)..((w + 1usize) * id_stride)],
            &mut all_pa[(w * id_stride)..((w + 1usize) * id_stride)],
            &mut all_pb[(w * id_stride)..((w + 1usize) * id_stride)],
            &mut all_canda[(w * s_stride)..((w + 1usize) * s_stride)],
            &mut all_candb[(w * s_stride)..((w + 1usize) * s_stride)],
            &mut all_lt[(w * s_stride)..((w + 1usize) * s_stride)],
            &mut all_li[(w * s_stride)..((w + 1usize) * s_stride)],
            &mut all_lp[(w * s_stride)..((w + 1usize) * s_stride)],
            &mut all_aa[(w * s_stride)..((w + 1usize) * s_stride)],
            &mut all_ab[(w * s_stride)..((w + 1usize) * s_stride)],
            &mut all_vf[(w * v_len)..((w + 1usize) * v_len)],
            &mut all_vb[(w * v_len)..((w + 1usize) * v_len)],
            &mut all_stk[(w * stk_len)..((w + 1usize) * stk_len)],
            &mut all_hob0[(w * s_stride)..((w + 1usize) * s_stride)],
            &mut all_hob1[(w * s_stride)..((w + 1usize) * s_stride)],
            &mut all_hoo0[(w * s_stride)..((w + 1usize) * s_stride)],
            &mut all_hoo1[(w * s_stride)..((w + 1usize) * s_stride)],
            &mut all_htb0[(w * s_stride)..((w + 1usize) * s_stride)],
            &mut all_htb1[(w * s_stride)..((w + 1usize) * s_stride)],
            &mut all_htt0[(w * s_stride)..((w + 1usize) * s_stride)],
            &mut all_htt1[(w * s_stride)..((w + 1usize) * s_stride)],
            lbl_buf, &mut all_dummy[(w * 8usize)..((w + 1usize) * 8usize)],
            &mut all_res[(w * r_stride)..((w + 1usize) * r_stride)]
          )
        }
      }
    }
    let t1: u64 = now_ns()

    // Deterministic order-independent reduction across triples 0..n_triples
    let mut tot_out: u64 = 0u64
    let mut tot_conf: u64 = 0u64
    let mut comb_hash: u64 = FNV_OFFSET
    for ti in 0usize..n_triples {
      let w_id: usize = ti % n_shards
      let slot: usize = ti / n_shards
      let rbase: usize = w_id * r_stride + slot * 3usize
      if rbase + 3usize <= all_res.len() {
        tot_out = tot_out + all_res[rbase]
        let h: u64 = all_res[rbase + 1usize]
        tot_conf = tot_conf + all_res[rbase + 2usize]
        for b in 0usize..8usize {
          comb_hash = fnv1a_update_byte(comb_hash, ((h >> ((b * 8usize) as u64)) & 255u64) as u8)
        }
      }
    }

    let elapsed_ns: u64 = if t1 > t0 { t1 - t0 } else { 1u64 }
    let ms_100: u64 = (elapsed_ns + 5000u64) / 10000u64

    stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;34;211;238m")
    stdout_str("BENCH_OK"); stdout_esc(color, "[0m")
    stdout_str(" jobs="); stdout_u64(if n_shards == 1usize { 1u64 } else { jobs as u64 })
    stdout_str(" triples="); stdout_u64(n_triples as u64)
    stdout_str(" base_lines="); stdout_u64(total_base_lines)
    stdout_str(" in_bytes="); stdout_u64(total_bytes as u64)
    stdout_str(" out_bytes="); stdout_u64(tot_out)
    stdout_str(" conflicts="); stdout_u64(tot_conf)
    stdout_str(" inner_ms="); stdout_fixed2(ms_100)
    stdout_str(" digest="); stdout_hex_u64(comb_hash)
    stdout_str("\n")
    return 0i32
  }
}

// ============================================================================
// 8. Built-In Selftest (12 Deterministic In-Memory Checks)
// ============================================================================

fn copy_lit(dst: &mut [u8], off: usize, s: str) -> usize {
  let n: usize = s.len()
  for i in 0usize..n {
    if off + i < dst.len() { dst[off + i] = str_byte(s, i) }
  }
  return n
}

fn check_merge_case(
  base_s: str, ours_s: str, theirs_s: str,
  diff3_mode: bool, resolve_mode: u8,
  expect_s: str, expect_conf: u64,
  digest_acc: &mut [u64]
) -> bool {
  region r {
    let nb: usize = base_s.len()
    let no: usize = ours_s.len()
    let nt: usize = theirs_s.len()
    let mut slab = alloc<u8>(nb + no + nt + 16usize) in r
    let _c1: usize = copy_lit(slab, 0usize, base_s)
    let _c2: usize = copy_lit(slab, nb, ours_s)
    let _c3: usize = copy_lit(slab, nb + no, theirs_s)

    let mut lo = alloc<u8>(8usize) in r
    let mut lb = alloc<u8>(8usize) in r
    let mut lt = alloc<u8>(8usize) in r
    let lol: usize = copy_lit(lo, 0usize, "ours")
    let lbl: usize = copy_lit(lb, 0usize, "base")
    let ltl: usize = copy_lit(lt, 0usize, "theirs")

    let mut out = alloc<u8>(nb + no + nt + 4096usize) in r
    let mut res = [0u64, 0u64, 0u64]
    let conf: u64 = merge3_mem(
      slab, 0usize, nb, nb, no, nb + no, nt,
      lo, lol, lb, lbl, lt, ltl,
      diff3_mode, resolve_mode,
      out, false, &mut res
    )
    let olen: usize = res[0usize] as usize
    digest_acc[0usize] = fnv1a_update(digest_acc[0usize], out, 0usize, olen)
    return conf == expect_conf && slice_eq_lit(out, 0usize, olen, expect_s)
  }
}

fn check_apply_case(
  tgt_s: str, pat_s: str,
  expect_rc: i32, expect_s: str,
  digest_acc: &mut [u64]
) -> bool {
  region r {
    let tl: usize = tgt_s.len()
    let pl: usize = pat_s.len()
    let mut tgt = alloc<u8>(tl + 8usize) in r
    let mut pat = alloc<u8>(pl + 8usize) in r
    let _c1: usize = copy_lit(tgt, 0usize, tgt_s)
    let _c2: usize = copy_lit(pat, 0usize, pat_s)
    let mut out = alloc<u8>(tl + pl + 1024usize) in r
    let mut olen = [0usize]
    let rc: i32 = apply_unified_patch_mem(tgt, tl, pat, pl, out, &mut olen, true)
    if rc != expect_rc { return false }
    if rc == 0i32 {
      digest_acc[0usize] = fnv1a_update(digest_acc[0usize], out, 0usize, olen[0usize])
      return slice_eq_lit(out, 0usize, olen[0usize], expect_s)
    }
    return true
  }
}

fn run_selftest(color: bool) -> i32 {
  let mut passed: u64 = 0u64
  let total: u64 = 12u64
  let mut dacc = [FNV_OFFSET]

  // 1. Clean non-overlapping 3-way merge
  if check_merge_case(
    "a\nb\nc\nd\ne\n", "A\nb\nc\nd\ne\n", "a\nb\nc\nd\nE\n",
    false, RESOLVE_CONFLICT, "A\nb\nc\nd\nE\n", 0u64, &mut dacc
  ) { passed = passed + 1u64 }

  // 2. Identical edit on both sides auto-resolves cleanly
  if check_merge_case(
    "a\nb\nc\n", "a\nX\nc\n", "a\nX\nc\n",
    false, RESOLVE_CONFLICT, "a\nX\nc\n", 0u64, &mut dacc
  ) { passed = passed + 1u64 }

  // 3. Standard overlapping conflict
  if check_merge_case(
    "a\nb\nc\n", "a\nB1\nc\n", "a\nB2\nc\n",
    false, RESOLVE_CONFLICT,
    "a\n<<<<<<< ours\nB1\n=======\nB2\n>>>>>>> theirs\nc\n", 1u64, &mut dacc
  ) { passed = passed + 1u64 }

  // 4. --diff3 ancestor conflict mode
  if check_merge_case(
    "a\nb\nc\n", "a\nB1\nc\n", "a\nB2\nc\n",
    true, RESOLVE_CONFLICT,
    "a\n<<<<<<< ours\nB1\n||||||| base\nb\n=======\nB2\n>>>>>>> theirs\nc\n", 1u64, &mut dacc
  ) { passed = passed + 1u64 }

  // 5. Partial overlap zealous prefix trimming (standard mode)
  if check_merge_case(
    "1\n2\n3\n4\n", "1\nX\nY\n4\n", "1\nX\nZ\n4\n",
    false, RESOLVE_CONFLICT,
    "1\nX\n<<<<<<< ours\nY\n=======\nZ\n>>>>>>> theirs\n4\n", 1u64, &mut dacc
  ) { passed = passed + 1u64 }

  // 6. CRLF preservation in clean and conflict merges
  if check_merge_case(
    "a\r\nb\r\nc\r\n", "a\r\nB1\r\nc\r\n", "a\r\nB2\r\nc\r\n",
    false, RESOLVE_CONFLICT,
    "a\r\n<<<<<<< ours\r\nB1\r\n=======\r\nB2\r\n>>>>>>> theirs\r\nc\r\n", 1u64, &mut dacc
  ) { passed = passed + 1u64 }

  // 7. No trailing newline preserved on clean merge
  if check_merge_case(
    "a\nb\nc", "A\nb\nc", "a\nb\nC",
    false, RESOLVE_CONFLICT, "A\nb\nC", 0u64, &mut dacc
  ) { passed = passed + 1u64 }

  // 8. Empty base with one-sided insert
  if check_merge_case(
    "", "hello\n", "",
    false, RESOLVE_CONFLICT, "hello\n", 0u64, &mut dacc
  ) { passed = passed + 1u64 }

  // 9. --ours / --theirs / --union conflict resolution
  if check_merge_case(
    "a\nb\nc\n", "a\nB1\nc\n", "a\nB2\nc\n",
    false, RESOLVE_UNION, "a\nB1\nB2\nc\n", 0u64, &mut dacc
  ) { passed = passed + 1u64 }

  // 10. Unified multi-hunk patch apply (success)
  if check_apply_case(
    "l1\nl2\nl3\nl4\nl5\nl6\n",
    "--- a\n+++ b\n@@ -1,3 +1,3 @@\n l1\n-l2\n+L2\n l3\n@@ -5,2 +5,3 @@\n l5\n+L5_5\n l6\n",
    0i32, "l1\nL2\nl3\nl4\nl5\nL5_5\nl6\n", &mut dacc
  ) { passed = passed + 1u64 }

  // 11. Unified patch apply rejects offset/fuzz mismatch (rc=1)
  if check_apply_case(
    "l1\nl2\nl3\n",
    "--- a\n+++ b\n@@ -2,2 +2,2 @@\n-l1\n+L1\n l2\n",
    1i32, "", &mut dacc
  ) { passed = passed + 1u64 }

  // 12. Unified patch apply with "\ No newline at end of file"
  if check_apply_case(
    "a\nb",
    "--- a\n+++ b\n@@ -1,2 +1,2 @@\n a\n-b\n\\ No newline at end of file\n+B\n\\ No newline at end of file\n",
    0i32, "a\nB", &mut dacc
  ) { passed = passed + 1u64 }

  if passed == total {
    stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;34;211;238m")
    stdout_str("SELFTEST PASS"); stdout_esc(color, "[0m")
    stdout_str(" passed="); stdout_u64(passed); stdout_str("/"); stdout_u64(total)
    stdout_str(" digest="); stdout_hex_u64(dacc[0usize])
    stdout_str("\n")
    return 0i32
  } else {
    stderr_str("SELFTEST FAIL passed=")
    stderr_u64(passed)
    stderr_str("/")
    stderr_u64(total)
    stderr_str("\n")
    return 1i32
  }
}

// ============================================================================
// 9. CLI Entrypoint (0=clean, 1=conflict/patch-fail, 2=CLI/IO/binary error)
// ============================================================================

fn arg_eq(buf: &[u8], len: usize, lit: str) -> bool {
  return slice_eq_lit(buf, 0usize, len, lit)
}

fn parse_pos_usize(buf: &[u8], len: usize) -> i64 {
  if len == 0usize { return -1i64 }
  let mut v: i64 = 0i64
  for i in 0usize..len {
    let c: u8 = buf[i]
    if c < 48u8 || c > 57u8 { return -1i64 }
    v = v * 10i64 + ((c - 48u8) as i64)
    if v > 1000000i64 { return -1i64 }
  }
  return v
}

fn print_help(color: bool) -> () {
  stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;168;85;247m")
  stdout_str("phase_merge3"); stdout_esc(color, "[0m")
  stdout_str(" - Pure-Phase Zero-Unsafe 3-Way Merge Engine & Unified Patch Applier\n\n")
  stdout_str("Usage:\n")
  stdout_str("  phase_merge3 merge3 <base> <ours> <theirs> [--diff3] [--ours|--theirs|--union] [-L <label>]... [-o <out>] [--no-color]\n")
  stdout_str("  phase_merge3 apply <target> <patch> [-o <out> | --in-place] [--no-color]\n")
  stdout_str("  phase_merge3 bench <manifest> [--jobs 1|15|par] [--diff3] [--no-color]\n")
  stdout_str("  phase_merge3 selftest [--no-color]\n")
}

fn main() -> i32 {
  region mr {
    let argc_i: i64 = cli_arg_count()
    let argc: usize = if argc_i < 0i64 { 0usize } else { argc_i as usize }
    let mut color: bool = !has_no_color_env()

    let mut tmp = alloc<u8>(4096usize) in mr
    let mut cmd = alloc<u8>(64usize) in mr
    let mut cmd_len: usize = 0usize

    let mut p0 = alloc<u8>(4096usize) in mr
    let mut p0_len: usize = 0usize
    let mut p1 = alloc<u8>(4096usize) in mr
    let mut p1_len: usize = 0usize
    let mut p2 = alloc<u8>(4096usize) in mr
    let mut p2_len: usize = 0usize
    let mut pos_count: usize = 0usize

    let mut out_p = alloc<u8>(4096usize) in mr
    let mut out_pl: usize = 0usize
    let mut lbl_o = alloc<u8>(4096usize) in mr
    let mut lbl_o_len: usize = 0usize
    let mut lbl_b = alloc<u8>(4096usize) in mr
    let mut lbl_b_len: usize = 0usize
    let mut lbl_t = alloc<u8>(4096usize) in mr
    let mut lbl_t_len: usize = 0usize
    let mut lbl_count: usize = 0usize

    let mut diff3_mode: bool = false
    let mut resolve_mode: u8 = RESOLVE_CONFLICT
    let mut in_place: bool = false
    let mut jobs: usize = 15usize
    let mut want_help: bool = false

    let mut ai: usize = 1usize
    while ai < argc {
      let n_i: i64 = cli_arg_bytes(ai, tmp)
      let n: usize = if n_i < 0i64 { 0usize } else { n_i as usize }
      if arg_eq(tmp, n, "--no-color") {
        color = false
      } else if arg_eq(tmp, n, "-h") || arg_eq(tmp, n, "--help") {
        want_help = true
      } else if arg_eq(tmp, n, "--diff3") {
        diff3_mode = true
      } else if arg_eq(tmp, n, "--ours") {
        resolve_mode = RESOLVE_OURS
      } else if arg_eq(tmp, n, "--theirs") {
        resolve_mode = RESOLVE_THEIRS
      } else if arg_eq(tmp, n, "--union") {
        resolve_mode = RESOLVE_UNION
      } else if arg_eq(tmp, n, "--in-place") || arg_eq(tmp, n, "-i") {
        in_place = true
      } else if arg_eq(tmp, n, "-o") || arg_eq(tmp, n, "--output") {
        if ai + 1usize >= argc { stderr_str("phase_merge3: -o requires a path\n"); return 2i32 }
        ai = ai + 1usize
        let vn_i: i64 = cli_arg_bytes(ai, tmp)
        let vn: usize = if vn_i < 0i64 { 0usize } else { vn_i as usize }
        if vn == 0usize || vn > 4060usize { stderr_str("phase_merge3: invalid output path\n"); return 2i32 }
        for k in 0usize..vn { out_p[k] = tmp[k] }
        out_pl = vn
      } else if arg_eq(tmp, n, "-L") {
        if ai + 1usize >= argc { stderr_str("phase_merge3: -L requires a label\n"); return 2i32 }
        ai = ai + 1usize
        let vn_i: i64 = cli_arg_bytes(ai, tmp)
        let vn: usize = if vn_i < 0i64 { 0usize } else { vn_i as usize }
        if vn > 4095usize { stderr_str("phase_merge3: label too long\n"); return 2i32 }
        if lbl_count == 0usize {
          for k in 0usize..vn { lbl_o[k] = tmp[k] }
          lbl_o_len = vn
        } else if lbl_count == 1usize {
          for k in 0usize..vn { lbl_b[k] = tmp[k] }
          lbl_b_len = vn
        } else if lbl_count == 2usize {
          for k in 0usize..vn { lbl_t[k] = tmp[k] }
          lbl_t_len = vn
        } else {
          stderr_str("phase_merge3: at most three -L labels allowed\n")
          return 2i32
        }
        lbl_count = lbl_count + 1usize
      } else if arg_eq(tmp, n, "--jobs") {
        if ai + 1usize >= argc { stderr_str("phase_merge3: --jobs requires a value\n"); return 2i32 }
        ai = ai + 1usize
        let vn_i: i64 = cli_arg_bytes(ai, tmp)
        let vn: usize = if vn_i < 0i64 { 0usize } else { vn_i as usize }
        if arg_eq(tmp, vn, "par") {
          jobs = 15usize
        } else {
          let v: i64 = parse_pos_usize(tmp, vn)
          if v <= 0i64 || v > 256i64 { stderr_str("phase_merge3: invalid --jobs\n"); return 2i32 }
          jobs = v as usize
        }
      } else if n > 0usize && tmp[0usize] == 45u8 {
        stderr_str("phase_merge3: unknown flag: ")
        stderr_slice(tmp, 0usize, n)
        stderr_str("\n")
        return 2i32
      } else if cmd_len == 0usize {
        if n > 63usize { stderr_str("phase_merge3: unknown command\n"); return 2i32 }
        for k in 0usize..n { cmd[k] = tmp[k] }
        cmd_len = n
      } else {
        if n > 4095usize { stderr_str("phase_merge3: path too long\n"); return 2i32 }
        if pos_count == 0usize {
          for k in 0usize..n { p0[k] = tmp[k] }
          p0_len = n
        } else if pos_count == 1usize {
          for k in 0usize..n { p1[k] = tmp[k] }
          p1_len = n
        } else if pos_count == 2usize {
          for k in 0usize..n { p2[k] = tmp[k] }
          p2_len = n
        } else {
          stderr_str("phase_merge3: too many positional arguments\n")
          return 2i32
        }
        pos_count = pos_count + 1usize
      }
      ai = ai + 1usize
    }

    if want_help || cmd_len == 0usize {
      print_help(color)
      return 0i32
    }

    if arg_eq(cmd, cmd_len, "selftest") {
      if pos_count > 0usize { stderr_str("phase_merge3: selftest takes no positional arguments\n"); return 2i32 }
      return run_selftest(color)
    } else if arg_eq(cmd, cmd_len, "merge3") {
      if pos_count != 3usize {
        stderr_str("phase_merge3: merge3 requires <base> <ours> <theirs>\n")
        return 2i32
      }
      if in_place {
        stderr_str("phase_merge3: --in-place is only valid for apply\n")
        return 2i32
      }
      // Default labels to the provided file paths (ours, base, theirs)
      if lbl_count == 0usize {
        if p1_len <= lbl_o.len() && p1_len <= p1.len() { for k in 0usize..p1_len { lbl_o[k] = p1[k] } }
        lbl_o_len = p1_len
        if p0_len <= lbl_b.len() && p0_len <= p0.len() { for k in 0usize..p0_len { lbl_b[k] = p0[k] } }
        lbl_b_len = p0_len
        if p2_len <= lbl_t.len() && p2_len <= p2.len() { for k in 0usize..p2_len { lbl_t[k] = p2[k] } }
        lbl_t_len = p2_len
      } else if lbl_count == 1usize {
        if p0_len <= lbl_b.len() && p0_len <= p0.len() { for k in 0usize..p0_len { lbl_b[k] = p0[k] } }
        lbl_b_len = p0_len
        if p2_len <= lbl_t.len() && p2_len <= p2.len() { for k in 0usize..p2_len { lbl_t[k] = p2[k] } }
        lbl_t_len = p2_len
      } else if lbl_count == 2usize {
        if p2_len <= lbl_t.len() && p2_len <= p2.len() { for k in 0usize..p2_len { lbl_t[k] = p2[k] } }
        lbl_t_len = p2_len
      }
      return cmd_merge3(
        p0, p0_len, p1, p1_len, p2, p2_len,
        lbl_o, lbl_o_len, lbl_b, lbl_b_len, lbl_t, lbl_t_len,
        out_p, out_pl, diff3_mode, resolve_mode
      )
    } else if arg_eq(cmd, cmd_len, "apply") {
      if pos_count != 2usize {
        stderr_str("phase_merge3: apply requires <target> <patch>\n")
        return 2i32
      }
      if in_place && out_pl > 0usize {
        stderr_str("phase_merge3: cannot combine --in-place and -o\n")
        return 2i32
      }
      return cmd_apply(p0, p0_len, p1, p1_len, out_p, out_pl, in_place)
    } else if arg_eq(cmd, cmd_len, "bench") {
      if pos_count != 1usize {
        stderr_str("phase_merge3: bench requires <manifest>\n")
        return 2i32
      }
      return cmd_bench(p0, p0_len, jobs, diff3_mode, color)
    } else {
      stderr_str("phase_merge3: unknown command: ")
      stderr_slice(cmd, 0usize, cmd_len)
      stderr_str("\n")
      return 2i32
    }
  }
}
