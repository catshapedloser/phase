// phase_sort: Pure safe Phase replacement for BSD /usr/bin/sort (LC_ALL=C).
//
// Features:
//   - Default lexicographic byte-order sort (iterative 256-way MSD radix sort + insertion sort)
//   - -r (reverse), -n (numeric, exact arbitrary-precision decimal + i64 fast path)
//   - -u (unique by key), -f (ASCII case-folding), -c (check sorted, rc=1 on disorder)
//   - -k POS1[,POS2] (1-based fields, optional .CHAR, per-key r/n/f modifiers, up to 16 keys)
//   - -t SEP (single-byte field separator), -o FILE (output file, safe in-place)
//   - Combined short flags (-rn, -rnu, -fu, -cu, etc.), attached args (-k2n, -t,, -oout)
//   - -- end-of-options, stdin default and "-" sentinel, multiple input files
//   - NO_COLOR=1 clean (zero ANSI escape codes ever)
//   - Fail-closed on bad flags, invalid -k/-t/-o, missing/unreadable/unwritable files (rc=2, stdout=0 B)
//   - Zero unsafe, zero unproven phasec verify contracts, libSystem.B.dylib only.

use std::fs::{open_ro, creat_file, lseek_fd, read_fd_range, write_fd_range, close_fd, seek_set, seek_end}

// ---------- Low-level buffer & stderr helpers ----------

fn b_push(out: &mut [u8], pos: usize, ch: u8) -> usize {
  if pos < out.len() {
    out[pos] = ch
    return pos + 1usize
  }
  return pos
}

fn b_push_str(out: &mut [u8], pos: usize, s: str) -> usize {
  let mut p: usize = pos
  let n: usize = s.len()
  let out_len: usize = out.len()
  let mut i: usize = 0usize
  while i < n && p < out_len {
    out[p] = str_byte(s, i)
    p = p + 1usize
    i = i + 1usize
  }
  return p
}

fn b_push_bytes(out: &mut [u8], pos: usize, src: &[u8], off: usize, n: usize) -> usize {
  let mut p: usize = pos
  let out_len: usize = out.len()
  let src_len: usize = src.len()
  let mut i: usize = 0usize
  while i < n && p < out_len {
    let idx: usize = off + i
    if idx >= src_len {
      break
    }
    out[p] = src[idx]
    p = p + 1usize
    i = i + 1usize
  }
  return p
}

fn b_push_u64(out: &mut [u8], pos: usize, v_in: u64) -> usize {
  let mut digits: [u8; 24] = [
    0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
    0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
    0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8
  ]
  let mut n: usize = 0usize
  let mut v: u64 = v_in
  if v == 0u64 {
    digits[0] = 48u8
    n = 1usize
  } else {
    while v > 0u64 && n < 24usize {
      digits[n] = (48u64 + (v % 10u64)) as u8
      v = v / 10u64
      n = n + 1usize
    }
  }
  let mut p: usize = pos
  while n > 0usize {
    n = n - 1usize
    p = b_push(out, p, digits[n])
  }
  return p
}

fn write_all_fd(fd: i32, buf: &[u8], len: usize) -> bool
  requires len <= buf.len()
{
  let mut off: usize = 0usize
  while off < len {
    let rem: usize = len - off
    let wn: i64 = write_fd_range(fd, &buf[off..len], rem)
    if wn <= 0i64 {
      return false
    }
    off = off + (wn as usize)
  }
  return true
}

fn open_readonly(path: &[u8], path_len: usize) -> i32
  requires path_len <= path.len()
{
  if path_len == 0usize || path_len >= 4096usize {
    return -1i32
  }
  let mut i: usize = 0usize
  while i < path_len {
    if path[i] == 0u8 {
      return -1i32
    }
    i = i + 1usize
  }
  return open_ro(&path[0usize..path_len])
}

fn open_output_creat(path: &[u8], path_len: usize) -> i32
  requires path_len <= path.len()
{
  if path_len == 0usize || path_len >= 4096usize {
    return -1i32
  }
  let mut i: usize = 0usize
  while i < path_len {
    if path[i] == 0u8 {
      return -1i32
    }
    i = i + 1usize
  }
  return creat_file(&path[0usize..path_len], 420i32)
}

fn emit_err_str(errbuf: &mut [u8], msg: str) {
  let p: usize = b_push_str(errbuf, 0usize, msg)
  let _w: i64 = write_stderr_bytes(&errbuf[0..p])
}

fn emit_illegal_opt(errbuf: &mut [u8], bad: u8) {
  let mut p: usize = 0usize
  p = b_push_str(errbuf, p, "phase_sort: invalid option -- ")
  p = b_push(errbuf, p, bad)
  p = b_push_str(errbuf, p, "\nusage: phase_sort [-cfnru] [-k POS1[,POS2]] [-t SEP] [-o FILE] [file ...]\n")
  let _w: i64 = write_stderr_bytes(&errbuf[0..p])
}

fn emit_file_err(errbuf: &mut [u8], path: &[u8], path_len: usize, msg: str) {
  let mut p: usize = 0usize
  p = b_push_str(errbuf, p, "phase_sort: ")
  p = b_push_bytes(errbuf, p, path, 0usize, path_len)
  p = b_push_str(errbuf, p, ": ")
  p = b_push_str(errbuf, p, msg)
  p = b_push(errbuf, p, 10u8)
  let _w: i64 = write_stderr_bytes(&errbuf[0..p])
}

fn emit_disorder(errbuf: &mut [u8], fname: &[u8], fname_len: usize, lineno: u64, data: &[u8], start: usize, len: usize) {
  let mut p: usize = 0usize
  p = b_push_str(errbuf, p, "sort: ")
  p = b_push_bytes(errbuf, p, fname, 0usize, fname_len)
  p = b_push(errbuf, p, 58u8)
  p = b_push_u64(errbuf, p, lineno)
  p = b_push_str(errbuf, p, ": disorder: ")
  p = b_push_bytes(errbuf, p, data, start, len)
  p = b_push(errbuf, p, 10u8)
  let _w: i64 = write_stderr_bytes(&errbuf[0..p])
}

// ---------- Key spec parsing ----------
// Each key occupies 8 usize slots in `keys`:
//   [0] = f1 (1-based field)
//   [1] = c1 (1-based char offset in f1; 0 means 1)
//   [2] = f2 (1-based end field; 0 means end of line)
//   [3] = c2 (1-based char end in f2; 0 means end of field f2)
//   [4] = has_mod (1 if any r/n/f specified on this key)
//   [5] = mod_r (1 if -r)
//   [6] = mod_n (1 if -n)
//   [7] = mod_f (1 if -f)

fn parse_pos_num(arg: &[u8], len: usize, pos_in: usize, out_val: &mut [usize], idx: usize) -> usize {
  let mut p: usize = pos_in
  let mut v: usize = 0usize
  let mut digits: usize = 0usize
  while p < len {
    let b: u8 = arg[p]
    if b >= 48u8 && b <= 57u8 {
      let d: usize = (b - 48u8) as usize
      if v > 100000000usize {
        return 0usize
      }
      v = v * 10usize + d
      digits = digits + 1usize
      p = p + 1usize
    } else {
      break
    }
  }
  if digits == 0usize {
    return 0usize
  }
  if idx < out_val.len() {
    out_val[idx] = v
  }
  return p
}

fn parse_key_spec(arg: &[u8], len: usize, keys: &mut [usize], kidx: usize, tmp: &mut [usize]) -> bool {
  if kidx >= 16usize || len == 0usize {
    return false
  }
  let base: usize = kidx * 8usize
  if base + 8usize > keys.len() || tmp.len() < 4usize {
    return false
  }
  let mut f1: usize = 0usize
  let mut c1: usize = 0usize
  let mut f2: usize = 0usize
  let mut c2: usize = 0usize
  let mut has_mod: usize = 0usize
  let mut mr: usize = 0usize
  let mut mn: usize = 0usize
  let mut mf: usize = 0usize

  let mut p: usize = parse_pos_num(arg, len, 0usize, tmp, 0usize)
  if p == 0usize {
    return false
  }
  f1 = tmp[0]
  if f1 == 0usize {
    return false
  }
  if p < len && arg[p] == 46u8 {
    p = parse_pos_num(arg, len, p + 1usize, tmp, 1usize)
    if p == 0usize {
      return false
    }
    c1 = tmp[1]
    if c1 == 0usize {
      return false
    }
  }
  while p < len {
    let ch: u8 = arg[p]
    if ch == 114u8 {
      mr = 1usize
      has_mod = 1usize
      p = p + 1usize
    } else if ch == 110u8 {
      mn = 1usize
      has_mod = 1usize
      p = p + 1usize
    } else if ch == 102u8 {
      mf = 1usize
      has_mod = 1usize
      p = p + 1usize
    } else if ch == 44u8 {
      p = p + 1usize
      break
    } else {
      return false
    }
  }
  if p > 0usize && p <= len && arg[p - 1usize] == 44u8 {
    if p >= len {
      return false
    }
    p = parse_pos_num(arg, len, p, tmp, 2usize)
    if p == 0usize {
      return false
    }
    f2 = tmp[2]
    if f2 == 0usize {
      return false
    }
    if p < len && arg[p] == 46u8 {
      p = parse_pos_num(arg, len, p + 1usize, tmp, 3usize)
      if p == 0usize {
        return false
      }
      c2 = tmp[3]
      // Note: .0 means end of field f2 in POSIX sort; allow c2 >= 0
    }
    while p < len {
      let ch: u8 = arg[p]
      if ch == 114u8 {
        mr = 1usize
        has_mod = 1usize
        p = p + 1usize
      } else if ch == 110u8 {
        mn = 1usize
        has_mod = 1usize
        p = p + 1usize
      } else if ch == 102u8 {
        mf = 1usize
        has_mod = 1usize
        p = p + 1usize
      } else {
        return false
      }
    }
  }

  keys[base] = f1
  keys[base + 1usize] = c1
  keys[base + 2usize] = f2
  keys[base + 3usize] = c2
  keys[base + 4usize] = has_mod
  keys[base + 5usize] = mr
  keys[base + 6usize] = mn
  keys[base + 7usize] = mf
  return true
}

// ---------- Field extraction & comparison ----------

fn is_blank(b: u8) -> bool {
  return b == 32u8 || b == 9u8
}

fn fold_upper(b: u8) -> u8 {
  if b >= 97u8 && b <= 122u8 {
    return b - 32u8
  }
  return b
}

// Returns start offset (relative to line start `0..line_len`) of 1-based field `field_no`.
// If `want_end` is true, returns end offset (exclusive) of `field_no`.
fn find_field_bound(data: &[u8], lstart: usize, llen: usize, field_no: usize, has_sep: bool, sep: u8, want_end: bool) -> usize {
  let dlen: usize = data.len()
  let mut end_abs: usize = lstart + llen
  if end_abs > dlen {
    end_abs = dlen
  }
  if has_sep {
    let mut cur_field: usize = 1usize
    let mut i: usize = lstart
    let mut fstart: usize = lstart
    while i < end_abs {
      if data[i] == sep {
        if cur_field == field_no {
          if want_end {
            return i - lstart
          }
          return fstart - lstart
        }
        cur_field = cur_field + 1usize
        fstart = i + 1usize
      }
      i = i + 1usize
    }
    if cur_field == field_no {
      if want_end {
        return end_abs - lstart
      }
      return fstart - lstart
    }
    return end_abs - lstart
  } else {
    // POSIX blank-transition fields: leading blanks belong to field 1.
    // Subsequent fields begin at the blank run following a non-blank run.
    if field_no == 1usize && !want_end {
      return 0usize
    }
    let mut cur_field: usize = 1usize
    let mut i: usize = lstart
    let mut fstart: usize = lstart
    let mut seen_nonblank: bool = false
    while i < end_abs {
      let b: u8 = data[i]
      if is_blank(b) {
        if seen_nonblank {
          if cur_field == field_no && want_end {
            return i - lstart
          }
          cur_field = cur_field + 1usize
          fstart = i
          seen_nonblank = false
          if cur_field == field_no && !want_end {
            return fstart - lstart
          }
        }
      } else {
        seen_nonblank = true
      }
      i = i + 1usize
    }
    if cur_field == field_no {
      if want_end {
        return end_abs - lstart
      }
      return fstart - lstart
    }
    return end_abs - lstart
  }
}

fn extract_key_range(
  data: &[u8],
  lstart: usize,
  llen: usize,
  f1: usize,
  c1: usize,
  f2: usize,
  c2: usize,
  has_sep: bool,
  sep: u8,
  out_range: &mut [usize]
) {
  let mut ks: usize = find_field_bound(data, lstart, llen, f1, has_sep, sep, false)
  let c1_off: usize = if c1 > 1usize { c1 - 1usize } else { 0usize }
  if ks + c1_off <= llen {
    ks = ks + c1_off
  } else {
    ks = llen
  }

  let mut ke: usize = llen
  if f2 > 0usize {
    if c2 == 0usize {
      ke = find_field_bound(data, lstart, llen, f2, has_sep, sep, true)
    } else {
      let f2s: usize = find_field_bound(data, lstart, llen, f2, has_sep, sep, false)
      let f2e: usize = find_field_bound(data, lstart, llen, f2, has_sep, sep, true)
      if f2s + c2 <= f2e {
        ke = f2s + c2
      } else {
        ke = f2e
      }
    }
  }
  if ke < ks {
    ke = ks
  }
  if out_range.len() >= 2usize {
    out_range[0] = lstart + ks
    out_range[1] = ke - ks
  }
}

fn cmp_bytes(data: &[u8], s1: usize, l1: usize, s2: usize, l2: usize, fold_case: bool) -> i32 {
  let dlen: usize = data.len()
  let mut min_len: usize = l1
  if l2 < min_len {
    min_len = l2
  }
  let mut i: usize = 0usize
  if !fold_case {
    while i < min_len {
      let a_idx: usize = s1 + i
      let b_idx: usize = s2 + i
      if a_idx >= dlen || b_idx >= dlen {
        break
      }
      let a: u8 = data[a_idx]
      let b: u8 = data[b_idx]
      if a != b {
        if a < b {
          return -1i32
        }
        return 1i32
      }
      i = i + 1usize
    }
  } else {
    while i < min_len {
      let a_idx: usize = s1 + i
      let b_idx: usize = s2 + i
      if a_idx >= dlen || b_idx >= dlen {
        break
      }
      let a: u8 = fold_upper(data[a_idx])
      let b: u8 = fold_upper(data[b_idx])
      if a != b {
        if a < b {
          return -1i32
        }
        return 1i32
      }
      i = i + 1usize
    }
  }
  if l1 < l2 {
    return -1i32
  }
  if l1 > l2 {
    return 1i32
  }
  return 0i32
}

// Parse a POSIX numeric field slice into out[0..5]:
//   out[0] = neg (1 if negative non-zero, 0 otherwise)
//   out[1] = istart (absolute index of first non-zero int digit)
//   out[2] = ilen (count of int digits from first non-zero)
//   out[3] = fstart (absolute index of first frac digit)
//   out[4] = flen (count of frac digits trimmed of trailing zeros)
fn parse_numeric(data: &[u8], start: usize, len: usize, out: &mut [usize]) {
  let dlen: usize = data.len()
  let mut end_abs: usize = start + len
  if end_abs > dlen {
    end_abs = dlen
  }
  let mut i: usize = start
  while i < end_abs && is_blank(data[i]) {
    i = i + 1usize
  }
  let mut neg: usize = 0usize
  if i < end_abs && data[i] == 45u8 {
    neg = 1usize
    i = i + 1usize
  }
  // Integer digits: skip leading zeros
  while i < end_abs && data[i] == 48u8 {
    i = i + 1usize
  }
  let istart: usize = i
  while i < end_abs && data[i] >= 48u8 && data[i] <= 57u8 {
    i = i + 1usize
  }
  let ilen: usize = i - istart

  // Optional decimal point + fractional digits (trim trailing zeros)
  let mut fstart: usize = i
  let mut flen: usize = 0usize
  if i < end_abs && data[i] == 46u8 {
    i = i + 1usize
    fstart = i
    let mut last_nz: usize = i
    let mut any_nz: bool = false
    while i < end_abs && data[i] >= 48u8 && data[i] <= 57u8 {
      if data[i] != 48u8 {
        last_nz = i + 1usize
        any_nz = true
      }
      i = i + 1usize
    }
    if any_nz {
      flen = last_nz - fstart
    }
  }
  if ilen == 0usize && flen == 0usize {
    neg = 0usize
  }
  if out.len() >= 5usize {
    out[0] = neg
    out[1] = istart
    out[2] = ilen
    out[3] = fstart
    out[4] = flen
  }
}

fn cmp_numeric(data: &[u8], s1: usize, l1: usize, s2: usize, l2: usize, p1: &mut [usize], p2: &mut [usize]) -> i32 {
  parse_numeric(data, s1, l1, p1)
  parse_numeric(data, s2, l2, p2)
  if p1.len() < 5usize || p2.len() < 5usize {
    return 0i32
  }
  let neg1: usize = p1[0]
  let neg2: usize = p2[0]
  if neg1 != neg2 {
    if neg1 == 1usize {
      return -1i32
    }
    return 1i32
  }
  let is1: usize = p1[1]
  let il1: usize = p1[2]
  let fs1: usize = p1[3]
  let fl1: usize = p1[4]

  let is2: usize = p2[1]
  let il2: usize = p2[2]
  let fs2: usize = p2[3]
  let fl2: usize = p2[4]

  let mut mag: i32 = 0i32
  if il1 < il2 {
    mag = -1i32
  } else if il1 > il2 {
    mag = 1i32
  } else {
    mag = cmp_bytes(data, is1, il1, is2, il2, false)
    if mag == 0i32 {
      mag = cmp_bytes(data, fs1, fl1, fs2, fl2, false)
    }
  }
  if neg1 == 1usize {
    return 0i32 - mag
  }
  return mag
}

fn cmp_lines_key(
  data: &[u8],
  s1: usize,
  l1: usize,
  s2: usize,
  l2: usize,
  opt_r: bool,
  opt_n: bool,
  opt_f: bool,
  has_sep: bool,
  sep: u8,
  keys: &[usize],
  num_keys: usize,
  kr1: &mut [usize],
  kr2: &mut [usize],
  np1: &mut [usize],
  np2: &mut [usize]
) -> i32 {
  if num_keys == 0usize {
    let mut c: i32 = 0i32
    if opt_n {
      c = cmp_numeric(data, s1, l1, s2, l2, np1, np2)
    } else {
      c = cmp_bytes(data, s1, l1, s2, l2, opt_f)
    }
    if opt_r {
      return 0i32 - c
    }
    return c
  }
  let mut k: usize = 0usize
  while k < num_keys {
    let base: usize = k * 8usize
    if base + 8usize > keys.len() {
      break
    }
    let f1: usize = keys[base]
    let c1: usize = keys[base + 1usize]
    let f2: usize = keys[base + 2usize]
    let c2: usize = keys[base + 3usize]
    let has_mod: bool = keys[base + 4usize] != 0usize
    let kr: bool = if has_mod { keys[base + 5usize] != 0usize } else { opt_r }
    let kn: bool = if has_mod { keys[base + 6usize] != 0usize } else { opt_n }
    let kf: bool = if has_mod { keys[base + 7usize] != 0usize } else { opt_f }
    extract_key_range(data, s1, l1, f1, c1, f2, c2, has_sep, sep, kr1)
    extract_key_range(data, s2, l2, f1, c1, f2, c2, has_sep, sep, kr2)
    if kr1.len() < 2usize || kr2.len() < 2usize {
      break
    }
    let mut c: i32 = 0i32
    if kn {
      c = cmp_numeric(data, kr1[0], kr1[1], kr2[0], kr2[1], np1, np2)
    } else {
      c = cmp_bytes(data, kr1[0], kr1[1], kr2[0], kr2[1], kf)
    }
    if c != 0i32 {
      if kr {
        return 0i32 - c
      }
      return c
    }
    k = k + 1usize
  }
  return 0i32
}

fn cmp_lines_full(
  data: &[u8],
  s1: usize,
  l1: usize,
  s2: usize,
  l2: usize,
  opt_r: bool,
  opt_n: bool,
  opt_f: bool,
  opt_u: bool,
  has_sep: bool,
  sep: u8,
  keys: &[usize],
  num_keys: usize,
  kr1: &mut [usize],
  kr2: &mut [usize],
  np1: &mut [usize],
  np2: &mut [usize]
) -> i32 {
  let c: i32 = cmp_lines_key(data, s1, l1, s2, l2, opt_r, opt_n, opt_f, has_sep, sep, keys, num_keys, kr1, kr2, np1, np2)
  if c != 0i32 || opt_u {
    return c
  }
  // Last-resort whole-line LC_ALL=C comparison (reversed if global -r)
  let t: i32 = cmp_bytes(data, s1, l1, s2, l2, false)
  if opt_r {
    return 0i32 - t
  }
  return t
}

fn swap_line(starts: &mut [u32], lens: &mut [u32], i: usize, j: usize) {
  if i == j {
    return
  }
  if i < starts.len() && j < starts.len() && i < lens.len() && j < lens.len() {
    let ts: u32 = starts[i]
    let tl: u32 = lens[i]
    starts[i] = starts[j]
    lens[i] = lens[j]
    starts[j] = ts
    lens[j] = tl
  }
}

// ---------- Fast path 1: Iterative 256-way MSD radix sort (default LC_ALL=C) ----------

fn byte_at_depth(data: &[u8], start: usize, len: usize, depth: usize) -> usize {
  if depth >= len {
    return 0usize
  }
  let idx: usize = start + depth
  if idx >= data.len() {
    return 0usize
  }
  return (data[idx] as usize) + 1usize
}

fn insertion_sort_lex(data: &[u8], starts: &mut [u32], lens: &mut [u32], lo: usize, hi: usize, depth: usize) {
  let slen: usize = starts.len()
  let llen: usize = lens.len()
  if hi <= lo + 1usize || hi > slen || hi > llen {
    return
  }
  let mut i: usize = lo + 1usize
  while i < hi {
    let ks: u32 = starts[i]
    let kl: u32 = lens[i]
    let mut j: usize = i
    while j > lo {
      let ps: usize = starts[j - 1usize] as usize
      let pl: usize = lens[j - 1usize] as usize
      let d1: usize = if depth < pl { pl - depth } else { 0usize }
      let d2: usize = if depth < (kl as usize) { (kl as usize) - depth } else { 0usize }
      let s1: usize = if depth < pl { ps + depth } else { ps + pl }
      let s2: usize = if depth < (kl as usize) { (ks as usize) + depth } else { (ks as usize) + (kl as usize) }
      if cmp_bytes(data, s1, d1, s2, d2, false) > 0i32 {
        starts[j] = starts[j - 1usize]
        lens[j] = lens[j - 1usize]
        j = j - 1usize
      } else {
        break
      }
    }
    starts[j] = ks
    lens[j] = kl
    i = i + 1usize
  }
}

fn msd_radix_sort(data: &[u8], starts: &mut [u32], lens: &mut [u32], n: usize) {
  if n <= 1usize {
    return
  }
  if n <= 32usize {
    insertion_sort_lex(data, starts, lens, 0usize, n, 0usize)
    return
  }
  region r {
    let mut tmp_s = alloc<u32>(n) in r
    let mut tmp_l = alloc<u32>(n) in r
    let max_stack: usize = 8192usize
    let mut st_lo = alloc<usize>(max_stack) in r
    let mut st_hi = alloc<usize>(max_stack) in r
    let mut st_dp = alloc<usize>(max_stack) in r
    let mut counts = alloc<usize>(257usize) in r
    let mut heads = alloc<usize>(257usize) in r
    let mut tails = alloc<usize>(257usize) in r
    let mut kr1 = alloc<usize>(2usize) in r
    let mut kr2 = alloc<usize>(2usize) in r
    let mut np1 = alloc<usize>(5usize) in r
    let mut np2 = alloc<usize>(5usize) in r

    let mut sp: usize = 0usize
    st_lo[0] = 0usize
    st_hi[0] = n
    st_dp[0] = 0usize
    sp = 1usize

    let slen: usize = starts.len()
    let llen: usize = lens.len()

    while sp > 0usize {
      sp = sp - 1usize
      let lo: usize = st_lo[sp]
      let hi: usize = st_hi[sp]
      let dp: usize = st_dp[sp]
      if hi <= lo + 1usize || hi > slen || hi > llen {
        continue
      }
      let count: usize = hi - lo
      if count <= 32usize {
        insertion_sort_lex(data, starts, lens, lo, hi, dp)
        continue
      }
      if dp >= 64usize || sp + 260usize >= max_stack {
        // Every line here has the same first `dp` bytes: step past them,
        // merge sort what is left, and step back.
        let skip: u32 = dp as u32
        let mut q: usize = lo
        while q < hi {
          starts[q] = starts[q] + skip
          lens[q] = lens[q] - skip
          q = q + 1usize
        }
        merge_sort_general(data, starts, lens, tmp_s, tmp_l, lo, hi, false, false, false, false, 0u8, st_lo, 0usize, kr1, kr2, np1, np2)
        q = lo
        while q < hi {
          starts[q] = starts[q] - skip
          lens[q] = lens[q] + skip
          q = q + 1usize
        }
        continue
      }

      // Reset bucket counts
      let mut b: usize = 0usize
      while b < 257usize {
        counts[b] = 0usize
        b = b + 1usize
      }
      let mut i: usize = lo
      while i < hi {
        let bk: usize = byte_at_depth(data, starts[i] as usize, lens[i] as usize, dp)
        counts[bk] = counts[bk] + 1usize
        i = i + 1usize
      }
      // Compute prefix offsets inside [lo..hi]
      let mut off: usize = 0usize
      b = 0usize
      while b < 257usize {
        heads[b] = off
        tails[b] = off
        off = off + counts[b]
        b = b + 1usize
      }
      // Scatter into tmp arrays
      i = lo
      while i < hi {
        let s: u32 = starts[i]
        let l: u32 = lens[i]
        let bk: usize = byte_at_depth(data, s as usize, l as usize, dp)
        let dst: usize = tails[bk]
        if dst < n {
          tmp_s[dst] = s
          tmp_l[dst] = l
        }
        tails[bk] = dst + 1usize
        i = i + 1usize
      }
      // Copy back into starts/lens
      i = 0usize
      while i < count {
        starts[lo + i] = tmp_s[i]
        lens[lo + i] = tmp_l[i]
        i = i + 1usize
      }
      // Push non-trivial buckets (bucket 0 are strings that ended at `dp` -> already sorted)
      b = 256usize
      while b >= 1usize {
        let sz: usize = counts[b]
        if sz > 1usize && sp < max_stack {
          st_lo[sp] = lo + heads[b]
          st_hi[sp] = lo + tails[b]
          st_dp[sp] = dp + 1usize
          sp = sp + 1usize
        }
        b = b - 1usize
      }
    }
  }
}

// ---------- Fast path 2: Merge sort for -n, -f, -k ----------
//
// A merge sort compares at most about n*log2(n) times whatever order the
// lines arrive in, and about n times when they are already sorted or reversed.
// Lines that compare equal here are the same bytes, so the output does not
// depend on which of them comes first.

fn insertion_sort_general(
  data: &[u8],
  starts: &mut [u32],
  lens: &mut [u32],
  lo: usize,
  hi: usize,
  opt_r: bool,
  opt_n: bool,
  opt_f: bool,
  has_sep: bool,
  sep: u8,
  keys: &[usize],
  num_keys: usize,
  kr1: &mut [usize],
  kr2: &mut [usize],
  np1: &mut [usize],
  np2: &mut [usize]
) {
  let slen: usize = starts.len()
  let llen: usize = lens.len()
  if hi <= lo + 1usize || hi > slen || hi > llen {
    return
  }
  let mut i: usize = lo + 1usize
  while i < hi {
    let ks: u32 = starts[i]
    let kl: u32 = lens[i]
    let mut j: usize = i
    while j > lo {
      let ps: usize = starts[j - 1usize] as usize
      let pl: usize = lens[j - 1usize] as usize
      if cmp_lines_full(data, ps, pl, ks as usize, kl as usize, opt_r, opt_n, opt_f, false, has_sep, sep, keys, num_keys, kr1, kr2, np1, np2) > 0i32 {
        starts[j] = starts[j - 1usize]
        lens[j] = lens[j - 1usize]
        j = j - 1usize
      } else {
        break
      }
    }
    starts[j] = ks
    lens[j] = kl
    i = i + 1usize
  }
}

fn cmp_at(
  data: &[u8],
  starts: &[u32],
  lens: &[u32],
  i: usize,
  j: usize,
  opt_r: bool,
  opt_n: bool,
  opt_f: bool,
  has_sep: bool,
  sep: u8,
  keys: &[usize],
  num_keys: usize,
  kr1: &mut [usize],
  kr2: &mut [usize],
  np1: &mut [usize],
  np2: &mut [usize]
) -> i32 {
  if i >= starts.len() || j >= starts.len() || i >= lens.len() || j >= lens.len() {
    return 0i32
  }
  return cmp_lines_full(data, starts[i] as usize, lens[i] as usize, starts[j] as usize, lens[j] as usize, opt_r, opt_n, opt_f, false, has_sep, sep, keys, num_keys, kr1, kr2, np1, np2)
}

// Merges the sorted lines [a..m) and [m..b). tmp_s and tmp_l hold m - a entries.
fn merge_runs(
  data: &[u8],
  starts: &mut [u32],
  lens: &mut [u32],
  tmp_s: &mut [u32],
  tmp_l: &mut [u32],
  a: usize,
  m: usize,
  b: usize,
  opt_r: bool,
  opt_n: bool,
  opt_f: bool,
  has_sep: bool,
  sep: u8,
  keys: &[usize],
  num_keys: usize,
  kr1: &mut [usize],
  kr2: &mut [usize],
  np1: &mut [usize],
  np2: &mut [usize]
) {
  if cmp_at(data, starts, lens, m - 1usize, m, opt_r, opt_n, opt_f, has_sep, sep, keys, num_keys, kr1, kr2, np1, np2) <= 0i32 {
    return
  }
  let nl: usize = m - a
  let mut t: usize = 0usize
  while t < nl {
    tmp_s[t] = starts[a + t]
    tmp_l[t] = lens[a + t]
    t = t + 1usize
  }
  let mut left: usize = 0usize
  let mut right: usize = m
  let mut w: usize = a
  while left < nl && right < b {
    if cmp_lines_full(data, starts[right] as usize, lens[right] as usize, tmp_s[left] as usize, tmp_l[left] as usize, opt_r, opt_n, opt_f, false, has_sep, sep, keys, num_keys, kr1, kr2, np1, np2) < 0i32 {
      starts[w] = starts[right]
      lens[w] = lens[right]
      right = right + 1usize
    } else {
      starts[w] = tmp_s[left]
      lens[w] = tmp_l[left]
      left = left + 1usize
    }
    w = w + 1usize
  }
  while left < nl {
    starts[w] = tmp_s[left]
    lens[w] = tmp_l[left]
    left = left + 1usize
    w = w + 1usize
  }
}

// Sorts lines [lo..hi). tmp_s and tmp_l hold at least hi - lo entries.
fn merge_sort_general(
  data: &[u8],
  starts: &mut [u32],
  lens: &mut [u32],
  tmp_s: &mut [u32],
  tmp_l: &mut [u32],
  lo: usize,
  hi: usize,
  opt_r: bool,
  opt_n: bool,
  opt_f: bool,
  has_sep: bool,
  sep: u8,
  keys: &[usize],
  num_keys: usize,
  kr1: &mut [usize],
  kr2: &mut [usize],
  np1: &mut [usize],
  np2: &mut [usize]
) {
  if hi <= lo + 1usize || hi > starts.len() || hi > lens.len() {
    return
  }
  // Cut the input into sorted runs: keep a stretch that is already in order,
  // turn round one that is backwards, and grow short ones to 16 lines.
  let mut runs: [usize; 66] = [0usize; 66]
  let mut sp: usize = 0usize
  let mut found: usize = 0usize
  runs[0] = lo
  let mut i: usize = lo
  while i < hi {
    let mut j: usize = i + 1usize
    if j < hi {
      if cmp_at(data, starts, lens, i, j, opt_r, opt_n, opt_f, has_sep, sep, keys, num_keys, kr1, kr2, np1, np2) > 0i32 {
        j = j + 1usize
        while j < hi && cmp_at(data, starts, lens, j - 1usize, j, opt_r, opt_n, opt_f, has_sep, sep, keys, num_keys, kr1, kr2, np1, np2) >= 0i32 {
          j = j + 1usize
        }
        let mut a: usize = i
        let mut b: usize = j - 1usize
        while a < b {
          swap_line(starts, lens, a, b)
          a = a + 1usize
          b = b - 1usize
        }
      } else {
        j = j + 1usize
        while j < hi && cmp_at(data, starts, lens, j - 1usize, j, opt_r, opt_n, opt_f, has_sep, sep, keys, num_keys, kr1, kr2, np1, np2) <= 0i32 {
          j = j + 1usize
        }
      }
    }
    if j - i < 16usize && j < hi {
      j = if hi - i > 16usize { i + 16usize } else { hi }
      insertion_sort_general(data, starts, lens, i, j, opt_r, opt_n, opt_f, has_sep, sep, keys, num_keys, kr1, kr2, np1, np2)
    }
    sp = sp + 1usize
    runs[sp] = j
    i = j
    // Merge like a binary counter carries: the same pairs as merging level by
    // level, but each merge runs while its lines are still in the cache.
    found = found + 1usize
    let mut c: usize = found
    while c % 2usize == 0usize && sp >= 2usize {
      merge_runs(data, starts, lens, tmp_s, tmp_l, runs[sp - 2usize], runs[sp - 1usize], runs[sp], opt_r, opt_n, opt_f, has_sep, sep, keys, num_keys, kr1, kr2, np1, np2)
      runs[sp - 1usize] = runs[sp]
      sp = sp - 1usize
      c = c / 2usize
    }
  }
  while sp >= 2usize {
    merge_runs(data, starts, lens, tmp_s, tmp_l, runs[sp - 2usize], runs[sp - 1usize], runs[sp], opt_r, opt_n, opt_f, has_sep, sep, keys, num_keys, kr1, kr2, np1, np2)
    runs[sp - 1usize] = runs[sp]
    sp = sp - 1usize
  }
}

// ---------- Fast path 3: Numeric whole-line pre-parsed i64 sort ----------

fn try_parse_simple_i64(data: &[u8], start: usize, len: usize, out_val: &mut [i64], idx: usize) -> bool {
  let dlen: usize = data.len()
  let mut end_abs: usize = start + len
  if end_abs > dlen {
    end_abs = dlen
  }
  let mut i: usize = start
  while i < end_abs && is_blank(data[i]) {
    i = i + 1usize
  }
  let mut neg: bool = false
  if i < end_abs && data[i] == 45u8 {
    neg = true
    i = i + 1usize
  }
  let mut v: i64 = 0i64
  let mut digits: usize = 0usize
  while i < end_abs {
    let b: u8 = data[i]
    if b >= 48u8 && b <= 57u8 {
      if digits >= 18usize {
        return false
      }
      v = v * 10i64 + ((b - 48u8) as i64)
      digits = digits + 1usize
      i = i + 1usize
    } else if b == 46u8 {
      return false
    } else {
      break
    }
  }
  if neg {
    v = 0i64 - v
  }
  if idx < out_val.len() {
    out_val[idx] = v
  }
  return true
}

fn swap_i64_line(vals: &mut [i64], starts: &mut [u32], lens: &mut [u32], i: usize, j: usize) {
  if i == j {
    return
  }
  if i < vals.len() && j < vals.len() {
    let tv: i64 = vals[i]
    vals[i] = vals[j]
    vals[j] = tv
  }
  swap_line(starts, lens, i, j)
}

fn cmp_i64_line(data: &[u8], v1: i64, s1: usize, l1: usize, v2: i64, s2: usize, l2: usize, opt_r: bool) -> i32 {
  let mut c: i32 = 0i32
  if v1 < v2 {
    c = -1i32
  } else if v1 > v2 {
    c = 1i32
  } else {
    c = cmp_bytes(data, s1, l1, s2, l2, false)
  }
  if opt_r {
    return 0i32 - c
  }
  return c
}

fn cmp_i64_at(data: &[u8], vals: &[i64], starts: &[u32], lens: &[u32], i: usize, j: usize, opt_r: bool) -> i32 {
  if i >= vals.len() || j >= vals.len() || i >= starts.len() || j >= starts.len() || i >= lens.len() || j >= lens.len() {
    return 0i32
  }
  return cmp_i64_line(data, vals[i], starts[i] as usize, lens[i] as usize, vals[j], starts[j] as usize, lens[j] as usize, opt_r)
}

fn merge_i64_runs(data: &[u8], vals: &mut [i64], starts: &mut [u32], lens: &mut [u32], tmp_v: &mut [i64], tmp_s: &mut [u32], tmp_l: &mut [u32], a: usize, m: usize, b: usize, opt_r: bool) {
  if cmp_i64_at(data, vals, starts, lens, m - 1usize, m, opt_r) <= 0i32 {
    return
  }
  let nl: usize = m - a
  let mut t: usize = 0usize
  while t < nl {
    tmp_v[t] = vals[a + t]
    tmp_s[t] = starts[a + t]
    tmp_l[t] = lens[a + t]
    t = t + 1usize
  }
  let mut left: usize = 0usize
  let mut right: usize = m
  let mut w: usize = a
  while left < nl && right < b {
    if cmp_i64_line(data, vals[right], starts[right] as usize, lens[right] as usize, tmp_v[left], tmp_s[left] as usize, tmp_l[left] as usize, opt_r) < 0i32 {
      vals[w] = vals[right]
      starts[w] = starts[right]
      lens[w] = lens[right]
      right = right + 1usize
    } else {
      vals[w] = tmp_v[left]
      starts[w] = tmp_s[left]
      lens[w] = tmp_l[left]
      left = left + 1usize
    }
    w = w + 1usize
  }
  while left < nl {
    vals[w] = tmp_v[left]
    starts[w] = tmp_s[left]
    lens[w] = tmp_l[left]
    left = left + 1usize
    w = w + 1usize
  }
}

// The same merge sort as merge_sort_general, with each line's number beside it.
fn sort_simple_i64(data: &[u8], vals: &mut [i64], starts: &mut [u32], lens: &mut [u32], n: usize, opt_r: bool) {
  if n <= 1usize || n > vals.len() || n > starts.len() || n > lens.len() {
    return
  }
  region r {
    let mut tmp_v = alloc<i64>(n) in r
    let mut tmp_s = alloc<u32>(n) in r
    let mut tmp_l = alloc<u32>(n) in r
    let mut runs: [usize; 66] = [0usize; 66]
    let mut sp: usize = 0usize
    let mut found: usize = 0usize
    let mut i: usize = 0usize
    while i < n {
      let mut j: usize = i + 1usize
      if j < n {
        if cmp_i64_at(data, vals, starts, lens, i, j, opt_r) > 0i32 {
          j = j + 1usize
          while j < n && cmp_i64_at(data, vals, starts, lens, j - 1usize, j, opt_r) >= 0i32 {
            j = j + 1usize
          }
          let mut a: usize = i
          let mut b: usize = j - 1usize
          while a < b {
            swap_i64_line(vals, starts, lens, a, b)
            a = a + 1usize
            b = b - 1usize
          }
        } else {
          j = j + 1usize
          while j < n && cmp_i64_at(data, vals, starts, lens, j - 1usize, j, opt_r) <= 0i32 {
            j = j + 1usize
          }
        }
      }
      if j - i < 16usize && j < n {
        j = if n - i > 16usize { i + 16usize } else { n }
        let mut p: usize = i + 1usize
        while p < j {
          let kv: i64 = vals[p]
          let ks: u32 = starts[p]
          let kl: u32 = lens[p]
          let mut q: usize = p
          while q > i {
            if cmp_i64_line(data, vals[q - 1usize], starts[q - 1usize] as usize, lens[q - 1usize] as usize, kv, ks as usize, kl as usize, opt_r) > 0i32 {
              vals[q] = vals[q - 1usize]
              starts[q] = starts[q - 1usize]
              lens[q] = lens[q - 1usize]
              q = q - 1usize
            } else {
              break
            }
          }
          vals[q] = kv
          starts[q] = ks
          lens[q] = kl
          p = p + 1usize
        }
      }
      sp = sp + 1usize
      runs[sp] = j
      i = j
      found = found + 1usize
      let mut c: usize = found
      while c % 2usize == 0usize && sp >= 2usize {
        merge_i64_runs(data, vals, starts, lens, tmp_v, tmp_s, tmp_l, runs[sp - 2usize], runs[sp - 1usize], runs[sp], opt_r)
        runs[sp - 1usize] = runs[sp]
        sp = sp - 1usize
        c = c / 2usize
      }
    }
    while sp >= 2usize {
      merge_i64_runs(data, vals, starts, lens, tmp_v, tmp_s, tmp_l, runs[sp - 2usize], runs[sp - 1usize], runs[sp], opt_r)
      runs[sp - 1usize] = runs[sp]
      sp = sp - 1usize
    }
  }
}

// ---------- File & stdin reading ----------

fn append_fd_into(fd: i32, buf: &mut [u8], pos_in: usize, cap: usize) -> i64 {
  let mut pos: usize = pos_in
  while pos < cap {
    let want: usize = cap - pos
    let chunk: usize = if want > 65536usize { 65536usize } else { want }
    let n: i64 = read_fd_range(fd, &mut buf[pos..pos + chunk], chunk)
    if n < 0i64 {
      return -1i64
    }
    if n == 0i64 {
      break
    }
    pos = pos + (n as usize)
  }
  return pos as i64
}

fn main() -> i32 {
  region r {
    let argc: i64 = cli_arg_count()
    let mut arg = alloc<u8>(4096usize) in r
    let mut errbuf = alloc<u8>(4608usize) in r
    let mut out_path = alloc<u8>(4096usize) in r
    let mut out_path_len: usize = 0usize
    let mut has_out_path: bool = false

    let mut keys = alloc<usize>(128usize) in r
    let mut num_keys: usize = 0usize
    let mut ktmp = alloc<usize>(4usize) in r

    let mut opt_r: bool = false
    let mut opt_n: bool = false
    let mut opt_u: bool = false
    let mut opt_f: bool = false
    let mut opt_c: bool = false
    let mut has_sep: bool = false
    let mut sep_byte: u8 = 0u8

    let mut file_indices = alloc<usize>(1024usize) in r
    let mut num_files: usize = 0usize
    let mut end_opts: bool = false

    let mut idx: i64 = 1i64
    while idx < argc {
      let an: i64 = cli_arg_bytes(idx as usize, arg)
      if an < 0i64 || an >= 4096i64 {
        emit_err_str(errbuf, "phase_sort: argument too long\n")
        return 2i32
      }
      let len: usize = an as usize
      if end_opts || len == 0usize || arg[0] != 45u8 || len == 1usize {
        if num_files >= 1024usize {
          emit_err_str(errbuf, "phase_sort: too many input files\n")
          return 2i32
        }
        file_indices[num_files] = idx as usize
        num_files = num_files + 1usize
        idx = idx + 1i64
        continue
      }
      if len == 2usize && arg[1] == 45u8 {
        end_opts = true
        idx = idx + 1i64
        continue
      }
      let mut j: usize = 1usize
      while j < len {
        let ch: u8 = arg[j]
        if ch == 114u8 {
          opt_r = true
          j = j + 1usize
        } else if ch == 110u8 {
          opt_n = true
          j = j + 1usize
        } else if ch == 117u8 {
          opt_u = true
          j = j + 1usize
        } else if ch == 102u8 {
          opt_f = true
          j = j + 1usize
        } else if ch == 99u8 {
          opt_c = true
          j = j + 1usize
        } else if ch == 107u8 {
          // -k POS1[,POS2]
          if j + 1usize < len {
            let mut karg = alloc<u8>(len - (j + 1usize)) in r
            let mut m: usize = 0usize
            while j + 1usize + m < len {
              karg[m] = arg[j + 1usize + m]
              m = m + 1usize
            }
            if !parse_key_spec(karg, m, keys, num_keys, ktmp) {
              emit_err_str(errbuf, "phase_sort: invalid key specification\n")
              return 2i32
            }
            num_keys = num_keys + 1usize
            j = len
          } else {
            idx = idx + 1i64
            if idx >= argc {
              emit_err_str(errbuf, "phase_sort: option requires an argument -- k\n")
              return 2i32
            }
            let kan: i64 = cli_arg_bytes(idx as usize, arg)
            if kan <= 0i64 || kan >= 4096i64 {
              emit_err_str(errbuf, "phase_sort: invalid key specification\n")
              return 2i32
            }
            if !parse_key_spec(arg, kan as usize, keys, num_keys, ktmp) {
              emit_err_str(errbuf, "phase_sort: invalid key specification\n")
              return 2i32
            }
            num_keys = num_keys + 1usize
            j = len
          }
        } else if ch == 116u8 {
          // -t SEP (single byte)
          if j + 1usize < len {
            if len - (j + 1usize) != 1usize {
              emit_err_str(errbuf, "phase_sort: field separator must be a single character\n")
              return 2i32
            }
            sep_byte = arg[j + 1usize]
            has_sep = true
            j = len
          } else {
            idx = idx + 1i64
            if idx >= argc {
              emit_err_str(errbuf, "phase_sort: option requires an argument -- t\n")
              return 2i32
            }
            let tan: i64 = cli_arg_bytes(idx as usize, arg)
            if tan != 1i64 {
              emit_err_str(errbuf, "phase_sort: field separator must be a single character\n")
              return 2i32
            }
            sep_byte = arg[0]
            has_sep = true
            j = len
          }
        } else if ch == 111u8 {
          // -o FILE
          if j + 1usize < len {
            let olen: usize = len - (j + 1usize)
            let mut m: usize = 0usize
            while m < olen {
              out_path[m] = arg[j + 1usize + m]
              m = m + 1usize
            }
            out_path_len = olen
            has_out_path = true
            j = len
          } else {
            idx = idx + 1i64
            if idx >= argc {
              emit_err_str(errbuf, "phase_sort: option requires an argument -- o\n")
              return 2i32
            }
            let oan: i64 = cli_arg_bytes(idx as usize, out_path)
            if oan <= 0i64 || oan >= 4096i64 {
              emit_err_str(errbuf, "phase_sort: invalid output file\n")
              return 2i32
            }
            out_path_len = oan as usize
            has_out_path = true
            j = len
          }
        } else {
          emit_illegal_opt(errbuf, ch)
          return 2i32
        }
      }
      idx = idx + 1i64
    }

    // Read input(s) into a single contiguous buffer
    let mut data_len: usize = 0usize
    let mut data_cap: usize = 65536usize
    let mut check_name = alloc<u8>(4096usize) in r
    let mut check_name_len: usize = 1usize
    check_name[0] = 45u8

    // Fast exact-sizing for single regular file
    let mut single_regular: bool = false
    let mut single_fd: i32 = -1i32
    let mut single_sz: i64 = -1i64
    if num_files == 1usize {
      let an: i64 = cli_arg_bytes(file_indices[0], arg)
      if an <= 0i64 || an >= 4096i64 {
        emit_err_str(errbuf, "phase_sort: invalid file path\n")
        return 2i32
      }
      let plen: usize = an as usize
      let mut m: usize = 0usize
      while m < plen {
        check_name[m] = arg[m]
        m = m + 1usize
      }
      check_name_len = plen
      let is_stdin: bool = plen == 1usize && arg[0] == 45u8
      if !is_stdin {
        single_fd = open_readonly(arg, plen)
        if single_fd < 0i32 {
          emit_file_err(errbuf, arg, plen, "No such file or directory")
          return 2i32
        }
        let sz: i64 = lseek_fd(single_fd, 0i64, seek_end())
        if sz >= 0i64 {
          let _r: i64 = lseek_fd(single_fd, 0i64, seek_set())
          if sz > 4294967290i64 {
            let _cl: i32 = close_fd(single_fd)
            emit_err_str(errbuf, "phase_sort: file exceeds 4 GiB limit\n")
            return 2i32
          }
          single_regular = true
          single_sz = sz
          data_cap = (sz as usize) + 1usize
        }
      }
    }

    let mut data = alloc<u8>(data_cap) in r
    if single_regular {
      let nr: i64 = append_fd_into(single_fd, data, 0usize, single_sz as usize)
      let _cl: i32 = close_fd(single_fd)
      if nr < 0i64 {
        emit_file_err(errbuf, check_name, check_name_len, "read error")
        return 2i32
      }
      data_len = nr as usize
    } else if num_files == 0usize {
      let mut cap: usize = 65536usize
      let mut pos: usize = 0usize
      while true {
        if pos == cap {
          if cap >= 536870912usize {
            emit_err_str(errbuf, "phase_sort: input exceeds limit\n")
            return 2i32
          }
          let ncap: usize = cap * 2usize
          let mut ndata = alloc<u8>(ncap) in r
          let mut c: usize = 0usize
          while c < pos {
            ndata[c] = data[c]
            c = c + 1usize
          }
          data = ndata
          cap = ncap
        }
        let want: usize = cap - pos
        let chunk: usize = if want > 65536usize { 65536usize } else { want }
        let nr: i64 = read_fd_range(0i32, &mut data[pos..pos + chunk], chunk)
        if nr < 0i64 {
          emit_err_str(errbuf, "phase_sort: stdin: read error\n")
          return 2i32
        }
        if nr == 0i64 {
          break
        }
        pos = pos + (nr as usize)
      }
      data_len = pos
    } else {
      let mut fi: usize = 0usize
      let mut cap: usize = data_cap
      let mut pos: usize = 0usize
      while fi < num_files {
        let mut fd: i32 = 0i32
        let mut is_stdin: bool = false
        let mut plen: usize = 1usize
        if fi == 0usize && single_fd >= 0i32 {
          fd = single_fd
          plen = check_name_len
        } else {
          let an: i64 = cli_arg_bytes(file_indices[fi], arg)
          if an <= 0i64 || an >= 4096i64 {
            emit_err_str(errbuf, "phase_sort: invalid file path\n")
            return 2i32
          }
          plen = an as usize
          is_stdin = plen == 1usize && arg[0] == 45u8
          if fi == 0usize {
            let mut m: usize = 0usize
            while m < plen {
              check_name[m] = arg[m]
              m = m + 1usize
            }
            check_name_len = plen
          }
          if !is_stdin {
            if plen > arg.len() {
              emit_err_str(errbuf, "phase_sort: invalid file path\n")
              return 2i32
            }
            fd = open_readonly(arg, plen)
            if fd < 0i32 {
              emit_file_err(errbuf, arg, plen, "No such file or directory")
              return 2i32
            }
          }
        }
        let file_start: usize = pos
        while true {
          if pos + 1usize >= cap {
            if cap >= 536870912usize {
              if !is_stdin {
                let _cl: i32 = close_fd(fd)
              }
              emit_err_str(errbuf, "phase_sort: input exceeds limit\n")
              return 2i32
            }
            let ncap: usize = cap * 2usize
            let mut ndata = alloc<u8>(ncap) in r
            let mut c: usize = 0usize
            while c < pos {
              ndata[c] = data[c]
              c = c + 1usize
            }
            data = ndata
            cap = ncap
          }
          let want: usize = cap - pos - 1usize
          let chunk: usize = if want > 65536usize { 65536usize } else { want }
          let nr: i64 = read_fd_range(fd, &mut data[pos..pos + chunk], chunk)
          if nr < 0i64 {
            if !is_stdin {
              let _cl: i32 = close_fd(fd)
            }
            emit_file_err(errbuf, arg, plen, "read error")
            return 2i32
          }
          if nr == 0i64 {
            break
          }
          pos = pos + (nr as usize)
        }
        if !is_stdin {
          let _cl: i32 = close_fd(fd)
        }
        // Separate files cleanly if file didn't end with '\n'
        if pos > file_start && data[pos - 1usize] != 10u8 {
          data[pos] = 10u8
          pos = pos + 1usize
        }
        fi = fi + 1usize
      }
      data_len = pos
    }

    // Count lines
    let mut line_count: usize = 0usize
    let mut i: usize = 0usize
    while i < data_len {
      if data[i] == 10u8 {
        line_count = line_count + 1usize
      }
      i = i + 1usize
    }
    if data_len > 0usize && data[data_len - 1usize] != 10u8 {
      line_count = line_count + 1usize
    }

    // Empty input
    if line_count == 0usize {
      if opt_c {
        return 0i32
      }
      if has_out_path {
        if out_path_len > out_path.len() {
          emit_err_str(errbuf, "phase_sort: invalid output file\n")
          return 2i32
        }
        let ofd: i32 = open_output_creat(out_path, out_path_len)
        if ofd < 0i32 {
          emit_file_err(errbuf, out_path, out_path_len, "cannot open for writing")
          return 2i32
        }
        let _cl: i32 = close_fd(ofd)
      }
      return 0i32
    }

    // Index lines
    let mut starts = alloc<u32>(line_count) in r
    let mut lens = alloc<u32>(line_count) in r
    let mut li: usize = 0usize
    let mut lstart: usize = 0usize
    i = 0usize
    while i < data_len {
      if data[i] == 10u8 {
        if li < line_count {
          starts[li] = lstart as u32
          lens[li] = (i - lstart) as u32
          li = li + 1usize
        }
        lstart = i + 1usize
      }
      i = i + 1usize
    }
    if lstart < data_len && li < line_count {
      starts[li] = lstart as u32
      lens[li] = (data_len - lstart) as u32
      li = li + 1usize
    }
    let n: usize = li

    let mut kr1 = alloc<usize>(2usize) in r
    let mut kr2 = alloc<usize>(2usize) in r
    let mut np1 = alloc<usize>(5usize) in r
    let mut np2 = alloc<usize>(5usize) in r

    // Check mode (-c)
    if opt_c {
      let mut ci: usize = 1usize
      while ci < n {
        let ps: usize = starts[ci - 1usize] as usize
        let pl: usize = lens[ci - 1usize] as usize
        let cs: usize = starts[ci] as usize
        let cl: usize = lens[ci] as usize
        let cmp_v: i32 = cmp_lines_key(data, ps, pl, cs, cl, opt_r, opt_n, opt_f, has_sep, sep_byte, keys, num_keys, kr1, kr2, np1, np2)
        let bad: bool = if opt_u { cmp_v >= 0i32 } else { cmp_v > 0i32 }
        if bad {
          emit_disorder(errbuf, check_name, check_name_len, (ci + 1usize) as u64, data, cs, cl)
          return 1i32
        }
        ci = ci + 1usize
      }
      return 0i32
    }

    // Sort
    let lex_fast: bool = num_keys == 0usize && !opt_n && !opt_f
    if lex_fast {
      msd_radix_sort(data, starts, lens, n)
    } else if num_keys == 0usize && opt_n && !opt_f {
      let mut vals = alloc<i64>(n) in r
      let mut all_simple: bool = true
      let mut vi: usize = 0usize
      while vi < n {
        if !try_parse_simple_i64(data, starts[vi] as usize, lens[vi] as usize, vals, vi) {
          all_simple = false
          break
        }
        vi = vi + 1usize
      }
      if all_simple {
        sort_simple_i64(data, vals, starts, lens, n, opt_r)
      } else {
        let mut tmp_s = alloc<u32>(n) in r
        let mut tmp_l = alloc<u32>(n) in r
            merge_sort_general(data, starts, lens, tmp_s, tmp_l, 0usize, n, opt_r, opt_n, opt_f, has_sep, sep_byte, keys, num_keys, kr1, kr2, np1, np2)
      }
    } else {
      let mut tmp_s = alloc<u32>(n) in r
      let mut tmp_l = alloc<u32>(n) in r
        merge_sort_general(data, starts, lens, tmp_s, tmp_l, 0usize, n, opt_r, opt_n, opt_f, has_sep, sep_byte, keys, num_keys, kr1, kr2, np1, np2)
    }

    // Open output destination
    let mut out_fd: i32 = 1i32
    if has_out_path {
      if out_path_len > out_path.len() {
        emit_err_str(errbuf, "phase_sort: invalid output file\n")
        return 2i32
      }
      out_fd = open_output_creat(out_path, out_path_len)
      if out_fd < 0i32 {
        emit_file_err(errbuf, out_path, out_path_len, "cannot open for writing")
        return 2i32
      }
    }

    // Buffered output emission
    let obuf_cap: usize = 65536usize
    let mut obuf = alloc<u8>(obuf_cap) in r
    let mut opos: usize = 0usize
    let mut has_prev: bool = false
    let mut prev_s: usize = 0usize
    let mut prev_l: usize = 0usize

    let mut ei: usize = 0usize
    while ei < n {
      let line_idx: usize = if lex_fast && opt_r { n - 1usize - ei } else { ei }
      let cs: usize = starts[line_idx] as usize
      let cl: usize = lens[line_idx] as usize
      let mut emit: bool = true
      if opt_u && has_prev {
        if cmp_lines_key(data, prev_s, prev_l, cs, cl, opt_r, opt_n, opt_f, has_sep, sep_byte, keys, num_keys, kr1, kr2, np1, np2) == 0i32 {
          emit = false
        }
      }
      if emit {
        has_prev = true
        prev_s = cs
        prev_l = cl
        if cl + 1usize <= obuf_cap {
          if opos + cl + 1usize > obuf_cap {
            if opos > obuf.len() {
              if has_out_path { let _cl: i32 = close_fd(out_fd) }
              emit_err_str(errbuf, "phase_sort: write error\n")
              return 2i32
            }
            if !write_all_fd(out_fd, obuf, opos) {
              if has_out_path {
                let _cl: i32 = close_fd(out_fd)
              }
              emit_err_str(errbuf, "phase_sort: write error\n")
              return 2i32
            }
            opos = 0usize
          }
          let mut k: usize = 0usize
          while k < cl {
            obuf[opos + k] = data[cs + k]
            k = k + 1usize
          }
          opos = opos + cl
          obuf[opos] = 10u8
          opos = opos + 1usize
        } else {
          if opos > 0usize {
            if opos > obuf.len() {
              if has_out_path { let _cl: i32 = close_fd(out_fd) }
              emit_err_str(errbuf, "phase_sort: write error\n")
              return 2i32
            }
            if !write_all_fd(out_fd, obuf, opos) {
              if has_out_path {
                let _cl: i32 = close_fd(out_fd)
              }
              emit_err_str(errbuf, "phase_sort: write error\n")
              return 2i32
            }
            opos = 0usize
          }
          let line_slice: &[u8] = &data[cs..cs + cl]
          if cl > line_slice.len() {
            if has_out_path { let _cl: i32 = close_fd(out_fd) }
            emit_err_str(errbuf, "phase_sort: write error\n")
            return 2i32
          }
          if !write_all_fd(out_fd, line_slice, cl) {
            if has_out_path {
              let _cl: i32 = close_fd(out_fd)
            }
            emit_err_str(errbuf, "phase_sort: write error\n")
            return 2i32
          }
          obuf[0] = 10u8
          if !write_all_fd(out_fd, obuf, 1usize) {
            if has_out_path {
              let _cl: i32 = close_fd(out_fd)
            }
            emit_err_str(errbuf, "phase_sort: write error\n")
            return 2i32
          }
        }
      }
      ei = ei + 1usize
    }

    if opos > 0usize {
      if opos > obuf.len() {
        if has_out_path { let _cl: i32 = close_fd(out_fd) }
        emit_err_str(errbuf, "phase_sort: write error\n")
        return 2i32
      }
      if !write_all_fd(out_fd, obuf, opos) {
        if has_out_path {
          let _cl: i32 = close_fd(out_fd)
        }
        emit_err_str(errbuf, "phase_sort: write error\n")
        return 2i32
      }
    }
    if has_out_path {
      let _cl: i32 = close_fd(out_fd)
    }
    return 0i32
  }
}
