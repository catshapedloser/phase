// phase_find.ph - Pure safe Phase streaming POSIX directory walker.
// Replacement candidate for everyday /usr/bin/find usage (never shadows /usr/bin/find).
//
// Features:
//   - Starting path(s) (defaults to "." when omitted)
//   - -name <glob>      (supports *, ?, [chars], [!chars], [^chars], [a-z], \x)
//   - -iname <glob>     (case-insensitive ASCII glob)
//   - -type f|d|l       (regular file, directory, symlink)
//   - -maxdepth N       (non-negative integer; 0 checks starting path only)
//   - -mindepth N       (non-negative integer; suppresses output at depth < N)
//   - -size [+|-]N[ckMG] (exact POSIX/BSD rounding: default 512B blocks)
//   - -print / -print0  (newline or NUL delimiter; NO_COLOR=1 clean, 0 ANSI)
//   - --help / -help    (usage text, rc=0)
//   - Fail-closed on bad flags, missing args, negative depths,
//     invalid -type/-size, empty paths, and missing starting paths.
//
// Architecture:
//   - Single-region iterative LIFO DFS with O(1) arena reclaim on pop
//   - Zero lstat() per directory entry on APFS when d_type != DT_UNKNOWN
//     and -size is inactive
//   - 64 KiB streaming stdout buffer to minimize write() syscalls
//   - Iterative non-recursive glob matcher (no exponential backtracking)
//   - Zero unsafe, zero extern "C", zero external deps beyond std::{fs, dir}

use std::dir::{dir_open, dir_next_entry, dir_close};
use std::fs::lstat_full_fields;

fn fnd_put_u16_le(out: &mut [u8], off: usize, v: u64) {
  out[off] = (v & 255u64) as u8
  out[off + 1usize] = ((v >> 8u64) & 255u64) as u8
}

fn fnd_put_u32_le(out: &mut [u8], off: usize, v: u64) {
  for i in 0usize..4usize {
    out[off + i] = ((v >> ((i as u64) * 8u64)) & 255u64) as u8
  }
}

fn fnd_put_u64_le(out: &mut [u8], off: usize, v: u64) {
  for i in 0usize..8usize {
    out[off + i] = ((v >> ((i as u64) * 8u64)) & 255u64) as u8
  }
}

fn is_linux_os() -> bool {
  return false
}

// ============================================================================
// Constants (macOS ARM64 ABI)
// ============================================================================

fn path_max() -> usize { return 4096usize }
fn out_cap() -> usize { return 65536usize }
fn dir_arena_cap() -> usize { return 8388608usize }
fn max_stack() -> usize { return 65536usize }
fn max_roots() -> usize { return 256usize }
fn max_exprs() -> usize { return 64usize }
fn pat_arena_cap() -> usize { return 65536usize }
fn stat_buf_size() -> usize { return 144usize }
fn dirent_copy_size() -> usize { return 512usize }

// macOS struct dirent d_type values
fn dt_unknown() -> u8 { return 0u8 }
fn dt_dir() -> u8 { return 4u8 }
fn dt_reg() -> u8 { return 8u8 }
fn dt_lnk() -> u8 { return 10u8 }

// macOS struct stat mode mask & file types (u16 LE at offset 4, st_size i64 LE at offset 96)
fn s_ifmt() -> u32 { return 61440u32 }
fn s_ifdir() -> u32 { return 16384u32 }
fn s_ifreg() -> u32 { return 32768u32 }
fn s_iflnk() -> u32 { return 40960u32 }

// Expression kinds
fn expr_name() -> u8 { return 1u8 }
fn expr_iname() -> u8 { return 2u8 }
fn expr_type() -> u8 { return 3u8 }
fn expr_size() -> u8 { return 4u8 }

// Size comparison modes
fn size_eq() -> u8 { return 0u8 }
fn size_gt() -> u8 { return 1u8 }
fn size_lt() -> u8 { return 2u8 }

// ============================================================================
// Byte & Output Helpers
// ============================================================================

fn to_lower(b: u8) -> u8 {
  if b >= 65u8 && b <= 90u8 {
    return b + 32u8
  }
  return b
}

fn is_digit(b: u8) -> bool {
  return b >= 48u8 && b <= 57u8
}

fn b_push(out: &mut [u8], pos: usize, ch: u8) -> usize {
  if pos < out.len() {
    out[pos] = ch
    return pos + 1usize
  }
  return pos
}

fn b_push_lit(out: &mut [u8], pos: usize, lit: str) -> usize {
  let mut p: usize = pos
  let n: usize = lit.len()
  let mut i: usize = 0usize
  while i < n && p < out.len() {
    out[p] = str_byte(lit, i)
    p = p + 1usize
    i = i + 1usize
  }
  return p
}

fn b_push_slice(out: &mut [u8], pos: usize, src: &[u8], off: usize, len: usize) -> usize
  requires src.len() >= off + len
{
  let mut p: usize = pos
  let mut i: usize = 0usize
  while i < len && p < out.len() {
    out[p] = src[off + i]
    p = p + 1usize
    i = i + 1usize
  }
  return p
}

fn err_msg(msg: str) {
  region r {
    let mut buf: &mut [u8] = alloc<u8>(512usize) in r
    let mut p: usize = 0usize
    p = b_push_lit(buf, p, "phase_find: ")
    p = b_push_lit(buf, p, msg)
    p = b_push(buf, p, 10u8)
    let _w: i64 = write_stderr_bytes(&buf[0usize..p])
  }
}

fn err_msg_arg(prefix: str, arg: &[u8], arg_len: usize)
  requires arg.len() >= arg_len
{
  region r {
    let mut buf: &mut [u8] = alloc<u8>(4608usize) in r
    let mut p: usize = 0usize
    p = b_push_lit(buf, p, "phase_find: ")
    p = b_push_lit(buf, p, prefix)
    p = b_push_slice(buf, p, arg, 0usize, arg_len)
    p = b_push(buf, p, 10u8)
    let _w: i64 = write_stderr_bytes(&buf[0usize..p])
  }
}

fn err_msg_arg2(prefix: str, arg: &[u8], arg_len: usize, suffix: str)
  requires arg.len() >= arg_len
{
  region r {
    let mut buf: &mut [u8] = alloc<u8>(4608usize) in r
    let mut p: usize = 0usize
    p = b_push_lit(buf, p, "phase_find: ")
    p = b_push_lit(buf, p, prefix)
    p = b_push_slice(buf, p, arg, 0usize, arg_len)
    p = b_push_lit(buf, p, suffix)
    p = b_push(buf, p, 10u8)
    let _w: i64 = write_stderr_bytes(&buf[0usize..p])
  }
}

fn print_usage() {
  region r {
    let mut buf: &mut [u8] = alloc<u8>(1024usize) in r
    let mut p: usize = 0usize
    p = b_push_lit(buf, p, "usage: phase_find [path ...] [expression]\n")
    p = b_push_lit(buf, p, "expressions:\n")
    p = b_push_lit(buf, p, "  -name <glob>         match basename against shell glob\n")
    p = b_push_lit(buf, p, "  -iname <glob>        case-insensitive -name\n")
    p = b_push_lit(buf, p, "  -type f|d|l          match file, directory, or symlink\n")
    p = b_push_lit(buf, p, "  -maxdepth N          descend at most N levels (N >= 0)\n")
    p = b_push_lit(buf, p, "  -mindepth N          suppress matches at depth < N (N >= 0)\n")
    p = b_push_lit(buf, p, "  -size [+|-]N[ckMG]   match file size (default 512B blocks)\n")
    p = b_push_lit(buf, p, "  -print               newline-terminated output (default)\n")
    p = b_push_lit(buf, p, "  -print0              NUL-terminated output\n")
    p = b_push_lit(buf, p, "  --help               show this help message\n")
    let _w: i64 = write_stdout_bytes(&buf[0usize..p])
  }
}

fn flush_out(out: &mut [u8], pos: usize) -> usize {
  if pos == 0usize {
    return 0usize
  }
  if pos <= out.len() {
    let _w: i64 = write_stdout_bytes(&out[0usize..pos])
  }
  return 0usize
}

fn emit_path(out: &mut [u8], pos_in: usize, path: &[u8], len: usize, delim: u8) -> usize
  requires path.len() >= len
{
  let need: usize = len + 1usize
  let mut pos: usize = pos_in
  if pos + need > out.len() {
    pos = flush_out(out, pos)
  }
  if need > out.len() {
    // Fallback for path exceeding output buffer (cannot happen with PATH_MAX < out_cap)
    return pos
  }
  let mut i: usize = 0usize
  while i < len && pos < out.len() {
    out[pos] = path[i]
    pos = pos + 1usize
    i = i + 1usize
  }
  if pos < out.len() {
    out[pos] = delim
    pos = pos + 1usize
  }
  return pos
}

fn slice_eq_lit(buf: &[u8], len: usize, lit: str) -> bool
  requires buf.len() >= len
{
  if len != lit.len() {
    return false
  }
  let mut i: usize = 0usize
  while i < len {
    if buf[i] != str_byte(lit, i) {
      return false
    }
    i = i + 1usize
  }
  return true
}

// ============================================================================
// Integer & Flag Parsing
// ============================================================================

fn parse_nonneg_i64(buf: &[u8], off: usize, len: usize) -> i64
  requires buf.len() >= off + len
{
  if len == 0usize {
    return -1i64
  }
  let mut v: i64 = 0i64
  let mut i: usize = 0usize
  while i < len {
    let b: u8 = buf[off + i]
    if !is_digit(b) {
      return -1i64
    }
    let d: i64 = (b - 48u8) as i64
    if v > 922337203685477580i64 {
      return -1i64
    }
    if v == 922337203685477580i64 && d > 7i64 {
      return -1i64
    }
    v = v * 10i64 + d
    i = i + 1usize
  }
  return v
}

// Parses [+|-]N[ckMG]. Returns packed status via out params:
// returns true if valid, false otherwise.
fn parse_size_spec(buf: &[u8], len: usize, out_cmp: &mut u8, out_val: &mut i64, out_unit: &mut i64) -> bool
  requires buf.len() >= len
{
  if len == 0usize {
    return false
  }
  let mut idx: usize = 0usize
  let first: u8 = buf[0usize]
  let mut cmp: u8 = size_eq()
  if first == 43u8 {
    cmp = size_gt()
    idx = 1usize
  } else if first == 45u8 {
    cmp = size_lt()
    idx = 1usize
  }
  if idx >= len {
    return false
  }
  let mut unit: i64 = 0i64
  let mut end_idx: usize = len
  let last: u8 = buf[len - 1usize]
  if !is_digit(last) {
    if last == 99u8 {
      // 'c' = bytes
      unit = 1i64
    } else if last == 107u8 {
      // 'k' = KiB (exact byte threshold on macOS BSD find)
      unit = 1024i64
    } else if last == 77u8 {
      // 'M' = MiB (exact byte threshold on macOS BSD find)
      unit = 1048576i64
    } else if last == 71u8 {
      // 'G' = GiB (exact byte threshold on macOS BSD find)
      unit = 1073741824i64
    } else {
      return false
    }
    end_idx = len - 1usize
  }
  if end_idx <= idx {
    return false
  }
  let span: usize = end_idx - idx
  if buf.len() < idx + span {
    return false
  }
  let val: i64 = parse_nonneg_i64(buf, idx, span)
  if val < 0i64 {
    return false
  }
  if unit > 1i64 && val > 9223372036854775807i64 / unit {
    return false
  }
  *out_cmp = cmp
  *out_val = val
  *out_unit = unit
  return true
}

fn match_size(st_size: i64, cmp: u8, target: i64, unit: i64) -> bool {
  if unit < 0i64 || st_size < 0i64 {
    return false
  }
  // unit == 0 means default 512B blocks (rounded up, matching POSIX/BSD find)
  // unit >= 1 means exact byte threshold (target * unit) for c/k/M/G (matching BSD find)
  let lhs: i64 = if unit == 0i64 {
    (st_size + 511i64) / 512i64
  } else {
    st_size
  }
  let rhs: i64 = if unit == 0i64 {
    target
  } else {
    target * unit
  }
  if cmp == size_gt() {
    return lhs > rhs
  }
  if cmp == size_lt() {
    return lhs < rhs
  }
  return lhs == rhs
}

// ============================================================================
// Iterative POSIX Glob Matcher (*, ?, [chars], [!chars], [^chars], [a-z], \x)
// ============================================================================

fn norm_ch(b: u8, icase: bool) -> u8 {
  if icase {
    return to_lower(b)
  }
  return b
}

// Evaluates a bracket expression starting after '[' at pat[pi..plen].
// Returns next pattern index after ']' if valid and sets *matched,
// or 0usize if unclosed bracket (caller treats '[' as literal).
fn match_bracket(pat: &[u8], poff: usize, plen: usize, pi_start: usize, ch_raw: u8, icase: bool, matched: &mut bool) -> usize
  requires pat.len() >= poff + plen
{
  let mut pi: usize = pi_start
  if pi >= plen {
    *matched = false
    return 0usize
  }
  let mut neg: bool = false
  let first: u8 = pat[poff + pi]
  if first == 33u8 || first == 94u8 {
    neg = true
    pi = pi + 1usize
  }
  let ch: u8 = norm_ch(ch_raw, icase)
  let mut found: bool = false
  let mut any: bool = false
  while pi < plen {
    let cur: u8 = pat[poff + pi]
    if cur == 93u8 && any {
      if neg {
        *matched = !found
      } else {
        *matched = found
      }
      return pi + 1usize
    }
    any = true
    let mut lo_raw: u8 = cur
    if cur == 92u8 && pi + 1usize < plen {
      pi = pi + 1usize
      lo_raw = pat[poff + pi]
    }
    let lo: u8 = norm_ch(lo_raw, icase)
    if pi + 2usize < plen && pat[poff + pi + 1usize] == 45u8 && pat[poff + pi + 2usize] != 93u8 {
      let mut hi_pi: usize = pi + 2usize
      let mut hi_raw: u8 = pat[poff + hi_pi]
      if hi_raw == 92u8 && hi_pi + 1usize < plen {
        hi_pi = hi_pi + 1usize
        hi_raw = pat[poff + hi_pi]
      }
      let hi: u8 = norm_ch(hi_raw, icase)
      if ch >= lo && ch <= hi {
        found = true
      }
      pi = hi_pi + 1usize
    } else {
      if ch == lo {
        found = true
      }
      pi = pi + 1usize
    }
  }
  *matched = false
  return 0usize
}

fn glob_match(pat: &[u8], poff: usize, plen: usize, txt: &[u8], toff: usize, tlen: usize, icase: bool) -> bool
  requires pat.len() >= poff + plen
  requires txt.len() >= toff + tlen
{
  let mut pi: usize = 0usize
  let mut ti: usize = 0usize
  let mut star_pi: usize = plen + 1usize
  let mut star_ti: usize = 0usize

  while ti < tlen {
    if pi < plen {
      let pc: u8 = pat[poff + pi]
      if pc == 42u8 {
        // '*'
        star_pi = pi
        star_ti = ti
        pi = pi + 1usize
        continue
      }
      if pc == 63u8 {
        // '?'
        pi = pi + 1usize
        ti = ti + 1usize
        continue
      }
      if pc == 92u8 && pi + 1usize < plen {
        // '\x'
        let ec: u8 = norm_ch(pat[poff + pi + 1usize], icase)
        let tc: u8 = norm_ch(txt[toff + ti], icase)
        if ec == tc {
          pi = pi + 2usize
          ti = ti + 1usize
          continue
        }
      } else if pc == 91u8 {
        // '[...]'
        let mut bmatch: bool = false
        let next_pi: usize = match_bracket(pat, poff, plen, pi + 1usize, txt[toff + ti], icase, &mut bmatch)
        if next_pi > 0usize {
          if bmatch {
            pi = next_pi
            ti = ti + 1usize
            continue
          }
        } else {
          // Unclosed '[' matches literal '['
          if norm_ch(91u8, icase) == norm_ch(txt[toff + ti], icase) {
            pi = pi + 1usize
            ti = ti + 1usize
            continue
          }
        }
      } else {
        if norm_ch(pc, icase) == norm_ch(txt[toff + ti], icase) {
          pi = pi + 1usize
          ti = ti + 1usize
          continue
        }
      }
    }

    if star_pi <= plen {
      star_ti = star_ti + 1usize
      ti = star_ti
      pi = star_pi + 1usize
    } else {
      return false
    }
  }

  while pi < plen && pat[poff + pi] == 42u8 {
    pi = pi + 1usize
  }
  return pi == plen
}

// ============================================================================
// Filesystem Helpers
// ============================================================================

fn path_basename_off(path: &[u8], len: usize) -> usize
  requires path.len() >= len
{
  if len == 0usize {
    return 0usize
  }
  let mut end_idx: usize = len
  while end_idx > 1usize && path[end_idx - 1usize] == 47u8 {
    end_idx = end_idx - 1usize
  }
  if end_idx == 1usize && path[0usize] == 47u8 {
    return 0usize
  }
  let mut i: usize = end_idx
  while i > 0usize {
    if path[i - 1usize] == 47u8 {
      return i
    }
    i = i - 1usize
  }
  return 0usize
}

fn path_basename_len(path: &[u8], len: usize, boff: usize) -> usize
  requires path.len() >= len
  requires boff <= len
{
  if len == 0usize {
    return 0usize
  }
  let mut end_idx: usize = len
  while end_idx > 1usize && path[end_idx - 1usize] == 47u8 {
    end_idx = end_idx - 1usize
  }
  if end_idx < boff {
    return 0usize
  }
  return end_idx - boff
}

fn stat_read_mode(stat_buf: &[u8]) -> u32
  requires stat_buf.len() >= 28usize
{
  if is_linux_os() {
    let b0: u32 = stat_buf[24usize] as u32
    let b1: u32 = stat_buf[25usize] as u32
    let b2: u32 = stat_buf[26usize] as u32
    let b3: u32 = stat_buf[27usize] as u32
    return b0 | (b1 << 8u32) | (b2 << 16u32) | (b3 << 24u32)
  }
  let b0: u32 = stat_buf[4usize] as u32
  let b1: u32 = stat_buf[5usize] as u32
  return b0 | (b1 << 8u32)
}

fn stat_read_size(stat_buf: &[u8]) -> i64
  requires stat_buf.len() >= 104usize
{
  let off: usize = if is_linux_os() { 48usize } else { 96usize }
  let mut v: u64 = 0u64
  let mut i: usize = 0usize
  while i < 8usize {
    v = v | ((stat_buf[off + i] as u64) << ((i * 8usize) as u64))
    i = i + 1usize
  }
  return v as i64
}

fn dtype_from_mode(mode: u32) -> u8 {
  let ft: u32 = mode & s_ifmt()
  if ft == s_ifdir() {
    return dt_dir()
  }
  if ft == s_ifreg() {
    return dt_reg()
  }
  if ft == s_iflnk() {
    return dt_lnk()
  }
  return dt_unknown()
}

fn type_matches(d_type: u8, want_type: u8) -> bool {
  if want_type == 102u8 {
    return d_type == dt_reg()
  }
  if want_type == 100u8 {
    return d_type == dt_dir()
  }
  if want_type == 108u8 {
    return d_type == dt_lnk()
  }
  return false
}

fn do_lstat(path: &mut [u8], path_len: usize, stat_buf: &mut [u8]) -> i32
  requires path_len < path.len()
  requires stat_buf.len() >= 144usize
{
  let mut f = tensor<u64>[15usize](0u64)
  if lstat_full_fields(&path[0usize..path_len], f.as_flat_mut()) != 0i32 {
    return -1i32
  }
  fnd_put_u32_le(stat_buf, 0usize, f[0usize])
  fnd_put_u16_le(stat_buf, 4usize, f[1usize])
  fnd_put_u16_le(stat_buf, 6usize, f[2usize])
  fnd_put_u64_le(stat_buf, 8usize, f[3usize])
  fnd_put_u32_le(stat_buf, 16usize, f[4usize])
  fnd_put_u32_le(stat_buf, 20usize, f[5usize])
  fnd_put_u32_le(stat_buf, 24usize, f[6usize])
  fnd_put_u64_le(stat_buf, 32usize, f[7usize])
  fnd_put_u64_le(stat_buf, 48usize, f[8usize])
  fnd_put_u64_le(stat_buf, 64usize, f[9usize])
  fnd_put_u64_le(stat_buf, 80usize, f[10usize])
  fnd_put_u64_le(stat_buf, 96usize, f[11usize])
  fnd_put_u64_le(stat_buf, 104usize, f[12usize])
  fnd_put_u32_le(stat_buf, 112usize, f[13usize])
  fnd_put_u32_le(stat_buf, 116usize, f[14usize])
  return 0i32
}

// Evaluates all ANDed predicates against an entry.
// Uses d_type directly; only calls lstat() if need_size is active or d_type is DT_UNKNOWN.
fn entry_matches(
  full_path: &mut [u8],
  full_len: usize,
  base_off: usize,
  base_len: usize,
  d_type_in: u8,
  has_stat_in: bool,
  stat_buf: &mut [u8],
  expr_kind: &[u8],
  expr_off: &[usize],
  expr_len: &[usize],
  expr_aux: &[u8],
  expr_val: &[i64],
  expr_unit: &[i64],
  n_expr: usize,
  pat_arena: &[u8],
  need_type: bool,
  need_size: bool
) -> bool
  requires full_len < full_path.len()
  requires base_off + base_len <= full_len
  requires stat_buf.len() >= 144usize
  requires n_expr <= expr_kind.len()
  requires n_expr <= expr_off.len()
  requires n_expr <= expr_len.len()
  requires n_expr <= expr_aux.len()
  requires n_expr <= expr_val.len()
  requires n_expr <= expr_unit.len()
{
  let mut d_type: u8 = d_type_in
  let mut has_stat: bool = has_stat_in
  let mut st_size: i64 = 0i64
  if has_stat {
    st_size = stat_read_size(stat_buf)
  }

  // Pass 1: cheap -name / -iname filters first (zero syscalls)
  let mut i: usize = 0usize
  while i < n_expr {
    let k: u8 = expr_kind[i]
    if k == expr_name() || k == expr_iname() {
      let poff: usize = expr_off[i]
      let plen: usize = expr_len[i]
      if poff + plen > pat_arena.len() {
        return false
      }
      let icase: bool = (k == expr_iname())
      if !glob_match(pat_arena, poff, plen, full_path, base_off, base_len, icase) {
        return false
      }
    }
    i = i + 1usize
  }

  // Pass 2: -type filter (calls lstat only when d_type == DT_UNKNOWN)
  if need_type {
    if d_type == dt_unknown() && !has_stat {
      let rc: i32 = do_lstat(full_path, full_len, stat_buf)
      if rc != 0i32 {
        return false
      }
      has_stat = true
      d_type = dtype_from_mode(stat_read_mode(stat_buf))
      st_size = stat_read_size(stat_buf)
    }
    i = 0usize
    while i < n_expr {
      if expr_kind[i] == expr_type() {
        if !type_matches(d_type, expr_aux[i]) {
          return false
        }
      }
      i = i + 1usize
    }
  }

  // Pass 3: -size filter (lazy lstat only after name + type passed)
  if need_size {
    if !has_stat {
      let rc: i32 = do_lstat(full_path, full_len, stat_buf)
      if rc != 0i32 {
        return false
      }
      st_size = stat_read_size(stat_buf)
    }
    i = 0usize
    while i < n_expr {
      if expr_kind[i] == expr_size() {
        if !match_size(st_size, expr_aux[i], expr_val[i], expr_unit[i]) {
          return false
        }
      }
      i = i + 1usize
    }
  }

  return true
}

// ============================================================================
// Main Entrypoint
// ============================================================================

fn main() -> i32 {
  let argc: i64 = cli_arg_count()
  region r {
    let mut arg_buf: &mut [u8] = alloc<u8>(4096usize) in r
    let mut root_arena: &mut [u8] = alloc<u8>(65536usize) in r
    let mut root_off: &mut [usize] = alloc<usize>(256usize) in r
    let mut root_len: &mut [usize] = alloc<usize>(256usize) in r
    let mut n_roots: usize = 0usize
    let mut root_top: usize = 0usize

    let mut pat_arena: &mut [u8] = alloc<u8>(65536usize) in r
    let mut pat_top: usize = 0usize
    let mut expr_kind: &mut [u8] = alloc<u8>(64usize) in r
    let mut expr_off: &mut [usize] = alloc<usize>(64usize) in r
    let mut expr_len: &mut [usize] = alloc<usize>(64usize) in r
    let mut expr_aux: &mut [u8] = alloc<u8>(64usize) in r
    let mut expr_val: &mut [i64] = alloc<i64>(64usize) in r
    let mut expr_unit: &mut [i64] = alloc<i64>(64usize) in r
    let mut n_expr: usize = 0usize

    let mut max_depth: i64 = -1i64
    let mut min_depth: i64 = 0i64
    let mut delim: u8 = 10u8
    let mut need_type: bool = false
    let mut need_size: bool = false
    let mut in_exprs: bool = false

    // Parse CLI arguments
    let mut ai: i64 = 1i64
    while ai < argc {
      let an_raw: i64 = cli_arg_bytes(ai as usize, arg_buf)
      if an_raw < 0i64 || (an_raw as usize) >= 4096usize {
        err_msg("argument exceeds maximum path length")
        return 1i32
      }
      let an: usize = an_raw as usize
      if arg_buf.len() < an {
        return 1i32
      }

      if !in_exprs && (an == 0usize || arg_buf[0usize] != 45u8) {
        if an == 0usize {
          err_msg("empty path argument")
          return 1i32
        }
        if n_roots >= max_roots() || root_top + an + 1usize > 65536usize {
          err_msg("too many starting paths")
          return 1i32
        }
        root_off[n_roots] = root_top
        root_len[n_roots] = an
        let mut ci: usize = 0usize
        while ci < an {
          if arg_buf[ci] == 0u8 {
            err_msg("NUL byte in path argument")
            return 1i32
          }
          root_arena[root_top + ci] = arg_buf[ci]
          ci = ci + 1usize
        }
        root_arena[root_top + an] = 0u8
        root_top = root_top + an + 1usize
        n_roots = n_roots + 1usize
        ai = ai + 1i64
        continue
      }

      // First '-' switches into expression parsing
      in_exprs = true

      if slice_eq_lit(arg_buf, an, "--help") || slice_eq_lit(arg_buf, an, "-help") {
        print_usage()
        return 0i32
      }

      if slice_eq_lit(arg_buf, an, "-print") {
        delim = 10u8
        ai = ai + 1i64
        continue
      }

      if slice_eq_lit(arg_buf, an, "-print0") {
        delim = 0u8
        ai = ai + 1i64
        continue
      }

      if slice_eq_lit(arg_buf, an, "-name") || slice_eq_lit(arg_buf, an, "-iname") {
        let is_icase: bool = slice_eq_lit(arg_buf, an, "-iname")
        if ai + 1i64 >= argc {
          if is_icase {
            err_msg("-iname requires a pattern argument")
          } else {
            err_msg("-name requires a pattern argument")
          }
          return 1i32
        }
        ai = ai + 1i64
        let pn_raw: i64 = cli_arg_bytes(ai as usize, arg_buf)
        if pn_raw < 0i64 || (pn_raw as usize) >= path_max() {
          err_msg("invalid pattern argument")
          return 1i32
        }
        let pn: usize = pn_raw as usize
        if n_expr >= max_exprs() || pat_top + pn > pat_arena_cap() {
          err_msg("too many expressions or pattern buffer exhausted")
          return 1i32
        }
        expr_kind[n_expr] = if is_icase { expr_iname() } else { expr_name() }
        expr_off[n_expr] = pat_top
        expr_len[n_expr] = pn
        expr_aux[n_expr] = 0u8
        expr_val[n_expr] = 0i64
        expr_unit[n_expr] = 0i64
        let mut pi: usize = 0usize
        while pi < pn {
          pat_arena[pat_top + pi] = arg_buf[pi]
          pi = pi + 1usize
        }
        pat_top = pat_top + pn
        n_expr = n_expr + 1usize
        ai = ai + 1i64
        continue
      }

      if slice_eq_lit(arg_buf, an, "-type") {
        if ai + 1i64 >= argc {
          err_msg("-type requires f, d, or l")
          return 1i32
        }
        ai = ai + 1i64
        let tn_raw: i64 = cli_arg_bytes(ai as usize, arg_buf)
        if tn_raw != 1i64 {
          err_msg("invalid -type value (expected f, d, or l)")
          return 1i32
        }
        let tc: u8 = arg_buf[0usize]
        if tc != 102u8 && tc != 100u8 && tc != 108u8 {
          err_msg("invalid -type value (expected f, d, or l)")
          return 1i32
        }
        if n_expr >= max_exprs() {
          err_msg("too many expressions")
          return 1i32
        }
        expr_kind[n_expr] = expr_type()
        expr_off[n_expr] = 0usize
        expr_len[n_expr] = 0usize
        expr_aux[n_expr] = tc
        expr_val[n_expr] = 0i64
        expr_unit[n_expr] = 0i64
        n_expr = n_expr + 1usize
        need_type = true
        ai = ai + 1i64
        continue
      }

      if slice_eq_lit(arg_buf, an, "-maxdepth") {
        if ai + 1i64 >= argc {
          err_msg("-maxdepth requires a non-negative integer")
          return 1i32
        }
        ai = ai + 1i64
        let dn_raw: i64 = cli_arg_bytes(ai as usize, arg_buf)
        if dn_raw <= 0i64 || (dn_raw as usize) >= 4096usize {
          err_msg("-maxdepth requires a non-negative integer")
          return 1i32
        }
        let dn_u: usize = dn_raw as usize
        if arg_buf.len() < 0usize + dn_u {
          return 1i32
        }
        let dval: i64 = parse_nonneg_i64(arg_buf, 0usize, dn_u)
        if dval < 0i64 {
          err_msg("-maxdepth must be a non-negative integer")
          return 1i32
        }
        max_depth = dval
        ai = ai + 1i64
        continue
      }

      if slice_eq_lit(arg_buf, an, "-mindepth") {
        if ai + 1i64 >= argc {
          err_msg("-mindepth requires a non-negative integer")
          return 1i32
        }
        ai = ai + 1i64
        let dn_raw: i64 = cli_arg_bytes(ai as usize, arg_buf)
        if dn_raw <= 0i64 || (dn_raw as usize) >= 4096usize {
          err_msg("-mindepth requires a non-negative integer")
          return 1i32
        }
        let dn_u: usize = dn_raw as usize
        if arg_buf.len() < 0usize + dn_u {
          return 1i32
        }
        let dval: i64 = parse_nonneg_i64(arg_buf, 0usize, dn_u)
        if dval < 0i64 {
          err_msg("-mindepth must be a non-negative integer")
          return 1i32
        }
        min_depth = dval
        ai = ai + 1i64
        continue
      }

      if slice_eq_lit(arg_buf, an, "-size") {
        if ai + 1i64 >= argc {
          err_msg("-size requires [+|-]N[ckMG]")
          return 1i32
        }
        ai = ai + 1i64
        let sn_raw: i64 = cli_arg_bytes(ai as usize, arg_buf)
        if sn_raw <= 0i64 || (sn_raw as usize) >= 4096usize {
          err_msg("invalid -size specification")
          return 1i32
        }
        let sn_u: usize = sn_raw as usize
        if arg_buf.len() < sn_u {
          return 1i32
        }
        let mut scmp: u8 = 0u8
        let mut sval: i64 = 0i64
        let mut sunit: i64 = 512i64
        if !parse_size_spec(arg_buf, sn_u, &mut scmp, &mut sval, &mut sunit) {
          err_msg_arg("invalid -size specification: ", arg_buf, sn_u)
          return 1i32
        }
        if n_expr >= max_exprs() {
          err_msg("too many expressions")
          return 1i32
        }
        expr_kind[n_expr] = expr_size()
        expr_off[n_expr] = 0usize
        expr_len[n_expr] = 0usize
        expr_aux[n_expr] = scmp
        expr_val[n_expr] = sval
        expr_unit[n_expr] = sunit
        n_expr = n_expr + 1usize
        need_size = true
        ai = ai + 1i64
        continue
      }

      err_msg_arg("unknown option or predicate: ", arg_buf, an)
      return 1i32
    }

    // Default to "." if no starting path was provided
    if n_roots == 0usize {
      root_off[0usize] = 0usize
      root_len[0usize] = 1usize
      root_arena[0usize] = 46u8
      root_arena[1usize] = 0u8
      n_roots = 1usize
    }

    if n_expr > 64usize {
      err_msg("too many expressions")
      return 1i32
    }

    // Pre-validate all starting paths with lstat so missing paths fail closed with stdout=0 B
    let mut stat_buf: &mut [u8] = alloc<u8>(144usize) in r
    let mut full_path: &mut [u8] = alloc<u8>(4096usize) in r
    let mut ri: usize = 0usize
    while ri < n_roots {
      let ro: usize = root_off[ri]
      let rl: usize = root_len[ri]
      if ro + rl > 65536usize || rl >= full_path.len() {
        err_msg("invalid root path")
        return 1i32
      }
      let mut ci: usize = 0usize
      while ci < rl {
        full_path[ci] = root_arena[ro + ci]
        ci = ci + 1usize
      }
      if do_lstat(full_path, rl, stat_buf) != 0i32 {
        // Defer error emission to traversal loop so valid roots still run (POSIX.1-2024).
      }
      ri = ri + 1usize
    }

    // Streaming output buffer + LIFO DFS directory stack with O(1) arena reclaim
    let mut out: &mut [u8] = alloc<u8>(65536usize) in r
    let mut out_pos: usize = 0usize

    let mut dir_arena: &mut [u8] = alloc<u8>(8388608usize) in r
    let mut stk_off: &mut [usize] = alloc<usize>(65536usize) in r
    let mut stk_len: &mut [usize] = alloc<usize>(65536usize) in r
    let mut stk_depth: &mut [i64] = alloc<i64>(65536usize) in r

    let mut cur_dir: &mut [u8] = alloc<u8>(4096usize) in r
    let mut dent_copy: &mut [u8] = alloc<u8>(512usize) in r

    let mut exit_code: i32 = 0i32

    ri = 0usize
    while ri < n_roots {
      let ro: usize = root_off[ri]
      let rl: usize = root_len[ri]
      let mut ci: usize = 0usize
      while ci < rl && ci < 4095usize {
        full_path[ci] = root_arena[ro + ci]
        ci = ci + 1usize
      }
      let fl: usize = ci
      if fl >= full_path.len() {
        return 1i32
      }
      if do_lstat(full_path, fl, stat_buf) != 0i32 {
        err_msg_arg2("", full_path, fl, ": No such file or directory")
        exit_code = 1i32
        ri = ri + 1usize
        continue
      }
      let root_dtype: u8 = dtype_from_mode(stat_read_mode(stat_buf))

      // Evaluate starting path (depth 0)
      if min_depth <= 0i64 {
        let boff: usize = path_basename_off(full_path, fl)
        if boff <= fl {
          let blen: usize = path_basename_len(full_path, fl, boff)
          if boff + blen <= fl {
            if entry_matches(
              full_path, fl, boff, blen, root_dtype, true, stat_buf,
              expr_kind, expr_off, expr_len, expr_aux, expr_val, expr_unit,
              n_expr, pat_arena, need_type, need_size
            ) {
              out_pos = emit_path(out, out_pos, full_path, fl, delim)
            }
          }
        }
      }

      // If starting path is a directory and depth allows descending, push to DFS stack
      if root_dtype == dt_dir() && (max_depth < 0i64 || max_depth > 0i64) {
        let mut sp: usize = 0usize
        let mut arena_top: usize = 0usize
        if fl + 1usize > dir_arena_cap() {
          err_msg("directory arena exhausted")
          out_pos = flush_out(out, out_pos)
          return 1i32
        }
        ci = 0usize
        while ci < fl {
          dir_arena[ci] = full_path[ci]
          ci = ci + 1usize
        }
        dir_arena[fl] = 0u8
        stk_off[0usize] = 0usize
        stk_len[0usize] = fl
        stk_depth[0usize] = 0i64
        arena_top = fl + 1usize
        sp = 1usize

        while sp > 0usize {
          sp = sp - 1usize
          let doff: usize = stk_off[sp]
          let dlen: usize = stk_len[sp]
          let cur_depth: i64 = stk_depth[sp]
          let next_depth: i64 = cur_depth + 1i64

          if dlen >= cur_dir.len() || doff + dlen > dir_arena_cap() {
            err_msg("path buffer overflow")
            out_pos = flush_out(out, out_pos)
            return 1i32
          }

          // Copy popped directory path into cur_dir and reclaim arena space in O(1)
          ci = 0usize
          while ci < dlen {
            cur_dir[ci] = dir_arena[doff + ci]
            ci = ci + 1usize
          }
          cur_dir[dlen] = 0u8
          arena_top = doff

          let dp: i64 = dir_open(&cur_dir[0usize..dlen])
          if dp <= 0i64 {
            err_msg_arg2("", cur_dir, dlen, ": Permission denied or cannot open")
            exit_code = 1i32
            continue
          }

          // Pre-copy directory prefix into full_path once per directory
          let needs_slash: bool = dlen > 0usize && cur_dir[dlen - 1usize] != 47u8
          ci = 0usize
          while ci < dlen {
            full_path[ci] = cur_dir[ci]
            ci = ci + 1usize
          }
          let mut prefix_len: usize = dlen
          if needs_slash {
            if prefix_len + 1usize >= path_max() {
              let _cd: i32 = dir_close(dp)
              err_msg("path exceeds PATH_MAX")
              out_pos = flush_out(out, out_pos)
              return 1i32
            }
            full_path[prefix_len] = 47u8
            prefix_len = prefix_len + 1usize
          }

          let can_descend: bool = (max_depth < 0i64 || next_depth < max_depth)
          let can_emit: bool = (next_depth >= min_depth)
          let mut ent_len_box = tensor<usize>[1usize](0usize)
          let mut ent_type_box = tensor<u8>[1usize](0u8)

          while true {
            let step: i32 = dir_next_entry(dp, dent_copy, ent_len_box.as_flat_mut(), ent_type_box.as_flat_mut())
            if step <= 0i32 {
              break
            }
            let namlen: usize = ent_len_box[0usize]
            let d_type_raw: u8 = ent_type_box[0usize]
            if namlen == 0usize || namlen >= 256usize || namlen > dent_copy.len() {
              continue
            }
            let b0: u8 = dent_copy[0usize]
            if namlen == 1usize && b0 == 46u8 {
              continue
            }
            if namlen == 2usize && b0 == 46u8 && dent_copy[1usize] == 46u8 {
              continue
            }

            if prefix_len + namlen >= full_path.len() {
              let _cd: i32 = dir_close(dp)
              err_msg("path exceeds PATH_MAX")
              out_pos = flush_out(out, out_pos)
              return 1i32
            }

            // Append entry basename after pre-copied directory prefix
            let mut ni: usize = 0usize
            while ni < namlen {
              full_path[prefix_len + ni] = dent_copy[ni]
              ni = ni + 1usize
            }
            let elen: usize = prefix_len + namlen

            let mut d_type: u8 = d_type_raw

            if can_emit && elen < full_path.len() && prefix_len + namlen <= elen {
              if entry_matches(
                full_path, elen, prefix_len, namlen, d_type, false, stat_buf,
                expr_kind, expr_off, expr_len, expr_aux, expr_val, expr_unit,
                n_expr, pat_arena, need_type, need_size
              ) {
                out_pos = emit_path(out, out_pos, full_path, elen, delim)
              }
            }

            if can_descend {
              if d_type == dt_unknown() && elen < full_path.len() {
                if do_lstat(full_path, elen, stat_buf) == 0i32 {
                  d_type = dtype_from_mode(stat_read_mode(stat_buf))
                }
              }
              if d_type == dt_dir() {
                if sp >= max_stack() || arena_top + elen + 1usize > dir_arena_cap() {
                  let _cd: i32 = dir_close(dp)
                  err_msg("directory stack or arena exhausted")
                  out_pos = flush_out(out, out_pos)
                  return 1i32
                }
                let mut di: usize = 0usize
                while di < elen {
                  dir_arena[arena_top + di] = full_path[di]
                  di = di + 1usize
                }
                dir_arena[arena_top + elen] = 0u8
                stk_off[sp] = arena_top
                stk_len[sp] = elen
                stk_depth[sp] = next_depth
                arena_top = arena_top + elen + 1usize
                sp = sp + 1usize
              }
            }
          }

          let _cd: i32 = dir_close(dp)
        }
      }

      ri = ri + 1usize
    }

    out_pos = flush_out(out, out_pos)
    return exit_code
  }
}
