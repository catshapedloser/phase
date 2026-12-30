// phase_col: Pure safe Phase streaming replacement for Apple BSD /usr/bin/col.
// Features:
//   - Full Apple /usr/bin/col parity under LC_ALL=C:
//       col [-bfhpx] [-l num]
//       -b  do not output backspaces; keep only the last character written to each column
//       -f  fine mode: allow forward half-line feeds (ESC 9 / ESC TAB) in output
//       -h  compress spaces into tabs at 8-column stops (default, overrides prior -x)
//       -x  output multiple spaces instead of tabs (overrides prior -h)
//       -p  pass unknown non-printable control/high bytes through unchanged (except FF 0x0C)
//       -l  buffer at least num lines in memory (default 128; valid range 1..=1073741807)
//       bundled short flags (-bx, -bfx, -bpx, -l4, -bl4), -- end-of-options, --help
//   - Control sequences:
//       \n (LF +2), \r (CR col=0), \t (8-col tab), \b (BS col-1), \v (VT RLF -2),
//       \f (FF ignored), SI (0x0F normal charset), SO (0x0E alternate charset),
//       ESC 7 / ESC BEL (RLF -2), ESC 8 / ESC BS (HRLF -1), ESC 9 / ESC TAB (HLF +1);
//       all other ESC <x> sequences are consumed (as col on a Mac does).
//   - Exact BSD col tab-stop compression (never emits a single-column tab at col % 8 == 7),
//     exact trailing whitespace trimming, exact insertion-order overstrike preservation,
//     exact SI/SO charset tracking with SI reset at EOF, exact half-line (-f) output and
//     EOF handling, exact -p wcwidth (-1 for non-NUL non-printable, 0 for NUL under LC_ALL=C),
//     and exact backup-past-first-line warning on stderr.
//   - Performance architecture:
//       64 KiB buffered POSIX read/write I/O, borrow-free 64-bit SWAR printable-ASCII scanner
//       (load_le64 + ctz64), L1-hot dense 256-byte fast-path slot pool per ring line (zero
//       sorting/freelist overhead for clean lines and -b lines without SI/SO or -p), transparent
//       Tier-2 overflow/exact entry-list pool with O(1) freelist recycling and stable merge sort
//       for multi-char overstrikes, SI/SO, -p non-printables, and >256-column lines.
//   - fail-closed (rc=1, stdout=0 B, NO_COLOR=1 plain-ASCII stderr) on invalid flags,
//     missing/bad/out-of-range -l argument, and unexpected positional arguments.
//   - Pure ASCII LF, 0 unsafe, 0 system()/popen(), 1 minimal read/write-only extern "C" block,
//     0 unproven phasec verify contracts, libSystem.B.dylib only.

use std::env::{env_get_bytes}
use std::fs::{read_fd_range, write_fd_range}

fn ph_load_le64(buf: &[u8], off: usize) -> u64 {
  if off + 8usize > buf.len { return 0u64 }
  (buf[off] as u64) | ((buf[off + 1usize] as u64) << 8u64) | ((buf[off + 2usize] as u64) << 16u64) | ((buf[off + 3usize] as u64) << 24u64) | ((buf[off + 4usize] as u64) << 32u64) | ((buf[off + 5usize] as u64) << 40u64) | ((buf[off + 6usize] as u64) << 48u64) | ((buf[off + 7usize] as u64) << 56u64)
}

fn env_var_contains_utf8(key: str) -> i32 {
  region r {
    let mut buf = alloc<u8>(64usize) in r
    let got: i64 = env_get_bytes(key, buf)
    if got <= 0i64 { return -1i32 }
    let mut n: usize = got as usize
    if n > buf.len() { n = buf.len() }
    let mut i: usize = 0usize
    while i < n {
      let b: u8 = buf[i]
      if b >= 65u8 && b <= 90u8 { buf[i] = b + 32u8 }
      i = i + 1usize
    }
    let mut j: usize = 0usize
    while j + 4usize <= n {
      if buf[j] == 117u8 && buf[j + 1usize] == 116u8 && buf[j + 2usize] == 102u8 {
        if buf[j + 3usize] == 56u8 { return 1i32 }
        if j + 5usize <= n && buf[j + 3usize] == 45u8 && buf[j + 4usize] == 56u8 { return 1i32 }
      }
      j = j + 1usize
    }
    return 0i32
  }
}

fn is_utf8_locale() -> bool {
  let r1: i32 = env_var_contains_utf8("LC_ALL")
  if r1 >= 0i32 { return r1 == 1i32 }
  let r2: i32 = env_var_contains_utf8("LC_CTYPE")
  if r2 >= 0i32 { return r2 == 1i32 }
  let r3: i32 = env_var_contains_utf8("LANG")
  if r3 >= 0i32 { return r3 == 1i32 }
  return false
}

// ---------- Constants ----------

const IO_CAP: usize = 65536usize
const MAX_ARG: usize = 4096usize
const DEFAULT_LINES: i64 = 128i64
const MAX_LINES_ARG: i64 = 1073741807i64
const FLUSH_BATCH_FULL: i64 = 16i64
const FLUSH_BATCH_HALF: i64 = 32i64
const FAST_SLOT_CAP: usize = 256usize
const MAX_RING_HALF: usize = 8192usize
const ENTRY_CAP: usize = 262144usize
const MAX_COL: i64 = 2147483640i64

// ---------- Low-level buffer, I/O & stderr helpers (BCE-elided) ----------

#inline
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
  let mut i: usize = 0usize
  while i < n {
    if p < out.len() {
      out[p] = str_byte(s, i)
      p = p + 1usize
    } else {
      break
    }
    i = i + 1usize
  }
  return p
}

fn b_push_slice(out: &mut [u8], pos: usize, src: &[u8], off: usize, len: usize) -> usize
  requires off <= src.len()
  requires len <= src.len() - off
{
  let mut p: usize = pos
  let mut i: usize = 0usize
  while i < len {
    let idx: usize = off + i
    if idx < src.len() {
      if p < out.len() {
        out[p] = src[idx]
        p = p + 1usize
      } else {
        break
      }
    } else {
      break
    }
    i = i + 1usize
  }
  return p
}

fn fill_u8(buf: &mut [u8], off: usize, len: usize, val: u8)
  requires off <= buf.len()
  requires len <= buf.len() - off
{
  let mut i: usize = 0usize
  while i < len {
    let idx: usize = off + i
    if idx < buf.len() {
      buf[idx] = val
    }
    i = i + 1usize
  }
}

fn write_all_fd(fd: i32, buf: &[u8], off: usize, len: usize) -> bool
  requires off <= buf.len()
  requires len <= buf.len() - off
{
  let mut done: usize = 0usize
  while done < len {
    let idx: usize = off + done
    if idx < buf.len() {
      let rem: usize = len - done
      let wn: i64 = write_fd_range(fd, &buf[idx..off + len], rem)
      if wn <= 0i64 {
        return false
      }
      let w: usize = wn as usize
      if w > rem {
        return false
      }
      done = done + w
    } else {
      return false
    }
  }
  return true
}

fn emit_err_str(errbuf: &mut [u8], msg: str) {
  let n: usize = b_push_str(errbuf, 0usize, msg)
  if n <= errbuf.len() {
    let _ok: bool = write_all_fd(2i32, errbuf, 0usize, n)
  }
}

fn emit_illegal_opt(errbuf: &mut [u8], ch: u8) {
  let mut p: usize = b_push_str(errbuf, 0usize, "col: illegal option -- ")
  p = b_push(errbuf, p, ch)
  p = b_push_str(errbuf, p, "\nusage: col [-bfhpx] [-l nline]\n")
  if p <= errbuf.len() {
    let _ok: bool = write_all_fd(2i32, errbuf, 0usize, p)
  }
}

fn emit_missing_arg(errbuf: &mut [u8], ch: u8) {
  let mut p: usize = b_push_str(errbuf, 0usize, "col: option requires an argument -- ")
  p = b_push(errbuf, p, ch)
  p = b_push_str(errbuf, p, "\nusage: col [-bfhpx] [-l nline]\n")
  if p <= errbuf.len() {
    let _ok: bool = write_all_fd(2i32, errbuf, 0usize, p)
  }
}

fn emit_bad_l_arg(errbuf: &mut [u8], reason: str, val: &[u8], off: usize, len: usize)
  requires off <= val.len()
  requires len <= val.len() - off
{
  let mut p: usize = b_push_str(errbuf, 0usize, "col: bad -l argument, ")
  p = b_push_str(errbuf, p, reason)
  p = b_push_str(errbuf, p, ": ")
  p = b_push_slice(errbuf, p, val, off, len)
  p = b_push(errbuf, p, 10u8)
  if p <= errbuf.len() {
    let _ok: bool = write_all_fd(2i32, errbuf, 0usize, p)
  }
}

fn emit_help(out_buf: &mut [u8]) -> bool {
  let p: usize = b_push_str(out_buf, 0usize, "usage: col [-bfhpx] [-l nline]\n")
  if p <= out_buf.len() {
    return write_all_fd(1i32, out_buf, 0usize, p)
  }
  return false
}

// ---------- Output buffer helpers ----------

fn out_flush(out_buf: &mut [u8], opos: &mut [usize], ok_flag: &mut [u8])
  requires opos.len() >= 1usize
  requires ok_flag.len() >= 1usize
{
  let p: usize = opos[0]
  if p > 0usize && p <= out_buf.len() {
    if !write_all_fd(1i32, out_buf, 0usize, p) {
      ok_flag[0] = 0u8
    }
    opos[0] = 0usize
  }
}

#inline
fn out_put(out_buf: &mut [u8], opos: &mut [usize], ok_flag: &mut [u8], ch: u8)
  requires opos.len() >= 1usize
  requires ok_flag.len() >= 1usize
{
  let p: usize = opos[0]
  if p < out_buf.len() {
    out_buf[p] = ch
    opos[0] = p + 1usize
    return
  }
  out_flush(out_buf, opos, ok_flag)
  if out_buf.len() > 0usize {
    out_buf[0] = ch
    opos[0] = 1usize
  }
}

fn out_put_bytes(out_buf: &mut [u8], opos: &mut [usize], ok_flag: &mut [u8], src: &[u8], off: usize, len: usize)
  requires opos.len() >= 1usize
  requires ok_flag.len() >= 1usize
  requires off <= src.len()
  requires len <= src.len() - off
{
  let mut i: usize = 0usize
  while i < len {
    let p: usize = opos[0]
    let rem_src: usize = len - i
    if p >= out_buf.len() {
      out_flush(out_buf, opos, ok_flag)
    } else {
      let rem_out: usize = out_buf.len() - p
      let chunk: usize = if rem_src < rem_out { rem_src } else { rem_out }
      let mut j: usize = 0usize
      while j < chunk {
        let si: usize = off + i + j
        let di: usize = p + j
        if si < src.len() && di < out_buf.len() {
          out_buf[di] = src[si]
        }
        j = j + 1usize
      }
      opos[0] = p + chunk
      i = i + chunk
    }
  }
}

fn emit_spaces(out_buf: &mut [u8], opos: &mut [usize], ok_flag: &mut [u8], count: i64)
  requires opos.len() >= 1usize
  requires ok_flag.len() >= 1usize
{
  let mut left: i64 = count
  while left > 0i64 {
    let p: usize = opos[0]
    if p >= out_buf.len() {
      out_flush(out_buf, opos, ok_flag)
    } else {
      let rem_out: usize = out_buf.len() - p
      let chunk: usize = if (left as usize) < rem_out { left as usize } else { rem_out }
      let mut j: usize = 0usize
      while j < chunk {
        let di: usize = p + j
        if di < out_buf.len() {
          out_buf[di] = 32u8
        }
        j = j + 1usize
      }
      opos[0] = p + chunk
      left = left - (chunk as i64)
    }
  }
}

// Writes the space the way col on a Mac does, between cur_col and target_col.
// Never emits a single-column tab when (cur_col & 7) == 7.
#inline
fn emit_gap(
  out_buf: &mut [u8],
  opos: &mut [usize],
  ok_flag: &mut [u8],
  cur_col: i64,
  target_col: i64,
  no_compress: bool
)
  requires opos.len() >= 1usize
  requires ok_flag.len() >= 1usize
{
  if target_col <= cur_col {
    return
  }
  let mut c: i64 = cur_col
  let mut nspace: i64 = target_col - cur_col
  if !no_compress && nspace > 1i64 {
    while nspace > 0i64 {
      let rem_mod: i64 = c & 7i64
      let to_tab: i64 = 8i64 - rem_mod
      if to_tab == 1i64 {
        out_put(out_buf, opos, ok_flag, 32u8)
        c = c + 1i64
        nspace = nspace - 1i64
      } else if to_tab <= nspace {
        out_put(out_buf, opos, ok_flag, 9u8)
        c = c + to_tab
        nspace = nspace - to_tab
      } else {
        break
      }
    }
  }
  if nspace > 0i64 {
    emit_spaces(out_buf, opos, ok_flag, nspace)
  }
}

fn emit_blanks(out_buf: &mut [u8], opos: &mut [usize], ok_flag: &mut [u8], nb_in: i64)
  requires opos.len() >= 1usize
  requires ok_flag.len() >= 1usize
{
  if nb_in <= 0i64 {
    return
  }
  let mut nb: i64 = nb_in
  let half: bool = (nb & 1i64) != 0i64
  if half {
    nb = nb - 1i64
  }
  let mut n_nl: i64 = nb / 2i64
  while n_nl > 0i64 {
    let p: usize = opos[0]
    if p >= out_buf.len() {
      out_flush(out_buf, opos, ok_flag)
    } else {
      let rem_out: usize = out_buf.len() - p
      let chunk: usize = if (n_nl as usize) < rem_out { n_nl as usize } else { rem_out }
      let mut j: usize = 0usize
      while j < chunk {
        let di: usize = p + j
        if di < out_buf.len() {
          out_buf[di] = 10u8
        }
        j = j + 1usize
      }
      opos[0] = p + chunk
      n_nl = n_nl - (chunk as i64)
    }
  }
  if half {
    out_put(out_buf, opos, ok_flag, 27u8)
    out_put(out_buf, opos, ok_flag, 57u8)
    if nb == 0i64 {
      out_put(out_buf, opos, ok_flag, 13u8)
    }
  }
}

#inline
fn swar_space_mask(w: u64) -> u64 {
  let x: u64 = w ^ 0x2020202020202020u64
  let lo: u64 = (x & 0x7F7F7F7F7F7F7F7Fu64) + 0x7F7F7F7F7F7F7F7Fu64
  return (lo | x | 0x7F7F7F7F7F7F7F7Fu64) ^ 0xFFFFFFFFFFFFFFFFu64
}

#inline
fn find_space(buf: &[u8], start: usize, end: usize) -> usize
  requires start <= end
  requires end <= buf.len()
{
  let mut i: usize = start
  while i + 8usize <= end {
    let m: u64 = swar_space_mask(ph_load_le64(buf, i))
    if m != 0u64 {
      return i + (((ctz64(m) as usize) >> 3usize) & 7usize)
    }
    i = i + 8usize
  }
  while i < end {
    if buf[i] == 32u8 {
      return i
    }
    i = i + 1usize
  }
  return end
}

// ---------- Borrow-free 64-bit SWAR scanner for graph ASCII (0x21..=0x7E) ----------

// Returns non-zero lane MSB (0x80) for every byte strictly outside 0x21..=0x7E.
#inline
fn swar_non_graph_mask(w: u64) -> u64 {
  let lo: u64 = w & 0x7F7F7F7F7F7F7F7Fu64
  let ge_7f: u64 = w | (lo + 0x0101010101010101u64)
  let lt_21: u64 = (lo + 0x5F5F5F5F5F5F5F5Fu64) ^ 0xFFFFFFFFFFFFFFFFu64
  return (ge_7f | lt_21) & 0x8080808080808080u64
}

#inline
fn find_non_graph(buf: &[u8], start: usize, end: usize) -> usize
  requires start <= end
  requires end <= buf.len()
{
  let mut i: usize = start
  while i + 8usize <= end {
    let m: u64 = swar_non_graph_mask(ph_load_le64(buf, i))
    if m != 0u64 {
      return i + (((ctz64(m) as usize) >> 3usize) & 7usize)
    }
    i = i + 8usize
  }
  while i < end {
    let b: u8 = buf[i]
    if b < 33u8 || b > 126u8 {
      return i
    }
    i = i + 1usize
  }
  return end
}

// ---------- Argument parsing ----------

fn str_eq_bytes(arg: &[u8], len: usize, s: str) -> bool
  requires len <= arg.len()
{
  let n: usize = s.len()
  if len != n {
    return false
  }
  let mut i: usize = 0usize
  while i < n {
    if i < arg.len() && arg[i] != str_byte(s, i) {
      return false
    }
    i = i + 1usize
  }
  return true
}

// Returns: 0 ok (value written to out_val[0]), 1 invalid, 2 too small, 3 too large.
fn parse_l_value(arg: &[u8], off: usize, len: usize, out_val: &mut [i64]) -> i32
  requires off <= arg.len()
  requires len <= arg.len() - off
  requires out_val.len() >= 1usize
{
  let mut i: usize = 0usize
  // Match strtol leading ASCII whitespace skipping
  while i < len {
    let b: u8 = arg[off + i]
    if b == 32u8 || b == 9u8 || b == 10u8 || b == 11u8 || b == 12u8 || b == 13u8 {
      i = i + 1usize
    } else {
      break
    }
  }
  if i >= len {
    return 1i32
  }
  let mut neg: bool = false
  let first: u8 = arg[off + i]
  if first == 45u8 {
    neg = true
    i = i + 1usize
  } else if first == 43u8 {
    i = i + 1usize
  }
  if i >= len {
    return 1i32
  }
  let mut acc: i64 = 0i64
  let mut saw_digit: bool = false
  let mut overflow: bool = false
  while i < len {
    let b: u8 = arg[off + i]
    if b < 48u8 || b > 57u8 {
      return 1i32
    }
    saw_digit = true
    let d: i64 = (b - 48u8) as i64
    if acc > (MAX_LINES_ARG - d) / 10i64 {
      overflow = true
    } else {
      acc = acc * 10i64 + d
    }
    i = i + 1usize
  }
  if !saw_digit {
    return 1i32
  }
  if neg {
    // Any negative number (or -0) fails as too small (matches Apple col)
    return 2i32
  }
  if overflow || acc > MAX_LINES_ARG {
    return 3i32
  }
  if acc < 1i64 {
    return 2i32
  }
  out_val[0] = acc
  return 0i32
}

// ---------- Entry-list pool & iterative stable merge sort ----------

fn free_entry_chain(
  head: i32,
  e_next: &mut [i32],
  state_i: &mut [i64]
)
  requires state_i.len() >= 10usize
{
  // state_i[0] = free_head (as i64)
  let mut cur: i32 = head
  let mut steps: usize = 0usize
  let limit: usize = e_next.len()
  while cur >= 0i32 && steps < limit {
    let idx: usize = cur as usize
    if idx >= e_next.len() {
      break
    }
    let nxt: i32 = e_next[idx]
    e_next[idx] = state_i[0] as i32
    state_i[0] = cur as i64
    cur = nxt
    steps = steps + 1usize
  }
}

fn alloc_entry(
  e_next: &mut [i32],
  state_i: &mut [i64]
) -> i32
  requires state_i.len() >= 10usize
{
  // state_i[0] = free_head, state_i[1] = bump_used
  let fh: i32 = state_i[0] as i32
  if fh >= 0i32 {
    let idx: usize = fh as usize
    if idx < e_next.len() {
      state_i[0] = e_next[idx] as i64
      e_next[idx] = -1i32
      return fh
    }
  }
  let used: usize = state_i[1] as usize
  if used < e_next.len() {
    state_i[1] = (used + 1usize) as i64
    e_next[used] = -1i32
    return used as i32
  }
  return -1i32
}

// Bottom-up iterative stable merge sort of entry indices in sort_a[0..n]
// using scratch array sort_b[0..n]. Tie-breaking preserves original order (<=).
fn stable_sort_entries(
  n: usize,
  e_col: &[i32],
  sort_a: &mut [i32],
  sort_b: &mut [i32]
)
  requires n <= sort_a.len()
  requires n <= sort_b.len()
{
  if n <= 1usize {
    return
  }
  // Small-n fast path: insertion sort (cache-local, stable, minimal overhead)
  if n <= 24usize {
    let mut i: usize = 1usize
    while i < n {
      let key_idx: i32 = sort_a[i]
      let mut key_col: i32 = 0i32
      if key_idx >= 0i32 && (key_idx as usize) < e_col.len() {
        key_col = e_col[key_idx as usize]
      }
      let mut j: usize = i
      while j > 0usize {
        let prev_idx: i32 = sort_a[j - 1usize]
        let mut prev_col: i32 = 0i32
        if prev_idx >= 0i32 && (prev_idx as usize) < e_col.len() {
          prev_col = e_col[prev_idx as usize]
        }
        if prev_col <= key_col {
          break
        }
        sort_a[j] = prev_idx
        j = j - 1usize
      }
      sort_a[j] = key_idx
      i = i + 1usize
    }
    return
  }
  let mut width: usize = 1usize
  let mut from_a: bool = true
  while width < n {
    let mut left: usize = 0usize
    while left < n {
      let mid: usize = if left + width < n { left + width } else { n }
      let right: usize = if mid + width < n { mid + width } else { n }
      let mut i: usize = left
      let mut j: usize = mid
      let mut k: usize = left
      if from_a {
        while i < mid && j < right {
          let li: i32 = sort_a[i]
          let rj: i32 = sort_a[j]
          let lc: i32 = if li >= 0i32 && (li as usize) < e_col.len() { e_col[li as usize] } else { 0i32 }
          let rc: i32 = if rj >= 0i32 && (rj as usize) < e_col.len() { e_col[rj as usize] } else { 0i32 }
          if lc <= rc {
            sort_b[k] = li
            i = i + 1usize
          } else {
            sort_b[k] = rj
            j = j + 1usize
          }
          k = k + 1usize
        }
        while i < mid {
          sort_b[k] = sort_a[i]
          i = i + 1usize
          k = k + 1usize
        }
        while j < right {
          sort_b[k] = sort_a[j]
          j = j + 1usize
          k = k + 1usize
        }
      } else {
        while i < mid && j < right {
          let li: i32 = sort_b[i]
          let rj: i32 = sort_b[j]
          let lc: i32 = if li >= 0i32 && (li as usize) < e_col.len() { e_col[li as usize] } else { 0i32 }
          let rc: i32 = if rj >= 0i32 && (rj as usize) < e_col.len() { e_col[rj as usize] } else { 0i32 }
          if lc <= rc {
            sort_a[k] = li
            i = i + 1usize
          } else {
            sort_a[k] = rj
            j = j + 1usize
          }
          k = k + 1usize
        }
        while i < mid {
          sort_a[k] = sort_b[i]
          i = i + 1usize
          k = k + 1usize
        }
        while j < right {
          sort_a[k] = sort_b[j]
          j = j + 1usize
          k = k + 1usize
        }
      }
      left = right
    }
    from_a = !from_a
    width = width * 2usize
  }
  if !from_a {
    let mut c: usize = 0usize
    while c < n {
      sort_a[c] = sort_b[c]
      c = c + 1usize
    }
  }
}

// Promote a dense fast-path slot (mode 1) to an exact entry-list slot (mode 2).
fn promote_slot(
  slot: usize,
  slot_mode: &mut [u8],
  slot_len: &mut [i32],
  slot_head: &mut [i32],
  slot_tail: &mut [i32],
  slot_max_col: &mut [i32],
  slot_needs_sort: &mut [u8],
  fast_pool: &mut [u8],
  e_col: &mut [i32],
  e_ch: &mut [u32],
  e_set: &mut [u8],
  e_w: &mut [i8],
  e_next: &mut [i32],
  state_i: &mut [i64]
) -> bool
  requires slot < slot_mode.len()
  requires slot < slot_len.len()
  requires slot < slot_head.len()
  requires slot < slot_tail.len()
  requires slot < slot_max_col.len()
  requires slot < slot_needs_sort.len()
  requires state_i.len() >= 10usize
{
  let mode: u8 = slot_mode[slot]
  if mode == 2u8 {
    return true
  }
  if mode == 0u8 {
    slot_mode[slot] = 2u8
    slot_head[slot] = -1i32
    slot_tail[slot] = -1i32
    slot_max_col[slot] = -1i32
    slot_needs_sort[slot] = 0u8
    slot_len[slot] = 0i32
    return true
  }
  let base: usize = slot * FAST_SLOT_CAP
  let flen: usize = slot_len[slot] as usize
  let mut head: i32 = -1i32
  let mut tail: i32 = -1i32
  let mut last_col: i32 = -1i32
  let mut col: usize = 0usize
  while col < flen && col < FAST_SLOT_CAP {
    let fidx: usize = base + col
    let ch: u8 = if fidx < fast_pool.len() { fast_pool[fidx] } else { 32u8 }
    if ch != 32u8 {
      let ei: i32 = alloc_entry(e_next, state_i)
      if ei < 0i32 {
        free_entry_chain(head, e_next, state_i)
        return false
      }
      let eiu: usize = ei as usize
      if eiu < e_col.len() && eiu < e_ch.len() && eiu < e_set.len() && eiu < e_w.len() && eiu < e_next.len() {
        e_col[eiu] = col as i32
        e_ch[eiu] = ch as u32
        e_set[eiu] = 0u8
        e_w[eiu] = 1i8
        e_next[eiu] = -1i32
      }
      if head < 0i32 {
        head = ei
      } else {
        let tu: usize = tail as usize
        if tu < e_next.len() {
          e_next[tu] = ei
        }
      }
      tail = ei
      last_col = col as i32
    }
    col = col + 1usize
  }
  slot_mode[slot] = 2u8
  slot_len[slot] = 0i32
  slot_head[slot] = head
  slot_tail[slot] = tail
  slot_max_col[slot] = last_col
  slot_needs_sort[slot] = 0u8
  return true
}

// Append a single character entry to a mode-2 slot.
#inline
fn append_entry(
  slot: usize,
  col: i32,
  ch: u32,
  cset: u8,
  width: i8,
  slot_head: &mut [i32],
  slot_tail: &mut [i32],
  slot_max_col: &mut [i32],
  slot_needs_sort: &mut [u8],
  e_col: &mut [i32],
  e_ch: &mut [u32],
  e_set: &mut [u8],
  e_w: &mut [i8],
  e_next: &mut [i32],
  state_i: &mut [i64]
) -> bool
  requires slot < slot_head.len()
  requires slot < slot_tail.len()
  requires slot < slot_max_col.len()
  requires slot < slot_needs_sort.len()
  requires state_i.len() >= 10usize
{
  let ei: i32 = alloc_entry(e_next, state_i)
  if ei < 0i32 {
    return false
  }
  let eiu: usize = ei as usize
  if eiu < e_col.len() && eiu < e_ch.len() && eiu < e_set.len() && eiu < e_w.len() && eiu < e_next.len() {
    e_col[eiu] = col
    e_ch[eiu] = ch
    e_set[eiu] = cset
    e_w[eiu] = width
    e_next[eiu] = -1i32
  }
  let t: i32 = slot_tail[slot]
  if t < 0i32 {
    slot_head[slot] = ei
    slot_tail[slot] = ei
    slot_max_col[slot] = col
  } else {
    let tu: usize = t as usize
    if tu < e_next.len() {
      e_next[tu] = ei
    }
    slot_tail[slot] = ei
    if col < slot_max_col[slot] {
      slot_needs_sort[slot] = 1u8
    } else {
      slot_max_col[slot] = col
    }
  }
  return true
}

// ---------- Line flushing ----------

fn flush_fast_line(
  slot: usize,
  flen: usize,
  fast_pool: &[u8],
  no_compress: bool,
  out_buf: &mut [u8],
  opos: &mut [usize],
  ok_flag: &mut [u8],
  state_i: &mut [i64]
)
  requires opos.len() >= 1usize
  requires ok_flag.len() >= 1usize
  requires state_i.len() >= 10usize
{
  let base: usize = slot * FAST_SLOT_CAP
  if base > fast_pool.len() || flen > fast_pool.len() - base {
    return
  }
  // Fast path: -x mode emits entire trimmed line directly if already in normal charset (SI).
  if no_compress && state_i[6] == 0i64 {
    out_put_bytes(out_buf, opos, ok_flag, fast_pool, base, flen)
    return
  }
  // Compress runs of spaces into tabs the way col on a Mac does.
  // Emit pending SI (0x0F) only AFTER leading whitespace, right before the first non-space byte.
  let mut k: usize = 0usize
  let mut cur_col: i64 = 0i64
  while k < flen {
    let i: usize = base + k
    if i >= fast_pool.len() {
      break
    }
    if fast_pool[i] == 32u8 {
      let sp_k: usize = k
      while k < flen {
        let si: usize = base + k
        if si < fast_pool.len() && fast_pool[si] == 32u8 {
          k = k + 1usize
        } else {
          break
        }
      }
      if k < flen {
        let target: i64 = k as i64
        emit_gap(out_buf, opos, ok_flag, cur_col, target, no_compress)
        cur_col = target
      } else {
        let _unused: usize = sp_k
      }
    } else {
      if state_i[6] != 0i64 {
        out_put(out_buf, opos, ok_flag, 15u8)
        state_i[6] = 0i64
      }
      let run_start: usize = i
      let run_k: usize = k
      let end_idx: usize = base + flen
      if i <= end_idx && end_idx <= fast_pool.len() {
        let sp_pos: usize = find_space(fast_pool, i, end_idx)
        k = sp_pos - base
      } else {
        while k < flen {
          let ri: usize = base + k
          if ri < fast_pool.len() && fast_pool[ri] != 32u8 {
            k = k + 1usize
          } else {
            break
          }
        }
      }
      let run_len: usize = k - run_k
      if run_start <= fast_pool.len() && run_len <= fast_pool.len() - run_start {
        out_put_bytes(out_buf, opos, ok_flag, fast_pool, run_start, run_len)
      }
      cur_col = cur_col + (run_len as i64)
    }
  }
}

fn unicode_wcwidth(cp: u32) -> i8 {
  if cp == 0u32 {
    return 0i8
  }
  if cp < 32u32 || (cp >= 127u32 && cp <= 159u32) {
    return -1i8
  }
  if cp < 127u32 {
    return 1i8
  }
  // Combining / zero-width marks
  if (cp >= 0x0300u32 && cp <= 0x036Fu32)
     || (cp >= 0x0483u32 && cp <= 0x0489u32)
     || (cp >= 0x0591u32 && cp <= 0x05BDu32)
     || cp == 0x05BFu32
     || (cp >= 0x05C1u32 && cp <= 0x05C2u32)
     || (cp >= 0x05C4u32 && cp <= 0x05C5u32)
     || cp == 0x05C7u32
     || (cp >= 0x0610u32 && cp <= 0x061Au32)
     || (cp >= 0x064Bu32 && cp <= 0x065Fu32)
     || cp == 0x0670u32
     || (cp >= 0x1AB0u32 && cp <= 0x1AFFu32)
     || (cp >= 0x1DC0u32 && cp <= 0x1DFFu32)
     || (cp >= 0x200Bu32 && cp <= 0x200Fu32)
     || (cp >= 0x202Au32 && cp <= 0x202Eu32)
     || (cp >= 0x2060u32 && cp <= 0x206Fu32)
     || (cp >= 0x20D0u32 && cp <= 0x20FFu32)
     || (cp >= 0xFE00u32 && cp <= 0xFE0Fu32)
     || (cp >= 0xFE20u32 && cp <= 0xFE2Fu32)
     || cp == 0xFEFFu32
     || (cp >= 0xE0100u32 && cp <= 0xE01EFu32) {
    return 0i8
  }
  // East Asian Wide / Fullwidth / CJK / Hangul / Emoji
  if (cp >= 0x1100u32 && cp <= 0x115Fu32)
     || (cp >= 0x231Au32 && cp <= 0x231Bu32)
     || (cp >= 0x2329u32 && cp <= 0x232Au32)
     || (cp >= 0x23E9u32 && cp <= 0x23F3u32)
     || (cp >= 0x23F8u32 && cp <= 0x23FAu32)
     || (cp >= 0x25FDu32 && cp <= 0x25FEu32)
     || (cp >= 0x2614u32 && cp <= 0x2615u32)
     || (cp >= 0x2648u32 && cp <= 0x2653u32)
     || cp == 0x267Fu32 || cp == 0x2693u32 || cp == 0x26A1u32
     || (cp >= 0x26AAu32 && cp <= 0x26ABu32)
     || (cp >= 0x26BDu32 && cp <= 0x26BEu32)
     || (cp >= 0x26C4u32 && cp <= 0x26C5u32)
     || cp == 0x26CEu32 || cp == 0x26D4u32 || cp == 0x26EAu32
     || (cp >= 0x26F2u32 && cp <= 0x26F3u32)
     || cp == 0x26F5u32 || cp == 0x26FAu32 || cp == 0x26FDu32
     || cp == 0x2705u32
     || (cp >= 0x270Au32 && cp <= 0x270Bu32)
     || cp == 0x2728u32 || cp == 0x274Cu32 || cp == 0x274Eu32
     || (cp >= 0x2753u32 && cp <= 0x2755u32)
     || cp == 0x2757u32
     || (cp >= 0x2795u32 && cp <= 0x2797u32)
     || cp == 0x27B0u32 || cp == 0x27BFu32
     || (cp >= 0x2B1Bu32 && cp <= 0x2B1Cu32)
     || cp == 0x2B50u32 || cp == 0x2B55u32
     || (cp >= 0x2E80u32 && cp <= 0x303Eu32)
     || (cp >= 0x3041u32 && cp <= 0x33FFu32)
     || (cp >= 0x3400u32 && cp <= 0x4DBFu32)
     || (cp >= 0x4E00u32 && cp <= 0xA4CFu32)
     || (cp >= 0xA960u32 && cp <= 0xA97Cu32)
     || (cp >= 0xAC00u32 && cp <= 0xD7A3u32)
     || (cp >= 0xF900u32 && cp <= 0xFAFFu32)
     || (cp >= 0xFE10u32 && cp <= 0xFE19u32)
     || (cp >= 0xFE30u32 && cp <= 0xFE6Bu32)
     || (cp >= 0xFF01u32 && cp <= 0xFF60u32)
     || (cp >= 0xFFE0u32 && cp <= 0xFFE6u32)
     || cp == 0x1F004u32 || cp == 0x1F0CFu32 || cp == 0x1F18Eu32
     || (cp >= 0x1F191u32 && cp <= 0x1F19Au32)
     || (cp >= 0x1F200u32 && cp <= 0x1F2FFu32)
     || (cp >= 0x1F300u32 && cp <= 0x1F64Fu32)
     || (cp >= 0x1F680u32 && cp <= 0x1F6FFu32)
     || (cp >= 0x1F900u32 && cp <= 0x1F9FFu32)
     || (cp >= 0x1FA70u32 && cp <= 0x1FAFFu32)
     || (cp >= 0x20000u32 && cp <= 0x2FFFDu32)
     || (cp >= 0x30000u32 && cp <= 0x3FFFDu32) {
    return 2i8
  }
  return 1i8
}

fn out_put_utf8(out_buf: &mut [u8], opos: &mut [usize], ok_flag: &mut [u8], ch: u32)
  requires opos.len() >= 1usize
  requires ok_flag.len() >= 1usize
{
  if (ch & 0x80000000u32) != 0u32 {
    out_put(out_buf, opos, ok_flag, (ch & 0xFFu32) as u8)
  } else if ch < 0x80u32 {
    out_put(out_buf, opos, ok_flag, ch as u8)
  } else if ch < 0x800u32 {
    out_put(out_buf, opos, ok_flag, (0xC0u32 | (ch >> 6u32)) as u8)
    out_put(out_buf, opos, ok_flag, (0x80u32 | (ch & 0x3Fu32)) as u8)
  } else if ch < 0x10000u32 {
    out_put(out_buf, opos, ok_flag, (0xE0u32 | (ch >> 12u32)) as u8)
    out_put(out_buf, opos, ok_flag, (0x80u32 | ((ch >> 6u32) & 0x3Fu32)) as u8)
    out_put(out_buf, opos, ok_flag, (0x80u32 | (ch & 0x3Fu32)) as u8)
  } else {
    out_put(out_buf, opos, ok_flag, (0xF0u32 | (ch >> 18u32)) as u8)
    out_put(out_buf, opos, ok_flag, (0x80u32 | ((ch >> 12u32) & 0x3Fu32)) as u8)
    out_put(out_buf, opos, ok_flag, (0x80u32 | ((ch >> 6u32) & 0x3Fu32)) as u8)
    out_put(out_buf, opos, ok_flag, (0x80u32 | (ch & 0x3Fu32)) as u8)
  }
}

fn emit_one_entry(
  col: i64,
  prev_col: i64,
  ch: u32,
  cset: u8,
  w: i8,
  cur_col: i64,
  no_compress: bool,
  out_buf: &mut [u8],
  opos: &mut [usize],
  ok_flag: &mut [u8],
  state_i: &mut [i64]
) -> i64
  requires opos.len() >= 1usize
  requires ok_flag.len() >= 1usize
  requires state_i.len() >= 10usize
{
  // state_i[6] = out_set (0 = SI normal, 1 = SO alternate)
  let mut next_col: i64 = cur_col
  if col > prev_col {
    if col > next_col {
      emit_gap(out_buf, opos, ok_flag, next_col, col, no_compress)
      next_col = col
    }
  } else if col < next_col {
    // Same-column overstrike: emit backspaces until reaching col
    while next_col > col {
      out_put(out_buf, opos, ok_flag, 8u8)
      next_col = next_col - 1i64
    }
  }
  let cur_out_set: u8 = state_i[6] as u8
  if cset != cur_out_set {
    if cset == 1u8 {
      out_put(out_buf, opos, ok_flag, 14u8)
    } else {
      out_put(out_buf, opos, ok_flag, 15u8)
    }
    state_i[6] = cset as i64
  }
  out_put_utf8(out_buf, opos, ok_flag, ch)
  return col + (w as i64)
}

fn flush_slot(
  line_no: i64,
  ring_mask: usize,
  fine: bool,
  no_bs: bool,
  no_compress: bool,
  slot_mode: &mut [u8],
  slot_len: &mut [i32],
  slot_head: &mut [i32],
  slot_tail: &mut [i32],
  slot_max_col: &mut [i32],
  slot_needs_sort: &mut [u8],
  fast_pool: &mut [u8],
  e_col: &[i32],
  e_ch: &[u32],
  e_set: &[u8],
  e_w: &[i8],
  e_next: &mut [i32],
  sort_a: &mut [i32],
  sort_b: &mut [i32],
  out_buf: &mut [u8],
  opos: &mut [usize],
  ok_flag: &mut [u8],
  state_i: &mut [i64]
)
  requires opos.len() >= 1usize
  requires ok_flag.len() >= 1usize
  requires state_i.len() >= 10usize
{
  // state_i layout:
  //   0 = free_head, 1 = bump_used, 2 = base_line, 3 = cur_line, 4 = max_line,
  //   5 = out_line, 6 = out_set, 7 = printed_any (0/1), 8 = has_flushed (0/1), 9 = warned (0/1)
  let slot: usize = (line_no as usize) & ring_mask
  if slot >= slot_mode.len() || slot >= slot_len.len() || slot >= slot_head.len()
     || slot >= slot_tail.len() || slot >= slot_max_col.len() || slot >= slot_needs_sort.len() {
    return
  }
  let mode: u8 = slot_mode[slot]
  if mode == 0u8 {
    return
  }
  // Emit vertical spacing from previous printed line (or base_line for first line)
  let printed_any: bool = state_i[7] != 0i64
  let mut start_base: i64 = state_i[2]
  if !fine && (start_base & 1i64) != 0i64 {
    start_base = start_base + 1i64
  }
  let nb: i64 = if printed_any { line_no - state_i[5] } else { line_no - start_base }
  emit_blanks(out_buf, opos, ok_flag, nb)

  if mode == 1u8 {
    // Fast dense ASCII line (always normal charset 0); SI emitted after leading whitespace
    let flen: usize = slot_len[slot] as usize
    flush_fast_line(slot, flen, fast_pool, no_compress, out_buf, opos, ok_flag, state_i)
    slot_mode[slot] = 0u8
    slot_len[slot] = 0i32
    slot_max_col[slot] = -1i32
    slot_needs_sort[slot] = 0u8
  } else {
    let head: i32 = slot_head[slot]
    if head >= 0i32 {
      // Gather entry indices in insertion order
      let mut count: usize = 0usize
      let mut cur: i32 = head
      let max_n: usize = if sort_a.len() < sort_b.len() { sort_a.len() } else { sort_b.len() }
      while cur >= 0i32 && count < max_n {
        sort_a[count] = cur
        count = count + 1usize
        let cu: usize = cur as usize
        if cu < e_next.len() {
          cur = e_next[cu]
        } else {
          break
        }
      }
      if slot_needs_sort[slot] != 0u8 && count <= sort_a.len() && count <= sort_b.len() {
        stable_sort_entries(count, e_col, sort_a, sort_b)
      }
      let mut cur_col: i64 = 0i64
      let mut prev_col: i64 = -1i64
      if no_bs {
        // Keep only the last entry at each column
        let mut i: usize = 0usize
        while i < count {
          let mut pick: i32 = sort_a[i]
          let pcol: i32 = if pick >= 0i32 && (pick as usize) < e_col.len() { e_col[pick as usize] } else { 0i32 }
          let mut j: usize = i + 1usize
          while j < count {
            let nxt: i32 = sort_a[j]
            let ncol: i32 = if nxt >= 0i32 && (nxt as usize) < e_col.len() { e_col[nxt as usize] } else { 0i32 }
            if ncol != pcol {
              break
            }
            pick = nxt
            j = j + 1usize
          }
          let pu: usize = pick as usize
          if pick >= 0i32 && pu < e_col.len() && pu < e_ch.len() && pu < e_set.len() && pu < e_w.len() {
            let ec: i64 = e_col[pu] as i64
            if ec >= cur_col {
              cur_col = emit_one_entry(
                ec,
                prev_col,
                e_ch[pu],
                e_set[pu],
                e_w[pu],
                cur_col,
                no_compress,
                out_buf,
                opos,
                ok_flag,
                state_i
              )
              prev_col = ec
            }
          }
          i = j
        }
      } else {
        let mut i: usize = 0usize
        while i < count {
          let ei: i32 = sort_a[i]
          let eu: usize = ei as usize
          if ei >= 0i32 && eu < e_col.len() && eu < e_ch.len() && eu < e_set.len() && eu < e_w.len() {
            let ec: i64 = e_col[eu] as i64
            cur_col = emit_one_entry(
              ec,
              prev_col,
              e_ch[eu],
              e_set[eu],
              e_w[eu],
              cur_col,
              no_compress,
              out_buf,
              opos,
              ok_flag,
              state_i
            )
            prev_col = ec
          }
          i = i + 1usize
        }
      }
      free_entry_chain(head, e_next, state_i)
    }
    slot_mode[slot] = 0u8
    slot_len[slot] = 0i32
    slot_head[slot] = -1i32
    slot_tail[slot] = -1i32
    slot_max_col[slot] = -1i32
    slot_needs_sort[slot] = 0u8
  }
  state_i[5] = line_no
  state_i[7] = 1i64
}

fn flush_oldest_lines(
  n_half: i64,
  ring_mask: usize,
  fine: bool,
  no_bs: bool,
  no_compress: bool,
  slot_mode: &mut [u8],
  slot_len: &mut [i32],
  slot_head: &mut [i32],
  slot_tail: &mut [i32],
  slot_max_col: &mut [i32],
  slot_needs_sort: &mut [u8],
  fast_pool: &mut [u8],
  e_col: &[i32],
  e_ch: &[u32],
  e_set: &[u8],
  e_w: &[i8],
  e_next: &mut [i32],
  sort_a: &mut [i32],
  sort_b: &mut [i32],
  out_buf: &mut [u8],
  opos: &mut [usize],
  ok_flag: &mut [u8],
  state_i: &mut [i64]
)
  requires opos.len() >= 1usize
  requires ok_flag.len() >= 1usize
  requires state_i.len() >= 10usize
{
  let mut k: i64 = 0i64
  while k < n_half {
    let ln: i64 = state_i[2]
    flush_slot(
      ln, ring_mask, fine, no_bs, no_compress,
      slot_mode, slot_len, slot_head, slot_tail, slot_max_col, slot_needs_sort,
      fast_pool, e_col, e_ch, e_set, e_w, e_next, sort_a, sort_b,
      out_buf, opos, ok_flag, state_i
    )
    state_i[2] = ln + 1i64
    k = k + 1i64
  }
  state_i[8] = 1i64
}

// ---------- Put a single character onto storage_line at cur_col ----------

#inline
fn put_char(
  storage_line: i64,
  col: i64,
  ch: u32,
  cset: u8,
  width: i8,
  ring_mask: usize,
  no_bs: bool,
  slot_mode: &mut [u8],
  slot_len: &mut [i32],
  slot_head: &mut [i32],
  slot_tail: &mut [i32],
  slot_max_col: &mut [i32],
  slot_needs_sort: &mut [u8],
  fast_pool: &mut [u8],
  e_col: &mut [i32],
  e_ch: &mut [u32],
  e_set: &mut [u8],
  e_w: &mut [i8],
  e_next: &mut [i32],
  state_i: &mut [i64]
) -> bool
  requires state_i.len() >= 10usize
{
  if col < 0i64 || col > MAX_COL {
    return false
  }
  let slot: usize = (storage_line as usize) & ring_mask
  if slot >= slot_mode.len() || slot >= slot_len.len() || slot >= slot_head.len()
     || slot >= slot_tail.len() || slot >= slot_max_col.len() || slot >= slot_needs_sort.len() {
    return false
  }
  let mode: u8 = slot_mode[slot]
  let can_fast: bool = (ch >= 33u32) && (ch <= 126u32) && (cset == 0u8) && (width == 1i8) && ((col as usize) < FAST_SLOT_CAP)

  if mode == 0u8 {
    if can_fast {
      let base: usize = slot * FAST_SLOT_CAP
      let cu: usize = col as usize
      if base <= fast_pool.len() && FAST_SLOT_CAP <= fast_pool.len() - base {
        if cu > 0usize && cu <= fast_pool.len() - base {
          fill_u8(fast_pool, base, cu, 32u8)
        }
        let idx: usize = base + cu
        if idx < fast_pool.len() {
          fast_pool[idx] = ch as u8
        }
        slot_mode[slot] = 1u8
        slot_len[slot] = (cu + 1usize) as i32
        slot_max_col[slot] = col as i32
        slot_needs_sort[slot] = 0u8
        return true
      }
    }
    slot_mode[slot] = 2u8
    slot_head[slot] = -1i32
    slot_tail[slot] = -1i32
    slot_max_col[slot] = -1i32
    slot_needs_sort[slot] = 0u8
    return append_entry(
      slot, col as i32, ch, cset, width,
      slot_head, slot_tail, slot_max_col, slot_needs_sort,
      e_col, e_ch, e_set, e_w, e_next, state_i
    )
  }

  if mode == 1u8 {
    if can_fast {
      let base: usize = slot * FAST_SLOT_CAP
      let cu: usize = col as usize
      let flen: usize = slot_len[slot] as usize
      if base <= fast_pool.len() && FAST_SLOT_CAP <= fast_pool.len() - base {
        if cu >= flen {
          // Appending beyond current length: fill gap with spaces
          if cu > flen {
            let foff: usize = base + flen
            let fg: usize = cu - flen
            if foff <= fast_pool.len() && fg <= fast_pool.len() - foff {
              fill_u8(fast_pool, foff, fg, 32u8)
            }
          }
          let idx: usize = base + cu
          if idx < fast_pool.len() {
            fast_pool[idx] = ch as u8
          }
          slot_len[slot] = (cu + 1usize) as i32
          slot_max_col[slot] = col as i32
          return true
        }
        // Writing to an earlier column: check if slot is empty (space) or -b overwrite
        let idx: usize = base + cu
        if idx < fast_pool.len() {
          let prev: u8 = fast_pool[idx]
          if no_bs || prev == 32u8 {
            fast_pool[idx] = ch as u8
            return true
          }
        }
      }
    }
    // Promote dense fast slot to exact entry list (preserving insertion order)
    if !promote_slot(
      slot, slot_mode, slot_len, slot_head, slot_tail, slot_max_col, slot_needs_sort,
      fast_pool, e_col, e_ch, e_set, e_w, e_next, state_i
    ) {
      return false
    }
    return append_entry(
      slot, col as i32, ch, cset, width,
      slot_head, slot_tail, slot_max_col, slot_needs_sort,
      e_col, e_ch, e_set, e_w, e_next, state_i
    )
  }

  // Already mode 2 (entry list)
  return append_entry(
    slot, col as i32, ch, cset, width,
    slot_head, slot_tail, slot_max_col, slot_needs_sort,
    e_col, e_ch, e_set, e_w, e_next, state_i
  )
}

// ---------- Core streaming filter ----------

fn run_col(
  no_bs: bool,
  fine: bool,
  pass_unknown: bool,
  no_compress: bool,
  user_lines: i64,
  errbuf: &mut [u8],
  in_buf: &mut [u8],
  out_buf: &mut [u8]
) -> i32 {
  // Compute ring capacity (power of 2 >= 2 * (user_lines + 16), capped at MAX_RING_HALF).
  let mut win_limit: i64 = (user_lines + FLUSH_BATCH_FULL) * 2i64
  if win_limit > (MAX_RING_HALF as i64) {
    win_limit = MAX_RING_HALF as i64
  }
  let mut ring_cap: usize = 512usize
  while (ring_cap as i64) < win_limit && ring_cap < MAX_RING_HALF {
    ring_cap = ring_cap * 2usize
  }
  let ring_mask: usize = ring_cap - 1usize
  if win_limit > (ring_cap as i64) {
    win_limit = ring_cap as i64
  }

  region pool {
    let mut slot_mode = alloc<u8>(ring_cap) in pool
    let mut slot_len = alloc<i32>(ring_cap) in pool
    let mut slot_head = alloc<i32>(ring_cap) in pool
    let mut slot_tail = alloc<i32>(ring_cap) in pool
    let mut slot_max_col = alloc<i32>(ring_cap) in pool
    let mut slot_needs_sort = alloc<u8>(ring_cap) in pool
    let fast_total: usize = ring_cap * FAST_SLOT_CAP
    let mut fast_pool = alloc<u8>(fast_total) in pool

    let mut e_col = alloc<i32>(ENTRY_CAP) in pool
    let mut e_ch = alloc<u32>(ENTRY_CAP) in pool
    let mut e_set = alloc<u8>(ENTRY_CAP) in pool
    let mut e_w = alloc<i8>(ENTRY_CAP) in pool
    let mut e_next = alloc<i32>(ENTRY_CAP) in pool
    let mut sort_a = alloc<i32>(ENTRY_CAP) in pool
    let mut sort_b = alloc<i32>(ENTRY_CAP) in pool
    let mut utf8_buf = alloc<u8>(4usize) in pool

    let mut opos = alloc<usize>(1usize) in pool
    let mut ok_flag = alloc<u8>(1usize) in pool
    let mut state_i = alloc<i64>(10usize) in pool

    if slot_mode.len() < ring_cap || slot_len.len() < ring_cap || slot_head.len() < ring_cap
       || slot_tail.len() < ring_cap || slot_max_col.len() < ring_cap || slot_needs_sort.len() < ring_cap
       || fast_pool.len() < fast_total || e_col.len() < ENTRY_CAP || opos.len() < 1usize
       || ok_flag.len() < 1usize || state_i.len() < 10usize {
      emit_err_str(errbuf, "col: out of memory\n")
      return 1i32
    }

    // Initialize slot metadata
    let mut s: usize = 0usize
    while s < ring_cap {
      slot_mode[s] = 0u8
      slot_len[s] = 0i32
      slot_head[s] = -1i32
      slot_tail[s] = -1i32
      slot_max_col[s] = -1i32
      slot_needs_sort[s] = 0u8
      s = s + 1usize
    }

    opos[0] = 0usize
    ok_flag[0] = 1u8
    state_i[0] = -1i64 // free_head
    state_i[1] = 0i64  // bump_used
    state_i[2] = 0i64  // base_line
    state_i[3] = 0i64  // cur_line
    state_i[4] = 0i64  // max_line
    state_i[5] = 0i64  // out_line
    state_i[6] = 0i64  // out_set (0=SI, 1=SO)
    state_i[7] = 0i64  // printed_any
    state_i[8] = 0i64  // has_flushed
    state_i[9] = 0i64  // warned

    let mut cur_col: i64 = 0i64
    let mut cur_set: u8 = 0u8
    let mut in_esc: bool = false
    let mut utf8_len: usize = 0usize
    let mut utf8_need: usize = 0usize

    let utf8_mode: bool = is_utf8_locale()
    let mut eof: bool = false
    while !eof {
      let rn: i64 = read_fd_range(0i32, in_buf, in_buf.len())
      if rn < 0i64 {
        emit_err_str(errbuf, "col: stdin: read error\n")
        return 1i32
      }
      if rn == 0i64 {
        if utf8_len > 0usize {
          emit_err_str(errbuf, "col: Illegal byte sequence\n")
          return 1i32
        }
        eof = true
        break
      }
      let n: usize = rn as usize
      if n > in_buf.len() {
        emit_err_str(errbuf, "col: stdin: read error\n")
        return 1i32
      }
      let mut i: usize = 0usize
      while i < n && i < in_buf.len() {
        if utf8_len > 0usize {
          let cb: u8 = in_buf[i]
          i = i + 1usize
          if (cb & 0xC0u8) != 0x80u8 {
            emit_err_str(errbuf, "col: Illegal byte sequence\n")
            return 1i32
          }
          if utf8_len < utf8_buf.len() {
            utf8_buf[utf8_len] = cb
          }
          utf8_len = utf8_len + 1usize
          if utf8_len < utf8_need {
            continue
          }
          let mut cp: u32 = 0u32
          let mut valid_utf8: bool = false
          if utf8_buf.len() >= 4usize {
            let u0: u32 = utf8_buf[0] as u32
            let u1: u32 = utf8_buf[1] as u32
            if utf8_need == 2usize {
              cp = ((u0 & 0x1Fu32) << 6u32) | (u1 & 0x3Fu32)
              valid_utf8 = cp >= 0x80u32
            } else if utf8_need == 3usize {
              let u2: u32 = utf8_buf[2] as u32
              cp = ((u0 & 0x0Fu32) << 12u32) | ((u1 & 0x3Fu32) << 6u32) | (u2 & 0x3Fu32)
              valid_utf8 = (cp >= 0x800u32) && !(cp >= 0xD800u32 && cp <= 0xDFFFu32)
            } else if utf8_need == 4usize {
              let u2: u32 = utf8_buf[2] as u32
              let u3: u32 = utf8_buf[3] as u32
              cp = ((u0 & 0x07u32) << 18u32) | ((u1 & 0x3Fu32) << 12u32) | ((u2 & 0x3Fu32) << 6u32) | (u3 & 0x3Fu32)
              valid_utf8 = (cp >= 0x10000u32) && (cp <= 0x10FFFFu32)
            }
          }
          utf8_len = 0usize
          utf8_need = 0usize
          if !valid_utf8 {
            emit_err_str(errbuf, "col: Illegal byte sequence\n")
            return 1i32
          }
          let uw: i8 = unicode_wcwidth(cp)
          if uw < 0i8 && !pass_unknown {
            continue
          }
          let cur_l: i64 = state_i[3]
          let mut store_l: i64 = if fine { cur_l } else { cur_l + (cur_l & 1i64) }
          if store_l > state_i[4] {
            state_i[4] = store_l
          }
          if store_l < state_i[2] {
            if state_i[8] == 0i64 && state_i[4] - store_l < (ring_cap as i64) {
              state_i[2] = store_l
            } else {
              store_l = state_i[2]
            }
          }
          if store_l - state_i[2] > win_limit {
            flush_oldest_lines(
              FLUSH_BATCH_HALF, ring_mask, fine, no_bs, no_compress,
              slot_mode, slot_len, slot_head, slot_tail, slot_max_col, slot_needs_sort,
              fast_pool, e_col, e_ch, e_set, e_w, e_next, sort_a, sort_b,
              out_buf, opos, ok_flag, state_i
            )
            if ok_flag[0] == 0u8 {
              emit_err_str(errbuf, "col: write error\n")
              return 1i32
            }
          }
          if !put_char(
            store_l, cur_col, cp, cur_set, uw, ring_mask, no_bs,
            slot_mode, slot_len, slot_head, slot_tail, slot_max_col, slot_needs_sort,
            fast_pool, e_col, e_ch, e_set, e_w, e_next, state_i
          ) {
            emit_err_str(errbuf, "col: line buffer exhausted\n")
            return 1i32
          }
          if uw > 0i8 {
            cur_col = cur_col + (uw as i64)
          }
          continue
        }

        if in_esc {
          let eb: u8 = in_buf[i]
          i = i + 1usize
          in_esc = false
          if eb == 7u8 || eb == 55u8 {
            // RLF: ESC BEL / ESC 7 (-2 half-lines)
            let nl: i64 = state_i[3] - 2i64
            if nl < state_i[2] {
              if state_i[8] != 0i64 {
                state_i[3] = state_i[2]
                if state_i[9] == 0i64 {
                  emit_err_str(errbuf, "col: warning: can't back up past first line\n")
                  state_i[9] = 1i64
                }
              } else {
                // Allow prepending above line 0 before first flush if within ring window
                // Allow prepending above line 0 before first flush while within ring_cap;
                // defer base_line expansion until a character is actually stored so empty
                // RLFs above line 0 never emit phantom leading newlines.
                if state_i[4] - nl < (ring_cap as i64) {
                  state_i[3] = nl
                } else {
                  state_i[3] = state_i[2]
                }
              }
            } else {
              state_i[3] = nl
            }
          } else if eb == 8u8 || eb == 56u8 {
            // HRLF: ESC BS / ESC 8 (-1 half-line)
            let nl: i64 = state_i[3] - 1i64
            if nl < state_i[2] {
              if state_i[8] != 0i64 {
                state_i[3] = state_i[2]
                if state_i[9] == 0i64 {
                  emit_err_str(errbuf, "col: warning: can't back up past first line\n")
                  state_i[9] = 1i64
                }
              } else {
                // Allow prepending above line 0 before first flush while within ring_cap;
                // defer base_line expansion until a character is actually stored so empty
                // RLFs above line 0 never emit phantom leading newlines.
                if state_i[4] - nl < (ring_cap as i64) {
                  state_i[3] = nl
                } else {
                  state_i[3] = state_i[2]
                }
              }
            } else {
              state_i[3] = nl
            }
          } else if eb == 9u8 || eb == 57u8 {
            // HLF: ESC TAB / ESC 9 (+1 half-line)
            let nl: i64 = state_i[3] + 1i64
            state_i[3] = nl
            if nl > state_i[4] {
              state_i[4] = nl
            }
            if nl - state_i[2] > win_limit {
              flush_oldest_lines(
                FLUSH_BATCH_HALF, ring_mask, fine, no_bs, no_compress,
                slot_mode, slot_len, slot_head, slot_tail, slot_max_col, slot_needs_sort,
                fast_pool, e_col, e_ch, e_set, e_w, e_next, sort_a, sort_b,
                out_buf, opos, ok_flag, state_i
              )
              if ok_flag[0] == 0u8 {
                emit_err_str(errbuf, "col: write error\n")
                return 1i32
              }
            }
          }
          // All other ESC <x> sequences are silently consumed (even with -p)
          continue
        }

        // Fast SWAR batch copy for contiguous printable ASCII runs (0x21..=0x7E)
        let b0: u8 = in_buf[i]
        if b0 >= 33u8 && b0 <= 126u8 {
          // Fast -b manpage overstrike collapse: X\bY -> Y without storing X or calling SWAR
          if no_bs && i + 2usize < n && i + 2usize < in_buf.len() {
            let b1: u8 = in_buf[i + 1usize]
            if b1 == 8u8 {
              let b2: u8 = in_buf[i + 2usize]
              if b2 >= 33u8 && b2 <= 126u8 {
                let mut cur_l: i64 = state_i[3]
                let mut store_l: i64 = if fine { cur_l } else { cur_l + (cur_l & 1i64) }
                if store_l > state_i[4] {
                  state_i[4] = store_l
                }
                if store_l < state_i[2] {
                  if state_i[8] == 0i64 && state_i[4] - store_l < (ring_cap as i64) {
                    state_i[2] = store_l
                  } else {
                    store_l = state_i[2]
                  }
                }
                if store_l - state_i[2] <= win_limit && cur_set == 0u8 && cur_col >= 0i64
                   && (cur_col as usize) < FAST_SLOT_CAP {
                  let slot: usize = (store_l as usize) & ring_mask
                  if slot < slot_mode.len() && slot < slot_len.len() && slot < slot_max_col.len()
                     && slot < slot_needs_sort.len() {
                    let mode: u8 = slot_mode[slot]
                    let cu: usize = cur_col as usize
                    let base: usize = slot * FAST_SLOT_CAP
                    if (mode == 0u8 || mode == 1u8) && base <= fast_pool.len()
                       && FAST_SLOT_CAP <= fast_pool.len() - base {
                      if mode == 0u8 {
                        if cu > 0usize && cu <= fast_pool.len() - base {
                          fill_u8(fast_pool, base, cu, 32u8)
                        }
                        slot_mode[slot] = 1u8
                        slot_len[slot] = (cu + 1usize) as i32
                        slot_max_col[slot] = cur_col as i32
                        slot_needs_sort[slot] = 0u8
                      } else {
                        let flen: usize = slot_len[slot] as usize
                        if cu >= flen {
                          if cu > flen {
                            let foff: usize = base + flen
                            let fg: usize = cu - flen
                            if foff <= fast_pool.len() && fg <= fast_pool.len() - foff {
                              fill_u8(fast_pool, foff, fg, 32u8)
                            }
                          }
                          slot_len[slot] = (cu + 1usize) as i32
                          slot_max_col[slot] = cur_col as i32
                        }
                      }
                      let didx: usize = base + cu
                      if didx < fast_pool.len() {
                        fast_pool[didx] = b2
                      }
                      cur_col = cur_col + 1i64
                      i = i + 3usize
                      continue
                    }
                  }
                }
              }
            }
          }
          let run_end: usize = if i <= n && n <= in_buf.len() { find_non_graph(in_buf, i, n) } else { n }
          let cur_l: i64 = state_i[3]
          let mut store_l: i64 = if fine { cur_l } else { cur_l + (cur_l & 1i64) }
          if store_l > state_i[4] {
            state_i[4] = store_l
          }
          if store_l < state_i[2] {
            if state_i[8] == 0i64 && state_i[4] - store_l < (ring_cap as i64) {
              state_i[2] = store_l
            } else {
              store_l = state_i[2]
            }
          }
          if store_l - state_i[2] > win_limit {
            flush_oldest_lines(
              FLUSH_BATCH_HALF, ring_mask, fine, no_bs, no_compress,
              slot_mode, slot_len, slot_head, slot_tail, slot_max_col, slot_needs_sort,
              fast_pool, e_col, e_ch, e_set, e_w, e_next, sort_a, sort_b,
              out_buf, opos, ok_flag, state_i
            )
            if ok_flag[0] == 0u8 {
              emit_err_str(errbuf, "col: write error\n")
              return 1i32
            }
          }
          let rlen: usize = run_end - i
          let slot: usize = (store_l as usize) & ring_mask
          // Super-fast direct append into Tier-1 dense slot when clean
          if cur_set == 0u8 && cur_col >= 0i64 && (cur_col as usize) + rlen <= FAST_SLOT_CAP
             && slot < slot_mode.len() && slot < slot_len.len() && slot < slot_max_col.len()
             && slot < slot_needs_sort.len() {
            let mode: u8 = slot_mode[slot]
            let cu: usize = cur_col as usize
            let base: usize = slot * FAST_SLOT_CAP
            if base <= fast_pool.len() && FAST_SLOT_CAP <= fast_pool.len() - base {
              if mode == 0u8 || (mode == 1u8 && cu >= (slot_len[slot] as usize)) {
                let prev_len: usize = if mode == 0u8 { 0usize } else { slot_len[slot] as usize }
                if cu > prev_len {
                  let poff: usize = base + prev_len
                  let pg: usize = cu - prev_len
                  if poff <= fast_pool.len() && pg <= fast_pool.len() - poff {
                    fill_u8(fast_pool, poff, pg, 32u8)
                  }
                }
                let mut j: usize = 0usize
                while j < rlen {
                  let si: usize = i + j
                  let di: usize = base + cu + j
                  if si < in_buf.len() && di < fast_pool.len() {
                    fast_pool[di] = in_buf[si]
                  }
                  j = j + 1usize
                }
                slot_mode[slot] = 1u8
                slot_len[slot] = (cu + rlen) as i32
                slot_max_col[slot] = (cu + rlen - 1usize) as i32
                slot_needs_sort[slot] = 0u8
                cur_col = cur_col + (rlen as i64)
                i = run_end
                continue
              }
            }
          }
          // Fallback: emit run byte-by-byte through put_char
          while i < run_end {
            let ch: u8 = in_buf[i]
            if !put_char(
              store_l, cur_col, ch as u32, cur_set, 1i8, ring_mask, no_bs,
              slot_mode, slot_len, slot_head, slot_tail, slot_max_col, slot_needs_sort,
              fast_pool, e_col, e_ch, e_set, e_w, e_next, state_i
            ) {
              emit_err_str(errbuf, "col: line buffer exhausted\n")
              return 1i32
            }
            cur_col = cur_col + 1i64
            i = i + 1usize
          }
          continue
        }

        // Control / whitespace / non-ASCII bytes
        i = i + 1usize
        if b0 == 32u8 {
          cur_col = cur_col + 1i64
        } else if b0 == 10u8 {
          // LF: +2 half-lines, reset column
          let nl: i64 = state_i[3] + 2i64
          state_i[3] = nl
          if nl > state_i[4] {
            state_i[4] = nl
          }
          cur_col = 0i64
          if nl - state_i[2] > win_limit {
            flush_oldest_lines(
              FLUSH_BATCH_HALF, ring_mask, fine, no_bs, no_compress,
              slot_mode, slot_len, slot_head, slot_tail, slot_max_col, slot_needs_sort,
              fast_pool, e_col, e_ch, e_set, e_w, e_next, sort_a, sort_b,
              out_buf, opos, ok_flag, state_i
            )
            if ok_flag[0] == 0u8 {
              emit_err_str(errbuf, "col: write error\n")
              return 1i32
            }
          }
        } else if b0 == 9u8 {
          // TAB: advance to next 8-column stop
          cur_col = cur_col + (8i64 - (cur_col & 7i64))
        } else if b0 == 8u8 {
          // BS: move back one column if > 0
          if cur_col > 0i64 {
            cur_col = cur_col - 1i64
          }
        } else if b0 == 13u8 {
          // CR: return to column 0
          cur_col = 0i64
        } else if b0 == 11u8 {
          // VT: RLF (-2 half-lines)
          let nl: i64 = state_i[3] - 2i64
          if nl < state_i[2] {
            if state_i[8] != 0i64 {
              state_i[3] = state_i[2]
              if state_i[9] == 0i64 {
                emit_err_str(errbuf, "col: warning: can't back up past first line\n")
                state_i[9] = 1i64
              }
            } else {
              if state_i[4] - nl < (ring_cap as i64) {
                state_i[3] = nl
              } else {
                state_i[3] = state_i[2]
              }
            }
          } else {
            state_i[3] = nl
          }
        } else if b0 == 14u8 {
          // SO: alternate charset
          cur_set = 1u8
        } else if b0 == 15u8 {
          // SI: normal charset
          cur_set = 0u8
        } else if b0 == 27u8 {
          // ESC: interpret next byte
          in_esc = true
        } else if b0 == 12u8 {
          // FF: ignored even with -p (matches Apple /usr/bin/col)
        } else if b0 >= 0x80u8 && utf8_mode {
          // UTF-8 multi-byte lead byte (RFC 3629 strict)
          if b0 >= 0xC2u8 && b0 <= 0xDFu8 {
            if utf8_buf.len() >= 4usize {
              utf8_buf[0] = b0
            }
            utf8_len = 1usize
            utf8_need = 2usize
          } else if b0 >= 0xE0u8 && b0 <= 0xEFu8 {
            if utf8_buf.len() >= 4usize {
              utf8_buf[0] = b0
            }
            utf8_len = 1usize
            utf8_need = 3usize
          } else if b0 >= 0xF0u8 && b0 <= 0xF4u8 {
            if utf8_buf.len() >= 4usize {
              utf8_buf[0] = b0
            }
            utf8_len = 1usize
            utf8_need = 4usize
          } else {
            emit_err_str(errbuf, "col: Illegal byte sequence\n")
            return 1i32
          }
        } else if pass_unknown {
          // -p: pass non-printable ASCII control byte through with wcwidth (0 for NUL, -1 otherwise)
          let cur_l: i64 = state_i[3]
          let mut store_l: i64 = if fine { cur_l } else { cur_l + (cur_l & 1i64) }
          if store_l > state_i[4] {
            state_i[4] = store_l
          }
          if store_l < state_i[2] {
            if state_i[8] == 0i64 && state_i[4] - store_l < (ring_cap as i64) {
              state_i[2] = store_l
            } else {
              store_l = state_i[2]
            }
          }
          if store_l - state_i[2] > win_limit {
            flush_oldest_lines(
              FLUSH_BATCH_HALF, ring_mask, fine, no_bs, no_compress,
              slot_mode, slot_len, slot_head, slot_tail, slot_max_col, slot_needs_sort,
              fast_pool, e_col, e_ch, e_set, e_w, e_next, sort_a, sort_b,
              out_buf, opos, ok_flag, state_i
            )
            if ok_flag[0] == 0u8 {
              emit_err_str(errbuf, "col: write error\n")
              return 1i32
            }
          }
          let pw: i8 = if b0 == 0u8 { 0i8 } else { -1i8 }
          let raw_ch: u32 = 0x80000000u32 | (b0 as u32)
          if !put_char(
            store_l, cur_col, raw_ch, cur_set, pw, ring_mask, no_bs,
            slot_mode, slot_len, slot_head, slot_tail, slot_max_col, slot_needs_sort,
            fast_pool, e_col, e_ch, e_set, e_w, e_next, state_i
          ) {
            emit_err_str(errbuf, "col: line buffer exhausted\n")
            return 1i32
          }
        }
      }
    }

    // Flush all remaining buffered lines from base_line through max_line
    let end_flush: i64 = state_i[4]
    let mut ln: i64 = state_i[2]
    while ln <= end_flush {
      flush_slot(
        ln, ring_mask, fine, no_bs, no_compress,
        slot_mode, slot_len, slot_head, slot_tail, slot_max_col, slot_needs_sort,
        fast_pool, e_col, e_ch, e_set, e_w, e_next, sort_a, sort_b,
        out_buf, opos, ok_flag, state_i
      )
      ln = ln + 1i64
    }

    // Always restore normal character set (SI) before trailing EOF newlines
    if state_i[6] != 0i64 {
      out_put(out_buf, opos, ok_flag, 15u8)
      state_i[6] = 0i64
    }

    // Exact Apple/FreeBSD EOF trailing newline / half-line feed emission
    let printed_any: bool = state_i[7] != 0i64
    let max_l: i64 = state_i[4]
    let base_l: i64 = state_i[2]
    let out_l: i64 = state_i[5]

    if !printed_any {
      let n_nl: i64 = if max_l <= base_l { 1i64 } else { (max_l - base_l + 1i64) / 2i64 }
      emit_blanks(out_buf, opos, ok_flag, n_nl * 2i64)
    } else if !fine || (out_l & 1i64) == 0i64 {
      let rem: i64 = max_l - out_l
      let n_nl: i64 = if rem <= 2i64 { 1i64 } else { (rem + 1i64) / 2i64 }
      emit_blanks(out_buf, opos, ok_flag, n_nl * 2i64)
    } else {
      let rem: i64 = max_l - out_l
      if rem <= 1i64 {
        out_put(out_buf, opos, ok_flag, 27u8)
        out_put(out_buf, opos, ok_flag, 57u8)
        out_put(out_buf, opos, ok_flag, 13u8)
      } else {
        let n_nl: i64 = rem / 2i64
        emit_blanks(out_buf, opos, ok_flag, n_nl * 2i64)
        out_put(out_buf, opos, ok_flag, 27u8)
        out_put(out_buf, opos, ok_flag, 57u8)
      }
    }

    out_flush(out_buf, opos, ok_flag)
    if ok_flag[0] == 0u8 {
      emit_err_str(errbuf, "col: write error\n")
      return 1i32
    }
    return 0i32
  }
}

// ---------- Entry point ----------

fn main() -> i32 {
  region r {
    let mut arg = alloc<u8>(MAX_ARG) in r
    let mut errbuf = alloc<u8>(4608usize) in r
    let mut lval_box = alloc<i64>(1usize) in r
    let mut in_buf = alloc<u8>(IO_CAP) in r
    let mut out_buf = alloc<u8>(IO_CAP) in r

    if arg.len() < MAX_ARG || errbuf.len() < 4608usize || lval_box.len() < 1usize
       || in_buf.len() < IO_CAP || out_buf.len() < IO_CAP {
      return 1i32
    }

    let mut no_bs: bool = false
    let mut fine: bool = false
    let mut pass_unknown: bool = false
    let mut no_compress: bool = false
    let mut user_lines: i64 = DEFAULT_LINES

    let argc: i64 = cli_arg_count()
    let mut idx: i64 = 1i64
    while idx < argc {
      let an: i64 = cli_arg_bytes(idx as usize, arg)
      if an < 0i64 || an >= (MAX_ARG as i64) {
        emit_err_str(errbuf, "col: argument too long\n")
        return 1i32
      }
      let len: usize = an as usize
      if len == 0usize {
        emit_err_str(errbuf, "usage: col [-bfhpx] [-l nline]\n")
        return 1i32
      }
      if arg[0] != 45u8 || len == 1usize {
        emit_err_str(errbuf, "usage: col [-bfhpx] [-l nline]\n")
        return 1i32
      }
      if len == 2usize && arg[1] == 45u8 {
        // "--" end of options: any following operand is unexpected for col
        if idx + 1i64 < argc {
          emit_err_str(errbuf, "usage: col [-bfhpx] [-l nline]\n")
          return 1i32
        }
        break
      }
      if len <= arg.len() {
        if str_eq_bytes(arg, len, "--help") {
          if !emit_help(out_buf) {
            return 1i32
          }
          return 0i32
        }
      }
      // Parse short flags (including bundled flags and attached -l<num>)
      let mut j: usize = 1usize
      while j < len {
        let ch: u8 = arg[j]
        if ch == 98u8 {
          no_bs = true
          j = j + 1usize
        } else if ch == 102u8 {
          fine = true
          j = j + 1usize
        } else if ch == 104u8 {
          no_compress = false
          j = j + 1usize
        } else if ch == 112u8 {
          pass_unknown = true
          j = j + 1usize
        } else if ch == 120u8 {
          no_compress = true
          j = j + 1usize
        } else if ch == 108u8 {
          let mut st: i32 = 0i32
          if j + 1usize < len {
            let voff: usize = j + 1usize
            let vlen: usize = len - voff
            if voff <= arg.len() && vlen <= arg.len() - voff {
              st = parse_l_value(arg, voff, vlen, lval_box)
              if st == 1i32 {
                emit_bad_l_arg(errbuf, "invalid", arg, voff, vlen)
                return 1i32
              } else if st == 2i32 {
                emit_bad_l_arg(errbuf, "too small", arg, voff, vlen)
                return 1i32
              } else if st == 3i32 {
                emit_bad_l_arg(errbuf, "too large", arg, voff, vlen)
                return 1i32
              }
            } else {
              emit_err_str(errbuf, "col: bad -l argument\n")
              return 1i32
            }
          } else {
            if idx + 1i64 >= argc {
              emit_missing_arg(errbuf, 108u8)
              return 1i32
            }
            idx = idx + 1i64
            let vn: i64 = cli_arg_bytes(idx as usize, arg)
            if vn < 0i64 || vn >= (MAX_ARG as i64) {
              emit_err_str(errbuf, "col: bad -l argument\n")
              return 1i32
            }
            let vlen: usize = vn as usize
            if vlen <= arg.len() {
              st = parse_l_value(arg, 0usize, vlen, lval_box)
              if st == 1i32 {
                emit_bad_l_arg(errbuf, "invalid", arg, 0usize, vlen)
                return 1i32
              } else if st == 2i32 {
                emit_bad_l_arg(errbuf, "too small", arg, 0usize, vlen)
                return 1i32
              } else if st == 3i32 {
                emit_bad_l_arg(errbuf, "too large", arg, 0usize, vlen)
                return 1i32
              }
            } else {
              emit_err_str(errbuf, "col: bad -l argument\n")
              return 1i32
            }
          }
          user_lines = lval_box[0]
          break
        } else {
          emit_illegal_opt(errbuf, ch)
          return 1i32
        }
      }
      idx = idx + 1i64
    }

    return run_col(no_bs, fine, pass_unknown, no_compress, user_lines, errbuf, in_buf, out_buf)
  }
}
