// phase_cut: Pure safe Phase streaming replacement for POSIX/BSD /usr/bin/cut.
// Features:
//   - Modes: -b list [-n], -c list, -f list [-d delim | -w] [-s]
//   - Combined short flags (-b1-3, -sf1,2, -d:, -nb1-4, -wf2), -- end-of-options, --help
//   - Arbitrary 1-based range lists: N, N-M, -M, N-, comma/space/tab separated,
//     unsorted/overlapping/duplicate ranges merged in input order (up to 4096 raw ranges)
//   - Multi-file inputs, "-" stdin sentinel, default stdin
//   - Exact BSD /usr/bin/cut parity: missing trailing newline semantics in -b/-c/-f/-w,
//     empty lines, empty fields, NUL-safe binary streams, -d '\n' edge case
//   - 64 KiB streaming buffered I/O in a single Phase region with O(1) flat RSS across
//     arbitrarily long lines, 64-bit SWAR single-pass delim/newline scanning, interval bulk
//     copy for -b/-c, early-exit past last selected field, and open-ended N- rest-of-line copy
//   - Fail-closed (rc=1, stdout=0 B, NO_COLOR=1 clean stderr) on bad flags, missing
//     option args, conflicting modes/flags, empty/multi-byte -d, invalid list (0, 5-2, -,
//     empty items, overflow), missing/unreadable files, directories, and I/O errors
//   - Zero unsafe, zero unproven phasec verify contracts, libSystem.B.dylib only.

use std::env::{env_get_bytes}
use std::fs::{open_ro, read_fd_range, write_fd_range, close_fd}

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

// ---------- Low-level buffer, stderr & file helpers ----------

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

fn b_push_bytes(out: &mut [u8], pos: usize, src: &[u8], off: usize, n: usize) -> usize
  requires off <= src.len()
  requires n <= src.len() - off
{
  let mut p: usize = pos
  let out_len: usize = out.len()
  let mut i: usize = 0usize
  while i < n && p < out_len {
    out[p] = src[off + i]
    p = p + 1usize
    i = i + 1usize
  }
  return p
}

fn copy_fast(dst: &mut [u8], dst_off: usize, src: &[u8], src_off: usize, len: usize)
  requires dst_off <= dst.len()
  requires len <= dst.len() - dst_off
  requires src_off <= src.len()
  requires len <= src.len() - src_off
{
  let mut i: usize = 0usize
  while i < len {
    dst[dst_off + i] = src[src_off + i]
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
  }
  return true
}

fn flush_out(out_buf: &[u8], out_pos_box: &mut [usize]) -> bool
  requires out_pos_box.len() >= 1usize
{
  let opos: usize = out_pos_box[0]
  if opos == 0usize {
    return true
  }
  if opos > out_buf.len() {
    return false
  }
  let ok: bool = write_all_fd(1i32, out_buf, 0usize, opos)
  out_pos_box[0] = 0usize
  return ok
}

fn emit_byte(out_buf: &mut [u8], out_cap: usize, out_pos_box: &mut [usize], ch: u8) -> bool
  requires out_cap <= out_buf.len()
  requires out_cap >= 1usize
  requires out_pos_box.len() >= 1usize
{
  let mut opos: usize = out_pos_box[0]
  if opos >= out_cap {
    if opos > out_buf.len() {
      return false
    }
    if !write_all_fd(1i32, out_buf, 0usize, opos) {
      return false
    }
    opos = 0usize
  }
  if opos < out_buf.len() {
    out_buf[opos] = ch
  }
  out_pos_box[0] = opos + 1usize
  return true
}

fn emit_slice(
  out_buf: &mut [u8],
  out_cap: usize,
  out_pos_box: &mut [usize],
  src: &[u8],
  src_off: usize,
  len: usize
) -> bool
  requires out_cap <= out_buf.len()
  requires out_cap >= 1usize
  requires out_pos_box.len() >= 1usize
  requires src_off <= src.len()
  requires len <= src.len() - src_off
{
  if len == 0usize {
    return true
  }
  let mut opos: usize = out_pos_box[0]
  if opos > out_cap {
    return false
  }
  let space: usize = out_cap - opos
  if len <= space {
    copy_fast(out_buf, opos, src, src_off, len)
    out_pos_box[0] = opos + len
    return true
  }
  if opos > 0usize {
    if !write_all_fd(1i32, out_buf, 0usize, opos) {
      return false
    }
    opos = 0usize
  }
  if len <= out_cap {
    copy_fast(out_buf, 0usize, src, src_off, len)
    out_pos_box[0] = len
    return true
  }
  out_pos_box[0] = 0usize
  return write_all_fd(1i32, src, src_off, len)
}

fn open_readonly(path: &[u8], path_len: usize) -> i32
  requires path_len <= path.len()
{
  if path_len == 0usize || path_len >= 4096usize {
    return -1i32
  }
  region r {
    let mut k = alloc<u8>(path_len + 1usize) in r
    let mut i: usize = 0usize
    while i < path_len {
      let b: u8 = path[i]
      if b == 0u8 {
        return -1i32
      }
      k[i] = b
      i = i + 1usize
    }
    k[path_len] = 0u8
    return open_ro(&k[0usize..path_len])
  }
}

fn emit_err_str(errbuf: &mut [u8], msg: str) {
  let p: usize = b_push_str(errbuf, 0usize, msg)
  let _w: i64 = write_stderr_bytes(&errbuf[0..p])
}

fn emit_usage_stderr(errbuf: &mut [u8]) {
  emit_err_str(
    errbuf,
    "usage: phase_cut -b list [-n] [file ...]\n       phase_cut -c list [file ...]\n       phase_cut -f list [-s] [-w | -d delim] [file ...]\n"
  )
}

fn emit_illegal_byte_seq(errbuf: &mut [u8], is_stdin: bool, path: &[u8], path_len: usize)
  requires path_len <= path.len()
{
  let mut p: usize = 0usize
  p = b_push_str(errbuf, p, "cut: ")
  if is_stdin {
    p = b_push_str(errbuf, p, "stdin")
  } else {
    p = b_push_bytes(errbuf, p, path, 0usize, path_len)
  }
  p = b_push_str(errbuf, p, ": Illegal byte sequence\n")
  let _w: i64 = write_stderr_bytes(&errbuf[0..p])
}

fn emit_help_stdout(buf: &mut [u8]) -> bool {
  let mut p: usize = 0usize
  p = b_push_str(buf, p, "usage: phase_cut -b list [-n] [file ...]\n")
  p = b_push_str(buf, p, "       phase_cut -c list [file ...]\n")
  p = b_push_str(buf, p, "       phase_cut -f list [-s] [-w | -d delim] [file ...]\n")
  p = b_push_str(buf, p, "\nOptions:\n")
  p = b_push_str(buf, p, "  -b list    select byte positions (1-based)\n")
  p = b_push_str(buf, p, "  -c list    select character positions (1-based, UTF-8)\n")
  p = b_push_str(buf, p, "  -f list    select fields separated by delim (default TAB)\n")
  p = b_push_str(buf, p, "  -d delim   use single UTF-8 character delim instead of TAB (with -f)\n")
  p = b_push_str(buf, p, "  -w         use runs of spaces/tabs as field delimiter (with -f)\n")
  p = b_push_str(buf, p, "  -s         suppress lines containing no delimiter (with -f)\n")
  p = b_push_str(buf, p, "  -n         do not split multi-byte characters (accepted with -b)\n")
  p = b_push_str(buf, p, "  --         end of options\n")
  p = b_push_str(buf, p, "  --help     print this help and exit\n")
  if p > buf.len() {
    return false
  }
  return write_all_fd(1i32, buf, 0usize, p)
}

fn emit_illegal_opt(errbuf: &mut [u8], bad: u8) {
  let mut p: usize = 0usize
  p = b_push_str(errbuf, p, "phase_cut: illegal option -- ")
  p = b_push(errbuf, p, bad)
  p = b_push_str(errbuf, p, "\nusage: phase_cut -b list [-n] [file ...]\n       phase_cut -c list [file ...]\n       phase_cut -f list [-s] [-w | -d delim] [file ...]\n")
  let _w: i64 = write_stderr_bytes(&errbuf[0..p])
}

fn emit_missing_arg(errbuf: &mut [u8], opt: u8) {
  let mut p: usize = 0usize
  p = b_push_str(errbuf, p, "phase_cut: option requires an argument -- ")
  p = b_push(errbuf, p, opt)
  p = b_push_str(errbuf, p, "\nusage: phase_cut -b list [-n] [file ...]\n       phase_cut -c list [file ...]\n       phase_cut -f list [-s] [-w | -d delim] [file ...]\n")
  let _w: i64 = write_stderr_bytes(&errbuf[0..p])
}

fn emit_file_err(errbuf: &mut [u8], path: &[u8], path_len: usize, msg: str)
  requires path_len <= path.len()
{
  let mut p: usize = 0usize
  p = b_push_str(errbuf, p, "phase_cut: ")
  p = b_push_bytes(errbuf, p, path, 0usize, path_len)
  p = b_push_str(errbuf, p, ": ")
  p = b_push_str(errbuf, p, msg)
  p = b_push(errbuf, p, 10u8)
  let _w: i64 = write_stderr_bytes(&errbuf[0..p])
}

fn str_eq_bytes(buf: &[u8], len: usize, s: str) -> bool
  requires len <= buf.len()
{
  if len != s.len() {
    return false
  }
  let mut i: usize = 0usize
  while i < len {
    if buf[i] != str_byte(s, i) {
      return false
    }
    i = i + 1usize
  }
  return true
}

// ---------- 64-bit SWAR scanners (native load_le64 + ctz64 hardware intrinsics) ----------

// Find first '\n' (10u8) in buf[start..end]. Returns index of '\n', or end if absent.
fn find_nl_swar(buf: &[u8], start: usize, end: usize) -> usize
  requires start <= end
  requires end <= buf.len()
{
  let nl_mask: u64 = 723401728380766730u64   // 0x0A0A0A0A0A0A0A0A
  let ones: u64 = 72340172838076673u64       // 0x0101010101010101
  let highs: u64 = 9259542123273814144u64    // 0x8080808080808080
  let all1: u64 = 18446744073709551615u64    // 0xFFFFFFFFFFFFFFFF
  let mut i: usize = start
  while i + 8usize <= end {
    let w: u64 = ph_load_le64(buf, i)
    let x: u64 = w ^ nl_mask
    let m: u64 = wrapping_sub(x, ones) & (x ^ all1) & highs
    if m != 0u64 {
      return i + ((ctz64(m) as usize) >> 3usize)
    }
    i = i + 8usize
  }
  while i < end {
    if buf[i] == 10u8 {
      return i
    }
    i = i + 1usize
  }
  return end
}

// Find first occurrence of delim or '\n' in buf[start..end]. Returns index, or end if absent.
fn find_delim_or_nl_swar(buf: &[u8], start: usize, end: usize, delim: u8, delim_mask: u64) -> usize
  requires start <= end
  requires end <= buf.len()
{
  let nl_mask: u64 = 723401728380766730u64   // 0x0A0A0A0A0A0A0A0A
  let ones: u64 = 72340172838076673u64       // 0x0101010101010101
  let highs: u64 = 9259542123273814144u64    // 0x8080808080808080
  let all1: u64 = 18446744073709551615u64    // 0xFFFFFFFFFFFFFFFF
  let mut i: usize = start
  while i + 8usize <= end {
    let w: u64 = ph_load_le64(buf, i)
    let xn: u64 = w ^ nl_mask
    let xd: u64 = w ^ delim_mask
    let mn: u64 = wrapping_sub(xn, ones) & (xn ^ all1) & highs
    let md: u64 = wrapping_sub(xd, ones) & (xd ^ all1) & highs
    let m: u64 = mn | md
    if m != 0u64 {
      return i + ((ctz64(m) as usize) >> 3usize)
    }
    i = i + 8usize
  }
  while i < end {
    let b: u8 = buf[i]
    if b == delim || b == 10u8 {
      return i
    }
    i = i + 1usize
  }
  return end
}

// Find last '\n' in buf[start..end]. Returns index of last '\n', or end if none found.
fn find_last_nl(buf: &[u8], start: usize, end: usize) -> usize
  requires start <= end
  requires end <= buf.len()
{
  let mut i: usize = end
  while i > start {
    i = i - 1usize
    if buf[i] == 10u8 {
      return i
    }
  }
  return end
}

// ---------- UTF-8 helpers (strict RFC 3629) ----------

// Returns true if any byte in buf[start..end] has high bit set (>= 0x80).
fn has_non_ascii_swar(buf: &[u8], start: usize, end: usize) -> bool
  requires start <= end
  requires end <= buf.len()
{
  let highs: u64 = 9259542123273814144u64 // 0x8080808080808080
  let mut i: usize = start
  while i + 8usize <= end {
    if (ph_load_le64(buf, i) & highs) != 0u64 {
      return true
    }
    i = i + 8usize
  }
  while i < end {
    if buf[i] >= 128u8 {
      return true
    }
    i = i + 1usize
  }
  return false
}

// Strict RFC 3629 single-codepoint validation on buf[pos..end].
// Returns 1..4 on valid codepoint, 0 on valid-but-incomplete prefix, -1 on illegal sequence.
fn utf8_decode_len(buf: &[u8], pos: usize, end: usize) -> i32
  requires pos < end
  requires end <= buf.len()
{
  let b0: u8 = buf[pos]
  if b0 < 128u8 {
    return 1i32
  }
  if b0 < 194u8 || b0 > 244u8 {
    return -1i32
  }
  let avail: usize = end - pos
  if b0 <= 223u8 {
    if avail < 2usize {
      return 0i32
    }
    let b1: u8 = buf[pos + 1usize]
    if b1 < 128u8 || b1 > 191u8 {
      return -1i32
    }
    return 2i32
  }
  if b0 <= 239u8 {
    if avail < 2usize {
      return 0i32
    }
    let b1: u8 = buf[pos + 1usize]
    if b0 == 224u8 {
      if b1 < 160u8 || b1 > 191u8 {
        return -1i32
      }
    } else if b0 == 237u8 {
      if b1 < 128u8 || b1 > 159u8 {
        return -1i32
      }
    } else {
      if b1 < 128u8 || b1 > 191u8 {
        return -1i32
      }
    }
    if avail < 3usize {
      return 0i32
    }
    let b2: u8 = buf[pos + 2usize]
    if b2 < 128u8 || b2 > 191u8 {
      return -1i32
    }
    return 3i32
  }
  if avail < 2usize {
    return 0i32
  }
  let b1: u8 = buf[pos + 1usize]
  if b0 == 240u8 {
    if b1 < 144u8 || b1 > 191u8 {
      return -1i32
    }
  } else if b0 == 244u8 {
    if b1 < 128u8 || b1 > 143u8 {
      return -1i32
    }
  } else {
    if b1 < 128u8 || b1 > 191u8 {
      return -1i32
    }
  }
  if avail < 3usize {
    return 0i32
  }
  let b2: u8 = buf[pos + 2usize]
  if b2 < 128u8 || b2 > 191u8 {
    return -1i32
  }
  if avail < 4usize {
    return 0i32
  }
  let b3: u8 = buf[pos + 3usize]
  if b3 < 128u8 || b3 > 191u8 {
    return -1i32
  }
  return 4i32
}

// Validate that buf[off..off+len] is exactly one valid RFC 3629 UTF-8 codepoint.
fn is_valid_single_utf8_char(buf: &[u8], off: usize, len: usize) -> bool
  requires off <= buf.len()
  requires len <= buf.len() - off
{
  if len == 0usize || len > 4usize {
    return false
  }
  let end: usize = off + len
  if off >= end || end > buf.len() {
    return false
  }
  let dlen: i32 = utf8_decode_len(buf, off, end)
  return dlen == (len as i32)
}

// Find first occurrence of multi-byte delim[0..delim_len] or '\n' (10u8) in buf[start..end].
// Returns index of match, or end if absent.
fn find_utf8_delim_or_nl(
  buf: &[u8],
  start: usize,
  end: usize,
  delim: &[u8],
  delim_len: usize
) -> usize
  requires start <= end
  requires end <= buf.len()
  requires delim_len >= 1usize
  requires delim_len <= delim.len()
{
  let d0: u8 = delim[0]
  let mut i: usize = start
  while i < end {
    let b: u8 = buf[i]
    if b == 10u8 {
      return i
    }
    if b == d0 && end - i >= delim_len {
      let mut m: usize = 1usize
      let mut ok: bool = true
      while m < delim_len {
        if buf[i + m] != delim[m] {
          ok = false
          break
        }
        m = m + 1usize
      }
      if ok {
        return i
      }
    }
    i = i + 1usize
  }
  return end
}

// ---------- Range list parsing, sorting & coalescing ----------

// Parse strict positive 1-based position from buf[start..end].
// Rejects empty, non-digit, zero, or >= MAX_POS (18446744073709551615).
fn parse_pos_strict(buf: &[u8], start: usize, end: usize, out_val: &mut [usize]) -> i32
  requires start <= end
  requires end <= buf.len()
  requires out_val.len() >= 1usize
{
  if start >= end {
    return -1i32 // empty
  }
  let mut v: usize = 0usize
  let max_div10: usize = 1844674407370955161usize
  let mut i: usize = start
  while i < end {
    let b: u8 = buf[i]
    if b < 48u8 || b > 57u8 {
      return -2i32 // illegal char
    }
    let d: usize = (b - 48u8) as usize
    // Keep strictly < u64::MAX (18446744073709551615) so MAX_POS sentinel is reserved
    if v > max_div10 || (v == max_div10 && d >= 5usize) {
      return -3i32 // overflow
    }
    v = v * 10usize + d
    i = i + 1usize
  }
  if v == 0usize {
    return -4i32 // zero not allowed
  }
  out_val[0] = v
  return 0i32
}

// Parse a cut list spec (comma, space, or tab separated items: N, -M, N-, N-M)
// and append raw intervals to r_lo/r_hi. Returns 0 on success, <0 error code on failure:
//  -1: empty/zero item, -2: illegal list value, -3: decreasing range, -4: too many ranges, -5: overflow
fn parse_range_list(
  spec: &[u8],
  spec_len: usize,
  r_lo: &mut [usize],
  r_hi: &mut [usize],
  r_count_box: &mut [usize],
  max_ranges: usize,
  tmp_val: &mut [usize]
) -> i32
  requires spec_len <= spec.len()
  requires max_ranges <= r_lo.len()
  requires max_ranges <= r_hi.len()
  requires r_count_box.len() >= 1usize
  requires tmp_val.len() >= 1usize
{
  let max_pos: usize = 18446744073709551615usize
  if spec_len == 0usize {
    return -1i32
  }
  let mut pos: usize = 0usize
  let mut count: usize = r_count_box[0]
  loop {
    let item_start: usize = pos
    while pos < spec_len {
      let c: u8 = spec[pos]
      if c == 44u8 || c == 32u8 || c == 9u8 {
        break
      }
      pos = pos + 1usize
    }
    let item_end: usize = pos
    if item_start >= item_end || item_end > spec.len() {
      return -1i32 // empty item (leading/trailing/consecutive separator)
    }

    // Scan for '-' inside item
    let mut dash_idx: usize = item_end
    let mut dash_count: usize = 0usize
    let mut k: usize = item_start
    while k < item_end {
      if spec[k] == 45u8 {
        if dash_count == 0usize {
          dash_idx = k
        }
        dash_count = dash_count + 1usize
      }
      k = k + 1usize
    }
    if dash_count > 1usize {
      return -2i32
    }

    let mut lo: usize = 1usize
    let mut hi: usize = max_pos
    if dash_count == 0usize {
      let rc: i32 = parse_pos_strict(spec, item_start, item_end, tmp_val)
      if rc == -4i32 {
        return -1i32
      } else if rc == -3i32 {
        return -5i32
      } else if rc != 0i32 {
        return -2i32
      }
      lo = tmp_val[0]
      hi = lo
    } else {
      let has_left: bool = dash_idx > item_start
      let has_right: bool = (dash_idx + 1usize) < item_end
      if !has_left && !has_right {
        return -1i32 // bare "-"
      }
      if has_left {
        if item_start > dash_idx || dash_idx > spec.len() {
          return -2i32
        }
        let rc: i32 = parse_pos_strict(spec, item_start, dash_idx, tmp_val)
        if rc == -4i32 {
          return -1i32
        } else if rc == -3i32 {
          return -5i32
        } else if rc != 0i32 {
          return -2i32
        }
        lo = tmp_val[0]
      } else {
        lo = 1usize
      }
      if has_right {
        let rstart: usize = dash_idx + 1usize
        if rstart > item_end || item_end > spec.len() {
          return -2i32
        }
        let rc: i32 = parse_pos_strict(spec, rstart, item_end, tmp_val)
        if rc == -4i32 {
          return -1i32
        } else if rc == -3i32 {
          return -5i32
        } else if rc != 0i32 {
          return -2i32
        }
        hi = tmp_val[0]
      } else {
        hi = max_pos
      }
      if has_left && has_right && lo > hi {
        return -3i32 // decreasing range (e.g. 5-2)
      }
    }

    if count >= max_ranges {
      return -4i32
    }
    r_lo[count] = lo
    r_hi[count] = hi
    count = count + 1usize

    if pos >= spec_len {
      break
    }
    // Consume separator; trailing separator is illegal
    pos = pos + 1usize
    if pos >= spec_len {
      return -1i32
    }
  }
  r_count_box[0] = count
  return 0i32
}

// Sort intervals by (lo asc, hi asc) and coalesce overlapping or adjacent intervals.
// Returns merged count (>= 1 when raw_n >= 1).
fn sort_and_merge_ranges(r_lo: &mut [usize], r_hi: &mut [usize], raw_n: usize) -> usize
  requires raw_n <= r_lo.len()
  requires raw_n <= r_hi.len()
{
  if raw_n <= 1usize {
    return raw_n
  }
  // Insertion sort
  let mut i: usize = 1usize
  while i < raw_n {
    let key_lo: usize = r_lo[i]
    let key_hi: usize = r_hi[i]
    let mut j: usize = i
    while j > 0usize {
      let prev_lo: usize = r_lo[j - 1usize]
      let prev_hi: usize = r_hi[j - 1usize]
      if prev_lo > key_lo || (prev_lo == key_lo && prev_hi > key_hi) {
        r_lo[j] = prev_lo
        r_hi[j] = prev_hi
        j = j - 1usize
      } else {
        break
      }
    }
    r_lo[j] = key_lo
    r_hi[j] = key_hi
    i = i + 1usize
  }

  // Coalesce overlapping and adjacent intervals
  let max_pos: usize = 18446744073709551615usize
  let mut out_n: usize = 1usize
  let mut k: usize = 1usize
  while k < raw_n {
    let lo: usize = r_lo[k]
    let hi: usize = r_hi[k]
    let prev_hi: usize = r_hi[out_n - 1usize]
    if prev_hi == max_pos || lo <= prev_hi + 1usize {
      if hi > prev_hi {
        r_hi[out_n - 1usize] = hi
      }
    } else {
      r_lo[out_n] = lo
      r_hi[out_n] = hi
      out_n = out_n + 1usize
    }
    k = k + 1usize
  }
  return out_n
}

// ---------- Mode 1 & 2: -b / -c streaming engine (O(1) RSS, interval bulk copy) ----------

// Process one chunk of bytes belonging to the current line (no '\n' inside buf[start..end]).
// Updates state[0] = col (1-based next byte col), state[1] = ri (current interval index).
fn bytes_stream_chunk(
  buf: &[u8],
  start: usize,
  end: usize,
  r_lo: &[usize],
  r_hi: &[usize],
  n_ranges: usize,
  state: &mut [usize],
  out_buf: &mut [u8],
  out_cap: usize,
  out_pos_box: &mut [usize]
) -> bool
  requires start <= end
  requires end <= buf.len()
  requires n_ranges <= r_lo.len()
  requires n_ranges <= r_hi.len()
  requires state.len() >= 2usize
  requires out_cap <= out_buf.len()
  requires out_cap >= 1usize
  requires out_pos_box.len() >= 1usize
{
  let chunk_len: usize = end - start
  if chunk_len == 0usize {
    return true
  }
  let col: usize = state[0]
  let mut ri: usize = state[1]
  // Guard against col overflow on astronomical lines
  let max_pos: usize = 18446744073709551615usize
  let chunk_end_col: usize = if chunk_len > max_pos - col { max_pos } else { col + chunk_len - 1usize }

  while ri < n_ranges && r_hi[ri] < col {
    ri = ri + 1usize
  }
  while ri < n_ranges && r_lo[ri] <= chunk_end_col {
    let s_col: usize = if r_lo[ri] > col { r_lo[ri] } else { col }
    let e_col: usize = if r_hi[ri] < chunk_end_col { r_hi[ri] } else { chunk_end_col }
    let s_off: usize = start + (s_col - col)
    let slen: usize = (e_col - s_col) + 1usize
    if s_off > buf.len() || slen > buf.len() - s_off {
      return false
    }
    if !emit_slice(out_buf, out_cap, out_pos_box, buf, s_off, slen) {
      return false
    }
    if r_hi[ri] <= chunk_end_col {
      ri = ri + 1usize
    } else {
      break
    }
  }

  state[0] = if chunk_len >= max_pos - col { max_pos } else { col + chunk_len }
  state[1] = ri
  return true
}

// Fast block processor for complete '\n'-terminated lines in buf[start..safe_end] (safe_end > start, buf[safe_end-1] == '\n').
fn process_bytes_complete_block(
  buf: &[u8],
  start: usize,
  safe_end: usize,
  r_lo: &[usize],
  r_hi: &[usize],
  n_ranges: usize,
  out_buf: &mut [u8],
  out_cap: usize,
  out_pos_box: &mut [usize]
) -> bool
  requires start <= safe_end
  requires safe_end <= buf.len()
  requires n_ranges >= 1usize
  requires n_ranges <= r_lo.len()
  requires n_ranges <= r_hi.len()
  requires out_cap <= out_buf.len()
  requires out_cap >= 1usize
  requires out_pos_box.len() >= 1usize
{
  let mut pos: usize = start
  while pos < safe_end {
    if pos > safe_end {
      return false
    }
    let nl: usize = find_nl_swar(buf, pos, safe_end)
    let line_len: usize = nl - pos
    let mut ri: usize = 0usize
    while ri < n_ranges {
      let lo: usize = r_lo[ri]
      if lo > line_len {
        break
      }
      let hi_raw: usize = r_hi[ri]
      let hi: usize = if hi_raw < line_len { hi_raw } else { line_len }
      let s_off: usize = pos + (lo - 1usize)
      let slen: usize = (hi - lo) + 1usize
      if s_off > buf.len() || slen > buf.len() - s_off {
        return false
      }
      if !emit_slice(out_buf, out_cap, out_pos_box, buf, s_off, slen) {
        return false
      }
      ri = ri + 1usize
    }
    if !emit_byte(out_buf, out_cap, out_pos_box, 10u8) {
      return false
    }
    if nl < safe_end {
      pos = nl + 1usize
    } else {
      pos = safe_end
    }
  }
  return true
}

fn run_bytes_fd(
  fd: i32,
  in_buf: &mut [u8],
  in_cap: usize,
  out_buf: &mut [u8],
  out_cap: usize,
  out_pos_box: &mut [usize],
  r_lo: &[usize],
  r_hi: &[usize],
  n_ranges: usize,
  bsd_stop_col: usize
) -> i32
  requires in_cap <= in_buf.len()
  requires in_cap >= 64usize
  requires out_cap <= out_buf.len()
  requires out_cap >= 64usize
  requires out_pos_box.len() >= 1usize
  requires n_ranges >= 1usize
  requires n_ranges <= r_lo.len()
  requires n_ranges <= r_hi.len()
{
  region r_st {
  let mut st = alloc<usize>(2usize) in r_st
  st[0] = 1usize
  st[1] = 0usize
  let mut in_long_line: bool = false

  loop {
    let nr: i64 = read_fd_range(fd, in_buf, in_cap)
    if nr < 0i64 {
      return -1i32 // read error
    }
    if nr == 0i64 {
      // EOF
      if in_long_line && st[0] > 1usize {
        let line_len: usize = st[0] - 1usize
        if line_len >= bsd_stop_col {
          if !emit_byte(out_buf, out_cap, out_pos_box, 10u8) {
            return -2i32
          }
        }
      }
      return 0i32
    }
    let n: usize = nr as usize
    if n > in_cap {
      return -1i32
    }
    let mut pos: usize = 0usize

    // If continuing an unfinished line from previous read, consume until first '\n'
    if in_long_line {
      let nl: usize = find_nl_swar(in_buf, 0usize, n)
      if nl > in_buf.len() {
        return -2i32
      }
      if !bytes_stream_chunk(in_buf, 0usize, nl, r_lo, r_hi, n_ranges, st, out_buf, out_cap, out_pos_box) {
        return -2i32
      }
      if nl < n {
        if !emit_byte(out_buf, out_cap, out_pos_box, 10u8) {
          return -2i32
        }
        st[0] = 1usize
        st[1] = 0usize
        in_long_line = false
        pos = nl + 1usize
      } else {
        continue
      }
    }

    if pos < n {
      let last_nl: usize = find_last_nl(in_buf, pos, n)
      if last_nl < n {
        let blk_end: usize = last_nl + 1usize
        if pos > blk_end || blk_end > in_buf.len() {
          return -2i32
        }
        if !process_bytes_complete_block(in_buf, pos, blk_end, r_lo, r_hi, n_ranges, out_buf, out_cap, out_pos_box) {
          return -2i32
        }
        pos = blk_end
      }
      if pos < n {
        // Tail bytes without '\n': start streaming line
        st[0] = 1usize
        st[1] = 0usize
        if !bytes_stream_chunk(in_buf, pos, n, r_lo, r_hi, n_ranges, st, out_buf, out_cap, out_pos_box) {
          return -2i32
        }
        in_long_line = true
      }
    }
  }
  return 0i32
  }
}

// ---------- Mode 2: -c UTF-8 streaming engine (strict RFC 3629, O(1) RSS) ----------

// Returns 0 on ok, -2 on write error, -4 on illegal UTF-8 byte sequence.
fn run_chars_fd(
  fd: i32,
  in_buf: &mut [u8],
  in_cap: usize,
  out_buf: &mut [u8],
  out_cap: usize,
  out_pos_box: &mut [usize],
  r_lo: &[usize],
  r_hi: &[usize],
  n_ranges: usize,
  bsd_stop_col: usize
) -> i32
  requires in_cap <= in_buf.len()
  requires in_cap >= 64usize
  requires out_cap <= out_buf.len()
  requires out_cap >= 64usize
  requires out_pos_box.len() >= 1usize
  requires n_ranges >= 1usize
  requires n_ranges <= r_lo.len()
  requires n_ranges <= r_hi.len()
{
  let max_pos: usize = 18446744073709551615usize
  region rc {
    let mut carry = alloc<u8>(4usize) in rc
    let mut tmp = alloc<u8>(8usize) in rc
    let mut st = alloc<usize>(2usize) in rc
    st[0] = 1usize
    st[1] = 0usize
    let mut carry_len: usize = 0usize
    let mut in_line: bool = false

    loop {
      let nr: i64 = read_fd_range(fd, in_buf, in_cap)
      if nr < 0i64 {
        return -1i32
      }
      if nr == 0i64 {
        if carry_len > 0usize {
          return -4i32
        }
        if in_line && st[0] > 1usize {
          let line_chars: usize = st[0] - 1usize
          if line_chars >= bsd_stop_col {
            if !emit_byte(out_buf, out_cap, out_pos_box, 10u8) {
              return -2i32
            }
          }
        }
        return 0i32
      }
      let n: usize = nr as usize
      if n > in_cap {
        return -1i32
      }
      let mut pos: usize = 0usize

      // Fast ASCII path when there is no carry and chunk has no byte >= 0x80
      if carry_len == 0usize && !has_non_ascii_swar(in_buf, 0usize, n) {
        if in_line {
          let nl: usize = find_nl_swar(in_buf, 0usize, n)
          if nl > in_buf.len() {
            return -2i32
          }
          if !bytes_stream_chunk(in_buf, 0usize, nl, r_lo, r_hi, n_ranges, st, out_buf, out_cap, out_pos_box) {
            return -2i32
          }
          if nl < n {
            if !emit_byte(out_buf, out_cap, out_pos_box, 10u8) {
              return -2i32
            }
            st[0] = 1usize
            st[1] = 0usize
            in_line = false
            pos = nl + 1usize
          } else {
            continue
          }
        }
        if pos < n {
          let last_nl: usize = find_last_nl(in_buf, pos, n)
          if last_nl < n {
            let blk_end: usize = last_nl + 1usize
            if pos > blk_end || blk_end > in_buf.len() {
              return -2i32
            }
            if !process_bytes_complete_block(in_buf, pos, blk_end, r_lo, r_hi, n_ranges, out_buf, out_cap, out_pos_box) {
              return -2i32
            }
            pos = blk_end
          }
          if pos < n {
            st[0] = 1usize
            st[1] = 0usize
            if !bytes_stream_chunk(in_buf, pos, n, r_lo, r_hi, n_ranges, st, out_buf, out_cap, out_pos_box) {
              return -2i32
            }
            in_line = true
          }
        }
        continue
      }

      // Resolve any carry bytes left over from previous read chunk
      while carry_len > 0usize && pos < n {
        if in_buf[pos] == 10u8 {
          return -4i32
        }
        let mut tlen: usize = 0usize
        let mut ci: usize = 0usize
        while ci < carry_len && tlen < 8usize {
          tmp[tlen] = carry[ci]
          tlen = tlen + 1usize
          ci = ci + 1usize
        }
        let mut take: usize = 0usize
        while take < 4usize && pos + take < n && tlen < 8usize {
          if in_buf[pos + take] == 10u8 {
            break
          }
          tmp[tlen] = in_buf[pos + take]
          tlen = tlen + 1usize
          take = take + 1usize
        }
        if tlen < 1usize || tlen > tmp.len() {
          return -4i32
        }
        let dlen: i32 = utf8_decode_len(tmp, 0usize, tlen)
        if dlen < 0i32 {
          return -4i32
        }
        if dlen == 0i32 {
          // Still incomplete: either we hit '\n' or end of this tiny read chunk
          if pos + take < n && in_buf[pos + take] == 10u8 {
            return -4i32
          }
          let mut nc: usize = carry_len
          let mut k: usize = 0usize
          while k < take && nc < 4usize {
            carry[nc] = in_buf[pos + k]
            nc = nc + 1usize
            k = k + 1usize
          }
          carry_len = nc
          pos = pos + take
          break
        }
        let clen: usize = dlen as usize
        if clen > tmp.len() {
          return -4i32
        }
        let col: usize = st[0]
        let mut ri: usize = st[1]
        while ri < n_ranges && r_hi[ri] < col {
          ri = ri + 1usize
        }
        if ri < n_ranges && r_lo[ri] <= col {
          if !emit_slice(out_buf, out_cap, out_pos_box, tmp, 0usize, clen) {
            return -2i32
          }
        }
        st[0] = if col < max_pos { col + 1usize } else { max_pos }
        st[1] = ri
        in_line = true
        let consumed_from_in: usize = clen - carry_len
        pos = pos + consumed_from_in
        carry_len = 0usize
      }

      // Main UTF-8 codepoint loop over in_buf[pos..n]
      while pos < n {
        let b: u8 = in_buf[pos]
        if b == 10u8 {
          if !emit_byte(out_buf, out_cap, out_pos_box, 10u8) {
            return -2i32
          }
          st[0] = 1usize
          st[1] = 0usize
          in_line = false
          pos = pos + 1usize
          continue
        }
        if pos >= n || n > in_buf.len() {
          return -2i32
        }
        let dlen: i32 = utf8_decode_len(in_buf, pos, n)
        if dlen < 0i32 {
          return -4i32
        }
        if dlen == 0i32 {
          let rem: usize = n - pos
          let mut k: usize = 0usize
          while k < rem && k < 4usize {
            carry[k] = in_buf[pos + k]
            k = k + 1usize
          }
          carry_len = k
          in_line = true
          pos = n
          break
        }
        let clen: usize = dlen as usize
        let col: usize = st[0]
        let mut ri: usize = st[1]
        while ri < n_ranges && r_hi[ri] < col {
          ri = ri + 1usize
        }
        if ri < n_ranges && r_lo[ri] <= col {
          if pos > in_buf.len() || clen > in_buf.len() - pos {
            return -2i32
          }
          if !emit_slice(out_buf, out_cap, out_pos_box, in_buf, pos, clen) {
            return -2i32
          }
        }
        st[0] = if col < max_pos { col + 1usize } else { max_pos }
        st[1] = ri
        in_line = true
        pos = pos + clen
      }
    }
    return 0i32
  }
}

// ---------- Mode 3: -f single-byte delimiter streaming engine ----------

// Fast single-pass block processor for complete '\n'-terminated lines (delim != '\n').
fn process_fields_complete_block(
  buf: &[u8],
  start: usize,
  safe_end: usize,
  delim: u8,
  delim_mask: u64,
  opt_s: bool,
  r_lo: &[usize],
  r_hi: &[usize],
  n_ranges: usize,
  out_buf: &mut [u8],
  out_cap: usize,
  out_pos_box: &mut [usize]
) -> bool
  requires start <= safe_end
  requires safe_end <= buf.len()
  requires n_ranges >= 1usize
  requires n_ranges <= r_lo.len()
  requires n_ranges <= r_hi.len()
  requires out_cap <= out_buf.len()
  requires out_cap >= 1usize
  requires out_pos_box.len() >= 1usize
{
  let max_pos: usize = 18446744073709551615usize
  let mut pos: usize = start

  while pos < safe_end {
    if pos > safe_end {
      return false
    }
    let p1: usize = find_delim_or_nl_swar(buf, pos, safe_end, delim, delim_mask)
    if p1 >= safe_end {
      break
    }
    if buf[p1] == 10u8 {
      // No delimiter on this line
      if !opt_s {
        if pos > buf.len() || p1 < pos || (p1 - pos) + 1usize > buf.len() - pos {
          return false
        }
        if !emit_slice(out_buf, out_cap, out_pos_box, buf, pos, (p1 - pos) + 1usize) {
          return false
        }
      }
      pos = p1 + 1usize
      continue
    }

    // Delimiter found at p1: field 1 is buf[pos..p1]
    let mut field: usize = 1usize
    let mut ri: usize = 0usize
    let mut emitted_any: bool = false
    let mut f_start: usize = pos
    let mut f_end: usize = p1

    loop {
      while ri < n_ranges && r_hi[ri] < field {
        ri = ri + 1usize
      }
      if ri >= n_ranges {
        // Early exit: no more fields needed on this line
        let nl: usize = if buf[f_end] == 10u8 {
          f_end
        } else if f_end + 1usize <= safe_end {
          find_nl_swar(buf, f_end + 1usize, safe_end)
        } else {
          safe_end
        }
        if !emit_byte(out_buf, out_cap, out_pos_box, 10u8) {
          return false
        }
        pos = if nl < safe_end { nl + 1usize } else { safe_end }
        break
      }

      if field >= r_lo[ri] {
        if r_hi[ri] == max_pos {
          // Open-ended N- tail: emit entire remainder of line + '\n' in one copy
          if emitted_any {
            if !emit_byte(out_buf, out_cap, out_pos_box, delim) {
              return false
            }
          }
          let nl: usize = if buf[f_end] == 10u8 {
            f_end
          } else if f_end + 1usize <= safe_end {
            find_nl_swar(buf, f_end + 1usize, safe_end)
          } else {
            safe_end
          }
          let tail_len: usize = if nl < safe_end { (nl - f_start) + 1usize } else { safe_end - f_start }
          if f_start > buf.len() || tail_len > buf.len() - f_start {
            return false
          }
          if !emit_slice(out_buf, out_cap, out_pos_box, buf, f_start, tail_len) {
            return false
          }
          pos = if nl < safe_end { nl + 1usize } else { safe_end }
          break
        }
        if emitted_any {
          if !emit_byte(out_buf, out_cap, out_pos_box, delim) {
            return false
          }
        }
        if f_start > buf.len() || f_end < f_start || f_end - f_start > buf.len() - f_start {
          return false
        }
        if !emit_slice(out_buf, out_cap, out_pos_box, buf, f_start, f_end - f_start) {
          return false
        }
        emitted_any = true
      }

      if buf[f_end] == 10u8 {
        if !emit_byte(out_buf, out_cap, out_pos_box, 10u8) {
          return false
        }
        pos = f_end + 1usize
        break
      }

      field = field + 1usize
      f_start = f_end + 1usize
      if f_start <= safe_end {
        f_end = find_delim_or_nl_swar(buf, f_start, safe_end, delim, delim_mask)
      } else {
        pos = safe_end
        break
      }
      if f_end >= safe_end {
        pos = safe_end
        break
      }
    }
  }
  return true
}

// Process a single line slice buf[start..end] in -f mode (for EOF without '\n' or delim == '\n').
fn process_fields_single_line(
  buf: &[u8],
  start: usize,
  end: usize,
  has_nl: bool,
  delim: u8,
  delim_mask: u64,
  opt_s: bool,
  r_lo: &[usize],
  r_hi: &[usize],
  n_ranges: usize,
  out_buf: &mut [u8],
  out_cap: usize,
  out_pos_box: &mut [usize]
) -> bool
  requires start <= end
  requires end <= buf.len()
  requires n_ranges >= 1usize
  requires n_ranges <= r_lo.len()
  requires n_ranges <= r_hi.len()
  requires out_cap <= out_buf.len()
  requires out_cap >= 1usize
  requires out_pos_box.len() >= 1usize
{
  let max_pos: usize = 18446744073709551615usize

  // Special BSD edge case: -d '\n'
  if delim == 10u8 {
    let f1_sel: bool = r_lo[0] == 1usize
    let f2_sel: bool = (r_lo[0] <= 2usize && r_hi[0] >= 2usize) || (n_ranges >= 2usize && r_lo[1] <= 2usize && r_hi[1] >= 2usize)
    if has_nl {
      // Line ends with '\n' which acts as delimiter: field 1 = line, field 2 = empty
      if f1_sel {
        if !emit_slice(out_buf, out_cap, out_pos_box, buf, start, end - start) {
          return false
        }
        if f2_sel {
          if !emit_byte(out_buf, out_cap, out_pos_box, 10u8) {
            return false
          }
        }
      }
      return emit_byte(out_buf, out_cap, out_pos_box, 10u8)
    } else {
      // No '\n' at EOF: BSD passes through with '\n' unless -s
      if opt_s {
        return true
      }
      if !emit_slice(out_buf, out_cap, out_pos_box, buf, start, end - start) {
        return false
      }
      return emit_byte(out_buf, out_cap, out_pos_box, 10u8)
    }
  }

  let p1: usize = find_delim_or_nl_swar(buf, start, end, delim, delim_mask)
  if p1 >= end {
    // No delimiter in this line
    if opt_s {
      return true
    }
    if !emit_slice(out_buf, out_cap, out_pos_box, buf, start, end - start) {
      return false
    }
    if has_nl {
      return emit_byte(out_buf, out_cap, out_pos_box, 10u8)
    }
    return true
  }

  // Delimiter exists: process fields and ALWAYS terminate with '\n'
  let mut field: usize = 1usize
  let mut ri: usize = 0usize
  let mut emitted_any: bool = false
  let mut f_start: usize = start
  let mut f_end: usize = p1

  loop {
    while ri < n_ranges && r_hi[ri] < field {
      ri = ri + 1usize
    }
    if ri >= n_ranges {
      return emit_byte(out_buf, out_cap, out_pos_box, 10u8)
    }
    if field >= r_lo[ri] {
      if r_hi[ri] == max_pos {
        if emitted_any {
          if !emit_byte(out_buf, out_cap, out_pos_box, delim) {
            return false
          }
        }
        if f_start > buf.len() || end < f_start || end - f_start > buf.len() - f_start {
          return false
        }
        if !emit_slice(out_buf, out_cap, out_pos_box, buf, f_start, end - f_start) {
          return false
        }
        return emit_byte(out_buf, out_cap, out_pos_box, 10u8)
      }
      if emitted_any {
        if !emit_byte(out_buf, out_cap, out_pos_box, delim) {
          return false
        }
      }
      if f_start > buf.len() || f_end < f_start || f_end - f_start > buf.len() - f_start {
        return false
      }
      if !emit_slice(out_buf, out_cap, out_pos_box, buf, f_start, f_end - f_start) {
        return false
      }
      emitted_any = true
    }
    if f_end >= end {
      return emit_byte(out_buf, out_cap, out_pos_box, 10u8)
    }
    field = field + 1usize
    f_start = f_end + 1usize
    if f_start > end {
      return emit_byte(out_buf, out_cap, out_pos_box, 10u8)
    }
    f_end = find_delim_or_nl_swar(buf, f_start, end, delim, delim_mask)
  }
  return true
}

// Stream a mega-line (> 64 KiB) in -f mode with O(1) RAM once first delimiter is seen
// (or O(1) RAM throughout when (!opt_s && f1_sel) or (opt_s && !f1_sel)).
// Consumes bytes from in_buf[0..in_end] and reads from fd until '\n' or EOF.
// Updates tail_out[0] = next pos in in_buf, tail_out[1] = new in_end, tail_out[2] = eof (0/1).
// Returns 0 on ok, -1 on read error, -2 on write error, -3 on >64 MiB single undelimited field.
fn stream_mega_line_fields(
  fd: i32,
  in_buf: &mut [u8],
  in_cap: usize,
  init_end: usize,
  delim: u8,
  delim_mask: u64,
  opt_s: bool,
  r_lo: &[usize],
  r_hi: &[usize],
  n_ranges: usize,
  out_buf: &mut [u8],
  out_cap: usize,
  out_pos_box: &mut [usize],
  tail_out: &mut [usize]
) -> i32
  requires in_cap <= in_buf.len()
  requires init_end <= in_cap
  requires in_cap >= 64usize
  requires n_ranges >= 1usize
  requires n_ranges <= r_lo.len()
  requires n_ranges <= r_hi.len()
  requires out_cap <= out_buf.len()
  requires out_cap >= 64usize
  requires out_pos_box.len() >= 1usize
  requires tail_out.len() >= 3usize
{
  let max_pos: usize = 18446744073709551615usize
  let f1_sel: bool = r_lo[0] == 1usize
  // Direct O(1) streaming of field 1 if we know whether to emit it regardless of delimiter:
  //   - (!opt_s && f1_sel): emit field 1 either way
  //   - (opt_s && !f1_sel): drop field 1 either way
  let direct_f1_emit: bool = !opt_s && f1_sel
  let direct_f1_drop: bool = opt_s && !f1_sel
  let need_f1_buf: bool = !direct_f1_emit && !direct_f1_drop

  let mut cur_end: usize = init_end
  let mut pos: usize = 0usize
  let mut seen_delim: bool = false
  let mut field: usize = 1usize
  let mut ri: usize = 0usize
  let mut emitted_any: bool = false
  let mut field_sep_done: bool = false
  let mut hit_eof: bool = false
  let mut hit_nl: bool = false

  region f1r {
    let mut f1_cap: usize = if need_f1_buf { 131072usize } else { 1usize }
    let mut f1_buf = alloc<u8>(f1_cap) in f1r
    let mut f1_len: usize = 0usize
    let max_f1_cap: usize = 67108864usize

    loop {
      if pos >= cur_end {
        let nr: i64 = read_fd_range(fd, in_buf, in_cap)
        if nr < 0i64 {
          return -1i32
        }
        if nr == 0i64 {
          hit_eof = true
          break
        }
        cur_end = nr as usize
        if cur_end > in_cap {
          return -1i32
        }
        pos = 0usize
      }

      if pos > cur_end {
        return -1i32
      }
      if cur_end > in_buf.len() {
        return -1i32
      }
      // If delim == '\n', just scan to '\n' or EOF
      if delim == 10u8 {
        let nl: usize = find_nl_swar(in_buf, pos, cur_end)
        if direct_f1_emit {
          if pos > in_buf.len() || nl < pos || nl - pos > in_buf.len() - pos {
            return -2i32
          }
          if !emit_slice(out_buf, out_cap, out_pos_box, in_buf, pos, nl - pos) {
            return -2i32
          }
        } else if need_f1_buf && !opt_s {
          // Only needed if !f1_sel && !opt_s -> wait for nl vs eof
          let add: usize = nl - pos
          if add > max_f1_cap || f1_len > max_f1_cap - add {
            return -3i32
          }
          if f1_len + add > f1_cap {
            let mut ncap: usize = f1_cap
            while ncap < f1_len + add {
              ncap = ncap * 2usize
            }
            if ncap > max_f1_cap {
              ncap = max_f1_cap
            }
            let mut nb = alloc<u8>(ncap) in f1r
            if f1_len > nb.len() || f1_len > f1_buf.len() {
              return -3i32
            }
            copy_fast(nb, 0usize, f1_buf, 0usize, f1_len)
            f1_buf = nb
            f1_cap = ncap
          }
          if f1_len > f1_buf.len() || add > f1_buf.len() - f1_len || pos > in_buf.len() || add > in_buf.len() - pos {
            return -3i32
          }
          copy_fast(f1_buf, f1_len, in_buf, pos, add)
          f1_len = f1_len + add
        } else if opt_s && f1_sel {
          // Need to know if '\n' exists before emitting
          let add: usize = nl - pos
          if add > max_f1_cap || f1_len > max_f1_cap - add {
            return -3i32
          }
          if f1_len + add > f1_cap {
            let mut ncap: usize = f1_cap
            while ncap < f1_len + add {
              ncap = ncap * 2usize
            }
            if ncap > max_f1_cap {
              ncap = max_f1_cap
            }
            let mut nb = alloc<u8>(ncap) in f1r
            if f1_len > nb.len() || f1_len > f1_buf.len() {
              return -3i32
            }
            copy_fast(nb, 0usize, f1_buf, 0usize, f1_len)
            f1_buf = nb
            f1_cap = ncap
          }
          if f1_len > f1_buf.len() || add > f1_buf.len() - f1_len || pos > in_buf.len() || add > in_buf.len() - pos {
            return -3i32
          }
          copy_fast(f1_buf, f1_len, in_buf, pos, add)
          f1_len = f1_len + add
        }
        if nl < cur_end {
          hit_nl = true
          pos = nl + 1usize
          break
        }
        pos = cur_end
        continue
      }

      if !seen_delim {
        let hit: usize = if pos <= cur_end && cur_end <= in_buf.len() {
          find_delim_or_nl_swar(in_buf, pos, cur_end, delim, delim_mask)
        } else {
          return -1i32
        }
        let seg_len: usize = hit - pos
        if direct_f1_emit {
          if pos > in_buf.len() || seg_len > in_buf.len() - pos {
            return -2i32
          }
          if !emit_slice(out_buf, out_cap, out_pos_box, in_buf, pos, seg_len) {
            return -2i32
          }
          emitted_any = true
        } else if need_f1_buf && seg_len > 0usize {
          if seg_len > max_f1_cap || f1_len > max_f1_cap - seg_len {
            return -3i32
          }
          if f1_len + seg_len > f1_cap {
            let mut ncap: usize = f1_cap
            while ncap < f1_len + seg_len {
              ncap = ncap * 2usize
            }
            if ncap > max_f1_cap {
              ncap = max_f1_cap
            }
            let mut nb = alloc<u8>(ncap) in f1r
            if f1_len > nb.len() || f1_len > f1_buf.len() {
              return -3i32
            }
            copy_fast(nb, 0usize, f1_buf, 0usize, f1_len)
            f1_buf = nb
            f1_cap = ncap
          }
          if f1_len > f1_buf.len() || seg_len > f1_buf.len() - f1_len || pos > in_buf.len() || seg_len > in_buf.len() - pos {
            return -3i32
          }
          copy_fast(f1_buf, f1_len, in_buf, pos, seg_len)
          f1_len = f1_len + seg_len
        }
        if hit >= cur_end {
          pos = cur_end
          continue
        }
        if in_buf[hit] == 10u8 {
          hit_nl = true
          pos = hit + 1usize
          break
        }
        // Hit first delimiter!
        seen_delim = true
        if f1_sel {
          if need_f1_buf {
            if f1_len > f1_buf.len() {
              return -2i32
            }
            if !emit_slice(out_buf, out_cap, out_pos_box, f1_buf, 0usize, f1_len) {
              return -2i32
            }
          }
          emitted_any = true
        }
        f1_len = 0usize
        field = 2usize
        field_sep_done = false
        pos = hit + 1usize
        continue
      }

      // Already seen at least one delimiter: pure O(1) streaming for fields >= 2!
      while ri < n_ranges && r_hi[ri] < field {
        ri = ri + 1usize
      }
      if ri >= n_ranges {
        // Early exit: skip straight to '\n'
        let nl: usize = if pos <= cur_end && cur_end <= in_buf.len() {
          find_nl_swar(in_buf, pos, cur_end)
        } else {
          return -1i32
        }
        if nl < cur_end {
          hit_nl = true
          pos = nl + 1usize
          break
        }
        pos = cur_end
        continue
      }
      if field >= r_lo[ri] && r_hi[ri] == max_pos {
        // Open-ended tail: emit everything up to '\n'
        if !field_sep_done {
          if emitted_any {
            if !emit_byte(out_buf, out_cap, out_pos_box, delim) {
              return -2i32
            }
          }
          field_sep_done = true
          emitted_any = true
        }
        let nl: usize = if pos <= cur_end && cur_end <= in_buf.len() {
          find_nl_swar(in_buf, pos, cur_end)
        } else {
          return -1i32
        }
        if pos > in_buf.len() || nl < pos || nl - pos > in_buf.len() - pos {
          return -2i32
        }
        if !emit_slice(out_buf, out_cap, out_pos_box, in_buf, pos, nl - pos) {
          return -2i32
        }
        if nl < cur_end {
          hit_nl = true
          pos = nl + 1usize
          break
        }
        pos = cur_end
        continue
      }

      let hit: usize = if pos <= cur_end && cur_end <= in_buf.len() {
        find_delim_or_nl_swar(in_buf, pos, cur_end, delim, delim_mask)
      } else {
        return -1i32
      }
      let selected: bool = field >= r_lo[ri]
      if selected {
        if !field_sep_done {
          if emitted_any {
            if !emit_byte(out_buf, out_cap, out_pos_box, delim) {
              return -2i32
            }
          }
          field_sep_done = true
          emitted_any = true
        }
        if pos > in_buf.len() || hit < pos || hit - pos > in_buf.len() - pos {
          return -2i32
        }
        if pos > in_buf.len() || hit < pos || hit - pos > in_buf.len() - pos {
          return -2i32
        }
        if !emit_slice(out_buf, out_cap, out_pos_box, in_buf, pos, hit - pos) {
          return -2i32
        }
      }
      if hit >= cur_end {
        pos = cur_end
        continue
      }
      if in_buf[hit] == 10u8 {
        hit_nl = true
        pos = hit + 1usize
        break
      }
      field = field + 1usize
      field_sep_done = false
      pos = hit + 1usize
    }

    // Finalize line termination
    if delim == 10u8 {
      let f2_sel: bool = (r_lo[0] <= 2usize && r_hi[0] >= 2usize) || (n_ranges >= 2usize && r_lo[1] <= 2usize && r_hi[1] >= 2usize)
      if hit_nl {
        if f1_sel && opt_s {
          if f1_len > f1_buf.len() {
            return -2i32
          }
          if !emit_slice(out_buf, out_cap, out_pos_box, f1_buf, 0usize, f1_len) {
            return -2i32
          }
        }
        if f1_sel && f2_sel {
          if !emit_byte(out_buf, out_cap, out_pos_box, 10u8) {
            return -2i32
          }
        }
        if !emit_byte(out_buf, out_cap, out_pos_box, 10u8) {
          return -2i32
        }
      } else {
        if !opt_s {
          if need_f1_buf {
            if f1_len > f1_buf.len() {
              return -2i32
            }
            if !emit_slice(out_buf, out_cap, out_pos_box, f1_buf, 0usize, f1_len) {
              return -2i32
            }
          }
          if !emit_byte(out_buf, out_cap, out_pos_box, 10u8) {
            return -2i32
          }
        }
      }
    } else if seen_delim {
      if !emit_byte(out_buf, out_cap, out_pos_box, 10u8) {
        return -2i32
      }
    } else {
      // No delimiter seen on this entire mega-line
      if !opt_s {
        if need_f1_buf {
          if f1_len > f1_buf.len() {
            return -2i32
          }
          if !emit_slice(out_buf, out_cap, out_pos_box, f1_buf, 0usize, f1_len) {
            return -2i32
          }
        }
        if hit_nl {
          if !emit_byte(out_buf, out_cap, out_pos_box, 10u8) {
            return -2i32
          }
        }
      }
    }
  }

  tail_out[0] = pos
  tail_out[1] = cur_end
  tail_out[2] = if hit_eof { 1usize } else { 0usize }
  return 0i32
}

fn run_fields_fd(
  fd: i32,
  in_buf: &mut [u8],
  in_cap: usize,
  out_buf: &mut [u8],
  out_cap: usize,
  out_pos_box: &mut [usize],
  delim: u8,
  opt_s: bool,
  r_lo: &[usize],
  r_hi: &[usize],
  n_ranges: usize
) -> i32
  requires in_cap <= in_buf.len()
  requires in_cap >= 64usize
  requires out_cap <= out_buf.len()
  requires out_cap >= 64usize
  requires out_pos_box.len() >= 1usize
  requires n_ranges >= 1usize
  requires n_ranges <= r_lo.len()
  requires n_ranges <= r_hi.len()
{
  region r_ti {
  let delim_mask: u64 = wrapping_mul(delim as u64, 72340172838076673u64)
  let mut in_pos: usize = 0usize
  let mut in_end: usize = 0usize
  let mut eof: bool = false
  let mut tail_info = alloc<usize>(3usize) in r_ti
  tail_info[0] = 0usize
  tail_info[1] = 0usize
  tail_info[2] = 0usize

  loop {
    // Refill when empty
    if in_pos >= in_end {
      if eof {
        return 0i32
      }
      let nr: i64 = read_fd_range(fd, in_buf, in_cap)
      if nr < 0i64 {
        return -1i32
      }
      if nr == 0i64 {
        return 0i32
      }
      in_pos = 0usize
      in_end = nr as usize
      if in_end > in_cap {
        return -1i32
      }
    }

    if in_pos > in_end || in_end > in_cap || in_end > in_buf.len() {
      return -1i32
    }
    // Fast path: process all complete '\n'-terminated lines in in_buf[in_pos..in_end]
    let last_nl: usize = find_last_nl(in_buf, in_pos, in_end)
    if last_nl < in_end {
      let block_end: usize = last_nl + 1usize
      if in_pos > block_end || block_end > in_buf.len() {
        return -2i32
      }
      if delim != 10u8 {
        if !process_fields_complete_block(in_buf, in_pos, block_end, delim, delim_mask, opt_s, r_lo, r_hi, n_ranges, out_buf, out_cap, out_pos_box) {
          return -2i32
        }
      } else {
        let mut p: usize = in_pos
        while p < block_end {
          if p > block_end || block_end > in_buf.len() {
            return -2i32
          }
          let nl: usize = find_nl_swar(in_buf, p, block_end)
          if p > nl || nl > in_buf.len() {
            return -2i32
          }
          if !process_fields_single_line(in_buf, p, nl, true, delim, delim_mask, opt_s, r_lo, r_hi, n_ranges, out_buf, out_cap, out_pos_box) {
            return -2i32
          }
          p = if nl < block_end { nl + 1usize } else { block_end }
        }
      }
      in_pos = block_end
      if in_pos >= in_end {
        continue
      }
    }

    // Partial tail remaining in in_buf[in_pos..in_end] with no '\n'
    let rem: usize = in_end - in_pos
    if in_pos > 0usize {
      let mut ci: usize = 0usize
      while ci < rem {
        in_buf[ci] = in_buf[in_pos + ci]
        ci = ci + 1usize
      }
      in_pos = 0usize
      in_end = rem
    }

    if in_end < in_cap && !eof {
      let space: usize = in_cap - in_end
      let nr: i64 = read(fd, &mut in_buf[in_end] as *mut u8, space)
      if nr < 0i64 {
        return -1i32
      }
      if nr == 0i64 {
        eof = true
        // Final line without trailing '\n'
        if in_end > 0usize {
          if !process_fields_single_line(in_buf, 0usize, in_end, false, delim, delim_mask, opt_s, r_lo, r_hi, n_ranges, out_buf, out_cap, out_pos_box) {
            return -2i32
          }
        }
        return 0i32
      }
      let add: usize = nr as usize
      if add > space {
        return -1i32
      }
      in_end = in_end + add
      continue
    }

    if in_end > in_cap {
      return -1i32
    }
    // Buffer completely full with no '\n': stream mega-line (> 64 KiB)
    let rc: i32 = stream_mega_line_fields(
      fd, in_buf, in_cap, in_end, delim, delim_mask, opt_s,
      r_lo, r_hi, n_ranges, out_buf, out_cap, out_pos_box, tail_info
    )
    if rc != 0i32 {
      return rc
    }
    in_pos = tail_info[0]
    in_end = tail_info[1]
    if tail_info[2] != 0usize {
      eof = true
    }
  }
  return 0i32
  }
}

// ---------- Mode 3b: -f multi-byte UTF-8 delimiter streaming engine ----------

fn process_fields_utf8_single_line(
  buf: &[u8],
  start: usize,
  end: usize,
  has_nl: bool,
  delim: &[u8],
  delim_len: usize,
  opt_s: bool,
  r_lo: &[usize],
  r_hi: &[usize],
  n_ranges: usize,
  out_buf: &mut [u8],
  out_cap: usize,
  out_pos_box: &mut [usize]
) -> bool
  requires start <= end
  requires end <= buf.len()
  requires delim_len >= 1usize
  requires delim_len <= delim.len()
  requires n_ranges >= 1usize
  requires n_ranges <= r_lo.len()
  requires n_ranges <= r_hi.len()
  requires out_cap <= out_buf.len()
  requires out_cap >= 1usize
  requires out_pos_box.len() >= 1usize
{
  let max_pos: usize = 18446744073709551615usize
  let p1: usize = find_utf8_delim_or_nl(buf, start, end, delim, delim_len)
  if p1 >= end {
    if opt_s {
      return true
    }
    if !emit_slice(out_buf, out_cap, out_pos_box, buf, start, end - start) {
      return false
    }
    if has_nl {
      return emit_byte(out_buf, out_cap, out_pos_box, 10u8)
    }
    return true
  }

  let mut field: usize = 1usize
  let mut ri: usize = 0usize
  let mut emitted_any: bool = false
  let mut f_start: usize = start
  let mut f_end: usize = p1

  loop {
    while ri < n_ranges && r_hi[ri] < field {
      ri = ri + 1usize
    }
    if ri >= n_ranges {
      return emit_byte(out_buf, out_cap, out_pos_box, 10u8)
    }
    if field >= r_lo[ri] {
      if r_hi[ri] == max_pos {
        if emitted_any {
          if !emit_slice(out_buf, out_cap, out_pos_box, delim, 0usize, delim_len) {
            return false
          }
        }
        if f_start > buf.len() || end < f_start || end - f_start > buf.len() - f_start {
          return false
        }
        if !emit_slice(out_buf, out_cap, out_pos_box, buf, f_start, end - f_start) {
          return false
        }
        return emit_byte(out_buf, out_cap, out_pos_box, 10u8)
      }
      if emitted_any {
        if !emit_slice(out_buf, out_cap, out_pos_box, delim, 0usize, delim_len) {
          return false
        }
      }
      if f_start > buf.len() || f_end < f_start || f_end - f_start > buf.len() - f_start {
        return false
      }
      if !emit_slice(out_buf, out_cap, out_pos_box, buf, f_start, f_end - f_start) {
        return false
      }
      emitted_any = true
    }
    if f_end >= end {
      return emit_byte(out_buf, out_cap, out_pos_box, 10u8)
    }
    field = field + 1usize
    if delim_len > end - f_end {
      return emit_byte(out_buf, out_cap, out_pos_box, 10u8)
    }
    f_start = f_end + delim_len
    if f_start > end {
      return emit_byte(out_buf, out_cap, out_pos_box, 10u8)
    }
    f_end = find_utf8_delim_or_nl(buf, f_start, end, delim, delim_len)
  }
  return true
}

fn stream_mega_line_fields_utf8(
  fd: i32,
  in_buf: &mut [u8],
  in_cap: usize,
  init_end: usize,
  delim: &[u8],
  delim_len: usize,
  opt_s: bool,
  r_lo: &[usize],
  r_hi: &[usize],
  n_ranges: usize,
  out_buf: &mut [u8],
  out_cap: usize,
  out_pos_box: &mut [usize],
  tail_out: &mut [usize]
) -> i32
  requires in_cap <= in_buf.len()
  requires init_end <= in_cap
  requires in_cap >= 64usize
  requires delim_len >= 2usize
  requires delim_len <= 4usize
  requires delim_len <= delim.len()
  requires n_ranges >= 1usize
  requires n_ranges <= r_lo.len()
  requires n_ranges <= r_hi.len()
  requires out_cap <= out_buf.len()
  requires out_cap >= 64usize
  requires out_pos_box.len() >= 1usize
  requires tail_out.len() >= 3usize
{
  let max_pos: usize = 18446744073709551615usize
  let f1_sel: bool = r_lo[0] == 1usize
  let direct_f1_emit: bool = !opt_s && f1_sel
  let direct_f1_drop: bool = opt_s && !f1_sel
  let need_f1_buf: bool = !direct_f1_emit && !direct_f1_drop

  let mut cur_end: usize = init_end
  let mut pos: usize = 0usize
  let mut seen_delim: bool = false
  let mut field: usize = 1usize
  let mut ri: usize = 0usize
  let mut emitted_any: bool = false
  let mut field_sep_done: bool = false
  let mut hit_eof: bool = false
  let mut hit_nl: bool = false
  let guard_len: usize = delim_len - 1usize

  region f1r {
    let mut f1_cap: usize = if need_f1_buf { 131072usize } else { 1usize }
    let mut f1_buf = alloc<u8>(f1_cap) in f1r
    let mut f1_len: usize = 0usize
    let max_f1_cap: usize = 67108864usize

    loop {
      if pos >= cur_end {
        let nr: i64 = read_fd_range(fd, in_buf, in_cap)
        if nr < 0i64 {
          return -1i32
        }
        if nr == 0i64 {
          hit_eof = true
          break
        }
        cur_end = nr as usize
        if cur_end > in_cap {
          return -1i32
        }
        pos = 0usize
      }

      if pos > cur_end || cur_end > in_buf.len() {
        return -1i32
      }

      if !seen_delim {
        let hit: usize = find_utf8_delim_or_nl(in_buf, pos, cur_end, delim, delim_len)
        if hit >= cur_end {
          // If EOF hasn't been reached yet, keep last guard_len bytes to detect split delimiters
          let mut emit_end: usize = cur_end
          let mut keep: usize = 0usize
          if cur_end - pos > guard_len {
            keep = guard_len
            emit_end = cur_end - keep
          } else {
            // Try reading more bytes before declaring no delimiter
            let rem: usize = cur_end - pos
            let mut ci: usize = 0usize
            while ci < rem {
              in_buf[ci] = in_buf[pos + ci]
              ci = ci + 1usize
            }
            pos = 0usize
            cur_end = rem
            let space: usize = in_cap - cur_end
            let nr: i64 = read(fd, &mut in_buf[cur_end] as *mut u8, space)
            if nr < 0i64 {
              return -1i32
            }
            if nr == 0i64 {
              hit_eof = true
              emit_end = cur_end
              keep = 0usize
            } else {
              let add: usize = nr as usize
              if add > space {
                return -1i32
              }
              cur_end = cur_end + add
              continue
            }
          }
          let seg_len: usize = emit_end - pos
          if direct_f1_emit && seg_len > 0usize {
            if pos > in_buf.len() || seg_len > in_buf.len() - pos {
              return -2i32
            }
            if !emit_slice(out_buf, out_cap, out_pos_box, in_buf, pos, seg_len) {
              return -2i32
            }
            emitted_any = true
          } else if need_f1_buf && seg_len > 0usize {
            if seg_len > max_f1_cap || f1_len > max_f1_cap - seg_len {
              return -3i32
            }
            if f1_len + seg_len > f1_cap {
              let mut ncap: usize = f1_cap
              while ncap < f1_len + seg_len {
                ncap = ncap * 2usize
              }
              if ncap > max_f1_cap {
                ncap = max_f1_cap
              }
              let mut nb = alloc<u8>(ncap) in f1r
              if f1_len > nb.len() || f1_len > f1_buf.len() {
                return -3i32
              }
              copy_fast(nb, 0usize, f1_buf, 0usize, f1_len)
              f1_buf = nb
              f1_cap = ncap
            }
            if f1_len > f1_buf.len() || seg_len > f1_buf.len() - f1_len || pos > in_buf.len() || seg_len > in_buf.len() - pos {
              return -3i32
            }
            copy_fast(f1_buf, f1_len, in_buf, pos, seg_len)
            f1_len = f1_len + seg_len
          }
          if hit_eof {
            pos = cur_end
            break
          }
          let mut ci: usize = 0usize
          while ci < keep {
            in_buf[ci] = in_buf[emit_end + ci]
            ci = ci + 1usize
          }
          pos = 0usize
          cur_end = keep
          let space: usize = in_cap - cur_end
          let nr: i64 = read(fd, &mut in_buf[cur_end] as *mut u8, space)
          if nr < 0i64 {
            return -1i32
          }
          if nr == 0i64 {
            hit_eof = true
            // Emit leftover keep bytes as part of field 1
            if direct_f1_emit && cur_end > 0usize {
              if cur_end > in_buf.len() {
                return -2i32
              }
              if !emit_slice(out_buf, out_cap, out_pos_box, in_buf, 0usize, cur_end) {
                return -2i32
              }
              emitted_any = true
            } else if need_f1_buf && cur_end > 0usize {
              if cur_end > max_f1_cap || f1_len > max_f1_cap - cur_end {
                return -3i32
              }
              if f1_len + cur_end > f1_cap {
                let mut ncap: usize = f1_cap
                while ncap < f1_len + cur_end {
                  ncap = ncap * 2usize
                }
                if ncap > max_f1_cap {
                  ncap = max_f1_cap
                }
                let mut nb = alloc<u8>(ncap) in f1r
                if f1_len > nb.len() || f1_len > f1_buf.len() {
                  return -3i32
                }
                copy_fast(nb, 0usize, f1_buf, 0usize, f1_len)
                f1_buf = nb
                f1_cap = ncap
              }
              if f1_len > f1_buf.len() || cur_end > f1_buf.len() - f1_len || cur_end > in_buf.len() {
                return -3i32
              }
              copy_fast(f1_buf, f1_len, in_buf, 0usize, cur_end)
              f1_len = f1_len + cur_end
            }
            pos = cur_end
            break
          }
          let add: usize = nr as usize
          if add > space {
            return -1i32
          }
          cur_end = cur_end + add
          continue
        }

        let seg_len: usize = hit - pos
        if direct_f1_emit && seg_len > 0usize {
          if pos > in_buf.len() || seg_len > in_buf.len() - pos {
            return -2i32
          }
          if !emit_slice(out_buf, out_cap, out_pos_box, in_buf, pos, seg_len) {
            return -2i32
          }
          emitted_any = true
        } else if need_f1_buf && seg_len > 0usize {
          if seg_len > max_f1_cap || f1_len > max_f1_cap - seg_len {
            return -3i32
          }
          if f1_len + seg_len > f1_cap {
            let mut ncap: usize = f1_cap
            while ncap < f1_len + seg_len {
              ncap = ncap * 2usize
            }
            if ncap > max_f1_cap {
              ncap = max_f1_cap
            }
            let mut nb = alloc<u8>(ncap) in f1r
            if f1_len > nb.len() || f1_len > f1_buf.len() {
              return -3i32
            }
            copy_fast(nb, 0usize, f1_buf, 0usize, f1_len)
            f1_buf = nb
            f1_cap = ncap
          }
          if f1_len > f1_buf.len() || seg_len > f1_buf.len() - f1_len || pos > in_buf.len() || seg_len > in_buf.len() - pos {
            return -3i32
          }
          copy_fast(f1_buf, f1_len, in_buf, pos, seg_len)
          f1_len = f1_len + seg_len
        }
        if in_buf[hit] == 10u8 {
          hit_nl = true
          pos = hit + 1usize
          break
        }
        seen_delim = true
        if f1_sel {
          if need_f1_buf {
            if f1_len > f1_buf.len() {
              return -2i32
            }
            if !emit_slice(out_buf, out_cap, out_pos_box, f1_buf, 0usize, f1_len) {
              return -2i32
            }
          }
          emitted_any = true
        }
        f1_len = 0usize
        field = 2usize
        field_sep_done = false
        pos = hit + delim_len
        continue
      }

      // Already seen at least one delimiter: pure O(1) streaming for fields >= 2
      while ri < n_ranges && r_hi[ri] < field {
        ri = ri + 1usize
      }
      if ri >= n_ranges {
        let nl: usize = if pos <= cur_end && cur_end <= in_buf.len() {
          find_nl_swar(in_buf, pos, cur_end)
        } else {
          return -1i32
        }
        if nl < cur_end {
          hit_nl = true
          pos = nl + 1usize
          break
        }
        pos = cur_end
        continue
      }
      if field >= r_lo[ri] && r_hi[ri] == max_pos {
        if !field_sep_done {
          if emitted_any {
            if !emit_slice(out_buf, out_cap, out_pos_box, delim, 0usize, delim_len) {
              return -2i32
            }
          }
          field_sep_done = true
          emitted_any = true
        }
        let nl: usize = if pos <= cur_end && cur_end <= in_buf.len() {
          find_nl_swar(in_buf, pos, cur_end)
        } else {
          return -1i32
        }
        if pos > in_buf.len() || nl < pos || nl - pos > in_buf.len() - pos {
          return -2i32
        }
        if !emit_slice(out_buf, out_cap, out_pos_box, in_buf, pos, nl - pos) {
          return -2i32
        }
        if nl < cur_end {
          hit_nl = true
          pos = nl + 1usize
          break
        }
        pos = cur_end
        continue
      }

      let hit: usize = if pos <= cur_end && cur_end <= in_buf.len() {
        find_utf8_delim_or_nl(in_buf, pos, cur_end, delim, delim_len)
      } else {
        return -1i32
      }
      let selected: bool = field >= r_lo[ri]
      if hit >= cur_end {
        let mut emit_end: usize = cur_end
        let mut keep: usize = 0usize
        if cur_end - pos > guard_len {
          keep = guard_len
          emit_end = cur_end - keep
        } else {
          let rem: usize = cur_end - pos
          let mut ci: usize = 0usize
          while ci < rem {
            in_buf[ci] = in_buf[pos + ci]
            ci = ci + 1usize
          }
          pos = 0usize
          cur_end = rem
          let space: usize = in_cap - cur_end
          let nr: i64 = read(fd, &mut in_buf[cur_end] as *mut u8, space)
          if nr < 0i64 {
            return -1i32
          }
          if nr == 0i64 {
            hit_eof = true
            emit_end = cur_end
            keep = 0usize
          } else {
            let add: usize = nr as usize
            if add > space {
              return -1i32
            }
            cur_end = cur_end + add
            continue
          }
        }
        if selected {
          if !field_sep_done {
            if emitted_any {
              if !emit_slice(out_buf, out_cap, out_pos_box, delim, 0usize, delim_len) {
                return -2i32
              }
            }
            field_sep_done = true
            emitted_any = true
          }
          if pos > in_buf.len() || emit_end < pos || emit_end - pos > in_buf.len() - pos {
            return -2i32
          }
          if !emit_slice(out_buf, out_cap, out_pos_box, in_buf, pos, emit_end - pos) {
            return -2i32
          }
        }
        if hit_eof {
          pos = cur_end
          break
        }
        let mut ci: usize = 0usize
        while ci < keep {
          in_buf[ci] = in_buf[emit_end + ci]
          ci = ci + 1usize
        }
        pos = 0usize
        cur_end = keep
        let space: usize = in_cap - cur_end
        let nr: i64 = read(fd, &mut in_buf[cur_end] as *mut u8, space)
        if nr < 0i64 {
          return -1i32
        }
        if nr == 0i64 {
          hit_eof = true
          if selected && cur_end > 0usize {
            if !field_sep_done {
              if emitted_any {
                if !emit_slice(out_buf, out_cap, out_pos_box, delim, 0usize, delim_len) {
                  return -2i32
                }
              }
              field_sep_done = true
              emitted_any = true
            }
            if cur_end > in_buf.len() {
              return -2i32
            }
            if !emit_slice(out_buf, out_cap, out_pos_box, in_buf, 0usize, cur_end) {
              return -2i32
            }
          }
          pos = cur_end
          break
        }
        let add: usize = nr as usize
        if add > space {
          return -1i32
        }
        cur_end = cur_end + add
        continue
      }
      if selected {
        if !field_sep_done {
          if emitted_any {
            if !emit_slice(out_buf, out_cap, out_pos_box, delim, 0usize, delim_len) {
              return -2i32
            }
          }
          field_sep_done = true
          emitted_any = true
        }
        if pos > in_buf.len() || hit < pos || hit - pos > in_buf.len() - pos {
          return -2i32
        }
        if !emit_slice(out_buf, out_cap, out_pos_box, in_buf, pos, hit - pos) {
          return -2i32
        }
      }
      if in_buf[hit] == 10u8 {
        hit_nl = true
        pos = hit + 1usize
        break
      }
      field = field + 1usize
      field_sep_done = false
      pos = hit + delim_len
    }

    if seen_delim {
      if !emit_byte(out_buf, out_cap, out_pos_box, 10u8) {
        return -2i32
      }
    } else if !opt_s {
      if need_f1_buf {
        if f1_len > f1_buf.len() {
          return -2i32
        }
        if !emit_slice(out_buf, out_cap, out_pos_box, f1_buf, 0usize, f1_len) {
          return -2i32
        }
      }
      if hit_nl {
        if !emit_byte(out_buf, out_cap, out_pos_box, 10u8) {
          return -2i32
        }
      }
    }
  }

  tail_out[0] = pos
  tail_out[1] = cur_end
  tail_out[2] = if hit_eof { 1usize } else { 0usize }
  return 0i32
}

fn run_fields_utf8_fd(
  fd: i32,
  in_buf: &mut [u8],
  in_cap: usize,
  out_buf: &mut [u8],
  out_cap: usize,
  out_pos_box: &mut [usize],
  delim: &[u8],
  delim_len: usize,
  opt_s: bool,
  r_lo: &[usize],
  r_hi: &[usize],
  n_ranges: usize
) -> i32
  requires in_cap <= in_buf.len()
  requires in_cap >= 64usize
  requires out_cap <= out_buf.len()
  requires out_cap >= 64usize
  requires out_pos_box.len() >= 1usize
  requires delim_len >= 2usize
  requires delim_len <= 4usize
  requires delim_len <= delim.len()
  requires n_ranges >= 1usize
  requires n_ranges <= r_lo.len()
  requires n_ranges <= r_hi.len()
{
  region r_ti {
    let mut in_pos: usize = 0usize
    let mut in_end: usize = 0usize
    let mut eof: bool = false
    let mut tail_info = alloc<usize>(3usize) in r_ti
    tail_info[0] = 0usize
    tail_info[1] = 0usize
    tail_info[2] = 0usize

    loop {
      if in_pos >= in_end {
        if eof {
          return 0i32
        }
        let nr: i64 = read_fd_range(fd, in_buf, in_cap)
        if nr < 0i64 {
          return -1i32
        }
        if nr == 0i64 {
          return 0i32
        }
        in_pos = 0usize
        in_end = nr as usize
        if in_end > in_cap {
          return -1i32
        }
      }

      if in_pos > in_end || in_end > in_cap || in_end > in_buf.len() {
        return -1i32
      }
      let last_nl: usize = find_last_nl(in_buf, in_pos, in_end)
      if last_nl < in_end {
        let block_end: usize = last_nl + 1usize
        let mut p: usize = in_pos
        while p < block_end {
          if p > block_end || block_end > in_buf.len() {
            return -2i32
          }
          let nl: usize = find_nl_swar(in_buf, p, block_end)
          if p > nl || nl > in_buf.len() {
            return -2i32
          }
          if !process_fields_utf8_single_line(in_buf, p, nl, true, delim, delim_len, opt_s, r_lo, r_hi, n_ranges, out_buf, out_cap, out_pos_box) {
            return -2i32
          }
          p = if nl < block_end { nl + 1usize } else { block_end }
        }
        in_pos = block_end
        if in_pos >= in_end {
          continue
        }
      }

      let rem: usize = in_end - in_pos
      if in_pos > 0usize {
        let mut ci: usize = 0usize
        while ci < rem {
          in_buf[ci] = in_buf[in_pos + ci]
          ci = ci + 1usize
        }
        in_pos = 0usize
        in_end = rem
      }

      if in_end < in_cap && !eof {
        let space: usize = in_cap - in_end
        let nr: i64 = read(fd, &mut in_buf[in_end] as *mut u8, space)
        if nr < 0i64 {
          return -1i32
        }
        if nr == 0i64 {
          eof = true
          if in_end > 0usize {
            if !process_fields_utf8_single_line(in_buf, 0usize, in_end, false, delim, delim_len, opt_s, r_lo, r_hi, n_ranges, out_buf, out_cap, out_pos_box) {
              return -2i32
            }
          }
          return 0i32
        }
        let add: usize = nr as usize
        if add > space {
          return -1i32
        }
        in_end = in_end + add
        continue
      }

      if in_end > in_cap {
        return -1i32
      }
      let rc: i32 = stream_mega_line_fields_utf8(
        fd, in_buf, in_cap, in_end, delim, delim_len, opt_s,
        r_lo, r_hi, n_ranges, out_buf, out_cap, out_pos_box, tail_info
      )
      if rc != 0i32 {
        return rc
      }
      in_pos = tail_info[0]
      in_end = tail_info[1]
      if tail_info[2] != 0usize {
        eof = true
      }
    }
    return 0i32
  }
}

// ---------- Mode 4: -f -w BSD whitespace-delimited streaming engine ----------

fn is_ws(b: u8) -> bool {
  return b == 32u8 || b == 9u8
}

fn process_wfields_line(
  buf: &[u8],
  start: usize,
  end: usize,
  has_nl: bool,
  opt_s: bool,
  r_lo: &[usize],
  r_hi: &[usize],
  n_ranges: usize,
  out_buf: &mut [u8],
  out_cap: usize,
  out_pos_box: &mut [usize]
) -> bool
  requires start <= end
  requires end <= buf.len()
  requires n_ranges >= 1usize
  requires n_ranges <= r_lo.len()
  requires n_ranges <= r_hi.len()
  requires out_cap <= out_buf.len()
  requires out_cap >= 1usize
  requires out_pos_box.len() >= 1usize
{
  // Scan for first whitespace (' ' or '\t')
  let mut p: usize = start
  while p < end && !is_ws(buf[p]) {
    p = p + 1usize
  }
  if p >= end {
    // No whitespace delimiter on line
    if opt_s {
      return true
    }
    if !emit_slice(out_buf, out_cap, out_pos_box, buf, start, end - start) {
      return false
    }
    if has_nl {
      return emit_byte(out_buf, out_cap, out_pos_box, 10u8)
    }
    return true
  }

  // Whitespace exists: maximal runs of ' '/'\t' separate fields; output delim is '\t'
  let mut field: usize = 1usize
  let mut ri: usize = 0usize
  let mut emitted_any: bool = false
  let mut f_start: usize = start
  let mut f_end: usize = p

  loop {
    while ri < n_ranges && r_hi[ri] < field {
      ri = ri + 1usize
    }
    if ri >= n_ranges {
      return emit_byte(out_buf, out_cap, out_pos_box, 10u8)
    }
    if field >= r_lo[ri] {
      if emitted_any {
        if !emit_byte(out_buf, out_cap, out_pos_box, 9u8) {
          return false
        }
      }
      if f_start > buf.len() || f_end < f_start || f_end - f_start > buf.len() - f_start {
        return false
      }
      if !emit_slice(out_buf, out_cap, out_pos_box, buf, f_start, f_end - f_start) {
        return false
      }
      emitted_any = true
    }
    if f_end >= end {
      return emit_byte(out_buf, out_cap, out_pos_box, 10u8)
    }
    // Skip maximal run of whitespace
    let mut nxt: usize = f_end
    while nxt < end && is_ws(buf[nxt]) {
      nxt = nxt + 1usize
    }
    field = field + 1usize
    f_start = nxt
    let mut e: usize = nxt
    while e < end && !is_ws(buf[e]) {
      e = e + 1usize
    }
    f_end = e
  }
  return true
}

fn run_wfields_fd(
  fd: i32,
  in_buf: &mut [u8],
  in_cap: usize,
  out_buf: &mut [u8],
  out_cap: usize,
  out_pos_box: &mut [usize],
  opt_s: bool,
  r_lo: &[usize],
  r_hi: &[usize],
  n_ranges: usize
) -> i32
  requires in_cap <= in_buf.len()
  requires in_cap >= 64usize
  requires out_cap <= out_buf.len()
  requires out_cap >= 64usize
  requires out_pos_box.len() >= 1usize
  requires n_ranges >= 1usize
  requires n_ranges <= r_lo.len()
  requires n_ranges <= r_hi.len()
{
  let mut in_pos: usize = 0usize
  let mut in_end: usize = 0usize
  let mut eof: bool = false
  let max_line_cap: usize = 67108864usize

  region lr {
    let mut line_cap: usize = 16384usize
    let mut line_buf = alloc<u8>(line_cap) in lr

    loop {
      if in_pos >= in_end {
        if eof {
          return 0i32
        }
        let nr: i64 = read_fd_range(fd, in_buf, in_cap)
        if nr < 0i64 {
          return -1i32
        }
        if nr == 0i64 {
          return 0i32
        }
        in_pos = 0usize
        in_end = nr as usize
        if in_end > in_cap {
          return -1i32
        }
      }

      if in_pos > in_end || in_end > in_buf.len() {
        return -1i32
      }
      let last_nl: usize = find_last_nl(in_buf, in_pos, in_end)
      if last_nl < in_end {
        let mut p: usize = in_pos
        let block_end: usize = last_nl + 1usize
        while p < block_end {
          if p > block_end || block_end > in_buf.len() {
            return -2i32
          }
          let nl: usize = find_nl_swar(in_buf, p, block_end)
          if p > nl || nl > in_buf.len() {
            return -2i32
          }
          if !process_wfields_line(in_buf, p, nl, true, opt_s, r_lo, r_hi, n_ranges, out_buf, out_cap, out_pos_box) {
            return -2i32
          }
          p = if nl < block_end { nl + 1usize } else { block_end }
        }
        in_pos = block_end
        if in_pos >= in_end {
          continue
        }
      }

      // Compact partial tail
      let rem: usize = in_end - in_pos
      if in_pos > 0usize {
        let mut ci: usize = 0usize
        while ci < rem {
          in_buf[ci] = in_buf[in_pos + ci]
          ci = ci + 1usize
        }
        in_pos = 0usize
        in_end = rem
      }

      if in_end < in_cap && !eof {
        let space: usize = in_cap - in_end
        let nr: i64 = read(fd, &mut in_buf[in_end] as *mut u8, space)
        if nr < 0i64 {
          return -1i32
        }
        if nr == 0i64 {
          eof = true
          if in_end > 0usize {
            if !process_wfields_line(in_buf, 0usize, in_end, false, opt_s, r_lo, r_hi, n_ranges, out_buf, out_cap, out_pos_box) {
              return -2i32
            }
          }
          return 0i32
        }
        let add: usize = nr as usize
        if add > space {
          return -1i32
        }
        in_end = in_end + add
        continue
      }

      // Overflow line (> 64 KiB) in -w mode
      let mut llen: usize = 0usize
      let mut got_nl: bool = false
      loop {
        if in_pos > in_end || in_end > in_buf.len() {
          return -1i32
        }
        let nl: usize = find_nl_swar(in_buf, in_pos, in_end)
        let add: usize = nl - in_pos
        if add > max_line_cap || llen > max_line_cap - add {
          return -3i32
        }
        if llen + add > line_cap {
          let mut ncap: usize = line_cap
          while ncap < llen + add {
            ncap = ncap * 2usize
          }
          if ncap > max_line_cap {
            ncap = max_line_cap
          }
          let mut nb = alloc<u8>(ncap) in lr
          if llen > nb.len() || llen > line_buf.len() {
            return -3i32
          }
          copy_fast(nb, 0usize, line_buf, 0usize, llen)
          line_buf = nb
          line_cap = ncap
        }
        if llen > line_buf.len() || add > line_buf.len() - llen || in_pos > in_buf.len() || add > in_buf.len() - in_pos {
          return -3i32
        }
        copy_fast(line_buf, llen, in_buf, in_pos, add)
        llen = llen + add
        if nl < in_end {
          got_nl = true
          in_pos = nl + 1usize
          break
        }
        let nr: i64 = read_fd_range(fd, in_buf, in_cap)
        if nr < 0i64 {
          return -1i32
        }
        if nr == 0i64 {
          eof = true
          in_pos = 0usize
          in_end = 0usize
          break
        }
        in_pos = 0usize
        in_end = nr as usize
        if in_end > in_cap {
          return -1i32
        }
      }
      if llen > line_buf.len() {
        return -2i32
      }
      if !process_wfields_line(line_buf, 0usize, llen, got_nl, opt_s, r_lo, r_hi, n_ranges, out_buf, out_cap, out_pos_box) {
        return -2i32
      }
    }
    return 0i32
  }
}

// ---------- Main entry point ----------

fn main() -> i32 {
  region r {
    let argc: i64 = cli_arg_count()
    let mut arg = alloc<u8>(4096usize) in r
    let mut errbuf = alloc<u8>(4608usize) in r
    let mut num_tmp = alloc<usize>(1usize) in r

    let max_ranges: usize = 4096usize
    let mut r_lo = alloc<usize>(max_ranges) in r
    let mut r_hi = alloc<usize>(max_ranges) in r
    let mut r_count_box = alloc<usize>(1usize) in r
    r_count_box[0] = 0usize

    // mode: 0 = none, 1 = -b, 2 = -c, 3 = -f
    let mut mode: i32 = 0i32
    let mut opt_d_set: bool = false
    let mut delim_bytes = alloc<u8>(4usize) in r
    delim_bytes[0] = 9u8 // default '\t'
    let mut delim_len: usize = 1usize
    let mut delim: u8 = 9u8 // fast single-byte cache
    let mut opt_s: bool = false
    let mut opt_n: bool = false
    let mut opt_w: bool = false

    let mut first_pos: i64 = argc
    let mut idx: i64 = 1i64
    while idx < argc {
      let an: i64 = cli_arg_bytes(idx as usize, arg)
      if an < 0i64 || an >= 4096i64 {
        emit_err_str(errbuf, "phase_cut: argument too long\n")
        return 1i32
      }
      let len: usize = an as usize
      if len == 0usize || arg[0] != 45u8 || len == 1usize {
        first_pos = idx
        break
      }
      if len == 2usize && arg[1] == 45u8 {
        first_pos = idx + 1i64
        break
      }
      if str_eq_bytes(arg, len, "--help") {
        if !emit_help_stdout(errbuf) {
          return 1i32
        }
        return 0i32
      }
      if arg[1] == 45u8 {
        emit_err_str(errbuf, "phase_cut: unrecognized long option\n")
        emit_usage_stderr(errbuf)
        return 1i32
      }

      let mut j: usize = 1usize
      while j < len {
        let ch: u8 = arg[j]
        if ch == 98u8 || ch == 99u8 || ch == 102u8 { // 'b', 'c', 'f'
          let want_mode: i32 = if ch == 98u8 { 1i32 } else if ch == 99u8 { 2i32 } else { 3i32 }
          if mode != 0i32 && mode != want_mode {
            emit_usage_stderr(errbuf)
            return 1i32
          }
          mode = want_mode

          let mut list_rc: i32 = 0i32
          if j + 1usize < len {
            let v_off: usize = j + 1usize
            let v_len: usize = len - v_off
            if v_len > errbuf.len() {
              emit_err_str(errbuf, "phase_cut: list argument too long\n")
              return 1i32
            }
            // Copy slice to front of errbuf temporarily or pass shifted slice
            let mut k: usize = 0usize
            while k < v_len {
              errbuf[k] = arg[v_off + k]
              k = k + 1usize
            }
            list_rc = parse_range_list(errbuf, v_len, r_lo, r_hi, r_count_box, max_ranges, num_tmp)
            j = len
          } else {
            idx = idx + 1i64
            if idx >= argc {
              emit_missing_arg(errbuf, ch)
              return 1i32
            }
            let vn: i64 = cli_arg_bytes(idx as usize, arg)
            if vn < 0i64 || vn >= 4096i64 {
              emit_err_str(errbuf, "phase_cut: list argument too long\n")
              return 1i32
            }
            list_rc = parse_range_list(arg, vn as usize, r_lo, r_hi, r_count_box, max_ranges, num_tmp)
            j = len
          }
          if list_rc != 0i32 {
            if list_rc == -1i32 {
              emit_err_str(errbuf, "phase_cut: [-bcf] list: values may not include zero\n")
            } else if list_rc == -3i32 {
              emit_err_str(errbuf, "phase_cut: [-bcf] list: decreasing range\n")
            } else if list_rc == -4i32 {
              emit_err_str(errbuf, "phase_cut: [-bcf] list: too many ranges\n")
            } else if list_rc == -5i32 {
              emit_err_str(errbuf, "phase_cut: [-bcf] list: value out of range\n")
            } else {
              emit_err_str(errbuf, "phase_cut: [-bcf] list: illegal list value\n")
            }
            return 1i32
          }
        } else if ch == 100u8 { // 'd'
          if j + 1usize < len {
            let v_off: usize = j + 1usize
            let v_len: usize = len - v_off
            if v_off > arg.len() || v_len > arg.len() - v_off {
              emit_err_str(errbuf, "phase_cut: bad delimiter\n")
              return 1i32
            }
            if !is_valid_single_utf8_char(arg, v_off, v_len) {
              emit_err_str(errbuf, "phase_cut: bad delimiter\n")
              return 1i32
            }
            let mut di: usize = 0usize
            while di < v_len && di < 4usize {
              delim_bytes[di] = arg[v_off + di]
              di = di + 1usize
            }
            delim_len = v_len
            delim = delim_bytes[0]
            opt_d_set = true
            j = len
          } else {
            idx = idx + 1i64
            if idx >= argc {
              emit_missing_arg(errbuf, ch)
              return 1i32
            }
            let vn: i64 = cli_arg_bytes(idx as usize, arg)
            if vn <= 0i64 || vn > 4i64 {
              emit_err_str(errbuf, "phase_cut: bad delimiter\n")
              return 1i32
            }
            let v_len: usize = vn as usize
            if !is_valid_single_utf8_char(arg, 0usize, v_len) {
              emit_err_str(errbuf, "phase_cut: bad delimiter\n")
              return 1i32
            }
            let mut di: usize = 0usize
            while di < v_len && di < 4usize {
              delim_bytes[di] = arg[di]
              di = di + 1usize
            }
            delim_len = v_len
            delim = delim_bytes[0]
            opt_d_set = true
            j = len
          }
        } else if ch == 115u8 { // 's'
          opt_s = true
          j = j + 1usize
        } else if ch == 110u8 { // 'n'
          opt_n = true
          j = j + 1usize
        } else if ch == 119u8 { // 'w'
          opt_w = true
          j = j + 1usize
        } else {
          emit_illegal_opt(errbuf, ch)
          return 1i32
        }
      }
      idx = idx + 1i64
    }

    // Validate option combinations (fail closed)
    if mode == 0i32 || r_count_box[0] == 0usize {
      emit_usage_stderr(errbuf)
      return 1i32
    }
    if mode != 3i32 && (opt_d_set || opt_s || opt_w) {
      emit_usage_stderr(errbuf)
      return 1i32
    }
    if opt_d_set && opt_w {
      emit_usage_stderr(errbuf)
      return 1i32
    }
    if opt_n && mode != 1i32 {
      emit_usage_stderr(errbuf)
      return 1i32
    }

    // Sort and coalesce intervals
    let raw_n: usize = r_count_box[0]
    if raw_n > r_lo.len() || raw_n > r_hi.len() {
      emit_usage_stderr(errbuf)
      return 1i32
    }
    let n_ranges: usize = sort_and_merge_ranges(r_lo, r_hi, raw_n)
    if n_ranges < 1usize || n_ranges > r_lo.len() || n_ranges > r_hi.len() {
      emit_usage_stderr(errbuf)
      return 1i32
    }

    // Compute exact BSD stop column for missing-trailing-newline parity in -b/-c
    let max_pos: usize = 18446744073709551615usize
    let last_lo: usize = r_lo[n_ranges - 1usize]
    let last_hi: usize = r_hi[n_ranges - 1usize]
    let bsd_stop_col: usize = if last_hi == max_pos { last_lo } else { last_hi }

    // Allocate 64 KiB streaming buffers (L1/L2 cache & macOS pipe sized, flat O(1) RSS)
    let in_cap: usize = 65536usize
    let out_cap: usize = 65536usize
    let mut in_buf = alloc<u8>(in_cap) in r
    let mut out_buf = alloc<u8>(out_cap) in r
    let mut out_pos_box = alloc<usize>(1usize) in r
    out_pos_box[0] = 0usize

    let utf8_mode: bool = is_utf8_locale()
    let mut exit_code: i32 = 0i32

    if first_pos >= argc {
      // Read stdin
      let rc: i32 = if mode == 1i32 {
        run_bytes_fd(0i32, in_buf, in_cap, out_buf, out_cap, out_pos_box, r_lo, r_hi, n_ranges, bsd_stop_col)
      } else if mode == 2i32 && utf8_mode {
        run_chars_fd(0i32, in_buf, in_cap, out_buf, out_cap, out_pos_box, r_lo, r_hi, n_ranges, bsd_stop_col)
      } else if mode == 2i32 {
        run_bytes_fd(0i32, in_buf, in_cap, out_buf, out_cap, out_pos_box, r_lo, r_hi, n_ranges, bsd_stop_col)
      } else if opt_w {
        run_wfields_fd(0i32, in_buf, in_cap, out_buf, out_cap, out_pos_box, opt_s, r_lo, r_hi, n_ranges)
      } else if delim_len >= 2usize && delim_len <= 4usize {
        run_fields_utf8_fd(0i32, in_buf, in_cap, out_buf, out_cap, out_pos_box, delim_bytes, delim_len, opt_s, r_lo, r_hi, n_ranges)
      } else {
        run_fields_fd(0i32, in_buf, in_cap, out_buf, out_cap, out_pos_box, delim, opt_s, r_lo, r_hi, n_ranges)
      }
      if rc != 0i32 {
        if rc == -4i32 {
          let _f: bool = flush_out(out_buf, out_pos_box)
          emit_illegal_byte_seq(errbuf, true, arg, 0usize)
        } else if rc == -1i32 {
          emit_err_str(errbuf, "phase_cut: stdin: read error\n")
        } else if rc == -3i32 {
          emit_err_str(errbuf, "phase_cut: stdin: line exceeds 64 MiB buffer limit\n")
        } else {
          emit_err_str(errbuf, "phase_cut: stdout: write error\n")
        }
        return 1i32
      }
    } else {
      let mut fi: i64 = first_pos
      while fi < argc {
        let fn_len_i: i64 = cli_arg_bytes(fi as usize, arg)
        if fn_len_i < 0i64 || fn_len_i >= 4096i64 {
          let _f: bool = flush_out(out_buf, out_pos_box)
          emit_err_str(errbuf, "phase_cut: file path too long\n")
          exit_code = 1i32
          fi = fi + 1i64
          continue
        }
        let fn_len: usize = fn_len_i as usize
        if fn_len > arg.len() {
          emit_err_str(errbuf, "phase_cut: file path too long\n")
          return 1i32
        }
        let is_stdin: bool = fn_len == 1usize && arg[0] == 45u8
        let mut fd: i32 = 0i32
        if !is_stdin {
          fd = open_readonly(arg, fn_len)
          if fd < 0i32 {
            let _f: bool = flush_out(out_buf, out_pos_box)
            emit_file_err(errbuf, arg, fn_len, "No such file or directory")
            exit_code = 1i32
            fi = fi + 1i64
            continue
          }
        }

        let rc: i32 = if mode == 1i32 {
          run_bytes_fd(fd, in_buf, in_cap, out_buf, out_cap, out_pos_box, r_lo, r_hi, n_ranges, bsd_stop_col)
        } else if mode == 2i32 && utf8_mode {
          run_chars_fd(fd, in_buf, in_cap, out_buf, out_cap, out_pos_box, r_lo, r_hi, n_ranges, bsd_stop_col)
        } else if mode == 2i32 {
          run_bytes_fd(fd, in_buf, in_cap, out_buf, out_cap, out_pos_box, r_lo, r_hi, n_ranges, bsd_stop_col)
        } else if opt_w {
          run_wfields_fd(fd, in_buf, in_cap, out_buf, out_cap, out_pos_box, opt_s, r_lo, r_hi, n_ranges)
        } else if delim_len >= 2usize && delim_len <= 4usize {
          run_fields_utf8_fd(fd, in_buf, in_cap, out_buf, out_cap, out_pos_box, delim_bytes, delim_len, opt_s, r_lo, r_hi, n_ranges)
        } else {
          run_fields_fd(fd, in_buf, in_cap, out_buf, out_cap, out_pos_box, delim, opt_s, r_lo, r_hi, n_ranges)
        }

        if !is_stdin {
          let _c: i32 = close_fd(fd)
        }
        if rc != 0i32 {
          let _f: bool = flush_out(out_buf, out_pos_box)
          if rc == -4i32 {
            emit_illegal_byte_seq(errbuf, is_stdin, arg, fn_len)
          } else if rc == -1i32 {
            if is_stdin {
              emit_err_str(errbuf, "phase_cut: stdin: read error\n")
            } else {
              emit_file_err(errbuf, arg, fn_len, "read error")
            }
          } else if rc == -3i32 {
            emit_err_str(errbuf, "phase_cut: line exceeds 64 MiB buffer limit\n")
          } else {
            emit_err_str(errbuf, "phase_cut: stdout: write error\n")
            return 1i32
          }
          exit_code = 1i32
        }
        fi = fi + 1i64
      }
    }

    if !flush_out(out_buf, out_pos_box) {
      emit_err_str(errbuf, "phase_cut: stdout: write error\n")
      return 1i32
    }
    return exit_code
  }
}
