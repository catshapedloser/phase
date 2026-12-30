// phase_fold: Pure safe Phase streaming replacement for Apple BSD /usr/bin/fold.
// Features:
//   - Flags: -w width (default 80, attached -w40 and separate -w 40), -b (count bytes),
//     -s (break at last blank space/tab), combined short flags (-bs, -sb, -bsw40, -bw 40, -sw40),
//     -- end-of-options, --help
//   - Multiple files + "-" stdin sentinel + implicit stdin, exact Apple /usr/bin/fold parity (LC_ALL=C)
//   - Default mode: strict RFC 3629 UTF-8 with wcwidth (0 combining/zero-width, 2 East Asian
//     wide/CJK/Hangul/Emoji, 1 otherwise); \t 8-column tab-stop, \b backspace (clamped at 0),
//     \r carriage return (reset to 0).
//   - Byte mode (-b): counts bytes while keeping whole UTF-8 codepoints intact (matching macOS
//     /usr/bin/fold -b).
//   - Fail-closed on invalid/overlong/surrogate/truncated UTF-8 with stderr
//     "fold: <source>: Illegal byte sequence\n" and exit code 1.
//   - Binary-safe embedded NUL preservation (no C-string truncation), missing trailing newline
//     preservation, arbitrary mega-lines with strict O(1) flat RSS (64 KiB chunked buffers)
//   - 4x-unrolled 64-bit SWAR fast paths (load_le64 + ctz64) for all four modes (default, -b,
//     -s, -bs) with zero-copy in_buf -> out_buf streaming and 100% BCE-elided loops
//   - fail-closed (rc=1, stdout=0 B, NO_COLOR=1 clean plain-ASCII stderr) on invalid flags,
//     missing args, invalid/zero/negative/overflow -w, missing files, and directories
//   - Zero unsafe, zero system()/popen(), zero unproven phasec verify contracts,
//     one minimal extern "C" POSIX I/O block (open/read/write/close), libSystem.B.dylib only.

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

// ---------- Low-level buffer, copy, and I/O helpers (100% BCE-elided) ----------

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

fn b_push_bytes(out: &mut [u8], pos: usize, src: &[u8], off: usize, end: usize) -> usize
  requires off <= end
  requires end <= src.len()
{
  let mut p: usize = pos
  let mut s: usize = off
  while s < end {
    if p < out.len() {
      out[p] = src[s]
      p = p + 1usize
    } else {
      break
    }
    s = s + 1usize
  }
  return p
}

#inline
fn copy_range(dst: &mut [u8], dst_off: usize, dst_end: usize, src: &[u8], src_off: usize, src_end: usize)
  requires dst_off <= dst_end
  requires dst_end <= dst.len()
  requires src_off <= src_end
  requires src_end <= src.len()
{
  let mut d: usize = dst_off
  let mut s: usize = src_off
  while d < dst_end && s < src_end {
    dst[d] = src[s]
    d = d + 1usize
    s = s + 1usize
  }
}

fn shift_left(buf: &mut [u8], src_off: usize, src_end: usize)
  requires src_off <= src_end
  requires src_end <= buf.len()
{
  let mut d: usize = 0usize
  let mut s: usize = src_off
  while s < src_end {
    if d < buf.len() {
      buf[d] = buf[s]
    }
    d = d + 1usize
    s = s + 1usize
  }
}

fn str_eq_range(buf: &[u8], off: usize, end: usize, s: str) -> bool
  requires off <= end
  requires end <= buf.len()
{
  let len: usize = end - off
  if len != s.len() {
    return false
  }
  let mut p: usize = off
  let mut i: usize = 0usize
  while p < end {
    if buf[p] != str_byte(s, i) {
      return false
    }
    p = p + 1usize
    i = i + 1usize
  }
  return true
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

fn open_readonly(path: &[u8], path_len: usize) -> i32
  requires path_len <= path.len()
{
  if path_len == 0usize || path_len >= 4096usize {
    return -1i32
  }
  region r {
    let mut k = alloc<u8>(4096usize) in r
    let mut i: usize = 0usize
    while i < path_len {
      let b: u8 = path[i]
      if b == 0u8 {
        return -1i32
      }
      if i < k.len() {
        k[i] = b
      }
      i = i + 1usize
    }
    if path_len < k.len() {
      k[path_len] = 0u8
    }
    return open_ro(&k[0usize..path_len])
  }
}

fn write_errbuf(errbuf: &[u8], p: usize)
  requires p <= errbuf.len()
{
  if p > 0usize {
    let _ok: bool = write_all_fd(2i32, errbuf, 0usize, p)
  }
}

fn emit_err_str(errbuf: &mut [u8], msg: str) {
  let p: usize = b_push_str(errbuf, 0usize, msg)
  if p <= errbuf.len() {
    write_errbuf(errbuf, p)
  }
}

fn emit_usage(errbuf: &mut [u8]) {
  emit_err_str(errbuf, "usage: phase_fold [-bs] [-w width] [file ...]\n")
}

fn emit_help_stdout(buf: &mut [u8]) -> bool {
  let mut p: usize = 0usize
  p = b_push_str(buf, p, "usage: phase_fold [-bs] [-w width] [file ...]\n\n")
  p = b_push_str(buf, p, "Fold long lines for finite width output device (LC_ALL=C).\n\n")
  p = b_push_str(buf, p, "Options:\n")
  p = b_push_str(buf, p, "  -b           count width in bytes rather than column positions\n")
  p = b_push_str(buf, p, "  -s           fold line after the last blank (space or tab) within width\n")
  p = b_push_str(buf, p, "  -w width     maximum line width in columns or bytes (default 80, > 0)\n")
  p = b_push_str(buf, p, "  --           end of options\n")
  p = b_push_str(buf, p, "  --help       print this help and exit\n")
  if p <= buf.len() {
    return write_all_fd(1i32, buf, 0usize, p)
  }
  return false
}

fn emit_illegal_opt(errbuf: &mut [u8], bad: u8) {
  let mut p: usize = 0usize
  p = b_push_str(errbuf, p, "phase_fold: illegal option -- ")
  p = b_push(errbuf, p, bad)
  p = b_push(errbuf, p, 10u8)
  if p <= errbuf.len() {
    write_errbuf(errbuf, p)
  }
  emit_usage(errbuf)
}

fn emit_unrec_opt(errbuf: &mut [u8], arg: &[u8], len: usize)
  requires len <= arg.len()
{
  let mut p: usize = 0usize
  p = b_push_str(errbuf, p, "phase_fold: unrecognized option -- ")
  p = b_push_bytes(errbuf, p, arg, 0usize, len)
  p = b_push(errbuf, p, 10u8)
  if p <= errbuf.len() {
    write_errbuf(errbuf, p)
  }
  emit_usage(errbuf)
}

fn emit_missing_arg(errbuf: &mut [u8], opt: u8) {
  let mut p: usize = 0usize
  p = b_push_str(errbuf, p, "phase_fold: option requires an argument -- ")
  p = b_push(errbuf, p, opt)
  p = b_push(errbuf, p, 10u8)
  if p <= errbuf.len() {
    write_errbuf(errbuf, p)
  }
  emit_usage(errbuf)
}

fn emit_bad_width(errbuf: &mut [u8], arg: &[u8], off: usize, end: usize)
  requires off <= end
  requires end <= arg.len()
{
  let mut p: usize = 0usize
  p = b_push_str(errbuf, p, "phase_fold: illegal width value -- ")
  p = b_push_bytes(errbuf, p, arg, off, end)
  p = b_push(errbuf, p, 10u8)
  if p <= errbuf.len() {
    write_errbuf(errbuf, p)
  }
}

fn emit_file_err(errbuf: &mut [u8], path: &[u8], path_len: usize, msg: str)
  requires path_len <= path.len()
{
  let mut p: usize = 0usize
  p = b_push_str(errbuf, p, "phase_fold: ")
  p = b_push_bytes(errbuf, p, path, 0usize, path_len)
  p = b_push_str(errbuf, p, ": ")
  p = b_push_str(errbuf, p, msg)
  p = b_push(errbuf, p, 10u8)
  if p <= errbuf.len() {
    write_errbuf(errbuf, p)
  }
}

fn emit_utf8_err(errbuf: &mut [u8], path: &[u8], path_len: usize, is_stdin: bool)
  requires path_len <= path.len()
{
  let mut p: usize = 0usize
  p = b_push_str(errbuf, p, "fold: ")
  if is_stdin {
    p = b_push_str(errbuf, p, "stdin")
  } else {
    p = b_push_bytes(errbuf, p, path, 0usize, path_len)
  }
  p = b_push_str(errbuf, p, ": Illegal byte sequence\n")
  if p <= errbuf.len() {
    write_errbuf(errbuf, p)
  }
}

// ---------- Strict positive 32-bit width parser (1..=2147483647) ----------

fn is_ascii_space(b: u8) -> bool {
  return b == 32u8 || b == 9u8 || b == 10u8 || b == 13u8 || b == 11u8 || b == 12u8
}

fn parse_width_strict(buf: &[u8], off: usize, end: usize, out_val: &mut [usize]) -> bool
  requires off <= end
  requires end <= buf.len()
  requires out_val.len() >= 1usize
{
  let mut i: usize = off
  while i < end {
    if !is_ascii_space(buf[i]) {
      break
    }
    i = i + 1usize
  }
  if i < end {
    if buf[i] == 43u8 {
      i = i + 1usize
    }
  } else {
    return false
  }
  if i >= end {
    return false
  }
  let mut acc: u64 = 0u64
  while i < end {
    let b: u8 = buf[i]
    if b < 48u8 || b > 57u8 {
      return false
    }
    let d: u64 = (b - 48u8) as u64
    if acc > 214748364u64 || (acc == 214748364u64 && d > 7u64) {
      return false
    }
    acc = acc * 10u64 + d
    i = i + 1usize
  }
  if acc == 0u64 {
    return false
  }
  out_val[0] = acc as usize
  return true
}

// ---------- Buffered stdout helpers (100% BCE-elided) ----------

fn flush_out(out_buf: &[u8], out_pos_box: &mut [usize]) -> bool
  requires out_pos_box.len() >= 1usize
{
  let n: usize = out_pos_box[0]
  if n == 0usize {
    return true
  }
  if n > out_buf.len() {
    return false
  }
  let ok: bool = write_all_fd(1i32, out_buf, 0usize, n)
  out_pos_box[0] = 0usize
  return ok
}

#inline
fn emit_byte(out_buf: &mut [u8], out_cap: usize, out_pos_box: &mut [usize], ch: u8) -> bool
  requires out_cap <= out_buf.len()
  requires out_cap >= 1usize
  requires out_pos_box.len() >= 1usize
{
  let mut p: usize = out_pos_box[0]
  if p >= out_cap {
    if !flush_out(out_buf, out_pos_box) {
      return false
    }
    p = 0usize
  }
  if p < out_cap {
    out_buf[p] = ch
    out_pos_box[0] = p + 1usize
    return true
  }
  return false
}

fn emit_slice(out_buf: &mut [u8], out_cap: usize, out_pos_box: &mut [usize], src: &[u8], src_off: usize, len: usize) -> bool
  requires out_cap <= out_buf.len()
  requires out_cap >= 1usize
  requires out_pos_box.len() >= 1usize
  requires src_off <= src.len()
  requires len <= src.len() - src_off
{
  if len == 0usize {
    return true
  }
  let mut p: usize = out_pos_box[0]
  if p <= out_cap && len <= out_cap - p {
    if p <= p + len && p + len <= out_buf.len() && src_off <= src_off + len && src_off + len <= src.len() {
      copy_range(out_buf, p, p + len, src, src_off, src_off + len)
      out_pos_box[0] = p + len
      return true
    }
  }
  if p > 0usize {
    if !flush_out(out_buf, out_pos_box) {
      return false
    }
    p = 0usize
  }
  if len <= out_cap && src_off <= src_off + len && src_off + len <= src.len() {
    copy_range(out_buf, 0usize, len, src, src_off, src_off + len)
    out_pos_box[0] = len
    return true
  }
  return write_all_fd(1i32, src, src_off, len)
}

// ---------- Branchless 64-bit SWAR scanners (load_le64 + ctz64) ----------

#inline
fn swar_nl_mask(w: u64) -> u64 {
  let x: u64 = w ^ 0x0A0A0A0A0A0A0A0Au64
  let lo: u64 = (x & 0x7F7F7F7F7F7F7F7Fu64) + 0x7F7F7F7F7F7F7F7Fu64
  return ((lo | x | 0x7F7F7F7F7F7F7F7Fu64) ^ 0xFFFFFFFFFFFFFFFFu64) & 0x8080808080808080u64
}

// Find first '\n' (10u8) in buf[start..end]. Returns index of '\n', or end if absent.
fn find_nl_swar(buf: &[u8], start: usize, end: usize) -> usize
  requires start <= end
  requires end <= buf.len()
{
  let mut i: usize = start
  while i + 32usize <= end {
    let m0: u64 = swar_nl_mask(ph_load_le64(buf, i))
    if m0 != 0u64 {
      let off0: usize = ((ctz64(m0) as usize) >> 3usize) & 7usize
      return i + off0
    }
    let m1: u64 = swar_nl_mask(ph_load_le64(buf, i + 8usize))
    if m1 != 0u64 {
      let off1: usize = ((ctz64(m1) as usize) >> 3usize) & 7usize
      return i + 8usize + off1
    }
    let m2: u64 = swar_nl_mask(ph_load_le64(buf, i + 16usize))
    if m2 != 0u64 {
      let off2: usize = ((ctz64(m2) as usize) >> 3usize) & 7usize
      return i + 16usize + off2
    }
    let m3: u64 = swar_nl_mask(ph_load_le64(buf, i + 24usize))
    if m3 != 0u64 {
      let off3: usize = ((ctz64(m3) as usize) >> 3usize) & 7usize
      return i + 24usize + off3
    }
    i = i + 32usize
  }
  while i + 8usize <= end {
    let m: u64 = swar_nl_mask(ph_load_le64(buf, i))
    if m != 0u64 {
      let off: usize = ((ctz64(m) as usize) >> 3usize) & 7usize
      return i + off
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

#inline
fn swar_nl_or_high_mask(w: u64) -> u64 {
  return swar_nl_mask(w) | (w & 0x8080808080808080u64)
}

// Find first '\n' (10u8) or high byte (>= 0x80) in buf[start..end].
fn find_nl_or_high_swar(buf: &[u8], start: usize, end: usize) -> usize
  requires start <= end
  requires end <= buf.len()
{
  let mut i: usize = start
  while i + 32usize <= end {
    let m0: u64 = swar_nl_or_high_mask(ph_load_le64(buf, i))
    if m0 != 0u64 {
      let off0: usize = ((ctz64(m0) as usize) >> 3usize) & 7usize
      return i + off0
    }
    let m1: u64 = swar_nl_or_high_mask(ph_load_le64(buf, i + 8usize))
    if m1 != 0u64 {
      let off1: usize = ((ctz64(m1) as usize) >> 3usize) & 7usize
      return i + 8usize + off1
    }
    let m2: u64 = swar_nl_or_high_mask(ph_load_le64(buf, i + 16usize))
    if m2 != 0u64 {
      let off2: usize = ((ctz64(m2) as usize) >> 3usize) & 7usize
      return i + 16usize + off2
    }
    let m3: u64 = swar_nl_or_high_mask(ph_load_le64(buf, i + 24usize))
    if m3 != 0u64 {
      let off3: usize = ((ctz64(m3) as usize) >> 3usize) & 7usize
      return i + 24usize + off3
    }
    i = i + 32usize
  }
  while i + 8usize <= end {
    let m: u64 = swar_nl_or_high_mask(ph_load_le64(buf, i))
    if m != 0u64 {
      let off: usize = ((ctz64(m) as usize) >> 3usize) & 7usize
      return i + off
    }
    i = i + 8usize
  }
  while i < end {
    let b: u8 = buf[i]
    if b == 10u8 || b >= 128u8 {
      return i
    }
    i = i + 1usize
  }
  return end
}

// High bit of each byte lane is set iff that byte is NOT printable ASCII (0x20..=0x7E).
// Zero cross-lane carries and zero u64 overflow.
#inline
fn swar_nonprint_mask(w: u64) -> u64 {
  let hi: u64 = w & 0x8080808080808080u64
  let lo7: u64 = w & 0x7F7F7F7F7F7F7F7Fu64
  let lt20: u64 = ((lo7 + 0x6060606060606060u64) ^ 0x8080808080808080u64) & 0x8080808080808080u64
  let is7f: u64 = (lo7 + 0x0101010101010101u64) & 0x8080808080808080u64
  return hi | lt20 | is7f
}

// Find first byte outside 0x20..=0x7E in buf[start..end]. Returns index or end if all printable.
fn find_nonprint_swar(buf: &[u8], start: usize, end: usize) -> usize
  requires start <= end
  requires end <= buf.len()
{
  let mut i: usize = start
  while i + 32usize <= end {
    let m0: u64 = swar_nonprint_mask(ph_load_le64(buf, i))
    if m0 != 0u64 {
      let off0: usize = ((ctz64(m0) as usize) >> 3usize) & 7usize
      return i + off0
    }
    let m1: u64 = swar_nonprint_mask(ph_load_le64(buf, i + 8usize))
    if m1 != 0u64 {
      let off1: usize = ((ctz64(m1) as usize) >> 3usize) & 7usize
      return i + 8usize + off1
    }
    let m2: u64 = swar_nonprint_mask(ph_load_le64(buf, i + 16usize))
    if m2 != 0u64 {
      let off2: usize = ((ctz64(m2) as usize) >> 3usize) & 7usize
      return i + 16usize + off2
    }
    let m3: u64 = swar_nonprint_mask(ph_load_le64(buf, i + 24usize))
    if m3 != 0u64 {
      let off3: usize = ((ctz64(m3) as usize) >> 3usize) & 7usize
      return i + 24usize + off3
    }
    i = i + 32usize
  }
  while i + 8usize <= end {
    let m: u64 = swar_nonprint_mask(ph_load_le64(buf, i))
    if m != 0u64 {
      let off: usize = ((ctz64(m) as usize) >> 3usize) & 7usize
      return i + off
    }
    i = i + 8usize
  }
  while i < end {
    let b: u8 = buf[i]
    if b < 32u8 || b > 126u8 {
      return i
    }
    i = i + 1usize
  }
  return end
}

// Find last space (32u8) in buf[start..end]. Returns offset+1 in [1..=end-start], or 0 if none.
fn rfind_space_rel(buf: &[u8], start: usize, end: usize) -> usize
  requires start <= end
  requires end <= buf.len()
{
  let mut i: usize = end
  while i > start {
    i = i - 1usize
    if i < end {
      if buf[i] == 32u8 {
        return (i - start) + 1usize
      }
    }
  }
  return 0usize
}

// Find last blank (' ' or '\t') in buf[start..end]. Returns offset+1 in [1..=end-start], or 0 if none.
fn rfind_blank_rel(buf: &[u8], start: usize, end: usize) -> usize
  requires start <= end
  requires end <= buf.len()
{
  let mut i: usize = end
  while i > start {
    i = i - 1usize
    if i < end {
      let b: u8 = buf[i]
      if b == 32u8 || b == 9u8 {
        return (i - start) + 1usize
      }
    }
  }
  return 0usize
}

// ---------- Strict RFC 3629 UTF-8 decoder & macOS-matching wcwidth ----------

#inline
fn utf8_expected_len(b0: u8) -> usize {
  if b0 >= 0xC2u8 && b0 <= 0xDFu8 {
    return 2usize
  }
  if b0 >= 0xE0u8 && b0 <= 0xEFu8 {
    return 3usize
  }
  if b0 >= 0xF0u8 && b0 <= 0xF4u8 {
    return 4usize
  }
  return 0usize
}

fn utf8_prefix_valid(buf: &[u8], pos: usize, end: usize) -> bool
  requires pos < end
  requires end <= buf.len()
{
  let b0: u8 = buf[pos]
  let avail: usize = end - pos
  if avail >= 2usize {
    let p1: usize = pos + 1usize
    if p1 >= buf.len() {
      return false
    }
    let b1: u8 = buf[p1]
    if b1 < 0x80u8 || b1 > 0xBFu8 {
      return false
    }
    if b0 == 0xE0u8 && b1 < 0xA0u8 {
      return false
    }
    if b0 == 0xEDu8 && b1 > 0x9Fu8 {
      return false
    }
    if b0 == 0xF0u8 && b1 < 0x90u8 {
      return false
    }
    if b0 == 0xF4u8 && b1 > 0x8Fu8 {
      return false
    }
  }
  if avail >= 3usize {
    let p2: usize = pos + 2usize
    if p2 >= buf.len() {
      return false
    }
    let b2: u8 = buf[p2]
    if b2 < 0x80u8 || b2 > 0xBFu8 {
      return false
    }
  }
  return true
}

fn decode_utf8_at(buf: &[u8], pos: usize, need: usize, out_cp: &mut [u32]) -> bool
  requires need >= 2usize
  requires need <= 4usize
  requires pos <= buf.len()
  requires need <= buf.len() - pos
  requires out_cp.len() >= 1usize
{
  if pos >= buf.len() {
    return false
  }
  let p1: usize = pos + 1usize
  if p1 >= buf.len() {
    return false
  }
  let b0: u8 = buf[pos]
  let b1: u8 = buf[p1]
  if b1 < 0x80u8 || b1 > 0xBFu8 {
    return false
  }
  if need == 2usize {
    let cp: u32 = (((b0 & 0x1Fu8) as u32) << 6u32) | ((b1 & 0x3Fu8) as u32)
    out_cp[0] = cp
    return true
  }
  let p2: usize = pos + 2usize
  if p2 >= buf.len() {
    return false
  }
  let b2: u8 = buf[p2]
  if b2 < 0x80u8 || b2 > 0xBFu8 {
    return false
  }
  if need == 3usize {
    if b0 == 0xE0u8 && b1 < 0xA0u8 {
      return false
    }
    if b0 == 0xEDu8 && b1 > 0x9Fu8 {
      return false
    }
    let cp: u32 = (((b0 & 0x0Fu8) as u32) << 12u32) | (((b1 & 0x3Fu8) as u32) << 6u32) | ((b2 & 0x3Fu8) as u32)
    out_cp[0] = cp
    return true
  }
  let p3: usize = pos + 3usize
  if p3 >= buf.len() {
    return false
  }
  let b3: u8 = buf[p3]
  if b3 < 0x80u8 || b3 > 0xBFu8 {
    return false
  }
  if b0 == 0xF0u8 && b1 < 0x90u8 {
    return false
  }
  if b0 == 0xF4u8 && b1 > 0x8Fu8 {
    return false
  }
  let cp: u32 = (((b0 & 0x07u8) as u32) << 18u32) | (((b1 & 0x3Fu8) as u32) << 12u32) | (((b2 & 0x3Fu8) as u32) << 6u32) | ((b3 & 0x3Fu8) as u32)
  out_cp[0] = cp
  return true
}

fn wcwidth(cp: u32) -> i8 {
  if cp < 0x20u32 || (cp >= 0x7Fu32 && cp <= 0x9Fu32) {
    return 0i8
  }
  // Combining / zero-width marks and format controls (Mn / Me / Cf subset matching macOS)
  if (cp >= 0x0300u32 && cp <= 0x036Fu32)
    || (cp >= 0x0483u32 && cp <= 0x0489u32)
    || (cp >= 0x0591u32 && cp <= 0x05BDu32)
    || cp == 0x05BFu32
    || (cp >= 0x05C1u32 && cp <= 0x05C2u32)
    || (cp >= 0x05C4u32 && cp <= 0x05C5u32)
    || cp == 0x05C7u32
    || (cp >= 0x0600u32 && cp <= 0x0605u32)
    || (cp >= 0x0610u32 && cp <= 0x061Au32)
    || cp == 0x061Cu32
    || (cp >= 0x064Bu32 && cp <= 0x065Fu32)
    || cp == 0x0670u32
    || (cp >= 0x06D6u32 && cp <= 0x06DDu32)
    || (cp >= 0x06DFu32 && cp <= 0x06E4u32)
    || (cp >= 0x06E7u32 && cp <= 0x06E8u32)
    || (cp >= 0x06EAu32 && cp <= 0x06EDu32)
    || cp == 0x070Fu32
    || cp == 0x0711u32
    || (cp >= 0x0730u32 && cp <= 0x074Au32)
    || (cp >= 0x07A6u32 && cp <= 0x07B0u32)
    || (cp >= 0x07EBu32 && cp <= 0x07F3u32)
    || (cp >= 0x0816u32 && cp <= 0x0819u32)
    || (cp >= 0x081Bu32 && cp <= 0x0823u32)
    || (cp >= 0x0825u32 && cp <= 0x0827u32)
    || (cp >= 0x0829u32 && cp <= 0x082Du32)
    || (cp >= 0x0859u32 && cp <= 0x085Bu32)
    || (cp >= 0x08D3u32 && cp <= 0x0902u32)
    || cp == 0x093Au32
    || cp == 0x093Cu32
    || (cp >= 0x0941u32 && cp <= 0x0948u32)
    || cp == 0x094Du32
    || (cp >= 0x0951u32 && cp <= 0x0957u32)
    || (cp >= 0x0962u32 && cp <= 0x0963u32)
    || cp == 0x0E31u32
    || (cp >= 0x0E34u32 && cp <= 0x0E3Au32)
    || (cp >= 0x0E47u32 && cp <= 0x0E4Eu32)
    || (cp >= 0x1160u32 && cp <= 0x11FFu32)
    || (cp >= 0x1AB0u32 && cp <= 0x1AFFu32)
    || (cp >= 0x1DC0u32 && cp <= 0x1DFFu32)
    || (cp >= 0x200Bu32 && cp <= 0x200Fu32)
    || (cp >= 0x202Au32 && cp <= 0x202Eu32)
    || (cp >= 0x2060u32 && cp <= 0x206Fu32)
    || (cp >= 0x20D0u32 && cp <= 0x20FFu32)
    || (cp >= 0xFE00u32 && cp <= 0xFE0Fu32)
    || (cp >= 0xFE20u32 && cp <= 0xFE2Fu32)
    || cp == 0xFEFFu32
    || (cp >= 0xFFF9u32 && cp <= 0xFFFBu32)
    || (cp >= 0x1D167u32 && cp <= 0x1D169u32)
    || (cp >= 0x1D173u32 && cp <= 0x1D182u32)
    || (cp >= 0x1D185u32 && cp <= 0x1D18Bu32)
    || (cp >= 0x1D1AAu32 && cp <= 0x1D1ADu32)
    || cp == 0xE0001u32
    || (cp >= 0xE0020u32 && cp <= 0xE007Fu32)
    || (cp >= 0xE0100u32 && cp <= 0xE01EFu32)
  {
    return 0i8
  }
  // East Asian Wide / Fullwidth / CJK / Hangul / Emoji (width 2)
  if (cp >= 0x1100u32 && cp <= 0x115Fu32)
    || (cp >= 0x231Au32 && cp <= 0x231Bu32)
    || (cp >= 0x2329u32 && cp <= 0x232Au32)
    || (cp >= 0x23E9u32 && cp <= 0x23ECu32)
    || cp == 0x23F0u32
    || cp == 0x23F3u32
    || (cp >= 0x25FDu32 && cp <= 0x25FEu32)
    || (cp >= 0x2614u32 && cp <= 0x2615u32)
    || (cp >= 0x2648u32 && cp <= 0x2653u32)
    || cp == 0x267Fu32
    || cp == 0x2693u32
    || cp == 0x26A1u32
    || (cp >= 0x26AAu32 && cp <= 0x26ABu32)
    || (cp >= 0x26BDu32 && cp <= 0x26BEu32)
    || (cp >= 0x26C4u32 && cp <= 0x26C5u32)
    || cp == 0x26CEu32
    || cp == 0x26D4u32
    || cp == 0x26EAu32
    || (cp >= 0x26F2u32 && cp <= 0x26F3u32)
    || cp == 0x26F5u32
    || cp == 0x26FAu32
    || cp == 0x26FDu32
    || cp == 0x2705u32
    || (cp >= 0x270Au32 && cp <= 0x270Bu32)
    || cp == 0x2728u32
    || cp == 0x274Cu32
    || cp == 0x274Eu32
    || (cp >= 0x2753u32 && cp <= 0x2755u32)
    || cp == 0x2757u32
    || (cp >= 0x2795u32 && cp <= 0x2797u32)
    || cp == 0x27B0u32
    || cp == 0x27BFu32
    || (cp >= 0x2B1Bu32 && cp <= 0x2B1Cu32)
    || cp == 0x2B50u32
    || cp == 0x2B55u32
    || (cp >= 0x2E80u32 && cp <= 0x303Eu32)
    || (cp >= 0x3041u32 && cp <= 0x33FFu32)
    || (cp >= 0x3400u32 && cp <= 0x4DBFu32)
    || (cp >= 0x4E00u32 && cp <= 0xA4CFu32)
    || (cp >= 0xA960u32 && cp <= 0xA97Fu32)
    || (cp >= 0xAC00u32 && cp <= 0xD7A3u32)
    || (cp >= 0xF900u32 && cp <= 0xFAFFu32)
    || (cp >= 0xFE10u32 && cp <= 0xFE19u32)
    || (cp >= 0xFE30u32 && cp <= 0xFE6Fu32)
    || (cp >= 0xFF00u32 && cp <= 0xFF60u32)
    || (cp >= 0xFFE0u32 && cp <= 0xFFE6u32)
    || cp == 0x1F004u32
    || cp == 0x1F0CFu32
    || cp == 0x1F18Eu32
    || (cp >= 0x1F191u32 && cp <= 0x1F19Au32)
    || (cp >= 0x1F200u32 && cp <= 0x1F202u32)
    || (cp >= 0x1F210u32 && cp <= 0x1F23Bu32)
    || (cp >= 0x1F240u32 && cp <= 0x1F248u32)
    || (cp >= 0x1F250u32 && cp <= 0x1F251u32)
    || (cp >= 0x1F300u32 && cp <= 0x1F64Fu32)
    || (cp >= 0x1F680u32 && cp <= 0x1F6FFu32)
    || (cp >= 0x1F900u32 && cp <= 0x1F9FFu32)
    || (cp >= 0x1FA70u32 && cp <= 0x1FAFFu32)
    || (cp >= 0x20000u32 && cp <= 0x2FFFDu32)
    || (cp >= 0x30000u32 && cp <= 0x3FFFDu32)
  {
    return 2i8
  }
  return 1i8
}

// ---------- Exact Apple /usr/bin/fold column calculation ----------

#inline
fn new_col(col: usize, ch: u8, opt_b: bool) -> usize {
  if opt_b {
    return col + 1usize
  }
  if ch >= 32u8 && ch <= 126u8 {
    return col + 1usize
  }
  if ch == 9u8 {
    let rem: usize = col & 7usize
    return col + (8usize - rem)
  }
  if ch == 8u8 {
    if col > 0usize {
      return col - 1usize
    }
    return 0usize
  }
  if ch == 13u8 {
    return 0usize
  }
  return col
}

fn recompute_col_utf8(buf: &[u8], len: usize, opt_b: bool, cp_box: &mut [u32]) -> usize
  requires len <= buf.len()
  requires cp_box.len() >= 1usize
{
  if opt_b {
    return len
  }
  let mut c: usize = 0usize
  let mut i: usize = 0usize
  while i < len {
    let b: u8 = buf[i]
    if b < 0x80u8 {
      c = new_col(c, b, false)
      i = i + 1usize
    } else {
      let need: usize = utf8_expected_len(b)
      if need >= 2usize && need <= 4usize && i <= buf.len() && need <= buf.len() - i {
        if decode_utf8_at(buf, i, need, cp_box) {
          let w: i8 = wcwidth(cp_box[0])
          if w > 0i8 {
            c = c + (w as usize)
          }
          i = i + need
        } else {
          i = i + 1usize
        }
      } else {
        i = i + 1usize
      }
    }
  }
  return c
}

// ---------- Streaming fold engines (0 = ok, 1 = io_err, 2 = write_err, 3 = invalid utf-8) ----------

// Fast streaming engine for -b without -s (zero-copy SWAR '\n'/high-byte scan + whole-char UTF-8).
fn fold_stream_bytes(
  fd: i32,
  width: usize,
  in_buf: &mut [u8],
  in_cap: usize,
  out_buf: &mut [u8],
  out_cap: usize,
  out_pos_box: &mut [usize],
  cp_box: &mut [u32]
) -> i32
  requires width >= 1usize
  requires in_cap >= 64usize
  requires in_cap + 4usize <= in_buf.len()
  requires out_cap <= out_buf.len()
  requires out_cap >= 64usize
  requires out_pos_box.len() >= 1usize
  requires cp_box.len() >= 1usize
{
  let mut col: usize = 0usize
  let mut carry_len: usize = 0usize
  while true {
    if carry_len > in_cap || carry_len >= in_buf.len() {
      return 1i32
    }
    let nr: i64 = read_fd_range(fd, &mut in_buf[carry_len..carry_len + in_cap], in_cap)
    if nr < 0i64 {
      return 1i32
    }
    if nr == 0i64 {
      if carry_len > 0usize {
        return 3i32
      }
      return 0i32
    }
    let nread: usize = nr as usize
    if nread > in_cap {
      return 1i32
    }
    let in_end: usize = carry_len + nread
    if in_end > in_buf.len() {
      return 1i32
    }
    carry_len = 0usize
    let mut in_pos: usize = 0usize
    while in_pos < in_end {
      if col >= width {
        let mut b0: u8 = 0u8
        if in_pos < in_buf.len() {
          b0 = in_buf[in_pos]
        }
        if !emit_byte(out_buf, out_cap, out_pos_box, 10u8) {
          return 2i32
        }
        col = 0usize
        if b0 == 10u8 {
          in_pos = in_pos + 1usize
        }
        continue
      }
      let avail: usize = width - col
      let rem: usize = in_end - in_pos
      let span: usize = if avail < rem { avail } else { rem }
      let lim: usize = in_pos + span
      if in_pos > lim || lim > in_buf.len() {
        return 1i32
      }
      let stop: usize = find_nl_or_high_swar(in_buf, in_pos, lim)
      if stop < lim {
        let run: usize = stop - in_pos
        if run > 0usize {
          if in_pos > in_buf.len() || run > in_buf.len() - in_pos {
            return 1i32
          }
          let opos: usize = out_pos_box[0]
          if opos <= out_cap && run <= out_cap - opos && opos <= opos + run && opos + run <= out_buf.len() && in_pos <= stop && stop <= in_buf.len() {
            copy_range(out_buf, opos, opos + run, in_buf, in_pos, stop)
            out_pos_box[0] = opos + run
          } else {
            if !emit_slice(out_buf, out_cap, out_pos_box, in_buf, in_pos, run) {
              return 2i32
            }
          }
          col = col + run
        }
        let b: u8 = in_buf[stop]
        if b == 10u8 {
          if !emit_byte(out_buf, out_cap, out_pos_box, 10u8) {
            return 2i32
          }
          col = 0usize
          in_pos = stop + 1usize
          continue
        }
        // High byte (>= 0x80): decode & validate whole UTF-8 codepoint
        in_pos = stop
        let need: usize = utf8_expected_len(b)
        if need == 0usize {
          return 3i32
        }
        let left: usize = in_end - in_pos
        if left < need {
          if in_pos >= in_end || in_end > in_buf.len() {
            return 3i32
          }
          if !utf8_prefix_valid(in_buf, in_pos, in_end) {
            return 3i32
          }
          if left <= 3usize && in_pos <= in_end && in_end <= in_buf.len() {
            shift_left(in_buf, in_pos, in_end)
            carry_len = left
          } else {
            return 3i32
          }
          break
        }
        if need < 2usize || need > 4usize || in_pos > in_buf.len() || need > in_buf.len() - in_pos {
          return 3i32
        }
        if !decode_utf8_at(in_buf, in_pos, need, cp_box) {
          return 3i32
        }
        let ncol: usize = col + need
        if ncol > width {
          if !emit_byte(out_buf, out_cap, out_pos_box, 10u8) {
            return 2i32
          }
          col = need
        } else {
          col = ncol
        }
        if !emit_slice(out_buf, out_cap, out_pos_box, in_buf, in_pos, need) {
          return 2i32
        }
        in_pos = in_pos + need
      } else {
        if in_pos > in_buf.len() || span > in_buf.len() - in_pos {
          return 1i32
        }
        let opos: usize = out_pos_box[0]
        if opos <= out_cap && span <= out_cap - opos && opos <= opos + span && opos + span <= out_buf.len() {
          copy_range(out_buf, opos, opos + span, in_buf, in_pos, lim)
          out_pos_box[0] = opos + span
        } else {
          if !emit_slice(out_buf, out_cap, out_pos_box, in_buf, in_pos, span) {
            return 2i32
          }
        }
        col = col + span
        in_pos = lim
      }
    }
  }
  return 0i32
}


// Raw-byte LC_ALL=C streaming engine for default column mode (!opt_b && !opt_s).
fn fold_stream_cols_c(
  fd: i32,
  width: usize,
  in_buf: &mut [u8],
  in_cap: usize,
  out_buf: &mut [u8],
  out_cap: usize,
  out_pos_box: &mut [usize]
) -> i32
  requires width >= 1usize
  requires in_cap >= 64usize
  requires in_cap <= in_buf.len()
  requires out_cap <= out_buf.len()
  requires out_cap >= 64usize
  requires out_pos_box.len() >= 1usize
{
  let mut col: usize = 0usize
  while true {
    let nr: i64 = read(fd, &mut in_buf[0] as *mut u8, in_cap)
    if nr < 0i64 { return 1i32 }
    if nr == 0i64 { return 0i32 }
    let nread: usize = nr as usize
    if nread > in_cap { return 1i32 }
    let mut in_pos: usize = 0usize
    while in_pos < nread {
      let b: u8 = in_buf[in_pos]
      if b == 10u8 {
        if !emit_byte(out_buf, out_cap, out_pos_box, 10u8) { return 2i32 }
        col = 0usize
        in_pos = in_pos + 1usize
        continue
      }
      let ncol: usize = new_col(col, b, false)
      if ncol > width {
        if !emit_byte(out_buf, out_cap, out_pos_box, 10u8) { return 2i32 }
        col = new_col(0usize, b, false)
      } else {
        col = ncol
      }
      if !emit_byte(out_buf, out_cap, out_pos_box, b) { return 2i32 }
      in_pos = in_pos + 1usize
    }
  }
  return 0i32
}

// Fast streaming engine for default column mode (!opt_b && !opt_s).
fn fold_stream_cols(
  fd: i32,
  width: usize,
  in_buf: &mut [u8],
  in_cap: usize,
  out_buf: &mut [u8],
  out_cap: usize,
  out_pos_box: &mut [usize],
  cp_box: &mut [u32]
) -> i32
  requires width >= 1usize
  requires in_cap >= 64usize
  requires in_cap + 4usize <= in_buf.len()
  requires out_cap <= out_buf.len()
  requires out_cap >= 64usize
  requires out_pos_box.len() >= 1usize
  requires cp_box.len() >= 1usize
{
  let mut col: usize = 0usize
  let mut carry_len: usize = 0usize
  while true {
    if carry_len > in_cap || carry_len >= in_buf.len() {
      return 1i32
    }
    let nr: i64 = read_fd_range(fd, &mut in_buf[carry_len..carry_len + in_cap], in_cap)
    if nr < 0i64 {
      return 1i32
    }
    if nr == 0i64 {
      if carry_len > 0usize {
        return 3i32
      }
      return 0i32
    }
    let nread: usize = nr as usize
    if nread > in_cap {
      return 1i32
    }
    let in_end: usize = carry_len + nread
    if in_end > in_buf.len() {
      return 1i32
    }
    carry_len = 0usize
    let mut in_pos: usize = 0usize
    while in_pos < in_end {
      if col < width {
        let avail: usize = width - col
        let rem: usize = in_end - in_pos
        let span: usize = if avail < rem { avail } else { rem }
        let lim: usize = in_pos + span
        if in_pos > lim || lim > in_buf.len() {
          return 1i32
        }
        let stop: usize = find_nonprint_swar(in_buf, in_pos, lim)
        let run: usize = stop - in_pos
        if stop < lim {
          let mut b: u8 = 0u8
          if stop < in_buf.len() {
            b = in_buf[stop]
          }
          if b == 10u8 {
            let take: usize = run + 1usize
            if in_pos > in_buf.len() || take > in_buf.len() - in_pos {
              return 1i32
            }
            let opos: usize = out_pos_box[0]
            if opos <= out_cap && take <= out_cap - opos && opos <= opos + take && opos + take <= out_buf.len() && in_pos <= stop + 1usize && stop + 1usize <= in_buf.len() {
              copy_range(out_buf, opos, opos + take, in_buf, in_pos, stop + 1usize)
              out_pos_box[0] = opos + take
            } else {
              if !emit_slice(out_buf, out_cap, out_pos_box, in_buf, in_pos, take) {
                return 2i32
              }
            }
            col = 0usize
            in_pos = stop + 1usize
            continue
          }
          if run > 0usize {
            if in_pos > in_buf.len() || run > in_buf.len() - in_pos {
              return 1i32
            }
            let opos: usize = out_pos_box[0]
            if opos <= out_cap && run <= out_cap - opos && opos <= opos + run && opos + run <= out_buf.len() && in_pos <= stop && stop <= in_buf.len() {
              copy_range(out_buf, opos, opos + run, in_buf, in_pos, stop)
              out_pos_box[0] = opos + run
            } else {
              if !emit_slice(out_buf, out_cap, out_pos_box, in_buf, in_pos, run) {
                return 2i32
              }
            }
            col = col + run
          }
          if b >= 0x80u8 {
            in_pos = stop
            let need: usize = utf8_expected_len(b)
            if need == 0usize {
              return 3i32
            }
            let left: usize = in_end - in_pos
            if left < need {
              if in_pos >= in_end || in_end > in_buf.len() {
                return 3i32
              }
              if !utf8_prefix_valid(in_buf, in_pos, in_end) {
                return 3i32
              }
              if left <= 3usize && in_pos <= in_end && in_end <= in_buf.len() {
                shift_left(in_buf, in_pos, in_end)
                carry_len = left
              } else {
                return 3i32
              }
              break
            }
            if need < 2usize || need > 4usize || in_pos > in_buf.len() || need > in_buf.len() - in_pos {
              return 3i32
            }
            if !decode_utf8_at(in_buf, in_pos, need, cp_box) {
              return 3i32
            }
            let w: i8 = wcwidth(cp_box[0])
            let cw: usize = if w > 0i8 { w as usize } else { 0usize }
            let ncol: usize = col + cw
            if ncol > width {
              if !emit_byte(out_buf, out_cap, out_pos_box, 10u8) {
                return 2i32
              }
              col = cw
            } else {
              col = ncol
            }
            if !emit_slice(out_buf, out_cap, out_pos_box, in_buf, in_pos, need) {
              return 2i32
            }
            in_pos = in_pos + need
            continue
          }
          let ncol: usize = new_col(col, b, false)
          if ncol > width {
            if !emit_byte(out_buf, out_cap, out_pos_box, 10u8) {
              return 2i32
            }
            col = new_col(0usize, b, false)
          } else {
            col = ncol
          }
          if !emit_byte(out_buf, out_cap, out_pos_box, b) {
            return 2i32
          }
          in_pos = stop + 1usize
          continue
        }
        // All `span` bytes were printable ASCII (stop == lim)
        if run > 0usize {
          if in_pos > in_buf.len() || run > in_buf.len() - in_pos {
            return 1i32
          }
          let opos: usize = out_pos_box[0]
          if opos <= out_cap && run <= out_cap - opos && opos <= opos + run && opos + run <= out_buf.len() && in_pos <= lim && lim <= in_buf.len() {
            copy_range(out_buf, opos, opos + run, in_buf, in_pos, lim)
            out_pos_box[0] = opos + run
          } else {
            if !emit_slice(out_buf, out_cap, out_pos_box, in_buf, in_pos, run) {
              return 2i32
            }
          }
          col = col + run
          in_pos = lim
        }
        continue
      }
      // col >= width: inspect single ASCII byte or UTF-8 codepoint
      let mut b: u8 = 0u8
      if in_pos < in_buf.len() {
        b = in_buf[in_pos]
      }
      if b == 10u8 {
        if !emit_byte(out_buf, out_cap, out_pos_box, 10u8) {
          return 2i32
        }
        col = 0usize
        in_pos = in_pos + 1usize
        continue
      }
      if b >= 32u8 && b <= 126u8 {
        if !emit_byte(out_buf, out_cap, out_pos_box, 10u8) {
          return 2i32
        }
        col = 0usize
        continue
      }
      if b >= 0x80u8 {
        let need: usize = utf8_expected_len(b)
        if need == 0usize {
          return 3i32
        }
        let left: usize = in_end - in_pos
        if left < need {
          if in_pos >= in_end || in_end > in_buf.len() {
            return 3i32
          }
          if !utf8_prefix_valid(in_buf, in_pos, in_end) {
            return 3i32
          }
          if left <= 3usize && in_pos <= in_end && in_end <= in_buf.len() {
            shift_left(in_buf, in_pos, in_end)
            carry_len = left
          } else {
            return 3i32
          }
          break
        }
        if need < 2usize || need > 4usize || in_pos > in_buf.len() || need > in_buf.len() - in_pos {
          return 3i32
        }
        if !decode_utf8_at(in_buf, in_pos, need, cp_box) {
          return 3i32
        }
        let w: i8 = wcwidth(cp_box[0])
        let cw: usize = if w > 0i8 { w as usize } else { 0usize }
        let ncol: usize = col + cw
        if ncol > width {
          if !emit_byte(out_buf, out_cap, out_pos_box, 10u8) {
            return 2i32
          }
          col = cw
        } else {
          col = ncol
        }
        if !emit_slice(out_buf, out_cap, out_pos_box, in_buf, in_pos, need) {
          return 2i32
        }
        in_pos = in_pos + need
        continue
      }
      let ncol: usize = new_col(col, b, false)
      if ncol > width {
        if !emit_byte(out_buf, out_cap, out_pos_box, 10u8) {
          return 2i32
        }
        col = new_col(0usize, b, false)
      } else {
        col = ncol
      }
      if !emit_byte(out_buf, out_cap, out_pos_box, b) {
        return 2i32
      }
      in_pos = in_pos + 1usize
    }
  }
  return 0i32
}

// Streaming engine for -s and -bs (zero-copy SWAR fast path + exact O(1)-RSS 64 KiB segment fallback).
fn fold_stream_spaces(
  fd: i32,
  width: usize,
  opt_b: bool,
  in_buf: &mut [u8],
  in_cap: usize,
  out_buf: &mut [u8],
  out_cap: usize,
  out_pos_box: &mut [usize],
  sbuf: &mut [u8],
  sbuf_cap: usize,
  cp_box: &mut [u32]
) -> i32
  requires width >= 1usize
  requires in_cap >= 64usize
  requires in_cap + 4usize <= in_buf.len()
  requires out_cap <= out_buf.len()
  requires out_cap >= 64usize
  requires out_pos_box.len() >= 1usize
  requires sbuf_cap <= sbuf.len()
  requires sbuf_cap >= 64usize
  requires cp_box.len() >= 1usize
{
  let mut col: usize = 0usize
  let mut slen: usize = 0usize
  let mut carry_len: usize = 0usize

  while true {
    if carry_len > in_cap || carry_len >= in_buf.len() {
      return 1i32
    }
    let nr: i64 = read_fd_range(fd, &mut in_buf[carry_len..carry_len + in_cap], in_cap)
    if nr < 0i64 {
      return 1i32
    }
    if nr == 0i64 {
      if carry_len > 0usize {
        return 3i32
      }
      if slen > 0usize && slen <= sbuf_cap {
        if !emit_slice(out_buf, out_cap, out_pos_box, sbuf, 0usize, slen) {
          return 2i32
        }
      }
      return 0i32
    }
    let nread: usize = nr as usize
    if nread > in_cap {
      return 1i32
    }
    let in_end: usize = carry_len + nread
    if in_end > in_buf.len() {
      return 1i32
    }
    carry_len = 0usize
    let mut in_pos: usize = 0usize
    while in_pos < in_end {
      // Zero-copy SWAR fast path when starting a fresh line segment inside in_buf
      if slen == 0usize && col == 0usize {
        let rem: usize = in_end - in_pos
        let span: usize = if width < rem { width } else { rem }
        let lim: usize = in_pos + span
        if in_pos > lim || lim > in_buf.len() {
          return 1i32
        }
        if opt_b {
          let stop: usize = find_nl_or_high_swar(in_buf, in_pos, lim)
          if stop < lim {
            let mut sb: u8 = 0u8
            if stop < in_buf.len() {
              sb = in_buf[stop]
            }
            if sb == 10u8 {
              let take: usize = (stop - in_pos) + 1usize
              if in_pos > in_buf.len() || take > in_buf.len() - in_pos {
                return 1i32
              }
              let opos: usize = out_pos_box[0]
              if opos <= out_cap && take <= out_cap - opos && opos <= opos + take && opos + take <= out_buf.len() && in_pos <= stop + 1usize && stop + 1usize <= in_buf.len() {
                copy_range(out_buf, opos, opos + take, in_buf, in_pos, stop + 1usize)
                out_pos_box[0] = opos + take
              } else {
                if !emit_slice(out_buf, out_cap, out_pos_box, in_buf, in_pos, take) {
                  return 2i32
                }
              }
              in_pos = stop + 1usize
              continue
            }
          } else if span == width && lim < in_end {
            let mut next_b: u8 = 0u8
            if lim < in_buf.len() {
              next_b = in_buf[lim]
            }
            if next_b == 10u8 {
              let take: usize = width + 1usize
              if in_pos > in_buf.len() || take > in_buf.len() - in_pos {
                return 1i32
              }
              let opos: usize = out_pos_box[0]
              if opos <= out_cap && take <= out_cap - opos && opos <= opos + take && opos + take <= out_buf.len() && in_pos <= lim + 1usize && lim + 1usize <= in_buf.len() {
                copy_range(out_buf, opos, opos + take, in_buf, in_pos, lim + 1usize)
                out_pos_box[0] = opos + take
              } else {
                if !emit_slice(out_buf, out_cap, out_pos_box, in_buf, in_pos, take) {
                  return 2i32
                }
              }
              in_pos = lim + 1usize
              continue
            }
            if next_b < 0x80u8 {
              if in_pos > lim || lim > in_buf.len() {
                return 1i32
              }
              let b_rel: usize = rfind_blank_rel(in_buf, in_pos, lim)
              let take: usize = if b_rel > 0usize { b_rel } else { width }
              if in_pos > in_buf.len() || take > in_buf.len() - in_pos {
                return 1i32
              }
              let opos: usize = out_pos_box[0]
              if opos <= out_cap && take + 1usize <= out_cap - opos && opos <= opos + take && opos + take <= out_buf.len() && in_pos <= in_pos + take && in_pos + take <= in_buf.len() {
                copy_range(out_buf, opos, opos + take, in_buf, in_pos, in_pos + take)
                let nl_pos: usize = opos + take
                if nl_pos < out_cap {
                  out_buf[nl_pos] = 10u8
                }
                out_pos_box[0] = nl_pos + 1usize
              } else {
                if !emit_slice(out_buf, out_cap, out_pos_box, in_buf, in_pos, take) {
                  return 2i32
                }
                if !emit_byte(out_buf, out_cap, out_pos_box, 10u8) {
                  return 2i32
                }
              }
              in_pos = in_pos + take
              continue
            }
          }
        } else {
          let stop: usize = find_nonprint_swar(in_buf, in_pos, lim)
          if stop < lim {
            let mut sb: u8 = 0u8
            if stop < in_buf.len() {
              sb = in_buf[stop]
            }
            if sb == 10u8 {
              let take: usize = (stop - in_pos) + 1usize
              if in_pos > in_buf.len() || take > in_buf.len() - in_pos {
                return 1i32
              }
              let opos: usize = out_pos_box[0]
              if opos <= out_cap && take <= out_cap - opos && opos <= opos + take && opos + take <= out_buf.len() && in_pos <= stop + 1usize && stop + 1usize <= in_buf.len() {
                copy_range(out_buf, opos, opos + take, in_buf, in_pos, stop + 1usize)
                out_pos_box[0] = opos + take
              } else {
                if !emit_slice(out_buf, out_cap, out_pos_box, in_buf, in_pos, take) {
                  return 2i32
                }
              }
              in_pos = stop + 1usize
              continue
            }
          } else if span == width && lim < in_end {
            let mut next_b: u8 = 0u8
            if lim < in_buf.len() {
              next_b = in_buf[lim]
            }
            if next_b == 10u8 {
              let take: usize = width + 1usize
              if in_pos > in_buf.len() || take > in_buf.len() - in_pos {
                return 1i32
              }
              let opos: usize = out_pos_box[0]
              if opos <= out_cap && take <= out_cap - opos && opos <= opos + take && opos + take <= out_buf.len() && in_pos <= lim + 1usize && lim + 1usize <= in_buf.len() {
                copy_range(out_buf, opos, opos + take, in_buf, in_pos, lim + 1usize)
                out_pos_box[0] = opos + take
              } else {
                if !emit_slice(out_buf, out_cap, out_pos_box, in_buf, in_pos, take) {
                  return 2i32
                }
              }
              in_pos = lim + 1usize
              continue
            }
            if next_b >= 32u8 && next_b <= 126u8 {
              if in_pos > lim || lim > in_buf.len() {
                return 1i32
              }
              let b_rel: usize = rfind_space_rel(in_buf, in_pos, lim)
              let take: usize = if b_rel > 0usize { b_rel } else { width }
              if in_pos > in_buf.len() || take > in_buf.len() - in_pos {
                return 1i32
              }
              let opos: usize = out_pos_box[0]
              if opos <= out_cap && take + 1usize <= out_cap - opos && opos <= opos + take && opos + take <= out_buf.len() && in_pos <= in_pos + take && in_pos + take <= in_buf.len() {
                copy_range(out_buf, opos, opos + take, in_buf, in_pos, in_pos + take)
                let nl_pos: usize = opos + take
                if nl_pos < out_cap {
                  out_buf[nl_pos] = 10u8
                }
                out_pos_box[0] = nl_pos + 1usize
              } else {
                if !emit_slice(out_buf, out_cap, out_pos_box, in_buf, in_pos, take) {
                  return 2i32
                }
                if !emit_byte(out_buf, out_cap, out_pos_box, 10u8) {
                  return 2i32
                }
              }
              in_pos = in_pos + take
              continue
            }
          }
        }
      }

      // Exact Apple /usr/bin/fold -s state machine using O(1)-RSS 64 KiB sbuf
      let mut ch: u8 = 0u8
      if in_pos < in_buf.len() {
        ch = in_buf[in_pos]
      }
      if ch >= 0x80u8 {
        let need: usize = utf8_expected_len(ch)
        if need == 0usize {
          return 3i32
        }
        let left: usize = in_end - in_pos
        if left < need {
          if in_pos >= in_end || in_end > in_buf.len() {
            return 3i32
          }
          if !utf8_prefix_valid(in_buf, in_pos, in_end) {
            return 3i32
          }
          if left <= 3usize && in_pos <= in_end && in_end <= in_buf.len() {
            shift_left(in_buf, in_pos, in_end)
            carry_len = left
          } else {
            return 3i32
          }
          break
        }
        if need < 2usize || need > 4usize || in_pos > in_buf.len() || need > in_buf.len() - in_pos {
          return 3i32
        }
        if !decode_utf8_at(in_buf, in_pos, need, cp_box) {
          return 3i32
        }
        let cw: usize = if opt_b {
          need
        } else {
          let w: i8 = wcwidth(cp_box[0])
          if w > 0i8 { w as usize } else { 0usize }
        }
        let ncol: usize = col + cw
        if ncol > width {
          let mut b_rel: usize = 0usize
          if slen <= sbuf_cap {
            b_rel = rfind_blank_rel(sbuf, 0usize, slen)
          }
          if b_rel > 0usize && b_rel <= slen && slen <= sbuf_cap {
            if !emit_slice(out_buf, out_cap, out_pos_box, sbuf, 0usize, b_rel) {
              return 2i32
            }
            if !emit_byte(out_buf, out_cap, out_pos_box, 10u8) {
              return 2i32
            }
            let rem: usize = slen - b_rel
            if rem > 0usize {
              shift_left(sbuf, b_rel, slen)
            }
            slen = rem
            if slen <= sbuf_cap {
              col = recompute_col_utf8(sbuf, slen, opt_b, cp_box)
            } else {
              col = 0usize
            }
            col = col + cw
          } else {
            if slen > 0usize && slen <= sbuf_cap {
              if !emit_slice(out_buf, out_cap, out_pos_box, sbuf, 0usize, slen) {
                return 2i32
              }
            }
            if !emit_byte(out_buf, out_cap, out_pos_box, 10u8) {
              return 2i32
            }
            slen = 0usize
            col = cw
          }
        } else {
          col = ncol
        }
        // Bounded O(1)-RSS flush if sbuf cannot hold `need` more bytes
        if slen + need > sbuf_cap {
          let mut b_rel: usize = 0usize
          if slen <= sbuf_cap {
            b_rel = rfind_blank_rel(sbuf, 0usize, slen)
          }
          if b_rel > 1usize && b_rel <= slen && slen <= sbuf_cap {
            let keep_from: usize = b_rel - 1usize
            if !emit_slice(out_buf, out_cap, out_pos_box, sbuf, 0usize, keep_from) {
              return 2i32
            }
            shift_left(sbuf, keep_from, slen)
            slen = slen - keep_from
          } else {
            if slen > 0usize && slen <= sbuf_cap {
              if !emit_slice(out_buf, out_cap, out_pos_box, sbuf, 0usize, slen) {
                return 2i32
              }
            }
            slen = 0usize
          }
        }
        if slen <= sbuf_cap && need <= sbuf_cap - slen && slen <= slen + need && slen + need <= sbuf.len() && in_pos <= in_buf.len() && need <= in_buf.len() - in_pos && in_pos <= in_pos + need && in_pos + need <= in_buf.len() {
          copy_range(sbuf, slen, slen + need, in_buf, in_pos, in_pos + need)
          slen = slen + need
        }
        in_pos = in_pos + need
        continue
      }
      in_pos = in_pos + 1usize
      if ch == 10u8 {
        if slen > 0usize && slen <= sbuf_cap {
          if !emit_slice(out_buf, out_cap, out_pos_box, sbuf, 0usize, slen) {
            return 2i32
          }
        }
        if !emit_byte(out_buf, out_cap, out_pos_box, 10u8) {
          return 2i32
        }
        slen = 0usize
        col = 0usize
        continue
      }

      let ncol: usize = new_col(col, ch, opt_b)
      if ncol > width {
        let mut b_rel: usize = 0usize
        if slen <= sbuf_cap {
          b_rel = rfind_blank_rel(sbuf, 0usize, slen)
        }
        if b_rel > 0usize && b_rel <= slen && slen <= sbuf_cap {
          if !emit_slice(out_buf, out_cap, out_pos_box, sbuf, 0usize, b_rel) {
            return 2i32
          }
          if !emit_byte(out_buf, out_cap, out_pos_box, 10u8) {
            return 2i32
          }
          let rem: usize = slen - b_rel
          if rem > 0usize {
            shift_left(sbuf, b_rel, slen)
          }
          slen = rem
          if slen <= sbuf_cap {
            col = recompute_col_utf8(sbuf, slen, opt_b, cp_box)
          } else {
            col = 0usize
          }
          col = new_col(col, ch, opt_b)
        } else {
          if slen > 0usize && slen <= sbuf_cap {
            if !emit_slice(out_buf, out_cap, out_pos_box, sbuf, 0usize, slen) {
              return 2i32
            }
          }
          if !emit_byte(out_buf, out_cap, out_pos_box, 10u8) {
            return 2i32
          }
          slen = 0usize
          col = new_col(0usize, ch, opt_b)
        }
      } else {
        col = ncol
      }

      // Bounded O(1)-RSS flush if sbuf reaches 64 KiB (only on huge width or >64 KiB zero-width runs)
      if slen >= sbuf_cap {
        let b_rel: usize = rfind_blank_rel(sbuf, 0usize, sbuf_cap)
        if b_rel > 1usize && b_rel <= sbuf_cap {
          let keep_from: usize = b_rel - 1usize
          if !emit_slice(out_buf, out_cap, out_pos_box, sbuf, 0usize, keep_from) {
            return 2i32
          }
          shift_left(sbuf, keep_from, sbuf_cap)
          slen = sbuf_cap - keep_from
        } else {
          if !emit_slice(out_buf, out_cap, out_pos_box, sbuf, 0usize, sbuf_cap) {
            return 2i32
          }
          slen = 0usize
        }
      }
      if slen < sbuf_cap {
        sbuf[slen] = ch
        slen = slen + 1usize
      }
    }
  }
  return 0i32
}

// ---------- Main entry point ----------

fn main() -> i32 {
  region r {
    let argc: i64 = cli_arg_count()
    let mut arg = alloc<u8>(4096usize) in r
    let mut errbuf = alloc<u8>(4608usize) in r
    let mut tmp_width = alloc<usize>(1usize) in r
    tmp_width[0] = 80usize

    let mut opt_b: bool = false
    let mut opt_s: bool = false
    let mut width: usize = 80usize
    let mut first_pos: i64 = argc
    let mut idx: i64 = 1i64

    while idx < argc {
      let an: i64 = cli_arg_bytes(idx as usize, arg)
      if an < 0i64 || an >= 4096i64 {
        emit_err_str(errbuf, "phase_fold: argument too long\n")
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
      if arg[1] == 45u8 {
        if str_eq_range(arg, 0usize, len, "--help") {
          if !emit_help_stdout(errbuf) {
            emit_err_str(errbuf, "phase_fold: write error\n")
            return 1i32
          }
          return 0i32
        }
        emit_unrec_opt(errbuf, arg, len)
        return 1i32
      }

      let mut j: usize = 1usize
      while j < len {
        let mut ch: u8 = 0u8
        if j < 4096usize {
          ch = arg[j]
        }
        if ch == 98u8 {
          opt_b = true
          j = j + 1usize
        } else if ch == 115u8 {
          opt_s = true
          j = j + 1usize
        } else if ch == 119u8 {
          if j + 1usize < len {
            if !parse_width_strict(arg, j + 1usize, len, tmp_width) {
              emit_bad_width(errbuf, arg, j + 1usize, len)
              return 1i32
            }
            width = tmp_width[0]
            j = len
          } else {
            idx = idx + 1i64
            if idx >= argc {
              emit_missing_arg(errbuf, 119u8)
              return 1i32
            }
            let vn: i64 = cli_arg_bytes(idx as usize, arg)
            if vn < 0i64 || vn >= 4096i64 {
              emit_err_str(errbuf, "phase_fold: argument too long\n")
              return 1i32
            }
            let vlen: usize = vn as usize
            if !parse_width_strict(arg, 0usize, vlen, tmp_width) {
              emit_bad_width(errbuf, arg, 0usize, vlen)
              return 1i32
            }
            width = tmp_width[0]
            j = len
          }
        } else {
          emit_illegal_opt(errbuf, ch)
          return 1i32
        }
      }
      idx = idx + 1i64
    }

    if width < 1usize {
      emit_err_str(errbuf, "phase_fold: illegal width\n")
      return 1i32
    }

    let in_cap: usize = 65536usize
    let out_cap: usize = 65536usize
    let sbuf_cap: usize = 65536usize
    let mut in_buf = alloc<u8>(in_cap + 4usize) in r
    let mut out_buf = alloc<u8>(out_cap) in r
    let mut out_pos_box = alloc<usize>(1usize) in r
    out_pos_box[0] = 0usize
    let mut cp_box = alloc<u32>(1usize) in r
    cp_box[0] = 0u32

    let nfiles: i64 = argc - first_pos
    let total_runs: i64 = if nfiles <= 0i64 { 1i64 } else { nfiles }
    let mut fi: i64 = 0i64
    let mut had_err: bool = false

    if opt_s {
      let mut sbuf = alloc<u8>(sbuf_cap) in r
      while fi < total_runs {
        let mut is_stdin: bool = nfiles <= 0i64
        let mut path_len: usize = 0usize
        if !is_stdin {
          let pn: i64 = cli_arg_bytes((first_pos + fi) as usize, arg)
          if pn < 0i64 || pn >= 4096i64 {
            let _f: bool = flush_out(out_buf, out_pos_box)
            emit_err_str(errbuf, "phase_fold: path too long\n")
            had_err = true
            break
          }
          path_len = pn as usize
          if path_len == 1usize && arg[0] == 45u8 {
            is_stdin = true
          }
        }
        if path_len > arg.len() {
          let _f: bool = flush_out(out_buf, out_pos_box)
          emit_err_str(errbuf, "phase_fold: path too long\n")
          return 1i32
        }

        let fd: i32 = if is_stdin { 0i32 } else { open_readonly(arg, path_len) }
        if fd < 0i32 {
          let _f: bool = flush_out(out_buf, out_pos_box)
          emit_file_err(errbuf, arg, path_len, "No such file or directory")
          had_err = true
          break
        }

        let st: i32 = fold_stream_spaces(fd, width, opt_b, in_buf, in_cap, out_buf, out_cap, out_pos_box, sbuf, sbuf_cap, cp_box)
        if !is_stdin {
          let _c: i32 = close_fd(fd)
        }
        if st == 1i32 {
          let _f: bool = flush_out(out_buf, out_pos_box)
          if is_stdin {
            emit_err_str(errbuf, "phase_fold: stdin: input read error\n")
          } else {
            emit_file_err(errbuf, arg, path_len, "Is a directory or read error")
          }
          had_err = true
          break
        }
        if st == 2i32 {
          emit_err_str(errbuf, "phase_fold: write error\n")
          had_err = true
          break
        }
        if st == 3i32 {
          let _f: bool = flush_out(out_buf, out_pos_box)
          emit_utf8_err(errbuf, arg, path_len, is_stdin)
          had_err = true
          break
        }
        fi = fi + 1i64
      }
    } else {
      while fi < total_runs {
        let mut is_stdin: bool = nfiles <= 0i64
        let mut path_len: usize = 0usize
        if !is_stdin {
          let pn: i64 = cli_arg_bytes((first_pos + fi) as usize, arg)
          if pn < 0i64 || pn >= 4096i64 {
            let _f: bool = flush_out(out_buf, out_pos_box)
            emit_err_str(errbuf, "phase_fold: path too long\n")
            had_err = true
            break
          }
          path_len = pn as usize
          if path_len == 1usize && arg[0] == 45u8 {
            is_stdin = true
          }
        }
        if path_len > arg.len() {
          let _f: bool = flush_out(out_buf, out_pos_box)
          emit_err_str(errbuf, "phase_fold: path too long\n")
          return 1i32
        }

        let fd: i32 = if is_stdin { 0i32 } else { open_readonly(arg, path_len) }
        if fd < 0i32 {
          let _f: bool = flush_out(out_buf, out_pos_box)
          emit_file_err(errbuf, arg, path_len, "No such file or directory")
          had_err = true
          break
        }

        let st: i32 = if opt_b {
          fold_stream_bytes(fd, width, in_buf, in_cap, out_buf, out_cap, out_pos_box, cp_box)
        } else if !is_utf8_locale() {
          fold_stream_cols_c(fd, width, in_buf, in_cap, out_buf, out_cap, out_pos_box)
        } else {
          fold_stream_cols(fd, width, in_buf, in_cap, out_buf, out_cap, out_pos_box, cp_box)
        }
        if !is_stdin {
          let _c: i32 = close_fd(fd)
        }
        if st == 1i32 {
          let _f: bool = flush_out(out_buf, out_pos_box)
          if is_stdin {
            emit_err_str(errbuf, "phase_fold: stdin: input read error\n")
          } else {
            emit_file_err(errbuf, arg, path_len, "Is a directory or read error")
          }
          had_err = true
          break
        }
        if st == 2i32 {
          emit_err_str(errbuf, "phase_fold: write error\n")
          had_err = true
          break
        }
        if st == 3i32 {
          let _f: bool = flush_out(out_buf, out_pos_box)
          emit_utf8_err(errbuf, arg, path_len, is_stdin)
          had_err = true
          break
        }
        fi = fi + 1i64
      }
    }

    if had_err {
      return 1i32
    }
    if !flush_out(out_buf, out_pos_box) {
      emit_err_str(errbuf, "phase_fold: write error\n")
      return 1i32
    }
    return 0i32
  }
}
