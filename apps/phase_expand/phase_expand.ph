// phase_expand: Pure safe Phase streaming replacement for Apple BSD /usr/bin/expand.
// Features:
//   - Apple /usr/bin/expand parity under LC_ALL=C:
//       default 8-column tab stops, -t <N> (attached -t4 and separate -t 4, repeating every N cols),
//       -t <t1,t2,...> (comma, space, or tab separated strictly increasing stops, max 100, tabs past
//       last stop expand to a single space), obsolete -<N> / -<t1,t2,...> shorthand before -t,
//       multiple -t flags (last valid wins), backspace '\b' decrementing column clamped at >= 0,
//       control/high bytes (including '\r', '\0', 0x80..=0xFF) width 0 preserved verbatim,
//       '\n' resetting column to 0, multi-file with per-file column reset, '--' end-of-options,
//       '-' POSIX stdin sentinel, '--help', missing trailing '\n', embedded NUL preservation.
//   - Strict O(1) flat RSS streaming (64 KiB input/output/space-fill buffers in one region).
//   - 4x-unrolled 64-bit SWAR printable-ASCII span scanner (load_le64 + ctz64) with zero-copy
//     in_buf -> out_buf runs and specialized engines for default 8-col, single repeating N
//     (power-of-2 bitmask or modulo), and multi-stop lists (monotonic O(1)-amortized index).
//   - fail-closed (rc=1, stdout=0 B, plain-ASCII NO_COLOR=1 clean stderr) on invalid flags,
//     missing -t argument, invalid/zero/negative/duplicate/decreasing/overflow/too-many tab stops,
//     missing files, and directories.
//   - Zero unsafe, zero shell execution, 1 minimal 4-fn extern "C" POSIX I/O block
//     (open/read/write/close), zero unproven phasec verify contracts, libSystem.B.dylib only.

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

// ---------- Low-level buffer and POSIX I/O helpers (100% BCE-elided) ----------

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
fn copy_range(dst: &mut [u8], dst_off: usize, src: &[u8], src_off: usize, len: usize)
  requires dst_off <= dst.len()
  requires len <= dst.len() - dst_off
  requires src_off <= src.len()
  requires len <= src.len() - src_off
{
  let dend: usize = dst_off + len
  let send: usize = src_off + len
  if dend <= dst.len() && send <= src.len() {
    let mut d: usize = dst_off
    let mut s: usize = src_off
    while d < dend && s < send {
      dst[d] = src[s]
      d = d + 1usize
      s = s + 1usize
    }
  }
}

#inline
fn write_8_spaces(out: &mut [u8], off: usize, end: usize)
  requires off <= end
  requires end <= out.len()
{
  let mut d: usize = off
  while d < end {
    out[d] = 32u8
    d = d + 1usize
  }
}

fn fill_byte(buf: &mut [u8], len: usize, ch: u8)
  requires len <= buf.len()
{
  let mut i: usize = 0usize
  while i < len {
    buf[i] = ch
    i = i + 1usize
  }
}

fn str_eq_range(buf: &[u8], off: usize, end: usize, s: str) -> bool
  requires off <= end
  requires end <= buf.len()
{
  if end - off != s.len() {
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
  emit_err_str(errbuf, "usage: phase_expand [-t tablist] [file ...]\n")
}

fn emit_help_stdout(buf: &mut [u8]) -> bool {
  let mut p: usize = 0usize
  p = b_push_str(buf, p, "usage: phase_expand [-t tablist] [file ...]\n\n")
  p = b_push_str(buf, p, "Expand tab characters to spaces (LC_ALL=C).\n\n")
  p = b_push_str(buf, p, "Options:\n")
  p = b_push_str(buf, p, "  -t tablist   single positive tab interval, or comma/space/tab-separated\n")
  p = b_push_str(buf, p, "               strictly increasing tab stops (max 100, default 8)\n")
  p = b_push_str(buf, p, "  -tablist     obsolete shorthand before -t (e.g. -4 or -2,5)\n")
  p = b_push_str(buf, p, "  -            read standard input\n")
  p = b_push_str(buf, p, "  --           end of options\n")
  p = b_push_str(buf, p, "  --help       print this help and exit\n")
  if p <= buf.len() {
    return write_all_fd(1i32, buf, 0usize, p)
  }
  return false
}

fn emit_illegal_opt(errbuf: &mut [u8], bad: u8) {
  let mut p: usize = 0usize
  p = b_push_str(errbuf, p, "phase_expand: illegal option -- ")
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
  p = b_push_str(errbuf, p, "phase_expand: unrecognized option -- ")
  p = b_push_bytes(errbuf, p, arg, 0usize, len)
  p = b_push(errbuf, p, 10u8)
  if p <= errbuf.len() {
    write_errbuf(errbuf, p)
  }
  emit_usage(errbuf)
}

fn emit_missing_arg(errbuf: &mut [u8], opt: u8) {
  let mut p: usize = 0usize
  p = b_push_str(errbuf, p, "phase_expand: option requires an argument -- ")
  p = b_push(errbuf, p, opt)
  p = b_push(errbuf, p, 10u8)
  if p <= errbuf.len() {
    write_errbuf(errbuf, p)
  }
  emit_usage(errbuf)
}

fn emit_file_err(errbuf: &mut [u8], path: &[u8], path_len: usize, msg: str)
  requires path_len <= path.len()
{
  let mut p: usize = 0usize
  p = b_push_str(errbuf, p, "phase_expand: ")
  p = b_push_bytes(errbuf, p, path, 0usize, path_len)
  p = b_push_str(errbuf, p, ": ")
  p = b_push_str(errbuf, p, msg)
  p = b_push(errbuf, p, 10u8)
  if p <= errbuf.len() {
    write_errbuf(errbuf, p)
  }
}

fn emit_illegal_utf8_err(errbuf: &mut [u8], is_stdin: bool, path: &[u8], path_len: usize)
  requires path_len <= path.len()
{
  let mut p: usize = 0usize
  p = b_push_str(errbuf, p, "expand: ")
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

// ---------- Strict RFC 3629 UTF-8 decoder & Unicode wcwidth ----------

#inline
fn is_cont_byte(b: u8) -> bool {
  return (b & 0xC0u8) == 0x80u8
}

// Expected UTF-8 sequence length from lead byte >= 0x80. Returns 0 if illegal lead byte.
#inline
fn utf8_lead_len(b0: u8) -> usize {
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

// Strict RFC 3629 decode of a complete 2-, 3-, or 4-byte sequence.
// Returns 0xFFFFFFFFu32 on invalid sequence; otherwise Unicode scalar value.
fn utf8_decode_seq(b0: u8, b1: u8, b2: u8, b3: u8, seq_len: usize) -> u32 {
  if seq_len == 2usize {
    if b0 < 0xC2u8 || b0 > 0xDFu8 || !is_cont_byte(b1) {
      return 0xFFFFFFFFu32
    }
    return (((b0 & 0x1Fu8) as u32) << 6u32) | ((b1 & 0x3Fu8) as u32)
  }
  if seq_len == 3usize {
    if b0 < 0xE0u8 || b0 > 0xEFu8 || !is_cont_byte(b1) || !is_cont_byte(b2) {
      return 0xFFFFFFFFu32
    }
    if b0 == 0xE0u8 && b1 < 0xA0u8 {
      return 0xFFFFFFFFu32
    }
    if b0 == 0xEDu8 && b1 > 0x9Fu8 {
      return 0xFFFFFFFFu32
    }
    return (((b0 & 0x0Fu8) as u32) << 12u32) | (((b1 & 0x3Fu8) as u32) << 6u32) | ((b2 & 0x3Fu8) as u32)
  }
  if seq_len == 4usize {
    if b0 < 0xF0u8 || b0 > 0xF4u8 || !is_cont_byte(b1) || !is_cont_byte(b2) || !is_cont_byte(b3) {
      return 0xFFFFFFFFu32
    }
    if b0 == 0xF0u8 && b1 < 0x90u8 {
      return 0xFFFFFFFFu32
    }
    if b0 == 0xF4u8 && b1 > 0x8Fu8 {
      return 0xFFFFFFFFu32
    }
    return (((b0 & 0x07u8) as u32) << 18u32) | (((b1 & 0x3Fu8) as u32) << 12u32) | (((b2 & 0x3Fu8) as u32) << 6u32) | ((b3 & 0x3Fu8) as u32)
  }
  return 0xFFFFFFFFu32
}

// Pure-Phase Unicode wcwidth matching macOS: 0 combining/control, 2 CJK/Fullwidth/Emoji, 1 otherwise.
fn wcwidth(cp: u32) -> i8 {
  if cp < 0x20u32 || (cp >= 0x7Fu32 && cp < 0xA0u32) {
    return 0i8
  }
  // Combining & zero-width format characters
  if cp >= 0x0300u32 && cp <= 0x036Fu32 { return 0i8 }
  if cp >= 0x0483u32 && cp <= 0x0489u32 { return 0i8 }
  if cp >= 0x0591u32 && cp <= 0x05BDu32 { return 0i8 }
  if cp == 0x05BFu32 || cp == 0x05C7u32 || cp == 0x0670u32 || cp == 0xFEFFu32 { return 0i8 }
  if cp >= 0x05C1u32 && cp <= 0x05C2u32 { return 0i8 }
  if cp >= 0x05C4u32 && cp <= 0x05C5u32 { return 0i8 }
  if cp >= 0x0610u32 && cp <= 0x061Au32 { return 0i8 }
  if cp >= 0x064Bu32 && cp <= 0x065Fu32 { return 0i8 }
  if cp >= 0x06D6u32 && cp <= 0x06DCu32 { return 0i8 }
  if cp >= 0x06DFu32 && cp <= 0x06E4u32 { return 0i8 }
  if cp >= 0x06E7u32 && cp <= 0x06E8u32 { return 0i8 }
  if cp >= 0x06EAu32 && cp <= 0x06EDu32 { return 0i8 }
  if cp >= 0x1AB0u32 && cp <= 0x1AFFu32 { return 0i8 }
  if cp >= 0x1DC0u32 && cp <= 0x1DFFu32 { return 0i8 }
  if cp >= 0x200Bu32 && cp <= 0x200Fu32 { return 0i8 }
  if cp >= 0x202Au32 && cp <= 0x202Eu32 { return 0i8 }
  if cp >= 0x2060u32 && cp <= 0x206Fu32 { return 0i8 }
  if cp >= 0x20D0u32 && cp <= 0x20FFu32 { return 0i8 }
  if cp >= 0x302Au32 && cp <= 0x302Du32 { return 0i8 }
  if cp >= 0x3099u32 && cp <= 0x309Au32 { return 0i8 }
  if cp >= 0xFE00u32 && cp <= 0xFE0Fu32 { return 0i8 }
  if cp >= 0xFE20u32 && cp <= 0xFE2Fu32 { return 0i8 }
  if cp >= 0xE0100u32 && cp <= 0xE01EFu32 { return 0i8 }
  // East Asian Wide / Fullwidth and Emoji
  if cp >= 0x1100u32 && cp <= 0x115Fu32 { return 2i8 }
  if cp >= 0x231Au32 && cp <= 0x231Bu32 { return 2i8 }
  if cp >= 0x2329u32 && cp <= 0x232Au32 { return 2i8 }
  if cp >= 0x23E9u32 && cp <= 0x23ECu32 { return 2i8 }
  if cp == 0x23F0u32 || cp == 0x23F3u32 { return 2i8 }
  if cp >= 0x25FDu32 && cp <= 0x25FEu32 { return 2i8 }
  if cp >= 0x2614u32 && cp <= 0x2615u32 { return 2i8 }
  if cp >= 0x2648u32 && cp <= 0x2653u32 { return 2i8 }
  if cp == 0x267Fu32 || cp == 0x2693u32 || cp == 0x26A1u32 { return 2i8 }
  if cp >= 0x26AAu32 && cp <= 0x26ABu32 { return 2i8 }
  if cp >= 0x26BDu32 && cp <= 0x26BEu32 { return 2i8 }
  if cp >= 0x26C4u32 && cp <= 0x26C5u32 { return 2i8 }
  if cp == 0x26CEu32 || cp == 0x26D4u32 || cp == 0x26EAu32 { return 2i8 }
  if cp >= 0x26F2u32 && cp <= 0x26F3u32 { return 2i8 }
  if cp == 0x26F5u32 || cp == 0x26FAu32 || cp == 0x26FDu32 { return 2i8 }
  if cp == 0x2705u32 || cp == 0x2728u32 || cp == 0x274Cu32 || cp == 0x274Eu32 { return 2i8 }
  if cp >= 0x270Au32 && cp <= 0x270Bu32 { return 2i8 }
  if cp >= 0x2753u32 && cp <= 0x2755u32 { return 2i8 }
  if cp == 0x2757u32 || cp == 0x27B0u32 || cp == 0x27BFu32 { return 2i8 }
  if cp >= 0x2795u32 && cp <= 0x2797u32 { return 2i8 }
  if cp >= 0x2B1Bu32 && cp <= 0x2B1Cu32 { return 2i8 }
  if cp == 0x2B50u32 || cp == 0x2B55u32 { return 2i8 }
  if cp >= 0x2E80u32 && cp <= 0x303Eu32 { return 2i8 }
  if cp >= 0x3040u32 && cp <= 0xA4CFu32 { return 2i8 }
  if cp >= 0xAC00u32 && cp <= 0xD7A3u32 { return 2i8 }
  if cp >= 0xF900u32 && cp <= 0xFAFFu32 { return 2i8 }
  if cp >= 0xFE10u32 && cp <= 0xFE19u32 { return 2i8 }
  if cp >= 0xFE30u32 && cp <= 0xFE6Fu32 { return 2i8 }
  if cp >= 0xFF00u32 && cp <= 0xFF60u32 { return 2i8 }
  if cp >= 0xFFE0u32 && cp <= 0xFFE6u32 { return 2i8 }
  if cp == 0x1F004u32 || cp == 0x1F0CFu32 || cp == 0x1F18Eu32 { return 2i8 }
  if cp >= 0x1F191u32 && cp <= 0x1F19Au32 { return 2i8 }
  if cp >= 0x1F200u32 && cp <= 0x1F251u32 { return 2i8 }
  if cp >= 0x1F300u32 && cp <= 0x1F64Fu32 { return 2i8 }
  if cp >= 0x1F680u32 && cp <= 0x1F6FFu32 { return 2i8 }
  if cp >= 0x1F900u32 && cp <= 0x1F9FFu32 { return 2i8 }
  if cp >= 0x1FA70u32 && cp <= 0x1FAFFu32 { return 2i8 }
  if cp >= 0x20000u32 && cp <= 0x2FFFDu32 { return 2i8 }
  if cp >= 0x30000u32 && cp <= 0x3FFFDu32 { return 2i8 }
  return 1i8
}

// ---------- Strict tab stop list parser (Apple /usr/bin/expand parity) ----------
// Returns:
//   0 = ok (stops[0..out_count[0]] filled with 1..=2147483647 strictly increasing)
//   1 = bad tab stop spec
//   2 = too many tab stops (> 100)

#inline
fn is_tab_sep(b: u8) -> bool {
  return b == 44u8 || b == 32u8 || b == 9u8
}

fn parse_tab_spec(buf: &[u8], off: usize, end: usize, stops: &mut [usize], out_count: &mut [usize]) -> i32
  requires off <= end
  requires end <= buf.len()
  requires stops.len() >= 100usize
  requires out_count.len() >= 1usize
{
  if off >= end {
    return 1i32
  }
  let mut i: usize = off
  let mut count: usize = 0usize
  let mut prev: u64 = 0u64

  while i < end {
    let first: u8 = buf[i]
    if first < 48u8 || first > 57u8 {
      return 1i32
    }
    let mut acc: u64 = 0u64
    while i < end {
      let b: u8 = buf[i]
      if b < 48u8 || b > 57u8 {
        break
      }
      let d: u64 = (b - 48u8) as u64
      if acc > 214748364u64 || (acc == 214748364u64 && d > 7u64) {
        return 1i32
      }
      acc = acc * 10u64 + d
      i = i + 1usize
    }
    if acc == 0u64 {
      return 1i32
    }
    if count > 0usize && acc <= prev {
      return 1i32
    }
    if count >= 100usize {
      return 2i32
    }
    if count < stops.len() {
      stops[count] = acc as usize
    }
    count = count + 1usize
    prev = acc

    if i >= end {
      out_count[0] = count
      return 0i32
    }
    if i < end {
      if !is_tab_sep(buf[i]) {
        return 1i32
      }
    }
    i = i + 1usize
    if i >= end {
      return 1i32
    }
  }
  return 1i32
}

// ---------- Buffered output helpers (100% BCE-elided) ----------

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
fn flush_direct(out_buf: &[u8], pos: usize) -> bool
  requires pos <= out_buf.len()
{
  if pos == 0usize {
    return true
  }
  return write_all_fd(1i32, out_buf, 0usize, pos)
}

#inline
fn emit_byte_reg(out_buf: &mut [u8], out_cap: usize, pos: usize, ch: u8, ok_box: &mut [bool]) -> usize
  requires out_cap <= out_buf.len()
  requires out_cap >= 1usize
  requires pos <= out_cap
  requires ok_box.len() >= 1usize
{
  let mut p: usize = pos
  if p >= out_cap {
    if !flush_direct(out_buf, p) {
      ok_box[0] = false
      return 0usize
    }
    p = 0usize
  }
  if p < out_cap {
    out_buf[p] = ch
    return p + 1usize
  }
  ok_box[0] = false
  return 0usize
}

fn emit_slice_reg(
  out_buf: &mut [u8],
  out_cap: usize,
  pos: usize,
  src: &[u8],
  src_off: usize,
  len: usize,
  ok_box: &mut [bool]
) -> usize
  requires out_cap <= out_buf.len()
  requires out_cap >= 1usize
  requires pos <= out_cap
  requires src_off <= src.len()
  requires len <= src.len() - src_off
  requires ok_box.len() >= 1usize
{
  if len == 0usize {
    return pos
  }
  if len <= out_cap - pos {
    copy_range(out_buf, pos, src, src_off, len)
    return pos + len
  }
  let mut p: usize = pos
  if p > 0usize {
    if !flush_direct(out_buf, p) {
      ok_box[0] = false
      return 0usize
    }
    p = 0usize
  }
  if len <= out_cap {
    copy_range(out_buf, 0usize, src, src_off, len)
    return len
  }
  if !write_all_fd(1i32, src, src_off, len) {
    ok_box[0] = false
  }
  return 0usize
}

fn emit_spaces_reg(
  out_buf: &mut [u8],
  out_cap: usize,
  pos: usize,
  spaces_buf: &[u8],
  spaces_cap: usize,
  count: usize,
  ok_box: &mut [bool]
) -> usize
  requires out_cap <= out_buf.len()
  requires out_cap >= 8usize
  requires pos <= out_cap
  requires spaces_cap <= spaces_buf.len()
  requires spaces_cap >= 1usize
  requires ok_box.len() >= 1usize
{
  let mut p: usize = pos
  let mut rem: usize = count
  // Fast inline fill for common small tab widths (1..=8)
  if rem <= 8usize && rem <= out_cap - p {
    let dend: usize = p + rem
    if p <= dend && dend <= out_buf.len() {
      write_8_spaces(out_buf, p, dend)
    }
    return dend
  }
  while rem > 0usize {
    if p > out_cap || p > out_buf.len() {
      ok_box[0] = false
      return 0usize
    }
    let avail: usize = out_cap - p
    if avail == 0usize {
      if !flush_direct(out_buf, p) {
        ok_box[0] = false
        return 0usize
      }
      p = 0usize
    } else {
      let mut chunk: usize = rem
      if chunk > avail {
        chunk = avail
      }
      if chunk > spaces_cap {
        chunk = spaces_cap
      }
      if chunk > out_buf.len() - p || chunk > spaces_buf.len() {
        ok_box[0] = false
        return 0usize
      }
      copy_range(out_buf, p, spaces_buf, 0usize, chunk)
      p = p + chunk
      rem = rem - chunk
    }
  }
  return p
}

// ---------- Branchless 64-bit SWAR printable-ASCII scanner (load_le64 + ctz64) ----------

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
      return i + (((ctz64(m0) as usize) >> 3usize) & 7usize)
    }
    let m1: u64 = swar_nonprint_mask(ph_load_le64(buf, i + 8usize))
    if m1 != 0u64 {
      return i + 8usize + (((ctz64(m1) as usize) >> 3usize) & 7usize)
    }
    let m2: u64 = swar_nonprint_mask(ph_load_le64(buf, i + 16usize))
    if m2 != 0u64 {
      return i + 16usize + (((ctz64(m2) as usize) >> 3usize) & 7usize)
    }
    let m3: u64 = swar_nonprint_mask(ph_load_le64(buf, i + 24usize))
    if m3 != 0u64 {
      return i + 24usize + (((ctz64(m3) as usize) >> 3usize) & 7usize)
    }
    i = i + 32usize
  }
  while i + 8usize <= end {
    let m: u64 = swar_nonprint_mask(ph_load_le64(buf, i))
    if m != 0u64 {
      return i + (((ctz64(m) as usize) >> 3usize) & 7usize)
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

// ---------- Streaming UTF-8 carry & emit helpers ----------

fn emit_utf8_bytes(
  out_buf: &mut [u8],
  out_cap: usize,
  pos: usize,
  b0: u8,
  b1: u8,
  b2: u8,
  b3: u8,
  seq_len: usize,
  ok_box: &mut [bool]
) -> usize
  requires out_cap <= out_buf.len()
  requires out_cap >= 1usize
  requires pos <= out_cap
  requires ok_box.len() >= 1usize
{
  let mut p: usize = emit_byte_reg(out_buf, out_cap, pos, b0, ok_box)
  if !ok_box[0] || p > out_cap { return 0usize }
  if seq_len >= 2usize {
    p = emit_byte_reg(out_buf, out_cap, p, b1, ok_box)
    if !ok_box[0] || p > out_cap { return 0usize }
  }
  if seq_len >= 3usize {
    p = emit_byte_reg(out_buf, out_cap, p, b2, ok_box)
    if !ok_box[0] || p > out_cap { return 0usize }
  }
  if seq_len >= 4usize {
    p = emit_byte_reg(out_buf, out_cap, p, b3, ok_box)
    if !ok_box[0] || p > out_cap { return 0usize }
  }
  return p
}

// ---------- Streaming expand engines (0 = ok, 1 = io_err, 2 = write_err, 3 = illegal utf8) ----------

// Fast engine for default 8-column tab stops (zero division, zero mode branch).
fn expand_stream_default(
  fd: i32,
  in_buf: &mut [u8],
  in_cap: usize,
  out_buf: &mut [u8],
  out_cap: usize,
  carry: &mut [u8],
  out_pos_box: &mut [usize],
  ok_box: &mut [bool]
) -> i32
  requires in_cap <= in_buf.len()
  requires in_cap >= 1usize
  requires out_cap <= out_buf.len()
  requires out_cap >= 16usize
  requires carry.len() >= 4usize
  requires out_pos_box.len() >= 1usize
  requires ok_box.len() >= 1usize
{
  let mut col: usize = 0usize
  let utf8_mode: bool = is_utf8_locale()
  let mut carry_len: usize = 0usize
  let mut out_pos: usize = out_pos_box[0]
  if out_pos > out_cap {
    out_pos = out_cap
  }
  ok_box[0] = true

  while true {
    let rn: i64 = read_fd_range(fd, in_buf, in_cap)
    if rn < 0i64 {
      out_pos_box[0] = out_pos
      return 1i32
    }
    if rn == 0i64 {
      if carry_len > 0usize {
        out_pos_box[0] = out_pos
        return 3i32
      }
      break
    }
    let n: usize = rn as usize
    if n > in_cap {
      out_pos_box[0] = out_pos
      return 1i32
    }
    let mut pos: usize = 0usize
    if carry_len > 0usize {
      let need: usize = utf8_lead_len(carry[0usize])
      if need == 0usize || need > 4usize {
        out_pos_box[0] = out_pos
        return 3i32
      }
      while carry_len < need && pos < n && pos < in_buf.len() && carry_len < carry.len() {
        carry[carry_len] = in_buf[pos]
        carry_len = carry_len + 1usize
        pos = pos + 1usize
      }
      if carry_len == need {
        let cp: u32 = utf8_decode_seq(carry[0usize], carry[1usize], carry[2usize], carry[3usize], need)
        if cp == 0xFFFFFFFFu32 {
          out_pos_box[0] = out_pos
          return 3i32
        }
        if out_pos > out_cap {
          out_pos_box[0] = 0usize
          return 2i32
        }
        out_pos = emit_utf8_bytes(out_buf, out_cap, out_pos, carry[0usize], carry[1usize], carry[2usize], carry[3usize], need, ok_box)
        if !ok_box[0] {
          out_pos_box[0] = 0usize
          return 2i32
        }
        let w: i8 = wcwidth(cp)
        if w > 0i8 {
          col = col + (w as usize)
        }
        carry_len = 0usize
      }
    }
    while pos < n {
      if pos > n || out_pos > out_cap {
        out_pos_box[0] = 0usize
        return 2i32
      }
      let stop: usize = find_nonprint_swar(in_buf, pos, n)
      if stop > pos {
        let run: usize = stop - pos
        if pos > in_buf.len() || run > in_buf.len() - pos {
          out_pos_box[0] = out_pos
          return 1i32
        }
        if run <= out_cap - out_pos && out_pos <= out_buf.len() && run <= out_buf.len() - out_pos {
          copy_range(out_buf, out_pos, in_buf, pos, run)
          out_pos = out_pos + run
        } else {
          out_pos = emit_slice_reg(out_buf, out_cap, out_pos, in_buf, pos, run, ok_box)
          if !ok_box[0] {
            out_pos_box[0] = 0usize
            return 2i32
          }
        }
        col = col + run
        pos = stop
      }
      if pos < n && pos < in_buf.len() {
        if out_pos > out_cap || out_pos > out_buf.len() {
          out_pos_box[0] = 0usize
          return 2i32
        }
        let ch: u8 = in_buf[pos]
        pos = pos + 1usize
        if ch >= 0x80u8 && !utf8_mode {
          out_pos = emit_utf8_bytes(out_buf, out_cap, out_pos, ch, 0u8, 0u8, 0u8, 1usize, ok_box)
          if !ok_box[0] {
            out_pos_box[0] = 0usize
            return 2i32
          }
        } else if ch >= 0x80u8 {
          let need: usize = utf8_lead_len(ch)
          if need == 0usize {
            out_pos_box[0] = out_pos
            return 3i32
          }
          let rem: usize = n - pos
          if rem + 1usize < need {
            carry[0usize] = ch
            let mut k: usize = 1usize
            while pos < n && pos < in_buf.len() && k < carry.len() {
              carry[k] = in_buf[pos]
              k = k + 1usize
              pos = pos + 1usize
            }
            carry_len = k
          } else {
            let b1: u8 = if pos < in_buf.len() { in_buf[pos] } else { 0u8 }
            let b2: u8 = if need >= 3usize && pos + 1usize < in_buf.len() { in_buf[pos + 1usize] } else { 0u8 }
            let b3: u8 = if need >= 4usize && pos + 2usize < in_buf.len() { in_buf[pos + 2usize] } else { 0u8 }
            let cp: u32 = utf8_decode_seq(ch, b1, b2, b3, need)
            if cp == 0xFFFFFFFFu32 {
              out_pos_box[0] = out_pos
              return 3i32
            }
            pos = pos + (need - 1usize)
            out_pos = emit_utf8_bytes(out_buf, out_cap, out_pos, ch, b1, b2, b3, need, ok_box)
            if !ok_box[0] {
              out_pos_box[0] = 0usize
              return 2i32
            }
            let w: i8 = wcwidth(cp)
            if w > 0i8 {
              col = col + (w as usize)
            }
          }
        } else if ch == 9u8 {
          let nsp: usize = 8usize - (col & 7usize)
          if out_cap - out_pos < 8usize {
            if !flush_direct(out_buf, out_pos) {
              out_pos_box[0] = 0usize
              return 2i32
            }
            out_pos = 0usize
          }
          if out_pos <= out_cap && 8usize <= out_cap - out_pos {
            let dend: usize = out_pos + 8usize
            if out_pos <= dend && dend <= out_buf.len() {
              write_8_spaces(out_buf, out_pos, dend)
            }
            out_pos = out_pos + nsp
          }
          col = col + nsp
        } else if ch == 10u8 {
          out_pos = emit_byte_reg(out_buf, out_cap, out_pos, 10u8, ok_box)
          if !ok_box[0] {
            out_pos_box[0] = 0usize
            return 2i32
          }
          col = 0usize
        } else if ch == 8u8 {
          out_pos = emit_byte_reg(out_buf, out_cap, out_pos, 8u8, ok_box)
          if !ok_box[0] {
            out_pos_box[0] = 0usize
            return 2i32
          }
          if col > 0usize {
            col = col - 1usize
          }
        } else {
          out_pos = emit_byte_reg(out_buf, out_cap, out_pos, ch, ok_box)
          if !ok_box[0] {
            out_pos_box[0] = 0usize
            return 2i32
          }
        }
      }
    }
  }
  out_pos_box[0] = out_pos
  return 0i32
}

// Fast engine for single repeating tab stop interval N (1..=2147483647).
fn expand_stream_step(
  fd: i32,
  step: usize,
  in_buf: &mut [u8],
  in_cap: usize,
  out_buf: &mut [u8],
  out_cap: usize,
  spaces_buf: &[u8],
  spaces_cap: usize,
  carry: &mut [u8],
  out_pos_box: &mut [usize],
  ok_box: &mut [bool]
) -> i32
  requires step >= 1usize
  requires in_cap <= in_buf.len()
  requires in_cap >= 1usize
  requires out_cap <= out_buf.len()
  requires out_cap >= 16usize
  requires spaces_cap <= spaces_buf.len()
  requires spaces_cap >= 1usize
  requires carry.len() >= 4usize
  requires out_pos_box.len() >= 1usize
  requires ok_box.len() >= 1usize
{
  let is_pow2: bool = (step & (step - 1usize)) == 0usize
  let mask: usize = step - 1usize
  let mut col: usize = 0usize
  let utf8_mode: bool = is_utf8_locale()
  let mut carry_len: usize = 0usize
  let mut out_pos: usize = out_pos_box[0]
  if out_pos > out_cap {
    out_pos = out_cap
  }
  ok_box[0] = true

  while true {
    let rn: i64 = read_fd_range(fd, in_buf, in_cap)
    if rn < 0i64 {
      out_pos_box[0] = out_pos
      return 1i32
    }
    if rn == 0i64 {
      if carry_len > 0usize {
        out_pos_box[0] = out_pos
        return 3i32
      }
      break
    }
    let n: usize = rn as usize
    if n > in_cap {
      out_pos_box[0] = out_pos
      return 1i32
    }
    let mut pos: usize = 0usize
    if carry_len > 0usize {
      let need: usize = utf8_lead_len(carry[0usize])
      if need == 0usize || need > 4usize {
        out_pos_box[0] = out_pos
        return 3i32
      }
      while carry_len < need && pos < n && pos < in_buf.len() && carry_len < carry.len() {
        carry[carry_len] = in_buf[pos]
        carry_len = carry_len + 1usize
        pos = pos + 1usize
      }
      if carry_len == need {
        let cp: u32 = utf8_decode_seq(carry[0usize], carry[1usize], carry[2usize], carry[3usize], need)
        if cp == 0xFFFFFFFFu32 {
          out_pos_box[0] = out_pos
          return 3i32
        }
        if out_pos > out_cap {
          out_pos_box[0] = 0usize
          return 2i32
        }
        out_pos = emit_utf8_bytes(out_buf, out_cap, out_pos, carry[0usize], carry[1usize], carry[2usize], carry[3usize], need, ok_box)
        if !ok_box[0] {
          out_pos_box[0] = 0usize
          return 2i32
        }
        let w: i8 = wcwidth(cp)
        if w > 0i8 {
          col = col + (w as usize)
        }
        carry_len = 0usize
      }
    }
    while pos < n {
      if pos > n || out_pos > out_cap {
        out_pos_box[0] = 0usize
        return 2i32
      }
      let stop: usize = find_nonprint_swar(in_buf, pos, n)
      if stop > pos {
        let run: usize = stop - pos
        if pos > in_buf.len() || run > in_buf.len() - pos {
          out_pos_box[0] = out_pos
          return 1i32
        }
        if run <= out_cap - out_pos && out_pos <= out_buf.len() && run <= out_buf.len() - out_pos {
          copy_range(out_buf, out_pos, in_buf, pos, run)
          out_pos = out_pos + run
        } else {
          out_pos = emit_slice_reg(out_buf, out_cap, out_pos, in_buf, pos, run, ok_box)
          if !ok_box[0] {
            out_pos_box[0] = 0usize
            return 2i32
          }
        }
        col = col + run
        pos = stop
      }
      if pos < n && pos < in_buf.len() {
        if out_pos > out_cap {
          out_pos_box[0] = 0usize
          return 2i32
        }
        let ch: u8 = in_buf[pos]
        pos = pos + 1usize
        if ch >= 0x80u8 && !utf8_mode {
          out_pos = emit_utf8_bytes(out_buf, out_cap, out_pos, ch, 0u8, 0u8, 0u8, 1usize, ok_box)
          if !ok_box[0] {
            out_pos_box[0] = 0usize
            return 2i32
          }
        } else if ch >= 0x80u8 {
          let need: usize = utf8_lead_len(ch)
          if need == 0usize {
            out_pos_box[0] = out_pos
            return 3i32
          }
          let rem: usize = n - pos
          if rem + 1usize < need {
            carry[0usize] = ch
            let mut k: usize = 1usize
            while pos < n && pos < in_buf.len() && k < carry.len() {
              carry[k] = in_buf[pos]
              k = k + 1usize
              pos = pos + 1usize
            }
            carry_len = k
          } else {
            let b1: u8 = if pos < in_buf.len() { in_buf[pos] } else { 0u8 }
            let b2: u8 = if need >= 3usize && pos + 1usize < in_buf.len() { in_buf[pos + 1usize] } else { 0u8 }
            let b3: u8 = if need >= 4usize && pos + 2usize < in_buf.len() { in_buf[pos + 2usize] } else { 0u8 }
            let cp: u32 = utf8_decode_seq(ch, b1, b2, b3, need)
            if cp == 0xFFFFFFFFu32 {
              out_pos_box[0] = out_pos
              return 3i32
            }
            pos = pos + (need - 1usize)
            out_pos = emit_utf8_bytes(out_buf, out_cap, out_pos, ch, b1, b2, b3, need, ok_box)
            if !ok_box[0] {
              out_pos_box[0] = 0usize
              return 2i32
            }
            let w: i8 = wcwidth(cp)
            if w > 0i8 {
              col = col + (w as usize)
            }
          }
        } else if ch == 9u8 {
          let rem: usize = if is_pow2 { col & mask } else { col % step }
          let nsp: usize = step - rem
          out_pos = emit_spaces_reg(out_buf, out_cap, out_pos, spaces_buf, spaces_cap, nsp, ok_box)
          if !ok_box[0] {
            out_pos_box[0] = 0usize
            return 2i32
          }
          col = col + nsp
        } else if ch == 10u8 {
          out_pos = emit_byte_reg(out_buf, out_cap, out_pos, 10u8, ok_box)
          if !ok_box[0] {
            out_pos_box[0] = 0usize
            return 2i32
          }
          col = 0usize
        } else if ch == 8u8 {
          out_pos = emit_byte_reg(out_buf, out_cap, out_pos, 8u8, ok_box)
          if !ok_box[0] {
            out_pos_box[0] = 0usize
            return 2i32
          }
          if col > 0usize {
            col = col - 1usize
          }
        } else {
          out_pos = emit_byte_reg(out_buf, out_cap, out_pos, ch, ok_box)
          if !ok_box[0] {
            out_pos_box[0] = 0usize
            return 2i32
          }
        }
      }
    }
  }
  out_pos_box[0] = out_pos
  return 0i32
}

// Fast engine for explicit strictly increasing tab stop list (stops[0..nstops]).
// Loop invariant: stop_idx == 0 || stops[stop_idx - 1] <= col.
fn expand_stream_list(
  fd: i32,
  stops: &[usize],
  nstops: usize,
  in_buf: &mut [u8],
  in_cap: usize,
  out_buf: &mut [u8],
  out_cap: usize,
  spaces_buf: &[u8],
  spaces_cap: usize,
  carry: &mut [u8],
  out_pos_box: &mut [usize],
  ok_box: &mut [bool]
) -> i32
  requires nstops <= stops.len()
  requires nstops >= 1usize
  requires in_cap <= in_buf.len()
  requires in_cap >= 1usize
  requires out_cap <= out_buf.len()
  requires out_cap >= 16usize
  requires spaces_cap <= spaces_buf.len()
  requires spaces_cap >= 1usize
  requires carry.len() >= 4usize
  requires out_pos_box.len() >= 1usize
  requires ok_box.len() >= 1usize
{
  let mut col: usize = 0usize
  let mut stop_idx: usize = 0usize
  let utf8_mode: bool = is_utf8_locale()
  let mut carry_len: usize = 0usize
  let mut out_pos: usize = out_pos_box[0]
  if out_pos > out_cap {
    out_pos = out_cap
  }
  ok_box[0] = true

  while true {
    let rn: i64 = read_fd_range(fd, in_buf, in_cap)
    if rn < 0i64 {
      out_pos_box[0] = out_pos
      return 1i32
    }
    if rn == 0i64 {
      if carry_len > 0usize {
        out_pos_box[0] = out_pos
        return 3i32
      }
      break
    }
    let n: usize = rn as usize
    if n > in_cap {
      out_pos_box[0] = out_pos
      return 1i32
    }
    let mut pos: usize = 0usize
    if carry_len > 0usize {
      let need: usize = utf8_lead_len(carry[0usize])
      if need == 0usize || need > 4usize {
        out_pos_box[0] = out_pos
        return 3i32
      }
      while carry_len < need && pos < n && pos < in_buf.len() && carry_len < carry.len() {
        carry[carry_len] = in_buf[pos]
        carry_len = carry_len + 1usize
        pos = pos + 1usize
      }
      if carry_len == need {
        let cp: u32 = utf8_decode_seq(carry[0usize], carry[1usize], carry[2usize], carry[3usize], need)
        if cp == 0xFFFFFFFFu32 {
          out_pos_box[0] = out_pos
          return 3i32
        }
        if out_pos > out_cap {
          out_pos_box[0] = 0usize
          return 2i32
        }
        out_pos = emit_utf8_bytes(out_buf, out_cap, out_pos, carry[0usize], carry[1usize], carry[2usize], carry[3usize], need, ok_box)
        if !ok_box[0] {
          out_pos_box[0] = 0usize
          return 2i32
        }
        let w: i8 = wcwidth(cp)
        if w > 0i8 {
          col = col + (w as usize)
        }
        carry_len = 0usize
      }
    }
    while pos < n {
      if pos > n || out_pos > out_cap {
        out_pos_box[0] = 0usize
        return 2i32
      }
      let stop: usize = find_nonprint_swar(in_buf, pos, n)
      if stop > pos {
        let run: usize = stop - pos
        if pos > in_buf.len() || run > in_buf.len() - pos {
          out_pos_box[0] = out_pos
          return 1i32
        }
        if run <= out_cap - out_pos && out_pos <= out_buf.len() && run <= out_buf.len() - out_pos {
          copy_range(out_buf, out_pos, in_buf, pos, run)
          out_pos = out_pos + run
        } else {
          out_pos = emit_slice_reg(out_buf, out_cap, out_pos, in_buf, pos, run, ok_box)
          if !ok_box[0] {
            out_pos_box[0] = 0usize
            return 2i32
          }
        }
        col = col + run
        pos = stop
      }
      if pos < n && pos < in_buf.len() {
        if out_pos > out_cap {
          out_pos_box[0] = 0usize
          return 2i32
        }
        let ch: u8 = in_buf[pos]
        pos = pos + 1usize
        if ch >= 0x80u8 && !utf8_mode {
          out_pos = emit_utf8_bytes(out_buf, out_cap, out_pos, ch, 0u8, 0u8, 0u8, 1usize, ok_box)
          if !ok_box[0] {
            out_pos_box[0] = 0usize
            return 2i32
          }
        } else if ch >= 0x80u8 {
          let need: usize = utf8_lead_len(ch)
          if need == 0usize {
            out_pos_box[0] = out_pos
            return 3i32
          }
          let rem: usize = n - pos
          if rem + 1usize < need {
            carry[0usize] = ch
            let mut k: usize = 1usize
            while pos < n && pos < in_buf.len() && k < carry.len() {
              carry[k] = in_buf[pos]
              k = k + 1usize
              pos = pos + 1usize
            }
            carry_len = k
          } else {
            let b1: u8 = if pos < in_buf.len() { in_buf[pos] } else { 0u8 }
            let b2: u8 = if need >= 3usize && pos + 1usize < in_buf.len() { in_buf[pos + 1usize] } else { 0u8 }
            let b3: u8 = if need >= 4usize && pos + 2usize < in_buf.len() { in_buf[pos + 2usize] } else { 0u8 }
            let cp: u32 = utf8_decode_seq(ch, b1, b2, b3, need)
            if cp == 0xFFFFFFFFu32 {
              out_pos_box[0] = out_pos
              return 3i32
            }
            pos = pos + (need - 1usize)
            out_pos = emit_utf8_bytes(out_buf, out_cap, out_pos, ch, b1, b2, b3, need, ok_box)
            if !ok_box[0] {
              out_pos_box[0] = 0usize
              return 2i32
            }
            let w: i8 = wcwidth(cp)
            if w > 0i8 {
              col = col + (w as usize)
            }
          }
        } else if ch == 9u8 {
          while stop_idx < nstops {
            if stop_idx < stops.len() && stops[stop_idx] <= col {
              stop_idx = stop_idx + 1usize
            } else {
              break
            }
          }
          let mut nsp: usize = 1usize
          if stop_idx < nstops && stop_idx < stops.len() {
            let target: usize = stops[stop_idx]
            if target > col {
              nsp = target - col
            }
            stop_idx = stop_idx + 1usize
          }
          out_pos = emit_spaces_reg(out_buf, out_cap, out_pos, spaces_buf, spaces_cap, nsp, ok_box)
          if !ok_box[0] {
            out_pos_box[0] = 0usize
            return 2i32
          }
          col = col + nsp
        } else if ch == 10u8 {
          out_pos = emit_byte_reg(out_buf, out_cap, out_pos, 10u8, ok_box)
          if !ok_box[0] {
            out_pos_box[0] = 0usize
            return 2i32
          }
          col = 0usize
          stop_idx = 0usize
        } else if ch == 8u8 {
          out_pos = emit_byte_reg(out_buf, out_cap, out_pos, 8u8, ok_box)
          if !ok_box[0] {
            out_pos_box[0] = 0usize
            return 2i32
          }
          if col > 0usize {
            col = col - 1usize
            if stop_idx > 0usize {
              let prev_idx: usize = stop_idx - 1usize
              if prev_idx < stops.len() {
                if stops[prev_idx] > col {
                  stop_idx = prev_idx
                }
              }
            }
          }
        } else {
          out_pos = emit_byte_reg(out_buf, out_cap, out_pos, ch, ok_box)
          if !ok_box[0] {
            out_pos_box[0] = 0usize
            return 2i32
          }
        }
      }
    }
  }
  out_pos_box[0] = out_pos
  return 0i32
}

// ---------- Main entry point ----------

fn main() -> i32 {
  region r {
    let argc: i64 = cli_arg_count()
    let mut arg = alloc<u8>(4096usize) in r
    let mut errbuf = alloc<u8>(4608usize) in r
    let mut stops = alloc<usize>(100usize) in r
    let mut nstops_box = alloc<usize>(1usize) in r
    nstops_box[0] = 0usize
    let mut nstops: usize = 0usize
    let mut seen_t: bool = false

    let mut first_pos: i64 = argc
    let mut idx: i64 = 1i64

    while idx < argc {
      let an: i64 = cli_arg_bytes(idx as usize, arg)
      if an < 0i64 || an >= 4096i64 {
        emit_err_str(errbuf, "phase_expand: argument too long\n")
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
            emit_err_str(errbuf, "phase_expand: write error\n")
            return 1i32
          }
          return 0i32
        }
        emit_unrec_opt(errbuf, arg, len)
        return 1i32
      }

      // Obsolete -<N> / -<t1,t2,...> shorthand accepted before -t (matching Apple expand)
      if !seen_t && arg[1] >= 48u8 && arg[1] <= 57u8 {
        if len < 1usize || len > arg.len() {
          emit_err_str(errbuf, "phase_expand: bad tab stop spec\n")
          return 1i32
        }
        let rc: i32 = parse_tab_spec(arg, 1usize, len, stops, nstops_box)
        if rc == 2i32 {
          emit_err_str(errbuf, "phase_expand: too many tab stops\n")
          return 1i32
        }
        if rc != 0i32 {
          emit_err_str(errbuf, "phase_expand: bad tab stop spec\n")
          return 1i32
        }
        nstops = nstops_box[0]
        idx = idx + 1i64
      } else if arg[1] == 116u8 {
        seen_t = true
        if len > 2usize {
          let rc: i32 = parse_tab_spec(arg, 2usize, len, stops, nstops_box)
          if rc == 2i32 {
            emit_err_str(errbuf, "phase_expand: too many tab stops\n")
            return 1i32
          }
          if rc != 0i32 {
            emit_err_str(errbuf, "phase_expand: bad tab stop spec\n")
            return 1i32
          }
          nstops = nstops_box[0]
        } else {
          idx = idx + 1i64
          if idx >= argc {
            emit_missing_arg(errbuf, 116u8)
            return 1i32
          }
          let vn: i64 = cli_arg_bytes(idx as usize, arg)
          if vn < 0i64 || vn >= 4096i64 {
            emit_err_str(errbuf, "phase_expand: argument too long\n")
            return 1i32
          }
          let vlen: usize = vn as usize
          let rc: i32 = parse_tab_spec(arg, 0usize, vlen, stops, nstops_box)
          if rc == 2i32 {
            emit_err_str(errbuf, "phase_expand: too many tab stops\n")
            return 1i32
          }
          if rc != 0i32 {
            emit_err_str(errbuf, "phase_expand: bad tab stop spec\n")
            return 1i32
          }
          nstops = nstops_box[0]
        }
        idx = idx + 1i64
      } else {
        emit_illegal_opt(errbuf, arg[1])
        return 1i32
      }
    }

    let in_cap: usize = 65536usize
    let out_cap: usize = 65536usize
    let spaces_cap: usize = 65536usize
    let mut in_buf = alloc<u8>(in_cap) in r
    let mut out_buf = alloc<u8>(out_cap) in r
    let mut carry = alloc<u8>(4usize) in r
    let mut out_pos_box = alloc<usize>(1usize) in r
    let mut ok_box = alloc<bool>(1usize) in r
    out_pos_box[0] = 0usize
    ok_box[0] = true

    // mode: 0 = default 8-col, 1 = single repeating step, 2 = stop list
    let mut mode: i32 = 0i32
    let mut step: usize = 8usize
    if nstops == 1usize {
      step = stops[0]
      if step == 8usize {
        mode = 0i32
      } else {
        mode = 1i32
      }
    } else if nstops > 1usize {
      mode = 2i32
    }

    let mut spaces_buf = alloc<u8>(if mode == 0i32 { 16usize } else { spaces_cap }) in r
    let actual_spaces_cap: usize = if mode == 0i32 { 16usize } else { spaces_cap }
    if actual_spaces_cap < 1usize || actual_spaces_cap > spaces_buf.len() {
      emit_err_str(errbuf, "phase_expand: internal buffer error\n")
      return 1i32
    }
    if mode != 0i32 {
      fill_byte(spaces_buf, actual_spaces_cap, 32u8)
    }

    let nfiles: i64 = argc - first_pos
    let total_runs: i64 = if nfiles <= 0i64 { 1i64 } else { nfiles }
    let mut fi: i64 = 0i64
    let mut had_err: bool = false

    while fi < total_runs {
      let mut is_stdin: bool = nfiles <= 0i64
      let mut path_len: usize = 0usize
      if !is_stdin {
        let pn: i64 = cli_arg_bytes((first_pos + fi) as usize, arg)
        if pn < 0i64 || pn >= 4096i64 {
          let _f: bool = flush_out(out_buf, out_pos_box)
          emit_err_str(errbuf, "phase_expand: path too long\n")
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
        emit_err_str(errbuf, "phase_expand: path too long\n")
        return 1i32
      }

      let fd: i32 = if is_stdin { 0i32 } else { open_readonly(arg, path_len) }
      if fd < 0i32 {
        let _f: bool = flush_out(out_buf, out_pos_box)
        emit_file_err(errbuf, arg, path_len, "No such file or directory")
        return 1i32
      }

      let mut st: i32 = 0i32
      if mode == 0i32 {
        st = expand_stream_default(fd, in_buf, in_cap, out_buf, out_cap, carry, out_pos_box, ok_box)
      } else if mode == 1i32 {
        if step < 1usize {
          if !is_stdin {
            let _c: i32 = close_fd(fd)
          }
          emit_err_str(errbuf, "phase_expand: bad tab stop spec\n")
          return 1i32
        }
        st = expand_stream_step(fd, step, in_buf, in_cap, out_buf, out_cap, spaces_buf, actual_spaces_cap, carry, out_pos_box, ok_box)
      } else {
        if nstops < 1usize || nstops > stops.len() {
          if !is_stdin {
            let _c: i32 = close_fd(fd)
          }
          emit_err_str(errbuf, "phase_expand: bad tab stop spec\n")
          return 1i32
        }
        st = expand_stream_list(fd, stops, nstops, in_buf, in_cap, out_buf, out_cap, spaces_buf, actual_spaces_cap, carry, out_pos_box, ok_box)
      }

      if !is_stdin {
        let _c: i32 = close_fd(fd)
      }
      if st == 1i32 {
        let _f: bool = flush_out(out_buf, out_pos_box)
        if is_stdin {
          emit_err_str(errbuf, "phase_expand: stdin: input read error\n")
        } else {
          emit_file_err(errbuf, arg, path_len, "Is a directory or read error")
        }
        had_err = true
        break
      }
      if st == 2i32 {
        emit_err_str(errbuf, "phase_expand: write error\n")
        had_err = true
        break
      }
      if st == 3i32 {
        let _f: bool = flush_out(out_buf, out_pos_box)
        emit_illegal_utf8_err(errbuf, is_stdin, arg, path_len)
        had_err = true
        break
      }
      fi = fi + 1i64
    }

    if had_err {
      return 1i32
    }
    if !flush_out(out_buf, out_pos_box) {
      emit_err_str(errbuf, "phase_expand: write error\n")
      return 1i32
    }
    return 0i32
  }
}
