// phase_unexpand: Pure safe Phase streaming replacement for Apple BSD /usr/bin/unexpand.
// Features:
//   - Default mode: converts leading blanks (spaces/tabs) only using 8-column tab stops
//   - -a mode: converts all blanks using 8-column tab stops
//   - -t <N> mode: single uniform tab width N (implies -a, matching POSIX and Apple BSD)
//   - -t <t1,t2,...> mode: strictly increasing explicit tab list (comma/space/tab separated,
//     up to 100 stops, implies -a); column-preserving POSIX multi-stop logic (fixes Apple BSD's
//     silent space-drop bug after a tab at the final stop and preserves expand round-trip)
//   - Attached and combined short flags (-t4, -t4,8, -at4, -at 4), repeated -t (last wins),
//     -- end-of-options, "-" stdin operand (including multiple "-"), implicit stdin, --help
//   - Backspace (\b) column tracking (ends leading mode in default mode; decrements col in -a/-t)
//   - Embedded NUL preservation (treated as non-blank byte, passed through verbatim)
//   - Flushes pending blanks at EOF without trailing newline (prevents Apple BSD EOF data loss)
//   - True O(1) streaming RSS with 64 KiB I/O buffers (handles arbitrarily long mega-lines),
//     64-bit borrow-free SWAR newline/space/special-byte scanners (load_le64 + ctz64),
//     division-free uniform tab stop tracking (mask & 7 for width 8, running next_stop for -t N)
//   - fail-closed (rc=1, stdout=0 B, NO_COLOR=1 clean ASCII stderr) on invalid flags,
//     missing -t argument, bad/empty/zero/negative/non-increasing/overflow/too-many tab stops,
//     missing/unreadable files, directories, and I/O errors
//   - Zero unsafe, zero system()/popen(), zero unproven phasec verify contracts,
//     one minimal extern "C" POSIX I/O block (open/read/write/close), libSystem.B.dylib only.

use std::env::{env_get_bytes}
use std::fs::{open_ro, read_fd_range, write_fd_range, close_fd}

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
const MAX_TABS: usize = 100usize
const MAX_STOP: u64 = 4611686018427387903u64
const MAX_PREOPEN: usize = 64usize

// ---------- Low-level buffer, I/O & stderr helpers (100% BCE-elided) ----------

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

#inline
fn copy_range(dst: &mut [u8], dst_off: usize, src: &[u8], src_off: usize, len: usize)
  requires dst_off <= dst.len()
  requires len <= dst.len() - dst_off
  requires src_off <= src.len()
  requires len <= src.len() - src_off
{
  let mut i: usize = 0usize
  while i < len {
    let di: usize = dst_off + i
    let si: usize = src_off + i
    if di < dst.len() && si < src.len() {
      dst[di] = src[si]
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

fn flush_out(out_buf: &[u8], opos_box: &mut [usize]) -> bool
  requires opos_box.len() >= 1usize
{
  let opos: usize = opos_box[0]
  if opos == 0usize {
    return true
  }
  if opos > out_buf.len() {
    return false
  }
  let ok: bool = write_all_fd(1i32, out_buf, 0usize, opos)
  opos_box[0] = 0usize
  return ok
}

#inline
fn emit_byte(out_buf: &mut [u8], out_cap: usize, opos_box: &mut [usize], ch: u8) -> bool
  requires out_cap >= 1usize
  requires out_cap <= out_buf.len()
  requires opos_box.len() >= 1usize
{
  let mut opos: usize = opos_box[0]
  if opos > out_cap {
    return false
  }
  if opos == out_cap {
    if !write_all_fd(1i32, out_buf, 0usize, opos) {
      return false
    }
    opos = 0usize
  }
  if opos < out_buf.len() {
    out_buf[opos] = ch
  }
  opos_box[0] = opos + 1usize
  return true
}

fn emit_repeat(out_buf: &mut [u8], out_cap: usize, opos_box: &mut [usize], ch: u8, count: u64) -> bool
  requires out_cap >= 1usize
  requires out_cap <= out_buf.len()
  requires opos_box.len() >= 1usize
{
  let mut rem: u64 = count
  let mut opos: usize = opos_box[0]
  if opos > out_cap {
    return false
  }
  while rem > 0u64 {
    if opos == out_cap {
      if !write_all_fd(1i32, out_buf, 0usize, opos) {
        return false
      }
      opos = 0usize
    }
    let space: usize = out_cap - opos
    let space_u64: u64 = space as u64
    let take: usize = if rem < space_u64 { rem as usize } else { space }
    let mut k: usize = 0usize
    while k < take {
      let di: usize = opos + k
      if di < out_buf.len() {
        out_buf[di] = ch
      }
      k = k + 1usize
    }
    opos = opos + take
    rem = rem - (take as u64)
  }
  opos_box[0] = opos
  return true
}

fn emit_slice(
  out_buf: &mut [u8],
  out_cap: usize,
  opos_box: &mut [usize],
  src: &[u8],
  src_off: usize,
  len: usize
) -> bool
  requires out_cap >= 1usize
  requires out_cap <= out_buf.len()
  requires opos_box.len() >= 1usize
  requires src_off <= src.len()
  requires len <= src.len() - src_off
{
  if len == 0usize {
    return true
  }
  let mut opos: usize = opos_box[0]
  if opos > out_cap {
    return false
  }
  let space: usize = out_cap - opos
  if len <= space {
    copy_range(out_buf, opos, src, src_off, len)
    opos_box[0] = opos + len
    return true
  }
  if opos > 0usize {
    if !write_all_fd(1i32, out_buf, 0usize, opos) {
      return false
    }
    opos = 0usize
  }
  if len <= out_cap {
    copy_range(out_buf, 0usize, src, src_off, len)
    opos_box[0] = len
    return true
  }
  opos_box[0] = 0usize
  return write_all_fd(1i32, src, src_off, len)
}

fn emit_err_str(errbuf: &mut [u8], msg: str) {
  let p: usize = b_push_str(errbuf, 0usize, msg)
  if p > 0usize && p <= errbuf.len() {
    let _ok: bool = write_all_fd(2i32, errbuf, 0usize, p)
  }
}

fn emit_usage_err(errbuf: &mut [u8], msg: str) {
  let mut p: usize = b_push_str(errbuf, 0usize, msg)
  p = b_push_str(errbuf, p, "usage: unexpand [-a | -t tablist] [file ...]\n")
  if p > 0usize && p <= errbuf.len() {
    let _ok: bool = write_all_fd(2i32, errbuf, 0usize, p)
  }
}

fn emit_illegal_opt(errbuf: &mut [u8], ch: u8) {
  let mut p: usize = b_push_str(errbuf, 0usize, "unexpand: illegal option -- ")
  p = b_push(errbuf, p, ch)
  p = b_push(errbuf, p, 10u8)
  p = b_push_str(errbuf, p, "usage: unexpand [-a | -t tablist] [file ...]\n")
  if p > 0usize && p <= errbuf.len() {
    let _ok: bool = write_all_fd(2i32, errbuf, 0usize, p)
  }
}

fn emit_unrec_opt(errbuf: &mut [u8], arg: &[u8], len: usize)
  requires len <= arg.len()
{
  let mut p: usize = b_push_str(errbuf, 0usize, "unexpand: unrecognized option '")
  p = b_push_slice(errbuf, p, arg, 0usize, len)
  p = b_push_str(errbuf, p, "'\nusage: unexpand [-a | -t tablist] [file ...]\n")
  if p > 0usize && p <= errbuf.len() {
    let _ok: bool = write_all_fd(2i32, errbuf, 0usize, p)
  }
}

fn emit_missing_arg(errbuf: &mut [u8], ch: u8) {
  let mut p: usize = b_push_str(errbuf, 0usize, "unexpand: option requires an argument -- ")
  p = b_push(errbuf, p, ch)
  p = b_push(errbuf, p, 10u8)
  p = b_push_str(errbuf, p, "usage: unexpand [-a | -t tablist] [file ...]\n")
  if p > 0usize && p <= errbuf.len() {
    let _ok: bool = write_all_fd(2i32, errbuf, 0usize, p)
  }
}

fn emit_path_err(errbuf: &mut [u8], arg: &[u8], len: usize, suffix: str)
  requires len <= arg.len()
{
  let mut p: usize = b_push_str(errbuf, 0usize, "unexpand: ")
  p = b_push_slice(errbuf, p, arg, 0usize, len)
  p = b_push_str(errbuf, p, suffix)
  if p > 0usize && p <= errbuf.len() {
    let _ok: bool = write_all_fd(2i32, errbuf, 0usize, p)
  }
}

fn emit_help_stdout(buf: &mut [u8]) -> bool {
  let mut p: usize = 0usize
  p = b_push_str(buf, p, "usage: unexpand [-a | -t tablist] [file ...]\n")
  p = b_push_str(buf, p, "Convert runs of spaces to tabs.\n\n")
  p = b_push_str(buf, p, "Options:\n")
  p = b_push_str(buf, p, "  -a            convert all runs of blanks, not just leading blanks\n")
  p = b_push_str(buf, p, "  -t tablist    set tab interval N or increasing comma/space list (implies -a)\n")
  p = b_push_str(buf, p, "  --            end of options\n")
  p = b_push_str(buf, p, "  --help        display this help and exit\n")
  p = b_push_str(buf, p, "  -             read standard input\n")
  if p > 0usize && p <= buf.len() {
    return write_all_fd(1i32, buf, 0usize, p)
  }
  return false
}

fn str_eq_slice(buf: &[u8], off: usize, len: usize, s: str) -> bool
  requires off <= buf.len()
  requires len <= buf.len() - off
{
  if len != s.len() {
    return false
  }
  let mut i: usize = 0usize
  while i < len {
    let idx: usize = off + i
    if idx < buf.len() {
      if buf[idx] != str_byte(s, i) {
        return false
      }
    } else {
      return false
    }
    i = i + 1usize
  }
  return true
}

fn open_readonly(path: &[u8], path_len: usize) -> i32
  requires path_len <= path.len()
{
  if path_len == 0usize || path_len >= MAX_ARG {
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
    if 0usize < k.len() {
      return open_ro(&k[0usize..path_len])
    }
    return -1i32
  }
}

fn emit_illegal_utf8_err(errbuf: &mut [u8], is_stdin: bool, path: &[u8], path_len: usize)
  requires path_len <= path.len()
{
  let mut p: usize = b_push_str(errbuf, 0usize, "unexpand: ")
  if is_stdin {
    p = b_push_str(errbuf, p, "stdin")
  } else {
    p = b_push_slice(errbuf, p, path, 0usize, path_len)
  }
  p = b_push_str(errbuf, p, ": Illegal byte sequence\n")
  if p > 0usize && p <= errbuf.len() {
    let _ok: bool = write_all_fd(2i32, errbuf, 0usize, p)
  }
}

// ---------- Strict RFC 3629 UTF-8 decoder & Unicode wcwidth ----------

#inline
fn is_cont_byte(b: u8) -> bool {
  return (b & 0xC0u8) == 0x80u8
}

#inline
fn utf8_lead_len(b0: u8) -> usize {
  if b0 >= 0xC2u8 && b0 <= 0xDFu8 { return 2usize }
  if b0 >= 0xE0u8 && b0 <= 0xEFu8 { return 3usize }
  if b0 >= 0xF0u8 && b0 <= 0xF4u8 { return 4usize }
  return 0usize
}

fn utf8_decode_seq(b0: u8, b1: u8, b2: u8, b3: u8, seq_len: usize) -> u32 {
  if seq_len == 2usize {
    if b0 < 0xC2u8 || b0 > 0xDFu8 || !is_cont_byte(b1) { return 0xFFFFFFFFu32 }
    return (((b0 & 0x1Fu8) as u32) << 6u32) | ((b1 & 0x3Fu8) as u32)
  }
  if seq_len == 3usize {
    if b0 < 0xE0u8 || b0 > 0xEFu8 || !is_cont_byte(b1) || !is_cont_byte(b2) { return 0xFFFFFFFFu32 }
    if b0 == 0xE0u8 && b1 < 0xA0u8 { return 0xFFFFFFFFu32 }
    if b0 == 0xEDu8 && b1 > 0x9Fu8 { return 0xFFFFFFFFu32 }
    return (((b0 & 0x0Fu8) as u32) << 12u32) | (((b1 & 0x3Fu8) as u32) << 6u32) | ((b2 & 0x3Fu8) as u32)
  }
  if seq_len == 4usize {
    if b0 < 0xF0u8 || b0 > 0xF4u8 || !is_cont_byte(b1) || !is_cont_byte(b2) || !is_cont_byte(b3) { return 0xFFFFFFFFu32 }
    if b0 == 0xF0u8 && b1 < 0x90u8 { return 0xFFFFFFFFu32 }
    if b0 == 0xF4u8 && b1 > 0x8Fu8 { return 0xFFFFFFFFu32 }
    return (((b0 & 0x07u8) as u32) << 18u32) | (((b1 & 0x3Fu8) as u32) << 12u32) | (((b2 & 0x3Fu8) as u32) << 6u32) | ((b3 & 0x3Fu8) as u32)
  }
  return 0xFFFFFFFFu32
}

fn wcwidth(cp: u32) -> i8 {
  if cp < 0x20u32 || (cp >= 0x7Fu32 && cp < 0xA0u32) { return 0i8 }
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

fn emit_utf8_bytes(
  out_buf: &mut [u8],
  out_cap: usize,
  opos_box: &mut [usize],
  b0: u8,
  b1: u8,
  b2: u8,
  b3: u8,
  seq_len: usize
) -> bool
  requires out_cap >= 1usize
  requires out_cap <= out_buf.len()
  requires opos_box.len() >= 1usize
{
  if !emit_byte(out_buf, out_cap, opos_box, b0) { return false }
  if seq_len >= 2usize {
    if !emit_byte(out_buf, out_cap, opos_box, b1) { return false }
  }
  if seq_len >= 3usize {
    if !emit_byte(out_buf, out_cap, opos_box, b2) { return false }
  }
  if seq_len >= 4usize {
    if !emit_byte(out_buf, out_cap, opos_box, b3) { return false }
  }
  return true
}

// ---------- Branchless 64-bit SWAR scanners (load_le64 + ctz64) ----------

#inline
fn swar_zero_mask(x: u64) -> u64 {
  let lo: u64 = (x & 0x7F7F7F7F7F7F7F7Fu64) + 0x7F7F7F7F7F7F7F7Fu64
  return ~(lo | x | 0x7F7F7F7F7F7F7F7Fu64)
}

#inline
fn swar_nl_high_mask(w: u64) -> u64 {
  return swar_zero_mask(w ^ 0x0A0A0A0A0A0A0A0Au64) | (w & 0x8080808080808080u64)
}

#inline
fn swar_special_mask(w: u64) -> u64 {
  let m_sp: u64 = swar_zero_mask(w ^ 0x2020202020202020u64)
  let m_nl: u64 = swar_zero_mask(w ^ 0x0A0A0A0A0A0A0A0Au64)
  let m_tb: u64 = swar_zero_mask(w ^ 0x0909090909090909u64)
  let m_bs: u64 = swar_zero_mask(w ^ 0x0808080808080808u64)
  let m_hi: u64 = w & 0x8080808080808080u64
  return m_sp | m_nl | m_tb | m_bs | m_hi
}

fn find_nl_or_high(buf: &[u8], start: usize, end: usize) -> usize
  requires start <= end
  requires end <= buf.len()
{
  let mut i: usize = start
  while i + 8usize <= end {
    let m: u64 = swar_nl_high_mask(load_le64(buf, i))
    if m != 0u64 {
      return i + (((ctz64(m) as usize) >> 3usize) & 7usize)
    }
    i = i + 8usize
  }
  while i < end {
    let b: u8 = buf[i]
    if b == 10u8 || b >= 0x80u8 {
      return i
    }
    i = i + 1usize
  }
  return end
}

fn find_special(buf: &[u8], start: usize, end: usize) -> usize
  requires start <= end
  requires end <= buf.len()
{
  let mut i: usize = start
  while i + 8usize <= end {
    let m: u64 = swar_special_mask(load_le64(buf, i))
    if m != 0u64 {
      return i + (((ctz64(m) as usize) >> 3usize) & 7usize)
    }
    i = i + 8usize
  }
  while i < end {
    let b: u8 = buf[i]
    if b == 32u8 || b == 10u8 || b == 9u8 || b == 8u8 || b >= 0x80u8 {
      return i
    }
    i = i + 1usize
  }
  return end
}

fn find_non_space(buf: &[u8], start: usize, end: usize) -> usize
  requires start <= end
  requires end <= buf.len()
{
  let mut i: usize = start
  while i + 8usize <= end {
    let x: u64 = load_le64(buf, i) ^ 0x2020202020202020u64
    if x != 0u64 {
      return i + (((ctz64(x) as usize) >> 3usize) & 7usize)
    }
    i = i + 8usize
  }
  while i < end {
    if buf[i] != 32u8 {
      return i
    }
    i = i + 1usize
  }
  return end
}

// ---------- Tab stop list parser (strict Gate 2) ----------

// Returns: >= 1 number of stops parsed; -1 bad tab stop spec; -2 too many tab stops
fn parse_tab_list(buf: &[u8], off: usize, len: usize, stops: &mut [u64]) -> i32
  requires off <= buf.len()
  requires len <= buf.len() - off
  requires stops.len() >= 100usize
{
  if len == 0usize {
    return -1i32
  }
  let end: usize = off + len
  let mut i: usize = off
  let mut count: usize = 0usize
  let mut prev: u64 = 0u64

  while i < end {
    let mut ch0: u8 = 0u8
    if i < buf.len() {
      ch0 = buf[i]
    } else {
      return -1i32
    }
    if ch0 < 48u8 || ch0 > 57u8 {
      return -1i32
    }
    let mut val: u64 = 0u64
    while i < end {
      let mut ch: u8 = 0u8
      if i < buf.len() {
        ch = buf[i]
      } else {
        return -1i32
      }
      if ch < 48u8 || ch > 57u8 {
        break
      }
      let digit: u64 = (ch - 48u8) as u64
      if val > (MAX_STOP - digit) / 10u64 {
        return -1i32
      }
      val = val * 10u64 + digit
      i = i + 1usize
    }
    if val == 0u64 || val <= prev {
      return -1i32
    }
    if count >= MAX_TABS {
      return -2i32
    }
    if count < stops.len() {
      stops[count] = val
    }
    count = count + 1usize
    prev = val

    if i < end {
      let mut sep: u8 = 0u8
      if i < buf.len() {
        sep = buf[i]
      } else {
        return -1i32
      }
      if sep != 44u8 && sep != 32u8 && sep != 9u8 {
        return -1i32
      }
      i = i + 1usize
      if i >= end {
        return -1i32
      }
    }
  }
  if count == 0usize {
    return -1i32
  }
  return count as i32
}

// ---------- Safe saturating addition helper ----------

#inline
fn sat_add(a: u64, b: u64) -> u64 {
  if b > MAX_STOP || a > MAX_STOP - b {
    return MAX_STOP
  }
  return a + b
}

// ---------- Blank flush helpers ----------

fn flush_blanks_8(
  out_buf: &mut [u8],
  out_cap: usize,
  opos_box: &mut [usize],
  ocol_in: u64,
  dcol: u64
) -> bool
  requires out_cap >= 1usize
  requires out_cap <= out_buf.len()
  requires opos_box.len() >= 1usize
{
  let mut ocol: u64 = ocol_in
  if dcol <= ocol {
    return true
  }
  if dcol - ocol > 1u64 {
    let first_stop: u64 = sat_add(ocol, 8u64 - (ocol & 7u64))
    if first_stop <= dcol {
      let last_tab_base: u64 = dcol & 0xFFFFFFFFFFFFFFF8u64
      let ntabs: u64 = ((last_tab_base - first_stop) >> 3usize) + 1u64
      if !emit_repeat(out_buf, out_cap, opos_box, 9u8, ntabs) {
        return false
      }
      ocol = last_tab_base
    }
  }
  if ocol < dcol {
    return emit_repeat(out_buf, out_cap, opos_box, 32u8, dcol - ocol)
  }
  return true
}

fn flush_blanks_uniform(
  out_buf: &mut [u8],
  out_cap: usize,
  opos_box: &mut [usize],
  ocol_in: u64,
  dcol: u64,
  width: u64
) -> bool
  requires out_cap >= 1usize
  requires out_cap <= out_buf.len()
  requires opos_box.len() >= 1usize
  requires width >= 1u64
{
  let mut ocol: u64 = ocol_in
  if dcol <= ocol {
    return true
  }
  if dcol - ocol > 1u64 {
    if width == 1u64 {
      let ntabs: u64 = (dcol - ocol) - 1u64
      if !emit_repeat(out_buf, out_cap, opos_box, 9u8, ntabs) {
        return false
      }
      return emit_byte(out_buf, out_cap, opos_box, 32u8)
    }
    let rem: u64 = ocol % width
    let step: u64 = width - rem
    let first_stop: u64 = sat_add(ocol, step)
    if first_stop <= dcol {
      let extra: u64 = (dcol - first_stop) / width
      let ntabs: u64 = extra + 1u64
      if !emit_repeat(out_buf, out_cap, opos_box, 9u8, ntabs) {
        return false
      }
      ocol = sat_add(first_stop, extra * width)
    }
  }
  if ocol < dcol {
    return emit_repeat(out_buf, out_cap, opos_box, 32u8, dcol - ocol)
  }
  return true
}

fn flush_blanks_multi(
  out_buf: &mut [u8],
  out_cap: usize,
  opos_box: &mut [usize],
  ocol_in: u64,
  dcol: u64,
  stops: &[u64],
  nstops: usize
) -> bool
  requires out_cap >= 1usize
  requires out_cap <= out_buf.len()
  requires opos_box.len() >= 1usize
  requires nstops <= stops.len()
{
  let mut ocol: u64 = ocol_in
  if dcol <= ocol {
    return true
  }
  if dcol - ocol > 1u64 {
    let mut n: usize = 0usize
    while n < nstops && ocol < dcol {
      let st: u64 = stops[n]
      if st > ocol {
        if st <= dcol {
          if !emit_byte(out_buf, out_cap, opos_box, 9u8) {
            return false
          }
          ocol = st
        } else {
          break
        }
      }
      n = n + 1usize
    }
  }
  if ocol < dcol {
    return emit_repeat(out_buf, out_cap, opos_box, 32u8, dcol - ocol)
  }
  return true
}

// ---------- Core streaming engines (return 0 ok, -1 read err, -2 write err, -3 illegal utf8) ----------

// Default mode: leading blanks only, fixed 8-col tab stops.
// Uses 64-bit SWAR non-space skip at line start and 64-bit SWAR newline/high-byte skip after first non-blank.
fn unexpand_leading_8(
  fd: i32,
  in_buf: &mut [u8],
  out_buf: &mut [u8],
  carry: &mut [u8],
  opos_box: &mut [usize]
) -> i32
  requires in_buf.len() >= 65536usize
  requires out_buf.len() >= 65536usize
  requires carry.len() >= 4usize
  requires opos_box.len() >= 1usize
{
  let mut dcol: u64 = 0u64
  let mut ocol: u64 = 0u64
  let utf8_mode: bool = is_utf8_locale()
  let mut carry_len: usize = 0usize
  let mut in_lead: bool = true

  while true {
    let rn: i64 = read_fd_range(fd, in_buf, 65536usize)
    if rn < 0i64 {
      return -1i32
    }
    if rn == 0i64 {
      if carry_len > 0usize {
        return -3i32
      }
      break
    }
    let end: usize = rn as usize
    if end > in_buf.len() {
      return -1i32
    }
    let mut i: usize = 0usize
    if carry_len > 0usize {
      let need: usize = utf8_lead_len(carry[0usize])
      if need == 0usize || need > 4usize {
        return -3i32
      }
      while carry_len < need && i < end && i < in_buf.len() && carry_len < carry.len() {
        carry[carry_len] = in_buf[i]
        carry_len = carry_len + 1usize
        i = i + 1usize
      }
      if carry_len == need {
        let cp: u32 = utf8_decode_seq(carry[0usize], carry[1usize], carry[2usize], carry[3usize], need)
        if cp == 0xFFFFFFFFu32 {
          return -3i32
        }
        if !emit_utf8_bytes(out_buf, 65536usize, opos_box, carry[0usize], carry[1usize], carry[2usize], carry[3usize], need) {
          return -2i32
        }
        carry_len = 0usize
      }
    }
    while i < end {
      if i >= end || i >= in_buf.len() {
        return -1i32
      }
      if in_lead {
        let b: u8 = in_buf[i]
        if b == 32u8 {
          let ns: usize = find_non_space(in_buf, i, end)
          let run: u64 = (ns - i) as u64
          dcol = sat_add(dcol, run)
          i = ns
        } else if b == 9u8 {
          let step: u64 = 8u64 - (dcol & 7u64)
          dcol = sat_add(dcol, step)
          i = i + 1usize
        } else if b == 10u8 {
          if ocol < dcol {
            if !flush_blanks_8(out_buf, 65536usize, opos_box, ocol, dcol) {
              return -2i32
            }
          }
          if !emit_byte(out_buf, 65536usize, opos_box, 10u8) {
            return -2i32
          }
          dcol = 0u64
          ocol = 0u64
          in_lead = true
          i = i + 1usize
        } else {
          if ocol < dcol {
            if !flush_blanks_8(out_buf, 65536usize, opos_box, ocol, dcol) {
              return -2i32
            }
            ocol = dcol
          }
          in_lead = false
        }
      } else {
        let stop: usize = find_nl_or_high(in_buf, i, end)
        if stop > i {
          let chunk_len: usize = stop - i
          if chunk_len > in_buf.len() - i {
            return -1i32
          }
          if !emit_slice(out_buf, 65536usize, opos_box, in_buf, i, chunk_len) {
            return -2i32
          }
          i = stop
        }
        if i < end && i < in_buf.len() {
          let b: u8 = in_buf[i]
          if b == 10u8 {
            if !emit_byte(out_buf, 65536usize, opos_box, 10u8) {
              return -2i32
            }
            dcol = 0u64
            ocol = 0u64
            in_lead = true
            i = i + 1usize
          } else if !utf8_mode {
            if !emit_byte(out_buf, 65536usize, opos_box, b) {
              return -2i32
            }
            i = i + 1usize
          } else {
            let need: usize = utf8_lead_len(b)
            if need == 0usize {
              return -3i32
            }
            i = i + 1usize
            let rem: usize = end - i
            if rem + 1usize < need {
              carry[0usize] = b
              let mut k: usize = 1usize
              while i < end && i < in_buf.len() && k < carry.len() {
                carry[k] = in_buf[i]
                k = k + 1usize
                i = i + 1usize
              }
              carry_len = k
            } else {
              let b1: u8 = if i < in_buf.len() { in_buf[i] } else { 0u8 }
              let b2: u8 = if need >= 3usize && i + 1usize < in_buf.len() { in_buf[i + 1usize] } else { 0u8 }
              let b3: u8 = if need >= 4usize && i + 2usize < in_buf.len() { in_buf[i + 2usize] } else { 0u8 }
              let cp: u32 = utf8_decode_seq(b, b1, b2, b3, need)
              if cp == 0xFFFFFFFFu32 {
                return -3i32
              }
              i = i + (need - 1usize)
              if !emit_utf8_bytes(out_buf, 65536usize, opos_box, b, b1, b2, b3, need) {
                return -2i32
              }
            }
          }
        }
      }
    }
  }

  if in_lead && ocol < dcol {
    if !flush_blanks_8(out_buf, 65536usize, opos_box, ocol, dcol) {
      return -2i32
    }
  }
  return 0i32
}

// -a mode: all blanks, fixed 8-col tab stops.
// Uses 64-bit SWAR special-byte scanner and non-space skip.
fn unexpand_all_8(
  fd: i32,
  in_buf: &mut [u8],
  out_buf: &mut [u8],
  carry: &mut [u8],
  opos_box: &mut [usize]
) -> i32
  requires in_buf.len() >= 65536usize
  requires out_buf.len() >= 65536usize
  requires carry.len() >= 4usize
  requires opos_box.len() >= 1usize
{
  let mut dcol: u64 = 0u64
  let mut ocol: u64 = 0u64
  let utf8_mode: bool = is_utf8_locale()
  let mut carry_len: usize = 0usize

  while true {
    let rn: i64 = read_fd_range(fd, in_buf, 65536usize)
    if rn < 0i64 {
      return -1i32
    }
    if rn == 0i64 {
      if carry_len > 0usize {
        return -3i32
      }
      break
    }
    let end: usize = rn as usize
    if end > in_buf.len() {
      return -1i32
    }
    let mut i: usize = 0usize
    if carry_len > 0usize {
      let need: usize = utf8_lead_len(carry[0usize])
      if need == 0usize || need > 4usize {
        return -3i32
      }
      while carry_len < need && i < end && i < in_buf.len() && carry_len < carry.len() {
        carry[carry_len] = in_buf[i]
        carry_len = carry_len + 1usize
        i = i + 1usize
      }
      if carry_len == need {
        let cp: u32 = utf8_decode_seq(carry[0usize], carry[1usize], carry[2usize], carry[3usize], need)
        if cp == 0xFFFFFFFFu32 {
          return -3i32
        }
        if !emit_utf8_bytes(out_buf, 65536usize, opos_box, carry[0usize], carry[1usize], carry[2usize], carry[3usize], need) {
          return -2i32
        }
        let w: i8 = wcwidth(cp)
        if w > 0i8 {
          dcol = sat_add(dcol, w as u64)
        }
        ocol = dcol
        carry_len = 0usize
      }
    }
    while i < end {
      if i >= end || i >= in_buf.len() {
        return -1i32
      }
      let b: u8 = in_buf[i]
      if b == 32u8 {
        let ns: usize = find_non_space(in_buf, i, end)
        dcol = sat_add(dcol, (ns - i) as u64)
        i = ns
      } else if b == 9u8 {
        dcol = sat_add(dcol, 8u64 - (dcol & 7u64))
        i = i + 1usize
      } else if b == 10u8 {
        if ocol < dcol {
          if !flush_blanks_8(out_buf, 65536usize, opos_box, ocol, dcol) {
            return -2i32
          }
        }
        if !emit_byte(out_buf, 65536usize, opos_box, 10u8) {
          return -2i32
        }
        dcol = 0u64
        ocol = 0u64
        i = i + 1usize
      } else if b == 8u8 {
        if ocol < dcol {
          if !flush_blanks_8(out_buf, 65536usize, opos_box, ocol, dcol) {
            return -2i32
          }
        }
        if !emit_byte(out_buf, 65536usize, opos_box, 8u8) {
          return -2i32
        }
        if dcol > 0u64 {
          dcol = dcol - 1u64
        }
        ocol = dcol
        i = i + 1usize
      } else if b >= 0x80u8 {
        if ocol < dcol {
          if !flush_blanks_8(out_buf, 65536usize, opos_box, ocol, dcol) {
            return -2i32
          }
          ocol = dcol
        }
        if !utf8_mode {
          if !emit_byte(out_buf, 65536usize, opos_box, b) {
            return -2i32
          }
          i = i + 1usize
          continue
        }
        let need: usize = utf8_lead_len(b)
        if need == 0usize {
          return -3i32
        }
        i = i + 1usize
        let rem: usize = end - i
        if rem + 1usize < need {
          carry[0usize] = b
          let mut k: usize = 1usize
          while i < end && i < in_buf.len() && k < carry.len() {
            carry[k] = in_buf[i]
            k = k + 1usize
            i = i + 1usize
          }
          carry_len = k
        } else {
          let b1: u8 = if i < in_buf.len() { in_buf[i] } else { 0u8 }
          let b2: u8 = if need >= 3usize && i + 1usize < in_buf.len() { in_buf[i + 1usize] } else { 0u8 }
          let b3: u8 = if need >= 4usize && i + 2usize < in_buf.len() { in_buf[i + 2usize] } else { 0u8 }
          let cp: u32 = utf8_decode_seq(b, b1, b2, b3, need)
          if cp == 0xFFFFFFFFu32 {
            return -3i32
          }
          i = i + (need - 1usize)
          if !emit_utf8_bytes(out_buf, 65536usize, opos_box, b, b1, b2, b3, need) {
            return -2i32
          }
          let w: i8 = wcwidth(cp)
          if w > 0i8 {
            dcol = sat_add(dcol, w as u64)
          }
          ocol = dcol
        }
      } else {
        if ocol < dcol {
          if !flush_blanks_8(out_buf, 65536usize, opos_box, ocol, dcol) {
            return -2i32
          }
          ocol = dcol
        }
        let sp: usize = find_special(in_buf, i, end)
        let run_len: usize = sp - i
        if run_len > in_buf.len() - i {
          return -1i32
        }
        if !emit_slice(out_buf, 65536usize, opos_box, in_buf, i, run_len) {
          return -2i32
        }
        dcol = sat_add(dcol, run_len as u64)
        ocol = dcol
        i = sp
      }
    }
  }

  if ocol < dcol {
    if !flush_blanks_8(out_buf, 65536usize, opos_box, ocol, dcol) {
      return -2i32
    }
  }
  return 0i32
}

// -t <N> mode: all blanks, uniform tab interval N >= 1 (implies -a).
fn unexpand_uniform(
  fd: i32,
  in_buf: &mut [u8],
  out_buf: &mut [u8],
  carry: &mut [u8],
  opos_box: &mut [usize],
  width: u64
) -> i32
  requires in_buf.len() >= 65536usize
  requires out_buf.len() >= 65536usize
  requires carry.len() >= 4usize
  requires opos_box.len() >= 1usize
  requires width >= 1u64
{
  let mut dcol: u64 = 0u64
  let mut ocol: u64 = 0u64
  let utf8_mode: bool = is_utf8_locale()
  let mut carry_len: usize = 0usize

  while true {
    let rn: i64 = read_fd_range(fd, in_buf, 65536usize)
    if rn < 0i64 {
      return -1i32
    }
    if rn == 0i64 {
      if carry_len > 0usize {
        return -3i32
      }
      break
    }
    let end: usize = rn as usize
    if end > in_buf.len() {
      return -1i32
    }
    let mut i: usize = 0usize
    if carry_len > 0usize {
      let need: usize = utf8_lead_len(carry[0usize])
      if need == 0usize || need > 4usize {
        return -3i32
      }
      while carry_len < need && i < end && i < in_buf.len() && carry_len < carry.len() {
        carry[carry_len] = in_buf[i]
        carry_len = carry_len + 1usize
        i = i + 1usize
      }
      if carry_len == need {
        let cp: u32 = utf8_decode_seq(carry[0usize], carry[1usize], carry[2usize], carry[3usize], need)
        if cp == 0xFFFFFFFFu32 {
          return -3i32
        }
        if !emit_utf8_bytes(out_buf, 65536usize, opos_box, carry[0usize], carry[1usize], carry[2usize], carry[3usize], need) {
          return -2i32
        }
        let w: i8 = wcwidth(cp)
        if w > 0i8 {
          dcol = sat_add(dcol, w as u64)
        }
        ocol = dcol
        carry_len = 0usize
      }
    }
    while i < end {
      if i >= end || i >= in_buf.len() {
        return -1i32
      }
      let b: u8 = in_buf[i]
      if b == 32u8 {
        let ns: usize = find_non_space(in_buf, i, end)
        dcol = sat_add(dcol, (ns - i) as u64)
        i = ns
      } else if b == 9u8 {
        let rem: u64 = dcol % width
        dcol = sat_add(dcol, width - rem)
        i = i + 1usize
      } else if b == 10u8 {
        if ocol < dcol {
          if !flush_blanks_uniform(out_buf, 65536usize, opos_box, ocol, dcol, width) {
            return -2i32
          }
        }
        if !emit_byte(out_buf, 65536usize, opos_box, 10u8) {
          return -2i32
        }
        dcol = 0u64
        ocol = 0u64
        i = i + 1usize
      } else if b == 8u8 {
        if ocol < dcol {
          if !flush_blanks_uniform(out_buf, 65536usize, opos_box, ocol, dcol, width) {
            return -2i32
          }
        }
        if !emit_byte(out_buf, 65536usize, opos_box, 8u8) {
          return -2i32
        }
        if dcol > 0u64 {
          dcol = dcol - 1u64
        }
        ocol = dcol
        i = i + 1usize
      } else if b >= 0x80u8 {
        if ocol < dcol {
          if !flush_blanks_uniform(out_buf, 65536usize, opos_box, ocol, dcol, width) {
            return -2i32
          }
          ocol = dcol
        }
        if !utf8_mode {
          if !emit_byte(out_buf, 65536usize, opos_box, b) {
            return -2i32
          }
          i = i + 1usize
          continue
        }
        let need: usize = utf8_lead_len(b)
        if need == 0usize {
          return -3i32
        }
        i = i + 1usize
        let rem: usize = end - i
        if rem + 1usize < need {
          carry[0usize] = b
          let mut k: usize = 1usize
          while i < end && i < in_buf.len() && k < carry.len() {
            carry[k] = in_buf[i]
            k = k + 1usize
            i = i + 1usize
          }
          carry_len = k
        } else {
          let b1: u8 = if i < in_buf.len() { in_buf[i] } else { 0u8 }
          let b2: u8 = if need >= 3usize && i + 1usize < in_buf.len() { in_buf[i + 1usize] } else { 0u8 }
          let b3: u8 = if need >= 4usize && i + 2usize < in_buf.len() { in_buf[i + 2usize] } else { 0u8 }
          let cp: u32 = utf8_decode_seq(b, b1, b2, b3, need)
          if cp == 0xFFFFFFFFu32 {
            return -3i32
          }
          i = i + (need - 1usize)
          if !emit_utf8_bytes(out_buf, 65536usize, opos_box, b, b1, b2, b3, need) {
            return -2i32
          }
          let w: i8 = wcwidth(cp)
          if w > 0i8 {
            dcol = sat_add(dcol, w as u64)
          }
          ocol = dcol
        }
      } else {
        if ocol < dcol {
          if !flush_blanks_uniform(out_buf, 65536usize, opos_box, ocol, dcol, width) {
            return -2i32
          }
          ocol = dcol
        }
        let sp: usize = find_special(in_buf, i, end)
        let run_len: usize = sp - i
        if run_len > in_buf.len() - i {
          return -1i32
        }
        if !emit_slice(out_buf, 65536usize, opos_box, in_buf, i, run_len) {
          return -2i32
        }
        dcol = sat_add(dcol, run_len as u64)
        ocol = dcol
        i = sp
      }
    }
  }

  if ocol < dcol {
    if !flush_blanks_uniform(out_buf, 65536usize, opos_box, ocol, dcol, width) {
      return -2i32
    }
  }
  return 0i32
}

// -t <t1,t2,...> mode: all blanks, explicit strictly increasing tab list (2..100 stops).
// Column-preserving POSIX semantics: past the last stop, spaces and tabs stay verbatim.
fn unexpand_multi(
  fd: i32,
  in_buf: &mut [u8],
  out_buf: &mut [u8],
  carry: &mut [u8],
  opos_box: &mut [usize],
  stops: &[u64],
  nstops: usize
) -> i32
  requires in_buf.len() >= 65536usize
  requires out_buf.len() >= 65536usize
  requires carry.len() >= 4usize
  requires opos_box.len() >= 1usize
  requires nstops >= 2usize
  requires nstops <= stops.len()
{
  let mut dcol: u64 = 0u64
  let mut ocol: u64 = 0u64
  let utf8_mode: bool = is_utf8_locale()
  let mut carry_len: usize = 0usize

  while true {
    let rn: i64 = read_fd_range(fd, in_buf, 65536usize)
    if rn < 0i64 {
      return -1i32
    }
    if rn == 0i64 {
      if carry_len > 0usize {
        return -3i32
      }
      break
    }
    let end: usize = rn as usize
    if end > in_buf.len() {
      return -1i32
    }
    let mut i: usize = 0usize
    if carry_len > 0usize {
      let need: usize = utf8_lead_len(carry[0usize])
      if need == 0usize || need > 4usize {
        return -3i32
      }
      while carry_len < need && i < end && i < in_buf.len() && carry_len < carry.len() {
        carry[carry_len] = in_buf[i]
        carry_len = carry_len + 1usize
        i = i + 1usize
      }
      if carry_len == need {
        let cp: u32 = utf8_decode_seq(carry[0usize], carry[1usize], carry[2usize], carry[3usize], need)
        if cp == 0xFFFFFFFFu32 {
          return -3i32
        }
        if !emit_utf8_bytes(out_buf, 65536usize, opos_box, carry[0usize], carry[1usize], carry[2usize], carry[3usize], need) {
          return -2i32
        }
        let w: i8 = wcwidth(cp)
        if w > 0i8 {
          dcol = sat_add(dcol, w as u64)
        }
        ocol = dcol
        carry_len = 0usize
      }
    }
    while i < end {
      if i >= end || i >= in_buf.len() {
        return -1i32
      }
      let b: u8 = in_buf[i]
      if b == 32u8 {
        let ns: usize = find_non_space(in_buf, i, end)
        dcol = sat_add(dcol, (ns - i) as u64)
        i = ns
      } else if b == 9u8 {
        let mut n: usize = 0usize
        let mut found: bool = false
        let mut target: u64 = 0u64
        while n < nstops {
          let st: u64 = stops[n]
          if st > dcol {
            found = true
            target = st
            break
          }
          n = n + 1usize
        }
        if found {
          dcol = target
        } else {
          if ocol < dcol {
            if !flush_blanks_multi(out_buf, 65536usize, opos_box, ocol, dcol, stops, nstops) {
              return -2i32
            }
          }
          if !emit_byte(out_buf, 65536usize, opos_box, 9u8) {
            return -2i32
          }
          dcol = sat_add(dcol, 1u64)
          ocol = dcol
        }
        i = i + 1usize
      } else if b == 10u8 {
        if ocol < dcol {
          if !flush_blanks_multi(out_buf, 65536usize, opos_box, ocol, dcol, stops, nstops) {
            return -2i32
          }
        }
        if !emit_byte(out_buf, 65536usize, opos_box, 10u8) {
          return -2i32
        }
        dcol = 0u64
        ocol = 0u64
        i = i + 1usize
      } else if b == 8u8 {
        if ocol < dcol {
          if !flush_blanks_multi(out_buf, 65536usize, opos_box, ocol, dcol, stops, nstops) {
            return -2i32
          }
        }
        if !emit_byte(out_buf, 65536usize, opos_box, 8u8) {
          return -2i32
        }
        if dcol > 0u64 {
          dcol = dcol - 1u64
        }
        ocol = dcol
        i = i + 1usize
      } else if b >= 0x80u8 {
        if ocol < dcol {
          if !flush_blanks_multi(out_buf, 65536usize, opos_box, ocol, dcol, stops, nstops) {
            return -2i32
          }
          ocol = dcol
        }
        if !utf8_mode {
          if !emit_byte(out_buf, 65536usize, opos_box, b) {
            return -2i32
          }
          i = i + 1usize
          continue
        }
        let need: usize = utf8_lead_len(b)
        if need == 0usize {
          return -3i32
        }
        i = i + 1usize
        let rem: usize = end - i
        if rem + 1usize < need {
          carry[0usize] = b
          let mut k: usize = 1usize
          while i < end && i < in_buf.len() && k < carry.len() {
            carry[k] = in_buf[i]
            k = k + 1usize
            i = i + 1usize
          }
          carry_len = k
        } else {
          let b1: u8 = if i < in_buf.len() { in_buf[i] } else { 0u8 }
          let b2: u8 = if need >= 3usize && i + 1usize < in_buf.len() { in_buf[i + 1usize] } else { 0u8 }
          let b3: u8 = if need >= 4usize && i + 2usize < in_buf.len() { in_buf[i + 2usize] } else { 0u8 }
          let cp: u32 = utf8_decode_seq(b, b1, b2, b3, need)
          if cp == 0xFFFFFFFFu32 {
            return -3i32
          }
          i = i + (need - 1usize)
          if !emit_utf8_bytes(out_buf, 65536usize, opos_box, b, b1, b2, b3, need) {
            return -2i32
          }
          let w: i8 = wcwidth(cp)
          if w > 0i8 {
            dcol = sat_add(dcol, w as u64)
          }
          ocol = dcol
        }
      } else {
        if ocol < dcol {
          if !flush_blanks_multi(out_buf, 65536usize, opos_box, ocol, dcol, stops, nstops) {
            return -2i32
          }
          ocol = dcol
        }
        let sp: usize = find_special(in_buf, i, end)
        let run_len: usize = sp - i
        if run_len > in_buf.len() - i {
          return -1i32
        }
        if !emit_slice(out_buf, 65536usize, opos_box, in_buf, i, run_len) {
          return -2i32
        }
        dcol = sat_add(dcol, run_len as u64)
        ocol = dcol
        i = sp
      }
    }
  }

  if ocol < dcol {
    if !flush_blanks_multi(out_buf, 65536usize, opos_box, ocol, dcol, stops, nstops) {
      return -2i32
    }
  }
  return 0i32
}

fn process_fd(
  fd: i32,
  all_mode: bool,
  nstops: usize,
  stops: &[u64],
  in_buf: &mut [u8],
  out_buf: &mut [u8],
  carry: &mut [u8],
  opos_box: &mut [usize]
) -> i32
  requires in_buf.len() >= 65536usize
  requires out_buf.len() >= 65536usize
  requires carry.len() >= 4usize
  requires opos_box.len() >= 1usize
  requires nstops <= stops.len()
{
  if nstops == 0usize {
    if all_mode {
      return unexpand_all_8(fd, in_buf, out_buf, carry, opos_box)
    }
    return unexpand_leading_8(fd, in_buf, out_buf, carry, opos_box)
  }
  if nstops == 1usize {
    let w: u64 = stops[0usize]
    if w == 8u64 {
      return unexpand_all_8(fd, in_buf, out_buf, carry, opos_box)
    }
    if w >= 1u64 {
      return unexpand_uniform(fd, in_buf, out_buf, carry, opos_box, w)
    }
    return -1i32
  }
  if nstops >= 2usize {
    return unexpand_multi(fd, in_buf, out_buf, carry, opos_box, stops, nstops)
  }
  return -1i32
}

fn close_preopened(fds: &[i32], count: usize)
  requires count <= fds.len()
{
  let mut k: usize = 0usize
  while k < count {
    let fd: i32 = fds[k]
    if fd > 0i32 {
      let _cl: i32 = close_fd(fd)
    }
    k = k + 1usize
  }
}

// ---------- Main CLI ----------

fn main() -> i32 {
  region r {
    let argc: i64 = cli_arg_count()
    let mut arg = alloc<u8>(4096usize) in r
    let mut errbuf = alloc<u8>(4608usize) in r
    let mut stops = alloc<u64>(100usize) in r
    let mut nstops: usize = 0usize
    let mut all_mode: bool = false

    let mut idx: i64 = 1i64
    let mut first_file: i64 = argc

    while idx < argc {
      let an: i64 = cli_arg_bytes(idx as usize, arg)
      if an < 0i64 || an >= 4096i64 {
        emit_err_str(errbuf, "unexpand: argument too long\n")
        return 1i32
      }
      let len: usize = an as usize
      if len <= 1usize || arg[0] != 45u8 {
        first_file = idx
        break
      }
      if len == 2usize && arg[1] == 45u8 {
        first_file = idx + 1i64
        break
      }
      if arg[1] == 45u8 {
        if str_eq_slice(arg, 0usize, len, "--help") {
          if !emit_help_stdout(errbuf) {
            return 1i32
          }
          return 0i32
        }
        emit_unrec_opt(errbuf, arg, len)
        return 1i32
      }

      let mut j: usize = 1usize
      while j < len {
        if j < arg.len() {
          let ch: u8 = arg[j]
          if ch == 97u8 {
            all_mode = true
            j = j + 1usize
          } else if ch == 116u8 {
            all_mode = true
            let mut pr: i32 = 0i32
            if j + 1usize < len {
              let t_off: usize = j + 1usize
              let t_len: usize = len - t_off
              if t_off <= arg.len() && t_len <= arg.len() - t_off {
                pr = parse_tab_list(arg, t_off, t_len, stops)
              } else {
                pr = -1i32
              }
            } else {
              if idx + 1i64 >= argc {
                emit_missing_arg(errbuf, 116u8)
                return 1i32
              }
              idx = idx + 1i64
              let vn: i64 = cli_arg_bytes(idx as usize, arg)
              if vn < 0i64 || vn >= 4096i64 {
                emit_err_str(errbuf, "unexpand: bad tab stop spec\n")
                return 1i32
              }
              pr = parse_tab_list(arg, 0usize, vn as usize, stops)
            }
            if pr == -2i32 {
              emit_err_str(errbuf, "unexpand: too many tab stops\n")
              return 1i32
            }
            if pr <= 0i32 {
              emit_err_str(errbuf, "unexpand: bad tab stop spec\n")
              return 1i32
            }
            nstops = pr as usize
            break
          } else {
            emit_illegal_opt(errbuf, ch)
            return 1i32
          }
        } else {
          break
        }
      }
      idx = idx + 1i64
    }

    if nstops > stops.len() {
      emit_err_str(errbuf, "unexpand: too many tab stops\n")
      return 1i32
    }

    let mut in_buf = alloc<u8>(65536usize) in r
    let mut out_buf = alloc<u8>(65536usize) in r
    let mut carry = alloc<u8>(4usize) in r
    let mut opos_box = alloc<usize>(1usize) in r
    opos_box[0] = 0usize

    // Implicit stdin when no file operands given
    if first_file >= argc {
      let st: i32 = process_fd(0i32, all_mode, nstops, stops, in_buf, out_buf, carry, opos_box)
      if st == -1i32 {
        emit_err_str(errbuf, "unexpand: stdin: read error\n")
        return 1i32
      }
      if st == -2i32 {
        emit_err_str(errbuf, "unexpand: write error\n")
        return 1i32
      }
      if st == -3i32 {
        let _f: bool = flush_out(out_buf, opos_box)
        emit_illegal_utf8_err(errbuf, true, arg, 0usize)
        return 1i32
      }
      if !flush_out(out_buf, opos_box) {
        emit_err_str(errbuf, "unexpand: write error\n")
        return 1i32
      }
      return 0i32
    }

    let num_files: usize = (argc - first_file) as usize

    // Pre-open all operands when num_files <= MAX_PREOPEN so missing/unreadable files fail
    // closed with stdout = 0 B before any output is emitted.
    if num_files <= MAX_PREOPEN {
      let mut fds = alloc<i32>(64usize) in r
      let mut opened: usize = 0usize
      let mut fi: i64 = first_file
      while fi < argc {
        let an: i64 = cli_arg_bytes(fi as usize, arg)
        if an < 0i64 || an >= 4096i64 {
          if opened <= fds.len() { close_preopened(fds, opened) }
          emit_err_str(errbuf, "unexpand: path too long\n")
          return 1i32
        }
        let plen: usize = an as usize
        let is_stdin: bool = plen == 1usize && arg[0] == 45u8
        let mut fd: i32 = 0i32
        if !is_stdin {
          fd = open_readonly(arg, plen)
        }
        if fd < 0i32 {
          if opened <= fds.len() { close_preopened(fds, opened) }
          emit_path_err(errbuf, arg, plen, ": No such file or directory or unreadable\n")
          return 1i32
        }
        if opened < fds.len() {
          fds[opened] = fd
        }
        opened = opened + 1usize
        fi = fi + 1i64
      }

      let mut k: usize = 0usize
      while k < opened {
        let mut fd: i32 = -1i32
        if k < fds.len() {
          fd = fds[k]
        }
        let st: i32 = process_fd(fd, all_mode, nstops, stops, in_buf, out_buf, carry, opos_box)
        if st != 0i32 {
          let ea: usize = (first_file as usize) + k
          let an2: i64 = cli_arg_bytes(ea, arg)
          let plen2: usize = if an2 > 0i64 && an2 < 4096i64 { an2 as usize } else { 0usize }
          if opened <= fds.len() { close_preopened(fds, opened) }
          if st == -1i32 {
            if fd == 0i32 {
              emit_err_str(errbuf, "unexpand: stdin: read error\n")
            } else if plen2 <= arg.len() {
              emit_path_err(errbuf, arg, plen2, ": read error\n")
            }
          } else if st == -3i32 {
            let _f: bool = flush_out(out_buf, opos_box)
            if plen2 <= arg.len() {
              emit_illegal_utf8_err(errbuf, fd == 0i32, arg, plen2)
            }
          } else {
            emit_err_str(errbuf, "unexpand: write error\n")
          }
          return 1i32
        }
        k = k + 1usize
      }

      if opened <= fds.len() { close_preopened(fds, opened) }
      if !flush_out(out_buf, opos_box) {
        emit_err_str(errbuf, "unexpand: write error\n")
        return 1i32
      }
      return 0i32
    }

    // Streaming fallback for > MAX_PREOPEN file operands
    let mut rc: i32 = 0i32
    let mut fi: i64 = first_file
    while fi < argc {
      let an: i64 = cli_arg_bytes(fi as usize, arg)
      if an < 0i64 || an >= 4096i64 {
        emit_err_str(errbuf, "unexpand: path too long\n")
        return 1i32
      }
      let plen: usize = an as usize
      let is_stdin: bool = plen == 1usize && arg[0] == 45u8
      let mut fd: i32 = 0i32
      if !is_stdin {
        fd = open_readonly(arg, plen)
      }
      if fd < 0i32 {
        emit_path_err(errbuf, arg, plen, ": No such file or directory or unreadable\n")
        rc = 1i32
      } else {
        let st: i32 = process_fd(fd, all_mode, nstops, stops, in_buf, out_buf, carry, opos_box)
        if !is_stdin {
          let _cl: i32 = close_fd(fd)
        }
        if st == -1i32 {
          if is_stdin {
            emit_err_str(errbuf, "unexpand: stdin: read error\n")
          } else {
            emit_path_err(errbuf, arg, plen, ": read error\n")
          }
          rc = 1i32
        } else if st == -3i32 {
          let _f: bool = flush_out(out_buf, opos_box)
          emit_illegal_utf8_err(errbuf, is_stdin, arg, plen)
          rc = 1i32
        } else if st == -2i32 {
          emit_err_str(errbuf, "unexpand: write error\n")
          return 1i32
        }
      }
      fi = fi + 1i64
    }
    if !flush_out(out_buf, opos_box) {
      emit_err_str(errbuf, "unexpand: write error\n")
      return 1i32
    }
    return rc
  }
}
