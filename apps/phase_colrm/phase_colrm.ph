// phase_colrm: Pure safe Phase streaming replacement for Apple /usr/bin/colrm.
// Features:
//   - Apple /usr/bin/colrm parity with UTF-8 display-column awareness:
//       colrm [start [stop]], "--" end-of-options, "--help" (usage to stdout, rc=0).
//       1-based inclusive start and stop columns.
//       No args: direct 128 KiB read->write pass-through when valid ASCII, with
//         strict streaming RFC 3629 UTF-8 validation on high bytes and carry at EOF.
//       1 arg: remove from start through end of line.
//       2 args: remove from start through stop inclusive; start > stop fails closed.
//       Exact column model matching Apple /usr/bin/colrm:
//         '\n' (0x0A): always emitted, resets column to 0.
//         '\t' (0x09): column = (column + 8) & !7; emitted iff column < start || (has_stop && column > stop).
//         '\b' (0x08): if column > 0 { column -= 1 }; emitted iff outside [start, stop].
//         0x20..=0x7E (printable ASCII): column += 1; emitted iff outside [start, stop].
//         0x00..=0x07, 0x0B..=0x1F, 0x7F: column unchanged; emitted iff outside [start, stop].
//         Valid multi-byte UTF-8: strict RFC 3629 decode (including 3-byte carry across
//           128 KiB read() chunks), column += wcwidth(cp) (0 combining/format, 2 CJK/
//           Fullwidth/Emoji, 1 otherwise); whole codepoint emitted iff outside [start, stop].
//         Invalid or truncated UTF-8: flushes preceding valid bytes, emits
//           "colrm: stdin: Illegal byte sequence\n" to stderr, exits 1.
//       Preserves missing trailing newline on EOF (never adds a phantom '\n').
//       Streams arbitrary-length lines (64 KiB+, 100 MiB+) in strict O(1) flat RSS
//       using two 128 KiB buffers and a 4-byte carry buffer in one lexical region.
//   - Speed architecture:
//       Mode 0 (no args): zero-copy read(0)->write(1) loop for ASCII chunks.
//       Modes 1 & 2: SWAR-validated 8-byte printable-ASCII fast-paths (load_le64
//       + branchless 64-bit mask for copy before start, skip inside [start, stop] or
//       >= start, and copy after stop) with 100% elided hot-loop bounds checks,
//       falling back to exact scalar/UTF-8 handling
//       only for '\n', '\t', '\b', control bytes, and high bytes.
//   - fail-closed (rc=1, stdout=0 B, NO_COLOR=1 plain-ASCII stderr):
//       invalid short/long flags, non-numeric / empty / zero / negative start or stop
//       (including after "--"), trailing junk, start > stop, > 2 positional args,
//       overlong args (>= 4096 B), invalid/truncated UTF-8, read/write errors.
//       Non-printable/non-ASCII bytes in echoed error values are replaced with '?'.
//   - Pure ASCII LF, 0 unsafe, 0 system()/popen(), 1 minimal 2-fn extern "C" POSIX I/O
//     block (read/write only), 0 unproven phasec verify contracts, libSystem.B.dylib only.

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

// ---------- Low-level buffer & POSIX I/O helpers ----------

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

fn b_push_sanitized(out: &mut [u8], pos: usize, src: &[u8], len: usize) -> usize
  requires len <= src.len()
{
  let mut p: usize = pos
  let mut i: usize = 0usize
  while i < len {
    if p < out.len() {
      let b: u8 = src[i]
      if b >= 0x20u8 && b <= 0x7Eu8 {
        out[p] = b
      } else {
        out[p] = '?' as u8
      }
      p = p + 1usize
    } else {
      break
    }
    i = i + 1usize
  }
  return p
}

fn write_all_fd(fd: i32, buf: &[u8], len: usize) -> bool
  requires len <= buf.len()
{
  if len == 0usize {
    return true
  }
  if buf.len() == 0usize {
    return false
  }
  let first: i64 = write_fd_range(fd, buf, len)
  if first == (len as i64) {
    return true
  }
  if first <= 0i64 {
    return false
  }
  let mut done: usize = first as usize
  if done > len {
    return false
  }
  while done < len {
    let rem: usize = len - done
    if done < buf.len() {
      let wn: i64 = write_fd_range(fd, &buf[done..len], rem)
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

fn read_chunk(fd: i32, buf: &mut [u8], cap: usize) -> i64
  requires cap <= buf.len()
{
  if cap == 0usize || buf.len() == 0usize {
    return 0i64
  }
  return read_fd_range(fd, buf, cap)
}

fn str_eq_slice(buf: &[u8], len: usize, s: str) -> bool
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

fn emit_err_str(errbuf: &mut [u8], msg: str) {
  let p: usize = b_push_str(errbuf, 0usize, msg)
  if p > 0usize && p <= errbuf.len() {
    let _ok: bool = write_all_fd(2i32, errbuf, p)
  }
}

fn emit_usage_fd(errbuf: &mut [u8], fd: i32) -> bool {
  let p: usize = b_push_str(errbuf, 0usize, "usage: colrm [start [stop]]\n")
  if p > 0usize && p <= errbuf.len() {
    return write_all_fd(fd, errbuf, p)
  }
  return false
}

fn emit_illegal_option(errbuf: &mut [u8], bad: u8) {
  let mut p: usize = b_push_str(errbuf, 0usize, "phase_colrm: illegal option -- ")
  if bad >= 0x20u8 && bad <= 0x7Eu8 {
    p = b_push(errbuf, p, bad)
  } else {
    p = b_push(errbuf, p, '?' as u8)
  }
  p = b_push_str(errbuf, p, "\nusage: colrm [start [stop]]\n")
  if p > 0usize && p <= errbuf.len() {
    let _ok: bool = write_all_fd(2i32, errbuf, p)
  }
}

fn emit_illegal_column(errbuf: &mut [u8], arg: &[u8], len: usize)
  requires len <= arg.len()
{
  let mut p: usize = b_push_str(errbuf, 0usize, "colrm: illegal column -- ")
  p = b_push_sanitized(errbuf, p, arg, len)
  p = b_push(errbuf, p, '\n' as u8)
  if p > 0usize && p <= errbuf.len() {
    let _ok: bool = write_all_fd(2i32, errbuf, p)
  }
}

// ---------- Column argument parser ----------

// Returns 0 on error (empty, negative, non-numeric, trailing junk, or value 0).
// Returns 1..=COL_MAX on success (clamping all-digit overflows to COL_MAX like Apple).
fn parse_col_arg(buf: &[u8], len: usize) -> u64
  requires len <= buf.len()
{
  let col_max: u64 = 0x7FFFFFFFFFFFF000u64
  let max_div10: u64 = 0x0CCCCCCCCCCCCE66u64
  let mut i: usize = 0usize

  // Match Apple/FreeBSD leading ASCII whitespace skipping (isspace in LC_ALL=C).
  while i < len {
    let b: u8 = buf[i]
    if b == (' ' as u8) || b == ('\t' as u8) || b == ('\n' as u8) || b == 0x0Bu8 || b == 0x0Cu8 || b == ('\r' as u8) {
      i = i + 1usize
    } else {
      break
    }
  }
  if i >= len {
    return 0u64
  }

  // Optional leading '+'. Leading '-' is explicitly rejected (fail-closed).
  let first: u8 = buf[i]
  if first == ('+' as u8) {
    i = i + 1usize
  } else if first == ('-' as u8) {
    return 0u64
  }
  if i >= len {
    return 0u64
  }

  let mut saw_digit: bool = false
  let mut val: u64 = 0u64
  let mut overflow: bool = false
  while i < len {
    let b: u8 = buf[i]
    if b >= ('0' as u8) && b <= ('9' as u8) {
      saw_digit = true
      if !overflow {
        let d: u64 = (b - ('0' as u8)) as u64
        if val > max_div10 {
          overflow = true
          val = col_max
        } else {
          let next: u64 = val * 10u64
          if next >= col_max || col_max - next < d {
            overflow = true
            val = col_max
          } else {
            val = next + d
          }
        }
      }
      i = i + 1usize
    } else {
      return 0u64
    }
  }
  if !saw_digit || val == 0u64 {
    return 0u64
  }
  return val
}

// ---------- UTF-8 RFC 3629 streaming decoder & wcwidth ----------

#inline
fn is_utf8_cont(b: u8) -> bool {
  return (b & 0xC0u8) == 0x80u8
}

#inline
fn utf8_seq_len(b0: u8) -> usize {
  if b0 < 0x80u8 {
    return 1usize
  }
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

#inline
fn utf8_second_ok(b0: u8, b1: u8) -> bool {
  if b0 == 0xE0u8 {
    return b1 >= 0xA0u8 && b1 <= 0xBFu8
  }
  if b0 == 0xEDu8 {
    return b1 >= 0x80u8 && b1 <= 0x9Fu8
  }
  if b0 == 0xF0u8 {
    return b1 >= 0x90u8 && b1 <= 0xBFu8
  }
  if b0 == 0xF4u8 {
    return b1 >= 0x80u8 && b1 <= 0x8Fu8
  }
  return is_utf8_cont(b1)
}

// Decodes a complete 2-, 3-, or 4-byte UTF-8 sequence from seq[0..len].
// Returns the scalar value on success, or 0xFFFFFFFFu32 if invalid.
fn utf8_decode_bytes(seq: &[u8], len: usize) -> u32
  requires len <= seq.len()
{
  if len == 2usize && seq.len() >= 2usize {
    let b0: u8 = seq[0usize]
    let b1: u8 = seq[1usize]
    if b0 >= 0xC2u8 && b0 <= 0xDFu8 && is_utf8_cont(b1) {
      return (((b0 & 0x1Fu8) as u32) << 6u32) | ((b1 & 0x3Fu8) as u32)
    }
    return 0xFFFFFFFFu32
  }
  if len == 3usize && seq.len() >= 3usize {
    let b0: u8 = seq[0usize]
    let b1: u8 = seq[1usize]
    let b2: u8 = seq[2usize]
    if b0 >= 0xE0u8 && b0 <= 0xEFu8 && utf8_second_ok(b0, b1) && is_utf8_cont(b2) {
      return (((b0 & 0x0Fu8) as u32) << 12u32) | (((b1 & 0x3Fu8) as u32) << 6u32) | ((b2 & 0x3Fu8) as u32)
    }
    return 0xFFFFFFFFu32
  }
  if len == 4usize && seq.len() >= 4usize {
    let b0: u8 = seq[0usize]
    let b1: u8 = seq[1usize]
    let b2: u8 = seq[2usize]
    let b3: u8 = seq[3usize]
    if b0 >= 0xF0u8 && b0 <= 0xF4u8 && utf8_second_ok(b0, b1) && is_utf8_cont(b2) && is_utf8_cont(b3) {
      return (((b0 & 0x07u8) as u32) << 18u32) | (((b1 & 0x3Fu8) as u32) << 12u32) | (((b2 & 0x3Fu8) as u32) << 6u32) | ((b3 & 0x3Fu8) as u32)
    }
    return 0xFFFFFFFFu32
  }
  return 0xFFFFFFFFu32
}

// Pure-Phase Unicode display width matching macOS wcwidth():
//   0 for combining/format/C1 controls, 2 for CJK/Fullwidth/Hangul/Emoji, 1 otherwise.
fn wcwidth(cp: u32) -> i8 {
  // Zero-width: C1 controls, combining marks, format/bidi, variation selectors, tags.
  if (cp >= 0x0080u32 && cp <= 0x009Fu32)
     || (cp >= 0x0300u32 && cp <= 0x036Fu32)
     || (cp >= 0x0483u32 && cp <= 0x0489u32)
     || (cp >= 0x0591u32 && cp <= 0x05BDu32)
     || cp == 0x05BFu32 || cp == 0x05C1u32 || cp == 0x05C2u32
     || cp == 0x05C4u32 || cp == 0x05C5u32 || cp == 0x05C7u32
     || (cp >= 0x0600u32 && cp <= 0x0605u32)
     || (cp >= 0x0610u32 && cp <= 0x061Au32)
     || cp == 0x061Cu32
     || (cp >= 0x064Bu32 && cp <= 0x065Fu32)
     || cp == 0x0670u32
     || (cp >= 0x06D6u32 && cp <= 0x06DDu32)
     || (cp >= 0x06DFu32 && cp <= 0x06E4u32)
     || cp == 0x06E7u32 || cp == 0x06E8u32
     || (cp >= 0x06EAu32 && cp <= 0x06EDu32)
     || (cp >= 0x1AB0u32 && cp <= 0x1AFFu32)
     || (cp >= 0x1DC0u32 && cp <= 0x1DFFu32)
     || (cp >= 0x200Bu32 && cp <= 0x200Fu32)
     || (cp >= 0x202Au32 && cp <= 0x202Eu32)
     || (cp >= 0x2060u32 && cp <= 0x2064u32)
     || (cp >= 0x2066u32 && cp <= 0x206Fu32)
     || (cp >= 0x20D0u32 && cp <= 0x20FFu32)
     || (cp >= 0xFE00u32 && cp <= 0xFE0Fu32)
     || (cp >= 0xFE20u32 && cp <= 0xFE2Fu32)
     || cp == 0xFEFFu32
     || (cp >= 0xFFF9u32 && cp <= 0xFFFBu32)
     || cp == 0xE0001u32
     || (cp >= 0xE0020u32 && cp <= 0xE007Fu32)
     || (cp >= 0xE0100u32 && cp <= 0xE01EFu32)
  {
    return 0i8
  }

  // Wide (2 columns): Hangul Jamo, CJK, Fullwidth, Emoji pictographs.
  if (cp >= 0x1100u32 && cp <= 0x115Fu32)
     || cp == 0x231Au32 || cp == 0x231Bu32
     || cp == 0x2329u32 || cp == 0x232Au32
     || (cp >= 0x23E9u32 && cp <= 0x23ECu32)
     || cp == 0x23F0u32 || cp == 0x23F3u32
     || cp == 0x25FDu32 || cp == 0x25FEu32
     || cp == 0x2614u32 || cp == 0x2615u32
     || (cp >= 0x2648u32 && cp <= 0x2653u32)
     || cp == 0x267Fu32 || cp == 0x2693u32 || cp == 0x26A1u32
     || cp == 0x26AAu32 || cp == 0x26ABu32
     || cp == 0x26BDu32 || cp == 0x26BEu32
     || cp == 0x26C4u32 || cp == 0x26C5u32
     || cp == 0x26CEu32 || cp == 0x26D4u32 || cp == 0x26EAu32
     || cp == 0x26F2u32 || cp == 0x26F3u32
     || cp == 0x26F5u32 || cp == 0x26FAu32 || cp == 0x26FDu32
     || cp == 0x2705u32 || cp == 0x270Au32 || cp == 0x270Bu32
     || cp == 0x2728u32 || cp == 0x274Cu32 || cp == 0x274Eu32
     || (cp >= 0x2753u32 && cp <= 0x2755u32)
     || cp == 0x2757u32
     || (cp >= 0x2795u32 && cp <= 0x2797u32)
     || cp == 0x27B0u32 || cp == 0x27BFu32
     || cp == 0x2B1Bu32 || cp == 0x2B1Cu32
     || cp == 0x2B50u32 || cp == 0x2B55u32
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
     || cp == 0x1F004u32 || cp == 0x1F0CFu32 || cp == 0x1F18Eu32
     || (cp >= 0x1F191u32 && cp <= 0x1F19Au32)
     || (cp >= 0x1F200u32 && cp <= 0x1F202u32)
     || (cp >= 0x1F210u32 && cp <= 0x1F23Bu32)
     || (cp >= 0x1F240u32 && cp <= 0x1F248u32)
     || cp == 0x1F250u32 || cp == 0x1F251u32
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

// Fast SWAR check: returns true if all bytes in slice[0..len] are ASCII (< 0x80).
fn is_chunk_ascii(buf: &[u8], len: usize) -> bool
  requires len <= buf.len()
{
  let hi: u64 = 0x8080808080808080u64
  let mut i: usize = 0usize
  while i + 8usize <= len {
    if (ph_load_le64(buf, i) & hi) != 0u64 {
      return false
    }
    i = i + 8usize
  }
  while i < len {
    if buf[i] >= 0x80u8 {
      return false
    }
    i = i + 1usize
  }
  return true
}

fn push_seq_bytes(out: &mut [u8], op: usize, seq: &[u8], len: usize) -> usize
  requires len <= seq.len()
{
  let mut p: usize = op
  let mut k: usize = 0usize
  while k < len {
    if p < out.len() {
      out[p] = seq[k]
      p = p + 1usize
    } else {
      break
    }
    k = k + 1usize
  }
  return p
}

// ---------- Streaming colrm kernels ----------

// Mode 0: no arguments -> direct read(0) -> write(1) pass-through for valid ASCII,
// strict RFC 3629 UTF-8 validation (with 3-byte carry across chunks) when high bytes appear.
// Returns 0=ok, 1=read err, 2=write err, 3=illegal UTF-8.
fn stream_passthrough(in_buf: &mut [u8], out_buf: &mut [u8], carry: &mut [u8], cap: usize) -> i32
  requires cap <= in_buf.len()
  requires cap <= out_buf.len()
  requires carry.len() >= 4usize
{
  let utf8_mode: bool = is_utf8_locale()
  let mut carry_len: usize = 0usize
  let mut carry_need: usize = 0usize

  while true {
    let nr: i64 = read_chunk(0i32, in_buf, cap)
    if nr < 0i64 {
      return 1i32
    }
    if nr == 0i64 {
      if carry_len > 0usize {
        return 3i32
      }
      return 0i32
    }
    let n: usize = nr as usize
    if n > cap || n > in_buf.len() {
      return 1i32
    }

    // Fast path: pure ASCII chunk with no pending carry -> zero-copy write.
    if carry_len == 0usize && is_chunk_ascii(in_buf, n) {
      if !write_all_fd(1i32, in_buf, n) {
        return 2i32
      }
      continue
    }

    let mut op: usize = 0usize
    let mut i: usize = 0usize

    // Complete any pending multi-byte sequence from the previous chunk.
    while carry_len > 0usize && i < n && i < in_buf.len() {
      let b: u8 = in_buf[i]
      if carry_len == 1usize {
        if !utf8_second_ok(carry[0usize], b) {
          if op > 0usize && op <= out_buf.len() {
            let _f: bool = write_all_fd(1i32, out_buf, op)
          }
          return 3i32
        }
      } else {
        if !is_utf8_cont(b) {
          if op > 0usize && op <= out_buf.len() {
            let _f: bool = write_all_fd(1i32, out_buf, op)
          }
          return 3i32
        }
      }
      if carry_len < carry.len() {
        carry[carry_len] = b
        carry_len = carry_len + 1usize
        i = i + 1usize
      } else {
        return 3i32
      }
      if carry_len == carry_need {
        if carry_need > carry.len() {
          return 3i32
        }
        let cp: u32 = utf8_decode_bytes(carry, carry_need)
        if cp == 0xFFFFFFFFu32 {
          if op > 0usize && op <= out_buf.len() {
            let _f: bool = write_all_fd(1i32, out_buf, op)
          }
          return 3i32
        }
        if op + 4usize > cap || op + 4usize > out_buf.len() {
          if op <= out_buf.len() {
            if !write_all_fd(1i32, out_buf, op) {
              return 2i32
            }
          }
          op = 0usize
        }
        op = push_seq_bytes(out_buf, op, carry, carry_need)
        carry_len = 0usize
        carry_need = 0usize
      }
    }

    while i < n && i < in_buf.len() {
      if op + 4usize > cap || op + 4usize > out_buf.len() {
        if op <= out_buf.len() {
          if !write_all_fd(1i32, out_buf, op) {
            return 2i32
          }
        }
        op = 0usize
      }
      let b0: u8 = in_buf[i]
      if !utf8_mode || b0 < 0x80u8 {
        if op < out_buf.len() {
          out_buf[op] = b0
          op = op + 1usize
        }
        i = i + 1usize
      } else {
        let need: usize = utf8_seq_len(b0)
        if need == 0usize {
          if op > 0usize && op <= out_buf.len() {
            let _f: bool = write_all_fd(1i32, out_buf, op)
          }
          return 3i32
        }
        let rem: usize = n - i
        if rem < need {
          // Buffer partial sequence into carry across chunk boundary.
          carry[0usize] = b0
          carry_len = 1usize
          carry_need = need
          i = i + 1usize
          while i < n && i < in_buf.len() && carry_len < carry.len() {
            let bx: u8 = in_buf[i]
            if carry_len == 1usize {
              if !utf8_second_ok(carry[0usize], bx) {
                if op > 0usize && op <= out_buf.len() {
                  let _f: bool = write_all_fd(1i32, out_buf, op)
                }
                return 3i32
              }
            } else if !is_utf8_cont(bx) {
              if op > 0usize && op <= out_buf.len() {
                let _f: bool = write_all_fd(1i32, out_buf, op)
              }
              return 3i32
            }
            carry[carry_len] = bx
            carry_len = carry_len + 1usize
            i = i + 1usize
          }
          break
        }
        // Full sequence available in in_buf[i..i+need].
        if need > carry.len() {
          return 3i32
        }
        let mut k: usize = 0usize
        while k < need && i + k < in_buf.len() && k < carry.len() {
          carry[k] = in_buf[i + k]
          k = k + 1usize
        }
        let cp: u32 = utf8_decode_bytes(carry, need)
        if cp == 0xFFFFFFFFu32 {
          if op > 0usize && op <= out_buf.len() {
            let _f: bool = write_all_fd(1i32, out_buf, op)
          }
          return 3i32
        }
        op = push_seq_bytes(out_buf, op, carry, need)
        i = i + need
      }
    }

    if op > 0usize && op <= out_buf.len() {
      if !write_all_fd(1i32, out_buf, op) {
        return 2i32
      }
    }
  }
  return 0i32
}

#inline
fn is_all_printable8(w: u64) -> bool {
  let hi: u64 = 0x8080808080808080u64
  if (w & hi) != 0u64 {
    return false
  }
  if ((w + 0x6060606060606060u64) & hi) != hi {
    return false
  }
  if ((w + 0x0101010101010101u64) & hi) != 0u64 {
    return false
  }
  return true
}

// Mode 1: start >= 1, no stop (drop from start through EOL).
// Returns 0=ok, 1=read err, 2=write err, 3=illegal UTF-8.
fn stream_from_start(in_buf: &mut [u8], out_buf: &mut [u8], carry: &mut [u8], cap: usize, start: u64) -> i32
  requires cap <= in_buf.len()
  requires cap <= out_buf.len()
  requires carry.len() >= 4usize
{
  if start == 0u64 {
    return 1i32
  }
  let col_cap: u64 = 0x7FFFFFFFFFFFF000u64
  let mut col: u64 = 0u64
  let mut op: usize = 0usize
  let utf8_mode: bool = is_utf8_locale()
  let mut carry_len: usize = 0usize
  let mut carry_need: usize = 0usize

  while true {
    let nr: i64 = read_chunk(0i32, in_buf, cap)
    if nr < 0i64 {
      if op > 0usize && op <= out_buf.len() {
        let _f: bool = write_all_fd(1i32, out_buf, op)
      }
      return 1i32
    }
    if nr == 0i64 {
      if carry_len > 0usize {
        if op > 0usize && op <= out_buf.len() {
          let _f: bool = write_all_fd(1i32, out_buf, op)
        }
        return 3i32
      }
      break
    }
    let n: usize = nr as usize
    if n > cap || n > in_buf.len() {
      return 1i32
    }
    let mut i: usize = 0usize

    // Complete any pending multi-byte UTF-8 sequence from the previous chunk.
    while carry_len > 0usize && i < n && i < in_buf.len() {
      let bx: u8 = in_buf[i]
      if carry_len == 1usize {
        if !utf8_second_ok(carry[0usize], bx) {
          if op > 0usize && op <= out_buf.len() {
            let _f: bool = write_all_fd(1i32, out_buf, op)
          }
          return 3i32
        }
      } else if !is_utf8_cont(bx) {
        if op > 0usize && op <= out_buf.len() {
          let _f: bool = write_all_fd(1i32, out_buf, op)
        }
        return 3i32
      }
      if carry_len < carry.len() {
        carry[carry_len] = bx
        carry_len = carry_len + 1usize
        i = i + 1usize
      } else {
        return 3i32
      }
      if carry_len == carry_need {
        if carry_need > carry.len() {
          return 3i32
        }
        let cp: u32 = utf8_decode_bytes(carry, carry_need)
        if cp == 0xFFFFFFFFu32 {
          if op > 0usize && op <= out_buf.len() {
            let _f: bool = write_all_fd(1i32, out_buf, op)
          }
          return 3i32
        }
        let w: i8 = wcwidth(cp)
        if w > 0i8 {
          let wu: u64 = w as u64
          if col <= col_cap - wu {
            col = col + wu
          } else {
            col = col_cap
          }
        }
        if col < start {
          if op + 4usize > cap || op + 4usize > out_buf.len() {
            if op <= out_buf.len() {
              if !write_all_fd(1i32, out_buf, op) {
                return 2i32
              }
            }
            op = 0usize
          }
          op = push_seq_bytes(out_buf, op, carry, carry_need)
        }
        carry_len = 0usize
        carry_need = 0usize
      }
    }

    while i < n && i < in_buf.len() {
      if op + 4usize > cap || op + 4usize > out_buf.len() {
        if op <= out_buf.len() {
          if !write_all_fd(1i32, out_buf, op) {
            return 2i32
          }
        }
        op = 0usize
      }

      // Fast path A: copy contiguous printable ASCII bytes strictly before start.
      if col < start && start - col > 1u64 {
        while i + 8usize <= n && op + 8usize <= cap && col < start && start - col > 8u64 {
          if !is_all_printable8(ph_load_le64(in_buf, i)) {
            break
          }
          let mut k: usize = 0usize
          while k < 8usize {
            if i < in_buf.len() && op < out_buf.len() {
              out_buf[op] = in_buf[i]
              op = op + 1usize
              i = i + 1usize
            } else {
              break
            }
            k = k + 1usize
          }
          col = col + 8u64
        }
        while i < n && i < in_buf.len() && op < cap && op < out_buf.len() && col < start - 1u64 {
          let b: u8 = in_buf[i]
          if b >= 0x20u8 && b <= 0x7Eu8 {
            out_buf[op] = b
            op = op + 1usize
            i = i + 1usize
            col = col + 1u64
          } else {
            break
          }
        }
        if i >= n {
          break
        }
        if op + 4usize > cap || op + 4usize > out_buf.len() {
          continue
        }
      } else if col >= start {
        // Fast path B: SWAR skip 8 printable ASCII bytes at a time at or past start.
        while i + 8usize <= n && col >= start && col <= col_cap - 8u64 {
          if is_all_printable8(ph_load_le64(in_buf, i)) {
            i = i + 8usize
            col = col + 8u64
          } else {
            break
          }
        }
        while i < n && i < in_buf.len() && col >= start && col < col_cap {
          let b: u8 = in_buf[i]
          if b >= 0x20u8 && b <= 0x7Eu8 {
            i = i + 1usize
            col = col + 1u64
          } else {
            break
          }
        }
        if i >= n {
          break
        }
      }

      // Exact Apple scalar & streaming UTF-8 handler.
      if i < in_buf.len() && op < out_buf.len() {
        let ch: u8 = in_buf[i]
        if !utf8_mode || ch < 0x80u8 {
          i = i + 1usize
          if ch == ('\n' as u8) {
            out_buf[op] = ch
            op = op + 1usize
            col = 0u64
          } else if ch >= 0x20u8 && ch <= 0x7Eu8 {
            if col < col_cap {
              col = col + 1u64
            }
            if col < start {
              out_buf[op] = ch
              op = op + 1usize
            }
          } else if ch == ('\t' as u8) {
            if col <= col_cap - 8u64 {
              col = (col + 8u64) & 0xFFFFFFFFFFFFFFF8u64
            } else {
              col = col_cap
            }
            if col < start {
              out_buf[op] = ch
              op = op + 1usize
            }
          } else if ch == 0x08u8 {
            if col > 0u64 {
              col = col - 1u64
            }
            if col < start {
              out_buf[op] = ch
              op = op + 1usize
            }
          } else {
            if col < start {
              out_buf[op] = ch
              op = op + 1usize
            }
          }
        } else {
          let need: usize = utf8_seq_len(ch)
          if need == 0usize {
            if op > 0usize && op <= out_buf.len() {
              let _f: bool = write_all_fd(1i32, out_buf, op)
            }
            return 3i32
          }
          let rem: usize = n - i
          if rem < need {
            carry[0usize] = ch
            carry_len = 1usize
            carry_need = need
            i = i + 1usize
            while i < n && i < in_buf.len() && carry_len < carry.len() {
              let bx: u8 = in_buf[i]
              if carry_len == 1usize {
                if !utf8_second_ok(carry[0usize], bx) {
                  if op > 0usize && op <= out_buf.len() {
                    let _f: bool = write_all_fd(1i32, out_buf, op)
                  }
                  return 3i32
                }
              } else if !is_utf8_cont(bx) {
                if op > 0usize && op <= out_buf.len() {
                  let _f: bool = write_all_fd(1i32, out_buf, op)
                }
                return 3i32
              }
              carry[carry_len] = bx
              carry_len = carry_len + 1usize
              i = i + 1usize
            }
            break
          }
          if need > carry.len() {
            return 3i32
          }
          let mut k: usize = 0usize
          while k < need && i + k < in_buf.len() && k < carry.len() {
            carry[k] = in_buf[i + k]
            k = k + 1usize
          }
          let cp: u32 = utf8_decode_bytes(carry, need)
          if cp == 0xFFFFFFFFu32 {
            if op > 0usize && op <= out_buf.len() {
              let _f: bool = write_all_fd(1i32, out_buf, op)
            }
            return 3i32
          }
          let w: i8 = wcwidth(cp)
          if w > 0i8 {
            let wu: u64 = w as u64
            if col <= col_cap - wu {
              col = col + wu
            } else {
              col = col_cap
            }
          }
          if col < start {
            op = push_seq_bytes(out_buf, op, carry, need)
          }
          i = i + need
        }
      }
    }
  }

  if op > 0usize && op <= out_buf.len() {
    if !write_all_fd(1i32, out_buf, op) {
      return 2i32
    }
  }
  return 0i32
}

// Mode 2: 1 <= start <= stop (drop [start, stop] inclusive).
// Returns 0=ok, 1=read err, 2=write err, 3=illegal UTF-8.
fn stream_range(in_buf: &mut [u8], out_buf: &mut [u8], carry: &mut [u8], cap: usize, start: u64, stop: u64) -> i32
  requires cap <= in_buf.len()
  requires cap <= out_buf.len()
  requires carry.len() >= 4usize
{
  if start == 0u64 || stop < start {
    return 1i32
  }
  let col_cap: u64 = 0x7FFFFFFFFFFFF000u64
  let mut col: u64 = 0u64
  let mut op: usize = 0usize
  let utf8_mode: bool = is_utf8_locale()
  let mut carry_len: usize = 0usize
  let mut carry_need: usize = 0usize

  while true {
    let nr: i64 = read_chunk(0i32, in_buf, cap)
    if nr < 0i64 {
      if op > 0usize && op <= out_buf.len() {
        let _f: bool = write_all_fd(1i32, out_buf, op)
      }
      return 1i32
    }
    if nr == 0i64 {
      if carry_len > 0usize {
        if op > 0usize && op <= out_buf.len() {
          let _f: bool = write_all_fd(1i32, out_buf, op)
        }
        return 3i32
      }
      break
    }
    let n: usize = nr as usize
    if n > cap || n > in_buf.len() {
      return 1i32
    }
    let mut i: usize = 0usize

    // Complete any pending multi-byte UTF-8 sequence from the previous chunk.
    while carry_len > 0usize && i < n && i < in_buf.len() {
      let bx: u8 = in_buf[i]
      if carry_len == 1usize {
        if !utf8_second_ok(carry[0usize], bx) {
          if op > 0usize && op <= out_buf.len() {
            let _f: bool = write_all_fd(1i32, out_buf, op)
          }
          return 3i32
        }
      } else if !is_utf8_cont(bx) {
        if op > 0usize && op <= out_buf.len() {
          let _f: bool = write_all_fd(1i32, out_buf, op)
        }
        return 3i32
      }
      if carry_len < carry.len() {
        carry[carry_len] = bx
        carry_len = carry_len + 1usize
        i = i + 1usize
      } else {
        return 3i32
      }
      if carry_len == carry_need {
        if carry_need > carry.len() {
          return 3i32
        }
        let cp: u32 = utf8_decode_bytes(carry, carry_need)
        if cp == 0xFFFFFFFFu32 {
          if op > 0usize && op <= out_buf.len() {
            let _f: bool = write_all_fd(1i32, out_buf, op)
          }
          return 3i32
        }
        let w: i8 = wcwidth(cp)
        if w > 0i8 {
          let wu: u64 = w as u64
          if col <= col_cap - wu {
            col = col + wu
          } else {
            col = col_cap
          }
        }
        if col < start || col > stop {
          if op + 4usize > cap || op + 4usize > out_buf.len() {
            if op <= out_buf.len() {
              if !write_all_fd(1i32, out_buf, op) {
                return 2i32
              }
            }
            op = 0usize
          }
          op = push_seq_bytes(out_buf, op, carry, carry_need)
        }
        carry_len = 0usize
        carry_need = 0usize
      }
    }

    while i < n && i < in_buf.len() {
      if op + 4usize > cap || op + 4usize > out_buf.len() {
        if op <= out_buf.len() {
          if !write_all_fd(1i32, out_buf, op) {
            return 2i32
          }
        }
        op = 0usize
      }

      if col < start && start - col > 1u64 {
        // Fast path A: SWAR-validated 8-byte printable ASCII copy strictly before start.
        while i + 8usize <= n && op + 8usize <= cap && col < start && start - col > 8u64 {
          if !is_all_printable8(ph_load_le64(in_buf, i)) {
            break
          }
          let mut k: usize = 0usize
          while k < 8usize {
            if i < in_buf.len() && op < out_buf.len() {
              out_buf[op] = in_buf[i]
              op = op + 1usize
              i = i + 1usize
            } else {
              break
            }
            k = k + 1usize
          }
          col = col + 8u64
        }
        while i < n && i < in_buf.len() && op < cap && op < out_buf.len() && col < start - 1u64 {
          let b: u8 = in_buf[i]
          if b >= 0x20u8 && b <= 0x7Eu8 {
            out_buf[op] = b
            op = op + 1usize
            i = i + 1usize
            col = col + 1u64
          } else {
            break
          }
        }
        if i >= n {
          break
        }
        if op + 4usize > cap || op + 4usize > out_buf.len() {
          continue
        }
      } else if col + 1u64 >= start && col < stop {
        // Fast path B: SWAR skip 8 printable ASCII bytes at a time inside [start, stop].
        while i + 8usize <= n && col + 1u64 >= start && col < stop && stop - col >= 8u64 {
          if is_all_printable8(ph_load_le64(in_buf, i)) {
            i = i + 8usize
            col = col + 8u64
          } else {
            break
          }
        }
        while i < n && i < in_buf.len() && col + 1u64 >= start && col < stop {
          let b: u8 = in_buf[i]
          if b >= 0x20u8 && b <= 0x7Eu8 {
            i = i + 1usize
            col = col + 1u64
          } else {
            break
          }
        }
        if i >= n {
          break
        }
      } else if col >= stop {
        // Fast path C: SWAR-validated 8-byte printable ASCII copy strictly past stop.
        while i + 8usize <= n && op + 8usize <= cap && col >= stop && col <= col_cap - 8u64 {
          if !is_all_printable8(ph_load_le64(in_buf, i)) {
            break
          }
          let mut k: usize = 0usize
          while k < 8usize {
            if i < in_buf.len() && op < out_buf.len() {
              out_buf[op] = in_buf[i]
              op = op + 1usize
              i = i + 1usize
            } else {
              break
            }
            k = k + 1usize
          }
          col = col + 8u64
        }
        while i < n && i < in_buf.len() && op < cap && op < out_buf.len() && col >= stop && col < col_cap {
          let b: u8 = in_buf[i]
          if b >= 0x20u8 && b <= 0x7Eu8 {
            out_buf[op] = b
            op = op + 1usize
            i = i + 1usize
            col = col + 1u64
          } else {
            break
          }
        }
        if i >= n {
          break
        }
        if op + 4usize > cap || op + 4usize > out_buf.len() {
          continue
        }
      }

      // Exact Apple scalar & streaming UTF-8 handler.
      if i < in_buf.len() && op < out_buf.len() {
        let ch: u8 = in_buf[i]
        if !utf8_mode || ch < 0x80u8 {
          i = i + 1usize
          if ch == ('\n' as u8) {
            out_buf[op] = ch
            op = op + 1usize
            col = 0u64
          } else if ch >= 0x20u8 && ch <= 0x7Eu8 {
            if col < col_cap {
              col = col + 1u64
            }
            if col < start || col > stop {
              out_buf[op] = ch
              op = op + 1usize
            }
          } else if ch == ('\t' as u8) {
            if col <= col_cap - 8u64 {
              col = (col + 8u64) & 0xFFFFFFFFFFFFFFF8u64
            } else {
              col = col_cap
            }
            if col < start || col > stop {
              out_buf[op] = ch
              op = op + 1usize
            }
          } else if ch == 0x08u8 {
            if col > 0u64 {
              col = col - 1u64
            }
            if col < start || col > stop {
              out_buf[op] = ch
              op = op + 1usize
            }
          } else {
            if col < start || col > stop {
              out_buf[op] = ch
              op = op + 1usize
            }
          }
        } else {
          let need: usize = utf8_seq_len(ch)
          if need == 0usize {
            if op > 0usize && op <= out_buf.len() {
              let _f: bool = write_all_fd(1i32, out_buf, op)
            }
            return 3i32
          }
          let rem: usize = n - i
          if rem < need {
            carry[0usize] = ch
            carry_len = 1usize
            carry_need = need
            i = i + 1usize
            while i < n && i < in_buf.len() && carry_len < carry.len() {
              let bx: u8 = in_buf[i]
              if carry_len == 1usize {
                if !utf8_second_ok(carry[0usize], bx) {
                  if op > 0usize && op <= out_buf.len() {
                    let _f: bool = write_all_fd(1i32, out_buf, op)
                  }
                  return 3i32
                }
              } else if !is_utf8_cont(bx) {
                if op > 0usize && op <= out_buf.len() {
                  let _f: bool = write_all_fd(1i32, out_buf, op)
                }
                return 3i32
              }
              carry[carry_len] = bx
              carry_len = carry_len + 1usize
              i = i + 1usize
            }
            break
          }
          if need > carry.len() {
            return 3i32
          }
          let mut k: usize = 0usize
          while k < need && i + k < in_buf.len() && k < carry.len() {
            carry[k] = in_buf[i + k]
            k = k + 1usize
          }
          let cp: u32 = utf8_decode_bytes(carry, need)
          if cp == 0xFFFFFFFFu32 {
            if op > 0usize && op <= out_buf.len() {
              let _f: bool = write_all_fd(1i32, out_buf, op)
            }
            return 3i32
          }
          let w: i8 = wcwidth(cp)
          if w > 0i8 {
            let wu: u64 = w as u64
            if col <= col_cap - wu {
              col = col + wu
            } else {
              col = col_cap
            }
          }
          if col < start || col > stop {
            op = push_seq_bytes(out_buf, op, carry, need)
          }
          i = i + need
        }
      }
    }
  }

  if op > 0usize && op <= out_buf.len() {
    if !write_all_fd(1i32, out_buf, op) {
      return 2i32
    }
  }
  return 0i32
}

// ---------- Entry point ----------

fn main() -> i32 {
  region r {
    let io_cap: usize = 131072usize
    let arg_cap: usize = 4096usize
    let err_cap: usize = 4096usize
    let mut in_buf = alloc<u8>(io_cap) in r
    let mut out_buf = alloc<u8>(io_cap) in r
    let mut carry = alloc<u8>(4usize) in r
    let mut argbuf = alloc<u8>(arg_cap) in r
    let mut errbuf = alloc<u8>(err_cap) in r

    let argc: i64 = cli_arg_count()
    let mut ai: i64 = 1i64
    let mut after_dd: bool = false
    let mut pos_count: i32 = 0i32
    let mut start: u64 = 0u64
    let mut stop: u64 = 0u64

    while ai < argc {
      let an: i64 = cli_arg_bytes(ai as usize, argbuf)
      if an < 0i64 || an >= (arg_cap as i64) || (an as usize) >= argbuf.len() {
        emit_err_str(errbuf, "phase_colrm: argument too long\n")
        return 1i32
      }
      let alen: usize = an as usize

      if !after_dd && alen >= 2usize && argbuf[0usize] == ('-' as u8) {
        if str_eq_slice(argbuf, alen, "--") {
          after_dd = true
          ai = ai + 1i64
          continue
        }
        if str_eq_slice(argbuf, alen, "--help") {
          if !emit_usage_fd(errbuf, 1i32) {
            emit_err_str(errbuf, "phase_colrm: write error\n")
            return 1i32
          }
          return 0i32
        }
        emit_illegal_option(errbuf, argbuf[1usize])
        return 1i32
      }

      if pos_count >= 2i32 {
        let _ok: bool = emit_usage_fd(errbuf, 2i32)
        return 1i32
      }

      let v: u64 = parse_col_arg(argbuf, alen)
      if v == 0u64 {
        emit_illegal_column(errbuf, argbuf, alen)
        return 1i32
      }
      if pos_count == 0i32 {
        start = v
      } else {
        stop = v
      }
      pos_count = pos_count + 1i32
      ai = ai + 1i64
    }

    if pos_count == 2i32 && start > stop {
      emit_err_str(errbuf, "colrm: illegal start and stop columns\n")
      return 1i32
    }

    let mut rc: i32 = 0i32
    if pos_count == 0i32 {
      rc = stream_passthrough(in_buf, out_buf, carry, io_cap)
    } else if pos_count == 1i32 {
      rc = stream_from_start(in_buf, out_buf, carry, io_cap, start)
    } else {
      rc = stream_range(in_buf, out_buf, carry, io_cap, start, stop)
    }

    if rc == 1i32 {
      emit_err_str(errbuf, "phase_colrm: read error\n")
      return 1i32
    }
    if rc == 2i32 {
      emit_err_str(errbuf, "phase_colrm: write error\n")
      return 1i32
    }
    if rc == 3i32 {
      emit_err_str(errbuf, "colrm: stdin: Illegal byte sequence\n")
      return 1i32
    }
    return 0i32
  }
}
