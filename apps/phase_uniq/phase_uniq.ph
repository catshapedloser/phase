// phase_uniq: Pure safe Phase streaming replacement for BSD /usr/bin/uniq.
// Features:
//   - Flags: -c (count prefix), -d (only repeated), -u (only unique), -i (ASCII ignore case),
//            -f N (skip N fields), -s N (skip N chars), combined flags (-ci, -cd, -cu, -cf1, etc.)
//   - -- end of options, "-" stdin, optional input_file and output_file positional args
//   - Exact BSD /usr/bin/uniq parity: %4llu count format, -d/-u interaction, trailing/missing LF,
//     CRLF preservation, empty input, embedded NUL safety, arbitrarily long lines
//   - 128 KiB streaming buffered I/O with zero-copy inline line path, SWAR 64-bit newline scan,
//     and 64-bit SWAR equality with sorted-workload last-byte early reject (low flat RSS)
//   - Fail-closed on invalid flags, bad/missing -f/-s values, missing input, unwritable output,
//     and extra positional args (rc=1, stdout=0 B, clear stderr, NO_COLOR=1 clean)
//   - Zero unsafe, zero unproven phasec verify contracts, libSystem.B.dylib only.

use std::fs::{open_ro, creat_file, read_fd_range, write_fd_range, close_fd}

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

fn emit_usage(errbuf: &mut [u8]) {
  emit_err_str(errbuf, "usage: phase_uniq [-cdiu] [-f fields] [-s chars] [input [output]]\n")
}

fn emit_illegal_opt(errbuf: &mut [u8], bad: u8) {
  let mut p: usize = 0usize
  p = b_push_str(errbuf, p, "phase_uniq: invalid option -- ")
  p = b_push(errbuf, p, bad)
  p = b_push_str(errbuf, p, "\nusage: phase_uniq [-cdiu] [-f fields] [-s chars] [input [output]]\n")
  let _w: i64 = write_stderr_bytes(&errbuf[0..p])
}

fn emit_missing_arg(errbuf: &mut [u8], opt: u8) {
  let mut p: usize = 0usize
  p = b_push_str(errbuf, p, "phase_uniq: option requires an argument -- ")
  p = b_push(errbuf, p, opt)
  p = b_push_str(errbuf, p, "\nusage: phase_uniq [-cdiu] [-f fields] [-s chars] [input [output]]\n")
  let _w: i64 = write_stderr_bytes(&errbuf[0..p])
}

fn emit_invalid_num(errbuf: &mut [u8], kind: str, arg: &[u8], off: usize, len: usize)
  requires off <= arg.len()
  requires len <= arg.len() - off
{
  let mut p: usize = 0usize
  p = b_push_str(errbuf, p, "phase_uniq: ")
  p = b_push_str(errbuf, p, kind)
  p = b_push_str(errbuf, p, " skip value is invalid: ")
  p = b_push_bytes(errbuf, p, arg, off, len)
  p = b_push(errbuf, p, 10u8)
  let _w: i64 = write_stderr_bytes(&errbuf[0..p])
}

fn emit_file_err(errbuf: &mut [u8], path: &[u8], path_len: usize, msg: str)
  requires path_len <= path.len()
{
  let mut p: usize = 0usize
  p = b_push_str(errbuf, p, "phase_uniq: ")
  p = b_push_bytes(errbuf, p, path, 0usize, path_len)
  p = b_push_str(errbuf, p, ": ")
  p = b_push_str(errbuf, p, msg)
  p = b_push(errbuf, p, 10u8)
  let _w: i64 = write_stderr_bytes(&errbuf[0..p])
}

// ---------- Lookup tables & SWAR helpers ----------

fn init_lower_lut(lut: &mut [u8])
  requires lut.len() >= 256usize
{
  let mut i: usize = 0usize
  while i < 256usize {
    if i >= 65usize && i <= 90usize {
      lut[i] = (i + 32usize) as u8
    } else {
      lut[i] = i as u8
    }
    i = i + 1usize
  }
}

fn init_ws_lut(lut: &mut [u8])
  requires lut.len() >= 256usize
{
  let mut i: usize = 0usize
  while i < 256usize {
    // POSIX/BSD uniq -f uses isblank(): ' ' (32) and '\t' (9) only
    if i == 32usize || i == 9usize {
      lut[i] = 1u8
    } else {
      lut[i] = 0u8
    }
    i = i + 1usize
  }
}

fn load_u64_le(buf: &[u8], i: usize) -> u64
  requires i + 8usize <= buf.len()
{
  let b0: u64 = buf[i] as u64
  let b1: u64 = buf[i + 1usize] as u64
  let b2: u64 = buf[i + 2usize] as u64
  let b3: u64 = buf[i + 3usize] as u64
  let b4: u64 = buf[i + 4usize] as u64
  let b5: u64 = buf[i + 5usize] as u64
  let b6: u64 = buf[i + 6usize] as u64
  let b7: u64 = buf[i + 7usize] as u64
  return b0 | (b1 << 8u64) | (b2 << 16u64) | (b3 << 24u64) | (b4 << 32u64) | (b5 << 40u64) | (b6 << 48u64) | (b7 << 56u64)
}

// Find first '\n' (10u8) in buf[start..end]. Returns index of '\n', or end if not found.
fn find_nl_swar(buf: &[u8], start: usize, end: usize) -> usize
  requires start <= end
  requires end <= buf.len()
{
  let nl_mask: u64 = 723401728380766730u64   // 0x0A0A0A0A0A0A0A0A
  let ones: u64 = 72340172838076673u64       // 0x0101010101010101
  let highs: u64 = 9259542123273814144u64    // 0x8080808080808080
  let mut i: usize = start
  while i + 8usize <= end {
    let w: u64 = load_le64(buf, i)
    let x: u64 = w ^ nl_mask
    let m: u64 = wrapping_sub(x, ones) & (x ^ 18446744073709551615u64) & highs
    if m != 0u64 {
      let mut k: usize = 0usize
      while k < 8usize {
        if buf[i + k] == 10u8 {
          return i + k
        }
        k = k + 1usize
      }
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

// Strict RFC 3629 UTF-8 character byte length at buf[off..end].
// Returns 1..4 on valid UTF-8, or 0 on invalid/overlong/surrogate/truncated sequence.
fn utf8_char_len(buf: &[u8], off: usize, end: usize) -> usize
  requires off < end
  requires end <= buf.len()
{
  let b0: u8 = buf[off]
  if b0 < 128u8 {
    return 1usize
  }
  let rem: usize = end - off
  if b0 >= 194u8 && b0 <= 223u8 {
    if rem < 2usize { return 0usize }
    let b1: u8 = buf[off + 1usize]
    if b1 < 128u8 || b1 > 191u8 { return 0usize }
    return 2usize
  }
  if b0 >= 224u8 && b0 <= 239u8 {
    if rem < 3usize { return 0usize }
    let b1: u8 = buf[off + 1usize]
    let b2: u8 = buf[off + 2usize]
    if b1 < 128u8 || b1 > 191u8 || b2 < 128u8 || b2 > 191u8 { return 0usize }
    if b0 == 224u8 && b1 < 160u8 { return 0usize }
    if b0 == 237u8 && b1 > 159u8 { return 0usize }
    return 3usize
  }
  if b0 >= 240u8 && b0 <= 244u8 {
    if rem < 4usize { return 0usize }
    let b1: u8 = buf[off + 1usize]
    let b2: u8 = buf[off + 2usize]
    let b3: u8 = buf[off + 3usize]
    if b1 < 128u8 || b1 > 191u8 || b2 < 128u8 || b2 > 191u8 || b3 < 128u8 || b3 > 191u8 { return 0usize }
    if b0 == 240u8 && b1 < 144u8 { return 0usize }
    if b0 == 244u8 && b1 > 143u8 { return 0usize }
    return 4usize
  }
  return 0usize
}

// Skip skip_fields whitespace-delimited fields, then skip_chars UTF-8 characters, within buf[start..start+len].
// Sets bad_utf8[0] = true on invalid/truncated UTF-8 encountered while skipping characters.
// Returns byte offset relative to start (clamped to len).
fn compute_key_off(
  buf: &[u8],
  start: usize,
  len: usize,
  skip_fields: usize,
  skip_chars: usize,
  ws_lut: &[u8],
  bad_utf8: &mut [bool]
) -> usize
  requires start <= buf.len()
  requires len <= buf.len() - start
  requires ws_lut.len() >= 256usize
  requires bad_utf8.len() >= 1usize
{
  let mut p: usize = 0usize
  let mut f: usize = 0usize
  while f < skip_fields && p < len {
    while p < len && ws_lut[buf[start + p] as usize] != 0u8 {
      p = p + 1usize
    }
    while p < len && ws_lut[buf[start + p] as usize] == 0u8 {
      p = p + 1usize
    }
    f = f + 1usize
  }
  if skip_chars > 0usize {
    let end: usize = start + len
    let mut skipped: usize = 0usize
    while skipped < skip_chars && p < len {
      let off: usize = start + p
      if buf[off] < 128u8 {
        p = p + 1usize
        skipped = skipped + 1usize
      } else {
        if off >= end || end > buf.len() {
          bad_utf8[0] = true
          return len
        }
        let clen: usize = utf8_char_len(buf, off, end)
        if clen == 0usize || clen > len - p {
          bad_utf8[0] = true
          return len
        }
        p = p + clen
        skipped = skipped + 1usize
      }
    }
  }
  return p
}

// Fast exact equality of a[a_off..a_off+len] and b[b_off..b_off+len].
// Uses last-byte early reject (high hit rate on sorted inputs) + 64-bit SWAR compare.
fn eq_bytes_exact(a: &[u8], a_off: usize, b: &[u8], b_off: usize, len: usize) -> bool
  requires a_off <= a.len()
  requires len <= a.len() - a_off
  requires b_off <= b.len()
  requires len <= b.len() - b_off
{
  if len == 0usize {
    return true
  }
  let last: usize = len - 1usize
  if a[a_off + last] != b[b_off + last] {
    return false
  }
  let mut i: usize = 0usize
  while i + 8usize <= len {
    if load_le64(a, a_off + i) != load_le64(b, b_off + i) {
      return false
    }
    i = i + 8usize
  }
  while i < len {
    if a[a_off + i] != b[b_off + i] {
      return false
    }
    i = i + 1usize
  }
  return true
}

// Unicode simple lowercase folding covering ASCII, Latin-1 Supplement,
// Latin Extended-A, Greek/Coptic, and Cyrillic.
fn unicode_fold_lower(cp: u32) -> u32 {
  if cp >= 65u32 && cp <= 90u32 {
    return cp + 32u32
  }
  if cp < 128u32 {
    return cp
  }
  // Latin-1 Supplement: U+00C0..U+00D6, U+00D8..U+00DE
  if (cp >= 192u32 && cp <= 214u32) || (cp >= 216u32 && cp <= 222u32) {
    return cp + 32u32
  }
  // Latin Extended-A (U+0100..U+017F)
  if cp >= 256u32 && cp <= 302u32 && (cp & 1u32) == 0u32 {
    return cp + 1u32
  }
  if cp >= 306u32 && cp <= 310u32 && (cp & 1u32) == 0u32 {
    return cp + 1u32
  }
  if cp >= 313u32 && cp <= 327u32 && (cp & 1u32) == 1u32 {
    return cp + 1u32
  }
  if cp >= 330u32 && cp <= 374u32 && (cp & 1u32) == 0u32 {
    return cp + 1u32
  }
  if cp == 376u32 {
    return 255u32
  }
  if cp >= 377u32 && cp <= 381u32 && (cp & 1u32) == 1u32 {
    return cp + 1u32
  }
  // Greek and Coptic
  if cp == 902u32 {
    return 940u32
  }
  if cp >= 904u32 && cp <= 906u32 {
    return cp + 37u32
  }
  if cp == 908u32 {
    return 972u32
  }
  if cp == 910u32 || cp == 911u32 {
    return cp + 63u32
  }
  if cp >= 913u32 && cp <= 929u32 {
    return cp + 32u32
  }
  if cp >= 931u32 && cp <= 939u32 {
    return cp + 32u32
  }
  if cp == 962u32 {
    return 963u32
  }
  // Cyrillic
  if cp >= 1024u32 && cp <= 1039u32 {
    return cp + 80u32
  }
  if cp >= 1040u32 && cp <= 1071u32 {
    return cp + 32u32
  }
  if cp >= 1120u32 && cp <= 1152u32 && (cp & 1u32) == 0u32 {
    return cp + 1u32
  }
  if cp >= 1162u32 && cp <= 1214u32 && (cp & 1u32) == 0u32 {
    return cp + 1u32
  }
  if cp >= 1217u32 && cp <= 1229u32 && (cp & 1u32) == 1u32 {
    return cp + 1u32
  }
  if cp >= 1232u32 && cp <= 1326u32 && (cp & 1u32) == 0u32 {
    return cp + 1u32
  }
  return cp
}

// Decode one UTF-8 scalar value at buf[off..end], returning byte length in out_len[0].
// For invalid UTF-8 bytes, returns the raw byte value and advances by 1.
fn decode_utf8_cp_at(buf: &[u8], off: usize, end: usize, out_len: &mut [usize]) -> u32
  requires off < end
  requires end <= buf.len()
  requires out_len.len() >= 1usize
{
  let b0: u8 = buf[off]
  if b0 < 128u8 {
    out_len[0] = 1usize
    return b0 as u32
  }
  let clen: usize = utf8_char_len(buf, off, end)
  if clen == 2usize && off + 1usize < end {
    let b1: u8 = buf[off + 1usize]
    out_len[0] = 2usize
    return (((b0 & 31u8) as u32) << 6u32) | ((b1 & 63u8) as u32)
  }
  if clen == 3usize && off + 2usize < end {
    let b1: u8 = buf[off + 1usize]
    let b2: u8 = buf[off + 2usize]
    out_len[0] = 3usize
    return (((b0 & 15u8) as u32) << 12u32) | (((b1 & 63u8) as u32) << 6u32) | ((b2 & 63u8) as u32)
  }
  if clen == 4usize && off + 3usize < end {
    let b1: u8 = buf[off + 1usize]
    let b2: u8 = buf[off + 2usize]
    let b3: u8 = buf[off + 3usize]
    out_len[0] = 4usize
    return (((b0 & 7u8) as u32) << 18u32) | (((b1 & 63u8) as u32) << 12u32) | (((b2 & 63u8) as u32) << 6u32) | ((b3 & 63u8) as u32)
  }
  out_len[0] = 1usize
  return b0 as u32
}

// Fast ASCII case-insensitive equality using 64-bit identical-chunk skip + 256-byte lower LUT,
// falling back to Unicode simple case-folding (Latin-1/Latin-Ext-A/Greek/Cyrillic) on non-ASCII.
fn eq_bytes_icase(
  a: &[u8],
  a_off: usize,
  b: &[u8],
  b_off: usize,
  len: usize,
  lower_lut: &[u8],
  cp_len_tmp: &mut [usize]
) -> bool
  requires a_off <= a.len()
  requires len <= a.len() - a_off
  requires b_off <= b.len()
  requires len <= b.len() - b_off
  requires lower_lut.len() >= 256usize
  requires cp_len_tmp.len() >= 1usize
{
  if len == 0usize {
    return true
  }
  let mut i: usize = 0usize
  let mut saw_non_ascii: bool = false
  let high_mask: u64 = 9259542123273814144u64 // 0x8080808080808080
  while i + 8usize <= len {
    let wa: u64 = load_le64(a, a_off + i)
    let wb: u64 = load_le64(b, b_off + i)
    if wa != wb {
      if ((wa | wb) & high_mask) != 0u64 {
        saw_non_ascii = true
        break
      }
      let mut k: usize = 0usize
      while k < 8usize {
        if lower_lut[a[a_off + i + k] as usize] != lower_lut[b[b_off + i + k] as usize] {
          return false
        }
        k = k + 1usize
      }
    }
    i = i + 8usize
  }
  if !saw_non_ascii {
    while i < len {
      let ba: u8 = a[a_off + i]
      let bb: u8 = b[b_off + i]
      if ba != bb {
        if ((ba | bb) & 128u8) != 0u8 {
          saw_non_ascii = true
          break
        }
        if lower_lut[ba as usize] != lower_lut[bb as usize] {
          return false
        }
      }
      i = i + 1usize
    }
  }
  if !saw_non_ascii {
    return true
  }
  // Unicode codepoint comparison fallback over full slice (handles multi-byte chars cleanly).
  let a_end: usize = a_off + len
  let b_end: usize = b_off + len
  if a_end > a.len() || b_end > b.len() {
    return false
  }
  let mut pa: usize = a_off
  let mut pb: usize = b_off
  while pa < a_end && pb < b_end {
    let ba0: u8 = a[pa]
    let bb0: u8 = b[pb]
    if ba0 < 128u8 && bb0 < 128u8 {
      if lower_lut[ba0 as usize] != lower_lut[bb0 as usize] {
        return false
      }
      pa = pa + 1usize
      pb = pb + 1usize
    } else {
      let ca: u32 = decode_utf8_cp_at(a, pa, a_end, cp_len_tmp)
      let la: usize = cp_len_tmp[0]
      let cb: u32 = decode_utf8_cp_at(b, pb, b_end, cp_len_tmp)
      let lb: usize = cp_len_tmp[0]
      if unicode_fold_lower(ca) != unicode_fold_lower(cb) {
        return false
      }
      if la == 0usize || lb == 0usize {
        return false
      }
      pa = pa + la
      pb = pb + lb
    }
  }
  return pa == a_end && pb == b_end
}

// Parse non-negative base-10 integer from arg[off..off+len].
// Stores result in out_val[0] and returns true on success, false on empty/non-digit/overflow.
fn parse_u64_strict(arg: &[u8], off: usize, len: usize, out_val: &mut [usize]) -> bool
  requires off <= arg.len()
  requires len <= arg.len() - off
  requires out_val.len() >= 1usize
{
  if len == 0usize {
    return false
  }
  let mut v: usize = 0usize
  let max_div10: usize = 1844674407370955161usize
  let mut i: usize = 0usize
  while i < len {
    let b: u8 = arg[off + i]
    if b < 48u8 || b > 57u8 {
      return false
    }
    let d: usize = (b - 48u8) as usize
    if v > max_div10 || (v == max_div10 && d > 5usize) {
      return false
    }
    v = v * 10usize + d
    i = i + 1usize
  }
  out_val[0] = v
  return true
}

// ---------- Output formatting & buffered emission ----------

// Write BSD /usr/bin/uniq count prefix: printf("%4llu ", count)
fn b_push_count_prefix(out: &mut [u8], pos: usize, count_in: u64) -> usize {
  let mut digits: [u8; 24] = [
    0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
    0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
    0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8
  ]
  let mut n: usize = 0usize
  let mut v: u64 = count_in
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
  if n < 4usize {
    let mut pad: usize = 4usize - n
    while pad > 0usize {
      p = b_push(out, p, 32u8)
      pad = pad - 1usize
    }
  }
  while n > 0usize {
    n = n - 1usize
    p = b_push(out, p, digits[n])
  }
  p = b_push(out, p, 32u8)
  return p
}

fn should_emit_run(opt_c: bool, opt_d: bool, opt_u: bool, count: u64) -> bool {
  if opt_c {
    if opt_d && count <= 1u64 {
      return false
    }
    if opt_u && count > 1u64 {
      return false
    }
    return true
  }
  if opt_d {
    return count > 1u64
  }
  if opt_u {
    return count == 1u64
  }
  return true
}

// Emit one completed run (prev_buf[0..prev_len], plus '\n' if prev_has_nl).
// Updates out_pos_box[0]. Returns false on write error.
fn emit_run(
  out_fd: i32,
  out_buf: &mut [u8],
  out_cap: usize,
  out_pos_box: &mut [usize],
  opt_c: bool,
  opt_d: bool,
  opt_u: bool,
  count: u64,
  line: &[u8],
  line_len: usize,
  has_nl: bool
) -> bool
  requires out_cap <= out_buf.len()
  requires out_cap >= 64usize
  requires out_pos_box.len() >= 1usize
  requires line_len <= line.len()
{
  if !should_emit_run(opt_c, opt_d, opt_u, count) {
    return true
  }
  let mut opos: usize = out_pos_box[0]
  if opos > out_cap {
    return false
  }

  let prefix_max: usize = if opt_c { 26usize } else { 0usize }
  let extra_nl: usize = if has_nl { 1usize } else { 0usize }
  let needed: usize = prefix_max + line_len + extra_nl

  if needed <= out_cap {
    if opos + needed > out_cap {
      if opos > 0usize {
        if !write_all_fd(out_fd, out_buf, 0usize, opos) {
          return false
        }
        opos = 0usize
      }
    }
    if opt_c {
      opos = b_push_count_prefix(out_buf, opos, count)
    }
    let mut i: usize = 0usize
    while i < line_len {
      out_buf[opos + i] = line[i]
      i = i + 1usize
    }
    opos = opos + line_len
    if has_nl {
      out_buf[opos] = 10u8
      opos = opos + 1usize
    }
    out_pos_box[0] = opos
    return true
  }

  // Huge line path (> out_cap): flush out_buf, emit prefix, write line directly.
  if opos > 0usize {
    if !write_all_fd(out_fd, out_buf, 0usize, opos) {
      return false
    }
    opos = 0usize
  }
  if opt_c {
    let plen: usize = b_push_count_prefix(out_buf, 0usize, count)
    if plen > out_buf.len() {
      return false
    }
    if !write_all_fd(out_fd, out_buf, 0usize, plen) {
      return false
    }
  }
  if line_len > 0usize {
    if !write_all_fd(out_fd, line, 0usize, line_len) {
      return false
    }
  }
  if has_nl {
    out_buf[0] = 10u8
    if !write_all_fd(out_fd, out_buf, 0usize, 1usize) {
      return false
    }
  }
  out_pos_box[0] = 0usize
  return true
}

fn copy_bytes(dst: &mut [u8], src: &[u8], src_off: usize, len: usize)
  requires len <= dst.len()
  requires src_off <= src.len()
  requires len <= src.len() - src_off
{
  let mut i: usize = 0usize
  while i < len {
    dst[i] = src[src_off + i]
    i = i + 1usize
  }
}

// ---------- Main entry point ----------

fn main() -> i32 {
  region r {
    let argc: i64 = cli_arg_count()
    let mut arg = alloc<u8>(4096usize) in r
    let mut errbuf = alloc<u8>(4608usize) in r
    let mut in_path = alloc<u8>(4096usize) in r
    let mut out_path = alloc<u8>(4096usize) in r
    let mut num_tmp = alloc<usize>(1usize) in r

    let mut opt_c: bool = false
    let mut opt_d: bool = false
    let mut opt_u: bool = false
    let mut opt_i: bool = false
    let mut skip_fields: usize = 0usize
    let mut skip_chars: usize = 0usize

    let mut first_pos: i64 = argc
    let mut idx: i64 = 1i64
    while idx < argc {
      let an: i64 = cli_arg_bytes(idx as usize, arg)
      if an < 0i64 || an >= 4096i64 {
        emit_err_str(errbuf, "phase_uniq: argument too long\n")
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
      let mut j: usize = 1usize
      while j < len {
        let ch: u8 = arg[j]
        if ch == 99u8 {        // 'c'
          opt_c = true
          j = j + 1usize
        } else if ch == 100u8 { // 'd'
          opt_d = true
          j = j + 1usize
        } else if ch == 117u8 { // 'u'
          opt_u = true
          j = j + 1usize
        } else if ch == 105u8 { // 'i'
          opt_i = true
          j = j + 1usize
        } else if ch == 102u8 || ch == 115u8 { // 'f' or 's'
          let is_f: bool = ch == 102u8
          if j + 1usize < len {
            let v_off: usize = j + 1usize
            let v_len: usize = len - v_off
            if v_off > arg.len() || v_len > arg.len() - v_off {
              return 1i32
            }
            if !parse_u64_strict(arg, v_off, v_len, num_tmp) {
              emit_invalid_num(errbuf, if is_f { "field" } else { "character" }, arg, v_off, v_len)
              return 1i32
            }
            if is_f {
              skip_fields = num_tmp[0]
            } else {
              skip_chars = num_tmp[0]
            }
            j = len
          } else {
            idx = idx + 1i64
            if idx >= argc {
              emit_missing_arg(errbuf, ch)
              return 1i32
            }
            let vn: i64 = cli_arg_bytes(idx as usize, arg)
            if vn < 0i64 || vn >= 4096i64 {
              emit_err_str(errbuf, "phase_uniq: argument too long\n")
              return 1i32
            }
            let v_len: usize = vn as usize
            if !parse_u64_strict(arg, 0usize, v_len, num_tmp) {
              emit_invalid_num(errbuf, if is_f { "field" } else { "character" }, arg, 0usize, v_len)
              return 1i32
            }
            if is_f {
              skip_fields = num_tmp[0]
            } else {
              skip_chars = num_tmp[0]
            }
            j = len
          }
        } else {
          emit_illegal_opt(errbuf, ch)
          return 1i32
        }
      }
      idx = idx + 1i64
    }

    // Positional arguments: [input_file [output_file]]
    let pos_count: i64 = argc - first_pos
    if pos_count > 2i64 {
      emit_usage(errbuf)
      return 1i32
    }

    let mut has_in_file: bool = false
    let mut in_path_len: usize = 0usize
    let mut has_out_file: bool = false
    let mut out_path_len: usize = 0usize

    if pos_count >= 1i64 {
      let an: i64 = cli_arg_bytes(first_pos as usize, in_path)
      if an < 0i64 || an >= 4096i64 {
        emit_err_str(errbuf, "phase_uniq: input path too long\n")
        return 1i32
      }
      in_path_len = an as usize
      if !(in_path_len == 1usize && in_path[0] == 45u8) {
        has_in_file = true
      }
    }

    if pos_count == 2i64 {
      let an: i64 = cli_arg_bytes((first_pos + 1i64) as usize, out_path)
      if an < 0i64 || an >= 4096i64 {
        emit_err_str(errbuf, "phase_uniq: output path too long\n")
        return 1i32
      }
      out_path_len = an as usize
      has_out_file = true
    }

    if in_path_len > in_path.len() || out_path_len > out_path.len() {
      emit_err_str(errbuf, "phase_uniq: path too long\n")
      return 1i32
    }

    let mut in_fd: i32 = 0i32
    if has_in_file {
      in_fd = open_readonly(in_path, in_path_len)
      if in_fd < 0i32 {
        emit_file_err(errbuf, in_path, in_path_len, "No such file or directory")
        return 1i32
      }
    }

    let mut out_fd: i32 = 1i32
    if has_out_file {
      out_fd = open_output_creat(out_path, out_path_len)
      if out_fd < 0i32 {
        if has_in_file {
          let _ci: i32 = close_fd(in_fd)
        }
        emit_file_err(errbuf, out_path, out_path_len, "cannot open for writing")
        return 1i32
      }
    }

    // Streaming buffers & lookup tables
    let in_cap: usize = 131072usize
    let out_cap: usize = 131072usize
    let max_line_cap: usize = 67108864usize // 64 MiB safety cap per single line
    let mut in_buf = alloc<u8>(in_cap) in r
    let mut out_buf = alloc<u8>(out_cap) in r
    let mut out_pos_box = alloc<usize>(1usize) in r
    out_pos_box[0] = 0usize

    let mut prev_cap: usize = 16384usize
    let mut prev_buf = alloc<u8>(prev_cap) in r
    let mut prev_len: usize = 0usize
    let mut prev_key_off: usize = 0usize
    let mut prev_has_nl: bool = false
    let mut has_prev: bool = false
    let mut run_count: u64 = 0u64

    let mut cur_cap: usize = 16384usize
    let mut cur_buf = alloc<u8>(cur_cap) in r

    let mut lower_lut = alloc<u8>(256usize) in r
    let mut ws_lut = alloc<u8>(256usize) in r
    let mut bad_utf8 = alloc<bool>(1usize) in r
    bad_utf8[0] = false
    let mut cp_len_tmp = alloc<usize>(1usize) in r
    cp_len_tmp[0] = 0usize
    init_lower_lut(lower_lut)
    init_ws_lut(ws_lut)

    let need_skip: bool = skip_fields > 0usize || skip_chars > 0usize

    let mut in_pos: usize = 0usize
    let mut in_end: usize = 0usize
    let mut eof: bool = false
    let mut io_err: bool = false
    let mut utf8_err: bool = false

    loop {
      // Ensure we have bytes in in_buf or hit EOF
      if in_pos >= in_end {
        if eof {
          break
        }
        let nr: i64 = read_fd_range(in_fd, in_buf, in_cap)
        if nr < 0i64 {
          io_err = true
          break
        }
        if nr == 0i64 {
          eof = true
          break
        }
        in_pos = 0usize
        in_end = nr as usize
        if in_end > in_cap {
          io_err = true
          break
        }
      }

      // Fast path: scan for '\n' inside in_buf[in_pos..in_end]
      let mut nl_idx: usize = in_end
      if in_pos <= in_end && in_end <= in_buf.len() {
        nl_idx = find_nl_swar(in_buf, in_pos, in_end)
      } else {
        io_err = true
        break
      }
      let mut use_overflow: bool = false
      let mut line_start: usize = in_pos
      let mut line_len: usize = 0usize
      let mut line_has_nl: bool = false

      if nl_idx < in_end {
        line_len = nl_idx - in_pos
        line_has_nl = true
        in_pos = nl_idx + 1usize
      } else {
        // No '\n' in remaining in_buf[in_pos..in_end]
        let rem: usize = in_end - in_pos
        if !eof && in_pos > 0usize && rem < in_cap {
          // Compact remaining bytes to front and read more into in_buf
          let mut ci: usize = 0usize
          while ci < rem {
            in_buf[ci] = in_buf[in_pos + ci]
            ci = ci + 1usize
          }
          in_pos = 0usize
          in_end = rem
          let space: usize = in_cap - in_end
          let nr: i64 = read_fd_range(in_fd, &mut in_buf[in_end..in_cap], space)
          if nr < 0i64 {
            io_err = true
            break
          }
          if nr == 0i64 {
            eof = true
          } else {
            let add: usize = nr as usize
            if add > space {
              io_err = true
              break
            }
            in_end = in_end + add
          }
          // Try fast path again after refill
          let mut nl2: usize = in_end
          if in_end <= in_buf.len() {
            nl2 = find_nl_swar(in_buf, 0usize, in_end)
          } else {
            io_err = true
            break
          }
          if nl2 < in_end {
            line_start = 0usize
            line_len = nl2
            line_has_nl = true
            in_pos = nl2 + 1usize
          } else if eof {
            line_start = 0usize
            line_len = in_end
            line_has_nl = false
            in_pos = in_end
          } else {
            // Line exceeds in_cap (128 KiB): assemble into cur_buf
            use_overflow = true
          }
        } else if eof {
          line_start = in_pos
          line_len = rem
          line_has_nl = false
          in_pos = in_end
        } else {
          // in_pos == 0 and full in_buf has no '\n': assemble into cur_buf
          use_overflow = true
        }
      }

      if use_overflow {
        let mut cur_len: usize = 0usize
        loop {
          let mut nl_c: usize = in_end
          if in_pos <= in_end && in_end <= in_buf.len() {
            nl_c = find_nl_swar(in_buf, in_pos, in_end)
          } else {
            io_err = true
            break
          }
          let chunk: usize = in_end - in_pos
          let take: usize = if nl_c < in_end { nl_c - in_pos } else { chunk }
          if cur_len + take > cur_cap {
            let mut ncap: usize = cur_cap
            while ncap < cur_len + take {
              if ncap >= max_line_cap {
                io_err = true
                break
              }
              ncap = ncap * 2usize
            }
            if io_err {
              break
            }
            let mut nbuf = alloc<u8>(ncap) in r
            if cur_len <= nbuf.len() && cur_len <= cur_buf.len() {
              copy_bytes(nbuf, cur_buf, 0usize, cur_len)
            } else {
              io_err = true
              break
            }
            cur_buf = nbuf
            cur_cap = ncap
          }
          let mut ci: usize = 0usize
          while ci < take {
            cur_buf[cur_len + ci] = in_buf[in_pos + ci]
            ci = ci + 1usize
          }
          cur_len = cur_len + take
          if nl_c < in_end {
            in_pos = nl_c + 1usize
            line_has_nl = true
            break
          }
          in_pos = 0usize
          in_end = 0usize
          let nr: i64 = read_fd_range(in_fd, in_buf, in_cap)
          if nr < 0i64 {
            io_err = true
            break
          }
          if nr == 0i64 {
            eof = true
            line_has_nl = false
            break
          }
          in_end = nr as usize
          if in_end > in_cap {
            io_err = true
            break
          }
        }
        if io_err {
          break
        }
        line_start = 0usize
        line_len = cur_len
      }

      // Compute key offset for current line
      if use_overflow {
        if line_len > cur_buf.len() {
          io_err = true
          break
        }
      } else {
        if line_start > in_buf.len() || line_len > in_buf.len() - line_start {
          io_err = true
          break
        }
      }
      let cur_key_off: usize = if need_skip {
        if use_overflow {
          if line_len <= cur_buf.len() {
            compute_key_off(cur_buf, 0usize, line_len, skip_fields, skip_chars, ws_lut, bad_utf8)
          } else {
            0usize
          }
        } else {
          if line_start <= in_buf.len() && line_len <= in_buf.len() - line_start {
            compute_key_off(in_buf, line_start, line_len, skip_fields, skip_chars, ws_lut, bad_utf8)
          } else {
            0usize
          }
        }
      } else {
        0usize
      }
      if bad_utf8[0] {
        utf8_err = true
        break
      }

      if !has_prev {
        if line_len > prev_cap {
          let mut ncap: usize = prev_cap
          while ncap < line_len {
            if ncap >= max_line_cap {
              io_err = true
              break
            }
            ncap = ncap * 2usize
          }
          if io_err {
            break
          }
          prev_buf = alloc<u8>(ncap) in r
          prev_cap = ncap
        }
        if use_overflow {
          if line_len <= prev_buf.len() && line_len <= cur_buf.len() {
            copy_bytes(prev_buf, cur_buf, 0usize, line_len)
          } else {
            io_err = true
            break
          }
        } else {
          if line_len <= prev_buf.len() && line_start <= in_buf.len() && line_len <= in_buf.len() - line_start {
            copy_bytes(prev_buf, in_buf, line_start, line_len)
          } else {
            io_err = true
            break
          }
        }
        prev_len = line_len
        prev_key_off = cur_key_off
        prev_has_nl = line_has_nl
        has_prev = true
        run_count = 1u64
      } else {
        let prev_klen: usize = prev_len - prev_key_off
        let cur_klen: usize = line_len - cur_key_off
        let mut same: bool = false
        if prev_klen == cur_klen && prev_key_off <= prev_buf.len() && prev_klen <= prev_buf.len() - prev_key_off {
          if opt_i {
            if use_overflow {
              if cur_key_off <= cur_buf.len() && prev_klen <= cur_buf.len() - cur_key_off {
                same = eq_bytes_icase(prev_buf, prev_key_off, cur_buf, cur_key_off, prev_klen, lower_lut, cp_len_tmp)
              }
            } else {
              let in_koff: usize = line_start + cur_key_off
              if in_koff <= in_buf.len() && prev_klen <= in_buf.len() - in_koff {
                same = eq_bytes_icase(prev_buf, prev_key_off, in_buf, in_koff, prev_klen, lower_lut, cp_len_tmp)
              }
            }
          } else {
            if use_overflow {
              if cur_key_off <= cur_buf.len() && prev_klen <= cur_buf.len() - cur_key_off {
                same = eq_bytes_exact(prev_buf, prev_key_off, cur_buf, cur_key_off, prev_klen)
              }
            } else {
              let in_koff: usize = line_start + cur_key_off
              if in_koff <= in_buf.len() && prev_klen <= in_buf.len() - in_koff {
                same = eq_bytes_exact(prev_buf, prev_key_off, in_buf, in_koff, prev_klen)
              }
            }
          }
        }

        if same {
          run_count = run_count + 1u64
        } else {
          if prev_len <= prev_buf.len() {
            if !emit_run(out_fd, out_buf, out_cap, out_pos_box, opt_c, opt_d, opt_u, run_count, prev_buf, prev_len, prev_has_nl) {
              io_err = true
              break
            }
          } else {
            io_err = true
            break
          }
          if line_len > prev_cap {
            let mut ncap: usize = prev_cap
            while ncap < line_len {
              if ncap >= max_line_cap {
                io_err = true
                break
              }
              ncap = ncap * 2usize
            }
            if io_err {
              break
            }
            prev_buf = alloc<u8>(ncap) in r
            prev_cap = ncap
          }
          if use_overflow {
            if line_len <= prev_buf.len() && line_len <= cur_buf.len() {
              copy_bytes(prev_buf, cur_buf, 0usize, line_len)
            } else {
              io_err = true
              break
            }
          } else {
            if line_len <= prev_buf.len() && line_start <= in_buf.len() && line_len <= in_buf.len() - line_start {
              copy_bytes(prev_buf, in_buf, line_start, line_len)
            } else {
              io_err = true
              break
            }
          }
          prev_len = line_len
          prev_key_off = cur_key_off
          prev_has_nl = line_has_nl
          run_count = 1u64
        }
      }
    }

    if !utf8_err && !io_err && has_prev {
      if prev_len > prev_buf.len() {
        io_err = true
      } else if !emit_run(out_fd, out_buf, out_cap, out_pos_box, opt_c, opt_d, opt_u, run_count, prev_buf, prev_len, prev_has_nl) {
        io_err = true
      }
    }

    if !utf8_err && !io_err {
      let rem_out: usize = out_pos_box[0]
      if rem_out > 0usize && rem_out <= out_cap {
        if !write_all_fd(out_fd, out_buf, 0usize, rem_out) {
          io_err = true
        }
      }
    }

    if has_in_file {
      let _ci: i32 = close_fd(in_fd)
    }
    if has_out_file {
      let _co: i32 = close_fd(out_fd)
    }

    if utf8_err {
      emit_err_str(errbuf, "phase_uniq: Illegal byte sequence\n")
      return 1i32
    }
    if io_err {
      emit_err_str(errbuf, "phase_uniq: I/O error\n")
      return 1i32
    }
    return 0i32
  }
}
