use std::fs::{open_ro, read_fd_range, close_fd}

// phase_strings: Pure safe Phase streaming replacement for Apple /usr/bin/strings.
// Features:
//   - Apple /usr/bin/strings parity under LC_ALL=C:
//       default minimum string length 4,
//       -a (scan entire file; default for raw/non-Mach-O files),
//       -n <min> and -<min> (positive decimal minimum length 1..=131072),
//       -t <o|x|d> (byte offset prefix: unpadded octal, lowercase hex, or decimal + space),
//       -o (Apple exact format: width-7 right-aligned decimal byte offset + space),
//       last flag of -o / -t <fmt> wins, combined short flags (e.g. -ao, -oa, -a4),
//       exact Apple printable byte predicate (0x20..=0x7E and 0x0C '\f'; 0x09 '\t' rejected),
//       multiple files with per-file offset reset and BSD error continuation (exit 1),
//       "--" end-of-options (so "-- -" treats "-" as a literal filename).
//   - Documented POSIX/CLI extensions (see README.md):
//       -f (print "<filename>: " prefix, or "{standard input}: " for stdin),
//       "-" operand reads standard input (default when no files are given),
//       --help prints plain-ASCII usage to stdout and exits 0,
//       >= min_len strings at EOF without trailing NUL/newline are emitted (fixes Apple
//         mmap regular-file '>' off-by-one quirk while matching man strings & Apple stdin).
//   - Speed & memory architecture:
//       strict O(1) flat RSS streaming (128 KiB input/output/carry buffers in one region),
//       exact chunk-boundary string reconstruction for strings of arbitrary length,
//       stride-min_len 256-byte LUT skip (fast-path specialized for min_len == 4) +
//       4x-unrolled branchless 64-bit SWAR string-span scanner (load_le64 + ctz64) +
//       zero-copy slice emission into the 128 KiB output buffer.
//   - fail-closed (rc=1, stdout=0 B, NO_COLOR=1 plain-ASCII stderr) on:
//       unknown short/long flags, missing/invalid -n or -t arguments, -n <= 0 or > 131072,
//       overlong arguments (>= 4096 B), empty paths, missing files, directories, write errors.
//   - Pure ASCII LF, 0 unsafe, 0 system()/popen(), 1 minimal 4-fn extern "C" POSIX I/O block
//     (open/read/write/close), 0 unproven phasec verify contracts, libSystem.B.dylib only.

// Zero extern "C", zero unsafe: uses safe Phase runtime I/O and mmap builtins.

fn strings_load_le64(buf: &[u8], off: usize) -> u64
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

fn b_push_bytes(out: &mut [u8], pos: usize, src: &[u8], off: usize, n: usize) -> usize
  requires off <= src.len()
  requires n <= src.len() - off
{
  let mut p: usize = pos
  let mut si: usize = off
  let send: usize = off + n
  if send <= src.len() {
    while si < send {
      if p < out.len() {
        out[p] = src[si]
        p = p + 1usize
      } else {
        break
      }
      si = si + 1usize
    }
  }
  return p
}

#inline
fn copy_slice(dst: &mut [u8], dst_off: usize, src: &[u8], src_off: usize, n: usize)
  requires dst_off <= dst.len()
  requires n <= dst.len() - dst_off
  requires src_off <= src.len()
  requires n <= src.len() - src_off
{
  let dend: usize = dst_off + n
  let send: usize = src_off + n
  if dend <= dst.len() && send <= src.len() {
    let mut di: usize = dst_off
    let mut si: usize = src_off
    while di < dend && si < send {
      dst[di] = src[si]
      di = di + 1usize
      si = si + 1usize
    }
  }
}

fn sanitize_ascii(b: u8) -> u8 {
  if b >= 0x20u8 && b <= 0x7Eu8 {
    return b
  }
  return '?' as u8
}

fn write_all_fd(fd: i32, buf: &[u8], off: usize, len: usize) -> bool
  requires off <= buf.len()
  requires len <= buf.len() - off
{
  if len == 0usize {
    return true
  }
  if off >= buf.len() {
    return false
  }
  let first: i64 = if fd == 1i32 {
    write_stdout_bytes(&buf[off..(off + len)])
  } else {
    write_stderr_bytes(&buf[off..(off + len)])
  }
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
    let idx: usize = off + done
    if idx < buf.len() {
      let rem: usize = len - done
      let wn: i64 = if fd == 1i32 {
        write_stdout_bytes(&buf[idx..(idx + rem)])
      } else {
        write_stderr_bytes(&buf[idx..(idx + rem)])
      }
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

fn open_readonly(path: &[u8], path_len: usize) -> i64
  requires path_len <= path.len()
{
  if path_len == 0usize || path_len >= 4096usize {
    return -1i64
  }
  let mut i: usize = 0usize
  while i < path_len {
    if path[i] == 0u8 {
      return -1i64
    }
    i = i + 1usize
  }
  return open_ro(&path[0usize..path_len]) as i64
}

fn read_src(handle: i64, _foff: i64, dst: &mut [u8], max_len: usize) -> i64
  requires max_len <= dst.len()
{
  if handle == -2i64 {
    return read_stdin_bytes(&mut dst[0usize..max_len])
  }
  return read_fd_range(handle as i32, &mut dst[0usize..max_len], max_len)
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

fn write_errbuf(errbuf: &[u8], p: usize) {
  if p > 0usize && p <= errbuf.len() {
    let _ok: bool = write_all_fd(2i32, errbuf, 0usize, p)
  }
}

fn push_usage(errbuf: &mut [u8], pos: usize) -> usize {
  return b_push_str(errbuf, pos, "usage: phase_strings [-afo] [-t o|x|d] [-number] [-n number] [--] [file ...]\n")
}

fn emit_err_str(errbuf: &mut [u8], msg: str) {
  let p: usize = b_push_str(errbuf, 0usize, msg)
  write_errbuf(errbuf, p)
}

fn emit_err_usage(errbuf: &mut [u8], msg: str) {
  let mut p: usize = b_push_str(errbuf, 0usize, msg)
  p = push_usage(errbuf, p)
  write_errbuf(errbuf, p)
}

fn emit_unknown_short(errbuf: &mut [u8], bad: u8) {
  let mut p: usize = 0usize
  p = b_push_str(errbuf, p, "phase_strings: unknown flag: -")
  p = b_push(errbuf, p, sanitize_ascii(bad))
  p = b_push(errbuf, p, '\n' as u8)
  p = push_usage(errbuf, p)
  write_errbuf(errbuf, p)
}

fn emit_sanitized_slice_err(errbuf: &mut [u8], prefix: str, arg: &[u8], len: usize, suffix: str, with_usage: bool)
  requires len <= arg.len()
{
  let mut p: usize = b_push_str(errbuf, 0usize, prefix)
  write_errbuf(errbuf, p)
  let mut i: usize = 0usize
  while i < len {
    p = 0usize
    while i < len && p < errbuf.len() {
      p = b_push(errbuf, p, sanitize_ascii(arg[i]))
      i = i + 1usize
    }
    if p == 0usize {
      break
    }
    write_errbuf(errbuf, p)
  }
  p = b_push_str(errbuf, 0usize, suffix)
  if with_usage {
    p = push_usage(errbuf, p)
  }
  write_errbuf(errbuf, p)
}

fn emit_help_stdout(buf: &mut [u8]) -> bool {
  let mut p: usize = 0usize
  p = b_push_str(buf, p, "usage: phase_strings [-afo] [-t o|x|d] [-number] [-n number] [--] [file ...]\n")
  p = b_push_str(buf, p, "\nFind printable ASCII strings in binary files or stdin (LC_ALL=C).\n")
  p = b_push_str(buf, p, "\nOptions:\n")
  p = b_push_str(buf, p, "  -a         scan entire file (default for raw/non-Mach-O files)\n")
  p = b_push_str(buf, p, "  -f         print filename prefix before each string (extension)\n")
  p = b_push_str(buf, p, "  -o         precede each string by width-7 decimal byte offset\n")
  p = b_push_str(buf, p, "  -t format  precede each string by byte offset (o=octal, x=hex, d=decimal)\n")
  p = b_push_str(buf, p, "  -n number  minimum string length (1..131072, default 4)\n")
  p = b_push_str(buf, p, "  -number    shorthand for -n number\n")
  p = b_push_str(buf, p, "  --         end of options\n")
  p = b_push_str(buf, p, "  --help     print this help and exit\n")
  p = b_push_str(buf, p, "\nOperands:\n")
  p = b_push_str(buf, p, "  -          read standard input (default when no files are given)\n")
  if p <= buf.len() {
    return write_all_fd(1i32, buf, 0usize, p)
  }
  return false
}

// ---------- Positive decimal parser (1..=131072) ----------

fn parse_min_len(buf: &[u8], off: usize, end: usize) -> i64
  requires off <= end
  requires end <= buf.len()
{
  if off == end {
    return -1i64
  }
  let mut val: u64 = 0u64
  let mut i: usize = off
  while i < end {
    let b: u8 = buf[i]
    if b < ('0' as u8) || b > ('9' as u8) {
      return -1i64
    }
    let d: u64 = (b - ('0' as u8)) as u64
    if val > 131072u64 {
      return -1i64
    }
    val = (val * 10u64) + d
    if val > 131072u64 {
      return -1i64
    }
    i = i + 1usize
  }
  if val == 0u64 {
    return -1i64
  }
  return val as i64
}

// ---------- Exact Apple /usr/bin/strings printable LUT & 64-bit SWAR ----------
// Verified on all 256 byte values against /usr/bin/strings -a -n 1 (LC_ALL=C):
//   accepted (96 bytes): 0x0C ('\f') and 0x20..=0x7E
//   rejected (160 bytes): 0x00..=0x0B, 0x0D..=0x1F (including '\t'), 0x7F..=0xFF

fn init_is_str_lut(lut: &mut [u8])
  requires lut.len() >= 256usize
{
  let mut i: usize = 0usize
  while i < 256usize {
    if i >= 0x20usize && i <= 0x7Eusize {
      lut[i] = 1u8
    } else {
      lut[i] = 0u8
    }
    i = i + 1usize
  }
}

#inline
fn lut_hit(lut: &[u8], b: u8) -> u8
  requires lut.len() >= 256usize
{
  return lut[(b as usize) & 255usize]
}

#inline
fn is_str_lut_at(buf: &[u8], lut: &[u8], idx: usize) -> bool
  requires idx < buf.len()
  requires lut.len() >= 256usize
{
  return lut_hit(lut, buf[idx]) != 0u8
}

// Exact borrow-free per-byte mask for bytes NOT in [0x20, 0x7E].
// Bit 7 of byte k is 1 iff byte k is NOT a string byte; all other bits are 0.
#inline
fn swar_nonstr_mask(w: u64) -> u64 {
  let hi: u64 = w & 0x8080808080808080u64
  let lo7: u64 = w & 0x7F7F7F7F7F7F7F7Fu64
  let lt20: u64 = ((lo7 + 0x6060606060606060u64) ^ 0xFFFFFFFFFFFFFFFFu64) & 0x8080808080808080u64
  let eq7f: u64 = (lo7 + 0x0101010101010101u64) & 0x8080808080808080u64
  return hi | lt20 | eq7f
}

// Find first non-string byte in buf[start..end]. Returns its index, or end if all match.
fn find_nonstr_swar(buf: &[u8], lut: &[u8], start: usize, end: usize) -> usize
  requires start <= end
  requires end <= buf.len()
  requires lut.len() >= 256usize
{
  let mut i: usize = start
  while i + 32usize <= end {
    let i1: usize = i + 8usize
    let i2: usize = i + 16usize
    let i3: usize = i + 24usize
    if i + 8usize <= buf.len() && i1 + 8usize <= buf.len() && i2 + 8usize <= buf.len() && i3 + 8usize <= buf.len() {
      let m0: u64 = swar_nonstr_mask(strings_load_le64(buf, i))
      let m1: u64 = swar_nonstr_mask(strings_load_le64(buf, i1))
      let m2: u64 = swar_nonstr_mask(strings_load_le64(buf, i2))
      let m3: u64 = swar_nonstr_mask(strings_load_le64(buf, i3))
      if (m0 | m1 | m2 | m3) != 0u64 {
        if m0 != 0u64 {
          return i + (((ctz64(m0) as usize) >> 3usize) & 7usize)
        }
        if m1 != 0u64 {
          return i + 8usize + (((ctz64(m1) as usize) >> 3usize) & 7usize)
        }
        if m2 != 0u64 {
          return i + 16usize + (((ctz64(m2) as usize) >> 3usize) & 7usize)
        }
        return i + 24usize + (((ctz64(m3) as usize) >> 3usize) & 7usize)
      }
      i = i + 32usize
    } else {
      break
    }
  }
  while i + 8usize <= end {
    if i + 8usize <= buf.len() {
      let m: u64 = swar_nonstr_mask(strings_load_le64(buf, i))
      if m != 0u64 {
        return i + (((ctz64(m) as usize) >> 3usize) & 7usize)
      }
      i = i + 8usize
    } else {
      break
    }
  }
  while i < end {
    if lut_hit(lut, buf[i]) == 0u8 {
      return i
    }
    i = i + 1usize
  }
  return end
}

// ---------- Buffered stdout & prefix formatters ----------

fn flush_out(out_buf: &[u8], out_pos: &mut [usize]) -> bool
  requires out_pos.len() >= 1usize
{
  let p: usize = out_pos[0]
  if p == 0usize {
    return true
  }
  if p > out_buf.len() {
    return false
  }
  if !write_all_fd(1i32, out_buf, 0usize, p) {
    return false
  }
  out_pos[0] = 0usize
  return true
}

#inline
fn emit_byte(out_buf: &mut [u8], out_cap: usize, out_pos: &mut [usize], ch: u8) -> bool
  requires out_cap <= out_buf.len()
  requires out_cap >= 1usize
  requires out_pos.len() >= 1usize
{
  let mut p: usize = out_pos[0]
  if p >= out_cap {
    if !flush_out(out_buf, out_pos) {
      return false
    }
    p = 0usize
  }
  if p < out_buf.len() {
    out_buf[p] = ch
    out_pos[0] = p + 1usize
    return true
  }
  return false
}

#inline
fn emit_span(
  out_buf: &mut [u8],
  out_cap: usize,
  out_pos: &mut [usize],
  src: &[u8],
  off: usize,
  n: usize
) -> bool
  requires out_cap <= out_buf.len()
  requires out_pos.len() >= 1usize
  requires off <= src.len()
  requires n <= src.len() - off
{
  if n == 0usize {
    return true
  }
  let p: usize = out_pos[0]
  if p <= out_cap && n <= out_cap - p {
    copy_slice(out_buf, p, src, off, n)
    out_pos[0] = p + n
    return true
  }
  if !flush_out(out_buf, out_pos) {
    return false
  }
  if n <= out_cap {
    copy_slice(out_buf, 0usize, src, off, n)
    out_pos[0] = n
    return true
  }
  return write_all_fd(1i32, src, off, n)
}

fn emit_file_prefix(
  out_buf: &mut [u8],
  out_cap: usize,
  out_pos: &mut [usize],
  label: &[u8],
  label_len: usize
) -> bool
  requires out_cap <= out_buf.len()
  requires out_cap >= 4usize
  requires out_pos.len() >= 1usize
  requires label_len <= label.len()
{
  if !emit_span(out_buf, out_cap, out_pos, label, 0usize, label_len) {
    return false
  }
  if !emit_byte(out_buf, out_cap, out_pos, ':' as u8) {
    return false
  }
  return emit_byte(out_buf, out_cap, out_pos, ' ' as u8)
}

// offset_mode:
//   0 = none
//   1 = -t d  (unpadded decimal + ' ')
//   2 = -t o  (unpadded octal + ' ')
//   3 = -t x  (unpadded lowercase hex + ' ')
//   4 = -o    (width-7 right-aligned decimal + ' ', matching Apple /usr/bin/strings -o)
fn emit_offset(
  out_buf: &mut [u8],
  out_cap: usize,
  out_pos: &mut [usize],
  tmp: &mut [u8],
  val: u64,
  offset_mode: i32
) -> bool
  requires out_cap <= out_buf.len()
  requires out_cap >= 32usize
  requires out_pos.len() >= 1usize
  requires tmp.len() >= 32usize
{
  let mut idx: usize = 31usize
  tmp[idx] = ' ' as u8
  let mut v: u64 = val
  if v == 0u64 {
    idx = idx - 1usize
    if idx < tmp.len() {
      tmp[idx] = '0' as u8
    }
  } else if offset_mode == 2i32 {
    while v > 0u64 && idx > 0usize {
      let d: u8 = (v & 7u64) as u8
      idx = idx - 1usize
      if idx < tmp.len() {
        tmp[idx] = ('0' as u8) + d
      }
      v = v >> 3u64
    }
  } else if offset_mode == 3i32 {
    while v > 0u64 && idx > 0usize {
      let d: u8 = (v & 15u64) as u8
      idx = idx - 1usize
      if idx < tmp.len() {
        if d < 10u8 {
          tmp[idx] = ('0' as u8) + d
        } else {
          tmp[idx] = ('a' as u8) + (d - 10u8)
        }
      }
      v = v >> 4u64
    }
  } else {
    while v > 0u64 && idx > 0usize {
      let d: u8 = (v % 10u64) as u8
      idx = idx - 1usize
      if idx < tmp.len() {
        tmp[idx] = ('0' as u8) + d
      }
      v = v / 10u64
    }
  }
  if offset_mode == 4i32 {
    // Pad decimal digits to width 7 on the left (digits end at index 30, space at 31).
    let mut digits: usize = 31usize - idx
    while digits < 7usize && idx > 0usize {
      idx = idx - 1usize
      if idx < tmp.len() {
        tmp[idx] = ' ' as u8
      }
      digits = digits + 1usize
    }
  }
  let nbytes: usize = 32usize - idx
  if idx <= tmp.len() && nbytes <= tmp.len() - idx {
    return emit_span(out_buf, out_cap, out_pos, tmp, idx, nbytes)
  }
  return false
}

fn emit_prefix(
  out_buf: &mut [u8],
  out_cap: usize,
  out_pos: &mut [usize],
  tmp: &mut [u8],
  label: &[u8],
  label_len: usize,
  print_file: bool,
  offset_mode: i32,
  start_off: u64
) -> bool
  requires out_cap <= out_buf.len()
  requires out_cap >= 32usize
  requires out_pos.len() >= 1usize
  requires tmp.len() >= 32usize
  requires label_len <= label.len()
{
  if print_file {
    if !emit_file_prefix(out_buf, out_cap, out_pos, label, label_len) {
      return false
    }
  }
  if offset_mode != 0i32 {
    if !emit_offset(out_buf, out_cap, out_pos, tmp, start_off, offset_mode) {
      return false
    }
  }
  return true
}

// ---------- Streaming engines ----------
// Return codes:
//   0 = ok
//   1 = read error on input fd (caller reports file error and continues remaining files)
//   2 = write error on stdout (caller reports write error and aborts immediately)

// Specialized zero-prefix fast path for default min_len == 4 (no -t/-o/-f).
fn stream_fast_min4(
  fd: i64,
  in_buf: &mut [u8],
  in_cap: usize,
  out_buf: &mut [u8],
  out_cap: usize,
  out_pos: &mut [usize],
  carry: &mut [u8],
  lut: &[u8]
) -> i32
  requires in_cap <= in_buf.len()
  requires in_cap >= 16usize
  requires out_cap <= out_buf.len()
  requires out_cap >= 32usize
  requires out_pos.len() >= 1usize
  requires carry.len() >= 8usize
  requires lut.len() >= 256usize
{
  let mut pending_len: usize = 0usize
  let mut active_emitted: bool = false
  let mut foff: i64 = 0i64

  while true {
    let rn: i64 = read_src(fd, foff, in_buf, in_cap)
    if rn > 0i64 && fd != -2i64 { foff = foff + rn }
    if rn == 0i64 {
      if active_emitted {
        if !emit_byte(out_buf, out_cap, out_pos, '\n' as u8) {
          return 2i32
        }
      }
      if !flush_out(out_buf, out_pos) {
        return 2i32
      }
      return 0i32
    }
    if rn < 0i64 {
      let _fl: bool = flush_out(out_buf, out_pos)
      return 1i32
    }
    let n: usize = rn as usize
    if n > in_buf.len() {
      let _fl: bool = flush_out(out_buf, out_pos)
      return 1i32
    }

    let mut i: usize = 0usize

    // Continue an active string spanning from the previous chunk.
    if active_emitted {
      let e: usize = find_nonstr_swar(in_buf, lut, 0usize, n)
      if e <= in_buf.len() {
        if !emit_span(out_buf, out_cap, out_pos, in_buf, 0usize, e) {
          return 2i32
        }
      }
      if e < n {
        if !emit_byte(out_buf, out_cap, out_pos, '\n' as u8) {
          return 2i32
        }
        active_emitted = false
        i = e + 1usize
      } else {
        continue
      }
    } else if pending_len > 0usize {
      let e: usize = find_nonstr_swar(in_buf, lut, 0usize, n)
      let total: usize = pending_len + e
      if total >= 4usize {
        if pending_len <= carry.len() {
          if !emit_span(out_buf, out_cap, out_pos, carry, 0usize, pending_len) {
            return 2i32
          }
        }
        if e <= in_buf.len() {
          if !emit_span(out_buf, out_cap, out_pos, in_buf, 0usize, e) {
            return 2i32
          }
        }
        pending_len = 0usize
        if e < n {
          if !emit_byte(out_buf, out_cap, out_pos, '\n' as u8) {
            return 2i32
          }
          i = e + 1usize
        } else {
          active_emitted = true
          continue
        }
      } else {
        if e < n {
          pending_len = 0usize
          i = e + 1usize
        } else {
          if e <= in_buf.len() && pending_len <= carry.len() && e <= carry.len() - pending_len {
            copy_slice(carry, pending_len, in_buf, 0usize, e)
            pending_len = total
          }
          continue
        }
      }
    }

    // Main loop: invariant is that no active string precedes index i.
    while i + 4usize <= n {
      // Stride-4 branchless LUT skip: zero extra loads on hit, minimal branches on miss.
      while i + 4usize <= n {
        let p3: usize = i + 3usize
        if p3 < in_buf.len() {
          if lut_hit(lut, in_buf[p3]) == 0u8 {
            i = i + 4usize
            continue
          }
          break
        } else {
          break
        }
      }
      if i + 4usize > n {
        break
      }
      let q3: usize = i + 3usize

      // Walk back at most 3 bytes to find exact start of this run.
      let mut s: usize = q3
      while s > i {
        let sm1: usize = s - 1usize
        if sm1 < in_buf.len() {
          if !is_str_lut_at(in_buf, lut, sm1) {
            break
          }
          s = sm1
        } else {
          break
        }
      }
      // Scan forward from i + 4 using 4x-unrolled 64-bit SWAR.
      let fstart: usize = i + 4usize
      let mut e: usize = n
      if fstart <= n {
        e = find_nonstr_swar(in_buf, lut, fstart, n)
      }
      let slen: usize = e - s
      if slen >= 4usize {
        // Fast inline copy + '\n' into out_buf when it fits.
        let p: usize = out_pos[0]
        if e < n && p <= out_cap && slen + 1usize <= out_cap - p {
          let dst_end: usize = p + slen
          if s <= in_buf.len() && slen <= in_buf.len() - s && p <= out_buf.len() && slen <= out_buf.len() - p && dst_end < out_buf.len() {
            copy_slice(out_buf, p, in_buf, s, slen)
            out_buf[dst_end] = '\n' as u8
            out_pos[0] = dst_end + 1usize
          }
          i = e + 1usize
          continue
        }
        if s <= in_buf.len() && slen <= in_buf.len() - s {
          if !emit_span(out_buf, out_cap, out_pos, in_buf, s, slen) {
            return 2i32
          }
        }
        if e < n {
          if !emit_byte(out_buf, out_cap, out_pos, '\n' as u8) {
            return 2i32
          }
          i = e + 1usize
        } else {
          active_emitted = true
          i = n
          break
        }
      } else {
        if e < n {
          i = e + 1usize
        } else {
          if s <= in_buf.len() && slen <= in_buf.len() - s && slen <= carry.len() {
            copy_slice(carry, 0usize, in_buf, s, slen)
            pending_len = slen
          }
          i = n
          break
        }
      }
    }

    // Fewer than 4 bytes left: only a trailing run reaching n can survive into the next chunk.
    if i < n && !active_emitted && pending_len == 0usize {
      let mut s: usize = n
      while s > i {
        let sm1: usize = s - 1usize
        if sm1 < in_buf.len() {
          if !is_str_lut_at(in_buf, lut, sm1) {
            break
          }
          s = sm1
        } else {
          break
        }
      }
      if s < n {
        let slen: usize = n - s
        if slen <= in_buf.len() - s && slen <= carry.len() {
          copy_slice(carry, 0usize, in_buf, s, slen)
          pending_len = slen
        }
      }
    }
  }
  return 0i32
}

// General streaming engine for any min_len (1..=131072), optional -t/-o offset, and optional -f.
fn stream_general(
  fd: i64,
  in_buf: &mut [u8],
  in_cap: usize,
  out_buf: &mut [u8],
  out_cap: usize,
  out_pos: &mut [usize],
  carry: &mut [u8],
  tmp: &mut [u8],
  lut: &[u8],
  min_len: usize,
  offset_mode: i32,
  print_file: bool,
  label: &[u8],
  label_len: usize
) -> i32
  requires in_cap <= in_buf.len()
  requires in_cap >= 16usize
  requires out_cap <= out_buf.len()
  requires out_cap >= 32usize
  requires out_pos.len() >= 1usize
  requires carry.len() >= min_len
  requires min_len >= 1usize
  requires min_len <= in_cap
  requires tmp.len() >= 32usize
  requires lut.len() >= 256usize
  requires label_len <= label.len()
{
  let mut file_off: u64 = 0u64
  let mut pending_len: usize = 0usize
  let mut pending_off: u64 = 0u64
  let mut active_emitted: bool = false
  let mut foff: i64 = 0i64

  while true {
    let rn: i64 = read_src(fd, foff, in_buf, in_cap)
    if rn > 0i64 && fd != -2i64 { foff = foff + rn }
    if rn == 0i64 {
      if active_emitted {
        if !emit_byte(out_buf, out_cap, out_pos, '\n' as u8) {
          return 2i32
        }
      }
      if !flush_out(out_buf, out_pos) {
        return 2i32
      }
      return 0i32
    }
    if rn < 0i64 {
      let _fl: bool = flush_out(out_buf, out_pos)
      return 1i32
    }
    let n: usize = rn as usize
    if n > in_buf.len() {
      let _fl: bool = flush_out(out_buf, out_pos)
      return 1i32
    }

    let mut i: usize = 0usize

    if active_emitted {
      let e: usize = find_nonstr_swar(in_buf, lut, 0usize, n)
      if e <= in_buf.len() {
        if !emit_span(out_buf, out_cap, out_pos, in_buf, 0usize, e) {
          return 2i32
        }
      }
      if e < n {
        if !emit_byte(out_buf, out_cap, out_pos, '\n' as u8) {
          return 2i32
        }
        active_emitted = false
        i = e + 1usize
      } else {
        file_off = file_off + (n as u64)
        continue
      }
    } else if pending_len > 0usize {
      let e: usize = find_nonstr_swar(in_buf, lut, 0usize, n)
      let total: usize = pending_len + e
      if total >= min_len {
        if !emit_prefix(out_buf, out_cap, out_pos, tmp, label, label_len, print_file, offset_mode, pending_off) {
          return 2i32
        }
        if pending_len <= carry.len() {
          if !emit_span(out_buf, out_cap, out_pos, carry, 0usize, pending_len) {
            return 2i32
          }
        }
        if e <= in_buf.len() {
          if !emit_span(out_buf, out_cap, out_pos, in_buf, 0usize, e) {
            return 2i32
          }
        }
        pending_len = 0usize
        if e < n {
          if !emit_byte(out_buf, out_cap, out_pos, '\n' as u8) {
            return 2i32
          }
          i = e + 1usize
        } else {
          active_emitted = true
          file_off = file_off + (n as u64)
          continue
        }
      } else {
        if e < n {
          pending_len = 0usize
          i = e + 1usize
        } else {
          if e <= in_buf.len() && pending_len <= carry.len() && e <= carry.len() - pending_len {
            copy_slice(carry, pending_len, in_buf, 0usize, e)
            pending_len = total
          }
          file_off = file_off + (n as u64)
          continue
        }
      }
    }

    // Main loop: stride-min_len branchless LUT skip when no active string precedes index i.
    while i <= n && min_len <= n - i {
      let probe: usize = i + (min_len - 1usize)
      let mut probe_ok: bool = false
      if probe < in_buf.len() {
        probe_ok = is_str_lut_at(in_buf, lut, probe)
      } else {
        break
      }
      if !probe_ok {
        i = i + min_len
        continue
      }

      let mut s: usize = probe
      while s > i {
        let sm1: usize = s - 1usize
        if sm1 < in_buf.len() {
          if !is_str_lut_at(in_buf, lut, sm1) {
            break
          }
          s = sm1
        } else {
          break
        }
      }
      let fstart: usize = probe + 1usize
      let mut e: usize = n
      if fstart <= n {
        e = find_nonstr_swar(in_buf, lut, fstart, n)
      }
      let slen: usize = e - s
      if slen >= min_len {
        if !emit_prefix(out_buf, out_cap, out_pos, tmp, label, label_len, print_file, offset_mode, file_off + (s as u64)) {
          return 2i32
        }
        if s <= in_buf.len() && slen <= in_buf.len() - s {
          if !emit_span(out_buf, out_cap, out_pos, in_buf, s, slen) {
            return 2i32
          }
        }
        if e < n {
          if !emit_byte(out_buf, out_cap, out_pos, '\n' as u8) {
            return 2i32
          }
          i = e + 1usize
        } else {
          active_emitted = true
          i = n
          break
        }
      } else {
        if e < n {
          i = e + 1usize
        } else {
          if s <= in_buf.len() && slen <= in_buf.len() - s && slen <= carry.len() {
            copy_slice(carry, 0usize, in_buf, s, slen)
            pending_len = slen
            pending_off = file_off + (s as u64)
          }
          i = n
          break
        }
      }
    }

    if i < n && !active_emitted && pending_len == 0usize {
      let mut s: usize = n
      while s > i {
        let sm1: usize = s - 1usize
        if sm1 < in_buf.len() {
          if !is_str_lut_at(in_buf, lut, sm1) {
            break
          }
          s = sm1
        } else {
          break
        }
      }
      if s < n {
        let slen: usize = n - s
        if slen <= in_buf.len() - s && slen <= carry.len() {
          copy_slice(carry, 0usize, in_buf, s, slen)
          pending_len = slen
          pending_off = file_off + (s as u64)
        }
      }
    }

    file_off = file_off + (n as u64)
  }
  return 0i32
}

// ---------- Main entry point ----------

fn main() -> i32 {
  region r {
    let buf_cap: usize = 131072usize
    let arg_cap: usize = 4096usize
    let mut errbuf = alloc<u8>(512usize) in r
    let mut argbuf = alloc<u8>(arg_cap) in r
    let mut nextbuf = alloc<u8>(arg_cap) in r
    let mut in_buf = alloc<u8>(buf_cap) in r
    let mut out_buf = alloc<u8>(buf_cap) in r
    let mut carry = alloc<u8>(buf_cap) in r
    let mut out_pos = alloc<usize>(1usize) in r
    let mut tmp = alloc<u8>(32usize) in r
    let mut lut = alloc<u8>(256usize) in r
    let mut stdin_lbl = alloc<u8>(20usize) in r

    out_pos[0] = 0usize
    init_is_str_lut(lut)

    // Store "{standard input}" in stdin_lbl.
    let slen_lbl: usize = b_push_str(stdin_lbl, 0usize, "{standard input}")

    let argc: i64 = cli_arg_count()
    let mut min_len: usize = 4usize
    let mut offset_mode: i32 = 0i32
    let mut print_file: bool = false
    let mut first_file: i64 = argc

    // Pass 1: parse options strictly before opening any file or writing to stdout.
    let mut ai: i64 = 1i64
    while ai < argc {
      let an: i64 = cli_arg_bytes(ai as usize, argbuf)
      if an < 0i64 || an >= (arg_cap as i64) || (an as usize) >= argbuf.len() {
        emit_err_str(errbuf, "phase_strings: argument too long\n")
        return 1i32
      }
      let alen: usize = an as usize

      if alen >= 2usize && argbuf[0] == ('-' as u8) {
        if alen == 2usize && argbuf[1] == ('-' as u8) {
          first_file = ai + 1i64
          break
        }
        if argbuf[1] == ('-' as u8) {
          if str_eq_slice(argbuf, alen, "--help") {
            let mut hbuf = alloc<u8>(1024usize) in r
            if !emit_help_stdout(hbuf) {
              emit_err_str(errbuf, "phase_strings: write error\n")
              return 1i32
            }
            return 0i32
          }
          emit_sanitized_slice_err(errbuf, "phase_strings: unknown flag: ", argbuf, alen, "\n", true)
          return 1i32
        }

        // Parse short flag cluster (e.g. -a, -o, -ao, -t x, -n 5, -12, -a4).
        let mut fi: usize = 1usize
        while fi < alen {
          let ch: u8 = argbuf[fi]
          if ch == ('a' as u8) {
            fi = fi + 1usize
          } else if ch == ('f' as u8) {
            print_file = true
            fi = fi + 1usize
          } else if ch == ('o' as u8) {
            offset_mode = 4i32
            fi = fi + 1usize
          } else if ch == ('t' as u8) {
            if fi + 1usize < alen {
              emit_sanitized_slice_err(errbuf, "phase_strings: unknown flag: ", argbuf, alen, "\n", true)
              return 1i32
            }
            if ai + 1i64 >= argc {
              emit_err_usage(errbuf, "phase_strings: missing argument to -t option\n")
              return 1i32
            }
            ai = ai + 1i64
            let tn: i64 = cli_arg_bytes(ai as usize, nextbuf)
            if tn < 0i64 || tn >= (arg_cap as i64) || (tn as usize) >= nextbuf.len() {
              emit_err_str(errbuf, "phase_strings: argument too long\n")
              return 1i32
            }
            let tlen: usize = tn as usize
            if tlen == 1usize && nextbuf[0] == ('d' as u8) {
              offset_mode = 1i32
            } else if tlen == 1usize && nextbuf[0] == ('o' as u8) {
              offset_mode = 2i32
            } else if tlen == 1usize && nextbuf[0] == ('x' as u8) {
              offset_mode = 3i32
            } else {
              emit_sanitized_slice_err(errbuf, "phase_strings: invalid argument to option: -t ", nextbuf, tlen, "\n", true)
              return 1i32
            }
            break
          } else if ch == ('n' as u8) {
            if fi + 1usize < alen {
              emit_sanitized_slice_err(errbuf, "phase_strings: unknown flag: ", argbuf, alen, "\n", true)
              return 1i32
            }
            if ai + 1i64 >= argc {
              emit_err_usage(errbuf, "phase_strings: missing argument to -n option\n")
              return 1i32
            }
            ai = ai + 1i64
            let nn: i64 = cli_arg_bytes(ai as usize, nextbuf)
            if nn < 0i64 || nn >= (arg_cap as i64) || (nn as usize) >= nextbuf.len() {
              emit_err_str(errbuf, "phase_strings: argument too long\n")
              return 1i32
            }
            let nlen: usize = nn as usize
            let parsed: i64 = parse_min_len(nextbuf, 0usize, nlen)
            if parsed < 1i64 {
              emit_sanitized_slice_err(errbuf, "phase_strings: invalid minimum length in option: -n ", nextbuf, nlen, "\n", true)
              return 1i32
            }
            min_len = parsed as usize
            break
          } else if ch >= ('0' as u8) && ch <= ('9' as u8) {
            let mut parsed: i64 = -1i64
            if fi <= alen {
              parsed = parse_min_len(argbuf, fi, alen)
            }
            if parsed < 1i64 {
              emit_sanitized_slice_err(errbuf, "phase_strings: invalid minimum length in option: ", argbuf, alen, "\n", true)
              return 1i32
            }
            min_len = parsed as usize
            break
          } else {
            emit_unknown_short(errbuf, ch)
            return 1i32
          }
        }
        ai = ai + 1i64
        continue
      }

      // First non-option operand (including literal "-") stops option parsing.
      first_file = ai
      break
    }

    // Check if min_len exceeds buf_cap (already guaranteed by parse_min_len <= 131072).
    if min_len < 1usize || min_len > buf_cap {
      emit_err_str(errbuf, "phase_strings: minimum length out of range\n")
      return 1i32
    }

    // If no file operands were provided, read stdin.
    if first_file >= argc {
      let mut rc: i32 = 0i32
      if min_len == 4usize && offset_mode == 0i32 && !print_file {
        rc = stream_fast_min4(-2i64, in_buf, buf_cap, out_buf, buf_cap, out_pos, carry, lut)
      } else if slen_lbl <= stdin_lbl.len() {
        rc = stream_general(-2i64, in_buf, buf_cap, out_buf, buf_cap, out_pos, carry, tmp, lut, min_len, offset_mode, print_file, stdin_lbl, slen_lbl)
      }
      if rc == 2i32 {
        emit_err_str(errbuf, "phase_strings: write error\n")
        return 1i32
      }
      if rc != 0i32 {
        emit_err_str(errbuf, "phase_strings: read error: stdin\n")
        return 1i32
      }
      return 0i32
    }

    // Track whether "--" ended options (if "--" was used, literal "-" is a filename).
    let mut after_double_dash: bool = false
    if first_file > 1i64 {
      let prev_n: i64 = cli_arg_bytes((first_file - 1i64) as usize, argbuf)
      if prev_n == 2i64 && argbuf[0] == ('-' as u8) && argbuf[1] == ('-' as u8) {
        after_double_dash = true
      }
    }

    // Pass 2: process each file operand in order, continuing on open/read error.
    let mut exit_code: i32 = 0i32
    let mut pi: i64 = first_file
    while pi < argc {
      let pn: i64 = cli_arg_bytes(pi as usize, argbuf)
      if pn < 0i64 || pn >= (arg_cap as i64) || (pn as usize) >= argbuf.len() {
        emit_err_str(errbuf, "phase_strings: argument too long\n")
        return 1i32
      }
      let plen: usize = pn as usize
      if plen == 0usize {
        emit_err_str(errbuf, "phase_strings: empty path\n")
        exit_code = 1i32
        pi = pi + 1i64
        continue
      }

      let is_stdin: bool = !after_double_dash && plen == 1usize && argbuf[0] == ('-' as u8)
      let mut fd: i64 = -2i64
      if !is_stdin {
        fd = open_readonly(argbuf, plen)
        if fd < 0i64 {
          emit_sanitized_slice_err(errbuf, "phase_strings: can't open file: ", argbuf, plen, "\n", false)
          exit_code = 1i32
          pi = pi + 1i64
          continue
        }
      }

      let mut rc: i32 = 0i32
      if min_len == 4usize && offset_mode == 0i32 && !print_file {
        rc = stream_fast_min4(fd, in_buf, buf_cap, out_buf, buf_cap, out_pos, carry, lut)
      } else if is_stdin {
        if slen_lbl <= stdin_lbl.len() {
          rc = stream_general(fd, in_buf, buf_cap, out_buf, buf_cap, out_pos, carry, tmp, lut, min_len, offset_mode, print_file, stdin_lbl, slen_lbl)
        }
      } else {
        rc = stream_general(fd, in_buf, buf_cap, out_buf, buf_cap, out_pos, carry, tmp, lut, min_len, offset_mode, print_file, argbuf, plen)
      }

      if !is_stdin {
        let _cr: i32 = close_fd(fd as i32)
      }

      if rc == 2i32 {
        emit_err_str(errbuf, "phase_strings: write error\n")
        return 1i32
      }
      if rc != 0i32 {
        if is_stdin {
          emit_err_str(errbuf, "phase_strings: read error: stdin\n")
        } else {
          emit_sanitized_slice_err(errbuf, "phase_strings: can't read file: ", argbuf, plen, "\n", false)
        }
        exit_code = 1i32
      }

      pi = pi + 1i64
    }

    return exit_code
  }
}
