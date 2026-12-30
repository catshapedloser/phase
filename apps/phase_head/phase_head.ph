use std::fs::{open_ro, read_fd_range, close_fd}

// phase_head: Pure safe Phase streaming replacement for Apple BSD /usr/bin/head.
// Features:
//   - Flags: -n count / -n<count> / --lines[=]count, -c bytes / -c<bytes> / --bytes[=]bytes,
//     legacy -count shorthand (e.g. -5), -- end-of-options, --help
//   - Multi-file support with exact "==> path <==" headers and blank separator lines
//   - Stdin when no files are given or when "-" is passed as a file operand
//   - Binary NUL-safe, missing-trailing-newline exact, streaming O(1) RSS (64 KiB chunked buffer)
//   - Branchless 4x-unrolled 64-bit SWAR newline scanning using native load_le64 + ctz64
//   - Fail-closed (rc=1, stdout=0 B, NO_COLOR=1 clean ASCII stderr) on invalid options,
//     missing arguments, bad/negative/zero/overflow counts (matching macOS /usr/bin/head),
//     conflicting -n + -c, missing/unreadable files, and directories
//   - Zero unsafe, zero unproven phasec verify contracts, libSystem.B.dylib only.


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
  let end: usize = off + n
  let mut j: usize = off
  while j < end {
    if j < src.len() {
      if p < out.len() {
        out[p] = src[j]
        p = p + 1usize
      } else {
        break
      }
    } else {
      break
    }
    j = j + 1usize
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
  return read_fd_range(handle as i32, dst, max_len)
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

fn starts_with_str(buf: &[u8], len: usize, prefix: str) -> bool
  requires len <= buf.len()
{
  let plen: usize = prefix.len()
  if len < plen {
    return false
  }
  let mut i: usize = 0usize
  while i < plen {
    if i < buf.len() {
      if buf[i] != str_byte(prefix, i) {
        return false
      }
    } else {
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

fn emit_err_str(errbuf: &mut [u8], msg: str) {
  let p: usize = b_push_str(errbuf, 0usize, msg)
  write_errbuf(errbuf, p)
}

fn emit_help_stdout(buf: &mut [u8]) -> bool {
  let mut p: usize = 0usize
  p = b_push_str(buf, p, "usage: phase_head [-n lines | -c bytes] [file ...]\n")
  p = b_push_str(buf, p, "\nOptions:\n")
  p = b_push_str(buf, p, "  -n count, --lines=count   print first count lines (default 10)\n")
  p = b_push_str(buf, p, "  -count                    legacy shorthand for -n count\n")
  p = b_push_str(buf, p, "  -c bytes, --bytes=bytes   print first bytes of each file\n")
  p = b_push_str(buf, p, "  --                        end of options\n")
  p = b_push_str(buf, p, "  --help                    print this help and exit\n")
  p = b_push_str(buf, p, "\nOperands:\n")
  p = b_push_str(buf, p, "  -                         read standard input\n")
  if p > buf.len() {
    return false
  }
  return write_all_fd(1i32, buf, 0usize, p)
}

fn emit_invalid_opt(errbuf: &mut [u8], bad: u8) {
  let mut p: usize = 0usize
  p = b_push_str(errbuf, p, "phase_head: invalid option -- ")
  p = b_push(errbuf, p, bad)
  p = b_push_str(errbuf, p, "\nusage: phase_head [-n lines | -c bytes] [file ...]\n")
  write_errbuf(errbuf, p)
}

fn emit_unrec_opt(errbuf: &mut [u8], arg: &[u8], len: usize)
  requires len <= arg.len()
{
  let mut p: usize = 0usize
  p = b_push_str(errbuf, p, "phase_head: unrecognized option `")
  p = b_push_bytes(errbuf, p, arg, 0usize, len)
  p = b_push_str(errbuf, p, "'\nusage: phase_head [-n lines | -c bytes] [file ...]\n")
  write_errbuf(errbuf, p)
}

fn emit_missing_arg(errbuf: &mut [u8], opt: str) {
  let mut p: usize = 0usize
  p = b_push_str(errbuf, p, "phase_head: option requires an argument -- ")
  p = b_push_str(errbuf, p, opt)
  p = b_push_str(errbuf, p, "\nusage: phase_head [-n lines | -c bytes] [file ...]\n")
  write_errbuf(errbuf, p)
}

fn emit_illegal_count(errbuf: &mut [u8], kind: str, val: &[u8], off: usize, len: usize)
  requires off <= val.len()
  requires len <= val.len() - off
{
  let mut p: usize = 0usize
  p = b_push_str(errbuf, p, "phase_head: illegal ")
  p = b_push_str(errbuf, p, kind)
  p = b_push_str(errbuf, p, " count -- ")
  p = b_push_bytes(errbuf, p, val, off, len)
  p = b_push(errbuf, p, '\n' as u8)
  write_errbuf(errbuf, p)
}

fn emit_open_err(errbuf: &mut [u8], path: &[u8], path_len: usize)
  requires path_len <= path.len()
{
  let mut p: usize = 0usize
  p = b_push_str(errbuf, p, "phase_head: ")
  p = b_push_bytes(errbuf, p, path, 0usize, path_len)
  p = b_push_str(errbuf, p, ": No such file or directory\n")
  write_errbuf(errbuf, p)
}

fn emit_read_err(errbuf: &mut [u8], path: &[u8], path_len: usize, is_stdin: bool)
  requires path_len <= path.len()
{
  let mut p: usize = 0usize
  p = b_push_str(errbuf, p, "phase_head: Error reading ")
  if is_stdin {
    p = b_push_str(errbuf, p, "stdin")
  } else {
    p = b_push_bytes(errbuf, p, path, 0usize, path_len)
  }
  p = b_push(errbuf, p, '\n' as u8)
  write_errbuf(errbuf, p)
}

fn emit_header(hdrbuf: &mut [u8], path: &[u8], path_len: usize, is_stdin: bool, need_blank: bool) -> bool
  requires path_len <= path.len()
{
  let mut p: usize = 0usize
  if need_blank {
    p = b_push(hdrbuf, p, '\n' as u8)
  }
  p = b_push_str(hdrbuf, p, "==> ")
  if is_stdin {
    p = b_push_str(hdrbuf, p, "standard input")
  } else {
    p = b_push_bytes(hdrbuf, p, path, 0usize, path_len)
  }
  p = b_push_str(hdrbuf, p, " <==\n")
  if p > hdrbuf.len() {
    return false
  }
  return write_all_fd(1i32, hdrbuf, 0usize, p)
}

// ---------- Strict positive integer parser (1..=INT64_MAX) ----------

fn is_ascii_space(b: u8) -> bool {
  return b == (' ' as u8) || b == ('\t' as u8) || b == ('\n' as u8) || b == ('\r' as u8) || b == 11u8 || b == 12u8
}

// Parse a strictly positive decimal count in 1..=9223372036854775807 (INT64_MAX).
// Matches Apple /usr/bin/head: rejects 0, negative numbers, empty strings, trailing junk,
// and integer overflow. Optional leading whitespace and '+' allowed when allow_lead is true.
fn parse_positive_count(buf: &[u8], off: usize, len: usize, allow_lead: bool, out_val: &mut [u64]) -> bool
  requires off <= buf.len()
  requires len <= buf.len() - off
  requires out_val.len() >= 1usize
{
  let end: usize = off + len
  if end > buf.len() {
    return false
  }
  let mut i: usize = off
  if allow_lead {
    while i < end {
      if i < buf.len() {
        if !is_ascii_space(buf[i]) {
          break
        }
      } else {
        break
      }
      i = i + 1usize
    }
    if i < end {
      if i < buf.len() {
        if buf[i] == ('+' as u8) {
          i = i + 1usize
        }
      }
    }
  }
  if i >= end {
    return false
  }
  let max_div10: u64 = 922337203685477580u64 // INT64_MAX / 10
  let max_mod10: u64 = 7u64                  // INT64_MAX % 10
  let mut acc: u64 = 0u64
  while i < end {
    if i < buf.len() {
      let b: u8 = buf[i]
      if b < ('0' as u8) || b > ('9' as u8) {
        return false
      }
      let d: u64 = (b - ('0' as u8)) as u64
      if acc > max_div10 || (acc == max_div10 && d > max_mod10) {
        return false
      }
      acc = acc * 10u64 + d
    } else {
      return false
    }
    i = i + 1usize
  }
  if acc == 0u64 {
    return false
  }
  out_val[0] = acc
  return true
}

// ---------- Branchless 64-bit SWAR newline engine (native load_le64 + ctz64) ----------

// Exact borrow-free per-byte match mask for 0x0A ('\n') in a 64-bit word.
// Bit 7 of byte k is 1 iff byte k == 0x0A; all other bits are 0.
#inline
fn swar_load_le64(buf: &[u8], i: usize) -> u64 {
  let mut v: u64 = buf[i] as u64
  v = v | ((buf[i + 1usize] as u64) << 8u64)
  v = v | ((buf[i + 2usize] as u64) << 16u64)
  v = v | ((buf[i + 3usize] as u64) << 24u64)
  v = v | ((buf[i + 4usize] as u64) << 32u64)
  v = v | ((buf[i + 5usize] as u64) << 40u64)
  v = v | ((buf[i + 6usize] as u64) << 48u64)
  v = v | ((buf[i + 7usize] as u64) << 56u64)
  return v
}

fn swar_nl_mask(w: u64) -> u64 {
  let x: u64 = w ^ 0x0A0A0A0A0A0A0A0Au64
  let lo: u64 = (x & 0x7F7F7F7F7F7F7F7Fu64) + 0x7F7F7F7F7F7F7F7Fu64
  return (((lo | x | 0x7F7F7F7F7F7F7F7Fu64) ^ 0xFFFFFFFFFFFFFFFFu64)) & 0x8080808080808080u64
}

#inline
fn swar_mask_count(m: u64) -> u64 {
  return wrapping_mul(m >> 7u64, 0x0101010101010101u64) >> 56u64
}

// Scan buf[0..n] for up to rem_in newlines.
// Returns the number of bytes from buf[0..n] to emit (inclusive of the rem_in-th '\n'
// if found inside this chunk, or n if fewer than rem_in newlines occur in this chunk).
// Stores the updated remaining line count in rem_out[0] (0 when done).
fn find_nth_nl_end(buf: &[u8], n: usize, rem_in: u64, rem_out: &mut [u64]) -> usize
  requires n <= buf.len()
  requires rem_out.len() >= 1usize
{
  let mut rem: u64 = rem_in
  let mut i: usize = 0usize

  // Fast path: 4x unrolled 32-byte SWAR counting (1 multiply per 32 bytes)
  // Safe whenever rem > 32 because 32 bytes contain at most 32 newlines.
  while i + 32usize <= n && rem > 32u64 {
    let m0: u64 = swar_nl_mask(swar_load_le64(buf, i))
    let m1: u64 = swar_nl_mask(swar_load_le64(buf, i + 8usize))
    let m2: u64 = swar_nl_mask(swar_load_le64(buf, i + 16usize))
    let m3: u64 = swar_nl_mask(swar_load_le64(buf, i + 24usize))
    let sum_lanes: u64 = (m0 >> 7u64) + (m1 >> 7u64) + (m2 >> 7u64) + (m3 >> 7u64)
    let cnt: u64 = wrapping_mul(sum_lanes, 0x0101010101010101u64) >> 56u64
    rem = rem - cnt
    i = i + 32usize
  }

  // Word path: 8-byte SWAR search using exact borrow-free mask + ctz64 pinpoint
  while i + 8usize <= n {
    let mut m: u64 = swar_nl_mask(swar_load_le64(buf, i))
    if m != 0u64 {
      let cnt: u64 = swar_mask_count(m)
      if cnt < rem {
        rem = rem - cnt
      } else {
        while rem > 1u64 {
          m = m & (m - 1u64)
          rem = rem - 1u64
        }
        let byte_off: usize = ((ctz64(m) as usize) >> 3usize) & 7usize
        rem_out[0] = 0u64
        return i + byte_off + 1usize
      }
    }
    i = i + 8usize
  }

  // Scalar tail (at most 7 bytes)
  while i < n {
    if buf[i] == ('\n' as u8) {
      rem = rem - 1u64
      if rem == 0u64 {
        rem_out[0] = 0u64
        return i + 1usize
      }
    }
    i = i + 1usize
  }

  rem_out[0] = rem
  return n
}

// ---------- Streaming head engines (O(1) 64 KiB RSS) ----------

fn head_bytes_fd(
  fd: i64,
  buf: &mut [u8],
  hdrbuf: &mut [u8],
  path: &[u8],
  path_len: usize,
  is_stdin: bool,
  show_header: bool,
  printed_box: &mut [u8],
  count: u64
) -> i32
  requires buf.len() >= 65536usize
  requires path_len <= path.len()
  requires printed_box.len() >= 1usize
{
  let mut rem: u64 = count
  let mut foff: i64 = 0i64
  let mut first: bool = true
  while rem > 0u64 {
    let want: usize = if rem < 65536u64 { rem as usize } else { 65536usize }
    let nr: i64 = if want <= buf.len() {
      read_src(fd, foff, buf, want)
    } else {
      return -1i32
    }
    if nr > 0i64 { foff = foff + nr }
    if nr < 0i64 {
      return -1i32
    }
    if first {
      first = false
      if show_header {
        let need_blank: bool = printed_box[0] != 0u8
        if !emit_header(hdrbuf, path, path_len, is_stdin, need_blank) {
          return -2i32
        }
        printed_box[0] = 1u8
      }
    }
    if nr == 0i64 {
      break
    }
    let n: usize = nr as usize
    if n > want || n > buf.len() {
      return -1i32
    }
    if !write_all_fd(1i32, buf, 0usize, n) {
      return -2i32
    }
    rem = rem - (n as u64)
  }
  return 0i32
}

fn head_lines_fd(
  fd: i64,
  buf: &mut [u8],
  hdrbuf: &mut [u8],
  path: &[u8],
  path_len: usize,
  is_stdin: bool,
  show_header: bool,
  printed_box: &mut [u8],
  rem_box: &mut [u64],
  count: u64
) -> i32
  requires buf.len() >= 65536usize
  requires path_len <= path.len()
  requires printed_box.len() >= 1usize
  requires rem_box.len() >= 1usize
{
  let mut rem: u64 = count
  let mut foff: i64 = 0i64
  let mut first: bool = true
  while rem > 0u64 {
    let nr: i64 = read_src(fd, foff, buf, 65536usize)
    if nr > 0i64 { foff = foff + nr }
    if nr < 0i64 {
      return -1i32
    }
    if first {
      first = false
      if show_header {
        let need_blank: bool = printed_box[0] != 0u8
        if !emit_header(hdrbuf, path, path_len, is_stdin, need_blank) {
          return -2i32
        }
        printed_box[0] = 1u8
      }
    }
    if nr == 0i64 {
      break
    }
    let n: usize = nr as usize
    if n > 65536usize {
      return -1i32
    }
    let emit_n: usize = find_nth_nl_end(buf, n, rem, rem_box)
    if emit_n > n {
      return -1i32
    }
    if emit_n > 0usize {
      if !write_all_fd(1i32, buf, 0usize, emit_n) {
        return -2i32
      }
    }
    rem = rem_box[0]
  }
  return 0i32
}

fn main() -> i32 {
  region r {
    let argc: i64 = cli_arg_count()
    let mut buf = alloc<u8>(65536usize) in r
    let mut arg = alloc<u8>(4096usize) in r
    let mut errbuf = alloc<u8>(4608usize) in r
    let mut val_box = alloc<u64>(1usize) in r
    let mut printed_box = alloc<u8>(1usize) in r
    printed_box[0] = 0u8

    let mut mode_lines: bool = false
    let mut mode_bytes: bool = false
    let mut count: u64 = 10u64

    let mut idx: i64 = 1i64

    // Phase 1: leading obsolete -<digits> shorthand (matches Apple BSD head obsolete())
    while idx < argc {
      let an: i64 = cli_arg_bytes(idx as usize, arg)
      if an < 0i64 || an >= 4096i64 {
        emit_err_str(errbuf, "phase_head: argument too long\n")
        return 1i32
      }
      let len: usize = an as usize
      if len >= 2usize && arg[0] == ('-' as u8) && arg[1] >= ('0' as u8) && arg[1] <= ('9' as u8) {
        if !parse_positive_count(arg, 1usize, len - 1usize, false, val_box) {
          emit_illegal_count(errbuf, "line", arg, 1usize, len - 1usize)
          return 1i32
        }
        mode_lines = true
        count = val_box[0]
        idx = idx + 1i64
      } else {
        break
      }
    }

    // Phase 2: standard POSIX/BSD options (-n, -c, --lines, --bytes, --help, --)
    let mut first_file: i64 = argc
    while idx < argc {
      let an: i64 = cli_arg_bytes(idx as usize, arg)
      if an < 0i64 || an >= 4096i64 {
        emit_err_str(errbuf, "phase_head: argument too long\n")
        return 1i32
      }
      let len: usize = an as usize
      if len <= 1usize || arg[0] != ('-' as u8) {
        first_file = idx
        break
      }
      if len == 2usize && arg[1] == ('-' as u8) {
        first_file = idx + 1i64
        break
      }

      if arg[1] == ('-' as u8) {
        // Long options
        if str_eq_slice(arg, 0usize, len, "--help") {
          if !emit_help_stdout(errbuf) {
            return 1i32
          }
          return 0i32
        } else if starts_with_str(arg, len, "--lines=") {
          if mode_bytes {
            emit_err_str(errbuf, "phase_head: can't combine line and byte counts\n")
            return 1i32
          }
          if len < 8usize || len > arg.len() {
            return 1i32
          }
          let vlen: usize = len - 8usize
          if vlen > arg.len() - 8usize {
            return 1i32
          }
          if !parse_positive_count(arg, 8usize, vlen, true, val_box) {
            emit_illegal_count(errbuf, "line", arg, 8usize, vlen)
            return 1i32
          }
          mode_lines = true
          count = val_box[0]
          idx = idx + 1i64
        } else if str_eq_slice(arg, 0usize, len, "--lines") {
          if idx + 1i64 >= argc {
            emit_missing_arg(errbuf, "lines")
            return 1i32
          }
          if mode_bytes {
            emit_err_str(errbuf, "phase_head: can't combine line and byte counts\n")
            return 1i32
          }
          idx = idx + 1i64
          let vn: i64 = cli_arg_bytes(idx as usize, arg)
          if vn < 0i64 || vn >= 4096i64 {
            emit_err_str(errbuf, "phase_head: argument too long\n")
            return 1i32
          }
          let vlen: usize = vn as usize
          if !parse_positive_count(arg, 0usize, vlen, true, val_box) {
            emit_illegal_count(errbuf, "line", arg, 0usize, vlen)
            return 1i32
          }
          mode_lines = true
          count = val_box[0]
          idx = idx + 1i64
        } else if starts_with_str(arg, len, "--bytes=") {
          if mode_lines {
            emit_err_str(errbuf, "phase_head: can't combine line and byte counts\n")
            return 1i32
          }
          if len < 8usize || len > arg.len() {
            return 1i32
          }
          let vlen: usize = len - 8usize
          if vlen > arg.len() - 8usize {
            return 1i32
          }
          if !parse_positive_count(arg, 8usize, vlen, true, val_box) {
            emit_illegal_count(errbuf, "byte", arg, 8usize, vlen)
            return 1i32
          }
          mode_bytes = true
          count = val_box[0]
          idx = idx + 1i64
        } else if str_eq_slice(arg, 0usize, len, "--bytes") {
          if idx + 1i64 >= argc {
            emit_missing_arg(errbuf, "bytes")
            return 1i32
          }
          if mode_lines {
            emit_err_str(errbuf, "phase_head: can't combine line and byte counts\n")
            return 1i32
          }
          idx = idx + 1i64
          let vn: i64 = cli_arg_bytes(idx as usize, arg)
          if vn < 0i64 || vn >= 4096i64 {
            emit_err_str(errbuf, "phase_head: argument too long\n")
            return 1i32
          }
          let vlen: usize = vn as usize
          if !parse_positive_count(arg, 0usize, vlen, true, val_box) {
            emit_illegal_count(errbuf, "byte", arg, 0usize, vlen)
            return 1i32
          }
          mode_bytes = true
          count = val_box[0]
          idx = idx + 1i64
        } else {
          emit_unrec_opt(errbuf, arg, len)
          return 1i32
        }
      } else {
        // Short options (-n, -c)
        let ch: u8 = arg[1]
        if ch == ('n' as u8) {
          if mode_bytes {
            emit_err_str(errbuf, "phase_head: can't combine line and byte counts\n")
            return 1i32
          }
          if len > 2usize {
            if !parse_positive_count(arg, 2usize, len - 2usize, true, val_box) {
              emit_illegal_count(errbuf, "line", arg, 2usize, len - 2usize)
              return 1i32
            }
            mode_lines = true
            count = val_box[0]
            idx = idx + 1i64
          } else {
            if idx + 1i64 >= argc {
              emit_missing_arg(errbuf, "n")
              return 1i32
            }
            idx = idx + 1i64
            let vn: i64 = cli_arg_bytes(idx as usize, arg)
            if vn < 0i64 || vn >= 4096i64 {
              emit_err_str(errbuf, "phase_head: argument too long\n")
              return 1i32
            }
            let vlen: usize = vn as usize
            if !parse_positive_count(arg, 0usize, vlen, true, val_box) {
              emit_illegal_count(errbuf, "line", arg, 0usize, vlen)
              return 1i32
            }
            mode_lines = true
            count = val_box[0]
            idx = idx + 1i64
          }
        } else if ch == ('c' as u8) {
          if mode_lines {
            emit_err_str(errbuf, "phase_head: can't combine line and byte counts\n")
            return 1i32
          }
          if len > 2usize {
            if !parse_positive_count(arg, 2usize, len - 2usize, true, val_box) {
              emit_illegal_count(errbuf, "byte", arg, 2usize, len - 2usize)
              return 1i32
            }
            mode_bytes = true
            count = val_box[0]
            idx = idx + 1i64
          } else {
            if idx + 1i64 >= argc {
              emit_missing_arg(errbuf, "c")
              return 1i32
            }
            idx = idx + 1i64
            let vn: i64 = cli_arg_bytes(idx as usize, arg)
            if vn < 0i64 || vn >= 4096i64 {
              emit_err_str(errbuf, "phase_head: argument too long\n")
              return 1i32
            }
            let vlen: usize = vn as usize
            if !parse_positive_count(arg, 0usize, vlen, true, val_box) {
              emit_illegal_count(errbuf, "byte", arg, 0usize, vlen)
              return 1i32
            }
            mode_bytes = true
            count = val_box[0]
            idx = idx + 1i64
          }
        } else {
          emit_invalid_opt(errbuf, ch)
          return 1i32
        }
      }
    }

    // Phase 3: process stdin or file operands
    let file_count: i64 = argc - first_file
    if file_count <= 0i64 {
      let mut st: i32 = 0i32
      if mode_bytes {
        st = head_bytes_fd(-2i64, buf, errbuf, arg, 0usize, true, false, printed_box, count)
      } else {
        st = head_lines_fd(-2i64, buf, errbuf, arg, 0usize, true, false, printed_box, val_box, count)
      }
      if st == -1i32 {
        emit_read_err(errbuf, arg, 0usize, true)
        return 1i32
      }
      if st == -2i32 {
        emit_err_str(errbuf, "phase_head: write error\n")
        return 1i32
      }
      return 0i32
    }

    let show_header: bool = file_count > 1i64
    let mut rc: i32 = 0i32
    let mut fi: i64 = first_file
    while fi < argc {
      let an: i64 = cli_arg_bytes(fi as usize, arg)
      if an < 0i64 || an >= 4096i64 {
        emit_err_str(errbuf, "phase_head: path too long\n")
        rc = 1i32
      } else {
        let plen: usize = an as usize
        let is_stdin: bool = plen == 1usize && arg[0] == ('-' as u8)
        let mut fd: i64 = -2i64
        if !is_stdin {
          fd = open_readonly(arg, plen)
        }
        if !is_stdin && fd < 0i64 {
          emit_open_err(errbuf, arg, plen)
          rc = 1i32
        } else {
          let mut st: i32 = 0i32
          if mode_bytes {
            st = head_bytes_fd(fd, buf, errbuf, arg, plen, is_stdin, show_header, printed_box, count)
          } else {
            st = head_lines_fd(fd, buf, errbuf, arg, plen, is_stdin, show_header, printed_box, val_box, count)
          }
          if !is_stdin {
            let _cl: i32 = close_fd(fd as i32)
          }
          if st == -1i32 {
            emit_read_err(errbuf, arg, plen, is_stdin)
            rc = 1i32
          } else if st == -2i32 {
            emit_err_str(errbuf, "phase_head: write error\n")
            return 1i32
          }
        }
      }
      fi = fi + 1i64
    }
    return rc
  }
}
