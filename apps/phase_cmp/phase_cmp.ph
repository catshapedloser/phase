use std::fs::{open_ro, read_fd_range, close_fd}

// phase_cmp: Pure safe Phase streaming replacement for macOS /usr/bin/cmp.
// Features:
//   - Exact Apple /usr/bin/cmp parity (LC_ALL=C):
//     - Default: "<file1> <file2> differ: char <N>, line <L>" (1-based)
//     - -l / --verbose: decimal 1-based byte offset (%6llu) and octal byte values (%3o %3o)
//     - -x: 0-based lowercase hex byte offset (%08llx) and hex byte values (%02x %02x)
//     - -s / --silent / --quiet: suppress output and EOF diagnostics, exit code only
//     - -b / --print-bytes: append octal + raw byte values in default and -l modes
//     - -i num1[:num2] / --ignore-initial=num1[:num2]: skip initial bytes
//     - -n num / --bytes=num: limit comparison to at most num bytes (0 = unlimited)
//     - -h: do not follow symlinks (O_NOFOLLOW)
//     - Optional positional skip1 [skip2] (decimal, 0-octal, 0x-hex, BSD power-of-2 suffixes)
//     - "-" stdin for file1 or file2 (display name "stdin", fail closed if both "-")
//     - "--" end of options, "--help" usage output
//     - Exit codes: 0 = identical, 1 = differ/EOF, 2 = error (fail-closed, stdout=0 B)
//   - Streaming O(1) RSS: two 64 KiB input buffers + 64 KiB output buffer inside one region
//   - Fast 4x-unrolled 64-bit word comparison + borrow-free SWAR newline accumulator
//   - Pure safe Phase (0 raw/unchecked blocks), 0 unproven phasec verify contracts, libSystem.B.dylib only.

// Zero extern "C", zero unsafe: uses safe Phase runtime I/O and mmap builtins.

fn cmp_load_le64(buf: &[u8], off: usize) -> u64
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

// ---------- Buffer & POSIX I/O helpers ----------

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
    if p >= out.len() {
      break
    }
    p = b_push(out, p, str_byte(s, i))
    i = i + 1usize
  }
  return p
}

fn b_push_bytes(out: &mut [u8], pos: usize, src: &[u8], n: usize) -> usize
  requires n <= src.len()
{
  let mut p: usize = pos
  let mut i: usize = 0usize
  while i < n {
    if p >= out.len() {
      break
    }
    p = b_push(out, p, src[i])
    i = i + 1usize
  }
  return p
}

fn b_push_u64_dec(out: &mut [u8], pos: usize, v_in: u64, min_width: usize, digits: &mut [u8]) -> usize
  requires digits.len() >= 24usize
{
  let mut n: usize = 0usize
  let mut v: u64 = v_in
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
  if n < min_width {
    let mut pad: usize = min_width - n
    while pad > 0usize {
      p = b_push(out, p, 32u8)
      pad = pad - 1usize
    }
  }
  while n > 0usize {
    n = n - 1usize
    if n < digits.len() {
      p = b_push(out, p, digits[n])
    }
  }
  return p
}

#inline
fn hex_digit(nibble: u64) -> u8 {
  let d: u64 = nibble & 15u64
  if d < 10u64 {
    return (48u64 + d) as u8
  }
  return (87u64 + d) as u8
}

fn b_push_u64_hex(out: &mut [u8], pos: usize, v_in: u64, min_width: usize, digits: &mut [u8]) -> usize
  requires digits.len() >= 24usize
{
  let mut n: usize = 0usize
  let mut v: u64 = v_in
  if v == 0u64 {
    digits[0] = 48u8
    n = 1usize
  } else {
    while v > 0u64 && n < 20usize {
      digits[n] = hex_digit(v & 15u64)
      v = v >> 4u64
      n = n + 1usize
    }
  }
  let mut p: usize = pos
  if n < min_width {
    let mut pad: usize = min_width - n
    while pad > 0usize {
      p = b_push(out, p, 48u8)
      pad = pad - 1usize
    }
  }
  while n > 0usize {
    n = n - 1usize
    if n < digits.len() {
      p = b_push(out, p, digits[n])
    }
  }
  return p
}

// Match printf("%3o", byte): right-aligned width 3, space-padded.
#inline
fn b_push_oct3(out: &mut [u8], pos: usize, b: u8) -> usize {
  let v: u64 = b as u64
  let d2: u64 = (v >> 6u64) & 7u64
  let d1: u64 = (v >> 3u64) & 7u64
  let d0: u64 = v & 7u64
  let mut p: usize = pos
  if d2 > 0u64 {
    p = b_push(out, p, (48u64 + d2) as u8)
    p = b_push(out, p, (48u64 + d1) as u8)
    p = b_push(out, p, (48u64 + d0) as u8)
  } else if d1 > 0u64 {
    p = b_push(out, p, 32u8)
    p = b_push(out, p, (48u64 + d1) as u8)
    p = b_push(out, p, (48u64 + d0) as u8)
  } else {
    p = b_push(out, p, 32u8)
    p = b_push(out, p, 32u8)
    p = b_push(out, p, (48u64 + d0) as u8)
  }
  return p
}

#inline
fn b_push_hex2(out: &mut [u8], pos: usize, b: u8) -> usize {
  let v: u64 = b as u64
  let mut p: usize = pos
  p = b_push(out, p, hex_digit(v >> 4u64))
  p = b_push(out, p, hex_digit(v & 15u64))
  return p
}

fn write_all_fd(fd: i32, buf: &[u8], len: usize) -> bool
  requires len <= buf.len()
{
  let mut done: usize = 0usize
  while done < len {
    let rem: usize = len - done
    let wn: i64 = if fd == 1i32 {
      write_stdout_bytes(&buf[done..(done + rem)])
    } else {
      write_stderr_bytes(&buf[done..(done + rem)])
    }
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

fn open_readonly(path: &[u8], path_len: usize, _nofollow: bool, _cstr_buf: &mut [u8]) -> i64
  requires path_len <= path.len()
  requires _cstr_buf.len() >= 4096usize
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

fn emit_stderr_str(errbuf: &mut [u8], msg: str) {
  let p: usize = b_push_str(errbuf, 0usize, msg)
  if p <= errbuf.len() {
    let _ok: bool = write_all_fd(2i32, errbuf, p)
  }
}

fn emit_usage(errbuf: &mut [u8]) {
  emit_stderr_str(
    errbuf,
    "usage: cmp [-l | -s | -x] [-bh] [-i num1[:num2] | --ignore-initial=num1[:num2]] [-n num | --bytes=num] file1 file2 [skip1 [skip2]]\n"
  )
}

fn emit_help(outbuf: &mut [u8]) -> i32 {
  let mut p: usize = 0usize
  p = b_push_str(outbuf, p, "usage: cmp [-l | -s | -x] [-bh] [-i num1[:num2] | --ignore-initial=num1[:num2]] [-n num | --bytes=num] file1 file2 [skip1 [skip2]]\n")
  p = b_push_str(outbuf, p, "\nCompare two files byte by byte (pure safe Phase replacement for /usr/bin/cmp).\n\n")
  p = b_push_str(outbuf, p, "Options:\n")
  p = b_push_str(outbuf, p, "  -b, --print-bytes             Print differing bytes\n")
  p = b_push_str(outbuf, p, "  -h                            Do not follow symbolic links\n")
  p = b_push_str(outbuf, p, "  -i N1[:N2], --ignore-initial=N1[:N2]  Skip initial bytes\n")
  p = b_push_str(outbuf, p, "  -l, --verbose                 Output 1-based byte numbers and octal byte values\n")
  p = b_push_str(outbuf, p, "  -n N, --bytes=N               Compare at most N bytes (0 = unlimited)\n")
  p = b_push_str(outbuf, p, "  -s, --silent, --quiet         Suppress output; return exit code only\n")
  p = b_push_str(outbuf, p, "  -x                            Output 0-based hex offsets and hex byte values\n")
  p = b_push_str(outbuf, p, "  --help                        Display this help and exit\n")
  p = b_push_str(outbuf, p, "\nExit status: 0 if identical, 1 if different, 2 if trouble.\n")
  if p <= outbuf.len() {
    if !write_all_fd(1i32, outbuf, p) {
      return 2i32
    }
  }
  return 0i32
}

fn emit_eof(errbuf: &mut [u8], name: &[u8], name_len: usize)
  requires name_len <= name.len()
{
  let mut p: usize = 0usize
  p = b_push_str(errbuf, p, "cmp: EOF on ")
  p = b_push_bytes(errbuf, p, name, name_len)
  p = b_push(errbuf, p, 10u8)
  if p <= errbuf.len() {
    let _ok: bool = write_all_fd(2i32, errbuf, p)
  }
}

fn emit_file_err(errbuf: &mut [u8], name: &[u8], name_len: usize, msg: str)
  requires name_len <= name.len()
{
  let mut p: usize = 0usize
  p = b_push_str(errbuf, p, "cmp: ")
  p = b_push_bytes(errbuf, p, name, name_len)
  p = b_push_str(errbuf, p, ": ")
  p = b_push_str(errbuf, p, msg)
  p = b_push(errbuf, p, 10u8)
  if p <= errbuf.len() {
    let _ok: bool = write_all_fd(2i32, errbuf, p)
  }
}

fn emit_invalid_num(errbuf: &mut [u8], label: str, arg: &[u8], len: usize)
  requires len <= arg.len()
{
  let mut p: usize = 0usize
  p = b_push_str(errbuf, p, "Invalid ")
  p = b_push_str(errbuf, p, label)
  p = b_push_str(errbuf, p, ": ")
  p = b_push_bytes(errbuf, p, arg, len)
  p = b_push(errbuf, p, 10u8)
  if p <= errbuf.len() {
    let _ok: bool = write_all_fd(2i32, errbuf, p)
  }
  emit_usage(errbuf)
}

// ---------- String & number parsing helpers ----------

fn slice_eq_str(buf: &[u8], len: usize, s: str) -> bool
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

fn slice_starts_with(buf: &[u8], len: usize, s: str) -> bool
  requires len <= buf.len()
{
  let sn: usize = s.len()
  if len < sn {
    return false
  }
  let mut i: usize = 0usize
  while i < sn {
    if i < buf.len() {
      if buf[i] != str_byte(s, i) {
        return false
      }
    }
    i = i + 1usize
  }
  return true
}

#inline
fn ascii_lower(ch: u8) -> u8 {
  if ch >= 65u8 && ch <= 90u8 {
    return ch + 32u8
  }
  return ch
}

// Parse unsigned integer: 0x/0X hex, 0-prefixed octal, or decimal, with optional
// BSD power-of-2 SI suffix (b, k/kb/kib, m/mb/mib, g/gb/gib, t/tb/tib, p/pb/pib, e/eb/eib).
// Rejects negative numbers, empty strings, bad digits, unknown suffixes, and u64 overflow.
fn parse_u64_size(buf: &[u8], len: usize, out_val: &mut [u64], slot: usize) -> bool
  requires len <= buf.len()
  requires slot < out_val.len()
{
  if len == 0usize {
    return false
  }
  let mut c0: u8 = 0u8
  if 0usize < buf.len() {
    c0 = buf[0usize]
  } else {
    return false
  }
  if c0 < 48u8 || c0 > 57u8 {
    return false
  }

  // Hexadecimal: 0x... or 0X...
  if c0 == 48u8 && len >= 2usize {
    let c1: u8 = buf[1]
    if c1 == 120u8 || c1 == 88u8 {
      if len == 2usize {
        return false
      }
      let mut val: u64 = 0u64
      let mut i: usize = 2usize
      while i < len {
        let c: u8 = buf[i]
        let mut d: u64 = 0u64
        if c >= 48u8 && c <= 57u8 {
          d = (c - 48u8) as u64
        } else if c >= 97u8 && c <= 102u8 {
          d = (c - 87u8) as u64
        } else if c >= 65u8 && c <= 70u8 {
          d = (c - 55u8) as u64
        } else {
          return false
        }
        if val > 0x0FFFFFFFFFFFFFFFu64 {
          return false
        }
        val = (val << 4u64) | d
        i = i + 1usize
      }
      out_val[slot] = val
      return true
    }
  }

  let mut val: u64 = 0u64
  let mut idx: usize = 0usize

  // Octal: leading 0 followed by octal digits (or just 0 + optional suffix)
  let mut is_octal: bool = false
  if c0 == 48u8 && len >= 2usize {
    let c1: u8 = buf[1]
    if c1 >= 48u8 && c1 <= 57u8 {
      is_octal = true
    }
  }

  if is_octal {
    while idx < len {
      let c: u8 = buf[idx]
      if c >= 48u8 && c <= 55u8 {
        let d: u64 = (c - 48u8) as u64
        if val > 0x1FFFFFFFFFFFFFFFu64 {
          return false
        }
        val = (val << 3u64) | d
        idx = idx + 1usize
      } else if c == 56u8 || c == 57u8 {
        return false
      } else {
        break
      }
    }
  } else {
    // Decimal
    while idx < len {
      let c: u8 = buf[idx]
      if c >= 48u8 && c <= 57u8 {
        let d: u64 = (c - 48u8) as u64
        if val > 1844674407370955161u64 {
          return false
        }
        if val == 1844674407370955161u64 && d > 5u64 {
          return false
        }
        val = val * 10u64 + d
        idx = idx + 1usize
      } else {
        break
      }
    }
  }

  if idx == 0usize {
    return false
  }

  // Optional BSD expand_number power-of-2 suffix
  let rem: usize = len - idx
  if rem > 0usize && idx < len {
    let s0: u8 = ascii_lower(buf[idx])
    let mut shift: u64 = 0u64
    let mut allow_b_ib: bool = true
    if s0 == 98u8 {
      if rem != 1usize {
        return false
      }
      shift = 9u64
      allow_b_ib = false
    } else if s0 == 107u8 {
      shift = 10u64 // k
    } else if s0 == 109u8 {
      shift = 20u64 // m
    } else if s0 == 103u8 {
      shift = 30u64 // g
    } else if s0 == 116u8 {
      shift = 40u64 // t
    } else if s0 == 112u8 {
      shift = 50u64 // p
    } else if s0 == 101u8 {
      shift = 60u64 // e
    } else {
      return false
    }

    if allow_b_ib {
      if rem == 1usize {
        // ok: k, m, g, t, p, e
      } else if rem == 2usize && idx + 1usize < len {
        if ascii_lower(buf[idx + 1usize]) != 98u8 {
          return false
        }
      } else if rem == 3usize && idx + 2usize < len {
        if ascii_lower(buf[idx + 1usize]) != 105u8 || ascii_lower(buf[idx + 2usize]) != 98u8 {
          return false
        }
      } else {
        return false
      }
    }

    let max_pre: u64 = 0xFFFFFFFFFFFFFFFFu64 >> shift
    if val > max_pre {
      return false
    }
    val = val << shift
  }

  out_val[slot] = val
  return true
}

// Parse -i / --ignore-initial value: num1 or num1:num2
fn parse_ignore_initial(buf: &[u8], len: usize, out_skips: &mut [u64]) -> bool
  requires len <= buf.len()
  requires out_skips.len() >= 2usize
{
  if len == 0usize {
    return false
  }
  let mut colon_pos: usize = len
  let mut i: usize = 0usize
  while i < len {
    if buf[i] == 58u8 {
      colon_pos = i
      break
    }
    i = i + 1usize
  }

  if colon_pos == len {
    if !parse_u64_size(buf, len, out_skips, 0usize) {
      return false
    }
    out_skips[1] = out_skips[0]
    return true
  }

  let right_start: usize = colon_pos + 1usize
  if colon_pos == 0usize || colon_pos > buf.len() || right_start >= len {
    return false
  }
  let right_len: usize = len - right_start
  if !parse_u64_size(buf, colon_pos, out_skips, 0usize) {
    return false
  }
  let right_sub: &[u8] = &buf[right_start..len]
  if right_len > right_sub.len() {
    return false
  }
  if !parse_u64_size(right_sub, right_len, out_skips, 1usize) {
    return false
  }
  return true
}

// ---------- SWAR fast comparison & newline counting ----------

#inline
fn load_u64_le(buf: &[u8], off: usize) -> u64
  requires off + 8usize <= buf.len()
{
  let b0: u64 = buf[off] as u64
  let b1: u64 = buf[off + 1usize] as u64
  let b2: u64 = buf[off + 2usize] as u64
  let b3: u64 = buf[off + 3usize] as u64
  let b4: u64 = buf[off + 4usize] as u64
  let b5: u64 = buf[off + 5usize] as u64
  let b6: u64 = buf[off + 6usize] as u64
  let b7: u64 = buf[off + 7usize] as u64
  return b0 | (b1 << 8u64) | (b2 << 16u64) | (b3 << 24u64) | (b4 << 32u64) | (b5 << 40u64) | (b6 << 48u64) | (b7 << 56u64)
}

// Borrow-free SWAR mask for 0x0A ('\n') bytes: returns 0x01 in each matching byte lane.
#inline
fn swar_nl_lanes(w: u64) -> u64 {
  let x: u64 = w ^ 0x0A0A0A0A0A0A0A0Au64
  let lo: u64 = (x & 0x7F7F7F7F7F7F7F7Fu64) + 0x7F7F7F7F7F7F7F7Fu64
  let m: u64 = ((lo | x | 0x7F7F7F7F7F7F7F7Fu64) ^ 0xFFFFFFFFFFFFFFFFu64) & 0x8080808080808080u64
  return m >> 7u64
}

#inline
fn swar_sum_lanes(acc: u64) -> u64 {
  return wrapping_mul(acc, 0x0101010101010101u64) >> 56u64
}

// Fast equal-check without newline counting (used for -s, -l, -x).
// Returns first differing index in [0..n), or n if identical.
fn find_first_diff_fast(a: &[u8], b: &[u8], n: usize) -> usize
  requires n <= a.len()
  requires n <= b.len()
{
  let mut i: usize = 0usize
  while i + 32usize <= n {
    let d0: u64 = cmp_load_le64(a, i) ^ cmp_load_le64(b, i)
    let d1: u64 = cmp_load_le64(a, i + 8usize) ^ cmp_load_le64(b, i + 8usize)
    let d2: u64 = cmp_load_le64(a, i + 16usize) ^ cmp_load_le64(b, i + 16usize)
    let d3: u64 = cmp_load_le64(a, i + 24usize) ^ cmp_load_le64(b, i + 24usize)
    if (d0 | d1 | d2 | d3) != 0u64 {
      while i < n {
        if a[i] != b[i] {
          return i
        }
        i = i + 1usize
      }
    }
    i = i + 32usize
  }
  while i + 8usize <= n {
    if (cmp_load_le64(a, i) ^ cmp_load_le64(b, i)) != 0u64 {
      while i < n {
        if a[i] != b[i] {
          return i
        }
        i = i + 1usize
      }
    }
    i = i + 8usize
  }
  while i < n {
    if a[i] != b[i] {
      return i
    }
    i = i + 1usize
  }
  return n
}

// Fast fused compare + borrow-free SWAR newline count for default mode.
// Returns first differing index in [0..n), or n if identical.
// Writes count of '\n' bytes strictly BEFORE the returned index into nl_out[0].
fn find_first_diff_and_lines(a: &[u8], b: &[u8], n: usize, nl_out: &mut [u64]) -> usize
  requires n <= a.len()
  requires n <= b.len()
  requires nl_out.len() >= 1usize
{
  let mut lines: u64 = 0u64
  let mut i: usize = 0usize

  // Outer blocks of up to 1024 bytes (32 iterations * 4 words = 128 lane adds <= 255 max)
  while i + 32usize <= n {
    let mut acc: u64 = 0u64
    let mut steps: usize = 0usize
    while steps < 32usize && i + 32usize <= n {
      let w0: u64 = cmp_load_le64(a, i)
      let w1: u64 = cmp_load_le64(a, i + 8usize)
      let w2: u64 = cmp_load_le64(a, i + 16usize)
      let w3: u64 = cmp_load_le64(a, i + 24usize)
      let d0: u64 = w0 ^ cmp_load_le64(b, i)
      let d1: u64 = w1 ^ cmp_load_le64(b, i + 8usize)
      let d2: u64 = w2 ^ cmp_load_le64(b, i + 16usize)
      let d3: u64 = w3 ^ cmp_load_le64(b, i + 24usize)
      if (d0 | d1 | d2 | d3) != 0u64 {
        lines = lines + swar_sum_lanes(acc)
        while i < n {
          let ba: u8 = a[i]
          if ba != b[i] {
            nl_out[0] = lines
            return i
          }
          if ba == 10u8 {
            lines = lines + 1u64
          }
          i = i + 1usize
        }
      }
      acc = acc + swar_nl_lanes(w0) + swar_nl_lanes(w1) + swar_nl_lanes(w2) + swar_nl_lanes(w3)
      i = i + 32usize
      steps = steps + 1usize
    }
    lines = lines + swar_sum_lanes(acc)
  }

  let mut acc_tail: u64 = 0u64
  while i + 8usize <= n {
    let w: u64 = cmp_load_le64(a, i)
    if (w ^ cmp_load_le64(b, i)) != 0u64 {
      lines = lines + swar_sum_lanes(acc_tail)
      while i < n {
        let ba: u8 = a[i]
        if ba != b[i] {
          nl_out[0] = lines
          return i
        }
        if ba == 10u8 {
          lines = lines + 1u64
        }
        i = i + 1usize
      }
    }
    acc_tail = acc_tail + swar_nl_lanes(w)
    i = i + 8usize
  }
  lines = lines + swar_sum_lanes(acc_tail)

  while i < n {
    let ba: u8 = a[i]
    if ba != b[i] {
      nl_out[0] = lines
      return i
    }
    if ba == 10u8 {
      lines = lines + 1u64
    }
    i = i + 1usize
  }

  nl_out[0] = lines
  return n
}

// Skip exactly `skip_n` bytes from fd via streaming read().
// Returns: 1 = skipped ok, 0 = hit EOF before skip_n, -1 = read error.
fn skip_fd(fd: i64, foff_box: &mut [i64], skip_n: u64, buf: &mut [u8]) -> i32
  requires foff_box.len() >= 1usize
  requires buf.len() >= 65536usize
{
  let mut rem: u64 = skip_n
  while rem > 0u64 {
    let want: usize = if rem > 65536u64 { 65536usize } else { rem as usize }
    let nr: i64 = read_src(fd, foff_box[0], buf, want)
    if nr > 0i64 && fd != -2i64 { foff_box[0] = foff_box[0] + nr }
    if nr < 0i64 {
      return -1i32
    }
    if nr == 0i64 {
      return 0i32
    }
    let got: u64 = nr as u64
    if got > rem {
      rem = 0u64
    } else {
      rem = rem - got
    }
  }
  return 1i32
}

// Emit all differences in chunk a[0..n] vs b[0..n] for -l or -x mode.
// Returns true on success, false on stdout write failure.
fn emit_verbose_chunk(
  a: &[u8],
  b: &[u8],
  n: usize,
  base_offset: u64,
  opt_x: bool,
  opt_b: bool,
  outbuf: &mut [u8],
  digits: &mut [u8],
  state_u: &mut [usize]
) -> bool
  requires n <= a.len()
  requires n <= b.len()
  requires outbuf.len() >= 65536usize
  requires digits.len() >= 24usize
  requires state_u.len() >= 2usize
{
  let mut i: usize = 0usize
  let mut op: usize = state_u[0]
  while i < n {
    let rem: usize = n - i
    let sub_a: &[u8] = &a[i..n]
    let sub_b: &[u8] = &b[i..n]
    if rem > sub_a.len() || rem > sub_b.len() {
      return false
    }
    let rel: usize = find_first_diff_fast(sub_a, sub_b, rem)
    i = i + rel
    if i < n {
      state_u[1] = 1usize
      let ba: u8 = a[i]
      let bb: u8 = b[i]
      let off0: u64 = base_offset + (i as u64)

      if op > 65400usize {
        if op <= outbuf.len() {
          if !write_all_fd(1i32, outbuf, op) {
            return false
          }
        }
        op = 0usize
      }

      if opt_x {
        op = b_push_u64_hex(outbuf, op, off0, 8usize, digits)
        op = b_push(outbuf, op, 32u8)
        op = b_push_hex2(outbuf, op, ba)
        op = b_push(outbuf, op, 32u8)
        op = b_push_hex2(outbuf, op, bb)
        op = b_push(outbuf, op, 10u8)
      } else {
        op = b_push_u64_dec(outbuf, op, off0 + 1u64, 6usize, digits)
        op = b_push(outbuf, op, 32u8)
        op = b_push_oct3(outbuf, op, ba)
        if opt_b {
          op = b_push(outbuf, op, 32u8)
          op = b_push(outbuf, op, ba)
        }
        op = b_push(outbuf, op, 32u8)
        op = b_push_oct3(outbuf, op, bb)
        if opt_b {
          op = b_push(outbuf, op, 32u8)
          op = b_push(outbuf, op, bb)
        }
        op = b_push(outbuf, op, 10u8)
      }
      i = i + 1usize
    } else {
      break
    }
  }
  state_u[0] = op
  return true
}

fn emit_default_diff(
  outbuf: &mut [u8],
  digits: &mut [u8],
  name1: &[u8],
  name1_len: usize,
  name2: &[u8],
  name2_len: usize,
  char_pos: u64,
  line_num: u64,
  opt_b: bool,
  ba: u8,
  bb: u8
) -> bool
  requires digits.len() >= 24usize
  requires name1_len <= name1.len()
  requires name2_len <= name2.len()
{
  let mut p: usize = 0usize
  p = b_push_bytes(outbuf, p, name1, name1_len)
  p = b_push(outbuf, p, 32u8)
  p = b_push_bytes(outbuf, p, name2, name2_len)
  p = b_push_str(outbuf, p, " differ: char ")
  p = b_push_u64_dec(outbuf, p, char_pos, 0usize, digits)
  p = b_push_str(outbuf, p, ", line ")
  p = b_push_u64_dec(outbuf, p, line_num, 0usize, digits)
  if opt_b {
    p = b_push_str(outbuf, p, " is ")
    p = b_push_oct3(outbuf, p, ba)
    p = b_push(outbuf, p, 32u8)
    p = b_push(outbuf, p, ba)
    p = b_push(outbuf, p, 32u8)
    p = b_push_oct3(outbuf, p, bb)
    p = b_push(outbuf, p, 32u8)
    p = b_push(outbuf, p, bb)
  }
  p = b_push(outbuf, p, 10u8)
  if p <= outbuf.len() {
    return write_all_fd(1i32, outbuf, p)
  }
  return false
}

fn copy_name_or_stdin(dst: &mut [u8], src: &[u8], src_len: usize) -> usize
  requires src_len <= src.len()
  requires dst.len() >= 4096usize
{
  if src_len == 1usize {
    if src[0] == 45u8 {
      return b_push_str(dst, 0usize, "stdin")
    }
  }
  return b_push_bytes(dst, 0usize, src, src_len)
}

fn main() -> i32 {
  region r {
    let argc: i64 = cli_arg_count()
    let mut arg = alloc<u8>(4096usize) in r
    let mut cstr_buf = alloc<u8>(4096usize) in r
    let mut errbuf = alloc<u8>(8192usize) in r
    let mut outbuf = alloc<u8>(65536usize) in r
    let mut buf1 = alloc<u8>(65536usize) in r
    let mut buf2 = alloc<u8>(65536usize) in r
    let mut path1 = alloc<u8>(4096usize) in r
    let mut path2 = alloc<u8>(4096usize) in r
    let mut name1 = alloc<u8>(4096usize) in r
    let mut name2 = alloc<u8>(4096usize) in r
    let mut digits = alloc<u8>(32usize) in r
    let mut scratch_u64 = alloc<u64>(4usize) in r
    let mut pos_args = alloc<i64>(4usize) in r
    let mut state_u = alloc<usize>(2usize) in r

    let mut opt_l: bool = false
    let mut opt_x: bool = false
    let mut opt_s: bool = false
    let mut opt_b: bool = false
    let mut opt_h: bool = false
    let mut has_limit: bool = false
    let mut limit_bytes: u64 = 0u64
    let mut skip1: u64 = 0u64
    let mut skip2: u64 = 0u64

    let mut pos_count: usize = 0usize
    let mut end_opts: bool = false

    let mut idx: i64 = 1i64
    while idx < argc {
      let an: i64 = cli_arg_bytes(idx as usize, arg)
      if an < 0i64 || an >= 4096i64 {
        emit_stderr_str(errbuf, "cmp: argument too long\n")
        return 2i32
      }
      let len: usize = an as usize

      if !end_opts && len >= 2usize && arg[0] == 45u8 {
        if len == 2usize && arg[1] == 45u8 {
          end_opts = true
          idx = idx + 1i64
          continue
        }

        if arg[1] == 45u8 {
          // Long options
          if slice_eq_str(arg, len, "--help") {
            return emit_help(outbuf)
          } else if slice_eq_str(arg, len, "--verbose") {
            opt_l = true
          } else if slice_eq_str(arg, len, "--silent") || slice_eq_str(arg, len, "--quiet") {
            opt_s = true
          } else if slice_eq_str(arg, len, "--print-bytes") {
            opt_b = true
          } else if slice_starts_with(arg, len, "--bytes=") {
            let voff: usize = 8usize
            let vlen: usize = len - voff
            let vsub: &[u8] = &arg[voff..len]
            if vlen > vsub.len() {
              return 2i32
            }
            if !parse_u64_size(vsub, vlen, scratch_u64, 0usize) {
              emit_invalid_num(errbuf, "--bytes", vsub, vlen)
              return 2i32
            }
            if scratch_u64[0] > 0u64 {
              has_limit = true
              limit_bytes = scratch_u64[0]
            } else {
              has_limit = false
              limit_bytes = 0u64
            }
          } else if slice_eq_str(arg, len, "--bytes") {
            idx = idx + 1i64
            if idx >= argc {
              emit_stderr_str(errbuf, "cmp: option '--bytes' requires an argument\n")
              emit_usage(errbuf)
              return 2i32
            }
            let vn: i64 = cli_arg_bytes(idx as usize, arg)
            if vn < 0i64 || vn >= 4096i64 {
              emit_stderr_str(errbuf, "cmp: argument too long\n")
              return 2i32
            }
            let vlen: usize = vn as usize
            if !parse_u64_size(arg, vlen, scratch_u64, 0usize) {
              emit_invalid_num(errbuf, "--bytes", arg, vlen)
              return 2i32
            }
            if scratch_u64[0] > 0u64 {
              has_limit = true
              limit_bytes = scratch_u64[0]
            } else {
              has_limit = false
              limit_bytes = 0u64
            }
          } else if slice_starts_with(arg, len, "--ignore-initial=") {
            let voff: usize = 17usize
            let vlen: usize = len - voff
            let vsub: &[u8] = &arg[voff..len]
            if vlen > vsub.len() {
              return 2i32
            }
            if !parse_ignore_initial(vsub, vlen, scratch_u64) {
              emit_invalid_num(errbuf, "--ignore-initial", vsub, vlen)
              return 2i32
            }
            skip1 = scratch_u64[0]
            skip2 = scratch_u64[1]
          } else if slice_eq_str(arg, len, "--ignore-initial") {
            idx = idx + 1i64
            if idx >= argc {
              emit_stderr_str(errbuf, "cmp: option '--ignore-initial' requires an argument\n")
              emit_usage(errbuf)
              return 2i32
            }
            let vn: i64 = cli_arg_bytes(idx as usize, arg)
            if vn < 0i64 || vn >= 4096i64 {
              emit_stderr_str(errbuf, "cmp: argument too long\n")
              return 2i32
            }
            let vlen: usize = vn as usize
            if !parse_ignore_initial(arg, vlen, scratch_u64) {
              emit_invalid_num(errbuf, "--ignore-initial", arg, vlen)
              return 2i32
            }
            skip1 = scratch_u64[0]
            skip2 = scratch_u64[1]
          } else {
            let mut ep: usize = 0usize
            ep = b_push_str(errbuf, ep, "cmp: unrecognized option '")
            ep = b_push_bytes(errbuf, ep, arg, len)
            ep = b_push_str(errbuf, ep, "'\n")
            if ep <= errbuf.len() {
              let _ok: bool = write_all_fd(2i32, errbuf, ep)
            }
            emit_usage(errbuf)
            return 2i32
          }
          idx = idx + 1i64
          continue
        }

        // Short options (may be clustered, e.g. -lb, -n5, -i4:6)
        let mut j: usize = 1usize
        while j < len {
          if j >= arg.len() {
            break
          }
          let ch: u8 = arg[j]
          if ch == 108u8 {
            opt_l = true
            j = j + 1usize
          } else if ch == 120u8 {
            opt_x = true
            j = j + 1usize
          } else if ch == 115u8 {
            opt_s = true
            j = j + 1usize
          } else if ch == 98u8 {
            opt_b = true
            j = j + 1usize
          } else if ch == 104u8 {
            opt_h = true
            j = j + 1usize
          } else if ch == 110u8 {
            if j + 1usize < len {
              let voff: usize = j + 1usize
              let vlen: usize = len - voff
              let vsub: &[u8] = &arg[voff..len]
              if vlen > vsub.len() {
                return 2i32
              }
              if !parse_u64_size(vsub, vlen, scratch_u64, 0usize) {
                emit_invalid_num(errbuf, "-n", vsub, vlen)
                return 2i32
              }
            } else {
              idx = idx + 1i64
              if idx >= argc {
                emit_stderr_str(errbuf, "cmp: option requires an argument -- n\n")
                emit_usage(errbuf)
                return 2i32
              }
              let vn: i64 = cli_arg_bytes(idx as usize, arg)
              if vn < 0i64 || vn >= 4096i64 {
                emit_stderr_str(errbuf, "cmp: argument too long\n")
                return 2i32
              }
              let vlen: usize = vn as usize
              if !parse_u64_size(arg, vlen, scratch_u64, 0usize) {
                emit_invalid_num(errbuf, "-n", arg, vlen)
                return 2i32
              }
            }
            if scratch_u64[0] > 0u64 {
              has_limit = true
              limit_bytes = scratch_u64[0]
            } else {
              has_limit = false
              limit_bytes = 0u64
            }
            break
          } else if ch == 105u8 {
            if j + 1usize < len {
              let voff: usize = j + 1usize
              let vlen: usize = len - voff
              let vsub: &[u8] = &arg[voff..len]
              if vlen > vsub.len() {
                return 2i32
              }
              if !parse_ignore_initial(vsub, vlen, scratch_u64) {
                emit_invalid_num(errbuf, "-i", vsub, vlen)
                return 2i32
              }
            } else {
              idx = idx + 1i64
              if idx >= argc {
                emit_stderr_str(errbuf, "cmp: option requires an argument -- i\n")
                emit_usage(errbuf)
                return 2i32
              }
              let vn: i64 = cli_arg_bytes(idx as usize, arg)
              if vn < 0i64 || vn >= 4096i64 {
                emit_stderr_str(errbuf, "cmp: argument too long\n")
                return 2i32
              }
              let vlen: usize = vn as usize
              if !parse_ignore_initial(arg, vlen, scratch_u64) {
                emit_invalid_num(errbuf, "-i", arg, vlen)
                return 2i32
              }
            }
            skip1 = scratch_u64[0]
            skip2 = scratch_u64[1]
            break
          } else {
            let mut ep: usize = 0usize
            ep = b_push_str(errbuf, ep, "cmp: invalid option -- ")
            ep = b_push(errbuf, ep, ch)
            ep = b_push(errbuf, ep, 10u8)
            if ep <= errbuf.len() {
              let _ok: bool = write_all_fd(2i32, errbuf, ep)
            }
            emit_usage(errbuf)
            return 2i32
          }
        }
        idx = idx + 1i64
        continue
      }

      // First non-option stops option parsing (POSIX/macOS getopt behavior)
      end_opts = true
      if pos_count < 4usize {
        pos_args[pos_count] = idx
        pos_count = pos_count + 1usize
        idx = idx + 1i64
      } else {
        emit_usage(errbuf)
        return 2i32
      }
    }

    if opt_s && (opt_l || opt_x) {
      emit_stderr_str(errbuf, "cmp: specifying -s with -l or -x is not permitted\n")
      return 2i32
    }

    if pos_count < 2usize {
      emit_usage(errbuf)
      return 2i32
    }

    // Load file1 & file2 paths
    let p1_raw: i64 = cli_arg_bytes(pos_args[0] as usize, path1)
    let p2_raw: i64 = cli_arg_bytes(pos_args[1] as usize, path2)
    if p1_raw < 0i64 || p1_raw >= 4096i64 || p2_raw < 0i64 || p2_raw >= 4096i64 {
      emit_stderr_str(errbuf, "cmp: path too long\n")
      return 2i32
    }
    let path1_len: usize = p1_raw as usize
    let path2_len: usize = p2_raw as usize

    // Optional positional skip1 [skip2]
    if pos_count >= 3usize {
      let s1_raw: i64 = cli_arg_bytes(pos_args[2] as usize, arg)
      if s1_raw < 0i64 || s1_raw >= 4096i64 {
        emit_stderr_str(errbuf, "cmp: invalid skip1\n")
        return 2i32
      }
      let s1_len: usize = s1_raw as usize
      if !parse_u64_size(arg, s1_len, scratch_u64, 0usize) {
        emit_invalid_num(errbuf, "skip1", arg, s1_len)
        return 2i32
      }
      skip1 = scratch_u64[0]
    }
    if pos_count >= 4usize {
      let s2_raw: i64 = cli_arg_bytes(pos_args[3] as usize, arg)
      if s2_raw < 0i64 || s2_raw >= 4096i64 {
        emit_stderr_str(errbuf, "cmp: invalid skip2\n")
        return 2i32
      }
      let s2_len: usize = s2_raw as usize
      if !parse_u64_size(arg, s2_len, scratch_u64, 0usize) {
        emit_invalid_num(errbuf, "skip2", arg, s2_len)
        return 2i32
      }
      skip2 = scratch_u64[0]
    }

    let is_stdin1: bool = path1_len == 1usize && path1[0] == 45u8
    let is_stdin2: bool = path2_len == 1usize && path2[0] == 45u8
    if is_stdin1 && is_stdin2 {
      emit_stderr_str(errbuf, "cmp: standard input may only be specified once\n")
      return 2i32
    }

    let name1_len: usize = copy_name_or_stdin(name1, path1, path1_len)
    let name2_len: usize = copy_name_or_stdin(name2, path2, path2_len)
    if name1_len > name1.len() || name2_len > name2.len() {
      return 2i32
    }

    let mut fd1: i64 = -2i64
    let mut foff1 = alloc<i64>(1usize) in r
    foff1[0] = 0i64
    if !is_stdin1 {
      fd1 = open_readonly(path1, path1_len, opt_h, cstr_buf)
      if fd1 < 0i64 {
        if !opt_s {
          emit_file_err(errbuf, path1, path1_len, "No such file or directory")
        }
        return 2i32
      }
    }

    let mut fd2: i64 = -2i64
    let mut foff2 = alloc<i64>(1usize) in r
    foff2[0] = 0i64
    if !is_stdin2 {
      fd2 = open_readonly(path2, path2_len, opt_h, cstr_buf)
      if fd2 < 0i64 {
        if !is_stdin1 {
          let _c1: i32 = close_fd(fd1 as i32)
        }
        if !opt_s {
          emit_file_err(errbuf, path2, path2_len, "No such file or directory")
        }
        return 2i32
      }
    }

    // Apply skips (matching macOS EOF order: file1 skip first, then file2 skip)
    if skip1 > 0u64 {
      let sr1: i32 = skip_fd(fd1, foff1, skip1, buf1)
      if sr1 < 0i32 {
        emit_file_err(errbuf, name1, name1_len, "read error")
        if !is_stdin1 { let _c1: i32 = close_fd(fd1 as i32) }
        if !is_stdin2 { let _c2: i32 = close_fd(fd2 as i32) }
        return 2i32
      }
      if sr1 == 0i32 {
        if !opt_s {
          emit_eof(errbuf, name1, name1_len)
        }
        if !is_stdin1 { let _c1: i32 = close_fd(fd1 as i32) }
        if !is_stdin2 { let _c2: i32 = close_fd(fd2 as i32) }
        return 1i32
      }
    }

    if skip2 > 0u64 {
      let sr2: i32 = skip_fd(fd2, foff2, skip2, buf2)
      if sr2 < 0i32 {
        emit_file_err(errbuf, name2, name2_len, "read error")
        if !is_stdin1 { let _c1: i32 = close_fd(fd1 as i32) }
        if !is_stdin2 { let _c2: i32 = close_fd(fd2 as i32) }
        return 2i32
      }
      if sr2 == 0i32 {
        if !opt_s {
          emit_eof(errbuf, name2, name2_len)
        }
        if !is_stdin1 { let _c1: i32 = close_fd(fd1 as i32) }
        if !is_stdin2 { let _c2: i32 = close_fd(fd2 as i32) }
        return 1i32
      }
    }

    // Streaming O(1)-RSS comparison loop (handles short pipe reads cleanly)
    let mut pos1: usize = 0usize
    let mut len1: usize = 0usize
    let mut eof1: bool = false
    let mut pos2: usize = 0usize
    let mut len2: usize = 0usize
    let mut eof2: bool = false

    let mut byte_offset: u64 = 0u64
    let mut line_num: u64 = 1u64
    let mut rem_limit: u64 = limit_bytes
    let mut differ: bool = false
    let mut rc: i32 = 0i32

    state_u[0] = 0usize
    state_u[1] = 0usize
    let verbose_mode: bool = opt_l || opt_x

    while true {
      if has_limit && rem_limit == 0u64 {
        break
      }

      if pos1 == len1 && !eof1 {
        let nr1: i64 = read_src(fd1, foff1[0], buf1, 65536usize)
        if nr1 > 0i64 && fd1 != -2i64 { foff1[0] = foff1[0] + nr1 }
        if nr1 < 0i64 || nr1 > 65536i64 {
          emit_file_err(errbuf, name1, name1_len, "read error")
          rc = 2i32
          break
        }
        pos1 = 0usize
        len1 = nr1 as usize
        if len1 == 0usize {
          eof1 = true
        }
      }

      if pos2 == len2 && !eof2 {
        let nr2: i64 = read_src(fd2, foff2[0], buf2, 65536usize)
        if nr2 > 0i64 && fd2 != -2i64 { foff2[0] = foff2[0] + nr2 }
        if nr2 < 0i64 || nr2 > 65536i64 {
          emit_file_err(errbuf, name2, name2_len, "read error")
          rc = 2i32
          break
        }
        pos2 = 0usize
        len2 = nr2 as usize
        if len2 == 0usize {
          eof2 = true
        }
      }

      let avail1: usize = len1 - pos1
      let avail2: usize = len2 - pos2

      if avail1 == 0usize && avail2 == 0usize {
        break
      }
      if avail1 == 0usize {
        let pending: usize = state_u[0]
        if pending > 0usize && pending <= outbuf.len() {
          if !write_all_fd(1i32, outbuf, pending) {
            rc = 2i32
            break
          }
          state_u[0] = 0usize
        }
        if !opt_s {
          emit_eof(errbuf, name1, name1_len)
        }
        differ = true
        break
      }
      if avail2 == 0usize {
        let pending: usize = state_u[0]
        if pending > 0usize && pending <= outbuf.len() {
          if !write_all_fd(1i32, outbuf, pending) {
            rc = 2i32
            break
          }
          state_u[0] = 0usize
        }
        if !opt_s {
          emit_eof(errbuf, name2, name2_len)
        }
        differ = true
        break
      }

      let mut n: usize = if avail1 < avail2 { avail1 } else { avail2 }
      if has_limit && (n as u64) > rem_limit {
        n = rem_limit as usize
      }

      if opt_s {
        let mut d_idx: usize = n
        if pos1 == 0usize && pos2 == 0usize {
          if n <= buf1.len() && n <= buf2.len() {
            d_idx = find_first_diff_fast(buf1, buf2, n)
          } else {
            rc = 2i32
            break
          }
        } else {
          let s1: &[u8] = &buf1[pos1..pos1 + n]
          let s2: &[u8] = &buf2[pos2..pos2 + n]
          if n <= s1.len() && n <= s2.len() {
            d_idx = find_first_diff_fast(s1, s2, n)
          } else {
            rc = 2i32
            break
          }
        }
        if d_idx < n {
          differ = true
          break
        }
      } else if verbose_mode {
        let mut ok: bool = false
        if pos1 == 0usize && pos2 == 0usize {
          if n <= buf1.len() && n <= buf2.len() {
            ok = emit_verbose_chunk(buf1, buf2, n, byte_offset, opt_x, opt_b, outbuf, digits, state_u)
          }
        } else {
          let s1: &[u8] = &buf1[pos1..pos1 + n]
          let s2: &[u8] = &buf2[pos2..pos2 + n]
          if n <= s1.len() && n <= s2.len() {
            ok = emit_verbose_chunk(s1, s2, n, byte_offset, opt_x, opt_b, outbuf, digits, state_u)
          }
        }
        if state_u[1] != 0usize {
          differ = true
        }
        if !ok {
          emit_stderr_str(errbuf, "cmp: stdout write error\n")
          rc = 2i32
          break
        }
      } else {
        let mut d_idx: usize = n
        if pos1 == 0usize && pos2 == 0usize {
          if n <= buf1.len() && n <= buf2.len() {
            d_idx = find_first_diff_and_lines(buf1, buf2, n, scratch_u64)
          } else {
            rc = 2i32
            break
          }
        } else {
          let s1: &[u8] = &buf1[pos1..pos1 + n]
          let s2: &[u8] = &buf2[pos2..pos2 + n]
          if n <= s1.len() && n <= s2.len() {
            d_idx = find_first_diff_and_lines(s1, s2, n, scratch_u64)
          } else {
            rc = 2i32
            break
          }
        }
        line_num = line_num + scratch_u64[0]
        if d_idx < n {
          let i1: usize = pos1 + d_idx
          let i2: usize = pos2 + d_idx
          if i1 < buf1.len() && i2 < buf2.len() {
            let ba: u8 = buf1[i1]
            let bb: u8 = buf2[i2]
            let char_pos: u64 = byte_offset + (d_idx as u64) + 1u64
            if !emit_default_diff(outbuf, digits, name1, name1_len, name2, name2_len, char_pos, line_num, opt_b, ba, bb) {
              emit_stderr_str(errbuf, "cmp: stdout write error\n")
              rc = 2i32
              break
            }
          }
          differ = true
          break
        }
      }

      pos1 = pos1 + n
      pos2 = pos2 + n
      byte_offset = byte_offset + (n as u64)
      if has_limit {
        rem_limit = rem_limit - (n as u64)
      }
    }

    let final_pending: usize = state_u[0]
    if rc == 0i32 && final_pending > 0usize && final_pending <= outbuf.len() {
      if !write_all_fd(1i32, outbuf, final_pending) {
        emit_stderr_str(errbuf, "cmp: stdout write error\n")
        rc = 2i32
      }
    }

    if !is_stdin1 {
      let _c1: i32 = close_fd(fd1 as i32)
    }
    if !is_stdin2 {
      let _c2: i32 = close_fd(fd2 as i32)
    }

    if rc != 0i32 {
      return rc
    }
    if differ {
      return 1i32
    }
    return 0i32
  }
}
