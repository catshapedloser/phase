// phase_xxd.ph - Pure safe Phase replacement for xxd
// Zero external dependencies, zero raw pointer derefs, pure ASCII.
//
// Usage:
//   phase_xxd [options] [infile [outfile]]
//   phase_xxd -r [-s [-]offset] [-c cols] [-p|-ps] [infile [outfile]]
//
// Options:
//   -a          Toggle autoskip (replace consecutive all-zero lines with '*')
//   -C          Capitalize variable names in C include output (-i)
//   -c cols     Format <cols> octets per line (default 16, -i: 12, -p: 30; 0=default/unwrapped)
//   -d          Show offset in decimal instead of hex
//   -g bytes    Octets per group in normal output (default 2, 0=none)
//   -h, --help  Print usage summary and exit 0
//   -i          Output in C include file style
//   -l len      Stop after <len> octets
//   -n name     Set variable name for C include output (-i)
//   -o off      Add <off> to displayed file position
//   -p, -ps     Plain continuous hex dump (no offset or ASCII gutter)
//   -r          Reverse operation: convert hex dump back to binary (fail-closed on bad hex)
//   -R when     Colorize mode: 'never', 'auto', or 'always' (honors NO_COLOR)
//   -s seek     Start at [+][-]seek bytes offset (dec, 0x hex, 0 octal)
//   -u          Use uppercase hex letters (and 0X in -i mode)
//   -v          Show version and exit 0
//   --          End of options

use std::env::{env_is_nonempty}
use std::fs::{open_ro, creat_file, lseek_fd, read_fd_range, write_fd_range, close_fd, seek_set, seek_end}

// ---------- Low-Level POSIX Helpers ----------

fn write_all_fd(fd: i32, buf: &[u8], len: usize) -> i32 {
  if len == 0usize || len > buf.len() {
    if len == 0usize { return 0i32 }
    return -1i32
  }
  let mut off: usize = 0usize
  while off < len {
    let rem: usize = len - off
    let w: i64 = write_fd_range(fd, &buf[off..len], rem)
    if w <= 0i64 {
      return -1i32
    }
    off = off + (w as usize)
  }
  return 0i32
}

fn write_str_fd(fd: i32, s: str) -> i32 {
  let n: usize = s.len()
  if n == 0usize { return 0i32 }
  region r {
    let mut b = alloc<u8>(n) in r
    let mut i: usize = 0usize
    while i < n {
      b[i] = str_byte(s, i)
      i = i + 1usize
    }
    return write_all_fd(fd, b, n)
  }
}

fn eprint(msg: str) -> i32 {
  let _a: i32 = write_str_fd(2i32, "phase_xxd: ")
  let _b: i32 = write_str_fd(2i32, msg)
  let _c: i32 = write_str_fd(2i32, "\n")
  return 1i32
}

fn eprint_arg(prefix: str, arg: &[u8], arg_len: usize) -> i32 {
  let _a: i32 = write_str_fd(2i32, "phase_xxd: ")
  let _b: i32 = write_str_fd(2i32, prefix)
  let _c: i32 = write_all_fd(2i32, arg, arg_len)
  let _d: i32 = write_str_fd(2i32, "\n")
  return 1i32
}

fn open_path_ro(path: &[u8], path_len: usize) -> i32 {
  if path_len == 0usize || path_len >= 4096usize || path_len > path.len() {
    return -1i32
  }
  let mut i: usize = 0usize
  while i < path_len {
    if path[i] == 0u8 { return -1i32 }
    i = i + 1usize
  }
  return open_ro(&path[0usize..path_len])
}

fn open_path_wo(path: &[u8], path_len: usize) -> i32 {
  if path_len == 0usize || path_len >= 4096usize || path_len > path.len() {
    return -1i32
  }
  let mut i: usize = 0usize
  while i < path_len {
    if path[i] == 0u8 { return -1i32 }
    i = i + 1usize
  }
  return creat_file(&path[0usize..path_len], 420i32)
}

fn no_color_env() -> bool {
  return env_is_nonempty("NO_COLOR")
}

// ---------- Byte & Number Helpers ----------

fn eq_buf_str(buf: &[u8], len: usize, s: str) -> bool {
  let sl: usize = s.len()
  if len != sl || len > buf.len() { return false }
  let mut i: usize = 0usize
  while i < len {
    if buf[i] != str_byte(s, i) { return false }
    i = i + 1usize
  }
  return true
}

fn copy_buf(dst: &mut [u8], src: &[u8], len: usize) -> usize {
  let lim: usize = if len <= dst.len() && len <= src.len() {
    len
  } else {
    if dst.len() <= src.len() { dst.len() } else { src.len() }
  }
  let mut i: usize = 0usize
  while i < lim {
    dst[i] = src[i]
    i = i + 1usize
  }
  return lim
}

fn is_ws(b: u8) -> bool {
  return b == 32u8 || b == 9u8 || b == 10u8 || b == 13u8
}

fn is_digit(b: u8) -> bool {
  return b >= 48u8 && b <= 57u8
}

fn is_alnum_or_us(b: u8) -> bool {
  return (b >= 48u8 && b <= 57u8) || (b >= 65u8 && b <= 90u8) || (b >= 97u8 && b <= 122u8) || b == 95u8
}

fn to_upper_ascii(b: u8) -> u8 {
  if b >= 97u8 && b <= 122u8 {
    return b - 32u8
  }
  return b
}

#inline
fn hex_val(b: u8) -> i32 {
  if b >= 48u8 && b <= 57u8 { return (b - 48u8) as i32 }
  if b >= 97u8 && b <= 102u8 { return (b - 87u8) as i32 }
  if b >= 65u8 && b <= 70u8 { return (b - 55u8) as i32 }
  return -1i32
}

// Parse non-negative integer (decimal, 0x hex, 0 octal) from buf[start..len]
// Returns -1 on error.
fn parse_u64_num(buf: &[u8], start: usize, len: usize, out_val: &mut [u64]) -> i32
  requires(out_val.len() >= 1usize)
{
  if start >= len || len > buf.len() { return -1i32 }
  let mut i: usize = start
  let mut base: u64 = 10u64
  if buf[i] == 48u8 && i + 1usize < len {
    let nxt: u8 = buf[i + 1usize]
    if nxt == 120u8 || nxt == 88u8 {
      base = 16u64
      i = i + 2usize
      if i >= len { return -1i32 }
    } else if nxt >= 48u8 && nxt <= 55u8 {
      base = 8u64
      i = i + 1usize
    } else if nxt >= 56u8 && nxt <= 57u8 {
      return -1i32
    }
  }
  let mut acc: u64 = 0u64
  let max_safe: u64 = 9223372036854775807u64
  while i < len {
    let b: u8 = buf[i]
    let d: i32 = if base == 16u64 {
      hex_val(b)
    } else if base == 8u64 {
      if b >= 48u8 && b <= 55u8 { (b - 48u8) as i32 } else { -1i32 }
    } else {
      if b >= 48u8 && b <= 57u8 { (b - 48u8) as i32 } else { -1i32 }
    }
    if d < 0i32 { return -1i32 }
    let du: u64 = d as u64
    if acc > (max_safe - du) / base { return -1i32 }
    acc = acc * base + du
    i = i + 1usize
  }
  out_val[0] = acc
  return 0i32
}

// Parse signed integer (optional + or -, decimal/0x/0) into out_val[0] and rel_flag[0] (0=abs, 1=plus, 2=minus)
fn parse_seek_arg(buf: &[u8], len: usize, out_val: &mut [i64], rel_flag: &mut [i32]) -> i32
  requires(out_val.len() >= 1usize)
  requires(rel_flag.len() >= 1usize)
{
  if len == 0usize || len > buf.len() { return -1i32 }
  let mut start: usize = 0usize
  let mut mode: i32 = 0i32
  let mut neg: bool = false
  if buf[0] == 43u8 {
    mode = 1i32
    start = 1usize
    if start < len && buf[start] == 45u8 {
      neg = true
      start = start + 1usize
    }
  } else if buf[0] == 45u8 {
    mode = 2i32
    neg = true
    start = 1usize
  }
  region sr {
    let mut tmp = alloc<u64>(1usize) in sr
    tmp[0] = 0u64
    if parse_u64_num(buf, start, len, tmp) != 0i32 {
      return -1i32
    }
    let v: i64 = tmp[0] as i64
    out_val[0] = if neg { 0i64 - v } else { v }
    rel_flag[0] = mode
    return 0i32
  }
}

// ---------- Formatting Helpers ----------

fn init_luts(hex_lut: &mut [u8], ascii_lut: &mut [u8], uppercase: bool)
  requires(hex_lut.len() >= 512usize)
  requires(ascii_lut.len() >= 256usize)
{
  let digits: str = if uppercase { "0123456789ABCDEF" } else { "0123456789abcdef" }
  let mut b: usize = 0usize
  while b < 256usize {
    let hi: usize = (b >> 4usize) & 15usize
    let lo: usize = b & 15usize
    let idx: usize = b * 2usize
    if idx + 1usize < hex_lut.len() {
      hex_lut[idx] = str_byte(digits, hi)
      hex_lut[idx + 1usize] = str_byte(digits, lo)
    }
    if b >= 32usize && b <= 126usize {
      ascii_lut[b] = b as u8
    } else {
      ascii_lut[b] = 46u8
    }
    b = b + 1usize
  }
}

fn push_byte(out: &mut [u8], pos: usize, b: u8) -> usize {
  if pos < out.len() {
    out[pos] = b
    return pos + 1usize
  }
  return pos
}

fn push_str(out: &mut [u8], pos: usize, s: str) -> usize {
  let n: usize = s.len()
  let mut p: usize = pos
  let olen: usize = out.len()
  let mut i: usize = 0usize
  while i < n && p < olen {
    out[p] = str_byte(s, i)
    p = p + 1usize
    i = i + 1usize
  }
  return p
}

fn push_u64_dec(out: &mut [u8], pos: usize, val: u64) -> usize {
  if val == 0u64 {
    return push_byte(out, pos, 48u8)
  }
  let mut tmp = [0u8; 24]
  let mut n: usize = 0usize
  let mut v: u64 = val
  while v > 0u64 && n < 24usize {
    tmp[n] = (48u64 + (v % 10u64)) as u8
    v = v / 10u64
    n = n + 1usize
  }
  let mut p: usize = pos
  while n > 0usize && p < out.len() {
    n = n - 1usize
    out[p] = tmp[n]
    p = p + 1usize
  }
  return p
}

#inline
fn write_off_hex8(out: &mut [u8], pos: usize, off: u64, lc_digits: &[u8]) -> usize
  requires(lc_digits.len() >= 16usize)
{
  if pos + 10usize > out.len() { return pos }
  out[pos] = lc_digits[((off >> 28u64) & 15u64) as usize]
  out[pos + 1usize] = lc_digits[((off >> 24u64) & 15u64) as usize]
  out[pos + 2usize] = lc_digits[((off >> 20u64) & 15u64) as usize]
  out[pos + 3usize] = lc_digits[((off >> 16u64) & 15u64) as usize]
  out[pos + 4usize] = lc_digits[((off >> 12u64) & 15u64) as usize]
  out[pos + 5usize] = lc_digits[((off >> 8u64) & 15u64) as usize]
  out[pos + 6usize] = lc_digits[((off >> 4u64) & 15u64) as usize]
  out[pos + 7usize] = lc_digits[(off & 15u64) as usize]
  out[pos + 8usize] = 58u8
  out[pos + 9usize] = 32u8
  return pos + 10usize
}

fn write_off_general(out: &mut [u8], pos: usize, off: u64, decimal_off: bool, lc_digits: &[u8]) -> usize
  requires(lc_digits.len() >= 16usize)
{
  if !decimal_off && off <= 4294967295u64 {
    return write_off_hex8(out, pos, off, lc_digits)
  }
  let mut tmp = [0u8; 24]
  let mut n: usize = 0usize
  let mut v: u64 = off
  if decimal_off {
    if v == 0u64 {
      tmp[0] = 48u8
      n = 1usize
    } else {
      while v > 0u64 && n < 24usize {
        tmp[n] = (48u64 + (v % 10u64)) as u8
        v = v / 10u64
        n = n + 1usize
      }
    }
  } else {
    while v > 0u64 && n < 24usize {
      tmp[n] = lc_digits[(v & 15u64) as usize]
      v = v >> 4u64
      n = n + 1usize
    }
  }
  let mut p: usize = pos
  let mut pad: usize = if n < 8usize { 8usize - n } else { 0usize }
  while pad > 0usize && p < out.len() {
    out[p] = 48u8
    p = p + 1usize
    pad = pad - 1usize
  }
  while n > 0usize && p < out.len() {
    n = n - 1usize
    out[p] = tmp[n]
    p = p + 1usize
  }
  p = push_byte(out, p, 58u8)
  p = push_byte(out, p, 32u8)
  return p
}

// Fast exact canonical 16-byte line (-c 16 -g 2, hex offset <= 0xffffffff)
// Always writes exactly 68 bytes.
#inline
fn emit_canon16_full(
  out: &mut [u8],
  pos: usize,
  off: u64,
  src: &[u8],
  src_off: usize,
  hex_lut: &[u8],
  ascii_lut: &[u8],
  lc_digits: &[u8]
) -> usize
  requires(out.len() >= pos + 68usize)
  requires(src.len() >= src_off + 16usize)
  requires(hex_lut.len() >= 512usize)
  requires(ascii_lut.len() >= 256usize)
  requires(lc_digits.len() >= 16usize)
{
  let mut p: usize = pos
  out[p] = lc_digits[((off >> 28u64) & 15u64) as usize]
  out[p + 1usize] = lc_digits[((off >> 24u64) & 15u64) as usize]
  out[p + 2usize] = lc_digits[((off >> 20u64) & 15u64) as usize]
  out[p + 3usize] = lc_digits[((off >> 16u64) & 15u64) as usize]
  out[p + 4usize] = lc_digits[((off >> 12u64) & 15u64) as usize]
  out[p + 5usize] = lc_digits[((off >> 8u64) & 15u64) as usize]
  out[p + 6usize] = lc_digits[((off >> 4u64) & 15u64) as usize]
  out[p + 7usize] = lc_digits[(off & 15u64) as usize]
  out[p + 8usize] = 58u8
  out[p + 9usize] = 32u8
  p = p + 10usize

  let mut j: usize = 0usize
  while j < 16usize {
    let b0: usize = src[src_off + j] as usize
    let b1: usize = src[src_off + j + 1usize] as usize
    let h0: usize = b0 * 2usize
    let h1: usize = b1 * 2usize
    out[p] = hex_lut[h0]
    out[p + 1usize] = hex_lut[h0 + 1usize]
    out[p + 2usize] = hex_lut[h1]
    out[p + 3usize] = hex_lut[h1 + 1usize]
    out[p + 4usize] = 32u8
    p = p + 5usize
    j = j + 2usize
  }
  out[p] = 32u8
  p = p + 1usize

  let mut k: usize = 0usize
  while k < 16usize {
    let b: usize = src[src_off + k] as usize
    out[p + k] = ascii_lut[b]
    k = k + 1usize
  }
  out[p + 16usize] = 10u8
  return p + 17usize
}

fn emit_canon_line(
  out: &mut [u8],
  pos: usize,
  off: u64,
  line: &[u8],
  line_len: usize,
  cols: usize,
  group: usize,
  decimal_off: bool,
  hex_lut: &[u8],
  ascii_lut: &[u8],
  lc_digits: &[u8]
) -> usize
  requires(hex_lut.len() >= 512usize)
  requires(ascii_lut.len() >= 256usize)
  requires(lc_digits.len() >= 16usize)
{
  let mut p: usize = write_off_general(out, pos, off, decimal_off, lc_digits)
  let eff_cols: usize = if cols == 0usize { line_len } else { cols }
  let g: usize = group
  let mut i: usize = 0usize
  while i < eff_cols {
    if i < line_len && i < line.len() {
      let b: usize = line[i] as usize
      let hi: usize = b * 2usize
      p = push_byte(out, p, hex_lut[hi])
      p = push_byte(out, p, hex_lut[hi + 1usize])
    } else {
      p = push_byte(out, p, 32u8)
      p = push_byte(out, p, 32u8)
    }
    i = i + 1usize
    if g > 0usize && (i % g) == 0usize {
      p = push_byte(out, p, 32u8)
    }
  }
  if g == 0usize || (eff_cols % g) != 0usize {
    p = push_byte(out, p, 32u8)
  }
  p = push_byte(out, p, 32u8)
  let mut k: usize = 0usize
  while k < line_len && k < line.len() {
    let b: usize = line[k] as usize
    p = push_byte(out, p, ascii_lut[b])
    k = k + 1usize
  }
  p = push_byte(out, p, 10u8)
  return p
}

fn line_all_zero(line: &[u8], len: usize) -> bool {
  let mut i: usize = 0usize
  while i < len && i < line.len() {
    if line[i] != 0u8 { return false }
    i = i + 1usize
  }
  return true
}

fn flush_out(out_fd: i32, out: &[u8], pos: usize) -> i32 {
  if pos == 0usize { return 0i32 }
  return write_all_fd(out_fd, out, pos)
}

fn make_c_ident(dst: &mut [u8], src: &[u8], src_len: usize, capitalize: bool) -> usize {
  let lim: usize = if src_len < dst.len() { src_len } else { dst.len() }
  let mut i: usize = 0usize
  while i < lim && i < src.len() {
    let mut b: u8 = src[i]
    if !is_alnum_or_us(b) {
      b = 95u8
    } else if capitalize {
      b = to_upper_ascii(b)
    }
    dst[i] = b
    i = i + 1usize
  }
  return lim
}

fn print_usage() -> i32 {
  let _w: i32 = write_str_fd(1i32,
    "Usage:\n"
  )
  let _w2: i32 = write_str_fd(1i32,
    "       phase_xxd [options] [infile [outfile]]\n"
  )
  let _w3: i32 = write_str_fd(1i32,
    "    or\n"
  )
  let _w4: i32 = write_str_fd(1i32,
    "       phase_xxd -r [-s [-]offset] [-c cols] [-p|-ps] [infile [outfile]]\n"
  )
  let _w5: i32 = write_str_fd(1i32,
    "Options:\n"
  )
  let _w6: i32 = write_str_fd(1i32,
    "    -a          toggle autoskip: a single '*' replaces nul-lines\n"
  )
  let _w7: i32 = write_str_fd(1i32,
    "    -C          capitalize variable names in C include output (-i)\n"
  )
  let _w8: i32 = write_str_fd(1i32,
    "    -c cols     format <cols> octets per line (default 16, -i: 12, -p: 30)\n"
  )
  let _w9: i32 = write_str_fd(1i32,
    "    -d          show offset in decimal instead of hex\n"
  )
  let _w10: i32 = write_str_fd(1i32,
    "    -g bytes    number of octets per group (default 2, 0=none)\n"
  )
  let _w11: i32 = write_str_fd(1i32,
    "    -h          print this summary\n"
  )
  let _w12: i32 = write_str_fd(1i32,
    "    -i          output in C include file style\n"
  )
  let _w13: i32 = write_str_fd(1i32,
    "    -l len      stop after <len> octets\n"
  )
  let _w14: i32 = write_str_fd(1i32,
    "    -n name     set variable name for C include output (-i)\n"
  )
  let _w15: i32 = write_str_fd(1i32,
    "    -o off      add <off> to displayed file position\n"
  )
  let _w16: i32 = write_str_fd(1i32,
    "    -p, -ps     plain continuous hex dump\n"
  )
  let _w17: i32 = write_str_fd(1i32,
    "    -r          reverse operation: convert hex dump into binary\n"
  )
  let _w18: i32 = write_str_fd(1i32,
    "    -R when     colorize mode: 'always', 'auto', or 'never'\n"
  )
  let _w19: i32 = write_str_fd(1i32,
    "    -s seek     start at [+][-]seek bytes offset\n"
  )
  let _w20: i32 = write_str_fd(1i32,
    "    -u          use uppercase hex letters\n"
  )
  let _w21: i32 = write_str_fd(1i32,
    "    -v          show version\n"
  )
  return 0i32
}

// ---------- Reverse Plain Mode (-r -p) ----------

fn run_reverse_plain(in_fd: i32, out_fd: i32, in_buf: &mut [u8], out_buf: &mut [u8]) -> i32 {
  let mut out_pos: usize = 0usize
  let out_cap: usize = out_buf.len()
  let mut have_hi: bool = false
  let mut hi_nib: i32 = 0i32

  loop {
    let nr: i64 = read_fd_range(in_fd, in_buf, in_buf.len())
    if nr < 0i64 {
      return eprint("read error")
    }
    if nr == 0i64 { break }
    let n: usize = nr as usize
    let mut i: usize = 0usize
    while i < n && i < in_buf.len() {
      let b: u8 = in_buf[i]
      i = i + 1usize
      if is_ws(b) {
        continue
      }
      let hv: i32 = hex_val(b)
      if hv < 0i32 {
        return eprint("invalid hex digit in -r -p input")
      }
      if !have_hi {
        hi_nib = hv
        have_hi = true
      } else {
        let byte_val: u8 = ((hi_nib << 4i32) | hv) as u8
        if out_pos >= out_cap {
          if flush_out(out_fd, out_buf, out_pos) != 0i32 {
            return eprint("write error")
          }
          out_pos = 0usize
        }
        out_buf[out_pos] = byte_val
        out_pos = out_pos + 1usize
        have_hi = false
      }
    }
  }
  if have_hi {
    return eprint("odd number of hex digits in -r -p input")
  }
  if out_pos > 0usize {
    if flush_out(out_fd, out_buf, out_pos) != 0i32 {
      return eprint("write error")
    }
  }
  return 0i32
}

// ---------- Reverse Canonical Mode (-r) ----------

fn emit_zero_pad(out_fd: i32, out_buf: &mut [u8], out_pos: &mut [usize], count: u64) -> i32
  requires(out_pos.len() >= 1usize)
{
  let mut rem: u64 = count
  let out_cap: usize = out_buf.len()
  while rem > 0u64 {
    if out_pos[0] >= out_cap {
      if flush_out(out_fd, out_buf, out_pos[0]) != 0i32 {
        return -1i32
      }
      out_pos[0] = 0usize
    }
    let avail: usize = out_cap - out_pos[0]
    let chunk: usize = if rem < (avail as u64) { rem as usize } else { avail }
    let mut k: usize = 0usize
    let base: usize = out_pos[0]
    while k < chunk && base + k < out_cap {
      out_buf[base + k] = 0u8
      k = k + 1usize
    }
    out_pos[0] = base + chunk
    rem = rem - (chunk as u64)
  }
  return 0i32
}

fn process_rev_line(
  line: &[u8],
  line_len: usize,
  out_fd: i32,
  out_buf: &mut [u8],
  out_pos: &mut [usize],
  cur_off: &mut [u64],
  seek_off: i64,
  cols_limit: usize
) -> i32
  requires(out_pos.len() >= 1usize)
  requires(cur_off.len() >= 1usize)
{
  // Trim leading spaces/tabs
  let mut i: usize = 0usize
  while i < line_len && i < line.len() && (line[i] == 32u8 || line[i] == 9u8) {
    i = i + 1usize
  }
  if i >= line_len || (i < line.len() && line[i] == 13u8) {
    return 0i32
  }
  // Autoskip '*' line
  if i < line.len() && line[i] == 42u8 {
    return 0i32
  }

  // Find colon separator for offset
  let mut colon: usize = line_len
  let mut j: usize = i
  while j < line_len && j < line.len() {
    if line[j] == 58u8 {
      colon = j
      break
    }
    j = j + 1usize
  }

  if colon < line_len {
    let mut parsed_off: u64 = 0u64
    let mut k: usize = i
    while k < colon && k < line.len() {
      let hv: i32 = hex_val(line[k])
      if hv < 0i32 {
        return eprint("invalid hex offset in -r input")
      }
      parsed_off = (parsed_off << 4u64) | (hv as u64)
      k = k + 1usize
    }
    let adj: i64 = (parsed_off as i64) + seek_off
    if adj < 0i64 {
      return eprint("negative target offset in -r input")
    }
    let target: u64 = adj as u64
    if target > cur_off[0] {
      if emit_zero_pad(out_fd, out_buf, out_pos, target - cur_off[0]) != 0i32 {
        return eprint("write error")
      }
      cur_off[0] = target
    }
    i = colon + 1usize
  }

  // Parse hex bytes after offset until ASCII gutter (two consecutive spaces) or cols_limit or EOL
  let mut emitted_on_line: usize = 0usize
  let out_cap: usize = out_buf.len()
  let mut space_run: usize = 0usize
  while i < line_len && i < line.len() {
    let b: u8 = line[i]
    if b == 13u8 { break }
    if b == 32u8 || b == 9u8 {
      space_run = space_run + 1usize
      i = i + 1usize
      if emitted_on_line > 0usize && space_run >= 2usize {
        break
      }
      continue
    }
    if cols_limit > 0usize && emitted_on_line >= cols_limit {
      break
    }
    space_run = 0usize
    let h0: i32 = hex_val(b)
    if h0 < 0i32 {
      return eprint("invalid hex digit in -r input")
    }
    if i + 1usize >= line_len || i + 1usize >= line.len() {
      return eprint("truncated hex byte in -r input")
    }
    let h1: i32 = hex_val(line[i + 1usize])
    if h1 < 0i32 {
      return eprint("invalid hex digit in -r input")
    }
    let bv: u8 = ((h0 << 4i32) | h1) as u8
    if out_pos[0] >= out_cap {
      if flush_out(out_fd, out_buf, out_pos[0]) != 0i32 {
        return eprint("write error")
      }
      out_pos[0] = 0usize
    }
    let op: usize = out_pos[0]
    if op < out_cap {
      out_buf[op] = bv
    }
    out_pos[0] = op + 1usize
    cur_off[0] = cur_off[0] + 1u64
    emitted_on_line = emitted_on_line + 1usize
    i = i + 2usize
  }
  return 0i32
}

fn run_reverse_canon(
  in_fd: i32,
  out_fd: i32,
  in_buf: &mut [u8],
  out_buf: &mut [u8],
  line_buf: &mut [u8],
  seek_off: i64,
  cols_limit: usize
) -> i32 {
  region rr {
    let mut out_pos = alloc<usize>(1usize) in rr
    let mut cur_off = alloc<u64>(1usize) in rr
    out_pos[0] = 0usize
    cur_off[0] = 0u64
    let mut line_len: usize = 0usize
    let line_cap: usize = line_buf.len()

    loop {
      let nr: i64 = read_fd_range(in_fd, in_buf, in_buf.len())
      if nr < 0i64 {
        return eprint("read error")
      }
      if nr == 0i64 { break }
      let n: usize = nr as usize
      let mut i: usize = 0usize
      while i < n && i < in_buf.len() {
        let b: u8 = in_buf[i]
        i = i + 1usize
        if b == 10u8 {
          if process_rev_line(line_buf, line_len, out_fd, out_buf, out_pos, cur_off, seek_off, cols_limit) != 0i32 {
            return 1i32
          }
          line_len = 0usize
        } else {
          if line_len >= line_cap {
            return eprint("input line too long in -r mode")
          }
          line_buf[line_len] = b
          line_len = line_len + 1usize
        }
      }
    }
    if line_len > 0usize {
      if process_rev_line(line_buf, line_len, out_fd, out_buf, out_pos, cur_off, seek_off, cols_limit) != 0i32 {
        return 1i32
      }
    }
    if out_pos[0] > 0usize {
      if flush_out(out_fd, out_buf, out_pos[0]) != 0i32 {
        return eprint("write error")
      }
    }
    return 0i32
  }
}

// ---------- Main Entrypoint ----------

fn main() -> i32 {
  region r {
    let argc: i64 = cli_arg_count()
    let mut arg_buf = alloc<u8>(4096usize) in r
    let mut in_path = alloc<u8>(4096usize) in r
    let mut out_path = alloc<u8>(4096usize) in r
    let mut c_name_buf = alloc<u8>(4096usize) in r
    let mut in_path_len: usize = 0usize
    let mut out_path_len: usize = 0usize
    let mut c_name_len: usize = 0usize
    let mut have_in: bool = false
    let mut have_out: bool = false
    let mut have_c_name: bool = false
    let mut in_is_stdin: bool = true
    let mut out_is_stdout: bool = true

    // Options
    let mut opt_autoskip: bool = false
    let mut opt_cap_c: bool = false
    let mut opt_cols_set: bool = false
    let mut opt_cols: usize = 16usize
    let mut opt_dec_off: bool = false
    let mut opt_group_set: bool = false
    let mut opt_group: usize = 2usize
    let mut opt_include: bool = false
    let mut opt_has_len: bool = false
    let mut opt_len: u64 = 0u64
    let mut opt_display_off: i64 = 0i64
    let mut opt_plain: bool = false
    let mut opt_reverse: bool = false
    let mut opt_has_seek: bool = false
    let mut opt_seek: i64 = 0i64
    let mut opt_seek_mode: i32 = 0i32
    let mut opt_upper: bool = false
    let mut end_opts: bool = false

    let mut ai: i64 = 1i64
    while ai < argc {
      let an_i64: i64 = cli_arg_bytes(ai as usize, arg_buf)
      if an_i64 < 0i64 {
        return eprint("argument too long")
      }
      let an: usize = an_i64 as usize
      ai = ai + 1i64

      if !end_opts && an == 2usize && arg_buf[0] == 45u8 && arg_buf[1] == 45u8 {
        end_opts = true
        continue
      }
      if !end_opts && eq_buf_str(arg_buf, an, "--help") {
        return print_usage()
      }
      if !end_opts && eq_buf_str(arg_buf, an, "--version") {
        let _wv: i32 = write_str_fd(1i32, "phase_xxd 1.0.0 (xxd-compatible pure Phase)\n")
        return 0i32
      }

      if !end_opts && an >= 2usize && arg_buf[0] == 45u8 {
        let mut fi: usize = 1usize
        while fi < an && fi < arg_buf.len() {
          let ch: u8 = arg_buf[fi]
          fi = fi + 1usize
          if ch == 97u8 { // -a
            opt_autoskip = !opt_autoskip
          } else if ch == 67u8 { // -C
            opt_cap_c = true
          } else if ch == 100u8 { // -d
            opt_dec_off = true
          } else if ch == 104u8 { // -h
            return print_usage()
          } else if ch == 105u8 { // -i
            opt_include = true
          } else if ch == 114u8 { // -r
            opt_reverse = true
          } else if ch == 117u8 { // -u
            opt_upper = true
          } else if ch == 118u8 { // -v
            let _wv2: i32 = write_str_fd(1i32, "phase_xxd 1.0.0 (xxd-compatible pure Phase)\n")
            return 0i32
          } else if ch == 112u8 { // -p or -ps
            opt_plain = true
            if fi < an && arg_buf[fi] == 115u8 {
              fi = fi + 1usize
            }
          } else if ch == 99u8 || ch == 103u8 || ch == 108u8 || ch == 110u8 || ch == 111u8 || ch == 82u8 || ch == 115u8 {
            // Option takes a value: either rest of arg_buf or next argv
            let mut val_buf = alloc<u8>(4096usize) in r
            let mut val_len: usize = 0usize
            if fi < an {
              while fi < an && fi < arg_buf.len() && val_len < val_buf.len() {
                val_buf[val_len] = arg_buf[fi]
                val_len = val_len + 1usize
                fi = fi + 1usize
              }
            } else {
              if ai >= argc {
                return eprint("missing argument for option")
              }
              let vn_i64: i64 = cli_arg_bytes(ai as usize, val_buf)
              if vn_i64 < 0i64 {
                return eprint("option value too long")
              }
              val_len = vn_i64 as usize
              ai = ai + 1i64
            }

            if ch == 99u8 { // -c cols
              let mut nv = alloc<u64>(1usize) in r
              nv[0] = 0u64
              if parse_u64_num(val_buf, 0usize, val_len, nv) != 0i32 || nv[0] > 256u64 {
                return eprint("invalid -c column count (expected 0..256)")
              }
              opt_cols = nv[0] as usize
              opt_cols_set = true
            } else if ch == 103u8 { // -g group
              let mut nv2 = alloc<u64>(1usize) in r
              nv2[0] = 0u64
              if parse_u64_num(val_buf, 0usize, val_len, nv2) != 0i32 || nv2[0] > 256u64 {
                return eprint("invalid -g group size (expected 0..256)")
              }
              opt_group = nv2[0] as usize
              opt_group_set = true
            } else if ch == 108u8 { // -l len
              let mut nv3 = alloc<u64>(1usize) in r
              nv3[0] = 0u64
              if parse_u64_num(val_buf, 0usize, val_len, nv3) != 0i32 {
                return eprint("invalid -l length")
              }
              opt_len = nv3[0]
              opt_has_len = true
            } else if ch == 110u8 { // -n name
              if val_len == 0usize {
                return eprint("empty -n variable name")
              }
              c_name_len = copy_buf(c_name_buf, val_buf, val_len)
              have_c_name = true
            } else if ch == 111u8 { // -o off
              let mut sv = alloc<i64>(1usize) in r
              let mut sm = alloc<i32>(1usize) in r
              sv[0] = 0i64
              sm[0] = 0i32
              if parse_seek_arg(val_buf, val_len, sv, sm) != 0i32 {
                return eprint("invalid -o offset")
              }
              opt_display_off = sv[0]
            } else if ch == 115u8 { // -s seek
              let mut sv2 = alloc<i64>(1usize) in r
              let mut sm2 = alloc<i32>(1usize) in r
              sv2[0] = 0i64
              sm2[0] = 0i32
              if parse_seek_arg(val_buf, val_len, sv2, sm2) != 0i32 {
                return eprint("invalid -s seek offset")
              }
              opt_seek = sv2[0]
              opt_seek_mode = sm2[0]
              opt_has_seek = true
            } else if ch == 82u8 { // -R when
              if !eq_buf_str(val_buf, val_len, "never") && !eq_buf_str(val_buf, val_len, "auto") && !eq_buf_str(val_buf, val_len, "always") {
                return eprint("invalid -R mode (expected never, auto, or always)")
              }
            }
          } else {
            return eprint_arg("unknown option: ", arg_buf, an)
          }
        }
      } else {
        if !have_in {
          in_path_len = copy_buf(in_path, arg_buf, an)
          have_in = true
          in_is_stdin = (an == 1usize && arg_buf[0] == 45u8)
        } else if !have_out {
          out_path_len = copy_buf(out_path, arg_buf, an)
          have_out = true
          out_is_stdout = (an == 1usize && arg_buf[0] == 45u8)
        } else {
          return eprint("too many file arguments")
        }
      }
    }

    // Honor NO_COLOR quietly (output is always clean uncolored ASCII)
    let _nc: bool = no_color_env()

    // Validate option interactions
    if opt_plain && opt_include {
      return eprint("options -p and -i are mutually exclusive")
    }
    if opt_reverse && opt_include {
      return eprint("options -r and -i are mutually exclusive")
    }

    // Default cols based on mode
    if !opt_cols_set {
      if opt_plain {
        opt_cols = 30usize
      } else if opt_include {
        opt_cols = 12usize
      } else {
        opt_cols = 16usize
      }
    } else if opt_cols == 0usize && !opt_plain {
      if opt_include {
        opt_cols = 12usize
      } else {
        opt_cols = 16usize
      }
    }
    if !opt_group_set {
      opt_group = 2usize
    }

    // Open input
    let in_fd: i32 = if in_is_stdin {
      0i32
    } else {
      open_path_ro(in_path, in_path_len)
    }
    if in_fd < 0i32 {
      return eprint_arg("cannot open input file: ", in_path, in_path_len)
    }

    // Open output
    let out_fd: i32 = if out_is_stdout {
      1i32
    } else {
      open_path_wo(out_path, out_path_len)
    }
    if out_fd < 0i32 {
      if !in_is_stdin { let _c0: i32 = close_fd(in_fd) }
      return eprint_arg("cannot open output file: ", out_path, out_path_len)
    }

    // Allocate streaming buffers inside region r (flat ~328 KiB arena)
    let mut in_buf = alloc<u8>(65536usize) in r
    let mut out_buf = alloc<u8>(262144usize) in r
    let mut line_buf = alloc<u8>(256usize) in r
    let mut hex_lut = alloc<u8>(512usize) in r
    let mut ascii_lut = alloc<u8>(256usize) in r
    let mut lc_digits = alloc<u8>(16usize) in r
    let lc_str: str = "0123456789abcdef"
    let mut di: usize = 0usize
    while di < 16usize {
      lc_digits[di] = str_byte(lc_str, di)
      di = di + 1usize
    }
    init_luts(hex_lut, ascii_lut, opt_upper)

    // Reverse mode
    if opt_reverse {
      let mut rc_r: i32 = 0i32
      if opt_plain {
        rc_r = run_reverse_plain(in_fd, out_fd, in_buf, out_buf)
      } else {
        let mut rev_line = alloc<u8>(4096usize) in r
        let rev_cols: usize = if opt_cols_set { opt_cols } else { 0usize }
        let rev_seek: i64 = if opt_has_seek { opt_seek } else { 0i64 }
        rc_r = run_reverse_canon(in_fd, out_fd, in_buf, out_buf, rev_line, rev_seek, rev_cols)
      }
      if !in_is_stdin { let _c1: i32 = close_fd(in_fd) }
      if !out_is_stdout { let _c2: i32 = close_fd(out_fd) }
      return rc_r
    }

    // Forward mode: handle -s seek
    let mut cur_pos: u64 = 0u64
    if opt_has_seek {
      let whence: i32 = if opt_seek_mode == 2i32 { seek_end() } else { seek_set() }
      let mut seek_ok: bool = false
      let sr: i64 = lseek_fd(in_fd, opt_seek, whence)
      if sr >= 0i64 {
        cur_pos = sr as u64
        seek_ok = true
      } else if opt_seek_mode != 2i32 && opt_seek >= 0i64 {
        // Non-seekable stream (pipe/stdin): discard opt_seek bytes
        let mut skip_rem: u64 = opt_seek as u64
        while skip_rem > 0u64 {
          let want: usize = if skip_rem < (in_buf.len() as u64) { skip_rem as usize } else { in_buf.len() }
          let nr: i64 = read_fd_range(in_fd, in_buf, want)
          if nr < 0i64 {
            if !in_is_stdin { let _cs1: i32 = close_fd(in_fd) }
            if !out_is_stdout { let _cs2: i32 = close_fd(out_fd) }
            return eprint("read error during seek")
          }
          if nr == 0i64 { break }
          skip_rem = skip_rem - (nr as u64)
          cur_pos = cur_pos + (nr as u64)
        }
        seek_ok = true
      }
      if !seek_ok {
        if !in_is_stdin { let _cs3: i32 = close_fd(in_fd) }
        if !out_is_stdout { let _cs4: i32 = close_fd(out_fd) }
        return eprint("invalid seek offset")
      }
    }

    let mut out_pos: usize = 0usize
    let out_cap: usize = out_buf.len()
    let mut remaining: u64 = opt_len
    let mut total_emitted: u64 = 0u64
    let mut line_len: usize = 0usize

    // ---- Mode: C include (-i) ----
    if opt_include {
      let emit_header: bool = (!in_is_stdin) || have_c_name
      let mut ident_len: usize = 0usize
      let mut ident_buf = alloc<u8>(4096usize) in r
      if emit_header {
        if have_c_name {
          ident_len = make_c_ident(ident_buf, c_name_buf, c_name_len, opt_cap_c)
        } else {
          ident_len = make_c_ident(ident_buf, in_path, in_path_len, opt_cap_c)
        }
        out_pos = push_str(out_buf, out_pos, "unsigned char ")
        let mut ii: usize = 0usize
        while ii < ident_len && out_pos < out_cap {
          out_buf[out_pos] = ident_buf[ii]
          out_pos = out_pos + 1usize
          ii = ii + 1usize
        }
        out_pos = push_str(out_buf, out_pos, "[] = {\n")
      }
      let pfx_x: u8 = if opt_upper { 88u8 } else { 120u8 }
      let mut have_pend: bool = false
      let mut pend_b: u8 = 0u8
      let mut col_i: usize = 0usize

      loop {
        if opt_has_len && remaining == 0u64 { break }
        let want: usize = if opt_has_len && remaining < (in_buf.len() as u64) {
          remaining as usize
        } else {
          in_buf.len()
        }
        let nr: i64 = read_fd_range(in_fd, in_buf, want)
        if nr < 0i64 {
          if !in_is_stdin { let _ci1: i32 = close_fd(in_fd) }
          if !out_is_stdout { let _ci2: i32 = close_fd(out_fd) }
          return eprint("read error")
        }
        if nr == 0i64 { break }
        let n: usize = nr as usize
        if opt_has_len { remaining = remaining - (n as u64) }
        let mut i: usize = 0usize
        while i < n && i < in_buf.len() {
          let cur_b: u8 = in_buf[i]
          i = i + 1usize
          if have_pend {
            if out_pos + 16usize >= out_cap {
              if flush_out(out_fd, out_buf, out_pos) != 0i32 {
                if !in_is_stdin { let _ci3: i32 = close_fd(in_fd) }
                if !out_is_stdout { let _ci4: i32 = close_fd(out_fd) }
                return eprint("write error")
              }
              out_pos = 0usize
            }
            if col_i == 0usize {
              out_pos = push_str(out_buf, out_pos, "  ")
            }
            let hi: usize = (pend_b as usize) * 2usize
            out_pos = push_byte(out_buf, out_pos, 48u8)
            out_pos = push_byte(out_buf, out_pos, pfx_x)
            out_pos = push_byte(out_buf, out_pos, hex_lut[hi])
            out_pos = push_byte(out_buf, out_pos, hex_lut[hi + 1usize])
            col_i = col_i + 1usize
            if col_i >= opt_cols {
              out_pos = push_byte(out_buf, out_pos, 44u8)
              out_pos = push_byte(out_buf, out_pos, 10u8)
              col_i = 0usize
            } else {
              out_pos = push_byte(out_buf, out_pos, 44u8)
              out_pos = push_byte(out_buf, out_pos, 32u8)
            }
            total_emitted = total_emitted + 1u64
          }
          pend_b = cur_b
          have_pend = true
        }
      }
      if have_pend {
        if out_pos + 16usize >= out_cap {
          if flush_out(out_fd, out_buf, out_pos) != 0i32 {
            if !in_is_stdin { let _ci5: i32 = close_fd(in_fd) }
            if !out_is_stdout { let _ci6: i32 = close_fd(out_fd) }
            return eprint("write error")
          }
          out_pos = 0usize
        }
        if col_i == 0usize {
          out_pos = push_str(out_buf, out_pos, "  ")
        }
        let hi2: usize = (pend_b as usize) * 2usize
        out_pos = push_byte(out_buf, out_pos, 48u8)
        out_pos = push_byte(out_buf, out_pos, pfx_x)
        out_pos = push_byte(out_buf, out_pos, hex_lut[hi2])
        out_pos = push_byte(out_buf, out_pos, hex_lut[hi2 + 1usize])
        out_pos = push_byte(out_buf, out_pos, 10u8)
        total_emitted = total_emitted + 1u64
      }
      if emit_header {
        if out_pos + ident_len + 64usize >= out_cap {
          if flush_out(out_fd, out_buf, out_pos) != 0i32 {
            if !in_is_stdin { let _ci7: i32 = close_fd(in_fd) }
            if !out_is_stdout { let _ci8: i32 = close_fd(out_fd) }
            return eprint("write error")
          }
          out_pos = 0usize
        }
        out_pos = push_str(out_buf, out_pos, "};\nunsigned int ")
        let mut ij: usize = 0usize
        while ij < ident_len && out_pos < out_cap {
          out_buf[out_pos] = ident_buf[ij]
          out_pos = out_pos + 1usize
          ij = ij + 1usize
        }
        if opt_cap_c {
          out_pos = push_str(out_buf, out_pos, "_LEN = ")
        } else {
          out_pos = push_str(out_buf, out_pos, "_len = ")
        }
        out_pos = push_u64_dec(out_buf, out_pos, total_emitted)
        out_pos = push_str(out_buf, out_pos, ";\n")
      }
      if flush_out(out_fd, out_buf, out_pos) != 0i32 {
        if !in_is_stdin { let _ci9: i32 = close_fd(in_fd) }
        if !out_is_stdout { let _ci10: i32 = close_fd(out_fd) }
        return eprint("write error")
      }
      if !in_is_stdin { let _ci11: i32 = close_fd(in_fd) }
      if !out_is_stdout { let _ci12: i32 = close_fd(out_fd) }
      return 0i32
    }

    // ---- Mode: Plain hex (-p / -ps) ----
    if opt_plain {
      let mut col_p: usize = 0usize
      loop {
        if opt_has_len && remaining == 0u64 { break }
        let want: usize = if opt_has_len && remaining < (in_buf.len() as u64) {
          remaining as usize
        } else {
          in_buf.len()
        }
        let nr: i64 = read_fd_range(in_fd, in_buf, want)
        if nr < 0i64 {
          if !in_is_stdin { let _cp1: i32 = close_fd(in_fd) }
          if !out_is_stdout { let _cp2: i32 = close_fd(out_fd) }
          return eprint("read error")
        }
        if nr == 0i64 { break }
        let n: usize = nr as usize
        if opt_has_len { remaining = remaining - (n as u64) }
        let mut i: usize = 0usize
        while i < n && i < in_buf.len() {
          if out_pos + 4usize >= out_cap {
            if flush_out(out_fd, out_buf, out_pos) != 0i32 {
              if !in_is_stdin { let _cp3: i32 = close_fd(in_fd) }
              if !out_is_stdout { let _cp4: i32 = close_fd(out_fd) }
              return eprint("write error")
            }
            out_pos = 0usize
          }
          let hi: usize = (in_buf[i] as usize) * 2usize
          out_buf[out_pos] = hex_lut[hi]
          out_buf[out_pos + 1usize] = hex_lut[hi + 1usize]
          out_pos = out_pos + 2usize
          col_p = col_p + 1usize
          total_emitted = total_emitted + 1u64
          if opt_cols > 0usize && col_p >= opt_cols {
            out_buf[out_pos] = 10u8
            out_pos = out_pos + 1usize
            col_p = 0usize
          }
          i = i + 1usize
        }
      }
      if total_emitted > 0u64 && col_p > 0usize {
        if out_pos + 1usize >= out_cap {
          if flush_out(out_fd, out_buf, out_pos) != 0i32 {
            if !in_is_stdin { let _cp5: i32 = close_fd(in_fd) }
            if !out_is_stdout { let _cp6: i32 = close_fd(out_fd) }
            return eprint("write error")
          }
          out_pos = 0usize
        }
        out_buf[out_pos] = 10u8
        out_pos = out_pos + 1usize
      }
      if flush_out(out_fd, out_buf, out_pos) != 0i32 {
        if !in_is_stdin { let _cp7: i32 = close_fd(in_fd) }
        if !out_is_stdout { let _cp8: i32 = close_fd(out_fd) }
        return eprint("write error")
      }
      if !in_is_stdin { let _cp9: i32 = close_fd(in_fd) }
      if !out_is_stdout { let _cp10: i32 = close_fd(out_fd) }
      return 0i32
    }

    // ---- Mode: Canonical hex+ASCII dump ----
    let fast_canon16: bool = (opt_cols == 16usize) && (opt_group == 2usize) && (!opt_dec_off) && (!opt_autoskip)
    let mut nul_run: u64 = 0u64
    let mut prev_nul_off: u64 = 0u64
    let mut disp_off: u64 = ((cur_pos as i64) + opt_display_off) as u64

    loop {
      if opt_has_len && remaining == 0u64 { break }
      let want: usize = if opt_has_len && remaining < (in_buf.len() as u64) {
        remaining as usize
      } else {
        in_buf.len()
      }
      let nr: i64 = read_fd_range(in_fd, in_buf, want)
      if nr < 0i64 {
        if !in_is_stdin { let _cc1: i32 = close_fd(in_fd) }
        if !out_is_stdout { let _cc2: i32 = close_fd(out_fd) }
        return eprint("read error")
      }
      if nr == 0i64 { break }
      let n: usize = nr as usize
      if opt_has_len { remaining = remaining - (n as u64) }
      let mut i: usize = 0usize

      // Hot fast-path: full 16-byte lines with zero carry
      if fast_canon16 && line_len == 0usize {
        while i + 16usize <= n && i + 16usize <= in_buf.len() && disp_off <= 4294967279u64 {
          if out_pos + 68usize > out_cap {
            if flush_out(out_fd, out_buf, out_pos) != 0i32 {
              if !in_is_stdin { let _cc3: i32 = close_fd(in_fd) }
              if !out_is_stdout { let _cc4: i32 = close_fd(out_fd) }
              return eprint("write error")
            }
            out_pos = 0usize
          }
          if out_pos + 68usize <= out_buf.len() && i + 16usize <= in_buf.len() {
            out_pos = emit_canon16_full(out_buf, out_pos, disp_off, in_buf, i, hex_lut, ascii_lut, lc_digits)
          }
          disp_off = disp_off + 16u64
          i = i + 16usize
        }
      }

      // General byte/line loop
      let reserve: usize = opt_cols * 4usize + 64usize
      while i < n && i < in_buf.len() {
        let take_need: usize = opt_cols - line_len
        let avail: usize = n - i
        let take: usize = if avail < take_need { avail } else { take_need }
        let mut ti: usize = 0usize
        while ti < take && line_len + ti < line_buf.len() && i + ti < in_buf.len() {
          line_buf[line_len + ti] = in_buf[i + ti]
          ti = ti + 1usize
        }
        line_len = line_len + take
        i = i + take

        if line_len == opt_cols {
          if out_pos + reserve > out_cap {
            if flush_out(out_fd, out_buf, out_pos) != 0i32 {
              if !in_is_stdin { let _cc5: i32 = close_fd(in_fd) }
              if !out_is_stdout { let _cc6: i32 = close_fd(out_fd) }
              return eprint("write error")
            }
            out_pos = 0usize
          }
          if opt_autoskip && line_all_zero(line_buf, opt_cols) {
            nul_run = nul_run + 1u64
            if nul_run == 1u64 {
              out_pos = emit_canon_line(out_buf, out_pos, disp_off, line_buf, opt_cols, opt_cols, opt_group, opt_dec_off, hex_lut, ascii_lut, lc_digits)
            } else if nul_run == 2u64 {
              prev_nul_off = disp_off
            } else if nul_run == 3u64 {
              out_pos = push_str(out_buf, out_pos, "*\n")
              prev_nul_off = disp_off
            } else {
              prev_nul_off = disp_off
            }
          } else {
            if nul_run == 2u64 {
              let mut zbuf = alloc<u8>(256usize) in r
              out_pos = emit_canon_line(out_buf, out_pos, prev_nul_off, zbuf, opt_cols, opt_cols, opt_group, opt_dec_off, hex_lut, ascii_lut, lc_digits)
              if out_pos + reserve > out_cap {
                if flush_out(out_fd, out_buf, out_pos) != 0i32 {
                  if !in_is_stdin { let _cc5b: i32 = close_fd(in_fd) }
                  if !out_is_stdout { let _cc6b: i32 = close_fd(out_fd) }
                  return eprint("write error")
                }
                out_pos = 0usize
              }
            }
            nul_run = 0u64
            out_pos = emit_canon_line(out_buf, out_pos, disp_off, line_buf, opt_cols, opt_cols, opt_group, opt_dec_off, hex_lut, ascii_lut, lc_digits)
          }
          disp_off = disp_off + (opt_cols as u64)
          line_len = 0usize

          if fast_canon16 {
            while i + 16usize <= n && i + 16usize <= in_buf.len() && disp_off <= 4294967279u64 {
              if out_pos + 68usize > out_cap {
                if flush_out(out_fd, out_buf, out_pos) != 0i32 {
                  if !in_is_stdin { let _cc7: i32 = close_fd(in_fd) }
                  if !out_is_stdout { let _cc8: i32 = close_fd(out_fd) }
                  return eprint("write error")
                }
                out_pos = 0usize
              }
              if out_pos + 68usize <= out_buf.len() && i + 16usize <= in_buf.len() {
                out_pos = emit_canon16_full(out_buf, out_pos, disp_off, in_buf, i, hex_lut, ascii_lut, lc_digits)
              }
              disp_off = disp_off + 16u64
              i = i + 16usize
            }
          }
        }
      }
    }

    if opt_autoskip && nul_run == 2u64 {
      let reserve_z: usize = opt_cols * 4usize + 64usize
      if out_pos + reserve_z > out_cap {
        if flush_out(out_fd, out_buf, out_pos) != 0i32 {
          if !in_is_stdin { let _cc9z: i32 = close_fd(in_fd) }
          if !out_is_stdout { let _cc10z: i32 = close_fd(out_fd) }
          return eprint("write error")
        }
        out_pos = 0usize
      }
      let mut zbuf2 = alloc<u8>(256usize) in r
      out_pos = emit_canon_line(out_buf, out_pos, prev_nul_off, zbuf2, opt_cols, opt_cols, opt_group, opt_dec_off, hex_lut, ascii_lut, lc_digits)
    }

    if line_len > 0usize {
      let reserve2: usize = opt_cols * 4usize + 64usize
      if out_pos + reserve2 > out_cap {
        if flush_out(out_fd, out_buf, out_pos) != 0i32 {
          if !in_is_stdin { let _cc9: i32 = close_fd(in_fd) }
          if !out_is_stdout { let _cc10: i32 = close_fd(out_fd) }
          return eprint("write error")
        }
        out_pos = 0usize
      }
      out_pos = emit_canon_line(out_buf, out_pos, disp_off, line_buf, line_len, opt_cols, opt_group, opt_dec_off, hex_lut, ascii_lut, lc_digits)
    }

    if flush_out(out_fd, out_buf, out_pos) != 0i32 {
      if !in_is_stdin { let _cc11: i32 = close_fd(in_fd) }
      if !out_is_stdout { let _cc12: i32 = close_fd(out_fd) }
      return eprint("write error")
    }
    if !in_is_stdin { let _cc13: i32 = close_fd(in_fd) }
    if !out_is_stdout { let _cc14: i32 = close_fd(out_fd) }
    return 0i32
  }
}
