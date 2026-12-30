// phase_pr: Pure safe Phase streaming replacement for Apple BSD /usr/bin/pr.
// Features (LC_ALL=C Apple /usr/bin/pr parity):
//   - Default 66-line pagination (5-line header + 56 body lines + 5-line trailer),
//     exact BSD header "\n\n<offset><Mon DD HH:MM YYYY> <header> Page <N>\n\n\n"
//     using file st_mtime (or current time for stdin / -m).
//   - -l lines (suppress header/trailer when lines <= 10), -w width (72 default, 512 with -s),
//     -o margin (offset spaces), -h header, -t (no header/trailer), -d (double-space),
//     -n[char][width] (attached line numbering, left-truncated on overflow, resets per file,
//     first column only in -m, every column in -col), -s[char] (column separator),
//     -e[char][gap] (input tab expand), -i[char][gap] (output space->tab compress),
//     -m (merge up to 32 files side-by-side), -<col> (multi-column vertical),
//     -a (across columns), -f/-F (form-feed page trailer), -p (tty pause no-op when piped),
//     -L locale (C/POSIX), -r (quiet missing files), +first[:last] (page range),
//     - stdin, -- end-of-options, --help.
//   - Fast paths: 64 KiB streaming copy (-t single-col) + 64-bit SWAR newline scan.
//   - fail-closed (rc=1, stdout=0 B, NO_COLOR=1 plain-ASCII stderr).
//   - Zero unsafe, zero system()/popen(), 1 minimal extern "C" POSIX I/O block,
//     zero unproven phasec verify contracts, libSystem.B.dylib only.

use std::fs::{open_ro, read_fd_range, write_fd_range, close_fd, fstat_full_fields};
use std::time::{wall_time_sec, localtime_fields};

// ---------- Low-level buffer, I/O & SWAR helpers ----------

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

fn copy_usize_slice(dst: &mut [usize], src: &[usize], n: usize)
  requires n <= dst.len()
  requires n <= src.len()
{
  let mut i: usize = 0usize
  while i < n {
    dst[i] = src[i]
    i = i + 1usize
  }
}

fn copy_u8_slice(dst: &mut [u8], src: &[u8], n: usize)
  requires n <= dst.len()
  requires n <= src.len()
{
  let mut i: usize = 0usize
  while i < n {
    dst[i] = src[i]
    i = i + 1usize
  }
}

fn write_all_fd(fd: i32, buf: &[u8], off: usize, len: usize) -> bool
  requires off <= buf.len()
  requires len <= buf.len() - off
{
  let mut done: usize = 0usize
  while done < len {
    let at: usize = off + done
    if at >= buf.len() {
      return false
    }
    let rem: usize = len - done
    let w: i64 = write_fd_range(fd, &buf[at..(at + rem)], rem)
    if w > 0i64 {
      done = done + (w as usize)
    } else {
      return false
    }
  }
  return true
}

fn out_flush(out: &mut [u8], pos: &mut [usize]) -> bool
  requires pos.len() >= 1usize
{
  let p: usize = pos[0]
  if p == 0usize {
    return true
  }
  pos[0] = 0usize
  if p <= out.len() {
    return write_all_fd(1i32, out, 0usize, p)
  }
  return false
}

#inline
fn out_byte(out: &mut [u8], pos: &mut [usize], ch: u8) -> bool
  requires pos.len() >= 1usize
{
  let p: usize = pos[0]
  if p >= out.len() {
    if !out_flush(out, pos) {
      return false
    }
    if 0usize < out.len() {
      out[0] = ch
      pos[0] = 1usize
      return true
    }
    return false
  }
  out[p] = ch
  pos[0] = p + 1usize
  return true
}

fn out_bytes(out: &mut [u8], pos: &mut [usize], src: &[u8], off: usize, len: usize) -> bool
  requires pos.len() >= 1usize
  requires off <= src.len()
  requires len <= src.len() - off
{
  if len == 0usize {
    return true
  }
  let cap: usize = out.len()
  if cap == 0usize {
    return false
  }
  let mut done: usize = 0usize
  while done < len {
    let p: usize = pos[0]
    let rem: usize = len - done
    if p >= cap {
      if !out_flush(out, pos) {
        return false
      }
    } else {
      let avail: usize = cap - p
      let chunk: usize = if rem < avail { rem } else { avail }
      let src_at: usize = off + done
      if p <= cap && chunk <= cap - p && src_at <= src.len() && chunk <= src.len() - src_at {
        if p <= out.len() && chunk <= out.len() - p {
          copy_slice(out, p, src, src_at, chunk)
        } else {
          return false
        }
        pos[0] = p + chunk
        done = done + chunk
      } else {
        return false
      }
    }
  }
  return true
}

fn out_repeat(out: &mut [u8], pos: &mut [usize], ch: u8, count: usize) -> bool
  requires pos.len() >= 1usize
{
  let mut i: usize = 0usize
  while i < count {
    if !out_byte(out, pos, ch) {
      return false
    }
    i = i + 1usize
  }
  return true
}

fn out_str(out: &mut [u8], pos: &mut [usize], s: str) -> bool
  requires pos.len() >= 1usize
{
  let n: usize = s.len()
  let mut i: usize = 0usize
  while i < n {
    if !out_byte(out, pos, str_byte(s, i)) {
      return false
    }
    i = i + 1usize
  }
  return true
}

fn out_u64_dec(out: &mut [u8], pos: &mut [usize], val: u64) -> bool
  requires pos.len() >= 1usize
{
  region r {
    let mut tmp = alloc<u8>(24usize) in r
    let mut v: u64 = val
    let mut idx: usize = 24usize
    if v == 0u64 {
      return out_byte(out, pos, 48u8)
    }
    while v > 0u64 && idx > 0usize {
      idx = idx - 1usize
      tmp[idx] = 48u8 + ((v % 10u64) as u8)
      v = v / 10u64
    }
    if idx <= tmp.len() {
      let n: usize = tmp.len() - idx
      return out_bytes(out, pos, tmp, idx, n)
    }
    return false
  }
}

fn read_u16_le(buf: &[u8], off: usize) -> u32
  requires off + 2usize <= buf.len()
{
  let b0: u32 = buf[off] as u32
  let b1: u32 = buf[off + 1usize] as u32
  return b0 | (b1 << 8u32)
}

fn read_i32_le(buf: &[u8], off: usize) -> i32
  requires off + 4usize <= buf.len()
{
  let b0: u32 = buf[off] as u32
  let b1: u32 = buf[off + 1usize] as u32
  let b2: u32 = buf[off + 2usize] as u32
  let b3: u32 = buf[off + 3usize] as u32
  return (b0 | (b1 << 8u32) | (b2 << 16u32) | (b3 << 24u32)) as i32
}

fn read_i64_le(buf: &[u8], off: usize) -> i64
  requires off + 8usize <= buf.len()
{
  let mut v: u64 = 0u64
  let mut i: usize = 0usize
  while i < 8usize {
    v = v | ((buf[off + i] as u64) << ((i * 8usize) as u64))
    i = i + 1usize
  }
  return v as i64
}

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

fn find_nl_swar(buf: &[u8], start: usize, end: usize) -> usize
  requires start <= end
  requires end <= buf.len()
{
  let mut i: usize = start
  while i + 8usize <= end {
    let m: u64 = swar_nl_mask(swar_load_le64(buf, i))
    if m != 0u64 {
      let byte_off: usize = ((ctz64(m) as usize) >> 3usize) & 7usize
      return i + byte_off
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

// ---------- Error reporting & help ----------

fn write_errbuf(errbuf: &[u8], p: usize) {
  if p > 0usize && p <= errbuf.len() {
    let _ok: bool = write_all_fd(2i32, errbuf, 0usize, p)
  }
}

fn emit_usage(errbuf: &mut [u8], pos: usize) -> usize {
  let mut p: usize = pos
  p = b_push_str(errbuf, p, "usage: phase_pr [+page[:last]] [-col] [-adFfmprt] [-e[ch][gap]] [-h header]\n")
  p = b_push_str(errbuf, p, "                [-i[ch][gap]] [-l line] [-n[ch][width]] [-o offset]\n")
  p = b_push_str(errbuf, p, "                [-L locale] [-s[ch]] [-w width] [-] [file ...]\n")
  return p
}

fn emit_err_msg(errbuf: &mut [u8], msg: str, with_usage: bool) {
  let mut p: usize = 0usize
  p = b_push_str(errbuf, p, "phase_pr: ")
  p = b_push_str(errbuf, p, msg)
  p = b_push(errbuf, p, 10u8)
  if with_usage {
    p = emit_usage(errbuf, p)
  }
  write_errbuf(errbuf, p)
}

fn emit_illegal_opt(errbuf: &mut [u8], ch: u8) {
  let mut p: usize = 0usize
  p = b_push_str(errbuf, p, "phase_pr: illegal option -- ")
  p = b_push(errbuf, p, ch)
  p = b_push(errbuf, p, 10u8)
  p = emit_usage(errbuf, p)
  write_errbuf(errbuf, p)
}

fn emit_unrec_opt(errbuf: &mut [u8], arg: &[u8], len: usize)
  requires len <= arg.len()
{
  let mut p: usize = 0usize
  p = b_push_str(errbuf, p, "phase_pr: unrecognized option `")
  p = b_push_bytes(errbuf, p, arg, 0usize, len)
  p = b_push_str(errbuf, p, "'\n")
  p = emit_usage(errbuf, p)
  write_errbuf(errbuf, p)
}

fn emit_missing_arg(errbuf: &mut [u8], ch: u8) {
  let mut p: usize = 0usize
  p = b_push_str(errbuf, p, "phase_pr: option requires an argument -- ")
  p = b_push(errbuf, p, ch)
  p = b_push(errbuf, p, 10u8)
  p = emit_usage(errbuf, p)
  write_errbuf(errbuf, p)
}

fn emit_file_err(errbuf: &mut [u8], prefix: str, path: &[u8], path_len: usize, suffix: str)
  requires path_len <= path.len()
{
  let mut p: usize = 0usize
  p = b_push_str(errbuf, p, "phase_pr: ")
  p = b_push_str(errbuf, p, prefix)
  p = b_push_bytes(errbuf, p, path, 0usize, path_len)
  p = b_push_str(errbuf, p, suffix)
  p = b_push(errbuf, p, 10u8)
  write_errbuf(errbuf, p)
}

fn emit_help() -> bool {
  region r {
    let mut buf = alloc<u8>(2048usize) in r
    let mut p: usize = 0usize
    p = b_push_str(buf, p, "usage: phase_pr [+page[:last]] [-col] [-adFfmprt] [-e[ch][gap]] [-h header]\n")
    p = b_push_str(buf, p, "                [-i[ch][gap]] [-l line] [-n[ch][width]] [-o offset]\n")
    p = b_push_str(buf, p, "                [-L locale] [-s[ch]] [-w width] [-] [file ...]\n\n")
    p = b_push_str(buf, p, "Paginate and column-format text files (LC_ALL=C Apple /usr/bin/pr parity).\n\n")
    p = b_push_str(buf, p, "Options:\n")
    p = b_push_str(buf, p, "  +first[:last]  begin at page first (optional stop at page last)\n")
    p = b_push_str(buf, p, "  -col           output in col vertical columns (default 1)\n")
    p = b_push_str(buf, p, "  -a             fill columns across instead of vertically (requires -col)\n")
    p = b_push_str(buf, p, "  -d             double-space output\n")
    p = b_push_str(buf, p, "  -e[ch][gap]    expand input tab char (default tab) to gap stops (default 8)\n")
    p = b_push_str(buf, p, "  -f, -F         use form-feed instead of trailing blank lines\n")
    p = b_push_str(buf, p, "  -h header      use header string instead of file name in page header\n")
    p = b_push_str(buf, p, "  -i[ch][gap]    compress spaces into output tab char at gap stops (default 8)\n")
    p = b_push_str(buf, p, "  -L locale      locale (C or POSIX supported)\n")
    p = b_push_str(buf, p, "  -l lines       page length in lines (default 66; <=10 implies -t)\n")
    p = b_push_str(buf, p, "  -m             merge files side-by-side in equal columns\n")
    p = b_push_str(buf, p, "  -n[ch][width]  number lines with separator ch (default tab) and width (default 5)\n")
    p = b_push_str(buf, p, "  -o offset      precede every output line with offset spaces (default 0)\n")
    p = b_push_str(buf, p, "  -p             pause before each page on terminal (no-op when piped)\n")
    p = b_push_str(buf, p, "  -r             suppress diagnostics for missing/unreadable files\n")
    p = b_push_str(buf, p, "  -s[ch]         separate columns with single char ch (default tab)\n")
    p = b_push_str(buf, p, "  -t             suppress 5-line header and 5-line trailer\n")
    p = b_push_str(buf, p, "  -w width       page width for multi-column/merge (default 72, or 512 with -s)\n")
    p = b_push_str(buf, p, "  -              read standard input\n")
    p = b_push_str(buf, p, "  --             end of options\n")
    p = b_push_str(buf, p, "  --help         display this help and exit\n")
    if p <= buf.len() {
      return write_all_fd(1i32, buf, 0usize, p)
    }
    return false
  }
}

// ---------- File opening & date formatting ----------

// Returns: >= 0 valid fd (out_mtime[0] populated), -1 open failed, -2 is a directory.
fn open_file_ro(path: &[u8], path_len: usize, out_mtime: &mut [i64]) -> i32
  requires path_len <= path.len()
  requires out_mtime.len() >= 1usize
{
  if path_len == 0usize || path_len >= 4096usize {
    return -1i32
  }
  region r {
    let mut k = alloc<u8>(4096usize) in r
    let mut sbuf = alloc<u8>(144usize) in r
    if path_len >= k.len() {
      return -1i32
    }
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
    if 0usize >= k.len() {
      return -1i32
    }
    let fd: i32 = open_ro(&k[0usize..path_len])
    if fd < 0i32 {
      return -1i32
    }
    let mut sfields = tensor<u64>[15usize](0u64)
    let sr: i32 = fstat_full_fields(fd, sfields.as_flat_mut())
    if sr != 0i32 {
      let _c: i32 = close_fd(fd)
      return -1i32
    }
    let mode: u32 = sfields[1usize] as u32
    if (mode & 0xF000u32) == 0x4000u32 {
      let _c: i32 = close_fd(fd)
      return -2i32
    }
    out_mtime[0] = sfields[8usize] as i64
    return fd
  }
}

fn current_epoch() -> i64 {
  let t: i64 = wall_time_sec()
  if t < 0i64 { return 0i64 }
  return t
}

fn month_name(mon: i32) -> str {
  if mon == 0i32 { return "Jan" }
  if mon == 1i32 { return "Feb" }
  if mon == 2i32 { return "Mar" }
  if mon == 3i32 { return "Apr" }
  if mon == 4i32 { return "May" }
  if mon == 5i32 { return "Jun" }
  if mon == 6i32 { return "Jul" }
  if mon == 7i32 { return "Aug" }
  if mon == 8i32 { return "Sep" }
  if mon == 9i32 { return "Oct" }
  if mon == 10i32 { return "Nov" }
  return "Dec"
}

fn push_2dig(buf: &mut [u8], pos: usize, val: i32, pad_space: bool) -> usize {
  let mut p: usize = pos
  let v: i32 = if val < 0i32 { 0i32 } else { val % 100i32 }
  let d1: i32 = v / 10i32
  let d0: i32 = v % 10i32
  if d1 == 0i32 && pad_space {
    p = b_push(buf, p, 32u8)
  } else {
    p = b_push(buf, p, 48u8 + (d1 as u8))
  }
  p = b_push(buf, p, 48u8 + (d0 as u8))
  return p
}

// Formats "%b %e %H:%M %Y" into date_buf and returns length (typically 17).
fn format_pr_date(epoch: i64, date_buf: &mut [u8]) -> usize {
  region r {
    let mut tm = tensor<i32>[9usize](0i32)
    let mut p: usize = 0usize
    if localtime_fields(epoch, tm.as_flat_mut()) == 0i32 {
      let min: i32 = tm[1usize]
      let hour: i32 = tm[2usize]
      let mday: i32 = tm[3usize]
      let mon: i32 = tm[4usize]
      let year: i32 = tm[5usize] + 1900i32
      p = b_push_str(date_buf, p, month_name(mon))
      p = b_push(date_buf, p, 32u8)
      p = push_2dig(date_buf, p, mday, true)
      p = b_push(date_buf, p, 32u8)
      p = push_2dig(date_buf, p, hour, false)
      p = b_push(date_buf, p, 58u8)
      p = push_2dig(date_buf, p, min, false)
      p = b_push(date_buf, p, 32u8)
      let mut y: i32 = if year < 0i32 { 0i32 } else { year }
      let mut digits = alloc<u8>(12usize) in r
      let mut di: usize = 12usize
      if y == 0i32 {
        p = b_push(date_buf, p, 48u8)
      } else {
        while y > 0i32 && di > 0usize {
          di = di - 1usize
          digits[di] = 48u8 + ((y % 10i32) as u8)
          y = y / 10i32
        }
        if di <= digits.len() {
          p = b_push_bytes(date_buf, p, digits, di, digits.len() - di)
        }
      }
    }
    return p
  }
}

// ---------- String & integer parsing ----------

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

// Parses decimal non-negative integer from buf[off..end]. Returns true on success.
fn parse_usize_slice(buf: &[u8], off: usize, end: usize, out_val: &mut [usize]) -> bool
  requires off <= end
  requires end <= buf.len()
  requires out_val.len() >= 1usize
{
  if off == end {
    return false
  }
  let mut val: usize = 0usize
  let max_val: usize = 2147483647usize
  let mut i: usize = off
  while i < end {
    let c: u8 = buf[i]
    if c < 48u8 || c > 57u8 {
      return false
    }
    let d: usize = (c - 48u8) as usize
    if val > (max_val - d) / 10usize {
      return false
    }
    val = val * 10usize + d
    i = i + 1usize
  }
  out_val[0] = val
  return true
}

fn is_digit(c: u8) -> bool {
  return c >= 48u8 && c <= 57u8
}

// ---------- Config & Entab / Header helpers ----------

// cfg[0]=page_len, cfg[1]=width_set(0/1), cfg[2]=width, cfg[3]=offset,
// cfg[4]=cols, cfg[5]=across, cfg[6]=double_sp, cfg[7]=form_feed,
// cfg[8]=merge, cfg[9]=no_hdr(-t), cfg[10]=quiet_missing(-r),
// cfg[11]=e_on, cfg[12]=e_char, cfg[13]=e_gap,
// cfg[14]=i_on, cfg[15]=i_char, cfg[16]=i_gap,
// cfg[17]=n_on, cfg[18]=n_char, cfg[19]=n_width,
// cfg[20]=s_on, cfg[21]=s_char,
// cfg[22]=first_page, cfg[23]=last_page (0 = unlimited),
// cfg[24]=hdr_override (0/1), cfg[25]=use_hdr (effective),
// cfg[26]=col_width, cfg[27]=body_cap (lines per page / col).

fn emit_header(
  out: &mut [u8],
  pos: &mut [usize],
  date_buf: &[u8],
  date_len: usize,
  hdr_buf: &[u8],
  hdr_len: usize,
  offset: usize,
  page_num: u64
) -> bool
  requires pos.len() >= 1usize
  requires date_len <= date_buf.len()
  requires hdr_len <= hdr_buf.len()
{
  if !out_byte(out, pos, 10u8) { return false }
  if !out_byte(out, pos, 10u8) { return false }
  if offset > 0usize {
    if !out_repeat(out, pos, 32u8, offset) { return false }
  }
  if !out_bytes(out, pos, date_buf, 0usize, date_len) { return false }
  if !out_byte(out, pos, 32u8) { return false }
  if hdr_len > 0usize {
    if !out_bytes(out, pos, hdr_buf, 0usize, hdr_len) { return false }
  }
  if !out_str(out, pos, " Page ") { return false }
  if !out_u64_dec(out, pos, page_num) { return false }
  if !out_byte(out, pos, 10u8) { return false }
  if !out_byte(out, pos, 10u8) { return false }
  if !out_byte(out, pos, 10u8) { return false }
  return true
}

fn emit_trailer(
  out: &mut [u8],
  pos: &mut [usize],
  form_feed: bool,
  page_len: usize,
  emitted_rows: usize
) -> bool
  requires pos.len() >= 1usize
{
  if form_feed {
    return out_byte(out, pos, 12u8)
  }
  let used: usize = 5usize + emitted_rows
  let pad: usize = if page_len > used { page_len - used } else { 0usize }
  return out_repeat(out, pos, 10u8, pad)
}

// Output tab-compression state: st[0]=ocol, st[1]=pend_sp.
fn entab_flush_spaces(
  out: &mut [u8],
  pos: &mut [usize],
  st: &mut [usize],
  i_on: bool,
  i_char: u8,
  i_gap: usize
) -> bool
  requires pos.len() >= 1usize
  requires st.len() >= 2usize
{
  let mut ocol: usize = st[0]
  let mut pend: usize = st[1]
  while pend > 0usize {
    let mut emitted_tab: bool = false
    if i_on && i_gap > 0usize && pend >= 2usize {
      let nxt: usize = ((ocol / i_gap) + 1usize) * i_gap
      let need: usize = nxt - ocol
      if pend >= need {
        if !out_byte(out, pos, i_char) { return false }
        ocol = nxt
        pend = pend - need
        emitted_tab = true
      }
    }
    if !emitted_tab {
      if !out_byte(out, pos, 32u8) { return false }
      ocol = ocol + 1usize
      pend = pend - 1usize
    }
  }
  st[0] = ocol
  st[1] = 0usize
  return true
}

fn entab_putc(
  out: &mut [u8],
  pos: &mut [usize],
  st: &mut [usize],
  ch: u8,
  i_on: bool,
  i_char: u8,
  i_gap: usize
) -> bool
  requires pos.len() >= 1usize
  requires st.len() >= 2usize
{
  if ch == 32u8 {
    st[1] = st[1] + 1usize
    return true
  }
  if ch == 9u8 {
    // Emit buffered spaces before raw tab (for literal -n tab separator).
    let pend: usize = st[1]
    if pend > 0usize {
      if !entab_flush_spaces(out, pos, st, i_on, i_char, i_gap) { return false }
    }
    if !out_byte(out, pos, 9u8) { return false }
    let ocol: usize = st[0]
    st[0] = ((ocol / 8usize) + 1usize) * 8usize
    return true
  }
  if ch == 8u8 {
    if st[1] > 0usize {
      if !entab_flush_spaces(out, pos, st, i_on, i_char, i_gap) { return false }
    }
    if !out_byte(out, pos, 8u8) { return false }
    st[0] = st[0] + 1usize
    return true
  }
  if st[1] > 0usize {
    if !entab_flush_spaces(out, pos, st, i_on, i_char, i_gap) { return false }
  }
  if !out_byte(out, pos, ch) { return false }
  if ch >= 32u8 && ch != 127u8 {
    st[0] = st[0] + 1usize
  }
  return true
}

// Emit right-aligned line number of exact `n_width` digits (truncated on left if overflow).
fn emit_linenum(
  out: &mut [u8],
  pos: &mut [usize],
  st: &mut [usize],
  num: u64,
  n_width: usize,
  n_char: u8,
  i_on: bool,
  i_char: u8,
  i_gap: usize
) -> bool
  requires pos.len() >= 1usize
  requires st.len() >= 2usize
{
  region r {
    let mut digs = alloc<u8>(24usize) in r
    let mut v: u64 = num
    let mut dlen: usize = 0usize
    if v == 0u64 {
      digs[0] = 48u8
      dlen = 1usize
    } else {
      while v > 0u64 && dlen < digs.len() {
        digs[dlen] = 48u8 + ((v % 10u64) as u8)
        v = v / 10u64
        dlen = dlen + 1usize
      }
    }
    let show: usize = if dlen > n_width { n_width } else { dlen }
    let pad: usize = if n_width > show { n_width - show } else { 0usize }
    let mut pi: usize = 0usize
    while pi < pad {
      if !entab_putc(out, pos, st, 32u8, i_on, i_char, i_gap) { return false }
      pi = pi + 1usize
    }
    let mut si: usize = show
    while si > 0usize {
      si = si - 1usize
      if si < digs.len() {
        if !entab_putc(out, pos, st, digs[si], i_on, i_char, i_gap) { return false }
      }
    }
    if !entab_putc(out, pos, st, n_char, i_on, i_char, i_gap) { return false }
    return true
  }
}

// Emit text of one column (or full single-col line), with optional -e tab expansion
// and optional max_cols truncation (use max_cols == 0 when unlimited? pass has_limit bool).
// Returns display column count consumed (starting from 0).
fn emit_col_text(
  out: &mut [u8],
  pos: &mut [usize],
  st: &mut [usize],
  src: &[u8],
  off: usize,
  len: usize,
  e_on: bool,
  e_char: u8,
  e_gap: usize,
  i_on: bool,
  i_char: u8,
  i_gap: usize,
  has_limit: bool,
  max_cols: usize
) -> i64
  requires pos.len() >= 1usize
  requires st.len() >= 2usize
  requires off <= src.len()
  requires len <= src.len() - off
{
  let mut ccol: usize = 0usize
  let send: usize = off + len
  let mut si: usize = off
  while si < send && si < src.len() {
    let ch: u8 = src[si]
    if e_on && ch == e_char && e_gap > 0usize {
      let nxt: usize = ((ccol / e_gap) + 1usize) * e_gap
      let mut sp: usize = nxt - ccol
      while sp > 0usize {
        if has_limit && ccol >= max_cols {
          return ccol as i64
        }
        if !entab_putc(out, pos, st, 32u8, i_on, i_char, i_gap) { return -1i64 }
        ccol = ccol + 1usize
        sp = sp - 1usize
      }
    } else if ch == 8u8 {
      if has_limit && ccol >= max_cols {
        return ccol as i64
      }
      if !entab_putc(out, pos, st, 8u8, i_on, i_char, i_gap) { return -1i64 }
      ccol = ccol + 1usize
    } else if ch == 9u8 {
      if has_limit && ccol >= max_cols {
        return ccol as i64
      }
      if !entab_putc(out, pos, st, 9u8, i_on, i_char, i_gap) { return -1i64 }
      ccol = ((ccol / 8usize) + 1usize) * 8usize
    } else if ch >= 32u8 && ch != 127u8 {
      if has_limit && ccol >= max_cols {
        return ccol as i64
      }
      if !entab_putc(out, pos, st, ch, i_on, i_char, i_gap) { return -1i64 }
      ccol = ccol + 1usize
    } else {
      if !entab_putc(out, pos, st, ch, i_on, i_char, i_gap) { return -1i64 }
    }
    si = si + 1usize
  }
  return ccol as i64
}

// Fast-path single-column -t stream (no -e/-i/-n/-o/-d/-F/+page):
// raw 64 KiB copy, ensuring trailing newline if file is non-empty.
fn run_raw_passthrough(fd: i32, in_buf: &mut [u8], out_buf: &mut [u8]) -> bool {
  let mut last_byte: u8 = 10u8
  let mut any_bytes: bool = false
  let icap: usize = in_buf.len()
  if icap == 0usize {
    return false
  }
  while true {
    let n: i64 = read_fd_range(fd, in_buf, icap)
    if n < 0i64 {
      return false
    }
    if n == 0i64 {
      break
    }
    let nu: usize = n as usize
    if nu > icap {
      return false
    }
    any_bytes = true
    last_byte = in_buf[nu - 1usize]
    if 0usize <= in_buf.len() && nu <= in_buf.len() - 0usize {
      if !write_all_fd(1i32, in_buf, 0usize, nu) {
        return false
      }
    } else {
      return false
    }
  }
  if any_bytes && last_byte != 10u8 {
    if 0usize < out_buf.len() {
      out_buf[0] = 10u8
      return write_all_fd(1i32, out_buf, 0usize, 1usize)
    }
    return false
  }
  return true
}

// ---------- Buffered Line Reader (64 KiB + dynamic overflow) ----------

// Reader state rs[0]=buf_pos, rs[1]=buf_len, rs[2]=eof(0/1).
// Returns: 1 = line ready in dst (out_len[0] bytes, without '\n'), 0 = EOF, -1 = error.
fn reader_next_line(
  fd: i32,
  in_buf: &mut [u8],
  rs: &mut [usize],
  dst: &mut [u8],
  out_len: &mut [usize]
) -> i32
  requires rs.len() >= 3usize
  requires out_len.len() >= 1usize
{
  let mut dlen: usize = 0usize
  let icap: usize = in_buf.len()
  let dcap: usize = dst.len()
  while true {
    let bpos: usize = rs[0]
    let blen: usize = rs[1]
    if bpos < blen && blen <= icap && blen <= in_buf.len() {
      let nl: usize = find_nl_swar(in_buf, bpos, blen)
      if nl < blen {
        let seg: usize = nl - bpos
        if dlen + seg > dcap {
          // Return overflow sentinel -2 so caller can grow dst.
          return -2i32
        }
        if seg > 0usize && dlen <= dst.len() && seg <= dst.len() - dlen && bpos <= in_buf.len() && seg <= in_buf.len() - bpos {
          copy_slice(dst, dlen, in_buf, bpos, seg)
        }
        dlen = dlen + seg
        rs[0] = nl + 1usize
        out_len[0] = dlen
        return 1i32
      } else {
        let seg: usize = blen - bpos
        if dlen + seg > dcap {
          return -2i32
        }
        if seg > 0usize && dlen <= dst.len() && seg <= dst.len() - dlen && bpos <= in_buf.len() && seg <= in_buf.len() - bpos {
          copy_slice(dst, dlen, in_buf, bpos, seg)
        }
        dlen = dlen + seg
        rs[0] = blen
      }
    }
    if rs[2] != 0usize {
      if dlen > 0usize {
        out_len[0] = dlen
        return 1i32
      }
      return 0i32
    }
    if icap == 0usize {
      return -1i32
    }
    let nr: i64 = read_fd_range(fd, in_buf, icap)
    if nr < 0i64 {
      return -1i32
    }
    if nr == 0i64 {
      rs[0] = 0usize
      rs[1] = 0usize
      rs[2] = 1usize
      if dlen > 0usize {
        out_len[0] = dlen
        return 1i32
      }
      return 0i32
    }
    rs[0] = 0usize
    rs[1] = nr as usize
  }
  return 0i32
}

// Fast single-column line reader yielding a slice directly inside in_buf when possible
// (no copy for normal lines < 64 KiB). For lines spanning buffer refills, copies into ovf.
// out_span[0]=off, out_span[1]=len, out_span[2]=in_ovf(0/1).
// Returns: 1=line, 0=EOF, -1=IO error.
fn stream_next_line_fast(
  fd: i32,
  in_buf: &mut [u8],
  rs: &mut [usize],
  ovf_buf: &mut [u8],
  out_span: &mut [usize]
) -> i32
  requires rs.len() >= 3usize
  requires out_span.len() >= 3usize
{
  let icap: usize = in_buf.len()
  let ocap: usize = ovf_buf.len()
  if rs[0] < rs[1] && rs[1] <= icap {
    let bpos: usize = rs[0]
    let blen: usize = rs[1]
    if bpos <= blen && blen <= in_buf.len() {
      let nl: usize = find_nl_swar(in_buf, bpos, blen)
      if nl < blen {
        out_span[0] = bpos
        out_span[1] = nl - bpos
        out_span[2] = 0usize
        rs[0] = nl + 1usize
        return 1i32
      }
    }
  }
  let mut dlen: usize = 0usize
  while true {
    let bpos: usize = rs[0]
    let blen: usize = rs[1]
    if bpos < blen && blen <= icap && blen <= in_buf.len() {
      let nl: usize = find_nl_swar(in_buf, bpos, blen)
      if nl < blen {
        if dlen == 0usize {
          out_span[0] = bpos
          out_span[1] = nl - bpos
          out_span[2] = 0usize
          rs[0] = nl + 1usize
          return 1i32
        }
        let seg: usize = nl - bpos
        if dlen + seg > ocap {
          return -1i32
        }
        if seg > 0usize && dlen <= ovf_buf.len() && seg <= ovf_buf.len() - dlen && bpos <= in_buf.len() && seg <= in_buf.len() - bpos {
          copy_slice(ovf_buf, dlen, in_buf, bpos, seg)
        }
        dlen = dlen + seg
        rs[0] = nl + 1usize
        out_span[0] = 0usize
        out_span[1] = dlen
        out_span[2] = 1usize
        return 1i32
      } else {
        let seg: usize = blen - bpos
        if dlen + seg > ocap {
          return -1i32
        }
        if seg > 0usize && dlen <= ovf_buf.len() && seg <= ovf_buf.len() - dlen && bpos <= in_buf.len() && seg <= in_buf.len() - bpos {
          copy_slice(ovf_buf, dlen, in_buf, bpos, seg)
        }
        dlen = dlen + seg
        rs[0] = blen
      }
    }
    if rs[2] != 0usize {
      if dlen > 0usize {
        out_span[0] = 0usize
        out_span[1] = dlen
        out_span[2] = 1usize
        return 1i32
      }
      return 0i32
    }
    if icap == 0usize {
      return -1i32
    }
    let nr: i64 = read_fd_range(fd, in_buf, icap)
    if nr < 0i64 {
      return -1i32
    }
    if nr == 0i64 {
      rs[0] = 0usize
      rs[1] = 0usize
      rs[2] = 1usize
      if dlen > 0usize {
        out_span[0] = 0usize
        out_span[1] = dlen
        out_span[2] = 1usize
        return 1i32
      }
      return 0i32
    }
    rs[0] = 0usize
    rs[1] = nr as usize
  }
  return 0i32
}

// ---------- Single-column streaming processor ----------

fn emit_single_line(
  out_buf: &mut [u8],
  out_pos: &mut [usize],
  st: &mut [usize],
  src: &[u8],
  off: usize,
  len: usize,
  cfg: &[usize],
  line_num: u64
) -> bool
  requires out_pos.len() >= 1usize
  requires st.len() >= 2usize
  requires off <= src.len()
  requires len <= src.len() - off
  requires cfg.len() >= 28usize
{
  let offset: usize = cfg[3]
  let e_on: bool = cfg[11] != 0usize
  let e_char: u8 = cfg[12] as u8
  let e_gap: usize = cfg[13]
  let i_on: bool = cfg[14] != 0usize
  let i_char: u8 = cfg[15] as u8
  let i_gap: usize = cfg[16]
  let n_on: bool = cfg[17] != 0usize
  let n_char: u8 = cfg[18] as u8
  let n_width: usize = cfg[19]
  let double_sp: bool = cfg[6] != 0usize

  if !e_on && !i_on && !n_on && offset == 0usize {
    if !out_bytes(out_buf, out_pos, src, off, len) { return false }
    if !out_byte(out_buf, out_pos, 10u8) { return false }
    if double_sp {
      if !out_byte(out_buf, out_pos, 10u8) { return false }
    }
    return true
  }

  st[0] = 0usize
  st[1] = 0usize
  if offset > 0usize {
    if !out_repeat(out_buf, out_pos, 32u8, offset) { return false }
    st[0] = offset
  }
  if n_on {
    if !emit_linenum(out_buf, out_pos, st, line_num, n_width, n_char, i_on, i_char, i_gap) {
      return false
    }
  }
  let rc: i64 = emit_col_text(
    out_buf, out_pos, st, src, off, len,
    e_on, e_char, e_gap, i_on, i_char, i_gap,
    false, 0usize
  )
  if rc < 0i64 { return false }
  if st[1] > 0usize {
    if !entab_flush_spaces(out_buf, out_pos, st, i_on, i_char, i_gap) { return false }
  }
  if !out_byte(out_buf, out_pos, 10u8) { return false }
  if double_sp {
    if !out_byte(out_buf, out_pos, 10u8) { return false }
  }
  return true
}

fn process_single_col(
  fd: i32,
  date_buf: &[u8],
  date_len: usize,
  hdr_buf: &[u8],
  hdr_len: usize,
  cfg: &[usize],
  in_buf: &mut [u8],
  out_buf: &mut [u8],
  out_pos: &mut [usize],
  ovf_buf: &mut [u8]
) -> bool
  requires date_len <= date_buf.len()
  requires hdr_len <= hdr_buf.len()
  requires cfg.len() >= 28usize
  requires out_pos.len() >= 1usize
{
  let page_len: usize = cfg[0]
  let offset: usize = cfg[3]
  let double_sp: bool = cfg[6] != 0usize
  let form_feed: bool = cfg[7] != 0usize
  let first_page: u64 = cfg[22] as u64
  let last_page: u64 = cfg[23] as u64
  let use_hdr: bool = cfg[25] != 0usize
  let body_cap: usize = cfg[27]
  let e_on: bool = cfg[11] != 0usize
  let i_on: bool = cfg[14] != 0usize
  let n_on: bool = cfg[17] != 0usize

  if !use_hdr && !double_sp && !form_feed && first_page <= 1u64 && !e_on && !i_on && !n_on && offset == 0usize {
    if !out_flush(out_buf, out_pos) { return false }
    return run_raw_passthrough(fd, in_buf, out_buf)
  }

  region r {
    let mut rs = alloc<usize>(3usize) in r
    let mut span = alloc<usize>(3usize) in r
    let mut st = alloc<usize>(2usize) in r
    rs[0] = 0usize
    rs[1] = 0usize
    rs[2] = 0usize

    let mut page: u64 = 1u64
    let mut line_num: u64 = 1u64
    let mut row_in_page: usize = 0usize
    let mut page_open: bool = false
    let mut any_emitted: bool = false
    let step: usize = if double_sp { 2usize } else { 1usize }

    while true {
      let lr: i32 = stream_next_line_fast(fd, in_buf, rs, ovf_buf, span)
      if lr < 0i32 { return false }
      if lr == 0i32 { break }

      let in_ovf: bool = span[2] != 0usize
      let loff: usize = span[0]
      let llen: usize = span[1]

      let show_page: bool = (page >= first_page) && (last_page == 0u64 || page <= last_page)
      if !use_hdr && first_page > 1u64 {
        // Apple: with -t and +first>1, emits nothing.
        line_num = line_num + 1u64
      } else if show_page {
        if use_hdr && !page_open {
          if !emit_header(out_buf, out_pos, date_buf, date_len, hdr_buf, hdr_len, offset, page) {
            return false
          }
          page_open = true
          any_emitted = true
        } else if !use_hdr {
          any_emitted = true
        }
        if !in_ovf {
          if loff <= in_buf.len() && llen <= in_buf.len() - loff {
            if !emit_single_line(out_buf, out_pos, st, in_buf, loff, llen, cfg, line_num) {
              return false
            }
          }
        } else {
          if loff <= ovf_buf.len() && llen <= ovf_buf.len() - loff {
            if !emit_single_line(out_buf, out_pos, st, ovf_buf, loff, llen, cfg, line_num) {
              return false
            }
          }
        }
        line_num = line_num + 1u64
        row_in_page = row_in_page + 1usize
        if use_hdr && row_in_page >= body_cap {
          if !emit_trailer(out_buf, out_pos, form_feed, page_len, row_in_page * step) {
            return false
          }
          page_open = false
          row_in_page = 0usize
          page = page + 1u64
          if last_page > 0u64 && page > last_page {
            break
          }
        }
      } else {
        line_num = line_num + 1u64
        row_in_page = row_in_page + 1usize
        if use_hdr && row_in_page >= body_cap {
          row_in_page = 0usize
          page = page + 1u64
          if last_page > 0u64 && page > last_page {
            break
          }
        }
      }
    }

    if use_hdr && page_open {
      if !emit_trailer(out_buf, out_pos, form_feed, page_len, row_in_page * step) {
        return false
      }
    } else if !use_hdr && form_feed && any_emitted {
      if !out_byte(out_buf, out_pos, 12u8) { return false }
    }
    return true
  }
}

// ---------- Multi-column & Merge row emission ----------

// Emit a single formatted row from flat line storage `data` with `col_offs[c]`, `col_lens[c]`, `col_has[c]`.
// `col_lnums[c]` holds the 1-based line number for column c.
fn emit_multi_row(
  out_buf: &mut [u8],
  out_pos: &mut [usize],
  st: &mut [usize],
  data: &[u8],
  col_offs: &[usize],
  col_lens: &[usize],
  col_has: &[u8],
  col_lnums: &[u64],
  ncols: usize,
  last_nonempty: usize,
  force_sep_cols: usize,
  cfg: &[usize]
) -> bool
  requires out_pos.len() >= 1usize
  requires st.len() >= 2usize
  requires ncols <= col_offs.len()
  requires ncols <= col_lens.len()
  requires ncols <= col_has.len()
  requires ncols <= col_lnums.len()
  requires cfg.len() >= 28usize
{
  let offset: usize = cfg[3]
  let double_sp: bool = cfg[6] != 0usize
  let merge: bool = cfg[8] != 0usize
  let e_on: bool = cfg[11] != 0usize
  let e_char: u8 = cfg[12] as u8
  let e_gap: usize = cfg[13]
  let i_on: bool = cfg[14] != 0usize
  let i_char: u8 = cfg[15] as u8
  let i_gap: usize = cfg[16]
  let n_on: bool = cfg[17] != 0usize
  let n_char: u8 = cfg[18] as u8
  let n_width: usize = cfg[19]
  let s_on: bool = cfg[20] != 0usize
  let s_char: u8 = cfg[21] as u8
  let col_width: usize = cfg[26]

  let emit_cols: usize = if force_sep_cols > last_nonempty { force_sep_cols } else { last_nonempty }
  if emit_cols == 0usize {
    return true
  }

  st[0] = 0usize
  st[1] = 0usize
  if offset > 0usize {
    if !out_repeat(out_buf, out_pos, 32u8, offset) { return false }
    st[0] = offset
  }

  let num_prefix: usize = if n_on { n_width + 1usize } else { 0usize }
  let mut c: usize = 0usize
  while c < emit_cols {
    let is_last: bool = (c + 1usize) >= emit_cols
    let has_c: bool = col_has[c] != 0u8
    let show_num: bool = n_on && (!merge || c == 0usize) && has_c
    // Apple quirk: in -m mode with -n, col_width already had num_prefix deducted from total width,
    // so column 0 gets FULL col_width text characters and pads to num_prefix + col_width + 1.
    let text_limit: usize = if show_num && !merge {
      if col_width > num_prefix { col_width - num_prefix } else { 0usize }
    } else {
      col_width
    }
    let col_target: usize = if merge && n_on && c == 0usize {
      num_prefix + col_width + 1usize
    } else {
      col_width + 1usize
    }

    let mut used_col: usize = 0usize
    if show_num {
      if !emit_linenum(out_buf, out_pos, st, col_lnums[c], n_width, n_char, i_on, i_char, i_gap) {
        return false
      }
      used_col = num_prefix
    }

    if has_c {
      let loff: usize = col_offs[c]
      let llen: usize = col_lens[c]
      if loff <= data.len() && llen <= data.len() - loff {
        let rc: i64 = emit_col_text(
          out_buf, out_pos, st, data, loff, llen,
          e_on, e_char, e_gap, i_on, i_char, i_gap,
          true, text_limit
        )
        if rc < 0i64 { return false }
        used_col = used_col + (rc as usize)
      }
    }

    if !is_last {
      if s_on {
        if st[1] > 0usize {
          if !entab_flush_spaces(out_buf, out_pos, st, i_on, i_char, i_gap) { return false }
        }
        if !entab_putc(out_buf, out_pos, st, s_char, false, i_char, i_gap) { return false }
      } else {
        // Pad to col_target (at least 1 space gap).
        let pad: usize = if col_target > used_col { col_target - used_col } else { 1usize }
        let mut pi: usize = 0usize
        while pi < pad {
          if !entab_putc(out_buf, out_pos, st, 32u8, i_on, i_char, i_gap) { return false }
          pi = pi + 1usize
        }
      }
    }
    c = c + 1usize
  }
  if st[1] > 0usize {
    if !entab_flush_spaces(out_buf, out_pos, st, i_on, i_char, i_gap) { return false }
  }
  if !out_byte(out_buf, out_pos, 10u8) { return false }
  if double_sp {
    if !out_byte(out_buf, out_pos, 10u8) { return false }
  }
  return true
}

// Helper: compute last non-empty column (1-based) and emit a page of `nlines` lines
// stored in `data`, `offs[0..nlines]`, `lens[0..nlines]`.
fn emit_col_block(
  out_buf: &mut [u8],
  out_pos: &mut [usize],
  st: &mut [usize],
  data: &[u8],
  offs: &[usize],
  lens: &[usize],
  nlines: usize,
  base_lnum: u64,
  cfg: &[usize]
) -> bool
  requires out_pos.len() >= 1usize
  requires st.len() >= 2usize
  requires nlines <= offs.len()
  requires nlines <= lens.len()
  requires cfg.len() >= 28usize
{
  let ncols: usize = cfg[4]
  let across: bool = cfg[5] != 0usize
  let s_on: bool = cfg[20] != 0usize
  if nlines == 0usize {
    return true
  }
  let rows: usize = (nlines + ncols - 1usize) / ncols
  region r {
    let mut co = alloc<usize>(ncols) in r
    let mut cl = alloc<usize>(ncols) in r
    let mut ch = alloc<u8>(ncols) in r
    let mut ln = alloc<u64>(ncols) in r

    let mut row: usize = 0usize
    while row < rows {
      let mut last_ne: usize = 0usize
      let mut c: usize = 0usize
      while c < ncols {
        let idx: usize = if across { row * ncols + c } else { c * rows + row }
        if idx < nlines {
          co[c] = offs[idx]
          cl[c] = lens[idx]
          ch[c] = 1u8
          ln[c] = base_lnum + (idx as u64)
          last_ne = c + 1usize
        } else {
          co[c] = 0usize
          cl[c] = 0usize
          ch[c] = 0u8
          ln[c] = 0u64
        }
        c = c + 1usize
      }
      // Apple quirk: vertical -s emits trailing separator for columns that exist on row 0.
      let mut force_sep: usize = 0usize
      if s_on && !across && row > 0usize {
        let mut fc: usize = 0usize
        while fc < ncols {
          let idx0: usize = fc * rows
          if idx0 < nlines {
            force_sep = fc + 1usize
          }
          fc = fc + 1usize
        }
      }
      if !emit_multi_row(out_buf, out_pos, st, data, co, cl, ch, ln, ncols, last_ne, force_sep, cfg) {
        return false
      }
      row = row + 1usize
    }
    return true
  }
}

fn process_multi_col(
  fd: i32,
  date_buf: &[u8],
  date_len: usize,
  hdr_buf: &[u8],
  hdr_len: usize,
  cfg: &[usize],
  in_buf: &mut [u8],
  out_buf: &mut [u8],
  out_pos: &mut [usize],
  errbuf: &mut [u8]
) -> bool
  requires date_len <= date_buf.len()
  requires hdr_len <= hdr_buf.len()
  requires cfg.len() >= 28usize
  requires out_pos.len() >= 1usize
{
  let page_len: usize = cfg[0]
  let offset: usize = cfg[3]
  let ncols: usize = cfg[4]
  let across: bool = cfg[5] != 0usize
  let double_sp: bool = cfg[6] != 0usize
  let form_feed: bool = cfg[7] != 0usize
  let n_on: bool = cfg[17] != 0usize
  let n_width: usize = cfg[19]
  let first_page: u64 = cfg[22] as u64
  let last_page: u64 = cfg[23] as u64
  let use_hdr: bool = cfg[25] != 0usize
  let col_width: usize = cfg[26]
  let body_cap: usize = cfg[27]
  let step: usize = if double_sp { 2usize } else { 1usize }

  // Apple quirk: if -n makes text width <= 0 in multi-column, fail with rc=1 and stderr.
  if n_on && col_width <= n_width + 1usize {
    emit_err_msg(errbuf, "page width is too small for multiple columns", true)
    return false
  }
  if !use_hdr && first_page > 1u64 {
    return true
  }

  region r {
    let mut rs = alloc<usize>(3usize) in r
    let mut st = alloc<usize>(2usize) in r
    let mut olen = alloc<usize>(1usize) in r
    rs[0] = 0usize
    rs[1] = 0usize
    rs[2] = 0usize

    let mut dcap: usize = 65536usize
    let mut data = alloc<u8>(dcap) in r
    let mut lcap: usize = 1024usize
    let mut offs = alloc<usize>(lcap) in r
    let mut lens = alloc<usize>(lcap) in r
    let mut line_cap: usize = 4096usize
    let mut line_buf = alloc<u8>(line_cap) in r
    let max_data_cap: usize = 268435456usize
    let max_lines_cap: usize = 8388608usize

    // Apple chunks -col even with -t by page_len * ncols (or ncols for -a -t).
    let page_lines: usize = if use_hdr {
      body_cap * ncols
    } else if across {
      ncols
    } else {
      page_len * ncols
    }

    let mut page: u64 = 1u64
    let mut base_lnum: u64 = 1u64
    let mut any_emitted: bool = false
    let mut eof_hit: bool = false

    // Apple quirk: with +first>1 in paged multi-col mode, skip body_cap lines per skipped page
    // (NOT body_cap * ncols lines).
    if use_hdr && first_page > 1u64 {
      while page < first_page && !eof_hit {
        let mut skipped: usize = 0usize
        while skipped < body_cap {
          let mut lres: i32 = reader_next_line(fd, in_buf, rs, line_buf, olen)
          while lres == -2i32 {
            if line_cap >= max_data_cap {
              emit_err_msg(errbuf, "line exceeds memory limit", false)
              return false
            }
            let ncap: usize = if line_cap * 2usize <= max_data_cap { line_cap * 2usize } else { max_data_cap }
            let mut nlb = alloc<u8>(ncap) in r
            if line_cap <= nlb.len() && line_cap <= line_buf.len() {
              copy_u8_slice(nlb, line_buf, line_cap)
            }
            line_buf = nlb
            line_cap = ncap
            lres = reader_next_line(fd, in_buf, rs, line_buf, olen)
          }
          if lres < 0i32 {
            emit_err_msg(errbuf, "read error", false)
            return false
          }
          if lres == 0i32 {
            eof_hit = true
            break
          }
          skipped = skipped + 1usize
          base_lnum = base_lnum + 1u64
        }
        page = page + 1u64
      }
    }

    while !eof_hit {
      let mut dused: usize = 0usize
      let mut nlines: usize = 0usize
      while true {
        if page_lines > 0usize && nlines >= page_lines {
          break
        }
        let mut lres: i32 = reader_next_line(fd, in_buf, rs, line_buf, olen)
        while lres == -2i32 {
          if line_cap >= max_data_cap {
            emit_err_msg(errbuf, "line exceeds memory limit", false)
            return false
          }
          let ncap: usize = if line_cap * 2usize <= max_data_cap { line_cap * 2usize } else { max_data_cap }
          let mut nlb = alloc<u8>(ncap) in r
          if line_cap <= nlb.len() && line_cap <= line_buf.len() {
            copy_u8_slice(nlb, line_buf, line_cap)
          }
          line_buf = nlb
          line_cap = ncap
          lres = reader_next_line(fd, in_buf, rs, line_buf, olen)
        }
        if lres < 0i32 {
          emit_err_msg(errbuf, "read error", false)
          return false
        }
        if lres == 0i32 {
          eof_hit = true
          break
        }
        let ll: usize = olen[0]
        if nlines >= lcap {
          if lcap >= max_lines_cap {
            emit_err_msg(errbuf, "input exceeds line limit", false)
            return false
          }
          let nlcap: usize = if lcap * 2usize <= max_lines_cap { lcap * 2usize } else { max_lines_cap }
          let mut noffs = alloc<usize>(nlcap) in r
          let mut nlens = alloc<usize>(nlcap) in r
          if nlines <= noffs.len() && nlines <= offs.len() {
            copy_usize_slice(noffs, offs, nlines)
          }
          if nlines <= nlens.len() && nlines <= lens.len() {
            copy_usize_slice(nlens, lens, nlines)
          }
          offs = noffs
          lens = nlens
          lcap = nlcap
        }
        while dused + ll > dcap {
          if dcap >= max_data_cap {
            emit_err_msg(errbuf, "input exceeds memory limit", false)
            return false
          }
          let ndcap: usize = if dcap * 2usize <= max_data_cap { dcap * 2usize } else { max_data_cap }
          let mut nd = alloc<u8>(ndcap) in r
          if dused <= nd.len() && dused <= data.len() {
            copy_u8_slice(nd, data, dused)
          }
          data = nd
          dcap = ndcap
        }
        if ll > 0usize && dused <= data.len() && ll <= data.len() - dused && 0usize <= line_buf.len() && ll <= line_buf.len() - 0usize {
          copy_slice(data, dused, line_buf, 0usize, ll)
        }
        if nlines < offs.len() && nlines < lens.len() {
          offs[nlines] = dused
          lens[nlines] = ll
        }
        dused = dused + ll
        nlines = nlines + 1usize
      }

      if nlines == 0usize {
        break
      }

      let show_page: bool = (page >= first_page) && (last_page == 0u64 || page <= last_page)
      if show_page {
        any_emitted = true
        if use_hdr {
          if !emit_header(out_buf, out_pos, date_buf, date_len, hdr_buf, hdr_len, offset, page) {
            return false
          }
        }
        if nlines <= offs.len() && nlines <= lens.len() {
          if !emit_col_block(out_buf, out_pos, st, data, offs, lens, nlines, base_lnum, cfg) {
            return false
          }
        }
        if use_hdr {
          let rows: usize = (nlines + ncols - 1usize) / ncols
          if !emit_trailer(out_buf, out_pos, form_feed, page_len, rows * step) {
            return false
          }
        }
      }
      base_lnum = base_lnum + (nlines as u64)
      if use_hdr {
        page = page + 1u64
        if last_page > 0u64 && page > last_page {
          break
        }
      }
    }
    if !use_hdr && form_feed && any_emitted {
      if !out_byte(out_buf, out_pos, 12u8) { return false }
    }
    return true
  }
}

// ---------- Merge (-m) streaming processor (up to 32 files) ----------

fn process_merge(
  fds: &[i32],
  nfiles: usize,
  date_buf: &[u8],
  date_len: usize,
  hdr_buf: &[u8],
  hdr_len: usize,
  cfg: &[usize],
  out_buf: &mut [u8],
  out_pos: &mut [usize],
  errbuf: &mut [u8]
) -> bool
  requires nfiles <= fds.len()
  requires date_len <= date_buf.len()
  requires hdr_len <= hdr_buf.len()
  requires cfg.len() >= 28usize
  requires out_pos.len() >= 1usize
{
  let page_len: usize = cfg[0]
  let offset: usize = cfg[3]
  let double_sp: bool = cfg[6] != 0usize
  let form_feed: bool = cfg[7] != 0usize
  let first_page: u64 = cfg[22] as u64
  let last_page: u64 = cfg[23] as u64
  let use_hdr: bool = cfg[25] != 0usize
  let body_cap: usize = cfg[27]
  let step: usize = if double_sp { 2usize } else { 1usize }

  if nfiles == 0usize {
    return true
  }
  if !use_hdr && first_page > 1u64 {
    return true
  }

  region r {
    let fbuf_cap: usize = 8192usize
    let mut fbufs = alloc<u8>(nfiles * fbuf_cap) in r
    let mut rd_pos = alloc<usize>(nfiles) in r
    let mut rd_len = alloc<usize>(nfiles) in r
    let mut rd_eof = alloc<u8>(nfiles) in r
    let mut tmp_rs = alloc<usize>(3usize) in r
    let mut tmp_in = alloc<u8>(fbuf_cap) in r
    let mut line_cap: usize = 4096usize
    let mut line_buf = alloc<u8>(line_cap) in r
    let mut olen = alloc<usize>(1usize) in r

    let mut dcap: usize = 32768usize
    let mut row_data = alloc<u8>(dcap) in r
    let mut col_offs = alloc<usize>(nfiles) in r
    let mut col_lens = alloc<usize>(nfiles) in r
    let mut col_has = alloc<u8>(nfiles) in r
    let mut col_lnums = alloc<u64>(nfiles) in r
    let mut st = alloc<usize>(2usize) in r

    let max_data_cap: usize = 67108864usize

    let mut page: u64 = 1u64
    let mut line_num: u64 = 1u64
    let mut row_in_page: usize = 0usize
    let mut page_open: bool = false
    let mut any_emitted: bool = false

    while true {
      let mut dused: usize = 0usize
      let mut last_ne: usize = 0usize
      let mut fi: usize = 0usize
      while fi < nfiles {
        let base: usize = fi * fbuf_cap
        if base <= fbufs.len() && fbuf_cap <= fbufs.len() - base && fbuf_cap <= tmp_in.len() {
          copy_slice(tmp_in, 0usize, fbufs, base, fbuf_cap)
        }
        tmp_rs[0] = rd_pos[fi]
        tmp_rs[1] = rd_len[fi]
        tmp_rs[2] = rd_eof[fi] as usize

        let mut lres: i32 = reader_next_line(fds[fi], tmp_in, tmp_rs, line_buf, olen)
        while lres == -2i32 {
          if line_cap >= max_data_cap {
            emit_err_msg(errbuf, "line exceeds memory limit", false)
            return false
          }
          let ncap: usize = if line_cap * 2usize <= max_data_cap { line_cap * 2usize } else { max_data_cap }
          let mut nlb = alloc<u8>(ncap) in r
          if line_cap <= nlb.len() && line_cap <= line_buf.len() {
            copy_u8_slice(nlb, line_buf, line_cap)
          }
          line_buf = nlb
          line_cap = ncap
          lres = reader_next_line(fds[fi], tmp_in, tmp_rs, line_buf, olen)
        }
        if lres < 0i32 {
          emit_err_msg(errbuf, "read error", false)
          return false
        }
        if base <= fbufs.len() && fbuf_cap <= fbufs.len() - base && fbuf_cap <= tmp_in.len() {
          copy_slice(fbufs, base, tmp_in, 0usize, fbuf_cap)
        }
        rd_pos[fi] = tmp_rs[0]
        rd_len[fi] = tmp_rs[1]
        rd_eof[fi] = tmp_rs[2] as u8

        if lres == 1i32 {
          let ll: usize = olen[0]
          while dused + ll > dcap {
            if dcap >= max_data_cap {
              emit_err_msg(errbuf, "row exceeds memory limit", false)
              return false
            }
            let ndcap: usize = if dcap * 2usize <= max_data_cap { dcap * 2usize } else { max_data_cap }
            let mut nd = alloc<u8>(ndcap) in r
            if dused <= nd.len() && dused <= row_data.len() {
              copy_u8_slice(nd, row_data, dused)
            }
            row_data = nd
            dcap = ndcap
          }
          if ll > 0usize && dused <= row_data.len() && ll <= row_data.len() - dused && 0usize <= line_buf.len() && ll <= line_buf.len() - 0usize {
            copy_slice(row_data, dused, line_buf, 0usize, ll)
          }
          col_offs[fi] = dused
          col_lens[fi] = ll
          col_has[fi] = 1u8
          col_lnums[fi] = line_num
          dused = dused + ll
          last_ne = fi + 1usize
        } else {
          col_offs[fi] = 0usize
          col_lens[fi] = 0usize
          col_has[fi] = 0u8
          col_lnums[fi] = 0u64
        }
        fi = fi + 1usize
      }

      if last_ne == 0usize {
        break
      }

      let show_page: bool = (page >= first_page) && (last_page == 0u64 || page <= last_page)
      if show_page {
        if use_hdr && !page_open {
          if !emit_header(out_buf, out_pos, date_buf, date_len, hdr_buf, hdr_len, offset, page) {
            return false
          }
          page_open = true
          any_emitted = true
        } else if !use_hdr {
          any_emitted = true
        }
        if !emit_multi_row(out_buf, out_pos, st, row_data, col_offs, col_lens, col_has, col_lnums, nfiles, last_ne, 0usize, cfg) {
          return false
        }
        line_num = line_num + 1u64
        row_in_page = row_in_page + 1usize
        if use_hdr && row_in_page >= body_cap {
          if !emit_trailer(out_buf, out_pos, form_feed, page_len, row_in_page * step) {
            return false
          }
          page_open = false
          row_in_page = 0usize
          page = page + 1u64
          if last_page > 0u64 && page > last_page {
            break
          }
        }
      } else {
        line_num = line_num + 1u64
        row_in_page = row_in_page + 1usize
        if use_hdr && row_in_page >= body_cap {
          row_in_page = 0usize
          page = page + 1u64
          if last_page > 0u64 && page > last_page {
            break
          }
        }
      }
    }

    if use_hdr && page_open {
      if !emit_trailer(out_buf, out_pos, form_feed, page_len, row_in_page * step) {
        return false
      }
    } else if !use_hdr && form_feed && any_emitted {
      if !out_byte(out_buf, out_pos, 12u8) { return false }
    }
    return true
  }
}

// ---------- CLI Parsing & Main ----------

fn read_opt_value(
  argbuf: &[u8],
  apos: usize,
  alen: usize,
  ai: i64,
  argc: i64,
  valbuf: &mut [u8],
  out_vlen: &mut [usize],
  out_consumed_next: &mut [usize]
) -> bool
  requires apos <= alen
  requires alen <= argbuf.len()
  requires out_vlen.len() >= 1usize
  requires out_consumed_next.len() >= 1usize
{
  if apos < alen {
    let rem: usize = alen - apos
    if rem > valbuf.len() {
      return false
    }
    copy_slice(valbuf, 0usize, argbuf, apos, rem)
    out_vlen[0] = rem
    out_consumed_next[0] = 0usize
    return true
  }
  if ai + 1i64 < argc {
    let vn: i64 = cli_arg_bytes((ai + 1i64) as usize, valbuf)
    if vn < 0i64 || (vn as usize) > valbuf.len() {
      return false
    }
    out_vlen[0] = vn as usize
    out_consumed_next[0] = 1usize
    return true
  }
  return false
}

fn parse_attached_char_num(
  argbuf: &[u8],
  start: usize,
  alen: usize,
  default_ch: u8,
  default_num: usize,
  zero_means_default: bool,
  out_ch: &mut [usize],
  out_num: &mut [usize]
) -> bool
  requires start <= alen
  requires alen <= argbuf.len()
  requires out_ch.len() >= 1usize
  requires out_num.len() >= 1usize
{
  let mut p: usize = start
  let mut ch: u8 = default_ch
  if p < alen && !is_digit(argbuf[p]) {
    ch = argbuf[p]
    p = p + 1usize
  }
  let mut num: usize = default_num
  if p < alen {
    if !parse_usize_slice(argbuf, p, alen, out_num) {
      return false
    }
    num = out_num[0]
    if num == 0usize {
      if zero_means_default {
        num = default_num
      } else {
        return false
      }
    }
  }
  out_ch[0] = ch as usize
  out_num[0] = num
  return true
}

fn main() -> i32 {
  region r {
    let mut errbuf = alloc<u8>(4096usize) in r
    let mut argbuf = alloc<u8>(4096usize) in r
    let mut valbuf = alloc<u8>(4096usize) in r
    let mut hdr_buf = alloc<u8>(4096usize) in r
    let mut date_buf = alloc<u8>(64usize) in r
    let mut cfg = alloc<usize>(28usize) in r
    let mut pnum = alloc<usize>(1usize) in r
    let mut pch = alloc<usize>(1usize) in r
    let mut vlen = alloc<usize>(1usize) in r
    let mut cnext = alloc<usize>(1usize) in r
    let mut hdr_len: usize = 0usize

    // Defaults
    cfg[0] = 66usize   // page_len
    cfg[1] = 0usize    // width_set
    cfg[2] = 72usize   // width
    cfg[3] = 0usize    // offset
    cfg[4] = 1usize    // cols
    cfg[5] = 0usize    // across
    cfg[6] = 0usize    // double_sp
    cfg[7] = 0usize    // form_feed
    cfg[8] = 0usize    // merge
    cfg[9] = 0usize    // no_hdr (-t)
    cfg[10] = 0usize   // quiet_missing (-r)
    cfg[11] = 0usize   // e_on
    cfg[12] = 9usize   // e_char ('\t')
    cfg[13] = 8usize   // e_gap
    cfg[14] = 0usize   // i_on
    cfg[15] = 9usize   // i_char ('\t')
    cfg[16] = 8usize   // i_gap
    cfg[17] = 0usize   // n_on
    cfg[18] = 9usize   // n_char ('\t')
    cfg[19] = 5usize   // n_width
    cfg[20] = 0usize   // s_on
    cfg[21] = 9usize   // s_char ('\t')
    cfg[22] = 1usize   // first_page
    cfg[23] = 0usize   // last_page (0 = unlimited)
    cfg[24] = 0usize   // hdr_override
    cfg[25] = 1usize   // use_hdr
    cfg[26] = 72usize  // col_width
    cfg[27] = 56usize  // body_cap

    let max_files: usize = 32usize
    let path_stride: usize = 4096usize
    let mut file_paths = alloc<u8>(max_files * path_stride) in r
    let mut file_lens = alloc<usize>(max_files) in r
    let mut file_cnt: usize = 0usize

    let argc: i64 = cli_arg_count()
    let mut ai: i64 = 1i64
    let mut end_opts: bool = false
    let mut cols_set: bool = false

    while ai < argc {
      let an: i64 = cli_arg_bytes(ai as usize, argbuf)
      if an < 0i64 || (an as usize) > argbuf.len() {
        emit_err_msg(errbuf, "argument too long", false)
        return 1i32
      }
      let alen: usize = an as usize

      if !end_opts && alen == 2usize && argbuf[0] == 45u8 && argbuf[1] == 45u8 {
        end_opts = true
        ai = ai + 1i64
        continue
      }

      if !end_opts && alen >= 2usize && argbuf[0] == 45u8 && argbuf[1] == 45u8 {
        if str_eq_slice(argbuf, alen, "--help") {
          if emit_help() {
            return 0i32
          }
          return 1i32
        }
        emit_unrec_opt(errbuf, argbuf, alen)
        return 1i32
      }

      // +first[:last]
      if !end_opts && alen >= 1usize && argbuf[0] == 43u8 {
        if alen == 1usize {
          emit_err_msg(errbuf, "invalid page range '+'", true)
          return 1i32
        }
        let mut colon: usize = alen
        let mut ci: usize = 1usize
        while ci < alen {
          if argbuf[ci] == 58u8 {
            colon = ci
            break
          }
          ci = ci + 1usize
        }
        if colon >= 1usize && colon <= alen && alen <= argbuf.len() {
          if !parse_usize_slice(argbuf, 1usize, colon, pnum) || pnum[0] == 0usize {
            emit_err_msg(errbuf, "page number must be 1 or more", true)
            return 1i32
          }
          cfg[22] = pnum[0]
          if colon < alen {
            let cnext_i: usize = colon + 1usize
            if cnext_i < alen && alen <= argbuf.len() {
              if !parse_usize_slice(argbuf, cnext_i, alen, pnum) || pnum[0] < cfg[22] {
                emit_err_msg(errbuf, "invalid last page in page range", true)
                return 1i32
              }
              cfg[23] = pnum[0]
            } else {
              emit_err_msg(errbuf, "invalid last page in page range", true)
              return 1i32
            }
          }
        } else {
          emit_err_msg(errbuf, "invalid page range", true)
          return 1i32
        }
        ai = ai + 1i64
        continue
      }

      // Short flags starting with '-' (not bare "-")
      if !end_opts && alen >= 2usize && argbuf[0] == 45u8 {
        let mut p: usize = 1usize
        while p < alen {
          let ch: u8 = argbuf[p]
          if is_digit(ch) {
            let dstart: usize = p
            while p < alen && is_digit(argbuf[p]) {
              p = p + 1usize
            }
            if dstart <= p && p <= argbuf.len() {
              if !parse_usize_slice(argbuf, dstart, p, pnum) || pnum[0] == 0usize {
                emit_err_msg(errbuf, "number of columns must be 1 or more", true)
                return 1i32
              }
            } else {
              emit_err_msg(errbuf, "number of columns must be 1 or more", true)
              return 1i32
            }
            cfg[4] = pnum[0]
            cols_set = true
          } else if ch == 97u8 { // 'a'
            cfg[5] = 1usize
            p = p + 1usize
          } else if ch == 100u8 { // 'd'
            cfg[6] = 1usize
            p = p + 1usize
          } else if ch == 102u8 || ch == 70u8 { // 'f' / 'F'
            cfg[7] = 1usize
            p = p + 1usize
          } else if ch == 109u8 { // 'm'
            cfg[8] = 1usize
            p = p + 1usize
          } else if ch == 112u8 { // 'p'
            p = p + 1usize
          } else if ch == 114u8 { // 'r'
            cfg[10] = 1usize
            p = p + 1usize
          } else if ch == 116u8 { // 't'
            cfg[9] = 1usize
            p = p + 1usize
          } else if ch == 101u8 { // 'e' [ch][gap] attached
            let pn: usize = p + 1usize
            if pn <= alen && alen <= argbuf.len() {
              if !parse_attached_char_num(argbuf, pn, alen, 9u8, 8usize, true, pch, pnum) {
                emit_err_msg(errbuf, "invalid -e argument", true)
                return 1i32
              }
            } else {
              emit_err_msg(errbuf, "invalid -e argument", true)
              return 1i32
            }
            cfg[11] = 1usize
            cfg[12] = pch[0]
            cfg[13] = pnum[0]
            p = alen
          } else if ch == 105u8 { // 'i' [ch][gap] attached
            let pn: usize = p + 1usize
            if pn <= alen && alen <= argbuf.len() {
              if !parse_attached_char_num(argbuf, pn, alen, 9u8, 8usize, true, pch, pnum) {
                emit_err_msg(errbuf, "invalid -i argument", true)
                return 1i32
              }
            } else {
              emit_err_msg(errbuf, "invalid -i argument", true)
              return 1i32
            }
            cfg[14] = 1usize
            cfg[15] = pch[0]
            cfg[16] = pnum[0]
            p = alen
          } else if ch == 110u8 { // 'n' [ch][width] attached
            let pn: usize = p + 1usize
            if pn <= alen && alen <= argbuf.len() {
              if !parse_attached_char_num(argbuf, pn, alen, 9u8, 5usize, false, pch, pnum) {
                emit_err_msg(errbuf, "invalid -n argument", true)
                return 1i32
              }
            } else {
              emit_err_msg(errbuf, "invalid -n argument", true)
              return 1i32
            }
            cfg[17] = 1usize
            cfg[18] = pch[0]
            cfg[19] = pnum[0]
            p = alen
          } else if ch == 115u8 { // 's' [ch] attached
            if p + 1usize < alen {
              if p + 2usize < alen {
                emit_err_msg(errbuf, "-s separator must be a single character", true)
                return 1i32
              }
              cfg[21] = argbuf[p + 1usize] as usize
            } else {
              cfg[21] = 9usize
            }
            cfg[20] = 1usize
            p = alen
          } else if ch == 104u8 { // 'h' header
            let pn: usize = p + 1usize
            if pn <= alen && alen <= argbuf.len() {
              if !read_opt_value(argbuf, pn, alen, ai, argc, valbuf, vlen, cnext) {
                emit_missing_arg(errbuf, ch)
                return 1i32
              }
            } else {
              emit_missing_arg(errbuf, ch)
              return 1i32
            }
            let vl: usize = vlen[0]
            if vl <= hdr_buf.len() && vl <= valbuf.len() {
              copy_slice(hdr_buf, 0usize, valbuf, 0usize, vl)
            } else {
              emit_err_msg(errbuf, "header string too long", false)
              return 1i32
            }
            hdr_len = vl
            cfg[24] = 1usize
            ai = ai + (cnext[0] as i64)
            p = alen
          } else if ch == 108u8 { // 'l' lines
            let pn: usize = p + 1usize
            if pn <= alen && alen <= argbuf.len() {
              if !read_opt_value(argbuf, pn, alen, ai, argc, valbuf, vlen, cnext) {
                emit_missing_arg(errbuf, ch)
                return 1i32
              }
            } else {
              emit_missing_arg(errbuf, ch)
              return 1i32
            }
            let vl: usize = vlen[0]
            if vl <= valbuf.len() {
              if !parse_usize_slice(valbuf, 0usize, vl, pnum) || pnum[0] == 0usize {
                emit_err_msg(errbuf, "number of lines must be 1 or more", true)
                return 1i32
              }
            } else {
              emit_err_msg(errbuf, "number of lines must be 1 or more", true)
              return 1i32
            }
            cfg[0] = pnum[0]
            ai = ai + (cnext[0] as i64)
            p = alen
          } else if ch == 111u8 { // 'o' offset
            let pn: usize = p + 1usize
            if pn <= alen && alen <= argbuf.len() {
              if !read_opt_value(argbuf, pn, alen, ai, argc, valbuf, vlen, cnext) {
                emit_missing_arg(errbuf, ch)
                return 1i32
              }
            } else {
              emit_missing_arg(errbuf, ch)
              return 1i32
            }
            let vl: usize = vlen[0]
            if vl <= valbuf.len() {
              if !parse_usize_slice(valbuf, 0usize, vl, pnum) {
                emit_err_msg(errbuf, "invalid offset", true)
                return 1i32
              }
            } else {
              emit_err_msg(errbuf, "invalid offset", true)
              return 1i32
            }
            cfg[3] = pnum[0]
            ai = ai + (cnext[0] as i64)
            p = alen
          } else if ch == 119u8 { // 'w' width
            let pn: usize = p + 1usize
            if pn <= alen && alen <= argbuf.len() {
              if !read_opt_value(argbuf, pn, alen, ai, argc, valbuf, vlen, cnext) {
                emit_missing_arg(errbuf, ch)
                return 1i32
              }
            } else {
              emit_missing_arg(errbuf, ch)
              return 1i32
            }
            let vl: usize = vlen[0]
            if vl <= valbuf.len() {
              if !parse_usize_slice(valbuf, 0usize, vl, pnum) || pnum[0] == 0usize {
                emit_err_msg(errbuf, "page width must be 1 or more", true)
                return 1i32
              }
            } else {
              emit_err_msg(errbuf, "page width must be 1 or more", true)
              return 1i32
            }
            cfg[1] = 1usize
            cfg[2] = pnum[0]
            ai = ai + (cnext[0] as i64)
            p = alen
          } else if ch == 76u8 { // 'L' locale
            let pn: usize = p + 1usize
            if pn <= alen && alen <= argbuf.len() {
              if !read_opt_value(argbuf, pn, alen, ai, argc, valbuf, vlen, cnext) {
                emit_missing_arg(errbuf, ch)
                return 1i32
              }
            } else {
              emit_missing_arg(errbuf, ch)
              return 1i32
            }
            if vlen[0] == 0usize {
              emit_err_msg(errbuf, "invalid locale", true)
              return 1i32
            }
            ai = ai + (cnext[0] as i64)
            p = alen
          } else {
            emit_illegal_opt(errbuf, ch)
            return 1i32
          }
        }
        ai = ai + 1i64
        continue
      }

      // Operand (file path or "-")
      if file_cnt >= max_files {
        emit_err_msg(errbuf, "too many input files (limit 32)", false)
        return 1i32
      }
      let base: usize = file_cnt * path_stride
      if base <= file_paths.len() && alen <= file_paths.len() - base && alen <= argbuf.len() {
        copy_slice(file_paths, base, argbuf, 0usize, alen)
      }
      file_lens[file_cnt] = alen
      file_cnt = file_cnt + 1usize
      ai = ai + 1i64
    }

    // Validate option combinations
    if cfg[8] != 0usize && cols_set && cfg[4] > 1usize {
      emit_err_msg(errbuf, "-m cannot be used with multiple columns", true)
      return 1i32
    }
    if cfg[5] != 0usize && cfg[4] <= 1usize {
      emit_err_msg(errbuf, "-a flag requires multiple columns", true)
      return 1i32
    }

    // Default width: 512 with -s, else 72
    if cfg[1] == 0usize {
      cfg[2] = if cfg[20] != 0usize { 512usize } else { 72usize }
    }

    // Effective header usage & body capacity
    let page_len: usize = cfg[0]
    let use_hdr: bool = (cfg[9] == 0usize) && (page_len > 10usize)
    cfg[25] = if use_hdr { 1usize } else { 0usize }
    if use_hdr {
      let body_lines: usize = page_len - 10usize
      if cfg[6] != 0usize {
        cfg[27] = if body_lines >= 2usize { body_lines / 2usize } else { 1usize }
      } else {
        cfg[27] = body_lines
      }
    } else {
      cfg[27] = 0usize
    }

    let merge: bool = cfg[8] != 0usize
    let cols: usize = cfg[4]
    let quiet_missing: bool = cfg[10] != 0usize

    // Pre-open all operands so missing files (without -r) or directories fail closed with stdout = 0 B.
    let eff_nfiles: usize = if file_cnt == 0usize { 1usize } else { file_cnt }
    let mut fds = alloc<i32>(eff_nfiles) in r
    let mut mtimes = alloc<i64>(eff_nfiles) in r
    let mut mtime_tmp = alloc<i64>(1usize) in r
    let mut ptmp = alloc<u8>(4096usize) in r
    let mut open_fds = alloc<i32>(eff_nfiles) in r
    let mut open_cnt: usize = 0usize
    let mut had_open_err: bool = false
    let mut stdin_used: bool = false

    if file_cnt == 0usize {
      fds[0] = 0i32
      mtimes[0] = current_epoch()
    } else {
      let mut fi: usize = 0usize
      while fi < file_cnt {
        let fl: usize = file_lens[fi]
        let base: usize = fi * path_stride
        if fl <= ptmp.len() && base <= file_paths.len() && fl <= file_paths.len() - base {
          copy_slice(ptmp, 0usize, file_paths, base, fl)
        }
        if fl == 1usize && ptmp[0] == 45u8 {
          fds[fi] = 0i32
          mtimes[fi] = current_epoch()
          stdin_used = true
        } else if fl <= ptmp.len() {
          mtime_tmp[0] = 0i64
          let fd: i32 = open_file_ro(ptmp, fl, mtime_tmp)
          if fd == -2i32 {
            // Directory always fails closed with stdout=0 B.
            let mut ci: usize = 0usize
            while ci < open_cnt {
              let _c: i32 = close_fd(open_fds[ci])
              ci = ci + 1usize
            }
            emit_file_err(errbuf, "", ptmp, fl, ": Is a directory")
            return 1i32
          } else if fd < 0i32 {
            had_open_err = true
            if !quiet_missing {
              let mut ci: usize = 0usize
              while ci < open_cnt {
                let _c: i32 = close_fd(open_fds[ci])
                ci = ci + 1usize
              }
              emit_file_err(errbuf, "cannot open ", ptmp, fl, ", No such file or directory")
              return 1i32
            }
            fds[fi] = -1i32
            mtimes[fi] = 0i64
          } else {
            fds[fi] = fd
            mtimes[fi] = mtime_tmp[0]
            open_fds[open_cnt] = fd
            open_cnt = open_cnt + 1usize
          }
        }
        fi = fi + 1usize
      }
    }

    let _su: bool = stdin_used
    let mut in_buf = alloc<u8>(65536usize) in r
    let mut out_buf = alloc<u8>(65536usize) in r
    let mut ovf_buf = alloc<u8>(262144usize) in r
    let mut out_pos = alloc<usize>(1usize) in r
    out_pos[0] = 0usize
    let mut ok: bool = true

    if merge {
      let mut m_fds = alloc<i32>(eff_nfiles) in r
      let mut m_cnt: usize = 0usize
      let mut fi: usize = 0usize
      while fi < eff_nfiles {
        if fds[fi] >= 0i32 {
          m_fds[m_cnt] = fds[fi]
          m_cnt = m_cnt + 1usize
        }
        fi = fi + 1usize
      }
      if m_cnt > 1usize {
        // Compute col_width for merge (Apple deducts num_prefix once from total width when -n is on)
        let w: usize = cfg[2]
        let n_deduct: usize = if cfg[17] != 0usize { cfg[19] + 1usize } else { 0usize }
        if w <= n_deduct + m_cnt - 1usize {
          emit_err_msg(errbuf, "page width is too small for merged columns", true)
          ok = false
        } else {
          let cw: usize = (w - n_deduct - (m_cnt - 1usize)) / m_cnt
          if cw < 1usize {
            emit_err_msg(errbuf, "page width is too small for merged columns", true)
            ok = false
          } else {
            cfg[26] = cw
            cfg[4] = m_cnt
            cfg[11] = 1usize // implicit -e
            cfg[14] = 1usize // implicit -i
            let dlen: usize = format_pr_date(current_epoch(), date_buf)
            let use_hlen: usize = if cfg[24] != 0usize { hdr_len } else { 0usize }
            if m_cnt <= m_fds.len() && dlen <= date_buf.len() && use_hlen <= hdr_buf.len() {
              ok = process_merge(m_fds, m_cnt, date_buf, dlen, hdr_buf, use_hlen, cfg, out_buf, out_pos, errbuf)
            }
          }
        }
      } else if m_cnt == 1usize {
        let dlen: usize = format_pr_date(current_epoch(), date_buf)
        let use_hlen: usize = if cfg[24] != 0usize { hdr_len } else { 0usize }
        if dlen <= date_buf.len() && use_hlen <= hdr_buf.len() {
          ok = process_single_col(m_fds[0], date_buf, dlen, hdr_buf, use_hlen, cfg, in_buf, out_buf, out_pos, ovf_buf)
        }
      }
    } else {
      // Multi-col or single-col per file
      if cols > 1usize {
        let w: usize = cfg[2]
        if w <= cols - 1usize {
          emit_err_msg(errbuf, "page width is too small for multiple columns", true)
          ok = false
        } else {
          let cw: usize = (w - (cols - 1usize)) / cols
          if cw < 1usize {
            emit_err_msg(errbuf, "page width is too small for multiple columns", true)
            ok = false
          } else {
            cfg[26] = cw
            cfg[11] = 1usize // implicit -e
            cfg[14] = 1usize // implicit -i
          }
        }
      } else {
        cfg[26] = cfg[2]
      }

      if ok {
        let mut fi: usize = 0usize
        while fi < eff_nfiles {
          let fd: i32 = fds[fi]
          if fd >= 0i32 {
            let dlen: usize = format_pr_date(mtimes[fi], date_buf)
            let mut hlen: usize = hdr_len
            let mut use_hdr_buf = alloc<u8>(4096usize) in r
            if cfg[24] != 0usize {
              if hdr_len <= use_hdr_buf.len() && hdr_len <= hdr_buf.len() {
                copy_slice(use_hdr_buf, 0usize, hdr_buf, 0usize, hdr_len)
              }
            } else if file_cnt == 0usize {
              hlen = 0usize
            } else {
              let fl: usize = file_lens[fi]
              let base: usize = fi * path_stride
              if fl == 1usize && base < file_paths.len() && file_paths[base] == 45u8 {
                hlen = 0usize
              } else {
                if fl <= use_hdr_buf.len() && base <= file_paths.len() && fl <= file_paths.len() - base {
                  copy_slice(use_hdr_buf, 0usize, file_paths, base, fl)
                }
                hlen = fl
              }
            }
            if dlen <= date_buf.len() && hlen <= use_hdr_buf.len() {
              if cols > 1usize {
                ok = process_multi_col(fd, date_buf, dlen, use_hdr_buf, hlen, cfg, in_buf, out_buf, out_pos, errbuf)
              } else {
                ok = process_single_col(fd, date_buf, dlen, use_hdr_buf, hlen, cfg, in_buf, out_buf, out_pos, ovf_buf)
              }
            }
            if !ok {
              break
            }
          }
          fi = fi + 1usize
        }
      }
    }

    if !out_flush(out_buf, out_pos) {
      ok = false
    }

    let mut ci: usize = 0usize
    while ci < open_cnt {
      let _c: i32 = close_fd(open_fds[ci])
      ci = ci + 1usize
    }

    if !ok || had_open_err {
      return 1i32
    }
    return 0i32
  }
}
