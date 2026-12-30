// phase_tail: Pure safe Phase replacement for POSIX/BSD /usr/bin/tail.
// Features:
//   - Core flags (LC_ALL=C): -n count/+offset/-count (--lines), -c bytes/+offset/-bytes (--bytes),
//     -q (--quiet/--silent), -v (--verbose), -r (reverse lines with exact macOS BSD semantics),
//     legacy -count/+count[c|l|b][r] shorthand, attached forms (-n2, -qn5, -rn3), -- end-of-options,
//     --help, "-" stdin sentinel, multi-file "==> path <==" headers, size suffixes (k/K/m/M/g/G/t/T)
//   - Real speed & memory architecture:
//     * Seekable regular files: O(output) backward lseek chunk scan with 4x-unrolled 64-bit SWAR
//       newline counting/finding (load_le64 + ctz64/clz64/popcnt64) and O(1) flat RSS; single-read
//       fast path when tail fits in the final 64 KiB chunk; 256 KiB streaming copy for forward modes;
//       streaming backward chunk reverser for -r with O(line_len + 64 KiB) RSS.
//     * Non-seekable pipes/stdin: O(last N lines/bytes) compacting/circular streaming ring buffers
//       with exact missing-trailing-newline and embedded-NUL parity.
//   - Fail-closed (rc=1, stdout=0 B, NO_COLOR=1 clean ASCII stderr) on -f/-F (unsupported
//     follow mode), unknown short/long flags, missing option args, duplicate/conflicting -n/-c,
//     invalid/empty/overflow offsets, missing/unreadable files, directories, and I/O errors.
//   - Zero unsafe, zero unproven phasec verify contracts, libSystem.B.dylib only.

use std::fs::{open_ro, read_fd_range, write_fd_range, close_fd, lseek_fd, fstat_fields};

// ---------- Constants ----------

const IO_BUF_CAP: usize = 262144usize
const SCAN_CHUNK: usize = 65536usize
const PIPE_INIT_CAP: usize = 65536usize
const MAX_STREAM_BUF: usize = 134217728usize
const MAX_LINE_CARRY: usize = 67108864usize
const STAT_BUF_SIZE: usize = 144usize
const MAX_OFFSET_U64: u64 = 9223372036854775807u64

const SEEK_SET: i32 = 0i32
const SEEK_CUR: i32 = 1i32
const SEEK_END: i32 = 2i32

const S_IFMT: u32 = 61440u32
const S_IFDIR: u32 = 16384u32
const S_IFREG: u32 = 32768u32

const STYLE_NOTSET: i32 = 0i32
const STYLE_FLINES: i32 = 1i32
const STYLE_RLINES: i32 = 2i32
const STYLE_FBYTES: i32 = 3i32
const STYLE_RBYTES: i32 = 4i32

const HDR_AUTO: i32 = 0i32
const HDR_QUIET: i32 = 1i32
const HDR_VERBOSE: i32 = 2i32

// ---------- Low-level buffer, stat, I/O & stderr helpers ----------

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
  while i < n && p < out.len() {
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
  let mut i: usize = 0usize
  while i < n && p < out.len() {
    let idx: usize = off + i
    if idx < src.len() {
      out[p] = src[idx]
    }
    p = p + 1usize
    i = i + 1usize
  }
  return p
}

fn copy_fast(dst: &mut [u8], dst_off: usize, src: &[u8], src_off: usize, len: usize)
  requires dst_off <= dst.len()
  requires len <= dst.len() - dst_off
  requires src_off <= src.len()
  requires len <= src.len() - src_off
{
  let mut i: usize = 0usize
  while i < len {
    dst[dst_off + i] = src[src_off + i]
    i = i + 1usize
  }
}

fn shift_left(buf: &mut [u8], src_off: usize, len: usize)
  requires src_off <= buf.len()
  requires len <= buf.len() - src_off
{
  let mut i: usize = 0usize
  while i < len {
    buf[i] = buf[src_off + i]
    i = i + 1usize
  }
}

fn str_eq_bytes(buf: &[u8], len: usize, s: str) -> bool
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

fn starts_with_bytes(buf: &[u8], len: usize, prefix: str) -> bool
  requires len <= buf.len()
{
  let pn: usize = prefix.len()
  if len < pn {
    return false
  }
  let mut i: usize = 0usize
  while i < pn && i < buf.len() {
    if buf[i] != str_byte(prefix, i) {
      return false
    }
    i = i + 1usize
  }
  return true
}

fn read_u16_le(buf: &[u8], off: usize) -> u32
  requires off + 2usize <= buf.len()
{
  let b0: u32 = if off < buf.len() { buf[off] as u32 } else { 0u32 }
  let off1: usize = off + 1usize
  let b1: u32 = if off1 < buf.len() { buf[off1] as u32 } else { 0u32 }
  return b0 | (b1 << 8u32)
}

fn stat_mode(st: &[u8]) -> u32
  requires st.len() >= STAT_BUF_SIZE
{
  if 4usize + 2usize <= st.len() {
    return read_u16_le(st, 4usize)
  }
  return 0u32
}

fn write_all_fd(fd: i32, buf: &[u8], off: usize, len: usize) -> bool
  requires off <= buf.len()
  requires len <= buf.len() - off
{
  let mut done: usize = 0usize
  while done < len {
    let idx: usize = off + done
    let rem: usize = len - done
    if idx >= buf.len() {
      return false
    }
    let wn: i64 = write_fd_range(fd, &buf[idx..(off + len)], rem)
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

fn flush_out(out_buf: &[u8], out_pos_box: &mut [usize]) -> bool
  requires out_pos_box.len() >= 1usize
{
  let opos: usize = out_pos_box[0]
  if opos == 0usize {
    return true
  }
  if opos > out_buf.len() {
    return false
  }
  let ok: bool = write_all_fd(1i32, out_buf, 0usize, opos)
  out_pos_box[0] = 0usize
  return ok
}

fn emit_slice(
  out_buf: &mut [u8],
  out_cap: usize,
  out_pos_box: &mut [usize],
  src: &[u8],
  src_off: usize,
  len: usize
) -> bool
  requires out_cap <= out_buf.len()
  requires out_cap >= 1usize
  requires out_pos_box.len() >= 1usize
  requires src_off <= src.len()
  requires len <= src.len() - src_off
{
  if len == 0usize {
    return true
  }
  let mut opos: usize = out_pos_box[0]
  if opos > out_cap {
    return false
  }
  let space: usize = out_cap - opos
  if len <= space {
    copy_fast(out_buf, opos, src, src_off, len)
    out_pos_box[0] = opos + len
    return true
  }
  if opos > 0usize {
    if !write_all_fd(1i32, out_buf, 0usize, opos) {
      return false
    }
    opos = 0usize
  }
  if len <= out_cap {
    copy_fast(out_buf, 0usize, src, src_off, len)
    out_pos_box[0] = len
    return true
  }
  out_pos_box[0] = 0usize
  return write_all_fd(1i32, src, src_off, len)
}

fn emit_str_out(out_buf: &mut [u8], out_cap: usize, out_pos_box: &mut [usize], s: str) -> bool
  requires out_cap <= out_buf.len()
  requires out_cap >= 1usize
  requires out_pos_box.len() >= 1usize
{
  let n: usize = s.len()
  let mut i: usize = 0usize
  while i < n {
    let mut opos: usize = out_pos_box[0]
    if opos >= out_cap {
      if opos > out_buf.len() {
        return false
      }
      if !write_all_fd(1i32, out_buf, 0usize, opos) {
        return false
      }
      opos = 0usize
    }
    if opos < out_buf.len() {
      out_buf[opos] = str_byte(s, i)
    }
    out_pos_box[0] = opos + 1usize
    i = i + 1usize
  }
  return true
}

fn emit_header(
  out_buf: &mut [u8],
  out_cap: usize,
  out_pos_box: &mut [usize],
  path: &[u8],
  path_len: usize,
  leading_nl: bool
) -> bool
  requires out_cap <= out_buf.len()
  requires out_cap >= 1usize
  requires out_pos_box.len() >= 1usize
  requires path_len <= path.len()
{
  if leading_nl {
    if !emit_str_out(out_buf, out_cap, out_pos_box, "\n") {
      return false
    }
  }
  if !emit_str_out(out_buf, out_cap, out_pos_box, "==> ") {
    return false
  }
  if !emit_slice(out_buf, out_cap, out_pos_box, path, 0usize, path_len) {
    return false
  }
  return emit_str_out(out_buf, out_cap, out_pos_box, " <==\n")
}

fn open_readonly(path: &[u8], path_len: usize) -> i32
  requires path_len <= path.len()
{
  if path_len == 0usize || path_len >= 4096usize {
    return -1i32
  }
  region r {
    let mut k = alloc<u8>(path_len + 1usize) in r
    let mut i: usize = 0usize
    while i < path_len && i < k.len() {
      let b: u8 = path[i]
      if b == 0u8 {
        return -1i32
      }
      k[i] = b
      i = i + 1usize
    }
    if path_len < k.len() {
      k[path_len] = 0u8
    }
    if k.len() == 0usize {
      return -1i32
    }
    return open_ro(&k[0usize..path_len])
  }
}

fn read_exact_at(fd: i32, offset: i64, buf: &mut [u8], want: usize) -> i64
  requires want <= buf.len()
{
  let sr: i64 = lseek_fd(fd, offset, SEEK_SET)
  if sr < 0i64 {
    return -1i64
  }
  let mut got: usize = 0usize
  while got < want {
    let rem: usize = want - got
    let nr: i64 = read_fd_range(fd, &mut buf[got..want], rem)
    if nr < 0i64 {
      return -1i64
    }
    if nr == 0i64 {
      break
    }
    let n: usize = nr as usize
    if n > rem {
      return -1i64
    }
    got = got + n
  }
  return got as i64
}

fn stream_copy_fd(fd: i32, buf: &mut [u8], cap: usize) -> i32
  requires cap <= buf.len()
  requires cap >= 1usize
{
  while true {
    let nr: i64 = read_fd_range(fd, buf, cap)
    if nr < 0i64 {
      return -1i32
    }
    if nr == 0i64 {
      return 0i32
    }
    let n: usize = nr as usize
    if n > cap {
      return -1i32
    }
    if !write_all_fd(1i32, buf, 0usize, n) {
      return -2i32
    }
  }
  return 0i32
}

fn emit_err_str(errbuf: &mut [u8], msg: str) {
  let p: usize = b_push_str(errbuf, 0usize, msg)
  let _w: i64 = write_stderr_bytes(&errbuf[0usize..p])
}

fn emit_usage_stderr(errbuf: &mut [u8]) {
  emit_err_str(
    errbuf,
    "usage: phase_tail [-r] [-qv] [-c # | -n #] [file ...]\n"
  )
}

fn emit_illegal_opt(errbuf: &mut [u8], bad: u8) {
  let mut p: usize = 0usize
  p = b_push_str(errbuf, p, "phase_tail: illegal option -- ")
  p = b_push(errbuf, p, bad)
  p = b_push_str(errbuf, p, "\nusage: phase_tail [-r] [-qv] [-c # | -n #] [file ...]\n")
  let _w: i64 = write_stderr_bytes(&errbuf[0usize..p])
}

fn emit_missing_arg(errbuf: &mut [u8], opt: u8) {
  let mut p: usize = 0usize
  p = b_push_str(errbuf, p, "phase_tail: option requires an argument -- ")
  p = b_push(errbuf, p, opt)
  p = b_push_str(errbuf, p, "\nusage: phase_tail [-r] [-qv] [-c # | -n #] [file ...]\n")
  let _w: i64 = write_stderr_bytes(&errbuf[0usize..p])
}

fn emit_bad_offset(errbuf: &mut [u8], raw: &[u8], raw_off: usize, raw_len: usize, overflow: bool)
  requires raw_off <= raw.len()
  requires raw_len <= raw.len() - raw_off
{
  let mut p: usize = 0usize
  p = b_push_str(errbuf, p, "phase_tail: illegal offset -- ")
  p = b_push_bytes(errbuf, p, raw, raw_off, raw_len)
  if overflow {
    p = b_push_str(errbuf, p, ": Result too large\n")
  } else {
    p = b_push_str(errbuf, p, ": Invalid argument\n")
  }
  let _w: i64 = write_stderr_bytes(&errbuf[0usize..p])
}

fn emit_file_err(errbuf: &mut [u8], path: &[u8], path_len: usize, msg: str)
  requires path_len <= path.len()
{
  let mut p: usize = 0usize
  p = b_push_str(errbuf, p, "phase_tail: ")
  p = b_push_bytes(errbuf, p, path, 0usize, path_len)
  p = b_push_str(errbuf, p, ": ")
  p = b_push_str(errbuf, p, msg)
  p = b_push(errbuf, p, 10u8)
  let _w: i64 = write_stderr_bytes(&errbuf[0usize..p])
}

fn emit_help_stdout(buf: &mut [u8]) -> bool {
  let mut p: usize = 0usize
  p = b_push_str(buf, p, "usage: phase_tail [-r] [-qv] [-c # | -n #] [file ...]\n")
  p = b_push_str(buf, p, "\nOptions:\n")
  p = b_push_str(buf, p, "  -n number, --lines=number   display from line offset (+N) or last N lines (default 10)\n")
  p = b_push_str(buf, p, "  -c number, --bytes=number   display from byte offset (+N) or last N bytes\n")
  p = b_push_str(buf, p, "  -r                          display lines in reverse order (BSD tail -r semantics)\n")
  p = b_push_str(buf, p, "  -q, --quiet, --silent       suppress multi-file headers\n")
  p = b_push_str(buf, p, "  -v, --verbose               always print file headers for named files\n")
  p = b_push_str(buf, p, "  -N, +N[c|l][r]              legacy shorthand offset (as first argument)\n")
  p = b_push_str(buf, p, "  -                           read standard input\n")
  p = b_push_str(buf, p, "  --                          end of options\n")
  p = b_push_str(buf, p, "  --help                      print this help and exit\n")
  p = b_push_str(buf, p, "\nLimitations:\n")
  p = b_push_str(buf, p, "  -f / -F follow mode is not supported and fails closed.\n")
  if p > buf.len() {
    return false
  }
  return write_all_fd(1i32, buf, 0usize, p)
}

// ---------- 64-bit SWAR newline kernels (zero overflow, native load_le64/ctz64/clz64/popcnt64) ----------

#inline
fn swar_nl_mask(w: u64) -> u64 {
  let x: u64 = w ^ 723401728380766730u64       // 0x0A0A0A0A0A0A0A0A
  let lo: u64 = (x & 9187201950435737471u64) + 9187201950435737471u64  // 0x7F7F...
  return (~(lo | x | 9187201950435737471u64)) & 9259542123273814144u64 // 0x8080...
}

// Count '\n' bytes in buf[start..end] using 4x-unrolled 64-bit SWAR + hardware popcnt64.
fn count_nl_swar(buf: &[u8], start: usize, end: usize) -> u64
  requires start <= end
  requires end <= buf.len()
{
  let mut total: u64 = 0u64
  let mut i: usize = start
  while i + 32usize <= end {
    let m0: u64 = swar_nl_mask(load_le64(buf, i))
    let m1: u64 = swar_nl_mask(load_le64(buf, i + 8usize))
    let m2: u64 = swar_nl_mask(load_le64(buf, i + 16usize))
    let m3: u64 = swar_nl_mask(load_le64(buf, i + 24usize))
    total = total + popcnt64(m0) + popcnt64(m1) + popcnt64(m2) + popcnt64(m3)
    i = i + 32usize
  }
  while i + 8usize <= end {
    total = total + popcnt64(swar_nl_mask(load_le64(buf, i)))
    i = i + 8usize
  }
  while i < end {
    if buf[i] == 10u8 {
      total = total + 1u64
    }
    i = i + 1usize
  }
  return total
}

// Find first '\n' in buf[start..end]. Returns index of '\n', or end if absent.
fn find_nl_swar(buf: &[u8], start: usize, end: usize) -> usize
  requires start <= end
  requires end <= buf.len()
{
  let mut i: usize = start
  while i + 8usize <= end {
    let m: u64 = swar_nl_mask(load_le64(buf, i))
    if m != 0u64 {
      let off: usize = (ctz64(m) as usize) >> 3usize
      if off < 8usize {
        return i + off
      }
      return i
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

// Find last '\n' in buf[start..end]. Returns index in [start..end), or end if absent.
fn rfind_nl_swar(buf: &[u8], start: usize, end: usize) -> usize
  requires start <= end
  requires end <= buf.len()
{
  let mut pos: usize = end
  while pos >= start + 8usize {
    let base: usize = pos - 8usize
    let m: u64 = swar_nl_mask(load_le64(buf, base))
    if m != 0u64 {
      let lz_bytes: usize = (clz64(m) as usize) >> 3usize
      if lz_bytes < 8usize {
        return base + (7usize - lz_bytes)
      }
      return base
    }
    pos = base
  }
  while pos > start {
    pos = pos - 1usize
    if pos < buf.len() && buf[pos] == 10u8 {
      return pos
    }
  }
  return end
}

// Find index right AFTER the skip_n-th '\n' in buf[start..end].
// Caller guarantees count_nl_swar(buf, start, end) >= skip_n and skip_n >= 1.
fn advance_n_newlines(buf: &[u8], start: usize, end: usize, skip_n: u64) -> usize
  requires start <= end
  requires end <= buf.len()
{
  let mut rem: u64 = skip_n
  let mut i: usize = start
  while rem > 0u64 && i < end {
    if i > end {
      return end
    }
    let nl: usize = find_nl_swar(buf, i, end)
    if nl >= end {
      return end
    }
    rem = rem - 1u64
    i = nl + 1usize
  }
  return i
}

// Find index right AFTER the need_n-th '\n' scanning backwards in buf[0..scan_end].
// Caller guarantees count_nl_swar(buf, 0, scan_end) >= need_n and need_n >= 1.
fn rfind_nth_nl_after(buf: &[u8], scan_end: usize, need_n: u64) -> usize
  requires scan_end <= buf.len()
{
  let mut rem: u64 = need_n
  let mut pos: usize = scan_end
  while rem > 0u64 && pos > 0usize {
    if pos > buf.len() {
      return 0usize
    }
    let nl: usize = rfind_nl_swar(buf, 0usize, pos)
    if nl >= pos {
      return 0usize
    }
    rem = rem - 1u64
    if rem == 0u64 {
      return nl + 1usize
    }
    pos = nl
  }
  return 0usize
}

// ---------- Reverse-by-line emitter on an in-memory buffer ----------

// Emit lines in buf[start..end] in reverse order (exact macOS BSD tail -r semantics).
// If limit_lines is true, emit at most max_lines lines.
fn emit_reversed_mem(
  buf: &[u8],
  start: usize,
  end: usize,
  limit_lines: bool,
  max_lines: u64,
  out_buf: &mut [u8],
  out_cap: usize,
  out_pos_box: &mut [usize]
) -> bool
  requires start <= end
  requires end <= buf.len()
  requires out_cap <= out_buf.len()
  requires out_cap >= 1usize
  requires out_pos_box.len() >= 1usize
{
  if start >= end {
    return true
  }
  if limit_lines && max_lines == 0u64 {
    return true
  }
  let mut seg_end: usize = end
  let mut scan_end: usize = end
  let last_idx: usize = end - 1usize
  if last_idx < buf.len() && buf[last_idx] == 10u8 {
    scan_end = last_idx
  }
  let mut emitted: u64 = 0u64
  while seg_end > start {
    if start > scan_end || scan_end > buf.len() {
      return false
    }
    let nl: usize = rfind_nl_swar(buf, start, scan_end)
    if nl < scan_end {
      let line_start: usize = nl + 1usize
      if line_start > seg_end || line_start > buf.len() {
        return false
      }
      let line_len: usize = seg_end - line_start
      if line_len > buf.len() - line_start {
        return false
      }
      if !emit_slice(out_buf, out_cap, out_pos_box, buf, line_start, line_len) {
        return false
      }
      emitted = emitted + 1u64
      if limit_lines && emitted >= max_lines {
        return true
      }
      seg_end = line_start
      scan_end = nl
    } else {
      if seg_end < start || seg_end - start > buf.len() - start {
        return false
      }
      if !emit_slice(out_buf, out_cap, out_pos_box, buf, start, seg_end - start) {
        return false
      }
      return true
    }
  }
  return true
}

// ---------- Seekable regular-file fast paths ----------

// Seekable forward bytes (-c +N)
fn tail_seek_fbytes(
  fd: i32,
  cur_pos: i64,
  end_pos: i64,
  skip: u64,
  io_buf: &mut [u8],
  io_cap: usize,
  out_buf: &[u8],
  out_pos_box: &mut [usize]
) -> i32
  requires io_cap <= io_buf.len()
  requires io_cap >= 1usize
  requires out_pos_box.len() >= 1usize
{
  if end_pos <= cur_pos {
    return 0i32
  }
  let avail: u64 = (end_pos - cur_pos) as u64
  if skip >= avail {
    return 0i32
  }
  if !flush_out(out_buf, out_pos_box) {
    return -2i32
  }
  let target: i64 = cur_pos + (skip as i64)
  if lseek_fd(fd, target, SEEK_SET) < 0i64 {
    return -1i32
  }
  return stream_copy_fd(fd, io_buf, io_cap)
}

// Seekable backward bytes (-c N)
fn tail_seek_rbytes(
  fd: i32,
  cur_pos: i64,
  end_pos: i64,
  count: u64,
  io_buf: &mut [u8],
  io_cap: usize,
  out_buf: &[u8],
  out_pos_box: &mut [usize]
) -> i32
  requires io_cap <= io_buf.len()
  requires io_cap >= 1usize
  requires out_pos_box.len() >= 1usize
{
  if count == 0u64 || end_pos <= cur_pos {
    return 0i32
  }
  if !flush_out(out_buf, out_pos_box) {
    return -2i32
  }
  let avail: u64 = (end_pos - cur_pos) as u64
  let start: i64 = if count >= avail { cur_pos } else { end_pos - (count as i64) }
  if lseek_fd(fd, start, SEEK_SET) < 0i64 {
    return -1i32
  }
  return stream_copy_fd(fd, io_buf, io_cap)
}

// Forward lines (-n +N): works identically on both seekable files and non-seekable streams!
fn tail_stream_flines(
  fd: i32,
  skip_lines: u64,
  io_buf: &mut [u8],
  io_cap: usize,
  out_buf: &[u8],
  out_pos_box: &mut [usize]
) -> i32
  requires io_cap <= io_buf.len()
  requires io_cap >= 1usize
  requires out_pos_box.len() >= 1usize
{
  if !flush_out(out_buf, out_pos_box) {
    return -2i32
  }
  if skip_lines == 0u64 {
    return stream_copy_fd(fd, io_buf, io_cap)
  }
  let mut rem: u64 = skip_lines
  while true {
    let nr: i64 = read_fd_range(fd, io_buf, io_cap)
    if nr < 0i64 {
      return -1i32
    }
    if nr == 0i64 {
      return 0i32
    }
    let n: usize = nr as usize
    if n > io_cap {
      return -1i32
    }
    let cnt: u64 = count_nl_swar(io_buf, 0usize, n)
    if cnt < rem {
      rem = rem - cnt
    } else {
      let start: usize = advance_n_newlines(io_buf, 0usize, n, rem)
      if start < n {
        if !write_all_fd(1i32, io_buf, start, n - start) {
          return -2i32
        }
      }
      return stream_copy_fd(fd, io_buf, io_cap)
    }
  }
  return 0i32
}

// Seekable backward lines (-n N): O(output) backward lseek chunk scan + SWAR + single-read fast path.
fn tail_seek_rlines(
  fd: i32,
  cur_pos: i64,
  end_pos: i64,
  count: u64,
  io_buf: &mut [u8],
  io_cap: usize,
  out_buf: &[u8],
  out_pos_box: &mut [usize]
) -> i32
  requires io_cap <= io_buf.len()
  requires io_cap >= 1usize
  requires io_cap >= SCAN_CHUNK
  requires out_pos_box.len() >= 1usize
{
  if count == 0u64 || end_pos <= cur_pos {
    return 0i32
  }
  if !flush_out(out_buf, out_pos_box) {
    return -2i32
  }
  let mut pos: i64 = end_pos
  let mut need: u64 = count
  let mut first_chunk: bool = true
  let mut start_off: i64 = cur_pos

  while pos > cur_pos {
    let rem_bytes: i64 = pos - cur_pos
    let chunk_sz: usize = if rem_bytes >= (SCAN_CHUNK as i64) { SCAN_CHUNK } else { rem_bytes as usize }
    if chunk_sz > io_buf.len() {
      return -1i32
    }
    let chunk_start: i64 = pos - (chunk_sz as i64)
    let got: i64 = read_exact_at(fd, chunk_start, io_buf, chunk_sz)
    if got < 0i64 {
      return -1i32
    }
    let n: usize = got as usize
    if n == 0usize {
      break
    }
    if n > io_buf.len() {
      return -1i32
    }
    let mut scan_end: usize = n
    if first_chunk {
      let last_i: usize = n - 1usize
      if last_i < io_buf.len() && io_buf[last_i] == 10u8 {
        scan_end = last_i
      }
    }
    if scan_end > io_buf.len() {
      return -1i32
    }
    let cnt: u64 = count_nl_swar(io_buf, 0usize, scan_end)
    if cnt >= need {
      let local_start: usize = rfind_nth_nl_after(io_buf, scan_end, need)
      if first_chunk {
        // Entire output is already in io_buf[local_start..n] -- zero extra lseek/read!
        if local_start < n {
          if local_start > io_buf.len() || n - local_start > io_buf.len() - local_start {
            return -2i32
          }
          if !write_all_fd(1i32, io_buf, local_start, n - local_start) {
            return -2i32
          }
        }
        return 0i32
      }
      start_off = chunk_start + (local_start as i64)
      if lseek_fd(fd, start_off, SEEK_SET) < 0i64 {
        return -1i32
      }
      return stream_copy_fd(fd, io_buf, io_cap)
    }
    need = need - cnt
    if first_chunk && chunk_start == cur_pos {
      // Whole file fit in the first chunk -- emit directly without re-reading!
      if !write_all_fd(1i32, io_buf, 0usize, n) {
        return -2i32
      }
      return 0i32
    }
    first_chunk = false
    pos = chunk_start
  }

  // Reached cur_pos with fewer than count lines: emit from cur_pos
  if lseek_fd(fd, start_off, SEEK_SET) < 0i64 {
    return -1i32
  }
  return stream_copy_fd(fd, io_buf, io_cap)
}

// Seekable reverse (-r, with optional line limit or byte range [range_start..end_pos]).
// Streams backward chunk-by-chunk using O(line_len + 64 KiB) RSS and SWAR rfind_nl_swar.
fn tail_seek_reverse(
  fd: i32,
  range_start: i64,
  end_pos: i64,
  limit_lines: bool,
  max_lines: u64,
  io_buf: &mut [u8],
  out_buf: &mut [u8],
  out_cap: usize,
  out_pos_box: &mut [usize]
) -> i32
  requires io_buf.len() >= SCAN_CHUNK
  requires out_cap <= out_buf.len()
  requires out_cap >= 1usize
  requires out_pos_box.len() >= 1usize
{
  if end_pos <= range_start {
    return 0i32
  }
  if limit_lines && max_lines == 0u64 {
    return 0i32
  }
  // Fast single-chunk path when the whole range fits in SCAN_CHUNK
  let total_i64: i64 = end_pos - range_start
  if total_i64 <= (SCAN_CHUNK as i64) {
    let want: usize = total_i64 as usize
    if want > io_buf.len() {
      return -1i32
    }
    let got: i64 = read_exact_at(fd, range_start, io_buf, want)
    if got < 0i64 {
      return -1i32
    }
    let n: usize = got as usize
    if n > io_buf.len() {
      return -1i32
    }
    if !emit_reversed_mem(io_buf, 0usize, n, limit_lines, max_lines, out_buf, out_cap, out_pos_box) {
      return -2i32
    }
    return 0i32
  }

  // Streaming backward chunks with right-aligned carry buffer for lines crossing chunk boundaries
  region cr {
    let mut carry_cap: usize = 65536usize
    let mut carry = alloc<u8>(carry_cap) in cr
    let mut carry_start: usize = carry_cap

    let mut pos: i64 = end_pos
    let mut at_eof: bool = true
    let mut emitted: u64 = 0u64

    while pos > range_start {
      let rem_bytes: i64 = pos - range_start
      let chunk_sz: usize = if rem_bytes >= (SCAN_CHUNK as i64) { SCAN_CHUNK } else { rem_bytes as usize }
      if chunk_sz > io_buf.len() {
        return -1i32
      }
      let chunk_start: i64 = pos - (chunk_sz as i64)
      let got: i64 = read_exact_at(fd, chunk_start, io_buf, chunk_sz)
      if got < 0i64 {
        return -1i32
      }
      let n: usize = got as usize
      if n == 0usize {
        break
      }
      if n > io_buf.len() {
        return -1i32
      }
      let mut seg_end: usize = n
      let mut scan_end: usize = n
      if at_eof {
        let last_i: usize = n - 1usize
        if last_i < io_buf.len() && io_buf[last_i] == 10u8 {
          scan_end = last_i
        }
        at_eof = false
      }

      while scan_end > 0usize {
        if scan_end > io_buf.len() {
          return -1i32
        }
        let nl: usize = rfind_nl_swar(io_buf, 0usize, scan_end)
        if nl >= scan_end {
          break
        }
        let line_start: usize = nl + 1usize
        if seg_end > line_start {
          if line_start > io_buf.len() || seg_end - line_start > io_buf.len() - line_start {
            return -2i32
          }
          if !emit_slice(out_buf, out_cap, out_pos_box, io_buf, line_start, seg_end - line_start) {
            return -2i32
          }
        }
        let carry_len: usize = carry_cap - carry_start
        if carry_len > 0usize {
          if carry_start > carry.len() || carry_len > carry.len() - carry_start {
            return -2i32
          }
          if !emit_slice(out_buf, out_cap, out_pos_box, carry, carry_start, carry_len) {
            return -2i32
          }
          carry_start = carry_cap
        }
        emitted = emitted + 1u64
        if limit_lines && emitted >= max_lines {
          return 0i32
        }
        seg_end = line_start
        scan_end = nl
      }

      // Prepend leftover io_buf[0..seg_end] onto carry (right-aligned)
      if seg_end > 0usize {
        let cur_len: usize = carry_cap - carry_start
        if seg_end > carry_start {
          let need_cap: usize = cur_len + seg_end
          if need_cap > MAX_LINE_CARRY {
            return -3i32
          }
          let mut new_cap: usize = carry_cap * 2usize
          while new_cap < need_cap {
            new_cap = new_cap * 2usize
          }
          if new_cap > MAX_LINE_CARRY {
            new_cap = MAX_LINE_CARRY
          }
          let mut nbuf = alloc<u8>(new_cap) in cr
          let new_start: usize = new_cap - cur_len
          if cur_len > 0usize {
            if new_start > nbuf.len() || cur_len > nbuf.len() - new_start || carry_start > carry.len() || cur_len > carry.len() - carry_start {
              return -3i32
            }
            copy_fast(nbuf, new_start, carry, carry_start, cur_len)
          }
          carry = nbuf
          carry_cap = new_cap
          carry_start = new_start
        }
        let next_start: usize = carry_start - seg_end
        if next_start > carry.len() || seg_end > carry.len() - next_start || seg_end > io_buf.len() {
          return -3i32
        }
        copy_fast(carry, next_start, io_buf, 0usize, seg_end)
        carry_start = next_start
      }

      pos = chunk_start
    }

    // Emit final line at range_start
    let final_len: usize = carry_cap - carry_start
    if final_len > 0usize {
      if !limit_lines || emitted < max_lines {
        if carry_start > carry.len() || final_len > carry.len() - carry_start {
          return -2i32
        }
        if !emit_slice(out_buf, out_cap, out_pos_box, carry, carry_start, final_len) {
          return -2i32
        }
      }
    }
    return 0i32
  }
}

// ---------- Non-seekable stream (pipe / stdin) paths ----------

// Non-seekable forward bytes (-c +N): O(1) RSS
fn tail_pipe_fbytes(
  fd: i32,
  skip_bytes: u64,
  io_buf: &mut [u8],
  io_cap: usize,
  out_buf: &[u8],
  out_pos_box: &mut [usize]
) -> i32
  requires io_cap <= io_buf.len()
  requires io_cap >= 1usize
  requires out_pos_box.len() >= 1usize
{
  if !flush_out(out_buf, out_pos_box) {
    return -2i32
  }
  let mut rem: u64 = skip_bytes
  while rem > 0u64 {
    let nr: i64 = read_fd_range(fd, io_buf, io_cap)
    if nr < 0i64 {
      return -1i32
    }
    if nr == 0i64 {
      return 0i32
    }
    let n: usize = nr as usize
    if n > io_cap {
      return -1i32
    }
    let nu: u64 = n as u64
    if nu <= rem {
      rem = rem - nu
    } else {
      let off: usize = rem as usize
      if off > n || off > io_buf.len() || n - off > io_buf.len() - off {
        return -2i32
      }
      if !write_all_fd(1i32, io_buf, off, n - off) {
        return -2i32
      }
      return stream_copy_fd(fd, io_buf, io_cap)
    }
  }
  return stream_copy_fd(fd, io_buf, io_cap)
}

// Non-seekable backward bytes (-c N, optionally reversed with -r):
// Dynamic circular byte ring buffer growing lazily up to min(N, MAX_STREAM_BUF).
fn tail_pipe_rbytes(
  fd: i32,
  count: u64,
  reverse: bool,
  io_buf: &mut [u8],
  io_cap: usize,
  out_buf: &mut [u8],
  out_cap: usize,
  out_pos_box: &mut [usize]
) -> i32
  requires io_cap <= io_buf.len()
  requires io_cap >= 1usize
  requires out_cap <= out_buf.len()
  requires out_cap >= 1usize
  requires out_pos_box.len() >= 1usize
{
  if count == 0u64 {
    return 0i32
  }
  let target_cap: usize = if count > (MAX_STREAM_BUF as u64) { MAX_STREAM_BUF + 1usize } else { count as usize }
  region br {
    let mut cap: usize = if target_cap < PIPE_INIT_CAP { target_cap } else { PIPE_INIT_CAP }
    if cap == 0usize {
      cap = 1usize
    }
    let mut ring = alloc<u8>(cap) in br
    let mut len: usize = 0usize
    let mut wrapped: bool = false
    let mut wpos: usize = 0usize

    while true {
      let nr: i64 = read_fd_range(fd, io_buf, io_cap)
      if nr < 0i64 {
        return -1i32
      }
      if nr == 0i64 {
        break
      }
      let n: usize = nr as usize
      if n > io_cap {
        return -1i32
      }
      if !wrapped {
        let need: usize = len + n
        if need <= cap {
          if len <= ring.len() && n <= ring.len() - len {
            copy_fast(ring, len, io_buf, 0usize, n)
          } else {
            return -3i32
          }
          len = need
          if len == target_cap {
            wrapped = true
            wpos = 0usize
          }
          continue
        }
        if cap < target_cap {
          let mut new_cap: usize = cap * 2usize
          while new_cap < need && new_cap < target_cap {
            new_cap = new_cap * 2usize
          }
          if new_cap > target_cap {
            new_cap = target_cap
          }
          if new_cap > MAX_STREAM_BUF {
            return -3i32
          }
          let mut nbuf = alloc<u8>(new_cap) in br
          if len > 0usize {
            if len <= nbuf.len() && len <= ring.len() {
              copy_fast(nbuf, 0usize, ring, 0usize, len)
            } else {
              return -3i32
            }
          }
          ring = nbuf
          cap = new_cap
          if need <= cap {
            if len <= ring.len() && n <= ring.len() - len {
              copy_fast(ring, len, io_buf, 0usize, n)
            } else {
              return -3i32
            }
            len = need
            if len == target_cap {
              wrapped = true
              wpos = 0usize
            }
            continue
          }
        }
        // Now cap == target_cap and len + n > cap: transition into circular overwrite!
        if cap > MAX_STREAM_BUF {
          return -3i32
        }
        wrapped = true
        wpos = len
        if wpos >= cap {
          wpos = 0usize
        }
      }

      // Circular ring write of io_buf[0..n] into ring[0..cap] starting at wpos
      if n >= cap {
        let src_start: usize = n - cap
        if cap <= ring.len() && src_start <= io_buf.len() && cap <= io_buf.len() - src_start {
          copy_fast(ring, 0usize, io_buf, src_start, cap)
        } else {
          return -3i32
        }
        wpos = 0usize
      } else {
        let first: usize = cap - wpos
        if n <= first {
          if wpos <= ring.len() && n <= ring.len() - wpos {
            copy_fast(ring, wpos, io_buf, 0usize, n)
          } else {
            return -3i32
          }
          wpos = wpos + n
          if wpos == cap {
            wpos = 0usize
          }
        } else {
          if wpos <= ring.len() && first <= ring.len() - wpos {
            copy_fast(ring, wpos, io_buf, 0usize, first)
          } else {
            return -3i32
          }
          let second: usize = n - first
          if second <= ring.len() && first <= io_buf.len() && second <= io_buf.len() - first {
            copy_fast(ring, 0usize, io_buf, first, second)
          } else {
            return -3i32
          }
          wpos = second
        }
      }
    }

    if !reverse {
      if !wrapped {
        if len > 0usize {
          if len > ring.len() {
            return -2i32
          }
          if !emit_slice(out_buf, out_cap, out_pos_box, ring, 0usize, len) {
            return -2i32
          }
        }
      } else {
        let tail_len: usize = cap - wpos
        if tail_len > 0usize {
          if wpos > ring.len() || tail_len > ring.len() - wpos {
            return -2i32
          }
          if !emit_slice(out_buf, out_cap, out_pos_box, ring, wpos, tail_len) {
            return -2i32
          }
        }
        if wpos > 0usize {
          if wpos > ring.len() {
            return -2i32
          }
          if !emit_slice(out_buf, out_cap, out_pos_box, ring, 0usize, wpos) {
            return -2i32
          }
        }
      }
      return 0i32
    }

    // Reverse mode on last N bytes: linearize if wrapped, then emit_reversed_mem
    if !wrapped {
      if len > ring.len() {
        return -2i32
      }
      if !emit_reversed_mem(ring, 0usize, len, false, 0u64, out_buf, out_cap, out_pos_box) {
        return -2i32
      }
      return 0i32
    }
    if wpos == 0usize {
      if cap > ring.len() {
        return -2i32
      }
      if !emit_reversed_mem(ring, 0usize, cap, false, 0u64, out_buf, out_cap, out_pos_box) {
        return -2i32
      }
      return 0i32
    }
    let mut flat = alloc<u8>(cap) in br
    let first_part: usize = cap - wpos
    if first_part > flat.len() || wpos > ring.len() || first_part > ring.len() - wpos || wpos > flat.len() - first_part {
      return -2i32
    }
    copy_fast(flat, 0usize, ring, wpos, first_part)
    copy_fast(flat, first_part, ring, 0usize, wpos)
    if !emit_reversed_mem(flat, 0usize, cap, false, 0u64, out_buf, out_cap, out_pos_box) {
      return -2i32
    }
    return 0i32
  }
}

// Non-seekable backward lines (-n N, optionally reversed with -r):
// Compacting streaming line ring buffer keeping only the active last <= N lines in O(last N lines) RAM.
fn tail_pipe_rlines(
  fd: i32,
  count: u64,
  reverse: bool,
  out_buf: &mut [u8],
  out_cap: usize,
  out_pos_box: &mut [usize]
) -> i32
  requires out_cap <= out_buf.len()
  requires out_cap >= 1usize
  requires out_pos_box.len() >= 1usize
{
  if count == 0u64 {
    return 0i32
  }
  region lr {
    let mut cap: usize = 131072usize
    let mut buf = alloc<u8>(cap) in lr
    let mut head: usize = 0usize
    let mut tail: usize = 0usize
    let mut nl_count: u64 = 0u64

    while true {
      // Ensure at least SCAN_CHUNK bytes of free space at buf[tail..cap]
      if cap - tail < SCAN_CHUNK {
        if head > 0usize {
          let active: usize = tail - head
          if head <= buf.len() && active <= buf.len() - head {
            shift_left(buf, head, active)
          } else {
            return -3i32
          }
          head = 0usize
          tail = active
        }
        if cap - tail < SCAN_CHUNK {
          if cap >= MAX_STREAM_BUF {
            return -3i32
          }
          let mut new_cap: usize = cap * 2usize
          if new_cap > MAX_STREAM_BUF {
            new_cap = MAX_STREAM_BUF
          }
          let mut nbuf = alloc<u8>(new_cap) in lr
          let active: usize = tail - head
          if active > 0usize {
            if active <= nbuf.len() && head <= buf.len() && active <= buf.len() - head {
              copy_fast(nbuf, 0usize, buf, head, active)
            } else {
              return -3i32
            }
          }
          buf = nbuf
          cap = new_cap
          head = 0usize
          tail = active
        }
      }

      let space: usize = cap - tail
      let want: usize = if space > SCAN_CHUNK { SCAN_CHUNK } else { space }
      if tail >= buf.len() {
        return -1i32
      }
      let nr: i64 = read_fd_range(fd, &mut buf[tail..(tail + want)], want)
      if nr < 0i64 {
        return -1i32
      }
      if nr == 0i64 {
        break
      }
      let n: usize = nr as usize
      if n > want {
        return -1i32
      }
      let new_tail: usize = tail + n
      if tail > new_tail || new_tail > buf.len() {
        return -1i32
      }
      let added_nl: u64 = count_nl_swar(buf, tail, new_tail)
      tail = new_tail
      nl_count = nl_count + added_nl

      // Drop excess complete lines so active window holds at most count newlines
      while nl_count > count && head < tail {
        if head > tail || tail > buf.len() {
          return -1i32
        }
        let nl: usize = find_nl_swar(buf, head, tail)
        if nl >= tail {
          break
        }
        head = nl + 1usize
        nl_count = nl_count - 1u64
      }
    }

    // EOF adjustment: if input did not end with '\n' and we still have count newlines,
    // that means count complete lines + 1 trailing unterminated line = count+1 lines -> drop 1.
    if tail > head && nl_count == count {
      let last_i: usize = tail - 1usize
      if last_i < buf.len() && buf[last_i] != 10u8 {
        if head <= tail && tail <= buf.len() {
          let nl: usize = find_nl_swar(buf, head, tail)
          if nl < tail {
            head = nl + 1usize
          }
        }
      }
    }

    if tail <= head {
      return 0i32
    }
    if tail > buf.len() || head > buf.len() || tail - head > buf.len() - head {
      return -2i32
    }
    if reverse {
      if !emit_reversed_mem(buf, head, tail, false, 0u64, out_buf, out_cap, out_pos_box) {
        return -2i32
      }
      return 0i32
    }
    if !emit_slice(out_buf, out_cap, out_pos_box, buf, head, tail - head) {
      return -2i32
    }
    return 0i32
  }
}

// Non-seekable full reverse (-r with no -n/-c): buffers stream up to MAX_STREAM_BUF, then reverses.
fn tail_pipe_reverse_all(
  fd: i32,
  out_buf: &mut [u8],
  out_cap: usize,
  out_pos_box: &mut [usize]
) -> i32
  requires out_cap <= out_buf.len()
  requires out_cap >= 1usize
  requires out_pos_box.len() >= 1usize
{
  region rr {
    let mut cap: usize = 65536usize
    let mut buf = alloc<u8>(cap) in rr
    let mut len: usize = 0usize

    while true {
      if cap - len < SCAN_CHUNK {
        if cap >= MAX_STREAM_BUF {
          return -3i32
        }
        let mut new_cap: usize = cap * 2usize
        if new_cap > MAX_STREAM_BUF {
          new_cap = MAX_STREAM_BUF
        }
        let mut nbuf = alloc<u8>(new_cap) in rr
        if len > 0usize {
          if len <= nbuf.len() && len <= buf.len() {
            copy_fast(nbuf, 0usize, buf, 0usize, len)
          } else {
            return -3i32
          }
        }
        buf = nbuf
        cap = new_cap
      }
      let space: usize = cap - len
      let want: usize = if space > SCAN_CHUNK { SCAN_CHUNK } else { space }
      if len >= buf.len() {
        return -1i32
      }
      let nr: i64 = read_fd_range(fd, &mut buf[len..(len + want)], want)
      if nr < 0i64 {
        return -1i32
      }
      if nr == 0i64 {
        break
      }
      let n: usize = nr as usize
      if n > want {
        return -1i32
      }
      len = len + n
    }

    if len > buf.len() {
      return -2i32
    }
    if !emit_reversed_mem(buf, 0usize, len, false, 0u64, out_buf, out_cap, out_pos_box) {
      return -2i32
    }
    return 0i32
  }
}

// ---------- Per-fd dispatcher ----------

fn process_fd(
  fd: i32,
  style: i32,
  count: u64,
  opt_r: bool,
  is_seekable: bool,
  cur_pos: i64,
  end_pos: i64,
  io_buf: &mut [u8],
  io_cap: usize,
  out_buf: &mut [u8],
  out_cap: usize,
  out_pos_box: &mut [usize]
) -> i32
  requires io_cap <= io_buf.len()
  requires io_cap >= 1usize
  requires io_cap >= SCAN_CHUNK
  requires out_cap <= out_buf.len()
  requires out_cap >= 1usize
  requires out_pos_box.len() >= 1usize
{
  if opt_r {
    if is_seekable {
      if style == STYLE_NOTSET {
        return tail_seek_reverse(fd, cur_pos, end_pos, false, 0u64, io_buf, out_buf, out_cap, out_pos_box)
      }
      if style == STYLE_RLINES || style == STYLE_FLINES {
        return tail_seek_reverse(fd, cur_pos, end_pos, true, count, io_buf, out_buf, out_cap, out_pos_box)
      }
      // STYLE_RBYTES or STYLE_FBYTES under -r: reverse last `count` bytes
      if count == 0u64 || end_pos <= cur_pos {
        return 0i32
      }
      let avail: u64 = (end_pos - cur_pos) as u64
      let rstart: i64 = if count >= avail { cur_pos } else { end_pos - (count as i64) }
      return tail_seek_reverse(fd, rstart, end_pos, false, 0u64, io_buf, out_buf, out_cap, out_pos_box)
    } else {
      if style == STYLE_NOTSET {
        return tail_pipe_reverse_all(fd, out_buf, out_cap, out_pos_box)
      }
      if style == STYLE_RLINES || style == STYLE_FLINES {
        return tail_pipe_rlines(fd, count, true, out_buf, out_cap, out_pos_box)
      }
      return tail_pipe_rbytes(fd, count, true, io_buf, io_cap, out_buf, out_cap, out_pos_box)
    }
  }

  // Non-reverse mode
  let eff_style: i32 = if style == STYLE_NOTSET { STYLE_RLINES } else { style }
  let eff_count: u64 = if style == STYLE_NOTSET { 10u64 } else { count }

  if is_seekable {
    if eff_style == STYLE_FBYTES {
      return tail_seek_fbytes(fd, cur_pos, end_pos, eff_count, io_buf, io_cap, out_buf, out_pos_box)
    }
    if eff_style == STYLE_RBYTES {
      return tail_seek_rbytes(fd, cur_pos, end_pos, eff_count, io_buf, io_cap, out_buf, out_pos_box)
    }
    if eff_style == STYLE_FLINES {
      if lseek_fd(fd, cur_pos, SEEK_SET) < 0i64 {
        return -1i32
      }
      return tail_stream_flines(fd, eff_count, io_buf, io_cap, out_buf, out_pos_box)
    }
    return tail_seek_rlines(fd, cur_pos, end_pos, eff_count, io_buf, io_cap, out_buf, out_pos_box)
  }

  // Non-seekable stream (pipe/stdin)
  if eff_style == STYLE_FBYTES {
    return tail_pipe_fbytes(fd, eff_count, io_buf, io_cap, out_buf, out_pos_box)
  }
  if eff_style == STYLE_RBYTES {
    return tail_pipe_rbytes(fd, eff_count, false, io_buf, io_cap, out_buf, out_cap, out_pos_box)
  }
  if eff_style == STYLE_FLINES {
    return tail_stream_flines(fd, eff_count, io_buf, io_cap, out_buf, out_pos_box)
  }
  return tail_pipe_rlines(fd, eff_count, false, out_buf, out_cap, out_pos_box)
}

// ---------- CLI offset parsers ----------

// Parse signed/unsigned offset with optional size suffix (k/K/m/M/g/G/t/T/b).
// Returns:
//   0 = ok (out_val[0] = normalized count/skip, out_from_start[0] = 1 if '+' else 0)
//  -1 = invalid syntax
//  -2 = overflow (> MAX_OFFSET_U64)
fn parse_offset(
  buf: &[u8],
  off: usize,
  len: usize,
  out_val: &mut [u64],
  out_from_start: &mut [i32]
) -> i32
  requires off <= buf.len()
  requires len <= buf.len() - off
  requires out_val.len() >= 1usize
  requires out_from_start.len() >= 1usize
{
  let end: usize = off + len
  if end > buf.len() {
    return -1i32
  }
  let mut i: usize = off
  while i < end && i < buf.len() && (buf[i] == 32u8 || buf[i] == 9u8) {
    i = i + 1usize
  }
  if i >= end || i >= buf.len() {
    return -1i32
  }
  let mut from_start: i32 = 0i32
  let c0: u8 = buf[i]
  if c0 == 43u8 { // '+'
    from_start = 1i32
    i = i + 1usize
  } else if c0 == 45u8 { // '-'
    i = i + 1usize
  }
  if i >= end {
    return -1i32
  }
  let mut val: u64 = 0u64
  let mut digits: usize = 0usize
  while i < end && i < buf.len() {
    let ch: u8 = buf[i]
    if ch < 48u8 || ch > 57u8 {
      break
    }
    let d: u64 = (ch - 48u8) as u64
    if val > (MAX_OFFSET_U64 - d) / 10u64 {
      return -2i32
    }
    val = val * 10u64 + d
    digits = digits + 1usize
    i = i + 1usize
  }
  if digits == 0usize {
    return -1i32
  }

  // Optional single size suffix (Apple expand_number subset)
  if i < end && i < buf.len() {
    let sfx: u8 = buf[i]
    let mut mult: u64 = 0u64
    if sfx == 98u8 || sfx == 66u8 { // 'b'/'B' (bytes in Apple expand_number)
      mult = 1u64
    } else if sfx == 107u8 || sfx == 75u8 { // 'k'/'K'
      mult = 1024u64
    } else if sfx == 109u8 || sfx == 77u8 { // 'm'/'M'
      mult = 1048576u64
    } else if sfx == 103u8 || sfx == 71u8 { // 'g'/'G'
      mult = 1073741824u64
    } else if sfx == 116u8 || sfx == 84u8 { // 't'/'T'
      mult = 1099511627776u64
    } else {
      return -1i32
    }
    i = i + 1usize
    if i != end {
      return -1i32
    }
    if mult > 1u64 {
      if val > MAX_OFFSET_U64 / mult {
        return -2i32
      }
      val = val * mult
    }
  }

  if from_start == 1i32 {
    if val > 0u64 {
      val = val - 1u64
    }
  }
  out_val[0] = val
  out_from_start[0] = from_start
  return 0i32
}

// Parse legacy shorthand at argv[1]: [-|+]DIGITS[c|l|b][r]
// Returns:
//   0 = ok (sets out_style[0], out_val[0], out_rev[0])
//  -1 = invalid syntax
//  -2 = overflow
//  -3 = follow mode (-f/-F) unsupported
fn parse_legacy_arg(
  buf: &[u8],
  len: usize,
  out_style: &mut [i32],
  out_val: &mut [u64],
  out_rev: &mut [i32]
) -> i32
  requires len <= buf.len()
  requires len >= 2usize
  requires out_style.len() >= 1usize
  requires out_val.len() >= 1usize
  requires out_rev.len() >= 1usize
{
  let is_plus: bool = buf[0] == 43u8
  let mut i: usize = 1usize
  let mut val: u64 = 0u64
  while i < len {
    let ch: u8 = buf[i]
    if ch < 48u8 || ch > 57u8 {
      break
    }
    let d: u64 = (ch - 48u8) as u64
    if val > (MAX_OFFSET_U64 - d) / 10u64 {
      return -2i32
    }
    val = val * 10u64 + d
    i = i + 1usize
  }

  let mut is_bytes: bool = false
  let mut rev: i32 = 0i32

  if i < len {
    let u: u8 = buf[i]
    if u == 99u8 { // 'c'
      is_bytes = true
      i = i + 1usize
    } else if u == 108u8 { // 'l'
      is_bytes = false
      i = i + 1usize
    } else if u == 98u8 { // 'b' (512-byte blocks per POSIX legacy syntax)
      is_bytes = true
      if val > MAX_OFFSET_U64 / 512u64 {
        return -2i32
      }
      val = val * 512u64
      i = i + 1usize
    }
  }
  if i < len {
    let t: u8 = buf[i]
    if t == 114u8 { // 'r'
      rev = 1i32
      i = i + 1usize
    } else if t == 102u8 || t == 70u8 { // 'f'/'F'
      return -3i32
    }
  }
  if i != len {
    return -1i32
  }

  if is_plus {
    if val > 0u64 {
      val = val - 1u64
    }
    out_style[0] = if is_bytes { STYLE_FBYTES } else { STYLE_FLINES }
  } else {
    out_style[0] = if is_bytes { STYLE_RBYTES } else { STYLE_RLINES }
  }
  out_val[0] = val
  out_rev[0] = rev
  return 0i32
}

// ---------- Main entry point ----------

fn main() -> i32 {
  region r {
    let argc: i64 = cli_arg_count()
    let mut arg = alloc<u8>(4096usize) in r
    let mut errbuf = alloc<u8>(4608usize) in r
    let mut st = alloc<u8>(STAT_BUF_SIZE) in r

    let mut parsed_val = alloc<u64>(1usize) in r
    let mut parsed_from_start = alloc<i32>(1usize) in r
    let mut legacy_style = alloc<i32>(1usize) in r
    let mut legacy_rev = alloc<i32>(1usize) in r

    let mut style: i32 = STYLE_NOTSET
    let mut count: u64 = 10u64
    let mut opt_r: bool = false
    let mut header_mode: i32 = HDR_AUTO

    let mut first_pos: i64 = argc
    let mut idx: i64 = 1i64

    // Check obsolete legacy shorthand at argv[1] ONLY: [-|+]DIGITS[c|l|b][r]
    if idx < argc {
      let an1: i64 = cli_arg_bytes(1usize, arg)
      if an1 < 0i64 || an1 >= 4096i64 {
        emit_err_str(errbuf, "phase_tail: argument too long\n")
        return 1i32
      }
      let len1: usize = an1 as usize
      if len1 >= 2usize && (arg[0] == 45u8 || arg[0] == 43u8) && arg[1] >= 48u8 && arg[1] <= 57u8 {
        let lrc: i32 = parse_legacy_arg(arg, len1, legacy_style, parsed_val, legacy_rev)
        if lrc == -3i32 {
          emit_err_str(errbuf, "phase_tail: follow mode (-f/-F) is not supported in this build\n")
          return 1i32
        }
        if lrc != 0i32 {
          emit_bad_offset(errbuf, arg, 0usize, len1, lrc == -2i32)
          return 1i32
        }
        style = legacy_style[0]
        count = parsed_val[0]
        if legacy_rev[0] == 1i32 {
          opt_r = true
        }
        idx = 2i64
      }
    }

    // Standard option parsing loop
    while idx < argc {
      let an: i64 = cli_arg_bytes(idx as usize, arg)
      if an < 0i64 || an >= 4096i64 {
        emit_err_str(errbuf, "phase_tail: argument too long\n")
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

      // Long options
      if arg[1] == 45u8 {
        if str_eq_bytes(arg, len, "--help") {
          if !emit_help_stdout(errbuf) {
            return 1i32
          }
          return 0i32
        }
        if str_eq_bytes(arg, len, "--quiet") || str_eq_bytes(arg, len, "--silent") {
          header_mode = HDR_QUIET
          idx = idx + 1i64
          continue
        }
        if str_eq_bytes(arg, len, "--verbose") {
          header_mode = HDR_VERBOSE
          idx = idx + 1i64
          continue
        }
        if str_eq_bytes(arg, len, "--follow") || starts_with_bytes(arg, len, "--follow=") {
          emit_err_str(errbuf, "phase_tail: follow mode (-f/-F/--follow) is not supported in this build\n")
          return 1i32
        }
        if str_eq_bytes(arg, len, "--lines") || starts_with_bytes(arg, len, "--lines=") {
          if style != STYLE_NOTSET {
            emit_usage_stderr(errbuf)
            return 1i32
          }
          let mut rc_p: i32 = 0i32
          if len > 7usize {
            rc_p = parse_offset(arg, 8usize, len - 8usize, parsed_val, parsed_from_start)
            if rc_p != 0i32 {
              emit_bad_offset(errbuf, arg, 8usize, len - 8usize, rc_p == -2i32)
              return 1i32
            }
          } else {
            idx = idx + 1i64
            if idx >= argc {
              emit_missing_arg(errbuf, 110u8)
              return 1i32
            }
            let vn: i64 = cli_arg_bytes(idx as usize, arg)
            if vn < 0i64 || vn >= 4096i64 {
              emit_err_str(errbuf, "phase_tail: offset argument too long\n")
              return 1i32
            }
            let vlen: usize = vn as usize
            rc_p = parse_offset(arg, 0usize, vlen, parsed_val, parsed_from_start)
            if rc_p != 0i32 {
              emit_bad_offset(errbuf, arg, 0usize, vlen, rc_p == -2i32)
              return 1i32
            }
          }
          style = if parsed_from_start[0] == 1i32 { STYLE_FLINES } else { STYLE_RLINES }
          count = parsed_val[0]
          idx = idx + 1i64
          continue
        }
        if str_eq_bytes(arg, len, "--bytes") || starts_with_bytes(arg, len, "--bytes=") {
          if style != STYLE_NOTSET {
            emit_usage_stderr(errbuf)
            return 1i32
          }
          let mut rc_p: i32 = 0i32
          if len > 7usize {
            rc_p = parse_offset(arg, 8usize, len - 8usize, parsed_val, parsed_from_start)
            if rc_p != 0i32 {
              emit_bad_offset(errbuf, arg, 8usize, len - 8usize, rc_p == -2i32)
              return 1i32
            }
          } else {
            idx = idx + 1i64
            if idx >= argc {
              emit_missing_arg(errbuf, 99u8)
              return 1i32
            }
            let vn: i64 = cli_arg_bytes(idx as usize, arg)
            if vn < 0i64 || vn >= 4096i64 {
              emit_err_str(errbuf, "phase_tail: offset argument too long\n")
              return 1i32
            }
            let vlen: usize = vn as usize
            rc_p = parse_offset(arg, 0usize, vlen, parsed_val, parsed_from_start)
            if rc_p != 0i32 {
              emit_bad_offset(errbuf, arg, 0usize, vlen, rc_p == -2i32)
              return 1i32
            }
          }
          style = if parsed_from_start[0] == 1i32 { STYLE_FBYTES } else { STYLE_RBYTES }
          count = parsed_val[0]
          idx = idx + 1i64
          continue
        }
        emit_err_str(errbuf, "phase_tail: unrecognized long option\n")
        emit_usage_stderr(errbuf)
        return 1i32
      }

      // Short options (supports attached forms like -n2, -n+2, -c10, -qn2, -rn2)
      let mut j: usize = 1usize
      while j < len && j < arg.len() {
        let ch: u8 = arg[j]
        if ch == 110u8 || ch == 99u8 { // 'n' or 'c'
          if style != STYLE_NOTSET {
            emit_usage_stderr(errbuf)
            return 1i32
          }
          let is_bytes: bool = ch == 99u8
          if j + 1usize < len {
            let v_off: usize = j + 1usize
            let v_len: usize = len - v_off
            if v_off > arg.len() || v_len > arg.len() - v_off {
              return 1i32
            }
            let rc_p: i32 = parse_offset(arg, v_off, v_len, parsed_val, parsed_from_start)
            if rc_p != 0i32 {
              emit_bad_offset(errbuf, arg, v_off, v_len, rc_p == -2i32)
              return 1i32
            }
          } else {
            idx = idx + 1i64
            if idx >= argc {
              emit_missing_arg(errbuf, ch)
              return 1i32
            }
            let vn: i64 = cli_arg_bytes(idx as usize, arg)
            if vn < 0i64 || vn >= 4096i64 {
              emit_err_str(errbuf, "phase_tail: offset argument too long\n")
              return 1i32
            }
            let v_len: usize = vn as usize
            let rc_p: i32 = parse_offset(arg, 0usize, v_len, parsed_val, parsed_from_start)
            if rc_p != 0i32 {
              emit_bad_offset(errbuf, arg, 0usize, v_len, rc_p == -2i32)
              return 1i32
            }
          }
          if is_bytes {
            style = if parsed_from_start[0] == 1i32 { STYLE_FBYTES } else { STYLE_RBYTES }
          } else {
            style = if parsed_from_start[0] == 1i32 { STYLE_FLINES } else { STYLE_RLINES }
          }
          count = parsed_val[0]
          j = len
        } else if ch == 113u8 { // 'q'
          header_mode = HDR_QUIET
          j = j + 1usize
        } else if ch == 118u8 { // 'v'
          header_mode = HDR_VERBOSE
          j = j + 1usize
        } else if ch == 114u8 { // 'r'
          opt_r = true
          j = j + 1usize
        } else if ch == 102u8 || ch == 70u8 { // 'f' or 'F'
          emit_err_str(errbuf, "phase_tail: follow mode (-f/-F) is not supported in this build\n")
          return 1i32
        } else {
          emit_illegal_opt(errbuf, ch)
          return 1i32
        }
      }
      idx = idx + 1i64
    }

    // Allocate streaming buffers inside main region
    let mut io_buf = alloc<u8>(IO_BUF_CAP) in r
    let mut out_buf = alloc<u8>(IO_BUF_CAP) in r
    let mut out_pos_box = alloc<usize>(1usize) in r
    out_pos_box[0] = 0usize

    let mut exit_code: i32 = 0i32

    if first_pos >= argc {
      // Implicit stdin (no header even with -v, matching Apple /usr/bin/tail)
      let mut is_seekable: bool = false
      let mut cur_pos: i64 = 0i64
      let mut end_pos: i64 = 0i64
      let mut stf = [0u64; 8]
      if fstat_fields(0i32, &mut stf) == 0i32 {
        let ftype: u32 = (stf[1usize] as u32) & S_IFMT
        if ftype == S_IFDIR {
          emit_err_str(errbuf, "phase_tail: stdin: Is a directory\n")
          return 1i32
        }
        if ftype == S_IFREG {
          let cp: i64 = lseek_fd(0i32, 0i64, SEEK_CUR)
          if cp >= 0i64 {
            let ep: i64 = lseek_fd(0i32, 0i64, SEEK_END)
            if ep >= cp {
              is_seekable = true
              cur_pos = cp
              end_pos = ep
            }
          }
        }
      }
      let rc: i32 = process_fd(0i32, style, count, opt_r, is_seekable, cur_pos, end_pos, io_buf, IO_BUF_CAP, out_buf, IO_BUF_CAP, out_pos_box)
      if rc != 0i32 {
        let _f: bool = flush_out(out_buf, out_pos_box)
        if rc == -1i32 {
          emit_err_str(errbuf, "phase_tail: stdin: read error\n")
        } else if rc == -3i32 {
          emit_err_str(errbuf, "phase_tail: stdin: buffer limit exceeded\n")
        } else {
          emit_err_str(errbuf, "phase_tail: stdout: write error\n")
        }
        return 1i32
      }
    } else {
      let n_files: i64 = argc - first_pos
      let want_header: bool = (header_mode == HDR_VERBOSE) || (header_mode == HDR_AUTO && n_files > 1i64)
      let mut printed_any_header: bool = false

      let mut fi: i64 = first_pos
      while fi < argc {
        let fn_len_i: i64 = cli_arg_bytes(fi as usize, arg)
        if fn_len_i < 0i64 || fn_len_i >= 4096i64 {
          let _f: bool = flush_out(out_buf, out_pos_box)
          emit_err_str(errbuf, "phase_tail: file path too long\n")
          exit_code = 1i32
          fi = fi + 1i64
          continue
        }
        let fn_len: usize = fn_len_i as usize
        if fn_len > arg.len() {
          emit_err_str(errbuf, "phase_tail: file path too long\n")
          return 1i32
        }
        let is_stdin: bool = fn_len == 1usize && arg[0] == 45u8
        let mut fd: i32 = 0i32
        if !is_stdin {
          fd = open_readonly(arg, fn_len)
          if fd < 0i32 {
            let _f: bool = flush_out(out_buf, out_pos_box)
            emit_file_err(errbuf, arg, fn_len, "No such file or directory")
            exit_code = 1i32
            fi = fi + 1i64
            continue
          }
        }

        let mut is_seekable: bool = false
        let mut cur_pos: i64 = 0i64
        let mut end_pos: i64 = 0i64
        let mut stf = [0u64; 8]
        if fstat_fields(fd, &mut stf) == 0i32 {
          let ftype: u32 = (stf[1usize] as u32) & S_IFMT
          if ftype == S_IFDIR {
            if !is_stdin {
              let _c: i32 = close_fd(fd)
            }
            let _f: bool = flush_out(out_buf, out_pos_box)
            emit_file_err(errbuf, arg, fn_len, "Is a directory")
            exit_code = 1i32
            fi = fi + 1i64
            continue
          }
          if ftype == S_IFREG {
            let cp: i64 = lseek_fd(fd, 0i64, SEEK_CUR)
            if cp >= 0i64 {
              let ep: i64 = lseek_fd(fd, 0i64, SEEK_END)
              if ep >= cp {
                is_seekable = true
                cur_pos = cp
                end_pos = ep
              }
            }
          }
        }

        if want_header {
          if !emit_header(out_buf, IO_BUF_CAP, out_pos_box, arg, fn_len, printed_any_header) {
            if !is_stdin {
              let _c: i32 = close_fd(fd)
            }
            emit_err_str(errbuf, "phase_tail: stdout: write error\n")
            return 1i32
          }
          printed_any_header = true
        }

        let rc: i32 = process_fd(fd, style, count, opt_r, is_seekable, cur_pos, end_pos, io_buf, IO_BUF_CAP, out_buf, IO_BUF_CAP, out_pos_box)
        if !is_stdin {
          let _c: i32 = close_fd(fd)
        }
        if rc != 0i32 {
          let _f: bool = flush_out(out_buf, out_pos_box)
          if rc == -1i32 {
            if is_stdin {
              emit_err_str(errbuf, "phase_tail: stdin: read error\n")
            } else {
              emit_file_err(errbuf, arg, fn_len, "read error")
            }
          } else if rc == -3i32 {
            emit_file_err(errbuf, arg, fn_len, "buffer limit exceeded")
          } else {
            emit_err_str(errbuf, "phase_tail: stdout: write error\n")
            return 1i32
          }
          exit_code = 1i32
        }
        fi = fi + 1i64
      }
    }

    if !flush_out(out_buf, out_pos_box) {
      emit_err_str(errbuf, "phase_tail: stdout: write error\n")
      return 1i32
    }
    return exit_code
  }
}
