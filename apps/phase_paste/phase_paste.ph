use std::fs::{open_ro, read_fd_range, close_fd}

// phase_paste: Pure safe Phase streaming replacement for POSIX/BSD /usr/bin/paste.
// Features:
//   - Parallel mode (default): merges corresponding lines of multiple files with tab or -d list
//   - Serial mode (-s): merges all lines of each file in turn, preserving BSD trailing-newline rules
//   - Delimiter cycling (-d list): exact Apple BSD /usr/bin/paste escape semantics:
//     \n (newline), \t (tab), \\ (backslash), \0 (empty string), trailing \ (empty string),
//     \<other> (literal <other>)
//   - Attached & combined short flags (-d,, -sd,, -ds, -ss), -- end-of-options, --help
//   - Stdin ("-") operand including multiple "-" operands cycling lines circularly from stdin
//   - Binary NUL-safe, unequal file lengths, empty files, missing trailing newlines
//   - True O(1) streaming RSS with 64 KiB I/O buffers (zero line-length limit even on multi-GiB
//     mega-lines), 64-bit SWAR newline scanning (native load_le64 + ctz64), dedicated 2-file
//     parallel fast path, and zero-copy in-place single-delimiter serial fast path
//   - Fail-closed (rc=1, stdout=0 B, NO_COLOR=1 clean ASCII stderr) on invalid flags,
//     missing -d argument, empty -d list, missing file operands, missing/unreadable files,
//     directories, too many open files, and I/O errors
//   - Zero unsafe, zero unproven phasec verify contracts, libSystem.B.dylib only.

// Zero extern "C", zero unsafe: uses safe Phase runtime I/O and mmap builtins.

// ---------- Constants ----------

const OUT_CAP: usize = 65536usize
const READ_CAP: usize = 65536usize
const MAX_ARG: usize = 4096usize
const MAX_DELIMS: usize = 4096usize
const MAX_PAR_FILES: usize = 16384usize
const DELIM_EMPTY: u16 = 256u16

// ---------- Low-level buffer, I/O & stderr helpers ----------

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

fn copy_fast(dst: &mut [u8], dst_off: usize, src: &[u8], src_off: usize, len: usize)
  requires dst_off <= dst.len()
  requires len <= dst.len() - dst_off
  requires src_off <= src.len()
  requires len <= src.len() - src_off
{
  let mut d: usize = dst_off
  let mut s: usize = src_off
  let dend: usize = dst_off + len
  while d < dend {
    if d < dst.len() {
      if s < src.len() {
        dst[d] = src[s]
      }
    }
    d = d + 1usize
    s = s + 1usize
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

fn emit_byte(out_buf: &mut [u8], out_cap: usize, out_pos_box: &mut [usize], ch: u8) -> bool
  requires out_cap <= out_buf.len()
  requires out_cap >= 1usize
  requires out_pos_box.len() >= 1usize
{
  let mut opos: usize = out_pos_box[0]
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
  out_pos_box[0] = opos + 1usize
  return true
}

fn emit_delim(out_buf: &mut [u8], out_cap: usize, out_pos_box: &mut [usize], d: u16) -> bool
  requires out_cap <= out_buf.len()
  requires out_cap >= 1usize
  requires out_pos_box.len() >= 1usize
{
  if d < DELIM_EMPTY {
    return emit_byte(out_buf, out_cap, out_pos_box, d as u8)
  }
  return true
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

fn read_src(handle: i64, _foff: i64, dst: &mut [u8], off: usize, max_len: usize) -> i64
  requires off <= dst.len()
  requires max_len <= dst.len() - off
{
  if handle == -2i64 {
    return read_stdin_bytes(&mut dst[off..(off + max_len)])
  }
  return read_fd_range(handle as i32, &mut dst[off..(off + max_len)], max_len)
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

fn write_errbuf(errbuf: &[u8], p: usize) {
  if p > 0usize && p <= errbuf.len() {
    let _ok: bool = write_all_fd(2i32, errbuf, 0usize, p)
  }
}

fn emit_err_str(errbuf: &mut [u8], msg: str) {
  let p: usize = b_push_str(errbuf, 0usize, msg)
  write_errbuf(errbuf, p)
}

fn emit_usage_stderr(errbuf: &mut [u8]) {
  emit_err_str(errbuf, "usage: phase_paste [-s] [-d delimiters] file ...\n")
}

fn emit_help_stdout(buf: &mut [u8]) -> bool {
  let mut p: usize = 0usize
  p = b_push_str(buf, p, "usage: phase_paste [-s] [-d delimiters] file ...\n")
  p = b_push_str(buf, p, "\nOptions:\n")
  p = b_push_str(buf, p, "  -d list   cycle through delimiters in list (default TAB)\n")
  p = b_push_str(buf, p, "            escapes: \\n (newline), \\t (tab), \\\\ (backslash), \\0 (empty)\n")
  p = b_push_str(buf, p, "  -s        serial mode: merge lines of one file at a time\n")
  p = b_push_str(buf, p, "  --        end of options\n")
  p = b_push_str(buf, p, "  --help    print this help and exit\n")
  p = b_push_str(buf, p, "\nOperands:\n")
  p = b_push_str(buf, p, "  -         read standard input (multiple '-' cycle lines from stdin)\n")
  if p <= buf.len() {
    return write_all_fd(1i32, buf, 0usize, p)
  }
  return false
}

fn emit_illegal_opt(errbuf: &mut [u8], bad: u8) {
  let mut p: usize = 0usize
  p = b_push_str(errbuf, p, "phase_paste: illegal option -- ")
  p = b_push(errbuf, p, bad)
  p = b_push_str(errbuf, p, "\nusage: phase_paste [-s] [-d delimiters] file ...\n")
  write_errbuf(errbuf, p)
}

fn emit_unrec_opt(errbuf: &mut [u8], arg: &[u8], len: usize)
  requires len <= arg.len()
{
  let mut p: usize = 0usize
  p = b_push_str(errbuf, p, "phase_paste: unrecognized option `")
  p = b_push_bytes(errbuf, p, arg, 0usize, len)
  p = b_push_str(errbuf, p, "'\nusage: phase_paste [-s] [-d delimiters] file ...\n")
  write_errbuf(errbuf, p)
}

fn emit_missing_arg(errbuf: &mut [u8], opt: u8) {
  let mut p: usize = 0usize
  p = b_push_str(errbuf, p, "phase_paste: option requires an argument -- ")
  p = b_push(errbuf, p, opt)
  p = b_push_str(errbuf, p, "\nusage: phase_paste [-s] [-d delimiters] file ...\n")
  write_errbuf(errbuf, p)
}

fn emit_open_err(errbuf: &mut [u8], path: &[u8], path_len: usize)
  requires path_len <= path.len()
{
  let mut p: usize = 0usize
  p = b_push_str(errbuf, p, "phase_paste: ")
  p = b_push_bytes(errbuf, p, path, 0usize, path_len)
  p = b_push_str(errbuf, p, ": cannot open file\n")
  write_errbuf(errbuf, p)
}

fn emit_read_err(errbuf: &mut [u8], path: &[u8], path_len: usize, is_stdin: bool)
  requires path_len <= path.len()
{
  let mut p: usize = 0usize
  p = b_push_str(errbuf, p, "phase_paste: ")
  if is_stdin {
    p = b_push_str(errbuf, p, "stdin")
  } else {
    p = b_push_bytes(errbuf, p, path, 0usize, path_len)
  }
  p = b_push_str(errbuf, p, ": read error\n")
  write_errbuf(errbuf, p)
}

// ---------- Delimiter list decoder (exact Apple BSD /usr/bin/paste semantics) ----------

// Decodes raw[off..off+rlen] into delims[].
// Returns decoded delimiter count (0 if rlen == 0).
fn parse_delims(raw: &[u8], off: usize, rlen: usize, delims: &mut [u16]) -> usize
  requires off <= raw.len()
  requires rlen <= raw.len() - off
{
  if rlen == 0usize {
    return 0usize
  }
  let end: usize = off + rlen
  let mut i: usize = off
  let mut cnt: usize = 0usize
  while i < end {
    if i < raw.len() {
      if cnt < delims.len() {
        let ch: u8 = raw[i]
        i = i + 1usize
        if ch == ('\\' as u8) {
          if i >= end {
            // Apple BSD paste: trailing lone backslash decodes to empty delimiter (\0)
            delims[cnt] = DELIM_EMPTY
            cnt = cnt + 1usize
            break
          }
          if i < raw.len() {
            let esc: u8 = raw[i]
            i = i + 1usize
            if cnt < delims.len() {
              if esc == ('n' as u8) {
                delims[cnt] = 10u16
              } else if esc == ('t' as u8) {
                delims[cnt] = 9u16
              } else if esc == ('0' as u8) {
                delims[cnt] = DELIM_EMPTY
              } else {
                delims[cnt] = esc as u16
              }
            }
            cnt = cnt + 1usize
          } else {
            break
          }
        } else {
          delims[cnt] = ch as u16
          cnt = cnt + 1usize
        }
      } else {
        break
      }
    } else {
      break
    }
  }
  return cnt
}

// ---------- Branchless 64-bit SWAR newline scanner (load_le64 + ctz64) ----------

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

// Find first '\n' (10u8) in buf[start..end]. Returns index of '\n', or end if absent.
fn find_nl_swar(buf: &[u8], start: usize, end: usize) -> usize
  requires start <= end
  requires end <= buf.len()
{
  let mut i: usize = start
  while i + 8usize <= end {
    let m: u64 = swar_nl_mask(swar_load_le64(buf, i))
    if m != 0u64 {
      return i + (((ctz64(m) as usize) >> 3usize) & 7usize)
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

// ---------- Serial mode (-s) streaming engines (O(1) 64 KiB RSS) ----------

// Fast zero-copy path for -s with a single non-empty byte delimiter (e.g. default TAB or -d,).
// Reads into in_buf[1..65537], patches '\n' in-place via SWAR, and writes directly to fd 1.
fn paste_serial_single_byte(fd: i64, in_buf: &mut [u8], d: u8) -> i32
  requires in_buf.len() >= 65537usize
{
  let mut pending_nl: bool = false
  let mut foff: i64 = 0i64
  while true {
    let nr: i64 = read_src(fd, foff, in_buf, 1usize, 65536usize)
    if nr > 0i64 { foff = foff + nr }
    if nr < 0i64 {
      return -1i32
    }
    if nr == 0i64 {
      break
    }
    let n: usize = nr as usize
    if n > 65536usize {
      return -1i32
    }
    let mut start: usize = 1usize
    if pending_nl {
      in_buf[0usize] = d
      start = 0usize
      pending_nl = false
    }
    let mut end: usize = 1usize + n
    if n < in_buf.len() {
      if in_buf[n] == 10u8 {
        pending_nl = true
        end = n
      }
    }
    if end > in_buf.len() {
      return -1i32
    }
    if d != 10u8 {
      let mut p: usize = 1usize
      while p < end {
        let nl: usize = if p <= end { find_nl_swar(in_buf, p, end) } else { end }
        if nl >= end {
          break
        }
        if nl < in_buf.len() {
          in_buf[nl] = d
        }
        p = nl + 1usize
      }
    }
    if end > start {
      if start > in_buf.len() || end - start > in_buf.len() - start {
        return -2i32
      }
      if !write_all_fd(1i32, in_buf, start, end - start) {
        return -2i32
      }
    }
  }
  if pending_nl {
    in_buf[0usize] = 10u8
    if !write_all_fd(1i32, in_buf, 0usize, 1usize) {
      return -2i32
    }
  }
  return 0i32
}

// General -s path supporting cycling multi-character -d lists and \0 empty delimiters.
fn paste_serial_general(
  fd: i64,
  in_buf: &mut [u8],
  out_buf: &mut [u8],
  out_pos_box: &mut [usize],
  delims: &[u16],
  delim_count: usize
) -> i32
  requires in_buf.len() >= 65536usize
  requires out_buf.len() >= 65536usize
  requires out_pos_box.len() >= 1usize
  requires delim_count >= 1usize
  requires delim_count <= delims.len()
{
  let mut pending_nl: bool = false
  let mut di: usize = 0usize
  let mut foff: i64 = 0i64
  while true {
    let nr: i64 = read_src(fd, foff, in_buf, 0usize, 65536usize)
    if nr > 0i64 { foff = foff + nr }
    if nr < 0i64 {
      return -1i32
    }
    if nr == 0i64 {
      break
    }
    let n: usize = nr as usize
    if n > 65536usize {
      return -1i32
    }
    if pending_nl {
      if di < delims.len() {
        if !emit_delim(out_buf, 65536usize, out_pos_box, delims[di]) {
          return -2i32
        }
      }
      di = di + 1usize
      if di >= delim_count {
        di = 0usize
      }
      pending_nl = false
    }
    let mut work: usize = n
    let last_idx: usize = n - 1usize
    if last_idx < in_buf.len() {
      if in_buf[last_idx] == 10u8 {
        pending_nl = true
        work = last_idx
      }
    }
    if work > in_buf.len() {
      return -1i32
    }
    let mut p: usize = 0usize
    while p < work {
      let nl: usize = if p <= work { find_nl_swar(in_buf, p, work) } else { work }
      if nl > p {
        if p > in_buf.len() || nl - p > in_buf.len() - p {
          return -2i32
        }
        if !emit_slice(out_buf, 65536usize, out_pos_box, in_buf, p, nl - p) {
          return -2i32
        }
      }
      if nl < work {
        if di < delims.len() {
          if !emit_delim(out_buf, 65536usize, out_pos_box, delims[di]) {
            return -2i32
          }
        }
        di = di + 1usize
        if di >= delim_count {
          di = 0usize
        }
        p = nl + 1usize
      } else {
        break
      }
    }
  }
  if pending_nl {
    if !emit_byte(out_buf, 65536usize, out_pos_box, 10u8) {
      return -2i32
    }
  }
  if !flush_out(out_buf, out_pos_box) {
    return -2i32
  }
  return 0i32
}

// ---------- Parallel mode: 1-file fast path ----------

fn paste_parallel_one(fd: i64, in_buf: &mut [u8]) -> i32
  requires in_buf.len() >= 65536usize
{
  let mut had_any: bool = false
  let mut last_byte: u8 = 10u8
  let mut foff: i64 = 0i64
  while true {
    let nr: i64 = read_src(fd, foff, in_buf, 0usize, 65536usize)
    if nr > 0i64 { foff = foff + nr }
    if nr < 0i64 {
      return -1i32
    }
    if nr == 0i64 {
      break
    }
    let n: usize = nr as usize
    if n > 65536usize {
      return -1i32
    }
    had_any = true
    let last_idx: usize = n - 1usize
    if last_idx < in_buf.len() {
      last_byte = in_buf[last_idx]
    }
    if !write_all_fd(1i32, in_buf, 0usize, n) {
      return -2i32
    }
  }
  if had_any && last_byte != 10u8 {
    in_buf[0usize] = 10u8
    if !write_all_fd(1i32, in_buf, 0usize, 1usize) {
      return -2i32
    }
  }
  return 0i32
}

// ---------- Parallel mode: 2-file ultra-fast streaming engine ----------

// Stream one complete line (excluding '\n') from a single 64 KiB stream buffer into out_buf.
// Precondition: stream is NOT at EOF and pos < end (at least 1 unread byte available).
// Returns 0 on ok, -1 on read error, -2 on write error.
fn stream_line_single(
  fd: i64,
  buf: &mut [u8],
  state: &mut [usize],
  out_buf: &mut [u8],
  out_pos_box: &mut [usize]
) -> i32
  requires buf.len() >= 65536usize
  requires state.len() >= 4usize
  requires out_buf.len() >= 65536usize
  requires out_pos_box.len() >= 1usize
{
  let mut pos: usize = state[0]
  let mut end: usize = state[1]
  while true {
    if pos > end || end > buf.len() {
      return -1i32
    }
    let nl: usize = find_nl_swar(buf, pos, end)
    let chunk_len: usize = nl - pos
    if chunk_len > 0usize {
      if pos > buf.len() || chunk_len > buf.len() - pos {
        return -1i32
      }
      if !emit_slice(out_buf, 65536usize, out_pos_box, buf, pos, chunk_len) {
        return -2i32
      }
    }
    if nl < end {
      state[0] = nl + 1usize
      state[1] = end
      return 0i32
    }
    let nr: i64 = read_src(fd, state[3] as i64, buf, 0usize, 65536usize)
    if nr > 0i64 { state[3] = state[3] + (nr as usize) }
    if nr < 0i64 {
      return -1i32
    }
    if nr == 0i64 {
      state[0] = 0usize
      state[1] = 0usize
      state[2] = 1usize
      return 0i32
    }
    let n: usize = nr as usize
    if n > 65536usize {
      return -1i32
    }
    pos = 0usize
    end = n
    state[0] = 0usize
    state[1] = n
  }
  return 0i32
}

// Dedicated 2-file parallel paste for two distinct non-stdin fds and a single delimiter.
// Both streams are primed before entering the hot loop so directory/read errors fail closed
// with 0 B stdout.
// Returns 0 on ok, -1 on read error fd0, -2 on read error fd1, -3 on write error.
fn paste_parallel_two(fd0: i64, fd1: i64, d: u16) -> i32 {
  region r {
    let mut buf0 = alloc<u8>(65536usize) in r
    let mut buf1 = alloc<u8>(65536usize) in r
    let mut out_buf = alloc<u8>(65536usize) in r
    let mut out_pos_box = alloc<usize>(1usize) in r
    let mut st0 = alloc<usize>(4usize) in r
    let mut st1 = alloc<usize>(4usize) in r
    st0[3] = 0usize
    st1[3] = 0usize
    out_pos_box[0] = 0usize

    // Prime fd0 and fd1 before emitting any output (catches directories with stdout = 0 B)
    let nr0: i64 = read_src(fd0, st0[3] as i64, buf0, 0usize, 65536usize)
    if nr0 > 0i64 { st0[3] = st0[3] + (nr0 as usize) }
    if nr0 < 0i64 {
      return -1i32
    }
    let n0: usize = nr0 as usize
    if n0 > 65536usize {
      return -1i32
    }
    st0[0] = 0usize
    st0[1] = n0
    st0[2] = if n0 == 0usize { 1usize } else { 0usize }

    let nr1: i64 = read_src(fd1, st1[3] as i64, buf1, 0usize, 65536usize)
    if nr1 > 0i64 { st1[3] = st1[3] + (nr1 as usize) }
    if nr1 < 0i64 {
      return -2i32
    }
    let n1: usize = nr1 as usize
    if n1 > 65536usize {
      return -2i32
    }
    st1[0] = 0usize
    st1[1] = n1
    st1[2] = if n1 == 0usize { 1usize } else { 0usize }

    let has_d: bool = d < DELIM_EMPTY
    let d_byte: u8 = if has_d { d as u8 } else { 0u8 }
    let d_len: usize = if has_d { 1usize } else { 0usize }

    while st0[2] == 0usize || st1[2] == 0usize {
      // Hot inner loop: both streams active and have buffered bytes
      if st0[2] == 0usize && st1[2] == 0usize {
        let mut pos0: usize = st0[0]
        let end0: usize = st0[1]
        let mut pos1: usize = st1[0]
        let end1: usize = st1[1]
        if end0 <= 65536usize && end1 <= 65536usize && end0 <= buf0.len() && end1 <= buf1.len() {
          while pos0 < end0 && pos1 < end1 {
            let nl0: usize = if pos0 <= end0 { find_nl_swar(buf0, pos0, end0) } else { end0 }
            let nl1: usize = if pos1 <= end1 { find_nl_swar(buf1, pos1, end1) } else { end1 }
            if nl0 < end0 && nl1 < end1 {
              let len0: usize = nl0 - pos0
              let len1: usize = nl1 - pos1
              if pos0 > buf0.len() || len0 > buf0.len() - pos0 || pos1 > buf1.len() || len1 > buf1.len() - pos1 {
                return -3i32
              }
              let need: usize = len0 + d_len + len1 + 1usize
              let mut opos: usize = out_pos_box[0]
              if opos <= 65536usize && need <= 65536usize - opos && opos <= out_buf.len() && len0 <= out_buf.len() - opos {
                copy_fast(out_buf, opos, buf0, pos0, len0)
                opos = opos + len0
                if has_d && opos < out_buf.len() {
                  out_buf[opos] = d_byte
                  opos = opos + 1usize
                }
                if opos <= out_buf.len() && len1 <= out_buf.len() - opos {
                  copy_fast(out_buf, opos, buf1, pos1, len1)
                  opos = opos + len1
                }
                if opos < out_buf.len() {
                  out_buf[opos] = 10u8
                  opos = opos + 1usize
                }
                out_pos_box[0] = opos
              } else {
                if !flush_out(out_buf, out_pos_box) {
                  return -3i32
                }
                if !emit_slice(out_buf, 65536usize, out_pos_box, buf0, pos0, len0) {
                  return -3i32
                }
                if has_d {
                  if !emit_byte(out_buf, 65536usize, out_pos_box, d_byte) {
                    return -3i32
                  }
                }
                if !emit_slice(out_buf, 65536usize, out_pos_box, buf1, pos1, len1) {
                  return -3i32
                }
                if !emit_byte(out_buf, 65536usize, out_pos_box, 10u8) {
                  return -3i32
                }
              }
              pos0 = nl0 + 1usize
              pos1 = nl1 + 1usize
            } else {
              break
            }
          }
          st0[0] = pos0
          st1[0] = pos1
        }
      }

      // Refill whichever stream exhausted its buffer
      if st0[2] == 0usize && st0[0] >= st0[1] {
        let r0: i64 = read_src(fd0, st0[3] as i64, buf0, 0usize, 65536usize)
        if r0 > 0i64 { st0[3] = st0[3] + (r0 as usize) }
        if r0 < 0i64 {
          return -1i32
        }
        if r0 == 0i64 {
          st0[0] = 0usize
          st0[1] = 0usize
          st0[2] = 1usize
        } else {
          let rn0: usize = r0 as usize
          if rn0 > 65536usize {
            return -1i32
          }
          st0[0] = 0usize
          st0[1] = rn0
        }
      }
      if st1[2] == 0usize && st1[0] >= st1[1] {
        let r1: i64 = read_src(fd1, st1[3] as i64, buf1, 0usize, 65536usize)
        if r1 > 0i64 { st1[3] = st1[3] + (r1 as usize) }
        if r1 < 0i64 {
          return -2i32
        }
        if r1 == 0i64 {
          st1[0] = 0usize
          st1[1] = 0usize
          st1[2] = 1usize
        } else {
          let rn1: usize = r1 as usize
          if rn1 > 65536usize {
            return -2i32
          }
          st1[0] = 0usize
          st1[1] = rn1
        }
      }

      if st0[2] != 0usize && st1[2] != 0usize {
        break
      }

      // If both still have buffered data after refill, check if both lines fit in buffer
      // before falling back to boundary/mega-line row streaming.
      if st0[2] == 0usize && st1[2] == 0usize {
        let p0: usize = st0[0]
        let e0: usize = st0[1]
        let p1: usize = st1[0]
        let e1: usize = st1[1]
        if p0 < e0 && e0 <= 65536usize && p1 < e1 && e1 <= 65536usize {
          let cnl0: usize = find_nl_swar(buf0, p0, e0)
          let cnl1: usize = find_nl_swar(buf1, p1, e1)
          if cnl0 < e0 && cnl1 < e1 {
            continue
          }
        }
      }

      // Boundary / mega-line / single-active-stream row emission (strictly O(1) RSS)
      if st0[2] == 0usize {
        let s0: i32 = stream_line_single(fd0, buf0, st0, out_buf, out_pos_box)
        if s0 == -1i32 {
          return -1i32
        }
        if s0 == -2i32 {
          return -3i32
        }
      }
      if has_d {
        if !emit_byte(out_buf, 65536usize, out_pos_box, d_byte) {
          return -3i32
        }
      }
      if st1[2] == 0usize {
        let s1: i32 = stream_line_single(fd1, buf1, st1, out_buf, out_pos_box)
        if s1 == -1i32 {
          return -2i32
        }
        if s1 == -2i32 {
          return -3i32
        }
      }
      if !emit_byte(out_buf, 65536usize, out_pos_box, 10u8) {
        return -3i32
      }
    }

    if !flush_out(out_buf, out_pos_box) {
      return -3i32
    }
    return 0i32
  }
}

// ---------- Parallel mode: General N-file streaming engine (multiple '-', -d cycling, O(1) RSS) ----------

fn close_streams(s_fd: &[i64], s_is_stdin: &[u8], count: usize)
  requires count <= s_fd.len()
  requires count <= s_is_stdin.len()
{
  let mut i: usize = 0usize
  while i < count {
    if s_is_stdin[i] == 0u8 && s_fd[i] >= 0i64 {
      let _cl: i32 = close_fd(s_fd[i] as i32)
    }
    i = i + 1usize
  }
}

fn close_all_streams(s_fd: &[i64], s_is_stdin: &[u8], count: usize) {
  let n1: usize = if count <= s_fd.len() { count } else { s_fd.len() }
  let n: usize = if n1 <= s_is_stdin.len() { n1 } else { s_is_stdin.len() }
  if n <= s_fd.len() && n <= s_is_stdin.len() {
    close_streams(s_fd, s_is_stdin, n)
  }
}

fn emit_read_err_arg(errbuf: &mut [u8], arg: &mut [u8], aidx: i64, is_stdin: bool) {
  let an: i64 = cli_arg_bytes(aidx as usize, arg)
  let plen: usize = if an > 0i64 && an < 4096i64 { an as usize } else { 0usize }
  if plen <= arg.len() {
    emit_read_err(errbuf, arg, plen, is_stdin)
  } else {
    emit_read_err(errbuf, arg, 0usize, is_stdin)
  }
}

// Refill stream `sid` inside flat `stream_bufs`. Returns 0 on ok, -1 on read error.
fn refill_flat_stream(
  sid: usize,
  stream_cap: usize,
  s_fd: &[i64],
  s_off: &mut [i64],
  s_pos: &mut [usize],
  s_end: &mut [usize],
  s_eof: &mut [u8],
  stream_bufs: &mut [u8]
) -> i32
  requires sid < s_fd.len()
  requires sid < s_off.len()
  requires sid < s_pos.len()
  requires sid < s_end.len()
  requires sid < s_eof.len()
  requires stream_cap >= 1usize
{
  let base: usize = sid * stream_cap
  if base < stream_bufs.len() && stream_cap <= stream_bufs.len() - base {
    let nr: i64 = read_src(s_fd[sid], s_off[sid], stream_bufs, base, stream_cap)
    if nr > 0i64 { s_off[sid] = s_off[sid] + nr }
    if nr < 0i64 {
      return -1i32
    }
    if nr == 0i64 {
      s_pos[sid] = 0usize
      s_end[sid] = 0usize
      s_eof[sid] = 1u8
      return 0i32
    }
    let n: usize = nr as usize
    if n > stream_cap {
      return -1i32
    }
    s_pos[sid] = 0usize
    s_end[sid] = n
    return 0i32
  }
  return -1i32
}

// Stream one line (excluding '\n') from stream `sid` in `stream_bufs` into `out_buf`.
// Precondition: s_eof[sid] == 0 and s_pos[sid] < s_end[sid].
// Returns 0 on ok, -1 on read error, -2 on write error.
fn stream_line_flat(
  sid: usize,
  stream_cap: usize,
  s_fd: &[i64],
  s_off: &mut [i64],
  s_pos: &mut [usize],
  s_end: &mut [usize],
  s_eof: &mut [u8],
  stream_bufs: &mut [u8],
  out_buf: &mut [u8],
  out_pos_box: &mut [usize]
) -> i32
  requires sid < s_fd.len()
  requires sid < s_off.len()
  requires sid < s_pos.len()
  requires sid < s_end.len()
  requires sid < s_eof.len()
  requires stream_cap >= 1usize
  requires out_buf.len() >= 65536usize
  requires out_pos_box.len() >= 1usize
{
  let base: usize = sid * stream_cap
  if base > stream_bufs.len() || stream_cap > stream_bufs.len() - base {
    return -1i32
  }
  while true {
    let cur_pos: usize = s_pos[sid]
    let cur_end: usize = s_end[sid]
    if cur_pos > cur_end || cur_end > stream_cap {
      return -1i32
    }
    let abs_pos: usize = base + cur_pos
    let abs_end: usize = base + cur_end
    if abs_pos > abs_end || abs_end > stream_bufs.len() {
      return -1i32
    }
    let nl: usize = find_nl_swar(stream_bufs, abs_pos, abs_end)
    let chunk_len: usize = nl - abs_pos
    if chunk_len > 0usize {
      if abs_pos > stream_bufs.len() || chunk_len > stream_bufs.len() - abs_pos {
        return -1i32
      }
      if !emit_slice(out_buf, 65536usize, out_pos_box, stream_bufs, abs_pos, chunk_len) {
        return -2i32
      }
    }
    if nl < abs_end {
      s_pos[sid] = (nl - base) + 1usize
      return 0i32
    }
    let rf: i32 = refill_flat_stream(sid, stream_cap, s_fd, s_off, s_pos, s_end, s_eof, stream_bufs)
    if rf < 0i32 {
      return -1i32
    }
    if s_eof[sid] != 0u8 {
      return 0i32
    }
  }
  return 0i32
}

fn paste_parallel_general(
  first_file: i64,
  argc: i64,
  delims: &[u16],
  delim_count: usize,
  arg: &mut [u8],
  errbuf: &mut [u8]
) -> i32
  requires first_file < argc
  requires delim_count >= 1usize
  requires delim_count <= delims.len()
  requires arg.len() >= 4096usize
{
  let num_files_i64: i64 = argc - first_file
  if num_files_i64 <= 0i64 || num_files_i64 > (MAX_PAR_FILES as i64) {
    emit_err_str(errbuf, "phase_paste: too many input files\n")
    return 1i32
  }
  let num_files: usize = num_files_i64 as usize

  region r {
    let mut op_stream = alloc<usize>(num_files) in r
    let mut s_fd = alloc<i64>(num_files) in r
    let mut s_off = alloc<i64>(num_files) in r
    let mut s_is_stdin = alloc<u8>(num_files) in r
    let mut s_arg_idx = alloc<i64>(num_files) in r
    let mut num_streams: usize = 0usize
    let mut stdin_sid: usize = MAX_PAR_FILES

    // Phase 1: open all file operands before reading or emitting any stdout
    let mut k: usize = 0usize
    while k < num_files {
      let aidx: i64 = first_file + (k as i64)
      let an: i64 = cli_arg_bytes(aidx as usize, arg)
      if an < 0i64 || an >= 4096i64 {
        close_all_streams(s_fd, s_is_stdin, num_streams)
        emit_err_str(errbuf, "phase_paste: path too long\n")
        return 1i32
      }
      let plen: usize = an as usize
      let is_dash: bool = plen == 1usize && arg[0usize] == ('-' as u8)
      if is_dash {
        if stdin_sid == MAX_PAR_FILES {
          let sid: usize = num_streams
          if sid < s_fd.len() && sid < s_is_stdin.len() && sid < s_arg_idx.len() {
            s_fd[sid] = -2i64
            s_off[sid] = 0i64
            s_is_stdin[sid] = 1u8
            s_arg_idx[sid] = aidx
          }
          stdin_sid = sid
          num_streams = num_streams + 1usize
        }
        if k < op_stream.len() {
          op_stream[k] = stdin_sid
        }
      } else {
        let fd: i64 = open_readonly(arg, plen)
        if fd < 0i64 {
          close_all_streams(s_fd, s_is_stdin, num_streams)
          emit_open_err(errbuf, arg, plen)
          return 1i32
        }
        let sid: usize = num_streams
        if sid < s_fd.len() && sid < s_is_stdin.len() && sid < s_arg_idx.len() {
          s_fd[sid] = fd
          s_off[sid] = 0i64
          s_is_stdin[sid] = 0u8
          s_arg_idx[sid] = aidx
        }
        if k < op_stream.len() {
          op_stream[k] = sid
        }
        num_streams = num_streams + 1usize
      }
      k = k + 1usize
    }

    if num_streams == 0usize {
      return 0i32
    }

    // Fast path: 1 file
    if num_files == 1usize {
      let mut in_buf = alloc<u8>(65536usize) in r
      let st: i32 = paste_parallel_one(s_fd[0], in_buf)
      let is_si: bool = s_is_stdin[0] != 0u8
      let a0: i64 = s_arg_idx[0]
      close_all_streams(s_fd, s_is_stdin, num_streams)
      if st == -1i32 {
        emit_read_err_arg(errbuf, arg, a0, is_si)
        return 1i32
      }
      if st == -2i32 {
        emit_err_str(errbuf, "phase_paste: write error\n")
        return 1i32
      }
      return 0i32
    }

    // Ultra-fast path: 2 distinct non-stdin files with single delimiter
    if num_files == 2usize && num_streams == 2usize && delim_count == 1usize {
      if 1usize < s_is_stdin.len() && s_is_stdin[0] == 0u8 && s_is_stdin[1] == 0u8 {
        let st2: i32 = paste_parallel_two(s_fd[0], s_fd[1], delims[0])
        let a0: i64 = s_arg_idx[0]
        let a1: i64 = s_arg_idx[1]
        close_all_streams(s_fd, s_is_stdin, num_streams)
        if st2 == -1i32 {
          emit_read_err_arg(errbuf, arg, a0, false)
          return 1i32
        }
        if st2 == -2i32 {
          emit_read_err_arg(errbuf, arg, a1, false)
          return 1i32
        }
        if st2 == -3i32 {
          emit_err_str(errbuf, "phase_paste: write error\n")
          return 1i32
        }
        return 0i32
      }
    }

    // General N-file streaming engine
    let stream_cap: usize = if num_streams <= 8usize {
      65536usize
    } else if num_streams <= 64usize {
      16384usize
    } else {
      4096usize
    }
    if stream_cap < 1usize {
      close_all_streams(s_fd, s_is_stdin, num_streams)
      emit_err_str(errbuf, "phase_paste: internal buffer error\n")
      return 1i32
    }
    let mut stream_bufs = alloc<u8>(num_streams * stream_cap) in r
    let mut s_pos = alloc<usize>(num_streams) in r
    let mut s_end = alloc<usize>(num_streams) in r
    let mut s_eof = alloc<u8>(num_streams) in r
    let mut out_buf = alloc<u8>(65536usize) in r
    let mut out_pos_box = alloc<usize>(1usize) in r
    out_pos_box[0] = 0usize

    let mut si: usize = 0usize
    while si < num_streams {
      s_pos[si] = 0usize
      s_end[si] = 0usize
      s_eof[si] = 0u8
      // Prime non-stdin streams upfront so directory EISDIR fails closed with 0 B stdout
      if si < s_is_stdin.len() {
        if s_is_stdin[si] == 0u8 {
          if si < s_fd.len() && si < s_off.len() && si < s_pos.len() && si < s_end.len() && si < s_eof.len() {
            let rf: i32 = refill_flat_stream(si, stream_cap, s_fd, s_off, s_pos, s_end, s_eof, stream_bufs)
            if rf < 0i32 {
              let ea: i64 = if si < s_arg_idx.len() { s_arg_idx[si] } else { first_file }
              close_all_streams(s_fd, s_is_stdin, num_streams)
              emit_read_err_arg(errbuf, arg, ea, false)
              return 1i32
            }
          }
        }
      }
      si = si + 1usize
    }

    // Row loop
    while true {
      let mut row_has_data: bool = false
      let mut deferred_delims: usize = 0usize
      let mut di: usize = 0usize
      let mut fi: usize = 0usize
      while fi < num_files {
        let sid: usize = if fi < op_stream.len() { op_stream[fi] } else { 0usize }
        if sid < num_streams && sid < s_fd.len() && sid < s_off.len() && sid < s_pos.len() && sid < s_end.len() && sid < s_eof.len() {
          if s_eof[sid] == 0u8 && s_pos[sid] >= s_end[sid] {
            let rf: i32 = refill_flat_stream(sid, stream_cap, s_fd, s_off, s_pos, s_end, s_eof, stream_bufs)
            if rf < 0i32 {
              let is_si: bool = if sid < s_is_stdin.len() { s_is_stdin[sid] != 0u8 } else { false }
              let ea: i64 = if sid < s_arg_idx.len() { s_arg_idx[sid] } else { first_file }
              close_all_streams(s_fd, s_is_stdin, num_streams)
              emit_read_err_arg(errbuf, arg, ea, is_si)
              return 1i32
            }
          }

          if s_eof[sid] != 0u8 {
            if fi + 1usize < num_files {
              if row_has_data {
                if di < delims.len() {
                  if !emit_delim(out_buf, 65536usize, out_pos_box, delims[di]) {
                    close_all_streams(s_fd, s_is_stdin, num_streams)
                    emit_err_str(errbuf, "phase_paste: write error\n")
                    return 1i32
                  }
                }
                di = di + 1usize
                if di >= delim_count {
                  di = 0usize
                }
              } else {
                deferred_delims = deferred_delims + 1usize
              }
            }
          } else {
            if !row_has_data {
              row_has_data = true
              let mut dd: usize = 0usize
              while dd < deferred_delims {
                if di < delims.len() {
                  if !emit_delim(out_buf, 65536usize, out_pos_box, delims[di]) {
                    close_all_streams(s_fd, s_is_stdin, num_streams)
                    emit_err_str(errbuf, "phase_paste: write error\n")
                    return 1i32
                  }
                }
                di = di + 1usize
                if di >= delim_count {
                  di = 0usize
                }
                dd = dd + 1usize
              }
              deferred_delims = 0usize
            }

            let ls: i32 = stream_line_flat(
              sid, stream_cap, s_fd, s_off, s_pos, s_end, s_eof, stream_bufs, out_buf, out_pos_box
            )
            if ls == -1i32 {
              let is_si: bool = if sid < s_is_stdin.len() { s_is_stdin[sid] != 0u8 } else { false }
              let ea: i64 = if sid < s_arg_idx.len() { s_arg_idx[sid] } else { first_file }
              close_all_streams(s_fd, s_is_stdin, num_streams)
              emit_read_err_arg(errbuf, arg, ea, is_si)
              return 1i32
            }
            if ls == -2i32 {
              close_all_streams(s_fd, s_is_stdin, num_streams)
              emit_err_str(errbuf, "phase_paste: write error\n")
              return 1i32
            }

            if fi + 1usize < num_files {
              if di < delims.len() {
                if !emit_delim(out_buf, 65536usize, out_pos_box, delims[di]) {
                  close_all_streams(s_fd, s_is_stdin, num_streams)
                  emit_err_str(errbuf, "phase_paste: write error\n")
                  return 1i32
                }
              }
              di = di + 1usize
              if di >= delim_count {
                di = 0usize
              }
            }
          }
        } else {
          close_all_streams(s_fd, s_is_stdin, num_streams)
          emit_err_str(errbuf, "phase_paste: internal stream index error\n")
          return 1i32
        }
        fi = fi + 1usize
      }

      if !row_has_data {
        break
      }
      if !emit_byte(out_buf, 65536usize, out_pos_box, 10u8) {
        close_all_streams(s_fd, s_is_stdin, num_streams)
        emit_err_str(errbuf, "phase_paste: write error\n")
        return 1i32
      }
    }

    let ok: bool = flush_out(out_buf, out_pos_box)
    close_all_streams(s_fd, s_is_stdin, num_streams)
    if !ok {
      emit_err_str(errbuf, "phase_paste: write error\n")
      return 1i32
    }
    return 0i32
  }
}

// ---------- Main CLI ----------

fn main() -> i32 {
  region r {
    let argc: i64 = cli_arg_count()
    let mut arg = alloc<u8>(4096usize) in r
    let mut errbuf = alloc<u8>(4608usize) in r
    let mut delims = alloc<u16>(4096usize) in r
    delims[0] = 9u16
    let mut delim_count: usize = 1usize
    let mut serial: bool = false

    let mut idx: i64 = 1i64
    let mut first_file: i64 = argc

    while idx < argc {
      let an: i64 = cli_arg_bytes(idx as usize, arg)
      if an < 0i64 || an >= 4096i64 {
        emit_err_str(errbuf, "phase_paste: argument too long\n")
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
        if str_eq_slice(arg, 0usize, len, "--help") {
          if !emit_help_stdout(errbuf) {
            return 1i32
          }
          return 0i32
        }
        emit_unrec_opt(errbuf, arg, len)
        return 1i32
      }

      // Short options: -s and -d (supporting attached -d, / -sd, / -ds / -ss)
      let mut j: usize = 1usize
      while j < len {
        if j < arg.len() {
          let ch: u8 = arg[j]
          if ch == ('s' as u8) {
            serial = true
            j = j + 1usize
          } else if ch == ('d' as u8) {
            if j + 1usize < len {
              let doff: usize = j + 1usize
              if doff > len || len > arg.len() || doff > arg.len() {
                emit_err_str(errbuf, "phase_paste: delimiter list too long\n")
                return 1i32
              }
              let dcnt: usize = parse_delims(arg, doff, len - doff, delims)
              if dcnt == 0usize {
                emit_err_str(errbuf, "phase_paste: no delimiters specified\n")
                return 1i32
              }
              delim_count = dcnt
              break
            } else {
              if idx + 1i64 >= argc {
                emit_missing_arg(errbuf, 'd' as u8)
                return 1i32
              }
              idx = idx + 1i64
              let vn: i64 = cli_arg_bytes(idx as usize, arg)
              if vn < 0i64 || vn >= 4096i64 {
                emit_err_str(errbuf, "phase_paste: delimiter list too long\n")
                return 1i32
              }
              let vlen: usize = vn as usize
              let dcnt: usize = parse_delims(arg, 0usize, vlen, delims)
              if dcnt == 0usize {
                emit_err_str(errbuf, "phase_paste: no delimiters specified\n")
                return 1i32
              }
              delim_count = dcnt
              break
            }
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

    if first_file >= argc {
      emit_usage_stderr(errbuf)
      return 1i32
    }

    if delim_count < 1usize || delim_count > delims.len() {
      emit_err_str(errbuf, "phase_paste: no delimiters specified\n")
      return 1i32
    }

    if serial {
      let mut in_buf = alloc<u8>(65537usize) in r
      let mut out_buf = alloc<u8>(65536usize) in r
      let mut out_pos_box = alloc<usize>(1usize) in r
      out_pos_box[0] = 0usize
      let use_fast_single: bool = delim_count == 1usize && delims[0] < DELIM_EMPTY
      let fast_d: u8 = if use_fast_single { delims[0] as u8 } else { 0u8 }

      let mut rc: i32 = 0i32
      let mut fi: i64 = first_file
      while fi < argc {
        let an: i64 = cli_arg_bytes(fi as usize, arg)
        if an < 0i64 || an >= 4096i64 {
          emit_err_str(errbuf, "phase_paste: path too long\n")
          rc = 1i32
        } else {
          let plen: usize = an as usize
          let is_stdin: bool = plen == 1usize && arg[0] == ('-' as u8)
          let mut fd: i64 = -2i64
          if !is_stdin {
            fd = open_readonly(arg, plen)
          }
          if fd < 0i64 {
            emit_open_err(errbuf, arg, plen)
            rc = 1i32
          } else {
            let mut st: i32 = 0i32
            if use_fast_single {
              st = paste_serial_single_byte(fd, in_buf, fast_d)
            } else {
              st = paste_serial_general(fd, in_buf, out_buf, out_pos_box, delims, delim_count)
            }
            if !is_stdin {
              let _cl: i32 = close_fd(fd as i32)
            }
            if st == -1i32 {
              emit_read_err(errbuf, arg, plen, is_stdin)
              rc = 1i32
            } else if st == -2i32 {
              emit_err_str(errbuf, "phase_paste: write error\n")
              return 1i32
            }
          }
        }
        fi = fi + 1i64
      }
      return rc
    }

    return paste_parallel_general(first_file, argc, delims, delim_count, arg, errbuf)
  }
}
