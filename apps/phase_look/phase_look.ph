use std::fs::{open_ro, fstat_fields, pread_fd_range, close_fd}

// phase_look: Pure safe Phase replacement for Apple BSD /usr/bin/look.
// Features:
//   - Apple /usr/bin/look parity under LC_ALL=C:
//       look [-df] [-t termchar] string [file]
//       default dictionary /usr/share/dict/words (auto-enables -df when no file given);
//       -d / --alphanum (ASCII alphanumeric comparison only);
//       -f / --ignore-case (ASCII case-insensitive comparison);
//       -a / --alternative (accepted and ignored for BSD compatibility);
//       -t <c> / --terminate <c> / --terminate=<c> (truncate transformed key at first c,
//         inclusive; empty termchar disables truncation; multi-byte termchar fails rc=2);
//       bundled short flags (-df, -fd, -dft:, -t:), "--" end-of-options, "--help";
//       "-" file sentinel reads stdin via streaming linear scan (documented difference
//         from Apple look, which tries to open literal "-").
//   - True O(log N) binary search on seekable regular files via lseek + 64 KiB read chunks,
//     with exact linear-scan tail, 64 KiB buffered stdout, streaming support for lines
//     larger than 64 KiB (no truncation), duplicate keys, prefix boundaries, empty key,
//     and trailing newline emitted on matched EOF lines without LF (matching Apple look).
//   - Exit codes: 0 (one or more matches), 1 (no matches or empty file), 2 (error).
//   - fail-closed (rc = 2, stdout = 0 B, NO_COLOR=1 plain-ASCII stderr) on invalid
//     flags, missing string, extra file operands, missing argument to -t/--terminate,
//     multi-char termchar, overlong string/path, missing/unreadable file, or directory.
//   - Pure ASCII LF, 0 unsafe, 0 system()/popen(), 0 extern "C" (uses pure safe Phase runtime builtins), 0 unproven phasec verify contracts, libSystem.B.dylib only.

// Zero extern "C", zero unsafe: uses pure safe Phase runtime builtins.

fn copy_slice_to(dst: &mut [u8], dst_off: usize, src: &[u8], src_off: usize, count: usize)
  requires dst_off <= dst.len()
  requires src_off <= src.len()
{
  let mut di = dst_off
  let mut si = src_off
  let mut left = count
  while left > 0 {
    if di < dst.len() && si < src.len() {
      dst[di] = src[si]
      di = di + 1
      si = si + 1
      left = left - 1
    } else {
      break
    }
  }
}

fn compact_left(buf: &mut [u8], src_off: usize, count: usize)
  requires src_off <= buf.len()
{
  let mut di = 0
  let mut si = src_off
  let mut left = count
  while left > 0 {
    if si < buf.len() {
      let b = buf[si]
      if di < buf.len() {
        buf[di] = b
      }
      di = di + 1
      si = si + 1
      left = left - 1
    } else {
      break
    }
  }
}

// ---------- Low-level character & buffer helpers ----------

fn is_alnum_ascii(b: u8) -> bool {
  return (b >= ('0' as u8) && b <= ('9' as u8))
      || (b >= ('A' as u8) && b <= ('Z' as u8))
      || (b >= ('a' as u8) && b <= ('z' as u8))
}

fn ascii_lower(b: u8) -> u8 {
  if b >= ('A' as u8) && b <= ('Z' as u8) {
    return b + (('a' as u8) - ('A' as u8))
  }
  return b
}

fn b_push(out: &mut [u8], pos: usize, ch: u8) -> usize {
  if pos < out.len() {
    out[pos] = ch
    return pos + 1
  }
  return pos
}

fn b_push_str(out: &mut [u8], pos: usize, s: str) -> usize {
  let mut p = pos
  let n = s.len()
  let mut i = 0
  while i < n {
    if p < out.len() {
      out[p] = str_byte(s, i)
      p = p + 1
    } else {
      break
    }
    i = i + 1
  }
  return p
}

fn b_push_bytes(out: &mut [u8], pos: usize, src: &[u8], off: usize, end: usize) -> usize
  requires off <= src.len()
  requires end <= src.len()
{
  let mut p = pos
  let mut si = off
  if end <= src.len() {
    while si < end {
      if p < out.len() {
        out[p] = src[si]
        p = p + 1
      } else {
        break
      }
      si = si + 1
    }
  }
  return p
}

fn str_eq_slice(buf: &[u8], len: usize, s: str) -> bool
  requires len <= buf.len()
{
  if len != s.len() {
    return false
  }
  let mut i = 0
  while i < len {
    if buf[i] != str_byte(s, i) {
      return false
    }
    i = i + 1
  }
  return true
}

fn str_starts_with_slice(buf: &[u8], len: usize, s: str) -> bool
  requires len <= buf.len()
{
  let sn = s.len()
  if len < sn {
    return false
  }
  let mut i = 0
  while i < sn {
    if i < buf.len() {
      if buf[i] != str_byte(s, i) {
        return false
      }
    } else {
      return false
    }
    i = i + 1
  }
  return true
}

// ---------- POSIX I/O wrappers ----------

fn write_all_fd(fd: i32, buf: &[u8], len: usize) -> bool
  requires len <= buf.len()
{
  if len == 0 {
    return true
  }
  let w: i64 = if fd == 1i32 {
    write_stdout_bytes(&buf[0usize..len])
  } else {
    write_stderr_bytes(&buf[0usize..len])
  }
  return w >= 0i64 && (w as usize) == len
}

fn write_all_fd_off(fd: i32, buf: &[u8], off: usize, end: usize) -> bool
  requires off <= buf.len()
  requires end <= buf.len()
{
  if off >= end {
    return true
  }
  let w: i64 = if fd == 1i32 {
    write_stdout_bytes(&buf[off..end])
  } else {
    write_stderr_bytes(&buf[off..end])
  }
  return w >= 0i64 && (w as usize) == (end - off)
}

fn seek_abs(fd: i64, off: i64, io_pos: &mut [i64]) -> i64 {
  if fd < 0i64 || off < 0i64 {
    return -1i64
  }
  io_pos[0usize] = off
  return off
}

fn read_chunk(fd: i64, io_pos: &mut [i64], buf: &mut [u8], off: usize, cap: usize) -> i64
  requires off <= buf.len()
  requires cap <= buf.len()
{
  if off >= cap {
    return 0i64
  }
  if fd == -2i64 {
    return read_stdin_bytes(&mut buf[off..cap])
  }
  if fd < 0i64 {
    return -1i64
  }
  let p: i64 = io_pos[0usize]
  let rem: usize = cap - off
  let n: i64 = pread_fd_range(fd as i32, &mut buf[off..(off + rem)], rem, p)
  if n > 0i64 {
    io_pos[0usize] = p + n
  }
  return n
}

fn file_size_non_dir(fd: i32) -> i64 {
  let mut st_f: [u64; 8] = [0u64; 8]
  if fstat_fields(fd, &mut st_f) != 0i32 { return -1i64 }
  if (st_f[1usize] & 61440u64) == 16384u64 { return -2i64 }
  return st_f[4usize] as i64
}

fn open_readonly_slice(path: &[u8], len: usize, path_z: &mut [u8]) -> i64
  requires len <= path.len()
{
  if len == 0 || len >= path_z.len() {
    return -1i64
  }
  let mut i = 0
  while i < len {
    if i < path.len() && i < path_z.len() {
      if path[i] == ('\0' as u8) {
        return -1i64
      }
      path_z[i] = path[i]
    }
    i = i + 1
  }
  return open_ro(&path[0usize..len]) as i64
}

fn open_readonly_str(s: str, path_z: &mut [u8]) -> i64 {
  let len = s.len()
  if len == 0 || len >= path_z.len() {
    return -1i64
  }
  return open_ro(s.as_bytes()) as i64
}

// ---------- Diagnostics (plain ASCII, NO_COLOR=1 clean, stderr only) ----------

fn write_errbuf(errbuf: &[u8], p: usize) {
  if p > 0 && p <= errbuf.len() {
    let _ok = write_all_fd(2, errbuf, p)
  }
}

fn emit_err_str(errbuf: &mut [u8], msg: str) {
  let p = b_push_str(errbuf, 0, msg)
  write_errbuf(errbuf, p)
}

fn emit_usage(errbuf: &mut [u8]) {
  emit_err_str(errbuf, "usage: phase_look [-df] [-t char] string [file]\n")
}

fn emit_invalid_opt(errbuf: &mut [u8], bad: u8) {
  let mut p = 0
  p = b_push_str(errbuf, p, "phase_look: invalid option -- ")
  p = b_push(errbuf, p, bad)
  p = b_push_str(errbuf, p, "\nusage: phase_look [-df] [-t char] string [file]\n")
  write_errbuf(errbuf, p)
}

fn emit_missing_opt_arg(errbuf: &mut [u8], opt: u8) {
  let mut p = 0
  p = b_push_str(errbuf, p, "phase_look: option requires an argument -- ")
  p = b_push(errbuf, p, opt)
  p = b_push_str(errbuf, p, "\nusage: phase_look [-df] [-t char] string [file]\n")
  write_errbuf(errbuf, p)
}

fn emit_unrec_opt(errbuf: &mut [u8], arg: &[u8], len: usize)
  requires len <= arg.len()
{
  let mut p = 0
  p = b_push_str(errbuf, p, "phase_look: unrecognized option '")
  if 0 <= arg.len() && len <= arg.len() {
    p = b_push_bytes(errbuf, p, arg, 0, len)
  }
  p = b_push_str(errbuf, p, "'\nusage: phase_look [-df] [-t char] string [file]\n")
  write_errbuf(errbuf, p)
}

fn emit_file_err(errbuf: &mut [u8], path: &[u8], path_len: usize, msg: str)
  requires path_len <= path.len()
{
  let mut p = 0
  p = b_push_str(errbuf, p, "phase_look: ")
  if 0 <= path.len() && path_len <= path.len() {
    p = b_push_bytes(errbuf, p, path, 0, path_len)
  }
  p = b_push_str(errbuf, p, ": ")
  p = b_push_str(errbuf, p, msg)
  p = b_push(errbuf, p, '\n' as u8)
  write_errbuf(errbuf, p)
}

fn emit_str_err(errbuf: &mut [u8], path: str, msg: str) {
  let mut p = 0
  p = b_push_str(errbuf, p, "phase_look: ")
  p = b_push_str(errbuf, p, path)
  p = b_push_str(errbuf, p, ": ")
  p = b_push_str(errbuf, p, msg)
  p = b_push(errbuf, p, '\n' as u8)
  write_errbuf(errbuf, p)
}

fn emit_help_stdout(outbuf: &mut [u8]) -> bool {
  let mut p = 0
  p = b_push_str(outbuf, p, "usage: phase_look [-df] [-t char] string [file]\n")
  p = b_push_str(outbuf, p, "Display lines in sorted file beginning with string (LC_ALL=C).\n")
  p = b_push_str(outbuf, p, "Defaults to /usr/share/dict/words with -df when file is omitted.\n")
  p = b_push_str(outbuf, p, "Options:\n")
  p = b_push_str(outbuf, p, "  -d, --alphanum       compare alphanumeric ASCII characters only\n")
  p = b_push_str(outbuf, p, "  -f, --ignore-case    ignore ASCII case\n")
  p = b_push_str(outbuf, p, "  -t, --terminate c    truncate key after first c (inclusive)\n")
  p = b_push_str(outbuf, p, "  -a, --alternative    ignored for compatibility\n")
  p = b_push_str(outbuf, p, "  --                   end of options\n")
  p = b_push_str(outbuf, p, "  --help               display this help and exit 0\n")
  p = b_push_str(outbuf, p, "Pass - as file to read stdin via streaming linear scan.\n")
  if p <= outbuf.len() {
    return write_all_fd(1, outbuf, p)
  }
  return false
}

// ---------- Output buffer helpers ----------

fn out_flush(out: &mut [u8], pos: usize) -> bool {
  if pos == 0 {
    return true
  }
  if pos <= out.len() {
    return write_all_fd(1, out, pos)
  }
  return false
}

fn out_emit_line(out: &mut [u8], pos_in: usize, src: &[u8], start: usize, end: usize) -> i64
  requires start <= src.len()
  requires end <= src.len()
{
  if end < start {
    return -1
  }
  let llen = end - start
  let ocap = out.len()
  let mut pos = pos_in
  if llen + 1 <= ocap {
    if pos + llen + 1 > ocap {
      if !out_flush(out, pos) {
        return -1
      }
      pos = 0
    }
    let mut si = start
    if end <= src.len() {
      while si < end {
        if pos < out.len() {
          out[pos] = src[si]
          pos = pos + 1
        } else {
          break
        }
        si = si + 1
      }
    }
    if pos < out.len() {
      out[pos] = '\n' as u8
      pos = pos + 1
    }
    return pos as i64
  }
  if !out_flush(out, pos) {
    return -1
  }
  if start <= src.len() && end <= src.len() {
    if !write_all_fd_off(1, src, start, end) {
      return -1
    }
  } else {
    return -1
  }
  if 0 < out.len() {
    out[0] = '\n' as u8
    if !write_all_fd(1, out, 1) {
      return -1
    }
  }
  return 0
}

// ---------- Key normalization (exact BSD look order: -d/-f then -t) ----------

fn normalize_key(
  raw: &[u8],
  raw_len: usize,
  out_key: &mut [u8],
  dflag: bool,
  fflag: bool,
  tflag: bool,
  termchar: u8
) -> usize
  requires raw_len <= raw.len()
{
  let mut kn = 0
  let mut i = 0
  while i < raw_len {
    if i < raw.len() {
      let mut b = raw[i]
      if dflag && !is_alnum_ascii(b) {
        i = i + 1
        continue
      }
      if fflag {
        b = ascii_lower(b)
      }
      if kn < out_key.len() {
        out_key[kn] = b
        kn = kn + 1
      } else {
        break
      }
    }
    i = i + 1
  }
  if tflag {
    let mut ti = 0
    while ti < kn {
      if ti < out_key.len() {
        if out_key[ti] == termchar {
          return ti + 1
        }
      }
      ti = ti + 1
    }
  }
  return kn
}

// ---------- Hot prefix comparison functions (return -1: key<line, 0: match, 1: key>line) ----------

fn cmp_slice_plain(key: &[u8], klen: usize, buf: &[u8], start: usize, end: usize) -> i32
  requires klen <= key.len()
  requires start <= buf.len()
  requires end <= buf.len()
{
  let mut ki = 0
  let mut li = start
  while ki < klen && li < end {
    if ki < key.len() && li < buf.len() {
      let kb = key[ki]
      let lb = buf[li]
      if kb < lb {
        return -1
      }
      if kb > lb {
        return 1
      }
    }
    ki = ki + 1
    li = li + 1
  }
  if ki == klen {
    return 0
  }
  return 1
}

fn cmp_slice_fold(key: &[u8], klen: usize, buf: &[u8], start: usize, end: usize) -> i32
  requires klen <= key.len()
  requires start <= buf.len()
  requires end <= buf.len()
{
  let mut ki = 0
  let mut li = start
  while ki < klen && li < end {
    if ki < key.len() && li < buf.len() {
      let kb = key[ki]
      let lb = ascii_lower(buf[li])
      if kb < lb {
        return -1
      }
      if kb > lb {
        return 1
      }
    }
    ki = ki + 1
    li = li + 1
  }
  if ki == klen {
    return 0
  }
  return 1
}

fn cmp_slice_dict(key: &[u8], klen: usize, buf: &[u8], start: usize, end: usize, fflag: bool) -> i32
  requires klen <= key.len()
  requires start <= buf.len()
  requires end <= buf.len()
{
  let mut ki = 0
  let mut li = start
  while ki < klen && li < end {
    if li < buf.len() {
      let mut lb = buf[li]
      if !is_alnum_ascii(lb) {
        li = li + 1
        continue
      }
      if fflag {
        lb = ascii_lower(lb)
      }
      if ki < key.len() {
        let kb = key[ki]
        if kb < lb {
          return -1
        }
        if kb > lb {
          return 1
        }
      }
    }
    ki = ki + 1
    li = li + 1
  }
  if ki == klen {
    return 0
  }
  return 1
}

fn cmp_line_slice(
  key: &[u8],
  klen: usize,
  buf: &[u8],
  start: usize,
  end: usize,
  dflag: bool,
  fflag: bool
) -> i32
  requires klen <= key.len()
  requires start <= buf.len()
  requires end <= buf.len()
{
  if klen == 0 {
    return 0
  }
  if !dflag {
    if !fflag {
      return cmp_slice_plain(key, klen, buf, start, end)
    }
    return cmp_slice_fold(key, klen, buf, start, end)
  }
  return cmp_slice_dict(key, klen, buf, start, end, fflag)
}

fn find_nl(buf: &[u8], start: usize, end: usize) -> i64
  requires start <= buf.len()
  requires end <= buf.len()
{
  let mut i = start
  while i < end {
    if i < buf.len() {
      if buf[i] == ('\n' as u8) {
        return i as i64
      }
    }
    i = i + 1
  }
  return -1
}

// ---------- Streaming helpers for seekable files (zero line-length limit) ----------

// Advance from current buffer position (pos, rlen) at file offset buf_off until
// the next '\n' (returning file offset right after '\n'), EOF (returning -1),
// or read error (returning -2).
fn skip_to_next_line(
  fd: i64,
  io_pos: &mut [i64],
  rbuf: &mut [u8],
  buf_off_in: i64,
  pos_in: usize,
  rlen_in: usize
) -> i64
  requires pos_in <= rbuf.len()
  requires rlen_in <= rbuf.len()
{
  let mut buf_off = buf_off_in
  let mut pos = pos_in
  let mut rlen = rlen_in
  loop {
    if pos < rlen && rlen <= rbuf.len() {
      let nl = find_nl(rbuf, pos, rlen)
      if nl >= 0 {
        return buf_off + nl + 1
      }
    }
    buf_off = buf_off + (rlen as i64)
    let rn = read_chunk(fd, io_pos, rbuf, 0, rbuf.len())
    if rn < 0 {
      return -2
    }
    if rn == 0 {
      return -1
    }
    pos = 0
    rlen = rn as usize
    if rlen > rbuf.len() {
      return -2
    }
  }
  return -2
}

// Compare key against a line starting at (pos_in..rlen_in) in rbuf (file offset buf_off_in),
// streaming further chunks if the line crosses buffer boundary.
// Returns: -99 on read error, -1 (key < line), 0 (prefix match), 1 (key > line).
fn cmp_line_from_fd(
  fd: i64,
  io_pos: &mut [i64],
  key: &[u8],
  klen: usize,
  dflag: bool,
  fflag: bool,
  rbuf: &mut [u8],
  pos_in: usize,
  rlen_in: usize
) -> i32
  requires klen <= key.len()
  requires pos_in <= rbuf.len()
  requires rlen_in <= rbuf.len()
{
  if klen == 0 {
    return 0
  }
  let mut ki = 0
  let mut pos = pos_in
  let mut rlen = rlen_in
  loop {
    while pos < rlen {
      if pos >= rbuf.len() {
        break
      }
      let idx = pos
      let mut lb: u8 = 0 as u8
      if idx < rbuf.len() {
        lb = rbuf[idx]
      }
      pos = pos + 1
      if lb == ('\n' as u8) {
        if ki == klen {
          return 0
        }
        return 1
      }
      if dflag && !is_alnum_ascii(lb) {
        continue
      }
      if fflag {
        lb = ascii_lower(lb)
      }
      if ki < klen && ki < key.len() {
        let kb = key[ki]
        if kb < lb {
          return -1
        }
        if kb > lb {
          return 1
        }
        ki = ki + 1
        if ki == klen {
          return 0
        }
      } else {
        return 0
      }
    }
    let rn = read_chunk(fd, io_pos, rbuf, 0, rbuf.len())
    if rn < 0 {
      return -99
    }
    if rn == 0 {
      if ki == klen {
        return 0
      }
      return 1
    }
    pos = 0
    rlen = rn as usize
    if rlen > rbuf.len() {
      return -99
    }
  }
  return -99
}

// Stream a single line starting at file offset line_start to stdout (ensuring trailing '\n').
// Returns file offset right after the line's '\n' (or EOF offset), or -1 on error.
fn stream_emit_line_from_fd(
  fd: i64,
  io_pos: &mut [i64],
  line_start: i64,
  rbuf: &mut [u8],
  outbuf: &mut [u8]
) -> i64 {
  let sk = seek_abs(fd, line_start, io_pos)
  if sk < 0 {
    return -1
  }
  let mut cur_off = line_start
  let mut done = false
  let mut end_off = line_start
  while !done {
    let rn = read_chunk(fd, io_pos, rbuf, 0, rbuf.len())
    if rn < 0 {
      return -1
    }
    if rn == 0 {
      done = true
      end_off = cur_off
      break
    }
    let rlen = rn as usize
    if rlen > rbuf.len() {
      return -1
    }
    let nl = find_nl(rbuf, 0, rlen)
    if nl >= 0 {
      let nlu = nl as usize
      if nlu <= rbuf.len() {
        if !write_all_fd(1, rbuf, nlu) {
          return -1
        }
      }
      end_off = cur_off + nl + 1
      done = true
      break
    } else {
      if !write_all_fd(1, rbuf, rlen) {
        return -1
      }
      cur_off = cur_off + (rlen as i64)
    }
  }
  if 0 < outbuf.len() {
    outbuf[0] = '\n' as u8
    if !write_all_fd(1, outbuf, 1) {
      return -1
    }
  }
  return end_off
}

// ---------- Seekable regular-file search: O(log N) binary search + linear tail ----------

fn stream_all_from_zero(
  fd: i64,
  io_pos: &mut [i64],
  rbuf: &mut [u8],
  outbuf: &mut [u8],
  errbuf: &mut [u8]
) -> i32 {
  let sk = seek_abs(fd, 0, io_pos)
  if sk < 0 {
    emit_err_str(errbuf, "phase_look: seek error\n")
    return 2
  }
  let mut found = false
  let mut last_was_nl = true
  loop {
    let rn = read_chunk(fd, io_pos, rbuf, 0, rbuf.len())
    if rn < 0 {
      emit_err_str(errbuf, "phase_look: read error (directory or unreadable)\n")
      return 2
    }
    if rn == 0 {
      break
    }
    let rlen = rn as usize
    if rlen > rbuf.len() {
      emit_err_str(errbuf, "phase_look: read error\n")
      return 2
    }
    found = true
    if !write_all_fd(1, rbuf, rlen) {
      emit_err_str(errbuf, "phase_look: write error\n")
      return 2
    }
    if rlen > 0 {
      let last_idx = rlen - 1
      if last_idx < rbuf.len() {
        last_was_nl = rbuf[last_idx] == ('\n' as u8)
      }
    }
  }
  if found && !last_was_nl {
    if 0 < outbuf.len() {
      outbuf[0] = '\n' as u8
      if !write_all_fd(1, outbuf, 1) {
        emit_err_str(errbuf, "phase_look: write error\n")
        return 2
      }
    }
  }
  if found {
    return 0
  }
  return 1
}

fn search_regular_file(
  fd: i64,
  io_pos: &mut [i64],
  fsize: i64,
  key: &[u8],
  klen: usize,
  dflag: bool,
  fflag: bool,
  rbuf: &mut [u8],
  outbuf: &mut [u8],
  errbuf: &mut [u8]
) -> i32
  requires klen <= key.len()
{
  if fsize == 0 {
    if 1 <= rbuf.len() {
      let pr = read_chunk(fd, io_pos, rbuf, 0, 1)
      if pr < 0 {
        emit_err_str(errbuf, "phase_look: read error (directory or unreadable)\n")
        return 2
      }
    }
    return 1
  }

  if klen == 0 {
    return stream_all_from_zero(fd, io_pos, rbuf, outbuf, errbuf)
  }

  // Binary search phase (maintains invariant: front is at a line boundary and all
  // lines strictly before front satisfy key > line).
  // Use 4 KiB probes and compare directly inside the already-read buffer whenever
  // possible to avoid a second lseek + read per binary-search step.
  let mut front: i64 = 0
  let mut back: i64 = fsize
  let bin_thresh: i64 = 16384
  let probe_cap: usize = 4096

  while back - front > bin_thresh {
    let mid = front + (back - front) / 2
    let sk = seek_abs(fd, mid, io_pos)
    if sk < 0 {
      emit_err_str(errbuf, "phase_look: seek error\n")
      return 2
    }
    let pmax = if probe_cap <= rbuf.len() { probe_cap } else { rbuf.len() }
    let rn = if pmax <= rbuf.len() {
      read_chunk(fd, io_pos, rbuf, 0, pmax)
    } else {
      read_chunk(fd, io_pos, rbuf, 0, rbuf.len())
    }
    if rn < 0 {
      emit_err_str(errbuf, "phase_look: read error (directory or unreadable)\n")
      return 2
    }
    if rn == 0 {
      back = mid
      continue
    }
    let rlen = rn as usize
    if rlen > rbuf.len() {
      emit_err_str(errbuf, "phase_look: read error\n")
      return 2
    }
    let nl1 = find_nl(rbuf, 0, rlen)
    if nl1 >= 0 {
      let line_pos = (nl1 as usize) + 1
      let next_off = mid + nl1 + 1
      if next_off >= fsize {
        back = mid
        continue
      }
      if line_pos < rlen && rlen <= rbuf.len() {
        let nl2 = find_nl(rbuf, line_pos, rlen)
        if nl2 >= 0 {
          let nlu2 = nl2 as usize
          if nlu2 <= rbuf.len() {
            let cmp = cmp_line_slice(key, klen, rbuf, line_pos, nlu2, dflag, fflag)
            if cmp <= 0 {
              back = mid
            } else {
              front = mid + nl2 + 1
            }
          } else {
            back = mid
          }
          continue
        }
        let cmp = cmp_line_from_fd(fd, io_pos, key, klen, dflag, fflag, rbuf, line_pos, rlen)
        if cmp == -99 {
          emit_err_str(errbuf, "phase_look: read error\n")
          return 2
        }
        if cmp <= 0 {
          back = mid
        } else {
          let sk3 = seek_abs(fd, next_off, io_pos)
          if sk3 < 0 {
            emit_err_str(errbuf, "phase_look: seek error\n")
            return 2
          }
          let after = skip_to_next_line(fd, io_pos, rbuf, next_off, 0, 0)
          if after == -2 {
            emit_err_str(errbuf, "phase_look: read error\n")
            return 2
          }
          if after < 0 {
            front = fsize
          } else {
            front = after
          }
        }
        continue
      }
    }
    let next_off = skip_to_next_line(fd, io_pos, rbuf, mid, 0, rlen)
    if next_off == -2 {
      emit_err_str(errbuf, "phase_look: read error (directory or unreadable)\n")
      return 2
    }
    if next_off < 0 || next_off >= fsize {
      back = mid
      continue
    }
    // Seek to candidate line start (fast single-read compare when needed).
    let sk2 = seek_abs(fd, next_off, io_pos)
    if sk2 < 0 {
      emit_err_str(errbuf, "phase_look: seek error\n")
      return 2
    }
    let rn2 = read_chunk(fd, io_pos, rbuf, 0, rbuf.len())
    if rn2 < 0 {
      emit_err_str(errbuf, "phase_look: read error\n")
      return 2
    }
    if rn2 == 0 {
      back = mid
      continue
    }
    let rlen2 = rn2 as usize
    if rlen2 > rbuf.len() {
      emit_err_str(errbuf, "phase_look: read error\n")
      return 2
    }
    let nl2 = find_nl(rbuf, 0, rlen2)
    if nl2 >= 0 {
      let nlu = nl2 as usize
      if nlu <= rbuf.len() {
        let cmp = cmp_line_slice(key, klen, rbuf, 0, nlu, dflag, fflag)
        if cmp <= 0 {
          back = mid
        } else {
          front = next_off + nl2 + 1
        }
      } else {
        back = mid
      }
    } else {
      // Line exceeds read buffer: compare streaming, then find its end if cmp > 0.
      let cmp = cmp_line_from_fd(fd, io_pos, key, klen, dflag, fflag, rbuf, 0, rlen2)
      if cmp == -99 {
        emit_err_str(errbuf, "phase_look: read error\n")
        return 2
      }
      if cmp <= 0 {
        back = mid
      } else {
        let sk3 = seek_abs(fd, next_off, io_pos)
        if sk3 < 0 {
          emit_err_str(errbuf, "phase_look: seek error\n")
          return 2
        }
        let after = skip_to_next_line(fd, io_pos, rbuf, next_off, 0, 0)
        if after == -2 {
          emit_err_str(errbuf, "phase_look: read error\n")
          return 2
        }
        if after < 0 {
          front = fsize
        } else {
          front = after
        }
      }
    }
  }

  // Linear scan phase from front until EOF or key < line.
  if front >= fsize {
    return 1
  }
  let sk_lin = seek_abs(fd, front, io_pos)
  if sk_lin < 0 {
    emit_err_str(errbuf, "phase_look: seek error\n")
    return 2
  }
  let mut buf_off = front
  let mut rlen = 0
  let mut pos = 0
  let mut eof = false
  let mut found = false
  let mut outpos = 0

  loop {
    if pos >= rlen {
      if eof {
        break
      }
      buf_off = buf_off + (rlen as i64)
      let rn = read_chunk(fd, io_pos, rbuf, 0, rbuf.len())
      if rn < 0 {
        emit_err_str(errbuf, "phase_look: read error (directory or unreadable)\n")
        return 2
      }
      if rn == 0 {
        eof = true
        break
      }
      pos = 0
      rlen = rn as usize
      if rlen > rbuf.len() {
        emit_err_str(errbuf, "phase_look: read error\n")
        return 2
      }
    }

    if pos > rbuf.len() || rlen > rbuf.len() {
      emit_err_str(errbuf, "phase_look: read error\n")
      return 2
    }
    let nl = find_nl(rbuf, pos, rlen)
    if nl >= 0 {
      let nlu = nl as usize
      if pos <= rbuf.len() && nlu <= rbuf.len() {
        let cmp = cmp_line_slice(key, klen, rbuf, pos, nlu, dflag, fflag)
        if cmp == 0 {
          found = true
          let np = out_emit_line(outbuf, outpos, rbuf, pos, nlu)
          if np < 0 {
            emit_err_str(errbuf, "phase_look: write error\n")
            return 2
          }
          outpos = np as usize
        } else if cmp < 0 {
          break
        }
        pos = nlu + 1
      } else {
        break
      }
      continue
    }

    // No '\n' found in rbuf[pos..rlen].
    if eof {
      if pos < rlen && rlen <= rbuf.len() {
        let cmp = cmp_line_slice(key, klen, rbuf, pos, rlen, dflag, fflag)
        if cmp == 0 {
          found = true
          let np = out_emit_line(outbuf, outpos, rbuf, pos, rlen)
          if np < 0 {
            emit_err_str(errbuf, "phase_look: write error\n")
            return 2
          }
          outpos = np as usize
        }
      }
      break
    }

    // If partial line started after 0, compact it to front and read more.
    if pos > 0 {
      let rem = rlen - pos
      if pos <= rbuf.len() {
        compact_left(rbuf, pos, rem)
      }
      buf_off = buf_off + (pos as i64)
      pos = 0
      rlen = rem
      if rlen > rbuf.len() {
        emit_err_str(errbuf, "phase_look: read error\n")
        return 2
      }
      let rn = read_chunk(fd, io_pos, rbuf, rlen, rbuf.len())
      if rn < 0 {
        emit_err_str(errbuf, "phase_look: read error\n")
        return 2
      }
      if rn == 0 {
        eof = true
      } else {
        let add = rn as usize
        if add <= rbuf.len() - rlen {
          rlen = rlen + add
        } else {
          emit_err_str(errbuf, "phase_look: read error\n")
          return 2
        }
      }
      continue
    }

    // pos == 0 and still no '\n' in a full buffer: line exceeds rbuf capacity.
    let line_start = buf_off
    if rlen > rbuf.len() {
      emit_err_str(errbuf, "phase_look: read error\n")
      return 2
    }
    let cmp = cmp_line_from_fd(fd, io_pos, key, klen, dflag, fflag, rbuf, 0, rlen)
    if cmp == -99 {
      emit_err_str(errbuf, "phase_look: read error\n")
      return 2
    }
    if cmp < 0 {
      break
    }
    if cmp == 0 {
      if !out_flush(outbuf, outpos) {
        emit_err_str(errbuf, "phase_look: write error\n")
        return 2
      }
      outpos = 0
      found = true
      let next_off = stream_emit_line_from_fd(fd, io_pos, line_start, rbuf, outbuf)
      if next_off < 0 {
        emit_err_str(errbuf, "phase_look: read/write error\n")
        return 2
      }
      if next_off >= fsize {
        break
      }
      let skn = seek_abs(fd, next_off, io_pos)
      if skn < 0 {
        emit_err_str(errbuf, "phase_look: seek error\n")
        return 2
      }
      buf_off = next_off
      pos = 0
      rlen = 0
    } else {
      // cmp > 0: skip past this overlong line.
      let sks = seek_abs(fd, line_start, io_pos)
      if sks < 0 {
        emit_err_str(errbuf, "phase_look: seek error\n")
        return 2
      }
      let next_off = skip_to_next_line(fd, io_pos, rbuf, line_start, 0, 0)
      if next_off == -2 {
        emit_err_str(errbuf, "phase_look: read error\n")
        return 2
      }
      if next_off < 0 || next_off >= fsize {
        break
      }
      let skn = seek_abs(fd, next_off, io_pos)
      if skn < 0 {
        emit_err_str(errbuf, "phase_look: seek error\n")
        return 2
      }
      buf_off = next_off
      pos = 0
      rlen = 0
    }
  }

  if !out_flush(outbuf, outpos) {
    emit_err_str(errbuf, "phase_look: write error\n")
    return 2
  }
  if found {
    return 0
  }
  return 1
}

// ---------- Non-seekable / stdin streaming linear scan ----------

fn search_stream_fd(
  fd: i64,
  io_pos: &mut [i64],
  key: &[u8],
  klen: usize,
  dflag: bool,
  fflag: bool,
  rbuf: &mut [u8],
  outbuf: &mut [u8],
  errbuf: &mut [u8]
) -> i32
  requires klen <= key.len()
{
  let max_line: usize = 134217728
  let mut found = false
  let mut outpos = 0
  let mut pos = 0
  let mut rlen = 0
  let mut eof = false

  region lr {
    let mut lbuf = alloc<u8>(65536) in lr
    let mut lcap: usize = 65536
    let mut llen: usize = 0
    let mut in_long = false

    loop {
      if pos >= rlen {
        if eof {
          break
        }
        let rn = read_chunk(fd, io_pos, rbuf, 0, rbuf.len())
        if rn < 0 {
          emit_err_str(errbuf, "phase_look: read error (directory or unreadable)\n")
          return 2
        }
        if rn == 0 {
          eof = true
          break
        }
        pos = 0
        rlen = rn as usize
        if rlen > rbuf.len() {
          emit_err_str(errbuf, "phase_look: read error\n")
          return 2
        }
      }

      if pos > rbuf.len() || rlen > rbuf.len() {
        emit_err_str(errbuf, "phase_look: read error\n")
        return 2
      }
      let nl = find_nl(rbuf, pos, rlen)
      if nl >= 0 {
        let nlu = nl as usize
        if !in_long {
          if pos <= rbuf.len() && nlu <= rbuf.len() {
            let cmp = cmp_line_slice(key, klen, rbuf, pos, nlu, dflag, fflag)
            if cmp == 0 {
              found = true
              let np = out_emit_line(outbuf, outpos, rbuf, pos, nlu)
              if np < 0 {
                emit_err_str(errbuf, "phase_look: write error\n")
                return 2
              }
              outpos = np as usize
            } else if cmp < 0 {
              break
            }
          }
        } else {
          // Append final chunk to lbuf and compare/emit.
          let add = nlu - pos
          if add > max_line || llen > max_line - add {
            emit_err_str(errbuf, "phase_look: stdin line too long (max 128 MiB)\n")
            return 2
          }
          let need = llen + add
          if need > lcap {
            let mut ncap = lcap
            while ncap < need {
              if ncap >= max_line {
                ncap = max_line
                break
              }
              ncap = ncap * 2
            }
            let mut nlbuf = alloc<u8>(ncap) in lr
            let mut ci = 0
            while ci < llen {
              if ci < nlbuf.len() && ci < lbuf.len() {
                nlbuf[ci] = lbuf[ci]
              }
              ci = ci + 1
            }
            lbuf = nlbuf
            lcap = ncap
          }
          if llen <= lbuf.len() && pos <= rbuf.len() {
            copy_slice_to(lbuf, llen, rbuf, pos, add)
          }
          llen = need
          if llen <= lbuf.len() {
            let cmp = cmp_line_slice(key, klen, lbuf, 0, llen, dflag, fflag)
            if cmp == 0 {
              found = true
              let np = out_emit_line(outbuf, outpos, lbuf, 0, llen)
              if np < 0 {
                emit_err_str(errbuf, "phase_look: write error\n")
                return 2
              }
              outpos = np as usize
            } else if cmp < 0 {
              break
            }
          }
          in_long = false
          llen = 0
        }
        pos = nlu + 1
        continue
      }

      // No '\n' in rbuf[pos..rlen].
      let add = rlen - pos
      if add > max_line || llen > max_line - add {
        emit_err_str(errbuf, "phase_look: stdin line too long (max 128 MiB)\n")
        return 2
      }
      let need = llen + add
      if need > lcap {
        let mut ncap = lcap
        while ncap < need {
          if ncap >= max_line {
            ncap = max_line
            break
          }
          ncap = ncap * 2
        }
        let mut nlbuf = alloc<u8>(ncap) in lr
        let mut ci = 0
        while ci < llen {
          if ci < nlbuf.len() && ci < lbuf.len() {
            nlbuf[ci] = lbuf[ci]
          }
          ci = ci + 1
        }
        lbuf = nlbuf
        lcap = ncap
      }
      if llen <= lbuf.len() && pos <= rbuf.len() {
        copy_slice_to(lbuf, llen, rbuf, pos, add)
      }
      llen = need
      in_long = true
      pos = rlen
    }

    if in_long && llen > 0 && llen <= lbuf.len() {
      let cmp = cmp_line_slice(key, klen, lbuf, 0, llen, dflag, fflag)
      if cmp == 0 {
        found = true
        let np = out_emit_line(outbuf, outpos, lbuf, 0, llen)
        if np < 0 {
          emit_err_str(errbuf, "phase_look: write error\n")
          return 2
        }
        outpos = np as usize
      }
    }
  }

  if !out_flush(outbuf, outpos) {
    emit_err_str(errbuf, "phase_look: write error\n")
    return 2
  }
  if found {
    return 0
  }
  return 1
}

// ---------- Main entry point ----------

fn main() -> i32 {
  region r {
    let mut errbuf = alloc<u8>(8192) in r
    let mut io_pos = alloc<i64>(2) in r
    io_pos[0usize] = 0i64
    let mut argbuf = alloc<u8>(65536) in r
    let mut path_z = alloc<u8>(4096) in r
    let mut key_raw = alloc<u8>(65536) in r
    let mut key_norm = alloc<u8>(65536) in r
    let mut rbuf = alloc<u8>(65536) in r
    let mut outbuf = alloc<u8>(65536) in r

    let argc = cli_arg_count()
    let mut dflag = false
    let mut fflag = false
    let mut tflag = false
    let mut termchar: u8 = '\0' as u8
    let mut opts_done = false
    let mut has_string = false
    let mut string_idx: i64 = -1
    let mut has_file = false
    let mut file_idx: i64 = -1

    let mut ai: i64 = 1
    while ai < argc {
      let an = cli_arg_bytes(ai as usize, argbuf)
      if an < 0 || an >= 65536 {
        emit_err_str(errbuf, "phase_look: argument too long\n")
        return 2
      }
      let alen = an as usize
      if alen >= argbuf.len() {
        emit_err_str(errbuf, "phase_look: argument too long\n")
        return 2
      }

      if !opts_done && alen >= 2 && argbuf[0] == ('-' as u8) {
        if alen == 2 && argbuf[1] == ('-' as u8) {
          opts_done = true
          ai = ai + 1
          continue
        }
        if argbuf[1] == ('-' as u8) {
          if alen <= argbuf.len() {
            if str_eq_slice(argbuf, alen, "--help") {
              if !emit_help_stdout(outbuf) {
                emit_err_str(errbuf, "phase_look: write error\n")
                return 2
              }
              return 0
            }
            if str_eq_slice(argbuf, alen, "--alphanum") {
              dflag = true
              ai = ai + 1
              continue
            }
            if str_eq_slice(argbuf, alen, "--ignore-case") {
              fflag = true
              ai = ai + 1
              continue
            }
            if str_eq_slice(argbuf, alen, "--alternative") {
              ai = ai + 1
              continue
            }
            if str_eq_slice(argbuf, alen, "--terminate") {
              if ai + 1 >= argc {
                emit_missing_opt_arg(errbuf, 't' as u8)
                return 2
              }
              ai = ai + 1
              let tn = cli_arg_bytes(ai as usize, argbuf)
              if tn < 0 || tn > 1 {
                emit_err_str(errbuf, "phase_look: invalid termination character\n")
                return 2
              }
              if tn == 0 {
                tflag = false
              } else if 0 < argbuf.len() {
                tflag = true
                termchar = argbuf[0]
              }
              ai = ai + 1
              continue
            }
            if str_starts_with_slice(argbuf, alen, "--terminate=") {
              let eq_off: usize = 12
              let tlen = alen - eq_off
              if tlen > 1 {
                emit_err_str(errbuf, "phase_look: invalid termination character\n")
                return 2
              }
              if tlen == 0 {
                tflag = false
              } else if eq_off < argbuf.len() {
                tflag = true
                termchar = argbuf[eq_off]
              }
              ai = ai + 1
              continue
            }
            emit_unrec_opt(errbuf, argbuf, alen)
          }
          return 2
        }

        // Short option cluster (supports -df, -fd, -dft:, -t:, -t :).
        let mut ci: usize = 1
        while ci < alen {
          if ci >= argbuf.len() {
            break
          }
          let ch = argbuf[ci]
          if ch == ('d' as u8) {
            dflag = true
          } else if ch == ('f' as u8) {
            fflag = true
          } else if ch == ('a' as u8) {
            // Ignored for BSD compatibility.
          } else if ch == ('t' as u8) {
            if ci + 1 < alen {
              let rest = alen - (ci + 1)
              if rest > 1 {
                emit_err_str(errbuf, "phase_look: invalid termination character\n")
                return 2
              }
              if (ci + 1) < argbuf.len() {
                tflag = true
                termchar = argbuf[ci + 1]
              }
              break
            } else {
              if ai + 1 >= argc {
                emit_missing_opt_arg(errbuf, 't' as u8)
                return 2
              }
              ai = ai + 1
              let tn = cli_arg_bytes(ai as usize, argbuf)
              if tn < 0 || tn > 1 {
                emit_err_str(errbuf, "phase_look: invalid termination character\n")
                return 2
              }
              if tn == 0 {
                tflag = false
              } else if 0 < argbuf.len() {
                tflag = true
                termchar = argbuf[0]
              }
              break
            }
          } else {
            emit_invalid_opt(errbuf, ch)
            return 2
          }
          ci = ci + 1
        }
        ai = ai + 1
        continue
      }

      if !has_string {
        has_string = true
        string_idx = ai
        opts_done = true
      } else if !has_file {
        has_file = true
        file_idx = ai
      } else {
        emit_usage(errbuf)
        return 2
      }
      ai = ai + 1
    }

    if !has_string {
      emit_usage(errbuf)
      return 2
    }

    // Default dictionary automatically enables -df (exact Apple look behavior).
    if !has_file {
      dflag = true
      fflag = true
    }

    let raw_n = cli_arg_bytes(string_idx as usize, key_raw)
    if raw_n < 0 || raw_n >= 65536 {
      emit_err_str(errbuf, "phase_look: search string too long\n")
      return 2
    }
    let raw_len = raw_n as usize
    if raw_len > key_raw.len() {
      emit_err_str(errbuf, "phase_look: search string too long\n")
      return 2
    }

    let klen = normalize_key(key_raw, raw_len, key_norm, dflag, fflag, tflag, termchar)
    if klen > key_norm.len() {
      emit_err_str(errbuf, "phase_look: internal key error\n")
      return 2
    }

    // Open target file (or stdin for "-").
    if !has_file {
      let dict = "/usr/share/dict/words"
      let fd: i64 = open_readonly_str(dict, path_z)
      if fd < 0i64 {
        emit_str_err(errbuf, dict, "cannot open for reading")
        return 2
      }
      io_pos[0usize] = 0i64
      let fsize: i64 = file_size_non_dir(fd as i32)
      if fsize == -2i64 {
        let _cl: i32 = close_fd(fd as i32)
        emit_str_err(errbuf, dict, "is a directory")
        return 2
      }
      let rc = if fsize >= 0i64 {
        search_regular_file(fd, io_pos, fsize, key_norm, klen, dflag, fflag, rbuf, outbuf, errbuf)
      } else {
        search_stream_fd(fd, io_pos, key_norm, klen, dflag, fflag, rbuf, outbuf, errbuf)
      }
      let _cl: i32 = close_fd(fd as i32)
      return rc
    }

    let fn_len = cli_arg_bytes(file_idx as usize, argbuf)
    if fn_len <= 0 || fn_len >= 4096 || (fn_len as usize) >= argbuf.len() {
      emit_err_str(errbuf, "phase_look: invalid file path\n")
      return 2
    }
    let path_len = fn_len as usize
    if path_len == 1 && argbuf[0] == ('-' as u8) {
      io_pos[0usize] = 0i64
      return search_stream_fd(-2i64, io_pos, key_norm, klen, dflag, fflag, rbuf, outbuf, errbuf)
    }

    let mut fd: i64 = -1i64
    if path_len <= argbuf.len() {
      fd = open_readonly_slice(argbuf, path_len, path_z)
    }
    if fd < 0i64 {
      if path_len <= argbuf.len() {
        emit_file_err(errbuf, argbuf, path_len, "cannot open for reading")
      } else {
        emit_err_str(errbuf, "phase_look: cannot open for reading\n")
      }
      return 2
    }

    io_pos[0usize] = 0i64
    let fsize: i64 = file_size_non_dir(fd as i32)
    if fsize == -2i64 {
      let _cl: i32 = close_fd(fd as i32)
      if path_len <= argbuf.len() {
        emit_file_err(errbuf, argbuf, path_len, "is a directory")
      } else {
        emit_err_str(errbuf, "phase_look: is a directory\n")
      }
      return 2
    }
    let rc = if fsize >= 0i64 {
      search_regular_file(fd, io_pos, fsize, key_norm, klen, dflag, fflag, rbuf, outbuf, errbuf)
    } else {
      search_stream_fd(fd, io_pos, key_norm, klen, dflag, fflag, rbuf, outbuf, errbuf)
    }
    let _cl: i32 = close_fd(fd as i32)
    return rc
  }
}
