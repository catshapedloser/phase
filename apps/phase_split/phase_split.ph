// phase_split: Pure safe Phase streaming replacement for Apple BSD /usr/bin/split.
// Features:
//   - Apple /usr/bin/split parity under LC_ALL=C:
//       default 1000 lines and prefix "x", -l <line_count> (attached, separate, combined,
//       rejects duplicate -l and -l/-b conflict), -b <byte_count>[b|B|k|K|m|M|g|G]
//       (b/B=1, k/K=1024, m/M=1048576, g/G=1073741824, repeated -b last-wins),
//       -a <suffix_length> (default 2, max 13 alpha / max 18 numeric, fixed-width base-26
//       a..z or base-10 0..9, stops with "too many files" on exhaustion),
//       -d (numeric suffixes), -c (continue without overwriting existing output files),
//       custom [file [prefix]] (empty prefix defaults to "x"), '--' end-of-options,
//       '-' POSIX stdin sentinel, '--help', empty input creates 0 files, missing trailing
//       newline preserved, binary-safe (all 0x00..=0xFF bytes verbatim).
//   - Strict O(1) flat RSS streaming (1 MiB read buffer in one region, zero line-length
//     limit, zero-copy write directly from in_buf to shard fd).
//   - Branchless 64-bit SWAR newline counting (load_le64 + ctz64) in line mode.
//   - fail-closed (rc=1, stdout=0 B, plain-ASCII NO_COLOR=1 clean stderr) on invalid
//     flags, missing option arguments, zero/negative/overflow -l/-b/-a, trailing suffix
//     junk on -b, duplicate -l, -l/-b conflict, unsupported -n/-p, extra positional args,
//     missing files, directories, prefix+suffix >= 4096 B, suffix exhaustion, and I/O errors.
//   - Zero unsafe, zero shell execution, 1 minimal 6-fn extern "C" POSIX I/O block
//     (open/creat/read/write/close/unlink), zero unproven phasec verify contracts,
//     libSystem.B.dylib only.

use std::fs::{open_ro, creat_file, read_fd_range, write_fd_range, close_fd, unlink_path}

// ---------- Low-level buffer, stderr, and POSIX I/O helpers ----------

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

fn b_push_bytes(out: &mut [u8], pos: usize, src: &[u8], off: usize, end: usize) -> usize
  requires off <= end
  requires end <= src.len()
{
  let mut p: usize = pos
  let mut i: usize = off
  while i < end {
    if p < out.len() {
      out[p] = src[i]
      p = p + 1usize
    } else {
      break
    }
    i = i + 1usize
  }
  return p
}

fn str_eq_range(buf: &[u8], off: usize, end: usize, s: str) -> bool
  requires off <= end
  requires end <= buf.len()
{
  if end - off != s.len() {
    return false
  }
  let mut p: usize = off
  let mut i: usize = 0usize
  while p < end {
    if buf[p] != str_byte(s, i) {
      return false
    }
    p = p + 1usize
    i = i + 1usize
  }
  return true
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
      let wn: i64 = write_fd_range(fd, &buf[idx..off + len], rem)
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

fn emit_err_str(errbuf: &mut [u8], msg: str) {
  let n: usize = b_push_str(errbuf, 0usize, msg)
  if n > 0usize && n <= errbuf.len() {
    let _ok: bool = write_all_fd(2i32, errbuf, 0usize, n)
  }
}

fn emit_err_flag(errbuf: &mut [u8], prefix: str, flag: u8, suffix: str) {
  let mut p: usize = b_push_str(errbuf, 0usize, prefix)
  if flag >= 32u8 && flag <= 126u8 {
    p = b_push(errbuf, p, flag)
  } else {
    p = b_push(errbuf, p, 63u8)
  }
  p = b_push_str(errbuf, p, suffix)
  if p > 0usize && p <= errbuf.len() {
    let _ok: bool = write_all_fd(2i32, errbuf, 0usize, p)
  }
}

fn emit_err_arg(errbuf: &mut [u8], prefix: str, arg: &[u8], arg_off: usize, arg_end: usize, suffix: str)
  requires arg_off <= arg_end
  requires arg_end <= arg.len()
{
  let mut p: usize = b_push_str(errbuf, 0usize, prefix)
  let mut i: usize = arg_off
  while i < arg_end && p < errbuf.len() {
    let ch: u8 = arg[i]
    if ch >= 32u8 && ch <= 126u8 {
      p = b_push(errbuf, p, ch)
    } else {
      p = b_push(errbuf, p, 63u8)
    }
    i = i + 1usize
  }
  p = b_push_str(errbuf, p, suffix)
  if p > 0usize && p <= errbuf.len() {
    let _ok: bool = write_all_fd(2i32, errbuf, 0usize, p)
  }
}

fn emit_help_stdout(outbuf: &mut [u8]) -> bool {
  let mut p: usize = 0usize
  p = b_push_str(outbuf, p, "usage: split [-cd] [-l line_count] [-a suffix_length] [file [prefix]]\n")
  p = b_push_str(outbuf, p, "       split [-cd] -b byte_count[b|B|k|K|m|M|g|G] [-a suffix_length] [file [prefix]]\n")
  p = b_push_str(outbuf, p, "options:\n")
  p = b_push_str(outbuf, p, "  -a length  use fixed suffix length (default 2, max 13 alpha / 18 numeric)\n")
  p = b_push_str(outbuf, p, "  -b size    split into byte chunks (b/B=1, k/K=1024, m/M=1MiB, g/G=1GiB)\n")
  p = b_push_str(outbuf, p, "  -c         continue without overwriting existing output files\n")
  p = b_push_str(outbuf, p, "  -d         use numeric suffixes (0-9) instead of alphabetic (a-z)\n")
  p = b_push_str(outbuf, p, "  -l count   split into line chunks (default 1000)\n")
  p = b_push_str(outbuf, p, "  --help     display this help and exit\n")
  if p <= outbuf.len() {
    return write_all_fd(1i32, outbuf, 0usize, p)
  }
  return false
}

fn open_readonly(path: &[u8], path_len: usize) -> i32
  requires path_len <= path.len()
{
  if path_len == 0usize || path_len >= 4096usize {
    return -1i32
  }
  region r {
    let mut cpath = alloc<u8>(4096usize) in r
    let mut i: usize = 0usize
    while i < path_len {
      let b: u8 = path[i]
      if b == 0u8 {
        return -1i32
      }
      if i < cpath.len() {
        cpath[i] = b
      }
      i = i + 1usize
    }
    if path_len < cpath.len() {
      cpath[path_len] = 0u8
    }
    return open_ro(&cpath[0usize..path_len])
  }
}

fn cstr_len_split(s: &[u8]) -> usize {
  let mut i: usize = 0usize
  while i < s.len() && s[i] != 0u8 { i = i + 1usize }
  i
}

fn path_exists_ro(cpath: &[u8], cpath_len: usize) -> bool
  requires cpath_len >= 1usize
  requires cpath_len <= cpath.len()
{
  let plen: usize = cstr_len_split(&cpath[0usize..cpath_len])
  if plen == 0usize { return false }
  let fd: i32 = open_ro(&cpath[0usize..plen])
  if fd >= 0i32 {
    let _c: i32 = close_fd(fd)
    return true
  }
  return false
}

fn creat_output(cpath: &[u8], cpath_len: usize) -> i32
  requires cpath_len >= 1usize
  requires cpath_len <= cpath.len()
{
  let plen: usize = cstr_len_split(&cpath[0usize..cpath_len])
  if plen == 0usize { return -1i32 }
  // 438i32 = 0o666 (subject to process umask)
  return creat_file(&cpath[0usize..plen], 438i32)
}

fn unlink_output(cpath: &[u8], cpath_len: usize)
  requires cpath_len >= 1usize
  requires cpath_len <= cpath.len()
{
  let plen: usize = cstr_len_split(&cpath[0usize..cpath_len])
  if plen == 0usize { return }
  let _u: i32 = unlink_path(&cpath[0usize..plen])
}

// ---------- Strict positive integer parsers (fail-closed) ----------

// Returns 0 on success (result written to out_val[0]),
//         1 on invalid syntax,
//         2 on zero/negative,
//         3 on overflow (> max_val).
fn parse_pos_u64(buf: &[u8], off: usize, end: usize, max_val: u64, out_val: &mut [u64]) -> i32
  requires off <= end
  requires end <= buf.len()
  requires out_val.len() >= 1usize
{
  if off >= end {
    return 1i32
  }
  let mut i: usize = off
  let first_ch: u8 = if i < buf.len() { buf[i] } else { return 1i32 }
  if first_ch == 45u8 {
    // Negative sign: fail closed if followed by digits
    i = i + 1usize
    if i >= end {
      return 1i32
    }
    while i < end {
      if i < buf.len() {
        let ch: u8 = buf[i]
        if ch < 48u8 || ch > 57u8 {
          return 1i32
        }
      } else {
        return 1i32
      }
      i = i + 1usize
    }
    return 2i32
  }
  if first_ch == 43u8 {
    i = i + 1usize
    if i >= end {
      return 1i32
    }
  }
  let mut acc: u64 = 0u64
  while i < end {
    let ch: u8 = if i < buf.len() { buf[i] } else { return 1i32 }
    if ch < 48u8 || ch > 57u8 {
      return 1i32
    }
    let d: u64 = (ch - 48u8) as u64
    let limit: u64 = (max_val - d) / 10u64
    if acc > limit {
      return 3i32
    }
    acc = acc * 10u64 + d
    i = i + 1usize
  }
  if acc == 0u64 {
    return 2i32
  }
  out_val[0] = acc
  return 0i32
}

// Parse -b <size>[b|B|k|K|m|M|g|G] with exact Apple BSD multipliers:
// b/B = 1, k/K = 1024, m/M = 1048576, g/G = 1073741824.
// Rejects trailing junk, zero, negative, and overflow > i64::MAX.
fn parse_byte_count(buf: &[u8], off: usize, end: usize, out_val: &mut [u64]) -> i32
  requires off <= end
  requires end <= buf.len()
  requires out_val.len() >= 1usize
{
  let max_val: u64 = 9223372036854775807u64
  if off >= end {
    return 1i32
  }
  let last_idx: usize = end - 1usize
  let mut last: u8 = 0u8
  if last_idx < buf.len() {
    last = buf[last_idx]
  } else {
    return 1i32
  }
  let mut mul: u64 = 1u64
  let mut num_end: usize = end
  if last == 98u8 || last == 66u8 {
    mul = 1u64
    num_end = end - 1usize
  } else if last == 107u8 || last == 75u8 {
    mul = 1024u64
    num_end = end - 1usize
  } else if last == 109u8 || last == 77u8 {
    mul = 1048576u64
    num_end = end - 1usize
  } else if last == 103u8 || last == 71u8 {
    mul = 1073741824u64
    num_end = end - 1usize
  }
  if num_end <= off || num_end > buf.len() {
    return 1i32
  }
  let rc: i32 = parse_pos_u64(buf, off, num_end, max_val, out_val)
  if rc != 0i32 {
    return rc
  }
  let val: u64 = out_val[0]
  if mul > 1u64 {
    if val > max_val / mul {
      return 3i32
    }
    out_val[0] = val * mul
  }
  return 0i32
}

// ---------- Suffix management ----------

fn init_suffix(path_buf: &mut [u8], prefix_len: usize, suffix_len: usize, numeric: bool)
  requires suffix_len >= 1usize
  requires prefix_len <= path_buf.len()
  requires suffix_len < path_buf.len() - prefix_len
{
  let base_lo: u8 = if numeric { 48u8 } else { 97u8 }
  let mut i: usize = 0usize
  while i < suffix_len {
    let idx: usize = prefix_len + i
    if idx < path_buf.len() {
      path_buf[idx] = base_lo
    }
    i = i + 1usize
  }
  let nul_idx: usize = prefix_len + suffix_len
  if nul_idx < path_buf.len() {
    path_buf[nul_idx] = 0u8
  }
}

fn increment_suffix(path_buf: &mut [u8], prefix_len: usize, suffix_len: usize, numeric: bool) -> bool
  requires suffix_len >= 1usize
  requires prefix_len <= path_buf.len()
  requires suffix_len < path_buf.len() - prefix_len
{
  let base_lo: u8 = if numeric { 48u8 } else { 97u8 }
  let base_hi: u8 = if numeric { 57u8 } else { 122u8 }
  let mut rem: usize = suffix_len
  while rem > 0usize {
    rem = rem - 1usize
    let idx: usize = prefix_len + rem
    if idx < path_buf.len() {
      let ch: u8 = path_buf[idx]
      if ch < base_hi {
        path_buf[idx] = ch + 1u8
        return true
      }
      path_buf[idx] = base_lo
    } else {
      return false
    }
  }
  return false
}

// Open next output shard. Returns fd >= 0 on success, -1 on I/O create error, -2 on too many files.
fn open_next_shard(
  path_buf: &mut [u8],
  prefix_len: usize,
  suffix_len: usize,
  numeric: bool,
  cont_mode: bool,
  has_opened_box: &mut [bool],
) -> i32
  requires suffix_len >= 1usize
  requires prefix_len <= path_buf.len()
  requires suffix_len < path_buf.len() - prefix_len
  requires has_opened_box.len() >= 1usize
{
  let cpath_len: usize = prefix_len + suffix_len + 1usize
  if cpath_len < 1usize || cpath_len > path_buf.len() {
    return -1i32
  }
  if has_opened_box[0] {
    if !increment_suffix(path_buf, prefix_len, suffix_len, numeric) {
      return -2i32
    }
  }
  while true {
    if cont_mode {
      if path_exists_ro(path_buf, cpath_len) {
        if !increment_suffix(path_buf, prefix_len, suffix_len, numeric) {
          return -2i32
        }
        continue
      }
    }
    let fd: i32 = creat_output(path_buf, cpath_len)
    if fd < 0i32 {
      return -1i32
    }
    has_opened_box[0] = true
    return fd
  }
  return -2i32
}

// ---------- Branchless 64-bit SWAR newline scanner (load_le64 + ctz64) ----------

#inline
fn swar_nl_mask(w: u64) -> u64 {
  let x: u64 = w ^ 0x0A0A0A0A0A0A0A0Au64
  let lo: u64 = (x & 0x7F7F7F7F7F7F7F7Fu64) + 0x7F7F7F7F7F7F7F7Fu64
  return (~(lo | x | 0x7F7F7F7F7F7F7F7Fu64)) & 0x8080808080808080u64
}

#inline
fn swar_mask_count(m: u64) -> u64 {
  // Each lane in m is either 0x00 or 0x80, so (m >> 7) has 0 or 1 in each byte lane.
  // Wrap-safe sum of the 8 lanes via byte-wise shift-add (zero overflow risk).
  let s1: u64 = m >> 7u64
  let s2: u64 = s1 + (s1 >> 8u64)
  let s3: u64 = s2 + (s2 >> 16u64)
  let s4: u64 = s3 + (s3 >> 32u64)
  return s4 & 0xFFu64
}

// ---------- Streaming engines (O(1) flat RSS, zero-copy writes) ----------

// Returns 0 = ok, 1 = read error, 2 = write error, 3 = create error, 4 = too many files.
fn split_by_bytes(
  in_fd: i32,
  byte_limit: u64,
  in_buf: &mut [u8],
  in_cap: usize,
  path_buf: &mut [u8],
  prefix_len: usize,
  suffix_len: usize,
  numeric: bool,
  cont_mode: bool,
) -> i32
  requires in_cap >= 1usize
  requires in_cap <= in_buf.len()
  requires byte_limit >= 1u64
  requires suffix_len >= 1usize
  requires prefix_len <= path_buf.len()
  requires suffix_len < path_buf.len() - prefix_len
{
  let cpath_len: usize = prefix_len + suffix_len + 1usize
  if cpath_len < 1usize || cpath_len > path_buf.len() {
    return 3i32
  }
  region r {
    let mut has_opened_box = alloc<bool>(1usize) in r
    has_opened_box[0] = false
    let mut cur_fd: i32 = -1i32
    let mut rem_bytes: u64 = 0u64

    while true {
      let nr: i64 = read_fd_range(in_fd, in_buf, in_cap)
      if nr < 0i64 {
        if cur_fd >= 0i32 {
          let _c: i32 = close_fd(cur_fd)
        }
        return 1i32
      }
      if nr == 0i64 {
        break
      }
      let n: usize = nr as usize
      if n > in_cap {
        if cur_fd >= 0i32 {
          let _c: i32 = close_fd(cur_fd)
        }
        return 1i32
      }
      let mut pos: usize = 0usize
      while pos < n {
        if cur_fd < 0i32 {
          let nfd: i32 = open_next_shard(path_buf, prefix_len, suffix_len, numeric, cont_mode, has_opened_box)
          if nfd == -2i32 {
            return 4i32
          }
          if nfd < 0i32 {
            return 3i32
          }
          cur_fd = nfd
          rem_bytes = byte_limit
        }
        let avail: usize = n - pos
        let avail_u: u64 = avail as u64
        let take: usize = if avail_u < rem_bytes { avail } else { rem_bytes as usize }
        if take == 0usize || take > avail {
          let _c: i32 = close_fd(cur_fd)
          return 2i32
        }
        if pos > in_buf.len() {
          let _c: i32 = close_fd(cur_fd)
          return 2i32
        }
        if take > in_buf.len() - pos {
          let _c: i32 = close_fd(cur_fd)
          return 2i32
        }
        if !write_all_fd(cur_fd, in_buf, pos, take) {
          let _c: i32 = close_fd(cur_fd)
          unlink_output(path_buf, cpath_len)
          return 2i32
        }
        pos = pos + take
        rem_bytes = rem_bytes - (take as u64)
        if rem_bytes == 0u64 {
          let rc: i32 = close_fd(cur_fd)
          cur_fd = -1i32
          if rc < 0i32 {
            return 2i32
          }
        }
      }
    }

    if cur_fd >= 0i32 {
      let rc: i32 = close_fd(cur_fd)
      if rc < 0i32 {
        return 2i32
      }
    }
    return 0i32
  }
}

// Returns 0 = ok, 1 = read error, 2 = write error, 3 = create error, 4 = too many files.
fn split_by_lines(
  in_fd: i32,
  line_limit: u64,
  in_buf: &mut [u8],
  in_cap: usize,
  path_buf: &mut [u8],
  prefix_len: usize,
  suffix_len: usize,
  numeric: bool,
  cont_mode: bool,
) -> i32
  requires in_cap >= 1usize
  requires in_cap <= in_buf.len()
  requires line_limit >= 1u64
  requires suffix_len >= 1usize
  requires prefix_len <= path_buf.len()
  requires suffix_len < path_buf.len() - prefix_len
{
  let cpath_len: usize = prefix_len + suffix_len + 1usize
  if cpath_len < 1usize || cpath_len > path_buf.len() {
    return 3i32
  }
  region r {
    let mut has_opened_box = alloc<bool>(1usize) in r
    has_opened_box[0] = false
    let mut cur_fd: i32 = -1i32
    let mut rem_lines: u64 = line_limit

    while true {
      let nr: i64 = read_fd_range(in_fd, in_buf, in_cap)
      if nr < 0i64 {
        if cur_fd >= 0i32 {
          let _c: i32 = close_fd(cur_fd)
        }
        return 1i32
      }
      if nr == 0i64 {
        break
      }
      let n: usize = nr as usize
      if n > in_cap {
        if cur_fd >= 0i32 {
          let _c: i32 = close_fd(cur_fd)
        }
        return 1i32
      }
      let mut pos: usize = 0usize
      while pos < n {
        if cur_fd < 0i32 {
          let nfd: i32 = open_next_shard(path_buf, prefix_len, suffix_len, numeric, cont_mode, has_opened_box)
          if nfd == -2i32 {
            return 4i32
          }
          if nfd < 0i32 {
            return 3i32
          }
          cur_fd = nfd
          rem_lines = line_limit
        }

        let chunk_start: usize = pos
        let mut found_limit: bool = false

        while pos + 8usize <= n {
          let mut m: u64 = swar_nl_mask(load_le64(in_buf, pos))
          if m == 0u64 {
            pos = pos + 8usize
          } else {
            let cnt: u64 = swar_mask_count(m)
            if cnt < rem_lines {
              rem_lines = rem_lines - cnt
              pos = pos + 8usize
            } else {
              while m != 0u64 {
                let b_off: usize = ((ctz64(m) as usize) >> 3usize) & 7usize
                rem_lines = rem_lines - 1u64
                m = m & (m - 1u64)
                if rem_lines == 0u64 {
                  pos = pos + b_off + 1usize
                  found_limit = true
                  break
                }
              }
              if found_limit {
                break
              }
              pos = pos + 8usize
            }
          }
        }

        if !found_limit {
          while pos < n {
            if pos < in_buf.len() {
              if in_buf[pos] == 10u8 {
                rem_lines = rem_lines - 1u64
                if rem_lines == 0u64 {
                  pos = pos + 1usize
                  found_limit = true
                  break
                }
              }
            } else {
              break
            }
            pos = pos + 1usize
          }
        }

        if pos <= chunk_start || pos > n {
          let _c: i32 = close_fd(cur_fd)
          return 2i32
        }
        let wlen: usize = pos - chunk_start
        if !write_all_fd(cur_fd, in_buf, chunk_start, wlen) {
          let _c: i32 = close_fd(cur_fd)
          unlink_output(path_buf, cpath_len)
          return 2i32
        }
        if found_limit {
          let rc: i32 = close_fd(cur_fd)
          cur_fd = -1i32
          if rc < 0i32 {
            return 2i32
          }
        }
      }
    }

    if cur_fd >= 0i32 {
      let rc: i32 = close_fd(cur_fd)
      if rc < 0i32 {
        return 2i32
      }
    }
    return 0i32
  }
}

// ---------- Main entry point ----------

fn main() -> i32 {
  region r {
    let argc: i64 = cli_arg_count()
    let mut arg = alloc<u8>(4096usize) in r
    let mut errbuf = alloc<u8>(4608usize) in r
    let mut val_box = alloc<u64>(1usize) in r
    val_box[0] = 0u64

    let max_i64_u64: u64 = 9223372036854775807u64

    let mut mode_line: bool = false
    let mut mode_byte: bool = false
    let mut line_limit: u64 = 1000u64
    let mut byte_limit: u64 = 0u64
    let mut suffix_len: usize = 2usize
    let mut numeric: bool = false
    let mut cont_mode: bool = false

    let mut first_pos: i64 = argc
    let mut idx: i64 = 1i64

    while idx < argc {
      let an: i64 = cli_arg_bytes(idx as usize, arg)
      if an < 0i64 || an >= 4096i64 {
        emit_err_str(errbuf, "phase_split: argument too long\n")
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
      if arg[1] == 45u8 {
        if str_eq_range(arg, 0usize, len, "--help") {
          if !emit_help_stdout(errbuf) {
            emit_err_str(errbuf, "phase_split: write error\n")
            return 1i32
          }
          return 0i32
        }
        emit_err_arg(errbuf, "phase_split: illegal option -- ", arg, 0usize, len, "\n")
        return 1i32
      }

      let mut pos: usize = 1usize
      while pos < len {
        let mut opt: u8 = 0u8
        if pos < arg.len() {
          opt = arg[pos]
        } else {
          break
        }
        pos = pos + 1usize

        if opt == 99u8 {
          // -c
          cont_mode = true
        } else if opt == 100u8 {
          // -d
          numeric = true
        } else if opt == 97u8 {
          // -a suffix_length
          let mut voff: usize = pos
          let mut vend: usize = len
          if voff >= vend {
            idx = idx + 1i64
            if idx >= argc {
              emit_err_str(errbuf, "phase_split: option requires an argument -- a\n")
              return 1i32
            }
            let vn: i64 = cli_arg_bytes(idx as usize, arg)
            if vn < 0i64 || vn >= 4096i64 {
              emit_err_str(errbuf, "phase_split: argument too long\n")
              return 1i32
            }
            voff = 0usize
            vend = vn as usize
          }
          if voff > vend || vend > arg.len() {
            emit_err_str(errbuf, "phase_split: argument too long\n")
            return 1i32
          }
          let rc: i32 = parse_pos_u64(arg, voff, vend, max_i64_u64, val_box)
          if rc == 2i32 {
            emit_err_arg(errbuf, "phase_split: ", arg, voff, vend, ": suffix length is too small\n")
            return 1i32
          }
          if rc == 3i32 {
            emit_err_arg(errbuf, "phase_split: ", arg, voff, vend, ": suffix is too long\n")
            return 1i32
          }
          if rc != 0i32 {
            emit_err_arg(errbuf, "phase_split: ", arg, voff, vend, ": suffix length is invalid\n")
            return 1i32
          }
          if val_box[0] > 18u64 {
            emit_err_str(errbuf, "phase_split: suffix is too long\n")
            return 1i32
          }
          suffix_len = val_box[0] as usize
          break
        } else if opt == 108u8 {
          // -l line_count
          if mode_line || mode_byte {
            emit_err_str(errbuf, "phase_split: cannot combine -l with -b or repeat -l\n")
            return 1i32
          }
          let mut voff: usize = pos
          let mut vend: usize = len
          if voff >= vend {
            idx = idx + 1i64
            if idx >= argc {
              emit_err_str(errbuf, "phase_split: option requires an argument -- l\n")
              return 1i32
            }
            let vn: i64 = cli_arg_bytes(idx as usize, arg)
            if vn < 0i64 || vn >= 4096i64 {
              emit_err_str(errbuf, "phase_split: argument too long\n")
              return 1i32
            }
            voff = 0usize
            vend = vn as usize
          }
          if voff > vend || vend > arg.len() {
            emit_err_str(errbuf, "phase_split: argument too long\n")
            return 1i32
          }
          let rc: i32 = parse_pos_u64(arg, voff, vend, max_i64_u64, val_box)
          if rc == 2i32 {
            emit_err_arg(errbuf, "phase_split: ", arg, voff, vend, ": line count is too small\n")
            return 1i32
          }
          if rc == 3i32 {
            emit_err_arg(errbuf, "phase_split: ", arg, voff, vend, ": line count is too large\n")
            return 1i32
          }
          if rc != 0i32 {
            emit_err_arg(errbuf, "phase_split: ", arg, voff, vend, ": line count is invalid\n")
            return 1i32
          }
          line_limit = val_box[0]
          mode_line = true
          break
        } else if opt == 98u8 {
          // -b byte_count[b|B|k|K|m|M|g|G]
          if mode_line {
            emit_err_str(errbuf, "phase_split: cannot combine -b with -l\n")
            return 1i32
          }
          let mut voff: usize = pos
          let mut vend: usize = len
          if voff >= vend {
            idx = idx + 1i64
            if idx >= argc {
              emit_err_str(errbuf, "phase_split: option requires an argument -- b\n")
              return 1i32
            }
            let vn: i64 = cli_arg_bytes(idx as usize, arg)
            if vn < 0i64 || vn >= 4096i64 {
              emit_err_str(errbuf, "phase_split: argument too long\n")
              return 1i32
            }
            voff = 0usize
            vend = vn as usize
          }
          if voff > vend || vend > arg.len() {
            emit_err_str(errbuf, "phase_split: argument too long\n")
            return 1i32
          }
          let rc: i32 = parse_byte_count(arg, voff, vend, val_box)
          if rc == 2i32 {
            emit_err_arg(errbuf, "phase_split: ", arg, voff, vend, ": byte count is too small\n")
            return 1i32
          }
          if rc == 3i32 {
            emit_err_arg(errbuf, "phase_split: ", arg, voff, vend, ": byte count is too large\n")
            return 1i32
          }
          if rc != 0i32 {
            emit_err_arg(errbuf, "phase_split: ", arg, voff, vend, ": byte count is invalid\n")
            return 1i32
          }
          byte_limit = val_box[0]
          mode_byte = true
          break
        } else if opt == 110u8 {
          // -n chunk_count (not yet supported; fail closed)
          emit_err_str(errbuf, "phase_split: -n chunk_count is not supported\n")
          return 1i32
        } else if opt == 112u8 {
          // -p pattern (ERE regex splitting not yet supported; fail closed)
          emit_err_str(errbuf, "phase_split: -p pattern is not supported\n")
          return 1i32
        } else {
          emit_err_flag(errbuf, "phase_split: illegal option -- ", opt, "\n")
          return 1i32
        }
      }
      idx = idx + 1i64
    }

    // Enforce Apple BSD suffix length caps (13 alpha, 18 numeric)
    if numeric {
      if suffix_len == 0usize || suffix_len > 18usize {
        emit_err_str(errbuf, "phase_split: suffix is too long (max 18)\n")
        return 1i32
      }
    } else {
      if suffix_len == 0usize || suffix_len > 13usize {
        emit_err_str(errbuf, "phase_split: suffix is too long (max 13)\n")
        return 1i32
      }
    }
    if suffix_len < 1usize {
      emit_err_str(errbuf, "phase_split: suffix length is too small\n")
      return 1i32
    }

    let npos: i64 = argc - first_pos
    if npos > 2i64 {
      emit_err_str(errbuf, "phase_split: too many arguments\n")
      return 1i32
    }

    // Determine output prefix (default "x"; empty string also defaults to "x" like Apple split)
    let mut path_buf = alloc<u8>(4096usize) in r
    let mut prefix_len: usize = 0usize
    if npos == 2i64 {
      let pn: i64 = cli_arg_bytes((first_pos + 1i64) as usize, path_buf)
      if pn < 0i64 || pn >= 4096i64 {
        emit_err_str(errbuf, "phase_split: prefix too long\n")
        return 1i32
      }
      prefix_len = pn as usize
    }
    if prefix_len == 0usize {
      path_buf[0usize] = 120u8
      prefix_len = 1usize
    } else {
      let mut pj: usize = 0usize
      while pj < prefix_len {
        if pj < path_buf.len() {
          if path_buf[pj] == 0u8 {
            emit_err_str(errbuf, "phase_split: prefix contains NUL byte\n")
            return 1i32
          }
        } else {
          break
        }
        pj = pj + 1usize
      }
    }
    if prefix_len >= path_buf.len() || suffix_len >= path_buf.len() - prefix_len {
      emit_err_str(errbuf, "phase_split: output path prefix plus suffix is too long\n")
      return 1i32
    }
    init_suffix(path_buf, prefix_len, suffix_len, numeric)

    // Determine input file descriptor
    let mut is_stdin: bool = npos <= 0i64
    let mut file_len: usize = 0usize
    if !is_stdin {
      let fn_len: i64 = cli_arg_bytes(first_pos as usize, arg)
      if fn_len < 0i64 || fn_len >= 4096i64 {
        emit_err_str(errbuf, "phase_split: path too long\n")
        return 1i32
      }
      file_len = fn_len as usize
      if file_len == 1usize && arg[0] == 45u8 {
        is_stdin = true
      }
    }

    if file_len > arg.len() {
      emit_err_str(errbuf, "phase_split: path too long\n")
      return 1i32
    }
    let in_fd: i32 = if is_stdin { 0i32 } else { open_readonly(arg, file_len) }
    if in_fd < 0i32 {
      emit_err_arg(errbuf, "phase_split: ", arg, 0usize, file_len, ": No such file or directory\n")
      return 1i32
    }

    let in_cap: usize = 1048576usize
    let mut in_buf = alloc<u8>(in_cap) in r

    let mut st: i32 = 0i32
    if mode_byte {
      if byte_limit < 1u64 {
        if !is_stdin {
          let _c: i32 = close_fd(in_fd)
        }
        emit_err_str(errbuf, "phase_split: byte count is too small\n")
        return 1i32
      }
      st = split_by_bytes(in_fd, byte_limit, in_buf, in_cap, path_buf, prefix_len, suffix_len, numeric, cont_mode)
    } else {
      if line_limit < 1u64 {
        if !is_stdin {
          let _c: i32 = close_fd(in_fd)
        }
        emit_err_str(errbuf, "phase_split: line count is too small\n")
        return 1i32
      }
      st = split_by_lines(in_fd, line_limit, in_buf, in_cap, path_buf, prefix_len, suffix_len, numeric, cont_mode)
    }

    if !is_stdin {
      let _c: i32 = close_fd(in_fd)
    }

    if st == 1i32 {
      if is_stdin {
        emit_err_str(errbuf, "phase_split: stdin: read error\n")
      } else {
        emit_err_arg(errbuf, "phase_split: ", arg, 0usize, file_len, ": Is a directory or read error\n")
      }
      return 1i32
    }
    if st == 2i32 {
      emit_err_str(errbuf, "phase_split: write error\n")
      return 1i32
    }
    if st == 3i32 {
      let pslen: usize = prefix_len + suffix_len
      if pslen <= path_buf.len() {
        emit_err_arg(errbuf, "phase_split: ", path_buf, 0usize, pslen, ": cannot create output file\n")
      } else {
        emit_err_str(errbuf, "phase_split: cannot create output file\n")
      }
      return 1i32
    }
    if st == 4i32 {
      emit_err_str(errbuf, "phase_split: too many files\n")
      return 1i32
    }
    return 0i32
  }
}
