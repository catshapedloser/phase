// phase_shrink.ph - Pure safe Phase delta-debugging input minimizer (ddmin).
// Implements Zeller & Hildebrandt (2002) hierarchical delta debugging for lines,
// bytes, or auto (lines then bytes) to turn large failing inputs into minimal
// reproducible bug reports.
//
// Zero unsafe. Zero extern "C". Zero system()/popen(). Pure ASCII LF. NO_COLOR=1 clean (0 ESC).
// Uses safe std::{fs, proc, time} wrappers.
//
// Usage:
//   phase-shrink <input> --out <min_out>
//     [--exit-code <N> | --match-stderr <substr> | --match-stdout <substr>]
//     [--mode lines|bytes|auto] [--max-runs <K>] [--timeout-ms <T>]
//     [--stdin] [--no-color] -- <cmd> [args...]
//   phase-shrink --selftest
//   phase-shrink --help | -h

use std::fs::{
  access_path, open_ro, open_rw, open_flag_wronly, creat_file, read_fd_range,
  write_fd_range, close_fd, rename_path, unlink_path
};
use std::proc::{
  pipe_pair, proc_dup2, proc_fork, proc_setpgid, proc_execvp_buf,
  proc_wait, poll_fds, proc_kill, proc_exit, proc_pid
};
use std::time::clock_monotonic_ns;

fn phase_now_ns() -> u64 { clock_monotonic_ns() as u64 }

const MAX_INPUT_BYTES: usize = 8388608usize
const MAX_PATH_BYTES: usize = 4096usize
const MAX_STR_BYTES: usize = 4096usize
const MAX_ARG_BYTES: usize = 4096usize
const MAX_CMD_ARGS: usize = 64usize
const MAX_ARG_ARENA: usize = 131072usize
const MAX_RUNS_DEFAULT: usize = 10000usize
const MAX_TIMEOUT_MS: i64 = 600000i64
const DEFAULT_TIMEOUT_MS: i64 = 10000i64
const CHUNK_READ_BYTES: usize = 16384usize
const CACHE_SLOTS: usize = 4096usize

const MODE_LINES: i32 = 0i32
const MODE_BYTES: i32 = 1i32
const MODE_AUTO: i32 = 2i32

const O_RDONLY: i32 = 0i32
const O_WRONLY: i32 = 1i32
const CREAT_MODE_0600: i32 = 384i32
const X_OK: i32 = 1i32
const WNOHANG: i32 = 1i32
const SIGKILL: i32 = 9i32

// ============================================================================
// Byte, String, Number & Output Helpers
// ============================================================================

fn b_push(out: &mut [u8], pos: usize, ch: u8) -> usize {
  if pos < out.len() {
    out[pos] = ch
    return pos + 1usize
  }
  return pos
}

fn b_push_slice(out: &mut [u8], pos: usize, src: &[u8], start: usize, len: usize) -> usize {
  let olen: usize = out.len()
  let slen: usize = src.len()
  if pos >= olen || start >= slen { return pos }
  let avail_out: usize = olen - pos
  let avail_src: usize = slen - start
  let mut n: usize = len
  if n > avail_out { n = avail_out }
  if n > avail_src { n = avail_src }
  let mut i: usize = 0usize
  while i < n {
    out[pos + i] = src[start + i]
    i = i + 1usize
  }
  return pos + n
}

fn b_push_str(out: &mut [u8], pos: usize, s: str) -> usize {
  let olen: usize = out.len()
  if pos >= olen { return pos }
  let slen: usize = s.len()
  let avail: usize = olen - pos
  let n: usize = if slen < avail { slen } else { avail }
  let mut i: usize = 0usize
  while i < n {
    out[pos + i] = str_byte(s, i)
    i = i + 1usize
  }
  return pos + n
}

fn b_push_u64(out: &mut [u8], pos: usize, val: u64) -> usize {
  if val == 0u64 {
    return b_push(out, pos, 48u8)
  }
  region r {
    let mut digits = alloc<u8>(24usize) in r
    let mut v: u64 = val
    let mut n: usize = 0usize
    while v > 0u64 && n < 24usize {
      digits[n] = (48u64 + (v % 10u64)) as u8
      v = v / 10u64
      n = n + 1usize
    }
    let mut p: usize = pos
    while n > 0usize {
      n = n - 1usize
      p = b_push(out, p, digits[n])
    }
    return p
  }
}

fn b_push_i64(out: &mut [u8], pos: usize, val: i64) -> usize {
  if val < 0i64 {
    let p: usize = b_push(out, pos, 45u8)
    let mag: u64 = (0u64 - (val as u64))
    return b_push_u64(out, p, mag)
  }
  return b_push_u64(out, pos, val as u64)
}

fn b_push_pct1(out: &mut [u8], pos: usize, num: u64, den: u64) -> usize {
  if den == 0u64 {
    return b_push_str(out, pos, "0.0")
  }
  // Tenths of a percent, rounded half up: (num * 1000 + den/2) / den
  let tenths: u64 = (num * 1000u64 + den / 2u64) / den
  let mut p: usize = b_push_u64(out, pos, tenths / 10u64)
  p = b_push(out, p, 46u8)
  p = b_push(out, p, (48u64 + (tenths % 10u64)) as u8)
  return p
}

fn b_eq_str(buf: &[u8], start: usize, len: usize, s: str) -> bool {
  if len != s.len() { return false }
  if start + len > buf.len() { return false }
  let mut i: usize = 0usize
  while i < len {
    if buf[start + i] != str_byte(s, i) { return false }
    i = i + 1usize
  }
  return true
}

fn b_has_nul(buf: &[u8], len: usize) -> bool
  requires len <= buf.len()
{
  let mut i: usize = 0usize
  while i < len {
    if buf[i] == 0u8 { return true }
    i = i + 1usize
  }
  return false
}

fn b_contains_byte(buf: &[u8], len: usize, target: u8) -> bool
  requires len <= buf.len()
{
  let mut i: usize = 0usize
  while i < len {
    if buf[i] == target { return true }
    i = i + 1usize
  }
  return false
}

fn b_contains_bytes(hay: &[u8], hlen: usize, needle: &[u8], nlen: usize) -> bool
  requires hlen <= hay.len()
  requires nlen <= needle.len()
{
  if nlen == 0usize { return true }
  if nlen > hlen { return false }
  let first: u8 = needle[0usize]
  let limit: usize = hlen - nlen
  let mut i: usize = 0usize
  while i <= limit {
    if hay[i] == first {
      let mut j: usize = 1usize
      let mut ok: bool = true
      while j < nlen {
        if hay[i + j] != needle[j] {
          ok = false
          break
        }
        j = j + 1usize
      }
      if ok { return true }
    }
    i = i + 1usize
  }
  return false
}

fn b_contains_str(hay: &[u8], hlen: usize, s: str) -> bool
  requires hlen <= hay.len()
{
  let nlen: usize = s.len()
  if nlen == 0usize { return true }
  if nlen > hlen { return false }
  let first: u8 = str_byte(s, 0usize)
  let limit: usize = hlen - nlen
  let mut i: usize = 0usize
  while i <= limit {
    if hay[i] == first {
      let mut j: usize = 1usize
      let mut ok: bool = true
      while j < nlen {
        if hay[i + j] != str_byte(s, j) {
          ok = false
          break
        }
        j = j + 1usize
      }
      if ok { return true }
    }
    i = i + 1usize
  }
  return false
}

fn b_contains_placeholder(arg: &[u8], start: usize, len: usize) -> bool {
  if len < 2usize || start + len > arg.len() { return false }
  let limit: usize = start + len - 1usize
  let mut i: usize = start
  while i < limit {
    if arg[i] == 123u8 && arg[i + 1usize] == 125u8 {
      return true
    }
    i = i + 1usize
  }
  return false
}

fn parse_u64_strict(buf: &[u8], len: usize, out: &mut [u64]) -> bool {
  if len == 0usize || len > buf.len() || out.len() == 0usize { return false }
  let mut v: u64 = 0u64
  let mut i: usize = 0usize
  while i < len {
    let b: u8 = buf[i]
    if b < 48u8 || b > 57u8 { return false }
    let d: u64 = (b - 48u8) as u64
    if v > (18446744073709551615u64 - d) / 10u64 { return false }
    v = v * 10u64 + d
    i = i + 1usize
  }
  out[0usize] = v
  return true
}

fn parse_i32_strict(buf: &[u8], len: usize, out: &mut [i32]) -> bool {
  if len == 0usize || len > buf.len() || out.len() == 0usize { return false }
  let mut neg: bool = false
  let mut start: usize = 0usize
  if buf[0usize] == 45u8 {
    neg = true
    start = 1usize
  }
  if start >= len { return false }
  let mut v: i64 = 0i64
  let mut i: usize = start
  while i < len {
    let b: u8 = buf[i]
    if b < 48u8 || b > 57u8 { return false }
    v = v * 10i64 + ((b - 48u8) as i64)
    if v > 2147483647i64 { return false }
    i = i + 1usize
  }
  if neg {
    out[0usize] = (0i64 - v) as i32
  } else {
    out[0usize] = v as i32
  }
  return true
}

fn emit_out(buf: &[u8], len: usize) -> i32 {
  if len == 0usize { return 0i32 }
  let n: usize = if len <= buf.len() { len } else { buf.len() }
  if write_stdout_bytes(&buf[0usize..n]) != (n as i64) { return 2i32 }
  return 0i32
}

fn emit_err_str(msg: str) {
  region r {
    let n: usize = msg.len()
    let mut buf = alloc<u8>(n + 1usize) in r
    let mut i: usize = 0usize
    while i < n {
      buf[i] = str_byte(msg, i)
      i = i + 1usize
    }
    let _w: i64 = write_stderr_bytes(&buf[0usize..n])
  }
}

fn err_msg(prefix: str, detail: &[u8], d_len: usize, suffix: str) {
  region r {
    let mut buf = alloc<u8>(4608usize) in r
    let mut p: usize = 0usize
    p = b_push_str(buf, p, prefix)
    p = b_push_slice(buf, p, detail, 0usize, d_len)
    p = b_push_str(buf, p, suffix)
    let _w: i64 = write_stderr_bytes(&buf[0usize..p])
  }
}

// ============================================================================
// Streaming Substring Matcher (handles arbitrary output sizes & chunk splits)
// ============================================================================

fn matcher_feed(
  chunk: &[u8],
  clen: usize,
  needle: &[u8],
  nlen: usize,
  tail: &mut [u8],
  tlen_box: &mut [usize]
) -> bool
  requires clen <= chunk.len()
  requires nlen <= needle.len()
  requires tlen_box.len() >= 1usize
{
  if nlen == 0usize { return true }
  if clen == 0usize { return false }
  let tlen: usize = tlen_box[0usize]
  if nlen == 1usize {
    return b_contains_byte(chunk, clen, needle[0usize])
  }
  let keep_max: usize = nlen - 1usize
  if keep_max > tail.len() { return false }
  region w {
    let win_cap: usize = tlen + clen
    let mut win = alloc<u8>(win_cap + 1usize) in w
    let mut i: usize = 0usize
    while i < tlen {
      win[i] = tail[i]
      i = i + 1usize
    }
    let mut j: usize = 0usize
    while j < clen {
      win[tlen + j] = chunk[j]
      j = j + 1usize
    }
    if win_cap <= win.len() {
      if b_contains_bytes(win, win_cap, needle, nlen) {
        return true
      }
    }
    let new_tlen: usize = if win_cap < keep_max { win_cap } else { keep_max }
    let src_off: usize = win_cap - new_tlen
    let mut k: usize = 0usize
    while k < new_tlen {
      tail[k] = win[src_off + k]
      k = k + 1usize
    }
    tlen_box[0usize] = new_tlen
    return false
  }
}

// ============================================================================
// Dual-64-bit Hash Pass Cache (skips re-executing known-PASSING candidates)
// ============================================================================

fn hash_fnv1a_pair(buf: &[u8], len: usize, h_out: &mut [u64])
  requires len <= buf.len()
  requires h_out.len() >= 2usize
{
  let mut h1: u64 = 14695981039346656037u64
  let mut h2: u64 = 1099511628211u64 ^ 0x9e3779b97f4a7c15u64
  let mut i: usize = 0usize
  while i < len {
    let b: u64 = buf[i] as u64
    h1 = wrapping_mul(h1 ^ b, 1099511628211u64)
    h2 = wrapping_mul(h2 ^ (b + 131u64), 14029467366897019727u64)
    i = i + 1usize
  }
  h_out[0usize] = h1
  h_out[1usize] = h2
}

fn cache_lookup(
  used: &[u8],
  lens: &[usize],
  h1s: &[u64],
  h2s: &[u64],
  len: usize,
  h1: u64,
  h2: u64
) -> bool
  requires used.len() == CACHE_SLOTS
  requires lens.len() == CACHE_SLOTS
  requires h1s.len() == CACHE_SLOTS
  requires h2s.len() == CACHE_SLOTS
{
  let mask: usize = CACHE_SLOTS - 1usize
  let mut slot: usize = (h1 as usize) & mask
  let mut probes: usize = 0usize
  while probes < 16usize {
    if used[slot] == 0u8 { return false }
    if lens[slot] == len && h1s[slot] == h1 && h2s[slot] == h2 {
      return true
    }
    slot = (slot + 1usize) & mask
    probes = probes + 1usize
  }
  return false
}

fn cache_insert_pass(
  used: &mut [u8],
  lens: &mut [usize],
  h1s: &mut [u64],
  h2s: &mut [u64],
  len: usize,
  h1: u64,
  h2: u64
)
  requires used.len() == CACHE_SLOTS
  requires lens.len() == CACHE_SLOTS
  requires h1s.len() == CACHE_SLOTS
  requires h2s.len() == CACHE_SLOTS
{
  let mask: usize = CACHE_SLOTS - 1usize
  let mut slot: usize = (h1 as usize) & mask
  let mut probes: usize = 0usize
  while probes < 16usize {
    if used[slot] == 0u8 || (lens[slot] == len && h1s[slot] == h1 && h2s[slot] == h2) {
      used[slot] = 1u8
      lens[slot] = len
      h1s[slot] = h1
      h2s[slot] = h2
      return
    }
    slot = (slot + 1usize) & mask
    probes = probes + 1usize
  }
  // Table neighborhood full: overwrite initial slot (benign cache eviction).
  let evict: usize = (h1 as usize) & mask
  used[evict] = 1u8
  lens[evict] = len
  h1s[evict] = h1
  h2s[evict] = h2
}

// ============================================================================
// POSIX File I/O Helpers
// ============================================================================

fn cstr_from_slice(dst: &mut [u8], src: &[u8], len: usize) -> bool {
  if len >= dst.len() || len > src.len() { return false }
  if b_has_nul(src, len) { return false }
  let mut i: usize = 0usize
  while i < len {
    dst[i] = src[i]
    i = i + 1usize
  }
  dst[len] = 0u8
  return true
}

// Returns bytes read (>= 0), -1 on I/O error, -2 if file exceeds out.len().
fn read_file_exact(path: &[u8], path_len: usize, out: &mut [u8]) -> i64 {
  if path_len == 0usize || path_len >= MAX_PATH_BYTES { return -1i64 }
  region r {
    let mut k = alloc<u8>(path_len + 1usize) in r
    if !cstr_from_slice(k, path, path_len) { return -1i64 }
    let fd: i32 = open_ro(&path[0usize..path_len])
    if fd < 0i32 { return -1i64 }
    let mut total: usize = 0usize
    let cap: usize = out.len()
    let mut tmp = alloc<u8>(65536usize) in r
    while true {
      let n: i64 = read_fd_range(fd, tmp, 65536usize)
      if n < 0i64 {
        let _c: i32 = close_fd(fd)
        return -1i64
      }
      if n == 0i64 { break }
      let nu: usize = n as usize
      if total + nu > cap {
        let _c: i32 = close_fd(fd)
        return -2i64
      }
      let mut i: usize = 0usize
      while i < nu {
        out[total + i] = tmp[i]
        i = i + 1usize
      }
      total = total + nu
    }
    let _c: i32 = close_fd(fd)
    return total as i64
  }
}

fn write_file_all(path: &[u8], path_len: usize, data: &[u8], data_len: usize) -> bool
  requires data_len <= data.len()
{
  if path_len == 0usize || path_len >= MAX_PATH_BYTES { return false }
  region r {
    let fd: i32 = creat_file(&path[0usize..path_len], CREAT_MODE_0600)
    if fd < 0i32 { return false }
    let mut off: usize = 0usize
    while off < data_len {
      let rem: usize = data_len - off
      let w: i64 = write_fd_range(fd, &data[off..data_len], rem)
      if w <= 0i64 {
        let _c: i32 = close_fd(fd)
        let _u: i32 = unlink_path(&path[0usize..path_len])
        return false
      }
      off = off + (w as usize)
    }
    if close_fd(fd) != 0i32 {
      let _u: i32 = unlink_path(&path[0usize..path_len])
      return false
    }
    return true
  }
}

fn verify_file_bytes(path: &[u8], path_len: usize, expected: &[u8], expected_len: usize) -> bool
  requires expected_len <= expected.len()
{
  if path_len == 0usize || path_len >= MAX_PATH_BYTES { return false }
  region r {
    let fd: i32 = open_ro(&path[0usize..path_len])
    if fd < 0i32 { return false }
    let mut tmp = alloc<u8>(65536usize) in r
    let mut off: usize = 0usize
    while true {
      let n: i64 = read_fd_range(fd, tmp, 65536usize)
      if n < 0i64 {
        let _c: i32 = close_fd(fd)
        return false
      }
      if n == 0i64 { break }
      let nu: usize = n as usize
      if off + nu > expected_len {
        let _c: i32 = close_fd(fd)
        return false
      }
      let mut i: usize = 0usize
      while i < nu {
        if tmp[i] != expected[off + i] {
          let _c: i32 = close_fd(fd)
          return false
        }
        i = i + 1usize
      }
      off = off + nu
    }
    let _c: i32 = close_fd(fd)
    return off == expected_len
  }
}

fn unlink_slice(path: &[u8], path_len: usize) {
  if path_len == 0usize || path_len >= MAX_PATH_BYTES { return }
  let _u: i32 = unlink_path(&path[0usize..path_len])
}

fn rename_slices(src: &[u8], slen: usize, dst: &[u8], dlen: usize) -> bool {
  if slen == 0usize || dlen == 0usize || slen >= MAX_PATH_BYTES || dlen >= MAX_PATH_BYTES {
    return false
  }
  return rename_path(&src[0usize..slen], &dst[0usize..dlen]) == 0i32
}

// Build sibling temp file path: <dir_of(out_path)><tag><pid><ext>
fn build_sibling_path(
  out_path: &[u8],
  out_len: usize,
  in_path: &[u8],
  in_len: usize,
  tag: str,
  pid: i32,
  dst: &mut [u8]
) -> usize {
  let mut slash: i64 = -1i64
  let mut i: usize = 0usize
  while i < out_len {
    if out_path[i] == 47u8 { slash = i as i64 }
    i = i + 1usize
  }
  let dir_len: usize = if slash >= 0i64 { (slash as usize) + 1usize } else { 0usize }
  // Preserve short safe extension from input path (e.g. .ph, .json, .txt)
  let mut in_slash: i64 = -1i64
  let mut in_dot: i64 = -1i64
  let mut j: usize = 0usize
  while j < in_len {
    if in_path[j] == 47u8 {
      in_slash = j as i64
      in_dot = -1i64
    } else if in_path[j] == 46u8 {
      in_dot = j as i64
    }
    j = j + 1usize
  }
  let mut ext_off: usize = 0usize
  let mut ext_len: usize = 0usize
  if in_dot > in_slash && (in_dot as usize) + 1usize < in_len {
    let elen: usize = in_len - (in_dot as usize)
    if elen <= 16usize {
      let mut safe: bool = true
      let mut k: usize = 1usize
      while k < elen {
        let ch: u8 = in_path[(in_dot as usize) + k]
        let ok_ch: bool = (ch >= 48u8 && ch <= 57u8) ||
                          (ch >= 65u8 && ch <= 90u8) ||
                          (ch >= 97u8 && ch <= 122u8) ||
                          ch == 95u8 || ch == 45u8 || ch == 46u8
        if !ok_ch {
          safe = false
          break
        }
        k = k + 1usize
      }
      if safe {
        ext_off = in_dot as usize
        ext_len = elen
      }
    }
  }
  let needed: usize = dir_len + tag.len() + 16usize + ext_len + 1usize
  if needed > dst.len() || needed >= MAX_PATH_BYTES { return 0usize }
  let mut p: usize = 0usize
  p = b_push_slice(dst, p, out_path, 0usize, dir_len)
  p = b_push_str(dst, p, tag)
  p = b_push_u64(dst, p, pid as u64)
  if ext_len > 0usize {
    p = b_push_slice(dst, p, in_path, ext_off, ext_len)
  }
  return p
}

// ============================================================================
// Subprocess Execution with Timeout, Streaming Match & Process-Group Kill
// ============================================================================

fn pollfd_set(pfds: &mut [u8], slot: usize, fd: i32) {
  let base: usize = slot * 8usize
  if base + 8usize > pfds.len() { return }
  let f: u32 = fd as u32
  pfds[base + 0usize] = (f & 255u32) as u8
  pfds[base + 1usize] = ((f >> 8u32) & 255u32) as u8
  pfds[base + 2usize] = ((f >> 16u32) & 255u32) as u8
  pfds[base + 3usize] = ((f >> 24u32) & 255u32) as u8
  // POLLIN = 0x0001
  pfds[base + 4usize] = 1u8
  pfds[base + 5usize] = 0u8
  pfds[base + 6usize] = 0u8
  pfds[base + 7usize] = 0u8
}

fn pollfd_revents(pfds: &[u8], slot: usize) -> i32 {
  let base: usize = slot * 8usize
  if base + 8usize > pfds.len() { return 0i32 }
  return (pfds[base + 6usize] as i32) | ((pfds[base + 7usize] as i32) << 8i32)
}

fn close_if_gt2(fd: i32) {
  if fd > 2i32 {
    let _c: i32 = close_fd(fd)
  }
}

fn build_exec_argv(
  cmd_arena: &[u8],
  cmd_off: &[usize],
  cmd_len: &[usize],
  cmd_argc: usize,
  cand_path: &[u8],
  cand_len: usize,
  use_stdin: bool,
  work_bytes: &mut [u8],
  argv_offs: &mut [usize]
) -> i32 {
  if cmd_argc == 0usize || cmd_argc > MAX_CMD_ARGS { return -1i32 }
  let mut has_placeholder: bool = false
  let mut check_i: usize = 1usize
  while check_i < cmd_argc {
    if b_contains_placeholder(cmd_arena, cmd_off[check_i], cmd_len[check_i]) {
      has_placeholder = true
      break
    }
    check_i = check_i + 1usize
  }
  let mut p: usize = 0usize
  let mut out_argc: usize = 0usize
  let mut i: usize = 0usize
  while i < cmd_argc {
    if out_argc + 2usize >= argv_offs.len() { return -1i32 }
    argv_offs[out_argc] = p
    let off: usize = cmd_off[i]
    let len: usize = cmd_len[i]
    if i >= 1usize && has_placeholder {
      let mut k: usize = 0usize
      while k < len {
        if k + 1usize < len && cmd_arena[off + k] == 123u8 && cmd_arena[off + k + 1usize] == 125u8 {
          if p + cand_len + 1usize >= work_bytes.len() { return -1i32 }
          p = b_push_slice(work_bytes, p, cand_path, 0usize, cand_len)
          k = k + 2usize
        } else {
          if p + 2usize >= work_bytes.len() { return -1i32 }
          p = b_push(work_bytes, p, cmd_arena[off + k])
          k = k + 1usize
        }
      }
    } else {
      if p + len + 1usize >= work_bytes.len() { return -1i32 }
      p = b_push_slice(work_bytes, p, cmd_arena, off, len)
    }
    work_bytes[p] = 0u8
    p = p + 1usize
    out_argc = out_argc + 1usize
    i = i + 1usize
  }
  if !has_placeholder && !use_stdin {
    if out_argc + 2usize >= argv_offs.len() { return -1i32 }
    if p + cand_len + 1usize >= work_bytes.len() { return -1i32 }
    argv_offs[out_argc] = p
    p = b_push_slice(work_bytes, p, cand_path, 0usize, cand_len)
    work_bytes[p] = 0u8
    p = p + 1usize
    out_argc = out_argc + 1usize
  }
  return out_argc as i32
}

// Runs the target command against cand_path and returns:
//   1 = predicate matched (still fails the target way)
//   0 = predicate did not match (no longer fails the target way)
//  -1 = internal execution/resource error (fork/pipe/argv overflow)
fn run_predicate_cmd(
  cmd_arena: &[u8],
  cmd_off: &[usize],
  cmd_len: &[usize],
  cmd_argc: usize,
  cand_path: &[u8],
  cand_len: usize,
  use_stdin: bool,
  has_exit_code: bool,
  target_exit_code: i32,
  has_match_out: bool,
  out_needle: &[u8],
  out_nlen: usize,
  has_match_err: bool,
  err_needle: &[u8],
  err_nlen: usize,
  timeout_ms: i64,
  last_rc_box: &mut [i32],
  timed_out_box: &mut [u8]
) -> i32 {
  region proc {
    let mut work = alloc<u8>(MAX_ARG_ARENA) in proc
    let mut argv = alloc<usize>(MAX_CMD_ARGS + 4usize) in proc
    let built: i32 = build_exec_argv(
      cmd_arena, cmd_off, cmd_len, cmd_argc,
      cand_path, cand_len, use_stdin, work, argv
    )
    if built <= 0i32 { return -1i32 }

    let mut devnull = alloc<u8>(16usize) in proc
    let dn_len: usize = b_push_str(devnull, 0usize, "/dev/null")

    let mut in_fd: i32 = -1i32
    if use_stdin {
      in_fd = open_ro(&cand_path[0usize..cand_len])
      if in_fd < 0i32 { return -1i32 }
    } else {
      in_fd = open_ro(&devnull[0usize..dn_len])
    }

    let null_out_fd: i32 = if !has_match_out || !has_match_err {
      open_rw(&devnull[0usize..dn_len], open_flag_wronly())
    } else {
      -1i32
    }

    let mut out_fds = alloc<i32>(2usize) in proc
    let mut err_fds = alloc<i32>(2usize) in proc
    out_fds[0usize] = -1i32
    out_fds[1usize] = -1i32
    err_fds[0usize] = -1i32
    err_fds[1usize] = -1i32

    if has_match_out {
      if pipe_pair(out_fds) != 0i32 {
        if in_fd >= 0i32 { let _c: i32 = close_fd(in_fd) }
        if null_out_fd >= 0i32 { let _c: i32 = close_fd(null_out_fd) }
        return -1i32
      }
    }
    if has_match_err {
      if pipe_pair(err_fds) != 0i32 {
        if in_fd >= 0i32 { let _c: i32 = close_fd(in_fd) }
        if null_out_fd >= 0i32 { let _c: i32 = close_fd(null_out_fd) }
        if out_fds[0usize] >= 0i32 { let _c: i32 = close_fd(out_fds[0usize]) }
        if out_fds[1usize] >= 0i32 { let _c: i32 = close_fd(out_fds[1usize]) }
        return -1i32
      }
    }

    let start_ns: u64 = phase_now_ns()
    let deadline_ns: u64 = start_ns + ((timeout_ms as u64) * 1000000u64)

    let pid: i32 = proc_fork()
    if pid < 0i32 {
      if in_fd >= 0i32 { let _c: i32 = close_fd(in_fd) }
      if null_out_fd >= 0i32 { let _c: i32 = close_fd(null_out_fd) }
      if out_fds[0usize] >= 0i32 { let _c: i32 = close_fd(out_fds[0usize]) }
      if out_fds[1usize] >= 0i32 { let _c: i32 = close_fd(out_fds[1usize]) }
      if err_fds[0usize] >= 0i32 { let _c: i32 = close_fd(err_fds[0usize]) }
      if err_fds[1usize] >= 0i32 { let _c: i32 = close_fd(err_fds[1usize]) }
      return -1i32
    }
    if pid == 0i32 {
      let _pg: i32 = proc_setpgid(0i32, 0i32)
      if in_fd >= 0i32 && in_fd != 0i32 {
        let _d0: i32 = proc_dup2(in_fd, 0i32)
      }
      if has_match_out {
        if out_fds[1usize] != 1i32 {
          let _d1: i32 = proc_dup2(out_fds[1usize], 1i32)
        }
      } else if null_out_fd >= 0i32 && null_out_fd != 1i32 {
        let _d1: i32 = proc_dup2(null_out_fd, 1i32)
      }
      if has_match_err {
        if err_fds[1usize] != 2i32 {
          let _d2: i32 = proc_dup2(err_fds[1usize], 2i32)
        }
      } else if null_out_fd >= 0i32 && null_out_fd != 2i32 {
        let _d2: i32 = proc_dup2(null_out_fd, 2i32)
      }
      close_if_gt2(in_fd)
      close_if_gt2(null_out_fd)
      close_if_gt2(out_fds[0usize])
      close_if_gt2(out_fds[1usize])
      close_if_gt2(err_fds[0usize])
      close_if_gt2(err_fds[1usize])
      let _ex: i32 = proc_execvp_buf(work, &argv[0usize..(built as usize)], built as usize)
      proc_exit(127i32)
    }

    // Parent: close child-side fds and put child in its own group (race-free).
    let _pg_parent: i32 = proc_setpgid(pid, pid)
    if in_fd >= 0i32 { let _c: i32 = close_fd(in_fd) }
    if null_out_fd >= 0i32 { let _c: i32 = close_fd(null_out_fd) }
    if out_fds[1usize] >= 0i32 { let _c: i32 = close_fd(out_fds[1usize]) }
    if err_fds[1usize] >= 0i32 { let _c: i32 = close_fd(err_fds[1usize]) }

    let mut out_open: bool = has_match_out && out_fds[0usize] >= 0i32
    let mut err_open: bool = has_match_err && err_fds[0usize] >= 0i32
    let mut out_matched: bool = false
    let mut err_matched: bool = false
    let mut reaped: bool = false
    let mut timed_out: bool = false
    let mut st_buf = alloc<i32>(1usize) in proc
    st_buf[0usize] = 0i32

    let mut pfds = alloc<u8>(16usize) in proc
    let mut chunk = alloc<u8>(CHUNK_READ_BYTES) in proc
    let mut out_tail = alloc<u8>(MAX_STR_BYTES) in proc
    let mut err_tail = alloc<u8>(MAX_STR_BYTES) in proc
    let mut out_tlen = alloc<usize>(1usize) in proc
    let mut err_tlen = alloc<usize>(1usize) in proc
    out_tlen[0usize] = 0usize
    err_tlen[0usize] = 0usize
    let mut sleep_ms: i32 = 1i32

    while out_open || err_open || !reaped {
      let now_ns: u64 = phase_now_ns()
      if now_ns >= deadline_ns {
        timed_out = true
        let _kg: i32 = proc_kill(0i32 - pid, SIGKILL)
        let _k: i32 = proc_kill(pid, SIGKILL)
        if out_open {
          let _c: i32 = close_fd(out_fds[0usize])
          out_open = false
        }
        if err_open {
          let _c: i32 = close_fd(err_fds[0usize])
          err_open = false
        }
        if !reaped {
          let _wp: i32 = proc_wait(pid, 0i32, st_buf)
          reaped = true
        }
        break
      }
      let rem_ns: u64 = deadline_ns - now_ns
      let rem_ms_u: u64 = (rem_ns / 1000000u64) + 1u64
      let rem_ms: i32 = if rem_ms_u > 1000u64 { 1000i32 } else { rem_ms_u as i32 }

      let mut nfds: usize = 0usize
      let mut out_slot: i32 = -1i32
      let mut err_slot: i32 = -1i32
      if out_open {
        pollfd_set(pfds, nfds, out_fds[0usize])
        out_slot = nfds as i32
        nfds = nfds + 1usize
      }
      if err_open {
        pollfd_set(pfds, nfds, err_fds[0usize])
        err_slot = nfds as i32
        nfds = nfds + 1usize
      }

      if nfds > 0usize {
        let wait_ms: i32 = if rem_ms < 25i32 { rem_ms } else { 25i32 }
        let _prc: i32 = poll_fds(pfds, nfds, wait_ms)
        if out_open && out_slot >= 0i32 {
          let rev: i32 = pollfd_revents(pfds, out_slot as usize)
          if rev != 0i32 {
            let n: i64 = read_fd_range(out_fds[0usize], chunk, CHUNK_READ_BYTES)
            if n > 0i64 {
              let nu: usize = n as usize
              if !out_matched && nu <= chunk.len() && out_nlen <= out_needle.len() {
                out_matched = matcher_feed(chunk, nu, out_needle, out_nlen, out_tail, out_tlen)
              }
            } else {
              let _c: i32 = close_fd(out_fds[0usize])
              out_open = false
            }
          }
        }
        if err_open && err_slot >= 0i32 {
          let rev: i32 = pollfd_revents(pfds, err_slot as usize)
          if rev != 0i32 {
            let n: i64 = read_fd_range(err_fds[0usize], chunk, CHUNK_READ_BYTES)
            if n > 0i64 {
              let nu: usize = n as usize
              if !err_matched && nu <= chunk.len() && err_nlen <= err_needle.len() {
                err_matched = matcher_feed(chunk, nu, err_needle, err_nlen, err_tail, err_tlen)
              }
            } else {
              let _c: i32 = close_fd(err_fds[0usize])
              err_open = false
            }
          }
        }
      } else {
        let wait_ms: i32 = if rem_ms < sleep_ms { rem_ms } else { sleep_ms }
        let _prc: i32 = poll_fds(pfds, 0usize, wait_ms)
        if sleep_ms < 16i32 {
          sleep_ms = sleep_ms * 2i32
          if sleep_ms > 16i32 { sleep_ms = 16i32 }
        }
      }

      if !reaped {
        let wp: i32 = proc_wait(pid, WNOHANG, st_buf)
        if wp == pid || wp < 0i32 {
          reaped = true
        }
      }
    }

    if out_open { let _c: i32 = close_fd(out_fds[0usize]) }
    if err_open { let _c: i32 = close_fd(err_fds[0usize]) }

    let st: i32 = st_buf[0usize]
    let exit_code: i32 = if timed_out {
      124i32
    } else if (st & 127i32) != 0i32 && (st & 127i32) != 127i32 {
      128i32 + (st & 127i32)
    } else {
      (st >> 8i32) & 255i32
    }

    last_rc_box[0usize] = exit_code
    timed_out_box[0usize] = if timed_out { 1u8 } else { 0u8 }

    if !has_exit_code && !has_match_out && !has_match_err {
      return if !timed_out && exit_code != 0i32 { 1i32 } else { 0i32 }
    }
    if timed_out && !(has_exit_code && target_exit_code == 124i32) {
      return 0i32
    }
    if has_exit_code && exit_code != target_exit_code { return 0i32 }
    if has_match_out && !out_matched { return 0i32 }
    if has_match_err && !err_matched { return 0i32 }
    return 1i32
  }
}

// ============================================================================
// Delta-Debugging (ddmin) Core - Shared by Real Execution & In-Memory Selftest
// ============================================================================

fn build_line_table(src: &[u8], src_len: usize, offs: &mut [usize], lens: &mut [usize]) -> usize
  requires src_len <= src.len()
{
  if src_len == 0usize { return 0usize }
  let mut count: usize = 0usize
  let mut start: usize = 0usize
  let mut i: usize = 0usize
  while i < src_len {
    if src[i] == 10u8 {
      if count < offs.len() && count < lens.len() {
        offs[count] = start
        lens[count] = (i - start) + 1usize
      }
      count = count + 1usize
      start = i + 1usize
    }
    i = i + 1usize
  }
  if start < src_len {
    if count < offs.len() && count < lens.len() {
      offs[count] = start
      lens[count] = src_len - start
    }
    count = count + 1usize
  }
  return count
}

fn count_lines(src: &[u8], src_len: usize) -> usize
  requires src_len <= src.len()
{
  if src_len == 0usize { return 0usize }
  let mut count: usize = 0usize
  let mut start: usize = 0usize
  let mut i: usize = 0usize
  while i < src_len {
    if src[i] == 10u8 {
      count = count + 1usize
      start = i + 1usize
    }
    i = i + 1usize
  }
  if start < src_len { count = count + 1usize }
  return count
}

fn materialize_lines(
  src: &[u8],
  offs: &[usize],
  lens: &[usize],
  sel: &[usize],
  sel_len: usize,
  dst: &mut [u8]
) -> usize
  requires sel_len <= sel.len()
{
  let mut p: usize = 0usize
  let mut k: usize = 0usize
  while k < sel_len {
    let idx: usize = sel[k]
    if idx < offs.len() && idx < lens.len() {
      p = b_push_slice(dst, p, src, offs[idx], lens[idx])
    }
    k = k + 1usize
  }
  return p
}

// Evaluates candidate bytes via either real subprocess (oracle_kind == 0)
// or built-in selftest oracles (oracle_kind >= 1).
// Returns: 1 = still fails (accept), 0 = passes (reject), -1 = error.
fn eval_candidate(
  cand: &[u8],
  cand_len: usize,
  use_cache: bool,
  c_used: &mut [u8],
  c_lens: &mut [usize],
  c_h1s: &mut [u64],
  c_h2s: &mut [u64],
  runs_box: &mut [usize],
  cached_box: &mut [usize],
  max_runs: usize,
  cand_path: &[u8],
  cand_path_len: usize,
  cmd_arena: &[u8],
  cmd_off: &[usize],
  cmd_len: &[usize],
  cmd_argc: usize,
  use_stdin: bool,
  has_exit_code: bool,
  target_exit_code: i32,
  has_match_out: bool,
  out_needle: &[u8],
  out_nlen: usize,
  has_match_err: bool,
  err_needle: &[u8],
  err_nlen: usize,
  timeout_ms: i64,
  last_rc_box: &mut [i32],
  timed_out_box: &mut [u8],
  oracle_kind: i32
) -> i32
  requires cand_len <= cand.len()
  requires c_used.len() == CACHE_SLOTS
  requires c_lens.len() == CACHE_SLOTS
  requires c_h1s.len() == CACHE_SLOTS
  requires c_h2s.len() == CACHE_SLOTS
{
  region hp {
    let mut hpair = alloc<u64>(2usize) in hp
    if use_cache {
      hash_fnv1a_pair(cand, cand_len, hpair)
      if cache_lookup(c_used, c_lens, c_h1s, c_h2s, cand_len, hpair[0usize], hpair[1usize]) {
        cached_box[0usize] = cached_box[0usize] + 1usize
        return 0i32
      }
    }
    if runs_box[0usize] >= max_runs {
      return -2i32
    }
    runs_box[0usize] = runs_box[0usize] + 1usize
    let mut res: i32 = 0i32
    if oracle_kind == 0i32 {
      if !write_file_all(cand_path, cand_path_len, cand, cand_len) {
        return -1i32
      }
      res = run_predicate_cmd(
        cmd_arena, cmd_off, cmd_len, cmd_argc,
        cand_path, cand_path_len, use_stdin,
        has_exit_code, target_exit_code,
        has_match_out, out_needle, out_nlen,
        has_match_err, err_needle, err_nlen,
        timeout_ms, last_rc_box, timed_out_box
      )
      if res < 0i32 { return -1i32 }
    } else {
      res = selftest_oracle(oracle_kind, cand, cand_len)
    }
    if res == 0i32 && use_cache {
      cache_insert_pass(c_used, c_lens, c_h1s, c_h2s, cand_len, hpair[0usize], hpair[1usize])
    }
    return res
  }
}

fn selftest_oracle(kind: i32, data: &[u8], len: usize) -> i32
  requires len <= data.len()
{
  if kind == 1i32 {
    // Single trigger line anywhere
    return if b_contains_str(data, len, "BUG_HERE") { 1i32 } else { 0i32 }
  } else if kind == 2i32 {
    // Two interacting lines (order-independent)
    let has_a: bool = b_contains_str(data, len, "ALPHA_KEY")
    let has_b: bool = b_contains_str(data, len, "OMEGA_KEY")
    return if has_a && has_b { 1i32 } else { 0i32 }
  } else if kind == 3i32 {
    // Three interacting tokens
    let a: bool = b_contains_str(data, len, "T1:")
    let b: bool = b_contains_str(data, len, "T2:")
    let c: bool = b_contains_str(data, len, "T3:")
    return if a && b && c { 1i32 } else { 0i32 }
  } else if kind == 4i32 {
    // Empty input already fails
    return 1i32
  } else if kind == 5i32 {
    // Byte-level trigger containing embedded NUL byte: "X\0Z"
    region p5 {
      let mut pat = alloc<u8>(3usize) in p5
      pat[0usize] = 88u8
      pat[1usize] = 0u8
      pat[2usize] = 90u8
      return if b_contains_bytes(data, len, pat, 3usize) { 1i32 } else { 0i32 }
    }
  } else if kind == 6i32 {
    // Exact line with NO trailing newline required: "BOOM"
    return if b_contains_str(data, len, "BOOM") { 1i32 } else { 0i32 }
  }
  return 0i32
}

// Returns final byte length written into out_buf (or -1 on error).
fn ddmin_lines(
  src: &[u8],
  src_len: usize,
  out_buf: &mut [u8],
  empty_tested_box: &mut [u8],
  c_used: &mut [u8],
  c_lens: &mut [usize],
  c_h1s: &mut [u64],
  c_h2s: &mut [u64],
  runs_box: &mut [usize],
  cached_box: &mut [usize],
  max_runs: usize,
  cand_path: &[u8],
  cand_path_len: usize,
  cmd_arena: &[u8],
  cmd_off: &[usize],
  cmd_len: &[usize],
  cmd_argc: usize,
  use_stdin: bool,
  has_exit_code: bool,
  target_exit_code: i32,
  has_match_out: bool,
  out_needle: &[u8],
  out_nlen: usize,
  has_match_err: bool,
  err_needle: &[u8],
  err_nlen: usize,
  timeout_ms: i64,
  last_rc_box: &mut [i32],
  timed_out_box: &mut [u8],
  oracle_kind: i32,
  changed_box: &mut [u8]
) -> i64
  requires c_used.len() == CACHE_SLOTS
  requires c_lens.len() == CACHE_SLOTS
  requires c_h1s.len() == CACHE_SLOTS
  requires c_h2s.len() == CACHE_SLOTS
{
  if src_len == 0usize || src_len > src.len() { return 0i64 }
  let line_count: usize = count_lines(src, src_len)
  if line_count == 0usize { return 0i64 }

  region dd {
    let mut offs = alloc<usize>(line_count) in dd
    let mut lens = alloc<usize>(line_count) in dd
    let actual_lines: usize = build_line_table(src, src_len, offs, lens)
    let mut cur = alloc<usize>(actual_lines) in dd
    let mut nxt = alloc<usize>(actual_lines) in dd
    let mut cand = alloc<u8>(src_len + 1usize) in dd
    let mut cur_len: usize = actual_lines
    let mut init_i: usize = 0usize
    while init_i < cur_len {
      cur[init_i] = init_i
      init_i = init_i + 1usize
    }

    // Check empty input once upfront (fast win if empty already fails).
    if empty_tested_box[0usize] == 0u8 && runs_box[0usize] < max_runs {
      empty_tested_box[0usize] = 1u8
      let er: i32 = eval_candidate(
        cand, 0usize, true, c_used, c_lens, c_h1s, c_h2s,
        runs_box, cached_box, max_runs, cand_path, cand_path_len,
        cmd_arena, cmd_off, cmd_len, cmd_argc, use_stdin,
        has_exit_code, target_exit_code, has_match_out, out_needle, out_nlen,
        has_match_err, err_needle, err_nlen, timeout_ms, last_rc_box, timed_out_box,
        oracle_kind
      )
      if er == -1i32 { return -1i64 }
      if er == 1i32 {
        changed_box[0usize] = 1u8
        return 0i64
      }
    }

    let mut n: usize = 2usize
    let mut start_c: usize = 0usize
    let mut skip_subsets: bool = false
    let mut budget_out: bool = false

    while cur_len >= 2usize && !budget_out {
      if n > cur_len { n = cur_len }
      let mut reduced: bool = false

      // Phase 1: Try each chunk alone (reduce to subset).
      if !skip_subsets {
        let mut c: usize = 0usize
        while c < n {
          let s: usize = (c * cur_len) / n
          let e: usize = ((c + 1usize) * cur_len) / n
          let sub_len: usize = e - s
          if sub_len > 0usize && sub_len < cur_len {
            let mut k: usize = 0usize
            while k < sub_len {
              nxt[k] = cur[s + k]
              k = k + 1usize
            }
            if sub_len > nxt.len() { return -1i64 }
            let clen: usize = materialize_lines(src, offs, lens, nxt, sub_len, cand)
            if clen > cand.len() { return -1i64 }
            let r: i32 = eval_candidate(
              cand, clen, true, c_used, c_lens, c_h1s, c_h2s,
              runs_box, cached_box, max_runs, cand_path, cand_path_len,
              cmd_arena, cmd_off, cmd_len, cmd_argc, use_stdin,
              has_exit_code, target_exit_code, has_match_out, out_needle, out_nlen,
              has_match_err, err_needle, err_nlen, timeout_ms, last_rc_box, timed_out_box,
              oracle_kind
            )
            if r == -1i32 { return -1i64 }
            if r == -2i32 {
              budget_out = true
              break
            }
            if r == 1i32 {
              let mut cp: usize = 0usize
              while cp < sub_len {
                cur[cp] = nxt[cp]
                cp = cp + 1usize
              }
              cur_len = sub_len
              n = 2usize
              start_c = 0usize
              skip_subsets = false
              reduced = true
              changed_box[0usize] = 1u8
              break
            }
          }
          c = c + 1usize
        }
      }

      // Phase 2: Try each complement (remove one chunk), resuming from start_c.
      if !reduced && !budget_out {
        let mut off: usize = 0usize
        while off < n {
          let c: usize = (start_c + off) % n
          let s: usize = (c * cur_len) / n
          let e: usize = ((c + 1usize) * cur_len) / n
          let mut nl: usize = 0usize
          let mut i1: usize = 0usize
          while i1 < s {
            nxt[nl] = cur[i1]
            nl = nl + 1usize
            i1 = i1 + 1usize
          }
          let mut i2: usize = e
          while i2 < cur_len {
            nxt[nl] = cur[i2]
            nl = nl + 1usize
            i2 = i2 + 1usize
          }
          if nl > 0usize && nl < cur_len {
            if nl > nxt.len() { return -1i64 }
            let clen: usize = materialize_lines(src, offs, lens, nxt, nl, cand)
            if clen > cand.len() { return -1i64 }
            let r: i32 = eval_candidate(
              cand, clen, true, c_used, c_lens, c_h1s, c_h2s,
              runs_box, cached_box, max_runs, cand_path, cand_path_len,
              cmd_arena, cmd_off, cmd_len, cmd_argc, use_stdin,
              has_exit_code, target_exit_code, has_match_out, out_needle, out_nlen,
              has_match_err, err_needle, err_nlen, timeout_ms, last_rc_box, timed_out_box,
              oracle_kind
            )
            if r == -1i32 { return -1i64 }
            if r == -2i32 {
              budget_out = true
              break
            }
            if r == 1i32 {
              let mut cp: usize = 0usize
              while cp < nl {
                cur[cp] = nxt[cp]
                cp = cp + 1usize
              }
              cur_len = nl
              n = if n > 2usize { n - 1usize } else { 2usize }
              start_c = if c < n { c } else { 0usize }
              skip_subsets = n > 2usize
              reduced = true
              changed_box[0usize] = 1u8
              break
            }
          }
          off = off + 1usize
        }
      }

      if !reduced && !budget_out {
        if n >= cur_len {
          if skip_subsets {
            skip_subsets = false
          } else {
            break
          }
        } else {
          let next_n: usize = n * 2usize
          n = if next_n > cur_len { cur_len } else { next_n }
          start_c = 0usize
          skip_subsets = false
        }
      }
    }

    if cur_len > cur.len() { return -1i64 }
    let final_len: usize = materialize_lines(src, offs, lens, cur, cur_len, out_buf)
    return final_len as i64
  }
}

// Byte-level ddmin directly over cur[0..cur_len].
fn ddmin_bytes(
  src: &[u8],
  src_len: usize,
  out_buf: &mut [u8],
  empty_tested_box: &mut [u8],
  c_used: &mut [u8],
  c_lens: &mut [usize],
  c_h1s: &mut [u64],
  c_h2s: &mut [u64],
  runs_box: &mut [usize],
  cached_box: &mut [usize],
  max_runs: usize,
  cand_path: &[u8],
  cand_path_len: usize,
  cmd_arena: &[u8],
  cmd_off: &[usize],
  cmd_len: &[usize],
  cmd_argc: usize,
  use_stdin: bool,
  has_exit_code: bool,
  target_exit_code: i32,
  has_match_out: bool,
  out_needle: &[u8],
  out_nlen: usize,
  has_match_err: bool,
  err_needle: &[u8],
  err_nlen: usize,
  timeout_ms: i64,
  last_rc_box: &mut [i32],
  timed_out_box: &mut [u8],
  oracle_kind: i32,
  changed_box: &mut [u8]
) -> i64
  requires c_used.len() == CACHE_SLOTS
  requires c_lens.len() == CACHE_SLOTS
  requires c_h1s.len() == CACHE_SLOTS
  requires c_h2s.len() == CACHE_SLOTS
{
  if src_len == 0usize { return 0i64 }
  region dd {
    let mut cur = alloc<u8>(src_len + 1usize) in dd
    let mut cand = alloc<u8>(src_len + 1usize) in dd
    let mut cur_len: usize = b_push_slice(cur, 0usize, src, 0usize, src_len)

    if empty_tested_box[0usize] == 0u8 && runs_box[0usize] < max_runs {
      empty_tested_box[0usize] = 1u8
      let er: i32 = eval_candidate(
        cand, 0usize, true, c_used, c_lens, c_h1s, c_h2s,
        runs_box, cached_box, max_runs, cand_path, cand_path_len,
        cmd_arena, cmd_off, cmd_len, cmd_argc, use_stdin,
        has_exit_code, target_exit_code, has_match_out, out_needle, out_nlen,
        has_match_err, err_needle, err_nlen, timeout_ms, last_rc_box, timed_out_box,
        oracle_kind
      )
      if er == -1i32 { return -1i64 }
      if er == 1i32 {
        changed_box[0usize] = 1u8
        return 0i64
      }
    }

    let mut n: usize = 2usize
    let mut start_c: usize = 0usize
    let mut skip_subsets: bool = false
    let mut budget_out: bool = false

    while cur_len >= 2usize && !budget_out {
      if n > cur_len { n = cur_len }
      let mut reduced: bool = false

      if !skip_subsets {
        let mut c: usize = 0usize
        while c < n {
          let s: usize = (c * cur_len) / n
          let e: usize = ((c + 1usize) * cur_len) / n
          let sub_len: usize = e - s
          if sub_len > 0usize && sub_len < cur_len {
            let clen: usize = b_push_slice(cand, 0usize, cur, s, sub_len)
            if clen > cand.len() { return -1i64 }
            let r: i32 = eval_candidate(
              cand, clen, true, c_used, c_lens, c_h1s, c_h2s,
              runs_box, cached_box, max_runs, cand_path, cand_path_len,
              cmd_arena, cmd_off, cmd_len, cmd_argc, use_stdin,
              has_exit_code, target_exit_code, has_match_out, out_needle, out_nlen,
              has_match_err, err_needle, err_nlen, timeout_ms, last_rc_box, timed_out_box,
              oracle_kind
            )
            if r == -1i32 { return -1i64 }
            if r == -2i32 {
              budget_out = true
              break
            }
            if r == 1i32 {
              cur_len = b_push_slice(cur, 0usize, cand, 0usize, clen)
              n = 2usize
              start_c = 0usize
              skip_subsets = false
              reduced = true
              changed_box[0usize] = 1u8
              break
            }
          }
          c = c + 1usize
        }
      }

      if !reduced && !budget_out {
        let mut off: usize = 0usize
        while off < n {
          let c: usize = (start_c + off) % n
          let s: usize = (c * cur_len) / n
          let e: usize = ((c + 1usize) * cur_len) / n
          let mut clen: usize = b_push_slice(cand, 0usize, cur, 0usize, s)
          clen = b_push_slice(cand, clen, cur, e, cur_len - e)
          if clen > 0usize && clen < cur_len {
            if clen > cand.len() { return -1i64 }
            let r: i32 = eval_candidate(
              cand, clen, true, c_used, c_lens, c_h1s, c_h2s,
              runs_box, cached_box, max_runs, cand_path, cand_path_len,
              cmd_arena, cmd_off, cmd_len, cmd_argc, use_stdin,
              has_exit_code, target_exit_code, has_match_out, out_needle, out_nlen,
              has_match_err, err_needle, err_nlen, timeout_ms, last_rc_box, timed_out_box,
              oracle_kind
            )
            if r == -1i32 { return -1i64 }
            if r == -2i32 {
              budget_out = true
              break
            }
            if r == 1i32 {
              cur_len = b_push_slice(cur, 0usize, cand, 0usize, clen)
              n = if n > 2usize { n - 1usize } else { 2usize }
              start_c = if c < n { c } else { 0usize }
              skip_subsets = n > 2usize
              reduced = true
              changed_box[0usize] = 1u8
              break
            }
          }
          off = off + 1usize
        }
      }

      if !reduced && !budget_out {
        if n >= cur_len {
          if skip_subsets {
            skip_subsets = false
          } else {
            break
          }
        } else {
          let next_n: usize = n * 2usize
          n = if next_n > cur_len { cur_len } else { next_n }
          start_c = 0usize
          skip_subsets = false
        }
      }
    }

    let final_len: usize = b_push_slice(out_buf, 0usize, cur, 0usize, cur_len)
    return final_len as i64
  }
}

// ============================================================================
// Help & Built-in Self-Tests
// ============================================================================

fn print_help() {
  region r {
    let mut buf = alloc<u8>(2048usize) in r
    let mut p: usize = 0usize
    p = b_push_str(buf, p, "phase-shrink - Pure safe Phase delta-debugging input minimizer (ddmin)\n")
    p = b_push_str(buf, p, "Usage:\n")
    p = b_push_str(buf, p, "  phase-shrink <input> --out <min_out> [options] -- <cmd> [args...]\n")
    p = b_push_str(buf, p, "  phase-shrink --selftest\n")
    p = b_push_str(buf, p, "  phase-shrink --help | -h\n")
    p = b_push_str(buf, p, "Options:\n")
    p = b_push_str(buf, p, "  --out <path>            Write verified minimal reproducer atomically here\n")
    p = b_push_str(buf, p, "  --exit-code <N>         Require exact exit code N (default: any non-zero exit)\n")
    p = b_push_str(buf, p, "  --match-stderr <substr> Require substring in child stderr\n")
    p = b_push_str(buf, p, "  --match-stdout <substr> Require substring in child stdout\n")
    p = b_push_str(buf, p, "  --mode lines|bytes|auto Reduction mode (default: lines)\n")
    p = b_push_str(buf, p, "  --max-runs <K>          Max command invocations >= 1 (default: 10000)\n")
    p = b_push_str(buf, p, "  --timeout-ms <T>        Per-run timeout in ms (default: 10000)\n")
    p = b_push_str(buf, p, "  --stdin                 Feed candidate file on command stdin\n")
    p = b_push_str(buf, p, "  --no-color              Plain ASCII output (always enabled, 0 ESC bytes)\n")
    p = b_push_str(buf, p, "Argument substitution:\n")
    p = b_push_str(buf, p, "  Every {} in [args...] is replaced with the candidate temp file path.\n")
    p = b_push_str(buf, p, "  If no {} is present and --stdin is not set, candidate path is appended last.\n")
    let _rc: i32 = emit_out(buf, p)
  }
}

fn clear_cache(c_used: &mut [u8])
  requires c_used.len() == CACHE_SLOTS
{
  let mut i: usize = 0usize
  while i < CACHE_SLOTS {
    c_used[i] = 0u8
    i = i + 1usize
  }
}

fn run_selftest() -> i32 {
  region st {
    let mut dummy_u8 = alloc<u8>(8usize) in st
    let mut dummy_usize = alloc<usize>(2usize) in st
    let mut dummy_i32 = alloc<i32>(2usize) in st
    let mut dummy_to = alloc<u8>(2usize) in st
    let mut empty_flag = alloc<u8>(2usize) in st
    let mut changed_flag = alloc<u8>(2usize) in st
    let mut runs = alloc<usize>(2usize) in st
    let mut cached = alloc<usize>(2usize) in st
    let mut c_used = alloc<u8>(CACHE_SLOTS) in st
    let mut c_lens = alloc<usize>(CACHE_SLOTS) in st
    let mut c_h1s = alloc<u64>(CACHE_SLOTS) in st
    let mut c_h2s = alloc<u64>(CACHE_SLOTS) in st
    let mut passed: i32 = 0i32
    let mut failed: i32 = 0i32

    let mut input = alloc<u8>(65536usize) in st
    let mut output = alloc<u8>(65536usize) in st

    // Test 1: Single trigger line in 120 lines -> exactly 1 line "BUG_HERE\n"
    let mut p1: usize = 0usize
    let mut i1: usize = 0usize
    while i1 < 120usize {
      if i1 == 73usize {
        p1 = b_push_str(input, p1, "BUG_HERE\n")
      } else {
        p1 = b_push_str(input, p1, "noise line number ")
        p1 = b_push_u64(input, p1, i1 as u64)
        p1 = b_push(input, p1, 10u8)
      }
      i1 = i1 + 1usize
    }
    clear_cache(c_used)
    empty_flag[0usize] = 0u8
    changed_flag[0usize] = 0u8
    runs[0usize] = 0usize
    cached[0usize] = 0usize
    let r1: i64 = ddmin_lines(
      input, p1, output, empty_flag, c_used, c_lens, c_h1s, c_h2s,
      runs, cached, 10000usize, dummy_u8, 0usize,
      dummy_u8, dummy_usize, dummy_usize, 0usize, false,
      false, 0i32, false, dummy_u8, 0usize, false, dummy_u8, 0usize,
      1000i64, dummy_i32, dummy_to, 1i32, changed_flag
    )
    if r1 == 9i64 && b_eq_str(output, 0usize, 9usize, "BUG_HERE\n") {
      passed = passed + 1i32
    } else {
      failed = failed + 1i32
    }

    // Test 2: Two interacting trigger lines in 1,000 lines -> exactly 2 lines
    let mut p2: usize = 0usize
    let mut i2: usize = 0usize
    while i2 < 1000usize {
      if i2 == 137usize {
        p2 = b_push_str(input, p2, "ALPHA_KEY\n")
      } else if i2 == 842usize {
        p2 = b_push_str(input, p2, "OMEGA_KEY\n")
      } else {
        p2 = b_push_str(input, p2, "filler ")
        p2 = b_push_u64(input, p2, i2 as u64)
        p2 = b_push(input, p2, 10u8)
      }
      i2 = i2 + 1usize
    }
    clear_cache(c_used)
    empty_flag[0usize] = 0u8
    changed_flag[0usize] = 0u8
    runs[0usize] = 0usize
    cached[0usize] = 0usize
    let r2: i64 = ddmin_lines(
      input, p2, output, empty_flag, c_used, c_lens, c_h1s, c_h2s,
      runs, cached, 10000usize, dummy_u8, 0usize,
      dummy_u8, dummy_usize, dummy_usize, 0usize, false,
      false, 0i32, false, dummy_u8, 0usize, false, dummy_u8, 0usize,
      1000i64, dummy_i32, dummy_to, 2i32, changed_flag
    )
    if r2 == 20i64 && b_eq_str(output, 0usize, 20usize, "ALPHA_KEY\nOMEGA_KEY\n") {
      passed = passed + 1i32
    } else {
      failed = failed + 1i32
    }

    // Test 3: Three interacting trigger lines in 60 lines -> exactly 3 lines
    let mut p3: usize = 0usize
    let mut i3: usize = 0usize
    while i3 < 60usize {
      if i3 == 0usize {
        p3 = b_push_str(input, p3, "T1:\n")
      } else if i3 == 29usize {
        p3 = b_push_str(input, p3, "T2:\n")
      } else if i3 == 59usize {
        p3 = b_push_str(input, p3, "T3:\n")
      } else {
        p3 = b_push_str(input, p3, "x\n")
      }
      i3 = i3 + 1usize
    }
    clear_cache(c_used)
    empty_flag[0usize] = 0u8
    changed_flag[0usize] = 0u8
    runs[0usize] = 0usize
    cached[0usize] = 0usize
    let r3: i64 = ddmin_lines(
      input, p3, output, empty_flag, c_used, c_lens, c_h1s, c_h2s,
      runs, cached, 10000usize, dummy_u8, 0usize,
      dummy_u8, dummy_usize, dummy_usize, 0usize, false,
      false, 0i32, false, dummy_u8, 0usize, false, dummy_u8, 0usize,
      1000i64, dummy_i32, dummy_to, 3i32, changed_flag
    )
    if r3 == 12i64 && b_eq_str(output, 0usize, 12usize, "T1:\nT2:\nT3:\n") {
      passed = passed + 1i32
    } else {
      failed = failed + 1i32
    }

    // Test 4: Empty input already fails -> 0 bytes in 1 run
    clear_cache(c_used)
    empty_flag[0usize] = 0u8
    changed_flag[0usize] = 0u8
    runs[0usize] = 0usize
    cached[0usize] = 0usize
    let r4: i64 = ddmin_lines(
      input, p1, output, empty_flag, c_used, c_lens, c_h1s, c_h2s,
      runs, cached, 10000usize, dummy_u8, 0usize,
      dummy_u8, dummy_usize, dummy_usize, 0usize, false,
      false, 0i32, false, dummy_u8, 0usize, false, dummy_u8, 0usize,
      1000i64, dummy_i32, dummy_to, 4i32, changed_flag
    )
    if r4 == 0i64 && runs[0usize] == 1usize {
      passed = passed + 1i32
    } else {
      failed = failed + 1i32
    }

    // Test 5: Byte-mode shrink with embedded NUL bytes -> exact 3 bytes "X\0Z"
    let mut p5: usize = 0usize
    let mut i5: usize = 0usize
    while i5 < 40usize {
      p5 = b_push(input, p5, 65u8)
      i5 = i5 + 1usize
    }
    p5 = b_push(input, p5, 88u8)
    p5 = b_push(input, p5, 0u8)
    p5 = b_push(input, p5, 90u8)
    let mut j5: usize = 0usize
    while j5 < 40usize {
      p5 = b_push(input, p5, 66u8)
      j5 = j5 + 1usize
    }
    clear_cache(c_used)
    empty_flag[0usize] = 0u8
    changed_flag[0usize] = 0u8
    runs[0usize] = 0usize
    cached[0usize] = 0usize
    let r5: i64 = ddmin_bytes(
      input, p5, output, empty_flag, c_used, c_lens, c_h1s, c_h2s,
      runs, cached, 10000usize, dummy_u8, 0usize,
      dummy_u8, dummy_usize, dummy_usize, 0usize, false,
      false, 0i32, false, dummy_u8, 0usize, false, dummy_u8, 0usize,
      1000i64, dummy_i32, dummy_to, 5i32, changed_flag
    )
    if r5 == 3i64 && output[0usize] == 88u8 && output[1usize] == 0u8 && output[2usize] == 90u8 {
      passed = passed + 1i32
    } else {
      failed = failed + 1i32
    }

    // Test 6: Auto mode (lines then bytes) without trailing newline -> exact "BOOM" (4 B)
    let mut p6: usize = 0usize
    p6 = b_push_str(input, p6, "pad line 1\n")
    p6 = b_push_str(input, p6, "prefix BOOM suffix")
    clear_cache(c_used)
    empty_flag[0usize] = 0u8
    changed_flag[0usize] = 0u8
    runs[0usize] = 0usize
    cached[0usize] = 0usize
    let r6l: i64 = ddmin_lines(
      input, p6, output, empty_flag, c_used, c_lens, c_h1s, c_h2s,
      runs, cached, 10000usize, dummy_u8, 0usize,
      dummy_u8, dummy_usize, dummy_usize, 0usize, false,
      false, 0i32, false, dummy_u8, 0usize, false, dummy_u8, 0usize,
      1000i64, dummy_i32, dummy_to, 6i32, changed_flag
    )
    let mut mid_buf = alloc<u8>(256usize) in st
    let mid_len: usize = if r6l > 0i64 { b_push_slice(mid_buf, 0usize, output, 0usize, r6l as usize) } else { 0usize }
    let r6b: i64 = ddmin_bytes(
      mid_buf, mid_len, output, empty_flag, c_used, c_lens, c_h1s, c_h2s,
      runs, cached, 10000usize, dummy_u8, 0usize,
      dummy_u8, dummy_usize, dummy_usize, 0usize, false,
      false, 0i32, false, dummy_u8, 0usize, false, dummy_u8, 0usize,
      1000i64, dummy_i32, dummy_to, 6i32, changed_flag
    )
    if r6b == 4i64 && b_eq_str(output, 0usize, 4usize, "BOOM") {
      passed = passed + 1i32
    } else {
      failed = failed + 1i32
    }

    // Test 7: max_runs cap strictly respected
    clear_cache(c_used)
    empty_flag[0usize] = 0u8
    changed_flag[0usize] = 0u8
    runs[0usize] = 0usize
    cached[0usize] = 0usize
    let r7: i64 = ddmin_lines(
      input, p2, output, empty_flag, c_used, c_lens, c_h1s, c_h2s,
      runs, cached, 5usize, dummy_u8, 0usize,
      dummy_u8, dummy_usize, dummy_usize, 0usize, false,
      false, 0i32, false, dummy_u8, 0usize, false, dummy_u8, 0usize,
      1000i64, dummy_i32, dummy_to, 2i32, changed_flag
    )
    if r7 >= 20i64 && runs[0usize] <= 5usize {
      passed = passed + 1i32
    } else {
      failed = failed + 1i32
    }

    // Test 8: Rolling streaming substring matcher across 1-byte chunk boundaries
    let mut needle = alloc<u8>(16usize) in st
    let nlen: usize = b_push_str(needle, 0usize, "PANIC!")
    let mut tail = alloc<u8>(16usize) in st
    let mut tlen = alloc<usize>(1usize) in st
    tlen[0usize] = 0usize
    let stream: str = "xxPA_PANIC!_yy"
    let mut one = alloc<u8>(1usize) in st
    let mut found_stream: bool = false
    let mut si: usize = 0usize
    while si < stream.len() {
      one[0usize] = str_byte(stream, si)
      if nlen <= needle.len() {
        if matcher_feed(one, 1usize, needle, nlen, tail, tlen) {
          found_stream = true
          break
        }
      }
      si = si + 1usize
    }
    if found_stream {
      passed = passed + 1i32
    } else {
      failed = failed + 1i32
    }

    // Test 9: build_exec_argv substitutes multiple {} and appends when absent
    let mut ca = alloc<u8>(128usize) in st
    let mut co = alloc<usize>(4usize) in st
    let mut cl = alloc<usize>(4usize) in st
    let mut cp: usize = 0usize
    co[0usize] = cp
    cl[0usize] = 3usize
    cp = b_push_str(ca, cp, "cmd")
    co[1usize] = cp
    cl[1usize] = 8usize
    cp = b_push_str(ca, cp, "-a={}:{}")
    let mut wb = alloc<u8>(256usize) in st
    let mut av = alloc<usize>(8usize) in st
    let mut fp = alloc<u8>(16usize) in st
    let fplen: usize = b_push_str(fp, 0usize, "x.ph")
    let ac9: i32 = build_exec_argv(ca, co, cl, 2usize, fp, fplen, false, wb, av)
    // "cmd\0-a=x.ph:x.ph\0" -> offset 4 length 12
    if ac9 == 2i32 && b_eq_str(wb, 4usize, 12usize, "-a=x.ph:x.ph") {
      passed = passed + 1i32
    } else {
      failed = failed + 1i32
    }

    let mut out = alloc<u8>(256usize) in st
    let mut op: usize = 0usize
    op = b_push_str(out, op, "phase-shrink selftest: ")
    op = b_push_u64(out, op, passed as u64)
    op = b_push(out, op, 47u8)
    op = b_push_u64(out, op, (passed + failed) as u64)
    op = b_push_str(out, op, " passed\n")
    let _rc: i32 = emit_out(out, op)
    return if failed == 0i32 { 0i32 } else { 1i32 }
  }
}

// ============================================================================
// Main CLI
// ============================================================================

fn main() -> i32 {
  let argc_i: i64 = cli_arg_count()
  if argc_i < 2i64 {
    emit_err_str("phase-shrink: missing arguments (try --help)\n")
    return 2i32
  }
  let argc: usize = argc_i as usize

  region r {
    let mut parsed_rc = alloc<i32>(1usize) in r
    let mut pv = alloc<u64>(1usize) in r
    let mut arg = alloc<u8>(MAX_ARG_BYTES) in r
    let mut in_path = alloc<u8>(MAX_PATH_BYTES) in r
    let mut out_path = alloc<u8>(MAX_PATH_BYTES) in r
    let mut out_needle = alloc<u8>(MAX_STR_BYTES) in r
    let mut err_needle = alloc<u8>(MAX_STR_BYTES) in r
    let mut cmd_arena = alloc<u8>(MAX_ARG_ARENA) in r
    let mut cmd_off = alloc<usize>(MAX_CMD_ARGS) in r
    let mut cmd_len = alloc<usize>(MAX_CMD_ARGS) in r

    let mut in_len: usize = 0usize
    let mut out_len: usize = 0usize
    let mut has_exit_code: bool = false
    let mut target_exit_code: i32 = 0i32
    let mut has_match_out: bool = false
    let mut out_nlen: usize = 0usize
    let mut has_match_err: bool = false
    let mut err_nlen: usize = 0usize
    let mut mode: i32 = MODE_LINES
    let mut max_runs: usize = MAX_RUNS_DEFAULT
    let mut timeout_ms: i64 = DEFAULT_TIMEOUT_MS
    let mut use_stdin: bool = false
    let mut cmd_start: i64 = -1i64

    let mut i: usize = 1usize
    while i < argc {
      let al_i: i64 = cli_arg_bytes(i as i64, arg)
      if al_i < 0i64 || al_i >= (MAX_ARG_BYTES as i64) {
        emit_err_str("phase-shrink: invalid or oversized argument\n")
        return 2i32
      }
      let al: usize = al_i as usize

      if b_eq_str(arg, 0usize, al, "--") {
        cmd_start = (i + 1usize) as i64
        break
      } else if b_eq_str(arg, 0usize, al, "--help") || b_eq_str(arg, 0usize, al, "-h") {
        print_help()
        return 0i32
      } else if b_eq_str(arg, 0usize, al, "--selftest") {
        if argc != 2usize {
          emit_err_str("phase-shrink: --selftest cannot be combined with other arguments\n")
          return 2i32
        }
        return run_selftest()
      } else if b_eq_str(arg, 0usize, al, "--no-color") {
        // Always plain ASCII, 0 ESC bytes.
      } else if b_eq_str(arg, 0usize, al, "--stdin") {
        use_stdin = true
      } else if b_eq_str(arg, 0usize, al, "--out") {
        i = i + 1usize
        if i >= argc {
          emit_err_str("phase-shrink: --out requires a path\n")
          return 2i32
        }
        let vl_i: i64 = cli_arg_bytes(i as i64, out_path)
        if vl_i <= 0i64 || vl_i >= (MAX_PATH_BYTES as i64) {
          emit_err_str("phase-shrink: invalid --out path\n")
          return 2i32
        }
        let vl_u: usize = vl_i as usize
        if vl_u > out_path.len() {
          emit_err_str("phase-shrink: invalid --out path\n")
          return 2i32
        }
        if b_has_nul(out_path, vl_u) {
          emit_err_str("phase-shrink: invalid --out path\n")
          return 2i32
        }
        out_len = vl_u
      } else if b_eq_str(arg, 0usize, al, "--exit-code") {
        i = i + 1usize
        if i >= argc {
          emit_err_str("phase-shrink: --exit-code requires an integer\n")
          return 2i32
        }
        let vl_i: i64 = cli_arg_bytes(i as i64, arg)
        if vl_i <= 0i64 || !parse_i32_strict(arg, vl_i as usize, parsed_rc) || parsed_rc[0usize] < 0i32 || parsed_rc[0usize] > 255i32 {
          emit_err_str("phase-shrink: --exit-code must be in range 0..255\n")
          return 2i32
        }
        has_exit_code = true
        target_exit_code = parsed_rc[0usize]
      } else if b_eq_str(arg, 0usize, al, "--match-stderr") {
        i = i + 1usize
        if i >= argc {
          emit_err_str("phase-shrink: --match-stderr requires a non-empty substring\n")
          return 2i32
        }
        let vl_i: i64 = cli_arg_bytes(i as i64, err_needle)
        if vl_i <= 0i64 || vl_i >= (MAX_STR_BYTES as i64) {
          emit_err_str("phase-shrink: invalid --match-stderr substring\n")
          return 2i32
        }
        let vl_u: usize = vl_i as usize
        if vl_u > err_needle.len() {
          emit_err_str("phase-shrink: invalid --match-stderr substring\n")
          return 2i32
        }
        if b_has_nul(err_needle, vl_u) {
          emit_err_str("phase-shrink: invalid --match-stderr substring\n")
          return 2i32
        }
        has_match_err = true
        err_nlen = vl_u
      } else if b_eq_str(arg, 0usize, al, "--match-stdout") {
        i = i + 1usize
        if i >= argc {
          emit_err_str("phase-shrink: --match-stdout requires a non-empty substring\n")
          return 2i32
        }
        let vl_i: i64 = cli_arg_bytes(i as i64, out_needle)
        if vl_i <= 0i64 || vl_i >= (MAX_STR_BYTES as i64) {
          emit_err_str("phase-shrink: invalid --match-stdout substring\n")
          return 2i32
        }
        let vl_u: usize = vl_i as usize
        if vl_u > out_needle.len() {
          emit_err_str("phase-shrink: invalid --match-stdout substring\n")
          return 2i32
        }
        if b_has_nul(out_needle, vl_u) {
          emit_err_str("phase-shrink: invalid --match-stdout substring\n")
          return 2i32
        }
        has_match_out = true
        out_nlen = vl_u
      } else if b_eq_str(arg, 0usize, al, "--mode") {
        i = i + 1usize
        if i >= argc {
          emit_err_str("phase-shrink: --mode requires lines, bytes, or auto\n")
          return 2i32
        }
        let vl_i: i64 = cli_arg_bytes(i as i64, arg)
        if vl_i <= 0i64 {
          emit_err_str("phase-shrink: invalid --mode value\n")
          return 2i32
        }
        let vl: usize = vl_i as usize
        if b_eq_str(arg, 0usize, vl, "lines") {
          mode = MODE_LINES
        } else if b_eq_str(arg, 0usize, vl, "bytes") {
          mode = MODE_BYTES
        } else if b_eq_str(arg, 0usize, vl, "auto") {
          mode = MODE_AUTO
        } else {
          err_msg("phase-shrink: unknown --mode: ", arg, vl, " (expected lines, bytes, or auto)\n")
          return 2i32
        }
      } else if b_eq_str(arg, 0usize, al, "--max-runs") {
        i = i + 1usize
        if i >= argc {
          emit_err_str("phase-shrink: --max-runs requires a positive integer\n")
          return 2i32
        }
        let vl_i: i64 = cli_arg_bytes(i as i64, arg)
        if vl_i <= 0i64 || !parse_u64_strict(arg, vl_i as usize, pv) || pv[0usize] == 0u64 || pv[0usize] > 1000000u64 {
          emit_err_str("phase-shrink: --max-runs must be an integer in 1..1000000\n")
          return 2i32
        }
        max_runs = pv[0usize] as usize
      } else if b_eq_str(arg, 0usize, al, "--timeout-ms") {
        i = i + 1usize
        if i >= argc {
          emit_err_str("phase-shrink: --timeout-ms requires a positive integer\n")
          return 2i32
        }
        let vl_i: i64 = cli_arg_bytes(i as i64, arg)
        if vl_i <= 0i64 || !parse_u64_strict(arg, vl_i as usize, pv) || pv[0usize] == 0u64 || pv[0usize] > (MAX_TIMEOUT_MS as u64) {
          emit_err_str("phase-shrink: --timeout-ms must be an integer in 1..600000\n")
          return 2i32
        }
        timeout_ms = pv[0usize] as i64
      } else if al > 0usize && arg[0usize] == 45u8 {
        err_msg("phase-shrink: unknown flag: ", arg, al, "\n")
        return 2i32
      } else {
        if in_len != 0usize {
          emit_err_str("phase-shrink: multiple input files specified\n")
          return 2i32
        }
        if al == 0usize || al >= MAX_PATH_BYTES || al > arg.len() {
          emit_err_str("phase-shrink: invalid input path\n")
          return 2i32
        }
        if b_has_nul(arg, al) {
          emit_err_str("phase-shrink: invalid input path\n")
          return 2i32
        }
        in_len = b_push_slice(in_path, 0usize, arg, 0usize, al)
      }
      i = i + 1usize
    }

    if in_len == 0usize {
      emit_err_str("phase-shrink: missing input file\n")
      return 2i32
    }
    if out_len == 0usize {
      emit_err_str("phase-shrink: missing --out <min_out>\n")
      return 2i32
    }
    if cmd_start < 0i64 || (cmd_start as usize) >= argc {
      emit_err_str("phase-shrink: missing -- <cmd> [args...]\n")
      return 2i32
    }

    let mut cmd_argc: usize = 0usize
    let mut cmd_pos: usize = 0usize
    let mut ci: usize = cmd_start as usize
    while ci < argc {
      if cmd_argc >= MAX_CMD_ARGS {
        emit_err_str("phase-shrink: too many command arguments (max 64)\n")
        return 2i32
      }
      let cl_i: i64 = cli_arg_bytes(ci as i64, arg)
      if cl_i < 0i64 || cl_i >= (MAX_ARG_BYTES as i64) {
        emit_err_str("phase-shrink: invalid or oversized command argument\n")
        return 2i32
      }
      let cl: usize = cl_i as usize
      if cl > arg.len() {
        emit_err_str("phase-shrink: invalid or oversized command argument\n")
        return 2i32
      }
      if b_has_nul(arg, cl) {
        emit_err_str("phase-shrink: NUL byte in command argument\n")
        return 2i32
      }
      if cmd_pos + cl + 1usize > MAX_ARG_ARENA {
        emit_err_str("phase-shrink: command arguments exceed 128 KiB limit\n")
        return 2i32
      }
      cmd_off[cmd_argc] = cmd_pos
      cmd_len[cmd_argc] = cl
      cmd_pos = b_push_slice(cmd_arena, cmd_pos, arg, 0usize, cl)
      cmd_arena[cmd_pos] = 0u8
      cmd_pos = cmd_pos + 1usize
      cmd_argc = cmd_argc + 1usize
      ci = ci + 1usize
    }
    if cmd_len[0usize] == 0usize {
      emit_err_str("phase-shrink: empty command after --\n")
      return 2i32
    }
    let cmd0_len: usize = cmd_len[0usize]
    if cmd0_len <= cmd_arena.len() {
      if b_contains_byte(cmd_arena, cmd0_len, 47u8) {
        let mut cmd0 = alloc<u8>(cmd0_len + 1usize) in r
        if access_path(&cmd_arena[0usize..cmd0_len], X_OK) != 0i32 {
          err_msg("phase-shrink: command not found or not executable: ", cmd_arena, cmd0_len, "\n")
          return 2i32
        }
      }
    }

    // Load original input into memory (fail closed on missing or > 8 MiB).
    let mut orig_buf = alloc<u8>(MAX_INPUT_BYTES) in r
    let orig_len_i: i64 = read_file_exact(in_path, in_len, orig_buf)
    if orig_len_i == -2i64 {
      emit_err_str("phase-shrink: input exceeds 8 MiB cap\n")
      return 2i32
    }
    if orig_len_i < 0i64 {
      err_msg("phase-shrink: cannot read input file: ", in_path, in_len, "\n")
      return 2i32
    }
    let orig_len: usize = orig_len_i as usize
    if orig_len > orig_buf.len() {
      emit_err_str("phase-shrink: input exceeds 8 MiB cap\n")
      return 2i32
    }

    let pid: i32 = proc_pid()
    let mut cand_path = alloc<u8>(MAX_PATH_BYTES) in r
    let mut tmp_path = alloc<u8>(MAX_PATH_BYTES) in r
    let cand_path_len: usize = build_sibling_path(out_path, out_len, in_path, in_len, ".phase-shrink-cand.", pid, cand_path)
    let tmp_path_len: usize = build_sibling_path(out_path, out_len, in_path, in_len, ".phase-shrink-tmp.", pid, tmp_path)
    if cand_path_len == 0usize || tmp_path_len == 0usize {
      emit_err_str("phase-shrink: output path too long for temp files\n")
      return 2i32
    }

    let t0_ns: u64 = phase_now_ns()

    // Verify original input actually reproduces the target failure predicate.
    if !write_file_all(cand_path, cand_path_len, orig_buf, orig_len) {
      unlink_slice(cand_path, cand_path_len)
      err_msg("phase-shrink: cannot write candidate temp file in output directory: ", out_path, out_len, "\n")
      return 2i32
    }
    let mut last_rc_box = alloc<i32>(1usize) in r
    let mut timed_out_box = alloc<u8>(1usize) in r
    last_rc_box[0usize] = 0i32
    timed_out_box[0usize] = 0u8
    let init_res: i32 = run_predicate_cmd(
      cmd_arena, cmd_off, cmd_len, cmd_argc,
      cand_path, cand_path_len, use_stdin,
      has_exit_code, target_exit_code,
      has_match_out, out_needle, out_nlen,
      has_match_err, err_needle, err_nlen,
      timeout_ms, last_rc_box, timed_out_box
    )
    if init_res < 0i32 {
      unlink_slice(cand_path, cand_path_len)
      emit_err_str("phase-shrink: failed to execute target command\n")
      return 2i32
    }
    if init_res == 0i32 {
      unlink_slice(cand_path, cand_path_len)
      if timed_out_box[0usize] != 0u8 {
        emit_err_str("phase-shrink: original input timed out and did not match failure predicate\n")
      } else {
        let mut msg = alloc<u8>(256usize) in r
        let mut mp: usize = b_push_str(msg, 0usize, "phase-shrink: original input did not reproduce target failure (exit=")
        mp = b_push_i64(msg, mp, last_rc_box[0usize] as i64)
        mp = b_push_str(msg, mp, ")\n")
        let _w: i64 = write_stderr_bytes(&msg[0usize..mp])
      }
      return 2i32
    }

    let mut runs_box = alloc<usize>(1usize) in r
    let mut cached_box = alloc<usize>(1usize) in r
    let mut empty_flag = alloc<u8>(1usize) in r
    let mut changed_flag = alloc<u8>(1usize) in r
    runs_box[0usize] = 1usize
    cached_box[0usize] = 0usize
    empty_flag[0usize] = 0u8
    changed_flag[0usize] = 0u8

    let mut c_used = alloc<u8>(CACHE_SLOTS) in r
    let mut c_lens = alloc<usize>(CACHE_SLOTS) in r
    let mut c_h1s = alloc<u64>(CACHE_SLOTS) in r
    let mut c_h2s = alloc<u64>(CACHE_SLOTS) in r
    clear_cache(c_used)

    let mut best_buf = alloc<u8>(orig_len + 1usize) in r
    let mut best_len: usize = b_push_slice(best_buf, 0usize, orig_buf, 0usize, orig_len)
    let mut next_buf = alloc<u8>(orig_len + 1usize) in r

    if mode == MODE_LINES || mode == MODE_AUTO {
      let lr: i64 = ddmin_lines(
        best_buf, best_len, next_buf, empty_flag, c_used, c_lens, c_h1s, c_h2s,
        runs_box, cached_box, max_runs, cand_path, cand_path_len,
        cmd_arena, cmd_off, cmd_len, cmd_argc, use_stdin,
        has_exit_code, target_exit_code, has_match_out, out_needle, out_nlen,
        has_match_err, err_needle, err_nlen, timeout_ms, last_rc_box, timed_out_box,
        0i32, changed_flag
      )
      if lr < 0i64 {
        unlink_slice(cand_path, cand_path_len)
        emit_err_str("phase-shrink: internal error during line minimization\n")
        return 2i32
      }
      best_len = b_push_slice(best_buf, 0usize, next_buf, 0usize, lr as usize)
    }

    if (mode == MODE_BYTES || mode == MODE_AUTO) && best_len > 0usize && runs_box[0usize] < max_runs {
      let br: i64 = ddmin_bytes(
        best_buf, best_len, next_buf, empty_flag, c_used, c_lens, c_h1s, c_h2s,
        runs_box, cached_box, max_runs, cand_path, cand_path_len,
        cmd_arena, cmd_off, cmd_len, cmd_argc, use_stdin,
        has_exit_code, target_exit_code, has_match_out, out_needle, out_nlen,
        has_match_err, err_needle, err_nlen, timeout_ms, last_rc_box, timed_out_box,
        0i32, changed_flag
      )
      if br < 0i64 {
        unlink_slice(cand_path, cand_path_len)
        emit_err_str("phase-shrink: internal error during byte minimization\n")
        return 2i32
      }
      best_len = b_push_slice(best_buf, 0usize, next_buf, 0usize, br as usize)
    }

    // Write minimal reproducer to sibling temp file, read back & compare byte-for-byte.
    if best_len > best_buf.len() {
      unlink_slice(cand_path, cand_path_len)
      emit_err_str("phase-shrink: internal output length error\n")
      return 2i32
    }
    if !write_file_all(tmp_path, tmp_path_len, best_buf, best_len) {
      unlink_slice(cand_path, cand_path_len)
      unlink_slice(tmp_path, tmp_path_len)
      err_msg("phase-shrink: failed to write output temp file for: ", out_path, out_len, "\n")
      return 2i32
    }
    if !verify_file_bytes(tmp_path, tmp_path_len, best_buf, best_len) {
      unlink_slice(cand_path, cand_path_len)
      unlink_slice(tmp_path, tmp_path_len)
      emit_err_str("phase-shrink: output read-back verification failed\n")
      return 2i32
    }

    // Re-verify the exact final temp file reproduces the predicate when budget allows
    // (note: if max_runs was reached, best_buf was already verified on cand_path).
    let mut final_reverified: bool = false
    if changed_flag[0usize] != 0u8 && runs_box[0usize] < max_runs {
      runs_box[0usize] = runs_box[0usize] + 1usize
      let vr: i32 = run_predicate_cmd(
        cmd_arena, cmd_off, cmd_len, cmd_argc,
        tmp_path, tmp_path_len, use_stdin,
        has_exit_code, target_exit_code,
        has_match_out, out_needle, out_nlen,
        has_match_err, err_needle, err_nlen,
        timeout_ms, last_rc_box, timed_out_box
      )
      if vr != 1i32 {
        unlink_slice(cand_path, cand_path_len)
        unlink_slice(tmp_path, tmp_path_len)
        emit_err_str("phase-shrink: final minimal output failed re-verification (non-deterministic test?)\n")
        return 2i32
      }
      final_reverified = true
    } else if changed_flag[0usize] == 0u8 {
      final_reverified = true
    }

    // Clean up candidate file and atomically rename verified temp file to --out.
    unlink_slice(cand_path, cand_path_len)
    if !rename_slices(tmp_path, tmp_path_len, out_path, out_len) {
      unlink_slice(tmp_path, tmp_path_len)
      err_msg("phase-shrink: failed to atomically rename output to: ", out_path, out_len, "\n")
      return 2i32
    }

    let t1_ns: u64 = phase_now_ns()
    let elapsed_ms: u64 = if t1_ns >= t0_ns { (t1_ns - t0_ns) / 1000000u64 } else { 0u64 }
    let orig_lines: usize = count_lines(orig_buf, orig_len)
    let min_lines: usize = count_lines(best_buf, best_len)
    let saved_bytes: u64 = if orig_len >= best_len { (orig_len - best_len) as u64 } else { 0u64 }

    let mut stats = alloc<u8>(4608usize) in r
    let mut sp: usize = 0usize
    sp = b_push_str(stats, sp, "phase-shrink: ")
    sp = b_push_u64(stats, sp, orig_len as u64)
    sp = b_push_str(stats, sp, " B (")
    sp = b_push_u64(stats, sp, orig_lines as u64)
    sp = b_push_str(stats, sp, " lines) -> ")
    sp = b_push_u64(stats, sp, best_len as u64)
    sp = b_push_str(stats, sp, " B (")
    sp = b_push_u64(stats, sp, min_lines as u64)
    sp = b_push_str(stats, sp, " lines) [")
    sp = b_push_pct1(stats, sp, saved_bytes, orig_len as u64)
    sp = b_push_str(stats, sp, "% smaller] runs=")
    sp = b_push_u64(stats, sp, runs_box[0usize] as u64)
    sp = b_push_str(stats, sp, " cached=")
    sp = b_push_u64(stats, sp, cached_box[0usize] as u64)
    sp = b_push_str(stats, sp, " elapsed_ms=")
    sp = b_push_u64(stats, sp, elapsed_ms)
    sp = b_push_str(stats, sp, if final_reverified { " verified=yes out=" } else { " verified=budget out=" })
    sp = b_push_slice(stats, sp, out_path, 0usize, out_len)
    sp = b_push(stats, sp, 10u8)
    return emit_out(stats, sp)
  }
}
