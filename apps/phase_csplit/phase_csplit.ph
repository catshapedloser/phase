// phase_csplit: Pure safe Phase streaming replacement for Apple BSD /usr/bin/csplit.
// Features:
//   - Apple /usr/bin/csplit parity under LC_ALL=C:
//       csplit [-ks] [-f prefix] [-n number] file args ...
//       -k (keep created output files on error; partial file kept on EOF error),
//       -s (suppress byte count output to stdout),
//       -f prefix (default "xx", attached or separate, empty allowed),
//       -n number (default 2, range 1..=18, leading zeros allowed, attached or separate),
//       -- end-of-options, - stdin sentinel, --help,
//       0 or more pattern args (no args dumps entire input into first file),
//       /regexp/[offset] (split before match + signed/unsigned line offset),
//       %regexp%[offset] (skip without creating output file),
//       line_no (1-based line number split),
//       {count} (repeat preceding pattern count additional times; {0} valid),
//       max-files cap at 10^n files (last file receives remaining input, matching Apple),
//       on error without -k unlinks all previously created output files cleanly.
//   - Full POSIX BRE engine (pure safe Phase):
//       SWAR literal fast path (optional ^ / $ anchors),
//       O(M*N) linear-time boolean Thompson NFA / PikeVM (zero exponential backtracking),
//       bounded iterative backreference matcher for \1..\9,
//       bracket expressions [...], negation, leading/trailing ] and -, all 12 POSIX classes,
//       \{m\}, \{m,\}, \{m,n\} intervals, \(...\) groups, proper BRE ^ / $ / * rules.
//   - Zero-copy streaming fast paths: 64 KiB input/output buffers + 64-bit SWAR newline scan
//     (load_le64 + ctz64), batched contiguous span writes for line_no and /re/,
//     in-place matching inside in_buf, dynamic pushback/line buffer (up to 64 MiB cap).
//   - Binary NUL-safe (0x00 preserved verbatim) and no LINE_MAX=2048 truncation.
//   - fail-closed (rc=1, NO_COLOR=1 plain-ASCII stderr) on invalid flags, missing
//     option args, bad -n, missing file, directory, bad pattern/regex/offset/line_no/repeat,
//     out-of-range/backwards line numbers, no-match, and I/O or cap errors.
//   - Pure ASCII LF, 0 unsafe, 0 system()/popen()/fork/exec, 1 minimal 6-fn extern "C"
//     POSIX I/O block (open/creat/read/write/close/unlink), 0 unproven phasec verify
//     contracts, libSystem.B.dylib only.

use std::fs::{open_ro, creat_file, read_fd_range, write_fd_range, close_fd, unlink_path}

// ---------- Low-level buffer, stderr & POSIX I/O helpers ----------

fn ph_load_le64(buf: &[u8], off: usize) -> u64 {
  if off + 8usize > buf.len { return 0u64 }
  (buf[off] as u64) | ((buf[off + 1usize] as u64) << 8u64) | ((buf[off + 2usize] as u64) << 16u64) | ((buf[off + 3usize] as u64) << 24u64) | ((buf[off + 4usize] as u64) << 32u64) | ((buf[off + 5usize] as u64) << 40u64) | ((buf[off + 6usize] as u64) << 48u64) | ((buf[off + 7usize] as u64) << 56u64)
}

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

fn b_push_sanitized(out: &mut [u8], pos: usize, src: &[u8], off: usize, n: usize) -> usize
  requires off <= src.len()
  requires n <= src.len() - off
{
  let mut p: usize = pos
  let mut si: usize = off
  let send: usize = off + n
  if send <= src.len() {
    while si < send {
      if p < out.len() {
        let ch: u8 = src[si]
        if ch >= 32u8 && ch <= 126u8 {
          out[p] = ch
        } else {
          out[p] = '?' as u8
        }
        p = p + 1usize
      } else {
        break
      }
      si = si + 1usize
    }
  }
  return p
}

fn b_push_u64(out: &mut [u8], pos: usize, v: u64) -> usize {
  let mut tmp: [u8; 24] = [0u8; 24]
  let mut n: usize = 0usize
  let mut x: u64 = v
  if x == 0u64 {
    return b_push(out, pos, '0' as u8)
  }
  while x > 0u64 && n < 24usize {
    tmp[n] = ('0' as u8) + ((x % 10u64) as u8)
    x = x / 10u64
    n = n + 1usize
  }
  let mut p: usize = pos
  while n > 0usize {
    n = n - 1usize
    p = b_push(out, p, tmp[n])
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

fn shift_left(buf: &mut [u8], src_off: usize, n: usize)
  requires src_off <= buf.len()
  requires n <= buf.len() - src_off
{
  let send: usize = src_off + n
  if n <= buf.len() && send <= buf.len() {
    let mut di: usize = 0usize
    let mut si: usize = src_off
    while di < n && si < send {
      buf[di] = buf[si]
      di = di + 1usize
      si = si + 1usize
    }
  }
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

fn write_errbuf(errbuf: &[u8], p: usize) {
  if p > 0usize && p <= errbuf.len() {
    let _ok: bool = write_all_fd(2i32, errbuf, 0usize, p)
  }
}

fn emit_err_str(errbuf: &mut [u8], msg: str) {
  let p: usize = b_push_str(errbuf, 0usize, msg)
  write_errbuf(errbuf, p)
}

fn emit_err_arg(errbuf: &mut [u8], arg: &[u8], off: usize, len: usize, msg: str) {
  let mut p: usize = 0usize
  p = b_push_str(errbuf, p, "csplit: ")
  if off <= arg.len() && len <= arg.len() - off {
    p = b_push_sanitized(errbuf, p, arg, off, len)
  }
  p = b_push_str(errbuf, p, ": ")
  p = b_push_str(errbuf, p, msg)
  p = b_push(errbuf, p, '\n' as u8)
  write_errbuf(errbuf, p)
}

fn emit_usage(errbuf: &mut [u8]) {
  emit_err_str(errbuf, "usage: csplit [-ks] [-f prefix] [-n number] file args ...\n")
}

fn emit_illegal_opt(errbuf: &mut [u8], bad: u8) {
  let mut p: usize = 0usize
  p = b_push_str(errbuf, p, "csplit: illegal option -- ")
  if bad >= 32u8 && bad <= 126u8 {
    p = b_push(errbuf, p, bad)
  } else {
    p = b_push(errbuf, p, '?' as u8)
  }
  p = b_push_str(errbuf, p, "\nusage: csplit [-ks] [-f prefix] [-n number] file args ...\n")
  write_errbuf(errbuf, p)
}

fn emit_missing_opt_arg(errbuf: &mut [u8], opt: u8) {
  let mut p: usize = 0usize
  p = b_push_str(errbuf, p, "csplit: option requires an argument -- ")
  p = b_push(errbuf, p, opt)
  p = b_push_str(errbuf, p, "\nusage: csplit [-ks] [-f prefix] [-n number] file args ...\n")
  write_errbuf(errbuf, p)
}

fn emit_help_stdout(buf: &mut [u8]) -> bool {
  let mut p: usize = 0usize
  p = b_push_str(buf, p, "usage: csplit [-ks] [-f prefix] [-n number] file args ...\n")
  p = b_push_str(buf, p, "\nSplit file into pieces based on context (LC_ALL=C).\n")
  p = b_push_str(buf, p, "\nOptions:\n")
  p = b_push_str(buf, p, "  -f prefix  create file names beginning with prefix (default xx)\n")
  p = b_push_str(buf, p, "  -k         keep previously created files on error\n")
  p = b_push_str(buf, p, "  -n number  use number of decimal digits after prefix (default 2, max 18)\n")
  p = b_push_str(buf, p, "  -s         suppress writing output file sizes to stdout\n")
  p = b_push_str(buf, p, "  --         end of options\n")
  p = b_push_str(buf, p, "  --help     print this help and exit\n")
  p = b_push_str(buf, p, "\nPatterns:\n")
  p = b_push_str(buf, p, "  /re/[off]  create file up to next line matching BRE (+ offset)\n")
  p = b_push_str(buf, p, "  %re%[off]  same as /re/[off] but do not create a file\n")
  p = b_push_str(buf, p, "  line_no    create file up to (not including) 1-based line_no\n")
  p = b_push_str(buf, p, "  {count}    repeat previous pattern count additional times\n")
  if p <= buf.len() {
    return write_all_fd(1i32, buf, 0usize, p)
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
    if path_len >= cpath.len() {
      return -1i32
    }
    let mut i: usize = 0usize
    while i < path_len {
      let b: u8 = path[i]
      if b == 0u8 {
        return -1i32
      }
      cpath[i] = b
      i = i + 1usize
    }
    cpath[path_len] = 0u8
    return open_ro(&cpath[0usize..path_len])
  }
}

fn build_out_path(path_buf: &mut [u8], prefix: &[u8], prefix_len: usize, digits: usize, file_num: u64) -> usize
  requires prefix_len <= prefix.len()
{
  if prefix_len + digits >= path_buf.len() {
    return 0usize
  }
  let mut i: usize = 0usize
  while i < prefix_len {
    let b: u8 = prefix[i]
    if b == 0u8 {
      return 0usize
    }
    if i < path_buf.len() {
      path_buf[i] = b
    }
    i = i + 1usize
  }
  let mut v: u64 = file_num
  let mut d: usize = digits
  while d > 0usize {
    d = d - 1usize
    let idx: usize = prefix_len + d
    if idx < path_buf.len() {
      path_buf[idx] = ('0' as u8) + ((v % 10u64) as u8)
    }
    v = v / 10u64
  }
  if v != 0u64 {
    return 0usize
  }
  let total: usize = prefix_len + digits
  if total < path_buf.len() {
    path_buf[total] = 0u8
    return total
  }
  return 0usize
}

fn open_output_file(path_buf: &mut [u8], prefix: &[u8], prefix_len: usize, digits: usize, file_num: u64) -> i32
  requires prefix_len <= prefix.len()
{
  let plen: usize = build_out_path(path_buf, prefix, prefix_len, digits, file_num)
  if plen == 0usize || plen >= path_buf.len() {
    return -1i32
  }
  if 0usize < path_buf.len() {
    return creat_file(&path_buf[0usize..plen], 438i32)
  }
  return -1i32
}

fn unlink_created_files(path_buf: &mut [u8], prefix: &[u8], prefix_len: usize, digits: usize, count: u64)
  requires prefix_len <= prefix.len()
{
  let mut idx: u64 = 0u64
  while idx < count {
    let plen: usize = build_out_path(path_buf, prefix, prefix_len, digits, idx)
    if plen > 0usize && plen < path_buf.len() {
      let _rc: i32 = unlink_path(&path_buf[0usize..plen])
    }
    idx = idx + 1u64
  }
}

fn pow10_minus_1(digits: usize) -> u64 {
  let mut m: u64 = 1u64
  let mut i: usize = 0usize
  while i < digits {
    m = m * 10u64
    i = i + 1usize
  }
  return m - 1u64
}

// ---------- Branchless 64-bit SWAR scanners ----------

#inline
fn swar_byte_mask(w: u64, b: u8) -> u64 {
  let pat: u64 = wrapping_mul(b as u64, 0x0101010101010101u64)
  let x: u64 = w ^ pat
  let lo: u64 = (x & 0x7F7F7F7F7F7F7F7Fu64) + 0x7F7F7F7F7F7F7F7Fu64
  return ((lo | x | 0x7F7F7F7F7F7F7F7Fu64) ^ 0xFFFFFFFFFFFFFFFFu64) & 0x8080808080808080u64
}

#inline
fn swar_nl_mask(w: u64) -> u64 {
  let x: u64 = w ^ 0x0A0A0A0A0A0A0A0Au64
  let lo: u64 = (x & 0x7F7F7F7F7F7F7F7Fu64) + 0x7F7F7F7F7F7F7F7Fu64
  return ((lo | x | 0x7F7F7F7F7F7F7F7Fu64) ^ 0xFFFFFFFFFFFFFFFFu64) & 0x8080808080808080u64
}

fn find_nl_swar(buf: &[u8], start: usize, end: usize) -> usize
  requires start <= end
  requires end <= buf.len()
{
  let mut i: usize = start
  while i + 8usize <= end {
    let m: u64 = swar_nl_mask(ph_load_le64(buf, i))
    if m != 0u64 {
      let off: usize = ((ctz64(m) as usize) >> 3usize) & 7usize
      if i + off < end {
        return i + off
      }
      return end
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

fn find_byte_swar(buf: &[u8], start: usize, end: usize, target: u8) -> usize
  requires start <= end
  requires end <= buf.len()
{
  let mut i: usize = start
  while i + 8usize <= end {
    let m: u64 = swar_byte_mask(ph_load_le64(buf, i), target)
    if m != 0u64 {
      let off: usize = ((ctz64(m) as usize) >> 3usize) & 7usize
      if i + off < end {
        return i + off
      }
      return end
    }
    i = i + 8usize
  }
  while i < end {
    if buf[i] == target {
      return i
    }
    i = i + 1usize
  }
  return end
}

fn match_literal(
  line: &[u8],
  off: usize,
  len: usize,
  lit: &[u8],
  lit_len: usize,
  bol: bool,
  eol: bool
) -> bool
  requires off <= line.len()
  requires len <= line.len() - off
  requires lit_len <= lit.len()
{
  if lit_len > len {
    return false
  }
  let end: usize = off + len
  if bol && eol {
    if lit_len != len {
      return false
    }
    let mut k: usize = 0usize
    while k < lit_len {
      let li: usize = off + k
      if li < line.len() {
        if k < lit.len() {
          if line[li] != lit[k] {
            return false
          }
        }
      }
      k = k + 1usize
    }
    return true
  }
  if bol {
    let mut k: usize = 0usize
    while k < lit_len {
      let li: usize = off + k
      if li < line.len() {
        if k < lit.len() {
          if line[li] != lit[k] {
            return false
          }
        }
      }
      k = k + 1usize
    }
    return true
  }
  if eol {
    let start: usize = end - lit_len
    let mut k: usize = 0usize
    while k < lit_len {
      let li: usize = start + k
      if li < line.len() {
        if k < lit.len() {
          if line[li] != lit[k] {
            return false
          }
        }
      }
      k = k + 1usize
    }
    return true
  }
  if lit_len == 0usize {
    return true
  }
  let mut first: u8 = 0u8
  if 0usize < lit.len() {
    first = lit[0usize]
  } else {
    return false
  }
  let limit: usize = end - lit_len + 1usize
  let mut pos: usize = off
  while pos < limit {
    let mut hit: usize = limit
    if pos <= limit && limit <= line.len() {
      hit = find_byte_swar(line, pos, limit, first)
    }
    if hit >= limit {
      return false
    }
    if lit_len == 1usize {
      return true
    }
    let mut k: usize = 1usize
    let mut ok: bool = true
    while k < lit_len {
      let hk: usize = hit + k
      if hk >= end || hk >= line.len() || k >= lit.len() {
        ok = false
        break
      }
      if line[hk] != lit[k] {
        ok = false
        break
      }
      k = k + 1usize
    }
    if ok {
      return true
    }
    pos = hit + 1usize
  }
  return false
}

// ---------- Output writer (64 KiB buffered) ----------

fn out_flush(fd: i32, out_buf: &[u8], out_len: &mut [usize]) -> bool
  requires out_len.len() >= 1usize
{
  let n: usize = out_len[0usize]
  if n == 0usize {
    return true
  }
  out_len[0usize] = 0usize
  if n <= out_buf.len() {
    return write_all_fd(fd, out_buf, 0usize, n)
  }
  return false
}

fn out_write_bytes(
  fd: i32,
  skip: bool,
  out_buf: &mut [u8],
  out_len: &mut [usize],
  bytes_written: &mut [u64],
  src: &[u8],
  off: usize,
  len: usize
) -> bool
  requires off <= src.len()
  requires len <= src.len() - off
  requires out_len.len() >= 1usize
  requires bytes_written.len() >= 1usize
{
  if len == 0usize {
    return true
  }
  if skip {
    return true
  }
  bytes_written[0usize] = bytes_written[0usize] + (len as u64)
  let cap: usize = out_buf.len()
  if cap == 0usize {
    return false
  }
  let mut cur_off: usize = off
  let mut rem: usize = len
  if out_len[0usize] == 0usize && rem >= cap {
    return write_all_fd(fd, src, cur_off, rem)
  }
  while rem > 0usize {
    let used: usize = out_len[0usize]
    if used >= cap {
      if !out_flush(fd, out_buf, out_len) {
        return false
      }
      continue
    }
    let cap_avail: usize = cap - used
    let take: usize = if rem < cap_avail { rem } else { cap_avail }
    if cur_off <= src.len() && take <= src.len() - cur_off && used <= out_buf.len() && take <= out_buf.len() - used {
      copy_slice(out_buf, used, src, cur_off, take)
      out_len[0usize] = used + take
      cur_off = cur_off + take
      rem = rem - take
    } else {
      return false
    }
    if out_len[0usize] == cap {
      if !out_flush(fd, out_buf, out_len) {
        return false
      }
    }
  }
  return true
}

fn emit_count_stdout(suppress: bool, count: u64) -> bool {
  if suppress {
    return true
  }
  let mut tmp: [u8; 32] = [0u8; 32]
  let mut p: usize = b_push_u64(&mut tmp, 0usize, count)
  p = b_push(&mut tmp, p, '\n' as u8)
  if p <= tmp.len() {
    return write_all_fd(1i32, &tmp, 0usize, p)
  }
  return false
}

// ---------- Character Class Bitmaps (256-bit per class) ----------

#inline
fn class_set_bit(cbits: &mut [u64], cid: usize, b: u8) {
  let w: usize = cid * 4usize + ((b as usize) >> 6usize)
  if w < cbits.len() {
    cbits[w] = cbits[w] | (1u64 << ((b & 63u8) as u64))
  }
}

#inline
fn class_has_bit(cbits: &[u64], cid: usize, b: u8) -> bool {
  let w: usize = cid * 4usize + ((b as usize) >> 6usize)
  if w < cbits.len() {
    return (cbits[w] & (1u64 << ((b & 63u8) as u64))) != 0u64
  }
  return false
}

fn class_clear(cbits: &mut [u64], cid: usize) {
  let base: usize = cid * 4usize
  if base + 3usize < cbits.len() {
    let i1: usize = base + 1usize
    let i2: usize = base + 2usize
    let i3: usize = base + 3usize
    if base < cbits.len() && i1 < cbits.len() && i2 < cbits.len() && i3 < cbits.len() {
      cbits[base] = 0u64
      cbits[i1] = 0u64
      cbits[i2] = 0u64
      cbits[i3] = 0u64
    }
  }
}

fn class_invert(cbits: &mut [u64], cid: usize) {
  let base: usize = cid * 4usize
  if base + 3usize < cbits.len() {
    let i1: usize = base + 1usize
    let i2: usize = base + 2usize
    let i3: usize = base + 3usize
    if base < cbits.len() && i1 < cbits.len() && i2 < cbits.len() && i3 < cbits.len() {
      let all: u64 = 0xFFFFFFFFFFFFFFFFu64
      cbits[base] = cbits[base] ^ all
      cbits[i1] = cbits[i1] ^ all
      cbits[i2] = cbits[i2] ^ all
      cbits[i3] = cbits[i3] ^ all
    }
  }
}

fn class_add_range(cbits: &mut [u64], cid: usize, lo: u8, hi: u8) {
  let mut c: usize = lo as usize
  let end: usize = hi as usize
  while c <= end {
    class_set_bit(cbits, cid, c as u8)
    c = c + 1usize
  }
}

fn match_posix_name(pat: &[u8], off: usize, end: usize, name: str) -> bool
  requires off <= end
  requires end <= pat.len()
{
  let n: usize = name.len()
  if end - off < n + 2usize {
    return false
  }
  let mut i: usize = 0usize
  while i < n {
    if pat[off + i] != str_byte(name, i) {
      return false
    }
    i = i + 1usize
  }
  return pat[off + n] == (':' as u8) && pat[off + n + 1usize] == (']' as u8)
}

fn add_posix_class(cbits: &mut [u64], cid: usize, pat: &[u8], off: usize, end: usize) -> usize
  requires off <= end
  requires end <= pat.len()
{
  if match_posix_name(pat, off, end, "digit") {
    class_add_range(cbits, cid, 48u8, 57u8)
    return off + 7usize
  }
  if match_posix_name(pat, off, end, "lower") {
    class_add_range(cbits, cid, 97u8, 122u8)
    return off + 7usize
  }
  if match_posix_name(pat, off, end, "upper") {
    class_add_range(cbits, cid, 65u8, 90u8)
    return off + 7usize
  }
  if match_posix_name(pat, off, end, "alpha") {
    class_add_range(cbits, cid, 65u8, 90u8)
    class_add_range(cbits, cid, 97u8, 122u8)
    return off + 7usize
  }
  if match_posix_name(pat, off, end, "alnum") {
    class_add_range(cbits, cid, 48u8, 57u8)
    class_add_range(cbits, cid, 65u8, 90u8)
    class_add_range(cbits, cid, 97u8, 122u8)
    return off + 7usize
  }
  if match_posix_name(pat, off, end, "space") {
    class_add_range(cbits, cid, 9u8, 13u8)
    class_set_bit(cbits, cid, 32u8)
    return off + 7usize
  }
  if match_posix_name(pat, off, end, "blank") {
    class_set_bit(cbits, cid, 9u8)
    class_set_bit(cbits, cid, 32u8)
    return off + 7usize
  }
  if match_posix_name(pat, off, end, "xdigit") {
    class_add_range(cbits, cid, 48u8, 57u8)
    class_add_range(cbits, cid, 65u8, 70u8)
    class_add_range(cbits, cid, 97u8, 102u8)
    return off + 8usize
  }
  if match_posix_name(pat, off, end, "punct") {
    class_add_range(cbits, cid, 33u8, 47u8)
    class_add_range(cbits, cid, 58u8, 64u8)
    class_add_range(cbits, cid, 91u8, 96u8)
    class_add_range(cbits, cid, 123u8, 126u8)
    return off + 7usize
  }
  if match_posix_name(pat, off, end, "print") {
    class_add_range(cbits, cid, 32u8, 126u8)
    return off + 7usize
  }
  if match_posix_name(pat, off, end, "graph") {
    class_add_range(cbits, cid, 33u8, 126u8)
    return off + 7usize
  }
  if match_posix_name(pat, off, end, "cntrl") {
    class_add_range(cbits, cid, 0u8, 31u8)
    class_set_bit(cbits, cid, 127u8)
    return off + 7usize
  }
  return 0usize
}

// ---------- POSIX BRE Compiler (Literal + Thompson NFA + Backref flags) ----------
// Opcodes:
//   0 = LIT(byte)
//   1 = DOT
//   2 = CLASS(cid)
//   3 = SPLIT(a1, a2)
//   4 = JMP(a1)
//   5 = SAVE(slot)     // slot = grp*2 (start) or grp*2+1 (end)
//   6 = BOL (^)
//   7 = EOL ($)
//   8 = BACKREF(grp)   // 1..=9
//   9 = ACCEPT

fn emit_inst(
  nfa_op: &mut [u8],
  nfa_a1: &mut [u32],
  nfa_a2: &mut [u32],
  nfa_len: &mut [usize],
  op: u8,
  a1: u32,
  a2: u32
) -> bool
  requires nfa_len.len() >= 1usize
{
  let idx: usize = nfa_len[0usize]
  if idx >= nfa_op.len() || idx >= nfa_a1.len() || idx >= nfa_a2.len() {
    return false
  }
  nfa_op[idx] = op
  nfa_a1[idx] = a1
  nfa_a2[idx] = a2
  nfa_len[0usize] = idx + 1usize
  return true
}

fn shift_nfa_right_1(
  nfa_op: &mut [u8],
  nfa_a1: &mut [u32],
  nfa_a2: &mut [u32],
  nfa_len: &mut [usize],
  start_pc: usize
) -> bool
  requires nfa_len.len() >= 1usize
{
  let cur_end: usize = nfa_len[0usize]
  if cur_end + 2usize >= nfa_op.len() || cur_end + 2usize >= nfa_a1.len() || cur_end + 2usize >= nfa_a2.len() {
    return false
  }
  let mut i: usize = cur_end
  while i > start_pc {
    let prev: usize = i - 1usize
    let op: u8 = nfa_op[prev]
    let mut a1: u32 = nfa_a1[prev]
    let mut a2: u32 = nfa_a2[prev]
    if op == 3u8 {
      a1 = a1 + 1u32
      a2 = a2 + 1u32
    } else if op == 4u8 {
      a1 = a1 + 1u32
    }
    nfa_op[i] = op
    nfa_a1[i] = a1
    nfa_a2[i] = a2
    i = prev
  }
  nfa_len[0usize] = cur_end + 1usize
  return true
}

fn clone_nfa_range(
  nfa_op: &mut [u8],
  nfa_a1: &mut [u32],
  nfa_a2: &mut [u32],
  nfa_len: &mut [usize],
  src_s: usize,
  src_e: usize
) -> bool
  requires nfa_len.len() >= 1usize
{
  if src_e < src_s {
    return false
  }
  let count: usize = src_e - src_s
  let dst_s: usize = nfa_len[0usize]
  if dst_s + count > nfa_op.len() || dst_s + count > nfa_a1.len() || dst_s + count > nfa_a2.len() {
    return false
  }
  if src_e > nfa_op.len() || src_e > nfa_a1.len() || src_e > nfa_a2.len() {
    return false
  }
  let delta: u32 = (dst_s - src_s) as u32
  let mut i: usize = 0usize
  while i < count {
    let sp: usize = src_s + i
    let op: u8 = nfa_op[sp]
    let mut a1: u32 = nfa_a1[sp]
    let mut a2: u32 = nfa_a2[sp]
    if op == 3u8 {
      a1 = a1 + delta
      a2 = a2 + delta
    } else if op == 4u8 {
      a1 = a1 + delta
    }
    let dp: usize = dst_s + i
    nfa_op[dp] = op
    nfa_a1[dp] = a1
    nfa_a2[dp] = a2
    i = i + 1usize
  }
  nfa_len[0usize] = dst_s + count
  return true
}

// st: [0]=pos, [1]=num_groups_opened, [2]=num_classes, [3]=err, [4]=has_backref, [5]=closed_mask
fn parse_bre_concat(
  pat: &[u8],
  pat_end: usize,
  nfa_op: &mut [u8],
  nfa_a1: &mut [u32],
  nfa_a2: &mut [u32],
  nfa_len: &mut [usize],
  cbits: &mut [u64],
  st: &mut [usize],
  depth: usize
)
  requires pat_end <= pat.len()
  requires nfa_len.len() >= 1usize
  requires st.len() >= 6usize
{
  if st[3usize] != 0usize || depth > 32usize {
    st[3usize] = 1usize
    return
  }
  let mut at_expr_start: bool = true
  let mut after_caret_anchor: bool = false
  while st[0usize] < pat_end && st[3usize] == 0usize {
    let p: usize = st[0usize]
    let c: u8 = pat[p]
    // Stop on \)
    if c == ('\\' as u8) && p + 1usize < pat_end && pat[p + 1usize] == (')' as u8) {
      break
    }
    let atom_start: usize = nfa_len[0usize]
    let mut is_anchor: bool = false
    let mut is_star_lit: bool = false
    let mut cur_was_caret: bool = false

    // In POSIX BRE, ^ is an anchor only at start of expression (or after \().
    if c == ('^' as u8) && at_expr_start {
      st[0usize] = p + 1usize
      if !emit_inst(nfa_op, nfa_a1, nfa_a2, nfa_len, 6u8, 0u32, 0u32) {
        st[3usize] = 1usize
        return
      }
      is_anchor = true
      cur_was_caret = true
    } else if c == ('$' as u8) && (p + 1usize == pat_end || (p + 2usize < pat_end && pat[p + 1usize] == ('\\' as u8) && pat[p + 2usize] == (')' as u8))) {
      // In POSIX BRE, $ is an anchor only at end of expression or right before \).
      st[0usize] = p + 1usize
      if !emit_inst(nfa_op, nfa_a1, nfa_a2, nfa_len, 7u8, 0u32, 0u32) {
        st[3usize] = 1usize
        return
      }
      is_anchor = true
    } else if c == ('*' as u8) && (at_expr_start || after_caret_anchor) {
      // In POSIX BRE, * at start of pattern / after \( / after leading ^ is literal.
      st[0usize] = p + 1usize
      if !emit_inst(nfa_op, nfa_a1, nfa_a2, nfa_len, 0u8, c as u32, 0u32) {
        st[3usize] = 1usize
        return
      }
      is_star_lit = true
    } else if c == ('.' as u8) {
      st[0usize] = p + 1usize
      if !emit_inst(nfa_op, nfa_a1, nfa_a2, nfa_len, 1u8, 0u32, 0u32) {
        st[3usize] = 1usize
        return
      }
    } else if c == ('[' as u8) {
      if st[2usize] >= 64usize {
        st[3usize] = 1usize
        return
      }
      let cid: usize = st[2usize]
      st[2usize] = cid + 1usize
      class_clear(cbits, cid)
      let mut q: usize = p + 1usize
      let mut neg: bool = false
      if q < pat_end && pat[q] == ('^' as u8) {
        neg = true
        q = q + 1usize
      }
      let mut first_in_class: bool = true
      let mut closed: bool = false
      while q < pat_end {
        let qc: u8 = pat[q]
        if qc == (']' as u8) && !first_in_class {
          q = q + 1usize
          closed = true
          break
        }
        first_in_class = false
        if qc == ('[' as u8) && q + 1usize < pat_end && pat[q + 1usize] == (':' as u8) && q + 2usize <= pat_end {
          let nq: usize = add_posix_class(cbits, cid, pat, q + 2usize, pat_end)
          if nq > 0usize {
            q = nq
            continue
          }
          // Unknown POSIX class fails closed
          st[3usize] = 1usize
          return
        }
        let lo: u8 = qc
        if q + 2usize < pat_end && pat[q + 1usize] == ('-' as u8) && pat[q + 2usize] != (']' as u8) {
          let hi: u8 = pat[q + 2usize]
          if hi < lo {
            st[3usize] = 1usize
            return
          }
          class_add_range(cbits, cid, lo, hi)
          q = q + 3usize
        } else {
          class_set_bit(cbits, cid, lo)
          q = q + 1usize
        }
      }
      if !closed {
        st[3usize] = 1usize
        return
      }
      if neg {
        class_invert(cbits, cid)
      }
      st[0usize] = q
      if !emit_inst(nfa_op, nfa_a1, nfa_a2, nfa_len, 2u8, cid as u32, 0u32) {
        st[3usize] = 1usize
        return
      }
    } else if c == ('\\' as u8) && p + 1usize < pat_end && pat[p + 1usize] == ('(' as u8) {
      st[0usize] = p + 2usize
      let grp: usize = st[1usize] + 1usize
      st[1usize] = grp
      let save_ok: bool = grp <= 9usize
      if save_ok {
        if !emit_inst(nfa_op, nfa_a1, nfa_a2, nfa_len, 5u8, (grp * 2usize) as u32, 0u32) {
          st[3usize] = 1usize
          return
        }
      }
      parse_bre_concat(pat, pat_end, nfa_op, nfa_a1, nfa_a2, nfa_len, cbits, st, depth + 1usize)
      if st[3usize] != 0usize {
        return
      }
      let ep: usize = st[0usize]
      if ep + 1usize >= pat_end || pat[ep] != ('\\' as u8) || pat[ep + 1usize] != (')' as u8) {
        st[3usize] = 1usize
        return
      }
      st[0usize] = ep + 2usize
      if save_ok {
        st[5usize] = st[5usize] | (1usize << grp)
        if !emit_inst(nfa_op, nfa_a1, nfa_a2, nfa_len, 5u8, (grp * 2usize + 1usize) as u32, 0u32) {
          st[3usize] = 1usize
          return
        }
      }
    } else if c == ('\\' as u8) && p + 1usize < pat_end && pat[p + 1usize] >= ('1' as u8) && pat[p + 1usize] <= ('9' as u8) {
      let g: usize = (pat[p + 1usize] - ('0' as u8)) as usize
      if (st[5usize] & (1usize << g)) == 0usize {
        st[3usize] = 1usize
        return
      }
      st[0usize] = p + 2usize
      st[4usize] = 1usize
      if !emit_inst(nfa_op, nfa_a1, nfa_a2, nfa_len, 8u8, g as u32, 0u32) {
        st[3usize] = 1usize
        return
      }
    } else if c == ('\\' as u8) {
      if p + 1usize >= pat_end {
        st[3usize] = 1usize
        return
      }
      let ec: u8 = pat[p + 1usize]
      if ec == ('{' as u8) || ec == ('}' as u8) {
        st[3usize] = 1usize
        return
      }
      st[0usize] = p + 2usize
      if !emit_inst(nfa_op, nfa_a1, nfa_a2, nfa_len, 0u8, ec as u32, 0u32) {
        st[3usize] = 1usize
        return
      }
    } else {
      st[0usize] = p + 1usize
      if !emit_inst(nfa_op, nfa_a1, nfa_a2, nfa_len, 0u8, c as u32, 0u32) {
        st[3usize] = 1usize
        return
      }
    }

    at_expr_start = false
    after_caret_anchor = cur_was_caret

    // Quantifiers: * or \{m\}, \{m,\}, \{m,n\}
    let _unused: bool = is_star_lit
    if !is_anchor && st[0usize] < pat_end {
      let qp: usize = st[0usize]
      let qc: u8 = pat[qp]
      let atom_end: usize = nfa_len[0usize]
      if qc == ('*' as u8) {
        st[0usize] = qp + 1usize
        if !shift_nfa_right_1(nfa_op, nfa_a1, nfa_a2, nfa_len, atom_start) {
          st[3usize] = 1usize
          return
        }
        if !emit_inst(nfa_op, nfa_a1, nfa_a2, nfa_len, 4u8, atom_start as u32, 0u32) {
          st[3usize] = 1usize
          return
        }
        if atom_start < nfa_op.len() && atom_start < nfa_a1.len() && atom_start < nfa_a2.len() {
          nfa_op[atom_start] = 3u8
          nfa_a1[atom_start] = (atom_start + 1usize) as u32
          nfa_a2[atom_start] = nfa_len[0usize] as u32
        }
      } else if qc == ('\\' as u8) && qp + 1usize < pat_end && pat[qp + 1usize] == ('{' as u8) {
        let mut q2: usize = qp + 2usize
        let mut min_r: usize = 0usize
        let mut has_min: bool = false
        while q2 < pat_end && pat[q2] >= ('0' as u8) && pat[q2] <= ('9' as u8) {
          has_min = true
          min_r = min_r * 10usize + ((pat[q2] - ('0' as u8)) as usize)
          if min_r > 64usize {
            st[3usize] = 1usize
            return
          }
          q2 = q2 + 1usize
        }
        if !has_min {
          st[3usize] = 1usize
          return
        }
        let mut max_r: usize = min_r
        let mut unbounded: bool = false
        if q2 < pat_end && pat[q2] == (',' as u8) {
          q2 = q2 + 1usize
          if q2 + 1usize < pat_end && pat[q2] == ('\\' as u8) && pat[q2 + 1usize] == ('}' as u8) {
            unbounded = true
          } else {
            max_r = 0usize
            let mut has_max: bool = false
            while q2 < pat_end && pat[q2] >= ('0' as u8) && pat[q2] <= ('9' as u8) {
              has_max = true
              max_r = max_r * 10usize + ((pat[q2] - ('0' as u8)) as usize)
              if max_r > 64usize {
                st[3usize] = 1usize
                return
              }
              q2 = q2 + 1usize
            }
            if !has_max || max_r < min_r {
              st[3usize] = 1usize
              return
            }
          }
        }
        if q2 + 1usize >= pat_end || pat[q2] != ('\\' as u8) || pat[q2 + 1usize] != ('}' as u8) {
          st[3usize] = 1usize
          return
        }
        q2 = q2 + 2usize
        // Reject * immediately following \{m,n\} (matching Apple BRE)
        if q2 < pat_end && pat[q2] == ('*' as u8) {
          st[3usize] = 1usize
          return
        }
        st[0usize] = q2
        if min_r == 0usize {
          if unbounded {
            if !shift_nfa_right_1(nfa_op, nfa_a1, nfa_a2, nfa_len, atom_start) {
              st[3usize] = 1usize
              return
            }
            if !emit_inst(nfa_op, nfa_a1, nfa_a2, nfa_len, 4u8, atom_start as u32, 0u32) {
              st[3usize] = 1usize
              return
            }
            if atom_start < nfa_op.len() && atom_start < nfa_a1.len() && atom_start < nfa_a2.len() {
              nfa_op[atom_start] = 3u8
              nfa_a1[atom_start] = (atom_start + 1usize) as u32
              nfa_a2[atom_start] = nfa_len[0usize] as u32
            }
          } else if max_r == 0usize {
            nfa_len[0usize] = atom_start
          } else {
            if !shift_nfa_right_1(nfa_op, nfa_a1, nfa_a2, nfa_len, atom_start) {
              st[3usize] = 1usize
              return
            }
            let opt_end: usize = nfa_len[0usize]
            if atom_start < nfa_op.len() && atom_start < nfa_a1.len() && atom_start < nfa_a2.len() {
              nfa_op[atom_start] = 3u8
              nfa_a1[atom_start] = (atom_start + 1usize) as u32
              nfa_a2[atom_start] = opt_end as u32
            }
            let mut m: usize = 1usize
            while m < max_r {
              if !clone_nfa_range(nfa_op, nfa_a1, nfa_a2, nfa_len, atom_start, opt_end) {
                st[3usize] = 1usize
                return
              }
              m = m + 1usize
            }
          }
        } else {
          let mut k: usize = 1usize
          while k < min_r {
            if !clone_nfa_range(nfa_op, nfa_a1, nfa_a2, nfa_len, atom_start, atom_end) {
              st[3usize] = 1usize
              return
            }
            k = k + 1usize
          }
          if unbounded {
            let star_s: usize = nfa_len[0usize]
            if !emit_inst(nfa_op, nfa_a1, nfa_a2, nfa_len, 3u8, (star_s + 1usize) as u32, 0u32) {
              st[3usize] = 1usize
              return
            }
            if !clone_nfa_range(nfa_op, nfa_a1, nfa_a2, nfa_len, atom_start, atom_end) {
              st[3usize] = 1usize
              return
            }
            if !emit_inst(nfa_op, nfa_a1, nfa_a2, nfa_len, 4u8, star_s as u32, 0u32) {
              st[3usize] = 1usize
              return
            }
            if star_s < nfa_a2.len() {
              nfa_a2[star_s] = nfa_len[0usize] as u32
            }
          } else {
            let mut extra: usize = max_r - min_r
            while extra > 0usize {
              let sp: usize = nfa_len[0usize]
              if !emit_inst(nfa_op, nfa_a1, nfa_a2, nfa_len, 3u8, (sp + 1usize) as u32, 0u32) {
                st[3usize] = 1usize
                return
              }
              if !clone_nfa_range(nfa_op, nfa_a1, nfa_a2, nfa_len, atom_start, atom_end) {
                st[3usize] = 1usize
                return
              }
              if sp < nfa_a2.len() {
                nfa_a2[sp] = nfa_len[0usize] as u32
              }
              extra = extra - 1usize
            }
          }
        }
      }
    }
  }
}

fn try_compile_literal(
  pat: &[u8],
  pat_off: usize,
  pat_len: usize,
  lit_out: &mut [u8],
  lit_meta: &mut [usize]
) -> bool
  requires pat_off <= pat.len()
  requires pat_len <= pat.len() - pat_off
  requires lit_meta.len() >= 3usize
{
  let mut i: usize = 0usize
  let mut bol: usize = 0usize
  let mut eol: usize = 0usize
  if i < pat_len && pat[pat_off + i] == ('^' as u8) {
    bol = 1usize
    i = i + 1usize
  }
  let mut end: usize = pat_len
  if end > i && pat[pat_off + end - 1usize] == ('$' as u8) {
    let mut bs: usize = 0usize
    let mut k: usize = end - 1usize
    while k > i && pat[pat_off + k - 1usize] == ('\\' as u8) {
      bs = bs + 1usize
      k = k - 1usize
    }
    if (bs & 1usize) == 0usize {
      eol = 1usize
      end = end - 1usize
    }
  }
  let mut out_pos: usize = 0usize
  while i < end {
    let c: u8 = pat[pat_off + i]
    if c == ('.' as u8) || c == ('[' as u8) || c == ('*' as u8) {
      return false
    }
    if c == ('\\' as u8) {
      if i + 1usize >= end {
        return false
      }
      let nc: u8 = pat[pat_off + i + 1usize]
      if nc == ('(' as u8) || nc == (')' as u8) || nc == ('{' as u8) || nc == ('}' as u8) {
        return false
      }
      if nc >= ('1' as u8) && nc <= ('9' as u8) {
        return false
      }
      if out_pos >= lit_out.len() {
        return false
      }
      lit_out[out_pos] = nc
      out_pos = out_pos + 1usize
      i = i + 2usize
    } else {
      if out_pos >= lit_out.len() {
        return false
      }
      lit_out[out_pos] = c
      out_pos = out_pos + 1usize
      i = i + 1usize
    }
  }
  lit_meta[0usize] = out_pos
  lit_meta[1usize] = bol
  lit_meta[2usize] = eol
  return true
}

// re_mode: 0 = literal, 1 = PikeVM NFA, 2 = backref backtracking NFA
fn compile_bre(
  pat: &[u8],
  pat_off: usize,
  pat_len: usize,
  lit_out: &mut [u8],
  lit_meta: &mut [usize],
  nfa_op: &mut [u8],
  nfa_a1: &mut [u32],
  nfa_a2: &mut [u32],
  nfa_len: &mut [usize],
  cbits: &mut [u64],
  re_mode: &mut [usize]
) -> bool
  requires pat_off <= pat.len()
  requires pat_len <= pat.len() - pat_off
  requires lit_meta.len() >= 3usize
  requires nfa_len.len() >= 1usize
  requires re_mode.len() >= 1usize
{
  if pat_len == 0usize {
    return false
  }
  if try_compile_literal(pat, pat_off, pat_len, lit_out, lit_meta) {
    re_mode[0usize] = 0usize
    return true
  }
  nfa_len[0usize] = 0usize
  let pat_end: usize = pat_off + pat_len
  if pat_end > pat.len() {
    return false
  }
  region tr {
    let mut st = alloc<usize>(6usize) in tr
    st[0usize] = pat_off
    st[1usize] = 0usize
    st[2usize] = 0usize
    st[3usize] = 0usize
    st[4usize] = 0usize
    st[5usize] = 0usize
    parse_bre_concat(pat, pat_end, nfa_op, nfa_a1, nfa_a2, nfa_len, cbits, st, 0usize)
    if st[3usize] != 0usize || st[0usize] != pat_end {
      return false
    }
    if !emit_inst(nfa_op, nfa_a1, nfa_a2, nfa_len, 9u8, 0u32, 0u32) {
      return false
    }
    if st[4usize] != 0usize {
      re_mode[0usize] = 2usize
    } else {
      re_mode[0usize] = 1usize
    }
    return true
  }
}

// ---------- Boolean Linear-Time PikeVM ----------

fn add_thread_bool(
  prog_len: usize,
  nfa_op: &[u8],
  nfa_a1: &[u32],
  nfa_a2: &[u32],
  line_len: usize,
  sp: usize,
  start_pc: u32,
  list_pc: &mut [u32],
  list_len: &mut [usize],
  visited: &mut [u32],
  gen: u32,
  eps_stack: &mut [u32],
  found_accept: &mut [bool]
)
  requires list_len.len() >= 1usize
  requires eps_stack.len() >= 1usize
  requires found_accept.len() >= 1usize
{
  let mut top: usize = 1usize
  eps_stack[0usize] = start_pc
  while top > 0usize {
    top = top - 1usize
    let cur: u32 = eps_stack[top]
    let cur_u: usize = cur as usize
    if cur_u >= prog_len || cur_u >= nfa_op.len() || cur_u >= visited.len() {
      continue
    }
    if visited[cur_u] == gen {
      continue
    }
    visited[cur_u] = gen
    let op: u8 = nfa_op[cur_u]
    if op == 9u8 {
      found_accept[0usize] = true
      return
    } else if op == 4u8 {
      eps_stack[top] = nfa_a1[cur_u]
      top = top + 1usize
    } else if op == 3u8 {
      if top + 2usize <= eps_stack.len() {
        eps_stack[top] = nfa_a2[cur_u]
        eps_stack[top + 1usize] = nfa_a1[cur_u]
        top = top + 2usize
      }
    } else if op == 5u8 {
      eps_stack[top] = cur + 1u32
      top = top + 1usize
    } else if op == 6u8 {
      if sp == 0usize {
        eps_stack[top] = cur + 1u32
        top = top + 1usize
      }
    } else if op == 7u8 {
      if sp == line_len {
        eps_stack[top] = cur + 1u32
        top = top + 1usize
      }
    } else {
      let idx: usize = list_len[0usize]
      if idx < list_pc.len() {
        list_pc[idx] = cur
        list_len[0usize] = idx + 1usize
      }
    }
  }
}

fn pikevm_match(
  line: &[u8],
  line_off: usize,
  line_len: usize,
  prog_len: usize,
  nfa_op: &[u8],
  nfa_a1: &[u32],
  nfa_a2: &[u32],
  cbits: &[u64],
  cur_pc: &mut [u32],
  nxt_pc: &mut [u32],
  visited: &mut [u32],
  gen_box: &mut [u32],
  eps_stack: &mut [u32]
) -> bool
  requires line_off <= line.len()
  requires line_len <= line.len() - line_off
  requires gen_box.len() >= 1usize
  requires eps_stack.len() >= 1usize
{
  region pr {
    let mut cur_len = alloc<usize>(1usize) in pr
    let mut nxt_len = alloc<usize>(1usize) in pr
    let mut found = alloc<bool>(1usize) in pr
    cur_len[0usize] = 0usize
    nxt_len[0usize] = 0usize
    found[0usize] = false
    let mut sp: usize = 0usize
    while sp <= line_len {
      gen_box[0usize] = gen_box[0usize] + 1u32
      if gen_box[0usize] == 0u32 {
        let mut vi: usize = 0usize
        let vlen: usize = visited.len()
        while vi < vlen {
          visited[vi] = 0u32
          vi = vi + 1usize
        }
        gen_box[0usize] = 1u32
      }
      let g: u32 = gen_box[0usize]
      let mut ei: usize = 0usize
      let elen: usize = cur_len[0usize]
      while ei < elen && ei < cur_pc.len() {
        let epc: usize = cur_pc[ei] as usize
        if epc < visited.len() {
          visited[epc] = g
        }
        ei = ei + 1usize
      }
      add_thread_bool(prog_len, nfa_op, nfa_a1, nfa_a2, line_len, sp, 0u32, cur_pc, cur_len, visited, g, eps_stack, found)
      if found[0usize] {
        return true
      }
      if sp == line_len {
        break
      }
      nxt_len[0usize] = 0usize
      gen_box[0usize] = gen_box[0usize] + 1u32
      if gen_box[0usize] == 0u32 {
        let mut vi: usize = 0usize
        let vlen: usize = visited.len()
        while vi < vlen {
          visited[vi] = 0u32
          vi = vi + 1usize
        }
        gen_box[0usize] = 1u32
      }
      let gn: u32 = gen_box[0usize]
      let mut ch: u8 = 0u8
      let lidx: usize = line_off + sp
      if lidx < line.len() {
        ch = line[lidx]
      }
      let mut ti: usize = 0usize
      let tlen: usize = cur_len[0usize]
      while ti < tlen && ti < cur_pc.len() {
        let pc: u32 = cur_pc[ti]
        let pc_u: usize = pc as usize
        if pc_u < nfa_op.len() && pc_u < nfa_a1.len() {
          let op: u8 = nfa_op[pc_u]
          let mut ok: bool = false
          if op == 0u8 {
            ok = ch == (nfa_a1[pc_u] as u8)
          } else if op == 1u8 {
            ok = true
          } else if op == 2u8 {
            ok = class_has_bit(cbits, nfa_a1[pc_u] as usize, ch)
          }
          if ok {
            add_thread_bool(prog_len, nfa_op, nfa_a1, nfa_a2, line_len, sp + 1usize, pc + 1u32, nxt_pc, nxt_len, visited, gn, eps_stack, found)
            if found[0usize] {
              return true
            }
          }
        }
        ti = ti + 1usize
      }
      let ncnt: usize = nxt_len[0usize]
      let mut ci: usize = 0usize
      while ci < ncnt {
        if ci < cur_pc.len() && ci < nxt_pc.len() {
          cur_pc[ci] = nxt_pc[ci]
        }
        ci = ci + 1usize
      }
      cur_len[0usize] = ncnt
      sp = sp + 1usize
    }
    return false
  }
}

// ---------- Bounded Iterative Backreference Matcher ----------
// Returns: 1 = match, 0 = no match, -1 = step limit exceeded

fn backref_match_at(
  line: &[u8],
  line_off: usize,
  line_len: usize,
  start_sp: usize,
  prog_len: usize,
  nfa_op: &[u8],
  nfa_a1: &[u32],
  nfa_a2: &[u32],
  cbits: &[u64],
  bt_pc: &mut [u32],
  bt_sp: &mut [u32],
  bt_caps: &mut [u32],
  steps_left: &mut [usize]
) -> i32
  requires line_off <= line.len()
  requires line_len <= line.len() - line_off
  requires bt_pc.len() >= 1usize
  requires bt_sp.len() >= 1usize
  requires bt_caps.len() >= 20usize
  requires steps_left.len() >= 1usize
{
  let unset: u32 = 4294967295u32
  let max_frames: usize = bt_pc.len()
  let mut top: usize = 1usize
  bt_pc[0usize] = 0u32
  bt_sp[0usize] = start_sp as u32
  let mut k: usize = 0usize
  while k < 20usize {
    bt_caps[k] = unset
    k = k + 1usize
  }

  while top > 0usize {
    if steps_left[0usize] == 0usize {
      return -1i32
    }
    steps_left[0usize] = steps_left[0usize] - 1usize
    top = top - 1usize
    let pc: u32 = bt_pc[top]
    let sp: usize = bt_sp[top] as usize
    let pc_u: usize = pc as usize
    if pc_u >= prog_len || pc_u >= nfa_op.len() {
      continue
    }
    let op: u8 = nfa_op[pc_u]
    let cbase: usize = top * 20usize

    if op == 9u8 {
      return 1i32
    } else if op == 4u8 {
      bt_pc[top] = nfa_a1[pc_u]
      bt_sp[top] = sp as u32
      top = top + 1usize
    } else if op == 3u8 {
      if top + 2usize <= max_frames {
        let hi_c: usize = (top + 1usize) * 20usize
        if hi_c + 20usize <= bt_caps.len() && cbase + 20usize <= bt_caps.len() {
          let mut ci: usize = 0usize
          while ci < 20usize {
            bt_caps[hi_c + ci] = bt_caps[cbase + ci]
            ci = ci + 1usize
          }
          bt_pc[top] = nfa_a2[pc_u]
          bt_sp[top] = sp as u32
          bt_pc[top + 1usize] = nfa_a1[pc_u]
          bt_sp[top + 1usize] = sp as u32
          top = top + 2usize
        }
      }
    } else if op == 5u8 {
      let slot: usize = nfa_a1[pc_u] as usize
      if slot < 20usize && cbase + slot < bt_caps.len() {
        bt_caps[cbase + slot] = sp as u32
      }
      bt_pc[top] = pc + 1u32
      bt_sp[top] = sp as u32
      top = top + 1usize
    } else if op == 6u8 {
      if sp == 0usize {
        bt_pc[top] = pc + 1u32
        bt_sp[top] = sp as u32
        top = top + 1usize
      }
    } else if op == 7u8 {
      if sp == line_len {
        bt_pc[top] = pc + 1u32
        bt_sp[top] = sp as u32
        top = top + 1usize
      }
    } else if op == 0u8 {
      if sp < line_len && line[line_off + sp] == (nfa_a1[pc_u] as u8) {
        bt_pc[top] = pc + 1u32
        bt_sp[top] = (sp + 1usize) as u32
        top = top + 1usize
      }
    } else if op == 1u8 {
      if sp < line_len {
        bt_pc[top] = pc + 1u32
        bt_sp[top] = (sp + 1usize) as u32
        top = top + 1usize
      }
    } else if op == 2u8 {
      if sp < line_len && class_has_bit(cbits, nfa_a1[pc_u] as usize, line[line_off + sp]) {
        bt_pc[top] = pc + 1u32
        bt_sp[top] = (sp + 1usize) as u32
        top = top + 1usize
      }
    } else if op == 8u8 {
      let g: usize = nfa_a1[pc_u] as usize
      let s_idx: usize = cbase + g * 2usize
      if g >= 1usize && g <= 9usize && s_idx + 1usize < bt_caps.len() {
        let gs: u32 = bt_caps[s_idx]
        let ge: u32 = bt_caps[s_idx + 1usize]
        if gs != unset && ge != unset && ge >= gs {
          let gsu: usize = gs as usize
          let glen: usize = (ge - gs) as usize
          if sp + glen <= line_len && gsu + glen <= line_len {
            let mut ok: bool = true
            let mut j: usize = 0usize
            while j < glen {
              if line[line_off + sp + j] != line[line_off + gsu + j] {
                ok = false
                break
              }
              j = j + 1usize
            }
            if ok {
              bt_pc[top] = pc + 1u32
              bt_sp[top] = (sp + glen) as u32
              top = top + 1usize
            }
          }
        }
      }
    }
  }
  return 0i32
}

fn bre_match_line(
  line: &[u8],
  line_off: usize,
  line_len: usize,
  re_mode: usize,
  lit_buf: &[u8],
  lit_meta: &[usize],
  prog_len: usize,
  nfa_op: &[u8],
  nfa_a1: &[u32],
  nfa_a2: &[u32],
  cbits: &[u64],
  cur_pc: &mut [u32],
  nxt_pc: &mut [u32],
  visited: &mut [u32],
  gen_box: &mut [u32],
  eps_stack: &mut [u32],
  bt_pc: &mut [u32],
  bt_sp: &mut [u32],
  bt_caps: &mut [u32]
) -> i32
  requires line_off <= line.len()
  requires line_len <= line.len() - line_off
  requires lit_meta.len() >= 3usize
  requires gen_box.len() >= 1usize
  requires eps_stack.len() >= 1usize
  requires bt_pc.len() >= 1usize
  requires bt_sp.len() >= 1usize
  requires bt_caps.len() >= 20usize
{
  if re_mode == 0usize {
    let l_len: usize = lit_meta[0usize]
    if l_len > lit_buf.len() {
      return 0i32
    }
    let hit: bool = match_literal(
      line, line_off, line_len, lit_buf,
      l_len, lit_meta[1usize] != 0usize, lit_meta[2usize] != 0usize
    )
    return if hit { 1i32 } else { 0i32 }
  }
  if re_mode == 1usize {
    let hit: bool = pikevm_match(
      line, line_off, line_len, prog_len, nfa_op, nfa_a1, nfa_a2, cbits,
      cur_pc, nxt_pc, visited, gen_box, eps_stack
    )
    return if hit { 1i32 } else { 0i32 }
  }
  region br {
    let mut steps_left = alloc<usize>(1usize) in br
    steps_left[0usize] = 200000usize
    let mut sp: usize = 0usize
    while sp <= line_len {
      let r: i32 = backref_match_at(
        line, line_off, line_len, sp, prog_len, nfa_op, nfa_a1, nfa_a2, cbits,
        bt_pc, bt_sp, bt_caps, steps_left
      )
      if r != 0i32 {
        return r
      }
      sp = sp + 1usize
    }
    return 0i32
  }
}

// ---------- Pattern Argument Parsing ----------

fn parse_uint_digits(buf: &[u8], off: usize, end: usize, out_val: &mut [u64]) -> bool
  requires off <= end
  requires end <= buf.len()
  requires out_val.len() >= 1usize
{
  if off >= end {
    return false
  }
  let mut v: u64 = 0u64
  let max_div10: u64 = 922337203685477580u64
  let mut i: usize = off
  while i < end {
    let ch: u8 = buf[i]
    if ch < ('0' as u8) || ch > ('9' as u8) {
      return false
    }
    let d: u64 = (ch - ('0' as u8)) as u64
    if v > max_div10 || (v == max_div10 && d > 7u64) {
      return false
    }
    v = v * 10u64 + d
    i = i + 1usize
  }
  out_val[0usize] = v
  return true
}

// Find closing delimiter (/ or %) skipping backslash-escaped chars and bracket expressions.
fn find_closing_delim(buf: &[u8], start: usize, end: usize, delim: u8) -> usize
  requires start <= end
  requires end <= buf.len()
{
  let mut i: usize = start
  let mut in_bracket: bool = false
  let mut bracket_first: bool = false
  let mut bracket_after_caret: bool = false
  while i < end {
    let c: u8 = buf[i]
    if in_bracket {
      if c == ('[' as u8) && i + 1usize < end && buf[i + 1usize] == (':' as u8) {
        let mut j: usize = i + 2usize
        while j + 1usize < end {
          if buf[j] == (':' as u8) && buf[j + 1usize] == (']' as u8) {
            i = j + 2usize
            bracket_first = false
            bracket_after_caret = false
            break
          }
          j = j + 1usize
        }
        if j + 1usize < end {
          continue
        }
      }
      if c == ('^' as u8) && bracket_first {
        bracket_first = false
        bracket_after_caret = true
        i = i + 1usize
        continue
      }
      if c == (']' as u8) && !bracket_first && !bracket_after_caret {
        in_bracket = false
        i = i + 1usize
        continue
      }
      bracket_first = false
      bracket_after_caret = false
      i = i + 1usize
      continue
    }
    if c == ('\\' as u8) && i + 1usize < end {
      i = i + 2usize
      continue
    }
    if c == ('[' as u8) {
      in_bracket = true
      bracket_first = true
      bracket_after_caret = false
      i = i + 1usize
      continue
    }
    if c == delim {
      return i
    }
    i = i + 1usize
  }
  return end
}

// Parse optional signed/unsigned offset after closing delimiter. Saturates magnitude to 10^15.
fn parse_offset(buf: &[u8], off: usize, end: usize, out_off: &mut [i64]) -> bool
  requires off <= end
  requires end <= buf.len()
  requires out_off.len() >= 1usize
{
  if off == end {
    out_off[0usize] = 0i64
    return true
  }
  let mut i: usize = off
  let mut neg: bool = false
  if buf[i] == ('+' as u8) {
    i = i + 1usize
  } else if buf[i] == ('-' as u8) {
    neg = true
    i = i + 1usize
  }
  if i >= end {
    return false
  }
  let mut mag: i64 = 0i64
  let cap: i64 = 1000000000000000i64
  while i < end {
    let c: u8 = buf[i]
    if c < ('0' as u8) || c > ('9' as u8) {
      return false
    }
    let d: i64 = (c - ('0' as u8)) as i64
    if mag < cap {
      mag = mag * 10i64 + d
    }
    i = i + 1usize
  }
  out_off[0usize] = if neg { 0i64 - mag } else { mag }
  return true
}

// ---------- Stream Reader Helpers ----------
// reader_st: [0]=in_pos, [1]=in_len, [2]=in_eof(0/1), [3]=in_err(0/1), [4]=push_pos, [5]=push_len, [6]=eof_no_nl(0/1)

fn refill_in(in_fd: i32, in_buf: &mut [u8], rs: &mut [usize]) -> bool
  requires rs.len() >= 7usize
{
  if rs[0usize] < rs[1usize] {
    return true
  }
  if rs[2usize] != 0usize {
    return false
  }
  if in_buf.len() == 0usize {
    rs[3usize] = 1usize
    return false
  }
  let rn: i64 = read_fd_range(in_fd, in_buf, in_buf.len())
  if rn < 0i64 {
    rs[3usize] = 1usize
    return false
  }
  if rn == 0i64 {
    rs[2usize] = 1usize
    rs[0usize] = 0usize
    rs[1usize] = 0usize
    return false
  }
  let n: usize = rn as usize
  if n > in_buf.len() {
    rs[3usize] = 1usize
    return false
  }
  rs[0usize] = 0usize
  rs[1usize] = n
  return true
}

// Push bytes onto the front of the pushback buffer (prepended before existing unread push bytes).
fn push_prepend(push_buf: &mut [u8], rs: &mut [usize], src: &[u8], off: usize, len: usize) -> bool
  requires off <= src.len()
  requires len <= src.len() - off
  requires rs.len() >= 7usize
{
  if len == 0usize {
    return true
  }
  let ppos: usize = rs[4usize]
  let plen: usize = rs[5usize]
  let unread: usize = plen - ppos
  if len + unread > push_buf.len() {
    return false
  }
  if ppos >= len {
    let np: usize = ppos - len
    if np <= push_buf.len() && len <= push_buf.len() - np {
      copy_slice(push_buf, np, src, off, len)
      rs[4usize] = np
      return true
    }
    return false
  }
  // Compact unread bytes to make room at front
  let mut i: usize = unread
  while i > 0usize {
    i = i - 1usize
    let di: usize = len + i
    let si: usize = ppos + i
    if di < push_buf.len() && si < push_buf.len() {
      push_buf[di] = push_buf[si]
    }
  }
  if len <= push_buf.len() {
    copy_slice(push_buf, 0usize, src, off, len)
    rs[4usize] = 0usize
    rs[5usize] = len + unread
    return true
  }
  return false
}

// ---------- Negative-offset ring buffer helpers ----------
// Stores up to ring_cap bytes of recent lines with line start/len metadata for /re/-N.
// rmeta: [0]=head_byte, [1]=used_byte, [2]=head_line, [3]=line_count, [4]=max_keep_lines

fn ring_append_line(
  ring_data: &mut [u8],
  ring_off: &mut [usize],
  ring_len: &mut [usize],
  rm: &mut [usize],
  line: &[u8],
  off: usize,
  len: usize,
  fd: i32,
  skip: bool,
  out_buf: &mut [u8],
  out_len: &mut [usize],
  bytes_written: &mut [u64]
) -> i32
  requires off <= line.len()
  requires len <= line.len() - off
  requires rm.len() >= 5usize
  requires out_len.len() >= 1usize
  requires bytes_written.len() >= 1usize
{
  let max_lines: usize = ring_off.len()
  let keep: usize = rm[4usize]
  // Flush oldest lines whenever line count >= keep
  while rm[3usize] >= keep && rm[3usize] > 0usize {
    let h: usize = rm[2usize]
    let loff: usize = ring_off[h]
    let llen: usize = ring_len[h]
    if loff <= ring_data.len() && llen <= ring_data.len() - loff {
      if !out_write_bytes(fd, skip, out_buf, out_len, bytes_written, ring_data, loff, llen) {
        return -1i32
      }
    }
    rm[2usize] = (h + 1usize) % max_lines
    rm[3usize] = rm[3usize] - 1usize
    if rm[3usize] == 0usize {
      rm[0usize] = 0usize
      rm[1usize] = 0usize
    } else {
      rm[0usize] = loff + llen
    }
  }
  // If line exceeds ring capacity, flush all existing and emit directly
  if len > ring_data.len() {
    while rm[3usize] > 0usize {
      let h: usize = rm[2usize]
      let loff: usize = ring_off[h]
      let llen: usize = ring_len[h]
      if loff <= ring_data.len() && llen <= ring_data.len() - loff {
        if !out_write_bytes(fd, skip, out_buf, out_len, bytes_written, ring_data, loff, llen) {
          return -1i32
        }
      }
      rm[2usize] = (h + 1usize) % max_lines
      rm[3usize] = rm[3usize] - 1usize
    }
    rm[0usize] = 0usize
    rm[1usize] = 0usize
    if !out_write_bytes(fd, skip, out_buf, out_len, bytes_written, line, off, len) {
      return -1i32
    }
    return 0i32
  }
  // Ensure contiguous space at end of ring_data by flushing oldest lines (or compacting)
  if rm[1usize] + len > ring_data.len() {
    // First try compacting existing bytes down to 0
    if rm[0usize] > 0usize && rm[3usize] > 0usize {
      let used_bytes: usize = rm[1usize] - rm[0usize]
      let shift: usize = rm[0usize]
      if shift <= ring_data.len() && used_bytes <= ring_data.len() - shift {
        shift_left(ring_data, shift, used_bytes)
        let mut li: usize = 0usize
        while li < rm[3usize] {
          let idx: usize = (rm[2usize] + li) % max_lines
          if ring_off[idx] >= shift {
            ring_off[idx] = ring_off[idx] - shift
          }
          li = li + 1usize
        }
        rm[0usize] = 0usize
        rm[1usize] = used_bytes
      }
    }
    // If still not enough space, flush oldest lines until it fits
    while rm[1usize] + len > ring_data.len() && rm[3usize] > 0usize {
      let h: usize = rm[2usize]
      let loff: usize = ring_off[h]
      let llen: usize = ring_len[h]
      if loff <= ring_data.len() && llen <= ring_data.len() - loff {
        if !out_write_bytes(fd, skip, out_buf, out_len, bytes_written, ring_data, loff, llen) {
          return -1i32
        }
      }
      rm[2usize] = (h + 1usize) % max_lines
      rm[3usize] = rm[3usize] - 1usize
      if rm[3usize] == 0usize {
        rm[0usize] = 0usize
        rm[1usize] = 0usize
      } else {
        let used_bytes: usize = rm[1usize] - (loff + llen)
        let shift: usize = loff + llen
        if shift <= ring_data.len() && used_bytes <= ring_data.len() - shift {
          shift_left(ring_data, shift, used_bytes)
          let mut li: usize = 0usize
          while li < rm[3usize] {
            let idx: usize = (rm[2usize] + li) % max_lines
            if ring_off[idx] >= shift {
              ring_off[idx] = ring_off[idx] - shift
            }
            li = li + 1usize
          }
          rm[0usize] = 0usize
          rm[1usize] = used_bytes
        }
      }
    }
  }
  let dst: usize = rm[1usize]
  if dst <= ring_data.len() && len <= ring_data.len() - dst {
    copy_slice(ring_data, dst, line, off, len)
    let tail: usize = (rm[2usize] + rm[3usize]) % max_lines
    ring_off[tail] = dst
    ring_len[tail] = len
    rm[1usize] = dst + len
    rm[3usize] = rm[3usize] + 1usize
    return 1i32
  }
  return -1i32
}

// Flush entire push_buf + in_buf + remaining fd to current output file.
fn dump_remainder(
  in_fd: i32,
  in_buf: &mut [u8],
  push_buf: &mut [u8],
  rs: &mut [usize],
  out_fd: i32,
  out_buf: &mut [u8],
  out_len: &mut [usize],
  bytes_written: &mut [u64]
) -> bool
  requires rs.len() >= 7usize
  requires out_len.len() >= 1usize
  requires bytes_written.len() >= 1usize
{
  if rs[4usize] < rs[5usize] {
    let ppos: usize = rs[4usize]
    let plen: usize = rs[5usize] - ppos
    if ppos <= push_buf.len() && plen <= push_buf.len() - ppos {
      if !out_write_bytes(out_fd, false, out_buf, out_len, bytes_written, push_buf, ppos, plen) {
        return false
      }
    }
    rs[4usize] = 0usize
    rs[5usize] = 0usize
  }
  if rs[0usize] < rs[1usize] {
    let ipos: usize = rs[0usize]
    let ilen: usize = rs[1usize] - ipos
    if ipos <= in_buf.len() && ilen <= in_buf.len() - ipos {
      if !out_write_bytes(out_fd, false, out_buf, out_len, bytes_written, in_buf, ipos, ilen) {
        return false
      }
    }
    rs[0usize] = 0usize
    rs[1usize] = 0usize
  }
  while rs[2usize] == 0usize {
    if !refill_in(in_fd, in_buf, rs) {
      if rs[3usize] != 0usize {
        return false
      }
      break
    }
    let ilen: usize = rs[1usize]
    if ilen <= in_buf.len() {
      if !out_write_bytes(out_fd, false, out_buf, out_len, bytes_written, in_buf, 0usize, ilen) {
        return false
      }
    }
    rs[0usize] = ilen
  }
  return out_flush(out_fd, out_buf, out_len)
}

// ---------- Core line_no split (SWAR zero-copy batched spans) ----------
// Returns: 0 = ok, 1 = out_of_range (EOF before target), 2 = io_error

fn run_lineno_split(
  in_fd: i32,
  in_buf: &mut [u8],
  push_buf: &mut [u8],
  rs: &mut [usize],
  out_fd: i32,
  out_buf: &mut [u8],
  out_len: &mut [usize],
  bytes_written: &mut [u64],
  curline_box: &mut [u64],
  target: u64,
  done_at_eof: &mut [bool]
) -> i32
  requires rs.len() >= 7usize
  requires out_len.len() >= 1usize
  requires bytes_written.len() >= 1usize
  requires curline_box.len() >= 1usize
  requires done_at_eof.len() >= 1usize
{
  let mut curline: u64 = curline_box[0usize]
  // 1. Drain push_buf first if any pushed-back lines exist
  while curline < target && rs[4usize] < rs[5usize] {
    let start: usize = rs[4usize]
    let pend: usize = rs[5usize]
    if start > pend || pend > push_buf.len() {
      return 2i32
    }
    let mut scan: usize = start
    while curline < target && scan < pend {
      if scan <= pend && pend <= push_buf.len() {
        let nl: usize = find_nl_swar(push_buf, scan, pend)
        if nl < pend {
          scan = nl + 1usize
          curline = curline + 1u64
        } else {
          scan = pend
          break
        }
      } else {
        break
      }
    }
    if scan >= start && scan <= push_buf.len() && start <= push_buf.len() {
      let chunk: usize = scan - start
      if chunk <= push_buf.len() - start {
        if !out_write_bytes(out_fd, false, out_buf, out_len, bytes_written, push_buf, start, chunk) {
          return 2i32
        }
      }
    }
    rs[4usize] = scan
    if rs[4usize] >= rs[5usize] {
      rs[4usize] = 0usize
      rs[5usize] = 0usize
    }
  }
  // 2. Hot zero-copy in_buf SWAR batch loop
  let mut in_mid_line: bool = false
  while curline < target {
    if rs[0usize] >= rs[1usize] {
      if !refill_in(in_fd, in_buf, rs) {
        if rs[3usize] != 0usize {
          return 2i32
        }
        if in_mid_line {
          // Final line lacked trailing newline
          curline = curline + 1u64
          in_mid_line = false
          rs[6usize] = 1usize
          if curline == target {
            done_at_eof[0usize] = true
          }
        }
        break
      }
    }
    let start: usize = rs[0usize]
    let end: usize = rs[1usize]
    if start > end || end > in_buf.len() {
      return 2i32
    }
    let mut scan: usize = start
    while curline < target && scan < end {
      if scan <= end && end <= in_buf.len() {
        let nl: usize = find_nl_swar(in_buf, scan, end)
        if nl < end {
          scan = nl + 1usize
          curline = curline + 1u64
          in_mid_line = false
        } else {
          scan = end
          in_mid_line = true
          break
        }
      } else {
        break
      }
    }
    if scan >= start && scan <= in_buf.len() && start <= in_buf.len() {
      let chunk: usize = scan - start
      if chunk <= in_buf.len() - start {
        if !out_write_bytes(out_fd, false, out_buf, out_len, bytes_written, in_buf, start, chunk) {
          return 2i32
        }
      }
    }
    rs[0usize] = scan
  }
  if !out_flush(out_fd, out_buf, out_len) {
    return 2i32
  }
  curline_box[0usize] = curline
  if curline < target {
    return 1i32
  }
  return 0i32
}

// ---------- Core regex split (/re/[off] and %re%[off]) ----------
// Returns: 0 = ok, 1 = no match, 2 = io/cap error, 3 = regex step limit exceeded

fn read_one_line_raw(
  in_fd: i32,
  in_buf: &mut [u8],
  push_buf: &mut [u8],
  rs: &mut [usize],
  line_buf: &mut [u8],
  out_info: &mut [usize]
) -> i32
  requires rs.len() >= 7usize
  requires out_info.len() >= 5usize
  // out_info: [0]=source(0=in_buf,1=push_buf,2=line_buf), [1]=off, [2]=full_len, [3]=content_len(no NL), [4]=has_nl(0/1)
  // returns: 1=got line, 0=EOF, -1=io error, -2=line too long (>line_buf)
{
  // Try push_buf first
  if rs[4usize] < rs[5usize] {
    let pstart: usize = rs[4usize]
    let pend: usize = rs[5usize]
    if pstart <= pend && pend <= push_buf.len() {
      let nl: usize = find_nl_swar(push_buf, pstart, pend)
      if nl < pend {
        rs[4usize] = nl + 1usize
        if rs[4usize] >= rs[5usize] {
          rs[4usize] = 0usize
          rs[5usize] = 0usize
        }
        out_info[0usize] = 1usize
        out_info[1usize] = pstart
        out_info[2usize] = (nl + 1usize) - pstart
        out_info[3usize] = nl - pstart
        out_info[4usize] = 1usize
        return 1i32
      }
      // Partial line in push_buf -> assemble into line_buf
      let plen: usize = pend - pstart
      if plen > line_buf.len() {
        return -2i32
      }
      copy_slice(line_buf, 0usize, push_buf, pstart, plen)
      rs[4usize] = 0usize
      rs[5usize] = 0usize
      let mut llen: usize = plen
      while true {
        if rs[0usize] >= rs[1usize] {
          if !refill_in(in_fd, in_buf, rs) {
            if rs[3usize] != 0usize {
              return -1i32
            }
            rs[6usize] = 1usize
            out_info[0usize] = 2usize
            out_info[1usize] = 0usize
            out_info[2usize] = llen
            out_info[3usize] = llen
            out_info[4usize] = 0usize
            return 1i32
          }
        }
        let istart: usize = rs[0usize]
        let iend: usize = rs[1usize]
        if istart <= iend && iend <= in_buf.len() {
          let nl2: usize = find_nl_swar(in_buf, istart, iend)
          let take: usize = if nl2 < iend { (nl2 + 1usize) - istart } else { iend - istart }
          if llen > line_buf.len() || take > line_buf.len() - llen || take > in_buf.len() - istart {
            return -2i32
          }
          copy_slice(line_buf, llen, in_buf, istart, take)
          llen = llen + take
          rs[0usize] = istart + take
          if nl2 < iend {
            out_info[0usize] = 2usize
            out_info[1usize] = 0usize
            out_info[2usize] = llen
            out_info[3usize] = llen - 1usize
            out_info[4usize] = 1usize
            return 1i32
          }
        }
      }
    }
  }

  // Fast path: line entirely inside in_buf (ZERO copy!)
  if rs[0usize] >= rs[1usize] {
    if !refill_in(in_fd, in_buf, rs) {
      if rs[3usize] != 0usize {
        return -1i32
      }
      return 0i32
    }
  }
  let istart: usize = rs[0usize]
  let iend: usize = rs[1usize]
  if istart <= iend && iend <= in_buf.len() {
    let nl: usize = find_nl_swar(in_buf, istart, iend)
    if nl < iend {
      rs[0usize] = nl + 1usize
      out_info[0usize] = 0usize
      out_info[1usize] = istart
      out_info[2usize] = (nl + 1usize) - istart
      out_info[3usize] = nl - istart
      out_info[4usize] = 1usize
      return 1i32
    }
    // Line spans buffer boundary -> assemble into line_buf
    let first_len: usize = iend - istart
    if first_len > line_buf.len() {
      return -2i32
    }
    copy_slice(line_buf, 0usize, in_buf, istart, first_len)
    rs[0usize] = iend
    let mut llen: usize = first_len
    while true {
      if !refill_in(in_fd, in_buf, rs) {
        if rs[3usize] != 0usize {
          return -1i32
        }
        rs[6usize] = 1usize
        out_info[0usize] = 2usize
        out_info[1usize] = 0usize
        out_info[2usize] = llen
        out_info[3usize] = llen
        out_info[4usize] = 0usize
        return 1i32
      }
      let s2: usize = rs[0usize]
      let e2: usize = rs[1usize]
      if s2 <= e2 && e2 <= in_buf.len() {
        let nl2: usize = find_nl_swar(in_buf, s2, e2)
        let take: usize = if nl2 < e2 { (nl2 + 1usize) - s2 } else { e2 - s2 }
        if llen > line_buf.len() || take > line_buf.len() - llen || take > in_buf.len() - s2 {
          return -2i32
        }
        copy_slice(line_buf, llen, in_buf, s2, take)
        llen = llen + take
        rs[0usize] = s2 + take
        if nl2 < e2 {
          out_info[0usize] = 2usize
          out_info[1usize] = 0usize
          out_info[2usize] = llen
          out_info[3usize] = llen - 1usize
          out_info[4usize] = 1usize
          return 1i32
        }
      }
    }
  }
  return -1i32
}

fn run_regex_split(
  in_fd: i32,
  in_buf: &mut [u8],
  push_buf: &mut [u8],
  line_buf: &mut [u8],
  rs: &mut [usize],
  out_fd: i32,
  skip: bool,
  out_buf: &mut [u8],
  out_len: &mut [usize],
  bytes_written: &mut [u64],
  curline_box: &mut [u64],
  offset: i64,
  re_mode: usize,
  lit_buf: &[u8],
  lit_meta: &[usize],
  prog_len: usize,
  nfa_op: &[u8],
  nfa_a1: &[u32],
  nfa_a2: &[u32],
  cbits: &[u64],
  cur_pc: &mut [u32],
  nxt_pc: &mut [u32],
  visited: &mut [u32],
  gen_box: &mut [u32],
  eps_stack: &mut [u32],
  bt_pc: &mut [u32],
  bt_sp: &mut [u32],
  bt_caps: &mut [u32],
  ring_data: &mut [u8],
  ring_off: &mut [usize],
  ring_len: &mut [usize],
  info: &mut [usize],
  rm: &mut [usize],
  done_at_eof: &mut [bool]
) -> i32
  requires rs.len() >= 7usize
  requires out_len.len() >= 1usize
  requires bytes_written.len() >= 1usize
  requires curline_box.len() >= 1usize
  requires lit_meta.len() >= 3usize
  requires gen_box.len() >= 1usize
  requires eps_stack.len() >= 1usize
  requires bt_pc.len() >= 1usize
  requires bt_sp.len() >= 1usize
  requires bt_caps.len() >= 20usize
  requires info.len() >= 5usize
  requires rm.len() >= 5usize
  requires done_at_eof.len() >= 1usize
{
  let mut curline: u64 = curline_box[0usize]

  // Fast hot path for offset >= 0 (no ring buffer needed, zero-copy batched spans in in_buf)
  if offset >= 0i64 {
    // Line 1 of this pattern (current line) is ALWAYS consumed without matching (matching Apple csplit!)
    let first_r: i32 = read_one_line_raw(in_fd, in_buf, push_buf, rs, line_buf, info)
    if first_r == -1i32 || first_r == -2i32 {
      return 2i32
    }
    if first_r == 0i32 {
      curline_box[0usize] = curline
      return 1i32
    }
    let fsrc: usize = info[0usize]
    let foff: usize = info[1usize]
    let flen: usize = info[2usize]
    let mut wok: bool = true
    if fsrc == 0usize && foff <= in_buf.len() && flen <= in_buf.len() - foff {
      wok = out_write_bytes(out_fd, skip, out_buf, out_len, bytes_written, in_buf, foff, flen)
    } else if fsrc == 1usize && foff <= push_buf.len() && flen <= push_buf.len() - foff {
      wok = out_write_bytes(out_fd, skip, out_buf, out_len, bytes_written, push_buf, foff, flen)
    } else if fsrc == 2usize && foff <= line_buf.len() && flen <= line_buf.len() - foff {
      wok = out_write_bytes(out_fd, skip, out_buf, out_len, bytes_written, line_buf, foff, flen)
    }
    if !wok {
      return 2i32
    }
    curline = curline + 1u64

    // Search subsequent lines until match
    let mut matched: bool = false
    let mut m_src: usize = 0usize
    let mut m_off: usize = 0usize
    let mut m_len: usize = 0usize
    while !matched {
      // Zero-copy batched scan when push_buf is empty and in_buf has data
      if rs[4usize] >= rs[5usize] && rs[0usize] < rs[1usize] {
        let bstart: usize = rs[0usize]
        let bend: usize = rs[1usize]
        if bstart <= bend && bend <= in_buf.len() {
          let mut scan: usize = bstart
          while scan < bend {
            let mut nl: usize = bend
            if scan <= bend && bend <= in_buf.len() {
              nl = find_nl_swar(in_buf, scan, bend)
            } else {
              break
            }
            if nl >= bend {
              break
            }
            let clen: usize = nl - scan
            let mut mr: i32 = 0i32
            if scan <= in_buf.len() && clen <= in_buf.len() - scan {
              mr = bre_match_line(
                in_buf, scan, clen, re_mode, lit_buf, lit_meta, prog_len,
                nfa_op, nfa_a1, nfa_a2, cbits, cur_pc, nxt_pc, visited, gen_box, eps_stack,
                bt_pc, bt_sp, bt_caps
              )
            }
            if mr < 0i32 {
              return 3i32
            }
            if mr > 0i32 {
              // Flush non-matching prefix [bstart..scan] in one call
              if scan > bstart && bstart <= in_buf.len() && scan <= in_buf.len() {
                let pfx_len: usize = scan - bstart
                if pfx_len <= in_buf.len() - bstart {
                  if !out_write_bytes(out_fd, skip, out_buf, out_len, bytes_written, in_buf, bstart, pfx_len) {
                    return 2i32
                  }
                }
              }
              matched = true
              m_src = 0usize
              m_off = scan
              m_len = (nl + 1usize) - scan
              rs[0usize] = nl + 1usize
              break
            }
            scan = nl + 1usize
            curline = curline + 1u64
          }
          if matched {
            break
          }
          if scan > bstart && bstart <= in_buf.len() && scan <= in_buf.len() {
            let pfx_len: usize = scan - bstart
            if pfx_len <= in_buf.len() - bstart {
              if !out_write_bytes(out_fd, skip, out_buf, out_len, bytes_written, in_buf, bstart, pfx_len) {
                return 2i32
              }
            }
            rs[0usize] = scan
            continue
          }
        }
      }

      let lr: i32 = read_one_line_raw(in_fd, in_buf, push_buf, rs, line_buf, info)
      if lr == -1i32 || lr == -2i32 {
        return 2i32
      }
      if lr == 0i32 {
        break
      }
      let lsrc: usize = info[0usize]
      let loff: usize = info[1usize]
      let lfull: usize = info[2usize]
      let lcnt: usize = info[3usize]
      let mut mr: i32 = 0i32
      if lsrc == 0usize && loff <= in_buf.len() && lcnt <= in_buf.len() - loff {
        mr = bre_match_line(
          in_buf, loff, lcnt, re_mode, lit_buf, lit_meta, prog_len,
          nfa_op, nfa_a1, nfa_a2, cbits, cur_pc, nxt_pc, visited, gen_box, eps_stack,
          bt_pc, bt_sp, bt_caps
        )
      } else if lsrc == 1usize && loff <= push_buf.len() && lcnt <= push_buf.len() - loff {
        mr = bre_match_line(
          push_buf, loff, lcnt, re_mode, lit_buf, lit_meta, prog_len,
          nfa_op, nfa_a1, nfa_a2, cbits, cur_pc, nxt_pc, visited, gen_box, eps_stack,
          bt_pc, bt_sp, bt_caps
        )
      } else if lsrc == 2usize && loff <= line_buf.len() && lcnt <= line_buf.len() - loff {
        mr = bre_match_line(
          line_buf, loff, lcnt, re_mode, lit_buf, lit_meta, prog_len,
          nfa_op, nfa_a1, nfa_a2, cbits, cur_pc, nxt_pc, visited, gen_box, eps_stack,
          bt_pc, bt_sp, bt_caps
        )
      }
      if mr < 0i32 {
        return 3i32
      }
      if mr > 0i32 {
        matched = true
        m_src = lsrc
        m_off = loff
        m_len = lfull
        break
      }
      let mut ok2: bool = true
      if lsrc == 0usize && loff <= in_buf.len() && lfull <= in_buf.len() - loff {
        ok2 = out_write_bytes(out_fd, skip, out_buf, out_len, bytes_written, in_buf, loff, lfull)
      } else if lsrc == 1usize && loff <= push_buf.len() && lfull <= push_buf.len() - loff {
        ok2 = out_write_bytes(out_fd, skip, out_buf, out_len, bytes_written, push_buf, loff, lfull)
      } else if lsrc == 2usize && loff <= line_buf.len() && lfull <= line_buf.len() - loff {
        ok2 = out_write_bytes(out_fd, skip, out_buf, out_len, bytes_written, line_buf, loff, lfull)
      }
      if !ok2 {
        return 2i32
      }
      curline = curline + 1u64
    }

    if !matched {
      if !skip {
        let _f: bool = out_flush(out_fd, out_buf, out_len)
      }
      curline_box[0usize] = curline
      return 1i32
    }

    if offset == 0i64 {
      // Push matched line back cleanly
      if m_src == 0usize {
        if m_off <= rs[0usize] && rs[0usize] - m_off == m_len {
          rs[0usize] = m_off
        } else if m_off <= in_buf.len() && m_len <= in_buf.len() - m_off {
          if !push_prepend(push_buf, rs, in_buf, m_off, m_len) {
            return 2i32
          }
        }
      } else if m_src == 1usize {
        if m_off <= push_buf.len() && m_len <= push_buf.len() - m_off {
          if rs[5usize] == 0usize {
            rs[4usize] = m_off
            rs[5usize] = m_off + m_len
          } else {
            rs[4usize] = m_off
          }
        }
      } else if m_src == 2usize {
        if m_off <= line_buf.len() && m_len <= line_buf.len() - m_off {
          if !push_prepend(push_buf, rs, line_buf, m_off, m_len) {
            return 2i32
          }
        }
      }
      if !skip && !out_flush(out_fd, out_buf, out_len) {
        return 2i32
      }
      curline_box[0usize] = curline
      return 0i32
    }

    // offset > 0: emit matched line plus (offset - 1) additional lines
    let mut mok: bool = true
    if m_src == 0usize && m_off <= in_buf.len() && m_len <= in_buf.len() - m_off {
      mok = out_write_bytes(out_fd, skip, out_buf, out_len, bytes_written, in_buf, m_off, m_len)
    } else if m_src == 1usize && m_off <= push_buf.len() && m_len <= push_buf.len() - m_off {
      mok = out_write_bytes(out_fd, skip, out_buf, out_len, bytes_written, push_buf, m_off, m_len)
    } else if m_src == 2usize && m_off <= line_buf.len() && m_len <= line_buf.len() - m_off {
      mok = out_write_bytes(out_fd, skip, out_buf, out_len, bytes_written, line_buf, m_off, m_len)
    }
    if !mok {
      return 2i32
    }
    curline = curline + 1u64
    let mut extra: i64 = offset - 1i64
    let mut hit_eof_extra: bool = false
    while extra > 0i64 {
      let er: i32 = read_one_line_raw(in_fd, in_buf, push_buf, rs, line_buf, info)
      if er == -1i32 || er == -2i32 {
        return 2i32
      }
      if er == 0i32 {
        hit_eof_extra = true
        break
      }
      let esrc: usize = info[0usize]
      let eoff: usize = info[1usize]
      let efull: usize = info[2usize]
      let mut eok: bool = true
      if esrc == 0usize && eoff <= in_buf.len() && efull <= in_buf.len() - eoff {
        eok = out_write_bytes(out_fd, skip, out_buf, out_len, bytes_written, in_buf, eoff, efull)
      } else if esrc == 1usize && eoff <= push_buf.len() && efull <= push_buf.len() - eoff {
        eok = out_write_bytes(out_fd, skip, out_buf, out_len, bytes_written, push_buf, eoff, efull)
      } else if esrc == 2usize && eoff <= line_buf.len() && efull <= line_buf.len() - eoff {
        eok = out_write_bytes(out_fd, skip, out_buf, out_len, bytes_written, line_buf, eoff, efull)
      }
      if !eok {
        return 2i32
      }
      curline = curline + 1u64
      extra = extra - 1i64
    }
    if !skip && !out_flush(out_fd, out_buf, out_len) {
      return 2i32
    }
    if hit_eof_extra || rs[6usize] != 0usize {
      done_at_eof[0usize] = true
    }
    curline_box[0usize] = curline
    return 0i32
  }

  // Negative offset path: offset < 0
  let want_back_i: i64 = 0i64 - offset
  let max_ring_lines: usize = ring_off.len()
  let keep_lines: usize = if want_back_i > (max_ring_lines as i64) { max_ring_lines } else { want_back_i as usize }
  rm[0usize] = 0usize
  rm[1usize] = 0usize
  rm[2usize] = 0usize
  rm[3usize] = 0usize
  rm[4usize] = keep_lines
  let mut matched_neg: bool = false
  let mut mn_src: usize = 0usize
  let mut mn_off: usize = 0usize
  let mut mn_len: usize = 0usize
  let mut lines_read: u64 = 0u64

  // Read line 1 of this pattern (skipped from matching)
  let nr1: i32 = read_one_line_raw(in_fd, in_buf, push_buf, rs, line_buf, info)
  if nr1 == -1i32 || nr1 == -2i32 {
    return 2i32
  }
  if nr1 == 0i32 {
    curline_box[0usize] = curline
    return 1i32
  }
  let mut rr: i32 = 0i32
  let r1s: usize = info[0usize]
  let r1o: usize = info[1usize]
  let r1l: usize = info[2usize]
  if r1s == 0usize && r1o <= in_buf.len() && r1l <= in_buf.len() - r1o {
    rr = ring_append_line(ring_data, ring_off, ring_len, rm, in_buf, r1o, r1l, out_fd, skip, out_buf, out_len, bytes_written)
  } else if r1s == 1usize && r1o <= push_buf.len() && r1l <= push_buf.len() - r1o {
    rr = ring_append_line(ring_data, ring_off, ring_len, rm, push_buf, r1o, r1l, out_fd, skip, out_buf, out_len, bytes_written)
  } else if r1s == 2usize && r1o <= line_buf.len() && r1l <= line_buf.len() - r1o {
    rr = ring_append_line(ring_data, ring_off, ring_len, rm, line_buf, r1o, r1l, out_fd, skip, out_buf, out_len, bytes_written)
  }
  if rr < 0i32 {
    return 2i32
  }
  lines_read = lines_read + 1u64

  while !matched_neg {
    let lr: i32 = read_one_line_raw(in_fd, in_buf, push_buf, rs, line_buf, info)
    if lr == -1i32 || lr == -2i32 {
      return 2i32
    }
    if lr == 0i32 {
      break
    }
    let lsrc: usize = info[0usize]
    let loff: usize = info[1usize]
    let lfull: usize = info[2usize]
    let lcnt: usize = info[3usize]
    let mut mr: i32 = 0i32
    if lsrc == 0usize && loff <= in_buf.len() && lcnt <= in_buf.len() - loff {
      mr = bre_match_line(
        in_buf, loff, lcnt, re_mode, lit_buf, lit_meta, prog_len,
        nfa_op, nfa_a1, nfa_a2, cbits, cur_pc, nxt_pc, visited, gen_box, eps_stack,
        bt_pc, bt_sp, bt_caps
      )
    } else if lsrc == 1usize && loff <= push_buf.len() && lcnt <= push_buf.len() - loff {
      mr = bre_match_line(
        push_buf, loff, lcnt, re_mode, lit_buf, lit_meta, prog_len,
        nfa_op, nfa_a1, nfa_a2, cbits, cur_pc, nxt_pc, visited, gen_box, eps_stack,
        bt_pc, bt_sp, bt_caps
      )
    } else if lsrc == 2usize && loff <= line_buf.len() && lcnt <= line_buf.len() - loff {
      mr = bre_match_line(
        line_buf, loff, lcnt, re_mode, lit_buf, lit_meta, prog_len,
        nfa_op, nfa_a1, nfa_a2, cbits, cur_pc, nxt_pc, visited, gen_box, eps_stack,
        bt_pc, bt_sp, bt_caps
      )
    }
    if mr < 0i32 {
      return 3i32
    }
    if mr > 0i32 {
      matched_neg = true
      mn_src = lsrc
      mn_off = loff
      mn_len = lfull
      break
    }
    let mut r2: i32 = 0i32
    if lsrc == 0usize && loff <= in_buf.len() && lfull <= in_buf.len() - loff {
      r2 = ring_append_line(ring_data, ring_off, ring_len, rm, in_buf, loff, lfull, out_fd, skip, out_buf, out_len, bytes_written)
    } else if lsrc == 1usize && loff <= push_buf.len() && lfull <= push_buf.len() - loff {
      r2 = ring_append_line(ring_data, ring_off, ring_len, rm, push_buf, loff, lfull, out_fd, skip, out_buf, out_len, bytes_written)
    } else if lsrc == 2usize && loff <= line_buf.len() && lfull <= line_buf.len() - loff {
      r2 = ring_append_line(ring_data, ring_off, ring_len, rm, line_buf, loff, lfull, out_fd, skip, out_buf, out_len, bytes_written)
    }
    if r2 < 0i32 {
      return 2i32
    }
    lines_read = lines_read + 1u64
  }

  if !matched_neg {
    // Flush remaining ring lines before reporting no match (for -k!)
    while rm[3usize] > 0usize {
      let h: usize = rm[2usize]
      if h < ring_off.len() && h < ring_len.len() {
        let loff: usize = ring_off[h]
        let llen: usize = ring_len[h]
        if loff <= ring_data.len() && llen <= ring_data.len() - loff {
          let _ok: bool = out_write_bytes(out_fd, skip, out_buf, out_len, bytes_written, ring_data, loff, llen)
        }
      }
      rm[2usize] = (h + 1usize) % max_ring_lines
      rm[3usize] = rm[3usize] - 1usize
    }
    if !skip {
      let _f: bool = out_flush(out_fd, out_buf, out_len)
    }
    curline_box[0usize] = curline + lines_read
    return 1i32
  }

  // Push matched line back first (prepend)
  if mn_src == 0usize && mn_off <= in_buf.len() && mn_len <= in_buf.len() - mn_off {
    if !push_prepend(push_buf, rs, in_buf, mn_off, mn_len) {
      return 2i32
    }
  } else if mn_src == 1usize && mn_off <= push_buf.len() && mn_len <= push_buf.len() - mn_off {
    if rs[5usize] == 0usize {
      rs[4usize] = mn_off
      rs[5usize] = mn_off + mn_len
    } else {
      rs[4usize] = mn_off
    }
  } else if mn_src == 2usize && mn_off <= line_buf.len() && mn_len <= line_buf.len() - mn_off {
    if !push_prepend(push_buf, rs, line_buf, mn_off, mn_len) {
      return 2i32
    }
  }
  // Push buffered trailing lines (those within |offset| lines before match) back onto push_buf in reverse
  while rm[3usize] > 0usize {
    let last_idx: usize = (rm[2usize] + rm[3usize] - 1usize) % max_ring_lines
    if last_idx < ring_off.len() && last_idx < ring_len.len() {
      let loff: usize = ring_off[last_idx]
      let llen: usize = ring_len[last_idx]
      if loff <= ring_data.len() && llen <= ring_data.len() - loff {
        if !push_prepend(push_buf, rs, ring_data, loff, llen) {
          return 2i32
        }
      }
    }
    rm[3usize] = rm[3usize] - 1usize
  }
  if !skip && !out_flush(out_fd, out_buf, out_len) {
    return 2i32
  }
  let match_line: u64 = curline + lines_read
  let want_u: u64 = want_back_i as u64
  curline_box[0usize] = if match_line >= want_u { match_line - want_u } else { 0u64 }
  return 0i32
}

// ---------- Main entry point ----------

fn main() -> i32 {
  region r {
    let mut errbuf = alloc<u8>(4096usize) in r
    let mut argbuf = alloc<u8>(4096usize) in r
    let mut prefix = alloc<u8>(4096usize) in r
    let mut path_buf = alloc<u8>(4096usize) in r
    let mut file_arg = alloc<u8>(4096usize) in r
    let mut in_buf = alloc<u8>(65536usize) in r
    let mut out_buf = alloc<u8>(65536usize) in r
    let mut push_buf = alloc<u8>(4194304usize) in r
    let mut line_buf = alloc<u8>(4194304usize) in r
    let mut ring_data = alloc<u8>(65536usize) in r
    let mut ring_off = alloc<usize>(256usize) in r
    let mut ring_len = alloc<usize>(256usize) in r
    let mut lit_buf = alloc<u8>(4096usize) in r
    let mut nfa_op = alloc<u8>(2048usize) in r
    let mut nfa_a1 = alloc<u32>(2048usize) in r
    let mut nfa_a2 = alloc<u32>(2048usize) in r
    let mut cbits = alloc<u64>(256usize) in r
    let mut cur_pc = alloc<u32>(2048usize) in r
    let mut nxt_pc = alloc<u32>(2048usize) in r
    let mut visited = alloc<u32>(2048usize) in r
    let mut eps_stack = alloc<u32>(2048usize) in r
    let mut bt_pc = alloc<u32>(512usize) in r
    let mut bt_sp = alloc<u32>(512usize) in r
    let mut bt_caps = alloc<u32>(10240usize) in r
    let mut info = alloc<usize>(5usize) in r
    let mut rm = alloc<usize>(5usize) in r
    let mut rs = alloc<usize>(7usize) in r
    let mut nval = alloc<u64>(1usize) in r
    let mut rval = alloc<u64>(1usize) in r
    let mut off_box = alloc<i64>(1usize) in r
    let mut lval = alloc<u64>(1usize) in r
    let mut curline_box = alloc<u64>(1usize) in r
    let mut done_at_eof = alloc<bool>(1usize) in r
    let mut out_len = alloc<usize>(1usize) in r
    let mut bytes_written = alloc<u64>(1usize) in r
    let mut gen_box = alloc<u32>(1usize) in r
    let mut nfa_len = alloc<usize>(1usize) in r
    let mut lit_meta = alloc<usize>(3usize) in r
    let mut re_mode = alloc<usize>(1usize) in r
    let mut prev_arg = alloc<u8>(4096usize) in r

    // Default prefix = "xx"
    prefix[0usize] = 'x' as u8
    prefix[1usize] = 'x' as u8
    let mut prefix_len: usize = 2usize
    let mut digits: usize = 2usize
    let mut keep: bool = false
    let mut suppress: bool = false

    let argc: i64 = cli_arg_count()
    let mut ai: i64 = 1i64
    let mut end_opts: bool = false
    let mut have_file: bool = false
    let mut file_arg_len: usize = 0usize

    // 1. Parse options before file operand
    while ai < argc {
      let an_i: i64 = cli_arg_bytes(ai as usize, argbuf)
      if an_i < 0i64 || (an_i as usize) >= argbuf.len() {
        emit_err_str(errbuf, "csplit: argument too long\n")
        return 1i32
      }
      let an: usize = an_i as usize
      if !end_opts && an >= 2usize && argbuf[0usize] == ('-' as u8) {
        if str_eq_slice(argbuf, an, "--") {
          end_opts = true
          ai = ai + 1i64
          continue
        }
        if str_eq_slice(argbuf, an, "--help") {
          if emit_help_stdout(out_buf) {
            return 0i32
          }
          emit_err_str(errbuf, "csplit: write error\n")
          return 1i32
        }
        if argbuf[1usize] == ('-' as u8) {
          emit_illegal_opt(errbuf, '-' as u8)
          return 1i32
        }
        let mut ci: usize = 1usize
        let mut consumed_next: bool = false
        while ci < an {
          let ch: u8 = argbuf[ci]
          if ch == ('k' as u8) {
            keep = true
            ci = ci + 1usize
          } else if ch == ('s' as u8) {
            suppress = true
            ci = ci + 1usize
          } else if ch == ('f' as u8) {
            if ci + 1usize < an {
              let voff: usize = ci + 1usize
              let vlen: usize = an - voff
              if vlen >= prefix.len() {
                emit_err_str(errbuf, "csplit: prefix too long\n")
                return 1i32
              }
              if voff <= argbuf.len() && vlen <= argbuf.len() - voff && vlen <= prefix.len() {
                copy_slice(prefix, 0usize, argbuf, voff, vlen)
              }
              prefix_len = vlen
              break
            } else {
              if ai + 1i64 >= argc {
                emit_missing_opt_arg(errbuf, 'f' as u8)
                return 1i32
              }
              let vn_i: i64 = cli_arg_bytes((ai + 1i64) as usize, prefix)
              if vn_i < 0i64 || (vn_i as usize) >= prefix.len() {
                emit_err_str(errbuf, "csplit: prefix too long\n")
                return 1i32
              }
              prefix_len = vn_i as usize
              consumed_next = true
              break
            }
          } else if ch == ('n' as u8) {
            nval[0usize] = 0u64
            if ci + 1usize < an {
              let voff: usize = ci + 1usize
              if !parse_uint_digits(argbuf, voff, an, nval) {
                emit_err_arg(errbuf, argbuf, voff, an - voff, "bad suffix length")
                return 1i32
              }
              if nval[0usize] == 0u64 {
                emit_err_arg(errbuf, argbuf, voff, an - voff, "bad suffix length")
                return 1i32
              }
              if nval[0usize] > 18u64 {
                emit_err_arg(errbuf, argbuf, voff, an - voff, "suffix too long (limit 18)")
                return 1i32
              }
              digits = nval[0usize] as usize
              break
            } else {
              if ai + 1i64 >= argc {
                emit_missing_opt_arg(errbuf, 'n' as u8)
                return 1i32
              }
              let vn_i: i64 = cli_arg_bytes((ai + 1i64) as usize, path_buf)
              if vn_i < 0i64 || (vn_i as usize) >= path_buf.len() {
                emit_err_str(errbuf, "csplit: bad suffix length\n")
                return 1i32
              }
              let vn: usize = vn_i as usize
              if !parse_uint_digits(path_buf, 0usize, vn, nval) {
                emit_err_arg(errbuf, path_buf, 0usize, vn, "bad suffix length")
                return 1i32
              }
              if nval[0usize] == 0u64 {
                emit_err_arg(errbuf, path_buf, 0usize, vn, "bad suffix length")
                return 1i32
              }
              if nval[0usize] > 18u64 {
                emit_err_arg(errbuf, path_buf, 0usize, vn, "suffix too long (limit 18)")
                return 1i32
              }
              digits = nval[0usize] as usize
              consumed_next = true
              break
            }
          } else {
            emit_illegal_opt(errbuf, ch)
            return 1i32
          }
        }
        ai = ai + (if consumed_next { 2i64 } else { 1i64 })
        continue
      }
      if an <= file_arg.len() && an <= argbuf.len() {
        copy_slice(file_arg, 0usize, argbuf, 0usize, an)
      }
      file_arg_len = an
      have_file = true
      ai = ai + 1i64
      break
    }

    if !have_file {
      emit_usage(errbuf)
      return 1i32
    }
    if prefix_len > prefix.len() || file_arg_len > file_arg.len() {
      emit_err_str(errbuf, "csplit: argument too long\n")
      return 1i32
    }
    if prefix_len + digits >= path_buf.len() {
      emit_err_str(errbuf, "csplit: output path too long\n")
      return 1i32
    }

    // 2. Open input file (or stdin) and probe initial read before creating any output file
    let is_stdin: bool = file_arg_len == 1usize && file_arg[0usize] == ('-' as u8)
    let in_fd: i32 = if is_stdin { 0i32 } else { open_readonly(file_arg, file_arg_len) }
    if in_fd < 0i32 {
      emit_err_arg(errbuf, file_arg, 0usize, file_arg_len, "No such file or directory")
      return 1i32
    }
    rs[0usize] = 0usize
    rs[1usize] = 0usize
    rs[2usize] = 0usize
    rs[3usize] = 0usize
    rs[4usize] = 0usize
    rs[5usize] = 0usize
    rs[6usize] = 0usize
    let init_rn: i64 = read_fd_range(in_fd, in_buf, in_buf.len())
    if init_rn < 0i64 {
      if !is_stdin {
        let _c: i32 = close_fd(in_fd)
      }
      emit_err_arg(errbuf, file_arg, 0usize, file_arg_len, "read error")
      return 1i32
    }
    if init_rn == 0i64 {
      rs[2usize] = 1usize
    } else {
      let n0: usize = init_rn as usize
      if n0 <= in_buf.len() {
        rs[1usize] = n0
      } else {
        if !is_stdin {
          let _c: i32 = close_fd(in_fd)
        }
        emit_err_arg(errbuf, file_arg, 0usize, file_arg_len, "read error")
        return 1i32
      }
    }

    // 3. Execute pattern arguments lazily (exact Apple order of errors/outputs/cleanup)
    let max_file_idx: u64 = pow10_minus_1(digits)
    let mut file_num: u64 = 0u64
    let mut files_created: u64 = 0u64
    curline_box[0usize] = 1u64
    let mut last_lineno_target: u64 = 0u64
    done_at_eof[0usize] = false
    out_len[0usize] = 0usize
    bytes_written[0usize] = 0u64
    gen_box[0usize] = 0u32
    nfa_len[0usize] = 0usize
    lit_meta[0usize] = 0usize
    lit_meta[1usize] = 0usize
    lit_meta[2usize] = 0usize
    re_mode[0usize] = 0usize

    // Previous pattern state for {count} repeat
    let mut have_prev: bool = false
    let mut prev_was_repeat: bool = false
    let mut prev_kind: usize = 0usize // 1 = /re/, 2 = %re%, 3 = line_no
    let mut prev_re_off: i64 = 0i64
    let mut prev_line_step: u64 = 0u64
    let mut prev_arg_len: usize = 0usize

    let mut failed: bool = false
    let mut hit_max_files: bool = false

    while ai < argc && !failed && !hit_max_files {
      let an_i: i64 = cli_arg_bytes(ai as usize, argbuf)
      if an_i < 0i64 || (an_i as usize) >= argbuf.len() {
        emit_err_str(errbuf, "csplit: pattern too long\n")
        failed = true
        break
      }
      let an: usize = an_i as usize
      if an == 0usize {
        emit_err_arg(errbuf, argbuf, 0usize, 0usize, "unrecognised pattern")
        failed = true
        break
      }

      let mut cur_kind: usize = 0usize
      let mut cur_re_off: i64 = 0i64
      let mut cur_line_step: u64 = 0u64
      let mut repeats: u64 = 1u64
      let mut is_repeat_arg: bool = false

      let c0: u8 = argbuf[0usize]
      if c0 == ('{' as u8) {
        if !have_prev || prev_was_repeat {
          emit_err_arg(errbuf, argbuf, 0usize, an, "unrecognised pattern")
          failed = true
          break
        }
        if an < 3usize || argbuf[an - 1usize] != ('}' as u8) {
          emit_err_arg(errbuf, argbuf, 0usize, an, "bad repetition count")
          failed = true
          break
        }
        rval[0usize] = 0u64
        let rend: usize = an - 1usize
        let mut r_ok: bool = false
        if 1usize <= rend && rend <= argbuf.len() {
          r_ok = parse_uint_digits(argbuf, 1usize, rend, rval)
        }
        if !r_ok {
          emit_err_arg(errbuf, argbuf, 1usize, an - 1usize, "bad repetition count")
          failed = true
          break
        }
        prev_was_repeat = true
        is_repeat_arg = true
        repeats = rval[0usize]
        cur_kind = prev_kind
        cur_re_off = prev_re_off
        cur_line_step = prev_line_step
        if repeats == 0u64 {
          ai = ai + 1i64
          continue
        }
      } else if c0 == ('/' as u8) || c0 == ('%' as u8) {
        let delim: u8 = c0
        let mut close_i: usize = an
        if 1usize <= an && an <= argbuf.len() {
          close_i = find_closing_delim(argbuf, 1usize, an, delim)
        }
        if close_i >= an {
          emit_err_arg(errbuf, argbuf, 0usize, an, "missing trailing delimiter")
          failed = true
          break
        }
        let pat_len: usize = close_i - 1usize
        if pat_len == 0usize {
          emit_err_arg(errbuf, argbuf, 1usize, 0usize, "bad regular expression")
          failed = true
          break
        }
        off_box[0usize] = 0i64
        let off_start: usize = close_i + 1usize
        let mut off_ok: bool = false
        if off_start <= an && an <= argbuf.len() {
          off_ok = parse_offset(argbuf, off_start, an, off_box)
        }
        if !off_ok {
          emit_err_arg(errbuf, argbuf, close_i + 1usize, an - (close_i + 1usize), "bad offset")
          failed = true
          break
        }
        let mut comp_ok: bool = false
        if 1usize <= argbuf.len() && pat_len <= argbuf.len() - 1usize {
          comp_ok = compile_bre(argbuf, 1usize, pat_len, lit_buf, lit_meta, nfa_op, nfa_a1, nfa_a2, nfa_len, cbits, re_mode)
        }
        if !comp_ok {
          emit_err_arg(errbuf, argbuf, 1usize, pat_len, "bad regular expression")
          failed = true
          break
        }
        cur_kind = if delim == ('/' as u8) { 1usize } else { 2usize }
        cur_re_off = off_box[0usize]
        if an <= prev_arg.len() && an <= argbuf.len() {
          copy_slice(prev_arg, 0usize, argbuf, 0usize, an)
        }
        prev_arg_len = an
        prev_kind = cur_kind
        prev_re_off = cur_re_off
        have_prev = true
        prev_was_repeat = false
      } else if c0 >= ('0' as u8) && c0 <= ('9' as u8) {
        lval[0usize] = 0u64
        let mut l_ok: bool = false
        if an <= argbuf.len() {
          l_ok = parse_uint_digits(argbuf, 0usize, an, lval)
        }
        if !l_ok {
          emit_err_arg(errbuf, argbuf, 0usize, an, "bad line number")
          failed = true
          break
        }
        if lval[0usize] == 0u64 {
          emit_err_arg(errbuf, argbuf, 0usize, an, "bad line number")
          failed = true
          break
        }
        cur_kind = 3usize
        cur_line_step = lval[0usize]
        last_lineno_target = cur_line_step
        if an <= prev_arg.len() && an <= argbuf.len() {
          copy_slice(prev_arg, 0usize, argbuf, 0usize, an)
        }
        prev_arg_len = an
        prev_kind = 3usize
        prev_line_step = cur_line_step
        have_prev = true
        prev_was_repeat = false
      } else {
        emit_err_arg(errbuf, argbuf, 0usize, an, "unrecognised pattern")
        failed = true
        break
      }

      // Execute pattern `repeats` times
      let mut rep_i: u64 = 0u64
      while rep_i < repeats {
        if cur_kind == 3usize {
          let target: u64 = if is_repeat_arg {
            let max_u: u64 = 9223372036854775807u64
            if last_lineno_target > max_u - cur_line_step {
              emit_err_arg(errbuf, prev_arg, 0usize, prev_arg_len, "out of range")
              failed = true
              break
            }
            last_lineno_target + cur_line_step
          } else {
            cur_line_step
          }
          last_lineno_target = target
          if target < curline_box[0usize] {
            let mut tbuf: [u8; 24] = [0u8; 24]
            let tn: usize = b_push_u64(&mut tbuf, 0usize, target)
            emit_err_arg(errbuf, &tbuf, 0usize, tn, "can't go backwards")
            failed = true
            break
          }
          if file_num >= max_file_idx {
            hit_max_files = true
            break
          }
          let out_fd: i32 = open_output_file(path_buf, prefix, prefix_len, digits, file_num)
          if out_fd < 0i32 {
            emit_err_arg(errbuf, path_buf, 0usize, prefix_len + digits, "cannot create file")
            failed = true
            break
          }
          files_created = files_created + 1u64
          out_len[0usize] = 0usize
          bytes_written[0usize] = 0u64
          let rc_ln: i32 = run_lineno_split(
            in_fd, in_buf, push_buf, rs, out_fd, out_buf, out_len,
            bytes_written, curline_box, target, done_at_eof
          )
          let _cf: i32 = close_fd(out_fd)
          if rc_ln == 1i32 {
            let mut tbuf: [u8; 24] = [0u8; 24]
            let tn: usize = b_push_u64(&mut tbuf, 0usize, target)
            emit_err_arg(errbuf, &tbuf, 0usize, tn, "out of range")
            failed = true
            break
          }
          if rc_ln != 0i32 {
            emit_err_str(errbuf, "csplit: write error\n")
            failed = true
            break
          }
          if !emit_count_stdout(suppress, bytes_written[0usize]) {
            emit_err_str(errbuf, "csplit: write error\n")
            failed = true
            break
          }
          file_num = file_num + 1u64
        } else {
          let is_skip: bool = cur_kind == 2usize
          if !is_skip && file_num >= max_file_idx {
            hit_max_files = true
            break
          }
          let mut out_fd: i32 = -1i32
          if !is_skip {
            out_fd = open_output_file(path_buf, prefix, prefix_len, digits, file_num)
            if out_fd < 0i32 {
              emit_err_arg(errbuf, path_buf, 0usize, prefix_len + digits, "cannot create file")
              failed = true
              break
            }
            files_created = files_created + 1u64
          }
          out_len[0usize] = 0usize
          bytes_written[0usize] = 0u64
          let rc_re: i32 = run_regex_split(
            in_fd, in_buf, push_buf, line_buf, rs, out_fd, is_skip,
            out_buf, out_len, bytes_written, curline_box,
            cur_re_off, re_mode[0usize], lit_buf, lit_meta, nfa_len[0usize],
            nfa_op, nfa_a1, nfa_a2, cbits, cur_pc, nxt_pc, visited, gen_box,
            eps_stack, bt_pc, bt_sp, bt_caps, ring_data, ring_off, ring_len, info, rm, done_at_eof
          )
          if !is_skip {
            let _cf: i32 = close_fd(out_fd)
          }
          if rc_re == 1i32 {
            emit_err_arg(errbuf, prev_arg, 1usize, prev_arg_len - 2usize, "no match")
            failed = true
            break
          }
          if rc_re == 3i32 {
            emit_err_arg(errbuf, prev_arg, 1usize, prev_arg_len - 2usize, "regex complexity limit exceeded")
            failed = true
            break
          }
          if rc_re != 0i32 {
            emit_err_str(errbuf, "csplit: I/O or buffer limit error\n")
            failed = true
            break
          }
          if !is_skip {
            if !emit_count_stdout(suppress, bytes_written[0usize]) {
              emit_err_str(errbuf, "csplit: write error\n")
              failed = true
              break
            }
            file_num = file_num + 1u64
          }
        }
        rep_i = rep_i + 1u64
      }
      ai = ai + 1i64
    }

    // 4. Write remainder file (if not failed and not already finished past EOF)
    if !failed && !done_at_eof[0usize] {
      let rem_fd: i32 = open_output_file(path_buf, prefix, prefix_len, digits, file_num)
      if rem_fd < 0i32 {
        emit_err_arg(errbuf, path_buf, 0usize, prefix_len + digits, "cannot create file")
        failed = true
      } else {
        files_created = files_created + 1u64
        out_len[0usize] = 0usize
        bytes_written[0usize] = 0u64
        let dok: bool = dump_remainder(in_fd, in_buf, push_buf, rs, rem_fd, out_buf, out_len, bytes_written)
        let _cf: i32 = close_fd(rem_fd)
        if !dok {
          emit_err_str(errbuf, "csplit: write error\n")
          failed = true
        } else {
          if !emit_count_stdout(suppress, bytes_written[0usize]) {
            emit_err_str(errbuf, "csplit: write error\n")
            failed = true
          }
        }
      }
    }

    if !is_stdin {
      let _ci: i32 = close_fd(in_fd)
    }

    if failed {
      if !keep && prefix_len <= prefix.len() {
        unlink_created_files(path_buf, prefix, prefix_len, digits, files_created)
      }
      return 1i32
    }
    return 0i32
  }
}
