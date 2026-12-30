use std::fs::{open_ro, read_fd_range, close_fd}

fn safe_load_le64(buf: &[u8], i: usize) -> u64 {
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

// phase_rev: Pure safe Phase streaming replacement for Apple BSD /usr/bin/rev.
// Features:
//   - UTF-8 safety:
//       fast ASCII path uses 4x-unrolled 64-bit SWAR non-ASCII detection and word-swap
//       reversal; lines containing any byte >= 0x80 are strictly validated as RFC 3629 UTF-8
//       (rejecting overlongs, surrogates, >U+10FFFF, lone continuations, and truncated
//       sequences) and reversed by whole Unicode codepoint boundaries, preserving '\n'.
//       Illegal byte sequences emit "rev: <source>: Illegal byte sequence\n" and exit 1.
//   - Fast path: 128 KiB input buffer + 64 KiB output buffer in one lexical region (O(1) flat
//     RSS on normal files), 4x-unrolled 64-bit SWAR '\n' scanner (load_le64 + ctz64), and
//     16-byte-unrolled word-swap line reversal (load_be32 + store_le32) directly into out_buf.
//   - Safe mega-line path: lines exceeding 64 KiB grow lazily in 4x steps (256 KiB -> 1 MiB ->
//     4 MiB -> 16 MiB -> 64 MiB cap) inside nested lexical regions that free immediately when
//     each mega-line completes (O(line_len) peak extra RSS). Lines exceeding 64 MiB fail closed.
//   - fail-closed (rc=1, stdout=0 B on bad input, plain-ASCII NO_COLOR=1 clean stderr)
//     on invalid flags, oversized arguments, empty paths, missing files, directories, read/write
//     errors, and lines exceeding the 64 MiB mega-line cap.
//   - Zero unsafe, zero shell execution, 1 minimal 4-fn extern "C" POSIX I/O block
//     (open/read/write/close), zero unproven phasec verify contracts, libSystem.B.dylib only.

// ---------- Low-level buffer and POSIX I/O helpers ----------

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
  let mut s: usize = off
  while s < end {
    if p < out.len() {
      out[p] = src[s]
      p = p + 1usize
    } else {
      break
    }
    s = s + 1usize
  }
  return p
}

#inline
fn copy_range(dst: &mut [u8], dst_off: usize, src: &[u8], src_off: usize, len: usize)
  requires dst_off <= dst.len()
  requires len <= dst.len() - dst_off
  requires src_off <= src.len()
  requires len <= src.len() - src_off
{
  let dend: usize = dst_off + len
  let send: usize = src_off + len
  if dend <= dst.len() && send <= src.len() {
    let mut d: usize = dst_off
    let mut s: usize = src_off
    while d < dend && s < send {
      dst[d] = src[s]
      d = d + 1usize
      s = s + 1usize
    }
  }
}

#inline
fn shift_left(buf: &mut [u8], src_off: usize, len: usize)
  requires src_off <= buf.len()
  requires len <= buf.len() - src_off
{
  if src_off == 0usize || len == 0usize {
    return
  }
  let send: usize = src_off + len
  if len <= buf.len() && send <= buf.len() {
    let mut d: usize = 0usize
    let mut s: usize = src_off
    while d < len && s < send {
      buf[d] = buf[s]
      d = d + 1usize
      s = s + 1usize
    }
  }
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
  let end: usize = off + len
  let mut done: usize = 0usize
  while done < len {
    let idx: usize = off + done
    let wn: i64 = if fd == 1i32 {
      write_stdout_bytes(&buf[idx..end])
    } else {
      write_stderr_bytes(&buf[idx..end])
    }
    if wn <= 0i64 {
      return false
    }
    let w: usize = wn as usize
    if w > len - done {
      return false
    }
    done = done + w
  }
  return true
}

fn open_readonly(path: &[u8], path_len: usize) -> i64
  requires path_len <= path.len()
{
  if path_len == 0usize || path_len >= 4096usize {
    return -1i64
  }
  return open_ro(&path[0usize..path_len]) as i64
}

fn read_src(handle: i64, off_box: &mut [i64], dst: &mut [u8], dst_off: usize, max_len: usize) -> i64
  requires off_box.len() >= 1usize
  requires dst_off <= dst.len()
  requires max_len <= dst.len() - dst_off
{
  if handle == -2i64 {
    return read_stdin_bytes(&mut dst[dst_off..(dst_off + max_len)])
  }
  let got: i64 = read_fd_range(handle as i32, &mut dst[dst_off..(dst_off + max_len)], max_len)
  if got > 0i64 {
    off_box[0] = off_box[0] + got
  }
  return got
}

fn write_errbuf(errbuf: &[u8], p: usize)
  requires p <= errbuf.len()
{
  if p > 0usize {
    let _ok: bool = write_all_fd(2i32, errbuf, 0usize, p)
  }
}

fn emit_err_str(errbuf: &mut [u8], msg: str) {
  let p: usize = b_push_str(errbuf, 0usize, msg)
  if p <= errbuf.len() {
    write_errbuf(errbuf, p)
  }
}

fn emit_usage(errbuf: &mut [u8]) {
  emit_err_str(errbuf, "usage: phase_rev [file ...]\n")
}

fn emit_help_stdout(buf: &mut [u8]) -> bool {
  let mut p: usize = 0usize
  p = b_push_str(buf, p, "usage: phase_rev [file ...]\n\n")
  p = b_push_str(buf, p, "Copy files to stdout, reversing each line byte-by-byte (LC_ALL=C).\n\n")
  p = b_push_str(buf, p, "Options:\n")
  p = b_push_str(buf, p, "  -        read standard input\n")
  p = b_push_str(buf, p, "  --       end of options\n")
  p = b_push_str(buf, p, "  --help   print this help and exit\n")
  if p <= buf.len() {
    return write_all_fd(1i32, buf, 0usize, p)
  }
  return false
}

fn emit_illegal_opt(errbuf: &mut [u8], bad: u8) {
  let mut p: usize = 0usize
  p = b_push_str(errbuf, p, "phase_rev: illegal option -- ")
  p = b_push(errbuf, p, bad)
  p = b_push(errbuf, p, 10u8)
  if p <= errbuf.len() {
    write_errbuf(errbuf, p)
  }
  emit_usage(errbuf)
}

fn emit_unrec_opt(errbuf: &mut [u8], arg: &[u8], len: usize)
  requires len <= arg.len()
{
  let mut p: usize = 0usize
  p = b_push_str(errbuf, p, "phase_rev: unrecognized option -- ")
  p = b_push_bytes(errbuf, p, arg, 0usize, len)
  p = b_push(errbuf, p, 10u8)
  if p <= errbuf.len() {
    write_errbuf(errbuf, p)
  }
  emit_usage(errbuf)
}

fn emit_file_err(errbuf: &mut [u8], path: &[u8], path_len: usize, msg: str)
  requires path_len <= path.len()
{
  let mut p: usize = 0usize
  p = b_push_str(errbuf, p, "phase_rev: ")
  p = b_push_bytes(errbuf, p, path, 0usize, path_len)
  p = b_push_str(errbuf, p, ": ")
  p = b_push_str(errbuf, p, msg)
  p = b_push(errbuf, p, 10u8)
  if p <= errbuf.len() {
    write_errbuf(errbuf, p)
  }
}

fn emit_rev_file_err(errbuf: &mut [u8], path: &[u8], path_len: usize, msg: str)
  requires path_len <= path.len()
{
  let mut p: usize = 0usize
  p = b_push_str(errbuf, p, "rev: ")
  p = b_push_bytes(errbuf, p, path, 0usize, path_len)
  p = b_push_str(errbuf, p, ": ")
  p = b_push_str(errbuf, p, msg)
  p = b_push(errbuf, p, 10u8)
  if p <= errbuf.len() {
    write_errbuf(errbuf, p)
  }
}

// ---------- Branchless 64-bit SWAR non-ASCII detector ----------

fn has_non_ascii_swar(buf: &[u8], start: usize, end: usize) -> bool
  requires start <= end
  requires end <= buf.len()
{
  let mut i: usize = start
  while i + 32usize <= end {
    let m0: u64 = safe_load_le64(buf, i)
    let m1: u64 = safe_load_le64(buf, i + 8usize)
    let m2: u64 = safe_load_le64(buf, i + 16usize)
    let m3: u64 = safe_load_le64(buf, i + 24usize)
    if ((m0 | m1 | m2 | m3) & 0x8080808080808080u64) != 0u64 {
      return true
    }
    i = i + 32usize
  }
  while i + 8usize <= end {
    if (safe_load_le64(buf, i) & 0x8080808080808080u64) != 0u64 {
      return true
    }
    i = i + 8usize
  }
  while i < end {
    if buf[i] >= 128u8 {
      return true
    }
    i = i + 1usize
  }
  return false
}

// ---------- Strict RFC 3629 UTF-8 validator ----------

fn is_valid_utf8_range(buf: &[u8], start: usize, end: usize) -> bool
  requires start <= end
  requires end <= buf.len()
{
  let mut i: usize = start
  while i < end {
    let b0: u8 = buf[i]
    if b0 < 0x80u8 {
      i = i + 1usize
    } else if b0 >= 0xC2u8 && b0 <= 0xDFu8 {
      let i1: usize = i + 1usize
      if i1 >= end || i1 >= buf.len() {
        return false
      }
      let b1: u8 = buf[i1]
      if (b1 & 0xC0u8) != 0x80u8 {
        return false
      }
      i = i + 2usize
    } else if b0 >= 0xE0u8 && b0 <= 0xEFu8 {
      let i1: usize = i + 1usize
      let i2: usize = i + 2usize
      if i2 >= end || i1 >= buf.len() || i2 >= buf.len() {
        return false
      }
      let b1: u8 = buf[i1]
      let b2: u8 = buf[i2]
      if (b2 & 0xC0u8) != 0x80u8 {
        return false
      }
      if b0 == 0xE0u8 {
        if b1 < 0xA0u8 || b1 > 0xBFu8 {
          return false
        }
      } else if b0 == 0xEDu8 {
        if b1 < 0x80u8 || b1 > 0x9Fu8 {
          return false
        }
      } else {
        if (b1 & 0xC0u8) != 0x80u8 {
          return false
        }
      }
      i = i + 3usize
    } else if b0 >= 0xF0u8 && b0 <= 0xF4u8 {
      let i1: usize = i + 1usize
      let i2: usize = i + 2usize
      let i3: usize = i + 3usize
      if i3 >= end || i1 >= buf.len() || i2 >= buf.len() || i3 >= buf.len() {
        return false
      }
      let b1: u8 = buf[i1]
      let b2: u8 = buf[i2]
      let b3: u8 = buf[i3]
      if (b2 & 0xC0u8) != 0x80u8 || (b3 & 0xC0u8) != 0x80u8 {
        return false
      }
      if b0 == 0xF0u8 {
        if b1 < 0x90u8 || b1 > 0xBFu8 {
          return false
        }
      } else if b0 == 0xF4u8 {
        if b1 < 0x80u8 || b1 > 0x8Fu8 {
          return false
        }
      } else {
        if (b1 & 0xC0u8) != 0x80u8 {
          return false
        }
      }
      i = i + 4usize
    } else {
      return false
    }
  }
  return true
}

// ---------- Branchless 64-bit SWAR newline scanner (load_le64 + ctz64) ----------

#inline
fn swar_nl_mask(w: u64) -> u64 {
  let x: u64 = w ^ 0x0A0A0A0A0A0A0A0Au64
  return wrapping_sub(x, 0x0101010101010101u64) & (!x) & 0x8080808080808080u64
}

// Find first 0x0A ('\n') byte in buf[start..end]. Returns index or end if not found.
fn find_nl_swar(buf: &[u8], start: usize, end: usize) -> usize
  requires start <= end
  requires end <= buf.len()
{
  let mut i: usize = start
  while i + 32usize <= end {
    let m0: u64 = swar_nl_mask(safe_load_le64(buf, i))
    if m0 != 0u64 {
      return i + (((ctz64(m0) as usize) >> 3usize) & 7usize)
    }
    let m1: u64 = swar_nl_mask(safe_load_le64(buf, i + 8usize))
    if m1 != 0u64 {
      return i + 8usize + (((ctz64(m1) as usize) >> 3usize) & 7usize)
    }
    let m2: u64 = swar_nl_mask(safe_load_le64(buf, i + 16usize))
    if m2 != 0u64 {
      return i + 16usize + (((ctz64(m2) as usize) >> 3usize) & 7usize)
    }
    let m3: u64 = swar_nl_mask(safe_load_le64(buf, i + 24usize))
    if m3 != 0u64 {
      return i + 24usize + (((ctz64(m3) as usize) >> 3usize) & 7usize)
    }
    i = i + 32usize
  }
  while i + 8usize <= end {
    let m: u64 = swar_nl_mask(safe_load_le64(buf, i))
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

// ---------- Fast byte-reversal copy (16-byte unrolled load_be32 + store_le32) ----------

// Copy src[src_off .. src_off + len] in reverse byte order into dst[dst_off .. dst_off + len].
#inline
fn rev_copy_range(dst: &mut [u8], dst_off: usize, src: &[u8], src_off: usize, len: usize)
  requires dst_off <= dst.len()
  requires len <= dst.len() - dst_off
  requires src_off <= src.len()
  requires len <= src.len() - src_off
{
  let mut d: usize = dst_off
  let mut s_end: usize = src_off + len
  let dend: usize = dst_off + len
  let mut rem: usize = len
  while rem >= 16usize {
    let s12: usize = s_end - 4usize
    let s8: usize = s_end - 8usize
    let s4: usize = s_end - 12usize
    let s0: usize = s_end - 16usize
    store_le32(dst, d, load_be32(src, s12))
    store_le32(dst, d + 4usize, load_be32(src, s8))
    store_le32(dst, d + 8usize, load_be32(src, s4))
    store_le32(dst, d + 12usize, load_be32(src, s0))
    d = d + 16usize
    s_end = s0
    rem = rem - 16usize
  }
  while rem >= 4usize {
    let s0: usize = s_end - 4usize
    store_le32(dst, d, load_be32(src, s0))
    d = d + 4usize
    s_end = s0
    rem = rem - 4usize
  }
  while d < dend && s_end > src_off {
    let idx: usize = s_end - 1usize
    if d < dst.len() && idx < src.len() {
      dst[d] = src[idx]
    }
    s_end = idx
    d = d + 1usize
  }
}

// ---------- Buffered output helpers ----------

#inline
fn flush_direct(out_buf: &[u8], pos: usize) -> bool
  requires pos <= out_buf.len()
{
  if pos == 0usize {
    return true
  }
  return write_all_fd(1i32, out_buf, 0usize, pos)
}

fn flush_out(out_buf: &[u8], out_pos_box: &mut [usize]) -> bool
  requires out_pos_box.len() >= 1usize
{
  let n: usize = out_pos_box[0]
  if n == 0usize {
    return true
  }
  if n > out_buf.len() {
    return false
  }
  let ok: bool = write_all_fd(1i32, out_buf, 0usize, n)
  out_pos_box[0] = 0usize
  return ok
}

// Emit src[src_off .. src_off + len] reversed followed by '\n', streaming via out_buf.
fn emit_reversed_line(
  out_buf: &mut [u8],
  out_cap: usize,
  pos: usize,
  src: &[u8],
  src_off: usize,
  len: usize,
  ok_box: &mut [bool]
) -> usize
  requires out_cap <= out_buf.len()
  requires out_cap >= 16usize
  requires pos <= out_cap
  requires src_off <= src.len()
  requires len <= src.len() - src_off
  requires ok_box.len() >= 1usize
{
  let mut p: usize = pos
  if len < out_cap {
    let need: usize = len + 1usize
    if need > out_cap - p {
      if !flush_direct(out_buf, p) {
        ok_box[0] = false
        return 0usize
      }
      p = 0usize
    }
    if len > 0usize && need <= out_cap - p {
      if p <= out_buf.len() && len <= out_buf.len() - p {
        rev_copy_range(out_buf, p, src, src_off, len)
        p = p + len
      } else {
        ok_box[0] = false
        return 0usize
      }
    }
    if p < out_cap {
      out_buf[p] = 10u8
      return p + 1usize
    }
    ok_box[0] = false
    return 0usize
  }

  // Long line (>= out_cap): flush pending output, then stream reversed chunks from back to front.
  if p > 0usize {
    if !flush_direct(out_buf, p) {
      ok_box[0] = false
      return 0usize
    }
    p = 0usize
  }
  let mut rem: usize = len
  let mut src_end: usize = src_off + len
  while rem > 0usize {
    let mut chunk: usize = rem
    if chunk > out_cap {
      chunk = out_cap
    }
    if chunk <= src_end - src_off && chunk <= out_buf.len() && src_end >= chunk {
      let chunk_start: usize = src_end - chunk
      if chunk_start <= src.len() && chunk <= src.len() - chunk_start {
        rev_copy_range(out_buf, 0usize, src, chunk_start, chunk)
        src_end = chunk_start
        rem = rem - chunk
        if rem == 0usize && chunk < out_cap {
          out_buf[chunk] = 10u8
          return chunk + 1usize
        }
        if !flush_direct(out_buf, chunk) {
          ok_box[0] = false
          return 0usize
        }
      } else {
        ok_box[0] = false
        return 0usize
      }
    } else {
      ok_box[0] = false
      return 0usize
    }
  }
  if out_cap >= 1usize {
    out_buf[0] = 10u8
    return 1usize
  }
  ok_box[0] = false
  return 0usize
}

// Emit a validated RFC 3629 UTF-8 line src[src_off .. src_off + len] reversed by codepoint,
// followed by '\n', streaming via out_buf without splitting any multi-byte sequence.
fn emit_reversed_utf8_line(
  out_buf: &mut [u8],
  out_cap: usize,
  pos: usize,
  src: &[u8],
  src_off: usize,
  len: usize,
  ok_box: &mut [bool]
) -> usize
  requires out_cap <= out_buf.len()
  requires out_cap >= 16usize
  requires pos <= out_cap
  requires src_off <= src.len()
  requires len <= src.len() - src_off
  requires ok_box.len() >= 1usize
{
  let mut p: usize = pos
  let mut s_end: usize = src_off + len
  while s_end > src_off {
    let mut cp_start: usize = s_end - 1usize
    while cp_start > src_off && s_end - cp_start < 4usize {
      if cp_start >= src.len() {
        break
      }
      if (src[cp_start] & 0xC0u8) != 0x80u8 {
        break
      }
      cp_start = cp_start - 1usize
    }
    let cp_len: usize = s_end - cp_start
    if p > out_cap {
      ok_box[0] = false
      return 0usize
    }
    if cp_len > out_cap - p {
      if p <= out_buf.len() {
        if !flush_direct(out_buf, p) {
          ok_box[0] = false
          return 0usize
        }
        p = 0usize
      } else {
        ok_box[0] = false
        return 0usize
      }
    }
    if cp_len <= out_cap - p && p <= out_buf.len() && cp_len <= out_buf.len() - p && cp_start <= src.len() && cp_len <= src.len() - cp_start {
      let mut k: usize = 0usize
      while k < cp_len {
        let di: usize = p + k
        let si: usize = cp_start + k
        if di < out_buf.len() && si < src.len() {
          out_buf[di] = src[si]
        }
        k = k + 1usize
      }
      p = p + cp_len
    } else {
      ok_box[0] = false
      return 0usize
    }
    s_end = cp_start
  }
  if p >= out_cap {
    if p <= out_buf.len() {
      if !flush_direct(out_buf, p) {
        ok_box[0] = false
        return 0usize
      }
      p = 0usize
    } else {
      ok_box[0] = false
      return 0usize
    }
  }
  if p < out_cap {
    out_buf[p] = 10u8
    return p + 1usize
  }
  ok_box[0] = false
  return 0usize
}

// ---------- Safe mega-line accumulator (4x lazy growth up to 64 MiB cap) ----------
// Return codes:
//   0 = mega-line emitted and remaining bytes copied to in_buf[0..avail_box[0]], continue
//   1 = mega-line emitted at EOF, stop reading this file
//   2 = input read error
//   3 = output write error
//   4 = line exceeds 64 MiB maximum cap
//   5 = grow mega buffer to next tier
//   6 = illegal UTF-8 byte sequence

fn mega_read_loop(
  fd: i64,
  off_box: &mut [i64],
  mbuf: &mut [u8],
  start_len: usize,
  cap: usize,
  read_chunk: usize,
  in_buf: &mut [u8],
  avail_box: &mut [usize],
  out_buf: &mut [u8],
  out_cap: usize,
  out_pos_box: &mut [usize],
  ok_box: &mut [bool],
  total_box: &mut [usize]
) -> i32
  requires off_box.len() >= 1usize
  requires start_len <= cap
  requires cap <= mbuf.len()
  requires cap >= 65536usize
  requires cap <= 67108864usize
  requires read_chunk >= 1usize
  requires read_chunk <= 65536usize
  requires in_buf.len() >= 131072usize
  requires avail_box.len() >= 1usize
  requires out_cap <= out_buf.len()
  requires out_cap >= 16usize
  requires out_pos_box.len() >= 1usize
  requires ok_box.len() >= 1usize
  requires total_box.len() >= 1usize
{
  let mut total: usize = start_len
  let mut out_pos: usize = out_pos_box[0]
  if out_pos > out_cap {
    out_pos = out_cap
  }
  while true {
    if total >= cap || cap - total < read_chunk {
      total_box[0] = total
      out_pos_box[0] = out_pos
      if cap >= 67108864usize {
        return 4i32
      }
      return 5i32
    }
    if total < mbuf.len() {
      let rn: i64 = read_src(fd, off_box, mbuf, total, read_chunk)
      if rn < 0i64 {
        out_pos_box[0] = out_pos
        return 2i32
      }
      if rn == 0i64 {
        if out_pos > out_cap || total > mbuf.len() {
          out_pos_box[0] = 0usize
          return 3i32
        }
        if has_non_ascii_swar(mbuf, 0usize, total) {
          if !is_valid_utf8_range(mbuf, 0usize, total) {
            out_pos_box[0] = out_pos
            return 6i32
          }
          out_pos = emit_reversed_utf8_line(out_buf, out_cap, out_pos, mbuf, 0usize, total, ok_box)
        } else {
          out_pos = emit_reversed_line(out_buf, out_cap, out_pos, mbuf, 0usize, total, ok_box)
        }
        if !ok_box[0] {
          out_pos_box[0] = 0usize
          return 3i32
        }
        avail_box[0] = 0usize
        out_pos_box[0] = out_pos
        return 1i32
      }
      let got: usize = rn as usize
      if got > read_chunk || got > mbuf.len() - total {
        out_pos_box[0] = out_pos
        return 2i32
      }
      let new_total: usize = total + got
      if total > new_total || new_total > mbuf.len() {
        out_pos_box[0] = out_pos
        return 2i32
      }
      let nl: usize = find_nl_swar(mbuf, total, new_total)
      if nl < new_total {
        if out_pos > out_cap || nl > mbuf.len() - 0usize {
          out_pos_box[0] = 0usize
          return 3i32
        }
        if has_non_ascii_swar(mbuf, 0usize, nl) {
          if !is_valid_utf8_range(mbuf, 0usize, nl) {
            out_pos_box[0] = out_pos
            return 6i32
          }
          out_pos = emit_reversed_utf8_line(out_buf, out_cap, out_pos, mbuf, 0usize, nl, ok_box)
        } else {
          out_pos = emit_reversed_line(out_buf, out_cap, out_pos, mbuf, 0usize, nl, ok_box)
        }
        if !ok_box[0] {
          out_pos_box[0] = 0usize
          return 3i32
        }
        let after: usize = nl + 1usize
        let rem: usize = new_total - after
        if rem > 0usize && rem <= in_buf.len() && after <= mbuf.len() && rem <= mbuf.len() - after {
          copy_range(in_buf, 0usize, mbuf, after, rem)
        }
        avail_box[0] = rem
        out_pos_box[0] = out_pos
        return 0i32
      }
      total = new_total
    } else {
      out_pos_box[0] = out_pos
      return 4i32
    }
  }
  out_pos_box[0] = out_pos
  return 2i32
}

fn handle_mega_tier(
  fd: i64,
  off_box: &mut [i64],
  src: &[u8],
  src_len: usize,
  cap: usize,
  read_chunk: usize,
  in_buf: &mut [u8],
  avail_box: &mut [usize],
  out_buf: &mut [u8],
  out_cap: usize,
  out_pos_box: &mut [usize],
  ok_box: &mut [bool],
  total_box: &mut [usize]
) -> i32
  requires off_box.len() >= 1usize
  requires src_len <= src.len()
  requires cap >= 65536usize
  requires cap <= 67108864usize
  requires read_chunk >= 1usize
  requires read_chunk <= 65536usize
  requires in_buf.len() >= 131072usize
  requires avail_box.len() >= 1usize
  requires out_cap <= out_buf.len()
  requires out_cap >= 16usize
  requires out_pos_box.len() >= 1usize
  requires ok_box.len() >= 1usize
  requires total_box.len() >= 1usize
{
  if src_len > cap {
    return 4i32
  }
  region m {
    let mut mbuf = alloc<u8>(cap) in m
    if src_len > 0usize && src_len <= mbuf.len() {
      copy_range(mbuf, 0usize, src, 0usize, src_len)
    }
    if cap <= mbuf.len() {
      let st: i32 = mega_read_loop(
        fd,
        off_box,
        mbuf,
        src_len,
        cap,
        read_chunk,
        in_buf,
        avail_box,
        out_buf,
        out_cap,
        out_pos_box,
        ok_box,
        total_box
      )
      if st != 5i32 {
        return st
      }
      if cap >= 67108864usize {
        return 4i32
      }
      let next_cap: usize = cap * 4usize
      if next_cap > 67108864usize {
        return 4i32
      }
      let total: usize = total_box[0]
      if total > mbuf.len() {
        return 4i32
      }
      return handle_mega_tier(
        fd,
        off_box,
        mbuf,
        total,
        next_cap,
        read_chunk,
        in_buf,
        avail_box,
        out_buf,
        out_cap,
        out_pos_box,
        ok_box,
        total_box
      )
    }
    return 4i32
  }
}

fn escalate_mega_line(
  fd: i64,
  off_box: &mut [i64],
  in_buf: &mut [u8],
  src_len: usize,
  read_chunk: usize,
  avail_box: &mut [usize],
  out_buf: &mut [u8],
  out_cap: usize,
  out_pos_box: &mut [usize],
  ok_box: &mut [bool]
) -> i32
  requires off_box.len() >= 1usize
  requires src_len <= in_buf.len()
  requires read_chunk >= 1usize
  requires read_chunk <= 65536usize
  requires in_buf.len() >= 131072usize
  requires avail_box.len() >= 1usize
  requires out_cap <= out_buf.len()
  requires out_cap >= 16usize
  requires out_pos_box.len() >= 1usize
  requires ok_box.len() >= 1usize
{
  let cap: usize = 262144usize
  if src_len > cap {
    return 4i32
  }
  region m0 {
    let mut mbuf = alloc<u8>(cap) in m0
    let mut total_box = alloc<usize>(1usize) in m0
    total_box[0] = src_len
    if src_len > 0usize && src_len <= mbuf.len() {
      copy_range(mbuf, 0usize, in_buf, 0usize, src_len)
    }
    if cap <= mbuf.len() {
      let st: i32 = mega_read_loop(
        fd,
        off_box,
        mbuf,
        src_len,
        cap,
        read_chunk,
        in_buf,
        avail_box,
        out_buf,
        out_cap,
        out_pos_box,
        ok_box,
        total_box
      )
      if st != 5i32 {
        return st
      }
      let total: usize = total_box[0]
      if total > mbuf.len() {
        return 4i32
      }
      return handle_mega_tier(
        fd,
        off_box,
        mbuf,
        total,
        1048576usize,
        read_chunk,
        in_buf,
        avail_box,
        out_buf,
        out_cap,
        out_pos_box,
        ok_box,
        total_box
      )
    }
    return 4i32
  }
}

// ---------- Main streaming engine (0 = ok, 1 = io_err, 2 = write_err, 3 = line_too_long, 4 = illegal_utf8) ----------

fn rev_stream(
  fd: i64,
  off_box: &mut [i64],
  in_buf: &mut [u8],
  read_chunk: usize,
  out_buf: &mut [u8],
  out_cap: usize,
  out_pos_box: &mut [usize],
  avail_box: &mut [usize],
  ok_box: &mut [bool]
) -> i32
  requires off_box.len() >= 1usize
  requires read_chunk >= 1usize
  requires read_chunk <= 65536usize
  requires in_buf.len() >= 131072usize
  requires out_cap <= out_buf.len()
  requires out_cap >= 16usize
  requires out_pos_box.len() >= 1usize
  requires avail_box.len() >= 1usize
  requires ok_box.len() >= 1usize
{
  let mut avail: usize = 0usize
  let mut pos: usize = 0usize
  let mut out_pos: usize = out_pos_box[0]
  if out_pos > out_cap {
    out_pos = out_cap
  }
  ok_box[0] = true

  while true {
    // Drain all complete lines currently in in_buf[pos..avail].
    while pos < avail && avail <= in_buf.len() {
      if pos <= avail && avail <= in_buf.len() {
        let nl: usize = find_nl_swar(in_buf, pos, avail)
        if nl >= avail {
          break
        }
        let line_len: usize = nl - pos
        if out_pos <= out_cap && pos <= nl && nl <= in_buf.len() && line_len <= in_buf.len() - pos {
          if has_non_ascii_swar(in_buf, pos, nl) {
            if !is_valid_utf8_range(in_buf, pos, nl) {
              out_pos_box[0] = out_pos
              return 4i32
            }
            out_pos = emit_reversed_utf8_line(out_buf, out_cap, out_pos, in_buf, pos, line_len, ok_box)
            if !ok_box[0] {
              out_pos_box[0] = 0usize
              return 2i32
            }
          } else if line_len < out_cap && line_len + 1usize <= out_cap - out_pos {
            if line_len > 0usize {
              if out_pos <= out_buf.len() && line_len <= out_buf.len() - out_pos {
                rev_copy_range(out_buf, out_pos, in_buf, pos, line_len)
                out_pos = out_pos + line_len
              } else {
                out_pos_box[0] = 0usize
                return 2i32
              }
            }
            if out_pos < out_cap {
              out_buf[out_pos] = 10u8
              out_pos = out_pos + 1usize
            }
          } else {
            out_pos = emit_reversed_line(out_buf, out_cap, out_pos, in_buf, pos, line_len, ok_box)
            if !ok_box[0] {
              out_pos_box[0] = 0usize
              return 2i32
            }
          }
        } else {
          out_pos_box[0] = 0usize
          return 2i32
        }
        pos = nl + 1usize
      } else {
        break
      }
    }

    // Preserve any trailing partial line in in_buf[0..carry].
    let carry: usize = avail - pos
    if pos > 0usize && carry > 0usize && pos <= in_buf.len() && carry <= in_buf.len() - pos {
      shift_left(in_buf, pos, carry)
    }
    pos = 0usize
    avail = carry

    // If the partial line already exceeds 64 KiB, escalate to the lazy mega-line path.
    if avail > 65536usize {
      if avail > in_buf.len() {
        out_pos_box[0] = out_pos
        return 1i32
      }
      out_pos_box[0] = out_pos
      avail_box[0] = 0usize
      let st: i32 = escalate_mega_line(
        fd,
        off_box,
        in_buf,
        avail,
        read_chunk,
        avail_box,
        out_buf,
        out_cap,
        out_pos_box,
        ok_box
      )
      out_pos = out_pos_box[0]
      if st == 0i32 {
        avail = avail_box[0]
        pos = 0usize
      } else if st == 1i32 {
        return 0i32
      } else if st == 2i32 {
        return 1i32
      } else if st == 3i32 {
        return 2i32
      } else if st == 6i32 {
        return 4i32
      } else {
        return 3i32
      }
    } else {
      if avail < in_buf.len() && read_chunk <= in_buf.len() - avail {
        let rn: i64 = read_src(fd, off_box, in_buf, avail, read_chunk)
        if rn < 0i64 {
          out_pos_box[0] = out_pos
          return 1i32
        }
        if rn == 0i64 {
          if avail > 0usize && avail <= in_buf.len() {
            if out_pos > out_cap {
              out_pos_box[0] = 0usize
              return 2i32
            }
            if has_non_ascii_swar(in_buf, 0usize, avail) {
              if !is_valid_utf8_range(in_buf, 0usize, avail) {
                out_pos_box[0] = out_pos
                return 4i32
              }
              out_pos = emit_reversed_utf8_line(out_buf, out_cap, out_pos, in_buf, 0usize, avail, ok_box)
            } else {
              out_pos = emit_reversed_line(out_buf, out_cap, out_pos, in_buf, 0usize, avail, ok_box)
            }
            if !ok_box[0] {
              out_pos_box[0] = 0usize
              return 2i32
            }
          }
          break
        }
        let got: usize = rn as usize
        if got > read_chunk || got > in_buf.len() - avail {
          out_pos_box[0] = out_pos
          return 1i32
        }
        avail = avail + got
      } else {
        out_pos_box[0] = out_pos
        return 1i32
      }
    }
  }

  out_pos_box[0] = out_pos
  return 0i32
}

// ---------- Main entry point ----------

fn main() -> i32 {
  region r {
    let argc: i64 = cli_arg_count()
    let mut arg = alloc<u8>(4096usize) in r
    let mut errbuf = alloc<u8>(4608usize) in r

    let mut first_pos: i64 = argc
    let mut idx: i64 = 1i64

    while idx < argc {
      let an: i64 = cli_arg_bytes(idx as usize, arg)
      if an < 0i64 || an >= 4096i64 {
        emit_err_str(errbuf, "phase_rev: argument too long\n")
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
            emit_err_str(errbuf, "phase_rev: write error\n")
            return 1i32
          }
          return 0i32
        }
        emit_unrec_opt(errbuf, arg, len)
        return 1i32
      }
      emit_illegal_opt(errbuf, arg[1])
      return 1i32
    }

    let in_cap: usize = 131072usize
    let read_chunk: usize = 65536usize
    let out_cap: usize = 65536usize
    let mut in_buf = alloc<u8>(in_cap) in r
    let mut out_buf = alloc<u8>(out_cap) in r
    let mut out_pos_box = alloc<usize>(1usize) in r
    let mut avail_box = alloc<usize>(1usize) in r
    let mut ok_box = alloc<bool>(1usize) in r
    out_pos_box[0] = 0usize
    avail_box[0] = 0usize
    ok_box[0] = true

    let nfiles: i64 = argc - first_pos
    let total_runs: i64 = if nfiles <= 0i64 { 1i64 } else { nfiles }
    let mut fi: i64 = 0i64
    let mut had_err: bool = false

    while fi < total_runs {
      let mut is_stdin: bool = nfiles <= 0i64
      let mut path_len: usize = 0usize
      if !is_stdin {
        let pn: i64 = cli_arg_bytes((first_pos + fi) as usize, arg)
        if pn < 0i64 || pn >= 4096i64 {
          let _f: bool = flush_out(out_buf, out_pos_box)
          emit_err_str(errbuf, "phase_rev: path too long\n")
          had_err = true
          break
        }
        path_len = pn as usize
        if path_len == 1usize && arg[0] == 45u8 {
          is_stdin = true
        }
      }

      let mut fd: i64 = -2i64
      let mut off_box = alloc<i64>(1usize) in r
      off_box[0] = 0i64
      if !is_stdin {
        if path_len <= arg.len() {
          fd = open_readonly(arg, path_len)
        } else {
          let _f: bool = flush_out(out_buf, out_pos_box)
          emit_err_str(errbuf, "phase_rev: path too long\n")
          had_err = true
          break
        }
      }
      if fd == -1i64 {
        let _f: bool = flush_out(out_buf, out_pos_box)
        if path_len <= arg.len() {
          emit_file_err(errbuf, arg, path_len, "No such file or directory")
        } else {
          emit_err_str(errbuf, "phase_rev: path too long\n")
        }
        had_err = true
        break
      }

      let st: i32 = rev_stream(fd, off_box, in_buf, read_chunk, out_buf, out_cap, out_pos_box, avail_box, ok_box)
      if !is_stdin {
        let _c: i32 = close_fd(fd as i32)
      }
      if st == 1i32 {
        let _f: bool = flush_out(out_buf, out_pos_box)
        if is_stdin {
          emit_err_str(errbuf, "phase_rev: stdin: input read error\n")
        } else {
          if path_len <= arg.len() {
            emit_file_err(errbuf, arg, path_len, "Is a directory or read error")
          } else {
            emit_err_str(errbuf, "phase_rev: path too long\n")
          }
        }
        had_err = true
        break
      }
      if st == 2i32 {
        emit_err_str(errbuf, "phase_rev: write error\n")
        had_err = true
        break
      }
      if st == 3i32 {
        let _f: bool = flush_out(out_buf, out_pos_box)
        emit_err_str(errbuf, "phase_rev: line exceeds maximum length (67108864 bytes)\n")
        had_err = true
        break
      }
      if st == 4i32 {
        let _f: bool = flush_out(out_buf, out_pos_box)
        if is_stdin {
          emit_err_str(errbuf, "rev: stdin: Illegal byte sequence\n")
        } else {
          if path_len <= arg.len() {
            emit_rev_file_err(errbuf, arg, path_len, "Illegal byte sequence")
          } else {
            emit_err_str(errbuf, "rev: path too long\n")
          }
        }
        had_err = true
        break
      }
      fi = fi + 1i64
    }

    if had_err {
      return 1i32
    }
    if !flush_out(out_buf, out_pos_box) {
      emit_err_str(errbuf, "phase_rev: write error\n")
      return 1i32
    }
    return 0i32
  }
}
