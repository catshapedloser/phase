use std::fs::{open_ro, read_fd_range, close_fd}

// phase_comm: Pure safe Phase streaming replacement for Apple BSD /usr/bin/comm.
// Features:
//   - Full Apple /usr/bin/comm parity under LC_ALL=C:
//       -1 (suppress column 1), -2 (suppress column 2), -3 (suppress column 3),
//       -i (ASCII case-insensitive comparison using tolower order, col 3 prints file1 line),
//       combined short flags (-12, -23, -13, -123, -12i, repeated flags),
//       -- end-of-options, --help, "-" stdin for file1 OR file2.
//   - fail-closed (rc=1, stdout=0 B, NO_COLOR=1 clean ASCII stderr) on invalid flags,
//     wrong operand count, both operands "-", missing/unreadable files, directories, and I/O errors.
//   - Streaming O(1) RSS: 64 KiB input buffers per file + 64 KiB output buffer + dynamic
//     mega-line overflow buffers (up to 64 MiB per line) with zero-copy fast path.
//   - Branchless 64-bit SWAR newline scan (load_le64 + ctz64), big-endian 8-byte SWAR
//     lexicographical compare (load_be64), and branchless 8-byte SWAR ASCII tolower for -i.
//   - Missing trailing LF parity (always emits LF), duplicate lines, empty files,
//     binary-safe embedded NUL handling (no C-string truncation).
//   - Zero unsafe, zero system()/popen(), 1 minimal extern "C" POSIX I/O block,
//     zero unproven phasec verify contracts, libSystem.B.dylib only.

// Zero extern "C", zero unsafe: uses safe Phase runtime I/O and mmap builtins.

fn comm_load_le64(buf: &[u8], off: usize) -> u64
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

fn comm_load_be64(buf: &[u8], off: usize) -> u64
  requires off + 8usize <= buf.len()
{
  let b0: u64 = (buf[off] as u64) << 56u64
  let b1: u64 = (buf[off + 1usize] as u64) << 48u64
  let b2: u64 = (buf[off + 2usize] as u64) << 40u64
  let b3: u64 = (buf[off + 3usize] as u64) << 32u64
  let b4: u64 = (buf[off + 4usize] as u64) << 24u64
  let b5: u64 = (buf[off + 5usize] as u64) << 16u64
  let b6: u64 = (buf[off + 6usize] as u64) << 8u64
  let b7: u64 = buf[off + 7usize] as u64
  return b0 | b1 | b2 | b3 | b4 | b5 | b6 | b7
}

// ---------- Low-level buffer, stderr & file helpers ----------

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

fn write_errbuf(errbuf: &[u8], p: usize) {
  if p > 0usize && p <= errbuf.len() {
    let _ok: bool = write_all_fd(2i32, errbuf, 0usize, p)
  }
}

fn emit_err_str(errbuf: &mut [u8], msg: str) {
  let p: usize = b_push_str(errbuf, 0usize, msg)
  write_errbuf(errbuf, p)
}

fn emit_usage(errbuf: &mut [u8]) {
  emit_err_str(errbuf, "usage: phase_comm [-123i] file1 file2\n")
}

fn emit_help_stdout(buf: &mut [u8]) -> bool {
  let mut p: usize = 0usize
  p = b_push_str(buf, p, "usage: phase_comm [-123i] file1 file2\n")
  p = b_push_str(buf, p, "\nSelect or reject lines common to two sorted files (LC_ALL=C).\n")
  p = b_push_str(buf, p, "\nOptions:\n")
  p = b_push_str(buf, p, "  -1        suppress column 1 (lines unique to file1)\n")
  p = b_push_str(buf, p, "  -2        suppress column 2 (lines unique to file2)\n")
  p = b_push_str(buf, p, "  -3        suppress column 3 (lines common to both files)\n")
  p = b_push_str(buf, p, "  -i        case-insensitive ASCII comparison\n")
  p = b_push_str(buf, p, "  --        end of options\n")
  p = b_push_str(buf, p, "  --help    print this help and exit\n")
  p = b_push_str(buf, p, "\nOperands:\n")
  p = b_push_str(buf, p, "  -         read standard input (allowed for file1 or file2, not both)\n")
  if p > buf.len() {
    return false
  }
  return write_all_fd(1i32, buf, 0usize, p)
}

fn emit_illegal_opt(errbuf: &mut [u8], bad: u8) {
  let mut p: usize = 0usize
  p = b_push_str(errbuf, p, "phase_comm: illegal option -- ")
  p = b_push(errbuf, p, bad)
  p = b_push_str(errbuf, p, "\nusage: phase_comm [-123i] file1 file2\n")
  write_errbuf(errbuf, p)
}

fn emit_unrec_opt(errbuf: &mut [u8], arg: &[u8], len: usize)
  requires len <= arg.len()
{
  let mut p: usize = 0usize
  p = b_push_str(errbuf, p, "phase_comm: unrecognized option `")
  p = b_push_bytes(errbuf, p, arg, 0usize, len)
  p = b_push_str(errbuf, p, "'\nusage: phase_comm [-123i] file1 file2\n")
  write_errbuf(errbuf, p)
}

fn emit_file_err(errbuf: &mut [u8], path: &[u8], path_len: usize, msg: str)
  requires path_len <= path.len()
{
  let mut p: usize = 0usize
  p = b_push_str(errbuf, p, "phase_comm: ")
  p = b_push_bytes(errbuf, p, path, 0usize, path_len)
  p = b_push_str(errbuf, p, ": ")
  p = b_push_str(errbuf, p, msg)
  p = b_push(errbuf, p, '\n' as u8)
  write_errbuf(errbuf, p)
}

// ---------- Branchless 64-bit SWAR newline & lexicographical engines ----------

// Exact borrow-free per-byte match mask for 0x0A ('\n') in a 64-bit word.
// Bit 7 of byte k is 1 iff byte k == 0x0A; all other bits are 0.
#inline
fn swar_nl_mask(w: u64) -> u64 {
  let x: u64 = w ^ 0x0A0A0A0A0A0A0A0Au64
  let lo: u64 = (x & 0x7F7F7F7F7F7F7F7Fu64) + 0x7F7F7F7F7F7F7F7Fu64
  return ((lo | x | 0x7F7F7F7F7F7F7F7Fu64) ^ 0xFFFFFFFFFFFFFFFFu64) & 0x8080808080808080u64
}

// Find first '\n' (0x0A) in buf[start..end]. Returns index of '\n', or end if absent.
fn find_nl_swar(buf: &[u8], start: usize, end: usize) -> usize
  requires start <= end
  requires end <= buf.len()
{
  let mut i: usize = start
  while i + 8usize <= end {
    if i + 8usize <= buf.len() {
      let m: u64 = swar_nl_mask(comm_load_le64(buf, i))
      if m != 0u64 {
        let byte_off: usize = ((ctz64(m) as usize) >> 3usize) & 7usize
        return i + byte_off
      }
      i = i + 8usize
    } else {
      break
    }
  }
  while i < end {
    if buf[i] == ('\n' as u8) {
      return i
    }
    i = i + 1usize
  }
  return end
}

// Branchless 8-byte SWAR ASCII tolower: maps 'A'..'Z' (0x41..0x5A) -> 'a'..'z' (0x61..0x7A),
// leaving all other bytes (0x00..0x40, 0x5B..0xFF) unchanged with zero cross-lane carry.
#inline
fn swar_tolower_u64(w: u64) -> u64 {
  let c7: u64 = w & 0x7F7F7F7F7F7F7F7Fu64
  let ge_a: u64 = c7 + 0x3F3F3F3F3F3F3F3Fu64
  let ge_z1: u64 = c7 + 0x2525252525252525u64
  let is_upper: u64 = ge_a & (ge_z1 ^ 0xFFFFFFFFFFFFFFFFu64) & (w ^ 0xFFFFFFFFFFFFFFFFu64) & 0x8080808080808080u64
  return w | (is_upper >> 2u64)
}

#inline
fn ascii_lower_u8(b: u8) -> u8 {
  if b >= 65u8 && b <= 90u8 {
    return b + 32u8
  }
  return b
}

// Unsigned lexicographical compare using big-endian 64-bit word loads (8 bytes per iter).
// Returns -1 if a < b, 0 if a == b, 1 if a > b.
#inline
fn cmp_bytes_exact(
  a: &[u8],
  a_off: usize,
  a_len: usize,
  b: &[u8],
  b_off: usize,
  b_len: usize
) -> i32
  requires a_off <= a.len()
  requires a_len <= a.len() - a_off
  requires b_off <= b.len()
  requires b_len <= b.len() - b_off
{
  let min_len: usize = if a_len < b_len { a_len } else { b_len }
  let mut i: usize = 0usize
  while i + 8usize <= min_len {
    let ap: usize = a_off + i
    let bp: usize = b_off + i
    if ap + 8usize <= a.len() && bp + 8usize <= b.len() {
      let wa: u64 = comm_load_be64(a, ap)
      let wb: u64 = comm_load_be64(b, bp)
      if wa != wb {
        if wa < wb {
          return -1i32
        }
        return 1i32
      }
      i = i + 8usize
    } else {
      break
    }
  }
  let aend: usize = a_off + min_len
  let bend: usize = b_off + min_len
  if aend <= a.len() && bend <= b.len() {
    let mut ai: usize = a_off + i
    let mut bi: usize = b_off + i
    while ai < aend && bi < bend {
      let ca: u8 = a[ai]
      let cb: u8 = b[bi]
      if ca != cb {
        if ca < cb {
          return -1i32
        }
        return 1i32
      }
      ai = ai + 1usize
      bi = bi + 1usize
    }
  }
  if a_len < b_len {
    return -1i32
  }
  if a_len > b_len {
    return 1i32
  }
  return 0i32
}

// ASCII case-insensitive lexicographical compare (tolower order, matching BSD comm -i LC_ALL=C).
// Uses big-endian 64-bit loads + branchless SWAR tolower (8 bytes per iter).
#inline
fn cmp_bytes_icase(
  a: &[u8],
  a_off: usize,
  a_len: usize,
  b: &[u8],
  b_off: usize,
  b_len: usize
) -> i32
  requires a_off <= a.len()
  requires a_len <= a.len() - a_off
  requires b_off <= b.len()
  requires b_len <= b.len() - b_off
{
  let min_len: usize = if a_len < b_len { a_len } else { b_len }
  let mut i: usize = 0usize
  while i + 8usize <= min_len {
    let ap: usize = a_off + i
    let bp: usize = b_off + i
    if ap + 8usize <= a.len() && bp + 8usize <= b.len() {
      let wa: u64 = swar_tolower_u64(comm_load_be64(a, ap))
      let wb: u64 = swar_tolower_u64(comm_load_be64(b, bp))
      if wa != wb {
        if wa < wb {
          return -1i32
        }
        return 1i32
      }
      i = i + 8usize
    } else {
      break
    }
  }
  let aend: usize = a_off + min_len
  let bend: usize = b_off + min_len
  if aend <= a.len() && bend <= b.len() {
    let mut ai: usize = a_off + i
    let mut bi: usize = b_off + i
    while ai < aend && bi < bend {
      let ca: u8 = ascii_lower_u8(a[ai])
      let cb: u8 = ascii_lower_u8(b[bi])
      if ca != cb {
        if ca < cb {
          return -1i32
        }
        return 1i32
      }
      ai = ai + 1usize
      bi = bi + 1usize
    }
  }
  if a_len < b_len {
    return -1i32
  }
  if a_len > b_len {
    return 1i32
  }
  return 0i32
}

// ---------- Buffered stdout emitter ----------

fn flush_out(out_buf: &[u8], out_pos: &mut [usize]) -> bool
  requires out_pos.len() >= 1usize
{
  let n: usize = out_pos[0]
  if n == 0usize {
    return true
  }
  if n > out_buf.len() {
    return false
  }
  if !write_all_fd(1i32, out_buf, 0usize, n) {
    return false
  }
  out_pos[0] = 0usize
  return true
}

#inline
fn emit_line(
  out_buf: &mut [u8],
  out_cap: usize,
  out_pos: &mut [usize],
  tabs: usize,
  src: &[u8],
  off: usize,
  len: usize
) -> bool
  requires out_cap <= out_buf.len()
  requires out_cap >= 16usize
  requires out_pos.len() >= 1usize
  requires tabs <= 2usize
  requires off <= src.len()
  requires len <= src.len() - off
{
  let total: usize = tabs + len + 1usize
  let mut pos: usize = out_pos[0]
  if pos > out_cap {
    return false
  }
  if total <= out_cap - pos {
    if tabs >= 1usize && pos < out_buf.len() {
      out_buf[pos] = '\t' as u8
      pos = pos + 1usize
      if tabs == 2usize && pos < out_buf.len() {
        out_buf[pos] = '\t' as u8
        pos = pos + 1usize
      }
    }
    if pos <= out_buf.len() && len <= out_buf.len() - pos {
      copy_slice(out_buf, pos, src, off, len)
      pos = pos + len
    } else {
      return false
    }
    if pos < out_buf.len() {
      out_buf[pos] = '\n' as u8
      out_pos[0] = pos + 1usize
      return true
    }
    return false
  }
  if pos > 0usize {
    if !write_all_fd(1i32, out_buf, 0usize, pos) {
      return false
    }
    out_pos[0] = 0usize
    pos = 0usize
  }
  if total <= out_cap {
    if tabs >= 1usize && pos < out_buf.len() {
      out_buf[pos] = '\t' as u8
      pos = pos + 1usize
      if tabs == 2usize && pos < out_buf.len() {
        out_buf[pos] = '\t' as u8
        pos = pos + 1usize
      }
    }
    if pos <= out_buf.len() && len <= out_buf.len() - pos {
      copy_slice(out_buf, pos, src, off, len)
      pos = pos + len
    } else {
      return false
    }
    if pos < out_buf.len() {
      out_buf[pos] = '\n' as u8
      out_pos[0] = pos + 1usize
      return true
    }
    return false
  }
  // Mega-line larger than out_cap: stream directly without extra buffering
  if tabs > 0usize {
    let mut t: usize = 0usize
    while t < tabs {
      out_buf[t] = '\t' as u8
      t = t + 1usize
    }
    if !write_all_fd(1i32, out_buf, 0usize, tabs) {
      return false
    }
  }
  if len > 0usize {
    if !write_all_fd(1i32, src, off, len) {
      return false
    }
  }
  out_buf[0] = '\n' as u8
  return write_all_fd(1i32, out_buf, 0usize, 1usize)
}

// ---------- Streaming line reader (64 KiB buffer + dynamic mega-line fallback) ----------
// state[0] = in_pos, state[1] = in_end, state[2] = eof (0/1), state[3] = io_err (0/1)
// line_meta[0] = valid (0/1), line_meta[1] = is_ovf (0/1), line_meta[2] = start, line_meta[3] = len

fn read_fast_inbuf(
  fd: i64,
  foff_box: &mut [i64],
  in_buf: &mut [u8],
  in_cap: usize,
  state: &mut [usize],
  line_meta: &mut [usize]
) -> i32
  requires foff_box.len() >= 1usize
  requires in_cap <= in_buf.len()
  requires in_cap >= 1usize
  requires state.len() >= 4usize
  requires line_meta.len() >= 4usize
{
  // Returns: 1 = line ready in in_buf, 0 = EOF (no more lines), 2 = mega-line needs overflow, -1 = I/O error
  let mut in_pos: usize = state[0]
  let mut in_end: usize = state[1]
  let mut eof: usize = state[2]
  if in_end > in_cap || in_pos > in_end {
    state[3] = 1usize
    line_meta[0] = 0usize
    return -1i32
  }

  // Fast path: scan remaining buffered bytes for '\n'
  if in_pos < in_end {
    let nl: usize = find_nl_swar(in_buf, in_pos, in_end)
    if nl < in_end {
      line_meta[0] = 1usize
      line_meta[1] = 0usize
      line_meta[2] = in_pos
      line_meta[3] = nl - in_pos
      state[0] = nl + 1usize
      return 1i32
    }
  }

  // No '\n' currently in in_buf[in_pos..in_end]
  if eof != 0usize {
    if in_pos < in_end {
      line_meta[0] = 1usize
      line_meta[1] = 0usize
      line_meta[2] = in_pos
      line_meta[3] = in_end - in_pos
      state[0] = in_end
      return 1i32
    }
    line_meta[0] = 0usize
    return 0i32
  }

  // Compact remaining tail bytes to index 0
  let rem: usize = in_end - in_pos
  if in_pos > 0usize && rem > 0usize {
    shift_left(in_buf, in_pos, rem)
  }
  in_pos = 0usize
  in_end = rem
  state[0] = 0usize
  state[1] = in_end

  // Refill in_buf until we find '\n', fill in_cap, or hit EOF (pipe-safe: returns immediately on '\n')
  while in_end < in_cap && eof == 0usize {
    let space: usize = in_cap - in_end
    let nr: i64 = if in_end <= in_buf.len() && space <= in_buf.len() - in_end {
      read_src(fd, foff_box[0], in_buf, in_end, space)
    } else {
      state[3] = 1usize
      line_meta[0] = 0usize
      return -1i32
    }
    if nr > 0i64 && fd != -2i64 { foff_box[0] = foff_box[0] + nr }
    if nr < 0i64 {
      state[3] = 1usize
      line_meta[0] = 0usize
      return -1i32
    }
    if nr == 0i64 {
      eof = 1usize
      state[2] = 1usize
      break
    }
    let add: usize = nr as usize
    if add > space {
      state[3] = 1usize
      line_meta[0] = 0usize
      return -1i32
    }
    let scan_from: usize = in_end
    in_end = in_end + add
    state[1] = in_end
    if scan_from > in_end || in_end > in_buf.len() {
      state[3] = 1usize
      line_meta[0] = 0usize
      return -1i32
    }
    let nl2: usize = find_nl_swar(in_buf, scan_from, in_end)
    if nl2 < in_end {
      line_meta[0] = 1usize
      line_meta[1] = 0usize
      line_meta[2] = 0usize
      line_meta[3] = nl2
      state[0] = nl2 + 1usize
      return 1i32
    }
  }

  if eof != 0usize {
    if in_end > 0usize {
      line_meta[0] = 1usize
      line_meta[1] = 0usize
      line_meta[2] = 0usize
      line_meta[3] = in_end
      state[0] = in_end
      return 1i32
    }
    line_meta[0] = 0usize
    return 0i32
  }

  // Full in_cap buffer has no '\n': caller assembles mega-line into dynamic ovf_buf
  return 2i32
}

// ---------- Main entry point ----------

fn main() -> i32 {
  region r {
    let mut errbuf = alloc<u8>(8192usize) in r
    let mut argbuf = alloc<u8>(4096usize) in r
    let mut path1 = alloc<u8>(4096usize) in r
    let mut path2 = alloc<u8>(4096usize) in r

    let argc: i64 = cli_arg_count()
    let mut suppress1: bool = false
    let mut suppress2: bool = false
    let mut suppress3: bool = false
    let mut ignore_case: bool = false
    let mut stop_opts: bool = false

    let mut pos_count: usize = 0usize
    let mut path1_len: usize = 0usize
    let mut path2_len: usize = 0usize

    let mut ai: i64 = 1i64
    while ai < argc {
      let an: i64 = cli_arg_bytes(ai as usize, argbuf)
      if an < 0i64 || an >= 4096i64 {
        emit_err_str(errbuf, "phase_comm: argument too long\n")
        return 1i32
      }
      let alen: usize = an as usize
      if alen >= argbuf.len() {
        emit_err_str(errbuf, "phase_comm: argument too long\n")
        return 1i32
      }

      if !stop_opts && alen >= 2usize && argbuf[0] == ('-' as u8) {
        if alen == 2usize && argbuf[1] == ('-' as u8) {
          stop_opts = true
          ai = ai + 1i64
          continue
        }
        if argbuf[1] == ('-' as u8) {
          if str_eq_slice(argbuf, alen, "--help") {
            let mut hbuf = alloc<u8>(2048usize) in r
            if !emit_help_stdout(hbuf) {
              emit_err_str(errbuf, "phase_comm: write error\n")
              return 1i32
            }
            return 0i32
          }
          emit_unrec_opt(errbuf, argbuf, alen)
          return 1i32
        }
        let mut ci: usize = 1usize
        while ci < alen {
          if ci < argbuf.len() {
            let ch: u8 = argbuf[ci]
            if ch == ('1' as u8) {
              suppress1 = true
            } else if ch == ('2' as u8) {
              suppress2 = true
            } else if ch == ('3' as u8) {
              suppress3 = true
            } else if ch == ('i' as u8) {
              ignore_case = true
            } else {
              emit_illegal_opt(errbuf, ch)
              return 1i32
            }
          }
          ci = ci + 1usize
        }
        ai = ai + 1i64
        continue
      }

      // First non-option (including "-") stops BSD option parsing
      stop_opts = true
      if pos_count == 0usize {
        if alen == 0usize {
          emit_err_str(errbuf, "phase_comm: empty file1 operand\n")
          return 1i32
        }
        copy_slice(path1, 0usize, argbuf, 0usize, alen)
        path1_len = alen
        pos_count = 1usize
      } else if pos_count == 1usize {
        if alen == 0usize {
          emit_err_str(errbuf, "phase_comm: empty file2 operand\n")
          return 1i32
        }
        copy_slice(path2, 0usize, argbuf, 0usize, alen)
        path2_len = alen
        pos_count = 2usize
      } else {
        emit_usage(errbuf)
        return 1i32
      }
      ai = ai + 1i64
    }

    if pos_count != 2usize {
      emit_usage(errbuf)
      return 1i32
    }

    let is_stdin1: bool = path1_len == 1usize && path1[0] == ('-' as u8)
    let is_stdin2: bool = path2_len == 1usize && path2[0] == ('-' as u8)
    if is_stdin1 && is_stdin2 {
      emit_err_str(errbuf, "phase_comm: cannot read both files from standard input\n")
      return 1i32
    }

    if path1_len > path1.len() || path2_len > path2.len() {
      emit_err_str(errbuf, "phase_comm: path too long\n")
      return 1i32
    }

    // Open input file(s) before reading or producing any stdout (fail-closed)
    let mut fd1: i64 = -2i64
    let mut foff1 = alloc<i64>(1usize) in r
    foff1[0] = 0i64
    if !is_stdin1 {
      fd1 = open_readonly(path1, path1_len)
      if fd1 < 0i64 {
        emit_file_err(errbuf, path1, path1_len, "No such file or directory")
        return 1i32
      }
    }

    let mut fd2: i64 = -2i64
    let mut foff2 = alloc<i64>(1usize) in r
    foff2[0] = 0i64
    if !is_stdin2 {
      fd2 = open_readonly(path2, path2_len)
      if fd2 < 0i64 {
        if !is_stdin1 {
          let _c1: i32 = close_fd(fd1 as i32)
        }
        emit_file_err(errbuf, path2, path2_len, "No such file or directory")
        return 1i32
      }
    }

    // Streaming O(1) buffers: 64 KiB per input + 64 KiB output + lazy dynamic mega-line buffers
    let in_cap: usize = 65536usize
    let out_cap: usize = 65536usize
    let max_line_cap: usize = 67108864usize // 64 MiB safety cap per single line

    let mut in1_buf = alloc<u8>(in_cap) in r
    let mut in2_buf = alloc<u8>(in_cap) in r
    let mut out_buf = alloc<u8>(out_cap) in r
    let mut out_pos = alloc<usize>(1usize) in r
    out_pos[0] = 0usize

    let mut ovf1_cap: usize = 1024usize
    let mut ovf1_buf = alloc<u8>(ovf1_cap) in r
    let mut ovf2_cap: usize = 1024usize
    let mut ovf2_buf = alloc<u8>(ovf2_cap) in r

    let mut st1 = alloc<usize>(4usize) in r
    let mut st2 = alloc<usize>(4usize) in r
    let mut lm1 = alloc<usize>(4usize) in r
    let mut lm2 = alloc<usize>(4usize) in r
    st1[0] = 0usize
    st1[1] = 0usize
    st1[2] = 0usize
    st1[3] = 0usize
    st2[0] = 0usize
    st2[1] = 0usize
    st2[2] = 0usize
    st2[3] = 0usize
    lm1[0] = 0usize
    lm1[1] = 0usize
    lm1[2] = 0usize
    lm1[3] = 0usize
    lm2[0] = 0usize
    lm2[1] = 0usize
    lm2[2] = 0usize
    lm2[3] = 0usize

    // Probe non-stdin file(s) with initial read FIRST so directories (EISDIR) fail closed
    // immediately with 0 B stdout and without blocking on stdin.
    if !is_stdin1 {
      let nr1: i64 = read_src(fd1, foff1[0], in1_buf, 0usize, in_cap)
      if nr1 > 0i64 { foff1[0] = foff1[0] + nr1 }
      if nr1 < 0i64 {
        let _c1: i32 = close_fd(fd1 as i32)
        if !is_stdin2 {
          let _c2: i32 = close_fd(fd2 as i32)
        }
        emit_file_err(errbuf, path1, path1_len, "Is a directory or read error")
        return 1i32
      }
      if nr1 == 0i64 {
        st1[2] = 1usize
      } else {
        let n1: usize = nr1 as usize
        if n1 > in_cap {
          let _c1: i32 = close_fd(fd1 as i32)
          if !is_stdin2 {
            let _c2: i32 = close_fd(fd2 as i32)
          }
          emit_file_err(errbuf, path1, path1_len, "read error")
          return 1i32
        }
        st1[1] = n1
      }
    }

    if !is_stdin2 {
      let nr2: i64 = read_src(fd2, foff2[0], in2_buf, 0usize, in_cap)
      if nr2 > 0i64 { foff2[0] = foff2[0] + nr2 }
      if nr2 < 0i64 {
        if !is_stdin1 {
          let _c1: i32 = close_fd(fd1 as i32)
        }
        let _c2: i32 = close_fd(fd2 as i32)
        emit_file_err(errbuf, path2, path2_len, "Is a directory or read error")
        return 1i32
      }
      if nr2 == 0i64 {
        st2[2] = 1usize
      } else {
        let n2: usize = nr2 as usize
        if n2 > in_cap {
          if !is_stdin1 {
            let _c1: i32 = close_fd(fd1 as i32)
          }
          let _c2: i32 = close_fd(fd2 as i32)
          emit_file_err(errbuf, path2, path2_len, "read error")
          return 1i32
        }
        st2[1] = n2
      }
    }

    let tabs1: usize = 0usize
    let tabs2: usize = if suppress1 { 0usize } else { 1usize }
    let tabs3: usize = (if suppress1 { 0usize } else { 1usize }) + (if suppress2 { 0usize } else { 1usize })
    if tabs2 > 2usize || tabs3 > 2usize {
      return 1i32
    }

    let mut need1: bool = true
    let mut need2: bool = true
    let mut io_err: bool = false

    loop {
      // Load next line from file1 if needed
      if need1 {
        let rc1: i32 = read_fast_inbuf(fd1, foff1, in1_buf, in_cap, st1, lm1)
        if rc1 < 0i32 {
          io_err = true
          break
        }
        if rc1 == 2i32 {
          // Assemble mega-line > 64 KiB into ovf1_buf
          let mut cur_len: usize = 0usize
          loop {
            let p1: usize = st1[0]
            let e1: usize = st1[1]
            if e1 > in_cap || p1 > e1 || e1 > in1_buf.len() {
              io_err = true
              break
            } else {
              let nl1: usize = find_nl_swar(in1_buf, p1, e1)
              if nl1 < p1 {
                io_err = true
                break
              } else {
                let take: usize = nl1 - p1
                if cur_len + take > ovf1_cap {
                  let mut ncap: usize = ovf1_cap
                  while ncap < cur_len + take {
                    if ncap >= max_line_cap {
                      io_err = true
                      break
                    }
                    ncap = ncap * 2usize
                  }
                  if io_err || cur_len + take > ncap {
                    io_err = true
                    break
                  }
                  let mut nbuf = alloc<u8>(ncap) in r
                  if cur_len <= ovf1_buf.len() && cur_len <= nbuf.len() {
                    copy_slice(nbuf, 0usize, ovf1_buf, 0usize, cur_len)
                  } else {
                    io_err = true
                    break
                  }
                  ovf1_buf = nbuf
                  ovf1_cap = ncap
                }
                if cur_len <= ovf1_buf.len() && take <= ovf1_buf.len() - cur_len && p1 <= in1_buf.len() && take <= in1_buf.len() - p1 {
                  copy_slice(ovf1_buf, cur_len, in1_buf, p1, take)
                  cur_len = cur_len + take
                } else {
                  io_err = true
                  break
                }
                if nl1 < e1 {
                  st1[0] = nl1 + 1usize
                  break
                }
                st1[0] = 0usize
                st1[1] = 0usize
                let nr: i64 = read_src(fd1, foff1[0], in1_buf, 0usize, in_cap)
                if nr > 0i64 && fd1 != -2i64 { foff1[0] = foff1[0] + nr }
                if nr < 0i64 {
                  io_err = true
                  break
                }
                if nr == 0i64 {
                  st1[2] = 1usize
                  break
                }
                let add: usize = nr as usize
                if add > in_cap {
                  io_err = true
                  break
                }
                st1[1] = add
              }
            }
          }
          if io_err {
            break
          }
          lm1[0] = 1usize
          lm1[1] = 1usize
          lm1[2] = 0usize
          lm1[3] = cur_len
        }
        need1 = false
      }

      // Load next line from file2 if needed
      if need2 {
        let rc2: i32 = read_fast_inbuf(fd2, foff2, in2_buf, in_cap, st2, lm2)
        if rc2 < 0i32 {
          io_err = true
          break
        }
        if rc2 == 2i32 {
          // Assemble mega-line > 64 KiB into ovf2_buf
          let mut cur_len: usize = 0usize
          loop {
            let p2: usize = st2[0]
            let e2: usize = st2[1]
            if e2 > in_cap || p2 > e2 || e2 > in2_buf.len() {
              io_err = true
              break
            } else {
              let nl2: usize = find_nl_swar(in2_buf, p2, e2)
              if nl2 < p2 {
                io_err = true
                break
              } else {
                let take: usize = nl2 - p2
                if cur_len + take > ovf2_cap {
                  let mut ncap: usize = ovf2_cap
                  while ncap < cur_len + take {
                    if ncap >= max_line_cap {
                      io_err = true
                      break
                    }
                    ncap = ncap * 2usize
                  }
                  if io_err || cur_len + take > ncap {
                    io_err = true
                    break
                  }
                  let mut nbuf = alloc<u8>(ncap) in r
                  if cur_len <= ovf2_buf.len() && cur_len <= nbuf.len() {
                    copy_slice(nbuf, 0usize, ovf2_buf, 0usize, cur_len)
                  } else {
                    io_err = true
                    break
                  }
                  ovf2_buf = nbuf
                  ovf2_cap = ncap
                }
                if cur_len <= ovf2_buf.len() && take <= ovf2_buf.len() - cur_len && p2 <= in2_buf.len() && take <= in2_buf.len() - p2 {
                  copy_slice(ovf2_buf, cur_len, in2_buf, p2, take)
                  cur_len = cur_len + take
                } else {
                  io_err = true
                  break
                }
                if nl2 < e2 {
                  st2[0] = nl2 + 1usize
                  break
                }
                st2[0] = 0usize
                st2[1] = 0usize
                let nr: i64 = read_src(fd2, foff2[0], in2_buf, 0usize, in_cap)
                if nr > 0i64 && fd2 != -2i64 { foff2[0] = foff2[0] + nr }
                if nr < 0i64 {
                  io_err = true
                  break
                }
                if nr == 0i64 {
                  st2[2] = 1usize
                  break
                }
                let add: usize = nr as usize
                if add > in_cap {
                  io_err = true
                  break
                }
                st2[1] = add
              }
            }
          }
          if io_err {
            break
          }
          lm2[0] = 1usize
          lm2[1] = 1usize
          lm2[2] = 0usize
          lm2[3] = cur_len
        }
        need2 = false
      }

      let has1: bool = lm1[0] != 0usize
      let has2: bool = lm2[0] != 0usize
      if !has1 && !has2 {
        break
      }

      let ovf1: bool = lm1[1] != 0usize
      let off1: usize = lm1[2]
      let len1: usize = lm1[3]
      let ovf2: bool = lm2[1] != 0usize
      let off2: usize = lm2[2]
      let len2: usize = lm2[3]

      if has1 && has2 {
        let mut cmp: i32 = 0i32
        if !ovf1 && !ovf2 {
          if off1 <= in1_buf.len() && len1 <= in1_buf.len() - off1 && off2 <= in2_buf.len() && len2 <= in2_buf.len() - off2 {
            if ignore_case {
              cmp = cmp_bytes_icase(in1_buf, off1, len1, in2_buf, off2, len2)
            } else {
              cmp = cmp_bytes_exact(in1_buf, off1, len1, in2_buf, off2, len2)
            }
          } else {
            io_err = true
            break
          }
        } else if ovf1 && !ovf2 {
          if off1 <= ovf1_buf.len() && len1 <= ovf1_buf.len() - off1 && off2 <= in2_buf.len() && len2 <= in2_buf.len() - off2 {
            if ignore_case {
              cmp = cmp_bytes_icase(ovf1_buf, off1, len1, in2_buf, off2, len2)
            } else {
              cmp = cmp_bytes_exact(ovf1_buf, off1, len1, in2_buf, off2, len2)
            }
          } else {
            io_err = true
            break
          }
        } else if !ovf1 && ovf2 {
          if off1 <= in1_buf.len() && len1 <= in1_buf.len() - off1 && off2 <= ovf2_buf.len() && len2 <= ovf2_buf.len() - off2 {
            if ignore_case {
              cmp = cmp_bytes_icase(in1_buf, off1, len1, ovf2_buf, off2, len2)
            } else {
              cmp = cmp_bytes_exact(in1_buf, off1, len1, ovf2_buf, off2, len2)
            }
          } else {
            io_err = true
            break
          }
        } else {
          if off1 <= ovf1_buf.len() && len1 <= ovf1_buf.len() - off1 && off2 <= ovf2_buf.len() && len2 <= ovf2_buf.len() - off2 {
            if ignore_case {
              cmp = cmp_bytes_icase(ovf1_buf, off1, len1, ovf2_buf, off2, len2)
            } else {
              cmp = cmp_bytes_exact(ovf1_buf, off1, len1, ovf2_buf, off2, len2)
            }
          } else {
            io_err = true
            break
          }
        }

        if cmp < 0i32 {
          if !suppress1 {
            if ovf1 {
              if off1 <= ovf1_buf.len() && len1 <= ovf1_buf.len() - off1 {
                if !emit_line(out_buf, out_cap, out_pos, tabs1, ovf1_buf, off1, len1) {
                  io_err = true
                  break
                }
              } else {
                io_err = true
                break
              }
            } else {
              if off1 <= in1_buf.len() && len1 <= in1_buf.len() - off1 {
                if !emit_line(out_buf, out_cap, out_pos, tabs1, in1_buf, off1, len1) {
                  io_err = true
                  break
                }
              } else {
                io_err = true
                break
              }
            }
          }
          need1 = true
        } else if cmp > 0i32 {
          if !suppress2 {
            if ovf2 {
              if off2 <= ovf2_buf.len() && len2 <= ovf2_buf.len() - off2 {
                if !emit_line(out_buf, out_cap, out_pos, tabs2, ovf2_buf, off2, len2) {
                  io_err = true
                  break
                }
              } else {
                io_err = true
                break
              }
            } else {
              if off2 <= in2_buf.len() && len2 <= in2_buf.len() - off2 {
                if !emit_line(out_buf, out_cap, out_pos, tabs2, in2_buf, off2, len2) {
                  io_err = true
                  break
                }
              } else {
                io_err = true
                break
              }
            }
          }
          need2 = true
        } else {
          // Equal lines: col 3 emits file1's original line (exact BSD comm -i parity)
          if !suppress3 {
            if ovf1 {
              if off1 <= ovf1_buf.len() && len1 <= ovf1_buf.len() - off1 {
                if !emit_line(out_buf, out_cap, out_pos, tabs3, ovf1_buf, off1, len1) {
                  io_err = true
                  break
                }
              } else {
                io_err = true
                break
              }
            } else {
              if off1 <= in1_buf.len() && len1 <= in1_buf.len() - off1 {
                if !emit_line(out_buf, out_cap, out_pos, tabs3, in1_buf, off1, len1) {
                  io_err = true
                  break
                }
              } else {
                io_err = true
                break
              }
            }
          }
          need1 = true
          need2 = true
        }
      } else if has1 {
        if !suppress1 {
          if ovf1 {
            if off1 <= ovf1_buf.len() && len1 <= ovf1_buf.len() - off1 {
              if !emit_line(out_buf, out_cap, out_pos, tabs1, ovf1_buf, off1, len1) {
                io_err = true
                break
              }
            } else {
              io_err = true
              break
            }
          } else {
            if off1 <= in1_buf.len() && len1 <= in1_buf.len() - off1 {
              if !emit_line(out_buf, out_cap, out_pos, tabs1, in1_buf, off1, len1) {
                io_err = true
                break
              }
            } else {
              io_err = true
              break
            }
          }
        }
        need1 = true
      } else {
        if !suppress2 {
          if ovf2 {
            if off2 <= ovf2_buf.len() && len2 <= ovf2_buf.len() - off2 {
              if !emit_line(out_buf, out_cap, out_pos, tabs2, ovf2_buf, off2, len2) {
                io_err = true
                break
              }
            } else {
              io_err = true
              break
            }
          } else {
            if off2 <= in2_buf.len() && len2 <= in2_buf.len() - off2 {
              if !emit_line(out_buf, out_cap, out_pos, tabs2, in2_buf, off2, len2) {
                io_err = true
                break
              }
            } else {
              io_err = true
              break
            }
          }
        }
        need2 = true
      }
    }

    if !io_err {
      if !flush_out(out_buf, out_pos) {
        io_err = true
      }
    }

    if !is_stdin1 {
      let _c1: i32 = close_fd(fd1 as i32)
    }
    if !is_stdin2 {
      let _c2: i32 = close_fd(fd2 as i32)
    }

    if io_err {
      emit_err_str(errbuf, "phase_comm: I/O error\n")
      return 1i32
    }
    return 0i32
  }
}
