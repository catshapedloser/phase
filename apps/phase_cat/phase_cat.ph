use std::fs::{open_ro, read_fd_range, close_fd}

// phase_cat: Pure safe Phase streaming replacement for Apple BSD /bin/cat.
// Features:
//   - Full Apple /bin/cat parity under LC_ALL=C:
//       raw multi-file and stdin streaming (O(1) RSS, 128 KiB fast buffer),
//       -n (number all output lines, right-aligned width 6 + tab, expanding naturally),
//       -b (number non-blank output lines, overrides -n; with -e emits "      \t$" on blank lines),
//       -s (squeeze multiple adjacent empty lines to one),
//       -e (implies -v, display '$' at end of each line),
//       -t (implies -v, display tab as '^I'),
//       -v (display non-printing bytes using exact BSD cat -v table: ^X, ^?, M-X, M-^X, M-^?),
//       -u (unbuffered write-through flush after every read),
//       combined and repeated short flags (-benst, -nb, -bn, -uv),
//       "-" stdin operand (repeatable), "--" end-of-options, "--help",
//       BSD per-file line-number and squeeze-state reset, missing trailing LF, embedded NULs.
//   - fail-closed (rc=1, stdout=0 B, NO_COLOR=1 clean ASCII stderr) on invalid short/long
//     options, overlong arguments, missing single file, directories, or write errors; exact BSD
//     multi-file error continuation (emit stderr diagnostic, continue remaining files, exit 1).
//   - Specialized high-throughput kernels:
//       1. Zero-copy raw 128 KiB read->write streaming when no cooking flags are set.
//       2. 4x-unrolled 64-bit SWAR newline scanner (load_le64 + ctz64) + zero-division
//          incremental ASCII line-number counter for -n/-b/-s without -v/-e/-t.
//       3. 4x-unrolled 64-bit SWAR printable-ASCII span scanner + precomputed 256-entry
//          visibility LUT for -v/-e/-t (with or without -n/-b/-s).
//   - Pure ASCII LF, 0 unsafe, 0 system()/popen(), 1 minimal extern "C" POSIX I/O block
//     (open/read/write/close), 0 unproven phasec verify contracts, libSystem.B.dylib only.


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

fn read_src(handle: i64, _foff: i64, dst: &mut [u8], max_len: usize) -> i64
  requires max_len <= dst.len()
{
  if handle == -2i64 {
    return read_stdin_bytes(&mut dst[0usize..max_len])
  }
  return read_fd_range(handle as i32, dst, max_len)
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

fn emit_illegal_opt(errbuf: &mut [u8], bad: u8) {
  let mut p: usize = 0usize
  p = b_push_str(errbuf, p, "phase_cat: illegal option -- ")
  p = b_push(errbuf, p, bad)
  p = b_push_str(errbuf, p, "\nusage: phase_cat [-benstuv] [file ...]\n")
  write_errbuf(errbuf, p)
}

fn emit_unrec_opt(errbuf: &mut [u8], arg: &[u8], len: usize)
  requires len <= arg.len()
{
  let mut p: usize = 0usize
  p = b_push_str(errbuf, p, "phase_cat: unrecognized option `")
  p = b_push_bytes(errbuf, p, arg, 0usize, len)
  p = b_push_str(errbuf, p, "'\nusage: phase_cat [-benstuv] [file ...]\n")
  write_errbuf(errbuf, p)
}

fn emit_file_err(errbuf: &mut [u8], path: &[u8], path_len: usize, msg: str)
  requires path_len <= path.len()
{
  let mut p: usize = 0usize
  p = b_push_str(errbuf, p, "phase_cat: ")
  p = b_push_bytes(errbuf, p, path, 0usize, path_len)
  p = b_push_str(errbuf, p, ": ")
  p = b_push_str(errbuf, p, msg)
  p = b_push(errbuf, p, '\n' as u8)
  write_errbuf(errbuf, p)
}

fn emit_help_stdout(buf: &mut [u8]) -> bool {
  let mut p: usize = 0usize
  p = b_push_str(buf, p, "usage: phase_cat [-benstuv] [file ...]\n")
  p = b_push_str(buf, p, "\nConcatenate and print files sequentially to standard output (LC_ALL=C).\n")
  p = b_push_str(buf, p, "\nOptions:\n")
  p = b_push_str(buf, p, "  -b        number non-blank output lines, starting at 1 (overrides -n)\n")
  p = b_push_str(buf, p, "  -e        display non-printing bytes (-v) and '$' at end of each line\n")
  p = b_push_str(buf, p, "  -n        number all output lines, starting at 1\n")
  p = b_push_str(buf, p, "  -s        squeeze multiple adjacent empty lines into one\n")
  p = b_push_str(buf, p, "  -t        display non-printing bytes (-v) and tabs as '^I'\n")
  p = b_push_str(buf, p, "  -u        disable output buffering (flush after each read)\n")
  p = b_push_str(buf, p, "  -v        display non-printing bytes (^X, ^?, M-X, M-^X, M-^?)\n")
  p = b_push_str(buf, p, "  --        end of options\n")
  p = b_push_str(buf, p, "  --help    print this help and exit\n")
  p = b_push_str(buf, p, "\nOperands:\n")
  p = b_push_str(buf, p, "  -         read standard input (default when no files are given)\n")
  if p <= buf.len() {
    return write_all_fd(1i32, buf, 0usize, p)
  }
  return false
}

// ---------- Branchless 64-bit SWAR scanners (native load_le64 + ctz64) ----------

// Exact borrow-free per-byte match mask for 0x0A ('\n') in a 64-bit word.
// Bit 7 of byte k is 1 iff byte k == 0x0A; all other bits are 0.
#inline
fn cat_load_le64(buf: &[u8], off: usize) -> u64 {
  let mut w: u64 = 0u64
  if off + 8usize <= buf.len() {
    let b0: u64 = buf[off] as u64
    let b1: u64 = (buf[off + 1usize] as u64) << 8u64
    let b2: u64 = (buf[off + 2usize] as u64) << 16u64
    let b3: u64 = (buf[off + 3usize] as u64) << 24u64
    let b4: u64 = (buf[off + 4usize] as u64) << 32u64
    let b5: u64 = (buf[off + 5usize] as u64) << 40u64
    let b6: u64 = (buf[off + 6usize] as u64) << 48u64
    let b7: u64 = (buf[off + 7usize] as u64) << 56u64
    w = b0 | b1 | b2 | b3 | b4 | b5 | b6 | b7
  }
  w
}

fn swar_nl_mask(w: u64) -> u64 {
  let x: u64 = w ^ 0x0A0A0A0A0A0A0A0Au64
  let lo: u64 = (x & 0x7F7F7F7F7F7F7F7Fu64) + 0x7F7F7F7F7F7F7F7Fu64
  return ((lo | x | 0x7F7F7F7F7F7F7F7Fu64) ^ 0xFFFFFFFFFFFFFFFFu64) & 0x8080808080808080u64
}

// Exact borrow-free per-byte mask for bytes outside printable ASCII [0x20, 0x7E].
// Bit 7 of byte k is 1 iff byte k < 0x20 || byte k >= 0x7F; all other bits are 0.
#inline
fn swar_nonprint_mask(w: u64) -> u64 {
  let hi: u64 = w & 0x8080808080808080u64
  let lo7: u64 = w & 0x7F7F7F7F7F7F7F7Fu64
  let lt20: u64 = ((lo7 + 0x6060606060606060u64) ^ 0xFFFFFFFFFFFFFFFFu64) & 0x8080808080808080u64
  let eq7f: u64 = (lo7 + 0x0101010101010101u64) & 0x8080808080808080u64
  return hi | lt20 | eq7f
}

// Find first '\n' (0x0A) in buf[start..end]. Returns index of '\n', or end if absent.
fn find_nl_swar(buf: &[u8], start: usize, end: usize) -> usize
  requires start <= end
  requires end <= buf.len()
{
  let mut i: usize = start
  while i + 32usize <= end {
    let m0: u64 = swar_nl_mask(cat_load_le64(buf, i))
    let m1: u64 = swar_nl_mask(cat_load_le64(buf, i + 8usize))
    let m2: u64 = swar_nl_mask(cat_load_le64(buf, i + 16usize))
    let m3: u64 = swar_nl_mask(cat_load_le64(buf, i + 24usize))
    if (m0 | m1 | m2 | m3) != 0u64 {
      if m0 != 0u64 {
        return i + (((ctz64(m0) as usize) >> 3usize) & 7usize)
      }
      if m1 != 0u64 {
        return i + 8usize + (((ctz64(m1) as usize) >> 3usize) & 7usize)
      }
      if m2 != 0u64 {
        return i + 16usize + (((ctz64(m2) as usize) >> 3usize) & 7usize)
      }
      return i + 24usize + (((ctz64(m3) as usize) >> 3usize) & 7usize)
    }
    i = i + 32usize
  }
  while i + 8usize <= end {
    let m: u64 = swar_nl_mask(cat_load_le64(buf, i))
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

// Find first byte outside printable ASCII [0x20, 0x7E] in buf[start..end].
// Returns index of that byte, or end if all bytes in [start..end) are printable ASCII.
fn find_nonprint_swar(buf: &[u8], start: usize, end: usize) -> usize
  requires start <= end
  requires end <= buf.len()
{
  let mut i: usize = start
  while i + 32usize <= end {
    let m0: u64 = swar_nonprint_mask(cat_load_le64(buf, i))
    let m1: u64 = swar_nonprint_mask(cat_load_le64(buf, i + 8usize))
    let m2: u64 = swar_nonprint_mask(cat_load_le64(buf, i + 16usize))
    let m3: u64 = swar_nonprint_mask(cat_load_le64(buf, i + 24usize))
    if (m0 | m1 | m2 | m3) != 0u64 {
      if m0 != 0u64 {
        return i + (((ctz64(m0) as usize) >> 3usize) & 7usize)
      }
      if m1 != 0u64 {
        return i + 8usize + (((ctz64(m1) as usize) >> 3usize) & 7usize)
      }
      if m2 != 0u64 {
        return i + 16usize + (((ctz64(m2) as usize) >> 3usize) & 7usize)
      }
      return i + 24usize + (((ctz64(m3) as usize) >> 3usize) & 7usize)
    }
    i = i + 32usize
  }
  while i + 8usize <= end {
    let m: u64 = swar_nonprint_mask(cat_load_le64(buf, i))
    if m != 0u64 {
      return i + (((ctz64(m) as usize) >> 3usize) & 7usize)
    }
    i = i + 8usize
  }
  while i < end {
    let b: u8 = buf[i]
    if b < 32u8 || b >= 127u8 {
      return i
    }
    i = i + 1usize
  }
  return end
}

// ---------- Buffered stdout helpers ----------

fn flush_out(out_buf: &[u8], out_pos: &mut [usize]) -> bool
  requires out_pos.len() >= 1usize
{
  let p: usize = out_pos[0]
  if p == 0usize {
    return true
  }
  if p > out_buf.len() {
    return false
  }
  if !write_all_fd(1i32, out_buf, 0usize, p) {
    return false
  }
  out_pos[0] = 0usize
  return true
}

#inline
fn emit_byte(out_buf: &mut [u8], out_cap: usize, out_pos: &mut [usize], ch: u8) -> bool
  requires out_cap <= out_buf.len()
  requires out_cap >= 1usize
  requires out_pos.len() >= 1usize
{
  let mut p: usize = out_pos[0]
  if p >= out_cap {
    if !flush_out(out_buf, out_pos) {
      return false
    }
    p = 0usize
  }
  if p < out_buf.len() {
    out_buf[p] = ch
    out_pos[0] = p + 1usize
    return true
  }
  return false
}

#inline
fn emit_span(
  out_buf: &mut [u8],
  out_cap: usize,
  out_pos: &mut [usize],
  src: &[u8],
  off: usize,
  n: usize
) -> bool
  requires out_cap <= out_buf.len()
  requires out_pos.len() >= 1usize
  requires off <= src.len()
  requires n <= src.len() - off
{
  if n == 0usize {
    return true
  }
  let p: usize = out_pos[0]
  if p <= out_cap && n <= out_cap - p {
    copy_slice(out_buf, p, src, off, n)
    out_pos[0] = p + n
    return true
  }
  if !flush_out(out_buf, out_pos) {
    return false
  }
  if n <= out_cap {
    copy_slice(out_buf, 0usize, src, off, n)
    out_pos[0] = n
    return true
  }
  return write_all_fd(1i32, src, off, n)
}

// ---------- Zero-division incremental ASCII line-number counter ----------
// Layout inside num_buf[0..24]:
//   num_buf[0..22]  = leading spaces + ASCII digits (right-aligned, up to 23 digits > u64::MAX)
//   num_buf[23]     = '\t' (0x09)
//   num_start[0]    = leftmost digit index (starts at 22 for "0", moves left on carry)
//   Emitted slice   = num_buf[min(17, num_start[0]) .. 24], giving exact BSD "%6llu\t".

fn reset_line_num(num_buf: &mut [u8], num_start: &mut [usize])
  requires num_buf.len() >= 24usize
  requires num_start.len() >= 1usize
{
  let mut i: usize = 0usize
  while i < 22usize {
    num_buf[i] = 32u8
    i = i + 1usize
  }
  num_buf[22] = 48u8
  num_buf[23] = 9u8
  num_start[0] = 22usize
}

#inline
fn inc_line_num(num_buf: &mut [u8], num_start: &mut [usize])
  requires num_buf.len() >= 24usize
  requires num_start.len() >= 1usize
{
  let d: u8 = num_buf[22]
  if d < 57u8 {
    num_buf[22] = d + 1u8
    return
  }
  let mut idx: usize = 22usize
  while idx > 0usize {
    if idx < num_buf.len() {
      if num_buf[idx] != 57u8 {
        break
      }
      num_buf[idx] = 48u8
    } else {
      break
    }
    idx = idx - 1usize
  }
  if idx < num_buf.len() {
    if num_buf[idx] == 32u8 {
      num_buf[idx] = 49u8
      if idx < num_start[0] {
        num_start[0] = idx
      }
    } else {
      num_buf[idx] = num_buf[idx] + 1u8
    }
  }
}

#inline
fn emit_line_num(
  out_buf: &mut [u8],
  out_cap: usize,
  out_pos: &mut [usize],
  num_buf: &[u8],
  num_start: &[usize]
) -> bool
  requires out_cap <= out_buf.len()
  requires out_cap >= 32usize
  requires out_pos.len() >= 1usize
  requires num_buf.len() >= 24usize
  requires num_start.len() >= 1usize
{
  let mut start: usize = 17usize
  let ns: usize = num_start[0]
  if ns < 17usize {
    start = ns
  }
  let nbytes: usize = 24usize - start
  let mut p: usize = out_pos[0]
  if p > out_cap || nbytes > out_cap - p {
    if !flush_out(out_buf, out_pos) {
      return false
    }
    p = 0usize
  }
  if start <= num_buf.len() && nbytes <= num_buf.len() - start && p <= out_buf.len() && nbytes <= out_buf.len() - p {
    copy_slice(out_buf, p, num_buf, start, nbytes)
    out_pos[0] = p + nbytes
    return true
  }
  return false
}

// Emit BSD cat "-b -e" blank-line prefix: 6 spaces + '\t' ("      \t").
#inline
fn emit_be_blank_prefix(out_buf: &mut [u8], out_cap: usize, out_pos: &mut [usize]) -> bool
  requires out_cap <= out_buf.len()
  requires out_cap >= 32usize
  requires out_pos.len() >= 1usize
{
  let mut p: usize = out_pos[0]
  if p > out_cap || 7usize > out_cap - p {
    if !flush_out(out_buf, out_pos) {
      return false
    }
    p = 0usize
  }
  let mut k: usize = 0usize
  while k < 6usize {
    let idx: usize = p + k
    if idx < out_buf.len() {
      out_buf[idx] = 32u8
    }
    k = k + 1usize
  }
  let tidx: usize = p + 6usize
  if tidx < out_buf.len() {
    out_buf[tidx] = 9u8
    out_pos[0] = p + 7usize
    return true
  }
  return false
}

// ---------- Precomputed 256-entry BSD cat -v/-t visibility table ----------

fn init_vis_tables(vis_bytes: &mut [u8], vis_lens: &mut [u8], tflag: bool)
  requires vis_bytes.len() >= 1024usize
  requires vis_lens.len() >= 256usize
{
  let mut b: usize = 0usize
  while b < 256usize {
    let base: usize = b << 2usize
    if base + 3usize < vis_bytes.len() {
      if b == 9usize {
        if tflag {
          vis_bytes[base] = 94u8
          vis_bytes[base + 1usize] = 73u8
          vis_lens[b] = 2u8
        } else {
          vis_bytes[base] = 9u8
          vis_lens[b] = 1u8
        }
      } else if b == 10usize {
        vis_bytes[base] = 10u8
        vis_lens[b] = 1u8
      } else if b < 32usize {
        vis_bytes[base] = 94u8
        vis_bytes[base + 1usize] = (b + 64usize) as u8
        vis_lens[b] = 2u8
      } else if b < 127usize {
        vis_bytes[base] = b as u8
        vis_lens[b] = 1u8
      } else if b == 127usize {
        vis_bytes[base] = 94u8
        vis_bytes[base + 1usize] = 63u8
        vis_lens[b] = 2u8
      } else {
        let lo: usize = b - 128usize
        vis_bytes[base] = 77u8
        vis_bytes[base + 1usize] = 45u8
        if lo < 32usize {
          vis_bytes[base + 2usize] = 94u8
          vis_bytes[base + 3usize] = (lo + 64usize) as u8
          vis_lens[b] = 4u8
        } else if lo < 127usize {
          vis_bytes[base + 2usize] = lo as u8
          vis_lens[b] = 3u8
        } else {
          vis_bytes[base + 2usize] = 94u8
          vis_bytes[base + 3usize] = 63u8
          vis_lens[b] = 4u8
        }
      }
    }
    b = b + 1usize
  }
}

#inline
fn emit_vis_byte(
  out_buf: &mut [u8],
  out_cap: usize,
  out_pos: &mut [usize],
  vis_bytes: &[u8],
  vis_lens: &[u8],
  ch: u8
) -> bool
  requires out_cap <= out_buf.len()
  requires out_cap >= 32usize
  requires out_pos.len() >= 1usize
  requires vis_bytes.len() >= 1024usize
  requires vis_lens.len() >= 256usize
{
  let bi: usize = ch as usize
  let vlen: usize = vis_lens[bi] as usize
  let base: usize = bi << 2usize
  let mut p: usize = out_pos[0]
  if p > out_cap || vlen > out_cap - p {
    if !flush_out(out_buf, out_pos) {
      return false
    }
    p = 0usize
  }
  if vlen <= 4usize && p <= out_buf.len() && vlen <= out_buf.len() - p && base <= vis_bytes.len() && vlen <= vis_bytes.len() - base {
    copy_slice(out_buf, p, vis_bytes, base, vlen)
    out_pos[0] = p + vlen
    return true
  }
  return false
}

// ---------- Streaming execution kernels ----------
// Return codes for stream_* functions:
//   0 = ok
//   1 = read error on input fd (caller reports file error and continues remaining files)
//   2 = write error on stdout (caller reports write error and aborts immediately)

fn stream_raw(fd: i64, in_buf: &mut [u8], in_cap: usize) -> i32
  requires in_cap <= in_buf.len()
  requires in_cap >= 1usize
{
  let mut foff: i64 = 0i64
  while true {
    let rn: i64 = read_src(fd, foff, in_buf, in_cap)
    if rn > 0i64 { foff = foff + rn }
    if rn == 0i64 {
      return 0i32
    }
    if rn < 0i64 {
      return 1i32
    }
    let n: usize = rn as usize
    if n > in_buf.len() {
      return 1i32
    }
    if !write_all_fd(1i32, in_buf, 0usize, n) {
      return 2i32
    }
  }
  return 0i32
}

// Fast cooked kernel for -n / -b / -s (without -v / -e / -t).
// Uses 4x-unrolled SWAR newline scanning + zero-division ASCII line counter + bulk slice copy.
fn stream_cook_lines(
  fd: i64,
  in_buf: &mut [u8],
  in_cap: usize,
  out_buf: &mut [u8],
  out_cap: usize,
  out_pos: &mut [usize],
  num_buf: &mut [u8],
  num_start: &mut [usize],
  nflag: bool,
  bflag: bool,
  sflag: bool,
  uflag: bool
) -> i32
  requires in_cap <= in_buf.len()
  requires in_cap >= 1usize
  requires out_cap <= out_buf.len()
  requires out_cap >= 32usize
  requires out_pos.len() >= 1usize
  requires num_buf.len() >= 24usize
  requires num_start.len() >= 1usize
{
  // BSD cat resets line number, squeeze state, and prev-newline flag per file.
  reset_line_num(num_buf, num_start)
  let mut prev_nl: bool = true
  let mut gobble: bool = false
  let mut foff: i64 = 0i64

  while true {
    let rn: i64 = read_src(fd, foff, in_buf, in_cap)
    if rn > 0i64 { foff = foff + rn }
    if rn == 0i64 {
      if !flush_out(out_buf, out_pos) {
        return 2i32
      }
      return 0i32
    }
    if rn < 0i64 {
      let _fl: bool = flush_out(out_buf, out_pos)
      return 1i32
    }
    let n: usize = rn as usize
    if n > in_buf.len() {
      let _fl: bool = flush_out(out_buf, out_pos)
      return 1i32
    }

    let mut i: usize = 0usize
    while i < n {
      if prev_nl {
        let mut ch: u8 = 0u8
        if i < in_buf.len() {
          ch = in_buf[i]
        } else {
          break
        }
        if ch == 10u8 {
          if sflag {
            if gobble {
              i = i + 1usize
              continue
            }
            gobble = true
          }
          if nflag && !bflag {
            inc_line_num(num_buf, num_start)
            if !emit_line_num(out_buf, out_cap, out_pos, num_buf, num_start) {
              return 2i32
            }
          }
          if !emit_byte(out_buf, out_cap, out_pos, 10u8) {
            return 2i32
          }
          i = i + 1usize
          continue
        }
        gobble = false
        if nflag {
          inc_line_num(num_buf, num_start)
          if !emit_line_num(out_buf, out_cap, out_pos, num_buf, num_start) {
            return 2i32
          }
        }
        prev_nl = false
      }

      // Mid-line: scan to next '\n' using 4x-unrolled 64-bit SWAR and bulk copy the line.
      if i > n || i > in_buf.len() {
        break
      } else {
        let nl_idx: usize = find_nl_swar(in_buf, i, n)
        if nl_idx < n {
          let span: usize = (nl_idx - i) + 1usize
          if span <= in_buf.len() - i {
            if !emit_span(out_buf, out_cap, out_pos, in_buf, i, span) {
              return 2i32
            }
          }
          i = nl_idx + 1usize
          prev_nl = true
        } else {
          let span: usize = n - i
          if span <= in_buf.len() - i {
            if !emit_span(out_buf, out_cap, out_pos, in_buf, i, span) {
              return 2i32
            }
          }
          i = n
        }
      }
    }

    if uflag {
      if !flush_out(out_buf, out_pos) {
        return 2i32
      }
    }
  }
  return 0i32
}

// Fast cooked visibility kernel for -v / -e / -t (with any combo of -n / -b / -s / -u).
// Uses 4x-unrolled SWAR printable-ASCII span scanning + precomputed 256-entry LUT.
fn stream_cook_vis(
  fd: i64,
  in_buf: &mut [u8],
  in_cap: usize,
  out_buf: &mut [u8],
  out_cap: usize,
  out_pos: &mut [usize],
  num_buf: &mut [u8],
  num_start: &mut [usize],
  vis_bytes: &[u8],
  vis_lens: &[u8],
  nflag: bool,
  bflag: bool,
  sflag: bool,
  eflag: bool,
  uflag: bool
) -> i32
  requires in_cap <= in_buf.len()
  requires in_cap >= 1usize
  requires out_cap <= out_buf.len()
  requires out_cap >= 32usize
  requires out_pos.len() >= 1usize
  requires num_buf.len() >= 24usize
  requires num_start.len() >= 1usize
  requires vis_bytes.len() >= 1024usize
  requires vis_lens.len() >= 256usize
{
  reset_line_num(num_buf, num_start)
  let mut prev_nl: bool = true
  let mut gobble: bool = false
  let mut foff: i64 = 0i64

  while true {
    let rn: i64 = read_src(fd, foff, in_buf, in_cap)
    if rn > 0i64 { foff = foff + rn }
    if rn == 0i64 {
      if !flush_out(out_buf, out_pos) {
        return 2i32
      }
      return 0i32
    }
    if rn < 0i64 {
      let _fl: bool = flush_out(out_buf, out_pos)
      return 1i32
    }
    let n: usize = rn as usize
    if n > in_buf.len() {
      let _fl: bool = flush_out(out_buf, out_pos)
      return 1i32
    }

    let mut i: usize = 0usize
    while i < n {
      if prev_nl {
        let mut ch: u8 = 0u8
        if i < in_buf.len() {
          ch = in_buf[i]
        } else {
          break
        }
        if ch == 10u8 {
          if sflag {
            if gobble {
              i = i + 1usize
              continue
            }
            gobble = true
          }
          if nflag {
            if !bflag {
              inc_line_num(num_buf, num_start)
              if !emit_line_num(out_buf, out_cap, out_pos, num_buf, num_start) {
                return 2i32
              }
            } else if eflag {
              if !emit_be_blank_prefix(out_buf, out_cap, out_pos) {
                return 2i32
              }
            }
          }
          if eflag {
            if !emit_byte(out_buf, out_cap, out_pos, 36u8) {
              return 2i32
            }
          }
          if !emit_byte(out_buf, out_cap, out_pos, 10u8) {
            return 2i32
          }
          i = i + 1usize
          continue
        }
        gobble = false
        if nflag {
          inc_line_num(num_buf, num_start)
          if !emit_line_num(out_buf, out_cap, out_pos, num_buf, num_start) {
            return 2i32
          }
        }
        prev_nl = false
      }

      // Mid-line: blast through printable ASCII [0x20, 0x7E] via 4x-unrolled SWAR.
      if i > n || i > in_buf.len() {
        break
      } else {
        let np_idx: usize = find_nonprint_swar(in_buf, i, n)
        if np_idx > i {
          let span: usize = np_idx - i
          if span <= in_buf.len() - i {
            if !emit_span(out_buf, out_cap, out_pos, in_buf, i, span) {
              return 2i32
            }
          }
          i = np_idx
        }
      }
      if i < n && i < in_buf.len() {
        let ch: u8 = in_buf[i]
        if ch == 10u8 {
          if eflag {
            if !emit_byte(out_buf, out_cap, out_pos, 36u8) {
              return 2i32
            }
          }
          if !emit_byte(out_buf, out_cap, out_pos, 10u8) {
            return 2i32
          }
          prev_nl = true
        } else {
          if !emit_vis_byte(out_buf, out_cap, out_pos, vis_bytes, vis_lens, ch) {
            return 2i32
          }
          // On a Mac, cat -v forgets the high bit of a byte once it is shown,
          // so 0x8A ('M-^J') sets prev = '\n' for the next byte.
          if ch == 138u8 {
            prev_nl = true
          }
        }
        i = i + 1usize
      }
    }

    if uflag {
      if !flush_out(out_buf, out_pos) {
        return 2i32
      }
    }
  }
  return 0i32
}

// ---------- Main entry point ----------

fn main() -> i32 {
  region r {
    let mut errbuf = alloc<u8>(8192usize) in r
    let mut argbuf = alloc<u8>(4096usize) in r

    let argc: i64 = cli_arg_count()
    let mut bflag: bool = false
    let mut eflag: bool = false
    let mut nflag: bool = false
    let mut sflag: bool = false
    let mut tflag: bool = false
    let mut uflag: bool = false
    let mut vflag: bool = false

    // Pass 1: strict BSD option parsing (fail closed with stdout = 0 B on invalid flags).
    let mut first_file: i64 = argc
    let mut ai: i64 = 1i64
    while ai < argc {
      let an: i64 = cli_arg_bytes(ai as usize, argbuf)
      if an < 0i64 || an >= 4096i64 {
        emit_err_str(errbuf, "phase_cat: argument too long\n")
        return 1i32
      }
      let alen: usize = an as usize
      if alen >= argbuf.len() {
        emit_err_str(errbuf, "phase_cat: argument too long\n")
        return 1i32
      }

      if alen >= 2usize && argbuf[0] == ('-' as u8) {
        if alen == 2usize && argbuf[1] == ('-' as u8) {
          first_file = ai + 1i64
          break
        }
        if argbuf[1] == ('-' as u8) {
          if str_eq_slice(argbuf, alen, "--help") {
            let mut hbuf = alloc<u8>(2048usize) in r
            if !emit_help_stdout(hbuf) {
              emit_err_str(errbuf, "phase_cat: write error\n")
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
            if ch == ('b' as u8) {
              bflag = true
              nflag = true
            } else if ch == ('e' as u8) {
              eflag = true
              vflag = true
            } else if ch == ('n' as u8) {
              nflag = true
            } else if ch == ('s' as u8) {
              sflag = true
            } else if ch == ('t' as u8) {
              tflag = true
              vflag = true
            } else if ch == ('u' as u8) {
              uflag = true
            } else if ch == ('v' as u8) {
              vflag = true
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

      // First non-option operand (including "-") ends BSD option parsing.
      first_file = ai
      break
    }

    let cooked: bool = nflag || bflag || sflag || eflag || tflag || vflag
    let in_cap: usize = 131072usize
    let mut in_buf = alloc<u8>(in_cap) in r
    let out_cap: usize = 131072usize
    let mut out_buf = alloc<u8>(out_cap) in r
    let mut out_pos = alloc<usize>(1usize) in r
    out_pos[0] = 0usize

    let mut num_buf = alloc<u8>(32usize) in r
    let mut num_start = alloc<usize>(1usize) in r
    num_start[0] = 22usize

    let mut vis_bytes = alloc<u8>(1024usize) in r
    let mut vis_lens = alloc<u8>(256usize) in r
    if vflag {
      init_vis_tables(vis_bytes, vis_lens, tflag)
    }

    // Pass 2: stream stdin (if no operands) or each operand left-to-right.
    if first_file >= argc {
      let mut st: i32 = 0i32
      if !cooked {
        st = stream_raw(-2i64, in_buf, in_cap)
      } else if !vflag {
        st = stream_cook_lines(-2i64, in_buf, in_cap, out_buf, out_cap, out_pos, num_buf, num_start, nflag, bflag, sflag, uflag)
      } else {
        st = stream_cook_vis(-2i64, in_buf, in_cap, out_buf, out_cap, out_pos, num_buf, num_start, vis_bytes, vis_lens, nflag, bflag, sflag, eflag, uflag)
      }
      if st == 1i32 {
        emit_err_str(errbuf, "phase_cat: stdin: read error\n")
        return 1i32
      }
      if st == 2i32 {
        emit_err_str(errbuf, "phase_cat: stdout: write error\n")
        return 1i32
      }
      return 0i32
    }

    let mut had_err: bool = false
    let mut fi: i64 = first_file
    while fi < argc {
      let an: i64 = cli_arg_bytes(fi as usize, argbuf)
      if an < 0i64 || an >= 4096i64 {
        emit_err_str(errbuf, "phase_cat: argument too long\n")
        had_err = true
        fi = fi + 1i64
        continue
      }
      let alen: usize = an as usize
      if alen >= argbuf.len() {
        emit_err_str(errbuf, "phase_cat: argument too long\n")
        had_err = true
        fi = fi + 1i64
        continue
      } else {
        let is_stdin: bool = (alen == 1usize && argbuf[0] == ('-' as u8))
        let mut fd: i64 = -2i64
        if !is_stdin {
          fd = open_readonly(argbuf, alen)
          if fd < 0i64 {
            emit_file_err(errbuf, argbuf, alen, "No such file or directory")
            had_err = true
            fi = fi + 1i64
            continue
          }
        }

        let mut st: i32 = 0i32
        if !cooked {
          st = stream_raw(fd, in_buf, in_cap)
        } else if !vflag {
          st = stream_cook_lines(fd, in_buf, in_cap, out_buf, out_cap, out_pos, num_buf, num_start, nflag, bflag, sflag, uflag)
        } else {
          st = stream_cook_vis(fd, in_buf, in_cap, out_buf, out_cap, out_pos, num_buf, num_start, vis_bytes, vis_lens, nflag, bflag, sflag, eflag, uflag)
        }

        if !is_stdin {
          let _c: i32 = close_fd(fd as i32)
        }

        if st == 1i32 {
          emit_file_err(errbuf, argbuf, alen, "read error (or directory)")
          had_err = true
        } else if st == 2i32 {
          emit_err_str(errbuf, "phase_cat: stdout: write error\n")
          return 1i32
        }
        fi = fi + 1i64
      }
    }

    if had_err {
      return 1i32
    }
    return 0i32
  }
}
