use std::fs::{open_ro, read_fd_range, close_fd}

// phase_join: Pure safe Phase streaming replacement for Apple BSD /usr/bin/join.
// Features:
//   - Full Apple /usr/bin/join parity under LC_ALL=C (plus ASCII -i extension):
//       default whitespace (space/tab) join on field 1,
//       -1 <f> / -2 <f> (1-based join field, attached or separate),
//       -t <char> (exact single-byte delimiter; "" sets NUL 0x00 byte like Apple BSD join),
//       -a <1|2> (emit unpairable lines in addition to joined lines; -a 1 -a 2 allowed),
//       -v <1|2> (emit ONLY unpairable lines; -v 1 -v 2 allowed; mutually exclusive with -a),
//       -e <empty> (replace empty/missing output fields),
//       -o <list> (0, 1.f, 2.f separated by comma/space/tab; multiple -o flags append),
//       -i (ASCII case-insensitive key comparison using SWAR tolower),
//       Cartesian product for duplicate keys (file1 outer, file2 inner, matching Apple),
//       - stdin operand (allowed for file1 OR file2, rejects both -),
//       -- end-of-options, --help.
//   - fail-closed (rc=1, stdout=0 B, NO_COLOR=1 clean ASCII stderr) on invalid flags,
//     missing flag arguments, bad field numbers, bad -a/-v file numbers, mutually exclusive
//     -a/-v, multi-byte -t delimiter, malformed -o spec, wrong operand count, both -,
//     empty operands, missing/unreadable files, directories (probed before stdout/stdin),
//     and I/O or cap errors.
//   - Streaming 64 KiB input/output buffers + lazy dynamic mega-line overflow buffers (64 MiB cap)
//     + reusable flat group buffers for duplicate-key Cartesian products (O(1) for -v mode).
//   - Branchless 64-bit SWAR newline scan (load_le64 + ctz64), SWAR single-byte delimiter scan,
//     big-endian 8-byte SWAR lexicographical compare (load_be64), and branchless SWAR tolower.
//   - Zero unsafe, zero system()/popen(), 1 minimal extern "C" POSIX I/O block,
//     zero unproven phasec verify contracts, libSystem.B.dylib only.

// Zero extern "C", zero unsafe: uses safe Phase runtime I/O and mmap builtins.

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
  emit_err_str(
    errbuf,
    "usage: phase_join [-a fileno | -v fileno] [-e string] [-i] [-1 field] [-2 field]\n            [-o list] [-t char] file1 file2\n"
  )
}

fn emit_help_stdout(buf: &mut [u8]) -> bool {
  let mut p: usize = 0usize
  p = b_push_str(buf, p, "usage: phase_join [-a fileno | -v fileno] [-e string] [-i] [-1 field] [-2 field]\n")
  p = b_push_str(buf, p, "            [-o list] [-t char] file1 file2\n")
  p = b_push_str(buf, p, "\nRelational equality join on two sorted files (LC_ALL=C).\n")
  p = b_push_str(buf, p, "\nOptions:\n")
  p = b_push_str(buf, p, "  -1 field   join on 1-based field of file1 (default 1)\n")
  p = b_push_str(buf, p, "  -2 field   join on 1-based field of file2 (default 1)\n")
  p = b_push_str(buf, p, "  -a fileno  also emit unpairable lines from file 1 or 2\n")
  p = b_push_str(buf, p, "  -v fileno  emit only unpairable lines from file 1 or 2\n")
  p = b_push_str(buf, p, "  -e string  replace empty or missing output fields with string\n")
  p = b_push_str(buf, p, "  -i         case-insensitive ASCII key comparison\n")
  p = b_push_str(buf, p, "  -o list    output field list (0, 1.f, 2.f; comma/space separated)\n")
  p = b_push_str(buf, p, "  -t char    use single-byte char as input and output delimiter\n")
  p = b_push_str(buf, p, "  --         end of options\n")
  p = b_push_str(buf, p, "  --help     print this help and exit\n")
  p = b_push_str(buf, p, "\nOperands:\n")
  p = b_push_str(buf, p, "  -          read standard input (file1 or file2, not both)\n")
  if p <= buf.len() {
    return write_all_fd(1i32, buf, 0usize, p)
  }
  return false
}

fn emit_illegal_opt(errbuf: &mut [u8], bad: u8) {
  let mut p: usize = 0usize
  p = b_push_str(errbuf, p, "phase_join: illegal option -- ")
  p = b_push(errbuf, p, bad)
  p = b_push_str(errbuf, p, "\nusage: phase_join [-a fileno | -v fileno] [-e string] [-i] [-1 field] [-2 field]\n            [-o list] [-t char] file1 file2\n")
  write_errbuf(errbuf, p)
}

fn emit_unrec_opt(errbuf: &mut [u8], arg: &[u8], len: usize)
  requires len <= arg.len()
{
  let mut p: usize = 0usize
  p = b_push_str(errbuf, p, "phase_join: unrecognized option `")
  p = b_push_bytes(errbuf, p, arg, 0usize, len)
  p = b_push_str(errbuf, p, "'\nusage: phase_join [-a fileno | -v fileno] [-e string] [-i] [-1 field] [-2 field]\n            [-o list] [-t char] file1 file2\n")
  write_errbuf(errbuf, p)
}

fn emit_missing_arg(errbuf: &mut [u8], opt: u8) {
  let mut p: usize = 0usize
  p = b_push_str(errbuf, p, "phase_join: option requires an argument -- ")
  p = b_push(errbuf, p, opt)
  p = b_push_str(errbuf, p, "\nusage: phase_join [-a fileno | -v fileno] [-e string] [-i] [-1 field] [-2 field]\n            [-o list] [-t char] file1 file2\n")
  write_errbuf(errbuf, p)
}

fn emit_file_err(errbuf: &mut [u8], path: &[u8], path_len: usize, msg: str)
  requires path_len <= path.len()
{
  let mut p: usize = 0usize
  p = b_push_str(errbuf, p, "phase_join: ")
  p = b_push_bytes(errbuf, p, path, 0usize, path_len)
  p = b_push_str(errbuf, p, ": ")
  p = b_push_str(errbuf, p, msg)
  p = b_push(errbuf, p, '\n' as u8)
  write_errbuf(errbuf, p)
}

// ---------- Branchless 64-bit SWAR scanners & lexicographical comparators ----------

#inline
fn swar_byte_mask(w: u64, b: u8) -> u64 {
  let pat: u64 = wrapping_mul(b as u64, 0x0101010101010101u64)
  let x: u64 = w ^ pat
  let lo: u64 = (x & 0x7F7F7F7F7F7F7F7Fu64) + 0x7F7F7F7F7F7F7F7Fu64
  return (((lo | x | 0x7F7F7F7F7F7F7F7Fu64) ^ 0xFFFFFFFFFFFFFFFFu64)) & 0x8080808080808080u64
}

#inline
#inline
fn swar_load_be64(buf: &[u8], i: usize) -> u64 {
  let mut v: u64 = (buf[i] as u64) << 56u64
  v = v | ((buf[i + 1usize] as u64) << 48u64)
  v = v | ((buf[i + 2usize] as u64) << 40u64)
  v = v | ((buf[i + 3usize] as u64) << 32u64)
  v = v | ((buf[i + 4usize] as u64) << 24u64)
  v = v | ((buf[i + 5usize] as u64) << 16u64)
  v = v | ((buf[i + 6usize] as u64) << 8u64)
  v = v | (buf[i + 7usize] as u64)
  return v
}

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

#inline
fn swar_ws_mask(w: u64) -> u64 {
  let xs: u64 = w ^ 0x2020202020202020u64
  let ls: u64 = (xs & 0x7F7F7F7F7F7F7F7Fu64) + 0x7F7F7F7F7F7F7F7Fu64
  let ms: u64 = (((ls | xs | 0x7F7F7F7F7F7F7F7Fu64) ^ 0xFFFFFFFFFFFFFFFFu64)) & 0x8080808080808080u64
  let xt: u64 = w ^ 0x0909090909090909u64
  let lt: u64 = (xt & 0x7F7F7F7F7F7F7F7Fu64) + 0x7F7F7F7F7F7F7F7Fu64
  let mt: u64 = (((lt | xt | 0x7F7F7F7F7F7F7F7Fu64) ^ 0xFFFFFFFFFFFFFFFFu64)) & 0x8080808080808080u64
  return ms | mt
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

fn find_byte_swar(buf: &[u8], start: usize, end: usize, target: u8) -> usize
  requires start <= end
  requires end <= buf.len()
{
  let pat: u64 = wrapping_mul(target as u64, 0x0101010101010101u64)
  let mut i: usize = start
  while i + 8usize <= end {
    let x: u64 = swar_load_le64(buf, i) ^ pat
    let lo: u64 = (x & 0x7F7F7F7F7F7F7F7Fu64) + 0x7F7F7F7F7F7F7F7Fu64
    let m: u64 = (((lo | x | 0x7F7F7F7F7F7F7F7Fu64) ^ 0xFFFFFFFFFFFFFFFFu64)) & 0x8080808080808080u64
    if m != 0u64 {
      let byte_off: usize = ((ctz64(m) as usize) >> 3usize) & 7usize
      return i + byte_off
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

fn find_ws_swar(buf: &[u8], start: usize, end: usize) -> usize
  requires start <= end
  requires end <= buf.len()
{
  let mut i: usize = start
  while i + 8usize <= end {
    let m: u64 = swar_ws_mask(swar_load_le64(buf, i))
    if m != 0u64 {
      let byte_off: usize = ((ctz64(m) as usize) >> 3usize) & 7usize
      return i + byte_off
    }
    i = i + 8usize
  }
  while i < end {
    let b: u8 = buf[i]
    if b == 32u8 || b == 9u8 {
      return i
    }
    i = i + 1usize
  }
  return end
}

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
    let wa: u64 = swar_load_be64(a, a_off + i)
    let wb: u64 = swar_load_be64(b, b_off + i)
    if wa != wb {
      if wa < wb {
        return -1i32
      }
      return 1i32
    }
    i = i + 8usize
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
    let wa: u64 = swar_tolower_u64(swar_load_be64(a, a_off + i))
    let wb: u64 = swar_tolower_u64(swar_load_be64(b, b_off + i))
    if wa != wb {
      if wa < wb {
        return -1i32
      }
      return 1i32
    }
    i = i + 8usize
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

// Compare two join keys honoring Apple BSD missing-field ordering:
// missing sorts GREATER than any present field (even empty ""), two missing keys are equal.
#inline
fn cmp_keys(
  has1: bool,
  a: &[u8],
  a_off: usize,
  a_len: usize,
  has2: bool,
  b: &[u8],
  b_off: usize,
  b_len: usize,
  ignore_case: bool
) -> i32
  requires a_off <= a.len()
  requires a_len <= a.len() - a_off
  requires b_off <= b.len()
  requires b_len <= b.len() - b_off
{
  if !has1 && !has2 {
    return 0i32
  }
  if !has1 {
    return 1i32
  }
  if !has2 {
    return -1i32
  }
  if ignore_case {
    return cmp_bytes_icase(a, a_off, a_len, b, b_off, b_len)
  }
  return cmp_bytes_exact(a, a_off, a_len, b, b_off, b_len)
}

// ---------- Field extraction (zero-allocation key scan + reusable split) ----------

// Extract 0-based field `target` from line buf[off..off+len].
// Writes out_span[0] = present (0/1), out_span[1] = field_off, out_span[2] = field_len.
#inline
fn extract_key_span(
  buf: &[u8],
  off: usize,
  len: usize,
  use_delim: bool,
  delim: u8,
  target: usize,
  out_span: &mut [usize]
)
  requires off <= buf.len()
  requires len <= buf.len() - off
  requires out_span.len() >= 3usize
{
  let end: usize = off + len
  if end > buf.len() {
    out_span[0] = 0usize
    out_span[1] = off
    out_span[2] = 0usize
    return
  }
  if use_delim {
    let mut f: usize = 0usize
    let mut p: usize = off
    while f < target {
      if p > end {
        out_span[0] = 0usize
        out_span[1] = end
        out_span[2] = 0usize
        return
      }
      let sep: usize = find_byte_swar(buf, p, end, delim)
      if sep >= end {
        out_span[0] = 0usize
        out_span[1] = end
        out_span[2] = 0usize
        return
      }
      p = sep + 1usize
      f = f + 1usize
    }
    if p <= end {
      let sep2: usize = find_byte_swar(buf, p, end, delim)
      out_span[0] = 1usize
      out_span[1] = p
      out_span[2] = sep2 - p
      return
    }
    out_span[0] = 0usize
    out_span[1] = end
    out_span[2] = 0usize
    return
  }

  // Default whitespace mode: leading/multiple/trailing space & tab ignored
  let mut p: usize = off
  while p < end {
    let b: u8 = buf[p]
    if b != 32u8 && b != 9u8 {
      break
    }
    p = p + 1usize
  }
  let mut f: usize = 0usize
  while p < end {
    let fend: usize = if p <= end { find_ws_swar(buf, p, end) } else { end }
    if f == target {
      out_span[0] = 1usize
      out_span[1] = p
      out_span[2] = fend - p
      return
    }
    p = fend
    while p < end {
      let b: u8 = buf[p]
      if b != 32u8 && b != 9u8 {
        break
      }
      p = p + 1usize
    }
    f = f + 1usize
  }
  out_span[0] = 0usize
  out_span[1] = end
  out_span[2] = 0usize
}

// Count total fields and fill offs/lens for line buf[off..off+len].
// Returns field count, or cap + 1 if capacity was insufficient (caller grows and retries).
fn split_fields_into(
  buf: &[u8],
  off: usize,
  len: usize,
  use_delim: bool,
  delim: u8,
  offs: &mut [usize],
  lens: &mut [usize],
  cap: usize
) -> usize
  requires off <= buf.len()
  requires len <= buf.len() - off
  requires cap <= offs.len()
  requires cap <= lens.len()
{
  let end: usize = off + len
  if end > buf.len() {
    return 0usize
  }
  if use_delim {
    let mut cnt: usize = 0usize
    let mut p: usize = off
    loop {
      if cnt >= cap {
        return cap + 1usize
      }
      if p <= end {
        let sep: usize = find_byte_swar(buf, p, end, delim)
        if cnt < offs.len() && cnt < lens.len() {
          offs[cnt] = p
          lens[cnt] = sep - p
        }
        cnt = cnt + 1usize
        if sep >= end {
          break
        }
        p = sep + 1usize
      } else {
        break
      }
    }
    return cnt
  }

  let mut cnt: usize = 0usize
  let mut p: usize = off
  while p < end {
    let b: u8 = buf[p]
    if b != 32u8 && b != 9u8 {
      break
    }
    p = p + 1usize
  }
  while p < end {
    if cnt >= cap {
      return cap + 1usize
    }
    let fend: usize = if p <= end { find_ws_swar(buf, p, end) } else { end }
    if cnt < offs.len() && cnt < lens.len() {
      offs[cnt] = p
      lens[cnt] = fend - p
    }
    cnt = cnt + 1usize
    p = fend
    while p < end {
      let b: u8 = buf[p]
      if b != 32u8 && b != 9u8 {
        break
      }
      p = p + 1usize
    }
  }
  return cnt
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
fn emit_byte(out_buf: &mut [u8], out_cap: usize, out_pos: &mut [usize], ch: u8) -> bool
  requires out_cap <= out_buf.len()
  requires out_cap >= 1usize
  requires out_pos.len() >= 1usize
{
  let mut pos: usize = out_pos[0]
  if pos > out_cap {
    return false
  }
  if pos == out_cap {
    if !write_all_fd(1i32, out_buf, 0usize, pos) {
      return false
    }
    pos = 0usize
  }
  if pos < out_buf.len() {
    out_buf[pos] = ch
    out_pos[0] = pos + 1usize
    return true
  }
  return false
}

#inline
fn emit_slice(
  out_buf: &mut [u8],
  out_cap: usize,
  out_pos: &mut [usize],
  src: &[u8],
  off: usize,
  len: usize
) -> bool
  requires out_cap <= out_buf.len()
  requires out_cap >= 1usize
  requires out_pos.len() >= 1usize
  requires off <= src.len()
  requires len <= src.len() - off
{
  if len == 0usize {
    return true
  }
  let mut pos: usize = out_pos[0]
  if pos > out_cap {
    return false
  }
  if len <= out_cap - pos {
    if pos <= out_buf.len() && len <= out_buf.len() - pos {
      copy_slice(out_buf, pos, src, off, len)
      out_pos[0] = pos + len
      return true
    }
    return false
  }
  if pos > 0usize {
    if !write_all_fd(1i32, out_buf, 0usize, pos) {
      return false
    }
    out_pos[0] = 0usize
  }
  if len <= out_cap {
    if len <= out_buf.len() {
      copy_slice(out_buf, 0usize, src, off, len)
      out_pos[0] = len
      return true
    }
    return false
  }
  return write_all_fd(1i32, src, off, len)
}

#inline
fn emit_field_val(
  out_buf: &mut [u8],
  out_cap: usize,
  out_pos: &mut [usize],
  src: &[u8],
  off: usize,
  len: usize,
  has_field: bool,
  has_e: bool,
  e_buf: &[u8],
  e_len: usize
) -> bool
  requires out_cap <= out_buf.len()
  requires out_cap >= 1usize
  requires out_pos.len() >= 1usize
  requires off <= src.len()
  requires len <= src.len() - off
  requires e_len <= e_buf.len()
{
  if !has_field || len == 0usize {
    if has_e {
      return emit_slice(out_buf, out_cap, out_pos, e_buf, 0usize, e_len)
    }
    return true
  }
  return emit_slice(out_buf, out_cap, out_pos, src, off, len)
}

// Emit a default-format joined line: join_field, other fields of l1, other fields of l2.
fn emit_default_pair(
  out_buf: &mut [u8],
  out_cap: usize,
  out_pos: &mut [usize],
  out_sep: u8,
  has_e: bool,
  e_buf: &[u8],
  e_len: usize,
  j1: usize,
  j2: usize,
  b1: &[u8],
  o1: &[usize],
  l1: &[usize],
  c1: usize,
  b2: &[u8],
  o2: &[usize],
  l2: &[usize],
  c2: usize
) -> bool
  requires out_cap <= out_buf.len()
  requires out_cap >= 1usize
  requires out_pos.len() >= 1usize
  requires e_len <= e_buf.len()
  requires c1 <= o1.len()
  requires c1 <= l1.len()
  requires c2 <= o2.len()
  requires c2 <= l2.len()
{
  // Join field (from l1 if present, else l2; both missing -> empty/-e)
  let mut emitted_key: bool = false
  if j1 < c1 {
    let kf_off: usize = o1[j1]
    let kf_len: usize = l1[j1]
    if kf_off <= b1.len() && kf_len <= b1.len() - kf_off {
      if !emit_field_val(out_buf, out_cap, out_pos, b1, kf_off, kf_len, true, has_e, e_buf, e_len) {
        return false
      }
      emitted_key = true
    } else {
      return false
    }
  } else if j2 < c2 {
    let kf_off: usize = o2[j2]
    let kf_len: usize = l2[j2]
    if kf_off <= b2.len() && kf_len <= b2.len() - kf_off {
      if !emit_field_val(out_buf, out_cap, out_pos, b2, kf_off, kf_len, true, has_e, e_buf, e_len) {
        return false
      }
      emitted_key = true
    } else {
      return false
    }
  }
  if !emitted_key && has_e {
    if !emit_slice(out_buf, out_cap, out_pos, e_buf, 0usize, e_len) {
      return false
    }
  }

  let mut i: usize = 0usize
  while i < c1 {
    if i != j1 {
      if !emit_byte(out_buf, out_cap, out_pos, out_sep) {
        return false
      }
      let fo: usize = o1[i]
      let fl: usize = l1[i]
      if fo <= b1.len() && fl <= b1.len() - fo {
        if !emit_field_val(out_buf, out_cap, out_pos, b1, fo, fl, true, has_e, e_buf, e_len) {
          return false
        }
      } else {
        return false
      }
    }
    i = i + 1usize
  }

  let mut k: usize = 0usize
  while k < c2 {
    if k != j2 {
      if !emit_byte(out_buf, out_cap, out_pos, out_sep) {
        return false
      }
      let fo: usize = o2[k]
      let fl: usize = l2[k]
      if fo <= b2.len() && fl <= b2.len() - fo {
        if !emit_field_val(out_buf, out_cap, out_pos, b2, fo, fl, true, has_e, e_buf, e_len) {
          return false
        }
      } else {
        return false
      }
    }
    k = k + 1usize
  }

  return emit_byte(out_buf, out_cap, out_pos, 10u8)
}

// Emit a default-format unpairable line: join_field, then all other fields in order.
fn emit_default_single(
  out_buf: &mut [u8],
  out_cap: usize,
  out_pos: &mut [usize],
  out_sep: u8,
  has_e: bool,
  e_buf: &[u8],
  e_len: usize,
  jf: usize,
  b: &[u8],
  offs: &[usize],
  lens: &[usize],
  cnt: usize
) -> bool
  requires out_cap <= out_buf.len()
  requires out_cap >= 1usize
  requires out_pos.len() >= 1usize
  requires e_len <= e_buf.len()
  requires cnt <= offs.len()
  requires cnt <= lens.len()
{
  if jf < cnt {
    let kf_off: usize = offs[jf]
    let kf_len: usize = lens[jf]
    if kf_off <= b.len() && kf_len <= b.len() - kf_off {
      if !emit_field_val(out_buf, out_cap, out_pos, b, kf_off, kf_len, true, has_e, e_buf, e_len) {
        return false
      }
    } else {
      return false
    }
  } else if has_e {
    if !emit_slice(out_buf, out_cap, out_pos, e_buf, 0usize, e_len) {
      return false
    }
  }

  let mut i: usize = 0usize
  while i < cnt {
    if i != jf {
      if !emit_byte(out_buf, out_cap, out_pos, out_sep) {
        return false
      }
      let fo: usize = offs[i]
      let fl: usize = lens[i]
      if fo <= b.len() && fl <= b.len() - fo {
        if !emit_field_val(out_buf, out_cap, out_pos, b, fo, fl, true, has_e, e_buf, e_len) {
          return false
        }
      } else {
        return false
      }
    }
    i = i + 1usize
  }
  return emit_byte(out_buf, out_cap, out_pos, 10u8)
}

// Emit formatted output using -o specs (spec_file: 0=join, 1=file1, 2=file2; spec_field: 0-based).
// has_l1 / has_l2 control whether file1 / file2 line is present (for -a / -v unpairable rows).
fn emit_formatted(
  out_buf: &mut [u8],
  out_cap: usize,
  out_pos: &mut [usize],
  out_sep: u8,
  has_e: bool,
  e_buf: &[u8],
  e_len: usize,
  spec_file: &[u8],
  spec_field: &[usize],
  spec_cnt: usize,
  j1: usize,
  j2: usize,
  has_l1: bool,
  b1: &[u8],
  o1: &[usize],
  l1: &[usize],
  c1: usize,
  has_l2: bool,
  b2: &[u8],
  o2: &[usize],
  l2: &[usize],
  c2: usize
) -> bool
  requires out_cap <= out_buf.len()
  requires out_cap >= 1usize
  requires out_pos.len() >= 1usize
  requires e_len <= e_buf.len()
  requires spec_cnt <= spec_file.len()
  requires spec_cnt <= spec_field.len()
  requires c1 <= o1.len()
  requires c1 <= l1.len()
  requires c2 <= o2.len()
  requires c2 <= l2.len()
{
  let mut si: usize = 0usize
  while si < spec_cnt {
    if si > 0usize {
      if !emit_byte(out_buf, out_cap, out_pos, out_sep) {
        return false
      }
    }
    let sf: u8 = spec_file[si]
    let fld: usize = spec_field[si]
    if sf == 0u8 {
      if has_l1 && j1 < c1 {
        let fo: usize = o1[j1]
        let fl: usize = l1[j1]
        if fo <= b1.len() && fl <= b1.len() - fo {
          if !emit_field_val(out_buf, out_cap, out_pos, b1, fo, fl, true, has_e, e_buf, e_len) {
            return false
          }
        } else {
          return false
        }
      } else if has_l2 && j2 < c2 {
        let fo: usize = o2[j2]
        let fl: usize = l2[j2]
        if fo <= b2.len() && fl <= b2.len() - fo {
          if !emit_field_val(out_buf, out_cap, out_pos, b2, fo, fl, true, has_e, e_buf, e_len) {
            return false
          }
        } else {
          return false
        }
      } else if has_e {
        if !emit_slice(out_buf, out_cap, out_pos, e_buf, 0usize, e_len) {
          return false
        }
      }
    } else if sf == 1u8 {
      if has_l1 && fld < c1 {
        let fo: usize = o1[fld]
        let fl: usize = l1[fld]
        if fo <= b1.len() && fl <= b1.len() - fo {
          if !emit_field_val(out_buf, out_cap, out_pos, b1, fo, fl, true, has_e, e_buf, e_len) {
            return false
          }
        } else {
          return false
        }
      } else if has_e {
        if !emit_slice(out_buf, out_cap, out_pos, e_buf, 0usize, e_len) {
          return false
        }
      }
    } else {
      if has_l2 && fld < c2 {
        let fo: usize = o2[fld]
        let fl: usize = l2[fld]
        if fo <= b2.len() && fl <= b2.len() - fo {
          if !emit_field_val(out_buf, out_cap, out_pos, b2, fo, fl, true, has_e, e_buf, e_len) {
            return false
          }
        } else {
          return false
        }
      } else if has_e {
        if !emit_slice(out_buf, out_cap, out_pos, e_buf, 0usize, e_len) {
          return false
        }
      }
    }
    si = si + 1usize
  }
  return emit_byte(out_buf, out_cap, out_pos, 10u8)
}

// ---------- CLI integer & -o spec parsers ----------

// Parse 1-based positive integer from buf[off..off+len].
// Returns 0 on error (empty, non-digit, zero, or overflow > 1_000_000_000).
fn parse_pos_usize(buf: &[u8], off: usize, len: usize) -> usize
  requires off <= buf.len()
  requires len <= buf.len() - off
{
  if len == 0usize {
    return 0usize
  }
  let end: usize = off + len
  let mut val: usize = 0usize
  let mut i: usize = off
  while i < end {
    if i < buf.len() {
      let b: u8 = buf[i]
      if b < 48u8 || b > 57u8 {
        return 0usize
      }
      let d: usize = (b - 48u8) as usize
      if val > 99999999usize {
        return 0usize
      }
      val = val * 10usize + d
    } else {
      return 0usize
    }
    i = i + 1usize
  }
  return val
}

// Parse -o list argument (comma, space, or tab separated items of form "0", "1.f", "2.f").
// Returns 0 on success, 1 on malformed spec, 2 on field number < 1, 3 on too many specs.
fn parse_olist(
  buf: &[u8],
  len: usize,
  spec_file: &mut [u8],
  spec_field: &mut [usize],
  spec_cnt_box: &mut [usize],
  max_specs: usize
) -> i32
  requires len <= buf.len()
  requires spec_cnt_box.len() >= 1usize
  requires max_specs <= spec_file.len()
  requires max_specs <= spec_field.len()
{
  let mut i: usize = 0usize
  let mut cnt: usize = spec_cnt_box[0]
  while i < len {
    while i < len {
      let b: u8 = buf[i]
      if b == 44u8 || b == 32u8 || b == 9u8 {
        i = i + 1usize
      } else {
        break
      }
    }
    if i >= len {
      break
    }
    let start: usize = i
    while i < len {
      let b: u8 = buf[i]
      if b == 44u8 || b == 32u8 || b == 9u8 {
        break
      }
      i = i + 1usize
    }
    let tok_len: usize = i - start
    if tok_len == 0usize {
      continue
    }
    if cnt >= max_specs {
      return 3i32
    }
    if start < buf.len() {
      let c0: u8 = buf[start]
      if tok_len == 1usize && c0 == 48u8 {
        if cnt < spec_file.len() && cnt < spec_field.len() {
          spec_file[cnt] = 0u8
          spec_field[cnt] = 0usize
        }
        cnt = cnt + 1usize
      } else if tok_len >= 3usize && (c0 == 49u8 || c0 == 50u8) {
        let dot_idx: usize = start + 1usize
        if dot_idx < buf.len() {
          if buf[dot_idx] != 46u8 {
            return 1i32
          }
        } else {
          return 1i32
        }
        let f_off: usize = start + 2usize
        let f_len: usize = tok_len - 2usize
        if f_off <= buf.len() && f_len <= buf.len() - f_off {
          // Verify all digits first to distinguish malformed vs < 1
          let mut j: usize = f_off
          let fend: usize = f_off + f_len
          while j < fend {
            if j < buf.len() {
              let db: u8 = buf[j]
              if db < 48u8 || db > 57u8 {
                return 1i32
              }
            }
            j = j + 1usize
          }
          let fnum: usize = parse_pos_usize(buf, f_off, f_len)
          if fnum < 1usize {
            return 2i32
          }
          let sf: u8 = if c0 == 49u8 { 1u8 } else { 2u8 }
          if cnt < spec_file.len() && cnt < spec_field.len() {
            spec_file[cnt] = sf
            spec_field[cnt] = fnum - 1usize
          }
          cnt = cnt + 1usize
        } else {
          return 1i32
        }
      } else {
        return 1i32
      }
    } else {
      return 1i32
    }
  }
  spec_cnt_box[0] = cnt
  return 0i32
}

// ---------- Streaming line reader (64 KiB buffer + dynamic mega-line fallback) ----------
// state[0] = in_pos, state[1] = in_end, state[2] = eof (0/1), state[3] = io_err (0/1)
// line_meta[0] = valid (0/1), line_meta[1] = is_ovf (0/1), line_meta[2] = start, line_meta[3] = len

fn read_fast_inbuf(
  fd: i64,
  in_buf: &mut [u8],
  in_cap: usize,
  state: &mut [usize],
  line_meta: &mut [usize]
) -> i32
  requires in_cap <= in_buf.len()
  requires in_cap >= 1usize
  requires state.len() >= 5usize
  requires line_meta.len() >= 4usize
{
  let mut in_pos: usize = state[0]
  let mut in_end: usize = state[1]
  let mut eof: usize = state[2]
  if in_end > in_cap || in_pos > in_end {
    state[3] = 1usize
    line_meta[0] = 0usize
    return -1i32
  }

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

  let rem: usize = in_end - in_pos
  if in_pos > 0usize && rem > 0usize {
    shift_left(in_buf, in_pos, rem)
  }
  in_pos = 0usize
  in_end = rem
  state[0] = 0usize
  state[1] = in_end

  while in_end < in_cap && eof == 0usize {
    let space: usize = in_cap - in_end
    let nr: i64 = if in_end <= in_buf.len() && space <= in_buf.len() - in_end {
      read_src(fd, state[4] as i64, in_buf, in_end, space)
    } else {
      state[3] = 1usize
      line_meta[0] = 0usize
      return -1i32
    }
    if nr > 0i64 { state[4] = state[4] + (nr as usize) }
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
    if scan_from <= in_end && in_end <= in_buf.len() {
      let nl2: usize = find_nl_swar(in_buf, scan_from, in_end)
      if nl2 < in_end {
        line_meta[0] = 1usize
        line_meta[1] = 0usize
        line_meta[2] = 0usize
        line_meta[3] = nl2
        state[0] = nl2 + 1usize
        return 1i32
      }
    } else {
      state[3] = 1usize
      line_meta[0] = 0usize
      return -1i32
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

  return 2i32
}

// ---------- Option helper: fetch next arg value (attached or separate) ----------

// Reads argument value for option `opt_ch` at argbuf[ci..alen] or argv[ai+1].
// Returns length (>= 0) on success and writes consumed_next[0] = 0 or 1.
// Returns -1 if missing, -2 if too long.
fn take_opt_val(
  argbuf: &[u8],
  alen: usize,
  ci: usize,
  ai: i64,
  argc: i64,
  valbuf: &mut [u8],
  consumed_next: &mut [usize]
) -> i64
  requires alen <= argbuf.len()
  requires consumed_next.len() >= 1usize
{
  if ci + 1usize < alen {
    let voff: usize = ci + 1usize
    let vlen: usize = alen - voff
    if vlen >= valbuf.len() {
      return -2i64
    }
    if voff <= argbuf.len() && vlen <= argbuf.len() - voff && vlen <= valbuf.len() {
      copy_slice(valbuf, 0usize, argbuf, voff, vlen)
    }
    consumed_next[0] = 0usize
    return vlen as i64
  }
  if ai + 1i64 >= argc {
    return -1i64
  }
  let vn: i64 = cli_arg_bytes((ai + 1i64) as usize, valbuf)
  if vn < 0i64 || vn >= (valbuf.len() as i64) {
    return -2i64
  }
  consumed_next[0] = 1usize
  return vn
}

// ---------- Main entry point ----------

fn main() -> i32 {
  region r {
    let mut errbuf = alloc<u8>(8192usize) in r
    let mut argbuf = alloc<u8>(4096usize) in r
    let mut valbuf = alloc<u8>(4096usize) in r
    let mut path1 = alloc<u8>(4096usize) in r
    let mut path2 = alloc<u8>(4096usize) in r
    let mut e_buf = alloc<u8>(4096usize) in r
    let max_specs: usize = 1024usize
    let mut spec_file = alloc<u8>(max_specs) in r
    let mut spec_field = alloc<usize>(max_specs) in r
    let mut spec_cnt_box = alloc<usize>(1usize) in r
    let mut consumed_next = alloc<usize>(1usize) in r
    spec_cnt_box[0] = 0usize
    consumed_next[0] = 0usize

    let argc: i64 = cli_arg_count()
    let mut j1: usize = 0usize
    let mut j2: usize = 0usize
    let mut use_delim: bool = false
    let mut delim: u8 = 32u8
    let mut out_sep: u8 = 32u8
    let mut aflag: bool = false
    let mut vflag: bool = false
    let mut unpair1: bool = false
    let mut unpair2: bool = false
    let mut has_e: bool = false
    let mut e_len: usize = 0usize
    let mut ignore_case: bool = false
    let mut stop_opts: bool = false

    let mut pos_count: usize = 0usize
    let mut path1_len: usize = 0usize
    let mut path2_len: usize = 0usize

    let mut ai: i64 = 1i64
    while ai < argc {
      let an: i64 = cli_arg_bytes(ai as usize, argbuf)
      if an < 0i64 || an >= 4096i64 {
        emit_err_str(errbuf, "phase_join: argument too long\n")
        return 1i32
      }
      let alen: usize = an as usize
      if alen >= argbuf.len() {
        emit_err_str(errbuf, "phase_join: argument too long\n")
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
              emit_err_str(errbuf, "phase_join: write error\n")
              return 1i32
            }
            return 0i32
          }
          emit_unrec_opt(errbuf, argbuf, alen)
          return 1i32
        }

        let mut ci: usize = 1usize
        let mut advance_extra: i64 = 0i64
        while ci < alen {
          if ci >= argbuf.len() {
            break
          }
          let ch: u8 = argbuf[ci]
          if ch == ('i' as u8) {
            ignore_case = true
            ci = ci + 1usize
          } else if ch == ('1' as u8) || ch == ('2' as u8) {
            let vn: i64 = take_opt_val(argbuf, alen, ci, ai, argc, valbuf, consumed_next)
            if vn == -1i64 {
              emit_missing_arg(errbuf, ch)
              return 1i32
            }
            if vn < 0i64 {
              emit_err_str(errbuf, "phase_join: argument too long\n")
              return 1i32
            }
            let vlen: usize = vn as usize
            if vlen > valbuf.len() {
              emit_err_str(errbuf, "phase_join: argument too long\n")
              return 1i32
            }
            let fnum: usize = parse_pos_usize(valbuf, 0usize, vlen)
            if fnum < 1usize {
              if ch == ('1' as u8) {
                emit_err_str(errbuf, "phase_join: -1 option field number less than 1\n")
              } else {
                emit_err_str(errbuf, "phase_join: -2 option field number less than 1\n")
              }
              return 1i32
            }
            if ch == ('1' as u8) {
              j1 = fnum - 1usize
            } else {
              j2 = fnum - 1usize
            }
            advance_extra = consumed_next[0] as i64
            break
          } else if ch == ('a' as u8) || ch == ('v' as u8) {
            let vn: i64 = take_opt_val(argbuf, alen, ci, ai, argc, valbuf, consumed_next)
            if vn == -1i64 {
              emit_missing_arg(errbuf, ch)
              return 1i32
            }
            if vn < 0i64 {
              emit_err_str(errbuf, "phase_join: argument too long\n")
              return 1i32
            }
            let vlen: usize = vn as usize
            if vlen != 1usize || (valbuf[0] != ('1' as u8) && valbuf[0] != ('2' as u8)) {
              if ch == ('a' as u8) {
                emit_err_str(errbuf, "phase_join: -a option file number not 1 or 2\n")
              } else {
                emit_err_str(errbuf, "phase_join: -v option file number not 1 or 2\n")
              }
              return 1i32
            }
            if ch == ('a' as u8) {
              aflag = true
            } else {
              vflag = true
            }
            if valbuf[0] == ('1' as u8) {
              unpair1 = true
            } else {
              unpair2 = true
            }
            advance_extra = consumed_next[0] as i64
            break
          } else if ch == ('e' as u8) {
            let vn: i64 = take_opt_val(argbuf, alen, ci, ai, argc, valbuf, consumed_next)
            if vn == -1i64 {
              emit_missing_arg(errbuf, ch)
              return 1i32
            }
            if vn < 0i64 {
              emit_err_str(errbuf, "phase_join: -e string too long\n")
              return 1i32
            }
            let vlen: usize = vn as usize
            if vlen > valbuf.len() || vlen > e_buf.len() {
              emit_err_str(errbuf, "phase_join: -e string too long\n")
              return 1i32
            }
            copy_slice(e_buf, 0usize, valbuf, 0usize, vlen)
            e_len = vlen
            has_e = true
            advance_extra = consumed_next[0] as i64
            break
          } else if ch == ('t' as u8) {
            let vn: i64 = take_opt_val(argbuf, alen, ci, ai, argc, valbuf, consumed_next)
            if vn == -1i64 {
              emit_missing_arg(errbuf, ch)
              return 1i32
            }
            if vn < 0i64 {
              emit_err_str(errbuf, "phase_join: illegal tab character specification\n")
              return 1i32
            }
            let vlen: usize = vn as usize
            if vlen == 0usize {
              use_delim = true
              delim = 0u8
              out_sep = 0u8
            } else if vlen == 1usize {
              use_delim = true
              delim = valbuf[0]
              out_sep = valbuf[0]
            } else {
              emit_err_str(errbuf, "phase_join: illegal tab character specification\n")
              return 1i32
            }
            advance_extra = consumed_next[0] as i64
            break
          } else if ch == ('o' as u8) {
            let vn: i64 = take_opt_val(argbuf, alen, ci, ai, argc, valbuf, consumed_next)
            if vn == -1i64 {
              emit_missing_arg(errbuf, ch)
              return 1i32
            }
            if vn < 0i64 {
              emit_err_str(errbuf, "phase_join: -o option too long\n")
              return 1i32
            }
            let vlen: usize = vn as usize
            if vlen > valbuf.len() {
              emit_err_str(errbuf, "phase_join: -o option too long\n")
              return 1i32
            }
            let prc: i32 = parse_olist(valbuf, vlen, spec_file, spec_field, spec_cnt_box, max_specs)
            if prc == 1i32 {
              emit_err_str(errbuf, "phase_join: malformed -o option field\n")
              return 1i32
            }
            if prc == 2i32 {
              emit_err_str(errbuf, "phase_join: field numbers are 1 based\n")
              return 1i32
            }
            if prc == 3i32 {
              emit_err_str(errbuf, "phase_join: too many -o option fields\n")
              return 1i32
            }
            advance_extra = consumed_next[0] as i64
            break
          } else {
            emit_illegal_opt(errbuf, ch)
            return 1i32
          }
        }
        ai = ai + 1i64 + advance_extra
        continue
      }

      // First non-option (including "-") stops BSD option parsing
      stop_opts = true
      if pos_count == 0usize {
        if alen == 0usize {
          emit_err_str(errbuf, "phase_join: empty file1 operand\n")
          return 1i32
        }
        copy_slice(path1, 0usize, argbuf, 0usize, alen)
        path1_len = alen
        pos_count = 1usize
      } else if pos_count == 1usize {
        if alen == 0usize {
          emit_err_str(errbuf, "phase_join: empty file2 operand\n")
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

    if aflag && vflag {
      emit_err_str(errbuf, "phase_join: the -a and -v options are mutually exclusive\n")
      return 1i32
    }

    if pos_count != 2usize {
      emit_usage(errbuf)
      return 1i32
    }

    let is_stdin1: bool = path1_len == 1usize && path1[0] == ('-' as u8)
    let is_stdin2: bool = path2_len == 1usize && path2[0] == ('-' as u8)
    if is_stdin1 && is_stdin2 {
      emit_err_str(errbuf, "phase_join: only one input file may be stdin\n")
      return 1i32
    }

    if path1_len > path1.len() || path2_len > path2.len() {
      emit_err_str(errbuf, "phase_join: argument too long\n")
      return 1i32
    }

    // Open input file(s) before reading or emitting any stdout (fail-closed)
    let mut fd1: i64 = -2i64
    if !is_stdin1 {
      fd1 = open_readonly(path1, path1_len)
      if fd1 < 0i64 {
        emit_file_err(errbuf, path1, path1_len, "No such file or directory")
        return 1i32
      }
    }

    let mut fd2: i64 = -2i64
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

    // Streaming buffers: 64 KiB per input + 64 KiB output + lazy mega-line overflow buffers
    let in_cap: usize = 65536usize
    let out_cap: usize = 65536usize
    let max_line_cap: usize = 67108864usize
    let max_grp_bytes: usize = 67108864usize
    let max_grp_lines: usize = 1048576usize
    let max_fields_cap: usize = 65536usize

    let mut in1_buf = alloc<u8>(in_cap) in r
    let mut in2_buf = alloc<u8>(in_cap) in r
    let mut out_buf = alloc<u8>(out_cap) in r
    let mut out_pos = alloc<usize>(1usize) in r
    out_pos[0] = 0usize

    let mut ovf1_cap: usize = 1024usize
    let mut ovf1_buf = alloc<u8>(ovf1_cap) in r
    let mut ovf2_cap: usize = 1024usize
    let mut ovf2_buf = alloc<u8>(ovf2_cap) in r

    // Reusable duplicate-key group buffers for file2
    let mut g2_cap: usize = 65536usize
    let mut g2_data = alloc<u8>(g2_cap) in r
    let mut g2_lcap: usize = 256usize
    let mut g2_offs = alloc<usize>(g2_lcap) in r
    let mut g2_lens = alloc<usize>(g2_lcap) in r

    // Reusable skip-key buffer for -v mode (strict O(1) memory even on giant runs)
    let mut sk_cap: usize = 1024usize
    let mut sk_buf = alloc<u8>(sk_cap) in r

    // Reusable field index buffers (auto-grow up to max_fields_cap)
    let mut f1_cap: usize = 256usize
    let mut f1_offs = alloc<usize>(f1_cap) in r
    let mut f1_lens = alloc<usize>(f1_cap) in r
    let mut f2_cap: usize = 256usize
    let mut f2_offs = alloc<usize>(f2_cap) in r
    let mut f2_lens = alloc<usize>(f2_cap) in r

    let mut k1_sp = alloc<usize>(3usize) in r
    let mut k2_sp = alloc<usize>(3usize) in r
    let mut kg_sp = alloc<usize>(3usize) in r
    let mut st1 = alloc<usize>(5usize) in r
    let mut st2 = alloc<usize>(5usize) in r
    let mut lm1 = alloc<usize>(4usize) in r
    let mut lm2 = alloc<usize>(4usize) in r
    let mut z: usize = 0usize
    while z < 4usize {
      st1[z] = 0usize
      st2[z] = 0usize
      lm1[z] = 0usize
      lm2[z] = 0usize
      z = z + 1usize
    }
    st1[4] = 0usize
    st2[4] = 0usize

    // Probe non-stdin files with initial read FIRST (catches directories with stdout = 0 B)
    if !is_stdin1 {
      let nr1: i64 = read_src(fd1, st1[4] as i64, in1_buf, 0usize, in_cap)
      if nr1 > 0i64 { st1[4] = st1[4] + (nr1 as usize) }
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
      let nr2: i64 = read_src(fd2, st2[4] as i64, in2_buf, 0usize, in_cap)
      if nr2 > 0i64 { st2[4] = st2[4] + (nr2 as usize) }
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

    let spec_cnt: usize = spec_cnt_box[0]
    if e_len > e_buf.len() || spec_cnt > spec_file.len() || spec_cnt > spec_field.len() {
      if !is_stdin1 {
        let _c1: i32 = close_fd(fd1 as i32)
      }
      if !is_stdin2 {
        let _c2: i32 = close_fd(fd2 as i32)
      }
      emit_err_str(errbuf, "phase_join: internal state error\n")
      return 1i32
    }
    let has_o: bool = spec_cnt > 0usize
    let mut need1: bool = true
    let mut need2: bool = true
    let mut io_err: bool = false
    let mut err_msg_code: i32 = 0i32 // 0=IO, 1=line cap, 2=group cap, 3=field cap

    loop {
      // Load next line from file1 if needed
      if need1 {
        let rc1: i32 = read_fast_inbuf(fd1, in1_buf, in_cap, st1, lm1)
        if rc1 < 0i32 {
          io_err = true
          break
        }
        if rc1 == 2i32 {
          let mut cur_len: usize = 0usize
          loop {
            let p1: usize = st1[0]
            let e1: usize = st1[1]
            let mut nl1: usize = e1
            if e1 <= in_cap && e1 <= in1_buf.len() && p1 <= e1 {
              nl1 = find_nl_swar(in1_buf, p1, e1)
            } else {
              io_err = true
              break
            }
            let take: usize = nl1 - p1
            if cur_len + take > ovf1_cap {
              let mut ncap: usize = ovf1_cap
              while ncap < cur_len + take {
                if ncap >= max_line_cap {
                  io_err = true
                  err_msg_code = 1i32
                  break
                }
                ncap = ncap * 2usize
              }
              if io_err || cur_len + take > ncap {
                io_err = true
                err_msg_code = 1i32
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
            let nr: i64 = read_src(fd1, st1[4] as i64, in1_buf, 0usize, in_cap)
            if nr > 0i64 { st1[4] = st1[4] + (nr as usize) }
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
        let rc2: i32 = read_fast_inbuf(fd2, in2_buf, in_cap, st2, lm2)
        if rc2 < 0i32 {
          io_err = true
          break
        }
        if rc2 == 2i32 {
          let mut cur_len: usize = 0usize
          loop {
            let p2: usize = st2[0]
            let e2: usize = st2[1]
            let mut nl2: usize = e2
            if e2 <= in_cap && e2 <= in2_buf.len() && p2 <= e2 {
              nl2 = find_nl_swar(in2_buf, p2, e2)
            } else {
              io_err = true
              break
            }
            let take: usize = nl2 - p2
            if cur_len + take > ovf2_cap {
              let mut ncap: usize = ovf2_cap
              while ncap < cur_len + take {
                if ncap >= max_line_cap {
                  io_err = true
                  err_msg_code = 1i32
                  break
                }
                ncap = ncap * 2usize
              }
              if io_err || cur_len + take > ncap {
                io_err = true
                err_msg_code = 1i32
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
            let nr: i64 = read_src(fd2, st2[4] as i64, in2_buf, 0usize, in_cap)
            if nr > 0i64 { st2[4] = st2[4] + (nr as usize) }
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

      // Determine cmp: -1 (l1 only / l1 < l2), 1 (l2 only / l1 > l2), 0 (keys equal)
      let mut cmp: i32 = 0i32
      if has1 && has2 {
        // Extract key1 span
        if ovf1 {
          if off1 <= ovf1_buf.len() && len1 <= ovf1_buf.len() - off1 {
            extract_key_span(ovf1_buf, off1, len1, use_delim, delim, j1, k1_sp)
          } else {
            io_err = true
            break
          }
        } else {
          if off1 <= in1_buf.len() && len1 <= in1_buf.len() - off1 {
            extract_key_span(in1_buf, off1, len1, use_delim, delim, j1, k1_sp)
          } else {
            io_err = true
            break
          }
        }
        // Extract key2 span
        if ovf2 {
          if off2 <= ovf2_buf.len() && len2 <= ovf2_buf.len() - off2 {
            extract_key_span(ovf2_buf, off2, len2, use_delim, delim, j2, k2_sp)
          } else {
            io_err = true
            break
          }
        } else {
          if off2 <= in2_buf.len() && len2 <= in2_buf.len() - off2 {
            extract_key_span(in2_buf, off2, len2, use_delim, delim, j2, k2_sp)
          } else {
            io_err = true
            break
          }
        }

        let hk1: bool = k1_sp[0] != 0usize
        let ko1: usize = k1_sp[1]
        let kl1: usize = k1_sp[2]
        let hk2: bool = k2_sp[0] != 0usize
        let ko2: usize = k2_sp[1]
        let kl2: usize = k2_sp[2]

        if !ovf1 && !ovf2 {
          if ko1 <= in1_buf.len() && kl1 <= in1_buf.len() - ko1 && ko2 <= in2_buf.len() && kl2 <= in2_buf.len() - ko2 {
            cmp = cmp_keys(hk1, in1_buf, ko1, kl1, hk2, in2_buf, ko2, kl2, ignore_case)
          } else {
            io_err = true
            break
          }
        } else if ovf1 && !ovf2 {
          if ko1 <= ovf1_buf.len() && kl1 <= ovf1_buf.len() - ko1 && ko2 <= in2_buf.len() && kl2 <= in2_buf.len() - ko2 {
            cmp = cmp_keys(hk1, ovf1_buf, ko1, kl1, hk2, in2_buf, ko2, kl2, ignore_case)
          } else {
            io_err = true
            break
          }
        } else if !ovf1 && ovf2 {
          if ko1 <= in1_buf.len() && kl1 <= in1_buf.len() - ko1 && ko2 <= ovf2_buf.len() && kl2 <= ovf2_buf.len() - ko2 {
            cmp = cmp_keys(hk1, in1_buf, ko1, kl1, hk2, ovf2_buf, ko2, kl2, ignore_case)
          } else {
            io_err = true
            break
          }
        } else {
          if ko1 <= ovf1_buf.len() && kl1 <= ovf1_buf.len() - ko1 && ko2 <= ovf2_buf.len() && kl2 <= ovf2_buf.len() - ko2 {
            cmp = cmp_keys(hk1, ovf1_buf, ko1, kl1, hk2, ovf2_buf, ko2, kl2, ignore_case)
          } else {
            io_err = true
            break
          }
        }
      } else if has1 {
        cmp = -1i32
      } else {
        cmp = 1i32
      }

      if cmp < 0i32 {
        if unpair1 {
          let mut c1: usize = 0usize
          loop {
            if f1_cap <= f1_offs.len() && f1_cap <= f1_lens.len() {
              if ovf1 {
                if off1 <= ovf1_buf.len() && len1 <= ovf1_buf.len() - off1 {
                  c1 = split_fields_into(ovf1_buf, off1, len1, use_delim, delim, f1_offs, f1_lens, f1_cap)
                } else {
                  io_err = true
                  break
                }
              } else {
                if off1 <= in1_buf.len() && len1 <= in1_buf.len() - off1 {
                  c1 = split_fields_into(in1_buf, off1, len1, use_delim, delim, f1_offs, f1_lens, f1_cap)
                } else {
                  io_err = true
                  break
                }
              }
            } else {
              io_err = true
              break
            }
            if c1 <= f1_cap {
              break
            }
            if f1_cap >= max_fields_cap {
              io_err = true
              err_msg_code = 3i32
              break
            }
            f1_cap = f1_cap * 2usize
            f1_offs = alloc<usize>(f1_cap) in r
            f1_lens = alloc<usize>(f1_cap) in r
          }
          if io_err {
            break
          }
          if c1 <= f1_offs.len() && c1 <= f1_lens.len() && e_len <= e_buf.len() && spec_cnt <= spec_file.len() && spec_cnt <= spec_field.len() {
            if has_o {
              let ok: bool = if ovf1 {
                emit_formatted(out_buf, out_cap, out_pos, out_sep, has_e, e_buf, e_len, spec_file, spec_field, spec_cnt, j1, j2, true, ovf1_buf, f1_offs, f1_lens, c1, false, in2_buf, f2_offs, f2_lens, 0usize)
              } else {
                emit_formatted(out_buf, out_cap, out_pos, out_sep, has_e, e_buf, e_len, spec_file, spec_field, spec_cnt, j1, j2, true, in1_buf, f1_offs, f1_lens, c1, false, in2_buf, f2_offs, f2_lens, 0usize)
              }
              if !ok {
                io_err = true
                break
              }
            } else {
              let ok: bool = if ovf1 {
                emit_default_single(out_buf, out_cap, out_pos, out_sep, has_e, e_buf, e_len, j1, ovf1_buf, f1_offs, f1_lens, c1)
              } else {
                emit_default_single(out_buf, out_cap, out_pos, out_sep, has_e, e_buf, e_len, j1, in1_buf, f1_offs, f1_lens, c1)
              }
              if !ok {
                io_err = true
                break
              }
            }
          } else {
            io_err = true
            break
          }
        }
        need1 = true
      } else if cmp > 0i32 {
        if unpair2 {
          let mut c2: usize = 0usize
          loop {
            if f2_cap <= f2_offs.len() && f2_cap <= f2_lens.len() {
              if ovf2 {
                if off2 <= ovf2_buf.len() && len2 <= ovf2_buf.len() - off2 {
                  c2 = split_fields_into(ovf2_buf, off2, len2, use_delim, delim, f2_offs, f2_lens, f2_cap)
                } else {
                  io_err = true
                  break
                }
              } else {
                if off2 <= in2_buf.len() && len2 <= in2_buf.len() - off2 {
                  c2 = split_fields_into(in2_buf, off2, len2, use_delim, delim, f2_offs, f2_lens, f2_cap)
                } else {
                  io_err = true
                  break
                }
              }
            } else {
              io_err = true
              break
            }
            if c2 <= f2_cap {
              break
            }
            if f2_cap >= max_fields_cap {
              io_err = true
              err_msg_code = 3i32
              break
            }
            f2_cap = f2_cap * 2usize
            f2_offs = alloc<usize>(f2_cap) in r
            f2_lens = alloc<usize>(f2_cap) in r
          }
          if io_err {
            break
          }
          if c2 <= f2_offs.len() && c2 <= f2_lens.len() && e_len <= e_buf.len() && spec_cnt <= spec_file.len() && spec_cnt <= spec_field.len() {
            if has_o {
              let ok: bool = if ovf2 {
                emit_formatted(out_buf, out_cap, out_pos, out_sep, has_e, e_buf, e_len, spec_file, spec_field, spec_cnt, j1, j2, false, in1_buf, f1_offs, f1_lens, 0usize, true, ovf2_buf, f2_offs, f2_lens, c2)
              } else {
                emit_formatted(out_buf, out_cap, out_pos, out_sep, has_e, e_buf, e_len, spec_file, spec_field, spec_cnt, j1, j2, false, in1_buf, f1_offs, f1_lens, 0usize, true, in2_buf, f2_offs, f2_lens, c2)
              }
              if !ok {
                io_err = true
                break
              }
            } else {
              let ok: bool = if ovf2 {
                emit_default_single(out_buf, out_cap, out_pos, out_sep, has_e, e_buf, e_len, j2, ovf2_buf, f2_offs, f2_lens, c2)
              } else {
                emit_default_single(out_buf, out_cap, out_pos, out_sep, has_e, e_buf, e_len, j2, in2_buf, f2_offs, f2_lens, c2)
              }
              if !ok {
                io_err = true
                break
              }
            }
          } else {
            io_err = true
            break
          }
        }
        need2 = true
      } else {
        // cmp == 0: matching key run!
        if vflag {
          // Strict O(1) memory path for -v: save key in sk_buf and skip all matching l1 and l2
          let hk: bool = k1_sp[0] != 0usize
          let ko: usize = k1_sp[1]
          let kl: usize = k1_sp[2]
          if hk {
            if kl > sk_cap {
              let mut ncap: usize = sk_cap
              while ncap < kl {
                if ncap >= max_line_cap {
                  io_err = true
                  err_msg_code = 1i32
                  break
                }
                ncap = ncap * 2usize
              }
              if io_err || kl > ncap {
                io_err = true
                err_msg_code = 1i32
                break
              }
              sk_buf = alloc<u8>(ncap) in r
              sk_cap = ncap
            }
            if ovf1 {
              if ko <= ovf1_buf.len() && kl <= ovf1_buf.len() - ko && kl <= sk_buf.len() {
                copy_slice(sk_buf, 0usize, ovf1_buf, ko, kl)
              } else {
                io_err = true
                break
              }
            } else {
              if ko <= in1_buf.len() && kl <= in1_buf.len() - ko && kl <= sk_buf.len() {
                copy_slice(sk_buf, 0usize, in1_buf, ko, kl)
              } else {
                io_err = true
                break
              }
            }
          }

          // Skip all file1 lines with matching key
          loop {
            let rc1: i32 = read_fast_inbuf(fd1, in1_buf, in_cap, st1, lm1)
            if rc1 < 0i32 {
              io_err = true
              break
            }
            if rc1 == 0i32 {
              break
            }
            if rc1 == 2i32 {
              let mut cur_len: usize = 0usize
              loop {
                let p1: usize = st1[0]
                let e1: usize = st1[1]
                let mut nl1: usize = e1
                if e1 <= in_cap && e1 <= in1_buf.len() && p1 <= e1 {
                  nl1 = find_nl_swar(in1_buf, p1, e1)
                } else {
                  io_err = true
                  break
                }
                let take: usize = nl1 - p1
                if cur_len + take > ovf1_cap {
                  let mut ncap: usize = ovf1_cap
                  while ncap < cur_len + take {
                    if ncap >= max_line_cap {
                      io_err = true
                      err_msg_code = 1i32
                      break
                    }
                    ncap = ncap * 2usize
                  }
                  if io_err || cur_len + take > ncap {
                    io_err = true
                    err_msg_code = 1i32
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
                let nr: i64 = read_src(fd1, st1[4] as i64, in1_buf, 0usize, in_cap)
                if nr > 0i64 { st1[4] = st1[4] + (nr as usize) }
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
              if io_err {
                break
              }
              lm1[0] = 1usize
              lm1[1] = 1usize
              lm1[2] = 0usize
              lm1[3] = cur_len
            }
            let no1: bool = lm1[1] != 0usize
            let noff1: usize = lm1[2]
            let nlen1: usize = lm1[3]
            if no1 {
              if noff1 <= ovf1_buf.len() && nlen1 <= ovf1_buf.len() - noff1 {
                extract_key_span(ovf1_buf, noff1, nlen1, use_delim, delim, j1, k1_sp)
              } else {
                io_err = true
                break
              }
            } else {
              if noff1 <= in1_buf.len() && nlen1 <= in1_buf.len() - noff1 {
                extract_key_span(in1_buf, noff1, nlen1, use_delim, delim, j1, k1_sp)
              } else {
                io_err = true
                break
              }
            }
            let nhk: bool = k1_sp[0] != 0usize
            let nko: usize = k1_sp[1]
            let nkl: usize = k1_sp[2]
            let mut eq: bool = false
            if kl <= sk_buf.len() {
              if no1 {
                if nko <= ovf1_buf.len() && nkl <= ovf1_buf.len() - nko {
                  eq = cmp_keys(nhk, ovf1_buf, nko, nkl, hk, sk_buf, 0usize, kl, ignore_case) == 0i32
                } else {
                  io_err = true
                  break
                }
              } else {
                if nko <= in1_buf.len() && nkl <= in1_buf.len() - nko {
                  eq = cmp_keys(nhk, in1_buf, nko, nkl, hk, sk_buf, 0usize, kl, ignore_case) == 0i32
                } else {
                  io_err = true
                  break
                }
              }
            } else {
              io_err = true
              break
            }
            if !eq {
              break
            }
          }
          if io_err {
            break
          }

          // Skip all file2 lines with matching key
          loop {
            let rc2: i32 = read_fast_inbuf(fd2, in2_buf, in_cap, st2, lm2)
            if rc2 < 0i32 {
              io_err = true
              break
            }
            if rc2 == 0i32 {
              break
            }
            if rc2 == 2i32 {
              let mut cur_len: usize = 0usize
              loop {
                let p2: usize = st2[0]
                let e2: usize = st2[1]
                let mut nl2: usize = e2
                if e2 <= in_cap && e2 <= in2_buf.len() && p2 <= e2 {
                  nl2 = find_nl_swar(in2_buf, p2, e2)
                } else {
                  io_err = true
                  break
                }
                let take: usize = nl2 - p2
                if cur_len + take > ovf2_cap {
                  let mut ncap: usize = ovf2_cap
                  while ncap < cur_len + take {
                    if ncap >= max_line_cap {
                      io_err = true
                      err_msg_code = 1i32
                      break
                    }
                    ncap = ncap * 2usize
                  }
                  if io_err || cur_len + take > ncap {
                    io_err = true
                    err_msg_code = 1i32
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
                let nr: i64 = read_src(fd2, st2[4] as i64, in2_buf, 0usize, in_cap)
                if nr > 0i64 { st2[4] = st2[4] + (nr as usize) }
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
              if io_err {
                break
              }
              lm2[0] = 1usize
              lm2[1] = 1usize
              lm2[2] = 0usize
              lm2[3] = cur_len
            }
            let no2: bool = lm2[1] != 0usize
            let noff2: usize = lm2[2]
            let nlen2: usize = lm2[3]
            if no2 {
              if noff2 <= ovf2_buf.len() && nlen2 <= ovf2_buf.len() - noff2 {
                extract_key_span(ovf2_buf, noff2, nlen2, use_delim, delim, j2, k2_sp)
              } else {
                io_err = true
                break
              }
            } else {
              if noff2 <= in2_buf.len() && nlen2 <= in2_buf.len() - noff2 {
                extract_key_span(in2_buf, noff2, nlen2, use_delim, delim, j2, k2_sp)
              } else {
                io_err = true
                break
              }
            }
            let nhk: bool = k2_sp[0] != 0usize
            let nko: usize = k2_sp[1]
            let nkl: usize = k2_sp[2]
            let mut eq: bool = false
            if kl <= sk_buf.len() {
              if no2 {
                if nko <= ovf2_buf.len() && nkl <= ovf2_buf.len() - nko {
                  eq = cmp_keys(nhk, ovf2_buf, nko, nkl, hk, sk_buf, 0usize, kl, ignore_case) == 0i32
                } else {
                  io_err = true
                  break
                }
              } else {
                if nko <= in2_buf.len() && nkl <= in2_buf.len() - nko {
                  eq = cmp_keys(nhk, in2_buf, nko, nkl, hk, sk_buf, 0usize, kl, ignore_case) == 0i32
                } else {
                  io_err = true
                  break
                }
              }
            } else {
              io_err = true
              break
            }
            if !eq {
              break
            }
          }
          if io_err {
            break
          }
          need1 = false
          need2 = false
          continue
        }

        // Normal join mode: collect all matching file2 lines into g2_data (exact Cartesian product)
        let mut g2_cnt: usize = 0usize
        let mut g2_used: usize = 0usize
        let g2_hk: bool = k2_sp[0] != 0usize
        let g2_ko0: usize = k2_sp[1]
        let g2_kl0: usize = k2_sp[2]

        // Copy active matching key into sk_buf for safe comparison across refills
        if g2_hk {
          if g2_kl0 > sk_cap {
            let mut ncap: usize = sk_cap
            while ncap < g2_kl0 {
              if ncap >= max_line_cap {
                io_err = true
                err_msg_code = 1i32
                break
              }
              ncap = ncap * 2usize
            }
            if io_err || g2_kl0 > ncap {
              io_err = true
              err_msg_code = 1i32
              break
            }
            sk_buf = alloc<u8>(ncap) in r
            sk_cap = ncap
          }
          if ovf2 {
            if g2_ko0 <= ovf2_buf.len() && g2_kl0 <= ovf2_buf.len() - g2_ko0 && g2_kl0 <= sk_buf.len() {
              copy_slice(sk_buf, 0usize, ovf2_buf, g2_ko0, g2_kl0)
            } else {
              io_err = true
              break
            }
          } else {
            if g2_ko0 <= in2_buf.len() && g2_kl0 <= in2_buf.len() - g2_ko0 && g2_kl0 <= sk_buf.len() {
              copy_slice(sk_buf, 0usize, in2_buf, g2_ko0, g2_kl0)
            } else {
              io_err = true
              break
            }
          }
        }

        // Push current l2 and all subsequent matching l2 lines into g2_data
        loop {
          let co2: bool = lm2[1] != 0usize
          let coff2: usize = lm2[2]
          let clen2: usize = lm2[3]

          if g2_cnt >= g2_lcap {
            if g2_lcap >= max_grp_lines {
              io_err = true
              err_msg_code = 2i32
              break
            }
            let nlcap: usize = g2_lcap * 2usize
            let mut noffs = alloc<usize>(nlcap) in r
            let mut nlens = alloc<usize>(nlcap) in r
            if g2_cnt <= g2_offs.len() && g2_cnt <= g2_lens.len() && g2_cnt <= noffs.len() && g2_cnt <= nlens.len() {
              copy_usize_slice(noffs, g2_offs, g2_cnt)
              copy_usize_slice(nlens, g2_lens, g2_cnt)
            } else {
              io_err = true
              break
            }
            g2_offs = noffs
            g2_lens = nlens
            g2_lcap = nlcap
          }

          if clen2 > max_grp_bytes || g2_used > max_grp_bytes - clen2 {
            io_err = true
            err_msg_code = 2i32
            break
          }
          if g2_used + clen2 > g2_cap {
            let mut ncap: usize = g2_cap
            while ncap < g2_used + clen2 {
              if ncap >= max_grp_bytes {
                io_err = true
                err_msg_code = 2i32
                break
              }
              ncap = ncap * 2usize
            }
            if io_err || g2_used + clen2 > ncap {
              io_err = true
              err_msg_code = 2i32
              break
            }
            let mut ndata = alloc<u8>(ncap) in r
            if g2_used <= g2_data.len() && g2_used <= ndata.len() {
              copy_slice(ndata, 0usize, g2_data, 0usize, g2_used)
            } else {
              io_err = true
              break
            }
            g2_data = ndata
            g2_cap = ncap
          }

          if g2_used <= g2_data.len() && clen2 <= g2_data.len() - g2_used {
            if co2 {
              if coff2 <= ovf2_buf.len() && clen2 <= ovf2_buf.len() - coff2 {
                copy_slice(g2_data, g2_used, ovf2_buf, coff2, clen2)
              } else {
                io_err = true
                break
              }
            } else {
              if coff2 <= in2_buf.len() && clen2 <= in2_buf.len() - coff2 {
                copy_slice(g2_data, g2_used, in2_buf, coff2, clen2)
              } else {
                io_err = true
                break
              }
            }
          } else {
            io_err = true
            break
          }
          if g2_cnt < g2_offs.len() && g2_cnt < g2_lens.len() {
            g2_offs[g2_cnt] = g2_used
            g2_lens[g2_cnt] = clen2
          }
          g2_used = g2_used + clen2
          g2_cnt = g2_cnt + 1usize

          // Read next l2 to check if it continues the key group
          let rc2: i32 = read_fast_inbuf(fd2, in2_buf, in_cap, st2, lm2)
          if rc2 < 0i32 {
            io_err = true
            break
          }
          if rc2 == 0i32 {
            break
          }
          if rc2 == 2i32 {
            let mut cur_len: usize = 0usize
            loop {
              let p2: usize = st2[0]
              let e2: usize = st2[1]
              let mut nl2: usize = e2
              if e2 <= in_cap && e2 <= in2_buf.len() && p2 <= e2 {
                nl2 = find_nl_swar(in2_buf, p2, e2)
              } else {
                io_err = true
                break
              }
              let take: usize = nl2 - p2
              if cur_len + take > ovf2_cap {
                let mut ncap: usize = ovf2_cap
                while ncap < cur_len + take {
                  if ncap >= max_line_cap {
                    io_err = true
                    err_msg_code = 1i32
                    break
                  }
                  ncap = ncap * 2usize
                }
                if io_err || cur_len + take > ncap {
                  io_err = true
                  err_msg_code = 1i32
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
              let nr: i64 = read_src(fd2, st2[4] as i64, in2_buf, 0usize, in_cap)
              if nr > 0i64 { st2[4] = st2[4] + (nr as usize) }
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
            if io_err {
              break
            }
            lm2[0] = 1usize
            lm2[1] = 1usize
            lm2[2] = 0usize
            lm2[3] = cur_len
          }

          let no2: bool = lm2[1] != 0usize
          let noff2: usize = lm2[2]
          let nlen2: usize = lm2[3]
          if no2 {
            if noff2 <= ovf2_buf.len() && nlen2 <= ovf2_buf.len() - noff2 {
              extract_key_span(ovf2_buf, noff2, nlen2, use_delim, delim, j2, k2_sp)
            } else {
              io_err = true
              break
            }
          } else {
            if noff2 <= in2_buf.len() && nlen2 <= in2_buf.len() - noff2 {
              extract_key_span(in2_buf, noff2, nlen2, use_delim, delim, j2, k2_sp)
            } else {
              io_err = true
              break
            }
          }
          let nhk: bool = k2_sp[0] != 0usize
          let nko: usize = k2_sp[1]
          let nkl: usize = k2_sp[2]
          let mut eq: bool = false
          if g2_kl0 <= sk_buf.len() {
            if no2 {
              if nko <= ovf2_buf.len() && nkl <= ovf2_buf.len() - nko {
                eq = cmp_keys(nhk, ovf2_buf, nko, nkl, g2_hk, sk_buf, 0usize, g2_kl0, ignore_case) == 0i32
              } else {
                io_err = true
                break
              }
            } else {
              if nko <= in2_buf.len() && nkl <= in2_buf.len() - nko {
                eq = cmp_keys(nhk, in2_buf, nko, nkl, g2_hk, sk_buf, 0usize, g2_kl0, ignore_case) == 0i32
              } else {
                io_err = true
                break
              }
            }
          } else {
            io_err = true
            break
          }
          if !eq {
            break
          }
        }
        if io_err {
          break
        }

        // Now emit (l1, g2[0..g2_cnt]) for active l1 and every subsequent l1 with the same key!
        loop {
          let co1: bool = lm1[1] != 0usize
          let coff1: usize = lm1[2]
          let clen1: usize = lm1[3]

          let mut c1: usize = 0usize
          loop {
            if f1_cap <= f1_offs.len() && f1_cap <= f1_lens.len() {
              if co1 {
                if coff1 <= ovf1_buf.len() && clen1 <= ovf1_buf.len() - coff1 {
                  c1 = split_fields_into(ovf1_buf, coff1, clen1, use_delim, delim, f1_offs, f1_lens, f1_cap)
                } else {
                  io_err = true
                  break
                }
              } else {
                if coff1 <= in1_buf.len() && clen1 <= in1_buf.len() - coff1 {
                  c1 = split_fields_into(in1_buf, coff1, clen1, use_delim, delim, f1_offs, f1_lens, f1_cap)
                } else {
                  io_err = true
                  break
                }
              }
            } else {
              io_err = true
              break
            }
            if c1 <= f1_cap {
              break
            }
            if f1_cap >= max_fields_cap {
              io_err = true
              err_msg_code = 3i32
              break
            }
            f1_cap = f1_cap * 2usize
            f1_offs = alloc<usize>(f1_cap) in r
            f1_lens = alloc<usize>(f1_cap) in r
          }
          if io_err {
            break
          }

          let mut gi: usize = 0usize
          while gi < g2_cnt {
            let go: usize = if gi < g2_offs.len() { g2_offs[gi] } else { 0usize }
            let gl: usize = if gi < g2_lens.len() { g2_lens[gi] } else { 0usize }
            let mut c2: usize = 0usize
            loop {
              if f2_cap <= f2_offs.len() && f2_cap <= f2_lens.len() {
                if go <= g2_data.len() && gl <= g2_data.len() - go {
                  c2 = split_fields_into(g2_data, go, gl, use_delim, delim, f2_offs, f2_lens, f2_cap)
                } else {
                  io_err = true
                  break
                }
              } else {
                io_err = true
                break
              }
              if c2 <= f2_cap {
                break
              }
              if f2_cap >= max_fields_cap {
                io_err = true
                err_msg_code = 3i32
                break
              }
              f2_cap = f2_cap * 2usize
              f2_offs = alloc<usize>(f2_cap) in r
              f2_lens = alloc<usize>(f2_cap) in r
            }
            if io_err {
              break
            }

            if c1 <= f1_offs.len() && c1 <= f1_lens.len() && c2 <= f2_offs.len() && c2 <= f2_lens.len() && e_len <= e_buf.len() && spec_cnt <= spec_file.len() && spec_cnt <= spec_field.len() {
              if has_o {
                let ok: bool = if co1 {
                  emit_formatted(out_buf, out_cap, out_pos, out_sep, has_e, e_buf, e_len, spec_file, spec_field, spec_cnt, j1, j2, true, ovf1_buf, f1_offs, f1_lens, c1, true, g2_data, f2_offs, f2_lens, c2)
                } else {
                  emit_formatted(out_buf, out_cap, out_pos, out_sep, has_e, e_buf, e_len, spec_file, spec_field, spec_cnt, j1, j2, true, in1_buf, f1_offs, f1_lens, c1, true, g2_data, f2_offs, f2_lens, c2)
                }
                if !ok {
                  io_err = true
                  break
                }
              } else {
                let ok: bool = if co1 {
                  emit_default_pair(out_buf, out_cap, out_pos, out_sep, has_e, e_buf, e_len, j1, j2, ovf1_buf, f1_offs, f1_lens, c1, g2_data, f2_offs, f2_lens, c2)
                } else {
                  emit_default_pair(out_buf, out_cap, out_pos, out_sep, has_e, e_buf, e_len, j1, j2, in1_buf, f1_offs, f1_lens, c1, g2_data, f2_offs, f2_lens, c2)
                }
                if !ok {
                  io_err = true
                  break
                }
              }
            } else {
              io_err = true
              break
            }
            gi = gi + 1usize
          }
          if io_err {
            break
          }

          // Advance file1 and check if next line shares the same key
          let rc1: i32 = read_fast_inbuf(fd1, in1_buf, in_cap, st1, lm1)
          if rc1 < 0i32 {
            io_err = true
            break
          }
          if rc1 == 0i32 {
            break
          }
          if rc1 == 2i32 {
            let mut cur_len: usize = 0usize
            loop {
              let p1: usize = st1[0]
              let e1: usize = st1[1]
              let mut nl1: usize = e1
              if e1 <= in_cap && e1 <= in1_buf.len() && p1 <= e1 {
                nl1 = find_nl_swar(in1_buf, p1, e1)
              } else {
                io_err = true
                break
              }
              let take: usize = nl1 - p1
              if cur_len + take > ovf1_cap {
                let mut ncap: usize = ovf1_cap
                while ncap < cur_len + take {
                  if ncap >= max_line_cap {
                    io_err = true
                    err_msg_code = 1i32
                    break
                  }
                  ncap = ncap * 2usize
                }
                if io_err || cur_len + take > ncap {
                  io_err = true
                  err_msg_code = 1i32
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
              let nr: i64 = read_src(fd1, st1[4] as i64, in1_buf, 0usize, in_cap)
              if nr > 0i64 { st1[4] = st1[4] + (nr as usize) }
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
            if io_err {
              break
            }
            lm1[0] = 1usize
            lm1[1] = 1usize
            lm1[2] = 0usize
            lm1[3] = cur_len
          }

          let no1: bool = lm1[1] != 0usize
          let noff1: usize = lm1[2]
          let nlen1: usize = lm1[3]
          if no1 {
            if noff1 <= ovf1_buf.len() && nlen1 <= ovf1_buf.len() - noff1 {
              extract_key_span(ovf1_buf, noff1, nlen1, use_delim, delim, j1, k1_sp)
            } else {
              io_err = true
              break
            }
          } else {
            if noff1 <= in1_buf.len() && nlen1 <= in1_buf.len() - noff1 {
              extract_key_span(in1_buf, noff1, nlen1, use_delim, delim, j1, k1_sp)
            } else {
              io_err = true
              break
            }
          }
          let nhk: bool = k1_sp[0] != 0usize
          let nko: usize = k1_sp[1]
          let nkl: usize = k1_sp[2]
          let mut eq: bool = false
          if g2_kl0 <= sk_buf.len() {
            if no1 {
              if nko <= ovf1_buf.len() && nkl <= ovf1_buf.len() - nko {
                eq = cmp_keys(nhk, ovf1_buf, nko, nkl, g2_hk, sk_buf, 0usize, g2_kl0, ignore_case) == 0i32
              } else {
                io_err = true
                break
              }
            } else {
              if nko <= in1_buf.len() && nkl <= in1_buf.len() - nko {
                eq = cmp_keys(nhk, in1_buf, nko, nkl, g2_hk, sk_buf, 0usize, g2_kl0, ignore_case) == 0i32
              } else {
                io_err = true
                break
              }
            }
          } else {
            io_err = true
            break
          }
          if !eq {
            break
          }
        }
        if io_err {
          break
        }

        // Both lm1 and lm2 already hold the next non-matching line (or valid=0 on EOF)
        need1 = false
        need2 = false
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
      if err_msg_code == 1i32 {
        emit_err_str(errbuf, "phase_join: line exceeds 64 MiB limit\n")
      } else if err_msg_code == 2i32 {
        emit_err_str(errbuf, "phase_join: duplicate key group exceeds memory limit\n")
      } else if err_msg_code == 3i32 {
        emit_err_str(errbuf, "phase_join: line exceeds field count limit\n")
      } else {
        emit_err_str(errbuf, "phase_join: I/O error\n")
      }
      return 1i32
    }
    return 0i32
  }
}
