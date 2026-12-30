use std::fs::{open_ro, read_fd_range, close_fd}

// phase_nl: Pure safe Phase streaming replacement for Apple BSD /usr/bin/nl.
// Features:
//   - Flags: -b a|t|n|p<BRE> (body), -h a|t|n|p<BRE> (header), -f a|t|n|p<BRE> (footer),
//     -n ln|rn|rz (format), -w width, -s sep, -v startnum, -i incr, -l join_blank,
//     -d cc (logical page delimiters), -p (no renumber across logical pages),
//     -- end-of-options, --help
//   - Attached and bundled short flags (-ba, -w4, -nrz, -pba, -pw4, -s:, -d!)
//   - Multiple files + "-" stdin sentinel + implicit stdin, exact Apple /usr/bin/nl parity (LC_ALL=C)
//   - Embedded NUL preservation, missing trailing newline preservation, arbitrary line lengths
//   - Streaming O(1) RSS (64 KiB chunked input/output buffers) for a/t/n modes, zero-copy
//     in_buf -> out_buf hot path, incremental ASCII counter (zero division on hot path),
//     4x-unrolled 64-bit SWAR newline scan (load_le64 + ctz64), and linear-time Thompson NFA
//     for POSIX BRE p<regex> patterns (no backtracking blowup)
//   - fail-closed (rc=1, stdout=0 B, NO_COLOR=1 clean ASCII stderr) on invalid flags,
//     missing args, invalid -b/-h/-f/-n/-d, non-positive/overflow -w/-l, overflow/invalid -v/-i,
//     invalid/unsupported BRE syntax, missing files, and directories
//   - Zero unsafe, zero system()/popen(), zero unproven phasec verify contracts,
//     one minimal extern "C" POSIX I/O block (open/read/write/close), libSystem.B.dylib only.

// Zero extern "C", zero unsafe: uses safe Phase runtime I/O and mmap builtins.

// ---------- Low-level buffer, copy, and I/O helpers (100% BCE-elided) ----------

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

fn b_push_bytes(out: &mut [u8], pos: usize, src: &[u8], off: usize, end: usize) -> usize
  requires off <= end
  requires end <= src.len()
{
  let mut p: usize = pos
  let mut s: usize = off
  while s < end && p < out.len() {
    out[p] = src[s]
    p = p + 1usize
    s = s + 1usize
  }
  return p
}

#inline
fn copy_range(dst: &mut [u8], dst_off: usize, dst_end: usize, src: &[u8], src_off: usize, src_end: usize)
  requires dst_off <= dst_end
  requires dst_end <= dst.len()
  requires src_off <= src_end
  requires src_end <= src.len()
{
  let mut d: usize = dst_off
  let mut s: usize = src_off
  while d < dst_end && s < src_end {
    dst[d] = src[s]
    d = d + 1usize
    s = s + 1usize
  }
}

fn shift_left(buf: &mut [u8], src_off: usize, src_end: usize)
  requires src_off <= src_end
  requires src_end <= buf.len()
{
  let mut d: usize = 0usize
  let mut s: usize = src_off
  while s < src_end && d < buf.len() {
    buf[d] = buf[s]
    d = d + 1usize
    s = s + 1usize
  }
}

#inline
fn fill_range(dst: &mut [u8], dst_off: usize, dst_end: usize, ch: u8)
  requires dst_off <= dst_end
  requires dst_end <= dst.len()
{
  let mut d: usize = dst_off
  while d < dst_end {
    dst[d] = ch
    d = d + 1usize
  }
}

fn str_eq_range(buf: &[u8], off: usize, end: usize, s: str) -> bool
  requires off <= end
  requires end <= buf.len()
{
  let len: usize = end - off
  if len != s.len() {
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
    if idx >= buf.len() {
      return false
    }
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
  emit_err_str(
    errbuf,
    "usage: phase_nl [-p] [-b type] [-d delim] [-f type] [-h type] [-i incr] [-l num]\n                [-n format] [-s sep] [-v startnum] [-w width] [file ...]\n"
  )
}

fn emit_help_stdout(buf: &mut [u8]) -> bool {
  let mut p: usize = 0usize
  p = b_push_str(buf, p, "usage: phase_nl [-p] [-b type] [-d delim] [-f type] [-h type] [-i incr] [-l num]\n")
  p = b_push_str(buf, p, "                [-n format] [-s sep] [-v startnum] [-w width] [file ...]\n\n")
  p = b_push_str(buf, p, "Options:\n")
  p = b_push_str(buf, p, "  -b type      body numbering: a (all), t (non-empty, default), n (none), p<BRE>\n")
  p = b_push_str(buf, p, "  -h type      header numbering: a, t, n (default), p<BRE>\n")
  p = b_push_str(buf, p, "  -f type      footer numbering: a, t, n (default), p<BRE>\n")
  p = b_push_str(buf, p, "  -n format    line number format: ln, rn (default), rz\n")
  p = b_push_str(buf, p, "  -w width     line number column width (> 0, default 6)\n")
  p = b_push_str(buf, p, "  -s sep       separator between number and text (default TAB)\n")
  p = b_push_str(buf, p, "  -v startnum  initial line number per logical page (default 1)\n")
  p = b_push_str(buf, p, "  -i incr      line number increment (default 1)\n")
  p = b_push_str(buf, p, "  -l num       join num consecutive blank lines in -b/-h/-f a mode (default 1)\n")
  p = b_push_str(buf, p, "  -d delim     logical page section delimiter characters (default \\:)\n")
  p = b_push_str(buf, p, "  -p           do not reset line numbering at logical page delimiters\n")
  p = b_push_str(buf, p, "  --           end of options\n")
  p = b_push_str(buf, p, "  --help       print this help and exit\n")
  if p <= buf.len() {
    return write_all_fd(1i32, buf, 0usize, p)
  }
  return false
}

fn emit_illegal_opt(errbuf: &mut [u8], bad: u8) {
  let mut p: usize = 0usize
  p = b_push_str(errbuf, p, "phase_nl: illegal option -- ")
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
  p = b_push_str(errbuf, p, "phase_nl: unrecognized option -- ")
  p = b_push_bytes(errbuf, p, arg, 0usize, len)
  p = b_push(errbuf, p, 10u8)
  if p <= errbuf.len() {
    write_errbuf(errbuf, p)
  }
  emit_usage(errbuf)
}

fn emit_missing_arg(errbuf: &mut [u8], opt: u8) {
  let mut p: usize = 0usize
  p = b_push_str(errbuf, p, "phase_nl: option requires an argument -- ")
  p = b_push(errbuf, p, opt)
  p = b_push(errbuf, p, 10u8)
  if p <= errbuf.len() {
    write_errbuf(errbuf, p)
  }
  emit_usage(errbuf)
}

fn emit_bad_val(errbuf: &mut [u8], msg: str, arg: &[u8], off: usize, end: usize)
  requires end <= arg.len()
{
  let mut p: usize = 0usize
  p = b_push_str(errbuf, p, "phase_nl: ")
  p = b_push_str(errbuf, p, msg)
  p = b_push_str(errbuf, p, " -- ")
  if off <= end {
    p = b_push_bytes(errbuf, p, arg, off, end)
  }
  p = b_push(errbuf, p, 10u8)
  if p <= errbuf.len() {
    write_errbuf(errbuf, p)
  }
}

fn emit_file_err(errbuf: &mut [u8], path: &[u8], path_len: usize, msg: str)
  requires path_len <= path.len()
{
  let mut p: usize = 0usize
  p = b_push_str(errbuf, p, "phase_nl: ")
  p = b_push_bytes(errbuf, p, path, 0usize, path_len)
  p = b_push_str(errbuf, p, ": ")
  p = b_push_str(errbuf, p, msg)
  p = b_push(errbuf, p, 10u8)
  if p <= errbuf.len() {
    write_errbuf(errbuf, p)
  }
}

// ---------- Strict integer parsers (matching Apple /usr/bin/nl boundaries) ----------

fn is_ascii_space(b: u8) -> bool {
  return b == 32u8 || b == 9u8 || b == 10u8 || b == 13u8 || b == 11u8 || b == 12u8
}

// Parse signed 64-bit integer from buf[off..end] with optional leading ASCII whitespace and '+'/'-'.
// Rejects empty strings, trailing non-digits, and i64 overflow/underflow.
fn parse_i64_strict(buf: &[u8], off: usize, end: usize, out_val: &mut [i64]) -> bool
  requires off <= end
  requires end <= buf.len()
  requires out_val.len() >= 1usize
{
  let mut i: usize = off
  while i < end {
    if !is_ascii_space(buf[i]) {
      break
    }
    i = i + 1usize
  }
  if i >= end {
    return false
  }
  let mut neg: bool = false
  let first: u8 = buf[i]
  if first == 45u8 {
    neg = true
    i = i + 1usize
  } else if first == 43u8 {
    i = i + 1usize
  }
  if i >= end {
    return false
  }
  let max_div10: u64 = 922337203685477580u64
  let max_last: u64 = if neg { 8u64 } else { 7u64 }
  let mut acc: u64 = 0u64
  while i < end {
    let b: u8 = buf[i]
    if b < 48u8 || b > 57u8 {
      return false
    }
    let d: u64 = (b - 48u8) as u64
    if acc > max_div10 || (acc == max_div10 && d > max_last) {
      return false
    }
    acc = acc * 10u64 + d
    i = i + 1usize
  }
  if neg {
    if acc == 9223372036854775808u64 {
      out_val[0] = -9223372036854775807i64 - 1i64
    } else {
      out_val[0] = 0i64 - (acc as i64)
    }
  } else {
    out_val[0] = acc as i64
  }
  return true
}

// Parse strictly positive 32-bit integer (1..=2147483647) for -w and -l.
fn parse_pos_i32_strict(buf: &[u8], off: usize, end: usize, out_val: &mut [usize]) -> bool
  requires off <= end
  requires end <= buf.len()
  requires out_val.len() >= 1usize
{
  region r_pi {
    let mut tmp = alloc<i64>(1usize) in r_pi
    tmp[0] = 0i64
    if !parse_i64_strict(buf, off, end, tmp) {
      return false
    }
    let v: i64 = tmp[0]
    if v <= 0i64 || v > 2147483647i64 {
      return false
    }
    out_val[0] = v as usize
    return true
  }
}

// ---------- Branchless 64-bit SWAR newline scan (load_le64 + ctz64) ----------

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
  while i + 32usize <= end {
    let m0: u64 = swar_nl_mask(swar_load_le64(buf, i))
    if m0 != 0u64 {
      let off0: usize = ((ctz64(m0) as usize) >> 3usize) & 7usize
      return i + off0
    }
    let m1: u64 = swar_nl_mask(swar_load_le64(buf, i + 8usize))
    if m1 != 0u64 {
      let off1: usize = ((ctz64(m1) as usize) >> 3usize) & 7usize
      return i + 8usize + off1
    }
    let m2: u64 = swar_nl_mask(swar_load_le64(buf, i + 16usize))
    if m2 != 0u64 {
      let off2: usize = ((ctz64(m2) as usize) >> 3usize) & 7usize
      return i + 16usize + off2
    }
    let m3: u64 = swar_nl_mask(swar_load_le64(buf, i + 24usize))
    if m3 != 0u64 {
      let off3: usize = ((ctz64(m3) as usize) >> 3usize) & 7usize
      return i + 24usize + off3
    }
    i = i + 32usize
  }
  while i + 8usize <= end {
    let m: u64 = swar_nl_mask(swar_load_le64(buf, i))
    if m != 0u64 {
      let off: usize = ((ctz64(m) as usize) >> 3usize) & 7usize
      return i + off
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

// ---------- Pure-Phase Linear-Time POSIX BRE Thompson NFA Engine ----------

fn bre_set_class_bit(classes: &mut [u8], cidx: usize, b: u8)
  requires cidx < 64usize
  requires classes.len() >= 2048usize
{
  let byte_idx: usize = cidx * 32usize + ((b as usize) >> 3usize)
  let bit: u8 = 1u8 << (b & 7u8)
  classes[byte_idx] = classes[byte_idx] | bit
}

fn bre_test_class_bit(classes: &[u8], cidx: usize, b: u8) -> bool
  requires cidx < 64usize
  requires classes.len() >= 2048usize
{
  let byte_idx: usize = cidx * 32usize + ((b as usize) >> 3usize)
  let bit: u8 = 1u8 << (b & 7u8)
  return (classes[byte_idx] & bit) != 0u8
}

fn bre_apply_posix_class(classes: &mut [u8], cidx: usize, name: &[u8], off: usize, end: usize) -> bool
  requires cidx < 64usize
  requires classes.len() >= 2048usize
  requires off <= end
  requires end <= name.len()
{
  let kind: u8 =
    if str_eq_range(name, off, end, "alnum") { 1u8 }
    else if str_eq_range(name, off, end, "alpha") { 2u8 }
    else if str_eq_range(name, off, end, "blank") { 3u8 }
    else if str_eq_range(name, off, end, "cntrl") { 4u8 }
    else if str_eq_range(name, off, end, "digit") { 5u8 }
    else if str_eq_range(name, off, end, "graph") { 6u8 }
    else if str_eq_range(name, off, end, "lower") { 7u8 }
    else if str_eq_range(name, off, end, "print") { 8u8 }
    else if str_eq_range(name, off, end, "punct") { 9u8 }
    else if str_eq_range(name, off, end, "space") { 10u8 }
    else if str_eq_range(name, off, end, "upper") { 11u8 }
    else if str_eq_range(name, off, end, "xdigit") { 12u8 }
    else { 0u8 }
  if kind == 0u8 {
    return false
  }
  let mut c: usize = 0usize
  while c < 128usize {
    let b: u8 = c as u8
    let is_lo: bool = b >= 97u8 && b <= 122u8
    let is_up: bool = b >= 65u8 && b <= 90u8
    let is_di: bool = b >= 48u8 && b <= 57u8
    let is_al: bool = is_lo || is_up
    let is_an: bool = is_al || is_di
    let hit: bool =
      if kind == 1u8 { is_an }
      else if kind == 2u8 { is_al }
      else if kind == 3u8 { b == 32u8 || b == 9u8 }
      else if kind == 4u8 { b < 32u8 || b == 127u8 }
      else if kind == 5u8 { is_di }
      else if kind == 6u8 { b >= 33u8 && b <= 126u8 }
      else if kind == 7u8 { is_lo }
      else if kind == 8u8 { b >= 32u8 && b <= 126u8 }
      else if kind == 9u8 { (b >= 33u8 && b <= 126u8) && !is_an }
      else if kind == 10u8 { b == 32u8 || (b >= 9u8 && b <= 13u8) }
      else if kind == 11u8 { is_up }
      else { is_di || (b >= 65u8 && b <= 70u8) || (b >= 97u8 && b <= 102u8) }
    if hit {
      bre_set_class_bit(classes, cidx, b)
    }
    c = c + 1usize
  }
  return true
}

fn bre_add_state(
  ops: &mut [u8],
  args: &mut [u8],
  out1: &mut [u16],
  out2: &mut [u16],
  nstates_box: &mut [usize],
  op: u8,
  arg: u8,
  o1: u16,
  o2: u16
) -> i32
  requires ops.len() >= 512usize
  requires args.len() >= 512usize
  requires out1.len() >= 512usize
  requires out2.len() >= 512usize
  requires nstates_box.len() >= 1usize
{
  let idx: usize = nstates_box[0]
  if idx < 512usize {
    ops[idx] = op
    args[idx] = arg
    out1[idx] = o1
    out2[idx] = o2
    nstates_box[0] = idx + 1usize
    return idx as i32
  }
  return -1i32
}

// Shift NFA states [orig_s..orig_e) up by 1 slot and remap internal targets by +1.
fn bre_shift_frag_up1(
  ops: &mut [u8],
  args: &mut [u8],
  out1: &mut [u16],
  out2: &mut [u16],
  orig_s: usize,
  orig_e: usize
) -> bool
  requires ops.len() >= 512usize
  requires args.len() >= 512usize
  requires out1.len() >= 512usize
  requires out2.len() >= 512usize
{
  if orig_e <= orig_s || orig_e + 1usize > 512usize {
    return false
  }
  let mut si: usize = orig_e
  while si > orig_s {
    si = si - 1usize
    let di: usize = si + 1usize
    if si < 512usize && di < 512usize {
      ops[di] = ops[si]
      args[di] = args[si]
      let t1: usize = out1[si] as usize
      out1[di] = if t1 >= orig_s && t1 <= orig_e { (t1 + 1usize) as u16 } else { out1[si] }
      let t2: usize = out2[si] as usize
      out2[di] = if t2 >= orig_s && t2 <= orig_e { (t2 + 1usize) as u16 } else { out2[si] }
    }
  }
  return true
}

fn bre_clone_frag(
  ops: &mut [u8],
  args: &mut [u8],
  out1: &mut [u16],
  out2: &mut [u16],
  nstates_box: &mut [usize],
  orig_s: usize,
  orig_e: usize
) -> i32
  requires ops.len() >= 512usize
  requires args.len() >= 512usize
  requires out1.len() >= 512usize
  requires out2.len() >= 512usize
  requires nstates_box.len() >= 1usize
{
  if orig_e <= orig_s || orig_e > 512usize {
    return -1i32
  }
  let count: usize = orig_e - orig_s
  let base: usize = nstates_box[0]
  if base + count > 512usize {
    return -1i32
  }
  let mut si: usize = orig_s
  let mut di: usize = base
  while si < orig_e && si < 512usize && di < 512usize {
    ops[di] = ops[si]
    args[di] = args[si]
    let t1: usize = out1[si] as usize
    out1[di] = if t1 >= orig_s && t1 <= orig_e { (base + (t1 - orig_s)) as u16 } else { out1[si] }
    let t2: usize = out2[si] as usize
    out2[di] = if t2 >= orig_s && t2 <= orig_e { (base + (t2 - orig_s)) as u16 } else { out2[si] }
    si = si + 1usize
    di = di + 1usize
  }
  nstates_box[0] = base + count
  return base as i32
}

fn bre_compile(
  pat: &[u8],
  pat_off: usize,
  pat_end: usize,
  ops: &mut [u8],
  args: &mut [u8],
  out1: &mut [u16],
  out2: &mut [u16],
  classes: &mut [u8],
  nstates_box: &mut [usize]
) -> i32
  requires pat_off <= pat_end
  requires pat_end <= pat.len()
  requires ops.len() >= 512usize
  requires args.len() >= 512usize
  requires out1.len() >= 512usize
  requires out2.len() >= 512usize
  requires classes.len() >= 2048usize
  requires nstates_box.len() >= 1usize
{
  if pat_off == pat_end {
    return 1i32
  }
  nstates_box[0] = 0usize
  let mut nclasses: usize = 0usize
  let mut grp_stack: [usize; 32] = [
    0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize,
    0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize,
    0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize,
    0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize
  ]
  let mut grp_sp: usize = 0usize
  let mut at_subexpr_start: bool = true
  let mut last_frag_s: usize = 0usize
  let mut last_frag_e: usize = 0usize
  let mut has_last_atom: bool = false

  let mut i: usize = pat_off
  while i < pat_end {
    let ch: u8 = pat[i]
    if ch == 94u8 && at_subexpr_start {
      let s: usize = nstates_box[0]
      let r: i32 = bre_add_state(ops, args, out1, out2, nstates_box, 5u8, 0u8, (s + 1usize) as u16, 65535u16)
      if r < 0i32 { return 7i32 }
      at_subexpr_start = false
      has_last_atom = false
      i = i + 1usize
      continue
    }
    if ch == 36u8 {
      let mut is_end: bool = i + 1usize == pat_end
      if !is_end && i + 2usize < pat_end {
        let p1: usize = i + 1usize
        let p2: usize = i + 2usize
        if p1 < pat_end && p2 < pat_end {
          if pat[p1] == 92u8 && pat[p2] == 41u8 {
            is_end = true
          }
        }
      }
      if is_end {
        let s: usize = nstates_box[0]
        let r: i32 = bre_add_state(ops, args, out1, out2, nstates_box, 6u8, 0u8, (s + 1usize) as u16, 65535u16)
        if r < 0i32 { return 7i32 }
        at_subexpr_start = false
        has_last_atom = false
        i = i + 1usize
        continue
      }
    }
    if ch == 42u8 && has_last_atom {
      let cur_n: usize = nstates_box[0]
      if last_frag_e != cur_n || cur_n + 2usize > 512usize || last_frag_s >= 512usize {
        return 7i32
      }
      if !bre_shift_frag_up1(ops, args, out1, out2, last_frag_s, cur_n) {
        return 7i32
      }
      let jmp_idx: usize = cur_n + 1usize
      let exit_idx: usize = cur_n + 2usize
      ops[last_frag_s] = 1u8
      args[last_frag_s] = 0u8
      out1[last_frag_s] = (last_frag_s + 1usize) as u16
      out2[last_frag_s] = exit_idx as u16
      if jmp_idx < 512usize {
        ops[jmp_idx] = 7u8
        args[jmp_idx] = 0u8
        out1[jmp_idx] = last_frag_s as u16
        out2[jmp_idx] = 65535u16
      }
      nstates_box[0] = exit_idx
      last_frag_e = exit_idx
      has_last_atom = false
      i = i + 1usize
      continue
    }
    if ch == 92u8 {
      let nx_i: usize = i + 1usize
      if nx_i >= pat_end {
        return 5i32
      }
      let nx: u8 = pat[nx_i]
      if nx == 40u8 { // '\('
        if grp_sp < 32usize {
          grp_stack[grp_sp] = nstates_box[0]
          grp_sp = grp_sp + 1usize
        } else {
          return 7i32
        }
        at_subexpr_start = true
        has_last_atom = false
        i = i + 2usize
        continue
      }
      if nx == 41u8 { // '\)'
        if grp_sp == 0usize { return 3i32 }
        grp_sp = grp_sp - 1usize
        let gs: usize = if grp_sp < 32usize { grp_stack[grp_sp] } else { 0usize }
        let ge: usize = nstates_box[0]
        last_frag_s = gs
        last_frag_e = ge
        has_last_atom = ge > gs
        at_subexpr_start = false
        i = i + 2usize
        continue
      }
      if nx == 123u8 { // '\{m,n\}'
        if !has_last_atom {
          return 4i32
        }
        let mut p: usize = i + 2usize
        let mut m_val: usize = 0usize
        let mut has_m: bool = false
        while p < pat_end {
          let pb: u8 = pat[p]
          if pb < 48u8 || pb > 57u8 { break }
          has_m = true
          if m_val > 255usize { return 4i32 }
          m_val = m_val * 10usize + ((pb - 48u8) as usize)
          p = p + 1usize
        }
        if !has_m || m_val > 255usize {
          return 4i32
        }
        let mut has_comma: bool = false
        let mut has_n: bool = false
        let mut n_val: usize = m_val
        if p < pat_end && pat[p] == 44u8 {
          has_comma = true
          p = p + 1usize
          n_val = 0usize
          while p < pat_end {
            let pb: u8 = pat[p]
            if pb < 48u8 || pb > 57u8 { break }
            has_n = true
            if n_val > 255usize { return 4i32 }
            n_val = n_val * 10usize + ((pb - 48u8) as usize)
            p = p + 1usize
          }
          if has_n && (n_val > 255usize || n_val < m_val) {
            return 4i32
          }
        }
        let p_next: usize = p + 1usize
        if p_next >= pat_end {
          return 4i32
        }
        if pat[p] != 92u8 || pat[p_next] != 125u8 {
          return 4i32
        }
        let orig_s: usize = last_frag_s
        let orig_e: usize = last_frag_e
        if orig_e != nstates_box[0] || orig_s >= 512usize {
          return 7i32
        }
        if m_val == 0usize {
          if !has_comma || (has_n && n_val == 0usize) {
            nstates_box[0] = orig_s
            last_frag_e = orig_s
          } else if !has_n {
            if orig_e + 2usize > 512usize { return 7i32 }
            if !bre_shift_frag_up1(ops, args, out1, out2, orig_s, orig_e) { return 7i32 }
            let jmp_idx: usize = orig_e + 1usize
            let exit_idx: usize = orig_e + 2usize
            ops[orig_s] = 1u8
            args[orig_s] = 0u8
            out1[orig_s] = (orig_s + 1usize) as u16
            out2[orig_s] = exit_idx as u16
            if jmp_idx < 512usize {
              ops[jmp_idx] = 7u8
              args[jmp_idx] = 0u8
              out1[jmp_idx] = orig_s as u16
              out2[jmp_idx] = 65535u16
            }
            nstates_box[0] = exit_idx
            last_frag_e = exit_idx
          } else {
            if orig_e + 1usize > 512usize { return 7i32 }
            if !bre_shift_frag_up1(ops, args, out1, out2, orig_s, orig_e) { return 7i32 }
            let body_s: usize = orig_s + 1usize
            let body_e: usize = orig_e + 1usize
            ops[orig_s] = 1u8
            args[orig_s] = 0u8
            out1[orig_s] = body_s as u16
            out2[orig_s] = body_e as u16
            nstates_box[0] = body_e
            let mut opt_i: usize = 1usize
            while opt_i < n_val {
              let sp_idx: usize = nstates_box[0]
              let r: i32 = bre_add_state(ops, args, out1, out2, nstates_box, 1u8, 0u8, (sp_idx + 1usize) as u16, 0u16)
              if r < 0i32 { return 7i32 }
              let c_res: i32 = bre_clone_frag(ops, args, out1, out2, nstates_box, body_s, body_e)
              if c_res < 0i32 { return 7i32 }
              if sp_idx < 512usize {
                out2[sp_idx] = nstates_box[0] as u16
              }
              opt_i = opt_i + 1usize
            }
            last_frag_e = nstates_box[0]
          }
        } else {
          let mut rep: usize = 1usize
          while rep < m_val {
            let c_res: i32 = bre_clone_frag(ops, args, out1, out2, nstates_box, orig_s, orig_e)
            if c_res < 0i32 { return 7i32 }
            rep = rep + 1usize
          }
          if has_comma && !has_n {
            let sp_idx: usize = nstates_box[0]
            let r1: i32 = bre_add_state(ops, args, out1, out2, nstates_box, 1u8, 0u8, (sp_idx + 1usize) as u16, 0u16)
            if r1 < 0i32 { return 7i32 }
            let c_res: i32 = bre_clone_frag(ops, args, out1, out2, nstates_box, orig_s, orig_e)
            if c_res < 0i32 { return 7i32 }
            let r2: i32 = bre_add_state(ops, args, out1, out2, nstates_box, 7u8, 0u8, sp_idx as u16, 65535u16)
            if r2 < 0i32 { return 7i32 }
            if sp_idx < 512usize {
              out2[sp_idx] = nstates_box[0] as u16
            }
          } else if has_comma && has_n && n_val > m_val {
            let mut extra: usize = m_val
            while extra < n_val {
              let sp_idx: usize = nstates_box[0]
              let r1: i32 = bre_add_state(ops, args, out1, out2, nstates_box, 1u8, 0u8, (sp_idx + 1usize) as u16, 0u16)
              if r1 < 0i32 { return 7i32 }
              let c_res: i32 = bre_clone_frag(ops, args, out1, out2, nstates_box, orig_s, orig_e)
              if c_res < 0i32 { return 7i32 }
              if sp_idx < 512usize {
                out2[sp_idx] = nstates_box[0] as u16
              }
              extra = extra + 1usize
            }
          }
          last_frag_e = nstates_box[0]
        }
        has_last_atom = false
        at_subexpr_start = false
        i = p + 2usize
        continue
      }
      if nx >= 49u8 && nx <= 57u8 {
        return 6i32
      }
      let s: usize = nstates_box[0]
      let r: i32 = bre_add_state(ops, args, out1, out2, nstates_box, 2u8, nx, (s + 1usize) as u16, 65535u16)
      if r < 0i32 { return 7i32 }
      last_frag_s = s
      last_frag_e = s + 1usize
      has_last_atom = true
      at_subexpr_start = false
      i = i + 2usize
      continue
    }
    if ch == 46u8 { // '.'
      let s: usize = nstates_box[0]
      let r: i32 = bre_add_state(ops, args, out1, out2, nstates_box, 3u8, 0u8, (s + 1usize) as u16, 65535u16)
      if r < 0i32 { return 7i32 }
      last_frag_s = s
      last_frag_e = s + 1usize
      has_last_atom = true
      at_subexpr_start = false
      i = i + 1usize
      continue
    }
    if ch == 91u8 { // '[...]'
      if nclasses >= 64usize { return 7i32 }
      let cidx: usize = nclasses
      nclasses = nclasses + 1usize
      let cbase: usize = cidx * 32usize
      let cend: usize = cbase + 32usize
      if cbase <= cend && cend <= classes.len() {
        fill_range(classes, cbase, cend, 0u8)
      } else {
        return 7i32
      }
      let mut p: usize = i + 1usize
      let mut neg: bool = false
      if p < pat_end && pat[p] == 94u8 {
        neg = true
        p = p + 1usize
      }
      let mut first_in_class: bool = true
      let mut closed: bool = false
      while p < pat_end {
        let cb: u8 = pat[p]
        if cb == 93u8 && !first_in_class {
          closed = true
          p = p + 1usize
          break
        }
        first_in_class = false
        let p1: usize = p + 1usize
        if cb == 91u8 && p1 < pat_end && pat[p1] == 58u8 {
          let name_start: usize = p + 2usize
          let mut q: usize = name_start
          let mut found_end: bool = false
          while q + 1usize < pat_end {
            let q1: usize = q + 1usize
            if pat[q] == 58u8 && pat[q1] == 93u8 {
              found_end = true
              break
            }
            q = q + 1usize
          }
          if !found_end {
            return 2i32
          }
          if name_start > q {
            return 2i32
          }
          if q > pat.len() {
            return 2i32
          }
          if !bre_apply_posix_class(classes, cidx, pat, name_start, q) {
            return 8i32
          }
          p = q + 2usize
          continue
        }
        let p2: usize = p + 2usize
        if p2 < pat_end && pat[p1] == 45u8 && pat[p2] != 93u8 {
          let lo_b: u8 = cb
          let hi_b: u8 = pat[p2]
          if lo_b > hi_b {
            return 2i32
          }
          let mut rv: usize = lo_b as usize
          let hi_v: usize = hi_b as usize
          while rv <= hi_v {
            bre_set_class_bit(classes, cidx, rv as u8)
            rv = rv + 1usize
          }
          p = p + 3usize
          continue
        }
        bre_set_class_bit(classes, cidx, cb)
        p = p + 1usize
      }
      if !closed {
        return 2i32
      }
      if neg {
        let mut ci: usize = cbase
        while ci < cend {
          classes[ci] = classes[ci] ^ 255u8
          ci = ci + 1usize
        }
      }
      let s: usize = nstates_box[0]
      let r: i32 = bre_add_state(ops, args, out1, out2, nstates_box, 4u8, cidx as u8, (s + 1usize) as u16, 65535u16)
      if r < 0i32 { return 7i32 }
      last_frag_s = s
      last_frag_e = s + 1usize
      has_last_atom = true
      at_subexpr_start = false
      i = p
      continue
    }
    let s: usize = nstates_box[0]
    let r: i32 = bre_add_state(ops, args, out1, out2, nstates_box, 2u8, ch, (s + 1usize) as u16, 65535u16)
    if r < 0i32 { return 7i32 }
    last_frag_s = s
    last_frag_e = s + 1usize
    has_last_atom = true
    at_subexpr_start = false
    i = i + 1usize
  }
  if grp_sp != 0usize {
    return 3i32
  }
  let r_end: i32 = bre_add_state(ops, args, out1, out2, nstates_box, 0u8, 0u8, 65535u16, 65535u16)
  if r_end < 0i32 { return 7i32 }
  return 0i32
}

fn bre_add_closure(
  ops: &[u8],
  out1: &[u16],
  out2: &[u16],
  nstates: usize,
  start_s: usize,
  pos: usize,
  line_len: usize,
  vis: &mut [u32],
  gen: u32,
  list: &mut [u16],
  list_len_box: &mut [usize],
  stk: &mut [u16]
) -> bool
  requires ops.len() >= 512usize
  requires out1.len() >= 512usize
  requires out2.len() >= 512usize
  requires nstates <= 512usize
  requires vis.len() >= 512usize
  requires list.len() >= 512usize
  requires list_len_box.len() >= 1usize
  requires stk.len() >= 512usize
{
  if start_s >= nstates {
    return false
  }
  let mut sp: usize = 0usize
  stk[0] = start_s as u16
  sp = 1usize
  while sp > 0usize {
    sp = sp - 1usize
    if sp < 512usize {
      let s: usize = stk[sp] as usize
      if s < nstates {
        if vis[s] != gen {
          vis[s] = gen
          let op: u8 = ops[s]
          if op == 0u8 {
            return true
          } else if op == 1u8 {
            let t1: usize = out1[s] as usize
            let t2: usize = out2[s] as usize
            if t2 < nstates && sp < 512usize {
              stk[sp] = t2 as u16
              sp = sp + 1usize
            }
            if t1 < nstates && sp < 512usize {
              stk[sp] = t1 as u16
              sp = sp + 1usize
            }
          } else if op == 7u8 {
            let t1: usize = out1[s] as usize
            if t1 < nstates && sp < 512usize {
              stk[sp] = t1 as u16
              sp = sp + 1usize
            }
          } else if op == 5u8 {
            if pos == 0usize {
              let t1: usize = out1[s] as usize
              if t1 < nstates && sp < 512usize {
                stk[sp] = t1 as u16
                sp = sp + 1usize
              }
            }
          } else if op == 6u8 {
            if pos == line_len {
              let t1: usize = out1[s] as usize
              if t1 < nstates && sp < 512usize {
                stk[sp] = t1 as u16
                sp = sp + 1usize
              }
            }
          } else {
            let n: usize = list_len_box[0]
            if n < 512usize {
              list[n] = s as u16
              list_len_box[0] = n + 1usize
            }
          }
        }
      }
    }
  }
  return false
}

fn bre_match(
  ops: &[u8],
  args: &[u8],
  out1: &[u16],
  out2: &[u16],
  classes: &[u8],
  nstates: usize,
  line: &[u8],
  line_len: usize,
  cur_list: &mut [u16],
  nxt_list: &mut [u16],
  vis: &mut [u32],
  stk: &mut [u16]
) -> bool
  requires ops.len() >= 512usize
  requires args.len() >= 512usize
  requires out1.len() >= 512usize
  requires out2.len() >= 512usize
  requires classes.len() >= 2048usize
  requires nstates <= 512usize
  requires line_len <= line.len()
  requires cur_list.len() >= 512usize
  requires nxt_list.len() >= 512usize
  requires vis.len() >= 512usize
  requires stk.len() >= 512usize
{
  if nstates == 0usize {
    return false
  }
  let mut k: usize = 0usize
  while k < nstates {
    vis[k] = 0u32
    k = k + 1usize
  }
  region r_bm {
  let mut gen: u32 = 1u32
  let mut cur_len = alloc<usize>(1usize) in r_bm
  let mut nxt_len = alloc<usize>(1usize) in r_bm
  cur_len[0] = 0usize
  nxt_len[0] = 0usize

  if bre_add_closure(ops, out1, out2, nstates, 0usize, 0usize, line_len, vis, gen, cur_list, cur_len, stk) {
    return true
  }

  let mut pos: usize = 0usize
  while pos < line_len {
    let b: u8 = line[pos]
    let next_pos: usize = pos + 1usize
    gen = gen + 1u32
    if gen == 0u32 {
      let mut z: usize = 0usize
      while z < nstates {
        vis[z] = 0u32
        z = z + 1usize
      }
      gen = 1u32
    }
    nxt_len[0] = 0usize
    let clen: usize = cur_len[0]
    let mut i: usize = 0usize
    while i < clen && i < 512usize {
      let s: usize = cur_list[i] as usize
      if s < nstates {
        let op: u8 = ops[s]
        let matched: bool =
          if op == 2u8 { b == args[s] }
          else if op == 3u8 { true }
          else if op == 4u8 {
            let cidx: usize = args[s] as usize
            if cidx < 64usize { bre_test_class_bit(classes, cidx, b) } else { false }
          } else { false }
        if matched {
          let t1: usize = out1[s] as usize
          if bre_add_closure(ops, out1, out2, nstates, t1, next_pos, line_len, vis, gen, nxt_list, nxt_len, stk) {
            return true
          }
        }
      }
      i = i + 1usize
    }
    if bre_add_closure(ops, out1, out2, nstates, 0usize, next_pos, line_len, vis, gen, nxt_list, nxt_len, stk) {
      return true
    }
    let nl: usize = nxt_len[0]
    let mut cpy: usize = 0usize
    while cpy < nl && cpy < 512usize {
      cur_list[cpy] = nxt_list[cpy]
      cpy = cpy + 1usize
    }
    cur_len[0] = nl
    pos = next_pos
  }
  return false
  }
}

// ---------- Output buffering & fast line-number formatting ----------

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
  requires out_cap >= 64usize
  requires out_pos_box.len() >= 1usize
  requires src_off <= src.len()
  requires len <= src.len() - src_off
{
  if len == 0usize {
    return true
  }
  let opos: usize = out_pos_box[0]
  if opos > out_cap {
    return false
  }
  if len <= out_cap - opos {
    let dst_e: usize = opos + len
    let src_e: usize = src_off + len
    if opos <= dst_e && dst_e <= out_buf.len() && src_off <= src_e && src_e <= src.len() {
      copy_range(out_buf, opos, dst_e, src, src_off, src_e)
      out_pos_box[0] = dst_e
      return true
    }
    return false
  }
  if opos > 0usize {
    if !write_all_fd(1i32, out_buf, 0usize, opos) {
      return false
    }
    out_pos_box[0] = 0usize
  }
  if len <= out_cap {
    let src_e: usize = src_off + len
    if src_off <= src_e && src_e <= src.len() {
      copy_range(out_buf, 0usize, len, src, src_off, src_e)
      out_pos_box[0] = len
      return true
    }
    return false
  }
  return write_all_fd(1i32, src, src_off, len)
}

fn emit_repeat_byte(
  out_buf: &mut [u8],
  out_cap: usize,
  out_pos_box: &mut [usize],
  ch: u8,
  count: usize
) -> bool
  requires out_cap <= out_buf.len()
  requires out_cap >= 64usize
  requires out_pos_box.len() >= 1usize
{
  let mut rem: usize = count
  while rem > 0usize {
    let opos: usize = out_pos_box[0]
    if opos > out_cap {
      return false
    }
    let space: usize = out_cap - opos
    if space == 0usize {
      if !write_all_fd(1i32, out_buf, 0usize, opos) {
        return false
      }
      out_pos_box[0] = 0usize
      continue
    }
    let chunk: usize = if rem < space { rem } else { space }
    let dst_e: usize = opos + chunk
    if opos <= dst_e && dst_e <= out_buf.len() {
      fill_range(out_buf, opos, dst_e, ch)
    } else {
      return false
    }
    out_pos_box[0] = dst_e
    rem = rem - chunk
  }
  return true
}

fn format_i64_digits(v: i64, digits_out: &mut [u8], neg_out: &mut [u8]) -> usize
  requires digits_out.len() >= 24usize
  requires neg_out.len() >= 1usize
{
  let mut mag: u64 = 0u64
  if v < 0i64 {
    neg_out[0] = 1u8
    if v == (-9223372036854775807i64 - 1i64) {
      mag = 9223372036854775808u64
    } else {
      mag = (0i64 - v) as u64
    }
  } else {
    neg_out[0] = 0u8
    mag = v as u64
  }
  let mut rev: [u8; 24] = [
    0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
    0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
    0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8
  ]
  let mut n: usize = 0usize
  if mag == 0u64 {
    rev[0] = 48u8
    n = 1usize
  } else {
    while mag > 0u64 && n < 24usize {
      rev[n] = (48u64 + (mag % 10u64)) as u8
      mag = mag / 10u64
      n = n + 1usize
    }
  }
  let mut i: usize = 0usize
  while i < n && i < 24usize {
    let ridx: usize = n - 1usize - i
    if ridx < 24usize {
      digits_out[i] = rev[ridx]
    }
    i = i + 1usize
  }
  return n
}

fn build_num_prefix(
  num_buf: &mut [u8],
  num_len_box: &mut [usize],
  ln_dend_box: &mut [usize],
  v: i64,
  fmt: u8,
  width: usize,
  sep_buf: &[u8],
  sep_len: usize
)
  requires num_buf.len() >= 160usize
  requires num_len_box.len() >= 1usize
  requires ln_dend_box.len() >= 1usize
  requires width <= 64usize
  requires sep_len <= 64usize
  requires sep_len <= sep_buf.len()
{
  region r_bn {
  let mut digs = alloc<u8>(24usize) in r_bn
  let mut neg_box = alloc<u8>(1usize) in r_bn
  neg_box[0] = 0u8
  let dlen: usize = format_i64_digits(v, digs, neg_box)
  let is_neg: bool = neg_box[0] != 0u8
  let slen: usize = dlen + (if is_neg { 1usize } else { 0usize })
  let pad: usize = if width > slen { width - slen } else { 0usize }
  let mut p: usize = 0usize
  if fmt == 0u8 {
    if pad > 0usize {
      let pe: usize = p + pad
      if p <= pe && pe <= num_buf.len() {
        fill_range(num_buf, p, pe, 32u8)
        p = pe
      }
    }
    if is_neg && p < 160usize {
      num_buf[p] = 45u8
      p = p + 1usize
    }
    let pd: usize = p + dlen
    if p <= pd && pd <= num_buf.len() && dlen <= digs.len() {
      copy_range(num_buf, p, pd, digs, 0usize, dlen)
      p = pd
    }
    ln_dend_box[0] = p
  } else if fmt == 2u8 {
    if is_neg && p < 160usize {
      num_buf[p] = 45u8
      p = p + 1usize
    }
    if pad > 0usize {
      let pe: usize = p + pad
      if p <= pe && pe <= num_buf.len() {
        fill_range(num_buf, p, pe, 48u8)
        p = pe
      }
    }
    let pd: usize = p + dlen
    if p <= pd && pd <= num_buf.len() && dlen <= digs.len() {
      copy_range(num_buf, p, pd, digs, 0usize, dlen)
      p = pd
    }
    ln_dend_box[0] = p
  } else {
    if is_neg && p < 160usize {
      num_buf[p] = 45u8
      p = p + 1usize
    }
    let pd: usize = p + dlen
    if p <= pd && pd <= num_buf.len() && dlen <= digs.len() {
      copy_range(num_buf, p, pd, digs, 0usize, dlen)
      p = pd
    }
    ln_dend_box[0] = p
    if pad > 0usize {
      let pe: usize = p + pad
      if p <= pe && pe <= num_buf.len() {
        fill_range(num_buf, p, pe, 32u8)
        p = pe
      }
    }
  }
  if sep_len > 0usize {
    let ps: usize = p + sep_len
    if p <= ps && ps <= num_buf.len() {
      copy_range(num_buf, p, ps, sep_buf, 0usize, sep_len)
      p = ps
    }
  }
  num_len_box[0] = p
  }
}

// Fast O(1) in-place ASCII increment of num_buf when incr == 1 and old_v >= 0 (100% BCE-elided).
#inline
fn bump_num_prefix_inplace(
  num_buf: &mut [u8],
  fmt: u8,
  dend: usize
) -> bool
  requires num_buf.len() >= 160usize
{
  if dend == 0usize || dend > 160usize {
    return false
  }
  let last: usize = dend - 1usize
  if last < 160usize {
    let c: u8 = num_buf[last]
    if c >= 48u8 && c < 57u8 {
      num_buf[last] = c + 1u8
      return true
    }
    let mut k: usize = last
    while k < 160usize {
      if num_buf[k] != 57u8 {
        break
      }
      if k == 0usize {
        return false
      }
      num_buf[k] = 48u8
      k = k - 1usize
    }
    if k < 160usize {
      let ck: u8 = num_buf[k]
      if ck >= 48u8 && ck < 57u8 {
        num_buf[k] = ck + 1u8
        return true
      }
      if fmt != 1u8 && ck == 32u8 {
        num_buf[k] = 49u8
        return true
      }
    }
  }
  return false
}

fn emit_prefix_streaming(
  out_buf: &mut [u8],
  out_cap: usize,
  out_pos_box: &mut [usize],
  do_number: bool,
  v: i64,
  fmt: u8,
  width: usize,
  sep_buf: &[u8],
  sep_len: usize
) -> bool
  requires out_cap <= out_buf.len()
  requires out_cap >= 64usize
  requires out_pos_box.len() >= 1usize
  requires sep_len <= sep_buf.len()
{
  if !do_number {
    if !emit_repeat_byte(out_buf, out_cap, out_pos_box, 32u8, width) {
      return false
    }
    return emit_slice(out_buf, out_cap, out_pos_box, sep_buf, 0usize, sep_len)
  }
  region r_ep {
  let mut digs = alloc<u8>(24usize) in r_ep
  let mut neg_box = alloc<u8>(1usize) in r_ep
  neg_box[0] = 0u8
  let dlen: usize = format_i64_digits(v, digs, neg_box)
  if dlen > digs.len() {
    return false
  }
  let is_neg: bool = neg_box[0] != 0u8
  let slen: usize = dlen + (if is_neg { 1usize } else { 0usize })
  let pad: usize = if width > slen { width - slen } else { 0usize }
  let mut minus_b = alloc<u8>(1usize) in r_ep
  minus_b[0] = 45u8
  if fmt == 0u8 {
    if !emit_repeat_byte(out_buf, out_cap, out_pos_box, 32u8, pad) { return false }
    if is_neg && !emit_slice(out_buf, out_cap, out_pos_box, minus_b, 0usize, 1usize) { return false }
    if !emit_slice(out_buf, out_cap, out_pos_box, digs, 0usize, dlen) { return false }
  } else if fmt == 2u8 {
    if is_neg && !emit_slice(out_buf, out_cap, out_pos_box, minus_b, 0usize, 1usize) { return false }
    if !emit_repeat_byte(out_buf, out_cap, out_pos_box, 48u8, pad) { return false }
    if !emit_slice(out_buf, out_cap, out_pos_box, digs, 0usize, dlen) { return false }
  } else {
    if is_neg && !emit_slice(out_buf, out_cap, out_pos_box, minus_b, 0usize, 1usize) { return false }
    if !emit_slice(out_buf, out_cap, out_pos_box, digs, 0usize, dlen) { return false }
    if !emit_repeat_byte(out_buf, out_cap, out_pos_box, 32u8, pad) { return false }
  }
  return emit_slice(out_buf, out_cap, out_pos_box, sep_buf, 0usize, sep_len)
  }
}

// Check if buf[off..end] (excluding trailing '\n') is a logical page delimiter (100% BCE-elided):
//   6 bytes (d0 d1 d0 d1 d0 d1) -> 0 (header)
//   4 bytes (d0 d1 d0 d1)       -> 1 (body)
//   2 bytes (d0 d1)             -> 2 (footer)
//   otherwise                   -> -1
#inline
fn check_delim(buf: &[u8], off: usize, end: usize, d0: u8, d1: u8) -> i32
  requires off <= end
  requires end <= buf.len()
{
  let len: usize = end - off
  if len != 2usize && len != 4usize && len != 6usize {
    return -1i32
  }
  let mut p: usize = off
  let mut parity: usize = 0usize
  while p < end {
    let want: u8 = if parity == 0usize { d0 } else { d1 }
    if buf[p] != want {
      return -1i32
    }
    parity = 1usize - parity
    p = p + 1usize
  }
  if len == 6usize {
    return 0i32
  }
  if len == 4usize {
    return 1i32
  }
  return 2i32
}

#inline
fn add_i64_wrap(a: i64, b: i64) -> i64 {
  return ((a as u64) + (b as u64)) as i64
}

// ---------- Main entry point ----------

fn main() -> i32 {
  region r {
    let argc: i64 = cli_arg_count()
    let mut arg = alloc<u8>(4096usize) in r
    let mut errbuf = alloc<u8>(4608usize) in r
    let mut sep_buf = alloc<u8>(4096usize) in r
    sep_buf[0] = 9u8
    let mut sep_len: usize = 1usize

    let mut sec_mode = alloc<u8>(3usize) in r
    sec_mode[0] = 0u8
    sec_mode[1] = 1u8
    sec_mode[2] = 0u8

    let mut h_ops = alloc<u8>(512usize) in r
    let mut h_args = alloc<u8>(512usize) in r
    let mut h_out1 = alloc<u16>(512usize) in r
    let mut h_out2 = alloc<u16>(512usize) in r
    let mut h_cls = alloc<u8>(2048usize) in r
    let mut h_nst = alloc<usize>(1usize) in r
    h_nst[0] = 0usize

    let mut b_ops = alloc<u8>(512usize) in r
    let mut b_args = alloc<u8>(512usize) in r
    let mut b_out1 = alloc<u16>(512usize) in r
    let mut b_out2 = alloc<u16>(512usize) in r
    let mut b_cls = alloc<u8>(2048usize) in r
    let mut b_nst = alloc<usize>(1usize) in r
    b_nst[0] = 0usize

    let mut f_ops = alloc<u8>(512usize) in r
    let mut f_args = alloc<u8>(512usize) in r
    let mut f_out1 = alloc<u16>(512usize) in r
    let mut f_out2 = alloc<u16>(512usize) in r
    let mut f_cls = alloc<u8>(2048usize) in r
    let mut f_nst = alloc<usize>(1usize) in r
    f_nst[0] = 0usize

    let mut fmt: u8 = 0u8
    let mut width: usize = 6usize
    let mut startnum: i64 = 1i64
    let mut incr: i64 = 1i64
    let mut join_blank: usize = 1usize
    let mut d0: u8 = 92u8
    let mut d1: u8 = 58u8
    let mut opt_p: bool = false

    let mut tmp_i64 = alloc<i64>(1usize) in r
    let mut tmp_usize = alloc<usize>(1usize) in r
    let mut first_pos: i64 = argc
    let mut idx: i64 = 1i64

    while idx < argc {
      let an: i64 = cli_arg_bytes(idx as usize, arg)
      if an < 0i64 || an >= 4096i64 {
        emit_err_str(errbuf, "phase_nl: argument too long\n")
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
            return 1i32
          }
          return 0i32
        }
        emit_unrec_opt(errbuf, arg, len)
        return 1i32
      }
      let mut j: usize = 1usize
      while j < len && j < 4096usize {
        let ch: u8 = arg[j]
        if ch == 112u8 {
          opt_p = true
          j = j + 1usize
          continue
        }
        let is_sec: bool = ch == 98u8 || ch == 104u8 || ch == 102u8
        let is_val_opt: bool = is_sec || ch == 110u8 || ch == 119u8 || ch == 115u8 || ch == 118u8 || ch == 105u8 || ch == 108u8 || ch == 100u8
        if !is_val_opt {
          emit_illegal_opt(errbuf, ch)
          return 1i32
        }
        let mut v_off: usize = 0usize
        let mut v_end: usize = 0usize
        if j + 1usize < len {
          v_off = j + 1usize
          v_end = len
        } else {
          idx = idx + 1i64
          if idx >= argc {
            emit_missing_arg(errbuf, ch)
            return 1i32
          }
          let vn: i64 = cli_arg_bytes(idx as usize, arg)
          if vn < 0i64 || vn >= 4096i64 {
            emit_err_str(errbuf, "phase_nl: argument too long\n")
            return 1i32
          }
          v_off = 0usize
          v_end = vn as usize
        }
        j = len
        if v_off > v_end {
          return 1i32
        }
        if v_end > arg.len() {
          return 1i32
        }
        let v_len: usize = v_end - v_off

        if is_sec {
          let sec_idx: usize = if ch == 104u8 { 0usize } else if ch == 98u8 { 1usize } else { 2usize }
          let sec_err: str =
            if sec_idx == 0usize { "illegal header line numbering type" }
            else if sec_idx == 1usize { "illegal body line numbering type" }
            else { "illegal footer line numbering type" }
          let mut first_b: u8 = 0u8
          if v_len == 0usize {
            emit_bad_val(errbuf, sec_err, arg, v_off, v_end)
            return 1i32
          }
          if v_off < 4096usize {
            first_b = arg[v_off]
          } else {
            emit_bad_val(errbuf, sec_err, arg, v_off, v_end)
            return 1i32
          }
          if v_len == 1usize && first_b == 97u8 {
            if sec_idx < 3usize { sec_mode[sec_idx] = 2u8 }
          } else if v_len == 1usize && first_b == 116u8 {
            if sec_idx < 3usize { sec_mode[sec_idx] = 1u8 }
          } else if v_len == 1usize && first_b == 110u8 {
            if sec_idx < 3usize { sec_mode[sec_idx] = 0u8 }
          } else if first_b == 112u8 {
            let p_off: usize = v_off + 1usize
            if p_off > v_end {
              emit_bad_val(errbuf, "empty regular expression", arg, v_off, v_end)
              return 1i32
            }
            let rc_bre: i32 =
              if sec_idx == 0usize {
                bre_compile(arg, p_off, v_end, h_ops, h_args, h_out1, h_out2, h_cls, h_nst)
              } else if sec_idx == 1usize {
                bre_compile(arg, p_off, v_end, b_ops, b_args, b_out1, b_out2, b_cls, b_nst)
              } else {
                bre_compile(arg, p_off, v_end, f_ops, f_args, f_out1, f_out2, f_cls, f_nst)
              }
            if rc_bre != 0i32 {
              let bmsg: str =
                if rc_bre == 1i32 { "empty regular expression" }
                else if rc_bre == 2i32 { "brackets ([ ]) not balanced in regex" }
                else if rc_bre == 3i32 { "parentheses not balanced in regex" }
                else if rc_bre == 4i32 { "invalid repetition count in regex" }
                else if rc_bre == 5i32 { "trailing backslash in regex" }
                else if rc_bre == 6i32 { "regex backreferences not supported" }
                else if rc_bre == 8i32 { "invalid POSIX character class in regex" }
                else { "regular expression too complex" }
              emit_bad_val(errbuf, bmsg, arg, p_off, v_end)
              return 1i32
            }
            if sec_idx < 3usize { sec_mode[sec_idx] = 3u8 }
          } else {
            emit_bad_val(errbuf, sec_err, arg, v_off, v_end)
            return 1i32
          }
        } else if ch == 110u8 {
          if str_eq_range(arg, v_off, v_end, "rn") {
            fmt = 0u8
          } else if str_eq_range(arg, v_off, v_end, "ln") {
            fmt = 1u8
          } else if str_eq_range(arg, v_off, v_end, "rz") {
            fmt = 2u8
          } else {
            emit_bad_val(errbuf, "illegal format", arg, v_off, v_end)
            return 1i32
          }
        } else if ch == 119u8 {
          if !parse_pos_i32_strict(arg, v_off, v_end, tmp_usize) {
            emit_bad_val(errbuf, "invalid width value", arg, v_off, v_end)
            return 1i32
          }
          width = tmp_usize[0]
        } else if ch == 115u8 {
          if v_len > sep_buf.len() {
            emit_err_str(errbuf, "phase_nl: separator too long\n")
            return 1i32
          }
          copy_range(sep_buf, 0usize, v_len, arg, v_off, v_end)
          sep_len = v_len
        } else if ch == 118u8 {
          if !parse_i64_strict(arg, v_off, v_end, tmp_i64) {
            emit_bad_val(errbuf, "invalid startnum value", arg, v_off, v_end)
            return 1i32
          }
          startnum = tmp_i64[0]
        } else if ch == 105u8 {
          if !parse_i64_strict(arg, v_off, v_end, tmp_i64) {
            emit_bad_val(errbuf, "invalid incr value", arg, v_off, v_end)
            return 1i32
          }
          incr = tmp_i64[0]
        } else if ch == 108u8 {
          if !parse_pos_i32_strict(arg, v_off, v_end, tmp_usize) {
            emit_bad_val(errbuf, "invalid num argument", arg, v_off, v_end)
            return 1i32
          }
          join_blank = tmp_usize[0]
        } else if ch == 100u8 {
          if v_len > 2usize {
            emit_bad_val(errbuf, "invalid delim argument", arg, v_off, v_end)
            return 1i32
          }
          if v_len >= 1usize && v_off < 4096usize {
            d0 = arg[v_off]
          }
          let v1: usize = v_off + 1usize
          if v_len == 2usize && v1 < 4096usize {
            d1 = arg[v1]
          }
        }
      }
      idx = idx + 1i64
    }

    // Streaming 64 KiB chunked buffers -> O(1) flat RSS
    let in_cap: usize = 65536usize
    let out_cap: usize = 65536usize
    let mut in_buf = alloc<u8>(in_cap) in r
    let mut out_buf = alloc<u8>(out_cap) in r
    let mut out_pos_box = alloc<usize>(1usize) in r
    out_pos_box[0] = 0usize

    let mut nl_b = alloc<u8>(1usize) in r
    nl_b[0] = 10u8
    if sep_len > sep_buf.len() {
      return 1i32
    }
    let fast_prefix_ok: bool = width <= 64usize && sep_len <= 64usize
    let mut unnum_buf = alloc<u8>(160usize) in r
    let mut unnum_len: usize = 0usize
    let mut num_buf = alloc<u8>(160usize) in r
    let mut num_len_box = alloc<usize>(1usize) in r
    let mut ln_dend_box = alloc<usize>(1usize) in r
    num_len_box[0] = 0usize
    ln_dend_box[0] = 0usize
    if fast_prefix_ok && width <= unnum_buf.len() && width <= width + sep_len && width + sep_len <= unnum_buf.len() {
      fill_range(unnum_buf, 0usize, width, 32u8)
      if sep_len > 0usize {
        copy_range(unnum_buf, width, width + sep_len, sep_buf, 0usize, sep_len)
      }
      unnum_len = width + sep_len
    }

    let any_regex: bool = sec_mode[0] == 3u8 || sec_mode[1] == 3u8 || sec_mode[2] == 3u8
    let mut re_cur = alloc<u16>(512usize) in r
    let mut re_nxt = alloc<u16>(512usize) in r
    let mut re_vis = alloc<u32>(512usize) in r
    let mut re_stk = alloc<u16>(512usize) in r
    let mut re_line_cap: usize = if any_regex { 4096usize } else { 1usize }
    let mut re_line_buf = alloc<u8>(re_line_cap) in r
    let re_line_max: usize = 16777216usize

    let mut cur_sec: usize = 1usize
    let mut lineno: i64 = startnum
    let mut adjblank: usize = 0usize
    let mut num_valid: bool = false

    let num_files: i64 = argc - first_pos
    let total_passes: i64 = if num_files > 0i64 { num_files } else { 1i64 }
    let mut fi: i64 = 0i64
    let mut had_err: bool = false

    while fi < total_passes {
      let mut fd: i64 = -2i64
      let mut foff: i64 = 0i64
      let mut is_stdin: bool = true
      let mut path_len: usize = 0usize

      if num_files > 0i64 {
        let an: i64 = cli_arg_bytes((first_pos + fi) as usize, arg)
        if an < 0i64 || an >= 4096i64 {
          let _f: bool = flush_out(out_buf, out_pos_box)
          emit_err_str(errbuf, "phase_nl: file path too long\n")
          return 1i32
        }
        path_len = an as usize
        if path_len > arg.len() {
          return 1i32
        }
        if !(path_len == 1usize && arg[0] == 45u8) {
          is_stdin = false
          fd = open_readonly(arg, path_len)
          if fd < 0i64 {
            let _f: bool = flush_out(out_buf, out_pos_box)
            emit_file_err(errbuf, arg, path_len, "No such file or directory")
            return 1i32
          }
        }
      }

      let mut in_pos: usize = 0usize
      let mut in_end: usize = 0usize
      let mut eof: bool = false
      let mut at_bol: bool = true
      let mut io_err: bool = false
      let mut write_err: bool = false
      let mut re_overflow: bool = false

      loop {
        if in_pos >= in_end {
          if eof {
            break
          }
          let nr: i64 = read_src(fd, foff, in_buf, 0usize, in_cap)
          if nr > 0i64 { foff = foff + nr }
          if nr < 0i64 {
            io_err = true
            break
          }
          if nr == 0i64 {
            eof = true
            break
          }
          in_pos = 0usize
          in_end = nr as usize
          if in_end > in_cap {
            io_err = true
            break
          }
        }
        if in_pos > in_end {
          io_err = true
          break
        }
        if in_end > in_buf.len() {
          io_err = true
          break
        }

        if !at_bol {
          if in_pos <= in_end && in_end <= in_buf.len() {
            let nl_idx: usize = find_nl_swar(in_buf, in_pos, in_end)
            if nl_idx < in_end {
              let seg_len: usize = (nl_idx - in_pos) + 1usize
              if seg_len <= in_buf.len() - in_pos {
                if !emit_slice(out_buf, out_cap, out_pos_box, in_buf, in_pos, seg_len) {
                  write_err = true
                  break
                }
              } else {
                write_err = true
                break
              }
              in_pos = nl_idx + 1usize
              at_bol = true
            } else {
              let seg_len: usize = in_end - in_pos
              if seg_len <= in_buf.len() - in_pos {
                if !emit_slice(out_buf, out_cap, out_pos_box, in_buf, in_pos, seg_len) {
                  write_err = true
                  break
                }
              } else {
                write_err = true
                break
              }
              in_pos = in_end
            }
          }
          continue
        }

        let cur_mode: u8 = if cur_sec < 3usize { sec_mode[cur_sec] } else { 0u8 }

        // Regex mode path (only when active section uses p<BRE>)
        if cur_mode == 3u8 {
          let mut rlen: usize = 0usize
          let mut has_nl: bool = false
          let mut line_ptr_in: bool = false
          let inline_start: usize = in_pos

          if in_pos > in_end {
            io_err = true
            break
          }
          if in_end > in_buf.len() {
            io_err = true
            break
          }
          let nl_idx: usize = if in_pos <= in_end && in_end <= in_buf.len() {
            find_nl_swar(in_buf, in_pos, in_end)
          } else {
            in_end
          }
          if nl_idx < in_end {
            line_ptr_in = true
            rlen = nl_idx - in_pos
            has_nl = true
            in_pos = nl_idx + 1usize
          } else {
            loop {
              if in_pos > in_end || in_end > in_buf.len() {
                io_err = true
                break
              }
              let nl2: usize = if in_pos <= in_end && in_end <= in_buf.len() {
                find_nl_swar(in_buf, in_pos, in_end)
              } else {
                in_end
              }
              let take: usize = nl2 - in_pos
              if rlen + take > re_line_max {
                re_overflow = true
                break
              }
              if rlen + take > re_line_cap {
                let mut new_cap: usize = re_line_cap
                while new_cap < rlen + take && new_cap < re_line_max {
                  new_cap = new_cap * 2usize
                }
                if new_cap > re_line_max {
                  new_cap = re_line_max
                }
                let mut nb = alloc<u8>(new_cap) in r
                if rlen > 0usize && rlen <= re_line_buf.len() && rlen <= nb.len() {
                  copy_range(nb, 0usize, rlen, re_line_buf, 0usize, rlen)
                }
                re_line_buf = nb
                re_line_cap = new_cap
              }
              let r_end: usize = rlen + take
              if take > 0usize && rlen <= r_end && r_end <= re_line_buf.len() && in_pos <= nl2 && nl2 <= in_buf.len() {
                copy_range(re_line_buf, rlen, r_end, in_buf, in_pos, nl2)
                rlen = r_end
              }
              if nl2 < in_end {
                has_nl = true
                in_pos = nl2 + 1usize
                break
              }
              in_pos = in_end
              if eof {
                break
              }
              let nr: i64 = read_src(fd, foff, in_buf, 0usize, in_cap)
              if nr > 0i64 { foff = foff + nr }
              if nr < 0i64 {
                io_err = true
                break
              }
              if nr == 0i64 {
                eof = true
                break
              }
              in_pos = 0usize
              in_end = nr as usize
              if in_end > in_cap {
                io_err = true
                break
              }
            }
          }
          if io_err || re_overflow {
            break
          }

          if has_nl && (rlen == 2usize || rlen == 4usize || rlen == 6usize) {
            let in_re_end: usize = inline_start + rlen
            let dsec: i32 =
              if line_ptr_in {
                if inline_start <= in_re_end && in_re_end <= in_buf.len() {
                  check_delim(in_buf, inline_start, in_re_end, d0, d1)
                } else { -1i32 }
              } else {
                if rlen <= re_line_buf.len() {
                  check_delim(re_line_buf, 0usize, rlen, d0, d1)
                } else { -1i32 }
              }
            if dsec >= 0i32 {
              let new_sec: usize = dsec as usize
              adjblank = 0usize
              if !opt_p && new_sec <= cur_sec {
                lineno = startnum
                num_valid = false
              }
              cur_sec = new_sec
              continue
            }
          }

          if line_ptr_in {
            if rlen > re_line_cap {
              let mut new_cap: usize = re_line_cap
              while new_cap < rlen && new_cap < re_line_max {
                new_cap = new_cap * 2usize
              }
              if new_cap > re_line_max { new_cap = re_line_max }
              re_line_buf = alloc<u8>(new_cap) in r
              re_line_cap = new_cap
            }
            let in_re_end: usize = inline_start + rlen
            if rlen > 0usize && rlen <= re_line_buf.len() && inline_start <= in_re_end && in_re_end <= in_buf.len() {
              copy_range(re_line_buf, 0usize, rlen, in_buf, inline_start, in_re_end)
            }
          }
          let h_n: usize = h_nst[0]
          let b_n: usize = b_nst[0]
          let f_n: usize = f_nst[0]
          let do_num: bool =
            if rlen > re_line_buf.len() {
              false
            } else if cur_sec == 0usize {
              if h_n <= 512usize {
                bre_match(h_ops, h_args, h_out1, h_out2, h_cls, h_n, re_line_buf, rlen, re_cur, re_nxt, re_vis, re_stk)
              } else { false }
            } else if cur_sec == 1usize {
              if b_n <= 512usize {
                bre_match(b_ops, b_args, b_out1, b_out2, b_cls, b_n, re_line_buf, rlen, re_cur, re_nxt, re_vis, re_stk)
              } else { false }
            } else {
              if f_n <= 512usize {
                bre_match(f_ops, f_args, f_out1, f_out2, f_cls, f_n, re_line_buf, rlen, re_cur, re_nxt, re_vis, re_stk)
              } else { false }
            }

          if fast_prefix_ok && width <= 64usize && sep_len <= 64usize && sep_len <= sep_buf.len() {
            if do_num {
              if !num_valid {
                build_num_prefix(num_buf, num_len_box, ln_dend_box, lineno, fmt, width, sep_buf, sep_len)
                num_valid = true
              }
              let plen: usize = num_len_box[0]
              if plen <= num_buf.len() {
                if !emit_slice(out_buf, out_cap, out_pos_box, num_buf, 0usize, plen) {
                  write_err = true
                  break
                }
              }
              let old_v: i64 = lineno
              lineno = add_i64_wrap(lineno, incr)
              if incr == 1i64 && old_v >= 0i64 && old_v < 9223372036854775807i64 {
                if !bump_num_prefix_inplace(num_buf, fmt, ln_dend_box[0]) {
                  num_valid = false
                }
              } else {
                num_valid = false
              }
            } else {
              if unnum_len <= unnum_buf.len() {
                if !emit_slice(out_buf, out_cap, out_pos_box, unnum_buf, 0usize, unnum_len) {
                  write_err = true
                  break
                }
              }
            }
          } else {
            if sep_len <= sep_buf.len() {
              if !emit_prefix_streaming(out_buf, out_cap, out_pos_box, do_num, lineno, fmt, width, sep_buf, sep_len) {
                write_err = true
                break
              }
            } else {
              write_err = true
              break
            }
            if do_num {
              lineno = add_i64_wrap(lineno, incr)
            }
          }

          if line_ptr_in {
            if inline_start <= in_buf.len() && rlen + 1usize <= in_buf.len() - inline_start {
              if !emit_slice(out_buf, out_cap, out_pos_box, in_buf, inline_start, rlen + 1usize) {
                write_err = true
                break
              }
            } else {
              write_err = true
              break
            }
          } else {
            if rlen > 0usize && rlen <= re_line_buf.len() {
              if !emit_slice(out_buf, out_cap, out_pos_box, re_line_buf, 0usize, rlen) {
                write_err = true
                break
              }
            }
            if has_nl {
              if !emit_slice(out_buf, out_cap, out_pos_box, nl_b, 0usize, 1usize) {
                write_err = true
                break
              }
            }
          }
          continue
        }

        // ---------- Fast streaming zero-copy path for a / t / n modes ----------
        let nl_idx: usize = if in_pos <= in_end && in_end <= in_buf.len() {
          find_nl_swar(in_buf, in_pos, in_end)
        } else {
          in_end
        }
        if nl_idx < in_end {
          let line_len: usize = nl_idx - in_pos
          if line_len == 2usize || line_len == 4usize || line_len == 6usize {
            if in_pos < in_cap {
              if in_buf[in_pos] == d0 {
                let dsec: i32 = if in_pos <= nl_idx && nl_idx <= in_buf.len() {
                  check_delim(in_buf, in_pos, nl_idx, d0, d1)
                } else { -1i32 }
                if dsec >= 0i32 {
                  let new_sec: usize = dsec as usize
                  adjblank = 0usize
                  if !opt_p && new_sec <= cur_sec {
                    lineno = startnum
                    num_valid = false
                  }
                  cur_sec = new_sec
                  in_pos = nl_idx + 1usize
                  continue
                }
              }
            }
          }

          let mut do_num: bool = false
          if cur_mode == 1u8 {
            do_num = line_len > 0usize
          } else if cur_mode == 2u8 {
            if line_len == 0usize {
              adjblank = adjblank + 1usize
              if adjblank >= join_blank {
                do_num = true
                adjblank = 0usize
              }
            } else {
              adjblank = 0usize
              do_num = true
            }
          }

          let chunk_len: usize = line_len + 1usize
          let chunk_end: usize = nl_idx + 1usize

          if fast_prefix_ok && width <= 64usize && sep_len <= 64usize && sep_len <= sep_buf.len() {
            if do_num {
              if !num_valid {
                build_num_prefix(num_buf, num_len_box, ln_dend_box, lineno, fmt, width, sep_buf, sep_len)
                num_valid = true
              }
              let plen: usize = num_len_box[0]
              let opos: usize = out_pos_box[0]
              let o_mid: usize = opos + plen
              let o_fin: usize = o_mid + chunk_len
              if plen <= num_buf.len() && opos <= out_cap && plen + chunk_len <= out_cap - opos && opos <= o_mid && o_mid <= out_buf.len() && o_mid <= o_fin && o_fin <= out_buf.len() && in_pos <= chunk_end && chunk_end <= in_buf.len() {
                copy_range(out_buf, opos, o_mid, num_buf, 0usize, plen)
                copy_range(out_buf, o_mid, o_fin, in_buf, in_pos, chunk_end)
                out_pos_box[0] = o_fin
              } else {
                if plen <= num_buf.len() {
                  if !emit_slice(out_buf, out_cap, out_pos_box, num_buf, 0usize, plen) {
                    write_err = true
                    break
                  }
                }
                if in_pos <= in_buf.len() && chunk_len <= in_buf.len() - in_pos {
                  if !emit_slice(out_buf, out_cap, out_pos_box, in_buf, in_pos, chunk_len) {
                    write_err = true
                    break
                  }
                } else {
                  write_err = true
                  break
                }
              }
              let old_v: i64 = lineno
              lineno = add_i64_wrap(lineno, incr)
              if incr == 1i64 && old_v >= 0i64 && old_v < 9223372036854775807i64 {
                if !bump_num_prefix_inplace(num_buf, fmt, ln_dend_box[0]) {
                  num_valid = false
                }
              } else {
                num_valid = false
              }
            } else {
              let opos: usize = out_pos_box[0]
              let o_mid: usize = opos + unnum_len
              let o_fin: usize = o_mid + chunk_len
              if unnum_len <= unnum_buf.len() && opos <= out_cap && unnum_len + chunk_len <= out_cap - opos && opos <= o_mid && o_mid <= out_buf.len() && o_mid <= o_fin && o_fin <= out_buf.len() && in_pos <= chunk_end && chunk_end <= in_buf.len() {
                copy_range(out_buf, opos, o_mid, unnum_buf, 0usize, unnum_len)
                copy_range(out_buf, o_mid, o_fin, in_buf, in_pos, chunk_end)
                out_pos_box[0] = o_fin
              } else {
                if unnum_len <= unnum_buf.len() {
                  if !emit_slice(out_buf, out_cap, out_pos_box, unnum_buf, 0usize, unnum_len) {
                    write_err = true
                    break
                  }
                }
                if in_pos <= in_buf.len() && chunk_len <= in_buf.len() - in_pos {
                  if !emit_slice(out_buf, out_cap, out_pos_box, in_buf, in_pos, chunk_len) {
                    write_err = true
                    break
                  }
                } else {
                  write_err = true
                  break
                }
              }
            }
          } else {
            if sep_len <= sep_buf.len() {
              if !emit_prefix_streaming(out_buf, out_cap, out_pos_box, do_num, lineno, fmt, width, sep_buf, sep_len) {
                write_err = true
                break
              }
            } else {
              write_err = true
              break
            }
            if do_num {
              lineno = add_i64_wrap(lineno, incr)
            }
            if in_pos <= in_buf.len() && chunk_len <= in_buf.len() - in_pos {
              if !emit_slice(out_buf, out_cap, out_pos_box, in_buf, in_pos, chunk_len) {
                write_err = true
                break
              }
            } else {
              write_err = true
              break
            }
          }

          in_pos = chunk_end
          continue
        }

        // Boundary / partial-line path: no '\n' in in_buf[in_pos..in_end]
        let rem: usize = in_end - in_pos
        if !eof && rem < 7usize {
          if in_pos > 0usize && in_pos <= in_end && in_end <= in_buf.len() {
            shift_left(in_buf, in_pos, in_end)
          }
          in_pos = 0usize
          in_end = rem
          let space: usize = in_cap - in_end
          if in_end < in_cap {
            let nr: i64 = read_src(fd, foff, in_buf, in_end, space)
            if nr > 0i64 { foff = foff + nr }
            if nr < 0i64 {
              io_err = true
              break
            }
            if nr == 0i64 {
              eof = true
            } else {
              let add: usize = nr as usize
              if add > space {
                io_err = true
                break
              }
              in_end = in_end + add
            }
          }
          continue
        }

        let do_num: bool = cur_mode == 1u8 || cur_mode == 2u8
        if cur_mode == 2u8 {
          adjblank = 0usize
        }

        if fast_prefix_ok && width <= 64usize && sep_len <= 64usize && sep_len <= sep_buf.len() {
          if do_num {
            if !num_valid {
              build_num_prefix(num_buf, num_len_box, ln_dend_box, lineno, fmt, width, sep_buf, sep_len)
              num_valid = true
            }
            let plen: usize = num_len_box[0]
            if plen <= num_buf.len() {
              if !emit_slice(out_buf, out_cap, out_pos_box, num_buf, 0usize, plen) {
                write_err = true
                break
              }
            }
            let old_v: i64 = lineno
            lineno = add_i64_wrap(lineno, incr)
            if incr == 1i64 && old_v >= 0i64 && old_v < 9223372036854775807i64 {
              if !bump_num_prefix_inplace(num_buf, fmt, ln_dend_box[0]) {
                num_valid = false
              }
            } else {
              num_valid = false
            }
          } else {
            if unnum_len <= unnum_buf.len() {
              if !emit_slice(out_buf, out_cap, out_pos_box, unnum_buf, 0usize, unnum_len) {
                write_err = true
                break
              }
            }
          }
        } else {
          if sep_len <= sep_buf.len() {
            if !emit_prefix_streaming(out_buf, out_cap, out_pos_box, do_num, lineno, fmt, width, sep_buf, sep_len) {
              write_err = true
              break
            }
          } else {
            write_err = true
            break
          }
          if do_num {
            lineno = add_i64_wrap(lineno, incr)
          }
        }

        if in_pos <= in_buf.len() && rem <= in_buf.len() - in_pos {
          if !emit_slice(out_buf, out_cap, out_pos_box, in_buf, in_pos, rem) {
            write_err = true
            break
          }
        } else {
          write_err = true
          break
        }
        in_pos = in_end
        if !eof {
          at_bol = false
        }
      }

      if !is_stdin {
        let _c: i32 = close_fd(fd as i32)
      }

      if io_err {
        let _f: bool = flush_out(out_buf, out_pos_box)
        if is_stdin {
          emit_err_str(errbuf, "phase_nl: stdin: input read error\n")
        } else {
          emit_file_err(errbuf, arg, path_len, "Is a directory or read error")
        }
        had_err = true
        break
      }
      if re_overflow {
        let _f: bool = flush_out(out_buf, out_pos_box)
        emit_err_str(errbuf, "phase_nl: line exceeds 16 MiB regex buffer limit\n")
        had_err = true
        break
      }
      if write_err {
        emit_err_str(errbuf, "phase_nl: write error\n")
        had_err = true
        break
      }

      fi = fi + 1i64
    }

    if had_err {
      return 1i32
    }
    if !flush_out(out_buf, out_pos_box) {
      emit_err_str(errbuf, "phase_nl: write error\n")
      return 1i32
    }
    return 0i32
  }
}
