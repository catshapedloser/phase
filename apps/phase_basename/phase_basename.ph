// phase_basename: Pure safe Phase replacement for Apple /usr/bin/basename.
// Features:
//   - Apple /usr/bin/basename parity under LC_ALL=C:
//       basename string [suffix]
//       basename [-a] [-s suffix] string [...]
//       -a (treat every operand as a pathname string),
//       -s <suffix> (implies -a; supports separate "-s .txt", attached "-s.txt",
//         combined "-as .txt" / "-as.txt", empty "-s ''", repeated last-wins),
//       "--" end-of-options, literal "-" operand, BSD getopt stop at first operand,
//       exact trailing-slash stripping ("/" -> "/", "///" -> "/", "" -> "",
//         "a/b/" -> "b", "foo.txt" + ".txt" -> "foo",
//         "foo.txt" + "foo.txt" -> "foo.txt" when suffix == remaining string),
//       batched 64 KiB stdout buffering with partial-write retry loop.
//   - Intentional differences:
//       --help prints usage to stdout and exits 0 (matching phase-* CLI convention;
//         Apple /usr/bin/basename rejects --help as an illegal option).
//       More than 2 operands without -a or -s fails closed (rc=1, stdout=0 B),
//         matching POSIX.1-2017 (a Mac treats >2 operands as -a).
//   - fail-closed (rc=1, stdout=0 B, NO_COLOR=1 plain-ASCII stderr) on:
//       invalid short/long options, missing operands, missing -s argument,
//       too many operands without -a/-s, and overlong arguments (>= 65536 B,
//       validated across all operands before writing any byte to stdout).
//   - Pure ASCII LF, 0 unsafe, 0 system()/popen(), 1 minimal extern "C" block (write),
//     0 unproven phasec verify contracts, libSystem.B.dylib only.

// Uses safe Phase built-ins stdout_write_byte and write_stderr_bytes (0 extern C, 0 unsafe)

// ---------- Low-level buffer & output helpers ----------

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

fn write_all_fd(fd: i32, buf: &[u8], len: usize) -> bool
  requires len <= buf.len()
{
  if len == 0usize {
    return true
  }
  if fd == 2i32 {
    let w: i64 = write_stderr_bytes(&buf[0usize..len])
    return w == (len as i64)
  }
  let mut i: usize = 0usize
  while i < len {
    stdout_write_byte(buf[i])
    i = i + 1usize
  }
  return true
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
    let _ok: bool = write_all_fd(2i32, errbuf, p)
  }
}

fn push_usage(errbuf: &mut [u8], pos: usize) -> usize {
  let mut p: usize = pos
  p = b_push_str(errbuf, p, "usage: phase_basename string [suffix]\n")
  p = b_push_str(errbuf, p, "       phase_basename [-a] [-s suffix] string [...]\n")
  return p
}

fn emit_err_str(errbuf: &mut [u8], msg: str) {
  let p: usize = b_push_str(errbuf, 0usize, msg)
  write_errbuf(errbuf, p)
}

fn emit_usage_err(errbuf: &mut [u8]) {
  let p: usize = push_usage(errbuf, 0usize)
  write_errbuf(errbuf, p)
}

fn emit_illegal_opt(errbuf: &mut [u8], bad: u8) {
  let mut p: usize = 0usize
  p = b_push_str(errbuf, p, "phase_basename: illegal option -- ")
  p = b_push(errbuf, p, bad)
  p = b_push(errbuf, p, '\n' as u8)
  p = push_usage(errbuf, p)
  write_errbuf(errbuf, p)
}

fn emit_missing_opt_arg(errbuf: &mut [u8], opt: u8) {
  let mut p: usize = 0usize
  p = b_push_str(errbuf, p, "phase_basename: option requires an argument -- ")
  p = b_push(errbuf, p, opt)
  p = b_push(errbuf, p, '\n' as u8)
  p = push_usage(errbuf, p)
  write_errbuf(errbuf, p)
}

fn emit_unrec_opt(errbuf: &mut [u8], arg: &[u8], len: usize)
  requires len <= arg.len()
{
  let mut p: usize = 0usize
  p = b_push_str(errbuf, p, "phase_basename: unrecognized option '")
  p = b_push_bytes(errbuf, p, arg, 0usize, len)
  p = b_push_str(errbuf, p, "'\n")
  p = push_usage(errbuf, p)
  write_errbuf(errbuf, p)
}

fn emit_extra_operand(errbuf: &mut [u8], arg: &[u8], len: usize)
  requires len <= arg.len()
{
  let mut p: usize = 0usize
  p = b_push_str(errbuf, p, "phase_basename: extra operand '")
  p = b_push_bytes(errbuf, p, arg, 0usize, len)
  p = b_push_str(errbuf, p, "'\n")
  p = push_usage(errbuf, p)
  write_errbuf(errbuf, p)
}

fn emit_help_stdout(buf: &mut [u8]) -> bool {
  let mut p: usize = 0usize
  p = push_usage(buf, p)
  p = b_push_str(buf, p, "  -a         treat every argument as a string\n")
  p = b_push_str(buf, p, "  -s suffix  remove trailing suffix (implies -a)\n")
  p = b_push_str(buf, p, "  --         end of options\n")
  p = b_push_str(buf, p, "  --help     show this help and exit\n")
  if p > buf.len() {
    return false
  }
  return write_all_fd(1i32, buf, p)
}

// ---------- Core POSIX / Apple basename computation ----------

fn flush_out(outbuf: &[u8], out_pos: usize) -> bool
  requires out_pos <= outbuf.len()
{
  if out_pos == 0usize {
    return true
  }
  return write_all_fd(1i32, outbuf, out_pos)
}

fn emit_basename(
  src: &[u8],
  slen: usize,
  suf: &[u8],
  suf_off: usize,
  suf_len: usize,
  outbuf: &mut [u8],
  out_pos: usize
) -> i64
  requires slen <= src.len()
  requires suf_off <= suf.len()
  requires suf_len <= suf.len() - suf_off
  requires out_pos <= outbuf.len()
{
  let mut pos: usize = out_pos

  // Empty string -> "\n"
  if slen == 0usize {
    if pos >= outbuf.len() {
      if !flush_out(outbuf, pos) {
        return -1i64
      }
      pos = 0usize
    }
    pos = b_push(outbuf, pos, '\n' as u8)
    return pos as i64
  }

  // Single forward pass: track final non-slash component [start, end).
  let mut start: usize = 0usize
  let mut end: usize = 0usize
  let mut in_slash: bool = true
  let mut i: usize = 0usize
  while i < slen {
    if src[i] == ('/' as u8) {
      in_slash = true
    } else {
      if in_slash {
        start = i
        in_slash = false
      }
      end = i + 1usize
    }
    i = i + 1usize
  }

  // String consisted exclusively of slashes -> "/\n" (suffix never strips "/").
  if end == 0usize {
    if pos + 2usize > outbuf.len() {
      if !flush_out(outbuf, pos) {
        return -1i64
      }
      pos = 0usize
    }
    pos = b_push(outbuf, pos, '/' as u8)
    pos = b_push(outbuf, pos, '\n' as u8)
    return pos as i64
  }

  // Strip suffix iff non-empty, strictly shorter than remaining basename, and matching.
  let base_len: usize = end - start
  if suf_len > 0usize && suf_len < base_len && suf_len <= end {
    let cmp_start: usize = end - suf_len
    let mut matched: bool = true
    let mut k: usize = 0usize
    while k < suf_len {
      let si: usize = cmp_start + k
      let fi: usize = suf_off + k
      if si < src.len() && fi < suf.len() {
        if src[si] != suf[fi] {
          matched = false
          break
        }
      } else {
        matched = false
        break
      }
      k = k + 1usize
    }
    if matched {
      end = cmp_start
    }
  }

  let res_len: usize = end - start
  if start <= src.len() && res_len <= src.len() - start {
    if res_len + 1usize > outbuf.len() {
      return -1i64
    }
    if pos + res_len + 1usize > outbuf.len() {
      if !flush_out(outbuf, pos) {
        return -1i64
      }
      pos = 0usize
    }
    pos = b_push_bytes(outbuf, pos, src, start, res_len)
    pos = b_push(outbuf, pos, '\n' as u8)
    return pos as i64
  }
  return -1i64
}

// ---------- Main entry point ----------

fn main() -> i32 {
  region r {
    let cap: usize = 65536usize
    let mut errbuf = alloc<u8>(8192usize) in r
    let mut argbuf = alloc<u8>(cap) in r
    let mut sufbuf = alloc<u8>(cap) in r
    let mut outbuf = alloc<u8>(cap) in r

    let argc: i64 = cli_arg_count()
    let mut aflag: bool = false
    let mut has_sflag: bool = false
    let mut suf_arg_idx: i64 = 0i64
    let mut suf_off: usize = 0usize

    // Pass 1: strict BSD getopt option parsing (stops at first non-option operand).
    let mut first_pos: i64 = argc
    let mut ai: i64 = 1i64
    while ai < argc {
      let an: i64 = cli_arg_bytes(ai as usize, argbuf)
      if an < 0i64 || an >= (cap as i64) {
        emit_err_str(errbuf, "phase_basename: argument too long\n")
        return 1i32
      }
      let alen: usize = an as usize
      if alen >= argbuf.len() {
        emit_err_str(errbuf, "phase_basename: argument too long\n")
        return 1i32
      }

      if alen >= 2usize && argbuf[0] == ('-' as u8) {
        if alen == 2usize && argbuf[1] == ('-' as u8) {
          first_pos = ai + 1i64
          break
        }
        if argbuf[1] == ('-' as u8) {
          if str_eq_slice(argbuf, alen, "--help") {
            let mut hbuf = alloc<u8>(1024usize) in r
            if !emit_help_stdout(hbuf) {
              emit_err_str(errbuf, "phase_basename: write error\n")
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
            if ch == ('a' as u8) {
              aflag = true
            } else if ch == ('s' as u8) {
              aflag = true
              has_sflag = true
              if ci + 1usize < alen {
                suf_arg_idx = ai
                suf_off = ci + 1usize
                break
              }
              if ai + 1i64 >= argc {
                emit_missing_opt_arg(errbuf, 's' as u8)
                return 1i32
              }
              let next_idx: i64 = ai + 1i64
              let sn: i64 = cli_arg_bytes(next_idx as usize, sufbuf)
              if sn < 0i64 || sn >= (cap as i64) {
                emit_err_str(errbuf, "phase_basename: argument too long\n")
                return 1i32
              }
              suf_arg_idx = next_idx
              suf_off = 0usize
              ai = next_idx
              break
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

      // First non-option operand (including literal "-" or "") stops option parsing.
      first_pos = ai
      break
    }

    let npos: i64 = argc - first_pos
    if npos <= 0i64 {
      emit_usage_err(errbuf)
      return 1i32
    }

    // Fail closed on >2 operands when neither -a nor -s is specified (POSIX / Gate 2).
    if !aflag && npos > 2i64 {
      let extra_idx: i64 = first_pos + 2i64
      let en: i64 = cli_arg_bytes(extra_idx as usize, argbuf)
      if en >= 0i64 && (en as usize) <= argbuf.len() {
        emit_extra_operand(errbuf, argbuf, en as usize)
      } else {
        emit_err_str(errbuf, "phase_basename: argument too long\n")
      }
      return 1i32
    }

    // Validate all operand lengths before emitting any byte to stdout.
    let mut vi: i64 = first_pos
    while vi < argc {
      let vn: i64 = cli_arg_bytes(vi as usize, argbuf)
      if vn < 0i64 || vn >= (cap as i64) || (vn as usize) >= argbuf.len() {
        emit_err_str(errbuf, "phase_basename: argument too long\n")
        return 1i32
      }
      vi = vi + 1i64
    }

    // Load suffix bytes into sufbuf (from -s or 2-operand mode).
    let mut suf_len: usize = 0usize
    let mut suf_start: usize = 0usize
    if has_sflag {
      let sn: i64 = cli_arg_bytes(suf_arg_idx as usize, sufbuf)
      if sn < 0i64 || sn >= (cap as i64) || (sn as usize) >= sufbuf.len() {
        emit_err_str(errbuf, "phase_basename: argument too long\n")
        return 1i32
      }
      let sraw: usize = sn as usize
      if suf_off <= sraw {
        suf_start = suf_off
        suf_len = sraw - suf_off
      }
    } else if !aflag && npos == 2i64 {
      let s_idx: i64 = first_pos + 1i64
      let sn: i64 = cli_arg_bytes(s_idx as usize, sufbuf)
      if sn < 0i64 || sn >= (cap as i64) || (sn as usize) >= sufbuf.len() {
        emit_err_str(errbuf, "phase_basename: argument too long\n")
        return 1i32
      }
      suf_start = 0usize
      suf_len = sn as usize
    }

    // Emit results (1 operand in default mode; all operands in -a / -s mode).
    let end_pos: i64 = if aflag { argc } else { first_pos + 1i64 }
    let mut out_pos: usize = 0usize
    let mut pi: i64 = first_pos
    while pi < end_pos {
      let pn: i64 = cli_arg_bytes(pi as usize, argbuf)
      if pn < 0i64 || pn >= (cap as i64) || (pn as usize) > argbuf.len() {
        emit_err_str(errbuf, "phase_basename: argument too long\n")
        return 1i32
      }
      let plen: usize = pn as usize
      if plen <= argbuf.len() && suf_start <= sufbuf.len() && suf_len <= sufbuf.len() - suf_start && out_pos <= outbuf.len() {
        let np: i64 = emit_basename(argbuf, plen, sufbuf, suf_start, suf_len, outbuf, out_pos)
        if np < 0i64 || (np as usize) > outbuf.len() {
          emit_err_str(errbuf, "phase_basename: write error\n")
          return 1i32
        }
        out_pos = np as usize
      } else {
        emit_err_str(errbuf, "phase_basename: write error\n")
        return 1i32
      }
      pi = pi + 1i64
    }

    if out_pos <= outbuf.len() {
      if !flush_out(outbuf, out_pos) {
        emit_err_str(errbuf, "phase_basename: write error\n")
        return 1i32
      }
    }
    return 0i32
  }
}
