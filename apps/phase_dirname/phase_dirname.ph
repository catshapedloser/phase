// phase_dirname: Pure safe Phase replacement for Apple /usr/bin/dirname.
// Features:
//   - Apple /usr/bin/dirname parity under LC_ALL=C:
//       dirname string [...]
//       Multiple operands (one result line per operand),
//       "--" end-of-options, literal "-" operand, BSD getopt stop at first operand,
//       exact POSIX/Apple slash rules:
//         "/" -> "/", "//" -> "/", "///" -> "/", "" -> ".", "." -> ".", ".." -> ".",
//         "a" -> ".", "a/" -> ".", "a/b" -> "a", "a/b/" -> "a", "/a" -> "/",
//         "/a/" -> "/", "//a" -> "/", "///a" -> "/", "///a///b///" -> "///a",
//         "//a//b//" -> "//a", "a/./b" -> "a/.", "a/../b" -> "a/..",
//       raw non-UTF-8 bytes (0x01..0xFF), spaces, tabs, and newlines inside paths
//       preserved byte-for-byte,
//       batched 64 KiB stdout buffering with partial-write retry loop.
//   - Intentional difference:
//       --help prints usage to stdout and exits 0 (matching phase-* CLI convention;
//         Apple /usr/bin/dirname rejects --help as an illegal option).
//   - fail-closed (rc=1, stdout=0 B, NO_COLOR=1 plain-ASCII stderr) on:
//       invalid short/long options, missing operands, and overlong arguments
//       (>= 65536 B, validated across all operands before writing any byte to stdout).
//       Non-printable/non-ASCII bytes in echoed invalid options are replaced with '?'
//       so stderr stays plain ASCII with zero ANSI escape sequences.
//   - Pure ASCII LF, 0 unsafe, 0 system()/popen(), 1 minimal extern "C" block (write),
//     0 unproven phasec verify contracts, libSystem.B.dylib only.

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

fn b_push_prefix(out: &mut [u8], pos: usize, src: &[u8], n: usize) -> usize
  requires n <= src.len()
{
  let mut p: usize = pos
  let mut i: usize = 0usize
  while i < n {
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

fn write_all_fd(fd: i32, buf: &[u8], len: usize) -> bool
  requires len <= buf.len()
{
  if len == 0usize {
    return true
  }
  let mut done: usize = 0usize
  while done < len {
    let wn: i64 = if fd == 1i32 {
      write_stdout_bytes(&buf[done..len])
    } else {
      write_stderr_bytes(&buf[done..len])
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

fn flush_out(outbuf: &[u8], out_pos: usize) -> bool
  requires out_pos <= outbuf.len()
{
  if out_pos == 0usize {
    return true
  }
  return write_all_fd(1i32, outbuf, out_pos)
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

fn sanitize_ascii(b: u8) -> u8 {
  if b >= 0x20u8 && b <= 0x7Eu8 {
    return b
  }
  return '?' as u8
}

fn write_errbuf(errbuf: &[u8], p: usize) {
  if p > 0usize && p <= errbuf.len() {
    let _ok: bool = write_all_fd(2i32, errbuf, p)
  }
}

fn push_usage(errbuf: &mut [u8], pos: usize) -> usize {
  return b_push_str(errbuf, pos, "usage: phase_dirname string [...]\n")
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
  p = b_push_str(errbuf, p, "phase_dirname: illegal option -- ")
  p = b_push(errbuf, p, sanitize_ascii(bad))
  p = b_push(errbuf, p, '\n' as u8)
  p = push_usage(errbuf, p)
  write_errbuf(errbuf, p)
}

fn emit_unrec_opt(errbuf: &mut [u8], arg: &[u8], len: usize)
  requires len <= arg.len()
{
  let mut p: usize = b_push_str(errbuf, 0usize, "phase_dirname: unrecognized option '")
  write_errbuf(errbuf, p)
  // Stream sanitized option bytes in errbuf chunks (no silent truncation up to cap).
  let mut i: usize = 0usize
  while i < len {
    p = 0usize
    while i < len && p < errbuf.len() {
      p = b_push(errbuf, p, sanitize_ascii(arg[i]))
      i = i + 1usize
    }
    if p == 0usize {
      break
    }
    write_errbuf(errbuf, p)
  }
  p = b_push_str(errbuf, 0usize, "'\n")
  p = push_usage(errbuf, p)
  write_errbuf(errbuf, p)
}

fn emit_help_stdout(buf: &mut [u8]) -> bool {
  let mut p: usize = 0usize
  p = push_usage(buf, p)
  p = b_push_str(buf, p, "  --      end of options\n")
  p = b_push_str(buf, p, "  --help  show this help and exit\n")
  if p > buf.len() {
    return false
  }
  return write_all_fd(1i32, buf, p)
}

// ---------- Core POSIX / Apple dirname computation ----------

fn emit_dirname(
  src: &[u8],
  slen: usize,
  outbuf: &mut [u8],
  out_pos: usize
) -> i64
  requires slen <= src.len()
  requires out_pos <= outbuf.len()
{
  let mut pos: usize = out_pos

  // Empty string -> ".\n"
  if slen == 0usize {
    if pos + 2usize > outbuf.len() {
      if !flush_out(outbuf, pos) {
        return -1i64
      }
      pos = 0usize
    }
    pos = b_push(outbuf, pos, '.' as u8)
    pos = b_push(outbuf, pos, '\n' as u8)
    return pos as i64
  }

  // Single forward pass (exact bijection with POSIX 3-step backward scan):
  //   Decomposes non-empty s as [leading_slashes?] c_1 s_1 ... c_k [trailing_slashes?].
  //   - k == 0 (all slashes)           -> "/"
  //   - k == 1 and leading_slashes     -> "/"
  //   - k == 1 and no leading_slashes  -> "."
  //   - k >= 2                         -> s[0..end_of(c_{k-1})]
  let mut leading_slash: bool = false
  let mut has_non_slash: bool = false
  let mut has_dir: bool = false
  let mut in_slash: bool = true
  let mut cur_end: usize = 0usize
  let mut dir_end: usize = 0usize
  let mut i: usize = 0usize
  while i < slen {
    if src[i] == ('/' as u8) {
      if !has_non_slash {
        leading_slash = true
      }
      in_slash = true
    } else {
      if in_slash {
        if has_non_slash {
          dir_end = cur_end
          has_dir = true
        }
        has_non_slash = true
        in_slash = false
      }
      cur_end = i + 1usize
    }
    i = i + 1usize
  }

  if !has_dir {
    if pos + 2usize > outbuf.len() {
      if !flush_out(outbuf, pos) {
        return -1i64
      }
      pos = 0usize
    }
    if !has_non_slash || leading_slash {
      pos = b_push(outbuf, pos, '/' as u8)
    } else {
      pos = b_push(outbuf, pos, '.' as u8)
    }
    pos = b_push(outbuf, pos, '\n' as u8)
    return pos as i64
  }

  // Emit prefix src[0..dir_end] + '\n'.
  if dir_end <= src.len() {
    if dir_end + 1usize > outbuf.len() {
      return -1i64
    }
    if pos + dir_end + 1usize > outbuf.len() {
      if !flush_out(outbuf, pos) {
        return -1i64
      }
      pos = 0usize
    }
    pos = b_push_prefix(outbuf, pos, src, dir_end)
    pos = b_push(outbuf, pos, '\n' as u8)
    return pos as i64
  }
  return -1i64
}

// ---------- Main entry point ----------

fn main() -> i32 {
  region r {
    let cap: usize = 65536usize
    let mut errbuf = alloc<u8>(512usize) in r
    let mut argbuf = alloc<u8>(cap) in r
    let mut outbuf = alloc<u8>(cap) in r

    let argc: i64 = cli_arg_count()
    let mut first_pos: i64 = argc

    // Pass 1: strict BSD getopt option parsing (stops at first non-option operand).
    let mut ai: i64 = 1i64
    while ai < argc {
      let an: i64 = cli_arg_bytes(ai as usize, argbuf)
      if an < 0i64 || an >= (cap as i64) {
        emit_err_str(errbuf, "phase_dirname: argument too long\n")
        return 1i32
      }
      let alen: usize = an as usize
      if alen >= argbuf.len() {
        emit_err_str(errbuf, "phase_dirname: argument too long\n")
        return 1i32
      }

      if alen >= 2usize && argbuf[0] == ('-' as u8) {
        if alen == 2usize && argbuf[1] == ('-' as u8) {
          first_pos = ai + 1i64
          break
        }
        if argbuf[1] == ('-' as u8) {
          if str_eq_slice(argbuf, alen, "--help") {
            let mut hbuf = alloc<u8>(256usize) in r
            if !emit_help_stdout(hbuf) {
              emit_err_str(errbuf, "phase_dirname: write error\n")
              return 1i32
            }
            return 0i32
          }
          emit_unrec_opt(errbuf, argbuf, alen)
          return 1i32
        }
        emit_illegal_opt(errbuf, argbuf[1])
        return 1i32
      }

      // First non-option operand (including literal "-" or "") stops option parsing.
      first_pos = ai
      break
    }

    if first_pos >= argc {
      emit_usage_err(errbuf)
      return 1i32
    }

    // Validate all operand lengths before emitting any byte to stdout.
    let mut vi: i64 = first_pos
    while vi < argc {
      let vn: i64 = cli_arg_bytes(vi as usize, argbuf)
      if vn < 0i64 || vn >= (cap as i64) || (vn as usize) >= argbuf.len() {
        emit_err_str(errbuf, "phase_dirname: argument too long\n")
        return 1i32
      }
      vi = vi + 1i64
    }

    // Emit dirname for each operand with 64 KiB output batching.
    let mut out_pos: usize = 0usize
    let mut pi: i64 = first_pos
    while pi < argc {
      let pn: i64 = cli_arg_bytes(pi as usize, argbuf)
      if pn < 0i64 || pn >= (cap as i64) || (pn as usize) > argbuf.len() {
        emit_err_str(errbuf, "phase_dirname: argument too long\n")
        return 1i32
      }
      let plen: usize = pn as usize
      if plen <= argbuf.len() && out_pos <= outbuf.len() {
        let np: i64 = emit_dirname(argbuf, plen, outbuf, out_pos)
        if np < 0i64 || (np as usize) > outbuf.len() {
          emit_err_str(errbuf, "phase_dirname: write error\n")
          return 1i32
        }
        out_pos = np as usize
      } else {
        emit_err_str(errbuf, "phase_dirname: write error\n")
        return 1i32
      }
      pi = pi + 1i64
    }

    if out_pos <= outbuf.len() {
      if !flush_out(outbuf, out_pos) {
        emit_err_str(errbuf, "phase_dirname: write error\n")
        return 1i32
      }
    }
    return 0i32
  }
}
