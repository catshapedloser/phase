// phase_yes: Pure safe Phase replacement for Apple /usr/bin/yes.
// Features:
//   - Apple /usr/bin/yes parity under LC_ALL=C:
//       yes [expletive ...]
//       Default (no args) emits "y\n" continuously.
//       Multiple arguments are joined using Apple/BSD's exact rule:
//         if line_len > 0 then append ' ', then append argv[i]; finally append '\n'.
//       (So "" -> "\n", "" a -> "a\n", a "" -> "a \n", a "" b -> "a  b\n".)
//       Flags such as -n, -h, -x, -, --, --version are emitted literally.
//       Raw non-UTF-8 bytes (0x01..0xFF), spaces, tabs, and newlines inside args
//       are preserved byte-for-byte.
//   - High-throughput tiled 64 KiB stdout buffer (doubling fill to an exact whole
//     number of lines) with partial-write retry loop and clean broken-pipe exit
//     (rc=0, zero stderr noise when write() returns <= 0, e.g. EPIPE when SIGPIPE
//     is ignored; default SIGPIPE exits 141 matching Apple /usr/bin/yes).
//   - Intentional difference:
//       `yes --help` (single argument) prints usage to stdout and exits 0
//       (matching phase-* CLI convention; Apple /usr/bin/yes repeats "--help\n").
//   - fail-closed (rc=1, stdout=0 B, NO_COLOR=1 plain-ASCII stderr) on:
//       individual arguments >= 65536 B or assembled output lines > 65536 B,
//       validated completely before writing any byte to stdout.
//   - Pure ASCII LF, 0 unsafe, 0 system()/popen(), 1 minimal extern "C" block (write),
//     0 unproven phasec verify contracts, libSystem.B.dylib only.

// ---------- Low-level buffer & output helpers ----------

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

fn copy_slice(out: &mut [u8], pos: usize, src: &[u8], len: usize) -> usize
  requires pos <= out.len()
  requires len <= out.len() - pos
  requires len <= src.len()
{
  let mut p: usize = pos
  let mut i: usize = 0usize
  while i < len {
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

fn tile_line(buf: &mut [u8], line_len: usize, cap: usize) -> usize
  requires line_len > 0usize
  requires line_len <= cap
  requires cap <= buf.len()
{
  let max_tile: usize = (cap / line_len) * line_len
  let mut filled: usize = line_len
  while filled < max_tile {
    let rem: usize = max_tile - filled
    let chunk: usize = if filled < rem { filled } else { rem }
    let mut i: usize = 0usize
    while i < chunk {
      let dst: usize = filled + i
      if dst < buf.len() && i < buf.len() {
        buf[dst] = buf[i]
      } else {
        break
      }
      i = i + 1usize
    }
    filled = filled + chunk
  }
  return filled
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

fn emit_err_str(errbuf: &mut [u8], msg: str) {
  let p: usize = b_push_str(errbuf, 0usize, msg)
  if p > 0usize && p <= errbuf.len() {
    let _ok: bool = write_all_fd(2i32, errbuf, p)
  }
}

fn emit_help_stdout(buf: &mut [u8]) -> bool {
  let mut p: usize = 0usize
  p = b_push_str(buf, p, "usage: phase_yes [expletive ...]\n")
  p = b_push_str(buf, p, "  --help  show this help and exit\n")
  if p > buf.len() {
    return false
  }
  return write_all_fd(1i32, buf, p)
}

// ---------- Main entry point ----------

fn main() -> i32 {
  region r {
    let arg_cap: usize = 65536usize
    let out_cap: usize = 65536usize
    let mut errbuf = alloc<u8>(256usize) in r
    let mut argbuf = alloc<u8>(arg_cap) in r
    let mut outbuf = alloc<u8>(out_cap) in r

    let argc: i64 = cli_arg_count()
    let mut line_len: usize = 0usize

    if argc <= 1i64 {
      if outbuf.len() < 2usize {
        emit_err_str(errbuf, "phase_yes: internal buffer error\n")
        return 1i32
      }
      outbuf[0usize] = 'y' as u8
      outbuf[1usize] = '\n' as u8
      line_len = 2usize
    } else {
      // Single-arg --help (documented divergence matching phase-* CLI convention).
      if argc == 2i64 {
        let h_an: i64 = cli_arg_bytes(1usize, argbuf)
        if h_an < 0i64 || h_an >= (arg_cap as i64) {
          emit_err_str(errbuf, "phase_yes: argument too long\n")
          return 1i32
        }
        let h_len: usize = h_an as usize
        if h_len <= argbuf.len() {
          if str_eq_slice(argbuf, h_len, "--help") {
            let mut hbuf = alloc<u8>(256usize) in r
            if !emit_help_stdout(hbuf) {
              emit_err_str(errbuf, "phase_yes: write error\n")
              return 1i32
            }
            return 0i32
          }
        }
      }

      // Assemble exact Apple/BSD yes line before emitting any byte to stdout.
      let mut ai: i64 = 1i64
      while ai < argc {
        let an: i64 = cli_arg_bytes(ai as usize, argbuf)
        if an < 0i64 || an >= (arg_cap as i64) {
          emit_err_str(errbuf, "phase_yes: argument too long\n")
          return 1i32
        }
        let alen: usize = an as usize
        if alen >= argbuf.len() {
          emit_err_str(errbuf, "phase_yes: argument too long\n")
          return 1i32
        }
        if line_len > 0usize {
          if line_len >= out_cap || line_len >= outbuf.len() {
            emit_err_str(errbuf, "phase_yes: output line too long\n")
            return 1i32
          }
          outbuf[line_len] = ' ' as u8
          line_len = line_len + 1usize
        }
        if alen >= out_cap || line_len >= out_cap - alen {
          emit_err_str(errbuf, "phase_yes: output line too long\n")
          return 1i32
        }
        if line_len <= outbuf.len() && alen <= outbuf.len() - line_len && alen <= argbuf.len() {
          line_len = copy_slice(outbuf, line_len, argbuf, alen)
        } else {
          emit_err_str(errbuf, "phase_yes: output line too long\n")
          return 1i32
        }
        ai = ai + 1i64
      }
      if line_len >= out_cap || line_len >= outbuf.len() {
        emit_err_str(errbuf, "phase_yes: output line too long\n")
        return 1i32
      }
      outbuf[line_len] = '\n' as u8
      line_len = line_len + 1usize
    }

    let mut tile_len: usize = 0usize
    if line_len > 0usize && line_len <= out_cap && out_cap <= outbuf.len() {
      tile_len = tile_line(outbuf, line_len, out_cap)
    } else {
      emit_err_str(errbuf, "phase_yes: internal buffer error\n")
      return 1i32
    }
    if tile_len == 0usize || tile_len > outbuf.len() || 0usize >= outbuf.len() {
      emit_err_str(errbuf, "phase_yes: internal buffer error\n")
      return 1i32
    }

    let tile_len_i64: i64 = tile_len as i64
    while true {
      let wn: i64 = write_stdout_bytes(&outbuf[0usize..tile_len])
      if wn == tile_len_i64 {
        continue
      }
      if wn <= 0i64 {
        return 0i32
      }
      let w: usize = wn as usize
      if w >= tile_len {
        return 0i32
      }
      let rem_s: &[u8] = &outbuf[w..tile_len]
      if tile_len - w <= rem_s.len() {
        if !write_all_fd(1i32, rem_s, tile_len - w) {
          return 0i32
        }
      }
    }
    return 0i32
  }
}
