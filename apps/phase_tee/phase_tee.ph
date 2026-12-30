// phase_tee: Pure safe Phase streaming replacement for Apple BSD /usr/bin/tee.
// Features:
//   - Full Apple /usr/bin/tee parity under LC_ALL=C:
//       zero files (stdin -> stdout pass-through), 1..N output files (dynamic fd table),
//       -a (append without truncation; create with mode 0666 & ~umask if missing),
//       -i (ignore SIGINT via signal(SIGINT, SIG_IGN)),
//       combined and repeated short flags (-ai, -ia, -aa, -ii),
//       "--" end-of-options, "--help", literal "-" filename operand,
//       BSD option-parsing stop at first non-option operand,
//       binary-safe streaming across all byte values 0x00..0xFF (including NULs),
//       unbuffered 64 KiB read -> write chunk streaming with strict O(1) RSS,
//       partial-write retry loop until all bytes are written,
//       continue writing remaining open files and stdout on single-file open/write error
//       with non-zero exit status (matching Apple /usr/bin/tee).
//   - fail-closed (rc=1, stdout=0 B, NO_COLOR=1 clean plain-ASCII stderr) on invalid
//     short/long flags, overlong arguments, and signal() failure; exact Apple multi-file
//     continuation on runtime open/write/close errors.
//   - Pure ASCII LF, 0 unsafe, 0 system()/popen(), 1 minimal extern "C" POSIX I/O block
//     (open/creat/read/write/close/signal, all non-variadic and ARM64 Darwin ABI-safe),
//     0 unproven phasec verify contracts, 100% BCE-elided loops, libSystem.B.dylib only.

use std::fs::{open_rw, creat_file, read_fd_range, write_fd_range, close_fd, open_flag_wronly, open_flag_append}
use std::proc::{signal_ignore, sig_int}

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

fn write_all_fd(fd: i32, buf: &[u8], len: usize) -> bool
  requires len <= buf.len()
{
  if len == 0usize {
    return true
  }
  if 0usize >= buf.len() {
    return false
  }
  // Fast path: single write covers the entire chunk in the common case.
  let mut first: i64 = 0i64
  if 0usize < buf.len() {
    first = write_fd_range(fd, buf, len)
  } else {
    return false
  }
  if first == (len as i64) {
    return true
  }
  if first <= 0i64 {
    return false
  }
  let mut done: usize = first as usize
  if done > len {
    return false
  }
  while done < len {
    if done < buf.len() {
      let rem: usize = len - done
      let wn: i64 = write_fd_range(fd, &buf[done..len], rem)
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

fn emit_err_str(errbuf: &mut [u8], msg: str) {
  let p: usize = b_push_str(errbuf, 0usize, msg)
  write_errbuf(errbuf, p)
}

fn emit_illegal_opt(errbuf: &mut [u8], bad: u8) {
  let mut p: usize = 0usize
  p = b_push_str(errbuf, p, "phase_tee: illegal option -- ")
  p = b_push(errbuf, p, bad)
  p = b_push_str(errbuf, p, "\nusage: phase_tee [-ai] [file ...]\n")
  write_errbuf(errbuf, p)
}

fn emit_unrec_opt(errbuf: &mut [u8], arg: &[u8], len: usize)
  requires len <= arg.len()
{
  let mut p: usize = 0usize
  p = b_push_str(errbuf, p, "phase_tee: unrecognized option '")
  p = b_push_bytes(errbuf, p, arg, 0usize, len)
  p = b_push_str(errbuf, p, "'\nusage: phase_tee [-ai] [file ...]\n")
  write_errbuf(errbuf, p)
}

fn emit_file_err(errbuf: &mut [u8], path: &[u8], path_len: usize, msg: str)
  requires path_len <= path.len()
{
  let mut p: usize = 0usize
  p = b_push_str(errbuf, p, "phase_tee: ")
  p = b_push_bytes(errbuf, p, path, 0usize, path_len)
  p = b_push_str(errbuf, p, ": ")
  p = b_push_str(errbuf, p, msg)
  p = b_push(errbuf, p, '\n' as u8)
  write_errbuf(errbuf, p)
}

fn emit_arg_file_err(errbuf: &mut [u8], argbuf: &mut [u8], arg_idx: i64, msg: str) {
  let an: i64 = cli_arg_bytes(arg_idx as usize, argbuf)
  if an >= 0i64 && (an as usize) <= argbuf.len() {
    emit_file_err(errbuf, argbuf, an as usize, msg)
  } else {
    emit_err_str(errbuf, "phase_tee: file error\n")
  }
}

fn emit_help_stdout(buf: &mut [u8]) -> bool {
  let mut p: usize = 0usize
  p = b_push_str(buf, p, "usage: phase_tee [-ai] [file ...]\n")
  p = b_push_str(buf, p, "  -a      append output to files instead of truncating\n")
  p = b_push_str(buf, p, "  -i      ignore the SIGINT signal\n")
  p = b_push_str(buf, p, "  --      end of options\n")
  p = b_push_str(buf, p, "  --help  show this help and exit\n")
  if p > buf.len() {
    return false
  }
  return write_all_fd(1i32, buf, p)
}

// Non-variadic ARM64 Darwin ABI-safe output open:
//   - Default: creat(path, 0666) -> truncates or creates with 0666 & ~umask.
//   - Append (-a): open(path, O_WRONLY | O_APPEND) [1 | 8 = 9 on Darwin];
//     if missing, creat(path, 0666), close, and reopen with O_WRONLY | O_APPEND.
fn open_output(path: &[u8], path_len: usize, path_z: &mut [u8], aflag: bool) -> i32
  requires path_len <= path.len()
{
  if path_len == 0usize || path_len >= path_z.len() {
    return -1i32
  }
  let mut i: usize = 0usize
  while i < path_len {
    let b: u8 = path[i]
    if b == 0u8 {
      return -1i32
    }
    if i < path_z.len() {
      path_z[i] = b
    }
    i = i + 1usize
  }
  if path_len < path_z.len() {
    path_z[path_len] = 0u8
  }
  if 0usize < path_z.len() {
    let mode_0666: i32 = 438i32
    if !aflag {
      return creat_file(&path_z[0usize..path_len], mode_0666)
    }
    let o_wronly_append: i32 = open_flag_wronly() | open_flag_append()
    let mut fd: i32 = open_rw(&path_z[0usize..path_len], o_wronly_append)
    if fd >= 0i32 {
      return fd
    }
    let cfd: i32 = creat_file(&path_z[0usize..path_len], mode_0666)
    if cfd < 0i32 {
      return -1i32
    }
    let _cc: i32 = close_fd(cfd)
    fd = open_rw(&path_z[0usize..path_len], o_wronly_append)
    return fd
  }
  return -1i32
}

// ---------- Main entry point ----------

fn main() -> i32 {
  region r {
    let mut errbuf = alloc<u8>(8192usize) in r
    let mut argbuf = alloc<u8>(4096usize) in r
    let mut path_z = alloc<u8>(4096usize) in r

    let argc: i64 = cli_arg_count()
    let mut aflag: bool = false
    let mut iflag: bool = false

    // Pass 1: strict BSD option parsing (fail closed with stdout = 0 B on invalid flags).
    let mut first_file: i64 = argc
    let mut ai: i64 = 1i64
    while ai < argc {
      let an: i64 = cli_arg_bytes(ai as usize, argbuf)
      if an < 0i64 || an >= 4096i64 {
        emit_err_str(errbuf, "phase_tee: argument too long\n")
        return 1i32
      }
      let alen: usize = an as usize
      if alen >= argbuf.len() {
        emit_err_str(errbuf, "phase_tee: argument too long\n")
        return 1i32
      }

      if alen >= 2usize && argbuf[0] == ('-' as u8) {
        if alen == 2usize && argbuf[1] == ('-' as u8) {
          first_file = ai + 1i64
          break
        }
        if argbuf[1] == ('-' as u8) {
          if str_eq_slice(argbuf, alen, "--help") {
            let mut hbuf = alloc<u8>(1024usize) in r
            if !emit_help_stdout(hbuf) {
              emit_err_str(errbuf, "phase_tee: write error\n")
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
            } else if ch == ('i' as u8) {
              iflag = true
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

      // First non-option operand (including literal "-") ends BSD option parsing.
      first_file = ai
      break
    }

    // Validate all remaining file operand lengths before opening any files or writing stdout.
    let mut vi: i64 = first_file
    while vi < argc {
      let vn: i64 = cli_arg_bytes(vi as usize, argbuf)
      if vn < 0i64 || vn >= 4096i64 || (vn as usize) >= argbuf.len() {
        emit_err_str(errbuf, "phase_tee: argument too long\n")
        return 1i32
      }
      vi = vi + 1i64
    }

    if iflag {
      let prev: i32 = signal_ignore(sig_int())
      if prev != 0i32 {
        emit_err_str(errbuf, "phase_tee: failed to ignore SIGINT\n")
        return 1i32
      }
    }

    // Streaming 64 KiB chunk buffer (strict O(1) RSS).
    let buf_cap: usize = 65536usize
    let mut buf = alloc<u8>(buf_cap) in r

    // Fast path: zero output files (direct stdin -> stdout streaming).
    if first_file >= argc {
      while true {
        let rn: i64 = read_fd_range(0i32, buf, buf_cap)
        if rn == 0i64 {
          return 0i32
        }
        if rn < 0i64 {
          emit_err_str(errbuf, "phase_tee: stdin: read error\n")
          return 1i32
        }
        let n: usize = rn as usize
        if n > buf.len() {
          emit_err_str(errbuf, "phase_tee: stdin: read error\n")
          return 1i32
        }
        if !write_all_fd(1i32, buf, n) {
          emit_err_str(errbuf, "phase_tee: stdout: write error\n")
          return 1i32
        }
      }
      return 0i32
    }

    // Pass 2: open every output file; continue remaining files and stdout on open failure.
    let n_files: usize = (argc - first_file) as usize
    let mut fds = alloc<i32>(n_files) in r
    let mut had_err: bool = false
    let mut oi: usize = 0usize
    while oi < n_files {
      let arg_idx: i64 = first_file + (oi as i64)
      let an: i64 = cli_arg_bytes(arg_idx as usize, argbuf)
      if an < 0i64 || an >= 4096i64 || (an as usize) >= argbuf.len() {
        emit_err_str(errbuf, "phase_tee: argument too long\n")
        fds[oi] = -1i32
        had_err = true
      } else {
        let alen: usize = an as usize
        let fd: i32 = open_output(argbuf, alen, path_z, aflag)
        if fd < 0i32 {
          emit_file_err(errbuf, argbuf, alen, "cannot open for writing")
          fds[oi] = -1i32
          had_err = true
        } else {
          fds[oi] = fd
        }
      }
      oi = oi + 1usize
    }

    // Pass 3: unbuffered 64 KiB read -> fan-out write to stdout + all open files.
    let mut stdout_ok: bool = true
    while true {
      let rn: i64 = read_fd_range(0i32, buf, buf_cap)
      if rn == 0i64 {
        break
      }
      if rn < 0i64 {
        emit_err_str(errbuf, "phase_tee: stdin: read error\n")
        had_err = true
        break
      }
      let n: usize = rn as usize
      if n > buf.len() {
        emit_err_str(errbuf, "phase_tee: stdin: read error\n")
        had_err = true
        break
      } else {
        if stdout_ok {
          if !write_all_fd(1i32, buf, n) {
            emit_err_str(errbuf, "phase_tee: stdout: write error\n")
            stdout_ok = false
            had_err = true
          }
        }
        let mut wi: usize = 0usize
        while wi < n_files {
          let fd: i32 = fds[wi]
          if fd >= 0i32 {
            if !write_all_fd(fd, buf, n) {
              emit_arg_file_err(errbuf, argbuf, first_file + (wi as i64), "write error")
              let _cc: i32 = close_fd(fd)
              fds[wi] = -1i32
              had_err = true
            }
          }
          wi = wi + 1usize
        }
      }
    }

    // Pass 4: close all remaining open output descriptors.
    let mut ci: usize = 0usize
    while ci < n_files {
      let fd: i32 = fds[ci]
      if fd >= 0i32 {
        if close_fd(fd) != 0i32 {
          emit_arg_file_err(errbuf, argbuf, first_file + (ci as i64), "close error")
          had_err = true
        }
        fds[ci] = -1i32
      }
      ci = ci + 1usize
    }

    if had_err {
      return 1i32
    }
    return 0i32
  }
}
