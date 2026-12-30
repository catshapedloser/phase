use std::arch::{crc32_step_u64, crc32_step_u8}

// phase_cksum: Pure safe Phase streaming replacement for Apple BSD /usr/bin/cksum.
// Features:
//   - Default mode: POSIX CRC-32 (polynomial 0x04C11DB7, MSB-first, LSB-first length bytes
//     appended, bitwise inverted) with byte count output
//   - -o 1: historic BSD 16-bit rotate-right checksum with 1024-byte block count
//   - -o 2: historic AT&T System V 32-bit byte sum folded twice to 16-bit with 512-byte blocks
//   - -o 3: Apple BSD IEEE 802.3 reversed CRC-32 (0xEDB88320, init 0xFFFFFFFF, no length bytes,
//     bitwise inverted) with byte count output
//   - Hardware-accelerated CRC-32 via pure safe Phase intrinsics (hw_crc32_u64/u8 with automatic
//     portable software fallback in phase-codegen on non-ARM64 targets); POSIX MSB-first CRC-32
//     uses the exact GF(2) bit-reversal isomorphism: rbit64(load_be64(buf, i)) + hw_crc32_u64
//   - Attached (-o1/-o2/-o3), separate (-o 1/-o 2/-o 3), and repeated -o (last wins)
//   - -- end-of-options, explicit - stdin operand (prints "-"), implicit stdin (no name), --help
//   - Binary-safe across all 0x00..0xFF bytes, O(1) streaming RSS with 64 KiB I/O buffers
//   - Pre-opens up to 64 operands and buffers output lines before flushing so missing files,
//     unreadable files, and directories fail closed with rc=1 and stdout=0 B
//   - fail-closed (rc=1, stdout=0 B, NO_COLOR=1 plain ASCII stderr) on invalid flags,
//     missing/invalid -o arguments, oversized args, empty/missing/unreadable paths, directories,
//     and read/write errors
//   - Zero unsafe, zero extern "C", zero system()/popen(), zero asm; pure-safe std::fs I/O.

use std::fs::{open_ro, read_fd_range, write_fd_range, close_fd};

// ---------- Constants ----------

const IO_CAP: usize = 65536usize
const MAX_ARG: usize = 4096usize
const MAX_PREOPEN: usize = 64usize

// Algorithm selector values
const ALGO_POSIX: i32 = 0i32
const ALGO_BSD1: i32 = 1i32
const ALGO_SYSV2: i32 = 2i32
const ALGO_IEEE3: i32 = 3i32

// ---------- Low-level buffer, formatting & I/O helpers (100% BCE-elided) ----------

#inline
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

fn b_push_slice(out: &mut [u8], pos: usize, src: &[u8], len: usize) -> usize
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

fn b_push_ascii_sanitized(out: &mut [u8], pos: usize, src: &[u8], len: usize) -> usize
  requires len <= src.len()
{
  let mut p: usize = pos
  let mut i: usize = 0usize
  while i < len {
    if p < out.len() {
      let b: u8 = src[i]
      if b >= 32u8 && b <= 126u8 {
        out[p] = b
      } else {
        out[p] = 63u8
      }
      p = p + 1usize
    } else {
      break
    }
    i = i + 1usize
  }
  return p
}

fn b_push_u64(out: &mut [u8], pos: usize, val: u64, tmp: &mut [u8]) -> usize
  requires tmp.len() >= 20usize
{
  let mut p: usize = pos
  if val == 0u64 {
    return b_push(out, p, 48u8)
  }
  let mut v: u64 = val
  let mut n: usize = 0usize
  while v > 0u64 && n < 20usize {
    let q: u64 = v / 10u64
    let d: u64 = v - q * 10u64
    tmp[n] = (48u64 + d) as u8
    n = n + 1usize
    v = q
  }
  let mut k: usize = n
  while k > 0usize {
    k = k - 1usize
    if k < tmp.len() && p < out.len() {
      out[p] = tmp[k]
      p = p + 1usize
    } else {
      break
    }
  }
  return p
}

fn write_all_fd(fd: i32, buf: &[u8], len: usize) -> bool
  requires len <= buf.len()
{
  let mut done: usize = 0usize
  while done < len {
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
  }
  return true
}

fn flush_out(out_buf: &[u8], opos_box: &mut [usize]) -> bool
  requires opos_box.len() >= 1usize
{
  let opos: usize = opos_box[0]
  if opos == 0usize {
    return true
  }
  if opos <= out_buf.len() {
    let ok: bool = write_all_fd(1i32, out_buf, opos)
    opos_box[0] = 0usize
    return ok
  }
  return false
}

fn emit_out_bytes(
  out_buf: &mut [u8],
  opos_box: &mut [usize],
  src: &[u8],
  len: usize
) -> bool
  requires opos_box.len() >= 1usize
  requires len <= src.len()
{
  if len == 0usize {
    return true
  }
  let cap: usize = out_buf.len()
  if cap == 0usize {
    return false
  }
  let mut opos: usize = opos_box[0]
  if opos > out_buf.len() {
    return false
  }
  if len > cap - opos {
    if opos > 0usize {
      if opos <= out_buf.len() {
        if !write_all_fd(1i32, out_buf, opos) {
          return false
        }
      } else {
        return false
      }
      opos = 0usize
      opos_box[0] = 0usize
    }
    if len > cap {
      return write_all_fd(1i32, src, len)
    }
  }
  let mut i: usize = 0usize
  while i < len {
    let di: usize = opos + i
    if di < out_buf.len() {
      out_buf[di] = src[i]
    }
    i = i + 1usize
  }
  opos_box[0] = opos + len
  return true
}

fn emit_err_str(errbuf: &mut [u8], msg: str) {
  let p: usize = b_push_str(errbuf, 0usize, msg)
  if p > 0usize && p <= errbuf.len() {
    let _ok: bool = write_all_fd(2i32, errbuf, p)
  }
}

fn emit_usage(errbuf: &mut [u8], pos: usize) -> usize {
  let mut p: usize = b_push_str(errbuf, pos, "usage: cksum [-o 1 | 2 | 3] [file ...]\n")
  p = b_push_str(errbuf, p, "       sum [file ...]\n")
  return p
}

fn emit_illegal_opt(errbuf: &mut [u8], ch: u8) {
  let mut p: usize = b_push_str(errbuf, 0usize, "cksum: illegal option -- ")
  if ch >= 32u8 && ch <= 126u8 {
    p = b_push(errbuf, p, ch)
  } else {
    p = b_push(errbuf, p, 63u8)
  }
  p = b_push(errbuf, p, 10u8)
  p = emit_usage(errbuf, p)
  if p > 0usize && p <= errbuf.len() {
    let _ok: bool = write_all_fd(2i32, errbuf, p)
  }
}

fn emit_unrec_opt(errbuf: &mut [u8], arg: &[u8], len: usize)
  requires len <= arg.len()
{
  let mut p: usize = b_push_str(errbuf, 0usize, "cksum: unrecognized option '")
  p = b_push_ascii_sanitized(errbuf, p, arg, len)
  p = b_push_str(errbuf, p, "'\n")
  p = emit_usage(errbuf, p)
  if p > 0usize && p <= errbuf.len() {
    let _ok: bool = write_all_fd(2i32, errbuf, p)
  }
}

fn emit_missing_arg(errbuf: &mut [u8], ch: u8) {
  let mut p: usize = b_push_str(errbuf, 0usize, "cksum: option requires an argument -- ")
  p = b_push(errbuf, p, ch)
  p = b_push(errbuf, p, 10u8)
  p = emit_usage(errbuf, p)
  if p > 0usize && p <= errbuf.len() {
    let _ok: bool = write_all_fd(2i32, errbuf, p)
  }
}

fn emit_bad_algo(errbuf: &mut [u8]) {
  let mut p: usize = b_push_str(errbuf, 0usize, "cksum: illegal argument to -o option\n")
  p = emit_usage(errbuf, p)
  if p > 0usize && p <= errbuf.len() {
    let _ok: bool = write_all_fd(2i32, errbuf, p)
  }
}

fn emit_path_err(errbuf: &mut [u8], arg: &[u8], len: usize, suffix: str)
  requires len <= arg.len()
{
  let mut p: usize = b_push_str(errbuf, 0usize, "cksum: ")
  p = b_push_ascii_sanitized(errbuf, p, arg, len)
  p = b_push_str(errbuf, p, suffix)
  if p > 0usize && p <= errbuf.len() {
    let _ok: bool = write_all_fd(2i32, errbuf, p)
  }
}

fn emit_help_stdout(buf: &mut [u8]) -> bool {
  let mut p: usize = 0usize
  p = b_push_str(buf, p, "usage: cksum [-o 1 | 2 | 3] [file ...]\n")
  p = b_push_str(buf, p, "Display file checksums and byte/block counts.\n\n")
  p = b_push_str(buf, p, "Options:\n")
  p = b_push_str(buf, p, "  -o 1          historic BSD 16-bit rotate-right sum (1024-byte blocks)\n")
  p = b_push_str(buf, p, "  -o 2          historic System V 32-bit folded sum (512-byte blocks)\n")
  p = b_push_str(buf, p, "  -o 3          IEEE 802.3 32-bit CRC without length bytes (byte count)\n")
  p = b_push_str(buf, p, "  --            end of options\n")
  p = b_push_str(buf, p, "  --help        display this help and exit\n")
  p = b_push_str(buf, p, "  -             read standard input\n")
  p = b_push_str(buf, p, "\nDefault algorithm is POSIX CRC-32 (0x04C11DB7) with length bytes appended.\n")
  if p > 0usize && p <= buf.len() {
    return write_all_fd(1i32, buf, p)
  }
  return false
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

fn parse_algo_byte(b: u8) -> i32 {
  if b == 49u8 {
    return ALGO_BSD1
  }
  if b == 50u8 {
    return ALGO_SYSV2
  }
  if b == 51u8 {
    return ALGO_IEEE3
  }
  return -1i32
}

fn open_readonly(path: &[u8], path_len: usize) -> i32
  requires path_len <= path.len()
{
  if path_len == 0usize || path_len >= MAX_ARG {
    return -1i32
  }
  region r {
    let mut k = alloc<u8>(4096usize) in r
    let mut i: usize = 0usize
    while i < path_len {
      let b: u8 = path[i]
      if b == 0u8 {
        return -1i32
      }
      if i < k.len() {
        k[i] = b
      }
      i = i + 1usize
    }
    if path_len < k.len() {
      k[path_len] = 0u8
    }
    return open_ro(&path[0usize..path_len])
  }
}

fn close_preopened(fds: &[i32], count: usize)
  requires count <= fds.len()
{
  let mut k: usize = 0usize
  while k < count {
    let fd: i32 = fds[k]
    if fd > 0i32 {
      let _cl: i32 = close_fd(fd)
    }
    k = k + 1usize
  }
}

// ---------- Checksum streaming kernels ----------

// POSIX CRC-32 (0x04C11DB7, MSB-first) via exact GF(2) bit-reversal isomorphism:
// reversing each byte and the 32-bit state transforms MSB-first 0x04C11DB7 into
// LSB-first 0xEDB88320, executed via safe hw_crc32_u64/u8 (ARM64 crc32x/crc32b
// with automatic portable software fallback in phase-codegen).
fn crc_posix_update(state: u32, buf: &[u8], n: usize) -> u32
  requires n <= buf.len()
{
  let mut c: u32 = state
  let mut i: usize = 0usize
  while i + 32usize <= n {
    let w0: u64 = rbit64(load_be64(buf, i))
    let w1: u64 = rbit64(load_be64(buf, i + 8usize))
    let w2: u64 = rbit64(load_be64(buf, i + 16usize))
    let w3: u64 = rbit64(load_be64(buf, i + 24usize))
    c = crc32_step_u64(c, w0)
    c = crc32_step_u64(c, w1)
    c = crc32_step_u64(c, w2)
    c = crc32_step_u64(c, w3)
    i = i + 32usize
  }
  while i + 8usize <= n {
    let w: u64 = rbit64(load_be64(buf, i))
    c = crc32_step_u64(c, w)
    i = i + 8usize
  }
  while i < n {
    let rb: u8 = ((rbit32(buf[i] as u32) >> 24u32) & 255u32) as u8
    c = crc32_step_u8(c, rb)
    i = i + 1usize
  }
  return c
}

fn crc_posix_finalize(state: u32, total: u64) -> u32 {
  let mut c: u32 = state
  let mut rem: u64 = total
  while rem > 0u64 {
    let lb: u32 = (rem & 255u64) as u32
    let rb: u8 = ((rbit32(lb) >> 24u32) & 255u32) as u8
    c = crc32_step_u8(c, rb)
    rem = rem >> 8u64
  }
  return rbit32(c) ^ 4294967295u32
}

// IEEE 802.3 reversed CRC-32 (0xEDB88320, init 0xFFFFFFFF, no length bytes).
fn crc_ieee_update(state: u32, buf: &[u8], n: usize) -> u32
  requires n <= buf.len()
{
  let mut c: u32 = state
  let mut i: usize = 0usize
  while i + 32usize <= n {
    let w0: u64 = load_le64(buf, i)
    let w1: u64 = load_le64(buf, i + 8usize)
    let w2: u64 = load_le64(buf, i + 16usize)
    let w3: u64 = load_le64(buf, i + 24usize)
    c = crc32_step_u64(c, w0)
    c = crc32_step_u64(c, w1)
    c = crc32_step_u64(c, w2)
    c = crc32_step_u64(c, w3)
    i = i + 32usize
  }
  while i + 8usize <= n {
    let w: u64 = load_le64(buf, i)
    c = crc32_step_u64(c, w)
    i = i + 8usize
  }
  while i < n {
    c = crc32_step_u8(c, buf[i])
    i = i + 1usize
  }
  return c
}

// Historic BSD 16-bit rotate-right checksum (-o 1).
fn sum_bsd1_update(state: u32, buf: &[u8], n: usize) -> u32
  requires n <= buf.len()
{
  let mut c: u32 = state
  let mut i: usize = 0usize
  while i < n {
    let rot: u32 = (c >> 1u32) | ((c & 1u32) << 15u32)
    c = (rot + (buf[i] as u32)) & 65535u32
    i = i + 1usize
  }
  return c
}

// Historic AT&T System V 32-bit byte sum (-o 2), accumulated in u64 (overflow-free).
fn sum_sysv2_update(state: u64, buf: &[u8], n: usize) -> u64
  requires n <= buf.len()
{
  let mut s0: u64 = state
  let mut s1: u64 = 0u64
  let mut s2: u64 = 0u64
  let mut s3: u64 = 0u64
  let mut i: usize = 0usize
  while i + 8usize <= n {
    let w: u64 = load_le64(buf, i)
    s0 = s0 + (w & 255u64) + ((w >> 32u64) & 255u64)
    s1 = s1 + ((w >> 8u64) & 255u64) + ((w >> 40u64) & 255u64)
    s2 = s2 + ((w >> 16u64) & 255u64) + ((w >> 48u64) & 255u64)
    s3 = s3 + ((w >> 24u64) & 255u64) + ((w >> 56u64) & 255u64)
    i = i + 8usize
  }
  let mut s: u64 = s0 + s1 + s2 + s3
  while i < n {
    s = s + (buf[i] as u64)
    i = i + 1usize
  }
  return s
}

fn sum_sysv2_finalize(sum64: u64) -> u32 {
  let s: u64 = sum64 & 4294967295u64
  let r: u64 = (s & 65535u64) + (s >> 16u64)
  let ck: u64 = (r & 65535u64) + (r >> 16u64)
  return ck as u32
}

fn blocks_for(total: u64, algo: i32) -> u64 {
  if algo == ALGO_BSD1 {
    if total == 0u64 {
      return 0u64
    }
    return ((total - 1u64) >> 10u64) + 1u64
  }
  if algo == ALGO_SYSV2 {
    if total == 0u64 {
      return 0u64
    }
    return ((total - 1u64) >> 9u64) + 1u64
  }
  return total
}

// Compute checksum for an open fd; stores [crc, count] in res_box.
// Returns 0 on success, -1 on read error.
fn checksum_fd(
  fd: i32,
  algo: i32,
  in_buf: &mut [u8],
  res_box: &mut [u64]
) -> i32
  requires in_buf.len() >= 1usize
  requires res_box.len() >= 2usize
{
  let mut total: u64 = 0u64
  let mut crc32_st: u32 = if algo == ALGO_IEEE3 { 4294967295u32 } else { 0u32 }
  let mut sum64_st: u64 = 0u64
  let cap: usize = in_buf.len()

  while true {
    let nr: i64 = read_fd_range(fd, &mut in_buf[0usize..cap], cap)
    if nr < 0i64 {
      return -1i32
    }
    if nr == 0i64 {
      break
    }
    let n: usize = nr as usize
    if n <= in_buf.len() {
      total = total + (n as u64)
      if algo == ALGO_POSIX {
        crc32_st = crc_posix_update(crc32_st, in_buf, n)
      } else if algo == ALGO_IEEE3 {
        crc32_st = crc_ieee_update(crc32_st, in_buf, n)
      } else if algo == ALGO_BSD1 {
        crc32_st = sum_bsd1_update(crc32_st, in_buf, n)
      } else {
        sum64_st = sum_sysv2_update(sum64_st, in_buf, n)
      }
    } else {
      return -1i32
    }
  }

  let final_crc: u32 = if algo == ALGO_POSIX {
    crc_posix_finalize(crc32_st, total)
  } else if algo == ALGO_IEEE3 {
    crc32_st ^ 4294967295u32
  } else if algo == ALGO_BSD1 {
    crc32_st
  } else {
    sum_sysv2_finalize(sum64_st)
  }

  res_box[0] = final_crc as u64
  res_box[1] = blocks_for(total, algo)
  return 0i32
}

fn format_and_queue_line(
  out_buf: &mut [u8],
  opos_box: &mut [usize],
  line_buf: &mut [u8],
  dig_tmp: &mut [u8],
  crc: u64,
  count: u64,
  name: &[u8],
  name_len: usize,
  has_name: bool
) -> bool
  requires opos_box.len() >= 1usize
  requires dig_tmp.len() >= 20usize
  requires name_len <= name.len()
{
  let mut p: usize = 0usize
  p = b_push_u64(line_buf, p, crc, dig_tmp)
  p = b_push(line_buf, p, 32u8)
  p = b_push_u64(line_buf, p, count, dig_tmp)
  if has_name {
    p = b_push(line_buf, p, 32u8)
    p = b_push_slice(line_buf, p, name, name_len)
  }
  p = b_push(line_buf, p, 10u8)
  if p <= line_buf.len() {
    return emit_out_bytes(out_buf, opos_box, line_buf, p)
  }
  return false
}

// ---------- Main CLI ----------

fn main() -> i32 {
  region r {
    let argc: i64 = cli_arg_count()
    let mut arg = alloc<u8>(4096usize) in r
    let mut errbuf = alloc<u8>(4608usize) in r
    let mut line_buf = alloc<u8>(4224usize) in r
    let mut dig_tmp = alloc<u8>(24usize) in r
    let mut res_box = alloc<u64>(2usize) in r
    let mut algo: i32 = ALGO_POSIX
    let mut saw_dd: bool = false

    let mut idx: i64 = 1i64
    let mut first_file: i64 = argc

    while idx < argc {
      let an: i64 = cli_arg_bytes(idx as usize, arg)
      if an < 0i64 || an >= 4096i64 {
        emit_err_str(errbuf, "cksum: argument too long\n")
        return 1i32
      }
      let len: usize = an as usize
      if len > arg.len() {
        emit_err_str(errbuf, "cksum: argument too long\n")
        return 1i32
      }
      if len <= 1usize || arg[0] != 45u8 {
        first_file = idx
        break
      }
      if len == 2usize && arg[1] == 45u8 {
        saw_dd = true
        first_file = idx + 1i64
        break
      }
      if arg[1] == 45u8 {
        if len <= arg.len() {
          if str_eq_slice(arg, len, "--help") {
            if !emit_help_stdout(errbuf) {
              return 1i32
            }
            return 0i32
          }
          emit_unrec_opt(errbuf, arg, len)
        } else {
          emit_err_str(errbuf, "cksum: argument too long\n")
        }
        return 1i32
      }

      // Short options: only -o 1 | 2 | 3 (attached or separate, last wins)
      let ch: u8 = arg[1]
      if ch != 111u8 {
        emit_illegal_opt(errbuf, ch)
        return 1i32
      }
      let mut parsed: i32 = -1i32
      if len > 2usize {
        if len == 3usize {
          parsed = parse_algo_byte(arg[2])
        } else {
          parsed = -1i32
        }
      } else {
        if idx + 1i64 >= argc {
          emit_missing_arg(errbuf, 111u8)
          return 1i32
        }
        idx = idx + 1i64
        let vn: i64 = cli_arg_bytes(idx as usize, arg)
        if vn == 1i64 {
          parsed = parse_algo_byte(arg[0])
        } else {
          parsed = -1i32
        }
      }
      if parsed < 0i32 {
        emit_bad_algo(errbuf)
        return 1i32
      }
      algo = parsed
      idx = idx + 1i64
    }

    let mut in_buf = alloc<u8>(65536usize) in r
    let mut out_buf = alloc<u8>(65536usize) in r
    let mut opos_box = alloc<usize>(1usize) in r
    opos_box[0] = 0usize

    // Implicit stdin when no file operands are given
    if first_file >= argc {
      let st: i32 = checksum_fd(0i32, algo, in_buf, res_box)
      if st != 0i32 {
        emit_err_str(errbuf, "cksum: stdin: read error\n")
        return 1i32
      }
      if !format_and_queue_line(
        out_buf,
        opos_box,
        line_buf,
        dig_tmp,
        res_box[0],
        res_box[1],
        arg,
        0usize,
        false
      ) {
        emit_err_str(errbuf, "cksum: write error\n")
        return 1i32
      }
      if !flush_out(out_buf, opos_box) {
        emit_err_str(errbuf, "cksum: write error\n")
        return 1i32
      }
      return 0i32
    }

    let num_files: usize = (argc - first_file) as usize

    // Pre-open all operands when num_files <= MAX_PREOPEN and buffer lines before
    // flushing stdout so missing files, unreadable files, and directories fail
    // closed with rc=1 and stdout=0 B.
    if num_files <= MAX_PREOPEN {
      let mut fds = alloc<i32>(64usize) in r
      let mut opened: usize = 0usize
      let mut fi: i64 = first_file
      while fi < argc {
        let an: i64 = cli_arg_bytes(fi as usize, arg)
        if an < 0i64 || an >= 4096i64 {
          if opened <= fds.len() {
            close_preopened(fds, opened)
          }
          emit_err_str(errbuf, "cksum: path too long\n")
          return 1i32
        }
        let plen: usize = an as usize
        if plen > arg.len() {
          if opened <= fds.len() {
            close_preopened(fds, opened)
          }
          emit_err_str(errbuf, "cksum: path too long\n")
          return 1i32
        }
        let is_stdin: bool = !saw_dd && plen == 1usize && arg[0] == 45u8
        let mut fd: i32 = 0i32
        if !is_stdin {
          if plen <= arg.len() {
            fd = open_readonly(arg, plen)
          } else {
            fd = -1i32
          }
        }
        if fd < 0i32 {
          if opened <= fds.len() {
            close_preopened(fds, opened)
          }
          if plen <= arg.len() {
            emit_path_err(errbuf, arg, plen, ": No such file or directory or unreadable\n")
          } else {
            emit_err_str(errbuf, "cksum: path too long\n")
          }
          return 1i32
        }
        if opened < fds.len() {
          fds[opened] = fd
          opened = opened + 1usize
        }
        fi = fi + 1i64
      }

      let mut k: usize = 0usize
      while k < opened {
        let mut fd: i32 = -1i32
        if k < fds.len() {
          fd = fds[k]
        }
        let ea: usize = (first_file as usize) + k
        let an2: i64 = cli_arg_bytes(ea, arg)
        if an2 < 0i64 || an2 >= 4096i64 {
          if opened <= fds.len() {
            close_preopened(fds, opened)
          }
          emit_err_str(errbuf, "cksum: path too long\n")
          return 1i32
        }
        let plen2: usize = an2 as usize
        if plen2 > arg.len() {
          if opened <= fds.len() {
            close_preopened(fds, opened)
          }
          emit_err_str(errbuf, "cksum: path too long\n")
          return 1i32
        }
        let st: i32 = checksum_fd(fd, algo, in_buf, res_box)
        if st != 0i32 {
          if opened <= fds.len() {
            close_preopened(fds, opened)
          }
          if fd == 0i32 {
            emit_err_str(errbuf, "cksum: stdin: read error\n")
          } else {
            if plen2 <= arg.len() {
              emit_path_err(errbuf, arg, plen2, ": Is a directory or read error\n")
            } else {
              emit_err_str(errbuf, "cksum: read error\n")
            }
          }
          return 1i32
        }
        if plen2 <= arg.len() {
          if !format_and_queue_line(
            out_buf,
            opos_box,
            line_buf,
            dig_tmp,
            res_box[0],
            res_box[1],
            arg,
            plen2,
            true
          ) {
            if opened <= fds.len() {
              close_preopened(fds, opened)
            }
            emit_err_str(errbuf, "cksum: write error\n")
            return 1i32
          }
        } else {
          if opened <= fds.len() {
            close_preopened(fds, opened)
          }
          emit_err_str(errbuf, "cksum: path too long\n")
          return 1i32
        }
        k = k + 1usize
      }

      if opened <= fds.len() {
        close_preopened(fds, opened)
      }
      if !flush_out(out_buf, opos_box) {
        emit_err_str(errbuf, "cksum: write error\n")
        return 1i32
      }
      return 0i32
    }

    // Streaming fallback for > MAX_PREOPEN operands
    let mut rc: i32 = 0i32
    let mut fi: i64 = first_file
    while fi < argc {
      let an: i64 = cli_arg_bytes(fi as usize, arg)
      if an < 0i64 || an >= 4096i64 {
        emit_err_str(errbuf, "cksum: path too long\n")
        return 1i32
      }
      let plen: usize = an as usize
      if plen <= arg.len() {
        let is_stdin: bool = !saw_dd && plen == 1usize && arg[0] == 45u8
        let mut fd: i32 = 0i32
        if !is_stdin {
          fd = open_readonly(arg, plen)
        }
        if fd < 0i32 {
          emit_path_err(errbuf, arg, plen, ": No such file or directory or unreadable\n")
          rc = 1i32
        } else {
          let st: i32 = checksum_fd(fd, algo, in_buf, res_box)
          if !is_stdin {
            let _cl: i32 = close_fd(fd)
          }
          if st != 0i32 {
            if is_stdin {
              emit_err_str(errbuf, "cksum: stdin: read error\n")
            } else {
              emit_path_err(errbuf, arg, plen, ": Is a directory or read error\n")
            }
            rc = 1i32
          } else {
            if !format_and_queue_line(
              out_buf,
              opos_box,
              line_buf,
              dig_tmp,
              res_box[0],
              res_box[1],
              arg,
              plen,
              true
            ) {
              emit_err_str(errbuf, "cksum: write error\n")
              return 1i32
            }
          }
        }
      } else {
        emit_err_str(errbuf, "cksum: path too long\n")
        return 1i32
      }
      fi = fi + 1i64
    }
    if rc != 0i32 {
      return rc
    }
    if !flush_out(out_buf, opos_box) {
      emit_err_str(errbuf, "cksum: write error\n")
      return 1i32
    }
    return 0i32
  }
}
