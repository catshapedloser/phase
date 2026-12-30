use std::fs::{open_ro, read_fd_range, close_fd}

// phase_od: Pure safe Phase streaming replacement for Apple BSD /usr/bin/od.
// Features:
//   - Default mode: -A o -t o2 (octal 2-byte shorts with 7-digit octal addresses)
//   - Address base: -A o | d | x | n (strict single-char validation)
//   - Output formats: -t with one or more concatenated specs:
//       a, c, d[1|2|4|8|C|S|I|L], o[1|2|4|8|C|S|I|L], u[1|2|4|8|C|S|I|L],
//       x[1|2|4|8|C|S|I|L], f[4|8|F|D|L]
//     (bare o/d/u/x default to 4 bytes; bare f defaults to 8 bytes)
//   - Legacy BSD flags: -a, -B, -b, -c, -D, -d, -e, -F, -f, -H, -h, -I, -i,
//     -L, -l, -O, -o, -s, -X, -x
//   - -j <skip>: decimal, 0-prefixed octal, or 0x-prefixed hex with optional
//     b (512), k (1024), m (1 MiB), g (1 GiB) suffix (case-insensitive)
//   - -N <count>: positive decimal byte limit
//   - -v: disable duplicate 16-byte block "*" suppression
//   - Multiple -t specs, bundled short flags, multiple files + "-" stdin, --, --help
//   - Exact pure-Phase IEEE-754 f32/f64 scientific formatter (%.6e / %.15e,
//     round-half-to-even via fixed base-10^9 bigint, zero snprintf extern)
//   - Precomputed 256-entry lookup tables for a, c, o1, d1, u1, x1 + fast 16B
//     duplicate detection + 64 KiB streaming I/O buffers (O(1) RSS)
//   - fail-closed (rc=1, stdout=0 B, NO_COLOR=1 plain-ASCII stderr)
//   - Zero unsafe, zero system()/popen(), zero unproven phasec verify contracts,
//     one minimal extern "C" POSIX I/O block (open/read/write/close),
//     links libSystem.B.dylib only.

// Zero extern "C", zero unsafe: uses safe Phase runtime I/O and mmap builtins.

// ---------- Constants ----------

const IO_CAP: usize = 65536usize
const LINE_CAP: usize = 4096usize
const MAX_ARG: usize = 4096usize
const MAX_SPECS: usize = 16usize
const MAX_PREOPEN: usize = 64usize
const MAX_U64: u64 = 18446744073709551615u64
const BASE_1E9: u64 = 1000000000u64
const POW5_13: u64 = 1220703125u64
const BIG_LIMBS: usize = 96usize

const ADDR_O: i32 = 0i32
const ADDR_D: i32 = 1i32
const ADDR_X: i32 = 2i32
const ADDR_N: i32 = 3i32

const SPEC_A: i32 = 1i32
const SPEC_C: i32 = 2i32
const SPEC_O: i32 = 3i32
const SPEC_D: i32 = 4i32
const SPEC_U: i32 = 5i32
const SPEC_X: i32 = 6i32
const SPEC_F: i32 = 7i32

// ---------- Low-level buffer, I/O & stderr helpers ----------

#inline
fn b_push(out: &mut [u8], pos: usize, ch: u8) -> usize {
  if pos < out.len() {
    out[pos] = ch
    return pos + 1usize
  }
  return pos
}

fn b_push_spaces(out: &mut [u8], pos: usize, count: usize) -> usize {
  let mut p: usize = pos
  let n: usize = out.len()
  let mut i: usize = 0usize
  while i < count && p < n {
    out[p] = 32u8
    p = p + 1usize
    i = i + 1usize
  }
  return p
}

fn b_push_str(out: &mut [u8], pos: usize, s: str) -> usize {
  let mut p: usize = pos
  let n: usize = s.len()
  let cap: usize = out.len()
  let mut i: usize = 0usize
  while i < n && p < cap {
    out[p] = str_byte(s, i)
    p = p + 1usize
    i = i + 1usize
  }
  return p
}

fn b_push_slice(out: &mut [u8], pos: usize, src: &[u8], off: usize, len: usize) -> usize
  requires off <= src.len()
  requires len <= src.len() - off
{
  let mut p: usize = pos
  let cap: usize = out.len()
  let mut i: usize = 0usize
  while i < len && p < cap {
    let si: usize = off + i
    if si < src.len() {
      out[p] = src[si]
      p = p + 1usize
    }
    i = i + 1usize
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
  let mut i: usize = 0usize
  while i < len {
    let di: usize = dst_off + i
    let si: usize = src_off + i
    if di < dst.len() && si < src.len() {
      dst[di] = src[si]
    }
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

fn flush_out(out_buf: &[u8], opos_box: &mut [usize]) -> bool
  requires opos_box.len() >= 1usize
{
  let opos: usize = opos_box[0]
  if opos == 0usize {
    return true
  }
  if opos > out_buf.len() {
    return false
  }
  let ok: bool = write_all_fd(1i32, out_buf, 0usize, opos)
  opos_box[0] = 0usize
  return ok
}

fn emit_slice(
  out_buf: &mut [u8],
  out_cap: usize,
  opos_box: &mut [usize],
  src: &[u8],
  len: usize
) -> bool
  requires out_cap >= 1usize
  requires out_cap <= out_buf.len()
  requires opos_box.len() >= 1usize
  requires len <= src.len()
{
  if len == 0usize {
    return true
  }
  let mut opos: usize = opos_box[0]
  if opos > out_cap {
    return false
  }
  let space: usize = out_cap - opos
  if len <= space {
    copy_range(out_buf, opos, src, 0usize, len)
    opos_box[0] = opos + len
    return true
  }
  if opos > 0usize {
    if !write_all_fd(1i32, out_buf, 0usize, opos) {
      return false
    }
    opos = 0usize
  }
  if len <= out_cap {
    copy_range(out_buf, 0usize, src, 0usize, len)
    opos_box[0] = len
    return true
  }
  opos_box[0] = 0usize
  return write_all_fd(1i32, src, 0usize, len)
}

fn emit_err_str(errbuf: &mut [u8], msg: str) {
  let p: usize = b_push_str(errbuf, 0usize, msg)
  if p > 0usize && p <= errbuf.len() {
    let _ok: bool = write_all_fd(2i32, errbuf, 0usize, p)
  }
}

fn emit_usage(errbuf: &mut [u8], fd: i32) {
  let mut p: usize = b_push_str(errbuf, 0usize, "usage: od [-aBbcDdeFfHhIiLlOosvXx] [-A base] [-j skip] [-N length] [-t type]\n")
  p = b_push_str(errbuf, p, "          [file ...]\n")
  if p > 0usize && p <= errbuf.len() {
    let _ok: bool = write_all_fd(fd, errbuf, 0usize, p)
  }
}

fn emit_illegal_opt(errbuf: &mut [u8], ch: u8) {
  let mut p: usize = b_push_str(errbuf, 0usize, "od: illegal option -- ")
  p = b_push(errbuf, p, ch)
  p = b_push(errbuf, p, 10u8)
  p = b_push_str(errbuf, p, "usage: od [-aBbcDdeFfHhIiLlOosvXx] [-A base] [-j skip] [-N length] [-t type]\n")
  p = b_push_str(errbuf, p, "          [file ...]\n")
  if p > 0usize && p <= errbuf.len() {
    let _ok: bool = write_all_fd(2i32, errbuf, 0usize, p)
  }
}

fn emit_opt_arg_err(errbuf: &mut [u8], arg: &[u8], len: usize, suffix: str)
  requires len <= arg.len()
{
  let mut p: usize = b_push_str(errbuf, 0usize, "od: ")
  p = b_push_slice(errbuf, p, arg, 0usize, len)
  p = b_push_str(errbuf, p, suffix)
  if p > 0usize && p <= errbuf.len() {
    let _ok: bool = write_all_fd(2i32, errbuf, 0usize, p)
  }
}

fn open_readonly(arg: &[u8], len: usize) -> i64
  requires len <= arg.len()
{
  if len == 0usize || len >= 4096usize {
    return -1i64
  }
  let mut i: usize = 0usize
  while i < len {
    if arg[i] == 0u8 {
      return -1i64
    }
    i = i + 1usize
  }
  return open_ro(&arg[0usize..len]) as i64
}

fn read_src(handle: i64, _foff: i64, dst: &mut [u8], max_len: usize) -> i64
  requires max_len <= dst.len()
{
  if handle == -2i64 {
    return read_stdin_bytes(&mut dst[0usize..max_len])
  }
  return read_fd_range(handle as i32, dst, max_len)
}

fn close_preopened(fds: &[i64], count: usize)
  requires count <= fds.len()
{
  let mut i: usize = 0usize
  while i < count {
    if i < fds.len() {
      let fd: i64 = fds[i]
      if fd >= 0i64 {
        let _cl: i32 = close_fd(fd as i32)
      }
    }
    i = i + 1usize
  }
}

// ---------- Fast byte-format helpers & 256-entry lookup tables ----------

#inline
fn hex_digit(v: u8) -> u8 {
  let d: u8 = v & 15u8
  if d < 10u8 {
    return 48u8 + d
  }
  return 87u8 + d
}

fn put_4(tbl: &mut [u8], idx: usize, b0: u8, b1: u8, b2: u8, b3: u8)
  requires tbl.len() >= 1024usize
  requires idx < 256usize
{
  let base: usize = idx * 4usize
  if base + 3usize < tbl.len() {
    tbl[base] = b0
    tbl[base + 1usize] = b1
    tbl[base + 2usize] = b2
    tbl[base + 3usize] = b3
  }
}

fn put_name3(tbl: &mut [u8], idx: usize, s: str)
  requires tbl.len() >= 1024usize
  requires idx < 256usize
{
  let c0: u8 = if s.len() > 0usize { str_byte(s, 0usize) } else { 32u8 }
  let c1: u8 = if s.len() > 1usize { str_byte(s, 1usize) } else { 32u8 }
  let c2: u8 = if s.len() > 2usize { str_byte(s, 2usize) } else { 32u8 }
  put_4(tbl, idx, 32u8, c0, c1, c2)
}

fn init_tables(
  t_a: &mut [u8],
  t_c: &mut [u8],
  t_o1: &mut [u8],
  t_d1: &mut [u8],
  t_u1: &mut [u8],
  t_x1: &mut [u8]
)
  requires t_a.len() >= 1024usize
  requires t_c.len() >= 1024usize
  requires t_o1.len() >= 1024usize
  requires t_d1.len() >= 1024usize
  requires t_u1.len() >= 1024usize
  requires t_x1.len() >= 1024usize
{
  let mut v: usize = 0usize
  while v < 256usize {
    let b: u8 = v as u8
    // o1: " %03o"
    let od0: u8 = 48u8 + ((b >> 6u8) & 7u8)
    let od1: u8 = 48u8 + ((b >> 3u8) & 7u8)
    let od2: u8 = 48u8 + (b & 7u8)
    put_4(t_o1, v, 32u8, od0, od1, od2)

    // x1: "  %02x"
    put_4(t_x1, v, 32u8, 32u8, hex_digit(b >> 4u8), hex_digit(b & 15u8))

    // u1: "%4u"
    let h: usize = v / 100usize
    let t: usize = (v / 10usize) % 10usize
    let o: usize = v % 10usize
    let u1_b1: u8 = if v >= 100usize { 48u8 + (h as u8) } else { 32u8 }
    let u1_b2: u8 = if v >= 10usize { 48u8 + (t as u8) } else { 32u8 }
    let u1_b3: u8 = 48u8 + (o as u8)
    put_4(t_u1, v, 32u8, u1_b1, u1_b2, u1_b3)

    // d1: "%4d" (signed byte)
    if v < 128usize {
      put_4(t_d1, v, 32u8, u1_b1, u1_b2, u1_b3)
    } else {
      let mag: usize = 256usize - v
      if mag >= 100usize {
        let mh: usize = mag / 100usize
        let mt: usize = (mag / 10usize) % 10usize
        let mo: usize = mag % 10usize
        put_4(t_d1, v, 45u8, 48u8 + (mh as u8), 48u8 + (mt as u8), 48u8 + (mo as u8))
      } else if mag >= 10usize {
        let mt: usize = mag / 10usize
        let mo: usize = mag % 10usize
        put_4(t_d1, v, 32u8, 45u8, 48u8 + (mt as u8), 48u8 + (mo as u8))
      } else {
        put_4(t_d1, v, 32u8, 32u8, 45u8, 48u8 + (mag as u8))
      }
    }

    // a: named ASCII characters (Apple /usr/bin/od LC_ALL=C)
    if v >= 33usize && v <= 126usize {
      put_4(t_a, v, 32u8, 32u8, 32u8, b)
    } else if v >= 128usize {
      put_4(t_a, v, 32u8, 32u8, hex_digit(b >> 4u8), hex_digit(b & 15u8))
    } else {
      put_4(t_a, v, 32u8, 32u8, 32u8, b)
    }

    // c: C escapes / printable / 3-digit octal
    if v == 0usize {
      put_4(t_c, v, 32u8, 32u8, 92u8, 48u8)
    } else if v == 7usize {
      put_4(t_c, v, 32u8, 32u8, 92u8, 97u8)
    } else if v == 8usize {
      put_4(t_c, v, 32u8, 32u8, 92u8, 98u8)
    } else if v == 9usize {
      put_4(t_c, v, 32u8, 32u8, 92u8, 116u8)
    } else if v == 10usize {
      put_4(t_c, v, 32u8, 32u8, 92u8, 110u8)
    } else if v == 11usize {
      put_4(t_c, v, 32u8, 32u8, 92u8, 118u8)
    } else if v == 12usize {
      put_4(t_c, v, 32u8, 32u8, 92u8, 102u8)
    } else if v == 13usize {
      put_4(t_c, v, 32u8, 32u8, 92u8, 114u8)
    } else if v >= 32usize && v <= 126usize {
      put_4(t_c, v, 32u8, 32u8, 32u8, b)
    } else {
      put_4(t_c, v, 32u8, od0, od1, od2)
    }

    v = v + 1usize
  }

  // Control names and sp/del for -t a
  put_name3(t_a, 0usize, "nul")
  put_name3(t_a, 1usize, "soh")
  put_name3(t_a, 2usize, "stx")
  put_name3(t_a, 3usize, "etx")
  put_name3(t_a, 4usize, "eot")
  put_name3(t_a, 5usize, "enq")
  put_name3(t_a, 6usize, "ack")
  put_name3(t_a, 7usize, "bel")
  put_name3(t_a, 8usize, " bs")
  put_name3(t_a, 9usize, " ht")
  put_name3(t_a, 10usize, " nl")
  put_name3(t_a, 11usize, " vt")
  put_name3(t_a, 12usize, " ff")
  put_name3(t_a, 13usize, " cr")
  put_name3(t_a, 14usize, " so")
  put_name3(t_a, 15usize, " si")
  put_name3(t_a, 16usize, "dle")
  put_name3(t_a, 17usize, "dc1")
  put_name3(t_a, 18usize, "dc2")
  put_name3(t_a, 19usize, "dc3")
  put_name3(t_a, 20usize, "dc4")
  put_name3(t_a, 21usize, "nak")
  put_name3(t_a, 22usize, "syn")
  put_name3(t_a, 23usize, "etb")
  put_name3(t_a, 24usize, "can")
  put_name3(t_a, 25usize, " em")
  put_name3(t_a, 26usize, "sub")
  put_name3(t_a, 27usize, "esc")
  put_name3(t_a, 28usize, " fs")
  put_name3(t_a, 29usize, " gs")
  put_name3(t_a, 30usize, " rs")
  put_name3(t_a, 31usize, " us")
  put_name3(t_a, 32usize, " sp")
  put_name3(t_a, 127usize, "del")
}

// ---------- Exact pure-Phase integer formatting helpers ----------

fn fmt_u64_base(tmp: &mut [u8], val: u64, base: u64) -> usize
  requires tmp.len() >= 32usize
  requires base >= 2u64
  requires base <= 16u64
{
  if val == 0u64 {
    tmp[0] = 48u8
    return 1usize
  }
  let mut v: u64 = val
  let mut n: usize = 0usize
  while v > 0u64 && n < 32usize {
    let rem: u64 = v % base
    tmp[n] = hex_digit(rem as u8)
    v = v / base
    n = n + 1usize
  }
  // Reverse in place
  let mut lo: usize = 0usize
  let mut hi: usize = n
  while lo < hi {
    let hi1: usize = hi - 1usize
    if lo < hi1 && lo < tmp.len() && hi1 < tmp.len() {
      let sw: u8 = tmp[lo]
      tmp[lo] = tmp[hi1]
      tmp[hi1] = sw
    }
    lo = lo + 1usize
    hi = hi - 1usize
  }
  return n
}

fn push_padded_rev(out: &mut [u8], pos: usize, tmp: &[u8], n: usize, width: usize, pad_ch: u8) -> usize
  requires n <= tmp.len()
{
  let mut p: usize = pos
  if n < width {
    let pad: usize = width - n
    let mut k: usize = 0usize
    while k < pad {
      p = b_push(out, p, pad_ch)
      k = k + 1usize
    }
  }
  return b_push_slice(out, p, tmp, 0usize, n)
}

fn fmt_addr(out: &mut [u8], pos: usize, addr: u64, addr_base: i32, tmp: &mut [u8]) -> usize
  requires out.len() >= 8usize
  requires tmp.len() >= 32usize
{
  if addr_base == ADDR_N {
    return b_push_spaces(out, pos, 7usize)
  }
  if addr_base == ADDR_O && addr < 2097152u64 && pos < out.len() - 6usize {
    out[pos] = 48u8 + (((addr >> 18u64) & 7u64) as u8)
    out[pos + 1usize] = 48u8 + (((addr >> 15u64) & 7u64) as u8)
    out[pos + 2usize] = 48u8 + (((addr >> 12u64) & 7u64) as u8)
    out[pos + 3usize] = 48u8 + (((addr >> 9u64) & 7u64) as u8)
    out[pos + 4usize] = 48u8 + (((addr >> 6u64) & 7u64) as u8)
    out[pos + 5usize] = 48u8 + (((addr >> 3u64) & 7u64) as u8)
    out[pos + 6usize] = 48u8 + ((addr & 7u64) as u8)
    return pos + 7usize
  }
  if addr_base == ADDR_X && addr < 268435456u64 && pos < out.len() - 6usize {
    out[pos] = hex_digit(((addr >> 24u64) & 15u64) as u8)
    out[pos + 1usize] = hex_digit(((addr >> 20u64) & 15u64) as u8)
    out[pos + 2usize] = hex_digit(((addr >> 16u64) & 15u64) as u8)
    out[pos + 3usize] = hex_digit(((addr >> 12u64) & 15u64) as u8)
    out[pos + 4usize] = hex_digit(((addr >> 8u64) & 15u64) as u8)
    out[pos + 5usize] = hex_digit(((addr >> 4u64) & 15u64) as u8)
    out[pos + 6usize] = hex_digit((addr & 15u64) as u8)
    return pos + 7usize
  }
  let mut base: u64 = 10u64
  if addr_base == ADDR_O {
    base = 8u64
  } else if addr_base == ADDR_X {
    base = 16u64
  }
  let n: usize = fmt_u64_base(tmp, addr, base)
  if n <= tmp.len() {
    return push_padded_rev(out, pos, tmp, n, 7usize, 48u8)
  }
  return pos
}

fn fmt_o2_fast(out: &mut [u8], pos: usize, v: u64) -> usize
  requires out.len() >= 8usize
{
  if pos < out.len() - 7usize {
    out[pos] = 32u8
    out[pos + 1usize] = 32u8
    out[pos + 2usize] = 48u8 + (((v >> 15u64) & 7u64) as u8)
    out[pos + 3usize] = 48u8 + (((v >> 12u64) & 7u64) as u8)
    out[pos + 4usize] = 48u8 + (((v >> 9u64) & 7u64) as u8)
    out[pos + 5usize] = 48u8 + (((v >> 6u64) & 7u64) as u8)
    out[pos + 6usize] = 48u8 + (((v >> 3u64) & 7u64) as u8)
    out[pos + 7usize] = 48u8 + ((v & 7u64) as u8)
    return pos + 8usize
  }
  return pos
}

fn fmt_x2_fast(out: &mut [u8], pos: usize, v: u64) -> usize
  requires out.len() >= 8usize
{
  if pos < out.len() - 7usize {
    out[pos] = 32u8
    out[pos + 1usize] = 32u8
    out[pos + 2usize] = 32u8
    out[pos + 3usize] = 32u8
    out[pos + 4usize] = hex_digit(((v >> 12u64) & 15u64) as u8)
    out[pos + 5usize] = hex_digit(((v >> 8u64) & 15u64) as u8)
    out[pos + 6usize] = hex_digit(((v >> 4u64) & 15u64) as u8)
    out[pos + 7usize] = hex_digit((v & 15u64) as u8)
    return pos + 8usize
  }
  return pos
}

fn fmt_o4_fast(out: &mut [u8], pos: usize, v: u64) -> usize
  requires out.len() >= 16usize
{
  if pos < out.len() - 15usize {
    out[pos] = 32u8
    out[pos + 1usize] = 32u8
    out[pos + 2usize] = 32u8
    out[pos + 3usize] = 32u8
    out[pos + 4usize] = 32u8
    out[pos + 5usize] = 48u8 + (((v >> 30u64) & 7u64) as u8)
    out[pos + 6usize] = 48u8 + (((v >> 27u64) & 7u64) as u8)
    out[pos + 7usize] = 48u8 + (((v >> 24u64) & 7u64) as u8)
    out[pos + 8usize] = 48u8 + (((v >> 21u64) & 7u64) as u8)
    out[pos + 9usize] = 48u8 + (((v >> 18u64) & 7u64) as u8)
    out[pos + 10usize] = 48u8 + (((v >> 15u64) & 7u64) as u8)
    out[pos + 11usize] = 48u8 + (((v >> 12u64) & 7u64) as u8)
    out[pos + 12usize] = 48u8 + (((v >> 9u64) & 7u64) as u8)
    out[pos + 13usize] = 48u8 + (((v >> 6u64) & 7u64) as u8)
    out[pos + 14usize] = 48u8 + (((v >> 3u64) & 7u64) as u8)
    out[pos + 15usize] = 48u8 + ((v & 7u64) as u8)
    return pos + 16usize
  }
  return pos
}

fn fmt_x4_fast(out: &mut [u8], pos: usize, v: u64) -> usize
  requires out.len() >= 16usize
{
  if pos < out.len() - 15usize {
    out[pos] = 32u8
    out[pos + 1usize] = 32u8
    out[pos + 2usize] = 32u8
    out[pos + 3usize] = 32u8
    out[pos + 4usize] = 32u8
    out[pos + 5usize] = 32u8
    out[pos + 6usize] = 32u8
    out[pos + 7usize] = 32u8
    out[pos + 8usize] = hex_digit(((v >> 28u64) & 15u64) as u8)
    out[pos + 9usize] = hex_digit(((v >> 24u64) & 15u64) as u8)
    out[pos + 10usize] = hex_digit(((v >> 20u64) & 15u64) as u8)
    out[pos + 11usize] = hex_digit(((v >> 16u64) & 15u64) as u8)
    out[pos + 12usize] = hex_digit(((v >> 12u64) & 15u64) as u8)
    out[pos + 13usize] = hex_digit(((v >> 8u64) & 15u64) as u8)
    out[pos + 14usize] = hex_digit(((v >> 4u64) & 15u64) as u8)
    out[pos + 15usize] = hex_digit((v & 15u64) as u8)
    return pos + 16usize
  }
  return pos
}

fn fmt_u64_zpad(out: &mut [u8], pos: usize, val: u64, base: u64, digs: usize, lead: usize, tmp: &mut [u8]) -> usize
  requires tmp.len() >= 32usize
  requires base >= 2u64
  requires base <= 16u64
{
  let p: usize = b_push_spaces(out, pos, lead)
  let n: usize = fmt_u64_base(tmp, val, base)
  if n <= tmp.len() {
    return push_padded_rev(out, p, tmp, n, digs, 48u8)
  }
  return p
}

fn fmt_u64_right(out: &mut [u8], pos: usize, val: u64, width: usize, tmp: &mut [u8]) -> usize
  requires tmp.len() >= 32usize
{
  let n: usize = fmt_u64_base(tmp, val, 10u64)
  if n <= tmp.len() {
    return push_padded_rev(out, pos, tmp, n, width, 32u8)
  }
  return pos
}

fn fmt_i64_right(out: &mut [u8], pos: usize, val: i64, width: usize, tmp: &mut [u8]) -> usize
  requires tmp.len() >= 32usize
{
  if val >= 0i64 {
    let n: usize = fmt_u64_base(tmp, val as u64, 10u64)
    if n <= tmp.len() {
      return push_padded_rev(out, pos, tmp, n, width, 32u8)
    }
    return pos
  }
  let mag: u64 = (0u64) - (val as u64)
  let n: usize = fmt_u64_base(tmp, mag, 10u64)
  let need: usize = n + 1usize
  let mut p: usize = pos
  if need < width {
    p = b_push_spaces(out, p, width - need)
  }
  p = b_push(out, p, 45u8)
  if n <= tmp.len() {
    return b_push_slice(out, p, tmp, 0usize, n)
  }
  return p
}

// ---------- Exact pure-Phase IEEE-754 f32 / f64 scientific formatter ----------
// Exact base-10^9 bigint conversion with IEEE-754 round-half-to-even.
// Matches C printf("%.6e") for f32 and printf("%.15e") for f64 bit-for-bit.

fn big_mul_add(limbs: &mut [u32], len_box: &mut [usize], mul: u64, add_init: u64)
  requires limbs.len() >= BIG_LIMBS
  requires len_box.len() >= 1usize
{
  let cur: usize = len_box[0]
  let mut carry: u64 = add_init
  let mut i: usize = 0usize
  while i < cur {
    if i < limbs.len() {
      let prod: u64 = (limbs[i] as u64) * mul + carry
      limbs[i] = (prod % BASE_1E9) as u32
      carry = prod / BASE_1E9
    }
    i = i + 1usize
  }
  let mut n: usize = cur
  while carry > 0u64 && n < BIG_LIMBS {
    if n < limbs.len() {
      limbs[n] = (carry % BASE_1E9) as u32
      carry = carry / BASE_1E9
      n = n + 1usize
    } else {
      break
    }
  }
  len_box[0] = n
}

fn big_init_u64(limbs: &mut [u32], len_box: &mut [usize], val: u64)
  requires limbs.len() >= BIG_LIMBS
  requires len_box.len() >= 1usize
{
  let mut v: u64 = val
  let mut n: usize = 0usize
  while v > 0u64 && n < BIG_LIMBS {
    if n < limbs.len() {
      limbs[n] = (v % BASE_1E9) as u32
      v = v / BASE_1E9
      n = n + 1usize
    } else {
      break
    }
  }
  len_box[0] = n
}

fn fmt_ieee_sci(
  out: &mut [u8],
  pos: usize,
  neg: bool,
  mant: u64,
  exp2: i64,
  frac_digits: usize,
  width: usize,
  limbs: &mut [u32],
  len_box: &mut [usize],
  digs: &mut [u8],
  tmp: &mut [u8]
) -> usize
  requires limbs.len() >= BIG_LIMBS
  requires len_box.len() >= 1usize
  requires digs.len() >= 32usize
  requires tmp.len() >= 32usize
  requires frac_digits <= 18usize
{
  // Build exact decimal digits of mant * 2^exp2 (when exp2 >= 0)
  // or mant * 5^(-exp2) (when exp2 < 0, final value = that * 10^exp2).
  let mut exp10_shift: i64 = 0i64
  big_init_u64(limbs, len_box, mant)
  if exp2 >= 0i64 {
    let mut rem: i64 = exp2
    while rem >= 29i64 {
      big_mul_add(limbs, len_box, 536870912u64, 0u64)
      rem = rem - 29i64
    }
    if rem > 0i64 {
      let sh: u64 = 1u64 << (rem as u64)
      big_mul_add(limbs, len_box, sh, 0u64)
    }
  } else {
    let mut rem: i64 = 0i64 - exp2
    exp10_shift = exp2
    while rem >= 13i64 {
      big_mul_add(limbs, len_box, POW5_13, 0u64)
      rem = rem - 13i64
    }
    if rem > 0i64 {
      let mut p5: u64 = 1u64
      let mut k: i64 = 0i64
      while k < rem {
        p5 = p5 * 5u64
        k = k + 1i64
      }
      big_mul_add(limbs, len_box, p5, 0u64)
    }
  }

  let nlimbs: usize = len_box[0]
  if nlimbs == 0usize || nlimbs > BIG_LIMBS {
    return pos
  }
  // Extract total decimal digits count and top (sig_need + 1) digits from MSB limb down.
  let top_idx: usize = nlimbs - 1usize
  let top_val: u32 = limbs[top_idx]
  let mut top_pow: u32 = 1u32
  let mut top_digits: usize = 1usize
  let mut tv: u32 = top_val
  while tv >= 10u32 {
    tv = tv / 10u32
    top_pow = top_pow * 10u32
    top_digits = top_digits + 1usize
  }
  let total_digits: usize = top_digits + (nlimbs - 1usize) * 9usize
  let mut sci_exp: i64 = exp10_shift + (total_digits as i64) - 1i64

  let sig_need: usize = frac_digits + 1usize
  let mut dcount: usize = 0usize
  let mut next_digit: u8 = 0u8
  let mut tail_nonzero: bool = false

  // Walk limbs from top down, reading digits into digs[0..sig_need], capturing next_digit and tail_nonzero.
  let mut li: usize = nlimbs
  while li > 0usize {
    let idx: usize = li - 1usize
    let lv: u32 = limbs[idx]
    if dcount <= sig_need {
      let mut dpow: u32 = if idx == top_idx { top_pow } else { 100000000u32 }
      let mut rem_v: u32 = lv
      while dpow > 0u32 {
        let dg: u8 = (rem_v / dpow) as u8
        rem_v = rem_v % dpow
        dpow = dpow / 10u32
        if dcount < sig_need {
          if dcount < digs.len() {
            digs[dcount] = dg
          }
          dcount = dcount + 1usize
        } else if dcount == sig_need {
          next_digit = dg
          dcount = dcount + 1usize
        } else if dg != 0u8 {
          tail_nonzero = true
        }
      }
    } else if lv != 0u32 {
      tail_nonzero = true
    }
    li = li - 1usize
  }
  while dcount < sig_need {
    if dcount < digs.len() {
      digs[dcount] = 0u8
    }
    dcount = dcount + 1usize
  }

  // Round-half-to-even
  let last_idx: usize = sig_need - 1usize
  let last_d: u8 = if last_idx < digs.len() { digs[last_idx] } else { 0u8 }
  let round_up: bool = next_digit > 5u8 || (next_digit == 5u8 && (tail_nonzero || (last_d & 1u8) != 0u8))
  if round_up {
    let mut carry: u8 = 1u8
    let mut ri: usize = sig_need
    while ri > 0usize && carry > 0u8 {
      let ridx: usize = ri - 1usize
      if ridx < digs.len() {
        let nd: u8 = digs[ridx] + 1u8
        if nd == 10u8 {
          digs[ridx] = 0u8
        } else {
          digs[ridx] = nd
          carry = 0u8
        }
      }
      ri = ri - 1usize
    }
    if carry > 0u8 {
      digs[0] = 1u8
      let mut zi: usize = 1usize
      while zi < sig_need {
        if zi < digs.len() {
          digs[zi] = 0u8
        }
        zi = zi + 1usize
      }
      sci_exp = sci_exp + 1i64
    }
  }

  // Format into tmp: [-]<d>.<frac>e<+|-><dd[d]>
  let mut tlen: usize = 0usize
  if neg {
    tlen = b_push(tmp, tlen, 45u8)
  }
  tlen = b_push(tmp, tlen, 48u8 + digs[0])
  if frac_digits > 0usize {
    tlen = b_push(tmp, tlen, 46u8)
    let mut fi: usize = 1usize
    while fi < sig_need {
      if fi < digs.len() {
        tlen = b_push(tmp, tlen, 48u8 + digs[fi])
      }
      fi = fi + 1usize
    }
  }
  tlen = b_push(tmp, tlen, 101u8)
  let mut ea: i64 = sci_exp
  if ea < 0i64 {
    tlen = b_push(tmp, tlen, 45u8)
    ea = 0i64 - ea
  } else {
    tlen = b_push(tmp, tlen, 43u8)
  }
  if ea >= 100i64 {
    let e2: u8 = 48u8 + ((ea / 100i64) as u8)
    let e1: u8 = 48u8 + (((ea / 10i64) % 10i64) as u8)
    let e0: u8 = 48u8 + ((ea % 10i64) as u8)
    tlen = b_push(tmp, tlen, e2)
    tlen = b_push(tmp, tlen, e1)
    tlen = b_push(tmp, tlen, e0)
  } else {
    let e1: u8 = 48u8 + ((ea / 10i64) as u8)
    let e0: u8 = 48u8 + ((ea % 10i64) as u8)
    tlen = b_push(tmp, tlen, e1)
    tlen = b_push(tmp, tlen, e0)
  }

  if tlen <= tmp.len() {
    return push_padded_rev(out, pos, tmp, tlen, width, 32u8)
  }
  return pos
}

fn fmt_f32_cell(
  out: &mut [u8],
  pos: usize,
  bits: u32,
  limbs: &mut [u32],
  len_box: &mut [usize],
  digs: &mut [u8],
  tmp: &mut [u8]
) -> usize
  requires limbs.len() >= BIG_LIMBS
  requires len_box.len() >= 1usize
  requires digs.len() >= 32usize
  requires tmp.len() >= 32usize
{
  let neg: bool = (bits >> 31u32) != 0u32
  let exp_raw: u32 = (bits >> 23u32) & 255u32
  let frac: u32 = bits & 8388607u32
  if exp_raw == 255u32 {
    if frac != 0u32 {
      return b_push_str(out, pos, "             nan")
    }
    if neg {
      return b_push_str(out, pos, "            -inf")
    }
    return b_push_str(out, pos, "             inf")
  }
  if exp_raw == 0u32 && frac == 0u32 {
    if neg {
      return b_push_str(out, pos, "   -0.000000e+00")
    }
    return b_push_str(out, pos, "    0.000000e+00")
  }
  let mant: u64 = if exp_raw == 0u32 { frac as u64 } else { (8388608u32 | frac) as u64 }
  let exp2: i64 = if exp_raw == 0u32 { -149i64 } else { (exp_raw as i64) - 150i64 }
  return fmt_ieee_sci(out, pos, neg, mant, exp2, 6usize, 16usize, limbs, len_box, digs, tmp)
}

fn fmt_f64_cell(
  out: &mut [u8],
  pos: usize,
  bits: u64,
  limbs: &mut [u32],
  len_box: &mut [usize],
  digs: &mut [u8],
  tmp: &mut [u8]
) -> usize
  requires limbs.len() >= BIG_LIMBS
  requires len_box.len() >= 1usize
  requires digs.len() >= 32usize
  requires tmp.len() >= 32usize
{
  let neg: bool = (bits >> 63u64) != 0u64
  let exp_raw: u64 = (bits >> 52u64) & 2047u64
  let frac: u64 = bits & 4503599627370495u64
  if exp_raw == 2047u64 {
    if frac != 0u64 {
      return b_push_str(out, pos, "                      nan")
    }
    if neg {
      return b_push_str(out, pos, "                     -inf")
    }
    return b_push_str(out, pos, "                      inf")
  }
  if exp_raw == 0u64 && frac == 0u64 {
    if neg {
      return b_push_str(out, pos, "   -0.000000000000000e+00")
    }
    return b_push_str(out, pos, "    0.000000000000000e+00")
  }
  let mant: u64 = if exp_raw == 0u64 { frac } else { 4503599627370496u64 | frac }
  let exp2: i64 = if exp_raw == 0u64 { -1074i64 } else { (exp_raw as i64) - 1075i64 }
  return fmt_ieee_sci(out, pos, neg, mant, exp2, 15usize, 25usize, limbs, len_box, digs, tmp)
}

// ---------- Little-endian read helpers (zero-padded past n) ----------

#inline
fn byte_or_zero(blk: &[u8], idx: usize, n: usize) -> u8 {
  if idx < n && idx < blk.len() {
    return blk[idx]
  }
  return 0u8
}

#inline
fn read_le16(blk: &[u8], off: usize, n: usize) -> u64 {
  let b0: u64 = byte_or_zero(blk, off, n) as u64
  let b1: u64 = byte_or_zero(blk, off + 1usize, n) as u64
  return b0 | (b1 << 8u64)
}

#inline
fn read_le32(blk: &[u8], off: usize, n: usize) -> u64 {
  let b0: u64 = byte_or_zero(blk, off, n) as u64
  let b1: u64 = byte_or_zero(blk, off + 1usize, n) as u64
  let b2: u64 = byte_or_zero(blk, off + 2usize, n) as u64
  let b3: u64 = byte_or_zero(blk, off + 3usize, n) as u64
  return b0 | (b1 << 8u64) | (b2 << 16u64) | (b3 << 24u64)
}

#inline
fn read_le64(blk: &[u8], off: usize, n: usize) -> u64 {
  let lo: u64 = read_le32(blk, off, n)
  let hi: u64 = read_le32(blk, off + 4usize, n)
  return lo | (hi << 32u64)
}

#inline
fn eq16(a: &[u8], a_off: usize, b: &[u8]) -> bool
  requires a_off <= a.len()
  requires 16usize <= a.len() - a_off
  requires b.len() >= 16usize
{
  let mut i: usize = 0usize
  while i < 16usize {
    let ai: usize = a_off + i
    if ai < a.len() && i < b.len() {
      if a[ai] != b[i] {
        return false
      }
    }
    i = i + 1usize
  }
  return true
}

// ---------- Strict RFC 3629 UTF-8 decoder & display width for -c ----------

// Returns 0 if invalid/overlong/surrogate/truncated, else (ulen << 32) | cp.
fn decode_utf8_at(src: &[u8], idx: usize, avail_end: usize) -> u64
  requires avail_end <= src.len()
{
  if idx >= avail_end {
    return 0u64
  }
  let b0: u32 = src[idx] as u32
  if b0 >= 194u32 && b0 <= 223u32 {
    if idx + 2usize > avail_end {
      return 0u64
    }
    let b1: u32 = src[idx + 1usize] as u32
    if (b1 & 192u32) != 128u32 {
      return 0u64
    }
    let cp: u32 = ((b0 & 31u32) << 6u32) | (b1 & 63u32)
    if cp < 128u32 {
      return 0u64
    }
    return (2u64 << 32u64) | (cp as u64)
  }
  if b0 >= 224u32 && b0 <= 239u32 {
    if idx + 3usize > avail_end {
      return 0u64
    }
    let b1: u32 = src[idx + 1usize] as u32
    let b2: u32 = src[idx + 2usize] as u32
    if (b1 & 192u32) != 128u32 || (b2 & 192u32) != 128u32 {
      return 0u64
    }
    let cp: u32 = ((b0 & 15u32) << 12u32) | ((b1 & 63u32) << 6u32) | (b2 & 63u32)
    if cp < 2048u32 || (cp >= 55296u32 && cp <= 57343u32) {
      return 0u64
    }
    return (3u64 << 32u64) | (cp as u64)
  }
  if b0 >= 240u32 && b0 <= 244u32 {
    if idx + 4usize > avail_end {
      return 0u64
    }
    let b1: u32 = src[idx + 1usize] as u32
    let b2: u32 = src[idx + 2usize] as u32
    let b3: u32 = src[idx + 3usize] as u32
    if (b1 & 192u32) != 128u32 || (b2 & 192u32) != 128u32 || (b3 & 192u32) != 128u32 {
      return 0u64
    }
    let cp: u32 = ((b0 & 7u32) << 18u32) | ((b1 & 63u32) << 12u32) | ((b2 & 63u32) << 6u32) | (b3 & 63u32)
    if cp < 65536u32 || cp > 1114111u32 {
      return 0u64
    }
    return (4u64 << 32u64) | (cp as u64)
  }
  return 0u64
}

fn is_printable_nonascii(cp: u32) -> bool {
  if cp >= 128u32 && cp <= 159u32 {
    return false
  }
  if cp == 173u32 || cp == 1564u32 || cp == 65279u32 {
    return false
  }
  if cp >= 8203u32 && cp <= 8207u32 {
    return false
  }
  if cp >= 8232u32 && cp <= 8239u32 {
    return false
  }
  if cp >= 8288u32 && cp <= 8303u32 {
    return false
  }
  if cp >= 65520u32 && cp <= 65535u32 {
    return false
  }
  if (cp & 65534u32) == 65534u32 {
    return false
  }
  if cp >= 917504u32 {
    return false
  }
  return true
}

fn utf8_cell_width(cp: u32) -> usize {
  // Zero-width combining marks & variation selectors
  if (cp >= 768u32 && cp <= 879u32) || (cp >= 6832u32 && cp <= 6911u32) || (cp >= 7616u32 && cp <= 7679u32) {
    return 0usize
  }
  if (cp >= 8400u32 && cp <= 8447u32) || (cp >= 65024u32 && cp <= 65039u32) || (cp >= 65056u32 && cp <= 65071u32) {
    return 0usize
  }
  // Wide East Asian / CJK / Hangul / Fullwidth / Emoji
  if (cp >= 4352u32 && cp <= 4447u32) || cp == 9001u32 || cp == 9002u32 {
    return 2usize
  }
  if cp >= 11904u32 && cp <= 42191u32 && cp != 12351u32 {
    return 2usize
  }
  if (cp >= 44032u32 && cp <= 55203u32) || (cp >= 63744u32 && cp <= 64255u32) {
    return 2usize
  }
  if (cp >= 65040u32 && cp <= 65049u32) || (cp >= 65072u32 && cp <= 65135u32) {
    return 2usize
  }
  if (cp >= 65280u32 && cp <= 65376u32) || (cp >= 65504u32 && cp <= 65510u32) {
    return 2usize
  }
  if (cp >= 127744u32 && cp <= 128591u32) || (cp >= 128640u32 && cp <= 128767u32) {
    return 2usize
  }
  if (cp >= 129280u32 && cp <= 129791u32) {
    return 2usize
  }
  if (cp >= 131072u32 && cp <= 196605u32) || (cp >= 196608u32 && cp <= 262141u32) {
    return 2usize
  }
  return 1usize
}

fn emit_1byte_c_utf8(
  line: &mut [u8],
  pos: usize,
  blk: &[u8],
  blk_off: usize,
  n: usize,
  avail_end: usize,
  c_skip_in: usize,
  flags_box: &mut [usize],
  t_c: &[u8]
) -> usize
  requires blk_off <= blk.len()
  requires n <= 16usize
  requires n <= blk.len() - blk_off
  requires avail_end <= blk.len()
  requires flags_box.len() >= 6usize
  requires t_c.len() >= 1024usize
{
  let mut p: usize = b_push(line, pos, 32u8)
  let mut skip: usize = c_skip_in
  let mut i: usize = 0usize
  while i < 16usize {
    if i < n {
      if skip > 0usize {
        p = b_push(line, p, 32u8)
        p = b_push(line, p, 32u8)
        p = b_push(line, p, 42u8)
        p = b_push(line, p, 42u8)
        skip = skip - 1usize
      } else {
        let bi: usize = blk_off + i
        if bi < blk.len() {
          let b: u8 = blk[bi]
          if b >= 128u8 {
            let dec: u64 = decode_utf8_at(blk, bi, avail_end)
            let ulen: usize = (dec >> 32u64) as usize
            if ulen >= 2usize && ulen <= 4usize && ulen <= blk.len() - bi && bi + ulen <= avail_end {
              let cp: u32 = (dec & 4294967295u64) as u32
              if is_printable_nonascii(cp) {
                let w: usize = utf8_cell_width(cp)
                let pad: usize = if w < 4usize { 4usize - w } else { 0usize }
                p = b_push_spaces(line, p, pad)
                p = b_push_slice(line, p, blk, bi, ulen)
                skip = ulen - 1usize
              } else {
                let ti: usize = (b as usize) * 4usize
                if ti <= t_c.len() && t_c.len() - ti >= 4usize {
                  p = b_push(line, p, t_c[ti])
                  p = b_push(line, p, t_c[ti + 1usize])
                  p = b_push(line, p, t_c[ti + 2usize])
                  p = b_push(line, p, t_c[ti + 3usize])
                }
              }
            } else {
              let ti: usize = (b as usize) * 4usize
              if ti <= t_c.len() && t_c.len() - ti >= 4usize {
                p = b_push(line, p, t_c[ti])
                p = b_push(line, p, t_c[ti + 1usize])
                p = b_push(line, p, t_c[ti + 2usize])
                p = b_push(line, p, t_c[ti + 3usize])
              }
            }
          } else {
            let ti: usize = (b as usize) * 4usize
            if ti <= t_c.len() && t_c.len() - ti >= 4usize {
              p = b_push(line, p, t_c[ti])
              p = b_push(line, p, t_c[ti + 1usize])
              p = b_push(line, p, t_c[ti + 2usize])
              p = b_push(line, p, t_c[ti + 3usize])
            }
          }
        }
      }
    } else {
      p = b_push_spaces(line, p, 4usize)
    }
    i = i + 1usize
  }
  flags_box[5] = skip
  return p
}

// ---------- Format one 16-byte (or partial) record ----------

fn emit_1byte_tbl(line: &mut [u8], pos: usize, blk: &[u8], blk_off: usize, n: usize, tbl: &[u8]) -> usize
  requires blk_off <= blk.len()
  requires n <= 16usize
  requires n <= blk.len() - blk_off
  requires tbl.len() >= 1024usize
{
  let mut p: usize = b_push(line, pos, 32u8)
  let mut i: usize = 0usize
  while i < 16usize {
    if i < n {
      let bi: usize = blk_off + i
      if bi < blk.len() {
        let bv: usize = blk[bi] as usize
        let ti: usize = bv * 4usize
        if ti <= tbl.len() && tbl.len() - ti >= 4usize {
          p = b_push(line, p, tbl[ti])
          p = b_push(line, p, tbl[ti + 1usize])
          p = b_push(line, p, tbl[ti + 2usize])
          p = b_push(line, p, tbl[ti + 3usize])
        }
      }
    } else {
      p = b_push_spaces(line, p, 4usize)
    }
    i = i + 1usize
  }
  return p
}

fn emit_1byte_tbl_2sp(line: &mut [u8], pos: usize, blk: &[u8], blk_off: usize, n: usize, tbl: &[u8]) -> usize
  requires blk_off <= blk.len()
  requires n <= 16usize
  requires n <= blk.len() - blk_off
  requires tbl.len() >= 1024usize
{
  let mut p: usize = b_push_spaces(line, pos, 2usize)
  let mut i: usize = 0usize
  while i < 16usize {
    if i < n {
      let bi: usize = blk_off + i
      if bi < blk.len() {
        let bv: usize = blk[bi] as usize
        let ti: usize = bv * 4usize
        if ti <= tbl.len() && tbl.len() - ti >= 4usize {
          p = b_push(line, p, tbl[ti])
          p = b_push(line, p, tbl[ti + 1usize])
          p = b_push(line, p, tbl[ti + 2usize])
          p = b_push(line, p, tbl[ti + 3usize])
        }
      }
    } else {
      p = b_push_spaces(line, p, 4usize)
    }
    i = i + 1usize
  }
  return p
}

fn format_record(
  line: &mut [u8],
  addr: u64,
  addr_base: i32,
  blk: &[u8],
  blk_off: usize,
  n: usize,
  avail_end: usize,
  flags_box: &mut [usize],
  nspecs: usize,
  spec_kinds: &[i32],
  spec_sizes: &[i32],
  t_a: &[u8],
  t_c: &[u8],
  t_o1: &[u8],
  t_d1: &[u8],
  t_u1: &[u8],
  t_x1: &[u8],
  limbs: &mut [u32],
  len_box: &mut [usize],
  digs: &mut [u8],
  tmp: &mut [u8]
) -> usize
  requires blk_off <= blk.len()
  requires n >= 1usize
  requires n <= 16usize
  requires n <= blk.len() - blk_off
  requires avail_end <= blk.len()
  requires flags_box.len() >= 6usize
  requires nspecs >= 1usize
  requires nspecs <= spec_kinds.len()
  requires nspecs <= spec_sizes.len()
  requires t_a.len() >= 1024usize
  requires t_c.len() >= 1024usize
  requires t_o1.len() >= 1024usize
  requires t_d1.len() >= 1024usize
  requires t_u1.len() >= 1024usize
  requires t_x1.len() >= 1024usize
  requires limbs.len() >= BIG_LIMBS
  requires len_box.len() >= 1usize
  requires digs.len() >= 32usize
  requires tmp.len() >= 32usize
  requires line.len() >= 4096usize
{
  let c_skip_in: usize = flags_box[3]
  flags_box[5] = c_skip_in
  let mut p: usize = 0usize
  let mut si: usize = 0usize
  while si < nspecs {
    if si == 0usize {
      p = fmt_addr(line, p, addr, addr_base, tmp)
    } else {
      p = b_push_spaces(line, p, 7usize)
    }
    let kind: i32 = spec_kinds[si]
    let sz: i32 = spec_sizes[si]

    if kind == SPEC_A {
      p = emit_1byte_tbl(line, p, blk, blk_off, n, t_a)
    } else if kind == SPEC_C {
      p = emit_1byte_c_utf8(line, p, blk, blk_off, n, avail_end, c_skip_in, flags_box, t_c)
    } else if kind == SPEC_O && sz == 1i32 {
      p = emit_1byte_tbl_2sp(line, p, blk, blk_off, n, t_o1)
    } else if kind == SPEC_D && sz == 1i32 {
      p = emit_1byte_tbl_2sp(line, p, blk, blk_off, n, t_d1)
    } else if kind == SPEC_U && sz == 1i32 {
      p = emit_1byte_tbl_2sp(line, p, blk, blk_off, n, t_u1)
    } else if kind == SPEC_X && sz == 1i32 {
      p = emit_1byte_tbl_2sp(line, p, blk, blk_off, n, t_x1)
    } else if sz == 2i32 {
      p = b_push_spaces(line, p, 2usize)
      let mut off: usize = 0usize
      while off < 16usize {
        if off < n {
          let v: u64 = read_le16(blk, blk_off + off, blk_off + n)
          if kind == SPEC_O {
            p = fmt_o2_fast(line, p, v)
          } else if kind == SPEC_X {
            p = fmt_x2_fast(line, p, v)
          } else if kind == SPEC_U {
            p = fmt_u64_right(line, p, v, 8usize, tmp)
          } else {
            let sv: i64 = if v >= 32768u64 { (v as i64) - 65536i64 } else { v as i64 }
            p = fmt_i64_right(line, p, sv, 8usize, tmp)
          }
        } else {
          p = b_push_spaces(line, p, 8usize)
        }
        off = off + 2usize
      }
    } else if sz == 4i32 && kind != SPEC_F {
      p = b_push_spaces(line, p, 2usize)
      let mut off: usize = 0usize
      while off < 16usize {
        if off < n {
          let v: u64 = read_le32(blk, blk_off + off, blk_off + n)
          if kind == SPEC_O {
            p = fmt_o4_fast(line, p, v)
          } else if kind == SPEC_X {
            p = fmt_x4_fast(line, p, v)
          } else if kind == SPEC_U {
            p = fmt_u64_right(line, p, v, 16usize, tmp)
          } else {
            let sv: i64 = if v >= 2147483648u64 { (v as i64) - 4294967296i64 } else { v as i64 }
            p = fmt_i64_right(line, p, sv, 16usize, tmp)
          }
        } else {
          p = b_push_spaces(line, p, 16usize)
        }
        off = off + 4usize
      }
    } else if sz == 8i32 && kind != SPEC_F {
      p = b_push_spaces(line, p, 2usize)
      let mut off: usize = 0usize
      while off < 16usize {
        if off < n {
          if kind == SPEC_D {
            // Match Apple /usr/bin/od LC_ALL=C exact quirk for d8/dL/-l/-I/-L:
            // prints 30 leading spaces + "%2d" on sign-extended first byte.
            let b0: u8 = byte_or_zero(blk, blk_off + off, blk_off + n)
            let sv: i64 = if b0 >= 128u8 { (b0 as i64) - 256i64 } else { b0 as i64 }
            p = b_push_spaces(line, p, 30usize)
            p = fmt_i64_right(line, p, sv, 2usize, tmp)
          } else {
            // Match Apple /usr/bin/od exact format for o8/u8/x8:
            // 31 leading spaces + unpadded %llo / %llu / %llx.
            let v: u64 = read_le64(blk, blk_off + off, blk_off + n)
            let mut base: u64 = 10u64
            if kind == SPEC_O {
              base = 8u64
            } else if kind == SPEC_X {
              base = 16u64
            }
            p = b_push_spaces(line, p, 31usize)
            let dn: usize = fmt_u64_base(tmp, v, base)
            if dn <= tmp.len() {
              p = b_push_slice(line, p, tmp, 0usize, dn)
            }
          }
        } else {
          p = b_push_spaces(line, p, 32usize)
        }
        off = off + 8usize
      }
    } else if kind == SPEC_F && sz == 4i32 {
      p = b_push(line, p, 32u8)
      let mut off: usize = 0usize
      while off < 16usize {
        if off < n {
          let v32: u32 = read_le32(blk, blk_off + off, blk_off + n) as u32
          p = fmt_f32_cell(line, p, v32, limbs, len_box, digs, tmp)
        } else {
          p = b_push_spaces(line, p, 16usize)
        }
        off = off + 4usize
      }
    } else if kind == SPEC_F && sz == 8i32 {
      p = b_push(line, p, 32u8)
      let mut off: usize = 0usize
      while off < 16usize {
        if off < n {
          let v64: u64 = read_le64(blk, blk_off + off, blk_off + n)
          p = fmt_f64_cell(line, p, v64, limbs, len_box, digs, tmp)
        } else {
          p = b_push_spaces(line, p, 25usize)
        }
        off = off + 8usize
      }
    }

    p = b_push(line, p, 10u8)
    si = si + 1usize
  }
  flags_box[3] = flags_box[5]
  return p
}

// ---------- CLI number & type-spec parsers ----------

fn parse_skip_amount(arg: &[u8], len: usize, out_val: &mut [u64]) -> bool
  requires len <= arg.len()
  requires out_val.len() >= 1usize
{
  if len == 0usize {
    return false
  }
  let mut i: usize = 0usize
  let mut base: u64 = 10u64
  if len >= 2usize && arg[0] == 48u8 && (arg[1] == 120u8 || arg[1] == 88u8) {
    base = 16u64
    i = 2usize
    if i >= len {
      return false
    }
  } else if len >= 2usize && arg[0] == 48u8 && arg[1] >= 48u8 && arg[1] <= 55u8 {
    base = 8u64
    i = 1usize
  }
  let mut acc: u64 = 0u64
  let mut saw_digit: bool = false
  while i < len {
    let c: u8 = arg[i]
    let mut d: u64 = 99u64
    if c >= 48u8 && c <= 57u8 {
      d = (c - 48u8) as u64
    } else if base == 16u64 && c >= 97u8 && c <= 102u8 {
      d = (c - 87u8) as u64
    } else if base == 16u64 && c >= 65u8 && c <= 70u8 {
      d = (c - 55u8) as u64
    } else {
      break
    }
    if d >= base {
      return false
    }
    saw_digit = true
    if acc > (MAX_U64 - d) / base {
      return false
    }
    acc = acc * base + d
    i = i + 1usize
  }
  if !saw_digit {
    return false
  }
  if i < len {
    if i + 1usize != len {
      return false
    }
    let suf: u8 = arg[i]
    let mut mult: u64 = 0u64
    if suf == 98u8 || suf == 66u8 {
      mult = 512u64
    } else if suf == 107u8 || suf == 75u8 {
      mult = 1024u64
    } else if suf == 109u8 || suf == 77u8 {
      mult = 1048576u64
    } else if suf == 103u8 || suf == 71u8 {
      mult = 1073741824u64
    } else {
      return false
    }
    if acc > MAX_U64 / mult {
      return false
    }
    acc = acc * mult
  }
  out_val[0] = acc
  return true
}

fn parse_length_dec(arg: &[u8], len: usize, out_val: &mut [u64]) -> bool
  requires len <= arg.len()
  requires out_val.len() >= 1usize
{
  if len == 0usize {
    return false
  }
  let mut acc: u64 = 0u64
  let mut i: usize = 0usize
  while i < len {
    let c: u8 = arg[i]
    if c < 48u8 || c > 57u8 {
      return false
    }
    let d: u64 = (c - 48u8) as u64
    if acc > (MAX_U64 - d) / 10u64 {
      return false
    }
    acc = acc * 10u64 + d
    i = i + 1usize
  }
  if acc == 0u64 {
    return false
  }
  out_val[0] = acc
  return true
}

fn push_spec(
  spec_kinds: &mut [i32],
  spec_sizes: &mut [i32],
  nspecs_box: &mut [usize],
  kind: i32,
  sz: i32
) -> bool
  requires spec_kinds.len() >= MAX_SPECS
  requires spec_sizes.len() >= MAX_SPECS
  requires nspecs_box.len() >= 1usize
{
  let n: usize = nspecs_box[0]
  if n >= MAX_SPECS {
    return false
  }
  spec_kinds[n] = kind
  spec_sizes[n] = sz
  nspecs_box[0] = n + 1usize
  return true
}

fn parse_type_string(
  arg: &[u8],
  off: usize,
  len: usize,
  spec_kinds: &mut [i32],
  spec_sizes: &mut [i32],
  nspecs_box: &mut [usize],
  errbuf: &mut [u8]
) -> bool
  requires off <= len
  requires len <= arg.len()
  requires spec_kinds.len() >= MAX_SPECS
  requires spec_sizes.len() >= MAX_SPECS
  requires nspecs_box.len() >= 1usize
{
  if off == len {
    emit_err_str(errbuf, "od: empty format string\n")
    return false
  }
  let mut i: usize = off
  while i < len {
    let ch: u8 = arg[i]
    i = i + 1usize
    if ch == 97u8 {
      if !push_spec(spec_kinds, spec_sizes, nspecs_box, SPEC_A, 1i32) {
        emit_err_str(errbuf, "od: too many format specifiers\n")
        return false
      }
    } else if ch == 99u8 {
      if !push_spec(spec_kinds, spec_sizes, nspecs_box, SPEC_C, 1i32) {
        emit_err_str(errbuf, "od: too many format specifiers\n")
        return false
      }
    } else if ch == 111u8 || ch == 100u8 || ch == 117u8 || ch == 120u8 {
      let kind: i32 = if ch == 111u8 { SPEC_O } else if ch == 100u8 { SPEC_D } else if ch == 117u8 { SPEC_U } else { SPEC_X }
      let mut sz: i32 = 4i32
      if i < len {
        let s: u8 = arg[i]
        if s == 67u8 {
          sz = 1i32
          i = i + 1usize
        } else if s == 83u8 {
          sz = 2i32
          i = i + 1usize
        } else if s == 73u8 {
          sz = 4i32
          i = i + 1usize
        } else if s == 76u8 {
          sz = 8i32
          i = i + 1usize
        } else if s >= 48u8 && s <= 57u8 {
          let mut nval: u64 = 0u64
          while i < len {
            let dc: u8 = arg[i]
            if dc < 48u8 || dc > 57u8 {
              break
            }
            if nval < 1000u64 {
              nval = nval * 10u64 + ((dc - 48u8) as u64)
            }
            i = i + 1usize
          }
          if nval == 1u64 || nval == 2u64 || nval == 4u64 || nval == 8u64 {
            sz = nval as i32
          } else {
            emit_err_str(errbuf, "od: unsupported int size\n")
            return false
          }
        }
      }
      if !push_spec(spec_kinds, spec_sizes, nspecs_box, kind, sz) {
        emit_err_str(errbuf, "od: too many format specifiers\n")
        return false
      }
    } else if ch == 102u8 {
      let mut sz: i32 = 8i32
      if i < len {
        let s: u8 = arg[i]
        if s == 70u8 {
          sz = 4i32
          i = i + 1usize
        } else if s == 68u8 || s == 76u8 {
          sz = 8i32
          i = i + 1usize
        } else if s >= 48u8 && s <= 57u8 {
          let mut nval: u64 = 0u64
          while i < len {
            let dc: u8 = arg[i]
            if dc < 48u8 || dc > 57u8 {
              break
            }
            if nval < 1000u64 {
              nval = nval * 10u64 + ((dc - 48u8) as u64)
            }
            i = i + 1usize
          }
          if nval == 4u64 || nval == 8u64 {
            sz = nval as i32
          } else {
            emit_err_str(errbuf, "od: unsupported float size\n")
            return false
          }
        }
      }
      if !push_spec(spec_kinds, spec_sizes, nspecs_box, SPEC_F, sz) {
        emit_err_str(errbuf, "od: too many format specifiers\n")
        return false
      }
    } else {
      let mut p: usize = b_push_str(errbuf, 0usize, "od: ")
      p = b_push(errbuf, p, ch)
      p = b_push_str(errbuf, p, ": unrecognised format character\n")
      if p > 0usize && p <= errbuf.len() {
        let _ok: bool = write_all_fd(2i32, errbuf, 0usize, p)
      }
      return false
    }
  }
  return true
}

// ---------- Streaming 16-byte record engine ----------

// Returns: 0 = ok, -1 = read error, -2 = write error
fn dump_bytes(
  src: &[u8],
  src_len: usize,
  blk: &mut [u8],
  bpos_box: &mut [usize],
  prev_blk: &mut [u8],
  flags_box: &mut [usize],
  addr_box: &mut [u64],
  skip_box: &mut [u64],
  rem_box: &mut [u64],
  has_limit: bool,
  addr_base: i32,
  verbose: bool,
  has_spec_c: bool,
  nspecs: usize,
  spec_kinds: &[i32],
  spec_sizes: &[i32],
  t_a: &[u8],
  t_c: &[u8],
  t_o1: &[u8],
  t_d1: &[u8],
  t_u1: &[u8],
  t_x1: &[u8],
  line: &mut [u8],
  out_buf: &mut [u8],
  opos_box: &mut [usize],
  limbs: &mut [u32],
  len_box: &mut [usize],
  digs: &mut [u8],
  tmp: &mut [u8]
) -> i32
  requires src_len <= src.len()
  requires blk.len() >= 32usize
  requires bpos_box.len() >= 1usize
  requires prev_blk.len() >= 16usize
  requires flags_box.len() >= 6usize
  requires addr_box.len() >= 1usize
  requires skip_box.len() >= 1usize
  requires rem_box.len() >= 1usize
  requires nspecs >= 1usize
  requires nspecs <= spec_kinds.len()
  requires nspecs <= spec_sizes.len()
  requires t_a.len() >= 1024usize
  requires t_c.len() >= 1024usize
  requires t_o1.len() >= 1024usize
  requires t_d1.len() >= 1024usize
  requires t_u1.len() >= 1024usize
  requires t_x1.len() >= 1024usize
  requires line.len() >= 4096usize
  requires out_buf.len() >= IO_CAP
  requires opos_box.len() >= 1usize
  requires limbs.len() >= BIG_LIMBS
  requires len_box.len() >= 1usize
  requires digs.len() >= 32usize
  requires tmp.len() >= 32usize
{
  let mut off: usize = 0usize
  // 1. Skip phase (-j)
  let mut skip: u64 = skip_box[0]
  if skip > 0u64 {
    let avail: u64 = src_len as u64
    if skip >= avail {
      skip_box[0] = skip - avail
      addr_box[0] = addr_box[0] + avail
      return 0i32
    }
    addr_box[0] = addr_box[0] + skip
    off = skip as usize
    skip_box[0] = 0u64
  }

  // 2. Apply -N remaining limit
  let mut end: usize = src_len
  if has_limit {
    let rem: u64 = rem_box[0]
    if rem == 0u64 {
      return 0i32
    }
    let avail: u64 = (end - off) as u64
    if rem < avail {
      end = off + (rem as usize)
      rem_box[0] = 0u64
    } else {
      rem_box[0] = rem - avail
    }
  }
  if off >= end {
    return 0i32
  }
  // flags_box[2] tracks whether any byte passed skip+limit (for final addr)
  flags_box[2] = 1usize

  let mut bpos: usize = bpos_box[0]
  let mut has_prev: bool = flags_box[0] != 0usize
  let mut in_dup: bool = flags_box[1] != 0usize
  let mut addr: u64 = addr_box[0]

  let need_blk: usize = if has_spec_c { 19usize } else { 16usize }

  // 3. Complete partial buffered record if any
  while bpos > 0usize && bpos < need_blk && off < end {
    let need: usize = need_blk - bpos
    let avail: usize = end - off
    let take: usize = if avail < need { avail } else { need }
    if bpos <= blk.len() && take <= blk.len() - bpos && off <= src.len() && take <= src.len() - off {
      copy_range(blk, bpos, src, off, take)
    }
    bpos = bpos + take
    off = off + take
    if bpos == need_blk {
      if !verbose && has_prev && eq16(blk, 0usize, prev_blk) && flags_box[3] == flags_box[4] {
        if !in_dup {
          line[0] = 42u8
          line[1] = 10u8
          if !emit_slice(out_buf, IO_CAP, opos_box, line, 2usize) {
            return -2i32
          }
          in_dup = true
        }
      } else {
        flags_box[4] = flags_box[3]
        if need_blk <= blk.len() {
          let llen: usize = format_record(
            line, addr, addr_base, blk, 0usize, 16usize, need_blk, flags_box,
            nspecs, spec_kinds, spec_sizes,
            t_a, t_c, t_o1, t_d1, t_u1, t_x1,
            limbs, len_box, digs, tmp
          )
          if llen <= line.len() {
            if !emit_slice(out_buf, IO_CAP, opos_box, line, llen) {
              return -2i32
            }
          }
          copy_range(prev_blk, 0usize, blk, 0usize, 16usize)
          has_prev = true
          in_dup = false
        }
      }
      addr = addr + 16u64
      if need_blk > 16usize {
        let keep: usize = need_blk - 16usize
        let mut si: usize = 0usize
        while si < keep {
          if si < blk.len() && si + 16usize < blk.len() {
            blk[si] = blk[si + 16usize]
          }
          si = si + 1usize
        }
        bpos = keep
      } else {
        bpos = 0usize
      }
    }
  }

  // 4. Hot loop: emit full 16-byte records directly from src with zero extra copy
  if bpos == 0usize {
    while off + need_blk <= end {
      if off <= src.len() && need_blk <= src.len() - off && 16usize <= src.len() - off && off + need_blk <= src.len() {
        if !verbose && has_prev && eq16(src, off, prev_blk) && flags_box[3] == flags_box[4] {
          if !in_dup {
            line[0] = 42u8
            line[1] = 10u8
            if !emit_slice(out_buf, IO_CAP, opos_box, line, 2usize) {
              return -2i32
            }
            in_dup = true
          }
        } else {
          flags_box[4] = flags_box[3]
          let llen: usize = format_record(
            line, addr, addr_base, src, off, 16usize, off + need_blk, flags_box,
            nspecs, spec_kinds, spec_sizes,
            t_a, t_c, t_o1, t_d1, t_u1, t_x1,
            limbs, len_box, digs, tmp
          )
          if llen <= line.len() {
            if !emit_slice(out_buf, IO_CAP, opos_box, line, llen) {
              return -2i32
            }
          }
          copy_range(prev_blk, 0usize, src, off, 16usize)
          has_prev = true
          in_dup = false
        }
      }
      addr = addr + 16u64
      off = off + 16usize
    }

    // 5. Save trailing bytes into blk
    if off < end {
      let rem_tail: usize = end - off
      if rem_tail <= blk.len() && off <= src.len() && rem_tail <= src.len() - off {
        copy_range(blk, 0usize, src, off, rem_tail)
        bpos = rem_tail
      }
    }
  }

  bpos_box[0] = bpos
  flags_box[0] = if has_prev { 1usize } else { 0usize }
  flags_box[1] = if in_dup { 1usize } else { 0usize }
  addr_box[0] = addr
  return 0i32
}

fn process_fd(
  fd: i64,
  in_buf: &mut [u8],
  blk: &mut [u8],
  bpos_box: &mut [usize],
  prev_blk: &mut [u8],
  flags_box: &mut [usize],
  addr_box: &mut [u64],
  skip_box: &mut [u64],
  rem_box: &mut [u64],
  has_limit: bool,
  addr_base: i32,
  verbose: bool,
  has_spec_c: bool,
  nspecs: usize,
  spec_kinds: &[i32],
  spec_sizes: &[i32],
  t_a: &[u8],
  t_c: &[u8],
  t_o1: &[u8],
  t_d1: &[u8],
  t_u1: &[u8],
  t_x1: &[u8],
  line: &mut [u8],
  out_buf: &mut [u8],
  opos_box: &mut [usize],
  limbs: &mut [u32],
  len_box: &mut [usize],
  digs: &mut [u8],
  tmp: &mut [u8]
) -> i32
  requires in_buf.len() >= IO_CAP
  requires blk.len() >= 32usize
  requires bpos_box.len() >= 1usize
  requires prev_blk.len() >= 16usize
  requires flags_box.len() >= 6usize
  requires addr_box.len() >= 1usize
  requires skip_box.len() >= 1usize
  requires rem_box.len() >= 1usize
  requires nspecs >= 1usize
  requires nspecs <= spec_kinds.len()
  requires nspecs <= spec_sizes.len()
  requires t_a.len() >= 1024usize
  requires t_c.len() >= 1024usize
  requires t_o1.len() >= 1024usize
  requires t_d1.len() >= 1024usize
  requires t_u1.len() >= 1024usize
  requires t_x1.len() >= 1024usize
  requires line.len() >= 4096usize
  requires out_buf.len() >= IO_CAP
  requires opos_box.len() >= 1usize
  requires limbs.len() >= BIG_LIMBS
  requires len_box.len() >= 1usize
  requires digs.len() >= 32usize
  requires tmp.len() >= 32usize
{
  let mut foff: i64 = 0i64
  while true {
    if has_limit && skip_box[0] == 0u64 && rem_box[0] == 0u64 {
      return 0i32
    }
    let rn: i64 = read_src(fd, foff, in_buf, IO_CAP)
    if rn > 0i64 { foff = foff + rn }
    if rn < 0i64 {
      return -1i32
    }
    if rn == 0i64 {
      return 0i32
    }
    let n: usize = rn as usize
    if n > IO_CAP {
      return -1i32
    }
    let st: i32 = dump_bytes(
      in_buf, n, blk, bpos_box, prev_blk, flags_box,
      addr_box, skip_box, rem_box, has_limit, addr_base, verbose, has_spec_c,
      nspecs, spec_kinds, spec_sizes,
      t_a, t_c, t_o1, t_d1, t_u1, t_x1,
      line, out_buf, opos_box, limbs, len_box, digs, tmp
    )
    if st != 0i32 {
      return st
    }
  }
  return 0i32
}

fn finalize_dump(
  blk: &mut [u8],
  bpos_box: &[usize],
  prev_blk: &mut [u8],
  flags_box: &mut [usize],
  addr_box: &[u64],
  had_skip: bool,
  addr_base: i32,
  verbose: bool,
  nspecs: usize,
  spec_kinds: &[i32],
  spec_sizes: &[i32],
  t_a: &[u8],
  t_c: &[u8],
  t_o1: &[u8],
  t_d1: &[u8],
  t_u1: &[u8],
  t_x1: &[u8],
  line: &mut [u8],
  out_buf: &mut [u8],
  opos_box: &mut [usize],
  limbs: &mut [u32],
  len_box: &mut [usize],
  digs: &mut [u8],
  tmp: &mut [u8]
) -> bool
  requires blk.len() >= 32usize
  requires bpos_box.len() >= 1usize
  requires prev_blk.len() >= 16usize
  requires flags_box.len() >= 6usize
  requires addr_box.len() >= 1usize
  requires nspecs >= 1usize
  requires nspecs <= spec_kinds.len()
  requires nspecs <= spec_sizes.len()
  requires t_a.len() >= 1024usize
  requires t_c.len() >= 1024usize
  requires t_o1.len() >= 1024usize
  requires t_d1.len() >= 1024usize
  requires t_u1.len() >= 1024usize
  requires t_x1.len() >= 1024usize
  requires line.len() >= 4096usize
  requires out_buf.len() >= IO_CAP
  requires opos_box.len() >= 1usize
  requires limbs.len() >= BIG_LIMBS
  requires len_box.len() >= 1usize
  requires digs.len() >= 32usize
  requires tmp.len() >= 32usize
{
  let mut bpos: usize = bpos_box[0]
  if bpos > blk.len() {
    bpos = blk.len()
  }
  let mut has_prev: bool = flags_box[0] != 0usize
  let mut in_dup: bool = flags_box[1] != 0usize
  let mut addr: u64 = addr_box[0]
  while bpos >= 16usize {
    if !verbose && has_prev && eq16(blk, 0usize, prev_blk) && flags_box[3] == flags_box[4] {
      if !in_dup {
        line[0] = 42u8
        line[1] = 10u8
        if !emit_slice(out_buf, IO_CAP, opos_box, line, 2usize) {
          return false
        }
        in_dup = true
      }
    } else {
      flags_box[4] = flags_box[3]
      if bpos <= blk.len() {
        let llen: usize = format_record(
          line, addr, addr_base, blk, 0usize, 16usize, bpos, flags_box,
          nspecs, spec_kinds, spec_sizes,
          t_a, t_c, t_o1, t_d1, t_u1, t_x1,
          limbs, len_box, digs, tmp
        )
        if llen <= line.len() {
          if !emit_slice(out_buf, IO_CAP, opos_box, line, llen) {
            return false
          }
        }
        copy_range(prev_blk, 0usize, blk, 0usize, 16usize)
        has_prev = true
        in_dup = false
      }
    }
    addr = addr + 16u64
    let keep: usize = bpos - 16usize
    let mut si: usize = 0usize
    while si < keep {
      if si < blk.len() && si + 16usize < blk.len() {
        blk[si] = blk[si + 16usize]
      }
      si = si + 1usize
    }
    bpos = keep
  }
  if bpos > 0usize && bpos < 16usize {
    let llen: usize = format_record(
      line, addr, addr_base, blk, 0usize, bpos, bpos, flags_box,
      nspecs, spec_kinds, spec_sizes,
      t_a, t_c, t_o1, t_d1, t_u1, t_x1,
      limbs, len_box, digs, tmp
    )
    if llen <= line.len() {
      if !emit_slice(out_buf, IO_CAP, opos_box, line, llen) {
        return false
      }
    }
    addr = addr + (bpos as u64)
  }
  let saw_data: bool = flags_box[2] != 0usize
  if saw_data || had_skip {
    let mut p: usize = 0usize
    if addr_base != ADDR_N {
      p = fmt_addr(line, 0usize, addr, addr_base, tmp)
    }
    p = b_push(line, p, 10u8)
    if p <= line.len() {
      if !emit_slice(out_buf, IO_CAP, opos_box, line, p) {
        return false
      }
    }
  }
  return flush_out(out_buf, opos_box)
}

// ---------- Entry point ----------

fn main() -> i32 {
  region r {
    let mut errbuf = alloc<u8>(4096usize) in r
    let mut arg = alloc<u8>(MAX_ARG) in r
    let mut in_buf = alloc<u8>(IO_CAP) in r
    let mut out_buf = alloc<u8>(IO_CAP) in r
    let mut line = alloc<u8>(LINE_CAP) in r
    let mut blk = alloc<u8>(32usize) in r
    let mut prev_blk = alloc<u8>(16usize) in r
    let mut bpos_box = alloc<usize>(1usize) in r
    let mut flags_box = alloc<usize>(6usize) in r
    let mut opos_box = alloc<usize>(1usize) in r
    let mut addr_box = alloc<u64>(1usize) in r
    let mut skip_box = alloc<u64>(1usize) in r
    let mut rem_box = alloc<u64>(1usize) in r
    let mut num_box = alloc<u64>(1usize) in r
    let mut spec_kinds = alloc<i32>(MAX_SPECS) in r
    let mut spec_sizes = alloc<i32>(MAX_SPECS) in r
    let mut nspecs_box = alloc<usize>(1usize) in r
    let mut t_a = alloc<u8>(1024usize) in r
    let mut t_c = alloc<u8>(1024usize) in r
    let mut t_o1 = alloc<u8>(1024usize) in r
    let mut t_d1 = alloc<u8>(1024usize) in r
    let mut t_u1 = alloc<u8>(1024usize) in r
    let mut t_x1 = alloc<u8>(1024usize) in r
    let mut limbs = alloc<u32>(BIG_LIMBS) in r
    let mut len_box = alloc<usize>(1usize) in r
    let mut digs = alloc<u8>(32usize) in r
    let mut tmp = alloc<u8>(32usize) in r

    bpos_box[0] = 0usize
    flags_box[0] = 0usize
    flags_box[1] = 0usize
    flags_box[2] = 0usize
    flags_box[3] = 0usize
    flags_box[4] = 0usize
    flags_box[5] = 0usize
    opos_box[0] = 0usize
    addr_box[0] = 0u64
    skip_box[0] = 0u64
    rem_box[0] = 0u64
    nspecs_box[0] = 0usize

    let mut addr_base: i32 = ADDR_O
    let mut verbose: bool = false
    let mut has_limit: bool = false
    let mut had_skip: bool = false

    let argc: i64 = cli_arg_count()
    let mut ai: i64 = 1i64
    let mut first_file: i64 = argc

    while ai < argc {
      let an: i64 = cli_arg_bytes(ai as usize, arg)
      if an < 0i64 || an >= (MAX_ARG as i64) {
        emit_err_str(errbuf, "od: argument too long\n")
        return 1i32
      }
      let len: usize = an as usize
      if len == 0usize || arg[0] != 45u8 || len == 1usize {
        first_file = ai
        break
      }
      if len == 2usize && arg[1] == 45u8 {
        first_file = ai + 1i64
        break
      }
      if len == 6usize && arg[1] == 45u8 && arg[2] == 104u8 && arg[3] == 101u8 && arg[4] == 108u8 && arg[5] == 112u8 {
        emit_usage(errbuf, 1i32)
        return 0i32
      }
      if arg[1] == 45u8 {
        if len <= arg.len() {
          emit_opt_arg_err(errbuf, arg, len, ": unrecognized option\n")
        }
        return 1i32
      }

      let mut j: usize = 1usize
      while j < len {
        let ch: u8 = arg[j]
        if ch == 65u8 || ch == 106u8 || ch == 78u8 || ch == 116u8 {
          // Options requiring an argument: -A, -j, -N, -t
          let mut voff: usize = j + 1usize
          let mut vlen: usize = len
          if voff == len {
            ai = ai + 1i64
            if ai >= argc {
              let mut p: usize = b_push_str(errbuf, 0usize, "od: option requires an argument -- ")
              p = b_push(errbuf, p, ch)
              p = b_push(errbuf, p, 10u8)
              if p > 0usize && p <= errbuf.len() {
                let _ok: bool = write_all_fd(2i32, errbuf, 0usize, p)
              }
              return 1i32
            }
            let vn: i64 = cli_arg_bytes(ai as usize, arg)
            if vn < 0i64 || vn >= (MAX_ARG as i64) {
              emit_err_str(errbuf, "od: argument too long\n")
              return 1i32
            }
            voff = 0usize
            vlen = vn as usize
          }
          if ch == 65u8 {
            if vlen - voff != 1usize {
              emit_err_str(errbuf, "od: invalid address base\n")
              return 1i32
            }
            let bch: u8 = arg[voff]
            if bch == 111u8 {
              addr_base = ADDR_O
            } else if bch == 100u8 {
              addr_base = ADDR_D
            } else if bch == 120u8 {
              addr_base = ADDR_X
            } else if bch == 110u8 {
              addr_base = ADDR_N
            } else {
              emit_err_str(errbuf, "od: invalid address base\n")
              return 1i32
            }
          } else if ch == 106u8 {
            // Copy slice to front of errbuf
            let slen: usize = vlen - voff
            if slen > errbuf.len() {
              emit_err_str(errbuf, "od: invalid skip amount\n")
              return 1i32
            }
            let mut k: usize = 0usize
            while k < slen {
              if voff + k < arg.len() && k < errbuf.len() {
                errbuf[k] = arg[voff + k]
              }
              k = k + 1usize
            }
            if !parse_skip_amount(errbuf, slen, num_box) {
              emit_err_str(errbuf, "od: invalid skip amount\n")
              return 1i32
            }
            skip_box[0] = num_box[0]
            had_skip = num_box[0] > 0u64
          } else if ch == 78u8 {
            let slen: usize = vlen - voff
            if slen > errbuf.len() {
              emit_err_str(errbuf, "od: invalid length\n")
              return 1i32
            }
            let mut k: usize = 0usize
            while k < slen {
              if voff + k < arg.len() && k < errbuf.len() {
                errbuf[k] = arg[voff + k]
              }
              k = k + 1usize
            }
            if !parse_length_dec(errbuf, slen, num_box) {
              emit_err_str(errbuf, "od: invalid length\n")
              return 1i32
            }
            rem_box[0] = num_box[0]
            has_limit = true
          } else {
            if voff <= vlen && vlen <= arg.len() {
              if !parse_type_string(arg, voff, vlen, spec_kinds, spec_sizes, nspecs_box, errbuf) {
                return 1i32
              }
            } else {
              return 1i32
            }
          }
          j = len
        } else if ch == 118u8 {
          verbose = true
          j = j + 1usize
        } else {
          let mut ok: bool = true
          if ch == 97u8 {
            ok = push_spec(spec_kinds, spec_sizes, nspecs_box, SPEC_A, 1i32)
          } else if ch == 98u8 {
            ok = push_spec(spec_kinds, spec_sizes, nspecs_box, SPEC_O, 1i32)
          } else if ch == 66u8 || ch == 111u8 {
            ok = push_spec(spec_kinds, spec_sizes, nspecs_box, SPEC_O, 2i32)
          } else if ch == 99u8 {
            ok = push_spec(spec_kinds, spec_sizes, nspecs_box, SPEC_C, 1i32)
          } else if ch == 68u8 {
            ok = push_spec(spec_kinds, spec_sizes, nspecs_box, SPEC_U, 4i32)
          } else if ch == 100u8 {
            ok = push_spec(spec_kinds, spec_sizes, nspecs_box, SPEC_U, 2i32)
          } else if ch == 101u8 || ch == 70u8 {
            ok = push_spec(spec_kinds, spec_sizes, nspecs_box, SPEC_F, 8i32)
          } else if ch == 102u8 {
            ok = push_spec(spec_kinds, spec_sizes, nspecs_box, SPEC_F, 4i32)
          } else if ch == 72u8 || ch == 88u8 {
            ok = push_spec(spec_kinds, spec_sizes, nspecs_box, SPEC_X, 4i32)
          } else if ch == 104u8 || ch == 120u8 {
            ok = push_spec(spec_kinds, spec_sizes, nspecs_box, SPEC_X, 2i32)
          } else if ch == 73u8 || ch == 76u8 || ch == 108u8 {
            ok = push_spec(spec_kinds, spec_sizes, nspecs_box, SPEC_D, 8i32)
          } else if ch == 105u8 {
            ok = push_spec(spec_kinds, spec_sizes, nspecs_box, SPEC_D, 4i32)
          } else if ch == 79u8 {
            ok = push_spec(spec_kinds, spec_sizes, nspecs_box, SPEC_O, 4i32)
          } else if ch == 115u8 {
            ok = push_spec(spec_kinds, spec_sizes, nspecs_box, SPEC_D, 2i32)
          } else {
            emit_illegal_opt(errbuf, ch)
            return 1i32
          }
          if !ok {
            emit_err_str(errbuf, "od: too many format specifiers\n")
            return 1i32
          }
          j = j + 1usize
        }
      }
      ai = ai + 1i64
    }

    if nspecs_box[0] == 0usize {
      let _ok: bool = push_spec(spec_kinds, spec_sizes, nspecs_box, SPEC_O, 2i32)
    }
    let nspecs: usize = nspecs_box[0]
    if nspecs == 0usize || nspecs > MAX_SPECS || nspecs > spec_kinds.len() || nspecs > spec_sizes.len() {
      return 1i32
    }
    if !(nspecs >= 1usize && nspecs <= spec_kinds.len() && nspecs <= spec_sizes.len()) {
      return 1i32
    }
    let nspecs_ok: usize = nspecs
    let mut has_spec_c: bool = false
    let mut sci: usize = 0usize
    while sci < nspecs_ok {
      if spec_kinds[sci] == SPEC_C {
        has_spec_c = true
      }
      sci = sci + 1usize
    }

    init_tables(t_a, t_c, t_o1, t_d1, t_u1, t_x1)

    // No file operands -> read stdin
    if first_file >= argc {
      if nspecs_ok >= 1usize && nspecs_ok <= spec_kinds.len() && nspecs_ok <= spec_sizes.len() {
        let st: i32 = process_fd(
          -2i64, in_buf, blk, bpos_box, prev_blk, flags_box,
          addr_box, skip_box, rem_box, has_limit, addr_base, verbose, has_spec_c,
          nspecs_ok, spec_kinds, spec_sizes,
          t_a, t_c, t_o1, t_d1, t_u1, t_x1,
          line, out_buf, opos_box, limbs, len_box, digs, tmp
        )
        if st == -1i32 {
          emit_err_str(errbuf, "od: stdin: read error\n")
          return 1i32
        }
        if st == -2i32 {
          emit_err_str(errbuf, "od: write error\n")
          return 1i32
        }
        if skip_box[0] > 0u64 {
          emit_err_str(errbuf, "od: cannot skip past end of input\n")
          return 1i32
        }
        if !finalize_dump(
          blk, bpos_box, prev_blk, flags_box, addr_box, had_skip, addr_base, verbose,
          nspecs_ok, spec_kinds, spec_sizes,
          t_a, t_c, t_o1, t_d1, t_u1, t_x1,
          line, out_buf, opos_box, limbs, len_box, digs, tmp
        ) {
          emit_err_str(errbuf, "od: write error\n")
          return 1i32
        }
        return 0i32
      }
      return 1i32
    }

    let num_files: usize = (argc - first_file) as usize
    if num_files <= MAX_PREOPEN {
      let mut fds = alloc<i64>(MAX_PREOPEN) in r
      let mut opened: usize = 0usize
      let mut fi: i64 = first_file
      while fi < argc {
        let an: i64 = cli_arg_bytes(fi as usize, arg)
        if an < 0i64 || an >= (MAX_ARG as i64) {
          if opened <= fds.len() { close_preopened(fds, opened) }
          emit_err_str(errbuf, "od: path too long\n")
          return 1i32
        }
        let plen: usize = an as usize
        let is_stdin: bool = plen == 1usize && arg[0] == 45u8
        let mut fd: i64 = -2i64
        if !is_stdin && plen <= arg.len() {
          fd = open_readonly(arg, plen)
        }
        if !is_stdin && fd < 0i64 {
          if opened <= fds.len() { close_preopened(fds, opened) }
          if plen <= arg.len() {
            emit_opt_arg_err(errbuf, arg, plen, ": No such file or directory or unreadable\n")
          }
          return 1i32
        }
        if opened < fds.len() {
          fds[opened] = fd
        }
        opened = opened + 1usize
        fi = fi + 1i64
      }

      let mut k: usize = 0usize
      while k < opened {
        let mut fd: i64 = -1i64
        if k < fds.len() {
          fd = fds[k]
        }
        if !(nspecs_ok >= 1usize && nspecs_ok <= spec_kinds.len() && nspecs_ok <= spec_sizes.len()) {
          if opened <= fds.len() { close_preopened(fds, opened) }
          return 1i32
        }
        let st: i32 = process_fd(
          fd, in_buf, blk, bpos_box, prev_blk, flags_box,
          addr_box, skip_box, rem_box, has_limit, addr_base, verbose, has_spec_c,
          nspecs_ok, spec_kinds, spec_sizes,
          t_a, t_c, t_o1, t_d1, t_u1, t_x1,
          line, out_buf, opos_box, limbs, len_box, digs, tmp
        )
        if st != 0i32 {
          let ea: usize = (first_file as usize) + k
          let an2: i64 = cli_arg_bytes(ea, arg)
          let plen2: usize = if an2 > 0i64 && an2 < (MAX_ARG as i64) { an2 as usize } else { 0usize }
          if opened <= fds.len() { close_preopened(fds, opened) }
          if st == -1i32 {
            if fd == 0i32 {
              emit_err_str(errbuf, "od: stdin: read error\n")
            } else if plen2 <= arg.len() {
              emit_opt_arg_err(errbuf, arg, plen2, ": read error\n")
            }
          } else {
            emit_err_str(errbuf, "od: write error\n")
          }
          return 1i32
        }
        k = k + 1usize
      }

      if opened <= fds.len() { close_preopened(fds, opened) }
      if skip_box[0] > 0u64 {
        emit_err_str(errbuf, "od: cannot skip past end of input\n")
        return 1i32
      }
      if nspecs_ok >= 1usize && nspecs_ok <= spec_kinds.len() && nspecs_ok <= spec_sizes.len() {
        if !finalize_dump(
          blk, bpos_box, prev_blk, flags_box, addr_box, had_skip, addr_base, verbose,
          nspecs_ok, spec_kinds, spec_sizes,
          t_a, t_c, t_o1, t_d1, t_u1, t_x1,
          line, out_buf, opos_box, limbs, len_box, digs, tmp
        ) {
          emit_err_str(errbuf, "od: write error\n")
          return 1i32
        }
        return 0i32
      }
      return 1i32
    }

    // Streaming fallback for > MAX_PREOPEN file operands
    let mut fi: i64 = first_file
    while fi < argc {
      let an: i64 = cli_arg_bytes(fi as usize, arg)
      if an < 0i64 || an >= (MAX_ARG as i64) {
        emit_err_str(errbuf, "od: path too long\n")
        return 1i32
      }
      let plen: usize = an as usize
      let is_stdin: bool = plen == 1usize && arg[0] == 45u8
      let mut fd: i64 = -2i64
      if !is_stdin && plen <= arg.len() {
        fd = open_readonly(arg, plen)
      }
      if !is_stdin && fd < 0i64 {
        if plen <= arg.len() {
          emit_opt_arg_err(errbuf, arg, plen, ": No such file or directory or unreadable\n")
        }
        return 1i32
      }
      if !(nspecs_ok >= 1usize && nspecs_ok <= spec_kinds.len() && nspecs_ok <= spec_sizes.len()) {
        if !is_stdin { let _cl: i32 = close_fd(fd as i32) }
        return 1i32
      }
      let st: i32 = process_fd(
        fd, in_buf, blk, bpos_box, prev_blk, flags_box,
        addr_box, skip_box, rem_box, has_limit, addr_base, verbose, has_spec_c,
        nspecs_ok, spec_kinds, spec_sizes,
        t_a, t_c, t_o1, t_d1, t_u1, t_x1,
        line, out_buf, opos_box, limbs, len_box, digs, tmp
      )
      if !is_stdin {
        let _cl: i32 = close_fd(fd as i32)
      }
      if st == -1i32 {
        if is_stdin {
          emit_err_str(errbuf, "od: stdin: read error\n")
        } else if plen <= arg.len() {
          emit_opt_arg_err(errbuf, arg, plen, ": read error\n")
        }
        return 1i32
      }
      if st == -2i32 {
        emit_err_str(errbuf, "od: write error\n")
        return 1i32
      }
      fi = fi + 1i64
    }
    if skip_box[0] > 0u64 {
      emit_err_str(errbuf, "od: cannot skip past end of input\n")
      return 1i32
    }
    if nspecs_ok >= 1usize && nspecs_ok <= spec_kinds.len() && nspecs_ok <= spec_sizes.len() {
      if !finalize_dump(
        blk, bpos_box, prev_blk, flags_box, addr_box, had_skip, addr_base, verbose,
        nspecs_ok, spec_kinds, spec_sizes,
        t_a, t_c, t_o1, t_d1, t_u1, t_x1,
        line, out_buf, opos_box, limbs, len_box, digs, tmp
      ) {
        emit_err_str(errbuf, "od: write error\n")
        return 1i32
      }
      return 0i32
    }
    return 1i32
  }
}
