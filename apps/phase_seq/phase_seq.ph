// phase_seq: Pure safe Phase streaming replacement for Apple BSD /usr/bin/seq.
// Features:
//   - Apple /usr/bin/seq parity under LC_ALL=C:
//       seq LAST, seq FIRST LAST, seq FIRST INCR LAST (integers, decimals, scientific notation,
//       negative operands without '--', descending negative increments),
//       -s/--separator <str>, -t/--terminator <str> (ANSI C89 escapes: \a \b \f \n \r \t \v
//       \\ \' \" \? \xHH \OOO \0; Apple trailing separator semantics),
//       -w/--fixed-width (equal-width zero padding matching Apple; switches to %e when any
//       endpoint uses exponent notation; ignored when -f is given),
//       -f/--format <fmt> (single printf float conversion: flags - + ' ' # 0, width, .prec,
//       conversions f F e E g G, literal text, %%, ANSI C89 escapes; fails closed on unsupported),
//       bundled short options (-ws,, -wf%.1f), '--' end-of-options, '--help' (rc=0, stdout).
//   - Exact pure-Phase IEEE-754 f64 decimal conversion (base-10^9 bignum, zero libm, zero snprintf)
//     with exact round-half-to-even rounding and Apple macOS libSystem %g trailing-zero parity on
//     exact half-way round-down ties (e.g. 1000005 -> 1.00000e+06).
//   - Strict O(1) flat RSS streaming (64 KiB output buffer in one Phase region).
//   - Fast integer path with 2-digit lookup table for default %g integer sequences (including
//     exact e+06 formatting and Apple post-loop duplicate-last rule on seq 1 5000000).
//   - fail-closed (rc != 0, stdout=0 B, plain-ASCII NO_COLOR=1 clean stderr) on invalid
//     options, missing flag arguments, 0 or >3 operands, zero increment, wrong-sign increment,
//     empty/whitespace/non-numeric operands, NaN/Inf/-Inf, and invalid/unsupported -f formats.
//   - Zero unsafe, zero shell execution, 1 minimal 1-fn extern "C" POSIX I/O block (write),
//     zero unproven phasec verify contracts, /usr/lib/libSystem.B.dylib only.

// ---------- Low-level buffer & POSIX write helpers (100% BCE-elided) ----------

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

fn b_push_bytes(out: &mut [u8], pos: usize, src: &[u8], off: usize, end: usize) -> usize
  requires off <= end
  requires end <= src.len()
{
  let mut p: usize = pos
  let mut s: usize = off
  while s < end {
    if p < out.len() {
      out[p] = src[s]
      p = p + 1usize
    } else {
      break
    }
    s = s + 1usize
  }
  return p
}

fn str_eq_range(buf: &[u8], off: usize, end: usize, s: str) -> bool
  requires off <= end
  requires end <= buf.len()
{
  if end - off != s.len() {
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

fn starts_with_str(buf: &[u8], len: usize, s: str) -> bool
  requires len <= buf.len()
{
  let sn: usize = s.len()
  if len < sn {
    return false
  }
  let mut i: usize = 0usize
  while i < sn {
    if buf[i] != str_byte(s, i) {
      return false
    }
    i = i + 1usize
  }
  return true
}

fn write_all_fd(fd: i32, buf: &[u8], off: usize, len: usize) -> bool
  requires off <= buf.len()
  requires len <= buf.len()
{
  if off + len > buf.len() {
    return false
  }
  let end: usize = off + len
  let mut done: usize = 0usize
  while done < len {
    let idx: usize = off + done
    let wn: i64 = if fd == 1i32 {
      write_stdout_bytes(&buf[idx..end])
    } else {
      write_stderr_bytes(&buf[idx..end])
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

fn flush_out(out: &[u8], pos_box: &mut [usize]) -> bool
  requires pos_box.len() >= 1usize
{
  let p: usize = pos_box[0usize]
  if p == 0usize {
    return true
  }
  if p <= out.len() {
    let ok: bool = write_all_fd(1i32, out, 0usize, p)
    pos_box[0usize] = 0usize
    return ok
  }
  pos_box[0usize] = 0usize
  return false
}

fn emit_byte(out: &mut [u8], pos_box: &mut [usize], ch: u8) -> bool
  requires out.len() >= 1usize
  requires pos_box.len() >= 1usize
{
  let mut p: usize = pos_box[0usize]
  if p >= out.len() {
    if !flush_out(out, pos_box) {
      return false
    }
    p = 0usize
  }
  if p < out.len() {
    out[p] = ch
    pos_box[0usize] = p + 1usize
    return true
  }
  return false
}

fn emit_slice(out: &mut [u8], pos_box: &mut [usize], src: &[u8], off: usize, len: usize) -> bool
  requires out.len() >= 1usize
  requires pos_box.len() >= 1usize
  requires off <= src.len()
  requires len <= src.len()
{
  if off + len > src.len() {
    return false
  }
  let cap: usize = out.len()
  let mut done: usize = 0usize
  while done < len {
    let mut p: usize = pos_box[0usize]
    if p >= cap {
      if !flush_out(out, pos_box) {
        return false
      }
      p = 0usize
    }
    let avail: usize = cap - p
    let rem: usize = len - done
    let chunk: usize = if rem < avail { rem } else { avail }
    let mut i: usize = 0usize
    while i < chunk {
      let di: usize = p + i
      let si: usize = off + done + i
      if di < out.len() && si < src.len() {
        out[di] = src[si]
      }
      i = i + 1usize
    }
    pos_box[0usize] = p + chunk
    done = done + chunk
  }
  return true
}

fn emit_repeat_byte(out: &mut [u8], pos_box: &mut [usize], ch: u8, count: usize) -> bool
  requires out.len() >= 1usize
  requires pos_box.len() >= 1usize
{
  let cap: usize = out.len()
  let mut rem: usize = count
  while rem > 0usize {
    let mut p: usize = pos_box[0usize]
    if p >= cap {
      if !flush_out(out, pos_box) {
        return false
      }
      p = 0usize
    }
    let avail: usize = cap - p
    let chunk: usize = if rem < avail { rem } else { avail }
    let mut i: usize = 0usize
    while i < chunk {
      let di: usize = p + i
      if di < out.len() {
        out[di] = ch
      }
      i = i + 1usize
    }
    pos_box[0usize] = p + chunk
    rem = rem - chunk
  }
  return true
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

fn emit_usage_err(errbuf: &mut [u8]) {
  emit_err_str(errbuf, "usage: phase_seq [-w] [-f format] [-s string] [-t string] [first [incr]] last\n")
}

fn emit_help_stdout(buf: &mut [u8]) -> bool {
  let mut p: usize = 0usize
  p = b_push_str(buf, p, "usage: phase_seq [-w] [-f format] [-s string] [-t string] [first [incr]] last\n\n")
  p = b_push_str(buf, p, "Print sequences of numbers (Apple BSD seq parity, LC_ALL=C).\n\n")
  p = b_push_str(buf, p, "Options:\n")
  p = b_push_str(buf, p, "  -f format, --format format         printf-style format (f, F, e, E, g, G, %%)\n")
  p = b_push_str(buf, p, "  -s string, --separator string      separator after each number (default \\n)\n")
  p = b_push_str(buf, p, "  -t string, --terminator string     terminator after the sequence\n")
  p = b_push_str(buf, p, "  -w                                 pad with leading zeros to equal width\n")
  p = b_push_str(buf, p, "  --                                 end of options\n")
  p = b_push_str(buf, p, "  --help                             print this help and exit\n")
  if p <= buf.len() {
    return write_all_fd(1i32, buf, 0usize, p)
  }
  return false
}

fn emit_invalid_opt(errbuf: &mut [u8], ch: u8) {
  let mut p: usize = 0usize
  p = b_push_str(errbuf, p, "phase_seq: invalid option -- ")
  p = b_push(errbuf, p, ch)
  p = b_push(errbuf, p, '\n' as u8)
  if p <= errbuf.len() {
    write_errbuf(errbuf, p)
  }
  emit_usage_err(errbuf)
}

fn emit_unrec_opt(errbuf: &mut [u8], arg: &[u8], len: usize)
  requires len <= arg.len()
{
  let mut p: usize = 0usize
  p = b_push_str(errbuf, p, "phase_seq: unrecognized option `")
  p = b_push_bytes(errbuf, p, arg, 0usize, len)
  p = b_push_str(errbuf, p, "'\n")
  if p <= errbuf.len() {
    write_errbuf(errbuf, p)
  }
  emit_usage_err(errbuf)
}

fn emit_missing_opt_arg(errbuf: &mut [u8], ch: u8) {
  let mut p: usize = 0usize
  p = b_push_str(errbuf, p, "phase_seq: option requires an argument -- ")
  p = b_push(errbuf, p, ch)
  p = b_push(errbuf, p, '\n' as u8)
  if p <= errbuf.len() {
    write_errbuf(errbuf, p)
  }
  emit_usage_err(errbuf)
}

fn emit_invalid_num(errbuf: &mut [u8], arg: &[u8], len: usize)
  requires len <= arg.len()
{
  let mut p: usize = 0usize
  p = b_push_str(errbuf, p, "phase_seq: invalid floating point argument: ")
  p = b_push_bytes(errbuf, p, arg, 0usize, len)
  p = b_push(errbuf, p, '\n' as u8)
  if p <= errbuf.len() {
    write_errbuf(errbuf, p)
  }
}

fn emit_invalid_fmt(errbuf: &mut [u8], arg: &[u8], len: usize)
  requires len <= arg.len()
{
  let mut p: usize = 0usize
  p = b_push_str(errbuf, p, "phase_seq: invalid format string: `")
  p = b_push_bytes(errbuf, p, arg, 0usize, len)
  p = b_push_str(errbuf, p, "'\n")
  if p <= errbuf.len() {
    write_errbuf(errbuf, p)
  }
}

// ---------- Escape decoding (ANSI C89, matching Apple seq) ----------

fn hex_digit_val(ch: u8) -> i32 {
  if ch >= ('0' as u8) && ch <= ('9' as u8) {
    return (ch - ('0' as u8)) as i32
  }
  if ch >= ('a' as u8) && ch <= ('f' as u8) {
    return 10i32 + (ch - ('a' as u8)) as i32
  }
  if ch >= ('A' as u8) && ch <= ('F' as u8) {
    return 10i32 + (ch - ('A' as u8)) as i32
  }
  return -1i32
}

// Decodes ANSI C89 escape sequences from src[off..end] into dst[0..].
// Stops at decoded NUL (\0 / \x00), matching Apple C-string semantics.
// Returns output byte count.
fn unescape_cstr(src: &[u8], off: usize, end: usize, dst: &mut [u8]) -> usize
  requires off <= end
  requires end <= src.len()
{
  let mut i: usize = off
  let mut out: usize = 0usize
  while i < end && out < dst.len() {
    let ch: u8 = src[i]
    if ch == ('\\' as u8) {
      if i + 1usize >= end {
        dst[out] = '\\' as u8
        out = out + 1usize
        break
      }
      let nx: u8 = src[i + 1usize]
      if nx == ('a' as u8) {
        dst[out] = 7u8
        out = out + 1usize
        i = i + 2usize
      } else if nx == ('b' as u8) {
        dst[out] = 8u8
        out = out + 1usize
        i = i + 2usize
      } else if nx == ('f' as u8) {
        dst[out] = 12u8
        out = out + 1usize
        i = i + 2usize
      } else if nx == ('n' as u8) {
        dst[out] = '\n' as u8
        out = out + 1usize
        i = i + 2usize
      } else if nx == ('r' as u8) {
        dst[out] = '\r' as u8
        out = out + 1usize
        i = i + 2usize
      } else if nx == ('t' as u8) {
        dst[out] = '\t' as u8
        out = out + 1usize
        i = i + 2usize
      } else if nx == ('v' as u8) {
        dst[out] = 11u8
        out = out + 1usize
        i = i + 2usize
      } else if nx == ('\\' as u8) {
        dst[out] = '\\' as u8
        out = out + 1usize
        i = i + 2usize
      } else if nx == ('\'' as u8) {
        dst[out] = '\'' as u8
        out = out + 1usize
        i = i + 2usize
      } else if nx == ('"' as u8) {
        dst[out] = '"' as u8
        out = out + 1usize
        i = i + 2usize
      } else if nx == ('?' as u8) {
        dst[out] = '?' as u8
        out = out + 1usize
        i = i + 2usize
      } else if nx == ('x' as u8) {
        let mut p: usize = i + 2usize
        let mut val: i32 = 0i32
        let mut cnt: usize = 0usize
        while p < end && cnt < 2usize {
          let hv: i32 = hex_digit_val(src[p])
          if hv < 0i32 {
            break
          }
          val = val * 16i32 + hv
          p = p + 1usize
          cnt = cnt + 1usize
        }
        if cnt == 0usize {
          dst[out] = '\\' as u8
          out = out + 1usize
          i = i + 1usize
        } else {
          if val == 0i32 {
            break
          }
          dst[out] = (val & 255i32) as u8
          out = out + 1usize
          i = p
        }
      } else if nx >= ('0' as u8) && nx <= ('7' as u8) {
        let mut p: usize = i + 1usize
        let mut val: i32 = 0i32
        let mut cnt: usize = 0usize
        while p < end && cnt < 3usize {
          let c: u8 = src[p]
          if c < ('0' as u8) || c > ('7' as u8) {
            break
          }
          val = val * 8i32 + (c - ('0' as u8)) as i32
          p = p + 1usize
          cnt = cnt + 1usize
        }
        if val == 0i32 {
          break
        }
        dst[out] = (val & 255i32) as u8
        out = out + 1usize
        i = p
      } else {
        // Unknown escape: emit backslash and next byte verbatim (matching Apple)
        dst[out] = '\\' as u8
        out = out + 1usize
        i = i + 1usize
      }
    } else if ch == 0u8 {
      break
    } else {
      dst[out] = ch
      out = out + 1usize
      i = i + 1usize
    }
  }
  return out
}

// ---------- Strict numeric parser (rejects empty/ws/NaN/Inf/hex/junk) ----------

fn is_neg_num_arg(buf: &[u8], len: usize) -> bool
  requires len <= buf.len()
{
  if len < 2usize {
    return false
  }
  if buf[0usize] != ('-' as u8) {
    return false
  }
  let c1: u8 = buf[1usize]
  if c1 >= ('0' as u8) && c1 <= ('9' as u8) {
    return true
  }
  if c1 == ('.' as u8) && len >= 3usize {
    let c2: u8 = buf[2usize]
    if c2 >= ('0' as u8) && c2 <= ('9' as u8) {
      return true
    }
  }
  return false
}

fn pow10_f64(exp: i32) -> f64 {
  if exp == 0i32 {
    return 1.0f64
  }
  let mut neg: bool = false
  let mut e: i32 = exp
  if e < 0i32 {
    neg = true
    e = -e
  }
  let mut base: f64 = 10.0f64
  let mut acc: f64 = 1.0f64
  while e > 0i32 {
    if (e & 1i32) != 0i32 {
      acc = acc * base
    }
    e = e / 2i32
    if e > 0i32 {
      base = base * base
    }
  }
  if neg {
    return 1.0f64 / acc
  }
  return acc
}

// Parses decimal float from src[0..len].
// Outputs into out_f64[0], out_i64[0], out_is_int[0], out_sig_frac[0].
// Returns true on valid finite decimal number, false otherwise.
fn parse_number(
  src: &[u8],
  len: usize,
  out_f64: &mut [f64],
  out_i64: &mut [i64],
  out_is_int: &mut [bool],
  out_sig_frac: &mut [i32]
) -> bool
  requires len <= src.len()
  requires out_f64.len() >= 1usize
  requires out_i64.len() >= 1usize
  requires out_is_int.len() >= 1usize
  requires out_sig_frac.len() >= 1usize
{
  if len == 0usize {
    return false
  }
  let mut i: usize = 0usize
  let mut neg: bool = false
  if src[i] == ('-' as u8) {
    neg = true
    i = i + 1usize
  } else if src[i] == ('+' as u8) {
    i = i + 1usize
  }
  if i >= len {
    return false
  }

  let mut saw_digit: bool = false
  let mut saw_dot: bool = false
  let mut saw_exp: bool = false
  let mut int_acc: i64 = 0i64
  let mut int_ok: bool = true
  let mut frac_digits: i32 = 0i32
  let mut last_nonzero_frac: i32 = 0i32
  let mut acc_f: f64 = 0.0f64
  let mut sig_count: i32 = 0i32
  let mut dec_exp: i32 = 0i32
  let mut saw_nonzero: bool = false

  while i < len {
    let ch: u8 = src[i]
    if ch >= ('0' as u8) && ch <= ('9' as u8) {
      let d: i32 = (ch - ('0' as u8)) as i32
      saw_digit = true
      if !saw_dot {
        if int_ok {
          if int_acc <= 99999999999999i64 {
            int_acc = int_acc * 10i64 + (d as i64)
          } else {
            int_ok = false
          }
        }
        if saw_nonzero || d != 0i32 {
          saw_nonzero = true
          if sig_count < 18i32 {
            acc_f = acc_f * 10.0f64 + (d as f64)
            sig_count = sig_count + 1i32
          } else {
            dec_exp = dec_exp + 1i32
          }
        }
      } else {
        frac_digits = frac_digits + 1i32
        if d != 0i32 {
          last_nonzero_frac = frac_digits
        }
        if !saw_nonzero && d == 0i32 {
          dec_exp = dec_exp - 1i32
        } else {
          saw_nonzero = true
          if sig_count < 18i32 {
            acc_f = acc_f * 10.0f64 + (d as f64)
            sig_count = sig_count + 1i32
            dec_exp = dec_exp - 1i32
          }
        }
      }
      i = i + 1usize
    } else if ch == ('.' as u8) && !saw_dot {
      saw_dot = true
      i = i + 1usize
    } else {
      break
    }
  }

  if !saw_digit {
    return false
  }

  let mut exp_val: i32 = 0i32
  if i < len && (src[i] == ('e' as u8) || src[i] == ('E' as u8)) {
    saw_exp = true
    i = i + 1usize
    let mut exp_neg: bool = false
    if i < len {
      if src[i] == ('-' as u8) {
        exp_neg = true
        i = i + 1usize
      } else if src[i] == ('+' as u8) {
        i = i + 1usize
      }
    }
    let mut saw_edig: bool = false
    while i < len {
      let ch: u8 = src[i]
      if ch >= ('0' as u8) && ch <= ('9' as u8) {
        saw_edig = true
        if exp_val < 10000i32 {
          exp_val = exp_val * 10i32 + (ch - ('0' as u8)) as i32
        }
        i = i + 1usize
      } else {
        break
      }
    }
    if !saw_edig {
      return false
    }
    if exp_neg {
      exp_val = -exp_val
    }
  }

  if i != len {
    return false
  }

  let total_exp: i32 = dec_exp + exp_val
  if saw_nonzero && total_exp > 308i32 {
    return false
  }

  let mut v: f64 = 0.0f64
  if saw_nonzero {
    if total_exp < -324i32 {
      v = 0.0f64
    } else if total_exp >= 0i32 {
      if total_exp <= 308i32 {
        v = acc_f * pow10_f64(total_exp)
      } else {
        return false
      }
    } else {
      let abs_e: i32 = -total_exp
      if abs_e <= 308i32 {
        v = acc_f / pow10_f64(abs_e)
      } else {
        let p1: i32 = 300i32
        let p2: i32 = abs_e - 300i32
        if p2 <= 308i32 {
          v = (acc_f / pow10_f64(p1)) / pow10_f64(p2)
        } else {
          v = 0.0f64
        }
      }
    }
  }

  // Reject Inf / NaN produced by overflow near 1e308
  if v != v || v > 1.7976931348623157e308f64 {
    return false
  }
  if neg {
    v = -v
  }

  let is_pure_int: bool = !saw_dot && !saw_exp && int_ok
  let mut iv: i64 = int_acc
  if neg {
    iv = -iv
  }

  let mut sig_frac: i32 = last_nonzero_frac
  if saw_exp {
    let eff: i32 = last_nonzero_frac - exp_val
    if eff > 0i32 {
      sig_frac = eff
    } else {
      sig_frac = 0i32
    }
  }
  if sig_frac > 100i32 {
    sig_frac = 100i32
  }

  out_f64[0usize] = v
  out_i64[0usize] = iv
  out_is_int[0usize] = is_pure_int
  out_sig_frac[0usize] = sig_frac
  return true
}

// ---------- Printf float format parser ----------

fn parse_format_spec(
  src: &[u8],
  len: usize,
  prefix: &mut [u8],
  suffix: &mut [u8],
  meta: &mut [i32]
) -> bool
  requires len <= src.len()
  requires meta.len() >= 10usize
{
  // meta layout:
  //   0: prefix_len
  //   1: suffix_len
  //   2: flags bitmask (1=left '-', 2=plus '+', 4=space ' ', 8=alt '#', 16=zero '0')
  //   3: width (0..=65536)
  //   4: has_prec (0 or 1)
  //   5: prec (0..=200)
  //   6: conv byte ('f','F','e','E','g','G')
  let mut i: usize = 0usize
  let mut p_len: usize = 0usize
  let mut s_len: usize = 0usize
  let mut saw_conv: bool = false
  let mut flags: i32 = 0i32
  let mut width: i32 = 0i32
  let mut has_prec: i32 = 0i32
  let mut prec: i32 = 6i32
  let mut conv: i32 = 0i32

  region r {
    let mut tmp = alloc<u8>(4096usize) in r
    let tlen: usize = unescape_cstr(src, 0usize, len, tmp)
    if tlen > 4096usize {
      return false
    }
    while i < tlen {
      let ch: u8 = tmp[i]
      if ch == ('%' as u8) {
        if i + 1usize >= tlen {
          return false
        }
        if tmp[i + 1usize] == ('%' as u8) {
          if !saw_conv {
            if p_len >= prefix.len() {
              return false
            }
            prefix[p_len] = '%' as u8
            p_len = p_len + 1usize
          } else {
            if s_len >= suffix.len() {
              return false
            }
            suffix[s_len] = '%' as u8
            s_len = s_len + 1usize
          }
          i = i + 2usize
        } else {
          if saw_conv {
            return false
          }
          saw_conv = true
          i = i + 1usize
          // Flags
          while i < tlen {
            let fc: u8 = tmp[i]
            if fc == ('-' as u8) {
              flags = flags | 1i32
              i = i + 1usize
            } else if fc == ('+' as u8) {
              flags = flags | 2i32
              i = i + 1usize
            } else if fc == (' ' as u8) {
              flags = flags | 4i32
              i = i + 1usize
            } else if fc == ('#' as u8) {
              flags = flags | 8i32
              i = i + 1usize
            } else if fc == ('0' as u8) {
              flags = flags | 16i32
              i = i + 1usize
            } else {
              break
            }
          }
          // Width
          while i < tlen {
            let wc: u8 = tmp[i]
            if wc >= ('0' as u8) && wc <= ('9' as u8) {
              width = width * 10i32 + (wc - ('0' as u8)) as i32
              if width > 65536i32 {
                return false
              }
              i = i + 1usize
            } else {
              break
            }
          }
          // Precision
          if i < tlen && tmp[i] == ('.' as u8) {
            has_prec = 1i32
            prec = 0i32
            i = i + 1usize
            while i < tlen {
              let pc: u8 = tmp[i]
              if pc >= ('0' as u8) && pc <= ('9' as u8) {
                prec = prec * 10i32 + (pc - ('0' as u8)) as i32
                if prec > 200i32 {
                  return false
                }
                i = i + 1usize
              } else {
                break
              }
            }
          }
          if i >= tlen {
            return false
          }
          let cc: u8 = tmp[i]
          if cc != ('f' as u8) && cc != ('F' as u8) && cc != ('e' as u8) && cc != ('E' as u8) && cc != ('g' as u8) && cc != ('G' as u8) {
            return false
          }
          conv = cc as i32
          i = i + 1usize
        }
      } else {
        if !saw_conv {
          if p_len >= prefix.len() {
            return false
          }
          prefix[p_len] = ch
          p_len = p_len + 1usize
        } else {
          if s_len >= suffix.len() {
            return false
          }
          suffix[s_len] = ch
          s_len = s_len + 1usize
        }
        i = i + 1usize
      }
    }
  }

  if !saw_conv {
    return false
  }
  // C printf rules: '-' overrides '0'; '+' overrides ' '
  if (flags & 1i32) != 0i32 {
    flags = flags & (31i32 - 16i32)
  }
  if (flags & 2i32) != 0i32 {
    flags = flags & (31i32 - 4i32)
  }
  meta[0usize] = p_len as i32
  meta[1usize] = s_len as i32
  meta[2usize] = flags
  meta[3usize] = width
  meta[4usize] = has_prec
  meta[5usize] = prec
  meta[6usize] = conv
  return true
}

// ---------- Exact IEEE-754 f64 -> decimal digits (base 10^9 bignum) ----------

fn bn_mul_u32(limbs: &mut [i64], len_box: &mut [usize], mul: i64)
  requires len_box.len() >= 1usize
{
  let mut carry: i64 = 0i64
  let n: usize = len_box[0usize]
  let mut i: usize = 0usize
  while i < n && i < limbs.len() {
    let cur: i64 = limbs[i] * mul + carry
    limbs[i] = cur % 1000000000i64
    carry = cur / 1000000000i64
    i = i + 1usize
  }
  while carry > 0i64 && i < limbs.len() {
    limbs[i] = carry % 1000000000i64
    carry = carry / 1000000000i64
    i = i + 1usize
  }
  len_box[0usize] = i
}

fn bn_mul_pow2(limbs: &mut [i64], len_box: &mut [usize], pow2: i32)
  requires len_box.len() >= 1usize
{
  let mut e: i32 = pow2
  while e >= 29i32 {
    bn_mul_u32(limbs, len_box, 536870912i64)
    e = e - 29i32
  }
  if e > 0i32 {
    let mut m: i64 = 1i64
    let mut k: i32 = 0i32
    while k < e {
      m = m * 2i64
      k = k + 1i32
    }
    bn_mul_u32(limbs, len_box, m)
  }
}

fn bn_mul_pow5(limbs: &mut [i64], len_box: &mut [usize], pow5: i32)
  requires len_box.len() >= 1usize
{
  let mut e: i32 = pow5
  while e >= 12i32 {
    bn_mul_u32(limbs, len_box, 244140625i64)
    e = e - 12i32
  }
  if e > 0i32 {
    let mut m: i64 = 1i64
    let mut k: i32 = 0i32
    while k < e {
      m = m * 5i64
      k = k + 1i32
    }
    bn_mul_u32(limbs, len_box, m)
  }
}

// Writes exact base-10 digits of bignum (most-significant first) into digits[0..].
// Returns total digit count.
fn bn_to_digits(limbs: &[i64], nlimbs: usize, digits: &mut [u8]) -> usize
  requires nlimbs <= limbs.len()
{
  if nlimbs == 0usize {
    if digits.len() >= 1usize {
      digits[0usize] = 0u8
      return 1usize
    }
    return 0usize
  }
  let mut out: usize = 0usize
  let top_idx: usize = nlimbs - 1usize
  if top_idx < limbs.len() {
    let mut v: i64 = limbs[top_idx]
    let mut tmp_pos: usize = 0usize
    region r {
      let mut tmp = alloc<u8>(16usize) in r
      if v == 0i64 {
        tmp[0usize] = 0u8
        tmp_pos = 1usize
      } else {
        while v > 0i64 && tmp_pos < tmp.len() {
          tmp[tmp_pos] = (v % 10i64) as u8
          v = v / 10i64
          tmp_pos = tmp_pos + 1usize
        }
      }
      let mut k: usize = tmp_pos
      while k > 0usize && out < digits.len() {
        k = k - 1usize
        if k < tmp.len() {
          digits[out] = tmp[k]
          out = out + 1usize
        }
      }
    }
  }
  let mut li: usize = top_idx
  while li > 0usize {
    li = li - 1usize
    if li < limbs.len() {
      let mut v: i64 = limbs[li]
      let mut div: i64 = 100000000i64
      let mut d: usize = 0usize
      while d < 9usize && out < digits.len() {
        let q: i64 = v / div
        digits[out] = q as u8
        v = v - q * div
        div = div / 10i64
        out = out + 1usize
        d = d + 1usize
      }
    }
  }
  return out
}

// Rounds digits[0..ndig] (with decimal point after digit 0, representing d[0].d[1]... * 10^exp10)
// to `keep` significant digits using IEEE round-half-to-even.
// Outputs: rounded digits in digits[0..keep], new exp10 in exp_box[0],
// exact_half_down_zero in tie_box[0] (matches macOS libSystem %g quirk!).
fn round_half_even(
  digits: &mut [u8],
  ndig: usize,
  keep: usize,
  exp_box: &mut [i32],
  tie_box: &mut [bool]
)
  requires ndig <= digits.len()
  requires exp_box.len() >= 1usize
  requires tie_box.len() >= 1usize
{
  tie_box[0usize] = false
  if keep >= ndig {
    return
  }
  let mut round_up: bool = false
  if keep < ndig {
    let next_d: u8 = digits[keep]
    if next_d > 5u8 {
      round_up = true
    } else if next_d == 5u8 {
      let mut any_tail: bool = false
      let mut j: usize = keep + 1usize
      while j < ndig {
        if digits[j] != 0u8 {
          any_tail = true
          break
        }
        j = j + 1usize
      }
      if any_tail {
        round_up = true
      } else if keep > 0usize {
        let last_kept: u8 = digits[keep - 1usize]
        if (last_kept & 1u8) != 0u8 {
          round_up = true
        } else {
          // Exact .5 tie rounded DOWN to even digit!
          if last_kept == 0u8 {
            tie_box[0usize] = true
          }
        }
      }
    }
  }
  if round_up {
    let mut k: usize = keep
    let mut carry: bool = true
    while k > 0usize && carry {
      k = k - 1usize
      let nv: u8 = digits[k] + 1u8
      if nv >= 10u8 {
        digits[k] = 0u8
      } else {
        digits[k] = nv
        carry = false
      }
    }
    if carry {
      // Shift right: 999...9 -> 1000...0, exp10 += 1
      let mut s: usize = keep
      while s > 0usize {
        s = s - 1usize
        if s + 1usize < digits.len() {
          digits[s + 1usize] = digits[s]
        }
      }
      if digits.len() >= 1usize {
        digits[0usize] = 1u8
      }
      exp_box[0usize] = exp_box[0usize] + 1i32
    }
  }
}

// Formats finite f64 `raw_x` according to printf spec meta[0..7] into out_buf/pos_box.
// If is_default_g is true, applies exact macOS libSystem %g trailing-zero parity on exact
// half-way round-down ties when switching to exponent notation.
fn emit_formatted_f64(
  raw_x: f64,
  prefix: &[u8],
  suffix: &[u8],
  meta: &[i32],
  out: &mut [u8],
  pos_box: &mut [usize]
) -> bool
  requires meta.len() >= 10usize
  requires out.len() >= 1usize
  requires pos_box.len() >= 1usize
{
  let p_len: usize = meta[0usize] as usize
  let s_len: usize = meta[1usize] as usize
  let flags: i32 = meta[2usize]
  let width: usize = meta[3usize] as usize
  let prec_in: i32 = meta[5usize]
  let conv_i: i32 = meta[6usize]
  let left: bool = (flags & 1i32) != 0i32
  let plus: bool = (flags & 2i32) != 0i32
  let space: bool = (flags & 4i32) != 0i32
  let alt: bool = (flags & 8i32) != 0i32
  let zero_pad: bool = (flags & 16i32) != 0i32
  let upper: bool = conv_i == ('F' as i32) || conv_i == ('E' as i32) || conv_i == ('G' as i32)
  let exp_char: u8 = if upper { 'E' as u8 } else { 'e' as u8 }

  let neg: bool = raw_x < 0.0f64
  let mut x: f64 = if neg { -raw_x } else { raw_x }

  if p_len > 0usize && p_len <= prefix.len() {
    if !emit_slice(out, pos_box, prefix, 0usize, p_len) {
      return false
    }
  }

  let mut sign_ch: u8 = 0u8
  if neg {
    sign_ch = '-' as u8
  } else if plus {
    sign_ch = '+' as u8
  } else if space {
    sign_ch = ' ' as u8
  }

  // Exact IEEE-754 decomposition into (digits[0..ndig], exp10)
  // For x == 0.0: digits = [0], ndig = 1, exp10 = 0
  region r {
    let mut digits = alloc<u8>(1200usize) in r
    let mut body = alloc<u8>(512usize) in r
    let mut exp_box = alloc<i32>(1usize) in r
    let mut tie_box = alloc<bool>(1usize) in r
    let mut limbs = alloc<i64>(160usize) in r
    let mut len_box = alloc<usize>(1usize) in r

    let mut ndig: usize = 1usize
    let mut exp10: i32 = 0i32
    let mut is_zero: bool = x == 0.0f64
    digits[0usize] = 0u8

    if !is_zero {
      // Exact normalization using powers of 2 (zero rounding error!)
      let mut e2: i32 = 0i32
      let mut m: f64 = x
      while m >= 1.8446744073709552e19f64 {
        m = m / 1.8446744073709552e19f64
        e2 = e2 + 64i32
      }
      while m >= 2.0f64 {
        m = m * 0.5f64
        e2 = e2 + 1i32
      }
      while m < 5.421010862427522e-20f64 {
        m = m * 1.8446744073709552e19f64
        e2 = e2 - 64i32
      }
      while m < 1.0f64 {
        m = m * 2.0f64
        e2 = e2 - 1i32
      }
      let scaled: f64 = m * 4503599627370496.0f64
      let mant: i64 = scaled as i64
      let shift: i32 = e2 - 52i32

      // x = mant * 2^shift exactly!
      limbs[0usize] = mant % 1000000000i64
      limbs[1usize] = mant / 1000000000i64
      len_box[0usize] = if limbs[1usize] > 0i64 { 2usize } else { 1usize }
      if shift >= 0i32 {
        bn_mul_pow2(limbs, len_box, shift)
        let nl1: usize = len_box[0usize]
        if nl1 <= limbs.len() {
          ndig = bn_to_digits(limbs, nl1, digits)
        }
        exp10 = (ndig as i32) - 1i32
      } else {
        // x = mant * 5^(-shift) * 10^shift
        let p5: i32 = -shift
        bn_mul_pow5(limbs, len_box, p5)
        let nl2: usize = len_box[0usize]
        if nl2 <= limbs.len() {
          ndig = bn_to_digits(limbs, nl2, digits)
        }
        exp10 = (ndig as i32) - 1i32 - p5
      }
    }

    // Choose effective mode: 'f' or 'e'
    let is_g: bool = conv_i == ('g' as i32) || conv_i == ('G' as i32)
    let is_e: bool = conv_i == ('e' as i32) || conv_i == ('E' as i32)
    let mut use_exp: bool = is_e
    let mut frac_prec: i32 = prec_in
    let mut strip_zeros: bool = false
    let mut keep_tie_zero: bool = false

    if is_g {
      let mut p_sig: i32 = prec_in
      if p_sig == 0i32 {
        p_sig = 1i32
      }
      // First round to p_sig significant digits to determine exponent threshold
      exp_box[0usize] = exp10
      let mut g_ndig: usize = ndig
      if (p_sig as usize) < g_ndig && g_ndig <= digits.len() {
        round_half_even(digits, g_ndig, p_sig as usize, exp_box, tie_box)
        g_ndig = p_sig as usize
      }
      exp10 = exp_box[0usize]
      ndig = g_ndig
      keep_tie_zero = tie_box[0usize]
      if exp10 < -4i32 || exp10 >= p_sig {
        use_exp = true
        frac_prec = p_sig - 1i32
      } else {
        use_exp = false
        frac_prec = p_sig - 1i32 - exp10
      }
      strip_zeros = !alt
    } else if use_exp {
      let keep: usize = (prec_in + 1i32) as usize
      exp_box[0usize] = exp10
      if keep < ndig && ndig <= digits.len() {
        round_half_even(digits, ndig, keep, exp_box, tie_box)
        ndig = keep
      }
      exp10 = exp_box[0usize]
    } else {
      // %f / %F: keep (exp10 + 1 + prec_in) significant digits
      let total_keep_i: i32 = exp10 + 1i32 + prec_in
      if total_keep_i <= 0i32 {
        // Number rounds to 0 or 1 at the last fractional digit
        if total_keep_i == 0i32 {
          // Check if digit[0] rounds up (strictly > 0.5 or == 5 with non-zero tail;
          // tie-to-even at 0 rounds DOWN to 0!)
          let mut up: bool = false
          if ndig > 0usize && digits[0usize] > 5u8 {
            up = true
          } else if ndig > 1usize && digits[0usize] == 5u8 {
            let mut j: usize = 1usize
            while j < ndig {
              if digits[j] != 0u8 {
                up = true
                break
              }
              j = j + 1usize
            }
          }
          if up {
            digits[0usize] = 1u8
            ndig = 1usize
            exp10 = -prec_in
          } else {
            digits[0usize] = 0u8
            ndig = 1usize
            exp10 = 0i32
            is_zero = true
          }
        } else {
          digits[0usize] = 0u8
          ndig = 1usize
          exp10 = 0i32
          is_zero = true
        }
      } else {
        let keep: usize = total_keep_i as usize
        exp_box[0usize] = exp10
        if keep < ndig && ndig <= digits.len() {
          round_half_even(digits, ndig, keep, exp_box, tie_box)
          ndig = keep
        }
        exp10 = exp_box[0usize]
      }
    }

    // Build formatted numeric body (without sign/padding)
    let mut bpos: usize = 0usize
    if use_exp {
      if bpos < body.len() {
        body[bpos] = ('0' as u8) + digits[0usize]
        bpos = bpos + 1usize
      }
      if frac_prec > 0i32 || alt {
        if bpos < body.len() {
          body[bpos] = '.' as u8
          bpos = bpos + 1usize
        }
        let mut f_end: i32 = frac_prec
        if strip_zeros && !keep_tie_zero {
          while f_end > 0i32 {
            let di: usize = f_end as usize
            let dv: u8 = if di < ndig { digits[di] } else { 0u8 }
            if dv == 0u8 {
              f_end = f_end - 1i32
            } else {
              break
            }
          }
          if f_end == 0i32 && !alt {
            bpos = bpos - 1usize
          }
        }
        let mut k: i32 = 1i32
        while k <= f_end && bpos < body.len() {
          let di: usize = k as usize
          let dv: u8 = if di < ndig { digits[di] } else { 0u8 }
          body[bpos] = ('0' as u8) + dv
          bpos = bpos + 1usize
          k = k + 1i32
        }
      }
      if bpos < body.len() {
        body[bpos] = exp_char
        bpos = bpos + 1usize
      }
      let mut ev: i32 = if is_zero { 0i32 } else { exp10 }
      if ev < 0i32 {
        if bpos < body.len() {
          body[bpos] = '-' as u8
          bpos = bpos + 1usize
        }
        ev = -ev
      } else {
        if bpos < body.len() {
          body[bpos] = '+' as u8
          bpos = bpos + 1usize
        }
      }
      if ev >= 100i32 {
        let e_h: i32 = ev / 100i32
        let e_r: i32 = ev - e_h * 100i32
        let e_t: i32 = e_r / 10i32
        let e_o: i32 = e_r - e_t * 10i32
        if bpos + 2usize < body.len() {
          body[bpos] = ('0' as u8) + (e_h as u8)
          body[bpos + 1usize] = ('0' as u8) + (e_t as u8)
          body[bpos + 2usize] = ('0' as u8) + (e_o as u8)
          bpos = bpos + 3usize
        }
      } else {
        let e_t: i32 = ev / 10i32
        let e_o: i32 = ev - e_t * 10i32
        if bpos + 1usize < body.len() {
          body[bpos] = ('0' as u8) + (e_t as u8)
          body[bpos + 1usize] = ('0' as u8) + (e_o as u8)
          bpos = bpos + 2usize
        }
      }
    } else {
      // Fixed-point %f
      if is_zero || exp10 < 0i32 {
        if bpos < body.len() {
          body[bpos] = '0' as u8
          bpos = bpos + 1usize
        }
      } else {
        let int_len: i32 = exp10 + 1i32
        let mut k: i32 = 0i32
        while k < int_len && bpos < body.len() {
          let di: usize = k as usize
          let dv: u8 = if di < ndig { digits[di] } else { 0u8 }
          body[bpos] = ('0' as u8) + dv
          bpos = bpos + 1usize
          k = k + 1i32
        }
      }
      let mut f_end: i32 = frac_prec
      if f_end < 0i32 {
        f_end = 0i32
      }
      if strip_zeros {
        while f_end > 0i32 {
          let di_i: i32 = exp10 + f_end
          let dv: u8 = if is_zero || di_i < 0i32 || (di_i as usize) >= ndig {
            0u8
          } else {
            digits[di_i as usize]
          }
          if dv == 0u8 {
            f_end = f_end - 1i32
          } else {
            break
          }
        }
      }
      if f_end > 0i32 || alt {
        if bpos < body.len() {
          body[bpos] = '.' as u8
          bpos = bpos + 1usize
        }
        let mut k: i32 = 1i32
        while k <= f_end && bpos < body.len() {
          let di_i: i32 = exp10 + k
          let dv: u8 = if is_zero || di_i < 0i32 || (di_i as usize) >= ndig {
            0u8
          } else {
            digits[di_i as usize]
          }
          body[bpos] = ('0' as u8) + dv
          bpos = bpos + 1usize
          k = k + 1i32
        }
      }
    }

    let sign_len: usize = if sign_ch != 0u8 { 1usize } else { 0usize }
    let raw_len: usize = sign_len + bpos
    let pad: usize = if width > raw_len { width - raw_len } else { 0usize }

    if !left && !zero_pad && pad > 0usize {
      if !emit_repeat_byte(out, pos_box, ' ' as u8, pad) {
        return false
      }
    }
    if sign_ch != 0u8 {
      if !emit_byte(out, pos_box, sign_ch) {
        return false
      }
    }
    if !left && zero_pad && pad > 0usize {
      if !emit_repeat_byte(out, pos_box, '0' as u8, pad) {
        return false
      }
    }
    if bpos > 0usize && bpos <= body.len() {
      if !emit_slice(out, pos_box, body, 0usize, bpos) {
        return false
      }
    }
    if left && pad > 0usize {
      if !emit_repeat_byte(out, pos_box, ' ' as u8, pad) {
        return false
      }
    }
  }

  if s_len > 0usize && s_len <= suffix.len() {
    if !emit_slice(out, pos_box, suffix, 0usize, s_len) {
      return false
    }
  }
  return true
}

// ---------- Fast digit-pair table for integer default %g streaming ----------

fn init_dig_pairs(tbl: &mut [u8])
  requires tbl.len() >= 200usize
{
  let mut v: usize = 0usize
  while v < 100usize {
    let t: u8 = (v / 10usize) as u8
    let o: u8 = (v % 10usize) as u8
    let idx: usize = v * 2usize
    if idx + 1usize < tbl.len() {
      tbl[idx] = ('0' as u8) + t
      tbl[idx + 1usize] = ('0' as u8) + o
    }
    v = v + 1usize
  }
}

// Writes non-negative integer v (0 <= v < 1_000_000) followed by '\n' into out[p..].
// Caller guarantees p + 8 <= out.len(). Returns new p.
#inline
fn write_u6_nl(out: &mut [u8], pos: usize, v: i64, pairs: &[u8]) -> usize
  requires pos + 8usize <= out.len()
  requires pairs.len() >= 200usize
{
  let mut p: usize = pos
  if p + 8usize > out.len() {
    return p
  }
  if v < 10i64 {
    out[p] = ('0' as u8) + (v as u8)
    out[p + 1usize] = '\n' as u8
    return p + 2usize
  }
  if v < 100i64 {
    let idx: usize = (v as usize) * 2usize
    if idx + 1usize < pairs.len() {
      out[p] = pairs[idx]
      out[p + 1usize] = pairs[idx + 1usize]
    }
    out[p + 2usize] = '\n' as u8
    return p + 3usize
  }
  if v < 1000i64 {
    let h: i64 = v / 100i64
    let r: i64 = v - h * 100i64
    out[p] = ('0' as u8) + (h as u8)
    let idx: usize = (r as usize) * 2usize
    if idx + 1usize < pairs.len() {
      out[p + 1usize] = pairs[idx]
      out[p + 2usize] = pairs[idx + 1usize]
    }
    out[p + 3usize] = '\n' as u8
    return p + 4usize
  }
  if v < 10000i64 {
    let hi: i64 = v / 100i64
    let lo: i64 = v - hi * 100i64
    let i1: usize = (hi as usize) * 2usize
    let i2: usize = (lo as usize) * 2usize
    if i1 + 1usize < pairs.len() && i2 + 1usize < pairs.len() {
      out[p] = pairs[i1]
      out[p + 1usize] = pairs[i1 + 1usize]
      out[p + 2usize] = pairs[i2]
      out[p + 3usize] = pairs[i2 + 1usize]
    }
    out[p + 4usize] = '\n' as u8
    return p + 5usize
  }
  if v < 100000i64 {
    let a: i64 = v / 10000i64
    let rem: i64 = v - a * 10000i64
    let b: i64 = rem / 100i64
    let c: i64 = rem - b * 100i64
    out[p] = ('0' as u8) + (a as u8)
    let i1: usize = (b as usize) * 2usize
    let i2: usize = (c as usize) * 2usize
    if i1 + 1usize < pairs.len() && i2 + 1usize < pairs.len() {
      out[p + 1usize] = pairs[i1]
      out[p + 2usize] = pairs[i1 + 1usize]
      out[p + 3usize] = pairs[i2]
      out[p + 4usize] = pairs[i2 + 1usize]
    }
    out[p + 5usize] = '\n' as u8
    return p + 6usize
  }
  // 100_000 <= v < 1_000_000
  let a: i64 = v / 10000i64
  let rem: i64 = v - a * 10000i64
  let b: i64 = rem / 100i64
  let c: i64 = rem - b * 100i64
  let i0: usize = (a as usize) * 2usize
  let i1: usize = (b as usize) * 2usize
  let i2: usize = (c as usize) * 2usize
  if i0 + 1usize < pairs.len() && i1 + 1usize < pairs.len() && i2 + 1usize < pairs.len() {
    out[p] = pairs[i0]
    out[p + 1usize] = pairs[i0 + 1usize]
    out[p + 2usize] = pairs[i1]
    out[p + 3usize] = pairs[i1 + 1usize]
    out[p + 4usize] = pairs[i2]
    out[p + 5usize] = pairs[i2 + 1usize]
  }
  out[p + 6usize] = '\n' as u8
  return p + 7usize
}

// Formats 6-digit rounded mantissa q (100000 <= q <= 999999) as Apple %g e+06 line into line_buf.
// If keep_tie_zero is true (val % 100 == 5 exact half-to-even round-down), preserves trailing zeros.
// Returns length (6..=12).
fn format_e6_q(q: i64, keep_tie_zero: bool, pairs: &[u8], line_buf: &mut [u8]) -> usize
  requires pairs.len() >= 200usize
  requires line_buf.len() >= 16usize
{
  let top: i64 = q / 10000i64
  let r4: i64 = q - top * 10000i64
  let mid: i64 = r4 / 100i64
  let lo: i64 = r4 - mid * 100i64
  let i0: usize = (top as usize) * 2usize
  let i1: usize = (mid as usize) * 2usize
  let i2: usize = (lo as usize) * 2usize
  let mut d0: u8 = '0' as u8
  let mut d1: u8 = '0' as u8
  let mut d2: u8 = '0' as u8
  let mut d3: u8 = '0' as u8
  let mut d4: u8 = '0' as u8
  let mut d5: u8 = '0' as u8
  if i0 + 1usize < 200usize && i1 + 1usize < 200usize && i2 + 1usize < 200usize {
    d0 = pairs[i0]
    d1 = pairs[i0 + 1usize]
    d2 = pairs[i1]
    d3 = pairs[i1 + 1usize]
    d4 = pairs[i2]
    d5 = pairs[i2 + 1usize]
  }
  let mut frac_len: usize = 5usize
  if !keep_tie_zero {
    if d5 == ('0' as u8) {
      frac_len = 4usize
      if d4 == ('0' as u8) {
        frac_len = 3usize
        if d3 == ('0' as u8) {
          frac_len = 2usize
          if d2 == ('0' as u8) {
            frac_len = 1usize
            if d1 == ('0' as u8) {
              frac_len = 0usize
            }
          }
        }
      }
    }
  }
  // Caller checks line_buf.len() >= 16usize; keep explicit guard for 100% elided BCE
  let mut p: usize = 0usize
  if p + 12usize <= line_buf.len() {
    line_buf[p] = d0
    p = p + 1usize
    if frac_len > 0usize {
      line_buf[p] = '.' as u8
      p = p + 1usize
      line_buf[p] = d1
      p = p + 1usize
      if frac_len > 1usize {
        line_buf[p] = d2
        p = p + 1usize
      }
      if frac_len > 2usize {
        line_buf[p] = d3
        p = p + 1usize
      }
      if frac_len > 3usize {
        line_buf[p] = d4
        p = p + 1usize
      }
      if frac_len > 4usize {
        line_buf[p] = d5
        p = p + 1usize
      }
    }
    line_buf[p] = 'e' as u8
    line_buf[p + 1usize] = '+' as u8
    line_buf[p + 2usize] = '0' as u8
    line_buf[p + 3usize] = '6' as u8
    line_buf[p + 4usize] = '\n' as u8
    return p + 5usize
  }
  return 0usize
}

#inline
fn append_line12(out: &mut [u8], pos: usize, line_buf: &[u8], line_len: usize) -> usize
  requires pos + 16usize <= out.len()
  requires line_len <= line_buf.len()
  requires line_len <= 16usize
{
  let mut i: usize = 0usize
  while i < line_len {
    if pos + i < out.len() && i < line_buf.len() {
      out[pos + i] = line_buf[i]
    }
    i = i + 1usize
  }
  return pos + line_len
}

fn rounded_val_e6(v: i64) -> i64 {
  let rem: i64 = v % 10i64
  let mut q: i64 = v / 10i64
  if rem > 5i64 || (rem == 5i64 && (q & 1i64) != 0i64) {
    q = q + 1i64
  }
  return q * 10i64
}

// Any whole step, up or down, while every value stays inside -9_999_999..=9_999_999.
// Prints what the general path prints: whole numbers below a million, Apple's %g from there on.
fn seq_stream_default_whole(
  first: i64,
  step: i64,
  last: i64,
  out: &mut [u8],
  pos_box: &mut [usize]
) -> bool
  requires out.len() >= 64usize
  requires pos_box.len() >= 1usize
  requires step != 0i64
{
  region r {
    let mut pairs = alloc<u8>(200usize) in r
    let mut line_buf = alloc<u8>(16usize) in r
    init_dig_pairs(pairs)
    let flush_lim: usize = out.len() - 32usize
    let mut p: usize = pos_box[0usize]
    let mut v: i64 = first
    while (step > 0i64 && v <= last) || (step < 0i64 && v >= last) {
      if p > flush_lim {
        pos_box[0usize] = p
        if !flush_out(out, pos_box) {
          return false
        }
        p = 0usize
      }
      let a: i64 = if v < 0i64 { 0i64 - v } else { v }
      if v < 0i64 && p < out.len() {
        out[p] = '-' as u8
        p = p + 1usize
      }
      if a < 1000000i64 {
        if p + 8usize <= out.len() {
          p = write_u6_nl(out, p, a, pairs)
        }
      } else {
        let q: i64 = a / 10i64
        let rem: i64 = a % 10i64
        let up: bool = rem > 5i64 || (rem == 5i64 && (q & 1i64) == 1i64)
        let rq: i64 = if up { q + 1i64 } else { q }
        let keep_tz: bool = rem == 5i64 && !up && q % 10i64 == 0i64
        let mut n: usize = 6usize
        if rq < 1000000i64 {
          n = format_e6_q(rq, keep_tz, pairs, line_buf)
        } else {
          line_buf[0usize] = '1' as u8
          line_buf[1usize] = 'e' as u8
          line_buf[2usize] = '+' as u8
          line_buf[3usize] = '0' as u8
          line_buf[4usize] = '7' as u8
          line_buf[5usize] = '\n' as u8
        }
        if p + 16usize <= out.len() && n <= line_buf.len() && n <= 16usize {
          p = append_line12(out, p, line_buf, n)
        }
      }
      v = v + step
    }
    pos_box[0usize] = p
  }
  return true
}

// Ultra-fast default %g ascending unit-step integer path for 0 <= first <= last < 10_000_000.
fn seq_stream_default_u_step1(
  first: i64,
  last: i64,
  out: &mut [u8],
  pos_box: &mut [usize]
) -> bool
  requires out.len() >= 64usize
  requires pos_box.len() >= 1usize
{
  region r {
    let mut pairs = alloc<u8>(200usize) in r
    let mut line_buf = alloc<u8>(16usize) in r
    init_dig_pairs(pairs)
    let cap: usize = out.len()
    let flush_lim: usize = cap - 16usize
    let mut p: usize = pos_box[0usize]

    // Phase 1: 0 <= v < 1_000_000 (exact decimal integers)
    let p1_end: i64 = if last < 999999i64 { last } else { 999999i64 }
    let mut v: i64 = first
    while v <= p1_end {
      if p > flush_lim {
        pos_box[0usize] = p
        if !flush_out(out, pos_box) {
          return false
        }
        p = 0usize
      }
      if p + 8usize <= out.len() {
        p = write_u6_nl(out, p, v, pairs)
      }
      v = v + 1i64
    }

    // Phase 2: 1_000_000 <= v <= last (< 10_000_000), exact Apple %g e+06
    if last >= 1000000i64 {
      let mut cur_q: i64 = v / 10i64
      let mut cur_len: usize = 0usize
      let mut rem: i64 = v - cur_q * 10i64
      while v <= last {
        // Compute line_buf for the current equivalence class
        if rem <= 4i64 {
          cur_len = format_e6_q(cur_q, false, pairs, line_buf)
          let end_r: i64 = 4i64 - rem
          let avail_v: i64 = last - v
          let mut cnt: i64 = if avail_v < end_r { avail_v + 1i64 } else { end_r + 1i64 }
          while cnt > 0i64 {
            if p > flush_lim {
              pos_box[0usize] = p
              if !flush_out(out, pos_box) {
                return false
              }
              p = 0usize
            }
            if p + 16usize <= out.len() && cur_len <= line_buf.len() && cur_len <= 16usize {
              p = append_line12(out, p, line_buf, cur_len)
            }
            cnt = cnt - 1i64
            v = v + 1i64
            rem = rem + 1i64
          }
        } else if rem == 5i64 {
          let is_even_tie: bool = (cur_q & 1i64) == 0i64
          let rq: i64 = if is_even_tie { cur_q } else { cur_q + 1i64 }
          let keep_tz: bool = is_even_tie && (cur_q % 10i64) == 0i64
          cur_len = format_e6_q(rq, keep_tz, pairs, line_buf)
          if p > flush_lim {
            pos_box[0usize] = p
            if !flush_out(out, pos_box) {
              return false
            }
            p = 0usize
          }
          if p + 16usize <= out.len() && cur_len <= line_buf.len() && cur_len <= 16usize {
            p = append_line12(out, p, line_buf, cur_len)
          }
          v = v + 1i64
          rem = 6i64
        } else {
          // rem in 6..=9 -> rounds up to cur_q + 1
          let rq: i64 = cur_q + 1i64
          if rq < 1000000i64 {
            cur_len = format_e6_q(rq, false, pairs, line_buf)
          } else {
            line_buf[0usize] = '1' as u8
            line_buf[1usize] = 'e' as u8
            line_buf[2usize] = '+' as u8
            line_buf[3usize] = '0' as u8
            line_buf[4usize] = '7' as u8
            line_buf[5usize] = '\n' as u8
            cur_len = 6usize
          }
          let end_r: i64 = 9i64 - rem
          let avail_v: i64 = last - v
          let mut cnt: i64 = if avail_v < end_r { avail_v + 1i64 } else { end_r + 1i64 }
          while cnt > 0i64 {
            if p > flush_lim {
              pos_box[0usize] = p
              if !flush_out(out, pos_box) {
                return false
              }
              p = 0usize
            }
            if p + 16usize <= out.len() && cur_len <= line_buf.len() && cur_len <= 16usize {
              p = append_line12(out, p, line_buf, cur_len)
            }
            cnt = cnt - 1i64
            v = v + 1i64
            rem = rem + 1i64
          }
          if rem >= 10i64 {
            rem = 0i64
            cur_q = cur_q + 1i64
          }
        }
      }

      // Apple BSD /usr/bin/seq post-loop quirk: when last >= 1_000_000 (except 1000000..1000000),
      // Apple prints `last` a second time iff round_g6(last) >= last.
      if !(first == 1000000i64 && last == 1000000i64) && rounded_val_e6(last) >= last {
        let rq: i64 = rounded_val_e6(last) / 10i64
        if rq < 1000000i64 {
          let keep_tz: bool = (last % 100i64) == 5i64
          cur_len = format_e6_q(rq, keep_tz, pairs, line_buf)
        } else {
          line_buf[0usize] = '1' as u8
          line_buf[1usize] = 'e' as u8
          line_buf[2usize] = '+' as u8
          line_buf[3usize] = '0' as u8
          line_buf[4usize] = '7' as u8
          line_buf[5usize] = '\n' as u8
          cur_len = 6usize
        }
        if p > flush_lim {
          pos_box[0usize] = p
          if !flush_out(out, pos_box) {
            return false
          }
          p = 0usize
        }
        if p + 16usize <= out.len() && cur_len <= line_buf.len() && cur_len <= 16usize {
          p = append_line12(out, p, line_buf, cur_len)
        }
      }
    }

    pos_box[0usize] = p
  }
  return true
}

// ---------- Width helper for -w ----------

fn abs_f64(x: f64) -> f64 {
  if x < 0.0f64 {
    return -x
  }
  return x
}

fn decimal_int_digits(x: f64) -> i32 {
  let ax: f64 = abs_f64(x)
  let mut w: i32 = 1i32
  let mut p: f64 = 10.0f64
  while w < 20i32 && ax >= p {
    w = w + 1i32
    p = p * 10.0f64
  }
  if x < 0.0f64 {
    w = w + 1i32
  }
  return w
}

fn needs_exp_for_w(x: f64) -> bool {
  let ax: f64 = abs_f64(x)
  if ax == 0.0f64 {
    return false
  }
  if ax < 0.0001f64 || ax >= 1000000.0f64 {
    return true
  }
  return false
}

// ---------- Main CLI ----------

fn main() -> i32 {
  region r {
    let mut errbuf = alloc<u8>(4096usize) in r
    let mut arg = alloc<u8>(4096usize) in r
    let mut sep_raw = alloc<u8>(4096usize) in r
    let mut sep_buf = alloc<u8>(4096usize) in r
    let mut term_buf = alloc<u8>(4096usize) in r
    let mut fmt_raw = alloc<u8>(4096usize) in r
    let mut fmt_prefix = alloc<u8>(4096usize) in r
    let mut fmt_suffix = alloc<u8>(4096usize) in r
    let mut fmt_meta = alloc<i32>(10usize) in r

    let argc: i64 = cli_arg_count()
    let mut has_fmt: bool = false
    let mut fmt_len: usize = 0usize
    let mut has_sep: bool = false
    let mut sep_len: usize = 1usize
    sep_buf[0usize] = '\n' as u8
    let mut has_term: bool = false
    let mut term_len: usize = 0usize
    let mut fixed_width: bool = false

    let mut idx: i64 = 1i64
    let mut first_pos: i64 = argc

    while idx < argc {
      let an: i64 = cli_arg_bytes(idx as usize, arg)
      if an < 0i64 || an >= 4096i64 {
        emit_err_str(errbuf, "phase_seq: argument too long\n")
        return 1i32
      }
      let len: usize = an as usize
      if len == 0usize {
        first_pos = idx
        break
      }
      if len <= arg.len() {
      if arg[0usize] != ('-' as u8) || len == 1usize {
        first_pos = idx
        break
      }
      if len == 2usize && arg[1usize] == ('-' as u8) {
        first_pos = idx + 1i64
        break
      }
      if is_neg_num_arg(arg, len) {
        first_pos = idx
        break
      }
      if arg[1usize] == ('-' as u8) {
        if str_eq_range(arg, 0usize, len, "--help") {
          if !emit_help_stdout(errbuf) {
            emit_err_str(errbuf, "phase_seq: write error\n")
            return 1i32
          }
          return 0i32
        } else if str_eq_range(arg, 0usize, len, "--fixed-width") {
          fixed_width = true
          idx = idx + 1i64
        } else if str_eq_range(arg, 0usize, len, "--format") {
          idx = idx + 1i64
          if idx >= argc {
            emit_missing_opt_arg(errbuf, 'f' as u8)
            return 1i32
          }
          let vn: i64 = cli_arg_bytes(idx as usize, fmt_raw)
          if vn < 0i64 || vn >= 4096i64 {
            emit_err_str(errbuf, "phase_seq: argument too long\n")
            return 1i32
          }
          fmt_len = vn as usize
          has_fmt = true
          idx = idx + 1i64
        } else if starts_with_str(arg, len, "--format=") {
          let mut k: usize = 9usize
          fmt_len = 0usize
          while k < len && fmt_len < fmt_raw.len() {
            fmt_raw[fmt_len] = arg[k]
            fmt_len = fmt_len + 1usize
            k = k + 1usize
          }
          has_fmt = true
          idx = idx + 1i64
        } else if str_eq_range(arg, 0usize, len, "--separator") {
          idx = idx + 1i64
          if idx >= argc {
            emit_missing_opt_arg(errbuf, 's' as u8)
            return 1i32
          }
          let vn: i64 = cli_arg_bytes(idx as usize, sep_raw)
          if vn < 0i64 || vn >= 4096i64 {
            emit_err_str(errbuf, "phase_seq: argument too long\n")
            return 1i32
          }
          let vlen: usize = vn as usize
          if vlen <= sep_raw.len() {
            sep_len = unescape_cstr(sep_raw, 0usize, vlen, sep_buf)
          }
          has_sep = true
          idx = idx + 1i64
        } else if starts_with_str(arg, len, "--separator=") {
          if 12usize <= len && len <= arg.len() {
            sep_len = unescape_cstr(arg, 12usize, len, sep_buf)
          }
          has_sep = true
          idx = idx + 1i64
        } else if str_eq_range(arg, 0usize, len, "--terminator") {
          idx = idx + 1i64
          if idx >= argc {
            emit_missing_opt_arg(errbuf, 't' as u8)
            return 1i32
          }
          let vn: i64 = cli_arg_bytes(idx as usize, sep_raw)
          if vn < 0i64 || vn >= 4096i64 {
            emit_err_str(errbuf, "phase_seq: argument too long\n")
            return 1i32
          }
          let vlen: usize = vn as usize
          if vlen <= sep_raw.len() {
            term_len = unescape_cstr(sep_raw, 0usize, vlen, term_buf)
          }
          has_term = true
          idx = idx + 1i64
        } else if starts_with_str(arg, len, "--terminator=") {
          if 13usize <= len && len <= arg.len() {
            term_len = unescape_cstr(arg, 13usize, len, term_buf)
          }
          has_term = true
          idx = idx + 1i64
        } else {
          emit_unrec_opt(errbuf, arg, len)
          return 1i32
        }
      } else {
        // Short option bundle (-w, -f, -s, -t)
        let mut oi: usize = 1usize
        while oi < len {
          let oc: u8 = arg[oi]
          if oc == ('w' as u8) {
            fixed_width = true
            oi = oi + 1usize
          } else if oc == ('f' as u8) {
            if oi + 1usize < len {
              fmt_len = 0usize
              let mut k: usize = oi + 1usize
              while k < len && fmt_len < fmt_raw.len() {
                fmt_raw[fmt_len] = arg[k]
                fmt_len = fmt_len + 1usize
                k = k + 1usize
              }
              has_fmt = true
              break
            } else {
              idx = idx + 1i64
              if idx >= argc {
                emit_missing_opt_arg(errbuf, 'f' as u8)
                return 1i32
              }
              let vn: i64 = cli_arg_bytes(idx as usize, fmt_raw)
              if vn < 0i64 || vn >= 4096i64 {
                emit_err_str(errbuf, "phase_seq: argument too long\n")
                return 1i32
              }
              fmt_len = vn as usize
              has_fmt = true
              break
            }
          } else if oc == ('s' as u8) {
            if oi + 1usize < len {
              let mut sk: usize = oi + 1usize
              let mut sl: usize = 0usize
              while sk < len && sl < sep_raw.len() {
                sep_raw[sl] = arg[sk]
                sl = sl + 1usize
                sk = sk + 1usize
              }
              if sl <= sep_raw.len() {
                sep_len = unescape_cstr(sep_raw, 0usize, sl, sep_buf)
              }
              has_sep = true
              break
            } else {
              idx = idx + 1i64
              if idx >= argc {
                emit_missing_opt_arg(errbuf, 's' as u8)
                return 1i32
              }
              let vn: i64 = cli_arg_bytes(idx as usize, sep_raw)
              if vn < 0i64 || vn >= 4096i64 {
                emit_err_str(errbuf, "phase_seq: argument too long\n")
                return 1i32
              }
              let vlen: usize = vn as usize
              if vlen <= sep_raw.len() {
                sep_len = unescape_cstr(sep_raw, 0usize, vlen, sep_buf)
              }
              has_sep = true
              break
            }
          } else if oc == ('t' as u8) {
            if oi + 1usize < len {
              let mut tk: usize = oi + 1usize
              let mut tl: usize = 0usize
              while tk < len && tl < sep_raw.len() {
                sep_raw[tl] = arg[tk]
                tl = tl + 1usize
                tk = tk + 1usize
              }
              if tl <= sep_raw.len() {
                term_len = unescape_cstr(sep_raw, 0usize, tl, term_buf)
              }
              has_term = true
              break
            } else {
              idx = idx + 1i64
              if idx >= argc {
                emit_missing_opt_arg(errbuf, 't' as u8)
                return 1i32
              }
              let vn: i64 = cli_arg_bytes(idx as usize, sep_raw)
              if vn < 0i64 || vn >= 4096i64 {
                emit_err_str(errbuf, "phase_seq: argument too long\n")
                return 1i32
              }
              let vlen: usize = vn as usize
              if vlen <= sep_raw.len() {
                term_len = unescape_cstr(sep_raw, 0usize, vlen, term_buf)
              }
              has_term = true
              break
            }
          } else {
            emit_invalid_opt(errbuf, oc)
            return 1i32
          }
        }
        idx = idx + 1i64
      }
      } else {
        emit_err_str(errbuf, "phase_seq: argument too long\n")
        return 1i32
      }
    }

    let npos: i64 = argc - first_pos
    if npos < 1i64 || npos > 3i64 {
      emit_usage_err(errbuf)
      return 1i32
    }

    let mut out_f64 = alloc<f64>(1usize) in r
    let mut out_i64 = alloc<i64>(1usize) in r
    let mut out_is_int = alloc<bool>(1usize) in r
    let mut out_sig_frac = alloc<i32>(1usize) in r

    let mut first_f: f64 = 1.0f64
    let mut first_i: i64 = 1i64
    let mut first_int: bool = true
    let mut first_sf: i32 = 0i32

    let mut incr_f: f64 = 1.0f64
    let mut incr_i: i64 = 1i64
    let mut incr_int: bool = true
    let mut incr_sf: i32 = 0i32
    let mut incr_given: bool = false

    let mut last_f: f64 = 1.0f64
    let mut last_i: i64 = 1i64
    let mut last_int: bool = true
    let mut last_sf: i32 = 0i32

    if npos == 1i64 {
      let ln: i64 = cli_arg_bytes(first_pos as usize, arg)
      if ln < 0i64 || ln >= 4096i64 {
        emit_err_str(errbuf, "phase_seq: argument too long\n")
        return 1i32
      }
      let l_len: usize = ln as usize
      if l_len <= arg.len() {
        if !parse_number(arg, l_len, out_f64, out_i64, out_is_int, out_sig_frac) {
          emit_invalid_num(errbuf, arg, l_len)
          return 2i32
        }
      } else {
        emit_err_str(errbuf, "phase_seq: argument too long\n")
        return 1i32
      }
      last_f = out_f64[0usize]
      last_i = out_i64[0usize]
      last_int = out_is_int[0usize]
      last_sf = out_sig_frac[0usize]
    } else if npos == 2i64 {
      let fn1: i64 = cli_arg_bytes(first_pos as usize, arg)
      if fn1 < 0i64 || fn1 >= 4096i64 {
        emit_err_str(errbuf, "phase_seq: argument too long\n")
        return 1i32
      }
      let f_len: usize = fn1 as usize
      if f_len <= arg.len() {
        if !parse_number(arg, f_len, out_f64, out_i64, out_is_int, out_sig_frac) {
          emit_invalid_num(errbuf, arg, f_len)
          return 2i32
        }
      } else {
        emit_err_str(errbuf, "phase_seq: argument too long\n")
        return 1i32
      }
      first_f = out_f64[0usize]
      first_i = out_i64[0usize]
      first_int = out_is_int[0usize]
      first_sf = out_sig_frac[0usize]

      let ln: i64 = cli_arg_bytes((first_pos + 1i64) as usize, arg)
      if ln < 0i64 || ln >= 4096i64 {
        emit_err_str(errbuf, "phase_seq: argument too long\n")
        return 1i32
      }
      let l_len: usize = ln as usize
      if l_len <= arg.len() {
        if !parse_number(arg, l_len, out_f64, out_i64, out_is_int, out_sig_frac) {
          emit_invalid_num(errbuf, arg, l_len)
          return 2i32
        }
      } else {
        emit_err_str(errbuf, "phase_seq: argument too long\n")
        return 1i32
      }
      last_f = out_f64[0usize]
      last_i = out_i64[0usize]
      last_int = out_is_int[0usize]
      last_sf = out_sig_frac[0usize]
    } else {
      incr_given = true
      let fn1: i64 = cli_arg_bytes(first_pos as usize, arg)
      if fn1 < 0i64 || fn1 >= 4096i64 {
        emit_err_str(errbuf, "phase_seq: argument too long\n")
        return 1i32
      }
      let f_len: usize = fn1 as usize
      if f_len <= arg.len() {
        if !parse_number(arg, f_len, out_f64, out_i64, out_is_int, out_sig_frac) {
          emit_invalid_num(errbuf, arg, f_len)
          return 2i32
        }
      } else {
        emit_err_str(errbuf, "phase_seq: argument too long\n")
        return 1i32
      }
      first_f = out_f64[0usize]
      first_i = out_i64[0usize]
      first_int = out_is_int[0usize]
      first_sf = out_sig_frac[0usize]

      let in1: i64 = cli_arg_bytes((first_pos + 1i64) as usize, arg)
      if in1 < 0i64 || in1 >= 4096i64 {
        emit_err_str(errbuf, "phase_seq: argument too long\n")
        return 1i32
      }
      let i_len: usize = in1 as usize
      if i_len <= arg.len() {
        if !parse_number(arg, i_len, out_f64, out_i64, out_is_int, out_sig_frac) {
          emit_invalid_num(errbuf, arg, i_len)
          return 2i32
        }
      } else {
        emit_err_str(errbuf, "phase_seq: argument too long\n")
        return 1i32
      }
      incr_f = out_f64[0usize]
      incr_i = out_i64[0usize]
      incr_int = out_is_int[0usize]
      incr_sf = out_sig_frac[0usize]

      let ln: i64 = cli_arg_bytes((first_pos + 2i64) as usize, arg)
      if ln < 0i64 || ln >= 4096i64 {
        emit_err_str(errbuf, "phase_seq: argument too long\n")
        return 1i32
      }
      let l_len: usize = ln as usize
      if l_len <= arg.len() {
        if !parse_number(arg, l_len, out_f64, out_i64, out_is_int, out_sig_frac) {
          emit_invalid_num(errbuf, arg, l_len)
          return 2i32
        }
      } else {
        emit_err_str(errbuf, "phase_seq: argument too long\n")
        return 1i32
      }
      last_f = out_f64[0usize]
      last_i = out_i64[0usize]
      last_int = out_is_int[0usize]
      last_sf = out_sig_frac[0usize]
    }

    if incr_given {
      if incr_f == 0.0f64 {
        emit_err_str(errbuf, "phase_seq: zero increment\n")
        return 1i32
      }
    } else if first_f > last_f {
      incr_f = -1.0f64
      incr_i = -1i64
      incr_int = true
      incr_sf = 0i32
    }

    if first_f < last_f && incr_f < 0.0f64 {
      emit_err_str(errbuf, "phase_seq: needs positive increment\n")
      return 1i32
    }
    if first_f > last_f && incr_f > 0.0f64 {
      emit_err_str(errbuf, "phase_seq: needs negative decrement\n")
      return 1i32
    }

    // Validate -f format string BEFORE writing any bytes to stdout
    if has_fmt {
      if fmt_len <= fmt_raw.len() {
        if !parse_format_spec(fmt_raw, fmt_len, fmt_prefix, fmt_suffix, fmt_meta) {
          emit_invalid_fmt(errbuf, fmt_raw, fmt_len)
          return 1i32
        }
      } else {
        emit_err_str(errbuf, "phase_seq: argument too long\n")
        return 1i32
      }
    } else if fixed_width {
      let use_exp_w: bool = needs_exp_for_w(first_f) || needs_exp_for_w(incr_f) || needs_exp_for_w(last_f)
      fmt_meta[0usize] = 0i32
      fmt_meta[1usize] = 0i32
      if use_exp_w {
        fmt_meta[2usize] = 0i32
        fmt_meta[3usize] = 0i32
        fmt_meta[4usize] = 1i32
        fmt_meta[5usize] = 6i32
        fmt_meta[6usize] = 'e' as i32
      } else {
        let prec_w: i32 = if first_sf >= incr_sf { first_sf } else { incr_sf }
        let d1: i32 = decimal_int_digits(first_f)
        let d2: i32 = decimal_int_digits(last_f)
        let int_w: i32 = if d1 >= d2 { d1 } else { d2 }
        let total_w: i32 = if prec_w > 0i32 { int_w + 1i32 + prec_w } else { int_w }
        fmt_meta[2usize] = 16i32
        fmt_meta[3usize] = total_w
        fmt_meta[4usize] = 1i32
        fmt_meta[5usize] = prec_w
        fmt_meta[6usize] = 'f' as i32
      }
    } else {
      // Default %g
      fmt_meta[0usize] = 0i32
      fmt_meta[1usize] = 0i32
      fmt_meta[2usize] = 0i32
      fmt_meta[3usize] = 0i32
      fmt_meta[4usize] = 0i32
      fmt_meta[5usize] = 6i32
      fmt_meta[6usize] = 'g' as i32
    }

    let out_cap: usize = 65536usize
    let mut out_buf = alloc<u8>(out_cap) in r
    let mut pos_box = alloc<usize>(1usize) in r
    pos_box[0usize] = 0usize

    // Fast path: default %g, default sep '\n', no term, ascending integer unit step in [0, 9_999_999]
    let default_sep: bool = (!has_sep) || (sep_len == 1usize && sep_buf[0usize] == ('\n' as u8))
    let no_term: bool = (!has_term) || term_len == 0usize
    if !has_fmt && !fixed_width && default_sep && no_term && first_int && incr_int && last_int && incr_i == 1i64 && first_i >= 0i64 && last_i >= first_i && last_i < 10000000i64 {
      if !seq_stream_default_u_step1(first_i, last_i, out_buf, pos_box) {
        emit_err_str(errbuf, "phase_seq: write error\n")
        return 1i32
      }
      if !flush_out(out_buf, pos_box) {
        emit_err_str(errbuf, "phase_seq: write error\n")
        return 1i32
      }
      return 0i32
    }

    // Every other whole step. A typed "-0" stays on the general path, which prints its sign.
    let small: i64 = 9999999i64
    let inside: bool = first_i >= -small && first_i <= small && last_i >= -small && last_i <= small && incr_i >= -small && incr_i <= small
    let plain_zero: bool = first_i != 0i64 || 1.0f64 / first_f > 0.0f64
    if !has_fmt && !fixed_width && default_sep && no_term && first_int && incr_int && last_int && inside && plain_zero {
      if incr_i > 0i64 {
        if !seq_stream_default_whole(first_i, incr_i, last_i, out_buf, pos_box) || !flush_out(out_buf, pos_box) {
          emit_err_str(errbuf, "phase_seq: write error\n")
          return 1i32
        }
        return 0i32
      } else if incr_i < 0i64 {
        if !seq_stream_default_whole(first_i, incr_i, last_i, out_buf, pos_box) || !flush_out(out_buf, pos_box) {
          emit_err_str(errbuf, "phase_seq: write error\n")
          return 1i32
        }
        return 0i32
      }
    }

    // General floating-point sequence loop (matches IEEE-754 double cur = first + incr * step)
    let mut step: i64 = 0i64
    let mut cur: f64 = first_f
    let asc: bool = incr_f > 0.0f64
    let max_mag: f64 = if abs_f64(first_f) >= abs_f64(last_f) { abs_f64(first_f) } else { abs_f64(last_f) }
    let eps: f64 = max_mag * 1e-12f64
    let mut emitted_any: bool = false
    let mut last_emitted: f64 = first_f

    if asc {
      while cur <= last_f + eps {
        if !emit_formatted_f64(cur, fmt_prefix, fmt_suffix, fmt_meta, out_buf, pos_box) {
          emit_err_str(errbuf, "phase_seq: write error\n")
          return 1i32
        }
        if sep_len > 0usize && sep_len <= sep_buf.len() {
          if !emit_slice(out_buf, pos_box, sep_buf, 0usize, sep_len) {
            emit_err_str(errbuf, "phase_seq: write error\n")
            return 1i32
          }
        }
        emitted_any = true
        last_emitted = cur
        step = step + 1i64
        cur = first_f + incr_f * (step as f64)
        if cur <= last_emitted {
          // Underflow guard: step too small relative to magnitude
          break
        }
      }
    } else {
      while cur >= last_f - eps {
        if !emit_formatted_f64(cur, fmt_prefix, fmt_suffix, fmt_meta, out_buf, pos_box) {
          emit_err_str(errbuf, "phase_seq: write error\n")
          return 1i32
        }
        if sep_len > 0usize && sep_len <= sep_buf.len() {
          if !emit_slice(out_buf, pos_box, sep_buf, 0usize, sep_len) {
            emit_err_str(errbuf, "phase_seq: write error\n")
            return 1i32
          }
        }
        emitted_any = true
        last_emitted = cur
        step = step + 1i64
        cur = first_f + incr_f * (step as f64)
        if cur >= last_emitted {
          break
        }
      }
    }

    if emitted_any && term_len > 0usize && term_len <= term_buf.len() {
      if !emit_slice(out_buf, pos_box, term_buf, 0usize, term_len) {
        emit_err_str(errbuf, "phase_seq: write error\n")
        return 1i32
      }
    }

    if !flush_out(out_buf, pos_box) {
      emit_err_str(errbuf, "phase_seq: write error\n")
      return 1i32
    }
    return 0i32
  }
}
